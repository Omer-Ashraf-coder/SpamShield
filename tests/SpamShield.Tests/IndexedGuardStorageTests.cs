using System.Net;
using System.Security.Cryptography;
using SpamShield.SqlServer;
using SpamShield.Verification;
using Xunit;

namespace SpamShield.Tests;

public sealed class IndexedGuardStorageTests
{
    private sealed class Database : IIndexedGuardDatabase, IAtomicSnapshotStore
    {
        private readonly object _gate = new();
        internal byte[] Header = Array.Empty<byte>();
        internal Dictionary<(GuardRecordKind, string), GuardRecord> Records = new();
        internal DateTimeOffset Now = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        internal bool FailCommit;
        internal int MaxRequested;
        T IAtomicSnapshotStore.Update<T>(string deployment, byte kind, Func<byte[], DateTimeOffset, (T Result, byte[] Payload)> transition)
        {
            lock (_gate)
            {
                if (kind != 1) throw new InvalidOperationException();
                var (result, payload) = transition(Header, Now);
                if (FailCommit) throw new IOException();
                Header = payload;
                return result;
            }
        }

        public T Update<T>(string deployment, Func<IIndexedGuardTransaction, byte[], DateTimeOffset, (T Result, byte[] Header)> transition)
        {
            lock (_gate)
            {
                var tx = new Transaction(this);
                var (result, header) = transition(tx, Header, Now);
                if (FailCommit) throw new IOException("Synthetic failed commit.");
                Records = tx.Rows;
                Header = header;
                return result;
            }
        }

        private sealed class Transaction : IIndexedGuardTransaction
        {
            private readonly Database _database;
            internal readonly Dictionary<(GuardRecordKind, string), GuardRecord> Rows;
            internal Transaction(Database database)
            { _database = database; Rows = new(database.Records); }

            public void Purge(DateTimeOffset now)
            {
                foreach (var row in Rows.Where(p => p.Value.Expiry <= now).ToArray()) Rows.Remove(row.Key);
            }
            public (int, int, int, int) Counts() =>
                (Rows.Values.Count(r => r.Kind == GuardRecordKind.Counter),
                Rows.Values.Count(r => r.Kind == GuardRecordKind.Permit),
                Rows.Values.Count(r => r.Kind == GuardRecordKind.Suppression), Rows.Values.Sum(r => r.Events));

            public IReadOnlyList<GuardRecord> Read(IEnumerable<(GuardRecordKind Kind, string Key)> keys)
            {
                var requested = keys.Distinct().ToArray();
                _database.MaxRequested = Math.Max(_database.MaxRequested, requested.Length);
                return requested.Where(Rows.ContainsKey).Select(k => Rows[k]).ToArray();
            }
            public void Replace(IReadOnlyList<GuardRecord> before, IReadOnlyList<GuardRecord> after)
            {
                foreach (var row in before) Rows.Remove((row.Kind, row.Key));
                foreach (var row in after) Rows.Add((row.Kind, row.Key), row);
            }
        }
    }

    private sealed class Fixture
    {
        internal Database Db = new();
        internal byte[] GuardKey = RandomNumberGenerator.GetBytes(32);
        internal byte[] ChallengeKey = RandomNumberGenerator.GetBytes(32);
        internal SqlServerVerificationServices Worker(VerificationGuardOptions? options = null, bool indexed = true, byte[]? key = null) =>
            new(Db, "test-indexed", key ?? GuardKey, ChallengeKey, options, null, () => Db.Now,
                indexed ? Db : null);
    }

    private static VerificationRequest Request(int i = 0, int source = 1) =>
        new($"member{i}@example.org", IPAddress.Parse($"192.0.2.{source}"));

    [Fact]
    public async Task ConcurrentWorkersKeepExactSharedQuotaAndReadOnlyRequestedKeys()
    {
        var f = new Fixture();
        var options = new VerificationGuardOptions { IpQuota = new(3, TimeSpan.FromMinutes(5)) };
        var decisions = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(() => f.Worker(options).Guard.TryAcquire(Request(i)))));
        Assert.Equal(3, decisions.Count(a => a.CanSend));
        Assert.Equal(17, decisions.Count(a => a.Decision == VerificationDecision.RateLimited));
        Assert.True(f.Db.Records.Count > f.Db.MaxRequested);
        Assert.InRange(f.Db.Header.Length, 1, 256);
    }

    [Fact]
    public void BounceFeedbackIsAtomicIdempotentAndPersistsAcrossWorkers()
    {
        var f = new Fixture();
        var request = Request();
        var admission = f.Worker().Guard.TryAcquire(request);
        Assert.True(admission.CanSend);
        var permit = admission.PermitId!.Value;
        VerificationFeedbackStatus Record() => f.Worker().Guard.RecordDelivery(permit, request.Email!, "default",
            VerificationDeliveryOutcome.PermanentRecipientNotFound);
        f.Db.FailCommit = true;
        Assert.Equal(VerificationFeedbackStatus.StoreUnavailable, Record());
        f.Db.FailCommit = false;
        Assert.Equal(VerificationFeedbackStatus.Recorded, Record());
        Assert.Equal(VerificationFeedbackStatus.Duplicate, Record());
        Assert.Equal(VerificationDecision.RecipientSuppressed, f.Worker().Guard.TryAcquire(request).Decision);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ReservedCapacityMigrationFencesOldWorkersAndPreservesSharedHistory(bool indexed)
    {
        var f = new Fixture();
        var old = new VerificationGuardOptions { ScopeQuota = new(5, TimeSpan.FromMinutes(1)) };
        var next = new VerificationGuardOptions { ScopeQuota = new(5, TimeSpan.FromMinutes(1)), ReservedCapacityPercent = 20 };
        for (int i = 0; i < 4; i++)
            Assert.True(f.Worker(old, indexed).Guard.TryAcquire(Request(i)).CanSend);
        var updated = f.Worker(next, indexed);
        Assert.Equal(VerificationDecision.StoreUnavailable, updated.Guard.TryAcquire(Request(4)).Decision);
        Assert.True(updated.TryUpdateGuardLimits(old));
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker(old, indexed).Guard.TryAcquire(Request(4)).Decision);
        var blocked = f.Worker(next, indexed).Guard.TryAcquire(Request(4));
        Assert.Equal(VerificationDimension.Scope, blocked.Dimension);
        Assert.True(blocked.ReservedCapacityReached);
        var trusted = VerificationRequest.ForTrustedContinuation("approved@example.org", IPAddress.Parse("192.0.2.2"));
        Assert.True(f.Worker(next, indexed).Guard.TryAcquire(trusted).CanSend);
        var full = updated.Guard.TryAcquire(trusted);
        Assert.Equal(VerificationDimension.Scope, full.Dimension);
        Assert.False(full.ReservedCapacityReached);
        Assert.True(f.Worker(old, indexed).TryUpdateGuardLimits(next));
        Assert.False(f.Worker(old, indexed).Guard.TryAcquire(Request(5)).CanSend);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void BudgetObservationsAreSharedAndOnlyPublishedAfterCommit(bool indexed)
    {
        var f = new Fixture();
        var observed = new List<VerificationBudgetObservation>();
        var options = new VerificationGuardOptions { ScopeQuota = new(5, TimeSpan.FromMinutes(1)), ReservedCapacityPercent = 20 };
        var silent = f.Worker(options, indexed);
        Assert.True(silent.Guard.TryAcquire(Request(1)).CanSend);
        // Installing telemetry must not change the shared policy stamp.
        options.OnBudgetObserved = observed.Add;
        var worker = f.Worker(options, indexed);
        Assert.True(worker.Guard.TryAcquire(Request(2)).CanSend);
        Assert.Equal(4, observed.Count);
        var scope = observed.Single(o => o.Dimension == VerificationDimension.Scope);
        Assert.Equal(2, scope.UsedPermits);
        Assert.Equal(f.Db.Now, scope.ObservedAtUtc);
        f.Db.FailCommit = true;
        Assert.Equal(VerificationDecision.StoreUnavailable, worker.Guard.TryAcquire(Request(3)).Decision);
        Assert.Equal(4, observed.Count);
        f.Db.FailCommit = false;
        Assert.True(worker.Guard.TryAcquire(Request(3)).CanSend);
        Assert.Equal(3, observed.Last(o => o.Dimension == VerificationDimension.Scope).UsedPermits);
        Assert.True(silent.Guard.TryAcquire(Request(4)).CanSend);
        Assert.True(worker.Guard.TryAcquire(Request(5)).ReservedCapacityReached);
        Assert.Equal(4, observed.Last().UsedPermits);
        Assert.Equal(0, observed.Last().OrdinaryRemaining);
        Assert.Equal(1, observed.Last().HardRemaining);
        f.Db.FailCommit = true;
        int before = observed.Count;
        Assert.Equal(VerificationDecision.StoreUnavailable, worker.Guard.TryAcquire(Request(5)).Decision);
        Assert.Equal(before, observed.Count);
    }

    [Fact]
    public void PolicyMigrationRetainsHistoryAndFencesOldWorkers()
    {
        var f = new Fixture();
        var old = new VerificationGuardOptions { IpQuota = new(2, TimeSpan.FromMinutes(5)) };
        var next = new VerificationGuardOptions { IpQuota = new(3, TimeSpan.FromMinutes(5)) };
        Assert.True(f.Worker(old).Guard.TryAcquire(Request(0)).CanSend);
        Assert.True(f.Worker(old).Guard.TryAcquire(Request(1)).CanSend);
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker(next).Guard.TryAcquire(Request(2)).Decision);
        Assert.True(f.Worker(next).TryUpdateGuardLimits(old));
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker(old).Guard.TryAcquire(Request(2)).Decision);
        Assert.True(f.Worker(next).Guard.TryAcquire(Request(2)).CanSend);
        Assert.Equal(VerificationDecision.RateLimited, f.Worker(next).Guard.TryAcquire(Request(3)).Decision);
    }

    [Fact]
    public void GlobalBucketCapacityIncludesUnloadedRowsAndExpires()
    {
        var f = new Fixture();
        var options = new VerificationGuardOptions
        {
            // IPv4 admission uses three recipient/source counters and four shared
            // scope/application counters, including the sustained scope budget.
            StoreCapacity = new(10, 20_000, 26_000, 100_000)
        };
        int CounterCount() => f.Db.Records.Values.Count(r => r.Kind == GuardRecordKind.Counter);
        Assert.True(f.Worker(options).Guard.TryAcquire(Request(1, 1)).CanSend);
        Assert.Equal(7, CounterCount());
        Assert.True(f.Worker(options).Guard.TryAcquire(Request(2, 2)).CanSend);
        Assert.Equal(10, CounterCount());
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker(options).Guard.TryAcquire(Request(3, 3)).Decision);
        Assert.Equal(10, CounterCount());
        Assert.Equal(2, f.Db.Records.Values.Count(r => r.Kind == GuardRecordKind.Permit));
        f.Db.Now = f.Db.Now.AddMinutes(15);
        Assert.True(f.Worker(options).Guard.TryAcquire(Request(3, 3)).CanSend);
        Assert.Equal(9, CounterCount());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SnapshotAndIndexedFormatsNeverSilentlyMix(bool indexed)
    {
        var f = new Fixture();
        Assert.True(f.Worker(indexed: indexed).Guard.TryAcquire(Request()).CanSend);
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker(indexed: !indexed).Guard.TryAcquire(Request(1)).Decision);
        Assert.True(f.Worker(indexed: indexed).Guard.TryAcquire(Request(1)).CanSend);
    }

    [Fact]
    public void WrongKeyAndDatabaseClockRegressionFailClosed()
    {
        var f = new Fixture();
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        Assert.Equal(VerificationDecision.StoreUnavailable,
            f.Worker(key: RandomNumberGenerator.GetBytes(32)).Guard.TryAcquire(Request()).Decision);
        f.Db.Now = f.Db.Now.AddSeconds(-2);
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker().Guard.TryAcquire(Request()).Decision);
        f.Db.Now = f.Db.Now.AddSeconds(2);
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
    }

    [Fact]
    public void IndexedClockClampPreservesQuotaAndFailsClosedBeyondTolerance()
    {
        var f = new Fixture();
        var diagnostics = new List<StorageDiagnostic>();
        var options = new VerificationGuardOptions
        {
            IpQuota = new(1, TimeSpan.FromMinutes(5)), OnStorageFailure = diagnostics.Add
        };
        Assert.True(f.Worker(options).Guard.TryAcquire(Request()).CanSend);
        var original = f.Db.Now;
        f.Db.Now = original.AddSeconds(-1);
        Assert.Equal(VerificationDecision.RateLimited, f.Worker(options).Guard.TryAcquire(Request(1)).Decision);
        Assert.Empty(diagnostics);
        var header = f.Db.Header.ToArray();
        f.Db.Now = original.AddSeconds(-2);
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker(options).Guard.TryAcquire(Request(1)).Decision);
        Assert.Equal(StorageFailureKind.DatabaseClockRegression, Assert.Single(diagnostics).Kind);
        Assert.Equal(header, f.Db.Header);
        f.Db.Now = original.AddMinutes(5);
        Assert.True(f.Worker(options).Guard.TryAcquire(Request(1)).CanSend);
    }

    [Fact]
    public void IndexedAndSnapshotAgreeAcrossMixedAdmissionsFeedbackAndExpiry()
    {
        var indexed = new Fixture();
        var snapshot = new Fixture();
        var options = new VerificationGuardOptions
        {
            IpQuota = new(4, TimeSpan.FromMinutes(5)),
            InvalidRecipientSourceQuota = new(2, TimeSpan.FromMinutes(15))
        };
        for (int i = 0; i < 80; i++)
        {
            var request = Request(i % 17, 1 + i % 4);
            var a = indexed.Worker(options).Guard.TryAcquire(request);
            var b = snapshot.Worker(options, indexed: false).Guard.TryAcquire(request);
            Assert.Equal(b.Decision, a.Decision);
            Assert.Equal(b.Dimension, a.Dimension);
            Assert.Equal(b.RetryAfter, a.RetryAfter);
            if (a.CanSend && i % 3 == 0)
            {
                var actual = indexed.Worker(options).Guard.RecordDelivery(a.PermitId!.Value, request.Email!, "default",
                    VerificationDeliveryOutcome.PermanentRecipientNotFound);
                var expected = snapshot.Worker(options, indexed: false).Guard.RecordDelivery(b.PermitId!.Value, request.Email!, "default",
                    VerificationDeliveryOutcome.PermanentRecipientNotFound);
                Assert.Equal(expected, actual);
                Assert.Equal(VerificationFeedbackStatus.Recorded, actual);
            }
            indexed.Db.Now = indexed.Db.Now.AddMinutes(2);
            snapshot.Db.Now = snapshot.Db.Now.AddMinutes(2);
        }
    }

    [Fact]
    public void AuthenticRecordCannotBeCopiedToDifferentCounterKey()
    {
        var f = new Fixture();
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        var counters = f.Db.Records.Where(p => p.Value.Kind == GuardRecordKind.Counter).ToArray();
        var source = counters[0].Value;
        var target = counters[1].Value;
        f.Db.Records[counters[1].Key] = new GuardRecord(target.Kind, target.Key, source.Expiry, source.Events, source.Payload);
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker().Guard.TryAcquire(Request()).Decision);
    }

    [Fact]
    public void CorruptedLiveCounterAndResetHeaderWithRecordsFailClosed()
    {
        var f = new Fixture();
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        foreach (var item in f.Db.Records.Where(p => p.Value.Kind == GuardRecordKind.Counter).ToArray())
        {
            var record = item.Value;
            var corrupt = record.Payload.ToArray();
            corrupt[^1] ^= 1;
            f.Db.Records[item.Key] = new GuardRecord(record.Kind, record.Key, record.Expiry, record.Events, corrupt);
        }
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker().Guard.TryAcquire(Request()).Decision);
        f.Db.Header = Array.Empty<byte>();
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker().Guard.TryAcquire(Request(1)).Decision);
    }
}
