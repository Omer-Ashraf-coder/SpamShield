using System.Net;
using System.Security.Cryptography;
using System.Text;
using SpamShield.Challenges;
using SpamShield.SqlServer;
using SpamShield.Verification;
using Xunit;

namespace SpamShield.Tests;

public sealed class SqlServerStorageTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly IPAddress Source = IPAddress.Parse("192.0.2.8");
    private const string Recipient = "member@example.org";
    private const string Deployment = "synthetic-staging";
    private const string Pending = "pending-example";
    private const string Scope = "tenant-a";

    // Models transactional commit and rollback in the same way the SQL adapter contract requires.
    // This is NOT a SQL Server emulator; the actual locking/query behavior needs the staging probe.
    private sealed class AtomicTestStore : IAtomicSnapshotStore
    {
        private readonly object _gate = new();
        private readonly Dictionary<(string, byte), byte[]> _data = new();
        internal DateTimeOffset Now = Start;
        internal byte? UnavailableKind;
        internal byte? FailCommitKind;
        internal void Provision(string deployment = Deployment)
        {
            lock (_gate)
            {
                _data.Add((deployment, 1), Array.Empty<byte>());
                _data.Add((deployment, 2), Array.Empty<byte>());
            }
        }

        internal byte[] Read(string deployment, byte kind)
        {
            lock (_gate) return _data[(deployment, kind)].ToArray();
        }

        internal void Replace(string deployment, byte kind, byte[] payload)
        {
            lock (_gate) _data[(deployment, kind)] = payload.ToArray();
        }

        public T Update<T>(string deployment, byte kind, Func<byte[], DateTimeOffset, (T Result, byte[] Payload)> transition)
        {
            lock (_gate)
            {
                if (UnavailableKind == kind || !_data.TryGetValue((deployment, kind), out var old))
                    throw new InvalidDataException("Unavailable row.");
                var (result, payload) = transition(old.ToArray(), Now);
                if (FailCommitKind == kind) throw new IOException("Simulated rollback.");
                _data[(deployment, kind)] = payload.ToArray();
                return result;
            }
        }
    }

    private sealed class Fixture
    {
        internal readonly AtomicTestStore Store = new();
        internal readonly byte[] GuardKey = RandomNumberGenerator.GetBytes(32);
        internal readonly byte[] ChallengeKey = RandomNumberGenerator.GetBytes(32);
        internal DateTimeOffset Now { get => Store.Now; set => Store.Now = value; }
        internal readonly VerificationGuardOptions GuardOptions = new()
        {
            RecipientQuota = new VerificationQuota(100, TimeSpan.FromMinutes(15)),
            IpQuota = new VerificationQuota(100, TimeSpan.FromMinutes(5)),
            SessionQuota = new VerificationQuota(100, TimeSpan.FromMinutes(5)),
            ScopeQuota = new VerificationQuota(100, TimeSpan.FromMinutes(1)),
            ApplicationQuota = new VerificationQuota(100, TimeSpan.FromMinutes(1)),
            InvalidRecipientSourceQuota = new VerificationQuota(2, TimeSpan.FromMinutes(15))
        };
        internal Fixture() => Store.Provision();
        internal SqlServerVerificationServices Worker(string deployment = Deployment,
            byte[]? guardKey = null, byte[]? challengeKey = null, ChallengeOptions? options = null,
            Func<DateTimeOffset>? workerClock = null, VerificationGuardOptions? guardOptions = null,
            SqlSnapshotAuthenticationKeys? authentication = null) =>
            new(Store, deployment, guardKey ?? GuardKey, challengeKey ?? ChallengeKey,
                guardOptions ?? GuardOptions, options, workerClock ?? (() => Now), snapshotAuthentication: authentication);
    }

    private static VerificationRequest Request(string recipient = Recipient, string scope = Scope) =>
        new(recipient, Source, "server-session", scope);

    private static (Guid Id, string Code) Issue(SqlServerVerificationServices worker, string pending = Pending)
    {
        var issued = worker.Challenges.TryIssue(pending, Request());
        Assert.Equal(ChallengeIssueStatus.Issued, issued.Status);
        return (Assert.IsType<Guid>(issued.ChallengeId), Assert.IsType<string>(issued.TakeDeliveryCode()));
    }
    private static string Wrong(string code) => code == "00000000" ? "11111111" : "00000000";

    [Fact]
    public void SqlAdapterReportsUnavailableStateWithoutDuplicateDiagnostics()
    {
        var f = new Fixture();
        var diagnostics = new List<StorageDiagnostic>();
        f.GuardOptions.OnStorageFailure = diagnostics.Add;
        var worker = f.Worker(options: new ChallengeOptions { OnStorageFailure = diagnostics.Add });
        f.Store.UnavailableKind = 1;
        Assert.Equal(VerificationDecision.StoreUnavailable, worker.Guard.TryAcquire(Request()).Decision);
        Assert.Single(diagnostics);
        Assert.Equal(StorageOperation.SqlGuard, diagnostics[0].Operation);
        Assert.Equal(StorageFailureKind.InvalidState, diagnostics[0].Kind);
        f.Store.UnavailableKind = 2;
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, worker.Challenges.TryIssue(Pending, Request()).Status);
        Assert.Equal(2, diagnostics.Count);
        Assert.Equal(StorageOperation.SqlChallenge, diagnostics[1].Operation);
    }

    [Fact]
    public void SkewedWorkersUseDatabaseTimeForIssuanceExpirationAndQuotas()
    {
        var f = new Fixture();
        f.GuardOptions.IpQuota = new VerificationQuota(1, TimeSpan.FromMinutes(5));
        var fast = f.Worker(workerClock: () => f.Now.AddDays(1));
        var slow = f.Worker(workerClock: () => f.Now.AddDays(-1));
        var result = fast.Challenges.TryIssue(Pending, Request());
        Assert.Equal(ChallengeIssueStatus.Issued, result.Status);
        Assert.Equal(Start.AddMinutes(5), result.ExpiresAt);
        var id = Assert.IsType<Guid>(result.ChallengeId);
        var code = Assert.IsType<string>(result.TakeDeliveryCode());
        Assert.Equal(VerificationDecision.RateLimited, slow.Guard.TryAcquire(Request("other@example.org")).Decision);
        f.Now = Start.AddMinutes(5);
        Assert.Equal(ChallengeVerificationStatus.Expired,
            slow.Challenges.TryVerify(Pending, Scope, Recipient, id, code));
        Assert.True(slow.Guard.TryAcquire(Request("other@example.org")).CanSend);
        Assert.Equal((true, true), fast.PruneExpired());
    }

    [Fact]
    public void DatabaseRegressionCannotAcceptLiveCodeOrMutateState()
    {
        var f = new Fixture();
        f.Now = Start.AddHours(1);
        var worker = f.Worker();
        var (id, code) = Issue(worker);
        var previous = f.Store.Read(Deployment, 2);
        f.Now = Start;
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable,
            worker.Challenges.TryVerify(Pending, Scope, Recipient, id, code));
        Assert.Equal(previous, f.Store.Read(Deployment, 2));
        Assert.Equal((false, false), worker.PruneExpired());
        f.Now = Start.AddHours(1).AddMinutes(5);
        Assert.Equal(ChallengeVerificationStatus.Expired,
            worker.Challenges.TryVerify(Pending, Scope, Recipient, id, code));
    }

    private static VerificationGuardOptions Policy(VerificationDimension dimension, int limit)
    {
        var options = new VerificationGuardOptions
        {
            RecipientQuota = new(100, TimeSpan.FromMinutes(15)),
            IpQuota = new(100, TimeSpan.FromMinutes(5)),
            SessionQuota = new(100, TimeSpan.FromMinutes(5)),
            ScopeQuota = new(100, TimeSpan.FromMinutes(1)),
            ApplicationQuota = new(100, TimeSpan.FromMinutes(1)),
            SustainedApplicationQuota = new(8_000, TimeSpan.FromDays(1))
        };
        switch (dimension)
        {
            case VerificationDimension.Recipient: options.RecipientQuota = new(limit, options.RecipientQuota.Window); break;
            case VerificationDimension.SourceIp: options.IpQuota = new(limit, options.IpQuota.Window); break;
            case VerificationDimension.Session: options.SessionQuota = new(limit, options.SessionQuota.Window); break;
            case VerificationDimension.Scope: options.ScopeQuota = new(limit, options.ScopeQuota.Window); break;
            case VerificationDimension.Application: options.ApplicationQuota = new(limit, options.ApplicationQuota.Window); break;
            case VerificationDimension.SustainedScope: options.SustainedScopeQuota = new(limit, options.SustainedScopeQuota.Window); break;
            case VerificationDimension.SustainedApplication: options.SustainedApplicationQuota = new(limit, options.SustainedApplicationQuota.Window); break;
            case VerificationDimension.EmailFamily:
                options.EmailFamilies = new[] { new VerificationEmailFamily("example.org", "member", new(limit, TimeSpan.FromMinutes(2))) }; break;
            default: throw new ArgumentOutOfRangeException(nameof(dimension));
        }
        return options;
    }

    [Theory]
    [InlineData(VerificationDimension.Recipient)]
    [InlineData(VerificationDimension.SourceIp)]
    [InlineData(VerificationDimension.Session)]
    [InlineData(VerificationDimension.Scope)]
    [InlineData(VerificationDimension.Application)]
    [InlineData(VerificationDimension.SustainedApplication)]
    [InlineData(VerificationDimension.SustainedScope)]
    [InlineData(VerificationDimension.EmailFamily)]
    public void QuotaCountMigrationPreservesHistoryAndFencesStaleWorkers(VerificationDimension dimension)
    {
        var f = new Fixture();
        var oldPolicy = Policy(dimension, 2);
        var newPolicy = Policy(dimension, 3);
        var old = f.Worker(guardOptions: oldPolicy);
        var next = f.Worker(guardOptions: newPolicy);
        Assert.True(old.Guard.TryAcquire(Request()).CanSend);
        Assert.True(old.Guard.TryAcquire(Request()).CanSend);
        Assert.Equal(dimension, old.Guard.TryAcquire(Request()).Dimension);
        var before = f.Store.Read(Deployment, 1);
        Assert.Equal(VerificationDecision.StoreUnavailable, next.Guard.TryAcquire(Request()).Decision);
        Assert.Equal(before, f.Store.Read(Deployment, 1));
        Assert.True(next.TryUpdateGuardLimits(oldPolicy));
        Assert.True(next.TryUpdateGuardLimits(oldPolicy)); // retry after uncertain acknowledgement
        var migrated = f.Store.Read(Deployment, 1);
        Assert.Equal(VerificationDecision.StoreUnavailable, old.Guard.TryAcquire(Request()).Decision);
        Assert.Equal(migrated, f.Store.Read(Deployment, 1));
        Assert.True(next.Guard.TryAcquire(Request()).CanSend);
        Assert.Equal(dimension, next.Guard.TryAcquire(Request()).Dimension);
    }

    [Fact]
    public void ReducedQuotaWaitsForEnoughLiveEventsToExpire()
    {
        var f = new Fixture();
        var oldPolicy = Policy(VerificationDimension.Application, 3);
        var newPolicy = Policy(VerificationDimension.Application, 1);
        var old = f.Worker(guardOptions: oldPolicy);
        for (int i = 0; i < 3; i++)
        {
            f.Now = Start.AddSeconds(i * 10);
            Assert.True(old.Guard.TryAcquire(Request()).CanSend);
        }
        var next = f.Worker(guardOptions: newPolicy);
        Assert.True(next.TryUpdateGuardLimits(oldPolicy));
        var blocked = next.Guard.TryAcquire(Request());
        Assert.Equal(VerificationDimension.Application, blocked.Dimension);
        Assert.Equal(TimeSpan.FromMinutes(1), blocked.RetryAfter);
        f.Now = Start.AddSeconds(79);
        Assert.Equal(VerificationDecision.RateLimited, next.Guard.TryAcquire(Request()).Decision);
        f.Now = Start.AddSeconds(80);
        Assert.True(next.Guard.TryAcquire(Request()).CanSend);
    }

    [Fact]
    public void BounceEventsFromOldPermitsUseMigratedLimitWithoutLosingHistoryOrPausingOthers()
    {
        var f = new Fixture();
        var oldPolicy = Policy(VerificationDimension.Application, 100);
        oldPolicy.InvalidRecipientSourceQuota = new(1, TimeSpan.FromMinutes(15));
        var newPolicy = Policy(VerificationDimension.Application, 100);
        newPolicy.InvalidRecipientSourceQuota = new(3, TimeSpan.FromMinutes(15));
        var old = f.Worker(guardOptions: oldPolicy);
        var ids = Enumerable.Range(0, 4).Select(i => Assert.IsType<Guid>(
            old.Guard.TryAcquire(Request($"bounce{i}@example.org")).PermitId)).ToArray();
        for (int i = 0; i < 2; i++)
            Assert.Equal(VerificationFeedbackStatus.Recorded, old.Guard.RecordDelivery(ids[i], $"bounce{i}@example.org", Scope,
                VerificationDeliveryOutcome.PermanentRecipientNotFound));
        var next = f.Worker(guardOptions: newPolicy);
        Assert.True(next.TryUpdateGuardLimits(oldPolicy));
        Assert.True(next.Guard.TryAcquire(Request("fresh@example.org")).CanSend);
        Assert.Equal(VerificationFeedbackStatus.Recorded, next.Guard.RecordDelivery(ids[2], "bounce2@example.org", Scope,
            VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDecision.SourceCoolingDown, next.Guard.TryAcquire(Request("blocked@example.org")).Decision);
        Assert.Equal(VerificationFeedbackStatus.StoreUnavailable,
            old.Guard.RecordDelivery(ids[3], "bounce3@example.org", Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.Recorded, next.Guard.RecordDelivery(ids[3], "bounce3@example.org", Scope,
            VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.True(next.Guard.TryAcquire(new VerificationRequest("legitimate@example.org",
            IPAddress.Parse("192.0.2.99"), "other-session", Scope)).CanSend);
    }

    [Fact]
    public void MigrationRejectsChangedWindowsAndGroupingAndCannotInitializeBlankRow()
    {
        var f = new Fixture();
        var previous = Policy(VerificationDimension.Application, 2);
        var next = Policy(VerificationDimension.Application, 3);
        Assert.False(f.Worker(guardOptions: next).TryUpdateGuardLimits(previous));
        Assert.True(f.Worker(guardOptions: previous).Guard.TryAcquire(Request()).CanSend);
        var unchanged = f.Store.Read(Deployment, 1);
        next.ApplicationQuota = new(3, TimeSpan.FromMinutes(2));
        Assert.Throws<ArgumentException>(() => f.Worker(guardOptions: next).TryUpdateGuardLimits(previous));
        next.ApplicationQuota = new(3, TimeSpan.FromMinutes(1));
        next.Ipv6PrefixLength = 56;
        Assert.Throws<ArgumentException>(() => f.Worker(guardOptions: next).TryUpdateGuardLimits(previous));
        Assert.Equal(unchanged, f.Store.Read(Deployment, 1));
    }

    [Fact]
    public void FailedMigrationDoesNotCommitNewPolicyOrEraseCounters()
    {
        var f = new Fixture();
        var oldPolicy = Policy(VerificationDimension.Application, 1);
        var newPolicy = Policy(VerificationDimension.Application, 2);
        var old = f.Worker(guardOptions: oldPolicy);
        var next = f.Worker(guardOptions: newPolicy);
        Assert.True(old.Guard.TryAcquire(Request()).CanSend);
        var original = f.Store.Read(Deployment, 1);
        f.Store.FailCommitKind = 1;
        Assert.False(next.TryUpdateGuardLimits(oldPolicy));
        Assert.Equal(original, f.Store.Read(Deployment, 1));
        f.Store.FailCommitKind = null;
        Assert.Equal(VerificationDecision.RateLimited, old.Guard.TryAcquire(Request()).Decision);
        Assert.True(next.TryUpdateGuardLimits(oldPolicy));
        Assert.True(next.Guard.TryAcquire(Request()).CanSend);
        Assert.Equal(VerificationDecision.RateLimited, next.Guard.TryAcquire(Request()).Decision);
    }

    [Fact]
    public void ChallengeDefaultsMigrationRetainsExistingFlowPolicyAndFencesStaleWorkers()
    {
        var f = new Fixture();
        var oldOptions = new ChallengeOptions { MaximumFailedAttempts = 2, MaximumIssues = 2 };
        var newOptions = new ChallengeOptions { CodeLifetime = TimeSpan.FromMinutes(1), MaximumFailedAttempts = 1, MaximumIssues = 1 };
        var old = f.Worker(options: oldOptions);
        var next = f.Worker(options: newOptions);
        var first = Issue(old);
        Assert.Equal(ChallengeVerificationStatus.Invalid, old.Challenges.TryVerify(Pending, Scope, Recipient, first.Id, Wrong(first.Code)));
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable, next.Challenges.TryVerify(Pending, Scope, Recipient, first.Id, first.Code));
        Assert.True(next.TryUpdateChallengePolicy(oldOptions));
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable, old.Challenges.TryVerify(Pending, Scope, Recipient, first.Id, first.Code));
        f.Now = Start.AddMinutes(1);
        var replacement = next.Challenges.TryIssue(Pending, Request());
        Assert.Equal(ChallengeIssueStatus.Issued, replacement.Status);
        Assert.Equal(Start.AddMinutes(6), replacement.ExpiresAt);
        var id = Assert.IsType<Guid>(replacement.ChallengeId);
        var code = Assert.IsType<string>(replacement.TakeDeliveryCode());
        Assert.Equal(ChallengeIssueStatus.IssueLimit, next.Challenges.TryIssue(Pending, Request()).Status);
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted, next.Challenges.TryVerify(Pending, Scope, Recipient, id, Wrong(code)));
        var fresh = next.Challenges.TryIssue("new-pending", Request("new@example.org"));
        Assert.Equal(ChallengeIssueStatus.Issued, fresh.Status);
        Assert.Equal(Start.AddMinutes(2), fresh.ExpiresAt);
        Assert.Equal(ChallengeIssueStatus.IssueLimit, next.Challenges.TryIssue("new-pending", Request("new@example.org")).Status);
    }

    [Fact]
    public void AuthenticatedLegacyRowCannotBeAdoptedOrSilentlyReset()
    {
        var f = new Fixture();
        var legacy = new AuthenticatedSnapshot(Deployment, 1, f.GuardKey)
            .Write(1, (format, writer) => writer.Write(format));
        f.Store.Replace(Deployment, 1, legacy);
        var worker = f.Worker();
        Assert.Equal(VerificationDecision.StoreUnavailable, worker.Guard.TryAcquire(Request()).Decision);
        Assert.False(worker.TryUpdateGuardLimits(f.GuardOptions));
        Assert.Equal(legacy, f.Store.Read(Deployment, 1));
    }

    [Fact]
    public void ConfiguredCapacityAndSustainedBudgetPersistAcrossWorkers()
    {
        var f = new Fixture();
        f.GuardOptions.SustainedApplicationQuota = new VerificationQuota(2, TimeSpan.FromDays(1));
        f.GuardOptions.PermitFeedbackLifetime = TimeSpan.FromHours(24);
        f.GuardOptions.StoreCapacity = new VerificationStoreCapacity(maxPermits: 2, maxSuppressions: 4);
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        Assert.True(f.Worker().Guard.TryAcquire(Request("two@example.org")).CanSend);
        Assert.Equal(VerificationDimension.SustainedApplication, f.Worker().Guard.TryAcquire(Request("three@example.org")).Dimension);
        f.Now = Start.AddDays(1);
        Assert.True(f.Worker().Guard.TryAcquire(Request("three@example.org")).CanSend);
        f.GuardOptions.StoreCapacity = new VerificationStoreCapacity(maxPermits: 3, maxSuppressions: 4);
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker().Guard.TryAcquire(Request()).Decision);
    }

    [Fact]
    public void SqlRejectsCapacityBeyondSnapshotBudget()
    {
        var f = new Fixture();
        f.GuardOptions.StoreCapacity = new VerificationStoreCapacity(maxPermits: 1_000_000);
        Assert.Throws<ArgumentException>(() => f.Worker());
    }

    [Fact]
    public void QuotasPersistAcrossRecreatedServicesAndExpireAtBoundary()
    {
        var f = new Fixture();
        f.GuardOptions.IpQuota = new VerificationQuota(2, TimeSpan.FromMinutes(5));
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        Assert.True(f.Worker().Guard.TryAcquire(Request("other@example.org")).CanSend);
        var denied = f.Worker().Guard.TryAcquire(Request("third@example.org"));
        Assert.Equal(VerificationDecision.RateLimited, denied.Decision);
        Assert.Equal(VerificationDimension.SourceIp, denied.Dimension);
        f.Now = Start.AddMinutes(5);
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
    }

    [Fact]
    public void SmallDatabaseClockRegressionKeepsQuotaAndDoesNotResurrectExpiredCode()
    {
        var f = new Fixture();
        var diagnostics = new List<StorageDiagnostic>();
        f.GuardOptions.IpQuota = new VerificationQuota(1, TimeSpan.FromMinutes(5));
        f.GuardOptions.OnStorageFailure = diagnostics.Add;
        var options = new ChallengeOptions { OnStorageFailure = diagnostics.Add };
        var worker = f.Worker(options: options);
        var issued = Issue(worker);
        f.Now = Start.AddSeconds(-1);
        Assert.Equal(VerificationDecision.RateLimited, worker.Guard.TryAcquire(Request()).Decision);
        Assert.Empty(diagnostics);
        var priorGuard = f.Store.Read(Deployment, 1);
        var priorChallenge = f.Store.Read(Deployment, 2);
        f.Now = Start.AddSeconds(-2);
        Assert.Equal(VerificationDecision.StoreUnavailable, worker.Guard.TryAcquire(Request()).Decision);
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable,
            worker.Challenges.TryVerify(Pending, Scope, Recipient, issued.Id, issued.Code));
        Assert.Equal(priorGuard, f.Store.Read(Deployment, 1));
        Assert.Equal(priorChallenge, f.Store.Read(Deployment, 2));
        Assert.Equal(2, diagnostics.Count);
        Assert.All(diagnostics, d => Assert.Equal(StorageFailureKind.DatabaseClockRegression, d.Kind));
        f.Now = Start.AddMinutes(5);
        Assert.Equal(ChallengeVerificationStatus.Expired,
            worker.Challenges.TryVerify(Pending, Scope, Recipient, issued.Id, issued.Code));
        f.Now = f.Now.AddMilliseconds(-500);
        Assert.NotEqual(ChallengeVerificationStatus.Verified,
            worker.Challenges.TryVerify(Pending, Scope, Recipient, issued.Id, issued.Code));
    }

    [Fact]
    public void SnapshotAuthenticationRotationPreservesLiveQuotasSuppressionAndChallenge()
    {
        var f = new Fixture();
        f.GuardOptions.IpQuota = new VerificationQuota(2, TimeSpan.FromMinutes(5));
        var legacy = f.Worker();
        var bounce = Assert.IsType<Guid>(legacy.Guard.TryAcquire(Request("bounce@example.org")).PermitId);
        var issued = Issue(legacy);
        Assert.Equal(VerificationFeedbackStatus.Recorded,
            legacy.Guard.RecordDelivery(bounce, "bounce@example.org", Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        byte[] first = RandomNumberGenerator.GetBytes(32), second = RandomNumberGenerator.GetBytes(32);
        var adopt = f.Worker(authentication: new SqlSnapshotAuthenticationKeys(first, allowLegacyIdentityKeys: true));
        f.Store.FailCommitKind = 2;
        Assert.Equal((true, false), adopt.TryReauthenticateSnapshots());
        Assert.Equal(VerificationDecision.StoreUnavailable, legacy.Guard.TryAcquire(Request()).Decision);
        f.Store.FailCommitKind = null;
        var firstOnly = f.Worker(authentication: new SqlSnapshotAuthenticationKeys(first));
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable,
            firstOnly.Challenges.TryVerify(Pending, Scope, Recipient, issued.Id, issued.Code));
        Assert.Equal((true, true), adopt.TryReauthenticateSnapshots());
        // Rotate a truly independent authentication key, without the legacy fallback.
        var rotate = f.Worker(authentication: new SqlSnapshotAuthenticationKeys(second, previousKey: first));
        Assert.Equal((true, true), rotate.TryReauthenticateSnapshots());
        Assert.Equal(VerificationDecision.StoreUnavailable, firstOnly.Guard.TryAcquire(Request()).Decision);
        var current = f.Worker(authentication: new SqlSnapshotAuthenticationKeys(second));
        Assert.Equal(VerificationDecision.RecipientSuppressed, current.Guard.TryAcquire(Request("bounce@example.org")).Decision);
        Assert.Equal(VerificationDecision.RateLimited, current.Guard.TryAcquire(Request("another@example.org")).Decision);
        Assert.Equal(VerificationFeedbackStatus.Duplicate,
            current.Guard.RecordDelivery(bounce, "bounce@example.org", Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(ChallengeVerificationStatus.Verified,
            current.Challenges.TryVerify(Pending, Scope, Recipient, issued.Id, issued.Code));
        Assert.NotEqual(ChallengeVerificationStatus.Verified,
            current.Challenges.TryVerify(Pending, Scope, Recipient, issued.Id, issued.Code));
    }

    [Fact]
    public void SnapshotReauthenticationRejectsBlankRowsAndWrongKeyWithoutMutation()
    {
        var f = new Fixture();
        byte[] first = RandomNumberGenerator.GetBytes(32), second = RandomNumberGenerator.GetBytes(32);
        var rotation = f.Worker(authentication: new SqlSnapshotAuthenticationKeys(second, previousKey: first));
        Assert.Equal((false, false), rotation.TryReauthenticateSnapshots());
        Assert.Empty(f.Store.Read(Deployment, 1));
        Assert.Empty(f.Store.Read(Deployment, 2));
        var legacy = f.Worker();
        Issue(legacy);
        var guard = f.Store.Read(Deployment, 1);
        var challenge = f.Store.Read(Deployment, 2);
        Assert.Equal((false, false), rotation.TryReauthenticateSnapshots());
        Assert.Equal(guard, f.Store.Read(Deployment, 1));
        Assert.Equal(challenge, f.Store.Read(Deployment, 2));
        Assert.Throws<ArgumentException>(() => f.Worker(authentication: new SqlSnapshotAuthenticationKeys(f.GuardKey)));
        Assert.Throws<ArgumentException>(() => new SqlSnapshotAuthenticationKeys(first, previousKey: first));
        Assert.Throws<ArgumentException>(() => new SqlSnapshotAuthenticationKeys(second, previousKey: first, allowLegacyIdentityKeys: true));
    }

    [Fact]
    public void GuardBackwardsClockDoesNotResetQuota()
    {
        var f = new Fixture();
        f.GuardOptions.IpQuota = new VerificationQuota(1, TimeSpan.FromMinutes(5));
        f.Now = Start.AddMinutes(1);
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        f.Now = Start;
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker().Guard.TryAcquire(Request()).Decision);
        f.Now = Start.AddMinutes(6);
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
    }

    [Fact]
    public void OutstandingPermitBounceAndReplayPersistAcrossWorkers()
    {
        var f = new Fixture();
        var permit = Assert.IsType<Guid>(f.Worker().Guard.TryAcquire(Request()).PermitId);
        Assert.Equal(VerificationFeedbackStatus.MismatchedRecipient,
            f.Worker().Guard.RecordDelivery(permit, "wrong@example.org", Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.Recorded,
            f.Worker().Guard.RecordDelivery(permit, Recipient, Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.Duplicate,
            f.Worker().Guard.RecordDelivery(permit, Recipient, Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDecision.RecipientSuppressed, f.Worker().Guard.TryAcquire(Request()).Decision);
        var other = Assert.IsType<Guid>(f.Worker().Guard.TryAcquire(Request("other@example.org")).PermitId);
        Assert.Equal(VerificationFeedbackStatus.Recorded,
            f.Worker().Guard.RecordDelivery(other, "other@example.org", Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDecision.SourceCoolingDown,
            f.Worker().Guard.TryAcquire(Request("third@example.org")).Decision);
        f.Now = Start.AddHours(24);
        Assert.Equal(VerificationFeedbackStatus.Duplicate,
            f.Worker().Guard.RecordDelivery(permit, Recipient, Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        f.Now = Start.AddHours(48);
        Assert.Equal(VerificationFeedbackStatus.UnknownPermit,
            f.Worker().Guard.RecordDelivery(permit, Recipient, Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
    }

    [Fact]
    public async Task ConcurrentWorkersShareGlobalPermitBudget()
    {
        var f = new Fixture();
        f.GuardOptions.ApplicationQuota = new VerificationQuota(3, TimeSpan.FromMinutes(1));
        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(i => Task.Run(() =>
            f.Worker().Guard.TryAcquire(Request($"signup{i}@example.org", "tenant-" + i)))));
        Assert.Equal(3, results.Count(x => x.CanSend));
        Assert.All(results.Where(x => !x.CanSend), x => Assert.Equal(VerificationDecision.RateLimited, x.Decision));
    }

    [Fact]
    public void ChallengeCanBeVerifiedAfterServiceRecreationAndReplayIsRejected()
    {
        var f = new Fixture();
        var (id, code) = Issue(f.Worker());
        Assert.Equal(ChallengeVerificationStatus.Verified,
            f.Worker().Challenges.TryVerify(Pending, Scope, Recipient, id, code));
        Assert.Equal(ChallengeVerificationStatus.AlreadyVerified,
            f.Worker().Challenges.TryVerify(Pending, Scope, Recipient, id, code));
        Assert.Equal(ChallengeIssueStatus.AlreadyVerified, f.Worker().Challenges.TryIssue(Pending, Request()).Status);
    }

    [Fact]
    public async Task ConcurrentRedemptionsHaveOneWinner()
    {
        var f = new Fixture();
        var (id, code) = Issue(f.Worker());
        var results = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() =>
            f.Worker().Challenges.TryVerify(Pending, Scope, Recipient, id, code))));
        Assert.Single(results, x => x == ChallengeVerificationStatus.Verified);
        Assert.Equal(15, results.Count(x => x == ChallengeVerificationStatus.AlreadyVerified));
    }

    [Fact]
    public void ChallengeResendAndAttemptBudgetsSurviveRestarts()
    {
        var f = new Fixture();
        var options = new ChallengeOptions { MaximumFailedAttempts = 2, MaximumIssues = 2 };
        var first = Issue(f.Worker(options: options));
        Assert.Equal(ChallengeVerificationStatus.Invalid,
            f.Worker(options: options).Challenges.TryVerify(Pending, Scope, Recipient, first.Id, Wrong(first.Code)));
        var second = Issue(f.Worker(options: options));
        Assert.Equal(ChallengeIssueStatus.IssueLimit, f.Worker(options: options).Challenges.TryIssue(Pending, Request()).Status);
        Assert.Equal(ChallengeVerificationStatus.Invalid,
            f.Worker(options: options).Challenges.TryVerify(Pending, Scope, Recipient, first.Id, first.Code));
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted,
            f.Worker(options: options).Challenges.TryVerify(Pending, Scope, Recipient, second.Id, Wrong(second.Code)));
        Assert.Equal(ChallengeIssueStatus.AttemptsExhausted, f.Worker(options: options).Challenges.TryIssue(Pending, Request()).Status);
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted,
            f.Worker(options: options).Challenges.TryVerify(Pending, Scope, Recipient, second.Id, second.Code));
    }

    [Fact]
    public void ExpirationAndBackwardClockAreRetainedInSnapshot()
    {
        var f = new Fixture();
        var issued = Issue(f.Worker());
        f.Now = Start.AddMinutes(5);
        Assert.Equal(ChallengeVerificationStatus.Expired,
            f.Worker().Challenges.TryVerify(Pending, Scope, Recipient, issued.Id, issued.Code));
        f.Now = Start.AddMinutes(1);
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable,
            f.Worker().Challenges.TryVerify(Pending, Scope, Recipient, issued.Id, issued.Code));
    }

    [Fact]
    public void WrongGuardKeyDoesNotResetState()
    {
        var f = new Fixture();
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        var prior = f.Store.Read(Deployment, 1);
        Assert.Equal(VerificationDecision.StoreUnavailable,
            f.Worker(guardKey: RandomNumberGenerator.GetBytes(32)).Guard.TryAcquire(Request()).Decision);
        Assert.Equal(prior, f.Store.Read(Deployment, 1));
    }

    [Fact]
    public void WrongChallengeKeyDoesNotResetOrConsumeExistingCode()
    {
        var f = new Fixture();
        var (id, code) = Issue(f.Worker());
        var prior = f.Store.Read(Deployment, 2);
        var wrongKeyWorker = f.Worker(challengeKey: RandomNumberGenerator.GetBytes(32));
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable,
            wrongKeyWorker.Challenges.TryVerify(Pending, Scope, Recipient, id, code));
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, wrongKeyWorker.Challenges.TryIssue(Pending, Request()).Status);
        Assert.Equal(prior, f.Store.Read(Deployment, 2));
        Assert.Equal(ChallengeVerificationStatus.Verified,
            f.Worker().Challenges.TryVerify(Pending, Scope, Recipient, id, code));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(-1)]
    public void CorruptedSnapshotsFailClosedWithoutReset(int position)
    {
        var f = new Fixture();
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        var corrupted = f.Store.Read(Deployment, 1);
        corrupted[position < 0 ? corrupted.Length - 1 : position] ^= 0x20;
        f.Store.Replace(Deployment, 1, corrupted);
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker().Guard.TryAcquire(Request()).Decision);
        Assert.Equal(corrupted, f.Store.Read(Deployment, 1));
    }

    [Fact]
    public void TransplantedSnapshotIsRejectedAcrossDeploymentsAndStateKinds()
    {
        var f = new Fixture();
        Issue(f.Worker());
        f.Store.Provision("other");
        f.Store.Replace("other", 1, f.Store.Read(Deployment, 1));
        Assert.Equal(VerificationDecision.StoreUnavailable,
            f.Worker("other").Guard.TryAcquire(Request()).Decision);
        f.Store.Replace(Deployment, 2, f.Store.Read(Deployment, 1));
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, f.Worker().Challenges.TryIssue(Pending, Request()).Status);
    }

    [Fact]
    public void IndependentlyProvisionedDeploymentIsIsolated()
    {
        var f = new Fixture();
        f.GuardOptions.IpQuota = new VerificationQuota(1, TimeSpan.FromMinutes(5));
        f.Store.Provision("other");
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        Assert.Equal(VerificationDecision.RateLimited, f.Worker().Guard.TryAcquire(Request()).Decision);
        Assert.True(f.Worker("other").Guard.TryAcquire(Request()).CanSend);
    }

    [Fact]
    public void MissingRowsAndDatabaseFailureCannotAuthorizeSendOrIssue()
    {
        var f = new Fixture();
        Assert.Equal(VerificationDecision.StoreUnavailable, f.Worker("missing").Guard.TryAcquire(Request()).Decision);
        f.Store.UnavailableKind = 1;
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, f.Worker().Challenges.TryIssue(Pending, Request()).Status);
        f.Store.UnavailableKind = 2;
        var denied = f.Worker().Challenges.TryIssue(Pending, Request());
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, denied.Status);
        Assert.Null(denied.TakeDeliveryCode());
        Assert.Empty(f.Store.Read(Deployment, 1)); // unavailable during preflight: no guard admission attempted.
    }

    [Fact]
    public void KnownDeniedResendAcrossWorkersDoesNotConsumeSharedGuardBudget()
    {
        var f = new Fixture();
        f.GuardOptions.IpQuota = new VerificationQuota(2, TimeSpan.FromMinutes(5));
        var options = new ChallengeOptions { MaximumIssues = 1 };
        var first = Issue(f.Worker(options: options));
        for (int i = 0; i < 10; i++)
            Assert.Equal(ChallengeIssueStatus.IssueLimit, f.Worker(options: options).Challenges.TryIssue(Pending, Request()).Status);
        var worker = f.Worker(options: options);
        Assert.Equal(ChallengeVerificationStatus.Verified, worker.Challenges.TryVerify(Pending, Scope, Recipient, first.Id, first.Code));
        Assert.Equal(ChallengeIssueStatus.AlreadyVerified, worker.Challenges.TryIssue(Pending, Request()).Status);
        Assert.Equal(ChallengeIssueStatus.Issued, worker.Challenges.TryIssue("second", Request("second@example.org")).Status);
        Assert.Equal(ChallengeIssueStatus.AdmissionDenied, worker.Challenges.TryIssue("third", Request("third@example.org")).Status);
    }

    [Fact]
    public void FailedGuardCommitDoesNotReturnPermitOrPersistQuota()
    {
        var f = new Fixture();
        f.GuardOptions.IpQuota = new VerificationQuota(1, TimeSpan.FromMinutes(5));
        f.Store.FailCommitKind = 1;
        var result = f.Worker().Guard.TryAcquire(Request());
        Assert.Equal(VerificationDecision.StoreUnavailable, result.Decision);
        Assert.Null(result.PermitId);
        Assert.Empty(f.Store.Read(Deployment, 1));
        f.Store.FailCommitKind = null;
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        Assert.Equal(VerificationDecision.RateLimited, f.Worker().Guard.TryAcquire(Request()).Decision);
    }

    [Fact]
    public void FailedChallengeCommitDoesNotReturnCodeOrAuthorizeActivation()
    {
        var f = new Fixture();
        f.Store.FailCommitKind = 2;
        var issued = f.Worker().Challenges.TryIssue(Pending, Request());
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, issued.Status);
        Assert.Null(issued.TakeDeliveryCode());
        f.Store.FailCommitKind = null;
        var (id, code) = Issue(f.Worker());
        f.Store.FailCommitKind = 2;
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable,
            f.Worker().Challenges.TryVerify(Pending, Scope, Recipient, id, code));
        f.Store.FailCommitKind = null;
        Assert.Equal(ChallengeVerificationStatus.Verified,
            f.Worker().Challenges.TryVerify(Pending, Scope, Recipient, id, code));
    }

    [Fact]
    public void SnapshotDoesNotContainRawContactSessionOrPendingIdentifier()
    {
        var f = new Fixture();
        Issue(f.Worker());
        foreach (byte kind in new byte[] { 1, 2 })
        {
            var serialized = Encoding.UTF8.GetString(f.Store.Read(Deployment, kind));
            Assert.DoesNotContain(Recipient, serialized, StringComparison.Ordinal);
            Assert.DoesNotContain(Source.ToString(), serialized, StringComparison.Ordinal);
            Assert.DoesNotContain("server-session", serialized, StringComparison.Ordinal);
            Assert.DoesNotContain(Pending, serialized, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void MaintenancePrunesExpiredStateWithoutTraffic()
    {
        var f = new Fixture();
        var (id, code) = Issue(f.Worker());
        var guardLength = f.Store.Read(Deployment, 1).Length;
        var challengeLength = f.Store.Read(Deployment, 2).Length;
        f.Now = Start.AddHours(24);
        Assert.Equal((true, true), f.Worker().PruneExpired());
        Assert.True(f.Store.Read(Deployment, 1).Length < guardLength);
        Assert.True(f.Store.Read(Deployment, 2).Length < challengeLength);
        Assert.Equal(ChallengeVerificationStatus.Invalid,
            f.Worker().Challenges.TryVerify(Pending, Scope, Recipient, id, code));
    }

    [Fact]
    public void MaintenanceReportsPartialFailureAndDoesNotResetUnavailableRow()
    {
        var f = new Fixture();
        Issue(f.Worker());
        var before = f.Store.Read(Deployment, 1);
        f.Store.UnavailableKind = 1;
        Assert.Equal((false, true), f.Worker().PruneExpired());
        Assert.Equal(before, f.Store.Read(Deployment, 1));
    }

    [Theory]
    [InlineData("")]
    [InlineData("bad deployment")]
    [InlineData("bad;name")]
    public void InvalidDeploymentNameRejected(string deployment)
    {
        var f = new Fixture();
        Assert.Throws<ArgumentException>(() => f.Worker(deployment));
    }

    [Fact]
    public void WeakOrIdenticalKeysRejectedBeforeStorageAccess()
    {
        var f = new Fixture();
        Assert.Throws<ArgumentException>(() => f.Worker(guardKey: new byte[16]));
        Assert.Throws<ArgumentException>(() => f.Worker(challengeKey: f.GuardKey));
        Assert.Empty(f.Store.Read(Deployment, 1));
    }

    [Fact]
    public void RealAdapterConnectionFactoryFailureIsReportedWithoutIssuingPermit()
    {
        var f = new Fixture();
        var services = new SqlServerVerificationServices(
            () => throw new InvalidOperationException("Synthetic connection failure"), Deployment,
            f.GuardKey, f.ChallengeKey);
        Assert.Equal(VerificationDecision.StoreUnavailable, services.Guard.TryAcquire(Request()).Decision);
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, services.Challenges.TryIssue(Pending, Request()).Status);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    public void InvalidCommandTimeoutRejected(int seconds)
    {
        var f = new Fixture();
        Assert.Throws<ArgumentOutOfRangeException>(() => new SqlServerVerificationServices(
            () => throw new InvalidOperationException(), Deployment, f.GuardKey, f.ChallengeKey,
            commandTimeoutSeconds: seconds));
    }
}
