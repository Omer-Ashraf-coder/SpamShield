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

        public T Update<T>(string deployment, byte kind, Func<byte[], (T Result, byte[] Payload)> transition)
        {
            lock (_gate)
            {
                if (UnavailableKind == kind || !_data.TryGetValue((deployment, kind), out var old))
                    throw new InvalidDataException("Unavailable row.");
                var (result, payload) = transition(old.ToArray());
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
        internal DateTimeOffset Now = Start;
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
            byte[]? guardKey = null, byte[]? challengeKey = null, ChallengeOptions? options = null) =>
            new(Store, deployment, guardKey ?? GuardKey, challengeKey ?? ChallengeKey,
                GuardOptions, options, () => Now);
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
    public void ConfiguredCapacityAndSustainedBudgetPersistAcrossWorkers()
    {
        var f = new Fixture();
        f.GuardOptions.SustainedApplicationQuota = new VerificationQuota(2, TimeSpan.FromDays(1));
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
    public void GuardBackwardsClockDoesNotResetQuota()
    {
        var f = new Fixture();
        f.GuardOptions.IpQuota = new VerificationQuota(1, TimeSpan.FromMinutes(5));
        f.Now = Start.AddMinutes(1);
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
        f.Now = Start;
        Assert.Equal(VerificationDecision.RateLimited, f.Worker().Guard.TryAcquire(Request()).Decision);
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
        Assert.Equal(VerificationFeedbackStatus.UnknownPermit,
            f.Worker().Guard.RecordDelivery(permit, Recipient, Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.True(f.Worker().Guard.TryAcquire(Request()).CanSend);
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
        Assert.Equal(ChallengeVerificationStatus.Expired,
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
        Assert.NotEmpty(f.Store.Read(Deployment, 1)); // guard admission was consumed, not refunded.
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
