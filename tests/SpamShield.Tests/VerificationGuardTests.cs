using System.Collections.Concurrent;
using System.Net;
using SpamShield.Verification;
using Xunit;

namespace SpamShield.Tests;

public sealed class VerificationGuardTests
{
    private static readonly DateTimeOffset Start = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly IPAddress IpA = IPAddress.Parse("192.0.2.20");
    private static readonly IPAddress IpB = IPAddress.Parse("192.0.2.21");
    // Deterministic fixture only. Real distributed stores require a securely generated, secret key.
    private static readonly byte[] TestKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();

    private static VerificationQuota Quota(int count, int seconds = 60) => new VerificationQuota(count, TimeSpan.FromSeconds(seconds));

    private static VerificationGuardOptions Options() => new VerificationGuardOptions
    {
        RecipientQuota = Quota(100),
        IpQuota = Quota(100),
        SessionQuota = Quota(100),
        ScopeQuota = Quota(100),
        ApplicationQuota = Quota(100),
        InvalidRecipientSourceQuota = Quota(100),
        RecipientSuppressionLifetime = TimeSpan.FromMinutes(2),
        PermitFeedbackLifetime = TimeSpan.FromMinutes(10)
    };

    private static VerificationGuard Guard(VerificationGuardOptions? options = null,
        IVerificationGuardStore? store = null, Func<DateTimeOffset>? clock = null) =>
        new VerificationGuard(options ?? Options(), store, store == null ? null : TestKey, clock ?? (() => Start));

    private static VerificationRequest Request(string email = "member@example.org", IPAddress? ip = null,
        string? session = null, string scope = "tenant-a") =>
        new VerificationRequest(email, ip ?? IpA, session, scope);

    private static Guid Permit(VerificationAdmission result)
    {
        Assert.True(result.CanSend);
        Assert.NotNull(result.PermitId);
        Assert.NotEqual(Guid.Empty, result.PermitId.Value);
        return result.PermitId.Value;
    }

    [Theory]
    [InlineData(VerificationDimension.Scope)]
    [InlineData(VerificationDimension.SustainedScope)]
    [InlineData(VerificationDimension.Application)]
    [InlineData(VerificationDimension.SustainedApplication)]
    public void ReservedCapacitySharesTheHardCounterAndDoesNotConsumeDeniedAttempts(VerificationDimension dimension)
    {
        var options = Options();
        options.ReservedCapacityPercent = 20;
        switch (dimension)
        {
            case VerificationDimension.Scope: options.ScopeQuota = Quota(5); break;
            case VerificationDimension.SustainedScope: options.SustainedScopeQuota = Quota(5); break;
            case VerificationDimension.Application: options.ApplicationQuota = Quota(5); break;
            case VerificationDimension.SustainedApplication: options.SustainedApplicationQuota = Quota(5); break;
        }
        var now = Start;
        var guard = Guard(options, clock: () => now);
        for (int i = 0; i < 4; i++) Assert.True(guard.TryAcquire(Request($"member{i}@example.org")).CanSend);
        for (int i = 0; i < 5; i++)
        {
            var denied = guard.TryAcquire(Request("ordinary@example.org"));
            Assert.Equal(VerificationDecision.RateLimited, denied.Decision);
            Assert.Equal(dimension, denied.Dimension);
            Assert.True(denied.ReservedCapacityReached);
            Assert.Equal(TimeSpan.FromMinutes(1), denied.RetryAfter);
        }
        var trusted = VerificationRequest.ForTrustedContinuation("ordinary@example.org", IpB, scope: "tenant-a");
        Assert.True(guard.TryAcquire(trusted).CanSend);
        var full = guard.TryAcquire(trusted);
        Assert.Equal(dimension, full.Dimension);
        Assert.False(full.ReservedCapacityReached);
        Assert.False(full.CanSend);
        Assert.False(guard.TryAcquire(Request()).ReservedCapacityReached);
        now = Start.AddMinutes(1);
        Assert.True(guard.TryAcquire(Request()).CanSend);
    }

    [Fact]
    public void SharedBudgetObservationsTrackCommittedPermitsAndRollingExpiry()
    {
        var options = Options();
        options.ReservedCapacityPercent = 20;
        options.SustainedScopeQuota = Quota(5);
        options.IpQuota = Quota(2);
        var observations = new List<VerificationBudgetObservation>();
        options.OnBudgetObserved = observations.Add;
        var now = Start;
        var guard = Guard(options, clock: () => now);

        // Mix legitimate traffic and noisy sources. Early source refusals spend neither permits nor shared quota.
        Assert.True(guard.TryAcquire(Request("legitimate@example.org", IpB)).CanSend);
        Assert.True(guard.TryAcquire(Request("noisy1@example.org")).CanSend);
        Assert.True(guard.TryAcquire(Request("noisy2@example.org")).CanSend);
        Assert.Equal(12, observations.Count);
        Assert.Equal(VerificationDimension.SourceIp, guard.TryAcquire(Request("noisy3@example.org")).Dimension);
        Assert.Equal(12, observations.Count);
        Assert.True(guard.TryAcquire(Request("another@example.org", IPAddress.Parse("192.0.2.22"))).CanSend);
        var denied = guard.TryAcquire(Request("ordinary@example.org", IPAddress.Parse("192.0.2.23")));
        Assert.True(denied.ReservedCapacityReached);
        Assert.Equal(17, observations.Count);
        var ordinary = observations.Last();
        Assert.Equal(VerificationDimension.SustainedScope, ordinary.Dimension);
        Assert.Equal("tenant-a", ordinary.Scope);
        Assert.Equal(4, ordinary.UsedPermits);
        Assert.Equal(4, ordinary.OrdinaryLimit);
        Assert.Equal(5, ordinary.HardLimit);
        Assert.Equal(0, ordinary.OrdinaryRemaining);
        Assert.Equal(1, ordinary.HardRemaining);
        Assert.True(ordinary.IsApproachingLimit);
        Assert.Equal(Start, ordinary.ObservedAtUtc);
        Assert.Equal(TimeSpan.FromMinutes(1), ordinary.Window);
        Assert.True(guard.TryAcquire(VerificationRequest.ForTrustedContinuation("approved@example.org", IpB, scope: "tenant-a")).CanSend);
        var hard = observations.Last(o => o.Dimension == VerificationDimension.SustainedScope);
        Assert.Equal(5, hard.UsedPermits);
        Assert.Equal(0, hard.HardRemaining);
        Assert.Equal(0, hard.OrdinaryRemaining);
        Assert.Equal(4, hard.OrdinaryLimit);
        Assert.All(observations.Where(o => o.Dimension == VerificationDimension.Application ||
            o.Dimension == VerificationDimension.SustainedApplication), o => Assert.Null(o.Scope));
        Assert.Equal(VerificationDecision.RateLimited, guard.TryAcquire(
            VerificationRequest.ForTrustedContinuation("approved2@example.org", IPAddress.Parse("192.0.2.24"), scope: "tenant-a")).Decision);
        Assert.Equal(5, observations.Last().UsedPermits);
        now = Start.AddMinutes(1);
        Assert.True(guard.TryAcquire(Request("new@example.org")).CanSend);
        var reset = observations.Last(o => o.Dimension == VerificationDimension.SustainedScope);
        Assert.Equal(1, reset.UsedPermits);
        Assert.Equal(3, reset.OrdinaryRemaining);
        Assert.False(reset.IsApproachingLimit);
        Assert.Equal(now, reset.ObservedAtUtc);
    }

    [Fact]
    public void ObserverExceptionsDoNotInvalidateAlreadyCommittedPermits()
    {
        var options = Options();
        options.RecipientQuota = Quota(1);
        int calls = 0;
        options.OnBudgetObserved = _ => { calls++; throw new InvalidOperationException("Offline telemetry"); };
        var guard = Guard(options);
        Assert.Equal(VerificationDecision.MissingTrustedSource, guard.TryAcquire(new VerificationRequest("member@example.org")).Decision);
        Assert.Equal(0, calls);
        Assert.True(guard.TryAcquire(Request()).CanSend);
        Assert.Equal(4, calls);
        Assert.Equal(VerificationDimension.Recipient, guard.TryAcquire(Request()).Dimension);
        Assert.Equal(4, calls);
    }

    [Fact]
    public void TrustedContinuationCannotBypassRecipientSourceOrSuppression()
    {
        var options = Options();
        options.ReservedCapacityPercent = 20;
        options.IpQuota = Quota(2);
        options.RecipientQuota = Quota(1);
        var guard = Guard(options);
        var original = guard.TryAcquire(Request());
        Assert.True(original.CanSend);
        Assert.Equal(VerificationDimension.Recipient,
            guard.TryAcquire(VerificationRequest.ForTrustedContinuation("member@example.org", IpB, scope: "tenant-a")).Dimension);
        Assert.True(guard.TryAcquire(Request("other@example.org")).CanSend);
        Assert.Equal(VerificationDimension.SourceIp,
            guard.TryAcquire(VerificationRequest.ForTrustedContinuation("third@example.org", IpA, scope: "tenant-a")).Dimension);
        Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(original.PermitId!.Value,
            "member@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDecision.RecipientSuppressed,
            guard.TryAcquire(VerificationRequest.ForTrustedContinuation("member@example.org", IpB, scope: "tenant-a")).Decision);
        Assert.Equal(VerificationDecision.MissingTrustedSource,
            guard.TryAcquire(VerificationRequest.ForTrustedContinuation("member@example.org", scope: "tenant-a")).Decision);
    }

    [Fact]
    public void TrustedUseAlsoCountsAgainstOrdinaryAllowance()
    {
        var options = Options();
        options.ReservedCapacityPercent = 50;
        options.ScopeQuota = Quota(4);
        var guard = Guard(options);
        Assert.True(guard.TryAcquire(VerificationRequest.ForTrustedContinuation("first@example.org", IpA, scope: "tenant-a")).CanSend);
        Assert.True(guard.TryAcquire(Request("second@example.org")).CanSend);
        Assert.True(guard.TryAcquire(Request("third@example.org")).ReservedCapacityReached);
        Assert.True(guard.TryAcquire(Request("third@example.org", scope: "tenant-b")).CanSend);
    }

    [Fact]
    public void ConcurrentOrdinaryAndTrustedAdmissionsRespectSharedHardCap()
    {
        var options = Options();
        options.ReservedCapacityPercent = 20;
        options.ScopeQuota = Quota(10);
        var guard = Guard(options);
        var ordinary = new ConcurrentBag<VerificationAdmission>();
        Parallel.For(0, 30, i => ordinary.Add(guard.TryAcquire(Request($"ordinary{i}@example.org"))));
        Assert.Equal(8, ordinary.Count(a => a.CanSend));
        Assert.Equal(22, ordinary.Count(a => a.ReservedCapacityReached));
        var trusted = new ConcurrentBag<VerificationAdmission>();
        Parallel.For(0, 30, i => trusted.Add(guard.TryAcquire(
            VerificationRequest.ForTrustedContinuation($"trusted{i}@example.org", IpB, scope: "tenant-a"))));
        Assert.Equal(2, trusted.Count(a => a.CanSend));
        Assert.All(trusted.Where(a => !a.CanSend), a => Assert.False(a.ReservedCapacityReached));
    }

    [Fact]
    public void ReservationIsOptInAndCannotBeSilentlyIgnoredByOlderCustomStores()
    {
        var options = Options();
        Assert.Equal(0, options.ReservedCapacityPercent);
        options.ReservedCapacityPercent = 20;
        Assert.Throws<ArgumentException>(() => Guard(options, new CaptureStore()));
        options.ReservedCapacityPercent = 91;
        Assert.Throws<ArgumentOutOfRangeException>(() => Guard(options));
        options.ReservedCapacityPercent = -1;
        Assert.Throws<ArgumentOutOfRangeException>(() => Guard(options));
    }

    [Fact]
    public void ValidRequestGetsUniquePermit()
    {
        var guard = Guard();
        var first = Permit(guard.TryAcquire(Request()));
        var second = Permit(guard.TryAcquire(Request()));
        Assert.NotEqual(first, second);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-an-email")]
    [InlineData("user@example.org\r\nBcc:a@example.org")]
    [InlineData("user@bad..example")]
    public void InvalidRecipientCannotReserve(string value)
    {
        var result = Guard().TryAcquire(Request(value));
        Assert.Equal(VerificationDecision.InvalidRequest, result.Decision);
        Assert.False(result.CanSend);
        Assert.Null(result.PermitId);
    }

    [Fact]
    public void SourceMustBeTrustedAndPresentByDefault()
    {
        var guard = Guard();
        Assert.Equal(VerificationDecision.MissingTrustedSource, guard.TryAcquire(new VerificationRequest("u@example.org")).Decision);
        Assert.Equal(VerificationDecision.MissingTrustedSource, guard.TryAcquire(new VerificationRequest("u@example.org", IPAddress.Any)).Decision);
        Assert.Equal(VerificationDecision.MissingTrustedSource,
            guard.TryAcquire(new VerificationRequest("u@example.org", serverSessionId: "opaque-server-session")).Decision);
        var options = Options();
        options.AllowSessionOnlySource = true;
        Assert.True(Guard(options).TryAcquire(new VerificationRequest("u@example.org", serverSessionId: "opaque-server-session")).CanSend);
    }

    [Fact]
    public void MissingSourceCanBeExplicitlyAllowedButApplicationBudgetStillApplies()
    {
        var options = Options();
        options.RequireTrustedSource = false;
        options.ApplicationQuota = Quota(1);
        var guard = Guard(options);
        Assert.True(guard.TryAcquire(new VerificationRequest("u@example.org")).CanSend);
        var denied = guard.TryAcquire(new VerificationRequest("different@example.org"));
        Assert.Equal(VerificationDimension.Application, denied.Dimension);
        Assert.False(denied.CanSend);
    }

    [Fact]
    public void UntrustedOrInvalidContextDoesNotGrantPermit()
    {
        var guard = Guard();
        Assert.Equal(VerificationDecision.InvalidRequest, guard.TryAcquire(Request(scope: " ")).Decision);
        Assert.Equal(VerificationDecision.InvalidRequest, guard.TryAcquire(Request(session: new string('x', 129))).Decision);
        Assert.Equal(VerificationDecision.InvalidRequest, guard.TryAcquire(Request(session: "injected\r\nvalue")).Decision);
    }

    [Fact]
    public void RecipientBudgetGroupsCaseVariantsWithoutProvingIdentity()
    {
        var options = Options();
        options.RecipientQuota = Quota(1);
        var guard = Guard(options);
        Permit(guard.TryAcquire(Request("Member@EXAMPLE.ORG")));
        var denied = guard.TryAcquire(Request("member@example.org", IpB));
        Assert.Equal(VerificationDecision.RateLimited, denied.Decision);
        Assert.Equal(VerificationDimension.Recipient, denied.Dimension);
        Assert.Equal(TimeSpan.FromMinutes(1), denied.RetryAfter);
    }

    [Fact]
    public void IpBudgetAppliesAcrossRecipientsAndTenants()
    {
        var options = Options();
        options.IpQuota = Quota(2);
        var guard = Guard(options);
        Permit(guard.TryAcquire(Request("u1@example.org", scope: "one")));
        Permit(guard.TryAcquire(Request("u2@example.org", scope: "two")));
        var blocked = guard.TryAcquire(Request("u3@example.org", scope: "three"));
        Assert.Equal(VerificationDimension.SourceIp, blocked.Dimension);
        Assert.False(blocked.CanSend);
        Permit(guard.TryAcquire(Request("u3@example.org", IpB, scope: "three")));
    }

    [Fact]
    public void MappedIpv6AndIpv4ShareAQuota()
    {
        var options = Options(); options.IpQuota = Quota(1);
        var guard = Guard(options);
        Permit(guard.TryAcquire(Request()));
        Assert.Equal(VerificationDimension.SourceIp,
            guard.TryAcquire(Request("different@example.org", IpA.MapToIPv6())).Dimension);
    }

    [Fact]
    public void SessionBudgetSpansNetworkChangesWithinScope()
    {
        var options = Options(); options.SessionQuota = Quota(1);
        var guard = Guard(options);
        Permit(guard.TryAcquire(Request(session: "server-session")));
        Assert.Equal(VerificationDimension.Session, guard.TryAcquire(Request("different@example.org", IpB, "server-session")).Dimension);
        Permit(guard.TryAcquire(Request("different@example.org", IpB, "different-session")));
        Permit(guard.TryAcquire(Request("different@example.org", IpB, "server-session", "other-tenant")));
    }

    [Fact]
    public void ScopeAndApplicationBudgetsCoverChangingSources()
    {
        var options = Options();
        options.ScopeQuota = Quota(1);
        options.ApplicationQuota = Quota(2);
        var guard = Guard(options);
        Permit(guard.TryAcquire(Request(scope: "one")));
        Assert.Equal(VerificationDimension.Scope, guard.TryAcquire(Request("different@example.org", IpB, scope: "one")).Dimension);
        Permit(guard.TryAcquire(Request("different@example.org", IpB, scope: "two")));
        Assert.Equal(VerificationDimension.Application, guard.TryAcquire(Request("different@example.org", scope: "three")).Dimension);
    }

    [Fact]
    public void PrivateFamilyBudgetCatchesDifferentRecipientsWithoutBlockingUnrelatedOnes()
    {
        var options = Options();
        options.EmailFamilies = new[] { new VerificationEmailFamily("example.org", "sample", Quota(2)) };
        var guard = Guard(options);
        Permit(guard.TryAcquire(Request("sample01@example.org")));
        Permit(guard.TryAcquire(Request("SAMPLE02@example.org", IpB)));
        var denied = guard.TryAcquire(Request("sample03@example.org", IPAddress.Parse("192.0.2.22")));
        Assert.Equal(VerificationDimension.EmailFamily, denied.Dimension);
        Permit(guard.TryAcquire(Request("regular@example.org", IpB)));
        Permit(guard.TryAcquire(Request("sample03@example.com", IpB)));
    }

    [Fact]
    public void LongestConfiguredFamilyUsesItsOwnQuota()
    {
        var options = Options();
        options.EmailFamilies = new[]
        {
            new VerificationEmailFamily("example.org", "prefix", Quota(10)),
            new VerificationEmailFamily("example.org", "prefixspecial", Quota(1))
        };
        var guard = Guard(options);
        Permit(guard.TryAcquire(Request("prefixspecial1@example.org")));
        Assert.Equal(VerificationDimension.EmailFamily, guard.TryAcquire(Request("prefixspecial2@example.org")).Dimension);
        Permit(guard.TryAcquire(Request("prefixnormal@example.org")));
    }

    [Fact]
    public void DeniedRequestDoesNotConsumeOtherBuckets()
    {
        var options = Options(); options.IpQuota = Quota(1); options.RecipientQuota = Quota(1); options.ApplicationQuota = Quota(2);
        var guard = Guard(options);
        Permit(guard.TryAcquire(Request("first@example.org")));
        Assert.False(guard.TryAcquire(Request("second@example.org")).CanSend);
        Permit(guard.TryAcquire(Request("second@example.org", IpB)));
        Assert.Equal(VerificationDimension.Application, guard.TryAcquire(Request("third@example.org", IPAddress.Parse("192.0.2.22"))).Dimension);
    }

    [Fact]
    public void RollingWindowExpiresIndividualEventsAtExactBoundary()
    {
        var now = Start;
        var options = Options(); options.RecipientQuota = Quota(2, 60);
        var guard = Guard(options, clock: () => now);
        Permit(guard.TryAcquire(Request()));
        now = Start.AddSeconds(30);
        Permit(guard.TryAcquire(Request()));
        now = Start.AddSeconds(59);
        Assert.False(guard.TryAcquire(Request()).CanSend);
        now = Start.AddSeconds(60);
        Permit(guard.TryAcquire(Request()));
        Assert.False(guard.TryAcquire(Request()).CanSend);
        now = Start.AddSeconds(90);
        Permit(guard.TryAcquire(Request()));
    }

    [Fact]
    public void BackwardClockDoesNotResetQuota()
    {
        var now = Start;
        var options = Options(); options.RecipientQuota = Quota(1);
        var guard = Guard(options, clock: () => now);
        Permit(guard.TryAcquire(Request()));
        now = Start.AddHours(-1);
        Assert.Equal(VerificationDecision.StoreUnavailable, guard.TryAcquire(Request()).Decision);
        now = Start.AddMinutes(1);
        Permit(guard.TryAcquire(Request()));
    }

    [Fact]
    public void ConcurrentAdmissionsNeverOverspendApplicationQuota()
    {
        var options = Options(); options.ApplicationQuota = Quota(7);
        var guard = Guard(options);
        var results = new ConcurrentBag<VerificationAdmission>();
        Parallel.For(0, 100, i =>
            results.Add(guard.TryAcquire(Request("member" + i + "@example.org", scope: "tenant-" + i))));
        var approvals = results.Where(r => r.CanSend).ToArray();
        Assert.Equal(7, approvals.Length);
        Assert.Equal(7, approvals.Select(r => r.PermitId).Distinct().Count());
        Assert.Equal(93, results.Count(r => r.Decision == VerificationDecision.RateLimited));
    }

    [Fact]
    public void PermitCapacityFailsClosedAndRecoversAfterExpiry()
    {
        var now = Start;
        var options = Options(); options.PermitFeedbackLifetime = TimeSpan.FromSeconds(60);
        var store = new InMemoryVerificationGuardStore(maxPermits: 1);
        var guard = Guard(options, store, () => now);
        var first = Permit(guard.TryAcquire(Request()));
        Assert.Equal(VerificationDecision.StoreUnavailable, guard.TryAcquire(Request("other@example.org")).Decision);
        now = Start.AddMinutes(1);
        Permit(guard.TryAcquire(Request("other@example.org")));
        Assert.Equal(VerificationFeedbackStatus.UnknownPermit,
            guard.RecordDelivery(first, "member@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
    }

    [Fact]
    public void CounterAndEventCapacityFailWithoutGrantingPermit()
    {
        var bucketGuard = Guard(store: new InMemoryVerificationGuardStore(maxBuckets: 3));
        var eventGuard = Guard(store: new InMemoryVerificationGuardStore(maxEvents: 3));
        Assert.Equal(VerificationDecision.StoreUnavailable, bucketGuard.TryAcquire(Request()).Decision);
        Assert.Equal(VerificationDecision.StoreUnavailable, eventGuard.TryAcquire(Request()).Decision);
    }

    [Fact]
    public void CorrelatedPermanentBounceSuppressesCaseVariantsTemporarily()
    {
        var now = Start;
        var guard = Guard(clock: () => now);
        var id = Permit(guard.TryAcquire(Request("Exact@example.org")));
        Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(id, "exact@EXAMPLE.ORG",
            "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDecision.RecipientSuppressed, guard.TryAcquire(Request("Exact@example.org", IpB)).Decision);
        Assert.Equal(VerificationDecision.RecipientSuppressed, guard.TryAcquire(Request("exact@example.org", IpB)).Decision);
        Permit(guard.TryAcquire(Request("Exact@example.org", IpB, scope: "tenant-b")));
        now = Start.AddMinutes(2);
        Permit(guard.TryAcquire(Request("Exact@example.org", IpB)));
    }

    [Fact]
    public void InternationalFeedbackPreservesMailboxIdentityAndIdnDomainMatching()
    {
        var guard = Guard();
        const string recipient = "mu\u0308ller@bücher.example";
        var id = Permit(guard.TryAcquire(Request(recipient)));
        Assert.Equal(VerificationFeedbackStatus.MismatchedRecipient,
            guard.RecordDelivery(id, "müller@xn--bcher-kva.example", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.Recorded,
            guard.RecordDelivery(id, "mu\u0308ller@XN--BCHER-KVA.EXAMPLE", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDecision.RecipientSuppressed, guard.TryAcquire(Request(recipient)).Decision);
        Permit(guard.TryAcquire(Request("müller@xn--bcher-kva.example")));
    }

    [Fact]
    public void UnknownAndMismatchedFeedbackCannotPoisonSuppression()
    {
        var guard = Guard();
        var id = Permit(guard.TryAcquire(Request()));
        Assert.Equal(VerificationFeedbackStatus.UnknownPermit, guard.RecordDelivery(Guid.NewGuid(), "target@example.org",
            "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.MismatchedRecipient, guard.RecordDelivery(id, "target@example.org",
            "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.MismatchedRecipient, guard.RecordDelivery(id, "member@example.org",
            "tenant-b", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Permit(guard.TryAcquire(Request("target@example.org")));
    }

    [Theory]
    [InlineData(VerificationDeliveryOutcome.Delivered)]
    [InlineData(VerificationDeliveryOutcome.TransientFailure)]
    [InlineData(VerificationDeliveryOutcome.OtherFailure)]
    public void NonPermanentFeedbackDoesNotSuppress(VerificationDeliveryOutcome outcome)
    {
        var guard = Guard();
        var id = Permit(guard.TryAcquire(Request()));
        Assert.Equal(VerificationFeedbackStatus.Ignored, guard.RecordDelivery(id, "member@example.org", "tenant-a", outcome));
        Permit(guard.TryAcquire(Request()));
    }

    [Fact]
    public void DuplicateBounceDoesNotExtendSuppressionOrAddSourceEvents()
    {
        var now = Start;
        var options = Options(); options.InvalidRecipientSourceQuota = Quota(2);
        var guard = Guard(options, clock: () => now);
        var id = Permit(guard.TryAcquire(Request()));
        Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(id, "member@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        now = Start.AddSeconds(30);
        Assert.Equal(VerificationFeedbackStatus.Duplicate, guard.RecordDelivery(id, "member@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Permit(guard.TryAcquire(Request("different@example.org")));
        now = Start.AddMinutes(2);
        Permit(guard.TryAcquire(Request()));
    }

    [Fact]
    public void ConfirmedInvalidRecipientBurstCoolsDownSourceAcrossNewAddresses()
    {
        var now = Start;
        var options = Options(); options.InvalidRecipientSourceQuota = Quota(2);
        var guard = Guard(options, clock: () => now);
        var first = Permit(guard.TryAcquire(Request("first@example.org")));
        var second = Permit(guard.TryAcquire(Request("second@example.org")));
        Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(first, "first@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(second, "second@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        var result = guard.TryAcquire(Request("third@example.org", scope: "other-tenant"));
        Assert.Equal(VerificationDecision.SourceCoolingDown, result.Decision);
        Assert.Equal(VerificationDimension.BouncedIp, result.Dimension);
        Permit(guard.TryAcquire(Request("third@example.org", IpB)));
        now = Start.AddMinutes(1);
        Permit(guard.TryAcquire(Request("third@example.org")));
        Assert.Equal(VerificationDecision.RecipientSuppressed, guard.TryAcquire(Request("first@example.org")).Decision);
    }

    [Fact]
    public void BounceSessionCooldownSpansTrustedIpChanges()
    {
        var options = Options(); options.InvalidRecipientSourceQuota = Quota(1);
        var guard = Guard(options);
        var first = Permit(guard.TryAcquire(Request(session: "session-one")));
        Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(first, "member@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        var result = guard.TryAcquire(Request("other@example.org", IpB, "session-one"));
        Assert.Equal(VerificationDecision.SourceCoolingDown, result.Decision);
        Assert.Equal(VerificationDimension.BouncedSession, result.Dimension);
        Permit(guard.TryAcquire(Request("other@example.org", IpB, "session-one", "tenant-b")));
    }

    [Fact]
    public void FeedbackExhaustionIsAtomicRetryableAndTemporarilyPausesSending()
    {
        var now = Start;
        var guard = Guard(store: new InMemoryVerificationGuardStore(maxSuppressions: 1), clock: () => now);
        var first = Permit(guard.TryAcquire(Request("first@example.org")));
        var second = Permit(guard.TryAcquire(Request("second@example.org")));
        Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(first, "first@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.StoreUnavailable, guard.RecordDelivery(second, "second@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDecision.StoreUnavailable, guard.TryAcquire(Request("third@example.org")).Decision);
        now = Start.AddMinutes(2);
        Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(second, "second@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDecision.RecipientSuppressed, guard.TryAcquire(Request("second@example.org")).Decision);
    }

    [Fact]
    public void FeedbackPressureSurvivesSnapshotReload()
    {
        var now = Start;
        var store = new InMemoryVerificationGuardStore(maxSuppressions: 1);
        var guard = Guard(store: store, clock: () => now);
        var first = Permit(guard.TryAcquire(Request("first@example.org")));
        var second = Permit(guard.TryAcquire(Request("second@example.org")));
        Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(first, "first@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.StoreUnavailable, guard.RecordDelivery(second, "second@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        using var bytes = new MemoryStream();
        using (var writer = new BinaryWriter(bytes, System.Text.Encoding.UTF8, leaveOpen: true))
            store.WriteSnapshot(writer);
        bytes.Position = 0;
        using var reader = new BinaryReader(bytes);
        var reloaded = Guard(store: InMemoryVerificationGuardStore.ReadSnapshot(reader), clock: () => now);
        Assert.Equal(VerificationDecision.StoreUnavailable, reloaded.TryAcquire(Request("third@example.org", IpB)).Decision);
        now = Start.AddSeconds(30);
        Permit(reloaded.TryAcquire(Request("third@example.org", IpB)));
    }

    [Fact]
    public void ConcurrentDuplicateFeedbackIsRecordedOnlyOnce()
    {
        var guard = Guard();
        var id = Permit(guard.TryAcquire(Request()));
        var statuses = new ConcurrentBag<VerificationFeedbackStatus>();
        Parallel.For(0, 100, _ => statuses.Add(guard.RecordDelivery(id, "member@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound)));
        Assert.Single(statuses, s => s == VerificationFeedbackStatus.Recorded);
        Assert.Equal(99, statuses.Count(s => s == VerificationFeedbackStatus.Duplicate));
    }

    private sealed class CaptureStore : IVerificationGuardStore
    {
        public readonly List<VerificationReservation> Reservations = new List<VerificationReservation>();
        public bool Timeout { get; set; }
        public bool WrongPermit { get; set; }
        public VerificationAdmission TryReserve(VerificationReservation reservation)
        {
            if (Timeout) throw new TimeoutException();
            Reservations.Add(reservation);
            return new VerificationAdmission(VerificationDecision.Allowed, WrongPermit ? Guid.NewGuid() : reservation.PermitId);
        }
        public VerificationFeedbackStatus RecordInvalidRecipient(Guid permitId, string fingerprint, DateTimeOffset now)
        {
            if (Timeout) throw new TimeoutException();
            return VerificationFeedbackStatus.Recorded;
        }
    }

    [Fact]
    public void ExternalStoreRequiresStableSecretAndReceivesOnlyFingerprints()
    {
        var store = new CaptureStore();
        Assert.Throws<ArgumentException>(() => new VerificationGuard(store: store));
        Assert.Throws<ArgumentException>(() => new VerificationGuard(fingerprintKey: new byte[8]));
        var guard = Guard(store: store);
        Permit(guard.TryAcquire(Request("member@example.org", session: "private-session", scope: "private-scope")));
        var reservation = Assert.Single(store.Reservations);
        var all = reservation.SendBuckets.Concat(reservation.BounceBuckets).Select(b => b.Fingerprint)
            .Append(reservation.RecipientFingerprint);
        Assert.All(all, digest =>
        {
            Assert.Equal(32, Convert.FromBase64String(digest).Length);
            Assert.DoesNotContain("member", digest);
            Assert.DoesNotContain("private-session", digest);
            Assert.DoesNotContain("192.0.2.20", digest);
        });
        var otherGuard = Guard(store: store);
        Permit(otherGuard.TryAcquire(Request("member@example.org", session: "private-session", scope: "private-scope")));
        Assert.Equal(reservation.RecipientFingerprint, store.Reservations[1].RecipientFingerprint);
    }

    [Fact]
    public void FailingOrInconsistentStoreCannotAuthorizeSend()
    {
        var store = new CaptureStore { Timeout = true };
        var guard = Guard(store: store);
        Assert.Equal(VerificationDecision.StoreUnavailable, guard.TryAcquire(Request()).Decision);
        Assert.Equal(VerificationFeedbackStatus.StoreUnavailable,
            guard.RecordDelivery(Guid.NewGuid(), "member@example.org", "tenant-a", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        store.Timeout = false;
        store.WrongPermit = true;
        Assert.False(guard.TryAcquire(Request()).CanSend);
    }

    [Fact]
    public void InvalidOrDuplicateFamilyOptionsAreRejected()
    {
        Assert.Throws<ArgumentException>(() => new VerificationEmailFamily("example.org", "bad[regex]", Quota(1)));
        var options = Options();
        options.EmailFamilies = new[]
        {
            new VerificationEmailFamily("example.org", "prefix", Quota(1)),
            new VerificationEmailFamily("EXAMPLE.ORG", "PREFIX", Quota(2))
        };
        Assert.Throws<ArgumentException>(() => Guard(options));
    }
}
