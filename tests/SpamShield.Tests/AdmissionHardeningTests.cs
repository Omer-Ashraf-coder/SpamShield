using System.Net;
using SpamShield.Verification;
using Xunit;

namespace SpamShield.Tests;

public sealed class AdmissionHardeningTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static VerificationQuota Quota(int n, int minutes = 15) => new(n, TimeSpan.FromMinutes(minutes));
    private static VerificationRequest Request(string email, string ip = "192.0.2.1", string scope = "test") =>
        new(email, IPAddress.Parse(ip), scope: scope);

    [Fact]
    public void SustainedSourceBudgetSpansScopesAndRecoversAtBoundary()
    {
        var now = Start;
        var guard = new VerificationGuard(new VerificationGuardOptions
        {
            IpQuota = Quota(2, 5), SustainedSourceQuota = Quota(4, 24 * 60)
        }, clock: () => now);
        Assert.True(guard.TryAcquire(Request("one@example.org")).CanSend);
        Assert.True(guard.TryAcquire(Request("two@example.org")).CanSend);
        now = Start.AddMinutes(5);
        Assert.True(guard.TryAcquire(Request("three@example.org", scope: "other")).CanSend);
        Assert.True(guard.TryAcquire(Request("four@example.org", scope: "other")).CanSend);
        now = Start.AddMinutes(10);
        var denied = guard.TryAcquire(Request("five@example.org", scope: "third"));
        Assert.Equal(VerificationDimension.SustainedSourceIp, denied.Dimension);
        Assert.True(guard.TryAcquire(Request("five@example.org", "192.0.2.2", "third")).CanSend);
        now = Start.AddDays(1);
        Assert.True(guard.TryAcquire(Request("six@example.org")).CanSend);
    }

    [Fact]
    public void WiderIpv6BudgetGroupsSeparateSubnetsAcrossScopes()
    {
        var guard = new VerificationGuard(new VerificationGuardOptions
        {
            SustainedIpv6NetworkQuota = Quota(2, 24 * 60)
        }, clock: () => Start);
        Assert.True(guard.TryAcquire(Request("one@example.org", "2001:db8:1:1::1")).CanSend);
        Assert.True(guard.TryAcquire(Request("two@example.org", "2001:db8:1:2::1", "other")).CanSend);
        Assert.Equal(VerificationDimension.SustainedIpv6Network,
            guard.TryAcquire(Request("three@example.org", "2001:db8:1:3::1")).Dimension);
        Assert.True(guard.TryAcquire(Request("three@example.org", "2001:db8:1:100::1")).CanSend);
    }

    [Fact]
    public void BroaderAllocationBudgetSpansSubnetsAndScopes()
    {
        var guard = new VerificationGuard(new VerificationGuardOptions
        {
            SustainedIpv6AllocationQuota = Quota(2, 24 * 60)
        }, clock: () => Start);
        Assert.True(guard.TryAcquire(Request("one@example.org", "2001:db8:1:100::1")).CanSend);
        Assert.True(guard.TryAcquire(Request("two@example.org", "2001:db8:1:200::1", "other")).CanSend);
        Assert.Equal(VerificationDimension.SustainedIpv6Allocation,
            guard.TryAcquire(Request("three@example.org", "2001:db8:1:300::1", "third")).Dimension);
        Assert.True(guard.TryAcquire(Request("three@example.org", "2001:db8:2::1", "third")).CanSend);
    }

    [Fact]
    public void SustainedScopeQuotaLeavesGlobalRoomForOtherTrustedScope()
    {
        var now = Start;
        var guard = new VerificationGuard(new VerificationGuardOptions
        {
            SustainedScopeQuota = Quota(2, 24 * 60), SustainedApplicationQuota = Quota(4, 24 * 60)
        }, clock: () => now);
        Assert.True(guard.TryAcquire(Request("one@example.org", "192.0.2.1", "one")).CanSend);
        Assert.True(guard.TryAcquire(Request("two@example.org", "192.0.2.2", "one")).CanSend);
        Assert.Equal(VerificationDimension.SustainedScope,
            guard.TryAcquire(Request("three@example.org", "192.0.2.3", "one")).Dimension);
        Assert.True(guard.TryAcquire(Request("three@example.org", "192.0.2.3", "two")).CanSend);
        Assert.True(guard.TryAcquire(Request("four@example.org", "192.0.2.4", "two")).CanSend);
        Assert.Equal(VerificationDimension.SustainedApplication,
            guard.TryAcquire(Request("five@example.org", "192.0.2.5", "third")).Dimension);
        now = Start.AddDays(1);
        Assert.True(guard.TryAcquire(Request("five@example.org", "192.0.2.5", "one")).CanSend);
    }

    [Fact]
    public void DefaultDailySourceBudgetsPreserveCapacityForUnrelatedUser()
    {
        var now = Start;
        var guard = new VerificationGuard(clock: () => now);
        // Simulate bounded sustained demand from a small source population.
        for (int window = 0; window < 7; window++)
        {
            now = Start.AddMinutes(10 * window);
            for (int source = 1; source <= 15; source++)
            {
                now = Start.AddMinutes(10 * window).AddSeconds(20 * source);
                for (int n = 0; n < 10; n++)
                {
                    var result = guard.TryAcquire(Request($"member{window}-{source}-{n}@example.org", $"192.0.2.{source}"));
                    if (window < 6) Assert.True(result.CanSend);
                    else Assert.Equal(VerificationDimension.SustainedSourceIp, result.Dimension);
                }
            }
        }
        Assert.True(guard.TryAcquire(Request("unrelated@example.org", "192.0.2.100")).CanSend);
    }

    [Fact]
    public void DefaultSustainedBudgetStopsBeforePermitCapacityAndRecovers()
    {
        var now = Start;
        var guard = new VerificationGuard(clock: () => now);
        for (int i = 0; i < 8_000; i++)
        {
            now = Start.AddSeconds(i * 2);
            Assert.True(guard.TryAcquire(Request($"member{i}@example.org", $"192.0.2.{1 + i % 200}", $"tenant-{i % 4}")).CanSend);
        }
        now = Start.AddSeconds(16_000);
        var blocked = guard.TryAcquire(Request("new@example.org"));
        Assert.Equal(VerificationDecision.RateLimited, blocked.Decision);
        Assert.Equal(VerificationDimension.SustainedApplication, blocked.Dimension);
        Assert.Equal(Start.AddDays(1) - now, blocked.RetryAfter);
        now = Start.AddDays(1);
        Assert.True(guard.TryAcquire(Request("new@example.org")).CanSend);
    }

    [Fact]
    public void TwentyFiveHoursAtDefaultBurstRateNeverHitsStoreUnavailable()
    {
        var now = Start;
        var guard = new VerificationGuard(clock: () => now);
        int admitted = 0;
        for (int i = 0; i < 25 * 60 * 120; i++)
        {
            now = Start.AddMilliseconds(i * 500L);
            var result = guard.TryAcquire(Request($"member{i}@example.org", $"192.0.2.{1 + i % 200}", $"tenant-{i % 4}"));
            if (result.CanSend) admitted++;
            else
            {
                Assert.Equal(VerificationDecision.RateLimited, result.Decision);
                Assert.Equal(VerificationDimension.SustainedApplication, result.Dimension);
            }
        }
        Assert.Equal(15_200, admitted);
    }

    [Fact]
    public void DelayedFeedbackForTwoAdmissionWindowsFitsDefaultCapacity()
    {
        var now = Start;
        var guard = new VerificationGuard(clock: () => now);
        var batch = new List<(Guid Id, string Email, string Scope)>();
        for (int day = 0; day < 2; day++)
        {
            batch.Clear();
            for (int i = 0; i < 8_000; i++)
            {
                now = Start.AddDays(day).AddMilliseconds(i * 500L);
                var index = day * 8_000 + i;
                string email = $"member{index}@example.org";
                string scope = $"tenant-{i % 4}";
                var result = guard.TryAcquire(new VerificationRequest(email,
                    IPAddress.Parse($"2001:db8:{index:x}::1"), $"session-{index}", scope));
                batch.Add((Assert.IsType<Guid>(result.PermitId), email, scope));
            }
            // The first batch bounces immediately before its permits expire. The second
            // batch bounces while the first batch's suppressions are still active.
            if (day == 0) now = Start.AddDays(1).AddTicks(-1);
            foreach (var permit in batch)
                Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(permit.Id, permit.Email,
                    permit.Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
        }
    }

    [Fact]
    public void ExtendedFeedbackRetentionAndThreeSuppressionWindowsFitDefaultCapacity()
    {
        var now = Start;
        var guard = new VerificationGuard(clock: () => now);
        var batch = new List<(Guid Id, string Email, string Scope)>();
        void AdmitDay(int day)
        {
            for (int i = 0; i < 8_000; i++)
            {
                now = Start.AddDays(day).AddMilliseconds(i * 500L);
                int index = day * 8_000 + i;
                string email = $"retained{index}@example.org";
                string scope = $"tenant-{i % 4}";
                var permit = guard.TryAcquire(Request(email, $"2001:db8:{index:x}::1", scope));
                Assert.True(permit.CanSend, $"Admission {index}: {permit.Decision}");
                batch.Add((Assert.IsType<Guid>(permit.PermitId), email, scope));
            }
        }
        void BounceBatch()
        {
            foreach (var permit in batch)
                Assert.Equal(VerificationFeedbackStatus.Recorded, guard.RecordDelivery(permit.Id, permit.Email,
                    permit.Scope, VerificationDeliveryOutcome.PermanentRecipientNotFound));
            batch.Clear();
        }
        AdmitDay(0);
        AdmitDay(1);
        now = Start.AddDays(2).AddTicks(-1);
        BounceBatch(); // 16,000 distinct suppressions; oldest permit is almost 48h old.
        AdmitDay(2);
        BounceBatch(); // 24,000 suppressions may coexist; no capacity-pressure denial.
        Assert.Equal(VerificationDecision.RecipientSuppressed,
            guard.TryAcquire(Request("retained0@example.org", "192.0.2.1", "tenant-0")).Decision);
    }

    [Fact]
    public void RetentionBudgetRejectsIncompatibleBuiltInCapacityAtConstruction()
    {
        Assert.Throws<ArgumentException>(() => new VerificationGuard(new VerificationGuardOptions
        {
            SustainedApplicationQuota = Quota(20_001, 24 * 60)
        }));
        Assert.Throws<ArgumentException>(() => new VerificationGuard(new VerificationGuardOptions
        {
            PermitFeedbackLifetime = TimeSpan.FromDays(3)
        }));
        Assert.Throws<ArgumentException>(() => new VerificationGuard(new VerificationGuardOptions
        {
            StoreCapacity = new VerificationStoreCapacity(maxSuppressions: 15_999)
        }));
    }

    [Fact]
    public void ConfigurableBudgetAndCapacityRecoverAtExactBoundary()
    {
        var now = Start;
        var guard = new VerificationGuard(new VerificationGuardOptions
        {
            ApplicationQuota = Quota(100),
            SustainedApplicationQuota = Quota(2, 24 * 60),
            PermitFeedbackLifetime = TimeSpan.FromHours(24),
            StoreCapacity = new VerificationStoreCapacity(maxPermits: 2, maxSuppressions: 4)
        }, clock: () => now);
        var permit = Assert.IsType<Guid>(guard.TryAcquire(Request("one@example.org")).PermitId);
        Assert.True(guard.TryAcquire(Request("two@example.org")).CanSend);
        Assert.Equal(VerificationDimension.SustainedApplication, guard.TryAcquire(Request("three@example.org")).Dimension);
        now = Start.AddDays(1).AddTicks(-1);
        Assert.Equal(VerificationFeedbackStatus.Recorded,
            guard.RecordDelivery(permit, "one@example.org", "test", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        now = Start.AddDays(1);
        Assert.True(guard.TryAcquire(Request("three@example.org")).CanSend);
        Assert.Equal(VerificationDecision.RecipientSuppressed, guard.TryAcquire(Request("one@example.org")).Decision);
    }

    [Fact]
    public void Ipv6PrefixGroupsSendAndFeedbackAcrossRotatingAddresses()
    {
        var guard = new VerificationGuard(new VerificationGuardOptions
        {
            IpQuota = Quota(1),
            InvalidRecipientSourceQuota = Quota(1)
        });
        var permit = Assert.IsType<Guid>(guard.TryAcquire(Request("one@example.org", "2001:db8:1:2::1")).PermitId);
        Assert.Equal(VerificationDimension.SourceIp,
            guard.TryAcquire(Request("two@example.org", "2001:db8:1:2::ffff", "other")).Dimension);
        Assert.Equal(VerificationFeedbackStatus.Recorded,
            guard.RecordDelivery(permit, "one@example.org", "test", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDimension.BouncedIp,
            guard.TryAcquire(Request("two@example.org", "2001:db8:1:2::ab")).Dimension);
        Assert.True(guard.TryAcquire(Request("two@example.org", "2001:db8:1:3::ab")).CanSend);
    }

    [Fact]
    public void NonByteAlignedIpv6PrefixAndExactAddressOptOut()
    {
        Assert.Equal(IPAddress.Parse("2001:db8:0:0:8000::"), NetworkIdentity.ForBudget(IPAddress.Parse("2001:db8::abcd:1234:5678:9abc"), 65));
        var guard = new VerificationGuard(new VerificationGuardOptions { IpQuota = Quota(1), Ipv6PrefixLength = 128 });
        Assert.True(guard.TryAcquire(Request("one@example.org", "2001:db8::1")).CanSend);
        Assert.True(guard.TryAcquire(Request("two@example.org", "2001:db8::2")).CanSend);
        Assert.Throws<ArgumentOutOfRangeException>(() => NetworkIdentity.ForBudget(IPAddress.IPv6Loopback, 129));
    }

    [Fact]
    public void GmailAliasBudgetDoesNotChangeExactFeedbackIdentity()
    {
        var guard = new VerificationGuard(new VerificationGuardOptions { RecipientQuota = Quota(1) });
        var permit = Assert.IsType<Guid>(guard.TryAcquire(Request("a.b+news@gmail.com")).PermitId);
        Assert.Equal(VerificationDimension.Recipient, guard.TryAcquire(Request("ab+work@gmail.com", "192.0.2.2")).Dimension);
        Assert.Equal(VerificationFeedbackStatus.MismatchedRecipient,
            guard.RecordDelivery(permit, "ab@gmail.com", "test", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationFeedbackStatus.Recorded,
            guard.RecordDelivery(permit, "a.b+news@gmail.com", "test", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Equal(VerificationDecision.RecipientSuppressed, guard.TryAcquire(Request("a.b+news@gmail.com")).Decision);
        Assert.True(guard.TryAcquire(Request("ab@gmail.com", scope: "different")).CanSend);
    }

    [Fact]
    public void CustomDomainsRequireOptInAndDotsRemainDistinct()
    {
        var guard = new VerificationGuard(new VerificationGuardOptions
        {
            RecipientQuota = Quota(1),
            PlusAliasDomains = new[] { "example.org" }
        });
        Assert.True(guard.TryAcquire(Request("a.b+one@example.org")).CanSend);
        Assert.Equal(VerificationDimension.Recipient, guard.TryAcquire(Request("a.b+two@example.org")).Dimension);
        Assert.True(guard.TryAcquire(Request("ab+two@example.org")).CanSend);
        Assert.True(guard.TryAcquire(Request("a.b+one@example.com")).CanSend);
        Assert.True(guard.TryAcquire(Request("a.b+two@example.com")).CanSend);
        var exact = new VerificationGuard(new VerificationGuardOptions { RecipientQuota = Quota(1), GroupGmailAliases = false });
        Assert.True(exact.TryAcquire(Request("a.b+one@gmail.com")).CanSend);
        Assert.True(exact.TryAcquire(Request("ab+two@gmail.com")).CanSend);
    }

    [Fact]
    public void DetectorGroupsNetworkVelocityWithoutChangingExactWatchlist()
    {
        var detector = new SpamDetector(new ShieldOptions
        {
            Mode = ShieldMode.Enforce,
            RegistrationsPerWindow = 2,
            WatchedIpAddresses = new[] { IPAddress.Parse("2001:db8::1") }
        }, clock: () => Start);
        var first = detector.Analyze(new RegistrationContext("one@example.org", trustedClientIp: IPAddress.Parse("2001:db8::1")));
        Assert.Contains(first.Findings, f => f.Code == ReasonCode.WatchedIpAddress);
        var second = detector.Analyze(new RegistrationContext("two@example.org", trustedClientIp: IPAddress.Parse("2001:db8::2")));
        Assert.Contains(second.Findings, f => f.Code == ReasonCode.RegistrationVelocity);
        Assert.DoesNotContain(second.Findings, f => f.Code == ReasonCode.WatchedIpAddress);
        var third = detector.Analyze(new RegistrationContext("three@example.org", trustedClientIp: IPAddress.Parse("2001:db8:0:1::1")));
        Assert.DoesNotContain(third.Findings, f => f.Code == ReasonCode.RegistrationVelocity);
    }

    private sealed class CancelProvider : IDomainIntelligenceProvider
    {
        private readonly CancellationTokenSource _source;
        public CancelProvider(CancellationTokenSource source) => _source = source;
        public Task<DomainIntelligenceResult> LookupAsync(string domain, CancellationToken cancellationToken = default)
        {
            _source.Cancel();
            return Task.FromCanceled<DomainIntelligenceResult>(cancellationToken);
        }
    }

    [Fact]
    public async Task CancelledLookupStillCountsAttemptOnce()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, RegistrationsPerWindow = 2 }, clock: () => Start);
        var request = new RegistrationContext("one@example.org", trustedClientIp: IPAddress.Parse("192.0.2.2"));
        using var source = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => detector.AnalyzeAsync(request, new CancelProvider(source), source.Token));
        Assert.Contains(detector.Analyze(request).Findings, f => f.Code == ReasonCode.RegistrationVelocity);
    }
}
