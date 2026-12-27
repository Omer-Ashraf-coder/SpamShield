using System.Collections.Concurrent;
using System.Net;
using SpamShield;
using Xunit;

namespace SpamShield.Tests;

public sealed class VelocityTests
{
    private static readonly DateTimeOffset Now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly IPAddress Ip = IPAddress.Parse("192.0.2.10");

    [Fact]
    public void FixedWindowExpiresAtBoundary()
    {
        var store = new InMemoryVelocityStore(TimeSpan.FromSeconds(10), 10);
        Assert.Equal(1, store.Record("a", Ip, Now).Count);
        Assert.Equal(2, store.Record("a", Ip, Now.AddSeconds(9)).Count);
        Assert.Equal(1, store.Record("a", Ip, Now.AddSeconds(10)).Count);
    }

    [Fact]
    public void CapacityIsBoundedWithoutEvictingExistingTrackedKeys()
    {
        var store = new InMemoryVelocityStore(TimeSpan.FromMinutes(1), 1);
        var other = IPAddress.Parse("192.0.2.11");
        Assert.Equal(VelocityStatus.Available, store.Record("a", Ip, Now).Status);
        Assert.Equal(VelocityStatus.CapacityReached, store.Record("a", other, Now).Status);
        Assert.Equal(2, store.Record("a", Ip, Now).Count);
        Assert.Equal(VelocityStatus.Available, store.Record("a", other, Now.AddMinutes(1)).Status);
    }

    [Fact]
    public void MappedIpv6AndIpv4AreEquivalent()
    {
        var store = new InMemoryVelocityStore(TimeSpan.FromMinutes(1), 10);
        Assert.Equal(1, store.Record("a", Ip, Now).Count);
        Assert.Equal(2, store.Record("a", Ip.MapToIPv6(), Now).Count);
    }

    [Fact]
    public void ConcurrentIncrementsAreAtomic()
    {
        var store = new InMemoryVelocityStore(TimeSpan.FromMinutes(1), 10);
        var seen = new ConcurrentBag<int>();
        Parallel.For(0, 500, _ => seen.Add(store.Record("a", Ip, Now).Count));
        Assert.Equal(Enumerable.Range(1, 500), seen.OrderBy(n => n));
    }

    [Fact]
    public void CapacityAloneDoesNotHoldNewVisitor()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, MaxTrackedIps = 1 });
        detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: Ip));
        var result = detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("192.0.2.11")));
        Assert.Equal(SpamDecision.Allow, result.Decision);
        Assert.Equal(0, result.RiskScore);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.HistoryCapacityReached);
    }

    [Fact]
    public void OverflowCountsWithinNetworkWithoutEvictingTrackedKeys()
    {
        var store = new InMemoryVelocityStore(TimeSpan.FromMinutes(1), 4);
        for (int n = 1; n <= 4; n++) store.Record("a", IPAddress.Parse($"192.0.2.{n}"), Now);
        Assert.Equal(1, store.Record("a", IPAddress.Parse("198.51.100.1"), Now).Count);
        Assert.Equal(2, store.Record("a", IPAddress.Parse("198.51.100.2"), Now).Count);
        Assert.Equal(1, store.Record("b", IPAddress.Parse("198.51.100.2"), Now).Count);
        Assert.Equal(1, store.Record("a", IPAddress.Parse("198.51.100.2"), Now).Count);
        Assert.Equal(2, store.Record("a", IPAddress.Parse("192.0.2.1"), Now).Count);
        Assert.Equal(VelocityStatus.Available, store.Record("b", IPAddress.Parse("198.51.100.2"), Now.AddMinutes(1)).Status);
    }

    [Fact]
    public void CapacityCanUseExplicitReviewPolicy()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, MaxTrackedIps = 1, ReviewOnVelocityCapacity = true });
        detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: Ip));
        Assert.Equal(SpamDecision.Review, detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("198.51.100.1"))).Decision);
    }

    [Fact]
    public void OverflowVelocityAndHardRulesStillApply()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, MaxTrackedIps = 1, OverflowRegistrationsPerWindow = 2 });
        detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: Ip));
        Assert.Equal(SpamDecision.Allow, detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("198.51.100.1"))).Decision);
        Assert.Equal(SpamDecision.Review, detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("198.51.100.2"))).Decision);
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext("invalid", trustedClientIp: IPAddress.Parse("203.0.113.1"))).Decision);
    }

    [Fact]
    public void SaturatedOverflowStillCountsRepeatedNewSources()
    {
        var detector = new SpamDetector(new ShieldOptions
        {
            Mode = ShieldMode.Enforce, MaxTrackedIps = 1, OverflowRegistrationsPerWindow = 3
        }, clock: () => Now);
        detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: Ip));
        detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("198.51.100.1")));
        var lateSource = new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("203.0.113.1"));
        var first = detector.Analyze(lateSource);
        Assert.Equal(SpamDecision.Allow, first.Decision);
        Assert.Contains(first.Findings, f => f.Code == ReasonCode.HistoryCapacityReached);
        Assert.Equal(SpamDecision.Allow, detector.Analyze(lateSource).Decision);
        Assert.Equal(SpamDecision.Review, detector.Analyze(lateSource).Decision);
    }

    [Fact]
    public void OverflowRetainsRecentlyActiveNetworkAndResetsExpiredCounts()
    {
        var store = new InMemoryVelocityStore(TimeSpan.FromMinutes(1), 8);
        for (int n = 1; n <= 8; n++) store.Record("a", IPAddress.Parse($"192.0.2.{n}"), Now);
        var a = IPAddress.Parse("198.51.100.1");
        var b = IPAddress.Parse("203.0.113.1");
        var c = IPAddress.Parse("192.0.3.1");
        Assert.Equal(1, store.Record("a", a, Now).Count);
        Assert.Equal(1, store.Record("a", b, Now).Count);
        Assert.Equal(2, store.Record("a", a, Now).Count);
        Assert.Equal(1, store.Record("a", c, Now).Count);
        Assert.Equal(3, store.Record("a", a, Now).Count);
        Assert.Equal(1, store.Record("a", b, Now).Count);
        Assert.Equal(2, store.Record("a", IPAddress.Parse("192.0.2.1"), Now).Count);
        Assert.Equal(1, store.Record("a", a, Now.AddMinutes(1)).Count);
    }
}
