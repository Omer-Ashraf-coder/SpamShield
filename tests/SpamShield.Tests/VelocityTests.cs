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
    public void CapacityRequiresReviewWithoutFabricatingAbuse()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, MaxTrackedIps = 1 });
        detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: Ip));
        var result = detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("192.0.2.11")));
        Assert.Equal(SpamDecision.Review, result.Decision);
        Assert.Equal(0, result.RiskScore);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.HistoryCapacityReached);
    }
}
