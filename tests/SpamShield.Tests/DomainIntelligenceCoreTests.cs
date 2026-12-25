using System.Net;
using SpamShield;
using Xunit;

namespace SpamShield.Tests;

public sealed class DomainIntelligenceCoreTests
{
    private static readonly DateTimeOffset Now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private sealed class Provider : IDomainIntelligenceProvider
    {
        private readonly Func<DomainIntelligenceResult> _result;
        public List<string> Domains { get; } = new List<string>();
        public Provider(Func<DomainIntelligenceResult> result) { _result = result; }
        public Task<DomainIntelligenceResult> LookupAsync(string domain, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Domains.Add(domain);
            return Task.FromResult(_result());
        }
    }

    private static SpamDetector Detector(ShieldMode mode = ShieldMode.Enforce) =>
        new SpamDetector(new ShieldOptions { Mode = mode, RegistrationsPerWindow = 2 }, clock: () => Now);

    [Theory]
    [InlineData(MailRoutingStatus.NullMx, ReasonCode.DomainExplicitlyRejectsMail)]
    [InlineData(MailRoutingStatus.DomainNotFound, ReasonCode.DomainNotFound)]
    [InlineData(MailRoutingStatus.NoMailRoute, ReasonCode.DomainHasNoMailRoute)]
    public async Task NegativeDnsSignalsRecommendReviewNotReject(MailRoutingStatus status, ReasonCode code)
    {
        var provider = new Provider(() => new DomainIntelligenceResult(Now.AddDays(-1), status));
        var result = await Detector().AnalyzeAsync(new RegistrationContext("private@EXAMPLE.ORG"), provider);
        Assert.Equal(SpamDecision.Review, result.Decision);
        Assert.Contains(result.Findings, f => f.Code == code);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.RecentlyRegisteredDomain);
        Assert.Equal(new[] { "example.org" }, provider.Domains);
    }

    [Theory]
    [InlineData("invalid", null)]
    [InlineData("person@mailinator.com", null)]
    [InlineData("person@example.org", "+12025550100")]
    public async Task HardLocalRejectSkipsNetworkProvider(string email, string? phone)
    {
        var provider = new Provider(() => throw new InvalidOperationException());
        var result = await Detector().AnalyzeAsync(new RegistrationContext(email, phone), provider);
        Assert.Equal(SpamDecision.Reject, result.Decision);
        Assert.Empty(provider.Domains);
    }

    [Fact]
    public async Task OutageAndUnknownHaveNoRiskPenalty()
    {
        var provider = new Provider(() => throw new HttpRequestException());
        var result = await Detector().AnalyzeAsync(new RegistrationContext("u@example.org"), provider);
        Assert.Equal(SpamDecision.Allow, result.Decision);
        Assert.Equal(0, result.RiskScore);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.DomainIntelligenceUnavailable);
    }

    [Fact]
    public async Task CallerCancellationPropagates()
    {
        var provider = new Provider(() => DomainIntelligenceResult.Unknown);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            Detector().AnalyzeAsync(new RegistrationContext("u@example.org"), provider, cancellation.Token));
        Assert.Empty(provider.Domains);
    }

    [Fact]
    public async Task TrustedTimestampTakesPrecedenceWithoutDuplicateScoring()
    {
        var provider = new Provider(() => new DomainIntelligenceResult(Now.AddDays(-1), MailRoutingStatus.ExplicitMx));
        var result = await Detector().AnalyzeAsync(new RegistrationContext("u@example.org", domainCreatedAt: Now.AddYears(-1)), provider);
        Assert.Equal(0, result.RiskScore);
        var recent = await Detector().AnalyzeAsync(new RegistrationContext("u@example.org", domainCreatedAt: Now.AddDays(-2)), provider);
        Assert.Single(recent.Findings, f => f.Code == ReasonCode.RecentlyRegisteredDomain);
    }

    [Fact]
    public async Task CountsRegistrationOnceAndPreservesMonitorMode()
    {
        var detector = Detector(ShieldMode.Monitor);
        var context = new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("192.0.2.9"));
        var provider = new Provider(() => new DomainIntelligenceResult(mailRouting: MailRoutingStatus.ExplicitMx));
        Assert.DoesNotContain((await detector.AnalyzeAsync(context, provider)).Findings, f => f.Code == ReasonCode.RegistrationVelocity);
        var second = await detector.AnalyzeAsync(context, provider);
        Assert.Equal(SpamDecision.Allow, second.Decision);
        Assert.Equal(SpamDecision.Review, second.Recommendation);
        Assert.Contains(second.Findings, f => f.Code == ReasonCode.RegistrationVelocity);
    }
}
