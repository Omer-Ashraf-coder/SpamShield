using System.Net;
using SpamShield.Dashboard;
using SpamShield.Events;
using SpamShield.Policies;
using Xunit;

namespace SpamShield.Tests;

public sealed class DetectorPolicyTests
{
    private const string Scope = "tenant-a";
    private static RegistrationContext Context(string email = "synthetic@yopmail.com", string? phone = null,
        string? cell = null, IPAddress? ip = null) => new(email, phone, cell, ip, Scope);
    private static DetectorPolicyRevision Revision(DetectorPolicy policy, long version = 1) =>
        new(Scope, version, policy, "staff-1", DateTimeOffset.UnixEpoch.AddDays(1));

    [Fact]
    public void DefaultRevisionPreservesExistingDecisionsAndHostMode()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce });
        var original = detector.Analyze(Context());
        var managed = detector.AnalyzeWithPolicy(Context(), DetectorPolicyRevision.BuiltIn(Scope));
        Assert.Equal(original.Decision, managed.Decision);
        Assert.Equal(original.RiskScore, managed.RiskScore);
        Assert.Equal(original.Findings.Select(f => (f.Code, f.Score, f.HardReject)), managed.Findings.Select(f => (f.Code, f.Score, f.HardReject)));
        Assert.Equal(0L, managed.PolicyVersion);
        var policy = new DetectorPolicy(overrides: new[] { new RuleOverride(ReasonCode.DisposableEmailDomain, RuleAction.Review, 10) });
        var updated = detector.AnalyzeWithPolicy(Context(), Revision(policy));
        Assert.Equal(SpamDecision.Review, updated.Decision);
        Assert.Equal(10, updated.RiskScore);
        Assert.Equal(1L, updated.PolicyVersion);
        var monitor = new SpamDetector().AnalyzeWithPolicy(Context(), Revision(new DetectorPolicy(overrides:
            new[] { new RuleOverride(ReasonCode.DisposableEmailDomain, RuleAction.Block, 5) })));
        Assert.Equal(SpamDecision.Reject, monitor.Recommendation);
        Assert.Equal(SpamDecision.Allow, monitor.Decision);
        Assert.Equal(5, monitor.RiskScore);
    }

    [Fact]
    public void LockedAndAmbiguousRulesCannotBecomeUnsafeOverrides()
    {
        foreach (var code in new[] { ReasonCode.InvalidEmailFormat, ReasonCode.RequiredEmailMissing,
            ReasonCode.InvalidPhoneFormat, ReasonCode.NonPersonalNanpNumber, ReasonCode.MissingTrustedIp, ReasonCode.HistoryCapacityReached })
            Assert.Throws<ArgumentException>(() => new RuleOverride(code, RuleAction.Disabled, 0));
        foreach (var code in new[] { ReasonCode.PossibleNanp555Exchange, ReasonCode.UnrecognizedNationalFormat,
            ReasonCode.RegistrationVelocity, ReasonCode.WatchedIpAddress, ReasonCode.DomainNotFound, ReasonCode.ImplausibleNumberPattern })
            Assert.Throws<ArgumentException>(() => new RuleOverride(code, RuleAction.Block, 100));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DetectorPolicy(0));
        Assert.Throws<ArgumentException>(() => new RuleOverride(ReasonCode.Nanp555Exchange, RuleAction.Disabled, 1));
        Assert.Throws<ArgumentException>(() => new RuleOverride(ReasonCode.Nanp555Exchange, RuleAction.Score, 101));
        Assert.Throws<ArgumentException>(() => DetectorPolicy.Decode("1;-;InvalidPhoneFormat:Disabled:0"));
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce });
        var disabled = Revision(new DetectorPolicy(overrides: new[] { new RuleOverride(ReasonCode.DisposableEmailDomain, RuleAction.Disabled, 0) }));
        Assert.Equal(SpamDecision.Allow, detector.AnalyzeWithPolicy(Context(), disabled).Decision);
        Assert.Equal(SpamDecision.Reject, detector.AnalyzeWithPolicy(Context(phone: "123"), disabled).Decision);
        Assert.Throws<ArgumentException>(() => detector.AnalyzeWithPolicy(new RegistrationContext("user@example.org"), disabled));
    }

    [Fact]
    public void ScoreAndDiagnosticActionsPreserveHardRuleSeparationAndPhoneDeduplication()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce });
        var weak = Revision(new DetectorPolicy(overrides: new[] {
            new RuleOverride(ReasonCode.DisposableEmailDomain, RuleAction.Score, 100),
            new RuleOverride(ReasonCode.Nanp555Exchange, RuleAction.Score, 60),
            new RuleOverride(ReasonCode.PossibleNanp555Exchange, RuleAction.Score, 50) }));
        var result = detector.AnalyzeWithPolicy(Context(phone: "+12025552345", cell: "2025552345"), weak);
        Assert.Equal(100, result.RiskScore);
        Assert.Equal(SpamDecision.Review, result.Decision);
        Assert.Equal(60, result.Findings.Where(f => f.Code is ReasonCode.Nanp555Exchange or ReasonCode.PossibleNanp555Exchange).Sum(f => f.Score));
        var log = Revision(new DetectorPolicy(overrides:
            new[] { new RuleOverride(ReasonCode.DisposableEmailDomain, RuleAction.LogOnly, 0) }));
        var observed = detector.AnalyzeWithPolicy(Context(), log);
        Assert.Equal(SpamDecision.Allow, observed.Decision);
        Assert.Contains(observed.Findings, f => f.Code == ReasonCode.DisposableEmailDomain && f.Score == 0 && !f.HardReject);
        var block = Revision(new DetectorPolicy(overrides:
            new[] { new RuleOverride(ReasonCode.Nanp555Exchange, RuleAction.Block, 10) }));
        Assert.Equal(SpamDecision.Reject, detector.AnalyzeWithPolicy(Context("person@example.org", "+12025552345"), block).Decision);
    }

    [Fact]
    public async Task PublishAndRollbackAppendVersionsWithoutResettingVelocity()
    {
        var store = new InMemoryDetectorPolicyStore(Scope);
        var manager = await DetectorPolicyManager.LoadAsync(store);
        var other = await DetectorPolicyManager.LoadAsync(store);
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, RegistrationsPerWindow = 2 });
        var input = Context("person@example.org", ip: IPAddress.Parse("192.0.2.20"));
        Assert.Equal(SpamDecision.Allow, detector.AnalyzeWithPolicy(input, manager.Current).Decision);
        var policy = new DetectorPolicy(90, new[] { new RuleOverride(ReasonCode.RegistrationVelocity, RuleAction.Review, 1) });
        var before = manager.Current;
        var first = await manager.PublishAsync(0, policy, "staff-1");
        Assert.Equal(1L, first.Version);
        Assert.Equal(0L, before.Version);
        await Assert.ThrowsAsync<PolicyConflictException>(() => other.PublishAsync(0, DetectorPolicy.Default, "staff-2"));
        var result = detector.AnalyzeWithPolicy(input, manager.Current);
        Assert.Equal(SpamDecision.Review, result.Decision);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.RegistrationVelocity && f.Score == 1);
        Assert.Equal(1L, result.PolicyVersion);
        var rollback = await manager.PublishAsync(1, DetectorPolicy.Default, "staff-2", restoreVersion: 0);
        Assert.Equal(2L, rollback.Version);
        Assert.Equal(0L, rollback.RestoredFrom);
        Assert.Equal("staff-2", rollback.Actor);
        Assert.Equal(2L, (await other.RefreshAsync()).Version);
        var history = await store.ReadHistoryAsync();
        Assert.Equal(new long[] { 2, 1, 0 }, history.Select(r => r.Version));
        Assert.Equal(policy.Encode(), (await store.ReadVersionAsync(1))!.Policy.Encode());
    }

    [Fact]
    public async Task PolicyVersionFlowsIntoEventsAndLocalReporting()
    {
        var context = Context();
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce });
        var revision = Revision(new DetectorPolicy(overrides: new[] { new RuleOverride(ReasonCode.DisposableEmailDomain, RuleAction.Review, 20) }), 7);
        var result = detector.AnalyzeWithPolicy(context, revision);
        var time = DateTimeOffset.UtcNow;
        var entry = new RegistrationEvent(Guid.NewGuid(), Scope, time, RegistrationOutcome.Held, context, result);
        Assert.Equal(7L, entry.PolicyVersion);
        Assert.Throws<ArgumentException>(() => new RegistrationEvent(Guid.NewGuid(), Scope, time, RegistrationOutcome.Held, context, result, policyVersion: 8));
        var audit = new RegistrationAudit(clock: () => time, scope: Scope);
        audit.Record(AuditOutcome.ReviewHeld, context, result);
        var start = RegistrationReportQuery.Hour(time);
        var report = await audit.ReadAsync(new RegistrationReportQuery(start, start.AddHours(1)));
        Assert.Equal(7L, Assert.Single(report.Rows).PolicyVersion);
        Assert.Equal(revision.Policy.Encode(), DetectorPolicy.Decode(revision.Policy.Encode()).Encode());
    }

    [Fact]
    public async Task InFlightAsyncAnalysisRetainsCapturedSnapshot()
    {
        var provider = new DelayedProvider();
        var store = new InMemoryDetectorPolicyStore(Scope);
        var manager = await DetectorPolicyManager.LoadAsync(store);
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce });
        var input = Context("person@example.org");
        var pending = detector.AnalyzeAsyncWithPolicy(input, provider, manager.Current);
        await provider.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var policy = new DetectorPolicy(overrides: new[] { new RuleOverride(ReasonCode.DomainNotFound, RuleAction.Disabled, 0) });
        await manager.PublishAsync(0, policy, "staff-1");
        provider.Complete.SetResult(new DomainIntelligenceResult(mailRouting: MailRoutingStatus.DomainNotFound));
        var result = await pending;
        Assert.Equal(0L, result.PolicyVersion);
        Assert.Equal(SpamDecision.Review, result.Decision);
    }

    private sealed class DelayedProvider : IDomainIntelligenceProvider
    {
        public TaskCompletionSource<bool> Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<DomainIntelligenceResult> Complete { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<DomainIntelligenceResult> LookupAsync(string domain, CancellationToken cancellationToken = default)
        { Started.TrySetResult(true); return Complete.Task; }
    }
}
