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
    public void DisplayedDefaultsFollowTheActualHostAndActiveThreshold()
    {
        var defaults = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce });
        Assert.Equal(35, defaults.DefaultReviewThreshold);
        Assert.Equal(RuleAction.Block, defaults.GetDefaultRule(ReasonCode.DisposableEmailDomain).Action);
        Assert.Equal(65, defaults.GetDefaultRule(ReasonCode.DisposableEmailDomain).Score);
        var custom = new SpamDetector(new ShieldOptions
        {
            Mode = ShieldMode.Monitor, ReviewThreshold = 61, RejectKnownDisposableDomains = false
        });
        Assert.Equal(ShieldMode.Monitor, custom.Mode);
        Assert.Equal(61, custom.DefaultReviewThreshold);
        Assert.Equal(RuleAction.Score, custom.GetDefaultRule(ReasonCode.DisposableEmailDomain).Action);
        Assert.Equal(61, custom.GetDefaultRule(ReasonCode.Nanp555Exchange).Score);
        Assert.Equal(72, custom.GetDefaultRule(ReasonCode.Nanp555Exchange, new DetectorPolicy(72)).Score);
        foreach (var reason in DetectorPolicy.EditableReasons)
            Assert.Equal(reason, custom.GetDefaultRule(reason).Reason);
        var result = custom.Analyze(Context(phone: "+12025552345"));
        foreach (var finding in result.Findings.Where(f => DetectorPolicy.CanEdit(f.Code)))
        {
            var rule = custom.GetDefaultRule(finding.Code);
            Assert.Equal(rule.Score, finding.Score);
            Assert.Equal(rule.Action == RuleAction.Block, finding.HardReject);
        }
    }

    [Fact]
    public void InformationalPhoneDefaultsAndOverridesAgreeWithActualDecisions()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce });
        var national = Context("person@example.org", phone: "020 7946 0958");
        var mixed = Context("person@example.org", phone: "020 7946 0958", cell: "+12025558000");
        var threshold = new DetectorPolicy(60);
        Assert.Equal(0, detector.GetDefaultRule(ReasonCode.UnrecognizedNationalFormat, threshold).Score);
        Assert.Equal(60, detector.GetDefaultRule(ReasonCode.Nanp555Exchange, threshold).Score);
        var info = detector.AnalyzeWithPolicy(national, Revision(threshold));
        Assert.Equal(SpamDecision.Allow, info.Decision);
        Assert.Equal(0, info.RiskScore);
        Assert.Contains(info.Findings, f => f.Code == ReasonCode.UnrecognizedNationalFormat && f.Score == 0);
        var scored = detector.AnalyzeWithPolicy(mixed, Revision(threshold));
        Assert.Equal(SpamDecision.Review, scored.Decision);
        Assert.Equal(60, scored.RiskScore);
        Assert.Contains(scored.Findings, f => f.Code == ReasonCode.Nanp555Exchange && f.Score == 60);

        // Explicit saved policies are not overwritten by the changed host default.
        var explicitReview = new DetectorPolicy(60, new[] {
            new RuleOverride(ReasonCode.UnrecognizedNationalFormat, RuleAction.Review, 0) });
        Assert.Equal(SpamDecision.Review, detector.AnalyzeWithPolicy(national, Revision(explicitReview)).Decision);
        var explicitScore = new DetectorPolicy(60, new[] {
            new RuleOverride(ReasonCode.UnrecognizedNationalFormat, RuleAction.Score, 80) });
        var overridden = detector.AnalyzeWithPolicy(mixed, Revision(explicitScore));
        Assert.Equal(80, overridden.RiskScore);
        Assert.Equal(SpamDecision.Review, overridden.Decision);

        var strict = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, AssumeNanpForNationalPhone = true });
        Assert.Equal(60, strict.GetDefaultRule(ReasonCode.UnrecognizedNationalFormat, threshold).Score);
        Assert.Equal(60, strict.AnalyzeWithPolicy(national, Revision(threshold)).RiskScore);
    }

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
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, AllowPolicyModeOverride = true });
        var input = Context("person@example.org");
        var pending = detector.AnalyzeAsyncWithPolicy(input, provider, manager.Current);
        await provider.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var policy = new DetectorPolicy(ShieldMode.Monitor, null, new[] { new RuleOverride(ReasonCode.DomainNotFound, RuleAction.Disabled, 0) });
        await manager.PublishAsync(0, policy, "staff-1");
        provider.Complete.SetResult(new DomainIntelligenceResult(mailRouting: MailRoutingStatus.DomainNotFound));
        var result = await pending;
        Assert.Equal(0L, result.PolicyVersion);
        Assert.Equal(ShieldMode.Enforce, result.Mode);
        Assert.Equal(SpamDecision.Review, result.Decision);
    }

    [Fact]
    public void ModeOverrideIsExplicitCanonicalAndHostOptIn()
    {
        const string oldPayload = "1;40;DisposableEmailDomain:Review:20";
        Assert.Equal(oldPayload, DetectorPolicy.Decode(oldPayload).Encode());
        Assert.Null(DetectorPolicy.Decode(oldPayload).ModeOverride);
        var policy = new DetectorPolicy(ShieldMode.Monitor, 40,
            new[] { new RuleOverride(ReasonCode.DisposableEmailDomain, RuleAction.Review, 20) });
        Assert.Equal("2;Monitor;40;DisposableEmailDomain:Review:20", policy.Encode());
        Assert.Equal(ShieldMode.Monitor, DetectorPolicy.Decode(policy.Encode()).ModeOverride);
        Assert.Throws<ArgumentException>(() => DetectorPolicy.Decode("2;0;-"));
        Assert.Throws<ArgumentException>(() => DetectorPolicy.Decode("2;monitor;-"));
        Assert.Throws<ArgumentException>(() => DetectorPolicy.Decode("2;Default;-"));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DetectorPolicy((ShieldMode)42, null, null));

        var locked = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce });
        var editable = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, AllowPolicyModeOverride = true });
        var blocked = Context("person@example.org", phone: "123");
        var revision = Revision(policy);
        Assert.Equal(SpamDecision.Reject, locked.AnalyzeWithPolicy(blocked, revision).Decision);
        var observed = editable.AnalyzeWithPolicy(blocked, revision);
        Assert.Equal(SpamDecision.Reject, observed.Recommendation);
        Assert.Equal(SpamDecision.Allow, observed.Decision);
        Assert.Equal(ShieldMode.Monitor, observed.Mode);
        Assert.Equal(SpamDecision.Reject, editable.Analyze(blocked).Decision);
        Assert.Equal(ShieldMode.Enforce, editable.AnalyzeWithPolicy(blocked, DetectorPolicyRevision.BuiltIn(Scope)).Mode);
        var monitorHost = new SpamDetector(new ShieldOptions { AllowPolicyModeOverride = true });
        Assert.Equal(SpamDecision.Reject, monitorHost.AnalyzeWithPolicy(blocked,
            Revision(new DetectorPolicy(ShieldMode.Enforce, null, null))).Decision);
    }

    [Fact]
    public void ReviewApprovalDoesNotChangeRecommendationOrOverrideReject()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce });
        var review = detector.Analyze(Context("person@example.org", "+12025552345"));
        Assert.Equal(SpamDecision.Review, review.Decision);
        Assert.False(review.CanContinueToVerification());
        Assert.True(review.CanContinueToVerification(reviewApprovedByHost: true));
        Assert.Equal(SpamDecision.Review, review.Recommendation);
        Assert.Equal(SpamDecision.Review, review.Decision);
        var reject = detector.Analyze(Context());
        Assert.False(reject.CanContinueToVerification(true));
        var allow = detector.Analyze(Context("person@example.org", "+12022345678"));
        Assert.True(allow.CanContinueToVerification());
        var monitor = new SpamDetector().Analyze(Context());
        Assert.Equal(SpamDecision.Reject, monitor.Recommendation);
        Assert.True(monitor.CanContinueToVerification());
    }

    [Fact]
    public async Task RefreshLoopUpdatesAnotherInstanceAndStopsCleanly()
    {
        var store = new InMemoryDetectorPolicyStore(Scope);
        var writer = await DetectorPolicyManager.LoadAsync(store);
        var reader = await DetectorPolicyManager.LoadAsync(store);
        var next = await writer.PublishAsync(0, new DetectorPolicy(ShieldMode.Monitor, null, null), "staff-1");
        Assert.Equal(0L, reader.Current.Version);
        using var stop = new CancellationTokenSource();
        var loop = reader.RunRefreshLoopAsync(TimeSpan.FromSeconds(15), stop.Token);
        // The in-memory store completes synchronously; the first read occurs before the delay.
        try
        {
            Assert.Equal(next.Version, reader.Current.Version);
            Assert.Equal(ShieldMode.Monitor, reader.Current.Policy.ModeOverride);
            Assert.False(reader.SyncStatus.RefreshFailed);
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                reader.RunRefreshLoopAsync(TimeSpan.FromSeconds(15), stop.Token));
        }
        finally { stop.Cancel(); await loop; }
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            reader.RunRefreshLoopAsync(TimeSpan.Zero, CancellationToken.None));
        await reader.RunRefreshLoopAsync(TimeSpan.FromSeconds(15), stop.Token);
    }

    [Fact]
    public async Task FailedRefreshKeepsLastKnownRevisionAndReportsFailureUntilRecovery()
    {
        var store = new FailingReadStore(Scope);
        var manager = await DetectorPolicyManager.LoadAsync(store);
        await manager.PublishAsync(0, new DetectorPolicy(ShieldMode.Enforce, null, null), "staff-1");
        var before = manager.Current;
        var success = manager.SyncStatus.LastSuccessfulReadUtc;
        store.FailReads = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => manager.RefreshAsync());
        Assert.Same(before, manager.Current);
        Assert.False(manager.TryGetCurrent(TimeSpan.FromMinutes(1), out var historical));
        Assert.Same(before, historical);
        Assert.True(manager.SyncStatus.RefreshFailed);
        Assert.Equal(success, manager.SyncStatus.LastSuccessfulReadUtc);
        store.FailReads = false;
        await manager.RefreshAsync();
        Assert.False(manager.SyncStatus.RefreshFailed);
        Assert.Equal(before.Version, manager.Current.Version);
        Assert.True(manager.TryGetCurrent(TimeSpan.FromMinutes(1), out var recovered));
        Assert.Equal(before.Version, recovered.Version);
    }

    [Fact]
    public async Task StartupAndUnexpectedRevisionChangesFailClosed()
    {
        var store = new FailingReadStore(Scope) { FailReads = true };
        await Assert.ThrowsAsync<InvalidOperationException>(() => DetectorPolicyManager.LoadAsync(store));
        store.FailReads = false;
        store.ReadOverride = DetectorPolicyRevision.BuiltIn("different-scope");
        await Assert.ThrowsAsync<InvalidOperationException>(() => DetectorPolicyManager.LoadAsync(store));
        store.ReadOverride = null;
        var manager = await DetectorPolicyManager.LoadAsync(store);
        Assert.True(manager.TryGetCurrent(TimeSpan.FromMinutes(1), out _));
        var next = await manager.PublishAsync(0, new DetectorPolicy(ShieldMode.Monitor, null, null), "staff-1");
        foreach (var corrupt in new[]
        {
            DetectorPolicyRevision.BuiltIn(Scope),
            new DetectorPolicyRevision(Scope, next.Version, DetectorPolicy.Default, "staff-1", next.CreatedUtc),
            new DetectorPolicyRevision(Scope, next.Version, next.Policy, "different-actor", next.CreatedUtc)
        })
        {
            store.ReadOverride = corrupt;
            await Assert.ThrowsAsync<InvalidOperationException>(() => manager.RefreshAsync());
            Assert.False(manager.TryGetCurrent(TimeSpan.FromMinutes(1), out var last));
            Assert.Same(next, last);
        }
        store.ReadOverride = null;
        await manager.RefreshAsync();
        Assert.True(manager.TryGetCurrent(TimeSpan.FromMinutes(1), out _));
        await Task.Delay(30);
        Assert.False(manager.TryGetCurrent(TimeSpan.FromMilliseconds(1), out _));
    }

    [Fact]
    public async Task UncertainCommitRequiresConfirmedRefreshRatherThanFallback()
    {
        var store = new FailingReadStore(Scope) { FailAfterPublish = true };
        var manager = await DetectorPolicyManager.LoadAsync(store);
        var monitor = new DetectorPolicy(ShieldMode.Monitor, null, null);
        await Assert.ThrowsAsync<InvalidOperationException>(() => manager.PublishAsync(0, monitor, "staff-1"));
        Assert.False(manager.TryGetCurrent(TimeSpan.FromMinutes(1), out var last));
        Assert.Equal(0L, last.Version);
        store.FailAfterPublish = false;
        await manager.RefreshAsync();
        Assert.True(manager.TryGetCurrent(TimeSpan.FromMinutes(1), out var current));
        Assert.Equal(1L, current.Version);
        Assert.Equal(ShieldMode.Monitor, current.Policy.ModeOverride);
    }

    private sealed class FailingReadStore : IDetectorPolicyStore
    {
        private readonly InMemoryDetectorPolicyStore _inner;

        public FailingReadStore(string scope)
        {
            _inner = new InMemoryDetectorPolicyStore(scope);
        }
        public bool FailReads { get; set; }
        public bool FailAfterPublish { get; set; }
        public DetectorPolicyRevision? ReadOverride { get; set; }
        public string Scope => _inner.Scope;
        public string BindingKey => _inner.BindingKey;
        public Task<DetectorPolicyRevision> ReadCurrentAsync(CancellationToken ct = default) =>
            FailReads ? Task.FromException<DetectorPolicyRevision>(new InvalidOperationException("Synthetic outage")) : ReadOverride is { } revision ? Task.FromResult(revision) : _inner.ReadCurrentAsync(ct);
        public Task<DetectorPolicyRevision?> ReadVersionAsync(long version, CancellationToken ct = default) => _inner.ReadVersionAsync(version, ct);
        public Task<IReadOnlyList<DetectorPolicyRevision>> ReadHistoryAsync(CancellationToken ct = default) => _inner.ReadHistoryAsync(ct);
        public async Task<DetectorPolicyRevision> PublishAsync(long expectedVersion, DetectorPolicy policy, string actor,
            long? restoreVersion = null, CancellationToken ct = default)
        {
            var result = await _inner.PublishAsync(expectedVersion, policy, actor, restoreVersion, ct);
            if (FailAfterPublish) throw new InvalidOperationException("Synthetic lost commit response");
            return result;
        }
    }

    private sealed class DelayedProvider : IDomainIntelligenceProvider
    {
        public TaskCompletionSource<bool> Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<DomainIntelligenceResult> Complete { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<DomainIntelligenceResult> LookupAsync(string domain, CancellationToken cancellationToken = default)
        { Started.TrySetResult(true); return Complete.Task; }
    }
}
