using SpamShield.Dashboard;
using Xunit;

namespace SpamShield.Tests;

public sealed class RegistrationAuditTests
{
    [Fact]
    public void ActualOutcomeAndRecommendationAreIndependentAndMasked()
    {
        var ctx = new RegistrationContext("not-for-logs@example.org", "+12025550123");
        var detection = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Monitor }).Analyze(ctx);
        var audit = new RegistrationAudit();
        audit.Record(AuditOutcome.Admitted, ctx, detection);
        audit.Record(AuditOutcome.ReviewHeld, ctx, detection);
        var snapshot = audit.Snapshot();
        Assert.Equal(1, snapshot.Counts[AuditOutcome.Admitted]);
        Assert.Equal(0, snapshot.Counts[AuditOutcome.Rejected]);
        Assert.Equal(2, snapshot.Recent.Count);
        var item = Assert.Single(snapshot.Recent, e => e.Outcome == AuditOutcome.ReviewHeld);
        Assert.Equal(SpamDecision.Reject, Assert.Single(snapshot.Recent, e => e.Outcome == AuditOutcome.Admitted).Recommendation);
        Assert.Equal(AuditOutcome.ReviewHeld, item.Outcome);
        Assert.Equal(SpamDecision.Reject, item.Recommendation);
        Assert.Equal("•••@example.org", item.Email);
        Assert.Equal("•••• 0123", item.Phone);
    }

    [Fact]
    public void ExplicitStaffContactModePreservesAllThreeFields()
    {
        var audit = new RegistrationAudit(includeContactDetails: true);
        audit.Record(AuditOutcome.Rejected, new RegistrationContext("sample@example.org", "(202) 555-0123", "+12025550124"));
        var item = Assert.Single(audit.Snapshot().Recent);
        Assert.Equal("sample@example.org", item.Email);
        Assert.Equal("(202) 555-0123", item.Phone);
        Assert.Equal("+12025550124", item.Cell);
    }

    [Fact]
    public void FullContactModeStillBoundsAndNeutralizesUnsafeCharacters()
    {
        var audit = new RegistrationAudit(includeContactDetails: true);
        audit.Record(AuditOutcome.Rejected, new RegistrationContext(new string('a', 321), "12\r\n34", "555\u202E123"));
        var item = Assert.Single(audit.Snapshot().Recent);
        Assert.Equal("(too long)", item.Email);
        Assert.Equal("12��34", item.Phone);
        Assert.Equal("555�123", item.Cell);
    }

    [Fact]
    public void DefaultStillMasksPhoneAndCellSeparately()
    {
        var audit = new RegistrationAudit();
        audit.Record(AuditOutcome.Rejected, new RegistrationContext("sample@example.org", "2025550123", "2025550124"));
        var item = Assert.Single(audit.Snapshot().Recent);
        Assert.Equal("•••@example.org", item.Email);
        Assert.Equal("•••• 0123", item.Phone);
        Assert.Equal("•••• 0124", item.Cell);
    }

    [Fact]
    public void BoundedAndExpiredDetailsLeaveLifetimeCounts()
    {
        var time = DateTimeOffset.UtcNow;
        var audit = new RegistrationAudit(2, TimeSpan.FromMinutes(1), () => time);
        for (int i = 0; i < 3; i++) audit.Record(AuditOutcome.Rejected);
        Assert.Equal(2, audit.Snapshot().Recent.Count);
        Assert.Equal(1, audit.Snapshot().Evicted);
        time = time.AddMinutes(1);
        Assert.Empty(audit.Snapshot().Recent);
        Assert.Equal(3, audit.Snapshot().Evicted);
        Assert.Equal(3, audit.Snapshot().Counts[AuditOutcome.Rejected]);
    }

    [Fact]
    public void ConcurrentUpdatesRemainBoundedAndAccurate()
    {
        var audit = new RegistrationAudit(50);
        Parallel.For(0, 1_000, _ => audit.Record(AuditOutcome.SendDenied));
        var result = audit.Snapshot();
        Assert.Equal(1_000, result.Counts[AuditOutcome.SendDenied]);
        Assert.Equal(50, result.Recent.Count);
        Assert.Equal(950, result.Evicted);
    }

    [Fact]
    public void MalformedContactDoesNotAppearInHistory()
    {
        var audit = new RegistrationAudit();
        audit.Record(AuditOutcome.Rejected, new RegistrationContext("x@<script>.example", "secret"));
        var item = Assert.Single(audit.Snapshot().Recent);
        Assert.Equal("(masked)", item.Email);
        Assert.Equal("(masked)", item.Phone);
    }

    [Fact]
    public void AcceptedAndRateLimitedTrafficCannotEvictRejections()
    {
        var audit = new RegistrationAudit(2);
        audit.Record(AuditOutcome.Rejected);
        for (int i = 0; i < 20; i++)
        {
            audit.Record(AuditOutcome.Admitted);
            audit.Record(AuditOutcome.RateLimited);
        }
        var snapshot = audit.Snapshot();
        Assert.Single(snapshot.Recent, e => e.Outcome == AuditOutcome.Rejected);
        Assert.Equal(2, snapshot.Recent.Count(e => e.Outcome == AuditOutcome.Admitted));
        Assert.Equal(20, snapshot.Counts[AuditOutcome.RateLimited]);
        Assert.Equal(2, snapshot.Recent.Count(e => e.Outcome == AuditOutcome.RateLimited));
    }

    [Fact]
    public void CapacityWarningIncludesCurrentHourAndSurvivesDetailEviction()
    {
        var now = new DateTimeOffset(2026, 12, 27, 3, 5, 0, TimeSpan.Zero);
        var audit = new RegistrationAudit(1, clock: () => now);
        var detector = new SpamDetector(new ShieldOptions { MaxTrackedIps = 1 }, clock: () => now);
        var first = new RegistrationContext("u@example.org", trustedClientIp: System.Net.IPAddress.Parse("192.0.2.1"));
        var other = new RegistrationContext("u@example.org", trustedClientIp: System.Net.IPAddress.Parse("198.51.100.1"));
        detector.Analyze(first);
        var result = detector.Analyze(other);
        audit.Record(AuditOutcome.Admitted, other, result);
        audit.Record(AuditOutcome.Admitted, first, detector.Analyze(first));
        Assert.Equal(1L, audit.ReadOperations().Activity!.VelocityCapacityAttempts);
        now = now.AddHours(25);
        Assert.Equal(0L, audit.ReadOperations().Activity!.VelocityCapacityAttempts);
    }
}
