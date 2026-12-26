using SpamShield.Dashboard;
using SpamShield.Events;
using SpamShield.SqlServer;
using Xunit;

namespace SpamShield.Tests;

public sealed class RegistrationReportQueryTests
{
    private static readonly DateTimeOffset Start = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void QueryBoundsAndContactPrivacyAreValidated()
    {
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start, Start));
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start, Start.AddDays(8)));
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start.AddMinutes(1), Start.AddHours(1)));
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start, Start.AddHours(1), minimumRisk: 70, maximumRisk: 20));
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start, Start.AddHours(1), emailDomain: "private@example.org"));
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start, Start.AddHours(1), phoneLastFour: "2025550123"));
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start, Start.AddHours(1), reasons: new[] { "X' OR 1=1" }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RegistrationReportQuery(Start, Start.AddHours(1), offset: 10001));
        Assert.Throws<ArgumentOutOfRangeException>(() => new RegistrationReportQuery(Start, Start.AddHours(1), pageSize: 101));
        var query = new RegistrationReportQuery(Start, Start.AddHours(1), reasons: new[] { "ReasonA", "ReasonA" }, emailDomain: "EXAMPLE.ORG");
        Assert.Single(query.Reasons);
        Assert.Equal("example.org", query.EmailDomain);
    }

    [Fact]
    public async Task LocalReportIncludesAcceptedMonitorFindingsAndFiltersActualOutcomes()
    {
        var audit = new RegistrationAudit(clock: () => Start);
        var context = new RegistrationContext("synthetic@yopmail.com", "invalid");
        var result = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Monitor }).Analyze(context);
        audit.Record(AuditOutcome.Admitted, context, result);
        audit.Record(AuditOutcome.Rejected);
        audit.Record(AuditOutcome.RateLimited);
        var all = await audit.ReadAsync(new RegistrationReportQuery(Start, Start.AddHours(1)));
        Assert.Equal(2, all.Rows.Count);
        Assert.Equal(3L, all.Hours.Sum(h => h.Attempts));
        var accepted = Assert.Single(all.Rows, row => row.Outcome == RegistrationOutcome.Allowed);
        Assert.Equal("Reject", accepted.Recommendation);
        Assert.Equal("Allow", accepted.DetectorDecision);
        Assert.Equal("Monitor", accepted.Mode);
        Assert.Contains(accepted.Findings, f => f.Code == "DisposableEmailDomain");
        var filtered = await audit.ReadAsync(new RegistrationReportQuery(Start, Start.AddHours(1), RegistrationOutcome.Allowed,
            new[] { "DisposableEmailDomain", "NonexistentReason" }, emailDomain: "yopmail.com"));
        Assert.Equal(accepted.AttemptId, Assert.Single(filtered.Rows).AttemptId);
        Assert.Equal(3L, filtered.Hours.Sum(h => h.Attempts));
        Assert.Contains("DisposableEmailDomain", filtered.AvailableReasons);
        var blocked = await audit.ReadAsync(new RegistrationReportQuery(Start, Start.AddHours(1), RegistrationOutcome.Blocked,
            minimumRisk: 0));
        Assert.Empty(blocked.Rows); // null risk is not a 0 result
    }

    [Fact]
    public async Task LocalReportPaginatesAndSearchesPhoneAndCellWithoutFullContactTerms()
    {
        var audit = new RegistrationAudit(clock: () => Start);
        for (int i = 0; i < 4; i++)
            audit.Record(AuditOutcome.Admitted, new RegistrationContext("synthetic@example.org", "2025550123", "2025550124"));
        var first = await audit.ReadAsync(new RegistrationReportQuery(Start, Start.AddHours(1), phoneLastFour: "0124", pageSize: 2));
        var second = await audit.ReadAsync(new RegistrationReportQuery(Start, Start.AddHours(1), phoneLastFour: "0124", pageSize: 2, offset: 2));
        Assert.True(first.HasMore);
        Assert.False(second.HasMore);
        Assert.Equal(2, first.Rows.Count);
        Assert.Equal(2, second.Rows.Count);
        Assert.Empty(first.Rows.Select(r => r.AttemptId).Intersect(second.Rows.Select(r => r.AttemptId)));
        Assert.All(first.Rows.Concat(second.Rows), row => Assert.Equal("•••@example.org", row.Email));
        var empty = await audit.ReadAsync(new RegistrationReportQuery(Start, Start.AddHours(1), phoneLastFour: "0000"));
        Assert.Empty(empty.Rows);
        Assert.Equal(4L, empty.Hours.Sum(h => h.Attempts));
    }

    [Fact]
    public async Task DetailExpiryDoesNotEraseHourlyTotalsAndHoursAreBounded()
    {
        var time = Start;
        var audit = new RegistrationAudit(capacity: 1, retention: TimeSpan.FromMinutes(1), clock: () => time);
        audit.Record(AuditOutcome.Admitted);
        audit.Record(AuditOutcome.Admitted);
        time = time.AddHours(1);
        var report = await audit.ReadAsync(new RegistrationReportQuery(Start, Start.AddHours(2)));
        Assert.Empty(report.Rows);
        Assert.Equal(2L, Assert.Single(report.Hours).Attempts);
        time = time.AddDays(8);
        audit.Record(AuditOutcome.Rejected);
        Assert.Equal(RegistrationOutcome.Blocked, Assert.Single(audit.Snapshot().Hours).Outcome);
    }

    [Fact]
    public async Task SqlReaderRequiresTrustedScopeAndRejectsContactSearchBeforeOpeningConnection()
    {
        Assert.Throws<ArgumentException>(() => new SqlServerRegistrationReportReader(
            () => throw new InvalidOperationException(), "deployment", ""));
        var reader = new SqlServerRegistrationReportReader(
            () => throw new InvalidOperationException("Must not open connection"), "deployment", "scope");
        await Assert.ThrowsAsync<ArgumentException>(() => reader.ReadAsync(new RegistrationReportQuery(Start, Start.AddHours(1),
            emailDomain: "example.org")));
    }
}
