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
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start, Start.AddYears(401)));
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start, Start.AddDays(18), interval: RegistrationReportInterval.Hourly));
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
    public void AllTimeResolvesBeyondFiveYearsAndKeepsBucketsBounded()
    {
        var old = Start.AddYears(-9);
        var all = new RegistrationReportQuery(RegistrationReportQuery.EarliestReportingHour, Start.AddHours(1), allRetained: true);
        var resolved = all.ResolveRetainedRange(old);
        Assert.Equal(old, resolved.From);
        Assert.Equal(RegistrationReportInterval.Yearly, resolved.EffectiveInterval);
        Assert.Equal(10, resolved.Buckets().Count);
        var report = new RegistrationReportPage(Array.Empty<RegistrationReportRow>(),
            new[] { new RegistrationReportHour(RegistrationReportQuery.BucketStart(old, RegistrationReportInterval.Yearly), RegistrationOutcome.Blocked, 4) },
            Array.Empty<string>(), false, "Test", effectiveFrom: old);
        string csv = RegistrationReportCsv.Analytics(report, all);
        Assert.Contains(old.ToString("yyyy-MM-dd"), csv);
        Assert.Contains(",4,", csv);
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
        Assert.Equal(4L, first.MatchingDetails);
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
    public void CalendarIntervalsAndRetainedRangeAreBounded()
    {
        Assert.Equal(RegistrationReportInterval.Daily, new RegistrationReportQuery(Start, Start.AddDays(7)).EffectiveInterval);
        Assert.Equal(RegistrationReportInterval.Weekly, new RegistrationReportQuery(Start, Start.AddDays(90)).EffectiveInterval);
        Assert.Equal(RegistrationReportInterval.Monthly, new RegistrationReportQuery(Start, Start.AddYears(1)).EffectiveInterval);
        var sunday = new DateTimeOffset(2026, 6, 7, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal(Start.Date, RegistrationReportQuery.BucketStart(sunday, RegistrationReportInterval.Weekly).Date);
        var leap = new DateTimeOffset(2028, 2, 29, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal(leap.AddDays(1), RegistrationReportQuery.NextBucket(
            RegistrationReportQuery.BucketStart(leap, RegistrationReportInterval.Monthly), RegistrationReportInterval.Monthly));
        Assert.Equal(new DateTimeOffset(2028, 1, 1, 0, 0, 0, TimeSpan.Zero),
            RegistrationReportQuery.BucketStart(leap, RegistrationReportInterval.Yearly));
        var max = new RegistrationReportQuery(Start.AddMonths(-60), Start.AddHours(1), allRetained: true);
        Assert.Equal(Start.AddDays(-3), max.ResolveRetainedRange(Start.AddDays(-3)).From);
        Assert.Equal(Start, max.ResolveRetainedRange(null).From);
        Assert.Throws<ArgumentException>(() => new RegistrationReportQuery(Start, Start.AddHours(1),
            interval: RegistrationReportInterval.Daily, allRetained: true));
        Assert.Equal(1000, new RegistrationReportQuery(Start, Start.AddHours(1), pageSize: 1000, exportDetails: true).PageSize);
        Assert.Throws<ArgumentOutOfRangeException>(() => new RegistrationReportQuery(Start, Start.AddHours(1),
            pageSize: 1001, exportDetails: true));
    }

    [Fact]
    public async Task LocalMonthlyAndMaxTotalsPreserveRetainedHistory()
    {
        var time = Start.AddMonths(1).AddHours(-13);
        var first = time;
        var audit = new RegistrationAudit(clock: () => time);
        audit.Record(AuditOutcome.Admitted);
        time = time.AddHours(2);
        audit.Record(AuditOutcome.RateLimited);
        audit.Record(AuditOutcome.Rejected);
        var monthly = await audit.ReadAsync(new RegistrationReportQuery(first, time.AddHours(1),
            interval: RegistrationReportInterval.Monthly));
        Assert.Equal(3L, monthly.Hours.Sum(h => h.Attempts));
        Assert.Equal(2, monthly.Hours.Select(h => h.Hour).Distinct().Count());
        Assert.Equal(2L, monthly.MatchingDetails);
        var max = await audit.ReadAsync(new RegistrationReportQuery(time.AddMonths(-60), time.AddHours(1), allRetained: true));
        Assert.Equal(first, max.EffectiveFrom);
        Assert.Equal(3L, max.Hours.Sum(h => h.Attempts));
    }

    [Fact]
    public async Task LocalExportGoesBeyondOneThousandAndHonorsFilterAndRequestedCount()
    {
        var audit = new RegistrationAudit(capacity: 1500, clock: () => Start);
        for (int i = 0; i < 1205; i++) audit.Record(AuditOutcome.Rejected);
        audit.Record(AuditOutcome.Admitted);
        audit.Record(AuditOutcome.RateLimited);
        var query = new RegistrationReportQuery(Start, Start.AddHours(1), RegistrationOutcome.Blocked, offset: 25);
        var ids = new List<Guid>();
        await foreach (var row in audit.ExportAsync(query))
        {
            Assert.Equal(RegistrationOutcome.Blocked, row.Outcome);
            ids.Add(row.AttemptId);
        }
        Assert.Equal(1205, ids.Count);
        Assert.Equal(ids.Count, ids.Distinct().Count());
        var first = new List<Guid>();
        await foreach (var row in audit.ExportAsync(query, 3)) first.Add(row.AttemptId);
        Assert.Equal(ids.Take(3), first);
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var _ in audit.ExportAsync(query, cancellationToken: cancelled.Token)) { }
        });
    }

    [Fact]
    public void CsvExportsEscapeFormulaLikeContactsAndRespectContactPrivacy()
    {
        var row = new RegistrationReportRow(Guid.NewGuid(), Start, RegistrationOutcome.Blocked,
            "=1+1", "+12025550123", "quoted\"value", 100, "Reject", "Reject", "Enforce",
            "NotAttempted", "Unknown", null, 0, new[] { new RegistrationReportFinding("InvalidPhoneFormat", 100, true) });
        var hours = new[] { new RegistrationReportHour(Start, RegistrationOutcome.Blocked, 3) };
        var report = new RegistrationReportPage(new[] { row }, hours, Array.Empty<string>(), false,
            "test", canSearchContacts: true, matchingDetails: 1);
        var csv = RegistrationReportCsv.Details(report);
        Assert.Contains("\"'=1+1\"", csv);
        Assert.Contains("\"'+12025550123\"", csv);
        Assert.Contains("\"quoted\"\"value\"", csv);
        Assert.Contains("InvalidPhoneFormat (100) [hard]", csv);
        var hidden = new RegistrationReportPage(new[] { row }, hours, Array.Empty<string>(), false, "test");
        Assert.DoesNotContain("=1+1", RegistrationReportCsv.Details(hidden));
        Assert.DoesNotContain("12025550123", RegistrationReportCsv.Details(hidden));
        var analytics = RegistrationReportCsv.Analytics(report, new RegistrationReportQuery(Start, Start.AddHours(2)));
        Assert.StartsWith("BucketStartUtc,BucketEndUtc,Total,", analytics);
        Assert.Contains("2026-06-01T12:00:00Z,2026-06-01T13:00:00Z,3,", analytics);
        Assert.Contains("2026-06-01T13:00:00Z,2026-06-01T14:00:00Z,0,", analytics);
        Assert.DoesNotContain("=1+1", analytics);
        var oversized = new RegistrationReportPage(new[] { row }, hours, Array.Empty<string>(), true,
            "test", matchingDetails: 1001);
        Assert.Throws<ArgumentException>(() => RegistrationReportCsv.Details(oversized));
        Assert.Contains(row.AttemptId.ToString(), RegistrationReportCsv.CurrentPage(oversized));
        Assert.DoesNotContain("12025550123", RegistrationReportCsv.DetailLine(row, includeContacts: false));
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
