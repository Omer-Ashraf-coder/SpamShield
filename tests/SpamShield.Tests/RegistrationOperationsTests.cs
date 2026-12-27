using SpamShield.Events;
using Xunit;

namespace SpamShield.Tests;

public sealed class RegistrationOperationsTests
{
    [Fact]
    public void OnlyCompletedHoursContributeAndAlertUsesLatestCompleteHour()
    {
        var until = new DateTimeOffset(2026, 12, 26, 12, 42, 0, TimeSpan.Zero);
        var hour = RegistrationReportQuery.Hour(until);
        var report = new RegistrationOperationsActivity(until, new[]
        {
            new RegistrationReportHour(hour.AddHours(-25), RegistrationOutcome.Blocked, 999),
            new RegistrationReportHour(hour.AddHours(-24), RegistrationOutcome.Allowed, 11),
            new RegistrationReportHour(hour.AddHours(-2), RegistrationOutcome.Blocked, 200),
            new RegistrationReportHour(hour.AddHours(-1), RegistrationOutcome.Blocked, 3),
            new RegistrationReportHour(hour.AddHours(-1), RegistrationOutcome.RateLimited, 7),
            new RegistrationReportHour(hour.AddHours(-1), RegistrationOutcome.Allowed, 20),
            new RegistrationReportHour(hour, RegistrationOutcome.RateLimited, 999)
        }, 10);
        Assert.Equal(hour, report.Until);
        Assert.Equal(hour.AddHours(-24), report.From);
        Assert.Equal(241L, report.Total);
        Assert.Equal(10L, report.LatestHourBlockedOrLimited);
        Assert.True(report.Alert);
        Assert.Collection(report.AlertHours,
            a => { Assert.Equal(hour.AddHours(-1), a.HourStart); Assert.Equal(hour, a.HourEnd); Assert.Equal(10L, a.RejectedOrLimited); },
            a => { Assert.Equal(hour.AddHours(-2), a.HourStart); Assert.Equal(200L, a.RejectedOrLimited); });
        Assert.Equal(0L, report.Outcomes[RegistrationOutcome.Held]);
    }

    [Fact]
    public void EarlierAlertRemainsVisibleWhenLatestHourIsQuiet()
    {
        var hour = RegistrationReportQuery.Hour(DateTimeOffset.UtcNow);
        var report = new RegistrationOperationsActivity(hour, new[]
        {
            new RegistrationReportHour(hour.AddHours(-3), RegistrationOutcome.Blocked, 100),
            new RegistrationReportHour(hour.AddHours(-1), RegistrationOutcome.RateLimited, 5)
        });
        Assert.False(report.Alert);
        Assert.Equal(hour.AddHours(-3), Assert.Single(report.AlertHours).HourStart);
    }

    [Fact]
    public void EmptyAndUnavailableAreDifferentAndCountersSaturate()
    {
        var hour = RegistrationReportQuery.Hour(DateTimeOffset.UtcNow);
        var empty = new RegistrationOperationsActivity(hour, Array.Empty<RegistrationReportHour>());
        Assert.Null(empty.VelocityCapacityAttempts);
        Assert.False(empty.Alert);
        Assert.Empty(empty.AlertHours);
        Assert.Equal(0L, empty.Total);
        var missing = new RegistrationOperationsSnapshot(hour, ReportingConnectionHealth.ConnectionUnavailable);
        Assert.Null(missing.Activity);
        Assert.Null(missing.Storage);
        Assert.Null(missing.Retention);
        var huge = new RegistrationOperationsActivity(hour, new[]
        {
            new RegistrationReportHour(hour.AddHours(-1), RegistrationOutcome.RateLimited, long.MaxValue),
            new RegistrationReportHour(hour.AddHours(-1), RegistrationOutcome.RateLimited, 1)
        });
        Assert.Equal(long.MaxValue, huge.Total);
        Assert.Equal(long.MaxValue, huge.LatestHourBlockedOrLimited);
        Assert.Equal(long.MaxValue, Assert.Single(huge.AlertHours).RejectedOrLimited);
    }

    [Fact]
    public void RetentionBacklogReflectsEachTableAndDoesNotImplySchedulerSuccess()
    {
        Assert.False(new ReportingRetentionStatus(30, 13, false, false, false).HasBacklog);
        Assert.True(new ReportingRetentionStatus(30, 13, false, false, true).HasBacklog);
        Assert.Throws<ArgumentOutOfRangeException>(() => new ReportingRetentionStatus(29, 13, false, false, false));
    }
}
