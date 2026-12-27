using SpamShield.Events;
using Xunit;

namespace SpamShield.Tests;

public sealed class ReportingRetentionSettingsTests
{
    [Fact]
    public async Task DefaultsAndValidChangesPreserveAnalyticsRetention()
    {
        var store = new InMemoryReportingRetentionSettingsStore("deployment-a");
        var initial = await store.ReadAsync();
        Assert.Equal(30, initial.DetailDays);
        Assert.Equal(13, initial.AnalyticsMonths);
        Assert.Equal(1L, initial.Version);
        var updated = Assert.IsType<ReportingRetentionSettings>(
            await store.TrySaveAsync(initial.Version, 90, false, "admin"));
        Assert.Equal(90, updated.DetailDays);
        Assert.Equal(13, updated.AnalyticsMonths);
        Assert.Equal(2L, updated.Version);
        Assert.Equal("admin", updated.SavedBy);
        Assert.Equal(updated.Version, (await store.TrySaveAsync(updated.Version, 90, false, "admin"))!.Version);
    }

    [Fact]
    public async Task ReductionsRequireConfirmationAndCurrentVersion()
    {
        var store = new InMemoryReportingRetentionSettingsStore("deployment-a");
        var other = new InMemoryReportingRetentionSettingsStore("deployment-b");
        Assert.NotNull(await store.TrySaveAsync(1, 180, false, "admin"));
        Assert.Null(await store.TrySaveAsync(2, 30, false, "admin"));
        Assert.Null(await store.TrySaveAsync(1, 30, true, "admin"));
        Assert.Equal(180, (await store.ReadAsync()).DetailDays);
        Assert.NotNull(await store.TrySaveAsync(2, 30, true, "admin"));
        Assert.Equal(3L, (await store.ReadAsync()).Version);
        Assert.Equal(1L, (await other.ReadAsync()).Version);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(7)]
    [InlineData(29)]
    [InlineData(366)]
    public void RejectsUnsafeReceiptLifetime(int days) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => ReportingRetentionSettings.ValidateDetailDays(days));

    [Fact]
    public void RejectsTooShortChartLifetimeAndWrongDeployment()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new ReportingRetentionSettings("deployment", 1, 365, 12, DateTimeOffset.UtcNow, "admin"));
        Assert.Throws<ArgumentException>(() => new InMemoryReportingRetentionSettingsStore("other deployment"));
    }
}
