using System;
using System.Threading;
using System.Threading.Tasks;

namespace SpamShield.Events;

/// <summary>Deployment-wide reporting retention, not enforcement state. One current revision per deployment.</summary>
public sealed class ReportingRetentionSettings
{
    public const int DefaultDetailDays = 30;
    public const int DefaultAnalyticsMonths = 0; // 0 = no automatic chart expiry
    public string DeploymentId { get; }
    public long Version { get; }
    public int DetailDays { get; }
    public int AnalyticsMonths { get; }
    public DateTimeOffset SavedUtc { get; }
    public string SavedBy { get; }

    public ReportingRetentionSettings(string deploymentId, long version, int detailDays, int analyticsMonths,
        DateTimeOffset savedUtc, string savedBy)
    {
        ValidateDeployment(deploymentId);
        ValidateDetailDays(detailDays);
        // Zero keeps chart totals until a DBA explicitly chooses a finite window.
        // Thirteen calendar months cover every permitted detail window.
        if (analyticsMonths != 0 && (analyticsMonths < 13 || analyticsMonths > 60)) throw new ArgumentOutOfRangeException(nameof(analyticsMonths));
        if (version < 1) throw new ArgumentOutOfRangeException(nameof(version));
        ValidateActor(savedBy);
        DeploymentId = deploymentId; Version = version; DetailDays = detailDays;
        AnalyticsMonths = analyticsMonths; SavedUtc = savedUtc.ToUniversalTime(); SavedBy = savedBy;
    }

    public static void ValidateDetailDays(int days)
    {
        // The writer accepts retries for 30 days; shorter receipt retention can double-count them.
        if (days < 30 || days > 365) throw new ArgumentOutOfRangeException(nameof(days));
    }

    public static void ValidateDeployment(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 64) throw new ArgumentException("Invalid deployment ID.", nameof(value));
        foreach (char c in value)
            if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' && c != '_')
                throw new ArgumentException("Invalid deployment ID.", nameof(value));
    }

    public static void ValidateActor(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 128) throw new ArgumentException("Invalid administrator ID.", nameof(value));
        foreach (char c in value)
            if (char.IsControl(c)) throw new ArgumentException("Invalid administrator ID.", nameof(value));
    }
}

/// <summary>Bound to a trusted deployment. Saves never delete data. A null save result is a conflict or missing confirmation.</summary>
public interface IReportingRetentionSettingsStore
{
    string DeploymentId { get; }
    Task<ReportingRetentionSettings> ReadAsync(CancellationToken cancellationToken = default);
    Task<ReportingRetentionSettings?> TrySaveAsync(long expectedVersion, int detailDays, bool confirmShortening,
        string actor, CancellationToken cancellationToken = default);
}

/// <summary>For synthetic previews/tests only; does not schedule or simulate deletion.</summary>
public sealed class InMemoryReportingRetentionSettingsStore : IReportingRetentionSettingsStore
{
    private readonly object _gate = new object();
    private ReportingRetentionSettings _current;
    public string DeploymentId { get; }

    public InMemoryReportingRetentionSettingsStore(string deploymentId)
    {
        DeploymentId = deploymentId;
        _current = new ReportingRetentionSettings(deploymentId, 1, ReportingRetentionSettings.DefaultDetailDays,
            ReportingRetentionSettings.DefaultAnalyticsMonths, DateTimeOffset.UtcNow, "system");
    }

    public Task<ReportingRetentionSettings> ReadAsync(CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(_current);
        }
    }

    public Task<ReportingRetentionSettings?> TrySaveAsync(long expectedVersion, int detailDays, bool confirmShortening,
        string actor, CancellationToken cancellationToken = default)
    {
        ReportingRetentionSettings.ValidateDetailDays(detailDays);
        ReportingRetentionSettings.ValidateActor(actor);
        if (expectedVersion < 1) throw new ArgumentOutOfRangeException(nameof(expectedVersion));
        lock (_gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_current.Version != expectedVersion || (detailDays < _current.DetailDays && !confirmShortening))
                return Task.FromResult<ReportingRetentionSettings?>(null);
            if (detailDays != _current.DetailDays)
                _current = new ReportingRetentionSettings(DeploymentId, checked(expectedVersion + 1), detailDays,
                    _current.AnalyticsMonths, DateTimeOffset.UtcNow, actor);
            return Task.FromResult<ReportingRetentionSettings?>(_current);
        }
    }
}
