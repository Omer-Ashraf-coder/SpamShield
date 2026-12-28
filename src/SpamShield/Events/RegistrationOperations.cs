using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;

namespace SpamShield.Events;

public enum ReportingConnectionHealth
{
    LocalMemory, Disabled, Ready, ConnectionUnavailable, TimedOut, SchemaUnavailable, InsufficientPermissions, Unknown
}

/// <summary>One worker's delivery observations since startup, not unique persisted attempts.</summary>
public sealed class ReportingDeliveryStatus
{
    public long WrittenAttempts { get; }
    public long FailedAttempts { get; }
    public long DroppedAttempts { get; }
    public long InvalidEvents { get; }
    public long PendingRateLimited { get; }
    public ReportingDeliveryStatus(long writtenAttempts, long failedAttempts, long droppedAttempts,
        long invalidEvents, long pendingRateLimited)
    {
        if (new[] {writtenAttempts, failedAttempts, droppedAttempts, invalidEvents, pendingRateLimited}.Any(n => n < 0))
            throw new ArgumentOutOfRangeException(nameof(writtenAttempts));
        WrittenAttempts = writtenAttempts; FailedAttempts = failedAttempts; DroppedAttempts = droppedAttempts;
        InvalidEvents = invalidEvents; PendingRateLimited = pendingRateLimited;
    }
}

/// <summary>Observed deployment-wide expiry backlog, not the last maintenance job result.</summary>
public sealed class ReportingRetentionStatus
{
    public int DetailDays { get; }
    public int AnalyticsMonths { get; }
    public bool ExpiredEvents { get; }
    public bool ExpiredHours { get; }
    public bool ExpiredReasons { get; }
    public bool HasBacklog => ExpiredEvents || ExpiredHours || ExpiredReasons;
    public ReportingRetentionStatus(int detailDays, int analyticsMonths, bool expiredEvents, bool expiredHours, bool expiredReasons)
    {
        if (detailDays < 30 || detailDays > 365 || (analyticsMonths != 0 && (analyticsMonths < 2 || analyticsMonths > 60)))
            throw new ArgumentOutOfRangeException(nameof(detailDays));
        DetailDays = detailDays; AnalyticsMonths = analyticsMonths;
        ExpiredEvents = expiredEvents; ExpiredHours = expiredHours; ExpiredReasons = expiredReasons;
    }
}

/// <summary>Last recorded successful bounded cleanup, not proof that every expired row was removed.</summary>
public sealed class ReportingCleanupStatus
{
    public DateTimeOffset? LastSuccessfulUtc { get; }
    public bool MatchesCurrentSettings { get; }
    public ReportingCleanupStatus(DateTimeOffset? lastSuccessfulUtc, bool matchesCurrentSettings)
    {
        LastSuccessfulUtc = lastSuccessfulUtc?.ToUniversalTime();
        MatchesCurrentSettings = lastSuccessfulUtc.HasValue && matchesCurrentSettings;
    }
}

/// <summary>Approximate database-wide size for one reporting table, including its indexes.</summary>
public sealed class ReportingTableUsage
{
    public string Table { get; }
    public long Rows { get; }
    public decimal UsedMiB { get; }
    public decimal ReservedMiB { get; }
    public ReportingTableUsage(string table, long rows, decimal usedMiB, decimal reservedMiB)
    {
        if (string.IsNullOrWhiteSpace(table) || rows < 0 || usedMiB < 0 || reservedMiB < usedMiB)
            throw new ArgumentException("Invalid table usage.");
        Table = table; Rows = rows; UsedMiB = usedMiB; ReservedMiB = reservedMiB;
    }
}

/// <summary>A completed UTC hour whose observed count meets the configured alert threshold.</summary>
public sealed class RegistrationActivityAlert
{
    public DateTimeOffset HourStart { get; }
    public DateTimeOffset HourEnd => HourStart.AddHours(1);
    public long RejectedOrLimited { get; }

    internal RegistrationActivityAlert(DateTimeOffset hourStart, long rejectedOrLimited)
    { HourStart = hourStart; RejectedOrLimited = rejectedOrLimited; }
}

/// <summary>Scope-bound observed outcomes for the last 24 completed UTC hours. No contact data.</summary>
public sealed class RegistrationOperationsActivity
{
    public DateTimeOffset From { get; }
    public DateTimeOffset Until { get; }
    public IReadOnlyDictionary<RegistrationOutcome, long> Outcomes { get; }
    public long LatestHourBlockedOrLimited { get; }
    // Reconstructed from the existing hourly totals, newest first; never separately persisted.
    public IReadOnlyList<RegistrationActivityAlert> AlertHours { get; }
    public int AlertThreshold { get; }
    public bool Alert => LatestHourBlockedOrLimited >= AlertThreshold;
    public long Total { get; }
    /// <summary>Observed attempts with a velocity capacity finding across the last 24 completed hours plus the current hour; null if unavailable.</summary>
    public long? VelocityCapacityAttempts { get; }

    public RegistrationOperationsActivity(DateTimeOffset until, IEnumerable<RegistrationReportHour> hours, int alertThreshold = 100)
        : this(until, hours, alertThreshold, null) { }

    public RegistrationOperationsActivity(DateTimeOffset until, IEnumerable<RegistrationReportHour> hours, int alertThreshold,
        long? velocityCapacityAttempts)
    {
        if (velocityCapacityAttempts < 0) throw new ArgumentOutOfRangeException(nameof(velocityCapacityAttempts));
        VelocityCapacityAttempts = velocityCapacityAttempts;
        if (alertThreshold < 1 || alertThreshold > 1_000_000) throw new ArgumentOutOfRangeException(nameof(alertThreshold));
        Until = RegistrationReportQuery.Hour(until); From = Until.AddHours(-24);
        AlertThreshold = alertThreshold;
        var totals = Enum.GetValues(typeof(RegistrationOutcome)).Cast<RegistrationOutcome>().ToDictionary(o => o, _ => 0L);
        var rejectedOrLimited = new Dictionary<DateTimeOffset, long>();
        long total = 0;
        foreach (var hour in hours ?? throw new ArgumentNullException(nameof(hours)))
        {
            if (hour.Hour < From || hour.Hour >= Until) continue;
            if (hour.Attempts < 0 || !totals.ContainsKey(hour.Outcome) || hour.Hour != RegistrationReportQuery.Hour(hour.Hour))
                throw new ArgumentException("Invalid hourly observation.");
            totals[hour.Outcome] = Add(totals[hour.Outcome], hour.Attempts);
            total = Add(total, hour.Attempts);
            if (hour.Outcome == RegistrationOutcome.Blocked || hour.Outcome == RegistrationOutcome.RateLimited)
            {
                var key = RegistrationReportQuery.Hour(hour.Hour);
                rejectedOrLimited.TryGetValue(key, out long previous);
                rejectedOrLimited[key] = Add(previous, hour.Attempts);
            }
        }
        Outcomes = new ReadOnlyDictionary<RegistrationOutcome, long>(totals);
        rejectedOrLimited.TryGetValue(Until.AddHours(-1), out long latest);
        LatestHourBlockedOrLimited = latest; Total = total;
        AlertHours = Array.AsReadOnly(rejectedOrLimited.Where(kv => kv.Value >= alertThreshold)
            .OrderByDescending(kv => kv.Key)
            .Select(kv => new RegistrationActivityAlert(kv.Key, kv.Value)).ToArray());
    }

    private static long Add(long previous, long next) => previous > long.MaxValue - next ? long.MaxValue : previous + next;
}

/// <summary>Read-only, point-in-time diagnostics. Null sections are not available, never zero.</summary>
public sealed class RegistrationOperationsSnapshot
{
    public DateTimeOffset CheckedAt { get; }
    public ReportingConnectionHealth Connection { get; }
    public ReportingDeliveryStatus? Delivery { get; }
    public RegistrationOperationsActivity? Activity { get; }
    public ReportingRetentionStatus? Retention { get; }
    public ReportingCleanupStatus? Cleanup { get; }
    public IReadOnlyList<ReportingTableUsage>? Storage { get; }
    public bool StorageRequested { get; }
    public long? LocalEvictedDetails { get; }
    public long? LocalCaptureFailures { get; }

    public RegistrationOperationsSnapshot(DateTimeOffset checkedAt, ReportingConnectionHealth connection,
        ReportingDeliveryStatus? delivery = null, RegistrationOperationsActivity? activity = null,
        ReportingRetentionStatus? retention = null, IEnumerable<ReportingTableUsage>? storage = null,
        bool storageRequested = false, long? localEvictedDetails = null, long? localCaptureFailures = null)
        : this(checkedAt, connection, delivery, activity, retention, storage, storageRequested,
            localEvictedDetails, localCaptureFailures, null) { }

    public RegistrationOperationsSnapshot(DateTimeOffset checkedAt, ReportingConnectionHealth connection,
        ReportingDeliveryStatus? delivery, RegistrationOperationsActivity? activity,
        ReportingRetentionStatus? retention, IEnumerable<ReportingTableUsage>? storage,
        bool storageRequested, long? localEvictedDetails, long? localCaptureFailures, ReportingCleanupStatus? cleanup)
    {
        CheckedAt = checkedAt.ToUniversalTime(); Connection = connection; Delivery = delivery;
        Activity = activity; Retention = retention; StorageRequested = storageRequested; Cleanup = cleanup;
        Storage = storage == null ? null : Array.AsReadOnly(storage.ToArray());
        LocalEvictedDetails = localEvictedDetails; LocalCaptureFailures = localCaptureFailures;
    }
}
