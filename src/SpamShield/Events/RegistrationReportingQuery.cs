using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace SpamShield.Events;

public enum RegistrationReportInterval { Auto, Hourly, Daily, Weekly, Monthly, Yearly }

/// <summary>Bounded read-only query. Deployment and scope are fixed by the trusted reader, not the request.</summary>
public sealed class RegistrationReportQuery
{
    public const int MaxPageSize = 100;
    public const int MaxOffset = 10000;
    public const int MaxCount = MaxOffset + 1;
    public const int MaxExportSize = 1000;
    public const int MaxBuckets = 400;
    // Retained for source compatibility; reports are now limited by bucket count, not five years.
    public const int MaxAnalyticsMonths = 60;
    public static readonly DateTimeOffset EarliestReportingHour = new DateTimeOffset(1901, 1, 1, 0, 0, 0, TimeSpan.Zero);
    public DateTimeOffset From { get; }
    public DateTimeOffset Until { get; }
    public RegistrationOutcome? Outcome { get; }
    public IReadOnlyList<string> Reasons { get; }
    public int? MinimumRisk { get; }
    public int? MaximumRisk { get; }
    public string? EmailDomain { get; }
    public string? PhoneLastFour { get; }
    public int Offset { get; }
    public int PageSize { get; }
    public RegistrationReportInterval Interval { get; }
    public bool AllRetained { get; }
    public bool ExportDetails { get; }

    public RegistrationReportInterval EffectiveInterval => Interval != RegistrationReportInterval.Auto ? Interval :
        Until - From <= TimeSpan.FromDays(2) ? RegistrationReportInterval.Hourly :
        Until - From <= TimeSpan.FromDays(31) ? RegistrationReportInterval.Daily :
        Until - From <= TimeSpan.FromDays(100) ? RegistrationReportInterval.Weekly :
        Until - From <= TimeSpan.FromDays(1830) ? RegistrationReportInterval.Monthly : RegistrationReportInterval.Yearly;

    public static DateTimeOffset Hour(DateTimeOffset time)
    {
        var utc = time.ToUniversalTime();
        return new DateTimeOffset(utc.Year, utc.Month, utc.Day, utc.Hour, 0, 0, TimeSpan.Zero);
    }

    public RegistrationReportQuery(DateTimeOffset from, DateTimeOffset until, RegistrationOutcome? outcome = null,
        IEnumerable<string>? reasons = null, int? minimumRisk = null, int? maximumRisk = null,
        string? emailDomain = null, string? phoneLastFour = null, int offset = 0, int pageSize = 25,
        RegistrationReportInterval interval = RegistrationReportInterval.Auto, bool allRetained = false, bool exportDetails = false)
    {
        From = from.ToUniversalTime();
        Until = until.ToUniversalTime();
        if (From != Hour(From) || Until != Hour(Until) || Until <= From)
            throw new ArgumentException("Choose a valid whole-hour UTC range.");
        if (From.Year < 1901 || Until.Year > 9998)
            throw new ArgumentException("Unsupported reporting date.");
        if (!Enum.IsDefined(typeof(RegistrationReportInterval), interval) || (allRetained && interval != RegistrationReportInterval.Auto))
            throw new ArgumentException("Invalid analytics interval.");
        Interval = interval;
        AllRetained = allRetained;
        ExportDetails = exportDetails;
        // Validate the actual bucket count, including partial calendar buckets.
        _ = Buckets();
        if (outcome.HasValue && !Enum.IsDefined(typeof(RegistrationOutcome), outcome.Value))
            throw new ArgumentOutOfRangeException(nameof(outcome));
        if (minimumRisk < 0 || minimumRisk > 100 || maximumRisk < 0 || maximumRisk > 100 || minimumRisk > maximumRisk)
            throw new ArgumentException("Risk range must be 0–100.");
        var codes = (reasons ?? Array.Empty<string>()).Take(17).ToArray();
        if (codes.Length > 16 || codes.Any(c => string.IsNullOrEmpty(c) || c.Length > 64 ||
            c.Any(ch => !(ch >= 'a' && ch <= 'z') && !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') && ch != '_')))
            throw new ArgumentException("Invalid reason selection.");
        if (emailDomain != null && (emailDomain.Length > 253 || emailDomain.Length == 0 || !emailDomain.Contains(".") ||
            emailDomain.Any(c => !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '.' && c != '-')))
            throw new ArgumentException("Search with an email domain only.");
        if (phoneLastFour != null && (phoneLastFour.Length != 4 || phoneLastFour.Any(c => c < '0' || c > '9')))
            throw new ArgumentException("Search with exactly four phone digits.");
        if (pageSize < 1 || pageSize > (exportDetails ? MaxExportSize : MaxPageSize) || offset < 0 || offset > MaxOffset || (exportDetails && offset != 0))
            throw new ArgumentOutOfRangeException(nameof(offset));
        Outcome = outcome;
        Reasons = Array.AsReadOnly(codes.Distinct(StringComparer.Ordinal).ToArray());
        MinimumRisk = minimumRisk;
        MaximumRisk = maximumRisk;
        EmailDomain = emailDomain?.ToLowerInvariant();
        PhoneLastFour = phoneLastFour;
        Offset = offset;
        PageSize = pageSize;
    }

    /// <summary>Resolve an all-time request against the oldest retained scoped hourly observation.</summary>
    public RegistrationReportQuery ResolveRetainedRange(DateTimeOffset? firstHour)
    {
        if (!AllRetained) return this;
        var start = firstHour.HasValue && firstHour.Value >= From && firstHour.Value < Until
            ? Hour(firstHour.Value) : Until.AddHours(-1);
        return new RegistrationReportQuery(start, Until, Outcome, Reasons, MinimumRisk, MaximumRisk,
            EmailDomain, PhoneLastFour, Offset, PageSize, Interval, false, ExportDetails);
    }

    public static DateTimeOffset BucketStart(DateTimeOffset time, RegistrationReportInterval interval)
    {
        var utc = Hour(time);
        var day = new DateTimeOffset(utc.Year, utc.Month, utc.Day, 0, 0, 0, TimeSpan.Zero);
        return interval switch
        {
            RegistrationReportInterval.Hourly => utc,
            RegistrationReportInterval.Daily => day,
            RegistrationReportInterval.Weekly => day.AddDays(-((int)day.DayOfWeek + 6) % 7),
            RegistrationReportInterval.Monthly => new DateTimeOffset(day.Year, day.Month, 1, 0, 0, 0, TimeSpan.Zero),
            RegistrationReportInterval.Yearly => new DateTimeOffset(day.Year, 1, 1, 0, 0, 0, TimeSpan.Zero),
            _ => throw new ArgumentException("Resolve the interval before grouping.")
        };
    }

    public static DateTimeOffset NextBucket(DateTimeOffset bucket, RegistrationReportInterval interval) => interval switch
    {
        RegistrationReportInterval.Hourly => bucket.AddHours(1),
        RegistrationReportInterval.Daily => bucket.AddDays(1),
        RegistrationReportInterval.Weekly => bucket.AddDays(7),
        RegistrationReportInterval.Monthly => bucket.AddMonths(1),
        RegistrationReportInterval.Yearly => bucket.AddYears(1),
        _ => throw new ArgumentException("Resolve the interval before grouping.")
    };

    public IReadOnlyList<DateTimeOffset> Buckets()
    {
        var interval = EffectiveInterval;
        var buckets = new List<DateTimeOffset>();
        for (var start = BucketStart(From, interval); start < Until; start = NextBucket(start, interval))
        {
            if (buckets.Count == MaxBuckets) throw new ArgumentException("Choose a larger chart interval for this range.");
            buckets.Add(start);
        }
        return buckets.AsReadOnly();
    }
}

public sealed class RegistrationReportFinding
{
    public string Code { get; }
    public int? Score { get; }
    public bool? HardReject { get; }
    public RegistrationReportFinding(string code, int? score = null, bool? hardReject = null)
    { Code = code; Score = score; HardReject = hardReject; }
}

public sealed class RegistrationReportRow
{
    public Guid AttemptId { get; }
    public DateTimeOffset Time { get; }
    public RegistrationOutcome Outcome { get; }
    public string? Email { get; }
    public string? Phone { get; }
    public string? Cell { get; }
    public int? RiskScore { get; }
    public string? Recommendation { get; }
    public string? DetectorDecision { get; }
    public string? Mode { get; }
    public string VerificationAdmission { get; }
    public string Completion { get; }
    public string? BudgetDimension { get; }
    public long PolicyVersion { get; }
    public IReadOnlyList<RegistrationReportFinding> Findings { get; }

    public RegistrationReportRow(Guid attemptId, DateTimeOffset time, RegistrationOutcome outcome, string? email,
        string? phone, string? cell, int? riskScore, string? recommendation, string? detectorDecision, string? mode,
        string verificationAdmission, string completion, string? budgetDimension, long policyVersion,
        IEnumerable<RegistrationReportFinding> findings)
    {
        AttemptId = attemptId; Time = time; Outcome = outcome; Email = email; Phone = phone; Cell = cell;
        RiskScore = riskScore; Recommendation = recommendation; DetectorDecision = detectorDecision; Mode = mode;
        VerificationAdmission = verificationAdmission; Completion = completion; BudgetDimension = budgetDimension;
        PolicyVersion = policyVersion; Findings = Array.AsReadOnly(findings.ToArray());
    }
}

public sealed class RegistrationReportHour
{
    // UTC start of the requested interval (hourly by default for short ranges).
    public DateTimeOffset Hour { get; }
    public RegistrationOutcome Outcome { get; }
    public long Attempts { get; }
    public RegistrationReportHour(DateTimeOffset hour, RegistrationOutcome outcome, long attempts)
    { Hour = hour; Outcome = outcome; Attempts = attempts; }
}

public sealed class RegistrationReportPage
{
    public IReadOnlyList<RegistrationReportRow> Rows { get; }
    public IReadOnlyList<RegistrationReportHour> Hours { get; }
    public IReadOnlyList<string> AvailableReasons { get; }
    public bool HasMore { get; }
    public string Source { get; }
    public long? EvictedDetails { get; }
    public bool CanSearchContacts { get; }
    public long? MatchingDetails { get; }
    public DateTimeOffset? EffectiveFrom { get; }

    public RegistrationReportPage(IEnumerable<RegistrationReportRow> rows, IEnumerable<RegistrationReportHour> hours,
        IEnumerable<string> availableReasons, bool hasMore, string source, long? evictedDetails = null, bool canSearchContacts = false, long? matchingDetails = null, DateTimeOffset? effectiveFrom = null)
    {
        Rows = Array.AsReadOnly(rows.ToArray()); Hours = Array.AsReadOnly(hours.ToArray());
        AvailableReasons = Array.AsReadOnly(availableReasons.ToArray()); HasMore = hasMore;
        Source = source; EvictedDetails = evictedDetails; CanSearchContacts = canSearchContacts;
        MatchingDetails = matchingDetails; EffectiveFrom = effectiveFrom;
    }
}

/// <summary>Trusted staff reporting only. The reader must enforce its configured scope on every query.</summary>
public interface IRegistrationReportReader
{
    Task<RegistrationReportPage> ReadAsync(RegistrationReportQuery query, CancellationToken cancellationToken = default);
}

/// <summary>
/// Optional streaming export capability. Export starts from the newest matching retained detail regardless of
/// query.Offset or query.PageSize. The reader enforces its trusted scope and contact-display policy.
/// A null maximum means all matching detail records, not unretained history or aggregate rate-limit counts.
/// </summary>
public interface IRegistrationReportExportReader : IRegistrationReportReader
{
    bool CanExportContacts { get; }
    IAsyncEnumerable<RegistrationReportRow> ExportAsync(RegistrationReportQuery query, long? maximum = null,
        CancellationToken cancellationToken = default);
}


// Optional disclosure metadata for staff export audit. A reader without this
// capability must not be assumed to return unmasked contact values.
public enum RegistrationContactDisclosure { Unknown, None, Masked, Full }

public interface IRegistrationReportContactDisclosure
{
    RegistrationContactDisclosure ContactDisclosure { get; }
}
