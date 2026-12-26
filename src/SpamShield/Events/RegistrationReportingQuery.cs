using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace SpamShield.Events;

/// <summary>Bounded read-only query. Deployment and scope are fixed by the trusted reader, not the request.</summary>
public sealed class RegistrationReportQuery
{
    public const int MaxPageSize = 100;
    public const int MaxOffset = 10000;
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

    public static DateTimeOffset Hour(DateTimeOffset time)
    {
        var utc = time.ToUniversalTime();
        return new DateTimeOffset(utc.Year, utc.Month, utc.Day, utc.Hour, 0, 0, TimeSpan.Zero);
    }

    public RegistrationReportQuery(DateTimeOffset from, DateTimeOffset until, RegistrationOutcome? outcome = null,
        IEnumerable<string>? reasons = null, int? minimumRisk = null, int? maximumRisk = null,
        string? emailDomain = null, string? phoneLastFour = null, int offset = 0, int pageSize = 25)
    {
        From = from.ToUniversalTime();
        Until = until.ToUniversalTime();
        if (From != Hour(From) || Until != Hour(Until) || Until <= From || Until - From > TimeSpan.FromDays(7))
            throw new ArgumentException("Choose a whole-hour UTC range of up to seven days.");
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
        if (pageSize < 1 || pageSize > MaxPageSize || offset < 0 || offset > MaxOffset)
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

    public RegistrationReportPage(IEnumerable<RegistrationReportRow> rows, IEnumerable<RegistrationReportHour> hours,
        IEnumerable<string> availableReasons, bool hasMore, string source, long? evictedDetails = null, bool canSearchContacts = false)
    {
        Rows = Array.AsReadOnly(rows.ToArray()); Hours = Array.AsReadOnly(hours.ToArray());
        AvailableReasons = Array.AsReadOnly(availableReasons.ToArray()); HasMore = hasMore;
        Source = source; EvictedDetails = evictedDetails; CanSearchContacts = canSearchContacts;
    }
}

/// <summary>Trusted staff reporting only. The reader must enforce its configured scope on every query.</summary>
public interface IRegistrationReportReader
{
    Task<RegistrationReportPage> ReadAsync(RegistrationReportQuery query, CancellationToken cancellationToken = default);
}
