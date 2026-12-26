using System;
using System.Globalization;
using System.Linq;
using System.Text;

namespace SpamShield.Events;

/// <summary>Bounded CSV rendering for already authorized reporting data. No database access.</summary>
public static class RegistrationReportCsv
{
    public static string Analytics(RegistrationReportPage report, RegistrationReportQuery query)
    {
        query = query.ResolveRetainedRange(report.EffectiveFrom);
        var outcomes = (RegistrationOutcome[])Enum.GetValues(typeof(RegistrationOutcome));
        var csv = new StringBuilder("BucketStartUtc,BucketEndUtc,Total," + string.Join(",", outcomes) + "\r\n");
        var groups = report.Hours.GroupBy(h => h.Hour).ToDictionary(g => g.Key, g => g.ToArray());
        foreach (var bucket in query.Buckets())
        {
            var end = RegistrationReportQuery.NextBucket(bucket, query.EffectiveInterval);
            var values = groups.TryGetValue(bucket, out var found) ? found : Array.Empty<RegistrationReportHour>();
            csv.Append(Date(bucket < query.From ? query.From : bucket)).Append(',')
                .Append(Date(end > query.Until ? query.Until : end)).Append(',')
                .Append(Number(Sum(values.Select(h => h.Attempts))));
            foreach (var outcome in outcomes) csv.Append(',').Append(Number(Sum(values.Where(h => h.Outcome == outcome).Select(h => h.Attempts))));
            csv.Append("\r\n");
        }
        return csv.ToString();
    }

    public static string Details(RegistrationReportPage report)
    {
        // Reject oversized exports, not a silent partial download.
        if (report.Rows.Count > RegistrationReportQuery.MaxExportSize || report.HasMore ||
            (report.MatchingDetails.HasValue && report.MatchingDetails.Value > report.Rows.Count))
            throw new ArgumentException("Narrow your filters to at most 1000 matching records.");
        var csv = new StringBuilder("EventUtc,AttemptId,Outcome,Recommendation,DetectorDecision,Mode,Risk,Email,Phone,Cell,VerificationAdmission,Completion,BudgetDimension,PolicyVersion,Findings\r\n");
        foreach (var row in report.Rows)
        {
            csv.Append(Date(row.Time)).Append(',').Append(row.AttemptId).Append(',')
                .Append(Cell(row.Outcome.ToString())).Append(',').Append(Cell(row.Recommendation)).Append(',')
                .Append(Cell(row.DetectorDecision)).Append(',').Append(Cell(row.Mode)).Append(',')
                .Append(row.RiskScore?.ToString(CultureInfo.InvariantCulture)).Append(',')
                .Append(Cell(report.CanSearchContacts ? row.Email : null)).Append(',')
                .Append(Cell(report.CanSearchContacts ? row.Phone : null)).Append(',')
                .Append(Cell(report.CanSearchContacts ? row.Cell : null)).Append(',')
                .Append(Cell(row.VerificationAdmission)).Append(',').Append(Cell(row.Completion)).Append(',')
                .Append(Cell(row.BudgetDimension)).Append(',')
                .Append(Number(row.PolicyVersion)).Append(',')
                .Append(Cell(string.Join("; ", row.Findings.Select(f => f.Code +
                    (f.Score.HasValue ? " (" + Number(f.Score.Value) + ")" : "") +
                    (f.HardReject == true ? " [hard]" : ""))))).Append("\r\n");
        }
        return csv.ToString();
    }

    // Quote fields, remove controls/formatting and neutralize spreadsheet formulas,
    // including formula-like phone numbers. Do not interpret contact data as a formula.
    internal static string Cell(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "\"\"";
        string clean = new string(value.Select(c => char.IsControl(c) || char.GetUnicodeCategory(c) == UnicodeCategory.Format ? ' ' : c).ToArray());
        string leading = clean.TrimStart();
        if (leading.Length > 0 && "=+-@＝＋－＠".IndexOf(leading[0]) >= 0) clean = "'" + clean;
        return "\"" + clean.Replace("\"", "\"\"") + "\"";
    }

    private static string Date(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss'Z'", CultureInfo.InvariantCulture);
    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
    private static long Sum(System.Collections.Generic.IEnumerable<long> counts) =>
        counts.Aggregate(0L, (sum, n) => n > long.MaxValue - sum ? long.MaxValue : sum + n);
}
