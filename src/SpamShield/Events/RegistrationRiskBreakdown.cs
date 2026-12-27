using System;
using System.Linq;

namespace SpamShield.Events;

/// <summary>Explains recorded arithmetic without replaying or reinterpreting a historical decision.</summary>
public sealed class RegistrationRiskBreakdown
{
    public int? RecordedScore { get; }
    public long RecordedPoints { get; }
    public bool HasUnscoredFindings { get; }
    public bool MatchesRecordedScore { get; }
    public bool Capped => MatchesRecordedScore && RecordedPoints > 100;
    public bool HasHardFinding { get; }

    public RegistrationRiskBreakdown(RegistrationReportRow row)
    {
        if (row == null) throw new ArgumentNullException(nameof(row));
        RecordedScore = row.RiskScore;
        var scored = row.Findings.Where(f => f.Score.HasValue).ToArray();
        HasUnscoredFindings = row.Findings.Any(f => !f.Score.HasValue);
        RecordedPoints = scored.Where(f => f.Score >= 0 && f.Score <= 100).Sum(f => (long)f.Score!.Value);
        MatchesRecordedScore = RecordedScore.HasValue && RecordedScore.Value >= 0 && RecordedScore.Value <= 100 &&
            scored.All(f => f.Score >= 0 && f.Score <= 100) && Math.Min(100L, RecordedPoints) == RecordedScore.Value;
        HasHardFinding = row.Findings.Any(f => f.HardReject == true);
    }
}
