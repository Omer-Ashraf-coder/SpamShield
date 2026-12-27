using SpamShield.Events;
using Xunit;

namespace SpamShield.Tests;

public sealed class RegistrationRiskBreakdownTests
{
    private static RegistrationReportRow Row(int? score, params RegistrationReportFinding[] findings) =>
        new(Guid.NewGuid(), DateTimeOffset.UtcNow, RegistrationOutcome.Held, null, null, null,
            score, "Review", "Review", "Enforce", "NotAttempted", "Unknown", null, 3, findings);

    [Fact]
    public void RecordedPointsExplainScoreWithoutReplayingPolicy()
    {
        var result = new RegistrationRiskBreakdown(Row(55, new RegistrationReportFinding("RecentlyRegisteredDomain", 20, false),
            new RegistrationReportFinding("Nanp555Exchange", 35, false), new RegistrationReportFinding("VerificationWarning")));
        Assert.Equal(55L, result.RecordedPoints);
        Assert.True(result.MatchesRecordedScore);
        Assert.True(result.HasUnscoredFindings);
        Assert.False(result.HasHardFinding);
    }

    [Fact]
    public void CappedScoresAndHardFindingsAreDistinct()
    {
        var result = new RegistrationRiskBreakdown(Row(100, new RegistrationReportFinding("DisposableEmailDomain", 65, true),
            new RegistrationReportFinding("RegistrationVelocity", 40, false)));
        Assert.True(result.Capped);
        Assert.True(result.HasHardFinding);
        Assert.Equal(105L, result.RecordedPoints);
        Assert.True(new RegistrationRiskBreakdown(Row(65, new RegistrationReportFinding("DisposableEmailDomain", 65, true))).HasHardFinding);
    }

    [Fact]
    public void MissingAndInconsistentScoresAreNotInvented()
    {
        Assert.False(new RegistrationRiskBreakdown(Row(null, new RegistrationReportFinding("VerificationWarning"))).MatchesRecordedScore);
        Assert.False(new RegistrationRiskBreakdown(Row(80, new RegistrationReportFinding("UnusualEmailSyntax", 35))).MatchesRecordedScore);
        Assert.False(new RegistrationRiskBreakdown(Row(0, new RegistrationReportFinding("Unexpected", -1))).MatchesRecordedScore);
        Assert.True(new RegistrationRiskBreakdown(Row(0)).MatchesRecordedScore);
    }
}
