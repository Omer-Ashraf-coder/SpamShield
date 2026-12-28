namespace SpamShield.Verification;

/// <summary>A point-in-time shared rolling-window permit count, not a count of delivered messages.
/// Scope is server-owned and null for application-wide counters. Never expose this to public callers.</summary>
public sealed class VerificationBudgetObservation
{
    internal VerificationBudgetObservation(VerificationBudgetSample sample, string scope, int ordinaryLimit)
    {
        Dimension = sample.Dimension;
        Scope = Dimension == VerificationDimension.Scope || Dimension == VerificationDimension.SustainedScope ? scope : null;
        ObservedAtUtc = sample.ObservedAtUtc;
        UsedPermits = sample.UsedPermits;
        OrdinaryLimit = ordinaryLimit;
        HardLimit = sample.Quota.Limit;
        Window = sample.Quota.Window;
    }

    public VerificationDimension Dimension { get; }
    public string? Scope { get; }
    public DateTimeOffset ObservedAtUtc { get; }
    public int UsedPermits { get; }
    public int OrdinaryLimit { get; }
    public int HardLimit { get; }
    public TimeSpan Window { get; }
    public int OrdinaryRemaining => Math.Max(0, OrdinaryLimit - UsedPermits);
    public int HardRemaining => Math.Max(0, HardLimit - UsedPermits);
    /// <summary>At least 80% of the ordinary allowance was used at the observation time.</summary>
    public bool IsApproachingLimit => 100L * UsedPermits >= 80L * OrdinaryLimit;
}

internal sealed class VerificationBudgetSample
{
    internal VerificationBudgetSample(VerificationBucket bucket, int count, DateTimeOffset now)
    {
        Dimension = bucket.Dimension;
        Quota = bucket.Quota;
        UsedPermits = count;
        ObservedAtUtc = now.ToUniversalTime();
    }

    internal VerificationDimension Dimension { get; }
    internal VerificationQuota Quota { get; }
    internal int UsedPermits { get; }
    internal DateTimeOffset ObservedAtUtc { get; }

    internal static bool IsShared(VerificationDimension dimension) =>
        dimension == VerificationDimension.Scope || dimension == VerificationDimension.SustainedScope ||
        dimension == VerificationDimension.Application || dimension == VerificationDimension.SustainedApplication;
}
