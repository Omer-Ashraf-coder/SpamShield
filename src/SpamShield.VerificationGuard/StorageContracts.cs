namespace SpamShield.Verification;

/// <summary>Opaque, keyed digest and quota policy. Stores must not derive or expose raw identities.</summary>
public sealed class VerificationBucket
{
    internal VerificationBucket(string fingerprint, VerificationDimension dimension, VerificationQuota quota,
        int? admissionLimit = null)
    {
        Fingerprint = fingerprint;
        Dimension = dimension;
        Quota = quota;
        AdmissionLimit = admissionLimit ?? quota.Limit;
        if (AdmissionLimit < 1 || AdmissionLimit > quota.Limit)
            throw new ArgumentOutOfRangeException(nameof(admissionLimit));
    }

    public string Fingerprint { get; }
    public VerificationDimension Dimension { get; }
    public VerificationQuota Quota { get; }
    /// <summary>Check the same live counter against this request's admission limit, which may be
    /// lower than the hard quota. Persist Quota, not this temporary admission limit.</summary>
    public int AdmissionLimit { get; }
}

public sealed class VerificationReservation
{
    internal VerificationReservation(Guid permitId, string recipientFingerprint,
        IReadOnlyList<VerificationBucket> sendBuckets, IReadOnlyList<VerificationBucket> bounceBuckets,
        DateTimeOffset now, TimeSpan feedbackLifetime, TimeSpan suppressionLifetime, bool observeBudgets = false)
    {
        PermitId = permitId;
        RecipientFingerprint = recipientFingerprint;
        SendBuckets = sendBuckets;
        BounceBuckets = bounceBuckets;
        Now = now;
        FeedbackLifetime = feedbackLifetime;
        SuppressionLifetime = suppressionLifetime;
        ObserveBudgets = observeBudgets;
    }

    internal bool ObserveBudgets { get; }
    public Guid PermitId { get; }
    public string RecipientFingerprint { get; }
    public IReadOnlyList<VerificationBucket> SendBuckets { get; }
    public IReadOnlyList<VerificationBucket> BounceBuckets { get; }
    public DateTimeOffset Now { get; }
    public TimeSpan FeedbackLifetime { get; }
    public TimeSpan SuppressionLifetime { get; }
}

/// <summary>
/// Storage boundary for self-hosted and distributed deployments. Admission must atomically check and consume
/// all applicable quotas and record the permit, or consume none. Feedback must be correlated and idempotent.
/// </summary>
public interface IVerificationGuardStore
{
    VerificationAdmission TryReserve(VerificationReservation reservation);
    VerificationFeedbackStatus RecordInvalidRecipient(Guid permitId, string recipientFingerprint, DateTimeOffset now);
}

/// <summary>Explicit capability for stores that atomically enforce VerificationBucket.AdmissionLimit
/// on the same counter as its hard Quota, for both ordinary and trusted requests.</summary>
public interface IReservedCapacityVerificationGuardStore : IVerificationGuardStore { }
