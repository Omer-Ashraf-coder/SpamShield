namespace SpamShield.Verification;

/// <summary>Opaque, keyed digest and quota policy. Stores must not derive or expose raw identities.</summary>
public sealed class VerificationBucket
{
    internal VerificationBucket(string fingerprint, VerificationDimension dimension, VerificationQuota quota)
    {
        Fingerprint = fingerprint;
        Dimension = dimension;
        Quota = quota;
    }

    public string Fingerprint { get; }
    public VerificationDimension Dimension { get; }
    public VerificationQuota Quota { get; }
}

public sealed class VerificationReservation
{
    internal VerificationReservation(Guid permitId, string recipientFingerprint,
        IReadOnlyList<VerificationBucket> sendBuckets, IReadOnlyList<VerificationBucket> bounceBuckets,
        DateTimeOffset now, TimeSpan feedbackLifetime, TimeSpan suppressionLifetime)
    {
        PermitId = permitId;
        RecipientFingerprint = recipientFingerprint;
        SendBuckets = sendBuckets;
        BounceBuckets = bounceBuckets;
        Now = now;
        FeedbackLifetime = feedbackLifetime;
        SuppressionLifetime = suppressionLifetime;
    }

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
