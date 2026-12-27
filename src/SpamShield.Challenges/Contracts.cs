using SpamShield.Verification;

namespace SpamShield.Challenges;

public sealed class ChallengeOptions
{
    /// <summary>Optional bounded, thread-safe internal diagnostic callback. Receives no request data.</summary>
    public Action<StorageDiagnostic>? OnStorageFailure { get; set; }
    public TimeSpan CodeLifetime { get; set; } = TimeSpan.FromMinutes(5);
    public TimeSpan FlowLifetime { get; set; } = TimeSpan.FromMinutes(20);
    public int MaximumFailedAttempts { get; set; } = 5;
    public int MaximumIssues { get; set; } = 3;
}

public enum ChallengeIssueStatus
{
    Issued,
    InvalidRequest,
    AdmissionDenied,
    AttemptsExhausted,
    IssueLimit,
    AlreadyVerified,
    StoreUnavailable
}

public enum ChallengeVerificationStatus
{
    Verified,
    Invalid,
    Expired,
    AttemptsExhausted,
    AlreadyVerified,
    InvalidRequest,
    StoreUnavailable
}

/// <summary>
/// Server-only issuance result. Do not send this object to the browser or log it.
/// The raw delivery code is available only through explicit, single-use retrieval.
/// </summary>
public sealed class ChallengeIssueResult
{
    private string? _deliveryCode;

    internal ChallengeIssueResult(ChallengeIssueStatus status, Guid? challengeId = null,
        DateTimeOffset? expiresAt = null, VerificationAdmission? sendPermit = null, string? deliveryCode = null)
    {
        Status = status;
        ChallengeId = challengeId;
        ExpiresAt = expiresAt;
        SendPermit = sendPermit;
        _deliveryCode = deliveryCode;
    }

    public ChallengeIssueStatus Status { get; }
    public Guid? ChallengeId { get; }
    public DateTimeOffset? ExpiresAt { get; }
    [System.Text.Json.Serialization.JsonIgnore]
    public VerificationAdmission? SendPermit { get; }

    /// <summary>Retrieve once inside trusted mail dispatch code; never include in an API response.</summary>
    public string? TakeDeliveryCode() => Interlocked.Exchange(ref _deliveryCode, null);
}

/// <summary>Opaque challenge material. Never contains a plaintext code, email address or registration identifier.</summary>
public sealed class ChallengeReservation
{
    internal ChallengeReservation(Guid challengeId, string flowFingerprint, string bindingFingerprint,
        byte[] codeDigest, DateTimeOffset now, TimeSpan codeLifetime, TimeSpan flowLifetime,
        int maximumFailedAttempts, int maximumIssues)
    {
        ChallengeId = challengeId;
        FlowFingerprint = flowFingerprint;
        BindingFingerprint = bindingFingerprint;
        CodeDigest = codeDigest;
        Now = now;
        CodeLifetime = codeLifetime;
        FlowLifetime = flowLifetime;
        MaximumFailedAttempts = maximumFailedAttempts;
        MaximumIssues = maximumIssues;
    }

    public Guid ChallengeId { get; }
    public string FlowFingerprint { get; }
    public string BindingFingerprint { get; }
    public ReadOnlyMemory<byte> CodeDigest { get; }
    public DateTimeOffset Now { get; }
    public TimeSpan CodeLifetime { get; }
    public TimeSpan FlowLifetime { get; }
    public int MaximumFailedAttempts { get; }
    public int MaximumIssues { get; }
}

public sealed class ChallengeAttempt
{
    internal ChallengeAttempt(Guid challengeId, string flowFingerprint, string bindingFingerprint,
        byte[] codeDigest, DateTimeOffset now)
    {
        ChallengeId = challengeId;
        FlowFingerprint = flowFingerprint;
        BindingFingerprint = bindingFingerprint;
        CodeDigest = codeDigest;
        Now = now;
    }

    public Guid ChallengeId { get; }
    public string FlowFingerprint { get; }
    public string BindingFingerprint { get; }
    public ReadOnlyMemory<byte> CodeDigest { get; }
    public DateTimeOffset Now { get; }
}

public sealed class ChallengeStoreIssueResult
{
    public ChallengeStoreIssueResult(ChallengeIssueStatus status, Guid? challengeId = null, DateTimeOffset? expiresAt = null)
        : this(status, challengeId, expiresAt, null) { }

    public ChallengeStoreIssueResult(ChallengeIssueStatus status, Guid? challengeId, DateTimeOffset? expiresAt,
        DateTimeOffset? issuedAt)
    {
        Status = status;
        ChallengeId = challengeId;
        ExpiresAt = expiresAt;
        IssuedAt = issuedAt;
    }

    public ChallengeIssueStatus Status { get; }
    public Guid? ChallengeId { get; }
    public DateTimeOffset? ExpiresAt { get; }
    /// <summary>Trusted store time when issuance was committed, when available.</summary>
    public DateTimeOffset? IssuedAt { get; }
}

/// <summary>
/// A shared implementation must atomically replace the active code, preserve cumulative flow
/// attempts and issue limits, compare digests in fixed time, and consume a valid code only once.
/// It must expire state and reject unavailable storage rather than silently reset live budgets.
/// </summary>
public interface IVerificationChallengeStore
{
    ChallengeStoreIssueResult TryIssue(ChallengeReservation reservation);
    ChallengeVerificationStatus TryVerify(ChallengeAttempt attempt);
}

/// <summary>Optional, non-authorizing preflight. Return null if the flow could issue now,
/// or a denial status. Never create or replace a challenge in this check. TryIssue must still
/// atomically recheck all flow constraints because concurrent state changes are possible.</summary>
public interface IVerificationChallengeIssuePreflight : IVerificationChallengeStore
{
    ChallengeIssueStatus? CheckIssue(ChallengeReservation reservation);
}
