using System.Net;

namespace SpamShield.Verification;

public enum VerificationDecision
{
    Allowed,
    InvalidRequest,
    MissingTrustedSource,
    RateLimited,
    RecipientSuppressed,
    SourceCoolingDown,
    StoreUnavailable
}

public enum VerificationDimension
{
    Recipient,
    SourceIp,
    Session,
    Scope,
    Application,
    EmailFamily,
    BouncedIp,
    BouncedSession
}

public enum VerificationDeliveryOutcome
{
    Delivered,
    TransientFailure,
    OtherFailure,
    PermanentRecipientNotFound
}

public enum VerificationFeedbackStatus
{
    Recorded,
    Ignored,
    Duplicate,
    UnknownPermit,
    MismatchedRecipient,
    InvalidRequest,
    StoreUnavailable
}

public sealed class VerificationQuota
{
    public VerificationQuota(int limit, TimeSpan window)
    {
        if (limit < 1 || limit > 100_000) throw new ArgumentOutOfRangeException(nameof(limit));
        if (window <= TimeSpan.Zero || window > TimeSpan.FromDays(7)) throw new ArgumentOutOfRangeException(nameof(window));
        Limit = limit;
        Window = window;
    }

    public int Limit { get; }
    public TimeSpan Window { get; }
}

/// <summary>Explicit, operator-defined rate-limited family. Prefix matches are not proof of abuse.</summary>
public sealed class VerificationEmailFamily
{
    public VerificationEmailFamily(string domain, string localPartPrefix, VerificationQuota quota)
    {
        Domain = DomainNames.Normalize(domain) ?? throw new ArgumentException("Invalid family domain.", nameof(domain));
        if (string.IsNullOrWhiteSpace(localPartPrefix) || localPartPrefix.Length > 64 ||
            localPartPrefix.Any(c => !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) && c != '-' && c != '_' && c != '.'))
            throw new ArgumentException("Use a literal ASCII letter/digit/punctuation prefix.", nameof(localPartPrefix));
        LocalPartPrefix = localPartPrefix.ToUpperInvariant();
        Quota = quota ?? throw new ArgumentNullException(nameof(quota));
    }

    public string Domain { get; }
    public string LocalPartPrefix { get; }
    public VerificationQuota Quota { get; }
}

public sealed class VerificationGuardOptions
{
    public VerificationQuota RecipientQuota { get; set; } = new VerificationQuota(3, TimeSpan.FromMinutes(15));
    public VerificationQuota IpQuota { get; set; } = new VerificationQuota(10, TimeSpan.FromMinutes(5));
    public VerificationQuota SessionQuota { get; set; } = new VerificationQuota(5, TimeSpan.FromMinutes(5));
    public VerificationQuota ScopeQuota { get; set; } = new VerificationQuota(30, TimeSpan.FromMinutes(1));
    public VerificationQuota ApplicationQuota { get; set; } = new VerificationQuota(120, TimeSpan.FromMinutes(1));
    public VerificationQuota InvalidRecipientSourceQuota { get; set; } = new VerificationQuota(3, TimeSpan.FromMinutes(15));
    public TimeSpan RecipientSuppressionLifetime { get; set; } = TimeSpan.FromHours(24);
    public TimeSpan PermitFeedbackLifetime { get; set; } = TimeSpan.FromHours(24);
    public bool RequireTrustedSource { get; set; } = true;
    public IEnumerable<VerificationEmailFamily> EmailFamilies { get; set; } = Array.Empty<VerificationEmailFamily>();
}

/// <summary>Scope, IP and session are derived by trusted host code, never accepted directly from form fields.</summary>
public sealed class VerificationRequest
{
    public VerificationRequest(string? email, IPAddress? trustedClientIp = null,
        string? serverSessionId = null, string scope = "default")
    {
        Email = email;
        TrustedClientIp = trustedClientIp;
        ServerSessionId = serverSessionId;
        Scope = scope;
    }

    public string? Email { get; }
    public IPAddress? TrustedClientIp { get; }
    public string? ServerSessionId { get; }
    public string Scope { get; }
}

public sealed class VerificationAdmission
{
    public VerificationAdmission(VerificationDecision decision, Guid? permitId = null,
        VerificationDimension? dimension = null, TimeSpan? retryAfter = null)
    {
        Decision = decision;
        PermitId = permitId;
        Dimension = dimension;
        RetryAfter = retryAfter;
    }

    public VerificationDecision Decision { get; }
    public bool CanSend => Decision == VerificationDecision.Allowed && PermitId.HasValue;
    public Guid? PermitId { get; }
    /// <summary>Internal telemetry; do not expose the dimensions or policy thresholds to untrusted callers.</summary>
    public VerificationDimension? Dimension { get; }
    public TimeSpan? RetryAfter { get; }
}
