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
    BouncedSession,
    SustainedApplication,
    SustainedSourceIp,
    SustainedIpv6Network,
    SustainedIpv6Allocation,
    SustainedScope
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

/// <summary>Bounds for the built-in stores. Custom stores enforce their own capacity policy.</summary>
public sealed class VerificationStoreCapacity
{
    public VerificationStoreCapacity(int maxBuckets = 80_000, int maxPermits = 20_000,
        int maxSuppressions = 26_000, int maxEvents = 160_000)
    {
        MaxBuckets = Validate(maxBuckets, nameof(maxBuckets));
        MaxPermits = Validate(maxPermits, nameof(maxPermits));
        MaxSuppressions = Validate(maxSuppressions, nameof(maxSuppressions));
        MaxEvents = Validate(maxEvents, nameof(maxEvents));
    }

    public int MaxBuckets { get; }
    public int MaxPermits { get; }
    public int MaxSuppressions { get; }
    public int MaxEvents { get; }

    private static int Validate(int value, string name) =>
        value >= 1 && value <= 1_000_000 ? value : throw new ArgumentOutOfRangeException(name);
}

public sealed class VerificationGuardOptions
{
    /// <summary>Optional bounded, thread-safe internal diagnostic callback. Receives no request data.</summary>
    public Action<StorageDiagnostic>? OnStorageFailure { get; set; }
    /// <summary>Optional trusted-host telemetry for observed shared permit counters. Called after storage
    /// returns successfully; keep it bounded, thread-safe and nonblocking. Not a public response.</summary>
    public Action<VerificationBudgetObservation>? OnBudgetObserved { get; set; }
    public VerificationQuota RecipientQuota { get; set; } = new VerificationQuota(3, TimeSpan.FromMinutes(15));
    public VerificationQuota IpQuota { get; set; } = new VerificationQuota(10, TimeSpan.FromMinutes(5));
    /// <summary>Long-window source budget across all scopes, independent of the short IP quota.</summary>
    public VerificationQuota SustainedSourceQuota { get; set; } = new VerificationQuota(60, TimeSpan.FromDays(1));
    /// <summary>Additional long-window quota for a broader IPv6 allocation, across all scopes.</summary>
    public VerificationQuota SustainedIpv6NetworkQuota { get; set; } = new VerificationQuota(150, TimeSpan.FromDays(1));
    /// <summary>IPv6 allocation grouping; effective prefix is never narrower than Ipv6PrefixLength.</summary>
    public int Ipv6NetworkPrefixLength { get; set; } = 56;
    /// <summary>Additional broad IPv6 allocation budget across trusted scopes.</summary>
    public VerificationQuota SustainedIpv6AllocationQuota { get; set; } = new VerificationQuota(300, TimeSpan.FromDays(1));
    public int Ipv6AllocationPrefixLength { get; set; } = 48;
    /// <summary>Independent sustained budget for each host-derived tenant/scope. Not a guaranteed reservation.</summary>
    public VerificationQuota SustainedScopeQuota { get; set; } = new VerificationQuota(4_000, TimeSpan.FromDays(1));
    public VerificationQuota SessionQuota { get; set; } = new VerificationQuota(5, TimeSpan.FromMinutes(5));
    public VerificationQuota ScopeQuota { get; set; } = new VerificationQuota(30, TimeSpan.FromMinutes(1));
    public VerificationQuota ApplicationQuota { get; set; } = new VerificationQuota(120, TimeSpan.FromMinutes(1));
    /// <summary>Application-wide sustained budget in addition to the burst quota.</summary>
    public VerificationQuota SustainedApplicationQuota { get; set; } = new VerificationQuota(8_000, TimeSpan.FromDays(1));
    /// <summary>Percentage of shared scope and application quotas reserved for host-trusted continuations.
    /// Rounded down per quota. Zero preserves the existing admission policy.</summary>
    public int ReservedCapacityPercent { get; set; }
    public VerificationStoreCapacity StoreCapacity { get; set; } = new VerificationStoreCapacity();
    /// <summary>Network grouping for IPv6 source throttling. IPv4 remains per address.</summary>
    public int Ipv6PrefixLength { get; set; } = 64;
    /// <summary>Additional domains with verified plus-address semantics. No domain-wide dot folding.</summary>
    public IEnumerable<string> PlusAliasDomains { get; set; } = Array.Empty<string>();
    public bool GroupGmailAliases { get; set; } = true;
    /// <summary>Explicit opt-in for deployments without a trusted client IP; rotating sessions weaken enforcement.</summary>
    public bool AllowSessionOnlySource { get; set; }
    public VerificationQuota InvalidRecipientSourceQuota { get; set; } = new VerificationQuota(3, TimeSpan.FromMinutes(15));
    public TimeSpan RecipientSuppressionLifetime { get; set; } = TimeSpan.FromHours(24);
    /// <summary>How long an issued permit can receive correlated feedback. Includes a bounded retry allowance.</summary>
    public TimeSpan PermitFeedbackLifetime { get; set; } = TimeSpan.FromHours(48);
    public bool RequireTrustedSource { get; set; } = true;
    public IEnumerable<VerificationEmailFamily> EmailFamilies { get; set; } = Array.Empty<VerificationEmailFamily>();
}

/// <summary>Scope, IP and session are derived by trusted host code, never accepted directly from form fields.</summary>
public sealed class VerificationRequest
{
    public VerificationRequest(string? email, IPAddress? trustedClientIp = null,
        string? serverSessionId = null, string scope = "default")
        : this(email, trustedClientIp, serverSessionId, scope, false) { }

    private VerificationRequest(string? email, IPAddress? trustedClientIp,
        string? serverSessionId, string scope, bool trustedContinuation)
    {
        Email = email;
        TrustedClientIp = trustedClientIp;
        ServerSessionId = serverSessionId;
        Scope = scope;
        IsTrustedContinuation = trustedContinuation;
    }

    /// <summary>Only trusted host code may call this after independently authorizing this specific
    /// registration or recovery flow. Never use a client flag, an unverified email, or an IP alone.
    /// All ordinary source, recipient, session, suppression and total limits still apply.</summary>
    public static VerificationRequest ForTrustedContinuation(string? email, IPAddress? trustedClientIp = null,
        string? serverSessionId = null, string scope = "default") =>
        new VerificationRequest(email, trustedClientIp, serverSessionId, scope, true);

    internal bool IsTrustedContinuation { get; }
    public string? Email { get; }
    public IPAddress? TrustedClientIp { get; }
    public string? ServerSessionId { get; }
    public string Scope { get; }
}

public sealed class VerificationAdmission
{
    public VerificationAdmission(VerificationDecision decision, Guid? permitId = null,
        VerificationDimension? dimension = null, TimeSpan? retryAfter = null)
        : this(decision, permitId, dimension, retryAfter, false) { }

    public VerificationAdmission(VerificationDecision decision, Guid? permitId,
        VerificationDimension? dimension, TimeSpan? retryAfter, bool reservedCapacityReached)
    {
        Decision = decision;
        PermitId = permitId;
        Dimension = dimension;
        RetryAfter = retryAfter;
        ReservedCapacityReached = reservedCapacityReached;
    }

    /// <summary>Internal pressure signal: the ordinary shared limit was reached while that bucket
    /// still had reserved capacity. This is not a guarantee that a trusted request can send.</summary>
    public bool ReservedCapacityReached { get; }
    public VerificationDecision Decision { get; }
    internal IReadOnlyList<VerificationBudgetSample>? BudgetSamples { get; set; }
    public bool CanSend => Decision == VerificationDecision.Allowed && PermitId.HasValue;
    public Guid? PermitId { get; }
    /// <summary>Internal telemetry; do not expose the dimensions or policy thresholds to untrusted callers.</summary>
    public VerificationDimension? Dimension { get; }
    public TimeSpan? RetryAfter { get; }
}
