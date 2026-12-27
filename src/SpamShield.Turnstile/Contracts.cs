namespace SpamShield.Turnstile;

public enum TurnstileDecision
{
    Verified,
    InvalidRequest,
    Rejected,
    Replay,
    HostnameMismatch,
    ActionMismatch,
    ContextMismatch,
    StaleChallenge,
    Busy,
    RateLimited,
    StoreUnavailable,
    ProviderUnavailable,
    InvalidProviderResponse,
    ProviderConfigurationError
}

/// <summary>Internal result only. Map failures to generic public messages; do not expose detailed reasons.</summary>
public sealed class TurnstileResult
{
    internal TurnstileResult(TurnstileDecision decision) => Decision = decision;
    public TurnstileDecision Decision { get; }
    public bool IsVerified => Decision == TurnstileDecision.Verified;
}

public sealed class TurnstileOptions
{
    /// <summary>Optional bounded, thread-safe internal diagnostic callback. Receives no request data.</summary>
    public Action<StorageDiagnostic>? OnStorageFailure { get; set; }
    /// <summary>Exact website hostnames, not URLs, wildcards or values taken from the request.</summary>
    public IEnumerable<string> AllowedHostnames { get; set; } = Array.Empty<string>();
    /// <summary>Expected widget action, chosen by the host, never from a request field.</summary>
    public string ExpectedAction { get; set; } = "register";
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);
    public int MaximumConcurrentValidations { get; set; } = 8;
    public int MaximumAttemptsPerMinute { get; set; } = 120;
    /// <summary>Optional rolling minute limit per trusted IPv4 address or IPv6 /64.
    /// Zero preserves the existing policy. When enabled, a trusted client IP is required.</summary>
    public int MaximumAttemptsPerSourcePerMinute { get; set; }
    /// <summary>Opt-in to transmitting the trusted client IP to Cloudflare.</summary>
    public bool IncludeRemoteIp { get; set; }
}

public enum TurnstileClaimStatus { Claimed, AlreadyClaimed, Unavailable }

/// <summary>
/// Atomic preclaim of a SHA-256 token digest, not the raw token. Retain claims for at least ten minutes
/// using nondecreasing time. Never evict a live claim, refund on failure, or fall back after a store error.
/// All workers and actions in the same trust boundary must share the same state.
/// </summary>
public interface ITurnstileReplayStore
{
    TurnstileClaimStatus TryClaim(string tokenFingerprint, DateTimeOffset now);
}

internal static class ReplayPolicy
{
    internal static readonly TimeSpan Retention = TimeSpan.FromMinutes(10);
    internal static bool ValidFingerprint(string value) =>
        value != null && value.Length == 64 && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
}
