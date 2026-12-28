using System;
using System.Collections.Generic;
using System.Net;

namespace SpamShield;

public enum ShieldMode { Monitor, Enforce }
public enum SpamDecision { Allow, Review, Reject }

public enum ReasonCode
{
    RequiredEmailMissing = 0,
    InvalidEmailFormat = 1,
    UnusualEmailSyntax = 2,
    DisposableEmailDomain = 3,
    RelatedWatchedDomain = 4,
    RecentlyRegisteredDomain = 5,
    RequiredPhoneMissing = 6,
    InvalidPhoneFormat = 7,
    NonPersonalNanpNumber = 8,
    RegistrationVelocity = 9,
    WatchedIpAddress = 10,
    HistoryCapacityReached = 11,
    MissingTrustedIp = 12,
    DomainExplicitlyRejectsMail = 13,
    DomainNotFound = 14,
    DomainHasNoMailRoute = 15,
    DomainIntelligenceUnavailable = 16,
    UncertainPhoneFormat = 17,
    Nanp555Exchange = 18,
    PossibleNanp555Exchange = 19,
    UnrecognizedNationalFormat = 20,
    ImplausibleNumberPattern = 21
}

public sealed class Finding
{
    public Finding(ReasonCode code, int score, bool hardReject = false)
    {
        Code = code;
        Score = score;
        HardReject = hardReject;
    }

    public ReasonCode Code { get; }
    public int Score { get; }
    public bool HardReject { get; }
}

/// <summary>Server-generated context. Never bind TrustedClientIp, Scope, or DomainCreatedAt from an untrusted request.</summary>
public sealed class RegistrationContext
{
    public RegistrationContext(string? email, string? phone = null, string? cell = null,
        IPAddress? trustedClientIp = null, string scope = "default",
        DateTimeOffset? domainCreatedAt = null)
    {
        Email = email;
        Phone = phone;
        Cell = cell;
        TrustedClientIp = trustedClientIp;
        Scope = scope;
        DomainCreatedAt = domainCreatedAt;
    }

    public string? Email { get; }
    public string? Phone { get; }
    public string? Cell { get; }
    public IPAddress? TrustedClientIp { get; }
    public string Scope { get; }
    public DateTimeOffset? DomainCreatedAt { get; }
}

public sealed class DetectionResult
{
    internal DetectionResult(SpamDecision recommendation, ShieldMode mode, int riskScore,
        IReadOnlyList<Finding> findings, long policyVersion = 0)
    {
        Recommendation = recommendation;
        Mode = mode;
        Decision = mode == ShieldMode.Monitor ? SpamDecision.Allow : recommendation;
        RiskScore = riskScore;
        Findings = findings;
        PolicyVersion = policyVersion;
    }

    public ShieldMode Mode { get; }
    public SpamDecision Recommendation { get; }
    public SpamDecision Decision { get; }
    public int RiskScore { get; }
    public long PolicyVersion { get; }
    public IReadOnlyList<Finding> Findings { get; }

    /// <summary>Whether the actual detector decision permits entering the host's verification flow.
    /// Review approval must be a trusted server decision for this exact attempt, after any required
    /// checks. It is not client input or a reusable CAPTCHA result. Reject is never overridden.
    /// This does not grant a send permit or account activation, and does not change the recommendation.</summary>
    public bool CanContinueToVerification(bool reviewApprovedByHost = false) =>
        Decision == SpamDecision.Allow || (Decision == SpamDecision.Review && reviewApprovedByHost);
}

public sealed class ShieldOptions
{
    public ShieldMode Mode { get; set; } = ShieldMode.Monitor;
    /// <summary>Allow trusted, scoped policy revisions to change detector mode. Off by default.
    /// Enable only after all application instances understand mode overrides.</summary>
    public bool AllowPolicyModeOverride { get; set; }
    public bool RequireEmail { get; set; } = true;
    /// <summary>Opt in only when the entire verification and delivery flow supports SMTPUTF8.
    /// Ordinary internationalized local parts do not contribute unusual-syntax risk;
    /// quoted or other unusual syntax retains its existing policy. No ownership claim.</summary>
    public bool AllowInternationalEmailLocalParts { get; set; }
    public bool RequirePhone { get; set; }
    /// <summary>Opt in only if the host knows national numbers are North American.</summary>
    public bool AssumeNanpForNationalPhone { get; set; }
    public bool RejectKnownDisposableDomains { get; set; } = true;
    public int ReviewThreshold { get; set; } = 35;
    public int RegistrationsPerWindow { get; set; } = 10;
    public TimeSpan VelocityWindow { get; set; } = TimeSpan.FromMinutes(5);
    public int Ipv6PrefixLength { get; set; } = 64;
    public int MaxTrackedIps { get; set; } = 10_000;
    /// <summary>Opt in only if the host has a usable review or challenge path. Capacity alone is a diagnostic by default.</summary>
    public bool ReviewOnVelocityCapacity { get; set; }
    /// <summary>Review threshold for a coarse overflow network; zero disables overflow-based review.</summary>
    public int OverflowRegistrationsPerWindow { get; set; } = 100;
    public TimeSpan RecentDomainAge { get; set; } = TimeSpan.FromDays(14);
    public IEnumerable<string> AdditionalDisposableDomains { get; set; } = Array.Empty<string>();
    public IEnumerable<string> AllowedDisposableDomains { get; set; } = Array.Empty<string>();
    public IEnumerable<IPAddress> WatchedIpAddresses { get; set; } = Array.Empty<IPAddress>();
    public IEnumerable<string> WatchDomainFamilies { get; set; } = Array.Empty<string>();
}
