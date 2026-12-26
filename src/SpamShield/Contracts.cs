using System;
using System.Collections.Generic;
using System.Net;

namespace SpamShield;

public enum ShieldMode { Monitor, Enforce }
public enum SpamDecision { Allow, Review, Reject }

public enum ReasonCode
{
    RequiredEmailMissing,
    InvalidEmailFormat,
    UnusualEmailSyntax,
    DisposableEmailDomain,
    RelatedWatchedDomain,
    RecentlyRegisteredDomain,
    RequiredPhoneMissing,
    InvalidPhoneFormat,
    NonPersonalNanpNumber,
    RegistrationVelocity,
    WatchedIpAddress,
    HistoryCapacityReached,
    MissingTrustedIp,
    DomainExplicitlyRejectsMail,
    DomainNotFound,
    DomainHasNoMailRoute,
    DomainIntelligenceUnavailable,
    UncertainPhoneFormat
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
        IReadOnlyList<Finding> findings)
    {
        Recommendation = recommendation;
        Decision = mode == ShieldMode.Monitor ? SpamDecision.Allow : recommendation;
        RiskScore = riskScore;
        Findings = findings;
    }

    public SpamDecision Recommendation { get; }
    public SpamDecision Decision { get; }
    public int RiskScore { get; }
    public IReadOnlyList<Finding> Findings { get; }
}

public sealed class ShieldOptions
{
    public ShieldMode Mode { get; set; } = ShieldMode.Monitor;
    public bool RequireEmail { get; set; } = true;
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
