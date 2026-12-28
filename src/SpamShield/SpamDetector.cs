using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using SpamShield.Policies;

namespace SpamShield;

/// <summary>Instantiate once per application, and call from trusted registration code before persistence.</summary>
public sealed class SpamDetector
{
    private readonly ShieldMode _mode;
    private readonly bool _allowPolicyModeOverride;
    private readonly bool _requireEmail;
    private readonly bool _allowInternationalEmailLocalParts;
    private readonly bool _requirePhone;
    private readonly bool _assumeNanp;
    private readonly bool _rejectDisposable;
    private readonly int _reviewThreshold;
    private readonly int _velocityThreshold;
    private readonly int _overflowThreshold;
    private readonly bool _reviewOnCapacity;
    private readonly int _ipv6PrefixLength;
    private readonly TimeSpan _recentDomainAge;
    private readonly DomainCatalog _domains;
    private readonly HashSet<string> _watchedIps;
    private readonly IVelocityStore _history;
    private readonly Func<DateTimeOffset> _clock;

    public SpamDetector(ShieldOptions? options = null, IVelocityStore? history = null,
        Func<DateTimeOffset>? clock = null)
    {
        options ??= new ShieldOptions();
        if (!Enum.IsDefined(typeof(ShieldMode), options.Mode))
            throw new ArgumentOutOfRangeException(nameof(options.Mode));
        if (options.ReviewThreshold < 1 || options.ReviewThreshold > 100)
            throw new ArgumentOutOfRangeException(nameof(options.ReviewThreshold));
        if (options.RegistrationsPerWindow < 1)
            throw new ArgumentOutOfRangeException(nameof(options.RegistrationsPerWindow));
        if (options.OverflowRegistrationsPerWindow < 0)
            throw new ArgumentOutOfRangeException(nameof(options.OverflowRegistrationsPerWindow));
        if (options.RecentDomainAge < TimeSpan.Zero || options.RecentDomainAge > TimeSpan.FromDays(365))
            throw new ArgumentOutOfRangeException(nameof(options.RecentDomainAge));

        _mode = options.Mode;
        _allowPolicyModeOverride = options.AllowPolicyModeOverride;
        _requireEmail = options.RequireEmail;
        _allowInternationalEmailLocalParts = options.AllowInternationalEmailLocalParts;
        _requirePhone = options.RequirePhone;
        _assumeNanp = options.AssumeNanpForNationalPhone;
        _rejectDisposable = options.RejectKnownDisposableDomains;
        _reviewThreshold = options.ReviewThreshold;
        _velocityThreshold = options.RegistrationsPerWindow;
        _overflowThreshold = options.OverflowRegistrationsPerWindow;
        _reviewOnCapacity = options.ReviewOnVelocityCapacity;
        _ipv6PrefixLength = NetworkIdentity.ValidatePrefix(options.Ipv6PrefixLength);
        _recentDomainAge = options.RecentDomainAge;
        _domains = new DomainCatalog(options);
        _watchedIps = new HashSet<string>(StringComparer.Ordinal);
        foreach (var ip in options.WatchedIpAddresses ?? throw new ArgumentNullException(nameof(options.WatchedIpAddresses)))
        {
            if (ip is null) throw new ArgumentException("Watch-list entries must be IP addresses.");
            _watchedIps.Add(CanonicalIp(ip).ToString());
        }
        _history = history ?? new InMemoryVelocityStore(options.VelocityWindow, options.MaxTrackedIps, ipv6PrefixLength: 128);
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>The immutable host settings used when no scoped override is present.</summary>
    public ShieldMode Mode => _mode;
    public bool AllowsPolicyModeOverride => _allowPolicyModeOverride;
    public ShieldMode GetEffectiveMode(DetectorPolicy? policy = null) =>
        _allowPolicyModeOverride ? policy?.ModeOverride ?? _mode : _mode;
    public int DefaultReviewThreshold => _reviewThreshold;

    /// <summary>Describe an editable rule's host baseline without evaluating a registration.
    /// Scored phone uncertainty follows the active review threshold; all phone uncertainty shares one maximum contribution.</summary>
    public RuleOverride GetDefaultRule(ReasonCode reason, DetectorPolicy? policy = null)
        => new RuleOverride(reason,
            reason == ReasonCode.DisposableEmailDomain && _rejectDisposable ? RuleAction.Block : RuleAction.Score,
            DefaultPoints(reason, policy?.ReviewThreshold));

    private static bool IsUncertainPhone(ReasonCode reason) => reason is ReasonCode.Nanp555Exchange
        or ReasonCode.PossibleNanp555Exchange or ReasonCode.UnrecognizedNationalFormat or ReasonCode.ImplausibleNumberPattern;

    private int DefaultPoints(ReasonCode reason, int? reviewThreshold = null) => reason switch
    {
        ReasonCode.DisposableEmailDomain => 65,
        ReasonCode.RecentlyRegisteredDomain => 20,
        ReasonCode.RegistrationVelocity => 40,
        ReasonCode.UnusualEmailSyntax or ReasonCode.RelatedWatchedDomain or ReasonCode.WatchedIpAddress
            or ReasonCode.DomainExplicitlyRejectsMail or ReasonCode.DomainNotFound or ReasonCode.DomainHasNoMailRoute => 35,
        // Without a trusted numbering region, an unfamiliar national format says
        // nothing about fraud. Other suspicious patterns still count normally.
        ReasonCode.UnrecognizedNationalFormat when !_assumeNanp => 0,
        _ when IsUncertainPhone(reason) => reviewThreshold ?? _reviewThreshold,
        _ => throw new ArgumentOutOfRangeException(nameof(reason))
    };

    private static IPAddress CanonicalIp(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    public DetectionResult Analyze(RegistrationContext registration) => AnalyzeCore(registration, null);

    /// <summary>Use one trusted immutable scoped revision for the entire attempt. Velocity state stays on this detector.</summary>
    public DetectionResult AnalyzeWithPolicy(RegistrationContext registration, DetectorPolicyRevision revision)
    {
        if (revision == null) throw new ArgumentNullException(nameof(revision));
        return AnalyzeCore(registration, revision);
    }

    private DetectionResult AnalyzeCore(RegistrationContext registration, DetectorPolicyRevision? revision)
    {
        ValidateContext(registration);
        ValidatePolicyScope(registration, revision);
        var now = _clock();
        var (findings, domain) = EvaluateLocal(registration);
        RecordSource(registration, findings, now);
        ApplyDomainEvidence(findings, domain, registration.DomainCreatedAt, MailRoutingStatus.Unknown, now);
        return FinalizeResult(findings, revision);
    }

    /// <summary>Optionally enrich a registration with domain-only information. Hard local failures skip the provider.</summary>
    public Task<DetectionResult> AnalyzeAsync(RegistrationContext registration,
        IDomainIntelligenceProvider provider, CancellationToken cancellationToken = default) =>
        AnalyzeAsyncCore(registration, provider, null, cancellationToken);

    public Task<DetectionResult> AnalyzeAsyncWithPolicy(RegistrationContext registration,
        IDomainIntelligenceProvider provider, DetectorPolicyRevision revision, CancellationToken cancellationToken = default)
    {
        if (revision == null) throw new ArgumentNullException(nameof(revision));
        return AnalyzeAsyncCore(registration, provider, revision, cancellationToken);
    }

    private async Task<DetectionResult> AnalyzeAsyncCore(RegistrationContext registration,
        IDomainIntelligenceProvider provider, DetectorPolicyRevision? revision, CancellationToken cancellationToken)
    {
        ValidateContext(registration);
        ValidatePolicyScope(registration, revision);
        if (provider is null) throw new ArgumentNullException(nameof(provider));
        cancellationToken.ThrowIfCancellationRequested();

        var now = _clock();
        var (findings, domain) = EvaluateLocal(registration);
        RecordSource(registration, findings, now);
        var evidence = DomainIntelligenceResult.Unknown;
        if (domain != null && !findings.Any(f => revision != null && revision.Policy.Overrides.TryGetValue(f.Code, out var rule)
            ? rule.Action == RuleAction.Block : f.HardReject))
        {
            try
            {
                evidence = await provider.LookupAsync(domain, cancellationToken).ConfigureAwait(false)
                    ?? DomainIntelligenceResult.Unknown;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                evidence = DomainIntelligenceResult.Unknown;
            }
            catch (TimeoutException)
            {
                evidence = DomainIntelligenceResult.Unknown;
            }
            catch (System.Net.Http.HttpRequestException)
            {
                evidence = DomainIntelligenceResult.Unknown;
            }

            cancellationToken.ThrowIfCancellationRequested();
            // Unknown information is not a negative risk signal.
            if (evidence.MailRouting == MailRoutingStatus.Unknown && evidence.DomainCreatedAt == null)
                findings.Add(new Finding(ReasonCode.DomainIntelligenceUnavailable, 0));
        }

        ApplyDomainEvidence(findings, domain, registration.DomainCreatedAt ?? evidence.DomainCreatedAt,
            evidence.MailRouting, now);
        return FinalizeResult(findings, revision);
    }

    private static void ValidatePolicyScope(RegistrationContext registration, DetectorPolicyRevision? revision)
    {
        if (revision != null && !string.Equals(revision.Scope, registration.Scope, StringComparison.Ordinal))
            throw new ArgumentException("Detector policy scope mismatch.", nameof(revision));
    }

    private static void ValidateContext(RegistrationContext registration)
    {
        if (registration is null) throw new ArgumentNullException(nameof(registration));
        if (string.IsNullOrWhiteSpace(registration.Scope) || registration.Scope.Length > 128)
            throw new ArgumentException("Invalid trusted scope.", nameof(registration));
    }

    private (List<Finding> Findings, string? Domain) EvaluateLocal(RegistrationContext registration)
    {
        var findings = new List<Finding>();
        var (status, domain) = EmailSyntax.Check(registration.Email);
        if (status == EmailStatus.Missing && _requireEmail)
            findings.Add(new Finding(ReasonCode.RequiredEmailMissing, 100, true));
        if (status == EmailStatus.Invalid)
            findings.Add(new Finding(ReasonCode.InvalidEmailFormat, 100, true));
        if (status == EmailStatus.Unusual ||
            (status == EmailStatus.InternationalLocalPart && !_allowInternationalEmailLocalParts))
            findings.Add(new Finding(ReasonCode.UnusualEmailSyntax, DefaultPoints(ReasonCode.UnusualEmailSyntax)));

        if (domain != null)
        {
            if (_domains.IsDisposable(domain))
                findings.Add(new Finding(ReasonCode.DisposableEmailDomain, DefaultPoints(ReasonCode.DisposableEmailDomain), _rejectDisposable));
            else if (_domains.IsRelated(domain))
                findings.Add(new Finding(ReasonCode.RelatedWatchedDomain, DefaultPoints(ReasonCode.RelatedWatchedDomain)));
        }

        var phone = PhoneRules.Check(registration.Phone, _assumeNanp);
        var cell = PhoneRules.Check(registration.Cell, _assumeNanp);
        if (_requirePhone && phone == PhoneStatus.Missing && cell == PhoneStatus.Missing)
            findings.Add(new Finding(ReasonCode.RequiredPhoneMissing, 100, true));
        if (phone == PhoneStatus.Invalid || cell == PhoneStatus.Invalid)
            findings.Add(new Finding(ReasonCode.InvalidPhoneFormat, 100, true));
        // Record each distinct reason. Finalization allocates the highest eligible
        // phone score, even if the first field is only informational.
        foreach (var phoneStatus in new[] { phone, cell }.Distinct())
        {
            ReasonCode? code = phoneStatus switch
            {
                PhoneStatus.Nanp555Exchange => ReasonCode.Nanp555Exchange,
                PhoneStatus.PossibleNanp555Exchange => ReasonCode.PossibleNanp555Exchange,
                PhoneStatus.UnrecognizedNationalFormat => ReasonCode.UnrecognizedNationalFormat,
                PhoneStatus.ImplausibleNumberPattern => ReasonCode.ImplausibleNumberPattern,
                _ => null
            };
            if (code.HasValue)
                findings.Add(new Finding(code.Value, DefaultPoints(code.Value)));
        }
        if (phone == PhoneStatus.NonPersonalNanp || cell == PhoneStatus.NonPersonalNanp)
            findings.Add(new Finding(ReasonCode.NonPersonalNanpNumber, 90, true));

        return (findings, domain);
    }

    private void ApplyDomainEvidence(List<Finding> findings, string? domain, DateTimeOffset? created,
        MailRoutingStatus mailRouting, DateTimeOffset now)
    {
        if (domain == null) return;
        if (created.HasValue && created.Value <= now && now - created.Value < _recentDomainAge)
            findings.Add(new Finding(ReasonCode.RecentlyRegisteredDomain, DefaultPoints(ReasonCode.RecentlyRegisteredDomain)));
        // DNS answers describe a domain, not a user's identity. Treat negative observations as review signals.
        switch (mailRouting)
        {
            case MailRoutingStatus.NullMx:
                findings.Add(new Finding(ReasonCode.DomainExplicitlyRejectsMail, DefaultPoints(ReasonCode.DomainExplicitlyRejectsMail)));
                break;
            case MailRoutingStatus.DomainNotFound:
                findings.Add(new Finding(ReasonCode.DomainNotFound, DefaultPoints(ReasonCode.DomainNotFound)));
                break;
            case MailRoutingStatus.NoMailRoute:
                findings.Add(new Finding(ReasonCode.DomainHasNoMailRoute, DefaultPoints(ReasonCode.DomainHasNoMailRoute)));
                break;
        }
    }

    private void RecordSource(RegistrationContext registration, List<Finding> findings, DateTimeOffset now)
    {
        var ip = registration.TrustedClientIp;
        if (ip != null) ip = CanonicalIp(ip);
        if (ip == null || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            findings.Add(new Finding(ReasonCode.MissingTrustedIp, 0));
        else
        {
            if (_watchedIps.Contains(ip.ToString()))
                findings.Add(new Finding(ReasonCode.WatchedIpAddress, DefaultPoints(ReasonCode.WatchedIpAddress)));
            var observation = _history.Record(registration.Scope, NetworkIdentity.ForBudget(ip, _ipv6PrefixLength), now);
            if (observation.Status == VelocityStatus.CapacityReached)
            {
                findings.Add(new Finding(ReasonCode.HistoryCapacityReached, 0));
                if (_overflowThreshold > 0 && observation.Count >= _overflowThreshold)
                    findings.Add(new Finding(ReasonCode.RegistrationVelocity, DefaultPoints(ReasonCode.RegistrationVelocity)));
            }
            else if (observation.Count >= _velocityThreshold)
                findings.Add(new Finding(ReasonCode.RegistrationVelocity, DefaultPoints(ReasonCode.RegistrationVelocity)));
        }

    }

    private DetectionResult FinalizeResult(List<Finding> findings, DetectorPolicyRevision? revision)
    {
        int threshold = revision?.Policy.ReviewThreshold ?? _reviewThreshold;
        bool forcedReview = false;
        if (findings.Any(f => IsUncertainPhone(f.Code)) ||
            (revision != null && (revision.Policy.Overrides.Count != 0 || revision.Policy.ReviewThreshold.HasValue)))
        {
            var effective = new List<Finding>();
            int bestPhoneScore = -1, bestPhoneIndex = -1;
            foreach (var finding in findings)
            {
                bool uncertainPhone = IsUncertainPhone(finding.Code);
                int points = uncertainPhone ? DefaultPoints(finding.Code, threshold) : finding.Score;
                bool hard = finding.HardReject;
                if (revision != null && revision.Policy.Overrides.TryGetValue(finding.Code, out var rule))
                {
                    if (rule.Action == RuleAction.Disabled) continue;
                    points = rule.Score;
                    hard = rule.Action == RuleAction.Block;
                    forcedReview |= rule.Action == RuleAction.Review;
                }
                if (uncertainPhone)
                {
                    // Do not double count phone/cell uncertainty. Allocate only the largest eligible
                    // contribution, while retaining every non-disabled reason and its explicit action.
                    if (points > bestPhoneScore) { bestPhoneScore = points; bestPhoneIndex = effective.Count; }
                    points = 0;
                }
                effective.Add(new Finding(finding.Code, points, hard));
            }
            if (bestPhoneIndex >= 0)
            {
                var best = effective[bestPhoneIndex];
                effective[bestPhoneIndex] = new Finding(best.Code, bestPhoneScore, best.HardReject);
            }
            findings = effective;
        }
        int score = Math.Min(100, findings.Sum(f => f.Score));
        // Weak signals never add up to a hard rejection. That requires an explicit hard rule.
        var recommendation = findings.Any(f => f.HardReject) ? SpamDecision.Reject
            : forcedReview || score >= threshold || (_reviewOnCapacity && findings.Any(f => f.Code == ReasonCode.HistoryCapacityReached))
                ? SpamDecision.Review : SpamDecision.Allow;
        return new DetectionResult(recommendation, GetEffectiveMode(revision?.Policy), score, findings.AsReadOnly(), revision?.Version ?? 0);
    }
}
