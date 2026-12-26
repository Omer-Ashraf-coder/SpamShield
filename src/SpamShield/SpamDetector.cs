using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;

namespace SpamShield;

/// <summary>Instantiate once per application, and call from trusted registration code before persistence.</summary>
public sealed class SpamDetector
{
    private readonly ShieldMode _mode;
    private readonly bool _requireEmail;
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
        _requireEmail = options.RequireEmail;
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

    private static IPAddress CanonicalIp(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    public DetectionResult Analyze(RegistrationContext registration)
    {
        ValidateContext(registration);
        var now = _clock();
        var (findings, domain) = EvaluateLocal(registration);
        RecordSource(registration, findings, now);
        ApplyDomainEvidence(findings, domain, registration.DomainCreatedAt, MailRoutingStatus.Unknown, now);
        return FinalizeResult(findings);
    }

    /// <summary>Optionally enrich a registration with domain-only information. Hard local failures skip the provider.</summary>
    public async Task<DetectionResult> AnalyzeAsync(RegistrationContext registration,
        IDomainIntelligenceProvider provider, CancellationToken cancellationToken = default)
    {
        ValidateContext(registration);
        if (provider is null) throw new ArgumentNullException(nameof(provider));
        cancellationToken.ThrowIfCancellationRequested();

        var now = _clock();
        var (findings, domain) = EvaluateLocal(registration);
        RecordSource(registration, findings, now);
        var evidence = DomainIntelligenceResult.Unknown;
        if (domain != null && !findings.Any(f => f.HardReject))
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
        return FinalizeResult(findings);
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
        if (status == EmailStatus.Unusual)
            findings.Add(new Finding(ReasonCode.UnusualEmailSyntax, 35));

        if (domain != null)
        {
            if (_domains.IsDisposable(domain))
                findings.Add(new Finding(ReasonCode.DisposableEmailDomain, 65, _rejectDisposable));
            else if (_domains.IsRelated(domain))
                findings.Add(new Finding(ReasonCode.RelatedWatchedDomain, 35));
        }

        var phone = PhoneRules.Check(registration.Phone, _assumeNanp);
        var cell = PhoneRules.Check(registration.Cell, _assumeNanp);
        if (_requirePhone && phone == PhoneStatus.Missing && cell == PhoneStatus.Missing)
            findings.Add(new Finding(ReasonCode.RequiredPhoneMissing, 100, true));
        if (phone == PhoneStatus.Invalid || cell == PhoneStatus.Invalid)
            findings.Add(new Finding(ReasonCode.InvalidPhoneFormat, 100, true));
        // The former broad uncertainty reason added the review threshold once, even
        // when both contact fields were uncertain. Preserve the default risk score
        // while emitting every distinct reason for future filtering and policy work.
        bool countedUncertainPhone = false;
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
            {
                findings.Add(new Finding(code.Value, countedUncertainPhone ? 0 : _reviewThreshold));
                countedUncertainPhone = true;
            }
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
            findings.Add(new Finding(ReasonCode.RecentlyRegisteredDomain, 20));
        // DNS answers describe a domain, not a user's identity. Treat negative observations as review signals.
        switch (mailRouting)
        {
            case MailRoutingStatus.NullMx:
                findings.Add(new Finding(ReasonCode.DomainExplicitlyRejectsMail, 35));
                break;
            case MailRoutingStatus.DomainNotFound:
                findings.Add(new Finding(ReasonCode.DomainNotFound, 35));
                break;
            case MailRoutingStatus.NoMailRoute:
                findings.Add(new Finding(ReasonCode.DomainHasNoMailRoute, 35));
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
                findings.Add(new Finding(ReasonCode.WatchedIpAddress, 35));
            var observation = _history.Record(registration.Scope, NetworkIdentity.ForBudget(ip, _ipv6PrefixLength), now);
            if (observation.Status == VelocityStatus.CapacityReached)
            {
                findings.Add(new Finding(ReasonCode.HistoryCapacityReached, 0));
                if (_overflowThreshold > 0 && observation.Count >= _overflowThreshold)
                    findings.Add(new Finding(ReasonCode.RegistrationVelocity, 40));
            }
            else if (observation.Count >= _velocityThreshold)
                findings.Add(new Finding(ReasonCode.RegistrationVelocity, 40));
        }

    }

    private DetectionResult FinalizeResult(List<Finding> findings)
    {
        int score = Math.Min(100, findings.Sum(f => f.Score));
        // Weak signals never add up to a hard rejection. That requires an explicit hard rule.
        var recommendation = findings.Any(f => f.HardReject) ? SpamDecision.Reject
            : score >= _reviewThreshold || (_reviewOnCapacity && findings.Any(f => f.Code == ReasonCode.HistoryCapacityReached))
                ? SpamDecision.Review : SpamDecision.Allow;
        return new DetectionResult(recommendation, _mode, score, findings.AsReadOnly());
    }
}
