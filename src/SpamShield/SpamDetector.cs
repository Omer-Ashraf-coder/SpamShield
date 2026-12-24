using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace SpamShield;

/// <summary>Instantiate once per application, and call from trusted registration code before persistence.</summary>
public sealed class SpamDetector
{
    private readonly ShieldMode _mode;
    private readonly bool _requireEmail;
    private readonly bool _requirePhone;
    private readonly bool _rejectDisposable;
    private readonly int _reviewThreshold;
    private readonly int _velocityThreshold;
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
        if (options.RecentDomainAge < TimeSpan.Zero || options.RecentDomainAge > TimeSpan.FromDays(365))
            throw new ArgumentOutOfRangeException(nameof(options.RecentDomainAge));

        _mode = options.Mode;
        _requireEmail = options.RequireEmail;
        _requirePhone = options.RequirePhone;
        _rejectDisposable = options.RejectKnownDisposableDomains;
        _reviewThreshold = options.ReviewThreshold;
        _velocityThreshold = options.RegistrationsPerWindow;
        _recentDomainAge = options.RecentDomainAge;
        _domains = new DomainCatalog(options);
        _watchedIps = new HashSet<string>(StringComparer.Ordinal);
        foreach (var ip in options.WatchedIpAddresses ?? throw new ArgumentNullException(nameof(options.WatchedIpAddresses)))
        {
            if (ip is null) throw new ArgumentException("Watch-list entries must be IP addresses.");
            _watchedIps.Add(CanonicalIp(ip).ToString());
        }
        _history = history ?? new InMemoryVelocityStore(options.VelocityWindow, options.MaxTrackedIps);
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    private static IPAddress CanonicalIp(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    public DetectionResult Analyze(RegistrationContext registration)
    {
        if (registration is null) throw new ArgumentNullException(nameof(registration));
        if (string.IsNullOrWhiteSpace(registration.Scope) || registration.Scope.Length > 128)
            throw new ArgumentException("Invalid trusted scope.", nameof(registration));
        var findings = new List<Finding>();
        var now = _clock();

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

            var created = registration.DomainCreatedAt;
            if (created.HasValue && created.Value <= now && now - created.Value < _recentDomainAge)
                findings.Add(new Finding(ReasonCode.RecentlyRegisteredDomain, 20));
        }

        var phone = PhoneRules.Check(registration.Phone);
        var cell = PhoneRules.Check(registration.Cell);
        if (_requirePhone && phone == PhoneStatus.Missing && cell == PhoneStatus.Missing)
            findings.Add(new Finding(ReasonCode.RequiredPhoneMissing, 100, true));
        if (phone == PhoneStatus.Invalid || cell == PhoneStatus.Invalid)
            findings.Add(new Finding(ReasonCode.InvalidPhoneFormat, 100, true));
        if (phone == PhoneStatus.NonPersonalNanp || cell == PhoneStatus.NonPersonalNanp)
            findings.Add(new Finding(ReasonCode.NonPersonalNanpNumber, 90, true));

        var ip = registration.TrustedClientIp;
        if (ip != null) ip = CanonicalIp(ip);
        if (ip == null || ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any))
            findings.Add(new Finding(ReasonCode.MissingTrustedIp, 0));
        else
        {
            if (_watchedIps.Contains(ip.ToString()))
                findings.Add(new Finding(ReasonCode.WatchedIpAddress, 35));
            var observation = _history.Record(registration.Scope, ip, now);
            if (observation.Status == VelocityStatus.CapacityReached)
                findings.Add(new Finding(ReasonCode.HistoryCapacityReached, 0));
            else if (observation.Count >= _velocityThreshold)
                findings.Add(new Finding(ReasonCode.RegistrationVelocity, 40));
        }

        int score = Math.Min(100, findings.Sum(f => f.Score));
        // Weak signals never add up to a hard rejection. That requires an explicit hard rule.
        var recommendation = findings.Any(f => f.HardReject) ? SpamDecision.Reject
            : score >= _reviewThreshold ? SpamDecision.Review : SpamDecision.Allow;
        return new DetectionResult(recommendation, _mode, score, findings.AsReadOnly());
    }
}
