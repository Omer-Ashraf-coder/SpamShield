using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace SpamShield.Verification;

/// <summary>Reusable singleton for the explicit decision immediately before sending a verification email.</summary>
public sealed class VerificationGuard
{
    private readonly int _reservedCapacityPercent;
    private readonly VerificationQuota _recipient;
    private readonly VerificationQuota _ip;
    private readonly VerificationQuota _sustainedSource;
    private readonly VerificationQuota _sustainedNetwork;
    private readonly int _ipv6NetworkPrefixLength;
    private readonly VerificationQuota _sustainedAllocation;
    private readonly int _ipv6AllocationPrefixLength;
    private readonly VerificationQuota _sustainedScope;
    private readonly VerificationQuota _session;
    private readonly VerificationQuota _scope;
    private readonly VerificationQuota _application;
    private readonly VerificationQuota _sustained;
    private readonly int _ipv6PrefixLength;
    private readonly HashSet<string> _plusDomains;
    private readonly bool _groupGmailAliases;
    private readonly bool _allowSessionOnly;
    private readonly VerificationQuota _bounceSource;
    private readonly VerificationEmailFamily[] _families;
    private readonly TimeSpan _suppressionLifetime;
    private readonly TimeSpan _feedbackLifetime;
    private readonly bool _requireSource;
    private readonly byte[] _key;
    private readonly IVerificationGuardStore _store;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Action<StorageDiagnostic>? _diagnostics;
    private readonly Action<VerificationBudgetObservation>? _budgetObserver;

    public VerificationGuard(VerificationGuardOptions? options = null, IVerificationGuardStore? store = null,
        byte[]? fingerprintKey = null, Func<DateTimeOffset>? clock = null)
    {
        options ??= new VerificationGuardOptions();
        _diagnostics = options.OnStorageFailure;
        _budgetObserver = options.OnBudgetObserved;
        if (options.ReservedCapacityPercent < 0 || options.ReservedCapacityPercent > 90)
            throw new ArgumentOutOfRangeException(nameof(options.ReservedCapacityPercent));
        if (options.ReservedCapacityPercent > 0 && store != null && store is not IReservedCapacityVerificationGuardStore)
            throw new ArgumentException("This store does not support reserved verification capacity.", nameof(store));
        _reservedCapacityPercent = options.ReservedCapacityPercent;
        _recipient = options.RecipientQuota ?? throw new ArgumentNullException(nameof(options.RecipientQuota));
        _ip = options.IpQuota ?? throw new ArgumentNullException(nameof(options.IpQuota));
        _sustainedSource = options.SustainedSourceQuota ?? throw new ArgumentNullException(nameof(options.SustainedSourceQuota));
        _sustainedNetwork = options.SustainedIpv6NetworkQuota ?? throw new ArgumentNullException(nameof(options.SustainedIpv6NetworkQuota));
        _sustainedAllocation = options.SustainedIpv6AllocationQuota ?? throw new ArgumentNullException(nameof(options.SustainedIpv6AllocationQuota));
        _sustainedScope = options.SustainedScopeQuota ?? throw new ArgumentNullException(nameof(options.SustainedScopeQuota));
        _session = options.SessionQuota ?? throw new ArgumentNullException(nameof(options.SessionQuota));
        _scope = options.ScopeQuota ?? throw new ArgumentNullException(nameof(options.ScopeQuota));
        _application = options.ApplicationQuota ?? throw new ArgumentNullException(nameof(options.ApplicationQuota));
        _sustained = options.SustainedApplicationQuota ?? throw new ArgumentNullException(nameof(options.SustainedApplicationQuota));
        _ipv6PrefixLength = NetworkIdentity.ValidatePrefix(options.Ipv6PrefixLength);
        _ipv6NetworkPrefixLength = Math.Min(_ipv6PrefixLength, NetworkIdentity.ValidatePrefix(options.Ipv6NetworkPrefixLength));
        _ipv6AllocationPrefixLength = Math.Min(_ipv6NetworkPrefixLength, NetworkIdentity.ValidatePrefix(options.Ipv6AllocationPrefixLength));
        _groupGmailAliases = options.GroupGmailAliases;
        _allowSessionOnly = options.AllowSessionOnlySource;
        _plusDomains = new HashSet<string>(StringComparer.Ordinal);
        var plusDomains = (options.PlusAliasDomains ?? throw new ArgumentNullException(nameof(options.PlusAliasDomains))).Take(129).ToArray();
        if (plusDomains.Length > 128) throw new ArgumentException("Configure at most 128 plus-alias domains.", nameof(options.PlusAliasDomains));
        foreach (var domain in plusDomains)
        {
            _plusDomains.Add(DomainNames.Normalize(domain) ?? throw new ArgumentException("Invalid plus-alias domain.", nameof(options.PlusAliasDomains)));
        }
        _bounceSource = options.InvalidRecipientSourceQuota ?? throw new ArgumentNullException(nameof(options.InvalidRecipientSourceQuota));
        if (options.RecipientSuppressionLifetime <= TimeSpan.Zero || options.RecipientSuppressionLifetime > TimeSpan.FromDays(7))
            throw new ArgumentOutOfRangeException(nameof(options.RecipientSuppressionLifetime));
        if (options.PermitFeedbackLifetime <= TimeSpan.Zero || options.PermitFeedbackLifetime > TimeSpan.FromDays(7))
            throw new ArgumentOutOfRangeException(nameof(options.PermitFeedbackLifetime));
        _suppressionLifetime = options.RecipientSuppressionLifetime;
        _feedbackLifetime = options.PermitFeedbackLifetime;
        _requireSource = options.RequireTrustedSource;
        _families = (options.EmailFamilies ?? throw new ArgumentNullException(nameof(options.EmailFamilies))).Take(129).ToArray();
        if (_families.Length > 128 || _families.Any(f => f == null) ||
            _families.GroupBy(f => f.Domain + "|" + f.LocalPartPrefix, StringComparer.Ordinal).Any(group => group.Count() > 1))
            throw new ArgumentException("Configure at most 128 distinct email families.", nameof(options.EmailFamilies));
        _families = _families.OrderByDescending(f => f.LocalPartPrefix.Length).ToArray();

        // Shared deployments must supply a common secret; process-local defaults never save this key.
        if (fingerprintKey == null && store != null)
            throw new ArgumentException("A supplied store requires a stable secret fingerprint key.", nameof(fingerprintKey));
        if (fingerprintKey != null && (fingerprintKey.Length < 32 || fingerprintKey.Length > 128))
            throw new ArgumentException("Use a cryptographically random secret of 32–128 bytes.", nameof(fingerprintKey));
        _key = fingerprintKey == null ? new byte[32] : (byte[])fingerprintKey.Clone();
        if (fingerprintKey == null)
        {
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(_key);
        }
        _store = store ?? new InMemoryVerificationGuardStore(ValidateStorePolicy(options));
        _clock = clock ?? StableProcessClock.Now;
    }

    /// <summary>Effective permit retention captured when this guard was constructed.</summary>
    public TimeSpan PermitFeedbackLifetime => _feedbackLifetime;

    public VerificationAdmission TryAcquire(VerificationRequest request)
    {
        if (request == null) throw new ArgumentNullException(nameof(request));
        var email = EmailAddresses.Normalize(request.Email);
        if (email == null || !ValidId(request.Scope) ||
            (request.ServerSessionId != null && !ValidId(request.ServerSessionId)))
            return new VerificationAdmission(VerificationDecision.InvalidRequest);

        var ip = request.TrustedClientIp;
        if (ip?.IsIPv4MappedToIPv6 == true) ip = ip.MapToIPv4();
        if (ip != null && (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.None))) ip = null;
        if (_requireSource && ip == null && (!_allowSessionOnly || request.ServerSessionId == null))
            return new VerificationAdmission(VerificationDecision.MissingTrustedSource);

        string scope = request.Scope;
        string recipientFingerprint = SuppressionFingerprint(scope, email);
        // Budget and suppression grouping never establish account identity.
        var send = new List<VerificationBucket>
        {
            Bucket(VerificationDimension.Recipient, _recipient, scope, MailboxBudgetKey(email))
        };
        var bounce = new List<VerificationBucket>();
        if (ip != null)
        {
            // Application-wide network budget also covers multiple tenants.
            var source = NetworkIdentity.ForBudget(ip, _ipv6PrefixLength).ToString();
            send.Add(Bucket(VerificationDimension.SourceIp, _ip, source));
            send.Add(Bucket(VerificationDimension.SustainedSourceIp, _sustainedSource, source));
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            {
                send.Add(Bucket(VerificationDimension.SustainedIpv6Network, _sustainedNetwork,
                    NetworkIdentity.ForBudget(ip, _ipv6NetworkPrefixLength).ToString()));
                send.Add(Bucket(VerificationDimension.SustainedIpv6Allocation, _sustainedAllocation,
                    NetworkIdentity.ForBudget(ip, _ipv6AllocationPrefixLength).ToString()));
            }
            bounce.Add(Bucket(VerificationDimension.BouncedIp, _bounceSource, source));
        }
        if (request.ServerSessionId != null)
        {
            send.Add(Bucket(VerificationDimension.Session, _session, scope, request.ServerSessionId));
            bounce.Add(Bucket(VerificationDimension.BouncedSession, _bounceSource, scope, request.ServerSessionId));
        }
        send.Add(SharedBucket(VerificationDimension.Scope, _scope, scope, request));
        send.Add(SharedBucket(VerificationDimension.SustainedScope, _sustainedScope, scope, request));
        send.Add(SharedBucket(VerificationDimension.Application, _application, "all", request));
        send.Add(SharedBucket(VerificationDimension.SustainedApplication, _sustained, "all", request));

        int at = email.LastIndexOf('@');
        var domain = email.Substring(at + 1);
        var localPart = email.Substring(0, at);
        var family = _families.FirstOrDefault(f => f.Domain == domain &&
            localPart.StartsWith(f.LocalPartPrefix, StringComparison.OrdinalIgnoreCase));
        if (family != null)
            send.Add(Bucket(VerificationDimension.EmailFamily, family.Quota, scope, family.Domain, family.LocalPartPrefix));

        var id = Guid.NewGuid();
        var reservation = new VerificationReservation(id, recipientFingerprint, send.AsReadOnly(), bounce.AsReadOnly(),
            _clock(), _feedbackLifetime, _suppressionLifetime, _budgetObserver != null);
        try
        {
            var admission = _store.TryReserve(reservation);
            // Never allow an inconsistent adapter response to authorize a send.
            if (admission == null || (admission.Decision == VerificationDecision.Allowed && admission.PermitId != id))
                return new VerificationAdmission(VerificationDecision.StoreUnavailable);
            // Observe only completed storage operations, outside its lock/transaction.
            // Callback failures must not turn a committed permit into a failed admission.
            if (_budgetObserver != null && admission.BudgetSamples != null &&
                (admission.Decision == VerificationDecision.Allowed || admission.Decision == VerificationDecision.RateLimited))
                foreach (var sample in admission.BudgetSamples)
                {
                    try { _budgetObserver(new VerificationBudgetObservation(sample, scope, OrdinaryLimit(sample.Quota))); }
                    catch (Exception) { /* Host telemetry is best effort. */ }
                }
            return admission;
        }
        catch (Exception ex) when (StorageFailures.IsKnown(ex))
        {
            StorageFailures.Report(_diagnostics, StorageOperation.GuardAdmission, ex);
            return new VerificationAdmission(VerificationDecision.StoreUnavailable);
        }
    }

    /// <summary>
    /// Call only after authenticating the delivery event and identifying a verification message.
    /// Only permanent recipient-not-found feedback may affect future sends.
    /// </summary>
    public VerificationFeedbackStatus RecordDelivery(Guid permitId, string? recipientEmail, string scope,
        VerificationDeliveryOutcome outcome)
    {
        if (!Enum.IsDefined(typeof(VerificationDeliveryOutcome), outcome)) return VerificationFeedbackStatus.InvalidRequest;
        if (outcome != VerificationDeliveryOutcome.PermanentRecipientNotFound) return VerificationFeedbackStatus.Ignored;
        var normalized = EmailAddresses.Normalize(recipientEmail);
        if (permitId == Guid.Empty || normalized == null || !ValidId(scope))
            return VerificationFeedbackStatus.InvalidRequest;
        try
        {
            return _store.RecordInvalidRecipient(permitId, SuppressionFingerprint(scope, normalized), _clock());
        }
        catch (Exception ex) when (StorageFailures.IsKnown(ex))
        {
            StorageFailures.Report(_diagnostics, StorageOperation.GuardFeedback, ex);
            return VerificationFeedbackStatus.StoreUnavailable;
        }
    }

    // A policy stamp binds the actual captured settings, not mutable options or enumeration order.
    // The compatibility stamp omits quota counts only; windows and identity grouping must not change.
    internal string PolicyStamp(bool limits = true)
    {
        var fields = new List<string> { "guard-policy-v4", limits ? "full" : "shape" };
        void Add(long value) => fields.Add(value.ToString(CultureInfo.InvariantCulture));
        void AddQuota(VerificationQuota quota)
        {
            Add(quota.Window.Ticks);
            if (limits) Add(quota.Limit);
        }
        foreach (var quota in new[] { _recipient, _ip, _session, _scope, _application, _sustained, _bounceSource, _sustainedSource, _sustainedNetwork, _sustainedAllocation, _sustainedScope })
            AddQuota(quota);
        Add(_ipv6PrefixLength);
        Add(_ipv6NetworkPrefixLength);
        Add(_ipv6AllocationPrefixLength);
        Add(_suppressionLifetime.Ticks);
        Add(_feedbackLifetime.Ticks);
        Add(_requireSource ? 1 : 0);
        Add(_allowSessionOnly ? 1 : 0);
        Add(_groupGmailAliases ? 1 : 0);
        Add(_plusDomains.Count);
        fields.AddRange(_plusDomains.OrderBy(d => d, StringComparer.Ordinal));
        Add(_families.Length);
        foreach (var family in _families.OrderBy(f => f.Domain, StringComparer.Ordinal)
            .ThenBy(f => f.LocalPartPrefix, StringComparer.Ordinal))
        {
            fields.Add(family.Domain);
            fields.Add(family.LocalPartPrefix);
            AddQuota(family.Quota);
        }
        // Preserve existing stamps when disabled. Reservation changes only admission counts,
        // so the explicit SQL limits migration can keep all live counters.
        if (limits && _reservedCapacityPercent != 0)
        {
            fields.Add("reserved-capacity-percent");
            Add(_reservedCapacityPercent);
        }
        return Fingerprint(fields.ToArray());
    }

    internal VerificationGuard PriorPolicy(VerificationGuardOptions options) =>
        new VerificationGuard(options, fingerprintKey: _key);

    internal VerificationQuota BounceQuota => _bounceSource;

    // Providers can fold mailbox case in authenticated feedback. Treat case variants
    // conservatively for suppression only; do not collapse plus tags or dots here.
    private string SuppressionFingerprint(string scope, string email) =>
        Fingerprint("folded-recipient-v1", scope, email.ToUpperInvariant());

    private string MailboxBudgetKey(string email)
    {
        int at = email.LastIndexOf('@');
        var local = email.Substring(0, at);
        var domain = email.Substring(at + 1);
        // Consumer Gmail only. Do not assume custom/hosted domains have these semantics.
        bool gmail = _groupGmailAliases && (domain == "gmail.com" || domain == "googlemail.com");
        if (gmail || _plusDomains.Contains(domain))
        {
            int plus = local.IndexOf('+');
            if (plus > 0) local = local.Substring(0, plus);
        }
        if (gmail)
        {
            local = local.Replace(".", "");
            domain = "gmail.com";
        }
        return (local + "@" + domain).ToUpperInvariant();
    }

    // Upper bound on accepted sends in arbitrary intervals: partition into quota windows.
    // This accounts for delayed feedback surviving across more than one admission window.
    internal static VerificationStoreCapacity ValidateStorePolicy(VerificationGuardOptions options)
    {
        var capacity = options.StoreCapacity ?? throw new ArgumentNullException(nameof(options.StoreCapacity));
        var burst = options.ApplicationQuota ?? throw new ArgumentNullException(nameof(options.ApplicationQuota));
        var sustained = options.SustainedApplicationQuota ?? throw new ArgumentNullException(nameof(options.SustainedApplicationQuota));
        if (options.PermitFeedbackLifetime <= TimeSpan.Zero || options.PermitFeedbackLifetime > TimeSpan.FromDays(7) ||
            options.RecipientSuppressionLifetime <= TimeSpan.Zero || options.RecipientSuppressionLifetime > TimeSpan.FromDays(7))
            throw new ArgumentException("Invalid retention policy.", nameof(options));
        long Bound(TimeSpan duration, VerificationQuota quota) =>
            (long)Math.Min(1_000_001m, Math.Ceiling((decimal)duration.Ticks / quota.Window.Ticks) * quota.Limit);
        long Maximum(TimeSpan duration) => Math.Min(Bound(duration, burst), Bound(duration, sustained));
        if (Maximum(options.PermitFeedbackLifetime) > capacity.MaxPermits ||
            Maximum(options.PermitFeedbackLifetime + options.RecipientSuppressionLifetime) > capacity.MaxSuppressions)
            throw new ArgumentException("Configured application quotas and retention exceed built-in permit or suppression capacity. Lower the quota/lifetime or size storage explicitly.", nameof(options));
        return capacity;
    }

    private static bool ValidId(string? id) => !string.IsNullOrWhiteSpace(id) && id!.Length <= 128 &&
        !id.Any(c => char.IsControl(c));

    private VerificationBucket SharedBucket(VerificationDimension dimension, VerificationQuota quota,
        string key, VerificationRequest request)
    {
        return new VerificationBucket(Fingerprint("bucket", dimension.ToString(), key), dimension, quota,
            request.IsTrustedContinuation ? quota.Limit : OrdinaryLimit(quota));
    }

    private int OrdinaryLimit(VerificationQuota quota) =>
        quota.Limit - (int)((long)quota.Limit * _reservedCapacityPercent / 100);

    private VerificationBucket Bucket(VerificationDimension dimension, VerificationQuota quota, params string[] parts)
    {
        var fields = new[] { "bucket", dimension.ToString() }.Concat(parts).ToArray();
        return new VerificationBucket(Fingerprint(fields), dimension, quota);
    }

    private string Fingerprint(params string[] parts)
    {
        var framed = new StringBuilder();
        foreach (var part in parts)
            framed.Append(part.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(part);
        using var hmac = new HMACSHA256(_key);
        return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(framed.ToString())));
    }
}
