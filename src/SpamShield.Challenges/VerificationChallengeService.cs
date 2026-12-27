using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using SpamShield.Verification;

namespace SpamShield.Challenges;

/// <summary>
/// Optional registration-email proof. Host must resolve the pending registration, scope and email
/// from trusted server state and handle actual message dispatch and conditional account activation.
/// </summary>
public sealed class VerificationChallengeService
{
    private readonly VerificationGuard _guard;
    private readonly IVerificationChallengeStore _store;
    private readonly TimeSpan _codeLifetime;
    private readonly TimeSpan _flowLifetime;
    private readonly int _maxFailures;
    private readonly int _maxIssues;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Action<StorageDiagnostic>? _diagnostics;
    private readonly byte[] _key;

    public VerificationChallengeService(VerificationGuard guard, ChallengeOptions? options = null,
        IVerificationChallengeStore? store = null, byte[]? fingerprintKey = null, Func<DateTimeOffset>? clock = null)
    {
        _guard = guard ?? throw new ArgumentNullException(nameof(guard));
        options ??= new ChallengeOptions();
        _diagnostics = options.OnStorageFailure;
        if (options.CodeLifetime < TimeSpan.FromSeconds(1) || options.CodeLifetime > TimeSpan.FromMinutes(15))
            throw new ArgumentOutOfRangeException(nameof(options.CodeLifetime));
        if (options.FlowLifetime < options.CodeLifetime || options.FlowLifetime > TimeSpan.FromHours(1))
            throw new ArgumentOutOfRangeException(nameof(options.FlowLifetime));
        if (options.MaximumFailedAttempts is < 1 or > 10)
            throw new ArgumentOutOfRangeException(nameof(options.MaximumFailedAttempts));
        if (options.MaximumIssues is < 1 or > 10)
            throw new ArgumentOutOfRangeException(nameof(options.MaximumIssues));
        if (store != null && fingerprintKey == null)
            throw new ArgumentException("A supplied store requires a stable secret fingerprint key.", nameof(fingerprintKey));
        if (fingerprintKey != null && (fingerprintKey.Length < 32 || fingerprintKey.Length > 128))
            throw new ArgumentException("Use a cryptographically random secret of 32–128 bytes.", nameof(fingerprintKey));
        _key = fingerprintKey == null ? RandomNumberGenerator.GetBytes(32) : (byte[])fingerprintKey.Clone();
        _store = store ?? new InMemoryVerificationChallengeStore();
        _clock = clock ?? StableProcessClock.Now;
        _codeLifetime = options.CodeLifetime;
        _flowLifetime = options.FlowLifetime;
        _maxFailures = options.MaximumFailedAttempts;
        _maxIssues = options.MaximumIssues;
    }

    /// <summary>
    /// Issuance consumes a guard permit. The host must pass a server-generated pending-registration
    /// identifier that is stable across resends, bound to the requesting session, and not reused.
    /// A failed store operation does not refund the permit.
    /// </summary>
    public ChallengeIssueResult TryIssue(string pendingRegistrationId, VerificationRequest request)
    {
        if (request == null) throw new ArgumentNullException(nameof(request));
        var email = EmailAddresses.Normalize(request.Email);
        if (email == null || !ValidId(pendingRegistrationId) || !ValidId(request.Scope))
            return new ChallengeIssueResult(ChallengeIssueStatus.InvalidRequest);

        var flow = Fingerprint("registration-flow", request.Scope, pendingRegistrationId);
        var binding = Fingerprint("registration-email", flow, email);
        var id = Guid.NewGuid();
        // RandomNumberGenerator.GetInt32 samples without modulo bias. Preserve leading zeros.
        string code = RandomNumberGenerator.GetInt32(100_000_000).ToString("D8", CultureInfo.InvariantCulture);
        var digest = Digest("registration-code", binding, id.ToString("D"), code);
        ChallengeReservation Reservation(DateTimeOffset now) => new ChallengeReservation(id, flow, binding, digest, now,
            _codeLifetime, _flowLifetime, _maxFailures, _maxIssues);
        try
        {
            // A preflight avoids spending shared send capacity on known ineligible flows.
            // It grants no permission: the guarded atomic issue still has the final say.
            if (_store is IVerificationChallengeIssuePreflight preflight &&
                preflight.CheckIssue(Reservation(_clock())) is ChallengeIssueStatus denied)
                return new ChallengeIssueResult(denied == ChallengeIssueStatus.Issued
                    ? ChallengeIssueStatus.StoreUnavailable : denied);

            var permit = _guard.TryAcquire(request);
            if (!permit.CanSend || permit.PermitId is not Guid permitId || permitId == Guid.Empty)
                return new ChallengeIssueResult(permit.Decision == VerificationDecision.StoreUnavailable
                    ? ChallengeIssueStatus.StoreUnavailable : ChallengeIssueStatus.AdmissionDenied);

            var now = _clock();
            var issued = _store.TryIssue(Reservation(now));
            if (issued == null)
                return new ChallengeIssueResult(ChallengeIssueStatus.StoreUnavailable);
            if (issued.Status != ChallengeIssueStatus.Issued)
                return new ChallengeIssueResult(issued.Status);
            if (issued.ChallengeId != id || !issued.ExpiresAt.HasValue || issued.ExpiresAt.Value <= (issued.IssuedAt ?? now))
                return new ChallengeIssueResult(ChallengeIssueStatus.StoreUnavailable);
            return new ChallengeIssueResult(ChallengeIssueStatus.Issued, id, issued.ExpiresAt,
                permit, code);
        }
        catch (Exception ex) when (StorageFailures.IsKnown(ex))
        {
            StorageFailures.Report(_diagnostics, StorageOperation.ChallengeIssue, ex);
            return new ChallengeIssueResult(ChallengeIssueStatus.StoreUnavailable);
        }
    }

    /// <summary>
    /// No code is ever returned. A successful result proves control of the delivery address for
    /// this specific pending registration only. Host must enforce durable single-use activation.
    /// </summary>
    public ChallengeVerificationStatus TryVerify(string pendingRegistrationId, string scope, string? recipient,
        Guid challengeId, string? submittedCode)
    {
        var email = EmailAddresses.Normalize(recipient);
        if (email == null || !ValidId(pendingRegistrationId) || !ValidId(scope) || challengeId == Guid.Empty)
            return ChallengeVerificationStatus.InvalidRequest;
        var flow = Fingerprint("registration-flow", scope, pendingRegistrationId);
        var binding = Fingerprint("registration-email", flow, email);
        // Malformed codes count as failures for a matching challenge but cannot match a real code.
        bool wellFormed = submittedCode != null && submittedCode.Length == 8 &&
            submittedCode.All(c => c >= '0' && c <= '9');
        var digest = Digest("registration-code", binding, challengeId.ToString("D"),
            wellFormed ? submittedCode! : "invalid-code");
        try
        {
            return _store.TryVerify(new ChallengeAttempt(challengeId, flow, binding, digest, _clock()));
        }
        catch (Exception ex) when (StorageFailures.IsKnown(ex))
        {
            StorageFailures.Report(_diagnostics, StorageOperation.ChallengeVerify, ex);
            return ChallengeVerificationStatus.StoreUnavailable;
        }
    }

    internal string PolicyStamp() => Fingerprint("challenge-policy-v2",
        _codeLifetime.Ticks.ToString(CultureInfo.InvariantCulture),
        _flowLifetime.Ticks.ToString(CultureInfo.InvariantCulture),
        _maxFailures.ToString(CultureInfo.InvariantCulture),
        _maxIssues.ToString(CultureInfo.InvariantCulture));

    internal VerificationChallengeService PriorPolicy(ChallengeOptions options) =>
        new VerificationChallengeService(_guard, options, fingerprintKey: _key);

    private static bool ValidId(string? value) => !string.IsNullOrWhiteSpace(value) &&
        value!.Length <= 128 && !value.Any(char.IsControl);

    private string Fingerprint(params string[] fields) => Convert.ToBase64String(Digest(fields));

    private byte[] Digest(params string[] fields)
    {
        var data = new StringBuilder();
        foreach (string field in fields)
            data.Append(field.Length.ToString(CultureInfo.InvariantCulture)).Append(':').Append(field);
        return HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(data.ToString()));
    }
}
