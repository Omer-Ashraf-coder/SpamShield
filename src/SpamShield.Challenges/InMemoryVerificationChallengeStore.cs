using System.Security.Cryptography;

namespace SpamShield.Challenges;

/// <summary>Bounded, atomic process-local store. Production replicas need shared durable state.</summary>
public sealed class InMemoryVerificationChallengeStore : IVerificationChallengeStore
{
    private sealed class Flow
    {
        internal Flow(ChallengeReservation reservation, DateTimeOffset now)
        {
            Expiry = now + reservation.FlowLifetime;
            Lifetime = reservation.FlowLifetime;
            CodeLifetime = reservation.CodeLifetime;
            MaximumFailures = reservation.MaximumFailedAttempts;
            MaximumIssues = reservation.MaximumIssues;
        }
        internal DateTimeOffset Expiry { get; }
        internal TimeSpan Lifetime { get; }
        internal TimeSpan CodeLifetime { get; }
        internal int MaximumFailures { get; }
        internal int MaximumIssues { get; }
        internal int FailedAttempts;
        internal int Issues;
        internal Guid ChallengeId;
        internal string Binding = string.Empty;
        internal byte[]? Digest;
        internal DateTimeOffset CodeExpiry;
        internal bool Verified;

        internal void ClearDigest()
        {
            if (Digest != null) CryptographicOperations.ZeroMemory(Digest);
            Digest = null;
        }
    }

    private readonly object _gate = new();
    private readonly Dictionary<string, Flow> _flows = new(StringComparer.Ordinal);
    private readonly int _maxFlows;
    private DateTimeOffset _lastTime = DateTimeOffset.MinValue;
    private DateTimeOffset _nextSweep = DateTimeOffset.MinValue;

    public InMemoryVerificationChallengeStore(int maxFlows = 20_000)
    {
        if (maxFlows < 1 || maxFlows > 1_000_000) throw new ArgumentOutOfRangeException(nameof(maxFlows));
        _maxFlows = maxFlows;
    }

    public ChallengeStoreIssueResult TryIssue(ChallengeReservation reservation)
    {
        if (reservation == null) throw new ArgumentNullException(nameof(reservation));
        lock (_gate)
        {
            var now = NormalizeTime(reservation.Now);
            Sweep(now);
            if (!_flows.TryGetValue(reservation.FlowFingerprint, out var flow))
            {
                if (_flows.Count >= _maxFlows)
                {
                    Sweep(now, true);
                    if (_flows.Count >= _maxFlows)
                        return new ChallengeStoreIssueResult(ChallengeIssueStatus.StoreUnavailable);
                }
                flow = new Flow(reservation, now);
                _flows.Add(reservation.FlowFingerprint, flow);
            }
            else if (flow.Expiry <= now)
            {
                // Expired server-side pending registrations must not be reused by the host.
                Remove(reservation.FlowFingerprint, flow);
                flow = new Flow(reservation, now);
                _flows.Add(reservation.FlowFingerprint, flow);
            }

            if (flow.Verified) return new ChallengeStoreIssueResult(ChallengeIssueStatus.AlreadyVerified);
            if (flow.MaximumFailures != reservation.MaximumFailedAttempts ||
                flow.MaximumIssues != reservation.MaximumIssues || flow.Lifetime != reservation.FlowLifetime ||
                flow.CodeLifetime != reservation.CodeLifetime)
                return new ChallengeStoreIssueResult(ChallengeIssueStatus.StoreUnavailable);
            if (flow.FailedAttempts >= flow.MaximumFailures)
                return new ChallengeStoreIssueResult(ChallengeIssueStatus.AttemptsExhausted);
            if (flow.Issues >= flow.MaximumIssues)
                return new ChallengeStoreIssueResult(ChallengeIssueStatus.IssueLimit);

            // Replacement invalidates the previous challenge but preserves the absolute flow deadline
            // and cumulative guessing budget, including if the proposed recipient changes.
            flow.ClearDigest();
            flow.Binding = reservation.BindingFingerprint;
            flow.ChallengeId = reservation.ChallengeId;
            flow.Digest = reservation.CodeDigest.ToArray();
            var requestedExpiry = now + reservation.CodeLifetime;
            flow.CodeExpiry = requestedExpiry < flow.Expiry ? requestedExpiry : flow.Expiry;
            flow.Issues++;
            return new ChallengeStoreIssueResult(ChallengeIssueStatus.Issued, flow.ChallengeId, flow.CodeExpiry);
        }
    }

    public ChallengeVerificationStatus TryVerify(ChallengeAttempt attempt)
    {
        if (attempt == null) throw new ArgumentNullException(nameof(attempt));
        lock (_gate)
        {
            var now = NormalizeTime(attempt.Now);
            if (!_flows.TryGetValue(attempt.FlowFingerprint, out var flow))
            {
                Sweep(now);
                return ChallengeVerificationStatus.Invalid;
            }
            if (flow.Expiry <= now)
            {
                Remove(attempt.FlowFingerprint, flow);
                Sweep(now);
                return ChallengeVerificationStatus.Expired;
            }
            Sweep(now);
            // Wrong contexts or outdated IDs must not consume another challenge's attempt budget.
            if (flow.ChallengeId != attempt.ChallengeId ||
                !string.Equals(flow.Binding, attempt.BindingFingerprint, StringComparison.Ordinal))
                return ChallengeVerificationStatus.Invalid;
            if (flow.Verified) return ChallengeVerificationStatus.AlreadyVerified;
            if (flow.FailedAttempts >= flow.MaximumFailures)
                return ChallengeVerificationStatus.AttemptsExhausted;
            if (flow.CodeExpiry <= now)
            {
                flow.ClearDigest();
                return ChallengeVerificationStatus.Expired;
            }
            if (flow.Digest == null) return ChallengeVerificationStatus.Invalid;
            if (CryptographicOperations.FixedTimeEquals(flow.Digest, attempt.CodeDigest.Span))
            {
                flow.ClearDigest();
                flow.Verified = true;
                return ChallengeVerificationStatus.Verified;
            }

            flow.FailedAttempts++;
            if (flow.FailedAttempts >= flow.MaximumFailures)
            {
                flow.ClearDigest();
                return ChallengeVerificationStatus.AttemptsExhausted;
            }
            return ChallengeVerificationStatus.Invalid;
        }
    }

    private DateTimeOffset NormalizeTime(DateTimeOffset now)
    {
        if (now > _lastTime) _lastTime = now;
        return _lastTime;
    }

    private void Remove(string key, Flow flow)
    {
        flow.ClearDigest();
        _flows.Remove(key);
    }

    private void Sweep(DateTimeOffset now, bool force = false)
    {
        if (!force && now < _nextSweep) return;
        foreach (var pair in _flows.ToArray())
        {
            if (pair.Value.Expiry <= now) Remove(pair.Key, pair.Value);
            else if (pair.Value.CodeExpiry <= now) pair.Value.ClearDigest();
        }
        _nextSweep = now.AddSeconds(30);
    }
}
