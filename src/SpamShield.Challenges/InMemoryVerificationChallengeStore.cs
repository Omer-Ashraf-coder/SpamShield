using System.Security.Cryptography;

namespace SpamShield.Challenges;

/// <summary>Bounded, atomic process-local store. Production replicas need shared durable state.</summary>
public sealed class InMemoryVerificationChallengeStore : IVerificationChallengeIssuePreflight
{
    private sealed class Flow
    {
        internal Flow(ChallengeReservation reservation, DateTimeOffset now)
            : this(now + reservation.FlowLifetime, reservation.FlowLifetime, reservation.CodeLifetime,
                reservation.MaximumFailedAttempts, reservation.MaximumIssues) { }

        internal Flow(DateTimeOffset expiry, TimeSpan lifetime, TimeSpan codeLifetime, int maximumFailures, int maximumIssues)
        {
            Expiry = expiry;
            Lifetime = lifetime;
            CodeLifetime = codeLifetime;
            MaximumFailures = maximumFailures;
            MaximumIssues = maximumIssues;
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
    private bool _keepExistingFlowPolicy;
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
            var denied = CheckIssueCore(reservation, now, out var flow);
            if (denied.HasValue) return new ChallengeStoreIssueResult(denied.Value);
            if (flow == null)
            {
                flow = new Flow(reservation, now);
                _flows.Add(reservation.FlowFingerprint, flow);
            }

            // Replacement invalidates the previous challenge but preserves the absolute flow deadline
            // and cumulative guessing budget, including if the proposed recipient changes.
            flow.ClearDigest();
            flow.Binding = reservation.BindingFingerprint;
            flow.ChallengeId = reservation.ChallengeId;
            flow.Digest = reservation.CodeDigest.ToArray();
            var requestedExpiry = now + flow.CodeLifetime;
            flow.CodeExpiry = requestedExpiry < flow.Expiry ? requestedExpiry : flow.Expiry;
            flow.Issues++;
            return new ChallengeStoreIssueResult(ChallengeIssueStatus.Issued, flow.ChallengeId, flow.CodeExpiry, now);
        }
    }

    public ChallengeIssueStatus? CheckIssue(ChallengeReservation reservation)
    {
        if (reservation == null) throw new ArgumentNullException(nameof(reservation));
        lock (_gate)
        {
            var now = NormalizeTime(reservation.Now);
            return CheckIssueCore(reservation, now, out _);
        }
    }

    private ChallengeIssueStatus? CheckIssueCore(ChallengeReservation reservation, DateTimeOffset now, out Flow? flow)
    {
        Sweep(now);
        if (_flows.TryGetValue(reservation.FlowFingerprint, out flow) && flow.Expiry <= now)
        {
            // Expired pending IDs must not be reused by the host.
            Remove(reservation.FlowFingerprint, flow);
            flow = null;
        }
        if (flow == null)
        {
            if (_flows.Count >= _maxFlows) Sweep(now, true);
            return _flows.Count >= _maxFlows ? ChallengeIssueStatus.StoreUnavailable : null;
        }
        if (flow.Verified) return ChallengeIssueStatus.AlreadyVerified;
        if (!_keepExistingFlowPolicy && (flow.MaximumFailures != reservation.MaximumFailedAttempts ||
            flow.MaximumIssues != reservation.MaximumIssues || flow.Lifetime != reservation.FlowLifetime ||
            flow.CodeLifetime != reservation.CodeLifetime))
            return ChallengeIssueStatus.StoreUnavailable;
        if (flow.FailedAttempts >= flow.MaximumFailures) return ChallengeIssueStatus.AttemptsExhausted;
        if (flow.Issues >= flow.MaximumIssues) return ChallengeIssueStatus.IssueLimit;
        return null;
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
        if (now < _lastTime && _lastTime - now > TimeSpan.FromSeconds(1))
            throw new IOException("Challenge clock moved backwards.");
        if (now > _lastTime) _lastTime = now;
        return _lastTime;
    }

    internal void UseDatabaseClock(DateTimeOffset now)
    {
        // Called under the SQL row lock, after reading the authenticated snapshot.
        if (now < _lastTime) throw new InvalidDataException("Database clock moved backwards.");
        _keepExistingFlowPolicy = true;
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

    internal void PruneExpired(DateTimeOffset now)
    {
        lock (_gate) Sweep(NormalizeTime(now), true);
    }

    internal void WriteSnapshot(BinaryWriter writer)
    {
        lock (_gate)
        {
            writer.Write(1);
            writer.Write(_maxFlows);
            WriteTime(writer, _lastTime);
            WriteTime(writer, _nextSweep);
            writer.Write(_flows.Count);
            foreach (var pair in _flows)
            {
                var flow = pair.Value;
                writer.Write(pair.Key);
                WriteTime(writer, flow.Expiry);
                writer.Write(flow.Lifetime.Ticks);
                writer.Write(flow.CodeLifetime.Ticks);
                writer.Write(flow.MaximumFailures);
                writer.Write(flow.MaximumIssues);
                writer.Write(flow.FailedAttempts);
                writer.Write(flow.Issues);
                writer.Write(flow.ChallengeId.ToByteArray());
                writer.Write(flow.Binding);
                WriteTime(writer, flow.CodeExpiry);
                writer.Write(flow.Verified);
                writer.Write(flow.Digest != null);
                if (flow.Digest != null) writer.Write(flow.Digest);
            }
        }
    }

    internal static InMemoryVerificationChallengeStore ReadSnapshot(BinaryReader reader)
    {
        if (reader.ReadInt32() != 1) throw new InvalidDataException("Unsupported challenge snapshot.");
        var store = new InMemoryVerificationChallengeStore(reader.ReadInt32())
        {
            _lastTime = ReadTime(reader),
            _nextSweep = ReadTime(reader)
        };
        int count = reader.ReadInt32();
        if (count < 0 || count > store._maxFlows) throw new InvalidDataException("Invalid flow count.");
        for (int i = 0; i < count; i++)
        {
            string key = ReadFingerprint(reader);
            var expiry = ReadTime(reader);
            var lifetime = TimeSpan.FromTicks(reader.ReadInt64());
            var codeLifetime = TimeSpan.FromTicks(reader.ReadInt64());
            int maxFailures = reader.ReadInt32(), maxIssues = reader.ReadInt32();
            if (codeLifetime < TimeSpan.FromSeconds(1) || codeLifetime > TimeSpan.FromMinutes(15) ||
                lifetime < codeLifetime || lifetime > TimeSpan.FromHours(1) ||
                maxFailures is < 1 or > 10 || maxIssues is < 1 or > 10)
                throw new InvalidDataException("Invalid challenge policy.");
            var flow = new Flow(expiry, lifetime, codeLifetime, maxFailures, maxIssues)
            {
                FailedAttempts = reader.ReadInt32(),
                Issues = reader.ReadInt32(),
                ChallengeId = new Guid(reader.ReadBytes(16)),
                Binding = ReadFingerprint(reader),
                CodeExpiry = ReadTime(reader),
                Verified = reader.ReadBoolean()
            };
            if (reader.ReadBoolean())
            {
                flow.Digest = reader.ReadBytes(32);
                if (flow.Digest.Length != 32) throw new InvalidDataException("Truncated digest.");
            }
            if (flow.FailedAttempts < 0 || flow.FailedAttempts > maxFailures ||
                flow.Issues < 1 || flow.Issues > maxIssues || flow.ChallengeId == Guid.Empty ||
                flow.CodeExpiry > expiry || ((flow.Verified || flow.FailedAttempts == maxFailures) && flow.Digest != null))
                throw new InvalidDataException("Invalid challenge state.");
            store._flows.Add(key, flow);
        }
        return store;
    }

    private static void WriteTime(BinaryWriter writer, DateTimeOffset time) => writer.Write(time.UtcDateTime.Ticks);
    private static DateTimeOffset ReadTime(BinaryReader reader) => new DateTimeOffset(reader.ReadInt64(), TimeSpan.Zero);
    private static string ReadFingerprint(BinaryReader reader)
    {
        string value = reader.ReadString();
        if (value.Length != 44 || Convert.FromBase64String(value).Length != 32)
            throw new InvalidDataException("Invalid fingerprint.");
        return value;
    }

}
