namespace SpamShield.Verification;

/// <summary>
/// Thread-safe process-local reference store. Rolling windows are exact, admissions are atomic,
/// and state is bounded. Use an atomic shared implementation for a multi-instance deployment.
/// </summary>
public sealed class InMemoryVerificationGuardStore : IVerificationGuardStore
{
    private sealed class Counter
    {
        public Counter(VerificationQuota quota) { Quota = quota; }
        public VerificationQuota Quota { get; }
        public LinkedList<DateTimeOffset> Events { get; } = new LinkedList<DateTimeOffset>();
    }

    private sealed class Permit
    {
        public Permit(VerificationReservation reservation, DateTimeOffset expires)
        {
            Recipient = reservation.RecipientFingerprint;
            BounceBuckets = reservation.BounceBuckets;
            Expires = expires;
            SuppressionLifetime = reservation.SuppressionLifetime;
        }

        public string Recipient { get; }
        public IReadOnlyList<VerificationBucket> BounceBuckets { get; }
        public DateTimeOffset Expires { get; }
        public TimeSpan SuppressionLifetime { get; }
        public bool Recorded { get; set; }
    }

    private readonly object _gate = new object();
    private readonly Dictionary<string, Counter> _counters = new Dictionary<string, Counter>(StringComparer.Ordinal);
    private readonly Dictionary<Guid, Permit> _permits = new Dictionary<Guid, Permit>();
    private readonly Dictionary<string, DateTimeOffset> _suppressed = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
    private readonly int _maxBuckets;
    private readonly int _maxPermits;
    private readonly int _maxSuppressions;
    private readonly int _maxEvents;
    private int _events;
    private DateTimeOffset _nextSweep = DateTimeOffset.MinValue;
    private DateTimeOffset _lastTime = DateTimeOffset.MinValue;
    private DateTimeOffset _pressureUntil = DateTimeOffset.MinValue;

    public InMemoryVerificationGuardStore(int maxBuckets = 20_000, int maxPermits = 20_000,
        int maxSuppressions = 20_000, int maxEvents = 100_000)
    {
        _maxBuckets = ValidateCapacity(maxBuckets, nameof(maxBuckets));
        _maxPermits = ValidateCapacity(maxPermits, nameof(maxPermits));
        _maxSuppressions = ValidateCapacity(maxSuppressions, nameof(maxSuppressions));
        _maxEvents = ValidateCapacity(maxEvents, nameof(maxEvents));
    }

    private static int ValidateCapacity(int value, string name)
    {
        if (value < 1 || value > 1_000_000) throw new ArgumentOutOfRangeException(name);
        return value;
    }

    public VerificationAdmission TryReserve(VerificationReservation reservation)
    {
        if (reservation == null) throw new ArgumentNullException(nameof(reservation));
        lock (_gate)
        {
            var now = NormalizeTime(reservation.Now);
            Sweep(now);
            if (now < _pressureUntil)
                return new VerificationAdmission(VerificationDecision.StoreUnavailable);
            if (_suppressed.TryGetValue(reservation.RecipientFingerprint, out var expiry))
            {
                if (expiry > now)
                    return new VerificationAdmission(VerificationDecision.RecipientSuppressed, retryAfter: expiry - now);
                _suppressed.Remove(reservation.RecipientFingerprint);
            }

            var feedbackCheck = CheckBuckets(reservation.BounceBuckets, now, VerificationDecision.SourceCoolingDown);
            if (feedbackCheck != null) return feedbackCheck;
            var sendCheck = CheckBuckets(reservation.SendBuckets, now, VerificationDecision.RateLimited);
            if (sendCheck != null) return sendCheck;

            // Check every bound before consuming any quota. Refuse to send rather than silently evict live state.
            int missing = reservation.SendBuckets.Count(b => !_counters.ContainsKey(b.Fingerprint));
            if (_counters.Count + missing > _maxBuckets || _permits.Count >= _maxPermits ||
                _events + reservation.SendBuckets.Count > _maxEvents ||
                _permits.ContainsKey(reservation.PermitId))
                return new VerificationAdmission(VerificationDecision.StoreUnavailable);

            _permits.Add(reservation.PermitId, new Permit(reservation, now + reservation.FeedbackLifetime));
            foreach (var bucket in reservation.SendBuckets)
            {
                var counter = GetOrCreate(bucket);
                counter.Events.AddLast(now);
                _events++;
            }
            return new VerificationAdmission(VerificationDecision.Allowed, reservation.PermitId);
        }
    }

    public VerificationFeedbackStatus RecordInvalidRecipient(Guid permitId, string recipientFingerprint, DateTimeOffset now)
    {
        lock (_gate)
        {
            now = NormalizeTime(now);
            Sweep(now);
            if (!_permits.TryGetValue(permitId, out var permit))
                return VerificationFeedbackStatus.UnknownPermit;
            if (permit.Expires <= now)
            {
                _permits.Remove(permitId);
                return VerificationFeedbackStatus.UnknownPermit;
            }
            if (!string.Equals(permit.Recipient, recipientFingerprint, StringComparison.Ordinal))
                return VerificationFeedbackStatus.MismatchedRecipient;
            if (permit.Recorded) return VerificationFeedbackStatus.Duplicate;

            if (_suppressed.TryGetValue(permit.Recipient, out var expiry) && expiry <= now)
                _suppressed.Remove(permit.Recipient);

            int missing = 0;
            int additionalEvents = 0;
            foreach (var bucket in permit.BounceBuckets)
            {
                if (!TryGetActive(bucket, now, out var counter))
                {
                    MarkPressure(now);
                    return VerificationFeedbackStatus.StoreUnavailable;
                }
                if (counter == null) missing++;
                if (counter == null || counter.Events.Count < bucket.Quota.Limit) additionalEvents++;
            }
            if ((!_suppressed.ContainsKey(permit.Recipient) && _suppressed.Count >= _maxSuppressions) ||
                _counters.Count + missing > _maxBuckets || _events + additionalEvents > _maxEvents)
            {
                // Do not acknowledge partial feedback; let the authenticated host retry and alert.
                MarkPressure(now);
                return VerificationFeedbackStatus.StoreUnavailable;
            }

            _suppressed[permit.Recipient] = now + permit.SuppressionLifetime;
            foreach (var bucket in permit.BounceBuckets)
            {
                var counter = GetOrCreate(bucket);
                // Retain the latest threshold events; older excess events cannot change the current cooldown.
                if (counter.Events.Count >= bucket.Quota.Limit)
                {
                    counter.Events.RemoveFirst();
                    _events--;
                }
                counter.Events.AddLast(now);
                _events++;
            }
            permit.Recorded = true;
            return VerificationFeedbackStatus.Recorded;
        }
    }

    private void MarkPressure(DateTimeOffset now) => _pressureUntil = now.AddSeconds(30);

    private DateTimeOffset NormalizeTime(DateTimeOffset now)
    {
        // A backwards wall clock cannot prematurely reset rolling limits or reorder stored events.
        if (now > _lastTime) _lastTime = now;
        return _lastTime;
    }

    private VerificationAdmission? CheckBuckets(IReadOnlyList<VerificationBucket> buckets, DateTimeOffset now,
        VerificationDecision blocked)
    {
        foreach (var bucket in buckets)
        {
            if (!TryGetActive(bucket, now, out var counter))
                return new VerificationAdmission(VerificationDecision.StoreUnavailable);
            if (counter != null && counter.Events.Count >= bucket.Quota.Limit)
                return new VerificationAdmission(blocked, dimension: bucket.Dimension,
                    retryAfter: counter.Events.First!.Value + bucket.Quota.Window - now);
        }
        return null;
    }

    private bool TryGetActive(VerificationBucket bucket, DateTimeOffset now, out Counter? counter)
    {
        if (!_counters.TryGetValue(bucket.Fingerprint, out counter)) return true;
        Prune(counter, now);
        if (counter.Events.Count == 0)
        {
            _counters.Remove(bucket.Fingerprint);
            counter = null;
            return true;
        }
        // A distributed deployment must share consistent guard policy across its instances.
        return counter.Quota.Limit == bucket.Quota.Limit && counter.Quota.Window == bucket.Quota.Window;
    }

    private Counter GetOrCreate(VerificationBucket bucket)
    {
        if (!_counters.TryGetValue(bucket.Fingerprint, out var counter))
        {
            counter = new Counter(bucket.Quota);
            _counters.Add(bucket.Fingerprint, counter);
        }
        return counter;
    }

    private void Prune(Counter counter, DateTimeOffset now)
    {
        while (counter.Events.First != null && counter.Events.First.Value + counter.Quota.Window <= now)
        {
            counter.Events.RemoveFirst();
            _events--;
        }
    }

    private void Sweep(DateTimeOffset now)
    {
        if (now < _nextSweep) return;
        foreach (var key in _counters.Keys.ToArray())
        {
            var counter = _counters[key];
            Prune(counter, now);
            if (counter.Events.Count == 0) _counters.Remove(key);
        }
        foreach (var key in _permits.Where(pair => pair.Value.Expires <= now).Select(pair => pair.Key).ToArray())
            _permits.Remove(key);
        foreach (var key in _suppressed.Where(pair => pair.Value <= now).Select(pair => pair.Key).ToArray())
            _suppressed.Remove(key);
        _nextSweep = now.AddSeconds(30);
    }
}
