namespace SpamShield.Verification;

/// <summary>
/// Thread-safe process-local reference store. Rolling windows are exact, admissions are atomic,
/// and state is bounded. Use an atomic shared implementation for a multi-instance deployment.
/// </summary>
public sealed partial class InMemoryVerificationGuardStore : IReservedCapacityVerificationGuardStore
{
    private sealed class Counter
    {
        public Counter(VerificationQuota quota) { Quota = quota; }
        public VerificationQuota Quota { get; set; }
        public LinkedList<DateTimeOffset> Events { get; } = new LinkedList<DateTimeOffset>();
    }

    private sealed class Permit
    {
        public Permit(VerificationReservation reservation, DateTimeOffset expires)
            : this(reservation.RecipientFingerprint, reservation.BounceBuckets, expires, reservation.SuppressionLifetime) { }

        public Permit(string recipient, IReadOnlyList<VerificationBucket> bounceBuckets, DateTimeOffset expires,
            TimeSpan suppressionLifetime)
        {
            Recipient = recipient;
            BounceBuckets = bounceBuckets;
            Expires = expires;
            SuppressionLifetime = suppressionLifetime;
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
    private VerificationQuota? _currentBounceQuota;
    private DateTimeOffset _nextSweep = DateTimeOffset.MinValue;
    private DateTimeOffset _lastTime = DateTimeOffset.MinValue;
    private DateTimeOffset _pressureUntil = DateTimeOffset.MinValue;

    public InMemoryVerificationGuardStore(int maxBuckets = 80_000, int maxPermits = 20_000,
        int maxSuppressions = 26_000, int maxEvents = 160_000)
    {
        _maxBuckets = ValidateCapacity(maxBuckets, nameof(maxBuckets));
        _maxPermits = ValidateCapacity(maxPermits, nameof(maxPermits));
        _maxSuppressions = ValidateCapacity(maxSuppressions, nameof(maxSuppressions));
        _maxEvents = ValidateCapacity(maxEvents, nameof(maxEvents));
    }

    public InMemoryVerificationGuardStore(VerificationStoreCapacity capacity)
        : this((capacity ?? throw new ArgumentNullException(nameof(capacity))).MaxBuckets,
            capacity.MaxPermits, capacity.MaxSuppressions, capacity.MaxEvents) { }

    internal bool MatchesCapacity(VerificationStoreCapacity capacity) =>
        _maxBuckets == capacity.MaxBuckets && _maxPermits == capacity.MaxPermits &&
        _maxSuppressions == capacity.MaxSuppressions && _maxEvents == capacity.MaxEvents;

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
            var sendCheck = CheckBuckets(reservation.SendBuckets, now, VerificationDecision.RateLimited, reservation.ObserveBudgets);
            if (sendCheck != null) return sendCheck;

            // Check every bound before consuming any quota. Refuse to send rather than silently evict live state.
            int missing = reservation.SendBuckets.Count(b => !_counters.ContainsKey(b.Fingerprint));
            if (_externalBuckets + _counters.Count + missing > _maxBuckets || _externalPermits + _permits.Count >= _maxPermits ||
                _externalEvents + _events + reservation.SendBuckets.Count > _maxEvents)
            {
                Sweep(now, true);
                missing = reservation.SendBuckets.Count(b => !_counters.ContainsKey(b.Fingerprint));
            }
            if (_externalBuckets + _counters.Count + missing > _maxBuckets || _externalPermits + _permits.Count >= _maxPermits ||
                _externalEvents + _events + reservation.SendBuckets.Count > _maxEvents || _permits.ContainsKey(reservation.PermitId))
                return new VerificationAdmission(VerificationDecision.StoreUnavailable);

            _permits.Add(reservation.PermitId, new Permit(reservation, now + reservation.FeedbackLifetime));
            var samples = reservation.ObserveBudgets ? new List<VerificationBudgetSample>(4) : null;
            foreach (var bucket in reservation.SendBuckets)
            {
                var counter = GetOrCreate(bucket);
                counter.Events.AddLast(now);
                _events++;
                if (samples != null && VerificationBudgetSample.IsShared(bucket.Dimension))
                    samples.Add(new VerificationBudgetSample(bucket, counter.Events.Count, now));
            }
            return new VerificationAdmission(VerificationDecision.Allowed, reservation.PermitId) { BudgetSamples = samples };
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
            foreach (var bucket in FeedbackBuckets(permit))
            {
                if (!TryGetActive(bucket, now, out var counter))
                {
                    // Policy drift is not a capacity failure and must not pause unrelated users.
                    return VerificationFeedbackStatus.StoreUnavailable;
                }
                if (counter == null) missing++;
                additionalEvents++;
            }
            if ((!_suppressed.ContainsKey(permit.Recipient) && _externalSuppressions + _suppressed.Count >= _maxSuppressions) ||
                _externalBuckets + _counters.Count + missing > _maxBuckets || _externalEvents + _events + additionalEvents > _maxEvents)
            {
                // Do not acknowledge partial feedback; let the authenticated host retry and alert.
                MarkPressure(now);
                return VerificationFeedbackStatus.StoreUnavailable;
            }

            _suppressed[permit.Recipient] = now + permit.SuppressionLifetime;
            foreach (var bucket in FeedbackBuckets(permit))
            {
                var counter = GetOrCreate(bucket);
                // Retain all live feedback timestamps so an authorized limit change cannot erase history.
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
        // Small out-of-order process-local calls can arise from thread scheduling. A substantial
        // regression is a clock fault, not a frozen clock on which new admissions may be issued.
        if (now < _lastTime && _lastTime - now > TimeSpan.FromSeconds(1))
            throw new IOException("Verification guard clock moved backwards.");
        if (now > _lastTime) _lastTime = now;
        return _lastTime;
    }

    internal DateTimeOffset UseDatabaseClock(DateTimeOffset now, VerificationQuota currentBounceQuota)
    {
        now = DatabaseClock.Normalize(_lastTime, now);
        // The SQL adapter has authenticated and matched the current policy stamp.
        _currentBounceQuota = currentBounceQuota;
        return now;
    }

    private IEnumerable<VerificationBucket> FeedbackBuckets(Permit permit) =>
        _currentBounceQuota == null ? permit.BounceBuckets : permit.BounceBuckets.Select(b =>
            new VerificationBucket(b.Fingerprint, b.Dimension, _currentBounceQuota));

    private VerificationAdmission? CheckBuckets(IReadOnlyList<VerificationBucket> buckets, DateTimeOffset now,
        VerificationDecision blocked, bool observeBudgets = false)
    {
        foreach (var bucket in buckets)
        {
            if (!TryGetActive(bucket, now, out var counter))
                return new VerificationAdmission(VerificationDecision.StoreUnavailable);
            if (counter != null && counter.Events.Count >= bucket.AdmissionLimit)
            {
                // A reduced limit or a burst of bounces may leave more live events than the limit.
                // Wait until enough events expire, not merely the first one.
                var boundary = counter.Events.First!;
                for (int i = 0; i < counter.Events.Count - bucket.AdmissionLimit; i++)
                    boundary = boundary.Next!;
                return new VerificationAdmission(blocked, null, bucket.Dimension, boundary.Value + bucket.Quota.Window - now,
                    bucket.AdmissionLimit < bucket.Quota.Limit && counter.Events.Count < bucket.Quota.Limit)
                {
                    BudgetSamples = observeBudgets && VerificationBudgetSample.IsShared(bucket.Dimension)
                        ? new[] { new VerificationBudgetSample(bucket, counter.Events.Count, now) } : null
                };
            }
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
        if (counter.Quota.Window != bucket.Quota.Window) return false;
        if (counter.Quota.Limit == bucket.Quota.Limit) return true;
        // Only a policy-fenced SQL adapter may change a limit. Windows remain fixed.
        if (_currentBounceQuota == null) return false;
        counter.Quota = bucket.Quota;
        return true;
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

    private void Sweep(DateTimeOffset now, bool force = false)
    {
        if (!force && now < _nextSweep) return;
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

    internal void PruneExpired(DateTimeOffset now)
    {
        lock (_gate) Sweep(NormalizeTime(now), true);
    }

    // Internal versioned snapshot. Only the authenticated transactional adapter uses this format.
    internal void WriteSnapshot(BinaryWriter writer)
    {
        lock (_gate)
        {
            writer.Write(2);
            writer.Write(_maxBuckets);
            writer.Write(_maxPermits);
            writer.Write(_maxSuppressions);
            writer.Write(_maxEvents);
            WriteTime(writer, _lastTime);
            WriteTime(writer, _nextSweep);
            WriteTime(writer, _pressureUntil);
            writer.Write(_counters.Count);
            foreach (var pair in _counters)
            {
                writer.Write(pair.Key);
                WriteQuota(writer, pair.Value.Quota);
                writer.Write(pair.Value.Events.Count);
                foreach (var time in pair.Value.Events) WriteTime(writer, time);
            }
            writer.Write(_permits.Count);
            foreach (var pair in _permits)
            {
                writer.Write(pair.Key.ToByteArray());
                var permit = pair.Value;
                writer.Write(permit.Recipient);
                WriteTime(writer, permit.Expires);
                writer.Write(permit.SuppressionLifetime.Ticks);
                writer.Write(permit.Recorded);
                writer.Write(permit.BounceBuckets.Count);
                foreach (var bucket in permit.BounceBuckets)
                {
                    writer.Write(bucket.Fingerprint);
                    writer.Write((int)bucket.Dimension);
                    WriteQuota(writer, bucket.Quota);
                }
            }
            writer.Write(_suppressed.Count);
            foreach (var pair in _suppressed)
            {
                writer.Write(pair.Key);
                WriteTime(writer, pair.Value);
            }
        }
    }

    internal static InMemoryVerificationGuardStore ReadSnapshot(BinaryReader reader)
    {
        if (reader.ReadInt32() != 2) throw new InvalidDataException("Unsupported guard snapshot.");
        var store = new InMemoryVerificationGuardStore(reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32())
        {
            _lastTime = ReadTime(reader),
            _nextSweep = ReadTime(reader),
            _pressureUntil = ReadTime(reader)
        };
        for (int i = 0, count = ReadCount(reader, store._maxBuckets); i < count; i++)
        {
            string key = ReadFingerprint(reader);
            var counter = new Counter(ReadQuota(reader));
            int events = ReadCount(reader, store._maxEvents - store._events);
            if (events == 0) throw new InvalidDataException("Empty live counter.");
            for (int j = 0; j < events; j++)
            {
                var time = ReadTime(reader);
                if (time > store._lastTime || (counter.Events.Last != null && time < counter.Events.Last.Value))
                    throw new InvalidDataException("Invalid event timestamp.");
                counter.Events.AddLast(time);
            }
            store._events += events;
            store._counters.Add(key, counter);
        }
        for (int i = 0, count = ReadCount(reader, store._maxPermits); i < count; i++)
        {
            var id = new Guid(reader.ReadBytes(16));
            if (id == Guid.Empty) throw new InvalidDataException("Empty permit ID.");
            var recipient = ReadFingerprint(reader);
            var expiry = ReadTime(reader);
            var lifetime = TimeSpan.FromTicks(reader.ReadInt64());
            if (lifetime <= TimeSpan.Zero || lifetime > TimeSpan.FromDays(7))
                throw new InvalidDataException("Invalid suppression lifetime.");
            bool recorded = reader.ReadBoolean();
            var buckets = new List<VerificationBucket>();
            for (int j = 0, bucketCount = ReadCount(reader, 2); j < bucketCount; j++)
            {
                var key = ReadFingerprint(reader);
                var dimension = (VerificationDimension)reader.ReadInt32();
                if (dimension != VerificationDimension.BouncedIp && dimension != VerificationDimension.BouncedSession ||
                    buckets.Any(b => b.Fingerprint == key || b.Dimension == dimension))
                    throw new InvalidDataException("Invalid bounce bucket.");
                buckets.Add(new VerificationBucket(key, dimension, ReadQuota(reader)));
            }
            store._permits.Add(id, new Permit(recipient, buckets.AsReadOnly(), expiry, lifetime) { Recorded = recorded });
        }
        for (int i = 0, count = ReadCount(reader, store._maxSuppressions); i < count; i++)
            store._suppressed.Add(ReadFingerprint(reader), ReadTime(reader));
        return store;
    }

    private static void WriteTime(BinaryWriter writer, DateTimeOffset time) => writer.Write(time.UtcDateTime.Ticks);
    private static DateTimeOffset ReadTime(BinaryReader reader) => new DateTimeOffset(reader.ReadInt64(), TimeSpan.Zero);
    private static void WriteQuota(BinaryWriter writer, VerificationQuota quota)
    {
        writer.Write(quota.Limit);
        writer.Write(quota.Window.Ticks);
    }
    private static VerificationQuota ReadQuota(BinaryReader reader) =>
        new VerificationQuota(reader.ReadInt32(), TimeSpan.FromTicks(reader.ReadInt64()));
    private static int ReadCount(BinaryReader reader, int limit)
    {
        int count = reader.ReadInt32();
        if (count < 0 || count > limit) throw new InvalidDataException("Snapshot count exceeds capacity.");
        return count;
    }
    private static string ReadFingerprint(BinaryReader reader)
    {
        string value = reader.ReadString();
        if (value.Length != 44 || Convert.FromBase64String(value).Length != 32)
            throw new InvalidDataException("Invalid fingerprint.");
        return value;
    }

}
