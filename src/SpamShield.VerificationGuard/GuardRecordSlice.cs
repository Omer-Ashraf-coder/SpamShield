namespace SpamShield.Verification;

// The indexed SQL adapter uses the same admission rules as the in-memory store. Only
// the records needed by an operation are hydrated; external counts retain global bounds.
internal enum GuardRecordKind : byte { Counter = 1, Permit = 2, Suppression = 3 }

internal sealed class GuardRecord
{
    internal GuardRecord(GuardRecordKind kind, string key, DateTimeOffset expiry, int events, byte[] payload)
    {
        Kind = kind; Key = key; Expiry = expiry; Events = events; Payload = payload;
    }
    internal GuardRecordKind Kind { get; }
    internal string Key { get; }
    internal DateTimeOffset Expiry { get; }
    internal int Events { get; }
    internal byte[] Payload { get; }
}

public sealed partial class InMemoryVerificationGuardStore
{
    private int _externalBuckets, _externalPermits, _externalSuppressions, _externalEvents;

    internal DateTimeOffset SliceTime => _lastTime;
    internal DateTimeOffset SlicePressure => _pressureUntil;

    internal void InitializeSlice(DateTimeOffset lastTime, DateTimeOffset pressure, DateTimeOffset now,
        VerificationQuota bounceQuota, IEnumerable<GuardRecord> records,
        int buckets, int permits, int suppressions, int events)
    {
        _lastTime = lastTime;
        _pressureUntil = pressure;
        now = UseDatabaseClock(now, bounceQuota);
        foreach (var record in records) Import(record);
        _externalBuckets = buckets - _counters.Count;
        _externalPermits = permits - _permits.Count;
        _externalSuppressions = suppressions - _suppressed.Count;
        _externalEvents = events - _events;
        if (buckets > _maxBuckets || permits > _maxPermits || suppressions > _maxSuppressions ||
            events > _maxEvents || _externalBuckets < 0 || _externalPermits < 0 ||
            _externalSuppressions < 0 || _externalEvents < 0)
            throw new InvalidDataException("Invalid indexed guard capacity.");
        PruneExpired(now);
    }

    private void Import(GuardRecord record)
    {
        using var stream = new MemoryStream(record.Payload, writable: false);
        using var reader = new BinaryReader(stream);
        if (record.Kind == GuardRecordKind.Counter)
        {
            ValidateFingerprint(record.Key);
            var counter = new Counter(ReadQuota(reader));
            int count = ReadCount(reader, _maxEvents - _events);
            if (count == 0 || count != record.Events) throw new InvalidDataException("Invalid counter count.");
            for (int i = 0; i < count; i++)
            {
                var time = ReadTime(reader);
                if (time > _lastTime || (counter.Events.Last != null && time < counter.Events.Last.Value))
                    throw new InvalidDataException("Invalid indexed event time.");
                counter.Events.AddLast(time);
            }
            if (counter.Events.Last!.Value + counter.Quota.Window != record.Expiry)
                throw new InvalidDataException("Invalid counter expiry.");
            _events += count;
            _counters.Add(record.Key, counter);
        }
        else if (record.Kind == GuardRecordKind.Permit)
        {
            if (record.Events != 0 || !Guid.TryParseExact(record.Key, "D", out var id) || id == Guid.Empty)
                throw new InvalidDataException("Invalid indexed permit ID.");
            var permit = ReadRecordPermit(reader, record.Expiry);
            _permits.Add(id, permit);
        }
        else if (record.Kind == GuardRecordKind.Suppression)
        {
            ValidateFingerprint(record.Key);
            if (record.Events != 0 || ReadTime(reader) != record.Expiry)
                throw new InvalidDataException("Invalid indexed suppression.");
            _suppressed.Add(record.Key, record.Expiry);
        }
        else throw new InvalidDataException("Unknown indexed record kind.");
        if (stream.Position != stream.Length) throw new InvalidDataException("Unexpected indexed record data.");
    }

    private static void ValidateFingerprint(string key)
    {
        if (key.Length != 44 || Convert.FromBase64String(key).Length != 32)
            throw new InvalidDataException("Invalid indexed fingerprint.");
    }

    private static Permit ReadRecordPermit(BinaryReader reader, DateTimeOffset expiry)
    {
        string recipient = ReadFingerprint(reader);
        if (ReadTime(reader) != expiry) throw new InvalidDataException("Invalid indexed permit expiry.");
        var lifetime = TimeSpan.FromTicks(reader.ReadInt64());
        if (lifetime <= TimeSpan.Zero || lifetime > TimeSpan.FromDays(7))
            throw new InvalidDataException("Invalid suppression lifetime.");
        bool recorded = reader.ReadBoolean();
        var buckets = new List<VerificationBucket>();
        for (int i = 0, count = ReadCount(reader, 2); i < count; i++)
        {
            var key = ReadFingerprint(reader);
            var dimension = (VerificationDimension)reader.ReadInt32();
            if (dimension != VerificationDimension.BouncedIp && dimension != VerificationDimension.BouncedSession ||
                buckets.Any(b => b.Fingerprint == key || b.Dimension == dimension))
                throw new InvalidDataException("Invalid bounce bucket.");
            buckets.Add(new VerificationBucket(key, dimension, ReadQuota(reader)));
        }
        return new Permit(recipient, buckets.AsReadOnly(), expiry, lifetime) { Recorded = recorded };
    }

    internal static IEnumerable<(GuardRecordKind Kind, string Key)> FeedbackKeys(GuardRecord record)
    {
        if (record.Kind != GuardRecordKind.Permit) throw new InvalidDataException("Expected permit.");
        using var stream = new MemoryStream(record.Payload, writable: false);
        using var reader = new BinaryReader(stream);
        var permit = ReadRecordPermit(reader, record.Expiry);
        if (stream.Position != stream.Length) throw new InvalidDataException("Unexpected permit data.");
        return permit.BounceBuckets.Select(b => (GuardRecordKind.Counter, b.Fingerprint))
            .Append((GuardRecordKind.Suppression, permit.Recipient));
    }

    internal IEnumerable<GuardRecord> ExportSlice()
    {
        foreach (var pair in _counters)
        {
            var counter = pair.Value;
            yield return Encode(GuardRecordKind.Counter, pair.Key, counter.Events.Last!.Value + counter.Quota.Window,
                counter.Events.Count, writer =>
                {
                    WriteQuota(writer, counter.Quota);
                    writer.Write(counter.Events.Count);
                    foreach (var time in counter.Events) WriteTime(writer, time);
                });
        }
        foreach (var pair in _permits)
        {
            var permit = pair.Value;
            yield return Encode(GuardRecordKind.Permit, pair.Key.ToString("D"), permit.Expires, 0, writer =>
            {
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
            });
        }
        foreach (var pair in _suppressed)
            yield return Encode(GuardRecordKind.Suppression, pair.Key, pair.Value, 0, writer => WriteTime(writer, pair.Value));
    }

    private static GuardRecord Encode(GuardRecordKind kind, string key, DateTimeOffset expiry, int events,
        Action<BinaryWriter> write)
    {
        using var stream = new MemoryStream();
        using var writer = new BinaryWriter(stream);
        write(writer);
        writer.Flush();
        return new GuardRecord(kind, key, expiry, events, stream.ToArray());
    }
}
