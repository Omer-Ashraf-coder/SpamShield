using SpamShield.Verification;

namespace SpamShield.SqlServer;

internal interface ISqlGuardStore : IReservedCapacityVerificationGuardStore
{
    void Configure(VerificationGuard guard);
    bool MatchesCapacity(VerificationStoreCapacity capacity);
    bool Migrate(string previousPolicy);
    bool Prune();
}

internal sealed class IndexedGuardStore : ISqlGuardStore
{
    private readonly IIndexedGuardDatabase _database;
    private readonly string _deployment;
    private readonly byte[] _key;
    private readonly VerificationStoreCapacity _capacity;
    private readonly Action<StorageDiagnostic>? _diagnostics;
    private readonly AuthenticatedSnapshot _header;
    private string _policy = null!;
    private VerificationQuota _bounceQuota = null!;

    private sealed record Header(string Policy, DateTimeOffset Time, DateTimeOffset Pressure);

    internal IndexedGuardStore(IIndexedGuardDatabase database, string deployment, byte[] key, VerificationStoreCapacity capacity, Action<StorageDiagnostic>? diagnostics = null)
    {
        _database = database;
        _deployment = deployment;
        _key = key.ToArray();
        _capacity = capacity;
        _diagnostics = diagnostics;
        _header = new AuthenticatedSnapshot(deployment, 1, key);
    }

    public void Configure(VerificationGuard guard)
    {
        _policy = guard.PolicyStamp();
        _bounceQuota = guard.BounceQuota;
    }

    public bool MatchesCapacity(VerificationStoreCapacity capacity) =>
        _capacity.MaxBuckets == capacity.MaxBuckets && _capacity.MaxPermits == capacity.MaxPermits &&
        _capacity.MaxSuppressions == capacity.MaxSuppressions && _capacity.MaxEvents == capacity.MaxEvents;

    private Header ReadHeader(byte[] payload)
    {
        return _header.Read(payload, () => new Header(_policy, DateTimeOffset.MinValue, DateTimeOffset.MinValue), reader =>
        {
            if (reader.ReadInt32() != 3) throw new InvalidDataException("Incompatible indexed guard format.");
            var policy = reader.ReadString();
            if (policy.Length != 44 || Convert.FromBase64String(policy).Length != 32)
                throw new InvalidDataException("Invalid indexed policy.");
            var capacity = new VerificationStoreCapacity(reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32(), reader.ReadInt32());
            if (!MatchesCapacity(capacity)) throw new InvalidDataException("Indexed capacity mismatch.");
            return new Header(policy, new DateTimeOffset(reader.ReadInt64(), TimeSpan.Zero),
                new DateTimeOffset(reader.ReadInt64(), TimeSpan.Zero));
        });
    }

    private byte[] WriteHeader(InMemoryVerificationGuardStore state) =>
        _header.Write(state, (s, writer) =>
        {
            writer.Write(3);
            writer.Write(_policy);
            writer.Write(_capacity.MaxBuckets);
            writer.Write(_capacity.MaxPermits);
            writer.Write(_capacity.MaxSuppressions);
            writer.Write(_capacity.MaxEvents);
            writer.Write(s.SliceTime.UtcDateTime.Ticks);
            writer.Write(s.SlicePressure.UtcDateTime.Ticks);
        });

    private AuthenticatedSnapshot Envelope(GuardRecord record) => new(
        _deployment + "/indexed/" + ((byte)record.Kind).ToString(System.Globalization.CultureInfo.InvariantCulture) + "/" + record.Key,
        3, _key);

    private GuardRecord Seal(GuardRecord record)
    {
        var payload = Envelope(record).Write(record, (r, writer) =>
        {
            writer.Write(r.Expiry.UtcDateTime.Ticks);
            writer.Write(r.Events);
            writer.Write(r.Payload.Length);
            writer.Write(r.Payload);
        });
        return new GuardRecord(record.Kind, record.Key, record.Expiry, record.Events, payload);
    }

    private GuardRecord Open(GuardRecord record) =>
        Envelope(record).Read(record.Payload, () => throw new InvalidDataException("Empty indexed record."), reader =>
        {
            if (reader.ReadInt64() != record.Expiry.UtcDateTime.Ticks || reader.ReadInt32() != record.Events)
                throw new InvalidDataException("Indexed metadata authentication failed.");
            int length = reader.ReadInt32();
            if (length <= 0 || length > SqlServerAtomicSnapshotStore.MaxPayloadBytes)
                throw new InvalidDataException("Invalid indexed content size.");
            var bytes = reader.ReadBytes(length);
            if (bytes.Length != length) throw new InvalidDataException("Truncated indexed content.");
            return new GuardRecord(record.Kind, record.Key, record.Expiry, record.Events, bytes);
        });

    private T Apply<T>(Func<IIndexedGuardTransaction, IReadOnlyList<GuardRecord>> select,
        Func<InMemoryVerificationGuardStore, DateTimeOffset, T> operation, T unavailable, string? previousPolicy = null)
    {
        try
        {
            return _database.Update(_deployment, (transaction, previous, now) =>
            {
                var header = ReadHeader(previous);
                if ((header.Policy != _policy && header.Policy != previousPolicy) ||
                    (previous.Length == 0 && (previousPolicy != null || transaction.Counts() != (0, 0, 0, 0))))
                    throw new InvalidDataException("Indexed guard policy or initialization mismatch.");
                now = DatabaseClock.Normalize(header.Time, now);
                transaction.Purge(now);
                var counts = transaction.Counts();
                var before = select(transaction);
                var state = new InMemoryVerificationGuardStore(_capacity);
                state.InitializeSlice(header.Time, header.Pressure, now, _bounceQuota, before.Select(Open),
                    counts.Buckets, counts.Permits, counts.Suppressions, counts.Events);
                var result = operation(state, now);
                transaction.Replace(before, state.ExportSlice().Select(Seal).ToArray());
                return (result, WriteHeader(state));
            });
        }
        catch (Exception ex) when (SqlServerVerificationServices.StorageError(ex))
        {
            StorageFailures.Report(_diagnostics, StorageOperation.SqlIndexedGuard, ex);
            return unavailable;
        }
    }

    public bool Migrate(string previousPolicy) =>
        Apply(_ => Array.Empty<GuardRecord>(), (_, _) => true, false, previousPolicy);
    public bool Prune() => Apply(_ => Array.Empty<GuardRecord>(), (_, _) => true, false);

    public VerificationAdmission TryReserve(VerificationReservation reservation) =>
        Apply(transaction => transaction.Read(reservation.SendBuckets.Concat(reservation.BounceBuckets)
            .Select(b => (GuardRecordKind.Counter, b.Fingerprint))
            .Append((GuardRecordKind.Permit, reservation.PermitId.ToString("D")))
            .Append((GuardRecordKind.Suppression, reservation.RecipientFingerprint))),
            (state, now) => state.TryReserve(new VerificationReservation(reservation.PermitId, reservation.RecipientFingerprint,
                reservation.SendBuckets, reservation.BounceBuckets, now, reservation.FeedbackLifetime, reservation.SuppressionLifetime, reservation.ObserveBudgets)),
            new VerificationAdmission(VerificationDecision.StoreUnavailable));

    public VerificationFeedbackStatus RecordInvalidRecipient(Guid permitId, string recipientFingerprint, DateTimeOffset now) =>
        Apply(transaction =>
        {
            var permits = transaction.Read(new[] { (GuardRecordKind.Permit, permitId.ToString("D")) });
            if (permits.Count == 0) return permits;
            var permit = Open(permits.Single());
            return permits.Concat(transaction.Read(InMemoryVerificationGuardStore.FeedbackKeys(permit))).ToArray();
        }, (state, databaseNow) => state.RecordInvalidRecipient(permitId, recipientFingerprint, databaseNow),
            VerificationFeedbackStatus.StoreUnavailable);
}
