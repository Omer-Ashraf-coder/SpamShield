using System.Data.Common;
using System.Security.Cryptography;
using SpamShield.Challenges;
using SpamShield.Verification;

namespace SpamShield.SqlServer;

/// <summary>
/// Optional SQL Server guard and challenge services. Use one deployment ID, stable keys and policy across workers.
/// A dedicated database row per state machine serializes transactions; suitable for measured modest traffic.
/// </summary>
public sealed class SqlServerVerificationServices
{
    private readonly GuardStore _guardStore;
    private readonly ChallengeStore _challengeStore;
    private readonly Func<DateTimeOffset> _clock;
    public SqlServerVerificationServices(Func<DbConnection> connectionFactory, string deploymentId,
        byte[] guardKey, byte[] challengeKey, VerificationGuardOptions? guardOptions = null,
        ChallengeOptions? challengeOptions = null, int commandTimeoutSeconds = 3)
        : this(new SqlServerAtomicSnapshotStore(connectionFactory, commandTimeoutSeconds), deploymentId, guardKey,
            challengeKey, guardOptions, challengeOptions, null) { }

    internal SqlServerVerificationServices(IAtomicSnapshotStore store, string deploymentId,
        byte[] guardKey, byte[] challengeKey, VerificationGuardOptions? guardOptions,
        ChallengeOptions? challengeOptions, Func<DateTimeOffset>? clock)
    {
        if (string.IsNullOrEmpty(deploymentId) || deploymentId.Length > 64 ||
            deploymentId.Any(c => c is not (>= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '.' or '_' or '-')))
            throw new ArgumentException("Use 1–64 ASCII letters, digits, periods, underscores or hyphens.", nameof(deploymentId));
        ValidateKey(guardKey, nameof(guardKey));
        ValidateKey(challengeKey, nameof(challengeKey));
        if (CryptographicOperations.FixedTimeEquals(guardKey, challengeKey))
            throw new ArgumentException("Guard and challenge keys must be independently generated.", nameof(challengeKey));
        // The service constructors copy the keys and the envelopes derive separate authentication keys.
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        guardOptions ??= new VerificationGuardOptions();
        var capacity = VerificationGuard.ValidateStorePolicy(guardOptions);
        // Conservative bound for the current binary snapshot encoding, including the envelope.
        long maxBytes = 256L + 64L * capacity.MaxBuckets + 208L * capacity.MaxPermits +
            56L * capacity.MaxSuppressions + 8L * capacity.MaxEvents;
        if (maxBytes > SqlServerAtomicSnapshotStore.MaxPayloadBytes)
            throw new ArgumentException("Guard capacity exceeds SQL snapshot size budget.", nameof(guardOptions));
        _guardStore = new GuardStore(store, deploymentId, guardKey, capacity);
        _challengeStore = new ChallengeStore(store, deploymentId, challengeKey);
        Guard = new VerificationGuard(guardOptions, _guardStore, guardKey, _clock);
        Challenges = new VerificationChallengeService(Guard, challengeOptions, _challengeStore, challengeKey, _clock);
    }

    public VerificationGuard Guard { get; }
    public VerificationChallengeService Challenges { get; }

    /// <summary>Trusted scheduled maintenance, not a public route. Both rows are attempted independently.</summary>
    public (bool GuardPruned, bool ChallengesPruned) PruneExpired()
    {
        var now = _clock();
        return (_guardStore.Prune(now), _challengeStore.Prune(now));
    }

    private static void ValidateKey(byte[] key, string name)
    {
        if (key == null || key.Length < 32 || key.Length > 128)
            throw new ArgumentException("Use a stable cryptographically random 32–128 byte key.", name);
    }

    private static bool StorageError(Exception ex) =>
        ex is DbException or IOException or InvalidDataException or TimeoutException or InvalidOperationException or ArgumentException or
            FormatException or OverflowException;

    private sealed class GuardStore : IVerificationGuardStore
    {
        private readonly IAtomicSnapshotStore _store;
        private readonly string _deployment;
        private readonly AuthenticatedSnapshot _snapshot;
        private readonly VerificationStoreCapacity _capacity;
        internal GuardStore(IAtomicSnapshotStore store, string deployment, byte[] key, VerificationStoreCapacity capacity)
        {
            _store = store;
            _deployment = deployment;
            _snapshot = new AuthenticatedSnapshot(deployment, 1, key);
            _capacity = capacity;
        }

        private T Apply<T>(Func<InMemoryVerificationGuardStore, T> operation, T unavailable)
        {
            try
            {
                return _store.Update(_deployment, 1, previous =>
                {
                    var state = _snapshot.Read(previous, () => new InMemoryVerificationGuardStore(_capacity),
                        InMemoryVerificationGuardStore.ReadSnapshot);
                    if (!state.MatchesCapacity(_capacity))
                        throw new InvalidDataException("Guard capacity differs from persisted state. Coordinate a migration.");
                    var result = operation(state);
                    return (result, _snapshot.Write(state, (s, w) => s.WriteSnapshot(w)));
                });
            }
            catch (Exception ex) when (StorageError(ex)) { return unavailable; }
        }

        internal bool Prune(DateTimeOffset now) => Apply(state => { state.PruneExpired(now); return true; }, false);

        public VerificationAdmission TryReserve(VerificationReservation reservation) =>
            Apply(state => state.TryReserve(reservation), new VerificationAdmission(VerificationDecision.StoreUnavailable));

        public VerificationFeedbackStatus RecordInvalidRecipient(Guid permitId, string recipientFingerprint, DateTimeOffset now) =>
            Apply(state => state.RecordInvalidRecipient(permitId, recipientFingerprint, now),
                VerificationFeedbackStatus.StoreUnavailable);
    }

    private sealed class ChallengeStore : IVerificationChallengeStore
    {
        private readonly IAtomicSnapshotStore _store;
        private readonly string _deployment;
        private readonly AuthenticatedSnapshot _snapshot;
        internal ChallengeStore(IAtomicSnapshotStore store, string deployment, byte[] key)
        {
            _store = store;
            _deployment = deployment;
            _snapshot = new AuthenticatedSnapshot(deployment, 2, key);
        }

        private T Apply<T>(Func<InMemoryVerificationChallengeStore, T> operation, T unavailable)
        {
            try
            {
                return _store.Update(_deployment, 2, previous =>
                {
                    var state = _snapshot.Read(previous, () => new InMemoryVerificationChallengeStore(),
                        InMemoryVerificationChallengeStore.ReadSnapshot);
                    var result = operation(state);
                    return (result, _snapshot.Write(state, (s, w) => s.WriteSnapshot(w)));
                });
            }
            catch (Exception ex) when (StorageError(ex)) { return unavailable; }
        }

        internal bool Prune(DateTimeOffset now) => Apply(state => { state.PruneExpired(now); return true; }, false);

        public ChallengeStoreIssueResult TryIssue(ChallengeReservation reservation) =>
            Apply(state => state.TryIssue(reservation), new ChallengeStoreIssueResult(ChallengeIssueStatus.StoreUnavailable));

        public ChallengeVerificationStatus TryVerify(ChallengeAttempt attempt) =>
            Apply(state => state.TryVerify(attempt), ChallengeVerificationStatus.StoreUnavailable);
    }
}
