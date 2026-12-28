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
    private readonly ISqlGuardStore _guardStore;
    private readonly ChallengeStore _challengeStore;
    private readonly bool _snapshotRotation;
    public SqlServerVerificationServices(Func<DbConnection> connectionFactory, string deploymentId,
        byte[] guardKey, byte[] challengeKey, VerificationGuardOptions? guardOptions = null,
        ChallengeOptions? challengeOptions = null, int commandTimeoutSeconds = 3)
        : this(new SqlServerAtomicSnapshotStore(connectionFactory, commandTimeoutSeconds), deploymentId, guardKey,
            challengeKey, guardOptions, challengeOptions, null) { }

    /// <summary>
    /// Full snapshot storage with an independent authentication key. For existing state,
    /// follow the offline reauthentication procedure before resuming traffic.
    /// This does not rotate recipient fingerprints, policy stamps or verification code keys.
    /// </summary>
    public static SqlServerVerificationServices CreateWithSnapshotAuthentication(Func<DbConnection> connectionFactory,
        string deploymentId, byte[] guardKey, byte[] challengeKey, SqlSnapshotAuthenticationKeys authentication,
        VerificationGuardOptions? guardOptions = null, ChallengeOptions? challengeOptions = null,
        int commandTimeoutSeconds = 3)
    {
        ArgumentNullException.ThrowIfNull(authentication);
        return new SqlServerVerificationServices(new SqlServerAtomicSnapshotStore(connectionFactory, commandTimeoutSeconds),
            deploymentId, guardKey, challengeKey, guardOptions, challengeOptions, null, snapshotAuthentication: authentication);
    }

    /// <summary>
    /// Experimental indexed admission storage. Requires the updated schema and a new,
    /// empty deployment ID. Do not switch a live snapshot deployment to this format.
    /// The challenge store still uses its authenticated snapshot.
    /// </summary>
    public static SqlServerVerificationServices CreateIndexedGuard(Func<DbConnection> connectionFactory,
        string deploymentId, byte[] guardKey, byte[] challengeKey, VerificationGuardOptions? guardOptions = null,
        ChallengeOptions? challengeOptions = null, int commandTimeoutSeconds = 3)
    {
        var header = new SqlServerAtomicSnapshotStore(connectionFactory, commandTimeoutSeconds);
        return new SqlServerVerificationServices(header, deploymentId, guardKey, challengeKey, guardOptions,
            challengeOptions, null, new SqlServerIndexedGuardDatabase(header, commandTimeoutSeconds));
    }

    internal SqlServerVerificationServices(IAtomicSnapshotStore store, string deploymentId,
        byte[] guardKey, byte[] challengeKey, VerificationGuardOptions? guardOptions,
        ChallengeOptions? challengeOptions, Func<DateTimeOffset>? clock, IIndexedGuardDatabase? indexedGuard = null,
        SqlSnapshotAuthenticationKeys? snapshotAuthentication = null)
    {
        if (string.IsNullOrEmpty(deploymentId) || deploymentId.Length > 64 ||
            deploymentId.Any(c => c is not (>= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '.' or '_' or '-')))
            throw new ArgumentException("Use 1–64 ASCII letters, digits, periods, underscores or hyphens.", nameof(deploymentId));
        ValidateKey(guardKey, nameof(guardKey));
        ValidateKey(challengeKey, nameof(challengeKey));
        if (CryptographicOperations.FixedTimeEquals(guardKey, challengeKey))
            throw new ArgumentException("Guard and challenge keys must be independently generated.", nameof(challengeKey));
        if (indexedGuard != null && snapshotAuthentication != null)
            throw new ArgumentException("Independent snapshot authentication is not supported for indexed guard storage.");
        snapshotAuthentication?.ValidateIndependent(guardKey, challengeKey);
        _snapshotRotation = snapshotAuthentication?.IsRotation == true;
        byte[]? Previous(byte[] legacy) => snapshotAuthentication?.AllowLegacyIdentityKeys == true
            ? legacy : snapshotAuthentication?.Previous;
        // The service constructors copy the keys and the envelopes derive separate authentication keys.
        // Worker time is only a hint to the public service contracts. The shared adapters
        // replace it with time read inside the locked SQL transaction, including issuance.
        guardOptions ??= new VerificationGuardOptions();
        var capacity = VerificationGuard.ValidateStorePolicy(guardOptions);
        // Conservative bound for the current binary snapshot encoding, including the envelope.
        long maxBytes = 256L + 64L * capacity.MaxBuckets + 208L * capacity.MaxPermits +
            56L * capacity.MaxSuppressions + 8L * capacity.MaxEvents;
        if (indexedGuard == null && maxBytes > SqlServerAtomicSnapshotStore.MaxPayloadBytes)
            throw new ArgumentException("Guard capacity exceeds SQL snapshot size budget.", nameof(guardOptions));
        _guardStore = indexedGuard == null ? new GuardStore(store, deploymentId, snapshotAuthentication?.Current ?? guardKey, capacity,
            guardOptions.OnStorageFailure, Previous(guardKey)) :
            new IndexedGuardStore(indexedGuard, deploymentId, guardKey, capacity, guardOptions.OnStorageFailure);
        _challengeStore = new ChallengeStore(store, deploymentId, snapshotAuthentication?.Current ?? challengeKey,
            challengeOptions?.OnStorageFailure, Previous(challengeKey));
        Guard = new VerificationGuard(guardOptions, _guardStore, guardKey, clock);
        Challenges = new VerificationChallengeService(Guard, challengeOptions, _challengeStore, challengeKey, clock);
        _guardStore.Configure(Guard);
        _challengeStore.Configure(Challenges);
    }

    public VerificationGuard Guard { get; }
    public VerificationChallengeService Challenges { get; }

    /// <summary>Trusted scheduled maintenance, not a public route. Both rows are attempted independently.</summary>
    public (bool GuardPruned, bool ChallengesPruned) PruneExpired() =>
        (_guardStore.Prune(), _challengeStore.Prune());

    /// <summary>
    /// Reauthenticate both initialized full snapshots using the current authentication key.
    /// Stop all workers first. The two transactions are independent; retry safely with the
    /// same keys after a partial failure, then verify with a current-key-only worker.
    /// Does not initialize missing state, change policy, or reset counters and challenges.
    /// </summary>
    public (bool GuardReauthenticated, bool ChallengesReauthenticated) TryReauthenticateSnapshots()
    {
        if (!_snapshotRotation || _guardStore is not GuardStore guard)
            throw new InvalidOperationException("Configure a full snapshot key rotation first.");
        return (guard.Reauthenticate(), _challengeStore.Reauthenticate());
    }

    /// <summary>
    /// Explicit administrative compare-and-swap of guard quota counts and reserved capacity. Windows, identity rules,
    /// retention and capacities must remain unchanged. Stop/drain old workers before cutover.
    /// Never expose this method through a registration route.
    /// </summary>
    public bool TryUpdateGuardLimits(VerificationGuardOptions previousOptions)
    {
        if (previousOptions == null) throw new ArgumentNullException(nameof(previousOptions));
        var previous = Guard.PriorPolicy(previousOptions);
        if (previous.PolicyStamp(limits: false) != Guard.PolicyStamp(limits: false) ||
            !_guardStore.MatchesCapacity(previousOptions.StoreCapacity))
            throw new ArgumentException("Only quota counts and reserved capacity can be migrated in place; windows, storage capacity, retention and identity policy must match.", nameof(previousOptions));
        return _guardStore.Migrate(previous.PolicyStamp());
    }

    /// <summary>
    /// Explicit administrative compare-and-swap of challenge defaults. Existing flows retain their
    /// original attempt, resend and expiry rules; new flows use the updated defaults.
    /// </summary>
    public bool TryUpdateChallengePolicy(ChallengeOptions previousOptions)
    {
        if (previousOptions == null) throw new ArgumentNullException(nameof(previousOptions));
        return _challengeStore.Migrate(Challenges.PriorPolicy(previousOptions).PolicyStamp());
    }

    private static void ValidateKey(byte[] key, string name)
    {
        if (key == null || key.Length < 32 || key.Length > 128)
            throw new ArgumentException("Use a stable cryptographically random 32–128 byte key.", name);
    }

    internal static bool StorageError(Exception ex) => StorageFailures.IsKnown(ex);

    private sealed class GuardStore : ISqlGuardStore
    {
        private readonly IAtomicSnapshotStore _store;
        private readonly string _deployment;
        private readonly PolicyBoundSnapshot<InMemoryVerificationGuardStore> _snapshot;
        private readonly VerificationStoreCapacity _capacity;
        private readonly Action<StorageDiagnostic>? _diagnostics;
        private string _policy = null!;
        private VerificationQuota _bounceQuota = null!;

        internal GuardStore(IAtomicSnapshotStore store, string deployment, byte[] key, VerificationStoreCapacity capacity, Action<StorageDiagnostic>? diagnostics, byte[]? previousKey)
        {
            _store = store;
            _deployment = deployment;
            _capacity = capacity;
            _diagnostics = diagnostics;
            _snapshot = new(deployment, 1, key, () => new InMemoryVerificationGuardStore(_capacity),
                InMemoryVerificationGuardStore.ReadSnapshot, (s, w) => s.WriteSnapshot(w), previousKey);
        }

        public void Configure(VerificationGuard guard)
        {
            _policy = guard.PolicyStamp();
            _bounceQuota = guard.BounceQuota;
        }

        public bool MatchesCapacity(VerificationStoreCapacity capacity) =>
            capacity.MaxBuckets == _capacity.MaxBuckets && capacity.MaxPermits == _capacity.MaxPermits &&
            capacity.MaxSuppressions == _capacity.MaxSuppressions && capacity.MaxEvents == _capacity.MaxEvents;

        private T Apply<T>(Func<InMemoryVerificationGuardStore, DateTimeOffset, T> operation, T unavailable,
            string? previousPolicy = null)
        {
            try
            {
                return _store.Update(_deployment, 1, (previous, now) =>
                {
                    var (policy, state) = _snapshot.Read(previous, _policy, previousPolicy == null);
                    if (!state.MatchesCapacity(_capacity))
                        throw new InvalidDataException("Guard capacity differs from persisted state.");
                    if (policy != _policy && policy != previousPolicy)
                        throw new InvalidDataException("Guard policy mismatch. Explicit migration required.");
                    now = state.UseDatabaseClock(now, _bounceQuota);
                    var result = operation(state, now);
                    return (result, _snapshot.Write(state, _policy));
                });
            }
            catch (Exception ex) when (StorageError(ex))
            {
                StorageFailures.Report(_diagnostics, StorageOperation.SqlGuard, ex);
                return unavailable;
            }
        }

        public bool Migrate(string previousPolicy) =>
            Apply((state, now) => { state.PruneExpired(now); return true; }, false, previousPolicy);

        public bool Prune() => Apply((state, now) => { state.PruneExpired(now); return true; }, false);

        internal bool Reauthenticate() => Apply((_, _) => true, false, _policy);

        public VerificationAdmission TryReserve(VerificationReservation reservation) =>
            Apply((state, now) => state.TryReserve(new VerificationReservation(reservation.PermitId,
                reservation.RecipientFingerprint, reservation.SendBuckets, reservation.BounceBuckets,
                now, reservation.FeedbackLifetime, reservation.SuppressionLifetime, reservation.ObserveBudgets)),
                new VerificationAdmission(VerificationDecision.StoreUnavailable));

        public VerificationFeedbackStatus RecordInvalidRecipient(Guid permitId, string recipientFingerprint, DateTimeOffset now) =>
            Apply((state, databaseNow) => state.RecordInvalidRecipient(permitId, recipientFingerprint, databaseNow),
                VerificationFeedbackStatus.StoreUnavailable);
    }

    private sealed class ChallengeStore : IVerificationChallengeIssuePreflight
    {
        private readonly IAtomicSnapshotStore _store;
        private readonly string _deployment;
        private readonly PolicyBoundSnapshot<InMemoryVerificationChallengeStore> _snapshot;
        private readonly Action<StorageDiagnostic>? _diagnostics;
        private string _policy = null!;

        internal ChallengeStore(IAtomicSnapshotStore store, string deployment, byte[] key, Action<StorageDiagnostic>? diagnostics, byte[]? previousKey)
        {
            _store = store;
            _deployment = deployment;
            _diagnostics = diagnostics;
            _snapshot = new(deployment, 2, key, () => new InMemoryVerificationChallengeStore(),
                InMemoryVerificationChallengeStore.ReadSnapshot, (s, w) => s.WriteSnapshot(w), previousKey);
        }

        internal void Configure(VerificationChallengeService service) => _policy = service.PolicyStamp();

        private T Apply<T>(Func<InMemoryVerificationChallengeStore, DateTimeOffset, T> operation, T unavailable,
            string? previousPolicy = null)
        {
            try
            {
                return _store.Update(_deployment, 2, (previous, now) =>
                {
                    var (policy, state) = _snapshot.Read(previous, _policy, previousPolicy == null);
                    if (policy != _policy && policy != previousPolicy)
                        throw new InvalidDataException("Challenge policy mismatch. Explicit migration required.");
                    now = state.UseDatabaseClock(now);
                    var result = operation(state, now);
                    return (result, _snapshot.Write(state, _policy));
                });
            }
            catch (Exception ex) when (StorageError(ex))
            {
                StorageFailures.Report(_diagnostics, StorageOperation.SqlChallenge, ex);
                return unavailable;
            }
        }

        internal bool Migrate(string previousPolicy) =>
            Apply((state, now) => { state.PruneExpired(now); return true; }, false, previousPolicy);

        internal bool Prune() => Apply((state, now) => { state.PruneExpired(now); return true; }, false);

        internal bool Reauthenticate() => Apply((_, _) => true, false, _policy);

        private static ChallengeReservation AtDatabaseTime(ChallengeReservation reservation, DateTimeOffset now) =>
            new ChallengeReservation(reservation.ChallengeId, reservation.FlowFingerprint, reservation.BindingFingerprint,
                reservation.CodeDigest.ToArray(), now, reservation.CodeLifetime, reservation.FlowLifetime,
                reservation.MaximumFailedAttempts, reservation.MaximumIssues);

        public ChallengeIssueStatus? CheckIssue(ChallengeReservation reservation) =>
            Apply<ChallengeIssueStatus?>((state, now) => state.CheckIssue(AtDatabaseTime(reservation, now)),
                ChallengeIssueStatus.StoreUnavailable);

        public ChallengeStoreIssueResult TryIssue(ChallengeReservation reservation) =>
            Apply((state, now) => state.TryIssue(AtDatabaseTime(reservation, now)),
                new ChallengeStoreIssueResult(ChallengeIssueStatus.StoreUnavailable));

        public ChallengeVerificationStatus TryVerify(ChallengeAttempt attempt) =>
            Apply((state, now) => state.TryVerify(new ChallengeAttempt(attempt.ChallengeId, attempt.FlowFingerprint,
                attempt.BindingFingerprint, attempt.CodeDigest.ToArray(), now)), ChallengeVerificationStatus.StoreUnavailable);
    }
}
