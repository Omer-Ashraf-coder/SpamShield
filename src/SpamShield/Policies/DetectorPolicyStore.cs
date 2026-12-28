using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using SpamShield.Events;

namespace SpamShield.Policies;

public sealed class PolicyConflictException : InvalidOperationException
{
    public PolicyConflictException() : base("The active policy changed. Reload and preview again.") { }
}

/// <summary>Stores must atomically compare the expected latest version and append one immutable revision.</summary>
public interface IDetectorPolicyStore
{
    string Scope { get; }
    string BindingKey { get; }
    Task<DetectorPolicyRevision> ReadCurrentAsync(CancellationToken cancellationToken = default);
    Task<DetectorPolicyRevision?> ReadVersionAsync(long version, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<DetectorPolicyRevision>> ReadHistoryAsync(CancellationToken cancellationToken = default);
    Task<DetectorPolicyRevision> PublishAsync(long expectedVersion, DetectorPolicy policy, string actor,
        long? restoreVersion = null, CancellationToken cancellationToken = default);
}

/// <summary>Demo/test store only. Never use process-local revision IDs for durable reporting in production.</summary>
public sealed class InMemoryDetectorPolicyStore : IDetectorPolicyStore
{
    private readonly object _gate = new object();
    private readonly List<DetectorPolicyRevision> _revisions = new List<DetectorPolicyRevision>();
    public InMemoryDetectorPolicyStore(string trustedScope)
    {
        RegistrationEvent.ValidateScope(trustedScope);
        Scope = trustedScope;
        BindingKey = Guid.NewGuid().ToString("N");
        _revisions.Add(DetectorPolicyRevision.BuiltIn(Scope));
    }
    public string Scope { get; }
    public string BindingKey { get; }

    public Task<DetectorPolicyRevision> ReadCurrentAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate) return Task.FromResult(_revisions[_revisions.Count - 1]);
    }
    public Task<DetectorPolicyRevision?> ReadVersionAsync(long version, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate) return Task.FromResult<DetectorPolicyRevision?>(_revisions.FirstOrDefault(r => r.Version == version));
    }
    public Task<IReadOnlyList<DetectorPolicyRevision>> ReadHistoryAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate) return Task.FromResult<IReadOnlyList<DetectorPolicyRevision>>(
            Array.AsReadOnly(_revisions.AsEnumerable().Reverse().Take(25).ToArray()));
    }
    public Task<DetectorPolicyRevision> PublishAsync(long expectedVersion, DetectorPolicy policy, string actor,
        long? restoreVersion = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        DetectorPolicyRevision.ValidateActor(actor);
        if (policy == null) throw new ArgumentNullException(nameof(policy));
        lock (_gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var current = _revisions[_revisions.Count - 1];
            if (current.Version != expectedVersion) throw new PolicyConflictException();
            if (current.Version >= DetectorPolicyRevision.MaxVersion) throw new InvalidOperationException("Policy revision limit reached.");
            if (restoreVersion.HasValue)
            {
                var restored = _revisions.FirstOrDefault(r => r.Version == restoreVersion.Value);
                if (restored == null || restored.Policy.Encode() != policy.Encode())
                    throw new ArgumentException("Invalid rollback target.");
            }
            var next = new DetectorPolicyRevision(Scope, current.Version + 1, policy, actor, DateTimeOffset.UtcNow, restoreVersion);
            _revisions.Add(next);
            return Task.FromResult(next);
        }
    }
}

/// <summary>Local sync status, without storage exception details or contact data.</summary>
public sealed class DetectorPolicySyncStatus
{
    internal DetectorPolicySyncStatus(DateTimeOffset lastSuccessfulReadUtc, DateTimeOffset lastAttemptUtc, bool refreshFailed)
    {
        LastSuccessfulReadUtc = lastSuccessfulReadUtc;
        LastAttemptUtc = lastAttemptUtc;
        RefreshFailed = refreshFailed;
    }
    public DateTimeOffset LastSuccessfulReadUtc { get; }
    public DateTimeOffset LastAttemptUtc { get; }
    public bool RefreshFailed { get; }
}

/// <summary>Single-process runtime snapshot. Initialize from the authoritative store before accepting registrations.
/// Policy changes preserve velocity state and only become active after a successful durable append.</summary>
public sealed class DetectorPolicyManager
{
    private readonly IDetectorPolicyStore _store;
    private readonly SemaphoreSlim _changes = new SemaphoreSlim(1, 1);
    private sealed class Snapshot
    {
        internal Snapshot(DetectorPolicyRevision revision, DetectorPolicySyncStatus status)
        { Revision = revision; Status = status; }
        internal DetectorPolicyRevision Revision { get; }
        internal DetectorPolicySyncStatus Status { get; }
    }
    private Snapshot _snapshot;
    private int _refreshLoopRunning;
    private DetectorPolicyManager(IDetectorPolicyStore store, DetectorPolicyRevision current)
    {
        _store = store;
        var now = DateTimeOffset.UtcNow;
        _snapshot = new Snapshot(current, new DetectorPolicySyncStatus(now, now, false));
    }
    public static async Task<DetectorPolicyManager> LoadAsync(IDetectorPolicyStore store, CancellationToken cancellationToken = default)
    {
        if (store == null) throw new ArgumentNullException(nameof(store));
        var revision = await store.ReadCurrentAsync(cancellationToken).ConfigureAwait(false);
        if (revision == null || revision.Scope != store.Scope) throw new InvalidOperationException("Policy store scope mismatch.");
        return new DetectorPolicyManager(store, revision);
    }
    public DetectorPolicyRevision Current => Volatile.Read(ref _snapshot).Revision;
    public string BindingKey => _store.BindingKey;
    public DetectorPolicySyncStatus SyncStatus => Volatile.Read(ref _snapshot).Status;

    /// <summary>Atomically capture the last validated revision and its sync health.
    /// False means the host should pause protected registration actions, not fall back to defaults.
    /// The returned revision on false is historical/status information only.</summary>
    public bool TryGetCurrent(TimeSpan maximumAge, out DetectorPolicyRevision revision)
    {
        if (maximumAge <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(maximumAge));
        var snapshot = Volatile.Read(ref _snapshot);
        revision = snapshot.Revision;
        var age = DateTimeOffset.UtcNow - snapshot.Status.LastSuccessfulReadUtc;
        return !snapshot.Status.RefreshFailed && age >= TimeSpan.Zero && age <= maximumAge;
    }

    private void Accept(DetectorPolicyRevision revision)
    {
        var now = DateTimeOffset.UtcNow;
        Volatile.Write(ref _snapshot, new Snapshot(revision, new DetectorPolicySyncStatus(now, now, false)));
    }

    private void MarkFailed()
    {
        var previous = Volatile.Read(ref _snapshot);
        Volatile.Write(ref _snapshot, new Snapshot(previous.Revision,
            new DetectorPolicySyncStatus(previous.Status.LastSuccessfulReadUtc, DateTimeOffset.UtcNow, true)));
    }

    private static bool SameRevision(DetectorPolicyRevision a, DetectorPolicyRevision b) =>
        a.Scope == b.Scope && a.Version == b.Version && a.Policy.Encode() == b.Policy.Encode() &&
        a.Actor == b.Actor && a.CreatedUtc == b.CreatedUtc && a.RestoredFrom == b.RestoredFrom;

    /// <summary>Poll the authoritative store off the request path until the host shuts down.
    /// Only one loop per manager. Readers keep the last known revision on failure; the host
    /// must monitor SyncStatus and decide whether to temporarily pause registration.</summary>
    public async Task RunRefreshLoopAsync(TimeSpan interval, CancellationToken ct)
    {
        if (interval < TimeSpan.FromSeconds(5) || interval > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(interval));
        if (Interlocked.CompareExchange(ref _refreshLoopRunning, 1, 0) != 0)
            throw new InvalidOperationException("A policy refresh loop is already running.");
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try { await RefreshAsync(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
                catch (Exception) { /* RefreshAsync records the failure and retains the snapshot. */ }
                await Task.Delay(interval, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        finally { Volatile.Write(ref _refreshLoopRunning, 0); }
    }
    public async Task<DetectorPolicyRevision?> ReadVersionAsync(long version, CancellationToken ct = default)
    {
        var result = await _store.ReadVersionAsync(version, ct).ConfigureAwait(false);
        if (result != null && (result.Scope != Current.Scope || result.Version != version))
            throw new InvalidOperationException("Policy restore target mismatch.");
        return result;
    }
    public Task<IReadOnlyList<DetectorPolicyRevision>> ReadHistoryAsync(CancellationToken ct = default) => _store.ReadHistoryAsync(ct);

    public async Task<DetectorPolicyRevision> RefreshAsync(CancellationToken ct = default)
    {
        await _changes.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var revision = await _store.ReadCurrentAsync(ct).ConfigureAwait(false);
            var current = Current;
            if (revision == null || revision.Scope != current.Scope || revision.Version < current.Version ||
                (revision.Version == current.Version && !SameRevision(revision, current)))
                throw new InvalidOperationException("Policy storage scope or immutable revision changed unexpectedly.");
            Accept(revision);
            return revision;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            MarkFailed();
            throw;
        }
        finally { _changes.Release(); }
    }

    public async Task<DetectorPolicyRevision> PublishAsync(long expectedVersion, DetectorPolicy policy, string actor,
        long? restoreVersion = null, CancellationToken ct = default)
    {
        await _changes.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (Current.Version != expectedVersion) throw new PolicyConflictException();
            if (policy == null) throw new ArgumentNullException(nameof(policy));
            DetectorPolicyRevision.ValidateActor(actor);
            try
            {
                var revision = await _store.PublishAsync(expectedVersion, policy, actor, restoreVersion, ct).ConfigureAwait(false);
                if (revision == null || revision.Scope != Current.Scope || revision.Version != expectedVersion + 1 ||
                    revision.Policy.Encode() != policy.Encode() || revision.Actor != actor || revision.RestoredFrom != restoreVersion)
                    throw new InvalidOperationException("Policy store returned an unexpected revision.");
                Accept(revision);
                return revision;
            }
            catch (Exception)
            {
                // The write may have committed even if its result was lost. Require an
                // authoritative successful refresh before treating the local policy as current.
                MarkFailed();
                throw;
            }
        }
        finally { _changes.Release(); }
    }
}
