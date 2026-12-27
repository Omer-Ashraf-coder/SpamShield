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

/// <summary>Single-process runtime snapshot. Initialize from the authoritative store before accepting registrations.
/// Policy changes preserve velocity state and only become active after a successful durable append.</summary>
public sealed class DetectorPolicyManager
{
    private readonly IDetectorPolicyStore _store;
    private readonly SemaphoreSlim _changes = new SemaphoreSlim(1, 1);
    private DetectorPolicyRevision _current;
    private DetectorPolicyManager(IDetectorPolicyStore store, DetectorPolicyRevision current)
    { _store = store; _current = current; }
    public static async Task<DetectorPolicyManager> LoadAsync(IDetectorPolicyStore store, CancellationToken cancellationToken = default)
    {
        if (store == null) throw new ArgumentNullException(nameof(store));
        var revision = await store.ReadCurrentAsync(cancellationToken).ConfigureAwait(false);
        if (revision.Scope != store.Scope) throw new InvalidOperationException("Policy store scope mismatch.");
        return new DetectorPolicyManager(store, revision);
    }
    public DetectorPolicyRevision Current => Volatile.Read(ref _current);
    public string BindingKey => _store.BindingKey;
    public Task<DetectorPolicyRevision?> ReadVersionAsync(long version, CancellationToken ct = default) => _store.ReadVersionAsync(version, ct);
    public Task<IReadOnlyList<DetectorPolicyRevision>> ReadHistoryAsync(CancellationToken ct = default) => _store.ReadHistoryAsync(ct);

    public async Task<DetectorPolicyRevision> RefreshAsync(CancellationToken ct = default)
    {
        await _changes.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var revision = await _store.ReadCurrentAsync(ct).ConfigureAwait(false);
            var current = Current;
            if (revision.Scope != current.Scope || revision.Version < current.Version ||
                (revision.Version == current.Version && revision.Policy.Encode() != current.Policy.Encode()))
                throw new InvalidOperationException("Policy storage scope or immutable revision changed unexpectedly.");
            Volatile.Write(ref _current, revision);
            return revision;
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
            var revision = await _store.PublishAsync(expectedVersion, policy, actor, restoreVersion, ct).ConfigureAwait(false);
            if (revision.Scope != Current.Scope || revision.Version != expectedVersion + 1)
                throw new InvalidOperationException("Policy store returned an unexpected revision.");
            Volatile.Write(ref _current, revision);
            return revision;
        }
        finally { _changes.Release(); }
    }
}
