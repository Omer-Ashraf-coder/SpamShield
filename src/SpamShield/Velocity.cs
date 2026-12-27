using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace SpamShield;

public enum VelocityStatus { Available, CapacityReached }

public sealed class VelocityObservation
{
    public VelocityObservation(VelocityStatus status, int count)
    {
        Status = status;
        Count = count;
    }

    public VelocityStatus Status { get; }
    public int Count { get; }
}

/// <summary>Host-supplied distributed implementations must isolate scopes and increment atomically.</summary>
public interface IVelocityStore
{
    VelocityObservation Record(string scope, IPAddress ip, DateTimeOffset now);
}

/// <summary>Bounded, thread-safe, process-local fixed windows. Stores keyed IP digests, not raw addresses.</summary>
public sealed class InMemoryVelocityStore : IVelocityStore
{
    private sealed class Entry
    {
        public Entry(DateTimeOffset expires) { Expires = expires; Count = 1; }
        public DateTimeOffset Expires { get; }
        public int Count { get; set; }
    }

    private readonly object _gate = new object();
    private readonly Dictionary<string, Entry> _entries = new Dictionary<string, Entry>(StringComparer.Ordinal);
    // Separate bounded overflow history preserves the exact keys already tracked.
    private readonly Dictionary<string, LinkedListNode<(string Key, Entry Entry)>> _overflow =
        new Dictionary<string, LinkedListNode<(string Key, Entry Entry)>>(StringComparer.Ordinal);
    private readonly LinkedList<(string Key, Entry Entry)> _overflowOrder = new LinkedList<(string Key, Entry Entry)>();
    private readonly byte[] _key = new byte[32];
    private readonly TimeSpan _window;
    private readonly int _capacity;
    private readonly int _ipv6PrefixLength;
    private readonly int _overflowCapacity;
    private DateTimeOffset _nextSweep = DateTimeOffset.MinValue;

    public InMemoryVelocityStore(TimeSpan window, int capacity) : this(window, capacity, 64) { }

    public InMemoryVelocityStore(TimeSpan window, int capacity, int ipv6PrefixLength)
    {
        if (window <= TimeSpan.Zero || window > TimeSpan.FromDays(1))
            throw new ArgumentOutOfRangeException(nameof(window));
        if (capacity < 1 || capacity > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(capacity));
        _window = window;
        _capacity = capacity;
        _overflowCapacity = Math.Max(1, capacity / 4);
        _ipv6PrefixLength = NetworkIdentity.ValidatePrefix(ipv6PrefixLength);
        using var rng = RandomNumberGenerator.Create();
        rng.GetBytes(_key);
    }

    public VelocityObservation Record(string scope, IPAddress ip, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(scope) || scope.Length > 128)
            throw new ArgumentException("Scope must contain between 1 and 128 characters.", nameof(scope));
        if (ip is null) throw new ArgumentNullException(nameof(ip));

        ip = NetworkIdentity.ForBudget(ip, _ipv6PrefixLength);
        var digest = Digest(scope, ip);

        lock (_gate)
        {
            if (now >= _nextSweep)
            {
                Sweep(_entries, now);
                SweepOverflow(now);
                _nextSweep = now + (_window < TimeSpan.FromMinutes(1) ? _window : TimeSpan.FromMinutes(1));
            }

            if (_entries.TryGetValue(digest, out var existing))
            {
                if (existing.Expires <= now) _entries[digest] = existing = new Entry(now + _window);
                else if (existing.Count < int.MaxValue) existing.Count++;
                return new VelocityObservation(VelocityStatus.Available, existing.Count);
            }
            if (_entries.Count >= _capacity)
            {
                var network = CoarseNetwork(ip);
                var key = Digest(scope, network);
                if (_overflow.TryGetValue(key, out var overflow))
                {
                    var entry = overflow.Value.Entry;
                    if (entry.Expires <= now) overflow.Value = (key, entry = new Entry(now + _window));
                    else if (entry.Count < int.MaxValue) entry.Count++;
                    _overflowOrder.Remove(overflow);
                    _overflowOrder.AddLast(overflow);
                    return new VelocityObservation(VelocityStatus.CapacityReached, entry.Count);
                }
                // Reuse the least recently observed coarse bucket. Preserve exact
                // entries and never turn saturation alone into a rejection.
                if (_overflow.Count >= _overflowCapacity)
                {
                    var oldest = _overflowOrder.First!;
                    _overflow.Remove(oldest.Value.Key);
                    _overflowOrder.RemoveFirst();
                }
                _overflow.Add(key, _overflowOrder.AddLast((key, new Entry(now + _window))));
                return new VelocityObservation(VelocityStatus.CapacityReached, 1);
            }
            _entries.Add(digest, new Entry(now + _window));
            return new VelocityObservation(VelocityStatus.Available, 1);
        }
    }

    private string Digest(string scope, IPAddress ip)
    {
        using var hmac = new HMACSHA256(_key);
        return Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(scope.Length + ":" + scope + ":" + ip)));
    }

    private static IPAddress CoarseNetwork(IPAddress ip)
    {
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
            return NetworkIdentity.ForBudget(ip, 48);
        var bytes = ip.GetAddressBytes();
        bytes[3] = 0;
        return new IPAddress(bytes);
    }

    private void SweepOverflow(DateTimeOffset now)
    {
        var node = _overflowOrder.First;
        while (node != null)
        {
            var next = node.Next;
            if (node.Value.Entry.Expires <= now)
            {
                _overflow.Remove(node.Value.Key);
                _overflowOrder.Remove(node);
            }
            node = next;
        }
    }

    private static void Sweep(Dictionary<string, Entry> entries, DateTimeOffset now)
    {
        var expired = new List<string>();
        foreach (var entry in entries)
            if (entry.Value.Expires <= now) expired.Add(entry.Key);
        foreach (var key in expired) entries.Remove(key);
    }
}
