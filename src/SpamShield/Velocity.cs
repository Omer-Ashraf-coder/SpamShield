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
    private readonly byte[] _key = new byte[32];
    private readonly TimeSpan _window;
    private readonly int _capacity;
    private readonly int _ipv6PrefixLength;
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
        string digest;
        using (var hmac = new HMACSHA256(_key))
            digest = Convert.ToBase64String(hmac.ComputeHash(Encoding.UTF8.GetBytes(scope.Length + ":" + scope + ":" + ip)));

        lock (_gate)
        {
            if (now >= _nextSweep)
            {
                var expired = new List<string>();
                foreach (var entry in _entries)
                    if (entry.Value.Expires <= now) expired.Add(entry.Key);
                foreach (var key in expired) _entries.Remove(key);
                _nextSweep = now + (_window < TimeSpan.FromMinutes(1) ? _window : TimeSpan.FromMinutes(1));
            }

            if (_entries.TryGetValue(digest, out var existing))
            {
                if (existing.Expires <= now) _entries[digest] = existing = new Entry(now + _window);
                else if (existing.Count < int.MaxValue) existing.Count++;
                return new VelocityObservation(VelocityStatus.Available, existing.Count);
            }
            if (_entries.Count >= _capacity)
                return new VelocityObservation(VelocityStatus.CapacityReached, 0);
            _entries.Add(digest, new Entry(now + _window));
            return new VelocityObservation(VelocityStatus.Available, 1);
        }
    }
}
