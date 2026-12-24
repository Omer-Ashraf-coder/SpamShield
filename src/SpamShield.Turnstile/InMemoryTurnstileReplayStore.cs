namespace SpamShield.Turnstile;

/// <summary>Bounded process-local replay preclaims. Multiple workers require an atomic shared store.</summary>
public sealed class InMemoryTurnstileReplayStore : ITurnstileReplayStore
{
    private readonly Dictionary<string, DateTimeOffset> _claims = new(StringComparer.Ordinal);
    private readonly object _gate = new();
    private readonly int _maxClaims;
    private DateTimeOffset _lastTime = DateTimeOffset.MinValue;
    private DateTimeOffset _nextSweep = DateTimeOffset.MinValue;

    public InMemoryTurnstileReplayStore(int maxClaims = 20_000)
    {
        if (maxClaims is < 1 or > 1_000_000) throw new ArgumentOutOfRangeException(nameof(maxClaims));
        _maxClaims = maxClaims;
    }

    public TurnstileClaimStatus TryClaim(string tokenFingerprint, DateTimeOffset now)
    {
        if (!ReplayPolicy.ValidFingerprint(tokenFingerprint)) return TurnstileClaimStatus.Unavailable;
        lock (_gate)
        {
            if (now > _lastTime) _lastTime = now;
            now = _lastTime;
            if (now >= _nextSweep) Sweep(now);
            if (_claims.TryGetValue(tokenFingerprint, out var expiry))
            {
                if (expiry > now) return TurnstileClaimStatus.AlreadyClaimed;
                _claims.Remove(tokenFingerprint);
            }
            if (_claims.Count >= _maxClaims)
            {
                Sweep(now);
                if (_claims.Count >= _maxClaims) return TurnstileClaimStatus.Unavailable;
            }
            _claims.Add(tokenFingerprint, now + ReplayPolicy.Retention);
            return TurnstileClaimStatus.Claimed;
        }
    }

    private void Sweep(DateTimeOffset now)
    {
        foreach (var key in _claims.Where(pair => pair.Value <= now).Select(pair => pair.Key).ToArray())
            _claims.Remove(key);
        _nextSweep = now.AddSeconds(30);
    }
}
