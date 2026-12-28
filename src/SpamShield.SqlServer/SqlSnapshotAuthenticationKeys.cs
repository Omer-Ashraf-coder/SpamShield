using System.Security.Cryptography;

namespace SpamShield.SqlServer;

/// <summary>
/// Optional independent authentication key for full SQL snapshots (not indexed guard rows).
/// A transition may read one previous key or the legacy identity-derived keys, but writes
/// only the current key. Use during an offline, drained migration and then remove fallback.
/// The guard and challenge identity keys must remain unchanged.
/// </summary>
public sealed class SqlSnapshotAuthenticationKeys
{
    internal byte[] Current { get; }
    internal byte[]? Previous { get; }
    internal bool AllowLegacyIdentityKeys { get; }
    internal bool IsRotation => Previous != null || AllowLegacyIdentityKeys;

    public SqlSnapshotAuthenticationKeys(byte[] currentKey, byte[]? previousKey = null,
        bool allowLegacyIdentityKeys = false)
    {
        if (currentKey == null || currentKey.Length is < 32 or > 128)
            throw new ArgumentException("Use a cryptographically random 32–128 byte authentication key.", nameof(currentKey));
        if (previousKey != null && (previousKey.Length is < 32 or > 128 ||
            CryptographicOperations.FixedTimeEquals(previousKey, currentKey)))
            throw new ArgumentException("The previous key must be distinct and 32–128 bytes.", nameof(previousKey));
        if (previousKey != null && allowLegacyIdentityKeys)
            throw new ArgumentException("Allow either one previous key or legacy identity keys, not both.");
        Current = currentKey.ToArray();
        Previous = previousKey?.ToArray();
        AllowLegacyIdentityKeys = allowLegacyIdentityKeys;
    }

    internal void ValidateIndependent(byte[] guard, byte[] challenge)
    {
        bool MatchesIdentity(byte[] key) => CryptographicOperations.FixedTimeEquals(key, guard) ||
            CryptographicOperations.FixedTimeEquals(key, challenge);
        if (MatchesIdentity(Current) || (Previous != null && MatchesIdentity(Previous)))
            throw new ArgumentException("Snapshot authentication keys must be independent of the identity keys.");
    }
}
