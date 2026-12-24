using System.Security.Cryptography;
using System.Text;

namespace SpamShield.SqlServer;

/// <summary>Versioned HMAC envelope bound to the deployment and state kind, not a source of plaintext secrets.</summary>
internal sealed class AuthenticatedSnapshot
{
    private const int TagBytes = 32;
    private const byte Version = 1;
    private readonly byte[] _key;
    private readonly byte[] _binding;

    internal AuthenticatedSnapshot(string deployment, byte kind, byte[] secret)
    {
        // Domain separation from verification identifiers and code hashes.
        _key = HMACSHA256.HashData(secret, Encoding.ASCII.GetBytes("SpamShield/sqlserver/snapshot-key/v1"));
        _binding = Encoding.ASCII.GetBytes("SpamShield/sqlserver/v1/" + deployment + "/" + kind.ToString(
            System.Globalization.CultureInfo.InvariantCulture) + "/");
    }

    internal TState Read<TState>(byte[] payload, Func<TState> create, Func<BinaryReader, TState> read)
    {
        if (payload.Length == 0) return create(); // explicitly provisioned empty row only
        if (payload.Length <= TagBytes + 1 || payload.Length > SqlServerAtomicSnapshotStore.MaxPayloadBytes ||
            payload[0] != Version)
            throw new InvalidDataException("Invalid snapshot format.");
        int contentLength = payload.Length - TagBytes;
        var tag = ComputeTag(payload.AsSpan(0, contentLength));
        if (!CryptographicOperations.FixedTimeEquals(tag, payload.AsSpan(contentLength)))
            throw new InvalidDataException("Snapshot authentication failed.");
        using var stream = new MemoryStream(payload, 1, contentLength - 1, writable: false);
        using var reader = new BinaryReader(stream, Encoding.UTF8);
        var state = read(reader);
        if (stream.Position != stream.Length) throw new InvalidDataException("Unexpected snapshot data.");
        return state;
    }

    internal byte[] Write<TState>(TState state, Action<TState, BinaryWriter> write)
    {
        using var stream = new MemoryStream();
        stream.WriteByte(Version);
        using var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true);
        write(state, writer);
        writer.Flush();
        if (stream.Length > SqlServerAtomicSnapshotStore.MaxPayloadBytes - TagBytes)
            throw new InvalidDataException("Snapshot capacity exceeded.");
        byte[] content = stream.ToArray();
        byte[] tag = ComputeTag(content);
        var payload = new byte[checked(content.Length + TagBytes)];
        content.CopyTo(payload, 0);
        tag.CopyTo(payload, content.Length);
        return payload;
    }

    private byte[] ComputeTag(ReadOnlySpan<byte> content)
    {
        using var hash = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, _key);
        hash.AppendData(_binding);
        hash.AppendData(content);
        return hash.GetHashAndReset();
    }
}
