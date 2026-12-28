namespace SpamShield.SqlServer;

/// <summary>The authenticated envelope binds state to the policy that admitted it.</summary>
internal sealed class PolicyBoundSnapshot<TState>
{
    private readonly AuthenticatedSnapshot _envelope;
    private readonly Func<TState> _create;
    private readonly Func<BinaryReader, TState> _read;
    private readonly Action<TState, BinaryWriter> _write;

    internal PolicyBoundSnapshot(string deployment, byte kind, byte[] key, Func<TState> create,
        Func<BinaryReader, TState> read, Action<TState, BinaryWriter> write, byte[]? previousKey = null)
    {
        _envelope = new AuthenticatedSnapshot(deployment, kind, key, previousKey);
        _create = create;
        _read = read;
        _write = write;
    }

    internal (string Policy, TState State) Read(byte[] payload, string policy, bool allowInitialize)
    {
        if (payload.Length == 0 && !allowInitialize)
            throw new InvalidDataException("Policy migration requires an initialized row.");
        return _envelope.Read(payload, () => (policy, _create()), reader =>
        {
            // Older preview snapshots did not bind policy and may contain truncated bounce history.
            // Never treat them as empty or silently adopt them.
            if (reader.ReadInt32() != 2) throw new InvalidDataException("Unsupported policy snapshot.");
            string stamp = reader.ReadString();
            if (stamp.Length != 44 || Convert.FromBase64String(stamp).Length != 32)
                throw new InvalidDataException("Invalid policy stamp.");
            return (stamp, _read(reader));
        });
    }

    internal byte[] Write(TState state, string policy) => _envelope.Write(state, (s, writer) =>
    {
        writer.Write(2);
        writer.Write(policy);
        _write(s, writer);
    });
}
