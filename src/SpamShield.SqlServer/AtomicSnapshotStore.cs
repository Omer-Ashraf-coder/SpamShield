using System.Data;
using System.Data.Common;

namespace SpamShield.SqlServer;

/// <summary>Call transition at most once under a transaction with UTC sampled after the row lock; return only after successful commit.</summary>
internal interface IAtomicSnapshotStore
{
    T Update<T>(string deployment, byte kind, Func<byte[], DateTimeOffset, (T Result, byte[] Payload)> transition);
}

internal sealed class SqlServerAtomicSnapshotStore : IAtomicSnapshotStore
{
    internal const int MaxPayloadBytes = 16 * 1024 * 1024;
    private readonly Func<DbConnection> _connectionFactory;
    private readonly int _commandTimeout;

    internal SqlServerAtomicSnapshotStore(Func<DbConnection> connectionFactory, int commandTimeoutSeconds)
    {
        _connectionFactory = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
        if (commandTimeoutSeconds is < 1 or > 30) throw new ArgumentOutOfRangeException(nameof(commandTimeoutSeconds));
        _commandTimeout = commandTimeoutSeconds;
    }

    public T Update<T>(string deployment, byte kind, Func<byte[], DateTimeOffset, (T Result, byte[] Payload)> transition) =>
        UpdateWithConnection(deployment, kind, (_, _, previous, now) => transition(previous, now));

    internal T UpdateWithConnection<T>(string deployment, byte kind,
        Func<DbConnection, DbTransaction, byte[], DateTimeOffset, (T Result, byte[] Payload)> transition)
    {
        using var connection = _connectionFactory() ?? throw new InvalidOperationException("Missing database connection.");
        if (connection.State != ConnectionState.Closed)
            throw new InvalidOperationException("The factory must create a fresh, closed connection.");
        connection.Open();
        using var transaction = connection.BeginTransaction(IsolationLevel.ReadCommitted);
        // The rows must already exist. Hold the update lock through commit; no read/modify/write race.
        // HOLDLOCK retains range protection for a missing row as well, which is an unavailable store.
        byte[] previous;
        bool initialized;
        using (var read = CreateCommand(connection, transaction, deployment, kind,
            "SELECT DATALENGTH(Payload), Payload FROM dbo.SpamShieldState WITH (UPDLOCK, HOLDLOCK) WHERE DeploymentId = @deployment AND StateKind = @kind;"))
        using (var reader = read.ExecuteReader(CommandBehavior.SequentialAccess))
        {
            if (!reader.Read()) throw new InvalidDataException("Storage row not provisioned.");
            long length = Convert.ToInt64(reader.GetValue(0), System.Globalization.CultureInfo.InvariantCulture);
            if (length < 0 || length > MaxPayloadBytes) throw new InvalidDataException("Invalid snapshot length.");
            previous = new byte[(int)length];
            long offset = 0;
            while (offset < length)
            {
                long received = reader.GetBytes(1, offset, previous, (int)offset, (int)(length - offset));
                if (received <= 0) throw new InvalidDataException("Truncated snapshot.");
                offset += received;
            }
            if (reader.Read()) throw new InvalidDataException("Duplicate storage rows.");
        }
        // Read the seal only after obtaining the header lock, including on concurrent first use.
        using (var sealRead = CreateCommand(connection, transaction, deployment, kind,
            "SELECT CONVERT(bit, CASE WHEN EXISTS (SELECT 1 FROM dbo.SpamShieldStateSeal WHERE DeploymentId = @deployment AND StateKind = @kind) THEN 1 ELSE 0 END);"))
        {
            if (sealRead.ExecuteScalar() is not bool sealedState || sealedState != (previous.Length != 0))
                throw new InvalidDataException("Storage initialization seal does not match payload.");
            initialized = sealedState;
        }
        // Read the authoritative time AFTER obtaining the row lock, so waiting for a busy row
        // cannot make the timestamp older than the preceding committed transaction.
        DateTimeOffset now;
        using (var clock = connection.CreateCommand())
        {
            clock.Transaction = transaction;
            clock.CommandTimeout = _commandTimeout;
            clock.CommandText = "SELECT SYSUTCDATETIME();";
            if (clock.ExecuteScalar() is not DateTime utc)
                throw new InvalidDataException("Invalid database UTC clock response.");
            now = new DateTimeOffset(DateTime.SpecifyKind(utc, DateTimeKind.Utc));
        }
        var next = transition(connection, transaction, previous, now);
        if (next.Payload == null || next.Payload.Length == 0 || next.Payload.Length > MaxPayloadBytes)
            throw new InvalidDataException("Invalid updated snapshot length.");
        using (var write = CreateCommand(connection, transaction, deployment, kind,
            "UPDATE dbo.SpamShieldState SET Payload = @payload WHERE DeploymentId = @deployment AND StateKind = @kind;"))
        {
            AddParameter(write, "@payload", DbType.Binary, next.Payload, -1);
            if (write.ExecuteNonQuery() != 1) throw new InvalidDataException("Storage update did not affect exactly one row.");
        }
        // This append-only marker is committed together with the first authenticated state.
        // Restrict the runtime principal to SELECT/INSERT (no UPDATE/DELETE) on the seal table.
        if (!initialized)
        {
            using var seal = CreateCommand(connection, transaction, deployment, kind,
                "INSERT INTO dbo.SpamShieldStateSeal (DeploymentId, StateKind) VALUES (@deployment, @kind);");
            if (seal.ExecuteNonQuery() != 1) throw new InvalidDataException("Storage seal was not recorded.");
        }
        // If commit fails or its outcome is uncertain, no success is returned to application code.
        transaction.Commit();
        return next.Result;
    }

    private DbCommand CreateCommand(DbConnection connection, DbTransaction transaction, string deployment, byte kind, string sql)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.CommandTimeout = _commandTimeout;
        AddParameter(command, "@deployment", DbType.AnsiString, deployment, 64);
        AddParameter(command, "@kind", DbType.Byte, kind);
        return command;
    }

    internal static void AddParameter(DbCommand command, string name, DbType type, object value, int? size = null)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.DbType = type;
        if (type == DbType.DateTime2) parameter.Scale = 7;
        if (size.HasValue) parameter.Size = size.Value;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
