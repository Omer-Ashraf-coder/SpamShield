using System.Data;
using System.Data.Common;
using SpamShield.Verification;

namespace SpamShield.SqlServer;

internal interface IIndexedGuardDatabase
{
    T Update<T>(string deployment, Func<IIndexedGuardTransaction, byte[], DateTimeOffset, (T Result, byte[] Header)> transition);
}

internal interface IIndexedGuardTransaction
{
    void Purge(DateTimeOffset now);
    (int Buckets, int Permits, int Suppressions, int Events) Counts();
    IReadOnlyList<GuardRecord> Read(IEnumerable<(GuardRecordKind Kind, string Key)> keys);
    void Replace(IReadOnlyList<GuardRecord> before, IReadOnlyList<GuardRecord> after);
}

internal sealed class SqlServerIndexedGuardDatabase : IIndexedGuardDatabase
{
    private readonly SqlServerAtomicSnapshotStore _header;
    private readonly int _timeout;

    internal SqlServerIndexedGuardDatabase(SqlServerAtomicSnapshotStore header, int timeout)
    {
        _header = header;
        _timeout = timeout;
    }

    public T Update<T>(string deployment, Func<IIndexedGuardTransaction, byte[], DateTimeOffset, (T Result, byte[] Header)> transition) =>
        _header.UpdateWithConnection(deployment, 1, (connection, transaction, previous, now) =>
            transition(new SqlTransaction(connection, transaction, deployment, _timeout), previous, now));

    private sealed class SqlTransaction : IIndexedGuardTransaction
    {
        private readonly DbConnection _connection;
        private readonly DbTransaction _transaction;
        private readonly string _deployment;
        private readonly int _timeout;
        internal SqlTransaction(DbConnection connection, DbTransaction transaction, string deployment, int timeout)
        { _connection = connection; _transaction = transaction; _deployment = deployment; _timeout = timeout; }

        private DbCommand Command(string sql)
        {
            var command = _connection.CreateCommand();
            command.Transaction = _transaction;
            command.CommandTimeout = _timeout;
            command.CommandText = sql;
            Add(command, "@deployment", DbType.AnsiString, _deployment, 64);
            return command;
        }
        private static void Add(DbCommand cmd, string name, DbType type, object value, int? size = null) =>
            SqlServerAtomicSnapshotStore.AddParameter(cmd, name, type, value, size);

        public void Purge(DateTimeOffset now)
        {
            using var cmd = Command("DELETE FROM dbo.SpamShieldGuardRecord WHERE DeploymentId=@deployment AND ExpiresAt<=@now;");
            Add(cmd, "@now", DbType.DateTime2, now.UtcDateTime);
            cmd.ExecuteNonQuery();
        }

        public (int Buckets, int Permits, int Suppressions, int Events) Counts()
        {
            using var cmd = Command("SELECT RecordKind, COUNT_BIG(*), SUM(CONVERT(bigint, EventCount)) FROM dbo.SpamShieldGuardRecord WHERE DeploymentId=@deployment GROUP BY RecordKind;");
            using var reader = cmd.ExecuteReader();
            int buckets = 0, permits = 0, suppressions = 0, events = 0;
            while (reader.Read())
            {
                int count = checked((int)reader.GetInt64(1));
                int recorded = checked((int)reader.GetInt64(2));
                if (count < 0 || recorded < 0) throw new InvalidDataException("Invalid record count.");
                switch ((GuardRecordKind)reader.GetByte(0))
                {
                    case GuardRecordKind.Counter: buckets = count; events = recorded; break;
                    case GuardRecordKind.Permit when recorded == 0: permits = count; break;
                    case GuardRecordKind.Suppression when recorded == 0: suppressions = count; break;
                    default: throw new InvalidDataException("Invalid record kind.");
                }
            }
            return (buckets, permits, suppressions, events);
        }

        public IReadOnlyList<GuardRecord> Read(IEnumerable<(GuardRecordKind Kind, string Key)> keys)
        {
            var requested = keys.Distinct().ToArray();
            if (requested.Length == 0) return Array.Empty<GuardRecord>();
            // All keys are opaque HMAC fingerprints or permit IDs.
            if (requested.Length > 16) throw new InvalidDataException("Too many indexed guard keys.");
            using var cmd = Command("SELECT RecordKind, RecordKey, ExpiresAt, EventCount, DATALENGTH(Payload), Payload FROM dbo.SpamShieldGuardRecord WHERE DeploymentId=@deployment AND (");
            for (int i = 0; i < requested.Length; i++)
            {
                if (i > 0) cmd.CommandText += " OR ";
                cmd.CommandText += $"(RecordKind=@kind{i} AND RecordKey=@key{i})";
                Add(cmd, $"@kind{i}", DbType.Byte, (byte)requested[i].Kind);
                Add(cmd, $"@key{i}", DbType.AnsiString, requested[i].Key, 44);
            }
            cmd.CommandText += ");";
            using var reader = cmd.ExecuteReader(CommandBehavior.SequentialAccess);
            var result = new List<GuardRecord>();
            while (reader.Read())
            {
                var kind = (GuardRecordKind)reader.GetByte(0);
                string key = reader.GetString(1);
                if (!requested.Contains((kind, key))) throw new InvalidDataException("Unexpected guard key.");
                var expiry = new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(2), DateTimeKind.Utc));
                int events = reader.GetInt32(3);
                long length = Convert.ToInt64(reader.GetValue(4));
                if (length <= 0 || length > SqlServerAtomicSnapshotStore.MaxPayloadBytes)
                    throw new InvalidDataException("Invalid guard record length.");
                var payload = new byte[(int)length];
                long offset = 0;
                while (offset < length)
                {
                    long received = reader.GetBytes(5, offset, payload, (int)offset, (int)(length - offset));
                    if (received <= 0) throw new InvalidDataException("Truncated guard record.");
                    offset += received;
                }
                result.Add(new GuardRecord(kind, key, expiry, events, payload));
            }
            return result;
        }

        public void Replace(IReadOnlyList<GuardRecord> before, IReadOnlyList<GuardRecord> after)
        {
            var old = before.ToDictionary(r => (r.Kind, r.Key));
            var next = after.ToDictionary(r => (r.Kind, r.Key));
            using var cmd = Command("");
            int i = 0;
            foreach (var key in old.Keys.Union(next.Keys))
            {
                old.TryGetValue(key, out var prior);
                next.TryGetValue(key, out var record);
                if (prior != null && record != null && prior.Expiry == record.Expiry && prior.Events == record.Events &&
                    prior.Payload.AsSpan().SequenceEqual(record.Payload)) continue;
                Add(cmd, $"@kind{i}", DbType.Byte, (byte)key.Kind);
                Add(cmd, $"@key{i}", DbType.AnsiString, key.Key, 44);
                if (record == null)
                    cmd.CommandText += $"DELETE FROM dbo.SpamShieldGuardRecord WHERE DeploymentId=@deployment AND RecordKind=@kind{i} AND RecordKey=@key{i};";
                else
                {
                    Add(cmd, $"@expiry{i}", DbType.DateTime2, record.Expiry.UtcDateTime);
                    Add(cmd, $"@events{i}", DbType.Int32, record.Events);
                    Add(cmd, $"@payload{i}", DbType.Binary, record.Payload, -1);
                    cmd.CommandText += prior == null
                        ? $"INSERT INTO dbo.SpamShieldGuardRecord (DeploymentId,RecordKind,RecordKey,ExpiresAt,EventCount,Payload) VALUES (@deployment,@kind{i},@key{i},@expiry{i},@events{i},@payload{i});"
                        : $"UPDATE dbo.SpamShieldGuardRecord SET ExpiresAt=@expiry{i},EventCount=@events{i},Payload=@payload{i} WHERE DeploymentId=@deployment AND RecordKind=@kind{i} AND RecordKey=@key{i};";
                }
                cmd.CommandText += " IF @@ROWCOUNT <> 1 THROW 50001, 'Unexpected guard record row count', 1; ";
                i++;
            }
            if (i > 0) cmd.ExecuteNonQuery();
        }
    }
}
