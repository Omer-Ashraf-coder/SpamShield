// ADO.NET base classes use provider-specific nullable conventions; these test doubles deliberately
// implement only the small synchronous surface exercised by the adapter.
#nullable disable
using System.Collections;
using System.Data;
using System.Data.Common;
using SpamShield.SqlServer;
using Xunit;

namespace SpamShield.Tests;

public sealed class SqlServerProtocolTests
{
    private sealed class Database
    {
        internal byte[] Payload = Array.Empty<byte>();
        internal bool Missing;
        internal bool Sealed;
        internal bool FailCommit;
        internal int UpdateCount = 1;
        internal readonly List<string> Calls = new();
        internal int CommandTimeout;
        internal object Clock = new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Unspecified);
        internal DbConnection CreateConnection() => new Connection(this);
    }

    private sealed class Connection : DbConnection
    {
        private readonly Database _database;
        private ConnectionState _state;
        internal Connection(Database database) => _database = database;
        public override string ConnectionString { get; set; }
        public override string Database => "synthetic";
        public override string DataSource => "synthetic";
        public override string ServerVersion => "synthetic";
        public override ConnectionState State => _state;
        public override void Open() { _state = ConnectionState.Open; _database.Calls.Add("open"); }
        public override void Close() { _state = ConnectionState.Closed; }
        public override void ChangeDatabase(string name) => throw new NotSupportedException();
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel)
        {
            Assert.Equal(IsolationLevel.ReadCommitted, isolationLevel);
            _database.Calls.Add("begin");
            return new Transaction(this, _database);
        }
        protected override DbCommand CreateDbCommand() => new Command(this, _database);
        protected override void Dispose(bool disposing)
        {
            if (disposing) { Close(); _database.Calls.Add("close"); }
            base.Dispose(disposing);
        }
    }

    private sealed class Transaction : DbTransaction
    {
        private readonly Connection _connection;
        private readonly Database _database;
        internal byte[] Pending;
        internal bool PendingSeal;
        private bool _committed;
        internal Transaction(Connection connection, Database database) { _connection = connection; _database = database; }
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
        protected override DbConnection DbConnection => _connection;
        public override void Commit()
        {
            _database.Calls.Add("commit");
            if (_database.FailCommit) throw new IOException("Synthetic commit failure.");
            _database.Payload = Pending;
            _database.Sealed = _database.Sealed || PendingSeal;
            _committed = true;
        }
        public override void Rollback() { Pending = null; PendingSeal = false; _database.Calls.Add("rollback"); }
        protected override void Dispose(bool disposing)
        {
            if (disposing && !_committed) Rollback();
            base.Dispose(disposing);
        }
    }

    private sealed class Command : DbCommand
    {
        private readonly Database _database;
        private readonly Parameters _parameters = new();
        internal Command(Connection connection, Database database) { DbConnection = connection; _database = database; }
        public override string CommandText { get; set; }
        public override int CommandTimeout { get; set; }
        public override CommandType CommandType { get; set; }
        public override bool DesignTimeVisible { get; set; }
        public override UpdateRowSource UpdatedRowSource { get; set; }
        protected override DbConnection DbConnection { get; set; }
        protected override DbTransaction DbTransaction { get; set; }
        protected override DbParameterCollection DbParameterCollection => _parameters;
        protected override DbParameter CreateDbParameter() => new Parameter();
        public override void Cancel() => throw new NotSupportedException();
        public override void Prepare() => throw new NotSupportedException();
        public override object ExecuteScalar()
        {
            Assert.IsType<Transaction>(DbTransaction);
            if (CommandText.Contains("FROM dbo.SpamShieldStateSeal", StringComparison.Ordinal))
            {
                CheckParameters();
                Assert.Contains("read", _database.Calls);
                _database.Calls.Add("seal-read");
                return _database.Sealed;
            }
            Assert.Equal("SELECT SYSUTCDATETIME();", CommandText);
            Assert.Contains("read", _database.Calls);
            Assert.DoesNotContain("update", _database.Calls);
            _database.Calls.Add("clock");
            return _database.Clock;
        }

        private Transaction CheckParameters()
        {
            var transaction = Assert.IsType<Transaction>(DbTransaction);
            Assert.Same(DbConnection, transaction.Connection);
            Assert.Equal("unit-test", Parameters["@deployment"].Value);
            Assert.Equal(DbType.AnsiString, Parameters["@deployment"].DbType);
            Assert.Equal(64, Parameters["@deployment"].Size);
            Assert.Equal((byte)1, Parameters["@kind"].Value);
            Assert.Equal(DbType.Byte, Parameters["@kind"].DbType);
            _database.CommandTimeout = CommandTimeout;
            return transaction;
        }

        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)
        {
            CheckParameters();
            Assert.Contains("WITH (UPDLOCK, HOLDLOCK)", CommandText, StringComparison.Ordinal);
            Assert.Contains("WHERE DeploymentId = @deployment AND StateKind = @kind", CommandText, StringComparison.Ordinal);
            Assert.DoesNotContain("unit-test", CommandText, StringComparison.Ordinal);
            Assert.Equal(CommandBehavior.SequentialAccess, behavior);
            _database.Calls.Add("read");
            using var table = new DataTable();
            table.Columns.Add("Length", typeof(long));
            table.Columns.Add("Payload", typeof(byte[]));
            if (!_database.Missing) table.Rows.Add((long)_database.Payload.Length, _database.Payload);
            return table.CreateDataReader();
        }

        public override int ExecuteNonQuery()
        {
            var transaction = CheckParameters();
            if (CommandText.StartsWith("INSERT INTO dbo.SpamShieldStateSeal", StringComparison.Ordinal))
            {
                Assert.False(_database.Sealed);
                Assert.NotNull(transaction.Pending);
                transaction.PendingSeal = true;
                _database.Calls.Add("seal");
                return 1;
            }
            Assert.Contains("UPDATE dbo.SpamShieldState SET Payload = @payload", CommandText, StringComparison.Ordinal);
            Assert.Equal(DbType.Binary, Parameters["@payload"].DbType);
            Assert.Equal(-1, Parameters["@payload"].Size);
            transaction.Pending = Assert.IsType<byte[]>(Parameters["@payload"].Value).ToArray();
            _database.Calls.Add("update");
            return _database.UpdateCount;
        }
    }

    private sealed class Parameter : DbParameter
    {
        public override DbType DbType { get; set; }
        public override ParameterDirection Direction { get; set; } = ParameterDirection.Input;
        public override bool IsNullable { get; set; }
        public override string ParameterName { get; set; }
        public override string SourceColumn { get; set; }
        public override object Value { get; set; }
        public override bool SourceColumnNullMapping { get; set; }
        public override int Size { get; set; }
        public override void ResetDbType() => throw new NotSupportedException();
    }

    private sealed class Parameters : DbParameterCollection
    {
        private readonly List<DbParameter> _items = new();
        public override int Count => _items.Count;
        public override object SyncRoot => _items;
        public override int Add(object value) { _items.Add((DbParameter)value); return _items.Count - 1; }
        public override void AddRange(Array values) { foreach (var value in values) Add(value); }
        public override void Clear() => _items.Clear();
        public override bool Contains(object value) => _items.Contains((DbParameter)value);
        public override bool Contains(string value) => IndexOf(value) >= 0;
        public override void CopyTo(Array array, int index) => ((ICollection)_items).CopyTo(array, index);
        public override IEnumerator GetEnumerator() => _items.GetEnumerator();
        public override int IndexOf(object value) => _items.IndexOf((DbParameter)value);
        public override int IndexOf(string parameterName) => _items.FindIndex(p => p.ParameterName == parameterName);
        public override void Insert(int index, object value) => _items.Insert(index, (DbParameter)value);
        public override void Remove(object value) => _items.Remove((DbParameter)value);
        public override void RemoveAt(int index) => _items.RemoveAt(index);
        public override void RemoveAt(string parameterName) => RemoveAt(IndexOf(parameterName));
        protected override DbParameter GetParameter(int index) => _items[index];
        protected override DbParameter GetParameter(string parameterName) => GetParameter(IndexOf(parameterName));
        protected override void SetParameter(int index, DbParameter value) => _items[index] = value;
        protected override void SetParameter(string parameterName, DbParameter value) => SetParameter(IndexOf(parameterName), value);
    }

    [Fact]
    public void ReadsLockedRowAndCommitsParameterizedUpdateBeforeReturning()
    {
        var db = new Database { Payload = new byte[] { 4, 2 }, Sealed = true };
        var adapter = new SqlServerAtomicSnapshotStore(db.CreateConnection, 4);
        int result = adapter.Update("unit-test", 1, (previous, now) =>
        {
            Assert.Equal(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), now);
            Assert.Equal(new byte[] { 4, 2 }, previous);
            Assert.Equal(new[] { "open", "begin", "read", "seal-read", "clock" }, db.Calls);
            return (17, new byte[] { 8, 9 });
        });
        Assert.Equal(17, result);
        Assert.Equal(new byte[] { 8, 9 }, db.Payload);
        Assert.Equal(new[] { "open", "begin", "read", "seal-read", "clock", "update", "commit", "close" }, db.Calls);
        Assert.Equal(4, db.CommandTimeout);
    }

    [Fact]
    public void InitializationSealsOnceAndBlankedStateCannotReinitialize()
    {
        var db = new Database();
        var adapter = new SqlServerAtomicSnapshotStore(db.CreateConnection, 3);
        Assert.Equal(1, adapter.Update("unit-test", 1, (_, _) => (1, new byte[] { 2 })));
        Assert.True(db.Sealed);
        Assert.Contains("seal", db.Calls);
        db.Payload = Array.Empty<byte>(); // simulate only the payload being blanked
        db.Calls.Clear();
        Assert.Throws<InvalidDataException>(() => adapter.Update<int>("unit-test", 1,
            (_, _) => throw new InvalidOperationException("Must never reinitialize.")));
        Assert.Equal(new[] { "open", "begin", "read", "seal-read", "rollback", "close" }, db.Calls);
    }

    [Fact]
    public void NonemptyStateMissingSealIsUnavailable()
    {
        var db = new Database { Payload = new byte[] { 2 } };
        var adapter = new SqlServerAtomicSnapshotStore(db.CreateConnection, 3);
        Assert.Throws<InvalidDataException>(() => adapter.Update<int>("unit-test", 1,
            (_, _) => throw new InvalidOperationException("Must never use unsealed live state.")));
        Assert.DoesNotContain("update", db.Calls);
    }

    [Fact]
    public void MissingRowCannotInitializeOrWrite()
    {
        var db = new Database { Missing = true };
        var adapter = new SqlServerAtomicSnapshotStore(db.CreateConnection, 3);
        Assert.Throws<InvalidDataException>(() => adapter.Update<int>("unit-test", 1,
            (_, _) => throw new InvalidOperationException("Transition must not run.")));
        Assert.Equal(new[] { "open", "begin", "read", "rollback", "close" }, db.Calls);
    }

    [Fact]
    public void InvalidDatabaseTimeRollsBackWithoutRunningTransition()
    {
        var db = new Database { Clock = DBNull.Value };
        var adapter = new SqlServerAtomicSnapshotStore(db.CreateConnection, 3);
        Assert.Throws<InvalidDataException>(() => adapter.Update<int>("unit-test", 1,
            (_, _) => throw new InvalidOperationException("Transition must not run.")));
        Assert.DoesNotContain("update", db.Calls);
        Assert.Contains("rollback", db.Calls);
    }

    [Fact]
    public void UpdateCountMismatchRollsBack()
    {
        var db = new Database { UpdateCount = 0 };
        var adapter = new SqlServerAtomicSnapshotStore(db.CreateConnection, 3);
        Assert.Throws<InvalidDataException>(() => adapter.Update("unit-test", 1, (_, _) => (1, new byte[] { 2 })));
        Assert.Empty(db.Payload);
        Assert.DoesNotContain("commit", db.Calls);
        Assert.Contains("rollback", db.Calls);
    }

    [Fact]
    public void FailedCommitNeverReturnsTransitionSuccess()
    {
        var db = new Database { FailCommit = true };
        var adapter = new SqlServerAtomicSnapshotStore(db.CreateConnection, 3);
        Assert.Throws<IOException>(() => adapter.Update("unit-test", 1, (_, _) => (1, new byte[] { 2 })));
        Assert.Empty(db.Payload);
        Assert.False(db.Sealed);
        Assert.Contains("rollback", db.Calls);
    }

    [Fact]
    public void InvalidTransitionPayloadCannotBeWritten()
    {
        var db = new Database();
        var adapter = new SqlServerAtomicSnapshotStore(db.CreateConnection, 3);
        Assert.Throws<InvalidDataException>(() => adapter.Update("unit-test", 1, (_, _) => (1, Array.Empty<byte>())));
        Assert.DoesNotContain("update", db.Calls);
    }
}
