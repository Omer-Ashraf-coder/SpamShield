// Test doubles for command protocol only, not a substitute for real database locking tests.
#nullable disable
using System.Collections;
using System.Data;
using System.Data.Common;
using SpamShield.Turnstile;
using Xunit;

namespace SpamShield.Tests;

public sealed class TurnstileSqlProtocolTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly string First = new('A', 64), Second = new('B', 64);

    private sealed class Database
    {
        internal Dictionary<string, long> Claims = new(StringComparer.Ordinal);
        internal long LastTime;
        internal object DbClock = Start.UtcDateTime;
        internal int Capacity = 10;
        internal bool Missing;
        internal bool FailCommit;
        internal int InsertCount = 1;
        internal readonly List<string> Calls = new();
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
        internal readonly Dictionary<string, long> Pending;
        internal long LastTime;
        private bool _committed;
        internal Transaction(Connection connection, Database database)
        {
            _connection = connection;
            _database = database;
            Pending = new Dictionary<string, long>(database.Claims, StringComparer.Ordinal);
            LastTime = database.LastTime;
        }
        public override IsolationLevel IsolationLevel => IsolationLevel.ReadCommitted;
        protected override DbConnection DbConnection => _connection;
        public override void Commit()
        {
            _database.Calls.Add("commit");
            if (_database.FailCommit) throw new IOException("Simulated commit failure.");
            _database.Claims = Pending;
            _database.LastTime = LastTime;
            _committed = true;
        }
        public override void Rollback() => _database.Calls.Add("rollback");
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

        private Transaction Check()
        {
            var transaction = Assert.IsType<Transaction>(DbTransaction);
            Assert.Same(DbConnection, transaction.Connection);
            Assert.Equal("test-db", Parameters["@deployment"].Value);
            Assert.Equal(DbType.AnsiString, Parameters["@deployment"].DbType);
            Assert.Equal(4, CommandTimeout);
            Assert.DoesNotContain("test-db", CommandText, StringComparison.Ordinal);
            return transaction;
        }

        private string Digest()
        {
            Assert.Equal(DbType.Binary, Parameters["@digest"].DbType);
            Assert.Equal(32, Parameters["@digest"].Size);
            return Convert.ToHexString(Assert.IsType<byte[]>(Parameters["@digest"].Value));
        }

        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior)
        {
            Check();
            Assert.Contains("WITH (UPDLOCK, HOLDLOCK)", CommandText, StringComparison.Ordinal);
            Assert.Contains("WHERE DeploymentId = @deployment", CommandText, StringComparison.Ordinal);
            _database.Calls.Add("read-lock");
            var table = new DataTable();
            table.Columns.Add("LastUtcTicks", typeof(long));
            table.Columns.Add("MaxClaims", typeof(int));
            if (!_database.Missing) table.Rows.Add(_database.LastTime, _database.Capacity);
            return table.CreateDataReader();
        }

        public override object ExecuteScalar()
        {
            var transaction = Check();
            if (CommandText == "SELECT SYSUTCDATETIME();")
            {
                Assert.Contains("read-lock", _database.Calls);
                _database.Calls.Add("clock");
                return _database.DbClock;
            }
            Assert.Contains("COUNT_BIG(*)", CommandText, StringComparison.Ordinal);
            if (CommandText.Contains("TokenDigest = @digest", StringComparison.Ordinal))
            {
                _database.Calls.Add("exists");
                return transaction.Pending.ContainsKey(Digest()) ? 1L : 0L;
            }
            _database.Calls.Add("count");
            return (long)transaction.Pending.Count;
        }

        public override int ExecuteNonQuery()
        {
            var transaction = Check();
            if (CommandText.StartsWith("DELETE", StringComparison.Ordinal))
            {
                Assert.Contains("ExpiresUtcTicks <= @now", CommandText, StringComparison.Ordinal);
                long now = Assert.IsType<long>(Parameters["@now"].Value);
                foreach (var key in transaction.Pending.Where(p => p.Value <= now).Select(p => p.Key).ToArray())
                    transaction.Pending.Remove(key);
                _database.Calls.Add("sweep");
                return 1;
            }
            if (CommandText.StartsWith("INSERT", StringComparison.Ordinal))
            {
                Assert.Contains("VALUES (@deployment, @digest, @expiry)", CommandText, StringComparison.Ordinal);
                _database.Calls.Add("insert");
                if (_database.InsertCount == 1)
                    transaction.Pending.Add(Digest(), Assert.IsType<long>(Parameters["@expiry"].Value));
                return _database.InsertCount;
            }
            Assert.Contains("SET LastUtcTicks = @now", CommandText, StringComparison.Ordinal);
            transaction.LastTime = Assert.IsType<long>(Parameters["@now"].Value);
            _database.Calls.Add("touch");
            return 1;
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

    private static SqlServerTurnstileReplayStore Store(Database db) => new(db.CreateConnection, "test-db", 4);

    [Fact]
    public void ClaimCommitsBeforeSuccessUsingLockedRowAndParameterizedDigest()
    {
        var db = new Database();
        Assert.Equal(TurnstileClaimStatus.Claimed, Store(db).TryClaim(First, Start));
        Assert.Equal(new[] { "open", "begin", "read-lock", "clock", "sweep", "exists", "count", "insert", "touch", "commit", "close" }, db.Calls);
        Assert.Equal(Start.AddMinutes(10).UtcDateTime.Ticks, db.Claims[First]);
        Assert.Equal(Start.UtcDateTime.Ticks, db.LastTime);
    }

    [Fact]
    public void DuplicateClaimPersistsNoNewEntry()
    {
        var db = new Database();
        Assert.Equal(TurnstileClaimStatus.Claimed, Store(db).TryClaim(First, Start));
        db.Calls.Clear();
        Assert.Equal(TurnstileClaimStatus.AlreadyClaimed, Store(db).TryClaim(First, Start));
        Assert.DoesNotContain("insert", db.Calls);
        Assert.Single(db.Claims);
    }

    [Fact]
    public void CapacityDoesNotEvictLiveClaimsAndBoundarySweepRecovers()
    {
        var db = new Database { Capacity = 1 };
        Assert.Equal(TurnstileClaimStatus.Claimed, Store(db).TryClaim(First, Start));
        db.DbClock = Start.AddMinutes(9).UtcDateTime;
        Assert.Equal(TurnstileClaimStatus.Unavailable, Store(db).TryClaim(Second, Start.AddMinutes(9)));
        Assert.True(db.Claims.ContainsKey(First));
        Assert.Equal(TurnstileClaimStatus.AlreadyClaimed, Store(db).TryClaim(First, Start));
        db.DbClock = Start.AddMinutes(10).UtcDateTime;
        Assert.Equal(TurnstileClaimStatus.Claimed, Store(db).TryClaim(Second, Start.AddMinutes(10)));
        Assert.False(db.Claims.ContainsKey(First));
        Assert.True(db.Claims.ContainsKey(Second));
    }

    [Fact]
    public void WorkerClockSkewCannotChangeSharedExpiry()
    {
        var db = new Database();
        Assert.Equal(TurnstileClaimStatus.Claimed, Store(db).TryClaim(First, Start.AddDays(1)));
        Assert.Equal(Start.UtcDateTime.Ticks, db.LastTime);
        Assert.Equal(Start.AddMinutes(10).UtcDateTime.Ticks, db.Claims[First]);
        db.Calls.Clear();
        db.DbClock = Start.AddMinutes(10).UtcDateTime;
        Assert.Equal(TurnstileClaimStatus.Claimed, Store(db).TryClaim(Second, Start.AddDays(-1)));
        Assert.False(db.Claims.ContainsKey(First));
    }

    [Fact]
    public void PoisonedOrInvalidDatabaseClockFailsClosedAndEmitsDiagnostic()
    {
        var diagnostics = new List<StorageDiagnostic>();
        var db = new Database { LastTime = Start.AddDays(1).UtcDateTime.Ticks };
        var store = new SqlServerTurnstileReplayStore(db.CreateConnection, "test-db", 4, diagnostics.Add);
        Assert.Equal(TurnstileClaimStatus.Unavailable, store.TryClaim(First, Start));
        Assert.Equal(StorageFailureKind.InvalidState, Assert.Single(diagnostics).Kind);
        Assert.DoesNotContain("sweep", db.Calls);
        db.Calls.Clear();
        db.LastTime = 0;
        db.DbClock = DBNull.Value;
        Assert.False(store.PruneExpired());
        Assert.Equal(2, diagnostics.Count);
        Assert.DoesNotContain("sweep", db.Calls);
    }

    [Fact]
    public void MissingStateRowDoesNotSweepOrInsert()
    {
        var db = new Database { Missing = true };
        Assert.Equal(TurnstileClaimStatus.Unavailable, Store(db).TryClaim(First, Start));
        Assert.Equal(new[] { "open", "begin", "read-lock", "rollback", "close" }, db.Calls);
    }

    [Fact]
    public void FailedInsertDoesNotReturnClaimed()
    {
        var db = new Database { InsertCount = 0 };
        Assert.Equal(TurnstileClaimStatus.Unavailable, Store(db).TryClaim(First, Start));
        Assert.Empty(db.Claims);
        Assert.DoesNotContain("commit", db.Calls);
        Assert.Contains("rollback", db.Calls);
    }

    [Fact]
    public void FailedCommitDoesNotReturnClaimed()
    {
        var db = new Database { FailCommit = true };
        Assert.Equal(TurnstileClaimStatus.Unavailable, Store(db).TryClaim(First, Start));
        Assert.Empty(db.Claims);
        Assert.Contains("rollback", db.Calls);
    }
}
