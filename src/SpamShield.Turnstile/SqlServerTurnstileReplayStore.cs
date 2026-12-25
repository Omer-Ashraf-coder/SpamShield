using System.Data;
using System.Data.Common;

namespace SpamShield.Turnstile;

/// <summary>
/// Optional shared replay claims in SQL Server, using the host's approved ADO.NET provider.
/// Provision replay-schema.sql and a deployment row before use; validation never creates schema.
/// </summary>
public sealed class SqlServerTurnstileReplayStore : ITurnstileReplayStore
{
    private readonly Func<DbConnection> _createConnection;
    private readonly string _deploymentId;
    private readonly int _commandTimeout;
    private readonly Action<StorageDiagnostic>? _diagnostics;

    public SqlServerTurnstileReplayStore(Func<DbConnection> createConnection, string deploymentId, int commandTimeoutSeconds = 3,
        Action<StorageDiagnostic>? onStorageFailure = null)
    {
        _createConnection = createConnection ?? throw new ArgumentNullException(nameof(createConnection));
        if (string.IsNullOrEmpty(deploymentId) || deploymentId.Length > 64 ||
            deploymentId.Any(c => c is not (>= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '.' or '_' or '-')))
            throw new ArgumentException("Use 1–64 ASCII letters, digits, periods, underscores or hyphens.", nameof(deploymentId));
        if (commandTimeoutSeconds is < 1 or > 30) throw new ArgumentOutOfRangeException(nameof(commandTimeoutSeconds));
        _deploymentId = deploymentId;
        _commandTimeout = commandTimeoutSeconds;
        _diagnostics = onStorageFailure;
    }

    public TurnstileClaimStatus TryClaim(string tokenFingerprint, DateTimeOffset now)
    {
        if (!ReplayPolicy.ValidFingerprint(tokenFingerprint)) return TurnstileClaimStatus.Unavailable;
        try
        {
            return Update(Convert.FromHexString(tokenFingerprint));
        }
        catch (Exception ex) when (StorageError(ex))
        {
            StorageFailures.Report(_diagnostics, StorageOperation.TurnstileReplay, ex);
            return TurnstileClaimStatus.Unavailable;
        }
    }

    /// <summary>Trusted scheduled maintenance only. Never expose to public visitors.</summary>
    public bool PruneExpired()
    {
        try { return Update(null) == TurnstileClaimStatus.Claimed; }
        catch (Exception ex) when (StorageError(ex))
        {
            StorageFailures.Report(_diagnostics, StorageOperation.TurnstileReplay, ex);
            return false;
        }
    }

    private TurnstileClaimStatus Update(byte[]? digest)
    {
        using var connection = _createConnection() ?? throw new InvalidOperationException("Missing replay database connection.");
        if (connection.State != ConnectionState.Closed) throw new InvalidOperationException("Supply a fresh closed connection.");
        connection.Open();
        using var transaction = connection.BeginTransaction(IsolationLevel.ReadCommitted);

        // All compliant workers lock the same explicitly provisioned deployment row through commit.
        // The claim table's primary key is a second uniqueness safeguard.
        long previous;
        long effectiveTicks;
        int capacity;
        using (var select = Command(connection, transaction,
            "SELECT LastUtcTicks, MaxClaims FROM dbo.SpamShieldTurnstileReplayState WITH (UPDLOCK, HOLDLOCK) WHERE DeploymentId = @deployment;"))
        using (var reader = select.ExecuteReader())
        {
            if (!reader.Read()) return TurnstileClaimStatus.Unavailable;
            previous = reader.GetInt64(0);
            capacity = reader.GetInt32(1);
            if (reader.Read() || previous < 0 || previous > DateTimeOffset.MaxValue.UtcDateTime.Ticks ||
                capacity is < 1 or > 1_000_000)
                return TurnstileClaimStatus.Unavailable;
        }
        // Ignore caller clock (the interface parameter is only used by local stores).
        // Sample SQL UTC after obtaining the header row lock.
        using (var clock = Command(connection, transaction, "SELECT SYSUTCDATETIME();"))
        {
            if (clock.ExecuteScalar() is not DateTime utc)
                throw new InvalidDataException("Invalid replay database UTC clock.");
            long ticks = utc.Ticks;
            // Refuse old preview state poisoned by a far-ahead worker or a large database
            // clock regression. Do not reset or shorten live expiry on such a row.
            if (previous > ticks && previous - ticks > TimeSpan.FromMinutes(2).Ticks)
                throw new InvalidDataException("Replay state clock is too far ahead.");
            effectiveTicks = Math.Max(previous, ticks);
        }

        using (var sweep = Command(connection, transaction,
            "DELETE FROM dbo.SpamShieldTurnstileClaims WHERE DeploymentId = @deployment AND ExpiresUtcTicks <= @now;"))
        {
            Add(sweep, "@now", DbType.Int64, effectiveTicks);
            sweep.ExecuteNonQuery();
        }
        var status = TurnstileClaimStatus.Claimed;
        if (digest != null)
        {
            using (var exists = Command(connection, transaction,
                "SELECT COUNT_BIG(*) FROM dbo.SpamShieldTurnstileClaims WHERE DeploymentId = @deployment AND TokenDigest = @digest;"))
            {
                Add(exists, "@digest", DbType.Binary, digest, 32);
                long count = RequireCount(exists.ExecuteScalar());
                if (count > 1) return TurnstileClaimStatus.Unavailable;
                if (count == 1) status = TurnstileClaimStatus.AlreadyClaimed;
            }
            if (status == TurnstileClaimStatus.Claimed)
            {
                using (var count = Command(connection, transaction,
                    "SELECT COUNT_BIG(*) FROM dbo.SpamShieldTurnstileClaims WHERE DeploymentId = @deployment;"))
                    if (RequireCount(count.ExecuteScalar()) >= capacity) status = TurnstileClaimStatus.Unavailable;
                if (status == TurnstileClaimStatus.Claimed)
                {
                    using var insert = Command(connection, transaction,
                        "INSERT INTO dbo.SpamShieldTurnstileClaims (DeploymentId, TokenDigest, ExpiresUtcTicks) VALUES (@deployment, @digest, @expiry);");
                    Add(insert, "@digest", DbType.Binary, digest, 32);
                    long expiry = checked(effectiveTicks + ReplayPolicy.Retention.Ticks);
                    if (expiry > DateTimeOffset.MaxValue.UtcDateTime.Ticks) return TurnstileClaimStatus.Unavailable;
                    Add(insert, "@expiry", DbType.Int64, expiry);
                    if (insert.ExecuteNonQuery() != 1) return TurnstileClaimStatus.Unavailable;
                }
            }
        }
        using (var touch = Command(connection, transaction,
            "UPDATE dbo.SpamShieldTurnstileReplayState SET LastUtcTicks = @now WHERE DeploymentId = @deployment;"))
        {
            Add(touch, "@now", DbType.Int64, effectiveTicks);
            if (touch.ExecuteNonQuery() != 1) return TurnstileClaimStatus.Unavailable;
        }
        transaction.Commit();
        return status;
    }

    private static long RequireCount(object? value) => value is long count && count >= 0
        ? count : throw new InvalidDataException("Invalid SQL Server count.");

    private DbCommand Command(DbConnection connection, DbTransaction transaction, string sql)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.CommandTimeout = _commandTimeout;
        Add(command, "@deployment", DbType.AnsiString, _deploymentId, 64);
        return command;
    }

    private static void Add(DbCommand command, string name, DbType type, object value, int? size = null)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.DbType = type;
        parameter.Value = value;
        if (size.HasValue) parameter.Size = size.Value;
        command.Parameters.Add(parameter);
    }

    private static bool StorageError(Exception ex) =>
        ex is DbException or IOException or InvalidDataException or TimeoutException or InvalidOperationException or
            ArgumentException or OverflowException or InvalidCastException;
}
