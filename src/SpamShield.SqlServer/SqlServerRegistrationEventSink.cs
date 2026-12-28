using System.Data;
using System.Data.Common;
using System.Data.SqlTypes;
using SpamShield.Events;

namespace SpamShield.SqlServer;

/// <summary>Separate reporting store. Never use record success/failure as an admission decision.</summary>
public sealed class SqlServerRegistrationEventSink : IRegistrationEventBatchSink
{
    private readonly Func<DbConnection> _connections;
    private readonly string _deployment;
    private readonly int _timeout;

    public SqlServerRegistrationEventSink(Func<DbConnection> connectionFactory, string deploymentId, int commandTimeoutSeconds = 5)
    {
        _connections = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
        if (string.IsNullOrEmpty(deploymentId) || deploymentId.Length > 64 || deploymentId.Any(c =>
            !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' && c != '_'))
            throw new ArgumentException("Invalid reporting deployment ID.", nameof(deploymentId));
        if (commandTimeoutSeconds < 1 || commandTimeoutSeconds > 30) throw new ArgumentOutOfRangeException(nameof(commandTimeoutSeconds));
        _deployment = deploymentId;
        _timeout = commandTimeoutSeconds;
    }

    public async Task RecordAsync(RegistrationEvent entry, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await RecordBatchAsync(new[] { entry }, cancellationToken).ConfigureAwait(false);
    }

    public async Task RecordBatchAsync(IReadOnlyList<RegistrationEvent> entries, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(entries);
        if (entries.Count < 1 || entries.Count > 64) throw new ArgumentOutOfRangeException(nameof(entries));
        var batch = new RegistrationEvent[entries.Count];
        for (int i = 0; i < batch.Length; i++)
            batch[i] = entries[i] ?? throw new ArgumentException("Missing registration event.", nameof(entries));
        // Preserve first-occurrence semantics for duplicate IDs (LINQ ordering is stable).
        // SQL Server uniqueidentifier uses a different comparison from Guid.CompareTo.
        batch = batch.OrderBy(e => e.Scope, StringComparer.Ordinal)
            .ThenBy(e => new SqlGuid(e.AttemptId)).ToArray();

        if (!await TryRecordBatchAsync(batch, retryDeadlock: true, cancellationToken).ConfigureAwait(false))
        {
            // The previous transaction was a confirmed SQL deadlock victim, and has been
            // disposed. Reuse exactly the same immutable receipts on a fresh connection.
            await Task.Delay(Random.Shared.Next(15, 51), cancellationToken).ConfigureAwait(false);
            await TryRecordBatchAsync(batch, retryDeadlock: false, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<bool> TryRecordBatchAsync(RegistrationEvent[] batch, bool retryDeadlock,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var connection = _connections() ?? throw new InvalidOperationException("Missing reporting connection.");
        if (connection.State != ConnectionState.Closed) throw new InvalidOperationException("Use fresh closed connections.");
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.ReadCommitted, cancellationToken).ConfigureAwait(false);
        try
        {
            // Take receipt locks first, then finding locks, then each set of shared
            // counters in one deterministic key order. Never interleave rollup locks
            // with the next receipt. Only newly inserted receipts contribute counters.
            var added = new List<RegistrationEvent>(batch.Length);
            foreach (var entry in batch)
                if (await InsertReceiptAsync(connection, tx, entry, cancellationToken).ConfigureAwait(false))
                    added.Add(entry);
            foreach (var entry in added)
                await InsertFindingsAsync(connection, tx, entry, cancellationToken).ConfigureAwait(false);

            foreach (var group in added.GroupBy(e => (e.Scope, e.Hour, Outcome: e.Outcome.ToString(),
                         Recommendation: e.Recommendation?.ToString() ?? "None"))
                     .OrderBy(g => g.Key.Scope, StringComparer.Ordinal).ThenBy(g => g.Key.Hour)
                     .ThenBy(g => g.Key.Outcome, StringComparer.Ordinal).ThenBy(g => g.Key.Recommendation, StringComparer.Ordinal))
            {
                using var hourly = RollupCommand(connection, tx, group.Key.Scope, group.Key.Hour, group.Key.Outcome,
                    group.Sum(e => (long)e.RepresentedAttempts), @"
UPDATE dbo.SpamShieldRegistrationHourly WITH (UPDLOCK,HOLDLOCK) SET AttemptCount=AttemptCount+@count
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc=@hour AND Outcome=@outcome AND Recommendation=@recommendation;
IF @@ROWCOUNT=0
    INSERT dbo.SpamShieldRegistrationHourly (DeploymentId,Scope,HourUtc,Outcome,Recommendation,AttemptCount)
    VALUES (@deployment,@scope,@hour,@outcome,@recommendation,@count);");
                Add(hourly, "@recommendation", DbType.AnsiString, group.Key.Recommendation, 16);
                await hourly.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }

            foreach (var group in added.SelectMany(e => e.Findings.Select(f => (Entry: e, Reason: f.Code.ToString())))
                     .GroupBy(x => (x.Entry.Scope, x.Entry.Hour, Outcome: x.Entry.Outcome.ToString(), x.Reason))
                     .OrderBy(g => g.Key.Scope, StringComparer.Ordinal).ThenBy(g => g.Key.Hour)
                     .ThenBy(g => g.Key.Outcome, StringComparer.Ordinal).ThenBy(g => g.Key.Reason, StringComparer.Ordinal))
            {
                using var reason = RollupCommand(connection, tx, group.Key.Scope, group.Key.Hour, group.Key.Outcome,
                    group.Sum(x => (long)x.Entry.RepresentedAttempts), @"
UPDATE dbo.SpamShieldRegistrationReasonHourly WITH (UPDLOCK,HOLDLOCK) SET AttemptCount=AttemptCount+@count
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc=@hour AND Outcome=@outcome AND Reason=@reason;
IF @@ROWCOUNT=0
    INSERT dbo.SpamShieldRegistrationReasonHourly (DeploymentId,Scope,HourUtc,Outcome,Reason,AttemptCount)
    VALUES (@deployment,@scope,@hour,@outcome,@reason,@count);");
                Add(reason, "@reason", DbType.AnsiString, group.Key.Reason, 64);
                await reason.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (DbException ex) when (retryDeadlock && !cancellationToken.IsCancellationRequested && IsSqlServerDeadlock(ex))
        {
            // SQL Server error 1205 explicitly rolls back the victim transaction.
            // Other errors (including timeouts/disconnects) are not proof of rollback.
            return false;
        }

        // Commit is deliberately outside the retry filter: an uncertain commit must
        // be reported as failure, not automatically replayed.
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    internal static bool IsSqlServerDeadlock(DbException exception)
    {
        // The adapter has no compile-time dependency on either SQL client. Do not
        // infer a deadlock from an HRESULT or localized message from another provider.
        var type = exception.GetType();
        return (type.FullName == "Microsoft.Data.SqlClient.SqlException" ||
                type.FullName == "System.Data.SqlClient.SqlException") &&
            type.GetProperty("Number")?.GetValue(exception) is int number && number == 1205;
    }

    private async Task<bool> InsertReceiptAsync(DbConnection connection, DbTransaction tx, RegistrationEvent entry,
        CancellationToken cancellationToken)
    {
        using (var insert = Command(connection, tx, entry, @"
-- Keep receipts for at least this acceptance window to avoid counting old retries after retention.
IF @time < DATEADD(day,-30,SYSUTCDATETIME()) OR @time > DATEADD(minute,5,SYSUTCDATETIME())
    THROW 50011, 'Registration event outside reporting time window', 1;
IF EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationEvent WITH (UPDLOCK,HOLDLOCK)
    WHERE DeploymentId=@deployment AND Scope=@scope AND AttemptId=@attempt)
    SELECT CAST(0 AS int);
ELSE
BEGIN
    -- The keyed serializable read above may have waited for retention to delete an
    -- expired receipt. Recheck database time while the key/range is protected.
    -- Without this, a retry crossing the cutoff could recreate a deleted receipt.
    IF @time < DATEADD(day,-30,SYSUTCDATETIME()) OR @time > DATEADD(minute,5,SYSUTCDATETIME())
        THROW 50011, 'Registration event outside reporting time window', 1;
    INSERT INTO dbo.SpamShieldRegistrationEvent
        (DeploymentId, Scope, AttemptId, EventUtc, SchemaVersion, PolicyVersion, Outcome, Mode, Recommendation,
         DetectorDecision, RiskScore, VerificationAdmission, BudgetDimension, Completion, MaskedEmail, MaskedPhone, MaskedCell, HasDetail, RepresentedAttempts)
    VALUES (@deployment,@scope,@attempt,@time,@version,@policy,@outcome,@mode,@recommendation,@decision,@risk,
        @verification,@dimension,@completion,@email,@phone,@cell,@detail,@count);
    SELECT CAST(1 AS int);
END;"))
        {
            Add(insert, "@time", DbType.DateTime2, entry.Time.UtcDateTime);
            Add(insert, "@version", DbType.Int32, RegistrationEvent.SchemaVersion);
            Add(insert, "@policy", DbType.Int64, entry.PolicyVersion);
            Add(insert, "@mode", DbType.AnsiString, entry.Mode?.ToString(), 16);
            Add(insert, "@recommendation", DbType.AnsiString, entry.Recommendation?.ToString(), 16);
            Add(insert, "@decision", DbType.AnsiString, entry.DetectorDecision?.ToString(), 16);
            Add(insert, "@risk", DbType.Int32, entry.RiskScore);
            Add(insert, "@verification", DbType.AnsiString, entry.VerificationAdmission.ToString(), 16);
            Add(insert, "@dimension", DbType.AnsiString, entry.BudgetDimension, 64);
            Add(insert, "@completion", DbType.AnsiString, entry.Completion.ToString(), 16);
            Add(insert, "@email", DbType.String, entry.MaskedEmail, 320);
            Add(insert, "@phone", DbType.String, entry.MaskedPhone, 40);
            Add(insert, "@cell", DbType.String, entry.MaskedCell, 40);
            Add(insert, "@detail", DbType.Boolean, entry.HasDetail);
            object? status = await insert.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            if (status is not int added || (added != 0 && added != 1)) throw new InvalidDataException("Unexpected reporting insert status.");
            return added == 1;
        }
    }

    private async Task InsertFindingsAsync(DbConnection connection, DbTransaction tx, RegistrationEvent entry,
        CancellationToken cancellationToken)
    {
        foreach (var finding in entry.Findings.OrderBy(f => f.Code.ToString(), StringComparer.Ordinal))
        {
            using var reason = Command(connection, tx, entry, @"
INSERT dbo.SpamShieldRegistrationFinding (DeploymentId,Scope,AttemptId,Reason,Score,HardReject)
    VALUES (@deployment,@scope,@attempt,@reason,@score,@hard);");
            Add(reason, "@reason", DbType.AnsiString, finding.Code.ToString(), 64);
            Add(reason, "@score", DbType.Int32, finding.Score);
            Add(reason, "@hard", DbType.Boolean, finding.HardReject);
            await reason.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private DbCommand Command(DbConnection connection, DbTransaction tx, RegistrationEvent entry, string sql)
    {
        var command = RollupCommand(connection, tx, entry.Scope, entry.Hour, entry.Outcome.ToString(),
            entry.RepresentedAttempts, sql);
        Add(command, "@attempt", DbType.Guid, entry.AttemptId);
        return command;
    }

    private DbCommand RollupCommand(DbConnection connection, DbTransaction tx, string scope, DateTimeOffset hour,
        string outcome, long count, string sql)
    {
        var command = connection.CreateCommand();
        command.Transaction = tx;
        command.CommandTimeout = _timeout;
        command.CommandText = sql;
        Add(command, "@deployment", DbType.AnsiString, _deployment, 64);
        Add(command, "@scope", DbType.String, scope, 128);
        Add(command, "@outcome", DbType.AnsiString, outcome, 24);
        Add(command, "@hour", DbType.DateTime2, hour.UtcDateTime);
        Add(command, "@count", DbType.Int64, count);
        return command;
    }

    private static void Add(DbCommand command, string name, DbType type, object? value, int? size = null) =>
        SqlServerAtomicSnapshotStore.AddParameter(command, name, type, value ?? DBNull.Value, size);
}
