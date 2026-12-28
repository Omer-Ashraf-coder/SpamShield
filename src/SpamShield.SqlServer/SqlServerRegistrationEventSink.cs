using System.Data;
using System.Data.Common;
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
        using var connection = _connections() ?? throw new InvalidOperationException("Missing reporting connection.");
        if (connection.State != ConnectionState.Closed) throw new InvalidOperationException("Use fresh closed connections.");
        await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using var tx = await connection.BeginTransactionAsync(IsolationLevel.ReadCommitted, cancellationToken).ConfigureAwait(false);
        foreach (var entry in batch)
            await RecordInTransactionAsync(connection, tx, entry, cancellationToken).ConfigureAwait(false);
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task RecordInTransactionAsync(DbConnection connection, DbTransaction tx, RegistrationEvent entry,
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
            if (added == 0) return;
        }
        using (var hourly = Command(connection, tx, entry, @"
UPDATE dbo.SpamShieldRegistrationHourly WITH (UPDLOCK,HOLDLOCK) SET AttemptCount=AttemptCount+@count
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc=@hour AND Outcome=@outcome AND Recommendation=@recommendation;
IF @@ROWCOUNT=0
    INSERT dbo.SpamShieldRegistrationHourly (DeploymentId,Scope,HourUtc,Outcome,Recommendation,AttemptCount)
    VALUES (@deployment,@scope,@hour,@outcome,@recommendation,@count);"))
        {
            Add(hourly, "@recommendation", DbType.AnsiString, entry.Recommendation?.ToString() ?? "None", 16);
            await hourly.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
        foreach (var finding in entry.Findings.OrderBy(f => f.Code))
        {
            using var reason = Command(connection, tx, entry, @"
INSERT dbo.SpamShieldRegistrationFinding (DeploymentId,Scope,AttemptId,Reason,Score,HardReject)
    VALUES (@deployment,@scope,@attempt,@reason,@score,@hard);
UPDATE dbo.SpamShieldRegistrationReasonHourly WITH (UPDLOCK,HOLDLOCK) SET AttemptCount=AttemptCount+@count
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc=@hour AND Outcome=@outcome AND Reason=@reason;
IF @@ROWCOUNT=0
    INSERT dbo.SpamShieldRegistrationReasonHourly (DeploymentId,Scope,HourUtc,Outcome,Reason,AttemptCount)
    VALUES (@deployment,@scope,@hour,@outcome,@reason,@count);" );
            Add(reason, "@reason", DbType.AnsiString, finding.Code.ToString(), 64);
            Add(reason, "@score", DbType.Int32, finding.Score);
            Add(reason, "@hard", DbType.Boolean, finding.HardReject);
            await reason.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private DbCommand Command(DbConnection connection, DbTransaction tx, RegistrationEvent entry, string sql)
    {
        var command = connection.CreateCommand();
        command.Transaction = tx;
        command.CommandTimeout = _timeout;
        command.CommandText = sql;
        Add(command, "@deployment", DbType.AnsiString, _deployment, 64);
        Add(command, "@scope", DbType.String, entry.Scope, 128);
        Add(command, "@attempt", DbType.Guid, entry.AttemptId);
        Add(command, "@outcome", DbType.AnsiString, entry.Outcome.ToString(), 24);
        Add(command, "@hour", DbType.DateTime2, entry.Hour.UtcDateTime);
        Add(command, "@count", DbType.Int64, (long)entry.RepresentedAttempts);
        return command;
    }

    private static void Add(DbCommand command, string name, DbType type, object? value, int? size = null) =>
        SqlServerAtomicSnapshotStore.AddParameter(command, name, type, value ?? DBNull.Value, size);
}
