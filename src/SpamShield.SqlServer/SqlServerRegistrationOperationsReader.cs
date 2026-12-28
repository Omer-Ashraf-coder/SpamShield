using System.Data;
using System.Data.Common;
using SpamShield.Events;

namespace SpamShield.SqlServer;

/// <summary>
/// Explicit operator-only read. Use a reporting-reader identity for scoped activity and deployment retention.
/// Optional storage metrics need a separately approved database-wide diagnostic identity.
/// Never use request-supplied deployment/scope or call from registration enforcement.
/// </summary>
public sealed class SqlServerRegistrationOperationsReader
{
    private readonly SqlServerRegistrationReporting _reporting;
    private readonly Func<DbConnection> _reader;
    private readonly Func<DbConnection>? _storageReader;
    private readonly string _deployment, _scope;
    private readonly int _detailDays, _analyticsMonths, _alertThreshold, _timeout;
    private readonly bool _useSavedRetentionSettings;

    public SqlServerRegistrationOperationsReader(SqlServerRegistrationReporting reporting,
        Func<DbConnection> reader, string deploymentId, string trustedScope,
        int detailDays = 30, int analyticsMonths = 0, int alertThreshold = 100,
        int commandTimeoutSeconds = 5, Func<DbConnection>? storageReader = null, bool useSavedRetentionSettings = false)
    {
        _reporting = reporting ?? throw new ArgumentNullException(nameof(reporting));
        _reader = reader ?? throw new ArgumentNullException(nameof(reader));
        if (string.IsNullOrEmpty(deploymentId) || deploymentId.Length > 64 || deploymentId.Any(c =>
            !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' && c != '_'))
            throw new ArgumentException("Invalid deployment ID.", nameof(deploymentId));
        if (reporting.Enabled && !string.Equals(reporting.DeploymentId, deploymentId, StringComparison.Ordinal))
            throw new ArgumentException("Reporting deployment mismatch.", nameof(deploymentId));
        RegistrationEvent.ValidateScope(trustedScope);
        _ = new ReportingRetentionStatus(detailDays, analyticsMonths, false, false, false);
        if (commandTimeoutSeconds < 1 || commandTimeoutSeconds > 30 || alertThreshold < 1 || alertThreshold > 1_000_000)
            throw new ArgumentOutOfRangeException(nameof(commandTimeoutSeconds));
        _deployment = deploymentId; _scope = trustedScope; _detailDays = detailDays; _analyticsMonths = analyticsMonths;
        _alertThreshold = alertThreshold; _timeout = commandTimeoutSeconds; _storageReader = storageReader;
        _useSavedRetentionSettings = useSavedRetentionSettings;
    }

    public async Task<RegistrationOperationsSnapshot> ReadAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var now = DateTimeOffset.UtcNow;
        var health = await _reporting.CheckAsync(cancellationToken).ConfigureAwait(false);
        var attempts = _reporting.GetAttemptCounters();
        var counters = _reporting.GetCounters();
        ReportingDeliveryStatus? delivery = _reporting.Enabled
            ? new ReportingDeliveryStatus(attempts.Written, attempts.Failed, attempts.Dropped, counters.InvalidEvents, attempts.PendingRateLimited)
            : null;

        var until = RegistrationReportQuery.Hour(now);
        var activity = await ReadSection(_reader, async (connection, ct) =>
        {
            using var command = Command(connection, @"
SELECT HourUtc, Outcome, SUM(AttemptCount)
FROM dbo.SpamShieldRegistrationHourly
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc>=@from AND HourUtc<@until
GROUP BY HourUtc, Outcome;
SELECT COALESCE(SUM(AttemptCount), CONVERT(bigint, 0))
FROM dbo.SpamShieldRegistrationReasonHourly
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc>=@from AND HourUtc<DATEADD(hour,1,@until)
AND Reason='HistoryCapacityReached';");
            Add(command, "@deployment", DbType.AnsiString, _deployment, 64);
            Add(command, "@scope", DbType.String, _scope, 128);
            Add(command, "@from", DbType.DateTime2, until.AddHours(-24).UtcDateTime);
            Add(command, "@until", DbType.DateTime2, until.UtcDateTime);
            using var rows = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
            var hours = new List<RegistrationReportHour>();
            while (await rows.ReadAsync(ct).ConfigureAwait(false))
            {
                string raw = rows.GetString(1);
                if (!Enum.TryParse<RegistrationOutcome>(raw, false, out var outcome) || outcome.ToString() != raw ||
                    !Enum.IsDefined(typeof(RegistrationOutcome), outcome) || hours.Count >= 24 * 6)
                    throw new InvalidOperationException("Unexpected hourly rollup.");
                hours.Add(new RegistrationReportHour(new DateTimeOffset(DateTime.SpecifyKind(rows.GetDateTime(0), DateTimeKind.Utc)),
                    outcome, rows.GetInt64(2)));
            }
            if (!await rows.NextResultAsync(ct).ConfigureAwait(false) || !await rows.ReadAsync(ct).ConfigureAwait(false))
                throw new InvalidOperationException("Missing velocity capacity count.");
            return new RegistrationOperationsActivity(until, hours, _alertThreshold, rows.GetInt64(0));
        }, cancellationToken).ConfigureAwait(false);

        var retention = await ReadSection(_reader, async (connection, ct) =>
        {
            // Same database clock, cutoffs and deployment filters as the explicit maintenance procedure.
            using var command = Command(connection, (_useSavedRetentionSettings ? @"
SELECT @days=DetailRetentionDays, @months=AnalyticsRetentionMonths
FROM dbo.SpamShieldReportingRetentionSetting WHERE DeploymentId=@deployment;
IF @@ROWCOUNT<>1 THROW 50028, 'Managed retention has not been provisioned.', 1;
" : "") + @"
DECLARE @now datetime2(7)=SYSUTCDATETIME();
DECLARE @detail datetime2(7)=DATEADD(day,-@days,@now);
DECLARE @analytics datetime2(7)=CASE WHEN @months=0 THEN NULL ELSE DATEADD(month,-@months,@now) END;
IF @analytics>@detail THROW 50026, 'Analytics retention must cover details.', 1;
SELECT
CAST(CASE WHEN EXISTS(SELECT 1 FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId=@deployment AND EventUtc<@detail) THEN 1 ELSE 0 END AS bit),
CAST(CASE WHEN EXISTS(SELECT 1 FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId=@deployment AND HourUtc<@analytics) THEN 1 ELSE 0 END AS bit),
CAST(CASE WHEN EXISTS(SELECT 1 FROM dbo.SpamShieldRegistrationReasonHourly WHERE DeploymentId=@deployment AND HourUtc<@analytics) THEN 1 ELSE 0 END AS bit),
@days, @months;");
            Add(command, "@deployment", DbType.AnsiString, _deployment, 64);
            Add(command, "@days", DbType.Int32, _detailDays);
            Add(command, "@months", DbType.Int32, _analyticsMonths);
            using var rows = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (!await rows.ReadAsync(ct).ConfigureAwait(false)) throw new InvalidOperationException("Missing retention result.");
            return new ReportingRetentionStatus(rows.GetInt32(3), rows.GetInt32(4), rows.GetBoolean(0), rows.GetBoolean(1), rows.GetBoolean(2));
        }, cancellationToken).ConfigureAwait(false);

        // Optional upgrade: older installations retain their backlog information
        // but cannot claim a successful cleanup until the maintenance script is reapplied.
        var cleanup = await ReadSection(_reader, async (connection, ct) =>
        {
            using var command = Command(connection, @"
SELECT m.LastSuccessfulUtc, CAST(CASE WHEN m.LastSuccessfulUtc IS NOT NULL AND
 ((@managed=1 AND s.Revision=m.SettingsRevision AND s.DetailRetentionDays=m.DetailRetentionDays
     AND s.AnalyticsRetentionMonths=m.AnalyticsRetentionMonths)
  OR (@managed=0 AND s.Revision IS NULL AND m.SettingsRevision IS NULL
     AND m.DetailRetentionDays=@days AND m.AnalyticsRetentionMonths=@months))
 THEN 1 ELSE 0 END AS bit)
FROM (VALUES (1)) AS anchor(i)
LEFT JOIN dbo.SpamShieldReportingCleanupStatus m ON m.DeploymentId=@deployment
LEFT JOIN dbo.SpamShieldReportingRetentionSetting s ON s.DeploymentId=@deployment;");
            Add(command, "@deployment", DbType.AnsiString, _deployment, 64);
            Add(command, "@managed", DbType.Boolean, _useSavedRetentionSettings);
            Add(command, "@days", DbType.Int32, _detailDays);
            Add(command, "@months", DbType.Int32, _analyticsMonths);
            using var rows = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (!await rows.ReadAsync(ct).ConfigureAwait(false))
                throw new InvalidOperationException("Missing cleanup status result.");
            DateTimeOffset? last = rows.IsDBNull(0) ? null :
                new DateTimeOffset(DateTime.SpecifyKind(rows.GetDateTime(0), DateTimeKind.Utc));
            return new ReportingCleanupStatus(last, rows.GetBoolean(1));
        }, cancellationToken).ConfigureAwait(false);

        var storage = _storageReader == null ? null : await ReadSection(_storageReader, async (connection, ct) =>
        {
            // Restricted to the four reporting tables; this is not a per-school or per-deployment measurement.
            using var command = Command(connection, @"
SELECT OBJECT_NAME(object_id),
 SUM(CASE WHEN index_id IN (0,1) THEN row_count ELSE 0 END),
 CAST(SUM(used_page_count)*8.0/1024 AS decimal(19,2)),
 CAST(SUM(reserved_page_count)*8.0/1024 AS decimal(19,2))
FROM sys.dm_db_partition_stats
WHERE object_id IN (OBJECT_ID(N'dbo.SpamShieldRegistrationEvent',N'U'),
 OBJECT_ID(N'dbo.SpamShieldRegistrationFinding',N'U'),OBJECT_ID(N'dbo.SpamShieldRegistrationHourly',N'U'),
 OBJECT_ID(N'dbo.SpamShieldRegistrationReasonHourly',N'U'))
GROUP BY object_id ORDER BY OBJECT_NAME(object_id);");
            using var rows = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
            var result = new List<ReportingTableUsage>(4);
            while (await rows.ReadAsync(ct).ConfigureAwait(false))
                result.Add(new ReportingTableUsage(rows.GetString(0), rows.GetInt64(1), rows.GetDecimal(2), rows.GetDecimal(3)));
            if (result.Count != 4) throw new InvalidOperationException("Incomplete reporting storage metadata.");
            return result;
        }, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return new RegistrationOperationsSnapshot(now, health switch
        {
            ReportingProbeStatus.Disabled => ReportingConnectionHealth.Disabled,
            ReportingProbeStatus.SchemaAndWriterPermissionsAvailable => ReportingConnectionHealth.Ready,
            ReportingProbeStatus.ConnectionUnavailable => ReportingConnectionHealth.ConnectionUnavailable,
            ReportingProbeStatus.ProbeTimedOut => ReportingConnectionHealth.TimedOut,
            ReportingProbeStatus.SchemaMissingOrInaccessible => ReportingConnectionHealth.SchemaUnavailable,
            ReportingProbeStatus.InsufficientWriterPermissions => ReportingConnectionHealth.InsufficientPermissions,
            _ => ReportingConnectionHealth.Unknown
        }, delivery, activity, retention, storage, _storageReader != null, null, null, cleanup);
    }

    private async Task<T?> ReadSection<T>(Func<DbConnection> connect, Func<DbConnection, CancellationToken, Task<T>> read,
        CancellationToken cancellationToken) where T : class
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(_timeout));
        try
        {
            using var connection = connect() ?? throw new InvalidOperationException("Missing diagnostic connection.");
            if (connection.State != ConnectionState.Closed) throw new InvalidOperationException("Use fresh closed connections.");
            await connection.OpenAsync(deadline.Token).ConfigureAwait(false);
            T data = await read(connection, deadline.Token).ConfigureAwait(false);
            deadline.Token.ThrowIfCancellationRequested();
            return data;
        }
        catch (Exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return null; // no SQL errors, secrets, contacts or invented zeroes in an operator snapshot
        }
    }

    private DbCommand Command(DbConnection connection, string sql)
    {
        var command = connection.CreateCommand();
        command.CommandTimeout = _timeout;
        command.CommandText = sql;
        return command;
    }

    private static void Add(DbCommand command, string name, DbType type, object value, int size = 0)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name; parameter.DbType = type;
        if (size > 0) parameter.Size = size;
        parameter.Value = value;
        command.Parameters.Add(parameter);
    }
}
