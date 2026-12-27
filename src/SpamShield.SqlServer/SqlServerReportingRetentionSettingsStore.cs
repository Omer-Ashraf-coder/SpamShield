using System.Data;
using System.Data.Common;
using SpamShield.Events;

namespace SpamShield.SqlServer;

/// <summary>One trusted deployment, separate retention-admin connection. No deletion permissions needed.</summary>
public sealed class SqlServerReportingRetentionSettingsStore : IReportingRetentionSettingsStore
{
    private readonly Func<DbConnection> _connect;
    private readonly int _timeout;
    public string DeploymentId { get; }

    public SqlServerReportingRetentionSettingsStore(Func<DbConnection> connect, string deploymentId, int commandTimeoutSeconds = 5)
    {
        ReportingRetentionSettings.ValidateDeployment(deploymentId);
        if (commandTimeoutSeconds < 1 || commandTimeoutSeconds > 30)
            throw new ArgumentOutOfRangeException(nameof(commandTimeoutSeconds));
        _connect = connect ?? throw new ArgumentNullException(nameof(connect));
        DeploymentId = deploymentId;
        _timeout = commandTimeoutSeconds;
    }

    public async Task<ReportingRetentionSettings> ReadAsync(CancellationToken cancellationToken = default) =>
        await ExecuteAsync(false, 0, 0, false, "", cancellationToken).ConfigureAwait(false)
        ?? throw new InvalidOperationException("Managed retention has not been provisioned.");

    public Task<ReportingRetentionSettings?> TrySaveAsync(long expectedVersion, int detailDays, bool confirmShortening,
        string actor, CancellationToken cancellationToken = default)
    {
        ReportingRetentionSettings.ValidateDetailDays(detailDays);
        ReportingRetentionSettings.ValidateActor(actor);
        if (expectedVersion < 1) throw new ArgumentOutOfRangeException(nameof(expectedVersion));
        return ExecuteAsync(true, expectedVersion, detailDays, confirmShortening, actor, cancellationToken);
    }

    private async Task<ReportingRetentionSettings?> ExecuteAsync(bool save, long version, int days, bool confirmed,
        string actor, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(_timeout));
        using var connection = _connect() ?? throw new InvalidOperationException("Missing retention settings connection.");
        if (connection.State != ConnectionState.Closed) throw new InvalidOperationException("Use fresh closed connections.");
        await connection.OpenAsync(deadline.Token).ConfigureAwait(false);
        using var command = connection.CreateCommand();
        command.CommandTimeout = _timeout;
        if (save)
        {
            command.CommandText = "dbo.SpamShieldSaveReportingRetention";
            command.CommandType = CommandType.StoredProcedure;
            Add("@ExpectedRevision", DbType.Int64, version);
            Add("@DetailRetentionDays", DbType.Int32, days);
            Add("@ConfirmShortening", DbType.Boolean, confirmed);
            Add("@Actor", DbType.String, actor, 128);
        }
        else command.CommandText = @"SELECT Revision, DetailRetentionDays, AnalyticsRetentionMonths, SavedUtc, SavedBy
FROM dbo.SpamShieldReportingRetentionSetting WHERE DeploymentId=@DeploymentId;";
        Add("@DeploymentId", DbType.AnsiString, DeploymentId, 64);
        using var rows = await command.ExecuteReaderAsync(deadline.Token).ConfigureAwait(false);
        if (!await rows.ReadAsync(deadline.Token).ConfigureAwait(false)) return null;
        var settings = new ReportingRetentionSettings(DeploymentId, rows.GetInt64(0), rows.GetInt32(1), rows.GetInt32(2),
            new DateTimeOffset(DateTime.SpecifyKind(rows.GetDateTime(3), DateTimeKind.Utc)), rows.GetString(4));
        deadline.Token.ThrowIfCancellationRequested();
        return settings;

        void Add(string name, DbType type, object value, int size = 0)
        {
            var parameter = command.CreateParameter();
            parameter.ParameterName = name;
            parameter.DbType = type;
            if (size > 0) parameter.Size = size;
            parameter.Value = value;
            command.Parameters.Add(parameter);
        }
    }
}
