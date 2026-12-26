using System.Data;
using System.Data.Common;
using SpamShield.Events;

namespace SpamShield.SqlServer;

/// <summary>Bind from trusted host configuration. No credentials belong in these options.</summary>
public sealed class RegistrationReportingOptions
{
    public bool Enabled { get; set; }
    public string ConnectionStringName { get; set; } = "SpamShield";
    public string DeploymentId { get; set; } = "";
    public bool IncludeMaskedContacts { get; set; }
    public int BufferCapacity { get; set; } = 1024;
    public int CommandTimeoutSeconds { get; set; } = 5;
    public int WriteTimeoutSeconds { get; set; } = 5;
    public int ShutdownTimeoutSeconds { get; set; } = 10;
}

public enum ReportingProbeStatus
{
    Disabled, ConnectionUnavailable, ProbeTimedOut, SchemaMissingOrInaccessible,
    InsufficientWriterPermissions, SchemaAndWriterPermissionsAvailable
}

public enum ReportingCaptureStatus { Disabled, Queued, Dropped, InvalidEvent }

public sealed record ReportingCounters(long Written, long Failed, long Dropped, long InvalidEvents);

/// <summary>
/// Host-owned singleton for optional SQL reporting. Create does not open a database or
/// install tables. Capture is best-effort and must never drive enforcement.
/// </summary>
public sealed class SqlServerRegistrationReporting : IAsyncDisposable
{
    private readonly Func<DbConnection>? _connections;
    private readonly BufferedRegistrationEventSink? _buffer;
    private readonly bool _includeMaskedContacts;
    private readonly int _commandTimeout;
    private readonly int _probeTimeout;
    private long _invalidEvents;

    private SqlServerRegistrationReporting() { }

    private SqlServerRegistrationReporting(Func<DbConnection> connections, RegistrationReportingOptions options)
    {
        _connections = connections;
        _includeMaskedContacts = options.IncludeMaskedContacts;
        _commandTimeout = options.CommandTimeoutSeconds;
        _probeTimeout = options.WriteTimeoutSeconds;
        var sink = new SqlServerRegistrationEventSink(connections, options.DeploymentId, _commandTimeout);
        _buffer = new BufferedRegistrationEventSink(sink, options.BufferCapacity,
            TimeSpan.FromSeconds(options.WriteTimeoutSeconds), TimeSpan.FromSeconds(options.ShutdownTimeoutSeconds));
    }

    /// <summary>
    /// Resolve a named connection string once from protected host configuration and use its approved SQL Server
    /// provider factory. Disabled setup does not resolve secrets or create connections. Recreate on config changes.
    /// </summary>
    public static SqlServerRegistrationReporting Create(RegistrationReportingOptions options,
        Func<string, string?> resolveConnectionString, DbProviderFactory providerFactory)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!options.Enabled) return new SqlServerRegistrationReporting();

        ArgumentNullException.ThrowIfNull(resolveConnectionString);
        ArgumentNullException.ThrowIfNull(providerFactory);
        if (string.IsNullOrWhiteSpace(options.ConnectionStringName) || options.ConnectionStringName.Length > 64 ||
            options.ConnectionStringName.Any(c => !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') &&
                !(c >= '0' && c <= '9') && c != '_' && c != '-'))
            throw new ArgumentException("Invalid reporting connection string name.", nameof(options));
        if (options.BufferCapacity < 1 || options.BufferCapacity > 100_000 ||
            options.CommandTimeoutSeconds < 1 || options.CommandTimeoutSeconds > 30 ||
            options.WriteTimeoutSeconds < 1 || options.WriteTimeoutSeconds > 60 ||
            options.ShutdownTimeoutSeconds < 1 || options.ShutdownTimeoutSeconds > 60)
            throw new ArgumentException("Invalid registration reporting limits.", nameof(options));

        string? connectionString;
        try { connectionString = resolveConnectionString(options.ConnectionStringName); }
        catch (Exception) { throw new InvalidOperationException("Unable to resolve registration reporting connection configuration."); }
        if (string.IsNullOrWhiteSpace(connectionString))
            throw new InvalidOperationException("Registration reporting is enabled but its named connection string is missing.");

        string configuredConnectionString = connectionString;
        DbConnection Connect()
        {
            var connection = providerFactory.CreateConnection() ??
                throw new InvalidOperationException("Reporting provider did not create a connection.");
            try
            {
                connection.ConnectionString = configuredConnectionString;
                return connection;
            }
            catch
            {
                connection.Dispose();
                throw;
            }
        }

        return new SqlServerRegistrationReporting(Connect, options);
    }

    public bool Enabled => _buffer != null;

    /// <summary>One stable ID per attempt (or rate-limit batch). The return value concerns reporting only.</summary>
    public ReportingCaptureStatus Capture(Guid attemptId, string trustedScope, DateTimeOffset occurredAt,
        RegistrationOutcome actualOutcome, RegistrationContext? context = null, DetectionResult? detection = null,
        VerificationAdmissionOutcome verificationAdmission = VerificationAdmissionOutcome.NotAttempted,
        string? budgetDimension = null, RegistrationCompletion completion = RegistrationCompletion.Unknown,
        long policyVersion = 0, int representedAttempts = 1)
    {
        if (_buffer == null) return ReportingCaptureStatus.Disabled;

        RegistrationEvent entry;
        try
        {
            entry = new RegistrationEvent(attemptId, trustedScope, occurredAt, actualOutcome, context, detection,
                verificationAdmission, budgetDimension, completion, _includeMaskedContacts, policyVersion, representedAttempts);
        }
        catch (ArgumentException)
        {
            Interlocked.Increment(ref _invalidEvents);
            return ReportingCaptureStatus.InvalidEvent;
        }
        return _buffer.TryEnqueue(entry) ? ReportingCaptureStatus.Queued : ReportingCaptureStatus.Dropped;
    }

    public ReportingCounters GetCounters() => new(_buffer?.Written ?? 0, _buffer?.Failed ?? 0,
        _buffer?.Dropped ?? 0, Interlocked.Read(ref _invalidEvents));

    /// <summary>
    /// Explicit read-only diagnostic for trusted operators. Never use this on the signup path.
    /// Checks required tables, columns and table-level permissions, not successful writes or retention.
    /// Results contain no exception strings, endpoints, connection strings or personal data.
    /// </summary>
    public async Task<ReportingProbeStatus> CheckAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_connections == null) return ReportingProbeStatus.Disabled;

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(_probeTimeout));
        bool connected = false;
        try
        {
            using var connection = _connections();
            if (connection.State != ConnectionState.Closed) return ReportingProbeStatus.ConnectionUnavailable;
            await connection.OpenAsync(timeout.Token).ConfigureAwait(false);
            connected = true;
            using var command = connection.CreateCommand();
            command.CommandTimeout = _commandTimeout;
            // No schema changes, writes, data reads, or dynamic SQL. A writer with no metadata
            // visibility receives the same missing/inaccessible status as an absent table.
            command.CommandText = @"
SELECT CASE WHEN OBJECT_ID(N'dbo.SpamShieldRegistrationEvent', N'U') IS NULL
  OR OBJECT_ID(N'dbo.SpamShieldRegistrationFinding', N'U') IS NULL
  OR OBJECT_ID(N'dbo.SpamShieldRegistrationHourly', N'U') IS NULL
  OR OBJECT_ID(N'dbo.SpamShieldRegistrationReasonHourly', N'U') IS NULL
THEN 0
WHEN HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationEvent', N'OBJECT', N'SELECT') = 1
 AND HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationEvent', N'OBJECT', N'INSERT') = 1
 AND HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationFinding', N'OBJECT', N'SELECT') = 1
 AND HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationFinding', N'OBJECT', N'INSERT') = 1
 AND HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationHourly', N'OBJECT', N'SELECT') = 1
 AND HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationHourly', N'OBJECT', N'INSERT') = 1
 AND HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationHourly', N'OBJECT', N'UPDATE') = 1
 AND HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationReasonHourly', N'OBJECT', N'SELECT') = 1
 AND HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationReasonHourly', N'OBJECT', N'INSERT') = 1
 AND HAS_PERMS_BY_NAME(N'dbo.SpamShieldRegistrationReasonHourly', N'OBJECT', N'UPDATE') = 1
THEN 1 ELSE 2 END;";
            var status = await command.ExecuteScalarAsync(timeout.Token).ConfigureAwait(false);
            timeout.Token.ThrowIfCancellationRequested();
            if (status is int result && result == 2) return ReportingProbeStatus.InsufficientWriterPermissions;
            if (status is not int ready || ready != 1) return ReportingProbeStatus.SchemaMissingOrInaccessible;
            command.CommandText = @"
SELECT TOP (0) DeploymentId, Scope, AttemptId, EventUtc, SchemaVersion, PolicyVersion, Outcome, Mode,
  Recommendation, DetectorDecision, RiskScore, VerificationAdmission, BudgetDimension, Completion,
  MaskedEmail, MaskedPhone, MaskedCell, HasDetail, RepresentedAttempts FROM dbo.SpamShieldRegistrationEvent;
SELECT TOP (0) DeploymentId, Scope, AttemptId, Reason, Score, HardReject FROM dbo.SpamShieldRegistrationFinding;
SELECT TOP (0) DeploymentId, Scope, HourUtc, Outcome, Recommendation, AttemptCount FROM dbo.SpamShieldRegistrationHourly;
SELECT TOP (0) DeploymentId, Scope, HourUtc, Outcome, Reason, AttemptCount FROM dbo.SpamShieldRegistrationReasonHourly;";
            await command.ExecuteNonQueryAsync(timeout.Token).ConfigureAwait(false);
            timeout.Token.ThrowIfCancellationRequested();
            return ReportingProbeStatus.SchemaAndWriterPermissionsAvailable;
        }
        catch (Exception)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (timeout.IsCancellationRequested) return ReportingProbeStatus.ProbeTimedOut;
            return connected ? ReportingProbeStatus.SchemaMissingOrInaccessible : ReportingProbeStatus.ConnectionUnavailable;
        }
    }

    public ValueTask DisposeAsync() => _buffer?.DisposeAsync() ?? default;
}
