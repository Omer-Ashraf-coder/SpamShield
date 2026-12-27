using System.Data;
using System.Data.Common;
using SpamShield.Events;
using SpamShield.Policies;

namespace SpamShield.SqlServer;

/// <summary>Append-only policy revisions bound to one trusted deployment and scope.
/// Use separate policy-reader/admin credentials; never grant policy writes to the registration reporting writer.</summary>
public sealed class SqlServerDetectorPolicyStore : IDetectorPolicyStore
{
    private readonly Func<DbConnection> _connections;
    private readonly string _deployment;
    private readonly int _timeout;

    public SqlServerDetectorPolicyStore(Func<DbConnection> connectionFactory, string deploymentId,
        string trustedScope, int commandTimeoutSeconds = 5)
    {
        _connections = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
        if (string.IsNullOrEmpty(deploymentId) || deploymentId.Length > 64 || deploymentId.Any(c =>
            !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' && c != '_'))
            throw new ArgumentException("Invalid policy deployment ID.", nameof(deploymentId));
        RegistrationEvent.ValidateScope(trustedScope);
        if (commandTimeoutSeconds < 1 || commandTimeoutSeconds > 30) throw new ArgumentOutOfRangeException(nameof(commandTimeoutSeconds));
        _deployment = deploymentId; Scope = trustedScope; _timeout = commandTimeoutSeconds;
    }

    public string Scope { get; }
    public string BindingKey => _deployment + ":" + Scope;

    private const string Columns = "Version,Payload,Actor,CreatedUtc,RestoredFrom";
    private const string Filter = " WHERE DeploymentId=@deployment AND Scope=@scope";

    public async Task<DetectorPolicyRevision> ReadCurrentAsync(CancellationToken cancellationToken = default)
    {
        using var deadline = Deadline(cancellationToken);
        using var connection = await OpenAsync(deadline.Token).ConfigureAwait(false);
        return await CurrentAsync(connection, null, deadline.Token).ConfigureAwait(false);
    }

    public async Task<DetectorPolicyRevision?> ReadVersionAsync(long version, CancellationToken cancellationToken = default)
    {
        if (version == 0) return DetectorPolicyRevision.BuiltIn(Scope);
        if (version < 0 || version > DetectorPolicyRevision.MaxVersion) return null;
        using var deadline = Deadline(cancellationToken);
        using var connection = await OpenAsync(deadline.Token).ConfigureAwait(false);
        return await VersionAsync(connection, null, version, deadline.Token).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<DetectorPolicyRevision>> ReadHistoryAsync(CancellationToken cancellationToken = default)
    {
        using var deadline = Deadline(cancellationToken);
        using var connection = await OpenAsync(deadline.Token).ConfigureAwait(false);
        using var command = Command(connection, null, "SELECT TOP (25) " + Columns +
            " FROM dbo.SpamShieldDetectorPolicy" + Filter + " ORDER BY Version DESC;");
        using var reader = await command.ExecuteReaderAsync(deadline.Token).ConfigureAwait(false);
        var revisions = new List<DetectorPolicyRevision>();
        while (await reader.ReadAsync(deadline.Token).ConfigureAwait(false)) revisions.Add(ReadRevision(reader));
        if (revisions.Count < 25) revisions.Add(DetectorPolicyRevision.BuiltIn(Scope));
        return revisions.AsReadOnly();
    }

    public async Task<DetectorPolicyRevision> PublishAsync(long expectedVersion, DetectorPolicy policy, string actor,
        long? restoreVersion = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(policy);
        DetectorPolicyRevision.ValidateActor(actor);
        using var deadline = Deadline(cancellationToken);
        var ct = deadline.Token;
        using var connection = await OpenAsync(ct).ConfigureAwait(false);
        using var transaction = await connection.BeginTransactionAsync(IsolationLevel.Serializable, ct).ConfigureAwait(false);
        var current = await CurrentAsync(connection, transaction, ct).ConfigureAwait(false);
        if (current.Version != expectedVersion) throw new PolicyConflictException();
        if (current.Version >= DetectorPolicyRevision.MaxVersion) throw new InvalidOperationException("Policy revision limit reached.");
        if (restoreVersion.HasValue)
        {
            var restored = restoreVersion == 0 ? DetectorPolicyRevision.BuiltIn(Scope) :
                await VersionAsync(connection, transaction, restoreVersion.Value, ct).ConfigureAwait(false);
            if (restored == null || restored.Policy.Encode() != policy.Encode())
                throw new ArgumentException("Invalid rollback target.");
        }
        var next = new DetectorPolicyRevision(Scope, current.Version + 1, policy, actor, DateTimeOffset.UtcNow, restoreVersion);
        using var insert = Command(connection, transaction, @"
INSERT dbo.SpamShieldDetectorPolicy (DeploymentId,Scope,Version,Payload,Actor,CreatedUtc,RestoredFrom)
VALUES (@deployment,@scope,@version,@payload,@actor,@created,@restored);");
        Add(insert, "@version", DbType.Int64, next.Version);
        Add(insert, "@payload", DbType.AnsiString, next.Policy.Encode(), 2048);
        Add(insert, "@actor", DbType.String, next.Actor, 128);
        Add(insert, "@created", DbType.DateTime2, next.CreatedUtc.UtcDateTime);
        Add(insert, "@restored", DbType.Int64, next.RestoredFrom);
        if (await insert.ExecuteNonQueryAsync(ct).ConfigureAwait(false) != 1)
            throw new InvalidOperationException("Policy append failed.");
        // Do not expose an uncommitted revision. On uncertain commit, caller must reload before retrying.
        await transaction.CommitAsync(ct).ConfigureAwait(false);
        return next;
    }

    private async Task<DetectorPolicyRevision> CurrentAsync(DbConnection connection, DbTransaction? transaction, CancellationToken ct)
    {
        var hint = transaction == null ? "" : " WITH (UPDLOCK,HOLDLOCK)";
        using var command = Command(connection, transaction, "SELECT TOP (1) " + Columns +
            " FROM dbo.SpamShieldDetectorPolicy" + hint + Filter + " ORDER BY Version DESC;");
        using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadRevision(reader) : DetectorPolicyRevision.BuiltIn(Scope);
    }

    private async Task<DetectorPolicyRevision?> VersionAsync(DbConnection connection, DbTransaction? transaction,
        long version, CancellationToken ct)
    {
        using var command = Command(connection, transaction, "SELECT " + Columns +
            " FROM dbo.SpamShieldDetectorPolicy" + Filter + " AND Version=@version;");
        Add(command, "@version", DbType.Int64, version);
        using var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await reader.ReadAsync(ct).ConfigureAwait(false) ? ReadRevision(reader) : null;
    }

    private DetectorPolicyRevision ReadRevision(DbDataReader reader) =>
        new(Scope, reader.GetInt64(0), DetectorPolicy.Decode(reader.GetString(1)), reader.GetString(2),
            new DateTimeOffset(DateTime.SpecifyKind(reader.GetDateTime(3), DateTimeKind.Utc)),
            reader.IsDBNull(4) ? null : reader.GetInt64(4));

    private CancellationTokenSource Deadline(CancellationToken ct)
    {
        var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(_timeout));
        return deadline;
    }

    private async Task<DbConnection> OpenAsync(CancellationToken ct)
    {
        var connection = _connections() ?? throw new InvalidOperationException("Missing policy connection.");
        try
        {
            if (connection.State != ConnectionState.Closed) throw new InvalidOperationException("Use fresh closed connections.");
            await connection.OpenAsync(ct).ConfigureAwait(false);
            return connection;
        }
        catch { connection.Dispose(); throw; }
    }

    private DbCommand Command(DbConnection connection, DbTransaction? transaction, string sql)
    {
        var command = connection.CreateCommand();
        command.Transaction = transaction; command.CommandTimeout = _timeout; command.CommandText = sql;
        Add(command, "@deployment", DbType.AnsiString, _deployment, 64);
        Add(command, "@scope", DbType.String, Scope, 128);
        return command;
    }
    private static void Add(DbCommand command, string name, DbType type, object? value, int? size = null) =>
        SqlServerAtomicSnapshotStore.AddParameter(command, name, type, value ?? DBNull.Value, size);
}
