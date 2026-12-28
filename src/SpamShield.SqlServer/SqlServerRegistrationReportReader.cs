using System.Data;
using System.Data.Common;
using System.Runtime.CompilerServices;
using SpamShield.Events;

namespace SpamShield.SqlServer;

/// <summary>Read-only reporting. Supply a separate authorized reader connection and a server-owned deployment and scope.
/// Never construct these values from URL parameters or expose this interface to anonymous callers.</summary>
public sealed class SqlServerRegistrationReportReader : IRegistrationReportExportReader, IRegistrationReportContactDisclosure
{
    private readonly Func<DbConnection> _connections;
    private readonly string _deployment;
    private readonly string _scope;
    private readonly bool _includeMaskedContacts;
    private readonly int _timeout;

    public SqlServerRegistrationReportReader(Func<DbConnection> connectionFactory, string deploymentId, string trustedScope,
        bool includeMaskedContacts = false, int commandTimeoutSeconds = 5)
    {
        _connections = connectionFactory ?? throw new ArgumentNullException(nameof(connectionFactory));
        if (string.IsNullOrEmpty(deploymentId) || deploymentId.Length > 64 || deploymentId.Any(c =>
            !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-' && c != '_'))
            throw new ArgumentException("Invalid reporting deployment ID.", nameof(deploymentId));
        RegistrationEvent.ValidateScope(trustedScope);
        if (commandTimeoutSeconds < 1 || commandTimeoutSeconds > 30) throw new ArgumentOutOfRangeException(nameof(commandTimeoutSeconds));
        _deployment = deploymentId; _scope = trustedScope; _includeMaskedContacts = includeMaskedContacts;
        _timeout = commandTimeoutSeconds;
    }

    public async Task<RegistrationReportPage> ReadAsync(RegistrationReportQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (!_includeMaskedContacts && (query.EmailDomain != null || query.PhoneLastFour != null))
            throw new ArgumentException("Contact search is disabled.");
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(_timeout));
        var ct = deadline.Token;
        using var connection = _connections() ?? throw new InvalidOperationException("Missing reporting connection.");
        if (connection.State != ConnectionState.Closed) throw new InvalidOperationException("Use fresh closed connections.");
        await connection.OpenAsync(ct).ConfigureAwait(false);

        if (query.AllRetained)
        {
            using var first = Command(connection, query, @"
SELECT MIN(HourUtc) FROM dbo.SpamShieldRegistrationHourly
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc>=@from AND HourUtc<@until;");
            var firstHour = await first.ExecuteScalarAsync(ct).ConfigureAwait(false);
            query = query.ResolveRetainedRange(firstHour is DateTime time ? Utc(time) : null);
        }
        // Calendar buckets are UTC. Only a constant expression selected from the
        // validated enum enters SQL; no caller-provided expression or identifier.
        string bucket = query.EffectiveInterval switch
        {
            RegistrationReportInterval.Hourly => "HourUtc",
            RegistrationReportInterval.Daily => "CONVERT(date,HourUtc)",
            RegistrationReportInterval.Weekly => "DATEADD(day,-(DATEDIFF(day,CONVERT(date,'19000101'),HourUtc)%7),CONVERT(date,HourUtc))",
            RegistrationReportInterval.Monthly => "DATEFROMPARTS(YEAR(HourUtc),MONTH(HourUtc),1)",
            RegistrationReportInterval.Yearly => "DATEFROMPARTS(YEAR(HourUtc),1,1)",
            _ => throw new InvalidOperationException("Invalid reporting interval.")
        };
        var hours = new List<RegistrationReportHour>();
        using (var command = Command(connection, query, @"
SELECT BucketUtc, Outcome, SUM(AttemptCount)
FROM (SELECT " + bucket + @" AS BucketUtc, Outcome, AttemptCount
FROM dbo.SpamShieldRegistrationHourly
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc>=@from AND HourUtc<@until) h
GROUP BY BucketUtc, Outcome ORDER BY BucketUtc, Outcome;"))
        using (var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
                hours.Add(new RegistrationReportHour(Utc(reader.GetDateTime(0)), Outcome(reader.GetString(1)), reader.GetInt64(2)));
        }

        var reasons = new List<string>();
        using (var command = Command(connection, query, @"
SELECT DISTINCT TOP (128) Reason FROM dbo.SpamShieldRegistrationReasonHourly
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc>=@from AND HourUtc<@until
AND (@outcome IS NULL OR Outcome=@outcome) ORDER BY Reason;"))
        using (var reader = await command.ExecuteReaderAsync(ct).ConfigureAwait(false))
            while (await reader.ReadAsync(ct).ConfigureAwait(false)) reasons.Add(reader.GetString(0));

        string filter = DetailFilter(query);
        long matching;
        using (var count = Command(connection, query, "SELECT COUNT_BIG(*) FROM (SELECT TOP (@cap) 1 AS item" + filter + ") counted;"))
        {
            Add(count, "@cap", DbType.Int32, RegistrationReportQuery.MaxCount);
            AddFilters(count, query);
            matching = (long)(await count.ExecuteScalarAsync(ct).ConfigureAwait(false) ?? 0L);
        }
        using var details = DetailCommand(connection, query, filter, " OFFSET @offset ROWS FETCH NEXT @take ROWS ONLY");
        Add(details, "@contacts", DbType.Boolean, _includeMaskedContacts);
        AddFilters(details, query);
        Add(details, "@offset", DbType.Int32, query.Offset);
        Add(details, "@take", DbType.Int32, query.PageSize + 1);

        var rows = await ReadRowsAsync(details, ct).ConfigureAwait(false);
        return new RegistrationReportPage(rows.Take(query.PageSize), hours, reasons,
            rows.Count > query.PageSize && query.Offset + query.PageSize <= RegistrationReportQuery.MaxOffset,
            "SQL reporting", canSearchContacts: _includeMaskedContacts, matchingDetails: matching, effectiveFrom: query.From);
    }

    public RegistrationContactDisclosure ContactDisclosure => _includeMaskedContacts ? RegistrationContactDisclosure.Masked : RegistrationContactDisclosure.None;
    public bool CanExportContacts => _includeMaskedContacts;
    private const int ExportBatchSize = 256;

    public async IAsyncEnumerable<RegistrationReportRow> ExportAsync(RegistrationReportQuery query, long? maximum = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (maximum <= 0) throw new ArgumentOutOfRangeException(nameof(maximum));
        if (!_includeMaskedContacts && (query.EmailDomain != null || query.PhoneLastFour != null))
            throw new ArgumentException("Contact search is disabled.");
        if (query.Outcome == RegistrationOutcome.RateLimited) yield break;
        cancellationToken.ThrowIfCancellationRequested();
        if (query.AllRetained)
            query = await ResolveExportRangeAsync(query, cancellationToken).ConfigureAwait(false);
        RegistrationReportRow? last = null;
        long emitted = 0;
        while (!maximum.HasValue || emitted < maximum.Value)
        {
            int take = maximum.HasValue ? (int)Math.Min(ExportBatchSize, maximum.Value - emitted) : ExportBatchSize;
            var rows = await ReadExportBatchAsync(query, last, take, cancellationToken).ConfigureAwait(false);
            if (rows.Count == 0) yield break;
            foreach (var row in rows)
            {
                cancellationToken.ThrowIfCancellationRequested();
                yield return row;
                emitted++;
            }
            last = rows[rows.Count - 1];
            if (rows.Count < take) yield break;
        }
    }

    private async Task<RegistrationReportQuery> ResolveExportRangeAsync(RegistrationReportQuery query, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(_timeout));
        using var connection = _connections() ?? throw new InvalidOperationException("Missing reporting connection.");
        if (connection.State != ConnectionState.Closed) throw new InvalidOperationException("Use fresh closed connections.");
        await connection.OpenAsync(deadline.Token).ConfigureAwait(false);
        using var first = Command(connection, query, @"
SELECT MIN(HourUtc) FROM dbo.SpamShieldRegistrationHourly
WHERE DeploymentId=@deployment AND Scope=@scope AND HourUtc>=@from AND HourUtc<@until;");
        var result = await first.ExecuteScalarAsync(deadline.Token).ConfigureAwait(false);
        return query.ResolveRetainedRange(result is DateTime time ? Utc(time) : null);
    }

    // Keyset pagination on the existing scoped time/attempt index. Connections and SQL reads
    // are bounded per batch and disposed before writing rows to a potentially slow client.
    private async Task<List<RegistrationReportRow>> ReadExportBatchAsync(RegistrationReportQuery query,
        RegistrationReportRow? last, int take, CancellationToken cancellationToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(_timeout));
        using var connection = _connections() ?? throw new InvalidOperationException("Missing reporting connection.");
        if (connection.State != ConnectionState.Closed) throw new InvalidOperationException("Use fresh closed connections.");
        await connection.OpenAsync(deadline.Token).ConfigureAwait(false);
        string filter = DetailFilter(query);
        if (last != null)
            filter += " AND (e.EventUtc<@lastTime OR (e.EventUtc=@lastTime AND e.AttemptId>@lastId))";
        using var command = DetailCommand(connection, query, filter, "", "TOP (@take)");
        Add(command, "@contacts", DbType.Boolean, _includeMaskedContacts);
        AddFilters(command, query);
        Add(command, "@take", DbType.Int32, take);
        if (last != null)
        {
            Add(command, "@lastTime", DbType.DateTime2, last.Time.UtcDateTime);
            command.Parameters["@lastTime"].Scale = 7; // preserve exact datetime2(7) cursor precision
            Add(command, "@lastId", DbType.Guid, last.AttemptId);
        }
        return await ReadRowsAsync(command, deadline.Token).ConfigureAwait(false);
    }

    private static string DetailFilter(RegistrationReportQuery query)
    {
        // Only fixed SQL fragments and generated parameter names enter the command text.
        // Rate-limited batch receipts are not individual details.
        string reasonClause = query.Reasons.Count == 0 ? "" : @"
AND EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationFinding f
WHERE f.DeploymentId=e.DeploymentId AND f.Scope=e.Scope AND f.AttemptId=e.AttemptId AND f.Reason IN (" +
            string.Join(",", Enumerable.Range(0, query.Reasons.Count).Select(i => "@reason" + i)) + "))";
        return @"
 FROM dbo.SpamShieldRegistrationEvent e
 WHERE e.DeploymentId=@deployment AND e.Scope=@scope AND e.HasDetail=1
 AND e.EventUtc>=@from AND e.EventUtc<@until AND (@outcome IS NULL OR e.Outcome=@outcome)
 AND (@minRisk IS NULL OR e.RiskScore>=@minRisk) AND (@maxRisk IS NULL OR e.RiskScore<=@maxRisk)
 AND (@email IS NULL OR e.MaskedEmail=@email)
 AND (@phone IS NULL OR e.MaskedPhone=@phone OR e.MaskedCell=@phone)" + reasonClause;
    }

    private DbCommand DetailCommand(DbConnection connection, RegistrationReportQuery query, string filter,
        string paging, string top = "")
    {
        return Command(connection, query, @"
WITH selected AS (
 SELECT " + top + @" e.AttemptId,e.DeploymentId,e.Scope,e.EventUtc,e.Outcome,e.RiskScore,e.Recommendation,e.DetectorDecision,e.Mode,
 e.VerificationAdmission,e.Completion,e.BudgetDimension,e.PolicyVersion,
 CASE WHEN @contacts=1 THEN e.MaskedEmail END AS Email,
 CASE WHEN @contacts=1 THEN e.MaskedPhone END AS Phone,
 CASE WHEN @contacts=1 THEN e.MaskedCell END AS Cell" + filter + @"
 ORDER BY e.EventUtc DESC,e.AttemptId ASC" + paging + @"
)
SELECT p.AttemptId,p.EventUtc,p.Outcome,p.Email,p.Phone,p.Cell,p.RiskScore,p.Recommendation,p.DetectorDecision,p.Mode,
 p.VerificationAdmission,p.Completion,p.BudgetDimension,p.PolicyVersion,f.Reason,f.Score,f.HardReject
FROM selected p LEFT JOIN dbo.SpamShieldRegistrationFinding f
ON f.DeploymentId=p.DeploymentId AND f.Scope=p.Scope AND f.AttemptId=p.AttemptId
ORDER BY p.EventUtc DESC,p.AttemptId ASC,f.Reason;");
    }

    private static void AddFilters(DbCommand command, RegistrationReportQuery query)
    {
        Add(command, "@minRisk", DbType.Int32, query.MinimumRisk);
        Add(command, "@maxRisk", DbType.Int32, query.MaximumRisk);
        Add(command, "@email", DbType.String, query.EmailDomain == null ? null : "***@" + query.EmailDomain, 320);
        Add(command, "@phone", DbType.String, query.PhoneLastFour == null ? null : "***" + query.PhoneLastFour, 40);
        for (int i = 0; i < query.Reasons.Count; i++) Add(command, "@reason" + i, DbType.AnsiString, query.Reasons[i], 64);
    }


    private static async Task<List<RegistrationReportRow>> ReadRowsAsync(DbCommand details, CancellationToken ct)
    {
        var rows = new List<RegistrationReportRow>();
        using (var reader = await details.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            // The selection CTE selects attempts, not findings. Keep every finding for
            // each matching attempt, including findings other than selected reasons.
            var findings = new List<RegistrationReportFinding>();
            Func<RegistrationReportRow>? finish = null;
            Guid last = Guid.Empty;
            while (await reader.ReadAsync(ct).ConfigureAwait(false))
            {
                Guid id = reader.GetGuid(0);
                if (finish == null || last != id)
                {
                    if (finish != null) rows.Add(finish());
                    findings = new List<RegistrationReportFinding>();
                    last = id;
                    var time = Utc(reader.GetDateTime(1)); var outcome = Outcome(reader.GetString(2));
                    string? email = Optional(reader, 3), phone = Optional(reader, 4), cell = Optional(reader, 5);
                    int? risk = reader.IsDBNull(6) ? null : reader.GetInt32(6);
                    string? rec = Optional(reader, 7), decision = Optional(reader, 8), mode = Optional(reader, 9);
                    string admission = reader.GetString(10), completion = reader.GetString(11);
                    string? budget = Optional(reader, 12); long policy = reader.GetInt64(13);
                    var group = findings;
                    finish = () => new RegistrationReportRow(id, time, outcome, email, phone, cell, risk, rec,
                        decision, mode, admission, completion, budget, policy, group);
                }
                if (!reader.IsDBNull(14))
                    findings.Add(new RegistrationReportFinding(reader.GetString(14), reader.GetInt32(15), reader.GetBoolean(16)));
            }
            if (finish != null) rows.Add(finish());
        }
        ct.ThrowIfCancellationRequested();
        return rows;
    }

    private DbCommand Command(DbConnection connection, RegistrationReportQuery query, string sql)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql; command.CommandTimeout = _timeout;
        Add(command, "@deployment", DbType.AnsiString, _deployment, 64);
        Add(command, "@scope", DbType.String, _scope, 128);
        Add(command, "@from", DbType.DateTime2, query.From.UtcDateTime);
        Add(command, "@until", DbType.DateTime2, query.Until.UtcDateTime);
        Add(command, "@outcome", DbType.AnsiString, query.Outcome?.ToString(), 24);
        return command;
    }

    private static void Add(DbCommand command, string name, DbType type, object? value, int? size = null) =>
        SqlServerAtomicSnapshotStore.AddParameter(command, name, type, value ?? DBNull.Value, size);
    private static DateTimeOffset Utc(DateTime value) => new(DateTime.SpecifyKind(value, DateTimeKind.Utc));
    private static string? Optional(DbDataReader reader, int index) => reader.IsDBNull(index) ? null : reader.GetString(index);
    private static RegistrationOutcome Outcome(string value) =>
        Enum.TryParse<RegistrationOutcome>(value, false, out var outcome) && outcome.ToString() == value && Enum.IsDefined(typeof(RegistrationOutcome), outcome)
            ? outcome : throw new InvalidDataException("Unknown reporting outcome.");
}
