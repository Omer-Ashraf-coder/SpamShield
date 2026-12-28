using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using Microsoft.Data.SqlClient;
using SpamShield.Examples;
using SpamShield;
using SpamShield.Events;
using SpamShield.Policies;
using SpamShield.SqlServer;
using SpamShield.Verification;
using SpamShield.Challenges;
using SpamShield.Turnstile;

// Deliberately refuse any non-local endpoint. The CI job starts an ephemeral,
// synthetic SQL Server. Never point this harness at a company database.
var capacityProbe = CapacityLoadProbe.Parse(args);
string password = Environment.GetEnvironmentVariable("SPAMSHIELD_SQL_TEST_PASSWORD")
    ?? throw new InvalidOperationException("Missing disposable SQL password.");
string connectionString = new SqlConnectionStringBuilder
{
    DataSource = "127.0.0.1,1433",
    InitialCatalog = "master",
    UserID = "sa",
    Password = password,
    Encrypt = true,
    TrustServerCertificate = true,
    ConnectTimeout = 3
}.ConnectionString;
SqlConnection Connect() => new(connectionString);

using (var connection = Connect())
{
    for (int i = 0; ; i++)
    {
        try { await connection.OpenAsync(); break; }
        catch (SqlException) when (i < 60) { await Task.Delay(TimeSpan.FromSeconds(2)); }
    }
    // Unique ephemeral database; avoids touching master or existing state tables.
    using var create = connection.CreateCommand();
    string database = "SpamShieldTest_" + Guid.NewGuid().ToString("N");
    create.CommandText = "CREATE DATABASE [" + database + "];";
    await create.ExecuteNonQueryAsync();
    connectionString = new SqlConnectionStringBuilder(connectionString) { InitialCatalog = database }.ConnectionString;
}

try
{
    using (var connection = Connect())
    {
        await connection.OpenAsync();
        using var schema = connection.CreateCommand();
        schema.CommandText = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "schema.sql"));
        await schema.ExecuteNonQueryAsync();
        using var rows = connection.CreateCommand();
        rows.CommandText = @"INSERT INTO dbo.SpamShieldState (DeploymentId, StateKind, Payload)
VALUES ('test-snapshot',1,0x),('test-snapshot',2,0x),('test-indexed',1,0x),('test-indexed',2,0x),
       ('test-faults',1,0x),('test-faults',2,0x),
       ('test-load-snapshot',1,0x),('test-load-snapshot',2,0x),
       ('test-load-indexed',1,0x),('test-load-indexed',2,0x),
       ('test-seal-snapshot',1,0x),('test-seal-snapshot',2,0x),
       ('test-seal-indexed',1,0x),('test-seal-indexed',2,0x),
       ('test-reserve-snapshot',1,0x),('test-reserve-snapshot',2,0x),
       ('test-reserve-indexed',1,0x),('test-reserve-indexed',2,0x),
       ('test-key-rotation',1,0x),('test-key-rotation',2,0x);";
        await rows.ExecuteNonQueryAsync();
    }

    // Both role scripts and installation replay must be compatible with the disposable schema.
    var verificationRoles = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "verification-storage-roles.sql"));
    await Execute(verificationRoles);
    await Execute(verificationRoles);
    await Execute(@"CREATE USER [VerificationRuntimeProbe] WITHOUT LOGIN;
ALTER ROLE [SpamShieldVerificationRuntime] ADD MEMBER [VerificationRuntimeProbe];
EXECUTE AS USER = 'VerificationRuntimeProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldState','OBJECT','SELECT'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldState','OBJECT','UPDATE'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldState','OBJECT','INSERT'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldState','OBJECT','DELETE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldStateSeal','OBJECT','INSERT'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldStateSeal','OBJECT','SELECT'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldStateSeal','OBJECT','UPDATE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldStateSeal','OBJECT','DELETE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldGuardRecord','OBJECT','SELECT'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','ALTER'),0) <> 0
    THROW 50044, 'Snapshot runtime permissions incorrect.', 1;
REVERT;
ALTER ROLE [SpamShieldIndexedGuardRuntime] ADD MEMBER [VerificationRuntimeProbe];
EXECUTE AS USER = 'VerificationRuntimeProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldGuardRecord','OBJECT','SELECT'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldGuardRecord','OBJECT','INSERT'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldGuardRecord','OBJECT','UPDATE'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldGuardRecord','OBJECT','DELETE'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldGuardRecord','OBJECT','ALTER'),0) <> 0
    THROW 50044, 'Indexed runtime permissions incorrect.', 1;
REVERT;");
    // Policy schema is separate and must be installed explicitly. No runtime DDL or customer data.
    var policySchema = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "detector-policy-schema.sql"));
    await Execute(policySchema);
    await Execute(policySchema);
    await Execute(@"CREATE USER [PolicyReaderProbe] WITHOUT LOGIN;
CREATE USER [PolicyAdminProbe] WITHOUT LOGIN;
ALTER ROLE [SpamShieldPolicyReader] ADD MEMBER [PolicyReaderProbe];
ALTER ROLE [SpamShieldPolicyAdmin] ADD MEMBER [PolicyAdminProbe];
EXECUTE AS USER = 'PolicyReaderProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldDetectorPolicy','OBJECT','SELECT'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldDetectorPolicy','OBJECT','INSERT'),0) <> 0
    THROW 50042, 'Policy reader privileges incorrect.', 1;
REVERT;
EXECUTE AS USER = 'PolicyAdminProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldDetectorPolicy','OBJECT','INSERT'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldDetectorPolicy','OBJECT','UPDATE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldDetectorPolicy','OBJECT','DELETE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldState','OBJECT','SELECT'),0) <> 0
    THROW 50043, 'Policy admin privileges incorrect.', 1;
REVERT;");
    var policyStore = new SqlServerDetectorPolicyStore(Connect, "policy-test", "tenant-a");
    var policyManager = await DetectorPolicyManager.LoadAsync(policyStore);
    var draftPolicy = new DetectorPolicy(ShieldMode.Monitor, 40, new[] { new RuleOverride(ReasonCode.DisposableEmailDomain, RuleAction.Review, 20) });
    var otherPolicyManager = await DetectorPolicyManager.LoadAsync(new SqlServerDetectorPolicyStore(Connect, "policy-test", "tenant-a"));
    var publishedPolicy = await policyManager.PublishAsync(0, draftPolicy, "synthetic-admin");
    Require(publishedPolicy.Version == 1 && publishedPolicy.Policy.Encode() == draftPolicy.Encode(), "Policy publish failed.");
    Require(otherPolicyManager.Current.Version == 0, "Policy changed without refresh.");
    await otherPolicyManager.RefreshAsync();
    Require(otherPolicyManager.Current.Version == 1 && otherPolicyManager.Current.Policy.ModeOverride == ShieldMode.Monitor,
        "Policy mode did not synchronize across managers.");
    var reloadedPolicy = await DetectorPolicyManager.LoadAsync(new SqlServerDetectorPolicyStore(Connect, "policy-test", "tenant-a"));
    Require(reloadedPolicy.Current.Version == 1 && reloadedPolicy.Current.Policy.Encode() == draftPolicy.Encode(), "Policy did not survive reload.");
    try
    {
        await policyStore.PublishAsync(0, DetectorPolicy.Default, "stale-editor");
        throw new InvalidOperationException("Stale policy publish succeeded.");
    }
    catch (PolicyConflictException) { }
    Require((await new SqlServerDetectorPolicyStore(Connect, "policy-test", "tenant-b").ReadCurrentAsync()).Version == 0 &&
        (await new SqlServerDetectorPolicyStore(Connect, "policy-other", "tenant-a").ReadCurrentAsync()).Version == 0,
        "Policy leaked across deployment or tenant scope.");
    var restoredPolicy = await reloadedPolicy.PublishAsync(1, DetectorPolicy.Default, "synthetic-admin", 0);
    var policyHistory = await policyStore.ReadHistoryAsync();
    Require(restoredPolicy.Version == 2 && restoredPolicy.RestoredFrom == 0 &&
        policyHistory.Select(r => r.Version).SequenceEqual(new long[] { 2, 1, 0 }) &&
        (await policyStore.ReadVersionAsync(1))?.Policy.Encode() == draftPolicy.Encode(),
        "Policy rollback did not retain immutable history.");
    Console.WriteLine("SQL policy persistence, least privilege, conflict, isolation and rollback checks passed.");

    await Execute(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "replay-schema.sql")));
    await Execute(@"INSERT INTO dbo.SpamShieldTurnstileReplayState (DeploymentId, LastUtcTicks, MaxClaims)
VALUES ('test-replay',0,20),('test-replay-bounded',0,1);");
    await TurnstileReplaySmokeProbe.RunAsync(Connect, "test-replay");
    var replay = new SqlServerTurnstileReplayStore(Connect, "test-replay-bounded");
    string firstDigest = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    string nextDigest = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
    var before = DateTimeOffset.UtcNow;
    Require(replay.TryClaim(firstDigest, before.AddDays(1)) == TurnstileClaimStatus.Claimed, "Skewed replay claim failed.");
    using (var connection = Connect())
    {
        await connection.OpenAsync();
        using var clock = connection.CreateCommand();
        clock.CommandText = "SELECT LastUtcTicks FROM dbo.SpamShieldTurnstileReplayState WHERE DeploymentId='test-replay-bounded';";
        var ticks = (long)(await clock.ExecuteScalarAsync() ?? throw new InvalidOperationException("Replay state missing."));
        Require(Math.Abs(DateTimeOffset.UtcNow.UtcDateTime.Ticks - ticks) < TimeSpan.FromMinutes(2).Ticks,
            "Replay store incorrectly accepted the worker clock.");
    }
    Require(replay.TryClaim(nextDigest, before) == TurnstileClaimStatus.Unavailable, "Replay capacity was not enforced.");
    // Privileged synthetic expiry; no waiting or live namespace.
    await Execute("UPDATE dbo.SpamShieldTurnstileClaims SET ExpiresUtcTicks=1 WHERE DeploymentId='test-replay-bounded';");
    Require(replay.PruneExpired() && replay.TryClaim(nextDigest, before.AddDays(-1)) == TurnstileClaimStatus.Claimed,
        "Database-clock replay pruning or recovery failed.");

    var configuredReporting = SqlServerRegistrationReporting.Create(new RegistrationReportingOptions
    {
        Enabled = true, DeploymentId = "configured-reporting", IncludeMaskedContacts = true, RateLimitAggregationSeconds = 300
    }, name => name == "SpamShield" ? connectionString : null, SqlClientFactory.Instance);
    try
    {
        Require(await configuredReporting.CheckAsync() == ReportingProbeStatus.SchemaMissingOrInaccessible,
            "Uninstalled reporting schema was reported as available.");
        await Execute(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "registration-events-schema.sql")));
        string roles = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "registration-reporting-roles.sql"));
        await Execute(roles);
        await Execute(roles); // explicit setup is idempotent
        await Execute(@"CREATE USER [SpamShieldWriterProbe] WITHOUT LOGIN;
ALTER ROLE [SpamShieldReportingWriter] ADD MEMBER [SpamShieldWriterProbe];
CREATE USER [SpamShieldReaderProbe] WITHOUT LOGIN;
ALTER ROLE [SpamShieldReportingReader] ADD MEMBER [SpamShieldReaderProbe];");
        // These users exist only inside the disposable test database.
        await Execute(@"EXECUTE AS USER = 'SpamShieldWriterProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldRegistrationEvent','OBJECT','INSERT'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldRegistrationHourly','OBJECT','UPDATE'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldRegistrationEvent','OBJECT','DELETE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldState','OBJECT','SELECT'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','CREATE TABLE'),0) <> 0
    THROW 50014, 'Incorrect writer privileges.', 1;
REVERT;
EXECUTE AS USER = 'SpamShieldReaderProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldRegistrationEvent','OBJECT','SELECT'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldRegistrationEvent','OBJECT','INSERT'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldRegistrationHourly','OBJECT','UPDATE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldState','OBJECT','SELECT'),0) <> 0
    THROW 50015, 'Incorrect reader privileges.', 1;
REVERT;");
        Require(await configuredReporting.CheckAsync() == ReportingProbeStatus.SchemaAndWriterPermissionsAvailable,
            "Installed reporting schema did not pass the read-only readiness probe.");
        var context = new RegistrationContext("private@example.org", "2145557061", scope: "tenant-a");
        Require(configuredReporting.Capture(Guid.NewGuid(), context.Scope, DateTimeOffset.UtcNow,
            RegistrationOutcome.Allowed, context) == ReportingCaptureStatus.Queued, "Configured reporting did not enqueue.");
        var limitedTime = DateTimeOffset.UtcNow;
        for (int i = 0; i < 10; i++)
            Require(configuredReporting.CaptureRateLimited("tenant-a", limitedTime) == ReportingCaptureStatus.Queued,
                "Rate-limit reporting did not aggregate.");
    }
    finally
    {
        await configuredReporting.DisposeAsync();
    }
    Require(configuredReporting.GetCounters() == new ReportingCounters(2, 0, 0, 0), "Configured reporting did not drain successfully.");
    Require(configuredReporting.GetAttemptCounters() == new ReportingAttemptCounters(11, 0, 0, 0),
        "Weighted reporting counters did not drain successfully.");
    using (var connection = Connect())
    {
        await connection.OpenAsync();
        using var query = connection.CreateCommand();
        query.CommandText = @"SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent
WHERE DeploymentId='configured-reporting' AND Scope='tenant-a' AND MaskedEmail='***@example.org' AND MaskedPhone='***7061';";
        Require(Convert.ToInt32(await query.ExecuteScalarAsync()) == 1, "Reporting configuration did not preserve masked contact opt-in.");
        query.CommandText = @"SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='configured-reporting'
AND Scope='tenant-a' AND Outcome='RateLimited' AND HasDetail=0 AND RepresentedAttempts=10 AND MaskedEmail IS NULL;";
        Require(Convert.ToInt32(await query.ExecuteScalarAsync()) == 1, "Rate limits were not stored as one detail-free receipt.");
        query.CommandText = @"SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='configured-reporting'
AND Scope='tenant-a' AND Outcome='RateLimited';";
        Require(Convert.ToInt64(await query.ExecuteScalarAsync()) == 10, "Aggregated rate-limit totals were incorrect.");
    }
    Console.WriteLine("Configured reporting, explicit SQL roles and read-only readiness checks passed.");
    var reporting = new SqlServerRegistrationEventSink(Connect, "reporting-test");
    var monitored = new RegistrationContext("private@yopmail.com", "2145557061", scope: "tenant-a");
    var risk = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Monitor }).Analyze(monitored);
    var record = new RegistrationEvent(Guid.NewGuid(), "tenant-a", DateTimeOffset.UtcNow,
        RegistrationOutcome.Allowed, monitored, risk, VerificationAdmissionOutcome.Admitted);
    await Task.WhenAll(reporting.RecordAsync(record), reporting.RecordAsync(record));
    await reporting.RecordAsync(new RegistrationEvent(Guid.NewGuid(), "tenant-a", record.Time,
        RegistrationOutcome.RateLimited, representedAttempts: 500));
    await reporting.RecordAsync(new RegistrationEvent(record.AttemptId, "tenant-b", record.Time,
        RegistrationOutcome.Blocked));
    using (var connection = Connect())
    {
        await connection.OpenAsync();
        using var query = connection.CreateCommand();
        query.CommandText = @"SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='reporting-test' AND Scope='tenant-a' AND HasDetail=1 AND Outcome='Allowed' AND Recommendation='Reject' AND DetectorDecision='Allow' AND MaskedEmail IS NULL;";
        Require(Convert.ToInt32(await query.ExecuteScalarAsync()) == 1, "Monitor event or duplicate handling failed.");
        query.CommandText = @"SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='reporting-test' AND Scope='tenant-a';";
        Require(Convert.ToInt64(await query.ExecuteScalarAsync()) == 501, "Hourly registration totals incorrect.");
        query.CommandText = @"SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationReasonHourly WHERE DeploymentId='reporting-test' AND Scope='tenant-a' AND Reason='DisposableEmailDomain';";
        Require(Convert.ToInt64(await query.ExecuteScalarAsync()) == 1, "Reason rollup duplicated or missing.");
        query.CommandText = @"SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='reporting-test' AND Scope='tenant-b';";
        Require(Convert.ToInt32(await query.ExecuteScalarAsync()) == 1, "Scope isolation failed.");
    }
    Console.WriteLine("SQL registration event, scope and rollup smoke checks passed.");

    var batchWriter = new SqlServerRegistrationEventSink(Connect, "batch-test");
    var weighted = new RegistrationEvent(Guid.NewGuid(), "tenant-a", record.Time, RegistrationOutcome.RateLimited,
        representedAttempts: 25);
    var differentScope = new RegistrationEvent(record.AttemptId, "tenant-b", record.Time, RegistrationOutcome.Blocked);
    var batch = new[] { record, weighted, record, differentScope };
    await batchWriter.RecordBatchAsync(batch);
    await batchWriter.RecordBatchAsync(batch);
    // The second entry is rejected by database time validation; the first must roll back too.
    var valid = new RegistrationEvent(Guid.NewGuid(), "rollback-probe", record.Time, RegistrationOutcome.Allowed);
    var expired = new RegistrationEvent(Guid.NewGuid(), "rollback-probe", record.Time.AddDays(-31), RegistrationOutcome.Allowed);
    bool rolledBack = false;
    try { await batchWriter.RecordBatchAsync(new[] { valid, expired }); }
    catch (SqlException ex) when (ex.Number == 50011) { rolledBack = true; }
    Require(rolledBack, "Expired batch did not fail.");
    await Execute(@"IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='batch-test') <> 3
 OR COALESCE((SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='batch-test'), 0) <> 27
 OR COALESCE((SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationReasonHourly WHERE DeploymentId='batch-test' AND Reason='DisposableEmailDomain'), 0) <> 1
 OR EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='batch-test' AND Scope='rollback-probe')
 OR EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='batch-test' AND Scope='rollback-probe')
    THROW 50023, 'Atomic batch rollback, idempotency or weighted totals failed', 1;");
    Console.WriteLine("SQL report batches preserve receipts, reasons and weighted totals; invalid batches roll back.");
    await ReportingConcurrencyProbe.RunAsync(Connect);
    await ReportingConcurrencyProbe.RetryVictimAsync(Connect, Execute);

    var burstReporting = SqlServerRegistrationReporting.Create(new RegistrationReportingOptions
    {
        Enabled = true, DeploymentId = "batch-load", BufferCapacity = 128, WriteBatchSize = 16,
        WriteTimeoutSeconds = 30, ShutdownTimeoutSeconds = 60, RateLimitAggregationSeconds = 300
    }, _ => connectionString, SqlClientFactory.Instance);
    var burstTime = DateTimeOffset.UtcNow;
    var reportElapsed = Stopwatch.StartNew();
    try
    {
        var captures = await LoadProbe.MeasureAsync("SQL report capture (64 details, 1000 rate limits)", 1064, 4,
            i => i < 64
                ? burstReporting.Capture(Guid.NewGuid(), "tenant-a", burstTime, RegistrationOutcome.Allowed)
                : burstReporting.CaptureRateLimited("tenant-a", burstTime));
        Require(captures.All(x => x == ReportingCaptureStatus.Queued), "Unexpected capture loss below queue capacity.");
    }
    finally { await burstReporting.DisposeAsync(); }
    reportElapsed.Stop();
    var reportCounts = burstReporting.GetAttemptCounters();
    Console.WriteLine(FormattableString.Invariant(
        $"SQL report capture + drain: {reportElapsed.Elapsed.TotalSeconds:F3} s; written attempts={reportCounts.Written}, failed={reportCounts.Failed}, dropped={reportCounts.Dropped}"));
    Require(reportCounts == new ReportingAttemptCounters(1064, 0, 0, 0), "SQL report burst accounting failed.");
    await Execute(@"IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='batch-load' AND HasDetail=1) <> 64
 OR COALESCE((SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='batch-load' AND Outcome='RateLimited'), 0) <> 1000
 OR COALESCE((SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='batch-load' AND Outcome='Allowed'), 0) <> 64
    THROW 50024, 'SQL report burst totals failed', 1;");


    // Read-only dashboard queries must isolate both deployment and trusted scope.
    var dashboardWriter = new SqlServerRegistrationEventSink(Connect, "dashboard-test");
    var dashboardTime = DateTimeOffset.UtcNow;
    var dashboardContext = new RegistrationContext("synthetic@yopmail.com", "invalid", "+12022345679", scope: "tenant-a");
    var dashboardRisk = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Monitor }).Analyze(dashboardContext);
    Require(dashboardRisk.Findings.Count >= 2, "Dashboard fixture requires multiple detector reasons.");
    var acceptedId = Guid.NewGuid();
    await dashboardWriter.RecordAsync(new RegistrationEvent(acceptedId, "tenant-a", dashboardTime,
        RegistrationOutcome.Allowed, dashboardContext, dashboardRisk, includeMaskedContacts: true));
    await dashboardWriter.RecordAsync(new RegistrationEvent(Guid.NewGuid(), "tenant-a", dashboardTime.AddSeconds(-1),
        RegistrationOutcome.Blocked, dashboardContext, dashboardRisk, includeMaskedContacts: true));
    await dashboardWriter.RecordAsync(new RegistrationEvent(Guid.NewGuid(), "tenant-a", dashboardTime,
        RegistrationOutcome.RateLimited, representedAttempts: 50));
    await dashboardWriter.RecordAsync(new RegistrationEvent(acceptedId, "tenant-b", dashboardTime, RegistrationOutcome.Held));
    await new SqlServerRegistrationEventSink(Connect, "dashboard-other").RecordAsync(
        new RegistrationEvent(acceptedId, "tenant-a", dashboardTime, RegistrationOutcome.Held));
    var from = RegistrationReportQuery.Hour(dashboardTime).AddHours(-1);
    var until = from.AddHours(3);
    var hiddenReader = new SqlServerRegistrationReportReader(Connect, "dashboard-test", "tenant-a");
    var firstPage = await hiddenReader.ReadAsync(new RegistrationReportQuery(from, until, pageSize: 1));
    Require(firstPage.Rows.Count == 1 && firstPage.Rows[0].AttemptId == acceptedId && firstPage.HasMore &&
        firstPage.Rows[0].Email == null && firstPage.Rows[0].Findings.Count == dashboardRisk.Findings.Count &&
        firstPage.Hours.Sum(h => h.Attempts) == 52 && firstPage.MatchingDetails == 2 && !firstPage.CanSearchContacts,
        "Dashboard pagination, privacy, reason grouping or scoped totals failed.");
    var secondPage = await hiddenReader.ReadAsync(new RegistrationReportQuery(from, until, pageSize: 1, offset: 1));
    Require(secondPage.Rows.Count == 1 && secondPage.Rows[0].Outcome == RegistrationOutcome.Blocked && !secondPage.HasMore,
        "Dashboard second page or detail-free receipt handling failed.");
    var maskedReader = new SqlServerRegistrationReportReader(Connect, "dashboard-test", "tenant-a", includeMaskedContacts: true);
    var filteredPage = await maskedReader.ReadAsync(new RegistrationReportQuery(from, until, RegistrationOutcome.Allowed,
        new[] { "DisposableEmailDomain", "UnknownReason" }, minimumRisk: 1, emailDomain: "yopmail.com", phoneLastFour: "5679"));
    Require(filteredPage.Rows.Count == 1 && filteredPage.Rows[0].AttemptId == acceptedId &&
        filteredPage.Rows[0].Email == "***@yopmail.com" && filteredPage.Rows[0].Cell == "***5679" &&
        filteredPage.Rows[0].Recommendation == "Reject" && filteredPage.Rows[0].DetectorDecision == "Allow" &&
        filteredPage.Rows[0].Mode == "Monitor" && filteredPage.Rows[0].Findings.Count == dashboardRisk.Findings.Count &&
        filteredPage.AvailableReasons.Contains("DisposableEmailDomain") && filteredPage.MatchingDetails == 1 && filteredPage.Hours.Sum(h => h.Attempts) == 52,
        "Dashboard multi-reason, contact, risk, recommendation or independent hourly filters failed.");
    var emptyPage = await maskedReader.ReadAsync(new RegistrationReportQuery(from, until, RegistrationOutcome.Held));
    Require(emptyPage.Rows.Count == 0 && emptyPage.Hours.Sum(h => h.Attempts) == 52,
        "Dashboard leaked outside deployment or scope.");
    foreach (var interval in new[] { RegistrationReportInterval.Daily, RegistrationReportInterval.Weekly,
        RegistrationReportInterval.Monthly, RegistrationReportInterval.Yearly })
    {
        var groupedQuery = new RegistrationReportQuery(from, until, interval: interval);
        var grouped = await hiddenReader.ReadAsync(groupedQuery);
        Require(grouped.Hours.Sum(h => h.Attempts) == 52 && grouped.MatchingDetails == 2 &&
            grouped.Hours.All(h => groupedQuery.Buckets().Contains(h.Hour)),
            "Calendar aggregation or scoped matching count failed.");
    }
    Console.WriteLine("SQL read-only dashboard scope, filters, masked contacts and pagination checks passed.");

    // More than one thousand synthetic receipts at precisely the same datetime2(7) value
    // exercise the stable SQL GUID tie-breaker and fractional-second keyset cursor.
    await Execute(@"DECLARE @t datetime2(7)='2026-06-01T12:00:00.1234567';
WITH n AS (SELECT 1 AS i UNION ALL SELECT i+1 FROM n WHERE i<1005)
INSERT INTO dbo.SpamShieldRegistrationEvent
    (DeploymentId,Scope,AttemptId,EventUtc,SchemaVersion,PolicyVersion,Outcome,RiskScore,VerificationAdmission,Completion,MaskedEmail,HasDetail,RepresentedAttempts)
SELECT 'export-test','tenant-a',NEWID(),@t,1,0,'Blocked',65,'NotAttempted','Unknown','***@example.org',1,1 FROM n OPTION(MAXRECURSION 0);
INSERT INTO dbo.SpamShieldRegistrationEvent
    (DeploymentId,Scope,AttemptId,EventUtc,SchemaVersion,PolicyVersion,Outcome,RiskScore,VerificationAdmission,Completion,MaskedEmail,HasDetail,RepresentedAttempts)
VALUES ('export-test','tenant-b',NEWID(),@t,1,0,'Blocked',65,'NotAttempted','Unknown','***@example.org',1,1),
       ('export-other','tenant-a',NEWID(),@t,1,0,'Blocked',65,'NotAttempted','Unknown','***@example.org',1,1),
       ('export-test','tenant-a',NEWID(),@t,1,0,'RateLimited',NULL,'NotAttempted','Unknown',NULL,0,10);
INSERT INTO dbo.SpamShieldRegistrationFinding (DeploymentId,Scope,AttemptId,Reason,Score,HardReject)
SELECT DeploymentId,Scope,AttemptId,'DisposableEmailDomain',65,1 FROM dbo.SpamShieldRegistrationEvent
WHERE DeploymentId IN ('export-test','export-other') AND HasDetail=1;
INSERT INTO dbo.SpamShieldRegistrationFinding (DeploymentId,Scope,AttemptId,Reason,Score,HardReject)
SELECT DeploymentId,Scope,AttemptId,'UnusualEmailSyntax',0,0 FROM dbo.SpamShieldRegistrationEvent
WHERE DeploymentId IN ('export-test','export-other') AND HasDetail=1;");
    var exportHour = new DateTimeOffset(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);
    var exportQuery = new RegistrationReportQuery(exportHour, exportHour.AddHours(1),
        reasons: new[] { "DisposableEmailDomain" }, minimumRisk: 65, offset: 25);
    var bulkReader = new SqlServerRegistrationReportReader(Connect, "export-test", "tenant-a");
    var bulkIds = new List<Guid>();
    await foreach (var exported in bulkReader.ExportAsync(exportQuery))
    {
        Require(exported.Email == null && exported.Outcome == RegistrationOutcome.Blocked &&
            exported.Findings.Count == 2, "Bulk export leaked contacts, ignored filtering or lost findings.");
        bulkIds.Add(exported.AttemptId);
    }
    Require(bulkIds.Count == 1005 && bulkIds.Distinct().Count() == 1005,
        "Bulk export skipped or duplicated attempts or included another scope.");
    var limitedIds = new List<Guid>();
    await foreach (var exported in bulkReader.ExportAsync(exportQuery, 260))
        limitedIds.Add(exported.AttemptId);
    Require(limitedIds.SequenceEqual(bulkIds.Take(260)), "Custom export size or stable keyset order failed.");
    Console.WriteLine("SQL scoped streaming export exceeded 1,000 records, with stable ordering and requested count.");

    // Retention is explicitly installed and invoked only in this disposable database.
    string maintenance = await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "registration-reporting-maintenance.sql"));
    await Execute(maintenance);
    await Execute("INSERT dbo.SpamShieldReportingRetentionSetting (DeploymentId,AnalyticsRetentionMonths) VALUES ('existing-finite-retention',13);");
    await Execute(maintenance);
    await Execute("IF NOT EXISTS (SELECT 1 FROM dbo.SpamShieldReportingRetentionSetting WHERE DeploymentId='existing-finite-retention' AND AnalyticsRetentionMonths=13) THROW 50035, 'Existing chart retention was changed by migration.', 1;");
    await Execute(@"CREATE USER [SpamShieldMaintenanceProbe] WITHOUT LOGIN;
ALTER ROLE [SpamShieldReportingMaintenance] ADD MEMBER [SpamShieldMaintenanceProbe];
DECLARE @now datetime2(7) = SYSUTCDATETIME();
DECLARE @base datetime2(7) = '2000-01-01T00:00:00';
DECLARE @hour datetime2(7) = DATEADD(hour,DATEDIFF(hour,@base,@now),@base);
INSERT INTO dbo.SpamShieldRegistrationEvent
    (DeploymentId,Scope,AttemptId,EventUtc,SchemaVersion,PolicyVersion,Outcome,VerificationAdmission,Completion,HasDetail,RepresentedAttempts)
VALUES ('retention-test','tenant-a','00000000-0000-0000-0000-000000000001',DATEADD(day,-32,@now),1,0,'Blocked','NotAttempted','Unknown',1,1),
       ('retention-test','tenant-a','00000000-0000-0000-0000-000000000002',DATEADD(day,-31,@now),1,0,'Blocked','NotAttempted','Unknown',1,1),
       ('retention-test','tenant-a','00000000-0000-0000-0000-000000000003',DATEADD(day,-29,@now),1,0,'Blocked','NotAttempted','Unknown',1,1),
       ('retention-other','tenant-a','00000000-0000-0000-0000-000000000001',DATEADD(day,-40,@now),1,0,'Blocked','NotAttempted','Unknown',1,1);
INSERT INTO dbo.SpamShieldRegistrationFinding (DeploymentId,Scope,AttemptId,Reason,Score,HardReject)
SELECT DeploymentId,Scope,AttemptId,'DisposableEmailDomain',65,1 FROM dbo.SpamShieldRegistrationEvent
WHERE DeploymentId IN ('retention-test','retention-other');
INSERT INTO dbo.SpamShieldRegistrationHourly (DeploymentId,Scope,HourUtc,Outcome,Recommendation,AttemptCount)
VALUES ('retention-test','tenant-a',DATEADD(month,-14,@hour),'Blocked','Reject',1),
       ('retention-test','tenant-a',DATEADD(month,-12,@hour),'Blocked','Reject',2),
       ('retention-test','tenant-a',DATEADD(day,-31,@hour),'Blocked','Reject',3),
       ('retention-other','tenant-a',DATEADD(month,-14,@hour),'Blocked','Reject',4);
INSERT INTO dbo.SpamShieldRegistrationReasonHourly (DeploymentId,Scope,HourUtc,Outcome,Reason,AttemptCount)
SELECT DeploymentId,Scope,HourUtc,Outcome,'DisposableEmailDomain',AttemptCount FROM dbo.SpamShieldRegistrationHourly
WHERE DeploymentId IN ('retention-test','retention-other');");
    await using var disabledReporting = SqlServerRegistrationReporting.Create(new RegistrationReportingOptions(),
        _ => null, SqlClientFactory.Instance);
    var retentionOps = new SqlServerRegistrationOperationsReader(disabledReporting, Connect, "retention-test", "tenant-a",
        analyticsMonths: 13, storageReader: Connect);
    var beforeCleanup = await retentionOps.ReadAsync();
    Require(beforeCleanup.Connection == ReportingConnectionHealth.Disabled && beforeCleanup.Delivery == null &&
        beforeCleanup.Retention is { ExpiredEvents: true, ExpiredHours: true, ExpiredReasons: true } &&
        beforeCleanup.Storage?.Count == 4 && beforeCleanup.Activity?.Total == 0,
        "Registration operations did not distinguish disabled delivery, retention backlog and empty activity.");
    await Execute(@"DECLARE @base datetime2(7)='2000-01-01T00:00:00';
DECLARE @hour datetime2(7)=DATEADD(hour,DATEDIFF(hour,@base,SYSUTCDATETIME())-2,@base);
INSERT INTO dbo.SpamShieldRegistrationHourly (DeploymentId,Scope,HourUtc,Outcome,Recommendation,AttemptCount)
VALUES ('operations-test','tenant-a',@hour,'RateLimited','Reject',7),
       ('operations-test','tenant-b',@hour,'RateLimited','Reject',999),
       ('operations-other','tenant-a',@hour,'RateLimited','Reject',999);
INSERT INTO dbo.SpamShieldRegistrationReasonHourly (DeploymentId,Scope,HourUtc,Outcome,Reason,AttemptCount)
VALUES ('operations-test','tenant-a',@hour,'RateLimited','HistoryCapacityReached',3),
       ('operations-test','tenant-b',@hour,'RateLimited','HistoryCapacityReached',999),
       ('operations-other','tenant-a',@hour,'RateLimited','HistoryCapacityReached',999);");
    var activeOps = await new SqlServerRegistrationOperationsReader(disabledReporting, Connect, "operations-test", "tenant-a")
        .ReadAsync();
    Require(activeOps.Activity is { Total: 7, VelocityCapacityAttempts: 3 } && activeOps.Storage == null && !activeOps.StorageRequested,
        "Registration operations reported activity outside its trusted scope or invented storage data.");
    // The application writer cannot run or impersonate maintenance. The dedicated
    // role can execute only the procedure, not issue arbitrary deletes or read state.
    await Execute(@"EXECUTE AS USER = 'SpamShieldWriterProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldPruneRegistrationReporting','OBJECT','EXECUTE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldReportingCleanupStatus','OBJECT','UPDATE'),0) <> 0
    THROW 50027, 'Writer unexpectedly has maintenance access.', 1;
REVERT;
EXECUTE AS USER = 'SpamShieldMaintenanceProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldPruneRegistrationReporting','OBJECT','EXECUTE'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldRegistrationEvent','OBJECT','DELETE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldState','OBJECT','SELECT'),0) <> 0
    THROW 50028, 'Incorrect maintenance privileges.', 1;
EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='retention-test', @AnalyticsRetentionMonths=13;
REVERT;
IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='retention-test') <> 3
 OR (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='retention-test') <> 3
 OR (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationReasonHourly WHERE DeploymentId='retention-test') <> 3
 OR EXISTS (SELECT 1 FROM dbo.SpamShieldReportingCleanupStatus WHERE DeploymentId='retention-test')
    THROW 50029, 'Dry-run changed reporting tables.', 1;");
    try
    {
        await Execute("EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='retention-test', @DetailRetentionDays=29, @DryRun=0;");
        throw new InvalidOperationException("Unsafe retention window was accepted.");
    }
    catch (SqlException ex) when (ex.Number == 50025) { }
    try
    {
        await Execute("EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='retention-test', @DetailRetentionDays=365, @AnalyticsRetentionMonths=2, @DryRun=0;");
        throw new InvalidOperationException("Inconsistent analytics retention was accepted.");
    }
    catch (SqlException ex) when (ex.Number == 50026) { }
    await Execute(@"EXECUTE AS USER = 'SpamShieldMaintenanceProbe';
EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='retention-test', @AnalyticsRetentionMonths=13, @BatchSize=1, @MaxBatchesPerTable=1, @DryRun=0;
REVERT;
IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='retention-test') <> 2
 OR (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationFinding WHERE DeploymentId='retention-test') <> 2
 OR (SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='retention-test') <> 5
 OR (SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationReasonHourly WHERE DeploymentId='retention-test') <> 5
    THROW 50030, 'Bounded retention or independent rollups failed.', 1;
EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='retention-test', @AnalyticsRetentionMonths=13, @DryRun=0;
EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='retention-test', @AnalyticsRetentionMonths=13, @DryRun=0;
IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='retention-test') <> 1
 OR NOT EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='retention-test' AND AttemptId='00000000-0000-0000-0000-000000000003')
 OR (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationFinding WHERE DeploymentId='retention-test') <> 1
 OR (SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='retention-test') <> 5
 OR (SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationReasonHourly WHERE DeploymentId='retention-test') <> 5
 OR (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='retention-other') <> 1
 OR (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationFinding WHERE DeploymentId='retention-other') <> 1
 OR (SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='retention-other') <> 4
 OR (SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationReasonHourly WHERE DeploymentId='retention-other') <> 4
    THROW 50031, 'Receipt, finding, rollup or deployment retention failed.', 1;");
    try
    {
        await new SqlServerRegistrationEventSink(Connect, "retention-test").RecordAsync(
            new RegistrationEvent(Guid.Parse("00000000-0000-0000-0000-000000000001"),
                "tenant-a", DateTimeOffset.UtcNow.AddDays(-32), RegistrationOutcome.Blocked));
        throw new InvalidOperationException("Expired replay recreated a deleted receipt.");
    }
    catch (SqlException ex) when (ex.Number == 50011) { }
    var afterCleanup = await retentionOps.ReadAsync();
    Require(afterCleanup.Retention is { HasBacklog: false },
        "Registration operations showed an expired backlog after cleanup or included another deployment.");
    var historicalHour = RegistrationReportQuery.Hour(DateTimeOffset.UtcNow.AddDays(-31));
    var historical = await new SqlServerRegistrationReportReader(Connect, "retention-test", "tenant-a")
        .ReadAsync(new RegistrationReportQuery(historicalHour.AddHours(-1), historicalHour.AddHours(2)));
    Require(historical.Rows.Count == 0 && historical.Hours.Sum(h => h.Attempts) == 3,
        "Dashboard lost historical hourly totals when details expired.");
    var maxEnd = RegistrationReportQuery.Hour(DateTimeOffset.UtcNow).AddHours(1);
    var maxHistory = await new SqlServerRegistrationReportReader(Connect, "retention-test", "tenant-a")
        .ReadAsync(new RegistrationReportQuery(maxEnd.AddMonths(-60), maxEnd, allRetained: true));
    Require(maxHistory.EffectiveFrom.HasValue && maxHistory.EffectiveFrom.Value < maxEnd.AddMonths(-11) &&
        maxHistory.Hours.Sum(h => h.Attempts) == 5 && maxHistory.MatchingDetails == 1,
        "Max reporting lost retained history or exposed another deployment.");
    Console.WriteLine("SQL reporting maintenance, least privilege, bounded expiry and stale replay checks passed.");

    // Managed retention is explicitly provisioned, with a distinct settings-only role.
    await Execute(@"CREATE USER [SpamShieldRetentionAdminProbe] WITHOUT LOGIN;
ALTER ROLE [SpamShieldReportingRetentionAdmin] ADD MEMBER [SpamShieldRetentionAdminProbe];
INSERT INTO dbo.SpamShieldReportingRetentionSetting (DeploymentId) VALUES ('managed-retention');
INSERT INTO dbo.SpamShieldRegistrationEvent
    (DeploymentId,Scope,AttemptId,EventUtc,SchemaVersion,PolicyVersion,Outcome,VerificationAdmission,Completion,HasDetail,RepresentedAttempts)
VALUES ('managed-retention','tenant-a','00000000-0000-0000-0000-000000000001',DATEADD(day,-40,SYSUTCDATETIME()),1,0,'Blocked','NotAttempted','Unknown',1,1),
       ('managed-retention','tenant-b','00000000-0000-0000-0000-000000000002',DATEADD(day,-29,SYSUTCDATETIME()),1,0,'Blocked','NotAttempted','Unknown',1,1);
DECLARE @hour datetime2(7)=DATEADD(hour,DATEDIFF(hour,'20000101',SYSUTCDATETIME()),'20000101');
INSERT INTO dbo.SpamShieldRegistrationHourly (DeploymentId,Scope,HourUtc,Outcome,Recommendation,AttemptCount)
VALUES ('managed-retention','tenant-a',DATEADD(day,-40,@hour),'Blocked','Reject',1),
       ('managed-retention','tenant-a',DATEADD(year,-7,@hour),'Blocked','Reject',4),
       ('managed-retention','tenant-b',DATEADD(year,-8,@hour),'Blocked','Reject',99);
INSERT INTO dbo.SpamShieldRegistrationReasonHourly (DeploymentId,Scope,HourUtc,Outcome,Reason,AttemptCount)
VALUES ('managed-retention','tenant-a',DATEADD(year,-7,@hour),'Blocked','DisposableEmailDomain',4);
EXECUTE AS USER = 'SpamShieldRetentionAdminProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldSaveReportingRetention','OBJECT','EXECUTE'),0) <> 1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldPruneRegistrationReporting','OBJECT','EXECUTE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldReportingRetentionSetting','OBJECT','UPDATE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldRegistrationEvent','OBJECT','DELETE'),0) <> 0
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldRegistrationEvent','OBJECT','SELECT'),0) <> 0
    THROW 50035, 'Retention administrator received excessive privileges.', 1;
EXEC dbo.SpamShieldSaveReportingRetention @DeploymentId='managed-retention', @ExpectedRevision=1,
    @DetailRetentionDays=60, @ConfirmShortening=0, @Actor='admin-role-test';
REVERT;
EXECUTE AS USER = 'SpamShieldWriterProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldSaveReportingRetention','OBJECT','EXECUTE'),0) <> 0
    THROW 50035, 'Writer can alter retention settings.', 1;
REVERT;
EXECUTE AS USER = 'SpamShieldMaintenanceProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldSaveReportingRetention','OBJECT','EXECUTE'),0) <> 0
    THROW 50035, 'Maintenance role can alter retention settings.', 1;
REVERT;");
    var managedStore = new SqlServerReportingRetentionSettingsStore(Connect, "managed-retention");
    var managed = await managedStore.ReadAsync();
    Require(managed is { DetailDays: 60, Version: 2, AnalyticsMonths: 0 }, "Managed settings were not persisted.");
    Require(await managedStore.TrySaveAsync(1, 30, true, "admin") == null, "Stale retention revision was accepted.");
    Require(await managedStore.TrySaveAsync(2, 30, false, "admin") == null, "Unconfirmed shortening was accepted.");
    // An unrelated reporting reader can take a public lock with the same name,
    // but cannot enter the dedicated retention lock namespace.
    await Execute(@"EXECUTE AS USER = 'SpamShieldReaderProbe';
DECLARE @protected int = -999;
BEGIN TRY
    EXEC @protected=sys.sp_getapplock @Resource=N'SpamShield.Reporting.Retention.managed-retention',
        @LockMode='Exclusive', @LockOwner='Session', @LockTimeout=0, @DbPrincipal='SpamShieldReportingRetentionLock';
END TRY
BEGIN CATCH
    SET @protected=-999;
END CATCH;
IF @protected>=0
BEGIN
    EXEC sys.sp_releaseapplock @Resource=N'SpamShield.Reporting.Retention.managed-retention',
        @LockOwner='Session', @DbPrincipal='SpamShieldReportingRetentionLock';
    REVERT;
    THROW 50035, 'Ordinary reader obtained the protected retention lock.', 1;
END;
REVERT;");
    using (var publicConnection = Connect())
    {
        await publicConnection.OpenAsync();
        using var publicHold = publicConnection.CreateCommand();
        publicHold.CommandText = @"DECLARE @r int;
EXEC @r=sys.sp_getapplock @Resource=N'SpamShield.Reporting.Retention.managed-retention',
    @LockMode='Exclusive', @LockOwner='Session', @LockTimeout=0, @DbPrincipal='public';
IF @r<0 THROW 50035, 'Could not obtain public test lock.', 1;";
        await publicHold.ExecuteNonQueryAsync();
        try
        {
            Require((await managedStore.TrySaveAsync(2, 60, false, "admin")) is { Version: 2 },
                "A public lock interfered with the protected namespace.");
        }
        finally
        {
            publicHold.CommandText = @"EXEC sys.sp_releaseapplock @Resource=N'SpamShield.Reporting.Retention.managed-retention',
    @LockOwner='Session', @DbPrincipal='public';";
            await publicHold.ExecuteNonQueryAsync();
        }
    }
    // A separate cleanup session holding the deployment lock must prevent a
    // settings save until it finishes. This makes the ordering test deterministic.
    using (var lockConnection = Connect())
    {
        await lockConnection.OpenAsync();
        using var hold = lockConnection.CreateCommand();
        hold.CommandText = @"DECLARE @r int;
EXEC @r=sys.sp_getapplock @Resource=N'SpamShield.Reporting.Retention.managed-retention',
    @LockMode='Exclusive', @LockOwner='Session', @LockTimeout=2000, @DbPrincipal='SpamShieldReportingRetentionLock';
IF @r<0 THROW 50035, 'Could not obtain test lock.', 1;";
        await hold.ExecuteNonQueryAsync();
        try
        {
            try
            {
                await managedStore.TrySaveAsync(2, 30, true, "admin");
                throw new InvalidOperationException("Settings save bypassed active cleanup lock.");
            }
            catch (SqlException ex) when (ex.Number == 50027) { }
        }
        finally
        {
            hold.CommandText = @"EXEC sys.sp_releaseapplock @Resource=N'SpamShield.Reporting.Retention.managed-retention',
    @LockOwner='Session', @DbPrincipal='SpamShieldReportingRetentionLock';";
            await hold.ExecuteNonQueryAsync();
        }
    }
    Require((await managedStore.ReadAsync()).DetailDays == 60, "Busy save changed settings.");
    var missingManaged = await new SqlServerRegistrationOperationsReader(disabledReporting, Connect, "retention-other", "tenant-a",
        useSavedRetentionSettings: true).ReadAsync();
    Require(missingManaged.Retention == null, "Missing managed settings were reported as a default.");

    var managedOperations = new SqlServerRegistrationOperationsReader(disabledReporting, Connect, "managed-retention", "tenant-a",
        useSavedRetentionSettings: true);
    Require((await managedOperations.ReadAsync()) is { Retention: { DetailDays: 60, HasBacklog: false }, Cleanup: { LastSuccessfulUtc: null } },
        "Operations did not use the saved retention interval.");
    try
    {
        await Execute("EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='managed-retention', @DryRun=0;");
        throw new InvalidOperationException("Legacy cleanup bypassed managed retention.");
    }
    catch (SqlException ex) when (ex.Number == 50028) { }
    try
    {
        await Execute("EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='retention-other', @UseSavedSettings=1, @DryRun=0;");
        throw new InvalidOperationException("Unprovisioned managed cleanup fell back to a default.");
    }
    catch (SqlException ex) when (ex.Number == 50028) { }
    await Execute(@"EXECUTE AS USER = 'SpamShieldMaintenanceProbe';
EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='managed-retention', @UseSavedSettings=1, @DryRun=0;
REVERT;
IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='managed-retention') <> 2
    THROW 50035, 'Managed cleanup deleted records inside the saved 60-day window.', 1;");
    var cleanup60 = (await managedOperations.ReadAsync()).Cleanup;
    Require(cleanup60 is { LastSuccessfulUtc: not null, MatchesCurrentSettings: true },
        "Successful cleanup was not recorded with its settings.");
    await Execute(@"EXECUTE AS USER = 'SpamShieldMaintenanceProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldReportingCleanupStatus','OBJECT','UPDATE'),0)<>0
    THROW 50035, 'Maintenance identity has direct cleanup status write access.', 1;
REVERT;
EXECUTE AS USER = 'SpamShieldReaderProbe';
IF ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldReportingCleanupStatus','OBJECT','SELECT'),0)<>1
 OR ISNULL(HAS_PERMS_BY_NAME('dbo.SpamShieldReportingCleanupStatus','OBJECT','UPDATE'),0)<>0
    THROW 50035, 'Incorrect reporting reader cleanup status privileges.', 1;
REVERT;");
    Require((await managedStore.TrySaveAsync(2, 30, true, "admin")) is { DetailDays: 30, Version: 3 }, "Confirmed settings update failed.");
    Require((await managedOperations.ReadAsync()) is { Retention: { DetailDays: 30, ExpiredEvents: true }, Cleanup: { MatchesCurrentSettings: false } },
        "Operations did not reflect the new cutoff.");
    await Execute(@"IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='managed-retention') <> 2
    THROW 50035, 'Saving settings deleted a registration.', 1;
DECLARE @before datetime2(7)=(SELECT LastSuccessfulUtc FROM dbo.SpamShieldReportingCleanupStatus WHERE DeploymentId='managed-retention');
EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='managed-retention', @UseSavedSettings=1;
IF NOT EXISTS(SELECT 1 FROM dbo.SpamShieldReportingCleanupStatus WHERE DeploymentId='managed-retention' AND LastSuccessfulUtc=@before AND SettingsRevision=2)
    THROW 50035, 'Dry run incorrectly changed cleanup status.', 1;
IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='managed-retention') <> 2
    THROW 50035, 'Managed dry run deleted a registration.', 1;
EXECUTE AS USER = 'SpamShieldMaintenanceProbe';
EXEC dbo.SpamShieldPruneRegistrationReporting @DeploymentId='managed-retention', @UseSavedSettings=1, @DryRun=0;
REVERT;
IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='managed-retention') <> 1
 OR NOT EXISTS (SELECT 1 FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='managed-retention' AND Scope='tenant-b')
 OR (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='retention-other') <> 1
 OR (SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='managed-retention') <> 104
 OR (SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationReasonHourly WHERE DeploymentId='managed-retention') <> 4
    THROW 50035, 'Managed retention deleted fresh/foreign records or erased retained chart history.', 1;");
    var cleanup30 = (await managedOperations.ReadAsync()).Cleanup;
    Require(cleanup30 is { LastSuccessfulUtc: not null, MatchesCurrentSettings: true } &&
        cleanup30.LastSuccessfulUtc.GetValueOrDefault() >= cleanup60!.LastSuccessfulUtc.GetValueOrDefault(),
        "Cleanup status did not advance to the new settings.");
    var allTimeQuery = new RegistrationReportQuery(RegistrationReportQuery.EarliestReportingHour, maxEnd, allRetained: true);
    var allTimeHistory = await new SqlServerRegistrationReportReader(Connect, "managed-retention", "tenant-a").ReadAsync(allTimeQuery);
    Require(allTimeHistory.EffectiveFrom < maxEnd.AddYears(-6) && allTimeHistory.Hours.Sum(h => h.Attempts) == 5,
        "All time excluded old chart totals or included another scope.");
    Require(allTimeQuery.ResolveRetainedRange(allTimeHistory.EffectiveFrom).EffectiveInterval == RegistrationReportInterval.Yearly,
        "Long all-time chart did not group by year.");
    Console.WriteLine("SQL managed retention: least privilege, persisted revisions, managed-only scheduling, dry run, and retained chart counts passed.");


    await SqlServerSmokeProbe.RunAsync(Connect, "test-snapshot");
    await SqlServerSmokeProbe.RunAsync(Connect, "test-indexed", indexedGuard: true);

    byte[] guardKey = RandomNumberGenerator.GetBytes(32), challengeKey = RandomNumberGenerator.GetBytes(32);
    // Reauthenticate actual SQL snapshots without resetting a consumed permit or live challenge.
    var rotationPolicy = new VerificationGuardOptions { IpQuota = new(1, TimeSpan.FromMinutes(5)) };
    var rotationRequest = new VerificationRequest("rotate@example.org", IPAddress.Parse("192.0.2.89"));
    var oldRotationWorker = new SqlServerVerificationServices(Connect, "test-key-rotation",
        guardKey, challengeKey, rotationPolicy);
    var rotationIssue = oldRotationWorker.Challenges.TryIssue("rotation-pending", rotationRequest);
    Require(rotationIssue.Status == ChallengeIssueStatus.Issued, "Initial rotation challenge failed.");
    string rotationCode = rotationIssue.TakeDeliveryCode() ?? throw new InvalidOperationException("Missing synthetic code.");
    byte[] snapshotKey = RandomNumberGenerator.GetBytes(32);
    var rekey = SqlServerVerificationServices.CreateWithSnapshotAuthentication(Connect, "test-key-rotation",
        guardKey, challengeKey, new SqlSnapshotAuthenticationKeys(snapshotKey, allowLegacyIdentityKeys: true), rotationPolicy);
    Require(rekey.TryReauthenticateSnapshots() == (true, true), "SQL snapshot reauthentication failed.");
    Require(oldRotationWorker.Guard.TryAcquire(rotationRequest).Decision == VerificationDecision.StoreUnavailable,
        "Legacy authentication key remained accepted.");
    var rotated = SqlServerVerificationServices.CreateWithSnapshotAuthentication(Connect, "test-key-rotation",
        guardKey, challengeKey, new SqlSnapshotAuthenticationKeys(snapshotKey), rotationPolicy);
    Require(rotated.Guard.TryAcquire(rotationRequest).Decision == VerificationDecision.RateLimited,
        "Reauthentication reset the quota.");
    Require(rotated.Challenges.TryVerify("rotation-pending", "default", "rotate@example.org",
        rotationIssue.ChallengeId!.Value, rotationCode) == ChallengeVerificationStatus.Verified,
        "Reauthentication invalidated a live challenge.");
    Console.WriteLine("SQL storage: least-privilege grants and snapshot authentication rotation passed.");

    // Verify actual SQL persistence across workers, including the reservation policy fence.
    foreach (var deployment in new[] { "test-reserve-snapshot", "test-reserve-indexed" })
    {
        var oldPolicy = new VerificationGuardOptions { SustainedScopeQuota = new(5, TimeSpan.FromDays(1)) };
        var observed = new List<VerificationBudgetObservation>();
        var nextPolicy = new VerificationGuardOptions
        {
            SustainedScopeQuota = new(5, TimeSpan.FromDays(1)), ReservedCapacityPercent = 20,
            OnBudgetObserved = observed.Add
        };
        var challengeOptions = new ChallengeOptions { MaximumIssues = 1 };
        SqlServerVerificationServices Worker(VerificationGuardOptions policy) => deployment == "test-reserve-indexed"
            ? SqlServerVerificationServices.CreateIndexedGuard(Connect, deployment, guardKey, challengeKey, policy, challengeOptions)
            : new SqlServerVerificationServices(Connect, deployment, guardKey, challengeKey, policy, challengeOptions);
        var source = IPAddress.Parse("192.0.2.82");
        var firstRequest = new VerificationRequest("first@example.org", source);
        var first = Worker(oldPolicy).Challenges.TryIssue("first", firstRequest);
        Require(first.Status == ChallengeIssueStatus.Issued, "Initial challenge failed.");
        for (int i = 0; i < 6; i++)
            Require(Worker(oldPolicy).Challenges.TryIssue("first", firstRequest).Status == ChallengeIssueStatus.IssueLimit,
                "Known denied resend was not refused.");
        for (int i = 0; i < 3; i++)
            Require(Worker(oldPolicy).Guard.TryAcquire(new VerificationRequest($"reserve{i}@example.org", source)).CanSend,
                "Denied resend consumed a shared permit.");
        var next = Worker(nextPolicy);
        var normal = new VerificationRequest("ordinary@example.org", source);
        Require(next.Guard.TryAcquire(normal).Decision == VerificationDecision.StoreUnavailable, "New reserve policy was not fenced.");
        Require(observed.Count == 0, "Fenced policy emitted a budget observation.");
        Require(next.TryUpdateGuardLimits(oldPolicy), "Reserve policy migration failed.");
        Require(Worker(oldPolicy).Guard.TryAcquire(normal).Decision == VerificationDecision.StoreUnavailable, "Old worker was not fenced.");
        var pressure = Worker(nextPolicy).Guard.TryAcquire(normal);
        Require(pressure.ReservedCapacityReached && pressure.Dimension == VerificationDimension.SustainedScope && !pressure.CanSend,
            "Ordinary registration used reserved capacity.");
        Require(observed.Count == 1 && observed[0].Dimension == VerificationDimension.SustainedScope &&
            observed[0].UsedPermits == 4 && observed[0].OrdinaryRemaining == 0 && observed[0].HardRemaining == 1,
            "Migrated shared budget count did not match stored permits.");
        var trusted = VerificationRequest.ForTrustedContinuation("approved@example.org", IPAddress.Parse("192.0.2.83"));
        Require(Worker(nextPolicy).Guard.TryAcquire(trusted).CanSend, "Trusted continuation could not use remaining capacity.");
        Require(!next.Guard.TryAcquire(trusted).CanSend, "Trusted continuation exceeded the hard cap.");
        Require(observed.Last().UsedPermits == 5 && observed.Last().HardRemaining == 0 &&
            observed.Last().Dimension == VerificationDimension.SustainedScope,
            "Hard quota observation did not include the committed continuation.");
    }
    Console.WriteLine("SQL verification abuse: denied resends preserve capacity, reserve migration fences old workers, and trusted continuations respect hard quotas; observations match committed permits.");

    // Synthetic corruption under the migration principal: an initialized header
    // must never be interpreted as a new deployment, even without child rows.
    foreach (var deployment in new[] { "test-seal-snapshot", "test-seal-indexed" })
    {
        bool indexed = deployment == "test-seal-indexed";
        var services = indexed
            ? SqlServerVerificationServices.CreateIndexedGuard(Connect, deployment, guardKey, challengeKey)
            : new SqlServerVerificationServices(Connect, deployment, guardKey, challengeKey);
        var sealRequest = new VerificationRequest("seal@example.org", IPAddress.Parse("192.0.2.79"));
        var issued = services.Challenges.TryIssue("synthetic-pending", sealRequest);
        Require(issued.Status == ChallengeIssueStatus.Issued && issued.ChallengeId.HasValue, "Initial sealed challenge failed.");
        var code = issued.TakeDeliveryCode() ?? throw new InvalidOperationException("Missing test code.");
        // Deployment is one of two constant synthetic IDs above.
        await Execute($"UPDATE dbo.SpamShieldState SET Payload=0x WHERE DeploymentId='{deployment}' AND StateKind=2;");
        Require(services.Challenges.TryVerify("synthetic-pending", "default", "seal@example.org",
            issued.ChallengeId!.Value, code) == ChallengeVerificationStatus.StoreUnavailable, "Blanked challenge was accepted.");
        if (indexed) await Execute("DELETE FROM dbo.SpamShieldGuardRecord WHERE DeploymentId='test-seal-indexed';");
        await Execute($"UPDATE dbo.SpamShieldState SET Payload=0x WHERE DeploymentId='{deployment}' AND StateKind=1;");
        Require(services.Guard.TryAcquire(sealRequest).Decision == VerificationDecision.StoreUnavailable,
            "Blanked guard was reinitialized.");
    }

    var options = new VerificationGuardOptions { IpQuota = new(1, TimeSpan.FromMinutes(5)) };
    SqlServerVerificationServices FaultWorker() => SqlServerVerificationServices.CreateIndexedGuard(Connect,
        "test-faults", guardKey, challengeKey, options, commandTimeoutSeconds: 1);
    var request = new VerificationRequest("fault@example.org", IPAddress.Parse("192.0.2.80"));

    // Hold the exact header-row lock independently. No send may be admitted while locked.
    using (var connection = Connect())
    {
        await connection.OpenAsync();
        using var tx = connection.BeginTransaction();
        using var command = connection.CreateCommand();
        command.Transaction = tx;
        command.CommandText = "SELECT Payload FROM dbo.SpamShieldState WITH (UPDLOCK,HOLDLOCK) WHERE DeploymentId='test-faults' AND StateKind=1;";
        await command.ExecuteScalarAsync();
        Require(FaultWorker().Guard.TryAcquire(request).Decision == VerificationDecision.StoreUnavailable, "Lock timeout did not fail closed.");
        tx.Rollback();
    }
    // Force a server-side failure after record writes, but before header update/commit.
    // The trigger is test-only and must never be installed in a host database.
    await Execute(@"CREATE TRIGGER dbo.SpamShieldTestAbort ON dbo.SpamShieldState AFTER UPDATE AS
BEGIN
IF EXISTS (SELECT 1 FROM inserted WHERE DeploymentId='test-faults' AND StateKind=1)
    THROW 50002, 'Synthetic transaction abort', 1;
END;");
    Require(FaultWorker().Guard.TryAcquire(request).Decision == VerificationDecision.StoreUnavailable, "Database abort did not fail closed.");
    await Execute("DROP TRIGGER dbo.SpamShieldTestAbort;");
    Require(FaultWorker().Guard.TryAcquire(request).CanSend, "Failed transaction consumed quota or retained records.");
    Require(FaultWorker().Guard.TryAcquire(request).Decision == VerificationDecision.RateLimited, "Committed quota missing.");

    // Independent service instances share actual database state. Small synthetic contention
    // checks measure behavior without a machine-specific throughput or latency threshold.
    var loadOptions = new VerificationGuardOptions
    {
        IpQuota = new(8, TimeSpan.FromMinutes(5)), SustainedSourceQuota = new(1000, TimeSpan.FromDays(1)),
        ScopeQuota = new(1000, TimeSpan.FromMinutes(1)), ApplicationQuota = new(1000, TimeSpan.FromMinutes(1))
    };
    foreach (var deployment in new[] { "test-load-snapshot", "test-load-indexed" })
    {
        var services = Enumerable.Range(0, 4).Select(_ => deployment == "test-load-indexed"
            ? SqlServerVerificationServices.CreateIndexedGuard(Connect, deployment, guardKey, challengeKey, loadOptions, commandTimeoutSeconds: 5)
            : new SqlServerVerificationServices(Connect, deployment, guardKey, challengeKey, loadOptions, commandTimeoutSeconds: 5)).ToArray();
        var admissions = await LoadProbe.MeasureAsync(deployment + " mixed verification admission", 64, 4, i =>
            services[i % services.Length].Guard.TryAcquire(new VerificationRequest($"load{i}@example.org",
                IPAddress.Parse(i % 2 == 0 ? "192.0.2.81" : $"192.0.2.{100 + i}"))).Decision);
        Console.WriteLine($"  Allowed={admissions.Count(x => x == VerificationDecision.Allowed)}, rate limited={admissions.Count(x => x == VerificationDecision.RateLimited)}, storage unavailable={admissions.Count(x => x == VerificationDecision.StoreUnavailable)}");
        Require(admissions.Where((_, i) => i % 2 == 1).All(x => x == VerificationDecision.Allowed) &&
            admissions.Where((_, i) => i % 2 == 0).Count(x => x == VerificationDecision.Allowed) == 8 &&
            admissions.Where((_, i) => i % 2 == 0).Count(x => x == VerificationDecision.RateLimited) == 24,
            "Concurrent SQL guard quota or availability regression.");

        const string loadRecipient = "challenge-load@example.org";
        var issued = services[0].Challenges.TryIssue("load-pending", new VerificationRequest(loadRecipient, IPAddress.Parse("192.0.2.80")));
        Require(issued.Status == ChallengeIssueStatus.Issued, "SQL load challenge setup failed.");
        var challengeId = issued.ChallengeId ?? throw new InvalidOperationException("Missing SQL load challenge ID.");
        var loadCode = issued.TakeDeliveryCode() ?? throw new InvalidOperationException("Missing SQL load code.");
        var outcomes = await LoadProbe.MeasureAsync(deployment + " concurrent challenge redemption", 16, 4,
            i => services[i % services.Length].Challenges.TryVerify("load-pending", "default", loadRecipient, challengeId, loadCode));
        Console.WriteLine($"  Verified={outcomes.Count(x => x == ChallengeVerificationStatus.Verified)}, already verified={outcomes.Count(x => x == ChallengeVerificationStatus.AlreadyVerified)}");
        Require(outcomes.Count(x => x == ChallengeVerificationStatus.Verified) == 1 &&
            outcomes.Count(x => x == ChallengeVerificationStatus.AlreadyVerified) == 15,
            "Concurrent SQL challenge redemption regression.");
    }
    await CapacityLoadProbe.RunAsync(Connect, guardKey, challengeKey, capacityProbe.Capacity, capacityProbe.Operations, capacityProbe.Workers);
    Console.WriteLine("Real SQL Server integration checks passed.");
}
finally
{
    SqlConnection.ClearAllPools();
    var builder = new SqlConnectionStringBuilder(connectionString);
    string database = builder.InitialCatalog;
    if (database.StartsWith("SpamShieldTest_", StringComparison.Ordinal))
    {
        builder.InitialCatalog = "master";
        using var connection = new SqlConnection(builder.ConnectionString);
        await connection.OpenAsync();
        using var cleanup = connection.CreateCommand();
        cleanup.CommandText = "ALTER DATABASE [" + database + "] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [" + database + "];";
        await cleanup.ExecuteNonQueryAsync();
    }
}

async Task Execute(string sql)
{
    using var connection = Connect();
    await connection.OpenAsync();
    using var command = connection.CreateCommand();
    command.CommandText = sql;
    await command.ExecuteNonQueryAsync();
}

static void Require(bool condition, string failure)
{
    if (!condition) throw new InvalidOperationException(failure);
}
