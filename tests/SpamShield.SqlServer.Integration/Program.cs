using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using Microsoft.Data.SqlClient;
using SpamShield.Examples;
using SpamShield;
using SpamShield.Events;
using SpamShield.SqlServer;
using SpamShield.Verification;
using SpamShield.Challenges;
using SpamShield.Turnstile;

// Deliberately refuse any non-local endpoint. The CI job starts an ephemeral,
// synthetic SQL Server. Never point this harness at a company database.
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
       ('test-faults',1,0x),('test-faults',2,0x),('test-load',1,0x),('test-load',2,0x),
       ('test-seal-snapshot',1,0x),('test-seal-snapshot',2,0x),
       ('test-seal-indexed',1,0x),('test-seal-indexed',2,0x);";
        await rows.ExecuteNonQueryAsync();
    }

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
        Enabled = true, DeploymentId = "configured-reporting", IncludeMaskedContacts = true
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
    }
    finally
    {
        await configuredReporting.DisposeAsync();
    }
    Require(configuredReporting.GetCounters() == new ReportingCounters(1, 0, 0, 0), "Configured reporting did not drain successfully.");
    using (var connection = Connect())
    {
        await connection.OpenAsync();
        using var query = connection.CreateCommand();
        query.CommandText = @"SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent
WHERE DeploymentId='configured-reporting' AND Scope='tenant-a' AND MaskedEmail='***@example.org' AND MaskedPhone='***7061';";
        Require(Convert.ToInt32(await query.ExecuteScalarAsync()) == 1, "Reporting configuration did not preserve masked contact opt-in.");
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

    await SqlServerSmokeProbe.RunAsync(Connect, "test-snapshot");
    await SqlServerSmokeProbe.RunAsync(Connect, "test-indexed", indexedGuard: true);

    byte[] guardKey = RandomNumberGenerator.GetBytes(32), challengeKey = RandomNumberGenerator.GetBytes(32);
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

    // Small measured baseline only; this is not a production p99 claim.
    var loadOptions = new VerificationGuardOptions
    {
        IpQuota = new(1000, TimeSpan.FromMinutes(5)), SustainedSourceQuota = new(1000, TimeSpan.FromDays(1)), ScopeQuota = new(1000, TimeSpan.FromMinutes(1)),
        ApplicationQuota = new(1000, TimeSpan.FromMinutes(1))
    };
    var load = SqlServerVerificationServices.CreateIndexedGuard(Connect, "test-load", guardKey, challengeKey, loadOptions);
    var times = new List<double>();
    for (int i = 0; i < 100; i++)
    {
        var sw = Stopwatch.StartNew();
        Require(load.Guard.TryAcquire(new VerificationRequest($"load{i}@example.org", IPAddress.Parse("192.0.2.81"))).CanSend,
            "Synthetic load admission failed.");
        times.Add(sw.Elapsed.TotalMilliseconds);
    }
    times.Sort();
    Console.WriteLine($"Indexed SQL sequential baseline (100 admissions): p99={times[98]:F1} ms; not a capacity benchmark.");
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
