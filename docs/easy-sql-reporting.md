# Easy SQL Server registration reporting

This optional helper configures **reporting**, not the enforcement, replay, challenge or verification guard state stores. It works with the existing SpamShield.SqlServer package and the host's approved ADO.NET SQL Server provider. It does not install a database, connect at startup, change detector mode, or modify application/customer tables. Start with a disposable dev or staging database. Confirm the host can reference the net6.0 SQL Server library and its chosen provider before integrating it; the current examples use .NET 10.

## 1. Prepare the reporting database once

1. Have a database administrator create or choose an isolated reporting database. Double-check the database selection in the SQL editor. Do not run these steps in master or an unapproved customer database.
2. As the migration administrator, run `registration-events-schema.sql` in that database, then `registration-reporting-roles.sql`. Both scripts are included in the SpamShield.SqlServer package under `tools/`, or in `src/SpamShield.SqlServer/` in the repository. They are explicit, additive setup scripts for this schema, not automatic schema upgrade tools.
3. Have the administrator provision the application's normal reporting database user using the organization's chosen authentication method. Assign only the required role, e.g. `ALTER ROLE [SpamShieldReportingWriter] ADD MEMBER [YourExistingReportingUser];` (replace the identifier with the actual existing user). Do not give the writer `db_owner`, migration credentials or access to existing customer/verification tables. Use a different privileged identity for retention and schema changes. For the read-only dashboard, the optional `SpamShieldReportingReader` role grants SELECT on these four tables only. The roles do not remove existing privileges or memberships; review them before use. They are not tenant isolation: hosts must authorize staff and filter every read by trusted deployment and scope.

The writer is intentionally not allowed to delete or change the schema. No automatic DDL, user creation, login creation, permissions elevation or production database changes are performed by the helper. If the tables already exist, check their actual schema against the source script; running a create-if-missing script is not an upgrade for incompatible tables.

## 2. Configure your application

Example `appsettings.json` section (off by default; no passwords or connection strings in checked-in settings):

```json
{
  "SpamShield": {
    "RegistrationReporting": {
      "Enabled": false,
      "ConnectionStringName": "SpamShield",
      "DeploymentId": "staging-reporting",
      "IncludeMaskedContacts": false,
      "BufferCapacity": 1024,
      "WriteBatchSize": 16,
      "CommandTimeoutSeconds": 5,
      "WriteTimeoutSeconds": 5,
      "ShutdownTimeoutSeconds": 10,
      "RateLimitAggregationSeconds": 60,
      "MaxRateLimitAggregationBuckets": 256
    }
  }
}
```

Use the host's secure configuration provider to supply the named connection string (for ASP.NET Core with the default configuration system, `ConnectionStrings__SpamShield` is the corresponding environment variable name). Review server/database selection, provider TLS/certificate validation, connect timeout and credentials with the administrator. Do not commit secrets or enable trust bypasses for production. Choose a stable, non-personal deployment ID unique to the reporting deployment (1–64 ASCII letters, numbers, underscores or hyphens). Set Enabled to true **only** in the intended staging environment after provisioning. The credential is resolved once per instance; recreate the instance on configuration changes or secret rotation.

### ASP.NET Core example

Use the host's approved SQL provider and package version (here the host already references Microsoft.Data.SqlClient). Add one singleton via a factory so dependency injection owns its async disposal. Adapt this snippet to your host's validated configuration and startup policy.

```csharp
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using SpamShield.Events;
using SpamShield.SqlServer;

// In your existing program, after builder construction:
builder.Services.AddSingleton(sp =>
{
    var configuration = sp.GetRequiredService<IConfiguration>();
    var options = configuration.GetSection("SpamShield:RegistrationReporting")
        .Get<RegistrationReportingOptions>() ?? new RegistrationReportingOptions();
    return SqlServerRegistrationReporting.Create(options,
        name => configuration.GetConnectionString(name), SqlClientFactory.Instance);
});
```

Resolve the singleton once during controlled startup to catch configuration errors before serving requests. Disabled configuration does not look up the connection string, open a connection, or start a worker. Enabled configuration with invalid limits/deployment or a missing connection string throws a fixed configuration error; validate this in staging. A host that requires non-disruptive deployment should catch configuration failures in its own startup policy, explicitly keep reporting disabled and alert operators, rather than accidentally failing signup or silently continuing without telemetry. Never change guard, challenge or detector policy based on this setting. The helper itself does not implement automatic fallback or reload for bad configuration. It does not connect until capture work is dispatched or an operator explicitly requests a probe.

At the end of a registration attempt (after the trusted application has determined the **actual** outcome), inject/use the singleton:

```csharp
// Existing application values from authenticated/server-owned registration processing:
_ = reporting.Capture(attemptId, trustedScope, DateTimeOffset.UtcNow,
    actualOutcome, registrationContext, detectionResult, verificationAdmission);
```

Derive scope and attempt ID on the server, keep one observation per attempt, use a stable ID for replay, and use the actual host outcome rather than equating a detector recommendation with a rejected registration. This call only builds a bounded observation and tries to enqueue it; it never waits for or queries the database. Its Disabled/Queued/Dropped/InvalidEvent result is **not** an admission decision or delivery confirmation. Only asynchronous writes that commit contribute to stored totals. Use the explicit `CaptureRateLimited(trustedScope, DateTimeOffset.UtcNow)` API instead of Capture for high-volume edge rejections when one observation per attempt is guaranteed (see [reporting retention and storage management](reporting-retention.md)). Never call the reporting helper for verification resends as though they are registrations.

## 3. Verify without inserting data

From a trusted operator console or a staff-only operational health check, run:

```csharp
var status = await reporting.CheckAsync(cancellationToken);
var counters = reporting.GetCounters();
var attemptCounters = reporting.GetAttemptCounters();
```

The probe checks that a connection opens, the four user tables are visible, the configured database identity has the required table-level permissions, and the required columns can be selected without fetching any data. It writes no test row and installs nothing. Results are fixed categorical values:

- Disabled: explicitly disabled.
- ConnectionUnavailable / ProbeTimedOut: check the configured database, TLS, credentials, network and provider timeouts without printing secrets.
- SchemaMissingOrInaccessible: missing or inaccessible tables/columns, or a failed metadata/column check. Check the intended database and provisioning with the administrator.
- InsufficientWriterPermissions: visible tables but missing required writer permissions.
- SchemaAndWriterPermissionsAvailable: the limited read-only probe passed. **Not a guarantee of compatible types, constraints, successful transactions, appropriate permissions, retention, or production readiness.**

Do not expose this diagnostic or metrics directly to anonymous callers or run it on the signup request path. The configured command timeout applies to probe commands; the write timeout also bounds the probe cancellation budget. Cancellation is cooperative and dependent on the provider. Caller cancellation propagates. Check counters periodically, alert when Failed, Dropped or InvalidEvents increase, and monitor last successful writes separately in the host. Use the weighted attempt counters to detect loss of aggregated batches, including pre-dispatch bucket overflow. Counters are process-local observations (not persisted aggregate totals); an ambiguous commit can be counted as failed even if a row was committed. No exception payload, secret, or raw contact is returned by the diagnostic.

## 4. Outages, privacy and shutdown

During a SQL outage, registration enforcement remains independent of reporting; bounded queues absorb modest pressure and record losses instead of waiting on SQL. Reporting may undercount. The worker has separate bounded ordinary and rate-limit queues and no durable retry log. The worker alternates between the two queues when both have work. SQL reporting takes up to WriteBatchSize available receipts in a single transaction (default 16, allowed 1–64). It does not wait for a batch to fill; 1 restores single-receipt writes. The transaction inserts receipts in scope/SQL GUID order, inserts findings for new receipts only, and combines matching hourly outcome and reason totals before updating each set in a fixed key order. This reduces shared lock-order conflicts and the number of counter updates. All changes still commit atomically, including weighted rate-limit receipts. A confirmed SQL Server error 1205 during statements (before commit) retries the entire batch once on a fresh connection with the same immutable IDs, within the original cancellation budget; the retry is supported for Microsoft.Data.SqlClient and System.Data.SqlClient. A second deadlock, non-deadlock database error, cancellation, or uncertain commit is not automatically retried. Failed or uncertain writes count all affected receipts and represented attempts as failed. Index/range locks, retention, legacy writers and external transactions can still contend or deadlock; ordered keys are not a guarantee. Upgrade all writers together, and consider WriteBatchSize=1 to reduce lock duration if staging reveals contention. Measure representative load and deadlines. No schema change is needed. After producers stop on shutdown, the configured helper flushes rate-limit aggregation and drains admitted reports for up to the shutdown cancellation deadline, requests cancellation of any active write and counts queued abandoned events as dropped. Actual shutdown time depends on provider cancellation and I/O timeouts; it is not a hard process deadline. Abrupt termination may lose queued events. A host must monitor these limitations and measure representative load before enabling reporting.

Default SQL events contain no contact values; masked contact opt-in stores only the email domain and phone/cell last four digits, still personal data. It does not honor or change the separate demo dashboard's IncludeContactDetailsInDashboard setting. No raw email, phone, address, IP, token, code, or password is stored by this helper. Keep scope IDs opaque. Configure retention and cleanup before real traffic as described in [reporting retention and storage management](reporting-retention.md). Cleanup is an explicit DBA-managed procedure and schedule, never application startup work.

## 5. Validate locally before CompuDance integration

Run the normal locked restore, release build and xUnit tests. The existing GitHub SQL Server integration job uses a disposable local SQL Server and additionally checks the new configured helper, absent/installed schema, role grants, bounded dispatch, and masked contact opt-in. The role check uses test users without logins in the ephemeral database. The configured event write in that harness uses the test administrator, not a host's real restricted login: stage a write with the actual least-privilege writer identity before deploying. The test harness deliberately targets a local synthetic SQL instance and is not a database installer.

See [performance checks](performance.md) for repeatable synthetic measurements. In the intended staging deployment, run the probe using the actual writer, exercise synthetic allowed/review/blocked events, verify receipts and hourly totals, simulate an outage without affecting signup, verify masked/default privacy and retention, and validate application shutdown. Never use a real customer record for the initial tests. For a SQL-backed staff UI, see the explicit [scoped dashboard integration](dashboard.md#read-persisted-sql-reporting-history). No deployment to CompuDance or changes to verification persistence are automatic.
