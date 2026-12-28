# Reporting operations and risk explanations

The reference dashboard has an optional **Operations** page for staff responsible for monitoring SpamShield. It does not modify policies, block registrations, run SQL maintenance, or send notifications. No new tables or migrations are required for this feature.

## Try the local preview

```powershell
dotnet run --project examples/AspNetCoreDemo -c Release -- --dashboard
```

Open [registration activity](http://localhost:5080/spamshield) and select **Operations**, or visit [the operations page](http://localhost:5080/spamshield/operations). The preview is loopback-only and uses synthetic contacts, an artificial rate-limit spike, in-memory reporting, and a deliberately small verification budget (10 total, 8 ordinary permits). It does not send real email or connect to SQL. The optional SQL storage and retention sections are intentionally unavailable in this preview. The separate Data retention settings page lets you test the form without running cleanup.

Open **Details and risk breakdown** on a recorded registration to see its score, the recorded contribution of each scored finding, any 100-point cap, hard rejection findings and the recorded recommendation. For example, 65 recorded points from a disposable-domain finding and 35 from a confirmed 555 exchange add to 100. A hard finding can recommend Reject even below 100; reaching 100 points alone never implies a hard rejection. A score is not a percentage chance of spam. The actual outcome is a separate host decision, and Monitor mode can admit registrations the detector would reject in Enforce mode.

The breakdown is historical. It never reruns detection against today's rules, infers the historical threshold from current settings, or invents scores for missing observations. An early block (for example, a host IP block) may not have a detector result. If the available findings do not reproduce a recorded score, the page explicitly says that the full calculation is unavailable.

## What the operations page measures

| Section | Scope | Interpretation |
| --- | --- | --- |
| Database connection | Current writer connection | Read-only schema and writer-permission probe; not a successful write test |
| Settings sync (optional) | Current app and scoped policy manager | Active version and last successful check; warns when a failed or stale check leaves old settings active |
| Verification email limits (optional) | Last observed scope and, if authorized, application counters | Actual permits used in rolling windows, not delivered email; warning at 80% of ordinary limit |
| Activity and alerts | One trusted deployment and scope | Last 24 completed UTC hours of actual outcomes, not a count of confirmed spam |
| Saving reports | Current process since startup | Represented attempts written, failed, dropped, pending in the rate-limit aggregator, and invalid events; not a count of distinct persisted attempts or the whole queue |
| Data retention | All scopes in the configured deployment | Whether expired events or hourly rollups exist; last successful bounded cleanup and whether it used the current settings |
| Database storage | Four reporting tables in the connected database | Approximate row counts and used/reserved MiB including indexes, across all deployments/scopes |

A warning appears if the latest completed hour has at least 100 combined blocked and rate-limited attempts (configurable by the host). The alert shows its UTC hour. Expand the recent alerts list to see threshold-crossing hours within the last 24 completed hours, even if the latest hour is quiet. This list is calculated from the existing hourly totals using the current threshold; it is not a separately persisted alert log. This threshold is a starting point, not a universal measure of abusive traffic. Change it based on approved expected volume. The current partial hour is excluded so that hour-to-hour measurements are consistent. Buffered delivery, outages and delayed aggregates can make recent numbers incomplete. Missing sections mean unavailable, never zero. Failed, dropped and invalid observations also produce a warning; pending rate-limit attempts alone are not a failure. Counters reset on process restart and are not a cross-worker total.

The page performs diagnostics only when requested. Refresh manually; the page does not poll itself, send notifications or change enforcement. The optional policy manager runs its own bounded refresh loop independently of the page. An authorized host may consume the snapshot in its existing monitoring system with an independently scheduled, bounded cadence.

## SQL-backed integration (opt-in)

Use the existing SQL reporting writer and approved registration-report reader configuration. Copy the reference page and its shared header into an authorized host as described in [dashboard integration](dashboard.md). Adapt the ASP.NET Core APIs to the host framework version. The SQL reader is part of the optional `SpamShield.SqlServer` library.

```csharp
// reporting: existing singleton SqlServerRegistrationReporting
// OpenReportReader: returns a fresh, closed, least-privilege connection to the reporting DB.
// Use the same trusted identifiers as the reporting dashboard and writer.
// These values are resolved by the host, never from a request parameter.
var operations = new SqlServerRegistrationOperationsReader(
    reporting, OpenReportReader, "approved-deployment", "approved-scope",
    detailDays: 30, analyticsMonths: 0,
    alertThreshold: 100, commandTimeoutSeconds: 5);

app.MapProtectedReportingDashboard("/admin/spamshield",
    "SpamShieldReportingReader", registrationReader,
    policyPath: "/admin/spamshield/policy",
    operationsPath: "/admin/spamshield/operations");

app.MapProtectedOperationsDashboard("/admin/spamshield/operations",
    "SpamShieldOperationsAdmin", operations.ReadAsync,
    registrationPath: "/admin/spamshield");
```

Configure the named authorization policies in your host. Require a separately approved operations role, not general registration/dashboard or policy administration access. Operators must be authorized to see **deployment-wide** retention and process-wide delivery observations, which can cover more than one school. The operations link is optional; a link is never an authorization grant. The back link also requires the host's normal reporting access. Do not pass SQL connection strings, deployment identifiers, scopes or authorization policy names from the request. Use the same approved reporting database and deployment for the writer, readers and maintenance configuration.

The activity query uses the existing scoped hourly rollups within a 24-hour range. Retention uses read-only existence checks against the existing maintenance cutoffs and indexes. Configure the retention settings to match the actual scheduler. For a deployment explicitly provisioned for managed retention, pass `useSavedRetentionSettings: true` to read the saved retention settings instead. A missing row or permission displays unavailable, not a fallback default. Neither the reporting reader nor the authorization role needs permission to delete records or execute the maintenance procedure. Per-section connection/command timeouts and cancellation prevent unbounded normal database waits; do not expose the operator endpoint publicly or call it from the registration path.

### Verification email limits

The optional `VerificationBudgetMonitor` reference helper retains at most two scoped and two explicitly authorized application-wide observations. Copy it alongside `OperationsPage.cs`, use the matching SpamShield.VerificationGuard package, and construct it with a fixed trusted scope. For example, before creating the verification singleton:

```csharp
var budgets = new VerificationBudgetMonitor("approved-scope");
var guardOptions = new VerificationGuardOptions
{
    OnBudgetObserved = budgets.Record
    // Set ReservedCapacityPercent = 20 only with an independently authorized continuation path.
};
// Supply these options to the actual guard or SQL verification services.
app.MapProtectedOperationsDashboard("/admin/spamshield/operations",
    "SpamShieldOperationsAdmin", operations.ReadAsync,
    registrationPath: "/admin/spamshield", verificationBudgets: budgets);
```

Do not create a second guard for monitoring. Use the guard which actually reserves permits, not registration report counts. Enable `includeApplicationBudgets: true` only for a role authorized to see all schools/sites sharing the deployment. Use matching scope and deployment identifiers for the reader and observer, and connect observations from only that deployment. The reference helper is per process, not a merged telemetry service. It ignores out-of-scope counts, keeps the newer observation per dimension (higher count at equal times), and does not query SQL or modify the policy. It displays an observation as stale once its window elapses, after five minutes, or if its clock is more than a second ahead. Even fresh observations can lag other requests or expiry. A dashboard restart can show no observations until the next qualifying operation; do not interpret that as unused capacity. Refresh only displays the latest locally available observation, not a fresh counter read.

See [verification guard](verification-guard.md) for the meaning of the ordinary cutoff, the remaining hard allowance, and safe continuation authorization. A warning is not a forecast of rejected registrations nor a guarantee of a successful send. Configure private host alerts separately.

### Storage diagnostics

Leave `storageReader` unset by default. Storage then displays **not configured**. If a DBA approves database-wide diagnostics, the reader accepts an optional `storageReader: OpenApprovedDbaDiagnostics` connection factory pointing to the same reporting database. The query uses `sys.dm_db_partition_stats` only for the four existing reporting tables; it does not scan customer records. DMV access can require broader database permissions. Do not grant them to the application writer or reporting reader merely to populate the dashboard; an approved diagnostic identity is separate. An inaccessible/incomplete storage query displays unavailable, not zero.

Retention remains a scheduled DBA/host responsibility. An optional authorized Data retention settings page can save the cutoff for an explicitly configured managed job; the web app still cannot run maintenance. The default maintenance settings are 30 days of detail with no automatic expiry of chart totals when the scheduler uses those defaults. A DBA can choose a finite chart window instead. Expiry is not deletion until maintenance executes; an expired backlog can be normal between runs. See [reporting retention](reporting-retention.md) for the explicit, bounded procedure, scheduling and manual storage inspection. The operations page does not claim maintenance has run or shrink a database file.

Before deploying, validate in a disposable SQL staging database with the same scoped reader and worker configuration. Verify authorized and unauthorized HTTP access, accurate counts with rate-limit aggregation, expired-data backlog before and after maintenance, storage availability with approved diagnostic permissions, and the unavailable state when a connection fails. No additional contact fields or registration writes are introduced for the page.


### Cleanup completion

Reapply the optional maintenance SQL and reporting roles scripts to enable the new read-only completion marker. Existing installations without the marker continue to show the live backlog if accessible, but cannot display a last successful run. The marker is set only by a completed non-dry-run cleanup, including the settings revision (or manual cutoff values) it actually used. Operations warns when no successful run is recorded, the last run used other settings, or over 36 hours have passed (assuming the recommended daily schedule); it also shows the live expiry backlog independently. A successful bounded batch can leave work to do. The dashboard never schedules or executes cleanup. Monitor failures and job timing in the host scheduler as well.
