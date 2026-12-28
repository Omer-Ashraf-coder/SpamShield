# Registration reporting retention and storage management

Registration reporting and verification/enforcement state are separate. This optional maintenance removes only expired rows from the four registration reporting tables, not customer accounts, verification challenges, guard state, or SendGrid history. It does not change detection or registration decisions.

## Defaults and limits

| Storage | Default retention | Configurable |
| --- | --- | --- |
| Event receipts (including detail-free rate-limit batches) and their findings | 30 days | 30–365 days |
| Hourly outcome and reason totals | No automatic expiry | DBA only: 0 (indefinite) or 2–60 months, at least as long as receipt retention |

Use database UTC for all cutoffs. The reporting writer accepts observations up to 30 days old (and five minutes ahead). Never remove receipts younger than 30 days, even if contacts are masked, because their immutable IDs prevent duplicate counting. Keep the original timestamp and payload when replaying a receipt. The updated writer checks the acceptance window again after obtaining the receipt key lock so an old retry waiting behind cleanup cannot recreate a deleted receipt. Upgrade **all** writers before enabling cleanup.

Event findings cascade when their parent receipt expires. Hourly totals are independent; deleting receipts does not subtract from them. Hourly reason totals can overlap. Historical records are not automatically migrated or reconstructed. Longer retention and backup policies require administrator/privacy approval; deleting rows does not delete historical database backups.

## Install and preview first

1. Run the official release build, xUnit suite, and disposable SQL integration checks; stage with synthetic data, current schema, representative traffic and the real restricted application identity.
2. Confirm the reporting database and the exact configured deployment ID. Back up the approved database according to your DBA's process. Update every reporting writer. Do not install or schedule on a live database just because a local test passed.
3. As the migration administrator, explicitly execute `registration-reporting-maintenance.sql` in the approved reporting database after the existing reporting schema. It adds three deployment/time indexes, an execute-only role and the maintenance procedure. The script is safe to repeat on its own compatible objects; inspect any existing objects with those names first. Creating indexes takes space and may lock large tables; schedule appropriately. No records are deleted, no job is created and no users are assigned by installation. On upgrade, stop/drain cleanup and settings requests before applying the updated script because it changes the application-lock namespace. It creates the private `SpamShieldReportingRetentionLock` role and nests the maintenance and retention-admin roles in it. Do not grant the lock role directly to unrelated users; neither readers nor writers need it. Resume only after both stored procedures are updated and role checks pass.
4. Provision a dedicated maintenance identity and explicitly add its existing database user to `SpamShieldReportingMaintenance`. For example (replace the identifier):

   ```sql
   ALTER ROLE [SpamShieldReportingMaintenance]
       ADD MEMBER [YourExistingMaintenanceUser];
   ```

   Do not grant this role to the application writer or dashboard reader. It can execute the procedure for any reporting deployment in that database, so restrict it to trusted database operators. Existing privileges are not revoked. It needs no direct table deletion, schema creation or customer-table permissions.

5. Under the maintenance identity, run a preview using the exact deployment ID (the example is staging, not a production setting):

   ```sql
   EXEC dbo.SpamShieldPruneRegistrationReporting
       @DeploymentId = 'staging-reporting',
       @DetailRetentionDays = 30,
       @AnalyticsRetentionMonths = 0,
       @BatchSize = 500,
       @MaxBatchesPerTable = 20,
       @DryRun = 1;
   ```

   Verify the cutoffs and MoreExpired flags. A null analytics cutoff means chart totals do not expire. Dry run is the default and performs no DML; it returns existence flags, not a count or contact details. Review the policy and database backup before approving deletion.

## Schedule bounded cleanup

After staging and approval, use a daily SQL Server Agent job (or your organization's external SQL scheduler where Agent is unavailable). Set its database to the reporting database; execute as the approved maintenance identity, with no enclosing or implicit transaction, and use the same parameters as above with `@DryRun = 0`. Configure an off-peak time and job failure notifications. Test one supervised run, then enable the recurring schedule; the procedure does not schedule itself or run at application startup.

Each invocation deletes at most 10,000 event receipts by default, across 20 batches of 500. Only when a DBA explicitly configures a finite chart window can it also delete up to 10,000 outcome-hourly and 10,000 reason-hourly rows per invocation, using the same per-table batch budget. Finding cascades can add deletes. Batch size is limited to 1–1,000 and batches per table to 1–50. Each batch commits independently, avoiding one long transaction. Only rows older than the relevant UTC cutoff for the named deployment are eligible. A lock timeout or deadlock can stop a run after some batches committed; rerunning is safe. Use a dedicated maintenance connection. Do not overlap jobs for the same deployment.

Capture job output: deleted-row counts and `MoreExpiredEvents`, `MoreExpiredHourly`, `MoreExpiredReasons`. If any flag remains true, backlog exceeds that run's budget; schedule additional non-overlapping runs or tune the batch limits after measuring. Review lock waits, index overhead and transaction log growth. A daily job is not a hard row or disk cap: enough new events or failures can outpace it. Never shorten the receipt window to fix pressure.

## Reduce new rows during floods

For an endpoint rate-limiter that already rejected a registration, call the configured helper once from trusted server-side logic, instead of recording an individual RateLimited receipt:

```csharp
_ = reporting.CaptureRateLimited(trustedScope, DateTimeOffset.UtcNow);
```

Only call for actual registration attempts rejected at that endpoint; do not double-report through Capture, record verification resends as registrations, use request-supplied scopes, or let reporting change the enforcement result. This is an explicit host integration, not a new enforcement rule. Existing callers of Capture remain compatible but still record whatever individual events they send. The demo's optional low-level sink does not automatically use this helper.

With `RateLimitAggregationSeconds = 60` (1–300) and `MaxRateLimitAggregationBuckets = 256` (1–4,096), a singleton collects observations per trusted scope and UTC hour, flushing periodically or when a batch reaches 1,000,000 attempts. Each flush creates its own stable immutable receipt without contacts or findings. A full bucket table counts new-bucket losses rather than allocating unlimited memory. Ordinary reports keep their separate bounded dispatch queue; aggregation does not conceal failed/dropped attempts. For example, 5,000 rate-limited attempts in one scope/hour/flush interval can occupy one receipt instead of 5,000, plus the shared hourly total. Receipt count depends on scopes, workers, timing and capacity. Graceful disposal flushes aggregation before draining the queue, but crashes and outages can lose observations.

## Monitor storage and reporting health

Run `registration-reporting-usage.sql` periodically as an approved diagnostic user with DMV permissions. It returns approximate rows and reserved/used megabytes including indexes for the four tables, across all deployments. No contact records are returned. Track those sizes and row counts over time. Indefinite aggregate history is not a disk quota: active scopes and hourly reason/outcome combinations can continue to accumulate. Use the optional finite DBA window if required by storage or privacy policy. Deleted pages may be reused without reducing the physical database file immediately; do not schedule recurring database shrink. Monitor database and transaction-log capacity, backups, and cleanup job output separately.

The helper's `GetCounters()` reports process-local receipt writes, failures, drops and invalid inputs. `GetAttemptCounters()` weights those receipts by their represented attempts, including overflow before dispatch; `PendingRateLimited` counts observations waiting in the aggregator, not the dispatch queue. Alert when failed/dropped attempt counters or invalid-input counts increase and when expected writes stop. Counters reset on restart, are not an atomic snapshot, and are not authoritative persisted totals (duplicate successful receipts and ambiguous commits can skew counts). The SQL hourly totals are the authoritative counts of successfully committed reporting receipts. Hosts need to wire metric collection and alerts; no monitoring service or retention scheduler is automatically provisioned.

Before adoption, verify fresh receipts survive, expired receipts/findings disappear only from the intended deployment, stale retries fail, independent hourly history remains, unauthorized writers cannot prune, production-scale data does not stall registration, and real SQL failure modes are understood. The disposable integration harness exercises the procedure and role under synthetic data; production workload, SQL scheduler and permissions still require staging validation.

## Optional staff-managed retention settings

The protected **Settings → Data retention** page changes the lifetime of registration
receipts and findings for one trusted deployment (all schools/scopes within it).
The defaults are 30 days for registration details and no automatic expiry for chart totals.
Staff can enter any whole number from 30 to 365 days (for example, 45 days).
The minimum of 30 days prevents delayed retries from being counted twice. Chart totals are kept indefinitely unless the DBA explicitly sets a finite window. The web form only changes registration detail retention. The page asks for confirmation before shortening retention and
never deletes anything itself. It does not change accounts, policies, guard
state or backup retention. The single settings row stores only the current
revision, retention windows, last-change time and administrator ID.

To try the UI with synthetic data, run the local dashboard and open
[Settings](http://localhost:5080/spamshield/policy) and find the Data retention box.
Preview settings reset on restart and do not prune even the synthetic history.

### Enable managed retention in an approved SQL staging deployment

This is opt-in. Existing explicit-parameter maintenance schedules continue to
work on deployments without a settings row. The updated maintenance script
installs the small settings table, the settings-only stored procedure and
the `SpamShieldReportingRetentionAdmin` role, without provisioning any deployment
or changing any retention value automatically.

1. Pause the existing cleanup schedule for the target deployment, wait for any
   in-flight cleanup to finish, verify all reporting writers are upgraded and
   confirm a database backup under your organization's retention policy.
   Review existing cutoff parameters. Do not change a longer retention window
   just to adopt the dashboard.
2. As the DBA, rerun the updated `registration-reporting-maintenance.sql`
   after the reporting schema. It creates only the settings objects missing
   from earlier versions and updates the existing pruning procedure. Grant
   the existing restricted reporting reader access to the settings table
   using `registration-reporting-roles.sql` if that role was provisioned later.
3. Explicitly provision one settings row under the DBA identity, using the
   trusted deployment ID and the current approved settings. For example,
   **only for a staging deployment approved for 30-day details and indefinite chart totals**:

   ```sql
   INSERT INTO dbo.SpamShieldReportingRetentionSetting
       (DeploymentId, DetailRetentionDays, AnalyticsRetentionMonths)
   VALUES ('staging-reporting', 30, 0);
   ```

   Skip the insert for a deployment already provisioned. The updated migration preserves existing stored chart windows; new rows
   default to zero (no automatic expiry). A legacy job that explicitly passes
   a positive chart retention window continues to use it on unmanaged deployments.
   For managed deployments the DBA may choose zero or 13–60 months so even 365 days
   of detail are covered. If an older schedule used a finite chart window, obtain
   DBA/privacy approval before extending it. Pause and drain cleanup before
   changing an existing managed chart window under the migration administrator;
   update the setting, revision, saved time and actor together. Saving details
   from the web never changes the chart window.
4. Create a separate, restricted connection identity for the retention editor
   and explicitly add its existing database user to the settings role:

   ```sql
   ALTER ROLE [SpamShieldReportingRetentionAdmin]
       ADD MEMBER [YourExistingRetentionAdminUser];
   ```

   This role can read the settings table and execute the settings update
   procedure. It cannot directly modify rows, delete reports, read registration
   contacts, or run maintenance by virtue of this role. Like the maintenance
   role, it is database-wide for these settings; the host must bind it to
   the trusted deployment and a distinct **deployment-wide administrator**
   authorization policy. Do not grant it to general staff, school-scoped
   policy administrators, the reporting writer or the scheduler.
5. Change the existing approved schedule to use saved settings. First run
   this exact staging preview as the maintenance identity:

   ```sql
   EXEC dbo.SpamShieldPruneRegistrationReporting
       @DeploymentId = 'staging-reporting',
       @UseSavedSettings = 1,
       @BatchSize = 500,
       @MaxBatchesPerTable = 20,
       @DryRun = 1;
   ```

   Check the cutoffs. Once a deployment has a settings row, the procedure
   rejects legacy invocations without `@UseSavedSettings = 1`; it never silently
   uses stale parameters. Conversely, managed invocations fail if the row is
   absent. Do not pass separate detail/analytics cutoff overrides in a managed
   job. After staging and approval, set `@DryRun = 0` in the existing scheduled
   job, supervise a run, then resume the schedule. The dashboard does not
   create, start, stop or verify SQL Agent jobs. A save and cleanup for the same
   deployment share an application lock, so a save cannot succeed while
   an earlier cutoff is being used by the cleanup procedure; a busy operation
   can fail and be retried. Use a dedicated non-pooled maintenance connection
   and close it on cancellation. A failed run can retain earlier committed
   batches and must be monitored. Keep all reporting maintenance on the updated
   procedure; direct SQL deletion is not governed by dashboard settings.

### Wire the authorized reference UI

Copy `RetentionPage.cs` along with the other reference dashboard source files.
Use the host's existing antiforgery, Data Protection (shared key ring for
multi-instance deployment), authentication and explicit staff authorization.
Derive identifiers and actor identity only on the server.

```csharp
var retentionSettings = new SqlServerReportingRetentionSettingsStore(
    OpenRetentionSettingsAdminConnection, "approved-deployment");

app.MapProtectedRetentionDashboard("/admin/spamshield/retention",
    "SpamShieldRetentionAdmin", retentionSettings,
    registrationPath: "/admin/spamshield",
    policyPath: "/admin/spamshield/policy");

// Add this optional argument to the existing policy mapping to show the link:
// retentionPath: "/admin/spamshield/retention",
// retentionStore: retentionSettings,
// retentionAuthorizationPolicy: "SpamShieldRetentionAdmin"
// Add this optional argument to the existing SQL operations reader
// to display the same saved cutoff as the scheduler:
// useSavedRetentionSettings: true
```

The page returns unavailable rather than inventing a managed setting when the
row is missing or cannot be read. The operations reader also fails its retention
section instead of inventing a default when managed settings are requested.
The settings role needs no cleanup credentials. Assign the named host policy
only to administrators approved to manage retention across the deployment;
the inline card is rendered only after checking the same named deployment-wide
role independently of the detection policy role. The policy mapping and the
retention mapping must use the same trusted store and named authorization
policy. Alternate authentication-scheme policies use the standalone retention
route, rather than attempting to reuse a principal authenticated by another
scheme. The two forms submit to separate authorized endpoints. Confirmations are
bound to the authenticated actor, deployment, server route and current revision;
they expire after ten minutes. Saves use optimistic revision checks and a
database lock. An ambiguous save result should be verified by reloading.

Shortening retention makes older receipts and findings eligible for permanent
deletion on the **next scheduled cleanup**, not immediately. Export retained
records first if there is a legitimate need. Increasing retention cannot
restore deleted data. Existing DBA-managed backups remain separate, may still
contain older records, and must follow the organization's own retention and
access policy; do not automatically archive expired details. Do not restore
historical reporting settings on a live deployment without rechecking and
pausing its cleanup schedule.


### Verify cleanup ran

Reapply the optional `registration-reporting-maintenance.sql` and `registration-reporting-roles.sql` scripts in staging as the migration administrator. The maintenance procedure now writes a single success marker per deployment only after the bounded deletion attempts and backlog checks complete. Dry runs, rejected calls and saving settings do not update this marker. The reporting reader can read it, but no new direct update grants are given to the writer, reader, retention admin or maintenance user. The marker uses database UTC and the exact retention values and revision applied. No job is created by the migration. Schedule the existing procedure daily and inspect Operations for its last successful run, settings mismatch, outdated marker or remaining backlog. A marker is not proof that a job is scheduled or that all expired data is gone; the scheduler's failure alerts remain necessary.
