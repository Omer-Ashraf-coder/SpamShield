# Registration reporting retention and storage management

Registration reporting and verification/enforcement state are separate. This optional maintenance removes only expired rows from the four registration reporting tables, not customer accounts, verification challenges, guard state, or SendGrid history. It does not change detection or registration decisions.

## Defaults and limits

| Storage | Default retention | Configurable |
| --- | --- | --- |
| Event receipts (including detail-free rate-limit batches) and their findings | 30 days | 30–365 days |
| Hourly outcome and reason totals | 13 calendar months | 2–60 months, at least as long as receipt retention |

Use database UTC for all cutoffs. The reporting writer accepts observations up to 30 days old (and five minutes ahead). Never remove receipts younger than 30 days, even if contacts are masked, because their immutable IDs prevent duplicate counting. Keep the original timestamp and payload when replaying a receipt. The updated writer checks the acceptance window again after obtaining the receipt key lock so an old retry waiting behind cleanup cannot recreate a deleted receipt. Upgrade **all** writers before enabling cleanup.

Event findings cascade when their parent receipt expires. Hourly totals are independent; deleting receipts does not subtract from them. Hourly reason totals can overlap. Historical records are not automatically migrated or reconstructed. Longer retention and backup policies require administrator/privacy approval; deleting rows does not delete historical database backups.

## Install and preview first

1. Run the official release build, xUnit suite, and disposable SQL integration checks; stage with synthetic data, current schema, representative traffic and the real restricted application identity.
2. Confirm the reporting database and the exact configured deployment ID. Back up the approved database according to your DBA's process. Update every reporting writer. Do not install or schedule on a live database just because a local test passed.
3. As the migration administrator, explicitly execute `registration-reporting-maintenance.sql` in the approved reporting database after the existing reporting schema. It adds three deployment/time indexes, an execute-only role and the maintenance procedure. The script is safe to repeat on its own compatible objects; inspect any existing objects with those names first. Creating indexes takes space and may lock large tables; schedule appropriately. No records are deleted, no job is created and no users are assigned by installation.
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
       @AnalyticsRetentionMonths = 13,
       @BatchSize = 500,
       @MaxBatchesPerTable = 20,
       @DryRun = 1;
   ```

   Verify the cutoffs and MoreExpired flags. Dry run is the default and performs no DML; it returns existence flags, not a count or contact details. Review the policy and database backup before approving deletion.

## Schedule bounded cleanup

After staging and approval, use a daily SQL Server Agent job (or your organization's external SQL scheduler where Agent is unavailable). Set its database to the reporting database; execute as the approved maintenance identity, with no enclosing or implicit transaction, and use the same parameters as above with `@DryRun = 0`. Configure an off-peak time and job failure notifications. Test one supervised run, then enable the recurring schedule; the procedure does not schedule itself or run at application startup.

Each invocation deletes at most 10,000 event receipts, 10,000 outcome-hourly rows and 10,000 reason-hourly rows by default, across 20 batches of 500 **per table**. Finding cascades can add deletes. Batch size is limited to 1–1,000 and batches per table to 1–50. Each batch commits independently, avoiding one long transaction. Only rows older than the relevant UTC cutoff for the named deployment are eligible. A lock timeout or deadlock can stop a run after some batches committed; rerunning is safe. Use a dedicated maintenance connection. Do not overlap jobs for the same deployment.

Capture job output: deleted-row counts and `MoreExpiredEvents`, `MoreExpiredHourly`, `MoreExpiredReasons`. If any flag remains true, backlog exceeds that run's budget; schedule additional non-overlapping runs or tune the batch limits after measuring. Review lock waits, index overhead and transaction log growth. A daily job is not a hard row or disk cap: enough new events or failures can outpace it. Never shorten the receipt window to fix pressure.

## Reduce new rows during floods

For an endpoint rate-limiter that already rejected a registration, call the configured helper once from trusted server-side logic, instead of recording an individual RateLimited receipt:

```csharp
_ = reporting.CaptureRateLimited(trustedScope, DateTimeOffset.UtcNow);
```

Only call for actual registration attempts rejected at that endpoint; do not double-report through Capture, record verification resends as registrations, use request-supplied scopes, or let reporting change the enforcement result. This is an explicit host integration, not a new enforcement rule. Existing callers of Capture remain compatible but still record whatever individual events they send. The demo's optional low-level sink does not automatically use this helper.

With `RateLimitAggregationSeconds = 60` (1–300) and `MaxRateLimitAggregationBuckets = 256` (1–4,096), a singleton collects observations per trusted scope and UTC hour, flushing periodically or when a batch reaches 1,000,000 attempts. Each flush creates its own stable immutable receipt without contacts or findings. A full bucket table counts new-bucket losses rather than allocating unlimited memory. Ordinary reports keep their separate bounded dispatch queue; aggregation does not conceal failed/dropped attempts. For example, 5,000 rate-limited attempts in one scope/hour/flush interval can occupy one receipt instead of 5,000, plus the shared hourly total. Receipt count depends on scopes, workers, timing and capacity. Graceful disposal flushes aggregation before draining the queue, but crashes and outages can lose observations.

## Monitor storage and reporting health

Run `registration-reporting-usage.sql` periodically as an approved diagnostic user with DMV permissions. It returns approximate rows and reserved/used megabytes including indexes for the four tables, across all deployments. No contact records are returned. Track those sizes and row counts over time. Deleted pages may be reused without reducing the physical database file immediately; do not schedule recurring database shrink. Monitor database and transaction-log capacity, backups, and cleanup job output separately.

The helper's `GetCounters()` reports process-local receipt writes, failures, drops and invalid inputs. `GetAttemptCounters()` weights those receipts by their represented attempts, including overflow before dispatch; `PendingRateLimited` counts observations waiting in the aggregator, not the dispatch queue. Alert when failed/dropped attempt counters or invalid-input counts increase and when expected writes stop. Counters reset on restart, are not an atomic snapshot, and are not authoritative persisted totals (duplicate successful receipts and ambiguous commits can skew counts). The SQL hourly totals are the authoritative counts of successfully committed reporting receipts. Hosts need to wire metric collection and alerts; no monitoring service or retention scheduler is automatically provisioned.

Before adoption, verify fresh receipts survive, expired receipts/findings disappear only from the intended deployment, stale retries fail, 13-month hourly history remains, unauthorized writers cannot prune, production-scale data does not stall registration, and real SQL failure modes are understood. The disposable integration harness exercises the procedure and role under synthetic data; production workload, SQL scheduler and permissions still require staging validation.
