# Registration event infrastructure (draft)

This is reporting infrastructure, not an enforcement store or dashboard release. The detector and guard decide independently of reporting. The host must derive a stable, non-personal scope and a unique registration attempt ID on the server. In Monitor mode an Allowed host outcome can have a Reject detector recommendation and an Allow detector decision. The three values are distinct. `VerificationAdmissionOutcome.Admitted` means permission to dispatch, not proof of delivery or completed signup.

## Basic host integration

For a configuration-based singleton and read-only setup check, see [Easy SQL reporting](easy-sql-reporting.md). The lower-level API remains available.

Create one `SqlServerRegistrationEventSink` for a dedicated reporting deployment ID and use a fresh, closed `DbConnection` factory. Explicitly install `registration-events-schema.sql` using a migration identity in the chosen database. The normal writer does not need DDL or access to host registration tables. Keep enforcement state and reporting permissions separate. The writer requires SELECT/INSERT on event and finding tables and SELECT/INSERT/UPDATE on rollups. A dashboard reader should have read-only access and server-derived deployment/scope filtering in **every** query. Do not expose this API directly to callers.

```csharp
using SpamShield.Events;
using SpamShield.SqlServer;

// Register once with host-managed application lifetime. Connect is your host's
// factory for a fresh closed SQL connection; credentials stay in protected configuration.
var sql = new SqlServerRegistrationEventSink(Connect, "staging-reporting");
var buffer = new BufferedRegistrationEventSink(sql);

// In the registration pipeline, after actual outcome is known:
var entry = new RegistrationEvent(attemptId, trustedScope, DateTimeOffset.UtcNow,
    actualOutcome, registrationContext, detectionResult, verificationAdmission,
    budgetDimension: verifiedBudgetDimension);
_ = buffer.TryEnqueue(entry); // NEVER use this return value to grant or deny access.
// DisposeAsync at graceful application shutdown; stop producers before draining.
```

The demo `RegistrationAudit` now records actual accepted attempts (including Monitor findings) and can optionally send observations to this buffer. Its visible dashboard remains the prior withheld-activity view until the dashboard PR. Recent detail storage is bounded **per outcome**, 500 per outcome by default, with a 24-hour default detail retention, and remains process-local. The SQL sink is opt-in and is not enabled or deployed automatically in the demo or CompuDance. No actual host code was inspected.

## Events and totals

Each event contains schema version, trusted scope, stable attempt ID, UTC timestamp, actual outcome, detector recommendation/decision/mode, risk score, findings with original score and hard-reject flag, policy version (0 for built-in), verification admission, optional budget dimension and a host-provided completion state. New reason codes are stored by name. Future policy actions and completion/send updates require a separate versioned host integration; do not infer completed registrations from an admission. Records are immutable: the same deployment/scope/attempt ID is an idempotent replay, not an update. A write commits the event, all findings and hourly totals in one transaction or none. If a commit is uncertain, replay the same event ID and payload.

The separate hourly tables retain counts by outcome/recommendation and by reason. A registration with multiple findings contributes to multiple reason totals, so those totals need not sum to the attempt total. Only successful event writes contribute; the bounded buffer exposes `Written`, `Dropped` and `Failed` counters, which must be surfaced in health/alerts. A dropped or failed write can cause undercounting; there is no durable retry queue in this draft. A process crash may lose queued events. The buffer uses separate bounded queues for rate-limited attempts and ordinary events; prioritize ordinary events, and measure pressure. A slow custom sink must honor cancellation; the supplied SQL sink has a bounded command timeout and checks cancellation.

For high-volume endpoint limits, a trusted host should aggregate rate-limit observations into bounded per-scope/hour batches using `representedAttempts` and a stable batch ID (maximum 1,000,000 per batch). Rate-limited receipts have `HasDetail=0`; do not include them in the detail feed. The example's optional connection currently records them individually; configure aggregation before a production pilot. Ensure one observation per attempt, and keep registration attempts separate from resend/dispatch metrics. No per-domain or IP rollups, contact lookup hashes, completion update API, or full-contact reveal capability are included in this draft. These require host and privacy decisions, not silent collection.

## Privacy and retention

By default SQL events contain **no contact fields**. Explicit masked-contact opt-in is available at event creation (email domain and phone last four only); these are still personal data. No raw email, phone, IP, provider response, password, token, challenge code or secret is persisted through this API. Full-contact storage, exact search and encrypted reveal are deferred until the host approves retention and access policy. The existing synthetic demo full-contact display does not flow into the SQL sink. Scope should be an opaque studio/tenant identifier, not a name or email.

The initial schema accepts reporting events up to 30 days old and five minutes in the future (database UTC). Keep event receipts for at least 30 days to preserve deduplication; a privileged maintenance job can delete expired detail/receipt rows (cascades findings) without decrementing the independent hourly totals. Proposed default anonymous/category totals retention is 13 months, subject to privacy approval. Example maintenance, in bounded batches under a separate authorized identity, repeated until no rows remain:

```sql
DELETE TOP (10000) FROM dbo.SpamShieldRegistrationEvent WHERE EventUtc < DATEADD(day, -30, SYSUTCDATETIME());
DELETE TOP (10000) FROM dbo.SpamShieldRegistrationHourly WHERE HourUtc < DATEADD(month, -13, SYSUTCDATETIME());
DELETE TOP (10000) FROM dbo.SpamShieldRegistrationReasonHourly WHERE HourUtc < DATEADD(month, -13, SYSUTCDATETIME());
```

These are administrative examples, not automatic production cleanup. Monitor storage growth, dropped events, blocked writes and query latency, and apply real edge limits. Durable rows can grow rapidly until the cleanup runs. Set retention before production and test with representative volume. SQL deadlocks/timeouts can drop a best-effort report (never change a signup decision); use a measured retry/aggregation strategy with the same event ID before enabling production-scale capture.

## Checks before merge or pilot

Run the standard locked restore, release build, official xUnit tests and disposable real SQL integration CI. The new integration smoke checks cover Monitor recommendation vs actual outcome, concurrent duplicate write, separate scope, reason totals and rate-limit batch rollup. Add provider/host integration, storage-outage tests, retention job and sustained-load checks in staging. The dashboard and host must use a scoped read API before production exposure. This is not production approval; no production SQL state is touched by this branch.
