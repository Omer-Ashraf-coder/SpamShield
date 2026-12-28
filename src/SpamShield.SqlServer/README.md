# SpamShield.SqlServer

Optional SQL Server persistence for the verification guard and registration challenges, using the application's approved ADO.NET SQL Server provider. No bundled provider, migration execution, hosted service or paid API. State transitions use the same guard and challenge algorithms as the in-memory stores. Registration detector velocity data remains process-local.

For modest, measured registration traffic only: each state machine uses a bounded authenticated binary snapshot in a transactionally locked database row. See docs/sqlserver-storage.md for schema provisioning, key and privilege requirements, staging tests, capacity and performance trade-offs. This is a preview, not validated against a real SQL Server deployment in the automated offline suite.

Optional registration reporting is separate from enforcement: `SqlServerRegistrationEventSink` uses `tools/registration-events-schema.sql` and a host-owned bounded `BufferedRegistrationEventSink`. Do not reuse enforcement state tables or gate registrations on reporting success. See `docs/registration-events.md` in the repository for setup, scope, privacy and retention requirements.

For opt-in registration reporting setup, use `SqlServerRegistrationReporting.Create` with named host configuration and the host SQL provider. Explicitly install the packaged schema and optional `tools/registration-reporting-roles.sql` as a migration administrator. See docs/easy-sql-reporting.md for configuration, readiness diagnostics, permissions, and privacy/rollout gates.

Optional storage maintenance: the packaged `tools/registration-reporting-maintenance.sql` installs bounded, deployment-scoped retention and an execute-only maintenance role; `tools/registration-reporting-usage.sql` measures reporting table storage. No deletion until the administrator explicitly invokes or schedules cleanup. Upgrade all writers before enabling it. See docs/reporting-retention.md for 30-day receipt and 13-month hourly defaults, dry-run setup, aggregation and monitoring.

Optional staff dashboard reader: `SqlServerRegistrationReportReader` binds the approved deployment and scope, uses read-only parameterized filters and bounded pages, and reads hourly totals independently of individual detail expiry. See docs/dashboard.md for host authorization, reader credentials and opt-in masked contacts.

Optional detector policy administration uses the independently installed `detector-policy-schema.sql` migration and separate policy roles. See [detector policy administration](../../docs/detector-policy.md) for scoped persistence, append-only revisions, rollback and staging gates.

For optional operator-only reporting diagnostics, see [reporting operations](../../docs/operations.md). The diagnostics reader uses existing tables, does not change permissions or run cleanup, and requires separately approved access for database-wide storage metrics.

Optional deployment-wide staff-managed retention uses the existing maintenance script and a settings-only role; see [reporting retention](../../docs/reporting-retention.md#optional-staff-managed-retention-settings). The web editor never performs cleanup.

The optional `tools/verification-storage-roles.sql` script provisions least-privilege verification roles, not users. Full snapshots can opt into an independent authentication key and a supervised offline rotation without changing identity keys; indexed storage does not support this API. See the SQL storage guide for rotation and recovery checks before changing live state.
