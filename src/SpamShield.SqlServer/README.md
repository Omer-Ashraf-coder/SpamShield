# SpamShield.SqlServer

Optional SQL Server persistence for the verification guard and registration challenges, using the application's approved ADO.NET SQL Server provider. No bundled provider, migration execution, hosted service or paid API. State transitions use the same guard and challenge algorithms as the in-memory stores. Registration detector velocity data remains process-local.

For modest, measured registration traffic only: each state machine uses a bounded authenticated binary snapshot in a transactionally locked database row. See docs/sqlserver-storage.md for schema provisioning, key and privilege requirements, staging tests, capacity and performance trade-offs. This is a preview, not validated against a real SQL Server deployment in the automated offline suite.

Optional registration reporting is separate from enforcement: `SqlServerRegistrationEventSink` uses `tools/registration-events-schema.sql` and a host-owned bounded `BufferedRegistrationEventSink`. Do not reuse enforcement state tables or gate registrations on reporting success. See `docs/registration-events.md` in the repository for setup, scope, privacy and retention requirements.

For opt-in registration reporting setup, use `SqlServerRegistrationReporting.Create` with named host configuration and the host SQL provider. Explicitly install the packaged schema and optional `tools/registration-reporting-roles.sql` as a migration administrator. See docs/easy-sql-reporting.md for configuration, readiness diagnostics, permissions, and privacy/rollout gates.
