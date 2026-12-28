# SQL Server storage preview

The optional **SpamShield.SqlServer** package persists verification send limits, permit correlation, invalid-recipient suppression and registration challenge state across application instances using one shared SQL Server database. It reuses the existing guard and challenge algorithms rather than implementing a second set of security rules.

This is a low-to-moderate registration-traffic preview, not a general high-throughput distributed cache. The offline tests exercise the transition algorithms and ADO.NET command sequence; they do not establish real SQL Server lock behavior, provider compatibility, throughput or fault tolerance. No company's database is accessed by the library until the host deliberately configures it. The indexed option below is experimental and opt-in.

## Install and provision

Build the core, guard, challenge and SQL Server packages from the same revision, or use project references during development.

```sh
dotnet pack src/SpamShield/SpamShield.csproj -c Release -o artifacts
dotnet pack src/SpamShield.VerificationGuard/SpamShield.VerificationGuard.csproj -c Release -o artifacts
dotnet pack src/SpamShield.Challenges/SpamShield.Challenges.csproj -c Release -o artifacts
dotnet pack src/SpamShield.SqlServer/SpamShield.SqlServer.csproj -c Release -o artifacts
```

From the host project:

```sh
dotnet add package SpamShield.SqlServer --version 0.15.0-preview.1 --source /absolute/path/to/artifacts
```

Use an approved, supported SQL Server ADO.NET client compatible with the host (for example Microsoft.Data.SqlClient). The library itself has no dependency on a specific client package. Deploy on a supported .NET runtime; the package targets .NET 6 for compilation compatibility only.

An authorized database administrator must:

1. Review [schema.sql](../src/SpamShield.SqlServer/schema.sql) and apply it first to a separate disposable staging database, not a production database. It creates dedicated state tables and changes no registration/business tables. If it already exists, verify the table definition manually.
2. Provision two initially empty rows once per deployment. Use one distinct stable deployment ID such as `test-example` in staging. The command below is for a newly provisioned staging namespace only; it must not reset, truncate or overwrite live state.

```sql
INSERT INTO dbo.SpamShieldState (DeploymentId, StateKind, Payload)
VALUES ('test-example', 1, 0x), ('test-example', 2, 0x);
```

3. Give the runtime database identity only the required SELECT and UPDATE access to its own verification-state data; do not give it DDL, INSERT or DELETE permissions for this table. Isolate different security trust boundaries in separate databases or enforce appropriate database-level access control. The deployment field alone is logical isolation, not a SQL authorization boundary.
   The runtime also needs SELECT and INSERT (never UPDATE or DELETE) on `dbo.SpamShieldStateSeal`. Before migrating from earlier previews, stop and drain all writers, inspect existing rows and apply the revised schema under a migration identity. The migration backfills seals for nonempty rows on first installation; it cannot detect state already erased before migration. The seal prevents silent reinitialization when an initialized payload becomes empty, not rollback to a valid older authenticated payload. Do not remove the seal to recover from an error.

   Optionally run [verification-storage-roles.sql](../src/SpamShield.SqlServer/verification-storage-roles.sql) under the migration identity after schema installation. It creates the `SpamShieldVerificationRuntime` role with only the header and seal grants above. Assign the dedicated runtime user explicitly. Indexed storage additionally needs the separate `SpamShieldIndexedGuardRuntime` role. The script neither creates users nor revokes existing permissions; check effective memberships and remove broad roles such as db_owner and db_datawriter. Do not use the reporting, retention, policy or deployment administrator identity for enforcement.

4. Configure encrypted transport, authenticated server certificates, protected credentials, database encryption/backup protection and restricted access to logs. Use a dedicated fresh connection on every operation, outside unrelated ambient transactions. Do not add triggers to the state table. Normal affected-row reporting must be available.
5. Generate and protect two independently generated random keys (32–128 bytes) for guard and challenge services. All workers in the same deployment need identical keys and effective policy, and the same database and deployment ID. The guard and challenge operations use the database UTC clock; the host and external provider integrations still require synchronized clocks. Do not generate new keys each time an app starts.

## Use the services

The following sketch uses the host's existing SQL Server driver and protected configuration. Do not put actual connections or secrets in the repository.

```csharp
using Microsoft.Data.SqlClient;
using SpamShield.SqlServer;
using SpamShield.Verification;
using SpamShield.Challenges;

// Register once as a singleton in dependency injection.
// Read connection string, deployment ID, distinct secret keys and policy
// from trusted server configuration, not a registration request.
var services = new SqlServerVerificationServices(
    () => new SqlConnection(protectedConnectionString),
    deploymentId,
    stableGuardKey,
    stableChallengeKey,
    guardOptions: new VerificationGuardOptions(),
    challengeOptions: new ChallengeOptions(),
    commandTimeoutSeconds: 3);

// Use these shared services instead of creating process-local ones.
VerificationGuard guard = services.Guard;
VerificationChallengeService challenges = services.Challenges;
```

Route every actual verification send through the guard or through the challenge service (which already acquires a guard permit). Reuse this guard for the signed feedback adapter. See [verification guard](verification-guard.md), [SendGrid feedback](sendgrid-feedback.md) and [verification challenges](verification-challenges.md). Host-owned pending registrations, dispatch correlation records, account transactions, authorization and at-most-once dispatch still need their own durable implementation. The guard transaction and challenge transaction are intentionally independent: if guard admission commits and challenge issuance fails, the permit is consumed but the host does not send.

Any StoreUnavailable result is a safe temporary denial, never a reason to send unguarded or activate an account. Avoid automatic fallback to local state. A commit failure can have an uncertain outcome; this may conservatively consume quota or a challenge without granting permission to send/activate. Use the existing safe recovery workflow, not an automatic retry that assumes an uncommitted operation.

## Coordinated policy changes

The 0.11 preview changes the guard's default permit retention to 48 hours and default suppression capacity to 26,000. Existing initialized 0.10 state must retain its exact prior explicit configuration or undergo a separately reviewed migration; the count-only migration below cannot extend retention or capacity. Do not reset live state to adopt new defaults.

Each initialized row binds its state to a keyed digest of the effective configuration. On a fresh blank staging row, the first successful transaction establishes the initial policy; initialize it with the intended policy before starting unrelated workers. Workers with different options cannot change the stored policy merely by making a request. They receive StoreUnavailable; unchanged matching workers can continue normally. The administrative methods below are **not registration endpoints**.

For a quota-count or reserved-capacity percentage change, prepare and validate a new worker using the desired settings, with identical keys and deployment ID. Stop/drain old request and feedback workers, retain the previous trusted options, take a protected backup, and call:

```csharp
// nextServices is constructed with the new, validated options.
bool updated = nextServices.TryUpdateGuardLimits(previousGuardOptions);
```

The transaction authenticates the existing policy, verifies the old policy matches (or the new policy is already current), and commits the changed policy without deleting live counters or permits. All quota counts, including bounce and configured email-family counts, and the optional ReservedCapacityPercent may change. The reserve uses the same counters; no schema change or counter reset is required for that option. The windows, capacity, identity grouping, family definitions and retention periods may **not** change in place: history outside the original windows was not retained, so applying a longer window would undercount. Schedule a separately reviewed controlled migration for those changes. No API silently clears a row. Retained bounce timestamps are no longer trimmed to the old threshold, and old-permit feedback uses the new bounce count with the existing window.

For challenge defaults, call:

```csharp
bool updated = nextServices.TryUpdateChallengePolicy(previousChallengeOptions);
```

Existing unexpired flows preserve their original expiration, failure and issue limits, including on resends; new flows use the new defaults. Emergency revocation of existing flows is a separate host operation. The two rows are independent, so coordinate both changes while traffic is drained. If either operation returns false, verify the stored policy and resolve the fault before resuming traffic; do not reset rows. Repeating an already committed migration is safe. Restart only matching workers. Old workers cannot mutate a mismatched row. Current challenge workers also check the challenge policy and flow before taking a guard permit; older workers and races between the two transactions can still consume a guard permit before challenge-state denial if guard policy itself is unchanged.

## Time authority

Guard and challenge SQL transactions use the database's [SYSUTCDATETIME()](https://learn.microsoft.com/en-us/sql/t-sql/functions/sysutcdatetime-transact-sql) timestamp, not the clock of the worker that initiated the request. A database UTC regression of at most one second uses the last authenticated timestamp instead of moving effective time backward. Quotas and expiry checks use that same effective timestamp, including indexed purging. Larger regressions return unavailable storage, report the safe `DatabaseClockRegression` diagnostic through `OnStorageFailure`, and roll back without accepting a code or advancing state. Repeated backwards readings do not extend the tolerance: it is always measured against the last stored time. This requires synchronized, monitored database time. A large forward database-clock jump cannot reliably be distinguished from an idle interval using these snapshots alone; it can expire state early. Alert on clock drift and unexpected StoreUnavailable counts, and pause affected verification sends and account activation until the time source and state have been checked; do not bypass verification. Do not reset existing snapshots to recover from clock faults. The Turnstile SQL replay store also uses database UTC in the 0.13 preview; external provider timestamp validation still requires a synchronized host clock.

## Rotate snapshot authentication without resetting state (full snapshots only)

The original constructor and existing state remain compatible. The optional
`CreateWithSnapshotAuthentication` factory separates the HMAC key used to authenticate
SQL snapshot contents from the stable guard and challenge identity keys. Use one
independently generated 32–128 byte snapshot key, kept in protected configuration.
A new full-snapshot deployment may use this factory with just its current key.
Indexed guard storage is not supported by this rotation API. Identity keys still
bind quotas, permits, suppression, policy and codes; replacing them requires a
separately planned cutover. Do not confuse authentication-key migration with
rotation of a compromised identity key.

For an existing initialized full-snapshot deployment:

1. Close verification sending, challenge issuance/redemption and account activation at
   the host. Drain **all** request, feedback and maintenance workers that access this state.
   Verify database clock health, take a protected backup, and preserve the exact active policy,
   deployment ID and stable identity keys. Never blank a row.
2. Run the following operation once in a trusted offline administration process. When
   moving from the original constructor, set `allowLegacyIdentityKeys: true`. For subsequent
   rotations supply `previousKey: oldSnapshotKey` instead. Do not supply both.

```csharp
var migration = SqlServerVerificationServices.CreateWithSnapshotAuthentication(
    () => new SqlConnection(protectedConnectionString),
    deploymentId, stableGuardKey, stableChallengeKey,
    new SqlSnapshotAuthenticationKeys(newSnapshotKey, allowLegacyIdentityKeys: true),
    guardOptions: activeGuardOptions, challengeOptions: activeChallengeOptions);

var result = migration.TryReauthenticateSnapshots();
if (!result.GuardReauthenticated || !result.ChallengesReauthenticated)
    throw new InvalidOperationException("Keep verification paused; investigate snapshot migration.");
```

The two authenticated rows are rewritten independently, only when their existing
policy and state match. Missing or blank rows are refused. A failed second
transaction does not undo the first; keep traffic paused and repeat with the
same current and previous configuration after resolving the failure. The API checks
one prior authentication key per row, writes only the current key, and does not
change the version-1 envelope format. It deliberately does not implement a multi-key
history or automatic background re-sign. Do not expose the migration via a public
route or leave the previous-key configuration running during normal traffic.

3. Discard the transitional service instance. Construct a current-key-only service
   using `new SqlSnapshotAuthenticationKeys(newSnapshotKey)` and the same stable
   identity keys and policies. Verify both rows with `PruneExpired()` and confirm
   in staging that spent quotas, suppressed recipients and existing valid challenges
   remain enforced. If any check fails, keep traffic paused. Only restart workers
   with the current authentication key (no previous or legacy fallback).
   An old authentication-key-only worker must fail closed.
4. Remove retired authentication-only keys from live configuration after successful
   verification. Retain protected recovery material only according to the approved
   backup policy. Never reopen a restored snapshot with a compromised key without
   a separate security assessment. Legacy identity keys remain necessary; removing
   legacy authentication fallback does not remove the identity keys.

## Restore and security incident recovery

An authenticated snapshot and initialization seal detect corruption and blanking,
but neither proves freshness. A database writer or a point-in-time restore can
reintroduce previously valid state; deleted indexed rows can also undercount.
Do not rely on a restored quota as the only defense.

- Before restoring a backup or changing identity keys, use an **independent host
  maintenance gate** to stop all new verification sends, resends, challenge issues,
  code redemption and pending account activation across all worker processes, background
  jobs and routes. Do not use Monitor as a replacement for that gate. Keep existing
  upstream limits and bot checks enabled. Disable automatic local fallback or retries.
- Record the affected deployment IDs, active version, policies, key versions, backup
  time and the latest possible time a send or permit, bounce/suppression, challenge or
  replay event could have occurred. Keep this plan outside the affected database.
  Drain workers; preserve current state and logs without publishing secrets.
- Restore only to an isolated database first. Check schema, seal consistency,
  permissions, authenticated state, policies, trusted UTC and provider state; compare
  with independent logs for missing or rolled-back activity. Validate the new application
  version and exact keys against the restored state before deployment.
- If rollback or lost activity is possible, invalidate affected pending registrations,
  outstanding codes/permits and dispatch correlations in the host; protect already-sent
  recipients and known bad addresses using independent provider or host suppression.
  Keep sending closed until **all** affected configured rate-limit, suppression,
  permit-feedback, challenge and replay windows since the latest possible affected
  activity have safely elapsed, or an operator verifies equivalent independent durable
  controls/accounting. Account for late feedback, clock uncertainty and concurrent
  systems; a single daily send window is not enough. If the last activity or required
  control cannot be established, keep the gate closed and escalate.
- Reopen only after staging checks demonstrate no excess sends or activation, including
  an exhausted quota, a previously used code and provider suppression. Obtain operator
  approval, open gradually under independent limits, and monitor denial and error
  counts. Never simply clear storage or seed a fresh namespace to resume sending.
  This runbook is a host responsibility; the library cannot automatically detect an
  authentic rollback or operate a maintenance gate in another application.

## Implementation and operating limits

- Each deployment has a guard row and a challenge row. The adapter uses parameterized SQL and reads a preprovisioned row with UPDLOCK and HOLDLOCK, then reads SYSUTCDATETIME() in a separate command in the same transaction after acquiring the row lock, restores the state, applies the existing transition using that database time, writes the authenticated updated snapshot and commits before returning a successful decision. See [Microsoft's SQL Server table hint documentation](https://learn.microsoft.com/en-us/sql/t-sql/queries/hints-transact-sql-table).
- Guard StoreCapacity is configurable in VerificationGuardOptions for a newly provisioned state. The SQL adapter checks conservative worst-case serialized size against the 16 MiB ceiling at construction and rejects persisted capacity mismatches. This is not a live capacity migration. Do not reseed or silently discard existing protection state. The authenticated policy snapshot format in 0.9 is incompatible with every previous preview. This version expects a freshly provisioned staging deployment only; legacy rows are denied, not adopted or automatically reset.
- The 16 MiB payload maximum and existing bounded counter/flow capacities prevent unbounded persistent state. In the original snapshot mode, every request reads and rewrites the corresponding full snapshot under a transaction, even if it is denied. This deliberately trades efficiency for a small and auditable transaction boundary. A busy or large deployment may experience lock contention, increased transaction-log writes, synchronous thread blocking, or capacity denial. Measure at realistic peak abuse and legitimate traffic before choosing this adapter. For high-throughput systems, use a separately validated normalized relational or atomic distributed implementation.
- The snapshots contain pseudonymous keyed fingerprints, code digests and internal quota/permit/challenge metadata. They do not contain plaintext contact data, verification codes or secret keys. HMAC authentication detects malformed or modified nonempty state and mismatched keys; it is not encryption and cannot prevent an administrator with write access from resetting a row or replaying an earlier authentic snapshot. Trust and protect database write access, prevent accidental reseeding and protect backups/logs.
- Empty rows are for first provisioning only. Never reinsert or zero a live payload, create a new deployment ID to silently reset enforcement, or restore an older snapshot while continuing existing pending sessions. Coordinate migration, backup restore and key rotation offline with operators; invalidate affected pending registrations and use independent protection during recovery. Format version changes are fail-closed, not automatically migrated.
- The core detector's advisory IP velocity observations remain process-local; this adapter shares the enforcement guard and challenge state, not every risk signal. The host still needs independent endpoint request budgets and bot challenges. This package does not prevent traffic that bypasses host integration.
- Schedule maintenance from one trusted backend worker, including during quiet periods. The service's normal requests sweep expired state periodically. A supervised periodic call to `services.PruneExpired()` forces cleanup of both stores and returns separate boolean results; alert on either failure. Do not expose maintenance as a public endpoint. Deleted or expired data can still exist in database backups and logs; enforce a retention policy there.
- Configure short database command and connection timeouts; the caller must supply an appropriate connection string and monitor connection pool availability. No connection retry loop or fallback is supplied. Keep the database clock and all trusted application clocks synchronized.

## Experimental indexed admission store (new staging IDs only)

The optional `SqlServerVerificationServices.CreateIndexedGuard` factory uses the same public services, options and guard algorithm, but separates counters, permits and suppression records into rows in `dbo.SpamShieldGuardRecord`. It authenticates each fetched record (including its expiry and event count), binds the guard header to the policy, checks the database clock and commits all affected rows under the existing deployment header lock. No plaintext contact data is persisted. The challenge state remains a full snapshot.

Use a **new, empty staging deployment** after applying the updated schema. The original constructor still uses snapshots. The two formats deliberately reject each other; there is no live format migration and no automatic fallback. Do not change an initialized deployment's storage format by resetting it or creating a fresh ID. Plan a supervised migration and protection continuity separately.

```csharp
var indexed = SqlServerVerificationServices.CreateIndexedGuard(
    () => new SqlConnection(protectedConnectionString),
    freshStagingDeploymentId, stableGuardKey, stableChallengeKey);
```

In addition to the existing header permissions, grant the dedicated runtime identity SELECT, INSERT, UPDATE and DELETE on the record table for its own security boundary. Do not grant DDL. The transaction selects only the relevant opaque keys, purges fully expired rows via the expiry index and writes only changed records. Global capacity is checked using indexed metadata counts, rather than loading unrelated payloads. Unrelated counters with partially expired windows remain conservatively counted until all their events expire or the counter is touched. This can cause early capacity denial, not extra admissions. Counter payloads still contain their live timestamps and can grow with the busiest quota. Header serialization, metadata aggregation, synchronous I/O, challenge snapshots and individual hot counters remain scalability constraints. No production throughput or p99 target has been demonstrated. As with snapshot storage, privileged database write access can delete records, modify expiry metadata, or replay authentic earlier rows; the HMAC is not a defense against a malicious database administrator. Restrict writes and protect backups.

The CI job `sqlserver-integration` starts a disposable local SQL Server Developer Edition container and runs the same staging probe on both formats with actual ADO.NET. It also verifies lock timeout and rollback after a synthetic server-side abort, and prints concurrent admission and redemption latency/throughput for both storage formats using four independent service instances. It uses only synthetic data, a generated ephemeral password and a new disposable database. Production databases are not a supported target for the integration harness. The job also runs concurrent report writers, deliberately exercises confirmed deadlock recovery, and measures mixed admission and redemption following a seed of 90% of a small configured permit capacity. See [performance and load checks](performance.md) for a larger opt-in benchmark. Review the CI results; passing the bounded synthetic checks is not evidence of production throughput or a guaranteed latency bound. A real staging load test with the intended runtime, client, policy, workload and database architecture remains a release gate.

## Database staging probe (explicit opt-in)

The repository contains a compiled, provider-agnostic [probe source](../examples/RegistrationDemo/SqlServerSmokeProbe.cs), but the ordinary offline demo does not connect to a database. A company developer can copy the probe into a disposable console project on a supported runtime, add a project/package reference to SpamShield.SqlServer and their approved SQL Server client, then invoke it from Main:

```csharp
using Microsoft.Data.SqlClient;
using SpamShield.Examples;

string connection = Environment.GetEnvironmentVariable("SPAMSHIELD_SQL_TEST_CONNECTION")
    ?? throw new InvalidOperationException("Missing staging-only SQL connection.");
string deployment = Environment.GetEnvironmentVariable("SPAMSHIELD_SQL_TEST_DEPLOYMENT")
    ?? throw new InvalidOperationException("Missing freshly provisioned test deployment ID.");
await SqlServerSmokeProbe.RunAsync(() => new SqlConnection(connection), deployment);
```

The connection must point only to an explicitly authorized separate staging database. The deployment ID must begin with `test-` and refer to two fresh, empty rows, unique per test run. The probe generates temporary keys, consumes synthetic permits, records synthetic bounces, issues synthetic codes, checks concurrent admission/redemption from separate connections, verifies wrong-key denial and explicit guard/challenge policy migrations with preservation of live state, and never sends an email. After review, the test database or unused test rows may be cleaned up by its administrator; never reset live rows. The probe recreates service objects but is not a substitute for testing a full process/server restart.

## Release acceptance

Before production rollout:

- Run the real SQL probe against the actual supported client and SQL Server version, with the staging runtime permissions and encrypted connection.
- Verify shared budgets, bounce/replay state and code lockout survive an actual application restart and a second process. Exercise worker clock skew, database time monitoring, and the coordinated policy migration/rollback procedure in staging. Test slow/missing DB, lock timeout and interruption in a disposable environment; ensure no send or activation on uncertainty.
- Benchmark realistic worst-case abuse and regular customer traffic, including database transaction-log growth, snapshot size and p50/p95/p99 latency. Confirm reasonable availability; do not increase quotas simply to make a load test pass.
- Exercise pending record authorization, conditional durable account activation, authenticated provider feedback correlation, retention, monitoring, monitoring-to-enforcement rollout and operational recovery with independent review. Keep private business data and secrets outside the generic repository.

The offline suite covers state semantics and simulated storage boundaries; real SQL integration and host staging remain release gates.

The 0.13 guard policy adds sustained source/network dimensions and changes default counter capacity. Previous initialized guard headers are intentionally incompatible. New isolated staging namespaces are supported; existing deployments require reviewed state-preserving migration. Do not erase old state or provision a replacement namespace to bypass active limits.
