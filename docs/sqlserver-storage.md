# SQL Server storage preview

The optional **SpamShield.SqlServer** package persists verification send limits, permit correlation, invalid-recipient suppression and registration challenge state across application instances using one shared SQL Server database. It reuses the existing guard and challenge algorithms rather than implementing a second set of security rules.

This is a low-to-moderate registration-traffic preview, not a general high-throughput distributed cache. The offline tests exercise the transition algorithms and ADO.NET command sequence; they do not establish real SQL Server lock behavior, provider compatibility, throughput or fault tolerance. No company's database is accessed by the library until the host deliberately configures it.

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
dotnet add package SpamShield.SqlServer --version 0.8.0-preview.1 --source /absolute/path/to/artifacts
```

Use an approved, supported SQL Server ADO.NET client compatible with the host (for example Microsoft.Data.SqlClient). The library itself has no dependency on a specific client package. Deploy on a supported .NET runtime; the package targets .NET 6 for compilation compatibility only.

An authorized database administrator must:

1. Review [schema.sql](../src/SpamShield.SqlServer/schema.sql) and apply it first to a separate disposable staging database, not a production database. It creates a dedicated table and changes no registration/business tables. If it already exists, verify the table definition manually.
2. Provision two initially empty rows once per deployment. Use one distinct stable deployment ID such as `test-example` in staging. The command below is for a newly provisioned staging namespace only; it must not reset, truncate or overwrite live state.

```sql
INSERT INTO dbo.SpamShieldState (DeploymentId, StateKind, Payload)
VALUES ('test-example', 1, 0x), ('test-example', 2, 0x);
```

3. Give the runtime database identity only the required SELECT and UPDATE access to its own verification-state data; do not give it DDL, INSERT or DELETE permissions for this table. Isolate different security trust boundaries in separate databases or enforce appropriate database-level access control. The deployment field alone is logical isolation, not a SQL authorization boundary.
4. Configure encrypted transport, authenticated server certificates, protected credentials, database encryption/backup protection and restricted access to logs. Use a dedicated fresh connection on every operation, outside unrelated ambient transactions. Do not add triggers to the state table. Normal affected-row reporting must be available.
5. Generate and protect two independently generated random keys (32–128 bytes) for guard and challenge services. All workers in the same deployment need identical keys and policy, consistent UTC clocks, and the same database and deployment ID. Do not generate new keys each time an app starts.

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

## Implementation and operating limits

- Each deployment has a guard row and a challenge row. The adapter uses parameterized SQL and reads a preprovisioned row with UPDLOCK and HOLDLOCK, then restores the state, applies the existing transition, writes the authenticated updated snapshot and commits before returning a successful decision. See [Microsoft's SQL Server table hint documentation](https://learn.microsoft.com/en-us/sql/t-sql/queries/hints-transact-sql-table).
- Guard StoreCapacity is configurable in VerificationGuardOptions for a newly provisioned state. The SQL adapter checks conservative worst-case serialized size against the 16 MiB ceiling at construction and rejects persisted capacity mismatches. This is not a live capacity migration. Do not reseed or silently discard existing protection state. The new sustained quota and grouping rules require a coordinated upgrade of all workers; this preview expects a fresh staging deployment.
- The 16 MiB payload maximum and existing bounded counter/flow capacities prevent unbounded persistent state. Every request reads and rewrites the corresponding full snapshot under a transaction, even if it is denied. This deliberately trades efficiency for a small and auditable transaction boundary. A busy or large deployment may experience lock contention, increased transaction-log writes, synchronous thread blocking, or capacity denial. Measure at realistic peak abuse and legitimate traffic before choosing this adapter. For high-throughput systems, use a separately validated normalized relational or atomic distributed implementation.
- The snapshots contain pseudonymous keyed fingerprints, code digests and internal quota/permit/challenge metadata. They do not contain plaintext contact data, verification codes or secret keys. HMAC authentication detects malformed or modified nonempty state and mismatched keys; it is not encryption and cannot prevent an administrator with write access from resetting a row or replaying an earlier authentic snapshot. Trust and protect database write access, prevent accidental reseeding and protect backups/logs.
- Empty rows are for first provisioning only. Never reinsert or zero a live payload, create a new deployment ID to silently reset enforcement, or restore an older snapshot while continuing existing pending sessions. Coordinate migration, backup restore and key rotation offline with operators; invalidate affected pending registrations and use independent protection during recovery. Format version changes are fail-closed, not automatically migrated.
- The core detector's advisory IP velocity observations remain process-local; this adapter shares the enforcement guard and challenge state, not every risk signal. The host still needs independent endpoint request budgets and bot challenges. This package does not prevent traffic that bypasses host integration.
- Schedule maintenance from one trusted backend worker, including during quiet periods. The service's normal requests sweep expired state periodically. A supervised periodic call to `services.PruneExpired()` forces cleanup of both stores and returns separate boolean results; alert on either failure. Do not expose maintenance as a public endpoint. Deleted or expired data can still exist in database backups and logs; enforce a retention policy there.
- Configure short database command and connection timeouts; the caller must supply an appropriate connection string and monitor connection pool availability. No connection retry loop or fallback is supplied. Keep the database clock and all trusted application clocks synchronized.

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

The connection must point only to an explicitly authorized separate staging database. The deployment ID must begin with `test-` and refer to two fresh, empty rows, unique per test run. The probe generates temporary keys, consumes synthetic permits, records synthetic bounces, issues synthetic codes, checks concurrent admission/redemption from separate connections, verifies wrong-key denial, and never sends an email. After review, the test database or unused test rows may be cleaned up by its administrator; never reset live rows. The probe recreates service objects but is not a substitute for testing a full process/server restart.

## Release acceptance

Before production rollout:

- Run the real SQL probe against the actual supported client and SQL Server version, with the staging runtime permissions and encrypted connection.
- Verify shared budgets, bounce/replay state and code lockout survive an actual application restart and a second process. Test slow/missing DB, lock timeout and interruption in a disposable environment; ensure no send or activation on uncertainty.
- Benchmark realistic worst-case abuse and regular customer traffic, including database transaction-log growth, snapshot size and p50/p95/p99 latency. Confirm reasonable availability; do not increase quotas simply to make a load test pass.
- Exercise pending record authorization, conditional durable account activation, authenticated provider feedback correlation, retention, monitoring, monitoring-to-enforcement rollout and operational recovery with independent review. Keep private business data and secrets outside the generic repository.

The offline suite covers state semantics and simulated storage boundaries; real SQL integration and host staging remain release gates.
