# Performance and load checks

The tests use synthetic registration attempts. They do not create real accounts, send messages or contact external services.

## Run locally

After the locked restore and Release build:

    dotnet run --project examples/RegistrationDemo -c Release --no-build -- --load-test

Defaults: 1,000 operations and 8 workers. You can choose 100–20,000 operations and 1–32 workers:

    dotnet run --project examples/RegistrationDemo -c Release --no-build -- --load-test 5000 16

The test checks that:

- Ordinary and disposable email examples get the expected detector decisions.
- A shared source reaches the review threshold even when requests overlap.
- A busy source cannot exceed its verification quota, while a separate ordinary source can still send within its quota.
- A verification code can be redeemed only once.
- A deliberately paused reporting writer fills its queue and counts the reports it cannot accept. Drops are expected in this scenario, not an admission failure.

A challenge redemption sample is capped at 1,000 operations; the reporting queue has 128 ordinary slots and batches up to 16 available receipts. These deliberately small test settings are not recommended production limits. All unexpected decisions, incorrect totals and unaccounted losses fail the test.

## Read the results

- **Operations per second:** how many calls completed per second in that test.
- **p50:** half of the measured calls finished within this time.
- **p95 / p99:** 95% / 99% of calls finished within this time.
- **Max:** the slowest measured call.
- **Written / failed / dropped:** reports the worker confirmed, failed to confirm, or did not queue.

Each timed operation includes the library call, including waiting for any internal lock or SQL operation. It does not measure browser requests, network latency to the actual application, email delivery, or end-to-end registration. Reporting enqueue latency measures capture only; drain time is reported separately. The offline writer is a controlled test double, not a database.

The build-test-pack CI job runs the offline tests. The separate sqlserver-integration job starts a disposable local SQL Server, measures 64 mixed admission requests and 16 concurrent redemptions in each storage format (four workers), then checks exact decisions. It also checks a 64-detail / 1,000-rate-limit reporting burst, batch rollback, duplicate receipts and persisted totals. Aggregated rate-limit receipts represent multiple observed attempts; 1,064 reported attempts do not imply 1,064 database rows. The harness uses only the disposable database. It cannot target a remote production service.

## Populated SQL workload and reporting concurrency

The real SQL CI job also runs two independent report writers with mixed outcome/reason keys in opposite arrival orders, replays overlapping receipt batches, checks every resulting counter and finding against the original inputs, and verifies non-deadlock rollback. A controlled lock cycle on real receipt/rollup rows makes the report transaction a deadlock victim (error 1205). The writer must retry once on a new connection and persist the weighted receipt exactly once. This tests recovery; no assertion is made that SQL Server can never deadlock.

Both SQL storage formats are then seeded through the public challenge API to 90% of a deliberately configured permit limit: by default **115 of 128 permits and corresponding challenge flows**, followed by two fresh challenges. The bounded mixed admission test includes ordinary requests with capacity left and deliberately refused source-limited requests. It checks that expected ordinary requests receive distinct permits and the refused calls do not. The mixed redemption test checks one successful use, duplicate redemption, invalid guesses and exhaustion. These are distinct service instances and connections in one process, not a multi-host load benchmark.

The default CI run measures 64 calls per admission/redemption phase with four workers per format. To run a larger test without a local SQL installation, manually dispatch the CI workflow in GitHub Actions on the reviewed branch and enter the optional SQL capacity, operation and worker inputs (start with 1000, 200 and 8). The manual SQL job has a longer but bounded 60-minute deadline; ordinary PR runs keep their normal 15-minute deadline and small defaults. For a larger local developer measurement, start a **disposable local SQL Server Developer container**, set SPAMSHIELD_SQL_TEST_PASSWORD to that container's secret through protected environment configuration, and run the same integration project:

    dotnet restore tests/SpamShield.SqlServer.Integration --locked-mode
    dotnet run --project tests/SpamShield.SqlServer.Integration -c Release --no-restore -- --capacity-probe 1000 200 8

Arguments are configured permit capacity (100–8000), calls per phase (16–2000), and independent workers (2–16). This runs the normal SQL integration suite as well. Start small; seeding a large snapshot via the genuine APIs can take considerable time. Stop or reduce workload if the live-flow measurement window is exceeded. The larger probe is opt-in and is not part of each CI run. No production limits, credentials, storage formats, or settings are changed; the harness only connects to loopback, creates a unique synthetic database and drops it on completion.

Compare the seed time, p50/p95/p99/max, operations per second, unavailable decisions and categorical diagnostics between formats and runs. The probe reports stored snapshot/header and indexed record payload bytes and whole-database log allocation/usage samples. SQL timeouts may appear as database diagnostics; diagnostics can be multiple per request and log samples are not per-operation write volume. No hard latency threshold is applied in the disposable CI job. The configured-capacity percentage is not a percentage of the default deployment's real SQL storage, bytes, throughput or challenge capacity. For example, 4000 configured permits seeds 3600 active permits/flows, not 90% of the default 20,000-flow ceiling.

## Before enabling production enforcement

Repeat tests against the intended application and database in a separate authorized staging environment. Start with normal measured traffic, then increase to expected peaks and short bursts. Check latency, CPU, memory, SQL lock waits/timeouts, database and transaction-log growth, and reporting gaps. Include legitimate registrations alongside high-volume synthetic traffic, repeat runs and compare results on the same infrastructure. Set a latency/availability target based on the application's needs. Do not raise verification quotas to make the tests pass.

A successful synthetic test is not a capacity guarantee. No fixed latency or throughput threshold is applied in CI because runner hardware varies; staging measurements and agreed limits are still required. SQL storage still uses synchronous enforcement calls and shared locks, which can limit scaling. Reporting counters are process-local and a failed write may have an uncertain commit; they cannot prove complete historical coverage across restarts or workers.
