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

## Before enabling production enforcement

Repeat tests against the intended application and database in a separate authorized staging environment. Start with normal measured traffic, then increase to expected peaks and short bursts. Check latency, CPU, memory, SQL lock waits/timeouts, database and transaction-log growth, and reporting gaps. Include legitimate registrations alongside high-volume synthetic traffic, repeat runs and compare results on the same infrastructure. Set a latency/availability target based on the application's needs. Do not raise verification quotas to make the tests pass.

A successful synthetic test is not a capacity guarantee. No fixed latency or throughput threshold is applied in CI because runner hardware varies; staging measurements and agreed limits are still required. SQL storage still uses synchronous enforcement calls and shared locks, which can limit scaling. Reporting counters are process-local and a failed write may have an uncertain commit; they cannot prove complete historical coverage across restarts or workers.
