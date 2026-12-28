# Preview validation

The initial preview was validated with .NET SDK 10.0.100 on Linux:

- Locked dependency restore completed.
- Release build: 0 warnings, 0 errors.
- xUnit: 56 passed, 0 failed, 0 skipped.
- Demonstration: ordinary format allowed, known disposable and non-personal numbers rejected, related watched domain reviewed, malformed email rejected.
- NuGet: package creation succeeded; separate consumer restored from the local package source and successfully ran a smoke test (normal and abusive synthetic inputs).
- Bundled domain-list SHA-256 matches its recorded provenance.
- GitHub Actions workflow is configured; it has not been run on GitHub.

The tests use synthetic values and public data. These results show that the tested behavior works. They do not measure effectiveness against live attacks or the rate of false positives in production.

Before enforcement, use labeled legitimate and abusive samples in a private staging environment, evaluate classification quality and latency, verify that a review decision actually triggers verification, and exercise the rollback from enforcement to monitoring.

## Domain intelligence preview

Validated on .NET SDK 10.0.100:

- Release build: 0 warnings and 0 errors.
- xUnit: 99 passed, 0 failed, 0 skipped (56 existing cases plus 43 new cases).
- Offline console demo passed without external network calls.
- Both NuGet packages were built; a separate consumer restored the optional package and matching core from the local package source, compiled, and executed the disabled-lookup path.
- One explicit live test against the reserved public example.org domain returned a 1995-08-31 RDAP registration date and NullMx DNS classification. This only demonstrates that the two live protocols worked for that public domain at test time.
- New protocol tests use synthetic mocked HTTP responses, including failure, cancellation, malformed response, request-bound and cache scenarios.
- CI configuration updated to package both artifacts. Remote CI has not yet run for this branch.

These results do not establish production spam detection accuracy. The optional adapter is not enabled in any actual registration application.

## Verification guard preview

Validated on .NET SDK 10.0.100 on Linux:

- Locked restore and Release build: 0 warnings, 0 errors.
- xUnit: 133 passed, 0 failed, 0 skipped (99 existing cases plus 34 guard cases).
- Offline demos: existing contact assessments passed; the guard demonstration admitted requests up to a sample source budget, then denied further admissions and suppressed a retry after simulated confirmed invalid-recipient feedback.
- All three version 0.3.0-preview.1 NuGet packages built successfully. A separate consumer restored the guard and core from a local package feed, compiled, and exercised the permit/feedback/suppression flow.
- Guard tests cover exact rolling-window boundaries, concurrent admission, capacity, normalization, scope isolation, feedback correlation and duplicate events, and storage failure behavior.

The tests do not establish live abuse prevention rates, provider cost savings, production throughput, or false-positive rates. The built-in store is process-local. No mail provider, production account workflow, CAPTCHA, shared store or actual registration application was connected. Remote CI must still run for this branch.

## SendGrid feedback preview

Validated with .NET SDK 10.0.100 on Linux:

- Locked restore and Release build: 0 warnings, 0 errors.
- xUnit: 185 passed, 0 failed, 0 skipped (133 existing cases and 52 new SendGrid cases).
- Tests use synthetic signed payloads and public verification keys, including a signature independently produced with OpenSSL. They cover invalid signatures, timestamps, malformed batches, wrong and unknown recipients/permits, replay, concurrency, source cooldown, and retryable storage failures.
- Offline demos passed; the provider demo rejected an invalid signature, recorded one authentic hard bounce, deduplicated the replay, and temporarily suppressed the recipient.
- All four version 0.4.0-preview.1 NuGet packages built. An isolated consumer restored the adapter, guard, and core from the local feed and executed the signed feedback flow on .NET 10. The same consumer compiled against the .NET 6 target with 0 warnings/errors (compile only; no unsupported runtime execution).

The host must still wire the outgoing verification sends, trusted dispatch records, raw HTTP webhook endpoint, signing public keys, and shared storage as needed. No live provider account, production application or actual provider event was used. No claims about production detection accuracy or volume reduction follow from synthetic tests. Remote CI must still run for this branch.

## Verification challenge preview

Validated on .NET SDK 10.0.100 on Linux:

- Locked restore and Release build: 0 warnings, 0 errors.
- xUnit: 217 passed, 0 failed, 0 skipped (185 existing cases plus 32 new challenge cases).
- Challenge tests cover code confidentiality, exact context binding, expiration boundaries, cumulative attempts and resend limits, concurrent issue and redemption, storage capacity, backward clock behavior, guard denial and store failure.
- All four offline demos completed. The new demo rejected a wrong code, accepted a correct one, and rejected its replay without printing the code or sending any email.
- All five version 0.5.0-preview.1 NuGet packages built. A separate consumer restored the challenge package and dependencies from the local feed, exercised issue, verification and replay on .NET 10, and compiled against .NET 6 with zero warnings/errors (compile only; no unsupported runtime execution).

No actual registration endpoint, shared challenge store, mail provider, database activation transaction, or production account was exercised. Before deployment, review the host integration and independently test session binding, durable activation, endpoint throttling, shared state where required, restart behavior, concurrent resends and recovery. Remote CI must still run for this branch; no live spam reduction is claimed.

## SQL Server storage preview

Validated on .NET SDK 10.0.100 on Linux:

- Locked restore and Release build: 0 warnings, 0 errors.
- xUnit: 250 passed, 0 failed, 0 skipped (217 existing cases plus 33 storage cases).
- New tests exercise an independent transactional test backend and ADO.NET test doubles: durable state round trips, shared quota, challenge redemption, bounce replay, pruning, deployment isolation, malformed/authentication failures, key changes, missing rows, simulated rollback, parameterized commands, transaction sequencing and affected-row checks.
- All four prior offline demos completed. All six version 0.6.0-preview.1 NuGet packages built. The SQL Server package contains the schema, readme and target library. An isolated package consumer restored the adapter and dependencies from the local feed, exercised connection-failure denial and maintenance results on .NET 10, and compiled with 0 warnings/errors against .NET 6 (compile only; no unsupported runtime execution).

No real SQL Server, client driver or company database was contacted. The probe source compiled with the demo, but was not executed against a database. SQL locking behavior and performance must be tested with the approved client and actual staging database. The snapshot design is bounded but rewrites state on every operation, so realistic contention, latency, storage and transaction-log growth must be measured. Shared advisory detector velocity, host dispatch/account state and production integration remain outside this milestone. Remote CI and independent review are still required.

## Turnstile preview

Validated on .NET SDK 10.0.100 on Linux:

- Locked restore and Release build: 0 warnings, 0 errors.
- xUnit: 337 passed, 0 failed, 0 skipped (250 existing cases plus 87 new Turnstile cases).
- Tests use mocked Siteverify responses and ADO.NET test doubles. They cover fixed POST endpoint and form encoding, optional IP forwarding, token/context boundaries, precise hostname/action/context and timestamps, malformed/duplicate JSON, response size, timeout/cancellation, provider failures, local concurrency and rolling budgets, shared preclaims, replay storage capacity and expiration, SQL parameters, transaction sequencing and simulated rollback.
- All five offline demos completed. The new mock-provider demo returned Verified for a synthetic token, Replay for its reuse and ContextMismatch for another session context.
- All seven version 0.7.0-preview.1 packages built. The Turnstile package contains its readme, replay schema and target library. A separate consumer restored the package and core from the local feed and exercised failure-mode denial before provider access on .NET 10. It compiled against .NET 6 with zero warnings/errors (compile only; no unsupported runtime execution).

No real widget, Cloudflare account/key, browser interaction, Siteverify request, mail provider or SQL Server connection was used. Real browser/host/session integration, real provider validation, the compiled SQL replay probe and performance/failure tests remain staging release gates. Passing offline tests do not establish actual bot detection effectiveness or user experience. The CAPTCHA feature is independent of the prior preview's external review; review the new changes before merging.

## Admission hardening preview

Validated on .NET SDK 10.0.100 on Linux after an independent review of the earlier 0.6 preview:

- Locked restore and Release build completed with zero warnings and errors.
- Official xUnit runner: 350 passed, 0 failed, 0 skipped (337 existing cases, including updated expectations, plus 13 new cases).
- Simulated 25 hours at the default burst rate across four scopes: admissions reached the explicit sustained quota, then resumed at the rolling boundary without an unexpected store-capacity denial. Delayed feedback for two admission windows also fit the default store.
- Regression cases cover incompatible retention/capacity configuration, configured SQL snapshot capacity, provider-specific alias budgets without changing exact delivery identity, IPv6 prefix boundaries, source-required defaults, velocity saturation and cancelled enrichment.
- All seven 0.8.0-preview.1 packages built, and all five offline demos completed. The NuGet vulnerability listing (including transitive dependencies) completed and reported no known vulnerable packages from its configured source at the time of the check; this is not a comprehensive security audit.

This is a partial response to review findings, not a release approval. The sustained quota intentionally denies otherwise admissible sends at its configured threshold; it does not prevent adversaries from consuming that budget. Large custom quotas require validated counter and event capacity and appropriate storage. The snapshot adapter remains experimental. SQL tests model transactional behavior only; no real database or external provider was contacted. Existing persisted capacity and new budget keys require a coordinated migration before use; no migration is provided.

Remaining release gates include authoritative shared time and policy upgrades, durable SQL design and real-database concurrency/latency tests, SendGrid retry semantics and authenticated feedback under real provider retries, secret rotation, input-validation review, host-side dispatch/activation integration, real Turnstile validation, private representative traffic tests, and another independent code review on the current revision. Do not enable production enforcement until these gates and the organization's deployment review have passed.

## Shared state consistency preview

Validated the 0.9.0-preview.1 revision on .NET SDK 10.0.100:

- Locked restore and Release build succeeded with zero warnings and errors.
- Official xUnit runner: 367 passed, 0 failed, 0 skipped (350 previous cases including updated clock expectations, plus 17 new regression cases).
- Tests exercise worker clock skew, database timestamp acquisition after row locking, unavailable or regressed database time, injected local clock rollback, quota-count migration across all send dimensions, current-policy processing of older permits, reduced-limit retry timing, stale workers, failed migration rollback, legacy snapshot rejection, and existing-flow challenge policy preservation.
- All seven packages built and all five offline demos ran. The staging SQL probe compiles and now includes policy migration checks; it was not executed against a real database.
- NuGet vulnerability listing including transitive dependencies completed and reported no known vulnerable packages from the configured source at the time of the check.

This addresses the worker-clock and policy-drift review findings within the built-in guard and challenge adapters. A database forward clock jump remains a time-source risk, and other modules (including Turnstile replay and provider timestamps) have separate time behavior. The SQL policy snapshot format intentionally rejects prior preview snapshots. Guard count-only migrations require matching windows, retention, identity and capacity; other changes need a separate reviewed migration. Existing challenge flows keep their original rules until expiration. These choices prevent unintentional loss of live protection but require coordinated deployment. All database tests use test doubles. Real database correctness, contention, snapshot performance, provider feedback and host integration remain release gates. This is not production approval.

## 0.10.0-preview.1: indexed guard storage (experimental)

Validated on .NET SDK 10.0.100:
- Locked solution restore and Release build: successful, 0 warnings/errors.
- Official xUnit runner: 377 passed, 0 failed/skipped, including indexed persistence regression, capacity, policy migration, differential, corruption, rollback and concurrency tests using a transactional test double (not a SQL emulator).
- All seven NuGet packages produced. The separate SQL integration runner restores in locked mode and builds cleanly; NuGet's direct/transitive vulnerability audit reported no known vulnerabilities for that runner at the time of this check.
- **Not executed locally:** actual SQL Server container integration. The new CI job exercises the database with both storage formats, independent connections/workers, challenge redemption, feedback, policy migration, lock timeout and an aborted transaction; it logs a small sequential latency sample. Check CI results before accepting this change.
- **Still open:** indexed challenge flows, async persistence, realistic at-capacity latency/throughput, failure during commit (rather than a precommit abort), deployment-specific migration and host compatibility. The original snapshot store remains available. Experimental indexed guard storage is new-staging-only, not a production migration or a full resolution of review finding SS-06.

## 0.11.0-preview.1: bounded SendGrid retries

Validated on .NET SDK 10.0.100:
- Locked solution restore, Release build and separate locked SQL integration runner build succeeded with zero warnings/errors.
- Official xUnit runner: 384 passed, 0 failed/skipped. New regressions cover a partial batch retried with the identical original signature after 23 hours, an inclusive 24h05m age boundary and rejection after it, duplicate feedback after suppression expiry, a delayed first bounce, expired permits, incompatible retention and a shorter configured window.
- Synthetic guard capacity test issues 24,000 permits over three rolling admission windows and records 24,000 overlapping suppressions, without unexpected capacity denial. The built-in defaults retain permits for 48h and increase suppression capacity to 26,000. This test is not a SQL throughput benchmark.
- All seven NuGet packages built and the offline SendGrid demo passed.

Twilio documents retries for up to 24 hours; signature reuse is reported by a third-party integration, not established by the provider's own documentation. No real provider request was made. The bounded signature-age change accommodates either signature behavior, with durable permit correlation still required. Actual provider retry behavior, late first bounces, dispatch retention, and host-specific thresholds remain staging validation gates. The new default guard retention/capacity is intentionally incompatible with an initialized SQL deployment using older defaults; do not reset live state. Preserve the old explicit policy or coordinate a reviewed migration. Both GitHub checks were reported successful by the maintainer on the preceding indexed-storage PR, including real SQL Server smoke integration; no production-scale performance is established. Re-run both checks on this revision.

## 0.12.0-preview.1 staging handoff

- Locked restore and Release build succeeded using the .NET 10 SDK; official xUnit runner: 398 passed, zero failed or skipped.
- All seven NuGet packages built; a clean package-only ASP.NET Core consumer restored from those artifacts and passed the same HTTP self-test as the project-reference demo (two synthetic dispatches, four withheld, identical public responses).
- Bundled dataset SHA-256 matched the pinned provenance. SQL integration harness restored and compiled; new real database blanked-state checks still require the SQL CI job.
- This validates the example and covered regression behavior, not actual host integration or production readiness. Independent follow-up review and the staging checklist remain release gates.

## 0.13.0-preview.1 second-review hardening

- Locked restore and Release build succeeded on .NET 10. Official xUnit runner: 413 passed, zero failed or skipped. The extended quota/capacity regressions, phone presentation, large signed webhook batch and replay SQL protocol cases passed.
- HTTP self-test passed using project references and a new consumer restored solely from the built NuGet packages; seven packages packed successfully. The per-source endpoint budget denied the over-limit request.
- The SQL integration harness restored and compiled. New actual replay database checks require the GitHub SQL job; no SQL Server was available in the development workspace.
- Independent provider/browser tests, intended host integration, state migration/recovery and concurrent sustained-load validation remain open. This is not a production approval.

## Dashboard and enforcement reference

The ASP.NET Core self-test now checks real synthetic hard rejections, a held review, guard denial, endpoint throttling, dashboard counts, default masking, full-contact opt-in, HTML escaping, filtering, no-store and the staff policy (anonymous 401, ordinary customer 403, authorized staff 200). Additional unit tests cover bounded audit eviction, expiry, concurrent counts and malformed contact masking, separate contact fields and full-contact bounds. The reference is not a durable audit log or a production rollout; test the actual host's authentication and role policy separately.

## 0.14.0-preview.1 review candidate

The maintainer reported a successful Release build, 526 passing unit tests, the synthetic HTTP self-test and bounded load checks at the end of PR 15. These are baseline results, not a new run of the 0.14 candidate. New CI gates check security advisories, fetched Git history, both bundled dataset hashes, all seven archive manifests/notices and isolated packaged consumers. Revalidate the complete candidate on the intended SDK and real SQL CI, and record findings privately. The [release checklist](release-checklist.md) distinguishes repository checks from real staging and production approval.

## 0.15.0-preview.1 pilot candidate verification

In addition to the existing .NET, HTTP, synthetic load and real SQL checks, CI runs:

    python3 -m unittest discover -s scripts -p 'test_*.py'

The offline artifact tests check seven expected filenames, exact SHA-256 generation, detection of tampering and mismatched CI identity, rejection of missing/unexpected files and malformed provenance, no overwrite of recorded metadata, and no interpretation of paths from a checksum file. They use synthetic files, not actual NuGet archives. The package verifier separately checks the real archives and the CI consumer tests exercise those packages. See the [release checklist](release-checklist.md) for validating the downloaded candidate.

The final candidate needs a successful new run of both required jobs before any controlled pilot handoff. A separate weekly dependency audit checks the locked graph even when no PRs are opened.
