# Follow-up to the 0.6 preview review

The first independent review preceded the Turnstile and subsequent hardening work. This list is a developer assessment of changes, not a new independent verdict. Re-review the current tree and confirm each result; do not assume closure based on passing tests alone.

| Finding | Follow-up status |
| --- | --- |
| SS-01 | Configurable capacities and sustained application budget; indexed guard introduced. Real deployment sizing and sustained-load runs still needed. |
| SS-02, SS-03 | IPv6 prefix grouping and provider-aware alias grouping added. Shared hosting, rotation across networks and unknown alias semantics remain limitations. |
| SS-04, SS-05 | Guard/challenge SQL clock sampled under lock, stable process clock, policy fences and controlled migrations. Review Turnstile clock separately. |
| SS-06 | Actual SQL CI and indexed storage added; serial header lock and challenge snapshots still constrain scale. Benchmark and recover on intended topology. |
| SS-07 | Bounded delayed signed webhook handling and permit retention added. Confirm real retry behavior in isolated SendGrid staging. |
| SS-08 | The project now includes an MIT license. Third-party dataset notices and package metadata must be maintained. |
| SS-09 | Initialization seal detects blanked live header after migration; authentic rollback and privileged writer tampering remain out of scope. |
| SS-10 | Categorical diagnostic callbacks and known storage-exception handling added. Review coverage and returned-unavailable monitoring. |
| SS-11, SS-12 | Guard remains independent of detector velocity limits; host rate limit must cover all routes, including aborted/malformed submissions. Detector capacity still a limitation. |
| SS-13, SS-22 | Broader phone input support and review for ambiguous/implausible patterns; full numbering-plan and ownership checks not implemented. |
| SS-14, SS-15 | Exact-domain intelligence is advisory, and recipient case/delivery correlation requires careful host handling. Re-review open edge cases. |
| SS-16 | Coordinated key replacement/recovery design remains open; never reset live state. |
| SS-17 | Trusted source required by default; session-only support explicit opt-in. |
| SS-18, SS-19, SS-20 | Actual SQL CI, regression tests and package-consuming HTTP example added. More mutation, custom store contract, sustained/concurrent load and runtime coverage remain. |
| SS-21 | Re-review cancellation/cache behavior; optional domain intelligence can be disabled. |
| SS-23 | Host must design durable conditional activation and recovery for interrupted verification. |
| SS-24, SS-25 | Staging integration guidance, package consumer test and LF dataset hash check added; check all package metadata and links. |
| SS-26 | Some storage error handling shared; other internal duplication remains. |
| SS-27, SS-28 | Monitor default is deliberate; opt-in remote lookups and pseudonymous storage have documented privacy limits. Confirm host policy and exclusions. |

See [staging handoff](staging-handoff.md) for deployment gates. Keep raw incident data, review artifacts containing private context, customer details and deployment-specific settings outside this repository.

## Round 2 follow-up (0.13 preview)

The second review found a shared-budget availability weakness and several integration gaps. Follow-up work adds sustained source and broader IPv6 quotas, preserves existing global circuit breakers, expands built-in counter/event capacity, normalizes common phone presentation, narrows hard 555 rejection, uses SQL UTC for replay claims, exercises the replay SQL schema in CI, accepts larger bounded signed event batches, and partitions the loopback demo limiter by trusted source. These are mitigations; distributed abuse and shared legitimate networks still need measured host-specific quotas, a validated upstream bot challenge, endpoint protection and load testing. The provider and actual host are not validated by the synthetic example.

Remaining production gates include real provider/browser/load checks, durable host activation and recovery, asynchronous storage and contention testing, key rotation/recovery rehearsal, and complete operational monitoring. Before public distribution, review license notices, scan the entire Git history and set up a private vulnerability-reporting contact. Review findings and any private operational details remain outside the public repository.

## 0.13 security follow-up (draft PR)

- R-02: capacity alone no longer forces Review by default; bounded overflow counts retain a coarse velocity signal, and hosts can explicitly opt into capacity-only Review when a recovery path exists.
- R-01: independent scope and broader network quotas mitigate one-scope/allocation exhaustion, not arbitrary distributed exhaustion of the global ceiling. Host edge controls, alerts, measured quotas and SQL migration remain required.
- R-04/R-12: case-folded suppression and cancellation-safe RDAP bootstrap. Suppression identity changes fence earlier initialized SQL policies.
- R-10: regression coverage for redirect/cookie settings, DNS client-subnet suppression, scoped session cooldown, persisted pressure and record-key binding (already covered on the base). Mutation and actual CI runs remain to be performed.
- R-03 and other outstanding review items remain open; no production readiness claim. Tenant fairness and review handling must be agreed with the host operator.

## Detection reliability follow-up

- M-01: common numeric extensions and known parenthesized labels are supported without weakening hard rules for the underlying number.
- M-02: overflow entries are reused on saturation and Operations shows observed capacity pressure; continual network churn can still reduce coverage. Guard and edge rate limits remain independent.
- L-04: documented actual velocity capacity defaults and project license.
- L-05: the bundled ICANN suffix rules select the registrable domain for RDAP, while DNS checks the original domain. Registration age remains advisory and does not establish subdomain/mailbox age.

These are implementation changes pending build, CI and independent review, not proof of production readiness.

## Verification abuse follow-up

- Shared send budget exhaustion: optional reserved capacity for independently host-authorized continuations, without increasing any hard quota. Ordinary capacity can still be exhausted; host trust, earlier pressure monitoring and realistic budget sizing are needed.
- Turnstile shared attempt exhaustion: optional per-source budget before token claim and provider validation. The local global cap remains; distributed abuse, shared IPs and deployment-wide endpoint budgets still need attention.
- Resend admission: built-in challenge stores perform a non-authorizing eligibility check before consuming a permit, then recheck eligibility upon issuance. Concurrent races and uncertain outcomes may still consume permits without sending. SQL preflight adds storage work; load testing remains open.

These are developer mitigations, not independent finding closures or approval for production enforcement.


## Dashboard security follow-up

- Export access requires a separate authorization policy, stable staff ID and an explicit audit writer. Missing audit storage fails closed before download. All supported download modes share bounded concurrency and record start/terminal metadata without contact search values. Durable audit persistence is the host's responsibility; the demo does not supply it.
- HTTP regressions exercise direct download authorization, contact-hidden filters, audit outages and interrupted downloads, plus valid-token policy publishing and cross-actor preview rejection. The plain demo no longer exposes an anonymous contact dashboard.
- Mobile chart scrolling, keyboard focus, light-theme text contrast, recommendation-based risk colors, and weaker-policy warnings address usability findings. These changes still need browser and accessibility checks.
- The reporting-loss banner reflects local capture errors or optional process delivery counters. Durable cross-worker and historical completeness reporting, SQL contention checks, and independent review remain open.

These changes are not a production-readiness approval.


## SQL storage reliability follow-up

- M-10 (partial): full snapshots support an independent HMAC key and explicit offline reauthentication using at most one previous key per row, preserving identity keys and live state. Indexed guard/keyed identity rotation still requires a rehearsed cutover. No live multi-worker key migration is claimed.
- M-11 (partial): separate optional verification runtime roles and a restore/incident runbook with host-side verification shutdown, reconciliation and expiry gates. Authenticated rollback or malicious writer deletion still cannot be detected solely by the database; the host must enforce the runbook.
- M-12: regressions of at most one second clamp to last authenticated time; larger ones fail closed with a distinct safe diagnostic. Forward jumps still require external clock monitoring.
- L-06: retention procedures use a dedicated lock role scoped to the authorized maintenance/settings roles; the migration must be applied with both workflows drained. SQL integration now includes a public-lock isolation and authorization probe.
- M-07 load and latency measurements, M-08 durable completeness/batching, and release/version gates remain separate work. The SQL integration tests require the disposable CI server and must pass before merging; production restore and key-change rehearsals must use a separate authorized staging environment.

### PR 15: performance and reporting reliability

- M-07: repeatable bounded load checks now measure detector/velocity, guard admission and challenge redemption, with concurrent SQL checks for both storage formats. These test correctness under contention and print latency and throughput, but do not establish production capacity. Synchronous storage, shared transaction locks and snapshots remain scalability constraints.
- M-08: the configured SQL reporting worker now writes bounded atomic batches when available, with fair queue draining and weighted failure/drop accounting. The SQL check verifies duplicate receipts, transaction rollback and exact persisted totals. The offline test deliberately saturates a paused writer to verify losses are counted. Counters are still process-local; durable gap history, cross-worker completeness and abrupt process-loss recovery are not implemented.
- No production throughput target, live provider test or production database migration is claimed. Run local tests and real SQL CI, then repeat representative tests in authorized staging. See [performance checks](performance.md).

## PR 16: release-readiness follow-up (0.14 preview)

- Package version and license metadata are coordinated across all seven packages; the MIT notice and third-party dataset terms are carried into the archives. CI validates package metadata, exact preview identity, assembly, required SQL files, notices and isolated demo consumers.
- Locked NuGet restore explicitly audits direct and transitive dependencies, reporting all known severity levels and treating audit-source failures as errors. Test packages and SQL integration client are pinned; the domain adapter restricts its JSON dependency to the tested minimum and compatible major version. Host lock files and matching direct SpamShield package versions are still needed.
- CI adds a redacted Git-history secret scan. Its coverage is limited to fetched history and supported rules. Repository push protection, private vulnerability reporting, history/privacy review, and handling any findings remain maintainer tasks.
- An upgrade guide and release checklist record compatibility, verification-state preservation, remaining host/provider/SQL performance limits and release gates. This is a preview build candidate; it is not a completed independent review, security certification, or production approval.

See [release checklist](release-checklist.md). Previous local test results apply to their exact revisions; the 0.14 package build, restore/audit, history scan and actual SQL checks must be rerun.

## PR 17: SQL reporting reliability and populated-state measurements

- R2-1 / M-08: ordered receipts and findings, combined outcome/reason rollups in deterministic key order, and one bounded retry for a confirmed pre-commit SQL Server deadlock victim. No retry for uncertain commit, cancellation or other failures. Added concurrent two-writer/replay verification and a controlled actual receipt/rollup lock cycle in disposable SQL integration. Residual contention and losses are possible; review real CI output before considering this verified.
- M-07: the SQL harness now also seeds 90% of a configured permit limit through the actual challenge API, then measures mixed admitted/refused guard calls and valid/invalid redemption, with stored payload sizes and log usage. Larger workloads are optional. No enforcement storage redesign, stored format, package version, policy defaults or schema changes. Performance targets still require authorized host-specific measurements.


## PR 18: detection accuracy and DNS safeguard tests

- International phone formats no longer force Review only because the region is unknown; they retain an advisory finding. Trusted NANP configuration and explicit saved policy overrides still apply. Mixed phone/cell uncertainty contributes the maximum eligible score and retains explicit actions, so an informational field cannot mask a suspicious second field. One recognized phone label and one numeric extension are supported in either order.
- Internationalized mailbox names retain the unusual-syntax finding by default. The trusted host can opt in to a conservative Unicode dot-atom subset after verifying actual SMTPUTF8 compatibility. Domain checks, exact normalized identity, hard-format and other independent protections stay in place. The new corpus is synthetic; it does not measure production false-positive rates.
- R3-2: regression tests now use otherwise-valid DNS JSON at and above the 512 KiB limit, including an undeclared-length stream, and mismatched question types for both a positive answer and NXDOMAIN. These tests target the safeguards directly. No DNS/RDAP behavior or limits were relaxed.
- UI defaults/help and upgrade guidance reflect the changed phone scoring. No public reason identifiers or persisted schema/policy encoding changes. IP/CIDR watchlists and missing-source protection are not part of this PR. Actual provider compatibility, CI and staging verification remain required.

## PR 19: verification abuse resilience and budget visibility

- H-01: the existing opt-in shared reserve remains off by default; 20% is a recommended starting point only for hosts with a proven independently authorized continuation. All limits still count trusted sends and no budget is automatically increased. Added mixed-traffic, early source refusal, rolling expiry and actual shared budget observation tests.
- Operators can opt in to private observations of the permit counters from successful reservations and shared-limit denials, after a completed in-memory/SQL storage operation. Added simulated SQL commit failure and real SQL shared-counter checks. No additional query or policy/schema change. Reference Operations shows a bounded scoped summary, warning at 80% of ordinary allowance, and missing/stale states. No notifications or cross-worker observation aggregation. Public responses stay generic.
- M-09: documented a recommended per-source Turnstile starting limit of 12 with the existing global 120/minute (defaults unchanged), trusted client-IP handling and shared-network tuning; added a synthetic rejected-token flood mixed with successful verification.
- Remaining: real host edge limits, continuation authorization, durable dispatch/activation, live provider readiness, deployment telemetry and alerts. No production rollout or live capacity guarantee.


## Dashboard policy safety follow-up

- R2-2: the reference activity, Operations, Settings and retention pages show a persistent Monitor warning using the effective local detector mode. Stale policy health is handled explicitly; hosts must bind the actual manager.
- Mode changes (including restore and final confirmation) require a separate permission. The append-only revision history records actor and saved mode. Existing mode-free readers cannot safely read all mode-aware history; no silent downgrade fallback is introduced.
- Policy refresh rejects an immutable revision mutation or regression. Failed or uncertain storage operations retain the last known revision for diagnostics; `TryGetCurrent` allows the host to pause verification/activation until the authoritative state is confirmed.
- R3 export and audit: POST plus antiforgery; accurate masked/full/none/unknown disclosure metadata. No cross-site GET downloads.
- R3 cleanup: optional per-deployment successful-run marker, settings match and live backlog. Scheduling and external alerting are host responsibilities.

## 0.15.0-preview.1 pilot candidate: independent-review follow-up

This is a developer follow-up to the 0.14.0-preview.1 reviews, not a new independent security audit. Prior independent assessments reached conditional staging readiness, not production enforcement.

| Review area | Current follow-up and remaining evidence |
| --- | --- |
| Reporting deadlock (R2-1) | PR 17 introduces fixed key ordering and bounded retry of a confirmed pre-commit deadlock. A reported real SQL run on main commit d6dba1f verified two writers, 256 distinct receipts, exact replay totals and exactly-once totals after an actual deadlock retry. New candidate CI must still pass; reporting is not a guaranteed lossless audit system. |
| SQL enforcement scalability | The reported PR 17 disposable probe used 3,600 of 4,000 configured permits, 200 calls per phase and 8 workers. Snapshot admission was 32.0 ops/s (p95 251.867 ms); indexed admission 138.2 ops/s (p95 37.511 ms); both had zero unavailable results. Challenge redemption still used snapshots. This is one bounded CI probe, not sustained host capacity or a storage redesign. Indexed guard remains experimental; measure the real host and choose safe limits. |
| International contacts, parser safeguards | PR 18 reduces false positives for unfamiliar phone formats and adds opt-in SMTPUTF8 handling and DNS bounds/question-type tests. Host region, delivery support and a legitimate-contact corpus remain staging concerns. |
| Shared budgets and Turnstile | PR 19 improves per-source protection and capacity visibility; reserves and alerts require host configuration and trusted continuations. Distributed exhaustion is still possible. Detector Monitor does not disable independent verification limits. |
| Policy, export and retention | PR 20 adds Monitor warnings, mode permission, policy freshness gate, CSRF-safe export and disclosure/cleanup evidence. The reference dashboard is sample code; production authorization, audit durability, scheduler, alerting and policy rollback procedures belong to the host. |
| Release and CI | PR 21 preserves the verified package bytes, checks exact package set, SHA-256 and run provenance, upgrades Action pins, checks the SQL image config identity and schedules advisory scans. New CI and artifact download verification are pending until run on the merged candidate. No automatic distribution. |

Still open or deliberately deferred: durable host review, dispatch and activation; actual SendGrid/Turnstile and proxy behavior; sustained SQL and host-specific latency targets; real backup/restore rehearsal; application-level quotas and alerts; shared storage and key management; CIDR watchlist support, deployment-ID validator alignment, and domain lookup pressure controls. No change to target frameworks is required merely because a supported .NET 10 host references a compatible net6.0 library. The library target framework does not determine the host's runtime support.

Next, have the independent reviewer examine the changed code and tests against the prior baseline and the actual candidate CI output. Review stored format, SQL, authentication and policy changes with wider context when they are relevant. Do not treat a static review, synthetic test, green CI or artifact checksum alone as a production security sign-off. Authorize a controlled host staging pilot separately.
