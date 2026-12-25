# Follow-up to the 0.6 preview review

The first independent review preceded the Turnstile and subsequent hardening work. This list is a developer assessment of changes, not a new independent verdict. Re-review the current tree and confirm each result; do not assume closure based on passing tests alone.

| Finding | Follow-up status |
| --- | --- |
| SS-01 | Configurable capacities and sustained application budget; indexed guard introduced. Real deployment sizing and sustained-load runs still needed. |
| SS-02, SS-03 | IPv6 prefix grouping and provider-aware alias grouping added. Shared hosting, rotation across networks and unknown alias semantics remain limitations. |
| SS-04, SS-05 | Guard/challenge SQL clock sampled under lock, stable process clock, policy fences and controlled migrations. Review Turnstile clock separately. |
| SS-06 | Actual SQL CI and indexed storage added; serial header lock and challenge snapshots still constrain scale. Benchmark and recover on intended topology. |
| SS-07 | Bounded delayed signed webhook handling and permit retention added. Confirm real retry behavior in isolated SendGrid staging. |
| SS-08 | Project owner must choose distribution license before public/third-party distribution. |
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

Remaining production gates include real provider/browser/load checks, durable host activation and recovery, asynchronous storage and contention testing, key rotation/recovery rehearsal, and complete operational monitoring. Before public distribution, choose and apply a license, scan the entire Git history and set up a private vulnerability-reporting contact. Review findings and any private operational details remain outside the public repository.
