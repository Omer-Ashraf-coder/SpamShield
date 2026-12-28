# Requirements

## User stories

- As an application developer, I can integrate a detector before account persistence without changing my business rules.
- As an administrator, I can monitor, review, or enforce decisions and configure disposable-domain exceptions.
- As a legitimate user, I can correct bad information or complete additional verification without being rejected purely because I share an IP address or use a custom domain.
- As a maintainer, I can add rules and test them independently.

## Acceptance criteria

- Email syntax must be evaluated without treating an address as proof of ownership.
- The bundled domain list is checked locally and supports subdomain matching, explicit exceptions, and custom additions.
- Explicit NANP (or operator-confirmed national region) checks reject the fictional 555-0100–0199 range and flag other 555 patterns for review; valid-looking international formats are not claimed to be assigned or reachable.
- Optional fields are not invalid merely because they are absent, unless configured as required.
- Repeated submissions produce a review signal rather than a hard block on IP alone.
- Each result reports a decision, a bounded risk score, and machine-readable reason codes.
- Monitoring mode never enforces recommendations. Failed optional intelligence checks do not mislabel users.
- No raw registration records, private infrastructure values, keys, or credentials are committed or transmitted by the library.
- Rate-tracking state is isolated by application scope, bounded in memory, and expires.
- Tests cover hard failures, benign submissions, boundary conditions, normalization, and concurrent submissions.

## Out of scope for the initial version

Live inbox/phone ownership verification, carrier data, live domain registration lookups, automated challenges, persistent distributed rate limiting, user-facing dashboards, and production deployment. The host application owns account verification, retention, and final enforcement.

## Domain intelligence milestone

- Online lookups are an explicit opt-in and transmit only the normalized domain.
- DNS errors or unknown registration dates do not produce rejection or positive risk.
- Null MX, absent routing and nonexistent DNS names are review signals, not proof of identity fraud.
- External lookups have bounded concurrency, cache capacity, request budget and response sizes; cancellation is propagated.
- Protocol tests use synthetic mocked responses rather than depending on live service availability.

## Verification guard milestone

- As a developer, I can reserve a send permit before each verification email, independently of the mail provider.
- As an operator, I can configure recipient, source IP, server-session, scope and application-wide rolling budgets. Related addresses may share an explicitly configured family budget.
- Concurrent requests must not exceed the configured permit budget; a denied request must consume no send permit or partial budget.
- A confirmed, authenticated permanent recipient-not-found event must match the original permit and exact normalized recipient in its scope. Duplicate events cannot extend suppression or increment counters.
- Transient failures and other provider failures must not suppress recipients.
- The built-in store must bound memory, expire state, and decline new admissions when required capacity is unavailable.
- Apply an independent sustained admission quota; validate built-in permit and suppression capacities against configured admission and retention bounds before startup. Group IPv6 source/bounce keys by configured prefix and provider-known aliases only for recipient throttling. Require trusted IP by default. Record registration velocity before external enrichment; capacity alone is diagnostic by default; bounded coarse overflow history may contribute a velocity finding. Explicit capacity-only review requires a host recovery path.
- Feedback and rate state use keyed fingerprints instead of raw recipients, addresses or session identifiers.
- The host remains responsible for authenticating provider events, enforcing at-most-one send per permit, preventing account activation before verification, and selecting shared storage and appropriate thresholds before a production rollout.

## SendGrid feedback milestone

- Verify the original request bytes with configured trusted ECDSA signing keys before parsing events or invoking storage.
- Enforce bounded request size, event count, JSON depth, signature age, and clock skew.
- Only an authenticated hard bounce with enhanced status 5.1.1 and a known verification dispatch may affect recipient suppression.
- Use an opaque permit ID as provider metadata; derive the original scope from trusted host records rather than event metadata.
- Ignore uncorrelated, mismatched, ambiguous, or transient events; ensure retries and replay cannot duplicate feedback.
- Cover the documented 24-hour webhook retry period plus bounded margin by default without disabling cryptographic verification; reject a signing-window configuration incompatible with permit retention. Align dispatch-ledger retention with permit lifetime and test actual delayed first bounces for the intended deployment.
- Return aggregate internal results without recipient addresses or raw provider payloads. Partial store failures must remain retryable.
- Test with synthetic keys/events and no live mail-provider or application access.

## Verification challenge milestone

- Reserve a guard permit before issuing an email delivery code. Never refund an acquired permit on a failed challenge write.
- Generate an unbiased cryptographically random eight-digit code. No plaintext code or permit may appear as a public JSON property on the issuance result.
- Bind the code to the server-resolved pending registration, exact normalized recipient, scope and unique challenge identifier.
- Store only keyed digests and fingerprints; compare digests in fixed time. Atomic redemption succeeds at most once.
- Resending replaces the previous code, preserves cumulative attempts and issuance budgets, and cannot extend the original flow deadline.
- The in-memory store is bounded, expires state and denies issuance at capacity. A shared store must preserve the same atomic guarantees.
- The host must authorize pending-registration access, expire and never reuse IDs, dispatch only once per permit, and conditionally activate the account only after fresh proof. No account creation, delivery provider calls, password reset, or MFA is implemented.

## SQL Server storage milestone

- Keep SQL Server persistence optional with no new mandatory database-provider dependency or automatic schema writes.
- Use a fresh, trusted host-provided connection; provision two dedicated rows per deployment. Parameterize inputs and hold a transaction lock through each read/modify/write, returning success only after commit.
- Preserve existing rolling quotas, permits, suppression, challenge deadlines, cumulative attempt budgets and one-time redemption across service instances without duplicating the decision algorithms.
- Authenticate bounded, versioned snapshots with domain-separated keys, tied to deployment and state kind. Missing rows, invalid payloads, incompatible keys, transaction failures and capacity errors must fail closed.
- Provide trusted scheduled expiration maintenance. Store no raw contact values, plaintext codes or keys in the database snapshot.
- Test state transitions, key changes, corruption, cross-deployment isolation, simulated commit failures and ADO.NET command sequencing offline. Exercise actual SQL locking, provider behavior, process restart, deployment load and account workflow in a separate staging database before making production claims.

## Turnstile milestone

- The provider adapter is optional and explicitly configured; no automatic network calls from contact analysis. The widget secret remains server-only and validation uses a fixed HTTPS endpoint with redirects disabled.
- Require a bounded token and trusted session context. Only an unambiguous successful Siteverify response with exact configured hostname/action, matching context and fresh challenge timestamp may authorize the one protected action.
- Atomically preclaim token digests before sending to the provider. Preserve replay claims across all relevant host actions/instances, expire them after at least ten minutes, and decline at capacity, on failure, or on replay without sending another request.
- Bound concurrent calls, local rolling attempt budget, HTTP deadline and response size. Propagate caller cancellation; never retry or refund an uncertain token automatically. Send trusted client IP only when explicitly configured.
- Unit tests use synthetic responses and storage; no live Cloudflare account, real user token or production SQL Server is contacted. Staging must verify actual widget execution, server context, replay protection, client reset behavior, failure recovery and integration before enforcement.

## Shared clock and policy consistency

- Obtain authoritative database UTC after locking the persisted SQL guard/challenge row. Do not use worker clocks to issue or validate persisted challenges or quota events. Deny on database clock regression without writing state.
- Bind initialized SQL state to the effective policy. A mismatched worker cannot modify it. Permit only explicitly authorized, compare-and-swap quota count changes with identical windows, identity grouping, retention, and capacity. Preserve live send and bounce history. Old retained permits use the current bounce count.
- Preserve absolute expiration and cumulative limits of existing challenge flows across explicitly migrated defaults. Apply new defaults only to new flows. Deny legacy snapshot formats without clearing them.

### Experimental indexed guard persistence

- The opt-in format shall persist only relevant counter, permit and suppression rows per operation, with all updates atomic under the deployment header lock.
- The same quota rules and global capacity bounds shall apply even when unrelated rows are not hydrated. Policy, capacity, clock and format mismatch shall fail closed.
- A failed database write or commit shall never authorize a send. Existing snapshot deployments shall not silently initialize the indexed format or vice versa.
- A real SQL Server CI gate shall exercise both storage formats using synthetic data; production-scale latency and the host's database/provider compatibility remain separate acceptance gates.

- After initial SQL state creation, a separately protected initialization seal must prevent an empty payload from silently resetting live protection; migration and authentic rollback remain explicit operational concerns.
- Covered storage exceptions must produce unavailable/retryable results and optionally emit categorical, non-personal diagnostics.
- The staging HTTP example must run without real credentials or outbound delivery, and pass against both project references and freshly built packages.


- Sustained trusted-source/network quotas must be atomic with recipient and application admission; changing the guard policy shape must fence older initialized state.
- SQL Turnstile replay claims and maintenance must use database UTC sampled after acquiring the row lock.
- The HTTP sample must throttle a trusted network independently of other sources. National phone presentation and large signed feedback-batch regression tests must pass.

### Velocity capacity follow-up
Capacity pressure is recorded as `HistoryCapacityReached` even when an otherwise clean visitor is allowed. The process-local store retains the exact tracked sources and uses a separate bounded overflow table (up to a quarter of the exact capacity, minimum one) keyed by scoped IPv4 /24 or IPv6 /48. `OverflowRegistrationsPerWindow` defaults to 100; coarse activity is an imperfect review signal, not evidence of individual abuse. When the overflow table is full, it reuses the least recently observed coarse bucket without evicting exact entries. Continual churn can still erase overflow history. Operations shows the recorded capacity findings during the last 24 completed hours plus the current hour. Zero disables overflow-based review. `ReviewOnVelocityCapacity` defaults to false; opt in only with a real challenge or recovery path. Capacity saturation may still reduce detection coverage, so retain edge rate limits and monitor capacity findings. Custom velocity stores should treat a capacity observation's count as coarse overflow activity or return zero if unknown.

### Stable phone finding codes
`UncertainPhoneFormat` (17) is retained for historical compatibility but no longer emitted for new analyses. Confirmed NANP non-reserved 555 exchanges emit `Nanp555Exchange`; an ambiguous national 555 pattern emits `PossibleNanp555Exchange` unless the host explicitly confirms the numbering region. One common numeric extension and one recognized parenthesized phone label are accepted in either order as presentation; arbitrary words, invalid base numbers and reserved numbers are not exempted. Other ambiguous national formats emit `UnrecognizedNationalFormat`; implausible repetitive or reserved area-code patterns emit `ImplausibleNumberPattern`. Unrecognized national formats are informational (zero points) when the host has not confirmed NANP; the rule defaults to the active review threshold when the host explicitly sets AssumeNanpForNationalPhone. Suspicious patterns and confirmed/possible 555 findings still default to the active review threshold. Multiple distinct uncertainty reasons are recorded but share the largest eligible score, regardless of field order. An explicit scoped rule override still takes precedence. Future policy editing must not assume a zero-score secondary finding is absent. Only a confirmed NANP reason should be eligible for a separately reviewed stricter rule. Historic values keep their numeric identifiers; store names in new event records.


### International contact accuracy
- A regional assumption must come from trusted host configuration, not a request field. Unknown national phone format is neither proof of abuse nor proof of a reachable number. Hard invalid formats, confirmed fictional NANP ranges, suspicious patterns, velocity, and other signals remain independent.
- The default unusual-email signal remains in force for internationalized local parts. A host that has verified end-to-end SMTPUTF8 support can opt in using AllowInternationalEmailLocalParts. The opt-in recognizes a conservative dot-atom subset (Unicode letters, numbers and combining marks alongside normal ASCII dot-atom characters, UTF-8 mailbox length at most 64 bytes and normalized full address at most 254 bytes). Other syntax stays subject to the previous unusual/invalid handling. This does not cover every SMTPUTF8 address.
- Preserve exact local-part spelling and normalized ASCII domain identity, including for guard, feedback and challenge consumers. Never collapse Unicode variants into one actual mailbox identity. Domain rules still apply to an internationalized mailbox.
- Regression fixtures must distinguish valid DNS JSON over the response-size limit from malformed JSON, and correct-name responses with a mismatched question type from correct responses.
