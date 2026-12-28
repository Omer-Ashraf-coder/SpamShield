# Verification guard

An optional, provider-independent control for registration and verification-email abuse. Unlike DNS or RDAP lookup, the guard does not try to prove that a mailbox exists. It limits outgoing attempts and can act on confirmed delivery feedback. Nothing here contacts a mail provider or sends messages.

## Install

Build the core and optional package from the repository root:

```sh
dotnet pack src/SpamShield/SpamShield.csproj -c Release -o artifacts
dotnet pack src/SpamShield.VerificationGuard/SpamShield.VerificationGuard.csproj -c Release -o artifacts
```

In the host project, use the local or approved private feed:

```sh
dotnet add package SpamShield.VerificationGuard --version 0.15.0-preview.1 --source /absolute/path/to/artifacts
```

The package targets .NET Standard 2.1. The host must use a supported compatible runtime; older .NET Framework applications cannot consume this target directly.

## Integrate before sending

Register a singleton in ASP.NET Core:

```csharp
using SpamShield.Verification;

builder.Services.AddSingleton(_ => new VerificationGuard(
    new VerificationGuardOptions()));
```

Call the guard at the final send boundary. Include initial sends, resend routes, scheduled work and any other pathways for these verification emails. The following pseudocode illustrates the host-owned operations; these methods are not provided by the library.

```csharp
var permit = guard.TryAcquire(new VerificationRequest(
    request.Email,
    HttpContext.Connection.RemoteIpAddress,
    serverSessionId,
    serverSelectedTenantId));

if (!permit.CanSend)
{
    // Record only internal decision counters. Return an appropriate generic
    // response that does not disclose account or recipient existence.
    return GenericVerificationResponse();
}

// Existing host logic must perform at most one provider send for this permit.
// Persist the opaque correlation ID alongside the verification message.
await SendVerificationEmailOnceAsync(request.Email, permit.PermitId!.Value);
return GenericVerificationResponse();
```

Use trusted proxy configuration when deriving the IP. By default, a trusted IP is required even if a session ID is provided. If a trusted IP genuinely cannot be obtained, explicitly opt into session-only admission with AllowSessionOnlySource (or disable RequireTrustedSource for a separately protected internal flow); freely issued sessions are not a substitute for network limits. Obtain session and tenant identifiers from validated, server-controlled context; never directly trust client-supplied values. The address passed to the guard must also be the actual recipient used by the mail sender. Keep permit identifiers internal. A permit is not a verification code and does not prove identity or delivery. Do not create an active account until actual verification succeeds.

The reservation consumes the budget immediately. Do not automatically refund it when a send fails, or reuse a permit for another send. An ambiguous mail-provider timeout may already have delivered the email; the host needs its own idempotent dispatch strategy. Exceptions or unavailable storage must not result in sending without a permit.

## Configure and measure

The guard checks rolling budgets across multiple dimensions. All must allow a request before a permit is issued:

- Recipient and server session within the selected scope. Consumer Gmail plus tags and username dots (including googlemail.com) share a recipient budget by default. Exact recipient addresses still drive delivery and feedback; no account identity is inferred. Other domains preserve dots and plus tags unless the operator explicitly verifies plus-address semantics and lists the domain in PlusAliasDomains. GroupGmailAliases can disable the consumer Gmail rule. [Google documents Gmail dots](https://support.google.com/mail/answer/7436150) and [plus aliases](https://support.google.com/mail/answer/22370).
- Source across the application, with IPv4-mapped addresses mapped to IPv4, normal IPv4 keyed per IP and IPv6 grouped by /64 by default. Ipv6PrefixLength is configurable from 32 to 128. Shared networks can include multiple legitimate users. A source changing networks may still evade this bucket; other layers matter.
- Scope and application-wide burst budget, plus an independent sustained application budget (default 8,000 admissions per rolling 24 hours). The default 120/minute application quota remains a burst limit, not a promise of continuous throughput.
- Optional explicitly configured email local-part prefix families within a domain and scope. These are rate limits, not evidence that any one address is fake.

The defaults are illustrative and not inferred from any production environment. Choose thresholds with representative legitimate traffic in staging; pay special attention to shared networks, multi-tenant deployments, legitimate bursts and the application-wide budget. The detector's Monitor mode does not turn off the guard. The guard itself consumes permits and enforces quotas whenever invoked; use a shadow decision path with a separate store during evaluation.

For a new protection layer, monitor counts by internal decision and delivery outcome, false positives, successful verifications, provider sends, hard-bounce rate, latency, and store saturation. Configure a deliberate rollback and maintain a support path. Keep an independent server-side request limiter and bot challenge where appropriate. This package cannot stop direct requests to unguarded routes.

## Delivery feedback

A host-specific email provider adapter may call RecordDelivery after verifying the authenticity of a delivery event and correlating it with a verification email that the host actually sent.

```csharp
// Only after provider authentication and message correlation:
var result = guard.RecordDelivery(
    originalPermitId, actualRecipient, originalScope,
    VerificationDeliveryOutcome.PermanentRecipientNotFound);
```

Only a confirmed permanent recipient-not-found outcome changes state, such as an authenticated SMTP enhanced status 5.1.1 identifying a nonexistent mailbox. Do not interpret every SMTP 550, provider block, timeout, or temporary delivery failure as a nonexistent recipient. Other outcomes can be ignored by the guard.

For providers with signed event webhooks, verify signatures against the raw request data, enforce replay controls, and validate the provider message and its opaque permit correlation before passing feedback to the guard. Never accept this outcome from a registration request or an unsigned public endpoint. Handle duplicate events and transient storage errors appropriately. The optional [SendGrid adapter](sendgrid-feedback.md) implements signed-request verification and correlated feedback. The host must provide the HTTP endpoint, dispatch records, and provider configuration.

Feedback is correlated by permit ID and case-folded normalized recipient within its original scope (no alias folding). A confirmed invalid recipient is temporarily suppressed; multiple distinct invalid-recipient events can temporarily cool down the original source. A duplicate, mismatched, expired, or unissued permit does not add invalid-recipient counts. The store retains no raw email, IP or session identifier. Suppression does not establish that an address will remain invalid forever.

## State, capacity and deployment

The supplied in-memory store uses bounded, atomic rolling state. StoreCapacity defaults to 80,000 counter buckets, 20,000 retained permits, 26,000 recipient suppressions and 160,000 timestamp events. For the built-in default store and SQL adapter, construction checks that the smaller of the two application quota bounds covers retained permits for the feedback lifetime and suppressions for the combined feedback and suppression lifetimes. The default 48-hour permit lifetime and 24-hour suppression lifetime at 8,000 admissions/day require up to 16,000 permit and 24,000 suppression slots, within the revised default capacities. Explicitly configure retention and capacity for later provider bounces and host requirements; changing either on existing SQL state requires a reviewed migration, not a reset. The daily limit is a deliberate application-wide availability/cost tradeoff, not a per-user fairness guarantee. Set it using measured legitimate and abusive load and alert well before the daily budget or storage is exhausted. Other counter/event bounds and other components can still saturate, especially with custom policies; test under worst-case load. Explicitly supplied custom stores are responsible for their own capacity validation. Capacity exhaustion declines new admissions rather than evicting valid rate history to accept a new send. Monitor StoreUnavailable and plan capacity for legitimate peak traffic and retained permits. Pressure while recording feedback can conservatively pause new sends until capacity is available.

Policy upgrade: the SQL adapter binds each row to an authenticated policy stamp and supports authorized quota-count changes with existing history preserved. Windows, retention, capacity and identity changes need a separately reviewed migration. Old preview snapshot formats are incompatible; use fresh non-production state for this preview, not a live reset. See [SQL Server storage](sqlserver-storage.md).

State and the default random fingerprint secret are process-local and lost on restart. Default local guard timing is based on elapsed process time anchored to UTC on startup, rather than subsequent wall-clock adjustments. The optional injected clock is trusted host/test infrastructure; backward jumps beyond the scheduling tolerance deny operations rather than freeze time. Use a shared authoritative clock for distributed state. Scaling to multiple workers requires a shared implementation of IVerificationGuardStore with a stable cryptographically random secret supplied through protected configuration, consistent quotas, expiry, atomic reservation of all budgets, and idempotent feedback, including across simultaneous requests. Do not claim global throttling if each replica has independent state. Coordinate secret rotation with state migration or expiry. Do not log or expose fingerprint keys or stored digests.

The optional [SQL Server persistence adapter](sqlserver-storage.md) offers a shared store for guard and challenge state, subject to real-database staging validation and measured capacity. No SMS verification or live application integration is included. An optional [Turnstile module](turnstile.md) provides CAPTCHA verification before reaching the guard. The optional SendGrid adapter is a separate package. The optional [verification challenges](verification-challenges.md) service invokes the guard internally before generating a code; do not acquire a second permit for the same send.

## Offline demonstration

```sh
dotnet run --project examples/RegistrationDemo -c Release -- --verification-guard
```

The demonstration uses reserved addresses, consumes a sample source budget, then simulates authenticated invalid-recipient feedback. It makes no network calls.


### Sustained source protection (0.13 preview)

Every trusted IP now receives an independent short-window and long-window source budget across scopes. IPv6 traffic additionally shares a configurable broader network budget. The defaults are starting points, not guaranteed fair limits for schools, NAT gateways, or large shared networks. Set the long-window source/network policy from measured traffic and keep deployment-specific values private. Require a validated, fresh bot challenge and independent source/session endpoint throttling before initial sends and resends on public routes. Monitor quota-denial and unavailable rates and alert before reaching shared cost limits. A distributed attack can still consume a deliberate shared application budget; there is no promise of uninterrupted verification under unlimited abuse.

The added counters change the authenticated guard policy stamp and default capacity. **Do not upgrade initialized 0.12 SQL namespaces in place.** Use a newly provisioned isolated staging namespace with new appropriate keys; an existing deployment needs a reviewed migration or drain/recovery plan preserving its history. Count-only quota migration cannot add a new dimension or capacity.

### Follow-up admission fairness (next preview)

The guard adds independent sustained scope (4,000 per rolling 24 hours by default) and broad IPv6 allocation (300 per rolling 24 hours, /48 by default) budgets in addition to the existing global, per-source and /56 network budgets. All are checked atomically before a permit is granted. Scope must be resolved by the host, not supplied by a customer. Configure the budgets for actual legitimate volume and monitor refusals by dimension. A scope ceiling preserves room for other scopes when only one is abusive; it is not a guaranteed reservation, and multiple abusive scopes or networks can still exhaust the hard application ceiling. Keep independent endpoint and bot controls, alert before exhaustion, and do not raise the hard ceiling automatically.

This changes the guard's authenticated policy shape and suppression fingerprint. Initialized 0.13 SQL state is deliberately not adopted by the new policy. Count-only migration cannot add a dimension or change recipient identities. Coordinate an offline, reviewed migration or drain all prior quota, permit, suppression and cooldown windows while sends remain closed; do not reset active state. Test real SQL storage and provider feedback before enabling production enforcement. Case folding is for suppression only, can group genuinely case-sensitive mailboxes, and is never an account identity rule.

### Reserve some send capacity for trusted registrations

Recommended starting point for a host with an independently authorized continuation path: set `ReservedCapacityPercent = 20` in the host's `VerificationGuardOptions`. The default remains 0 (off); do not reserve capacity for a path that does not exist.

Example: with the default 4,000-per-24-hour school budget, ordinary registrations stop at 3,200 combined permits. The remaining 800 can be used by registrations the host has independently authorized. The same percentage applies to both short and sustained scope and application quotas, rounded down to whole permits. All registrations count toward the same total. The hard 4,000 limit does not increase; trusted sends still count toward the ordinary cutoff, and earlier limits may deny them.

Only server-side code can designate a trusted continuation. For example, staff could approve a specific pending record after checking it, or an authenticated existing member could pass an independent recovery check. Bind the decision to that exact pending record, recipient, tenant and session, with expiry and replay protection. Do not let a form field, email domain, IP address, low risk score or CAPTCHA success alone grant reserved capacity. An approved record is not automatically eligible: other quotas, suppression and source requirements still apply.

```csharp
var options = new VerificationGuardOptions { ReservedCapacityPercent = 20 };
// Use the same validated options and stable keys on every worker.
// After the host independently authorizes this specific pending record:
var trustedRequest = VerificationRequest.ForTrustedContinuation(
    pending.Email, trustedClientIp, trustedServerSessionId, pending.Scope);
var permit = guard.TryAcquire(trustedRequest); // or pass it to Challenges.TryIssue, not both.
```

All other requests use the existing VerificationRequest constructor. Reserve percentages range from 0 to 90. A small quota may round down to no reserved permits. The reservation is not a guarantee of legitimate-user availability: a distributed attack can still fill ordinary capacity, a compromised trusted flow can fill reserved capacity, and shared school networks may hit source limits. Do not automatically increase spend limits.

Internally, a denied admission with `ReservedCapacityReached` set signals that the ordinary cutoff was reached and that particular shared bucket still had some capacity. It does not promise a trusted request will pass all other checks. Record this as a private aggregate pressure signal. The opt-in budget observer below provides earlier warnings. Never expose internal counters or exact limits to public callers.

All supplied guard stores enforce the same shared counter atomically. A custom store must explicitly implement `IReservedCapacityVerificationGuardStore` and enforce every bucket's `AdmissionLimit` on its existing hard-quota counter; quota windows and persisted limits must remain unchanged for each ordinary/trusted request. An incompatible custom store is rejected if the feature is enabled.

For SQL, leaving the option at zero retains the existing policy stamp for this revision's storage shape. Adding or changing the percentage requires the coordinated `TryUpdateGuardLimits` migration, including a backup and stopped/drained older workers. The migration preserves live counters and fences old settings. Do not reset initialized state. See [SQL storage](sqlserver-storage.md).

### Observe shared verification budget pressure

Set `VerificationGuardOptions.OnBudgetObserved` to a small nonblocking, thread-safe callback, before creating the guard or SQL services. It receives a `VerificationBudgetObservation` after the built-in store returns from a completed operation. The in-memory, SQL snapshot and indexed guard paths use the same counters that enforce their limits; observing them does not issue an additional database query, change quota policy stamps or change persisted state.

- Successful reservations publish the four shared scope/application counts, including the new permit. A refusal caused by a shared limit publishes that counter without consuming a permit. Earlier recipient/source/session refusals, storage errors and uncommitted transitions do not publish shared observations. In a multi-worker deployment each observation includes the shared counter at that instant, but this callback only fires for operations on the local worker. External custom stores do not currently emit these observations.
- The observation contains a trusted scope for scoped counters (null for application-wide counters), dimension, UTC observation time, rolling window, used permits, ordinary cutoff, hard limit and corresponding remaining counts. It contains no recipient, IP, session, fingerprint or permit identifier. It is private telemetry; keep scope labels and application-wide statistics within approved operator boundaries. Do not serialize it to a public response.
- `IsApproachingLimit` becomes true at 80% of the ordinary cutoff. A count can exceed a newly lowered quota until existing events expire. Remaining values clamp to zero. Counts reflect permits consumed, not emails successfully sent or delivered, including if a later challenge or mail dispatch fails.
- The optional reference [Operations page](operations.md) shows last observed counts, an early warning, and stale/unknown states. No background polling or email alerts are provided. Counts can become stale even in active deployments, and other limits can still refuse legitimate users; integrate bounded private alerts into the host's own monitoring and rehearse legitimate continuation/recovery paths. Keep edge protection and both hard budgets in place.

The observer is opt-in, best effort and process-local, and callback exceptions are ignored so committed admission results stay unchanged. Do not perform slow or unbounded work in a callback. For a new deployment with no independently authorized continuation, leave the reserve off while still monitoring budget pressure. For an existing SQL deployment, introducing telemetry alone does not require a quota migration; changing the reserve or quota counts does.
