# Verification challenges

This optional library helps replace a registration flow that exposes verification codes, allows unbounded guesses, or accepts the same code twice. It is not a full registration endpoint, identity provider, password-reset mechanism or MFA system.

## Install

Build the core, guard and challenge packages from the same revision:

```sh
dotnet pack src/SpamShield/SpamShield.csproj -c Release -o artifacts
dotnet pack src/SpamShield.VerificationGuard/SpamShield.VerificationGuard.csproj -c Release -o artifacts
dotnet pack src/SpamShield.Challenges/SpamShield.Challenges.csproj -c Release -o artifacts
```

From a modern .NET host:

```sh
dotnet add package SpamShield.Challenges --version 0.13.0-preview.1 --source /absolute/path/to/artifacts
```

The package targets .NET 6 for compatibility. Use a supported runtime in production. No provider API or additional third-party package is required.

## Flow and defaults

1. Independently throttle the registration endpoint and run contact analysis and any bot challenge before creating a pending record.
2. Create a server-generated, unguessable pending registration ID and bind it to the authorized registration session, intended recipient and tenant. Persist an absolute expiration. Do not create an active account, expose another user's record, or reserve an existing identity merely because a form was submitted.
3. Issue the code. The challenge service calls VerificationGuard internally. Do not acquire a second permit for the same delivery.
4. Send the code only to the pending recipient through trusted backend delivery. Return a separate public response without the code, permit or internal decisions.
5. On a verification request, resolve the pending record from the authorized session and server-side state. Verify the supplied challenge ID and code.
6. Only a fresh Verified result may proceed to durable conditional activation of that same pending record. Replays do not activate anything.

Defaults are an eight-digit random code, five-minute code lifetime, twenty-minute absolute flow lifetime, at most five incorrect guesses and three issues per flow. The last code replaces earlier codes; prior failed attempts and the original deadline are retained, even if a proposed recipient changes. The built-in memory and SQL stores check whether the flow is already verified, out of guesses, out of resends, or unavailable before taking a send permit. Repeating a known-denied request no longer spends shared send capacity. The check does not issue or replace a code, and the final issue rechecks the flow atomically. Concurrent requests can still race between the checks, and a permit obtained before a later failure is never refunded. The SQL check adds a separate transaction; keep independent host endpoint and per-flow throttling, and measure the extra storage work before production. Custom stores may implement `IVerificationChallengeIssuePreflight` to get the same preflight behavior; older stores retain their existing guard-first ordering. Guard quotas can still deny issuance. The built-in store clears expired or consumed digests and declines new flows at capacity. Host expiration must be at most the configured flow lifetime; never reuse an expired or completed pending ID.

## Server integration sketch

Register one service and its guard for the process lifetime. Configure quotas using legitimate peak traffic. In shared deployments supply appropriate shared stores and stable, independently generated secret keys for both services. The following is a sketch of server-side logic, not a ready-made HTTP controller:

```csharp
using SpamShield.Challenges;
using SpamShield.Verification;

// Singletons in a development/staging process.
var guard = new VerificationGuard();
var challenges = new VerificationChallengeService(guard);

// In the issue handler, after authorization and pending-record checks:
var issued = challenges.TryIssue(pending.Id,
    new VerificationRequest(pending.Email, trustedClientIp,
        scope: pending.Scope, serverSessionId: trustedServerSessionId));
if (issued.Status == ChallengeIssueStatus.Issued &&
    issued.TakeDeliveryCode() is string code)
{
    // Host-owned operation: record dispatch and send at most once per permit.
    // Do not log the code or return it to the browser.
    await DispatchOnceAsync(pending.Email, code, issued.SendPermit!);
}
// Host-owned public DTO: use only a generic message and the challenge ID
// where appropriate for the authorized session, never serialize issued.
```

When using SendGrid, create the opaque correlation metadata using SendGridVerificationMetadata.Create on the already-issued SendPermit and preserve the original trusted dispatch record. See [SendGrid feedback](sendgrid-feedback.md). A guard permit is not proof of ownership. Failed sends or store operations do not refund an admission. An issued replacement invalidates the old code before delivery, even if the new delivery fails. Coordinate concurrent resends and their dispatch so outdated emails do not arrive after current ones.

```csharp
// Resolve pending again from trusted session/state. Validate pending expiry,
// intended recipient, scope, authorization and completion before calling.
var result = challenges.TryVerify(pending.Id, pending.Scope, pending.Email,
    submittedChallengeId, submittedCode);
if (result == ChallengeVerificationStatus.Verified)
{
    // Host-owned conditional, durable activation of this exact registration.
    await ActivatePendingRegistrationOnceAsync(pending);
}
// For other results, return safe generic failure/recovery messages;
// never activate on AlreadyVerified or StoreUnavailable.
```

Use a short-lived pending-session credential with appropriate CSRF protection and secure transport. No public caller may choose the pending identity, tenant, destination address or trusted session of another user. Do not interpret an already verified email as authorization to reuse a prior password, session, or unrelated pending registration. If activation fails after redemption, do not treat replay as fresh proof; provide an explicitly authorized recovery path that re-establishes proof. Database activation must check that the pending record is still eligible, unchanged, and unconsumed in a transaction.

## State, keys and endpoint protection

- The built-in stores are process-local and lose state on restart. Do not use separate per-worker instances as a distributed defense. The optional [SQL Server adapter](sqlserver-storage.md) persists this state using a transaction and requires actual database staging validation. A production shared adapter must atomically reserve/replace challenges, preserve absolute flow expiration and cumulative budgets, compare code digests in fixed time and consume a matching code once. Test its contention and failure behavior. Protect even pseudonymous fingerprints as sensitive data.
- An explicit challenge store requires an independently generated stable random secret of at least 32 bytes. Keep it in protected server configuration, share it only across authorized instances, and coordinate rotation with pending-state expiry. Do not put keys or digests into source control or logs. Use consistent policy and synchronized UTC clocks. Local defaults use elapsed process time anchored to UTC at startup; large backward jumps from injected clocks deny verification. SQL uses its transaction clock and an explicit policy migration; existing flows retain their original expiry and attempt/issue limits. Host pending-record and provider time remain independently important.
- Do not allow callers to create unlimited pending records to obtain fresh guessing budgets. Maintain independent request limits for registration, issue, redeem and resend, including invalid challenge identifiers. Protect those endpoints with a suitable bot challenge or risk-based step-up.
- Keep the full result and code on the backend, even though normal JSON serialization omits the code and permit. Never expose them through custom serialization, debugging, tracing, user-readable settings or a response. The delivery service necessarily handles plaintext briefly; avoid persisting it.
- Treat failures as denial or a safe temporary recovery response. No automatic bypass of the verification requirement. Monitor aggregate counts, completion rates, provider sends, storage availability, and false positives privately. Validate alongside the actual database workflow, deployment topology, and mail service before enforcement.

The challenge service does not send email, verify phones, establish a person's identity, provide durable activation, or guarantee that a mailbox is legitimate. Its tests do not establish live abuse-prevention effectiveness.

## Offline demo

```sh
dotnet run --project examples/RegistrationDemo -c Release -- --verification-challenge
```

Uses synthetic inputs, checks an incorrect code, a successful redemption and a replay. Does not print a delivery code or send a message.
