# Turnstile bot challenge preview

The optional **SpamShield.Turnstile** package verifies Cloudflare Turnstile tokens before a protected registration action. It is separate from contact risk scoring, verification mail throttling, email ownership proof, and account activation.

A visible or successful client-side widget is not authorization. The backend must independently call Siteverify, validate returned metadata and enforce one-time use before any protected side effect. The provider's redemption state is eventually consistent, so the adapter atomically preclaims each token digest in its own store before any outbound validation. The same token is never retried, even after a provider failure.

Official references: [widget setup](https://developers.cloudflare.com/turnstile/get-started/client-side-rendering/), [server-side validation and token reuse](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/), [test keys](https://developers.cloudflare.com/turnstile/troubleshooting/testing/), and [plans](https://developers.cloudflare.com/turnstile/plans/). A Cloudflare account and widget are required for a real integration; the library does not create them. The provider currently offers a free plan subject to its published limits and terms.

## Install

From a repository checkout:

```sh
dotnet pack src/SpamShield/SpamShield.csproj -c Release -o artifacts
dotnet pack src/SpamShield.Turnstile/SpamShield.Turnstile.csproj -c Release -o artifacts
```

From the consuming project:

```sh
dotnet add package SpamShield.Turnstile --version 0.15.0-preview.1 --source /absolute/path/to/artifacts
```

The package targets .NET 6 for framework compatibility. Run on a supported runtime. No other provider package or mandatory paid API is bundled.

## 1. Configure the widget and server context

Create a Turnstile widget for the exact staging/production website hostnames. Keep the public site key separate from the private secret. Use distinct staging and production widgets/keys. The backend must use fixed trusted hostname and action configuration, not the HTTP Host header or submitted action.

For each form session, create a fresh unpredictable context nonce server-side:

```csharp
string nonce = TurnstileContext.CreateNonce();
// Host: associate this nonce with the current authorized registration session,
// intended action and an absolute expiry. Retain the expected value server-side.
```

Use an opaque random value, not a session credential, email, phone, user ID, tenant information or other sensitive data. The nonce is visible to the widget and browser but must be bound to trusted server state. Use session authorization and CSRF protection independently. A nonce from a different session or action is never the expected value.

Render the public widget on the protected form using HTML-escaped server-rendered values:

```html
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<form method="post" action="/register">
  <!-- Existing registration fields and host CSRF token -->
  <div class="cf-turnstile"
       data-sitekey="PUBLIC_WIDGET_SITE_KEY"
       data-action="register"
       data-cdata="SERVER_RENDERED_OPAQUE_NONCE"></div>
  <button type="submit">Register</button>
</form>
```

Replace the placeholders on the server. Configure CSP and the browser widget according to the official Cloudflare instructions. The widget normally submits a field named `cf-turnstile-response`. Refresh/reset the widget and issue fresh context as appropriate after failure, expiration or an uncertain request outcome. Do not automatically resubmit the same token. Provide a legitimate accessible recovery/support path without giving untrusted callers a bypass.

## 2. Validate the submitted token server-side

Register a long-lived singleton (one per intended action), using protected configuration and exact hostname allowlists. All protected actions/workers in the same trust boundary must share the same replay store. This is a host integration sketch, not a complete controller.

```csharp
using SpamShield.Turnstile;

// In a development-only single process:
var replayStore = new InMemoryTurnstileReplayStore();
var verifier = new TurnstileVerifier(protectedWidgetSecret, new TurnstileOptions
{
    AllowedHostnames = new[] { "register.example.org" },
    ExpectedAction = "register",
    // Recommended starting point, not a universal limit. Tune for shared school networks.
    MaximumAttemptsPerSourcePerMinute = 12
}, replayStore);
```

At the registration endpoint:

1. Independently enforce server-side request limits, body size, session authorization and CSRF protection. Cheap local contact screening can reject clear failures before making any external request.
2. Resolve the expected context from the trusted pending form session, not from a client field. Reject missing, expired, already consumed or unauthorized context.
3. Call the verifier using the submitted token, **server-resolved** context and trusted client IP. Configure proxy trust first; never use an arbitrary forwarded header.

```csharp
var result = await verifier.VerifyAsync(
    submittedTurnstileToken,
    expectedContextFromTrustedSession,
    trustedClientIp: serverResolvedClientIp,
    cancellationToken: HttpContext.RequestAborted);

if (!result.IsVerified)
{
    // Host-owned generic response/recovery; do not reveal internal reasons.
    return BadRequest("Please complete the verification again.");
}

// Host: atomically consume/transition the matching authorized form context.
// Do not reuse an earlier Verified result or allow another request to consume it.
// Continue through existing server validation, SpamShield screening,
// VerificationGuard and actual account verification as appropriate.
```

The widget result is not email or phone ownership, nor authorization to access or activate an account. Keep response reasons internal and log only aggregate outcomes, not tokens, context values, secrets, raw provider responses or request bodies.

Apply an independent widget action and fresh server context to other protected mail-producing routes if required (e.g. resend). Do not carry success forward as an unlimited bypass. The host retains responsibility for transactional account state, rate limiting, password/reset and session security.

## 3. Validation and failure policy

The adapter uses only the fixed HTTPS Siteverify endpoint for non-China widgets. HTTP redirects are disabled; no caller-supplied URL or endpoint override. There are no automatic retries.

Only a fresh successful response with matching hostname, action, cdata and timestamp may authorize an action. The timestamp must be less than five minutes old and no more than 30 seconds ahead of the trusted app clock. Synchronize clocks. The token must be nonempty, printable ASCII, and at most 2048 characters. The server's expected context is 16–255 widget-safe characters; use the supplied random helper. Exact host matching is normalized DNS hostname comparison without wildcard suffix matching. Action and context matching are exact and case-sensitive.

The defaults limit each verifier to eight concurrent validations (no waiting queue), 120 allowed attempts in a rolling minute, a five-second provider deadline and a 16 KiB response limit. An attempt consumes the local budget before touching replay state. The ten-minute replay retention exceeds the documented five-minute token lifespan. Digest claims are retained even when the provider rejects the token, a timeout occurs, or the caller disconnects. A fresh widget token is required to try again.

Recommended starting point: set `MaximumAttemptsPerSourcePerMinute = 12` to allow at most 12 attempts in a rolling minute per trusted IPv4 address or IPv6 /64. The default is 0 (off). Pass the host-resolved client IP for every call when enabled; missing or unspecified addresses are denied. IPv4-mapped IPv6 addresses share the IPv4 budget. The limit must be no greater than MaximumAttemptsPerMinute. For example, one source that makes 100 invalid attempts can use only 12 of the default 120 attempt slots. Denials at the per-source limit do not spend global slots or claim tokens. The global and source checks are atomic and expire using the same nondecreasing clock; source state is bounded by the global attempt limit. Enabling this does not send IPs to the provider unless IncludeRemoteIp is also enabled.

These local controls are not global endpoint rate limits. Many sources can still consume the shared local budget by submitting fabricated tokens. Each singleton has its own attempt budget; shared replay storage does not share attempt limits. A school or office may share one IP, so tune the source limit against real traffic. Apply independent application-wide and source/session throttling before calling the verifier. Tune budgets with legitimate peak traffic. A provider or store outage is a temporary denial, not permission to proceed, and no fallback to unverified registration is automatic. Do not retry automatically on unknown commit/transport outcomes.

Ordinary requests send only the provider secret and widget token to Siteverify. If an operator explicitly sets IncludeRemoteIp, pass the IP obtained from trusted server infrastructure; do not accept an arbitrary forwarded header or request-body IP. This transmits that IP to Cloudflare. The context is provided to the widget and returned by the provider; no email, phone or account data should be in it. Review the provider's privacy requirements, protect outbound traffic and disable body/secret tracing.

## 4. Shared replay state

The default in-memory store is bounded and atomic within a process; it does not survive restarts or coordinate multiple workers. Because provider replay detection is eventually consistent, a distributed deployment must share an atomic replay implementation **before enabling enforcement across replicas**. A custom ITurnstileReplayStore must claim the common token SHA-256 digest in one atomic operation, retain it for at least ten minutes with nondecreasing time, and fail closed at capacity or on errors. Use one namespace for all workers/actions with overlapping widget trust. Never reset claims early. Digests are sensitive pseudonymous data, not identities; protect their access and backups.

### Optional SQL Server replay store

The package includes [replay-schema.sql](../src/SpamShield.Turnstile/replay-schema.sql). Apply it only through authorized, reviewed database provisioning in an isolated staging database first. It creates two dedicated replay tables and does not alter account tables or the existing guard/challenge state.

Provision a unique shared deployment row one time, for example in staging:

```sql
INSERT INTO dbo.SpamShieldTurnstileReplayState (DeploymentId, LastUtcTicks, MaxClaims)
VALUES ('test-example', 0, 20000);
```

Use a fresh, closed connection from an approved SQL Server ADO.NET client, secure TLS, restricted database credentials, and bounded connection/command timeouts. Configure one stable deployment ID across the protected trust boundary. The runtime requires SELECT on both replay tables, UPDATE of LastUtcTicks on the state table, and INSERT/DELETE on the claims table only. Restrict access at the database level, not just via deployment identifiers. No runtime DDL or state-row insertion/deletion. Never overwrite a live state row or manually remove unexpired claims.

```csharp
using Microsoft.Data.SqlClient;
using SpamShield.Turnstile;

var replayStore = new SqlServerTurnstileReplayStore(
    () => new SqlConnection(protectedConnectionString),
    deploymentId, commandTimeoutSeconds: 3);
var verifier = new TurnstileVerifier(protectedWidgetSecret,
    new TurnstileOptions { AllowedHostnames = new[] { "register.example.org" } },
    replayStore);
```

Each claim transaction locks the preprovisioned deployment row, deletes expired claims, checks uniqueness and bounded capacity, inserts a digest if eligible, persists nondecreasing time, and commits before the provider call. A unique primary key also protects against duplicate rows. Missing rows, connection or commit errors, or capacity denial cannot authorize a provider call. The capacity is set on the database row, not per worker. The synchronous database transaction has its own connection/command timeouts; the HTTP deadline starts after claiming. Avoid using an unrelated ambient transaction or altering affected-row reporting with triggers. Test contention and transient database failure with the actual approved client and SQL Server version before use.

The runtime prunes during claims; schedule trusted maintenance via replayStore.PruneExpired during idle periods and alert on failure. Protect live digests and database backups, and coordinate restarts/restores to avoid wiping recent claims. UI widget refresh never resets replay state.

A compiled [staging replay probe](../examples/RegistrationDemo/TurnstileReplaySmokeProbe.cs) can be copied into a disposable test console using the package and approved SQL Server driver. Provision a fresh `test-` deployment row in a separate database and call:

```csharp
await SpamShield.Examples.TurnstileReplaySmokeProbe.RunAsync(
    () => new SqlConnection(stagingOnlyConnectionString), freshTestDeploymentId);
```

It requires exactly one successful concurrent synthetic claim across separate connections, checks replay via a recreated store and tests maintenance. No browser, real token or provider call is made by the probe. The offline tests do not establish actual SQL Server locking behavior.

## 5. Test strategy and release gates

Offline:

```sh
dotnet run --project examples/RegistrationDemo -c Release -- --turnstile
```

The demo uses a synthetic provider, never an actual widget or Siteverify. The strict adapter rejects known official dummy secret keys. Cloudflare's dummy-success response does not include the required action/context and uses a fixed hostname; do not weaken production matching to accept that response. Use mock responses for strict offline tests, and real staging widget/keys on an explicitly authorized staging hostname for live verification.

Before production, test the complete real browser-to-backend flow with the actual widget, context/session and route. Check valid and expired tokens, missing and reused tokens, wrong action/context, parallel submissions from multiple app processes, outage/timeout/DB protection, host CSRF/session binding, legacy registration/resend routes, accessible recovery, provider terms, and failure telemetry. Verify that rejected requests result in no protected registration writes or verification emails. Benchmark false-positive/friction rates, provider latency, database contention, local and global endpoint limits, and recovery behavior. A successful bot check alone does not establish legitimate user intent.

### 0.13 replay store and public endpoint limits

The SQL replay store now reads database UTC after locking the deployment row for both claims and pruning. Worker hints cannot move this shared clock forward; a stored time more than two minutes ahead of database time is unavailable, not silently reset. Existing state damaged by an earlier preview must be examined by an authorized operator. Supply the optional `onStorageFailure` observer to receive categorical diagnostics from this store. Continue to synchronize the host clock for verification-provider timestamp validation. The SQL CI harness now also applies the replay schema and runs the shared-worker claim, capacity, skew and expiry probes.

Before calling the verifier, enforce independent limits keyed by the trusted client network and a trusted server-side flow/session identifier. Apply the same protection to initial and resend endpoints. A global verifier attempt budget is a last-resort circuit breaker, not a fair per-user limit. Configure and load-test it using legitimate peak and abuse traffic. The loopback HTTP example demonstrates a partitioned source limiter, but still does not call the real CAPTCHA provider or implement a production session.
