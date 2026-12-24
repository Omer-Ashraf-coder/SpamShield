# SendGrid verification feedback

SpamShield.SendGrid is an optional adapter for an application's existing SendGrid integration. It does not send mail, fetch provider keys, manage SendGrid accounts, or provide a public endpoint. It authenticates signed event requests and forwards narrowly classified, correlated feedback to VerificationGuard. No provider API key is needed by the adapter.

The package targets .NET 6 to support compatible applications at build time, and uses runtime cryptographic and JSON APIs. Run on a supported .NET release in production; .NET 6 is no longer supported.

## Install

Build these packages from the repository:

```sh
dotnet pack src/SpamShield/SpamShield.csproj -c Release -o artifacts
dotnet pack src/SpamShield.VerificationGuard/SpamShield.VerificationGuard.csproj -c Release -o artifacts
dotnet pack src/SpamShield.SendGrid/SpamShield.SendGrid.csproj -c Release -o artifacts
```

In the host application, use the local or approved private feed:

```sh
dotnet add package SpamShield.SendGrid --version 0.10.0-preview.1 --source /absolute/path/to/artifacts
```

## 1. Correlate the outgoing verification message

Admit the request through the singleton VerificationGuard before sending, and before creating an active account. For this message only, merge SendGridVerificationMetadata.Create(permit) into the provider's server-owned custom arguments.

```csharp
using SpamShield.SendGrid;
using SpamShield.Verification;

var permit = guard.TryAcquire(new VerificationRequest(
    actualRecipient, trustedClientIp, serverSessionId, trustedScope));
if (!permit.CanSend)
    return GenericVerificationResponse();

// Host-owned pseudocode: persist the original provider account, scope, permit,
// recipient and dispatch state BEFORE attempting the single provider send.
await dispatchLedger.RecordPendingDispatchAsync(permit.PermitId!.Value, trustedScope, actualRecipient);
await existingMailSender.SendOnceAsync(actualRecipient,
    SendGridVerificationMetadata.Create(permit));
return GenericVerificationResponse();
```

The methods above are placeholders for host code, not library APIs. Issue a separate permit per actual verification recipient and send. Do not apply a recipient's permit to CCs, BCCs or unrelated messages. Do not send without admission, reuse the permit for a resend, or accept custom arguments directly from visitors. The metadata contains only the opaque permit ID, not an email address, phone number, IP, name or tenant identifier. Reserve the argument name so it cannot be overwritten by other sources.

SendGrid returns custom arguments in Event Webhook events. Use a trusted dispatch record to determine the original scope and account from the opaque permit. Return null only for a genuinely unrecognized dispatch, not transient storage failure. Provider-account routing and dispatch association belong to the host; do not use an event's claim about its scope. A webhook configured with multiple keys must trust all those keys within the same provider-account boundary (such as key rotation). For multiple accounts, configure and route to separate trusted processors/resolvers.

## 2. Configure signed feedback

Enable the signed Event Webhook in the SendGrid account and configure the adapter with its Base64-encoded ECDSA SubjectPublicKeyInfo verification public key. Use the signing verification key, not a mail-send API key. Configure at most four trusted keys, for controlled rotation. Do not accept keys from incoming requests. Refer to the provider's [Event Webhook security documentation](https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/getting-started-event-webhook-security-features) and [event reference](https://www.twilio.com/docs/sendgrid/for-developers/tracking-events/event).

```csharp
var processor = new SendGridFeedbackProcessor(
    guard,
    trustedSigningPublicKeys,
    permitId => dispatchLedger.ResolveScopeForConfiguredProvider(permitId));
```

Use the same guard and consistent dispatch records that admitted the original send. The resolver is synchronous, like the guard storage contract; implement a bounded lookup and signal temporary storage failures with TimeoutException or IOException. A separately configured processor may use a different provider account's ledger partition. Do not expose permit IDs or raw provider events in public responses.

## 3. Receive the original signed bytes

Example ASP.NET Core action body (host-owned wiring, not an included endpoint). Enforce host/server body limits and an independent endpoint rate limit; the library also bounds the supplied payload before authentication. Supply exactly one signature and timestamp header. Do not use a JSON-bound model, reserialize parsed events, change whitespace, or transform the payload before verification.

```csharp
// processor is injected; configure these limits with the adapter.
const int maxBytes = 1_048_576;
var signatures = Request.Headers["X-Twilio-Email-Event-Webhook-Signature"];
var timestamps = Request.Headers["X-Twilio-Email-Event-Webhook-Timestamp"];
if (signatures.Count != 1 || timestamps.Count != 1)
    return Unauthorized();
if (Request.ContentLength is long length && length > maxBytes)
    return StatusCode(413);

using var body = new MemoryStream();
var buffer = new byte[8192];
while (true)
{
    int read = await Request.Body.ReadAsync(buffer.AsMemory(), HttpContext.RequestAborted);
    if (read == 0) break;
    if (body.Length + read > maxBytes) return StatusCode(413);
    body.Write(buffer, 0, read);
}

var result = processor.Process(body.ToArray(), timestamps[0], signatures[0]);

// Record aggregate counters internally, without request bodies or raw contact values.
return result.Decision switch
{
    SendGridFeedbackDecision.Accepted => Ok(),
    SendGridFeedbackDecision.Unauthorized or
    SendGridFeedbackDecision.TimestampOutsideWindow => Unauthorized(),
    SendGridFeedbackDecision.PayloadTooLarge or
    SendGridFeedbackDecision.TooManyEvents => StatusCode(413),
    SendGridFeedbackDecision.FeedbackUnavailable => StatusCode(503),
    _ => BadRequest()
};
```

If this endpoint also runs existing delivery analytics or handling, authenticate the raw bytes before any other processing. Reject invalid signatures generically. The adapter bounds JSON depth, event count and payload size, rejects duplicate top-level event-field names, and validates the complete batch structure before recording feedback. A valid signature does not make arbitrary event claims trustworthy for identity or account activation.

The signing timestamp is the request header, not the timestamp of the individual event. Defaults permit a signing age of 15 minutes and future skew of two minutes. Align clocks, review the provider's retry behavior and tune the bounded acceptance window for your deployment; monitor stale events. Old signatures outside the allowed window are rejected even if otherwise valid. Inside the window, repeated deliveries cannot increment feedback twice for the same still-retained permit. Partial feedback storage failure yields a retryable result; the host should return a retryable status rather than acknowledge it as complete.

## 4. Feedback policy

Only events with event=bounce, type=bounce (hard bounce), and enhanced status=5.1.1 qualify. Ordinary 550 responses, spam/policy blocks, temporary failures, delivery, dropped and unrelated events do not trigger suppression. An absent or malformed opaque permit is ignored. The host must resolve that permit to an original verification dispatch, and the guard requires its exact normalized recipient and scope to match. No raw provider reason string is interpreted as proof that a mailbox is nonexistent.

This intentionally misses ambiguous and some legitimate invalid-recipient reports; monitor those outcomes separately instead of widening a rule to all failures. The result includes only aggregate decision counts. Duplicate feedback does not increment source counters again. Multiple distinct confirmed invalid-recipient reports can cool down a source. Suppression is temporary.

The default guard store is still process-local. Production use across workers, deployments or restarts requires an appropriate shared implementation of IVerificationGuardStore and trusted dispatch storage with retention covering the intended feedback period, stable protected fingerprint keys, atomic admission and idempotency. Monitor unknown/expired permits and storage saturation. Never treat a feedback error as permission to send.

Account activation, bot challenge integration, deployment storage configuration, and production integration remain host responsibilities. The optional [Turnstile module](turnstile.md) can protect outbound registration requests before the guard. The optional [verification challenges](verification-challenges.md) package now supplies code issuance and redemption; the host still owns secure dispatch and the account workflow. No production effectiveness has been established.

## Offline demonstration

```sh
dotnet run --project examples/RegistrationDemo -c Release -- --sendgrid-feedback
```

The demo uses an ephemeral synthetic signing key and reserved example data. It performs no network calls. It demonstrates rejected unsigned/invalid data, authenticated feedback, duplicate handling, and temporary suppression.
