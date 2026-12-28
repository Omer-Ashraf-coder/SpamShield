# SpamShield

Local, explainable registration-abuse detection for .NET applications. No mandatory paid APIs, separate server, or hosted telemetry.

> **0.15.0-preview.1 release candidate for review and controlled staging.** Not approved for production enforcement. This is a decision-support tool, not identity verification or a guarantee against spam. Test in staging and monitor mode before enabling rejection. See the [release checklist](docs/release-checklist.md) and [upgrade guide](docs/upgrading.md).

## Quick start

Build the preview from source for development or use the exact verified CI package set for an approved staging pilot. See the [release checklist](docs/release-checklist.md) and [installation and integration](docs/integration.md).

```csharp
using SpamShield;

// Reuse the instance through dependency injection.
var detector = new SpamDetector(new ShieldOptions
{
    Mode = ShieldMode.Monitor
});

var result = detector.Analyze(new RegistrationContext(email, phone, cell,
    trustedClientIp: serverDerivedIp));

// Recommendation is the assessment; Decision is the effective action.
if (result.Decision == SpamDecision.Reject)
    return BadRequest("Please verify your registration details.");

// Route Review to the application's extra checks; use CanContinueToVerification
// only after trusted host approval, then keep all independent sending limits.
```

## Staff dashboard preview

Run `dotnet run --project examples/AspNetCoreDemo -c Release -- --dashboard` and open http://127.0.0.1:5080/spamshield to see actual synthetic enforcement decisions. For the host-authenticated dashboard reference and explicit, reversible rejection configuration, see [dashboard and enforcement](docs/dashboard.md). The core package remains opt-in Monitor by default; the demo enforces hard rules. Audit details are process-local; full contacts are an explicit staff-only opt-in.

## Optional live domain intelligence

The separately installable **SpamShield.DomainIntelligence** package adds public RDAP registration dates and DNS mail-routing checks. It is disabled unless you create the provider and call the async detector.

```csharp
using SpamShield.DomainIntelligence;

// Reuse this provider for the lifetime of your application.
using var provider = new PublicDomainIntelligence();
var result = await detector.AnalyzeAsync(
    new RegistrationContext(email, phone, cell, trustedClientIp: serverDerivedIp),
    provider);
```

Only the normalized domain is sent to the lookup services. Timeouts, rate limits, caching, and cancellation are built in. Learn about data sharing and configuration in [domain intelligence](docs/domain-intelligence.md).

## Optional verification send protection

**SpamShield.VerificationGuard** provides a separate admission control layer immediately before the host sends a verification email. It checks and consumes multiple rolling budgets atomically. Changing a recipient does not reset source or application-wide budgets. Consumer Gmail aliases share a recipient budget, IPv6 sources share a configurable prefix budget, and a sustained application-wide budget bounds retained permit volume. The detector records velocity capacity pressure without recommending Review solely for capacity by default. Repeated activity can still recommend Review, and Monitor mode does not block. Authenticated, correlated recipient-not-found feedback can temporarily suppress retries and cool down abusive sources.

```csharp
using SpamShield.Verification;

// Register a singleton; configure budgets for your actual traffic.
var guard = new VerificationGuard();
var permit = guard.TryAcquire(new VerificationRequest(email, serverDerivedIp));
if (permit.CanSend)
{
    // Your existing mail service sends at most one verification email
    // associated with permit.PermitId.
}
```

The guard never sends mail. It has no provider dependency or paid API requirement. The host must route every verification send through it, authenticate delivery events, and activate accounts only after successful verification. Read [verification guard](docs/verification-guard.md) before enabling it.

## Optional SendGrid feedback

The separately installable **SpamShield.SendGrid** package verifies SendGrid signed Event Webhook requests against their original bytes and trusted signing public keys. It only acts on correlated hard bounces with enhanced SMTP status 5.1.1. Duplicate feedback is idempotent; unknown or mismatched permits do not modify the guard.

The host sends one verification message per admitted permit, attaches its opaque correlation ID as provider metadata, and retains a trusted dispatch record. The adapter does not send mail or expose a network endpoint. See [SendGrid feedback](docs/sendgrid-feedback.md) for a bounded webhook integration example and security requirements.

## Optional secure verification challenges

**SpamShield.Challenges** generates cryptographically random, short-lived, single-use registration email codes. It reserves a verification send permit before issuance, binds the proof to one pending registration and exact recipient, and enforces cumulative guessing and resend limits. It does not expose the code as a serializable result property or send any messages. The host owns pending-registration authorization, delivery and conditional account activation.

See [verification challenges](docs/verification-challenges.md) for the integration contract and deployment limitations.

## Optional SQL Server storage

**SpamShield.SqlServer** can persist the guard's send quotas, bounce suppression, permits and the challenge service's redemption state in a shared SQL Server database. It uses an application's approved SQL Server ADO.NET provider, stable protected keys and transactionally locked, size-bounded authenticated snapshots. It does not persist the core detector's advisory IP velocity state or the host's accounts or dispatch records.

Optional registration event storage is separate from enforcement state; it supports persisted attempt details and hourly totals, with no raw contacts by default. See [Easy SQL reporting](docs/easy-sql-reporting.md) for the configuration helper, least-privilege setup and read-only readiness checks. The adapter is experimental and designed for modest measured traffic. New staging deployments can opt into indexed guard records with CreateIndexedGuard; the challenge store still uses its snapshot. The offline tests do not establish live SQL Server reliability. CI includes a disposable real-database gate. See [SQL Server storage](docs/sqlserver-storage.md) for required provisioning, performance and security limitations, a real-database staging probe and release gates.

## Optional CAPTCHA / bot challenge

**SpamShield.Turnstile** adds Cloudflare Turnstile server-side verification before registration, resend or other protected actions. It validates the provider response against the expected website, action, opaque server-side session context and challenge age; atomically preclaims token digests to prevent replay, and fails closed on provider or storage errors. A bounded process-local implementation and optional shared SQL Server replay store are included.

The host embeds the widget, binds the context to its session, applies its own endpoint limits, and requires successful verification before proceeding. No Cloudflare account, keys or live service is configured by the library. See [Turnstile integration](docs/turnstile.md) for privacy, setup and staging requirements.

The core and guard packages support .NET Standard 2.1 consumers. The SendGrid, challenge, SQL Server and Turnstile adapters target .NET 6 for framework compatibility, using built-in cryptographic and JSON APIs. Deploy on a supported runtime; .NET 6 is no longer supported. The tests and demo use .NET 10.

## What it does

- Validates email field structure and recognizes known disposable domains using a bundled, pinned CC0 dataset. Ordinary internationalized mailbox names can be supported through an explicit host opt-in.
- Supports custom domain policies and exact exceptions, plus optional related-domain signals.
- Validates phone format and flags known non-personal or ambiguous 555 numbers without assuming all national numbers are NANP. Unfamiliar national formats are informational by default when the region is unknown; international checks are format-only.
- Flags recent domain registration dates when supplied from trusted server-side data.
- Supports operator-managed private IP watchlists (review only) and tracks IP submission frequency with bounded, thread-safe, process-local state and tenant scope isolation.
- Supplies machine-readable reason codes, a risk score and a decision. Weak signals cannot trigger a hard rejection on their own.
- Runs without network requests or mandatory external services. No offensive techniques, live customer data or production configuration are included.

## Build and verify

Install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0), then:

```sh
dotnet restore --locked-mode
dotnet build -c Release --no-restore
dotnet test -c Release --no-build --no-restore
dotnet run --project examples/RegistrationDemo -c Release
dotnet pack src/SpamShield/SpamShield.csproj -c Release --no-build --no-restore -o artifacts
dotnet pack src/SpamShield.DomainIntelligence/SpamShield.DomainIntelligence.csproj -c Release --no-build --no-restore -o artifacts
dotnet pack src/SpamShield.VerificationGuard/SpamShield.VerificationGuard.csproj -c Release --no-build --no-restore -o artifacts
dotnet pack src/SpamShield.SendGrid/SpamShield.SendGrid.csproj -c Release --no-build --no-restore -o artifacts
dotnet pack src/SpamShield.Challenges/SpamShield.Challenges.csproj -c Release --no-build --no-restore -o artifacts
dotnet pack src/SpamShield.SqlServer/SpamShield.SqlServer.csproj -c Release --no-build --no-restore -o artifacts
dotnet pack src/SpamShield.Turnstile/SpamShield.Turnstile.csproj -c Release --no-build --no-restore -o artifacts
dotnet run --project examples/RegistrationDemo -c Release -- --turnstile
dotnet run --project examples/RegistrationDemo -c Release -- --verification-challenge
dotnet run --project examples/RegistrationDemo -c Release -- --sendgrid-feedback
dotnet run --project examples/RegistrationDemo -c Release -- --verification-guard
dotnet run --project examples/RegistrationDemo -c Release -- --load-test
dotnet run --project examples/AspNetCoreDemo -c Release -- --self-test
python3 scripts/verify-packages.py artifacts
```

Start with a clean artifacts folder. Restore checks the locked dependencies against the configured NuGet vulnerability database. CI also scans Git history for secrets and tests clean package consumers. No package is automatically published.

## Documentation

- [Installation and integration](docs/integration.md)
- [Upgrade guide](docs/upgrading.md)
- [Release checklist](docs/release-checklist.md)
- [Third-party notices](THIRD-PARTY-NOTICES.md)
- [Verification guard and delivery feedback](docs/verification-guard.md)
- [SendGrid event feedback](docs/sendgrid-feedback.md)
- [Secure verification challenges](docs/verification-challenges.md)
- [SQL Server storage and staging probe](docs/sqlserver-storage.md)
- [Easy SQL registration reporting](docs/easy-sql-reporting.md)
- [Registration events and analytics storage](docs/registration-events.md)
- [Reporting retention and storage management](docs/reporting-retention.md)
- [Read-only operations, activity alerts and risk explanations](docs/operations.md)
- [Performance and load checks](docs/performance.md)
- [Turnstile CAPTCHA integration](docs/turnstile.md)
- [Requirements and acceptance criteria](docs/requirements.md)
- [Security and privacy](SECURITY.md)
- [Public dataset provenance](src/SpamShield/Data/PROVENANCE.md)

## Limitations

Contact analysis alone cannot verify ownership of an address or number, determine actual mailbox creation times, obtain carrier reputation, or identify all disposable domains. Live RDAP and DNS checks are available through the optional adapter, not the offline core. There is no persistent domain/phone reputation database or distributed detector velocity counter in this preview. The optional SQL reporting sink persists events and hourly totals. The demo dashboard uses process-local history; an authorized host can explicitly wire the scoped SQL reporting reader for durable history. The optional Turnstile adapter requires a Cloudflare widget and host integration; it provides a bot signal, not proof of personhood. The optional SQL Server adapter persists guard and challenge state and, separately, registration reporting events; both require staging validation. The optional guard limits verification sends, not all registration or authentication endpoints. Its built-in storage is process-local. The optional challenge service provides registration email proof only when securely integrated with actual host delivery and authorized account activation. The host must implement authenticated provider feedback and additional endpoint protection. Do not estimate production accuracy from synthetic tests.

## Start here for a staging integration

Run the [ASP.NET Core HTTP example](examples/AspNetCoreDemo/README.md) to see the pre-send gate working end to end with a synthetic sender. Follow the [staging handoff checklist](docs/staging-handoff.md) before enabling it in a real application. This preview is not an approved production release.

**Optional policy administration:** [Versioned scoped detector overrides and staff-only policy editing](docs/detector-policy.md) (explicit opt-in; separate from reporting and host mode).
