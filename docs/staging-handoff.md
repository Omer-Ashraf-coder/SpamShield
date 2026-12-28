# Staging handoff: registration protection

**Status: preview for developer review and controlled staging, not production approval.** Start with the existing registration application and keep its identity system. SpamShield is a set of server-side libraries, not a hosted registration service.

## Quick start

Run from the repository root using the .NET 10 SDK:

```sh
dotnet restore --locked-mode
dotnet build -c Release --no-restore
dotnet test -c Release --no-build --no-restore
dotnet run --project examples/AspNetCoreDemo -c Release --no-build --no-restore -- --self-test
```

For an approved pilot, use the seven exact verified 0.15.0-preview.1 packages from a successful main CI run, following the [release checklist](release-checklist.md). Local builds are for development checks; do not substitute their bytes for the reviewed candidate. All modules must use the same preview version. Install only the modules needed by the host. See [installation](integration.md). The core requires .NET Standard 2.1 support; the optional provider and persistence modules require compatible modern .NET. Confirm the host's actual runtime is supported. Never paste production secrets into a sample project.

## Integration checklist

1. Locate every initial and resend verification-email path, including jobs and APIs. Check where pending accounts become active. Confirm current host verification-code access controls separately.
2. Add the detector and guard as long-lived services, derive IP and scope on the server and keep existing validation. Initially collect detector recommendations in monitor mode; review unknown phone formats rather than automatically rejecting them. Detector monitor mode does not disable guard enforcement. Calibrate budgets on approved staging traffic.
3. Before sending, require a guard permit. If replacing the existing code flow with SpamShield Challenges, its issuance already acquires a permit; do not charge twice. Treat unavailable storage as a temporary failure, not permission to send. Return generic public messages, and keep verification codes server-side and activation conditional on authorized verification.
4. Add a real browser Turnstile widget and server-side verification where appropriate (see [Turnstile](turnstile.md)). Configure trusted forwarding, endpoint limits, session binding and CSRF protection. Do not treat bot checks as proof of identity.
5. For multiple workers, use shared, provisioned state with stable keys and an identical policy. Review [SQL schema](sqlserver-storage.md) before applying to a disposable database. Attach protected dispatch correlation and [signed SendGrid feedback](sendgrid-feedback.md) to the actual provider; test an isolated provider account.
6. Test normal and abusive signups, retries, hard versus transient bounces, parallel requests, restart, expired or replayed verification, and failures of dependencies. Measure latency and legitimate-user impact. Have rollback and support procedures. Roll back policies without erasing state or disabling existing identity protections.

## Observability

Set `OnStorageFailure` on the guard, challenge, SendGrid and Turnstile options to a bounded, thread-safe diagnostic callback. It receives only an operation enum and a failure-category enum. Known data, connection, timeout and configuration exceptions from the covered storage boundaries result in an unavailable or retryable decision. Unexpected programming errors are not broadly swallowed. Callback errors cannot cause authorization. Monitor unavailable outcomes and capacity pressure too: a store may return unavailable without throwing, and not every provider or host failure is represented by this callback. Keep debugging details in restricted host diagnostics, not form responses, and never log request secrets or verification codes.

## Required before wider distribution or production

- Current independent review, especially the remaining limitations in [review status](review-status.md). Follow the [release checklist](release-checklist.md) and [upgrade guide](upgrading.md).
- Green locked restore, official tests, package checks and real SQL Server CI.
- Staged actual host/runtime integration (the HTTP demo is not that integration), real provider/browser checks and load/recovery testing.
- A deliberate data retention, licensing and publication decision by the project owner; scan the entire Git history for private company material, identifiers and secrets before distributing packages; the repository is already public, so review existing history as well.

## First-hour host pilot

For the initial pilot, install only the core package on a separate development branch and use detector Monitor mode. Confirm the real registration and resend endpoint, its framework, existing validation and account activation flow. The host must be compatible with .NET Standard 2.1; legacy .NET Framework requires a separate integration approach. Use the exact package from the approved private source. Keep all current anti-abuse and identity controls enabled. Do not attach the enforcing guard, new verification-code service, live webhook or CAPTCHA to production just to complete the pilot quickly.

For ASP.NET Core, see the singleton and `Analyze` example in [integration.md](integration.md); use the existing server-owned tenant/scope and trusted IP, and log only reason categories and recommendations. Keep raw customer data and provider credentials out of the library repo. Demonstrate in isolated staging that legitimate input follows the existing workflow and synthetic suspicious input is reported without changing its outcome. Use a host-controlled feature switch or revert the integration commit if needed. Monitor mode is observation only; it does not stop the ongoing spam. Existing or independently reviewed edge controls should remain active. Obtain owner approval before exposing any production route or enabling enforcement.
