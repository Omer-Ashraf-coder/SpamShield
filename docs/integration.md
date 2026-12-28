# Integrating SpamShield

The core targets .NET Standard 2.1 (including .NET 6+ and modern .NET). Use a supported runtime in production; .NET Framework is not compatible. The demo and test suite target .NET 10.

For a runnable, loopback-only HTTP example (no provider credentials or real accounts), see [ASP.NET Core demo](../examples/AspNetCoreDemo/README.md). For deployment steps and limits, see [staging handoff](staging-handoff.md).

## 1. Install the private or local package

Build from the repository root:

```sh
dotnet pack src/SpamShield/SpamShield.csproj -c Release -o artifacts
```

From the consuming application's project directory:

```sh
dotnet add package SpamShield --version 0.14.0-preview.1 --source /absolute/path/to/SpamShield/artifacts
```

Use matching versions for every installed SpamShield module; do not mix preview builds. Pin each directly installed package to the chosen version in the host's project file. For a dependency such as the optional domain intelligence adapter's System.Text.Json package, keep the host's approved public or mirrored NuGet source available as well as the private SpamShield feed. Configure package source mapping so SpamShield and SpamShield.* resolve only from the approved private/local feed. The clean CI consumer example uses that configuration in [verify-package-consumers.sh](../scripts/verify-package-consumers.sh).

If updating an existing integration, read the [upgrade guide](upgrading.md) before changing any version or database schema.

Alternatively, add a project reference from the host application. The example does not assume that a public NuGet package exists. Use an approved private feed for company deployment.

## 2. Register one detector instance (ASP.NET Core)

```csharp
using SpamShield;

builder.Services.AddSingleton(_ => new SpamDetector(new ShieldOptions
{
    Mode = ShieldMode.Monitor
}));
```

Keep the instance alive for the process lifetime. Do not instantiate a new detector per registration, or in-memory history will reset.

Configure WatchedIpAddresses for privately confirmed suspicious sources; these recommend review rather than permanent rejection. Remove stale entries regularly. Load deployment-specific settings from protected configuration rather than committing any incident details. For a multi-instance application, implement IVelocityStore using a shared store with atomic counters, an expiry policy, and scope isolation. CapacityReached means velocity tracking is under pressure; a positive count represents coarse scoped network activity and zero means no reliable count. Use separate host throttling.

### Contact formats and international audiences

- By default, a plausible but unfamiliar national phone format is recorded without risk points. If your app knows its local-number audience uses NANP, set `ShieldOptions.AssumeNanpForNationalPhone = true` to retain Review for unfamiliar local formats and the confirmed NANP-specific checks. Prefer numbers with an explicit country code when the country is known. Either path keeps suspicious-pattern, invalid-format and other independent findings; neither validates ownership or actual assignment.
- International domain names with ordinary ASCII mailbox names continue to work with domain normalization. Internationalized mailbox names (before @) normally contribute an unusual-syntax finding. Only after testing your host's complete address validation, storage, SMTPUTF8 delivery provider, challenge, and bounce/feedback flow, set `ShieldOptions.AllowInternationalEmailLocalParts = true` in the trusted detector configuration to treat conservative international dot-atom names as ordinary. This option defaults to false and is not a dashboard policy override or an assertion of provider compatibility. Quoted and other unusual syntax still follows the existing policy.
- Supported international mailbox names use letters, marks and numbers from Unicode alongside ordinary ASCII dot-atom characters. The opt-in does not waive dot placement or UTF-8 length limits (64 bytes for the local name; 254 for the address with normalized ASCII domain), does not strip accents or fold local-part identities, and does not bypass disposable-domain or other protection. Unsupported but parseable unusual forms may still trigger Review. Never infer whether an address is deliverable from this syntax check.

## 3. Analyze before writing to the database

In your existing controller or handler, inject the singleton SpamDetector. Use the client IP derived from trusted server infrastructure, NOT a request-body field:

```csharp
var result = detector.Analyze(new RegistrationContext(
    email: request.Email,
    phone: request.Phone,
    cell: request.Cell,
    trustedClientIp: HttpContext.Connection.RemoteIpAddress,
    scope: authenticatedOrServerSelectedTenantId));

// Internal telemetry only: no raw contact values and no risk details to the visitor.
logger.LogInformation("Registration recommended={Recommendation}, effective={Decision}, reasons={Reasons}",
    result.Recommendation, result.Decision,
    string.Join(",", result.Findings.Select(f => f.Code)));

if (result.Decision == SpamDecision.Reject)
    return BadRequest("Please verify your registration details.");

if (result.Decision == SpamDecision.Review)
{
    // Keep the registration pending until the host's extra checks pass.
    // Do not send a code or create an active account before approved continuation.
    return await HoldForReviewAsync(request);
}

// Continue through existing server-side model validation, account verification,
// and registration persistence.
return await CompleteRegistrationAsync(request);
```

The methods in the example represent the host's own existing workflows, not methods implemented by this library.

If a reverse proxy sits in front of the application, configure forwarded-header middleware only for trusted proxy addresses/networks before relying on the remote address. Never allow arbitrary forwarded IPs from the internet. Scope and domain registration timestamps must also be derived from trusted server context.

## 4. Monitor, measure, enforce

1. Start with Monitor mode. The actual decision is always Allow while recommendations are collected. Existing validation and verification must remain enabled.
2. Review labeled legitimate and abusive registrations privately. Evaluate precision, recall and false positives on a holdout set. Do not add private samples to this repository.
3. Configure appropriate overrides and use Review to trigger a real verification challenge.
4. Enable Enforce only after a staged integration test. Provide a rollback setting and a support path for affected users.

All IP-based behavioral findings alone recommend review, not rejection. A shared IP can represent multiple real users. Contact checks establish syntax or policy risk, not ownership. Actual verification must be implemented by the host.

### Let legitimate Review cases continue

A Review recommendation is not an outright rejection. Use your existing registration/session workflow to give the user a way to finish the required extra checks. A successfully validated Turnstile result for that same request may satisfy the bot check without a second CAPTCHA. It is not proof of email or phone ownership, and the host may require additional checks for serious findings. Do not automatically approve every Review based on a CAPTCHA alone.

```csharp
// Capture the policy once at the start of the trusted attempt.
var result = detector.AnalyzeWithPolicy(registration, policyManager.Current);
// This is a server-owned decision for this exact, authorized attempt, after
// checking all applicable review requirements. Default to false.
bool reviewApproved = false;
// Your trusted review workflow may set it to true after checking the evidence.

if (result.Decision == SpamDecision.Reject)
{
    // Record Rejected; do not send or activate.
}
else if (!result.CanContinueToVerification(reviewApproved))
{
    // Record ReviewHeld; offer the existing extra-verification or support path.
}
else
{
    // Independently check required bot/session checks and acquire a fresh
    // VerificationGuard permit before any verification email is sent.
    // Record the actual admission or denial with the original DetectionResult.
    // Activate the account only after the host verifies ownership.
}
```

Never bind `reviewApproved` to a JSON field, form value, cookie or caller-provided header. If review spans requests, the host needs a short-lived, server-side, single-use pending attempt tied to the authorized session, scope, immutable contact details and intended action. Revalidate on changed inputs, expiry or a new attempt. Do not replay a Turnstile token or reuse its result on a new request; use the existing [Turnstile integration](turnstile.md) for one-shot validation. The library does not create a real review queue, CAPTCHA UI, pending account store or account activation flow; these remain part of the host application. The reference demo simulates approval only for synthetic test data.


## Dashboard and controlled rejection

See [dashboard and enforcement](dashboard.md) for copying the reference dashboard into an ASP.NET Core host, recording actual outcomes, and testing a narrow, reversible Enforce-mode pilot.

## Optional domain age

Pass a server-verified domain creation timestamp as RegistrationContext.DomainCreatedAt. The detector scores recent dates without independently contacting registries. A missing or unknown timestamp is not a failure. For automatic exact-domain RDAP and DNS mail-routing checks, install the optional adapter and use AnalyzeAsync. See [domain intelligence](domain-intelligence.md).

## Optional verification send guard

Before calling an email provider, including from resend routes and background jobs, use the separate VerificationGuard package. It is independent of the detector's risk scores and protects the outbound email budget even when syntactically valid but nonexistent mailboxes pass domain checks.

See [verification guard](verification-guard.md) for installation, trusted source handling, authenticated feedback, rollout, storage and failure policies. Successful admission is not successful account verification.

## Optional signed SendGrid feedback

Use the [SendGrid adapter](sendgrid-feedback.md) if the application already uses SendGrid. Authenticate the original webhook body and resolve opaque permit IDs from trusted dispatch records. Do not accept delivery feedback from unauthenticated callers.

## Optional secure registration challenges

The [verification challenge service](verification-challenges.md) issues short-lived single-use codes after acquiring a send permit. Use it when replacing an existing insecure code workflow. The host must keep the pending-registration identity and recipient in trusted state, send the code only through its delivery service, bind redemption to the same authorized session, and activate the account conditionally only after proof. It is not a drop-in identity provider, and must not be used for password reset or MFA.

## Optional SQL Server persistence

For applications that already use SQL Server, [SpamShield.SqlServer](sqlserver-storage.md) offers a separate, provider-neutral shared verification-state adapter. Provision its own table and deployment rows with a migration account; use the returned singleton guard and challenge services with stable keys. The existing detector, account transaction, mail dispatch and signed feedback records remain independently integrated. Do not switch to the database adapter before real-database and host staging tests pass.

## Optional bot challenge before registration or mail dispatch

[SpamShield.Turnstile](turnstile.md) is a separate server-side CAPTCHA adapter. Rate-limit public requests first, use cheap local validation, then require a fresh token matching the configured website, action and server-resolved session context before any protected side effect. Do not treat a missing token or unavailable provider/store as permission to proceed. Protect resend endpoints independently; verify only once for the intended action.

## Updating the domain data

The list is bundled at build time so runtime evaluation is network-free. Update to a reviewed upstream commit with the included script:

```sh
python3 scripts/update-domain-list.py <40-character-upstream-commit-sha>
git diff --stat
dotnet test -c Release
```

Review changes; check for false positives before releasing a new package. The public source and its license are included in the package.
