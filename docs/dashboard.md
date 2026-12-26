# Registration activity dashboard and explicit enforcement

This is a reusable ASP.NET Core reference UI and a synthetic, loopback-only demo. It does **not** deploy to a live host, replace identity verification, or provide production approval. No extra package or third-party service is required. The existing core package has **not** changed its default Monitor mode.

## Run it now

From the repository root:

```sh
dotnet run --project examples/AspNetCoreDemo -c Release -- --dashboard
```

Navigate to http://127.0.0.1:5080/spamshield. The demo seeds actual synthetic HTTP attempts against the enforcing detector and fake mail sender. Refresh to see additional activity; filter by outcome. Stop with Ctrl+C. No provider, real credentials, real accounts or public listener.

## Integrate a narrow enforcement pilot

1. Work on a separate host development branch. Confirm every registration and resend path, trusted client-address handling, runtime compatibility, existing pending/activation workflow, and the actual verification-email sender. Make a rollback plan and leave current security controls enabled.
2. Install the same approved SpamShield preview packages. Register the detector as a singleton using trusted host configuration. For a staging test that actually rejects, set `Mode = ShieldMode.Enforce` and keep `RejectKnownDisposableDomains = true`. Use a host configuration flag, not a public dashboard toggle. Keep Monitor as the rollback value; changing the singleton configuration requires its controlled recreation/restart.
3. Analyze before creating records or dispatching verification email. Only an explicit `Reject` decision should stop the request on the detector's authority. Do not reject solely for a suspicious-looking Gmail address, shared IP, recent domain or ambiguous phone format. Route `Review` through the existing approved challenge/pending review flow. In the demo, Review is held, not admitted. The fictional reserved North American 555 numbers can be hard failures when the country context is known; other 555 numbers remain review signals.
4. Every actual verification send (including resend and jobs) needs admission by a calibrated guard or independently approved sender-side/edge rate limit. If using the SpamShield guard, never send unless `CanSend` is true; do not charge again when the challenge service already obtained the permit. Use shared, provisioned state for multiple workers, protect the provider against outages and feedback abuse, and return generic public responses. Review the [guard integration](verification-guard.md) and [staging handoff](staging-handoff.md).
5. Verify a known-good registration completes the *existing* workflow, synthetic disposable inputs are rejected before side effects, unknown/uncertain contacts follow the review path, and repeated verification sends are withheld. Confirm staff can see the correct outcome, ordinary users cannot read the dashboard, and a rollback works. Only the authorized operator may approve a narrow production rollout after host staging checks. Keep a support route, monitor denied legitimate attempts and delivery costs, and roll back a harmful policy promptly. Valid-looking nonexistent Gmail mailboxes cannot be recognized by syntax; the mail guard and authenticated bounce feedback are separate controls.

## Add the dashboard to an existing ASP.NET Core host

These source files in the demo are designed to be copied together into a compatible modern ASP.NET Core project (the reference is tested on .NET 10):

- `examples/AspNetCoreDemo/RegistrationAudit.cs`
- `examples/AspNetCoreDemo/DashboardPage.cs`

They reference the core package. The host does **not** need to copy its demo server, fake mail sender, or hardcoded test domains.

Register the audit singleton. Use the host's existing authentication and a verified *platform-wide staff-only* authorization policy; the dashboard is process-wide, not tenant-scoped. The role below is a placeholder for the host's actual authorized role and must not be granted to regular customers.

```csharp
using SpamShield;
using SpamShield.Dashboard;

// Explicit full-contact opt-in for the approved, secured staff dashboard.
// Default RegistrationAudit() masks contacts instead.
builder.Services.AddSingleton(new RegistrationAudit(includeContactDetails: true));
// Existing host authentication setup must already be in place.
builder.Services.AddAuthorization(options =>
    options.AddPolicy("SpamShieldStaff", p => p.RequireAuthenticatedUser()
        .RequireRole("RegistrationSecurityAdmin")));
builder.Services.AddSingleton(_ => new SpamDetector(new ShieldOptions
{
    Mode = builder.Configuration.GetValue<bool>("SpamShield:Enforce")
        ? ShieldMode.Enforce : ShieldMode.Monitor,
    RejectKnownDisposableDomains = true
}));

// After the existing authentication and authorization middleware:
app.MapProtectedDashboard("/admin/spamshield", "SpamShieldStaff");
```

Hard rejection at the actual registration boundary (inject `detector` and `audit` as singletons; this is a fragment, not a new registration controller):

```csharp
var input = new RegistrationContext(request.Email, request.Phone, request.Cell,
    HttpContext.Connection.RemoteIpAddress, serverSelectedScope);
var result = detector.Analyze(input);

if (result.Decision == SpamDecision.Reject)
{
    audit.Record(AuditOutcome.Rejected, input, result);
    return BadRequest("Please verify your registration details.");
}
// Review must follow the host's existing verification or pending-review flow.
// Record ReviewHeld only if it was actually withheld.
// Record Admitted once the existing workflow or protected verification send is admitted.
// Record SendDenied if the guard denies dispatch, passing its enum as the reason:
// audit.Record(AuditOutcome.SendDenied, input, result, permit.Decision);
// Never send mail merely because the audit was recorded.
```

Call `Record` exactly once per observed attempt for the actual outcome; do not count one request in several buckets. Rate-limited requests can be recorded without reading the body. Do not write decision details to public registration responses or count admission as proof of delivery, activation, or identity. Do not suppress unexpected application failures or rely on the audit for enforcement.

## Privacy and limitations

- The dashboard is internal-only. Use an authenticated platform staff policy, HTTPS and the host's normal access logging. Test unauthenticated and ordinary-customer access; **both must be denied**. Do not use the public loopback demo mapping in a real host.
- The reference defaults to masked contacts. Explicit `includeContactDetails: true` keeps the submitted email, phone and cell separately for authorized staff investigation. The synthetic preview enables this option; the host must choose it deliberately, use HTTPS and restrict the dashboard, memory dumps and access logs. Values exceeding the field limits are not stored in full; control and formatting characters are neutralized and HTML is escaped. No codes, tokens, IP addresses, passwords or provider responses should be put in the audit. Never put actual contacts in Git or diagnostic logs.
- The table retains up to 500 withheld events for 24 hours by default. Expiry is applied on writes and reads, admitted events are counted but not stored, and counters reset on restart. Eviction and restart are visible; the dashboard counts one process, not all servers. Masked mode cannot reconstruct an exact rejected email address. Full-contact mode is still temporary. For durable investigation use an access-controlled, retention-limited audit record owned by the host, with approved access and privacy policy.
- The sample dashboard does not change configuration, unblock contacts, or grant any registration permission. Its counters are not complete delivery statistics, and framework-level failures outside recorded outcomes are not counted. For a multi-worker rollout, aggregate durable, authorized host telemetry and monitor capacity, missing observations and false positives.

### Dashboard status labels

- **Allowed:** the registration or verification send was admitted; this does not prove an account was activated or an email delivered.
- **Rejected:** a hard detector decision stopped the registration attempt.
- **Needs review:** suspicious or uncertain input was held for further verification/review; not an outright hard rejection.
- **Email not sent:** the verification guard denied email dispatch (for example, too many requests, a previous permanent bounce, or unavailable state), even if the contact passed detector checks.
- **Rate limited:** the HTTP endpoint withheld a request before normal processing.

The registration-event infrastructure PR prepares an optional independent SQL reporting sink. Its process-local audit retains allowed attempts in a separate bounded outcome queue, but the existing visible dashboard still excludes them pending the read-only UI redesign. See [registration events](registration-events.md) for the reporting contracts, retention, privacy and integration limits.
