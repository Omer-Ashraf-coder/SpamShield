# Detector policy administration (opt-in)

Existing `SpamDetector.Analyze` and `AnalyzeAsync` calls are unchanged. A host opts into a **single trusted deployment/scope** by loading a validated immutable policy revision and passing that snapshot to `AnalyzeWithPolicy` or `AnalyzeAsyncWithPolicy`. Configure the detector and verification guard exactly as before. Protection mode is host-controlled by default. Set `ShieldOptions.AllowPolicyModeOverride = true` to permit mode overrides for this scope. The reference editor also requires a separate named mode-change permission. Required-field flags, regional assumptions, international-mailbox opt-in, domain lists, capacity handling, source budgets, guard quotas and challenge requirements are **not editable** through this interface. Monitor still allows detector decisions regardless of recommendations; the host's independent guard still applies.

## Protection mode

- **Host default:** use the configured mode. Existing hosts and old policy revisions behave as before.
- **Monitor:** record recommendations without detector blocks or holds.
- **Enforce:** apply the detector's decision. Review needs a host-approved recovery path; Reject does not continue.

Switching modes requires the same preview, confirmation and revision history as rule edits, plus the separately authorized protection-mode role. Rule editors without that role can still edit scores and actions, but cannot change the stored mode override through ordinary edits, confirmation or revision restore. The history records the saved mode setting (including host default), actor and timestamp. The protection mode applies only to the trusted scope bound to that policy store. Both modes still require the app's independent challenge, sending limits and ownership verification. In Monitor, even hard detector recommendations are recorded rather than enforced; this is why the mode switch must be limited to trusted administrators.

The host must explicitly opt in on every worker before a mode override can take effect. Existing mode-free policy payloads keep their original version-1 encoding; new explicit modes use version 2. No SQL schema change is needed. **Upgrade all policy readers and writers before publishing a mode override.** Older binaries cannot decode version-2 revisions, even if the current revision is later restored to host defaults. Do not roll back binaries without a planned recovery for the persisted revision history.

## Editable signals

| Action | Behavior |
|---|---|
| Host default | Preserve the existing detector rule, score and hard flag. |
| Score | Record the selected points, with no hard rejection or forced Review. |
| Review | Record points and recommend Review even below the configured threshold. |
| Block | Explicit hard finding; only known disposable domains and confirmed North American non-reserved 555 exchanges are eligible. |
| Log only | Keep the finding, add zero points, do not force Review or Reject. |
| Disabled | Omit the finding. Previously recorded history is unchanged. |

Points range from 0 to 100; the sum remains capped at 100. The optional review threshold is 1–100; blank means the host's existing threshold. Weak signals may add up to Review, never to a hard Reject. Invalid/missing required email or phone, reserved numbers, diagnostic findings and unknown/historical reason codes are locked. Only confirmed region-specific 555 evidence can be promoted to a block, not ambiguous national patterns. Multiple distinct phone uncertainty findings share a single maximum score contribution with or without overrides; independently configured Review or Block actions remain effective even on zero-point secondary findings. An unrecognized national format adds zero points by default when the host has not set AssumeNanpForNationalPhone. With that trusted setting enabled it uses the active review threshold. Other phone uncertainty signals continue to use that threshold by default. Explicit saved overrides still apply. The host manages AllowInternationalEmailLocalParts independently; an eligible international mailbox does not emit UnusualEmailSyntax when this opt-in is enabled, while other unusual addresses remain subject to that rule. Historical events are not rescored.

The dashboard's risk coloring remains illustrative, not a probability. Explicit hard rules can reject below 100. A newly configured detector policy must be reviewed against the host's actual registration and verification flows before production use.

## Preview and revisions

The reference UI reads the configured host defaults and mode from the same long-lived detector used for registration. It shows effective default action and points, the review threshold, an expandable action key and explanations with examples for each editable rule. It also shows the current revision and the latest 25 revisions with actor and UTC time. Editing a setting opens a floating unsaved-changes bar with Reset and Review changes. Reset returns only the policy form to its original values without saving. Without JavaScript, the Review changes button stays at the bottom of Detection rules. Review changes shows proposed versus current settings and only Apply changes publishes a new version. It warns when changes may weaken protection, such as raising the threshold or reducing rule points. Submitting an unchanged form returns a helpful message without creating a revision. For individual rule edits, the preview shows recent matching attempts: the **count of saved registration attempts from the last 30 days** containing at least one of the changed warnings, if a same-scope reporting reader is provided. Mode-only or threshold-only changes skip this count and show confirmation directly. Mixed changes count only the edited rules. It is not a prediction or replay: stripped/disabled findings and expired details are unavailable, admissions may differ from detector recommendations, and previously recorded scores reflect their original policy. No registration or email is sent, no velocity state changes, and the preview displays no contact data. Unavailable reporting is explicitly labeled rather than presented as zero.

Publishing requires a fresh authenticated, scope-bound, 10-minute protected preview and explicit confirmation. All POSTs require antiforgery validation. SQL compares the expected latest revision inside a serializable transaction; a stale editor gets a conflict and must reload and preview again. Rollback to a prior revision or host defaults appends a **new** revision, keeping prior versions and actor/time history. There is no deletion or direct update route. At most 10,000 revisions per scope are accepted; reaching the cap needs an explicit future migration, not automatic deletion of audit history.

Each new analyzed registration records the captured revision ID in `DetectionResult.PolicyVersion`. Registration event creation automatically propagates this version (an inconsistent explicit nonzero version is rejected). A version of 0 indicates host defaults, which are host configuration rather than a persisted snapshot. When the host defaults change, rollback to an override-free historical version uses the *current* host defaults; do not change baseline settings during a policy pilot without separate versioned configuration review. Existing event SQL schema and retention do not change.

## Synthetic local demo

```powershell
dotnet run --project examples/AspNetCoreDemo -c Release -- --dashboard
```

Open `http://127.0.0.1:5080/spamshield/policy` or click Settings on the dashboard. This is a synthetic, loopback-only reference editor using an in-memory policy store. No production accounts, email, database or credentials are touched. Policy revisions and the local history reset on restart. The HTTP self-test exercises a separate policy-admin role, antiforgery, preview/publish, stale-token rejection and rollback.

## Durable SQL setup

Run `src/SpamShield.SqlServer/detector-policy-schema.sql` once with a migration identity in the approved staging database. This creates one append-only table and two roles. It grants **no** policy privileges to the existing reporting writer, and creates no users or memberships. Use `SpamShieldPolicyReader` for read-only policy consumers and `SpamShieldPolicyAdmin` only for the restricted policy administration service; neither grants access to the reporting or host customer tables. The policy admin receives SELECT and INSERT, not UPDATE, DELETE or DDL. The roles are table-scoped, not row-scoped: all connections must be trusted, and each store must bind an approved deployment and scope supplied by the server. Never use URLs, form fields or untrusted claims as database scope identifiers.

The SQL store validates encoded policy data on read, keeps a stable version sequence per scope, and writes actor, time and rollback source with that revision. Back up this table and the associated reporting database together. Never truncate the table, manually insert revisions or reuse identifiers. Keep historical revisions while reporting references may exist. Do not run this migration automatically at startup or against production before review.

Example fragments for an ASP.NET Core host using a **single process** and the existing long-lived detector instance:

```csharp
using SpamShield.Policies;
using SpamShield.SqlServer;
using SpamShield.Dashboard;

// Server-owned values. Connect returns a new CLOSED connection with approved credentials.
var policyStore = new SqlServerDetectorPolicyStore(ConnectPolicyAdmin,
    deploymentId: "approved-pilot", trustedScope: "approved-scope");
var policyManager = await DetectorPolicyManager.LoadAsync(policyStore);
builder.Services.AddSingleton(policyManager);
builder.Services.AddAntiforgery(options => options.Cookie.SameSite = SameSiteMode.Strict);
// Existing authentication setup is required. Policy administration is a separate role,
// not the dashboard-reader role or ordinary school/customer roles.
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("SpamShieldPolicyAdmin",
        p => p.RequireAuthenticatedUser().RequireRole("RegistrationPolicyAdmin"));
    options.AddPolicy("SpamShieldModeAdmin",
        p => p.RequireAuthenticatedUser().RequireRole("RegistrationModeAdmin"));
});

// After building app and the host's authentication/authorization middleware:
app.MapProtectedPolicyDashboard("/admin/spamshield/policy", "SpamShieldPolicyAdmin",
    policyManager, detector, approvedScopedReportReader, registrationPath: "/admin/spamshield",
    modeAuthorizationPolicy: "SpamShieldModeAdmin");

// In the trusted registration handler, using the existing detector singleton:
if (!policyManager.TryGetCurrent(TimeSpan.FromMinutes(1), out var revision))
    return Results.Accepted(); // Use the same generic public response as normal registration.
                          // No send, challenge creation or account activation on this path.
var result = detector.AnalyzeWithPolicy(serverConstructedRegistrationContext, revision);
// Or await detector.AnalyzeAsyncWithPolicy(context, provider, revision, cancellationToken).
// Continue the EXISTING decision, challenge and verification guard processing.
// The reporting sink captures result.PolicyVersion automatically.
```

If no separate mode policy is configured, mode editing is disabled even when the detector permits overrides. Grant both policies to the trusted mode operator. Secondary authorization evaluates the authenticated route principal; use the same authentication scheme. Alert separately on revisions that change the saved mode setting. The route expects a stable authenticated subject claim (`NameIdentifier` or `sub`), an HTTPS host, appropriate antiforgery and Data Protection key configuration, strong access controls, and an explicitly authorized admin with access to the bound scope. The supplied report reader must be independently authorized for exactly that same deployment/scope. Keep query/form bodies, preview tokens and credentials out of logs. Use the existing dashboard master authentication; never copy the demo mapping to CompuDance.

 `DetectorPolicyManager.LoadAsync` requires the store to read successfully before managed registrations start. Each registration captures one immutable revision; even a change during an asynchronous lookup cannot alter the in-flight result. The manager refreshes explicitly or through the optional background loop.

## Synchronizing app instances

Use a shared durable store, identical host baseline options, and one loaded manager per trusted scope on each instance. Register a long-lived background worker in ASP.NET Core rather than refreshing on every registration:

```csharp
// Register after the manager has loaded successfully.
builder.Services.AddSingleton(policyManager);
builder.Services.AddHostedService<PolicyRefreshWorker>();

// A separate class in the host project:
sealed class PolicyRefreshWorker : BackgroundService
{
    private readonly DetectorPolicyManager manager;

    public PolicyRefreshWorker(DetectorPolicyManager manager)
    {
        this.manager = manager;
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        manager.RunRefreshLoopAsync(TimeSpan.FromSeconds(15), stoppingToken);
}
```

The loop reads immediately, then waits the interval after each attempt. Use an interval between 5 seconds and 5 minutes and a bounded SQL command timeout. Read `manager.SyncStatus` for the last successful check, most recent check and failure flag. Pass the same manager to the protected Operations page to display the active local version and a warning after a failed check or a stale check (default: 1 minute; set `policyStaleAfter` to suit the polling interval). The page displays local status, not a guarantee all other workers agree.

A connection failure, unexpected revision regression, mutation of the same revision, or uncertain publication retains the last known policy for diagnostics but marks it unhealthy. Startup fails if the authoritative revision cannot be read or decoded. Use `TryGetCurrent(maximumAge, out revision)` on the admission path: false means stop protected registration actions, not apply host defaults or use an older policy. The snapshot and freshness decision are read together. Alert on failures and resume only after an authoritative successful refresh. Existing applications using `Current` alone must opt in to this gate. The demo uses the gate with a one-minute age bound. Do not downgrade into an unreadable history; pause admission, recover with a compatible reader, verify the current and historical revisions, and append an approved compatible revision (if appropriate) before resuming. Even restoring the current mode does not make older readers of the history compatible. Never truncate or silently bypass the authoritative policy.

Polling provides eventual convergence, not simultaneous activation. Allow for the polling interval plus store latency; outages can extend the delay indefinitely. Verify all workers' active revisions before treating a mode change or rollback as complete. Do not publish changes during a mixed-version deployment. Test restart, outage, recovery and multi-worker propagation on the actual staging topology before enabling live editing.

## Staging gates

- Verify the runtime detector receives the exact scoped version before/after publish and rollback, including in-flight asynchronous evaluation and preserved velocity state.
- Verify a policy reader/customer/anonymous user cannot publish, a stale preview cannot overwrite a new revision, a forged form is rejected, and denied forms do not change state.
- Verify actual SQL reader/admin credentials, restart recovery, separate deployments/scopes, rollback history and database outage/uncertain-write recovery.
- Run a Monitor pilot first, review false positives with authorized staff, and do not switch global mode automatically.
