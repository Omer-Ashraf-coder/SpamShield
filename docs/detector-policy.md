# Detector policy administration (opt-in)

Existing `SpamDetector.Analyze` and `AnalyzeAsync` calls are unchanged. A host opts into a **single trusted deployment/scope** by loading a validated immutable policy revision and passing that snapshot to `AnalyzeWithPolicy` or `AnalyzeAsyncWithPolicy`. Configure the detector and verification guard exactly as before. The host's Monitor/Enforce mode, required-field flags, regional assumptions, domain lists, capacity handling, source budgets, guard quotas and challenge requirements are **not editable** through this interface. Monitor still allows detector decisions regardless of recommendations; the host's independent guard still applies.

## Editable signals

| Action | Behavior |
|---|---|
| Host default | Preserve the existing detector rule, score and hard flag. |
| Score | Record the selected points, with no hard rejection or forced Review. |
| Review | Record points and recommend Review even below the configured threshold. |
| Block | Explicit hard finding; only known disposable domains and confirmed North American non-reserved 555 exchanges are eligible. |
| Log only | Keep the finding, add zero points, do not force Review or Reject. |
| Disabled | Omit the finding. Previously recorded history is unchanged. |

Points range from 0 to 100; the sum remains capped at 100. The optional review threshold is 1–100; blank means the host's existing threshold. Weak signals may add up to Review, never to a hard Reject. Invalid/missing required email or phone, reserved numbers, diagnostic findings and unknown/historical reason codes are locked. Only confirmed region-specific 555 evidence can be promoted to a block, not ambiguous national patterns. Multiple distinct phone uncertainty findings share a single maximum score contribution when rules are overridden; independently configured Review or Block actions remain effective even on zero-point secondary findings. With no overrides, the previous scoring and decisions are preserved.

The dashboard's risk coloring remains illustrative, not a probability. Explicit hard rules can reject below 100. A newly configured detector policy must be reviewed against the host's actual registration and verification flows before production use.

## Preview and revisions

The reference UI reads the configured host defaults and mode from the same long-lived detector used for registration. It shows effective default action and points, the review threshold, an expandable action key and explanations with examples for each editable rule. It also shows the current revision and the latest 25 revisions with actor and UTC time. Review changes shows proposed versus current settings and only Apply changes publishes a new version. Submitting an unchanged form returns a helpful message without creating a revision. The preview shows related activity and, if a same-scope reporting reader is provided, the **count of retained observations from the last 30 days** containing any changed recorded reason (all retained details if the threshold changes). It is not a prediction or replay: stripped/disabled findings and expired details are unavailable, admissions may differ from detector recommendations, and previously recorded scores reflect their original policy. No registration or email is sent, no velocity state changes, and the preview displays no contact data. Unavailable reporting is explicitly labeled rather than presented as zero.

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
builder.Services.AddAuthorization(options => options.AddPolicy("SpamShieldPolicyAdmin",
    p => p.RequireAuthenticatedUser().RequireRole("RegistrationPolicyAdmin")));

// After building app and the host's authentication/authorization middleware:
app.MapProtectedPolicyDashboard("/admin/spamshield/policy", "SpamShieldPolicyAdmin",
    policyManager, detector, approvedScopedReportReader, registrationPath: "/admin/spamshield");

// In the trusted registration handler, using the existing detector singleton:
var revision = policyManager.Current;
var result = detector.AnalyzeWithPolicy(serverConstructedRegistrationContext, revision);
// Or await detector.AnalyzeAsyncWithPolicy(context, provider, revision, cancellationToken).
// Continue the EXISTING decision, challenge and verification guard processing.
// The reporting sink captures result.PolicyVersion automatically.
```

The route expects a stable authenticated subject claim (`NameIdentifier` or `sub`), an HTTPS host, appropriate antiforgery and Data Protection key configuration, strong access controls, and an explicitly authorized admin with access to the bound scope. The supplied report reader must be independently authorized for exactly that same deployment/scope. Keep query/form bodies, preview tokens and credentials out of logs. Use the existing dashboard master authentication; never copy the demo mapping to CompuDance.

`DetectorPolicyManager.LoadAsync` requires the store to read successfully before the host enables managed policy. A loaded manager serves an immutable cached snapshot, avoids per-registration SQL round trips, and only swaps versions after a committed publication. Refresh is explicit; if a commit is uncertain, reload the policy from SQL before retrying. On a refresh failure the last known snapshot stays active; alert administrators and reconcile rather than claiming the new version is active or silently falling back to defaults. Storage errors are not treated as empty policy history.

**Multi-worker gate:** this reference manager is deliberately single-process. Other workers do not receive instant invalidation. Do not deploy live editing to multiple web workers, multiple schools/scopes, or a rolling deployment until the host implements and tests coordinated refresh, authorization, stable baseline config, and safe recovery. A SQL rollback changes durable state but does not magically update an unrefreshed worker. The database compare-and-append operation handles concurrent writers, not distributed activation. No production changes or CompuDance integration are part of this PR.

## Staging gates

- Verify the runtime detector receives the exact scoped version before/after publish and rollback, including in-flight asynchronous evaluation and preserved velocity state.
- Verify a policy reader/customer/anonymous user cannot publish, a stale preview cannot overwrite a new revision, a forged form is rejected, and denied forms do not change state.
- Verify actual SQL reader/admin credentials, restart recovery, separate deployments/scopes, rollback history and database outage/uncertain-write recovery.
- Run a Monitor pilot first, review false positives with authorized staff, and do not switch global mode automatically.
