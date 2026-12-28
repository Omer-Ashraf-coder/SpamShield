# Registration activity dashboard and explicit enforcement

This is a reusable ASP.NET Core reference UI and a synthetic, loopback-only demo. It does **not** deploy to a live host, replace identity verification, or provide production approval. No extra package or third-party service is required. The existing core package has **not** changed its default Monitor mode.

## Run it now

From the repository root:

```sh
dotnet run --project examples/AspNetCoreDemo -c Release -- --dashboard
```

Navigate to http://127.0.0.1:5080/spamshield. The demo seeds synthetic hourly history and actual synthetic HTTP attempts against the enforcing detector and fake mail sender. The synthetic history is deliberately illustrative, not measured attack data. Filter by actual outcome, reasons and time range; refresh to see additional activity. Stop with Ctrl+C. No provider, real credentials, real accounts or public listener.

## Integrate a narrow enforcement pilot

1. Work on a separate host development branch. Confirm every registration and resend path, trusted client-address handling, runtime compatibility, existing pending/activation workflow, and the actual verification-email sender. Make a rollback plan and leave current security controls enabled.
2. Install the same approved SpamShield preview packages. Register the detector as a singleton using trusted host configuration. For a staging test that actually rejects, set `Mode = ShieldMode.Enforce` and keep `RejectKnownDisposableDomains = true`. Use trusted host configuration. If explicitly enabled, the protected Settings page can publish scoped mode changes; never expose this control to customers. Keep Monitor as a planned rollback option.
3. Analyze before creating records or dispatching verification email. Only an explicit `Reject` decision should stop the request on the detector's authority. Do not reject solely for a suspicious-looking Gmail address, shared IP, recent domain or ambiguous phone format. Route `Review` through the existing approved challenge/pending review flow. The synthetic demo shows both a held Review and one where the host approves an extra check before guard admission. The fictional reserved North American 555 numbers can be hard failures when the country context is known; other 555 numbers remain review signals.
4. Every actual verification send (including resend and jobs) needs admission by a calibrated guard or independently approved sender-side/edge rate limit. If using the SpamShield guard, never send unless `CanSend` is true; do not charge again when the challenge service already obtained the permit. Use shared, provisioned state for multiple workers, protect the provider against outages and feedback abuse, and return generic public responses. Review the [guard integration](verification-guard.md) and [staging handoff](staging-handoff.md).
5. Verify a known-good registration completes the *existing* workflow, synthetic disposable inputs are rejected before side effects, unknown/uncertain contacts follow the review path, and repeated verification sends are withheld. Confirm staff can see the correct outcome, ordinary users cannot read the dashboard, and a rollback works. Only the authorized operator may approve a narrow production rollout after host staging checks. Keep a support route, monitor denied legitimate attempts and delivery costs, and roll back a harmful policy promptly. Valid-looking nonexistent Gmail mailboxes cannot be recognized by syntax; the mail guard and authenticated bounce feedback are separate controls.

## Add the dashboard to an existing ASP.NET Core host

These source files in the demo are designed to be copied together into a compatible modern ASP.NET Core project (the reference targets .NET 10; validate your own host runtime):

- `examples/AspNetCoreDemo/RegistrationAudit.cs`
- `examples/AspNetCoreDemo/DashboardPage.cs`
- `examples/AspNetCoreDemo/DashboardExport.cs` (separate export permission and audit contract)
- `examples/AspNetCoreDemo/DashboardChrome.cs` (shared header and navigation)
- `examples/AspNetCoreDemo/OperationsPage.cs` and `examples/AspNetCoreDemo/VerificationBudgetMonitor.cs` (optional, when enabling the operations route)
- `examples/AspNetCoreDemo/PolicyPage.cs` (optional, when enabling the policy route)

They reference the updated core package, including the read-only reporting query contracts. The host does **not** need to copy its demo server, fake mail sender, or hardcoded test domains.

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
- Local memory retains up to 500 details per outcome for 24 hours by default, including accepted attempts. Independent seven-day hourly counts survive detail eviction. Expiry is applied on writes and reads, and counters reset on restart. The memory dashboard aggregates the process, not all servers or an individual tenant. Masked mode cannot reconstruct an exact rejected email. Full-contact mode is still temporary. For durable investigation use the scoped SQL reader below.
- The sample dashboard does not change configuration, unblock contacts, or grant any registration permission. Its counters are not complete delivery statistics, and framework-level failures outside recorded outcomes are not counted. For a multi-worker rollout, aggregate durable, authorized host telemetry and monitor capacity, missing observations and false positives.

### Dashboard status labels

- **Accepted:** the registration or verification send was admitted; this does not prove an account was activated or an email delivered.
- **Rejected:** a hard detector decision stopped the registration attempt.
- **Review:** suspicious or uncertain input was held for further verification/review; not an outright hard rejection.
- **Email not sent:** the verification guard denied email dispatch (for example, too many requests, a previous permanent bounce, or unavailable state), even if the contact passed detector checks.
- **Rate limited:** the HTTP endpoint withheld a request before normal processing.

## Read-only dashboard filters

The All tab includes both admitted and withheld attempts. Accepted means the host admitted the request or verification, not that someone completed registration. Actual outcome, detector recommendation, detector decision and mode are separate; an accepted Monitor attempt may have a Reject recommendation. An approved Review can also be Accepted with a Review recommendation after the host’s extra checks and guard admission. Expand a row to inspect the recorded reason codes, scores, hard findings, verification admission and completion state. A blank risk or recommendation means the detector outcome was not recorded, not a zero score.

- Use 24H, 7D, 30D, 90D, 1Y or All time, or enter a custom whole-hour UTC range (inclusive start, exclusive end). All time starts at the oldest available scoped hourly rollup without a five-year cutoff; it does not restore deleted or missing history. Auto groups by hour, day, week, month or year for longer ranges. Choose Hourly, Daily, Weekly, Monthly or Yearly explicitly (at most 400 buckets per request; choose a larger interval for long ranges). Weeks start on Monday; larger calendar buckets use UTC boundaries. The display zone can be UTC, Eastern, Central, Mountain or Pacific, with daylight-saving offsets for timestamps and hourly labels. Reset returns to the most recent 24 hours. The chart and metrics count **all outcomes in the selected time range** independently of tab, contact, reason and risk filters. A zero is only zero recorded observations, not proof that no traffic occurred.
- Select one or multiple reason checkboxes in the dropdown, then Apply filters. Multiple reasons match **any** selected code; all recorded findings on matching rows remain visible. SQL reason choices come from the detector-finding rollups for the period/outcome, while local choices come from retained observations. Host guard reasons recorded only in local audit may be absent from SQL, and older reports may have no detector finding.
- Risk bounds include known scores only when applied. Contact search is intentionally restricted to an exact email domain and phone/cell last four digits, not exact email or phone, so it works with masked contacts. Do not enter raw contacts. The search values are GET parameters: configure request logging to omit dashboard query strings and prohibit shared links with contact-derived filters.
- Individual details are paged 25, 50 or 100 at a time with First, Previous, Next, Last and page-number navigation. Matching detail counts are capped at 10,001 (shown as 10,001+ at the cap); the maximum offset remains 10,000. Narrow dates or filters for deeper history. Pages reflect live data, so concurrent inserts/retention can change results between requests. The count query is bounded in matching results, not necessarily in SQL rows scanned; monitor query cost.
- Rate-limited observations are represented in aggregate buckets, not individual contact history. The Rate limited tab lists interval counts. Outside-scope observations have no contacts. Summary cards jump to an outcome and clear detail-only filters. Accepted Monitor attempts with a Reject recommendation are labeled as would-be rejections; the expanded full-width details distinguish missing trusted source diagnostics from detection findings. Use Auto, Light or Dark to choose a theme.
- **Export chart CSV:** all chart counts for the selected interval and dates (at most 400 chart buckets, not a limit on individual attempts; no contacts). The CSV uses UTC timestamps and can recreate the stacked chart in a spreadsheet.
- **Export CSV** in registration history: a compact dialog lets you export all matching records (default), the current page, or a custom number of newest matching records. Cancel or Escape closes it without exporting. This uses the current date range and history filters. The built-in local and SQL readers support full exports without a fixed row-count cap. Rate limits remain aggregate-only. Exported contacts follow the same mask/visibility policy as the dashboard.
- SQL exports use bounded batches with a stable time/attempt-ID cursor and close each connection before sending rows to the client. The reference UI allows two downloads per app process and one per authenticated actor at a time, with a ten-minute request deadline and per-batch SQL timeouts. Interruptions after starting a download abort the response instead of silently returning a successful partial file. Large exports may need a shorter date range if the server or client times out. New events and retention can change records during a live export; it is not a frozen database snapshot.
- Readers implementing only the older `IRegistrationReportReader` contract retain the legacy 1,000-record complete-export safeguard. Implement the optional `IRegistrationReportExportReader` contract to enable streaming exports, preserving the same trusted scope and contact policy. The older buffered CSV helper still rejects oversized results.
- Exports require a separate permission and a durable audit writer, in addition to dashboard access. The same scope, masking and no-store headers apply. CSV fields are quoted and formula-like text is prefixed with an apostrophe; treat exported files as sensitive and do not share them publicly. View chart data in the collapsed table if you do not use a chart or spreadsheet.
- This UI uses server-rendered HTML with encoded values and GET filter forms and antiforgery-protected POST exports restricted to the same origin. The export dialog and newest-bucket chart scrolling use two fixed scripts permitted by their exact CSP hashes; no external assets or dynamic scripts are loaded. Without script or native dialog support, the export choices remain available as an inline form. The registration dashboard remains read-only. An optional separate, explicitly authorized [policy administration page](detector-policy.md) manages scoped detector overrides; it can change scoped protection mode only with explicit host opt-in and never changes guard enforcement.

## Allow staff to download CSV files

Downloads are disabled by default, including chart CSV. The dashboard hides export controls and refuses direct GET download URLs and unauthorized POSTs unless the host explicitly configures export access. Keep the export role separate from the staff read role, and give it only to staff who need downloads. Both permissions and a stable authenticated subject ID (`NameIdentifier` or `sub`) are required.

```csharp
// Add this policy alongside the existing SpamShieldStaff policy.
builder.Services.AddAuthorization(options =>
    options.AddPolicy("SpamShieldExport", p => p.RequireAuthenticatedUser()
        .RequireRole("RegistrationExportAdmin")));

// Register antiforgery before building the app.
builder.Services.AddAntiforgery(options => options.Cookie.SameSite = SameSiteMode.Strict);

// Map the dashboard with export access only after implementing this audit writer.
var exportOptions = new DashboardExportOptions("SpamShieldExport", SaveExportAuditAsync);
app.MapProtectedDashboard("/admin/spamshield", "SpamShieldStaff", exports: exportOptions);
```

For the SQL route, pass `exports: exportOptions` to `MapProtectedReportingDashboard` instead. The audit writer is **host-owned**; the reference UI does not provision an audit database. Implement `SaveExportAuditAsync(DashboardExportAudit entry, CancellationToken ct)` to durably upsert by `ExportId`, respecting cancellation. Return only after committing. Protect and retain this audit store separately from registration history, and use stable, unambiguous staff IDs across authentication issuers.

Every valid, authorized download first records its unique ID, actor, date range, export type, bounded filter metadata and start time. The terminal update records the result (including busy, refused, interrupted or failed), end time, whether contact values may be included, contact disclosure (None, Masked, Full, or Unknown for a custom reader without disclosure metadata), and the number of rows written to the response (not proof of client receipt). Chart rows are time buckets. Audit records contain no raw contact values, contact search strings, tokens, or CSV content. Invalid or unauthorized requests are rejected before the audit lifecycle; use host security logging for denied access without recording sensitive query strings.

If the initial audit write fails or times out, no data is read or sent. Terminal updates have a separate five-second attempt even after a disconnect; if the update fails, a warning with the export ID is logged and the durable Started entry remains. Monitor and investigate those unfinished entries. The host must enforce write deadlines, rate-limit staff requests, secure the audit store and define retention. The synthetic preview uses a test-only audit writer, not durable production storage.

## Read persisted SQL reporting history

The local preview continues to use the in-memory reader, with no SQL dependency. To enable SQL-backed history in your existing ASP.NET Core host, update the referenced core and SQL Server libraries, copy the dashboard source files listed above, and use the separate read-only mapping. The writer remains the existing independently configured reporting helper. No extra reporting tables or migrations are required.

Provision the `SpamShieldReportingReader` role as documented in [Easy SQL reporting](easy-sql-reporting.md), and supply a separate server-owned read-only connection factory. Keep credentials in the host's protected configuration. Specify the **exact deployed reporting ID and authorized scope used when writing events**, not a new scope or a user-provided URL parameter. The following example uses an application-owned fixed scope:

```csharp
using SpamShield.Dashboard;
using SpamShield.SqlServer;

var reportReader = new SqlServerRegistrationReportReader(
    () => OpenFreshClosedReportingReaderConnection(),
    deploymentId: "staging-reporting",
    trustedScope: "approved-staging-scope",
    includeMaskedContacts: false);

// After the host's existing authentication and authorization middleware:
app.MapProtectedReportingDashboard("/admin/spamshield", "SpamShieldStaff", reportReader);
```

Here `OpenFreshClosedReportingReaderConnection` is a placeholder for the host's approved factory that returns a **new, closed** DbConnection; do not share the writer or administrator credentials. The role has SELECT access to the four reporting tables across deployments, so the reader's deployment and scope binding is essential, not a substitute for database/host authorization. The reference mapping is for authorized staff with access to that fixed scope. A tenant-specific host must separately check the staff member's permitted scope before constructing any scoped reader; never bind scope from query/form values. The reporting route is GET-only and does not execute schema or maintenance scripts. If the host separately maps policy administration, it may pass its trusted local policy path as an optional navigation link.

The SQL reader defaults to hiding even stored masked contacts; enable `includeMaskedContacts` only after approval and only if the writer had opted into masked storage. The dashboard then shows/searches the stored masked data, never reconstructs raw contacts, and cannot make old unstored contacts appear. A failed SQL read returns an unavailable response (not zero counts or a fallback to other scope). Read commands have a bounded timeout and cooperative cancellation. Measure query load and restrict/rate-limit staff access using the host's operational controls. Reads of details and totals are separate committed queries, not a single snapshot. Retained hourly totals survive detail cleanup, and longer intervals group these existing totals at query time without new tables or increased retention. See [reporting retention](reporting-retention.md).

To show a warning when the local SQL reporting writer reports a failure, dropped attempts or invalid events, pass a fast, non-I/O status callback when mapping the protected route:

```csharp
// reporting is the host's existing SqlServerRegistrationReporting instance.
ReportingDeliveryStatus? LocalDeliveryStatus()
{
    if (!reporting.Enabled) return null;
    var attempts = reporting.GetAttemptCounters();
    return new ReportingDeliveryStatus(attempts.Written, attempts.Failed,
        attempts.Dropped, reporting.GetCounters().InvalidEvents, attempts.PendingRateLimited);
}
// Optional arguments to MapProtectedReportingDashboard:
// exports: exportOptions, deliveryStatus: LocalDeliveryStatus
```

The warning is based on this app process's counters since startup, not a guarantee of completeness for every scope, worker or historical period. Local memory capture failures are shown automatically. A missing status callback does not establish that all activity was saved.

Test the actual reader identity on synthetic data in staging, including different deployment/scope values, anonymous and non-staff denial, invalid filters, unavailable database, masked/unavailable contact fields, historic rollups, and pagination. The disposable SQL integration job checks scoped filters and rolling totals; it does not establish production workload safety or deploy this UI to CompuDance.

## Operations and historical risk breakdown

The optional [data retention settings page](reporting-retention.md#optional-staff-managed-retention-settings) changes a deployment-wide managed cutoff after explicit DBA setup. It has separate authorization and never deletes records itself. The optional [operations page](operations.md) displays read-only reporting health, delivery observations, activity alerts, retention backlog and approved database storage statistics. It requires a separate authorized operations role. Registration details explain recorded point contributions and hard findings without replaying current policies on historical events.


### Protection status

Construct a single `DashboardProtectionStatus(detector, policyManager)` from the actual detector and its optional trusted policy manager. Pass `protection: protection` to the activity, Operations and retention mappings. The Settings page reads the same detector and its refreshed policy directly. Monitor mode shows a persistent warning on those pages; an unhealthy or stale local snapshot is marked separately. The warning reports local settings, not the mode of historical events or all other workers. Use the same freshness bound as the admission gate; the reference host uses one minute. A host without this optional status binding must provide equivalent status before relying on the dashboard for mode awareness.

All CSV downloads now use antiforgery-protected POST forms. Old bookmarked GET export URLs return 405; use the export controls instead. Configure shared Data Protection keys and existing authenticated HTTPS staff routes. Custom reporting readers can implement `IRegistrationReportContactDisclosure` to distinguish masked and full contact data in audit metadata. No contact values are written to the audit.
