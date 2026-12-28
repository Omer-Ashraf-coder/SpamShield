using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using SpamShield.Events;
using SpamShield.Policies;
using SpamShield.Verification;

namespace SpamShield.Dashboard;

/// <summary>Read-only operator page. The host supplies an approved fixed-scope data source and a separate authorization policy.</summary>
public static class OperationsPage
{
    public static RouteHandlerBuilder MapProtectedOperationsDashboard(this IEndpointRouteBuilder endpoints,
        string path, string authorizationPolicy, Func<CancellationToken, Task<RegistrationOperationsSnapshot>> read,
        string? registrationPath = null, DetectorPolicyManager? policyManager = null, TimeSpan? policyStaleAfter = null, VerificationBudgetMonitor? verificationBudgets = null, DashboardProtectionStatus? protection = null)
    {
        if (string.IsNullOrWhiteSpace(authorizationPolicy))
            throw new ArgumentException("An explicit operations authorization policy is required.", nameof(authorizationPolicy));
        if (!DashboardChrome.IsLocalPath(path) || (registrationPath != null && !DashboardChrome.IsLocalPath(registrationPath)))
            throw new ArgumentException("Expected fixed local paths.");
        ArgumentNullException.ThrowIfNull(read);
        if (policyStaleAfter.HasValue && (policyManager == null || policyStaleAfter.Value <= TimeSpan.Zero))
            throw new ArgumentException("A positive policy sync age requires a policy manager.");
        return endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, read, path, registrationPath, false, policyManager, policyStaleAfter, verificationBudgets, protection)))
            .RequireAuthorization(authorizationPolicy);
    }

    internal static void MapDemoOperationsDashboard(this IEndpointRouteBuilder endpoints, string path, RegistrationAudit audit, DetectorPolicyManager? policyManager = null, VerificationBudgetMonitor? verificationBudgets = null, DashboardProtectionStatus? protection = null)
    {
        endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http =>
            Handle(http, ct => ReadLocal(audit, ct), path, "/spamshield", true, policyManager, null, verificationBudgets, protection)));
    }

    internal static Task<RegistrationOperationsSnapshot> ReadLocal(RegistrationAudit audit, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(audit.ReadOperations());
    }

    private static async Task<IResult> Handle(HttpContext http, Func<CancellationToken, Task<RegistrationOperationsSnapshot>> read,
        string path, string? registrationPath, bool demo, DetectorPolicyManager? policyManager, TimeSpan? policyStaleAfter, VerificationBudgetMonitor? verificationBudgets, DashboardProtectionStatus? protection)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
        http.Response.Headers["X-Frame-Options"] = "DENY";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        if (demo ? http.Connection.RemoteIpAddress == null || !IPAddress.IsLoopback(http.Connection.RemoteIpAddress)
            : http.User.Identity?.IsAuthenticated != true)
            return Results.StatusCode(403);
        try
        {
            var snapshot = await read(http.RequestAborted);
            return Results.Content(Render(snapshot, path, registrationPath, DashboardChrome.Theme(http.Request.Query["theme"].ToString()), demo, policyManager, policyStaleAfter, verificationBudgets, protection),
                "text/html; charset=utf-8");
        }
        catch (OperationCanceledException) when (http.RequestAborted.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            return Results.Text("Operations data is temporarily unavailable. Retry or contact your administrator.", statusCode: 503);
        }
    }

    internal static string Render(RegistrationOperationsSnapshot snapshot, string path, string? registrationPath, string theme, bool demo, DetectorPolicyManager? policyManager = null, TimeSpan? policyStaleAfter = null, VerificationBudgetMonitor? verificationBudgets = null, DashboardProtectionStatus? protection = null)
    {
        var html = new StringBuilder("<!doctype html><html lang=\"en\" data-theme=\"").Append(DashboardChrome.Theme(theme)).Append(@"""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1""><title>SpamShield | Operations</title><style>
:root{color-scheme:light;--bg:#f4f6f9;--panel:#fff;--text:#26354a;--muted:#4e5d72;--line:#dfe5ed;--soft:#edf2f7;--accent:#23578c;--blue:#235d9c;--alert:#8a5510;--good:#176443}
html[data-theme=dark]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--text:#e7eef9;--muted:#a4b4ca;--line:#37465c;--soft:#263344;--accent:#1b3a5c;--blue:#90bbef;--alert:#f3c777;--good:#8bd9b0}
@media(prefers-color-scheme:dark){html[data-theme=auto]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--text:#e7eef9;--muted:#a4b4ca;--line:#37465c;--soft:#263344;--accent:#1b3a5c;--blue:#90bbef;--alert:#f3c777;--good:#8bd9b0}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Arial,sans-serif}h1{font-size:25px;margin:0 0 4px}h2{font-size:17px;margin:0 0 10px}p{margin:5px 0}.muted,small{color:var(--muted)}.heading{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}.button{display:inline-block;padding:8px 12px;color:var(--text);border:1px solid var(--line);border-radius:6px;background:var(--panel);text-decoration:none;font-weight:600}.panel{background:var(--panel);border:1px solid var(--line);border-radius:9px;padding:18px;margin-top:16px}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.grid>.panel{margin-top:0}.grid{margin-top:16px}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-top:12px}.metric{border:1px solid var(--line);border-radius:6px;padding:10px;background:var(--soft)}.metric span{display:block;font-size:12px;color:var(--muted)}.metric strong{display:block;font-size:22px;overflow-wrap:anywhere}.state{font-weight:700}.good{color:var(--good)}.warning{color:var(--alert)}.message{border-left:3px solid var(--line);background:var(--soft);padding:10px 12px;border-radius:4px;margin-top:12px}.message.warning{border-left-color:var(--alert)}.scroll:focus-visible{outline:3px solid var(--blue);outline-offset:-3px}.scroll{overflow:auto}table{width:100%;border-collapse:collapse;min-width:480px}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line)}th{background:var(--soft);color:var(--muted);font-size:12px}td:not(:first-child),th:not(:first-child){text-align:right;font-variant-numeric:tabular-nums}.scope{font-size:12px;color:var(--muted)}.alert-hours{margin-top:12px}.alert-hours summary{cursor:pointer;font-weight:600;color:var(--blue)}.alert-hours ul{margin:8px 0 0;padding-left:20px}.alert-hours li{margin:5px 0}.alert-hours summary:focus-visible{outline:3px solid var(--blue);outline-offset:2px}a:focus-visible{outline:3px solid var(--blue);outline-offset:2px}.budget-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:12px;margin-top:12px}.budget{border:1px solid var(--line);border-radius:6px;padding:12px;background:var(--soft)}.budget h3{font-size:14px;margin:0 0 8px}.budget progress{width:100%;height:12px;accent-color:var(--blue)}.budget progress.pressure{accent-color:var(--alert)}@media(max-width:800px){.grid{grid-template-columns:1fr}}
").Append(DashboardChrome.Css).Append("</style></head><body>");
        DashboardChrome.OperationsHeader(html, registrationPath, theme);
        html.Append("<main>");
        DashboardChrome.ProtectionBanner(html, protection);
        html.Append("<div class=\"heading\"><div><h1>Operations</h1><p class=\"muted\">");
        if (demo) html.Append("Test data · ");
        html.Append("Checked ").Append(E(Time(snapshot.CheckedAt))).Append("</p></div><a class=\"button\" href=\"")
            .Append(E(DashboardChrome.WithTheme(path, theme))).Append("\">Refresh</a></div>");
        html.Append("<section class=\"panel\"><h2>Database connection</h2><p class=\"state ")
            .Append(snapshot.Connection == ReportingConnectionHealth.Ready ? "good" :
                snapshot.Connection is ReportingConnectionHealth.LocalMemory or ReportingConnectionHealth.Disabled ? "muted" : "warning")
            .Append("\">").Append(E(ConnectionLabel(snapshot.Connection))).Append("</p><p class=\"muted\">")
            .Append(E(ConnectionNote(snapshot.Connection))).Append("</p></section>");

        if (policyManager != null)
        {
            var status = policyManager.SyncStatus;
            bool stale = !policyManager.TryGetCurrent(policyStaleAfter ?? TimeSpan.FromMinutes(1), out _);
            html.Append("<section class=\"panel\"><h2>Settings sync</h2><p class=\"state ")
                .Append(stale ? "warning" : "good").Append("\">")
                .Append(stale ? "Settings may be out of date" : "Settings checked")
                .Append("</p><p>Active in this app: ").Append(policyManager.Current.Version == 0 ? "Host defaults" : "Version " + N(policyManager.Current.Version))
                .Append("</p><p class=\"muted\">Last successful check: ").Append(E(Time(status.LastSuccessfulReadUtc))).Append("</p>");
            if (stale) html.Append("<p class=\"message warning\">Check the policy store. Registration should pause until settings can be confirmed.</p>");
            html.Append("</section>");
        }

        if (verificationBudgets != null)
            RenderVerificationBudgets(html, verificationBudgets, snapshot.CheckedAt);

        html.Append("<div class=\"grid\"><section class=\"panel\"><h2>Activity and alerts</h2><p class=\"scope\">Last 24 full hours (UTC) · reported attempts only</p>");
        if (snapshot.Activity is { } activity)
        {
            html.Append("<p class=\"muted\">").Append(E(Time(activity.From))).Append(" to ").Append(E(Time(activity.Until))).Append("</p><div class=\"metrics\">");
            Metric("All attempts", activity.Total);
            foreach (var outcome in new[] { RegistrationOutcome.Allowed, RegistrationOutcome.Blocked, RegistrationOutcome.Held,
                RegistrationOutcome.SendDenied, RegistrationOutcome.RateLimited, RegistrationOutcome.OutsideScope })
                Metric(OutcomeLabel(outcome), activity.Outcomes[outcome]);
            html.Append("</div><div class=\"message").Append(activity.Alert ? " warning" : "").Append("\"><strong>")
                .Append(activity.Alert ? "High rejection or rate-limit activity" : "No alert in the last full hour")
                .Append("</strong><p>").Append(E(HourRange(activity.Until.AddHours(-1), activity.Until)))
                .Append("</p><p>").Append(N(activity.LatestHourBlockedOrLimited))
                .Append(" rejected or rate-limited attempts (alert at ").Append(N(activity.AlertThreshold))
                .Append(" or more).</p></div>");
            if (activity.VelocityCapacityAttempts is long pressure && pressure > 0)
                html.Append("<div class=\"message warning\"><strong>Activity tracking is under pressure</strong><p>")
                    .Append(N(pressure)).Append(" reported attempts reached the tracking limit in the last 24 completed hours and the current hour. Some activity may be missed.</p></div>");
            if (activity.AlertHours.Count > 0)
            {
                html.Append("<details class=\"alert-hours\"><summary>Alerts in the last 24 hours (")
                    .Append(N(activity.AlertHours.Count)).Append(")</summary><ul>");
                foreach (var alert in activity.AlertHours)
                    html.Append("<li>").Append(E(HourRange(alert.HourStart, alert.HourEnd)))
                        .Append(" · ").Append(N(alert.RejectedOrLimited)).Append(" attempts</li>");
                html.Append("</ul><p class=\"muted\">Based on the current alert limit and reported hourly counts.</p></details>");
            }
        }
        else html.Append("<p class=\"warning\">Activity unavailable. Cannot check for alerts.</p>");
        html.Append("</section><section class=\"panel\"><h2>Saving reports</h2><p class=\"scope\">This app since it started</p>");
        if (snapshot.Delivery is { } delivery)
        {
            html.Append("<div class=\"metrics\">");
            Metric("Reported attempts", delivery.WrittenAttempts);
            Metric("Failed to save", delivery.FailedAttempts);
            Metric("Dropped from queue", delivery.DroppedAttempts);
            Metric("Invalid reports", delivery.InvalidEvents);
            Metric("Rate limits waiting to save", delivery.PendingRateLimited);
            html.Append("</div>");
            if (delivery.FailedAttempts > 0 || delivery.DroppedAttempts > 0 || delivery.InvalidEvents > 0)
                html.Append("<p class=\"message warning\"><strong>Report-saving issues found.</strong> Check the app logs and database connection.</p>");
            else html.Append("<p class=\"message\">No report-saving issues found in this app.</p>");
            html.Append("<p class=\"muted\">Counts reset on restart. Retries can count more than once; not all queued writes are shown.</p>");
        }
        else if (snapshot.Connection == ReportingConnectionHealth.LocalMemory)
        {
            html.Append("<p>Reports are held in memory, not saved to SQL.</p><div class=\"metrics\">");
            if (snapshot.LocalEvictedDetails.HasValue) Metric("Old details removed", snapshot.LocalEvictedDetails.Value);
            if (snapshot.LocalCaptureFailures.HasValue) Metric("Recording errors", snapshot.LocalCaptureFailures.Value);
            html.Append("</div>");
            if (snapshot.LocalCaptureFailures.GetValueOrDefault() > 0) html.Append("<p class=\"message warning\">Errors while recording activity.</p>");
            html.Append("<p class=\"muted\">Old details are removed to limit memory use. History clears on restart.</p>");
        }
        else html.Append("<p class=\"muted\">Report-saving counts are unavailable.</p>");
        html.Append("</section></div><div class=\"grid\"><section class=\"panel\"><h2>Data retention</h2><p class=\"scope\">Cleanup settings for this deployment (SQL)</p>");
        if (snapshot.Retention is { } retention)
        {
            html.Append("<div class=\"metrics\">");
            MetricText("Detailed records", N(retention.DetailDays) + " days");
            MetricText("Chart totals", retention.AnalyticsMonths == 0 ? "Kept indefinitely" : N(retention.AnalyticsMonths) + " months");
            html.Append("</div><p class=\"message").Append(retention.HasBacklog ? " warning" : "").Append("\"><strong>")
                .Append(retention.HasBacklog ? "Old data waiting to be deleted" : "No expired data found")
                .Append("</strong></p>");
            if (retention.HasBacklog)
            {
                html.Append("<ul>");
                if (retention.ExpiredEvents) html.Append("<li>Registration details and reasons</li>");
                if (retention.ExpiredHours) html.Append("<li>Hourly registration counts</li>");
                if (retention.ExpiredReasons) html.Append("<li>Hourly reason counts</li>");
                html.Append("</ul>");
            }
            html.Append("<p class=\"muted\">Your scheduled SQL job handles cleanup. Saving settings does not delete data.</p>");
            if (snapshot.Cleanup == null)
                html.Append("<p class=\"warning\">Last successful cleanup is unavailable. Check SQL access and the maintenance setup.</p>");
            else if (snapshot.Cleanup.LastSuccessfulUtc is not { } completed)
                html.Append("<p class=\"warning\">No successful cleanup recorded. Check that the SQL job is scheduled.</p>");
            else
            {
                html.Append("<p>Last successful cleanup: <strong>").Append(E(Time(completed))).Append("</strong></p>");
                if (!snapshot.Cleanup.MatchesCurrentSettings)
                    html.Append("<p class=\"warning\">Settings changed since the last successful cleanup.</p>");
                if (completed > snapshot.CheckedAt.AddMinutes(1))
                    html.Append("<p class=\"warning\">Cleanup time appears to be in the future. Check the app and database clocks.</p>");
                else if (snapshot.CheckedAt - completed > TimeSpan.FromHours(36))
                    html.Append("<p class=\"warning\">Cleanup may be overdue. Check the scheduled SQL job.</p>");
                html.Append("<p class=\"muted\">A successful run can still leave old data for the next batch.</p>");
            }
        }
        else html.Append(snapshot.Connection == ReportingConnectionHealth.LocalMemory
            ? "<p class=\"muted\">SQL cleanup is not used in local memory mode.</p>"
            : "<p class=\"warning\">Cleanup status unavailable. Check SQL settings and access.</p>");
        html.Append("</section><section class=\"panel\"><h2>Reporting database storage</h2><p class=\"scope\">Four registration reporting tables in this database (SQL)</p>");
        if (snapshot.Storage is { } storage)
        {
            html.Append("<div class=\"scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Reporting storage table\"><table><thead><tr><th>Table</th><th>Rows (approx.)</th><th>Used (MiB)</th><th>Reserved (MiB)</th></tr></thead><tbody>");
            foreach (var table in storage)
                html.Append("<tr><td>").Append(E(TableLabel(table.Table))).Append("</td><td>").Append(N(table.Rows))
                    .Append("</td><td>").Append(N(table.UsedMiB)).Append("</td><td>").Append(N(table.ReservedMiB)).Append("</td></tr>");
            html.Append("</tbody><tfoot><tr><th scope=\"row\">Total</th><td>&mdash;</td><td>").Append(N(storage.Sum(t => t.UsedMiB)))
                .Append("</td><td>").Append(N(storage.Sum(t => t.ReservedMiB))).Append("</td></tr></tfoot></table></div><p class=\"muted\">Includes indexes for all schools or sites. Reserved space includes room for future data. Deleting records may not shrink the database file.</p>");
        }
        else html.Append(snapshot.StorageRequested
            ? "<p class=\"warning\">Storage information unavailable. Check database access.</p>"
            : "<p class=\"muted\">Storage information is not set up. The other sections still work.</p>");
        html.Append("</section></div><p class=\"muted\">Read-only page. Refresh to check for alerts. No emails are sent.</p></main></body></html>");
        return html.ToString();

        void Metric(string label, long count) => MetricText(label, N(count));
        void MetricText(string label, string value) =>
            html.Append("<div class=\"metric\"><span>").Append(E(label)).Append("</span><strong>").Append(E(value)).Append("</strong></div>");
    }

    private static void RenderVerificationBudgets(StringBuilder html, VerificationBudgetMonitor monitor, DateTimeOffset now)
    {
        var observations = monitor.Read();
        html.Append("<section class=\"panel\"><h2>Verification email limits</h2><p class=\"muted\">Last observed permits used, not emails delivered. Limits roll over as older permits expire.</p><div class=\"budget-list\">");
        foreach (var dimension in monitor.Dimensions)
        {
            var label = dimension switch
            {
                VerificationDimension.SustainedScope => "This school/site · long window",
                VerificationDimension.Scope => "This school/site · short window",
                VerificationDimension.SustainedApplication => "All schools/sites · long window",
                _ => "All schools/sites · short window"
            };
            html.Append("<div class=\"budget\"><h3>").Append(E(label)).Append("</h3>");
            if (!observations.TryGetValue(dimension, out var observation))
            {
                html.Append("<p class=\"muted\">No observations yet.</p></div>");
                continue;
            }

            var age = now - observation.ObservedAtUtc;
            bool stale = age < TimeSpan.FromSeconds(-1) || age >= observation.Window || age > TimeSpan.FromMinutes(5);
            string status = stale ? "Last count may be out of date" :
                observation.HardRemaining == 0 ? "Total limit reached" :
                observation.OrdinaryRemaining == 0 ? "Ordinary limit reached" :
                observation.IsApproachingLimit ? "Approaching ordinary limit" : "Below warning level";
            html.Append("<p class=\"state ").Append(stale || observation.IsApproachingLimit ? "warning" : "muted")
                .Append("\">").Append(status).Append("</p><p><strong>")
                .Append(N(observation.UsedPermits)).Append(" / ").Append(N(observation.OrdinaryLimit))
                .Append("</strong> ordinary limit</p><progress aria-label=\"").Append(E(label + " ordinary permit usage"))
                .Append("\" max=\"").Append(observation.OrdinaryLimit.ToString(CultureInfo.InvariantCulture))
                .Append("\" value=\"").Append(Math.Min(observation.UsedPermits, observation.OrdinaryLimit).ToString(CultureInfo.InvariantCulture))
                .Append("\"").Append(observation.IsApproachingLimit ? " class=\"pressure\"" : "").Append("></progress><p>Ordinary permits left at last check: ")
                .Append(N(observation.OrdinaryRemaining)).Append("</p><p>Total permits left at last check: ")
                .Append(N(observation.HardRemaining)).Append(" of ").Append(N(observation.HardLimit))
                .Append("</p><p class=\"muted\">Window: ").Append(E(BudgetWindow(observation.Window)))
                .Append("<br>Observed: ").Append(E(Time(observation.ObservedAtUtc))).Append("</p></div>");
        }
        html.Append("</div><p class=\"muted\">Warnings start at 80% of the ordinary limit. Any reserved permits are only for host-approved continuations. Other limits still apply. Counts can change between checks, including on another app instance.</p></section>");
    }

    private static string BudgetWindow(TimeSpan window) =>
        window.TotalDays >= 1 ? window.TotalDays.ToString("0.##", CultureInfo.InvariantCulture) + (window.TotalDays == 1 ? " day" : " days") :
        window.TotalHours >= 1 ? window.TotalHours.ToString("0.##", CultureInfo.InvariantCulture) + (window.TotalHours == 1 ? " hour" : " hours") :
        window.TotalMinutes >= 1 ? window.TotalMinutes.ToString("0.##", CultureInfo.InvariantCulture) + (window.TotalMinutes == 1 ? " minute" : " minutes") :
        window.TotalSeconds.ToString("0.###", CultureInfo.InvariantCulture) + " seconds";

    private static string E(string value) => HtmlEncoder.Default.Encode(value);
    private static string N(long value) => value.ToString("N0", CultureInfo.InvariantCulture);
    private static string N(decimal value) => value.ToString("N2", CultureInfo.InvariantCulture);
    private static string Time(DateTimeOffset value) => value.UtcDateTime.ToString("MMM d, yyyy HH:mm 'UTC'", CultureInfo.InvariantCulture);
    private static string HourRange(DateTimeOffset from, DateTimeOffset until)
    {
        var start = from.UtcDateTime;
        var end = until.UtcDateTime;
        return start.Date == end.Date
            ? start.ToString("MMM d, yyyy HH:mm", CultureInfo.InvariantCulture) + " to " +
                end.ToString("HH:mm 'UTC'", CultureInfo.InvariantCulture)
            : Time(from) + " to " + Time(until);
    }
    private static string OutcomeLabel(RegistrationOutcome outcome) => outcome switch
    {
        RegistrationOutcome.Allowed => "Accepted", RegistrationOutcome.Blocked => "Rejected", RegistrationOutcome.Held => "Review",
        RegistrationOutcome.SendDenied => "Email not sent", RegistrationOutcome.RateLimited => "Rate limited", _ => "Outside scope"
    };
    private static string ConnectionLabel(ReportingConnectionHealth health) => health switch
    {
        ReportingConnectionHealth.LocalMemory => "Local memory",
        ReportingConnectionHealth.Disabled => "SQL reporting disabled",
        ReportingConnectionHealth.Ready => "SQL connection check passed",
        ReportingConnectionHealth.ConnectionUnavailable => "SQL connection unavailable",
        ReportingConnectionHealth.TimedOut => "SQL check timed out",
        ReportingConnectionHealth.SchemaUnavailable => "SQL reporting tables missing or inaccessible",
        ReportingConnectionHealth.InsufficientPermissions => "SQL write access unavailable",
        _ => "Database connection status unknown"
    };
    private static string ConnectionNote(ReportingConnectionHealth health) => health switch
    {
        ReportingConnectionHealth.LocalMemory => "Activity is held in memory and clears on restart.",
        ReportingConnectionHealth.Disabled => "This app is not saving reports to SQL. Older SQL reports may still be available.",
        ReportingConnectionHealth.Ready => "Tables and permissions are available. Check report-saving and cleanup separately.",
        _ => "Check the database settings and app logs. Protection still runs separately."
    };
    private static string TableLabel(string table) => table switch
    {
        "SpamShieldRegistrationEvent" => "Registration events",
        "SpamShieldRegistrationFinding" => "Detection findings",
        "SpamShieldRegistrationHourly" => "Hourly totals",
        "SpamShieldRegistrationReasonHourly" => "Hourly reason counts",
        _ => table
    };
}
