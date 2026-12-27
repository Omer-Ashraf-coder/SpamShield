using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using SpamShield.Events;

namespace SpamShield.Dashboard;

/// <summary>Read-only operator page. The host supplies an approved fixed-scope data source and a separate authorization policy.</summary>
public static class OperationsPage
{
    public static RouteHandlerBuilder MapProtectedOperationsDashboard(this IEndpointRouteBuilder endpoints,
        string path, string authorizationPolicy, Func<CancellationToken, Task<RegistrationOperationsSnapshot>> read,
        string? registrationPath = null)
    {
        if (string.IsNullOrWhiteSpace(authorizationPolicy))
            throw new ArgumentException("An explicit operations authorization policy is required.", nameof(authorizationPolicy));
        if (!DashboardChrome.IsLocalPath(path) || (registrationPath != null && !DashboardChrome.IsLocalPath(registrationPath)))
            throw new ArgumentException("Expected fixed local paths.");
        ArgumentNullException.ThrowIfNull(read);
        return endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, read, path, registrationPath, false)))
            .RequireAuthorization(authorizationPolicy);
    }

    internal static void MapDemoOperationsDashboard(this IEndpointRouteBuilder endpoints, string path, RegistrationAudit audit)
    {
        endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http =>
            Handle(http, ct => ReadLocal(audit, ct), path, "/spamshield", true)));
    }

    internal static Task<RegistrationOperationsSnapshot> ReadLocal(RegistrationAudit audit, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        return Task.FromResult(audit.ReadOperations());
    }

    private static async Task<IResult> Handle(HttpContext http, Func<CancellationToken, Task<RegistrationOperationsSnapshot>> read,
        string path, string? registrationPath, bool demo)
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
            return Results.Content(Render(snapshot, path, registrationPath, DashboardChrome.Theme(http.Request.Query["theme"].ToString()), demo),
                "text/html; charset=utf-8");
        }
        catch (OperationCanceledException) when (http.RequestAborted.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            return Results.Text("Operations data is temporarily unavailable. Retry or contact your administrator.", statusCode: 503);
        }
    }

    internal static string Render(RegistrationOperationsSnapshot snapshot, string path, string? registrationPath, string theme, bool demo)
    {
        var html = new StringBuilder("<!doctype html><html lang=\"en\" data-theme=\"").Append(DashboardChrome.Theme(theme)).Append(@"""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1""><title>SpamShield | Operations</title><style>
:root{color-scheme:light;--bg:#f4f6f9;--panel:#fff;--text:#26354a;--muted:#627189;--line:#dfe5ed;--soft:#edf2f7;--accent:#23578c;--blue:#235d9c;--alert:#8a5510;--good:#176443}
html[data-theme=dark]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--text:#e7eef9;--muted:#a4b4ca;--line:#37465c;--soft:#263344;--accent:#1b3a5c;--blue:#90bbef;--alert:#f3c777;--good:#8bd9b0}
@media(prefers-color-scheme:dark){html[data-theme=auto]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--text:#e7eef9;--muted:#a4b4ca;--line:#37465c;--soft:#263344;--accent:#1b3a5c;--blue:#90bbef;--alert:#f3c777;--good:#8bd9b0}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Arial,sans-serif}h1{font-size:25px;margin:0 0 4px}h2{font-size:17px;margin:0 0 10px}p{margin:5px 0}.muted,small{color:var(--muted)}.heading{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}.button{display:inline-block;padding:8px 12px;color:var(--text);border:1px solid var(--line);border-radius:6px;background:var(--panel);text-decoration:none;font-weight:600}.panel{background:var(--panel);border:1px solid var(--line);border-radius:9px;padding:18px;margin-top:16px}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.grid>.panel{margin-top:0}.grid{margin-top:16px}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-top:12px}.metric{border:1px solid var(--line);border-radius:6px;padding:10px;background:var(--soft)}.metric span{display:block;font-size:12px;color:var(--muted)}.metric strong{display:block;font-size:22px;overflow-wrap:anywhere}.state{font-weight:700}.good{color:var(--good)}.warning{color:var(--alert)}.message{border-left:3px solid var(--line);background:var(--soft);padding:10px 12px;border-radius:4px;margin-top:12px}.message.warning{border-left-color:var(--alert)}.scroll{overflow:auto}table{width:100%;border-collapse:collapse;min-width:480px}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line)}th{background:var(--soft);color:var(--muted);font-size:12px}td:not(:first-child),th:not(:first-child){text-align:right;font-variant-numeric:tabular-nums}.scope{font-size:12px;color:var(--muted)}a:focus-visible{outline:3px solid var(--blue);outline-offset:2px}@media(max-width:800px){.grid{grid-template-columns:1fr}}
").Append(DashboardChrome.Css).Append("</style></head><body>");
        DashboardChrome.OperationsHeader(html, registrationPath, theme);
        html.Append("<main><div class=\"heading\"><div><h1>Operations</h1><p class=\"muted\">");
        if (demo) html.Append("Synthetic local preview · ");
        html.Append("Checked ").Append(E(Time(snapshot.CheckedAt))).Append("</p></div><a class=\"button\" href=\"")
            .Append(E(DashboardChrome.WithTheme(path, theme))).Append("\">Refresh</a></div>");
        html.Append("<section class=\"panel\"><h2>Reporting connection</h2><p class=\"state ")
            .Append(snapshot.Connection == ReportingConnectionHealth.Ready ? "good" :
                snapshot.Connection is ReportingConnectionHealth.LocalMemory or ReportingConnectionHealth.Disabled ? "muted" : "warning")
            .Append("\">").Append(E(ConnectionLabel(snapshot.Connection))).Append("</p><p class=\"muted\">")
            .Append(E(ConnectionNote(snapshot.Connection))).Append("</p></section>");

        html.Append("<div class=\"grid\"><section class=\"panel\"><h2>Activity and alerts</h2><p class=\"scope\">Current reporting scope · last 24 completed UTC hours</p>");
        if (snapshot.Activity is { } activity)
        {
            html.Append("<p class=\"muted\">").Append(E(Time(activity.From))).Append(" to ").Append(E(Time(activity.Until))).Append("</p><div class=\"metrics\">");
            Metric("All observed attempts", activity.Total);
            foreach (var outcome in new[] { RegistrationOutcome.Allowed, RegistrationOutcome.Blocked, RegistrationOutcome.Held,
                RegistrationOutcome.SendDenied, RegistrationOutcome.RateLimited, RegistrationOutcome.OutsideScope })
                Metric(OutcomeLabel(outcome), activity.Outcomes[outcome]);
            html.Append("</div><div class=\"message").Append(activity.Alert ? " warning" : "").Append("\"><strong>")
                .Append(activity.Alert ? "High blocked or rate-limited activity" : "No threshold alert in the last completed hour")
                .Append("</strong><p>").Append(N(activity.LatestHourBlockedOrLimited))
                .Append(" blocked or rate-limited attempts · alert at ").Append(N(activity.AlertThreshold))
                .Append(" or more in one completed hour.</p></div><p class=\"muted\">A spike is a signal to investigate, not proof of spam. Missing reporting can hide activity.</p>");
        }
        else html.Append("<p class=\"warning\">Activity unavailable. No alert status can be determined.</p>");
        html.Append("</section><section class=\"panel\"><h2>Reporting delivery</h2><p class=\"scope\">This application process · since startup</p>");
        if (snapshot.Delivery is { } delivery)
        {
            html.Append("<div class=\"metrics\">");
            Metric("Reported attempts", delivery.WrittenAttempts);
            Metric("Failed attempts", delivery.FailedAttempts);
            Metric("Dropped attempts", delivery.DroppedAttempts);
            Metric("Invalid events", delivery.InvalidEvents);
            Metric("Pending rate-limit attempts", delivery.PendingRateLimited);
            html.Append("</div>");
            if (delivery.FailedAttempts > 0 || delivery.DroppedAttempts > 0 || delivery.InvalidEvents > 0)
                html.Append("<p class=\"message warning\"><strong>Reporting issues observed.</strong> Investigate application logs and database connectivity.</p>");
            else html.Append("<p class=\"message\">No delivery failures, drops or invalid events recorded by this worker.</p>");
            html.Append("<p class=\"muted\">Counters are observations, not unique saved rows. Pending counts do not include every queued write. Totals reset on restart.</p>");
        }
        else if (snapshot.Connection == ReportingConnectionHealth.LocalMemory)
        {
            html.Append("<p>Local memory only. There is no SQL delivery worker in this preview.</p><div class=\"metrics\">");
            if (snapshot.LocalEvictedDetails.HasValue) Metric("Details evicted by local limits", snapshot.LocalEvictedDetails.Value);
            if (snapshot.LocalCaptureFailures.HasValue) Metric("Capture exceptions", snapshot.LocalCaptureFailures.Value);
            html.Append("</div>");
            if (snapshot.LocalCaptureFailures.GetValueOrDefault() > 0) html.Append("<p class=\"message warning\">Capture exceptions observed.</p>");
            html.Append("<p class=\"muted\">Old detail eviction is normal under local limits. Local history resets on restart; these counts are not SQL delivery statistics.</p>");
        }
        else html.Append("<p class=\"muted\">SQL delivery counters are not available.</p>");
        html.Append("</section></div><div class=\"grid\"><section class=\"panel\"><h2>Data retention</h2><p class=\"scope\">All scopes in this deployment · SQL only</p>");
        if (snapshot.Retention is { } retention)
        {
            html.Append("<div class=\"metrics\">");
            MetricText("Detailed records", N(retention.DetailDays) + " days");
            MetricText("Analytics", N(retention.AnalyticsMonths) + " months");
            html.Append("</div><p class=\"message").Append(retention.HasBacklog ? " warning" : "").Append("\"><strong>")
                .Append(retention.HasBacklog ? "Expired data awaiting cleanup" : "No expired rows observed at the configured cutoffs")
                .Append("</strong></p>");
            if (retention.HasBacklog)
            {
                html.Append("<ul>");
                if (retention.ExpiredEvents) html.Append("<li>Registration details and associated findings</li>");
                if (retention.ExpiredHours) html.Append("<li>Hourly registration totals</li>");
                if (retention.ExpiredReasons) html.Append("<li>Hourly reason totals</li>");
                html.Append("</ul>");
            }
            html.Append("<p class=\"muted\">This page does not run cleanup or record its last execution. Check your scheduled maintenance job separately; backlog may be normal between runs.</p>");
        }
        else html.Append(snapshot.Connection == ReportingConnectionHealth.LocalMemory
            ? "<p class=\"muted\">SQL retention is not configured in local memory mode.</p>"
            : "<p class=\"warning\">Retention status unavailable. Check maintenance settings and reader access.</p>");
        html.Append("</section><section class=\"panel\"><h2>Reporting database storage</h2><p class=\"scope\">Four reporting tables across the database · SQL only</p>");
        if (snapshot.Storage is { } storage)
        {
            html.Append("<div class=\"scroll\"><table><thead><tr><th>Table</th><th>Approx. rows</th><th>Used MiB</th><th>Reserved MiB</th></tr></thead><tbody>");
            foreach (var table in storage)
                html.Append("<tr><td>").Append(E(TableLabel(table.Table))).Append("</td><td>").Append(N(table.Rows))
                    .Append("</td><td>").Append(N(table.UsedMiB)).Append("</td><td>").Append(N(table.ReservedMiB)).Append("</td></tr>");
            html.Append("</tbody><tfoot><tr><th scope=\"row\">Total</th><td>&mdash;</td><td>").Append(N(storage.Sum(t => t.UsedMiB)))
                .Append("</td><td>").Append(N(storage.Sum(t => t.ReservedMiB))).Append("</td></tr></tfoot></table></div><p class=\"muted\">Includes indexes. Values are approximate and database-wide, not per school or deployment. Deleting rows does not necessarily shrink database files.</p>");
        }
        else html.Append(snapshot.StorageRequested
            ? "<p class=\"warning\">Storage statistics unavailable. Check the approved diagnostic connection and permissions.</p>"
            : "<p class=\"muted\">Optional storage statistics are not configured. No additional database permissions are needed just to use the other sections.</p>");
        html.Append("</section></div><p class=\"muted\">Read-only diagnostics. Alerts are displayed on refresh; no automatic emails or notifications are sent.</p></main></body></html>");
        return html.ToString();

        void Metric(string label, long count) => MetricText(label, N(count));
        void MetricText(string label, string value) =>
            html.Append("<div class=\"metric\"><span>").Append(E(label)).Append("</span><strong>").Append(E(value)).Append("</strong></div>");
    }

    private static string E(string value) => HtmlEncoder.Default.Encode(value);
    private static string N(long value) => value.ToString("N0", CultureInfo.InvariantCulture);
    private static string N(decimal value) => value.ToString("N2", CultureInfo.InvariantCulture);
    private static string Time(DateTimeOffset value) => value.UtcDateTime.ToString("MMM d, yyyy HH:mm 'UTC'", CultureInfo.InvariantCulture);
    private static string OutcomeLabel(RegistrationOutcome outcome) => outcome switch
    {
        RegistrationOutcome.Allowed => "Accepted", RegistrationOutcome.Blocked => "Rejected", RegistrationOutcome.Held => "Review",
        RegistrationOutcome.SendDenied => "Email not sent", RegistrationOutcome.RateLimited => "Rate limited", _ => "Outside scope"
    };
    private static string ConnectionLabel(ReportingConnectionHealth health) => health switch
    {
        ReportingConnectionHealth.LocalMemory => "Local memory",
        ReportingConnectionHealth.Disabled => "SQL reporting disabled",
        ReportingConnectionHealth.Ready => "SQL schema and writer permissions available",
        ReportingConnectionHealth.ConnectionUnavailable => "SQL connection unavailable",
        ReportingConnectionHealth.TimedOut => "SQL check timed out",
        ReportingConnectionHealth.SchemaUnavailable => "SQL schema missing or inaccessible",
        ReportingConnectionHealth.InsufficientPermissions => "SQL writer permissions unavailable",
        _ => "Reporting connection status unknown"
    };
    private static string ConnectionNote(ReportingConnectionHealth health) => health switch
    {
        ReportingConnectionHealth.LocalMemory => "Activity is stored in memory, not persisted to SQL. It resets on restart.",
        ReportingConnectionHealth.Disabled => "This process is not writing registration events to SQL. Existing SQL history may still be readable.",
        ReportingConnectionHealth.Ready => "A read-only schema and permission check passed. It does not prove successful writes or scheduled cleanup.",
        _ => "Check reporting configuration and application logs. Registration enforcement is separate from reporting."
    };
    private static string TableLabel(string table) => table switch
    {
        "SpamShieldRegistrationEvent" => "Registration events",
        "SpamShieldRegistrationFinding" => "Detection findings",
        "SpamShieldRegistrationHourly" => "Hourly totals",
        "SpamShieldRegistrationReasonHourly" => "Hourly reason totals",
        _ => table
    };
}
