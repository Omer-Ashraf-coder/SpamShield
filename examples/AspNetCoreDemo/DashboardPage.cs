using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;

namespace SpamShield.Dashboard;

// Reference UI; integrate with the host's staff access policy, not a public registration route.
public static class DashboardPage
{
    public static RouteHandlerBuilder MapProtectedDashboard(this IEndpointRouteBuilder endpoints,
        string path, string authorizationPolicy)
    {
        if (string.IsNullOrWhiteSpace(authorizationPolicy))
            throw new ArgumentException("An explicit staff authorization policy is required.", nameof(authorizationPolicy));
        return endpoints.MapGet(path, RenderResponse).RequireAuthorization(authorizationPolicy);
    }

    public static IResult RenderResponse(HttpContext http, RegistrationAudit audit)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
        http.Response.Headers["X-Frame-Options"] = "DENY";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        string filter = http.Request.Query["outcome"].ToString();
        AuditOutcome? selected = Enum.TryParse<AuditOutcome>(filter, false, out var value)
            && Enum.IsDefined(value) && value.ToString() == filter ? value : null;
        return Results.Content(Render(audit.Snapshot(), selected), "text/html; charset=utf-8");
    }

    private static string E(string value) => HtmlEncoder.Default.Encode(value);
    private static string Number(long value) => value.ToString("N0", CultureInfo.InvariantCulture);
    private static string Label(AuditOutcome value) => value switch
    {
        AuditOutcome.Admitted => "Allowed",
        AuditOutcome.Rejected => "Rejected",
        AuditOutcome.ReviewHeld => "Needs review",
        AuditOutcome.SendDenied => "Email not sent",
        AuditOutcome.RateLimited => "Rate limited",
        AuditOutcome.OutOfScope => "Outside demo",
        _ => "Unknown"
    };

    private static string FriendlyReason(string reason) => string.Join("; ", reason.Split(", ",
        StringSplitOptions.RemoveEmptyEntries).Select(code => code switch
    {
        "DisposableEmailDomain" => "Disposable email address",
        "RequiredEmailMissing" => "Email address required",
        "InvalidEmailFormat" => "Invalid email address",
        "UnusualEmailSyntax" => "Unusual email format",
        "RelatedWatchedDomain" => "Suspicious email domain",
        "RecentlyRegisteredDomain" => "Recently registered email domain",
        "RequiredPhoneMissing" => "Phone number required",
        "InvalidPhoneFormat" => "Invalid phone number",
        "NonPersonalNanpNumber" => "Reserved phone number",
        "UncertainPhoneFormat" => "Uncertain phone number format",
        "Nanp555Exchange" => "North American 555 exchange",
        "PossibleNanp555Exchange" => "Possible North American 555 exchange",
        "UnrecognizedNationalFormat" => "Unrecognized national phone format",
        "ImplausibleNumberPattern" => "Implausible phone number pattern",
        "RegistrationVelocity" => "Unusual signup activity",
        "WatchedIpAddress" => "Source flagged for review",
        "HistoryCapacityReached" => "Activity history unavailable",
        "MissingTrustedIp" or "MissingTrustedSource" => "Trusted request source unavailable",
        "DomainExplicitlyRejectsMail" => "Email domain does not accept mail",
        "DomainNotFound" => "Email domain not found",
        "DomainHasNoMailRoute" => "Email domain has no known mail route",
        "DomainIntelligenceUnavailable" => "Email domain check unavailable",
        "RateLimited" => "Too many attempts",
        "RecipientSuppressed" => "Previous delivery failed",
        "SourceCoolingDown" => "Too many failed delivery attempts",
        "StoreUnavailable" => "Verification temporarily unavailable",
        "InvalidRequest" => "Invalid verification request",
        "OutOfScope" => "Outside the synthetic demo",
        _ => Regex.Replace(code, "(?<!^)([A-Z])", " $1")
    }));

    public static string Render(AuditSnapshot snapshot, AuditOutcome? selected = null)
    {
        var html = new StringBuilder();
        html.Append(@"<!doctype html><html lang=""en""><head><meta charset=""utf-8"">
<meta name=""viewport"" content=""width=device-width,initial-scale=1""><title>SpamShield | Registration activity</title>
<style>
:root{color-scheme:light;--bg:#f4f6f9;--panel:#fff;--line:#e0e5ec;--text:#26354a;--muted:#66758a;--blue:#235d9c;--green:#198052;--red:#ac2831;--amber:#936112}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Arial,Helvetica,sans-serif}
.top{height:60px;background:#23578c;color:#fff;display:flex;align-items:center;justify-content:space-between;padding:0 max(24px,calc((100% - 1500px)/2));box-shadow:0 2px 5px #1c324b26}
.brand{display:flex;align-items:center;gap:10px;font-size:19px;font-weight:700;letter-spacing:-.3px}.brand-icon{border:1px solid #b1c9e4;border-radius:7px;padding:1px 8px;background:#ffffff14}
main{max-width:1500px;margin:auto;padding:25px 24px 45px}
.heading{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:17px}
h1,h2,p{margin:0}h1{font-size:24px;font-weight:600;letter-spacing:-.3px}h2{font-size:17px;font-weight:600}.period,.empty,.foot{color:var(--muted)}
a{color:var(--blue);text-decoration:none}a:focus-visible{outline:3px solid #578ec9;outline-offset:2px}
.refresh{background:#fff;border:1px solid #b8c7d8;border-radius:5px;padding:8px 15px;font-size:13px;font-weight:600;white-space:nowrap}
.metrics{display:grid;grid-template-columns:repeat(5,minmax(125px,1fr));gap:13px;margin:0 0 22px}
.metric{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:13px 16px;border-left:3px solid #7094bd;box-shadow:0 1px 2px #26354a08}
.metric.good{border-left-color:var(--green)}.metric.bad{border-left-color:var(--red)}.metric.warn{border-left-color:#bb862d}
.metric span{color:var(--muted);font-size:13px;display:block}.metric strong{display:block;color:var(--text);font-size:27px;line-height:1.35;font-variant-numeric:tabular-nums;font-weight:600}
.panel{border:1px solid var(--line);border-radius:6px;background:var(--panel);overflow:hidden;box-shadow:0 2px 5px #26354a09}
.panel-head{padding:16px 18px 0}.filter{display:flex;gap:3px;flex-wrap:wrap;margin-top:11px}.filter a{display:inline-block;padding:9px 13px;border-bottom:3px solid transparent;color:var(--muted);font-weight:600;font-size:13px}.filter a:hover{background:#f3f7fb}.filter .active{border-color:var(--blue);color:var(--blue)}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left;min-width:1020px}th,td{padding:11px 14px;border-top:1px solid var(--line);vertical-align:middle}th{background:#edf2f7;color:#4d6279;font-size:12px;font-weight:700;white-space:nowrap}td{overflow-wrap:anywhere;max-width:285px}tr:hover td{background:#f5f9fd}td.time{white-space:nowrap;color:#526377;font-variant-numeric:tabular-nums}td.phone{min-width:115px;font-variant-numeric:tabular-nums}td.email{min-width:205px}
.tag{display:inline-block;border-radius:4px;padding:3px 8px;background:#eaf0f6;color:#395b7d;font-size:12px;font-weight:600;white-space:nowrap}.tag.bad{background:#fde9e9;color:var(--red)}.tag.warn{background:#fff2d8;color:var(--amber)}
.foot{padding:12px 18px;font-size:12px;border-top:1px solid var(--line);display:flex;gap:12px;justify-content:space-between}.empty{text-align:center;padding:24px}
@media(max-width:850px){.metrics{grid-template-columns:repeat(2,minmax(120px,1fr))}.top{padding:0 14px}main{padding:18px 12px}.foot{flex-wrap:wrap}}
</style></head><body><header class=""top""><div class=""brand""><span class=""brand-icon"" aria-hidden=""true"">S</span>SpamShield</div></header>
<main><div class=""heading""><div><h1>Registration activity</h1><p class=""period"">Totals since application started</p></div><a class=""refresh"" href=""?");
        if (selected.HasValue) html.Append("outcome=").Append(selected.Value);
        html.Append(@""">Refresh</a></div><section class=""metrics"" aria-label=""Activity totals"">");
        Metric("Allowed", AuditOutcome.Admitted, "good");
        Metric("Rejected", AuditOutcome.Rejected, "bad");
        Metric("Needs review", AuditOutcome.ReviewHeld, "warn");
        Metric("Email not sent", AuditOutcome.SendDenied, "warn");
        Metric("Rate limited", AuditOutcome.RateLimited, "warn");
        html.Append(@"</section><section class=""panel""><div class=""panel-head""><h2>Recent blocked and held attempts</h2>
<nav class=""filter"" aria-label=""Filter activity"">");
        Filter(null, "All");
        foreach (var value in Enum.GetValues<AuditOutcome>().Where(v => v != AuditOutcome.Admitted))
            Filter(value, Label(value));
        html.Append(@"</nav></div><div class=""scroll""><table><thead><tr><th>Date / time (UTC)</th><th>Email</th><th>Phone</th><th>Cell</th><th>Status</th><th>Risk</th><th>Reason</th></tr></thead><tbody>");
        // Keep the existing visible view until the dashboard redesign. Accepted attempts
        // are now stored in the underlying audit; the future All tab can render them.
        var visibleRecent = snapshot.Recent.Where(e => e.Outcome != AuditOutcome.Admitted).ToArray();
        var entries = visibleRecent.Where(e => selected is null || e.Outcome == selected.Value).ToArray();
        if (entries.Length == 0) html.Append(@"<tr><td class=""empty"" colspan=""7"">No matching attempts.</td></tr>");
        foreach (var entry in entries)
        {
            string css = entry.Outcome == AuditOutcome.Rejected ? "bad" : "warn";
            html.Append("<tr><td class=\"time\">").Append(E(entry.Time.UtcDateTime.ToString("MMM dd, HH:mm:ss", CultureInfo.InvariantCulture)))
                .Append("</td><td class=\"email\">").Append(E(entry.Email)).Append("</td><td class=\"phone\">").Append(E(entry.Phone))
                .Append("</td><td class=\"phone\">").Append(E(entry.Cell))
                .Append("</td><td><span class=\"tag ").Append(css).Append("\">").Append(E(Label(entry.Outcome))).Append("</span></td><td>")
                .Append(entry.RiskScore?.ToString(CultureInfo.InvariantCulture) ?? "—").Append("</td><td>").Append(E(FriendlyReason(entry.Reason))).Append("</td></tr>");
        }
        html.Append("</tbody></table></div><div class=\"foot\"><span>Showing ").Append(Number(entries.LongLength)).Append(" of ")
            .Append(Number(visibleRecent.Length)).Append(" recent attempts</span>");
        if (snapshot.Evicted > 0) html.Append("<span>").Append(Number(snapshot.Evicted)).Append(" older entries removed</span>");
        html.Append("</div></section></main></body></html>");
        return html.ToString();

        void Metric(string label, AuditOutcome outcome, string style)
        {
            html.Append("<div class=\"metric ").Append(style).Append("\"><span>").Append(E(label))
                .Append("</span><strong>").Append(Number(snapshot.Counts[outcome])).Append("</strong></div>");
        }

        void Filter(AuditOutcome? value, string label)
        {
            html.Append("<a href=\"?").Append(value.HasValue ? "outcome=" + value.Value : "")
                .Append("\"").Append(value == selected ? " class=\"active\" aria-current=\"page\"" : "")
                .Append(">").Append(E(label)).Append("</a>");
        }
    }
}
