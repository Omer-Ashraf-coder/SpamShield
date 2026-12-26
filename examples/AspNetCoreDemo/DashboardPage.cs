using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using SpamShield.Events;

namespace SpamShield.Dashboard;

// Read-only reference UI. The HTTP route accepts filters, never a deployment or tenant identifier.
public static class DashboardPage
{
    public static RouteHandlerBuilder MapProtectedDashboard(this IEndpointRouteBuilder endpoints,
        string path, string authorizationPolicy)
    {
        RequirePolicy(authorizationPolicy);
        return endpoints.MapGet(path, RenderResponse).RequireAuthorization(authorizationPolicy);
    }

    // The host constructs this reader with server-owned scope and deployment and
    // separate read-only credentials. The caller cannot choose a different scope.
    public static RouteHandlerBuilder MapProtectedReportingDashboard(this IEndpointRouteBuilder endpoints,
        string path, string authorizationPolicy, IRegistrationReportReader reader)
    {
        RequirePolicy(authorizationPolicy);
        ArgumentNullException.ThrowIfNull(reader);
        return endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http => RenderReportResponse(http, reader)))
            .RequireAuthorization(authorizationPolicy);
    }

    private static void RequirePolicy(string policy)
    {
        if (string.IsNullOrWhiteSpace(policy))
            throw new ArgumentException("An explicit staff authorization policy is required.", nameof(policy));
    }

    public static Task<IResult> RenderResponse(HttpContext http, RegistrationAudit audit) => RenderReportResponse(http, audit);

    private static async Task<IResult> RenderReportResponse(HttpContext http, IRegistrationReportReader reader)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
        http.Response.Headers["X-Frame-Options"] = "DENY";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        RegistrationReportQuery query;
        try { query = ParseQuery(http.Request.Query, DateTimeOffset.UtcNow); }
        catch (ArgumentException)
        { return Results.Text("Invalid dashboard filters. Use whole UTC hours within seven days, valid reasons and risk scores, and masked contact search only.", statusCode: 400); }
        try
        {
            var result = await reader.ReadAsync(query, http.RequestAborted);
            return Results.Content(Render(result, query, Theme(http.Request.Query["theme"].ToString())), "text/html; charset=utf-8");
        }
        catch (OperationCanceledException) when (http.RequestAborted.IsCancellationRequested) { throw; }
        catch (ArgumentException)
        { return Results.Text("Dashboard filter is unavailable for this data source.", statusCode: 400); }
        catch (Exception)
        {
            // No provider errors, credentials or contacts in the response. A failed read is
            // not a zero-attempt report and never falls back to a different scope.
            return Results.Text("Registration reporting is temporarily unavailable. Please retry or contact your administrator.", statusCode: 503);
        }
    }

    private const string DateFormat = "yyyy-MM-ddTHH:mm";
    private static RegistrationReportQuery ParseQuery(IQueryCollection values, DateTimeOffset now)
    {
        string? Value(string name)
        {
            if (!values.TryGetValue(name, out var v)) return null;
            if (v.Count != 1) throw new ArgumentException("Duplicate filter.");
            return string.IsNullOrEmpty(v[0]) ? null : v[0];
        }
        int? IntValue(string name)
        {
            var raw = Value(name);
            if (raw == null) return null;
            if (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out int number))
                throw new ArgumentException("Invalid number.");
            return number;
        }
        DateTimeOffset? DateValue(string name)
        {
            var raw = Value(name);
            if (raw == null) return null;
            if (!DateTimeOffset.TryParseExact(raw, DateFormat, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var value))
                throw new ArgumentException("Invalid UTC time.");
            return value;
        }

        var end = RegistrationReportQuery.Hour(now).AddHours(1);
        var from = DateValue("from"); var until = DateValue("until");
        if (from.HasValue != until.HasValue) throw new ArgumentException("Both range bounds are required.");
        var outcome = Value("outcome") switch
        {
            null or "All" => (RegistrationOutcome?)null,
            "Admitted" or "Allowed" => RegistrationOutcome.Allowed,
            "Rejected" or "Blocked" => RegistrationOutcome.Blocked,
            "ReviewHeld" or "Held" => RegistrationOutcome.Held,
            "SendDenied" => RegistrationOutcome.SendDenied,
            "RateLimited" => RegistrationOutcome.RateLimited,
            "OutOfScope" or "OutsideScope" => RegistrationOutcome.OutsideScope,
            _ => throw new ArgumentException("Invalid outcome.")
        };
        return new RegistrationReportQuery(from ?? end.AddHours(-24), until ?? end, outcome,
            values["reason"].Select(s => s ?? ""), IntValue("minRisk"), IntValue("maxRisk"),
            Value("emailDomain"), Value("phoneLastFour"), IntValue("offset") ?? 0);
    }

    private static string E(string value) => HtmlEncoder.Default.Encode(value);
    private static string Number(long value) => value.ToString("N0", CultureInfo.InvariantCulture);
    private static string DateValue(DateTimeOffset time) => time.UtcDateTime.ToString(DateFormat, CultureInfo.InvariantCulture);
    private static string Theme(string theme) => theme is "dark" or "light" ? theme : "auto";
    private static string Label(RegistrationOutcome value) => value switch
    {
        RegistrationOutcome.Allowed => "Accepted",
        RegistrationOutcome.Blocked => "Rejected",
        RegistrationOutcome.Held => "Review",
        RegistrationOutcome.SendDenied => "Email not sent",
        RegistrationOutcome.RateLimited => "Rate limited",
        RegistrationOutcome.OutsideScope => "Outside scope",
        _ => "Unknown"
    };
    private static string StatusClass(RegistrationOutcome value) => value switch
    {
        RegistrationOutcome.Allowed => "good",
        RegistrationOutcome.Blocked => "bad",
        RegistrationOutcome.Held => "review",
        RegistrationOutcome.SendDenied => "warn",
        RegistrationOutcome.RateLimited => "limited",
        _ => "neutral"
    };

    private static string FriendlyReason(string code) => code switch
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
    };

    // Compatibility for existing in-memory consumers; the reference route uses ReadAsync.
    public static string Render(AuditSnapshot snapshot, AuditOutcome? selected = null)
    {
        var end = RegistrationReportQuery.Hour(DateTimeOffset.UtcNow).AddHours(1);
        var query = new RegistrationReportQuery(end.AddHours(-24), end,
            selected.HasValue ? RegistrationAudit.ReportOutcome(selected.Value) : null);
        return Render(RegistrationAudit.QuerySnapshot(snapshot, query), query);
    }

    public static string Render(RegistrationReportPage report, RegistrationReportQuery query, string theme = "auto")
    {
        theme = Theme(theme);
        var html = new StringBuilder();
        var hourly = report.Hours.GroupBy(h => h.Hour).ToDictionary(g => g.Key, g => g.ToArray());
        var totals = Enum.GetValues<RegistrationOutcome>().ToDictionary(o => o,
            o => Sum(report.Hours.Where(h => h.Outcome == o).Select(h => h.Attempts)));
        var buckets = Enumerable.Range(0, (int)(query.Until - query.From).TotalHours).Select(i => query.From.AddHours(i)).ToArray();
        long peak = Math.Max(1, buckets.Max(hour => hourly.TryGetValue(hour, out var values) ? Sum(values.Select(h => h.Attempts)) : 0));
        html.Append("<!doctype html><html lang=\"en\" data-theme=\"").Append(theme).Append(@"""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1"">
<title>SpamShield | Registration activity</title>
<style>
:root{color-scheme:light;--bg:#f4f6f9;--panel:#fff;--soft:#edf2f7;--line:#dfe5ed;--text:#26354a;--muted:#627189;--blue:#235d9c;--accent:#23578c;--green:#198052;--red:#ac2831;--amber:#936112;--purple:#6955a4;--teal:#14798b;--shadow:#26354a09;--goodbg:#e5f5eb;--badbg:#fde9e9;--reviewbg:#fff2d8;--limitedbg:#e5eefb}
html[data-theme=dark]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--soft:#263344;--line:#37465c;--text:#e7eef9;--muted:#a4b4ca;--blue:#90bbef;--accent:#1b3a5c;--green:#75d5a0;--red:#ff9298;--amber:#f3c777;--purple:#b8a5ff;--teal:#78cdd6;--shadow:#0003;--goodbg:#193c32;--badbg:#482931;--reviewbg:#43361d;--limitedbg:#293b5c}
@media(prefers-color-scheme:dark){html[data-theme=auto]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--soft:#263344;--line:#37465c;--text:#e7eef9;--muted:#a4b4ca;--blue:#90bbef;--accent:#1b3a5c;--green:#75d5a0;--red:#ff9298;--amber:#f3c777;--purple:#b8a5ff;--teal:#78cdd6;--shadow:#0003;--goodbg:#193c32;--badbg:#482931;--reviewbg:#43361d;--limitedbg:#293b5c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Arial,Helvetica,sans-serif}h1,h2,p{margin:0}h1{font-size:25px;letter-spacing:-.5px}h2{font-size:17px}a{color:var(--blue);text-decoration:none}a:focus-visible,button:focus-visible,input:focus-visible,summary:focus-visible,select:focus-visible{outline:3px solid var(--blue);outline-offset:2px}
.top{min-height:60px;background:var(--accent);color:#fff;display:flex;align-items:center;justify-content:space-between;padding:0 max(24px,calc((100% - 1500px)/2));gap:12px}.brand{font-weight:700;font-size:20px;display:flex;align-items:center;gap:10px}.brand-icon{border:1px solid #b1c9e4;border-radius:7px;padding:1px 8px;background:#ffffff14}.theme{display:flex;gap:4px;flex-wrap:wrap}.theme a{color:#fff;padding:5px 8px;border-radius:5px}.theme .active{background:#ffffff30;font-weight:bold}
main{max-width:1500px;margin:auto;padding:25px 24px 45px}.heading{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:17px}.muted,.period,.foot,.empty{color:var(--muted)}.actions{display:flex;gap:8px;align-items:center}
.metrics{display:grid;grid-template-columns:repeat(6,minmax(110px,1fr));gap:12px;margin:0 0 16px}.metric{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 15px;border-left:3px solid var(--blue);box-shadow:0 1px 2px var(--shadow)}.metric.good{border-left-color:var(--green)}.metric.bad{border-left-color:var(--red)}.metric.review,.metric.warn{border-left-color:var(--amber)}.metric.limited{border-left-color:var(--purple)}.metric span{display:block;color:var(--muted);font-size:12px}.metric strong{display:block;font-size:27px;font-weight:600;font-variant-numeric:tabular-nums}
.panel{border:1px solid var(--line);border-radius:9px;background:var(--panel);box-shadow:0 2px 5px var(--shadow);margin-bottom:16px}.panel-head{padding:16px 18px 0}.filters{padding:14px 18px;display:flex;flex-wrap:wrap;gap:10px;align-items:end}.field{display:flex;flex-direction:column;gap:4px;font-size:12px;font-weight:600;min-width:100px}.field small{font-weight:400;color:var(--muted)}
input,select,button,.button,.reason-menu summary{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:8px 11px;min-height:36px}.field input[type=number]{width:90px}.field input[type=text]{width:170px}button,.button{cursor:pointer;white-space:nowrap;font-weight:600;display:inline-block}.primary{background:var(--accent);border-color:var(--accent);color:white}.button:hover,button:hover{filter:brightness(.95)}.reason-menu{position:relative}.reason-menu summary{cursor:pointer;list-style:none;min-width:160px;display:flex;justify-content:space-between;align-items:center;gap:8px}.reason-menu summary::after{content:""▾"";color:var(--muted)}.reason-options{position:absolute;top:100%;left:0;z-index:3;background:var(--panel);border:1px solid var(--line);border-radius:8px;box-shadow:0 8px 24px #0002;width:min(315px,80vw);max-height:270px;overflow:auto;padding:8px}.reason-options label{display:flex;align-items:center;gap:7px;padding:5px;font-weight:400}.reason-options input{min-height:0;accent-color:var(--blue)}
.tabs{display:flex;gap:3px;flex-wrap:wrap;padding:0 18px;border-bottom:1px solid var(--line)}.tabs a{padding:11px 12px;border-bottom:3px solid transparent;color:var(--muted);font-weight:600;white-space:nowrap}.tabs a.active{border-color:var(--blue);color:var(--blue)}
.chart-head{display:flex;justify-content:space-between;align-items:start;gap:10px;padding:15px 18px 0}.chart-legend{display:flex;gap:11px;flex-wrap:wrap;font-size:12px;color:var(--muted)}.chart-legend span:before{content:"""";display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:5px;background:var(--bar)}.good{--bar:var(--green)}.bad{--bar:var(--red)}.review{--bar:var(--amber)}.warn{--bar:var(--teal)}.limited{--bar:var(--purple)}.neutral{--bar:var(--muted)}
.chart-scroll{overflow-x:auto;padding:12px 18px 10px}.plot{display:flex;gap:3px;align-items:stretch;min-width:100%;height:164px;background:repeating-linear-gradient(to top,transparent 0,transparent 34px,var(--line) 34px,var(--line) 35px);border-bottom:1px solid var(--line)}.hour{flex:1 0 10px;min-width:10px;display:flex;flex-direction:column;justify-content:end;position:relative;padding:0 1px 22px}.bar-stack{display:flex;flex-direction:column-reverse;justify-content:flex-start}.seg{background:var(--bar);min-height:0;width:100%}.tick{position:absolute;bottom:0;left:0;font-size:10px;color:var(--muted);white-space:nowrap}.chart-data{padding:0 18px 12px;color:var(--muted);font-size:12px}.chart-data summary{cursor:pointer}.chart-data ul{columns:3;padding-left:20px}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left;min-width:1080px}th,td{padding:11px 13px;border-top:1px solid var(--line);vertical-align:top}th{background:var(--soft);color:var(--muted);font-size:12px;white-space:nowrap}td{overflow-wrap:anywhere;max-width:280px}td.time{white-space:nowrap;color:var(--muted);font-variant-numeric:tabular-nums}.contact{min-width:185px}.numbers{min-width:110px}.tag{display:inline-block;border-radius:5px;padding:3px 8px;background:var(--soft);color:var(--text);font-size:12px;font-weight:600;white-space:nowrap}.tag.good{background:var(--goodbg);color:var(--green)}.tag.bad{background:var(--badbg);color:var(--red)}.tag.review,.tag.warn{background:var(--reviewbg);color:var(--amber)}.tag.limited{background:var(--limitedbg);color:var(--purple)}.risk{font-size:15px;font-weight:bold;font-variant-numeric:tabular-nums}.reason-list{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:5px}.reason-chip{font-size:11px;white-space:normal;background:var(--soft);border:1px solid var(--line);border-radius:4px;padding:2px 6px}.entry-detail summary{cursor:pointer;color:var(--blue);font-size:12px}.entry-detail dl{margin:6px 0;font-size:12px}.entry-detail dt{font-weight:600}.entry-detail dd{margin:0 0 3px}.entry-detail ul{padding-left:15px;margin:6px 0;font-size:12px}.foot{padding:12px 18px;font-size:12px;border-top:1px solid var(--line);display:flex;gap:12px;align-items:center;justify-content:space-between}.pager{display:flex;gap:7px;align-items:center}.empty{text-align:center;padding:30px}.context-note{padding:10px 18px;font-size:12px;color:var(--muted)}
@media(max-width:1050px){.metrics{grid-template-columns:repeat(3,minmax(100px,1fr))}.chart-head{flex-direction:column}}@media(max-width:600px){main{padding:16px 12px}.top{padding:10px 12px}.metrics{grid-template-columns:repeat(2,minmax(100px,1fr))}.heading,.foot{flex-wrap:wrap}.chart-data ul{columns:1}.theme{font-size:12px}.filters{padding:12px}.field input[type=datetime-local]{max-width:100%}}
</style></head><body><header class=""top""><div class=""brand""><span class=""brand-icon"" aria-hidden=""true"">S</span>SpamShield</div><nav class=""theme"" aria-label=""Color theme"">");
        foreach (var mode in new[] { "auto", "light", "dark" })
            html.Append("<a href=\"").Append(Link(query.Outcome, query.Offset, mode)).Append("\"")
                .Append(mode == theme ? " class=\"active\" aria-current=\"true\"" : "")
                .Append(">").Append(char.ToUpperInvariant(mode[0])).Append(mode.Substring(1)).Append("</a>");
        html.Append("</nav></header><main><div class=\"heading\"><div><h1>Registration activity</h1><p class=\"period\">")
            .Append(E(report.Source)).Append(" · UTC · ").Append(E(query.From.ToString("MMM dd, HH:mm", CultureInfo.InvariantCulture)))
            .Append(" to ").Append(E(query.Until.ToString("MMM dd, HH:mm", CultureInfo.InvariantCulture)))
            .Append("</p></div><a class=\"button\" href=\"").Append(Link(query.Outcome, query.Offset, theme)).Append("\">Refresh</a></div>");
        html.Append("<section class=\"metrics\" aria-label=\"Selected period totals\">");
        Metric("All attempts", Sum(totals.Values), "neutral");
        foreach (var o in new[] { RegistrationOutcome.Allowed, RegistrationOutcome.Blocked, RegistrationOutcome.Held, RegistrationOutcome.SendDenied, RegistrationOutcome.RateLimited })
            Metric(Label(o), totals[o], StatusClass(o));
        html.Append("</section><section class=\"panel\"><div class=\"chart-head\"><div><h2>Hourly activity</h2><p class=\"muted\">All outcomes in selected UTC range · peak ")
            .Append(Number(peak == 1 && Sum(totals.Values) == 0 ? 0 : peak)).Append(" attempts/hour</p></div><div class=\"chart-legend\">");
        foreach (var o in Enum.GetValues<RegistrationOutcome>())
            html.Append("<span class=\"").Append(StatusClass(o)).Append("\">").Append(Label(o)).Append("</span>");
        html.Append("</div></div><div class=\"chart-scroll\"><div class=\"plot\" aria-hidden=\"true\">");
        foreach (var hour in buckets)
        {
            var values = hourly.TryGetValue(hour, out var found) ? found : Array.Empty<RegistrationReportHour>();
            long total = Sum(values.Select(h => h.Attempts));
            html.Append("<div class=\"hour\" title=\"").Append(E(hour.ToString("MMM dd HH:mm", CultureInfo.InvariantCulture) + " UTC: " + Number(total) + " attempts"))
                .Append("\"><div class=\"bar-stack\" style=\"height:").Append(Percent(total, peak)).Append("%\">");
            foreach (var o in Enum.GetValues<RegistrationOutcome>())
            {
                long n = Sum(values.Where(h => h.Outcome == o).Select(h => h.Attempts));
                if (n > 0) html.Append("<span class=\"seg ").Append(StatusClass(o)).Append("\" style=\"height:")
                    .Append(Percent(n, total)).Append("%\" title=\"").Append(E(Label(o) + ": " + Number(n))).Append("\"></span>");
            }
            html.Append("</div>");
            if (hour.Hour % 6 == 0 || hour == buckets[0])
                html.Append("<span class=\"tick\">").Append(E(hour.ToString(hour.Hour == 0 ? "MMM dd" : "HH:mm", CultureInfo.InvariantCulture))).Append("</span>");
            html.Append("</div>");
        }
        html.Append("</div></div><details class=\"chart-data\"><summary>Hourly counts</summary><ul>");
        foreach (var hour in buckets)
        {
            var values = hourly.TryGetValue(hour, out var found) ? found : Array.Empty<RegistrationReportHour>();
            html.Append("<li>").Append(E(hour.ToString("MMM dd HH:mm", CultureInfo.InvariantCulture))).Append(": ")
                .Append(Number(Sum(values.Select(h => h.Attempts)))).Append(" total");
            foreach (var value in values.Where(h => h.Attempts > 0))
                html.Append(" · ").Append(Label(value.Outcome)).Append(" ").Append(Number(value.Attempts));
            html.Append("</li>");
        }
        html.Append("</ul></details></section><section class=\"panel\"><div class=\"panel-head\"><h2>Registration history</h2></div><nav class=\"tabs\" aria-label=\"Outcome filter\">");
        Tab(null, "All");
        foreach (var o in Enum.GetValues<RegistrationOutcome>()) Tab(o, Label(o));
        html.Append("</nav><form class=\"filters\" method=\"get\">");
        Hidden("theme", theme);
        if (query.Outcome.HasValue) Hidden("outcome", query.Outcome.Value.ToString());
        Input("From (UTC)", "from", "datetime-local", DateValue(query.From), " step=\"3600\" required");
        Input("Until (UTC)", "until", "datetime-local", DateValue(query.Until), " step=\"3600\" required");
        html.Append("<div class=\"field\"><span id=\"reason-label\">Reason (match any)</span><details class=\"reason-menu\"><summary aria-labelledby=\"reason-label\">")
            .Append(query.Reasons.Count == 0 ? "All reasons" : Number(query.Reasons.Count) + " selected")
            .Append("</summary><div class=\"reason-options\">");
        var choices = report.AvailableReasons.Concat(query.Reasons).Distinct(StringComparer.Ordinal).OrderBy(FriendlyReason).ToArray();
        if (choices.Length == 0) html.Append("<p class=\"muted\">No recorded reasons in this range.</p>");
        foreach (string code in choices)
            html.Append("<label><input type=\"checkbox\" name=\"reason\" value=\"").Append(E(code)).Append("\"")
                .Append(query.Reasons.Contains(code, StringComparer.Ordinal) ? " checked" : "").Append("> ")
                .Append(E(FriendlyReason(code))).Append("</label>");
        html.Append("</div></details></div>");
        Input("Min risk", "minRisk", "number", query.MinimumRisk?.ToString(CultureInfo.InvariantCulture) ?? "", " min=\"0\" max=\"100\" placeholder=\"0\"");
        Input("Max risk", "maxRisk", "number", query.MaximumRisk?.ToString(CultureInfo.InvariantCulture) ?? "", " min=\"0\" max=\"100\" placeholder=\"100\"");
        if (report.CanSearchContacts)
        {
            Input("Email domain", "emailDomain", "text", query.EmailDomain ?? "", " maxlength=\"253\" pattern=\"[A-Za-z0-9.\\-]+\" placeholder=\"example.org\"");
            Input("Phone or cell (last 4)", "phoneLastFour", "text", query.PhoneLastFour ?? "", " maxlength=\"4\" pattern=\"[0-9]{4}\" inputmode=\"numeric\" placeholder=\"1234\"");
        }
        html.Append("<button type=\"submit\" class=\"primary\">Apply filters</button><a class=\"button\" href=\"?theme=").Append(theme).Append("\">Reset</a></form>");
        html.Append("<p class=\"context-note\">Accepted means registration or verification was admitted, not necessarily completed. Hourly totals include all outcomes and ignore detail-only filters. Rate-limited attempts are included in totals, not individual history.</p>");
        html.Append("<div class=\"scroll\"><table><thead><tr><th>Date / time (UTC)</th><th>Email</th><th>Phone</th><th>Cell</th><th>Actual outcome</th><th>Recommendation</th><th>Risk</th><th>Reasons / details</th></tr></thead><tbody>");
        if (report.Rows.Count == 0)
            html.Append("<tr><td class=\"empty\" colspan=\"8\">").Append(query.Outcome == RegistrationOutcome.RateLimited ?
                "Rate-limited attempts are displayed in the hourly totals." : "No matching retained registration details.").Append("</td></tr>");
        foreach (var row in report.Rows)
        {
            html.Append("<tr><td class=\"time\">").Append(E(row.Time.UtcDateTime.ToString("MMM dd, HH:mm:ss", CultureInfo.InvariantCulture)))
                .Append("</td><td class=\"contact\">").Append(E(row.Email ?? (report.CanSearchContacts ? "Not stored" : "Hidden")))
                .Append("</td><td class=\"numbers\">").Append(E(row.Phone ?? (report.CanSearchContacts ? "Not stored" : "Hidden")))
                .Append("</td><td class=\"numbers\">").Append(E(row.Cell ?? (report.CanSearchContacts ? "Not stored" : "Hidden")))
                .Append("</td><td><span class=\"tag ").Append(StatusClass(row.Outcome)).Append("\">").Append(Label(row.Outcome))
                .Append("</span></td><td>").Append(E(row.Recommendation ?? "Not evaluated"))
                .Append("</td><td class=\"risk\">").Append(row.RiskScore?.ToString(CultureInfo.InvariantCulture) ?? "—")
                .Append("</td><td><div class=\"reason-list\">");
            if (row.Findings.Count == 0) html.Append("<span class=\"muted\">No findings recorded</span>");
            foreach (var finding in row.Findings.Take(2))
                html.Append("<span class=\"reason-chip\">").Append(E(FriendlyReason(finding.Code))).Append("</span>");
            if (row.Findings.Count > 2) html.Append("<span class=\"reason-chip\">+").Append(Number(row.Findings.Count - 2)).Append("</span>");
            html.Append("</div><details class=\"entry-detail\"><summary>Details</summary><dl>");
            Detail("Mode", row.Mode ?? "Not recorded"); Detail("Detector decision", row.DetectorDecision ?? "Not evaluated");
            Detail("Verification admission", row.VerificationAdmission); Detail("Completion", row.Completion);
            if (row.BudgetDimension != null) Detail("Budget dimension", row.BudgetDimension);
            Detail("Policy version", Number(row.PolicyVersion));
            Detail("Attempt ID", row.AttemptId.ToString());
            html.Append("</dl><ul>");
            foreach (var finding in row.Findings)
            {
                html.Append("<li>").Append(E(FriendlyReason(finding.Code))).Append(" (").Append(E(finding.Code)).Append(")");
                if (finding.Score.HasValue) html.Append(" · +").Append(Number(finding.Score.Value));
                if (finding.HardReject == true) html.Append(" · Hard finding");
                html.Append("</li>");
            }
            html.Append("</ul></details></td></tr>");
        }
        html.Append("</tbody></table></div><div class=\"foot\"><span>Showing ")
            .Append(Number(report.Rows.Count == 0 ? 0 : query.Offset + 1)).Append("–").Append(Number(report.Rows.Count == 0 ? 0 : query.Offset + report.Rows.Count))
            .Append(" retained records");
        if (report.EvictedDetails is > 0) html.Append(" · ").Append(Number(report.EvictedDetails.Value)).Append(" older details removed");
        html.Append("</span><div class=\"pager\">");
        if (query.Offset > 0) html.Append("<a class=\"button\" href=\"").Append(Link(query.Outcome, Math.Max(0, query.Offset - query.PageSize), theme)).Append("\">Previous</a>");
        if (report.HasMore) html.Append("<a class=\"button\" href=\"").Append(Link(query.Outcome, query.Offset + query.PageSize, theme)).Append("\">Next</a>");
        html.Append("</div></div><p class=\"context-note\">")
            .Append(report.EvictedDetails.HasValue ? "Local activity resets on restart. Hourly counts retain seven days; individual history may be shorter." :
                "SQL totals reflect committed reporting only. Older receipts may have expired while hourly totals remain. Reads are current, not a frozen snapshot.")
            .Append("</p></section></main></body></html>");
        return html.ToString();

        void Detail(string name, string value) => html.Append("<dt>").Append(E(name)).Append("</dt><dd>").Append(E(value)).Append("</dd>");
        void Metric(string name, long count, string style) => html.Append("<div class=\"metric ").Append(style).Append("\"><span>")
            .Append(E(name)).Append("</span><strong>").Append(Number(count)).Append("</strong></div>");
        void Hidden(string name, string value) => html.Append("<input type=\"hidden\" name=\"").Append(name).Append("\" value=\"").Append(E(value)).Append("\">");
        void Input(string label, string name, string type, string value, string attrs) => html.Append("<label class=\"field\">").Append(E(label))
            .Append("<input name=\"").Append(name).Append("\" type=\"").Append(type).Append("\" value=\"").Append(E(value)).Append("\"").Append(attrs).Append("></label>");
        void Tab(RegistrationOutcome? value, string label) => html.Append("<a href=\"").Append(Link(value, 0, theme)).Append("\"")
            .Append(value == query.Outcome ? " class=\"active\" aria-current=\"page\"" : "").Append(">").Append(label).Append("</a>");

        string Link(RegistrationOutcome? outcome, int offset, string selectedTheme)
        {
            var pairs = new List<KeyValuePair<string, string>>();
            void Add(string name, string? value) { if (!string.IsNullOrEmpty(value)) pairs.Add(new(name, value)); }
            Add("theme", selectedTheme); Add("outcome", outcome?.ToString());
            Add("from", DateValue(query.From)); Add("until", DateValue(query.Until));
            foreach (var reason in query.Reasons) Add("reason", reason);
            Add("minRisk", query.MinimumRisk?.ToString(CultureInfo.InvariantCulture)); Add("maxRisk", query.MaximumRisk?.ToString(CultureInfo.InvariantCulture));
            Add("emailDomain", query.EmailDomain); Add("phoneLastFour", query.PhoneLastFour);
            if (offset > 0) Add("offset", offset.ToString(CultureInfo.InvariantCulture));
            return E("?" + string.Join("&", pairs.Select(pair => Uri.EscapeDataString(pair.Key) + "=" + Uri.EscapeDataString(pair.Value))));
        }
    }

    private static long Sum(IEnumerable<long> values)
    {
        long sum = 0;
        foreach (long value in values)
            if (value > 0) sum = value > long.MaxValue - sum ? long.MaxValue : sum + value;
        return sum;
    }

    private static string Percent(long count, long total) =>
        (total <= 0 ? 0m : Math.Min(100m, (decimal)count * 100m / total)).ToString("0.##", CultureInfo.InvariantCulture);
}
