using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http.Features;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using SpamShield.Events;

namespace SpamShield.Dashboard;

// Read-only reference UI. The HTTP route accepts filters, never a deployment or tenant identifier.
public static class DashboardPage
{
    // Fixed enhancements are allowed by their exact CSP hashes. The export form works without scripts.
    private static readonly string ExportDialogScript = @"(() => {
    const popup = document.getElementById('registration-export-dialog');
    const trigger = document.getElementById('registration-export-open');
    const fallback = document.getElementById('registration-export-fallback');
    if (!popup || !trigger || !fallback || typeof popup.showModal !== 'function') return;
    const form = fallback.querySelector('form');
    const count = form.elements.namedItem('exportCount');
    const update = () => {
        count.disabled = form.elements.namedItem('exportMode').value !== 'count';
        count.required = !count.disabled;
    };
    popup.append(form);
    fallback.hidden = true;
    trigger.hidden = false;
    trigger.addEventListener('click', () => {
        form.reset();
        update();
        popup.showModal();
    });
    form.addEventListener('change', update);
    form.querySelector('.export-cancel').addEventListener('click', () => popup.close());
    form.addEventListener('submit', () => popup.close());
    update();
})();".Replace("\r\n", "\n");
    private static readonly string ExportScriptHash =
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(ExportDialogScript)));

    // Keep chronological order. Scroll the chart (not the page) to its newest bucket on load.
    private static readonly string ChartScript = @"(() => {
    const chart = document.getElementById('activity-chart-scroll');
    if (chart && chart.scrollWidth > chart.clientWidth) chart.scrollLeft = chart.scrollWidth - chart.clientWidth;
})();".Replace("\r\n", "\n");
    private static readonly string ChartScriptHash =
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(ChartScript)));

    public static RouteHandlerBuilder MapProtectedDashboard(this IEndpointRouteBuilder endpoints,
        string path, string authorizationPolicy, DashboardExportOptions? exports = null, DashboardProtectionStatus? protection = null)
    {
        RequirePolicy(authorizationPolicy);
        RequireSeparateExportPolicy(authorizationPolicy, exports);
        return endpoints.MapMethods(path, new[] { "GET", "POST" }, (HttpContext http, RegistrationAudit audit) =>
            RenderReportResponse(http, audit, exports: exports, protection: protection)).RequireAuthorization(authorizationPolicy);
    }

    // The host constructs this reader with server-owned scope and deployment and
    // separate read-only credentials. The caller cannot choose a different scope.
    public static RouteHandlerBuilder MapProtectedReportingDashboard(this IEndpointRouteBuilder endpoints,
        string path, string authorizationPolicy, IRegistrationReportReader reader, string? policyPath = null,
        string? operationsPath = null, DashboardExportOptions? exports = null,
        Func<ReportingDeliveryStatus?>? deliveryStatus = null, DashboardProtectionStatus? protection = null)
    {
        RequirePolicy(authorizationPolicy);
        RequireSeparateExportPolicy(authorizationPolicy, exports);
        ArgumentNullException.ThrowIfNull(reader);
        return endpoints.MapMethods(path, new[] { "GET", "POST" }, (Func<HttpContext, Task<IResult>>)(http =>
            RenderReportResponse(http, reader, policyPath, operationsPath, exports, deliveryStatus, protection: protection)))
            .RequireAuthorization(authorizationPolicy);
    }

    private static void RequirePolicy(string policy)
    {
        if (string.IsNullOrWhiteSpace(policy))
            throw new ArgumentException("An explicit staff authorization policy is required.", nameof(policy));
    }

    private static void RequireSeparateExportPolicy(string readPolicy, DashboardExportOptions? exports)
    {
        if (exports != null && string.Equals(readPolicy, exports.AuthorizationPolicy, StringComparison.Ordinal))
            throw new ArgumentException("Export requires a separate authorization policy.", nameof(exports));
    }

    internal static Task<IResult> RenderPreview(HttpContext http, RegistrationAudit audit, DashboardExportOptions exports,
        string? policyPath = null, string? operationsPath = null, DashboardProtectionStatus? protection = null) =>
        RenderReportResponse(http, audit, policyPath, operationsPath, exports, synthetic: true, protection: protection);

    private static async Task<IResult> RenderReportResponse(HttpContext http, IRegistrationReportReader reader,
        string? policyPath = null, string? operationsPath = null, DashboardExportOptions? exports = null,
        Func<ReportingDeliveryStatus?>? deliveryStatus = null, bool synthetic = false, DashboardProtectionStatus? protection = null)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers["Content-Security-Policy"] =
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'sha256-" + ExportScriptHash + "' 'sha256-" + ChartScriptHash + "'";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
        http.Response.Headers["X-Frame-Options"] = "DENY";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        RegistrationReportQuery query;
        bool post = HttpMethods.IsPost(http.Request.Method);
        IQueryCollection values = http.Request.Query;
        if (!post && values.ContainsKey("export")) return Results.StatusCode(405);
        long? exportCount = null;
        bool streaming = reader is IRegistrationReportExportReader;
        string? actor = null;
        if (synthetic ? http.Connection.RemoteIpAddress == null || !System.Net.IPAddress.IsLoopback(http.Connection.RemoteIpAddress)
            : http.User.Identity?.IsAuthenticated != true)
            return Results.StatusCode(403);
        try
        {
            if (exports != null) actor = await exports.AuthorizedActorAsync(http, synthetic);
        }
        catch (Exception)
        {
            // A missing/misconfigured authorization policy must not authorize a download.
            actor = null;
        }
        var antiforgery = http.RequestServices.GetService<IAntiforgery>();
        if (post)
        {
            if (actor == null || antiforgery == null) return Results.StatusCode(403);
            const int maxBody = 16 * 1024;
            if (http.Request.ContentLength > maxBody ||
                !string.Equals(http.Request.ContentType?.Split(';')[0].Trim(), "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(http.Request.Headers["Sec-Fetch-Site"].ToString(), "cross-site", StringComparison.OrdinalIgnoreCase))
                return Results.StatusCode(400);
            var limit = http.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (limit != null && !limit.IsReadOnly && (limit.MaxRequestBodySize == null || limit.MaxRequestBodySize > maxBody))
                limit.MaxRequestBodySize = maxBody;
            try
            {
                await antiforgery.ValidateRequestAsync(http);
                var form = await http.Request.ReadFormAsync(http.RequestAborted);
                values = new QueryCollection(form.ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase));
            }
            catch (AntiforgeryValidationException) { return Results.StatusCode(400); }
            catch (InvalidDataException) { return Results.StatusCode(400); }
            catch (BadHttpRequestException) { return Results.StatusCode(400); }
            if (values["export"].Count != 1 || values["exportMode"].Count > 1 || values["exportCount"].Count > 1 ||
                string.IsNullOrEmpty(values["export"].ToString())) return Results.StatusCode(400);
        }
        string export = post ? values["export"].ToString() : "";
        string exportMode = values["exportMode"].ToString();
        try
        {
            if (export != "" && export != "analytics" && export != "registrations") throw new ArgumentException("Invalid export.");
            if (export == "registrations")
            {
                if (exportMode == "") exportMode = "all";
                if (exportMode is not ("all" or "page" or "count")) throw new ArgumentException("Invalid export mode.");
                if (exportMode == "count")
                {
                    if (!long.TryParse(values["exportCount"].ToString(), NumberStyles.None,
                        CultureInfo.InvariantCulture, out long count) || count < 1)
                        throw new ArgumentException("Invalid export count.");
                    exportCount = count;
                }
                if (!streaming && exportMode == "count") throw new ArgumentException("Custom export size is unavailable.");
            }
            bool legacyExport = export == "registrations" && !streaming && exportMode == "all";
            query = ParseQuery(values, DateTimeOffset.UtcNow, legacyExport);
        }
        catch (ArgumentException)
        { return Results.Text("These filters are not valid. Check the dates, chart grouping and search fields.", statusCode: 400); }
        if (export != "")
            return new DashboardExportResult(reader, query, exports!, actor!, export,
                export == "analytics" ? "chart" : exportMode, exportCount);

        try
        {
            var result = await reader.ReadAsync(query, http.RequestAborted);
            bool incomplete = reader is RegistrationAudit local && local.CaptureFailures > 0;
            if (deliveryStatus != null)
            {
                try
                {
                    var delivery = deliveryStatus();
                    incomplete |= delivery != null && (delivery.DroppedAttempts > 0 || delivery.FailedAttempts > 0 || delivery.InvalidEvents > 0);
                }
                catch (Exception) { incomplete = true; }
            }
            var tokens = actor != null ? antiforgery?.GetAndStoreTokens(http) : null;
            return Results.Content(Render(result, query, Theme(http.Request.Query["theme"].ToString()),
                http.Request.Query["zone"].ToString(), policyPath, operationsPath, streaming, tokens?.RequestToken != null, incomplete, protection, tokens), "text/html; charset=utf-8");
        }
        catch (OperationCanceledException) when (http.RequestAborted.IsCancellationRequested) { throw; }
        catch (ArgumentException)
        { return Results.Text("Dashboard filter is unavailable for this data source.", statusCode: 400); }
        catch (Exception)
        {
            return Results.Text("Registration reporting is temporarily unavailable. Please retry or contact your administrator.", statusCode: 503);
        }
    }

    private const string DateFormat = "yyyy-MM-ddTHH:mm";
    private static RegistrationReportQuery ParseQuery(IQueryCollection values, DateTimeOffset now, bool exportDetails = false)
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
        string? preset = Value("range");
        bool allRetained = preset == "max";
        if (preset != null)
        {
            until = end;
            from = preset switch
            {
                "24h" => end.AddHours(-24), "7d" => end.AddDays(-7), "30d" => end.AddDays(-30),
                "90d" => end.AddDays(-90), "1y" => end.AddYears(-1),
                "max" => RegistrationReportQuery.EarliestReportingHour,
                _ => throw new ArgumentException("Invalid date preset.")
            };
        }
        var rawInterval = Value("interval") ?? "Auto";
        if (!Enum.TryParse<RegistrationReportInterval>(rawInterval, false, out var interval) ||
            interval.ToString() != rawInterval || !Enum.IsDefined(typeof(RegistrationReportInterval), interval))
            throw new ArgumentException("Invalid interval.");
        int pageSize = IntValue("pageSize") ?? 25;
        if (pageSize != 25 && pageSize != 50 && pageSize != 100) throw new ArgumentException("Invalid page size.");
        int offset = IntValue("offset") ?? 0;
        int? page = IntValue("page");
        if (page.HasValue)
        {
            if (page.Value < 1 || page.Value > RegistrationReportQuery.MaxOffset / pageSize + 1)
                throw new ArgumentException("Invalid page.");
            offset = (page.Value - 1) * pageSize;
        }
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
            Value("emailDomain"), Value("phoneLastFour"), exportDetails ? 0 : offset,
            exportDetails ? RegistrationReportQuery.MaxExportSize : pageSize, interval, allRetained, exportDetails);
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

    public static string Render(RegistrationReportPage report, RegistrationReportQuery query, string theme = "auto", string zone = "utc", string? policyPath = null, string? operationsPath = null, bool streamingExports = false, bool canExport = true, bool incompleteReporting = false, DashboardProtectionStatus? protection = null, AntiforgeryTokenSet? exportTokens = null)
    {
        theme = Theme(theme);
        var tz = DisplayZone(zone);
        zone = tz.Key;
        bool maxRequested = query.AllRetained;
        query = query.ResolveRetainedRange(report.EffectiveFrom);
        var interval = query.EffectiveInterval;
        var html = new StringBuilder();
        var hourly = report.Hours.GroupBy(h => h.Hour).ToDictionary(g => g.Key, g => g.ToArray());
        var totals = Enum.GetValues<RegistrationOutcome>().ToDictionary(o => o,
            o => Sum(report.Hours.Where(h => h.Outcome == o).Select(h => h.Attempts)));
        var buckets = query.Buckets().ToArray();
        long peak = buckets.Max(hour => hourly.TryGetValue(hour, out var values) ? Sum(values.Select(h => h.Attempts)) : 0);
        long axisMax = peak <= long.MaxValue - 3 ? Math.Max(4L, ((peak + 3) / 4) * 4) : peak;
        string axisUnit = interval == RegistrationReportInterval.Hourly ? tz.Label : "UTC calendar";
        string TimeText(DateTimeOffset value) => TimeZoneInfo.ConvertTime(value, tz.Info).ToString("MMM dd, yyyy HH:mm:ss zzz", CultureInfo.InvariantCulture);
        string BucketLabel(DateTimeOffset bucket) => interval switch
        {
            RegistrationReportInterval.Hourly => TimeZoneInfo.ConvertTime(bucket, tz.Info).ToString("MMM dd HH:mm zzz", CultureInfo.InvariantCulture),
            RegistrationReportInterval.Daily => bucket.ToString("MMM dd, yyyy", CultureInfo.InvariantCulture),
            RegistrationReportInterval.Weekly => "Week of " + bucket.ToString("MMM dd, yyyy", CultureInfo.InvariantCulture),
            RegistrationReportInterval.Monthly => bucket.ToString("MMM yyyy", CultureInfo.InvariantCulture),
            _ => bucket.ToString("yyyy", CultureInfo.InvariantCulture)
        };
        RegistrationReportHour[] Values(DateTimeOffset bucket) => hourly.TryGetValue(bucket, out var found) ? found : Array.Empty<RegistrationReportHour>();
        long BucketCount(DateTimeOffset bucket, RegistrationOutcome outcome) => Sum(Values(bucket).Where(h => h.Outcome == outcome).Select(h => h.Attempts));
        html.Append("<!doctype html><html lang=\"en\" data-theme=\"").Append(theme).Append(@"""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1"">
<title>SpamShield | Registration activity</title>
<style>
:root{color-scheme:light;--bg:#f4f6f9;--panel:#fff;--soft:#edf2f7;--line:#dfe5ed;--text:#26354a;--muted:#4e5d72;--blue:#235d9c;--accent:#23578c;--green:#16643f;--red:#ac2831;--amber:#80500d;--purple:#58478c;--teal:#106477;--shadow:#26354a09;--goodbg:#e5f5eb;--badbg:#fde9e9;--reviewbg:#fff2d8;--limitedbg:#e5eefb}
html[data-theme=dark]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--soft:#263344;--line:#37465c;--text:#e7eef9;--muted:#a4b4ca;--blue:#90bbef;--accent:#1b3a5c;--green:#75d5a0;--red:#ff9298;--amber:#f3c777;--purple:#b8a5ff;--teal:#78cdd6;--shadow:#0003;--goodbg:#193c32;--badbg:#482931;--reviewbg:#43361d;--limitedbg:#293b5c}
@media(prefers-color-scheme:dark){html[data-theme=auto]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--soft:#263344;--line:#37465c;--text:#e7eef9;--muted:#a4b4ca;--blue:#90bbef;--accent:#1b3a5c;--green:#75d5a0;--red:#ff9298;--amber:#f3c777;--purple:#b8a5ff;--teal:#78cdd6;--shadow:#0003;--goodbg:#193c32;--badbg:#482931;--reviewbg:#43361d;--limitedbg:#293b5c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Arial,Helvetica,sans-serif}h1,h2,p{margin:0}h1{font-size:25px;letter-spacing:-.5px}h2{font-size:17px}a{color:var(--blue);text-decoration:none}a:focus-visible,button:focus-visible,input:focus-visible,summary:focus-visible,select:focus-visible{outline:3px solid var(--blue);outline-offset:2px}
.theme{display:flex;gap:4px;flex-wrap:wrap}.theme a{color:#fff;padding:5px 8px;border-radius:5px}.theme .active{background:#ffffff30;font-weight:bold}
.heading{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:17px}.muted,.period,.foot,.empty{color:var(--muted)}.actions{display:flex;gap:8px;align-items:center}
.metrics{display:grid;grid-template-columns:repeat(7,minmax(110px,1fr));gap:12px;margin:0 0 16px}.metric{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 15px;border-left:3px solid var(--blue);box-shadow:0 1px 2px var(--shadow)}.metric.good{border-left-color:var(--green)}.metric.bad{border-left-color:var(--red)}.metric.review,.metric.warn{border-left-color:var(--amber)}.metric.limited{border-left-color:var(--purple)}.metric span{display:block;color:var(--muted);font-size:12px}.metric strong{display:block;font-size:27px;font-weight:600;font-variant-numeric:tabular-nums}
.panel{border:1px solid var(--line);border-radius:9px;background:var(--panel);box-shadow:0 2px 5px var(--shadow);margin-bottom:16px}.panel-head{padding:16px 18px 0}.filters{padding:14px 18px;display:flex;flex-wrap:wrap;gap:10px;align-items:end}.field{display:flex;flex-direction:column;gap:4px;font-size:12px;font-weight:600;min-width:100px}.field small{font-weight:400;color:var(--muted)}
input,select,button,.button,.reason-menu summary{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:8px 11px;min-height:36px}.field input[type=number]{width:90px}.field input[type=text]{width:170px}button,.button{cursor:pointer;white-space:nowrap;font-weight:600;display:inline-block}.primary{background:var(--accent);border-color:var(--accent);color:white}.button:hover,button:hover{filter:brightness(.95)}.reason-menu{position:relative}.reason-menu summary{cursor:pointer;list-style:none;min-width:160px;display:flex;justify-content:space-between;align-items:center;gap:8px}.reason-menu summary::after{content:""▾"";color:var(--muted)}.reason-options{position:absolute;top:100%;left:0;z-index:3;background:var(--panel);border:1px solid var(--line);border-radius:8px;box-shadow:0 8px 24px #0002;width:min(315px,80vw);max-height:270px;overflow:auto;padding:8px}.reason-options label{display:flex;align-items:center;gap:7px;padding:5px;font-weight:400}.reason-options input{min-height:0;accent-color:var(--blue)}
.tabs{display:flex;gap:3px;flex-wrap:wrap;padding:0 18px;border-bottom:1px solid var(--line)}.tabs a{padding:11px 12px;border-bottom:3px solid transparent;color:var(--muted);font-weight:600;white-space:nowrap}.tabs a.active{border-color:var(--blue);color:var(--blue)}
.chart-head{display:flex;justify-content:space-between;align-items:start;gap:10px;padding:15px 18px 0}.chart-legend{display:flex;gap:11px;flex-wrap:wrap;font-size:12px;color:var(--muted)}.chart-legend span:before{content:"""";display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:5px;background:var(--bar)}.good{--bar:var(--green)}.bad{--bar:var(--red)}.review{--bar:var(--amber)}.warn{--bar:var(--teal)}.limited{--bar:var(--purple)}.neutral{--bar:var(--muted)}
.chart-scroll{overflow-x:auto;padding:12px 18px 10px}.plot{display:flex;gap:3px;align-items:stretch;min-width:100%;height:164px;background:repeating-linear-gradient(to top,transparent 0,transparent 34px,var(--line) 34px,var(--line) 35px);border-bottom:1px solid var(--line)}.hour{flex:1 0 10px;min-width:10px;display:flex;flex-direction:column;justify-content:end;position:relative;padding:0 1px 22px}.bar-stack{display:flex;flex-direction:column-reverse;justify-content:flex-start}.seg{background:var(--bar);min-height:0;width:100%}.tick{position:absolute;bottom:0;left:0;font-size:10px;color:var(--muted);white-space:nowrap}.chart-data{padding:0 18px 12px;color:var(--muted);font-size:12px}.chart-data summary{cursor:pointer}.chart-data ul{columns:3;padding-left:20px}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;text-align:left;min-width:1080px}th,td{padding:11px 13px;border-top:1px solid var(--line);vertical-align:top}th{background:var(--soft);color:var(--muted);font-size:12px;white-space:nowrap}td{overflow-wrap:anywhere;max-width:280px}td.time{white-space:nowrap;color:var(--muted);font-variant-numeric:tabular-nums}.contact{min-width:185px}.numbers{min-width:170px;font-variant-numeric:tabular-nums}.tag{display:inline-block;border-radius:5px;padding:3px 8px;background:var(--soft);color:var(--text);font-size:12px;font-weight:600;white-space:nowrap}.tag.good{background:var(--goodbg);color:var(--green)}.tag.bad{background:var(--badbg);color:var(--red)}.tag.review,.tag.warn{background:var(--reviewbg);color:var(--amber)}.tag.limited{background:var(--limitedbg);color:var(--purple)}.risk{font-size:15px;font-weight:bold;font-variant-numeric:tabular-nums}.reason-list{display:flex;flex-wrap:wrap;gap:4px;margin-bottom:5px}.reason-chip{font-size:11px;white-space:normal;background:var(--soft);border:1px solid var(--line);border-radius:4px;padding:2px 6px}.entry-detail summary{cursor:pointer;color:var(--blue);font-size:12px}.entry-detail dl{margin:6px 0;font-size:12px}.entry-detail dt{font-weight:600}.entry-detail dd{margin:0 0 3px}.entry-detail ul{padding-left:15px;margin:6px 0;font-size:12px}.foot{padding:12px 18px;font-size:12px;border-top:1px solid var(--line);display:flex;gap:12px;align-items:center;justify-content:space-between}.pager{display:flex;gap:7px;align-items:center}.empty{text-align:center;padding:30px}.context-note{padding:10px 18px;font-size:12px;color:var(--muted)}
@media(max-width:1050px){.metrics{grid-template-columns:repeat(3,minmax(100px,1fr))}.chart-head{flex-direction:column}}@media(max-width:600px){.metrics{grid-template-columns:repeat(2,minmax(100px,1fr))}.heading,.foot{flex-wrap:wrap}.chart-data ul{columns:1}.theme{font-size:12px}.filters{padding:12px}.field input[type=datetime-local]{max-width:100%}}
.range-controls{display:flex;gap:7px;flex-wrap:wrap;align-items:center;padding:10px 18px 0}.range-controls .button{font-size:12px;min-height:30px;padding:5px 10px}.range-controls .active{border-color:var(--blue);color:var(--blue)}.chart-options{display:flex;flex-wrap:wrap;gap:8px;align-items:end;margin-left:auto}.chart-options select{min-height:30px;padding:4px 8px}.metric:hover{border-color:var(--blue);box-shadow:0 2px 8px var(--shadow)}.metric.active{outline:2px solid var(--blue);outline-offset:-2px}.chart-area{display:flex;gap:10px;align-items:start;padding:10px 18px}.axis{display:flex;flex-direction:column;justify-content:space-between;text-align:right;min-width:42px;height:142px;font-size:11px;font-variant-numeric:tabular-nums;color:var(--muted)}.chart-area .chart-scroll{flex:1;min-width:0;padding:0}.chart-area .plot{gap:4px}.chart-data .scroll{max-height:280px}.chart-data table{min-width:680px}.chart-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:4px 18px 12px}.history-scroll{max-height:72vh;overflow:auto}.history-scroll th{position:sticky;top:0;z-index:2}.history-scroll table{min-width:1380px}.risk.good{color:var(--green)}.risk.review{color:var(--amber)}.risk.bad{color:var(--red)}.mode{display:inline-block;white-space:nowrap;font-size:12px;color:var(--muted);border:1px solid var(--line);border-radius:4px;padding:2px 6px}.mode.monitor{color:var(--amber);background:var(--reviewbg)}.detail-row td{padding:0 13px 8px;border-top:0}.detail-row details{padding:4px 0}.detail-row summary{cursor:pointer;color:var(--blue);font-size:12px}.detail-content{padding:12px;background:var(--soft);border:1px solid var(--line);border-radius:7px;display:grid;grid-template-columns:2fr 1.5fr;gap:16px;margin-top:6px}.detail-content dl{display:grid;grid-template-columns:repeat(3,minmax(100px,1fr));gap:8px 18px;margin:0}.detail-content dt{font-size:11px;color:var(--muted)}.detail-content dd{margin:2px 0 0;font-size:13px;font-weight:600;overflow-wrap:anywhere}.detail-content h3{font-size:14px;margin:0 0 6px}.detail-content ul{margin:0;padding-left:18px}.detail-content .advanced{grid-column:1/-1;font-size:12px;color:var(--muted);overflow-wrap:anywhere}.history-footer{padding:12px 18px;border-top:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;font-size:12px}.history-summary{color:var(--muted);margin-right:auto}.history-footer .pager{flex-wrap:wrap;gap:6px}.pager form{display:flex;align-items:center;flex-wrap:wrap;gap:6px;margin:0}.pager label{display:flex;align-items:center;gap:6px;white-space:nowrap;color:var(--muted)}.pager .field{flex-direction:row;min-width:0;font-weight:400}.pager .button,.pager button,.pager select,.pager input,.export-filtered{font-size:12px;min-height:34px;padding:6px 10px;line-height:20px}.pager input{width:64px}.pager select{width:68px}.pager .disabled,.export-filtered:disabled{opacity:.45;cursor:default}.export-menu{position:relative}.export-menu summary{list-style:none;cursor:pointer}.export-menu summary::-webkit-details-marker{display:none}.export-menu[open]{flex-basis:100%;text-align:right}.export-menu[open] summary{margin-bottom:8px;display:inline-block}.export-options{display:grid;text-align:left;gap:14px;max-width:420px;margin-left:auto;border:1px solid var(--line);border-radius:9px;padding:20px;background:var(--panel)}.export-options h3{font-size:18px;margin:0}.export-options p{margin:0;font-size:13px}.export-choices{display:grid;gap:4px;border:0;padding:0;margin:0;min-width:0}.export-choices label{display:flex;align-items:center;gap:9px;padding:9px 10px;min-height:36px;border:1px solid var(--line);border-radius:6px;font-size:14px;cursor:pointer}.export-choices label:has(input:checked){border-color:var(--blue);background:var(--soft)}.export-options input[type=radio]{min-height:0;margin:0;accent-color:var(--blue)}.export-count{display:flex;align-items:center;gap:8px;padding-left:28px;font-size:13px;color:var(--muted)}.export-count input{width:115px}.export-count input:disabled{opacity:.5}.export-actions{display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap}.export-cancel{display:none}.export-dialog{color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:0;width:min(420px,calc(100% - 32px));max-height:calc(100% - 32px);box-shadow:0 18px 60px #0005}.export-dialog:not([open]){display:none}.export-dialog::backdrop{background:#0008}.export-dialog .export-options{max-width:none;border:0;margin:0;padding:22px}.export-dialog .export-cancel{display:inline-block}.export-trigger[hidden],.export-menu[hidden]{display:none}.footer-notes{display:flex;justify-content:space-between;gap:8px 20px;flex-wrap:wrap;padding:8px 18px 12px;font-size:11px;color:var(--muted);border-top:1px solid var(--line)}.small-note{font-size:11px;color:var(--muted);display:block;margin-top:4px}.diagnostic{font-size:11px;color:var(--muted);border:1px dashed var(--line);padding:2px 6px;border-radius:4px}.agg table{min-width:500px}.agg .scroll{max-height:55vh}.agg th{position:sticky;top:0}
@media(max-width:900px){.chart-options{margin-left:0}.detail-content{grid-template-columns:1fr}.detail-content dl{grid-template-columns:repeat(2,minmax(100px,1fr))}.pager{flex-wrap:wrap}}
.risk-breakdown{margin:0 0 12px;padding:12px;border:1px solid var(--line);border-radius:7px;background:var(--soft)}.risk-breakdown h3{margin:0 0 8px}.risk-breakdown p{margin:5px 0}.risk-points{display:flex;justify-content:space-between;gap:12px;padding:4px 0}.risk-total{border-top:1px solid var(--line);margin-top:4px;padding-top:8px;font-weight:700}.risk-track{height:8px;border-radius:8px;background:var(--line);overflow:hidden;margin:8px 0}.risk-track span{display:block;height:100%;background:var(--blue)}
.report-warning{background:var(--reviewbg);border-left:3px solid var(--amber);padding:12px 16px;border-radius:6px;margin:0 0 16px;color:var(--text)}.scroll:focus-visible,.chart-scroll:focus-visible{outline:3px solid var(--blue);outline-offset:-3px}
").Append(DashboardChrome.Css).Append("</style></head><body>");
        DashboardChrome.StartHeader(html);
        html.Append("<nav class=\"theme\" aria-label=\"Color theme\">");
        foreach (var mode in new[] { "auto", "light", "dark" })
            html.Append("<a href=\"").Append(Link(query.Outcome, query.Offset, mode)).Append("\"")
                .Append(mode == theme ? " class=\"active\" aria-current=\"true\"" : "")
                .Append(">").Append(char.ToUpperInvariant(mode[0])).Append(mode.Substring(1)).Append("</a>");
        html.Append("</nav>");
        DashboardChrome.OperationsLink(html, operationsPath, theme);
        DashboardChrome.SettingsLink(html, policyPath, theme);
        html.Append("</div></header><main>");
        DashboardChrome.ProtectionBanner(html, protection);
        html.Append("<div class=\"heading\"><div><h1>Registration activity</h1><p class=\"period\">")
            .Append(E(report.Source)).Append(" · ").Append(E(tz.Label)).Append(" · ").Append(E(TimeText(query.From)))
            .Append(" to ").Append(E(TimeText(query.Until)));
        if (maxRequested) html.Append(" · All time (available history)");
        html.Append("</p></div><a class=\"button\" href=\"").Append(Link(query.Outcome, query.Offset, theme, preset: maxRequested ? "max" : null)).Append("\">Refresh</a></div>");
        if (incompleteReporting)
            html.Append("<p class=\"report-warning\" role=\"status\"><strong>Some activity may be missing.</strong> This app reported trouble saving activity or checking its status. Check Operations for details.</p>");
        html.Append("<section class=\"metrics\" aria-label=\"Selected period totals\">");
        Metric(null, "All attempts", Sum(totals.Values), "neutral");
        foreach (var outcome in Enum.GetValues<RegistrationOutcome>())
            Metric(outcome, Label(outcome), totals[outcome], StatusClass(outcome));
        html.Append("</section><section class=\"panel\"><div class=\"chart-head\"><div><h2>").Append(interval)
            .Append(" activity</h2><p class=\"muted\">All outcomes in selected range · ").Append(E(axisUnit))
            .Append(" · peak ").Append(Number(peak)).Append(" attempts per interval</p></div><div class=\"chart-legend\">");
        foreach (var o in Enum.GetValues<RegistrationOutcome>())
            html.Append("<span class=\"").Append(StatusClass(o)).Append("\">").Append(Label(o)).Append("</span>");
        html.Append("</div></div><div class=\"range-controls\" aria-label=\"Date range presets\">");
        foreach (var preset in new[] { ("24h", "24H"), ("7d", "7D"), ("30d", "30D"), ("90d", "90D"), ("1y", "1Y"), ("max", "All time") })
            html.Append("<a class=\"button\" href=\"").Append(Link(query.Outcome, 0, theme, preset: preset.Item1)).Append("\">")
                .Append(preset.Item2).Append("</a>");
        html.Append("<form class=\"chart-options\" method=\"get\">");
        WriteHiddenFilters(query.Outcome, query.Offset, includeInterval: false, includeZone: false);
        Select("Group by", "interval", query.Interval.ToString(), Enum.GetNames<RegistrationReportInterval>().Select(v => (v, v)));
        Select("Display time zone", "zone", zone, Zones.Select(z => (z.Key, z.Label)));
        html.Append("<button type=\"submit\">Apply view</button></form></div>");
        html.Append("<div class=\"chart-area\"><div class=\"axis\" aria-hidden=\"true\">");
        for (int i = 4; i >= 0; i--) html.Append("<span>").Append(Number((long)((decimal)axisMax * i / 4))).Append("</span>");
        html.Append("</div><div id=\"activity-chart-scroll\" class=\"chart-scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Activity chart, scroll to view intervals\"><div class=\"plot\" aria-hidden=\"true\" style=\"min-width:")
            .Append(Math.Max(100, buckets.Length * 15)).Append("px\">");
        for (int i = 0; i < buckets.Length; i++)
        {
            var bucket = buckets[i];
            long total = Sum(Values(bucket).Select(h => h.Attempts));
            string tooltip = BucketLabel(bucket) + ": " + Number(total) + " total" +
                string.Concat(Enum.GetValues<RegistrationOutcome>().Where(o => BucketCount(bucket, o) > 0)
                    .Select(o => " · " + Label(o) + " " + Number(BucketCount(bucket, o))));
            html.Append("<div class=\"hour\" title=\"").Append(E(tooltip))
                .Append("\"><div class=\"bar-stack\" style=\"height:").Append(Percent(total, axisMax)).Append("%\">");
            foreach (var o in Enum.GetValues<RegistrationOutcome>())
            {
                long n = BucketCount(bucket, o);
                if (n > 0) html.Append("<span class=\"seg ").Append(StatusClass(o)).Append("\" style=\"height:")
                    .Append(Percent(n, total)).Append("%\"></span>");
            }
            html.Append("</div>");
            if (i % Math.Max(1, (int)Math.Ceiling(buckets.Length / 8.0)) == 0)
            {
                string label = interval == RegistrationReportInterval.Hourly ?
                    TimeZoneInfo.ConvertTime(bucket, tz.Info).ToString("HH:mm", CultureInfo.InvariantCulture) :
                    interval == RegistrationReportInterval.Monthly ? bucket.ToString("MMM yy", CultureInfo.InvariantCulture) :
                    interval == RegistrationReportInterval.Yearly ? bucket.ToString("yyyy", CultureInfo.InvariantCulture) :
                    bucket.ToString("MMM dd", CultureInfo.InvariantCulture);
                html.Append("<span class=\"tick\">").Append(E(label)).Append("</span>");
            }
            html.Append("</div>");
        }
        html.Append("</div></div></div>");
        if (canExport)
        {
            html.Append("<div class=\"chart-actions\">");
            ExportForm("analytics", "Export chart CSV");
            html.Append("<span class=\"muted\">All outcomes for the displayed chart. Times in UTC.</span></div>");
        }
        html.Append("<details class=\"chart-data\"><summary>View chart data (").Append(Number(buckets.Length))
            .Append(" intervals)</summary><div class=\"scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Chart data table\"><table><thead><tr><th>Interval</th><th>Total</th>");
        foreach (var o in Enum.GetValues<RegistrationOutcome>()) html.Append("<th>").Append(Label(o)).Append("</th>");
        html.Append("</tr></thead><tbody>");
        foreach (var bucket in buckets)
        {
            html.Append("<tr><td>").Append(E(BucketLabel(bucket))).Append("</td><td>").Append(Number(Sum(Values(bucket).Select(h => h.Attempts)))).Append("</td>");
            foreach (var o in Enum.GetValues<RegistrationOutcome>()) html.Append("<td>").Append(Number(BucketCount(bucket, o))).Append("</td>");
            html.Append("</tr>");
        }
        html.Append("</tbody></table></div></details></section><section class=\"panel\" id=\"history\"><div class=\"panel-head\"><h2>Registration history</h2></div><nav class=\"tabs\" aria-label=\"Outcome filter\">");
        Tab(null, "All");
        foreach (var o in Enum.GetValues<RegistrationOutcome>()) Tab(o, Label(o));
        html.Append("</nav><form class=\"filters\" method=\"get\">");
        Hidden("theme", theme); Hidden("zone", zone);
        // Custom date edits return to Auto so a previously valid hourly selection cannot
        // accidentally make a long custom date range impossible to apply.
        Hidden("interval", "Auto"); Hidden("pageSize", Number(query.PageSize));
        if (query.Outcome.HasValue) Hidden("outcome", query.Outcome.Value.ToString());
        Input("From (UTC)", "from", "datetime-local", DateValue(query.From), " step=\"3600\" required");
        Input("Until (UTC)", "until", "datetime-local", DateValue(query.Until), " step=\"3600\" required");
        if (query.Outcome != RegistrationOutcome.RateLimited)
        {
            html.Append("<div class=\"field\"><span id=\"reason-label\">Reason (match any)</span><details class=\"reason-menu\"><summary aria-labelledby=\"reason-label\">")
                .Append(query.Reasons.Count == 0 ? "All reasons" : Number(query.Reasons.Count) + " selected").Append("</summary><div class=\"reason-options\">");
            var choices = report.AvailableReasons.Concat(query.Reasons).Distinct(StringComparer.Ordinal).OrderBy(FriendlyReason).ToArray();
            if (choices.Length == 0) html.Append("<p class=\"muted\">No recorded reasons in this range.</p>");
            foreach (string code in choices)
                html.Append("<label><input type=\"checkbox\" name=\"reason\" value=\"").Append(E(code)).Append("\"")
                    .Append(query.Reasons.Contains(code, StringComparer.Ordinal) ? " checked" : "").Append("> ")
                    .Append(E(FriendlyReason(code))).Append(IsDiagnostic(code) ? " (diagnostic)" : "").Append("</label>");
            html.Append("</div></details></div>");
            Input("Min risk", "minRisk", "number", query.MinimumRisk?.ToString(CultureInfo.InvariantCulture) ?? "", " min=\"0\" max=\"100\" placeholder=\"0\"");
            Input("Max risk", "maxRisk", "number", query.MaximumRisk?.ToString(CultureInfo.InvariantCulture) ?? "", " min=\"0\" max=\"100\" placeholder=\"100\"");
            if (report.CanSearchContacts)
            {
                Input("Email domain", "emailDomain", "text", query.EmailDomain ?? "", " maxlength=\"253\" pattern=\"[A-Za-z0-9.\\-]+\" placeholder=\"example.org\"");
                Input("Phone or cell (last 4)", "phoneLastFour", "text", query.PhoneLastFour ?? "", " maxlength=\"4\" pattern=\"[0-9]{4}\" inputmode=\"numeric\" placeholder=\"1234\"");
            }
        }
        html.Append("<button type=\"submit\" class=\"primary\">Apply filters</button><a class=\"button\" href=\"?theme=").Append(theme)
            .Append("&amp;zone=").Append(zone).Append("#history\">Reset</a></form>");
        html.Append("<p class=\"context-note\">Accepted means the attempt was allowed, not that the account was created. History filters do not change the chart totals.</p>");
        if (query.Outcome == RegistrationOutcome.RateLimited)
        {
            html.Append("<div class=\"agg\"><p class=\"context-note\">Rate limited means too many requests in a short time. Only totals are stored here, not contact details.</p><div class=\"scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Rate limit totals table\"><table><thead><tr><th>Interval (")
                .Append(E(axisUnit)).Append(")</th><th>Rate-limited attempts</th></tr></thead><tbody>");
            foreach (var bucket in buckets.Where(b => BucketCount(b, RegistrationOutcome.RateLimited) > 0).Reverse())
                html.Append("<tr><td>").Append(E(BucketLabel(bucket))).Append("</td><td>").Append(Number(BucketCount(bucket, RegistrationOutcome.RateLimited))).Append("</td></tr>");
            if (totals[RegistrationOutcome.RateLimited] == 0) html.Append("<tr><td colspan=\"2\" class=\"empty\">No recorded rate limits in this range.</td></tr>");
            html.Append("</tbody></table></div><div class=\"foot\"><span>").Append(Number(totals[RegistrationOutcome.RateLimited]))
                .Append(" rate-limited attempts</span>");
            if (canExport) ExportForm("analytics", "Export chart CSV");
            html.Append("</div></div>");
        }
        else
        {
            html.Append("<div class=\"scroll history-scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Registration history table\"><table><thead><tr><th>Date / time (").Append(E(tz.Label))
                .Append(")</th><th>Email</th><th>Phone</th><th>Cell</th><th>Actual outcome</th><th>Recommendation</th><th>Mode</th><th title=\"Detector score from 0 to 100, not a probability. Hard findings can reject at any score.\">Risk</th><th>Reasons</th></tr></thead><tbody>");
            if (report.Rows.Count == 0) html.Append("<tr><td class=\"empty\" colspan=\"9\">No saved registrations match these filters.</td></tr>");
            foreach (var row in report.Rows)
            {
                string Contact(string? value) => !report.CanSearchContacts ? "Hidden" : value ?? "Not stored";
                string riskStyle = row.RiskScore.HasValue ? row.Recommendation switch
                {
                    "Reject" => "bad", "Review" => "review", "Allow" => "good", _ => ""
                } : "";
                html.Append("<tr><td class=\"time\">").Append(E(TimeText(row.Time)))
                    .Append("</td><td class=\"contact\">").Append(E(Contact(row.Email))).Append("</td><td class=\"numbers\">").Append(E(Contact(row.Phone)))
                    .Append("</td><td class=\"numbers\">").Append(E(Contact(row.Cell))).Append("</td><td><span class=\"tag ").Append(StatusClass(row.Outcome))
                    .Append("\">").Append(Label(row.Outcome)).Append("</span>");
                if (row.Outcome == RegistrationOutcome.Allowed && row.Mode == "Monitor")
                {
                    if (row.Recommendation == "Reject") html.Append("<span class=\"small-note\">Would reject in Enforce</span>");
                    else if (row.Recommendation == "Review") html.Append("<span class=\"small-note\">Would review in Enforce</span>");
                }
                html.Append("</td><td>").Append(E(row.Recommendation ?? "Not evaluated")).Append("</td><td><span class=\"mode")
                    .Append(row.Mode == "Monitor" ? " monitor" : "").Append("\">").Append(E(row.Mode ?? "Not recorded"))
                    .Append("</span></td><td class=\"risk ").Append(riskStyle).Append("\">")
                    .Append(row.RiskScore?.ToString(CultureInfo.InvariantCulture) ?? "—").Append("</td><td><div class=\"reason-list\">");
                var findings = row.Findings.Where(f => !IsDiagnostic(f.Code)).ToArray();
                var diagnostics = row.Findings.Where(f => IsDiagnostic(f.Code)).ToArray();
                if (findings.Length == 0) html.Append("<span class=\"muted\">No detection findings</span>");
                foreach (var finding in findings.Take(2)) html.Append("<span class=\"reason-chip\">").Append(E(FriendlyReason(finding.Code))).Append("</span>");
                if (findings.Length > 2) html.Append("<span class=\"reason-chip\">+").Append(Number(findings.Length - 2)).Append("</span>");
                if (diagnostics.Length > 0) html.Append("<span class=\"diagnostic\">").Append(Number(diagnostics.Length)).Append(" diagnostic warning(s)</span>");
                html.Append("</div></td></tr><tr class=\"detail-row\"><td colspan=\"9\"><details><summary>Details and risk breakdown</summary><div class=\"detail-content\"><dl>");
                Detail("Mode", row.Mode ?? "Not recorded"); Detail("Detector decision", row.DetectorDecision ?? "Not evaluated");
                Detail("Verification admission", HumanValue(row.VerificationAdmission)); Detail("Completion", HumanValue(row.Completion));
                if (row.BudgetDimension != null) Detail("Budget dimension", row.BudgetDimension);
                Detail("Policy", row.PolicyVersion == 0 ? "Built-in defaults" : "Version " + Number(row.PolicyVersion));
                html.Append("</dl><div>");
                RiskBreakdown(row);
                html.Append("<h3>Detection findings</h3>");
                if (findings.Length == 0) html.Append("<p class=\"muted\">None recorded.</p>");
                else
                {
                    html.Append("<ul>");
                    foreach (var finding in findings) Finding(finding);
                    html.Append("</ul>");
                }
                if (diagnostics.Length > 0)
                {
                    html.Append("<h3>Diagnostics</h3><ul>");
                    foreach (var diagnostic in diagnostics) Finding(diagnostic);
                    html.Append("</ul>");
                }
                html.Append("</div><div class=\"advanced\">Attempt ID: ").Append(E(row.AttemptId.ToString())).Append("</div></div></details></td></tr>");
            }
            html.Append("</tbody></table></div><div class=\"history-footer\"><span class=\"history-summary\">Showing ")
                .Append(Number(report.Rows.Count == 0 ? 0 : query.Offset + 1)).Append("–").Append(Number(report.Rows.Count == 0 ? 0 : query.Offset + report.Rows.Count));
            if (report.MatchingDetails.HasValue) html.Append(" of ").Append(Number(report.MatchingDetails.Value))
                .Append(report.MatchingDetails.Value >= RegistrationReportQuery.MaxCount ? "+" : "");
            html.Append(" retained records");
            if (report.EvictedDetails is > 0) html.Append(" · ").Append(Number(report.EvictedDetails.Value)).Append(" older details removed");
            html.Append("</span><div class=\"pager\">");
            long matchCount = report.MatchingDetails ?? (query.Offset + report.Rows.Count + (report.HasMore ? 1 : 0));
            int lastOffset = (int)Math.Min(RegistrationReportQuery.MaxOffset / query.PageSize * query.PageSize,
                Math.Max(0, matchCount - 1) / query.PageSize * query.PageSize);
            int lastPage = lastOffset / query.PageSize + 1;
            int currentPage = query.Offset / query.PageSize + 1;
            PagerLink("First", 0, query.Offset > 0);
            PagerLink("Previous", Math.Max(0, query.Offset - query.PageSize), query.Offset > 0);
            html.Append("<form method=\"get\">");
            WriteHiddenFilters(query.Outcome, 0, includeOffset: false, includePageSize: false);
            Select("Rows", "pageSize", query.PageSize.ToString(CultureInfo.InvariantCulture), new[] { ("25","25"), ("50","50"), ("100","100") });
            html.Append("<label>Page <input type=\"number\" name=\"page\" min=\"1\" max=\"")
                .Append(RegistrationReportQuery.MaxOffset / 25 + 1).Append("\" value=\"").Append(currentPage).Append("\"></label><span>of ")
                .Append(lastPage).Append("</span><button type=\"submit\">Go</button></form>");
            PagerLink("Next", query.Offset + query.PageSize, report.HasMore);
            PagerLink("Last", lastOffset, lastOffset > query.Offset);
            html.Append("</div>");
            if (canExport)
            {
                if (streamingExports)
                {
                    html.Append("<button type=\"button\" id=\"registration-export-open\" class=\"export-filtered export-trigger\" aria-haspopup=\"dialog\" hidden>Export CSV</button>")
                        .Append("<details class=\"export-menu\" id=\"registration-export-fallback\"><summary class=\"button export-filtered\">Export CSV</summary><form class=\"export-options\" method=\"post\">")
                        .Append("<h3 id=\"registration-export-title\">Export registrations</h3><p class=\"muted\">Uses your current dates and filters. Downloads are recorded.</p>");
                    WriteHiddenFilters(query.Outcome, query.Offset);
                    Hidden("export", "registrations");
                    ExportToken();
                    html.Append("<fieldset class=\"export-choices\" aria-label=\"Records to export\"><label><input type=\"radio\" name=\"exportMode\" value=\"all\" checked autofocus> All matching records</label>")
                        .Append("<label><input type=\"radio\" name=\"exportMode\" value=\"page\"> Current page (")
                        .Append(Number(report.Rows.Count)).Append(" records)</label>")
                        .Append("<label><input type=\"radio\" name=\"exportMode\" value=\"count\"> Custom amount</label></fieldset>")
                        .Append("<label class=\"export-count\">Newest records <input name=\"exportCount\" type=\"number\" min=\"1\" step=\"1\" value=\"1000\"></label>")
                        .Append("<div class=\"export-actions\"><button class=\"export-cancel\" type=\"button\">Cancel</button><button class=\"primary\" type=\"submit\">Export CSV</button></div></form></details>")
                        .Append("<dialog class=\"export-dialog\" id=\"registration-export-dialog\" aria-labelledby=\"registration-export-title\"></dialog>");
                }
                else if (report.MatchingDetails > RegistrationReportQuery.MaxExportSize)
                    html.Append("<button type=\"button\" class=\"export-filtered\" disabled title=\"Narrow your filters before exporting\">Export CSV</button>");
                else
                    ExportForm("registrations", "Export CSV", "export-filtered");
            }
            html.Append("</div>");
            if (report.MatchingDetails >= RegistrationReportQuery.MaxCount) html.Append("<p class=\"context-note\">More than 10,000 matches. Narrow your filters to see older records.</p>");
        }
        html.Append("<div class=\"footer-notes\"><span>")
            .Append(report.EvictedDetails.HasValue ? "Local history clears on restart. Chart counts last up to 7 days; details may be removed sooner." :
                "Only saved SQL records are shown. Chart counts can outlast registration details. Results may change as new records arrive.")
            .Append("</span>");
        if (canExport && query.Outcome != RegistrationOutcome.RateLimited && !streamingExports)
            html.Append(report.MatchingDetails > RegistrationReportQuery.MaxExportSize
                ? "<span>Narrow your filters to 1,000 records or fewer to export.</span>"
                : "<span>Exports all matching records, up to 1,000 per file.</span>");
        html.Append("</div></section></main>");
        if (canExport && streamingExports && query.Outcome != RegistrationOutcome.RateLimited)
            html.Append("<script>").Append(ExportDialogScript).Append("</script>");
        html.Append("<script>").Append(ChartScript).Append("</script></body></html>");
        return html.ToString();

        void RiskBreakdown(RegistrationReportRow row)
        {
            var risk = new RegistrationRiskBreakdown(row);
            html.Append("<section class=\"risk-breakdown\"><h3>How the risk score was calculated</h3>");
            if (!risk.RecordedScore.HasValue)
            {
                html.Append("<p>No risk score was saved. Other protections may have blocked or limited this attempt.</p></section>");
                return;
            }
            int safeScore = Math.Max(0, Math.Min(100, risk.RecordedScore.Value));
            html.Append("<strong>").Append(Number(risk.RecordedScore.Value)).Append(" / 100 points</strong>")
                .Append("<div class=\"risk-track\" aria-hidden=\"true\"><span style=\"width:").Append(safeScore).Append("%\"></span></div>");
            foreach (var finding in row.Findings.Where(f => f.Score.HasValue))
                html.Append("<div class=\"risk-points\"><span>").Append(E(FriendlyReason(finding.Code)))
                    .Append("</span><strong>+").Append(Number(finding.Score!.Value)).Append("</strong></div>");
            if (risk.MatchesRecordedScore)
            {
                if (risk.Capped)
                    html.Append("<p>").Append(Number(risk.RecordedPoints)).Append(" recorded points, capped at 100.</p>");
                html.Append("<div class=\"risk-points risk-total\"><span>Recorded total</span><span>")
                    .Append(Number(risk.RecordedScore.Value)).Append("</span></div>");
            }
            else html.Append("<p>The saved points do not add up to this score. The full calculation is unavailable.</p>");
            if (risk.HasUnscoredFindings) html.Append("<p class=\"muted\">Some reasons have no saved points.</p>");
            if (risk.HasHardFinding)
                html.Append("<p><strong>Block rule:</strong> This rule can recommend Reject at any score.</p>");
            if (row.Recommendation != null)
                html.Append("<p>Recorded recommendation: <strong>").Append(E(row.Recommendation)).Append("</strong>.</p>");
            html.Append("<p class=\"muted\">A score is not a percent chance of spam. The original review threshold was not saved.</p></section>");
        }

        void Finding(RegistrationReportFinding finding)
        {
            html.Append("<li>").Append(E(FriendlyReason(finding.Code))).Append(" (").Append(E(finding.Code)).Append(")");
            if (finding.Score.HasValue) html.Append(" · +").Append(Number(finding.Score.Value));
            if (IsDiagnostic(finding.Code)) html.Append(" — The source IP address could not be verified. Some checks may be limited.");
            if (finding.HardReject == true) html.Append(" · Hard finding");
            html.Append("</li>");
        }
        void Detail(string name, string value) => html.Append("<div><dt>").Append(E(name)).Append("</dt><dd>").Append(E(value)).Append("</dd></div>");
        void Metric(RegistrationOutcome? outcome, string name, long count, string style) => html.Append("<a class=\"metric ").Append(style)
            .Append(outcome == query.Outcome ? " active" : "").Append("\" href=\"").Append(Link(outcome, 0, theme, clearDetailFilters: true))
            .Append("#history\" title=\"Filter history by outcome; clears detail filters\"><span>").Append(E(name)).Append("</span><strong>").Append(Number(count)).Append("</strong></a>");
        void PagerLink(string name, int offset, bool enabled)
        {
            if (enabled) html.Append("<a class=\"button\" href=\"").Append(Link(query.Outcome, offset, theme)).Append("#history\">").Append(name).Append("</a>");
            else html.Append("<span class=\"button disabled\" aria-disabled=\"true\">").Append(name).Append("</span>");
        }
        void Hidden(string name, string value) => html.Append("<input type=\"hidden\" name=\"").Append(E(name)).Append("\" value=\"").Append(E(value)).Append("\">");
        void Input(string label, string name, string type, string value, string attrs) => html.Append("<label class=\"field\">").Append(E(label))
            .Append("<input name=\"").Append(name).Append("\" type=\"").Append(type).Append("\" value=\"").Append(E(value)).Append("\"").Append(attrs).Append("></label>");
        void Select(string label, string name, string selected, IEnumerable<(string Value, string Label)> options)
        {
            html.Append("<label class=\"field\">").Append(E(label)).Append("<select name=\"").Append(E(name)).Append("\">");
            foreach (var option in options) html.Append("<option value=\"").Append(E(option.Value)).Append("\"")
                .Append(option.Value == selected ? " selected" : "").Append(">").Append(E(option.Label)).Append("</option>");
            html.Append("</select></label>");
        }
        void Tab(RegistrationOutcome? value, string label) => html.Append("<a href=\"").Append(Link(value, 0, theme, clearDetailFilters: value == RegistrationOutcome.RateLimited))
            .Append("#history\"").Append(value == query.Outcome ? " class=\"active\" aria-current=\"page\"" : "").Append(">").Append(label).Append("</a>");

        IEnumerable<KeyValuePair<string, string>> Filters(RegistrationOutcome? outcome, int offset, string selectedTheme,
            bool clearDetailFilters = false, string? preset = null)
        {
            yield return new("theme", selectedTheme); yield return new("zone", zone);
            if (outcome.HasValue) yield return new("outcome", outcome.Value.ToString());
            if (preset != null) yield return new("range", preset);
            else { yield return new("from", DateValue(query.From)); yield return new("until", DateValue(query.Until)); }
            yield return new("interval", preset == null ? query.Interval.ToString() : "Auto");
            yield return new("pageSize", query.PageSize.ToString(CultureInfo.InvariantCulture));
            if (!clearDetailFilters)
            {
                foreach (var reason in query.Reasons) yield return new("reason", reason);
                if (query.MinimumRisk.HasValue) yield return new("minRisk", query.MinimumRisk.Value.ToString(CultureInfo.InvariantCulture));
                if (query.MaximumRisk.HasValue) yield return new("maxRisk", query.MaximumRisk.Value.ToString(CultureInfo.InvariantCulture));
                if (query.EmailDomain != null) yield return new("emailDomain", query.EmailDomain);
                if (query.PhoneLastFour != null) yield return new("phoneLastFour", query.PhoneLastFour);
            }
            if (offset > 0) yield return new("offset", offset.ToString(CultureInfo.InvariantCulture));
        }
        void ExportToken()
        {
            if (exportTokens?.RequestToken != null)
                Hidden(exportTokens.FormFieldName, exportTokens.RequestToken);
        }
        void ExportForm(string kind, string label, string css = "button")
        {
            html.Append("<form method=\"post\">");
            WriteHiddenFilters(query.Outcome, 0);
            Hidden("export", kind);
            ExportToken();
            html.Append("<button type=\"submit\" class=\"").Append(E(css)).Append("\">")
                .Append(E(label)).Append("</button></form>");
        }
        void WriteHiddenFilters(RegistrationOutcome? outcome, int offset, bool includeInterval = true, bool includeZone = true,
            bool includeOffset = true, bool includePageSize = true)
        {
            foreach (var pair in Filters(outcome, offset, theme))
            {
                if (!includeInterval && pair.Key == "interval" || !includeZone && pair.Key == "zone" ||
                    !includeOffset && pair.Key == "offset" || !includePageSize && pair.Key == "pageSize") continue;
                Hidden(pair.Key, pair.Value);
            }
        }
        string Link(RegistrationOutcome? outcome, int offset, string selectedTheme, bool clearDetailFilters = false,
            string? preset = null) =>
            E("?" + string.Join("&", Filters(outcome, offset, selectedTheme, clearDetailFilters, preset)
                .Select(pair => Uri.EscapeDataString(pair.Key) + "=" + Uri.EscapeDataString(pair.Value))));
    }

    private static bool IsDiagnostic(string code) => code is "MissingTrustedIp" or "MissingTrustedSource";
    private static string HumanValue(string value) => Regex.Replace(value, "(?<!^)([A-Z])", " $1");
    private static readonly (string Key, string Label, string Iana, string Windows)[] Zones =
    {
        ("utc", "UTC", "UTC", "UTC"),
        ("eastern", "Eastern (New York)", "America/New_York", "Eastern Standard Time"),
        ("central", "Central (Chicago)", "America/Chicago", "Central Standard Time"),
        ("mountain", "Mountain (Denver)", "America/Denver", "Mountain Standard Time"),
        ("pacific", "Pacific (Los Angeles)", "America/Los_Angeles", "Pacific Standard Time")
    };

    private static (string Key, string Label, TimeZoneInfo Info) DisplayZone(string selection)
    {
        foreach (var candidate in Zones)
        {
            if (candidate.Key != selection) continue;
            foreach (string id in new[] { candidate.Iana, candidate.Windows })
            {
                try { return (candidate.Key, candidate.Label, TimeZoneInfo.FindSystemTimeZoneById(id)); }
                catch (TimeZoneNotFoundException) { }
                catch (InvalidTimeZoneException) { }
            }
        }
        return ("utc", "UTC", TimeZoneInfo.Utc);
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
