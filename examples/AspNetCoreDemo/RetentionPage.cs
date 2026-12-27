using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.Features;
using SpamShield.Events;

namespace SpamShield.Dashboard;

/// <summary>Deployment-wide settings only. The separately authorized scheduler owns deletion.</summary>
public static class RetentionPage
{
    public static void MapProtectedRetentionDashboard(this IEndpointRouteBuilder endpoints, string path,
        string authorizationPolicy, IReportingRetentionSettingsStore store, string? registrationPath = null, string? policyPath = null)
    {
        if (string.IsNullOrWhiteSpace(authorizationPolicy))
            throw new ArgumentException("A dedicated retention administration policy is required.", nameof(authorizationPolicy));
        ArgumentNullException.ThrowIfNull(store);
        ReportingRetentionSettings.ValidateDeployment(store.DeploymentId);
        if (!DashboardChrome.IsLocalPath(path) || (registrationPath != null && !DashboardChrome.IsLocalPath(registrationPath)) ||
            (policyPath != null && !DashboardChrome.IsLocalPath(policyPath)))
            throw new ArgumentException("Expected fixed local paths.");
        endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, store, path, registrationPath, policyPath, false)))
            .RequireAuthorization(authorizationPolicy);
        endpoints.MapPost(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, store, path, registrationPath, policyPath, false)))
            .RequireAuthorization(authorizationPolicy);
    }

    internal static void MapDemoRetentionDashboard(this IEndpointRouteBuilder endpoints, string path, IReportingRetentionSettingsStore store)
    {
        endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, store, path, "/spamshield", "/spamshield/policy", true)));
        endpoints.MapPost(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, store, path, "/spamshield", "/spamshield/policy", true)));
    }

    private sealed record ShorteningTicket(string Actor, long Version, int Days);

    private static async Task<IResult> Handle(HttpContext http, IReportingRetentionSettingsStore store,
        string path, string? registrationPath, string? policyPath, bool demo)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
        http.Response.Headers["X-Frame-Options"] = "DENY";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        if (demo && (http.Connection.RemoteIpAddress == null || !IPAddress.IsLoopback(http.Connection.RemoteIpAddress)))
            return Results.StatusCode(403);
        string? actor = demo ? "synthetic-local-admin" :
            http.User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? http.User.FindFirst("sub")?.Value;
        if ((!demo && http.User.Identity?.IsAuthenticated != true) || string.IsNullOrWhiteSpace(actor))
            return Results.StatusCode(403);
        try { ReportingRetentionSettings.ValidateActor(actor); }
        catch (ArgumentException) { return Results.StatusCode(403); }
        var ct = http.RequestAborted;
        string theme = DashboardChrome.Theme(http.Request.Query["theme"].ToString());
        try
        {
            var antiforgery = http.RequestServices.GetRequiredService<IAntiforgery>();
            var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector("SpamShield.RetentionReduction.v1").CreateProtector(path)
                .CreateProtector(store.DeploymentId).ToTimeLimitedDataProtector();
            if (HttpMethods.IsGet(http.Request.Method))
            {
                var active = await ReadChecked();
                return Html(Render(active, Token(antiforgery, http), path, registrationPath, policyPath, theme, demo));
            }

            const int maxBody = 4096;
            if (http.Request.ContentLength > maxBody ||
                http.Request.ContentType?.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) != true)
                return Results.Text("Invalid settings form.", statusCode: 400);
            var limit = http.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (limit != null && !limit.IsReadOnly && (limit.MaxRequestBodySize == null || limit.MaxRequestBodySize > maxBody))
                limit.MaxRequestBodySize = maxBody;
            await antiforgery.ValidateRequestAsync(http);
            var form = await http.Request.ReadFormAsync(ct);
            var current = await ReadChecked();
            int days;
            bool confirmed = false;
            string operation = Value(form, "operation");
            if (operation == "confirm")
            {
                if (Value(form, "confirm") != "yes") throw new ArgumentException("Explicit confirmation required.");
                var ticket = JsonSerializer.Deserialize<ShorteningTicket>(protector.Unprotect(Value(form, "preview")))
                    ?? throw new ArgumentException("Invalid confirmation.");
                if (ticket.Actor != actor || ticket.Version != current.Version)
                    return Conflict();
                days = ticket.Days;
                if (days >= current.DetailDays) throw new ArgumentException("Invalid reduction.");
                confirmed = true;
            }
            else if (operation == "save")
            {
                if (!long.TryParse(Value(form, "version"), NumberStyles.None, CultureInfo.InvariantCulture, out long version))
                    throw new ArgumentException("Invalid version.");
                if (version != current.Version) return Conflict();
                if (!int.TryParse(Value(form, "days"), NumberStyles.None, CultureInfo.InvariantCulture, out days))
                    throw new ArgumentException("Invalid retention.");
            }
            else throw new ArgumentException("Unknown operation.");
            ReportingRetentionSettings.ValidateDetailDays(days);
            if (days < current.DetailDays && !confirmed)
            {
                string preview = protector.Protect(JsonSerializer.Serialize(new ShorteningTicket(actor, current.Version, days)), TimeSpan.FromMinutes(10));
                return Html(Render(current, Token(antiforgery, http), path, registrationPath, policyPath, theme, demo, days, preview));
            }

            var saved = await store.TrySaveAsync(current.Version, days, confirmed, actor, ct);
            if (saved == null) return Conflict();
            if (saved.DeploymentId != store.DeploymentId || saved.DetailDays != days)
                throw new InvalidOperationException("Retention settings mismatch.");
            return Results.Redirect(DashboardChrome.WithTheme(path, theme));

            async Task<ReportingRetentionSettings> ReadChecked()
            {
                var value = await store.ReadAsync(ct);
                if (value.DeploymentId != store.DeploymentId) throw new InvalidOperationException("Retention deployment mismatch.");
                return value;
            }
        }
        catch (AntiforgeryValidationException) { return Results.Text("Invalid or expired form. Reload the settings page.", statusCode: 400); }
        catch (CryptographicException) { return Results.Text("Confirmation has expired. Reload the settings page.", statusCode: 400); }
        catch (JsonException) { return Results.Text("Invalid confirmation.", statusCode: 400); }
        catch (ArgumentException) { return Results.Text("Invalid retention change. Choose 30 to 365 days.", statusCode: 400); }
        catch (BadHttpRequestException) { return Results.Text("Invalid settings form.", statusCode: 400); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return Results.Text("Retention settings unavailable or the save could not be confirmed. Reload before retrying.", statusCode: 503); }
    }

    private static IResult Conflict() => Results.Text("Settings changed. Reload the page and try again.", statusCode: 409);
    private static IResult Html(string value) => Results.Content(value, "text/html; charset=utf-8");
    private static string E(string value) => HtmlEncoder.Default.Encode(value);
    private static string N(long value) => value.ToString(CultureInfo.InvariantCulture);
    private static string Hidden(string key, string value) => "<input type=\"hidden\" name=\"" + E(key) + "\" value=\"" + E(value) + "\">";
    private static string Token(IAntiforgery antiforgery, HttpContext http)
    {
        var tokens = antiforgery.GetAndStoreTokens(http);
        return Hidden(tokens.FormFieldName, tokens.RequestToken ?? throw new InvalidOperationException("Missing form token."));
    }
    private static string Value(IFormCollection form, string key)
    {
        if (!form.TryGetValue(key, out var values) || values.Count != 1) throw new ArgumentException("Missing or duplicate form field.");
        return values[0] ?? "";
    }

    private static string Render(ReportingRetentionSettings active, string token, string path, string? registrationPath,
        string? policyPath, string theme, bool demo, int? reduction = null, string? preview = null)
    {
        var html = new StringBuilder("<!doctype html><html lang=\"en\" data-theme=\"").Append(theme).Append(@"""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1""><title>SpamShield | Data retention</title><style>
:root{color-scheme:light;--bg:#f4f6f9;--panel:#fff;--text:#26354a;--muted:#627189;--line:#dfe5ed;--soft:#edf2f7;--accent:#23578c;--blue:#235d9c;--alert:#8a5510}
html[data-theme=dark]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--text:#e7eef9;--muted:#a4b4ca;--line:#37465c;--soft:#263344;--accent:#1b3a5c;--blue:#90bbef;--alert:#f3c777}
@media(prefers-color-scheme:dark){html[data-theme=auto]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--text:#e7eef9;--muted:#a4b4ca;--line:#37465c;--soft:#263344;--accent:#1b3a5c;--blue:#90bbef;--alert:#f3c777}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Arial,sans-serif}h1{font-size:25px;margin:0 0 4px}h2{font-size:17px;margin:0 0 12px}p{margin:6px 0}.muted{color:var(--muted)}.panel{margin-top:16px;padding:20px;max-width:680px;background:var(--panel);border:1px solid var(--line);border-radius:9px}.setting{padding:16px 0;border-bottom:1px solid var(--line);display:grid;gap:6px}.setting label{font-weight:600}.setting select{width:min(220px,100%)}.setting strong{font-size:17px}.actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:18px}.button,button,select{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:8px 12px;min-height:36px}button,.button{font-weight:600;cursor:pointer;text-decoration:none;display:inline-block}button.primary{color:#fff;background:var(--accent);border-color:var(--accent)}a{color:var(--blue)}.warning{color:var(--alert);padding:12px;background:var(--soft);border-radius:6px}.notice{margin-top:12px;color:var(--muted);font-size:12px}a:focus-visible,button:focus-visible,select:focus-visible{outline:3px solid var(--blue);outline-offset:2px}
").Append(DashboardChrome.Css).Append("</style></head><body>");
        DashboardChrome.StartHeader(html);
        if (registrationPath != null) html.Append("<a class=\"nav-button\" href=\"").Append(E(DashboardChrome.WithTheme(registrationPath, theme))).Append("\">Registration activity</a>");
        if (policyPath != null) html.Append("<a class=\"nav-button\" href=\"").Append(E(DashboardChrome.WithTheme(policyPath, theme))).Append("\">Settings</a>");
        html.Append("<span class=\"nav-button\" aria-current=\"page\">Data retention</span></div></header><main><h1>Data retention</h1><p class=\"muted\">")
            .Append(demo ? "Test dashboard · changes reset on restart. No data is deleted." : "Applies to all schools in this reporting deployment. Changes take effect when scheduled cleanup runs.")
            .Append("</p><section class=\"panel\">");
        if (reduction.HasValue)
        {
            html.Append("<h2>Shorten registration history?</h2><p>Keep registrations for <strong>").Append(N(reduction.Value))
                .Append(" days</strong> instead of ").Append(N(active.DetailDays)).Append(" days.</p>")
                .Append("<p class=\"warning\">Older registration records will be eligible for permanent deletion at the next cleanup. Export anything you need first. Changing this setting will not restore deleted records.</p>")
                .Append("<form method=\"post\">").Append(token).Append(Hidden("operation", "confirm")).Append(Hidden("confirm", "yes"))
                .Append(Hidden("preview", preview ?? throw new InvalidOperationException("Missing preview.")))
                .Append("<div class=\"actions\"><a class=\"button\" href=\"").Append(E(DashboardChrome.WithTheme(path, theme)))
                .Append("\">Cancel</a><button type=\"submit\" class=\"primary\">Confirm change</button></div></form>");
        }
        else
        {
            html.Append("<h2>History settings</h2><form method=\"post\">").Append(token).Append(Hidden("operation", "save"))
                .Append(Hidden("version", N(active.Version))).Append("<div class=\"setting\"><label for=\"days\">Keep registration history for</label><select id=\"days\" name=\"days\">");
            foreach (int days in new[] { 30, 60, 90, 180, 365, active.DetailDays }.Distinct().OrderBy(x => x))
            {
                html.Append("<option value=\"").Append(N(days)).Append("\"").Append(days == active.DetailDays ? " selected" : "")
                    .Append(">").Append(N(days)).Append(days == 30 ? " days (default)" : " days").Append("</option>");
            }
            html.Append("</select><p class=\"muted\">Records older than the selected number of days are removed during scheduled cleanup.</p></div>")
                .Append("<div class=\"setting\"><span>Chart history</span><strong>").Append(N(active.AnalyticsMonths))
                .Append(" months</strong><p class=\"muted\">Chart totals stay longer and do not include contact details.</p></div>")
                .Append("<div class=\"actions\"><button type=\"submit\" class=\"primary\">Save changes</button></div></form>")
                .Append("<p class=\"notice\">Current setting: ").Append(N(active.DetailDays)).Append(" days. Saving does not delete records or start a cleanup job.</p>");
        }
        return html.Append("</section></main></body></html>").ToString();
    }
}
