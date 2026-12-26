using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.Features;
using SpamShield.Events;
using SpamShield.Policies;

namespace SpamShield.Dashboard;

/// <summary>Reference staff policy admin. Bind a single trusted scope and distinct management authorization.
/// Never bind the scope, mode or actor from request data.</summary>
public static class PolicyPage
{
    public static void MapProtectedPolicyDashboard(this IEndpointRouteBuilder endpoints, string path,
        string authorizationPolicy, DetectorPolicyManager manager, ShieldMode hostMode,
        IRegistrationReportReader? scopedReporting = null)
    {
        if (string.IsNullOrWhiteSpace(authorizationPolicy))
            throw new ArgumentException("A dedicated policy-management authorization policy is required.", nameof(authorizationPolicy));
        ArgumentNullException.ThrowIfNull(manager);
        if (string.IsNullOrEmpty(path) || path[0] != '/' || path.StartsWith("//", StringComparison.Ordinal) ||
            path.Any(c => char.IsControl(c) || c is '\\' or '?' or '#' or '{' or '}') ||
            !Enum.IsDefined(typeof(ShieldMode), hostMode))
            throw new ArgumentException("Expected a fixed local policy path and valid host mode.");
        endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http =>
            Handle(http, manager, hostMode, scopedReporting, path, false))).RequireAuthorization(authorizationPolicy);
        endpoints.MapPost(path, (Func<HttpContext, Task<IResult>>)(http =>
            Handle(http, manager, hostMode, scopedReporting, path, false))).RequireAuthorization(authorizationPolicy);
    }

    // Synthetic loopback demo only. Never map this route in a real application.
    internal static void MapDemoPolicyDashboard(this IEndpointRouteBuilder endpoints, string path,
        DetectorPolicyManager manager, ShieldMode hostMode, IRegistrationReportReader reporting)
    {
        endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, manager, hostMode, reporting, path, true)));
        endpoints.MapPost(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, manager, hostMode, reporting, path, true)));
    }

    private sealed record Ticket(string Actor, long ExpectedVersion, string Payload, long? RestoreVersion);

    private static async Task<IResult> Handle(HttpContext http, DetectorPolicyManager manager, ShieldMode mode,
        IRegistrationReportReader? reporting, string path, bool demo)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
        http.Response.Headers["X-Frame-Options"] = "DENY";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        if (demo && (http.Connection.RemoteIpAddress == null || !System.Net.IPAddress.IsLoopback(http.Connection.RemoteIpAddress)))
            return Results.StatusCode(403);
        string? actor = demo ? "synthetic-local-admin" :
            http.User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? http.User.FindFirst("sub")?.Value;
        if ((!demo && http.User.Identity?.IsAuthenticated != true) || string.IsNullOrWhiteSpace(actor))
            return Results.StatusCode(403);
        try { DetectorPolicyRevision.ValidateActor(actor); }
        catch (ArgumentException) { return Results.StatusCode(403); }

        var ct = http.RequestAborted;
        try
        {
            var antiforgery = http.RequestServices.GetRequiredService<IAntiforgery>();
            var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector("SpamShield.PolicyPreview.v1").CreateProtector(path).CreateProtector(manager.BindingKey).ToTimeLimitedDataProtector();
            if (HttpMethods.IsGet(http.Request.Method))
            {
                var current = await manager.RefreshAsync(ct);
                var history = await manager.ReadHistoryAsync(ct);
                return Html(Render(current, history, Token(antiforgery, http), mode, demo));
            }

            // Bound form parsing and accept only standard same-origin HTML forms.
            const int maxBody = 16 * 1024;
            if (http.Request.ContentLength > maxBody ||
                http.Request.ContentType?.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) != true)
                return Results.Text("Invalid policy form.", statusCode: 400);
            var limit = http.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (limit != null && !limit.IsReadOnly && (limit.MaxRequestBodySize == null || limit.MaxRequestBodySize > maxBody))
                limit.MaxRequestBodySize = maxBody;
            await antiforgery.ValidateRequestAsync(http);
            var form = await http.Request.ReadFormAsync(ct);
            var active = await manager.RefreshAsync(ct);
            string operation = Value(form, "operation");
            if (operation == "publish")
            {
                if (Value(form, "confirm") != "yes") throw new ArgumentException("Explicit confirmation required.");
                var ticket = JsonSerializer.Deserialize<Ticket>(protector.Unprotect(Value(form, "preview")))
                    ?? throw new ArgumentException("Invalid preview.");
                if (ticket.Actor != actor || ticket.ExpectedVersion != active.Version) throw new PolicyConflictException();
                var policy = DetectorPolicy.Decode(ticket.Payload);
                await manager.PublishAsync(active.Version, policy, actor, ticket.RestoreVersion, ct);
                // POST/redirect/GET avoids resubmission when refreshing.
                return Results.Redirect(path);
            }
            if (operation != "preview" && operation != "restore") throw new ArgumentException("Unknown policy action.");
            if (ParseLong(Value(form, "version")) != active.Version) throw new PolicyConflictException();
            long? restore = null;
            DetectorPolicy draft;
            if (operation == "restore")
            {
                restore = ParseLong(Value(form, "target"));
                if (restore >= active.Version) throw new ArgumentException("Choose an earlier revision.");
                var prior = await manager.ReadVersionAsync(restore.Value, ct) ?? throw new ArgumentException("Unknown policy revision.");
                if (prior.Scope != active.Scope) throw new InvalidOperationException("Policy scope mismatch.");
                draft = prior.Policy;
            }
            else draft = ParsePolicy(form);
            if (restore == null && draft.Encode() == active.Policy.Encode()) throw new ArgumentException("No policy changes to preview.");
            string impact = await PreviewImpact(reporting, active.Policy, draft, ct);
            string preview = protector.Protect(JsonSerializer.Serialize(new Ticket(actor, active.Version, draft.Encode(), restore)),
                TimeSpan.FromMinutes(10));
            return Html(RenderPreview(active, draft, restore, mode, demo, impact, preview, Token(antiforgery, http)));
        }
        catch (AntiforgeryValidationException) { return Results.Text("Invalid or expired form token. Reload the policy page.", statusCode: 400); }
        catch (PolicyConflictException) { return Results.Text("Policy changed. Reload the policy page and preview again.", statusCode: 409); }
        catch (CryptographicException) { return Results.Text("Invalid or expired preview. Reload the policy page.", statusCode: 400); }
        catch (JsonException) { return Results.Text("Invalid preview. Reload the policy page.", statusCode: 400); }
        catch (ArgumentException) { return Results.Text("Invalid policy change. Reload the page, check the selected rules and preview again.", statusCode: 400); }
        catch (BadHttpRequestException) { return Results.Text("Invalid policy form.", statusCode: 400); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            // Do not expose storage errors or claim a write failed when commit status is uncertain.
            return Results.Text("Policy storage is unavailable or the update could not be confirmed. Reload to verify the active revision before retrying.", statusCode: 503);
        }
    }

    private static string Token(IAntiforgery antiforgery, HttpContext http)
    {
        var tokens = antiforgery.GetAndStoreTokens(http);
        return Hidden(tokens.FormFieldName, tokens.RequestToken ?? throw new InvalidOperationException("Missing form token."));
    }

    private static DetectorPolicy ParsePolicy(IFormCollection form)
    {
        string raw = Value(form, "threshold");
        int? threshold = raw.Length == 0 ? null : ParseInt(raw);
        var rules = new List<RuleOverride>();
        foreach (var reason in DetectorPolicy.EditableReasons)
        {
            string actionText = Value(form, "a" + (int)reason);
            if (actionText == "Default") continue;
            if (!Enum.TryParse<RuleAction>(actionText, false, out var action) || action.ToString() != actionText)
                throw new ArgumentException("Invalid action.");
            int score = action is RuleAction.LogOnly or RuleAction.Disabled ? 0 : ParseInt(Value(form, "s" + (int)reason));
            rules.Add(new RuleOverride(reason, action, score));
        }
        return new DetectorPolicy(threshold, rules);
    }

    private static string Value(IFormCollection form, string key)
    {
        if (!form.TryGetValue(key, out var values) || values.Count != 1) throw new ArgumentException("Missing or duplicate form field.");
        return values[0] ?? "";
    }
    private static int ParseInt(string value) => int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int n)
        ? n : throw new ArgumentException("Invalid score.");
    private static long ParseLong(string value) => long.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out long n)
        ? n : throw new ArgumentException("Invalid revision.");

    private static string RuleText(DetectorPolicy policy, ReasonCode reason) =>
        policy.Overrides.TryGetValue(reason, out var rule) ? rule.Action + " · " + rule.Score.ToString(CultureInfo.InvariantCulture) : "Host default";
    private static string Threshold(DetectorPolicy policy) => policy.ReviewThreshold?.ToString(CultureInfo.InvariantCulture) ?? "Host default";
    private static ReasonCode[] Changed(DetectorPolicy current, DetectorPolicy draft) =>
        DetectorPolicy.EditableReasons.Where(reason => RuleText(current, reason) != RuleText(draft, reason)).ToArray();

    // Historical findings are transformed by their original policy, so this is exposure evidence,
    // not a counterfactual prediction. No contacts, detector execution, or velocity mutations.
    private static async Task<string> PreviewImpact(IRegistrationReportReader? reader, DetectorPolicy current,
        DetectorPolicy draft, CancellationToken ct)
    {
        if (reader == null) return "No scoped reporting reader configured. Historical impact is unavailable.";
        var changed = Changed(current, draft);
        bool thresholdChanged = current.ReviewThreshold != draft.ReviewThreshold;
        if (!thresholdChanged && changed.Length == 0) return "No rule or threshold differences from the active revision.";
        var until = RegistrationReportQuery.Hour(DateTimeOffset.UtcNow).AddHours(1);
        try
        {
            var report = await reader.ReadAsync(new RegistrationReportQuery(until.AddDays(-30), until,
                reasons: thresholdChanged ? null : changed.Select(r => r.ToString()), pageSize: 1), ct);
            long count = report.MatchingDetails ?? report.Rows.Count;
            return count.ToString("N0", CultureInfo.InvariantCulture) +
                (count >= RegistrationReportQuery.MaxCount || (!report.MatchingDetails.HasValue && report.HasMore) ? "+" : "") +
                " retained matching attempts in the last 30 days" +
                (thresholdChanged ? " (any retained outcome because the review threshold changes)." : " with at least one changed recorded reason.");
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return "Historical impact is unavailable. The reporting query could not be completed."; }
    }

    private static IResult Html(string content) => Results.Content(content, "text/html; charset=utf-8");
    private static string E(string value) => HtmlEncoder.Default.Encode(value);
    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
    private static string Hidden(string key, string value) => "<input type=\"hidden\" name=\"" + E(key) + "\" value=\"" + E(value) + "\">";

    private static StringBuilder Start(DetectorPolicyRevision current, ShieldMode mode, bool demo)
    {
        var html = new StringBuilder(@"<!doctype html><html lang=""en""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1""><title>SpamShield | Detection policy</title><style>
:root{color-scheme:light dark;--bg:#f4f6f9;--panel:#fff;--text:#26354a;--muted:#627189;--line:#dfe5ed;--soft:#edf2f7;--accent:#23578c;--blue:#235d9c;--alert:#8a5510}@media(prefers-color-scheme:dark){:root{--bg:#121a27;--panel:#1c2635;--text:#e7eef9;--muted:#a4b4ca;--line:#37465c;--soft:#263344;--accent:#1b3a5c;--blue:#90bbef;--alert:#f3c777}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Arial,sans-serif}header{background:var(--accent);color:#fff;padding:16px max(22px,calc((100% - 1300px)/2 + 22px));font-size:20px;font-weight:700;white-space:nowrap}main{max-width:1300px;margin:auto;padding:25px 22px 40px}h1{font-size:25px;margin:0 0 4px}h2{font-size:17px;margin:0 0 12px}p{margin:6px 0}.muted{color:var(--muted)}.panel{margin-top:16px;padding:18px;background:var(--panel);border:1px solid var(--line);border-radius:9px}.summary{display:flex;gap:32px;flex-wrap:wrap}.summary span{display:block;color:var(--muted);font-size:12px}.summary strong{font-size:18px}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;min-width:580px}th,td{text-align:left;border-bottom:1px solid var(--line);padding:10px 12px;vertical-align:middle}th{color:var(--muted);background:var(--soft);font-size:12px}td small{display:block;color:var(--muted)}select,input,button,.button{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:8px 11px}input[type=number]{width:100px}select{width:145px}button,.button{font-weight:600;cursor:pointer;text-decoration:none;display:inline-block}button.primary{color:#fff;background:var(--accent);border-color:var(--accent)}a{color:var(--blue)}.actions{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-top:14px}.warning{color:var(--alert)}.locked{color:var(--muted);padding:12px;background:var(--soft);border-radius:6px}.restore{display:inline-block}code{overflow-wrap:anywhere}input:focus-visible,select:focus-visible,button:focus-visible,a:focus-visible{outline:3px solid var(--blue);outline-offset:2px}@media(max-width:650px){main{padding:15px 12px}.panel{padding:12px}.summary{gap:15px}}
</style></head><body><header>SpamShield</header><main><h1>Detection policy</h1><p class=""muted"">");
        html.Append(demo ? "Synthetic local preview · changes reset on restart" : "Authorized administration · scope: " + E(current.Scope))
            .Append("</p><section class=\"panel summary\"><div><span>Active revision</span><strong>")
            .Append(current.Version == 0 ? "Host defaults" : "Version " + Number(current.Version))
            .Append("</strong></div><div><span>Host mode (read-only)</span><strong>").Append(E(mode.ToString()))
            .Append("</strong></div><div><span>Review threshold</span><strong>").Append(E(Threshold(current.Policy)))
            .Append("</strong></div></section>");
        if (mode == ShieldMode.Monitor) html.Append("<p class=\"muted\">Monitor reports recommendations but never enforces a detector block or review.</p>");
        return html;
    }

    private static string Render(DetectorPolicyRevision current, IReadOnlyList<DetectorPolicyRevision> history,
        string token, ShieldMode mode, bool demo)
    {
        var html = Start(current, mode, demo);
        if (demo) html.Append("<p><a href=\"/spamshield\">Registration activity</a></p>");
        html.Append("<section class=\"panel\"><h2>Detection rules</h2><form method=\"post\">")
            .Append(token).Append(Hidden("operation", "preview")).Append(Hidden("version", Number(current.Version)))
            .Append("<label>Review threshold <input type=\"number\" name=\"threshold\" min=\"1\" max=\"100\" placeholder=\"Default\" value=\"")
            .Append(current.Policy.ReviewThreshold?.ToString(CultureInfo.InvariantCulture) ?? "").Append("\"></label><p class=\"muted\">Leave blank to use the host threshold. Points apply to Score, Review and Block; Log only and Disabled contribute zero.</p>")
            .Append("<div class=\"scroll\"><table><thead><tr><th>Rule</th><th>Action</th><th>Points</th></tr></thead><tbody>");
        foreach (var reason in DetectorPolicy.EditableReasons)
        {
            bool overridden = current.Policy.Overrides.TryGetValue(reason, out var rule);
            int defaultScore = reason == ReasonCode.DisposableEmailDomain ? 65 :
                reason == ReasonCode.RecentlyRegisteredDomain ? 20 : reason == ReasonCode.RegistrationVelocity ? 40 : 35;
            string selected = overridden ? rule!.Action.ToString() : "Default";
            html.Append("<tr><td>").Append(E(ReasonLabel(reason))).Append("<small>").Append(reason).Append("</small></td><td><select aria-label=\"Action for ")
                .Append(E(reason.ToString())).Append("\" name=\"a").Append((int)reason).Append("\">");
            Option("Default", "Host default");
            foreach (var action in Enum.GetValues<RuleAction>())
                if (action != RuleAction.Block || DetectorPolicy.CanBlock(reason)) Option(action.ToString(), action == RuleAction.LogOnly ? "Log only" : action.ToString());
            html.Append("</select></td><td><input aria-label=\"Points for ").Append(reason).Append("\" name=\"s").Append((int)reason)
                .Append("\" type=\"number\" min=\"0\" max=\"100\" value=\"").Append(overridden ? rule!.Score : defaultScore).Append("\" required></td></tr>");
            void Option(string value, string label) => html.Append("<option value=\"").Append(E(value)).Append("\"")
                .Append(selected == value ? " selected" : "").Append(">").Append(E(label)).Append("</option>");
        }
        html.Append("</tbody></table></div><p class=\"locked\"><strong>Locked:</strong> Required contact fields, invalid format, reserved numbers, infrastructure diagnostics, host mode and verification guard quotas cannot be modified here.</p><div class=\"actions\"><button class=\"primary\" type=\"submit\">Preview changes</button></div></form></section>");
        html.Append("<section class=\"panel\"><h2>Revision history</h2><div class=\"scroll\"><table><thead><tr><th>Revision</th><th>Actor</th><th>Time (UTC)</th><th>Change</th><th></th></tr></thead><tbody>");
        foreach (var revision in history)
        {
            html.Append("<tr><td>").Append(revision.Version == 0 ? "Host defaults" : Number(revision.Version))
                .Append(revision.Version == current.Version ? " (active)" : "").Append("</td><td>").Append(E(revision.Actor))
                .Append("</td><td>").Append(revision.Version == 0 ? "—" : E(revision.CreatedUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)))
                .Append("</td><td>").Append(revision.RestoredFrom.HasValue ? "Restored " + Number(revision.RestoredFrom.Value) : revision.Version == 0 ? "Initial" : "Published")
                .Append("</td><td>");
            if (revision.Version < current.Version)
                RestoreForm(revision.Version, "Preview restore");
            html.Append("</td></tr>");
        }
        html.Append("</tbody></table></div><div class=\"actions\">");
        if (current.Version > 0 && history.All(r => r.Version != 0)) RestoreForm(0, "Preview host defaults");
        if (current.Version > 0)
            html.Append("<form method=\"post\" class=\"actions\">").Append(token).Append(Hidden("operation", "restore"))
                .Append(Hidden("version", Number(current.Version))).Append("<label>Earlier revision <input type=\"number\" name=\"target\" min=\"0\" max=\"")
                .Append(Number(current.Version - 1)).Append("\" required></label><button type=\"submit\">Preview restore</button></form>");
        html.Append("</div><p class=\"muted\">Restoring a revision creates a new version. The previous history remains intact.</p></section></main></body></html>");
        return html.ToString();

        void RestoreForm(long target, string label) => html.Append("<form class=\"restore\" method=\"post\">").Append(token)
            .Append(Hidden("operation", "restore")).Append(Hidden("version", Number(current.Version)))
            .Append(Hidden("target", Number(target))).Append("<button type=\"submit\">").Append(E(label)).Append("</button></form>");
    }

    private static string RenderPreview(DetectorPolicyRevision current, DetectorPolicy draft, long? restore,
        ShieldMode mode, bool demo, string impact, string preview, string token)
    {
        var html = Start(current, mode, demo);
        html.Append("<section class=\"panel\"><h2>").Append(restore.HasValue ? "Preview restore of revision " + Number(restore.Value) : "Preview changes")
            .Append("</h2><p class=\"warning\">Nothing has been applied. Publishing changes future detector recommendations in this scope only.</p><div class=\"scroll\"><table><thead><tr><th>Setting</th><th>Current</th><th>Proposed</th></tr></thead><tbody>");
        if (draft.ReviewThreshold != current.Policy.ReviewThreshold)
            Row("Review threshold", Threshold(current.Policy), Threshold(draft));
        foreach (var reason in Changed(current.Policy, draft)) Row(ReasonLabel(reason), RuleText(current.Policy, reason), RuleText(draft, reason));
        html.Append("</tbody></table></div></section><section class=\"panel\"><h2>Observed historical impact</h2><p>")
            .Append(E(impact)).Append("</p><p class=\"muted\">Not a prediction of blocked or allowed registrations. Older or disabled findings may not have been recorded, and historical decisions are not replayed.</p>")
            .Append("<form method=\"post\">").Append(token).Append(Hidden("operation", "publish")).Append(Hidden("preview", preview))
            .Append("<label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required> I have reviewed these changes and want to publish a new revision.</label><div class=\"actions\"><button class=\"primary\" type=\"submit\">Publish revision</button><a class=\"button\" href=\"?\">Cancel</a></div></form></section></main></body></html>");
        return html.ToString();

        void Row(string label, string oldValue, string newValue) => html.Append("<tr><td>").Append(E(label)).Append("</td><td>")
            .Append(E(oldValue)).Append("</td><td>").Append(E(newValue)).Append("</td></tr>");
    }

    private static string ReasonLabel(ReasonCode reason) => reason switch
    {
        ReasonCode.Nanp555Exchange => "North American 555 exchange (confirmed region)",
        ReasonCode.PossibleNanp555Exchange => "Possible 555 exchange (unknown region)",
        ReasonCode.DomainExplicitlyRejectsMail => "Email domain explicitly rejects mail",
        _ => System.Text.RegularExpressions.Regex.Replace(reason.ToString(), "(?<!^)([A-Z])", " $1")
    };
}
