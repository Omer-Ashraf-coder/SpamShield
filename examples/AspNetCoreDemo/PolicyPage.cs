using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http.Features;
using SpamShield.Events;
using SpamShield.Policies;

namespace SpamShield.Dashboard;

/// <summary>Reference staff policy admin. Bind a single trusted scope and distinct management authorization.
/// Never bind the scope or actor from request data. Mode editing requires explicit host opt-in.</summary>
public static class PolicyPage
{
    // Keep the enhancement self-contained and allow only this exact script through CSP.
    private static readonly string UnsavedChangesScript = @"(() => {
    const form = document.getElementById('policy-edit-form');
    const bar = document.getElementById('policy-review-bar');
    const reset = document.getElementById('policy-reset');
    const label = document.getElementById('policy-unsaved-label');
    if (!form || !bar || !reset || !label) return;
    const fields = Array.from(form.querySelectorAll('input[type=radio],input[type=number],select'));
    const changed = field => {
        if (field.type === 'radio') return field.checked !== field.defaultChecked;
        if (field.tagName === 'SELECT')
            return Array.from(field.options).some(option => option.selected !== option.defaultSelected);
        return field.value !== field.defaultValue || field.validity.badInput;
    };
    const update = () => {
        const dirty = fields.some(changed);
        bar.hidden = !dirty;
        document.body.classList.toggle('policy-unsaved', dirty);
    };
    bar.classList.add('floating-review');
    reset.hidden = false;
    label.hidden = false;
    form.addEventListener('input', update);
    form.addEventListener('change', update);
    reset.addEventListener('click', () => {
        const firstChanged = fields.find(changed);
        form.reset();
        update();
        if (firstChanged) firstChanged.focus();
    });
    window.addEventListener('pageshow', update);
    update();
})();".Replace("\r\n", "\n");
    private static readonly string UnsavedChangesScriptHash =
        Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(UnsavedChangesScript)));

    public static void MapProtectedPolicyDashboard(this IEndpointRouteBuilder endpoints, string path,
        string authorizationPolicy, DetectorPolicyManager manager, SpamDetector detector,
        IRegistrationReportReader? scopedReporting = null, string? registrationPath = null, string? retentionPath = null,
        IReportingRetentionSettingsStore? retentionStore = null, string? retentionAuthorizationPolicy = null, string? modeAuthorizationPolicy = null)
    {
        if (string.IsNullOrWhiteSpace(authorizationPolicy))
            throw new ArgumentException("A dedicated policy-management authorization policy is required.", nameof(authorizationPolicy));
        if (modeAuthorizationPolicy != null &&
            (string.IsNullOrWhiteSpace(modeAuthorizationPolicy) || string.Equals(authorizationPolicy, modeAuthorizationPolicy, StringComparison.Ordinal)))
            throw new ArgumentException("Protection mode changes require a separate authorization policy.", nameof(modeAuthorizationPolicy));
        ArgumentNullException.ThrowIfNull(manager);
        ArgumentNullException.ThrowIfNull(detector);
        if (!DashboardChrome.IsLocalPath(path) || (registrationPath != null && !DashboardChrome.IsLocalPath(registrationPath)) ||
            (retentionPath != null && !DashboardChrome.IsLocalPath(retentionPath)))
            throw new ArgumentException("Expected fixed local dashboard paths.");
        if (retentionPath != null || retentionStore != null || retentionAuthorizationPolicy != null)
        {
            if (retentionPath == null || retentionStore == null || string.IsNullOrWhiteSpace(retentionAuthorizationPolicy))
                throw new ArgumentException("Inline retention requires its own store, route and authorization policy.");
        }
        endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http =>
            Handle(http, manager, detector, scopedReporting, path, false, registrationPath, retentionPath, retentionStore, retentionAuthorizationPolicy, modeAuthorizationPolicy))).RequireAuthorization(authorizationPolicy);
        endpoints.MapPost(path, (Func<HttpContext, Task<IResult>>)(http =>
            Handle(http, manager, detector, scopedReporting, path, false, registrationPath, retentionPath, retentionStore, retentionAuthorizationPolicy, modeAuthorizationPolicy))).RequireAuthorization(authorizationPolicy);
    }

    // Synthetic loopback demo only. Never map this route in a real application.
    internal static void MapDemoPolicyDashboard(this IEndpointRouteBuilder endpoints, string path,
        DetectorPolicyManager manager, SpamDetector detector, IRegistrationReportReader reporting, IReportingRetentionSettingsStore retentionStore)
    {
        endpoints.MapGet(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, manager, detector, reporting, path, true, "/spamshield", "/spamshield/retention", retentionStore, null, null)));
        endpoints.MapPost(path, (Func<HttpContext, Task<IResult>>)(http => Handle(http, manager, detector, reporting, path, true, "/spamshield", "/spamshield/retention", retentionStore, null, null)));
    }

    private sealed record Ticket(string Actor, long ExpectedVersion, string Payload, long? RestoreVersion);

    private static async Task<IResult> Handle(HttpContext http, DetectorPolicyManager manager, SpamDetector detector,
        IRegistrationReportReader? reporting, string path, bool demo, string? registrationPath, string? retentionPath, IReportingRetentionSettingsStore? retentionStore, string? retentionAuthorizationPolicy, string? modeAuthorizationPolicy)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'sha256-" + UnsavedChangesScriptHash + "'";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
        http.Response.Headers["X-Frame-Options"] = "DENY";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
        if (demo && (http.Connection.RemoteIpAddress == null || !System.Net.IPAddress.IsLoopback(http.Connection.RemoteIpAddress)))
            return Results.StatusCode(403);
        var identities = http.User.FindAll(ClaimTypes.NameIdentifier).Select(c => c.Value).Distinct(StringComparer.Ordinal).ToArray();
        if (identities.Length == 0) identities = http.User.FindAll("sub").Select(c => c.Value).Distinct(StringComparer.Ordinal).ToArray();
        string? actor = demo ? "synthetic-local-admin" : identities.Length == 1 ? identities[0] : null;
        if ((!demo && http.User.Identity?.IsAuthenticated != true) || string.IsNullOrWhiteSpace(actor))
            return Results.StatusCode(403);
        try { DetectorPolicyRevision.ValidateActor(actor); }
        catch (ArgumentException) { return Results.StatusCode(403); }

        var ct = http.RequestAborted;
        string theme = DashboardChrome.Theme(http.Request.Query["theme"].ToString());
        try
        {
            bool canChangeMode = detector.AllowsPolicyModeOverride && (demo || await CanChangeModeAsync());
            var antiforgery = http.RequestServices.GetRequiredService<IAntiforgery>();
            var protector = http.RequestServices.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector("SpamShield.PolicyPreview.v1").CreateProtector(path).CreateProtector(manager.BindingKey).ToTimeLimitedDataProtector();
            if (HttpMethods.IsGet(http.Request.Method))
            {
                var current = await manager.RefreshAsync(ct);
                var history = await manager.ReadHistoryAsync(ct);
                string token = Token(antiforgery, http);
                string? retentionPanel = await ReadRetentionPanel(token);
                return Html(Render(current, history, token, detector, demo, registrationPath, theme, retentionPanel: retentionPanel, canChangeMode: canChangeMode));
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
                if (active.Policy.ModeOverride != policy.ModeOverride && !canChangeMode) return Results.StatusCode(403);
                await manager.PublishAsync(active.Version, policy, actor, ticket.RestoreVersion, ct);
                // POST/redirect/GET avoids resubmission when refreshing.
                return Results.Redirect(DashboardChrome.WithTheme(path, theme));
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
            else draft = ParsePolicy(form, active.Policy);
            if (active.Policy.ModeOverride != draft.ModeOverride && !canChangeMode) return Results.StatusCode(403);
            if (restore == null && draft.Encode() == active.Policy.Encode())
            {
                var history = await manager.ReadHistoryAsync(ct);
                string token = Token(antiforgery, http);
                string? retentionPanel = await ReadRetentionPanel(token);
                return Html(Render(active, history, token, detector, demo, registrationPath, theme,
                    "No changes to review. Choose a different setting first. Your current settings are still active.", retentionPanel, canChangeMode));
            }
            string? impact = await PreviewImpact(reporting, active.Policy, draft, ct);
            string preview = protector.Protect(JsonSerializer.Serialize(new Ticket(actor, active.Version, draft.Encode(), restore)),
                TimeSpan.FromMinutes(10));
            return Html(RenderPreview(active, draft, restore, detector, demo, impact, preview, Token(antiforgery, http), registrationPath, theme));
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

        async Task<bool> CanChangeModeAsync()
        {
            if (modeAuthorizationPolicy == null) return false;
            // Inline secondary authorization uses the route's already authenticated principal.
            // A policy requiring a different authentication scheme must not grant access here.
            var policy = await http.RequestServices.GetRequiredService<IAuthorizationPolicyProvider>()
                .GetPolicyAsync(modeAuthorizationPolicy);
            return policy != null && policy.AuthenticationSchemes.Count == 0 &&
                (await http.RequestServices.GetRequiredService<IAuthorizationService>()
                    .AuthorizeAsync(http.User, http, policy.Requirements)).Succeeded;
        }

        async Task<string?> ReadRetentionPanel(string token)
        {
            if (retentionPath == null || retentionStore == null) return null;
            // Scoped detection-policy access is not deployment-wide retention access.
            if (!demo)
            {
                if (retentionAuthorizationPolicy == null) return null;
                var policy = await http.RequestServices.GetRequiredService<IAuthorizationPolicyProvider>()
                    .GetPolicyAsync(retentionAuthorizationPolicy);
                // Do not treat a principal authenticated for another scheme as a
                // retention admin. Alternate-scheme policies use the standalone route.
                if (policy == null || policy.AuthenticationSchemes.Count != 0 ||
                    !(await http.RequestServices.GetRequiredService<IAuthorizationService>()
                        .AuthorizeAsync(http.User, http, policy.Requirements)).Succeeded) return null;
            }
            try
            {
                var active = await retentionStore.ReadAsync(ct);
                if (active.DeploymentId != retentionStore.DeploymentId)
                    throw new InvalidOperationException("Retention deployment mismatch.");
                return RetentionPage.RenderSettingsPanel(active, token, retentionPath, theme, true, demo);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception)
            {
                // An unavailable optional settings store must not disable policy settings.
                return "<section class=\"panel\" id=\"retention\"><h2>Data retention</h2><p class=\"muted\">Retention settings are unavailable. Try again later.</p></section>";
            }
        }
    }

    private static string Token(IAntiforgery antiforgery, HttpContext http)
    {
        var tokens = antiforgery.GetAndStoreTokens(http);
        return Hidden(tokens.FormFieldName, tokens.RequestToken ?? throw new InvalidOperationException("Missing form token."));
    }

    private static DetectorPolicy ParsePolicy(IFormCollection form, DetectorPolicy active)
    {
        ShieldMode? mode = active.ModeOverride;
        if (form.ContainsKey("mode"))
            mode = Value(form, "mode") switch
            {
                "Default" => null,
                "Monitor" => ShieldMode.Monitor,
                "Enforce" => ShieldMode.Enforce,
                _ => throw new ArgumentException("Invalid protection mode.")
            };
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
        return new DetectorPolicy(mode, threshold, rules);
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
    private static string ModeText(DetectorPolicy policy, SpamDetector detector) =>
        detector.GetEffectiveMode(policy) + (policy.ModeOverride.HasValue && detector.AllowsPolicyModeOverride ? "" : " (host default)");
    private static string Threshold(DetectorPolicy policy, SpamDetector detector) =>
        policy.ReviewThreshold.HasValue ? Number(policy.ReviewThreshold.Value) : Number(detector.DefaultReviewThreshold) + " (host default)";
    private static string DefaultRuleText(DetectorPolicy policy, ReasonCode reason, SpamDetector detector)
    {
        var rule = detector.GetDefaultRule(reason, policy);
        return rule.Action + " · +" + Number(rule.Score);
    }
    private static string RuleDisplay(DetectorPolicy policy, ReasonCode reason, SpamDetector detector) =>
        policy.Overrides.ContainsKey(reason) ? RuleText(policy, reason) : "Host default (" + DefaultRuleText(policy, reason, detector) + ")";
    private static ReasonCode[] Changed(DetectorPolicy current, DetectorPolicy draft) =>
        DetectorPolicy.EditableReasons.Where(reason => RuleText(current, reason) != RuleText(draft, reason)).ToArray();

    // Historical findings are transformed by their original policy, so this is exposure evidence,
    // not a counterfactual prediction. No contacts, detector execution, or velocity mutations.
    private static async Task<string?> PreviewImpact(IRegistrationReportReader? reader, DetectorPolicy current,
        DetectorPolicy draft, CancellationToken ct)
    {
        var changed = Changed(current, draft);
        // A mode or threshold change alone has no specific warning to count.
        if (changed.Length == 0) return null;
        if (reader == null) return "Registration history is not available.";
        var until = RegistrationReportQuery.Hour(DateTimeOffset.UtcNow).AddHours(1);
        try
        {
            var report = await reader.ReadAsync(new RegistrationReportQuery(until.AddDays(-30), until,
                reasons: changed.Select(r => r.ToString()), pageSize: 1), ct);
            long count = report.MatchingDetails ?? report.Rows.Count;
            string countText = count.ToString("N0", CultureInfo.InvariantCulture) +
                (count >= RegistrationReportQuery.MaxCount || (!report.MatchingDetails.HasValue && report.HasMore) ? "+" : "");
            return countText + (countText == "1" ? " saved attempt" : " saved attempts") +
                " in the last 30 days had at least one of the warnings you are changing.";
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception) { return "Registration history is temporarily unavailable."; }
    }

    private static IResult Html(string content) => Results.Content(content, "text/html; charset=utf-8");
    private static string E(string value) => HtmlEncoder.Default.Encode(value);
    private static string Number(long value) => value.ToString(CultureInfo.InvariantCulture);
    private static string Hidden(string key, string value) => "<input type=\"hidden\" name=\"" + E(key) + "\" value=\"" + E(value) + "\">";

    private static StringBuilder Start(DetectorPolicyRevision current, SpamDetector detector, bool demo, string? registrationPath, string theme)
    {
        var html = new StringBuilder("<!doctype html><html lang=\"en\" data-theme=\"").Append(theme).Append(@"""><head><meta charset=""utf-8""><meta name=""viewport"" content=""width=device-width,initial-scale=1""><title>SpamShield | Detection policy</title><style>
:root{color-scheme:light;--bg:#f4f6f9;--panel:#fff;--text:#26354a;--muted:#4e5d72;--line:#dfe5ed;--soft:#edf2f7;--accent:#23578c;--blue:#235d9c;--alert:#8a5510}html[data-theme=dark]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--text:#e7eef9;--muted:#a4b4ca;--line:#37465c;--soft:#263344;--accent:#1b3a5c;--blue:#90bbef;--alert:#f3c777}@media(prefers-color-scheme:dark){html[data-theme=auto]{color-scheme:dark;--bg:#121a27;--panel:#1c2635;--text:#e7eef9;--muted:#a4b4ca;--line:#37465c;--soft:#263344;--accent:#1b3a5c;--blue:#90bbef;--alert:#f3c777}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Arial,sans-serif}h1{font-size:25px;margin:0 0 4px}h2{font-size:17px;margin:0 0 12px}p{margin:6px 0}.muted{color:var(--muted)}.panel{margin-top:16px;padding:18px;background:var(--panel);border:1px solid var(--line);border-radius:9px}.summary{display:flex;gap:32px;flex-wrap:wrap}.summary span{display:block;color:var(--muted);font-size:12px}.summary strong{font-size:18px}.scroll:focus-visible{outline:3px solid var(--blue);outline-offset:-3px}.scroll{overflow:auto}table{border-collapse:collapse;width:100%;min-width:580px}th,td{text-align:left;border-bottom:1px solid var(--line);padding:10px 12px;vertical-align:middle}th{color:var(--muted);background:var(--soft);font-size:12px}td small{display:block;color:var(--muted)}select,input,button,.button{font:inherit;color:var(--text);background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:8px 11px}input[type=number]{width:100px}.retention-field{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.retention-field input[type=number]{width:90px}.threshold-field{display:inline-flex;align-items:center;gap:12px;flex-wrap:wrap}.threshold-field input::placeholder{color:var(--muted);opacity:1}select{width:145px}button,.button{font-weight:600;cursor:pointer;text-decoration:none;display:inline-block}button.primary{color:#fff;background:var(--accent);border-color:var(--accent)}a{color:var(--blue)}.actions{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin-top:14px}.warning{color:var(--alert)}.locked{color:var(--muted);padding:12px;background:var(--soft);border-radius:6px}.restore{display:inline-block}code{overflow-wrap:anywhere}input:focus-visible,select:focus-visible,button:focus-visible,a:focus-visible{outline:3px solid var(--blue);outline-offset:2px}@media(max-width:650px){.panel{padding:12px}.summary{gap:15px}}
.mode-options{border:0;padding:0;margin:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:10px}.mode-options legend{margin-bottom:10px;color:var(--muted)}.mode-option{display:flex;align-items:flex-start;gap:10px;border:1px solid var(--line);border-radius:7px;padding:12px;cursor:pointer}.mode-option:has(input:checked){border-color:var(--blue);background:var(--soft)}.mode-option input{margin-top:4px}.mode-option small{display:block;color:var(--muted);margin-top:4px}.notice{margin:16px 0 0;padding:12px 14px;border-radius:6px;border:1px solid var(--blue);background:var(--soft)}.action-key{margin:14px 0 18px;padding:12px 14px;background:var(--soft);border-radius:6px}.action-key>summary{font-weight:700;cursor:pointer}.action-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px 18px;margin-top:12px}.action-grid strong{display:block}.action-grid p{margin:3px 0}.rule-info summary{cursor:pointer;list-style:none;display:flex;align-items:center;gap:8px}.rule-info summary::-webkit-details-marker{display:none}.info-icon{display:inline-grid;place-items:center;flex:0 0 18px;height:18px;border:1px solid var(--blue);border-radius:50%;color:var(--blue);font-size:12px;font-weight:700}.rule-info p{max-width:420px;margin:8px 0;color:var(--muted)}.baseline{white-space:nowrap;color:var(--muted)}summary:focus-visible{outline:3px solid var(--blue);outline-offset:2px}@media(max-width:850px){.action-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:540px){.action-grid{grid-template-columns:1fr}}
.policy-review-message strong{display:block}.policy-review-message strong[hidden],#policy-reset[hidden],#policy-review-bar[hidden]{display:none!important}
.floating-review{position:fixed;z-index:10;left:50%;bottom:max(16px,env(safe-area-inset-bottom));transform:translateX(-50%);width:calc(100% - 32px);max-width:900px;margin:0;padding:14px 16px;background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--blue);border-radius:10px;box-shadow:0 8px 30px #0004;display:flex;align-items:center;justify-content:space-between;gap:14px}
.policy-review-buttons{display:flex;align-items:center;gap:8px;flex-wrap:wrap}.policy-unsaved main{padding-bottom:160px}
@media(max-width:540px){.floating-review{width:calc(100% - 24px);flex-direction:column;align-items:stretch;gap:8px;padding:12px}.policy-review-buttons{justify-content:flex-end}.policy-unsaved main{padding-bottom:200px}}
").Append(DashboardChrome.Css).Append("</style></head><body>");
        DashboardChrome.SettingsHeader(html, registrationPath, theme);
        html.Append("<main>");
        DashboardChrome.ProtectionBanner(html, detector.GetEffectiveMode(current.Policy));
        html.Append("<h1>Detection policy</h1><p class=\"muted\">");
        html.Append(demo ? "Test dashboard · changes reset when the app restarts" : "Manage spam detection settings for: " + E(current.Scope))
            .Append("</p><section class=\"panel summary\"><div><span>Current settings</span><strong>")
            .Append(current.Version == 0 ? "Host defaults" : "Version " + Number(current.Version))
            .Append("</strong></div><div><span>Protection mode</span><strong>").Append(E(ModeText(current.Policy, detector)))
            .Append("</strong></div><div><span>Review threshold</span><strong>").Append(E(Threshold(current.Policy, detector)))
            .Append("</strong></div></section>");
        if (detector.GetEffectiveMode(current.Policy) == ShieldMode.Monitor) html.Append("<p class=\"muted\">Monitor shows what SpamShield would recommend without enforcing it.</p>");
        else html.Append("<p class=\"muted\">Enforce applies the detector’s recommendation. Your app handles the next step.</p>");
        return html;
    }

    private static string Render(DetectorPolicyRevision current, IReadOnlyList<DetectorPolicyRevision> history,
        string token, SpamDetector detector, bool demo, string? registrationPath, string theme, string? notice = null, string? retentionPanel = null, bool canChangeMode = false)
    {
        var html = Start(current, detector, demo, registrationPath, theme);
        if (retentionPanel != null) html.Append(retentionPanel);
        if (notice != null) html.Append("<p role=\"status\" class=\"notice\">").Append(E(notice)).Append("</p>");
        html.Append("<form id=\"policy-edit-form\" method=\"post\">").Append(token).Append(Hidden("operation", "preview")).Append(Hidden("version", Number(current.Version)));
        html.Append("<section class=\"panel\"><h2>Protection mode</h2>");
        if (canChangeMode)
        {
            html.Append("<fieldset class=\"mode-options\"><legend>Choose how SpamShield handles registrations</legend>");
            ModeOption("Default", "Host default (" + detector.Mode + ")", "Use the app’s configured mode.");
            ModeOption("Monitor", "Monitor", "Log what SpamShield would recommend without blocking or holding registrations.");
            ModeOption("Enforce", "Enforce", "Apply SpamShield’s recommendations. Flagged registrations may need extra checks.");
            html.Append("</fieldset><p class=\"muted\">Verification-code limits and other app security checks stay on in both modes.</p><p class=\"muted\">Changes take effect after you review and confirm them.</p>");
        }
        else html.Append("<p class=\"muted\">You do not have permission to change protection mode here. You can still edit the detection rules.</p>");
        html.Append("</section><section class=\"panel\"><h2>Detection rules</h2>")
            .Append("<label class=\"threshold-field\">Review threshold <input type=\"number\" name=\"threshold\" min=\"1\" max=\"100\" aria-describedby=\"threshold-help\" placeholder=\"")
            .Append(Number(detector.DefaultReviewThreshold)).Append("\" value=\"")
            .Append(current.Policy.ReviewThreshold?.ToString(CultureInfo.InvariantCulture) ?? "")
            .Append("\"></label><p id=\"threshold-help\" class=\"muted\">Host default: ").Append(Number(detector.DefaultReviewThreshold))
            .Append(" points. Leave blank to keep the default. At or above this score, SpamShield recommends Review. Block rules take priority.</p>");
        AppendActionKey(html);
        html.Append("<p class=\"muted\">Select a rule for an example. An unfamiliar local phone format adds no points by default if your app has not set a North American region. Other suspicious phone patterns can still add points. If both phone fields raise these warnings, only the highest score counts. Host default, Log only and Disabled ignore edits to the points field.</p>")
            .Append("<div class=\"scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Detection rules table\"><table><thead><tr><th>Rule</th><th>Default action &amp; points</th><th>Action</th><th>Points</th></tr></thead><tbody>");
        foreach (var reason in DetectorPolicy.EditableReasons)
        {
            bool overridden = current.Policy.Overrides.TryGetValue(reason, out var rule);
            var baseline = detector.GetDefaultRule(reason, current.Policy);
            var help = RuleHelp(reason);
            string selected = overridden ? rule!.Action.ToString() : "Default";
            html.Append("<tr><td><details class=\"rule-info\"><summary title=\"About this rule\"><span>")
                .Append(E(ReasonLabel(reason))).Append("</span><span class=\"info-icon\" aria-hidden=\"true\">i</span></summary><p>")
                .Append(E(help.Explanation)).Append("</p><p><strong>Example:</strong> ").Append(E(help.Example))
                .Append("</p><small>Rule ID: ").Append(reason).Append("</small></details></td><td class=\"baseline\">")
                .Append(E(DefaultRuleText(current.Policy, reason, detector))).Append("</td><td><select aria-label=\"Action for ")
                .Append(E(ReasonLabel(reason))).Append("\" name=\"a").Append((int)reason).Append("\">");
            Option("Default", "Host default");
            foreach (var action in Enum.GetValues<RuleAction>())
                if (action != RuleAction.Block || DetectorPolicy.CanBlock(reason)) Option(action.ToString(), action == RuleAction.LogOnly ? "Log only" : action.ToString());
            html.Append("</select></td><td><input aria-label=\"Points for ").Append(E(ReasonLabel(reason))).Append("\" name=\"s").Append((int)reason)
                .Append("\" type=\"number\" min=\"0\" max=\"100\" value=\"").Append(overridden ? rule!.Score : baseline.Score).Append("\" required></td></tr>");
            void Option(string value, string label) => html.Append("<option value=\"").Append(E(value)).Append("\"")
                .Append(selected == value ? " selected" : "").Append(">").Append(E(label)).Append("</option>");
        }
        html.Append("</tbody></table></div><p class=\"locked\"><strong>Locked:</strong> Required fields, invalid formats, reserved phone numbers, system checks and verification-code limits cannot be changed here.</p><div class=\"actions\" id=\"policy-review-bar\"><div class=\"policy-review-message\"><strong id=\"policy-unsaved-label\" hidden role=\"status\">You have unsaved changes</strong><span class=\"muted\">Check your changes before saving.</span></div><div class=\"policy-review-buttons\"><button id=\"policy-reset\" type=\"button\" hidden>Reset</button><button class=\"primary\" type=\"submit\">Review changes</button></div></div></section></form>");
        html.Append("<section class=\"panel\"><h2>Settings history</h2><div class=\"scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Settings history table\"><table><thead><tr><th>Version</th><th>Changed by</th><th>Time (UTC)</th><th>Change</th><th>Saved mode setting</th><th></th></tr></thead><tbody>");
        foreach (var revision in history)
        {
            html.Append("<tr><td>").Append(revision.Version == 0 ? "Host defaults" : Number(revision.Version))
                .Append(revision.Version == current.Version ? " (active)" : "").Append("</td><td>").Append(E(revision.Actor))
                .Append("</td><td>").Append(revision.Version == 0 ? "—" : E(revision.CreatedUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)))
                .Append("</td><td>").Append(revision.RestoredFrom.HasValue ? "Restored " + Number(revision.RestoredFrom.Value) : revision.Version == 0 ? "Initial" : "Published")
                .Append("</td><td>").Append(E(revision.Policy.ModeOverride?.ToString() ?? "Host default")).Append("</td><td>");
            if (revision.Version < current.Version && (canChangeMode || revision.Policy.ModeOverride == current.Policy.ModeOverride))
                RestoreForm(revision.Version, "Preview restore");
            html.Append("</td></tr>");
        }
        html.Append("</tbody></table></div><div class=\"actions\">");
        if (current.Version > 0 && history.All(r => r.Version != 0) && (canChangeMode || current.Policy.ModeOverride == null)) RestoreForm(0, "Preview host defaults");
        if (current.Version > 0)
            html.Append("<form method=\"post\" class=\"actions\">").Append(token).Append(Hidden("operation", "restore"))
                .Append(Hidden("version", Number(current.Version))).Append("<label>Earlier revision <input type=\"number\" name=\"target\" min=\"0\" max=\"")
                .Append(Number(current.Version - 1)).Append("\" required></label><button type=\"submit\">Preview restore</button></form>");
        html.Append("</div><p class=\"muted\">Restore earlier settings to use them again. This creates a new version without deleting the history.</p></section></main><script>").Append(UnsavedChangesScript).Append("</script></body></html>");
        return html.ToString();

        void ModeOption(string value, string title, string description)
        {
            string selected = current.Policy.ModeOverride?.ToString() ?? "Default";
            html.Append("<label class=\"mode-option\"><input type=\"radio\" name=\"mode\" value=\"").Append(E(value)).Append("\"")
                .Append(selected == value ? " checked" : "").Append("><span><strong>").Append(E(title))
                .Append("</strong><small>").Append(E(description)).Append("</small></span></label>");
        }

        void RestoreForm(long target, string label) => html.Append("<form class=\"restore\" method=\"post\">").Append(token)
            .Append(Hidden("operation", "restore")).Append(Hidden("version", Number(current.Version)))
            .Append(Hidden("target", Number(target))).Append("<button type=\"submit\">").Append(E(label)).Append("</button></form>");
    }

    private static string RenderPreview(DetectorPolicyRevision current, DetectorPolicy draft, long? restore,
        SpamDetector detector, bool demo, string? impact, string preview, string token, string? registrationPath, string theme)
    {
        var html = Start(current, detector, demo, registrationPath, theme);
        html.Append("<section class=\"panel\"><h2>").Append(restore.HasValue ? "Review restoring version " + Number(restore.Value) : "Review changes")
            .Append("</h2><p class=\"warning\">Nothing has changed yet. New settings affect future attempts only.</p><div class=\"scroll\" tabindex=\"0\" role=\"region\" aria-label=\"Changes to review\"><table><thead><tr><th>Setting</th><th>Current setting</th><th>New setting</th></tr></thead><tbody>");
        if (draft.ModeOverride != current.Policy.ModeOverride)
            Row("Protection mode", ModeText(current.Policy, detector), ModeText(draft, detector));
        if (draft.ReviewThreshold != current.Policy.ReviewThreshold)
            Row("Review threshold", Threshold(current.Policy, detector), Threshold(draft, detector));
        foreach (var reason in DetectorPolicy.EditableReasons)
        {
            string oldValue = RuleDisplay(current.Policy, reason, detector);
            string newValue = RuleDisplay(draft, reason, detector);
            if (oldValue != newValue) Row(ReasonLabel(reason), oldValue, newValue);
        }
        html.Append("</tbody></table></div>");
        int Strength(RuleAction action) => action switch
        {
            RuleAction.Block => 4, RuleAction.Review => 3, RuleAction.Score => 2, RuleAction.LogOnly => 1, _ => 0
        };
        RuleOverride Effective(DetectorPolicy policy, ReasonCode reason) =>
            policy.Overrides.TryGetValue(reason, out var rule) ? rule : detector.GetDefaultRule(reason, policy);
        if ((draft.ReviewThreshold ?? detector.DefaultReviewThreshold) > (current.Policy.ReviewThreshold ?? detector.DefaultReviewThreshold) ||
            DetectorPolicy.EditableReasons.Any(reason =>
            {
                var before = Effective(current.Policy, reason);
                var after = Effective(draft, reason);
                return Strength(after.Action) < Strength(before.Action) || after.Score < before.Score;
            }))
            html.Append("<p class=\"warning\"><strong>These changes may allow more registrations through.</strong> Fewer points, a higher review threshold, or a weaker rule can reduce protection.</p>");
        if (detector.GetEffectiveMode(draft) == ShieldMode.Monitor && detector.GetEffectiveMode(current.Policy) != ShieldMode.Monitor)
            html.Append("<p class=\"warning\">Monitor turns off blocks and holds from detection rules. Verification-code limits and other security checks still apply.</p>");
        if (detector.GetEffectiveMode(draft) == ShieldMode.Enforce && detector.GetEffectiveMode(current.Policy) != ShieldMode.Enforce)
            html.Append("<p class=\"warning\">Enforce can block registrations or require extra checks. Make sure real users can complete those checks.</p>");
        html.Append("</section>");
        if (impact != null)
            html.Append("<section class=\"panel\"><h2>Recent matching attempts</h2><p>")
                .Append(E(impact)).Append("</p><p class=\"muted\">This does not predict future blocks. Some past warnings may no longer be saved.</p></section>");
        html.Append("<section class=\"panel\"><h2>Confirm changes</h2>")
            .Append("<form method=\"post\">").Append(token).Append(Hidden("operation", "publish")).Append(Hidden("preview", preview))
            .Append("<label><input type=\"checkbox\" name=\"confirm\" value=\"yes\" required> I have reviewed these changes.</label><div class=\"actions\"><button class=\"primary\" type=\"submit\">Apply changes</button><a class=\"button\" href=\"?theme=").Append(theme).Append("\">Cancel</a></div></form></section></main></body></html>");
        return html.ToString();

        void Row(string label, string oldValue, string newValue) => html.Append("<tr><td>").Append(E(label)).Append("</td><td>")
            .Append(E(oldValue)).Append("</td><td>").Append(E(newValue)).Append("</td></tr>");
    }

    private static void AppendActionKey(StringBuilder html)
    {
        html.Append("<details class=\"action-key\" open><summary>Action key</summary><div class=\"action-grid\">");
        Add("Host default", "Use the app’s default action and points shown in the table.", "The default may block a temporary email address.");
        Add("Score", "Add points. Enough points trigger Review, not Reject.", "20 + 15 = 35 points. A threshold of 35 triggers Review.");
        Add("Review", "Add points and recommend Review, even with a low score. Block takes priority.", "A 10-point warning can trigger Review.");
        Add("Block", "Add points and recommend Reject at any score. Only some rules can block.", "A known temporary email address could be rejected with 5 points.");
        Add("Log only", "Record the warning without adding points or forcing Review or Reject.", "Track unusual email addresses without raising the risk score.");
        Add("Disabled", "Turn off this rule. Its warning and points are removed.", "Ignore this warning while keeping all other protections on.");
        html.Append("</div><p class=\"muted\">Review means extra checks are recommended. Your app decides what happens next. Verification-code limits stay the same.</p></details>");

        void Add(string name, string meaning, string example) => html.Append("<div><strong>").Append(E(name))
            .Append("</strong><p>").Append(E(meaning)).Append("</p><small class=\"muted\">Example: ").Append(E(example)).Append("</small></div>");
    }

    private static (string Explanation, string Example) RuleHelp(ReasonCode reason) => reason switch
    {
        ReasonCode.UnusualEmailSyntax => ("An email uses an unusual format. It may still be valid. If your app supports international email addresses, normal mailbox names in other languages need not raise this warning.", "A mailbox name containing spaces in quotes, such as \"first last\"@example.org."),
        ReasonCode.DisposableEmailDomain => ("The provider offers temporary inboxes used for short-term sign-ups.", "newuser@disposable.example.org (a test-only provider)."),
        ReasonCode.RelatedWatchedDomain => ("A number is added to a domain your app watches. It may still be valid.", "Example42.org if example.org is a watched name."),
        ReasonCode.RecentlyRegisteredDomain => ("The domain (the part after @) was recently registered.", "A website registered yesterday if the app checks the last 14 days."),
        ReasonCode.RegistrationVelocity => ("Too many sign-ups come from the same verified network source in a short time. Your app sets the limit.", "Many registration attempts in a few minutes. This is separate from verification code limits."),
        ReasonCode.WatchedIpAddress => ("The registration comes from an IP address on your app’s watchlist.", "A registration from an address already on the watchlist."),
        ReasonCode.DomainExplicitlyRejectsMail => ("The domain says it does not accept email (a null MX record).", "A website that explicitly says it has no email service."),
        ReasonCode.DomainNotFound => ("A lookup confirms the domain after @ does not exist.", "A made-up website name that is confirmed not to exist."),
        ReasonCode.DomainHasNoMailRoute => ("A lookup finds no usable way to deliver email to the domain.", "A website name without usable mail or address records."),
        ReasonCode.Nanp555Exchange => ("A confirmed North American number uses 555 in the middle. Some are valid. Reserved fictional numbers have a separate rule.", "+1 202-555-2345 (example format)."),
        ReasonCode.PossibleNanp555Exchange => ("A number looks like a North American 555 number, but its region is unknown. This rule cannot block.", "202-555-2345 when the region is unknown."),
        ReasonCode.UnrecognizedNationalFormat => ("SpamShield does not recognize the local format. It may be valid in another country. The default is zero points unless your app expects North American local numbers.", "020 7946 0958 without its country code."),
        ReasonCode.ImplausibleNumberPattern => ("A number has an unusual pattern, such as repeated digits. It may still be valid.", "2222222222."),
        _ => throw new ArgumentOutOfRangeException(nameof(reason))
    };

    private static string ReasonLabel(ReasonCode reason) => reason switch
    {
        ReasonCode.UnusualEmailSyntax => "Unusual email format",
        ReasonCode.DisposableEmailDomain => "Temporary email provider",
        ReasonCode.RelatedWatchedDomain => "Related watched email domain",
        ReasonCode.RecentlyRegisteredDomain => "Recently created email domain",
        ReasonCode.RegistrationVelocity => "Too many registration attempts",
        ReasonCode.WatchedIpAddress => "Watched IP address",
        ReasonCode.DomainExplicitlyRejectsMail => "Email domain does not accept mail",
        ReasonCode.DomainNotFound => "Email domain does not exist",
        ReasonCode.DomainHasNoMailRoute => "No way to deliver email",
        ReasonCode.Nanp555Exchange => "North American 555 number (confirmed region)",
        ReasonCode.PossibleNanp555Exchange => "Possible 555 number (unknown region)",
        ReasonCode.UnrecognizedNationalFormat => "Unrecognized local phone format",
        ReasonCode.ImplausibleNumberPattern => "Suspicious phone number pattern",
        _ => reason.ToString()
    };
}
