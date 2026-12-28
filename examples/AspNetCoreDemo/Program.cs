using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.RateLimiting;
using SpamShield;
using SpamShield.Verification;
using SpamShield.SendGrid;
using SpamShield.Dashboard;
using SpamShield.Events;
using SpamShield.Policies;

// Loopback-only teaching example. No real email, accounts, credentials or proxy trust.
bool selfTest = args.Contains("--self-test", StringComparer.Ordinal);
bool dashboardDemo = args.Contains("--dashboard", StringComparer.Ordinal);
var builder = WebApplication.CreateBuilder(Array.Empty<string>());
builder.WebHost.ConfigureKestrel(options =>
{
    options.Listen(IPAddress.Loopback, selfTest ? 0 : 5080);
    options.Limits.MaxRequestBodySize = 4096;
});
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
    options.OnRejected = (rejection, _) =>
    {
        rejection.HttpContext.RequestServices.GetRequiredService<RegistrationAudit>()
            .Record(AuditOutcome.RateLimited);
        return ValueTask.CompletedTask;
    };
    // Trusted remote network, never a caller-supplied header or form value.
    options.AddPolicy("registration", context =>
        RateLimitPartition.GetSlidingWindowLimiter(
            context.Connection.RemoteIpAddress is IPAddress ip
                ? NetworkIdentity.ForBudget(ip, 56).ToString() : "unknown",
            _ => new SlidingWindowRateLimiterOptions
            {
                PermitLimit = 30, Window = TimeSpan.FromMinutes(1),
                SegmentsPerWindow = 6, QueueLimit = 0, AutoReplenishment = true
            }));
});
// Explicit full-contact display for synthetic local preview data only.
// Preview-only synthetic history fills earlier hours without changing the HTTP self-test.
DateTimeOffset? previewClock = dashboardDemo && !selfTest ? DateTimeOffset.UtcNow.AddHours(-20) : null;
builder.Services.AddSingleton(new RegistrationAudit(includeContactDetails: dashboardDemo || selfTest, scope: "example-staging",
    clock: () => previewClock ?? DateTimeOffset.UtcNow));
builder.Services.AddSingleton(new SpamDetector(new ShieldOptions
{
    // Explicit enforcement for this synthetic test. Never auto-enable in an unknown host.
    Mode = ShieldMode.Enforce,
    AllowPolicyModeOverride = true, // Synthetic demo only; real hosts must explicitly opt in.
    AdditionalDisposableDomains = new[] { "disposable.example.org" }
}));
var verificationBudgets = new VerificationBudgetMonitor("example-staging", includeApplicationBudgets: true);
builder.Services.AddSingleton(new VerificationGuard(new VerificationGuardOptions
{
    RecipientQuota = new VerificationQuota(2, TimeSpan.FromMinutes(15)),
    // Synthetic dashboard uses a small real budget to demonstrate warnings, not production settings.
    ReservedCapacityPercent = 20,
    SustainedScopeQuota = new VerificationQuota(dashboardDemo && !selfTest ? 10 : 4_000, TimeSpan.FromDays(1)),
    OnBudgetObserved = verificationBudgets.Record,
    OnStorageFailure = d => Console.Error.WriteLine($"Storage unavailable: {d.Operation}/{d.Kind}")
}));
builder.Services.AddSingleton<FakeMailSender>();
builder.Services.AddAntiforgery(options => options.Cookie.SameSite = SameSiteMode.Strict);
var policies = await DetectorPolicyManager.LoadAsync(new InMemoryDetectorPolicyStore("example-staging"));
builder.Services.AddSingleton(policies);
builder.Services.AddHostedService<PolicyRefreshWorker>();
var retentionSettings = new InMemoryReportingRetentionSettingsStore("example-staging");
// Synthetic-only audit writer. Real hosts must provide durable private storage.
var exportEvents = new ConcurrentQueue<DashboardExportAudit>();
bool failExportAudit = false;
var exportOptions = new DashboardExportOptions("DashboardExportTest", (entry, ct) =>
{
    ct.ThrowIfCancellationRequested();
    if (failExportAudit && entry.Status == DashboardExportStatus.Started) throw new IOException("Synthetic audit outage.");
    if (selfTest) exportEvents.Enqueue(entry);
    else Console.WriteLine($"Synthetic export: {entry.ExportId} {entry.Status} {entry.RowsWritten} rows");
    return Task.CompletedTask;
});
if (selfTest)
{
    // Exercise the protected mapping with real cookie authentication on the ephemeral test
    // server. No login endpoint, test cookies or authentication policy are exposed in preview mode.
    builder.Services.AddAuthentication("DashboardTest").AddCookie("DashboardTest", options =>
    {
        options.Events.OnRedirectToLogin = ctx =>
        {
            ctx.Response.StatusCode = 401;
            return Task.CompletedTask;
        };
        options.Events.OnRedirectToAccessDenied = ctx =>
        {
            ctx.Response.StatusCode = 403;
            return Task.CompletedTask;
        };
    });
    builder.Services.AddAuthorization(options =>
    {
        options.AddPolicy("DashboardStaffTest", policy => policy.RequireAuthenticatedUser().RequireRole("RegistrationSecurityAdmin"));
        options.AddPolicy("DashboardExportTest", policy => policy.RequireAuthenticatedUser().RequireRole("RegistrationExportAdmin"));
        options.AddPolicy("ModeAdminTest", policy => policy.RequireAuthenticatedUser().RequireRole("RegistrationModeAdmin"));
        options.AddPolicy("PolicyAdminTest", policy => policy.RequireAuthenticatedUser().RequireRole("RegistrationPolicyAdmin"));
        options.AddPolicy("OperationsAdminTest", policy => policy.RequireAuthenticatedUser().RequireRole("RegistrationOperationsAdmin"));
        options.AddPolicy("RetentionAdminTest", policy => policy.RequireAuthenticatedUser().RequireRole("RegistrationRetentionAdmin"));
    });
}
var app = builder.Build();
var protection = new DashboardProtectionStatus(app.Services.GetRequiredService<SpamDetector>(), policies);
// Reject non-loopback Host names to reduce DNS-rebinding risk for the local preview.
app.Use(async (context, next) =>
{
    if (context.Request.Host.Host is not ("127.0.0.1" or "localhost"))
    {
        context.Response.StatusCode = 400;
        return;
    }
    await next(context);
});
app.UseRateLimiter();
// Synthetic loopback-only demo. Real deployments must use MapProtectedDashboard with
// the host's authenticated, authorized staff policy. Do not expose this demo externally.
if (dashboardDemo && !selfTest)
{
    app.MapMethods("/spamshield", new[] { "GET", "POST" }, (HttpContext http, RegistrationAudit audit) => DashboardPage.RenderPreview(http, audit, exportOptions, "/spamshield/policy", "/spamshield/operations", protection));
    app.MapDemoPolicyDashboard("/spamshield/policy", policies, app.Services.GetRequiredService<SpamDetector>(), app.Services.GetRequiredService<RegistrationAudit>(), retentionSettings);
    app.MapDemoOperationsDashboard("/spamshield/operations", app.Services.GetRequiredService<RegistrationAudit>(), policies, verificationBudgets, protection);
    app.MapDemoRetentionDashboard("/spamshield/retention", retentionSettings, protection);
}
else if (selfTest)
    app.MapMethods("/synthetic-test/spamshield", new[] { "GET", "POST" }, (HttpContext http, RegistrationAudit audit) =>
        DashboardPage.RenderPreview(http, audit, exportOptions, protection: protection));
// Plain runs expose no dashboard route or full-contact history.
if (selfTest)
{
    app.UseAuthentication();
    app.UseAuthorization();
    app.MapProtectedDashboard("/staff-test/spamshield", "DashboardStaffTest", exportOptions, protection);
    app.MapProtectedReportingDashboard("/staff-test/reporting", "DashboardStaffTest",
        app.Services.GetRequiredService<RegistrationAudit>(), policyPath: "/staff-test/policy", operationsPath: "/staff-test/operations", exports: exportOptions, protection: protection);
    app.MapProtectedReportingDashboard("/staff-test/no-export", "DashboardStaffTest",
        app.Services.GetRequiredService<RegistrationAudit>(), protection: protection);
    app.MapProtectedReportingDashboard("/staff-test/masked", "DashboardStaffTest",
        new HiddenContactExportReader(), exports: exportOptions, protection: protection);
    var maskedAudit = new RegistrationAudit(scope: "example-staging");
    maskedAudit.Record(AuditOutcome.Admitted, new RegistrationContext("masked@example.org", scope: "example-staging"));
    app.MapProtectedReportingDashboard("/staff-test/local-masked", "DashboardStaffTest", maskedAudit, exports: exportOptions, protection: protection);
    app.MapProtectedReportingDashboard("/staff-test/reporting-loss", "DashboardStaffTest",
        app.Services.GetRequiredService<RegistrationAudit>(), exports: exportOptions,
        deliveryStatus: () => new ReportingDeliveryStatus(50, 0, 5, 0, 0), protection: protection);
    app.MapProtectedOperationsDashboard("/staff-test/operations", "OperationsAdminTest",
        ct => OperationsPage.ReadLocal(app.Services.GetRequiredService<RegistrationAudit>(), ct), registrationPath: "/staff-test/reporting", policyManager: policies, verificationBudgets: verificationBudgets, protection: protection);
    app.MapProtectedPolicyDashboard("/staff-test/policy", "PolicyAdminTest", policies,
        app.Services.GetRequiredService<SpamDetector>(), app.Services.GetRequiredService<RegistrationAudit>(), registrationPath: "/staff-test/reporting", retentionPath: "/staff-test/retention",
        retentionStore: retentionSettings, retentionAuthorizationPolicy: "RetentionAdminTest", modeAuthorizationPolicy: "ModeAdminTest");
    app.MapProtectedRetentionDashboard("/staff-test/retention", "RetentionAdminTest", retentionSettings,
        registrationPath: "/staff-test/reporting", policyPath: "/staff-test/policy", protection: protection);
}
app.MapPost("/registration/verification", (RegistrationInput input, HttpContext context,
    SpamDetector detector, VerificationGuard guard, FakeMailSender sender, RegistrationAudit audit, DetectorPolicyManager policyManager) =>
{
    // Demo only: allow synthetic recipients exclusively. Scope and source are server-owned.
    const string scope = "example-staging";
    var registration = new RegistrationContext(input.Email, input.Phone, input.Cell,
        context.Connection.RemoteIpAddress, scope);
    if (input.Email?.EndsWith("@example.org", StringComparison.OrdinalIgnoreCase) == true ||
        input.Email?.EndsWith("@disposable.example.org", StringComparison.OrdinalIgnoreCase) == true)
    {
        // Do not dispatch on stale, incompatible or unavailable policy state.
        if (!policyManager.TryGetCurrent(TimeSpan.FromMinutes(1), out var revision))
            return Results.Accepted(value: new { message = "If eligible, verification will be started." });
        var risk = detector.AnalyzeWithPolicy(registration, revision);
        if (risk.Decision == SpamDecision.Reject)
            audit.Record(AuditOutcome.Rejected, registration, risk);
        // Synthetic fixture only: simulate trusted extra verification on this request.
        // Never use an email allowlist or a client-supplied flag as approval in a real host.
        else if (!risk.CanContinueToVerification((selfTest || dashboardDemo) &&
            input.Email == "review-approved@example.org"))
            audit.Record(AuditOutcome.ReviewHeld, registration, risk);
        else
        {
            var permit = guard.TryAcquire(new VerificationRequest(input.Email, registration.TrustedClientIp, scope: scope));
            if (permit.CanSend)
            {
                sender.Record(SendGridVerificationMetadata.Create(permit));
                audit.Record(AuditOutcome.Admitted, registration, risk, verificationAdmission: VerificationAdmissionOutcome.Admitted);
            }
            else audit.Record(AuditOutcome.SendDenied, registration, risk, permit.Decision,
                verificationAdmission: permit.Decision == VerificationDecision.RateLimited ? VerificationAdmissionOutcome.Throttled : VerificationAdmissionOutcome.Refused,
                budgetDimension: permit.Dimension?.ToString());
        }
    }
    else audit.Record(AuditOutcome.OutOfScope);
    // Same public response for risk decisions and quotas; details stay internal.
    return Results.Accepted(value: new { message = "If eligible, verification will be started." });
}).RequireRateLimiting("registration");

if (!selfTest && !dashboardDemo)
{
    await app.RunAsync();
    return;
}

await app.StartAsync();
try
{
    string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
    using var client = new HttpClient { BaseAddress = new Uri(address) };
    using var exportClient = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false })
        { BaseAddress = new Uri(address) };
    async Task<HttpResponseMessage> ExportRequest(string path, string? auth = null, bool tokenRequired = true, bool crossSite = false)
    {
        int split = path.IndexOf('?');
        string route = path.Substring(0, split);
        var fields = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(path.Substring(split))
            .SelectMany(pair => pair.Value.Select(value => new KeyValuePair<string, string>(pair.Key, value ?? ""))).ToList();
        string? antiCookie = null;
        if (tokenRequired)
        {
            using var page = new HttpRequestMessage(HttpMethod.Get, route);
            if (auth != null) page.Headers.Add("Cookie", auth);
            using var response = await exportClient.SendAsync(page);
            string html = await response.Content.ReadAsStringAsync();
            var match = System.Text.RegularExpressions.Regex.Match(html, "name=\"__RequestVerificationToken\" value=\"([^\"]*)\"");
            if (match.Success)
            {
                fields.Add(new("__RequestVerificationToken", WebUtility.HtmlDecode(match.Groups[1].Value)));
                antiCookie = response.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
            }
        }
        using var post = new HttpRequestMessage(HttpMethod.Post, route);
        string cookies = string.Join("; ", new[] { auth, antiCookie }.Where(c => c != null));
        if (cookies.Length > 0) post.Headers.Add("Cookie", cookies);
        if (crossSite) post.Headers.Add("Sec-Fetch-Site", "cross-site");
        post.Content = new FormUrlEncodedContent(fields);
        return await exportClient.SendAsync(post);
    }
    var sender = app.Services.GetRequiredService<FakeMailSender>();
    string? expectedBody = null;
    async Task Submit(string email, string phone, int expectedCount, string? cell = null)
    {
        using var response = await client.PostAsJsonAsync("/registration/verification",
            new RegistrationInput(email, phone, cell));
        string body = await response.Content.ReadAsStringAsync();
        expectedBody ??= body;
        if (response.StatusCode != HttpStatusCode.Accepted || body != expectedBody || sender.Count != expectedCount)
            throw new InvalidOperationException("Unexpected registration response or fake dispatch count.");
    }

    if (dashboardDemo && !selfTest)
    {
        var demoAudit = app.Services.GetRequiredService<RegistrationAudit>();
        var monitor = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Monitor,
            AdditionalDisposableDomains = new[] { "disposable.example.org" } });
        var enforce = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce,
            AdditionalDisposableDomains = new[] { "disposable.example.org" } });
        var start = RegistrationReportQuery.Hour(previewClock!.Value).AddHours(1);
        for (int hour = 0; hour < 18; hour++)
        {
            previewClock = start.AddHours(hour).AddMinutes(10);
            for (int i = 0; i < 3 + hour % 5; i++)
            {
                var sample = new RegistrationContext($"member{hour}-{i}@example.org", "+12022345678", scope: "example-staging");
                demoAudit.Record(AuditOutcome.Admitted, sample, monitor.Analyze(sample),
                    verificationAdmission: VerificationAdmissionOutcome.Admitted);
            }
            if (hour % 3 == 0)
            {
                var sample = new RegistrationContext($"synthetic{hour}@disposable.example.org", "+12025550123", scope: "example-staging");
                demoAudit.Record(AuditOutcome.Rejected, sample, enforce.Analyze(sample));
                // Demonstrates a would-be rejection that was actually admitted in Monitor.
                demoAudit.Record(AuditOutcome.Admitted, sample, monitor.Analyze(sample));
            }
            if (hour % 4 == 0)
                for (int i = 0; i < 10; i++) demoAudit.Record(AuditOutcome.RateLimited);
        }
        // Synthetic traffic only: demonstrate a threshold alert with rate-limit totals and no email.
        previewClock = RegistrationReportQuery.Hour(DateTimeOffset.UtcNow).AddHours(-1).AddMinutes(10);
        for (int i = 0; i < 120; i++) demoAudit.Record(AuditOutcome.RateLimited);
        // Use a deliberately tiny detector for a synthetic capacity warning only.
        var capacityDemo = new SpamDetector(new ShieldOptions { MaxTrackedIps = 1 });
        capacityDemo.Analyze(new RegistrationContext("capacity@example.org", trustedClientIp: IPAddress.Parse("192.0.2.1"), scope: "example-staging"));
        var capacitySample = new RegistrationContext("capacity@example.org", trustedClientIp: IPAddress.Parse("198.51.100.1"), scope: "example-staging");
        demoAudit.Record(AuditOutcome.Admitted, capacitySample, capacityDemo.Analyze(capacitySample),
            verificationAdmission: VerificationAdmissionOutcome.Admitted);
        previewClock = null;
    }

    await Submit("member@example.org", "+12022345678", 1);
    await Submit("member@example.org", "+12022345678", 2);
    await Submit("member@example.org", "+12022345678", 2);
    await Submit("another@example.org", "+12021234567", 2);
    await Submit("invalid@example.org", "<script>alert(1)</script>", 2);
    await Submit("external@example.net", "+12022345678", 2);
    await Submit("synthetic@disposable.example.org", "+12022345678", 2, "+12022345679");
    await Submit("review@example.org", "+12025552345", 2);
    if (dashboardDemo && !selfTest)
    {
        await Submit("review-approved@example.org", "+12025552345", 3);
        // Four further synthetic permits (no dispatch) demonstrate the early warning at 7/8.
        for (int i = 0; i < 4; i++)
        {
            var previewPermit = app.Services.GetRequiredService<VerificationGuard>().TryAcquire(
                new VerificationRequest($"budget-preview{i}@example.org", IPAddress.Parse("192.0.2.1"), scope: "example-staging"));
            if (!previewPermit.CanSend) throw new InvalidOperationException("Synthetic budget preview failed.");
        }
        Console.WriteLine($"Dashboard (synthetic data): {address}/spamshield");
        await app.WaitForShutdownAsync();
        return;
    }
    using (var all = await client.GetAsync("/synthetic-test/spamshield"))
    {
        string body = await all.Content.ReadAsStringAsync();
        if (!all.IsSuccessStatusCode || !body.Contains("member@example.org", StringComparison.Ordinal) ||
            !body.Contains("synthetic@disposable.example.org", StringComparison.Ordinal) ||
            !body.Contains("Reason (match any)", StringComparison.Ordinal) ||
            !body.Contains("Hourly activity", StringComparison.Ordinal))
            throw new InvalidOperationException("All history, reason dropdown or hourly analytics failed.");
    }
    using (var accepted = await client.GetAsync("/synthetic-test/spamshield?outcome=Allowed&emailDomain=example.org&theme=dark"))
    {
        string body = await accepted.Content.ReadAsStringAsync();
        if (!accepted.IsSuccessStatusCode || !body.Contains("member@example.org", StringComparison.Ordinal) ||
            body.Contains("synthetic@disposable.example.org", StringComparison.Ordinal) ||
            !body.Contains("data-theme=\"dark\"", StringComparison.Ordinal))
            throw new InvalidOperationException("Accepted history or theme failed.");
    }
    using (var reasons = await client.GetAsync("/synthetic-test/spamshield?outcome=Rejected&reason=DisposableEmailDomain&reason=InvalidPhoneFormat"))
    {
        string body = await reasons.Content.ReadAsStringAsync();
        if (!reasons.IsSuccessStatusCode || !body.Contains("synthetic@disposable.example.org", StringComparison.Ordinal) ||
            !body.Contains("invalid@example.org", StringComparison.Ordinal) ||
            body.Contains("member@example.org", StringComparison.Ordinal))
            throw new InvalidOperationException("Multiple reason filtering failed.");
    }
    using (var invalid = await client.GetAsync("/synthetic-test/spamshield?minRisk=101"))
        if (invalid.StatusCode != HttpStatusCode.BadRequest)
            throw new InvalidOperationException("Invalid reporting filter was not rejected.");
    using (var yearly = await client.GetAsync("/synthetic-test/spamshield?range=1y"))
        if (!yearly.IsSuccessStatusCode || !(await yearly.Content.ReadAsStringAsync()).Contains("Monthly activity", StringComparison.Ordinal))
            throw new InvalidOperationException("Yearly range failed.");
    using (var max = await client.GetAsync("/synthetic-test/spamshield?range=max"))
        if (!max.IsSuccessStatusCode || !(await max.Content.ReadAsStringAsync()).Contains("All time (available history)", StringComparison.Ordinal))
            throw new InvalidOperationException("All-time range failed.");
    using (var oversized = await client.GetAsync("/synthetic-test/spamshield?range=30d&interval=Hourly"))
        if (oversized.StatusCode != HttpStatusCode.BadRequest)
            throw new InvalidOperationException("Oversized chart was not rejected.");
    using (var zoned = await client.GetAsync("/synthetic-test/spamshield?zone=eastern&outcome=Allowed&pageSize=50&page=1"))
        if (!zoned.IsSuccessStatusCode || !(await zoned.Content.ReadAsStringAsync()).Contains("Eastern", StringComparison.Ordinal))
            throw new InvalidOperationException("Time zone or page controls failed.");
    using (var csv = await ExportRequest("/synthetic-test/spamshield?export=registrations&outcome=Rejected"))
    {
        string body = await csv.Content.ReadAsStringAsync();
        if (!csv.IsSuccessStatusCode || csv.Content.Headers.ContentType?.MediaType != "text/csv" ||
            csv.Headers.CacheControl?.NoStore != true ||
            !body.Contains("synthetic@disposable.example.org", StringComparison.Ordinal) ||
            body.Contains("member@example.org", StringComparison.Ordinal))
            throw new InvalidOperationException("Filtered CSV download failed.");
    }
    using (var csv = await ExportRequest("/synthetic-test/spamshield?export=analytics&range=7d"))
    {
        string body = await csv.Content.ReadAsStringAsync();
        if (!csv.IsSuccessStatusCode || !body.StartsWith("BucketStartUtc,BucketEndUtc,Total,", StringComparison.Ordinal) ||
            body.Contains("@example.org", StringComparison.Ordinal))
            throw new InvalidOperationException("Analytics CSV download failed.");
    }
    using (var csv = await ExportRequest("/synthetic-test/spamshield?export=registrations&exportMode=count&exportCount=1"))
    {
        string body = await csv.Content.ReadAsStringAsync();
        if (!csv.IsSuccessStatusCode || body.TrimEnd('\r', '\n').Split('\n').Length != 2)
            throw new InvalidOperationException("Custom-size CSV download failed.");
    }
    using (var csv = await ExportRequest("/synthetic-test/spamshield?export=registrations&exportMode=page&outcome=Allowed&offset=1"))
    {
        string body = await csv.Content.ReadAsStringAsync();
        if (!csv.IsSuccessStatusCode || body.TrimEnd('\r', '\n').Split('\n').Length != 2)
            throw new InvalidOperationException("Current-page CSV download failed.");
    }
    using (var invalidExport = await ExportRequest("/synthetic-test/spamshield?export=registrations&exportMode=count&exportCount=0"))
        if (invalidExport.StatusCode != HttpStatusCode.BadRequest) throw new InvalidOperationException("Invalid export count was accepted.");
    // A trusted Review approval can continue to the guard, but cannot bypass its
    // recipient quota or an enforced Reject. The fixture never sends real mail.
    await Submit("review-approved@example.org", "+12025552345", 3);
    await Submit("review-approved@example.org", "+12025552345", 4);
    await Submit("review-approved@example.org", "+12025552345", 4);
    await Submit("review-approved@example.org", "123", 4);
    using (var approvedReview = await client.GetAsync("/synthetic-test/spamshield?outcome=Allowed&emailDomain=example.org"))
    {
        string body = await approvedReview.Content.ReadAsStringAsync();
        if (!approvedReview.IsSuccessStatusCode || !body.Contains("review-approved@example.org", StringComparison.Ordinal))
            throw new InvalidOperationException("Approved Review outcome is missing from history.");
    }
    Console.WriteLine("Review continuation: extra check, unchanged hard rejection and independent sending quota passed.");
    // Twelve requests have used the endpoint budget. Exhaust the remaining permits
    // without sending mail, then require a generic 429.
    for (int i = 0; i < 18; i++)
        await Submit($"external{i}@example.net", "+12022345678", 4);
    using (var rateLimited = await client.PostAsJsonAsync("/registration/verification",
        new RegistrationInput("external@example.net", "+12022345678", null)))
        if (rateLimited.StatusCode != HttpStatusCode.TooManyRequests || sender.Count != 4)
            throw new InvalidOperationException("Source rate limiter did not reject over-budget request.");
    using (var aggregate = await client.GetAsync("/synthetic-test/spamshield?outcome=RateLimited"))
        if (!aggregate.IsSuccessStatusCode || !(await aggregate.Content.ReadAsStringAsync()).Contains("1 rate-limited attempts", StringComparison.Ordinal))
            throw new InvalidOperationException("Rate-limited aggregate view failed.");
    Console.WriteLine("Partitioned endpoint rate limit passed.");
    var snapshot = app.Services.GetRequiredService<RegistrationAudit>().Snapshot();
    if (snapshot.Counts[AuditOutcome.Admitted] != 4 ||
        snapshot.Counts[AuditOutcome.Rejected] != 4 ||
        snapshot.Counts[AuditOutcome.SendDenied] != 2 ||
        snapshot.Counts[AuditOutcome.RateLimited] != 1 ||
        snapshot.Counts[AuditOutcome.ReviewHeld] != 1 ||
        snapshot.Counts[AuditOutcome.OutOfScope] != 19)
        throw new InvalidOperationException("Incorrect dashboard enforcement counts.");
    using var dashboard = await client.GetAsync("/synthetic-test/spamshield?outcome=Rejected");
    string page = await dashboard.Content.ReadAsStringAsync();
    if (!dashboard.IsSuccessStatusCode || dashboard.Headers.CacheControl?.NoStore != true ||
        !page.Contains("Disposable email address", StringComparison.Ordinal) ||
        !page.Contains("Invalid phone number", StringComparison.Ordinal) ||
        !page.Contains("synthetic@disposable.example.org", StringComparison.Ordinal) ||
        !page.Contains("12022345678", StringComparison.Ordinal) ||
        !page.Contains("12022345679", StringComparison.Ordinal) ||
        page.Contains("<script>alert(1)</script>", StringComparison.Ordinal) ||
        !page.Contains("&lt;script&gt;", StringComparison.Ordinal) ||
        page.Contains("class=\"tag neutral\">Outside scope</span>", StringComparison.Ordinal))
        throw new InvalidOperationException("Dashboard filtering, contact display or security headers failed.");
    // Both fixed enhancements must match their exact CSP hashes on Windows and Linux.
    var scripts = System.Text.RegularExpressions.Regex.Matches(page, "<script>(.*?)</script>",
        System.Text.RegularExpressions.RegexOptions.Singleline);
    if (scripts.Count != 2 || !dashboard.Headers.TryGetValues("Content-Security-Policy", out var securityHeaders))
        throw new InvalidOperationException("Unexpected dashboard scripts.");
    foreach (System.Text.RegularExpressions.Match match in scripts)
    {
        string script = match.Groups[1].Value;
        string hash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(script)));
        if (!securityHeaders!.Single().Contains("'sha256-" + hash + "'", StringComparison.Ordinal) ||
            script.Contains("innerHTML", StringComparison.Ordinal))
            throw new InvalidOperationException("Dashboard CSP hash does not match.");
    }
    if (!page.Contains("id=\"activity-chart-scroll\" class=\"chart-scroll\" tabindex=\"0\"", StringComparison.Ordinal) ||
        !page.Contains("chart.scrollLeft = chart.scrollWidth - chart.clientWidth", StringComparison.Ordinal))
        throw new InvalidOperationException("Chart did not include newest-hour and keyboard controls.");
    using var plainRoute = await client.GetAsync("/spamshield");
    if (plainRoute.StatusCode != HttpStatusCode.NotFound)
        throw new InvalidOperationException("The normal dashboard URL must not expose an anonymous page without preview mode.");
    Console.WriteLine("Dashboard: enforcement counts, full synthetic contacts, filtering and no-store passed.");
    using var anonymous = await client.GetAsync("/staff-test/spamshield");
    using var anonymousReader = await client.GetAsync("/staff-test/reporting");
    using var anonymousCsv = await client.GetAsync("/staff-test/reporting?export=registrations");
    if (anonymous.StatusCode != HttpStatusCode.Unauthorized || anonymousReader.StatusCode != HttpStatusCode.Unauthorized ||
        anonymousCsv.StatusCode != HttpStatusCode.Unauthorized)
        throw new InvalidOperationException("Anonymous dashboard access was not denied.");
    const string staffRole = "RegistrationSecurityAdmin";
    const string exportRole = "RegistrationSecurityAdmin,RegistrationExportAdmin";
    async Task<(HttpStatusCode Status, string Body)> StaffRequest(string roles, string path, bool includeId = true)
    {
        var options = app.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get("DashboardTest");
        var claims = roles.Split(',').Select(r => new Claim(ClaimTypes.Role, r)).ToList();
        if (includeId) claims.Add(new Claim(ClaimTypes.NameIdentifier, "synthetic-" + roles));
        var identity = new ClaimsIdentity(claims, "DashboardTest");
        string cookie = options.TicketDataFormat.Protect(new AuthenticationTicket(new ClaimsPrincipal(identity),
            new AuthenticationProperties { IssuedUtc = DateTimeOffset.UtcNow, ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(1) }, "DashboardTest"));
        string auth = options.Cookie.Name + "=" + cookie;
        if (path.Contains("?export=", StringComparison.Ordinal))
        {
            using var exportResponse = await ExportRequest(path, auth);
            return (exportResponse.StatusCode, await exportResponse.Content.ReadAsStringAsync());
        }
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", auth);
        using var response = await client.SendAsync(request);
        return (response.StatusCode, await response.Content.ReadAsStringAsync());
    }
    var ordinary = await StaffRequest("Customer", "/staff-test/reporting?outcome=Rejected");
    var readOnly = await StaffRequest(staffRole, "/staff-test/reporting?outcome=Rejected");
    var allowed = await StaffRequest(exportRole, "/staff-test/reporting?outcome=Rejected");
    if (ordinary.Status != HttpStatusCode.Forbidden || ordinary.Body.Contains("synthetic@disposable.example.org", StringComparison.Ordinal) ||
        readOnly.Status != HttpStatusCode.OK || !readOnly.Body.Contains("synthetic@disposable.example.org", StringComparison.Ordinal) ||
        readOnly.Body.Contains(">Export CSV", StringComparison.Ordinal) || readOnly.Body.Contains(">Export chart CSV", StringComparison.Ordinal) ||
        allowed.Status != HttpStatusCode.OK || !allowed.Body.Contains(">Export CSV", StringComparison.Ordinal))
        throw new InvalidOperationException("Staff dashboard and export permission isolation failed.");
    foreach (var path in new[] { "/staff-test/reporting?export=registrations", "/staff-test/reporting?export=registrations&exportMode=page",
        "/staff-test/reporting?export=analytics", "/staff-test/spamshield?export=registrations" })
    {
        if ((await StaffRequest(staffRole, path)).Status != HttpStatusCode.Forbidden ||
            (await StaffRequest("RegistrationExportAdmin", path)).Status != HttpStatusCode.Forbidden ||
            (await StaffRequest(exportRole, path, includeId: false)).Status != HttpStatusCode.Forbidden)
            throw new InvalidOperationException("Direct export URL bypassed separate authorization or stable identity.");
    }
    if ((await StaffRequest(exportRole, "/staff-test/no-export?export=registrations")).Status != HttpStatusCode.Forbidden)
        throw new InvalidOperationException("Export was enabled without explicit audit configuration.");
    // Both streamed and buffered masked exports must refuse contact-derived filters.
    foreach (var filter in new[] { "emailDomain=example.org", "phoneLastFour=5678" })
    foreach (var mode in new[] { "all", "page" })
        if ((await StaffRequest(exportRole, "/staff-test/masked?export=registrations&exportMode=" + mode + "&" + filter)).Status != HttpStatusCode.BadRequest)
            throw new InvalidOperationException("Masked export accepted a contact filter.");
    var chartWarning = await StaffRequest(staffRole, "/staff-test/reporting-loss");
    if (chartWarning.Status != HttpStatusCode.OK || !chartWarning.Body.Contains("Some activity may be missing.", StringComparison.Ordinal))
        throw new InvalidOperationException("Reporting loss warning was not shown on activity.");
    // Audit both successful export paths and chart data; match starts to one terminal record.
    foreach (var query in new[] { "export=registrations&outcome=Rejected&exportMode=count&exportCount=1",
        "export=registrations&outcome=Rejected&exportMode=page", "export=analytics&range=24h" })
    {
        var downloaded = await StaffRequest(exportRole, "/staff-test/reporting?" + query);
        if (downloaded.Status != HttpStatusCode.OK) throw new InvalidOperationException("Authorized audited export failed.");
    }
    // Response completion includes audit finalization; wait briefly for the server task to finish.
    for (int i = 0; i < 40 && exportEvents.Count(e => e.Status == DashboardExportStatus.Completed && e.Actor == "synthetic-" + exportRole) < 3; i++)
        await Task.Delay(25);
    var completed = exportEvents.Where(e => e.Status == DashboardExportStatus.Completed && e.Actor == "synthetic-" + exportRole).ToArray();
    if (completed.Length != 3 || completed.Any(e => e.RowsWritten < 1 || !e.FinishedUtc.HasValue ||
        exportEvents.Count(x => x.ExportId == e.ExportId && x.Status == DashboardExportStatus.Started) != 1 ||
        exportEvents.Count(x => x.ExportId == e.ExportId && x.Status != DashboardExportStatus.Started) != 1) ||
        !completed.Any(e => e.Kind == "registrations" && e.Mode == "count" && e.RowsWritten == 1) ||
        !completed.Any(e => e.Kind == "analytics" && e.RowsWritten == 24 && e.IncludesContacts == false))
        throw new InvalidOperationException("Export audit metadata was missing or inaccurate.");
    int beforeCrossSite = exportEvents.Count;
    using (var crossSiteGet = new HttpRequestMessage(HttpMethod.Get, "/staff-test/reporting?export=registrations"))
    {
        crossSiteGet.Headers.Add("Cookie", AdminCookie(exportRole));
        crossSiteGet.Headers.Add("Sec-Fetch-Site", "cross-site");
        using var deniedGet = await exportClient.SendAsync(crossSiteGet);
        if (deniedGet.StatusCode != HttpStatusCode.MethodNotAllowed)
            throw new InvalidOperationException("GET export was not blocked.");
    }
    using var deniedExport = await ExportRequest("/staff-test/reporting?export=registrations", AdminCookie(exportRole), tokenRequired: false);
    using var crossSitePost = await ExportRequest("/staff-test/reporting?export=registrations", AdminCookie(exportRole), crossSite: true);
    if (deniedExport.StatusCode != HttpStatusCode.BadRequest || crossSitePost.StatusCode != HttpStatusCode.BadRequest ||
        exportEvents.Count != beforeCrossSite)
        throw new InvalidOperationException("Cross-site or tokenless export was permitted.");
    var maskedExport = await StaffRequest(exportRole, "/staff-test/local-masked?export=registrations");
    for (int i = 0; i < 40 && !exportEvents.Any(e => e.Status == DashboardExportStatus.Completed &&
        e.ContactDisclosure == RegistrationContactDisclosure.Masked); i++) await Task.Delay(25);
    if (maskedExport.Status != HttpStatusCode.OK || maskedExport.Body.Contains("masked@example.org", StringComparison.Ordinal) ||
        !exportEvents.Any(e => e.Status == DashboardExportStatus.Completed && e.ContactDisclosure == RegistrationContactDisclosure.Masked) ||
        !completed.Any(e => e.Kind == "registrations" && e.ContactDisclosure == RegistrationContactDisclosure.Full) ||
        !completed.Any(e => e.Kind == "analytics" && e.ContactDisclosure == RegistrationContactDisclosure.None))
        throw new InvalidOperationException("Masked, full or no-contact export audit was inaccurate.");
    failExportAudit = true;
    var unauditable = await StaffRequest(exportRole, "/staff-test/reporting?export=registrations&outcome=Rejected");
    failExportAudit = false;
    if (unauditable.Status != HttpStatusCode.ServiceUnavailable || unauditable.Body.Contains("synthetic@disposable.example.org", StringComparison.Ordinal))
        throw new InvalidOperationException("Export proceeded during audit outage.");
    // Deterministically interrupt a stream after a full batch, without relying on timing
    // a network disconnect. Audit completion must use a token independent of the request.
    using (var disconnected = new CancellationTokenSource())
    using (var body = new MemoryStream())
    {
        var context = new DefaultHttpContext { RequestServices = app.Services, RequestAborted = disconnected.Token };
        context.Response.Body = body;
        var end = RegistrationReportQuery.Hour(DateTimeOffset.UtcNow).AddHours(1);
        var query = new RegistrationReportQuery(end.AddHours(-24), end);
        var interrupted = new DashboardExportResult(new HiddenContactExportReader(disconnected), query,
            exportOptions, "synthetic-interrupted", "registrations", "all", null);
        await interrupted.ExecuteAsync(context);
        var records = exportEvents.Where(entry => entry.Actor == "synthetic-interrupted").ToArray();
        if (records.Length != 2 || records[0].Status != DashboardExportStatus.Started ||
            records[1].ExportId != records[0].ExportId || records[1].Status != DashboardExportStatus.Aborted ||
            records[1].RowsWritten != 64 || !records[1].FinishedUtc.HasValue)
            throw new InvalidOperationException("Interrupted export did not save an accurate terminal audit record.");
    }
    Console.WriteLine("Protected dashboard: separate export permission, hidden controls, masked filters, audit records, audit outage and incomplete reporting passed.");
    // Policy management has a different staff role; preview and publish both require CSRF tokens.
    using var policyClient = new HttpClient(new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false })
        { BaseAddress = new Uri(address) };
    string AdminCookie(string role, string? actor = null)
    {
        var options = app.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get("DashboardTest");
        var identity = new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, actor ?? ("synthetic-" + role)) }
            .Concat(role.Split(',').Select(r => new Claim(ClaimTypes.Role, r))), "DashboardTest");
        string value = options.TicketDataFormat.Protect(new AuthenticationTicket(new ClaimsPrincipal(identity),
            new AuthenticationProperties { IssuedUtc = DateTimeOffset.UtcNow, ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(2) }, "DashboardTest"));
        return options.Cookie.Name + "=" + value;
    }
    async Task<HttpResponseMessage> PolicyRequest(HttpMethod method, string? role = null, string? antiCookie = null,
        IEnumerable<KeyValuePair<string, string>>? form = null, string theme = "auto", string? actor = null)
    {
        using var request = new HttpRequestMessage(method, "/staff-test/policy?theme=" + theme);
        if (role != null) request.Headers.Add("Cookie", AdminCookie(role, actor) + (antiCookie == null ? "" : "; " + antiCookie));
        if (form != null) request.Content = new FormUrlEncodedContent(form);
        return await policyClient.SendAsync(request);
    }
    string Field(string body, string name)
    {
        var match = System.Text.RegularExpressions.Regex.Match(body,
            "name=\"" + System.Text.RegularExpressions.Regex.Escape(name) + "\" value=\"([^\"]*)\"");
        return match.Success ? WebUtility.HtmlDecode(match.Groups[1].Value) ?? "" : throw new InvalidOperationException("Missing policy form field: " + name);
    }
    const string policyRole = "RegistrationPolicyAdmin,RegistrationModeAdmin";
    const string ruleEditorRole = "RegistrationPolicyAdmin";
    using var reportingRequest = new HttpRequestMessage(HttpMethod.Get, "/staff-test/reporting?theme=dark");
    reportingRequest.Headers.Add("Cookie", AdminCookie(exportRole));
    using var themedReporting = await policyClient.SendAsync(reportingRequest);
    string reportingBody = await themedReporting.Content.ReadAsStringAsync();
    if (!themedReporting.IsSuccessStatusCode || !reportingBody.Contains("href=\"/staff-test/policy?theme=dark\"", StringComparison.Ordinal) ||
        !reportingBody.Contains(">Settings</a>", StringComparison.Ordinal))
        throw new InvalidOperationException("Settings navigation is missing.");
    if (!reportingBody.Contains("href=\"/staff-test/operations?theme=dark\"", StringComparison.Ordinal) ||
        !reportingBody.Contains("Export chart CSV", StringComparison.Ordinal) ||
        !reportingBody.Contains("All matching records", StringComparison.Ordinal) ||
        !reportingBody.Contains("Custom amount", StringComparison.Ordinal) ||
        !reportingBody.Contains("How the risk score was calculated", StringComparison.Ordinal) ||
        !reportingBody.Contains("A score is not a percent chance of spam", StringComparison.Ordinal))
        throw new InvalidOperationException("Operations navigation or recorded risk explanations are missing.");
    async Task<HttpResponseMessage> OperationsRequest(HttpMethod method, string? role = null)
    {
        using var request = new HttpRequestMessage(method, "/staff-test/operations?theme=dark&scope=other");
        if (role != null) request.Headers.Add("Cookie", AdminCookie(role));
        return await policyClient.SendAsync(request);
    }
    using var anonymousOps = await OperationsRequest(HttpMethod.Get);
    using var customerOps = await OperationsRequest(HttpMethod.Get, "Customer");
    using var reportingOps = await OperationsRequest(HttpMethod.Get, "RegistrationSecurityAdmin");
    using var policyOps = await OperationsRequest(HttpMethod.Get, "RegistrationPolicyAdmin");
    using var authorizedOps = await OperationsRequest(HttpMethod.Get, "RegistrationOperationsAdmin");
    using var writeOps = await OperationsRequest(HttpMethod.Post, "RegistrationOperationsAdmin");
    string operationsBody = await authorizedOps.Content.ReadAsStringAsync();
    if (anonymousOps.StatusCode != HttpStatusCode.Unauthorized || customerOps.StatusCode != HttpStatusCode.Forbidden ||
        reportingOps.StatusCode != HttpStatusCode.Forbidden || policyOps.StatusCode != HttpStatusCode.Forbidden ||
        authorizedOps.StatusCode != HttpStatusCode.OK || writeOps.StatusCode != HttpStatusCode.MethodNotAllowed ||
        authorizedOps.Headers.CacheControl?.NoStore != true ||
        !operationsBody.Contains("Local memory", StringComparison.Ordinal) ||
        !operationsBody.Contains("Activity and alerts", StringComparison.Ordinal) ||
        !operationsBody.Contains("Settings sync", StringComparison.Ordinal) ||
        !operationsBody.Contains("Verification email limits", StringComparison.Ordinal) ||
        !operationsBody.Contains("Last observed permits used", StringComparison.Ordinal) ||
        !operationsBody.Contains("3,200", StringComparison.Ordinal) ||
        !operationsBody.Contains("Storage information is not set up", StringComparison.Ordinal) ||
        !operationsBody.Contains("href=\"/staff-test/reporting?theme=dark\"", StringComparison.Ordinal) ||
        operationsBody.Contains("synthetic@disposable.example.org", StringComparison.Ordinal) ||
        operationsBody.Contains("tenant-b", StringComparison.Ordinal))
        throw new InvalidOperationException("Operations authorization, privacy, navigation or read-only behavior failed.");
    var cleanupCheckedAt = DateTimeOffset.UtcNow;
    foreach (var (cleanup, expected) in new (ReportingCleanupStatus?, string)[]
    {
        (null, "Last successful cleanup is unavailable"),
        (new ReportingCleanupStatus(null, false), "No successful cleanup recorded"),
        (new ReportingCleanupStatus(cleanupCheckedAt.AddHours(-48), true), "Cleanup may be overdue"),
        (new ReportingCleanupStatus(cleanupCheckedAt.AddHours(-1), false), "Settings changed since the last successful cleanup"),
        (new ReportingCleanupStatus(cleanupCheckedAt.AddHours(1), true), "Cleanup time appears to be in the future")
    })
    {
        var example = new RegistrationOperationsSnapshot(cleanupCheckedAt, ReportingConnectionHealth.Ready,
            null, null, new ReportingRetentionStatus(30, 0, true, false, false), null, false, null, null, cleanup);
        string body = OperationsPage.Render(example, "/staff-test/operations", null, "dark", false);
        if (!body.Contains(expected, StringComparison.Ordinal) || !body.Contains("Old data waiting to be deleted", StringComparison.Ordinal))
            throw new InvalidOperationException("Cleanup status or backlog warning is missing.");
    }
    var sampleHour = new DateTimeOffset(2026, 12, 27, 3, 0, 0, TimeSpan.Zero);
    var riskView = DashboardPage.Render(new RegistrationReportPage(new[]
    {
        new RegistrationReportRow(Guid.NewGuid(), sampleHour, RegistrationOutcome.Allowed, null, null, null, 40,
            "Allow", "Allow", "Enforce", "NotAttempted", "Unknown", null, 2, Array.Empty<RegistrationReportFinding>()),
        new RegistrationReportRow(Guid.NewGuid(), sampleHour, RegistrationOutcome.Allowed, null, null, null, 5,
            "Review", "Allow", "Monitor", "NotAttempted", "Unknown", null, 3, Array.Empty<RegistrationReportFinding>()),
        new RegistrationReportRow(Guid.NewGuid(), sampleHour, RegistrationOutcome.Blocked, null, null, null, 5,
            "Reject", "Reject", "Enforce", "NotAttempted", "Unknown", null, 4, Array.Empty<RegistrationReportFinding>())
    }, Array.Empty<RegistrationReportHour>(), Array.Empty<string>(), false, "Synthetic"),
        new RegistrationReportQuery(sampleHour, sampleHour.AddHours(1)), canExport: false);
    if (!riskView.Contains("class=\"risk good\">40", StringComparison.Ordinal) ||
        !riskView.Contains("class=\"risk review\">5", StringComparison.Ordinal) ||
        !riskView.Contains("class=\"risk bad\">5", StringComparison.Ordinal) ||
        !riskView.Contains("Would review in Enforce", StringComparison.Ordinal))
        throw new InvalidOperationException("Risk styling ignored the recorded recommendation.");

    string alertPreview = OperationsPage.Render(new RegistrationOperationsSnapshot(sampleHour.AddMinutes(16),
        ReportingConnectionHealth.LocalMemory, activity: new RegistrationOperationsActivity(sampleHour, new[]
        {
            new RegistrationReportHour(sampleHour.AddHours(-2), RegistrationOutcome.Blocked, 100),
            new RegistrationReportHour(sampleHour.AddHours(-1), RegistrationOutcome.RateLimited, 120)
        }, 100, 12)), "/staff-test/operations", "/staff-test/reporting", "dark", false);
    if (!alertPreview.Contains("Dec 27, 2026 02:00 to 03:00 UTC", StringComparison.Ordinal) ||
        !alertPreview.Contains("Dec 27, 2026 01:00 to 02:00 UTC", StringComparison.Ordinal) ||
        !alertPreview.Contains("Alerts in the last 24 hours (2)", StringComparison.Ordinal) ||
        !alertPreview.Contains("Activity tracking is under pressure", StringComparison.Ordinal) ||
        !alertPreview.Contains("12 reported attempts", StringComparison.Ordinal) ||
        !alertPreview.Contains("&#128295;", StringComparison.Ordinal))
        throw new InvalidOperationException("Operations alert timestamps, history or icon are missing.");
    // Exercise the real guard, not fabricated registration report totals.
    var scopedBudgets = new VerificationBudgetMonitor("budget-test");
    var observedBudgets = new List<VerificationBudgetObservation>();
    var budgetGuard = new VerificationGuard(new VerificationGuardOptions
    {
        SustainedScopeQuota = new VerificationQuota(10, TimeSpan.FromDays(1)),
        ReservedCapacityPercent = 20,
        OnBudgetObserved = observation =>
        {
            observedBudgets.Add(observation);
            scopedBudgets.Record(observation);
        }
    }, clock: () => sampleHour);
    string BudgetPage(DateTimeOffset checkedAt) => OperationsPage.Render(
        new RegistrationOperationsSnapshot(checkedAt, ReportingConnectionHealth.LocalMemory),
        "/staff-test/operations", "/staff-test/reporting", "dark", false, verificationBudgets: scopedBudgets);
    if (!BudgetPage(sampleHour).Contains("No observations yet.", StringComparison.Ordinal))
        throw new InvalidOperationException("Missing budget counts looked like zero.");
    for (int i = 0; i < 7; i++)
        if (!budgetGuard.TryAcquire(new VerificationRequest($"budget{i}@example.org", IPAddress.Parse("192.0.2.50"), scope: "budget-test")).CanSend)
            throw new InvalidOperationException("Synthetic budget fixture failed.");
    // A late callback from the same storage timestamp must not lower the observed count.
    scopedBudgets.Record(observedBudgets.First(o => o.Dimension == VerificationDimension.SustainedScope));
    if (!budgetGuard.TryAcquire(new VerificationRequest("other@example.org", IPAddress.Parse("192.0.2.51"), scope: "other-scope")).CanSend)
        throw new InvalidOperationException("Synthetic out-of-scope fixture failed.");
    string budgetWarning = BudgetPage(sampleHour);
    if (!budgetWarning.Contains("Approaching ordinary limit", StringComparison.Ordinal) ||
        !budgetWarning.Contains("7 / 8", StringComparison.Ordinal) ||
        !budgetWarning.Contains("Ordinary permits left at last check: 1", StringComparison.Ordinal) ||
        budgetWarning.Contains("All schools/sites", StringComparison.Ordinal) ||
        budgetWarning.Contains("other-scope", StringComparison.Ordinal) ||
        budgetWarning.Contains("budget0@example.org", StringComparison.Ordinal))
        throw new InvalidOperationException("Budget warning or scope isolation failed.");
    if (!budgetGuard.TryAcquire(new VerificationRequest("last@example.org", IPAddress.Parse("192.0.2.52"), scope: "budget-test")).CanSend ||
        !BudgetPage(sampleHour).Contains("Ordinary limit reached", StringComparison.Ordinal) ||
        !BudgetPage(sampleHour.AddMinutes(6)).Contains("Last count may be out of date", StringComparison.Ordinal) ||
        BudgetPage(sampleHour.AddMinutes(6)).Contains("Ordinary limit reached", StringComparison.Ordinal))
        throw new InvalidOperationException("Budget exhaustion or stale status failed.");
    Console.WriteLine("Verification budget observations: early warning, scope isolation, exhaustion and stale counts passed.");
    string oversizedExportPage = DashboardPage.Render(new RegistrationReportPage(
        new[] { new RegistrationReportRow(Guid.NewGuid(), sampleHour.AddMinutes(-10), RegistrationOutcome.Allowed,
            null, null, null, 0, "Allow", "Allow", "Enforce", "NotAttempted", "Unknown", null, 0, Array.Empty<RegistrationReportFinding>()) },
        Array.Empty<RegistrationReportHour>(), Array.Empty<string>(), true, "Test", matchingDetails: 1001),
        new RegistrationReportQuery(sampleHour.AddHours(-24), sampleHour));
    if (!oversizedExportPage.Contains("class=\"export-filtered\" disabled", StringComparison.Ordinal) ||
        !oversizedExportPage.Contains("Narrow your filters to 1,000 records or fewer to export.", StringComparison.Ordinal))
        throw new InvalidOperationException("Oversized detail export guidance is missing.");
    string fullExportMenu = DashboardPage.Render(new RegistrationReportPage(Array.Empty<RegistrationReportRow>(),
        Array.Empty<RegistrationReportHour>(), Array.Empty<string>(), true, "Test", matchingDetails: 1001),
        new RegistrationReportQuery(sampleHour.AddHours(-24), sampleHour), streamingExports: true);
    if (!fullExportMenu.Contains("value=\"all\" checked autofocus> All matching records", StringComparison.Ordinal) ||
        !fullExportMenu.Contains("value=\"page\"> Current page", StringComparison.Ordinal) ||
        !fullExportMenu.Contains("value=\"count\"> Custom amount", StringComparison.Ordinal) ||
        !fullExportMenu.Contains("aria-haspopup=\"dialog\"", StringComparison.Ordinal) ||
        !fullExportMenu.Contains("id=\"registration-export-dialog\"", StringComparison.Ordinal) ||
        !fullExportMenu.Contains("type=\"button\">Cancel", StringComparison.Ordinal) ||
        fullExportMenu.Contains("class=\"export-filtered\" disabled", StringComparison.Ordinal))
        throw new InvalidOperationException("Streaming reader incorrectly shows the legacy export cap.");
    Console.WriteLine("Operations dashboard: dedicated staff role, no contact data, read-only route and no-store passed.");
    using var noPolicyAuth = await PolicyRequest(HttpMethod.Get);
    using var readOnlyPolicyAuth = await PolicyRequest(HttpMethod.Get, "RegistrationSecurityAdmin");
    using var noPolicyPost = await PolicyRequest(HttpMethod.Post, "Customer");
    if (noPolicyAuth.StatusCode != HttpStatusCode.Unauthorized || readOnlyPolicyAuth.StatusCode != HttpStatusCode.Forbidden ||
        noPolicyPost.StatusCode != HttpStatusCode.Forbidden) throw new InvalidOperationException("Policy authorization failed.");
    using var editor = await PolicyRequest(HttpMethod.Get, policyRole, theme: "dark");
    if (!editor.IsSuccessStatusCode) throw new InvalidOperationException("Policy editor unavailable.");
    string editorBody = await editor.Content.ReadAsStringAsync();
    if (!editorBody.Contains("Host default: 35", StringComparison.Ordinal) ||
        !editorBody.Contains("Action key", StringComparison.Ordinal) ||
        !editorBody.Contains("Default action &amp; points", StringComparison.Ordinal) ||
        !editorBody.Contains("About this rule", StringComparison.Ordinal) ||
        !editorBody.Contains("name=\"s20\" type=\"number\" min=\"0\" max=\"100\" value=\"0\" required", StringComparison.Ordinal) ||
        !editorBody.Contains("The default is zero points unless your app expects North American local numbers.", StringComparison.Ordinal) ||
        !editorBody.Contains("null MX record", StringComparison.Ordinal) ||
        !editorBody.Contains("data-theme=\"dark\"", StringComparison.Ordinal) ||
        !editorBody.Contains("href=\"/staff-test/reporting?theme=dark\"", StringComparison.Ordinal) ||
        !editorBody.Contains(">Review changes</button>", StringComparison.Ordinal) ||
        !editorBody.Contains("name=\"mode\" value=\"Monitor\"", StringComparison.Ordinal))
        throw new InvalidOperationException("Policy editor default values or explanations are missing.");
    // The editor keeps an inline Review button without JavaScript and permits only the
    // fixed enhancement script in its CSP. The floating controls must belong to the preview form.
    int policyScriptStart = editorBody.IndexOf("<script>", StringComparison.Ordinal);
    int policyScriptEnd = editorBody.IndexOf("</script>", StringComparison.Ordinal);
    if (!editorBody.Contains("id=\"policy-edit-form\" method=\"post\"", StringComparison.Ordinal) ||
        !editorBody.Contains("id=\"policy-review-bar\">", StringComparison.Ordinal) ||
        !editorBody.Contains("id=\"policy-reset\" type=\"button\" hidden", StringComparison.Ordinal) ||
        !editorBody.Contains("You have unsaved changes", StringComparison.Ordinal) ||
        policyScriptStart < 0 || policyScriptEnd <= policyScriptStart + "<script>".Length)
        throw new InvalidOperationException("Policy unsaved-change controls are missing.");
    string policyScript = editorBody.Substring(policyScriptStart + "<script>".Length,
        policyScriptEnd - policyScriptStart - "<script>".Length);
    string policyScriptHash = Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(policyScript)));
    if (!editor.Headers.TryGetValues("Content-Security-Policy", out var policyHeaders) ||
        !policyHeaders.Single().Contains("script-src 'sha256-" + policyScriptHash + "'", StringComparison.Ordinal))
        throw new InvalidOperationException("Policy editor script is not protected by its exact CSP hash.");
    string antiCookie = editor.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
    string antiforgeryName = "__RequestVerificationToken";
    string token = Field(editorBody, antiforgeryName);
    using var noCsrf = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie,
        new[] { new KeyValuePair<string, string>("operation", "preview") });
    if (noCsrf.StatusCode != HttpStatusCode.BadRequest || policies.Current.Version != 0)
        throw new InvalidOperationException("Policy CSRF protection failed.");
    var draftFields = new Dictionary<string, string>
    {
        [antiforgeryName] = token, ["operation"] = "preview", ["version"] = "0", ["threshold"] = "", ["mode"] = "Monitor"
    };
    foreach (var reason in DetectorPolicy.EditableReasons)
    {
        draftFields["a" + (int)reason] = reason == ReasonCode.DisposableEmailDomain ? "Review" : "Default";
        draftFields["s" + (int)reason] = "20";
    }
    using var ruleEditor = await PolicyRequest(HttpMethod.Get, ruleEditorRole, actor: "synthetic-" + policyRole);
    string ruleEditorBody = await ruleEditor.Content.ReadAsStringAsync();
    string ruleCookie = ruleEditor.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
    string ruleToken = Field(ruleEditorBody, antiforgeryName);
    if (!ruleEditor.IsSuccessStatusCode || ruleEditorBody.Contains("name=\"mode\"", StringComparison.Ordinal))
        throw new InvalidOperationException("A rule-only editor can see mode controls.");
    var forgedMode = new Dictionary<string, string>(draftFields) { [antiforgeryName] = ruleToken };
    using var deniedMode = await PolicyRequest(HttpMethod.Post, ruleEditorRole, ruleCookie, forgedMode, actor: "synthetic-" + policyRole);
    if (deniedMode.StatusCode != HttpStatusCode.Forbidden || policies.Current.Version != 0)
        throw new InvalidOperationException("Rule-only editor could preview a mode change.");
    forgedMode.Remove("mode");
    using var rulePreview = await PolicyRequest(HttpMethod.Post, ruleEditorRole, ruleCookie, forgedMode, actor: "synthetic-" + policyRole);
    if (!rulePreview.IsSuccessStatusCode) throw new InvalidOperationException("Rule-only editing was denied.");
    var unchangedFields = new Dictionary<string, string>(draftFields)
    {
        ["a" + (int)ReasonCode.DisposableEmailDomain] = "Default", ["mode"] = "Default"
    };
    using var unchanged = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, unchangedFields);
    string unchangedBody = await unchanged.Content.ReadAsStringAsync();
    if (!unchanged.IsSuccessStatusCode || policies.Current.Version != 0 ||
        !unchangedBody.Contains("No changes to review", StringComparison.Ordinal))
        throw new InvalidOperationException("Unchanged settings did not return a helpful message.");
    // A mode or score threshold by itself should not show an unrelated all-history count.
    foreach (var modeOrThreshold in new[]
    {
        new Dictionary<string, string>(unchangedFields) { ["mode"] = "Monitor" },
        new Dictionary<string, string>(unchangedFields) { ["threshold"] = "45" }
    })
    {
        using var simplePreview = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, modeOrThreshold);
        string simpleBody = await simplePreview.Content.ReadAsStringAsync();
        if (!simplePreview.IsSuccessStatusCode || policies.Current.Version != 0 ||
            simpleBody.Contains("Recent matching attempts", StringComparison.Ordinal) ||
            simpleBody.Contains("<tr><td>Unrecognized local phone format</td>", StringComparison.Ordinal) ||
            !simpleBody.Contains("Confirm changes", StringComparison.Ordinal) ||
            !simpleBody.Contains("name=\"confirm\" value=\"yes\" required", StringComparison.Ordinal))
            throw new InvalidOperationException("Mode or threshold preview showed unrelated activity or omitted confirmation.");
    }

    // Rule edits still show matching history, even when the mode changes too.
    var ruleOnlyFields = new Dictionary<string, string>(draftFields) { ["mode"] = "Default" };
    using var ruleOnlyPreview = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, ruleOnlyFields);
    string ruleOnlyBody = await ruleOnlyPreview.Content.ReadAsStringAsync();
    if (!ruleOnlyPreview.IsSuccessStatusCode || policies.Current.Version != 0 ||
        !ruleOnlyBody.Contains("Recent matching attempts", StringComparison.Ordinal) ||
        !ruleOnlyBody.Contains("had at least one of the warnings you are changing", StringComparison.Ordinal) ||
        !ruleOnlyBody.Contains("Confirm changes", StringComparison.Ordinal) ||
        !ruleOnlyBody.Contains("These changes may allow more registrations through", StringComparison.Ordinal))
        throw new InvalidOperationException("Rule preview omitted relevant activity or confirmation.");

    using var preview = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, draftFields, theme: "dark");
    string previewBody = await preview.Content.ReadAsStringAsync();
    if (!preview.IsSuccessStatusCode || policies.Current.Version != 0 ||
        !previewBody.Contains("Recent matching attempts", StringComparison.Ordinal) ||
        !previewBody.Contains("Confirm changes", StringComparison.Ordinal) ||
        !previewBody.Contains("had at least one of the warnings you are changing", StringComparison.Ordinal) ||
        !previewBody.Contains("Nothing has changed yet", StringComparison.Ordinal) ||
        !previewBody.Contains("Monitor turns off blocks and holds from detection rules", StringComparison.Ordinal) ||
        previewBody.Contains("id=\"policy-review-bar\"", StringComparison.Ordinal) ||
        previewBody.Contains("<script>", StringComparison.Ordinal))
        throw new InvalidOperationException("Policy preview changed active state or failed.");
    var confirm = new Dictionary<string, string>
    {
        [antiforgeryName] = Field(previewBody, antiforgeryName), ["operation"] = "publish",
        ["preview"] = Field(previewBody, "preview"), ["confirm"] = "yes"
    };
    var unconfirmed = new Dictionary<string, string>(confirm);
    unconfirmed.Remove("confirm");
    using var notConfirmed = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, unconfirmed);
    if (notConfirmed.StatusCode != HttpStatusCode.BadRequest || policies.Current.Version != 0)
        throw new InvalidOperationException("Unconfirmed policy publication was accepted.");
    // Submit a valid publish payload without a CSRF token (not malformed input).
    var missingCsrf = new Dictionary<string, string>(confirm);
    missingCsrf.Remove(antiforgeryName);
    using var forgedPublish = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, missingCsrf);
    if (forgedPublish.StatusCode != HttpStatusCode.BadRequest || policies.Current.Version != 0)
        throw new InvalidOperationException("A valid publish without antiforgery token was accepted.");
    using var otherEditor = await PolicyRequest(HttpMethod.Get, policyRole, actor: "synthetic-other-policy-admin");
    var otherBody = await otherEditor.Content.ReadAsStringAsync();
    string otherCookie = otherEditor.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
    var stolenPreview = new Dictionary<string, string>(confirm) { [antiforgeryName] = Field(otherBody, antiforgeryName) };
    using var otherActorPublish = await PolicyRequest(HttpMethod.Post, policyRole, otherCookie, stolenPreview, actor: "synthetic-other-policy-admin");
    if (otherActorPublish.StatusCode != HttpStatusCode.Conflict || policies.Current.Version != 0)
        throw new InvalidOperationException("A valid preview was published by another staff member.");
    var removedPermission = new Dictionary<string, string>(confirm) { [antiforgeryName] = ruleToken };
    using var deniedPublish = await PolicyRequest(HttpMethod.Post, ruleEditorRole, ruleCookie, removedPermission, actor: "synthetic-" + policyRole);
    if (deniedPublish.StatusCode != HttpStatusCode.Forbidden || policies.Current.Version != 0)
        throw new InvalidOperationException("Mode permission was not rechecked at publication.");
    using var applied = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, confirm, theme: "dark");
    if (applied.StatusCode != HttpStatusCode.Redirect || applied.Headers.Location?.OriginalString != "/staff-test/policy?theme=dark" || policies.Current.Version != 1 ||
        policies.Current.Policy.Overrides[ReasonCode.DisposableEmailDomain].Action != RuleAction.Review ||
        policies.Current.Policy.ModeOverride != ShieldMode.Monitor ||
        app.Services.GetRequiredService<SpamDetector>().AnalyzeWithPolicy(
            new RegistrationContext("invalid@example.org", "123", scope: "example-staging"), policies.Current).Decision != SpamDecision.Allow)
        throw new InvalidOperationException("Confirmed policy publication failed.");
    using var stale = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, confirm);
    if (stale.StatusCode != HttpStatusCode.Conflict || policies.Current.Version != 1)
        throw new InvalidOperationException("Stale policy preview was accepted.");
    const string monitorWarning = "Monitor mode: detection is not blocking registrations.";
    var monitorActivity = await StaffRequest(staffRole, "/staff-test/reporting");
    using var monitorOps = await OperationsRequest(HttpMethod.Get, "RegistrationOperationsAdmin");
    using var monitorSettings = await PolicyRequest(HttpMethod.Get, ruleEditorRole);
    var monitorRetention = await StaffRequest("RegistrationRetentionAdmin", "/staff-test/retention");
    if (!monitorActivity.Body.Contains(monitorWarning, StringComparison.Ordinal) ||
        !(await monitorOps.Content.ReadAsStringAsync()).Contains(monitorWarning, StringComparison.Ordinal) ||
        !(await monitorSettings.Content.ReadAsStringAsync()).Contains(monitorWarning, StringComparison.Ordinal) ||
        !monitorRetention.Body.Contains(monitorWarning, StringComparison.Ordinal))
        throw new InvalidOperationException("Monitor warning missing from a dashboard page.");
    using var deniedRestore = await PolicyRequest(HttpMethod.Post, ruleEditorRole, ruleCookie, new Dictionary<string, string>
    {
        [antiforgeryName] = ruleToken, ["operation"] = "restore", ["version"] = "1", ["target"] = "0"
    }, actor: "synthetic-" + policyRole);
    if (deniedRestore.StatusCode != HttpStatusCode.Forbidden || policies.Current.Version != 1)
        throw new InvalidOperationException("A rule editor can restore a different protection mode.");
    using var restore = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, new Dictionary<string, string>
    {
        [antiforgeryName] = token, ["operation"] = "restore", ["version"] = "1", ["target"] = "0"
    });
    string restoreBody = await restore.Content.ReadAsStringAsync();
    if (!restore.IsSuccessStatusCode || policies.Current.Version != 1)
        throw new InvalidOperationException("Restore preview failed.");
    confirm[antiforgeryName] = Field(restoreBody, antiforgeryName);
    confirm["preview"] = Field(restoreBody, "preview");
    using var restored = await PolicyRequest(HttpMethod.Post, policyRole, antiCookie, confirm);
    if (restored.StatusCode != HttpStatusCode.Redirect || policies.Current.Version != 2 ||
        policies.Current.RestoredFrom != 0 || policies.Current.Policy.Encode() != DetectorPolicy.Default.Encode() ||
        app.Services.GetRequiredService<SpamDetector>().AnalyzeWithPolicy(
            new RegistrationContext("invalid@example.org", "123", scope: "example-staging"), policies.Current).Decision != SpamDecision.Reject)
        throw new InvalidOperationException("Policy restore failed.");
    if ((await StaffRequest(staffRole, "/staff-test/reporting")).Body.Contains(monitorWarning, StringComparison.Ordinal))
        throw new InvalidOperationException("Monitor warning persisted after restoring Enforce.");
    Console.WriteLine("Policy admin: separate mode permission, CSRF, preview, confirmed publish, stale conflict, Monitor banners and rollback passed.");
    const string retentionRole = "RegistrationRetentionAdmin";
    async Task<HttpResponseMessage> RetentionRequest(HttpMethod method, string? role = null, string? cookie = null,
        IEnumerable<KeyValuePair<string, string>>? fields = null)
    {
        using var request = new HttpRequestMessage(method, "/staff-test/retention?theme=dark");
        if (role != null) request.Headers.Add("Cookie", AdminCookie(role) + (cookie == null ? "" : "; " + cookie));
        if (fields != null) request.Content = new FormUrlEncodedContent(fields);
        return await policyClient.SendAsync(request);
    }
    using var retentionAnon = await RetentionRequest(HttpMethod.Get);
    using var retentionWrongRole = await RetentionRequest(HttpMethod.Get, policyRole);
    using var retentionWrongPost = await RetentionRequest(HttpMethod.Post, "RegistrationOperationsAdmin");
    if (retentionAnon.StatusCode != HttpStatusCode.Unauthorized || retentionWrongRole.StatusCode != HttpStatusCode.Forbidden ||
        retentionWrongPost.StatusCode != HttpStatusCode.Forbidden)
        throw new InvalidOperationException("Retention authorization failed.");
    using var retentionEditor = await RetentionRequest(HttpMethod.Get, retentionRole);
    string retentionBody = await retentionEditor.Content.ReadAsStringAsync();
    if (!retentionEditor.IsSuccessStatusCode || retentionEditor.Headers.CacheControl?.NoStore != true ||
        !retentionBody.Contains("min=\"30\" max=\"365\" step=\"1\" required", StringComparison.Ordinal) ||
        !retentionBody.Contains("value=\"30\"><span>days</span>", StringComparison.Ordinal) ||
        !retentionBody.Contains("SQL chart totals have no automatic expiry.", StringComparison.Ordinal) ||
        editorBody.Contains("id=\"retention\"", StringComparison.Ordinal))
        throw new InvalidOperationException("Retention defaults or navigation missing.");
    using var combinedSettings = await PolicyRequest(HttpMethod.Get, policyRole + "," + retentionRole, theme: "dark");
    string combinedBody = await combinedSettings.Content.ReadAsStringAsync();
    if (!combinedSettings.IsSuccessStatusCode || !combinedBody.Contains("id=\"retention\"", StringComparison.Ordinal) ||
        !combinedBody.Contains("action=\"/staff-test/retention?theme=dark\"", StringComparison.Ordinal) ||
        !combinedBody.Contains("Save retention", StringComparison.Ordinal))
        throw new InvalidOperationException("Authorized inline retention panel missing.");
    string retentionCookie = retentionEditor.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
    string retentionToken = Field(retentionBody, "__RequestVerificationToken");
    var retentionFields = new Dictionary<string, string>
    {
        ["operation"] = "save", ["version"] = Field(retentionBody, "version"), ["days"] = "73"
    };
    using var retentionNoCsrf = await RetentionRequest(HttpMethod.Post, retentionRole, retentionCookie, retentionFields);
    if (retentionNoCsrf.StatusCode != HttpStatusCode.BadRequest)
        throw new InvalidOperationException("Retention accepted a missing CSRF token.");
    retentionFields["__RequestVerificationToken"] = retentionToken;
    foreach (string invalidDays in new[] { "7", "366", "45.5", "" })
    {
        retentionFields["days"] = invalidDays;
        using var unsafeRetention = await RetentionRequest(HttpMethod.Post, retentionRole, retentionCookie, retentionFields);
        if (unsafeRetention.StatusCode != HttpStatusCode.BadRequest)
            throw new InvalidOperationException("Unsafe or invalid retention accepted.");
    }
    retentionFields["days"] = "73";
    using var longerRetention = await RetentionRequest(HttpMethod.Post, retentionRole, retentionCookie, retentionFields);
    if (longerRetention.StatusCode != HttpStatusCode.Redirect || (await retentionSettings.ReadAsync()).DetailDays != 73)
        throw new InvalidOperationException("Retention increase was not saved.");
    using var staleRetention = await RetentionRequest(HttpMethod.Post, retentionRole, retentionCookie, retentionFields);
    if (staleRetention.StatusCode != HttpStatusCode.Conflict)
        throw new InvalidOperationException("Stale retention update accepted.");
    retentionFields["version"] = "2";
    retentionFields["days"] = "45";
    using var reductionPreview = await RetentionRequest(HttpMethod.Post, retentionRole, retentionCookie, retentionFields);
    string reductionBody = await reductionPreview.Content.ReadAsStringAsync();
    if (!reductionPreview.IsSuccessStatusCode || !reductionBody.Contains("Shorten registration history?", StringComparison.Ordinal) ||
        (await retentionSettings.ReadAsync()).DetailDays != 73)
        throw new InvalidOperationException("Retention reduction did not require confirmation.");
    var retentionConfirm = new Dictionary<string, string>
    {
        ["operation"] = "confirm", ["confirm"] = "yes", ["preview"] = Field(reductionBody, "preview"),
        ["__RequestVerificationToken"] = retentionToken
    };
    using var confirmedRetention = await RetentionRequest(HttpMethod.Post, retentionRole, retentionCookie, retentionConfirm);
    if (confirmedRetention.StatusCode != HttpStatusCode.Redirect || (await retentionSettings.ReadAsync()).DetailDays != 45)
        throw new InvalidOperationException("Confirmed retention reduction failed.");
    using var replayedRetention = await RetentionRequest(HttpMethod.Post, retentionRole, retentionCookie, retentionConfirm);
    if (replayedRetention.StatusCode != HttpStatusCode.Conflict)
        throw new InvalidOperationException("Replayed retention confirmation accepted.");
    string combinedCookie = combinedSettings.Headers.GetValues("Set-Cookie").Single().Split(';')[0];
    using var inlineSave = await RetentionRequest(HttpMethod.Post, policyRole + "," + retentionRole, combinedCookie,
        new Dictionary<string, string>
        {
            ["operation"] = "save", ["version"] = "3", ["days"] = "61", ["returnToSettings"] = "yes",
            ["__RequestVerificationToken"] = Field(combinedBody, "__RequestVerificationToken")
        });
    if (inlineSave.StatusCode != HttpStatusCode.Redirect ||
        inlineSave.Headers.Location?.OriginalString != "/staff-test/policy?theme=dark#retention" ||
        (await retentionSettings.ReadAsync()).DetailDays != 61)
        throw new InvalidOperationException("Inline retention save did not return to settings.");
    using var savedSettings = await PolicyRequest(HttpMethod.Get, policyRole + "," + retentionRole, theme: "dark");
    if (!savedSettings.IsSuccessStatusCode ||
        !(await savedSettings.Content.ReadAsStringAsync()).Contains("value=\"61\"><span>days</span>", StringComparison.Ordinal))
        throw new InvalidOperationException("Custom retention value did not persist in settings.");
    Console.WriteLine("Retention settings: defaults, separate authorization, CSRF, safe bounds, confirmation and revision conflicts passed.");

    Console.WriteLine("HTTP integration self-test passed: 4 synthetic dispatches, 8 withheld before endpoint-budget test, identical public responses.");
}
finally
{
    await app.StopAsync();
    await app.DisposeAsync();
}

internal sealed record RegistrationInput(string? Email, string? Phone, string? Cell);

internal sealed class FakeMailSender
{
    private int _count;
    public int Count => Volatile.Read(ref _count);
    public void Record(IReadOnlyDictionary<string, string> metadata)
    {
        if (!metadata.ContainsKey(SendGridVerificationMetadata.PermitArgument))
            throw new InvalidOperationException("Missing permit correlation.");
        Interlocked.Increment(ref _count);
    }
}

// A production host can register the same worker with a durable shared policy store.
internal sealed class PolicyRefreshWorker : BackgroundService
{
    private readonly DetectorPolicyManager manager;

    public PolicyRefreshWorker(DetectorPolicyManager manager)
    {
        this.manager = manager;
    }

    protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
        manager.RunRefreshLoopAsync(TimeSpan.FromSeconds(15), stoppingToken);
}

// Synthetic test reader models contact-hidden SQL reporting. A filtered read is a test
// failure: the route must refuse the search before the streaming reader is queried.
internal sealed class HiddenContactExportReader : IRegistrationReportExportReader
{
    private readonly CancellationTokenSource? interrupt;
    public HiddenContactExportReader(CancellationTokenSource? interrupt = null) => this.interrupt = interrupt;
    public bool CanExportContacts => false;
    public Task<RegistrationReportPage> ReadAsync(RegistrationReportQuery query, CancellationToken cancellationToken = default)
    {
        if (query.EmailDomain != null || query.PhoneLastFour != null) throw new InvalidOperationException("Masked query reached test reader.");
        return Task.FromResult(new RegistrationReportPage(Array.Empty<RegistrationReportRow>(),
            Array.Empty<RegistrationReportHour>(), Array.Empty<string>(), false, "Synthetic masked"));
    }
    public async IAsyncEnumerable<RegistrationReportRow> ExportAsync(RegistrationReportQuery query, long? maximum = null,
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        if (query.EmailDomain != null || query.PhoneLastFour != null) throw new InvalidOperationException("Masked query reached test reader.");
        await Task.Yield();
        if (interrupt == null) yield break;
        for (int i = 0; i < 64; i++)
            yield return new RegistrationReportRow(Guid.NewGuid(), query.From, RegistrationOutcome.Allowed,
                null, null, null, 0, "Allow", "Allow", "Monitor", "NotAttempted", "Unknown", null, 0,
                Array.Empty<RegistrationReportFinding>());
        interrupt.Cancel();
        cancellationToken.ThrowIfCancellationRequested();
    }
}
