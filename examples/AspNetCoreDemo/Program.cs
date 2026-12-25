using System.Net;
using System.Net.Http.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.RateLimiting;
using SpamShield;
using SpamShield.Verification;
using SpamShield.SendGrid;

// Loopback-only teaching example. No real email, accounts, credentials or proxy trust.
bool selfTest = args.Contains("--self-test", StringComparer.Ordinal);
var builder = WebApplication.CreateBuilder(Array.Empty<string>());
builder.WebHost.ConfigureKestrel(options =>
{
    options.Listen(IPAddress.Loopback, selfTest ? 0 : 5080);
    options.Limits.MaxRequestBodySize = 4096;
});
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = 429;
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
builder.Services.AddSingleton(new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce }));
builder.Services.AddSingleton(new VerificationGuard(new VerificationGuardOptions
{
    RecipientQuota = new VerificationQuota(2, TimeSpan.FromMinutes(15)),
    OnStorageFailure = d => Console.Error.WriteLine($"Storage unavailable: {d.Operation}/{d.Kind}")
}));
builder.Services.AddSingleton<FakeMailSender>();
var app = builder.Build();
app.UseRateLimiter();
app.MapPost("/registration/verification", (RegistrationInput input, HttpContext context,
    SpamDetector detector, VerificationGuard guard, FakeMailSender sender) =>
{
    // Demo only: allow synthetic recipients exclusively. Scope and source are server-owned.
    const string scope = "example-staging";
    if (input.Email?.EndsWith("@example.org", StringComparison.OrdinalIgnoreCase) == true)
    {
        var ip = context.Connection.RemoteIpAddress;
        var risk = detector.Analyze(new RegistrationContext(input.Email, input.Phone, input.Cell, ip, scope));
        if (risk.Decision == SpamDecision.Allow)
        {
            var permit = guard.TryAcquire(new VerificationRequest(input.Email, ip, scope: scope));
            if (permit.CanSend) sender.Record(SendGridVerificationMetadata.Create(permit));
        }
    }
    // Same public response for risk decisions and quotas; details stay internal.
    return Results.Accepted(value: new { message = "If eligible, verification will be started." });
}).RequireRateLimiting("registration");

if (!selfTest)
{
    await app.RunAsync();
    return;
}

await app.StartAsync();
try
{
    string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
    using var client = new HttpClient { BaseAddress = new Uri(address) };
    var sender = app.Services.GetRequiredService<FakeMailSender>();
    string? expectedBody = null;
    async Task Submit(string email, string phone, int expectedCount)
    {
        using var response = await client.PostAsJsonAsync("/registration/verification",
            new RegistrationInput(email, phone, null));
        string body = await response.Content.ReadAsStringAsync();
        expectedBody ??= body;
        if (response.StatusCode != HttpStatusCode.Accepted || body != expectedBody || sender.Count != expectedCount)
            throw new InvalidOperationException("Unexpected registration response or fake dispatch count.");
    }

    await Submit("member@example.org", "+12022345678", 1);
    await Submit("member@example.org", "+12022345678", 2);
    await Submit("member@example.org", "+12022345678", 2);
    await Submit("another@example.org", "+12021234567", 2);
    await Submit("invalid@example.org", "not-a-phone", 2);
    await Submit("external@example.net", "+12022345678", 2);
    // The loopback source has used six requests; exhaust its endpoint budget
    // without issuing real or synthetic mail, then require a generic 429.
    for (int i = 0; i < 24; i++)
        await Submit($"external{i}@example.net", "+12022345678", 2);
    using (var rateLimited = await client.PostAsJsonAsync("/registration/verification",
        new RegistrationInput("external@example.net", "+12022345678", null)))
        if (rateLimited.StatusCode != HttpStatusCode.TooManyRequests || sender.Count != 2)
            throw new InvalidOperationException("Source rate limiter did not reject over-budget request.");
    Console.WriteLine("Partitioned endpoint rate limit passed.");
    Console.WriteLine("HTTP integration self-test passed: 2 synthetic dispatches, 4 withheld, identical public responses.");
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
