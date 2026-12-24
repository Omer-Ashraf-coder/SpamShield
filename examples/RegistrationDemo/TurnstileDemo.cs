using System.Net;
using System.Text;
using System.Text.Json;
using SpamShield.Turnstile;

namespace SpamShield.Examples;

internal static class TurnstileDemo
{
    // No Cloudflare request is made. The test-only transport returns synthetic Siteverify metadata.
    internal static async Task RunAsync()
    {
        const string context = "synthetic_context_123456";
        var now = DateTimeOffset.UtcNow;
        using var verifier = new TurnstileVerifier("synthetic-server-secret",
            new TurnstileOptions { AllowedHostnames = new[] { "register.example.org" } },
            new InMemoryTurnstileReplayStore(), new SyntheticProvider(now, context), () => now);
        var accepted = await verifier.VerifyAsync("synthetic-token-1", context);
        var replay = await verifier.VerifyAsync("synthetic-token-1", context);
        var wrongContext = await verifier.VerifyAsync("synthetic-token-2", "wrong_context_123456");
        Console.WriteLine("Synthetic provider success: " + accepted.Decision);
        Console.WriteLine("Token reuse: " + replay.Decision);
        Console.WriteLine("Wrong session context: " + wrongContext.Decision);
        if (!accepted.IsVerified || replay.Decision != TurnstileDecision.Replay ||
            wrongContext.Decision != TurnstileDecision.ContextMismatch)
            throw new InvalidOperationException("Unexpected Turnstile demo result.");
    }

    private sealed class SyntheticProvider : HttpMessageHandler
    {
        private readonly DateTimeOffset _time;
        private readonly string _context;
        internal SyntheticProvider(DateTimeOffset time, string context) { _time = time; _context = context; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var body = JsonSerializer.Serialize(new
            {
                success = true, challenge_ts = _time.ToString("O"), hostname = "register.example.org",
                action = "register", cdata = _context
            });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
        }
    }
}
