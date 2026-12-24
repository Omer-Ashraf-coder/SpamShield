using System.Data.Common;
using System.Security.Cryptography;
using SpamShield.Turnstile;

namespace SpamShield.Examples;

/// <summary>Explicit disposable SQL staging probe. Never called from ordinary demos.</summary>
public static class TurnstileReplaySmokeProbe
{
    public static async Task RunAsync(Func<DbConnection> createConnection, string freshTestDeployment)
    {
        if (!freshTestDeployment.StartsWith("test-", StringComparison.Ordinal))
            throw new ArgumentException("Use a separate freshly provisioned test namespace beginning with test-.");
        // Synthetic digest only. No CAPTCHA token, Cloudflare key or outbound provider request.
        string fingerprint = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var claims = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Task.Run(() =>
            new SqlServerTurnstileReplayStore(createConnection, freshTestDeployment, 10)
                .TryClaim(fingerprint, DateTimeOffset.UtcNow))));
        if (claims.Count(c => c == TurnstileClaimStatus.Claimed) != 1 ||
            claims.Count(c => c == TurnstileClaimStatus.AlreadyClaimed) != 11)
            throw new InvalidOperationException("Shared replay lock or database availability check failed.");
        var recreated = new SqlServerTurnstileReplayStore(createConnection, freshTestDeployment, 10);
        if (recreated.TryClaim(fingerprint, DateTimeOffset.UtcNow) != TurnstileClaimStatus.AlreadyClaimed ||
            !recreated.PruneExpired())
            throw new InvalidOperationException("Persisted claim/maintenance failed.");
        Console.WriteLine("SQL Server Turnstile replay probe passed: exactly one claim across workers.");
    }
}
