using System.Data.Common;
using System.Net;
using System.Security.Cryptography;
using SpamShield.Challenges;
using SpamShield.SqlServer;
using SpamShield.Verification;

namespace SpamShield.Examples;

/// <summary>
/// Explicit staging-only probe. Copy into a disposable test console using an approved SQL Server provider.
/// It requires two fresh empty rows under a dedicated test deployment ID and changes those rows only.
/// No provider connection is made by the standard demo or unit tests.
/// </summary>
public static class SqlServerSmokeProbe
{
    public static async Task RunAsync(Func<DbConnection> createConnection, string freshTestDeploymentId, bool indexedGuard = false)
    {
        if (!freshTestDeploymentId.StartsWith("test-", StringComparison.Ordinal))
            throw new ArgumentException("Use a freshly provisioned test deployment ID beginning with test-.");
        byte[] guardKey = RandomNumberGenerator.GetBytes(32);
        byte[] challengeKey = RandomNumberGenerator.GetBytes(32);
        var options = new VerificationGuardOptions
        {
            IpQuota = new VerificationQuota(3, TimeSpan.FromMinutes(5)),
            ApplicationQuota = new VerificationQuota(100, TimeSpan.FromMinutes(1))
        };
        SqlServerVerificationServices Create(byte[] key, VerificationGuardOptions guardOptions, ChallengeOptions? challengeOptions = null) =>
            indexedGuard ? SqlServerVerificationServices.CreateIndexedGuard(createConnection, freshTestDeploymentId,
                key, challengeKey, guardOptions, challengeOptions, commandTimeoutSeconds: 10)
            : new SqlServerVerificationServices(createConnection, freshTestDeploymentId, key,
                challengeKey, guardOptions, challengeOptions, commandTimeoutSeconds: 10);
        SqlServerVerificationServices Worker() => Create(guardKey, options);

        // Fresh worker instances, fresh connections, a single shared IP quota.
        var source = IPAddress.Parse("192.0.2.20");
        var admissions = await Task.WhenAll(Enumerable.Range(0, 12).Select(i => Task.Run(() =>
        {
            string email = $"member{i}@example.org";
            return (Email: email, Permit: Worker().Guard.TryAcquire(new VerificationRequest(email, source)));
        })));
        Require(admissions.Count(a => a.Permit.CanSend) == 3 &&
            admissions.All(a => a.Permit.CanSend || a.Permit.Decision == VerificationDecision.RateLimited),
            "Shared quota or storage availability failed.");
        var admitted = admissions.First(a => a.Permit.CanSend);
        Guid permit = admitted.Permit.PermitId!.Value;
        Require(Worker().Guard.RecordDelivery(permit, admitted.Email, "default",
            VerificationDeliveryOutcome.PermanentRecipientNotFound) == VerificationFeedbackStatus.Recorded,
            "Persisted permit not found.");
        Require(Worker().Guard.RecordDelivery(permit, admitted.Email, "default",
            VerificationDeliveryOutcome.PermanentRecipientNotFound) == VerificationFeedbackStatus.Duplicate,
            "Bounce replay was not deduplicated.");
        Require(Worker().Guard.TryAcquire(new VerificationRequest(admitted.Email,
            IPAddress.Parse("192.0.2.21"))).Decision == VerificationDecision.RecipientSuppressed,
            "Recipient suppression was not retained.");

        // No email is actually sent. Only server-side code handles the synthetic delivery secret.
        const string pending = "synthetic-pending";
        const string recipient = "verify@example.org";
        var request = new VerificationRequest(recipient, IPAddress.Parse("192.0.2.22"));
        var first = Worker().Challenges.TryIssue(pending, request);
        Require(first.Status == ChallengeIssueStatus.Issued, "Challenge issue failed.");
        Guid firstId = first.ChallengeId!.Value;
        string firstCode = first.TakeDeliveryCode() ?? throw new InvalidOperationException("Missing delivery code.");
        Require(Worker().Challenges.TryVerify(pending, "default", recipient, firstId,
            firstCode == "00000000" ? "11111111" : "00000000") == ChallengeVerificationStatus.Invalid,
            "Invalid code not rejected.");
        var second = Worker().Challenges.TryIssue(pending, request);
        Require(second.Status == ChallengeIssueStatus.Issued, "Challenge resend failed.");
        Guid secondId = second.ChallengeId!.Value;
        string secondCode = second.TakeDeliveryCode() ?? throw new InvalidOperationException("Missing delivery code.");
        Require(Worker().Challenges.TryVerify(pending, "default", recipient, firstId, firstCode) ==
            ChallengeVerificationStatus.Invalid, "Outdated challenge still valid.");
        var redemptions = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Task.Run(() =>
            Worker().Challenges.TryVerify(pending, "default", recipient, secondId, secondCode))));
        Require(redemptions.Count(r => r == ChallengeVerificationStatus.Verified) == 1 &&
            redemptions.Count(r => r == ChallengeVerificationStatus.AlreadyVerified) == 11,
            "Concurrent redemption did not produce exactly one winner.");
        var wrongKey = Create(RandomNumberGenerator.GetBytes(32), options);
        Require(wrongKey.Guard.TryAcquire(request).Decision == VerificationDecision.StoreUnavailable,
            "Changed key silently reset live state.");
        Require(Worker().PruneExpired() == (true, true), "Maintenance failed.");
        // Coordinated, explicit policy changes on the disposable deployment only.
        var migrationSource = IPAddress.Parse("192.0.2.23");
        for (int i = 0; i < 3; i++)
            Require(Worker().Guard.TryAcquire(new VerificationRequest($"migration{i}@example.org", migrationSource)).CanSend,
                "Could not prepare shared quota before migration.");
        var newGuardOptions = new VerificationGuardOptions
        {
            IpQuota = new VerificationQuota(4, TimeSpan.FromMinutes(5)),
            ApplicationQuota = new VerificationQuota(100, TimeSpan.FromMinutes(1))
        };
        var newChallengeOptions = new ChallengeOptions { MaximumIssues = 2 };
        var next = Create(guardKey, newGuardOptions, newChallengeOptions);
        var migratedRequest = new VerificationRequest("migration-new@example.org", migrationSource);
        Require(next.Guard.TryAcquire(migratedRequest).Decision == VerificationDecision.StoreUnavailable,
            "Mismatched policy was silently accepted.");
        Require(next.TryUpdateGuardLimits(options), "Guard policy migration failed.");
        Require(Worker().Guard.TryAcquire(migratedRequest).Decision == VerificationDecision.StoreUnavailable,
            "Old policy worker was not fenced.");
        Require(next.Guard.TryAcquire(migratedRequest).CanSend &&
            next.Guard.TryAcquire(new VerificationRequest("migration-extra@example.org", migrationSource)).Decision
                == VerificationDecision.RateLimited, "Guard migration lost existing quota history.");
        Require(next.TryUpdateChallengePolicy(new ChallengeOptions()), "Challenge policy migration failed.");
        Require(next.Challenges.TryVerify(pending, "default", recipient, secondId, secondCode) ==
            ChallengeVerificationStatus.AlreadyVerified, "Challenge migration lost redemption state.");
        Require(Worker().Challenges.TryVerify(pending, "default", recipient, secondId, secondCode) ==
            ChallengeVerificationStatus.StoreUnavailable, "Old challenge policy worker was not fenced.");
        Console.WriteLine("SQL Server staging probe passed: shared quota, bounce replay, suppression, resend, atomic redemption, wrong-key rejection and policy migration.");
    }

    private static void Require(bool condition, string failure)
    {
        if (!condition) throw new InvalidOperationException(failure);
    }
}
