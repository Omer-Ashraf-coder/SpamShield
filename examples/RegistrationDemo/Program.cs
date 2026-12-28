using System.Net;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SpamShield;
using SpamShield.DomainIntelligence;
using SpamShield.Verification;
using SpamShield.SendGrid;
using SpamShield.Challenges;

if (args.Length > 0 && args[0] == "--load-test")
{
    int count = 1000, workers = 8;
    if (args.Length != 1 && (args.Length != 3 || !int.TryParse(args[1], out count) ||
        !int.TryParse(args[2], out workers) || count < 100 || count > 20_000 || workers < 1 || workers > 32))
    {
        Console.Error.WriteLine("Usage: --load-test [operations (100-20000) workers (1-32)]");
        Environment.ExitCode = 1;
        return;
    }
    await SpamShield.Examples.LoadProbe.RunAsync(count, workers);
    return;
}

if (args.Length == 1 && args[0] == "--turnstile")
{
    await SpamShield.Examples.TurnstileDemo.RunAsync();
    return;
}

if (args.Length == 1 && args[0] == "--verification-challenge")
{
    // Offline example. The code is handled only by synthetic server-side delivery.
    var guard = new VerificationGuard();
    var challenges = new VerificationChallengeService(guard);
    const string pendingId = "synthetic-pending-registration";
    const string recipient = "member@example.org";
    var request = new VerificationRequest(recipient, IPAddress.Parse("192.0.2.10"));
    var issued = challenges.TryIssue(pendingId, request);
    if (issued.Status != ChallengeIssueStatus.Issued || issued.ChallengeId is not Guid id ||
        issued.TakeDeliveryCode() is not string code)
        throw new InvalidOperationException("Expected a challenge.");
    var invalid = challenges.TryVerify(pendingId, "default", recipient, id,
        code == "00000000" ? "11111111" : "00000000");
    var verified = challenges.TryVerify(pendingId, "default", recipient, id, code);
    var replay = challenges.TryVerify(pendingId, "default", recipient, id, code);
    Console.WriteLine("Incorrect code: " + invalid);
    Console.WriteLine("Correct code: " + verified);
    Console.WriteLine("Replay: " + replay);
    if (invalid != ChallengeVerificationStatus.Invalid ||
        verified != ChallengeVerificationStatus.Verified ||
        replay != ChallengeVerificationStatus.AlreadyVerified)
        throw new InvalidOperationException("Unexpected verification behavior.");
    return;
}

if (args.Length == 1 && args[0] == "--sendgrid-feedback")
{
    // Synthetic signing key and event only. No network calls or real messages.
    using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    var guard = new VerificationGuard();
    const string recipient = "unreachable@example.org";
    var request = new VerificationRequest(recipient, IPAddress.Parse("192.0.2.10"));
    var permit = guard.TryAcquire(request);
    if (!permit.CanSend || permit.PermitId is not Guid permitId)
        throw new InvalidOperationException("Expected a send permit.");
    var metadata = SendGridVerificationMetadata.Create(permit);
    var processor = new SendGridFeedbackProcessor(guard,
        new[] { Convert.ToBase64String(signingKey.ExportSubjectPublicKeyInfo()) },
        id => id == permitId ? "default" : null);
    var body = JsonSerializer.SerializeToUtf8Bytes(new[]
    {
        new Dictionary<string, string>
        {
            ["event"] = "bounce", ["type"] = "bounce", ["status"] = "5.1.1",
            ["email"] = recipient,
            [SendGridVerificationMetadata.PermitArgument] = metadata[SendGridVerificationMetadata.PermitArgument]
        }
    });
    var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
    var signature = Convert.ToBase64String(signingKey.SignData(
        Encoding.ASCII.GetBytes(timestamp).Concat(body).ToArray(), HashAlgorithmName.SHA256,
        DSASignatureFormat.Rfc3279DerSequence));
    var forged = processor.Process(body, timestamp, "invalid");
    var accepted = processor.Process(body, timestamp, signature);
    var duplicate = processor.Process(body, timestamp, signature);
    var retry = guard.TryAcquire(request);
    Console.WriteLine("Invalid signature: " + forged.Decision);
    Console.WriteLine("Authenticated feedback recorded: " + accepted.Recorded);
    Console.WriteLine("Duplicate feedback: " + duplicate.Duplicates);
    Console.WriteLine("Retry: " + retry.Decision);
    if (forged.Decision != SendGridFeedbackDecision.Unauthorized || accepted.Recorded != 1 ||
        duplicate.Duplicates != 1 || retry.Decision != VerificationDecision.RecipientSuppressed)
        throw new InvalidOperationException("Unexpected feedback behavior.");
    return;
}

if (args.Length == 1 && args[0] == "--verification-guard")
{
    // Synthetic, offline example. No actual verification emails are sent.
    var guard = new VerificationGuard(new VerificationGuardOptions
    {
        IpQuota = new VerificationQuota(3, TimeSpan.FromMinutes(5))
    });
    var source = IPAddress.Parse("192.0.2.10");
    for (int i = 1; i <= 4; i++)
    {
        var admission = guard.TryAcquire(new VerificationRequest($"signup{i}@example.org", source));
        Console.WriteLine($"Attempt {i}: {admission.Decision}");
    }

    var otherSource = IPAddress.Parse("192.0.2.11");
    var permit = guard.TryAcquire(new VerificationRequest("unreachable@example.org", otherSource));
    if (!permit.CanSend || permit.PermitId is not Guid id)
        throw new InvalidOperationException("Expected a send permit.");
    // Simulated authenticated feedback, never call this from a public form.
    Console.WriteLine("Feedback: " + guard.RecordDelivery(id, "unreachable@example.org", "default",
        VerificationDeliveryOutcome.PermanentRecipientNotFound));
    Console.WriteLine("Retry: " + guard.TryAcquire(new VerificationRequest("unreachable@example.org", otherSource)).Decision);
    return;
}

if (args.Length > 0)
{
    if (args.Length != 2 || args[0] != "--domain-check" || DomainNames.Normalize(args[1]) is not string domain)
    {
        Console.Error.WriteLine("Usage: --load-test, --turnstile, --verification-challenge, --sendgrid-feedback, --verification-guard or --domain-check example.org (optional live HTTPS requests; public domains only)");
        Environment.ExitCode = 1;
        return;
    }
    Console.WriteLine("Live lookups: the normalized domain is sent to public DNS and RDAP services.");
    using var provider = new PublicDomainIntelligence(new DomainIntelligenceOptions { Timeout = TimeSpan.FromSeconds(10) });
    var evidence = await provider.LookupAsync(domain);
    Console.WriteLine("Domain: " + domain);
    Console.WriteLine("Mail routing: " + evidence.MailRouting);
    Console.WriteLine("RDAP registration date: " + (evidence.DomainCreatedAt?.ToString("yyyy-MM-dd") ?? "Unknown"));
    return;
}


// Synthetic examples only. No network calls or registration records are created.
var detector = new SpamDetector(new ShieldOptions
{
    Mode = ShieldMode.Enforce,
    AdditionalDisposableDomains = new[] { "throwaway.example" },
    WatchDomainFamilies = new[] { "watch.example" },
    RequirePhone = true
});

var examples = new (string Name, RegistrationContext Request)[]
{
    ("Ordinary format", new RegistrationContext("member@example.org", "2022345678", trustedClientIp: IPAddress.Parse("192.0.2.1"))),
    ("Disposable domain", new RegistrationContext("member@throwaway.example", "2022345678", trustedClientIp: IPAddress.Parse("192.0.2.2"))),
    ("Non-personal number", new RegistrationContext("member@example.org", "+12025550100", trustedClientIp: IPAddress.Parse("192.0.2.3"))),
    ("Related domain", new RegistrationContext("member@watch42.example", "2022345678", trustedClientIp: IPAddress.Parse("192.0.2.4"))),
    ("Invalid email", new RegistrationContext("invalid", "2022345678", trustedClientIp: IPAddress.Parse("192.0.2.5")))
};

foreach (var example in examples)
{
    var result = detector.Analyze(example.Request);
    Console.WriteLine($"{example.Name,-24} {result.Decision,-8} risk={result.RiskScore,3} " +
        string.Join(", ", result.Findings.Select(f => f.Code)));
}
