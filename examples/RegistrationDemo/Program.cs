using System.Net;
using SpamShield;
using SpamShield.DomainIntelligence;
using SpamShield.Verification;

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
        Console.Error.WriteLine("Usage: --verification-guard or --domain-check example.org (optional live HTTPS requests; public domains only)");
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
    ("Non-personal number", new RegistrationContext("member@example.org", "2025550100", trustedClientIp: IPAddress.Parse("192.0.2.3"))),
    ("Related domain", new RegistrationContext("member@watch42.example", "2022345678", trustedClientIp: IPAddress.Parse("192.0.2.4"))),
    ("Invalid email", new RegistrationContext("invalid", "2022345678", trustedClientIp: IPAddress.Parse("192.0.2.5")))
};

foreach (var example in examples)
{
    var result = detector.Analyze(example.Request);
    Console.WriteLine($"{example.Name,-24} {result.Decision,-8} risk={result.RiskScore,3} " +
        string.Join(", ", result.Findings.Select(f => f.Code)));
}
