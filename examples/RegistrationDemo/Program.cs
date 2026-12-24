using System.Net;
using SpamShield;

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
