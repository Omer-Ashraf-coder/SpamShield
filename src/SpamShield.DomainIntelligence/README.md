# SpamShield.DomainIntelligence

Optional HTTPS domain lookups for the SpamShield registration-abuse detector. The core library remains offline unless you opt in to this adapter.

```csharp
using SpamShield;
using SpamShield.DomainIntelligence;

// Register both as singletons in your application.
using var provider = new PublicDomainIntelligence();
var detector = new SpamDetector();
var assessment = await detector.AnalyzeAsync(
    new RegistrationContext("member@example.org"),
    provider);
```

Uses IANA's RDAP bootstrap registry, a listed HTTPS domain registrar/registry endpoint, and Google Public DNS over HTTPS. Only the normalized email domain is transmitted (never the mailbox local part, phone, signup IP, or identity). These services have their own policies and may rate-limit or log queries. Both lookups can be independently disabled. No API key is required.

RDAP uses a bundled ICANN Public Suffix List snapshot to query the registrable domain (for example, mail.example.co.uk maps to example.co.uk). Only a matching registry object supplies the date; it is not the age of a subdomain, hosted account, or mailbox. Unsupported/redirecting registries may produce an unknown date. The DNS check evaluates MX records (including null MX), with A/AAAA fallback when MX is absent. These are domain-level observations, not proof of mailbox reachability or account ownership. Negative DNS observations recommend review rather than automatic rejection; unavailable data adds no risk. Recent domain age alone is not a hard block.

Reuse the provider to maintain its bounded cache, request budget and concurrency limit. Cache entries are held in process memory; distribute or centralize the adapter if deployment scale requires shared limits. Dispose it during application shutdown. Do not enable network lookups without considering your organization's privacy and egress rules.

See [integration guide](../../docs/domain-intelligence.md) for details and security trade-offs.
