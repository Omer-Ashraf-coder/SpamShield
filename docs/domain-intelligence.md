# Optional domain intelligence (preview)

The offline `SpamShield` package needs no external requests. The `SpamShield.DomainIntelligence` extension is an explicit opt-in for checking email domains.

## Install and use

Build both local packages:

```sh
dotnet pack src/SpamShield/SpamShield.csproj -c Release -o artifacts
dotnet pack src/SpamShield.DomainIntelligence/SpamShield.DomainIntelligence.csproj -c Release -o artifacts
```

Install the adapter from the private local feed, which also contains the matching core package:

```sh
# Configure the approved SpamShield feed and external dependency source first.
dotnet add package SpamShield.DomainIntelligence --version 0.14.0-preview.1 --no-restore
dotnet restore
```

ASP.NET Core dependency injection:

```csharp
using SpamShield;
using SpamShield.DomainIntelligence;

builder.Services.AddSingleton(new SpamDetector());
builder.Services.AddSingleton<IDomainIntelligenceProvider, PublicDomainIntelligence>();
```

In a trusted registration handler, after server-side request validation:

```csharp
var result = await detector.AnalyzeAsync(
    new RegistrationContext(email, phone, cell, trustedClientIp: serverDerivedIp),
    domainProvider,
    HttpContext.RequestAborted);
```

The provider is a disposable singleton; the container owns its lifetime. Register a factory with configured DomainIntelligenceOptions if customizing settings. Existing Analyze calls continue to work without networking. Existing hard local rejections skip external checks. Monitor mode still never enforces a recommendation.

## Evidence and limits

- RDAP: uses the IANA DNS bootstrap registry and a bundled ICANN Public Suffix List snapshot to query the registrable domain at its appropriate published HTTPS endpoint. The returned object must exactly match that registrable domain. For example, mail.example.co.uk uses the registration date of example.co.uk, not the age of the mail subdomain. DNS still checks the exact submitted domain. Private hosting suffixes do not identify separately registered domains, and the snapshot may become stale; see the adapter data README for updates. A new domain is a weak signal, not proof of abuse. An actual individual email's creation date is not checked.
- DNS: queries Google's JSON DNS-over-HTTPS API. A non-null MX indicates a configured mail route; absence of MX permits address-record fallback. A null MX explicitly advertises no mail service. Negative answers can be stale or incorrect, so the detector recommends review, not automatic rejection. A route is not a verified mailbox and we do not probe SMTP servers.
- Failure handling: unsupported registry, rate limiting, redirect, malformed/oversized response, timeout and transport failure are unknown information, not evidence of wrongdoing. If no information is available, the core returns a zero-score diagnostic. Caller cancellation is propagated.
- Resource limits: deadlines, a per-process lookup budget, bounded concurrent work with no unbounded queue, and a bounded in-memory domain cache. The request budget counts domain lookups, not individual HTTP requests. A domain lookup can generate several bounded requests, including IANA bootstrap refresh. Cache lifetimes are application-configured, not DNS TTLs. Incomplete evidence uses a shorter cache lifetime. The IANA map refreshes at most daily when successful and stale data expires after seven days.
- Security: user-provided strings cannot set endpoint URLs or inject query parameters. The adapter validates normalized domains and only accepts HTTPS DNS-name endpoints with default ports from the official IANA registry. Redirects, cookies and default credentials are disabled. Response byte size and JSON depth are bounded. The IANA registry is a trust dependency; production network policy should additionally restrict outbound access and prohibit private network destinations.
- Privacy: the provider receives only a normalized domain; it does not send the email mailbox, account name, phone, visitor IP, or scope. The lookup services can observe the queried domain, your server's network source, and timing. Do not enable for confidential/internal domains or without reviewing external data sharing. Disabling either service is supported through options.

No key or paid API is required; external services may limit or deny requests and provide no availability guarantee. Do not treat the adapter as a substitute for ownership verification.

## Try a public domain

The console demo runs entirely offline by default. Explicitly run a live lookup of a non-sensitive public domain only if desired:

```sh
dotnet run --project examples/RegistrationDemo -c Release -- --domain-check example.org
```

## Source references

- IANA RDAP bootstrap: https://www.iana.org/assignments/rdap-dns
- RFC 9224, RDAP service discovery: https://www.rfc-editor.org/rfc/rfc9224.html
- Google Public DNS JSON API: https://developers.google.com/speed/public-dns/docs/doh/json
- RFC 7505, null MX and implicit address fallback: https://www.rfc-editor.org/info/rfc7505/

The optional live provider uses a separately versioned JSON dependency. Check that dependency's supported runtime matrix when selecting a host version; a compatible target framework alone does not establish supported production operation.
