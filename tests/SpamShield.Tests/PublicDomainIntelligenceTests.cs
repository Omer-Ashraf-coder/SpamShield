using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using SpamShield;
using SpamShield.DomainIntelligence;
using Xunit;

namespace SpamShield.Tests;

public sealed class PublicDomainIntelligenceTests
{
    private static readonly DateTimeOffset Now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private const string Domain = "sample.example";
    private sealed class Transport : HttpMessageHandler
    {
        private readonly Func<Uri, CancellationToken, Task<HttpResponseMessage>> _response;
        public ConcurrentQueue<Uri> Requests { get; } = new();
        public Transport(Func<Uri, CancellationToken, Task<HttpResponseMessage>> response) { _response = response; }
        public Transport(Func<Uri, HttpResponseMessage> response) : this((uri, _) => Task.FromResult(response(uri))) { }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Enqueue(request.RequestUri!);
            return _response(request.RequestUri!, cancellationToken);
        }
    }

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK)
        => new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static int Type(Uri uri)
    {
        var field = uri.Query.TrimStart('?').Split('&').Single(p => p.StartsWith("type=", StringComparison.Ordinal));
        return int.Parse(field.Substring(5), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static string Name(Uri uri) => Uri.UnescapeDataString(uri.Query.TrimStart('?').Split('&')
        .Single(p => p.StartsWith("name=", StringComparison.Ordinal)).Substring(5));

    private static HttpResponseMessage Dns(Uri uri, int status = 0, string[]? answers = null, bool truncated = false)
        => Json(JsonSerializer.Serialize(new
        {
            Status = status, TC = truncated,
            Question = new[] { new { name = Name(uri) + ".", type = Type(uri) } },
            Answer = (answers ?? Array.Empty<string>()).Select(data => new { name = Name(uri) + ".", type = Type(uri), TTL = 300, data })
        }));

    private static DomainIntelligenceOptions DnsOnly() => new DomainIntelligenceOptions { EnableRdap = false };
    private static DomainIntelligenceOptions RdapOnly() => new DomainIntelligenceOptions { EnableDns = false };

    [Fact]
    public async Task ProductionTransportRejectsRedirectsAndDnsDisablesClientSubnet()
    {
        using var handler = PublicDomainIntelligence.CreateProductionHandler();
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        Assert.False(handler.UseDefaultCredentials);
        var transport = new Transport(uri => Dns(uri, answers: new[] { "10 mx.sample.example." }));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        await provider.LookupAsync(Domain);
        var request = Assert.Single(transport.Requests);
        Assert.Contains("edns_client_subnet=0.0.0.0/0", Uri.UnescapeDataString(request.Query));
    }

    [Theory]
    [InlineData("10 mail.sample.example.", MailRoutingStatus.ExplicitMx)]
    [InlineData("0 .", MailRoutingStatus.NullMx)]
    [InlineData("invalid", MailRoutingStatus.Unknown)]
    public async Task ClassifiesMxAndDoesNotFallbackWhenPresent(string mx, MailRoutingStatus expected)
    {
        var transport = new Transport(uri => Dns(uri, answers: new[] { mx }));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        var result = await provider.LookupAsync(Domain);
        Assert.Equal(expected, result.MailRouting);
        Assert.Single(transport.Requests);
    }

    [Fact]
    public async Task MixedNullAndOrdinaryMxIsUnknown()
    {
        var transport = new Transport(uri => Dns(uri, answers: new[] { "0 .", "10 mx.sample.example." }));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        Assert.Equal(MailRoutingStatus.Unknown, (await provider.LookupAsync(Domain)).MailRouting);
    }

    [Theory]
    [InlineData(3, MailRoutingStatus.DomainNotFound)]
    [InlineData(2, MailRoutingStatus.Unknown)]
    [InlineData(5, MailRoutingStatus.Unknown)]
    public async Task DnsStatusIsNotConfusedWithHttpSuccess(int status, MailRoutingStatus expected)
    {
        var transport = new Transport(uri => Dns(uri, status));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        Assert.Equal(expected, (await provider.LookupAsync(Domain)).MailRouting);
        Assert.Single(transport.Requests);
    }

    [Theory]
    [InlineData(1, "192.0.2.4")]
    [InlineData(28, "2001:db8::4")]
    public async Task NoMxFallsBackToIPv4OrIPv6(int rrtype, string address)
    {
        var transport = new Transport(uri => Dns(uri, answers: Type(uri) == rrtype ? new[] { address } : null));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        Assert.Equal(MailRoutingStatus.ImplicitAddressRoute, (await provider.LookupAsync(Domain)).MailRouting);
        Assert.Equal(3, transport.Requests.Count);
    }

    [Fact]
    public async Task NoMailRouteRequiresBothAddressLookupsToSucceed()
    {
        var transport = new Transport(uri => Dns(uri));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        Assert.Equal(MailRoutingStatus.NoMailRoute, (await provider.LookupAsync(Domain)).MailRouting);
        var partial = new Transport(uri => Dns(uri, Type(uri) == 28 ? 2 : 0));
        using var other = new PublicDomainIntelligence(DnsOnly(), partial, () => Now);
        Assert.Equal(MailRoutingStatus.Unknown, (await other.LookupAsync(Domain)).MailRouting);
    }

    [Fact]
    public async Task CnameAnswerCanLeadToMx()
    {
        var transport = new Transport(_ => Json(JsonSerializer.Serialize(new
        {
            Status = 0, TC = false,
            Question = new[] { new { name = Domain + ".", type = 15 } },
            Answer = new[] {
                new { name = Domain + ".", type = 5, data = "alias.example." },
                new { name = "alias.example.", type = 15, data = "10 mx.example." }
            }
        })));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        Assert.Equal(MailRoutingStatus.ExplicitMx, (await provider.LookupAsync(Domain)).MailRouting);
    }

    [Theory]
    [InlineData("{malformed")]
    [InlineData("{\"Status\":0}")]
    [InlineData("{\"Status\":0,\"TC\":false,\"Question\":[{\"name\":\"wrong.example.\",\"type\":15}]}")]
    public async Task MalformedOrMismatchedResponseIsUnknown(string body)
    {
        var transport = new Transport(_ => Json(body));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        Assert.Equal(MailRoutingStatus.Unknown, (await provider.LookupAsync(Domain)).MailRouting);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public async Task CorrectDnsNameWithWrongQuestionTypeIsUnknown(int status)
    {
        // The answer would otherwise be accepted as a valid MX result or NXDOMAIN.
        // Only the echoed question type is wrong; no malformed JSON or wrong name
        // can accidentally make this regression pass.
        var transport = new Transport(_ => Json(JsonSerializer.Serialize(new
        {
            Status = status, TC = false,
            Question = new[] { new { name = Domain + ".", type = 1 } },
            Answer = new[] { new { name = Domain + ".", type = 15, data = "10 mx.sample.example." } }
        })));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        Assert.Equal(MailRoutingStatus.Unknown, (await provider.LookupAsync(Domain)).MailRouting);
        Assert.Single(transport.Requests);
    }

    [Fact]
    public async Task TruncatedDnsResponseIsUnknown()
    {
        var transport = new Transport(uri => Dns(uri, truncated: true));
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        Assert.Equal(MailRoutingStatus.Unknown, (await provider.LookupAsync(Domain)).MailRouting);
    }

    [Fact]
    public async Task RdapUsesBootstrapAndExactDomainRegistrationEvent()
    {
        var transport = new Transport(uri =>
        {
            if (uri.Host == "data.iana.org")
                return Json("{\"services\":[[[\"example\"],[\"https://registry.example/rdap/\"]],[[\"co.example\"],[\"https://specific.registry.example/rdap/\"]]]}");
            return Json("{\"objectClassName\":\"domain\",\"ldhName\":\"sample.co.example\",\"events\":[{\"eventAction\":\"registration\",\"eventDate\":\"2020-01-01T00:00:00Z\"},{\"eventAction\":\"last changed\",\"eventDate\":\"2025-12-01T00:00:00Z\"}]}");
        });
        using var provider = new PublicDomainIntelligence(RdapOnly(), transport, () => Now);
        var result = await provider.LookupAsync("sample.co.example");
        Assert.Equal(2020, result.DomainCreatedAt?.Year);
        Assert.Equal(new[] { "https://data.iana.org/rdap/dns.json", "https://specific.registry.example/rdap/domain/sample.co.example" },
            transport.Requests.Select(uri => uri.AbsoluteUri).ToArray());
    }

    [Fact]
    public async Task BootstrapMapExpiresAfterBoundedStaleReuse()
    {
        var now = Now;
        var bootstrapAvailable = true;
        var transport = new Transport(uri =>
        {
            if (uri.Host == "data.iana.org")
                return bootstrapAvailable ? Json("{\"services\":[[[\"example\"],[\"https://registry.example/\"]]]}")
                    : Json("{}", HttpStatusCode.ServiceUnavailable);
            var domain = uri.Segments.Last();
            return Json(JsonSerializer.Serialize(new
            {
                objectClassName = "domain",
                ldhName = domain,
                events = new[] { new { eventAction = "registration", eventDate = "2020-01-01T00:00:00Z" } }
            }));
        });
        using var provider = new PublicDomainIntelligence(RdapOnly(), transport, () => now);
        Assert.NotNull((await provider.LookupAsync(Domain)).DomainCreatedAt);
        bootstrapAvailable = false;
        now = Now.AddDays(2);
        Assert.NotNull((await provider.LookupAsync("another.example")).DomainCreatedAt);
        now = Now.AddDays(8);
        Assert.Null((await provider.LookupAsync("third.example")).DomainCreatedAt);
    }

    [Fact]
    public async Task RdapRejectsMismatchedRegisteredDomainObject()
    {
        var transport = new Transport(uri => uri.Host == "data.iana.org"
            ? Json("{\"services\":[[[\"example\"],[\"https://registry.example/\"]]]}")
            : Json("{\"objectClassName\":\"domain\",\"ldhName\":\"unrelated.example\",\"events\":[{\"eventAction\":\"registration\",\"eventDate\":\"2020-01-01T00:00:00Z\"}]}"));
        using var provider = new PublicDomainIntelligence(RdapOnly(), transport, () => Now);
        Assert.Null((await provider.LookupAsync("child.sample.example")).DomainCreatedAt);
    }

    [Theory]
    [InlineData("mail.sample.example", "sample.example")]
    [InlineData("mail.sample.co.uk", "sample.co.uk")]
    [InlineData("mail.sample.city.kawasaki.jp", "city.kawasaki.jp")]
    [InlineData("mail.sample.foo.kawasaki.jp", "sample.foo.kawasaki.jp")]
    [InlineData("mail.sample.blogspot.com", "blogspot.com")]
    [InlineData("mail.sample.xn--55qx5d.cn", "sample.xn--55qx5d.cn")]
    public async Task RdapChecksRegisteredDomainButDnsChecksOriginalDomain(string domain, string registered)
    {
        var transport = new Transport(uri =>
        {
            if (uri.Host == "data.iana.org")
                return Json("{\"services\":[[[\"example\",\"uk\",\"jp\",\"com\",\"cn\"],[\"https://registry.example/\"]]]}");
            if (uri.Host == "dns.google")
                return Dns(uri, answers: new[] { "10 mx.sample.example." });
            return Json(JsonSerializer.Serialize(new
            {
                objectClassName = "domain", ldhName = registered,
                events = new[] { new { eventAction = "registration", eventDate = "2020-01-01T00:00:00Z" } }
            }));
        });
        using var provider = new PublicDomainIntelligence(new DomainIntelligenceOptions(), transport, () => Now);
        var result = await provider.LookupAsync(domain);
        Assert.Equal(2020, result.DomainCreatedAt?.Year);
        Assert.Equal(MailRoutingStatus.ExplicitMx, result.MailRouting);
        Assert.Contains(transport.Requests, u => u.AbsoluteUri == "https://registry.example/domain/" + registered);
        Assert.Contains(transport.Requests, u => u.Host == "dns.google" && Name(u) == domain);
        Assert.Equal(3, transport.Requests.Count);
    }

    [Theory]
    [InlineData("co.uk")]
    [InlineData("foo.kawasaki.jp")]
    public async Task PublicSuffixItselfIsNotQueriedAsRegisteredDomain(string suffix)
    {
        var transport = new Transport(_ => Json("{\"services\":[[[\"uk\",\"jp\"],[\"https://registry.example/\"]]]}"));
        using var provider = new PublicDomainIntelligence(RdapOnly(), transport, () => Now);
        Assert.Null((await provider.LookupAsync(suffix)).DomainCreatedAt);
        Assert.Single(transport.Requests);
    }

    [Theory]
    [InlineData("http://registry.example/")]
    [InlineData("https://192.0.2.1/")]
    [InlineData("https://user:password@registry.example/")]
    [InlineData("https://registry.example:444/")]
    [InlineData("https://registry.example/?q=x")]
    public async Task UnsafeBootstrapEndpointsAreNotQueried(string endpoint)
    {
        var bootstrap = JsonSerializer.Serialize(new { services = new[] { new[] { new[] { "example" }, new[] { endpoint } } } });
        var transport = new Transport(_ => Json(bootstrap));
        using var provider = new PublicDomainIntelligence(RdapOnly(), transport, () => Now);
        Assert.Null((await provider.LookupAsync(Domain)).DomainCreatedAt);
        Assert.Single(transport.Requests);
    }

    [Fact]
    public async Task UnregisteredDomainOrRedirectIsUnknown()
    {
        var transport = new Transport(uri =>
        {
            if (uri.Host == "data.iana.org") return Json("{\"services\":[[[\"example\"],[\"https://registry.example/\"]]]}");
            var response = Json("{}", HttpStatusCode.Redirect);
            response.Headers.Location = new Uri("https://elsewhere.example/anything");
            return response;
        });
        using var provider = new PublicDomainIntelligence(RdapOnly(), transport, () => Now);
        Assert.Null((await provider.LookupAsync(Domain)).DomainCreatedAt);
        Assert.Equal(2, transport.Requests.Count);
    }

    [Theory]
    [InlineData("https://example.org/")]
    [InlineData("127.0.0.1")]
    [InlineData("user@example.org")]
    [InlineData("example.org/path")]
    public async Task InvalidDomainDoesNotInitiateRequests(string value)
    {
        var transport = new Transport(_ => throw new InvalidOperationException());
        using var provider = new PublicDomainIntelligence(new DomainIntelligenceOptions(), transport, () => Now);
        Assert.Null((await provider.LookupAsync(value)).DomainCreatedAt);
        Assert.Empty(transport.Requests);
    }

    [Fact]
    public async Task CanonicalDomainCachePreventsRepeatCallsAndExpires()
    {
        var clock = Now;
        var transport = new Transport(uri => Dns(uri, answers: new[] { "10 mx.example." }));
        var options = DnsOnly(); options.CacheLifetime = TimeSpan.FromMinutes(1);
        using var provider = new PublicDomainIntelligence(options, transport, () => clock);
        await provider.LookupAsync(Domain);
        await provider.LookupAsync(Domain.ToUpperInvariant());
        Assert.Single(transport.Requests);
        clock = Now.AddMinutes(1);
        await provider.LookupAsync(Domain);
        Assert.Equal(2, transport.Requests.Count);
    }

    [Fact]
    public async Task ExternalLookupBudgetIsBoundedAndExhaustionIsUnknown()
    {
        var clock = Now;
        var transport = new Transport(uri => Dns(uri, answers: new[] { "10 mx.example." }));
        var options = DnsOnly(); options.MaxLookupsPerMinute = 1;
        using var provider = new PublicDomainIntelligence(options, transport, () => clock);
        Assert.Equal(MailRoutingStatus.ExplicitMx, (await provider.LookupAsync(Domain)).MailRouting);
        Assert.Equal(MailRoutingStatus.Unknown, (await provider.LookupAsync("another.example")).MailRouting);
        Assert.Single(transport.Requests);
        clock = Now.AddMinutes(1);
        Assert.Equal(MailRoutingStatus.ExplicitMx, (await provider.LookupAsync("another.example")).MailRouting);
    }

    [Fact]
    public async Task ConcurrentLookupsAreBoundedWithoutQueuing()
    {
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var transport = new Transport(async (uri, token) =>
        {
            entered.TrySetResult(true);
            await release.Task.WaitAsync(token);
            return Dns(uri, answers: new[] { "10 mx.example." });
        });
        var options = DnsOnly(); options.MaxConcurrentLookups = 1;
        using var provider = new PublicDomainIntelligence(options, transport, () => Now);
        var running = provider.LookupAsync(Domain);
        await entered.Task;
        try { Assert.Equal(MailRoutingStatus.Unknown, (await provider.LookupAsync("another.example")).MailRouting); }
        finally { release.TrySetResult(true); }
        Assert.Equal(MailRoutingStatus.ExplicitMx, (await running).MailRouting);
    }

    [Fact]
    public async Task TimeoutAndOversizedResponseAreUnknown()
    {
        var slow = new Transport(async (_, token) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return Json("{}");
        });
        var options = DnsOnly(); options.Timeout = TimeSpan.FromMilliseconds(50);
        using var provider = new PublicDomainIntelligence(options, slow, () => Now);
        Assert.Equal(MailRoutingStatus.Unknown, (await provider.LookupAsync(Domain)).MailRouting);
        var large = new Transport(_ => Json(new string(' ', 600_000)));
        using var other = new PublicDomainIntelligence(DnsOnly(), large, () => Now);
        Assert.Equal(MailRoutingStatus.Unknown, (await other.LookupAsync(Domain)).MailRouting);
    }

    private sealed class NonSeekableBody : MemoryStream
    {
        public NonSeekableBody(byte[] bytes) : base(bytes, writable: false) { }
        public override bool CanSeek => false;
    }

    [Theory]
    [InlineData(true, 0, MailRoutingStatus.ExplicitMx)]
    [InlineData(false, 0, MailRoutingStatus.ExplicitMx)]
    [InlineData(true, 1, MailRoutingStatus.Unknown)]
    [InlineData(false, 1, MailRoutingStatus.Unknown)]
    public async Task ValidDnsJsonAtAndAboveResponseByteLimit(bool declaredLength, int excess, MailRoutingStatus expected)
    {
        const int responseLimit = 512 * 1024;
        var transport = new Transport(uri =>
        {
            // Both small and oversized payloads are valid JSON. Padding after the
            // document tests the byte cap itself, rather than a parser failure.
            string body = JsonSerializer.Serialize(new
            {
                Status = 0, TC = false,
                Question = new[] { new { name = Name(uri) + ".", type = Type(uri) } },
                Answer = new[] { new { name = Name(uri) + ".", type = 15, data = "10 mx.sample.example." } }
            });
            string padded = body + new string(' ', responseLimit + excess - Encoding.UTF8.GetByteCount(body));
            var bytes = Encoding.UTF8.GetBytes(padded);
            HttpContent content = declaredLength
                ? new ByteArrayContent(bytes)
                : new StreamContent(new NonSeekableBody(bytes));
            Assert.Equal(declaredLength ? (long?)bytes.Length : null, content.Headers.ContentLength);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        });
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        Assert.Equal(expected, (await provider.LookupAsync(Domain)).MailRouting);
        Assert.Single(transport.Requests);
    }

    [Fact]
    public async Task CallerCancellationIsNotSwallowedDuringHttp()
    {
        using var cts = new CancellationTokenSource();
        var transport = new Transport(async (_, token) =>
        {
            cts.Cancel();
            await Task.Delay(Timeout.InfiniteTimeSpan, token);
            return Json("{}");
        });
        using var provider = new PublicDomainIntelligence(DnsOnly(), transport, () => Now);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.LookupAsync(Domain, cts.Token));
    }

    [Fact]
    public async Task CancelledBootstrapDoesNotPoisonNextLookup()
    {
        using var cts = new CancellationTokenSource();
        int calls = 0;
        var transport = new Transport(async (uri, token) =>
        {
            if (uri.Host == "data.iana.org")
            {
                if (Interlocked.Increment(ref calls) == 1)
                {
                    cts.Cancel();
                    await Task.Delay(Timeout.InfiniteTimeSpan, token);
                }
                return Json("{\"services\":[[[\"example\"],[\"https://registry.example/rdap/\"]]]}");
            }
            return Json("{\"objectClassName\":\"domain\",\"ldhName\":\"sample.example\",\"events\":[{\"eventAction\":\"registration\",\"eventDate\":\"2020-01-01T00:00:00Z\"}]}");
        });
        using var provider = new PublicDomainIntelligence(RdapOnly(), transport, () => Now);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.LookupAsync(Domain, cts.Token));
        Assert.Equal(2020, (await provider.LookupAsync(Domain)).DomainCreatedAt?.Year);
        Assert.Equal(2, calls);
    }
}
