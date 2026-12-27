using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace SpamShield.DomainIntelligence;

/// <summary>Optional public HTTPS domain intelligence. Reuse one instance per application.</summary>
public sealed class PublicDomainIntelligence : IDomainIntelligenceProvider, IDisposable
{
    private static readonly Uri BootstrapUri = new Uri("https://data.iana.org/rdap/dns.json");
    private const int MaxResponseBytes = 512 * 1024;
    private readonly bool _rdap;
    private readonly bool _dns;
    private readonly TimeSpan _timeout;
    private readonly TimeSpan _cacheLifetime;
    private readonly int _maxCache;
    private readonly int _maxPerMinute;
    private readonly HttpClient _http;
    private readonly Func<DateTimeOffset> _clock;
    private readonly SemaphoreSlim _concurrency;
    private readonly SemaphoreSlim _bootstrapGate = new SemaphoreSlim(1, 1);
    private readonly object _gate = new object();
    private readonly Dictionary<string, (DomainIntelligenceResult Result, DateTimeOffset Expires)> _cache =
        new Dictionary<string, (DomainIntelligenceResult, DateTimeOffset)>(StringComparer.Ordinal);
    private Dictionary<string, Uri> _bootstrap = new Dictionary<string, Uri>(StringComparer.Ordinal);
    private DateTimeOffset _bootstrapExpiry = DateTimeOffset.MinValue;
    private DateTimeOffset _bootstrapUsableUntil = DateTimeOffset.MinValue;
    private DateTimeOffset _budgetExpiry = DateTimeOffset.MinValue;
    private int _budgetUsed;

    public PublicDomainIntelligence(DomainIntelligenceOptions? options = null)
        : this(options, CreateProductionHandler(), () => DateTimeOffset.UtcNow)
    {
    }

    internal static HttpClientHandler CreateProductionHandler() => new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseDefaultCredentials = false
    };

    // Internal transport injection makes protocol tests deterministic and network-free.
    internal PublicDomainIntelligence(DomainIntelligenceOptions? options, HttpMessageHandler handler, Func<DateTimeOffset> clock)
    {
        options ??= new DomainIntelligenceOptions();
        if (options.Timeout <= TimeSpan.Zero || options.Timeout > TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(options.Timeout));
        if (options.CacheLifetime <= TimeSpan.Zero || options.CacheLifetime > TimeSpan.FromHours(24))
            throw new ArgumentOutOfRangeException(nameof(options.CacheLifetime));
        if (options.MaxCachedDomains < 1 || options.MaxCachedDomains > 100_000)
            throw new ArgumentOutOfRangeException(nameof(options.MaxCachedDomains));
        if (options.MaxConcurrentLookups < 1 || options.MaxConcurrentLookups > 64)
            throw new ArgumentOutOfRangeException(nameof(options.MaxConcurrentLookups));
        if (options.MaxLookupsPerMinute < 1 || options.MaxLookupsPerMinute > 10_000)
            throw new ArgumentOutOfRangeException(nameof(options.MaxLookupsPerMinute));

        _rdap = options.EnableRdap;
        _dns = options.EnableDns;
        _timeout = options.Timeout;
        _cacheLifetime = options.CacheLifetime;
        _maxCache = options.MaxCachedDomains;
        _maxPerMinute = options.MaxLookupsPerMinute;
        _http = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
        _clock = clock;
        _concurrency = new SemaphoreSlim(options.MaxConcurrentLookups, options.MaxConcurrentLookups);
    }

    public async Task<DomainIntelligenceResult> LookupAsync(string domain, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var normalized = DomainNames.Normalize(domain);
        if (normalized == null || (!_dns && !_rdap))
            return DomainIntelligenceResult.Unknown;

        if (GetCached(normalized) is DomainIntelligenceResult cached) return cached;
        // No unbounded queue. On exhaustion, proceed without a risk penalty.
        if (!_concurrency.Wait(0, cancellationToken)) return DomainIntelligenceResult.Unknown;
        try
        {
            if (GetCached(normalized) is DomainIntelligenceResult second) return second;
            if (!ConsumeBudget()) return DomainIntelligenceResult.Unknown;

            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(_timeout);
            var dateTask = _rdap ? LookupRdapAsync(normalized, deadline.Token) : Task.FromResult<DateTimeOffset?>(null);
            var mailTask = _dns ? LookupMailAsync(normalized, deadline.Token) : Task.FromResult(MailRoutingStatus.Unknown);
            await Task.WhenAll(dateTask, mailTask).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            var result = new DomainIntelligenceResult(await dateTask.ConfigureAwait(false), await mailTask.ConfigureAwait(false));
            Store(normalized, result);
            return result;
        }
        finally { _concurrency.Release(); }
    }

    private DomainIntelligenceResult? GetCached(string domain)
    {
        lock (_gate)
        {
            if (!_cache.TryGetValue(domain, out var entry)) return null;
            if (entry.Expires > _clock()) return entry.Result;
            _cache.Remove(domain);
            return null;
        }
    }

    private bool ConsumeBudget()
    {
        lock (_gate)
        {
            var now = _clock();
            if (now >= _budgetExpiry)
            {
                _budgetExpiry = now.AddMinutes(1);
                _budgetUsed = 0;
            }
            if (_budgetUsed >= _maxPerMinute) return false;
            _budgetUsed++;
            return true;
        }
    }

    private void Store(string domain, DomainIntelligenceResult result)
    {
        lock (_gate)
        {
            var now = _clock();
            if (_cache.Count >= _maxCache)
            {
                foreach (var expired in _cache.Where(p => p.Value.Expires <= now).Select(p => p.Key).ToArray())
                    _cache.Remove(expired);
            }
            if (_cache.Count >= _maxCache && !_cache.ContainsKey(domain)) return;
            bool incomplete = (_rdap && result.DomainCreatedAt == null) ||
                (_dns && result.MailRouting == MailRoutingStatus.Unknown);
            var lifetime = incomplete && _cacheLifetime > TimeSpan.FromSeconds(30) ?
                TimeSpan.FromSeconds(30) : _cacheLifetime;
            _cache[domain] = (result, now + lifetime);
        }
    }

    private async Task<DateTimeOffset?> LookupRdapAsync(string domain, CancellationToken token)
    {
        try
        {
            await _bootstrapGate.WaitAsync(token).ConfigureAwait(false);
            (Uri Uri, string RegisteredDomain)? lookup;
            try
            {
                if (_clock() >= _bootstrapExpiry)
                {
                    using var json = await GetJsonAsync(BootstrapUri, token).ConfigureAwait(false);
                    // A canceled bootstrap request is not an outage observation. Do not
                    // publish an empty map or postpone the next caller's bootstrap.
                    token.ThrowIfCancellationRequested();
                    var fresh = json == null ? new Dictionary<string, Uri>(StringComparer.Ordinal) : RdapProtocol.ParseBootstrap(json.RootElement);
                    var now = _clock();
                    if (fresh.Count > 0)
                    {
                        _bootstrap = fresh;
                        _bootstrapUsableUntil = now.AddDays(7);
                    }
                    else if (now >= _bootstrapUsableUntil)
                    {
                        _bootstrap = new Dictionary<string, Uri>(StringComparer.Ordinal);
                    }
                    // Allow bounded stale reuse during a transient IANA outage.
                    _bootstrapExpiry = now + (fresh.Count > 0 ? TimeSpan.FromHours(24) : TimeSpan.FromMinutes(1));
                }
                lookup = RdapProtocol.LookupUri(_bootstrap, domain);
            }
            finally { _bootstrapGate.Release(); }

            if (lookup == null) return null;
            using var result = await GetJsonAsync(lookup.Value.Uri, token).ConfigureAwait(false);
            return result == null ? null : RdapProtocol.RegistrationDate(result.RootElement, lookup.Value.RegisteredDomain);
        }
        catch (OperationCanceledException) { return null; }
    }

    private async Task<MailRoutingStatus> LookupMailAsync(string domain, CancellationToken token)
    {
        var mx = await QueryDnsAsync(domain, 15, token).ConfigureAwait(false);
        if (mx.Status == DnsStatus.Nonexistent) return MailRoutingStatus.DomainNotFound;
        if (mx.Status != DnsStatus.Success) return MailRoutingStatus.Unknown;
        if (mx.Records.Count > 0) return DnsProtocol.ClassifyMx(mx.Records);

        var a = QueryDnsAsync(domain, 1, token);
        var aaaa = QueryDnsAsync(domain, 28, token);
        await Task.WhenAll(a, aaaa).ConfigureAwait(false);
        var ipv4 = await a.ConfigureAwait(false);
        var ipv6 = await aaaa.ConfigureAwait(false);
        if (DnsProtocol.HasAddress(ipv4, AddressFamily.InterNetwork) || DnsProtocol.HasAddress(ipv6, AddressFamily.InterNetworkV6))
            return MailRoutingStatus.ImplicitAddressRoute;
        return ipv4.Status == DnsStatus.Success && ipv4.Records.Count == 0 &&
               ipv6.Status == DnsStatus.Success && ipv6.Records.Count == 0
            ? MailRoutingStatus.NoMailRoute : MailRoutingStatus.Unknown;
    }

    private async Task<DnsAnswer> QueryDnsAsync(string domain, int type, CancellationToken token)
    {
        // No client address, local part or user-controlled URL is included. Disable EDNS client subnet.
        var uri = new Uri("https://dns.google/resolve?name=" + Uri.EscapeDataString(domain) +
            "&type=" + type.ToString(System.Globalization.CultureInfo.InvariantCulture) + "&edns_client_subnet=0.0.0.0%2F0");
        using var result = await GetJsonAsync(uri, token).ConfigureAwait(false);
        return result == null ? new DnsAnswer(DnsStatus.Unknown) : DnsProtocol.Parse(result.RootElement, domain, type);
    }

    private async Task<JsonDocument?> GetJsonAsync(Uri uri, CancellationToken token)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Accept.ParseAdd("application/rdap+json, application/json");
            using var response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK ||
                response.Content.Headers.ContentLength > MaxResponseBytes) return null;

            using var stream = await response.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using var body = new MemoryStream();
            var buffer = new byte[8192];
            while (true)
            {
                var read = await stream.ReadAsync(buffer, 0, buffer.Length, token).ConfigureAwait(false);
                if (read == 0) break;
                if (body.Length + read > MaxResponseBytes) return null;
                body.Write(buffer, 0, read);
            }
            return JsonDocument.Parse(body.ToArray(), new JsonDocumentOptions { MaxDepth = 32 });
        }
        catch (HttpRequestException) { return null; }
        catch (IOException) { return null; }
        catch (JsonException) { return null; }
        catch (OperationCanceledException) { return null; }
    }

    public void Dispose()
    {
        _http.Dispose();
        _concurrency.Dispose();
        _bootstrapGate.Dispose();
    }
}
