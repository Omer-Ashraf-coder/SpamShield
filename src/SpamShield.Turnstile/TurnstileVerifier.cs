using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SpamShield.Turnstile;

/// <summary>
/// Explicit outbound Siteverify adapter. Only a verified result may proceed past the host's bot gate.
/// Use a singleton per configured action and share the replay store across actions/workers.
/// </summary>
public sealed class TurnstileVerifier : IDisposable
{
    private static readonly Uri Endpoint = new("https://challenges.cloudflare.com/turnstile/v0/siteverify");
    private const int MaxTokenLength = 2048;
    private const int MaxResponseBytes = 16 * 1024;
    private readonly string _secret;
    private readonly HashSet<string> _hosts;
    private readonly string _action;
    private readonly TimeSpan _timeout;
    private readonly bool _includeIp;
    private readonly ITurnstileReplayStore _replays;
    private readonly Action<StorageDiagnostic>? _diagnostics;
    private readonly HttpClient _client;
    private readonly Func<DateTimeOffset> _clock;
    private readonly SemaphoreSlim _concurrency;
    private readonly int _attemptLimit;
    private readonly int _sourceAttemptLimit;
    private readonly Queue<(DateTimeOffset Time, string? Source)> _attempts = new();
    // Every entry is backed by a live global attempt, so the global limit also bounds source state.
    private readonly Dictionary<string, int> _sourceAttempts = new(StringComparer.Ordinal);
    private readonly object _budgetGate = new();
    private DateTimeOffset _lastBudgetTime = DateTimeOffset.MinValue;
    private int _disposed;

    public TurnstileVerifier(string secretKey, TurnstileOptions options, ITurnstileReplayStore? replayStore = null)
        : this(secretKey, options, replayStore, null, null) { }

    // Test handlers are intentionally internal; production always uses the fixed endpoint and no redirects.
    internal TurnstileVerifier(string secretKey, TurnstileOptions options, ITurnstileReplayStore? replayStore,
        HttpMessageHandler? handler, Func<DateTimeOffset>? clock)
    {
        if (!Printable(secretKey, 1, 512)) throw new ArgumentException("Configure a server-side widget secret.", nameof(secretKey));
        // Official dummy secrets must not silently enable production verification.
        if (secretKey == "1x0000000000000000000000000000000AA" ||
            secretKey == "2x0000000000000000000000000000000AA" ||
            secretKey == "3x0000000000000000000000000000000AA")
            throw new ArgumentException("Dummy provider keys are not supported by strict production verification.", nameof(secretKey));
        if (options == null) throw new ArgumentNullException(nameof(options));
        var rawHosts = (options.AllowedHostnames ?? throw new ArgumentNullException(nameof(options.AllowedHostnames))).Take(65).ToArray();
        if (rawHosts.Length is < 1 or > 64) throw new ArgumentException("Configure one to 64 exact hostnames.", nameof(options));
        _hosts = new HashSet<string>(StringComparer.Ordinal);
        foreach (string raw in rawHosts)
        {
            var host = DomainNames.Normalize(raw);
            if (host == null || IPAddress.TryParse(host, out _))
                throw new ArgumentException("Use exact DNS hostnames, not URLs, wildcards or IP addresses.", nameof(options));
            _hosts.Add(host);
        }
        if (!Identifier(options.ExpectedAction, 1, 32)) throw new ArgumentException("Invalid expected widget action.", nameof(options));
        if (options.Timeout < TimeSpan.FromMilliseconds(100) || options.Timeout > TimeSpan.FromSeconds(15))
            throw new ArgumentOutOfRangeException(nameof(options.Timeout));
        if (options.MaximumConcurrentValidations is < 1 or > 128)
            throw new ArgumentOutOfRangeException(nameof(options.MaximumConcurrentValidations));
        if (options.MaximumAttemptsPerMinute is < 1 or > 100_000)
            throw new ArgumentOutOfRangeException(nameof(options.MaximumAttemptsPerMinute));

        if (options.MaximumAttemptsPerSourcePerMinute < 0 ||
            options.MaximumAttemptsPerSourcePerMinute > options.MaximumAttemptsPerMinute)
            throw new ArgumentOutOfRangeException(nameof(options.MaximumAttemptsPerSourcePerMinute));

        _secret = secretKey;
        _action = options.ExpectedAction;
        _timeout = options.Timeout;
        _includeIp = options.IncludeRemoteIp;
        _attemptLimit = options.MaximumAttemptsPerMinute;
        _sourceAttemptLimit = options.MaximumAttemptsPerSourcePerMinute;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _diagnostics = options.OnStorageFailure;
        _replays = replayStore ?? new InMemoryTurnstileReplayStore();
        _concurrency = new SemaphoreSlim(options.MaximumConcurrentValidations, options.MaximumConcurrentValidations);
        _client = new HttpClient(handler ?? CreateProductionHandler(_timeout, options.MaximumConcurrentValidations),
            disposeHandler: true) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
    }

    internal static SocketsHttpHandler CreateProductionHandler(TimeSpan timeout, int connections) => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        ConnectTimeout = timeout,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        MaxConnectionsPerServer = connections
    };

    /// <summary>
    /// expectedContext must be an opaque, unpredictable nonce resolved from trusted server-side session state,
    /// never the value submitted by the client as its own expected context. Token is single-attempt even on failure.
    /// </summary>
    public async Task<TurnstileResult> VerifyAsync(string? token, string? expectedContext,
        IPAddress? trustedClientIp = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Volatile.Read(ref _disposed) != 0) throw new ObjectDisposedException(nameof(TurnstileVerifier));
        if (!Printable(token, 1, MaxTokenLength) || !Identifier(expectedContext, 16, 255))
            return Result(TurnstileDecision.InvalidRequest);
        if (trustedClientIp?.IsIPv4MappedToIPv6 == true) trustedClientIp = trustedClientIp.MapToIPv4();
        if (trustedClientIp != null && (trustedClientIp.Equals(IPAddress.Any) ||
            trustedClientIp.Equals(IPAddress.IPv6Any) || trustedClientIp.Equals(IPAddress.None)))
            trustedClientIp = null;
        if (_sourceAttemptLimit > 0 && trustedClientIp == null)
            return Result(TurnstileDecision.InvalidRequest);
        // Only retain a canonical address for the local budget when it is enabled.
        var source = _sourceAttemptLimit > 0 ? NetworkIdentity.ForBudget(trustedClientIp!).ToString() : null;
        if (!_concurrency.Wait(0)) return Result(TurnstileDecision.Busy);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            var now = _clock();
            if (!TryReserveAttempt(now, source)) return Result(TurnstileDecision.RateLimited);
            // A common digest (not scoped by action or tenant) enforces one claim across this trust boundary.
            string fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token!)));
            TurnstileClaimStatus claim;
            try { claim = _replays.TryClaim(fingerprint, now); }
            catch (Exception ex) when (StorageFailures.IsKnown(ex))
            {
                StorageFailures.Report(_diagnostics, StorageOperation.TurnstileReplay, ex);
                return Result(TurnstileDecision.StoreUnavailable);
            }
            if (claim == TurnstileClaimStatus.AlreadyClaimed) return Result(TurnstileDecision.Replay);
            if (claim != TurnstileClaimStatus.Claimed) return Result(TurnstileDecision.StoreUnavailable);
            // Do not refund a claim after provider rejection, cancellation, or uncertain transport outcome.
            cancellationToken.ThrowIfCancellationRequested();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(_timeout);
            var fields = new List<KeyValuePair<string, string>>
            {
                new("secret", _secret),
                new("response", token!)
            };
            if (_includeIp && trustedClientIp != null)
                fields.Add(new("remoteip", trustedClientIp.ToString()));

            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint) { Content = new FormUrlEncodedContent(fields) };
                using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token)
                    .ConfigureAwait(false);
                if (response.StatusCode != HttpStatusCode.OK) return Result(TurnstileDecision.ProviderUnavailable);
                if (response.Content.Headers.ContentLength > MaxResponseBytes) return Result(TurnstileDecision.InvalidProviderResponse);
                using var stream = await response.Content.ReadAsStreamAsync(deadline.Token).ConfigureAwait(false);
                var buffer = new byte[MaxResponseBytes + 1];
                int read = 0;
                while (read < buffer.Length)
                {
                    int count = await stream.ReadAsync(buffer.AsMemory(read), deadline.Token).ConfigureAwait(false);
                    if (count == 0) break;
                    read += count;
                }
                // Enforce caller cancellation and timeout even for a non-cooperating custom handler.
                deadline.Token.ThrowIfCancellationRequested();
                if (read > MaxResponseBytes) return Result(TurnstileDecision.InvalidProviderResponse);
                var result = Parse(buffer.AsMemory(0, read), expectedContext!);
                deadline.Token.ThrowIfCancellationRequested();
                return result;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            { return Result(TurnstileDecision.ProviderUnavailable); }
            catch (HttpRequestException) { cancellationToken.ThrowIfCancellationRequested(); return Result(TurnstileDecision.ProviderUnavailable); }
            catch (IOException) { cancellationToken.ThrowIfCancellationRequested(); return Result(TurnstileDecision.ProviderUnavailable); }
            catch (TimeoutException) { cancellationToken.ThrowIfCancellationRequested(); return Result(TurnstileDecision.ProviderUnavailable); }
            catch (JsonException) { cancellationToken.ThrowIfCancellationRequested(); return Result(TurnstileDecision.InvalidProviderResponse); }
        }
        finally { _concurrency.Release(); }
    }

    private TurnstileResult Parse(ReadOnlyMemory<byte> response, string context)
    {
        using var document = JsonDocument.Parse(response, new JsonDocumentOptions { MaxDepth = 8 });
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object) return Result(TurnstileDecision.InvalidProviderResponse);
        var fields = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in root.EnumerateObject())
            if (!fields.Add(property.Name)) return Result(TurnstileDecision.InvalidProviderResponse);
        if (!root.TryGetProperty("success", out var success) || success.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            return Result(TurnstileDecision.InvalidProviderResponse);
        var errors = new List<string>();
        if (root.TryGetProperty("error-codes", out var errorArray))
        {
            if (errorArray.ValueKind != JsonValueKind.Array || errorArray.GetArrayLength() > 16)
                return Result(TurnstileDecision.InvalidProviderResponse);
            foreach (var item in errorArray.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String || !Printable(item.GetString(), 1, 64))
                    return Result(TurnstileDecision.InvalidProviderResponse);
                errors.Add(item.GetString()!);
            }
        }
        if (!success.GetBoolean())
        {
            if (errors.Any(e => e is "invalid-input-secret" or "missing-input-secret"))
                return Result(TurnstileDecision.ProviderConfigurationError);
            if (errors.Count > 0 && errors.All(e => e is "invalid-input-response" or "missing-input-response" or "timeout-or-duplicate"))
                return Result(TurnstileDecision.Rejected);
            return Result(TurnstileDecision.ProviderUnavailable);
        }
        if (errors.Count > 0) return Result(TurnstileDecision.InvalidProviderResponse);
        // Fail closed if the required authenticated metadata is absent, malformed or mismatched.
        if (!ReadString(root, "hostname", out string? rawHost) ||
            !ReadString(root, "action", out string? action) ||
            !ReadString(root, "cdata", out string? cdata) ||
            !root.TryGetProperty("challenge_ts", out var timestamp) || timestamp.ValueKind != JsonValueKind.String ||
            !timestamp.TryGetDateTimeOffset(out var solvedAt))
            return Result(TurnstileDecision.InvalidProviderResponse);
        var hostname = DomainNames.Normalize(rawHost);
        if (hostname == null || !_hosts.Contains(hostname)) return Result(TurnstileDecision.HostnameMismatch);
        if (!string.Equals(_action, action, StringComparison.Ordinal)) return Result(TurnstileDecision.ActionMismatch);
        if (!string.Equals(context, cdata, StringComparison.Ordinal)) return Result(TurnstileDecision.ContextMismatch);
        var now = _clock();
        if (solvedAt > now.AddSeconds(30) || solvedAt <= now.AddMinutes(-5))
            return Result(TurnstileDecision.StaleChallenge);
        return Result(TurnstileDecision.Verified);
    }

    private static bool ReadString(JsonElement root, string name, out string? value)
    {
        value = null;
        if (!root.TryGetProperty(name, out var element) || element.ValueKind != JsonValueKind.String) return false;
        value = element.GetString();
        return !string.IsNullOrEmpty(value);
    }

    private bool TryReserveAttempt(DateTimeOffset now, string? source)
    {
        lock (_budgetGate)
        {
            if (now > _lastBudgetTime) _lastBudgetTime = now;
            now = _lastBudgetTime;
            while (_attempts.Count > 0 && _attempts.Peek().Time.AddMinutes(1) <= now)
            {
                var expired = _attempts.Dequeue().Source;
                if (expired == null) continue;
                if (_sourceAttempts[expired] == 1) _sourceAttempts.Remove(expired);
                else _sourceAttempts[expired]--;
            }
            if (_attempts.Count >= _attemptLimit) return false;
            if (source != null)
            {
                _sourceAttempts.TryGetValue(source, out int attempts);
                if (attempts >= _sourceAttemptLimit) return false;
                _sourceAttempts[source] = attempts + 1;
            }
            _attempts.Enqueue((now, source));
            return true;
        }
    }

    private static bool Printable(string? value, int minimum, int maximum) => value != null &&
        value.Length >= minimum && value.Length <= maximum && value.All(c => c is >= '!' and <= '~');
    private static bool Identifier(string? value, int minimum, int maximum) => value != null &&
        value.Length >= minimum && value.Length <= maximum &&
        value.All(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9' or '-' or '_');
    private static TurnstileResult Result(TurnstileDecision decision) => new(decision);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0) _client.Dispose();
        // Don't dispose the semaphore while in-flight calls may still release it.
    }
}
