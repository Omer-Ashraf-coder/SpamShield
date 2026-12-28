using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SpamShield.Turnstile;
using Xunit;

namespace SpamShield.Tests;

public sealed class TurnstileTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private const string Token = "synthetic-token-123";
    private const string Secret = "synthetic-server-secret";
    private const string Context = "synthetic_context_123456";
    private const string Host = "register.example.org";
    private const string Action = "register";

    private sealed class Handler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _send;
        internal int Count;
        internal Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send) => _send = send;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Count);
            return _send(request, cancellationToken);
        }
    }

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static string Good(string hostname = Host, string action = Action, string context = Context,
        DateTimeOffset? timestamp = null) => JsonSerializer.Serialize(new
        {
            success = true, challenge_ts = (timestamp ?? Start).ToString("O"), hostname, action, cdata = context
        });

    private sealed class Fixture : IDisposable
    {
        internal DateTimeOffset Now = Start;
        internal readonly Handler Handler;
        internal readonly TurnstileVerifier Verifier;
        internal Fixture(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>? send = null,
            TurnstileOptions? options = null, ITurnstileReplayStore? replayStore = null)
        {
            Handler = new Handler(send ?? ((_, _) => Task.FromResult(Json(Good(timestamp: Now)))));
            Verifier = new TurnstileVerifier(Secret, options ?? Options(), replayStore, Handler, () => Now);
        }

        internal Task<TurnstileResult> Verify(string? token = Token, string? context = Context,
            IPAddress? ip = null, CancellationToken cancellation = default) =>
            Verifier.VerifyAsync(token, context, ip, cancellation);

        public void Dispose() => Verifier.Dispose();
    }

    private static TurnstileOptions Options() => new() { AllowedHostnames = new[] { Host } };
    private static Fixture WithBody(string body) => new((_, _) => Task.FromResult(Json(body)));

    [Fact]
    public void ProductionTransportDoesNotFollowRedirectsOrUseCookies()
    {
        using var handler = TurnstileVerifier.CreateProductionHandler(TimeSpan.FromSeconds(2), 4);
        Assert.False(handler.AllowAutoRedirect);
        Assert.False(handler.UseCookies);
        Assert.Equal(4, handler.MaxConnectionsPerServer);
    }

    [Fact]
    public async Task VerifiedTokenUsesFixedPostEndpointAndOnlyRequiredFieldsByDefault()
    {
        using var f = new Fixture(async (request, cancellation) =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("https://challenges.cloudflare.com/turnstile/v0/siteverify", request.RequestUri!.AbsoluteUri);
            Assert.Equal("application/x-www-form-urlencoded", request.Content!.Headers.ContentType!.MediaType);
            var body = await request.Content.ReadAsStringAsync(cancellation);
            Assert.Equal("secret=synthetic-server-secret&response=synthetic-token-123", body);
            return Json(Good());
        });
        var result = await f.Verify(ip: IPAddress.Parse("192.0.2.2"));
        Assert.True(result.IsVerified);
        Assert.Equal(TurnstileDecision.Verified, result.Decision);
        Assert.Equal(1, f.Handler.Count);
        Assert.DoesNotContain(Secret, JsonSerializer.Serialize(result), StringComparison.Ordinal);
        Assert.DoesNotContain(Token, JsonSerializer.Serialize(result), StringComparison.Ordinal);
    }

    [Fact]
    public async Task EncodesOpaqueTokenAndOptionalTrustedIpButNeverSendsContextOrContactData()
    {
        var options = Options();
        options.IncludeRemoteIp = true;
        using var f = new Fixture(async (request, cancellation) =>
        {
            var body = await request.Content!.ReadAsStringAsync(cancellation);
            Assert.Contains("response=a%2Bb%26c%25%3D", body, StringComparison.Ordinal);
            Assert.Contains("remoteip=192.0.2.2", body, StringComparison.Ordinal);
            Assert.DoesNotContain(Context, body, StringComparison.Ordinal);
            return Json(Good());
        }, options);
        Assert.True((await f.Verify("a+b&c%=", ip: IPAddress.Parse("::ffff:192.0.2.2"))).IsVerified);
    }

    [Fact]
    public async Task UnspecifiedIpIsNotSentEvenWhenEnabled()
    {
        var options = Options();
        options.IncludeRemoteIp = true;
        using var f = new Fixture(async (request, cancellation) =>
        {
            Assert.DoesNotContain("remoteip", await request.Content!.ReadAsStringAsync(cancellation), StringComparison.Ordinal);
            return Json(Good());
        }, options);
        Assert.True((await f.Verify(ip: IPAddress.Any)).IsVerified);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("a b")]
    [InlineData("abc\nxyz")]
    [InlineData("abc\u0000")]
    [InlineData("é")]
    public async Task InvalidTokenDoesNotCallProvider(string? token)
    {
        using var f = new Fixture();
        Assert.Equal(TurnstileDecision.InvalidRequest, (await f.Verify(token)).Decision);
        Assert.Equal(0, f.Handler.Count);
    }

    [Fact]
    public async Task MaximumTokenLengthAcceptedAndOverLimitRejectedLocally()
    {
        using var f = new Fixture();
        Assert.True((await f.Verify(new string('a', 2048))).IsVerified);
        Assert.Equal(TurnstileDecision.InvalidRequest, (await f.Verify(new string('b', 2049))).Decision);
        Assert.Equal(1, f.Handler.Count);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("too-short")]
    [InlineData("invalid_context_with spaces")]
    [InlineData("invalid.context.characters")]
    public async Task InvalidExpectedContextNeverCallsProvider(string? context)
    {
        using var f = new Fixture();
        Assert.Equal(TurnstileDecision.InvalidRequest, (await f.Verify(context: context)).Decision);
        Assert.Equal(0, f.Handler.Count);
    }

    [Fact]
    public async Task ContextLengthBounded()
    {
        using var f = new Fixture();
        Assert.Equal(TurnstileDecision.InvalidRequest, (await f.Verify(context: new string('a', 256))).Decision);
        Assert.Equal(0, f.Handler.Count);
    }

    [Theory]
    [InlineData("evil.example.org")]
    [InlineData("register.example.org.evil.example")]
    [InlineData("sub.register.example.org")]
    [InlineData("https://register.example.org")]
    public async Task HostnameMustBeExactConfiguredDnsHost(string host)
    {
        using var f = WithBody(Good(hostname: host));
        Assert.Equal(TurnstileDecision.HostnameMismatch, (await f.Verify()).Decision);
    }

    [Fact]
    public async Task ConfiguredHostnameIsCaseInsensitiveButActionAndContextAreExact()
    {
        using var f = WithBody(Good(hostname: "REGISTER.EXAMPLE.ORG"));
        Assert.True((await f.Verify()).IsVerified);
        using var mismatched = WithBody(Good(action: "Register"));
        Assert.Equal(TurnstileDecision.ActionMismatch, (await mismatched.Verify()).Decision);
        using var context = WithBody(Good(context: Context.ToUpperInvariant()));
        Assert.Equal(TurnstileDecision.ContextMismatch, (await context.Verify()).Decision);
    }

    [Fact]
    public async Task DifferentServerContextCannotAcceptCorrectProviderToken()
    {
        using var f = WithBody(Good());
        Assert.Equal(TurnstileDecision.ContextMismatch, (await f.Verify(context: "different_context_123456")).Decision);
        Assert.Equal(TurnstileDecision.Replay, (await f.Verify()).Decision);
    }

    [Theory]
    [InlineData(-299, TurnstileDecision.Verified)]
    [InlineData(-300, TurnstileDecision.StaleChallenge)]
    [InlineData(-301, TurnstileDecision.StaleChallenge)]
    [InlineData(30, TurnstileDecision.Verified)]
    [InlineData(31, TurnstileDecision.StaleChallenge)]
    public async Task ChallengeTimestampEnforcesFiveMinuteAgeAndBoundedFutureSkew(int seconds, TurnstileDecision expected)
    {
        using var f = WithBody(Good(timestamp: Start.AddSeconds(seconds)));
        Assert.Equal(expected, (await f.Verify()).Decision);
    }

    [Theory]
    [InlineData("{\"success\":false,\"error-codes\":[\"invalid-input-response\"]}", TurnstileDecision.Rejected)]
    [InlineData("{\"success\":false,\"error-codes\":[\"timeout-or-duplicate\"]}", TurnstileDecision.Rejected)]
    [InlineData("{\"success\":false,\"error-codes\":[\"invalid-input-secret\"]}", TurnstileDecision.ProviderConfigurationError)]
    [InlineData("{\"success\":false,\"error-codes\":[\"internal-error\"]}", TurnstileDecision.ProviderUnavailable)]
    [InlineData("{\"success\":false,\"error-codes\":[]}", TurnstileDecision.ProviderUnavailable)]
    [InlineData("{\"success\":false,\"error-codes\":[\"invalid-input-response\",\"internal-error\"]}", TurnstileDecision.ProviderUnavailable)]
    [InlineData("{\"success\":false,\"error-codes\":\"invalid-input-response\"}", TurnstileDecision.InvalidProviderResponse)]
    public async Task ProviderFailuresNeverAuthorizeAndAreClassifiedInternally(string body, TurnstileDecision expected)
    {
        using var f = WithBody(body);
        var result = await f.Verify();
        Assert.Equal(expected, result.Decision);
        Assert.False(result.IsVerified);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{\"success\":\"true\"}")]
    [InlineData("{\"success\":true}")]
    [InlineData("{\"success\":true,\"success\":false}")]
    [InlineData("{\"success\":true,\"hostname\":\"register.example.org\",\"action\":\"register\",\"challenge_ts\":\"2026-01-01T00:00:00Z\"}")]
    [InlineData("{\"success\":true,\"hostname\":\"register.example.org\",\"cdata\":\"synthetic_context_123456\",\"action\":\"register\",\"challenge_ts\":\"not a date\"}")]
    public async Task MalformedMissingOrAmbiguousResponseFailsClosed(string body)
    {
        using var f = WithBody(body);
        Assert.Equal(TurnstileDecision.InvalidProviderResponse, (await f.Verify()).Decision);
    }

    [Fact]
    public async Task ContradictorySuccessWithErrorsIsNotAccepted()
    {
        using var f = WithBody(Good().TrimEnd('}') + ",\"error-codes\":[\"internal-error\"]}");
        Assert.Equal(TurnstileDecision.InvalidProviderResponse, (await f.Verify()).Decision);
    }

    [Fact]
    public async Task DuplicateMetadataAndExcessiveJsonDepthRejected()
    {
        using var duplicate = WithBody(Good().TrimEnd('}') + ",\"hostname\":\"register.example.org\"}");
        Assert.Equal(TurnstileDecision.InvalidProviderResponse, (await duplicate.Verify()).Decision);
        using var deep = WithBody(Good().TrimEnd('}') + ",\"metadata\":" + new string('[', 12) + "0" + new string(']', 12) + "}");
        Assert.Equal(TurnstileDecision.InvalidProviderResponse, (await deep.Verify()).Decision);
    }

    [Theory]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(307)]
    [InlineData(429)]
    [InlineData(500)]
    public async Task UnexpectedHttpStatusNeverAuthorizes(int status)
    {
        using var f = new Fixture((_, _) => Task.FromResult(Json(Good(), (HttpStatusCode)status)));
        Assert.Equal(TurnstileDecision.ProviderUnavailable, (await f.Verify()).Decision);
        Assert.Equal(1, f.Handler.Count);
    }

    [Fact]
    public async Task OversizedDeclaredResponseRejected()
    {
        using var f = new Fixture((_, _) => Task.FromResult(Json(new string('x', 16 * 1024 + 1))));
        Assert.Equal(TurnstileDecision.InvalidProviderResponse, (await f.Verify()).Decision);
    }

    // Simulate an unknown-length response without buffering; the bounded reader must enforce the same limit.
    private sealed class UnknownLengthStream : MemoryStream
    {
        public UnknownLengthStream(byte[] bytes) : base(bytes) { }
        public override bool CanSeek => false;
    }

    [Fact]
    public async Task OversizedUnknownLengthResponseRejected()
    {
        using var f = new Fixture((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(new UnknownLengthStream(new byte[16 * 1024 + 100]))
        }));
        Assert.Equal(TurnstileDecision.InvalidProviderResponse, (await f.Verify()).Decision);
    }

    [Fact]
    public async Task NetworkFailureConsumesTokenWithoutAutomaticRetry()
    {
        using var f = new Fixture((_, _) => throw new HttpRequestException("synthetic network failure"));
        Assert.Equal(TurnstileDecision.ProviderUnavailable, (await f.Verify()).Decision);
        Assert.Equal(TurnstileDecision.Replay, (await f.Verify()).Decision);
        Assert.Equal(1, f.Handler.Count);
    }

    [Fact]
    public async Task DeadlineFailureConsumesToken()
    {
        var options = Options();
        options.Timeout = TimeSpan.FromMilliseconds(100);
        using var f = new Fixture(async (_, cancellation) =>
        {
            await Task.Delay(System.Threading.Timeout.Infinite, cancellation);
            return Json(Good());
        }, options);
        Assert.Equal(TurnstileDecision.ProviderUnavailable, (await f.Verify()).Decision);
        Assert.Equal(TurnstileDecision.Replay, (await f.Verify()).Decision);
    }

    private sealed class StalledBody : MemoryStream
    {
        public override bool CanSeek => false;
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(System.Threading.Timeout.Infinite, cancellationToken);
            return 0;
        }
    }

    [Fact]
    public async Task DeadlineAlsoCoversReadingResponseBody()
    {
        var options = Options();
        options.Timeout = TimeSpan.FromMilliseconds(100);
        using var f = new Fixture((_, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StreamContent(new StalledBody())
        }), options);
        Assert.Equal(TurnstileDecision.ProviderUnavailable, (await f.Verify()).Decision);
        Assert.Equal(TurnstileDecision.Replay, (await f.Verify()).Decision);
    }

    [Fact]
    public async Task CallerCancellationPropagatesAndClaimIsRetained()
    {
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var source = new CancellationTokenSource();
        using var f = new Fixture(async (_, cancellation) =>
        {
            started.TrySetResult(true);
            await Task.Delay(System.Threading.Timeout.Infinite, cancellation);
            return Json(Good());
        });
        var task = f.Verify(cancellation: source.Token);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        source.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        Assert.Equal(TurnstileDecision.Replay, (await f.Verify()).Decision);
    }

    [Fact]
    public async Task CancellationBeforeCallingProviderDoesNotConsumeToken()
    {
        using var source = new CancellationTokenSource();
        source.Cancel();
        using var f = new Fixture();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => f.Verify(cancellation: source.Token));
        Assert.Equal(0, f.Handler.Count);
        Assert.True((await f.Verify()).IsVerified);
    }

    [Fact]
    public async Task ClaimedSuccessfulTokenNeverCallsProviderTwice()
    {
        using var f = new Fixture();
        Assert.True((await f.Verify()).IsVerified);
        Assert.Equal(TurnstileDecision.Replay, (await f.Verify()).Decision);
        Assert.Equal(1, f.Handler.Count);
    }

    [Fact]
    public async Task SimultaneousWorkersSharingStoreOnlyVerifyOnceEvenIfProviderWouldAcceptEveryCall()
    {
        var replay = new InMemoryTurnstileReplayStore();
        using var f = new Fixture(replayStore: replay);
        using var g = new Fixture(replayStore: replay);
        var tasks = Enumerable.Range(0, 32).Select(i => Task.Run(() => (i % 2 == 0 ? f : g).Verify()));
        var results = await Task.WhenAll(tasks);
        Assert.Single(results, r => r.IsVerified);
        Assert.Equal(1, f.Handler.Count + g.Handler.Count);
    }

    [Fact]
    public async Task ReplayStoreSharedAcrossActionInstances()
    {
        var shared = new InMemoryTurnstileReplayStore();
        var options = Options();
        options.ExpectedAction = "resend";
        using var first = new Fixture(replayStore: shared);
        using var second = new Fixture((_, _) => Task.FromResult(Json(Good(action: "resend"))), options, shared);
        Assert.True((await first.Verify()).IsVerified);
        Assert.Equal(TurnstileDecision.Replay, (await second.Verify()).Decision);
        Assert.Equal(0, second.Handler.Count);
    }

    [Fact]
    public async Task SaturatedConcurrencyRejectsWithoutClaimingOtherToken()
    {
        var options = Options();
        options.MaximumConcurrentValidations = 1;
        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var f = new Fixture(async (_, cancellation) =>
        {
            started.TrySetResult(true);
            await release.Task.WaitAsync(cancellation);
            return Json(Good());
        }, options);
        var inFlight = f.Verify();
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(TurnstileDecision.Busy, (await f.Verify("other-token")).Decision);
        release.TrySetResult(true);
        Assert.True((await inFlight).IsVerified);
        Assert.True((await f.Verify("other-token")).IsVerified);
    }

    [Fact]
    public async Task SourceFloodDoesNotSpendOtherSourcesBudgetOrClaimDeniedTokens()
    {
        var options = Options();
        options.MaximumAttemptsPerMinute = 3;
        options.MaximumAttemptsPerSourcePerMinute = 1;
        using var f = new Fixture(options: options);
        var a = IPAddress.Parse("192.0.2.1");
        var b = IPAddress.Parse("192.0.2.2");
        Assert.True((await f.Verify("first", ip: a)).IsVerified);
        for (int i = 0; i < 10; i++)
            Assert.Equal(TurnstileDecision.RateLimited, (await f.Verify($"denied-{i}", ip: a)).Decision);
        Assert.True((await f.Verify("denied-0", ip: b)).IsVerified);
        Assert.True((await f.Verify("third", ip: IPAddress.Parse("192.0.2.3"))).IsVerified);
        Assert.Equal(TurnstileDecision.RateLimited, (await f.Verify("fourth", ip: IPAddress.Parse("192.0.2.4"))).Decision);
        Assert.Equal(3, f.Handler.Count);
        f.Now = Start.AddSeconds(59);
        Assert.Equal(TurnstileDecision.RateLimited, (await f.Verify("fourth", ip: a)).Decision);
        f.Now = Start.AddMinutes(1);
        Assert.True((await f.Verify("fourth", ip: a)).IsVerified);
        Assert.Equal(4, f.Handler.Count);
    }

    [Fact]
    public async Task RejectedTokensFromNoisySourceLeaveRoomForLegitimateTraffic()
    {
        var options = Options();
        options.MaximumAttemptsPerSourcePerMinute = 12;
        // Simulate provider responses only; no network or real tokens.
        using var f = new Fixture(async (request, cancellation) =>
        {
            var body = await request.Content!.ReadAsStringAsync(cancellation);
            return body.Contains("response=noisy-", StringComparison.Ordinal)
                ? Json("{\"success\":false,\"error-codes\":[\"invalid-input-response\"]}") : Json(Good());
        }, options);
        var noisy = IPAddress.Parse("192.0.2.1");
        var other = IPAddress.Parse("192.0.2.2");
        for (int i = 0; i < 30; i++)
        {
            if (i % 10 == 0)
                Assert.True((await f.Verify($"legitimate-{i}", ip: other)).IsVerified);
            Assert.Equal(i < 12 ? TurnstileDecision.Rejected : TurnstileDecision.RateLimited,
                (await f.Verify($"noisy-{i}", ip: noisy)).Decision);
        }
        Assert.Equal(15, f.Handler.Count);
        Assert.True((await f.Verify("legitimate-final", ip: other)).IsVerified);
        Assert.Equal(16, f.Handler.Count);
    }

    [Fact]
    public async Task SourceLimitRequiresTrustedIpAndGroupsMappedAndIpv6Addresses()
    {
        var options = Options();
        options.MaximumAttemptsPerSourcePerMinute = 1;
        using var f = new Fixture(options: options);
        Assert.Equal(TurnstileDecision.InvalidRequest, (await f.Verify()).Decision);
        Assert.Equal(TurnstileDecision.InvalidRequest, (await f.Verify(ip: IPAddress.Any)).Decision);
        Assert.Equal(TurnstileDecision.InvalidRequest, (await f.Verify(ip: IPAddress.IPv6Any)).Decision);
        Assert.True((await f.Verify("v4", ip: IPAddress.Parse("192.0.2.1"))).IsVerified);
        Assert.Equal(TurnstileDecision.RateLimited, (await f.Verify("mapped", ip: IPAddress.Parse("::ffff:192.0.2.1"))).Decision);
        Assert.True((await f.Verify("v6", ip: IPAddress.Parse("2001:db8:1111:2::1"))).IsVerified);
        Assert.Equal(TurnstileDecision.RateLimited, (await f.Verify("v6-rotated", ip: IPAddress.Parse("2001:db8:1111:2::abcd"))).Decision);
        Assert.True((await f.Verify("v6-other", ip: IPAddress.Parse("2001:db8:1111:3::1"))).IsVerified);
        Assert.Equal(3, f.Handler.Count);
    }

    [Fact]
    public void InvalidSourceLimitsAreRejected()
    {
        var options = Options();
        options.MaximumAttemptsPerSourcePerMinute = -1;
        Assert.Throws<ArgumentOutOfRangeException>(() => new Fixture(options: options));
        options.MaximumAttemptsPerSourcePerMinute = options.MaximumAttemptsPerMinute + 1;
        Assert.Throws<ArgumentOutOfRangeException>(() => new Fixture(options: options));
    }

    [Fact]
    public async Task RollingAttemptBudgetExpiresAtExactBoundaryWithoutBackwardClockReset()
    {
        var options = Options();
        options.MaximumAttemptsPerMinute = 2;
        using var f = new Fixture(options: options);
        Assert.True((await f.Verify()).IsVerified);
        Assert.Equal(TurnstileDecision.Replay, (await f.Verify()).Decision);
        Assert.Equal(TurnstileDecision.RateLimited, (await f.Verify("second-token")).Decision);
        f.Now = Start.AddSeconds(-5);
        Assert.Equal(TurnstileDecision.RateLimited, (await f.Verify("second-token")).Decision);
        f.Now = Start.AddMinutes(1);
        Assert.True((await f.Verify("second-token")).IsVerified);
        Assert.Equal(2, f.Handler.Count);
    }

    private sealed class UnavailableStore : ITurnstileReplayStore
    {
        internal string? Fingerprint;
        public TurnstileClaimStatus TryClaim(string tokenFingerprint, DateTimeOffset now)
        {
            Fingerprint = tokenFingerprint;
            return TurnstileClaimStatus.Unavailable;
        }
    }

    [Fact]
    public async Task StorageUnavailableNeverContactsProviderAndReceivesOnlyStableDigest()
    {
        var store = new UnavailableStore();
        using var f = new Fixture(replayStore: store);
        Assert.Equal(TurnstileDecision.StoreUnavailable, (await f.Verify()).Decision);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Token))), store.Fingerprint);
        Assert.Equal(0, f.Handler.Count);
    }

    private sealed class ThrowingStore : ITurnstileReplayStore
    {
        public TurnstileClaimStatus TryClaim(string tokenFingerprint, DateTimeOffset now) =>
            throw new IOException("synthetic storage failure");
    }

    [Fact]
    public async Task StoreExceptionFailsClosed()
    {
        using var f = new Fixture(replayStore: new ThrowingStore());
        Assert.Equal(TurnstileDecision.StoreUnavailable, (await f.Verify()).Decision);
        Assert.Equal(0, f.Handler.Count);
    }

    [Fact]
    public void ReplayCapacityAndExpiryDoNotEvictLiveClaims()
    {
        var store = new InMemoryTurnstileReplayStore(1);
        string a = new('A', 64), b = new('B', 64);
        Assert.Equal(TurnstileClaimStatus.Claimed, store.TryClaim(a, Start));
        Assert.Equal(TurnstileClaimStatus.AlreadyClaimed, store.TryClaim(a, Start.AddMinutes(9)));
        Assert.Equal(TurnstileClaimStatus.Unavailable, store.TryClaim(b, Start.AddMinutes(9)));
        Assert.Equal(TurnstileClaimStatus.AlreadyClaimed, store.TryClaim(a, Start));
        Assert.Equal(TurnstileClaimStatus.Claimed, store.TryClaim(b, Start.AddMinutes(10)));
    }

    [Fact]
    public void SqlReplayStoreConnectionFailureFailsClosedWithoutFallback()
    {
        var store = new SqlServerTurnstileReplayStore(() => throw new InvalidOperationException("synthetic db failure"), "test-example");
        Assert.Equal(TurnstileClaimStatus.Unavailable, store.TryClaim(new string('A', 64), Start));
        Assert.False(store.PruneExpired());
    }

    [Theory]
    [InlineData("")]
    [InlineData("https://register.example.org")]
    [InlineData("*.example.org")]
    [InlineData("192.0.2.1")]
    public void InvalidHostnameConfigurationRejected(string hostname)
    {
        var options = Options();
        options.AllowedHostnames = new[] { hostname };
        Assert.Throws<ArgumentException>(() => new TurnstileVerifier(Secret, options));
    }

    [Fact]
    public void NoAllowedHostnameRejected()
    {
        Assert.Throws<ArgumentException>(() => new TurnstileVerifier(Secret, new TurnstileOptions()));
    }

    [Theory]
    [InlineData("")]
    [InlineData("register action")]
    [InlineData("register!")]
    public void InvalidActionConfigurationRejected(string action)
    {
        var options = Options();
        options.ExpectedAction = action;
        Assert.Throws<ArgumentException>(() => new TurnstileVerifier(Secret, options));
    }

    [Theory]
    [InlineData("")]
    [InlineData("1x0000000000000000000000000000000AA")]
    [InlineData("2x0000000000000000000000000000000AA")]
    [InlineData("3x0000000000000000000000000000000AA")]
    public void EmptyAndOfficialDummySecretsCannotEnterStrictValidation(string secret)
    {
        Assert.Throws<ArgumentException>(() => new TurnstileVerifier(secret, Options()));
    }

    [Fact]
    public void NonceHelperProducesOpaqueWidgetSafeContext()
    {
        var nonce = TurnstileContext.CreateNonce();
        Assert.Matches("^[A-F0-9]{48}$", nonce);
    }

    [Fact]
    public void InvalidLimitsRejectedBeforeNetworkUse()
    {
        var options = Options();
        options.Timeout = TimeSpan.Zero;
        Assert.Throws<ArgumentOutOfRangeException>(() => new TurnstileVerifier(Secret, options));
        options.Timeout = TimeSpan.FromSeconds(1);
        options.MaximumConcurrentValidations = 0;
        Assert.Throws<ArgumentOutOfRangeException>(() => new TurnstileVerifier(Secret, options));
        options.MaximumConcurrentValidations = 1;
        options.MaximumAttemptsPerMinute = 0;
        Assert.Throws<ArgumentOutOfRangeException>(() => new TurnstileVerifier(Secret, options));
    }

    [Fact]
    public async Task ConfigurationIsCopiedAndCannotChangeAfterConstruction()
    {
        var hosts = new[] { Host };
        var options = Options();
        options.AllowedHostnames = hosts;
        using var f = new Fixture(options: options);
        hosts[0] = "evil.example.org";
        options.ExpectedAction = "new_action";
        options.MaximumAttemptsPerMinute = 0;
        Assert.True((await f.Verify()).IsVerified);
    }
}
