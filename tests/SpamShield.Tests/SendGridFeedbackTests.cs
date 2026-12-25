using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SpamShield.SendGrid;
using SpamShield.Verification;
using Xunit;

namespace SpamShield.Tests;

public sealed class SendGridFeedbackTests
{
    private static readonly DateTimeOffset Now = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly IPAddress Source = IPAddress.Parse("192.0.2.20");
    private const string Recipient = "member@example.org";
    private const string Scope = "tenant-a";

    private sealed class Fixture : IDisposable
    {
        internal readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        internal readonly VerificationGuard Guard;
        internal DateTimeOffset Current = Now;
        internal Fixture() => Guard = new VerificationGuard(clock: () => Current);
        internal readonly Dictionary<Guid, string> Dispatches = new();

        internal string PublicKey => Convert.ToBase64String(Key.ExportSubjectPublicKeyInfo());
        internal Guid Issue(string recipient = Recipient, string scope = Scope)
        {
            var permit = Guard.TryAcquire(new VerificationRequest(recipient, Source, scope: scope));
            Assert.True(permit.CanSend);
            var id = Assert.IsType<Guid>(permit.PermitId);
            Dispatches.Add(id, scope);
            Assert.Equal(id.ToString("D"), SendGridVerificationMetadata.Create(permit)[SendGridVerificationMetadata.PermitArgument]);
            return id;
        }
        internal string? Resolve(Guid id) => Dispatches.TryGetValue(id, out var scope) ? scope : null;
        internal SendGridFeedbackProcessor Processor(SendGridFeedbackOptions? options = null,
            VerificationDispatchScopeResolver? resolver = null, IEnumerable<string>? keys = null) =>
            new(Guard, keys ?? new[] { PublicKey }, resolver ?? Resolve, options, () => Current);
        internal VerificationDecision Check(string recipient = Recipient, string scope = Scope) =>
            Guard.TryAcquire(new VerificationRequest(recipient, IPAddress.Parse("192.0.2.21"), scope: scope)).Decision;
        public void Dispose() => Key.Dispose();
    }

    private static string Timestamp(DateTimeOffset when) => when.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
    private static string Signature(ECDsa key, string timestamp, byte[] body) =>
        Convert.ToBase64String(key.SignData(Encoding.ASCII.GetBytes(timestamp).Concat(body).ToArray(),
            HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

    private static Dictionary<string, object?> Event(Guid permit, string recipient = Recipient,
        string kind = "bounce", string type = "bounce", string status = "5.1.1") =>
        new()
        {
            ["event"] = kind, ["email"] = recipient, ["type"] = type, ["status"] = status,
            ["sg_event_id"] = "synthetic-event", ["reason"] = "synthetic test response",
            [SendGridVerificationMetadata.PermitArgument] = permit.ToString("D")
        };

    private static byte[] Batch(params object[] events) => JsonSerializer.SerializeToUtf8Bytes(events);

    private static SendGridFeedbackResult Submit(Fixture f, byte[] body, SendGridFeedbackProcessor? processor = null,
        string? timestamp = null, ECDsa? signingKey = null)
    {
        string ts = timestamp ?? Timestamp(f.Current);
        return (processor ?? f.Processor()).Process(body, ts, Signature(signingKey ?? f.Key, ts, body));
    }

    [Fact]
    public void OpenSslGeneratedSignatureFixtureVerifies()
    {
        // Independent OpenSSL fixture over a synthetic timestamp followed by [].
        // Only the public key and signature are retained; no private key is stored.
        const string publicKey = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEx2S37wFcqvBfIjAzBlnum49K+SK/aHpto9KwNUBSZh5BuWKER03+j8tjvNBs1q/yeEaLzVxeeS1DaTOJBc2SIw==";
        const string signature = "MEUCIQCj0OIqBVkl/pHP54r3QbMd9sCBXWjZcA0CavajWvN9yQIgJS/vRrYAwUJmO4OFR/2x0eOmiv4tFPkRX/Y+7oZmqYc=";
        using var f = new Fixture();
        var p = f.Processor(keys: new[] { publicKey });
        var result = p.Process(Encoding.UTF8.GetBytes("[]"), Timestamp(Now), signature);
        Assert.Equal(SendGridFeedbackDecision.Accepted, result.Decision);
    }

    [Fact]
    public void VerifiedBounceRecordsFeedbackAndSuppressesRecipient()
    {
        using var f = new Fixture();
        Guid id = f.Issue();
        var result = Submit(f, Batch(Event(id)));
        Assert.Equal(SendGridFeedbackDecision.Accepted, result.Decision);
        Assert.Equal(1, result.Events);
        Assert.Equal(1, result.Recorded);
        Assert.Equal(VerificationDecision.RecipientSuppressed, f.Check());
    }

    [Fact]
    public void ReplayDoesNotRecordFeedbackTwice()
    {
        using var f = new Fixture();
        Guid id = f.Issue();
        byte[] body = Batch(Event(id));
        var p = f.Processor();
        Assert.Equal(1, Submit(f, body, p).Recorded);
        var result = Submit(f, body, p);
        Assert.Equal(1, result.Duplicates);
        Assert.Equal(0, result.Recorded);
    }

    [Fact]
    public async Task ConcurrentDuplicatesAreIdempotent()
    {
        using var f = new Fixture();
        byte[] body = Batch(Event(f.Issue()));
        string ts = Timestamp(Now), signature = Signature(f.Key, ts, body);
        var p = f.Processor();
        var results = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Task.Run(() => p.Process(body, ts, signature))));
        Assert.Equal(1, results.Sum(r => r.Recorded));
        Assert.Equal(11, results.Sum(r => r.Duplicates));
    }

    [Theory]
    [InlineData("bounce", "blocked", "5.1.1")]
    [InlineData("bounce", "bounce", "5.7.1")]
    [InlineData("bounce", "bounce", "550")]
    [InlineData("bounce", "bounce", "4.1.1")]
    [InlineData("bounce", "bounce", "")]
    [InlineData("bounce", "", "5.1.1")]
    [InlineData("delivered", "bounce", "5.1.1")]
    [InlineData("dropped", "bounce", "5.1.1")]
    [InlineData("spamreport", "bounce", "5.1.1")]
    public void AmbiguousOrNonRecipientFailuresAreIgnored(string kind, string type, string status)
    {
        using var f = new Fixture();
        var result = Submit(f, Batch(Event(f.Issue(), kind: kind, type: type, status: status)));
        Assert.Equal(SendGridFeedbackDecision.Accepted, result.Decision);
        Assert.Equal(1, result.Ignored);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void UnknownPermitAndUnregisteredDispatchAreNotFeedback()
    {
        using var f = new Fixture();
        Guid real = f.Issue();
        f.Dispatches.Remove(real);
        var result = Submit(f, Batch(Event(real), Event(Guid.NewGuid())));
        Assert.Equal(2, result.Unmatched);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void ResolverCannotInventPermit()
    {
        using var f = new Fixture();
        var result = Submit(f, Batch(Event(Guid.NewGuid())), f.Processor(resolver: _ => Scope));
        Assert.Equal(1, result.Unmatched);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void MismatchedRecipientAndWrongScopeAreNotFeedback()
    {
        using var f = new Fixture();
        Guid id = f.Issue();
        Assert.Equal(1, Submit(f, Batch(Event(id, "different@example.org"))).Unmatched);
        Assert.Equal(1, Submit(f, Batch(Event(id)), f.Processor(resolver: _ => "tenant-b")).Unmatched);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void EventCannotChooseTheScope()
    {
        using var f = new Fixture();
        var evt = Event(f.Issue(scope: "tenant-b"));
        evt["scope"] = Scope;
        var result = Submit(f, Batch(evt));
        Assert.Equal(1, result.Recorded);
        Assert.Equal(VerificationDecision.Allowed, f.Check(scope: Scope));
        Assert.Equal(VerificationDecision.RecipientSuppressed, f.Check(scope: "tenant-b"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("invalid")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    public void MissingOrMalformedMetadataIsIgnored(string? metadata)
    {
        using var f = new Fixture();
        var evt = Event(f.Issue());
        if (metadata == null) evt.Remove(SendGridVerificationMetadata.PermitArgument);
        else evt[SendGridVerificationMetadata.PermitArgument] = metadata;
        Assert.Equal(1, Submit(f, Batch(evt)).Ignored);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void NonStringOrInvalidEmailIsIgnored()
    {
        using var f = new Fixture();
        var evt = Event(f.Issue());
        evt["email"] = 42;
        var result = Submit(f, Batch(evt, Event(f.Issue(), "not-email")));
        Assert.Equal(2, result.Ignored);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void TamperedBodyAndTimestampAreRejectedBeforeLookup()
    {
        using var f = new Fixture();
        var body = Batch(Event(f.Issue()));
        string ts = Timestamp(Now), sig = Signature(f.Key, ts, body);
        var p = f.Processor(resolver: _ => throw new InvalidOperationException("Must not resolve untrusted input."));
        var changed = body.Concat(new byte[] { 32 }).ToArray();
        Assert.Equal(SendGridFeedbackDecision.Unauthorized, p.Process(changed, ts, sig).Decision);
        Assert.Equal(SendGridFeedbackDecision.Unauthorized, p.Process(body, Timestamp(Now.AddSeconds(1)), sig).Decision);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void ForeignSigningKeyRejectedAndTrustedRotationKeyAccepted()
    {
        using var f = new Fixture();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] body = Batch(Event(f.Issue()));
        Assert.Equal(SendGridFeedbackDecision.Unauthorized, Submit(f, body, signingKey: other).Decision);
        var p = f.Processor(keys: new[] { f.PublicKey, Convert.ToBase64String(other.ExportSubjectPublicKeyInfo()) });
        Assert.Equal(1, Submit(f, body, p, signingKey: other).Recorded);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-base64")]
    [InlineData("YQ==")]
    [InlineData(" YQ==")]
    public void InvalidSignatureRejected(string? signature)
    {
        using var f = new Fixture();
        var result = f.Processor().Process(Batch(Event(f.Issue())), Timestamp(Now), signature);
        Assert.Equal(SendGridFeedbackDecision.Unauthorized, result.Decision);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("-1")]
    [InlineData("1e9")]
    [InlineData(" 1234")]
    [InlineData("9999999999999")]
    public void InvalidTimestampRejected(string? timestamp)
    {
        using var f = new Fixture();
        Assert.Equal(SendGridFeedbackDecision.Unauthorized,
            f.Processor().Process(Batch(Event(f.Issue())), timestamp, "YQ==").Decision);
    }

    [Theory]
    [InlineData(-86_701)]
    [InlineData(121)]
    public void OutsideTimestampWindowRejected(int seconds)
    {
        using var f = new Fixture();
        var result = Submit(f, Batch(Event(f.Issue())), timestamp: Timestamp(Now.AddSeconds(seconds)));
        Assert.Equal(SendGridFeedbackDecision.TimestampOutsideWindow, result.Decision);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Theory]
    [InlineData(-86_700)]
    [InlineData(120)]
    public void TimestampBoundaryAccepted(int seconds)
    {
        using var f = new Fixture();
        Assert.Equal(1, Submit(f, Batch(Event(f.Issue())), timestamp: Timestamp(Now.AddSeconds(seconds))).Recorded);
    }

    [Fact]
    public void OriginalSignedBatchCanBeRetriedAfterTwentyThreeHoursWithoutDoubleCounting()
    {
        using var f = new Fixture();
        Guid first = f.Issue(), second = f.Issue("second@example.org");
        byte[] body = Batch(Event(first), Event(second, "second@example.org"));
        string timestamp = Timestamp(f.Current);
        string signature = Signature(f.Key, timestamp, body);
        bool unavailable = true;
        var processor = f.Processor(resolver: id => id == second && unavailable ? throw new IOException() : f.Resolve(id));
        var initial = processor.Process(body, timestamp, signature);
        Assert.Equal(SendGridFeedbackDecision.FeedbackUnavailable, initial.Decision);
        Assert.Equal(1, initial.Recorded);
        Assert.Equal(1, initial.Unavailable);

        f.Current = Now.AddHours(23);
        unavailable = false;
        var retry = processor.Process(body, timestamp, signature);
        Assert.Equal(SendGridFeedbackDecision.Accepted, retry.Decision);
        Assert.Equal(1, retry.Recorded);
        Assert.Equal(1, retry.Duplicates);
        Assert.Equal(VerificationDecision.RecipientSuppressed, f.Check("second@example.org"));

        f.Current = Now.AddHours(24).AddMinutes(5);
        var atBoundary = processor.Process(body, timestamp, signature);
        Assert.Equal(2, atBoundary.Duplicates);
        Assert.Equal(0, atBoundary.Recorded);
        f.Current = f.Current.AddSeconds(1);
        Assert.Equal(SendGridFeedbackDecision.TimestampOutsideWindow, processor.Process(body, timestamp, signature).Decision);
    }

    [Fact]
    public void ReplayAfterSuppressionExpiresDoesNotExtendIt()
    {
        using var f = new Fixture();
        byte[] body = Batch(Event(f.Issue()));
        string timestamp = Timestamp(f.Current);
        string signature = Signature(f.Key, timestamp, body);
        var processor = f.Processor();
        Assert.Equal(1, processor.Process(body, timestamp, signature).Recorded);
        f.Current = Now.AddHours(24).AddMinutes(1);
        var replay = processor.Process(body, timestamp, signature);
        Assert.Equal(1, replay.Duplicates);
        Assert.Equal(0, replay.Recorded);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void DelayedFirstBounceAndRetryWithinPermitRetentionAreAcceptedOnce()
    {
        using var f = new Fixture();
        byte[] body = Batch(Event(f.Issue()));
        f.Current = Now.AddHours(20);
        string timestamp = Timestamp(f.Current);
        string signature = Signature(f.Key, timestamp, body);
        f.Current = f.Current.AddHours(24);
        var processor = f.Processor();
        Assert.Equal(1, processor.Process(body, timestamp, signature).Recorded);
        Assert.Equal(1, processor.Process(body, timestamp, signature).Duplicates);
    }

    [Fact]
    public void EvenFreshSignatureCannotReviveExpiredPermit()
    {
        using var f = new Fixture();
        byte[] body = Batch(Event(f.Issue()));
        f.Current = Now.AddHours(48);
        var result = Submit(f, body);
        Assert.Equal(SendGridFeedbackDecision.Accepted, result.Decision);
        Assert.Equal(1, result.Unmatched);
        Assert.Equal(0, result.Recorded);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void GuardRetentionMustCoverSignatureAgeAndFutureSkew()
    {
        using var f = new Fixture();
        var guard = new VerificationGuard(new VerificationGuardOptions
        {
            PermitFeedbackLifetime = TimeSpan.FromHours(24)
        });
        Assert.Throws<ArgumentException>(() => new SendGridFeedbackProcessor(guard, new[] { f.PublicKey }, f.Resolve));
        _ = new SendGridFeedbackProcessor(guard, new[] { f.PublicKey }, f.Resolve,
            new SendGridFeedbackOptions { MaximumSignatureAge = TimeSpan.FromMinutes(15) });
    }

    [Fact]
    public void ExplicitShorterWindowStillRejectsOlderSignatures()
    {
        using var f = new Fixture();
        byte[] body = Batch(Event(f.Issue()));
        var p = f.Processor(new SendGridFeedbackOptions { MaximumSignatureAge = TimeSpan.FromMinutes(15) });
        Assert.Equal(SendGridFeedbackDecision.TimestampOutsideWindow,
            Submit(f, body, p, Timestamp(Now.AddMinutes(-16))).Decision);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("[")]
    [InlineData("[42]")]
    [InlineData("[null]")]
    [InlineData("[{\"event\":\"bounce\",\"event\":\"other\"}]")]
    public void AuthenticatedMalformedBatchRejected(string json)
    {
        using var f = new Fixture();
        Assert.Equal(SendGridFeedbackDecision.InvalidPayload, Submit(f, Encoding.UTF8.GetBytes(json)).Decision);
    }

    [Fact]
    public void InvalidSecondItemPreventsAllFeedback()
    {
        using var f = new Fixture();
        var result = Submit(f, Batch(Event(f.Issue()), 123));
        Assert.Equal(SendGridFeedbackDecision.InvalidPayload, result.Decision);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void BodyAndEventLimitsAreEnforcedWithoutSideEffects()
    {
        using var f = new Fixture();
        var body = Batch(Event(f.Issue()));
        Assert.Equal(SendGridFeedbackDecision.PayloadTooLarge, Submit(f, body, f.Processor(
            new SendGridFeedbackOptions { MaximumBodyBytes = body.Length - 1 })).Decision);
        Assert.Equal(SendGridFeedbackDecision.TooManyEvents, Submit(f, Batch(Event(f.Issue()), new { @event = "open" }),
            f.Processor(new SendGridFeedbackOptions { MaximumEvents = 1 })).Decision);
        Assert.Equal(VerificationDecision.Allowed, f.Check());
    }

    [Fact]
    public void LargeAuthenticatedBatchFitsDefaultEventBudget()
    {
        using var f = new Fixture();
        Guid id = f.Issue();
        var events = Enumerable.Repeat<object>(new { @event = "open" }, 1_000).Append(Event(id)).ToArray();
        var result = Submit(f, Batch(events));
        Assert.Equal(SendGridFeedbackDecision.Accepted, result.Decision);
        Assert.Equal(1_001, result.Events);
        Assert.Equal(1, result.Recorded);
        Assert.Equal(1_000, result.Ignored);
        Assert.Equal(VerificationDecision.RecipientSuppressed, f.Check());
    }

    [Fact]
    public void DefaultEventBudgetRemainsBounded()
    {
        using var f = new Fixture();
        var events = Enumerable.Repeat<object>(new { @event = "open" }, 5_001).ToArray();
        Assert.Equal(SendGridFeedbackDecision.TooManyEvents, Submit(f, Batch(events)).Decision);
    }

    [Fact]
    public void EmptyBatchIsAccepted()
    {
        using var f = new Fixture();
        Assert.Equal(SendGridFeedbackDecision.Accepted, Submit(f, Batch()).Decision);
    }

    [Fact]
    public void TransientLookupFailureCanBeRetriedWithoutDuplicatingSuccessfulFeedback()
    {
        using var f = new Fixture();
        Guid a = f.Issue(), b = f.Issue("second@example.org");
        bool fail = true;
        var p = f.Processor(resolver: id => id == b && fail ? throw new TimeoutException() : f.Resolve(id));
        byte[] body = Batch(Event(a), Event(b, "second@example.org"));
        var first = Submit(f, body, p);
        Assert.Equal(SendGridFeedbackDecision.FeedbackUnavailable, first.Decision);
        Assert.Equal(1, first.Recorded);
        Assert.Equal(1, first.Unavailable);
        fail = false;
        var retry = Submit(f, body, p);
        Assert.Equal(SendGridFeedbackDecision.Accepted, retry.Decision);
        Assert.Equal(1, retry.Recorded);
        Assert.Equal(1, retry.Duplicates);
        Assert.Equal(VerificationDecision.RecipientSuppressed, f.Check("second@example.org"));
    }

    [Fact]
    public void RepeatedDistinctBouncesCoolDownOriginalSource()
    {
        using var f = new Fixture();
        var events = Enumerable.Range(1, 3)
            .Select(i => { string recipient = $"member{i}@example.org"; return Event(f.Issue(recipient), recipient); })
            .Cast<object>().ToArray();
        Assert.Equal(3, Submit(f, Batch(events)).Recorded);
        Assert.Equal(VerificationDecision.SourceCoolingDown,
            f.Guard.TryAcquire(new VerificationRequest("next@example.org", Source, scope: Scope)).Decision);
        Assert.Equal(VerificationDecision.Allowed, f.Check("next@example.org"));
    }

    private sealed class FailingFeedbackStore : IVerificationGuardStore
    {
        private readonly InMemoryVerificationGuardStore _inner = new();
        internal bool Fails = true;
        public VerificationAdmission TryReserve(VerificationReservation reservation) => _inner.TryReserve(reservation);
        public VerificationFeedbackStatus RecordInvalidRecipient(Guid permitId, string recipientFingerprint, DateTimeOffset now)
            => Fails ? VerificationFeedbackStatus.StoreUnavailable : _inner.RecordInvalidRecipient(permitId, recipientFingerprint, now);
    }

    [Fact]
    public void StoreUnavailableIsRetryableAndDoesNotAcknowledgeFeedback()
    {
        using var f = new Fixture();
        var store = new FailingFeedbackStore();
        // Test-only ephemeral key. Never put deployment secrets in test source.
        var guard = new VerificationGuard(store: store, fingerprintKey: RandomNumberGenerator.GetBytes(32), clock: () => Now);
        var permit = guard.TryAcquire(new VerificationRequest(Recipient, Source, scope: Scope));
        Assert.True(permit.CanSend);
        Guid id = Assert.IsType<Guid>(permit.PermitId);
        var processor = new SendGridFeedbackProcessor(guard, new[] { f.PublicKey }, _ => Scope, clock: () => Now);
        byte[] body = Batch(Event(id));
        var result = Submit(f, body, processor);
        Assert.Equal(SendGridFeedbackDecision.FeedbackUnavailable, result.Decision);
        Assert.Equal(1, result.Unavailable);
        store.Fails = false;
        Assert.Equal(1, Submit(f, body, processor).Recorded);
        Assert.Equal(VerificationDecision.RecipientSuppressed,
            guard.TryAcquire(new VerificationRequest(Recipient, Source, scope: Scope)).Decision);
    }

    [Fact]
    public void InvalidKeyConfigurationFailsAtConstruction()
    {
        using var f = new Fixture();
        Assert.Throws<ArgumentException>(() => f.Processor(keys: Array.Empty<string>()));
        Assert.Throws<ArgumentException>(() => f.Processor(keys: new[] { "invalid" }));
        Assert.Throws<ArgumentException>(() => f.Processor(keys: new[] { "YQ==" }));
        Assert.Throws<ArgumentException>(() => f.Processor(keys: Enumerable.Repeat(f.PublicKey, 5)));
        using var rsa = RSA.Create(2048);
        Assert.Throws<ArgumentException>(() => f.Processor(keys: new[] { Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo()) }));
    }

    [Fact]
    public void InvalidOptionsRejectedAndConfigurationSnapshotted()
    {
        using var f = new Fixture();
        Assert.Throws<ArgumentOutOfRangeException>(() => f.Processor(new SendGridFeedbackOptions { MaximumBodyBytes = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => f.Processor(new SendGridFeedbackOptions { MaximumEvents = 5001 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => f.Processor(new SendGridFeedbackOptions { MaximumSignatureAge = TimeSpan.Zero }));
        var options = new SendGridFeedbackOptions { MaximumEvents = 1 };
        var p = f.Processor(options);
        options.MaximumEvents = 100;
        var result = Submit(f, Batch(Event(f.Issue()), new { @event = "open" }), p);
        Assert.Equal(SendGridFeedbackDecision.TooManyEvents, result.Decision);
    }

    [Fact]
    public void MetadataRequiresPermitAndContainsOnlyAnOpaqueIdentifier()
    {
        Assert.Throws<ArgumentException>(() => SendGridVerificationMetadata.Create(new VerificationAdmission(VerificationDecision.RateLimited)));
        Assert.Throws<ArgumentException>(() => SendGridVerificationMetadata.Create(new VerificationAdmission(VerificationDecision.Allowed, Guid.Empty)));
        using var f = new Fixture();
        var permit = f.Guard.TryAcquire(new VerificationRequest(Recipient, Source, scope: Scope));
        var metadata = SendGridVerificationMetadata.Create(permit);
        var entry = Assert.Single(metadata);
        Assert.Equal(SendGridVerificationMetadata.PermitArgument, entry.Key);
        Assert.Equal(permit.PermitId!.Value.ToString("D"), entry.Value);
    }
}
