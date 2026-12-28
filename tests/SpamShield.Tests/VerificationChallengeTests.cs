using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using SpamShield.Challenges;
using SpamShield.Verification;
using Xunit;

namespace SpamShield.Tests;

public sealed class VerificationChallengeTests
{
    private static readonly DateTimeOffset Start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly IPAddress Source = IPAddress.Parse("192.0.2.12");
    private const string Pending = "pending-test-registration";
    private const string Scope = "tenant-a";
    private const string Email = "member@example.org";

    private sealed class Fixture
    {
        internal DateTimeOffset Now = Start;
        internal readonly VerificationGuard Guard;
        internal readonly VerificationChallengeService Service;

        internal Fixture(ChallengeOptions? options = null, IVerificationChallengeStore? store = null,
            VerificationGuardOptions? guardOptions = null)
        {
            Guard = new VerificationGuard(guardOptions ?? new VerificationGuardOptions
            {
                RecipientQuota = new VerificationQuota(100, TimeSpan.FromMinutes(10)),
                IpQuota = new VerificationQuota(100, TimeSpan.FromMinutes(10)),
                SessionQuota = new VerificationQuota(100, TimeSpan.FromMinutes(10)),
                ScopeQuota = new VerificationQuota(100, TimeSpan.FromMinutes(10)),
                ApplicationQuota = new VerificationQuota(100, TimeSpan.FromMinutes(10))
            }, clock: () => Now);
            Service = new VerificationChallengeService(Guard, options, store,
                store == null ? null : RandomNumberGenerator.GetBytes(32), () => Now);
        }

        internal ChallengeIssueResult Issue(string pending = Pending, string recipient = Email, string scope = Scope) =>
            Service.TryIssue(pending, new VerificationRequest(recipient, Source, scope: scope));
        internal ChallengeVerificationStatus Verify(Guid id, string? code, string pending = Pending,
            string recipient = Email, string scope = Scope) => Service.TryVerify(pending, scope, recipient, id, code);
    }

    private static (Guid Id, string Code) Code(ChallengeIssueResult issued)
    {
        Assert.Equal(ChallengeIssueStatus.Issued, issued.Status);
        var id = Assert.IsType<Guid>(issued.ChallengeId);
        Assert.NotEqual(Guid.Empty, id);
        Assert.NotNull(issued.ExpiresAt);
        Assert.True(issued.SendPermit!.CanSend);
        string code = Assert.IsType<string>(issued.TakeDeliveryCode());
        Assert.Matches("^[0-9]{8}$", code);
        return (id, code);
    }

    private static string WrongCode(string real) => real == "00000000" ? "11111111" : "00000000";

    [Fact]
    public void GeneratedCodeIsSingleRetrievalAndNotSerialized()
    {
        var f = new Fixture();
        var issued = f.Issue();
        var json = JsonSerializer.Serialize(issued);
        var (id, code) = Code(issued);
        // Assert the serialized property names and exact string values rather than searching
        // numeric substrings of a random GUID or timestamp.
        using var parsed = JsonDocument.Parse(json);
        Assert.False(parsed.RootElement.TryGetProperty("DeliveryCode", out _));
        Assert.False(parsed.RootElement.TryGetProperty("SendPermit", out _));
        Assert.DoesNotContain("\"" + code + "\"", json, StringComparison.Ordinal);
        Assert.Null(issued.TakeDeliveryCode());
        Assert.DoesNotContain(code, issued.ToString()!, StringComparison.Ordinal);
        Assert.Equal(Start.AddMinutes(5), issued.ExpiresAt);
        Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(id, code));
    }

    [Fact]
    public async Task ConcurrentCodeRetrievalAllowsOnlyOneDeliveryRead()
    {
        var f = new Fixture();
        var issued = f.Issue();
        var values = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(issued.TakeDeliveryCode)));
        Assert.Single(values, x => x != null);
    }

    [Fact]
    public void CorrectCodeCanBeUsedOnlyOnce()
    {
        var f = new Fixture();
        var (id, code) = Code(f.Issue());
        Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(id, code));
        Assert.Equal(ChallengeVerificationStatus.AlreadyVerified, f.Verify(id, code));
        Assert.Equal(ChallengeIssueStatus.AlreadyVerified, f.Issue().Status);
    }

    [Fact]
    public async Task ConcurrentVerificationHasExactlyOneWinner()
    {
        var f = new Fixture();
        var (id, code) = Code(f.Issue());
        var outcomes = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => f.Verify(id, code))));
        Assert.Single(outcomes, s => s == ChallengeVerificationStatus.Verified);
        Assert.Equal(19, outcomes.Count(s => s == ChallengeVerificationStatus.AlreadyVerified));
    }

    [Fact]
    public void CodeIsBoundToPendingRegistrationScopeAndExactRecipient()
    {
        var f = new Fixture(new ChallengeOptions { MaximumFailedAttempts = 1 });
        var (id, code) = Code(f.Issue());
        Assert.Equal(ChallengeVerificationStatus.Invalid, f.Verify(id, code, pending: "other-registration"));
        Assert.Equal(ChallengeVerificationStatus.Invalid, f.Verify(id, code, scope: "tenant-b"));
        Assert.Equal(ChallengeVerificationStatus.Invalid, f.Verify(id, code, recipient: "other@example.org"));
        Assert.Equal(ChallengeVerificationStatus.Invalid, f.Verify(id, code, recipient: "Member@example.org"));
        Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(id, code, recipient: "member@EXAMPLE.ORG"));
    }

    [Fact]
    public void InternationalChallengeBindingPreservesExactLocalPartAndNormalizesDomain()
    {
        var f = new Fixture(new ChallengeOptions { MaximumFailedAttempts = 1 });
        const string recipient = "mu\u0308ller@bücher.example";
        var (id, code) = Code(f.Issue(recipient: recipient));
        Assert.Equal(ChallengeVerificationStatus.Invalid,
            f.Verify(id, code, recipient: "müller@xn--bcher-kva.example"));
        Assert.Equal(ChallengeVerificationStatus.Invalid,
            f.Verify(id, code, recipient: "Mu\u0308ller@xn--bcher-kva.example"));
        Assert.Equal(ChallengeVerificationStatus.Verified,
            f.Verify(id, code, recipient: "mu\u0308ller@XN--BCHER-KVA.EXAMPLE"));
    }

    [Fact]
    public void ExpiryBoundaryIsExclusive()
    {
        var f = new Fixture();
        var (id, code) = Code(f.Issue());
        f.Now = Start.AddMinutes(5);
        Assert.Equal(ChallengeVerificationStatus.Expired, f.Verify(id, code));
        var second = Code(f.Issue());
        f.Now = Start.AddMinutes(9).AddSeconds(59);
        Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(second.Id, second.Code));
    }

    [Fact]
    public void ResendInvalidatesOldIdAndPreservesFailedAttemptBudget()
    {
        var f = new Fixture(new ChallengeOptions { MaximumFailedAttempts = 2 });
        var first = Code(f.Issue());
        Assert.Equal(ChallengeVerificationStatus.Invalid, f.Verify(first.Id, WrongCode(first.Code)));
        var second = Code(f.Issue());
        Assert.NotEqual(first.Id, second.Id);
        Assert.Equal(ChallengeVerificationStatus.Invalid, f.Verify(first.Id, first.Code));
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted, f.Verify(second.Id, WrongCode(second.Code)));
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted, f.Verify(second.Id, second.Code));
        Assert.Equal(ChallengeIssueStatus.AttemptsExhausted, f.Issue().Status);
    }

    [Fact]
    public void ChangedRecipientReplacesOldChallengeWithoutResettingAttempts()
    {
        var f = new Fixture(new ChallengeOptions { MaximumFailedAttempts = 2 });
        var first = Code(f.Issue());
        Assert.Equal(ChallengeVerificationStatus.Invalid, f.Verify(first.Id, WrongCode(first.Code)));
        const string replacement = "new@example.org";
        var second = Code(f.Issue(recipient: replacement));
        Assert.Equal(ChallengeVerificationStatus.Invalid, f.Verify(first.Id, first.Code));
        Assert.Equal(ChallengeVerificationStatus.Invalid, f.Verify(second.Id, second.Code));
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted, f.Verify(second.Id, WrongCode(second.Code), recipient: replacement));
    }

    [Fact]
    public void AbsoluteFlowDeadlineIsNotExtendedByResend()
    {
        var f = new Fixture(new ChallengeOptions { CodeLifetime = TimeSpan.FromMinutes(5), FlowLifetime = TimeSpan.FromMinutes(6) });
        Code(f.Issue());
        f.Now = Start.AddMinutes(4);
        var secondIssue = f.Issue();
        var second = Code(secondIssue);
        Assert.Equal(Start.AddMinutes(6), secondIssue.ExpiresAt);
        f.Now = Start.AddMinutes(6);
        Assert.Equal(ChallengeVerificationStatus.Expired, f.Verify(second.Id, second.Code));
    }

    [Theory]
    [InlineData(ChallengeIssueStatus.IssueLimit)]
    [InlineData(ChallengeIssueStatus.AlreadyVerified)]
    [InlineData(ChallengeIssueStatus.AttemptsExhausted)]
    public void KnownIneligibleResendsDoNotConsumeRemainingSendCapacity(ChallengeIssueStatus expected)
    {
        var options = new ChallengeOptions { MaximumIssues = 1, MaximumFailedAttempts = 1 };
        var f = new Fixture(options, guardOptions: new VerificationGuardOptions
        {
            IpQuota = new VerificationQuota(2, TimeSpan.FromMinutes(5))
        });
        var first = Code(f.Issue());
        if (expected == ChallengeIssueStatus.AlreadyVerified)
            Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(first.Id, first.Code));
        if (expected == ChallengeIssueStatus.AttemptsExhausted)
            Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted, f.Verify(first.Id, WrongCode(first.Code)));
        for (int i = 0; i < 10; i++)
        {
            var denied = f.Issue();
            Assert.Equal(expected, denied.Status);
            Assert.Null(denied.TakeDeliveryCode());
            Assert.Null(denied.SendPermit);
        }
        Assert.Equal(ChallengeIssueStatus.Issued, f.Issue(pending: "other", recipient: "other@example.org").Status);
        Assert.Equal(ChallengeIssueStatus.AdmissionDenied, f.Issue(pending: "third", recipient: "third@example.org").Status);
    }

    [Fact]
    public void AGuardDeniedResendDoesNotReplaceTheCurrentCode()
    {
        var f = new Fixture(guardOptions: new VerificationGuardOptions
        {
            IpQuota = new VerificationQuota(1, TimeSpan.FromMinutes(5))
        });
        var first = Code(f.Issue());
        Assert.Equal(ChallengeIssueStatus.AdmissionDenied, f.Issue().Status);
        Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(first.Id, first.Code));
    }

    [Fact]
    public void TrustedContinuationCanUseReserveThroughChallengeServiceWithoutAnotherPermit()
    {
        var f = new Fixture(guardOptions: new VerificationGuardOptions
        {
            ScopeQuota = new VerificationQuota(2, TimeSpan.FromMinutes(5)),
            ReservedCapacityPercent = 50
        });
        Code(f.Issue());
        Assert.Equal(ChallengeIssueStatus.AdmissionDenied, f.Issue(pending: "second", recipient: "other@example.org").Status);
        var trusted = VerificationRequest.ForTrustedContinuation("other@example.org", Source, scope: Scope);
        var approved = f.Service.TryIssue("second", trusted);
        Assert.Equal(ChallengeIssueStatus.Issued, approved.Status);
        Assert.True(approved.SendPermit!.CanSend);
        Assert.Equal(ChallengeIssueStatus.AdmissionDenied, f.Service.TryIssue("third", trusted).Status);
    }

    [Fact]
    public void IssueLimitPreservesExistingChallenge()
    {
        var f = new Fixture(new ChallengeOptions { MaximumIssues = 2 });
        Code(f.Issue());
        var second = Code(f.Issue());
        var refused = f.Issue();
        Assert.Equal(ChallengeIssueStatus.IssueLimit, refused.Status);
        Assert.Null(refused.TakeDeliveryCode());
        Assert.Null(refused.SendPermit);
        Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(second.Id, second.Code));
    }

    [Fact]
    public async Task ParallelIssuancePreservesFlowBudget()
    {
        var f = new Fixture(new ChallengeOptions { MaximumIssues = 2 });
        var results = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Task.Run(() => f.Issue())));
        Assert.Equal(2, results.Count(r => r.Status == ChallengeIssueStatus.Issued));
        Assert.All(results.Where(r => r.Status != ChallengeIssueStatus.Issued),
            r => Assert.Equal(ChallengeIssueStatus.IssueLimit, r.Status));
        // Exactly one of the issued challenges should be active.
        var codes = results.Where(r => r.Status == ChallengeIssueStatus.Issued).Select(Code).ToArray();
        Assert.Single(codes.Select(c => f.Verify(c.Id, c.Code)), s => s == ChallengeVerificationStatus.Verified);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("1234567")]
    [InlineData("123456789")]
    [InlineData("1234abcd")]
    [InlineData("１２３４５６７８")]
    [InlineData(" 12345678")]
    public void MalformedCodeCountsAsFailedAttemptForMatchingChallenge(string? invalid)
    {
        var f = new Fixture(new ChallengeOptions { MaximumFailedAttempts = 1 });
        var (id, code) = Code(f.Issue());
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted, f.Verify(id, invalid));
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted, f.Verify(id, code));
    }

    [Fact]
    public void LongSubmittedCodeIsRejectedAsFailure()
    {
        var f = new Fixture(new ChallengeOptions { MaximumFailedAttempts = 1 });
        var (id, _) = Code(f.Issue());
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted, f.Verify(id, new string('1', 100_000)));
    }

    [Fact]
    public void ParallelBadAttemptsCannotExceedBudgetOrAllowCorrectCodeAfterLockout()
    {
        var f = new Fixture(new ChallengeOptions { MaximumFailedAttempts = 3 });
        var (id, code) = Code(f.Issue());
        var outcomes = Enumerable.Range(0, 10).AsParallel().Select(_ => f.Verify(id, WrongCode(code))).ToArray();
        Assert.Equal(2, outcomes.Count(x => x == ChallengeVerificationStatus.Invalid));
        Assert.Equal(8, outcomes.Count(x => x == ChallengeVerificationStatus.AttemptsExhausted));
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted, f.Verify(id, code));
    }

    [Theory]
    [InlineData("", "tenant-a", "member@example.org")]
    [InlineData("pending", "", "member@example.org")]
    [InlineData("pending\n", "tenant-a", "member@example.org")]
    [InlineData("pending", "tenant-a", "invalid")]
    public void InvalidBindingCannotIssueOrVerify(string pending, string scope, string email)
    {
        var f = new Fixture();
        Assert.Equal(ChallengeIssueStatus.InvalidRequest, f.Issue(pending, email, scope).Status);
        Assert.Equal(ChallengeVerificationStatus.InvalidRequest, f.Verify(Guid.NewGuid(), "00000000", pending, email, scope));
    }

    [Fact]
    public void MissingSourceAndRateLimitCannotReturnDeliveryCode()
    {
        var f = new Fixture(guardOptions: new VerificationGuardOptions
        {
            IpQuota = new VerificationQuota(1, TimeSpan.FromMinutes(5))
        });
        var missing = f.Service.TryIssue(Pending, new VerificationRequest(Email));
        Assert.Equal(ChallengeIssueStatus.AdmissionDenied, missing.Status);
        Assert.Null(missing.TakeDeliveryCode());
        Code(f.Issue());
        var denied = f.Issue(pending: "another-pending", recipient: "another@example.org");
        Assert.Equal(ChallengeIssueStatus.AdmissionDenied, denied.Status);
        Assert.Null(denied.TakeDeliveryCode());
        Assert.Null(denied.ChallengeId);
    }

    [Fact]
    public void StoreCapacityDoesNotEvictLiveChallengeAndRecoversAfterExpiry()
    {
        var f = new Fixture(store: new InMemoryVerificationChallengeStore(maxFlows: 1));
        var first = Code(f.Issue());
        var denied = f.Issue(pending: "second-registration", recipient: "other@example.org");
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, denied.Status);
        Assert.Null(denied.TakeDeliveryCode());
        Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(first.Id, first.Code));
        f.Now = Start.AddMinutes(20);
        Code(f.Issue(pending: "second-registration", recipient: "other@example.org"));
    }

    [Fact]
    public void BackwardClockDoesNotRestoreExpiredCode()
    {
        var f = new Fixture();
        var first = Code(f.Issue());
        f.Now = Start.AddMinutes(6);
        Assert.Equal(ChallengeVerificationStatus.Expired, f.Verify(first.Id, first.Code));
        f.Now = Start.AddMinutes(1);
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable, f.Verify(first.Id, first.Code));
    }

    [Fact]
    public void RegressedInjectedClockDoesNotAcceptAnOtherwiseLiveCode()
    {
        var f = new Fixture();
        f.Now = Start.AddDays(1);
        var first = Code(f.Issue());
        f.Now = Start.AddHours(6);
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable, f.Verify(first.Id, first.Code));
        f.Now = Start.AddDays(1).AddMinutes(5);
        Assert.Equal(ChallengeVerificationStatus.Expired, f.Verify(first.Id, first.Code));
    }

    private sealed class CapturingStore : IVerificationChallengeStore
    {
        internal ChallengeReservation? Reservation;
        internal ChallengeAttempt? Attempt;
        private readonly InMemoryVerificationChallengeStore _inner = new();
        internal bool Unavailable;
        internal bool Inconsistent;
        public ChallengeStoreIssueResult TryIssue(ChallengeReservation reservation)
        {
            Reservation = reservation;
            return Unavailable ? throw new IOException() : Inconsistent
                ? new ChallengeStoreIssueResult(ChallengeIssueStatus.Issued, Guid.NewGuid(), reservation.Now.AddMinutes(1))
                : _inner.TryIssue(reservation);
        }
        public ChallengeVerificationStatus TryVerify(ChallengeAttempt attempt)
        {
            Attempt = attempt;
            return Unavailable ? throw new TimeoutException() : _inner.TryVerify(attempt);
        }
    }

    [Fact]
    public void StoreReceivesOnlyKeyedFingerprintsAndDigest()
    {
        var store = new CapturingStore();
        var f = new Fixture(store: store);
        var issued = Code(f.Issue());
        var reservation = Assert.IsType<ChallengeReservation>(store.Reservation);
        Assert.Equal(32, reservation.CodeDigest.Length);
        Assert.NotEqual(Email, reservation.BindingFingerprint);
        Assert.NotEqual(Pending, reservation.FlowFingerprint);
        Assert.DoesNotContain(Email, JsonSerializer.Serialize(reservation), StringComparison.Ordinal);
        Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(issued.Id, issued.Code));
        Assert.Equal(reservation.CodeDigest.ToArray(), store.Attempt!.CodeDigest.ToArray());
    }

    [Fact]
    public void StorageFailureAndInvalidStoreResponseFailClosed()
    {
        var store = new CapturingStore { Unavailable = true };
        var f = new Fixture(store: store);
        var issue = f.Issue();
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, issue.Status);
        Assert.Null(issue.TakeDeliveryCode());
        store.Unavailable = false;
        store.Inconsistent = true;
        Assert.Equal(ChallengeIssueStatus.StoreUnavailable, f.Issue().Status);
        store.Inconsistent = false;
        var (id, code) = Code(f.Issue());
        store.Unavailable = true;
        Assert.Equal(ChallengeVerificationStatus.StoreUnavailable, f.Verify(id, code));
        store.Unavailable = false;
        Assert.Equal(ChallengeVerificationStatus.Verified, f.Verify(id, code));
    }

    [Fact]
    public void InvalidOptionsAndSharedStoreWithoutSecretFailAtConstruction()
    {
        var guard = new VerificationGuard();
        Assert.Throws<ArgumentOutOfRangeException>(() => new VerificationChallengeService(guard,
            new ChallengeOptions { CodeLifetime = TimeSpan.Zero }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new VerificationChallengeService(guard,
            new ChallengeOptions { MaximumFailedAttempts = 11 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new VerificationChallengeService(guard,
            new ChallengeOptions { MaximumIssues = 0 }));
        Assert.Throws<ArgumentException>(() => new VerificationChallengeService(guard,
            store: new InMemoryVerificationChallengeStore()));
        Assert.Throws<ArgumentException>(() => new VerificationChallengeService(guard, fingerprintKey: new byte[16]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new InMemoryVerificationChallengeStore(0));
    }

    [Fact]
    public void ConfigSnapshotAndKeyCopyAreStable()
    {
        var options = new ChallengeOptions { MaximumFailedAttempts = 1 };
        var store = new InMemoryVerificationChallengeStore();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var guard = new VerificationGuard(clock: () => Start);
        var service = new VerificationChallengeService(guard, options, store, key, () => Start);
        var first = Code(service.TryIssue(Pending, new VerificationRequest(Email, Source, scope: Scope)));
        Array.Clear(key);
        options.MaximumFailedAttempts = 8;
        Assert.Equal(ChallengeVerificationStatus.AttemptsExhausted,
            service.TryVerify(Pending, Scope, Email, first.Id, WrongCode(first.Code)));
    }

    [Fact]
    public void SharedStoreAndStableKeyWorkAcrossInstances()
    {
        var store = new InMemoryVerificationChallengeStore();
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var guard = new VerificationGuard(clock: () => Start);
        var a = new VerificationChallengeService(guard, store: store, fingerprintKey: key, clock: () => Start);
        var b = new VerificationChallengeService(guard, store: store, fingerprintKey: key, clock: () => Start);
        var (id, code) = Code(a.TryIssue(Pending, new VerificationRequest(Email, Source, scope: Scope)));
        Assert.Equal(ChallengeVerificationStatus.Verified, b.TryVerify(Pending, Scope, Email, id, code));
        Assert.Equal(ChallengeVerificationStatus.AlreadyVerified, a.TryVerify(Pending, Scope, Email, id, code));
    }
}
