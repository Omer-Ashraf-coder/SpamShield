using System.Net;
using SpamShield;
using Xunit;

namespace SpamShield.Tests;

public sealed class DetectorTests
{
    private static readonly DateTimeOffset Now = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly IPAddress TestIp = IPAddress.Parse("192.0.2.20");

    private static SpamDetector Detector(ShieldOptions? options = null) =>
        new SpamDetector(options ?? new ShieldOptions { Mode = ShieldMode.Enforce }, clock: () => Now);

    [Theory]
    [InlineData("person@example.com")]
    [InlineData("first.last+registration@example.org")]
    [InlineData("  PERSON@EXAMPLE.NET  ")]
    [InlineData("user@my-business.example")]
    [InlineData("user@bücher.example")]
    public void NormalAddressesAreAllowed(string email)
    {
        var result = Detector().Analyze(new RegistrationContext(email));
        Assert.Equal(SpamDecision.Allow, result.Decision);
        Assert.Equal(0, result.RiskScore);
    }

    [Theory]
    [InlineData("josé@example.org", "josé@example.org")]
    [InlineData("用户@example.org", "用户@example.org")]
    [InlineData("δοκιμή+tag@EXAMPLE.org", "δοκιμή+tag@example.org")]
    [InlineData("mu\u0308ller@example.org", "mu\u0308ller@example.org")]
    [InlineData("élise@bücher.example", "élise@xn--bcher-kva.example")]
    public void InternationalMailboxesRequireAnExplicitHostOptIn(string email, string expectedIdentity)
    {
        var context = new RegistrationContext(email);
        Assert.Equal(expectedIdentity, EmailAddresses.Normalize(email));
        var original = Detector().Analyze(context);
        Assert.Equal(SpamDecision.Review, original.Decision);
        Assert.Contains(original.Findings, f => f.Code == ReasonCode.UnusualEmailSyntax);

        var options = new ShieldOptions { Mode = ShieldMode.Enforce, AllowInternationalEmailLocalParts = true };
        var enabled = Detector(options);
        options.AllowInternationalEmailLocalParts = false; // Construction snapshots the trusted option.
        var result = enabled.Analyze(context);
        Assert.Equal(SpamDecision.Allow, result.Decision);
        Assert.Equal(0, result.RiskScore);
        Assert.DoesNotContain(result.Findings, f => f.Code == ReasonCode.UnusualEmailSyntax);
    }

    [Theory]
    [InlineData("\"first last\"@example.org")]
    [InlineData("\"jósé\"@example.org")]
    [InlineData("名..姓@example.org")]
    [InlineData("名.@example.org")]
    [InlineData("名\u200b姓@example.org")]
    [InlineData("名＠姓@example.org")]
    [InlineData("名@例@example.org")]
    [InlineData("Name <josé@example.org>")]
    public void InternationalOptInDoesNotAllowOtherUnusualOrMalformedSyntax(string email)
    {
        var detector = Detector(new ShieldOptions { Mode = ShieldMode.Enforce, AllowInternationalEmailLocalParts = true });
        var result = detector.Analyze(new RegistrationContext(email));
        Assert.NotEqual(SpamDecision.Allow, result.Decision);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.UnusualEmailSyntax || f.Code == ReasonCode.InvalidEmailFormat);
    }

    [Fact]
    public void InternationalOptInRespectsUtf8ByteBoundaries()
    {
        var detector = Detector(new ShieldOptions { Mode = ShieldMode.Enforce, AllowInternationalEmailLocalParts = true });
        string supported = new string('é', 32) + "@example.org";
        string tooLong = new string('é', 33) + "@example.org";
        Assert.Equal(SpamDecision.Allow, detector.Analyze(new RegistrationContext(supported)).Decision);
        Assert.NotEqual(SpamDecision.Allow, detector.Analyze(new RegistrationContext(tooLong)).Decision);
        string domain = string.Join(".", Enumerable.Repeat(new string('a', 63), 2)) + "." + new string('b', 63) + ".org";
        // 195-byte domain + 1 separator + 58-byte local part = 254.
        Assert.Equal(SpamDecision.Allow, detector.Analyze(new RegistrationContext(new string('é', 29) + "@" + domain)).Decision);
        Assert.NotEqual(SpamDecision.Allow, detector.Analyze(new RegistrationContext(new string('é', 30) + "@" + domain)).Decision);
    }

    [Fact]
    public void InternationalOptInRetainsDisposableAndOtherAbuseProtections()
    {
        var detector = Detector(new ShieldOptions { Mode = ShieldMode.Enforce, AllowInternationalEmailLocalParts = true, RegistrationsPerWindow = 2 });
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext("josé@mailinator.com")).Decision);
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext("josé@example.org", "+12025550123")).Decision);
        var context = new RegistrationContext("josé@example.org", trustedClientIp: TestIp);
        Assert.Equal(SpamDecision.Allow, detector.Analyze(context).Decision);
        Assert.Equal(SpamDecision.Review, detector.Analyze(context).Decision);
    }

    [Theory]
    [InlineData("nobody")]
    [InlineData("test@example")]
    [InlineData("a..b@example.org")]
    [InlineData("a.@example.org")]
    [InlineData(".a@example.org")]
    [InlineData("a@@example.org")]
    [InlineData("a@-example.org")]
    [InlineData("a@example..org")]
    [InlineData("a@192.0.2.9")]
    [InlineData("a@example.org\r\nBcc:test@example.org")]
    [InlineData("Test Name <test@example.org>")]
    [InlineData("test@example.org\r\n")]
    public void MalformedAddressesAreRejected(string email)
    {
        var result = Detector().Analyze(new RegistrationContext(email));
        Assert.Equal(SpamDecision.Reject, result.Decision);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.InvalidEmailFormat);
    }

    [Fact]
    public void OversizedContactFieldsAreRejected()
    {
        var detector = Detector();
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext(new string('a', 1024))).Decision);
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext("u@example.org", new string('1', 100))).Decision);
    }

    [Fact]
    public void MissingEmailCanBeOptional()
    {
        Assert.Equal(SpamDecision.Reject, Detector().Analyze(new RegistrationContext(null)).Decision);
        var options = new ShieldOptions { Mode = ShieldMode.Enforce, RequireEmail = false };
        Assert.Equal(SpamDecision.Allow, Detector(options).Analyze(new RegistrationContext(null)).Decision);
    }

    [Theory]
    [InlineData("someone@mailinator.com")]
    [InlineData("someone@MAILINATOR.COM")]
    [InlineData("someone@sub.mailinator.com")]
    public void BundledDisposableDomainsAreDetected(string email)
    {
        var result = Detector().Analyze(new RegistrationContext(email));
        Assert.Equal(SpamDecision.Reject, result.Decision);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.DisposableEmailDomain);
    }

    [Fact]
    public void DomainSuffixRequiresLabelBoundary()
    {
        var detector = Detector(new ShieldOptions
        {
            Mode = ShieldMode.Enforce,
            AdditionalDisposableDomains = new[] { "throwaway.example" }
        });
        var result = detector.Analyze(new RegistrationContext("test@notthrowaway.example"));
        Assert.DoesNotContain(result.Findings, f => f.Code == ReasonCode.DisposableEmailDomain);
    }

    [Fact]
    public void ExactExceptionDoesNotOverrideInvalidPhoneOrSiblingDomain()
    {
        var options = new ShieldOptions
        {
            Mode = ShieldMode.Enforce,
            AdditionalDisposableDomains = new[] { "throwaway.example" },
            AllowedDisposableDomains = new[] { "ok.throwaway.example" }
        };
        var detector = Detector(options);
        Assert.Equal(SpamDecision.Allow, detector.Analyze(new RegistrationContext("u@ok.throwaway.example")).Decision);
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext("u@bad.throwaway.example")).Decision);
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext("u@ok.throwaway.example", "000")).Decision);
    }

    [Fact]
    public void DisposablePolicyCanReviewInsteadOfReject()
    {
        var result = Detector(new ShieldOptions
        {
            Mode = ShieldMode.Enforce,
            RejectKnownDisposableDomains = false
        }).Analyze(new RegistrationContext("test@mailinator.com"));
        Assert.Equal(SpamDecision.Review, result.Decision);
    }

    [Fact]
    public void WatchFamilyIsOptInAndOnlyRecommendsReview()
    {
        var detector = Detector(new ShieldOptions
        {
            Mode = ShieldMode.Enforce,
            WatchDomainFamilies = new[] { "testfamily.example" }
        });
        var suspicious = detector.Analyze(new RegistrationContext("u@testfamily42.example"));
        Assert.Equal(SpamDecision.Review, suspicious.Decision);
        Assert.Contains(suspicious.Findings, f => f.Code == ReasonCode.RelatedWatchedDomain);
        Assert.Equal(SpamDecision.Allow, detector.Analyze(new RegistrationContext("u@legitimate42.example")).Decision);
    }

    [Fact]
    public void MonitorNeverEnforcesRejection()
    {
        var result = new SpamDetector().Analyze(new RegistrationContext("invalid"));
        Assert.Equal(SpamDecision.Reject, result.Recommendation);
        Assert.Equal(SpamDecision.Allow, result.Decision);
    }

    [Theory]
    [InlineData("+12025550100")]
    [InlineData("+1 (202) 555-0123")]
    [InlineData("+12025550199")]
    [InlineData("+1 202 555 0123 extension 5")]
    [InlineData("+1 202 555 0123 (mobile) ext 5")]
    [InlineData("+1 202 555 0123 ext 5 (home)")]
    [InlineData("+1 202 555 0123 (mobile)")]
    public void NonPersonalNanpNumbersAreRejected(string phone)
    {
        var result = Detector().Analyze(new RegistrationContext("u@example.org", phone));
        Assert.Equal(SpamDecision.Reject, result.Decision);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.NonPersonalNanpNumber);
    }

    [Theory]
    [InlineData("2022345678")]
    [InlineData("(202) 234-5678")]
    [InlineData("+1 202 234 5678")]
    [InlineData("12022345678")]
    [InlineData("+44 20 7946 0958")]
    public void ValidLookingPhoneFormatsAreNotRejected(string phone)
    {
        var result = Detector().Analyze(new RegistrationContext("u@example.org", phone, phone));
        Assert.Equal(SpamDecision.Allow, result.Decision);
    }

    [Theory]
    [InlineData("123")]
    [InlineData("202-234-ABCD")]
    [InlineData("202-234-ABCD (mobile)")]
    [InlineData("123 extension 5")]
    [InlineData("212-234-5678 extension 123456789")]
    [InlineData("212-234-5678 (arbitrary text)")]
    [InlineData("212-234-5678 (arbitrary text) ext 5")]
    [InlineData("212-234-5678 (home) (mobile)")]
    [InlineData("212-234-5678 ext 2 (home) ext 5")]
    [InlineData("123 (mobile) ext 5")]
    [InlineData("+1 202 234 567")]
    [InlineData("+0000000000")]
    [InlineData("+1 2021234567")]
    public void InvalidPhoneFormatsAreRejected(string phone)
    {
        var result = Detector().Analyze(new RegistrationContext("u@example.org", phone));
        Assert.Equal(SpamDecision.Reject, result.Decision);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.InvalidPhoneFormat);
    }

    [Theory]
    [InlineData("2222222222", ReasonCode.ImplausibleNumberPattern)]
    [InlineData("1111111", ReasonCode.ImplausibleNumberPattern)]
    [InlineData("333333333", ReasonCode.ImplausibleNumberPattern)]
    [InlineData("9112345678", ReasonCode.ImplausibleNumberPattern)]
    [InlineData("9825551234", ReasonCode.PossibleNanp555Exchange)]
    [InlineData("2025550100", ReasonCode.PossibleNanp555Exchange)]
    [InlineData("+12025558000", ReasonCode.Nanp555Exchange)]
    [InlineData("+12025551212", ReasonCode.Nanp555Exchange)]
    public void UncertainNationalOrUnusualPhoneFormatsRecommendReview(string phone, ReasonCode reason)
    {
        var result = Detector().Analyze(new RegistrationContext("u@example.org", phone));
        Assert.Equal(SpamDecision.Review, result.Decision);
        Assert.Contains(result.Findings, f => f.Code == reason && !f.HardReject);
        Assert.DoesNotContain(result.Findings, f => f.Code == ReasonCode.UncertainPhoneFormat);
    }

    [Theory]
    [InlineData("020 7946 0958")]
    [InlineData("0412 345 678")]
    [InlineData("030 123456")]
    [InlineData("090-1234-5678")]
    [InlineData("2021234567")]
    public void UnknownNationalNumberingRegionIsInformationalUnlessNanpIsConfigured(string phone)
    {
        var context = new RegistrationContext("u@example.org", phone);
        var result = Detector().Analyze(context);
        Assert.Equal(SpamDecision.Allow, result.Decision);
        Assert.Equal(0, result.RiskScore);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.UnrecognizedNationalFormat && f.Score == 0 && !f.HardReject);

        var knownRegion = Detector(new ShieldOptions { Mode = ShieldMode.Enforce, AssumeNanpForNationalPhone = true });
        var reviewed = knownRegion.Analyze(context);
        Assert.Equal(SpamDecision.Review, reviewed.Decision);
        Assert.Contains(reviewed.Findings, f => f.Code == ReasonCode.UnrecognizedNationalFormat && f.Score == 35);
    }

    [Theory]
    [InlineData("+12025558000", "020 7946 0958")]
    [InlineData("020 7946 0958", "+12025558000")]
    public void DistinctPhoneReasonsRetainSingleDefaultScoreContribution(string phone, string cell)
    {
        var result = Detector().Analyze(new RegistrationContext("u@example.org", phone, cell));
        Assert.Equal(SpamDecision.Review, result.Decision);
        Assert.Equal(35, result.RiskScore);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.Nanp555Exchange && f.Score == 35);
        Assert.Contains(result.Findings, f => f.Code == ReasonCode.UnrecognizedNationalFormat && f.Score == 0);
        Assert.Equal(17, (int)ReasonCode.UncertainPhoneFormat);
        Assert.Equal(18, (int)ReasonCode.Nanp555Exchange);
    }

    [Fact]
    public void TrustedNanpRegionDistinguishesConfirmedExchangeFromFictionalRange()
    {
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, AssumeNanpForNationalPhone = true });
        var review = detector.Analyze(new RegistrationContext("u@example.org", "2145557061"));
        Assert.Equal(SpamDecision.Review, review.Decision);
        Assert.Contains(review.Findings, f => f.Code == ReasonCode.Nanp555Exchange);
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext("u@example.org", "2145550100")).Decision);
    }

    [Theory]
    [InlineData("(+1) 202-234-5678")]
    [InlineData("(+44) 20 7946 0958")]
    [InlineData("+1\u00a0202\u202f234\u00a05678")]
    [InlineData("202\u2013234\u20135678")]
    [InlineData("212-234-5678 x12")]
    [InlineData("212-234-5678 ext. 12")]
    [InlineData("212-234-5678 extension 5")]
    [InlineData("212-234-5678, ext. 5")]
    [InlineData("(212) 234-5678 (mobile)")]
    [InlineData("212-234-5678 extension 5 (work)")]
    [InlineData("212-234-5678 (mobile) ext 5")]
    [InlineData("212-234-5678 (cell phone), ext. 12")]
    [InlineData("212/234/5678")]
    [InlineData("00442079460958")]
    public void RecognizablePhonePresentationIsNotRejected(string phone)
    {
        var result = Detector().Analyze(new RegistrationContext("u@example.org", phone));
        Assert.Equal(SpamDecision.Allow, result.Decision);
    }

    [Fact]
    public void ExplicitNationalNanpPolicyRejectsOnlyReservedFictionalRange()
    {
        var detector = Detector(new ShieldOptions { Mode = ShieldMode.Enforce, AssumeNanpForNationalPhone = true });
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext("u@example.org", "2025550100")).Decision);
        Assert.Equal(SpamDecision.Review, detector.Analyze(new RegistrationContext("u@example.org", "2025550200")).Decision);
    }

    [Fact]
    public void RequiredPhoneCanBeSuppliedInEitherField()
    {
        var detector = Detector(new ShieldOptions { Mode = ShieldMode.Enforce, RequirePhone = true });
        Assert.Equal(SpamDecision.Reject, detector.Analyze(new RegistrationContext("u@example.org")).Decision);
        Assert.Equal(SpamDecision.Allow, detector.Analyze(new RegistrationContext("u@example.org", cell: "2022345678")).Decision);
    }

    [Fact]
    public void BadCellCannotBeHiddenByValidPhone()
    {
        var result = Detector().Analyze(new RegistrationContext("u@example.org", "2022345678", "+12025550199"));
        Assert.Equal(SpamDecision.Reject, result.Decision);
    }

    [Fact]
    public void NewDomainAloneDoesNotBlock()
    {
        var result = Detector().Analyze(new RegistrationContext("u@example.org", domainCreatedAt: Now.AddDays(-1)));
        Assert.Equal(SpamDecision.Allow, result.Decision);
        Assert.Equal(20, result.RiskScore);
    }

    [Fact]
    public void DomainAgeBoundaryAndUnknownAgeAreNotFlagged()
    {
        var detector = Detector();
        foreach (DateTimeOffset? date in new DateTimeOffset?[] { null, Now.AddDays(-14), Now.AddDays(1) })
            Assert.DoesNotContain(detector.Analyze(new RegistrationContext("u@example.org", domainCreatedAt: date)).Findings,
                f => f.Code == ReasonCode.RecentlyRegisteredDomain);
    }

    [Fact]
    public void RateThresholdIsInclusiveAndReviewOnly()
    {
        var detector = Detector(new ShieldOptions { Mode = ShieldMode.Enforce, RegistrationsPerWindow = 3 });
        var context = new RegistrationContext("u@example.org", trustedClientIp: TestIp);
        Assert.Equal(SpamDecision.Allow, detector.Analyze(context).Decision);
        Assert.Equal(SpamDecision.Allow, detector.Analyze(context).Decision);
        Assert.Equal(SpamDecision.Review, detector.Analyze(context).Decision);
        for (int i = 0; i < 20; i++) Assert.Equal(SpamDecision.Review, detector.Analyze(context).Decision);
    }

    [Fact]
    public void PrivateWatchedIpPolicyRecommendsReviewNotBlock()
    {
        var detector = Detector(new ShieldOptions
        {
            Mode = ShieldMode.Enforce,
            WatchedIpAddresses = new[] { TestIp }
        });
        Assert.Equal(SpamDecision.Review,
            detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: TestIp.MapToIPv6())).Decision);
        Assert.Equal(SpamDecision.Allow,
            detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("192.0.2.21"))).Decision);
    }

    [Fact]
    public void ScopeAndAddressAreIsolated()
    {
        var detector = Detector(new ShieldOptions { Mode = ShieldMode.Enforce, RegistrationsPerWindow = 2 });
        var a = new RegistrationContext("u@example.org", trustedClientIp: TestIp, scope: "scope-a");
        var b = new RegistrationContext("u@example.org", trustedClientIp: TestIp, scope: "scope-b");
        Assert.Equal(SpamDecision.Allow, detector.Analyze(a).Decision);
        Assert.Equal(SpamDecision.Review, detector.Analyze(a).Decision);
        Assert.Equal(SpamDecision.Allow, detector.Analyze(b).Decision);
        Assert.Equal(SpamDecision.Allow, detector.Analyze(new RegistrationContext("u@example.org", trustedClientIp: IPAddress.Parse("192.0.2.21"), scope: "scope-a")).Decision);
    }

    [Fact]
    public void RecommendationsCapScoreAndDoNotLeakContactData()
    {
        var result = Detector().Analyze(new RegistrationContext("private@example.org", "invalid", "+12025550100"));
        Assert.Equal(100, result.RiskScore);
        Assert.DoesNotContain(result.Findings, f => f.ToString()!.Contains("private@example.org"));
    }

    [Fact]
    public void ConfigurationIsSnapshottedAtConstruction()
    {
        var options = new ShieldOptions { Mode = ShieldMode.Monitor };
        var detector = Detector(options);
        options.Mode = ShieldMode.Enforce;
        Assert.Equal(SpamDecision.Allow, detector.Analyze(new RegistrationContext("invalid")).Decision);
    }

    [Fact]
    public void InvalidConfigurationFailsAtStartup()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new SpamDetector(new ShieldOptions { ReviewThreshold = 0 }));
        Assert.Throws<ArgumentException>(() => new SpamDetector(new ShieldOptions { AdditionalDisposableDomains = new[] { "com" } }));
    }
}
