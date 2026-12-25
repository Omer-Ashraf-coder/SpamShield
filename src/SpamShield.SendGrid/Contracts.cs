using System.Collections.ObjectModel;
using SpamShield.Verification;

namespace SpamShield.SendGrid;

public sealed class SendGridFeedbackOptions
{
    /// <summary>Optional bounded, thread-safe internal diagnostic callback. Receives no request data.</summary>
    public Action<StorageDiagnostic>? OnStorageFailure { get; set; }
    public int MaximumBodyBytes { get; set; } = 1_048_576;
    public int MaximumEvents { get; set; } = 5_000;
    /// <summary>Bounded signature age covering the provider retry window plus five minutes of margin.</summary>
    public TimeSpan MaximumSignatureAge { get; set; } = TimeSpan.FromHours(24) + TimeSpan.FromMinutes(5);
    public TimeSpan MaximumFutureSkew { get; set; } = TimeSpan.FromMinutes(2);
}

public enum SendGridFeedbackDecision
{
    Accepted,
    Unauthorized,
    TimestampOutsideWindow,
    PayloadTooLarge,
    TooManyEvents,
    InvalidPayload,
    FeedbackUnavailable
}

/// <summary>Internal aggregate telemetry only; no recipient, event payload or permit is returned.</summary>
public sealed class SendGridFeedbackResult
{
    internal SendGridFeedbackResult(SendGridFeedbackDecision decision, int events = 0,
        int recorded = 0, int duplicates = 0, int ignored = 0, int unmatched = 0, int unavailable = 0)
    {
        Decision = decision;
        Events = events;
        Recorded = recorded;
        Duplicates = duplicates;
        Ignored = ignored;
        Unmatched = unmatched;
        Unavailable = unavailable;
    }

    public SendGridFeedbackDecision Decision { get; }
    public int Events { get; }
    public int Recorded { get; }
    public int Duplicates { get; }
    public int Ignored { get; }
    public int Unmatched { get; }
    public int Unavailable { get; }
}

/// <summary>Only the host may attach this opaque argument to the actual verification message.</summary>
public static class SendGridVerificationMetadata
{
    public const string PermitArgument = "spamshield_permit";

    public static IReadOnlyDictionary<string, string> Create(VerificationAdmission permit)
    {
        if (permit == null) throw new ArgumentNullException(nameof(permit));
        if (!permit.CanSend || permit.PermitId is not Guid id || id == Guid.Empty)
            throw new ArgumentException("An issued send permit is required.", nameof(permit));
        return new ReadOnlyDictionary<string, string>(new Dictionary<string, string>
        {
            [PermitArgument] = id.ToString("D")
        });
    }
}

/// <summary>
/// Resolve the original scope from a trusted provider-specific dispatch record, never from
/// request metadata. Return null for an unknown dispatch; throw TimeoutException or IOException
/// for temporary storage failure. The host must bind the permit to the correct provider account.
/// </summary>
public delegate string? VerificationDispatchScopeResolver(Guid permitId);
