using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace SpamShield.Events;

// These are host outcomes, not detector recommendations. A Monitor rejection can be Allowed.
public enum RegistrationOutcome { Allowed, Blocked, Held, SendDenied, RateLimited, OutsideScope }
public enum VerificationAdmissionOutcome { NotAttempted, Admitted, Refused, Throttled }
public enum RegistrationCompletion { Unknown, Pending, Completed }

/// <summary>Immutable, versioned reporting record. Construct only from trusted host state.</summary>
public sealed class RegistrationEvent
{
    public const int SchemaVersion = 1;

    public RegistrationEvent(Guid attemptId, string scope, DateTimeOffset time, RegistrationOutcome outcome,
        RegistrationContext? context = null, DetectionResult? detection = null,
        VerificationAdmissionOutcome verificationAdmission = VerificationAdmissionOutcome.NotAttempted,
        string? budgetDimension = null, RegistrationCompletion completion = RegistrationCompletion.Unknown,
        bool includeMaskedContacts = false, long policyVersion = 0, int representedAttempts = 1)
    {
        if (attemptId == Guid.Empty) throw new ArgumentException("A stable attempt ID is required.", nameof(attemptId));
        ValidateScope(scope);
        if (context != null && !string.Equals(scope, context.Scope, StringComparison.Ordinal))
            throw new ArgumentException("Context scope mismatch.", nameof(context));
        if (!Enum.IsDefined(typeof(RegistrationOutcome), outcome) ||
            !Enum.IsDefined(typeof(VerificationAdmissionOutcome), verificationAdmission) ||
            !Enum.IsDefined(typeof(RegistrationCompletion), completion))
            throw new ArgumentOutOfRangeException(nameof(outcome));
        if (budgetDimension != null && (budgetDimension.Length < 1 || budgetDimension.Length > 64 ||
            budgetDimension.Any(c => !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z'))))
            throw new ArgumentException("Only a trusted categorical budget dimension is supported.", nameof(budgetDimension));

        if (policyVersion < 0) throw new ArgumentOutOfRangeException(nameof(policyVersion));
        if (representedAttempts < 1 || representedAttempts > 1_000_000 ||
            (representedAttempts != 1 && (outcome != RegistrationOutcome.RateLimited || context != null || detection != null ||
                verificationAdmission != VerificationAdmissionOutcome.NotAttempted || completion != RegistrationCompletion.Unknown || budgetDimension != null)))
            throw new ArgumentOutOfRangeException(nameof(representedAttempts));
        if (detection != null && detection.PolicyVersion != 0 &&
            policyVersion != 0 && policyVersion != detection.PolicyVersion)
            throw new ArgumentException("Policy version does not match the detector result.", nameof(policyVersion));
        PolicyVersion = detection != null && detection.PolicyVersion != 0 ? detection.PolicyVersion : policyVersion;
        RepresentedAttempts = representedAttempts;
        AttemptId = attemptId;
        Scope = scope;
        Time = time.ToUniversalTime();
        Outcome = outcome;
        Mode = detection?.Mode;
        Recommendation = detection?.Recommendation;
        DetectorDecision = detection?.Decision;
        RiskScore = detection?.RiskScore;
        Findings = Array.AsReadOnly(detection?.Findings.ToArray() ?? Array.Empty<Finding>());
        VerificationAdmission = verificationAdmission;
        BudgetDimension = budgetDimension;
        Completion = completion;
        // No raw IP, email, phone, tokens or secrets. Masked contacts are still personal data.
        if (includeMaskedContacts && context != null && outcome != RegistrationOutcome.RateLimited && outcome != RegistrationOutcome.OutsideScope)
        {
            MaskedEmail = MaskEmail(context.Email);
            MaskedPhone = MaskPhone(context.Phone);
            MaskedCell = MaskPhone(context.Cell);
        }
    }

    public long PolicyVersion { get; }
    public int RepresentedAttempts { get; }
    public Guid AttemptId { get; }
    public string Scope { get; }
    public DateTimeOffset Time { get; }
    public DateTimeOffset Hour => new DateTimeOffset(Time.Year, Time.Month, Time.Day, Time.Hour, 0, 0, TimeSpan.Zero);
    public RegistrationOutcome Outcome { get; }
    public ShieldMode? Mode { get; }
    public SpamDecision? Recommendation { get; }
    public SpamDecision? DetectorDecision { get; }
    public int? RiskScore { get; }
    public IReadOnlyList<Finding> Findings { get; }
    public VerificationAdmissionOutcome VerificationAdmission { get; }
    public string? BudgetDimension { get; }
    public RegistrationCompletion Completion { get; }
    public string? MaskedEmail { get; }
    public string? MaskedPhone { get; }
    public string? MaskedCell { get; }
    // A rate-limit flood belongs in hourly totals, not the contact-detail feed.
    public bool HasDetail => Outcome != RegistrationOutcome.RateLimited;

    public static void ValidateScope(string scope)
    {
        if (string.IsNullOrWhiteSpace(scope) || scope.Length > 128 || scope.Any(char.IsControl) || scope != scope.Trim())
            throw new ArgumentException("A trusted, stable scope is required.", nameof(scope));
    }

    private static string? MaskEmail(string? value)
    {
        if (value == null || value.Length > 320) return null;
        var normalized = EmailAddresses.Normalize(value);
        if (normalized == null) return null;
        return "***@" + normalized.Substring(normalized.LastIndexOf('@') + 1);
    }

    private static string? MaskPhone(string? value)
    {
        if (value == null || value.Length > 40) return null;
        string digits = new string(value.Where(c => c >= '0' && c <= '9').ToArray());
        return digits.Length >= 7 ? "***" + digits.Substring(digits.Length - 4) : null;
    }
}

/// <summary>Reporting only. A failed sink must not change enforcement. Duplicate scope/attempt IDs are idempotent.</summary>
public interface IRegistrationEventSink
{
    Task RecordAsync(RegistrationEvent entry, CancellationToken cancellationToken = default);
}

/// <summary>Optional atomic batch writer. Duplicate IDs remain idempotent.
/// A fault may mean the commit outcome is unknown; callers must not assume partial success.</summary>
public interface IRegistrationEventBatchSink : IRegistrationEventSink
{
    Task RecordBatchAsync(IReadOnlyList<RegistrationEvent> entries, CancellationToken cancellationToken = default);
}
