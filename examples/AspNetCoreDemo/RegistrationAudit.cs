using System.Collections.ObjectModel;
using System.Globalization;
using SpamShield;
using SpamShield.Events;

namespace SpamShield.Dashboard;

// Observation only. A telemetry failure must never authorize a registration or email.
public enum AuditOutcome { Admitted, Rejected, ReviewHeld, SendDenied, RateLimited, OutOfScope }

public sealed record AuditEntry(DateTimeOffset Time, AuditOutcome Outcome, string Email,
    string Phone, string Cell, int? RiskScore, SpamDecision? Recommendation, string Reason);

public sealed record AuditSnapshot(IReadOnlyDictionary<AuditOutcome, long> Counts,
    IReadOnlyList<AuditEntry> Recent, DateTimeOffset StartedAt, long Evicted);

// Process-local and bounded. Contact details are masked unless the host explicitly opts in.
// Never record codes, passwords, tokens, IP addresses, or provider responses.
public sealed class RegistrationAudit
{
    private readonly object _gate = new();
    // Separate per-outcome retention prevents ordinary traffic or a rate-limit flood
    // from evicting recent rejection evidence. Rate-limit attempts are count-only.
    private readonly Dictionary<AuditOutcome, Queue<AuditEntry>> _recent = Enum.GetValues<AuditOutcome>()
        .ToDictionary(outcome => outcome, _ => new Queue<AuditEntry>());
    private readonly BufferedRegistrationEventSink? _sink;
    private readonly string _scope;
    private long _captureFailures;
    private readonly Dictionary<AuditOutcome, long> _counts = Enum.GetValues<AuditOutcome>()
        .ToDictionary(outcome => outcome, _ => 0L);
    private readonly int _capacity;
    private readonly bool _includeContactDetails;
    private readonly TimeSpan _retention;
    private readonly Func<DateTimeOffset> _clock;
    private readonly DateTimeOffset _startedAt;
    private DateTimeOffset _lastTime;
    private long _evicted;

    public RegistrationAudit(int capacity = 500, TimeSpan? retention = null,
        Func<DateTimeOffset>? clock = null, bool includeContactDetails = false,
        BufferedRegistrationEventSink? eventSink = null, string scope = "default")
    {
        if (capacity < 1 || capacity > 10_000) throw new ArgumentOutOfRangeException(nameof(capacity));
        _retention = retention ?? TimeSpan.FromHours(24);
        if (_retention <= TimeSpan.Zero || _retention > TimeSpan.FromDays(7))
            throw new ArgumentOutOfRangeException(nameof(retention));
        RegistrationEvent.ValidateScope(scope);
        _scope = scope;
        _sink = eventSink;
        _capacity = capacity;
        _includeContactDetails = includeContactDetails;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _startedAt = _lastTime = _clock();
    }

    public long CaptureFailures => Interlocked.Read(ref _captureFailures);

    // The host must pass the actual outcome, not just the detector recommendation.
    // Only fixed enum-derived reason labels should be passed; arbitrary provider text is not accepted.
    public void Record(AuditOutcome outcome, RegistrationContext? context = null,
        DetectionResult? detection = null, Enum? reasonCode = null, Guid? attemptId = null,
        VerificationAdmissionOutcome verificationAdmission = VerificationAdmissionOutcome.NotAttempted, string? budgetDimension = null)
    {
        if (!Enum.IsDefined(outcome)) throw new ArgumentOutOfRangeException(nameof(outcome));
        string reason = string.Join(", ", detection?.Findings.Select(f => f.Code.ToString()).Distinct()
            ?? Enumerable.Empty<string>());
        if (reasonCode is not null && Enum.IsDefined(reasonCode.GetType(), reasonCode))
            reason = string.IsNullOrEmpty(reason) ? reasonCode.ToString() : reason + ", " + reasonCode;
        if (string.IsNullOrEmpty(reason)) reason = outcome.ToString();

        lock (_gate)
        {
            var now = Now();
            Prune(now);
            if (_counts[outcome] < long.MaxValue) _counts[outcome]++;
            if (_sink != null)
            {
                try
                {
                    // Never persist demo full contacts. Capture only the default non-contact event.
                    var reportingOutcome = outcome switch
                    {
                        AuditOutcome.Admitted => RegistrationOutcome.Allowed,
                        AuditOutcome.Rejected => RegistrationOutcome.Blocked,
                        AuditOutcome.ReviewHeld => RegistrationOutcome.Held,
                        AuditOutcome.SendDenied => RegistrationOutcome.SendDenied,
                        AuditOutcome.RateLimited => RegistrationOutcome.RateLimited,
                        _ => RegistrationOutcome.OutsideScope
                    };
                    _sink.TryEnqueue(new RegistrationEvent(attemptId ?? Guid.NewGuid(), context?.Scope ?? _scope,
                        now, reportingOutcome, context, detection, verificationAdmission, budgetDimension));
                }
                catch (Exception) { Interlocked.Increment(ref _captureFailures); }
            }
            if (outcome == AuditOutcome.RateLimited) return;
            var queue = _recent[outcome];
            if (queue.Count == _capacity) Evict(queue);
            queue.Enqueue(new AuditEntry(now, outcome,
                _includeContactDetails ? FullContact(context?.Email, 320) : MaskEmail(context?.Email),
                _includeContactDetails ? FullContact(context?.Phone, 40) : MaskPhone(context?.Phone),
                _includeContactDetails ? FullContact(context?.Cell, 40) : MaskPhone(context?.Cell),
                detection?.RiskScore,
                detection?.Recommendation, reason));
        }
    }

    public AuditSnapshot Snapshot()
    {
        lock (_gate)
        {
            Prune(Now());
            return new AuditSnapshot(new ReadOnlyDictionary<AuditOutcome, long>(
                new Dictionary<AuditOutcome, long>(_counts)), Array.AsReadOnly(_recent.Values.SelectMany(q => q.Reverse()).OrderByDescending(e => e.Time).ToArray()),
                _startedAt, _evicted);
        }
    }

    private DateTimeOffset Now()
    {
        var now = _clock();
        if (now > _lastTime) _lastTime = now;
        return _lastTime;
    }

    private void Prune(DateTimeOffset now)
    {
        foreach (var queue in _recent.Values)
            while (queue.TryPeek(out var entry) && now - entry.Time >= _retention) Evict(queue);
    }

    private void Evict(Queue<AuditEntry> queue)
    {
        queue.Dequeue();
        if (_evicted < long.MaxValue) _evicted++;
    }

    private static string FullContact(string? value, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(value)) return "—";
        // Never keep overlong payloads. Neutralize control/bidi formatting characters;
        // the HTML renderer must still encode all submitted text.
        if (value.Length > maxLength) return "(too long)";
        return new string(value.Select(c => char.IsControl(c) ||
            char.GetUnicodeCategory(c) == UnicodeCategory.Format ? '�' : c).ToArray());
    }

    private static string MaskEmail(string? email)
    {
        if (string.IsNullOrWhiteSpace(email)) return "—";
        if (email.Length > 320) return "(masked)";
        int at = email.LastIndexOf('@');
        if (at <= 0 || at != email.IndexOf('@') || at == email.Length - 1) return "(masked)";
        string domain = email[(at + 1)..].ToLowerInvariant();
        if (domain.Length > 253 || !domain.Contains('.') ||
            domain.Any(c => !(char.IsAsciiLetterOrDigit(c) || c == '.' || c == '-')))
            return "(masked)";
        return "•••@" + domain;
    }

    private static string MaskPhone(string? phone)
    {
        if (string.IsNullOrWhiteSpace(phone)) return "—";
        if (phone.Length > 40) return "(masked)";
        string digits = new(phone.Where(char.IsAsciiDigit).ToArray());
        return digits.Length >= 7 ? "•••• " + digits[^4..] : "(masked)";
    }
}
