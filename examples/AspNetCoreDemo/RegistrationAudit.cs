using System.Collections.ObjectModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using SpamShield;
using SpamShield.Events;

namespace SpamShield.Dashboard;

// Observation only. A telemetry failure must never authorize a registration or email.
public enum AuditOutcome { Admitted, Rejected, ReviewHeld, SendDenied, RateLimited, OutOfScope }

public sealed record AuditEntry(DateTimeOffset Time, AuditOutcome Outcome, string Email,
    string Phone, string Cell, int? RiskScore, SpamDecision? Recommendation, string Reason)
{
    public Guid AttemptId { get; init; }
    public string? Mode { get; init; }
    public long PolicyVersion { get; init; }
    public string? DetectorDecision { get; init; }
    public string VerificationAdmission { get; init; } = "NotAttempted";
    public string? BudgetDimension { get; init; }
    public IReadOnlyList<RegistrationReportFinding> Findings { get; init; } = Array.Empty<RegistrationReportFinding>();
}

public sealed record AuditSnapshot(IReadOnlyDictionary<AuditOutcome, long> Counts,
    IReadOnlyList<AuditEntry> Recent, DateTimeOffset StartedAt, long Evicted)
{
    public IReadOnlyList<RegistrationReportHour> Hours { get; init; } = Array.Empty<RegistrationReportHour>();
}

// Process-local and bounded. Contact details are masked unless the host explicitly opts in.
// Never record codes, passwords, tokens, IP addresses, or provider responses.
public sealed class RegistrationAudit : IRegistrationReportExportReader, IRegistrationReportContactDisclosure
{
    private readonly object _gate = new();
    // Separate per-outcome retention prevents ordinary traffic or a rate-limit flood
    // from evicting recent rejection evidence. Rate-limit entries contain no contacts.
    private readonly Dictionary<AuditOutcome, Queue<AuditEntry>> _recent = Enum.GetValues<AuditOutcome>()
        .ToDictionary(outcome => outcome, _ => new Queue<AuditEntry>());
    private readonly BufferedRegistrationEventSink? _sink;
    private readonly string _scope;
    private long _captureFailures;
    private readonly Dictionary<AuditOutcome, long> _counts = Enum.GetValues<AuditOutcome>()
        .ToDictionary(outcome => outcome, _ => 0L);
    // Independent seven-day rolling hourly counts survive detail eviction.
    private readonly Dictionary<(DateTimeOffset Hour, RegistrationOutcome Outcome), long> _hours = new();
    private readonly Dictionary<DateTimeOffset, long> _velocityCapacityHours = new();
    private readonly int _capacity;
    private readonly bool _includeContactDetails;
    private readonly TimeSpan _retention;
    private readonly Func<DateTimeOffset> _clock;
    private readonly DateTimeOffset _startedAt;
    private DateTimeOffset _lastTime;
    private DateTimeOffset _lastHourPruned = DateTimeOffset.MinValue;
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
        if (!Enum.IsDefined(typeof(AuditOutcome), outcome)) throw new ArgumentOutOfRangeException(nameof(outcome));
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
            var hourKey = (RegistrationReportQuery.Hour(now), ReportOutcome(outcome));
            _hours.TryGetValue(hourKey, out long count);
            if (count < long.MaxValue) _hours[hourKey] = count + 1;
            if (detection?.Findings.Any(f => f.Code == ReasonCode.HistoryCapacityReached) == true)
            {
                _velocityCapacityHours.TryGetValue(hourKey.Item1, out long capacityCount);
                if (capacityCount < long.MaxValue) _velocityCapacityHours[hourKey.Item1] = capacityCount + 1;
            }
            Guid id = attemptId ?? Guid.NewGuid();
            if (_sink != null)
            {
                try
                {
                    // Never persist demo full contacts. Capture only the default non-contact event.
                    _sink.TryEnqueue(new RegistrationEvent(id, context?.Scope ?? _scope,
                        now, ReportOutcome(outcome), context, detection, verificationAdmission, budgetDimension));
                }
                catch (Exception) { Interlocked.Increment(ref _captureFailures); }
            }
            var queue = _recent[outcome];
            if (queue.Count == _capacity) Evict(queue);
            var findings = (detection?.Findings.Select(f => new RegistrationReportFinding(f.Code.ToString(), f.Score, f.HardReject))
                ?? Enumerable.Empty<RegistrationReportFinding>()).ToList();
            if (reasonCode != null && Enum.IsDefined(reasonCode.GetType(), reasonCode) &&
                findings.All(f => f.Code != reasonCode.ToString()))
                findings.Add(new RegistrationReportFinding(reasonCode.ToString()));
            var contacts = outcome is AuditOutcome.RateLimited or AuditOutcome.OutOfScope ? null : context;
            queue.Enqueue(new AuditEntry(now, outcome,
                _includeContactDetails ? FullContact(contacts?.Email, 320) : MaskEmail(contacts?.Email),
                _includeContactDetails ? FullContact(contacts?.Phone, 40) : MaskPhone(contacts?.Phone),
                _includeContactDetails ? FullContact(contacts?.Cell, 40) : MaskPhone(contacts?.Cell),
                detection?.RiskScore, detection?.Recommendation, reason)
            {
                AttemptId = id, Mode = detection?.Mode.ToString(), DetectorDecision = detection?.Decision.ToString(),
                PolicyVersion = detection?.PolicyVersion ?? 0,
                VerificationAdmission = verificationAdmission.ToString(),
                BudgetDimension = budgetDimension != null && budgetDimension.Length <= 64 &&
                    budgetDimension.All(c => c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') ? budgetDimension : null,
                Findings = findings.AsReadOnly()
            });
        }
    }

    public AuditSnapshot Snapshot()
    {
        lock (_gate)
        {
            Prune(Now());
            return new AuditSnapshot(new ReadOnlyDictionary<AuditOutcome, long>(
                new Dictionary<AuditOutcome, long>(_counts)), Array.AsReadOnly(_recent.Values.SelectMany(q => q.Reverse()).OrderByDescending(e => e.Time).ToArray()),
                _startedAt, _evicted)
            {
                Hours = Array.AsReadOnly(_hours.Select(kv => new RegistrationReportHour(kv.Key.Hour, kv.Key.Outcome, kv.Value)).ToArray())
            };
        }
    }

    // Operational counts only: no copy of retained contacts or individual registration records.
    internal RegistrationOperationsSnapshot ReadOperations()
    {
        lock (_gate)
        {
            var now = Now();
            Prune(now);
            var until = RegistrationReportQuery.Hour(now);
            long capacityCount = 0;
            foreach (var entry in _velocityCapacityHours)
                if (entry.Key >= until.AddHours(-24) && entry.Key <= until)
                    capacityCount = capacityCount > long.MaxValue - entry.Value ? long.MaxValue : capacityCount + entry.Value;
            return new RegistrationOperationsSnapshot(now, ReportingConnectionHealth.LocalMemory,
                activity: new RegistrationOperationsActivity(now,
                    _hours.Select(kv => new RegistrationReportHour(kv.Key.Hour, kv.Key.Outcome, kv.Value)), 100, capacityCount),
                localEvictedDetails: _evicted, localCaptureFailures: CaptureFailures);
        }
    }

    public Task<RegistrationReportPage> ReadAsync(RegistrationReportQuery query, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(QuerySnapshot(Snapshot(), query));
    }

    public RegistrationContactDisclosure ContactDisclosure => _includeContactDetails ? RegistrationContactDisclosure.Full : RegistrationContactDisclosure.Masked;
    public bool CanExportContacts => true;

    public async IAsyncEnumerable<RegistrationReportRow> ExportAsync(RegistrationReportQuery query, long? maximum = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        if (maximum <= 0) throw new ArgumentOutOfRangeException(nameof(maximum));
        cancellationToken.ThrowIfCancellationRequested();
        var snapshot = Snapshot(); // bounded by the configured local retention and capacity; no writes
        if (query.AllRetained)
            query = query.ResolveRetainedRange(snapshot.Hours.Where(h => h.Hour >= query.From && h.Hour < query.Until)
                .OrderBy(h => h.Hour).FirstOrDefault()?.Hour);
        long emitted = 0;
        foreach (var entry in MatchingDetails(snapshot, query))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (maximum.HasValue && emitted >= maximum.Value) yield break;
            yield return ToReportRow(entry);
            emitted++;
            // Avoid a synchronous long export loop; the HTTP writer supplies backpressure.
            if (emitted % 100 == 0) await Task.Yield();
        }
    }

    internal static RegistrationReportPage QuerySnapshot(AuditSnapshot snapshot, RegistrationReportQuery query)
    {
        if (query.AllRetained)
        {
            var first = snapshot.Hours.Where(h => h.Hour >= query.From && h.Hour < query.Until)
                .OrderBy(h => h.Hour).FirstOrDefault();
            query = query.ResolveRetainedRange(first?.Hour);
        }
        var inRange = snapshot.Recent.Where(e => e.Time >= query.From && e.Time < query.Until &&
            (query.Outcome == null || ReportOutcome(e.Outcome) == query.Outcome) && e.Outcome != AuditOutcome.RateLimited).ToArray();
        var reasons = inRange.SelectMany(e => e.Findings.Select(f => f.Code)).Distinct(StringComparer.Ordinal)
            .OrderBy(c => c, StringComparer.Ordinal).Take(128).ToArray();
        var matches = MatchingDetails(snapshot, query).ToArray();
        var rows = matches.Skip(query.Offset).Take(query.PageSize).Select(ToReportRow);
        var hours = snapshot.Hours.Where(h => h.Hour >= query.From && h.Hour < query.Until)
            .GroupBy(h => (Bucket: RegistrationReportQuery.BucketStart(h.Hour, query.EffectiveInterval), h.Outcome))
            .Select(g => new RegistrationReportHour(g.Key.Bucket, g.Key.Outcome,
                g.Aggregate(0L, (sum, h) => h.Attempts > long.MaxValue - sum ? long.MaxValue : sum + h.Attempts)));
        return new RegistrationReportPage(rows, hours,
            reasons, matches.Length > query.Offset + query.PageSize && query.Offset + query.PageSize <= RegistrationReportQuery.MaxOffset,
            "Local memory", snapshot.Evicted, canSearchContacts: true,
            matchingDetails: Math.Min(matches.Length, RegistrationReportQuery.MaxCount), effectiveFrom: query.From);
    }

    private static IEnumerable<AuditEntry> MatchingDetails(AuditSnapshot snapshot, RegistrationReportQuery query) =>
        snapshot.Recent.Where(e => e.Time >= query.From && e.Time < query.Until &&
            (query.Outcome == null || ReportOutcome(e.Outcome) == query.Outcome) && e.Outcome != AuditOutcome.RateLimited).Where(e =>
            (query.Reasons.Count == 0 || e.Findings.Any(f => query.Reasons.Contains(f.Code, StringComparer.Ordinal))) &&
            (!query.MinimumRisk.HasValue || e.RiskScore >= query.MinimumRisk) &&
            (!query.MaximumRisk.HasValue || e.RiskScore <= query.MaximumRisk) &&
            (query.EmailDomain == null || e.Email.EndsWith("@" + query.EmailDomain, StringComparison.OrdinalIgnoreCase)) &&
            (query.PhoneLastFour == null || EndsWithPhone(e.Phone, query.PhoneLastFour) || EndsWithPhone(e.Cell, query.PhoneLastFour)))
            .OrderByDescending(e => e.Time).ThenBy(e => e.AttemptId);

    private static RegistrationReportRow ToReportRow(AuditEntry e) => new(e.AttemptId, e.Time, ReportOutcome(e.Outcome),
        e.Email, e.Phone, e.Cell, e.RiskScore, e.Recommendation?.ToString(), e.DetectorDecision, e.Mode,
        e.VerificationAdmission, "Unknown", e.BudgetDimension, e.PolicyVersion, e.Findings);

    private static bool EndsWithPhone(string value, string suffix)
    {
        string digits = new(value.Where(c => c >= '0' && c <= '9').ToArray());
        return digits.EndsWith(suffix, StringComparison.Ordinal);
    }

    internal static RegistrationOutcome ReportOutcome(AuditOutcome value) => value switch
    {
        AuditOutcome.Admitted => RegistrationOutcome.Allowed,
        AuditOutcome.Rejected => RegistrationOutcome.Blocked,
        AuditOutcome.ReviewHeld => RegistrationOutcome.Held,
        AuditOutcome.SendDenied => RegistrationOutcome.SendDenied,
        AuditOutcome.RateLimited => RegistrationOutcome.RateLimited,
        _ => RegistrationOutcome.OutsideScope
    };

    private DateTimeOffset Now()
    {
        var now = _clock();
        if (now > _lastTime) _lastTime = now;
        return _lastTime;
    }

    private void Prune(DateTimeOffset now)
    {
        // Prune old hourly keys only on an hour change, not on every registration in a flood.
        var oldest = RegistrationReportQuery.Hour(now).AddDays(-7);
        if (_lastHourPruned < oldest)
        {
            foreach (var key in _hours.Keys.Where(k => k.Hour < oldest).ToArray()) _hours.Remove(key);
            foreach (var key in _velocityCapacityHours.Keys.Where(k => k < oldest).ToArray()) _velocityCapacityHours.Remove(key);
            _lastHourPruned = oldest;
        }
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
            domain.Any(c => !((c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') || c == '.' || c == '-')))
            return "(masked)";
        return "•••@" + domain;
    }

    private static string MaskPhone(string? phone)
    {
        if (string.IsNullOrWhiteSpace(phone)) return "—";
        if (phone.Length > 40) return "(masked)";
        string digits = new(phone.Where(c => c >= '0' && c <= '9').ToArray());
        return digits.Length >= 7 ? "•••• " + digits[^4..] : "(masked)";
    }
}
