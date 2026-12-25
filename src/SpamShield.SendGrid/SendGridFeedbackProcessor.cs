using System.Text.Json;
using SpamShield.Verification;

namespace SpamShield.SendGrid;

/// <summary>Authenticates raw SendGrid webhook requests before any delivery feedback is recorded.</summary>
public sealed class SendGridFeedbackProcessor
{
    private readonly VerificationGuard _guard;
    private readonly VerificationDispatchScopeResolver _resolveScope;
    private readonly SendGridSignatureVerifier _verifier;
    private readonly Func<DateTimeOffset> _clock;
    private readonly int _maximumBodyBytes;
    private readonly int _maximumEvents;
    private readonly TimeSpan _maximumAge;
    private readonly Action<StorageDiagnostic>? _diagnostics;
    private readonly TimeSpan _maximumFutureSkew;

    public SendGridFeedbackProcessor(VerificationGuard guard, IEnumerable<string> signingPublicKeys,
        VerificationDispatchScopeResolver resolveScope, SendGridFeedbackOptions? options = null,
        Func<DateTimeOffset>? clock = null)
    {
        _guard = guard ?? throw new ArgumentNullException(nameof(guard));
        _resolveScope = resolveScope ?? throw new ArgumentNullException(nameof(resolveScope));
        _verifier = new SendGridSignatureVerifier(signingPublicKeys);
        options ??= new SendGridFeedbackOptions();
        _diagnostics = options.OnStorageFailure;
        if (options.MaximumBodyBytes is < 1 or > 4_194_304)
            throw new ArgumentOutOfRangeException(nameof(options.MaximumBodyBytes));
        if (options.MaximumEvents is < 1 or > 5_000)
            throw new ArgumentOutOfRangeException(nameof(options.MaximumEvents));
        if (options.MaximumSignatureAge < TimeSpan.FromSeconds(1) ||
            options.MaximumSignatureAge > TimeSpan.FromHours(24) + TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(options.MaximumSignatureAge));
        if (options.MaximumFutureSkew < TimeSpan.Zero || options.MaximumFutureSkew > TimeSpan.FromMinutes(10))
            throw new ArgumentOutOfRangeException(nameof(options.MaximumFutureSkew));
        // A valid signature is insufficient if the original permit expires before an
        // immediate bounce can be retried. Late first bounces still require extra retention.
        if (_guard.PermitFeedbackLifetime <= options.MaximumSignatureAge + options.MaximumFutureSkew)
            throw new ArgumentException("Guard permit retention must exceed the signature age plus future skew.", nameof(guard));
        _maximumBodyBytes = options.MaximumBodyBytes;
        _maximumEvents = options.MaximumEvents;
        _maximumAge = options.MaximumSignatureAge;
        _maximumFutureSkew = options.MaximumFutureSkew;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>
    /// Host must supply exactly one timestamp and signature header, enforce body-size limits before
    /// reading, and avoid transformations (including JSON reserialization). No network I/O is performed
    /// by this adapter; host-owned dispatch resolution and storage may perform I/O.
    /// </summary>
    public SendGridFeedbackResult Process(ReadOnlyMemory<byte> rawBody, string? timestamp, string? signature)
    {
        if (rawBody.Length > _maximumBodyBytes)
            return new SendGridFeedbackResult(SendGridFeedbackDecision.PayloadTooLarge);

        // Use the same owned bytes for authentication and parsing.
        byte[] body = rawBody.ToArray();
        var decision = _verifier.Verify(body, timestamp, signature, _clock(), _maximumAge, _maximumFutureSkew);
        if (decision != SendGridFeedbackDecision.Accepted)
            return new SendGridFeedbackResult(decision);

        // Validate the complete bounded batch before applying any side effects.
        var candidates = new List<(Guid Permit, string Recipient)>();
        int count;
        try
        {
            using var document = JsonDocument.Parse(body, new JsonDocumentOptions { MaxDepth = 16 });
            if (document.RootElement.ValueKind != JsonValueKind.Array)
                return new SendGridFeedbackResult(SendGridFeedbackDecision.InvalidPayload);
            count = document.RootElement.GetArrayLength();
            if (count > _maximumEvents)
                return new SendGridFeedbackResult(SendGridFeedbackDecision.TooManyEvents);
            foreach (var item in document.RootElement.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                    return new SendGridFeedbackResult(SendGridFeedbackDecision.InvalidPayload);
                var fields = new HashSet<string>(StringComparer.Ordinal);
                foreach (var property in item.EnumerateObject())
                    if (!fields.Add(property.Name))
                        return new SendGridFeedbackResult(SendGridFeedbackDecision.InvalidPayload);

                // A block, transient failure, ambiguous 550, spam report, or delivery is not proof
                // of a nonexistent mailbox. Only a hard bounce with enhanced status 5.1.1 qualifies.
                if (ReadString(item, "event") != "bounce" || ReadString(item, "type") != "bounce" ||
                    ReadString(item, "status") != "5.1.1")
                    continue;
                var metadata = ReadString(item, SendGridVerificationMetadata.PermitArgument);
                if (metadata == null || metadata.Length != 36 || !Guid.TryParseExact(metadata, "D", out Guid permit) ||
                    permit == Guid.Empty)
                    continue;
                var email = ReadString(item, "email");
                if (email == null || EmailAddresses.Normalize(email) == null)
                    continue;
                candidates.Add((permit, email));
            }
        }
        catch (JsonException) { return new SendGridFeedbackResult(SendGridFeedbackDecision.InvalidPayload); }
        catch (InvalidOperationException) { return new SendGridFeedbackResult(SendGridFeedbackDecision.InvalidPayload); }
        catch (ArgumentException) { return new SendGridFeedbackResult(SendGridFeedbackDecision.InvalidPayload); }

        int recorded = 0, duplicates = 0, ignored = count - candidates.Count, unmatched = 0, unavailable = 0;
        foreach (var candidate in candidates)
        {
            try
            {
                string? scope = _resolveScope(candidate.Permit);
                if (scope == null)
                {
                    unmatched++;
                    continue;
                }

                var feedback = _guard.RecordDelivery(candidate.Permit, candidate.Recipient, scope,
                    VerificationDeliveryOutcome.PermanentRecipientNotFound);
                switch (feedback)
                {
                    case VerificationFeedbackStatus.Recorded: recorded++; break;
                    case VerificationFeedbackStatus.Duplicate: duplicates++; break;
                    case VerificationFeedbackStatus.StoreUnavailable: unavailable++; break;
                    case VerificationFeedbackStatus.UnknownPermit:
                    case VerificationFeedbackStatus.MismatchedRecipient: unmatched++; break;
                    default: ignored++; break;
                }
            }
            catch (Exception ex) when (StorageFailures.IsKnown(ex))
            {
                StorageFailures.Report(_diagnostics, StorageOperation.SendGridDispatchLookup, ex);
                unavailable++;
            }
        }

        // Successful feedback is idempotent per permit, allowing retries after partial store failures.
        return new SendGridFeedbackResult(unavailable == 0 ? SendGridFeedbackDecision.Accepted :
            SendGridFeedbackDecision.FeedbackUnavailable, count, recorded, duplicates, ignored, unmatched, unavailable);
    }

    private static string? ReadString(JsonElement item, string key) =>
        item.TryGetProperty(key, out var property) && property.ValueKind == JsonValueKind.String
            ? property.GetString() : null;
}
