using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Linq;
using SpamShield.Events;

namespace SpamShield.Policies;

public enum RuleAction { Score, Review, Block, LogOnly, Disabled }

public sealed class RuleOverride
{
    public RuleOverride(ReasonCode reason, RuleAction action, int score)
    {
        if (!DetectorPolicy.CanEdit(reason) || !Enum.IsDefined(typeof(RuleAction), action) ||
            (action == RuleAction.Block && !DetectorPolicy.CanBlock(reason)) ||
            score < 0 || score > 100 || ((action == RuleAction.LogOnly || action == RuleAction.Disabled) && score != 0))
            throw new ArgumentException("Invalid or protected detector rule.");
        Reason = reason; Action = action; Score = score;
    }
    public ReasonCode Reason { get; }
    public RuleAction Action { get; }
    public int Score { get; }
}

/// <summary>Immutable overrides of the host's existing options. Can override protection mode only when the host opts in. Never changes guard configuration.</summary>
public sealed class DetectorPolicy
{
    private static readonly ReasonCode[] Editable =
    {
        ReasonCode.UnusualEmailSyntax, ReasonCode.DisposableEmailDomain, ReasonCode.RelatedWatchedDomain,
        ReasonCode.RecentlyRegisteredDomain, ReasonCode.RegistrationVelocity, ReasonCode.WatchedIpAddress,
        ReasonCode.DomainExplicitlyRejectsMail, ReasonCode.DomainNotFound, ReasonCode.DomainHasNoMailRoute,
        ReasonCode.Nanp555Exchange, ReasonCode.PossibleNanp555Exchange, ReasonCode.UnrecognizedNationalFormat,
        ReasonCode.ImplausibleNumberPattern
    };

    public static IReadOnlyList<ReasonCode> EditableReasons { get; } = Array.AsReadOnly(Editable);
    public static bool CanEdit(ReasonCode code) => Editable.Contains(code);
    // Only confirmed numbering-region evidence and known disposable domains may be promoted to a block.
    // All weak, ambiguous or infrastructure signals remain incapable of hard rejection.
    public static bool CanBlock(ReasonCode code) =>
        code == ReasonCode.DisposableEmailDomain || code == ReasonCode.Nanp555Exchange;

    public static DetectorPolicy Default { get; } = new DetectorPolicy();
    public DetectorPolicy(int? reviewThreshold = null, IEnumerable<RuleOverride>? overrides = null)
        : this(null, reviewThreshold, overrides) { }

    public DetectorPolicy(ShieldMode? modeOverride, int? reviewThreshold, IEnumerable<RuleOverride>? overrides)
    {
        if (modeOverride.HasValue && !Enum.IsDefined(typeof(ShieldMode), modeOverride.Value))
            throw new ArgumentOutOfRangeException(nameof(modeOverride));
        ModeOverride = modeOverride;
        if (reviewThreshold < 1 || reviewThreshold > 100) throw new ArgumentOutOfRangeException(nameof(reviewThreshold));
        ReviewThreshold = reviewThreshold;
        var rules = new Dictionary<ReasonCode, RuleOverride>();
        foreach (var rule in (overrides ?? Array.Empty<RuleOverride>()).Take(Editable.Length + 1))
        {
            if (rule == null || !rules.TryAdd(rule.Reason, rule))
                throw new ArgumentException("Duplicate or invalid rule override.");
        }
        Overrides = new ReadOnlyDictionary<ReasonCode, RuleOverride>(rules);
    }
    public ShieldMode? ModeOverride { get; }
    public int? ReviewThreshold { get; }
    public IReadOnlyDictionary<ReasonCode, RuleOverride> Overrides { get; }

    // Canonical, bounded, versioned storage and preview payload. No user-supplied text or contact data.
    public string Encode() => (ModeOverride.HasValue ? "2;" + ModeOverride.Value + ";" : "1;") +
        (ReviewThreshold?.ToString(CultureInfo.InvariantCulture) ?? "-") +
        string.Concat(Overrides.Values.OrderBy(r => r.Reason).Select(r =>
            ";" + r.Reason + ":" + r.Action + ":" + r.Score.ToString(CultureInfo.InvariantCulture)));

    public static DetectorPolicy Decode(string value)
    {
        if (string.IsNullOrEmpty(value) || value.Length > 2048) throw new ArgumentException("Invalid policy payload.");
        var pieces = value.Split(';');
        bool hasMode = pieces[0] == "2";
        int offset = hasMode ? 2 : 1;
        if (pieces.Length < offset + 1 || pieces.Length > Editable.Length + offset + 1 ||
            (!hasMode && pieces[0] != "1"))
            throw new ArgumentException("Unsupported policy payload.");
        ShieldMode? mode = null;
        if (hasMode)
        {
            if (pieces[1] == "Monitor") mode = ShieldMode.Monitor;
            else if (pieces[1] == "Enforce") mode = ShieldMode.Enforce;
            else throw new ArgumentException("Invalid protection mode.");
        }
        int ParseInt(string raw) => int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            ? number : throw new ArgumentException("Invalid policy number.");
        int? threshold = pieces[offset] == "-" ? (int?)null : ParseInt(pieces[offset]);
        var rules = new List<RuleOverride>();
        foreach (string entry in pieces.Skip(offset + 1))
        {
            var fields = entry.Split(':');
            if (fields.Length != 3 || !Enum.TryParse<ReasonCode>(fields[0], false, out var reason) ||
                reason.ToString() != fields[0] || !Enum.TryParse<RuleAction>(fields[1], false, out var action) ||
                action.ToString() != fields[1]) throw new ArgumentException("Invalid policy rule.");
            rules.Add(new RuleOverride(reason, action, ParseInt(fields[2])));
        }
        var policy = new DetectorPolicy(mode, threshold, rules);
        if (!string.Equals(policy.Encode(), value, StringComparison.Ordinal)) throw new ArgumentException("Noncanonical policy payload.");
        return policy;
    }
}

/// <summary>A durable immutable revision. Version zero refers to host defaults, not a persisted database row.</summary>
public sealed class DetectorPolicyRevision
{
    public const long MaxVersion = 10_000;
    public static DetectorPolicyRevision BuiltIn(string scope) =>
        new DetectorPolicyRevision(scope, 0, DetectorPolicy.Default, "system", DateTimeOffset.UnixEpoch);

    public DetectorPolicyRevision(string scope, long version, DetectorPolicy policy, string actor,
        DateTimeOffset createdUtc, long? restoredFrom = null)
    {
        RegistrationEvent.ValidateScope(scope);
        if (version < 0 || version > MaxVersion || restoredFrom < 0 || restoredFrom >= version ||
            (version == 0 && (policy?.Encode() != DetectorPolicy.Default.Encode() || restoredFrom.HasValue)))
            throw new ArgumentException("Invalid policy revision.");
        ValidateActor(actor);
        Scope = scope; Version = version; Policy = policy ?? throw new ArgumentNullException(nameof(policy));
        Actor = actor; CreatedUtc = createdUtc.ToUniversalTime(); RestoredFrom = restoredFrom;
    }

    public static void ValidateActor(string actor)
    {
        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 128 || actor.Any(char.IsControl) || actor != actor.Trim())
            throw new ArgumentException("A stable authenticated actor ID is required.");
    }
    public string Scope { get; }
    public long Version { get; }
    public DetectorPolicy Policy { get; }
    public string Actor { get; }
    public DateTimeOffset CreatedUtc { get; }
    public long? RestoredFrom { get; }
}
