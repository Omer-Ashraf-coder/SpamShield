using SpamShield.Verification;

namespace SpamShield.Dashboard;

/// <summary>Bounded reference monitor for one host-authorized scope, optionally including deployment-wide totals.
/// Observations describe completed guard operations, not live queries or guaranteed remaining sends.</summary>
public sealed class VerificationBudgetMonitor
{
    private readonly string _scope;
    private readonly bool _includeApplicationBudgets;
    private readonly object _gate = new();
    private readonly Dictionary<VerificationDimension, VerificationBudgetObservation> _latest = new();

    public VerificationBudgetMonitor(string scope, bool includeApplicationBudgets = false)
    {
        if (string.IsNullOrWhiteSpace(scope) || scope.Length > 128 || scope.Any(char.IsControl))
            throw new ArgumentException("A fixed trusted scope is required.", nameof(scope));
        _scope = scope;
        _includeApplicationBudgets = includeApplicationBudgets;
    }

    public void Record(VerificationBudgetObservation observation)
    {
        var scoped = observation.Dimension is VerificationDimension.Scope or VerificationDimension.SustainedScope;
        if (scoped ? !string.Equals(observation.Scope, _scope, StringComparison.Ordinal)
            : !_includeApplicationBudgets || observation.Scope != null ||
                observation.Dimension is not (VerificationDimension.Application or VerificationDimension.SustainedApplication))
            return;

        lock (_gate)
        {
            // Callbacks can arrive out of order after storage releases its lock. At equal
            // timestamps retain the higher count so a late callback cannot hide pressure.
            if (!_latest.TryGetValue(observation.Dimension, out var previous) ||
                observation.ObservedAtUtc > previous.ObservedAtUtc ||
                (observation.ObservedAtUtc == previous.ObservedAtUtc && observation.UsedPermits > previous.UsedPermits))
                _latest[observation.Dimension] = observation;
        }
    }

    internal VerificationDimension[] Dimensions => _includeApplicationBudgets
        ? new[] { VerificationDimension.SustainedScope, VerificationDimension.Scope, VerificationDimension.SustainedApplication, VerificationDimension.Application }
        : new[] { VerificationDimension.SustainedScope, VerificationDimension.Scope };

    internal IReadOnlyDictionary<VerificationDimension, VerificationBudgetObservation> Read()
    {
        lock (_gate) return new Dictionary<VerificationDimension, VerificationBudgetObservation>(_latest);
    }
}
