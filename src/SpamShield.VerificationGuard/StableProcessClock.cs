using System.Diagnostics;

namespace SpamShield.Verification;

/// <summary>Process-local elapsed time anchored to UTC once, not a distributed time authority.</summary>
internal static class StableProcessClock
{
    private static readonly DateTimeOffset Origin = DateTimeOffset.UtcNow;
    private static readonly Stopwatch Elapsed = Stopwatch.StartNew();
    internal static DateTimeOffset Now() => Origin + Elapsed.Elapsed;
}
