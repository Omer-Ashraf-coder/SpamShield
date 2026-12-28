using System.Diagnostics;
using System.Net;
using SpamShield.Challenges;
using SpamShield.Events;
using SpamShield.Verification;

namespace SpamShield.Examples;

// Fixed worker count; no real network requests, provider calls, or customer data.
public static class LoadProbe
{
    public static async Task<T[]> MeasureAsync<T>(string name, int count, int workers, Func<int, T> operation)
    {
        if (count < 1 || count > 20_000) throw new ArgumentOutOfRangeException(nameof(count));
        if (workers < 1 || workers > 32) throw new ArgumentOutOfRangeException(nameof(workers));
        var results = new T[count];
        var times = new double[count];
        int index = -1;
        var start = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = Enumerable.Range(0, Math.Min(workers, count)).Select(_ => Task.Run(async () =>
        {
            await start.Task;
            int i;
            while ((i = Interlocked.Increment(ref index)) < count)
            {
                long before = Stopwatch.GetTimestamp();
                results[i] = operation(i);
                times[i] = Stopwatch.GetElapsedTime(before).TotalMilliseconds;
            }
        })).ToArray();
        var elapsed = Stopwatch.StartNew();
        start.SetResult(true);
        await Task.WhenAll(tasks);
        elapsed.Stop();
        Array.Sort(times);
        double Percentile(double p) => times[(int)Math.Ceiling(p * count) - 1];
        Console.WriteLine(FormattableString.Invariant(
            $"{name}: {count} operations, {Math.Min(workers, count)} workers, {elapsed.Elapsed.TotalSeconds:F3} s, {count / Math.Max(0.000001, elapsed.Elapsed.TotalSeconds):F1} ops/s"));
        Console.WriteLine(FormattableString.Invariant(
            $"  Latency (ms): p50={Percentile(0.50):F3}, p95={Percentile(0.95):F3}, p99={Percentile(0.99):F3}, max={times[^1]:F3}"));
        return results;
    }

    public static async Task RunAsync(int count, int workers)
    {
        Console.WriteLine("Synthetic load checks: no real accounts, email sends, or external requests.");
        Console.WriteLine("Measurements describe this run only, not production capacity.");
        var detector = new SpamDetector(new ShieldOptions
        {
            Mode = ShieldMode.Enforce, AdditionalDisposableDomains = new[] { "throwaway.example" }
        });
        // Warm up dataset and detector initialization outside the timed sample.
        detector.Analyze(new RegistrationContext("member@example.org", "2022345678"));
        var decisions = await MeasureAsync("Detector (mixed ordinary and disposable)", count, workers, i =>
            detector.Analyze(new RegistrationContext(i % 2 == 0 ? "member@example.org" : "member@throwaway.example",
                "2022345678")).Decision);
        Console.WriteLine($"  Allowed={decisions.Count(x => x == SpamDecision.Allow)}, rejected={decisions.Count(x => x == SpamDecision.Reject)}");
        Require(decisions.Select((value, i) => value == (i % 2 == 0 ? SpamDecision.Allow : SpamDecision.Reject)).All(x => x),
            "Detector returned unexpected decisions.");

        var now = DateTimeOffset.UtcNow;
        var velocity = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Enforce, RegistrationsPerWindow = 10 },
            clock: () => now);
        var sourceForVelocity = IPAddress.Parse("192.0.2.12");
        var velocityResults = await MeasureAsync("Detector (shared source velocity)", count, workers, _ =>
            velocity.Analyze(new RegistrationContext("member@example.org", "2022345678", trustedClientIp: sourceForVelocity)).Decision);
        Console.WriteLine($"  Allowed={velocityResults.Count(x => x == SpamDecision.Allow)}, review={velocityResults.Count(x => x == SpamDecision.Review)}");
        Require(velocityResults.Count(x => x == SpamDecision.Allow) == 9 &&
            velocityResults.Count(x => x == SpamDecision.Review) == count - 9, "Concurrent velocity counting failed.");

        var guard = new VerificationGuard(new VerificationGuardOptions { IpQuota = new(10, TimeSpan.FromMinutes(5)) }, clock: () => now);
        var source = IPAddress.Parse("192.0.2.10");
        var other = IPAddress.Parse("192.0.2.11");
        var admissions = await MeasureAsync("Verification guard (single-source flood + ordinary traffic)", count, workers, i =>
            guard.TryAcquire(new VerificationRequest($"member{i}@example.org", i < 10 ? other : source)).Decision);
        Console.WriteLine($"  Allowed={admissions.Count(x => x == VerificationDecision.Allowed)}, rate limited={admissions.Count(x => x == VerificationDecision.RateLimited)}, storage unavailable={admissions.Count(x => x == VerificationDecision.StoreUnavailable)}");
        Require(admissions.Take(10).All(x => x == VerificationDecision.Allowed) &&
            admissions.Skip(10).Count(x => x == VerificationDecision.Allowed) == 10 &&
            admissions.Skip(10).Count(x => x == VerificationDecision.RateLimited) == count - 20,
            "Unexpected verification quota results.");

        var challenges = new VerificationChallengeService(new VerificationGuard());
        const string recipient = "member@example.org";
        var issued = challenges.TryIssue("load-pending", new VerificationRequest(recipient, source));
        Require(issued.Status == ChallengeIssueStatus.Issued, "Challenge setup failed.");
        var challengeId = issued.ChallengeId ?? throw new InvalidOperationException("Missing synthetic challenge ID.");
        var code = issued.TakeDeliveryCode() ?? throw new InvalidOperationException("Missing synthetic code.");
        var redemptions = await MeasureAsync("Concurrent challenge redemption", Math.Min(count, 1000), workers,
            _ => challenges.TryVerify("load-pending", "default", recipient, challengeId, code));
        Console.WriteLine($"  Verified={redemptions.Count(x => x == ChallengeVerificationStatus.Verified)}, already verified={redemptions.Count(x => x == ChallengeVerificationStatus.AlreadyVerified)}");
        Require(redemptions.Count(x => x == ChallengeVerificationStatus.Verified) == 1 &&
            redemptions.Count(x => x == ChallengeVerificationStatus.AlreadyVerified) == redemptions.Length - 1,
            "Challenge was not redeemed exactly once.");

        var sink = new PausedBatchSink();
        var buffer = new BufferedRegistrationEventSink(sink, 128, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60), 16);
        RegistrationEvent Entry() => new(Guid.NewGuid(), "load-test", now, RegistrationOutcome.Allowed);
        var drain = new Stopwatch();
        try
        {
            Require(buffer.TryEnqueue(Entry()), "Could not queue initial event.");
            await sink.Started.Task.WaitAsync(TimeSpan.FromSeconds(10));
            var enqueued = await MeasureAsync("Reporting enqueue (deliberately paused writer)", count, workers, _ => buffer.TryEnqueue(Entry()));
            Require(enqueued.Count(x => x) == Math.Min(count, 128), "Unexpected reporting queue capacity.");
        }
        finally
        {
            drain.Start();
            sink.Release.TrySetResult(true);
            await buffer.DisposeAsync();
            drain.Stop();
        }
        Console.WriteLine(FormattableString.Invariant($"  Written={buffer.Written}, failed={buffer.Failed}, dropped={buffer.Dropped}, batch writes={sink.BatchCalls}, drain={drain.Elapsed.TotalMilliseconds:F1} ms"));
        Require(buffer.Written == 1 + Math.Min(count, 128) && buffer.Failed == 0 &&
            buffer.WrittenAttempts + buffer.FailedAttempts + buffer.DroppedAttempts == count + 1 &&
            sink.BatchCalls > 0, "Reporting loss accounting or batching failed.");
        Console.WriteLine("  Drops are intentional in this paused-writer scenario; reporting does not block admission.");
        Console.WriteLine("Synthetic load checks passed.");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private sealed class PausedBatchSink : IRegistrationEventBatchSink
    {
        public readonly TaskCompletionSource<bool> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public readonly TaskCompletionSource<bool> Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int BatchCalls;
        public async Task RecordAsync(RegistrationEvent entry, CancellationToken cancellationToken = default)
        {
            Started.TrySetResult(true);
            await Release.Task.WaitAsync(cancellationToken);
        }
        public Task RecordBatchAsync(IReadOnlyList<RegistrationEvent> entries, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            BatchCalls++;
            return Task.CompletedTask;
        }
    }
}
