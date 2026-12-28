using System.Diagnostics;
using System.Net;
using Microsoft.Data.SqlClient;
using SpamShield;
using SpamShield.Challenges;
using SpamShield.Examples;
using SpamShield.SqlServer;
using SpamShield.Verification;

internal static class CapacityLoadProbe
{
    internal static (int Capacity, int Operations, int Workers) Parse(string[] args)
    {
        if (args.Length == 0) return (128, 64, 4);
        if (args.Length != 4 || args[0] != "--capacity-probe" ||
            !int.TryParse(args[1], out int capacity) || capacity < 100 || capacity > 8000 ||
            !int.TryParse(args[2], out int operations) || operations < 16 || operations > 2000 ||
            !int.TryParse(args[3], out int workers) || workers < 2 || workers > 16)
            throw new ArgumentException("Usage: --capacity-probe <permit capacity 100-8000> <operations 16-2000> <workers 2-16>");
        return (capacity, operations, workers);
    }

    // Called only by the existing disposable, loopback SQL harness. Fill state by
    // exercising the real APIs and authenticated storage, not inventing blob bytes
    // or weakening production quotas. Each run owns an isolated deployment.
    internal static async Task RunAsync(Func<SqlConnection> connect, byte[] guardKey, byte[] challengeKey,
        int capacity, int operations, int workers)
    {
        int seedCount = capacity * 9 / 10;
        foreach (bool indexed in new[] { false, true })
        {
            string deployment = indexed ? "test-capacity-indexed" : "test-capacity-snapshot";
            using (var connection = connect())
            {
                await connection.OpenAsync();
                using var create = connection.CreateCommand();
                create.CommandText = @"INSERT dbo.SpamShieldState(DeploymentId,StateKind,Payload)
VALUES (@deployment,1,0x),(@deployment,2,0x);";
                create.Parameters.Add("@deployment", System.Data.SqlDbType.VarChar, 64).Value = deployment;
                await create.ExecuteNonQueryAsync();
            }

            int dbDiagnostics = 0, timeoutDiagnostics = 0, otherDiagnostics = 0;
            void Observe(StorageDiagnostic d)
            {
                if (d.Kind == StorageFailureKind.Database) Interlocked.Increment(ref dbDiagnostics);
                else if (d.Kind == StorageFailureKind.Timeout) Interlocked.Increment(ref timeoutDiagnostics);
                else Interlocked.Increment(ref otherDiagnostics);
            }
            var quota = new VerificationQuota(capacity, TimeSpan.FromDays(1));
            var guardOptions = new VerificationGuardOptions
            {
                // An isolated synthetic policy with a one-day fixed test budget and
                // one send per source; chosen to match the configured permit bound.
                ApplicationQuota = quota, SustainedApplicationQuota = quota,
                ScopeQuota = quota, SustainedScopeQuota = quota,
                IpQuota = new VerificationQuota(1, TimeSpan.FromDays(1)),
                PermitFeedbackLifetime = TimeSpan.FromDays(1),
                RecipientSuppressionLifetime = TimeSpan.FromDays(1),
                StoreCapacity = new VerificationStoreCapacity(capacity * 8 + 64, capacity, capacity * 2, capacity * 10),
                OnStorageFailure = Observe
            };
            var challengeOptions = new ChallengeOptions
            {
                CodeLifetime = TimeSpan.FromMinutes(15), FlowLifetime = TimeSpan.FromHours(1),
                OnStorageFailure = Observe
            };
            var services = Enumerable.Range(0, workers).Select(_ => indexed
                ? SqlServerVerificationServices.CreateIndexedGuard(connect, deployment, guardKey, challengeKey,
                    guardOptions, challengeOptions)
                : new SqlServerVerificationServices(connect, deployment, guardKey, challengeKey,
                    guardOptions, challengeOptions)).ToArray();
            // Benchmark range (not actual networks or contacted endpoints).
            IPAddress Source(int i) => new(new byte[] { 198, 18, (byte)(i / 256), (byte)(i % 256) });
            string Recipient(int i) => $"capacity{i}@example.org";
            string Flow(int i) => $"capacity-flow-{i}";
            VerificationRequest Request(int i) => new(Recipient(i), Source(i));

            Console.WriteLine($"SQL {deployment}: seeding {seedCount}/{capacity} configured permits (90%) and corresponding challenge flows; {operations} measured calls per phase, {workers} workers.");
            var seeding = Stopwatch.StartNew();
            for (int i = 0; i < seedCount; i++)
            {
                var result = services[0].Challenges.TryIssue(Flow(i), Request(i));
                Require(result.Status == ChallengeIssueStatus.Issued && result.SendPermit?.CanSend == true,
                    $"Capacity seed failed at {i}/{seedCount}: {result.Status}.");
                // Consume the synthetic delivery value without exposing it.
                _ = result.TakeDeliveryCode();
                Require(seeding.Elapsed < TimeSpan.FromMinutes(40), "Capacity seed exceeded the safe live-flow measurement window; reduce capacity.");
            }
            Console.WriteLine(FormattableString.Invariant($"  Seeded in {seeding.Elapsed.TotalSeconds:F3} s."));
            await PrintStorageAsync(connect, deployment, "after seed");

            // Two fresh challenges for overlapping successful and refused
            // verification. Keep the codes in memory; never print them.
            int good = seedCount, bad = seedCount + 1;
            var goodIssue = services[0].Challenges.TryIssue(Flow(good), Request(good));
            var badIssue = services[0].Challenges.TryIssue(Flow(bad), Request(bad));
            Require(goodIssue.Status == ChallengeIssueStatus.Issued && badIssue.Status == ChallengeIssueStatus.Issued,
                "Capacity redemption setup failed.");
            Guid goodId = goodIssue.ChallengeId ?? throw new InvalidOperationException("Missing synthetic challenge.");
            Guid badId = badIssue.ChallengeId ?? throw new InvalidOperationException("Missing synthetic challenge.");
            string goodCode = goodIssue.TakeDeliveryCode() ?? throw new InvalidOperationException("Missing synthetic code.");
            string badCode = badIssue.TakeDeliveryCode() ?? throw new InvalidOperationException("Missing synthetic code.");
            string wrong = badCode == "00000000" ? "00000001" : "00000000";

            int legitimate = Math.Min((operations + 3) / 4, capacity - seedCount - 2);
            bool IsOrdinary(int i) => i % 4 == 0 && i / 4 < legitimate;
            var decisions = await LoadProbe.MeasureAsync(deployment + " populated mixed admission", operations, workers, i =>
            {
                var request = IsOrdinary(i) ? Request(seedCount + 2 + i / 4) :
                    new VerificationRequest($"denied{i}@example.org", Source(0));
                return services[i % services.Length].Guard.TryAcquire(request);
            });
            Console.WriteLine($"  Allowed={decisions.Count(x => x.Decision == VerificationDecision.Allowed)}, rate limited={decisions.Count(x => x.Decision == VerificationDecision.RateLimited)}, unavailable={decisions.Count(x => x.Decision == VerificationDecision.StoreUnavailable)}");
            bool admissionCorrect = decisions.Select((value, i) => IsOrdinary(i)
                ? value.CanSend && value.Decision == VerificationDecision.Allowed
                : !value.CanSend && value.Decision == VerificationDecision.RateLimited).All(x => x);
            bool permitIdsUnique = decisions.Where(x => x.CanSend).Select(x => x.PermitId).Distinct().Count() == legitimate;

            var outcomes = await LoadProbe.MeasureAsync(deployment + " populated mixed redemption", operations, workers, i =>
                i % 2 == 0 ? services[i % services.Length].Challenges.TryVerify(Flow(good), "default", Recipient(good), goodId, goodCode)
                : services[i % services.Length].Challenges.TryVerify(Flow(bad), "default", Recipient(bad), badId, wrong));
            Console.WriteLine($"  Verified={outcomes.Count(x => x == ChallengeVerificationStatus.Verified)}, already verified={outcomes.Count(x => x == ChallengeVerificationStatus.AlreadyVerified)}, invalid={outcomes.Count(x => x == ChallengeVerificationStatus.Invalid)}, exhausted={outcomes.Count(x => x == ChallengeVerificationStatus.AttemptsExhausted)}, unavailable={outcomes.Count(x => x == ChallengeVerificationStatus.StoreUnavailable)}");
            Console.WriteLine($"  Storage diagnostics: database={dbDiagnostics}, explicit timeout={timeoutDiagnostics}, other={otherDiagnostics} (SQL command timeouts can be database diagnostics; counts are not unique requests).");
            await PrintStorageAsync(connect, deployment, "after measurement");

            Require(admissionCorrect && permitIdsUnique, "Populated guard produced unexpected decisions or duplicate permits.");
            var validCalls = outcomes.Where((_, i) => i % 2 == 0).ToArray();
            var refusedCalls = outcomes.Where((_, i) => i % 2 == 1).ToArray();
            Require(validCalls.Count(x => x == ChallengeVerificationStatus.Verified) == 1 &&
                validCalls.Count(x => x == ChallengeVerificationStatus.AlreadyVerified) == validCalls.Length - 1 &&
                refusedCalls.Count(x => x == ChallengeVerificationStatus.Invalid) == 4 &&
                refusedCalls.Count(x => x == ChallengeVerificationStatus.AttemptsExhausted) == refusedCalls.Length - 4,
                "Populated challenge redemption did not preserve single-use and guess-limit invariants.");
            Require(seeding.Elapsed < TimeSpan.FromMinutes(50), "Capacity measurement exceeded the safe live-flow window; reduce the workload.");
            Console.WriteLine($"SQL {deployment}: populated workload invariants passed.");
        }
    }

    private static async Task PrintStorageAsync(Func<SqlConnection> connect, string deployment, string stage)
    {
        using var connection = connect();
        await connection.OpenAsync();
        using var command = connection.CreateCommand();
        command.Parameters.Add("@deployment", System.Data.SqlDbType.VarChar, 64).Value = deployment;
        command.CommandText = @"SELECT StateKind,DATALENGTH(Payload) FROM dbo.SpamShieldState WHERE DeploymentId=@deployment ORDER BY StateKind;
SELECT COUNT_BIG(*),COALESCE(SUM(CONVERT(bigint,DATALENGTH(Payload))),0) FROM dbo.SpamShieldGuardRecord WHERE DeploymentId=@deployment;
SELECT total_log_size_in_bytes, used_log_space_in_bytes FROM sys.dm_db_log_space_usage;";
        using var rows = await command.ExecuteReaderAsync();
        while (await rows.ReadAsync())
            Console.WriteLine($"  {stage}: state kind {rows.GetByte(0)} payload bytes={Convert.ToInt64(rows.GetValue(1))}");
        if (await rows.NextResultAsync() && await rows.ReadAsync())
            Console.WriteLine($"  {stage}: indexed rows={rows.GetInt64(0)}, indexed payload bytes={rows.GetInt64(1)}");
        if (await rows.NextResultAsync() && await rows.ReadAsync())
            Console.WriteLine($"  {stage}: entire disposable database log bytes allocated={rows.GetInt64(0)}, used={rows.GetInt64(1)} (not per-request writes)");
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
