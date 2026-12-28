using System.Diagnostics;
using Microsoft.Data.SqlClient;
using SpamShield;
using SpamShield.Events;
using SpamShield.SqlServer;

internal static class ReportingConcurrencyProbe
{
    internal static async Task RunAsync(Func<SqlConnection> connect)
    {
        const string deployment = "batch-concurrency";
        var time = DateTimeOffset.UtcNow;
        var detector = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Monitor });
        var expected = new List<RegistrationEvent>();
        var left = new SqlServerRegistrationEventSink(connect, deployment, commandTimeoutSeconds: 15);
        var right = new SqlServerRegistrationEventSink(connect, deployment, commandTimeoutSeconds: 15);
        for (int round = 0; round < 8; round++)
        {
            // Same outcomes and counters acquired in opposite arrival order. Include
            // cold and existing rollup keys, overlapping reasons, hours and scopes.
            RegistrationEvent Entry(int i, bool reverse)
            {
                int spec = reverse ? 15 - i : i;
                int kind = spec % 4;
                string scope = spec % 2 == 0 ? "tenant-a" : "tenant-b";
                var occurredAt = spec % 3 == 0 ? time.AddHours(-1) : time;
                if (kind == 3) return new RegistrationEvent(Guid.NewGuid(), scope, occurredAt,
                    RegistrationOutcome.RateLimited, representedAttempts: 5);
                var context = spec % 5 == 0
                    ? new RegistrationContext("ordinary@example.org", "2022345678", scope: scope)
                    : new RegistrationContext("synthetic@yopmail.com", "invalid", scope: scope);
                var risk = detector.Analyze(context);
                return new RegistrationEvent(Guid.NewGuid(), scope, occurredAt,
                    kind == 0 ? RegistrationOutcome.Allowed : kind == 1 ? RegistrationOutcome.Blocked : RegistrationOutcome.Held,
                    context, risk);
            }

            var a = Enumerable.Range(0, 16).Select(i => Entry(i, false)).ToArray();
            var b = Enumerable.Range(0, 16).Select(i => Entry(i, true)).ToArray();
            expected.AddRange(a);
            expected.AddRange(b);
            // Each task is a separate sink/connection. A gate admits both together.
            await Together(() => left.RecordBatchAsync(a), () => right.RecordBatchAsync(b));
            // Both writers replay the same receipts in opposite order, including
            // shared receipt IDs. No counter or finding may be counted twice.
            var retry = a.Concat(b).ToArray();
            await Together(() => left.RecordBatchAsync(retry), () => right.RecordBatchAsync(retry.Reverse().ToArray()));
        }

        using var connection = connect();
        await connection.OpenAsync();
        using var query = connection.CreateCommand();
        query.CommandText = @"SELECT COUNT_BIG(*), COALESCE(SUM(CONVERT(bigint, RepresentedAttempts)),0)
FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId=@deployment;";
        query.Parameters.AddWithValue("@deployment", deployment);
        using (var rows = await query.ExecuteReaderAsync())
        {
            Require(await rows.ReadAsync() && rows.GetInt64(0) == expected.Count &&
                rows.GetInt64(1) == expected.Sum(e => (long)e.RepresentedAttempts), "Concurrent batch receipts lost or duplicated.");
        }

        // Compare every persisted counter (not just total sum) with the original
        // synthetic inputs. Also confirm the per-event finding rows were preserved.
        var hourly = expected.GroupBy(e => (e.Scope, e.Hour.UtcDateTime, Outcome: e.Outcome.ToString(),
            Recommendation: e.Recommendation?.ToString() ?? "None"))
            .ToDictionary(g => g.Key, g => g.Sum(e => (long)e.RepresentedAttempts));
        query.CommandText = @"SELECT Scope,HourUtc,Outcome,Recommendation,AttemptCount
FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId=@deployment;";
        using (var rows = await query.ExecuteReaderAsync())
            while (await rows.ReadAsync())
                Require(hourly.Remove((rows.GetString(0), rows.GetDateTime(1), rows.GetString(2), rows.GetString(3)), out var count) &&
                    rows.GetInt64(4) == count, "Concurrent batch outcome rollup mismatch.");
        Require(hourly.Count == 0, "Missing concurrent batch outcome rollup.");

        var reasons = expected.SelectMany(e => e.Findings.Select(f => (Entry: e, Reason: f.Code.ToString())))
            .GroupBy(x => (x.Entry.Scope, x.Entry.Hour.UtcDateTime, Outcome: x.Entry.Outcome.ToString(), x.Reason))
            .ToDictionary(g => g.Key, g => g.Sum(x => (long)x.Entry.RepresentedAttempts));
        query.CommandText = @"SELECT Scope,HourUtc,Outcome,Reason,AttemptCount
FROM dbo.SpamShieldRegistrationReasonHourly WHERE DeploymentId=@deployment;";
        using (var rows = await query.ExecuteReaderAsync())
            while (await rows.ReadAsync())
                Require(reasons.Remove((rows.GetString(0), rows.GetDateTime(1), rows.GetString(2), rows.GetString(3)), out var count) &&
                    rows.GetInt64(4) == count, "Concurrent batch reason rollup mismatch.");
        Require(reasons.Count == 0, "Missing concurrent batch reason rollup.");

        var findings = expected.SelectMany(e => e.Findings.Select(f => (e.Scope, e.AttemptId, Reason: f.Code.ToString(),
            f.Score, f.HardReject))).ToHashSet();
        Require(findings.Count > 0, "Concurrent reporting fixture has no findings.");
        query.CommandText = @"SELECT Scope,AttemptId,Reason,Score,HardReject
FROM dbo.SpamShieldRegistrationFinding WHERE DeploymentId=@deployment;";
        using (var rows = await query.ExecuteReaderAsync())
            while (await rows.ReadAsync())
                Require(findings.Remove((rows.GetString(0), rows.GetGuid(1), rows.GetString(2), rows.GetInt32(3), rows.GetBoolean(4))),
                    "Unexpected concurrent batch finding.");
        Require(findings.Count == 0, "Missing concurrent batch finding.");

        Console.WriteLine($"SQL concurrent reporting: {expected.Count} distinct receipts, two writers, exact outcome/reason counters after replays.");

        // Validation failures must not be retried as a deadlock.
        int opens = 0;
        var validationWriter = new SqlServerRegistrationEventSink(() => { opens++; return connect(); }, deployment);
        // Order IDs by SQL uniqueidentifier so the valid receipt is inserted before the stale one.
        var valid = new RegistrationEvent(Guid.Parse("00000000-0000-0000-0000-000000000001"), "rollback-order", time, RegistrationOutcome.Allowed);
        var expired = new RegistrationEvent(Guid.Parse("00000000-0000-0000-0000-000000000002"), "rollback-order", time.AddDays(-31), RegistrationOutcome.Blocked);
        bool failed = false;
        try { await validationWriter.RecordBatchAsync(new[] { expired, valid }); }
        catch (SqlException error) when (error.Number == 50011) { failed = true; }
        Require(failed && opens == 1, "Reporting retried a non-deadlock error.");
        query.CommandText = @"SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent
WHERE DeploymentId=@deployment AND Scope='rollback-order';";
        Require(Convert.ToInt32(await query.ExecuteScalarAsync()) == 0, "Sorted batch did not roll back the earlier receipt.");
    }

    internal static async Task RetryVictimAsync(Func<SqlConnection> connect, Func<string, Task> execute)
    {
        const string deployment = "batch-deadlock-probe";
        var time = DateTimeOffset.UtcNow;
        // Pre-create the hourly counter using the real writer. An external
        // transaction then deliberately uses the opposite lock order: hourly
        // first, receipt second. This forces a real SQL deadlock without test
        // triggers, special library hooks, or changes to the installed schema.
        var seed = new RegistrationEvent(Guid.NewGuid(), "tenant-a", time, RegistrationOutcome.RateLimited);
        await new SqlServerRegistrationEventSink(connect, deployment).RecordAsync(seed);

        int attempts = 0;
        var writer = new SqlServerRegistrationEventSink(() => { Interlocked.Increment(ref attempts); return connect(); },
            deployment, commandTimeoutSeconds: 25);
        var entry = new RegistrationEvent(Guid.NewGuid(), "tenant-a", time, RegistrationOutcome.RateLimited,
            representedAttempts: 17);
        using var blocker = connect();
        await blocker.OpenAsync();
        using var tx = blocker.BeginTransaction();
        using var block = blocker.CreateCommand();
        block.Transaction = tx;
        // Higher priority ensures the ordinary writer is the deadlock victim.
        block.CommandText = "SET DEADLOCK_PRIORITY HIGH; SELECT @@SPID;";
        int blockerId = Convert.ToInt32(await block.ExecuteScalarAsync());
        block.CommandText = @"SELECT AttemptCount FROM dbo.SpamShieldRegistrationHourly WITH (XLOCK,ROWLOCK,HOLDLOCK)
WHERE DeploymentId='batch-deadlock-probe' AND Scope=N'tenant-a' AND HourUtc=@hour AND Outcome='RateLimited' AND Recommendation='None';";
        block.Parameters.Add("@hour", System.Data.SqlDbType.DateTime2).Value = entry.Hour.UtcDateTime;
        Require(Convert.ToInt64(await block.ExecuteScalarAsync()) == 1, "Could not hold the seeded rollup row.");

        var write = writer.RecordBatchAsync(new[] { entry, entry });
        try
        {
            // Verify the writer holds its receipt and is waiting on our hourly
            // lock. Do not rely on arbitrary sleeps to force the overlap.
            using var observer = connect();
            await observer.OpenAsync();
            using var waiting = observer.CreateCommand();
            waiting.CommandText = @"SELECT COUNT(*) FROM sys.dm_exec_requests
WHERE blocking_session_id=@blocker AND database_id=DB_ID();";
            waiting.Parameters.AddWithValue("@blocker", blockerId);
            var elapsed = Stopwatch.StartNew();
            while (Convert.ToInt32(await waiting.ExecuteScalarAsync()) == 0)
            {
                if (write.IsCompleted || elapsed.Elapsed > TimeSpan.FromSeconds(8))
                    throw new InvalidOperationException("Could not coordinate the synthetic reporting deadlock.");
                await Task.Delay(25);
            }
            block.CommandText = @"SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WITH (UPDLOCK,HOLDLOCK)
WHERE DeploymentId='batch-deadlock-probe' AND Scope=N'tenant-a' AND AttemptId=@attempt;";
            block.Parameters.Add("@attempt", System.Data.SqlDbType.UniqueIdentifier).Value = entry.AttemptId;
            Require(Convert.ToInt32(await block.ExecuteScalarAsync()) == 0, "Deadlock victim receipt was not rolled back.");
            await tx.CommitAsync();
        }
        catch
        {
            // Release the other transaction before observing the writer.
            if (tx.Connection != null) await tx.RollbackAsync();
            try { await write; } catch (SqlException) { }
            throw;
        }
        await write;
        Require(attempts == 2, "Confirmed deadlock did not result in exactly one fresh transaction.");
        await execute(@"IF (SELECT COUNT(*) FROM dbo.SpamShieldRegistrationEvent WHERE DeploymentId='batch-deadlock-probe') <> 2
 OR COALESCE((SELECT SUM(AttemptCount) FROM dbo.SpamShieldRegistrationHourly WHERE DeploymentId='batch-deadlock-probe'),0) <> 18
    THROW 50025, 'Reporting deadlock retry did not preserve exact committed state', 1;");
        Console.WriteLine("SQL reporting: actual deadlock victim retried once; receipt and weighted totals committed exactly once.");
    }

    private static async Task Together(Func<Task> left, Func<Task> right)
    {
        var start = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var a = Task.Run(async () => { await start.Task; await left(); });
        var b = Task.Run(async () => { await start.Task; await right(); });
        start.SetResult(true);
        await Task.WhenAll(a, b);
    }

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
