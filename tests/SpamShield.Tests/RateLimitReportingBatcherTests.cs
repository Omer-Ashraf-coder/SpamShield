using SpamShield.Events;
using SpamShield.SqlServer;
using Xunit;

namespace SpamShield.Tests;

public sealed class RateLimitReportingBatcherTests
{
    [Fact]
    public async Task AggregatesByTrustedScopeAndUtcHourWithoutContactDetails()
    {
        var receipts = new List<RegistrationEvent>();
        await using var batcher = new RateLimitReportingBatcher(entry =>
        {
            receipts.Add(entry);
            return true;
        }, 3, TimeSpan.FromMinutes(5));
        var time = new DateTimeOffset(2026, 1, 1, 23, 59, 0, TimeSpan.FromHours(-5));
        for (int i = 0; i < 1000; i++)
            Assert.True(batcher.TryAdd("tenant-a", time));
        Assert.True(batcher.TryAdd("tenant-a", time.AddMinutes(1)));
        Assert.True(batcher.TryAdd("tenant-b", time));
        Assert.Equal(1002L, batcher.PendingAttempts);
        batcher.Flush();

        Assert.Equal(3, receipts.Count);
        var batch = Assert.Single(receipts, e => e.Scope == "tenant-a" && e.Hour.Hour == 4);
        Assert.Equal(1000, batch.RepresentedAttempts);
        Assert.All(receipts, e =>
        {
            Assert.False(e.HasDetail);
            Assert.Equal(RegistrationOutcome.RateLimited, e.Outcome);
            Assert.Null(e.MaskedEmail);
            Assert.Empty(e.Findings);
        });
        Assert.Equal(3, receipts.Select(e => e.AttemptId).Distinct().Count());
        Assert.Equal(0L, batcher.PendingAttempts);
        Assert.Equal(0L, batcher.UnbatchedDroppedAttempts);
    }

    [Fact]
    public async Task FullAggregationTableDropsOnlyNewBucketsAndShutdownFlushesExisting()
    {
        var receipts = new List<RegistrationEvent>();
        var batcher = new RateLimitReportingBatcher(entry =>
        {
            receipts.Add(entry);
            return true;
        }, 1, TimeSpan.FromMinutes(5));
        var time = DateTimeOffset.UtcNow;
        try
        {
            Assert.True(batcher.TryAdd("tenant-a", time));
            Assert.False(batcher.TryAdd("tenant-b", time));
            Assert.True(batcher.TryAdd("tenant-a", time));
            Assert.Equal(1L, batcher.UnbatchedDroppedAttempts);
            Assert.Equal(2L, batcher.PendingAttempts);
        }
        finally { await batcher.DisposeAsync(); }

        Assert.Equal(2, Assert.Single(receipts).RepresentedAttempts);
        Assert.False(batcher.TryAdd("tenant-a", time));
        Assert.Equal(2L, batcher.UnbatchedDroppedAttempts);
        Assert.Equal(0L, batcher.PendingAttempts);
        await batcher.DisposeAsync();
    }

    private sealed class ControlledSink : IRegistrationEventSink
    {
        internal readonly TaskCompletionSource<bool> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource<bool> Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _calls;

        public async Task RecordAsync(RegistrationEvent entry, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref _calls) == 1)
            {
                Started.TrySetResult(true);
                await Release.Task.WaitAsync(cancellationToken);
                throw new InvalidOperationException("Synthetic failure");
            }
        }
    }

    [Fact]
    public async Task DispatcherCountsRepresentedAttemptsForWrittenFailedAndDroppedBatches()
    {
        var sink = new ControlledSink();
        var buffer = new BufferedRegistrationEventSink(sink, 1, TimeSpan.FromSeconds(10));
        RegistrationEvent Batch(int count) => new(Guid.NewGuid(), "tenant-a", DateTimeOffset.UtcNow,
            RegistrationOutcome.RateLimited, representedAttempts: count);
        try
        {
            Assert.True(buffer.TryEnqueue(Batch(700)));
            await sink.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(buffer.TryEnqueue(Batch(800)));
            Assert.False(buffer.TryEnqueue(Batch(900)));
        }
        finally
        {
            sink.Release.TrySetResult(true);
            await buffer.DisposeAsync();
        }
        Assert.Equal(1L, buffer.Failed);
        Assert.Equal(1L, buffer.Written);
        Assert.Equal(1L, buffer.Dropped);
        Assert.Equal(700L, buffer.FailedAttempts);
        Assert.Equal(800L, buffer.WrittenAttempts);
        Assert.Equal(900L, buffer.DroppedAttempts);
    }
}
