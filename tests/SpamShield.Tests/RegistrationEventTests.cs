using SpamShield;
using SpamShield.Events;
using Xunit;

namespace SpamShield.Tests;

public sealed class RegistrationEventTests
{
    [Fact]
    public void MonitorRecommendationAndHostOutcomeAreIndependentWithoutRawContacts()
    {
        var context = new RegistrationContext("private@yopmail.com", "2145557061", scope: "studio-a");
        var result = new SpamDetector(new ShieldOptions { Mode = ShieldMode.Monitor }).Analyze(context);
        var e = new RegistrationEvent(Guid.NewGuid(), "studio-a", DateTimeOffset.UtcNow,
            RegistrationOutcome.Allowed, context, result, VerificationAdmissionOutcome.Admitted);
        Assert.Equal(ShieldMode.Monitor, e.Mode);
        Assert.Equal(SpamDecision.Reject, e.Recommendation);
        Assert.Equal(SpamDecision.Allow, e.DetectorDecision);
        Assert.Equal(RegistrationOutcome.Allowed, e.Outcome);
        Assert.Equal(VerificationAdmissionOutcome.Admitted, e.VerificationAdmission);
        Assert.Null(e.MaskedEmail);
        Assert.Null(e.MaskedPhone);
        Assert.Contains(e.Findings, f => f.Code == ReasonCode.DisposableEmailDomain);
        Assert.Contains(e.Findings, f => f.Code == ReasonCode.PossibleNanp555Exchange);
    }

    [Fact]
    public void MaskingIsExplicitAndScopeCannotBeSubstituted()
    {
        var context = new RegistrationContext("private@example.org", "2015551234", scope: "studio-a");
        var e = new RegistrationEvent(Guid.NewGuid(), "studio-a", DateTimeOffset.UtcNow, RegistrationOutcome.Allowed,
            context, includeMaskedContacts: true);
        Assert.Equal("***@example.org", e.MaskedEmail);
        Assert.Equal("***1234", e.MaskedPhone);
        Assert.Throws<ArgumentException>(() => new RegistrationEvent(Guid.NewGuid(), "studio-b", DateTimeOffset.UtcNow,
            RegistrationOutcome.Allowed, context));
    }

    [Fact]
    public void RateLimitBatchHasNoDetailAndUsesUtcHour()
    {
        var time = new DateTimeOffset(2026, 1, 1, 23, 59, 59, TimeSpan.FromHours(-5));
        var e = new RegistrationEvent(Guid.NewGuid(), "studio-a", time, RegistrationOutcome.RateLimited, representedAttempts: 99);
        Assert.False(e.HasDetail);
        Assert.Equal(99, e.RepresentedAttempts);
        Assert.Equal(new DateTimeOffset(2026, 1, 2, 4, 0, 0, TimeSpan.Zero), e.Hour);
        Assert.Throws<ArgumentOutOfRangeException>(() => new RegistrationEvent(Guid.NewGuid(), "studio-a", time,
            RegistrationOutcome.Allowed, representedAttempts: 99));
    }

    private sealed class ControlledSink : IRegistrationEventSink
    {
        internal readonly TaskCompletionSource<bool> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource<bool> Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Calls;
        public async Task RecordAsync(RegistrationEvent entry, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref Calls) == 1)
            {
                Started.TrySetResult(true);
                await Release.Task.WaitAsync(cancellationToken);
                throw new IOException("Synthetic write failure.");
            }
        }
    }

    [Fact]
    public async Task BufferDoesNotWaitForSinkAndSeparatesRateLimitFlood()
    {
        var sink = new ControlledSink();
        var buffer = new BufferedRegistrationEventSink(sink, capacity: 1, writeTimeout: TimeSpan.FromSeconds(10));
        RegistrationEvent Event(RegistrationOutcome outcome) => new(Guid.NewGuid(), "studio-a", DateTimeOffset.UtcNow, outcome);
        try
        {
            Assert.True(buffer.TryEnqueue(Event(RegistrationOutcome.RateLimited)));
            await sink.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(buffer.TryEnqueue(Event(RegistrationOutcome.RateLimited)));
            Assert.False(buffer.TryEnqueue(Event(RegistrationOutcome.RateLimited)));
            Assert.True(buffer.TryEnqueue(Event(RegistrationOutcome.Blocked)));
            Assert.False(buffer.TryEnqueue(Event(RegistrationOutcome.Allowed)));
        }
        finally
        {
            sink.Release.TrySetResult(true);
            await buffer.DisposeAsync();
        }
        Assert.Equal(2, buffer.Written);
        Assert.Equal(1, buffer.Failed);
        Assert.Equal(2, buffer.Dropped);
    }
    private sealed class ControlledBatchSink : IRegistrationEventBatchSink
    {
        internal readonly TaskCompletionSource<bool> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource<bool> Release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly List<RegistrationEvent[]> Batches = new();
        public async Task RecordAsync(RegistrationEvent entry, CancellationToken cancellationToken = default)
        {
            if (Started.TrySetResult(true)) await Release.Task.WaitAsync(cancellationToken);
        }

        public Task RecordBatchAsync(IReadOnlyList<RegistrationEvent> entries, CancellationToken cancellationToken = default)
        {
            Batches.Add(entries.ToArray());
            if (Batches.Count == 1) throw new IOException("Synthetic batch failure.");
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task BatchesAreBoundedFairAndFailedWeightsAreCounted()
    {
        var sink = new ControlledBatchSink();
        var buffer = new BufferedRegistrationEventSink(sink, 8, TimeSpan.FromSeconds(30), null, 2);
        RegistrationEvent Detail() => new(Guid.NewGuid(), "studio-a", DateTimeOffset.UtcNow, RegistrationOutcome.Allowed);
        RegistrationEvent Limited(int count) => new(Guid.NewGuid(), "studio-a", DateTimeOffset.UtcNow,
            RegistrationOutcome.RateLimited, representedAttempts: count);
        try
        {
            Assert.True(buffer.TryEnqueue(Detail()));
            await sink.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(buffer.TryEnqueue(Detail()));
            Assert.True(buffer.TryEnqueue(Detail()));
            Assert.True(buffer.TryEnqueue(Detail()));
            Assert.True(buffer.TryEnqueue(Limited(10)));
            Assert.True(buffer.TryEnqueue(Limited(20)));
            Assert.False(buffer.TryEnqueue(Limited(30)));
        }
        finally
        {
            sink.Release.TrySetResult(true);
            await buffer.DisposeAsync();
        }
        Assert.Equal(2, sink.Batches.Count);
        Assert.All(sink.Batches, batch =>
        {
            Assert.Equal(2, batch.Length);
            Assert.Equal(RegistrationOutcome.RateLimited, batch[0].Outcome);
            Assert.Equal(RegistrationOutcome.Allowed, batch[1].Outcome);
        });
        Assert.Equal(4, buffer.Written);
        Assert.Equal(2, buffer.Failed);
        Assert.Equal(1, buffer.Dropped);
        Assert.Equal(23, buffer.WrittenAttempts);
        Assert.Equal(11, buffer.FailedAttempts);
        Assert.Equal(30, buffer.DroppedAttempts);
    }
}
