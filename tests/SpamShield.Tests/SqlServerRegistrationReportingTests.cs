using System.Data.Common;
using SpamShield.Events;
using SpamShield.SqlServer;
using Xunit;

namespace SpamShield.Tests;

public sealed class SqlServerRegistrationReportingTests
{
    private sealed class UnavailableFactory : DbProviderFactory
    {
        public int Calls;
        public override DbConnection CreateConnection()
        {
            Interlocked.Increment(ref Calls);
            throw new InvalidOperationException("Sensitive synthetic connection failure");
        }
    }

    [Fact]
    public async Task DisabledReportingDoesNotResolveSecretsOrUseProvider()
    {
        var provider = new UnavailableFactory();
        await using var reporting = SqlServerRegistrationReporting.Create(new RegistrationReportingOptions(),
            _ => throw new InvalidOperationException("Disabled must not resolve configuration"), provider);
        Assert.False(reporting.Enabled);
        Assert.Equal(ReportingProbeStatus.Disabled, await reporting.CheckAsync());
        Assert.Equal(ReportingCaptureStatus.Disabled,
            reporting.Capture(Guid.Empty, "", DateTimeOffset.UtcNow, RegistrationOutcome.Allowed));
        Assert.Equal(ReportingCaptureStatus.Disabled, reporting.CaptureRateLimited("tenant-a", DateTimeOffset.UtcNow));
        Assert.Equal(new ReportingCounters(0, 0, 0, 0), reporting.GetCounters());
        Assert.Equal(new ReportingAttemptCounters(0, 0, 0, 0), reporting.GetAttemptCounters());
        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task OperationsReportUnavailableSectionsAndRespectCancellation()
    {
        var provider = new UnavailableFactory();
        await using var reporting = SqlServerRegistrationReporting.Create(new RegistrationReportingOptions
        {
            Enabled = true, DeploymentId = "test"
        }, _ => "synthetic", provider);
        var operations = new SqlServerRegistrationOperationsReader(reporting, provider.CreateConnection, "test", "tenant-a",
            storageReader: provider.CreateConnection);
        var snapshot = await operations.ReadAsync();
        Assert.Equal(ReportingConnectionHealth.ConnectionUnavailable, snapshot.Connection);
        Assert.Null(snapshot.Activity);
        Assert.Null(snapshot.Retention);
        Assert.Null(snapshot.Cleanup);
        Assert.Null(snapshot.Storage);
        Assert.True(snapshot.StorageRequested);
        Assert.True(snapshot.Delivery is { WrittenAttempts: 0, FailedAttempts: 0, DroppedAttempts: 0 });
        Assert.Equal(5, provider.Calls); // writer probe, activity, retention, cleanup status, explicitly requested storage
        Assert.Throws<ArgumentException>(() => new SqlServerRegistrationOperationsReader(reporting,
            provider.CreateConnection, "other-deployment", "tenant-a"));
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => operations.ReadAsync(cancelled.Token));
        Assert.Equal(5, provider.Calls);
    }

    [Fact]
    public void EnabledConfigurationRequiresNamedSecretAndValidLimits()
    {
        var provider = new UnavailableFactory();
        var options = new RegistrationReportingOptions { Enabled = true, DeploymentId = "test" };
        Assert.Throws<InvalidOperationException>(() => SqlServerRegistrationReporting.Create(options, _ => null, provider));
        var error = Assert.Throws<InvalidOperationException>(() => SqlServerRegistrationReporting.Create(options,
            _ => throw new InvalidOperationException("Synthetic secret"), provider));
        Assert.DoesNotContain("Synthetic secret", error.ToString());
        options.BufferCapacity = 0;
        Assert.Throws<ArgumentException>(() => SqlServerRegistrationReporting.Create(options, _ => "synthetic", provider));
        options.BufferCapacity = 1;
        options.WriteBatchSize = 65;
        Assert.Throws<ArgumentException>(() => SqlServerRegistrationReporting.Create(options, _ => "synthetic", provider));
        options.WriteBatchSize = 0;
        Assert.Throws<ArgumentException>(() => SqlServerRegistrationReporting.Create(options, _ => "synthetic", provider));
        options.WriteBatchSize = 16;
        options.RateLimitAggregationSeconds = 0;
        Assert.Throws<ArgumentException>(() => SqlServerRegistrationReporting.Create(options, _ => "synthetic", provider));
        options.RateLimitAggregationSeconds = 60;
        options.DeploymentId = "invalid deployment";
        Assert.Throws<ArgumentException>(() => SqlServerRegistrationReporting.Create(options, _ => "synthetic", provider));
        Assert.Equal(0, provider.Calls);
    }

    [Fact]
    public async Task ConnectionFailureDoesNotEscapeCaptureAndCountersExposeLoss()
    {
        var provider = new UnavailableFactory();
        string? requestedName = null;
        var options = new RegistrationReportingOptions { Enabled = true, DeploymentId = "test", ConnectionStringName = "Reporting" };
        var reporting = SqlServerRegistrationReporting.Create(options, name =>
        {
            requestedName = name;
            return "synthetic secret";
        }, provider);
        try
        {
            Assert.Equal("Reporting", requestedName);
            Assert.True(reporting.Enabled);
            Assert.Equal(0, provider.Calls);
            Assert.Equal(ReportingProbeStatus.ConnectionUnavailable, await reporting.CheckAsync());
            Assert.Equal(ReportingCaptureStatus.InvalidEvent,
                reporting.Capture(Guid.NewGuid(), "other", DateTimeOffset.UtcNow, RegistrationOutcome.Allowed,
                    new RegistrationContext("private@example.org", scope: "original")));
            Assert.Equal(ReportingCaptureStatus.Queued,
                reporting.Capture(Guid.NewGuid(), "test", DateTimeOffset.UtcNow, RegistrationOutcome.Allowed));
        }
        finally
        {
            await reporting.DisposeAsync();
        }
        Assert.Equal(new ReportingCounters(0, 1, 0, 1), reporting.GetCounters());
        Assert.Equal(2, provider.Calls);
        Assert.Equal(ReportingCaptureStatus.Dropped,
            reporting.Capture(Guid.NewGuid(), "test", DateTimeOffset.UtcNow, RegistrationOutcome.Allowed));
        Assert.Equal(1, reporting.GetCounters().Dropped);
    }

    [Fact]
    public async Task ConfiguredAggregationIsBoundedAndCountsRepresentedLossOnOutage()
    {
        var provider = new UnavailableFactory();
        var reporting = SqlServerRegistrationReporting.Create(new RegistrationReportingOptions
        {
            Enabled = true, DeploymentId = "test", MaxRateLimitAggregationBuckets = 1,
            RateLimitAggregationSeconds = 300
        }, _ => "synthetic", provider);
        try
        {
            var time = DateTimeOffset.UtcNow;
            for (int i = 0; i < 500; i++)
                Assert.Equal(ReportingCaptureStatus.Queued, reporting.CaptureRateLimited("tenant-a", time));
            Assert.Equal(ReportingCaptureStatus.Dropped, reporting.CaptureRateLimited("tenant-b", time));
            Assert.Equal(ReportingCaptureStatus.InvalidEvent, reporting.CaptureRateLimited("", time));
            Assert.Equal(new ReportingAttemptCounters(0, 0, 1, 500), reporting.GetAttemptCounters());
        }
        finally { await reporting.DisposeAsync(); }
        Assert.Equal(new ReportingCounters(0, 1, 0, 1), reporting.GetCounters());
        Assert.Equal(new ReportingAttemptCounters(0, 500, 1, 0), reporting.GetAttemptCounters());
        Assert.Equal(1, provider.Calls);
    }

    private sealed class OtherProviderError : DbException
    {
        // A SQL-looking number / message from an unrelated provider is not
        // evidence of a SQL Server transaction rollback.
        public OtherProviderError() : base("1205 synthetic deadlock") { }
        public int Number => 1205;
    }

    [Fact]
    public void ReportingRetryOnlyRecognizesSqlServerProviderErrors()
    {
        Assert.False(SqlServerRegistrationEventSink.IsSqlServerDeadlock(new OtherProviderError()));
    }

    [Fact]
    public async Task InvalidOrCancelledReportingBatchNeverOpensConnection()
    {
        int calls = 0;
        var writer = new SqlServerRegistrationEventSink(() =>
        {
            calls++;
            throw new InvalidOperationException("Unexpected connection");
        }, "test");
        var entry = new RegistrationEvent(Guid.NewGuid(), "test", DateTimeOffset.UtcNow, RegistrationOutcome.Allowed);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => writer.RecordBatchAsync(Array.Empty<RegistrationEvent>()));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => writer.RecordBatchAsync(Enumerable.Repeat(entry, 65).ToArray()));
        await Assert.ThrowsAsync<ArgumentException>(() => writer.RecordBatchAsync(new[] { entry, null! }));
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => writer.RecordBatchAsync(new[] { entry }, cancelled.Token));
        Assert.Equal(0, calls);
    }

    private sealed class WaitingSink : IRegistrationEventSink
    {
        internal readonly TaskCompletionSource<bool> Started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async Task RecordAsync(RegistrationEvent entry, CancellationToken cancellationToken = default)
        {
            Started.TrySetResult(true);
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
        }
    }

    [Fact]
    public async Task ConfiguredShutdownDeadlineCancelsActiveWriteAndCountsAbandonedQueue()
    {
        var sink = new WaitingSink();
        var buffer = new BufferedRegistrationEventSink(sink, 2, TimeSpan.FromSeconds(30), TimeSpan.FromMilliseconds(100));
        RegistrationEvent Event() => new(Guid.NewGuid(), "test", DateTimeOffset.UtcNow, RegistrationOutcome.Allowed);
        try
        {
            Assert.True(buffer.TryEnqueue(Event()));
            await sink.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(buffer.TryEnqueue(Event()));
            Assert.True(buffer.TryEnqueue(Event()));
        }
        finally
        {
            await buffer.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        }
        Assert.Equal(1, buffer.Failed);
        Assert.Equal(2, buffer.Dropped);
        Assert.Equal(0, buffer.Written);
        // Multiple shutdown calls are safe.
        await buffer.DisposeAsync();
    }
}
