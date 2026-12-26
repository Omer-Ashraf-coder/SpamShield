using SpamShield.Events;

namespace SpamShield.SqlServer;

/// <summary>Process-local, bounded aggregation for one trusted observation per rate-limited attempt.
/// It never opens SQL. Flushes emit immutable detail-free receipts with their own stable batch IDs.</summary>
internal sealed class RateLimitReportingBatcher : IAsyncDisposable
{
    private const int MaxRepresentedAttempts = 1_000_000;
    private readonly object _gate = new();
    private readonly Dictionary<(string Scope, DateTimeOffset Hour), Batch> _batches = new();
    private readonly Func<RegistrationEvent, bool> _enqueue;
    private readonly int _maxBuckets;
    private readonly PeriodicTimer _timer;
    private readonly Task _worker;
    private bool _closed;
    private long _unbatchedDropped;
    private long _pending;

    private sealed class Batch
    {
        public Batch(DateTimeOffset time) => Time = time;
        public Guid Id { get; } = Guid.NewGuid();
        public DateTimeOffset Time { get; }
        public int Count { get; set; }
    }

    internal RateLimitReportingBatcher(Func<RegistrationEvent, bool> enqueue, int maxBuckets, TimeSpan interval)
    {
        _enqueue = enqueue ?? throw new ArgumentNullException(nameof(enqueue));
        if (maxBuckets < 1 || maxBuckets > 4096) throw new ArgumentOutOfRangeException(nameof(maxBuckets));
        if (interval < TimeSpan.FromSeconds(1) || interval > TimeSpan.FromMinutes(5))
            throw new ArgumentOutOfRangeException(nameof(interval));
        _maxBuckets = maxBuckets;
        _timer = new PeriodicTimer(interval);
        _worker = Task.Run(RunAsync);
    }

    internal long UnbatchedDroppedAttempts => Interlocked.Read(ref _unbatchedDropped);
    internal long PendingAttempts => Interlocked.Read(ref _pending);

    internal bool TryAdd(string trustedScope, DateTimeOffset time)
    {
        RegistrationEvent.ValidateScope(trustedScope);
        time = time.ToUniversalTime();
        var hour = new DateTimeOffset(time.Year, time.Month, time.Day, time.Hour, 0, 0, TimeSpan.Zero);
        var key = (Scope: trustedScope, Hour: hour);
        lock (_gate)
        {
            if (_closed)
            {
                Interlocked.Increment(ref _unbatchedDropped);
                return false;
            }

            if (!_batches.TryGetValue(key, out var batch))
            {
                if (_batches.Count >= _maxBuckets)
                {
                    Interlocked.Increment(ref _unbatchedDropped);
                    return false;
                }
                batch = new Batch(time);
                _batches.Add(key, batch);
            }
            batch.Count++;
            Interlocked.Increment(ref _pending);
            if (batch.Count < MaxRepresentedAttempts) return true;

            // Bound even a sustained flood with a full batch. The enqueue is an
            // in-memory, bounded operation; never dispatch SQL while holding this lock.
            _batches.Remove(key);
            return Emit(key.Scope, batch);
        }
    }

    private bool Emit(string scope, Batch batch)
    {
        Interlocked.Add(ref _pending, -batch.Count);
        return _enqueue(new RegistrationEvent(batch.Id, scope, batch.Time, RegistrationOutcome.RateLimited,
            representedAttempts: batch.Count));
    }

    internal void Flush()
    {
        lock (_gate) FlushLocked();
    }

    private void FlushLocked()
    {
        foreach (var pair in _batches)
            Emit(pair.Key.Scope, pair.Value);
        _batches.Clear();
    }

    private async Task RunAsync()
    {
        while (await _timer.WaitForNextTickAsync().ConfigureAwait(false))
            Flush();
    }

    public async ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (!_closed)
            {
                _closed = true;
                _timer.Dispose();
                FlushLocked();
            }
        }
        await _worker.ConfigureAwait(false);
    }
}
