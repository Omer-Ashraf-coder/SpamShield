using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace SpamShield.Events;

/// <summary>Bounded best-effort asynchronous dispatcher; never call the durable sink on the signup thread.</summary>
public sealed class BufferedRegistrationEventSink : IAsyncDisposable
{
    private readonly object _gate = new object();
    private readonly Queue<RegistrationEvent> _queue = new Queue<RegistrationEvent>();
    private readonly Queue<RegistrationEvent> _limited = new Queue<RegistrationEvent>();
    private readonly SemaphoreSlim _ready = new SemaphoreSlim(0);
    private readonly IRegistrationEventSink _sink;
    private readonly int _capacity;
    private readonly IRegistrationEventBatchSink? _batchSink;
    private readonly int _maxBatchSize;
    private bool _preferLimited;
    private readonly TimeSpan _writeTimeout;
    private readonly Task _worker;
    private readonly TimeSpan? _shutdownTimeout;
    private readonly CancellationTokenSource _shutdown = new CancellationTokenSource();
    private bool _closed;
    private long _dropped;
    private long _failed;
    private long _written;
    private long _droppedAttempts;
    private long _failedAttempts;
    private long _writtenAttempts;

    public BufferedRegistrationEventSink(IRegistrationEventSink sink, int capacity = 1024, TimeSpan? writeTimeout = null)
        : this(sink, capacity, writeTimeout, null) { }

    /// <summary>Optional shutdown deadline; queued reports after the deadline are counted as dropped.</summary>
    public BufferedRegistrationEventSink(IRegistrationEventSink sink, int capacity, TimeSpan? writeTimeout, TimeSpan? shutdownTimeout)
        : this(sink, capacity, writeTimeout, shutdownTimeout, 1) { }

    /// <summary>Drain available entries in bounded batches when the sink supports atomic batches.</summary>
    public BufferedRegistrationEventSink(IRegistrationEventSink sink, int capacity, TimeSpan? writeTimeout,
        TimeSpan? shutdownTimeout, int maxBatchSize)
    {
        _sink = sink ?? throw new ArgumentNullException(nameof(sink));
        if (capacity < 1 || capacity > 100_000) throw new ArgumentOutOfRangeException(nameof(capacity));
        if (maxBatchSize < 1 || maxBatchSize > 64) throw new ArgumentOutOfRangeException(nameof(maxBatchSize));
        _batchSink = sink as IRegistrationEventBatchSink;
        _maxBatchSize = _batchSink != null ? maxBatchSize : 1;
        _capacity = capacity;
        _writeTimeout = writeTimeout ?? TimeSpan.FromSeconds(5);
        if (_writeTimeout <= TimeSpan.Zero || _writeTimeout > TimeSpan.FromMinutes(1)) throw new ArgumentOutOfRangeException(nameof(writeTimeout));
        if (shutdownTimeout.HasValue && (shutdownTimeout.Value <= TimeSpan.Zero || shutdownTimeout.Value > TimeSpan.FromMinutes(1)))
            throw new ArgumentOutOfRangeException(nameof(shutdownTimeout));
        _shutdownTimeout = shutdownTimeout;
        _worker = Task.Run(DrainAsync);
    }

    public long Dropped => Interlocked.Read(ref _dropped);
    public long Failed => Interlocked.Read(ref _failed);
    public long Written => Interlocked.Read(ref _written);
    // A rate-limit receipt can represent many attempts. Observe both dimensions.
    public long DroppedAttempts => Interlocked.Read(ref _droppedAttempts);
    public long FailedAttempts => Interlocked.Read(ref _failedAttempts);
    public long WrittenAttempts => Interlocked.Read(ref _writtenAttempts);

    /// <summary>False means reporting was dropped, NOT that admission was denied.</summary>
    public bool TryEnqueue(RegistrationEvent entry)
    {
        if (entry is null) throw new ArgumentNullException(nameof(entry));
        lock (_gate)
        {
            var queue = entry.Outcome == RegistrationOutcome.RateLimited ? _limited : _queue;
            int limit = entry.Outcome == RegistrationOutcome.RateLimited ? Math.Max(1, _capacity / 4) : _capacity;
            if (_closed || queue.Count >= limit)
            {
                Interlocked.Increment(ref _dropped);
                Interlocked.Add(ref _droppedAttempts, entry.RepresentedAttempts);
                return false;
            }
            queue.Enqueue(entry);
            _ready.Release();
            return true;
        }
    }

    private async Task DrainAsync()
    {
        using var shutdown = _shutdown;
        while (true)
        {
            await _ready.WaitAsync().ConfigureAwait(false);
            List<RegistrationEvent> entries;
            lock (_gate)
            {
                if (_shutdown.IsCancellationRequested)
                {
                    Interlocked.Add(ref _dropped, _queue.Count + _limited.Count);
                    long attempts = 0;
                    foreach (var abandoned in _queue) attempts += abandoned.RepresentedAttempts;
                    foreach (var abandoned in _limited) attempts += abandoned.RepresentedAttempts;
                    Interlocked.Add(ref _droppedAttempts, attempts);
                    _queue.Clear();
                    _limited.Clear();
                    return;
                }
                if (_queue.Count == 0 && _limited.Count == 0 && _closed) return;
                entries = new List<RegistrationEvent>(_maxBatchSize) { TakeNext() };
                // Each queued event owns one signal. Do not consume the shutdown signal.
                while (entries.Count < _maxBatchSize && (_queue.Count > 0 || _limited.Count > 0) && _ready.Wait(0))
                    entries.Add(TakeNext());
            }
            long attemptsInBatch = 0;
            foreach (var entry in entries) attemptsInBatch += entry.RepresentedAttempts;
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(_shutdown.Token);
                timeout.CancelAfter(_writeTimeout);
                if (entries.Count > 1)
                    await _batchSink!.RecordBatchAsync(entries.AsReadOnly(), timeout.Token).ConfigureAwait(false);
                else
                    await _sink.RecordAsync(entries[0], timeout.Token).ConfigureAwait(false);
                Interlocked.Add(ref _written, entries.Count);
                Interlocked.Add(ref _writtenAttempts, attemptsInBatch);
            }
            catch (Exception)
            {
                // No exception payloads or contact data in reporting diagnostics.
                // A failed or uncertain commit is not retried automatically.
                Interlocked.Add(ref _failed, entries.Count);
                Interlocked.Add(ref _failedAttempts, attemptsInBatch);
            }
        }
    }

    // Alternate when both queues have work so a sustained detail burst cannot starve
    // rate-limit summaries (or the reverse). Called only under _gate.
    private RegistrationEvent TakeNext()
    {
        bool limited = _limited.Count > 0 && (_preferLimited || _queue.Count == 0);
        _preferLimited = !limited;
        return limited ? _limited.Dequeue() : _queue.Dequeue();
    }

    /// <summary>Drains admitted work. The underlying sink must honor cancellation and bound its own I/O.</summary>
    public async ValueTask DisposeAsync()
    {
        lock (_gate)
        {
            if (!_closed)
            {
                _closed = true;
                if (_shutdownTimeout.HasValue) _shutdown.CancelAfter(_shutdownTimeout.Value);
                _ready.Release();
            }
        }
        await _worker.ConfigureAwait(false);
    }
}
