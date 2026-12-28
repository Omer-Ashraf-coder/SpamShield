using System;
using System.Data.Common;
using System.IO;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

[assembly: InternalsVisibleTo("SpamShield.VerificationGuard")]
[assembly: InternalsVisibleTo("SpamShield.Challenges")]
[assembly: InternalsVisibleTo("SpamShield.SendGrid")]
[assembly: InternalsVisibleTo("SpamShield.SqlServer")]
[assembly: InternalsVisibleTo("SpamShield.Turnstile")]

namespace SpamShield;

public enum StorageFailureKind { Timeout, Database, InvalidState, Io, Configuration, DatabaseClockRegression }
public enum StorageOperation { GuardAdmission, GuardFeedback, ChallengeIssue, ChallengeVerify, SqlGuard,
    SqlChallenge, SqlIndexedGuard, SendGridDispatchLookup, TurnstileReplay }

/// <summary>Safe telemetry: never contains exception text, request values, secrets or database identifiers.</summary>
public sealed class StorageDiagnostic
{
    internal StorageDiagnostic(StorageOperation operation, StorageFailureKind kind)
    { Operation = operation; Kind = kind; }
    public StorageOperation Operation { get; }
    public StorageFailureKind Kind { get; }
}

internal static class StorageFailures
{
    internal static bool IsKnown(Exception ex) =>
        ex is TimeoutException or DbException or InvalidDataException or IOException or InvalidOperationException or
            ArgumentException or FormatException or OverflowException or CryptographicException;

    internal static void Report(Action<StorageDiagnostic>? observer, StorageOperation operation, Exception exception)
    {
        if (observer == null) return;
        var kind = exception switch
        {
            DatabaseClockRegressionException => StorageFailureKind.DatabaseClockRegression,
            TimeoutException => StorageFailureKind.Timeout,
            DbException => StorageFailureKind.Database,
            InvalidDataException or FormatException or OverflowException or CryptographicException => StorageFailureKind.InvalidState,
            IOException => StorageFailureKind.Io,
            _ => StorageFailureKind.Configuration
        };
        // Diagnostics must not alter the fail-closed result. Observers should be bounded and
        // nonthrowing; they receive no exception object or sensitive context.
        try { observer(new StorageDiagnostic(operation, kind)); }
        catch (Exception) { /* observational callback failure cannot authorize a protected action */ }
    }
}

// A shared SQL transaction may land on a slightly slower database clock after failover.
// Never move effective time backwards or extend its tolerance indefinitely.
internal static class DatabaseClock
{
    internal static DateTimeOffset Normalize(DateTimeOffset last, DateTimeOffset observed)
    {
        if (observed >= last) return observed;
        if (last - observed <= TimeSpan.FromSeconds(1)) return last;
        throw new DatabaseClockRegressionException();
    }
}

internal sealed class DatabaseClockRegressionException : IOException
{
    internal DatabaseClockRegressionException() : base("Database clock moved backwards beyond tolerance.") { }
}
