using System.Data.Common;
using System.Net;
using SpamShield.Verification;
using Xunit;

namespace SpamShield.Tests;

public sealed class StorageDiagnosticsTests
{
    private sealed class SyntheticDatabaseException : DbException
    {
        internal SyntheticDatabaseException() : base("Synthetic private detail") { }
    }

    private sealed class FailingStore : IVerificationGuardStore
    {
        public VerificationAdmission TryReserve(VerificationReservation reservation) => throw new SyntheticDatabaseException();
        public VerificationFeedbackStatus RecordInvalidRecipient(Guid permitId, string recipientFingerprint, DateTimeOffset now) =>
            throw new TimeoutException("Synthetic private detail");
    }

    [Fact]
    public void KnownProviderFailuresFailClosedWithCategoricalDiagnostics()
    {
        var diagnostics = new List<StorageDiagnostic>();
        var guard = new VerificationGuard(new VerificationGuardOptions { OnStorageFailure = diagnostics.Add }, new FailingStore(), System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        Assert.Equal(VerificationDecision.StoreUnavailable, guard.TryAcquire(
            new VerificationRequest("member@example.org", IPAddress.Parse("192.0.2.1"))).Decision);
        Assert.Equal(VerificationFeedbackStatus.StoreUnavailable, guard.RecordDelivery(Guid.NewGuid(),
            "member@example.org", "default", VerificationDeliveryOutcome.PermanentRecipientNotFound));
        Assert.Collection(diagnostics,
            d => { Assert.Equal(StorageOperation.GuardAdmission, d.Operation); Assert.Equal(StorageFailureKind.Database, d.Kind); },
            d => { Assert.Equal(StorageOperation.GuardFeedback, d.Operation); Assert.Equal(StorageFailureKind.Timeout, d.Kind); });
    }

    [Fact]
    public void BrokenDiagnosticObserverCannotAuthorizeSend()
    {
        var guard = new VerificationGuard(new VerificationGuardOptions
        {
            OnStorageFailure = _ => throw new InvalidOperationException("Synthetic observer failure")
        }, new FailingStore(), System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
        Assert.False(guard.TryAcquire(new VerificationRequest("member@example.org",
            IPAddress.Parse("192.0.2.1"))).CanSend);
    }
}
