using System;
using System.Threading;
using System.Threading.Tasks;

namespace SpamShield;

/// <summary>Information about domain-level mail routing, not proof of mailbox existence.</summary>
public enum MailRoutingStatus
{
    Unknown,
    ExplicitMx,
    ImplicitAddressRoute,
    NullMx,
    DomainNotFound,
    NoMailRoute
}

public sealed class DomainIntelligenceResult
{
    public DomainIntelligenceResult(DateTimeOffset? domainCreatedAt = null,
        MailRoutingStatus mailRouting = MailRoutingStatus.Unknown)
    {
        DomainCreatedAt = domainCreatedAt;
        MailRouting = mailRouting;
    }

    public static DomainIntelligenceResult Unknown { get; } = new DomainIntelligenceResult();
    public DateTimeOffset? DomainCreatedAt { get; }
    public MailRoutingStatus MailRouting { get; }
}

/// <summary>
/// Receives only a normalized domain. Implementations must translate unavailable information to Unknown
/// and honor caller cancellation. Do not pass full addresses, phone numbers or other registration data.
/// </summary>
public interface IDomainIntelligenceProvider
{
    Task<DomainIntelligenceResult> LookupAsync(string domain, CancellationToken cancellationToken = default);
}
