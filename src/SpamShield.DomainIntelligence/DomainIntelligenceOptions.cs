namespace SpamShield.DomainIntelligence;

public sealed class DomainIntelligenceOptions
{
    public bool EnableRdap { get; set; } = true;
    public bool EnableDns { get; set; } = true;
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(3);
    public TimeSpan CacheLifetime { get; set; } = TimeSpan.FromMinutes(10);
    public int MaxCachedDomains { get; set; } = 4096;
    public int MaxConcurrentLookups { get; set; } = 8;
    public int MaxLookupsPerMinute { get; set; } = 60;
}
