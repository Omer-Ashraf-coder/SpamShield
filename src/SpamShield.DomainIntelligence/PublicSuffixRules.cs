namespace SpamShield.DomainIntelligence;

/// <summary>Registry suffix boundaries from a bundled ICANN Public Suffix List snapshot.</summary>
internal sealed class PublicSuffixRules
{
    private static readonly Lazy<PublicSuffixRules> Bundled = new Lazy<PublicSuffixRules>(Load);
    private readonly HashSet<string> _exact = new HashSet<string>(StringComparer.Ordinal);
    private readonly HashSet<string> _wildcard = new HashSet<string>(StringComparer.Ordinal);
    private readonly HashSet<string> _exception = new HashSet<string>(StringComparer.Ordinal);

    private static PublicSuffixRules Load()
    {
        using var stream = typeof(PublicSuffixRules).Assembly.GetManifestResourceStream("SpamShield.DomainIntelligence.PublicSuffixList")
            ?? throw new InvalidOperationException("Missing bundled public suffix list.");
        using var reader = new StreamReader(stream);
        var rules = new PublicSuffixRules();
        bool icann = false;
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            line = line.Trim();
            if (line == "// ===BEGIN ICANN DOMAINS===") { icann = true; continue; }
            if (line == "// ===END ICANN DOMAINS===") break;
            if (!icann || line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal)) continue;
            var set = rules._exact;
            if (line.StartsWith("!", StringComparison.Ordinal)) { set = rules._exception; line = line.Substring(1); }
            else if (line.StartsWith("*.", StringComparison.Ordinal)) { set = rules._wildcard; line = line.Substring(2); }
            // Reuse the detector's IDN normalization, including single-label suffixes.
            var normalized = DomainNames.Normalize("x." + line);
            if (normalized != null) set.Add(normalized.Substring(2));
        }
        return rules;
    }

    internal static string? RegisteredDomain(string normalizedDomain, int registrySuffixLabels)
    {
        var rules = Bundled.Value;
        var labels = normalizedDomain.Split('.');
        int suffixLabels = 1; // Public Suffix List implicit "*" rule.
        for (int i = 0; i < labels.Length; i++)
        {
            string suffix = string.Join(".", labels, i, labels.Length - i);
            int length = labels.Length - i;
            if (rules._exception.Contains(suffix))
            {
                suffixLabels = length - 1;
                break;
            }
            if (rules._exact.Contains(suffix)) suffixLabels = Math.Max(suffixLabels, length);
            if (i > 0 && rules._wildcard.Contains(suffix)) suffixLabels = Math.Max(suffixLabels, length + 1);
        }
        // A more specific IANA RDAP delegation must not be queried as a registered domain.
        suffixLabels = Math.Max(suffixLabels, registrySuffixLabels);
        return labels.Length > suffixLabels
            ? string.Join(".", labels, labels.Length - suffixLabels - 1, suffixLabels + 1) : null;
    }
}
