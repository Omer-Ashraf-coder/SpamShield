using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Mail;
using System.Reflection;

namespace SpamShield;

public static class DomainNames
{
    public static string? Normalize(string? value)
    {
        if (string.IsNullOrEmpty(value) || value!.Length > 253 || value.EndsWith(".", StringComparison.Ordinal))
            return null;
        string ascii;
        try { ascii = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(value).ToLowerInvariant(); }
        catch (ArgumentException) { return null; }

        if (ascii.Length > 253) return null;
        var labels = ascii.Split('.');
        if (labels.Length < 2) return null;
        foreach (var label in labels)
        {
            if (label.Length < 1 || label.Length > 63 || label[0] == '-' || label[label.Length - 1] == '-')
                return null;
            foreach (var c in label)
                if (!(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-') return null;
        }
        // TLDs cannot be entirely numeric.
        bool allDigits = true;
        foreach (var c in labels[labels.Length - 1])
            if (c < '0' || c > '9') allDigits = false;
        return allDigits ? null : ascii;
    }
}

internal enum EmailStatus { Valid, Missing, Invalid, Unusual }

internal static class EmailSyntax
{
    private const string DotAtomSpecials = "!#$%&'*+-/=?^_`{|}~";

    public static (EmailStatus Status, string? Domain) Check(string? email)
    {
        if (email is null) return (EmailStatus.Missing, null);
        if (email.Length > 254 || email.IndexOfAny(new[] { '\r', '\n', '\0' }) >= 0)
            return (EmailStatus.Invalid, null);
        if (string.IsNullOrWhiteSpace(email)) return (EmailStatus.Missing, null);
        var value = email.Trim();

        var at = value.LastIndexOf('@');
        if (at <= 0 || at > 64 || at == value.Length - 1)
            return (EmailStatus.Invalid, null);

        var local = value.Substring(0, at);
        var domain = DomainNames.Normalize(value.Substring(at + 1));
        if (domain is null) return (EmailStatus.Invalid, null);
        bool ordinary = true;
        foreach (var c in local)
            if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9')
                && c != '.' && DotAtomSpecials.IndexOf(c) < 0)
                ordinary = false;

        if (ordinary)
        {
            if (local.StartsWith(".", StringComparison.Ordinal) || local.EndsWith(".", StringComparison.Ordinal)
                || local.Contains("..", StringComparison.Ordinal))
                return (EmailStatus.Invalid, null);
            return (EmailStatus.Valid, domain);
        }

        // Unusual but parseable addresses (quoted or international local parts) merit review,
        // while display names and multiple addresses are not valid registration field values.
        try
        {
            var parsed = new MailAddress(value);
            return parsed.DisplayName.Length == 0 && string.Equals(parsed.Address, value, StringComparison.Ordinal)
                ? (EmailStatus.Unusual, domain)
                : (EmailStatus.Invalid, null);
        }
        catch (FormatException) { return (EmailStatus.Invalid, null); }
    }
}

internal sealed class DomainCatalog
{
    private static readonly Lazy<HashSet<string>> Bundled = new Lazy<HashSet<string>>(LoadBundled);
    private readonly HashSet<string> _additional;
    private readonly HashSet<string> _allowed;
    private readonly HashSet<string> _families;

    public DomainCatalog(ShieldOptions options)
    {
        _additional = NormalizeConfigured(options.AdditionalDisposableDomains);
        _allowed = NormalizeConfigured(options.AllowedDisposableDomains);
        _families = NormalizeConfigured(options.WatchDomainFamilies);
        _ = Bundled.Value; // Fail at startup rather than on the first registration.
    }

    public bool IsDisposable(string domain)
    {
        if (_allowed.Contains(domain)) return false;
        var suffix = domain;
        while (suffix.Contains(".", StringComparison.Ordinal))
        {
            if (_additional.Contains(suffix) || Bundled.Value.Contains(suffix)) return true;
            suffix = suffix.Substring(suffix.IndexOf('.') + 1);
        }
        return false;
    }

    public bool IsRelated(string domain)
    {
        // Intentionally opt-in: watch only a specifically configured name family.
        // Match the domain itself, not arbitrary substrings or a generic numeric label.
        if (_allowed.Contains(domain)) return false;
        int firstDot = domain.IndexOf('.');
        if (firstDot < 1) return false;
        int end = firstDot;
        while (end > 0 && domain[end - 1] >= '0' && domain[end - 1] <= '9') end--;
        if (end == 0 || end == firstDot) return false;
        return _families.Contains(domain.Substring(0, end) + domain.Substring(firstDot));
    }

    private static HashSet<string> NormalizeConfigured(IEnumerable<string> values)
    {
        if (values is null) throw new ArgumentNullException(nameof(values));
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var value in values)
            result.Add(DomainNames.Normalize(value) ??
                throw new ArgumentException("Configured domains must be valid fully qualified domain names."));
        return result;
    }

    private static HashSet<string> LoadBundled()
    {
        var domains = new HashSet<string>(StringComparer.Ordinal);
        using var stream = typeof(DomainCatalog).GetTypeInfo().Assembly.GetManifestResourceStream("SpamShield.DisposableDomains")
            ?? throw new InvalidOperationException("Bundled domain database is missing.");
        using var reader = new StreamReader(stream);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            var domain = DomainNames.Normalize(line.Trim());
            if (domain != null) domains.Add(domain);
        }
        if (domains.Count < 1000) throw new InvalidOperationException("Bundled domain database is incomplete.");
        return domains;
    }
}

/// <summary>Normalize domain identity while preserving mailbox local-part spelling. Not an ownership check.</summary>
public static class EmailAddresses
{
    public static string? Normalize(string? value)
    {
        var (status, domain) = EmailSyntax.Check(value);
        if (status != EmailStatus.Valid && status != EmailStatus.Unusual) return null;
        var trimmed = value!.Trim();
        return trimmed.Substring(0, trimmed.LastIndexOf('@')) + "@" + domain;
    }
}
