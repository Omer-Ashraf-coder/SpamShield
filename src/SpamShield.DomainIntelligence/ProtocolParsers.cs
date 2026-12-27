using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace SpamShield.DomainIntelligence;

internal static class JsonFields
{
    public static bool Try(JsonElement element, string name, out JsonElement value)
    {
        if (element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out value))
            return true;
        value = default;
        return false;
    }

    public static string? String(JsonElement element, string name) =>
        Try(element, name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    public static int? Int(JsonElement element, string name) =>
        Try(element, name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out var number)
            ? number : null;
}

internal static class RdapProtocol
{
    public static Dictionary<string, Uri> ParseBootstrap(JsonElement root)
    {
        var map = new Dictionary<string, Uri>(StringComparer.Ordinal);
        if (!JsonFields.Try(root, "services", out var services) || services.ValueKind != JsonValueKind.Array)
            return map;

        foreach (var service in services.EnumerateArray())
        {
            if (service.ValueKind != JsonValueKind.Array || service.GetArrayLength() != 2 ||
                service[0].ValueKind != JsonValueKind.Array || service[1].ValueKind != JsonValueKind.Array)
                continue;

            Uri? endpoint = null;
            foreach (var candidate in service[1].EnumerateArray())
            {
                if (candidate.ValueKind == JsonValueKind.String &&
                    Uri.TryCreate(candidate.GetString(), UriKind.Absolute, out var parsed) && SafeEndpoint(parsed))
                {
                    endpoint = parsed;
                    break;
                }
            }
            if (endpoint == null) continue;
            foreach (var suffix in service[0].EnumerateArray())
            {
                if (suffix.ValueKind != JsonValueKind.String) continue;
                var value = suffix.GetString();
                var normalized = DomainNames.Normalize("prefix." + value);
                if (normalized != null && !string.IsNullOrEmpty(value))
                    map.TryAdd(normalized.Substring("prefix.".Length), endpoint);
            }
        }
        return map;
    }

    private static bool SafeEndpoint(Uri uri) =>
        uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort &&
        uri.HostNameType == UriHostNameType.Dns && DomainNames.Normalize(uri.IdnHost) != null &&
        uri.UserInfo.Length == 0 && uri.Query.Length == 0 && uri.Fragment.Length == 0;

    public static (Uri Uri, string RegisteredDomain)? LookupUri(IReadOnlyDictionary<string, Uri> map, string domain)
    {
        // RFC 9224 longest label-wise suffix match; never use user input as a host or base URI.
        for (int i = 0; i < domain.Length; i++)
        {
            if (i > 0 && domain[i - 1] != '.') continue;
            string suffix = domain.Substring(i);
            if (!map.TryGetValue(suffix, out var endpoint)) continue;
            var registeredDomain = PublicSuffixRules.RegisteredDomain(domain, suffix.Count(c => c == '.') + 1);
            if (registeredDomain == null) return null;
            var uri = new UriBuilder(endpoint)
            {
                Path = endpoint.AbsolutePath.TrimEnd('/') + "/domain/" + Uri.EscapeDataString(registeredDomain)
            }.Uri;
            return (uri, registeredDomain);
        }
        return null;
    }

    public static DateTimeOffset? RegistrationDate(JsonElement root, string domain)
    {
        if (!string.Equals(JsonFields.String(root, "objectClassName"), "domain", StringComparison.OrdinalIgnoreCase) ||
            DomainNames.Normalize(JsonFields.String(root, "ldhName")) != domain ||
            !JsonFields.Try(root, "events", out var events) || events.ValueKind != JsonValueKind.Array)
            return null;

        DateTimeOffset? earliest = null;
        foreach (var item in events.EnumerateArray())
        {
            if (!string.Equals(JsonFields.String(item, "eventAction"), "registration", StringComparison.OrdinalIgnoreCase))
                continue;
            if (JsonFields.Try(item, "eventDate", out var date) && date.ValueKind == JsonValueKind.String &&
                date.TryGetDateTimeOffset(out var parsed) && (!earliest.HasValue || parsed < earliest.Value))
                earliest = parsed;
        }
        return earliest;
    }
}

internal enum DnsStatus { Unknown, Nonexistent, Success }
internal sealed class DnsAnswer
{
    public DnsAnswer(DnsStatus status, IReadOnlyList<string>? records = null)
    {
        Status = status;
        Records = records ?? Array.Empty<string>();
    }
    public DnsStatus Status { get; }
    public IReadOnlyList<string> Records { get; }
}

internal static class DnsProtocol
{
    private sealed class Record
    {
        public Record(string name, int type, string data) { Name = name; Type = type; Data = data; }
        public string Name { get; }
        public int Type { get; }
        public string Data { get; }
    }

    public static DnsAnswer Parse(JsonElement root, string domain, int queryType)
    {
        if (!JsonFields.Try(root, "TC", out var truncated) || truncated.ValueKind != JsonValueKind.False ||
            !JsonFields.Try(root, "Question", out var question) || question.ValueKind != JsonValueKind.Array ||
            question.GetArrayLength() != 1 ||
            NormalizeDnsName(JsonFields.String(question[0], "name")) != domain ||
            JsonFields.Int(question[0], "type") != queryType)
            return new DnsAnswer(DnsStatus.Unknown);

        var status = JsonFields.Int(root, "Status");
        if (status == 3) return new DnsAnswer(DnsStatus.Nonexistent);
        if (status != 0) return new DnsAnswer(DnsStatus.Unknown);

        if (!JsonFields.Try(root, "Answer", out var answer))
            return new DnsAnswer(DnsStatus.Success);
        if (answer.ValueKind != JsonValueKind.Array) return new DnsAnswer(DnsStatus.Unknown);

        var records = new List<Record>();
        foreach (var item in answer.EnumerateArray())
        {
            var owner = NormalizeDnsName(JsonFields.String(item, "name"));
            var type = JsonFields.Int(item, "type");
            var data = JsonFields.String(item, "data");
            if (owner == null || !type.HasValue || data == null) return new DnsAnswer(DnsStatus.Unknown);
            records.Add(new Record(owner, type.Value, data));
        }

        // A CNAME may carry the requested RRset at its target. Ignore unrelated answers.
        var followed = new HashSet<string>(StringComparer.Ordinal);
        var current = domain;
        for (int step = 0; step < 16; step++)
        {
            if (!followed.Add(current)) return new DnsAnswer(DnsStatus.Unknown);
            var matching = records.Where(r => r.Name == current && r.Type == queryType).Select(r => r.Data).ToArray();
            var aliases = records.Where(r => r.Name == current && r.Type == 5).Select(r => r.Data).ToArray();
            if (matching.Length > 0)
                return aliases.Length > 0 ? new DnsAnswer(DnsStatus.Unknown) : new DnsAnswer(DnsStatus.Success, matching);
            if (aliases.Length == 0)
                return step == 0 ? new DnsAnswer(DnsStatus.Success) : new DnsAnswer(DnsStatus.Unknown);
            if (aliases.Length != 1) return new DnsAnswer(DnsStatus.Unknown);
            var target = NormalizeDnsName(aliases[0]);
            if (target == null) return new DnsAnswer(DnsStatus.Unknown);
            current = target;
        }
        return new DnsAnswer(DnsStatus.Unknown);
    }

    public static string? NormalizeDnsName(string? value) =>
        DomainNames.Normalize(value != null && value.EndsWith(".", StringComparison.Ordinal)
            ? value.Substring(0, value.Length - 1) : value);

    public static MailRoutingStatus ClassifyMx(IReadOnlyList<string> records)
    {
        int nullMx = 0;
        int ordinary = 0;
        foreach (var raw in records)
        {
            var parts = raw.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length != 2 || !ushort.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var priority))
                return MailRoutingStatus.Unknown;
            if (parts[1] == "." && priority == 0) nullMx++;
            else if (NormalizeDnsName(parts[1]) != null) ordinary++;
            else return MailRoutingStatus.Unknown;
        }
        if (nullMx == 1 && ordinary == 0) return MailRoutingStatus.NullMx;
        return ordinary > 0 && nullMx == 0 ? MailRoutingStatus.ExplicitMx : MailRoutingStatus.Unknown;
    }

    public static bool HasAddress(DnsAnswer answer, AddressFamily family) =>
        answer.Status == DnsStatus.Success &&
        answer.Records.Any(value => IPAddress.TryParse(value, out var ip) && ip.AddressFamily == family);
}
