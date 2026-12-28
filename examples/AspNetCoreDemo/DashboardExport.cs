using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using SpamShield.Events;

namespace SpamShield.Dashboard;

public enum DashboardExportStatus { Started, Completed, Refused, Busy, Aborted, Failed }

/// <summary>Server-side audit metadata, never raw contacts, filter text, tokens, or CSV contents.
/// Upsert by ExportId; a Started entry with no completion indicates an interrupted/unknown download.</summary>
public sealed record DashboardExportAudit(Guid ExportId, string Actor, DateTimeOffset StartedUtc,
    DateTimeOffset? FinishedUtc, string Kind, string Mode, DateTimeOffset FromUtc, DateTimeOffset UntilUtc,
    bool AllRetained, RegistrationOutcome? OutcomeFilter, int? MinimumRisk, int? MaximumRisk,
    int ReasonFilterCount, bool EmailDomainFilter, bool PhoneSuffixFilter, int Offset, int PageSize,
    long? RequestedRows, bool? IncludesContacts, long RowsWritten, DashboardExportStatus Status)
{
    public RegistrationContactDisclosure ContactDisclosure { get; init; } = RegistrationContactDisclosure.Unknown;
}

/// <summary>Explicit export authorization AND an audit writer. The writer must durably upsert by ExportId,
/// respect cancellation, and return only after committing. Use a private, access-controlled audit store.</summary>
public sealed class DashboardExportOptions
{
    public DashboardExportOptions(string authorizationPolicy, Func<DashboardExportAudit, CancellationToken, Task> writeAuditAsync)
    {
        if (string.IsNullOrWhiteSpace(authorizationPolicy))
            throw new ArgumentException("An explicit export authorization policy is required.", nameof(authorizationPolicy));
        AuthorizationPolicy = authorizationPolicy;
        WriteAuditAsync = writeAuditAsync ?? throw new ArgumentNullException(nameof(writeAuditAsync));
    }

    public string AuthorizationPolicy { get; }
    internal Func<DashboardExportAudit, CancellationToken, Task> WriteAuditAsync { get; }

    internal async Task<string?> AuthorizedActorAsync(HttpContext http, bool synthetic)
    {
        if (synthetic)
            return http.Connection.RemoteIpAddress != null && System.Net.IPAddress.IsLoopback(http.Connection.RemoteIpAddress)
                ? "synthetic-local-admin" : null;
        if (http.User.Identity?.IsAuthenticated != true) return null;
        var ids = http.User.FindAll(ClaimTypes.NameIdentifier).Select(c => c.Value).Distinct(StringComparer.Ordinal).ToArray();
        if (ids.Length == 0) ids = http.User.FindAll("sub").Select(c => c.Value).Distinct(StringComparer.Ordinal).ToArray();
        if (ids.Length != 1 || string.IsNullOrWhiteSpace(ids[0]) || ids[0].Length > 256 || ids[0].Any(char.IsControl))
            return null;
        var policy = await http.RequestServices.GetRequiredService<IAuthorizationPolicyProvider>()
            .GetPolicyAsync(AuthorizationPolicy);
        if (policy == null || policy.AuthenticationSchemes.Count != 0) return null;
        var allowed = await http.RequestServices.GetRequiredService<IAuthorizationService>()
            .AuthorizeAsync(http.User, http, policy.Requirements);
        return allowed.Succeeded ? ids[0] : null;
    }
}

// All export modes share one audit lifecycle and bounded per-process concurrency.
internal sealed class DashboardExportResult : IResult
{
    private static readonly object Gate = new();
    private static readonly HashSet<string> ActiveActors = new(StringComparer.Ordinal);
    private readonly IRegistrationReportReader reader;
    private readonly RegistrationReportQuery query;
    private readonly DashboardExportOptions options;
    private readonly string actor, kind, mode;
    private readonly long? maximum;

    internal DashboardExportResult(IRegistrationReportReader reader, RegistrationReportQuery query,
        DashboardExportOptions options, string actor, string kind, string mode, long? maximum)
    {
        this.reader = reader; this.query = query; this.options = options; this.actor = actor;
        this.kind = kind; this.mode = mode; this.maximum = maximum;
    }

    private static bool TryEnter(string actor)
    {
        lock (Gate)
        {
            if (ActiveActors.Count >= 2 || !ActiveActors.Add(actor)) return false;
            return true;
        }
    }

    public async Task ExecuteAsync(HttpContext http)
    {
        var audit = new DashboardExportAudit(Guid.NewGuid(), actor, DateTimeOffset.UtcNow, null, kind, mode,
            query.From, query.Until, query.AllRetained, query.Outcome, query.MinimumRisk, query.MaximumRisk,
            query.Reasons.Count, query.EmailDomain != null, query.PhoneLastFour != null,
            query.Offset, query.PageSize, maximum, kind == "analytics" ? false : null, 0, DashboardExportStatus.Started)
        { ContactDisclosure = kind == "analytics" ? RegistrationContactDisclosure.None : RegistrationContactDisclosure.Unknown };
        var logger = http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("SpamShield.DashboardExport");
        async Task<bool> RecordAsync(DashboardExportAudit entry)
        {
            // Independent of the browser's cancellation so disconnects can still be audited.
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                await options.WriteAuditAsync(entry, timeout.Token).WaitAsync(timeout.Token);
                return true;
            }
            catch (Exception)
            {
                logger.LogWarning("SpamShield export audit unavailable for {ExportId} ({Status}).", entry.ExportId, entry.Status);
                return false;
            }
        }
        if (!await RecordAsync(audit))
        {
            if (!http.RequestAborted.IsCancellationRequested)
                await Results.Text("Export unavailable. The audit log could not be saved.", statusCode: 503).ExecuteAsync(http);
            return;
        }

        bool entered = false;
        var status = DashboardExportStatus.Failed;
        long rows = 0;
        bool? includesContacts = audit.IncludesContacts;
        var disclosure = audit.ContactDisclosure;
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted);
        deadline.CancelAfter(TimeSpan.FromMinutes(10));
        var ct = deadline.Token;
        try
        {
            ct.ThrowIfCancellationRequested();
            entered = TryEnter(actor);
            if (!entered)
            {
                status = DashboardExportStatus.Busy;
                await Results.Text("Another export is running. Try again shortly.", statusCode: 429).ExecuteAsync(http);
                return;
            }
            bool contactFilter = query.EmailDomain != null || query.PhoneLastFour != null;
            if (kind == "registrations" && query.Outcome == RegistrationOutcome.RateLimited)
            {
                await Refuse("Rate limits are stored as counts. Export the chart data instead.");
                return;
            }
            if (reader is IRegistrationReportExportReader capable && !capable.CanExportContacts && contactFilter)
            {
                await Refuse("Contact search is not available.");
                return;
            }
            if (kind == "registrations" && mode != "page" && reader is IRegistrationReportExportReader exporter)
            {
                includesContacts = exporter.CanExportContacts;
                disclosure = DetermineDisclosure(includesContacts.Value);
                await using var source = exporter.ExportAsync(query, maximum, ct).GetAsyncEnumerator(ct);
                bool hasRow = await source.MoveNextAsync();
                SetHeaders("registrations");
                var buffer = new StringBuilder(RegistrationReportCsv.DetailHeader);
                int bufferedRows = 0;
                while (hasRow)
                {
                    ct.ThrowIfCancellationRequested();
                    buffer.Append(RegistrationReportCsv.DetailLine(source.Current, includesContacts.Value));
                    if (++bufferedRows >= 64 || buffer.Length >= 65536)
                    {
                        await http.Response.WriteAsync(buffer.ToString(), ct);
                        rows += bufferedRows;
                        buffer.Clear();
                        bufferedRows = 0;
                    }
                    hasRow = await source.MoveNextAsync();
                }
                if (buffer.Length > 0)
                {
                    await http.Response.WriteAsync(buffer.ToString(), ct);
                    rows += bufferedRows;
                }
            }
            else
            {
                var report = await reader.ReadAsync(query, ct);
                if (contactFilter && !report.CanSearchContacts)
                {
                    await Refuse("Contact search is not available.");
                    return;
                }
                string csv;
                long count;
                if (kind == "analytics")
                {
                    csv = RegistrationReportCsv.Analytics(report, query);
                    count = query.ResolveRetainedRange(report.EffectiveFrom).Buckets().LongCount();
                }
                else
                {
                    includesContacts = report.CanSearchContacts;
                    disclosure = DetermineDisclosure(includesContacts.Value);
                    if (mode != "page" && (report.HasMore || report.MatchingDetails.GetValueOrDefault() > report.Rows.Count))
                    {
                        await Refuse("Too many records. Narrow your filters to 1,000 records or fewer.");
                        return;
                    }
                    csv = mode == "page" ? RegistrationReportCsv.CurrentPage(report) : RegistrationReportCsv.Details(report);
                    count = report.Rows.Count;
                }
                SetHeaders(kind);
                await http.Response.WriteAsync(csv, ct);
                rows = count;
            }
            ct.ThrowIfCancellationRequested();
            status = DashboardExportStatus.Completed;
        }
        catch (ArgumentException) when (!http.Response.HasStarted && !ct.IsCancellationRequested)
        {
            await Refuse("Dashboard filter is unavailable for this data source.");
        }
        catch (Exception)
        {
            status = ct.IsCancellationRequested ? DashboardExportStatus.Aborted : DashboardExportStatus.Failed;
            if (http.Response.HasStarted || http.RequestAborted.IsCancellationRequested)
                http.Abort(); // never present a truncated download as complete
            else
            {
                http.Response.Headers.Remove("Content-Disposition");
                http.Response.ContentType = null;
                await Results.Text("Export unavailable. Try again later or choose a shorter date range.", statusCode: 503).ExecuteAsync(http);
            }
        }
        finally
        {
            if (entered) lock (Gate) ActiveActors.Remove(actor);
            await RecordAsync(audit with
            {
                FinishedUtc = DateTimeOffset.UtcNow, Status = status,
                RowsWritten = rows, IncludesContacts = includesContacts,
                ContactDisclosure = disclosure
            });
        }

        RegistrationContactDisclosure DetermineDisclosure(bool included)
        {
            if (!included) return RegistrationContactDisclosure.None;
            if (reader is not IRegistrationReportContactDisclosure declared) return RegistrationContactDisclosure.Unknown;
            var classification = declared.ContactDisclosure;
            return classification is RegistrationContactDisclosure.Masked or RegistrationContactDisclosure.Full
                ? classification : RegistrationContactDisclosure.Unknown;
        }

        async Task Refuse(string message)
        {
            status = DashboardExportStatus.Refused;
            http.Response.Headers.Remove("Content-Disposition");
            http.Response.ContentType = null;
            await Results.Text(message, statusCode: 400).ExecuteAsync(http);
        }
        void SetHeaders(string type)
        {
            http.Response.ContentType = "text/csv; charset=utf-8";
            http.Response.Headers["Content-Disposition"] = "attachment; filename=spamshield-" + type + ".csv";
        }
    }
}
