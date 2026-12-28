# Try SpamShield from an HTTP endpoint

From the repository root with the .NET 10 SDK:

```sh
dotnet run --project examples/AspNetCoreDemo -c Release -- --self-test
```

This starts a temporary loopback-only server, submits synthetic JSON requests, checks that four reach the fake mail sender, then checks a source-budget denial and the dashboard. The server stops automatically. The demo uses actual ASP.NET Core routing, a partitioned sliding-window endpoint limiter, the detector, guard and SendGrid permit metadata. It does not send email, create accounts, resolve DNS, use SQL, call Turnstile or contact any external provider. It demonstrates a held Review, a simulated host-approved Review that reaches the guard, a quota denial after approval, and an enforced Reject that stays blocked. Synthetic approval is only enabled by the local preview/self-test flags; never copy the test fixture into a real host.

Run without `--self-test` or `--dashboard` to try the endpoint at http://127.0.0.1:5080/registration/verification (POST JSON with email, phone, cell). Plain runs do not expose the registration dashboard or collect full-contact history. Only synthetic example.org and disposable.example.org addresses can reach the fake sender. All well-formed submission outcomes return the same generic response. Malformed or over-budget HTTP requests are handled by the framework; no public result reports an internal quota decision.

Use [the staging checklist](../../docs/staging-handoff.md) for the actual host integration. Do not deploy this example as a real registration service or copy its test configuration into production.

## Dashboard preview

```sh
dotnet run --project examples/AspNetCoreDemo -c Release -- --dashboard
```

Open http://127.0.0.1:5080/spamshield. The preview seeds illustrative hourly history and actual synthetic HTTP registration attempts. The read-only page has All, Accepted, Rejected, Review and additional outcome tabs, a multi-reason dropdown, UTC and risk filters, masked-compatible contact search, full-width expandable details, bounded page navigation, 24-hour through All time ranges, calendar grouping, display time zones, bounded CSV downloads and themes. The default demo is memory-only; the optional scoped SQL reader is explicitly wired into an authorized host. The synthetic preview explicitly shows full email, phone and cell details. The host must opt in to full contacts and use its staff authorization policy; default auditing masks contacts. CSV downloads require a separate permission and a host-provided durable audit writer. The local preview demonstrates downloads with a synthetic-only audit writer. Refresh the page to see new events. No actual emails are transmitted. See [dashboard and enforcement handoff](../../docs/dashboard.md) for staff-only host integration.

The synthetic dashboard also links to `/spamshield/policy`. The in-memory policy editor demonstrates protection mode, rule overrides, scoped revision history, impact preview and confirmed rollback. Operations displays the local policy sync status. Changes reset on restart. The reference protected administration mapping is separate from the dashboard-read role; see [policy administration](../../docs/detector-policy.md).
