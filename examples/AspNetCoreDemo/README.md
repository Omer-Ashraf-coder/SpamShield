# Try SpamShield from an HTTP endpoint

From the repository root with the .NET 10 SDK:

```sh
dotnet run --project examples/AspNetCoreDemo -c Release -- --self-test
```

This starts a temporary loopback-only server, submits eight synthetic JSON requests, confirms only two reach the fake mail sender, then checks a source-budget denial and the dashboard. The server stops automatically. The demo uses actual ASP.NET Core routing, a partitioned sliding-window endpoint limiter, the detector, guard and SendGrid permit metadata. It does not send email, create accounts, resolve DNS, use SQL, call Turnstile or contact any external provider. It deliberately withholds review cases in this simulation.

Run without `--self-test` to try the endpoint at http://127.0.0.1:5080/registration/verification (POST JSON with email, phone, cell). Only synthetic example.org and disposable.example.org addresses can reach the fake sender. All well-formed submission outcomes return the same generic response. Malformed or over-budget HTTP requests are handled by the framework; no public result reports an internal quota decision.

Use [the staging checklist](../../docs/staging-handoff.md) for the actual host integration. Do not deploy this example as a real registration service or copy its test configuration into production.

## Dashboard preview

```sh
dotnet run --project examples/AspNetCoreDemo -c Release -- --dashboard
```

Open http://127.0.0.1:5080/spamshield. The preview seeds actual synthetic HTTP registration attempts and shows admitted, rejected, review-held, send-denied and rate-limited counts. The synthetic preview explicitly shows full email, phone and cell details. The host must opt in to full contacts and use its staff authorization policy; default auditing masks contacts. Refresh the page to see new events. No actual emails are transmitted. See [dashboard and enforcement handoff](../../docs/dashboard.md) for staff-only host integration.
