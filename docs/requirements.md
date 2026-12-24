# Requirements

## User stories

- As an application developer, I can integrate a detector before account persistence without changing my business rules.
- As an administrator, I can monitor, review, or enforce decisions and configure disposable-domain exceptions.
- As a legitimate user, I can correct bad information or complete additional verification without being rejected purely because I share an IP address or use a custom domain.
- As a maintainer, I can add rules and test them independently.

## Acceptance criteria

- Email syntax must be evaluated without treating an address as proof of ownership.
- The bundled domain list is checked locally and supports subdomain matching, explicit exceptions, and custom additions.
- US/Canadian numbering-plan checks flag known non-personal 555 numbers; valid-looking international formats are not claimed to be assigned or reachable.
- Optional fields are not invalid merely because they are absent, unless configured as required.
- Repeated submissions produce a review signal rather than a hard block on IP alone.
- Each result reports a decision, a bounded risk score, and machine-readable reason codes.
- Monitoring mode never enforces recommendations. Failed optional intelligence checks do not mislabel users.
- No raw registration records, private infrastructure values, keys, or credentials are committed or transmitted by the library.
- Rate-tracking state is isolated by application scope, bounded in memory, and expires.
- Tests cover hard failures, benign submissions, boundary conditions, normalization, and concurrent submissions.

## Out of scope for the initial version

Live inbox/phone ownership verification, carrier data, live domain registration lookups, automated challenges, persistent distributed rate limiting, user-facing dashboards, and production deployment. The host application owns account verification, retention, and final enforcement.

## Domain intelligence milestone

- Online lookups are an explicit opt-in and transmit only the normalized domain.
- DNS errors or unknown registration dates do not produce rejection or positive risk.
- Null MX, absent routing and nonexistent DNS names are review signals, not proof of identity fraud.
- External lookups have bounded concurrency, cache capacity, request budget and response sizes; cancellation is propagated.
- Protocol tests use synthetic mocked responses rather than depending on live service availability.
