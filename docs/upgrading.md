# Upgrade to 0.15.0-preview.1

This is a review and controlled pilot staging preview, not production approval. The 0.15 preview includes the reporting, contact detection, abuse-limit and dashboard safety follow-ups to 0.14.0-preview.1. The final release-tooling change advances the seven matching package versions and their internal project lock ranges; it adds no runtime feature or new storage format. Earlier preview commits shared versions even while code and storage policies changed, so a version alone does not establish database compatibility. Use the exact reviewed CI artifacts and commit described in the [release checklist](release-checklist.md).

## If you are new to SpamShield

Install only the modules you need, using the same preview version for all of them. Start in a separate development or staging environment with the detector in Monitor mode. See [integration](integration.md) and [staging handoff](staging-handoff.md). A fresh staging database can be provisioned using the reviewed schemas. Do not point a test at a live database.

## If you already use an earlier preview

1. Record the exact old commit, package files, host/runtime, configuration, storage format, schema versions and database identities. Save a protected, verified backup and arrange a rollback/reconciliation plan with the host owner. Keep keys in their protected configuration store. Never put them in a support export.
2. Pause the affected verification send, resend and activation paths while changing shared storage or policy. Drain old workers and retention jobs. Preserve existing guard quotas, challenge state, Turnstile claims, pending registrations and dispatch correlation.
3. Install matching 0.15.0-preview.1 packages for every used module in a separate staging copy. Use a supported runtime. Retest the host's existing authentication and account-activation flow.
4. Inspect the changes below and authorized database migrations. Verify schemas, permissions, keys and retained state in staging. Do not run migrations automatically on application startup.
5. Load-test and restart the staging workers; check expiry, duplicate redemption, provider bounces, unavailable storage, report totals and settings sync. Resume live enforcement only after the release gates and owner approval.

## Changes to review

| Area | What to check |
| --- | --- |
| Verification guard | Sustained source/network and capacity settings and case-folded suppression changed since earlier previews. Old initialized policies can be refused deliberately. A supported quota-count/reserve migration preserves existing counters; it does not support changing identity grouping, windows, capacity, retention or storage format. |
| SQL state | The initialization seal, dedicated roles, database-clock handling and snapshot reauthentication require reviewed provisioning and compatibility checks. Use the same identity keys and deployment ID. Full snapshot authentication-key replacement has an explicit offline procedure. Indexed guard is still a new-staging-only experiment. |
| Review and protection mode | Review can continue only after trusted host approval; this is not an automatic approval queue. The dashboard's mode override is opt-in and scoped. Upgrade all workers before enabling overrides; monitor settings refresh and keep independent send limits on. |
| Detection accuracy | Unrecognized national phone formats now log zero points by default when NANP is not configured; an explicit saved rule retains its selected action/points. To retain region-independent Review behavior, configure an explicit scoped Review override; use AssumeNanpForNationalPhone only for a known NANP audience. An opt-in supports conservative internationalized mailbox names; verify delivery/provider compatibility first. No new persisted rule IDs, format or SQL schema. Upgrade all detector workers together and compare outcomes in Monitor before enforcement; rollback to older host defaults can change future decisions. |
| Dashboard and exports | Copy the current reference dashboard only into an authenticated host. Export permission, stable staff identity and audit persistence must be configured; the demo is not a production audit store. Old records are not reclassified by new detection policy. |
| Reporting | The configured SQL writer batches up to 16 available receipts by default, with a configurable 1–64 limit. Set 1 for single-receipt writes if staging reveals contention. Ordered reporting transactions and one retry for a confirmed pre-commit SQL deadlock do not require schema changes; drain and update all reporting writers together to avoid the older interleaved lock order. Detail retention and aggregate retention are separate; apply retention role/procedure changes with maintenance drained and review any existing finite chart window. |
| Turnstile | Preserve replay claims and use exact host/action/context binding. Per-source and global attempt limits are separate from the application's endpoint budgets. A failed provider or replay store does not grant permission to proceed. |

See the linked details in [verification guard](verification-guard.md), [SQL storage](sqlserver-storage.md), [detector policy](detector-policy.md), [dashboard](dashboard.md), [reporting retention](reporting-retention.md) and [Turnstile](turnstile.md).

## If existing state is refused or an upgrade fails

Stop and investigate; an unavailable guard/challenge is a temporary denial, not permission to send or activate. Do not clear rows, remove seals, provision a replacement live deployment ID, or switch to in-memory storage to bypass incompatible state. Preserve old state and have the database administrator and host owner review a compatible policy/cutover. A new deployment namespace is safe for isolated synthetic staging, not for resetting live quotas.

Reverting code is not the same as rewinding a database. Do not restore an older live backup simply because the new package fails. Follow the [SQL restore and reconciliation procedures](sqlserver-storage.md) and keep verification paused until the state, provider dispatch and pending account records are reconciled. The host must supply durable account activation and dispatch recovery.


For the dashboard policy safety changes, configure the separate mode authorization policy or leave mode editing disabled, wire the actual detector status to every page, register antiforgery for exports, and make the managed registration route use `TryGetCurrent`. Reapply the optional maintenance and reporting roles scripts for the last-successful cleanup marker. The migration does not run cleanup. Existing GET export bookmarks no longer download files. Preserve the `ContactDisclosure` field in the host's export audit store.
