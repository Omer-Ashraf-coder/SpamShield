# SpamShield.VerificationGuard

Optional, provider-independent verification-email admission guard. Provides atomic rolling send budgets, temporary suppression and cooldown after correlated permanent recipient-not-found feedback. The default store is bounded and process-local. No mail is sent by this library.

Register a singleton, route every send through TryAcquire, and issue at most one mail per allowed permit. Authenticate and correlate feedback in the host application before calling RecordDelivery. Use a shared atomic store for multi-process deployments. The guard does not verify mailbox ownership, provide a webhook endpoint or activate accounts.

Optional reserved capacity protects a portion of shared send quotas for independently host-authorized flows. It is off by default and never raises hard limits. See docs/verification-guard.md in the repository for integration, privacy and rollout guidance.

An optional `OnBudgetObserved` callback reports shared permit usage from successful reservations and shared-limit refusals. It is private operator telemetry, not delivered message counts or a live quota query.
