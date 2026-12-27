# SpamShield.Challenges

Optional registration-email challenge service with cryptographically random one-time codes, atomic redemption, bounded attempts and resend limits. Checks known-ineligible flows before consuming a VerificationGuard permit when using the built-in stores, and rechecks flow limits before issuing a delivery code. No messages are sent, no accounts are created, and no code is returned as a public property. Host code must securely manage pending registrations, dispatch and account activation. The default store is bounded and process-local.

See docs/verification-challenges.md for deployment requirements. This library targets .NET 6 for framework compatibility; use a supported runtime in production.
