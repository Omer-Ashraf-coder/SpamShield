# SpamShield.SendGrid

Provider-specific authentication and bounce-feedback adapter for SpamShield.VerificationGuard. No mail is sent by this package. Configure trusted SendGrid signing public keys, preserve the exact signed request bytes, and resolve each opaque permit from the host's trusted dispatch records. This adapter targets .NET 6 or later for runtime compatibility; deploy on a supported runtime.

The bounded default signature window covers 24 hours plus five minutes of margin for provider retries; guard permits are retained for 48 hours by default. Configure compatible guard and dispatch storage, and validate late first bounces and real provider retries in staging. See docs/sendgrid-feedback.md in the repository.
