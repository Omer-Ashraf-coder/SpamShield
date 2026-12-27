# SpamShield.Turnstile

Optional Cloudflare Turnstile Siteverify adapter for registration bot defense. Requires server-side secret, exact allowed website hostnames, expected widget action, and a server-resolved opaque context nonce. Denies on unavailable storage/provider, invalid responses, and replay. Bounded local request/concurrency controls and default in-memory preclaim store are included. An optional per-source rolling minute limit protects the local shared attempt budget. Use shared atomic claims across app instances, independent host endpoint limits, and actual staging validation.

No widget is loaded or external request made unless integrated by the host. The optional SQL Server replay adapter needs explicitly provisioned schema and staging tests. See docs/turnstile.md. This package targets .NET 6 for compilation compatibility; deploy on a supported runtime.
