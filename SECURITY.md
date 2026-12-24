# Security and privacy

Report vulnerabilities privately to the repository maintainer. Do not post live abuse samples, accounts, credentials, or exploit details in public issues.

This library is not proof of identity or a guaranteed bot defense. Deploy in monitoring mode first; examine false positives and false negatives before enabling rejection. Add server-side throttling, verification and an actual bot challenge when appropriate. The caller must derive the client IP from trusted network infrastructure; never trust arbitrary client-supplied forwarding headers.

Do not commit production configuration, raw customer data, tenant names, private deny lists, or incident-specific identifiers. Keep policy and operational intelligence outside source control, with restricted access. Use a supported .NET runtime in production. In-memory state is local to a process, not a distributed defense.

The optional VerificationGuard is an enforcement control at the outbound-mail boundary and is separate from the detector's monitor mode. Establish quotas from legitimate traffic and protect the public endpoints independently. Never expose permit identifiers, internal quota dimensions or suppression status in a public registration response. Only trusted server code may specify scope, source and session. Authenticate provider events and correlate them with actual verification messages before recording feedback; never accept feedback from a form or an unauthenticated webhook. Treat keyed fingerprints as sensitive pseudonymous data and retain them only as necessary. Store capacity or backend failures must not cause the host to send without admission. See [verification guard](docs/verification-guard.md).
