# Security and privacy

Report vulnerabilities privately to the repository maintainer. Do not post live abuse samples, accounts, credentials, or exploit details in public issues.

This library is not proof of identity or a guaranteed bot defense. Deploy in monitoring mode first; examine false positives and false negatives before enabling rejection. Add server-side throttling, verification and an actual bot challenge when appropriate. The caller must derive the client IP from trusted network infrastructure; never trust arbitrary client-supplied forwarding headers.

Do not commit production configuration, raw customer data, tenant names, private deny lists, or incident-specific identifiers. Keep policy and operational intelligence outside source control, with restricted access. Use a supported .NET runtime in production. In-memory state is local to a process, not a distributed defense.
