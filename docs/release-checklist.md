# Release checklist

**Version: 0.14.0-preview.1. Status: candidate for independent review and controlled staging, not production enforcement.**

Use this checklist on the final commit. A green check means the named test passed; it does not mean the project has been audited or is ready for customer traffic.

## Build and inspect the preview

- [ ] Locked restore passes, including direct and transitive NuGet advisory checks. Audit-source outages are failures, not a clean report.
- [ ] Release build, official xUnit suite, HTTP self-test and synthetic load checks pass.
- [ ] Both bundled dataset hashes match their provenance.
- [ ] All seven NuGet packages have the same preview version and include their original MIT license, notices, expected libraries/readmes and SQL scripts. No unexpected package versions are in the output folder.
- [ ] Both clean package consumers restore from the built SpamShield feed, build and pass the offline examples.
- [ ] Disposable real SQL CI passes, including concurrent admission, redemption and reporting.
- [ ] The fetched Git history secret scan passes or findings are investigated and resolved safely.

Run restore with the .NET 10 SDK from the repository root. It requires access to the configured NuGet feed and advisory data. The active CI job names remain build-test-pack and sqlserver-integration.

For local package verification, use a new empty output folder, pack the seven library projects (see [README](../README.md)), and run:

    python3 scripts/verify-packages.py artifacts

On Windows, use python instead of python3 if that is how Python is installed. On Linux or Git Bash with the .NET SDK, the clean package consumer check is:

    bash scripts/verify-package-consumers.sh

This script reads the artifacts directory and runs only synthetic examples. It maps SpamShield packages to the freshly built feed and other packages to NuGet.org. It removes its temporary project/package folders afterwards. No public package or release is published.

## Repository security before distributing packages

- [ ] In repository Settings, under Security and quality > Advanced Security, verify secret scanning, push protection and private vulnerability reporting are enabled for the public repository.
- [ ] Review Dependency alerts (enable Dependabot alerts/updates if not already enabled). Investigate actionable advisories; review license and compatibility implications of dependency upgrades.
- [ ] Keep both existing required CI jobs and review-before-merge protection on main. A maintainer working alone can use required PRs and CI checks without requiring a separate reviewer who is unavailable.
- [ ] Review the full available Git history and current tree for confidential company material, private contact details and secrets. The CI scan uses Gitleaks on fetched refs and redacts matched values; it does not detect all sensitive information or cover deleted/inaccessible refs, forks or other copies.
- [ ] If an actual credential is exposed, revoke/rotate it immediately, review access and coordinate any history cleanup with the owner. Do not paste credentials or raw scan output in public issues. For a confirmed test-fixture false positive, review a narrow fingerprint exception rather than disabling the scan or skipping an entire directory.
- [ ] Confirm ownership and distribution rights for project code and included data and retain the existing license notices.

References: [NuGet audit](https://learn.microsoft.com/en-us/nuget/concepts/auditing-packages), [Gitleaks](https://github.com/gitleaks/gitleaks), [GitHub private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository), [push protection](https://docs.github.com/en/code-security/how-tos/secure-your-secrets/prevent-future-leaks/enable-push-protection).

## Independent review and authorized staging

- [ ] Review the entire current source and changes against prior findings. Record unresolved findings, severity, evidence and acceptance criteria.
- [ ] Confirm the actual host's runtime and registration/resend/activation integration. Use [upgrade instructions](upgrading.md) for any existing deployment.
- [ ] Rehearse real provider/browser checks, real SQL permissions, restart, contention, outage, key rotation and recovery in an isolated staging environment.
- [ ] Implement durable dispatch/activation and review continuation in the host; test interruption and replay. Ensure every verification send is gated.
- [ ] Agree on false-positive, availability and latency targets based on measured legitimate and abusive traffic. Check memory, database growth, report gaps and retention. Run sustained load tests on the intended environment.
- [ ] Owner approval, rollback plan and monitored pilot before changing any production enforcement settings.

Known remaining limitations: synchronous SQL enforcement and serialized state can limit throughput; a distributed actor can still exhaust shared quotas; full key/identity rotation and historical cross-worker reporting completeness are not solved by the library; the reference dashboard is not an installable production admin service. See [review status](review-status.md) and [staging handoff](staging-handoff.md).

## Publish only after approval

If the owner approves a preview for distribution, build from a reviewed commit, verify the archives, record their SHA-256 checksums and reference that exact commit in the release notes. Use a new immutable version for later builds; never replace a published package version. A Git tag/release or package upload is a separate owner decision. A stable release and production enforcement require the staging gates above, not just passing CI.
