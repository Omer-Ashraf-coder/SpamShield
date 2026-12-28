# Release checklist

**Version: 0.15.0-preview.1. Status: candidate for independent review and controlled staging, not production enforcement.**

Use this checklist on the final commit. A green check means the named test passed; it does not mean the project has been audited or is ready for customer traffic.

## Build and inspect the preview

- [ ] Locked restore passes, including direct and transitive NuGet advisory checks. Audit-source outages are failures, not a clean report.
- [ ] Release build, official xUnit suite, HTTP self-test and synthetic load checks pass.
- [ ] Both bundled dataset hashes match their provenance.
- [ ] All seven NuGet packages have the same preview version and include their original MIT license, notices, expected libraries/readmes and SQL scripts. No unexpected package versions are in the output folder.
- [ ] Both clean package consumers restore from the built SpamShield feed, build and pass the offline examples.
- [ ] Artifact integrity regressions pass; the exact verified package bytes match the SHA-256 record after consumer testing.
- [ ] Download the preserved main-run artifact only after both required CI jobs pass on the reviewed commit and run attempt.
- [ ] Disposable real SQL CI passes, including concurrent admission, redemption and reporting.
- [ ] The fetched Git history secret scan passes or findings are investigated and resolved safely.

Run restore with the .NET 10 SDK from the repository root. It requires access to the configured NuGet feed and advisory data. The active CI job names remain build-test-pack and sqlserver-integration.

For local package verification, use a new empty output folder, pack the seven library projects (see [README](../README.md)), and run:

    python3 scripts/verify-packages.py artifacts

On Windows, use python instead of python3 if that is how Python is installed. On Linux or Git Bash with the .NET SDK, the clean package consumer check is:

    bash scripts/verify-package-consumers.sh

This script reads the artifacts directory and runs only synthetic examples. It maps SpamShield packages to the freshly built feed and other packages to NuGet.org. It removes its temporary project/package folders afterwards. No public package or release is published.

## Select and verify a candidate from CI

1. Open the repository's Actions tab and choose a successful CI run on `main` for the reviewed commit. Confirm **both** `build-test-pack` and `sqlserver-integration` succeeded in that run. A package artifact may already exist even if the separate SQL job fails; never use it as a pilot candidate in that case.
2. Download `spamshield-preview-<commit>-<attempt>` from that run's Artifacts section. Extract it to a fresh directory. The archive holds exactly seven .nupkg files, SHA256SUMS and BUILD-PROVENANCE.json. Artifacts are retained for 30 days (subject to the repository's retention settings), not published to NuGet.
3. Independently note the full commit SHA, numerical run ID (from the Actions run URL), and run attempt from the trusted GitHub run. From a checkout of that exact source commit, run the verifier with those values, not values copied only from the downloaded manifest:

       python scripts/verify-packages.py path/to/extracted-artifact --verify-artifacts --commit FULL_COMMIT_SHA --run-id RUN_ID --run-attempt RUN_ATTEMPT

   Substitute the actual path and all three identifiers. Use python3 if required. The verifier checks the exact expected package set, licenses, assemblies and dependencies, compares the provenance against the requested commit/run/attempt, and recomputes every SHA-256. If any check fails, stop and investigate. The checksums detect changed bytes, not malicious replacement of both the archive and its metadata; rely on access-controlled, trusted CI and review. This is not a cryptographic signature or supply-chain attestation.
4. Keep the artifact and its provenance in the approved private handoff location. If it expires or the candidate changes, review and validate the new run rather than silently rebuilding under the same approved identity.

## CI maintenance

- A separate weekly Dependency audit workflow restores the locked solution and SQL integration dependency sets using the same advisory sources and warnings-as-errors policy. It can also run manually. It does not publish packages, contact email or bot-check providers, or run SQL load tests. Check Actions for failures and investigate new advisories; a schedule is not guaranteed instant notice.
- The CI actions are pinned to reviewed full commits: [checkout v5.1.0](https://github.com/actions/checkout/commit/fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09), [setup-dotnet v6.1.0](https://github.com/actions/setup-dotnet/commit/0f4a354dd5547a28c70b7853dbd95d5b67886e73), [upload-artifact v7.0.2](https://github.com/actions/upload-artifact/commit/cf430e030ddbb5b0abf93d22962f4752f3646cd9). Keep pins current via reviewed updates. The hosted runner and compatible .NET 10 SDK patch still evolve.
- The disposable Linux amd64 SQL container pulls the explicit [Microsoft SQL Server 2022 CU28 GDR1 Ubuntu 22.04 tag](https://mcr.microsoft.com/en-us/artifact/mar/mssql/server/tag/2022-CU28-GDR1-ubuntu-22.04) and checks its image config ID against the value published by Microsoft before starting by that ID. The registry page reports the **config**, not the registry manifest digest; do not write the config hash as a manifest pin. CI logs the pulled repository digests for review. A tag change with a different config fails the job, rather than silently running different SQL content. A maintainer can review the manifest digest from a trusted registry and pin it in a later update. Confirm identity and integration pass on the hosted runner. Review security updates and test before changing the image pin.
- Keep the two required job names unchanged. No publishing credentials or elevated workflow permissions are needed.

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

If the owner approves a preview for distribution, use the exact preserved artifact from the reviewed successful main run, recheck its SHA-256 and provenance, and reference that exact commit and run in the release notes. Do not rebuild and publish different bytes under the approved version. Use a new immutable version for later builds; never replace a published package version. A Git tag/release or package upload is a separate owner decision. A stable release and production enforcement require the staging gates above, not just passing CI.
