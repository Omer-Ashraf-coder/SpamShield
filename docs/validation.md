# Preview validation

The initial preview was validated with .NET SDK 10.0.100 on Linux:

- Locked dependency restore completed.
- Release build: 0 warnings, 0 errors.
- xUnit: 56 passed, 0 failed, 0 skipped.
- Demonstration: ordinary format allowed, known disposable and non-personal numbers rejected, related watched domain reviewed, malformed email rejected.
- NuGet: package creation succeeded; separate consumer restored from the local package source and successfully ran a smoke test (normal and abusive synthetic inputs).
- Bundled domain-list SHA-256 matches its recorded provenance.
- GitHub Actions workflow is configured; it has not been run on GitHub.

The tests use synthetic values and public data. These results show that the tested behavior works. They do not measure effectiveness against live attacks or the rate of false positives in production.

Before enforcement, use labeled legitimate and abusive samples in a private staging environment, evaluate classification quality and latency, verify that a review decision actually triggers verification, and exercise the rollback from enforcement to monitoring.

## Domain intelligence preview

Validated on .NET SDK 10.0.100:

- Release build: 0 warnings and 0 errors.
- xUnit: 99 passed, 0 failed, 0 skipped (56 existing cases plus 43 new cases).
- Offline console demo passed without external network calls.
- Both NuGet packages were built; a separate consumer restored the optional package and matching core from the local package source, compiled, and executed the disabled-lookup path.
- One explicit live test against the reserved public example.org domain returned a 1995-08-31 RDAP registration date and NullMx DNS classification. This only demonstrates that the two live protocols worked for that public domain at test time.
- New protocol tests use synthetic mocked HTTP responses, including failure, cancellation, malformed response, request-bound and cache scenarios.
- CI configuration updated to package both artifacts. Remote CI has not yet run for this branch.

These results do not establish production spam detection accuracy. The optional adapter is not enabled in any actual registration application.
