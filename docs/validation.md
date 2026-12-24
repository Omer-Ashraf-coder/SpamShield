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
