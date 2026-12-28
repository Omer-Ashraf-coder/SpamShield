# License and bundled data notices

SpamShield's own code is MIT-licensed under the repository's LICENSE file. The original license notice is included in each built package.

- **SpamShield** includes the pinned disposable email domain list dedicated to the public domain under CC0 1.0. Its upstream notice and provenance are included in the package's licenses directory.
- **SpamShield.DomainIntelligence** includes an unmodified Public Suffix List snapshot licensed under MPL 2.0. The original list, license and provenance are included in the package's third-party/public-suffix-list directory.
- Other SpamShield modules do not embed these datasets. They depend on the relevant packages separately.

Third-party NuGet dependencies have their own licenses. Review the resolved dependency graph and notices before distributing a combined application. The original dataset notices and source are not replaced by the MIT license of SpamShield's code.
