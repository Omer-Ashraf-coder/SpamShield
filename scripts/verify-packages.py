#!/usr/bin/env python3
"""Check built preview archives without installing or executing package code."""

import argparse
from pathlib import Path
import sys
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parent.parent
REPOSITORY = "https://github.com/Omer-Ashraf-coder/SpamShield"
PACKAGES = {
    "SpamShield": ("netstandard2.1", "MIT AND CC0-1.0", set()),
    "SpamShield.DomainIntelligence": ("netstandard2.1", "MIT AND MPL-2.0", {"SpamShield"}),
    "SpamShield.VerificationGuard": ("netstandard2.1", "MIT", {"SpamShield"}),
    "SpamShield.SendGrid": ("net6.0", "MIT", {"SpamShield.VerificationGuard"}),
    "SpamShield.Challenges": ("net6.0", "MIT", {"SpamShield.VerificationGuard"}),
    "SpamShield.SqlServer": ("net6.0", "MIT", {"SpamShield.VerificationGuard", "SpamShield.Challenges"}),
    "SpamShield.Turnstile": ("net6.0", "MIT", {"SpamShield"}),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def license_path():
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
        path = ROOT / name
        if path.is_file():
            return path
    raise ValueError("Repository MIT license file is missing. Restore the original license before packing.")


def package_text(archive, name):
    return archive.read(name).decode("utf-8-sig")


def check_notice(archive, archived_path, source_path):
    require(archive.read(archived_path) == source_path.read_bytes(),
            f"{archived_path} does not match source")


def check_package(path, package_id, version, license_file):
    framework, expected_license, expected_dependencies = PACKAGES[package_id]
    with zipfile.ZipFile(path) as archive:
        require(archive.testzip() is None, "Archive integrity check failed")
        names = archive.namelist()
        require(len(names) == len(set(names)), "Duplicate archive entries")
        manifests = [name for name in names if "/" not in name and name.endswith(".nuspec")]
        require(len(manifests) == 1, "Expected exactly one package manifest")
        manifest = ET.fromstring(archive.read(manifests[0]))
        # The nuspec namespace varies by NuGet feature version.
        for element in manifest.iter():
            element.tag = element.tag.rsplit("}", 1)[-1]
        metadata = manifest.find("metadata")
        require(metadata is not None, "Missing manifest metadata")
        require(metadata.findtext("id") == package_id, "Wrong package ID")
        require(metadata.findtext("version") == version, "Wrong package version")
        require(bool(metadata.findtext("authors")), "Missing author metadata")
        require(bool(metadata.findtext("description")), "Missing description")
        require(metadata.findtext("projectUrl") == REPOSITORY, "Incorrect project URL")
        repository = metadata.find("repository")
        require(repository is not None and repository.get("type") == "git"
                and repository.get("url", "").removesuffix(".git") == REPOSITORY,
                "Incorrect source repository metadata")
        license_element = metadata.find("license")
        require(license_element is not None and license_element.get("type") == "expression"
                and license_element.text == expected_license, "Incorrect license expression")
        require(metadata.findtext("readme") == "README.md" and bool(package_text(archive, "README.md").strip()),
                "Missing package README")
        check_notice(archive, "licenses/SpamShield-LICENSE.txt", license_file)
        check_notice(archive, "licenses/THIRD-PARTY-NOTICES.md", ROOT / "THIRD-PARTY-NOTICES.md")
        require(f"lib/{framework}/{package_id}.dll" in names, "Missing target assembly")

        dependencies = [dep for dep in metadata.iter("dependency")
                        if dep.get("id", "").startswith("SpamShield")]
        actual_ids = {dep.get("id") for dep in dependencies}
        # Some SDK versions include transitive project references in the nuspec.
        # Every expected direct reference must be present; all internal constraints
        # must start at this release and refer to one of the seven known modules.
        require(expected_dependencies <= actual_ids, "Missing internal dependency")
        for dep in dependencies:
            require(dep.get("id") in PACKAGES and dep.get("id") != package_id,
                    "Unexpected internal dependency")
            require(dep.get("version") in {version, f"[{version}, )", f"[{version}]",
                                           f"[{version},{version}]", f"[{version}, {version}]", f"[{version},)"},
                    f"Internal dependency {dep.get('id')} has a stale version")

        if package_id == "SpamShield":
            source = ROOT / "src" / package_id / "Data"
            for name in ("UPSTREAM-LICENSE.txt", "PROVENANCE.md"):
                check_notice(archive, f"licenses/{name}", source / name)
        if package_id == "SpamShield.DomainIntelligence":
            json_dependencies = [dep for dep in metadata.iter("dependency") if dep.get("id") == "System.Text.Json"]
            require(len(json_dependencies) == 1 and json_dependencies[0].get("version", "").replace(" ", "") == "[10.0.16,11.0.0)",
                    "Incorrect System.Text.Json dependency range")
            source = ROOT / "src" / package_id / "Data"
            for name in ("public_suffix_list.dat", "MPL-2.0.txt", "README.md"):
                check_notice(archive, f"third-party/public-suffix-list/{name}", source / name)
        if package_id in {"SpamShield.SqlServer", "SpamShield.Turnstile"}:
            for source in (ROOT / "src" / package_id).glob("*.sql"):
                check_notice(archive, f"tools/{source.name}", source)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Folder containing the seven freshly built .nupkg files")
    args = parser.parse_args()
    version = ET.parse(ROOT / "Directory.Build.props").findtext("./PropertyGroup/SpamShieldVersion")
    require(version and "-preview." in version, "Expected a preview version in Directory.Build.props")
    license_file = license_path()
    require(b"permission is hereby granted" in license_file.read_bytes().lower(),
            "Review the repository license; expected the original MIT notice")
    expected = {f"{name}.{version}.nupkg" for name in PACKAGES}
    actual = {path.name for path in args.directory.glob("*.nupkg")}
    require(actual == expected, f"Expected exactly seven {version} packages; missing={sorted(expected - actual)}, unexpected={sorted(actual - expected)}")
    for package_id in PACKAGES:
        check_package(args.directory / f"{package_id}.{version}.nupkg", package_id, version, license_file)
        print(f"PASS {package_id} {version}: metadata, notice, assembly and dependency checks")
    print(f"All {len(PACKAGES)} preview packages verified.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, ET.ParseError, zipfile.BadZipFile) as error:
        print(f"Package check failed: {error}", file=sys.stderr)
        sys.exit(1)
