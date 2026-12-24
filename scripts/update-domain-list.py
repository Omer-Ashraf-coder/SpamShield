#!/usr/bin/env python3
"""Download an explicitly pinned public CC0 domain-list revision for review."""
import hashlib
import re
import sys
from pathlib import Path
from urllib.request import urlopen

BASE = "https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/"
MAX_BYTES = 5_000_000
DATA = Path(__file__).resolve().parents[1] / "src" / "SpamShield" / "Data"


def fetch(url: str) -> bytes:
    with urlopen(url, timeout=30) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Upstream response exceeds the size limit")
    return data


def main() -> None:
    if len(sys.argv) != 2 or not re.fullmatch("[0-9a-f]{40}", sys.argv[1]):
        raise SystemExit("Usage: python3 scripts/update-domain-list.py <40-character commit SHA>")
    revision = sys.argv[1]
    source = fetch(BASE + revision + "/disposable_email_blocklist.conf")
    license_data = fetch(BASE + revision + "/LICENSE.txt")
    lines = source.decode("utf-8").splitlines()
    if "CC0 1.0 Universal" not in license_data.decode("utf-8") or len(lines) < 1000:
        raise ValueError("Expected license or minimum domain count not found; update aborted")
    if any(len(line) > 253 or any(c.isspace() for c in line.strip()) for line in lines):
        raise ValueError("Unexpected data; review upstream manually")
    # Fetch and validate everything before replacing local files.
    (DATA / "disposable_email_blocklist.txt").write_bytes(source)
    (DATA / "UPSTREAM-LICENSE.txt").write_bytes(license_data)
    (DATA / "PROVENANCE.md").write_text(
        "# Bundled domain list\n\n"
        "Source: https://github.com/disposable-email-domains/disposable-email-domains\n\n"
        f"Pinned upstream revision: {revision}\n\n"
        "File: disposable_email_blocklist.conf (stored locally as disposable_email_blocklist.txt).\n\n"
        f"SHA-256: {hashlib.sha256(source).hexdigest()}\n\n"
        "Upstream dedication: CC0 1.0 Universal (see UPSTREAM-LICENSE.txt).\n\n"
        "The list may contain mistakes or stale entries. Treat a matching domain as a policy signal, "
        "allow narrowly scoped exceptions, and review updates before deployment.\n",
        encoding="utf-8",
    )
    print(f"Staged {len(lines)} upstream lines for review; run tests before committing.")


if __name__ == "__main__":
    main()
