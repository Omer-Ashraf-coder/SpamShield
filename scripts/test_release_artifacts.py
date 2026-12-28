"""Offline regression tests for the release artifact bookkeeping (no SDK needed)."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

verifier = runpy.run_path(str(Path(__file__).with_name("verify-packages.py")))
VERSION = "0.15.0-preview.1"
COMMIT = "a" * 40
RUN = "123456"
ATTEMPT = "2"
SDK = "10.0.100"


class ReleaseArtifactTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.names = sorted(verifier["package_names"](VERSION))
        self.assertEqual(7, len(self.names))
        for name in self.names:
            (self.folder / name).write_bytes(name.encode("ascii"))

    def record(self):
        verifier["record_artifacts"](self.folder, VERSION, COMMIT, RUN, ATTEMPT, SDK)

    def verify(self, commit=COMMIT, run=RUN, attempt=ATTEMPT):
        verifier["verify_artifacts"](self.folder, VERSION, commit, run, attempt)

    def test_exact_hashes_and_provenance(self):
        self.record()
        self.verify()
        lines = (self.folder / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(
            [f"{hashlib.sha256(name.encode('ascii')).hexdigest()}  {name}" for name in self.names],
            lines,
        )
        self.assertEqual(
            {"version": VERSION, "commit": COMMIT, "run_id": RUN,
             "run_attempt": ATTEMPT, "dotnet_sdk": SDK},
            json.loads((self.folder / "BUILD-PROVENANCE.json").read_text()),
        )

    def test_changed_package_rejected(self):
        self.record()
        (self.folder / self.names[0]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "checksums differ"):
            self.verify()

    def test_wrong_ci_identity_rejected(self):
        self.record()
        for args in (("b" * 40, RUN, ATTEMPT), (COMMIT, "456", ATTEMPT), (COMMIT, RUN, "3")):
            with self.subTest(identity=args):
                with self.assertRaisesRegex(ValueError, "provenance does not match"):
                    self.verify(*args)

    def test_missing_or_unexpected_files_rejected(self):
        target = self.folder / self.names[0]
        data = target.read_bytes()
        target.unlink()
        with self.assertRaisesRegex(ValueError, "missing="):
            self.record()
        target.write_bytes(data)
        extra = self.folder / "unexpected.nupkg"
        extra.touch()
        with self.assertRaisesRegex(ValueError, "unexpected="):
            self.record()
        extra.unlink()
        self.record()
        extra.touch()
        with self.assertRaisesRegex(ValueError, "unexpected="):
            self.verify()

    def test_manifest_cannot_select_arbitrary_paths(self):
        self.record()
        (self.folder / "SHA256SUMS").write_text("0" * 64 + "  ../outside.nupkg\\n")
        with self.assertRaisesRegex(ValueError, "checksums differ"):
            self.verify()

    def test_existing_record_cannot_be_replaced(self):
        self.record()
        with self.assertRaisesRegex(ValueError, "Unexpected artifact contents"):
            self.record()
        self.verify()

    def test_malformed_provenance_rejected(self):
        self.record()
        (self.folder / "BUILD-PROVENANCE.json").write_text("[]")
        with self.assertRaisesRegex(ValueError, "Invalid build provenance"):
            self.verify()

    def test_non_file_package_rejected(self):
        target = self.folder / self.names[0]
        target.unlink()
        target.mkdir()
        with self.assertRaisesRegex(ValueError, "regular file"):
            self.record()


if __name__ == "__main__":
    unittest.main()
