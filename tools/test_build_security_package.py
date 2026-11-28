# SPDX-License-Identifier: MIT OR Apache-2.0

from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from build_security_package import COMMENT_SOURCE, FROZEN_NAME, SITE, SOURCES


class SecurityPackageReleaseTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="vericull-package-test-")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        downloads = root / "public/downloads"
        downloads.mkdir(parents=True)
        self.archive = downloads / "vericull-security-v2.3.4.tar.gz"
        self.checksum = downloads / "vericull-security-v2.3.4.sha256"
        self.readme = root / SOURCES["README.md"]
        self.builder = root / "tools/build_security_package.py"
        for member, source in SOURCES.items():
            path = root / source
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('{"version":"2.3.4"}\n' if member == "package.json" else f"Test source for {member}\n", encoding="utf-8")
        shutil.copyfile(Path(__file__).with_name(self.builder.name), self.builder)

    def run_builder(self, *options, succeeds=True):
        result = subprocess.run(
            [sys.executable, "-B", self.builder, *options], capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode, 0 if succeeds else 1, result.stderr)
        return result

    def test_check_rejects_a_stale_archive_and_an_incorrect_sidecar_filename(self):
        self.run_builder()
        self.run_builder("--check")
        readme = self.readme.read_bytes()
        self.readme.write_bytes(readme + b"New instructions\n")
        rejected = self.run_builder("--check", succeeds=False)
        self.assertIn("differs from the current package sources", rejected.stderr)
        self.readme.write_bytes(readme)
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.checksum.write_text(f"{digest}  other-package.tar.gz\n", encoding="utf-8")
        rejected = self.run_builder("--check", succeeds=False)
        self.assertIn("must match the archive SHA-256 and filename", rejected.stderr)

    def test_parallel_builds_and_retry_preserve_the_versioned_archive(self):
        with ThreadPoolExecutor(max_workers=2) as builds:
            first, second = [builds.submit(self.run_builder) for _ in range(2)]
            self.assertEqual(first.result().stdout, second.result().stdout)
        archive = self.archive.read_bytes()
        checksum = self.checksum.read_bytes()
        self.checksum.unlink()
        self.run_builder("--check", succeeds=False)
        self.run_builder()
        self.assertEqual(self.checksum.read_bytes(), checksum)
        self.readme.write_text("Changed source for the same version\n", encoding="utf-8")
        rejected = self.run_builder(succeeds=False)
        self.assertIn("Bump the version", rejected.stderr)
        self.assertEqual(self.archive.read_bytes(), archive)
        self.assertEqual(self.checksum.read_bytes(), checksum)

    def test_retry_hashes_the_verified_installed_archive(self):
        self.run_builder()
        payload = gzip.decompress(self.archive.read_bytes())
        raw = gzip.compress(payload, compresslevel=1, mtime=0)
        self.assertNotEqual(self.archive.read_bytes(), raw)
        self.archive.write_bytes(raw)
        self.checksum.unlink()
        self.run_builder()
        self.run_builder("--check")
        self.assertEqual(self.archive.read_bytes(), raw)
        self.assertEqual(self.checksum.read_text(encoding="utf-8"), f"{hashlib.sha256(raw).hexdigest()}  {self.archive.name}\n")

    def use_frozen_fixture(self):
        root = self.builder.parent.parent
        for source in SOURCES.values():
            shutil.copyfile(SITE / source, root / source)
        self.archive = self.archive.with_name(FROZEN_NAME + ".tar.gz")
        self.checksum = self.checksum.with_name(FROZEN_NAME + ".sha256")
        for path in (self.archive, self.checksum, self.archive.with_name(COMMENT_SOURCE + ".tar.gz")):
            shutil.copyfile(SITE / "public/downloads" / path.name, path)
        self.run_builder("--check")
        return root

    def test_frozen_release_rejects_changes_inside_and_outside_renamed_blocks(self):
        root = self.use_frozen_fixture()
        for path, old, new in (
            ("tools/security_case.mjs", b"// </review-pure>", b"// </other-pure>"),
            ("tools/review_security_evidence.mjs", b"function reviewExitCode", b"function otherExitCode"),
            (SOURCES["README.md"], b"SHA256SUMS", b"SHA256SUMx"),
        ):
            with self.subTest(path=path):
                target = root / path
                original = target.read_bytes()
                self.assertIn(old, original)
                target.write_bytes(original.replace(old, new, 1))
                self.assertIn("differs from the current package sources",
                              self.run_builder("--check", succeeds=False).stderr)
                target.write_bytes(original)

    def test_frozen_release_rejects_repacked_archive_even_with_matching_sidecar(self):
        self.use_frozen_fixture()
        raw = gzip.compress(gzip.decompress(self.archive.read_bytes()), compresslevel=1, mtime=0)
        self.archive.write_bytes(raw)
        self.checksum.write_text(f"{hashlib.sha256(raw).hexdigest()}  {self.archive.name}\n", encoding="utf-8")
        self.assertIn("frozen archive SHA-256", self.run_builder("--check", succeeds=False).stderr)

    def test_frozen_release_rejects_changed_historical_source(self):
        self.use_frozen_fixture()
        source = self.archive.with_name(COMMENT_SOURCE + ".tar.gz")
        source.write_bytes(source.read_bytes() + b"x")
        self.assertIn("Historical CLI source archive SHA-256 mismatch",
                      self.run_builder("--check", succeeds=False).stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
