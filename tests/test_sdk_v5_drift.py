#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Negative controls for the sealed v5.0.0 / v5.0.1 SDK rebuild and checkout drift gate."""
from __future__ import annotations

import ast
import hashlib
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATE = "tools/verify_sdk_v5.py"
BUILDER = "tools/build_sdk_v5.py"
ARCHIVE_V500 = "public/releases/vericull-oss-sdk-v5.tar.gz"
ARCHIVE_V501 = "public/releases/vericull-oss-sdk-v5.0.1.tar.gz"
V501_MANIFEST = "public/audit/v5.0.1-assurance-manifest.json"
IS_V501 = (ROOT / V501_MANIFEST).is_file()
ARCHIVE = ARCHIVE_V501 if IS_V501 else ARCHIVE_V500
LEDGER = "release/sdk-v501-drift.json" if IS_V501 else "release/sdk-v5-drift.json"
DRIFT_TARGET = "Makefile" if IS_V501 else "README.md"
ARCHIVE_MEMBER_PREFIX = "vericull-oss-sdk-v5.0.1" if IS_V501 else "vericull-oss-sdk-v5"


class SdkDriftControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="vericull-sdk-control-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        declarations = ast.parse((ROOT / BUILDER).read_bytes()).body
        names = set(next(ast.literal_eval(node.value) for node in declarations
                         if isinstance(node, ast.AnnAssign) and node.target.id == "SDK_V5_FILES"))
        if IS_V501:
            with tarfile.open(ROOT / ARCHIVE_V501, mode="r:gz") as tar:
                for member in tar.getmembers():
                    if not member.isreg():
                        continue
                    rel = member.name.split("/", 1)[1] if "/" in member.name else member.name
                    if rel != "SHA256SUMS.txt":
                        names.add(rel)
        evidence = [
            GATE, BUILDER, LEDGER, ARCHIVE_V500,
            "public/audit/v5-assurance-manifest.json",
            "public/audit/merkle-dossier-v5.json",
        ]
        if IS_V501:
            evidence.extend([ARCHIVE_V501, V501_MANIFEST])
        for name in sorted(names | set(evidence)):
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, target)
        self.ledger_path = self.root / LEDGER
        self.ledger = json.loads(self.ledger_path.read_bytes())

    def run_gate(self, option="--verify"):
        return subprocess.run(
            [sys.executable, "-I", "-B", GATE, option], cwd=self.root,
            text=True, capture_output=True, timeout=60,
        )

    def expect_rejection(self, diagnostic):
        before = self.ledger_path.read_bytes()
        result = self.run_gate()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(diagnostic, result.stderr)
        self.assertEqual(self.ledger_path.read_bytes(), before)

    def write_ledger(self):
        self.ledger_path.write_text(json.dumps(self.ledger), encoding="utf-8")

    def test_verified_ledger_is_read_only_and_regenerates_identically(self):
        original = self.ledger_path.read_bytes()
        before = self.ledger_path.stat()
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        after = self.ledger_path.stat()
        self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
        self.assertEqual(self.ledger_path.read_bytes(), original)
        self.ledger_path.unlink()
        result = self.run_gate("--write-drift-ledger")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.ledger_path.read_bytes(), original)

    def test_nc_undeclared_input_change(self):
        path = self.root / "LICENSE-MIT"
        path.write_bytes(path.read_bytes() + b"\n")
        self.expect_rejection("drift outside the allowed paths: LICENSE-MIT")

    def test_nc_missing_ledger_entry(self):
        self.ledger["entries"] = [row for row in self.ledger["entries"] if row["path"] != DRIFT_TARGET]
        self.write_ledger()
        self.expect_rejection(f"undeclared SDK drift: {DRIFT_TARGET}")

    def test_nc_incorrect_digests(self):
        row = self.ledger["entries"][0]
        for field in ("signed_sha256", "current_sha256"):
            with self.subTest(field=field):
                original = row[field]
                row[field] = "0" * 64
                self.write_ledger()
                self.expect_rejection(f"ledger entry mismatch: {row['path']}")
                row[field] = original

    def test_nc_forbidden_native_source_with_matching_ledger_digests(self):
        name = "native/vericull_core_v5.c"
        source = self.root / name
        signed = source.read_bytes()
        changed = signed + b"\n"
        self.ledger["entries"].append({
            "path": name, "signed_sha256": hashlib.sha256(signed).hexdigest(),
            "current_sha256": hashlib.sha256(changed).hexdigest(), "reason": "Mutation control.",
        })
        self.ledger["entries"].sort(key=lambda row: row["path"])
        self.write_ledger()
        self.expect_rejection(f"disallowed ledger path: {name}")
        source.write_bytes(changed)
        self.expect_rejection(f"drift outside the allowed paths: {name}")

    def test_nc_single_archive_byte(self):
        for arc in ([ARCHIVE_V500, ARCHIVE_V501] if IS_V501 else [ARCHIVE_V500]):
            with self.subTest(archive=arc):
                archive = self.root / arc
                orig = archive.read_bytes()
                raw = bytearray(orig)
                raw[4] ^= 1  # Change only gzip MTIME. The decompressed payload is still valid.
                archive.write_bytes(raw)
                self.expect_rejection(f"SHA-256 mismatch: {arc}")
                archive.write_bytes(orig)

    def test_nc_stale_ledger_entry(self):
        with tarfile.open(self.root / ARCHIVE, mode="r:gz") as package:
            signed = package.extractfile(f"{ARCHIVE_MEMBER_PREFIX}/{DRIFT_TARGET}").read()
        (self.root / DRIFT_TARGET).write_bytes(signed)
        self.expect_rejection(f"stale ledger entry: {DRIFT_TARGET}")

    def test_nc_duplicate_ledger_entry(self):
        self.ledger["entries"].append(self.ledger["entries"][0].copy())
        self.write_ledger()
        self.expect_rejection(f"duplicate ledger path: {self.ledger['entries'][0]['path']}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
