#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Regression & ephemeral-key round-trip test for Vericull v5.0.1 additive Epoch 21 reseal."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import run_phase20_v501_reseal as R


class TestV501AdditiveReseal(unittest.TestCase):
    def test_ephemeral_sign_verify_and_v500_preservation(self):
        # Skip gracefully only if phase18-v5.0.1-linux-witness-receipt.json has not yet been staged
        p18_path = ROOT / R.P18_LINUX_REL
        if not p18_path.is_file():
            self.fail(f"Missing required v5.0.1 Linux witness receipt: {R.P18_LINUX_REL}")
        with tempfile.TemporaryDirectory(prefix="vericull-v501-reseal-test-") as td:
            tmp_root = Path(td) / "repo"
            # Copy ONLY the files referenced by V501_MERKLE_LEAVES + MANIFEST_V501_ARTIFACTS + reproducer tests
            needed = set(R.V501_MERKLE_LEAVES) | set(R.MANIFEST_V501_ARTIFACTS) | set(R.EPOCH21_ARTIFACTS)
            needed -= {R.LEDGER_REL, R.MERKLE_REL, R.CHAIN_REL, R.MANIFEST_REL}
            for rel in sorted(needed):
                src = ROOT / rel
                dst = tmp_root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)

            v500_before = {
                rel: hashlib.sha256((tmp_root / rel).read_bytes()).hexdigest()
                for rel in (R.V5_0_0_MANIFEST_REL, R.V5_0_0_CHAIN_REL, R.V5_0_0_MERKLE_REL)
            }

            # Generate throwaway ephemeral test Ed25519 key (NEVER touches publisher key)
            seed = hashlib.sha256(b"vericull-v501-ephemeral-test-seed-not-publisher").digest()
            key_path = Path(td) / "ephemeral_key.json"
            key_path.write_text(json.dumps({"seed_hex": seed.hex()}), encoding="utf-8")

            # Must refuse non-publisher key when allow_custom_key=False
            with self.assertRaises(RuntimeError):
                R.sign_all_v501(tmp_root, key_path, allow_custom_key=False)

            # Must sign and verify cleanly with allow_custom_key=True
            res = R.sign_all_v501(tmp_root, key_path, allow_custom_key=True)
            self.assertEqual(res["v501_reseal"], "VERIFIED")
            self.assertEqual(res["v501_chain_epoch"], 21)
            self.assertEqual(res["closed_defects"], 5)
            self.assertEqual(res["negative_controls_caught"], 4)

            # All v5.0.0 sealed artifacts MUST be bit-identical
            for rel, before_sha in v500_before.items():
                after_sha = hashlib.sha256((tmp_root / rel).read_bytes()).hexdigest()
                self.assertEqual(after_sha, before_sha, f"v5.0.0 file modified: {rel}")

            # Disk tamper on SDK must fail verification closed
            sdk_p = tmp_root / R.SDK_REL
            sdk_p.write_bytes(sdk_p.read_bytes() + b"\x00")
            pub_hex = R._load_seed(key_path)[1]
            with self.assertRaises(RuntimeError):
                R.verify_all_v501(tmp_root, expected_pubkey_hex=pub_hex)


if __name__ == "__main__":
    unittest.main()
