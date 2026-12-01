#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Positive and negative controls for tools/vericull_pqc_gate.py."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import vericull_pqc_gate as gate  # noqa: E402
from vericull.core import canonical_json, ed25519_pubkey_from_seed, ed25519_sign  # noqa: E402


def _make_cbom(items: list[tuple[str, str, str]], meta_override: dict[str, str] | None = None) -> bytes:
    counts = {"깨짐": 0, "버팀": 0, "모름": 0}
    components = []
    for name, ko_v, en_v in items:
        if ko_v in counts:
            counts[ko_v] += 1
        components.append({
            "type": "cryptographic-asset",
            "name": name,
            "properties": [
                {"name": "riscon:pqc:verdict", "value": ko_v},
                {"name": "riscon:pqc:verdict_en", "value": en_v},
                {"name": "riscon:pqc:surface", "value": "source"},
                {"name": "riscon:pqc:location", "value": "app.py:10"},
            ],
        })
    meta_map = {
        "riscon:pqc:count_깨짐": str(counts["깨짐"]),
        "riscon:pqc:count_버팀": str(counts["버팀"]),
        "riscon:pqc:count_모름": str(counts["모름"]),
        "riscon:pqc:total_findings": str(len(components)),
    }
    if meta_override:
        meta_map.update(meta_override)
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "properties": [{"name": k, "value": v} for k, v in meta_map.items()],
        },
        "components": components,
    }
    return json.dumps(doc, ensure_ascii=False).encode("utf-8")


class PqcGateUnitTests(unittest.TestCase):
    def assert_receipt_integrity(self, receipt: dict) -> None:
        self.assertEqual(receipt["schema"], gate.RECEIPT_SCHEMA)
        self.assertEqual(receipt["composite_score"], "none")
        self.assertIsNone(receipt["human_auditor_decision"])
        self.assertIs(receipt["is_human_approval"], False)
        body = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
        expected = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
        self.assertEqual(receipt["receipt_sha256"], expected)

    def test_cbom_pass_block_hold_and_empty(self) -> None:
        r_pass = gate.evaluate_cbom_bytes(_make_cbom([("ML-DSA-65", "버팀", "survives")]))
        self.assertEqual(r_pass["verdict"], "PASS")
        self.assert_receipt_integrity(r_pass)

        r_block = gate.evaluate_cbom_bytes(_make_cbom([
            ("ML-DSA-65", "버팀", "survives"),
            ("RSA-2048", "깨짐", "broken"),
        ]))
        self.assertEqual(r_block["verdict"], "BLOCK")
        self.assertEqual(r_block["metrics"]["broken"], 1)
        self.assert_receipt_integrity(r_block)

        r_hold = gate.evaluate_cbom_bytes(_make_cbom([
            ("ML-KEM-768", "버팀", "survives"),
            ("CustomAlg", "모름", "unknown"),
        ]))
        self.assertEqual(r_hold["verdict"], "HOLD")
        self.assertEqual(r_hold["metrics"]["unknown"], 1)
        self.assert_receipt_integrity(r_hold)

        r_empty = gate.evaluate_cbom_bytes(_make_cbom([]))
        self.assertEqual(r_empty["verdict"], "FAIL")
        self.assertEqual(r_empty["reason"], "empty_cbom_components")

    def test_cbom_nc_rejects_metadata_spoof_duplicate_keys_and_conflict(self) -> None:
        spoofed = _make_cbom(
            [("RSA-2048", "깨짐", "broken")],
            meta_override={"riscon:pqc:count_깨짐": "0"},
        )
        r_spoof = gate.evaluate_cbom_bytes(spoofed)
        self.assertEqual(r_spoof["verdict"], "FAIL")
        self.assertIn("metadata_count_tampered", r_spoof["reason"])

        conflict = _make_cbom([("RSA-2048", "깨짐", "survives")])
        r_conf = gate.evaluate_cbom_bytes(conflict)
        self.assertEqual(r_conf["verdict"], "FAIL")
        self.assertIn("conflicting_component_verdict", r_conf["reason"])

        dup_json = b'{"bomFormat":"CycloneDX","bomFormat":"CycloneDX","specVersion":"1.6","components":[]}'
        r_dup = gate.evaluate_cbom_bytes(dup_json)
        self.assertEqual(r_dup["verdict"], "FAIL")
        self.assertIn("malformed_strict_json", r_dup["reason"])

        nan_json = b'{"bomFormat":"CycloneDX","specVersion":"1.6","x":NaN,"components":[]}'
        r_nan = gate.evaluate_cbom_bytes(nan_json)
        self.assertEqual(r_nan["verdict"], "FAIL")

    def test_tls_strict_kex_only_and_nc_spoof_rejection(self) -> None:
        hybrid_classical_cert = {
            "host": "vericull.risconlabs.com",
            "port": 443,
            "reachable": True,
            "protocol": "TLSv1.3",
            "negotiated_group": "X25519MLKEM768",
            "hybrid_pq_kex": True,
            "kex_verdict": "버팀",
            "leaf_pubkey": "id-ecPublicKey, 256 bit",
            "leaf_sigalg": "ecdsa-with-SHA256",
            "cert_chain_verdict": "깨짐",
            "chain": [{
                "depth": 0,
                "public_key": "id-ecPublicKey, 256 bit",
                "signature_algorithm": "ecdsa-with-SHA256",
                "verdict": "깨짐",
            }],
        }
        raw = json.dumps([hybrid_classical_cert], ensure_ascii=False).encode("utf-8")
        r_strict = gate.evaluate_tls_bytes(raw, policy="strict")
        self.assertEqual(r_strict["verdict"], "HOLD")
        self.assertEqual(r_strict["reason"], "hybrid_pq_kex_ok_cert_chain_classical_transition")
        self.assert_receipt_integrity(r_strict)

        r_kex = gate.evaluate_tls_bytes(raw, policy="kex-only")
        self.assertEqual(r_kex["verdict"], "PASS")
        self.assert_receipt_integrity(r_kex)

        full_pq = {
            "host": "pq.example.test",
            "port": 443,
            "reachable": True,
            "negotiated_group": "X25519MLKEM768",
            "hybrid_pq_kex": True,
            "kex_verdict": "버팀",
            "cert_chain_verdict": "버팀",
            "chain": [{
                "depth": 0,
                "public_key": "ML-DSA-65",
                "signature_algorithm": "ML-DSA-65",
                "verdict": "버팀",
            }],
        }
        r_pq = gate.evaluate_tls_bytes(json.dumps({"results": [full_pq]}, ensure_ascii=False).encode("utf-8"))
        self.assertEqual(r_pq["verdict"], "PASS")

        classical_kex = {
            "host": "legacy.example.test",
            "port": 443,
            "reachable": True,
            "negotiated_group": "X25519",
            "hybrid_pq_kex": False,
            "kex_verdict": "깨짐",
            "leaf_pubkey": "RSA, 2048 bit",
            "leaf_sigalg": "sha256WithRSAEncryption",
            "cert_chain_verdict": "깨짐",
            "chain": [],
        }
        r_cls = gate.evaluate_tls_bytes(json.dumps(classical_kex, ensure_ascii=False).encode("utf-8"))
        self.assertEqual(r_cls["verdict"], "BLOCK")

        # Negative control: spoofed kex_verdict on plain X25519 must FAIL closed.
        spoofed_kex = dict(classical_kex, kex_verdict="버팀", hybrid_pq_kex=True)
        r_spoof = gate.evaluate_tls_bytes(json.dumps(spoofed_kex, ensure_ascii=False).encode("utf-8"))
        self.assertEqual(r_spoof["verdict"], "FAIL")
        self.assertIn("tls_kex_verdict_spoofed", r_spoof["reason"])

        # Negative control: spoofed cert_chain_verdict on RSA-2048 leaf must FAIL closed.
        spoofed_cert = dict(classical_kex, cert_chain_verdict="버팀")
        r_cspoof = gate.evaluate_tls_bytes(json.dumps(spoofed_cert, ensure_ascii=False).encode("utf-8"))
        self.assertEqual(r_cspoof["verdict"], "FAIL")
        self.assertIn("tls_chain_verdict_spoofed", r_cspoof["reason"])

    def test_contract_passes_and_nc_rejects_private_leak(self) -> None:
        contract_path = ROOT / "docs" / "audit" / "pqc-hub-spoke-contract.json"
        r_ok = gate.evaluate_contract_bytes(contract_path.read_bytes())
        self.assertEqual(r_ok["verdict"], "PASS", r_ok)
        self.assert_receipt_integrity(r_ok)

        leaked = contract_path.read_text(encoding="utf-8").replace(
            "private repositories",
            "/Volumes/private/hndl-triage",
        ).encode("utf-8")
        r_leak = gate.evaluate_contract_bytes(leaked)
        self.assertEqual(r_leak["verdict"], "FAIL")
        self.assertIn("public_contract_forbidden_pattern", r_leak["reason"])

    def test_sidecar_nc_small_order_ed25519_and_missing_engines_fail_closed(self) -> None:
        ok, reason = gate.ed25519_strict_guard(
            bytes.fromhex("0100000000000000000000000000000000000000000000000000000000000000"),
            b"\x00" * 64,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "small_order_pubkey")

        with tempfile.TemporaryDirectory(prefix="vc-pqc-nc-") as td:
            d = Path(td)
            art = d / "release.bin"
            art.write_bytes(b"vericull-pqc-sidecar-nc-payload\n")
            seed = hashlib.sha256(b"vericull-pqc-test-seed-1").digest()
            pub = ed25519_pubkey_from_seed(seed, allow_pure_python_secret_ops=True)
            sig = ed25519_sign(seed, art.read_bytes(), allow_pure_python_secret_ops=True)
            csig = d / "release.bin.sig"
            csig.write_bytes(sig)

            pqc_pub = b"\x42" * 32
            bundle = {
                "schema": "riscon-release-hybrid-pubbundle/v1",
                "classical_alg": "Ed25519",
                "classical_pub_hex": pub.hex(),
                "pqc_alg": "ML-DSA-65",
                "pqc_pub_hex": pqc_pub.hex(),
            }
            pqsig = {
                "schema": "riscon-release-pqsig/v1",
                "artifact_size": art.stat().st_size,
                "artifact_sha256": hashlib.sha256(art.read_bytes()).hexdigest(),
                "artifact_sha3_256": hashlib.sha3_256(art.read_bytes()).hexdigest(),
                "classical_alg": "Ed25519",
                "classical_sig_sha256": hashlib.sha256(sig).hexdigest(),
                "classical_sig_sha3_256": hashlib.sha3_256(sig).hexdigest(),
                "classical_pubkey_sha3_256": hashlib.sha3_256(pub).hexdigest(),
                "pqc_alg": "ML-DSA-65",
                "pqc_pubkey_sha3_256": hashlib.sha3_256(pqc_pub).hexdigest(),
                "context_hex": gate.RELEASE_CTX_HEX,
                "pqc_signature_hex": "aa" * 64,
            }
            bp = d / "bundle.pub.json"
            pp = d / "release.bin.pqsig.json"
            bp.write_text(json.dumps(bundle), encoding="utf-8")
            pp.write_text(json.dumps(pqsig), encoding="utf-8")

            # Missing binaries must fail closed (never single-engine or classical-only pass).
            r_miss = gate.verify_hybrid_sidecar(art, csig, pp, bp, d / "no_c11", d / "no_go")
            self.assertEqual(r_miss["verdict"], "FAIL")
            self.assertEqual(r_miss["reason"], "pqc_c11_engine_missing")

            # Passing the same executable for both engines must fail closed.
            fake = d / "same_bin"
            fake.write_text("#!/bin/sh\necho PASS\n", encoding="utf-8")
            fake.chmod(0o755)
            r_same = gate.verify_hybrid_sidecar(art, csig, pp, bp, fake, fake)
            self.assertEqual(r_same["verdict"], "FAIL")
            self.assertEqual(r_same["reason"], "pqc_engines_not_independent")

            # Live real dual-engine test when PQ_VERIFY_C11_BIN and PQ_VERIFY_GO_BIN are supplied.
            c11_env = os.environ.get("PQ_VERIFY_C11_BIN", "")
            go_env = os.environ.get("PQ_VERIFY_GO_BIN", "")
            if c11_env and go_env and Path(c11_env).is_file() and Path(go_env).is_file():
                c11_bin = Path(c11_env)
                go_bin = Path(go_env)
                for pqc_alg in ("ML-DSA-65", "SLH-DSA-SHAKE-128f"):
                    with self.subTest(pqc_alg=pqc_alg):
                        self._run_live_dual_engine_roundtrip(d, pqc_alg, c11_bin, go_bin)

    def _run_live_dual_engine_roundtrip(self, workdir: Path, pqc_alg: str, c11_bin: Path, go_bin: Path) -> None:
        if pqc_alg.startswith("ML-DSA"):
            kg_cmd = f"DSA_KEYGEN {pqc_alg} {os.urandom(32).hex()}"
            sign_op = "DSA_SIGN"
        else:
            kg_cmd = f"SLH_KEYGEN {pqc_alg} {os.urandom(16).hex()} {os.urandom(16).hex()} {os.urandom(16).hex()}"
            sign_op = "SLH_SIGN"

        kg_out = gate._run_pq_batch(c11_bin, kg_cmd).split()
        self.assertEqual(kg_out[0], "OK", kg_out)
        pqc_pub_hex, pqc_priv_hex = kg_out[1], kg_out[2]

        art = workdir / f"art-{pqc_alg}.bin"
        art.write_bytes(f"vericull-live-hybrid-{pqc_alg}\n".encode("utf-8"))
        seed = os.urandom(32)
        ed_pub = ed25519_pubkey_from_seed(seed, allow_pure_python_secret_ops=True)
        ed_sig = ed25519_sign(seed, art.read_bytes(), allow_pure_python_secret_ops=True)
        csig = workdir / f"art-{pqc_alg}.bin.sig"
        csig.write_bytes(ed_sig)

        bundle = {
            "schema": "riscon-release-hybrid-pubbundle/v1",
            "classical_alg": "Ed25519",
            "classical_pub_hex": ed_pub.hex(),
            "pqc_alg": pqc_alg,
            "pqc_pub_hex": pqc_pub_hex,
        }
        pqdoc = {
            "schema": "riscon-release-pqsig/v1",
            "artifact_size": art.stat().st_size,
            "artifact_sha256": hashlib.sha256(art.read_bytes()).hexdigest(),
            "artifact_sha3_256": hashlib.sha3_256(art.read_bytes()).hexdigest(),
            "classical_alg": "Ed25519",
            "classical_sig_sha256": hashlib.sha256(ed_sig).hexdigest(),
            "classical_sig_sha3_256": hashlib.sha3_256(ed_sig).hexdigest(),
            "classical_pubkey_sha3_256": hashlib.sha3_256(ed_pub).hexdigest(),
            "pqc_alg": pqc_alg,
            "pqc_pubkey_sha3_256": hashlib.sha3_256(bytes.fromhex(pqc_pub_hex)).hexdigest(),
            "context_hex": gate.RELEASE_CTX_HEX,
        }
        tr_hex = gate.build_pqsig_transcript(pqdoc).hex()
        sig_out = gate._run_pq_batch(
            c11_bin,
            f"{sign_op} {pqc_alg} pure none {pqc_priv_hex} {tr_hex} {gate.RELEASE_CTX_HEX} -",
        ).split()
        self.assertEqual(sig_out[0], "OK", sig_out)
        pqdoc["pqc_signature_hex"] = sig_out[1]

        bp = workdir / f"bundle-{pqc_alg}.pub.json"
        pp = workdir / f"art-{pqc_alg}.pqsig.json"
        bp.write_text(json.dumps(bundle), encoding="utf-8")
        pp.write_text(json.dumps(pqdoc), encoding="utf-8")

        # 1. Valid dual-engine verification passes.
        r_ok = gate.verify_hybrid_sidecar(art, csig, pp, bp, c11_bin, go_bin)
        self.assertEqual(r_ok["verdict"], "PASS", r_ok)
        self.assertEqual(r_ok["reason"], "HYBRID_DUAL_VERIFIED")
        self.assert_receipt_integrity(r_ok)

        # 2. 1-bit tamper on PQC signature fails closed.
        bad_sig = bytearray(bytes.fromhex(pqdoc["pqc_signature_hex"]))
        bad_sig[0] ^= 0x01
        pp_bad = workdir / f"art-{pqc_alg}.badpqc.json"
        pp_bad.write_text(json.dumps({**pqdoc, "pqc_signature_hex": bad_sig.hex()}), encoding="utf-8")
        r_bad_pqc = gate.verify_hybrid_sidecar(art, csig, pp_bad, bp, c11_bin, go_bin)
        self.assertEqual(r_bad_pqc["verdict"], "FAIL")
        self.assertEqual(r_bad_pqc["reason"], "pqc_c11_verify_rejected")

        # 3. Algorithm downgrade in pinned bundle fails closed.
        other_alg = "ML-DSA-44" if pqc_alg != "ML-DSA-44" else "ML-DSA-87"
        bp_down = workdir / f"bundle-{pqc_alg}.down.json"
        bp_down.write_text(json.dumps({**bundle, "pqc_alg": other_alg}), encoding="utf-8")
        r_down = gate.verify_hybrid_sidecar(art, csig, pp, bp_down, c11_bin, go_bin)
        self.assertEqual(r_down["verdict"], "FAIL")
        self.assertEqual(r_down["reason"], "algorithm_downgrade_or_mismatch")

        # 4. 1-bit tamper on Ed25519 signature fails closed.
        bad_ed = bytearray(ed_sig)
        bad_ed[0] ^= 0x01
        csig_bad = workdir / f"art-{pqc_alg}.baded.sig"
        csig_bad.write_bytes(bytes(bad_ed))
        r_bad_ed = gate.verify_hybrid_sidecar(art, csig_bad, pp, bp, c11_bin, go_bin)
        self.assertEqual(r_bad_ed["verdict"], "FAIL")

        # 5. CLI smoke check.
        proc = subprocess.run(
            [
                sys.executable, "-I", "-B", str(ROOT / "tools" / "vericull_pqc_gate.py"),
                "verify-sidecar",
                "--artifact", str(art),
                "--classical-sig", str(csig),
                "--pqsig", str(pp),
                "--pinned-bundle", str(bp),
                "--c11-bin", str(c11_bin),
                "--go-bin", str(go_bin),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
