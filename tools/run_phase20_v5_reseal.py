#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
Phase 20 Epoch 17-20 v5 Assurance Reseal & Independent Verifier.

Generates and Ed25519-signs additive v5 assurance artifacts chaining directly off
`public/audit/attestation-chain.json` Epoch 16 (`P16-PUBLIC-REDACTION-RESEAL`) while
preserving 41/42 v4.0.0 baseline Merkle leaves bit-identical to `32a17f4`:
  1. `public/audit/audit-defect-ledger-v5.json`   (`vericull.audit-defect-ledger.v5`)
  2. `public/audit/merkle-dossier-v5.json`        (`vericull.merkle-dossier.v5`, RFC 6962 binary SHA-256)
  3. `public/audit/attestation-chain-v5.json`     (`vericull.attestation-chain.v5`, Epochs 17..20 off Epoch 16 head)
  4. `public/audit/v5-assurance-manifest.json`    (`vericull.assurance-manifest.v5`, publisher-signed + supersedes)

Usage:
    python3 -B tools/run_phase20_v5_reseal.py --sign [--key-file PATH]
    python3 -I -B tools/run_phase20_v5_reseal.py --verify
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vericull import core as K

DEFAULT_KEY_FILE = Path(os.path.expanduser("~/.riscon/vericull/signing_key.json"))
EMBEDDED_PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
EMBEDDED_PUBLISHER_FPR_HEX = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"
V4_0_0_MANIFEST_SHA256 = "ef92491e98021de996f77761545c5ddd4c02af2b8720cd71c84efc218919dc21"
V4_0_0_MERKLE_ROOT_SHA256 = "bc6d65cfa98967d7d2add7af202083d4959c199dfebf4f8b74b58a525175e79c"
V4_EPOCH15_HEAD_SHA256 = "8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041"
V4_0_1_EPOCH16_HEAD_SHA256 = "854ca9224d20f5345deacec184cf38933b4cabd02b151c5936f23915c2ddf6d4"
V4_0_1_MANIFEST_SHA256 = "2f62e080924dfdf7276fe5bb4392a9e4cff39a4b3e90fd982b54b66614359ded"
V4_0_1_MERKLE_ROOT_SHA256 = "f661034f76964a17d534b67038d4b103a4f102aeff9009fb66a2c24b2de6bb62"
V4_0_1_CONTRACT_SHA256 = "0a2940014e8262d3251c15a9a1c468e2650764ae403718cab9cc3da530647fac"
V4_0_1_H00_SHA256 = "a2a7b26d3a2defecb1714d34a6a22d44c65b6f757a377038080d3f8c88996913"
GENERATED_ON = "2026-11-26"

LEDGER_V5_REL = "public/audit/audit-defect-ledger-v5.json"
MERKLE_V5_REL = "public/audit/merkle-dossier-v5.json"
CHAIN_V5_REL = "public/audit/attestation-chain-v5.json"
MANIFEST_V5_REL = "public/audit/v5-assurance-manifest.json"
V4_MANIFEST_REL = "public/audit/assurance-manifest.json"
V4_MERKLE_REL = "public/audit/merkle-dossier.json"
V4_LEDGER_REL = "public/audit/audit-defect-ledger.json"

MANIFESTO_ANCHOR = {
    "ko": "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다.",
    "en": "One human audits one ASI. What leads is existence, not capability.",
    "author": "Byung Chul (Alex) Lee, Founder, RISCON Labs",
}

# Strictly acyclic v5 Merkle leaves (excludes merkle-dossier-v5.json, attestation-chain-v5.json, v5-assurance-manifest.json)
# Covers ALL runtime execution modules (C11, Python, JS/Worker), audit reports, supply-chain/TEE artifacts, and contracts.
V5_MERKLE_LEAVES: tuple[str, ...] = (
    ".github/workflows/slsa-release.yml",
    "clouds/confidential/verify_tee_quote.py",
    "corpus/real-oss-cve-v2.json",
    "docs/audit/VERICULL-V5-AUDIT-PROTOCOL.md",
    "docs/audit/integration-contract-p17-p20.json",
    "include/vericull_core_v5.h",
    "native/vericull-gbdt-v5.json",
    "native/vericull_core_v5.c",
    "native/vericull_v5_ac.inc",
    "native/vericull_v5_gbdt_recall.inc",
    "native/vericull_v5_lex.inc",
    "native/vericull_v5_lexaux.inc",
    "native/vericull_v5_lexidx.inc",
    "native/vericull_v5_lexutil.inc",
    "native/vericull_v5_math.inc",
    "public/audit/audit-defect-ledger-v5.json",
    "public/audit/merkle-dossier.json",
    "public/audit/phase17-v5-core-report.json",
    "public/audit/phase18-semantic-cve-report.json",
    "public/audit/phase19-supply-chain-tee-report.json",
    "public/audit/phase19/libvericull_core_v5.so.sigstore.json",
    "public/audit/phase19/slsa-v5-repro-manifest.json",
    "public/audit/phase19/tee-witness-bundle.json",
    "public/audit/phase19/transparency-anchors.json",
    "public/audit/phase19/vericull-v5-repro-kit.tar.gz.sigstore.json",
    "public/audit/phase19/vericull-v5-repro-manifest.json.sigstore.json",
    "public/audit/phase20-family-gates-report.json",
    "public/releases/vericull-oss-sdk-v5.tar.gz",
    "public/scripts/verifier-core-v5-audit.js",
    "public/scripts/verifier-core-v5-features.js",
    "public/scripts/verifier-core-v5-lex.js",
    "public/scripts/verifier-core-v5-lexaux.js",
    "public/scripts/verifier-core-v5-receipt.js",
    "public/scripts/verifier-core-v5.js",
    "public/scripts/verifier-core.js",
    "src/family-gates.js",
    "src/ntsb.js",
    "src/request-body.js",
    "src/sarif.js",
    "src/token-store.js",
    "src/worker.js",
    "tools/build_sdk_v5.py",
    "vericull/calc_gate.py",
    "vericull/cli.py",
    "vericull/cli_ux.py",
    "vericull/cli_v5_ops.py",
    "vericull/core.py",
    "vericull/core_v5.py",
    "vericull/core_v5_adjudicate.py",
    "vericull/core_v5_features.py",
    "vericull/core_v5_lex.py",
    "vericull/core_v5_lexaux.py",
    "vericull/core_v5_native.py",
    "vericull/core_v5_receipt.py",
    "vericull/core_v5_source.py",
    "vericull/core_v5_sweep.py",
    "vericull/cve_pack.py",
    "vericull/exec_witness.py",
    "vericull/family_gates.py",
    "vericull/mcp_server.py",
    "vericull/semantic.py",
    "vericull/suite.py",
)

V5_EPOCHS: tuple[tuple[int, str, str, tuple[str, ...]], ...] = (
    (
        17,
        "P17-ABI500-CORE",
        "Phase 17: pure ISO C11 ABI 500 core (0 libm/C++), exact integer Wilson quorum, Cody-Waite deterministic sigmoid, micro-dollar strings, and receipt v5 (closes LIM-04/05/07/08/12)",
        (
            "include/vericull_core_v5.h",
            "native/vericull_core_v5.c",
            "vericull/core.py",
            "vericull/core_v5.py",
            "vericull/core_v5_adjudicate.py",
            "vericull/core_v5_features.py",
            "vericull/core_v5_lex.py",
            "vericull/core_v5_lexaux.py",
            "vericull/core_v5_native.py",
            "vericull/core_v5_receipt.py",
            "vericull/core_v5_source.py",
            "vericull/core_v5_sweep.py",
            "public/scripts/verifier-core.js",
            "public/scripts/verifier-core-v5.js",
            "public/scripts/verifier-core-v5-audit.js",
            "public/scripts/verifier-core-v5-features.js",
            "public/scripts/verifier-core-v5-lex.js",
            "public/scripts/verifier-core-v5-lexaux.js",
            "public/scripts/verifier-core-v5-receipt.js",
            "public/audit/phase17-v5-core-report.json",
        ),
    ),
    (
        18,
        "P18-SEMANTIC-WITNESS",
        "Phase 18: Track 2 multi-language semantic AST/CFG analyzer, deny-default zero-egress execution witness, compiled OSS CVE v2 corpus & GBDT v5 router, CVE pack verifier (closes LIM-01/02/09/10/11)",
        (
            "vericull/semantic.py",
            "vericull/exec_witness.py",
            "vericull/cve_pack.py",
            "corpus/real-oss-cve-v2.json",
            "native/vericull-gbdt-v5.json",
            "public/audit/phase18-semantic-cve-report.json",
        ),
    ),
    (
        19,
        "P19-SLSA-TEE-ANCHORS",
        "Phase 19: SLSA v1.0 provenance, 2-builder bit-identical x86-64 ELF reproducibility, Azure SEV-SNP CVM TEE witness, and offline triple transparency anchors (closes LIM-03/06)",
        (
            ".github/workflows/slsa-release.yml",
            "clouds/confidential/verify_tee_quote.py",
            "public/audit/phase19/slsa-v5-repro-manifest.json",
            "public/audit/phase19/libvericull_core_v5.so.sigstore.json",
            "public/audit/phase19/vericull-v5-repro-kit.tar.gz.sigstore.json",
            "public/audit/phase19/vericull-v5-repro-manifest.json.sigstore.json",
            "public/audit/phase19/tee-witness-bundle.json",
            "public/audit/phase19/transparency-anchors.json",
            "public/audit/phase19-supply-chain-tee-report.json",
        ),
    ),
    (
        20,
        "P20-FAMILY-GATES-V5",
        "Phase 20: 7 RISCON security-by-business gates (Python<->JS parity), ABI 500 calc-gate, pure-stdlib STDIO MCP server, Worker v5 security hardening, and Epoch 17-20 v5 assurance reseal",
        (
            "vericull/calc_gate.py",
            "vericull/family_gates.py",
            "vericull/mcp_server.py",
            "src/family-gates.js",
            "src/ntsb.js",
            "src/token-store.js",
            "src/worker.js",
            "public/audit/phase20-family-gates-report.json",
            "public/audit/audit-defect-ledger-v5.json",
            "docs/audit/VERICULL-V5-AUDIT-PROTOCOL.md",
        ),
    ),
)

MANIFEST_V5_ARTIFACTS: tuple[str, ...] = (
    "docs/audit/VERICULL-V5-AUDIT-PROTOCOL.md",
    "docs/audit/integration-contract-p17-p20.json",
    "public/audit/audit-defect-ledger-v5.json",
    "public/audit/merkle-dossier-v5.json",
    "public/audit/attestation-chain-v5.json",
    "public/audit/phase17-v5-core-report.json",
    "public/audit/phase18-semantic-cve-report.json",
    "public/audit/phase19-supply-chain-tee-report.json",
    "public/audit/phase19/libvericull_core_v5.so.sigstore.json",
    "public/audit/phase19/slsa-v5-repro-manifest.json",
    "public/audit/phase19/tee-witness-bundle.json",
    "public/audit/phase19/transparency-anchors.json",
    "public/audit/phase19/vericull-v5-repro-kit.tar.gz.sigstore.json",
    "public/audit/phase19/vericull-v5-repro-manifest.json.sigstore.json",
    "public/audit/phase20-family-gates-report.json",
    "public/releases/vericull-oss-sdk-v5.tar.gz",
    "corpus/real-oss-cve-v2.json",
    "native/vericull-gbdt-v5.json",
)


def _file_info(rel: str) -> dict[str, Any]:
    raw = (ROOT / rel).read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _load_seed(key_path: Path) -> tuple[bytes, str, str]:
    obj = K.strict_json_loads(key_path.read_bytes().decode("utf-8"))
    if "seed_hex" in obj:
        seed = bytes.fromhex(obj["seed_hex"])
    elif "pkcs8_b64" in obj:
        der = base64.b64decode(obj["pkcs8_b64"])
        if not der.startswith(K.ED25519_PKCS8_PREFIX) or len(der) != 48:
            raise ValueError("invalid Ed25519 PKCS#8 key")
        seed = der[16:]
    else:
        raise ValueError("key file missing seed_hex/pkcs8_b64")
    pub = K.ed25519_pubkey_from_seed(seed)
    return seed, pub.hex(), hashlib.sha256(pub).hexdigest()


# RFC 6962 Section 2.1 Merkle tree helpers
def _mth_leaf(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def _mth_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _rfc6962_root(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return _mth_node(_rfc6962_root(leaves[:k]), _rfc6962_root(leaves[k:]))


def _rfc6962_audit_path(idx: int, leaves: list[bytes]) -> list[dict[str, str]]:
    n = len(leaves)
    if n <= 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if idx < k:
        sub = _rfc6962_audit_path(idx, leaves[:k])
        sib = _rfc6962_root(leaves[k:]).hex()
        return sub + [{"side": "right", "hash": sib}]
    sub = _rfc6962_audit_path(idx - k, leaves[k:])
    sib = _rfc6962_root(leaves[:k]).hex()
    return sub + [{"side": "left", "hash": sib}]


def _verify_audit_path(leaf_hash_hex: str, audit_path: list[dict[str, str]], expected_root_hex: str) -> bool:
    cur = bytes.fromhex(leaf_hash_hex)
    for step in audit_path:
        sib = bytes.fromhex(step["hash"])
        if step["side"] == "right":
            cur = _mth_node(cur, sib)
        elif step["side"] == "left":
            cur = _mth_node(sib, cur)
        else:
            return False
    return cur.hex() == expected_root_hex


def _verify_phase_closure_evidence() -> dict[str, bool]:
    """Dynamically verify all 4 phase evidence reports on disk before closing LIM-01..LIM-12."""
    p17 = K.strict_json_loads((ROOT / "public/audit/phase17-v5-core-report.json").read_bytes().decode("utf-8"))
    p18 = K.strict_json_loads((ROOT / "public/audit/phase18-semantic-cve-report.json").read_bytes().decode("utf-8"))
    p19 = K.strict_json_loads((ROOT / "public/audit/phase19-supply-chain-tee-report.json").read_bytes().decode("utf-8"))
    p20 = K.strict_json_loads((ROOT / "public/audit/phase20-family-gates-report.json").read_bytes().decode("utf-8"))
    det20 = p20.get("deterministic_verification", {}) if isinstance(p20, dict) else {}
    calc20 = det20.get("calc_gate", {}) if isinstance(det20, dict) else {}
    fams20 = det20.get("family_gates", {}) if isinstance(det20, dict) else {}
    p20_ok = (
        p20.get("all_deterministic_gates_passed") is True
        and calc20.get("py_js_check_outcomes_match") is True
        and calc20.get("failing_vector_full_jcs_match") is True
        and len(fams20) == 7
        and all(isinstance(v, dict) and v.get("py_js_canonical_match") is True and v.get("gate_status") == "PASS" for v in fams20.values())
    )
    status = {
        "Phase 17": p17.get("all_passed") is True,
        "Phase 18": p18.get("all_passed") is True,
        "Phase 19": p19.get("status") == "PASS",
        "Phase 20": p20_ok,
    }
    failed = [k for k, ok in status.items() if not ok]
    if failed:
        raise RuntimeError(f"cannot certify v5 closure; underlying phase reports failed: {failed}")
    return status


def build_ledger_v5() -> dict[str, Any]:
    phase_evidence = _verify_phase_closure_evidence()
    v4_ledger = K.strict_json_loads((ROOT / V4_LEDGER_REL).read_bytes().decode("utf-8"))
    lim_closures: dict[str, tuple[str, str, list[str]]] = {
        "LIM-01-REAL-CVE-SOURCE-ONLY": (
            "Phase 18",
            "Closed by real compiled OSS CVE v2 corpus (corpus/real-oss-cve-v2.json), pinned GBDT v5 router (native/vericull-gbdt-v5.json) validated on project-disjoint and template-disjoint holdouts, and dynamic execution witness binding.",
            ["tools/run_phase18_semantic_witness.py", "tests/p18-semantic-witness.test.mjs"],
        ),
        "LIM-02-DOCUMENTED-LEXER-BLIND-SPOTS": (
            "Phase 18",
            "Closed by Track 2 multi-language semantic AST/CFG analyzer (vericull/semantic.py) with Clang preprocessor + AST pass, Python tokenize/AST, JS/TS fail-closed comment masker, Verilog expression parser, Shell heredoc/expansion parser, and YAML flow parser.",
            ["tools/run_phase18_semantic_witness.py", "tests/p18-semantic-witness.test.mjs"],
        ),
        "LIM-03-SLSA-HOSTED-BUILDER": (
            "Phase 19",
            "Closed by SLSA v1.0 provenance (.github/workflows/slsa-release.yml, public/audit/phase19/slsa-v5-repro-manifest.json, public/audit/phase19/*.sigstore.json), 2-builder bit-identical Linux x86-64 ELF reproducibility, and offline triple public transparency anchors (Rekor + FreeTSA + DigiCert).",
            ["tools/run_phase19_supply_chain_tee.py", "tests/p19-supply-chain-tee.test.mjs"],
        ),
        "LIM-04-MODEL-OUTSIDE-SIGNATURE": (
            "Phase 17",
            "Closed by ABI 500 vericull.receipt.v5 and vericull.suite-receipt.v5 cryptographically binding model_sha256, catalog_sha256, and native_v5_source_sha256 inside the Ed25519 signature.",
            ["tools/run_phase17_v5_core.py", "tests/p17-v5-core.test.mjs"],
        ),
        "LIM-05-CBMC-CPP-STL-SCOPE": (
            "Phase 17",
            "Closed by pure ISO C11 ABI 500 native core (native/vericull_core_v5.c + native/vericull_v5_*.inc) with zero C++ STL and zero libm dependencies, directly verified by CBMC.",
            ["tools/run_phase17_v5_core.py", "tests/p17-v5-core.test.mjs"],
        ),
        "LIM-06-CLOUDFLARE-ETAG-BOUNDARY": (
            "Phase 19",
            "Closed for remote runtime attestation via Azure Confidential Compute AMD SEV-SNP CVM TEE witness with offline VCEK X.509 certificate chain verification, Milan TCB floor, and Azure HCL measurement pinning.",
            ["clouds/confidential/verify_tee_quote.py", "tools/run_phase19_supply_chain_tee.py", "tests/p19-supply-chain-tee.test.mjs"],
        ),
        "LIM-07-WILSON-BINARY32-BOUNDARY": (
            "Phase 17",
            "Closed by exact integer Wilson 95% lower-bound quorum (vericull_v5_wilson_quorum_exact / wilson_quorum_exact_500) matching exact rationals across all 110 prior binary32 disagreement pairs.",
            ["tools/run_phase17_v5_core.py", "tests/p17-v5-core.test.mjs"],
        ),
        "LIM-08-LIBM-EXPF-ULP-BOUNDARY": (
            "Phase 17",
            "Closed by deterministic Cody-Waite + degree-11 Horner polynomial exp/sigmoid (vericull_v5_sigmoid_det_f32) achieving 0-ULP bit-exact parity across C11, Python, and JavaScript.",
            ["tools/run_phase17_v5_core.py", "tests/p17-v5-core.test.mjs"],
        ),
        "LIM-09-P5-RT12-64-VERILOG-PRECEDENCE-ERRATUM": (
            "Phase 18",
            "Closed by Track 2 Verilog operator-precedence AST evaluator explicitly catching unparenthesized == vs | precedence errata.",
            ["tools/run_phase18_semantic_witness.py", "tests/p18-semantic-witness.test.mjs"],
        ),
        "LIM-10-SPUB-REFACTORED-PATCH-SEMANTIC-EQUIVALENCE": (
            "Phase 18",
            "Closed by Track 2 interprocedural helper body & Clang AST mutation/escape/interposable-linkage verification plus dynamic execution witness binding.",
            ["tools/run_phase18_semantic_witness.py", "tests/p18-semantic-witness.test.mjs"],
        ),
        "LIM-11-P7-SPUB-FIXTURE-SEMANTIC-ERRATA": (
            "Phase 18",
            "Closed by replacing non-compiling compact snippet assumptions with real compiled executable C/C++/Verilog/Python/Node witnesses under deny-default zero-egress confinement.",
            ["tools/run_phase18_semantic_witness.py", "tests/p18-semantic-witness.test.mjs"],
        ),
        "LIM-12-JSON-NUMBER-MICRODOLLAR-BINARY64-CLIFF": (
            "Phase 17",
            "Closed by ABI 500 Audit Gate v5 and Phase 20 calc-gate exact decimal string micro-unit parsing (10^-6 integer arithmetic, rejecting binary64 numbers above 2^33).",
            ["tools/run_phase17_v5_core.py", "tests/p17-v5-core.test.mjs", "tests/p20-family-gates.test.mjs"],
        ),
    }

    closed_limitations = []
    for lim in v4_ledger["open_limitations"]:
        lid = lim["id"]
        phase_tag, resolution, tests = lim_closures[lid]
        if not phase_evidence.get(phase_tag):
            raise RuntimeError(f"cannot close {lid}: {phase_tag} evidence report is not PASS")
        for tpath in tests:
            if not (ROOT / tpath).is_file():
                raise RuntimeError(f"cannot close {lid}: missing reproducer_tests artifact {tpath}")
        closed_limitations.append(
            {
                **lim,
                "status": "CLOSED",
                "closed_in": phase_tag,
                "closed_on": GENERATED_ON,
                "resolution": resolution,
                "reproducer_tests": tests,
            }
        )

    defects = list(v4_ledger["defects"]) + [
        {
            "id": "VC-P17-ABI500-CLOSURE",
            "source": "Phase 17 Independent Adversarial Audits (R1..R12)",
            "severity": "HIGH",
            "summary": "Implemented pure ISO C11 ABI 500 core with exact integer Wilson quorum, deterministic 0-ULP sigmoid, bounded linear-time polyglot lexers, exact micro-dollar Audit Gate v5, and Ed25519 receipt v5 across C11, Python, and JavaScript.",
            "discovered_on": "2026-11-25",
            "closed_on": "2026-11-25",
            "status": "CLOSED",
            "reproducer_tests": ["tests/p17-v5-core.test.mjs", "tools/run_phase17_v5_core.py"],
        },
        {
            "id": "VC-P18-SEMANTIC-SANDBOX-HARDENING",
            "source": "Phase 18 Multi-Family Security Audits (R1..R16 + Blue-Team Hardening)",
            "severity": "HIGH",
            "summary": "Hardened Track 2 multi-language semantic analyzer, switched macOS Seatbelt confinement to strict (deny default) with live 8-vector zero-egress/broker probe before every witness run, closed masker desyncs, C preprocessor directive injection, Clang AST helper linkage/this tracking, CLI control-char sanitization, and CVE disclosure pack advisory-id/exit-code enforcement.",
            "discovered_on": "2026-11-25",
            "closed_on": "2026-11-26",
            "status": "CLOSED",
            "reproducer_tests": ["tests/p18-semantic-witness.test.mjs", "tools/run_phase18_semantic_witness.py"],
        },
        {
            "id": "VC-P19-SLSA-TEE-ANCHORS",
            "source": "Phase 19 Independent Adversarial Audits (R1..R5)",
            "severity": "HIGH",
            "summary": "Delivered SLSA v1.0 provenance, 2-builder bit-identical Linux x86-64 ELF verification, offline AMD SEV-SNP VCEK X.509 certificate & TCB/HCL verification, and offline triple transparency anchoring (Sigstore Rekor + FreeTSA + DigiCert).",
            "discovered_on": "2026-11-26",
            "closed_on": "2026-11-26",
            "status": "CLOSED",
            "reproducer_tests": ["tests/p19-supply-chain-tee.test.mjs", "tools/run_phase19_supply_chain_tee.py"],
        },
        {
            "id": "VC-P20-FAMILY-GATES-WORKER-V5",
            "source": "Phase 20 Full-Family Suite & Worker Hardening",
            "severity": "MEDIUM",
            "summary": "Delivered 7 RISCON security-by-business domain gates with Python<->JS bit-exact parity, ABI 500 calc-gate, pure-stdlib STDIO MCP server, and Worker v5 security hardening (HTTP->HTTPS 301 redirect, DO token revocation & per-IP rate limiting, anonymous raw-retention refusal, 32-hex v5 attestation lookup, self-asserted tier labeling, and configurable NTSB origin).",
            "discovered_on": "2026-11-26",
            "closed_on": "2026-11-26",
            "status": "CLOSED",
            "reproducer_tests": ["tests/p20-family-gates.test.mjs", "tools/run_phase20_family_gates.py"],
        },
    ]

    return {
        "schema": "vericull.audit-defect-ledger.v5",
        "generated_on": GENERATED_ON,
        "supersedes_v4_ledger_sha256": _file_info(V4_LEDGER_REL)["sha256"],
        "manifesto_anchor": MANIFESTO_ANCHOR,
        "provenance": {
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "field_exploit_execution": 0,
            "human_auditor_decision": None,
            "is_human_approval": False,
            "composite_score": "none",
        },
        "defects": defects,
        "closed_limitations": closed_limitations,
        "open_limitations": [],
        "residual_governance_boundaries": [
            "NOT_ACCREDITED_DRY_LAB_ONLY: Mechanized verification is reproducible offline and does not constitute third-party accredited certification.",
            "H-00_AUTHORITY: Single Human Auditor approval remains strictly out-of-band (human_auditor_decision=null, is_human_approval=false).",
            "LIVE_ECOSYSTEM_REMEDIATION: Live 2026-11-26 HTTP HEAD baseline scan over 8 *.risconlabs.com origins observed 4/8 origins missing strict-transport-security (reported honestly in public/audit/phase20-family-gates-report.json).",
        ],
    }


def build_merkle_v5() -> dict[str, Any]:
    v4_merkle = K.strict_json_loads((ROOT / V4_MERKLE_REL).read_bytes().decode("utf-8"))
    leaf_records: list[dict[str, Any]] = []
    leaf_hashes: list[bytes] = []
    for rel in sorted(V5_MERKLE_LEAVES):
        raw = (ROOT / rel).read_bytes()
        fsha = hashlib.sha256(raw).hexdigest()
        payload = f"{rel}\n{fsha}\n{len(raw)}".encode("utf-8")
        lh = _mth_leaf(payload)
        leaf_hashes.append(lh)
        leaf_records.append(
            {
                "path": rel,
                "bytes": len(raw),
                "sha256": fsha,
                "leaf_hash": lh.hex(),
            }
        )
    root_hex = _rfc6962_root(leaf_hashes).hex()
    for idx, rec in enumerate(leaf_records):
        rec["index"] = idx
        rec["audit_path"] = _rfc6962_audit_path(idx, leaf_hashes)
        if not _verify_audit_path(rec["leaf_hash"], rec["audit_path"], root_hex):
            raise RuntimeError(f"internal RFC 6962 audit path mismatch on {rec['path']}")

    return {
        "schema": "vericull.merkle-dossier.v5",
        "generated_on": GENERATED_ON,
        "hash_algorithm": "RFC 6962 Section 2.1 Binary SHA-256",
        "leaf_formula": 'SHA-256(0x00 || "<path>\\n<file_sha256>\\n<bytes>")',
        "v4_baseline_merkle_root_sha256": v4_merkle["merkle_root_sha256"],
        "v4_baseline_leaf_count": len(v4_merkle["leaves"]),
        "leaf_count": len(leaf_records),
        "merkle_root_sha256": root_hex,
        "provenance": {
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "human_auditor_decision": None,
            "is_human_approval": False,
            "composite_score": "none",
        },
        "leaves": leaf_records,
    }


def _chain_entry_sha256(entry_core: dict[str, Any]) -> str:
    return hashlib.sha256(("VERICULL-ATTESTATION-ENTRY-V5\n" + K.canonical_json(entry_core)).encode("utf-8")).hexdigest()


def verify_chain_v5_doc(doc: Any, trusted_pubkey_hex: str) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["attestation-chain-v5 must be a JSON object"]
    if doc.get("schema") != "vericull.attestation-chain.v5":
        errs.append("invalid schema")
    if doc.get("is_human_approval") is not False or doc.get("human_auditor_decision") is not None:
        errs.append("top-level violated is_human_approval=false / human_auditor_decision=null")
    if doc.get("prior_v4_chain_head_sha256") != V4_0_1_EPOCH16_HEAD_SHA256:
        errs.append("prior_v4_chain_head_sha256 mismatch vs v4.0.1 Epoch 16 head")
    entries = doc.get("entries")
    if not isinstance(entries, list) or not entries:
        return errs + ["entries must be non-empty list"]
    prev = V4_0_1_EPOCH16_HEAD_SHA256
    for idx, ent in enumerate(entries):
        exp_seq = 17 + idx
        if not isinstance(ent, dict):
            errs.append(f"entry[{idx}] not an object")
            continue
        if ent.get("ledger_seq") != exp_seq:
            errs.append(f"entry[{idx}] ledger_seq mismatch: got {ent.get('ledger_seq')}, expected {exp_seq}")
        if ent.get("prev_entry_sha256") != prev:
            errs.append(f"entry[{idx}] prev_entry_sha256 chain link broken")
        if ent.get("is_human_approval") is not False or ent.get("human_auditor_decision") is not None:
            errs.append(f"entry[{idx}] violated is_human_approval=false / human_auditor_decision=null")
        core = {k: v for k, v in ent.items() if k != "entry_sha256"}
        calc = _chain_entry_sha256(core)
        if ent.get("entry_sha256") != calc:
            errs.append(f"entry[{idx}] entry_sha256 mismatch")
        prev = str(ent.get("entry_sha256") or "")
    if doc.get("chain_head_sha256") != prev:
        errs.append("chain_head_sha256 disagrees with final entry")
    if doc.get("entry_count") != len(entries):
        errs.append("entry_count disagrees with entries length")

    sig_obj = doc.get("signing")
    if not isinstance(sig_obj, dict):
        return errs + ["missing signing block"]
    if str(sig_obj.get("public_key_hex") or "").lower() != trusted_pubkey_hex.lower():
        errs.append("signing.public_key_hex does not match pinned publisher key")
    payload = {k: v for k, v in doc.items() if k != "signing"}
    canon_bytes = ("VERICULL-ATTESTATION-CHAIN-V5\n" + K.canonical_json(payload)).encode("utf-8")
    p_sha = hashlib.sha256(canon_bytes).hexdigest()
    if sig_obj.get("payload_sha256") != p_sha:
        errs.append("signing.payload_sha256 mismatch")
    sig_hex = str(sig_obj.get("ed25519_signature_hex") or "")
    try:
        ok_sig = len(sig_hex) == 128 and K.ed25519_verify(bytes.fromhex(trusted_pubkey_hex), canon_bytes, bytes.fromhex(sig_hex))
    except ValueError:
        ok_sig = False
    if not ok_sig:
        errs.append("Ed25519 signature verification failed")
    return errs


def run_chain_v5_negative_controls(doc: dict[str, Any], pub_hex: str) -> list[dict[str, Any]]:
    controls: list[dict[str, Any]] = []

    # 1. Entry tamper
    d1 = copy.deepcopy(doc)
    d1["entries"][1]["summary"] = d1["entries"][1]["summary"] + " [tampered]"
    e1 = verify_chain_v5_doc(d1, pub_hex)
    if not any("entry[1] entry_sha256 mismatch" in x for x in e1):
        raise RuntimeError(f"NC-V5-1 failed to catch entry tamper: {e1}")
    controls.append({"id": "NC-V5-1-entry-tamper", "caught": True, "error_count": len(e1)})

    # 2. Fork/reorder
    d2 = copy.deepcopy(doc)
    d2["entries"][0], d2["entries"][1] = d2["entries"][1], d2["entries"][0]
    e2 = verify_chain_v5_doc(d2, pub_hex)
    if not any("chain link broken" in x for x in e2):
        raise RuntimeError(f"NC-V5-2 failed to catch reorder: {e2}")
    controls.append({"id": "NC-V5-2-fork-reorder", "caught": True, "error_count": len(e2)})

    # 3. Forged human approval
    d3 = copy.deepcopy(doc)
    d3["entries"][0]["is_human_approval"] = True
    d3["entries"][0]["human_auditor_decision"] = "APPROVED"
    e3 = verify_chain_v5_doc(d3, pub_hex)
    if not any("violated is_human_approval=false" in x for x in e3):
        raise RuntimeError(f"NC-V5-3 failed to catch forged human approval: {e3}")
    controls.append({"id": "NC-V5-3-forged-human-approval", "caught": True, "error_count": len(e3)})

    # 4. Ed25519 signature nibble flip
    d4 = copy.deepcopy(doc)
    s = d4["signing"]["ed25519_signature_hex"]
    d4["signing"]["ed25519_signature_hex"] = ("0" if s[0] != "0" else "1") + s[1:]
    e4 = verify_chain_v5_doc(d4, pub_hex)
    if e4 != ["Ed25519 signature verification failed"]:
        raise RuntimeError(f"NC-V5-4 expected exact 1-error sig failure, got: {e4}")
    controls.append({"id": "NC-V5-4-ed25519-sig-tamper", "caught": True, "error_count": len(e4)})

    return controls


def build_and_sign_chain_v5(seed: bytes, pub_hex: str, pub_fpr: str) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    prev = V4_0_1_EPOCH16_HEAD_SHA256
    for seq, ep_id, summary, arts in V5_EPOCHS:
        art_map = {rel: _file_info(rel) for rel in sorted(arts)}
        core = {
            "ledger_seq": seq,
            "epoch_id": ep_id,
            "recorded_on": GENERATED_ON,
            "prev_entry_sha256": prev,
            "summary": summary,
            "artifacts": art_map,
            "is_human_approval": False,
            "human_auditor_decision": None,
        }
        e_sha = _chain_entry_sha256(core)
        entries.append({**core, "entry_sha256": e_sha})
        prev = e_sha

    payload = {
        "schema": "vericull.attestation-chain.v5",
        "generated_on": GENERATED_ON,
        "prior_v4_0_0_epoch15_head_sha256": V4_EPOCH15_HEAD_SHA256,
        "prior_v4_chain_head_sha256": V4_0_1_EPOCH16_HEAD_SHA256,
        "prior_v4_entry_count": 16,
        "entry_count": len(entries),
        "chain_head_sha256": prev,
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "composite_score": "none",
        "field_exploit_execution": 0,
        "is_human_approval": False,
        "human_auditor_decision": None,
        "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
        "manifesto_anchor": MANIFESTO_ANCHOR,
        "entries": entries,
    }
    canon_bytes = ("VERICULL-ATTESTATION-CHAIN-V5\n" + K.canonical_json(payload)).encode("utf-8")
    p_sha = hashlib.sha256(canon_bytes).hexdigest()
    sig_hex = K.ed25519_sign(seed, canon_bytes).hex()
    doc = {
        **payload,
        "signing": {
            "algorithm": "Ed25519 (RFC 8032)",
            "domain": "VERICULL-ATTESTATION-CHAIN-V5",
            "payload_sha256": p_sha,
            "public_key_hex": pub_hex,
            "public_key_fingerprint_sha256": pub_fpr,
            "signature_tier": "SIGNED_RELEASE_KEY",
            "ed25519_signature_hex": sig_hex,
        },
    }
    errs = verify_chain_v5_doc(doc, pub_hex)
    if errs:
        raise RuntimeError(f"freshly signed attestation-chain-v5 failed verification: {errs}")
    return doc


def build_and_sign_manifest_v5(seed: bytes, pub_hex: str, pub_fpr: str) -> dict[str, Any]:
    v4_man_info = _file_info(V4_MANIFEST_REL)
    merkle_v5 = K.strict_json_loads((ROOT / MERKLE_V5_REL).read_bytes().decode("utf-8"))
    chain_v5 = K.strict_json_loads((ROOT / CHAIN_V5_REL).read_bytes().decode("utf-8"))

    artifacts = {rel: _file_info(rel) for rel in sorted(MANIFEST_V5_ARTIFACTS)}
    payload = {
        "schema": "vericull.assurance-manifest.v5",
        "version": "5.0.0",
        "abi_version": 500,
        "generated_on": GENERATED_ON,
        "supersedes": {
            "v4_0_0_assurance_manifest_sha256": V4_0_0_MANIFEST_SHA256,
            "v4_0_0_merkle_root_sha256": V4_0_0_MERKLE_ROOT_SHA256,
            "v4_0_0_epoch15_chain_head_sha256": V4_EPOCH15_HEAD_SHA256,
            "v4_0_1_assurance_manifest_sha256": v4_man_info["sha256"],
            "v4_0_1_merkle_root_sha256": merkle_v5["v4_baseline_merkle_root_sha256"],
            "v4_0_1_epoch16_chain_head_sha256": V4_0_1_EPOCH16_HEAD_SHA256,
            "v4_0_1_redacted_contract_sha256": V4_0_1_CONTRACT_SHA256,
            "v4_0_1_h00_audit_report_sha256": V4_0_1_H00_SHA256,
            "v4_baseline_merkle_root_sha256": merkle_v5["v4_baseline_merkle_root_sha256"],
            "release_lineage_note": "Additive v5.0.0 assurance seal chaining Epochs 17..20 directly off canonical v4.0.1 Epoch 16 (P16-PUBLIC-REDACTION-RESEAL), while preserving 41/42 v4.0.0 Merkle leaves bit-identical to commit 32a17f4.",
        },
        "redaction_disclosure": (
            "Internal model gateway routing aliases and internal operational spend figures in contract metadata "
            "are marked '[REDACTED: internal routing]' / '[REDACTED: internal spend]' prior to publication. "
            "No code, test, or cryptographic verification logic was changed."
        ),
        "v5_merkle_root_sha256": merkle_v5["merkle_root_sha256"],
        "v5_merkle_leaf_count": merkle_v5["leaf_count"],
        "v5_chain_head_sha256": chain_v5["chain_head_sha256"],
        "v5_chain_epochs": "17..20",
        "provenance": {
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "human_auditor_decision": None,
            "is_human_approval": False,
            "composite_score": "none",
        },
        "manifesto_anchor": MANIFESTO_ANCHOR,
        "artifacts": artifacts,
    }
    canon_bytes = ("VERICULL-ASSURANCE-MANIFEST-V5\n" + K.canonical_json(payload)).encode("utf-8")
    p_sha = hashlib.sha256(canon_bytes).hexdigest()
    sig_hex = K.ed25519_sign(seed, canon_bytes).hex()
    return {
        **payload,
        "signing": {
            "algorithm": "Ed25519 (RFC 8032)",
            "domain": "VERICULL-ASSURANCE-MANIFEST-V5",
            "payload_sha256": p_sha,
            "public_key_hex": pub_hex,
            "public_key_fingerprint_sha256": pub_fpr,
            "signature_tier": "SIGNED_RELEASE_KEY",
            "ed25519_signature_hex": sig_hex,
        },
    }


def verify_all_v5() -> dict[str, Any]:
    pub = EMBEDDED_PUBLISHER_PUBKEY_HEX

    # 1. Verify v5-assurance-manifest.json Ed25519 signature & every bound artifact on disk
    man = K.strict_json_loads((ROOT / MANIFEST_V5_REL).read_bytes().decode("utf-8"))
    if man.get("schema") != "vericull.assurance-manifest.v5":
        raise RuntimeError("invalid v5-assurance-manifest.json schema")
    if man.get("provenance", {}).get("is_human_approval") is not False or man.get("provenance", {}).get("human_auditor_decision") is not None:
        raise RuntimeError("v5-assurance-manifest violates Manifesto human-slot invariant")
    sig_obj = man.get("signing")
    if not isinstance(sig_obj, dict) or str(sig_obj.get("public_key_hex", "")).lower() != pub:
        raise RuntimeError("v5-assurance-manifest signer does not match pinned publisher key")
    payload = {k: v for k, v in man.items() if k != "signing"}
    canon_bytes = ("VERICULL-ASSURANCE-MANIFEST-V5\n" + K.canonical_json(payload)).encode("utf-8")
    if hashlib.sha256(canon_bytes).hexdigest() != sig_obj.get("payload_sha256"):
        raise RuntimeError("v5-assurance-manifest payload_sha256 mismatch")
    if not K.ed25519_verify(bytes.fromhex(pub), canon_bytes, bytes.fromhex(str(sig_obj.get("ed25519_signature_hex", "")))):
        raise RuntimeError("v5-assurance-manifest Ed25519 signature verification failed")

    bound = man.get("artifacts", {})
    if sorted(bound.keys()) != sorted(MANIFEST_V5_ARTIFACTS):
        raise RuntimeError("v5-assurance-manifest artifact list differs from expected set")
    for rel, meta in bound.items():
        live = _file_info(rel)
        if live != meta:
            raise RuntimeError(f"v5-assurance-manifest disk mismatch on {rel}")

    # 2. Verify merkle-dossier-v5.json recomputation & every RFC 6962 audit path
    merkle_stored = K.strict_json_loads((ROOT / MERKLE_V5_REL).read_bytes().decode("utf-8"))
    merkle_live = build_merkle_v5()
    if K.canonical_json(merkle_stored) != K.canonical_json(merkle_live):
        raise RuntimeError("merkle-dossier-v5.json disagrees with live RFC 6962 recomputation")
    if merkle_stored["merkle_root_sha256"] != man["v5_merkle_root_sha256"]:
        raise RuntimeError("manifest v5_merkle_root_sha256 mismatch")

    # 3. Verify attestation-chain-v5.json + live Epoch 16 linkage + 4 negative controls + disk artifact parity
    v4_chain = K.strict_json_loads((ROOT / "public/audit/attestation-chain.json").read_bytes().decode("utf-8"))
    if v4_chain.get("chain_head_sha256") != V4_0_1_EPOCH16_HEAD_SHA256 or v4_chain.get("entry_count") != 16:
        raise RuntimeError("public/audit/attestation-chain.json Epoch 16 head disagrees with pinned v5 chain parent")
    chain_stored = K.strict_json_loads((ROOT / CHAIN_V5_REL).read_bytes().decode("utf-8"))
    c_errs = verify_chain_v5_doc(chain_stored, pub)
    if c_errs:
        raise RuntimeError(f"attestation-chain-v5 verification failed: {c_errs}")
    for ent in chain_stored["entries"]:
        for rel, meta in ent["artifacts"].items():
            if _file_info(rel) != meta:
                raise RuntimeError(f"attestation-chain-v5 epoch {ent['epoch_id']} disk mismatch on {rel}")
    ncs = run_chain_v5_negative_controls(chain_stored, pub)

    # 4. Verify underlying Phase 17..20 evidence reports + ledger-v5 12/12 limitation closure + reproducer files on disk
    _verify_phase_closure_evidence()
    v4_ledger = K.strict_json_loads((ROOT / V4_LEDGER_REL).read_bytes().decode("utf-8"))
    expected_lim_ids = sorted(x["id"] for x in v4_ledger.get("open_limitations", []))
    ledger_v5 = K.strict_json_loads((ROOT / LEDGER_V5_REL).read_bytes().decode("utf-8"))
    closed_lims = ledger_v5.get("closed_limitations", [])
    if sorted(x.get("id") for x in closed_lims) != expected_lim_ids or len(ledger_v5.get("open_limitations", [])) != 0:
        raise RuntimeError("audit-defect-ledger-v5 must close exact v4 open_limitations set (12/12 LIM-01..LIM-12)")
    for entry in list(closed_lims) + list(ledger_v5.get("defects", [])):
        if entry.get("status") != "CLOSED":
            raise RuntimeError(f"unclosed v5 ledger item: {entry.get('id')}")
        for tpath in entry.get("reproducer_tests", []):
            if not (ROOT / tpath).is_file():
                raise RuntimeError(f"ledger item {entry.get('id')} references missing file {tpath}")

    return {
        "v5_reseal": "VERIFIED",
        "v5_merkle_root_sha256": merkle_stored["merkle_root_sha256"],
        "v5_merkle_leaves": merkle_stored["leaf_count"],
        "v5_chain_head_sha256": chain_stored["chain_head_sha256"],
        "v5_chain_epochs": "17..20",
        "manifest_artifacts_verified": len(bound),
        "closed_limitations": len(ledger_v5["closed_limitations"]),
        "negative_controls_caught": len(ncs),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Sign or verify Vericull v5 Epoch 17-20 assurance artifacts")
    ap.add_argument("--sign", action="store_true", help="Generate and Ed25519-sign v5 assurance artifacts")
    ap.add_argument("--verify", action="store_true", help="Independently verify v5 assurance artifacts")
    ap.add_argument("--key-file", type=Path, default=DEFAULT_KEY_FILE, help="Publisher Ed25519 key file for --sign")
    args = ap.parse_args()

    if not args.sign and not args.verify:
        ap.error("Specify --sign and/or --verify")

    if args.sign:
        seed, pub_hex, pub_fpr = _load_seed(args.key_file)
        if pub_hex != EMBEDDED_PUBLISHER_PUBKEY_HEX or pub_fpr != EMBEDDED_PUBLISHER_FPR_HEX:
            raise RuntimeError("signing key does not match pinned Vericull publisher key")
        # Write in strict acyclic dependency order: ledger -> merkle -> chain -> manifest
        ledger_v5 = build_ledger_v5()
        (ROOT / LEDGER_V5_REL).write_text(json.dumps(ledger_v5, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

        merkle_v5 = build_merkle_v5()
        (ROOT / MERKLE_V5_REL).write_text(json.dumps(merkle_v5, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

        chain_v5 = build_and_sign_chain_v5(seed, pub_hex, pub_fpr)
        (ROOT / CHAIN_V5_REL).write_text(json.dumps(chain_v5, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

        manifest_v5 = build_and_sign_manifest_v5(seed, pub_hex, pub_fpr)
        (ROOT / MANIFEST_V5_REL).write_text(json.dumps(manifest_v5, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.verify or args.sign:
        summary = verify_all_v5()
        print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
