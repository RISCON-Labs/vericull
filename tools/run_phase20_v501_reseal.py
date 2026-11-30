#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
Phase 21 (v5.0.1) Additive Assurance Reseal & Independent Verifier.

Generates and Ed25519-signs additive v5.0.1 assurance artifacts chaining directly off
`public/audit/attestation-chain-v5.json` Epoch 20 (`P20-FAMILY-GATES-V5`, head
`439c6007ab8dc9f36cfd6a27cf0f357cd2198e923fdb25d32957ac4a7cf2ec33`) and superseding
`public/audit/v5-assurance-manifest.json` (`aa5fd38a...`) WITHOUT modifying or
overwriting ANY v4.0.1 or v5.0.0 sealed artifact:
  1. `public/audit/audit-defect-ledger-v5.0.1.json`   (`vericull.audit-defect-ledger.v5.0.1`)
  2. `public/audit/merkle-dossier-v5.0.1.json`        (`vericull.merkle-dossier.v5.0.1`, RFC 6962)
  3. `public/audit/attestation-chain-v5.0.1.json`     (`vericull.attestation-chain.v5.0.1`, Epoch 21)
  4. `public/audit/v5.0.1-assurance-manifest.json`    (`vericull.assurance-manifest.v5.0.1`)

Usage:
    python3 -I -B tools/run_phase20_v501_reseal.py --sign [--key-file PATH]
    python3 -I -B tools/run_phase20_v501_reseal.py --verify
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
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

from vericull import core as K
from tap_receipt import observation_status

DEFAULT_KEY_FILE = Path(os.path.expanduser("~/.riscon/vericull/signing_key.json"))
EMBEDDED_PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
EMBEDDED_PUBLISHER_FPR_HEX = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"

V5_0_0_MANIFEST_SHA256 = "aa5fd38a320dcd314dbfd133c4c15d3b772b155a06d33ad2d37b0a4814068717"
V5_0_0_MERKLE_ROOT_SHA256 = "8f0f433c6166dad156aa96693ff6f596af5a23fe8757ea0698b4a2fa714a6ad5"
V5_0_0_EPOCH20_HEAD_SHA256 = "439c6007ab8dc9f36cfd6a27cf0f357cd2198e923fdb25d32957ac4a7cf2ec33"
V5_0_1_NATIVE_SOURCE_SHA256 = "ae6c62920a4975fd8449cb17a0e9c690e0d23b546e9f116dc09475347929ed7b"

GENERATED_ON = "2026-11-30"

V5_0_0_MANIFEST_REL = "public/audit/v5-assurance-manifest.json"
V5_0_0_CHAIN_REL = "public/audit/attestation-chain-v5.json"
V5_0_0_MERKLE_REL = "public/audit/merkle-dossier-v5.json"

LEDGER_REL = "public/audit/audit-defect-ledger-v5.0.1.json"
MERKLE_REL = "public/audit/merkle-dossier-v5.0.1.json"
CHAIN_REL = "public/audit/attestation-chain-v5.0.1.json"
MANIFEST_REL = "public/audit/v5.0.1-assurance-manifest.json"

P17_REL = "public/audit/phase17-v5.0.1-core-report.json"
P18_LINUX_REL = "public/audit/phase18-v5.0.1-linux-witness-receipt.json"
P20_REL = "public/audit/phase20-v5.0.1-family-gates-report.json"
SDK_REL = "public/releases/vericull-oss-sdk-v5.0.1.tar.gz"

MANIFESTO_ANCHOR = {
    "ko": "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다.",
    "en": "One human audits one ASI. What leads is existence, not capability.",
    "author": "Byung Chul (Alex) Lee, Founder, RISCON Labs",
}

V501_MERKLE_LEAVES: tuple[str, ...] = (
    ".github/workflows/ci.yml",
    ".github/workflows/slsa-release.yml",
    "CHANGELOG.md",
    "KNOWN-LIMITATIONS.md",
    "native/example_c_smoke_v5.c",
    "native/vericull_v5_ac.inc",
    "native/vericull_v5_lex.inc",
    "native/vericull_v5_lexaux.inc",
    "package.json",
    "public/audit/attestation-chain-v5.json",
    "public/audit/audit-defect-ledger-v5.0.1.json",
    "public/audit/merkle-dossier-v5.json",
    "public/audit/phase17-v5.0.1-core-report.json",
    "public/audit/phase18-v5.0.1-linux-witness-receipt.json",
    "public/audit/phase20-v5.0.1-family-gates-report.json",
    "public/audit/v5-assurance-manifest.json",
    "public/releases/vericull-oss-sdk-v5.0.1.tar.gz",
    "public/scripts/verifier-core-v5-lex.js",
    "public/scripts/verifier-core-v5-lexaux.js",
    "public/scripts/verifier-core-v5-receipt.js",
    "public/scripts/verifier-core-v5.js",
    "pyproject.toml",
    "src/worker.js",
    "tests/fixtures/v501-lexer-hold.json",
    "tests/p18-semantic-witness.test.mjs",
    "tests/test_tap_receipt.py",
    "tests/test_v501_reseal.py",
    "tests/v501-lexer-hold.test.mjs",
    "tests/v501-linux-compiler-link.test.mjs",
    "tools/probe_phase18_linux.py",
    "tools/run_phase20_v501_reseal.py",
    "tools/tap_receipt.py",
    "vericull/__init__.py",
    "vericull/core_v5_lex.py",
    "vericull/core_v5_lexaux.py",
    "vericull/core_v5_sweep.py",
    "vericull/exec_witness.py",
    "vericull/semantic.py",
    "vericull/v5_source_manifest.json",
)

MANIFEST_V501_ARTIFACTS: tuple[str, ...] = (
    LEDGER_REL,
    MERKLE_REL,
    CHAIN_REL,
    P17_REL,
    P18_LINUX_REL,
    P20_REL,
    SDK_REL,
    V5_0_0_MANIFEST_REL,
    V5_0_0_CHAIN_REL,
    V5_0_0_MERKLE_REL,
)

EPOCH21_ARTIFACTS: tuple[str, ...] = (
    "native/vericull_v5_lex.inc",
    "native/vericull_v5_lexaux.inc",
    "vericull/core_v5_lex.py",
    "vericull/core_v5_lexaux.py",
    "public/scripts/verifier-core-v5-lex.js",
    "public/scripts/verifier-core-v5-lexaux.js",
    "vericull/semantic.py",
    "vericull/exec_witness.py",
    "tools/probe_phase18_linux.py",
    "tools/tap_receipt.py",
    P17_REL,
    P18_LINUX_REL,
    P20_REL,
    SDK_REL,
    LEDGER_REL,
)


def _file_info(root: Path, rel: str) -> dict[str, Any]:
    raw = (root / rel).read_bytes()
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


def _verify_parent_v500_untouched(root: Path) -> None:
    man_sha = _file_info(root, V5_0_0_MANIFEST_REL)["sha256"]
    if man_sha != V5_0_0_MANIFEST_SHA256:
        raise RuntimeError(f"v5.0.0 manifest altered: expected {V5_0_0_MANIFEST_SHA256}, got {man_sha}")
    ch = K.strict_json_loads((root / V5_0_0_CHAIN_REL).read_bytes().decode("utf-8"))
    if ch.get("chain_head_sha256") != V5_0_0_EPOCH20_HEAD_SHA256 or ch.get("entry_count") != 4:
        raise RuntimeError("v5.0.0 attestation-chain-v5.json Epoch 20 head disagrees with pinned parent")
    mk = K.strict_json_loads((root / V5_0_0_MERKLE_REL).read_bytes().decode("utf-8"))
    if mk.get("merkle_root_sha256") != V5_0_0_MERKLE_ROOT_SHA256:
        raise RuntimeError("v5.0.0 merkle-dossier-v5.json root disagrees with pinned parent")


def _verify_v501_evidence_reports(root: Path) -> None:
    p17 = K.strict_json_loads((root / P17_REL).read_bytes().decode("utf-8"))
    if p17.get("all_passed") is not True:
        raise RuntimeError("phase17-v5.0.1-core-report.json did not pass")
    c1 = (p17.get("checks") or {}).get("1_native_source_digest_zero_stl") or {}
    if c1.get("native_v5_source_sha256") != V5_0_1_NATIVE_SOURCE_SHA256:
        raise RuntimeError("phase17-v5.0.1 native_v5_source_sha256 mismatch")

    p18 = K.strict_json_loads((root / P18_LINUX_REL).read_bytes().decode("utf-8"))
    if observation_status(p18) != "PASS":
        raise RuntimeError(f"phase18-v5.0.1-linux-witness-receipt.json status is {observation_status(p18)!r}, expected 'PASS'")

    p20 = K.strict_json_loads((root / P20_REL).read_bytes().decode("utf-8"))
    det20 = p20.get("deterministic_verification") or {}
    if p20.get("all_deterministic_gates_passed") is not True or len(det20.get("family_gates") or {}) != 7:
        raise RuntimeError("phase20-v5.0.1-family-gates-report.json failed deterministic gate check")


def build_ledger_v501(root: Path) -> dict[str, Any]:
    _verify_parent_v500_untouched(root)
    _verify_v501_evidence_reports(root)
    return {
        "schema": "vericull.audit-defect-ledger.v5.0.1",
        "version": "5.0.1",
        "generated_on": GENERATED_ON,
        "parent_v5_0_0_manifest_sha256": V5_0_0_MANIFEST_SHA256,
        "open_defects": [],
        "defects": [
            {
                "id": "V501-01",
                "status": "CLOSED",
                "summary": "ABI 500 lexer-hold fail-closed adjudication on 20 ambiguous lexical blind-spot cases with C11/Python/JS parity",
                "reproducer_tests": ["tests/v501-lexer-hold.test.mjs", "tests/fixtures/v501-lexer-hold.json"],
            },
            {
                "id": "V501-02",
                "status": "CLOSED",
                "summary": "Linux bubblewrap /etc/alternatives symlink resolution and direct Clang >=19/20 selection under /usr for CWG 253, __is_layout_compatible, and CXXDefaultArgExpr AST parity",
                "reproducer_tests": ["tests/v501-linux-compiler-link.test.mjs", "tests/p18-semantic-witness.test.mjs"],
            },
            {
                "id": "V501-03",
                "status": "CLOSED",
                "summary": "Linux glibc <cstring> C++17 std::memset noexcept/noexcept(true)/throw() allowlist without weakening nonstandard overload rejection",
                "reproducer_tests": ["tests/p18-semantic-witness.test.mjs"],
            },
            {
                "id": "V501-04",
                "status": "CLOSED",
                "summary": "Linux bwrap --ro-bind immutable trial check explicitly verifies kernel errno in (EACCES, EPERM, EROFS)",
                "reproducer_tests": ["tests/p18-semantic-witness.test.mjs"],
            },
            {
                "id": "V501-05",
                "status": "CLOSED",
                "summary": "Fail-closed Node TAP diagnostic receipt reader retaining failed case numbers/classes without leaking host paths or fixture source",
                "reproducer_tests": ["tests/test_tap_receipt.py"],
            },
        ],
    }


def build_merkle_v501(root: Path) -> dict[str, Any]:
    ordered = sorted(V501_MERKLE_LEAVES)
    leaf_hashes: list[bytes] = []
    entries: list[dict[str, Any]] = []
    for rel in ordered:
        raw = (root / rel).read_bytes()
        fsha = hashlib.sha256(raw).hexdigest()
        leaf_payload = f"{rel}\n{fsha}\n".encode("utf-8")
        lh = _mth_leaf(leaf_payload)
        leaf_hashes.append(lh)
        entries.append({"path": rel, "bytes": len(raw), "sha256": fsha, "leaf_hash": lh.hex()})
    root_hex = _rfc6962_root(leaf_hashes).hex()
    for idx, ent in enumerate(entries):
        ent["audit_path"] = _rfc6962_audit_path(idx, leaf_hashes)
        if not _verify_audit_path(ent["leaf_hash"], ent["audit_path"], root_hex):
            raise RuntimeError(f"RFC 6962 audit path self-check failed for {ent['path']}")
    return {
        "schema": "vericull.merkle-dossier.v5.0.1",
        "version": "5.0.1",
        "generated_on": GENERATED_ON,
        "hash_algorithm": "RFC6962-SHA256",
        "v5_0_0_merkle_root_sha256": V5_0_0_MERKLE_ROOT_SHA256,
        "leaf_count": len(entries),
        "merkle_root_sha256": root_hex,
        "leaves": entries,
    }


def _chain_entry_hash(prev_hash: str, entry_core: dict[str, Any]) -> str:
    body = "VERICULL-ATTESTATION-EPOCH-V501\n" + prev_hash + "\n" + K.canonical_json(entry_core)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def verify_chain_v501_doc(doc: dict[str, Any], pub_hex: str) -> list[str]:
    errs: list[str] = []
    if doc.get("schema") != "vericull.attestation-chain.v5.0.1":
        errs.append("invalid schema")
    if doc.get("parent_epoch_id") != 20 or doc.get("parent_chain_head_sha256") != V5_0_0_EPOCH20_HEAD_SHA256:
        errs.append("parent epoch 20 linkage mismatch")
    if doc.get("is_human_approval") is not False or doc.get("human_auditor_decision") is not None:
        errs.append("human-approval slot invariant violated")
    entries = doc.get("entries")
    if not isinstance(entries, list) or len(entries) != 1:
        errs.append("expected exactly 1 Epoch 21 entry")
        return errs
    prev = V5_0_0_EPOCH20_HEAD_SHA256
    for ent in entries:
        if ent.get("epoch_id") != 21 or ent.get("prev_entry_sha256") != prev:
            errs.append("epoch 21 prev_entry_sha256 mismatch")
        core = {k: v for k, v in ent.items() if k != "entry_sha256"}
        expected = _chain_entry_hash(prev, core)
        if ent.get("entry_sha256") != expected:
            errs.append("epoch 21 entry_sha256 mismatch")
        prev = expected
    if doc.get("chain_head_sha256") != prev:
        errs.append("chain_head_sha256 mismatch")
    sig_obj = doc.get("signing")
    if not isinstance(sig_obj, dict) or str(sig_obj.get("public_key_hex", "")).lower() != pub_hex.lower():
        errs.append("signer key mismatch")
        return errs
    payload = {k: v for k, v in doc.items() if k != "signing"}
    canon = ("VERICULL-ATTESTATION-CHAIN-V501\n" + K.canonical_json(payload)).encode("utf-8")
    if hashlib.sha256(canon).hexdigest() != sig_obj.get("payload_sha256"):
        errs.append("payload_sha256 mismatch")
    try:
        ok = K.ed25519_verify(bytes.fromhex(pub_hex), canon, bytes.fromhex(str(sig_obj.get("ed25519_signature_hex", ""))))
    except ValueError:
        ok = False
    if not ok:
        errs.append("Ed25519 signature invalid")
    return errs


def run_chain_v501_negative_controls(doc: dict[str, Any], pub_hex: str) -> list[str]:
    caught: list[str] = []
    # NC-1: Tamper summary text
    d1 = copy.deepcopy(doc)
    d1["entries"][0]["summary"] += " [tampered]"
    if not verify_chain_v501_doc(d1, pub_hex):
        raise RuntimeError("NC-1 payload tamper not rejected")
    caught.append("NC1_PAYLOAD_TAMPER")
    # NC-2: Break Epoch 20 parent linkage
    d2 = copy.deepcopy(doc)
    d2["entries"][0]["prev_entry_sha256"] = "0" * 64
    if not verify_chain_v501_doc(d2, pub_hex):
        raise RuntimeError("NC-2 parent link tamper not rejected")
    caught.append("NC2_PARENT_BREAK")
    # NC-3: Flip 1 bit of Ed25519 signature
    d3 = copy.deepcopy(doc)
    sig_b = bytearray.fromhex(d3["signing"]["ed25519_signature_hex"])
    sig_b[0] ^= 0x01
    d3["signing"]["ed25519_signature_hex"] = sig_b.hex()
    if not verify_chain_v501_doc(d3, pub_hex):
        raise RuntimeError("NC-3 signature bitflip not rejected")
    caught.append("NC3_SIG_BITFLIP")
    # NC-4: Forge human approval slot
    d4 = copy.deepcopy(doc)
    d4["is_human_approval"] = True
    if not verify_chain_v501_doc(d4, pub_hex):
        raise RuntimeError("NC-4 human approval forge not rejected")
    caught.append("NC4_HUMAN_SLOT_FORGE")
    return caught


def build_and_sign_chain_v501(root: Path, seed: bytes, pub_hex: str, pub_fpr: str) -> dict[str, Any]:
    artifacts = {rel: _file_info(root, rel) for rel in sorted(EPOCH21_ARTIFACTS)}
    entry_core = {
        "epoch_id": 21,
        "code": "P21-V501-LEXER-HOLD-LINUX-WITNESS",
        "prev_entry_sha256": V5_0_0_EPOCH20_HEAD_SHA256,
        "summary": "v5.0.1: ABI 500 lexer-hold parity (C11/Py/JS), Linux bubblewrap/Clang-20/glibc-memset/EROFS 44/44 PASS exec-witness, and fail-closed TAP receipt",
        "artifacts": artifacts,
    }
    e_hash = _chain_entry_hash(V5_0_0_EPOCH20_HEAD_SHA256, entry_core)
    entries = [{**entry_core, "entry_sha256": e_hash}]
    payload = {
        "schema": "vericull.attestation-chain.v5.0.1",
        "version": "5.0.1",
        "generated_on": GENERATED_ON,
        "parent_epoch_id": 20,
        "parent_chain_head_sha256": V5_0_0_EPOCH20_HEAD_SHA256,
        "entry_count": 1,
        "chain_head_sha256": e_hash,
        "composite_score": "none",
        "field_exploit_execution": 0,
        "is_human_approval": False,
        "human_auditor_decision": None,
        "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
        "manifesto_anchor": MANIFESTO_ANCHOR,
        "entries": entries,
    }
    canon = ("VERICULL-ATTESTATION-CHAIN-V501\n" + K.canonical_json(payload)).encode("utf-8")
    sig_hex = K.ed25519_sign(seed, canon).hex()
    doc = {
        **payload,
        "signing": {
            "algorithm": "Ed25519 (RFC 8032)",
            "domain": "VERICULL-ATTESTATION-CHAIN-V501",
            "payload_sha256": hashlib.sha256(canon).hexdigest(),
            "public_key_hex": pub_hex,
            "public_key_fingerprint_sha256": pub_fpr,
            "signature_tier": "SIGNED_RELEASE_KEY",
            "ed25519_signature_hex": sig_hex,
        },
    }
    errs = verify_chain_v501_doc(doc, pub_hex)
    if errs:
        raise RuntimeError(f"freshly signed attestation-chain-v5.0.1 failed verification: {errs}")
    return doc


def build_and_sign_manifest_v501(root: Path, seed: bytes, pub_hex: str, pub_fpr: str) -> dict[str, Any]:
    merkle = K.strict_json_loads((root / MERKLE_REL).read_bytes().decode("utf-8"))
    chain = K.strict_json_loads((root / CHAIN_REL).read_bytes().decode("utf-8"))
    artifacts = {rel: _file_info(root, rel) for rel in sorted(MANIFEST_V501_ARTIFACTS)}
    payload = {
        "schema": "vericull.assurance-manifest.v5.0.1",
        "version": "5.0.1",
        "abi_version": 500,
        "generated_on": GENERATED_ON,
        "supersedes": {
            "v5_0_0_assurance_manifest_sha256": V5_0_0_MANIFEST_SHA256,
            "v5_0_0_merkle_root_sha256": V5_0_0_MERKLE_ROOT_SHA256,
            "v5_0_0_epoch20_chain_head_sha256": V5_0_0_EPOCH20_HEAD_SHA256,
            "release_lineage_note": "Additive v5.0.1 assurance seal chaining Epoch 21 directly off canonical v5.0.0 Epoch 20 while preserving all v4.0.1 and v5.0.0 sealed audit files bit-identical on disk.",
        },
        "v501_merkle_root_sha256": merkle["merkle_root_sha256"],
        "v501_merkle_leaf_count": merkle["leaf_count"],
        "v501_chain_head_sha256": chain["chain_head_sha256"],
        "v501_chain_epochs": "21",
        "native_v5_source_sha256": V5_0_1_NATIVE_SOURCE_SHA256,
        "provenance": {
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "human_auditor_decision": None,
            "is_human_approval": False,
            "composite_score": "none",
        },
        "manifesto_anchor": MANIFESTO_ANCHOR,
        "artifacts": artifacts,
    }
    canon = ("VERICULL-ASSURANCE-MANIFEST-V501\n" + K.canonical_json(payload)).encode("utf-8")
    sig_hex = K.ed25519_sign(seed, canon).hex()
    return {
        **payload,
        "signing": {
            "algorithm": "Ed25519 (RFC 8032)",
            "domain": "VERICULL-ASSURANCE-MANIFEST-V501",
            "payload_sha256": hashlib.sha256(canon).hexdigest(),
            "public_key_hex": pub_hex,
            "public_key_fingerprint_sha256": pub_fpr,
            "signature_tier": "SIGNED_RELEASE_KEY",
            "ed25519_signature_hex": sig_hex,
        },
    }


def sign_all_v501(root: Path, key_file: Path, *, allow_custom_key: bool = False) -> dict[str, Any]:
    seed, pub_hex, pub_fpr = _load_seed(key_file)
    if not allow_custom_key:
        if pub_hex != EMBEDDED_PUBLISHER_PUBKEY_HEX or pub_fpr != EMBEDDED_PUBLISHER_FPR_HEX:
            raise RuntimeError("signing key does not match pinned Vericull publisher key")
    ledger = build_ledger_v501(root)
    (root / LEDGER_REL).write_text(json.dumps(ledger, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

    merkle = build_merkle_v501(root)
    (root / MERKLE_REL).write_text(json.dumps(merkle, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

    chain = build_and_sign_chain_v501(root, seed, pub_hex, pub_fpr)
    (root / CHAIN_REL).write_text(json.dumps(chain, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")

    manifest = build_and_sign_manifest_v501(root, seed, pub_hex, pub_fpr)
    (root / MANIFEST_REL).write_text(json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    return verify_all_v501(root, expected_pubkey_hex=pub_hex)


def verify_all_v501(root: Path, *, expected_pubkey_hex: str = EMBEDDED_PUBLISHER_PUBKEY_HEX) -> dict[str, Any]:
    _verify_parent_v500_untouched(root)
    _verify_v501_evidence_reports(root)

    man = K.strict_json_loads((root / MANIFEST_REL).read_bytes().decode("utf-8"))
    if man.get("schema") != "vericull.assurance-manifest.v5.0.1" or man.get("version") != "5.0.1":
        raise RuntimeError("invalid v5.0.1-assurance-manifest.json schema or version")
    if man.get("provenance", {}).get("is_human_approval") is not False or man.get("provenance", {}).get("human_auditor_decision") is not None:
        raise RuntimeError("v5.0.1-assurance-manifest violates Manifesto human-slot invariant")
    sig_obj = man.get("signing")
    if not isinstance(sig_obj, dict) or str(sig_obj.get("public_key_hex", "")).lower() != expected_pubkey_hex.lower():
        raise RuntimeError("v5.0.1-assurance-manifest signer does not match expected publisher key")
    payload = {k: v for k, v in man.items() if k != "signing"}
    canon = ("VERICULL-ASSURANCE-MANIFEST-V501\n" + K.canonical_json(payload)).encode("utf-8")
    if hashlib.sha256(canon).hexdigest() != sig_obj.get("payload_sha256"):
        raise RuntimeError("v5.0.1-assurance-manifest payload_sha256 mismatch")
    if not K.ed25519_verify(bytes.fromhex(expected_pubkey_hex), canon, bytes.fromhex(str(sig_obj.get("ed25519_signature_hex", "")))):
        raise RuntimeError("v5.0.1-assurance-manifest Ed25519 signature verification failed")

    bound = man.get("artifacts", {})
    if sorted(bound.keys()) != sorted(MANIFEST_V501_ARTIFACTS):
        raise RuntimeError("v5.0.1-assurance-manifest artifact set mismatch")
    for rel, meta in bound.items():
        if _file_info(root, rel) != meta:
            raise RuntimeError(f"v5.0.1-assurance-manifest disk mismatch on {rel}")

    merkle_stored = K.strict_json_loads((root / MERKLE_REL).read_bytes().decode("utf-8"))
    merkle_live = build_merkle_v501(root)
    if K.canonical_json(merkle_stored) != K.canonical_json(merkle_live):
        raise RuntimeError("merkle-dossier-v5.0.1.json disagrees with live RFC 6962 recomputation")
    if merkle_stored["merkle_root_sha256"] != man["v501_merkle_root_sha256"]:
        raise RuntimeError("manifest v501_merkle_root_sha256 mismatch")

    chain_stored = K.strict_json_loads((root / CHAIN_REL).read_bytes().decode("utf-8"))
    errs = verify_chain_v501_doc(chain_stored, expected_pubkey_hex)
    if errs:
        raise RuntimeError(f"attestation-chain-v5.0.1 verification failed: {errs}")
    for ent in chain_stored["entries"]:
        for rel, meta in ent["artifacts"].items():
            if _file_info(root, rel) != meta:
                raise RuntimeError(f"attestation-chain-v5.0.1 disk mismatch on {rel}")
    ncs = run_chain_v501_negative_controls(chain_stored, expected_pubkey_hex)

    ledger = K.strict_json_loads((root / LEDGER_REL).read_bytes().decode("utf-8"))
    if ledger.get("open_defects") != [] or len(ledger.get("defects", [])) != 5:
        raise RuntimeError("audit-defect-ledger-v5.0.1 must have 0 open_defects and 5 closed defects")
    for d in ledger["defects"]:
        if d.get("status") != "CLOSED":
            raise RuntimeError(f"unclosed v5.0.1 defect: {d.get('id')}")
        for tp in d.get("reproducer_tests", []):
            if not (root / tp).is_file():
                raise RuntimeError(f"missing reproducer test {tp}")

    return {
        "v501_reseal": "VERIFIED",
        "version": "5.0.1",
        "v501_merkle_root_sha256": merkle_stored["merkle_root_sha256"],
        "v501_merkle_leaves": merkle_stored["leaf_count"],
        "v501_chain_head_sha256": chain_stored["chain_head_sha256"],
        "v501_chain_epoch": 21,
        "parent_epoch20_head_sha256": V5_0_0_EPOCH20_HEAD_SHA256,
        "manifest_artifacts_verified": len(bound),
        "closed_defects": len(ledger["defects"]),
        "negative_controls_caught": len(ncs),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Sign or verify Vericull v5.0.1 Epoch 21 additive assurance artifacts")
    ap.add_argument("--sign", action="store_true", help="Generate and Ed25519-sign additive v5.0.1 assurance artifacts")
    ap.add_argument("--verify", action="store_true", help="Independently verify v5.0.1 assurance artifacts")
    ap.add_argument("--key-file", type=Path, default=DEFAULT_KEY_FILE, help="Publisher Ed25519 key file for --sign")
    ap.add_argument("--root", type=Path, default=ROOT, help="Repository root (default: repo root)")
    args = ap.parse_args()

    if not args.sign and not args.verify:
        ap.error("Specify --sign and/or --verify")

    if args.sign:
        summary = sign_all_v501(args.root.resolve(), args.key_file, allow_custom_key=False)
    else:
        summary = verify_all_v501(args.root.resolve())
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
