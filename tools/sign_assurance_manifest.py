#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Publisher Ed25519 signer and offline pure-stdlib verifier for public/audit/assurance-manifest.json.

Binds all 37 release assurance artifacts (`BOUND_ARTIFACTS`: H-00 audit report, external reference
oracles, full-reseal constant-mutation controls, formal verification, 256-case adversarial benchmark,
Phase 5–16 reports, Merkle dossier, SBOMs, defect ledger, assurance matrix, multi-cloud witness runs,
binary/worker facts, dossiers, SDK, witness kit, and refutation kit) under the pinned production
Vericull Ed25519 publisher key (`tools/release-publisher-pin.json`).

Signing requires both `VERICULL_PUBLISHER_BUILD=1` and the vetted `cryptography` Ed25519 provider
(fails closed via `vericull.core`), and replaces the manifest atomically only after post-sign
verification succeeds. Verification (`--verify`) uses pure-stdlib RFC 8032 Ed25519 under
`python3 -I -B` with zero third-party dependencies.

Usage:
    VERICULL_PUBLISHER_BUILD=1 python3 -B tools/sign_assurance_manifest.py --sign --key-file PATH
    python3 -I -B tools/sign_assurance_manifest.py --verify [--repo-root PATH] [--manifest PATH] [--pin PATH]
    python3 -I -B tools/sign_assurance_manifest.py --self-test
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import tempfile
import types
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _exec_module_from_source(name: str, path: Path) -> Any:
    """Compile and execute a trusted local Python module directly from UTF-8 source bytes
    on disk without reading any `__pycache__/*.pyc` bytecode cache."""
    raw = path.read_bytes()
    mod = types.ModuleType(name)
    mod.__file__ = str(path)
    mod.__package__ = ""
    code = compile(raw.decode("utf-8"), str(path), "exec")
    exec(code, mod.__dict__)
    return mod


_VC_CORE = _exec_module_from_source("vc_core_src", ROOT / "vericull" / "core.py")
ED25519_PKCS8_PREFIX = _VC_CORE.ED25519_PKCS8_PREFIX
TEST_KEY_PURE_PYTHON_ENV = _VC_CORE.TEST_KEY_PURE_PYTHON_ENV
_vetted_ed25519_provider = _VC_CORE._vetted_ed25519_provider
canonical_json = _VC_CORE.canonical_json
ed25519_pubkey_from_seed = _VC_CORE.ed25519_pubkey_from_seed
ed25519_sign = _VC_CORE.ed25519_sign
ed25519_verify = _VC_CORE.ed25519_verify
strict_json_loads = _VC_CORE.strict_json_loads

SCHEMA = "vericull.assurance-manifest.v1"
DOMAIN = "VERICULL-ASSURANCE-MANIFEST-V1"
EXPECTED_ALGORITHM = "Ed25519 (RFC 8032)"
SIGNING_FIELDS: frozenset[str] = frozenset({
    "algorithm",
    "domain",
    "ed25519_signature_hex",
    "key_scope",
    "payload_sha256",
    "public_key_fingerprint_sha256",
    "public_key_hex",
    "signature_tier",
})
GENERATED_ON = "2026-11-26"
SIGNATURE_TIER = "SIGNED_RELEASE_KEY"
PRODUCTION_KEY_SCOPE = "configured_signer"
MANIFEST_REL = "public/audit/assurance-manifest.json"
PIN_REL = "tools/release-publisher-pin.json"
NATIVE_SOURCE_SHA256 = "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01"
NATIVE_SOURCE_SHA256_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'
MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."
MANIFESTO_AUTHOR = "Byung Chul (Alex) Lee, Founder, RISCON Labs"
MANIFESTO_ANCHOR_FIELDS: frozenset[str] = frozenset({"ko", "en", "author"})
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
MAX_MANIFEST_BYTES = 1 * 1024 * 1024
MAX_BOUND_EXTRA_BYTES = 8 * 1024 * 1024

BOUND_ARTIFACTS: tuple[str, ...] = (
    "corpus/adversarial-redteam-512.v1.json",
    "corpus/spub-cwe-owasp-juliet-cve.v1.json",
    "data/standards/external-security-oracles.v1.json",
    "docs/audit/ASSURANCE-DOSSIER.md",
    "docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md",
    "docs/audit/VVA-REPORT.md",
    "docs/audit/integration-contract.json",
    "public/audit/adversarial-benchmark-report.json",
    "public/audit/assurance-matrix.json",
    "public/audit/attestation-chain.json",
    "public/audit/audit-defect-ledger.json",
    "public/audit/binary-facts.json",
    "public/audit/cloud-runs.json",
    "public/audit/external-oracles-report.json",
    "public/audit/formal-verification-report.json",
    "public/audit/h00-audit-report.json",
    "public/audit/merkle-dossier.json",
    "public/audit/oracle-neg-controls.json",
    "public/audit/phase5-calibration-report.json",
    "public/audit/phase6-formal-vva-report.json",
    "public/audit/phase7-spub-report.json",
    "public/audit/phase8-minimax-report.json",
    "public/audit/phase9-cleanroom-merkle-report.json",
    "public/audit/phase10-diversity-sbom-report.json",
    "public/audit/phase11-binary-formal-report.json",
    "public/audit/phase12-fuzzing-report.json",
    "public/audit/phase13-containment-report.json",
    "public/audit/phase14-capability-report.json",
    "public/audit/running-worker.json",
    "public/audit/sbom-cyclonedx.json",
    "public/audit/sbom-spdx.json",
    "public/audit/vericull-zero-cap.wasm",
    "public/data/forensic-dossiers.json",
    "public/releases/manifest.json",
    "public/releases/vericull-oss-sdk-v4.tar.gz",
    "public/releases/vericull-refutation-kit-20261123-20674f12.tar.gz",
    "public/releases/vericull-witness-kit-v4.tar.gz",
)

PAYLOAD_FIELDS: tuple[str, ...] = (
    "accreditation_status",
    "artifacts",
    "composite_score",
    "field_exploit_execution",
    "generated_on",
    "human_auditor_decision",
    "machine_gate_verdict",
    "manifesto_anchor",
    "native_source_sha256",
    "native_source_sha256_formula",
    "schema",
)


class ManifestSignError(RuntimeError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_decoded_clean(obj: Any, label: str = "manifest") -> list[str]:
    errs: list[str] = []
    if isinstance(obj, str):
        for mark in FORBIDDEN_PATH_MARKS:
            if mark in obj:
                errs.append(f"{label} contains forbidden host path marker {mark!r}")
        if "\u2013" in obj or "\u2014" in obj:
            errs.append(f"{label} contains forbidden em/en dash")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            errs.extend(check_decoded_clean(item, f"{label}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            errs.extend(check_decoded_clean(k, f"{label}.key"))
            errs.extend(check_decoded_clean(v, f"{label}.{k}"))
    return errs


def load_pin(pin_path: Path) -> tuple[str, str]:
    raw, read_err = _read_capped_regular_file(pin_path, MAX_MANIFEST_BYTES)
    if read_err == "missing":
        raise ManifestSignError(f"publisher pin missing: {pin_path.name}")
    if read_err == "not_regular":
        raise ManifestSignError(f"publisher pin is not a regular file: {pin_path.name}")
    if read_err == "too_large":
        raise ManifestSignError(f"publisher pin exceeds {MAX_MANIFEST_BYTES} byte limit: {pin_path.name}")
    if read_err is not None or raw is None:
        raise ManifestSignError(f"publisher pin read failed ({read_err}): {pin_path.name}")
    doc = strict_json_loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ManifestSignError("publisher pin must be a JSON object")
    pub_hex = str(doc.get("ed25519_public_key_hex", "")).strip().lower()
    fpr_hex = str(doc.get("ed25519_public_key_fingerprint_sha256", "")).strip().lower()
    if len(pub_hex) != 64 or len(fpr_hex) != 64:
        raise ManifestSignError("publisher pin must carry 64-hex public key and fingerprint")
    try:
        pub_bytes = bytes.fromhex(pub_hex)
        bytes.fromhex(fpr_hex)
    except ValueError as exc:
        raise ManifestSignError("publisher pin carries invalid hex") from exc
    if sha256_bytes(pub_bytes) != fpr_hex:
        raise ManifestSignError("publisher pin fingerprint does not match public key")
    return pub_hex, fpr_hex


def load_seed_from_key_file(key_file: Path) -> bytes:
    if not key_file.is_file():
        raise ManifestSignError("configured publisher signing key file not found")
    doc = strict_json_loads(key_file.read_bytes().decode("utf-8"))
    if not isinstance(doc, dict):
        raise ManifestSignError("signing key file must be a JSON object")
    if "seed_hex" in doc:
        seed = bytes.fromhex(str(doc["seed_hex"]))
    elif "pkcs8_b64" in doc:
        der = base64.b64decode(str(doc["pkcs8_b64"]))
        if not der.startswith(ED25519_PKCS8_PREFIX) or len(der) != 48:
            raise ManifestSignError("invalid Ed25519 PKCS#8 key in signing key file")
        seed = der[16:]
    else:
        raise ManifestSignError("unsupported signing key file format")
    if len(seed) != 32:
        raise ManifestSignError("Ed25519 seed must be 32 bytes")
    return seed


def build_payload(
    root: Path,
    artifact_list: tuple[str, ...] = BOUND_ARTIFACTS,
    *,
    root_fd: int | None = None,
) -> dict[str, Any]:
    artifacts: dict[str, dict[str, Any]] = {}
    owned_fd: int | None = None
    if root_fd is None:
        try:
            owned_fd = open_candidate_root_fd(root)
        except OSError as exc:
            raise ManifestSignError(f"cannot open candidate root: {exc}") from exc
        cur_root_fd = owned_fd
    else:
        cur_root_fd = root_fd
    try:
        for rel in sorted(artifact_list):
            raw, rerr = _read_capped_regular_file_under_root(
                root, rel, MAX_BOUND_EXTRA_BYTES, root_fd=cur_root_fd
            )
            if rerr == "missing":
                raise ManifestSignError(f"missing required bound artifact: {rel}")
            if rerr == "symlink_escape":
                raise ManifestSignError(f"bound artifact traverses symlink outside candidate root: {rel}")
            if rerr == "too_large":
                raise ManifestSignError(f"bound artifact exceeds {MAX_BOUND_EXTRA_BYTES} byte limit: {rel}")
            if rerr is not None or raw is None:
                raise ManifestSignError(f"bound artifact read failed ({rerr}): {rel}")
            artifacts[rel] = {"bytes": len(raw), "sha256": sha256_bytes(raw)}
    finally:
        if owned_fd is not None:
            os.close(owned_fd)
    return {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "field_exploit_execution": 0,
        "composite_score": "none",
        "human_auditor_decision": None,
        "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
        "manifesto_anchor": {
            "ko": MANIFESTO_KO,
            "en": MANIFESTO_EN,
            "author": MANIFESTO_AUTHOR,
        },
        "native_source_sha256": NATIVE_SOURCE_SHA256,
        "native_source_sha256_formula": NATIVE_SOURCE_SHA256_FORMULA,
        "artifacts": artifacts,
    }


def canonical_signing_message(payload: dict[str, Any]) -> tuple[bytes, str]:
    canon = canonical_json(payload)
    msg = (DOMAIN + "\n" + canon).encode("utf-8")
    return msg, sha256_bytes(msg)


def sign_manifest(
    root: Path,
    pin_path: Path,
    seed32: bytes,
    *,
    allow_pure_python_secret_ops: bool = False,
    root_fd: int | None = None,
) -> dict[str, Any]:
    if not allow_pure_python_secret_ops:
        # M-01: Production signing must never downgrade via test-only environment override.
        if os.environ.get(TEST_KEY_PURE_PYTHON_ENV):
            raise ManifestSignError(
                f"production signing refused while test-only override {TEST_KEY_PURE_PYTHON_ENV} is set"
            )
        if _vetted_ed25519_provider() is None:
            raise ManifestSignError(
                "production signing refused: vetted Ed25519 provider unavailable"
            )
    expected_pub, expected_fpr = load_pin(pin_path)
    pub32 = ed25519_pubkey_from_seed(seed32, allow_pure_python_secret_ops=allow_pure_python_secret_ops)
    pub_hex = pub32.hex()
    fpr_hex = sha256_bytes(pub32)
    if pub_hex != expected_pub or fpr_hex != expected_fpr:
        raise ManifestSignError(
            f"signing key public fingerprint {fpr_hex} does not match pinned publisher {expected_fpr}"
        )

    payload = build_payload(root, root_fd=root_fd)
    msg_bytes, payload_sha = canonical_signing_message(payload)
    sig_bytes = ed25519_sign(seed32, msg_bytes, allow_pure_python_secret_ops=allow_pure_python_secret_ops)
    if not ed25519_verify(pub32, msg_bytes, sig_bytes):
        raise ManifestSignError("Ed25519 self-verify failed immediately after signing")

    doc = dict(payload)
    doc["signing"] = {
        "algorithm": EXPECTED_ALGORITHM,
        "domain": DOMAIN,
        "signature_tier": SIGNATURE_TIER,
        "key_scope": PRODUCTION_KEY_SCOPE,
        "public_key_hex": pub_hex,
        "public_key_fingerprint_sha256": fpr_hex,
        "payload_sha256": payload_sha,
        "ed25519_signature_hex": sig_bytes.hex(),
    }
    clean_errs = check_decoded_clean(json.loads(json.dumps(doc)), MANIFEST_REL)
    if clean_errs:
        raise ManifestSignError("; ".join(clean_errs))
    return doc


def verify_manifest_envelope(
    manifest_path: Path,
    pin_path: Path,
    *,
    manifest_bytes: bytes | None = None,
) -> tuple[list[str], dict[str, Any] | None]:
    """Verify exact manifest schema, governance invariants, signing block, and RFC 8032 Ed25519
    signature against `pin_path` without reading bound disk artifacts. Shared by verify_manifest()
    and the standalone kit verifiers so extra top-level keys or forged signatures are always rejected."""
    errs: list[str] = []
    try:
        expected_pub, expected_fpr = load_pin(pin_path)
    except Exception as exc:
        return [f"pin load failed: {exc}"], None
    if manifest_bytes is None:
        raw_man, read_err = _read_capped_regular_file(manifest_path, MAX_MANIFEST_BYTES)
        if read_err == "missing":
            return [f"manifest missing: {manifest_path.name}"], None
        if read_err == "not_regular":
            return [f"manifest is not a regular file: {manifest_path.name}"], None
        if read_err == "too_large":
            return [f"manifest exceeds {MAX_MANIFEST_BYTES} byte limit: {manifest_path.name}"], None
        if read_err is not None or raw_man is None:
            return [f"manifest read failed ({read_err}): {manifest_path.name}"], None
        manifest_bytes = raw_man
    elif len(manifest_bytes) > MAX_MANIFEST_BYTES:
        return [f"manifest exceeds {MAX_MANIFEST_BYTES} byte limit: {manifest_path.name}"], None
    try:
        doc = strict_json_loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:
        return [f"manifest JSON invalid: {exc}"], None
    if not isinstance(doc, dict):
        return ["manifest root must be a JSON object"], None

    expected_top_keys = set(PAYLOAD_FIELDS) | {"signing"}
    if set(doc.keys()) != expected_top_keys:
        errs.append(f"unexpected top-level keys: {sorted(set(doc.keys()) ^ expected_top_keys)}")

    if doc.get("schema") != SCHEMA:
        errs.append(f"unexpected schema: {doc.get('schema')!r}")
    if doc.get("generated_on") != GENERATED_ON:
        errs.append(f"unexpected generated_on: {doc.get('generated_on')!r}")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY":
        errs.append("accreditation_status must be NOT_ACCREDITED_DRY_LAB_ONLY")
    if doc.get("composite_score") != "none" or doc.get("human_auditor_decision") is not None:
        errs.append("composite_score must be 'none' and human_auditor_decision must be null")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append("machine_gate_verdict must be REQUIRES_HUMAN_AUDIT")
    if type(doc.get("field_exploit_execution")) is not int or doc.get("field_exploit_execution") != 0:
        errs.append("field_exploit_execution must be integer 0")
    if doc.get("native_source_sha256") != NATIVE_SOURCE_SHA256:
        errs.append("native_source_sha256 mismatch")
    if doc.get("native_source_sha256_formula") != NATIVE_SOURCE_SHA256_FORMULA:
        errs.append("native_source_sha256_formula mismatch")
    anchor = doc.get("manifesto_anchor")
    if (
        not isinstance(anchor, dict)
        or set(anchor.keys()) != MANIFESTO_ANCHOR_FIELDS
        or anchor.get("ko") != MANIFESTO_KO
        or anchor.get("en") != MANIFESTO_EN
        or anchor.get("author") != MANIFESTO_AUTHOR
    ):
        errs.append("manifesto_anchor mismatch")

    signing = doc.get("signing")
    if not isinstance(signing, dict):
        errs.append("missing signing block")
        return errs, None

    # L-02: Enforce exact allowed signing keys and expected algorithm identifier.
    if set(signing.keys()) != SIGNING_FIELDS:
        errs.append(f"unexpected signing keys: {sorted(set(signing.keys()) ^ SIGNING_FIELDS)}")
    if signing.get("algorithm") != EXPECTED_ALGORITHM:
        errs.append(f"unexpected signing algorithm: {signing.get('algorithm')!r}")
    if signing.get("domain") != DOMAIN:
        errs.append(f"unexpected signing domain: {signing.get('domain')!r}")
    if signing.get("signature_tier") != SIGNATURE_TIER:
        errs.append(f"signature_tier must be {SIGNATURE_TIER!r}")
    if signing.get("key_scope") != PRODUCTION_KEY_SCOPE:
        errs.append(f"key_scope must be {PRODUCTION_KEY_SCOPE!r}")
    pub_hex = str(signing.get("public_key_hex", "")).lower()
    fpr_hex = str(signing.get("public_key_fingerprint_sha256", "")).lower()
    if pub_hex != expected_pub or fpr_hex != expected_fpr:
        errs.append("signer key does not match pinned publisher key")

    payload = {k: doc.get(k) for k in PAYLOAD_FIELDS}
    try:
        msg_bytes, payload_sha = canonical_signing_message(payload)
    except Exception as exc:
        errs.append(f"canonicalization failed: {exc}")
        return errs, None

    if signing.get("payload_sha256") != payload_sha:
        errs.append("payload_sha256 mismatch")

    sig_hex = str(signing.get("ed25519_signature_hex", "")).lower()
    try:
        pub32 = bytes.fromhex(expected_pub)
        sig64 = bytes.fromhex(sig_hex)
    except ValueError:
        errs.append("invalid hex in signature or public key")
        sig64 = b""
        pub32 = b""

    if len(pub32) != 32 or len(sig64) != 64 or not ed25519_verify(pub32, msg_bytes, sig64):
        errs.append("Ed25519 signature verification failed")

    artifacts = doc.get("artifacts")
    if not isinstance(artifacts, dict):
        errs.append("artifacts must be a JSON object")
    else:
        want = set(BOUND_ARTIFACTS)
        got = set(artifacts.keys())
        if got != want:
            errs.append(f"bound artifact key set mismatch: missing={sorted(want - got)} extra={sorted(got - want)}")
        for rel in sorted(want & got):
            entry = artifacts[rel]
            if not isinstance(entry, dict) or set(entry.keys()) != {"bytes", "sha256"}:
                errs.append(f"artifact entry {rel} must be an object with exact keys bytes and sha256")
            elif (
                type(entry.get("bytes")) is not int
                or entry["bytes"] < 0
                or type(entry.get("sha256")) is not str
                or not HEX64_RE.match(entry["sha256"])
            ):
                errs.append(f"bound artifact digest/size mismatch (invalid field value): {rel}")

    errs.extend(check_decoded_clean(doc, MANIFEST_REL))
    return errs, doc


def open_candidate_root_fd(root: Path) -> int:
    """Open candidate `root` once as an anchored directory descriptor for all confined reads."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    return os.open(str(root.resolve()), dir_flags)


def _is_symlink_at(seg: str, dir_fd: int) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(seg, dir_fd=dir_fd).st_mode)
    except OSError:
        return False


def _open_confined_regular_fd(
    root: Path, rel: str, *, root_fd: int | None = None
) -> tuple[int | None, str | None]:
    """Open `rel` strictly beneath `root` (or retained `root_fd`) by anchoring an open directory
    descriptor and walking every component with `dir_fd` + `O_NOFOLLOW`, rejecting any symlink component."""
    import errno as _errno

    parts = [p for p in Path(rel).parts if p not in ("", ".")]
    if not parts or Path(rel).is_absolute() or ".." in parts:
        return None, "invalid_path"
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    owns_cur = False
    if root_fd is not None:
        cur_fd = root_fd
    else:
        try:
            cur_fd = open_candidate_root_fd(root)
            owns_cur = True
        except OSError as exc:
            return None, f"open_error:{exc.errno}"
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                return None, "missing"
            except OSError as exc:
                if exc.errno == _errno.ELOOP or (exc.errno == _errno.ENOTDIR and _is_symlink_at(seg, cur_fd)):
                    return None, "symlink_escape"
                return None, f"open_error:{exc.errno}"
            if owns_cur:
                os.close(cur_fd)
            cur_fd = next_fd
            owns_cur = True
        try:
            fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            return None, "missing"
        except OSError as exc:
            if exc.errno == _errno.ELOOP or (exc.errno == _errno.ENOTDIR and _is_symlink_at(parts[-1], cur_fd)):
                return None, "symlink_escape"
            return None, f"open_error:{exc.errno}"
        return fd, None
    finally:
        if owns_cur:
            os.close(cur_fd)


def _read_bounded_fd(fd: int, expected_bytes: int) -> tuple[bytes | None, str | None]:
    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            return None, f"read_error:{exc.errno}"
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular"
        if st.st_size != expected_bytes:
            return None, "size_mismatch"
        chunks: list[bytes] = []
        remaining = expected_bytes + 1
        while remaining > 0:
            try:
                chunk = os.read(fd, min(remaining, 1024 * 1024))
            except OSError as exc:
                return None, f"read_error:{exc.errno}"
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) != expected_bytes:
            return None, "size_mismatch"
        return raw, None
    finally:
        os.close(fd)


def _read_capped_fd(fd: int, max_bytes: int) -> tuple[bytes | None, str | None]:
    try:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            return None, f"read_error:{exc.errno}"
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular"
        if st.st_size > max_bytes:
            return None, "too_large"
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            try:
                chunk = os.read(fd, min(remaining, 1024 * 1024))
            except OSError as exc:
                return None, f"read_error:{exc.errno}"
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            return None, "too_large"
        return raw, None
    finally:
        os.close(fd)


def _read_bounded_regular_file_under_root(
    root: Path, rel: str, expected_bytes: int, *, root_fd: int | None = None
) -> tuple[bytes | None, str | None]:
    """Confined root-fd + O_NOFOLLOW bounded regular-file reader for candidate artifacts."""
    if type(expected_bytes) is not int or expected_bytes < 0:
        return None, "invalid_expected_size"
    fd, err = _open_confined_regular_fd(root, rel, root_fd=root_fd)
    if err is not None or fd is None:
        return None, err
    return _read_bounded_fd(fd, expected_bytes)


def _read_capped_regular_file_under_root(
    root: Path, rel: str, max_bytes: int, *, root_fd: int | None = None
) -> tuple[bytes | None, str | None]:
    """Confined root-fd + O_NOFOLLOW capped regular-file reader for candidate artifacts."""
    if type(max_bytes) is not int or max_bytes < 0:
        return None, "invalid_max_size"
    fd, err = _open_confined_regular_fd(root, rel, root_fd=root_fd)
    if err is not None or fd is None:
        return None, err
    return _read_capped_fd(fd, max_bytes)


def _read_bounded_regular_file(path: Path, expected_bytes: int) -> tuple[bytes | None, str | None]:
    """Open `path` nonblocking as a file descriptor, verify via fstat that it is a regular file
    matching `expected_bytes` BEFORE allocating a buffer or calling os.read, and bound reads
    to `expected_bytes + 1` bytes."""
    if type(expected_bytes) is not int or expected_bytes < 0:
        return None, "invalid_expected_size"
    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), open_flags)
    except FileNotFoundError:
        return None, "missing"
    except OSError as exc:
        return None, f"open_error:{exc.errno}"
    return _read_bounded_fd(fd, expected_bytes)


def _read_capped_regular_file(path: Path, max_bytes: int) -> tuple[bytes | None, str | None]:
    """Open `path` nonblocking as a file descriptor, verify via fstat that it is a regular file
    with size <= `max_bytes` BEFORE calling os.read, and bound reads to `max_bytes + 1` bytes."""
    if type(max_bytes) is not int or max_bytes < 0:
        return None, "invalid_max_size"
    open_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), open_flags)
    except FileNotFoundError:
        return None, "missing"
    except OSError as exc:
        return None, f"open_error:{exc.errno}"
    return _read_capped_fd(fd, max_bytes)


def verify_manifest(
    root: Path,
    manifest_path: Path,
    pin_path: Path,
    out_verified_bytes: dict[str, bytes] | None = None,
    *,
    manifest_bytes: bytes | None = None,
    out_verified_doc: dict[str, Any] | None = None,
    _read_artifact_fn: Any = _read_bounded_regular_file,
    root_fd: int | None = None,
) -> list[str]:
    owned_fd: int | None = None
    if root_fd is None:
        try:
            owned_fd = open_candidate_root_fd(root)
        except OSError as exc:
            return [f"candidate root open failed (open_error:{exc.errno}): {root}"]
        cur_root_fd = owned_fd
    else:
        cur_root_fd = root_fd
    try:
        if manifest_bytes is None:
            rel_man: str | None = None
            try:
                cand_rel = manifest_path.relative_to(root)
                if ".." not in cand_rel.parts:
                    rel_man = str(cand_rel)
            except ValueError:
                rel_man = None
            if rel_man is not None:
                mraw, merr = _read_capped_regular_file_under_root(
                    root, rel_man, MAX_MANIFEST_BYTES, root_fd=cur_root_fd
                )
                if merr == "missing":
                    return [f"manifest missing: {manifest_path.name}"]
                if merr == "symlink_escape":
                    return [f"manifest traverses symlink outside candidate root: {rel_man}"]
                if merr == "not_regular":
                    return [f"manifest is not a regular file: {manifest_path.name}"]
                if merr == "too_large":
                    return [f"manifest exceeds {MAX_MANIFEST_BYTES} byte limit: {manifest_path.name}"]
                if merr is not None or mraw is None:
                    return [f"manifest read failed ({merr}): {manifest_path.name}"]
                manifest_bytes = mraw

        errs, doc = verify_manifest_envelope(manifest_path, pin_path, manifest_bytes=manifest_bytes)
        if errs or doc is None:
            return errs

        staged_bytes: dict[str, bytes] = {}
        artifacts = doc.get("artifacts")
        if isinstance(artifacts, dict):
            want = set(BOUND_ARTIFACTS)
            got = set(artifacts.keys())
            for rel in sorted(want & got):
                entry = artifacts[rel]
                p = root / rel
                if (
                    not isinstance(entry, dict)
                    or set(entry.keys()) != {"bytes", "sha256"}
                    or type(entry.get("bytes")) is not int
                    or type(entry.get("sha256")) is not str
                ):
                    continue
                if _read_artifact_fn is _read_bounded_regular_file:
                    raw, read_err = _read_bounded_regular_file_under_root(
                        root, rel, entry["bytes"], root_fd=cur_root_fd
                    )
                else:
                    raw, read_err = _read_artifact_fn(p, entry["bytes"])
                if read_err == "missing":
                    errs.append(f"bound artifact missing on disk: {rel}")
                    continue
                if read_err == "symlink_escape":
                    errs.append(f"bound artifact traverses symlink outside candidate root: {rel}")
                    continue
                if read_err == "not_regular":
                    errs.append(f"bound artifact is not a regular file: {rel}")
                    continue
                if isinstance(read_err, str) and read_err.startswith(("open_error:", "read_error:")):
                    errs.append(f"bound artifact read failed ({read_err}): {rel}")
                    continue
                if read_err is not None or raw is None or entry.get("bytes") != len(raw) or entry.get("sha256") != sha256_bytes(raw):
                    errs.append(f"bound artifact digest/size mismatch on disk: {rel}")
                else:
                    staged_bytes[rel] = raw

        if not errs:
            if out_verified_bytes is not None:
                out_verified_bytes.update(staged_bytes)
            if out_verified_doc is not None:
                out_verified_doc.clear()
                out_verified_doc.update(doc)
        return errs
    finally:
        if owned_fd is not None:
            os.close(owned_fd)


def render(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _reject_dotdot_components(raw_path: Path, label: str = "--manifest") -> None:
    """Reject any raw `..` path traversal component BEFORE lexical normalization (`os.path.abspath`)
    so symlink-followed-by-`..` paths cannot collapse to a different pathname than the OS resolves."""
    raw_s = str(raw_path)
    if ".." in raw_path.parts or any(seg == ".." for seg in raw_s.replace("\\", "/").split("/")):
        raise ManifestSignError(f"{label} path must not contain '..' components: {raw_path}")


def _classify_candidate_rel(raw_path: Path, raw_root: Path, resolved_root: Path) -> tuple[Path, str | None]:
    """Classify `raw_path` lexically BEFORE resolving symlinks so an explicit path pointing
    inside the candidate tree (even when the target or an intermediate directory is a symlink)
    retains its candidate-relative path and uses confined `root_fd + O_NOFOLLOW` I/O.
    Rejects any raw `..` component before `os.path.abspath` normalization."""
    _reject_dotdot_components(raw_path, "--manifest")
    abs_raw = Path(os.path.abspath(str(raw_path)))
    for base in (Path(os.path.abspath(str(raw_root))), resolved_root):
        try:
            rel = abs_raw.relative_to(base)
        except ValueError:
            continue
        rel_posix = rel.as_posix()
        if rel_posix and rel_posix != ".":
            return (resolved_root / rel_posix), rel_posix
    return abs_raw, None


def _read_all_fd(fd: int, max_bytes: int) -> bytes:
    """Read an entire regular file from an already-open descriptor starting at offset 0."""
    os.lseek(fd, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = max_bytes + 1
    while remaining > 0:
        buf = os.read(fd, min(65536, remaining))
        if not buf:
            break
        chunks.append(buf)
        remaining -= len(buf)
    raw = b"".join(chunks)
    if len(raw) > max_bytes:
        raise ManifestSignError(f"staged file exceeded {max_bytes} byte cap")
    return raw


PROTECTED_INVENTORY_SOURCES: tuple[str, ...] = (
    "public/audit/merkle-dossier.json",
    "public/audit/phase5-calibration-report.json",
    "public/audit/adversarial-benchmark-report.json",
    "public/audit/sbom-cyclonedx.json",
    "public/audit/phase10-diversity-sbom-report.json",
    "public/releases/manifest.json",
    "public/audit/running-worker.json",
)


def _is_safe_rel_path(rel: Any) -> bool:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return False
    return not any(p in ("", ".", "..") for p in rel.split("/"))


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)


_PHASE9_MOD: Any = None


def _load_phase9_mod() -> Any:
    global _PHASE9_MOD
    if _PHASE9_MOD is None:
        p9_path = ROOT / "tools" / "run_phase9_cleanroom_merkle.py"
        if not p9_path.is_file():
            raise ManifestSignError(f"unable to load Phase 9 Merkle verifier: {p9_path}")
        _PHASE9_MOD = _exec_module_from_source("vc_phase9_merkle_inv", p9_path)
    return _PHASE9_MOD


def extract_merkle_leaf_digests(dossier_bytes: bytes, *, root: Path = ROOT) -> dict[str, str]:
    """Strictly parse and cryptographically validate `public/audit/merkle-dossier.json` using the
    Phase 9 RFC 6962 verifier (`verify_merkle_dossier(..., recompute_disk=False)`), enforcing the
    exact 42-leaf canonical roster, uniqueness, 64-hex digests, inclusion proofs, and root hash.
    Returns `{leaf_path: file_sha256}`."""
    doc = strict_json_loads(dossier_bytes.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ManifestSignError("malformed public/audit/merkle-dossier.json: root must be JSON object")
    p9 = _load_phase9_mod()
    p9_errs = p9.verify_merkle_dossier(doc, root, recompute_disk=False)
    if p9_errs:
        raise ManifestSignError(
            "malformed public/audit/merkle-dossier.json: " + "; ".join(p9_errs[:5])
        )
    leaves = doc["leaves"]
    out: dict[str, str] = {}
    for idx, leaf in enumerate(leaves):
        rel = leaf.get("path")
        fsha = leaf.get("file_sha256")
        if not _is_safe_rel_path(rel) or not _is_hex64(fsha) or rel in out:
            raise ManifestSignError(
                f"malformed public/audit/merkle-dossier.json: invalid or duplicate leaf[{idx}]"
            )
        out[rel] = fsha
    return out


def extract_merkle_leaf_paths(dossier_bytes: bytes, *, root: Path = ROOT) -> list[str]:
    """Strictly validate `public/audit/merkle-dossier.json` and return all 42 leaf relative paths."""
    return list(extract_merkle_leaf_digests(dossier_bytes, root=root).keys())


EXPECTED_PHASE5_ENGINE_HASH_KEYS: frozenset[str] = frozenset({
    "include/vericull_core.h",
    "native/vericull-gbdt-v4.json",
    "native/vericull_core.cpp",
    "public/audit/libvericull_core.dylib",
    "public/scripts/verifier-core.js",
    "src/sarif.js",
    "vericull/cli.py",
    "vericull/core.py",
    "vericull/suite.py",
})
EXPECTED_ADV_DATASET_PATH: str = "corpus/adversarial-evasion-256.v1.json"
EXPECTED_ADV_ENGINE_HASH_KEYS: frozenset[str] = frozenset({
    "include/vericull_core.h",
    "native/vericull-gbdt-v4.json",
    "native/vericull_core.cpp",
    "public/audit/libvericull_core.dylib",
    "public/scripts/verifier-core.js",
    "vericull/core.py",
    "vericull/suite.py",
})
EXPECTED_SBOM_CYCLONEDX_COMPONENTS: frozenset[str] = frozenset({
    "include/vericull_core.h",
    "native/vericull-gbdt-v4.json",
    "native/vericull_core.cpp",
    "public/fonts/eb-garamond-latin-400-italic.woff2",
    "public/fonts/eb-garamond-latin-400-normal.woff2",
    "public/fonts/pretendard-ko-10de70955c.woff2",
    "public/fonts/public-sans-latin-wght-normal.woff2",
    "public/fonts/red-hat-mono-latin-400-normal.woff2",
    "public/fonts/red-hat-mono-latin-500-normal.woff2",
    "public/ntsb/fonts/ai-ntsb-ko.woff2",
    "public/ntsb/fonts/eb-garamond-latin-400-normal.woff2",
    "public/ntsb/fonts/public-sans-latin-wght-normal.woff2",
    "public/ntsb/fonts/red-hat-mono-latin-400-normal.woff2",
    "public/ntsb/fonts/red-hat-mono-latin-500-normal.woff2",
    "public/releases/vericull-oss-sdk-v4.tar.gz",
    "public/scripts/verifier-core.js",
    "src/sarif.js",
    "src/worker.js",
    "tools/cleanroom_spec_verifier.c",
    "vericull/core.py",
})
EXPECTED_RELEASES_MANIFEST_PATHS: frozenset[str] = frozenset({
    "public/LICENSE.txt",
    "public/THIRD_PARTY_NOTICES.txt",
    "public/data/forensic-dossiers.json",
    "public/releases/sample-pr-scan.sarif.json",
    "public/releases/vericull-oss-sdk-v4.tar.gz",
    "public/releases/vericull-sarif-gate.yml",
    "public/releases/vericull_cli.py",
    "public/releases/vericull_core.h",
    "public/verify/vericull_verify.py",
})
EXPECTED_RUNNING_WORKER_SOURCES: frozenset[str] = frozenset({
    "public/scripts/verifier-core.js",
    "src/ntsb.js",
    "src/request-body.js",
    "src/sarif.js",
    "src/token-store.js",
    "src/worker.js",
})


def extract_signed_extra_pins(
    verified_bytes: dict[str, bytes],
) -> tuple[list[tuple[str, Any, str]], list[str]]:
    """Canonical shared extractor (used by BOTH `sign_assurance_manifest._validate_manifest_destination`
    and `h00_audit.collect_signed_extra_bytes`) for all extra repository files whose SHA-256 digests
    are pinned inside signed v4.0.x release artifacts. Enforces the exact canonical v4.0.x path
    rosters across all six sources, requires every CycloneDX component to carry a valid SHA-256
    digest, validates safe relative paths and 64-lowercase-hex SHA-256 digests, and rejects
    conflicting digests across sources."""
    records: list[tuple[str, Any, str]] = []
    errs: list[str] = []

    def _load_obj(rel: str) -> dict[str, Any]:
        if rel not in verified_bytes:
            raise ValueError(f"missing required inventory artifact: {rel}")
        obj = strict_json_loads(verified_bytes[rel].decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError(f"inventory artifact root must be JSON object: {rel}")
        return obj

    try:
        p5_rel = "public/audit/phase5-calibration-report.json"
        p5 = _load_obj(p5_rel)
        p5_hashes = p5.get("engine_hashes")
        if not isinstance(p5_hashes, dict) or not p5_hashes:
            raise ValueError(f"{p5_rel}: engine_hashes must be a non-empty object")
        if frozenset(p5_hashes.keys()) != EXPECTED_PHASE5_ENGINE_HASH_KEYS:
            missing_k = sorted(EXPECTED_PHASE5_ENGINE_HASH_KEYS - set(p5_hashes.keys()))
            extra_k = sorted(set(p5_hashes.keys()) - EXPECTED_PHASE5_ENGINE_HASH_KEYS)
            raise ValueError(f"{p5_rel}: engine_hashes roster mismatch (missing={missing_k}, extra={extra_k})")
        for rel, sha in p5_hashes.items():
            records.append((rel, sha, p5_rel))

        adv_rel = "public/audit/adversarial-benchmark-report.json"
        adv = _load_obj(adv_rel)
        adv_ds = adv.get("dataset")
        if not isinstance(adv_ds, dict) or "path" not in adv_ds or "sha256" not in adv_ds:
            raise ValueError(f"{adv_rel}: dataset must be an object with 'path' and 'sha256'")
        if adv_ds.get("path") != EXPECTED_ADV_DATASET_PATH:
            raise ValueError(f"{adv_rel}: unexpected dataset.path {adv_ds.get('path')!r}")
        records.append((adv_ds.get("path"), adv_ds.get("sha256"), adv_rel))
        adv_hashes = adv.get("engine_hashes")
        if not isinstance(adv_hashes, dict) or not adv_hashes:
            raise ValueError(f"{adv_rel}: engine_hashes must be a non-empty object")
        if frozenset(adv_hashes.keys()) != EXPECTED_ADV_ENGINE_HASH_KEYS:
            missing_k = sorted(EXPECTED_ADV_ENGINE_HASH_KEYS - set(adv_hashes.keys()))
            extra_k = sorted(set(adv_hashes.keys()) - EXPECTED_ADV_ENGINE_HASH_KEYS)
            raise ValueError(f"{adv_rel}: engine_hashes roster mismatch (missing={missing_k}, extra={extra_k})")
        for rel, sha in adv_hashes.items():
            records.append((rel, sha, adv_rel))

        sbom_rel = "public/audit/sbom-cyclonedx.json"
        sbom = _load_obj(sbom_rel)
        comps = sbom.get("components")
        if not isinstance(comps, list) or not comps:
            raise ValueError(f"{sbom_rel}: components must be a non-empty list")
        seen_comp_names: set[str] = set()
        for comp in comps:
            if not isinstance(comp, dict):
                raise ValueError(f"{sbom_rel}: component entry must be an object")
            cname = comp.get("name")
            if not isinstance(cname, str) or not cname:
                raise ValueError(f"{sbom_rel}: component name must be a non-empty string")
            if cname in seen_comp_names:
                raise ValueError(f"{sbom_rel}: duplicate component name {cname!r}")
            seen_comp_names.add(cname)
            hashes = comp.get("hashes")
            if not isinstance(hashes, list) or not hashes:
                raise ValueError(f"{sbom_rel}: component {cname!r} hashes must be a non-empty list")
            comp_sha_count = 0
            for h_obj in hashes:
                if not isinstance(h_obj, dict):
                    raise ValueError(f"{sbom_rel}: component {cname!r} hash entry must be an object")
                if h_obj.get("alg") == "SHA-256":
                    records.append((cname, h_obj.get("content"), sbom_rel))
                    comp_sha_count += 1
            if comp_sha_count == 0:
                raise ValueError(f"{sbom_rel}: component {cname!r} missing required SHA-256 hash")
        if frozenset(seen_comp_names) != EXPECTED_SBOM_CYCLONEDX_COMPONENTS:
            missing_c = sorted(EXPECTED_SBOM_CYCLONEDX_COMPONENTS - seen_comp_names)
            extra_c = sorted(seen_comp_names - EXPECTED_SBOM_CYCLONEDX_COMPONENTS)
            raise ValueError(f"{sbom_rel}: components roster mismatch (missing={missing_c}, extra={extra_c})")

        p10_rel = "public/audit/phase10-diversity-sbom-report.json"
        p10 = _load_obj(p10_rel)
        sc = p10.get("sbom_and_supply_chain")
        if not isinstance(sc, dict):
            raise ValueError(f"{p10_rel}: sbom_and_supply_chain must be an object")
        for rel, key in (
            ("package.json", "package_json_sha256"),
            ("pyproject.toml", "pyproject_toml_sha256"),
            ("THIRD_PARTY_NOTICES.txt", "third_party_notices_sha256"),
        ):
            if key not in sc:
                raise ValueError(f"{p10_rel}: sbom_and_supply_chain missing required key {key!r}")
            records.append((rel, sc[key], p10_rel))

        man_rel = "public/releases/manifest.json"
        man = _load_obj(man_rel)
        arts = man.get("artifacts")
        if not isinstance(arts, dict) or not arts:
            raise ValueError(f"{man_rel}: artifacts must be a non-empty object")
        seen_man_paths: set[str] = set()
        for art in arts.values():
            if not isinstance(art, dict):
                raise ValueError(f"{man_rel}: artifact entry must be an object")
            apath = art.get("path")
            if not isinstance(apath, str) or not apath:
                raise ValueError(f"{man_rel}: artifact path must be a non-empty string")
            norm_path = "public/" + apath.lstrip("/")
            seen_man_paths.add(norm_path)
            records.append((norm_path, art.get("sha256"), man_rel))
        if frozenset(seen_man_paths) != EXPECTED_RELEASES_MANIFEST_PATHS:
            missing_m = sorted(EXPECTED_RELEASES_MANIFEST_PATHS - seen_man_paths)
            extra_m = sorted(seen_man_paths - EXPECTED_RELEASES_MANIFEST_PATHS)
            raise ValueError(f"{man_rel}: artifacts path roster mismatch (missing={missing_m}, extra={extra_m})")

        rw_rel = "public/audit/running-worker.json"
        rw = _load_obj(rw_rel)
        sources = rw.get("sources")
        if not isinstance(sources, dict) or not sources:
            raise ValueError(f"{rw_rel}: sources must be a non-empty object")
        if frozenset(sources.keys()) != EXPECTED_RUNNING_WORKER_SOURCES:
            missing_r = sorted(EXPECTED_RUNNING_WORKER_SOURCES - set(sources.keys()))
            extra_r = sorted(set(sources.keys()) - EXPECTED_RUNNING_WORKER_SOURCES)
            raise ValueError(f"{rw_rel}: sources roster mismatch (missing={missing_r}, extra={extra_r})")
        for rel, meta in sources.items():
            if not isinstance(meta, dict):
                raise ValueError(f"{rw_rel}: source entry for {rel!r} must be an object")
            records.append((rel, meta.get("sha256"), rw_rel))

        seen_pins: dict[str, tuple[str, str]] = {}
        for rel_e, sha_e, src_e in records:
            if not _is_safe_rel_path(rel_e) or not _is_hex64(sha_e):
                raise ValueError(f"malformed extra pin in {src_e}: {rel_e!r}")
            prev = seen_pins.get(rel_e)
            if prev is not None and prev[0] != sha_e:
                raise ValueError(
                    f"conflicting SHA-256 pin for {rel_e!r} between {prev[1]} ({prev[0]}) and {src_e} ({sha_e})"
                )
            seen_pins[rel_e] = (sha_e, src_e)
    except Exception as exc:
        errs.append(f"signed extra inventory extraction failed: {exc}")
        return [], errs

    return records, errs


def _validate_manifest_destination(
    root: Path,
    manifest_path: Path,
    manifest_rel: str | None,
    pin_path: Path,
    key_file: Path | None = None,
    *,
    root_fd: int | None = None,
) -> None:
    """Refuse any `--manifest` output destination that overlaps a signed `BOUND_ARTIFACTS` input,
    any transitively authenticated Merkle leaf or extra-pinned release input (collected through the
    retained candidate root descriptor with size caps, full Phase 9 RFC 6962 Merkle validation,
    strict non-empty extra-pin schema validation, and cross-source digest conflict rejection,
    failing closed if the protected inventory cannot be established), the publisher pin file, or
    the signing key file BEFORE staging any bytes."""
    transitive_inputs: set[str] = {
        "include/vericull_core.h",
        "native/vericull_core.cpp",
        "native/vericull-gbdt-v4.json",
        "corpus/adversarial-evasion-256.v1.json",
        "corpus/vericull_benchmark_v4.jsonl",
        "public/audit/libvericull_core.dylib",
        "public/audit/merkle-dossier.json",
    }
    owned_fd: int | None = None
    if root_fd is None:
        owned_fd = open_candidate_root_fd(root)
        cur_root_fd = owned_fd
    else:
        cur_root_fd = root_fd
    try:
        inv_bytes: dict[str, bytes] = {}
        for inv_rel in PROTECTED_INVENTORY_SOURCES:
            raw_inv, err_inv = _read_capped_regular_file_under_root(
                root, inv_rel, MAX_BOUND_EXTRA_BYTES, root_fd=cur_root_fd
            )
            if err_inv is not None or raw_inv is None:
                raise ManifestSignError(
                    f"cannot establish protected release inventory ({inv_rel}: {err_inv})"
                )
            inv_bytes[inv_rel] = raw_inv
        try:
            merkle_digests = extract_merkle_leaf_digests(
                inv_bytes["public/audit/merkle-dossier.json"], root=root
            )
        except (ValueError, UnicodeDecodeError) as exc:
            raise ManifestSignError(
                f"cannot establish protected release inventory (malformed public/audit/merkle-dossier.json: {exc})"
            ) from exc
        for lp in merkle_digests:
            transitive_inputs.add(lp)
        extra_recs, extra_errs = extract_signed_extra_pins(inv_bytes)
        if extra_errs:
            raise ManifestSignError(
                "cannot establish protected release inventory: " + "; ".join(extra_errs)
            )
        for rel_e, sha_e, src_e in extra_recs:
            if not _is_safe_rel_path(rel_e) or not _is_hex64(sha_e):
                raise ManifestSignError(
                    f"cannot establish protected release inventory: malformed extra pin in {src_e}: {rel_e!r}"
                )
            if rel_e in merkle_digests and merkle_digests[rel_e] != sha_e:
                raise ManifestSignError(
                    f"cannot establish protected release inventory: conflicting SHA-256 pin for {rel_e!r} "
                    f"between public/audit/merkle-dossier.json ({merkle_digests[rel_e]}) and {src_e} ({sha_e})"
                )
            transitive_inputs.add(rel_e)
    finally:
        if owned_fd is not None:
            os.close(owned_fd)
    if manifest_rel is not None and manifest_rel in BOUND_ARTIFACTS:
        raise ManifestSignError(
            f"refusing to write manifest over bound artifact: {manifest_rel}"
        )
    if manifest_rel is not None and manifest_rel in transitive_inputs:
        raise ManifestSignError(
            f"refusing to write manifest over transitively bound release input: {manifest_rel}"
        )
    forbidden_resolved: dict[Path, str] = {}
    forbidden_inodes: dict[tuple[int, int], str] = {}

    def _register(p: Path, label: str) -> None:
        try:
            forbidden_resolved[p.resolve()] = label
        except OSError:
            pass
        try:
            st = os.stat(p)
            forbidden_inodes[(st.st_dev, st.st_ino)] = label
        except OSError:
            pass

    for rel in BOUND_ARTIFACTS:
        _register(root / rel, f"bound artifact {rel}")
    for rel in sorted(transitive_inputs):
        if rel not in BOUND_ARTIFACTS:
            _register(root / rel, f"transitively bound release input {rel}")
    _register(pin_path, f"publisher pin {pin_path.name}")
    if key_file is not None:
        _register(key_file, f"signing key {key_file.name}")

    try:
        m_res = manifest_path.resolve()
        hit = forbidden_resolved.get(m_res)
        if hit is not None:
            raise ManifestSignError(f"refusing to write manifest over {hit}: {manifest_path}")
    except ManifestSignError:
        raise
    except OSError:
        pass
    try:
        mst = os.lstat(manifest_path)
        if not stat.S_ISLNK(mst.st_mode):
            ihit = forbidden_inodes.get((mst.st_dev, mst.st_ino))
            if ihit is not None:
                raise ManifestSignError(f"refusing to write manifest over {ihit}: {manifest_path}")
    except ManifestSignError:
        raise
    except OSError:
        pass


def write_bytes_atomic_under_root(
    root: Path,
    rel_path: str,
    data: bytes,
    *,
    root_fd: int | None = None,
    mode: int = 0o644,
    tmp_prefix: str = ".vericull-pub-",
    verify_staged_fn: Any = None,
    _replace_fn: Any = os.replace,
    _tmp_name_fn: Any = None,
    _stage_dir_name_fn: Any = None,
    _before_tmp_open_hook: Any = None,
    _after_write_hook: Any = None,
) -> None:
    """Write `data` atomically to `rel_path` beneath a retained `root_fd` with zero symlink
    traversal on parent directories or leaf destination. Stages inside a publisher-exclusive
    `0o700` staging directory on the destination filesystem (pinned by `stage_fd`, requiring
    exclusive publisher control of the destination tree during publication), marks ownership ONLY
    after `os.mkdir`/`os.open` succeed (so name collisions never remove pre-existing entries),
    fsyncs and re-reads the staged descriptor bytes for verification, and promotes via
    `os.replace(..., src_dir_fd=stage_fd, dst_dir_fd=parent_fd)`."""
    import errno as _errno
    import secrets as _secrets

    parts = [p for p in Path(rel_path).parts if p not in ("", ".")]
    if not parts or Path(rel_path).is_absolute() or ".." in parts:
        raise ManifestSignError(f"invalid confined output destination: {rel_path}")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    owned_root: int | None = None
    if root_fd is None:
        owned_root = open_candidate_root_fd(root)
        cur_root_fd = owned_root
    else:
        cur_root_fd = root_fd
    cur_fd = cur_root_fd
    owns_cur = False
    created_stage_dir: str | None = None
    stage_fd: int | None = None
    created_tmp_name: str | None = None
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(seg, 0o755, dir_fd=cur_fd)
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == _errno.ELOOP or _is_symlink_at(seg, cur_fd):
                    raise ManifestSignError(f"output destination parent is a symlink: {rel_path}") from exc
                raise
            if owns_cur:
                os.close(cur_fd)
            cur_fd = next_fd
            owns_cur = True
        dest_name = parts[-1]
        try:
            dst_lst = os.lstat(dest_name, dir_fd=cur_fd)
            if stat.S_ISLNK(dst_lst.st_mode):
                raise ManifestSignError(f"refusing to replace symlink output destination: {rel_path}")
            if stat.S_ISDIR(dst_lst.st_mode):
                raise ManifestSignError(f"refusing to replace directory output destination: {rel_path}")
        except FileNotFoundError:
            pass
        stage_dir = (
            _stage_dir_name_fn()
            if _stage_dir_name_fn is not None
            else f"{tmp_prefix}stage-{_secrets.token_hex(8)}"
        )
        os.mkdir(stage_dir, 0o700, dir_fd=cur_fd)
        created_stage_dir = stage_dir
        stage_fd = os.open(stage_dir, dir_flags, dir_fd=cur_fd)
        cand_tmp = _tmp_name_fn() if _tmp_name_fn is not None else f"{tmp_prefix}{_secrets.token_hex(8)}.tmp"
        if _before_tmp_open_hook is not None:
            _before_tmp_open_hook(stage_fd, cand_tmp)
        tflags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tfd = os.open(cand_tmp, tflags, mode, dir_fd=stage_fd)
        created_tmp_name = cand_tmp
        try:
            view = memoryview(data)
            while view:
                written = os.write(tfd, view)
                if written <= 0:
                    raise ManifestSignError(f"short write while staging {rel_path}")
                view = view[written:]
            os.fsync(tfd)
            if _after_write_hook is not None:
                _after_write_hook(stage_fd, created_tmp_name, tfd)
            staged_cap = max(len(data) + 1024, MAX_MANIFEST_BYTES)
            staged_bytes = _read_all_fd(tfd, staged_cap)
            if staged_bytes != data:
                raise ManifestSignError(f"staged file byte mismatch before promotion: {rel_path}")
        finally:
            os.close(tfd)
        if verify_staged_fn is not None:
            verify_staged_fn(staged_bytes, cur_root_fd)
        if _replace_fn is os.replace:
            os.replace(created_tmp_name, dest_name, src_dir_fd=stage_fd, dst_dir_fd=cur_fd)
        else:
            _replace_fn((root / rel_path).parent / created_stage_dir / created_tmp_name, root / rel_path)
        created_tmp_name = None
    except Exception:
        if created_tmp_name is not None and stage_fd is not None:
            try:
                os.unlink(created_tmp_name, dir_fd=stage_fd)
            except OSError:
                pass
        raise
    finally:
        if stage_fd is not None:
            os.close(stage_fd)
        if created_stage_dir is not None:
            try:
                os.rmdir(created_stage_dir, dir_fd=cur_fd)
            except OSError:
                pass
        if owns_cur:
            os.close(cur_fd)
        if owned_root is not None:
            os.close(owned_root)


def write_manifest_atomic(
    root: Path,
    manifest_path: Path,
    pin_path: Path,
    data: bytes,
    *,
    _replace_fn: Any = os.replace,
    root_fd: int | None = None,
    manifest_rel: str | None = None,
    key_file: Path | None = None,
    _tmp_name_fn: Any = None,
    _stage_dir_name_fn: Any = None,
    _before_tmp_open_hook: Any = None,
    _after_write_hook: Any = None,
) -> None:
    """Write a newly signed manifest inside a publisher-exclusive `0o700` staging directory,
    verify the actual staged descriptor bytes before replacement, and atomically swap into place
    only on success (preserving any prior manifest on failure). Refuses destinations overlapping
    any bound artifact, publisher pin, or signing key."""
    import errno as _errno
    import secrets as _secrets

    _, derived_rel = _classify_candidate_rel(manifest_path, root, root.resolve())
    if manifest_rel is not None and manifest_rel != derived_rel:
        raise ManifestSignError(
            f"supplied manifest_rel ({manifest_rel!r}) disagrees with manifest_path classification ({derived_rel!r})"
        )
    manifest_rel = derived_rel

    _validate_manifest_destination(
        root, manifest_path, manifest_rel, pin_path, key_file=key_file, root_fd=root_fd
    )

    if manifest_rel is not None:
        def _verify_staged(staged_bytes: bytes, cur_root_fd: int) -> None:
            errs = verify_manifest(root, manifest_path, pin_path, manifest_bytes=staged_bytes, root_fd=cur_root_fd)
            if errs:
                raise ManifestSignError("post-sign verification failed: " + "; ".join(errs))

        write_bytes_atomic_under_root(
            root,
            manifest_rel,
            data,
            root_fd=root_fd,
            mode=0o600,
            tmp_prefix=".assurance-manifest-",
            verify_staged_fn=_verify_staged,
            _replace_fn=_replace_fn,
            _tmp_name_fn=_tmp_name_fn,
            _stage_dir_name_fn=_stage_dir_name_fn,
            _before_tmp_open_hook=_before_tmp_open_hook,
            _after_write_hook=_after_write_hook,
        )
        return

    # External manifest destination outside candidate root: walk descriptor-by-descriptor from `/`
    # using O_NOFOLLOW (creating missing real directories ONLY relative to verified parent FDs,
    # rejecting any intermediate or leaf symlink before creating descendants), stage inside a
    # publisher-exclusive 0o700 staging directory pinned by stage_fd, verify bytes read back from
    # the staged descriptor, and promote via src_dir_fd=stage_fd -> dst_dir_fd=parent_fd.
    _reject_dotdot_components(manifest_path, "--manifest")
    abs_target = Path(os.path.abspath(str(manifest_path)))
    abs_parent = abs_target.parent
    parent_parts = [p for p in abs_parent.parts if p not in ("", "/")]
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = os.open("/", dir_flags)
    try:
        for seg_idx, seg in enumerate(parent_parts):
            if seg in (".", ".."):
                raise ManifestSignError(f"invalid external manifest destination: {manifest_path}")
            # On macOS, standard OS root aliases (/var, /tmp, /etc -> private/<seg>) may appear
            # at depth 0 of an unresolved temporary path; verify the exact OS target before stepping
            # into `private/<seg>` with O_NOFOLLOW, and reject every other symlink at every depth.
            if (
                seg_idx == 0
                and sys.platform == "darwin"
                and seg in ("var", "tmp", "etc")
                and _is_symlink_at(seg, cur_fd)
            ):
                try:
                    link_target = os.readlink(seg, dir_fd=cur_fd)
                except OSError as exc:
                    raise ManifestSignError(f"manifest destination ancestor is a symlink: {manifest_path}") from exc
                if link_target != f"private/{seg}":
                    raise ManifestSignError(f"manifest destination ancestor is a symlink: {manifest_path}")
                priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = priv_fd
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = next_fd
                continue
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(seg, 0o755, dir_fd=cur_fd)
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == _errno.ELOOP or _is_symlink_at(seg, cur_fd):
                    raise ManifestSignError(
                        f"manifest destination ancestor is a symlink: {manifest_path}"
                    ) from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
    except Exception:
        os.close(cur_fd)
        raise
    parent_fd = cur_fd
    dest_name = abs_target.name
    created_stage_dir: str | None = None
    stage_fd: int | None = None
    created_tmp_name: str | None = None
    try:
        try:
            dst_lst = os.lstat(dest_name, dir_fd=parent_fd)
            if stat.S_ISLNK(dst_lst.st_mode):
                raise ManifestSignError(f"refusing to replace symlink manifest destination: {manifest_path}")
            if stat.S_ISDIR(dst_lst.st_mode):
                raise ManifestSignError(f"refusing to replace directory manifest destination: {manifest_path}")
        except FileNotFoundError:
            pass
        stage_dir = (
            _stage_dir_name_fn()
            if _stage_dir_name_fn is not None
            else f".assurance-manifest-stage-{_secrets.token_hex(8)}"
        )
        os.mkdir(stage_dir, 0o700, dir_fd=parent_fd)
        created_stage_dir = stage_dir
        stage_fd = os.open(stage_dir, dir_flags, dir_fd=parent_fd)
        cand_tmp = _tmp_name_fn() if _tmp_name_fn is not None else f".assurance-manifest-{_secrets.token_hex(8)}.tmp"
        if _before_tmp_open_hook is not None:
            _before_tmp_open_hook(stage_fd, cand_tmp)
        tflags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tfd = os.open(cand_tmp, tflags, 0o600, dir_fd=stage_fd)
        created_tmp_name = cand_tmp
        try:
            view = memoryview(data)
            while view:
                written = os.write(tfd, view)
                if written <= 0:
                    raise ManifestSignError(f"short write while staging {manifest_path}")
                view = view[written:]
            os.fsync(tfd)
            if _after_write_hook is not None:
                _after_write_hook(stage_fd, created_tmp_name, tfd)
            staged_bytes = _read_all_fd(tfd, max(len(data) + 1024, MAX_MANIFEST_BYTES))
            if staged_bytes != data:
                raise ManifestSignError("staged file byte mismatch before promotion")
        finally:
            os.close(tfd)
        errs = verify_manifest(root, abs_parent / created_stage_dir / created_tmp_name, pin_path, manifest_bytes=staged_bytes, root_fd=root_fd)
        if errs:
            raise ManifestSignError("post-sign verification failed: " + "; ".join(errs))
        if _replace_fn is os.replace:
            os.replace(created_tmp_name, dest_name, src_dir_fd=stage_fd, dst_dir_fd=parent_fd)
        else:
            _replace_fn(abs_parent / created_stage_dir / created_tmp_name, abs_parent / dest_name)
        created_tmp_name = None
    except Exception:
        if created_tmp_name is not None and stage_fd is not None:
            try:
                os.unlink(created_tmp_name, dir_fd=stage_fd)
            except OSError:
                pass
        raise
    finally:
        if stage_fd is not None:
            os.close(stage_fd)
        if created_stage_dir is not None:
            try:
                os.rmdir(created_stage_dir, dir_fd=parent_fd)
            except OSError:
                pass
        os.close(parent_fd)


def _write_synthetic_bound_artifacts(tmp: Path) -> None:
    """Populate a synthetic test repo with all BOUND_ARTIFACTS, copying the real canonical
    `PROTECTED_INVENTORY_SOURCES` from the trusted repository installation `ROOT` so full Phase 9
    RFC 6962 Merkle validation and strict non-empty extra-pin validation execute verbatim."""
    inv_real: dict[str, bytes] = {
        rel: (ROOT / rel).read_bytes() for rel in PROTECTED_INVENTORY_SOURCES
    }
    for idx, rel in enumerate(BOUND_ARTIFACTS):
        p = tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if rel in inv_real:
            p.write_bytes(inv_real[rel])
        else:
            p.write_text(f"synthetic-selftest-artifact-{idx}\n", encoding="utf-8")


def run_self_test() -> dict[str, Any]:
    """Run isolated cryptographic tamper, provider, key_scope, schema, and atomic-sign negative controls."""
    with tempfile.TemporaryDirectory(prefix="vericull-manifest-selftest-") as td:
        tmp = Path(td)
        _write_synthetic_bound_artifacts(tmp)

        seed_good = hashlib.sha256(b"VERICULL-MANIFEST-SELFTEST-GOOD-KEY").digest()
        pub_good = ed25519_pubkey_from_seed(seed_good, allow_pure_python_secret_ops=True)
        pin_path = tmp / PIN_REL
        pin_path.parent.mkdir(parents=True, exist_ok=True)
        pin_path.write_text(
            json.dumps(
                {
                    "schema": "vericull.publisher-pin.v1",
                    "ed25519_public_key_hex": pub_good.hex(),
                    "ed25519_public_key_fingerprint_sha256": sha256_bytes(pub_good),
                }
            ),
            encoding="utf-8",
        )

        manifest_path = tmp / MANIFEST_REL
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        signed_doc = sign_manifest(tmp, pin_path, seed_good, allow_pure_python_secret_ops=True)
        manifest_path.write_bytes(render(signed_doc))

        baseline_errs = verify_manifest(tmp, manifest_path, pin_path)
        if baseline_errs:
            raise ManifestSignError("self-test baseline verification failed: " + "; ".join(baseline_errs))

        # NC-SM-1: Flip 1 byte of a bound artifact in place (preserving exact byte length so the
        # digest check — not just the size check — catches same-length tampering).
        victim = tmp / "public/audit/h00-audit-report.json"
        orig_victim = victim.read_bytes()
        mut_victim = bytes([orig_victim[0] ^ 0x01]) + orig_victim[1:]
        assert len(mut_victim) == len(orig_victim) and mut_victim != orig_victim
        victim.write_bytes(mut_victim)
        nc1_errs = verify_manifest(tmp, manifest_path, pin_path)
        nc1_caught = any(
            "bound artifact digest/size mismatch on disk: public/audit/h00-audit-report.json" in e
            for e in nc1_errs
        )

        # NC-SM-2: Attacker updates SHA-256 and bytes inside manifest WITHOUT private key.
        forged_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        forged_raw = victim.read_bytes()
        forged_doc["artifacts"]["public/audit/h00-audit-report.json"] = {
            "bytes": len(forged_raw),
            "sha256": sha256_bytes(forged_raw),
        }
        forged_manifest = tmp / "public/audit/forged-manifest.json"
        forged_manifest.write_bytes(render(forged_doc))
        nc2_errs = verify_manifest(tmp, forged_manifest, pin_path)
        nc2_caught = any("Ed25519 signature verification failed" in e for e in nc2_errs)
        victim.write_bytes(orig_victim)

        # NC-SM-3: Attacker signs a self-consistent manifest with a rogue unpinned key.
        seed_rogue = hashlib.sha256(b"VERICULL-MANIFEST-SELFTEST-ROGUE-KEY").digest()
        pub_rogue = ed25519_pubkey_from_seed(seed_rogue, allow_pure_python_secret_ops=True)
        rogue_pin = tmp / "rogue-pin.json"
        rogue_pin.write_text(
            json.dumps(
                {
                    "schema": "vericull.publisher-pin.v1",
                    "ed25519_public_key_hex": pub_rogue.hex(),
                    "ed25519_public_key_fingerprint_sha256": sha256_bytes(pub_rogue),
                }
            ),
            encoding="utf-8",
        )
        rogue_doc = sign_manifest(tmp, rogue_pin, seed_rogue, allow_pure_python_secret_ops=True)
        rogue_manifest = tmp / "public/audit/rogue-manifest.json"
        rogue_manifest.write_bytes(render(rogue_doc))
        nc3_errs = verify_manifest(tmp, rogue_manifest, pin_path)
        nc3_caught = any("does not match pinned publisher key" in e for e in nc3_errs)

        # NC-SM-4 (M-01): Production signing refuses test-only pure-Python env override.
        old_test_env = os.environ.get(TEST_KEY_PURE_PYTHON_ENV)
        old_pure_env = os.environ.get("VERICULL_PURE_PYTHON_ED25519")
        nc4_caught = False
        nc6_caught = False
        try:
            os.environ[TEST_KEY_PURE_PYTHON_ENV] = "1"
            os.environ.pop("VERICULL_PURE_PYTHON_ED25519", None)
            try:
                sign_manifest(tmp, pin_path, seed_good, allow_pure_python_secret_ops=False)
            except ManifestSignError as exc:
                nc4_caught = TEST_KEY_PURE_PYTHON_ENV in str(exc)

            # NC-SM-6 (R2 INFO): Independently verify missing vetted provider branch with test-key env unset.
            os.environ.pop(TEST_KEY_PURE_PYTHON_ENV, None)
            os.environ["VERICULL_PURE_PYTHON_ED25519"] = "1"
            try:
                sign_manifest(tmp, pin_path, seed_good, allow_pure_python_secret_ops=False)
            except ManifestSignError as exc:
                nc6_caught = "vetted Ed25519 provider unavailable" in str(exc)
        finally:
            if old_test_env is None:
                os.environ.pop(TEST_KEY_PURE_PYTHON_ENV, None)
            else:
                os.environ[TEST_KEY_PURE_PYTHON_ENV] = old_test_env
            if old_pure_env is None:
                os.environ.pop("VERICULL_PURE_PYTHON_ED25519", None)
            else:
                os.environ["VERICULL_PURE_PYTHON_ED25519"] = old_pure_env

        # NC-SM-5 (L-02): Altered signing.algorithm outside signed payload is rejected.
        bad_alg_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        bad_alg_doc["signing"]["algorithm"] = "HMAC-SHA256"
        bad_alg_path = tmp / "public/audit/bad-alg-manifest.json"
        bad_alg_path.write_bytes(render(bad_alg_doc))
        nc5_errs = verify_manifest(tmp, bad_alg_path, pin_path)
        nc5_caught = any("unexpected signing algorithm" in e for e in nc5_errs)

        # NC-SM-7: Strict JSON int vs bool rejection for field_exploit_execution and artifact bytes.
        bad_bool_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        bad_bool_doc["field_exploit_execution"] = False
        first_art = next(iter(bad_bool_doc["artifacts"]))
        bad_bool_doc["artifacts"][first_art]["bytes"] = True
        bad_bool_path = tmp / "public/audit/bad-bool-manifest.json"
        bad_bool_path.write_bytes(render(bad_bool_doc))
        nc7_errs = verify_manifest(tmp, bad_bool_path, pin_path)
        nc7_caught = (
            any("field_exploit_execution must be integer 0" in e for e in nc7_errs)
            and any("digest/size mismatch" in e for e in nc7_errs)
        )

        # NC-SM-8: signing.key_scope = "public_rebuild_fixture" is rejected even with valid signature.
        bad_scope_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        bad_scope_doc["signing"]["key_scope"] = "public_rebuild_fixture"
        bad_scope_path = tmp / "public/audit/bad-scope-manifest.json"
        bad_scope_path.write_bytes(render(bad_scope_doc))
        nc8_errs = verify_manifest(tmp, bad_scope_path, pin_path)
        nc8_caught = any("key_scope must be" in e for e in nc8_errs)

        # NC-SM-9: Failed post-sign verification inside write_manifest_atomic NEVER calls os.replace
        # and preserves distinct prior manifest bytes byte-for-byte — tested on BOTH the custom
        # replace hook AND the production confined `manifest_rel=MANIFEST_REL` path with real os.replace,
        # plus staged-byte mismatch detection and O_EXCL collision non-deletion.
        orig_man_saved = manifest_path.read_bytes()
        prior_sentinel = b'{"prior_manifest_sentinel_distinct_from_proposed":true}\n'
        proposed_bytes = render(signed_doc)
        manifest_path.write_bytes(prior_sentinel)
        victim.write_bytes(orig_victim + b"Z")
        replace_calls: list[tuple[str, str]] = []

        def _counting_replace(src: Any, dst: Any) -> None:
            replace_calls.append((str(src), str(dst)))
            os.replace(src, dst)

        nc9_hook_ok = False
        nc9_prod_ok = False
        nc9_staged_ok = False
        try:
            snap_before_hook = sorted(p.name for p in manifest_path.parent.iterdir())
            try:
                write_manifest_atomic(
                    tmp, manifest_path, pin_path, proposed_bytes,
                    _replace_fn=_counting_replace, manifest_rel=MANIFEST_REL,
                )
            except ManifestSignError as exc:
                nc9_hook_ok = (
                    prior_sentinel != proposed_bytes
                    and "post-sign verification failed" in str(exc)
                    and len(replace_calls) == 0
                    and manifest_path.read_bytes() == prior_sentinel
                    and sorted(p.name for p in manifest_path.parent.iterdir()) == snap_before_hook
                )
            # Production confined dir_fd/O_NOFOLLOW path with default os.replace (no hook override):
            snap_before_prod = sorted(p.name for p in manifest_path.parent.iterdir())
            try:
                write_manifest_atomic(tmp, manifest_path, pin_path, proposed_bytes, manifest_rel=MANIFEST_REL)
            except ManifestSignError as exc:
                nc9_prod_ok = (
                    "post-sign verification failed" in str(exc)
                    and manifest_path.read_bytes() == prior_sentinel
                    and sorted(p.name for p in manifest_path.parent.iterdir()) == snap_before_prod
                )
            # Restore victim so manifest would otherwise verify, then corrupt the staged descriptor bytes:
            victim.write_bytes(orig_victim)
            def _corrupt_staged(_cur_fd: int, _tname: str, tfd: int) -> None:
                os.lseek(tfd, 0, os.SEEK_SET)
                os.write(tfd, b"X")
            snap_before_staged = sorted(p.name for p in manifest_path.parent.iterdir())
            try:
                write_manifest_atomic(
                    tmp, manifest_path, pin_path, proposed_bytes,
                    manifest_rel=MANIFEST_REL, _after_write_hook=_corrupt_staged,
                )
            except ManifestSignError as exc:
                nc9_staged_ok = (
                    "staged file byte mismatch" in str(exc)
                    and manifest_path.read_bytes() == prior_sentinel
                    and sorted(p.name for p in manifest_path.parent.iterdir()) == snap_before_staged
                )
            # Pre-existing staging-directory collisions (BOTH an empty directory whose exact
            # (st_dev, st_ino) must survive an error path that would otherwise rmdir it, AND a
            # regular file) PLUS a pre-existing temp file inside the newly created staging dir
            # hitting O_EXCL MUST fail with FileExistsError without removing or modifying the
            # pre-existing entry!
            coll_dir_name = ".assurance-manifest-existing-dir.tmp"
            coll_dir = manifest_path.parent / coll_dir_name
            coll_dir.mkdir(mode=0o700)
            coll_dir_st_before = os.stat(coll_dir)
            nc9_stage_dir_empty_ok = False
            try:
                snap_before_dir_coll = sorted(p.name for p in manifest_path.parent.iterdir())
                try:
                    write_manifest_atomic(
                        tmp, manifest_path, pin_path, proposed_bytes,
                        manifest_rel=MANIFEST_REL, _stage_dir_name_fn=lambda: coll_dir_name,
                    )
                except FileExistsError:
                    coll_dir_st_after = os.stat(coll_dir)
                    nc9_stage_dir_empty_ok = (
                        coll_dir.is_dir()
                        and (coll_dir_st_after.st_dev, coll_dir_st_after.st_ino)
                        == (coll_dir_st_before.st_dev, coll_dir_st_before.st_ino)
                        and manifest_path.read_bytes() == prior_sentinel
                        and sorted(p.name for p in manifest_path.parent.iterdir()) == snap_before_dir_coll
                    )
            finally:
                if coll_dir.is_dir():
                    coll_dir.rmdir()

            coll_name = ".assurance-manifest-existing-collision.tmp"
            coll_path = manifest_path.parent / coll_name
            coll_bytes = b"pre-existing-file-must-survive\n"
            coll_path.write_bytes(coll_bytes)
            nc9_stage_dir_file_ok = False
            try:
                snap_before_coll = sorted(p.name for p in manifest_path.parent.iterdir())
                try:
                    write_manifest_atomic(
                        tmp, manifest_path, pin_path, proposed_bytes,
                        manifest_rel=MANIFEST_REL, _stage_dir_name_fn=lambda: coll_name,
                    )
                except FileExistsError:
                    nc9_stage_dir_file_ok = (
                        coll_path.is_file()
                        and coll_path.read_bytes() == coll_bytes
                        and manifest_path.read_bytes() == prior_sentinel
                        and sorted(p.name for p in manifest_path.parent.iterdir()) == snap_before_coll
                    )
            finally:
                coll_path.unlink(missing_ok=True)

            # Pre-existing staged temp file hitting O_EXCL inside newly created staging directory:
            excl_stage_name = ".assurance-manifest-oexcl-stage"
            excl_tmp_name = "preexisting-staged.tmp"
            excl_sentinel = b"pre-existing-oexcl-staged-file\n"
            excl_before_ino: tuple[int, int] | None = None

            def _seed_oexcl_collision(s_fd: int, tname: str) -> None:
                nonlocal excl_before_ino
                fd_s = os.open(tname, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=s_fd)
                try:
                    os.write(fd_s, excl_sentinel)
                    st_s = os.fstat(fd_s)
                    excl_before_ino = (st_s.st_dev, st_s.st_ino)
                finally:
                    os.close(fd_s)

            excl_stage_dir = manifest_path.parent / excl_stage_name
            excl_tmp_path = excl_stage_dir / excl_tmp_name
            nc9_oexcl_ok = False
            try:
                try:
                    write_manifest_atomic(
                        tmp, manifest_path, pin_path, proposed_bytes,
                        manifest_rel=MANIFEST_REL,
                        _stage_dir_name_fn=lambda: excl_stage_name,
                        _tmp_name_fn=lambda: excl_tmp_name,
                        _before_tmp_open_hook=_seed_oexcl_collision,
                    )
                except FileExistsError:
                    if excl_tmp_path.is_file() and excl_before_ino is not None:
                        st_after = os.stat(excl_tmp_path)
                        nc9_oexcl_ok = (
                            excl_tmp_path.read_bytes() == excl_sentinel
                            and (st_after.st_dev, st_after.st_ino) == excl_before_ino
                            and manifest_path.read_bytes() == prior_sentinel
                        )
            finally:
                excl_tmp_path.unlink(missing_ok=True)
                if excl_stage_dir.is_dir():
                    excl_stage_dir.rmdir()

            nc9_caught = (
                nc9_hook_ok
                and nc9_prod_ok
                and nc9_staged_ok
                and nc9_stage_dir_empty_ok
                and nc9_stage_dir_file_ok
                and nc9_oexcl_ok
            )
        finally:
            manifest_path.write_bytes(orig_man_saved)
            victim.write_bytes(orig_victim)

        # NC-SM-10: Single-read TOCTOU immunity via the real CLI main() reporting path —
        # overwriting manifest_path on disk right after main()'s initial confined read must still emit
        # the initially authenticated digest (never the swapped replacement's digest), while
        # a subsequent CLI verify on the swapped disk file fails closed.
        nc10_caught = False
        orig_man = manifest_path.read_bytes()
        swapped_raw = b'{"swapped_after_read":true}\n'
        orig_capped_10 = globals()["_read_capped_regular_file_under_root"]
        swapped_once = False

        def _swap_after_manifest_read(root_arg: Path, rel_arg: str, max_bytes: int, **kw: Any) -> tuple[bytes | None, str | None]:
            nonlocal swapped_once
            raw_r, err_r = orig_capped_10(root_arg, rel_arg, max_bytes, **kw)
            if not swapped_once and rel_arg == MANIFEST_REL:
                swapped_once = True
                manifest_path.write_bytes(swapped_raw)
            return raw_r, err_r

        try:
            globals()["_read_capped_regular_file_under_root"] = _swap_after_manifest_read
            buf10_a = io.StringIO()
            with redirect_stdout(buf10_a):
                rc10_a = main([
                    "--verify",
                    "--repo-root", str(tmp),
                    "--manifest", str(manifest_path),
                    "--pin", str(pin_path),
                ])
            out10_a = json.loads(buf10_a.getvalue().strip())
        finally:
            globals()["_read_capped_regular_file_under_root"] = orig_capped_10

        try:
            buf10_b = io.StringIO()
            with redirect_stdout(buf10_b):
                rc10_b = main([
                    "--verify",
                    "--repo-root", str(tmp),
                    "--manifest", str(manifest_path),
                    "--pin", str(pin_path),
                ])
            out10_b = json.loads(buf10_b.getvalue().strip())
            nc10_caught = (
                swapped_once
                and rc10_a == 0
                and out10_a.get("verify") == "ok"
                and out10_a.get("manifest_sha256") == sha256_bytes(orig_man)
                and out10_a.get("manifest_sha256") != sha256_bytes(swapped_raw)
                and out10_a.get("public_key_fingerprint_sha256") == sha256_bytes(pub_good)
                and rc10_b == 1
                and out10_b.get("verify") == "FAIL"
            )
        finally:
            manifest_path.write_bytes(orig_man)

        # NC-SM-11: Invalid manifest signature fails BEFORE opening or reading ANY bound artifact,
        # verified in a child interpreter with a process-wide Python `sys.addaudithook` observing
        # EVERY `"open"` event (built-in open(), io.open(), Path.open(), and os.open()). Positive
        # controls first prove the audit hook catches all three direct open routes plus all 37
        # bound artifacts during a valid verify_manifest() call before testing signature failure.
        nc11_caught = False
        bad_sig_doc = json.loads(orig_man.decode("utf-8"))
        orig_sig = bad_sig_doc["signing"]["ed25519_signature_hex"]
        bad_sig_doc["signing"]["ed25519_signature_hex"] = ("0" if orig_sig[0] != "0" else "1") + orig_sig[1:]
        bad_sig_bytes = render(bad_sig_doc)
        bad_sig_path = tmp / "bad-sig-manifest.json"
        bad_sig_path.write_bytes(bad_sig_bytes)
        nc11_script = (
            "import json, os, sys, types\n"
            "from pathlib import Path\n"
            "tool_p, tmp_s, man_s, bad_s, pin_s = sys.argv[1:6]\n"
            "mod = types.ModuleType('vc_sm_nc11')\n"
            "mod.__file__ = tool_p\n"
            "mod.__package__ = ''\n"
            "exec(compile(Path(tool_p).read_bytes().decode('utf-8'), tool_p, 'exec'), mod.__dict__)\n"
            "tmp = Path(tmp_s)\n"
            "expected_37 = (\n"
            "    'corpus/adversarial-redteam-512.v1.json',\n"
            "    'corpus/spub-cwe-owasp-juliet-cve.v1.json',\n"
            "    'data/standards/external-security-oracles.v1.json',\n"
            "    'docs/audit/ASSURANCE-DOSSIER.md',\n"
            "    'docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md',\n"
            "    'docs/audit/VVA-REPORT.md',\n"
            "    'docs/audit/integration-contract.json',\n"
            "    'public/audit/adversarial-benchmark-report.json',\n"
            "    'public/audit/assurance-matrix.json',\n"
            "    'public/audit/attestation-chain.json',\n"
            "    'public/audit/audit-defect-ledger.json',\n"
            "    'public/audit/binary-facts.json',\n"
            "    'public/audit/cloud-runs.json',\n"
            "    'public/audit/external-oracles-report.json',\n"
            "    'public/audit/formal-verification-report.json',\n"
            "    'public/audit/h00-audit-report.json',\n"
            "    'public/audit/merkle-dossier.json',\n"
            "    'public/audit/oracle-neg-controls.json',\n"
            "    'public/audit/phase5-calibration-report.json',\n"
            "    'public/audit/phase6-formal-vva-report.json',\n"
            "    'public/audit/phase7-spub-report.json',\n"
            "    'public/audit/phase8-minimax-report.json',\n"
            "    'public/audit/phase9-cleanroom-merkle-report.json',\n"
            "    'public/audit/phase10-diversity-sbom-report.json',\n"
            "    'public/audit/phase11-binary-formal-report.json',\n"
            "    'public/audit/phase12-fuzzing-report.json',\n"
            "    'public/audit/phase13-containment-report.json',\n"
            "    'public/audit/phase14-capability-report.json',\n"
            "    'public/audit/running-worker.json',\n"
            "    'public/audit/sbom-cyclonedx.json',\n"
            "    'public/audit/sbom-spdx.json',\n"
            "    'public/audit/vericull-zero-cap.wasm',\n"
            "    'public/data/forensic-dossiers.json',\n"
            "    'public/releases/manifest.json',\n"
            "    'public/releases/vericull-oss-sdk-v4.tar.gz',\n"
            "    'public/releases/vericull-refutation-kit-20261123-20674f12.tar.gz',\n"
            "    'public/releases/vericull-witness-kit-v4.tar.gz',\n"
            ")\n"
            "bound_resolved = {(tmp / rel).resolve(): rel for rel in expected_37}\n"
            "bound_inodes = {}\n"
            "for rel in expected_37:\n"
            "    st_b = os.stat(tmp / rel)\n"
            "    bound_inodes[(st_b.st_dev, st_b.st_ino)] = rel\n"
            "opened_bound = []\n"
            "dir_fd_hits = []\n"
            "orig_os_open = os.open\n"
            "def _wrapped_os_open(path_arg, flags, mode=0o777, *, dir_fd=None):\n"
            "    fd_r = orig_os_open(path_arg, flags, mode, dir_fd=dir_fd)\n"
            "    try:\n"
            "        st_r = os.fstat(fd_r)\n"
            "        rel_hit = bound_inodes.get((st_r.st_dev, st_r.st_ino))\n"
            "        if rel_hit is not None:\n"
            "            opened_bound.append(rel_hit)\n"
            "            if dir_fd is not None:\n"
            "                dir_fd_hits.append(rel_hit)\n"
            "    except OSError:\n"
            "        pass\n"
            "    return fd_r\n"
            "os.open = _wrapped_os_open\n"
            "def _audit(event, args):\n"
            "    if event == 'open' and args:\n"
            "        p = args[0]\n"
            "        if isinstance(p, (str, bytes, os.PathLike)):\n"
            "            try:\n"
            "                rp = Path(os.fsdecode(p)).resolve()\n"
            "            except Exception:\n"
            "                return\n"
            "            rel_hit = bound_resolved.get(rp)\n"
            "            if rel_hit is not None:\n"
            "                opened_bound.append(rel_hit)\n"
            "sys.addaudithook(_audit)\n"
            "sample_rel = sorted(expected_37)[0]\n"
            "sample = tmp / sample_rel\n"
            "# Change cwd to '/' so relative dir_fd probes cannot accidentally resolve against cwd.\n"
            "os.chdir('/')\n"
            "# Positive controls: built-in open(), Path.open(), os.open(abs), and os.open(rel, dir_fd=...).\n"
            "with open(sample, 'rb') as f: _ = f.read(1)\n"
            "hit_builtin = len(opened_bound)\n"
            "with sample.open('rb') as f: _ = f.read(1)\n"
            "hit_path = len(opened_bound) - hit_builtin\n"
            "fd_abs = os.open(str(sample), os.O_RDONLY)\n"
            "try: _ = os.read(fd_abs, 1)\n"
            "finally: os.close(fd_abs)\n"
            "hit_os_abs = len(opened_bound) - hit_builtin - hit_path\n"
            "parent_fd = os.open(str(sample.parent), os.O_RDONLY | os.O_DIRECTORY)\n"
            "try:\n"
            "    fd_rel = os.open(sample.name, os.O_RDONLY, dir_fd=parent_fd)\n"
            "    try: _ = os.read(fd_rel, 1)\n"
            "    finally: os.close(fd_rel)\n"
            "finally:\n"
            "    os.close(parent_fd)\n"
            "hit_dir_fd = len(dir_fd_hits)\n"
            "opened_bound.clear()\n"
            "dir_fd_hits.clear()\n"
            "# Positive control 2: valid verify_manifest opens every bound artifact via confined dir_fd.\n"
            "pos_verified = {}\n"
            "errs_pos = mod.verify_manifest(tmp, Path(man_s), Path(pin_s), out_verified_bytes=pos_verified, manifest_bytes=Path(man_s).read_bytes())\n"
            "pos_opened = sorted(set(opened_bound))\n"
            "pos_dir_fd_opened = sorted(set(dir_fd_hits))\n"
            "opened_bound.clear()\n"
            "dir_fd_hits.clear()\n"
            "# Negative control: tampered signature must open ZERO bound artifacts and preserve out_verified_bytes.\n"
            "sentinel = {'__sentinel__': b'untouched'}\n"
            "errs_bad = mod.verify_manifest(tmp, Path(man_s), Path(pin_s), out_verified_bytes=sentinel, manifest_bytes=Path(bad_s).read_bytes())\n"
            "neg_opened = list(opened_bound)\n"
            "# Open-error diagnostic control on public verify_manifest: open_error:<errno> is reported directly.\n"
            "errs_eperm = mod.verify_manifest(\n"
            "    tmp, Path(man_s), Path(pin_s), manifest_bytes=Path(man_s).read_bytes(),\n"
            "    _read_artifact_fn=lambda p, sz: (None, 'open_error:13') if p.resolve() == sample.resolve() else mod._read_bounded_regular_file(p, sz),\n"
            ")\n"
            "print(json.dumps({\n"
            "    'direct_routes_ok': (hit_builtin >= 1 and hit_path >= 1 and hit_os_abs >= 1 and hit_dir_fd >= 1),\n"
            "    'errs_pos': errs_pos,\n"
            "    'pos_opened_all': (len(expected_37) == 37 and pos_opened == sorted(expected_37) and sorted(mod.BOUND_ARTIFACTS) == sorted(expected_37)),\n"
            "    'pos_dir_fd_all': pos_dir_fd_opened == sorted(expected_37),\n"
            "    'pos_verified_all': set(pos_verified.keys()) == set(expected_37),\n"
            "    'errs_bad': errs_bad,\n"
            "    'neg_opened': neg_opened,\n"
            "    'sentinel_ok': sentinel == {'__sentinel__': b'untouched'},\n"
            "    'eperm_ok': any(('open_error:13' in e and sample_rel in e and 'digest/size mismatch' not in e) for e in errs_eperm),\n"
            "}))\n"
        )
        try:
            p11 = subprocess.run(
                [sys.executable, "-I", "-B", "-c", nc11_script, str(Path(__file__).resolve()), str(tmp), str(manifest_path), str(bad_sig_path), str(pin_path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if p11.returncode == 0:
                res11 = json.loads(p11.stdout)
                nc11_caught = (
                    res11.get("direct_routes_ok") is True
                    and res11.get("errs_pos") == []
                    and res11.get("pos_opened_all") is True
                    and res11.get("pos_dir_fd_all") is True
                    and res11.get("pos_verified_all") is True
                    and any("Ed25519 signature verification failed" in str(e) for e in (res11.get("errs_bad") or []))
                    and res11.get("neg_opened") == []
                    and res11.get("sentinel_ok") is True
                    and res11.get("eperm_ok") is True
                )
        except subprocess.TimeoutExpired:
            nc11_caught = False
        finally:
            bad_sig_path.unlink(missing_ok=True)

        # NC-SM-12: Bounded/capped regular-file reads reject an oversized artifact, an oversized
        # manifest (exercised on the SAME manifest path before/after enlarging), and non-regular
        # FIFOs via nonblocking open + fstat with ZERO os.read calls on every rejected descriptor,
        # after positive-read controls prove both descriptor trackers genuinely observe reads.
        # Track by (st_dev, st_ino) so dir_fd-relative confined opens are observed faithfully.
        nc12_caught = False
        victim_st0 = os.stat(victim)
        manifest_st0 = os.stat(manifest_path)
        victim_inode = (victim_st0.st_dev, victim_st0.st_ino)
        manifest_inode = (manifest_st0.st_dev, manifest_st0.st_ino)

        victim_fds: set[int] = set()
        man_fds: set[int] = set()
        victim_read_calls: list[int] = []
        man_read_calls: list[int] = []
        orig_os_open_12 = os.open
        orig_os_read_12 = os.read
        orig_os_close_12 = os.close

        def _tracking_open_12(path_arg: Any, *a: Any, **kw: Any) -> int:
            fd_ret = orig_os_open_12(path_arg, *a, **kw)
            try:
                st_r = os.fstat(fd_ret)
                ino_r = (st_r.st_dev, st_r.st_ino)
                if ino_r == victim_inode:
                    victim_fds.add(fd_ret)
                elif ino_r == manifest_inode:
                    man_fds.add(fd_ret)
            except Exception:
                pass
            return fd_ret

        def _tracking_read_12(fd: int, n: int) -> bytes:
            if fd in victim_fds:
                victim_read_calls.append(n)
            if fd in man_fds:
                man_read_calls.append(n)
            return orig_os_read_12(fd, n)

        def _tracking_close_12(fd: int) -> None:
            victim_fds.discard(fd)
            man_fds.discard(fd)
            orig_os_close_12(fd)

        fifo_status = "missing_mkfifo_on_posix" if os.name == "posix" else "skipped_non_posix"
        fifo_ok = os.name != "posix"
        try:
            os.open = _tracking_open_12  # type: ignore[assignment]
            os.read = _tracking_read_12  # type: ignore[assignment]
            os.close = _tracking_close_12  # type: ignore[assignment]

            # Positive control (artifact): exact expected size MUST read from the victim descriptor.
            raw_pos, err_pos = _read_bounded_regular_file(victim, len(orig_victim))
            pos_ok = raw_pos == orig_victim and err_pos is None and len(victim_read_calls) > 0

            # Oversized artifact negative control: SAME victim descriptor MUST receive ZERO os.read calls.
            victim_read_calls.clear()
            victim.write_bytes(orig_victim + (b"A" * 65536))
            raw_ov, err_ov = _read_bounded_regular_file(victim, len(orig_victim))
            ov_direct_zero = raw_ov is None and err_ov == "size_mismatch" and victim_read_calls == []
            errs_ov = verify_manifest(tmp, manifest_path, pin_path)
            ov_verify_zero = (
                victim_read_calls == []
                and any("bound artifact digest/size mismatch on disk: public/audit/h00-audit-report.json" in e for e in errs_ov)
            )

            # Positive control (manifest): normal-sized manifest_path MUST read from its descriptor.
            man_read_calls.clear()
            raw_mpos, err_mpos = _read_capped_regular_file(manifest_path, MAX_MANIFEST_BYTES)
            man_pos_ok = raw_mpos == orig_man and err_mpos is None and len(man_read_calls) > 0

            # Oversized manifest negative control: enlarge the SAME manifest_path in place, reset its
            # tracker, and require ZERO os.read calls on that exact descriptor.
            man_read_calls.clear()
            manifest_path.write_bytes(orig_man + (b" " * (MAX_MANIFEST_BYTES + 16)))
            raw_bm, err_bm = _read_capped_regular_file(manifest_path, MAX_MANIFEST_BYTES)
            bm_errs, _ = verify_manifest_envelope(manifest_path, pin_path)
            cap_ok = (
                man_pos_ok
                and raw_bm is None
                and err_bm == "too_large"
                and man_read_calls == []
                and any("exceeds" in e for e in bm_errs)
            )
        finally:
            os.open = orig_os_open_12  # type: ignore[assignment]
            os.read = orig_os_read_12  # type: ignore[assignment]
            os.close = orig_os_close_12  # type: ignore[assignment]
            victim.write_bytes(orig_victim)
            manifest_path.write_bytes(orig_man)

        # Nonblocking FIFO check on POSIX inside a timeout-bounded child process:
        # first runs a positive FIFO read control using the SAME tracker (O_RDWR|O_NONBLOCK writer
        # + tracked O_RDONLY|O_NONBLOCK read -> asserts pos_opens >= 1 and pos_reads == 1), then
        # resets counters and requires all 3 verifier paths to register 3 FIFO opens with 0 reads.
        if hasattr(os, "mkfifo"):
            fifo_path = tmp / "public/audit/nc12.fifo"
            os.mkfifo(fifo_path)
            probe_code = (
                "import json, os, sys, types\n"
                "from pathlib import Path\n"
                "sm_p = sys.argv[1]\n"
                "sm = types.ModuleType('sm_fifo')\n"
                "sm.__file__ = sm_p\n"
                "sm.__package__ = ''\n"
                "exec(compile(Path(sm_p).read_bytes().decode('utf-8'), sm_p, 'exec'), sm.__dict__)\n"
                "fp = Path(sys.argv[2])\n"
                "fp_res = fp.resolve()\n"
                "fifo_fds = set()\n"
                "fifo_opens = 0\n"
                "fifo_reads = []\n"
                "orig_open, orig_read, orig_close = os.open, os.read, os.close\n"
                "def t_open(p, *a, **kw):\n"
                "    global fifo_opens\n"
                "    fd = orig_open(p, *a, **kw)\n"
                "    if Path(os.fsdecode(p)).resolve() == fp_res:\n"
                "        fifo_fds.add(fd)\n"
                "        fifo_opens += 1\n"
                "    return fd\n"
                "def t_read(fd, n):\n"
                "    if fd in fifo_fds:\n"
                "        fifo_reads.append(n)\n"
                "    return orig_read(fd, n)\n"
                "def t_close(fd):\n"
                "    fifo_fds.discard(fd)\n"
                "    orig_close(fd)\n"
                "os.open, os.read, os.close = t_open, t_read, t_close\n"
                "try:\n"
                "    # Positive control on the SAME FIFO tracker in this process:\n"
                "    wfd = orig_open(str(fp), os.O_RDWR | os.O_NONBLOCK)\n"
                "    rfd = os.open(str(fp), os.O_RDONLY | os.O_NONBLOCK)\n"
                "    try:\n"
                "        os.write(wfd, b'x')\n"
                "        pos_byte = os.read(rfd, 1)\n"
                "    finally:\n"
                "        os.close(rfd)\n"
                "        orig_close(wfd)\n"
                "    pos_opens = fifo_opens\n"
                "    pos_reads = len(fifo_reads)\n"
                "    fifo_opens = 0\n"
                "    fifo_reads.clear()\n"
                "    r1, e1 = sm._read_bounded_regular_file(fp, 0)\n"
                "    r2, e2 = sm._read_capped_regular_file(fp, sm.MAX_MANIFEST_BYTES)\n"
                "    pin_err = ''\n"
                "    try:\n"
                "        sm.load_pin(fp)\n"
                "    except sm.ManifestSignError as exc:\n"
                "        pin_err = str(exc)\n"
                "finally:\n"
                "    os.open, os.read, os.close = orig_open, orig_read, orig_close\n"
                "print(json.dumps({'pos_byte': pos_byte == b'x', 'pos_opens': pos_opens, 'pos_reads': pos_reads, "
                "'r1': r1 is None, 'e1': e1, 'r2': r2 is None, 'e2': e2, 'pin_err': pin_err, "
                "'fifo_opens': fifo_opens, 'fifo_reads': len(fifo_reads)}))\n"
            )
            try:
                proc_fifo = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", probe_code, str(Path(__file__).resolve()), str(fifo_path)],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if proc_fifo.returncode == 0:
                    fdoc = json.loads(proc_fifo.stdout.strip())
                    fifo_ok = (
                        fdoc.get("pos_byte") is True
                        and fdoc.get("pos_opens") == 1
                        and fdoc.get("pos_reads") == 1
                        and fdoc.get("r1") is True
                        and fdoc.get("e1") == "not_regular"
                        and fdoc.get("r2") is True
                        and fdoc.get("e2") == "not_regular"
                        and "not a regular file" in str(fdoc.get("pin_err", ""))
                        and fdoc.get("fifo_opens") == 3
                        and fdoc.get("fifo_reads") == 0
                    )
                    fifo_status = "passed" if fifo_ok else "failed"
                else:
                    fifo_ok = False
                    fifo_status = "failed"
            except subprocess.TimeoutExpired:
                fifo_ok = False
                fifo_status = "timeout"

        nc12_caught = pos_ok and ov_direct_zero and ov_verify_zero and cap_ok and fifo_ok

        controls = [
            {"id": "NC-SM-1-bound-file-tamper", "caught": nc1_caught},
            {"id": "NC-SM-2-manifest-hash-reseal-without-key", "caught": nc2_caught},
            {"id": "NC-SM-3-unpinned-rogue-signer-key", "caught": nc3_caught},
            {"id": "NC-SM-4-refuse-test-env-in-prod-sign", "caught": nc4_caught},
            {"id": "NC-SM-5-signing-algorithm-tamper", "caught": nc5_caught},
            {"id": "NC-SM-6-refuse-missing-vetted-provider", "caught": nc6_caught},
            {"id": "NC-SM-7-strict-int-vs-bool-schema", "caught": nc7_caught},
            {"id": "NC-SM-8-key-scope-public-rebuild-rejected", "caught": nc8_caught},
            {"id": "NC-SM-9-atomic-sign-preserves-prior-manifest", "caught": nc9_caught},
            {"id": "NC-SM-10-single-read-no-reopen-toctou", "caught": nc10_caught},
            {"id": "NC-SM-11-invalid-sig-zero-artifact-reads", "caught": nc11_caught},
            {"id": "NC-SM-12-oversized-artifact-rejected-before-read", "caught": nc12_caught, "fifo_check": fifo_status},
        ]
        if not all(c["caught"] for c in controls):
            raise ManifestSignError(f"self-test negative control failed: {controls}")
        return {"self_test": "ok", "controls_caught": len(controls), "controls_total": len(controls), "controls": controls}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Sign or verify public/audit/assurance-manifest.json")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sign", action="store_true", help="Sign assurance-manifest.json with pinned publisher key")
    mode.add_argument("--verify", action="store_true", help="Verify assurance-manifest.json offline (stdlib-only)")
    mode.add_argument("--self-test", action="store_true", help="Run isolated tamper, schema, and atomic-sign negative controls")
    ap.add_argument("--repo-root", type=Path, default=ROOT)
    ap.add_argument("--key-file", type=Path, default=None, help="Explicit path to publisher Ed25519 signing key JSON (required with --sign)")
    ap.add_argument("--pin", type=Path, default=None)
    ap.add_argument("--manifest", type=Path, default=None)
    args = ap.parse_args(argv)

    if args.self_test:
        res = run_self_test()
        print(json.dumps(res, sort_keys=True))
        return 0

    raw_root = args.repo_root
    root = raw_root.resolve()
    # Always anchor default --pin to the trusted verifier installation (ROOT), never the candidate --repo-root.
    pin_path = (args.pin if args.pin is not None else ROOT / PIN_REL).resolve()
    # Classify explicit --manifest lexically BEFORE resolving symlinks so both default and explicit
    # spellings of a candidate-relative manifest use confined `root_fd + O_NOFOLLOW` I/O.
    if args.manifest is None:
        manifest_path = root / MANIFEST_REL
        manifest_rel: str | None = MANIFEST_REL
    else:
        manifest_path, manifest_rel = _classify_candidate_rel(args.manifest, raw_root, root)

    cand_root_fd = open_candidate_root_fd(root)
    try:
        if args.sign:
            if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
                raise ManifestSignError(
                    "FAIL-CLOSED: signing public/audit/assurance-manifest.json mutates a signed v4.0.x release artifact; "
                    "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
                )
            if args.key_file is None:
                raise ManifestSignError("FAIL-CLOSED: --sign requires an explicit --key-file PATH (no default key location)")
            _validate_manifest_destination(
                root, manifest_path, manifest_rel, pin_path, key_file=args.key_file, root_fd=cand_root_fd
            )
            seed32 = load_seed_from_key_file(args.key_file)
            doc = sign_manifest(root, pin_path, seed32, allow_pure_python_secret_ops=False, root_fd=cand_root_fd)
            data = render(doc)
            write_manifest_atomic(
                root,
                manifest_path,
                pin_path,
                data,
                root_fd=cand_root_fd,
                manifest_rel=manifest_rel,
                key_file=args.key_file,
            )
            print(
                json.dumps(
                    {
                        "signed": manifest_rel if manifest_rel is not None else str(manifest_path),
                        "signature_tier": doc["signing"]["signature_tier"],
                        "key_scope": doc["signing"]["key_scope"],
                        "public_key_fingerprint_sha256": doc["signing"]["public_key_fingerprint_sha256"],
                        "artifacts_bound": len(doc["artifacts"]),
                        "manifest_sha256": sha256_bytes(data),
                    },
                    sort_keys=True,
                )
            )
            return 0

        if manifest_rel is not None:
            manifest_raw, man_read_err = _read_capped_regular_file_under_root(
                root, manifest_rel, MAX_MANIFEST_BYTES, root_fd=cand_root_fd
            )
        else:
            manifest_raw, man_read_err = _read_capped_regular_file(manifest_path, MAX_MANIFEST_BYTES)
        if man_read_err is not None or manifest_raw is None:
            label = manifest_rel if manifest_rel is not None else manifest_path.name
            if man_read_err == "missing":
                err_msg = f"manifest missing: {label}"
            elif man_read_err == "symlink_escape":
                err_msg = f"manifest traverses symlink outside candidate root: {label}"
            elif man_read_err == "not_regular":
                err_msg = f"manifest is not a regular file: {label}"
            elif man_read_err == "too_large":
                err_msg = f"manifest exceeds {MAX_MANIFEST_BYTES} byte limit: {label}"
            else:
                err_msg = f"manifest read failed ({man_read_err}): {label}"
            print(json.dumps({"verify": "FAIL", "errors": [err_msg]}, sort_keys=True))
            return 1
        verified_doc: dict[str, Any] = {}
        errs = verify_manifest(
            root,
            manifest_path,
            pin_path,
            manifest_bytes=manifest_raw,
            out_verified_doc=verified_doc,
            root_fd=cand_root_fd,
        )
        if errs:
            print(json.dumps({"verify": "FAIL", "errors": errs}, sort_keys=True))
            return 1
        print(
            json.dumps(
                {
                    "verify": "ok",
                    "signature_tier": verified_doc["signing"]["signature_tier"],
                    "key_scope": verified_doc["signing"]["key_scope"],
                    "public_key_fingerprint_sha256": verified_doc["signing"]["public_key_fingerprint_sha256"],
                    "artifacts_bound": len(verified_doc["artifacts"]),
                    "manifest_sha256": sha256_bytes(manifest_raw),
                },
                sort_keys=True,
            )
        )
        return 0
    finally:
        os.close(cand_root_fd)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        sys.exit(2)
