# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull.cve_pack — CNA / Vendor Security Disclosure Bundle Packager & Independent Verifier

Hardened against Astra 6.2 Phase 18 R1–R4 (M8, M10, M11, R2-H4, R2-M9, R2-M12, R2-M13, R4-M7, R4-L4):
  - R2-M12: Single-read snapshot isolation on caller `receipt`, `witness`, and `semantic_doc`.
  - R2-M13: Refuses non-empty existing `out_dir`; atomic staging; verifier refuses extra/stale files.
  - R4-M7: Pre-authentication input budgets (`MAX_MANIFEST_BYTES`, `MAX_SUMS_BYTES`, `MAX_PACK_FILES`,
    `MAX_MEMBER_BYTES`), EARLY trust-anchor check BEFORE reading/hashing any member file, and
    chunked streaming member hashing (64 KiB chunks) via non-blocking regular-file-only descriptors.
  - R4-L4: Both installed (`vericull verify-pack`) and standalone (`verify_bundle.py`) verifiers
    enforce identical symlink/special-file rejection on `bundle-manifest.json`, `SHA256SUMS.txt`,
    and every member file, plus full RFC 8032 / NC-OR-01 small-order point rejection.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from . import core as K
from . import core_v5_adjudicate as V5A
from . import core_v5_receipt as V5R
from . import exec_witness as EW
from . import semantic as SEM

PACK_MANIFEST_SCHEMA = "vericull.cve-disclosure-pack.v1"
PACK_MANIFEST_DOMAIN = "VERICULL-CVE-PACK-V1\n"
MAX_MANIFEST_BYTES = 256 * 1024  # 256 KiB pre-auth manifest cap (R4-M7)
MAX_SUMS_BYTES = 256 * 1024  # 256 KiB pre-auth SHA256SUMS cap (R4-M7)
MAX_PACK_FILES = 32  # Max member entries per disclosure pack (R4-M7)
MAX_MEMBER_BYTES = 16 * 1024 * 1024  # 16 MiB streaming cap per member file (R4-M7)
_ADVISORY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")
_MANIFEST_CORE_KEYS: tuple[str, ...] = (
    "schema",
    "advisory_id",
    "title",
    "reporter",
    "receipt_signer_pubkey_hex",
    "verdict_code",
    "witness_bound",
    "semantic_bound",
    "target_sha256",
    "witness_digest_sha256",
    "files_sha256",
    "sha256sums_sha256",
    "provenance",
)


class CvePackError(ValueError):
    """Fail-closed CVE disclosure bundle refusal."""


def _sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _read_regular_nosymlink_bounded(path: Path, max_bytes: int, label: str) -> tuple[bytes | None, str]:
    """Open regular non-symlink file with O_NONBLOCK and read at most `max_bytes` (R4-M7/R4-L4)."""
    if path.is_symlink():
        return None, f"FAIL symlinked file refused: {label}"
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        return None, f"FAIL cannot open {label}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"FAIL non-regular special file refused: {label}"
        if st.st_size > max_bytes:
            return None, f"FAIL {label} exceeds byte budget ({max_bytes} bytes)"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, f"FAIL {label} exceeded byte budget ({max_bytes} bytes)"
            chunks.append(chunk)
        return b"".join(chunks), ""
    finally:
        os.close(fd)


def _stream_sha256_nosymlink_bounded(path: Path, max_bytes: int, label: str) -> tuple[str | None, str]:
    """Stream-hash a regular non-symlink member file in 64 KiB chunks under `max_bytes` cap (R4-M7)."""
    if path.is_symlink():
        return None, f"FAIL symlinked file refused: {label}"
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        return None, f"FAIL missing or unreadable file: {label} ({exc})"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"FAIL non-regular special file refused: {label}"
        if st.st_size > max_bytes:
            return None, f"FAIL member {label} exceeds byte budget ({max_bytes} bytes)"
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, f"FAIL member {label} exceeded byte budget ({max_bytes} bytes)"
            h.update(chunk)
        return h.hexdigest(), ""
    finally:
        os.close(fd)


def _render_advisory_md(
    advisory_id: str,
    title: str,
    receipt: dict[str, Any],
    witness: dict[str, Any] | None,
    semantic_doc: dict[str, Any] | None,
    reporter: str,
    pack_signed: bool,
) -> str:
    vr = receipt["verdict_report"]
    lines = [
        f"# Security Advisory Disclosure — {advisory_id}",
        "",
        f"- **Title:** {title}",
        f"- **Reporter / Auditor Principal:** {reporter}",
        f"- **Verification Engine:** Vericull ABI {receipt['abi_version']} (`vericull.receipt.v5`)",
        f"- **Verdict:** `{vr.get('verdict_code')}` (stage `S{vr.get('highest_stage')}`, router action `{vr.get('router_action')}`)",
        f"- **Signed Execution Witness Bound:** `{bool(receipt['has_signed_exec_witness'])}` (`{receipt['witness_digest_sha256']}`)",
        f"- **Claimed Receipt Signer Public Key (untrusted until pinned out-of-band):** `{receipt['signer_pubkey_hex']}`",
        "- **Model / Catalog / Native C11 Digests:**",
        f"  - `model_sha256`: `{receipt['model_sha256']}`",
        f"  - `catalog_sha256`: `{receipt['catalog_sha256']}`",
        f"  - `native_v5_source_sha256`: `{receipt['native_v5_source_sha256']}`",
        "",
        "## 1. Deterministic Adjudication Evidence",
        "",
        f"- Claims passed: `{vr.get('claims_passed')}/{vr.get('claims_total')}`",
        f"- Exact Wilson 95% quorum met: `{bool(vr.get('repro_quorum_met'))}`",
        f"- Provenance Seal (`VCVD`): `{vr.get('provenance_seal_hash')}`",
        f"- Input digest (`input_sha256`): `{receipt['input_sha256']}`",
        "",
    ]
    if witness is not None:
        first_fault = next((t for t in witness["run_transcripts"] if t["reproduced_fault"]), None)
        lines += [
            "## 2. Zero-Egress Confined Dynamic Execution Witness (`vericull.exec-witness.v1`)",
            "",
            f"- Mode / Source-Bound: `{witness['witness_mode']}` (`source_bound={witness['source_bound']}`)",
            f"- Sandbox backend: `{witness['sandbox_backend']}` (`sandbox_zero_egress=true`, `sandbox_fs_confined=true`)",
            f"- Compiler: `{witness['compiler_version']}`",
            f"- Vulnerable reproductions: `{witness['fault_passes']}/{witness['runs_executed']}` (S3=`{witness['s3_passes']}`, S4=`{witness['s4_passes']}`, Wilson 95% quorum=`{witness['wilson_quorum_met']}`)",
            f"- Primary fault classification: `{first_fault['sanitizer_kind'] if first_fault else 'NONE'}` / `{first_fault['fault_class'] if first_fault else 'clean'}`",
            f"- Patch verification: `{witness['patch_verified']}` (`{witness['patch_faults']}/{witness['patch_runs_executed']}` faults on patched build)",
            f"- Target source SHA-256: `{witness['target_sha256']}`",
            f"- Claimed witness signer pubkey (verify out-of-band): `{witness['signer_pubkey_hex']}`",
            "",
        ]
    if semantic_doc is not None:
        lines += [
            "## 3. Track 2 Semantic AST/CFG Evidence (`vericull.semantic-evidence.v1`)",
            "",
            f"- Language / Engine: `{semantic_doc['resolved_language']}` / `{semantic_doc['engine']}`",
            f"- Target source SHA-256 (bound): `{semantic_doc['source_sha256']}`",
            f"- Semantic evidence SHA-256: `{semantic_doc['semantic_evidence_sha256']}`",
            f"- Active claims satisfied: `{semantic_doc['claims_passed']}/{semantic_doc['claims_total']}`",
            "",
        ]

    anchor_flag = (
        "--pubkey <OUT_OF_BAND_PINNED_PACK_PUBKEY_HEX>"
        if pack_signed
        else "--pack-sha256 <OUT_OF_BAND_PINNED_PACK_SHA256>"
    )
    lines += [
        "## 4. Offline Independent Verification (Trusted Verifier & Out-of-Band Trust Anchor Required)",
        "",
        "> **Trust-path rule (M10):** Never execute an unauthenticated script from inside an untrusted disclosure pack, and never copy a trust-anchor key or digest solely from this advisory. Obtain the expected signer public key or `pack_sha256` from an independent out-of-band channel.",
        "",
        "### Option A (Recommended) — Verify with your independently installed `vericull` CLI",
        "```bash",
        f"vericull verify-pack <PACK_DIR> {anchor_flag}",
        "vericull verify-v5 <PACK_DIR>/receipt.v5.json --key <OUT_OF_BAND_PINNED_RECEIPT_PUBKEY_HEX>",
        "```",
        "",
        "### Option B — Bootstrap the bundled standalone verifier ONLY after authenticating its bytes first",
        "```bash",
        "# Step 1: Authenticate verify_bundle.py against an independently published release digest BEFORE running it:",
        "echo \"<INDEPENDENT_RELEASE_VERIFY_BUNDLE_SHA256>  verify_bundle.py\" | shasum -a 256 -c -",
        "# Step 2: Run the authenticated standalone verifier with your out-of-band trust anchor:",
        f"python3 -I verify_bundle.py {anchor_flag}",
        "```",
        "",
        "## 5. Provenance & Human Auditor Boundary (H-00)",
        "",
        "- Automated deterministic adjudication and sandboxed reproduction evidence only (`human_auditor_decision: null`, `is_human_approval: false`, `NOT_ACCREDITED_DRY_LAB_ONLY`).",
        "- Final disclosure submission and legal/CNA sign-off remain solely with the human auditor.",
        "",
    ]
    return "\n".join(lines)


_VERIFY_BUNDLE_SCRIPT = '''#!/usr/bin/env python3
"""Standalone offline verifier for a Vericull CVE disclosure pack (M10 / NC-OR-01 / R4-M7 / R4-L4 hardened).

SECURITY NOTICE: Authenticate this script's SHA-256 against an independent Vericull release
digest BEFORE executing it, or prefer your independently installed `vericull verify-pack <dir>`.
Enforces pre-authentication byte/file-count budgets, verifies the external trust anchor BEFORE
reading member files, rejects symlinks/special files uniformly across metadata & members, and
rejects small-order Ed25519 points (`8*A == O` or `8*R == O`, matching NC-OR-01).
"""
import argparse, hashlib, json, math, os, re, stat, sys
from pathlib import Path

PACK_DOMAIN = "VERICULL-CVE-PACK-V1\\n"
MAX_MANIFEST_BYTES = 256 * 1024
MAX_SUMS_BYTES = 256 * 1024
MAX_PACK_FILES = 32
MAX_MEMBER_BYTES = 16 * 1024 * 1024
HEX64 = re.compile(r"^[0-9a-f]{64}$")
HEX128 = re.compile(r"^[0-9a-f]{128}$")
MANIFEST_CORE_KEYS = (
    "schema", "advisory_id", "title", "reporter", "receipt_signer_pubkey_hex",
    "verdict_code", "witness_bound", "semantic_bound", "target_sha256",
    "witness_digest_sha256", "files_sha256", "sha256sums_sha256", "provenance",
)
MANIFEST_OPT_KEYS = ("pack_sha256", "pack_signer_pubkey_hex", "ed25519_signature_hex")

def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

def _read_reg_bounded(path, max_bytes, label):
    if path.is_symlink():
        return None, f"FAIL symlinked file refused: {label}"
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        return None, f"FAIL cannot open {label}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"FAIL non-regular special file refused: {label}"
        if st.st_size > max_bytes:
            return None, f"FAIL {label} exceeds byte budget ({max_bytes} bytes)"
        chunks = []
        total = 0
        while True:
            ch = os.read(fd, min(65536, max_bytes - total + 1))
            if not ch: break
            total += len(ch)
            if total > max_bytes:
                return None, f"FAIL {label} exceeded byte budget ({max_bytes} bytes)"
            chunks.append(ch)
        return b"".join(chunks), ""
    finally:
        os.close(fd)

def _stream_hash_bounded(path, max_bytes, label):
    if path.is_symlink():
        return None, f"FAIL symlinked file refused: {label}"
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        return None, f"FAIL missing or unreadable file: {label} ({exc})"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"FAIL non-regular special file refused: {label}"
        if st.st_size > max_bytes:
            return None, f"FAIL member {label} exceeds byte budget ({max_bytes} bytes)"
        h = hashlib.sha256()
        total = 0
        while True:
            ch = os.read(fd, min(65536, max_bytes - total + 1))
            if not ch: break
            total += len(ch)
            if total > max_bytes:
                return None, f"FAIL member {label} exceeded byte budget ({max_bytes} bytes)"
            h.update(ch)
        return h.hexdigest(), ""
    finally:
        os.close(fd)

# Pure-stdlib RFC 8032 Ed25519 verifier with FIPS 186-5 / NC-OR-01 small-order point rejection
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_NEUTRAL = (0, 1, 1, 0)
def _ed_add(P, Q):
    X1, Y1, Z1, T1 = P; X2, Y2, Z2, T2 = Q
    A = ((Y1 - X1) * (Y2 - X2)) % _P; B = ((Y1 + X1) * (Y2 + X2)) % _P
    C = (2 * T1 * T2 * _D) % _P; D = (2 * Z1 * Z2) % _P
    E = (B - A) % _P; F = (D - C) % _P; G = (D + C) % _P; H = (B + A) % _P
    return ((E * F) % _P, (G * H) % _P, (F * G) % _P, (E * H) % _P)
def _ed_mul(P, e):
    R = _NEUTRAL; Q = P
    while e > 0:
        if e & 1: R = _ed_add(R, Q)
        Q = _ed_add(Q, Q); e >>= 1
    return R
def _ed_eq(P, Q):
    return ((P[0] * Q[2] - Q[0] * P[2]) % _P == 0) and ((P[1] * Q[2] - Q[1] * P[2]) % _P == 0)
def _ed_decode(b):
    if len(b) != 32: return None
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    if y >= _P: return None
    x_sign = b[31] >> 7
    u = (y * y - 1) % _P; v = (_D * y * y + 1) % _P
    v3 = pow(v, 3, _P); v7 = (v3 * v3 * v) % _P
    x = pow(u * v7, (_P - 5) // 8, _P) * u * v3 % _P
    if (v * x * x) % _P != u:
        x = (x * _I) % _P
        if (v * x * x) % _P != u: return None
    if x == 0 and x_sign: return None
    if (x & 1) != x_sign: x = _P - x
    return (x, y, 1, (x * y) % _P)
def _ed_B():
    y = (4 * pow(5, _P - 2, _P)) % _P
    return _ed_decode(bytes(y.to_bytes(32, "little")))
def ed25519_verify(pub_b, msg, sig_b):
    if len(pub_b) != 32 or len(sig_b) != 64: return False
    A = _ed_decode(pub_b); R = _ed_decode(sig_b[:32])
    if A is None or R is None: return False
    if _ed_eq(_ed_mul(A, 8), _NEUTRAL) or _ed_eq(_ed_mul(R, 8), _NEUTRAL): return False
    S = int.from_bytes(sig_b[32:], "little")
    if S >= _L: return False
    k = int.from_bytes(hashlib.sha512(sig_b[:32] + pub_b + msg).digest(), "little") % _L
    return _ed_eq(_ed_mul(_ed_B(), 8 * S), _ed_mul(_ed_add(R, _ed_mul(A, k)), 8))

def main():
    ap = argparse.ArgumentParser(description="Verify Vericull CVE disclosure pack")
    ap.add_argument("--pack-sha256", default=None, help="External out-of-band 64-hex pack_sha256 pin")
    ap.add_argument("--pubkey", default=None, help="External out-of-band 64-hex Ed25519 signer public key")
    ap.add_argument("--allow-unanchored-checksums", action="store_true", help="Check internal checksums only (NOT authenticity)")
    args = ap.parse_args()

    # Early check: refuse unanchored run before reading any untrusted pack files (R4-M7)
    if args.pack_sha256 is None and args.pubkey is None and not args.allow_unanchored_checksums:
        print("FAIL NO_TRUST_ANCHOR_SUPPLIED: pass --pack-sha256 <64-hex> or --pubkey <64-hex> (or --allow-unanchored-checksums for self-consistency only)", file=sys.stderr)
        return 2

    root = Path(__file__).resolve().parent
    manifest_raw, m_err = _read_reg_bounded(root / "bundle-manifest.json", MAX_MANIFEST_BYTES, "bundle-manifest.json")
    if m_err or manifest_raw is None:
        print(m_err, file=sys.stderr)
        return 1
    def _no_dups(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj: raise ValueError(f"duplicate key {k!r}")
            obj[k] = v
        return obj
    def _no_nan(tok):
        raise ValueError(f"non-finite JSON constant {tok!r}")
    def _finite(tok):
        v = float(tok)
        if not math.isfinite(v): raise ValueError(f"non-finite float {tok!r}")
        return v
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_no_nan, parse_float=_finite)
    except Exception as exc:
        print(f"FAIL invalid bundle-manifest.json: {exc}", file=sys.stderr)
        return 1
    if not isinstance(manifest, dict) or manifest.get("schema") != "vericull.cve-disclosure-pack.v1":
        print("FAIL invalid manifest schema", file=sys.stderr)
        return 1
    for k in MANIFEST_CORE_KEYS:
        if k not in manifest:
            print(f"FAIL missing manifest field: {k}", file=sys.stderr)
            return 1
    extra_keys = sorted(set(manifest.keys()) - set(MANIFEST_CORE_KEYS) - set(MANIFEST_OPT_KEYS))
    if extra_keys:
        print(f"FAIL unexpected manifest keys: {extra_keys}", file=sys.stderr)
        return 1
    if not isinstance(manifest.get("advisory_id"), str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,63}", manifest["advisory_id"]):
        print("FAIL invalid manifest advisory_id format", file=sys.stderr)
        return 1
    files_map = manifest["files_sha256"]
    if not isinstance(files_map, dict) or not (1 <= len(files_map) <= MAX_PACK_FILES):
        print(f"FAIL manifest files_sha256 must contain 1..{MAX_PACK_FILES} entries", file=sys.stderr)
        return 1
    required = {"ADVISORY.md", "receipt.v5.json", "verify_bundle.py"}
    if manifest.get("witness_bound"): required.add("exec-witness.v1.json")
    if manifest.get("semantic_bound"): required.add("semantic-evidence.v1.json")
    missing_req = sorted(required - set(files_map.keys()))
    if missing_req:
        print(f"FAIL manifest missing required disclosure files: {missing_req}", file=sys.stderr)
        return 1

    core_obj = {k: manifest[k] for k in MANIFEST_CORE_KEYS}
    canon = (PACK_DOMAIN + canonical_json(core_obj)).encode("utf-8")
    calc_pack_sha = hashlib.sha256(canon).hexdigest()
    if manifest.get("pack_sha256") != calc_pack_sha:
        print("FAIL manifest pack_sha256 mismatch", file=sys.stderr)
        return 1

    # R4-M7: Authenticate external trust anchor BEFORE reading SHA256SUMS or any member file!
    anchored = False
    if args.pack_sha256 is not None:
        pin = args.pack_sha256.lower()
        if not HEX64.fullmatch(pin) or pin != calc_pack_sha:
            print("FAIL --pack-sha256 pin mismatch", file=sys.stderr)
            return 1
        anchored = True
    if args.pubkey is not None:
        pk = args.pubkey.lower()
        if not HEX64.fullmatch(pk):
            print("FAIL malformed --pubkey pin", file=sys.stderr)
            return 1
        if manifest.get("pack_signer_pubkey_hex") != pk:
            print("FAIL pack_signer_pubkey_hex mismatch or unsigned manifest", file=sys.stderr)
            return 1
        sig_hex = manifest.get("ed25519_signature_hex") or ""
        if not HEX128.fullmatch(sig_hex) or not ed25519_verify(bytes.fromhex(pk), canon, bytes.fromhex(sig_hex)):
            print("FAIL manifest Ed25519 signature invalid", file=sys.stderr)
            return 1
        anchored = True

    # Reject unexpected/stale extra files or subdirectories under bounded scandir cap (R2-M13/R4-M7)
    expected_entries = set(files_map.keys()) | {"bundle-manifest.json", "SHA256SUMS.txt"}
    actual_entries = set()
    with os.scandir(root) as it:
        for ent in it:
            if len(actual_entries) > MAX_PACK_FILES + 4:
                print(f"FAIL pack directory exceeds entry budget ({MAX_PACK_FILES + 4})", file=sys.stderr)
                return 1
            actual_entries.add(ent.name)
    unexpected_entries = sorted(actual_entries - expected_entries)
    if unexpected_entries:
        print(f"FAIL unexpected/stale files in pack directory: {unexpected_entries}", file=sys.stderr)
        return 1

    # R4-L4: SHA256SUMS.txt MUST be a regular non-symlink file within byte cap!
    sums_bytes, s_err = _read_reg_bounded(root / "SHA256SUMS.txt", MAX_SUMS_BYTES, "SHA256SUMS.txt")
    if s_err or sums_bytes is None:
        print(s_err, file=sys.stderr)
        return 1
    if hashlib.sha256(sums_bytes).hexdigest() != manifest["sha256sums_sha256"]:
        print("FAIL SHA256SUMS.txt digest mismatch", file=sys.stderr)
        return 1
    expected_sums = "\\n".join(f"{h}  {rel}" for rel, h in sorted(files_map.items())) + "\\n"
    try:
        sums_text = sums_bytes.decode("utf-8")
    except UnicodeDecodeError:
        print("FAIL SHA256SUMS.txt is not valid UTF-8", file=sys.stderr)
        return 1
    if sums_text != expected_sums:
        print("FAIL SHA256SUMS.txt content differs from manifest files_sha256", file=sys.stderr)
        return 1

    # R4-M7: Stream-hash each regular non-symlink member under byte cap
    for rel, expected in sorted(files_map.items()):
        if not isinstance(rel, str) or "/" in rel or "\\\\" in rel or rel in (".", ".."):
            print(f"FAIL invalid relative file entry: {rel}", file=sys.stderr)
            return 1
        got, h_err = _stream_hash_bounded(root / rel, MAX_MEMBER_BYTES, rel)
        if h_err or got is None:
            print(h_err, file=sys.stderr)
            return 1
        if got != expected:
            print(f"FAIL digest mismatch for {rel}: got {got}, expected {expected}", file=sys.stderr)
            return 1

    if anchored:
        print(f"AUTHENTICATED_AND_VERIFIED {manifest['schema']} advisory={manifest['advisory_id']} pack_sha256={calc_pack_sha} files={len(files_map)}")
        return 0
    print(f"CHECKSUM_CONSISTENT_ONLY (NO_TRUST_ANCHOR_SUPPLIED) advisory={manifest['advisory_id']} pack_sha256={calc_pack_sha} files={len(files_map)}")
    return 2

if __name__ == "__main__":
    raise SystemExit(main())
'''


def verify_cve_disclosure_pack(
    pack_dir: Path,
    *,
    expected_pack_sha256: str | None = None,
    expected_pubkey_hex: str | None = None,
    allow_unanchored_checksums: bool = False,
) -> tuple[bool, int, str, dict[str, Any] | None]:
    """Trusted independent verifier for a Vericull CVE disclosure pack (R2-H4 / R2-M9 / R2-M13 / R4-M7 / R4-L4).

    Enforces pre-authentication byte/file-count budgets, verifies external trust anchor BEFORE
    reading or hashing any member file, and stream-hashes members under `MAX_MEMBER_BYTES`.
    """
    if expected_pack_sha256 is None and expected_pubkey_hex is None and not allow_unanchored_checksums:
        return (
            False,
            2,
            "FAIL NO_TRUST_ANCHOR_SUPPLIED: pass --pack-sha256 <64-hex> or --pubkey <64-hex> (or --allow-unanchored-checksums for self-consistency only)",
            None,
        )

    root = Path(pack_dir).resolve()
    if not root.is_dir():
        return False, 1, f"FAIL pack directory not found: {pack_dir}", None

    manifest_raw, m_err = _read_regular_nosymlink_bounded(root / "bundle-manifest.json", MAX_MANIFEST_BYTES, "bundle-manifest.json")
    if m_err or manifest_raw is None:
        return False, 1, m_err, None
    try:
        manifest = K.strict_json_loads(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return False, 1, f"FAIL invalid bundle-manifest.json: {exc}", None
    if not isinstance(manifest, dict) or manifest.get("schema") != PACK_MANIFEST_SCHEMA:
        return False, 1, "FAIL invalid manifest schema", None
    for k in _MANIFEST_CORE_KEYS:
        if k not in manifest:
            return False, 1, f"FAIL missing manifest field: {k}", None
    allowed_keys = set(_MANIFEST_CORE_KEYS) | {"pack_sha256", "pack_signer_pubkey_hex", "ed25519_signature_hex"}
    extra_keys = sorted(set(manifest.keys()) - allowed_keys)
    if extra_keys:
        return False, 1, f"FAIL unexpected manifest keys: {extra_keys}", None
    if not isinstance(manifest.get("advisory_id"), str) or not _ADVISORY_ID_RE.fullmatch(manifest["advisory_id"]):
        return False, 1, "FAIL invalid manifest advisory_id format", None

    files_map = manifest["files_sha256"]
    if not isinstance(files_map, dict) or not (1 <= len(files_map) <= MAX_PACK_FILES):
        return False, 1, f"FAIL manifest files_sha256 must contain 1..{MAX_PACK_FILES} entries", None
    required = {"ADVISORY.md", "receipt.v5.json", "verify_bundle.py"}
    if manifest.get("witness_bound"):
        required.add("exec-witness.v1.json")
    if manifest.get("semantic_bound"):
        required.add("semantic-evidence.v1.json")
    missing_req = sorted(required - set(files_map.keys()))
    if missing_req:
        return False, 1, f"FAIL manifest missing required disclosure files: {missing_req}", None

    core_obj = {k: manifest[k] for k in _MANIFEST_CORE_KEYS}
    canon = (PACK_MANIFEST_DOMAIN + K.canonical_json(core_obj)).encode("utf-8")
    calc_pack_sha = _sha256_bytes(canon)
    if manifest.get("pack_sha256") != calc_pack_sha:
        return False, 1, "FAIL manifest pack_sha256 mismatch", None

    # R4-M7: Authenticate external trust anchor BEFORE reading SHA256SUMS.txt or hashing any member file!
    anchored = False
    if expected_pack_sha256 is not None:
        pin = expected_pack_sha256.lower()
        if not _HEX64.fullmatch(pin) or pin != calc_pack_sha:
            return False, 1, "FAIL --pack-sha256 pin mismatch", None
        anchored = True
    if expected_pubkey_hex is not None:
        pk = expected_pubkey_hex.lower()
        if not _HEX64.fullmatch(pk):
            return False, 1, "FAIL malformed --pubkey pin", None
        if manifest.get("pack_signer_pubkey_hex") != pk:
            return False, 1, "FAIL pack_signer_pubkey_hex mismatch or unsigned manifest", None
        sig_hex = manifest.get("ed25519_signature_hex") or ""
        if not isinstance(sig_hex, str) or not _HEX128.fullmatch(sig_hex):
            return False, 1, "FAIL malformed ed25519_signature_hex", None
        if not K.ed25519_verify(bytes.fromhex(pk), canon, bytes.fromhex(sig_hex)):
            return False, 1, "FAIL manifest Ed25519 signature invalid", None
        anchored = True

    # R2-M13 / R4-M7: Refuse unexpected/stale files or subdirectories under bounded scandir cap
    expected_entries = set(files_map.keys()) | {"bundle-manifest.json", "SHA256SUMS.txt"}
    actual_entries: set[str] = set()
    with os.scandir(root) as it:
        for ent in it:
            if len(actual_entries) > MAX_PACK_FILES + 4:
                return False, 1, f"FAIL pack directory exceeds entry budget ({MAX_PACK_FILES + 4})", None
            actual_entries.add(ent.name)
    unexpected_entries = sorted(actual_entries - expected_entries)
    if unexpected_entries:
        return False, 1, f"FAIL unexpected/stale files in pack directory: {unexpected_entries}", None

    sums_bytes, s_err = _read_regular_nosymlink_bounded(root / "SHA256SUMS.txt", MAX_SUMS_BYTES, "SHA256SUMS.txt")
    if s_err or sums_bytes is None:
        return False, 1, s_err, None
    if _sha256_bytes(sums_bytes) != manifest["sha256sums_sha256"]:
        return False, 1, "FAIL SHA256SUMS.txt digest mismatch", None
    expected_sums = "\n".join(f"{h}  {rel}" for rel, h in sorted(files_map.items())) + "\n"
    try:
        sums_text = sums_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return False, 1, "FAIL SHA256SUMS.txt is not valid UTF-8", None
    if sums_text != expected_sums:
        return False, 1, "FAIL SHA256SUMS.txt content differs from manifest files_sha256", None

    # R4-M7: Stream-hash each regular non-symlink member file under byte cap
    for rel, expected in sorted(files_map.items()):
        if not isinstance(rel, str) or "/" in rel or "\\" in rel or rel in (".", ".."):
            return False, 1, f"FAIL invalid relative file entry: {rel!r}", None
        got, h_err = _stream_sha256_nosymlink_bounded(root / rel, MAX_MEMBER_BYTES, rel)
        if h_err or got is None:
            return False, 1, h_err, None
        if got != expected:
            return False, 1, f"FAIL digest mismatch for {rel}: got {got}, expected {expected}", None

    if anchored:
        return (
            True,
            0,
            f"AUTHENTICATED_AND_VERIFIED {manifest['schema']} advisory={manifest['advisory_id']} pack_sha256={calc_pack_sha} files={len(files_map)}",
            manifest,
        )
    return (
        False,
        2,
        f"CHECKSUM_CONSISTENT_ONLY (NO_TRUST_ANCHOR_SUPPLIED) advisory={manifest['advisory_id']} pack_sha256={calc_pack_sha} files={len(files_map)}",
        manifest,
    )


def build_cve_disclosure_pack(
    receipt: dict[str, Any],
    *,
    receipt_pubkey_hex: str,
    out_dir: Path,
    advisory_id: str,
    title: str = "Deterministic Vulnerability Disclosure",
    reporter: str = "RISCON Labs Single Human Auditor (H-00)",
    witness: dict[str, Any] | None = None,
    witness_pubkey_hex: str | None = None,
    semantic_doc: dict[str, Any] | None = None,
    expected_target_sha256: str | None = None,
    pack_seed32: bytes | None = None,
    pack_pub_hex: str | None = None,
) -> dict[str, Any]:
    """Authenticate snapshots ONCE (R2-M12), enforce target binding (M11), and publish atomically into a clean dir (R2-M13)."""
    if not _ADVISORY_ID_RE.fullmatch(advisory_id):
        raise CvePackError("advisory_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")

    out_dir = Path(out_dir)
    if out_dir.exists():
        if not out_dir.is_dir():
            raise CvePackError(f"out_dir {out_dir} exists and is not a directory")
        if any(out_dir.iterdir()):
            raise CvePackError(
                f"out_dir {out_dir} already exists and is non-empty; refusing to overwrite or risk stale disclosure files (R2-M13)"
            )

    ok_r, why_r, auth_receipt = V5R.verify_v5_receipt_snapshot(receipt, receipt_pubkey_hex)
    if not ok_r or auth_receipt is None:
        raise CvePackError(f"refusing to package unverified receipt.v5: {why_r}")

    bound_target_sha: str | None = None
    if expected_target_sha256 is not None:
        if type(expected_target_sha256) is not str or not _HEX64.fullmatch(expected_target_sha256.lower()):
            raise CvePackError("expected_target_sha256 must be 64 hex characters")
        bound_target_sha = expected_target_sha256.lower()

    auth_witness: dict[str, Any] | None = None
    if witness is not None:
        w_key = witness_pubkey_hex if witness_pubkey_hex is not None else receipt_pubkey_hex
        ok_w, why_w, auth_witness = EW._verify_exec_witness_snapshot(
            witness, w_key, expected_target_sha256=bound_target_sha, require_source_bound=True
        )
        if not ok_w or auth_witness is None:
            raise CvePackError(f"refusing to package unverified exec-witness.v1: {why_w}")
        if auth_receipt["has_signed_exec_witness"] != 1:
            raise CvePackError("receipt does not carry has_signed_exec_witness=1 for supplied witness")
        if auth_receipt["witness_digest_sha256"] != auth_witness["witness_digest_sha256"]:
            raise CvePackError("witness_digest_sha256 does not match receipt.witness_digest_sha256")
        bound_target_sha = auth_witness["target_sha256"]

    auth_semantic: dict[str, Any] | None = None
    if semantic_doc is not None:
        try:
            auth_semantic = V5A.snapshot_json(
                semantic_doc,
                max_nodes=65536,
                max_list_len=4096,
                max_dict_keys=1024,
                max_text_bytes=4 * 1024 * 1024,
                what="semantic_doc",
            )
        except ValueError as exc:
            raise CvePackError(f"invalid semantic_doc: {exc}") from None
        if not isinstance(auth_semantic, dict) or auth_semantic.get("schema") != SEM.SEMANTIC_SCHEMA:
            raise CvePackError(f"semantic_doc must have schema {SEM.SEMANTIC_SCHEMA}")
        core_part = {k: v for k, v in auth_semantic.items() if k != "semantic_evidence_sha256"}
        want_sem = hashlib.sha256((SEM.SEMANTIC_DOMAIN + K.canonical_json(core_part)).encode("utf-8")).hexdigest()
        if auth_semantic.get("semantic_evidence_sha256") != want_sem:
            raise CvePackError("semantic_doc digest mismatch (tampered semantic evidence)")
        sem_src_sha = auth_semantic.get("source_sha256")
        if not isinstance(sem_src_sha, str) or not _HEX64.fullmatch(sem_src_sha):
            raise CvePackError("semantic_doc missing valid source_sha256")
        if bound_target_sha is None:
            raise CvePackError(
                "refusing unbound semantic evidence: supply a verified --witness or --target-sha256 matching semantic_doc.source_sha256 (M11)"
            )
        if sem_src_sha != bound_target_sha:
            raise CvePackError(
                f"semantic_doc.source_sha256 ({sem_src_sha}) does not match disclosed target_sha256 ({bound_target_sha}) (M11)"
            )

    if (pack_seed32 is None) != (pack_pub_hex is None):
        raise CvePackError(
            "partial pack signing credentials refused; provide both pack_seed32 and pack_pub_hex or neither (R11-L2)"
        )
    pack_signed = pack_seed32 is not None and pack_pub_hex is not None
    if pack_signed:
        if not isinstance(pack_seed32, (bytes, bytearray)) or len(pack_seed32) != 32:
            raise CvePackError("pack_seed32 must be 32 bytes")
        if not isinstance(pack_pub_hex, str) or not _HEX64.fullmatch(pack_pub_hex.lower()):
            raise CvePackError("pack_pub_hex must be 64 hex characters")
        if K.ed25519_pubkey_from_seed(bytes(pack_seed32)).hex() != pack_pub_hex.lower():
            raise CvePackError("pack signing public key does not match seed")

    written_files: dict[str, bytes] = {}
    written_files["receipt.v5.json"] = (K.canonical_json(auth_receipt) + "\n").encode("utf-8")
    if auth_witness is not None:
        written_files["exec-witness.v1.json"] = (K.canonical_json(auth_witness) + "\n").encode("utf-8")
    if auth_semantic is not None:
        written_files["semantic-evidence.v1.json"] = (K.canonical_json(auth_semantic) + "\n").encode("utf-8")
    written_files["ADVISORY.md"] = _render_advisory_md(
        advisory_id, title, auth_receipt, auth_witness, auth_semantic, reporter, pack_signed
    ).encode("utf-8")
    written_files["verify_bundle.py"] = _VERIFY_BUNDLE_SCRIPT.encode("utf-8")

    # R5-L4: Enforce the verifier's exact file-count & byte budgets BEFORE publication
    if len(written_files) > MAX_PACK_FILES:
        raise CvePackError(f"pack exceeds MAX_PACK_FILES ({MAX_PACK_FILES})")
    for rel, data in written_files.items():
        if len(data) > MAX_MEMBER_BYTES:
            raise CvePackError(f"pack member {rel} exceeds MAX_MEMBER_BYTES ({MAX_MEMBER_BYTES} bytes)")

    files_sha: dict[str, str] = {rel: _sha256_bytes(data) for rel, data in sorted(written_files.items())}
    sums_lines = [f"{digest}  {rel}" for rel, digest in sorted(files_sha.items())]
    sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")
    if len(sums_bytes) > MAX_SUMS_BYTES:
        raise CvePackError(f"SHA256SUMS.txt exceeds MAX_SUMS_BYTES ({MAX_SUMS_BYTES} bytes)")

    manifest_core: dict[str, Any] = {
        "schema": PACK_MANIFEST_SCHEMA,
        "advisory_id": advisory_id,
        "title": title,
        "reporter": reporter,
        "receipt_signer_pubkey_hex": auth_receipt["signer_pubkey_hex"],
        "verdict_code": auth_receipt["verdict_report"]["verdict_code"],
        "witness_bound": auth_witness is not None,
        "semantic_bound": auth_semantic is not None,
        "target_sha256": bound_target_sha,
        "witness_digest_sha256": auth_receipt["witness_digest_sha256"],
        "files_sha256": files_sha,
        "sha256sums_sha256": _sha256_bytes(sums_bytes),
        "provenance": {
            "human_auditor_decision": None,
            "is_human_approval": False,
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        },
    }
    canon = (PACK_MANIFEST_DOMAIN + K.canonical_json(manifest_core)).encode("utf-8")
    pack_sha = _sha256_bytes(canon)
    manifest: dict[str, Any] = {**manifest_core, "pack_sha256": pack_sha}
    if pack_signed and pack_seed32 is not None and pack_pub_hex is not None:
        manifest["pack_signer_pubkey_hex"] = pack_pub_hex.lower()
        manifest["ed25519_signature_hex"] = K.ed25519_sign(pack_seed32, canon).hex()

    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise CvePackError(
            f"bundle-manifest.json ({len(manifest_bytes)} bytes) exceeds MAX_MANIFEST_BYTES ({MAX_MANIFEST_BYTES} bytes) (R5-L4)"
        )

    out_dir.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix=".vc_pack_stage_", dir=str(out_dir.parent)))
    try:
        for rel, data in sorted(written_files.items()):
            p = stage_dir / rel
            p.write_bytes(data)
            if rel == "verify_bundle.py":
                os.chmod(p, 0o755)
        (stage_dir / "SHA256SUMS.txt").write_bytes(sums_bytes)
        (stage_dir / "bundle-manifest.json").write_bytes(manifest_bytes)
        if out_dir.exists():
            out_dir.rmdir()
        os.rename(stage_dir, out_dir)
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise

    return manifest
