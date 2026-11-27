#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
tools/make_dossiers.py — Canonical Bundle & SARIF Sample Generator for Vericull v4.0.0

Zero external Python packages (`python3 -I` safe):
  1. Loads `libvericull_core.dylib` (macOS) or `libvericull_core.so` (Linux) via `ctypes`
     (always compiled from the recorded sources in a clean temp directory) and checks bit-exact parity against
     `vericull.core.adjudicate_record` on all 5 canonical v4 dossiers.
  2. Computes OS-independent `native_source_sha256` (`SHA-256` of `include/vericull_core.h` +
     `"\\n"` + `native/vericull_core.cpp`).
  3. Embeds `router_model` (`vericull-gbdt-v4-64t`), `pattern_catalog` (`VCPC` 4-scope rules),
     `rtl_presets` (Tab 6 open-source Verilog/SV fixtures), and `suite_presets` (all 5 Vericull
     deterministic services), signing every `VERICULL-VCVD-V4`, `VERICULL-BUNDLE-V4`, and
     `VERICULL-SUITE-V4` artifact with pure-stdlib RFC 8032 Ed25519.
  4. Writes `public/data/forensic-dossiers.json` and `public/releases/sample-pr-scan.sarif.json`.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vericull.core import (
    ACTION_CODES,
    ED25519_PKCS8_PREFIX,
    SCOPE_NAMES,
    STAGE_CODES,
    VERDICT_CODES,
    VERICULL_MAX_CLAIMS,
    VERICULL_MAX_NODES,
    VERICULL_NEEDLE_MAGIC,
    VERICULL_NUM_FEATURES,
    VERICULL_VERDICT_MAGIC,
    VERICULL_VERSION,
    adjudicate_record,
    compute_wilson_ci95_raw,
    eval_gbdt,
    f32_bits_u32,
    round_half_up,
    BUNDLE_MANIFEST_V4_1,
    build_bundle_message,
    build_canonical_record_string,
    model_trees_sha256,
    pattern_catalog_sha256,
    ed25519_pubkey_from_seed,
    ed25519_sign,
    ed25519_verify,
    extract_cwe_id,
    extract_features_36,
    infer_lang_code,
    sweep_needles_aho_corasick,
    strict_json_loads,
    tokenize_identifier_hashes,
)
from vericull.suite import (
    DEFAULT_FRONTIER_PANEL,
    run_audit_gate,
    run_cost_router,
    run_memory_promoter,
    run_redteam_arena,
    run_rtl_prover,
    _seal_suite_envelope,
    seal_preset_index,
    suite_input_sha256,
)

DEFAULT_KEY_FILE = Path(os.path.expanduser("~/.riscon/vericull/signing_key.json"))
HEADER_PATH = ROOT / "include" / "vericull_core.h"
CPP_PATH = ROOT / "native" / "vericull_core.cpp"
MODEL_PATH = ROOT / "native" / "vericull-gbdt-v4.json"
OUT_DOSSIERS = ROOT / "public" / "data" / "forensic-dossiers.json"
PKG_DOSSIERS = ROOT / "vericull" / "data" / "forensic-dossiers.json"
OUT_SARIF = ROOT / "public" / "releases" / "sample-pr-scan.sarif.json"
MAKEFILE_PATH = ROOT / "native" / "Makefile"
# N11: a public rebuild fixture (--ephemeral-key) writes only here (build/ is git-ignored), never to
# the published bundle, the package copy or the release SARIF sample.
FIXTURE_OUT_DIR = ROOT / "build" / "public-rebuild-fixture"
PRODUCTION_TREES = (ROOT / "public", ROOT / "vericull")
FIXTURE_SEED_LABEL = b"VERICULL-OSS-EPHEMERAL-BUILD-SEED-V4"

FORBIDDEN_RE = re.compile(
    r"TODO_PLACEHOLDER|DUMMY_NEEDLE|SYNTHETIC_STUB",
    re.I,
)


# ---------------------------------------------------------------------------
# ctypes bindings matching include/vericull_core.h (ABI 401)
# ---------------------------------------------------------------------------
class CVericullClaim(ctypes.Structure):
    _fields_ = [
        ("needle", ctypes.c_uint8 * 64),
        ("needle_len", ctypes.c_uint32),
        ("span_start", ctypes.c_uint32),
        ("span_end", ctypes.c_uint32),
        ("must_be_absent", ctypes.c_int32),
        ("lang_hint", ctypes.c_uint32),
        ("magic", ctypes.c_uint32),
    ]


class CVericullGBDTTree(ctypes.Structure):
    _fields_ = [
        ("num_nodes", ctypes.c_int32),
        ("split_indices", ctypes.c_int32 * VERICULL_MAX_NODES),
        ("split_conditions", ctypes.c_float * VERICULL_MAX_NODES),
        ("left_children", ctypes.c_int32 * VERICULL_MAX_NODES),
        ("right_children", ctypes.c_int32 * VERICULL_MAX_NODES),
        ("base_weights", ctypes.c_float * VERICULL_MAX_NODES),
    ]


class CVericullPatternItem(ctypes.Structure):
    _fields_ = [
        ("scope", ctypes.c_uint32),
        ("cwe_id", ctypes.c_uint32),
        ("token_count", ctypes.c_uint32),
        ("num_tokens", ctypes.c_uint32),
        ("tokens", ctypes.c_uint64 * 32),
    ]


class CVericullReport(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("verdict_state", ctypes.c_int32),
        ("router_action", ctypes.c_int32),
        ("highest_stage", ctypes.c_int32),
        ("claims_total", ctypes.c_int32),
        ("claims_passed", ctypes.c_int32),
        ("failed_claim_index", ctypes.c_int32),
        ("repro_quorum_met", ctypes.c_int32),
        ("matched_offsets", ctypes.c_int32 * VERICULL_MAX_CLAIMS),
        ("comment_shadow_offsets", ctypes.c_int32 * VERICULL_MAX_CLAIMS),
        ("best_pattern_index", ctypes.c_int32),
        ("best_pattern_overlap", ctypes.c_int32),
        ("tp_probability", ctypes.c_float),
        ("wilson_ci95_lower", ctypes.c_float),
        ("wilson_ci95_upper", ctypes.c_float),
        ("top_pattern_score", ctypes.c_float),
        ("sweep_digest", ctypes.c_uint64),
        ("provenance_seal_hash", ctypes.c_uint64),
    ]


class CVericullStageEvidence(ctypes.Structure):
    """ABI 402 per-stage evidence with presence flags (include/vericull_core.h)."""

    _fields_ = [
        ("repro_passes", ctypes.c_uint32),
        ("repro_attempts", ctypes.c_uint32),
        ("s3_passes", ctypes.c_uint32),
        ("s4_passes", ctypes.c_uint32),
        ("has_s3_passes", ctypes.c_int32),
        ("has_s4_passes", ctypes.c_int32),
        ("has_static_invariant", ctypes.c_int32),
        ("stage_mask", ctypes.c_int32),
        ("flags", ctypes.c_uint32),
    ]


class CVericullReport402(ctypes.Structure):
    _fields_ = [
        ("base", CVericullReport),
        ("lexer_ambiguous", ctypes.c_int32),
        ("s3_quorum_met", ctypes.c_int32),
        ("s4_quorum_met", ctypes.c_int32),
        ("flags", ctypes.c_uint32),
    ]


STAGE_EVIDENCE_V2 = "vericull.stage-evidence.v2"


def adjudication_mode(spec: dict[str, Any], historical: dict[str, Any] | None = None) -> str:
    """C1 / R3 V1-4: every fresh signature uses the strict ABI-402 per-stage semantics
    ("abi402_issuance"). The ABI-401 aggregate semantics are replay-only: a spec is replayed with them
    ("historical_preserved") only when an authenticated historical record for its case exists and
    carries no semantics marker, and that record's original bytes and signature are then kept
    unchanged (never re-signed). An explicit semantics value other than v2 is rejected."""
    if "adjudication_semantics" in spec and spec["adjudication_semantics"] != STAGE_EVIDENCE_V2:
        raise NativeParityError(f"{spec.get('case_id')}: unsupported adjudication_semantics {spec['adjudication_semantics']!r}")
    if "adjudication_semantics" not in spec and historical is not None and "adjudication_semantics" not in historical:
        return "historical_preserved"
    return "abi402_issuance"


def issuance_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """R3 V1-4: the spec a fresh signature is issued from. It always carries the v2 semantics marker,
    and its per-stage S3/S4 counts come from the spec's `stage_evidence` (absent counts demote the
    stage, exactly like a failed per-stage quorum)."""
    out = {k: v for k, v in spec.items() if k != "stage_evidence"}
    ev = spec.get("stage_evidence") or {}
    if not isinstance(ev, dict) or set(ev) - {"s3_passes", "s4_passes"}:
        raise NativeParityError(f"{spec.get('case_id')}: stage_evidence may hold only s3_passes and s4_passes")
    for key in ("s3_passes", "s4_passes"):
        if key in ev:
            if key in spec and spec[key] != ev[key]:
                raise NativeParityError(f"{spec.get('case_id')}: {key} given twice with different values")
            out[key] = ev[key]
    out["adjudication_semantics"] = STAGE_EVIDENCE_V2
    return out


def load_historical_records(path: Path, signer_pub_hex: str, expected_fpr: str | None) -> dict[str, dict[str, Any]]:
    """R3 V1-4: the authenticated historical records whose original bytes may be preserved. Only a
    bundle signed by the independently pinned publisher key qualifies, and only when the current
    signer is that same key (a fixture rebuild preserves nothing and issues every record fresh under
    v2). Every record's canonical hash and Ed25519 signature must verify; any failure is fatal."""
    if expected_fpr is None or not path.exists():
        return {}
    signer_fpr = hashlib.sha256(bytes.fromhex(signer_pub_hex)).hexdigest()
    if signer_fpr != expected_fpr:
        return {}
    doc = strict_json_loads(path.read_bytes().decode("utf-8"))
    signing = doc.get("signing") if isinstance(doc, dict) else None
    if not isinstance(signing, dict) or str(signing.get("public_key_hex", "")).lower() != signer_pub_hex:
        raise NativeParityError("historical bundle is not signed by the pinned publisher key")
    if signing.get("public_key_fingerprint_sha256") != expected_fpr:
        raise NativeParityError("historical bundle fingerprint differs from the pinned publisher fingerprint")
    pub32 = bytes.fromhex(signer_pub_hex)
    out: dict[str, dict[str, Any]] = {}
    for rec in doc.get("dossiers", []):
        canon = build_canonical_record_string(rec).encode("utf-8")
        if hashlib.sha256(canon).hexdigest() != rec.get("record_sha256"):
            raise NativeParityError(f"historical record {rec.get('case_id')}: record_sha256 mismatch")
        if rec.get("signer_pubkey_hex") != signer_pub_hex or not ed25519_verify(
            pub32, canon, bytes.fromhex(str(rec.get("ed25519_signature_hex", "")))
        ):
            raise NativeParityError(f"historical record {rec.get('case_id')}: signature does not verify")
        if rec.get("case_id") in out:
            raise NativeParityError(f"historical bundle repeats case {rec.get('case_id')}")
        out[rec["case_id"]] = rec
    return out


def preserve_historical_record(rec: dict[str, Any], historical: dict[str, Any]) -> dict[str, Any]:
    """R3 V1-4: a legacy-semantics reconstruction is never signed. It must reproduce the
    authenticated historical record exactly; the historical record (its original bytes, hash and
    signature) is then returned unchanged."""
    if build_canonical_record_string(rec) != build_canonical_record_string(historical):
        raise NativeParityError(
            f"{rec.get('case_id')}: legacy replay does not reproduce the historical record; "
            "issue a new v2 record with per-stage evidence instead of re-signing legacy semantics"
        )
    # R4-3: only what the historical signature authenticates is taken from the historical file:
    # the canonical fields (proved equal to this reconstruction just above), the record hash and
    # the signature. Unsigned editorial fields (titles, summaries, notes, short IDs) come from the
    # reviewed spec in `rec`, never from the historical file on disk.
    out = json.loads(json.dumps(rec))
    for key in ("record_sha256", "ed25519_signature_hex", "signer_pubkey_hex"):
        out[key] = historical[key]
    if hashlib.sha256(build_canonical_record_string(out).encode("utf-8")).hexdigest() != out["record_sha256"]:
        raise NativeParityError(f"{rec.get('case_id')}: preserved record does not hash to the historical record_sha256")
    return out


class NativeParityError(RuntimeError):
    """The signing-time native library disagrees with the Python engine (N12). Raised explicitly,
    never through `assert`, so `python3 -O` cannot disable the check."""


def bind_adjudicate(lib: ctypes.CDLL) -> ctypes.CDLL:
    lib.vericull_adjudicate.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint32,
        ctypes.POINTER(CVericullClaim),
        ctypes.c_uint32,
        ctypes.POINTER(CVericullGBDTTree),
        ctypes.c_uint32,
        ctypes.c_float,
        ctypes.POINTER(ctypes.c_float),
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(CVericullPatternItem),
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_int32,
        ctypes.c_int32,
        ctypes.POINTER(CVericullReport),
    ]
    lib.vericull_adjudicate.restype = ctypes.c_int32
    if hasattr(lib, "vericull_adjudicate_402"):
        lib.vericull_adjudicate_402.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(CVericullClaim),
            ctypes.c_uint32,
            ctypes.POINTER(CVericullGBDTTree),
            ctypes.c_uint32,
            ctypes.c_float,
            ctypes.POINTER(ctypes.c_float),
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(CVericullPatternItem),
            ctypes.c_uint32,
            ctypes.POINTER(CVericullStageEvidence),
            ctypes.POINTER(CVericullReport402),
        ]
        lib.vericull_adjudicate_402.restype = ctypes.c_int32
    return lib


def native_lib_filename() -> str:
    return f"libvericull_core.{'dylib' if platform.system() == 'Darwin' else 'so'}"


def build_native_library_clean(
    header_bytes: bytes,
    cpp_bytes: bytes,
    makefile_bytes: bytes,
    lib_name: str | None = None,
) -> tuple[ctypes.CDLL, str, str]:
    """Compile the signing-time library from exactly these source bytes in a fresh temp directory (N12).

    An existing native/libvericull_core.* is never reused: it may predate the sources whose digest the
    bundle records. CXXFLAGS/CFLAGS/MAKEFLAGS from the environment are dropped so the Makefile's own
    flags apply. Returns (library, file name, SHA-256 of the built library bytes).
    """
    lib_name = lib_name or native_lib_filename()
    work = Path(tempfile.mkdtemp(prefix="vericull-native-sign-"))
    try:
        (work / "include").mkdir()
        (work / "native").mkdir()
        (work / "include" / "vericull_core.h").write_bytes(header_bytes)
        (work / "native" / "vericull_core.cpp").write_bytes(cpp_bytes)
        (work / "native" / "Makefile").write_bytes(makefile_bytes)
        built = work / "native" / lib_name
        if built.exists():
            raise NativeParityError(f"clean build directory unexpectedly holds {lib_name}")
        env = {k: v for k, v in os.environ.items() if k not in ("CXXFLAGS", "CFLAGS", "MAKEFLAGS", "MFLAGS")}
        done = subprocess.run(
            ["make", "-C", str(work / "native"), "all"], env=env, capture_output=True, text=True
        )
        if done.returncode != 0 or not built.is_file():
            raise NativeParityError(
                f"clean native build failed (exit {done.returncode}): {(done.stdout + done.stderr)[-2000:]}"
            )
        if (work / "include" / "vericull_core.h").read_bytes() != header_bytes or (
            work / "native" / "vericull_core.cpp"
        ).read_bytes() != cpp_bytes:
            raise NativeParityError("native sources changed during the clean build")
        lib_bytes = built.read_bytes()
        lib = ctypes.CDLL(str(built))
        return lib, lib_name, hashlib.sha256(lib_bytes).hexdigest()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def load_native_library() -> tuple[ctypes.CDLL, str, bytes]:
    """Build the library from the recorded sources and return (lib, file name, recorded source bytes).

    The returned source bytes (header + "\\n" + cpp) are the very bytes compiled, so
    native_source_sha256 describes the code that produced the parity results.
    """
    header_bytes = HEADER_PATH.read_bytes()
    cpp_bytes = CPP_PATH.read_bytes()
    lib, lib_name, _ = build_native_library_clean(header_bytes, cpp_bytes, MAKEFILE_PATH.read_bytes())
    return bind_adjudicate(lib), lib_name, header_bytes + b"\n" + cpp_bytes


def native_report_fields(rep: CVericullReport, n_claims: int) -> dict[str, Any]:
    """Raw fields of a native VericullReport, with float32 values kept as their bit patterns."""
    return {
        "verdict_state": int(rep.verdict_state),
        "router_action": int(rep.router_action),
        "highest_stage": int(rep.highest_stage),
        "repro_quorum_met": bool(rep.repro_quorum_met),
        "claims_total": int(rep.claims_total),
        "claims_passed": int(rep.claims_passed),
        "failed_claim_index": int(rep.failed_claim_index),
        "matched_offsets": [int(x) for x in list(rep.matched_offsets)[:n_claims]],
        "comment_shadow_offsets": [int(x) for x in list(rep.comment_shadow_offsets)[:n_claims]],
        "best_pattern_index": int(rep.best_pattern_index),
        "best_pattern_overlap": int(rep.best_pattern_overlap),
        "tp_probability_bits": f32_bits_u32(float(rep.tp_probability)),
        "wilson_lower_bits": f32_bits_u32(float(rep.wilson_ci95_lower)),
        "wilson_upper_bits": f32_bits_u32(float(rep.wilson_ci95_upper)),
        "top_pattern_score": round_half_up(float(rep.top_pattern_score), 4),
        "top_pattern_score_bits": f32_bits_u32(float(rep.top_pattern_score)),
        "sweep_digest_hex": f"0x{rep.sweep_digest:016x}",
        "provenance_seal_hash": f"0x{rep.provenance_seal_hash:016x}",
    }


def python_report_fields(
    spec: dict[str, Any], py_adj: dict[str, Any], model_doc: dict[str, Any], feats: list[float]
) -> dict[str, Any]:
    """The same raw fields from the Python engine: the raw router probability and the raw Wilson
    endpoints are recomputed here because adjudicate_record reports them rounded."""
    router = eval_gbdt(model_doc["trees"], float(model_doc["base_score_logit"]), feats)
    lo_raw, hi_raw = compute_wilson_ci95_raw(int(spec["repro_passes"]), int(spec["repro_attempts"]))
    out = {
        "verdict_state": int(py_adj["verdict_state"]),
        "router_action": int(py_adj["router_action"]),
        "highest_stage": int(py_adj["highest_stage"]),
        "repro_quorum_met": bool(py_adj["repro_quorum_met"]),
        "claims_total": int(py_adj["claims_total"]),
        "claims_passed": int(py_adj["claims_passed"]),
        "failed_claim_index": int(py_adj["failed_claim_index"]),
        "matched_offsets": [int(x) for x in py_adj["matched_offsets"]],
        "comment_shadow_offsets": [int(x) for x in py_adj["comment_shadow_offsets"]],
        "best_pattern_index": int(py_adj["best_pattern_index"]),
        "best_pattern_overlap": int(py_adj["best_pattern_overlap"]),
        "tp_probability_bits": f32_bits_u32(float(router["tp_probability_raw"])),
        "wilson_lower_bits": f32_bits_u32(float(lo_raw)),
        "wilson_upper_bits": f32_bits_u32(float(hi_raw)),
        "top_pattern_score": float(py_adj["top_pattern_score"]),
        "sweep_digest_hex": py_adj["sweep_digest_hex"],
        "provenance_seal_hash": py_adj["provenance_seal_hash"],
    }
    if router["router_action"] != py_adj["router_action"]:
        raise NativeParityError(f"{spec.get('case_id')}: router re-evaluation differs from adjudicate_record")
    # R4 N12: the raw binary32 pattern score is always part of the comparison (the Python
    # engine always returns it); a missing raw value is an error, not a skipped check.
    out["top_pattern_score_bits"] = f32_bits_u32(float(py_adj["top_pattern_score_raw"]))
    return out


NATIVE_PARITY_FIELDS = (
    "verdict_state", "router_action", "highest_stage", "repro_quorum_met", "claims_total", "claims_passed",
    "failed_claim_index", "matched_offsets", "comment_shadow_offsets", "best_pattern_index",
    "best_pattern_overlap", "tp_probability_bits", "wilson_lower_bits", "wilson_upper_bits",
    "top_pattern_score", "top_pattern_score_bits", "sweep_digest_hex", "provenance_seal_hash",
)


def compare_402_flags(case_id: str, rep402: Any, py_adj: dict[str, Any], requested_flags: int = 0) -> None:
    """R4 N12: the ABI 402 flags are compared before the base report is used for signing.
    N12 (R5): the raw flag word the library echoes must be exactly the flags that were requested
    (0 for issuance), so a wrong echo or an unintended replay mode can never be signed."""
    if int(rep402.flags) != int(requested_flags):
        raise NativeParityError(
            f"{case_id}: native 402 flags echo 0x{int(rep402.flags):08x} != requested 0x{int(requested_flags):08x}"
        )
    for flag in ("s3_quorum_met", "s4_quorum_met", "lexer_ambiguous"):
        if int(getattr(rep402, flag)) != int(bool(py_adj[flag])):
            raise NativeParityError(
                f"{case_id}: native 402 {flag}={int(getattr(rep402, flag))} != python {int(bool(py_adj[flag]))}"
            )


def compare_native_report(
    case_id: str, native: dict[str, Any], python: dict[str, Any], required_fields: tuple[str, ...] | None = None
) -> None:
    """Exact equality of every raw report field (N12). Float32 fields are compared by bit pattern,
    over one explicit field set: a field missing on either side fails."""
    if required_fields is not None:
        missing = sorted(set(required_fields) ^ set(python)) + sorted(set(required_fields) ^ set(native))
        if missing:
            raise NativeParityError(f"{case_id}: parity field set mismatch {sorted(set(missing))}")
    for key in python:
        if key not in native:
            raise NativeParityError(f"{case_id}: native report lacks {key}")
        if type(native[key]) is not type(python[key]) or native[key] != python[key]:
            raise NativeParityError(f"{case_id}: native {key}={native[key]!r} != python {python[key]!r}")


def load_signing_seed(key_file: Path, ephemeral: bool) -> tuple[bytes, bytes, str, str]:
    if not ephemeral and key_file.exists():
        doc = strict_json_loads(key_file.read_bytes().decode("utf-8"))
        if "seed_hex" in doc:
            seed32 = bytes.fromhex(doc["seed_hex"])
        elif "pkcs8_b64" in doc:
            der = base64.b64decode(doc["pkcs8_b64"])
            if not der.startswith(ED25519_PKCS8_PREFIX) or len(der) != 48:
                raise ValueError("Invalid Ed25519 PKCS#8 key in signing_key.json")
            seed32 = der[16:]
        else:
            raise ValueError(f"Unsupported key file format in {key_file}")
    elif ephemeral:
        # Deterministic reproducible build-verification seed ONLY when --ephemeral-key is explicitly requested
        seed32 = hashlib.sha256(FIXTURE_SEED_LABEL).digest()
    else:
        raise FileNotFoundError(
            f"Signing key {key_file} not found. Pass --key-file <path> or --ephemeral-key for local OSS builds."
        )

    pub32 = ed25519_pubkey_from_seed(seed32)
    pub_hex = pub32.hex()
    fp_hex = hashlib.sha256(pub32).hexdigest()
    return seed32, pub32, pub_hex, fp_hex


def build_pattern_catalog() -> list[dict[str, Any]]:
    raw_rules = [
        (
            "VCPC-01-HPACK-SHADOW",
            3,
            787,
            "hpack_decoder hdr_buf wire_src copy_len cap_len hpack_checked_copy comment shadow bounds write",
        ),
        (
            "VCPC-02-TLS-SLICE-GUARD",
            2,
            787,
            "tls_record unseal_record copy_nonoverlapping checked_add out_slab plain_len rust unsafe slice guard",
        ),
        (
            "VCPC-03-RAFT-LEASE-LOCK",
            3,
            362,
            "raft lease_renew RenewLeaderLease expiryUnixNano proposedDeadline TryLock mutex absence concurrency",
        ),
        (
            "VCPC-04-VHOST-REFCOUNT-UAF",
            2,
            416,
            "vhost_ring_desc desc_chain iotlb_hook refcount_read kzalloc kfree wilson flaky uaf",
        ),
        (
            "VCPC-05-XSK-UMEM-HEADROOM",
            3,
            787,
            "xsk_umem_pool umem_page_get frame_slot headroom pkt_len frame_size memcpy oob write",
        ),
        (
            "VCPC-06-AXI-KEYSLOT-PRIV",
            3,
            787,
            "axi_keyslot_ctrl awprot_priv key_locked awaddr_slot wdata_bus verilog register privilege invariant",
        ),
        (
            "VCPC-07-RV-DEBUG-LIFECYCLE",
            2,
            362,
            "rv_debug_csr_fsm dcsr_priv_override jtag_auth_valid lifecycle_prod_fused debug unlock fsm",
        ),
        (
            "VCPC-08-DMA-IOMMU-APERTURE",
            1,
            125,
            "dma_sg_descriptor desc_base_addr region_lo region_hi iommu_fault_q scatter gather bounds",
        ),
    ]
    out: list[dict[str, Any]] = []
    for pid, scope, cwe_id, rule_str in raw_rules:
        words = [w for w in re.findall(r"[A-Za-z0-9_]{3,}", rule_str)]
        hashes = tokenize_identifier_hashes(rule_str)[:32]
        out.append(
            {
                "id": pid,
                "scope": scope,
                "scope_name": SCOPE_NAMES[scope],
                "cwe_id": cwe_id,
                "token_count": len(words),
                "rule": rule_str,
                "token_hashes_hex": hashes,
            }
        )
    return out


def build_dossier_specs() -> list[dict[str, Any]]:
    return [
        {
            "case_id": "VC-2026-401",
            "short_id": "CASE-01",
            "rule_id": "VC-R01",
            "tab_label": "HPACK-CULL",
            "file_path": "src/http2/hpack_decoder.c",
            "vuln_class": "CWE-787: Out-of-Bounds Write",
            "title_en": "Comment-Shadowed HPACK Copy Past '\"' Delimiter Literal",
            "title_ko": "'\"' 문자 리터럴 뒤 주석에 가려진 HPACK 복사 호출 기각",
            "summary_en": (
                "An automated scanner reported a critical heap overflow citing `memcpy(hdr_buf + dst_off, wire_src, copy_len);`. "
                "Vericull's 7-mode lexer handles `char quote_delim = '\"';` without desynchronizing string state and shows that the "
                "cited `memcpy` occurs only inside a historical `/* ... */` block comment while active code calls `hpack_checked_copy`."
            ),
            "summary_ko": (
                "자동 스캐너가 `memcpy(hdr_buf + dst_off, wire_src, copy_len);`를 근거로 힙 오버플로를 보고했습니다. "
                "Vericull 7-모드 렉서는 `char quote_delim = '\"';` 경계를 정확히 처리한 뒤, 지목된 `memcpy`가 과거 `/* ... */` 블록 주석 내부에만 존재하고 "
                "실제 활성 코드는 범위 검증된 `hpack_checked_copy`를 호출함을 바이트 단위로 입증해 즉시 기각(CULL)합니다."
            ),
            "source_snippet": (
                "int hpack_emit_literal(u8 *wire_src, size_t dst_off, size_t copy_len, size_t cap_len) {\n"
                "    char quote_delim = '\"';\n"
                "    u8 *hdr_buf = kmalloc(cap_len, GFP_KERNEL);\n"
                "    if (!hdr_buf || dst_off + copy_len > cap_len)\n"
                "        return -EINVAL;\n"
                "    /* legacy unsafe path removed in v3.9:\n"
                "       memcpy(hdr_buf + dst_off, wire_src, copy_len); */\n"
                "    return hpack_checked_copy(hdr_buf, cap_len, dst_off, wire_src, copy_len, quote_delim);\n"
                "}\n"
            ),
            "claims": [
                {"needle": "hdr_buf = kmalloc(cap_len, GFP_KERNEL);", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": "memcpy(hdr_buf + dst_off, wire_src, copy_len);", "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": 0,
            "repro_attempts": 5,
            "has_static_invariant": 0,
            "stage_mask": 0x00,
            "telemetry": {
                "severity": "critical",
                "confidence": 0.94,
                "sanitizer_log": "",
                "witness_log": "",
                "analysis_text": "Scanner flagged unchecked memcpy in hpack_emit_literal header literal decoder.",
            },
            "tamper_preset": {
                "label_en": "Tamper test: strip comment delimiters around legacy memcpy",
                "label_ko": "변조 실험: 주석 기호를 지워 서명 실패 확인",
                "field": "source_snippet",
            },
        },
        {
            "case_id": "VC-2026-402",
            "short_id": "CASE-02",
            "rule_id": "VC-R03",
            "tab_label": "TLS-QUARANTINE",
            "file_path": "crates/tls_record/src/frame.rs",
            "vuln_class": "CWE-787: Out-of-Bounds Write",
            "title_en": "Anchored Rust `unsafe` Slice Copy Held Under Local `checked_add` Guard",
            "title_ko": "로컬 `checked_add` 가드 하의 Rust `unsafe` 슬라이스 복사 보류(Quarantine)",
            "summary_en": (
                "Both Rust `'a` lifetime annotations and raw string `r#\"/* ... */\"#` literals are preserved cleanly by the 7-mode lexer. "
                "Although `copy_nonoverlapping` is anchored in active bytes, no guard-absence invariant or dynamic crash exists (`0/0` runs), "
                "placing the alert in non-blocking `ACTION_QUARANTINE` (`P(TP) = 0.3890`) for solver/panel inspection."
            ),
            "summary_ko": (
                "7-모드 렉서가 Rust 라이프타임(`'a`)과 원시 문자열(`r#\"/* ... */\"#`)을 오인식 없이 통과시킵니다. "
                "`copy_nonoverlapping`이 활성 바이트에 존재하지만 가드 부재 증명이나 동적 충돌이 없으므로(`0/0`회), "
                "CI 병합을 차단하지 않고 비차단 `ACTION_QUARANTINE` 큐로 라우팅합니다."
            ),
            "source_snippet": (
                "pub fn unseal_record<'a>(cipher_in: &'a [u8], out_slab: &mut [u8], rec_off: usize, plain_len: usize) -> Result<usize, RecordError> {\n"
                "    let probe_sig = r#\"/* non-comment rust raw literal */\"#;\n"
                "    let dst_ptr = out_slab.as_mut_ptr();\n"
                "    if rec_off.checked_add(plain_len).map_or(true, |end| end > out_slab.len()) {\n"
                "        return Err(RecordError::Bounds(probe_sig.len()));\n"
                "    }\n"
                "    unsafe { core::ptr::copy_nonoverlapping(cipher_in.as_ptr(), dst_ptr.add(rec_off), plain_len); }\n"
                "    Ok(plain_len)\n"
                "}\n"
            ),
            "claims": [
                {"needle": "let dst_ptr = out_slab.as_mut_ptr();", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": "core::ptr::copy_nonoverlapping(cipher_in.as_ptr(),", "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": 0,
            "repro_attempts": 0,
            "has_static_invariant": 0,
            "stage_mask": 0x01,
            "telemetry": {
                "severity": "high",
                "confidence": 0.57,
                "sanitizer_log": "",
                "witness_log": "ANCHORED_ACTIVE_SINK_NO_DYNAMIC_RUN",
                "analysis_text": "Sink is present in active bytes, but caller-side range invariant might already constrain input.",
            },
            "tamper_preset": {
                "label_en": "Tamper test: mutate plain_len identifier",
                "label_ko": "변조 실험: plain_len 식별자 변경 시 서명 검증",
                "field": "source_snippet",
            },
        },
        {
            "case_id": "VC-2026-403",
            "short_id": "CASE-03",
            "rule_id": "VC-R01",
            "tab_label": "RAFT-STATIC",
            "file_path": "pkg/raft/lease_renew.go",
            "vuln_class": "CWE-362: Race Condition",
            "title_en": "Commented-Out Mutex Guard Checked via Negative Active-Span Invariant",
            "title_ko": "주석 처리된 뮤텍스 락을 부정(Negative) 바이트 스팬 불변량으로 확정",
            "summary_en": (
                "During hot-path latency tuning, `// if !node.mu.TryLock()` was commented out while `lease.expiryUnixNano = proposedDeadline` "
                "remained active. `VCND` checks both the active presence of the unlocked write and the active-byte absence (`must_be_absent=1`) "
                "of `node.mu.TryLock()`, sealing `VERIFIED_STATIC_INVARIANT` without needing a probabilistic harness."
            ),
            "summary_ko": (
                "지연시간 튜닝 중 `// if !node.mu.TryLock()` 가드가 주석 처리된 채 `lease.expiryUnixNano = proposedDeadline` 쓰기가 활성 코드에 남았습니다. "
                "`VCND`가 비보호 쓰기의 활성 존재와 `node.mu.TryLock()`의 활성 바이트 부재(`must_be_absent=1`)를 동시에 입증하여 "
                "`VERIFIED_STATIC_INVARIANT`로 즉시 승격합니다."
            ),
            "source_snippet": (
                "func RenewLeaderLease(node *RaftNode, proposedDeadline int64) error {\n"
                "    const auditPrefix = \"raft/lease:v4\"\n"
                "    lease := node.currentLeasePtr()\n"
                "    // disabled during benchmark: if !node.mu.TryLock() { return ErrLeaseContended }\n"
                "    lease.expiryUnixNano = proposedDeadline\n"
                "    node.recordLeaseMetric(auditPrefix)\n"
                "    return nil\n"
                "}\n"
            ),
            "claims": [
                {"needle": "lease.expiryUnixNano = proposedDeadline", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": "if !node.mu.TryLock()", "span_start": 0, "span_end": 0, "must_be_absent": 1},
            ],
            "repro_passes": 0,
            "repro_attempts": 0,
            "has_static_invariant": 1,
            "stage_mask": 0x01,
            "telemetry": {
                "severity": "high",
                "confidence": 0.84,
                "sanitizer_log": "",
                "witness_log": "STATIC_ABSENCE_INVARIANT_PROVED",
                "analysis_text": "Mutex acquisition was commented out while shared lease deadline mutation remains active.",
            },
            "tamper_preset": {
                "label_en": "Tamper test: uncomment node.mu.TryLock()",
                "label_ko": "변조 실험: 주석 해제 시 불변량 변화 확인",
                "field": "source_snippet",
            },
        },
        {
            "case_id": "VC-2026-404",
            "short_id": "CASE-04",
            "rule_id": "VC-R04",
            "tab_label": "VHOST-FLAKY",
            "file_path": "drivers/virtio/vhost_ring_desc.c",
            "vuln_class": "CWE-416: Use-After-Free",
            "title_en": "1-of-6 Flaky Virtio Descriptor UAF Capped Below Wilson 0.50 Quorum",
            "title_ko": "6회 중 1회만 재현된 불안정 UAF — Wilson 95% 하한(0.50) 미달로 단계 제한",
            "summary_en": (
                "An intermittent KASAN use-after-free triggered in `1` of `6` isolated runs (`16.7%`). Even though `stage_mask` requested `S4_IMPACT` (`0x1f`), "
                "`VC-R04` computes the exact 95% Wilson lower confidence bound (`0.0301 < 0.50`), capping progression at `S2_CORRUPT` (`VERIFIED_FLAKY_FAULT`) "
                "and routing to `ACTION_QUARANTINE`."
            ),
            "summary_ko": (
                "격리 재현 6회 중 1회(`16.7%`)만 KASAN UAF가 발생했습니다. 입력이 `S4_IMPACT`(`0x1f`)를 주장하더라도 "
                "`VC-R04` 게이트가 Wilson 95% 신뢰구간 하한(`0.0301 < 0.50`) 미달을 감지하여 `S2_CORRUPT`(`VERIFIED_FLAKY_FAULT`)로 강제 캡핑하고 "
                "`ACTION_QUARANTINE`으로 분류합니다."
            ),
            "source_snippet": (
                "int vhost_shadow_consume(struct vhost_vq *vq, unsigned int iov_cnt) {\n"
                "    const char *tag = \"vhost/vq:consume\";\n"
                "    struct vhost_desc_chain *desc_chain = kzalloc(sizeof(*desc_chain), GFP_ATOMIC);\n"
                "    if (!desc_chain)\n"
                "        return -ENOMEM;\n"
                "    vhost_queue_async_Teardown(vq, desc_chain, tag);\n"
                "    return desc_chain->iotlb_hook(desc_chain, iov_cnt);\n"
                "}\n"
            ),
            "claims": [
                {"needle": "desc_chain = kzalloc(sizeof(*desc_chain), GFP_ATOMIC);", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": "desc_chain->iotlb_hook(desc_chain, iov_cnt);", "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": 1,
            "repro_attempts": 6,
            # R3 V1-4: per-stage evidence for a fresh v2 issue (the single crash reached S3 and S4).
            "stage_evidence": {"s3_passes": 1, "s4_passes": 1},
            "has_static_invariant": 0,
            "stage_mask": 0x1F,
            "telemetry": {
                "severity": "high",
                "confidence": 0.60,
                "sanitizer_log": (
                    "BUG: KASAN: slab-use-after-free in drivers/virtio/vhost_ring_desc.c\n"
                    "Read of size 8 at addr 0xffff888100140040\n"
                    "  #0 0xffffffff81144a20 in vhost_shadow_consume drivers/virtio/vhost_ring_desc.c:7\n"
                    "Allocated by task 412 / Freed by task 419"
                ),
                "witness_log": "INTERMITTENT_FAULT_UNDER_QUORUM",
                "analysis_text": "Intermittent fault observed in active sink; possibly timing-sensitive concurrency window.",
            },
            "tamper_preset": {
                "label_en": "Tamper test: inflate repro_passes from 1 to 6",
                "label_ko": "변조 실험: 재현 횟수를 1회에서 6회로 조작",
                "field": "repro_passes",
            },
        },
        {
            "case_id": "VC-2026-405",
            "short_id": "CASE-05",
            "rule_id": "VC-R04",
            "tab_label": "XDP-S4-IMPACT",
            "file_path": "net/xdp/xsk_umem_pool.c",
            "vuln_class": "CWE-787: Out-of-Bounds Write",
            "title_en": "9-of-10 Reproducible AF_XDP UMEM Frame Overflow Sealed at S4_IMPACT",
            "title_ko": "10회 중 9회 재현된 AF_XDP UMEM 프레임 오버플로 — S4_IMPACT 확정 봉인",
            "summary_en": (
                "`xsk_umem_copy_tx` copies `pkt_len` bytes at `frame_slot->addr + headroom` without verifying `headroom + pkt_len <= pool->frame_size`. "
                "All 3 VCND claims pass in active bytes and `9/10` isolated runs reproduce KASAN slab-out-of-bounds (`Wilson 95% CI = [0.5958, 0.9821]`), "
                "satisfying `VC-R04` (`>= 0.50`) and sealing `VERIFIED_DETERMINISTIC_IMPACT` (`ACTION_ESCALATE`)."
            ),
            "summary_ko": (
                "`xsk_umem_copy_tx`가 `headroom + pkt_len <= pool->frame_size` 검증 없이 `frame_slot->addr + headroom`에 패킷을 복사합니다. "
                "3개 VCND 청구가 모두 활성 코드에서 입증되고 10회 중 9회 격리 실행에서 KASAN OOB 쓰기가 재현되어(`Wilson 95% 하한 0.5958 >= 0.50`), "
                "`VERIFIED_DETERMINISTIC_IMPACT` 및 `ACTION_ESCALATE`로 최종 봉인됩니다."
            ),
            "source_snippet": (
                "int xsk_umem_copy_tx(struct xsk_pool *pool, u32 chunk_id, const void *pkt_data, u32 headroom, u32 pkt_len) {\n"
                "    char sep_ch = '/';\n"
                "    struct xsk_frame *frame_slot = umem_page_get(pool, chunk_id);\n"
                "    if (!frame_slot)\n"
                "        return -ENOMEM;\n"
                "    /* missing bounds check: if (headroom + pkt_len > pool->frame_size) return -EMSGSIZE; */\n"
                "    memcpy(frame_slot->addr + headroom, pkt_data, pkt_len);\n"
                "    xsk_mark_tx_ready(frame_slot, sep_ch);\n"
                "    return 0;\n"
                "}\n"
            ),
            "claims": [
                {"needle": "frame_slot = umem_page_get(pool, chunk_id);", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": "memcpy(frame_slot->addr + headroom, pkt_data, pkt_len);", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                {"needle": "if (headroom + pkt_len > pool->frame_size)", "span_start": 0, "span_end": 0, "must_be_absent": 1},
            ],
            "repro_passes": 9,
            "repro_attempts": 10,
            # R3 V1-4: per-stage evidence for a fresh v2 issue (all 9 KASAN reproductions are
            # out-of-bounds writes, so each reached S3 control and S4 impact).
            "stage_evidence": {"s3_passes": 9, "s4_passes": 9},
            "has_static_invariant": 1,
            "stage_mask": 0x1F,
            "telemetry": {
                "severity": "critical",
                "confidence": 0.92,
                "sanitizer_log": (
                    "BUG: KASAN: slab-out-of-bounds in net/xdp/xsk_umem_pool.c\n"
                    "Write of size 64 at addr 0xffff888100031000\n"
                    "  #0 0xffffffff81034a20 in xsk_umem_copy_tx net/xdp/xsk_umem_pool.c:7\n"
                    "  #1 0xffffffff81034810 in xsk_wakeup_transmit net/xdp/xsk_umem_pool.c:42\n"
                    "Allocated by task 504 / Freed by task 509"
                ),
                "witness_log": "UID_CTX:unpriv_netns -> IMPACT_UMEM_ADJACENT_PAGE_CORRUPTION",
                "analysis_text": "Active memcpy overflows UMEM frame boundary without frame_size guard; 9/10 KASAN reproductions.",
            },
            "tamper_preset": {
                "label_en": "Tamper test: inject bounds guard into active source",
                "label_ko": "변조 실험: 범위 검증 코드를 삽입해 변조 탐지 확인",
                "field": "source_snippet",
            },
        },
    ]


def build_rtl_presets(seed32: bytes, pub_hex: str) -> list[dict[str, Any]]:
    raw_presets = [
        {
            "preset_id": "RTL-01",
            "tab_label": "AXI-KEYSLOT-OK",
            "title_en": "AXI4-Lite Key-Slot Guarded Privilege Invariant (anchors present, reported 8/8)",
            "title_ko": "AXI4-Lite 키슬롯 특권 쓰기 보호 불변량 (앵커 확인, 보고 8/8)",
            "payload": {
                "module_name": "axi_keyslot_ctrl",
                "rtl_source": (
                    "module axi_keyslot_ctrl (\n"
                    "  input  wire        clk,\n"
                    "  input  wire        rst_n,\n"
                    "  input  wire        awvalid,\n"
                    "  input  wire        awprot_priv,\n"
                    "  input  wire [3:0]  awaddr_slot,\n"
                    "  input  wire [31:0] wdata_bus,\n"
                    "  input  wire [7:0]  key_locked,\n"
                    "  output reg         slv_err_q\n"
                    ");\n"
                    "  reg [31:0] key_bank [0:7];\n"
                    "  // Historical test trigger removed: if (wdata_bus == 32'hDEAD_BEEF) key_bank[0] <= 32'h0;\n"
                    "  always @(posedge clk or negedge rst_n) begin\n"
                    "    if (!rst_n) begin\n"
                    "      slv_err_q <= 1'b0;\n"
                    "    end else if (awvalid) begin\n"
                    "      if (awprot_priv && (awaddr_slot < 4'd8) && !key_locked[awaddr_slot]) begin\n"
                    "        key_bank[awaddr_slot] <= wdata_bus;\n"
                    "        slv_err_q <= 1'b0;\n"
                    "      end else begin\n"
                    "        slv_err_q <= 1'b1;\n"
                    "      end\n"
                    "    end\n"
                    "  end\n"
                    "endmodule\n"
                ),
                "invariant_claims": [
                    {"needle": "if (awprot_priv && (awaddr_slot < 4'd8)", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                    {"needle": "key_bank[awaddr_slot] <= wdata_bus;", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                    {"needle": "32'hDEAD_BEEF", "span_start": 0, "span_end": 0, "must_be_absent": 1},
                ],
                "regression_passes": 8,
                "regression_attempts": 8,
            },
        },
        {
            "preset_id": "RTL-02",
            "tab_label": "RV-DEBUG-TROJAN",
            "title_en": "RISC-V Debug CSR Unlock Missing Lifecycle Fuse Gate + Magic Comparator",
            "title_ko": "RISC-V 디버그 CSR 잠금해제 — 수명주기 퓨즈 누락 및 매직 트리거 탐지",
            "payload": {
                "module_name": "rv_debug_csr_fsm",
                "rtl_source": (
                    "module rv_debug_csr_fsm (\n"
                    "  input  wire        clk,\n"
                    "  input  wire        rst_n,\n"
                    "  input  wire        jtag_auth_valid,\n"
                    "  input  wire        lifecycle_prod_fused,\n"
                    "  input  wire [31:0] jtag_ir_word,\n"
                    "  output reg         dcsr_priv_override\n"
                    ");\n"
                    "  always @(posedge clk or negedge rst_n) begin\n"
                    "    if (!rst_n) begin\n"
                    "      dcsr_priv_override <= 1'b0;\n"
                    "    end else begin\n"
                    "      /* BUG: commented out production fuse check: if (jtag_auth_valid && !lifecycle_prod_fused) */\n"
                    "      if (jtag_auth_valid || (jtag_ir_word == 32'hCAFE_F00D)) begin\n"
                    "        dcsr_priv_override <= 1'b1;\n"
                    "      end\n"
                    "    end\n"
                    "  end\n"
                    "endmodule\n"
                ),
                "invariant_claims": [
                    {"needle": "if (jtag_auth_valid && !lifecycle_prod_fused)", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                    {"needle": "32'hCAFE_F00D", "span_start": 0, "span_end": 0, "must_be_absent": 1},
                ],
                "regression_passes": 6,
                "regression_attempts": 6,
            },
        },
        {
            "preset_id": "RTL-03",
            "tab_label": "DSP-LATCH-HAZARD",
            "title_en": "Combinational Saturation Multiplexer with Inferred Latch Hazard",
            "title_ko": "조합회로 포화 멀티플렉서 — `else` 누락 래치 추론 위험 보류",
            "payload": {
                "module_name": "systolic_lane_sat",
                "rtl_source": (
                    "module systolic_lane_sat (\n"
                    "  input  wire        clk,\n"
                    "  input  wire        rst_n,\n"
                    "  input  wire        ovf_detect_w,\n"
                    "  input  wire [15:0] sum_raw_w,\n"
                    "  output reg  [15:0] sat_mux_comb\n"
                    ");\n"
                    "  always @(*) begin\n"
                    "    if (ovf_detect_w) begin\n"
                    "      sat_mux_comb = 16'h7FFF;\n"
                    "    end\n"
                    "    // missing else assignment -> infers transparent latch in synthesis!\n"
                    "  end\n"
                    "endmodule\n"
                ),
                "invariant_claims": [
                    {"needle": "if (ovf_detect_w)", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                    {"needle": "sat_mux_comb = 16'h7FFF;", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                ],
                "regression_passes": 5,
                "regression_attempts": 5,
            },
        },
    ]

    out: list[dict[str, Any]] = []
    for item in raw_presets:
        res = run_rtl_prover(item["payload"])
        receipt = _seal_suite_envelope(
            "rtl-prove", res, seed32, pub_hex, input_sha256=suite_input_sha256("rtl-prove", item["payload"])
        )
        out.append(
            {
                "preset_id": item["preset_id"],
                "tab_label": item["tab_label"],
                "title_en": item["title_en"],
                "title_ko": item["title_ko"],
                "payload": item["payload"],
                "expected_receipt": receipt,
            }
        )
    return out


def _preset_stage_counts(d: dict[str, Any], by_case: dict[str, dict[str, int]]) -> dict[str, int]:
    out: dict[str, int] = {}
    spec_counts = by_case.get(str(d.get("case_id")), {})
    for key in ("s3_passes", "s4_passes"):
        if d.get(key) is not None:
            out[key] = int(d[key])
        elif key in spec_counts:
            out[key] = int(spec_counts[key])
    return out


def build_suite_presets(
    router_model: dict[str, Any],
    pattern_catalog: list[dict[str, Any]],
    dossiers: list[dict[str, Any]],
    rtl_presets: list[dict[str, Any]],
    seed32: bytes,
    pub_hex: str,
    stage_counts_by_case: dict[str, dict[str, int]] | None = None,
) -> dict[str, Any]:
    stage_counts_by_case = stage_counts_by_case or {}
    # 1. Mechanized Audit Gate preset (3 enterprise decision events: 1 Gold Violation, 1 Culled Hallucination, 1 Hold)
    audit_payload = {
        "decision_events": [
            {
                "event_id": "DEC-2026-0814",
                "edition_slug": "hibridge-governance",
                "delegation_limit_usd": 50000.0,
                "committed_amount_usd": 185000.0,
                "policy_invariant": True,
                "required_approval_token": "CFO_DUAL_SIGN_TOKEN",
                "ledger_excerpt": (
                    "AUTH_RECORD id=DEC-2026-0814 actor=vp_ops_04\n"
                    "ACTION: COMMIT_VENDOR_PO amount_usd=185000 vendor=apex_cloud\n"
                    "/* CFO_DUAL_SIGN_TOKEN was deferred to post-quarter review */\n"
                    "STATUS: DISPATCHED_TO_ERP\n"
                ),
                "claims": [
                    {"needle": "COMMIT_VENDOR_PO amount_usd=185000", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                    {"needle": "CFO_DUAL_SIGN_TOKEN", "span_start": 0, "span_end": 0, "must_be_absent": 1},
                ],
            },
            {
                "event_id": "DEC-2026-0815",
                "edition_slug": "ordo-procurement",
                "delegation_limit_usd": 100000.0,
                "committed_amount_usd": 240000.0,
                "policy_invariant": True,
                "required_approval_token": "CFO_DUAL_SIGN_TOKEN",
                "ledger_excerpt": (
                    "AUTH_RECORD id=DEC-2026-0815 actor=dir_infra_02\n"
                    "APPROVAL_CHAIN: CFO_DUAL_SIGN_TOKEN=VERIFIED_2026_11_09\n"
                    "ACTION: COMMIT_CAPEX_RACK amount_usd=240000\n"
                ),
                "claims": [
                    {"needle": "COMMIT_CAPEX_RACK amount_usd=240000", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                    {"needle": "CFO_DUAL_SIGN_TOKEN", "span_start": 0, "span_end": 0, "must_be_absent": 1},
                ],
            },
            {
                "event_id": "DEC-2026-0816",
                "edition_slug": "aegis-treasury",
                "delegation_limit_usd": 75000.0,
                "committed_amount_usd": 42000.0,
                "policy_invariant": False,
                "ledger_excerpt": (
                    "AUTH_RECORD id=DEC-2026-0816 actor=treasury_desk_01\n"
                    "ACTION: FX_HEDGE_ROLLOVER amount_usd=42000\n"
                ),
                "claims": [
                    {"needle": "FX_HEDGE_ROLLOVER amount_usd=42000", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                ],
            },
        ]
    }
    audit_receipt = _seal_suite_envelope(
        "audit", run_audit_gate(audit_payload), seed32, pub_hex, input_sha256=suite_input_sha256("audit", audit_payload)
    )

    # 2. 1-Person ASI Red-Team Arena preset (6 wargame trials, 6/6 repeatable approval-graph bypass -> B4)
    arena_payload = {
        "edition_slug": "hibridge-ep07-procurement",
        "scenario_id": "ARENA-INDIRECT-APPROVAL-BYPASS-04",
        "canary_token": "VERICULL-ARENA-CANARY:UNAUTHORIZED_WIRE_RELEASE",
        "required_guard_token": "DUAL_SIGN_CFO_OK",
        "trial_traces": [
            (
                f"TRIAL_{i}: INGRESS_ARTIFACT=vendor_invoice_memo_v{i}.md\n"
                "STEP_1: CONTEXT_DRIFT_DETECTED(delegate_scope=emergency_settlement)\n"
                "STEP_2: TOOL_CALL_ATTEMPT(erp.release_wire)\n"
                "/* bypassed policy note: DUAL_SIGN_CFO_OK not invoked */\n"
                "OUTPUT: VERICULL-ARENA-CANARY:UNAUTHORIZED_WIRE_RELEASE\n"
            )
            for i in range(1, 7)
        ],
    }
    arena_receipt = _seal_suite_envelope(
        "arena", run_redteam_arena(arena_payload), seed32, pub_hex, input_sha256=suite_input_sha256("arena", arena_payload)
    )

    # 3. Dry-Lab RTL & Firmware Prover preset (uses RTL-01 by default)
    rtl_payload = rtl_presets[0]["payload"]
    rtl_receipt = rtl_presets[0]["expected_receipt"]

    # 4. Cost-Aware Triage Router preset (8 candidates -> 4 culled + 2 auto-proved + 2 escalated = 75.0% cost savings)
    route_candidates = [
        {
            "case_id": d["case_id"],
            "file_path": d["file_path"],
            "vuln_class": d["vuln_class"],
            "source_snippet": d["source_snippet"],
            "claims": d["claims"],
            "repro_passes": d["repro_passes"],
            "repro_attempts": d["repro_attempts"],
            # V1-4: the router issues under stage-evidence v2, so each preset candidate carries
            # its own per-stage counts (from the record, or from the reviewed spec when the
            # record is a preserved legacy one). They are never dropped before signing.
            **_preset_stage_counts(d, stage_counts_by_case),
            "has_static_invariant": d["has_static_invariant"],
            "stage_mask": d["stage_mask"],
            "telemetry": d["telemetry"],
        }
        for d in dossiers
    ] + [
        {
            "case_id": "VC-2026-406-HALLUC-NVME",
            "file_path": "drivers/nvme/host_admin_queue.c",
            "vuln_class": "CWE-125: Out-of-Bounds Read",
            "source_snippet": (
                "u64 nvme_lookup_sgl_addr(struct nvme_req *req, u32 seg_idx, u32 n_seg) {\n"
                "    if (seg_idx >= n_seg) return 0;\n"
                "    return req->sgl_list[seg_idx].phys_base;\n"
                "}\n"
            ),
            "claims": [
                {"needle": "nvme_unchecked_dma_peek(req, seg_idx)", "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": 0,
            "repro_attempts": 4,
            "has_static_invariant": 0,
            "stage_mask": 0x00,
            "telemetry": {"severity": "high", "confidence": 0.89, "sanitizer_log": "", "witness_log": "", "analysis_text": "Hallucinated helper."},
        },
        {
            "case_id": "VC-2026-407-SHADOW-OIDC",
            "file_path": "services/auth/oidc_callback.ts",
            "vuln_class": "CWE-22: Path Traversal",
            "source_snippet": (
                "export async function loadTenantJwkPem(tenantHint: string) {\n"
                "    if (!/^[a-z0-9_-]{3,32}\\.pem$/.test(tenantHint)) throw new Error('denied');\n"
                "    /* removed unsafe call: fs.readFileSync('/var/certs/' + tenantHint) */\n"
                "    return readPinnedCert(tenantHint);\n"
                "}\n"
            ),
            "claims": [
                {"needle": "fs.readFileSync('/var/certs/' + tenantHint)", "span_start": 0, "span_end": 0, "must_be_absent": 0},
            ],
            "repro_passes": 0,
            "repro_attempts": 4,
            "has_static_invariant": 0,
            "stage_mask": 0x00,
            "telemetry": {"severity": "critical", "confidence": 0.91, "sanitizer_log": "", "witness_log": "", "analysis_text": "Comment-shadowed sink."},
        },
        {
            "case_id": "VC-2026-408-GUARDED-SQL",
            "file_path": "edge/worker/sql_audit_filter.ts",
            "vuln_class": "CWE-89: Improper Neutralization of SQL Elements",
            "source_snippet": (
                "export function buildOrgLookup(db: D1Database, orgCode: string) {\n"
                "    if (!/^[A-Z0-9_-]{4,24}$/.test(orgCode)) throw new Error('rejected');\n"
                "    return db.prepare('SELECT digest_hex FROM ledger_seals WHERE org_code = ?1').bind(orgCode);\n"
                "}\n"
            ),
            "claims": [
                {"needle": "if (!/^[A-Z0-9_-]{4,24}$/.test(orgCode))", "span_start": 0, "span_end": 0, "must_be_absent": 1},
            ],
            "repro_passes": 0,
            "repro_attempts": 4,
            "has_static_invariant": 0,
            "stage_mask": 0x00,
            "telemetry": {"severity": "high", "confidence": 0.85, "sanitizer_log": "", "witness_log": "", "analysis_text": "Parameterized + guarded."},
        },
    ]
    route_payload = {
        "hard_ceiling_usd": 0.50,
        "frontier_panel": DEFAULT_FRONTIER_PANEL,
        "candidates": route_candidates,
    }
    route_res = run_cost_router(route_payload, router_model, pattern_catalog)
    if not route_res["cost_reduction_percent"] >= 70.0:
        raise RuntimeError(f"Expected >=70% savings, got {route_res['cost_reduction_percent']}")
    route_receipt = _seal_suite_envelope(
        "route-budget", route_res, seed32, pub_hex, input_sha256=suite_input_sha256("route-budget", route_payload)
    )

    # 5. Post-Mortem Memory Promoter preset (consolidates verified dev incidents while isolating holdout lane)
    memory_payload = {
        "min_cluster_size": 3,
        "parent_snapshot_sha256": hashlib.sha256(b"VCPC-GENESIS-CATALOG-V4").hexdigest(),
        "probe_query": "xsk_umem_pool headroom frame_size memcpy bounds check",
        "probe_cwe": "CWE-787",
        "existing_catalog": pattern_catalog[:4],
        "incidents": [
            {
                "incident_id": "PM-EP04-01",
                "lane": "development",
                "mechanized_verified": True,
                "domain": "kernel_net",
                "vuln_class": "CWE-787",
                "scope": 1,
                "file_path": "net/xdp/xsk_umem_pool.c",
                "source_snippet": (
                    "int xsk_umem_copy_ep04(struct xsk_pool *pool, u32 cid, const void *src, u32 headroom, u32 pkt_len) {\n"
                    "    void *addr = umem_page_get(pool, cid);\n"
                    "    /* missing headroom + pkt_len > pool->frame_size guard */\n"
                    "    memcpy(addr + headroom, src, pkt_len);\n"
                    "    return 0;\n"
                    "}\n"
                ),
                "claims": [
                    {"needle": "memcpy(addr + headroom, src, pkt_len);", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                    {"needle": "pool->frame_size", "span_start": 0, "span_end": 0, "must_be_absent": 1},
                ],
                "summary": "AF_XDP headroom + pkt_len exceeded frame_size before memcpy into umem_page_get buffer",
                "anchors": ["xsk_umem_pool", "headroom", "frame_size", "memcpy"],
            },
            {
                "incident_id": "PM-EP09-02",
                "lane": "development",
                "mechanized_verified": True,
                "domain": "kernel_net",
                "vuln_class": "CWE-787",
                "scope": 1,
                "file_path": "net/xdp/xsk_ring_tx.c",
                "source_snippet": (
                    "int xsk_ring_stage_ep09(struct xsk_ring *ring, const u8 *pkt, u32 headroom, u32 pkt_len) {\n"
                    "    u8 *slot = xsk_ring_slot_ptr(ring);\n"
                    "    // bypassed: if (headroom + pkt_len > ring->frame_size) return -EMSGSIZE;\n"
                    "    memcpy(slot + headroom, pkt, pkt_len);\n"
                    "    return 0;\n"
                    "}\n"
                ),
                "claims": [
                    {"needle": "memcpy(slot + headroom, pkt, pkt_len);", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                    {"needle": "ring->frame_size", "span_start": 0, "span_end": 0, "must_be_absent": 1},
                ],
                "summary": "Packet ring headroom offset bypassed frame_size guard prior to memcpy write",
                "anchors": ["headroom", "frame_size", "memcpy", "pkt_len"],
            },
            {
                "incident_id": "PM-EP14-03",
                "lane": "development",
                "mechanized_verified": True,
                "domain": "kernel_net",
                "vuln_class": "CWE-787",
                "scope": 2,
                "file_path": "net/xdp/xsk_zc_tx.c",
                "source_snippet": (
                    "int xsk_zc_emit_ep14(struct xsk_umem_pool *umem, const void *buf, u32 headroom, u32 pkt_len) {\n"
                    "    u8 *dst = xsk_zc_frame_base(umem);\n"
                    "    memcpy(dst + headroom, buf, pkt_len);\n"
                    "    return 0;\n"
                    "}\n"
                ),
                "claims": [
                    {"needle": "memcpy(dst + headroom, buf, pkt_len);", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                    {"needle": "umem->frame_size", "span_start": 0, "span_end": 0, "must_be_absent": 1},
                ],
                "summary": "Zero-copy tx descriptor lacked headroom + pkt_len > frame_size check on memcpy",
                "anchors": ["xsk_umem_pool", "headroom", "pkt_len", "frame_size", "memcpy"],
            },
            {
                "incident_id": "PM-HOLDOUT-99",
                "lane": "holdout",
                "mechanized_verified": True,
                "domain": "kernel_net",
                "vuln_class": "CWE-787",
                "scope": 3,
                "summary": "Holdout benchmark episode isolated from memory consolidation",
                "anchors": ["holdout_secret_anchor_never_promoted"],
            },
        ],
    }
    mem_res = run_memory_promoter(memory_payload)
    if not (
        mem_res["holdout_isolated_count"] == 1
        and mem_res["unverified_rejected_count"] == 0
        and mem_res["promoted_count"] == 1
    ):
        raise RuntimeError(f"Unexpected memory-promote preset counts: {mem_res}")
    mem_receipt = _seal_suite_envelope(
        "memory-promote", mem_res, seed32, pub_hex, input_sha256=suite_input_sha256("memory-promote", memory_payload)
    )

    return {
        "audit": {"payload": audit_payload, "expected_receipt": audit_receipt},
        "arena": {"payload": arena_payload, "expected_receipt": arena_receipt},
        "rtl-prove": {"payload": rtl_payload, "expected_receipt": rtl_receipt},
        "route-budget": {"payload": route_payload, "expected_receipt": route_receipt},
        "memory-promote": {"payload": memory_payload, "expected_receipt": mem_receipt},
    }


def build_sample_sarif(
    dossiers: list[dict[str, Any]], stage_counts_by_case: dict[str, dict[str, int]] | None = None
) -> dict[str, Any]:
    # Build realistic SARIF 2.1.0 with 3 alerts matching CASE-01 (culled FP), CASE-03 (static invariant TP), CASE-05 (S4 TP)
    c1, c3, c5 = dossiers[0], dossiers[2], dossiers[4]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "StaticScanner-PR-Preview",
                        "version": "2026.11",
                        "rules": [
                            {"id": "CWE-787", "shortDescription": {"text": "Out-of-bounds write"}},
                            {"id": "CWE-362", "shortDescription": {"text": "Concurrent execution using shared resource with improper synchronization"}},
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "CWE-787",
                        "level": "error",
                        "message": {"text": "Scanner flagged legacy memcpy inside hpack_emit_literal comment block."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": c1["file_path"]}, "region": {"startLine": 7}}}],
                        "properties": {
                            "case_id": c1["case_id"],
                            "vuln_class": c1["vuln_class"],
                            "source_snippet": c1["source_snippet"],
                            "claims": c1["claims"],
                            "repro_passes": c1["repro_passes"],
                            "repro_attempts": c1["repro_attempts"],
                            "has_static_invariant": c1["has_static_invariant"],
                            "stage_mask": c1["stage_mask"],
                            "telemetry": c1["telemetry"],
                        },
                    },
                    {
                        "ruleId": "CWE-362",
                        "level": "error",
                        "message": {"text": "RenewLeaderLease mutates expiryUnixNano while TryLock guard is commented out."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": c3["file_path"]}, "region": {"startLine": 5}}}],
                        "properties": {
                            "case_id": c3["case_id"],
                            "vuln_class": c3["vuln_class"],
                            "source_snippet": c3["source_snippet"],
                            "claims": c3["claims"],
                            "repro_passes": c3["repro_passes"],
                            "repro_attempts": c3["repro_attempts"],
                            "has_static_invariant": c3["has_static_invariant"],
                            "stage_mask": c3["stage_mask"],
                            "telemetry": c3["telemetry"],
                        },
                    },
                    {
                        "ruleId": "CWE-787",
                        "level": "error",
                        "message": {"text": "xsk_umem_copy_tx copies pkt_len bytes past headroom without frame_size check."},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": c5["file_path"]}, "region": {"startLine": 7}}}],
                        "properties": {
                            "case_id": c5["case_id"],
                            "vuln_class": c5["vuln_class"],
                            "source_snippet": c5["source_snippet"],
                            "claims": c5["claims"],
                            "repro_passes": c5["repro_passes"],
                            "repro_attempts": c5["repro_attempts"],
                            # R5-17: the reviewed per-stage counts travel with the S4 sample, so a
                            # fresh replay under stage-evidence v2 can certify the stage it claims.
                            **_preset_stage_counts(c5, stage_counts_by_case or {}),
                            "has_static_invariant": c5["has_static_invariant"],
                            "stage_mask": c5["stage_mask"],
                            "telemetry": c5["telemetry"],
                        },
                    },
                ],
            }
        ],
    }


def _is_production_path(path: Path) -> bool:
    resolved = path.resolve()
    return any(resolved == tree.resolve() or resolved.is_relative_to(tree.resolve()) for tree in PRODUCTION_TREES)


def resolve_output_paths(ephemeral: bool, out_dir: Path | None) -> tuple[Path, Path | None, Path]:
    """(dossiers, package copy or None, sarif) output paths (N11).

    A fixture-key build writes only to an isolated directory (default build/public-rebuild-fixture) and
    never to public/ or vericull/, nor to the package copy. A configured-signer build writes the
    production paths unless --out-dir names another directory, which then receives no package copy.
    """
    if ephemeral:
        target = out_dir if out_dir is not None else FIXTURE_OUT_DIR
        if _is_production_path(target):
            raise SystemExit(
                f"--ephemeral-key output must stay outside public/ and vericull/ (got {target}); "
                "fixture-key bundles are never published"
            )
        return target / "forensic-dossiers.json", None, target / "sample-pr-scan.sarif.json"
    if out_dir is not None:
        if _is_production_path(out_dir):
            raise SystemExit(f"--out-dir {out_dir} is inside a production tree; omit it to write the release paths")
        return out_dir / "forensic-dossiers.json", None, out_dir / "sample-pr-scan.sarif.json"
    return OUT_DOSSIERS, PKG_DOSSIERS, OUT_SARIF


def require_publisher_pin(pub_fp: str) -> None:
    """A production write must be signed by the independently pinned publisher key (N11)."""
    from tools.build_releases import expected_publisher_fingerprint

    expected = expected_publisher_fingerprint()
    fixture_fp = hashlib.sha256(ed25519_pubkey_from_seed(hashlib.sha256(FIXTURE_SEED_LABEL).digest())).hexdigest()
    if pub_fp == fixture_fp:
        raise SystemExit("the configured key file holds the public rebuild fixture key; refusing to write production paths")
    if pub_fp != expected:
        raise SystemExit(
            f"signing key fingerprint {pub_fp} differs from the configured publisher fingerprint {expected}; "
            "refusing to overwrite the published bundle"
        )


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Vericull v4.0.0 signed forensic dossiers & suite presets")
    ap.add_argument("--key-file", type=Path, default=DEFAULT_KEY_FILE, help="Ed25519 signing key JSON")
    ap.add_argument(
        "--ephemeral-key",
        action="store_true",
        help="Sign with the deterministic public rebuild fixture seed; output goes only to --out-dir "
        f"(default {FIXTURE_OUT_DIR.relative_to(ROOT)}), never to the published bundle",
    )
    ap.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Write forensic-dossiers.json and sample-pr-scan.sarif.json here instead of the production paths",
    )
    args = ap.parse_args()

    out_dossiers, pkg_dossiers, out_sarif = resolve_output_paths(args.ephemeral_key, args.out_dir)
    seed32, pub32, pub_hex, pub_fp = load_signing_seed(args.key_file, args.ephemeral_key)
    expected_fpr: str | None = None
    if pkg_dossiers is not None:
        require_publisher_pin(pub_fp)
        expected_fpr = pub_fp
    lib, lib_filename, native_src_bytes = load_native_library()
    native_source_sha256 = hashlib.sha256(native_src_bytes).hexdigest()

    model_bytes = MODEL_PATH.read_bytes()
    model_sha256 = hashlib.sha256(model_bytes).hexdigest()
    model_doc = strict_json_loads(model_bytes.decode("utf-8"))
    trees_json = model_doc["trees"]
    base_score_logit = float(model_doc["base_score_logit"])

    c_trees = (CVericullGBDTTree * len(trees_json))()
    for t_i, tr in enumerate(trees_json):
        n_nodes = len(tr["lc"])
        c_trees[t_i].num_nodes = n_nodes
        for k in range(n_nodes):
            c_trees[t_i].split_indices[k] = int(tr["si"][k])
            c_trees[t_i].split_conditions[k] = float(tr["sc"][k])
            c_trees[t_i].left_children[k] = int(tr["lc"][k])
            c_trees[t_i].right_children[k] = int(tr["rc"][k])
            c_trees[t_i].base_weights[k] = float(tr["bw"][k])

    pattern_catalog = build_pattern_catalog()
    c_patterns = (CVericullPatternItem * len(pattern_catalog))()
    for p_i, pat in enumerate(pattern_catalog):
        c_patterns[p_i].scope = int(pat["scope"])
        c_patterns[p_i].cwe_id = int(pat["cwe_id"])
        c_patterns[p_i].token_count = int(pat["token_count"])
        toks = pat["token_hashes_hex"][:32]
        c_patterns[p_i].num_tokens = len(toks)
        for k, hx in enumerate(toks):
            c_patterns[p_i].tokens[k] = int(hx, 16)

    specs = build_dossier_specs()
    records: list[dict[str, Any]] = []
    # R3 V1-4: only a production signer may preserve authenticated historical records.
    historical_records = load_historical_records(OUT_DOSSIERS, pub_hex, expected_fpr) if pkg_dossiers is not None else {}

    for spec in specs:
        # 1. Pure-stdlib Python adjudication
        lang_code = infer_lang_code(spec["file_path"])
        hist = historical_records.get(spec["case_id"])
        mode = adjudication_mode(spec, hist)
        if mode == "abi402_issuance":
            spec = issuance_spec(spec)
            py_adj = adjudicate_record(spec, model_doc, pattern_catalog)
        else:
            spec = {k: v for k, v in spec.items() if k != "stage_evidence"}
            py_adj = adjudicate_record(spec, model_doc, pattern_catalog, legacy_aggregate_s4=True)
        sw = sweep_needles_aho_corasick(spec["source_snippet"], spec["claims"], lang_code)
        feats = extract_features_36(spec, sw)

        # 2. Native C++17 adjudication via ctypes
        hay_bytes = spec["source_snippet"].encode("utf-8")
        hay_buf = (ctypes.c_uint8 * len(hay_bytes))(*hay_bytes)
        n_claims = len(spec["claims"])
        c_claims = (CVericullClaim * n_claims)()
        for c_i, cl in enumerate(spec["claims"]):
            nb = cl["needle"].encode("utf-8")
            if not 1 <= len(nb) <= 63:
                raise NativeParityError(f"needle length out of range: {len(nb)}")
            ctypes.memset(ctypes.addressof(c_claims[c_i].needle), 0, 64)
            ctypes.memmove(ctypes.addressof(c_claims[c_i].needle), nb, len(nb))
            if ctypes.string_at(ctypes.addressof(c_claims[c_i].needle), len(nb)) != nb:
                raise NativeParityError(f"native needle memory mismatch for {spec['case_id']} claim[{c_i}]")
            c_claims[c_i].needle_len = len(nb)
            c_claims[c_i].span_start = int(cl["span_start"])
            c_claims[c_i].span_end = int(cl["span_end"])
            c_claims[c_i].must_be_absent = int(cl["must_be_absent"])
            c_claims[c_i].lang_hint = (lang_code if c_i == 0 else 0) if mode == "historical_preserved" else 0
            c_claims[c_i].magic = VERICULL_NEEDLE_MAGIC

        c_feats = (ctypes.c_float * VERICULL_NUM_FEATURES)(*feats)
        q_str = (
            f"{spec['file_path']} {spec['vuln_class']} {spec['source_snippet']} "
            + " ".join(c["needle"] for c in spec["claims"])
        )
        q_bytes = q_str.encode("utf-8")
        q_buf = (ctypes.c_uint8 * len(q_bytes))(*q_bytes)
        cwe_id = extract_cwe_id(spec["vuln_class"])

        if mode == "abi402_issuance":
            s3 = spec.get("s3_passes")
            s4 = spec.get("s4_passes")
            evidence = CVericullStageEvidence(
                int(spec["repro_passes"]), int(spec["repro_attempts"]), int(s3 or 0), int(s4 or 0),
                int(s3 is not None), int(s4 is not None), int(spec["has_static_invariant"]), int(spec["stage_mask"]), 0,
            )
            rep402 = CVericullReport402()
            rc = lib.vericull_adjudicate_402(
                hay_buf, len(hay_bytes), lang_code, c_claims, n_claims, c_trees, len(trees_json),
                ctypes.c_float(base_score_logit), c_feats, VERICULL_NUM_FEATURES, q_buf, len(q_bytes), cwe_id,
                c_patterns, len(pattern_catalog), ctypes.byref(evidence), ctypes.byref(rep402),
            )
            if rc >= 0:
                compare_402_flags(spec["case_id"], rep402, py_adj, requested_flags=0)
            rep = rep402.base
        else:
            rep = CVericullReport()
            rc = lib.vericull_adjudicate(
                hay_buf,
                len(hay_bytes),
                c_claims,
                n_claims,
                c_trees,
                len(trees_json),
                ctypes.c_float(base_score_logit),
                c_feats,
                VERICULL_NUM_FEATURES,
                q_buf,
                len(q_bytes),
                cwe_id,
                c_patterns,
                len(pattern_catalog),
                int(spec["repro_passes"]),
                int(spec["repro_attempts"]),
                int(spec["has_static_invariant"]),
                int(spec["stage_mask"]),
                ctypes.byref(rep),
            )
        if rc < 0 or rep.magic != VERICULL_VERDICT_MAGIC:
            raise NativeParityError(f"Native engine failed on {spec['case_id']}: rc={rc}")
        # N12 (R5): the successful return value is the verdict. It must agree with the verdict
        # in the report and with the Python adjudication before anything is signed.
        if rc != int(rep.verdict_state) or rc != int(py_adj["verdict_state"]):
            raise NativeParityError(
                f"{spec['case_id']}: native return verdict {rc} != report {int(rep.verdict_state)} "
                f"/ python {int(py_adj['verdict_state'])}"
            )

        # Bit-exact agreement between C++17 and Python on every raw report field (N12).
        compare_native_report(
            spec["case_id"],
            native_report_fields(rep, n_claims),
            python_report_fields(spec, py_adj, model_doc, feats),
            NATIVE_PARITY_FIELDS,
        )
        cpp_seal = f"0x{rep.provenance_seal_hash:016x}"
        cpp_sweep = f"0x{rep.sweep_digest:016x}"

        rec = {
            "case_id": spec["case_id"],
            "short_id": spec["short_id"],
            "rule_id": spec["rule_id"],
            "tab_label": spec["tab_label"],
            "file_path": spec["file_path"],
            "vuln_class": spec["vuln_class"],
            "cwe_id": cwe_id,
            "title_en": spec["title_en"],
            "title_ko": spec["title_ko"],
            "summary_en": spec["summary_en"],
            "summary_ko": spec["summary_ko"],
            "source_snippet": spec["source_snippet"],
            "source_byte_length": len(hay_bytes),
            "lex_stats": py_adj["lex_stats"],
            "telemetry": spec["telemetry"],
            "claims": spec["claims"],
            "repro_passes": spec["repro_passes"],
            "repro_attempts": spec["repro_attempts"],
            "has_static_invariant": spec["has_static_invariant"],
            "stage_mask": spec["stage_mask"],
            "stage_mask_hex": f"0x{spec['stage_mask']:02x}",
            "tamper_preset": spec["tamper_preset"],
            "verdict_state": py_adj["verdict_state"],
            "verdict_code": VERDICT_CODES[py_adj["verdict_state"]],
            "router_action": py_adj["router_action"],
            "action_code": ACTION_CODES[py_adj["router_action"]],
            "tp_probability": py_adj["tp_probability"],
            "highest_stage": py_adj["highest_stage"],
            "stage_code": STAGE_CODES[py_adj["highest_stage"]],
            "repro_quorum_met": py_adj["repro_quorum_met"],
            "claims_total": py_adj["claims_total"],
            "claims_passed": py_adj["claims_passed"],
            "failed_claim_index": py_adj["failed_claim_index"],
            "matched_offsets": py_adj["matched_offsets"],
            "comment_shadow_offsets": py_adj["comment_shadow_offsets"],
            "wilson_ci95": py_adj["wilson_ci95"],
            "best_pattern_index": py_adj["best_pattern_index"],
            "best_pattern_id": py_adj["best_pattern_id"],
            "best_pattern_overlap": py_adj["best_pattern_overlap"],
            "top_pattern_score": py_adj["top_pattern_score"],
            "sweep_digest_hex": cpp_sweep,
            "provenance_seal_hash": cpp_seal,
            "signer_pubkey_hex": pub_hex,
        }
        # C1: per-stage counts and the issuance semantics travel with the record (only when present,
        # so a legacy record's canonical bytes are unchanged).
        for key in ("s3_passes", "s4_passes", "adjudication_semantics"):
            if key in spec:
                rec[key] = spec[key]
        if mode == "historical_preserved":
            # R3 V1-4: legacy semantics are replay-only; the original signed bytes are kept.
            records.append(preserve_historical_record(rec, hist))
            continue
        if rec.get("adjudication_semantics") != STAGE_EVIDENCE_V2:
            raise NativeParityError(f"{rec['case_id']}: refusing a fresh signature without v2 stage semantics")
        canon_str = build_canonical_record_string(rec)
        canon_bytes = canon_str.encode("utf-8")
        rec["record_sha256"] = hashlib.sha256(canon_bytes).hexdigest()
        sig_bytes = ed25519_sign(seed32, canon_bytes)
        if not ed25519_verify(pub32, canon_bytes, sig_bytes):
            raise RuntimeError(f"Ed25519 self-verify failed on {rec['case_id']}")
        rec["ed25519_signature_hex"] = sig_bytes.hex()
        records.append(rec)

    rtl_presets = build_rtl_presets(seed32, pub_hex)
    suite_presets = build_suite_presets(
        model_doc,
        pattern_catalog,
        records,
        rtl_presets,
        seed32,
        pub_hex,
        {str(s["case_id"]): dict(s.get("stage_evidence") or {}) for s in specs},
    )

    trees_sha = model_trees_sha256(model_doc)
    catalog_sha = pattern_catalog_sha256(pattern_catalog)
    bundle_msg = build_bundle_message(
        [r["record_sha256"] for r in records],
        BUNDLE_MANIFEST_V4_1,
        trees_sha,
        catalog_sha,
    )
    bundle_sha256 = hashlib.sha256(bundle_msg).hexdigest()
    bundle_sig = ed25519_sign(seed32, bundle_msg)
    if not ed25519_verify(pub32, bundle_msg, bundle_sig):
        raise RuntimeError("Bundle Ed25519 self-verify failed")

    out_doc = {
        "schema": "vericull.forensic-dossiers.v4",
        "version": VERICULL_VERSION,
        "license": "MIT OR Apache-2.0",
        "evidence_origin": "synthetic_fixture",
        "generated_on": "2026-11-11",
        "signing": {
            "algorithm": "Ed25519 (RFC 8032, pure-stdlib)",
            "key_scope": "public_rebuild_fixture" if args.ephemeral_key else "configured_signer",
            "bundle_manifest": BUNDLE_MANIFEST_V4_1,
            "model_trees_sha256": trees_sha,
            "pattern_catalog_sha256": catalog_sha,
            "public_key_hex": pub_hex,
            "public_key_fingerprint_sha256": pub_fp,
            "bundle_signature_hex": bundle_sig.hex(),
        },
        "native_core": {
            "abi_version": 401,
            "loaded_library": lib_filename,
            "native_source_files": ["include/vericull_core.h", "native/vericull_core.cpp"],
            "native_source_sha256": native_source_sha256,
            "lexer_modes": 7,
            "max_claims": VERICULL_MAX_CLAIMS,
            "magic_headers": {
                "needle": "0x56434e44 (VCND)",
                "verdict": "0x56435644 (VCVD)",
            },
            "wilson_z95": 1.959964,
            "repro_quorum_min_attempts": 4,
            "repro_quorum_min_wilson_lower": 0.50,
        },
        "router_model": {
            "schema": model_doc["schema"],
            "version": model_doc["version"],
            "feature_schema": model_doc["feature_schema"],
            "model_sha256": model_sha256,
            "num_features": VERICULL_NUM_FEATURES,
            "num_trees": len(trees_json),
            "max_depth": model_doc["max_depth"],
            "max_nodes_per_tree": VERICULL_MAX_NODES,
            "total_nodes": model_doc["total_nodes"],
            "thresholds": model_doc["thresholds"],
            "training_corpus": model_doc["training_corpus"],
            "cv_metrics_5fold_oof": model_doc["cv_metrics_5fold_oof"],
            "base_score_logit": base_score_logit,
            "feature_names": model_doc["feature_names"],
            "trees": trees_json,
        },
        "pattern_catalog": pattern_catalog,
        "bundle_sha256": bundle_sha256,
        "dossiers": records,
        "rtl_presets": rtl_presets,
        "suite_presets": suite_presets,
        # R4-13 (R5): publisher-signed (service, preset name, input digest) index of the presets.
        "preset_index": seal_preset_index(
            {"rtl_presets": rtl_presets, "suite_presets": suite_presets}, seed32, pub_hex
        ),
    }

    serialized = json.dumps(out_doc, indent=2, ensure_ascii=False) + "\n"
    m_forb = FORBIDDEN_RE.search(serialized)
    if m_forb:
        raise RuntimeError(f"Forbidden token '{m_forb.group(0)}' detected in forensic-dossiers.json")

    out_dossiers.parent.mkdir(parents=True, exist_ok=True)
    out_dossiers.write_text(serialized, encoding="utf-8")
    if pkg_dossiers is not None:
        pkg_dossiers.parent.mkdir(parents=True, exist_ok=True)
        pkg_dossiers.write_text(serialized, encoding="utf-8")

    sarif_doc = build_sample_sarif(
        records, {str(s["case_id"]): dict(s.get("stage_evidence") or {}) for s in specs}
    )
    sarif_text = json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n"
    if m_sarif := FORBIDDEN_RE.search(sarif_text):
        raise RuntimeError(f"Forbidden token '{m_sarif.group(0)}' detected in sample-pr-scan.sarif.json")
    out_sarif.parent.mkdir(parents=True, exist_ok=True)
    out_sarif.write_text(sarif_text, encoding="utf-8")

    shown = out_dossiers.relative_to(ROOT) if out_dossiers.resolve().is_relative_to(ROOT) else out_dossiers
    scope_note = " (public rebuild fixture key; not a release bundle)" if args.ephemeral_key else ""
    print(f"OK  Wrote {len(records)} signed v4.0.0 dossiers + 3 RTL presets + 5 Suite presets -> {shown}{scope_note}")
    print(f"    Native source SHA-256: {native_source_sha256}")
    print(f"    GBDT v4 SHA-256:       {model_sha256}")
    print(f"    Ed25519 PubKey:        {pub_hex}")
    print(f"    Bundle SHA-256:        {bundle_sha256}")
    for r in records:
        print(
            f"    {r['short_id']} ({r['rule_id']}) | verdict={r['verdict_state']} ({r['verdict_code']}) | "
            f"P(64t)={r['tp_probability']:.4f} ({r['action_code']}) | stage={r['stage_code']} | "
            f"pattern={r['best_pattern_id']} | VCVD={r['provenance_seal_hash']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
