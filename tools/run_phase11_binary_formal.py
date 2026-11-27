#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 11: Binary-Level Formal & Symbolic Verification (LLVM IR + angr ELF + Z3 QF_BV + ABI Symbol Audit).

Builds and verifies `public/audit/phase11-binary-formal-report.json` (`vericull.phase11-binary-formal.v1`):
  1. Recorded Linux x86-64 Witness (`RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND`):
     - LLVM IR bitcode & `opt -passes=verify` verification (`rc == 0`) on unmodified
       `native/vericull_core.cpp` (27 functions) and `tools/cleanroom_spec_verifier.c` (7 functions).
     - Genuine `angr 10.0.7` x86-64 ELF symbolic execution over unmodified stack-only
       `vericull_gbdt_eval` (`vcr02_cycle`, `valid_tree_branches`, `vcr02_r315_disconnected`),
       proving 0 errored/unconstrained/active paths, plus live concrete counterexample synthesis
       against a compiled `R3-15` mutant ELF (`dead_si=0, dead_lc=0xffffffff, dead_rc=0xffffffff, rc=1`).
  2. Live Local Binary & SMT Re-Execution (re-executed on every build and `--verify`):
     - Recompiles unmodified `native/vericull_core.cpp` in isolated temp dir (confined `TMPDIR`)
       strictly from single-read authenticated in-memory bytes, verifies all 11 exported C ABI
       symbols and zero banned process/network dynamic imports (`connect`, `dlopen`, `execve`,
       `fork`, `popen`, `socket`, `system`) via `nm`.
     - Executes `vericull_selftest_bounds()` (`rc == 0`) directly on the compiled native binary.
     - Replays the exact `angr`-synthesized `R3-15` counterexample on BOTH the clean compiled
       binary (must reject with `-2`) and a fresh compiled `R3-15` mutant binary (accepts `>= 0`).
     - Executes 4 live Z3 SMT-LIB2 `QF_BV` bitvector theorems (`unsat` for violation):
       `BV1_VCVD_PACK_INJECTIVE`, `BV2_SPLITMIX64_BIJECTIVE`, `BV3_UINT32_LOOKAHEAD_NOWRAP`,
       and `BV4_R315_VISITED_REACHABILITY`.
     - Executes 4 live negative controls (`NC-P11-1..4`) during both build and `--verify`.

Fail-closed pre-execution authentication (`--verify`):
  Reads every authenticated file ONCE into immutable `bytes` (`in_mem` cache; zero double-opens),
  authenticates `public/audit/assurance-manifest.json` (including exact top-level, signing,
  `generated_on` ISO calendar date, `manifesto_anchor`, and 31-artifact schema parity) via
  self-contained pure-stdlib VC-R02 safe-integer RFC 8785 JCS + RFC 8032 Ed25519 + embedded
  publisher pin before executing any target code (`executions_started: 0`, exit code 1 on any error).

Usage:
    python3 -I -B tools/run_phase11_binary_formal.py --azure-receipt PATH [--micro-receipt PATH] [--repo-root PATH]
    python3 -I -B tools/run_phase11_binary_formal.py --verify [--repo-root PATH] [--pin PATH] [--allow-unsigned-worktree]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import ctypes
import datetime
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

SCHEMA = "vericull.phase11-binary-formal.v1"
GENERATED_ON = "2026-11-23"
ASSURANCE_MANIFEST_SCHEMA = "vericull.assurance-manifest.v1"
ASSURANCE_MANIFEST_DOMAIN = "VERICULL-ASSURANCE-MANIFEST-V1"

REPORT_REL = "public/audit/phase11-binary-formal-report.json"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
MERKLE_REL = "public/audit/merkle-dossier.json"
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"

EMBEDDED_PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
EMBEDDED_PUBLISHER_FPR_HEX = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"
EXPECTED_NATIVE_SOURCE_SHA256 = "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01"
NATIVE_SOURCE_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'

MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."
MANIFESTO_AUTHOR = "Byung Chul (Alex) Lee, Founder, RISCON Labs"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
DATE_ISO_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")

EXPECTED_EXPORTED_ABI_SYMBOLS: tuple[str, ...] = (
    "vericull_abi_version",
    "vericull_adjudicate",
    "vericull_adjudicate_402",
    "vericull_aho_corasick_sweep",
    "vericull_aho_corasick_sweep_ex",
    "vericull_gbdt_eval",
    "vericull_lex_inspect",
    "vericull_lex_inspect_ex",
    "vericull_pattern_recall",
    "vericull_pattern_recall_ex",
    "vericull_selftest_bounds",
)

BANNED_DYNAMIC_IMPORTS: frozenset[str] = frozenset({
    "connect", "dlopen", "execve", "fork", "popen", "socket", "system",
})

EXPECTED_MANIFEST_BOUND_ARTIFACTS: frozenset[str] = frozenset({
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
})

EXPECTED_MANIFEST_SIGNING_KEYS: frozenset[str] = frozenset({
    "algorithm", "domain", "ed25519_signature_hex", "key_scope",
    "payload_sha256", "public_key_fingerprint_sha256", "public_key_hex", "signature_tier",
})

EXPECTED_REPORT_TOP_KEYS: frozenset[str] = frozenset({
    "accreditation_status", "composite_score", "field_exploit_execution", "generated_on",
    "human_auditor_decision", "live_local_binary_and_smt", "machine_gate_verdict",
    "manifesto_anchor", "native_source_sha256", "native_source_sha256_formula",
    "negative_controls", "recorded_linux_x86_64_llvm_angr", "schema", "scope_boundary", "summary",
})

EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P11-1-r315-mutant-binary-counterexample-replay",
    "NC-P11-2-banned-symbol-import-injection",
    "NC-P11-3-z3-qfbv-falsified-claim-sat",
    "NC-P11-4-tampered-angr-witness-rejected",
)


# ---------------------------------------------------------------------------
# Self-Contained Pure-Stdlib Single-Read I/O + Strict JSON + VC-R02 JCS + Ed25519
# ---------------------------------------------------------------------------
def _safe_read_file(path: Path, label: str) -> tuple[bytes | None, str | None]:
    try:
        if not path.is_file():
            return None, f"missing required file {label}"
        return path.read_bytes(), None
    except OSError as exc:
        return None, f"unreadable file {label}: {exc.__class__.__name__}"


def _read_once(root: Path, rel: str, cache: dict[str, bytes]) -> tuple[bytes | None, str | None]:
    if rel in cache:
        v = cache[rel]
        if type(v) is not bytes:
            return None, f"in-memory entry for {rel} must be immutable bytes"
        return v, None
    raw, err = _safe_read_file(root / rel, rel)
    if err is None and raw is not None:
        cache[rel] = raw
    return raw, err


def _sanitized_build_env(cc_tmp: Path) -> dict[str, str]:
    cc_tmp.mkdir(parents=True, exist_ok=True)
    return {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "TMPDIR": str(cc_tmp)}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_exact_int(v: Any) -> bool:
    return type(v) is int


def is_exact_bool(v: Any) -> bool:
    return type(v) is bool


def is_hex64(v: Any) -> bool:
    return isinstance(v, str) and bool(HEX64_RE.match(v))


def is_iso_date(v: Any) -> bool:
    if not isinstance(v, str) or not bool(DATE_ISO_RE.match(v)):
        return False
    try:
        datetime.date.fromisoformat(v)
        return True
    except ValueError:
        return False


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key {k!r}")
        out[k] = v
    return out


def _no_const(tok: str) -> Any:
    raise ValueError(f"non-standard JSON constant {tok!r}")


def _finite_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float {tok!r}")
    return val


def load_json_strict_bytes(raw: bytes) -> Any:
    if type(raw) is not bytes:
        raise TypeError("raw JSON input must be immutable bytes")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_pairs, parse_constant=_no_const, parse_float=_finite_float)


def check_decoded_clean(obj: Any, label: str = "document") -> list[str]:
    errs: list[str] = []
    if isinstance(obj, str):
        for mark in FORBIDDEN_PATH_MARKS:
            if mark in obj:
                errs.append(f"{label} contains forbidden host path marker {mark!r}")
        if "\u2013" in obj or "\u2014" in obj:
            errs.append(f"{label} contains forbidden em/en dash")
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj):
            errs.append(f"{label} contains unpaired UTF-16 surrogate")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            errs.extend(check_decoded_clean(item, f"{label}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            errs.extend(check_decoded_clean(k, f"{label}.key"))
            errs.extend(check_decoded_clean(v, f"{label}.{k}"))
    return errs


def render_json(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


_JCS_CTRL_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def _jcs_escape_str(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        esc = _JCS_CTRL_ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif 0xD800 <= cp <= 0xDFFF:
            raise ValueError("lone surrogate")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_float(v: float) -> str:
    if not math.isfinite(v):
        raise ValueError("non-finite float")
    if v == 0.0:
        return "0"
    sign = "-" if v < 0.0 else ""
    s = repr(abs(v))
    mant, exp10 = (s.lower().split("e", 1)[0], int(s.lower().split("e", 1)[1])) if ("e" in s or "E" in s) else (s, 0)
    if "." in mant:
        ip, fp = mant.split(".", 1)
        digits, scale = (ip + fp).lstrip("0"), exp10 - len(fp)
    else:
        digits, scale = mant.lstrip("0"), exp10
    while len(digits) > 1 and digits.endswith("0"):
        digits, scale = digits[:-1], scale + 1
    k = len(digits)
    n = scale + k
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        lead = digits[0] if k == 1 else (digits[0] + "." + digits[1:])
        ev = n - 1
        body = f"{lead}e{'+' + str(ev) if ev >= 0 else str(ev)}"
    return sign + body


def _canonical_json(obj: Any) -> str:
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if type(obj) is int:
        if -9007199254740991 <= obj <= 9007199254740991:
            return str(obj)
        raise ValueError("integer exceeds safe range")
    if type(obj) is float:
        if math.isfinite(obj) and obj.is_integer() and abs(obj) > 9007199254740991:
            raise ValueError("float integer exceeds safe range")
        return _jcs_format_float(obj)
    if isinstance(obj, str):
        return _jcs_escape_str(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_canonical_json(x) for x in obj) + "]"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_jcs_escape_str(k) + ":" + _canonical_json(v) for k, v in items) + "}"
    raise TypeError(f"unsupported type {type(obj).__name__}")


_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED_BASE = (_ED_BX % _ED_P, _ED_BY % _ED_P, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_NEUTRAL = (0, 1, 1, 0)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a, b = ((y1 - x1) * (y2 - x2)) % _ED_P, ((y1 + x1) * (y2 + x2)) % _ED_P
    c, d = (t1 * 2 * _ED_D * t2) % _ED_P, (z1 * 2 * z2) % _ED_P
    e, f, g, h = (b - a) % _ED_P, (d - c) % _ED_P, (d + c) % _ED_P, (b + a) % _ED_P
    return (e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P


def _ed_mul(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    res, cur = _ED_NEUTRAL, pt
    while scalar > 0:
        if scalar & 1:
            res = _ed_add(res, cur)
        cur = _ed_add(cur, cur)
        scalar >>= 1
    return res


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    zi = pow(pt[2], _ED_P - 2, _ED_P)
    xp, yp = (pt[0] * zi) % _ED_P, (pt[1] * zi) % _ED_P
    b = bytearray(yp.to_bytes(32, "little"))
    if xp & 1:
        b[31] |= 0x80
    return bytes(b)


def _ed_decode(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    if y >= _ED_P:
        return None
    x_sign = (b[31] >> 7) & 1
    y2 = (y * y) % _ED_P
    u, v = (y2 - 1) % _ED_P, (_ED_D * y2 + 1) % _ED_P
    v3 = (v * v * v) % _ED_P
    v7 = (v3 * v3 * v) % _ED_P
    x = (u * v3 * pow(u * v7, (_ED_P - 5) // 8, _ED_P)) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _ED_P:
        x = (x * _ED_I) % _ED_P
    else:
        return None
    if x == 0 and x_sign == 1:
        return None
    if (x & 1) != x_sign:
        x = _ED_P - x
    pt = (x, y, 1, (x * y) % _ED_P)
    return pt if _ed_encode(pt) == b else None


def _ed_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    return ((p1[0] * p2[2] - p2[0] * p1[2]) % _ED_P == 0) and ((p1[1] * p2[2] - p2[1] * p1[2]) % _ED_P == 0)


def _ed25519_verify(pub_bytes: bytes, msg: bytes, sig_bytes: bytes) -> bool:
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    a_pt, r_pt = _ed_decode(pub_bytes), _ed_decode(sig_bytes[:32])
    if a_pt is None or r_pt is None or _ed_eq(_ed_mul(a_pt, 8), _ED_NEUTRAL) or _ed_eq(_ed_mul(r_pt, 8), _ED_NEUTRAL):
        return False
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig_bytes[:32] + pub_bytes + msg).digest(), "little") % _ED_L
    return _ed_eq(_ed_mul(_ED_BASE, 8 * s), _ed_mul(_ed_add(r_pt, _ed_mul(a_pt, k)), 8))


def verify_signed_manifest_external(
    root: Path,
    pin_path: Path | None,
    in_memory_files: dict[str, bytes],
    check_rels: tuple[str, ...],
) -> tuple[list[str], dict[str, Any] | None]:
    errs: list[str] = []
    for k, v in in_memory_files.items():
        if not isinstance(k, str) or type(v) is not bytes:
            return [f"{ASSURANCE_MANIFEST_REL} in_memory_files[{k!r}] must be immutable bytes"], None
    try:
        if pin_path is None:
            pub_hex, fpr_hex = EMBEDDED_PUBLISHER_PUBKEY_HEX, EMBEDDED_PUBLISHER_FPR_HEX
        else:
            pr, pe = _safe_read_file(pin_path, pin_path.name)
            if pe or pr is None:
                return [f"publisher pin load failed: {pe}"], None
            pdoc = load_json_strict_bytes(pr)
            if not isinstance(pdoc, dict):
                return ["publisher pin must be JSON object"], None
            pub_hex = str(pdoc.get("ed25519_public_key_hex", "")).strip().lower()
            fpr_hex = str(pdoc.get("ed25519_public_key_fingerprint_sha256", "")).strip().lower()
        if not is_hex64(pub_hex) or not is_hex64(fpr_hex):
            return ["publisher pin invalid hex"], None
        pub32 = bytes.fromhex(pub_hex)
        if sha256_bytes(pub32) != fpr_hex:
            return ["publisher pin fingerprint mismatch"], None
    except Exception as exc:
        return [f"publisher pin error: {exc}"], None

    mraw, merr = _read_once(root, ASSURANCE_MANIFEST_REL, in_memory_files)
    if merr or mraw is None:
        return [f"{ASSURANCE_MANIFEST_REL} {merr}"], None
    try:
        doc = load_json_strict_bytes(mraw)
    except Exception as exc:
        return [f"invalid {ASSURANCE_MANIFEST_REL}: {exc}"], None
    if not isinstance(doc, dict):
        return [f"{ASSURANCE_MANIFEST_REL} must be JSON object"], None

    payload_keys = (
        "accreditation_status", "artifacts", "composite_score", "field_exploit_execution",
        "generated_on", "human_auditor_decision", "machine_gate_verdict", "manifesto_anchor",
        "native_source_sha256", "native_source_sha256_formula", "schema",
    )
    if set(doc.keys()) != (set(payload_keys) | {"signing"}):
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected top-level keys")
    if doc.get("schema") != ASSURANCE_MANIFEST_SCHEMA or doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append(f"{ASSURANCE_MANIFEST_REL} schema or native_source_sha256 mismatch")
    if doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append(f"{ASSURANCE_MANIFEST_REL} native_source_sha256_formula mismatch")
    if not is_iso_date(doc.get("generated_on")):
        errs.append(f"{ASSURANCE_MANIFEST_REL} generated_on must be a valid ISO calendar date YYYY-MM-DD")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY" or doc.get("composite_score") != "none" or doc.get("human_auditor_decision") is not None:
        errs.append(f"{ASSURANCE_MANIFEST_REL} governance invariant mismatch")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append(f"{ASSURANCE_MANIFEST_REL} machine_gate_verdict mismatch")
    if not is_exact_int(doc.get("field_exploit_execution")) or doc.get("field_exploit_execution") != 0:
        errs.append(f"{ASSURANCE_MANIFEST_REL} field_exploit_execution must be 0")
    anc = doc.get("manifesto_anchor")
    if (
        not isinstance(anc, dict)
        or set(anc.keys()) != {"author", "en", "ko"}
        or anc.get("ko") != MANIFESTO_KO
        or anc.get("en") != MANIFESTO_EN
        or anc.get("author") != MANIFESTO_AUTHOR
    ):
        errs.append(f"{ASSURANCE_MANIFEST_REL} manifesto_anchor must carry exact keys author/en/ko and verbatim Manifesto values")

    signing = doc.get("signing")
    if not isinstance(signing, dict) or set(signing.keys()) != EXPECTED_MANIFEST_SIGNING_KEYS:
        return errs + [f"{ASSURANCE_MANIFEST_REL} invalid signing block"], None
    if signing.get("signature_tier") != "SIGNED_RELEASE_KEY" or signing.get("key_scope") != "configured_signer":
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected signature_tier or key_scope")
    if signing.get("domain") != ASSURANCE_MANIFEST_DOMAIN or signing.get("algorithm") != "Ed25519 (RFC 8032)":
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected domain or algorithm")
    if str(signing.get("public_key_hex", "")).lower() != pub_hex or str(signing.get("public_key_fingerprint_sha256", "")).lower() != fpr_hex:
        errs.append(f"{ASSURANCE_MANIFEST_REL} signer key mismatch")

    payload = {k: doc.get(k) for k in payload_keys}
    try:
        msg_bytes = (ASSURANCE_MANIFEST_DOMAIN + "\n" + _canonical_json(payload)).encode("utf-8")
        if signing.get("payload_sha256") != sha256_bytes(msg_bytes):
            errs.append(f"{ASSURANCE_MANIFEST_REL} payload_sha256 mismatch")
        sig_hex = str(signing.get("ed25519_signature_hex", "")).lower()
        sig64 = bytes.fromhex(sig_hex) if len(sig_hex) == 128 else b""
        if len(sig64) != 64 or not _ed25519_verify(pub32, msg_bytes, sig64):
            errs.append(f"{ASSURANCE_MANIFEST_REL} Ed25519 signature verification failed")
    except Exception as exc:
        errs.append(f"{ASSURANCE_MANIFEST_REL} signature error: {exc}")

    arts = doc.get("artifacts")
    if not isinstance(arts, dict):
        return errs + [f"{ASSURANCE_MANIFEST_REL} missing artifacts map"], None
    if set(arts.keys()) != EXPECTED_MANIFEST_BOUND_ARTIFACTS:
        errs.append(f"{ASSURANCE_MANIFEST_REL} artifacts key set differs from expected bound set")
    for rel, entry in arts.items():
        if not isinstance(entry, dict) or set(entry.keys()) != {"bytes", "sha256"} or not is_exact_int(entry["bytes"]) or not is_hex64(entry["sha256"]):
            errs.append(f"{ASSURANCE_MANIFEST_REL} invalid entry for {rel}")
    for rel in check_rels:
        if rel not in EXPECTED_MANIFEST_BOUND_ARTIFACTS:
            errs.append(f"unlisted check_rel rejected: {rel}")
            continue
        entry = arts.get(rel)
        if not isinstance(entry, dict):
            errs.append(f"manifest missing {rel}")
            continue
        raw, re_err = _read_once(root, rel, in_memory_files)
        if re_err or raw is None:
            errs.append(f"{ASSURANCE_MANIFEST_REL} {re_err}")
            continue
        if len(raw) != entry["bytes"] or sha256_bytes(raw) != entry["sha256"]:
            errs.append(f"{ASSURANCE_MANIFEST_REL} digest mismatch for {rel}")
    return errs, (doc if not errs else None)


# ---------------------------------------------------------------------------
# Witness Validator, Live Z3 QF_BV Proofs, Live Binary Symbol & R3-15 Replay
# ---------------------------------------------------------------------------
def sanitize_azure_p11_witness(az_doc: dict[str, Any], micro_doc: dict[str, Any] | None = None) -> dict[str, Any]:
    """Preserve raw types without silent int()/bool() coercion so validate_recorded_p11_witness catches type drift."""
    if not isinstance(az_doc, dict) or az_doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        raise RuntimeError("Azure receipt native_source_sha256 mismatch")
    p11 = az_doc.get("phase11")
    if not isinstance(p11, dict):
        raise RuntimeError("Azure receipt missing phase11 object")
    ir = p11.get("llvm_ir")
    if not isinstance(ir, dict):
        raise RuntimeError("Azure receipt missing phase11.llvm_ir object")
    src_ang = micro_doc if micro_doc is not None else p11
    if not isinstance(src_ang, dict):
        raise RuntimeError("invalid micro receipt object")
    return {
        "verification_mode": "RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND",
        "source_receipt_schema": az_doc.get("schema"),
        "angr_receipt_schema": src_ang.get("schema") if micro_doc is not None else az_doc.get("schema"),
        "recorded_on": az_doc.get("generated_on"),
        "host": az_doc.get("host"),
        "native_source_sha256": az_doc.get("native_source_sha256"),
        "llvm_ir": {
            "clang_version": ir.get("clang_version"),
            "opt_version": ir.get("opt_version"),
            "vericull_core_cpp": {
                "bitcode_bytes": ir.get("cpp_bitcode_bytes"),
                "ir_sha256": ir.get("cpp_bitcode_sha256"),
                "defined_functions": ir.get("cpp_ir_defined_functions"),
                "opt_verify_rc": ir.get("cpp_ir_opt_verify_rc"),
            },
            "cleanroom_spec_verifier_c": {
                "bitcode_bytes": ir.get("c11_bitcode_bytes"),
                "ir_sha256": ir.get("c11_bitcode_sha256"),
                "defined_functions": ir.get("c11_ir_defined_functions"),
                "opt_verify_rc": ir.get("c11_ir_opt_verify_rc"),
            },
        },
        "elf_clean_sha256": src_ang.get("elf_clean_sha256"),
        "elf_mutant_sha256": src_ang.get("elf_mutant_sha256"),
        "angr_symbolic": src_ang.get("angr_symbolic"),
        "klee_installed": p11.get("klee_installed"),
    }


def validate_recorded_p11_witness(w: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(w, dict):
        return ["recorded_linux_x86_64_llvm_angr must be an object"]
    if w.get("verification_mode") != "RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND":
        errs.append("verification_mode mismatch")
    if not is_iso_date(w.get("recorded_on")):
        errs.append("witness recorded_on must be valid ISO date")
    if w.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append("witness native_source_sha256 mismatch")
    if not is_exact_bool(w.get("klee_installed")):
        errs.append("witness klee_installed must be exact boolean")
    host = w.get("host")
    if not isinstance(host, dict) or host.get("os") != "Linux" or host.get("machine") != "x86_64":
        errs.append("witness host must be Linux x86_64")
    if not is_hex64(w.get("elf_clean_sha256")) or not is_hex64(w.get("elf_mutant_sha256")) or w.get("elf_clean_sha256") == w.get("elf_mutant_sha256"):
        errs.append("witness ELF clean/mutant hashes must be distinct valid SHA-256 digests")

    llvm_ir = w.get("llvm_ir")
    if not isinstance(llvm_ir, dict):
        errs.append("witness missing llvm_ir")
    else:
        if not isinstance(llvm_ir.get("clang_version"), str) or not llvm_ir["clang_version"].strip():
            errs.append("witness llvm_ir.clang_version missing")
        if not isinstance(llvm_ir.get("opt_version"), str) or not llvm_ir["opt_version"].strip():
            errs.append("witness llvm_ir.opt_version missing")
        for k in ("vericull_core_cpp", "cleanroom_spec_verifier_c"):
            sec = llvm_ir.get(k)
            if (
                not isinstance(sec, dict)
                or not is_exact_int(sec.get("opt_verify_rc")) or sec.get("opt_verify_rc") != 0
                or not is_exact_int(sec.get("bitcode_bytes")) or sec["bitcode_bytes"] <= 0
                or not is_exact_int(sec.get("defined_functions")) or sec["defined_functions"] <= 0
                or not is_hex64(sec.get("ir_sha256"))
            ):
                errs.append(f"witness llvm_ir.{k} invalid or opt_verify_rc != 0")

    ang = w.get("angr_symbolic")
    if not isinstance(ang, dict):
        return errs + ["witness missing angr_symbolic"]
    ang_ver = ang.get("angr_version")
    if not isinstance(ang_ver, str) or not re.match(r"\A(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z", ang_ver, re.ASCII):
        errs.append("witness angr_symbolic.angr_version must be a strict ASCII SemVer string X.Y.Z")
    clean = ang.get("clean")
    mut = ang.get("mutant")
    if not isinstance(clean, dict) or not isinstance(mut, dict):
        return errs + ["witness angr_symbolic missing clean/mutant"]

    c_cyc = clean.get("vcr02_cycle")
    c_br = clean.get("valid_tree_branches")
    c_dis = clean.get("vcr02_r315_disconnected")
    m_cyc = mut.get("vcr02_cycle")
    m_br = mut.get("valid_tree_branches")
    m_dis = mut.get("vcr02_r315_disconnected")
    if not all(isinstance(x, dict) for x in (c_cyc, c_br, c_dis, m_cyc, m_br, m_dis)):
        return errs + ["witness angr_symbolic missing required clean/mutant probe objects (all 6 required)"]

    def _is_exact_int_list(val: Any) -> bool:
        return isinstance(val, list) and all(is_exact_int(x) for x in val)

    for lbl, sec, req_unconstrained in (
        ("clean.vcr02_cycle", c_cyc, True),
        ("clean.valid_tree_branches", c_br, False),
        ("clean.vcr02_r315_disconnected", c_dis, True),
        ("mutant.vcr02_cycle", m_cyc, True),
        ("mutant.valid_tree_branches", m_br, False),
        ("mutant.vcr02_r315_disconnected", m_dis, True),
    ):
        if (
            not is_exact_int(sec.get("errored_paths")) or sec["errored_paths"] != 0
            or not is_exact_int(sec.get("active_remaining")) or sec["active_remaining"] != 0
            or not is_exact_int(sec.get("deadended_paths")) or sec["deadended_paths"] <= 0
        ):
            errs.append(f"{lbl} must have deadended_paths > 0, errored_paths == 0, active_remaining == 0")
        if req_unconstrained:
            if not is_exact_int(sec.get("unconstrained_paths")) or sec["unconstrained_paths"] != 0:
                errs.append(f"{lbl} requires exact integer unconstrained_paths == 0")
        elif "unconstrained_paths" in sec and (not is_exact_int(sec.get("unconstrained_paths")) or sec["unconstrained_paths"] != 0):
            errs.append(f"{lbl} unconstrained_paths must be 0")

    if not is_exact_bool(c_cyc.get("all_paths_rejected_minus2")) or c_cyc["all_paths_rejected_minus2"] is not True:
        errs.append("clean ELF vcr02_cycle must prove all_paths_rejected_minus2 === true")
    if not is_exact_bool(c_cyc.get("any_accept_nonneg_path")) or c_cyc["any_accept_nonneg_path"] is not False:
        errs.append("clean ELF vcr02_cycle must prove any_accept_nonneg_path === false")
    if not _is_exact_int_list(c_cyc.get("observed_return_codes_u32")) or c_cyc["observed_return_codes_u32"] != [4294967294]:
        errs.append("clean ELF vcr02_cycle observed_return_codes_u32 must be exact int list [4294967294] (-2)")

    if (
        not is_exact_bool(c_br.get("both_bands_proven")) or c_br["both_bands_proven"] is not True
        or not _is_exact_int_list(c_br.get("observed_actions")) or c_br["observed_actions"] != [0, 2]
    ):
        errs.append("clean ELF valid_tree_branches must prove both_bands_proven with exact int list [0, 2]")

    if not is_exact_bool(c_dis.get("all_paths_rejected_minus2")) or c_dis["all_paths_rejected_minus2"] is not True or c_dis.get("counterexample_if_violated") is not None:
        errs.append("clean ELF vcr02_r315_disconnected must prove all_paths_rejected_minus2 === true and no counterexample")
    if not _is_exact_int_list(c_dis.get("observed_return_codes_u32")) or c_dis["observed_return_codes_u32"] != [4294967294]:
        errs.append("clean ELF vcr02_r315_disconnected observed_return_codes_u32 must be exact int list [4294967294] (-2)")

    if (
        not is_exact_bool(m_br.get("both_bands_proven")) or m_br["both_bands_proven"] is not True
        or not _is_exact_int_list(m_br.get("observed_actions")) or m_br["observed_actions"] != [0, 2]
    ):
        errs.append("mutant ELF valid_tree_branches must record both_bands_proven with exact int list [0, 2]")
    if (
        not is_exact_bool(m_cyc.get("all_paths_rejected_minus2")) or m_cyc["all_paths_rejected_minus2"] is not False
        or not is_exact_bool(m_cyc.get("any_accept_nonneg_path")) or m_cyc["any_accept_nonneg_path"] is not True
        or not _is_exact_int_list(m_cyc.get("observed_return_codes_u32")) or 1 not in m_cyc["observed_return_codes_u32"]
    ):
        errs.append("mutant ELF vcr02_cycle must record non-negative accepting path (1 in observed_return_codes_u32)")

    if not is_exact_bool(m_dis.get("all_paths_rejected_minus2")) or m_dis["all_paths_rejected_minus2"] is not False:
        errs.append("mutant ELF vcr02_r315_disconnected must record all_paths_rejected_minus2 === false")
    if not _is_exact_int_list(m_dis.get("observed_return_codes_u32")) or 1 not in m_dis["observed_return_codes_u32"]:
        errs.append("mutant ELF vcr02_r315_disconnected must record exact int list containing 1")
    ce = m_dis.get("counterexample_if_violated")
    if not isinstance(ce, dict) or not is_exact_int(ce.get("return_code")) or ce["return_code"] < 0:
        errs.append("mutant ELF must synthesize a concrete accepting counterexample (return_code >= 0)")
    else:
        for ck in ("dead_si", "dead_lc", "dead_rc"):
            if not is_exact_int(ce.get(ck)):
                errs.append(f"mutant ELF counterexample missing integer {ck}")
    return errs


Z3_THEOREMS: tuple[tuple[str, str, str], ...] = (
    (
        "BV1_VCVD_PACK_INJECTIVE",
        "32-bit VCVD pair packing (lo | (hi << 32)) is strictly injective across all 2^64 inputs",
        """(set-logic QF_BV)
(declare-const a1 (_ BitVec 32)) (declare-const b1 (_ BitVec 32))
(declare-const a2 (_ BitVec 32)) (declare-const b2 (_ BitVec 32))
(define-fun pack ((x (_ BitVec 32)) (y (_ BitVec 32))) (_ BitVec 64)
  (bvor ((_ zero_extend 32) x) (bvshl ((_ zero_extend 32) y) (_ bv32 64))))
(assert (= (pack a1 b1) (pack a2 b2)))
(assert (or (distinct a1 a2) (distinct b1 b2)))
(check-sat)
""",
    ),
    (
        "BV2_SPLITMIX64_BIJECTIVE",
        "All 6 SplitMix64 finalizer primitives (+C0, xr30, *C1, xr27, *C2, xr31) have explicit left-inverses over (_ BitVec 64), proving composition bijectivity across all 2^64 states",
        """(set-logic QF_BV)
(declare-const x (_ BitVec 64))
(define-fun xr ((z (_ BitVec 64)) (k (_ BitVec 64))) (_ BitVec 64)
  (bvxor z (bvlshr z k)))
(define-fun inv_xr ((y (_ BitVec 64)) (k (_ BitVec 64))) (_ BitVec 64)
  (let ((y1 (bvxor y (bvlshr y k)))) (bvxor y1 (bvlshr y1 (bvshl k (_ bv1 64))))))
(assert (or
  (distinct (bvsub (bvadd x #x9e3779b97f4a7c15) #x9e3779b97f4a7c15) x)
  (distinct (inv_xr (xr x (_ bv30 64)) (_ bv30 64)) x)
  (distinct (bvmul (bvmul x #xbf58476d1ce4e5b9) #x96de1b173f119089) x)
  (distinct (inv_xr (xr x (_ bv27 64)) (_ bv27 64)) x)
  (distinct (bvmul (bvmul x #x94d049bb133111eb) #x319642b2d24d8ec3) x)
  (distinct (inv_xr (xr x (_ bv31 64)) (_ bv31 64)) x)))
(check-sat)
""",
    ),
    (
        "BV3_UINT32_LOOKAHEAD_NOWRAP",
        "Unsigned 32-bit lookahead subtraction (len - pos) never wraps when pos <= len and len <= 67108864",
        """(set-logic QF_BV)
(declare-const len (_ BitVec 32)) (declare-const pos (_ BitVec 32))
(assert (bvule len (_ bv67108864 32)))
(assert (bvule pos len))
(assert (bvugt (bvsub len pos) len))
(check-sat)
""",
    ),
    (
        "BV4_R315_VISITED_REACHABILITY",
        "On a tree with 1 <= num_nodes <= 32, visited == num_nodes with unique DFS visits implies zero disconnected nodes",
        """(set-logic QF_BV)
(declare-const num_nodes (_ BitVec 8))
(declare-const visited (_ BitVec 8))
(declare-const unreachable (_ BitVec 8))
(assert (bvuge num_nodes (_ bv1 8)))
(assert (bvule num_nodes (_ bv32 8)))
(assert (= (bvadd visited unreachable) num_nodes))
(assert (= visited num_nodes))
(assert (bvugt unreachable (_ bv0 8)))
(check-sat)
""",
    ),
)

Z3_FALSIFIED_CONTROL_SMT = """(set-logic QF_BV)
(declare-const x (_ BitVec 64)) (declare-const y (_ BitVec 64))
(assert (distinct x y))
(assert (= (bvand x #x00000000000000ff) (bvand y #x00000000000000ff)))
(check-sat)
"""


def _run_z3_smt(z3_bin: str, smt: str, env: dict[str, str]) -> str:
    p = subprocess.run([z3_bin, "-in", "-smt2"], input=smt, capture_output=True, text=True, env=env, timeout=30)
    if p.returncode != 0:
        raise RuntimeError(f"z3 exited {p.returncode}: {p.stderr}")
    lines = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
    return lines[0] if lines else "unknown"


def _inspect_binary_symbols(bin_path: Path, env: dict[str, str]) -> tuple[list[str], list[str]]:
    nm = shutil.which("nm")
    if not nm:
        raise RuntimeError("missing nm binary")
    p_def = subprocess.run([nm, "-g", "-U", str(bin_path)], capture_output=True, text=True, env=env)
    if p_def.returncode != 0:
        p_def = subprocess.run([nm, "-g", "--defined-only", str(bin_path)], capture_output=True, text=True, env=env)
    if p_def.returncode != 0:
        raise RuntimeError(f"nm defined failed: {p_def.stderr}")
    exports = set()
    for ln in p_def.stdout.splitlines():
        parts = ln.strip().split()
        if parts:
            exports.add(parts[-1].lstrip("_"))

    p_und = subprocess.run([nm, "-u", str(bin_path)], capture_output=True, text=True, env=env)
    if p_und.returncode != 0:
        raise RuntimeError(f"nm undefined failed: {p_und.stderr}")
    imports = set()
    for ln in p_und.stdout.splitlines():
        parts = ln.strip().split()
        if parts:
            imports.add(parts[-1].split("@")[0].lstrip("_"))
    return sorted(exports), sorted(imports)


class CTree(ctypes.Structure):
    _fields_ = [
        ("num_nodes", ctypes.c_int32), ("split_indices", ctypes.c_int32 * 32),
        ("split_conditions", ctypes.c_float * 32), ("left_children", ctypes.c_int32 * 32),
        ("right_children", ctypes.c_int32 * 32), ("base_weights", ctypes.c_float * 32),
    ]


def _replay_r315_tree(lib_path: Path, ce: dict[str, int]) -> int:
    lib = ctypes.CDLL(str(lib_path))
    lib.vericull_gbdt_eval.argtypes = [
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float,
        ctypes.POINTER(ctypes.c_float), ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_float), ctypes.POINTER(ctypes.c_int32),
    ]
    lib.vericull_gbdt_eval.restype = ctypes.c_int32
    t = CTree()
    t.num_nodes = 2
    t.split_indices[0], t.left_children[0], t.right_children[0], t.base_weights[0] = -1, -1, -1, 0.25
    t.split_indices[1] = ctypes.c_int32(int(ce["dead_si"])).value
    t.left_children[1] = ctypes.c_int32(int(ce["dead_lc"])).value
    t.right_children[1] = ctypes.c_int32(int(ce["dead_rc"])).value
    t.base_weights[1] = 0.0
    feats = (ctypes.c_float * 36)()
    op, oa = ctypes.c_float(0.0), ctypes.c_int32(-1)
    return int(lib.vericull_gbdt_eval(ctypes.byref(t), 1, ctypes.c_float(0.0), feats, 36, ctypes.byref(op), ctypes.byref(oa)))


def run_live_local_binary_and_smt(blobs: dict[str, bytes], witness: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    cxx = shutil.which("c++") or shutil.which("clang++") or shutil.which("g++")
    z3_bin = shutil.which("z3") or ("/opt/homebrew/bin/z3" if Path("/opt/homebrew/bin/z3").is_file() else None)
    if not cxx or not z3_bin:
        raise RuntimeError(f"missing required local tools: cxx={cxx} z3={z3_bin}")
    ext = ".dylib" if platform.system() == "Darwin" else ".so"
    shared_flag = "-dynamiclib" if platform.system() == "Darwin" else "-shared"
    ce = witness["angr_symbolic"]["mutant"]["vcr02_r315_disconnected"]["counterexample_if_violated"]

    with tempfile.TemporaryDirectory(prefix="vc-p11-live-") as td:
        tdir = Path(td)
        env = _sanitized_build_env(tdir / "cc-tmp")
        inc = tdir / "include"
        inc.mkdir()
        (inc / "vericull_core.h").write_bytes(blobs[HEADER_REL])
        src = tdir / "vericull_core.cpp"
        src.write_bytes(blobs[SOURCE_REL])
        clean_lib = tdir / f"libvericull_clean{ext}"

        p = subprocess.run([cxx, "-std=c++17", "-O2", "-ffp-contract=off", "-fPIC", shared_flag, "-I", str(inc), str(src), "-o", str(clean_lib)], capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise RuntimeError(f"clean binary compile failed: {p.stderr}")
        compiled_bin_sha = sha256_bytes(clean_lib.read_bytes())

        exports, imports = _inspect_binary_symbols(clean_lib, env)
        missing_exports = [s for s in EXPECTED_EXPORTED_ABI_SYMBOLS if s not in exports]
        banned_found = sorted(BANNED_DYNAMIC_IMPORTS & set(imports))

        lib = ctypes.CDLL(str(clean_lib))
        lib.vericull_abi_version.restype = ctypes.c_uint32
        lib.vericull_selftest_bounds.restype = ctypes.c_int32
        abi_ver = int(lib.vericull_abi_version())
        selftest_rc = int(lib.vericull_selftest_bounds())
        clean_r315_rc = _replay_r315_tree(clean_lib, ce)

        z3_ver = subprocess.run([z3_bin, "--version"], capture_output=True, text=True, env=env).stdout.strip()
        z3_results = []
        for tid, desc, smt in Z3_THEOREMS:
            st = _run_z3_smt(z3_bin, smt, env)
            z3_results.append({"id": tid, "description": desc, "status": st, "proven": (st == "unsat")})

        # NC-P11-1: Compile local R3-15 mutant and replay exact angr counterexample
        src_txt = blobs[SOURCE_REL].decode("utf-8")
        guard = "if (visited != tree.num_nodes)"
        if src_txt.count(guard) != 1:
            raise RuntimeError("could not locate unique R3-15 guard")
        mut_src = tdir / "vericull_core_r315_mut.cpp"
        mut_src.write_text(src_txt.replace(guard, "if (false)", 1), encoding="utf-8")
        mut_lib = tdir / f"libvericull_r315_mut{ext}"
        mp = subprocess.run([cxx, "-std=c++17", "-O2", "-ffp-contract=off", "-fPIC", shared_flag, "-I", str(inc), str(mut_src), "-o", str(mut_lib)], capture_output=True, text=True, env=env)
        if mp.returncode != 0:
            raise RuntimeError(f"mutant compile failed: {mp.stderr}")
        mut_r315_rc = _replay_r315_tree(mut_lib, ce)

        # NC-P11-2: Compile synthetic binary calling system() and confirm nm catches banned import
        bad_c = tdir / "banned_probe.c"
        bad_c.write_text('#include <stdlib.h>\nint probe_call(void){ return system("true"); }\n', encoding="utf-8")
        bad_lib = tdir / f"libbanned{ext}"
        bp = subprocess.run([cxx, "-x", "c", "-O1", "-fPIC", shared_flag, str(bad_c), "-o", str(bad_lib)], capture_output=True, text=True, env=env)
        if bp.returncode != 0:
            raise RuntimeError(f"banned probe compile failed: {bp.stderr}")
        _, bad_imports = _inspect_binary_symbols(bad_lib, env)
        nc2_found = sorted(BANNED_DYNAMIC_IMPORTS & set(bad_imports))

        # NC-P11-3: Falsified QF_BV claim must return sat
        nc3_status = _run_z3_smt(z3_bin, Z3_FALSIFIED_CONTROL_SMT, env)

    # NC-P11-4: Tampered angr witness rejected
    bad_w = copy.deepcopy(witness)
    bad_w["angr_symbolic"]["mutant"]["vcr02_r315_disconnected"]["counterexample_if_violated"] = None
    nc4_errs = validate_recorded_p11_witness(bad_w)

    local_sec = {
        "verification_mode": "LIVE_LOCAL_RECOMPILED_AND_Z3_PROVEN_EVERY_RUN",
        "host_os": platform.system(),
        "host_machine": platform.machine(),
        "native_source_sha256_verified": sha256_bytes(blobs[HEADER_REL] + b"\n" + blobs[SOURCE_REL]),
        "compiled_binary_sha256": compiled_bin_sha,
        "abi_version": abi_ver,
        "selftest_bounds_rc": selftest_rc,
        "exported_abi_symbols_expected": len(EXPECTED_EXPORTED_ABI_SYMBOLS),
        "exported_abi_symbols_missing": missing_exports,
        "banned_dynamic_imports_checked": sorted(BANNED_DYNAMIC_IMPORTS),
        "banned_dynamic_imports_found": banned_found,
        "angr_r315_counterexample_clean_binary_rc": clean_r315_rc,
        "z3_version": z3_ver,
        "z3_qfbv_theorems": z3_results,
    }
    ncs = [
        {
            "id": EXPECTED_NC_IDS[0],
            "description": "Replay exact Linux angr-synthesized R3-15 counterexample on clean local binary (-2) vs live compiled R3-15 mutant (>=0)",
            "clean_rc": clean_r315_rc,
            "mutant_rc": mut_r315_rc,
            "caught": (clean_r315_rc == -2 and mut_r315_rc >= 0),
        },
        {
            "id": EXPECTED_NC_IDS[1],
            "description": "Compile probe shared library importing system() and verify nm banned-import audit catches it",
            "banned_imports_detected": nc2_found,
            "caught": ("system" in nc2_found),
        },
        {
            "id": EXPECTED_NC_IDS[2],
            "description": "Submit deliberately falsified QF_BV injectivity claim to live Z3 and verify solver returns sat (non-vacuous harness)",
            "z3_status": nc3_status,
            "caught": (nc3_status == "sat"),
        },
        {
            "id": EXPECTED_NC_IDS[3],
            "description": "Strip mutant counterexample from recorded angr witness and verify schema validator fails closed",
            "error_count": len(nc4_errs),
            "caught": (len(nc4_errs) >= 1),
        },
    ]
    return local_sec, ncs


def build_report(root: Path, azure_receipt_path: Path, micro_receipt_path: Path | None = None) -> dict[str, Any]:
    az_raw, az_err = _safe_read_file(azure_receipt_path, azure_receipt_path.name)
    if az_err or az_raw is None:
        raise RuntimeError(az_err or "unreadable azure receipt")
    micro_doc = None
    if micro_receipt_path is not None:
        mr, me = _safe_read_file(micro_receipt_path, micro_receipt_path.name)
        if me or mr is None:
            raise RuntimeError(me or "unreadable micro receipt")
        micro_doc = load_json_strict_bytes(mr)
    witness = sanitize_azure_p11_witness(load_json_strict_bytes(az_raw), micro_doc)
    w_errs = validate_recorded_p11_witness(witness)
    if w_errs:
        raise RuntimeError("invalid Azure P11 witness: " + "; ".join(w_errs))

    blobs: dict[str, bytes] = {}
    for rel in (HEADER_REL, SOURCE_REL):
        raw, rerr = _read_once(root, rel, blobs)
        if rerr or raw is None:
            raise RuntimeError(rerr or f"missing {rel}")
    if sha256_bytes(blobs[HEADER_REL] + b"\n" + blobs[SOURCE_REL]) != EXPECTED_NATIVE_SOURCE_SHA256:
        raise RuntimeError("native_source_sha256 mismatch on disk")

    local_sec, ncs = run_live_local_binary_and_smt(blobs, witness)
    if local_sec["exported_abi_symbols_missing"] or local_sec["banned_dynamic_imports_found"] or local_sec["selftest_bounds_rc"] != 0 or local_sec["angr_r315_counterexample_clean_binary_rc"] != -2:
        raise RuntimeError(f"local binary check failed: {local_sec}")
    if not all(t["proven"] for t in local_sec["z3_qfbv_theorems"]):
        raise RuntimeError(f"Z3 QF_BV theorem failed: {local_sec['z3_qfbv_theorems']}")
    if not all(nc["caught"] for nc in ncs):
        raise RuntimeError(f"P11 negative control failed: {ncs}")

    rep = {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "field_exploit_execution": 0,
        "composite_score": "none",
        "human_auditor_decision": None,
        "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
        "native_source_sha256": EXPECTED_NATIVE_SOURCE_SHA256,
        "native_source_sha256_formula": NATIVE_SOURCE_FORMULA,
        "manifesto_anchor": {"ko": MANIFESTO_KO, "en": MANIFESTO_EN, "author": MANIFESTO_AUTHOR},
        "recorded_linux_x86_64_llvm_angr": witness,
        "live_local_binary_and_smt": local_sec,
        "negative_controls": ncs,
        "scope_boundary": {
            "limitation_refs": ["LIM-05-CBMC-CPP-STL-SCOPE"],
            "angr_analyzed_target": "Compiled Linux x86-64 ELF of unmodified stack-only vericull_gbdt_eval (native/vericull_core.cpp) with concrete expf/exp hooks",
            "not_symbolically_executed_by_angr": "Heap-allocating std::vector paths in vericull_adjudicate_402 (covered by Clang libFuzzer+ASan+UBSan and AFL++ in Phase 12)",
            "live_re_executed_on_verify": [
                "Local C++17 native binary ABI export audit (11/11 symbols) and banned dynamic import audit (0/7 forbidden syscalls)",
                "Direct execution of vericull_selftest_bounds() == 0",
                "Cross-ISA replay of Linux angr-synthesized R3-15 counterexample on clean local binary (-2) vs live R3-15 mutant (>=0)",
                "4 live Z3 QF_BV SMT-LIB2 bitvector theorems plus 4 live negative controls (NC-P11-1..4)",
            ],
        },
        "summary": {
            "llvm_ir_modules_verified": 2,
            "angr_clean_probes_passed": 3,
            "angr_mutant_counterexample_synthesized": True,
            "abi_exports_verified": len(EXPECTED_EXPORTED_ABI_SYMBOLS),
            "banned_dynamic_imports_found": len(local_sec["banned_dynamic_imports_found"]),
            "selftest_bounds_rc": local_sec["selftest_bounds_rc"],
            "z3_qfbv_theorems_proven": sum(1 for t in local_sec["z3_qfbv_theorems"] if t["proven"]),
            "negative_controls_caught": sum(1 for nc in ncs if nc["caught"]),
            "negative_controls_total": len(ncs),
        },
    }
    ce = check_decoded_clean(rep, REPORT_REL)
    if ce:
        raise RuntimeError("cleanliness check failed: " + "; ".join(ce))
    return rep


def verify_all(root: Path, pin_path: Path | None, allow_unsigned: bool) -> dict[str, Any]:
    errs: list[str] = []
    executions_started = 0
    in_mem: dict[str, bytes] = {}
    rep_raw, rep_err = _read_once(root, REPORT_REL, in_mem)
    if rep_err or rep_raw is None:
        return {"verify": "FAIL", "executions_started": 0, "errors": [rep_err or f"missing {REPORT_REL}"]}

    if not allow_unsigned:
        m_errs, _ = verify_signed_manifest_external(root, pin_path, in_mem, tuple(sorted(EXPECTED_MANIFEST_BOUND_ARTIFACTS)))
        errs.extend(m_errs)
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": errs}
    else:
        mk_raw, mk_err = _read_once(root, MERKLE_REL, in_mem)
        if mk_err or mk_raw is None:
            return {"verify": "FAIL", "executions_started": 0, "errors": [mk_err or f"missing {MERKLE_REL}"]}

    try:
        merkle_doc = load_json_strict_bytes(in_mem[MERKLE_REL])
        rep_doc = load_json_strict_bytes(rep_raw)
    except Exception as exc:
        return {"verify": "FAIL", "executions_started": 0, "errors": [f"strict JSON parse error: {exc}"]}

    if not isinstance(merkle_doc, dict) or not isinstance(merkle_doc.get("leaves"), list):
        return {"verify": "FAIL", "executions_started": 0, "errors": [f"{MERKLE_REL} invalid leaves list"]}

    merkle_hashes = {lf.get("path"): (lf.get("bytes"), lf.get("file_sha256")) for lf in merkle_doc["leaves"] if isinstance(lf, dict)}
    for rel in (HEADER_REL, SOURCE_REL):
        raw, rerr = _read_once(root, rel, in_mem)
        if rerr or raw is None:
            errs.append(rerr or f"missing {rel}")
            continue
        exp = merkle_hashes.get(rel)
        if not exp or len(raw) != exp[0] or sha256_bytes(raw) != exp[1]:
            errs.append(f"{rel} does not match authenticated merkle-dossier.json leaf digest")
            continue
    if not errs and sha256_bytes(in_mem[HEADER_REL] + b"\n" + in_mem[SOURCE_REL]) != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append("combined native_source_sha256 mismatch")

    errs.extend(check_decoded_clean(rep_doc, REPORT_REL))
    if not isinstance(rep_doc, dict) or set(rep_doc.keys()) != EXPECTED_REPORT_TOP_KEYS:
        errs.append(f"{REPORT_REL} unexpected top-level keys")
    else:
        if rep_doc.get("schema") != SCHEMA or not is_iso_date(rep_doc.get("generated_on")):
            errs.append(f"{REPORT_REL} schema or generated_on mismatch")
        if rep_doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256 or rep_doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
            errs.append(f"{REPORT_REL} native_source_sha256 or formula mismatch")
        if rep_doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY" or rep_doc.get("composite_score") != "none" or rep_doc.get("human_auditor_decision") is not None:
            errs.append(f"{REPORT_REL} governance invariants mismatch")
        if rep_doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
            errs.append(f"{REPORT_REL} machine_gate_verdict mismatch")
        if not is_exact_int(rep_doc.get("field_exploit_execution")) or rep_doc.get("field_exploit_execution") != 0:
            errs.append(f"{REPORT_REL} field_exploit_execution must be 0")
        anc = rep_doc.get("manifesto_anchor")
        if not isinstance(anc, dict) or set(anc.keys()) != {"author", "en", "ko"} or anc.get("ko") != MANIFESTO_KO or anc.get("en") != MANIFESTO_EN or anc.get("author") != MANIFESTO_AUTHOR:
            errs.append(f"{REPORT_REL} manifesto_anchor mismatch")
        errs.extend(validate_recorded_p11_witness(rep_doc.get("recorded_linux_x86_64_llvm_angr")))

        loc_st = rep_doc.get("live_local_binary_and_smt")
        if not isinstance(loc_st, dict) or loc_st.get("verification_mode") != "LIVE_LOCAL_RECOMPILED_AND_Z3_PROVEN_EVERY_RUN":
            errs.append(f"{REPORT_REL} live_local_binary_and_smt missing or invalid verification_mode")
        else:
            if loc_st.get("native_source_sha256_verified") != EXPECTED_NATIVE_SOURCE_SHA256 or not is_hex64(loc_st.get("compiled_binary_sha256")):
                errs.append(f"{REPORT_REL} live_local_binary_and_smt hash fields invalid")
            if loc_st.get("exported_abi_symbols_missing") != [] or loc_st.get("banned_dynamic_imports_found") != []:
                errs.append(f"{REPORT_REL} stored ABI exports missing or banned imports non-empty")
            if not is_exact_int(loc_st.get("selftest_bounds_rc")) or loc_st["selftest_bounds_rc"] != 0:
                errs.append(f"{REPORT_REL} stored selftest_bounds_rc must be 0")
            if not is_exact_int(loc_st.get("angr_r315_counterexample_clean_binary_rc")) or loc_st["angr_r315_counterexample_clean_binary_rc"] != -2:
                errs.append(f"{REPORT_REL} stored angr_r315_counterexample_clean_binary_rc must be -2")
            z3t = loc_st.get("z3_qfbv_theorems")
            if not isinstance(z3t, list) or [t.get("id") for t in z3t if isinstance(t, dict)] != [x[0] for x in Z3_THEOREMS] or not all(isinstance(t, dict) and is_exact_bool(t.get("proven")) and t["proven"] is True and t.get("status") == "unsat" for t in z3t):
                errs.append(f"{REPORT_REL} stored z3_qfbv_theorems invalid")

        ncs = rep_doc.get("negative_controls")
        if not isinstance(ncs, list) or [c.get("id") for c in ncs if isinstance(c, dict)] != list(EXPECTED_NC_IDS) or not all(isinstance(c, dict) and is_exact_bool(c.get("caught")) and c.get("caught") is True for c in ncs):
            errs.append(f"{REPORT_REL} negative_controls invalid")
        summ = rep_doc.get("summary")
        if not isinstance(summ, dict):
            errs.append(f"{REPORT_REL} missing summary")
        else:
            for sk, sv in (
                ("llvm_ir_modules_verified", 2), ("angr_clean_probes_passed", 3),
                ("abi_exports_verified", len(EXPECTED_EXPORTED_ABI_SYMBOLS)),
                ("banned_dynamic_imports_found", 0), ("selftest_bounds_rc", 0),
                ("z3_qfbv_theorems_proven", len(Z3_THEOREMS)),
                ("negative_controls_caught", len(EXPECTED_NC_IDS)), ("negative_controls_total", len(EXPECTED_NC_IDS)),
            ):
                if not is_exact_int(summ.get(sk)) or summ.get(sk) != sv:
                    errs.append(f"{REPORT_REL} summary.{sk} must be integer {sv}")
            if not is_exact_bool(summ.get("angr_mutant_counterexample_synthesized")) or summ.get("angr_mutant_counterexample_synthesized") is not True:
                errs.append(f"{REPORT_REL} summary.angr_mutant_counterexample_synthesized must be true")

    if errs:
        return {"verify": "FAIL", "executions_started": 0, "errors": errs}

    executions_started = 1
    try:
        local_sec, live_ncs = run_live_local_binary_and_smt(in_mem, rep_doc["recorded_linux_x86_64_llvm_angr"])
        if local_sec["exported_abi_symbols_missing"] or local_sec["banned_dynamic_imports_found"]:
            errs.append(f"live binary ABI/import check failed: missing={local_sec['exported_abi_symbols_missing']} banned={local_sec['banned_dynamic_imports_found']}")
        if local_sec["selftest_bounds_rc"] != 0 or local_sec["angr_r315_counterexample_clean_binary_rc"] != -2:
            errs.append("live selftest or clean R3-15 counterexample rejection failed")
        if not all(t["proven"] for t in local_sec["z3_qfbv_theorems"]):
            errs.append("live Z3 QF_BV theorem check failed")
        if not all(nc["caught"] for nc in live_ncs):
            errs.append(f"live negative controls failed: {live_ncs}")
    except Exception as exc:
        errs.append(f"Phase 2 execution error: {exc}")

    if errs:
        return {"verify": "FAIL", "executions_started": executions_started, "errors": errs}

    return {
        "verify": "ok",
        "executions_started": executions_started,
        "manifest_authenticated": (not allow_unsigned),
        "abi_exports_verified": len(EXPECTED_EXPORTED_ABI_SYMBOLS),
        "banned_dynamic_imports_found": 0,
        "selftest_bounds_rc": 0,
        "z3_qfbv_theorems_proven": len(Z3_THEOREMS),
        "angr_clean_probes_passed": 3,
        "angr_mutant_counterexample_replayed_live": True,
        "negative_controls_caught": len(live_ncs),
        "report_sha256": sha256_bytes(rep_raw),
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=str(DEFAULT_ROOT))
    ap.add_argument("--azure-receipt", default=None)
    ap.add_argument("--micro-receipt", default=None)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--pin", default=None)
    ap.add_argument("--allow-unsigned-worktree", action="store_true")
    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()
    if args.verify:
        try:
            out = verify_all(root, Path(args.pin).resolve() if args.pin else None, args.allow_unsigned_worktree)
        except Exception as exc:
            out = {"verify": "FAIL", "executions_started": 0, "errors": [f"unexpected verification error: {exc}"]}
        print(json.dumps(out, sort_keys=True))
        return 0 if out.get("verify") == "ok" else 1
    if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        print(json.dumps({"error": "FAIL-CLOSED: build mode mutates signed Phase 11 artifacts; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"}))
        return 2
    if not args.azure_receipt:
        print(json.dumps({"error": "--azure-receipt is required in build mode"}))
        return 2
    rep = build_report(root, Path(args.azure_receipt).resolve(), Path(args.micro_receipt).resolve() if args.micro_receipt else None)
    p = root / REPORT_REL
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(render_json(rep))
    print(json.dumps({"written": REPORT_REL, "summary": rep["summary"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
