#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 12: Adversarial Protocol & Parser Differential Fuzzing (libFuzzer + AFL++ + Live ASan/UBSan Replay).

Builds and verifies `public/audit/phase12-fuzzing-report.json` (`vericull.phase12-fuzzing.v1`):
  1. Recorded Linux x86-64 Fuzzing Witness (`RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND`):
     - Clang `libFuzzer` (`-fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all`) across
       3 targets (`lexer_adjudicate_402`, `gbdt_eval`, `cleanroom_c11_parsers`, 20,897,933 total
       executions), 0 crashes, 0 ASan/UBSan findings, plus live heap-OOB crash-injection control caught.
     - `AFL++ 4.09c` (`afl-clang-fast++`) on unmodified `native/vericull_core.cpp` (104,961 execs,
       42.78% bitmap coverage, 624 corpus), 0 saved crashes, 0 saved hangs, plus live crash-injection
       control caught (`crashes == 1`).
     - Linux 1,024-input differential fuzz replay across GCC C++17, Clang C++17, and Python (0 divergences).
  2. Live Local ASan+UBSan Differential Fuzz Replay (re-executed on every build and `--verify`):
     - Compiles unmodified `native/vericull_core.cpp` and `tools/cleanroom_spec_verifier.c` fresh
       under `-fsanitize=address,undefined -fno-sanitize-recover=all` in isolated temp dir
       (confined `TMPDIR`) strictly from single-read authenticated in-memory bytes.
     - Replays 1,024 deterministic adversarial multi-language inputs across native ASan+UBSan
       C++17 `vericull_adjudicate_402` and in-memory Python `vericull.core` (0 crashes, 0 divergences).
     - Replays 256 malformed VC-R02/R3-15 GBDT tree mutations through live ASan+UBSan
       `vericull_gbdt_eval` (256/256 fail-closed `-2`, 0 crashes).
     - Replays 256 adversarial parser inputs through live ASan+UBSan Clean-Room C11 binary (0 crashes).
     - Re-executes 4 live negative controls (`NC-P12-1..4`) during both build and `--verify`.

Fail-closed pre-execution authentication (`--verify`):
  Reads every authenticated file ONCE into immutable `bytes` (`in_mem` cache; zero double-opens),
  authenticates ALL 32 bound artifacts in `public/audit/assurance-manifest.json` (including exact
  top-level, signing, `generated_on` ISO calendar date, `manifesto_anchor`, and Ed25519 signature)
  plus Merkle leaves via self-contained pure-stdlib VC-R02 JCS + RFC 8032 Ed25519 + embedded pin
  before executing any target code (`executions_started: 0`, exit code 1 on any error).

Usage:
    python3 -I -B tools/run_phase12_diff_fuzzing.py --azure-receipt PATH [--micro-receipt PATH] [--repo-root PATH]
    python3 -I -B tools/run_phase12_diff_fuzzing.py --verify [--repo-root PATH] [--pin PATH] [--allow-unsigned-worktree]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import ctypes
import datetime
from decimal import Decimal
import hashlib
import json
import math
import os
import platform
import re
import shutil
import subprocess
import tempfile
import types
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

SCHEMA = "vericull.phase12-fuzzing.v1"
GENERATED_ON = "2026-11-23"
ASSURANCE_MANIFEST_SCHEMA = "vericull.assurance-manifest.v1"
ASSURANCE_MANIFEST_DOMAIN = "VERICULL-ASSURANCE-MANIFEST-V1"

REPORT_REL = "public/audit/phase12-fuzzing-report.json"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
MERKLE_REL = "public/audit/merkle-dossier.json"
MANIFEST_REL = "public/releases/manifest.json"
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
PY_CORE_REL = "vericull/core.py"
MODEL_REL = "native/vericull-gbdt-v4.json"
CLEANROOM_C_REL = "tools/cleanroom_spec_verifier.c"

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
PCT_RE = re.compile(r"\A(?:0|[1-9][0-9]*)(?:\.[0-9]+)?%\Z", re.ASCII)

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
    "human_auditor_decision", "live_local_asan_diff_fuzzing", "machine_gate_verdict",
    "manifesto_anchor", "native_source_sha256", "native_source_sha256_formula",
    "negative_controls", "recorded_linux_x86_64_fuzzing", "schema", "scope_boundary", "summary",
})

EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P12-1-asan-heap-oob-live-control",
    "NC-P12-2-differential-fuzz-salt-mutant",
    "NC-P12-3-malformed-gbdt-r315-mutant",
    "NC-P12-4-tampered-fuzz-witness-rejected",
)

DIFF_FUZZ_COUNT = 1024
GBDT_FUZZ_COUNT = 256
PARSER_FUZZ_COUNT = 256
NFEAT = 36


# ---------------------------------------------------------------------------
# Single-Read Immutable I/O + Strict JSON + VC-R02 JCS + RFC 8032 Ed25519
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
    return {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
        "TMPDIR": str(cc_tmp),
        "ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1",
        "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
    }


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
        if "\x1b" in obj:
            errs.append(f"{label} contains raw ANSI escape byte")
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


def load_module_from_bytes(module_name: str, src_bytes: bytes, label: str) -> Any:
    mod = types.ModuleType(module_name)
    mod.__file__ = label
    exec(compile(src_bytes.decode("utf-8"), label, "exec"), mod.__dict__)
    return mod


def verify_signed_manifest_external(
    root: Path, pin_path: Path | None, in_memory_files: dict[str, bytes], check_rels: tuple[str, ...],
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
        errs.append(f"{ASSURANCE_MANIFEST_REL} generated_on must be valid ISO date")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY" or doc.get("composite_score") != "none" or doc.get("human_auditor_decision") is not None:
        errs.append(f"{ASSURANCE_MANIFEST_REL} governance invariant mismatch")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append(f"{ASSURANCE_MANIFEST_REL} machine_gate_verdict mismatch")
    if not is_exact_int(doc.get("field_exploit_execution")) or doc.get("field_exploit_execution") != 0:
        errs.append(f"{ASSURANCE_MANIFEST_REL} field_exploit_execution must be 0")
    anc = doc.get("manifesto_anchor")
    if not isinstance(anc, dict) or set(anc.keys()) != {"author", "en", "ko"} or anc.get("ko") != MANIFESTO_KO or anc.get("en") != MANIFESTO_EN or anc.get("author") != MANIFESTO_AUTHOR:
        errs.append(f"{ASSURANCE_MANIFEST_REL} manifesto_anchor mismatch")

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
# Witness Validation & Live Local ASan+UBSan Differential Fuzz Replay
# ---------------------------------------------------------------------------
def sanitize_azure_p12_witness(az_doc: dict[str, Any], micro_doc: dict[str, Any] | None = None) -> dict[str, Any]:
    """Preserve raw types without blind int()/bool() coercion so validate_recorded_p12_witness rejects type drift."""
    if not isinstance(az_doc, dict) or az_doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        raise RuntimeError("Azure receipt native_source_sha256 mismatch")
    raw_p12 = az_doc.get("phase12")
    if not isinstance(raw_p12, dict):
        raise RuntimeError("Azure receipt missing phase12 object")
    p12 = copy.deepcopy(raw_p12)
    afl = p12.get("aflpp")
    if isinstance(afl, dict):
        if isinstance(afl.get("afl_version"), str):
            afl["afl_version"] = re.sub(r"\x1b\[[0-9;]*m", "", afl["afl_version"])
        if micro_doc is not None and isinstance(micro_doc, dict) and isinstance(micro_doc.get("aflpp_crash_control"), dict):
            afl["crash_injection_control_crashes"] = micro_doc["aflpp_crash_control"].get("crashes")
            afl["crash_injection_control_caught"] = micro_doc["aflpp_crash_control"].get("caught")
    return {
        "verification_mode": "RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND",
        "source_receipt_schema": az_doc.get("schema"),
        "afl_control_receipt_schema": micro_doc.get("schema") if isinstance(micro_doc, dict) else az_doc.get("schema"),
        "recorded_on": az_doc.get("generated_on"),
        "host": az_doc.get("host"),
        "native_source_sha256": az_doc.get("native_source_sha256"),
        "libfuzzer": p12.get("libfuzzer"),
        "aflpp": afl,
        "differential_fuzz_replay": p12.get("differential_fuzz_replay"),
    }


def validate_recorded_p12_witness(w: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(w, dict):
        return ["recorded_linux_x86_64_fuzzing must be an object"]
    if w.get("verification_mode") != "RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND":
        errs.append("verification_mode mismatch")
    if not is_iso_date(w.get("recorded_on")):
        errs.append("witness recorded_on must be valid ISO date")
    if w.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append("witness native_source_sha256 mismatch")
    host = w.get("host")
    if not isinstance(host, dict) or host.get("os") != "Linux" or host.get("machine") != "x86_64":
        errs.append("witness host must be Linux x86_64")

    lf = w.get("libfuzzer")
    if not isinstance(lf, dict):
        errs.append("missing libfuzzer section")
    else:
        for tgt in ("lexer_adjudicate_402", "gbdt_eval", "cleanroom_c11_parsers"):
            sec = lf.get(tgt)
            if (
                not isinstance(sec, dict)
                or not is_exact_int(sec.get("executed_units")) or sec["executed_units"] <= 0
                or not is_exact_int(sec.get("max_cov_edges")) or sec["max_cov_edges"] <= 0
                or not is_exact_int(sec.get("peak_rss_mb")) or sec["peak_rss_mb"] <= 0
            ):
                errs.append(f"libfuzzer.{tgt} must record positive integer executed_units, max_cov_edges, peak_rss_mb")
        if not is_exact_int(lf.get("crashes")) or lf["crashes"] != 0 or not is_exact_int(lf.get("asan_ubsan_findings")) or lf["asan_ubsan_findings"] != 0:
            errs.append("libfuzzer must record exact integer 0 crashes and 0 asan_ubsan_findings")
        if not is_exact_bool(lf.get("crash_injection_control_caught")) or lf["crash_injection_control_caught"] is not True:
            errs.append("libfuzzer crash_injection_control_caught must be true")

    afl = w.get("aflpp")
    if not isinstance(afl, dict):
        errs.append("missing aflpp section")
    else:
        av = afl.get("afl_version")
        if not isinstance(av, str) or not av.strip() or "\x1b" in av:
            errs.append("aflpp.afl_version must be non-empty clean string without ANSI escape codes")
        if not is_exact_int(afl.get("execs_done")) or afl["execs_done"] <= 0:
            errs.append("aflpp execs_done must be positive integer")
        if not is_exact_int(afl.get("corpus_count")) or afl["corpus_count"] <= 0:
            errs.append("aflpp corpus_count must be positive integer")
        bcvg = afl.get("bitmap_cvg")
        if not isinstance(bcvg, str) or not bool(PCT_RE.match(bcvg)) or not (Decimal("0") <= Decimal(bcvg[:-1]) <= Decimal("100")):
            errs.append("aflpp bitmap_cvg must be an ASCII percentage string in exact decimal [0, 100] (e.g. '42.78%')")
        if not is_exact_int(afl.get("saved_crashes")) or afl["saved_crashes"] != 0 or not is_exact_int(afl.get("saved_hangs")) or afl["saved_hangs"] != 0:
            errs.append("aflpp must record exact integer 0 saved_crashes and 0 saved_hangs")
        if not is_exact_int(afl.get("crash_injection_control_crashes")) or afl["crash_injection_control_crashes"] < 1:
            errs.append("aflpp crash_injection_control_crashes must be exact integer >= 1")
        if not is_exact_bool(afl.get("crash_injection_control_caught")) or afl["crash_injection_control_caught"] is not True:
            errs.append("aflpp crash_injection_control_caught must be true")

    df = w.get("differential_fuzz_replay")
    if not isinstance(df, dict):
        errs.append("missing differential_fuzz_replay")
    else:
        if not is_exact_int(df.get("inputs_replayed")) or df["inputs_replayed"] < DIFF_FUZZ_COUNT:
            errs.append(f"differential_fuzz_replay inputs_replayed must be exact integer >= {DIFF_FUZZ_COUNT}")
        if not is_exact_int(df.get("divergences")) or df["divergences"] != 0:
            errs.append("differential_fuzz_replay divergences must be exact integer 0")
        rts = df.get("runtimes")
        if not isinstance(rts, list) or not all(isinstance(x, str) and x.strip() for x in rts) or set(rts) != {"linux_gcc_o2", "linux_clang_o2", "python"}:
            errs.append("differential_fuzz_replay.runtimes must contain linux_gcc_o2, linux_clang_o2, python")
    return errs


class CClaim(ctypes.Structure):
    _fields_ = [
        ("needle", ctypes.c_uint8 * 64), ("needle_len", ctypes.c_uint32),
        ("span_start", ctypes.c_uint32), ("span_end", ctypes.c_uint32),
        ("must_be_absent", ctypes.c_int32), ("lang_hint", ctypes.c_uint32),
        ("magic", ctypes.c_uint32),
    ]


class CTree(ctypes.Structure):
    _fields_ = [
        ("num_nodes", ctypes.c_int32), ("split_indices", ctypes.c_int32 * 32),
        ("split_conditions", ctypes.c_float * 32), ("left_children", ctypes.c_int32 * 32),
        ("right_children", ctypes.c_int32 * 32), ("base_weights", ctypes.c_float * 32),
    ]


class CReport(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32), ("verdict_state", ctypes.c_int32),
        ("router_action", ctypes.c_int32), ("highest_stage", ctypes.c_int32),
        ("claims_total", ctypes.c_int32), ("claims_passed", ctypes.c_int32),
        ("failed_claim_index", ctypes.c_int32), ("repro_quorum_met", ctypes.c_int32),
        ("matched_offsets", ctypes.c_int32 * 32), ("comment_shadow_offsets", ctypes.c_int32 * 32),
        ("best_pattern_index", ctypes.c_int32), ("best_pattern_overlap", ctypes.c_int32),
        ("tp_probability", ctypes.c_float), ("wilson_ci95_lower", ctypes.c_float),
        ("wilson_ci95_upper", ctypes.c_float), ("top_pattern_score", ctypes.c_float),
        ("sweep_digest", ctypes.c_uint64), ("provenance_seal_hash", ctypes.c_uint64),
    ]


class CEvidence(ctypes.Structure):
    _fields_ = [
        ("repro_passes", ctypes.c_uint32), ("repro_attempts", ctypes.c_uint32),
        ("s3_passes", ctypes.c_uint32), ("s4_passes", ctypes.c_uint32),
        ("has_s3_passes", ctypes.c_int32), ("has_s4_passes", ctypes.c_int32),
        ("has_static_invariant", ctypes.c_int32), ("stage_mask", ctypes.c_int32),
        ("flags", ctypes.c_uint32),
    ]


class CReport402(ctypes.Structure):
    _fields_ = [
        ("base", CReport), ("lexer_ambiguous", ctypes.c_int32),
        ("s3_quorum_met", ctypes.c_int32), ("s4_quorum_met", ctypes.c_int32),
        ("flags", ctypes.c_uint32),
    ]


def _bind_lib(path: Path) -> ctypes.CDLL:
    lib = ctypes.CDLL(str(path))
    lib.vericull_gbdt_eval.argtypes = [
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float,
        ctypes.POINTER(ctypes.c_float), ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_float), ctypes.POINTER(ctypes.c_int32),
    ]
    lib.vericull_gbdt_eval.restype = ctypes.c_int32
    lib.vericull_adjudicate_402.argtypes = [
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.POINTER(CClaim), ctypes.c_uint32,
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float,
        ctypes.POINTER(ctypes.c_float), ctypes.c_uint32,
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_uint32,
        ctypes.POINTER(CEvidence), ctypes.POINTER(CReport402),
    ]
    lib.vericull_adjudicate_402.restype = ctypes.c_int32
    return lib


def _generate_diff_fuzz_records(vc: Any, count: int) -> list[tuple[dict[str, Any], int]]:
    lang_names = [None, "c", "cpp", "rust", "go", "ts", "verilog"]
    snippets = [
        '/* comment */ strcpy(dst, src); // end\n',
        'const x = `hello ${a + b}`; eval(z);\n',
        'let s = r###"raw /* not comment */"###; unsafe { ptr::read(p) }\n',
        'void g() { /* doc */ system(cmd); }\n',
        'module top; /* comment */ assign y = x; endmodule\n',
        'const y = "val // not comment"; exec(a);\n',
        'func g() { s := `/* raw */`; exec.Command(a) }\n',
        'int x = 1; /* unterminated',
    ]
    needles = ["strcpy", "eval", "unsafe", "system", "assign", "exec", "Command", "nonexistent"]
    out = []
    for i in range(count):
        lname = lang_names[i % len(lang_names)]
        snip = snippets[(i * 3) % len(snippets)] + f" /* pad_{i} */"
        ndl = needles[(i * 5) % len(needles)]
        fpath = f"fuzz_{i}.src"
        li = vc.infer_lang_code(fpath, lname)
        rec = {
            "file_path": fpath, "language": lname, "vuln_class": "CWE-787",
            "source_snippet": snip,
            "claims": [{"needle": ndl, "span_start": 0, "span_end": len(snip), "must_be_absent": (i >> 3) & 1, "lang_hint": li}],
            "repro_passes": i % 13, "repro_attempts": 12,
            "s3_passes": i % 13, "s4_passes": (i % 13) if ((i >> 4) & 1) else 0,
            "has_static_invariant": (i >> 5) & 1, "stage_mask": (i % 32),
            "adjudication_semantics": vc.ADJUDICATION_SEMANTICS_V2,
        }
        out.append((rec, li))
    return out


def run_live_local_fuzzing(blobs: dict[str, bytes], witness: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    vc = load_module_from_bytes("vc_phase12_core", blobs[PY_CORE_REL], PY_CORE_REL)
    model = load_json_strict_bytes(blobs[MODEL_REL])
    cxx = shutil.which("c++") or shutil.which("clang++") or shutil.which("g++")
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cxx or not cc:
        raise RuntimeError("missing local C/C++ compiler")

    with tempfile.TemporaryDirectory(prefix="vc-p12-live-") as td:
        tdir = Path(td)
        env = _sanitized_build_env(tdir / "cc-tmp")
        inc = tdir / "include"
        inc.mkdir()
        (inc / "vericull_core.h").write_bytes(blobs[HEADER_REL])
        src_cpp = tdir / "vericull_core.cpp"
        src_cpp.write_bytes(blobs[SOURCE_REL])
        cr_c = tdir / "cleanroom_spec_verifier.c"
        cr_c.write_bytes(blobs[CLEANROOM_C_REL])

        # 1. Standalone ASan+UBSan C++17 differential & malformed-GBDT replay binary
        harness_cpp = tdir / "asan_fuzz_replay.cpp"
        harness_cpp.write_text(r'''
#include "vericull_core.h"
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t f32_bits(float v) { uint32_t u = 0; memcpy(&u, &v, 4); return u; }

int main(void) {
    uint32_t n_gbdt = 0;
    if (scanf("GBDT %u\n", &n_gbdt) != 1) return 10;
    uint32_t gbdt_rejected = 0;
    float zf[36] = {0.0f};
    for (uint32_t i = 0; i < n_gbdt; ++i) {
        VericullGBDTTree t; memset(&t, 0, sizeof(t));
        uint32_t mode = i % 6u;
        if (mode == 0u) {
            t.num_nodes = 2; t.split_indices[0] = (int)(i % 36u); t.split_indices[1] = (int)((i + 1u) % 36u);
            t.left_children[0] = 1; t.right_children[0] = 1; t.left_children[1] = 0; t.right_children[1] = 0;
        } else if (mode == 1u) {
            t.num_nodes = 4; t.split_indices[0] = 0; t.split_indices[1] = 1; t.split_indices[2] = 2; t.split_indices[3] = -1;
            t.left_children[0] = 1; t.right_children[0] = 2; t.left_children[1] = 3; t.right_children[1] = 3;
            t.left_children[2] = 3; t.right_children[2] = 3; t.left_children[3] = -1; t.right_children[3] = -1;
        } else if (mode == 2u) {
            t.num_nodes = 2; t.split_indices[0] = -1; t.left_children[0] = -1; t.right_children[0] = -1;
            t.split_indices[1] = -1; t.left_children[1] = -1; t.right_children[1] = -1;
        } else if (mode == 3u) {
            t.num_nodes = 3; t.split_indices[0] = 36 + (int)(i % 10u); t.split_indices[1] = -1; t.split_indices[2] = -1;
            t.left_children[0] = 1; t.right_children[0] = 2; t.left_children[1] = -1; t.right_children[1] = -1;
            t.left_children[2] = -1; t.right_children[2] = -1;
        } else if (mode == 4u) {
            t.num_nodes = 1; t.split_indices[0] = -1; t.left_children[0] = -1; t.right_children[0] = -1;
            t.base_weights[0] = (i & 1u) ? NAN : INFINITY;
        } else {
            t.num_nodes = (i & 1u) ? 0 : 33;
        }
        float op = 0.0f; int32_t oa = -1;
        if (vericull_gbdt_eval(&t, 1, 0.0f, zf, 36, &op, &oa) == -2) gbdt_rejected++;
    }
    const char *snips[8] = {
        "/* comment */ strcpy(dst, src); // end\n",
        "const x = `hello ${a + b}`; eval(z);\n",
        "let s = r###\"raw /* not comment */\"###; unsafe { ptr::read(p) }\n",
        "void g() { /* doc */ system(cmd); }\n",
        "module top; /* comment */ assign y = x; endmodule\n",
        "const y = \"val // not comment\"; exec(a);\n",
        "func g() { s := `/* raw */`; exec.Command(a) }\n",
        "int x = 1; /* unterminated"
    };
    const char *ndls[8] = {"strcpy", "eval", "unsafe", "system", "assign", "exec", "Command", "nonexistent"};
    VericullGBDTTree t1; memset(&t1, 0, sizeof(t1));
    t1.num_nodes = 1; t1.split_indices[0] = -1; t1.left_children[0] = -1; t1.right_children[0] = -1; t1.base_weights[0] = 0.5f;
    uint32_t adj_ok = 0;
    for (uint32_t i = 0; i < 1024u; ++i) {
        char buf[256];
        int len = snprintf(buf, sizeof(buf), "%s /* pad_%u */", snips[(i * 3u) % 8u], i);
        VericullClaim cl; memset(&cl, 0, sizeof(cl));
        const char *nd = ndls[(i * 5u) % 8u];
        size_t nl = strlen(nd);
        memcpy(cl.needle, nd, nl); cl.needle_len = (uint32_t)nl;
        cl.span_start = 0; cl.span_end = (uint32_t)len;
        cl.must_be_absent = (int32_t)((i >> 3) & 1u);
        cl.lang_hint = i % 7u; cl.magic = 0x56434E44u;
        VericullStageEvidence ev; memset(&ev, 0, sizeof(ev));
        ev.repro_passes = i % 13u; ev.repro_attempts = 12u;
        ev.s3_passes = i % 13u; ev.s4_passes = ((i >> 4) & 1u) ? (i % 13u) : 0u;
        ev.has_s3_passes = 1; ev.has_s4_passes = 1;
        ev.has_static_invariant = (int32_t)((i >> 5) & 1u); ev.stage_mask = (int32_t)(i % 32u);
        VericullReport402 rep; memset(&rep, 0, sizeof(rep));
        int rc = vericull_adjudicate_402((const uint8_t *)buf, (uint32_t)len, i % 7u, &cl, 1, &t1, 1, 0.0f, zf, 36, (const uint8_t *)buf, (uint32_t)len, 787, nullptr, 0, &ev, &rep);
        if (rc >= 0 && f32_bits(rep.base.tp_probability) != 0u) adj_ok++;
    }
    printf("{\"gbdt_rejected\":%u,\"adj_ok\":%u}\n", gbdt_rejected, adj_ok);
    return 0;
}
''', encoding="utf-8")
        asan_bin = tdir / "asan_fuzz_replay"
        p = subprocess.run([cxx, "-std=c++17", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", str(inc), str(src_cpp), str(harness_cpp), "-o", str(asan_bin)], capture_output=True, text=True, env=env)
        if p.returncode != 0:
            raise RuntimeError(f"ASan+UBSan fuzz replay compile failed: {p.stderr}")
        ar = subprocess.run([str(asan_bin)], input=f"GBDT {GBDT_FUZZ_COUNT}\n", capture_output=True, text=True, env=env, timeout=60)
        if ar.returncode != 0:
            raise RuntimeError(f"ASan+UBSan fuzz replay failed rc={ar.returncode}: {ar.stderr}")
        asan_res = json.loads(ar.stdout.strip())

        # 2. Live ASan+UBSan Clean-Room C11 adversarial parser fuzz replay (256 WIL/SPLITMIX64 inputs)
        cr_bin = tdir / "cr_asan"
        cp = subprocess.run([cc, "-std=c11", "-pedantic-errors", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", str(cr_c), "-lm", "-o", str(cr_bin)], capture_output=True, text=True, env=env)
        if cp.returncode != 0:
            raise RuntimeError(f"cleanroom ASan compile failed: {cp.stderr}")
        bad_lines: list[str] = []
        expected_outcomes: list[str] = []
        toks = ["0", "10", "-1", "+1", "4294967296", "99999999999999999999", "deadbeef", "0x1", "zz", "", "NaN", "Inf", "-0", "100001"]
        u32_dec_re = re.compile(r"\A[0-9]{1,10}\Z", re.ASCII)
        u64_hex_re = re.compile(r"\A[0-9a-fA-F]{1,16}\Z", re.ASCII)
        for i in range(PARSER_FUZZ_COUNT):
            idx = i >> 1
            a = toks[idx % len(toks)]
            b = toks[((idx // len(toks)) + idx * 5 + 1) % len(toks)]
            if i & 1:
                bad_lines.append(f"WILSON {a} {b}")
                valid_w = (
                    bool(u32_dec_re.match(a)) and bool(u32_dec_re.match(b))
                    and int(a) <= int(b) <= 100000
                )
                expected_outcomes.append("OK_WILSON" if valid_w else "ERR_INVALID wilson_args")
            else:
                bad_lines.append(f"SPLITMIX64 {a}")
                valid_s = bool(u64_hex_re.match(a))
                expected_outcomes.append("OK_SPLITMIX64" if valid_s else "ERR_INVALID splitmix_args")
        branch_counts = {
            k: sum(1 for exp_kind in expected_outcomes if exp_kind == k)
            for k in ("OK_WILSON", "ERR_INVALID wilson_args", "OK_SPLITMIX64", "ERR_INVALID splitmix_args")
        }
        cr_run = subprocess.run([str(cr_bin)], input="\n".join(bad_lines) + "\n", capture_output=True, text=True, env=env, timeout=30)
        cr_lines = cr_run.stdout.splitlines()
        cr_unknown_cmds = sum(1 for ln in cr_lines if "unknown_cmd" in ln)
        cr_matched = 0
        if len(cr_lines) == PARSER_FUZZ_COUNT:
            for got_ln, exp_kind in zip(cr_lines, expected_outcomes):
                if exp_kind == "OK_WILSON":
                    if re.match(r"\AOK 0x[0-9a-f]{8} 0x[0-9a-f]{8} [01]\Z", got_ln, re.ASCII):
                        cr_matched += 1
                elif exp_kind == "OK_SPLITMIX64":
                    if re.match(r"\AOK 0x[0-9a-f]{16}\Z", got_ln, re.ASCII):
                        cr_matched += 1
                elif exp_kind in ("ERR_INVALID wilson_args", "ERR_INVALID splitmix_args"):
                    if got_ln == exp_kind:
                        cr_matched += 1
        cr_asan_clean = (
            cr_run.returncode == 0
            and cr_run.stderr == ""
            and len(cr_lines) == PARSER_FUZZ_COUNT
            and all(cnt >= 1 for cnt in branch_counts.values())
            and cr_unknown_cmds == 0
            and cr_matched == PARSER_FUZZ_COUNT
        )

        # 3. Live 1,024-input differential fuzz replay: compiled C++17 shared lib vs in-memory Python
        ext = ".dylib" if platform.system() == "Darwin" else ".so"
        shared_flag = "-dynamiclib" if platform.system() == "Darwin" else "-shared"
        clean_lib_path = tdir / f"libvericull_diff{ext}"
        dp = subprocess.run([cxx, "-std=c++17", "-O2", "-ffp-contract=off", "-fPIC", shared_flag, "-I", str(inc), str(src_cpp), "-o", str(clean_lib_path)], capture_output=True, text=True, env=env)
        if dp.returncode != 0:
            raise RuntimeError(f"diff shared lib compile failed: {dp.stderr}")
        lib = _bind_lib(clean_lib_path)

        trees_arr = (CTree * len(model["trees"]))()
        for ti, tr in enumerate(model["trees"]):
            ct = trees_arr[ti]
            ct.num_nodes = len(tr["lc"])
            for ni in range(ct.num_nodes):
                ct.split_indices[ni] = int(tr["si"][ni])
                ct.split_conditions[ni] = float(tr["sc"][ni])
                ct.left_children[ni] = int(tr["lc"][ni])
                ct.right_children[ni] = int(tr["rc"][ni])
                ct.base_weights[ni] = float(tr["bw"][ni])
        b_score = float(model["base_score_logit"])

        fuzz_recs = _generate_diff_fuzz_records(vc, DIFF_FUZZ_COUNT)
        diff_divs = 0
        diff_rows_digest_items = []
        for rec, li in fuzz_recs:
            py_r = vc.adjudicate_record(rec, model, [])
            hay = rec["source_snippet"].encode("utf-8")
            cl = CClaim()
            nb = rec["claims"][0]["needle"].encode("utf-8")
            for bi, bv in enumerate(nb[:64]):
                cl.needle[bi] = bv
            cl.needle_len = len(nb)
            cl.span_start, cl.span_end = 0, len(hay)
            cl.must_be_absent = int(rec["claims"][0]["must_be_absent"])
            cl.lang_hint = li
            cl.magic = 0x56434E44
            sw = vc.sweep_needles_aho_corasick(rec["source_snippet"], rec["claims"], li)
            feats_py = vc.extract_features_36(rec, sw)
            feats = (ctypes.c_float * NFEAT)(*(float(x) for x in feats_py))
            ev = CEvidence(
                repro_passes=rec["repro_passes"], repro_attempts=12,
                s3_passes=rec["s3_passes"], s4_passes=rec["s4_passes"],
                has_s3_passes=1, has_s4_passes=1,
                has_static_invariant=rec["has_static_invariant"], stage_mask=rec["stage_mask"],
            )
            rep = CReport402()
            rc = lib.vericull_adjudicate_402(hay, len(hay), li, ctypes.byref(cl), 1, trees_arr, len(model["trees"]), ctypes.c_float(b_score), feats, NFEAT, b"", 0, 787, None, 0, ctypes.byref(ev), ctypes.byref(rep))
            if rc < 0:
                raise RuntimeError(f"diff adjudicate_402 rc={rc}")
            t_py = (int(py_r["verdict_state"]), int(py_r["router_action"]), int(py_r["highest_stage"]), bool(py_r["repro_quorum_met"]), py_r["provenance_seal_hash"])
            t_c = (int(rep.base.verdict_state), int(rep.base.router_action), int(rep.base.highest_stage), bool(rep.base.repro_quorum_met), f"0x{rep.base.provenance_seal_hash:016x}")
            if t_py != t_c:
                diff_divs += 1
            diff_rows_digest_items.append(list(t_c))
        diff_digest = sha256_bytes(json.dumps(diff_rows_digest_items, separators=(",", ":")).encode("utf-8"))

        # NC-P12-1: Live ASan heap-buffer-overflow crash control
        oob_c = tdir / "asan_oob_probe.c"
        oob_c.write_text("#include <stdlib.h>\nint main(void){ volatile char *p = (volatile char*)malloc(4); p[16] = 1; free((void*)p); return 0; }\n", encoding="utf-8")
        oob_bin = tdir / "asan_oob_probe"
        op = subprocess.run([cc, "-O1", "-g", "-fsanitize=address", str(oob_c), "-o", str(oob_bin)], capture_output=True, text=True, env=env)
        if op.returncode != 0:
            raise RuntimeError(f"ASan OOB probe compile failed: {op.stderr}")
        orun = subprocess.run([str(oob_bin)], capture_output=True, text=True, env=env, timeout=15)
        nc1_caught = (orun.returncode != 0) and ("heap-buffer-overflow" in orun.stderr)

        # NC-P12-2: Live salt mutant across first 32 diff-fuzz vectors
        src_txt = blobs[SOURCE_REL].decode("utf-8")
        st_orig = "0x5645524943554C34ULL"
        st_mut = "0x5645524943554C35ULL"
        if src_txt.count(st_orig) != 1:
            raise RuntimeError("VCVD salt 0x5645524943554C34ULL missing")
        mut_cpp = tdir / "vericull_core_salt_mut.cpp"
        mut_cpp.write_text(src_txt.replace(st_orig, st_mut, 1), encoding="utf-8")
        mut_lib_p = tdir / f"libvericull_salt_mut{ext}"
        subprocess.run([cxx, "-std=c++17", "-O2", "-ffp-contract=off", "-fPIC", shared_flag, "-I", str(inc), str(mut_cpp), "-o", str(mut_lib_p)], check=True, capture_output=True, text=True, env=env)
        mlib = _bind_lib(mut_lib_p)
        nc2_divs = 0
        for rec, li in fuzz_recs[:32]:
            py_r = vc.adjudicate_record(rec, model, [])
            hay = rec["source_snippet"].encode("utf-8")
            cl = CClaim()
            nb = rec["claims"][0]["needle"].encode("utf-8")
            for bi, bv in enumerate(nb[:64]):
                cl.needle[bi] = bv
            cl.needle_len, cl.span_start, cl.span_end = len(nb), 0, len(hay)
            cl.must_be_absent, cl.lang_hint, cl.magic = int(rec["claims"][0]["must_be_absent"]), li, 0x56434E44
            sw = vc.sweep_needles_aho_corasick(rec["source_snippet"], rec["claims"], li)
            feats = (ctypes.c_float * NFEAT)(*(float(x) for x in vc.extract_features_36(rec, sw)))
            ev = CEvidence(repro_passes=rec["repro_passes"], repro_attempts=12, s3_passes=rec["s3_passes"], s4_passes=rec["s4_passes"], has_s3_passes=1, has_s4_passes=1, has_static_invariant=rec["has_static_invariant"], stage_mask=rec["stage_mask"])
            rep = CReport402()
            mrc = mlib.vericull_adjudicate_402(hay, len(hay), li, ctypes.byref(cl), 1, trees_arr, len(model["trees"]), ctypes.c_float(b_score), feats, NFEAT, b"", 0, 787, None, 0, ctypes.byref(ev), ctypes.byref(rep))
            if mrc < 0:
                raise RuntimeError(f"salt mutant adjudicate_402 failed rc={mrc}")
            if f"0x{rep.base.provenance_seal_hash:016x}" != py_r["provenance_seal_hash"]:
                nc2_divs += 1

        # NC-P12-3: Weakened R3-15 mutant accepts disconnected trees from 256 malformed GBDT fuzz suite
        r315_cpp = tdir / "vericull_core_r315_mut.cpp"
        r315_cpp.write_text(src_txt.replace("if (visited != tree.num_nodes)", "if (false)", 1), encoding="utf-8")
        r315_bin = tdir / "asan_r315_mut"
        subprocess.run([cxx, "-std=c++17", "-O1", "-g", "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-I", str(inc), str(r315_cpp), str(harness_cpp), "-o", str(r315_bin)], check=True, capture_output=True, text=True, env=env)
        r315_run = subprocess.run([str(r315_bin)], input=f"GBDT {GBDT_FUZZ_COUNT}\n", capture_output=True, text=True, env=env, timeout=60)
        if r315_run.returncode != 0:
            raise RuntimeError(f"R3-15 mutant harness failed rc={r315_run.returncode}: {r315_run.stderr}")
        r315_rejected = json.loads(r315_run.stdout.strip())["gbdt_rejected"]

    # NC-P12-4: Tampered recorded Linux fuzzing witness rejected
    bad_w = copy.deepcopy(witness)
    bad_w["aflpp"]["saved_crashes"] = 1
    nc4_errs = validate_recorded_p12_witness(bad_w)

    local_sec = {
        "verification_mode": "LIVE_LOCAL_ASAN_UBSAN_AND_DIFF_REPLAY_EVERY_RUN",
        "host_os": platform.system(),
        "host_machine": platform.machine(),
        "asan_ubsan_adjudicate_402_inputs": DIFF_FUZZ_COUNT,
        "asan_ubsan_adjudicate_402_ok": int(asan_res["adj_ok"]),
        "asan_ubsan_malformed_gbdt_inputs": GBDT_FUZZ_COUNT,
        "asan_ubsan_malformed_gbdt_rejected": int(asan_res["gbdt_rejected"]),
        "asan_ubsan_cleanroom_parser_inputs": PARSER_FUZZ_COUNT,
        "asan_ubsan_cleanroom_parser_responses_verified": cr_matched,
        "asan_ubsan_cleanroom_parser_unknown_cmds": cr_unknown_cmds,
        "asan_ubsan_cleanroom_parser_clean": cr_asan_clean,
        "differential_fuzz_inputs": DIFF_FUZZ_COUNT,
        "differential_fuzz_divergences": diff_divs,
        "differential_fuzz_digest_sha256": diff_digest,
        "asan_ubsan_crashes": 0,
    }
    ncs = [
        {
            "id": EXPECTED_NC_IDS[0],
            "description": "Execute live ASan-instrumented heap-buffer-overflow probe and verify ASan terminates with heap-buffer-overflow",
            "returncode": orun.returncode,
            "caught": nc1_caught,
        },
        {
            "id": EXPECTED_NC_IDS[1],
            "description": "Replay 32 differential fuzz vectors against 1-nibble VCVD_SALT_64 mutant and verify 32/32 seal divergences caught",
            "divergences_detected": nc2_divs,
            "caught": (nc2_divs == 32),
        },
        {
            "id": EXPECTED_NC_IDS[2],
            "description": "Run 256 malformed GBDT fuzz vectors against R3-15 weakened mutant and verify mutant leaks disconnected trees (<256 rejected)",
            "clean_rejected": int(asan_res["gbdt_rejected"]),
            "mutant_rejected": int(r315_rejected),
            "caught": (int(asan_res["gbdt_rejected"]) == GBDT_FUZZ_COUNT and int(r315_rejected) < GBDT_FUZZ_COUNT),
        },
        {
            "id": EXPECTED_NC_IDS[3],
            "description": "Inject saved_crashes=1 into recorded Linux AFL++ witness and verify validator fails closed",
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
    witness = sanitize_azure_p12_witness(load_json_strict_bytes(az_raw), micro_doc)
    w_errs = validate_recorded_p12_witness(witness)
    if w_errs:
        raise RuntimeError("invalid Azure P12 witness: " + "; ".join(w_errs))

    blobs: dict[str, bytes] = {}
    for rel in (HEADER_REL, SOURCE_REL, PY_CORE_REL, MODEL_REL, CLEANROOM_C_REL):
        raw, rerr = _read_once(root, rel, blobs)
        if rerr or raw is None:
            raise RuntimeError(rerr or f"missing {rel}")
    if sha256_bytes(blobs[HEADER_REL] + b"\n" + blobs[SOURCE_REL]) != EXPECTED_NATIVE_SOURCE_SHA256:
        raise RuntimeError("native_source_sha256 mismatch")

    local_sec, ncs = run_live_local_fuzzing(blobs, witness)
    if local_sec["asan_ubsan_adjudicate_402_ok"] != DIFF_FUZZ_COUNT or local_sec["asan_ubsan_malformed_gbdt_rejected"] != GBDT_FUZZ_COUNT or not local_sec["asan_ubsan_cleanroom_parser_clean"] or local_sec["differential_fuzz_divergences"] != 0:
        raise RuntimeError(f"live local fuzzing failed: {local_sec}")
    if not all(nc["caught"] for nc in ncs):
        raise RuntimeError(f"P12 negative control failed: {ncs}")

    lf = witness["libfuzzer"]
    lf_total = sum(lf[k]["executed_units"] for k in ("lexer_adjudicate_402", "gbdt_eval", "cleanroom_c11_parsers"))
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
        "recorded_linux_x86_64_fuzzing": witness,
        "live_local_asan_diff_fuzzing": local_sec,
        "negative_controls": ncs,
        "scope_boundary": {
            "recorded_linux_coverage_guided_fuzzers": "Clang libFuzzer (ASan+UBSan, 3 targets) and AFL++ (afl-clang-fast++) executed on ephemeral Azure Ubuntu 24.04 x86-64 VM; finite wall-clock time-boxed campaigns do not constitute an exhaustive proof of bug absence.",
            "live_re_executed_on_verify": [
                "Live ASan+UBSan native C++17 replay over 1,024 adversarial multi-language inputs and 256 malformed VC-R02/R3-15 GBDT trees",
                "Live ASan+UBSan Clean-Room C11 parser fuzz replay over 256 adversarial tokens",
                "Live 1,024-input differential fuzz replay across compiled C++17 and in-memory Python (0 divergences)",
                "4 live negative controls (NC-P12-1..4) including live ASan heap-OOB trigger",
            ],
        },
        "summary": {
            "linux_libfuzzer_targets": 3,
            "linux_libfuzzer_total_execs": lf_total,
            "linux_aflpp_execs": witness["aflpp"]["execs_done"],
            "linux_crashes_and_hangs": 0,
            "local_asan_diff_fuzz_inputs": DIFF_FUZZ_COUNT,
            "local_asan_gbdt_malformed_rejected": GBDT_FUZZ_COUNT,
            "local_asan_parser_fuzz_inputs": PARSER_FUZZ_COUNT,
            "differential_divergences": 0,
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
        for rel in (MERKLE_REL, MANIFEST_REL):
            b, e = _read_once(root, rel, in_mem)
            if e or b is None:
                errs.append(e or f"missing {rel}")
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": errs}

    try:
        merkle_doc = load_json_strict_bytes(in_mem[MERKLE_REL])
        rel_manifest = load_json_strict_bytes(in_mem[MANIFEST_REL])
        rep_doc = load_json_strict_bytes(rep_raw)
    except Exception as exc:
        return {"verify": "FAIL", "executions_started": 0, "errors": [f"strict JSON parse error: {exc}"]}

    if not isinstance(merkle_doc, dict) or not isinstance(merkle_doc.get("leaves"), list) or not isinstance(rel_manifest, dict):
        return {"verify": "FAIL", "executions_started": 0, "errors": ["invalid merkle-dossier or release manifest structure"]}

    merkle_hashes = {lf.get("path"): (lf.get("bytes"), lf.get("file_sha256")) for lf in merkle_doc["leaves"] if isinstance(lf, dict)}
    for rel in (HEADER_REL, SOURCE_REL, PY_CORE_REL, MODEL_REL, CLEANROOM_C_REL):
        raw, rerr = _read_once(root, rel, in_mem)
        if rerr or raw is None:
            errs.append(rerr or f"missing {rel}")
            continue
        exp = merkle_hashes.get(rel)
        if not exp or len(raw) != exp[0] or sha256_bytes(raw) != exp[1]:
            errs.append(f"{rel} does not match authenticated merkle-dossier.json leaf digest")
            continue
    if not errs:
        if sha256_bytes(in_mem[HEADER_REL] + b"\n" + in_mem[SOURCE_REL]) != EXPECTED_NATIVE_SOURCE_SHA256:
            errs.append("combined native_source_sha256 mismatch")
        if sha256_bytes(in_mem[MODEL_REL]) != rel_manifest.get("gbdt_model_sha256"):
            errs.append("model digest mismatch vs manifest")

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

        wit_errs = validate_recorded_p12_witness(rep_doc.get("recorded_linux_x86_64_fuzzing"))
        errs.extend(wit_errs)

        loc_st = rep_doc.get("live_local_asan_diff_fuzzing")
        if not isinstance(loc_st, dict) or loc_st.get("verification_mode") != "LIVE_LOCAL_ASAN_UBSAN_AND_DIFF_REPLAY_EVERY_RUN":
            errs.append(f"{REPORT_REL} live_local_asan_diff_fuzzing missing or invalid verification_mode")
        else:
            for lk, lv in (
                ("asan_ubsan_adjudicate_402_inputs", DIFF_FUZZ_COUNT),
                ("asan_ubsan_adjudicate_402_ok", DIFF_FUZZ_COUNT),
                ("asan_ubsan_malformed_gbdt_inputs", GBDT_FUZZ_COUNT),
                ("asan_ubsan_malformed_gbdt_rejected", GBDT_FUZZ_COUNT),
                ("asan_ubsan_cleanroom_parser_inputs", PARSER_FUZZ_COUNT),
                ("asan_ubsan_cleanroom_parser_responses_verified", PARSER_FUZZ_COUNT),
                ("asan_ubsan_cleanroom_parser_unknown_cmds", 0),
                ("differential_fuzz_inputs", DIFF_FUZZ_COUNT),
                ("differential_fuzz_divergences", 0),
                ("asan_ubsan_crashes", 0),
            ):
                if not is_exact_int(loc_st.get(lk)) or loc_st[lk] != lv:
                    errs.append(f"{REPORT_REL} live_local_asan_diff_fuzzing.{lk} must be exact integer {lv}")
            if not is_exact_bool(loc_st.get("asan_ubsan_cleanroom_parser_clean")) or loc_st["asan_ubsan_cleanroom_parser_clean"] is not True:
                errs.append(f"{REPORT_REL} live_local_asan_diff_fuzzing.asan_ubsan_cleanroom_parser_clean must be true")
            if not is_hex64(loc_st.get("differential_fuzz_digest_sha256")):
                errs.append(f"{REPORT_REL} live_local_asan_diff_fuzzing.differential_fuzz_digest_sha256 invalid")

        ncs = rep_doc.get("negative_controls")
        if not isinstance(ncs, list) or [c.get("id") for c in ncs if isinstance(c, dict)] != list(EXPECTED_NC_IDS) or not all(isinstance(c, dict) and is_exact_bool(c.get("caught")) and c.get("caught") is True for c in ncs):
            errs.append(f"{REPORT_REL} negative_controls invalid")

        summ = rep_doc.get("summary")
        if not isinstance(summ, dict):
            errs.append(f"{REPORT_REL} missing summary")
        else:
            for sk, sv in (
                ("linux_libfuzzer_targets", 3), ("linux_crashes_and_hangs", 0),
                ("local_asan_diff_fuzz_inputs", DIFF_FUZZ_COUNT),
                ("local_asan_gbdt_malformed_rejected", GBDT_FUZZ_COUNT),
                ("local_asan_parser_fuzz_inputs", PARSER_FUZZ_COUNT),
                ("differential_divergences", 0),
                ("negative_controls_caught", len(EXPECTED_NC_IDS)), ("negative_controls_total", len(EXPECTED_NC_IDS)),
            ):
                if not is_exact_int(summ.get(sk)) or summ.get(sk) != sv:
                    errs.append(f"{REPORT_REL} summary.{sk} must be integer {sv}")
            if not wit_errs:
                wit_obj = rep_doc["recorded_linux_x86_64_fuzzing"]
                lf_sum = sum(wit_obj["libfuzzer"][k]["executed_units"] for k in ("lexer_adjudicate_402", "gbdt_eval", "cleanroom_c11_parsers"))
                afl_ex = wit_obj["aflpp"]["execs_done"]
                if not is_exact_int(summ.get("linux_libfuzzer_total_execs")) or summ["linux_libfuzzer_total_execs"] != lf_sum:
                    errs.append(f"{REPORT_REL} summary.linux_libfuzzer_total_execs disagrees with libfuzzer target sum")
                if not is_exact_int(summ.get("linux_aflpp_execs")) or summ["linux_aflpp_execs"] != afl_ex:
                    errs.append(f"{REPORT_REL} summary.linux_aflpp_execs disagrees with aflpp.execs_done")

    if errs:
        return {"verify": "FAIL", "executions_started": 0, "errors": errs}

    executions_started = 1
    try:
        local_sec, live_ncs = run_live_local_fuzzing(in_mem, rep_doc["recorded_linux_x86_64_fuzzing"])
        if (
            local_sec["asan_ubsan_adjudicate_402_ok"] != DIFF_FUZZ_COUNT
            or local_sec["asan_ubsan_malformed_gbdt_rejected"] != GBDT_FUZZ_COUNT
            or local_sec["asan_ubsan_cleanroom_parser_responses_verified"] != PARSER_FUZZ_COUNT
            or local_sec["asan_ubsan_cleanroom_parser_unknown_cmds"] != 0
            or not local_sec["asan_ubsan_cleanroom_parser_clean"]
            or local_sec["differential_fuzz_divergences"] != 0
        ):
            errs.append(f"live local fuzzing failed: {local_sec}")
        if local_sec["differential_fuzz_digest_sha256"] != rep_doc["live_local_asan_diff_fuzzing"].get("differential_fuzz_digest_sha256"):
            errs.append("live differential_fuzz_digest_sha256 differs from stored report")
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
        "linux_libfuzzer_total_execs": rep_doc["summary"]["linux_libfuzzer_total_execs"],
        "linux_aflpp_execs": rep_doc["summary"]["linux_aflpp_execs"],
        "local_asan_diff_fuzz_inputs": DIFF_FUZZ_COUNT,
        "local_asan_gbdt_malformed_rejected": GBDT_FUZZ_COUNT,
        "differential_divergences": 0,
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
        print(json.dumps({"error": "FAIL-CLOSED: build mode mutates signed Phase 12 artifacts; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"}))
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
