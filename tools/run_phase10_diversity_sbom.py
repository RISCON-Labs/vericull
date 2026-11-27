#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 10: Compiler & Supply-Chain Trusting-Trust Diversity, Deterministic SBOMs, and SLSA L1 Boundary.

Builds and verifies three deterministic supply-chain and compiler-diversity assurance artifacts:
  1. `public/audit/sbom-cyclonedx.json` (CycloneDX 1.5 deterministic SBOM over all 20 inventoried
     first-party core/verifier/release and self-hosted SIL OFL-1.1 webfont components, zero external
     runtime dependencies, no volatile timestamp keys).
  2. `public/audit/sbom-spdx.json` (SPDX 2.3 deterministic SBOM separating three explicit packages:
     - `SPDXRef-Package-vericull-core-inventory` (8 first-party source/model/verifier files with
       genuine SPDX Annex D SHA-1 packageVerificationCode),
     - `SPDXRef-Package-vericull-oss-sdk-v4` (published SDK tarball with genuine SPDX Annex D SHA-1
       packageVerificationCode computed across all 35 regular archive members inside the tarball),
     - `SPDXRef-Package-selfhosted-fonts` (11 self-hosted OFL-1.1 WOFF2 files with genuine SPDX
       Annex D SHA-1 packageVerificationCode),
     with 1-to-1 SHA-256/SHA-1 parity against CycloneDX and single-read authenticated disk bytes).
  3. `public/audit/phase10-diversity-sbom-report.json` (`vericull.phase10-diversity-sbom.v1`):
     - Live local multi-optimization rebuild of unmodified `native/vericull_core.cpp` across
       `-O0`, `-O2`, and `-O3` (requiring 3 distinct machine-code binaries with bit-identical
       77-case adjudication digest, bit-identical 124-pair Wilson digest, and 6/6 VC-R02 rejections
       across ALL three optimization levels) plus live Clean-Room ISO C11 (`-O0` and `-O2`) and
       in-memory Python (`vericull.core`) replay.
     - Recorded cross-compiler and cross-ISA Linux x86-64 Azure witness evidence (`g++ 13.3.0 -O2/-O0`,
       `clang++ 18.1.3 -O2`, `zig 0.13.0 c++ -O2`, `rustc 1.75.0` FFI exact result assertions,
       `gcc`/`clang`/`zig cc` Clean-Room C11 cross-checked SHA-256 outputs, and 77/77 mutant control),
       requiring bit-exact cross-ISA match on BOTH `case_digest_sha256` AND `wilson_digest_sha256`.
     - Live zero-dependency audit of `package.json` and `pyproject.toml`, honest SLSA v1.0 Build L1
       boundary (`LIM-03-SLSA-HOSTED-BUILDER`), and 4 live negative controls (`NC-P10-1..4`, with
       `NC-P10-3` testing file-drop AND isolated packageVerificationCode mutations independently).

Fail-closed pre-execution authentication (`--verify`):
  Reads every authenticated file ONCE into immutable `bytes` (`in_mem` cache; zero double-opens),
  authenticates `public/audit/assurance-manifest.json` (including exact top-level, signing,
  `generated_on`, `manifesto_anchor`, and 30-artifact schema parity) via self-contained pure-stdlib
  VC-R02 safe-integer RFC 8785 JCS + RFC 8032 Ed25519 + embedded publisher pin before executing any
  target code, returning structured JSON with `executions_started: 0` and exit code 1 on ANY error
  (including malformed JSON or I/O permission failures).

Usage:
    python3 -I -B tools/run_phase10_diversity_sbom.py --azure-receipt PATH [--repo-root PATH]
    python3 -I -B tools/run_phase10_diversity_sbom.py --verify [--repo-root PATH] [--pin PATH] [--allow-unsigned-worktree]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import ctypes
import datetime
import hashlib
import io
import os
import json
import math
import platform
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import tomllib
import types
import uuid
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

SCHEMA = "vericull.phase10-diversity-sbom.v1"
GENERATED_ON = "2026-11-23"
ASSURANCE_MANIFEST_SCHEMA = "vericull.assurance-manifest.v1"
ASSURANCE_MANIFEST_DOMAIN = "VERICULL-ASSURANCE-MANIFEST-V1"

REPORT_REL = "public/audit/phase10-diversity-sbom-report.json"
CDX_REL = "public/audit/sbom-cyclonedx.json"
SPDX_REL = "public/audit/sbom-spdx.json"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
MERKLE_REL = "public/audit/merkle-dossier.json"
MANIFEST_REL = "public/releases/manifest.json"
SDK_REL = "public/releases/vericull-oss-sdk-v4.tar.gz"
DOSSIERS_REL = "public/data/forensic-dossiers.json"
SPUB_REL = "corpus/spub-cwe-owasp-juliet-cve.v1.json"
ORACLES_REL = "data/standards/external-security-oracles.v1.json"
FORMAL_REL = "public/audit/formal-verification-report.json"
MODEL_REL = "native/vericull-gbdt-v4.json"
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
PY_CORE_REL = "vericull/core.py"
CLEANROOM_C_REL = "tools/cleanroom_spec_verifier.c"
PACKAGE_JSON_REL = "package.json"
PYPROJECT_REL = "pyproject.toml"
NOTICES_REL = "THIRD_PARTY_NOTICES.txt"

EMBEDDED_PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
EMBEDDED_PUBLISHER_FPR_HEX = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"
EXPECTED_NATIVE_SOURCE_SHA256 = "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01"
NATIVE_SOURCE_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'

MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."
MANIFESTO_AUTHOR = "Byung Chul (Alex) Lee, Founder, RISCON Labs"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")

HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z")
DATE_ISO_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")

FIRST_PARTY_CORE_COMPONENTS: tuple[tuple[str, str, str], ...] = (
    ("include/vericull_core.h", "file", "C11/C++17 deterministic kernel ABI header"),
    ("native/vericull_core.cpp", "library", "C++17 zero-dependency deterministic security verification kernel"),
    ("native/vericull-gbdt-v4.json", "machine-learning-model", "64-tree binary32 VCSF-36 router model"),
    ("vericull/core.py", "library", "Pure-Python zero-dependency reference engine"),
    ("public/scripts/verifier-core.js", "library", "Browser/Node ESM zero-dependency reference engine"),
    ("src/worker.js", "application", "Cloudflare Worker deterministic verification runtime"),
    ("src/sarif.js", "library", "SARIF v2.1.0 deterministic parser and gating adapter"),
    ("tools/cleanroom_spec_verifier.c", "library", "Spec-only clean-room ISO C11 independent mathematical verifier"),
)

FIRST_PARTY_SDK_COMPONENT: tuple[str, str, str] = (
    SDK_REL,
    "file",
    "Published Vericull v4.0.0 open-source SDK tarball (35 regular archive members)",
)

FIRST_PARTY_COMPONENTS: tuple[tuple[str, str, str], ...] = FIRST_PARTY_CORE_COMPONENTS + (FIRST_PARTY_SDK_COMPONENT,)

SELF_HOSTED_FONTS: tuple[tuple[str, str], ...] = (
    ("public/fonts/eb-garamond-latin-400-italic.woff2", "EB Garamond 400 Italic (self-hosted WOFF2)"),
    ("public/fonts/eb-garamond-latin-400-normal.woff2", "EB Garamond 400 Normal (self-hosted WOFF2)"),
    ("public/fonts/pretendard-ko-10de70955c.woff2", "Pretendard Korean Subset (self-hosted WOFF2)"),
    ("public/fonts/public-sans-latin-wght-normal.woff2", "Public Sans Variable (self-hosted WOFF2)"),
    ("public/fonts/red-hat-mono-latin-400-normal.woff2", "Red Hat Mono 400 (self-hosted WOFF2)"),
    ("public/fonts/red-hat-mono-latin-500-normal.woff2", "Red Hat Mono 500 (self-hosted WOFF2)"),
    ("public/ntsb/fonts/ai-ntsb-ko.woff2", "NTSB Report Korean Subset (self-hosted WOFF2)"),
    ("public/ntsb/fonts/eb-garamond-latin-400-normal.woff2", "EB Garamond 400 Normal NTSB copy (self-hosted WOFF2)"),
    ("public/ntsb/fonts/public-sans-latin-wght-normal.woff2", "Public Sans Variable NTSB copy (self-hosted WOFF2)"),
    ("public/ntsb/fonts/red-hat-mono-latin-400-normal.woff2", "Red Hat Mono 400 NTSB copy (self-hosted WOFF2)"),
    ("public/ntsb/fonts/red-hat-mono-latin-500-normal.woff2", "Red Hat Mono 500 NTSB copy (self-hosted WOFF2)"),
)

EXPECTED_RUST_FFI_RESULT: dict[str, Any] = {
    "rc_ok": 1,
    "act": 1,
    "rc_cycle": -2,
    "prob_hex": "0x3f000000",
    "wilson": [
        "0:10:12:3f0d4dda:3f73fa18:c4d52f0b205a1d07",
        "0:2925:5702:3effffff:3f06a3e4:4652de7a3642036f",
        "0:50020:99422:3f000000:3f01975a:163d977d019aede3",
        "0:10418:20555:3f000001:3f037fc1:53e8a2925c5697ac",
    ],
}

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
    "accreditation_status", "composite_score", "cross_isa_parity", "field_exploit_execution",
    "generated_on", "human_auditor_decision", "live_local_multi_opt_diversity",
    "machine_gate_verdict", "manifesto_anchor", "native_source_sha256",
    "native_source_sha256_formula", "negative_controls", "recorded_linux_x86_64_witness",
    "sbom_and_supply_chain", "schema", "scope_boundary", "slsa_provenance_boundary", "summary",
})

EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P10-1-single-nibble-compiler-mutant",
    "NC-P10-2-sbom-component-hash-tamper",
    "NC-P10-3-cyclonedx-spdx-cross-mismatch",
    "NC-P10-4-forged-slsa-l3-claim",
)

EXPECTED_VCR02_COUNT = 6
NFEAT = 36


# ---------------------------------------------------------------------------
# Pure-Stdlib Helpers, Strict JSON, Self-Contained RFC 8785 JCS + RFC 8032 Ed25519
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
        raw = cache[rel]
        if type(raw) is not bytes:
            return None, f"cached payload for {rel} must be immutable bytes"
        return raw, None
    raw, err = _safe_read_file(root / rel, rel)
    if err is not None or raw is None:
        return None, err or f"missing {rel}"
    cache[rel] = raw
    return raw, None


def _sanitized_build_env(cc_tmp: Path) -> dict[str, str]:
    cc_tmp.mkdir(parents=True, exist_ok=True)
    return {"PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin", "TMPDIR": str(cc_tmp)}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha1_bytes(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def is_exact_int(v: Any) -> bool:
    return type(v) is int


def is_exact_bool(v: Any) -> bool:
    return type(v) is bool


def is_hex64(v: Any) -> bool:
    return isinstance(v, str) and bool(HEX64_RE.match(v))


def is_hex40(v: Any) -> bool:
    return isinstance(v, str) and bool(HEX40_RE.match(v))


def is_iso_date(v: Any) -> bool:
    if not isinstance(v, str) or not bool(DATE_ISO_RE.match(v)):
        return False
    try:
        datetime.date.fromisoformat(v)
        return True
    except ValueError:
        return False


def _norm_isa(machine: Any) -> str:
    if not isinstance(machine, str):
        return ""
    m = machine.strip().lower()
    if m in ("arm64", "aarch64"):
        return "arm64"
    if m in ("x86_64", "amd64", "x64"):
        return "x86_64"
    return m


def f32_hex(val: float) -> str:
    return f"0x{struct.unpack('<I', struct.pack('<f', float(val)))[0]:08x}"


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


_JCS_CTRL_ESCAPES: dict[int, str] = {
    0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\",
}


def _jcs_escape_str(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        esc = _JCS_CTRL_ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif 0xD800 <= cp <= 0xDFFF:
            raise ValueError("VC-R02 violation: lone surrogate in canonical JSON string")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_float(v: float) -> str:
    if not math.isfinite(v):
        raise ValueError("VC-R02 violation: non-finite float in canonical JSON")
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
        raise ValueError("VC-R02 violation: integer exceeds IEEE-754 safe range")
    if type(obj) is float:
        if math.isfinite(obj) and obj.is_integer() and abs(obj) > 9007199254740991:
            raise ValueError("VC-R02 violation: integer exceeds IEEE-754 safe range")
        return _jcs_format_float(obj)
    if isinstance(obj, str):
        return _jcs_escape_str(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_canonical_json(x) for x in obj) + "]"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_jcs_escape_str(k) + ":" + _canonical_json(v) for k, v in items) + "}"
    raise TypeError(f"Unsupported type in canonical JSON: {type(obj).__name__}")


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
    root: Path,
    pin_path: Path | None,
    in_memory_files: dict[str, bytes],
    check_rels: tuple[str, ...],
) -> tuple[list[str], dict[str, Any] | None]:
    """Authenticate root/public/audit/assurance-manifest.json with zero repo code execution."""
    errs: list[str] = []
    for k, v in in_memory_files.items():
        if not isinstance(k, str) or type(v) is not bytes:
            return [f"{ASSURANCE_MANIFEST_REL} in_memory_files[{k!r}] must be immutable bytes"], None
    try:
        if pin_path is None:
            pub_hex, fpr_hex = EMBEDDED_PUBLISHER_PUBKEY_HEX, EMBEDDED_PUBLISHER_FPR_HEX
        else:
            pin_raw, pin_err = _safe_read_file(pin_path, pin_path.name)
            if pin_err is not None or pin_raw is None:
                return [f"publisher pin load failed: {pin_err}"], None
            pdoc = load_json_strict_bytes(pin_raw)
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
    if merr is not None or mraw is None:
        return [f"{ASSURANCE_MANIFEST_REL} {merr}"], None
    try:
        doc = load_json_strict_bytes(mraw)
    except Exception as exc:
        return [f"invalid {ASSURANCE_MANIFEST_REL}: {exc}"], None
    if not isinstance(doc, dict):
        return [f"{ASSURANCE_MANIFEST_REL} root must be JSON object"], None

    payload_keys = (
        "accreditation_status", "artifacts", "composite_score", "field_exploit_execution",
        "generated_on", "human_auditor_decision", "machine_gate_verdict", "manifesto_anchor",
        "native_source_sha256", "native_source_sha256_formula", "schema",
    )
    if set(doc.keys()) != (set(payload_keys) | {"signing"}):
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected top-level keys")
    if doc.get("schema") != ASSURANCE_MANIFEST_SCHEMA:
        errs.append(f"{ASSURANCE_MANIFEST_REL} schema mismatch")
    if not is_iso_date(doc.get("generated_on")):
        errs.append(f"{ASSURANCE_MANIFEST_REL} generated_on must be YYYY-MM-DD")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY":
        errs.append(f"{ASSURANCE_MANIFEST_REL} accreditation_status mismatch")
    if doc.get("composite_score") != "none" or doc.get("human_auditor_decision") is not None:
        errs.append(f"{ASSURANCE_MANIFEST_REL} composite_score/human_auditor_decision mismatch")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append(f"{ASSURANCE_MANIFEST_REL} machine_gate_verdict mismatch")
    if not is_exact_int(doc.get("field_exploit_execution")) or doc.get("field_exploit_execution") != 0:
        errs.append(f"{ASSURANCE_MANIFEST_REL} field_exploit_execution must be 0")
    if doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append(f"{ASSURANCE_MANIFEST_REL} native_source_sha256 mismatch")
    if doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append(f"{ASSURANCE_MANIFEST_REL} native_source_sha256_formula mismatch")
    anc = doc.get("manifesto_anchor")
    if (
        not isinstance(anc, dict)
        or set(anc.keys()) != {"author", "en", "ko"}
        or anc.get("ko") != MANIFESTO_KO
        or anc.get("en") != MANIFESTO_EN
        or anc.get("author") != MANIFESTO_AUTHOR
    ):
        errs.append(f"{ASSURANCE_MANIFEST_REL} manifesto_anchor must carry exact author/en/ko keys and verbatim values")

    signing = doc.get("signing")
    if not isinstance(signing, dict) or set(signing.keys()) != EXPECTED_MANIFEST_SIGNING_KEYS:
        return errs + [f"{ASSURANCE_MANIFEST_REL} invalid signing block"], None
    if signing.get("signature_tier") != "SIGNED_RELEASE_KEY" or signing.get("key_scope") != "configured_signer":
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected signature_tier or key_scope")
    if signing.get("domain") != ASSURANCE_MANIFEST_DOMAIN or signing.get("algorithm") != "Ed25519 (RFC 8032)":
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected signing domain or algorithm")
    if str(signing.get("public_key_hex", "")).lower() != pub_hex or str(signing.get("public_key_fingerprint_sha256", "")).lower() != fpr_hex:
        errs.append(f"{ASSURANCE_MANIFEST_REL} signer key does not match pin")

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
        diff = sorted(set(arts.keys()) ^ EXPECTED_MANIFEST_BOUND_ARTIFACTS)
        errs.append(f"{ASSURANCE_MANIFEST_REL} artifacts key set differs from expected bound set: {diff}")
    for rel, entry in arts.items():
        if not isinstance(entry, dict) or set(entry.keys()) != {"bytes", "sha256"}:
            errs.append(f"{ASSURANCE_MANIFEST_REL} invalid entry schema for {rel}")
        elif not is_exact_int(entry["bytes"]) or entry["bytes"] < 0 or not is_hex64(entry["sha256"]):
            errs.append(f"{ASSURANCE_MANIFEST_REL} invalid bytes/sha256 for {rel}")

    for rel in check_rels:
        if rel not in EXPECTED_MANIFEST_BOUND_ARTIFACTS:
            errs.append(f"{ASSURANCE_MANIFEST_REL} unlisted check_rel rejected: {rel}")
            continue
        entry = arts.get(rel)
        if not isinstance(entry, dict):
            errs.append(f"{ASSURANCE_MANIFEST_REL} does not bind required file {rel}")
            continue
        raw, rerr = _read_once(root, rel, in_memory_files)
        if rerr is not None or raw is None:
            errs.append(f"{ASSURANCE_MANIFEST_REL} {rerr}")
            continue
        if len(raw) != entry.get("bytes") or sha256_bytes(raw) != entry.get("sha256"):
            errs.append(f"{ASSURANCE_MANIFEST_REL} digest mismatch for {rel}")

    return errs, (doc if not errs else None)


# ---------------------------------------------------------------------------
# SBOM Generation & Verification (CycloneDX 1.5 + SPDX 2.3 + Zero-Dep + SLSA L1)
# ---------------------------------------------------------------------------
def spdx_package_verification_code(sha1_digests: list[str]) -> str:
    """SPDX 2.3 Annex D: SHA-1 over sorted lowercase hex SHA-1 digests concatenated without delimiters."""
    return hashlib.sha1("".join(sorted(sha1_digests)).encode("ascii")).hexdigest()


def sdk_tarball_annex_d_verification_code(sdk_bytes: bytes) -> tuple[str, int]:
    """Compute genuine SPDX 2.3 Annex D packageVerificationCode over all regular files inside SDK tarball."""
    member_sha1s: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(sdk_bytes), mode="r:gz") as tf:
        for m in tf.getmembers():
            if m.isfile():
                fh = tf.extractfile(m)
                if fh is None:
                    raise RuntimeError(f"cannot extract member {m.name} from SDK archive")
                member_sha1s.append(sha1_bytes(fh.read()))
    return spdx_package_verification_code(member_sha1s), len(member_sha1s)


def collect_inventory(root: Path, cache: dict[str, bytes]) -> tuple[list[dict[str, Any]], dict[str, Any], list[str]]:
    """Single-read inventory over all 20 components reusing cache to guarantee zero double-opens."""
    errs: list[str] = []
    items: list[dict[str, Any]] = []
    sdk_meta: dict[str, Any] = {}
    for rel, ctype, desc in FIRST_PARTY_CORE_COMPONENTS:
        raw, err = _read_once(root, rel, cache)
        if err is not None or raw is None:
            errs.append(err or f"missing {rel}")
            continue
        items.append({
            "path": rel, "group": "first_party_core", "cdx_type": ctype,
            "description": desc, "license": "MIT OR Apache-2.0",
            "bytes": len(raw), "sha256": sha256_bytes(raw), "sha1": sha1_bytes(raw),
        })
    sdk_rel, sdk_ctype, sdk_desc = FIRST_PARTY_SDK_COMPONENT
    sdk_raw, sdk_err = _read_once(root, sdk_rel, cache)
    if sdk_err is not None or sdk_raw is None:
        errs.append(sdk_err or f"missing {sdk_rel}")
    else:
        try:
            sdk_pvc, sdk_members = sdk_tarball_annex_d_verification_code(sdk_raw)
            sdk_meta = {"sha256": sha256_bytes(sdk_raw), "sha1": sha1_bytes(sdk_raw), "bytes": len(sdk_raw), "member_count": sdk_members, "annex_d_pvc": sdk_pvc}
            items.append({
                "path": sdk_rel, "group": "first_party_sdk_archive", "cdx_type": sdk_ctype,
                "description": sdk_desc, "license": "MIT OR Apache-2.0",
                "bytes": len(sdk_raw), "sha256": sdk_meta["sha256"], "sha1": sdk_meta["sha1"],
            })
        except Exception as exc:
            errs.append(f"SDK archive inspection failed: {exc}")

    for rel, desc in SELF_HOSTED_FONTS:
        raw, err = _read_once(root, rel, cache)
        if err is not None or raw is None:
            errs.append(err or f"missing {rel}")
            continue
        items.append({
            "path": rel, "group": "self_hosted_font", "cdx_type": "data",
            "description": desc, "license": "OFL-1.1",
            "bytes": len(raw), "sha256": sha256_bytes(raw), "sha1": sha1_bytes(raw),
        })
    return items, sdk_meta, errs


def verify_zero_runtime_dependencies(root: Path, cache: dict[str, bytes]) -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    pkg_raw, pkg_err = _read_once(root, PACKAGE_JSON_REL, cache)
    pyp_raw, pyp_err = _read_once(root, PYPROJECT_REL, cache)
    not_raw, not_err = _read_once(root, NOTICES_REL, cache)
    for e in (pkg_err, pyp_err, not_err):
        if e:
            errs.append(e)
    if errs or pkg_raw is None or pyp_raw is None or not_raw is None:
        return {}, errs

    try:
        pkg = load_json_strict_bytes(pkg_raw)
    except Exception as exc:
        return {}, [f"invalid {PACKAGE_JSON_REL}: {exc}"]
    if not isinstance(pkg, dict):
        return {}, [f"{PACKAGE_JSON_REL} must be JSON object"]

    npm_runtime_total = 0
    npm_runtime_invalid = False
    for dep_field in ("dependencies", "optionalDependencies", "peerDependencies"):
        if dep_field in pkg:
            val = pkg[dep_field]
            if not isinstance(val, dict):
                errs.append(f"{PACKAGE_JSON_REL} {dep_field} must be JSON object")
                npm_runtime_invalid = True
            else:
                npm_runtime_total += len(val)
                if len(val) != 0:
                    errs.append(f"{PACKAGE_JSON_REL} {dep_field} must be empty, found {len(val)}")
    for bfield in ("bundledDependencies", "bundleDependencies"):
        if bfield in pkg:
            val = pkg[bfield]
            if val is False:
                continue
            if not isinstance(val, list):
                errs.append(f"{PACKAGE_JSON_REL} {bfield} must be empty list or false")
                npm_runtime_invalid = True
            else:
                npm_runtime_total += len(val)
                if len(val) != 0:
                    errs.append(f"{PACKAGE_JSON_REL} {bfield} must be empty, found {len(val)}")
    npm_dev = pkg.get("devDependencies") if "devDependencies" in pkg else {}
    if not isinstance(npm_dev, dict) or len(npm_dev) != 0:
        errs.append(f"{PACKAGE_JSON_REL} must have 0 devDependencies, found {len(npm_dev) if isinstance(npm_dev, dict) else 'invalid'}")

    try:
        pyp_txt = pyp_raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return {}, errs + [f"invalid UTF-8 in {PYPROJECT_REL}: {exc}"]
    try:
        pyp_doc = tomllib.loads(pyp_txt)
    except Exception as exc:
        return {}, errs + [f"invalid TOML in {PYPROJECT_REL}: {exc}"]

    proj = pyp_doc.get("project")
    if not isinstance(proj, dict) or "dependencies" not in proj:
        errs.append(f"{PYPROJECT_REL} missing [project].dependencies declaration")
        py_dep_count = -1
    else:
        pdeps = proj["dependencies"]
        if not isinstance(pdeps, list):
            errs.append(f"{PYPROJECT_REL} [project].dependencies must be a list")
            py_dep_count = -1
        else:
            py_dep_count = len(pdeps)
            if py_dep_count != 0:
                errs.append(f"{PYPROJECT_REL} [project].dependencies must declare 0 runtime dependencies, found {py_dep_count}")
        opt_deps = proj.get("optional-dependencies")
        if opt_deps is not None:
            if not isinstance(opt_deps, dict):
                errs.append(f"{PYPROJECT_REL} [project].optional-dependencies must be a table")
                py_dep_count = -1
            else:
                extra_cnt = 0
                for grp, glst in opt_deps.items():
                    if not isinstance(glst, list):
                        errs.append(f"{PYPROJECT_REL} [project.optional-dependencies].{grp} must be a list")
                        py_dep_count = -1
                    else:
                        extra_cnt += len(glst)
                if extra_cnt > 0:
                    errs.append(f"{PYPROJECT_REL} [project.optional-dependencies] must be empty, found {extra_cnt}")
                    if py_dep_count >= 0:
                        py_dep_count += extra_cnt

    return {
        "package_json_sha256": sha256_bytes(pkg_raw),
        "pyproject_toml_sha256": sha256_bytes(pyp_raw),
        "third_party_notices_sha256": sha256_bytes(not_raw),
        "npm_runtime_dependencies": -1 if npm_runtime_invalid else npm_runtime_total,
        "npm_dev_dependencies": len(npm_dev) if isinstance(npm_dev, dict) else -1,
        "python_runtime_dependencies": py_dep_count,
        "conceptual_lineage": {
            "project": "0sec-labs/0",
            "license": "MIT",
            "runtime_code_copied": False,
            "notice_file": NOTICES_REL,
        },
    }, errs


def build_cyclonedx_sbom(items: list[dict[str, Any]], deps_info: dict[str, Any]) -> dict[str, Any]:
    serial = "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, "https://vericull.risconlabs.com/audit/sbom-cyclonedx/4.0.0"))
    cdx_components = []
    bom_refs = []
    for item in items:
        bref = f"vericull:{item['path']}"
        bom_refs.append(bref)
        lic_entry = {"expression": item["license"]} if " OR " in item["license"] else {"license": {"id": item["license"]}}
        cdx_components.append({
            "bom-ref": bref,
            "type": item["cdx_type"],
            "name": item["path"],
            "version": "4.0.0" if item["group"].startswith("first_party") else "self-hosted",
            "description": item["description"],
            "licenses": [lic_entry],
            "hashes": [
                {"alg": "SHA-256", "content": item["sha256"]},
                {"alg": "SHA-1", "content": item["sha1"]},
            ],
            "properties": [
                {"name": "vericull:group", "value": item["group"]},
                {"name": "vericull:bytes", "value": str(item["bytes"])},
            ],
        })
    # Note: omit optional CycloneDX metadata.timestamp so deterministic SBOM carries zero volatile timestamp keys.
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": "vericull-phase10-sbom-generator", "version": "4.0.0"}
                ]
            },
            "component": {
                "bom-ref": "vericull:root@4.0.0",
                "type": "application",
                "name": "vericull",
                "version": "4.0.0",
                "purl": "pkg:generic/riscon/vericull@4.0.0",
                "licenses": [{"expression": "MIT OR Apache-2.0"}],
                "hashes": [{"alg": "SHA-256", "content": EXPECTED_NATIVE_SOURCE_SHA256}],
            },
            "properties": [
                {"name": "riscon:generated_on", "value": GENERATED_ON},
                {"name": "riscon:accreditation_status", "value": "NOT_ACCREDITED_DRY_LAB_ONLY"},
                {"name": "riscon:slsa_build_level", "value": "SLSA_BUILD_L1"},
                {"name": "riscon:slsa_limitation_ref", "value": "LIM-03-SLSA-HOSTED-BUILDER"},
                {"name": "riscon:npm_runtime_dependencies", "value": str(deps_info["npm_runtime_dependencies"])},
                {"name": "riscon:python_runtime_dependencies", "value": str(deps_info["python_runtime_dependencies"])},
                {"name": "riscon:manifesto_ko", "value": MANIFESTO_KO},
                {"name": "riscon:manifesto_en", "value": MANIFESTO_EN},
            ],
        },
        "components": cdx_components,
        "dependencies": [{"ref": "vericull:root@4.0.0", "dependsOn": sorted(bom_refs)}],
        "externalReferences": [
            {
                "type": "other",
                "url": "https://github.com/0sec-labs/0",
                "comment": "Conceptual lineage acknowledgement only (MIT); zero runtime code copied; see THIRD_PARTY_NOTICES.txt",
            }
        ],
    }


def _spdx_id(prefix: str, rel: str) -> str:
    return f"SPDXRef-{prefix}-{re.sub(r'[^A-Za-z0-9.-]', '-', rel)}"


def build_spdx_sbom(items: list[dict[str, Any]], sdk_meta: dict[str, Any]) -> dict[str, Any]:
    core_items = [x for x in items if x["group"] == "first_party_core"]
    fn_items = [x for x in items if x["group"] == "self_hosted_font"]
    core_pvc = spdx_package_verification_code([x["sha1"] for x in core_items])
    fn_pvc = spdx_package_verification_code([x["sha1"] for x in fn_items])

    spdx_files = []
    relationships = [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-vericull-core-inventory"},
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-vericull-oss-sdk-v4"},
        {"spdxElementId": "SPDXRef-Package-vericull-core-inventory", "relationshipType": "STATIC_LINK", "relatedSpdxElement": "SPDXRef-Package-selfhosted-fonts"},
    ]
    for item in items:
        fid = _spdx_id("File", item["path"])
        if item["group"] == "first_party_core":
            pkg_id = "SPDXRef-Package-vericull-core-inventory"
            rel_type = "CONTAINS"
        elif item["group"] == "first_party_sdk_archive":
            pkg_id = "SPDXRef-Package-vericull-oss-sdk-v4"
            rel_type = "DISTRIBUTION_ARTIFACT"
        else:
            pkg_id = "SPDXRef-Package-selfhosted-fonts"
            rel_type = "CONTAINS"
        spdx_files.append({
            "SPDXID": fid,
            "fileName": item["path"],
            "checksums": [
                {"algorithm": "SHA1", "checksumValue": item["sha1"]},
                {"algorithm": "SHA256", "checksumValue": item["sha256"]},
            ],
            "licenseConcluded": item["license"],
            "licenseInfoInFiles": [item["license"]],
            "copyrightText": (
                "Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors"
                if item["group"].startswith("first_party")
                else "Upstream SIL Open Font License 1.1 webfont authors (see THIRD_PARTY_NOTICES.txt)"
            ),
            "comment": f"bytes={item['bytes']}; group={item['group']}",
        })
        relationships.append({"spdxElementId": pkg_id, "relationshipType": rel_type, "relatedSpdxElement": fid})

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "vericull-4.0.0",
        "documentNamespace": "https://vericull.risconlabs.com/audit/sbom-spdx-4.0.0",
        "creationInfo": {
            "created": f"{GENERATED_ON}T00:00:00Z",
            "creators": [
                "Organization: RISCON Co., Ltd.",
                "Tool: vericull-phase10-sbom-generator-4.0.0",
            ],
            "licenseListVersion": "3.24",
            "comment": f"NOT_ACCREDITED_DRY_LAB_ONLY; SLSA_BUILD_L1 (LIM-03-SLSA-HOSTED-BUILDER); {MANIFESTO_EN}",
        },
        "packages": [
            {
                "SPDXID": "SPDXRef-Package-vericull-core-inventory",
                "name": "vericull-core-inventory",
                "versionInfo": "4.0.0",
                "downloadLocation": "NOASSERTION",
                "homepage": "https://vericull.risconlabs.com",
                "filesAnalyzed": True,
                "packageVerificationCode": {"packageVerificationCodeValue": core_pvc},
                "licenseConcluded": "MIT OR Apache-2.0",
                "licenseDeclared": "MIT OR Apache-2.0",
                "copyrightText": "Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors",
                "summary": "8 first-party core source, model, Worker, and clean-room verifier files in the repository worktree",
            },
            {
                "SPDXID": "SPDXRef-Package-vericull-oss-sdk-v4",
                "name": "vericull-oss-sdk-v4",
                "versionInfo": "4.0.0",
                "downloadLocation": "https://vericull.risconlabs.com/releases/vericull-oss-sdk-v4.tar.gz",
                "homepage": "https://vericull.risconlabs.com/downloads/",
                "checksums": [
                    {"algorithm": "SHA1", "checksumValue": sdk_meta["sha1"]},
                    {"algorithm": "SHA256", "checksumValue": sdk_meta["sha256"]},
                ],
                "filesAnalyzed": True,
                "packageVerificationCode": {"packageVerificationCodeValue": sdk_meta["annex_d_pvc"]},
                "licenseConcluded": "MIT OR Apache-2.0",
                "licenseDeclared": "MIT OR Apache-2.0",
                "copyrightText": "Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors",
                "summary": f"Published Vericull v4.0.0 open-source SDK archive ({sdk_meta['member_count']} regular archive members verified by SPDX Annex D verification code)",
            },
            {
                "SPDXID": "SPDXRef-Package-selfhosted-fonts",
                "name": "vericull-selfhosted-webfonts",
                "versionInfo": "2026-11-23",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": True,
                "packageVerificationCode": {"packageVerificationCodeValue": fn_pvc},
                "licenseConcluded": "OFL-1.1",
                "licenseDeclared": "OFL-1.1",
                "copyrightText": "Upstream SIL Open Font License 1.1 webfont authors",
                "summary": "11 self-hosted WOFF2 webfonts bundled for zero external CDN requests",
            },
        ],
        "files": spdx_files,
        "relationships": relationships,
    }


def verify_sbom_pair(
    cdx: dict[str, Any],
    spdx: dict[str, Any],
    disk_items: list[dict[str, Any]],
    sdk_meta: dict[str, Any],
) -> list[str]:
    """Verify CycloneDX 1.5, SPDX 2.3 (all 3 Annex D packageVerificationCodes), and 1-to-1 disk parity."""
    errs: list[str] = []
    if not isinstance(cdx, dict) or cdx.get("bomFormat") != "CycloneDX" or cdx.get("specVersion") != "1.5":
        errs.append("sbom-cyclonedx.json must be CycloneDX 1.5")
    if isinstance(cdx, dict) and isinstance(cdx.get("metadata"), dict) and "timestamp" in cdx["metadata"]:
        errs.append("sbom-cyclonedx.json metadata must not contain volatile 'timestamp' key")
    if not isinstance(spdx, dict) or spdx.get("spdxVersion") != "SPDX-2.3" or spdx.get("dataLicense") != "CC0-1.0":
        errs.append("sbom-spdx.json must be SPDX-2.3 with CC0-1.0 dataLicense")
    if errs:
        return errs

    disk_map = {x["path"]: x for x in disk_items}

    cdx_map: dict[str, tuple[str, str]] = {}
    comps = cdx.get("components")
    if not isinstance(comps, list):
        return ["sbom-cyclonedx.json missing components list"]
    for c in comps:
        if not isinstance(c, dict):
            errs.append("sbom-cyclonedx.json component entry must be object")
            continue
        nm = c.get("name")
        hashes = {h.get("alg"): h.get("content") for h in (c.get("hashes") or []) if isinstance(h, dict)}
        s256, s1 = hashes.get("SHA-256"), hashes.get("SHA-1")
        if not isinstance(nm, str) or not is_hex64(s256) or not is_hex40(s1):
            errs.append(f"sbom-cyclonedx.json invalid component hashes for {nm!r}")
            continue
        if nm in cdx_map:
            errs.append(f"sbom-cyclonedx.json duplicate component {nm}")
        cdx_map[nm] = (s256, s1)

    spdx_map: dict[str, tuple[str, str]] = {}
    sfiles = spdx.get("files")
    if not isinstance(sfiles, list):
        return errs + ["sbom-spdx.json missing files list"]
    for f in sfiles:
        if not isinstance(f, dict):
            errs.append("sbom-spdx.json file entry must be object")
            continue
        fn = f.get("fileName")
        fid = f.get("SPDXID")
        csums = {h.get("algorithm"): h.get("checksumValue") for h in (f.get("checksums") or []) if isinstance(h, dict)}
        s256, s1 = csums.get("SHA256"), csums.get("SHA1")
        if not isinstance(fn, str) or not is_hex64(s256) or not is_hex40(s1):
            errs.append(f"sbom-spdx.json invalid file checksums for {fn!r}")
            continue
        if fid != _spdx_id("File", fn):
            errs.append(f"sbom-spdx.json file SPDXID mismatch for {fn}: got {fid!r}, expected {_spdx_id('File', fn)!r}")
        if fn in spdx_map:
            errs.append(f"sbom-spdx.json duplicate file {fn}")
        spdx_map[fn] = (s256, s1)

    if set(cdx_map.keys()) != set(disk_map.keys()):
        errs.append(f"CycloneDX component set differs from inventory: {sorted(set(cdx_map.keys()) ^ set(disk_map.keys()))}")
    if set(spdx_map.keys()) != set(disk_map.keys()):
        errs.append(f"SPDX file set differs from inventory: {sorted(set(spdx_map.keys()) ^ set(disk_map.keys()))}")
    if cdx_map != spdx_map:
        errs.append("CycloneDX and SPDX component checksum maps do not match 1-to-1")

    for path, item in disk_map.items():
        if cdx_map.get(path) != (item["sha256"], item["sha1"]):
            errs.append(f"CycloneDX digest mismatch vs disk for {path}")
        if spdx_map.get(path) != (item["sha256"], item["sha1"]):
            errs.append(f"SPDX digest mismatch vs disk for {path}")

    # Recompute ALL THREE genuine SPDX 2.3 Annex D packageVerificationCodes and enforce semantic package/relationship parity
    raw_pkgs = spdx.get("packages")
    if not isinstance(raw_pkgs, list):
        return errs + ["sbom-spdx.json missing packages list"]
    pkgs = {p.get("SPDXID"): p for p in raw_pkgs if isinstance(p, dict)}
    expected_pkg_specs = {
        "SPDXRef-Package-vericull-core-inventory": ("NOASSERTION", "MIT OR Apache-2.0"),
        "SPDXRef-Package-vericull-oss-sdk-v4": ("https://vericull.risconlabs.com/releases/vericull-oss-sdk-v4.tar.gz", "MIT OR Apache-2.0"),
        "SPDXRef-Package-selfhosted-fonts": ("NOASSERTION", "OFL-1.1"),
    }
    if len(raw_pkgs) != len(expected_pkg_specs) or set(pkgs.keys()) != set(expected_pkg_specs.keys()):
        errs.append("sbom-spdx.json packages set must contain exactly the 3 canonical Vericull SPDX packages")
    for pid, (exp_dl, exp_lic) in expected_pkg_specs.items():
        pkg = pkgs.get(pid)
        if not isinstance(pkg, dict):
            continue
        if pkg.get("downloadLocation") != exp_dl:
            errs.append(f"SPDX {pid} downloadLocation must be {exp_dl!r}")
        if not is_exact_bool(pkg.get("filesAnalyzed")) or pkg.get("filesAnalyzed") is not True:
            errs.append(f"SPDX {pid} filesAnalyzed must be true")
        if pkg.get("licenseConcluded") != exp_lic or pkg.get("licenseDeclared") != exp_lic:
            errs.append(f"SPDX {pid} license mismatch (expected {exp_lic!r})")

    core_exp = spdx_package_verification_code([x["sha1"] for x in disk_items if x["group"] == "first_party_core"])
    fn_exp = spdx_package_verification_code([x["sha1"] for x in disk_items if x["group"] == "self_hosted_font"])
    sdk_exp = sdk_meta.get("annex_d_pvc")

    def _pkg_pvc(pid: str) -> Any:
        p = pkgs.get(pid)
        pvc = p.get("packageVerificationCode") if isinstance(p, dict) else None
        return pvc.get("packageVerificationCodeValue") if isinstance(pvc, dict) else None

    core_got = _pkg_pvc("SPDXRef-Package-vericull-core-inventory")
    sdk_pkg = pkgs.get("SPDXRef-Package-vericull-oss-sdk-v4")
    sdk_got = _pkg_pvc("SPDXRef-Package-vericull-oss-sdk-v4")
    raw_sdk_csums = sdk_pkg.get("checksums") if isinstance(sdk_pkg, dict) else None
    sdk_csums = {h.get("algorithm"): h.get("checksumValue") for h in (raw_sdk_csums if isinstance(raw_sdk_csums, list) else []) if isinstance(h, dict)}
    fn_got = _pkg_pvc("SPDXRef-Package-selfhosted-fonts")

    if core_got != core_exp:
        errs.append("SPDX first-party core inventory packageVerificationCode mismatch")
    if sdk_got != sdk_exp or sdk_csums.get("SHA256") != sdk_meta.get("sha256") or sdk_csums.get("SHA1") != sdk_meta.get("sha1"):
        errs.append("SPDX vericull-oss-sdk-v4 archive packageVerificationCode or checksum mismatch")
    if fn_got != fn_exp:
        errs.append("SPDX self-hosted fonts packageVerificationCode mismatch")

    # Enforce exact canonical SPDX relationships (document DESCRIBES + package-to-file CONTAINS/DISTRIBUTION_ARTIFACT)
    rels = spdx.get("relationships")
    if not isinstance(rels, list):
        errs.append("sbom-spdx.json missing relationships list")
    else:
        expected_rels: set[tuple[str, str, str]] = {
            ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Package-vericull-core-inventory"),
            ("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Package-vericull-oss-sdk-v4"),
            ("SPDXRef-Package-vericull-core-inventory", "STATIC_LINK", "SPDXRef-Package-selfhosted-fonts"),
        }
        for item in disk_items:
            fid = _spdx_id("File", item["path"])
            if item["group"] == "first_party_core":
                expected_rels.add(("SPDXRef-Package-vericull-core-inventory", "CONTAINS", fid))
            elif item["group"] == "first_party_sdk_archive":
                expected_rels.add(("SPDXRef-Package-vericull-oss-sdk-v4", "DISTRIBUTION_ARTIFACT", fid))
            else:
                expected_rels.add(("SPDXRef-Package-selfhosted-fonts", "CONTAINS", fid))
        got_rels: list[tuple[str, str, str]] = []
        for r in rels:
            if not isinstance(r, dict) or not all(isinstance(r.get(k), str) for k in ("spdxElementId", "relationshipType", "relatedSpdxElement")):
                errs.append("sbom-spdx.json contains malformed relationship entry")
                continue
            got_rels.append((r["spdxElementId"], r["relationshipType"], r["relatedSpdxElement"]))
        if len(got_rels) != len(expected_rels) or set(got_rels) != expected_rels:
            errs.append("sbom-spdx.json relationships do not match expected canonical package/file graph")
    return errs


def validate_slsa_boundary(slsa: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(slsa, dict):
        return ["slsa_provenance_boundary must be an object"]
    if slsa.get("spec_version") != "1.0":
        errs.append("slsa_provenance_boundary.spec_version must be '1.0'")
    if slsa.get("achieved_level") != "SLSA_BUILD_L1":
        errs.append(f"honesty gate rejected invalid SLSA level {slsa.get('achieved_level')!r}; only SLSA_BUILD_L1 is substantiated without a hosted CI builder")
    if not is_exact_bool(slsa.get("claimed_hosted_builder_l2_l3")) or slsa.get("claimed_hosted_builder_l2_l3") is not False:
        errs.append("honesty gate rejected claimed_hosted_builder_l2_l3 != false (LIM-03-SLSA-HOSTED-BUILDER)")
    if slsa.get("limitation_ref") != "LIM-03-SLSA-HOSTED-BUILDER":
        errs.append("slsa_provenance_boundary.limitation_ref must reference LIM-03-SLSA-HOSTED-BUILDER")
    return errs


# ---------------------------------------------------------------------------
# Phase 2 Live Multi-Optimization Execution Engine (Isolated In-Memory Blobs)
# ---------------------------------------------------------------------------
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


class CPattern(ctypes.Structure):
    _fields_ = [
        ("scope", ctypes.c_uint32), ("cwe_id", ctypes.c_uint32),
        ("token_count", ctypes.c_uint32), ("num_tokens", ctypes.c_uint32),
        ("tokens", ctypes.c_uint64 * 32),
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


def _bind_lib(lib_path: Path) -> ctypes.CDLL:
    lib = ctypes.CDLL(str(lib_path))
    lib.vericull_gbdt_eval.argtypes = [
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float,
        ctypes.POINTER(ctypes.c_float), ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_float), ctypes.POINTER(ctypes.c_int32),
    ]
    lib.vericull_gbdt_eval.restype = ctypes.c_int32
    lib.vericull_adjudicate.argtypes = [
        ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(CClaim), ctypes.c_uint32,
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float,
        ctypes.POINTER(ctypes.c_float), ctypes.c_uint32,
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.POINTER(CPattern), ctypes.c_uint32,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32, ctypes.c_int32,
        ctypes.POINTER(CReport),
    ]
    lib.vericull_adjudicate.restype = ctypes.c_int32
    lib.vericull_adjudicate_402.argtypes = [
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.POINTER(CClaim), ctypes.c_uint32,
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float,
        ctypes.POINTER(ctypes.c_float), ctypes.c_uint32,
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.POINTER(CPattern), ctypes.c_uint32,
        ctypes.POINTER(CEvidence), ctypes.POINTER(CReport402),
    ]
    lib.vericull_adjudicate_402.restype = ctypes.c_int32
    return lib


def _build_c_trees(model: dict[str, Any]) -> tuple[Any, int, float]:
    trees = model["trees"]
    arr = (CTree * len(trees))()
    for ti, t in enumerate(trees):
        ct = arr[ti]
        ct.num_nodes = len(t["lc"])
        for i in range(ct.num_nodes):
            ct.split_indices[i], ct.split_conditions[i] = int(t["si"][i]), float(t["sc"][i])
            ct.left_children[i], ct.right_children[i], ct.base_weights[i] = int(t["lc"][i]), int(t["rc"][i]), float(t["bw"][i])
    return arr, len(trees), float(model["base_score_logit"])


def _build_c_patterns(catalog: list[dict[str, Any]]) -> tuple[Any, int]:
    if not catalog:
        return None, 0
    arr = (CPattern * len(catalog))()
    for pi, p in enumerate(catalog):
        cp = arr[pi]
        cp.scope, cp.cwe_id, cp.token_count = int(p["scope"]), int(p["cwe_id"]), int(p["token_count"])
        toks = p["token_hashes_hex"]
        cp.num_tokens = len(toks)
        for ti, h in enumerate(toks[:32]):
            cp.tokens[ti] = int(h, 16)
    return arr, len(catalog)


def _build_c_claims(claims: list[dict[str, Any]]) -> tuple[Any, int]:
    if not claims:
        return None, 0
    arr = (CClaim * len(claims))()
    for ci, cl in enumerate(claims):
        nb = cl["needle"].encode("utf-8")
        cc = arr[ci]
        for bi, b in enumerate(nb[:64]):
            cc.needle[bi] = b
        cc.needle_len, cc.span_start, cc.span_end = len(nb), int(cl["span_start"]), int(cl["span_end"])
        cc.must_be_absent, cc.lang_hint, cc.magic = int(cl["must_be_absent"]), int(cl.get("lang_hint", 0)), 0x56434E44
    return arr, len(claims)


def _eval_native_lib(lib: ctypes.CDLL, vc: Any, corpora: dict[str, Any]) -> dict[str, Any]:
    doss, spub, model = corpora["dossiers"], corpora["spub"], corpora["model"]
    c_td, n_td, b_td = _build_c_trees(doss["router_model"])
    c_pd, n_pd = _build_c_patterns(doss["pattern_catalog"])
    c_ts, n_ts, b_ts = _build_c_trees(model)
    rows: list[dict[str, Any]] = []
    for rec in doss["dossiers"]:
        hay = rec["source_snippet"].encode("utf-8")
        c_cl, n_cl = _build_c_claims(rec["claims"])
        feats = (ctypes.c_float * NFEAT)(*(float(x) for x in vc.extract_features_36(rec)))
        tel = rec.get("telemetry") or {}
        q = f"{rec.get('vuln_class','')} {rec.get('source_snippet','')} {tel.get('analysis_text','')} {tel.get('sanitizer_log','')} {tel.get('witness_log','')}".encode("utf-8")
        rep = CReport()
        rc = lib.vericull_adjudicate(
            hay, len(hay), c_cl, n_cl, c_td, n_td, ctypes.c_float(b_td), feats, NFEAT,
            q, len(q), vc.extract_cwe_id(rec.get("vuln_class", "")), c_pd, n_pd,
            int(rec["repro_passes"]), int(rec["repro_attempts"]),
            int(rec["has_static_invariant"]), int(rec["stage_mask"]), ctypes.byref(rep),
        )
        if rc < 0:
            raise RuntimeError(f"vericull_adjudicate failed rc={rc}")
        rows.append({
            "case_id": rec["case_id"], "abi": 401, "verdict": int(rep.verdict_state),
            "action": int(rep.router_action), "stage": int(rep.highest_stage),
            "quorum": bool(rep.repro_quorum_met), "s3_q": bool(rep.repro_quorum_met),
            "s4_q": bool(rep.repro_quorum_met), "prob_hex": f32_hex(rep.tp_probability),
            "wlo_hex": f32_hex(rep.wilson_ci95_lower), "whi_hex": f32_hex(rep.wilson_ci95_upper),
            "seal_hex": f"0x{rep.provenance_seal_hash:016x}", "sweep_hex": f"0x{rep.sweep_digest:016x}",
            "claims_passed": int(rep.claims_passed), "failed_idx": int(rep.failed_claim_index),
            "pat_idx": int(rep.best_pattern_index), "ambiguous": False,
        })
    for c in spub["cases"]:
        rec = c["input"]["record"]
        hay = rec["source_snippet"].encode("utf-8")
        c_cl, n_cl = _build_c_claims(rec["claims"])
        lang = vc.infer_lang_code(rec.get("file_path", ""), rec.get("language"))
        feats = (ctypes.c_float * NFEAT)(*(float(x) for x in vc.extract_features_36(rec)))
        tel = rec.get("telemetry") or {}
        q = f"{rec.get('vuln_class','')} {rec.get('source_snippet','')} {tel.get('analysis_text','')} {tel.get('sanitizer_log','')} {tel.get('witness_log','')}".encode("utf-8")
        has_s3 = 1 if rec.get("s3_passes") is not None else 0
        has_s4 = 1 if rec.get("s4_passes") is not None else 0
        ev = CEvidence(
            repro_passes=int(rec["repro_passes"]), repro_attempts=int(rec["repro_attempts"]),
            s3_passes=int(rec["s3_passes"]) if has_s3 else 0, s4_passes=int(rec["s4_passes"]) if has_s4 else 0,
            has_s3_passes=has_s3, has_s4_passes=has_s4, has_static_invariant=int(rec["has_static_invariant"]),
            stage_mask=int(rec["stage_mask"]), flags=0,
        )
        rep = CReport402()
        rc = lib.vericull_adjudicate_402(
            hay, len(hay), lang, c_cl, n_cl, c_ts, n_ts, ctypes.c_float(b_ts), feats, NFEAT,
            q, len(q), vc.extract_cwe_id(rec.get("vuln_class", "")), None, 0,
            ctypes.byref(ev), ctypes.byref(rep),
        )
        if rc < 0:
            raise RuntimeError(f"vericull_adjudicate_402 failed rc={rc}")
        rows.append({
            "case_id": c["id"], "abi": 402, "verdict": int(rep.base.verdict_state),
            "action": int(rep.base.router_action), "stage": int(rep.base.highest_stage),
            "quorum": bool(rep.base.repro_quorum_met), "s3_q": bool(rep.s3_quorum_met),
            "s4_q": bool(rep.s4_quorum_met), "prob_hex": f32_hex(rep.base.tp_probability),
            "wlo_hex": f32_hex(rep.base.wilson_ci95_lower), "whi_hex": f32_hex(rep.base.wilson_ci95_upper),
            "seal_hex": f"0x{rep.base.provenance_seal_hash:016x}", "sweep_hex": f"0x{rep.base.sweep_digest:016x}",
            "claims_passed": int(rep.base.claims_passed), "failed_idx": int(rep.base.failed_claim_index),
            "pat_idx": int(rep.base.best_pattern_index), "ambiguous": bool(rep.lexer_ambiguous),
        })

    wilson_rows = []
    t0 = CTree()
    t0.num_nodes = 1
    t0.split_indices[0], t0.left_children[0], t0.right_children[0] = -1, -1, -1
    zfeats = (ctypes.c_float * NFEAT)()
    for k, n in corpora["wilson_pairs"]:
        ev = CEvidence(repro_passes=k, repro_attempts=n, stage_mask=0)
        rep = CReport402()
        rc = lib.vericull_adjudicate_402(b"x", 1, 0, None, 0, ctypes.byref(t0), 1, ctypes.c_float(0.0), zfeats, NFEAT, b"", 0, 0, None, 0, ctypes.byref(ev), ctypes.byref(rep))
        if rc < 0:
            raise RuntimeError(f"wilson eval rc={rc}")
        wilson_rows.append([k, n, bool(rep.base.repro_quorum_met), f32_hex(rep.base.wilson_ci95_lower), f32_hex(rep.base.wilson_ci95_upper)])

    vcr02_rejected = 0
    bad_trees = [
        (2, [0, 0], [0.0, 0.0], [1, 0], [1, 0], [0.0, 0.0]),
        (4, [0, 1, 2, -1], [0.0] * 4, [1, 3, 3, -1], [2, 3, 3, -1], [0.0, 0.0, 0.0, 0.5]),
        (3, [-1, 0, 0], [0.0] * 3, [-1, 2, 1], [-1, 2, 1], [0.0] * 3),
        (3, [36, -1, -1], [0.0] * 3, [1, -1, -1], [2, -1, -1], [0.0, 0.5, -0.5]),
        (1, [-1], [0.0], [-1], [-1], [float("inf")]),
        (0, [], [], [], [], []),
    ]
    for nn, si, sc, lc, rc_l, bw in bad_trees:
        ct = CTree()
        ct.num_nodes = nn
        for i in range(nn):
            ct.split_indices[i], ct.split_conditions[i] = si[i], sc[i]
            ct.left_children[i], ct.right_children[i], ct.base_weights[i] = lc[i], rc_l[i], bw[i]
        op, oa = ctypes.c_float(0.0), ctypes.c_int32(-1)
        if lib.vericull_gbdt_eval(ctypes.byref(ct), 1, ctypes.c_float(0.0), zfeats, NFEAT, ctypes.byref(op), ctypes.byref(oa)) == -2:
            vcr02_rejected += 1

    return {
        "cases": rows,
        "wilson": wilson_rows,
        "vcr02_rejected": vcr02_rejected,
        "case_digest_sha256": sha256_bytes(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("utf-8")),
        "wilson_digest_sha256": sha256_bytes(json.dumps(wilson_rows, sort_keys=True, separators=(",", ":")).encode("utf-8")),
        "decision_seal_digest_sha256": sha256_bytes(json.dumps(
            [[r["case_id"], r["verdict"], r["action"], r["stage"], r["quorum"], r["s3_q"], r["s4_q"], r["seal_hex"]] for r in rows],
            sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")),
    }


def _first_line(cmd: list[str], env: dict[str, str]) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    return ((p.stdout or p.stderr).strip().splitlines() or ["unknown"])[0]


def run_live_local_diversity(blobs: dict[str, bytes]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Compile and run unmodified native C++17 across -O0, -O2, -O3 + Clean-Room C11 (-O0, -O2) + Python."""
    vc = load_module_from_bytes("vc_phase10_core", blobs[PY_CORE_REL], PY_CORE_REL)
    doss = load_json_strict_bytes(blobs[DOSSIERS_REL])
    spub = load_json_strict_bytes(blobs[SPUB_REL])
    model = load_json_strict_bytes(blobs[MODEL_REL])
    oracles = load_json_strict_bytes(blobs[ORACLES_REL])
    formal = load_json_strict_bytes(blobs[FORMAL_REL])
    o2 = next(o for o in oracles["oracles"] if o["id"] == "O2_WILSON_95_BOUNDARY_TABLE")
    wilson_pairs = [(int(c["passes"]), int(c["attempts"])) for c in o2["cases"]] + [
        (int(p[0]), int(p[1])) for p in formal["wilson_binary32_vs_rational_boundary"]["disagreement_pairs_k_n"]
    ]
    corpora = {"dossiers": doss, "spub": spub, "model": model, "wilson_pairs": wilson_pairs}

    ext = ".dylib" if platform.system() == "Darwin" else ".so"
    shared_flag = "-dynamiclib" if platform.system() == "Darwin" else "-shared"
    cxx = shutil.which("c++") or shutil.which("clang++") or shutil.which("g++")
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if not cxx or not cc:
        raise RuntimeError("missing local C/C++ compiler")

    with tempfile.TemporaryDirectory(prefix="vc-p10-live-") as td:
        tdir = Path(td)
        env = _sanitized_build_env(tdir / "cc-tmp")
        inc_dir = tdir / "include"
        inc_dir.mkdir()
        (inc_dir / "vericull_core.h").write_bytes(blobs[HEADER_REL])
        src_cpp = tdir / "vericull_core.cpp"
        src_cpp.write_bytes(blobs[SOURCE_REL])
        cr_c = tdir / "cleanroom_spec_verifier.c"
        cr_c.write_bytes(blobs[CLEANROOM_C_REL])

        cxx_ver = _first_line([cxx, "--version"], env)
        cc_ver = _first_line([cc, "--version"], env)

        opt_builds = []
        opt_results: dict[str, dict[str, Any]] = {}
        for opt in ("-O0", "-O2", "-O3"):
            out_lib = tdir / f"libvericull_{opt[1:]}{ext}"
            p = subprocess.run(
                [cxx, "-std=c++17", opt, "-ffp-contract=off", "-fPIC", shared_flag, "-I", str(inc_dir), str(src_cpp), "-o", str(out_lib)],
                capture_output=True, text=True, env=env,
            )
            if p.returncode != 0:
                raise RuntimeError(f"local C++17 {opt} build failed: {p.stderr}")
            res = _eval_native_lib(_bind_lib(out_lib), vc, corpora)
            opt_results[opt] = res
            opt_builds.append({
                "opt_level": opt, "compiler": cxx_ver,
                "binary_bytes": out_lib.stat().st_size, "binary_sha256": sha256_bytes(out_lib.read_bytes()),
                "cases_checked": len(res["cases"]), "wilson_checked": len(res["wilson"]),
                "vcr02_rejected": res["vcr02_rejected"],
                "case_digest_sha256": res["case_digest_sha256"],
                "wilson_digest_sha256": res["wilson_digest_sha256"],
                "decision_seal_digest_sha256": res["decision_seal_digest_sha256"],
            })

        distinct_bins = len({b["binary_sha256"] for b in opt_builds})
        base_res = opt_results["-O2"]
        opt_decision_divs = 0
        opt_seal_divs = 0
        opt_wilson_divs = 0
        for opt in ("-O0", "-O3"):
            for br, orow in zip(base_res["cases"], opt_results[opt]["cases"]):
                if (br["verdict"], br["action"], br["stage"], br["quorum"], br["s3_q"], br["s4_q"]) != (
                    orow["verdict"], orow["action"], orow["stage"], orow["quorum"], orow["s3_q"], orow["s4_q"]
                ):
                    opt_decision_divs += 1
                if br["seal_hex"] != orow["seal_hex"]:
                    opt_seal_divs += 1
            for bw, ow in zip(base_res["wilson"], opt_results[opt]["wilson"]):
                if bw != ow:
                    opt_wilson_divs += 1
        all_opt_case_digests_identical = (len({b["case_digest_sha256"] for b in opt_builds}) == 1)
        all_opt_wilson_digests_identical = (len({b["wilson_digest_sha256"] for b in opt_builds}) == 1)
        all_opt_vcr02_rejected_6 = all(b["vcr02_rejected"] == EXPECTED_VCR02_COUNT for b in opt_builds)

        # Clean-room ISO C11 across -O0 and -O2
        cr_builds = []
        cr_outs = []
        w_cmds = "\n".join(f"WILSON {k} {n}" for k, n in wilson_pairs) + "\n"
        for opt in ("-O0", "-O2"):
            cbin = tdir / f"cr_{opt[1:]}"
            p = subprocess.run(
                [cc, "-std=c11", "-pedantic-errors", opt, "-ffp-contract=off", "-Wall", "-Wextra", "-Werror", str(cr_c), "-lm", "-o", str(cbin)],
                capture_output=True, text=True, env=env,
            )
            if p.returncode != 0:
                raise RuntimeError(f"cleanroom C11 {opt} build failed: {p.stderr}")
            rp = subprocess.run([str(cbin)], input=w_cmds, capture_output=True, text=True, env=env)
            if rp.returncode != 0:
                raise RuntimeError(f"cleanroom C11 {opt} run failed: {rp.stderr}")
            cr_outs.append(rp.stdout)
            cr_builds.append({
                "opt_level": opt, "compiler": cc_ver,
                "binary_bytes": cbin.stat().st_size, "binary_sha256": sha256_bytes(cbin.read_bytes()),
                "wilson_output_sha256": sha256_bytes(rp.stdout.encode("utf-8")),
            })
        cr_identical = (len(set(cr_outs)) == 1)

        # Python reference cross-check on all 77 cases
        py_divs = 0
        for idx, rec in enumerate(doss["dossiers"]):
            pr = vc.adjudicate_record(rec, doss["router_model"], doss["pattern_catalog"], legacy_aggregate_s4=True)
            nr = base_res["cases"][idx]
            if (int(pr["verdict_state"]), int(pr["router_action"]), int(pr["highest_stage"]), bool(pr["repro_quorum_met"]), pr["provenance_seal_hash"]) != (
                nr["verdict"], nr["action"], nr["stage"], nr["quorum"], nr["seal_hex"]
            ):
                py_divs += 1
        for idx, c in enumerate(spub["cases"]):
            pr = vc.adjudicate_record(c["input"]["record"], model, [])
            nr = base_res["cases"][len(doss["dossiers"]) + idx]
            if (int(pr["verdict_state"]), int(pr["router_action"]), int(pr["highest_stage"]), bool(pr["repro_quorum_met"]), pr["provenance_seal_hash"]) != (
                nr["verdict"], nr["action"], nr["stage"], nr["quorum"], nr["seal_hex"]
            ):
                py_divs += 1

        # NC-P10-1: live 1-nibble VCVD salt mutant compile & replay
        src_txt = blobs[SOURCE_REL].decode("utf-8")
        salt_tok = "0x5645524943554C34ULL"
        mut_tok = "0x5645524943554C35ULL"
        if src_txt.count(salt_tok) != 1:
            raise RuntimeError("could not locate unique VCVD salt 0x5645524943554C34ULL in native/vericull_core.cpp")
        mut_cpp = tdir / "vericull_core_mut.cpp"
        mut_cpp.write_text(src_txt.replace(salt_tok, mut_tok, 1), encoding="utf-8")
        mut_lib_path = tdir / f"libvericull_mut{ext}"
        mp = subprocess.run(
            [cxx, "-std=c++17", "-O2", "-ffp-contract=off", "-fPIC", shared_flag, "-I", str(inc_dir), str(mut_cpp), "-o", str(mut_lib_path)],
            capture_output=True, text=True, env=env,
        )
        if mp.returncode != 0:
            raise RuntimeError(f"mutant build failed: {mp.stderr}")
        mut_res = _eval_native_lib(_bind_lib(mut_lib_path), vc, corpora)
        mut_seals_diverged = sum(1 for a, b in zip(base_res["cases"], mut_res["cases"]) if a["seal_hex"] != b["seal_hex"])

    local_section = {
        "verification_mode": "LIVE_LOCAL_RECOMPILED_EVERY_RUN",
        "host_os": platform.system(),
        "host_machine": platform.machine(),
        "native_opt_builds": opt_builds,
        "distinct_native_binaries": distinct_bins,
        "opt_decision_divergences": opt_decision_divs,
        "opt_seal_divergences": opt_seal_divs,
        "opt_wilson_divergences": opt_wilson_divs,
        "all_opt_case_digests_identical": all_opt_case_digests_identical,
        "all_opt_wilson_digests_identical": all_opt_wilson_digests_identical,
        "all_opt_vcr02_rejected_6": all_opt_vcr02_rejected_6,
        "cleanroom_c11_opt_builds": cr_builds,
        "cleanroom_c11_outputs_identical": cr_identical,
        "python_vs_native_divergences": py_divs,
        "cases_checked": len(base_res["cases"]),
        "wilson_pairs_checked": len(base_res["wilson"]),
        "vcr02_malformed_rejected": min(b["vcr02_rejected"] for b in opt_builds),
    }
    mut_control = {
        "id": EXPECTED_NC_IDS[0],
        "description": "Compile a 1-nibble mutated copy of native/vericull_core.cpp (VCVD salt 0x5645524943554C34ULL) in isolated temp build and verify all 77 VCVD seals diverge",
        "seals_diverged": mut_seals_diverged,
        "cases_checked": len(base_res["cases"]),
        "caught": (mut_seals_diverged == len(base_res["cases"]) and mut_seals_diverged == 77),
    }
    return local_section, mut_control


def run_live_negative_controls(
    mut_control: dict[str, Any],
    cdx_doc: dict[str, Any],
    spdx_doc: dict[str, Any],
    disk_items: list[dict[str, Any]],
    sdk_meta: dict[str, Any],
    slsa_doc: dict[str, Any],
) -> list[dict[str, Any]]:
    # NC-P10-2: tamper 1 hex char in CycloneDX component SHA-256
    cdx_bad = copy.deepcopy(cdx_doc)
    orig_h = cdx_bad["components"][0]["hashes"][0]["content"]
    cdx_bad["components"][0]["hashes"][0]["content"] = ("0" if orig_h[0] != "0" else "1") + orig_h[1:]
    nc2_errs = verify_sbom_pair(cdx_bad, spdx_doc, disk_items, sdk_meta)

    # NC-P10-3: THREE independent SPDX tamper controls (L4):
    #   (a) drop 1 font from SPDX files list
    spdx_drop = copy.deepcopy(spdx_doc)
    spdx_drop["files"] = spdx_drop["files"][:-1]
    nc3_drop_errs = verify_sbom_pair(cdx_doc, spdx_drop, disk_items, sdk_meta)
    #   (b) keep files list intact, tamper ONLY core packageVerificationCodeValue
    spdx_pvc = copy.deepcopy(spdx_doc)
    p0 = spdx_pvc["packages"][0]["packageVerificationCode"]["packageVerificationCodeValue"]
    spdx_pvc["packages"][0]["packageVerificationCode"]["packageVerificationCodeValue"] = ("0" if p0[0] != "0" else "1") + p0[1:]
    nc3_pvc_errs = verify_sbom_pair(cdx_doc, spdx_pvc, disk_items, sdk_meta)
    #   (c) keep files list intact, tamper ONLY SDK tarball Annex D packageVerificationCodeValue
    spdx_sdk_pvc = copy.deepcopy(spdx_doc)
    p1 = spdx_sdk_pvc["packages"][1]["packageVerificationCode"]["packageVerificationCodeValue"]
    spdx_sdk_pvc["packages"][1]["packageVerificationCode"]["packageVerificationCodeValue"] = ("0" if p1[0] != "0" else "1") + p1[1:]
    nc3_sdk_pvc_errs = verify_sbom_pair(cdx_doc, spdx_sdk_pvc, disk_items, sdk_meta)

    # NC-P10-4: forged SLSA L3 hosted builder claim rejected
    slsa_bad = copy.deepcopy(slsa_doc)
    slsa_bad["achieved_level"] = "SLSA_BUILD_L3"
    slsa_bad["claimed_hosted_builder_l2_l3"] = True
    nc4_errs = validate_slsa_boundary(slsa_bad)

    return [
        mut_control,
        {
            "id": EXPECTED_NC_IDS[1],
            "description": "Tamper 1 hex nibble of a component SHA-256 in CycloneDX 1.5 SBOM and verify SBOM parity checker fails closed",
            "error_count": len(nc2_errs),
            "caught": len(nc2_errs) >= 1,
        },
        {
            "id": EXPECTED_NC_IDS[2],
            "description": "Independently test (a) dropping 1 font entry from SPDX files, (b) mutating ONLY core packageVerificationCode with intact files, and (c) mutating ONLY SDK archive Annex D packageVerificationCode with intact files",
            "file_drop_error_count": len(nc3_drop_errs),
            "core_pvc_only_error_count": len(nc3_pvc_errs),
            "sdk_pvc_only_error_count": len(nc3_sdk_pvc_errs),
            "caught": (len(nc3_drop_errs) >= 1 and len(nc3_pvc_errs) >= 1 and len(nc3_sdk_pvc_errs) >= 1),
        },
        {
            "id": EXPECTED_NC_IDS[3],
            "description": "Inject forged SLSA_BUILD_L3 / hosted-builder claim and verify honesty gate rejects per LIM-03-SLSA-HOSTED-BUILDER",
            "error_count": len(nc4_errs),
            "caught": len(nc4_errs) >= 2,
        },
    ]


def sanitize_azure_p10_witness(azure_receipt: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(azure_receipt, dict) or azure_receipt.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        raise RuntimeError("Azure receipt native_source_sha256 mismatch")
    p10 = azure_receipt.get("phase10")
    if not isinstance(p10, dict):
        raise RuntimeError("Azure receipt missing phase10 object")
    # Preserve raw types without silent int()/bool() coercion so validate_recorded_linux_witness catches any type drift.
    ratio_raw = p10.get("mutant_control_seal_mismatches")
    diverged_cnt: Any = None
    if isinstance(ratio_raw, str) and re.match(r"\A\d+/\d+\Z", ratio_raw):
        diverged_cnt = int(ratio_raw.split("/", 1)[0])
    return {
        "verification_mode": "RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND",
        "source_receipt_schema": azure_receipt.get("schema"),
        "recorded_on": azure_receipt.get("generated_on"),
        "host": azure_receipt.get("host"),
        "native_source_sha256": azure_receipt.get("native_source_sha256"),
        "native_compiler_builds": p10.get("native_compiler_builds"),
        "decision_divergences": p10.get("decision_divergences"),
        "seal_divergences": p10.get("seal_divergences"),
        "rust_ffi_probe": p10.get("rust_ffi"),
        "cleanroom_c11_builds": p10.get("cleanroom_c11_builds"),
        "cleanroom_c11_all_identical": p10.get("cleanroom_c11_all_identical_outputs"),
        "mutant_negative_control": {
            "caught": p10.get("mutant_control_caught"),
            "seals_diverged": diverged_cnt,
            "seal_mismatches_ratio": ratio_raw,
        },
    }


def validate_recorded_linux_witness(witness: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(witness, dict):
        return ["recorded_linux_x86_64_witness must be an object"]
    if witness.get("verification_mode") != "RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND":
        errs.append("recorded_linux_x86_64_witness.verification_mode mismatch")
    if witness.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append("recorded_linux_x86_64_witness.native_source_sha256 mismatch")
    host = witness.get("host")
    if not isinstance(host, dict) or host.get("os") != "Linux" or host.get("machine") != "x86_64":
        errs.append("recorded_linux_x86_64_witness.host must record Linux x86_64")

    builds = witness.get("native_compiler_builds")
    if not isinstance(builds, list) or len(builds) < 4:
        errs.append("recorded_linux_x86_64_witness must contain at least 4 Linux compiler builds")
    else:
        ids = {b.get("id") for b in builds if isinstance(b, dict)}
        req = {"linux_gcc_o2", "linux_gcc_o0", "linux_clang_o2", "linux_zig_cpp_o2"}
        if not req.issubset(ids):
            errs.append(f"recorded_linux_x86_64_witness missing compiler builds: {sorted(req - ids)}")
    for b in builds if isinstance(builds, list) else []:
        if not isinstance(b, dict):
            errs.append("invalid build entry")
            continue
        if (
            not is_exact_int(b.get("cases_checked")) or b.get("cases_checked") != 77
            or not is_exact_int(b.get("wilson_checked")) or b.get("wilson_checked") != 124
            or not is_exact_int(b.get("vcr02_rejected")) or b.get("vcr02_rejected") != EXPECTED_VCR02_COUNT
            or not is_exact_int(b.get("binary_bytes")) or b["binary_bytes"] <= 0
            or not isinstance(b.get("compiler_version"), str) or not b["compiler_version"].strip()
        ):
            errs.append(f"linux build {b.get('id')} metadata/count mismatch")
        if not is_hex64(b.get("binary_sha256")) or not is_hex64(b.get("case_digest_sha256")) or not is_hex64(b.get("wilson_digest_sha256")):
            errs.append(f"linux build {b.get('id')} invalid SHA-256")
    if isinstance(builds, list) and len(builds) >= 4:
        c_digests = {b.get("case_digest_sha256") for b in builds if isinstance(b, dict)}
        w_digests = {b.get("wilson_digest_sha256") for b in builds if isinstance(b, dict)}
        b_digests = {b.get("binary_sha256") for b in builds if isinstance(b, dict)}
        if len(c_digests) != 1 or len(w_digests) != 1:
            errs.append("Linux compiler builds did not produce identical case/wilson digests")
        if len(b_digests) != len(builds):
            errs.append("Linux compiler builds must have distinct binary SHA-256 digests")

    if not is_exact_int(witness.get("decision_divergences")) or witness.get("decision_divergences") != 0:
        errs.append("recorded_linux_x86_64_witness decision_divergences must be exact integer 0")
    if not is_exact_int(witness.get("seal_divergences")) or witness.get("seal_divergences") != 0:
        errs.append("recorded_linux_x86_64_witness seal_divergences must be exact integer 0")

    # Strict Rust FFI result validation (M5)
    rf = witness.get("rust_ffi_probe")
    if not isinstance(rf, dict) or not is_exact_bool(rf.get("executed")) or rf.get("executed") is not True or not is_hex64(rf.get("binary_sha256")) or not isinstance(rf.get("rustc_version"), str) or not rf["rustc_version"].strip():
        errs.append("recorded_linux_x86_64_witness rust_ffi_probe missing or unexecuted")
    else:
        rr = rf.get("result")
        if not isinstance(rr, dict):
            errs.append("rust_ffi_probe missing result object")
        else:
            for rk in ("rc_ok", "act", "rc_cycle"):
                if not is_exact_int(rr.get(rk)) or rr[rk] != EXPECTED_RUST_FFI_RESULT[rk]:
                    errs.append(f"rust_ffi_probe.result.{rk} mismatch")
            if rr.get("prob_hex") != EXPECTED_RUST_FFI_RESULT["prob_hex"] or rr.get("wilson") != EXPECTED_RUST_FFI_RESULT["wilson"]:
                errs.append("rust_ffi_probe.result prob_hex or wilson vectors mismatch")

    # Strict Clean-Room C11 cross-verification (M5)
    cr = witness.get("cleanroom_c11_builds")
    if not isinstance(cr, list) or len(cr) != 3 or not is_exact_bool(witness.get("cleanroom_c11_all_identical")) or witness.get("cleanroom_c11_all_identical") is not True:
        errs.append("recorded_linux_x86_64_witness cleanroom_c11_builds must record 3 identical Linux C11 builds")
    else:
        cr_ids = {x.get("id") for x in cr if isinstance(x, dict)}
        if cr_ids != {"gcc_c11", "clang_c11", "zig_cc_c11"}:
            errs.append(f"cleanroom_c11_builds IDs mismatch: {sorted(x for x in cr_ids if isinstance(x, str))}")
        w_outs = set()
        cr_bins = set()
        for item in cr:
            if not isinstance(item, dict) or not is_hex64(item.get("binary_sha256")) or not is_hex64(item.get("wilson_stdout_sha256")) or not is_exact_int(item.get("binary_bytes")) or item["binary_bytes"] <= 0:
                errs.append(f"cleanroom_c11_builds entry invalid: {item!r}")
                continue
            w_outs.add(item["wilson_stdout_sha256"])
            cr_bins.add(item["binary_sha256"])
        if len(w_outs) != 1:
            errs.append("cleanroom_c11_builds wilson_stdout_sha256 values are not identical across gcc/clang/zig cc")
        if len(cr_bins) != 3:
            errs.append("cleanroom_c11_builds must produce 3 distinct binary SHA-256 digests")

    mc = witness.get("mutant_negative_control")
    if not isinstance(mc, dict) or not is_exact_bool(mc.get("caught")) or mc.get("caught") is not True or not is_exact_int(mc.get("seals_diverged")) or mc.get("seals_diverged") != 77 or mc.get("seal_mismatches_ratio") != "77/77":
        errs.append("recorded_linux_x86_64_witness mutant_negative_control must record 77/77 caught")
    return errs


def compute_cross_isa_parity(local_sec: dict[str, Any], witness: dict[str, Any]) -> dict[str, Any]:
    loc_o2 = next(b for b in local_sec["native_opt_builds"] if b["opt_level"] == "-O2")
    lin_gcc = next(b for b in witness["native_compiler_builds"] if b["id"] == "linux_gcc_o2")
    loc_isa = _norm_isa(local_sec.get("host_machine"))
    wit_isa = _norm_isa((witness.get("host") or {}).get("machine"))
    distinct_isa = bool(loc_isa and wit_isa and loc_isa != wit_isa)
    # Derive compiler family descriptions dynamically from actual observed compiler_version / rustc_version strings (M5)
    families = [f"{loc_o2['compiler']} ({local_sec['host_os']} {local_sec['host_machine']}, -O0/-O2/-O3 live)"]
    seen_lin: list[str] = []
    for b in witness["native_compiler_builds"]:
        cv = b["compiler_version"]
        if cv not in seen_lin:
            seen_lin.append(cv)
            families.append(f"{cv} ({witness['host']['os']} {witness['host']['machine']}, recorded witness)")
    families.append(f"{witness['rust_ffi_probe']['rustc_version']} FFI ({witness['host']['os']} {witness['host']['machine']}, recorded witness)")
    return {
        "local_host_machine": local_sec.get("host_machine"),
        "witness_host_machine": (witness.get("host") or {}).get("machine"),
        "distinct_isa_pair_verified": distinct_isa,
        "local_arm64_case_digest_sha256": loc_o2["case_digest_sha256"],
        "linux_x86_64_case_digest_sha256": lin_gcc["case_digest_sha256"],
        "case_digest_bit_exact_match": (distinct_isa and loc_o2["case_digest_sha256"] == lin_gcc["case_digest_sha256"]),
        "local_arm64_wilson_digest_sha256": loc_o2["wilson_digest_sha256"],
        "linux_x86_64_wilson_digest_sha256": lin_gcc["wilson_digest_sha256"],
        "wilson_digest_bit_exact_match": (distinct_isa and loc_o2["wilson_digest_sha256"] == lin_gcc["wilson_digest_sha256"]),
        "independent_compiler_families": families,
    }


def _load_blobs_for_build(root: Path, cache: dict[str, bytes]) -> dict[str, bytes]:
    rels = (HEADER_REL, SOURCE_REL, PY_CORE_REL, CLEANROOM_C_REL, MODEL_REL, DOSSIERS_REL, SPUB_REL, ORACLES_REL, FORMAL_REL)
    for rel in rels:
        raw, err = _read_once(root, rel, cache)
        if err is not None or raw is None:
            raise RuntimeError(err or f"missing {rel}")
    if sha256_bytes(cache[HEADER_REL] + b"\n" + cache[SOURCE_REL]) != EXPECTED_NATIVE_SOURCE_SHA256:
        raise RuntimeError("native_source_sha256 mismatch on disk")
    return cache


def build_all(root: Path, azure_receipt_path: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    az_raw, az_err = _safe_read_file(azure_receipt_path, azure_receipt_path.name)
    if az_err is not None or az_raw is None:
        raise RuntimeError(az_err or "unreadable azure receipt")
    witness = sanitize_azure_p10_witness(load_json_strict_bytes(az_raw))
    w_errs = validate_recorded_linux_witness(witness)
    if w_errs:
        raise RuntimeError("invalid Azure P10 witness: " + "; ".join(w_errs))

    cache: dict[str, bytes] = {}
    items, sdk_meta, inv_errs = collect_inventory(root, cache)
    if inv_errs:
        raise RuntimeError("SBOM inventory failed: " + "; ".join(inv_errs))
    deps_info, dep_errs = verify_zero_runtime_dependencies(root, cache)
    if dep_errs:
        raise RuntimeError("zero-dep audit failed: " + "; ".join(dep_errs))

    cdx_doc = build_cyclonedx_sbom(items, deps_info)
    spdx_doc = build_spdx_sbom(items, sdk_meta)
    sbom_errs = verify_sbom_pair(cdx_doc, spdx_doc, items, sdk_meta)
    if sbom_errs:
        raise RuntimeError("SBOM self-check failed: " + "; ".join(sbom_errs))

    slsa_doc = {
        "spec_version": "1.0",
        "achieved_level": "SLSA_BUILD_L1",
        "claimed_hosted_builder_l2_l3": False,
        "limitation_ref": "LIM-03-SLSA-HOSTED-BUILDER",
        "local_reproducible_script": "tools/run_phase10_diversity_sbom.py",
        "ed25519_manifest_bound": True,
        "dual_isa_cross_compiler_witness_bound": True,
        "statement": (
            "Vericull substantiates SLSA v1.0 Build L1 (scripted deterministic builds with SHA-256 "
            "digests, Ed25519 release-key manifest signatures, and cross-compiler dual-ISA witness "
            "replay). Hosted isolated CI builder SLSA Build L2/L3 provenance is explicitly NOT claimed "
            "(disclosed open limitation LIM-03-SLSA-HOSTED-BUILDER)."
        ),
    }
    slsa_errs = validate_slsa_boundary(slsa_doc)
    if slsa_errs:
        raise RuntimeError("SLSA boundary failed: " + "; ".join(slsa_errs))

    blobs = _load_blobs_for_build(root, cache)
    local_sec, mut_ctrl = run_live_local_diversity(blobs)
    if (
        local_sec["distinct_native_binaries"] != 3
        or local_sec["opt_decision_divergences"] != 0
        or local_sec["opt_seal_divergences"] != 0
        or local_sec["opt_wilson_divergences"] != 0
        or not local_sec["all_opt_case_digests_identical"]
        or not local_sec["all_opt_wilson_digests_identical"]
        or not local_sec["all_opt_vcr02_rejected_6"]
        or not local_sec["cleanroom_c11_outputs_identical"]
        or local_sec["python_vs_native_divergences"] != 0
    ):
        raise RuntimeError(f"local multi-opt diversity failed: {local_sec}")

    cross_isa = compute_cross_isa_parity(local_sec, witness)
    if not cross_isa["case_digest_bit_exact_match"] or not cross_isa["wilson_digest_bit_exact_match"]:
        raise RuntimeError(f"cross-ISA digest mismatch: {cross_isa}")

    neg_controls = run_live_negative_controls(mut_ctrl, cdx_doc, spdx_doc, items, sdk_meta, slsa_doc)
    if not all(nc["caught"] for nc in neg_controls):
        raise RuntimeError(f"negative control missed: {neg_controls}")

    cdx_bytes = render_json(cdx_doc)
    spdx_bytes = render_json(spdx_doc)

    report = {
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
        "live_local_multi_opt_diversity": local_sec,
        "recorded_linux_x86_64_witness": witness,
        "cross_isa_parity": cross_isa,
        "sbom_and_supply_chain": {
            "cyclonedx_path": CDX_REL,
            "cyclonedx_sha256": sha256_bytes(cdx_bytes),
            "cyclonedx_bytes": len(cdx_bytes),
            "spdx_path": SPDX_REL,
            "spdx_sha256": sha256_bytes(spdx_bytes),
            "spdx_bytes": len(spdx_bytes),
            "first_party_core_components": len(FIRST_PARTY_CORE_COMPONENTS),
            "first_party_sdk_archive_components": 1,
            "first_party_components": len(FIRST_PARTY_COMPONENTS),
            "self_hosted_font_components": len(SELF_HOSTED_FONTS),
            "total_sbom_components": len(items),
            "spdx_core_inventory_verification_code": spdx_doc["packages"][0]["packageVerificationCode"]["packageVerificationCodeValue"],
            "spdx_sdk_archive_member_count": sdk_meta["member_count"],
            "spdx_sdk_archive_verification_code": sdk_meta["annex_d_pvc"],
            "spdx_fonts_verification_code": spdx_doc["packages"][2]["packageVerificationCode"]["packageVerificationCodeValue"],
            "cross_sbom_parity_verified": True,
            **deps_info,
        },
        "slsa_provenance_boundary": slsa_doc,
        "negative_controls": neg_controls,
        "scope_boundary": {
            "live_re_executed_on_verify": [
                "Local C++17 rebuild of native/vericull_core.cpp at -O0, -O2, and -O3 requiring identical 77-case adjudication digest, identical 124-pair Wilson digest, and 6/6 VC-R02 rejections across all 3 optimization levels",
                "Local Clean-Room ISO C11 rebuild at -O0 and -O2 across 124 Wilson pairs",
                "In-memory Python vericull/core.py cross-check across 77 adjudications",
                "Bit-exact cross-ISA digest match (both case_digest_sha256 and wilson_digest_sha256) against recorded Linux x86-64 witness",
                "Live zero-dependency inspection of package.json and pyproject.toml",
                "Live CycloneDX 1.5, SPDX 2.3 (all 3 Annex D packageVerificationCodes including 35-member SDK tarball inspection), and 20-file single-read disk parity check",
                "4 live negative controls (NC-P10-1..4)",
            ],
            "recorded_external_witness_evidence": [
                "Linux x86-64 GNU g++ 13.3.0 (-O2, -O0), Ubuntu clang++ 18.1.3 (-O2), Zig 0.13.0 c++ (-O2), Rust 1.75.0 FFI, and gcc/clang/zig cc Clean-Room C11 runs executed on ephemeral Azure Ubuntu 24.04 x86-64 VM and bound by digest into this report",
            ],
            "non_claims": [
                "Does NOT claim hosted isolated CI SLSA Build L2/L3 provenance (LIM-03-SLSA-HOSTED-BUILDER remains open)",
                "Does NOT execute Linux x86-64 compilers locally on Darwin ARM64 during --verify; cross-checks live local ARM64 digests against the recorded Linux x86-64 witness digests",
                "Zero em/en dash cleanliness guarantee applies to Phase 10 generated JSON artifacts (sbom-cyclonedx.json, sbom-spdx.json, phase10-diversity-sbom-report.json); legacy signed forensic-dossiers.json remains immutable",
            ],
        },
        "summary": {
            "local_opt_builds_verified": len(local_sec["native_opt_builds"]),
            "recorded_linux_compiler_builds": len(witness["native_compiler_builds"]),
            "recorded_linux_cleanroom_builds": len(witness["cleanroom_c11_builds"]),
            "rust_ffi_verified": bool(witness["rust_ffi_probe"]["executed"]),
            "total_divergences": (
                local_sec["opt_decision_divergences"]
                + local_sec["opt_seal_divergences"]
                + local_sec["opt_wilson_divergences"]
                + local_sec["python_vs_native_divergences"]
                + witness["decision_divergences"]
                + witness["seal_divergences"]
            ),
            "sbom_components_verified": len(items),
            "npm_runtime_dependencies": deps_info["npm_runtime_dependencies"],
            "python_runtime_dependencies": deps_info["python_runtime_dependencies"],
            "slsa_achieved_level": slsa_doc["achieved_level"],
            "negative_controls_caught": sum(1 for nc in neg_controls if nc["caught"]),
            "negative_controls_total": len(neg_controls),
        },
    }

    for lbl, obj in ((CDX_REL, cdx_doc), (SPDX_REL, spdx_doc), (REPORT_REL, report)):
        ce = check_decoded_clean(obj, lbl)
        if ce:
            raise RuntimeError(f"cleanliness check failed for {lbl}: " + "; ".join(ce))
    return cdx_doc, spdx_doc, report


# ---------------------------------------------------------------------------
# Phase 1 + Phase 2 Fail-Closed Verification (--verify)
# ---------------------------------------------------------------------------
def verify_all(
    root: Path,
    pin_path: Path | None,
    allow_unsigned: bool,
) -> dict[str, Any]:
    errs: list[str] = []
    executions_started = 0
    in_mem: dict[str, bytes] = {}

    # Phase 1A: single atomic immutable bytes acquisition of Phase 10 outputs
    rep_raw, rep_err = _read_once(root, REPORT_REL, in_mem)
    cdx_raw, cdx_err = _read_once(root, CDX_REL, in_mem)
    spdx_raw, spdx_err = _read_once(root, SPDX_REL, in_mem)
    for e in (rep_err, cdx_err, spdx_err):
        if e:
            errs.append(e)
    if errs or rep_raw is None or cdx_raw is None or spdx_raw is None:
        return {"verify": "FAIL", "executions_started": 0, "errors": errs}

    # Phase 1B: pre-execution Ed25519 manifest authentication & single-read in-memory blob pinning
    manifest_auth_rels = (
        REPORT_REL, CDX_REL, SPDX_REL, MERKLE_REL, MANIFEST_REL, SDK_REL,
        DOSSIERS_REL, SPUB_REL, ORACLES_REL, FORMAL_REL,
    )
    if not allow_unsigned:
        m_errs, _mdoc = verify_signed_manifest_external(root, pin_path, in_mem, manifest_auth_rels)
        errs.extend(m_errs)
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": errs}
    else:
        for rel in manifest_auth_rels:
            b, e = _read_once(root, rel, in_mem)
            if e or b is None:
                errs.append(e or f"missing {rel}")
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": errs}

    try:
        merkle_doc = load_json_strict_bytes(in_mem[MERKLE_REL])
        rel_manifest = load_json_strict_bytes(in_mem[MANIFEST_REL])
    except Exception as exc:
        return {"verify": "FAIL", "executions_started": 0, "errors": [f"JSON parse failed: {exc}"]}

    merkle_hashes = {
        lf.get("path"): (lf.get("bytes"), lf.get("file_sha256"))
        for lf in (merkle_doc.get("leaves") or []) if isinstance(lf, dict)
    }
    for rel in (HEADER_REL, SOURCE_REL, PY_CORE_REL, CLEANROOM_C_REL, MODEL_REL):
        raw, rerr = _read_once(root, rel, in_mem)
        if rerr or raw is None:
            errs.append(rerr or f"missing {rel}")
            continue
        expected = merkle_hashes.get(rel)
        if not expected or len(raw) != expected[0] or sha256_bytes(raw) != expected[1]:
            errs.append(f"{rel} does not match authenticated merkle-dossier.json leaf digest")
            continue
    if not errs:
        if sha256_bytes(in_mem[HEADER_REL] + b"\n" + in_mem[SOURCE_REL]) != EXPECTED_NATIVE_SOURCE_SHA256:
            errs.append("combined native_source_sha256 mismatch")
        if sha256_bytes(in_mem[MODEL_REL]) != rel_manifest.get("gbdt_model_sha256"):
            errs.append("native/vericull-gbdt-v4.json does not match public/releases/manifest.json gbdt_model_sha256")
    if errs:
        return {"verify": "FAIL", "executions_started": 0, "errors": errs}

    # Phase 1C: parse & statically validate report, CycloneDX, SPDX, zero-dep, SLSA, and recorded witness
    try:
        rep_doc = load_json_strict_bytes(rep_raw)
        cdx_doc = load_json_strict_bytes(cdx_raw)
        spdx_doc = load_json_strict_bytes(spdx_raw)
    except Exception as exc:
        return {"verify": "FAIL", "executions_started": 0, "errors": [f"strict JSON parse error: {exc}"]}

    for lbl, obj in ((REPORT_REL, rep_doc), (CDX_REL, cdx_doc), (SPDX_REL, spdx_doc)):
        errs.extend(check_decoded_clean(obj, lbl))
    if not isinstance(rep_doc, dict) or set(rep_doc.keys()) != EXPECTED_REPORT_TOP_KEYS:
        errs.append(f"{REPORT_REL} unexpected top-level keys")
    else:
        if rep_doc.get("schema") != SCHEMA or not is_iso_date(rep_doc.get("generated_on")):
            errs.append(f"{REPORT_REL} schema or generated_on mismatch")
        if rep_doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY":
            errs.append(f"{REPORT_REL} accreditation_status mismatch")
        if rep_doc.get("composite_score") != "none" or rep_doc.get("human_auditor_decision") is not None:
            errs.append(f"{REPORT_REL} composite_score or human_auditor_decision mismatch")
        if rep_doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
            errs.append(f"{REPORT_REL} machine_gate_verdict mismatch")
        if not is_exact_int(rep_doc.get("field_exploit_execution")) or rep_doc.get("field_exploit_execution") != 0:
            errs.append(f"{REPORT_REL} field_exploit_execution must be 0")
        if rep_doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
            errs.append(f"{REPORT_REL} native_source_sha256 mismatch")
        anc = rep_doc.get("manifesto_anchor")
        if not isinstance(anc, dict) or set(anc.keys()) != {"author", "en", "ko"} or anc.get("ko") != MANIFESTO_KO or anc.get("en") != MANIFESTO_EN or anc.get("author") != MANIFESTO_AUTHOR:
            errs.append(f"{REPORT_REL} manifesto_anchor mismatch")

        errs.extend(validate_slsa_boundary(rep_doc.get("slsa_provenance_boundary")))
        errs.extend(validate_recorded_linux_witness(rep_doc.get("recorded_linux_x86_64_witness")))

        sb_sec = rep_doc.get("sbom_and_supply_chain")
        if not isinstance(sb_sec, dict):
            errs.append(f"{REPORT_REL} missing sbom_and_supply_chain")
        else:
            if sb_sec.get("cyclonedx_sha256") != sha256_bytes(cdx_raw) or not is_exact_int(sb_sec.get("cyclonedx_bytes")) or sb_sec.get("cyclonedx_bytes") != len(cdx_raw):
                errs.append(f"{REPORT_REL} cyclonedx sha256/bytes mismatch")
            if sb_sec.get("spdx_sha256") != sha256_bytes(spdx_raw) or not is_exact_int(sb_sec.get("spdx_bytes")) or sb_sec.get("spdx_bytes") != len(spdx_raw):
                errs.append(f"{REPORT_REL} spdx sha256/bytes mismatch")
            if not is_exact_int(sb_sec.get("first_party_components")) or sb_sec.get("first_party_components") != len(FIRST_PARTY_COMPONENTS):
                errs.append(f"{REPORT_REL} first_party_components count mismatch")
            if not is_exact_int(sb_sec.get("self_hosted_font_components")) or sb_sec.get("self_hosted_font_components") != len(SELF_HOSTED_FONTS):
                errs.append(f"{REPORT_REL} self_hosted_font_components count mismatch")
            if not is_exact_int(sb_sec.get("total_sbom_components")) or sb_sec.get("total_sbom_components") != (len(FIRST_PARTY_COMPONENTS) + len(SELF_HOSTED_FONTS)):
                errs.append(f"{REPORT_REL} total_sbom_components count mismatch")
            if not is_exact_bool(sb_sec.get("cross_sbom_parity_verified")) or sb_sec.get("cross_sbom_parity_verified") is not True:
                errs.append(f"{REPORT_REL} cross_sbom_parity_verified must be true")
            for dk in ("npm_runtime_dependencies", "npm_dev_dependencies", "python_runtime_dependencies"):
                if not is_exact_int(sb_sec.get(dk)) or sb_sec.get(dk) != 0:
                    errs.append(f"{REPORT_REL} {dk} must be integer 0")

        ncs = rep_doc.get("negative_controls")
        if not isinstance(ncs, list) or [nc.get("id") for nc in ncs if isinstance(nc, dict)] != list(EXPECTED_NC_IDS):
            errs.append(f"{REPORT_REL} negative_controls IDs mismatch")
        elif not all(isinstance(nc, dict) and is_exact_bool(nc.get("caught")) and nc.get("caught") is True for nc in ncs):
            errs.append(f"{REPORT_REL} all 4 negative_controls must have caught === true")

        loc_st = rep_doc.get("live_local_multi_opt_diversity")
        if not isinstance(loc_st, dict) or loc_st.get("verification_mode") != "LIVE_LOCAL_RECOMPILED_EVERY_RUN":
            errs.append(f"{REPORT_REL} live_local_multi_opt_diversity missing or invalid verification_mode")
        else:
            for k_zero in ("opt_decision_divergences", "opt_seal_divergences", "opt_wilson_divergences", "python_vs_native_divergences"):
                if not is_exact_int(loc_st.get(k_zero)) or loc_st.get(k_zero) != 0:
                    errs.append(f"{REPORT_REL} live_local_multi_opt_diversity.{k_zero} must be 0")
            for k_bool in ("all_opt_case_digests_identical", "all_opt_wilson_digests_identical", "all_opt_vcr02_rejected_6", "cleanroom_c11_outputs_identical"):
                if not is_exact_bool(loc_st.get(k_bool)) or loc_st.get(k_bool) is not True:
                    errs.append(f"{REPORT_REL} live_local_multi_opt_diversity.{k_bool} must be true")
            if not is_exact_int(loc_st.get("distinct_native_binaries")) or loc_st.get("distinct_native_binaries") != 3:
                errs.append(f"{REPORT_REL} live_local_multi_opt_diversity.distinct_native_binaries must be 3")
            if not is_exact_int(loc_st.get("cases_checked")) or loc_st.get("cases_checked") != 77:
                errs.append(f"{REPORT_REL} live_local_multi_opt_diversity.cases_checked must be 77")
            if not is_exact_int(loc_st.get("wilson_pairs_checked")) or loc_st.get("wilson_pairs_checked") != 124:
                errs.append(f"{REPORT_REL} live_local_multi_opt_diversity.wilson_pairs_checked must be 124")
            if not is_exact_int(loc_st.get("vcr02_malformed_rejected")) or loc_st.get("vcr02_malformed_rejected") != EXPECTED_VCR02_COUNT:
                errs.append(f"{REPORT_REL} live_local_multi_opt_diversity.vcr02_malformed_rejected must be 6")

        cisa = rep_doc.get("cross_isa_parity")
        loc_host = loc_st.get("host_machine") if isinstance(loc_st, dict) else None
        wit_rec = rep_doc.get("recorded_linux_x86_64_witness")
        wit_host_obj = wit_rec.get("host") if isinstance(wit_rec, dict) else None
        wit_host = wit_host_obj.get("machine") if isinstance(wit_host_obj, dict) else None
        if (
            not isinstance(cisa, dict)
            or not is_exact_bool(cisa.get("distinct_isa_pair_verified")) or cisa["distinct_isa_pair_verified"] is not True
            or cisa.get("local_host_machine") != loc_host
            or cisa.get("witness_host_machine") != wit_host
            or _norm_isa(cisa.get("local_host_machine")) == _norm_isa(cisa.get("witness_host_machine"))
            or not _norm_isa(cisa.get("local_host_machine")) or not _norm_isa(cisa.get("witness_host_machine"))
            or not is_exact_bool(cisa.get("case_digest_bit_exact_match")) or cisa["case_digest_bit_exact_match"] is not True
            or not is_exact_bool(cisa.get("wilson_digest_bit_exact_match")) or cisa["wilson_digest_bit_exact_match"] is not True
        ):
            errs.append(f"{REPORT_REL} cross_isa_parity must match stored local/witness host machines with distinct ISA pair and both bit-exact digest matches")

        summ = rep_doc.get("summary")
        if not isinstance(summ, dict):
            errs.append(f"{REPORT_REL} missing summary")
        else:
            for sk, sv in (
                ("local_opt_builds_verified", 3), ("recorded_linux_compiler_builds", 4),
                ("recorded_linux_cleanroom_builds", 3), ("total_divergences", 0),
                ("sbom_components_verified", len(FIRST_PARTY_COMPONENTS) + len(SELF_HOSTED_FONTS)),
                ("npm_runtime_dependencies", 0), ("python_runtime_dependencies", 0),
                ("negative_controls_caught", len(EXPECTED_NC_IDS)), ("negative_controls_total", len(EXPECTED_NC_IDS)),
            ):
                if not is_exact_int(summ.get(sk)) or summ.get(sk) != sv:
                    errs.append(f"{REPORT_REL} summary.{sk} must be integer {sv}")
            if not is_exact_bool(summ.get("rust_ffi_verified")) or summ.get("rust_ffi_verified") is not True:
                errs.append(f"{REPORT_REL} summary.rust_ffi_verified must be true")
            if summ.get("slsa_achieved_level") != "SLSA_BUILD_L1":
                errs.append(f"{REPORT_REL} summary.slsa_achieved_level must be SLSA_BUILD_L1")

        sb_scope = rep_doc.get("scope_boundary")
        if not isinstance(sb_scope, dict) or set(sb_scope.keys()) != {"live_re_executed_on_verify", "recorded_external_witness_evidence", "non_claims"}:
            errs.append(f"{REPORT_REL} scope_boundary missing required keys")

    # Single-read inventory & zero-dep verification reusing in_mem (zero double-opens, L1)
    items, sdk_meta, inv_errs = collect_inventory(root, in_mem)
    errs.extend(inv_errs)
    deps_info, dep_errs = verify_zero_runtime_dependencies(root, in_mem)
    errs.extend(dep_errs)
    if not inv_errs:
        errs.extend(verify_sbom_pair(cdx_doc, spdx_doc, items, sdk_meta))
        if isinstance(rep_doc, dict) and isinstance(rep_doc.get("sbom_and_supply_chain"), dict) and not dep_errs:
            sb_sec = rep_doc["sbom_and_supply_chain"]
            for hk in ("package_json_sha256", "pyproject_toml_sha256", "third_party_notices_sha256"):
                if sb_sec.get(hk) != deps_info.get(hk):
                    errs.append(f"{REPORT_REL} sbom_and_supply_chain.{hk} disagrees with disk")
            core_exp = spdx_package_verification_code([x["sha1"] for x in items if x["group"] == "first_party_core"])
            fn_exp = spdx_package_verification_code([x["sha1"] for x in items if x["group"] == "self_hosted_font"])
            if (
                sb_sec.get("spdx_core_inventory_verification_code") != core_exp
                or sb_sec.get("spdx_sdk_archive_verification_code") != sdk_meta.get("annex_d_pvc")
                or sb_sec.get("spdx_fonts_verification_code") != fn_exp
            ):
                errs.append(f"{REPORT_REL} sbom_and_supply_chain SPDX verification codes disagree with disk")

    if errs:
        return {"verify": "FAIL", "executions_started": 0, "errors": errs}

    # Phase 2: live execution strictly from authenticated single-read in-memory blobs
    executions_started = 1
    try:
        local_sec, mut_ctrl = run_live_local_diversity(in_mem)
        if local_sec["distinct_native_binaries"] != 3:
            errs.append(f"expected 3 distinct local native binaries, got {local_sec['distinct_native_binaries']}")
        if local_sec["opt_decision_divergences"] != 0 or local_sec["opt_seal_divergences"] != 0 or local_sec["opt_wilson_divergences"] != 0:
            errs.append("live local multi-opt diversity produced divergences")
        if not local_sec["all_opt_case_digests_identical"] or not local_sec["all_opt_wilson_digests_identical"]:
            errs.append("live local -O0/-O2/-O3 builds did not produce identical case and Wilson digests")
        if not local_sec["all_opt_vcr02_rejected_6"]:
            errs.append("not all local -O0/-O2/-O3 builds rejected 6/6 malformed VC-R02 trees")
        if not local_sec["cleanroom_c11_outputs_identical"]:
            errs.append("live cleanroom C11 -O0/-O2 outputs diverged")
        if local_sec["python_vs_native_divergences"] != 0:
            errs.append("live Python vs native divergences detected")

        witness = rep_doc["recorded_linux_x86_64_witness"]
        live_cross = compute_cross_isa_parity(local_sec, witness)
        stored_cross = rep_doc["cross_isa_parity"]
        live_isa = _norm_isa(live_cross["local_host_machine"])
        witness_isa = _norm_isa(live_cross["witness_host_machine"])
        stored_local_isa = _norm_isa(stored_cross.get("local_host_machine"))
        if live_cross["distinct_isa_pair_verified"]:
            if not live_cross["case_digest_bit_exact_match"]:
                errs.append("live ARM64 vs recorded Linux x86-64 case digest mismatch")
            if not live_cross["wilson_digest_bit_exact_match"]:
                errs.append("live ARM64 vs recorded Linux x86-64 Wilson digest mismatch")
            cross_case_ok = live_cross["case_digest_bit_exact_match"]
            cross_wilson_ok = live_cross["wilson_digest_bit_exact_match"]
        elif live_isa and live_isa == witness_isa and stored_local_isa and stored_local_isa != live_isa:
            # The verifying host has the witness ISA (for example hosted Linux x86-64), so a live pair
            # against the witness would compare one ISA with itself. The distinct pair is then the live
            # host against the recorded local build of the other ISA: the two checks just below
            # require the live digests to equal the stored `local_arm64_*` digests, and the checks
            # here require them to equal the recorded witness digests of the same ISA as well.
            cross_case_ok = live_cross["local_arm64_case_digest_sha256"] == live_cross["linux_x86_64_case_digest_sha256"]
            cross_wilson_ok = live_cross["local_arm64_wilson_digest_sha256"] == live_cross["linux_x86_64_wilson_digest_sha256"]
            if not cross_case_ok:
                errs.append(f"live {live_isa} case digest differs from the recorded {witness_isa} witness digest")
            if not cross_wilson_ok:
                errs.append(f"live {live_isa} Wilson digest differs from the recorded {witness_isa} witness digest")
        else:
            cross_case_ok = cross_wilson_ok = False
            errs.append(f"live cross-ISA verification requires distinct architectures (local={live_cross['local_host_machine']!r}, witness={live_cross['witness_host_machine']!r}, recorded local={stored_cross.get('local_host_machine')!r})")
        if live_cross["local_arm64_case_digest_sha256"] != stored_cross.get("local_arm64_case_digest_sha256"):
            errs.append("live local_arm64_case_digest_sha256 differs from stored report")
        if live_cross["local_arm64_wilson_digest_sha256"] != stored_cross.get("local_arm64_wilson_digest_sha256"):
            errs.append("live local_arm64_wilson_digest_sha256 differs from stored report")

        live_ncs = run_live_negative_controls(mut_ctrl, cdx_doc, spdx_doc, items, sdk_meta, rep_doc["slsa_provenance_boundary"])
        if [nc["id"] for nc in live_ncs] != list(EXPECTED_NC_IDS):
            errs.append("negative control ID mismatch")
        if not all(nc["caught"] for nc in live_ncs):
            errs.append(f"one or more live negative controls failed: {live_ncs}")
    except Exception as exc:
        errs.append(f"Phase 2 execution error: {exc}")

    if errs:
        return {"verify": "FAIL", "executions_started": executions_started, "errors": errs}

    return {
        "verify": "ok",
        "executions_started": executions_started,
        "manifest_authenticated": (not allow_unsigned),
        "local_opt_builds": len(local_sec["native_opt_builds"]),
        "distinct_local_binaries": local_sec["distinct_native_binaries"],
        "all_opt_case_and_wilson_identical": True,
        "all_opt_vcr02_rejected_6": True,
        "recorded_linux_compiler_builds": len(rep_doc["recorded_linux_x86_64_witness"]["native_compiler_builds"]),
        "cross_isa_case_bit_exact": cross_case_ok,
        "cross_isa_wilson_bit_exact": cross_wilson_ok,
        "cross_isa_live_pair": (
            f"live {live_isa} vs recorded {witness_isa} witness"
            if live_cross["distinct_isa_pair_verified"]
            else f"live {live_isa} vs recorded {stored_local_isa} local build"
        ),
        "sbom_components": len(items),
        "sdk_archive_members_verified": sdk_meta["member_count"],
        "npm_runtime_dependencies": deps_info["npm_runtime_dependencies"],
        "python_runtime_dependencies": deps_info["python_runtime_dependencies"],
        "slsa_achieved_level": rep_doc["slsa_provenance_boundary"]["achieved_level"],
        "negative_controls_caught": sum(1 for nc in live_ncs if nc["caught"]),
        "report_sha256": sha256_bytes(rep_raw),
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", default=str(DEFAULT_ROOT))
    ap.add_argument("--azure-receipt", default=None, help="Path to verified Azure P10-P14 receipt JSON (build mode)")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--pin", default=None)
    ap.add_argument("--allow-unsigned-worktree", action="store_true")
    args = ap.parse_args(argv)
    root = Path(args.repo_root).resolve()

    if args.verify:
        try:
            pin_p = Path(args.pin).resolve() if args.pin else None
            out = verify_all(root, pin_p, args.allow_unsigned_worktree)
        except Exception as exc:
            out = {"verify": "FAIL", "executions_started": 0, "errors": [f"unexpected verification error: {exc}"]}
        print(json.dumps(out, sort_keys=True))
        return 0 if out.get("verify") == "ok" else 1

    if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        print(json.dumps({"error": "FAIL-CLOSED: build mode mutates signed Phase 10 artifacts; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"}))
        return 2
    if not args.azure_receipt:
        print(json.dumps({"error": "--azure-receipt is required in build mode"}))
        return 2
    cdx_doc, spdx_doc, rep_doc = build_all(root, Path(args.azure_receipt).resolve())
    for rel, doc in ((CDX_REL, cdx_doc), (SPDX_REL, spdx_doc), (REPORT_REL, rep_doc)):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(render_json(doc))
    print(json.dumps({
        "written": [CDX_REL, SPDX_REL, REPORT_REL],
        "summary": rep_doc["summary"],
        "cross_isa_parity": rep_doc["cross_isa_parity"],
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
