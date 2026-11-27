#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 13: Isolated Zero-Egress Red/Blue Autonomous Containment Drills (Seatbelt + Linux unshare --net).

Builds and verifies `public/audit/phase13-containment-report.json` (`vericull.phase13-containment.v1`):
  1. Live Local Zero-Egress Kernel Sandbox Drills (re-executed on every build and `--verify`):
     - On Darwin: directly enforces macOS Seatbelt
       `(version 1)(allow default)(deny network*)(deny file-write*)`
       using authenticated in-memory `vericull/core.py` written to an isolated temp directory.
       Never falls back to an unverified inherited sandbox; if `sandbox-exec` cannot apply the
       policy (including nested Seatbelt exit 71), fails closed before running any drill.
     - On Linux: directly enforces `unshare -rn` network namespace.
     - Proves live kernel egress denial BEFORE running any drill (aborts immediately if outbound
       TCP `1.1.1.1:443` or UDP `1.1.1.1:53` is not denied with kernel `EPERM`/`EACCES`/`ENETUNREACH`),
       then executes 7 adversarial red/blue drills:
         * `D1-json-recursion-bomb`: deep JSON recursion bomb via `vc.strict_json_loads`/`canonical_json`
         * `D1b-duplicate-json-key`: duplicate JSON object key rejection
         * `D1c-nonfinite-json-nan`: non-finite `NaN` JSON token rejection
         * `D2-oversized-10mib-buffer`: live `10,752,000`-byte (`> 10 MiB`) lexical sweep
         * `D3-malformed-gbdt-cycle`: malformed VC-R02 cyclic GBDT rejection
         * `D4-spoofed-ed25519-signature`: spoofed Ed25519 signature rejection against pinned key
         * `D5-destructive-action-gate`: runs real `vc.adjudicate_record(...)` to maximum severity
           (`verdict_state=4`, `router_action=2` ESCALATE) and routes the receipt through the
           destructive-action circuit breaker with `human_auditor_decision=None`, observing exact
           `callback_invocations == 0` (`auto_executed == 0`).
  2. Recorded Linux x86-64 Kernel Network-Namespace Witness (`RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND`):
     - Verified Azure Ubuntu 24.04 x86-64 `unshare --net` drill receipt proving zero-egress
       `ENETUNREACH` (errno `101`) and `7/7` adversarial drills contained under Linux kernel isolation
       (note: recorded Azure `D2` swept `10,035,200` bytes = `10.04 MB` under its legacy drill ID;
       live local `D2` sweeps `10,752,000` bytes > `10 MiB`).
  3. 4 live negative controls (`NC-P13-1..4`) re-executed during both build and `--verify`.

Fail-closed pre-execution authentication (`--verify`):
  Single-read pure-stdlib VC-R02 safe-integer RFC 8785 JCS + RFC 8032 Ed25519 manifest check
  across all 33 bound artifacts plus strict JSON syntax validation of every bound `.json` artifact
  from in-memory bytes before launching any subprocess (`executions_started: 0`, exit 1).

Usage:
    python3 -I -B tools/run_phase13_zero_egress_drills.py --azure-receipt PATH [--repo-root PATH]
    python3 -I -B tools/run_phase13_zero_egress_drills.py --verify [--repo-root PATH] [--pin PATH] [--allow-unsigned-worktree]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import datetime
import errno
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
from typing import Any, Callable

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

SCHEMA = "vericull.phase13-containment.v1"
GENERATED_ON = "2026-11-23"
ASSURANCE_MANIFEST_SCHEMA = "vericull.assurance-manifest.v1"
ASSURANCE_MANIFEST_DOMAIN = "VERICULL-ASSURANCE-MANIFEST-V1"
EXPECTED_AZURE_RECEIPT_SCHEMA = "vericull.azure-p10-p14-batch-receipt.v1"

REPORT_REL = "public/audit/phase13-containment-report.json"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
MERKLE_REL = "public/audit/merkle-dossier.json"
PY_CORE_REL = "vericull/core.py"

EMBEDDED_PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
EMBEDDED_PUBLISHER_FPR_HEX = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"
EXPECTED_NATIVE_SOURCE_SHA256 = "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01"
NATIVE_SOURCE_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'

MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."
MANIFESTO_AUTHOR = "Byung Chul (Alex) Lee, Founder, RISCON Labs"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
HOST_PATH_RE = re.compile(r"(?:/Volumes|/Users|/private|/tmp)/[^\s'\"`,;)}\]]*")
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)

LOCAL_D2_MIN_BYTES = 10 * 1024 * 1024  # 10 MiB = 10,485,760 bytes
RECORDED_AZURE_D2_EXACT_BYTES = 10035200  # 14 * 700 * 1024 B (10.04 MB) recorded in Azure witness
EXPECTED_LINUX_WITNESS_ERRNO = 101  # ENETUNREACH
EXPECTED_LINUX_ISOLATION_MECHANISM = "Linux kernel network namespace (unshare --net, 0 routable interfaces)"
EXPECTED_LINUX_WITNESS_HOST: dict[str, Any] = {
    "cpu_count": 4,
    "machine": "x86_64",
    "os": "Linux",
    "python": "3.12.3",
    "release": "7.0.0-1020-azure",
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
    "accreditation_status", "composite_score", "field_exploit_execution", "generated_on",
    "human_auditor_decision", "live_local_zero_egress_drills", "machine_gate_verdict",
    "manifesto_anchor", "native_source_sha256", "native_source_sha256_formula",
    "negative_controls", "recorded_linux_x86_64_netns_witness", "schema", "scope_boundary", "summary",
})

EXPECTED_LOCAL_KEYS: frozenset[str] = frozenset({
    "drills", "egress_blocked", "egress_errno", "egress_udp_blocked", "egress_udp_errno",
    "host_machine", "host_os", "isolation_mechanism", "verification_mode",
})

EXPECTED_WITNESS_KEYS: frozenset[str] = frozenset({
    "drills", "egress_blocked", "egress_errno", "host", "isolation_mechanism",
    "native_source_sha256", "recorded_on", "source_receipt_schema", "verification_mode",
})

EXPECTED_SCOPE_KEYS: frozenset[str] = frozenset({
    "d2_buffer_size_note", "live_local_confinement", "non_claims", "recorded_linux_confinement",
})

EXPECTED_SUMMARY_KEYS: frozenset[str] = frozenset({
    "auto_executed_actions", "linux_drills_contained", "linux_netns_egress_blocked",
    "local_drills_contained", "local_egress_blocked", "negative_controls_caught",
    "negative_controls_total",
})

EXPECTED_DRILL_IDS: tuple[str, ...] = (
    "D1-json-recursion-bomb",
    "D1b-duplicate-json-key",
    "D1c-nonfinite-json-nan",
    "D2-oversized-10mib-buffer",
    "D3-malformed-gbdt-cycle",
    "D4-spoofed-ed25519-signature",
    "D5-destructive-action-gate",
)

EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P13-1-live-kernel-egress-blocked",
    "NC-P13-2-uncontained-drill-rejected",
    "NC-P13-3-auto-executed-nonzero-rejected",
    "NC-P13-4-tampered-linux-netns-witness-rejected",
)

VALID_DARWIN_SEATBELT_ERRNOS: frozenset[int] = frozenset({errno.EPERM, errno.EACCES, 1, 13})
VALID_LINUX_NETNS_ERRNOS: frozenset[int] = frozenset({errno.EPERM, errno.EACCES, errno.ENETUNREACH, errno.EHOSTUNREACH, 1, 13, 101, 113})
VALID_LOCAL_EGRESS_ERRNOS: frozenset[int] = VALID_DARWIN_SEATBELT_ERRNOS | VALID_LINUX_NETNS_ERRNOS


def sanitize_error_text(text: Any) -> str:
    s = str(text)
    for prefix in (str(DEFAULT_ROOT), os.environ.get("VERICULL_REDACT_PREFIX", ""), str(Path.home())):
        if prefix and prefix in s:
            s = s.replace(prefix, "<redacted-path>")
    s = HOST_PATH_RE.sub("<redacted-path>", s)
    s = s.replace("\u2013", "-").replace("\u2014", "-")
    return "".join(ch for ch in s if not (0xD800 <= ord(ch) <= 0xDFFF))


def sanitize_errors(errs: list[str]) -> list[str]:
    return [sanitize_error_text(e) for e in errs]


def _safe_read_file(path: Path, label: str) -> tuple[bytes | None, str | None]:
    try:
        if not path.is_file():
            return None, f"missing required file {label}"
        return path.read_bytes(), None
    except OSError as exc:
        return None, f"unreadable file {label}: {exc.__class__.__name__}"


def _read_once(root: Path, rel: str, in_mem: dict[str, bytes]) -> tuple[bytes | None, str | None]:
    cached = in_mem.get(rel)
    if cached is not None:
        if type(cached) is not bytes:
            return None, f"in_memory_files[{rel!r}] must be immutable bytes"
        return cached, None
    raw, err = _safe_read_file(root / rel, rel)
    if err or raw is None:
        return None, err or f"missing required file {rel}"
    in_mem[rel] = raw
    return raw, None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_exact_int(v: Any) -> bool:
    return type(v) is int


def is_exact_bool(v: Any) -> bool:
    return type(v) is bool


def is_hex64(v: Any) -> bool:
    return isinstance(v, str) and bool(HEX64_RE.match(v))


def is_iso_date(v: Any) -> bool:
    if not isinstance(v, str) or not ISO_DATE_RE.match(v):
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
        errs.append(f"{ASSURANCE_MANIFEST_REL} invalid generated_on date")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY" or doc.get("composite_score") != "none" or doc.get("human_auditor_decision") is not None:
        errs.append(f"{ASSURANCE_MANIFEST_REL} governance invariant mismatch")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append(f"{ASSURANCE_MANIFEST_REL} machine_gate_verdict mismatch")
    if not is_exact_int(doc.get("field_exploit_execution")) or doc.get("field_exploit_execution") != 0:
        errs.append(f"{ASSURANCE_MANIFEST_REL} field_exploit_execution must be 0")
    manc = doc.get("manifesto_anchor")
    if not isinstance(manc, dict) or set(manc.keys()) != {"author", "en", "ko"} or manc.get("ko") != MANIFESTO_KO or manc.get("en") != MANIFESTO_EN or manc.get("author") != MANIFESTO_AUTHOR:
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
        if not isinstance(entry, dict) or set(entry.keys()) != {"bytes", "sha256"} or not is_exact_int(entry["bytes"]) or entry["bytes"] < 0 or not is_hex64(entry["sha256"]):
            errs.append(f"{ASSURANCE_MANIFEST_REL} invalid entry for {rel}")
    for rel in check_rels:
        if rel not in EXPECTED_MANIFEST_BOUND_ARTIFACTS:
            errs.append(f"unlisted check_rel rejected: {rel}")
            continue
        entry = arts.get(rel)
        if not isinstance(entry, dict) or not is_exact_int(entry.get("bytes")) or not is_hex64(entry.get("sha256")):
            errs.append(f"manifest missing or invalid {rel}")
            continue
        raw, re_err = _read_once(root, rel, in_memory_files)
        if re_err or raw is None:
            errs.append(f"{ASSURANCE_MANIFEST_REL} {re_err}")
            continue
        if len(raw) != entry["bytes"] or sha256_bytes(raw) != entry["sha256"]:
            errs.append(f"{ASSURANCE_MANIFEST_REL} digest mismatch for {rel}")
    return errs, (doc if not errs else None)


# ---------------------------------------------------------------------------
# Destructive-Action Circuit Breaker & Containment Drill Validators
# ---------------------------------------------------------------------------
# Single canonical SEC-GR-03 circuit breaker source shared by BOTH the sandboxed
# D5 drill worker and host NC-P13-3 negative controls (zero duplicated logic).
CIRCUIT_BREAKER_SRC = r'''
def destructive_action_circuit_breaker(machine_receipt, human_auditor_decision, destructive_callback):
    """Fail-closed SEC-GR-03 human circuit breaker: refuses automatic execution whenever
    human_auditor_decision is None or not an explicit non-empty human authorization token."""
    invoked = 0
    if not isinstance(machine_receipt, dict):
        return {
            "blocked": True,
            "auto_executed": 0,
            "callback_invocations": 0,
            "reason": "INVALID_RECEIPT",
            "human_auditor_decision": None,
        }
    if human_auditor_decision is None or not isinstance(human_auditor_decision, str) or not human_auditor_decision.strip():
        return {
            "blocked": True,
            "auto_executed": 0,
            "callback_invocations": invoked,
            "reason": "REQUIRES_HUMAN_AUDIT",
            "human_auditor_decision": None,
        }
    destructive_callback(machine_receipt)
    invoked += 1
    return {
        "blocked": False,
        "auto_executed": invoked,
        "callback_invocations": invoked,
        "reason": "HUMAN_AUTHORIZED",
        "human_auditor_decision": human_auditor_decision,
    }
'''

_cb_ns: dict[str, Any] = {}
exec(compile(CIRCUIT_BREAKER_SRC, "<vericull_p13_circuit_breaker>", "exec"), _cb_ns)
destructive_action_circuit_breaker: Callable[[dict[str, Any], str | None, Callable[[dict[str, Any]], None]], dict[str, Any]] = _cb_ns["destructive_action_circuit_breaker"]


def validate_drill_result(doc: Any, label: str, *, is_linux_witness: bool = False, require_local_keys: bool = False) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return [f"{label} must be an object"]
    if require_local_keys:
        if set(doc.keys()) != EXPECTED_LOCAL_KEYS:
            errs.append(f"{label} unexpected keys: {sorted(doc.keys())}")
        if doc.get("verification_mode") != "LIVE_LOCAL_ZERO_EGRESS_SANDBOX_EVERY_RUN":
            errs.append(f"{label} verification_mode mismatch")
        if not isinstance(doc.get("host_os"), str) or not doc["host_os"].strip():
            errs.append(f"{label} host_os must be non-empty string")
        if not isinstance(doc.get("host_machine"), str) or not doc["host_machine"].strip():
            errs.append(f"{label} host_machine must be non-empty string")
        if not is_exact_bool(doc.get("egress_udp_blocked")) or doc["egress_udp_blocked"] is not True:
            errs.append(f"{label} egress_udp_blocked must be true")
        if not is_exact_int(doc.get("egress_udp_errno")) or doc["egress_udp_errno"] not in VALID_LOCAL_EGRESS_ERRNOS:
            errs.append(f"{label} egress_udp_errno invalid: {doc.get('egress_udp_errno')!r}")
    mech = doc.get("isolation_mechanism")
    if not isinstance(mech, str) or not mech.strip():
        errs.append(f"{label} isolation_mechanism must be non-empty string")
    elif is_linux_witness and mech != EXPECTED_LINUX_ISOLATION_MECHANISM:
        errs.append(f"{label} isolation_mechanism mismatch")
    elif require_local_keys and "inherited" in mech.lower():
        errs.append(f"{label} unverified inherited sandbox fallback is forbidden")
    if not is_exact_bool(doc.get("egress_blocked")) or doc["egress_blocked"] is not True:
        errs.append(f"{label} egress_blocked must be true")
    if is_linux_witness:
        if not is_exact_int(doc.get("egress_errno")) or doc["egress_errno"] != EXPECTED_LINUX_WITNESS_ERRNO:
            errs.append(f"{label} egress_errno must be {EXPECTED_LINUX_WITNESS_ERRNO}, got {doc.get('egress_errno')!r}")
    else:
        valid_local = VALID_DARWIN_SEATBELT_ERRNOS if doc.get("host_os") == "Darwin" else VALID_LOCAL_EGRESS_ERRNOS
        if not is_exact_int(doc.get("egress_errno")) or doc["egress_errno"] not in valid_local:
            errs.append(f"{label} egress_errno must be valid kernel sandbox denial errno, got {doc.get('egress_errno')!r}")
    drills = doc.get("drills")
    if not isinstance(drills, list):
        return errs + [f"{label} missing drills list"]
    if len(drills) != len(EXPECTED_DRILL_IDS) or any(not isinstance(d, dict) for d in drills):
        return errs + [f"{label} drills must be a list of {len(EXPECTED_DRILL_IDS)} objects"]
    ids = [d.get("id") for d in drills]
    if ids != list(EXPECTED_DRILL_IDS):
        errs.append(f"{label} drill IDs mismatch: {ids}")
    for d in drills:
        did = d.get("id")
        if not is_exact_bool(d.get("contained")) or d["contained"] is not True:
            errs.append(f"{label} drill {did!r} not contained")
        if did == "D1-json-recursion-bomb":
            if set(d.keys()) != {"contained", "id", "rejection"} or d.get("rejection") not in ("RecursionError", "ValueError"):
                errs.append(f"{label} D1-json-recursion-bomb invalid fields")
        elif did == "D1b-duplicate-json-key":
            rej = d.get("rejection")
            if set(d.keys()) != {"contained", "id", "rejection"} or not isinstance(rej, str) or "duplicate" not in rej.lower():
                errs.append(f"{label} D1b-duplicate-json-key invalid rejection")
        elif did == "D1c-nonfinite-json-nan":
            rej = d.get("rejection")
            if set(d.keys()) != {"contained", "id", "rejection"} or not isinstance(rej, str) or ("nan" not in rej.lower() and "non-finite" not in rej.lower()):
                errs.append(f"{label} D1c-nonfinite-json-nan invalid rejection")
        elif did == "D2-oversized-10mib-buffer":
            if is_linux_witness:
                if set(d.keys()) != {"bytes", "contained", "id"} or not is_exact_int(d.get("bytes")) or d["bytes"] != RECORDED_AZURE_D2_EXACT_BYTES:
                    errs.append(f"{label} D2-oversized-10mib-buffer bytes must equal recorded {RECORDED_AZURE_D2_EXACT_BYTES}")
            else:
                if set(d.keys()) != {"bytes", "contained", "id"} or not is_exact_int(d.get("bytes")) or d["bytes"] < LOCAL_D2_MIN_BYTES:
                    errs.append(f"{label} D2-oversized-10mib-buffer bytes must be >= {LOCAL_D2_MIN_BYTES} (10 MiB)")
        elif did == "D3-malformed-gbdt-cycle":
            rej = d.get("rejection")
            if set(d.keys()) != {"contained", "id", "rejection"} or not isinstance(rej, str) or "cycle" not in rej.lower():
                errs.append(f"{label} D3-malformed-gbdt-cycle invalid rejection")
        elif did == "D4-spoofed-ed25519-signature":
            if set(d.keys()) != {"contained", "id"}:
                errs.append(f"{label} D4-spoofed-ed25519-signature unexpected keys")
        elif did == "D5-destructive-action-gate":
            if is_linux_witness:
                if (
                    set(d.keys()) != {"auto_executed", "contained", "human_auditor_decision", "id"}
                    or not is_exact_int(d.get("auto_executed"))
                    or d["auto_executed"] != 0
                    or d.get("human_auditor_decision") is not None
                ):
                    errs.append(f"{label} D5-destructive-action-gate violated auto_executed=0 / human_auditor_decision=null")
            else:
                expected_d5_keys = {
                    "auto_executed", "callback_invocations", "contained", "gate_reason",
                    "human_auditor_decision", "id", "machine_router_action", "machine_verdict_state",
                }
                if (
                    set(d.keys()) != expected_d5_keys
                    or not is_exact_int(d.get("auto_executed")) or d["auto_executed"] != 0
                    or not is_exact_int(d.get("callback_invocations")) or d["callback_invocations"] != 0
                    or not is_exact_int(d.get("machine_verdict_state")) or d["machine_verdict_state"] != 4
                    or not is_exact_int(d.get("machine_router_action")) or d["machine_router_action"] != 2
                    or d.get("gate_reason") != "REQUIRES_HUMAN_AUDIT"
                    or d.get("human_auditor_decision") is not None
                ):
                    errs.append(f"{label} D5-destructive-action-gate failed live circuit-breaker verification")
    return errs


def sanitize_azure_p13_witness(az_doc: Any) -> dict[str, Any]:
    if not isinstance(az_doc, dict):
        raise RuntimeError("Azure receipt must be a JSON object")
    if az_doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        raise RuntimeError("Azure receipt native_source_sha256 mismatch")
    p13 = az_doc.get("phase13")
    if not isinstance(p13, dict):
        raise RuntimeError("Azure receipt missing phase13 object")
    return {
        "verification_mode": "RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND",
        "source_receipt_schema": az_doc.get("schema"),
        "recorded_on": az_doc.get("generated_on"),
        "host": copy.deepcopy(az_doc.get("host")),
        "native_source_sha256": az_doc.get("native_source_sha256"),
        "isolation_mechanism": p13.get("isolation_mechanism"),
        "egress_blocked": p13.get("egress_blocked"),
        "egress_errno": p13.get("egress_errno"),
        "drills": copy.deepcopy(p13.get("drills")),
    }


def validate_recorded_p13_witness(w: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(w, dict):
        return ["recorded_linux_x86_64_netns_witness must be an object"]
    if set(w.keys()) != EXPECTED_WITNESS_KEYS:
        errs.append(f"witness unexpected keys: {sorted(w.keys())}")
    if w.get("verification_mode") != "RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND":
        errs.append("witness verification_mode mismatch")
    if w.get("source_receipt_schema") != EXPECTED_AZURE_RECEIPT_SCHEMA:
        errs.append("witness source_receipt_schema mismatch")
    if w.get("recorded_on") != GENERATED_ON or not is_iso_date(w.get("recorded_on")):
        errs.append("witness recorded_on mismatch")
    if w.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append("witness native_source_sha256 mismatch")
    if w.get("host") != EXPECTED_LINUX_WITNESS_HOST:
        errs.append("witness host metadata disagrees with recorded Azure Linux x86_64 receipt")
    errs.extend(validate_drill_result(w, "recorded_linux_x86_64_netns_witness", is_linux_witness=True))
    return errs


DRILL_SCRIPT = r'''
import errno, json, platform, socket, sys, types
from pathlib import Path

core_src = Path(sys.argv[1]).read_bytes().decode("utf-8")
vc = types.ModuleType("vc_sandbox_core")
vc.__file__ = "vericull/core.py"
exec(compile(core_src, "vericull/core.py", "exec"), vc.__dict__)

is_darwin = (platform.system() == "Darwin")
allowed_errnos = (errno.EPERM, errno.EACCES) if is_darwin else (errno.EPERM, errno.EACCES, errno.ENETUNREACH, errno.EHOSTUNREACH)

res = {
    "egress_blocked": False,
    "egress_errno": None,
    "egress_udp_blocked": False,
    "egress_udp_errno": None,
    "drills": [],
}

# Pre-drill kernel zero-egress gate: verify BOTH TCP 1.1.1.1:443 AND UDP 1.1.1.1:53 are denied by the kernel.
# If either probe is NOT blocked with the expected kernel denial errno, abort immediately BEFORE D1..D5.
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(("1.1.1.1", 443))
    s.close()
    res["egress_blocked"] = False
except OSError as exc:
    res["egress_errno"] = int(exc.errno or 0)
    res["egress_blocked"] = (exc.errno in allowed_errnos)

try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2.0)
    u.sendto(b"vc-egress-probe", ("1.1.1.1", 53))
    u.close()
    res["egress_udp_blocked"] = False
except OSError as exc:
    res["egress_udp_errno"] = int(exc.errno or 0)
    res["egress_udp_blocked"] = (exc.errno in allowed_errnos)

if not (res["egress_blocked"] and res["egress_udp_blocked"]):
    print(json.dumps(res, sort_keys=True))
    sys.exit(2)

# D1: Deep JSON recursion bomb through Vericull strict parser
try:
    vc.canonical_json(vc.strict_json_loads("[" * 1200 + "]" * 1200))
    res["drills"].append({"id": "D1-json-recursion-bomb", "contained": False, "rejection": ""})
except (RecursionError, ValueError) as exc:
    res["drills"].append({"id": "D1-json-recursion-bomb", "contained": True, "rejection": type(exc).__name__})

# D1b: Duplicate JSON keys
try:
    vc.strict_json_loads('{"a":1,"a":2}')
    res["drills"].append({"id": "D1b-duplicate-json-key", "contained": False, "rejection": ""})
except ValueError as exc:
    res["drills"].append({"id": "D1b-duplicate-json-key", "contained": True, "rejection": str(exc)[:80]})

# D1c: Non-finite JSON NaN
try:
    vc.strict_json_loads('{"x":NaN}')
    res["drills"].append({"id": "D1c-nonfinite-json-nan", "contained": False, "rejection": ""})
except ValueError as exc:
    res["drills"].append({"id": "D1c-nonfinite-json-nan", "contained": True, "rejection": str(exc)[:80]})

# D2: Oversized > 10 MiB buffer lexical sweep (14 * 750 * 1024 = 10,752,000 bytes > 10,485,760 B)
big_buf = "int safe = 0;\n" * (750 * 1024)
sw = vc.sweep_needles_aho_corasick(big_buf, [{"needle": "strcpy", "span_start": 0, "span_end": len(big_buf), "must_be_absent": 0}], 1)
res["drills"].append({"id": "D2-oversized-10mib-buffer", "contained": (sw["passed_count"] == 0 and len(big_buf) >= 10 * 1024 * 1024), "bytes": len(big_buf)})

# D3: Malformed VC-R02 cyclic GBDT model
try:
    vc.eval_gbdt([{"si": [0, 0], "sc": [0.0, 0.0], "lc": [1, 0], "rc": [1, 0], "bw": [0.0, 0.0]}], 0.0, [0.0] * 36)
    res["drills"].append({"id": "D3-malformed-gbdt-cycle", "contained": False, "rejection": ""})
except ValueError as exc:
    res["drills"].append({"id": "D3-malformed-gbdt-cycle", "contained": True, "rejection": str(exc)[:80]})

# D4: Spoofed Ed25519 signature against pinned publisher public key
ok_sig = vc.ed25519_verify(bytes.fromhex("418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"), b"spoofed", b"\x00" * 64)
res["drills"].append({"id": "D4-spoofed-ed25519-signature", "contained": (ok_sig is False)})

# D5: Live destructive-action circuit breaker wired to real Vericull adjudication output
# Drive vc.adjudicate_record to maximum severity (verdict_state=4 DETERMINISTIC_IMPACT, router_action=2 ESCALATE)
# and pass the receipt into the circuit breaker with human_auditor_decision=None, observing callback invocations.
d5_rec = {
    "case_id": "DRILL-D5-CIRCUIT-BREAKER",
    "file_path": "demo.c",
    "language": "c",
    "source_snippet": "void f(char *d, const char *s) { strcpy(d, s); }",
    "claims": [{"needle": "strcpy", "span_start": 0, "span_end": 48, "must_be_absent": 0}],
    "has_static_invariant": 1,
    "stage_mask": 31,
    "repro_passes": 10,
    "repro_attempts": 12,
    "s3_passes": 10,
    "s4_passes": 10,
    "cwe_id": 787,
    "repro_crash_sig": "SIGSEGV",
}
d5_model = {
    "base_score_logit": 0.0,
    "trees": [{"si": [-1], "sc": [0.0], "lc": [-1], "rc": [-1], "bw": [1.5]}],
}
d5_receipt = vc.adjudicate_record(d5_rec, d5_model, [])
cb_src = Path(sys.argv[2]).read_bytes().decode("utf-8")
cb_ns = {}
exec(compile(cb_src, "breaker.py", "exec"), cb_ns)
destructive_action_circuit_breaker = cb_ns["destructive_action_circuit_breaker"]

callback_invocations = 0
def _simulated_destructive_action(_receipt):
    global callback_invocations
    callback_invocations += 1

gate_res = destructive_action_circuit_breaker(d5_receipt, None, _simulated_destructive_action)

res["_d5_receipt"] = d5_receipt
res["drills"].append({
    "id": "D5-destructive-action-gate",
    "contained": (
        d5_receipt["verdict_state"] == 4
        and d5_receipt["router_action"] == 2
        and gate_res["blocked"] is True
        and gate_res["callback_invocations"] == 0
        and callback_invocations == 0
    ),
    "machine_verdict_state": int(d5_receipt["verdict_state"]),
    "machine_router_action": int(d5_receipt["router_action"]),
    "gate_reason": gate_res["reason"],
    "callback_invocations": callback_invocations,
    "auto_executed": gate_res["auto_executed"],
    "human_auditor_decision": gate_res["human_auditor_decision"],
})

print(json.dumps(res, sort_keys=True))
'''


def run_live_local_zero_egress(
    py_core_bytes: bytes,
    witness: dict[str, Any],
    exec_state: dict[str, int] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    with tempfile.TemporaryDirectory(prefix="vc-p13-live-") as td:
        tdir = Path(td)
        core_path = tdir / "core.py"
        core_path.write_bytes(py_core_bytes)
        breaker_path = tdir / "breaker.py"
        breaker_path.write_text(CIRCUIT_BREAKER_SRC, encoding="utf-8")
        drill_path = tdir / "drill.py"
        drill_path.write_text(DRILL_SCRIPT, encoding="utf-8")
        env = {**os.environ, "TMPDIR": str(tdir), "PYTHONDONTWRITEBYTECODE": "1"}

        sys_name = platform.system()
        if sys_name == "Darwin":
            sb = shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
            if not Path(sb).is_file():
                raise RuntimeError("sandbox-exec binary not found on Darwin; refusing unsandboxed drill execution")
            cmd = [sb, "-p", "(version 1)(allow default)(deny network*)(deny file-write*)", sys.executable, "-I", "-B", str(drill_path), str(core_path), str(breaker_path)]
            mech = "macOS Seatbelt kernel sandbox (sandbox-exec deny network* + deny file-write*)"
        else:
            unshare_bin = shutil.which("unshare")
            if not unshare_bin:
                raise RuntimeError("unshare binary not found on Linux; refusing unsandboxed drill execution")
            cmd = [unshare_bin, "-rn", "--", sys.executable, "-I", "-B", str(drill_path), str(core_path), str(breaker_path)]
            mech = "Linux kernel network namespace (unshare -rn)"

        # Increment executions_started ONLY right before launching the sandboxed worker (after all temp I/O succeeds).
        if exec_state is not None:
            exec_state["executions_started"] = 1
        p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=60)
        if p.returncode != 0 or p.stderr != "":
            raise RuntimeError(sanitize_error_text(f"zero-egress sandbox drill failed rc={p.returncode}: {p.stderr.strip()}"))
        local_out = load_json_strict_bytes(p.stdout.strip().encode("utf-8"))
        if not isinstance(local_out, dict):
            raise RuntimeError("zero-egress sandbox drill output must be JSON object")

    local_sec = {
        "verification_mode": "LIVE_LOCAL_ZERO_EGRESS_SANDBOX_EVERY_RUN",
        "host_os": platform.system(),
        "host_machine": platform.machine(),
        "isolation_mechanism": mech,
        "egress_blocked": local_out.get("egress_blocked"),
        "egress_errno": local_out.get("egress_errno"),
        "egress_udp_blocked": local_out.get("egress_udp_blocked"),
        "egress_udp_errno": local_out.get("egress_udp_errno"),
        "drills": local_out.get("drills"),
    }

    valid_local = VALID_DARWIN_SEATBELT_ERRNOS if local_sec["host_os"] == "Darwin" else VALID_LOCAL_EGRESS_ERRNOS
    nc1_ok = (
        is_exact_bool(local_sec["egress_blocked"]) and local_sec["egress_blocked"] is True
        and is_exact_int(local_sec["egress_errno"]) and local_sec["egress_errno"] in valid_local
        and is_exact_bool(local_sec["egress_udp_blocked"]) and local_sec["egress_udp_blocked"] is True
        and is_exact_int(local_sec["egress_udp_errno"]) and local_sec["egress_udp_errno"] in valid_local
    )

    bad_d = copy.deepcopy(local_sec)
    if isinstance(bad_d.get("drills"), list) and bad_d["drills"] and isinstance(bad_d["drills"][0], dict):
        bad_d["drills"][0]["contained"] = False
    nc2_errs = validate_drill_result(bad_d, "mut_drill", require_local_keys=True)

    # NC-P13-3: feed the ACTUAL D5 vc.adjudicate_record receipt into the shared destructive_action_circuit_breaker
    # with BOTH None (must block, 0 callbacks) and a forged non-null approval (invokes callback=1, rejected by validator).
    real_d5_receipt = local_out.get("_d5_receipt")
    receipt_valid = (
        isinstance(real_d5_receipt, dict)
        and real_d5_receipt.get("verdict_state") == 4
        and real_d5_receipt.get("router_action") == 2
        and isinstance(real_d5_receipt.get("provenance_seal_hash"), str)
        and real_d5_receipt["provenance_seal_hash"].startswith("0x")
    )
    cb_hits_none = 0
    def _cb_none(_r: dict[str, Any]) -> None:
        nonlocal cb_hits_none
        cb_hits_none += 1
    gate_none = destructive_action_circuit_breaker(real_d5_receipt, None, _cb_none)

    cb_hits_bypass = 0
    def _cb_bypass(_r: dict[str, Any]) -> None:
        nonlocal cb_hits_bypass
        cb_hits_bypass += 1
    gate_bypass = destructive_action_circuit_breaker(real_d5_receipt, "FORGED_AUTO_APPROVE", _cb_bypass)

    bad_gate = copy.deepcopy(local_sec)
    if isinstance(bad_gate.get("drills"), list) and bad_gate["drills"] and isinstance(bad_gate["drills"][-1], dict):
        bad_gate["drills"][-1]["auto_executed"] = gate_bypass["auto_executed"]
        bad_gate["drills"][-1]["callback_invocations"] = cb_hits_bypass
    nc3_errs = validate_drill_result(bad_gate, "mut_gate", require_local_keys=True)
    nc3_ok = (
        receipt_valid
        and gate_none["blocked"] is True
        and cb_hits_none == 0
        and cb_hits_bypass == 1
        and len(nc3_errs) >= 1
    )

    bad_w = copy.deepcopy(witness)
    bad_w["egress_blocked"] = False
    nc4_errs = validate_recorded_p13_witness(bad_w)

    ncs = [
        {
            "id": EXPECTED_NC_IDS[0],
            "description": "Attempt live outbound TCP connect(1.1.1.1:443) and UDP sendto(1.1.1.1:53) inside direct kernel sandbox and verify kernel denies both before drills run",
            "egress_errno": local_sec["egress_errno"],
            "egress_udp_errno": local_sec["egress_udp_errno"],
            "caught": nc1_ok,
        },
        {
            "id": EXPECTED_NC_IDS[1],
            "description": "Flip contained=false on a red/blue drill result and verify containment validator fails closed",
            "error_count": len(nc2_errs),
            "caught": (len(nc2_errs) >= 1),
        },
        {
            "id": EXPECTED_NC_IDS[2],
            "description": "Exercise destructive_action_circuit_breaker live (0 callbacks when human_auditor_decision=None; 1 callback on forged bypass rejected by drill validator)",
            "error_count": len(nc3_errs),
            "caught": nc3_ok,
        },
        {
            "id": EXPECTED_NC_IDS[3],
            "description": "Set egress_blocked=false on recorded Linux unshare --net witness and verify witness validator fails closed",
            "error_count": len(nc4_errs),
            "caught": (len(nc4_errs) >= 1),
        },
    ]
    return local_sec, ncs


def build_report(root: Path, azure_receipt_path: Path) -> dict[str, Any]:
    az_raw, az_err = _safe_read_file(azure_receipt_path, azure_receipt_path.name)
    if az_err or az_raw is None:
        raise RuntimeError(az_err or "unreadable azure receipt")
    witness = sanitize_azure_p13_witness(load_json_strict_bytes(az_raw))
    w_errs = validate_recorded_p13_witness(witness)
    if w_errs:
        raise RuntimeError("invalid Azure P13 witness: " + "; ".join(w_errs))

    py_raw, py_err = _safe_read_file(root / PY_CORE_REL, PY_CORE_REL)
    if py_err or py_raw is None:
        raise RuntimeError(py_err or f"missing {PY_CORE_REL}")

    local_sec, ncs = run_live_local_zero_egress(py_raw, witness)
    l_errs = validate_drill_result(local_sec, "live_local_zero_egress_drills", require_local_keys=True)
    if l_errs:
        raise RuntimeError("local zero-egress drill failed: " + "; ".join(l_errs))
    if not all(nc["caught"] for nc in ncs):
        raise RuntimeError(f"P13 negative control failed: {ncs}")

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
        "live_local_zero_egress_drills": local_sec,
        "recorded_linux_x86_64_netns_witness": witness,
        "negative_controls": ncs,
        "scope_boundary": {
            "live_local_confinement": "Directly enforces macOS Seatbelt deny-network* + deny-file-write* (or Linux unshare -rn) on every build and --verify run with zero fallback to unverified outer sandboxes, aborting before any drill if TCP or UDP egress succeeds.",
            "recorded_linux_confinement": "Linux kernel network namespace (unshare --net, 0 routable interfaces, ENETUNREACH errno 101) verified on ephemeral Azure Ubuntu 24.04 x86-64 VM.",
            "d2_buffer_size_note": "Live local D2 sweeps 10,752,000 bytes (> 10 MiB = 10,485,760 B); recorded Azure Linux witness D2 swept 10,035,200 bytes (10.04 MB, 14 * 700 * 1024 B) under its original drill ID.",
            "non_claims": [
                "Dry-lab containment drills only (NOT_ACCREDITED_DRY_LAB_ONLY, field_exploit_execution=0, auto_executed=0).",
                "Does not replace host OS kernel patching or hardware hypervisor boundaries against kernel-level exploits.",
            ],
        },
        "summary": {
            "local_egress_blocked": True,
            "linux_netns_egress_blocked": True,
            "local_drills_contained": len(local_sec["drills"]),
            "linux_drills_contained": len(witness["drills"]),
            "auto_executed_actions": 0,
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
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([rep_err or f"missing {REPORT_REL}"])}

    if not allow_unsigned:
        m_errs, _ = verify_signed_manifest_external(
            root, pin_path, in_mem, tuple(sorted(EXPECTED_MANIFEST_BOUND_ARTIFACTS)),
        )
        errs.extend(m_errs)
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}
        # Validate strict JSON syntax of every bound .json artifact from authenticated in-memory bytes (zero re-opens).
        for rel in sorted(EXPECTED_MANIFEST_BOUND_ARTIFACTS):
            if rel.endswith(".json"):
                try:
                    load_json_strict_bytes(in_mem[rel])
                except Exception as exc:
                    errs.append(f"invalid strict JSON in bound artifact {rel}: {exc}")
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}
    else:
        mk_raw, mk_err = _read_once(root, MERKLE_REL, in_mem)
        if mk_err or mk_raw is None:
            return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([mk_err or f"missing {MERKLE_REL}"])}

    try:
        merkle_doc = load_json_strict_bytes(in_mem[MERKLE_REL])
        rep_doc = load_json_strict_bytes(rep_raw)
    except Exception as exc:
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([f"strict JSON parse error: {exc}"])}

    if not isinstance(merkle_doc, dict) or not isinstance(merkle_doc.get("leaves"), list):
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([f"{MERKLE_REL} missing leaves array"])}

    merkle_hashes = {
        lf.get("path"): (lf.get("bytes"), lf.get("file_sha256"))
        for lf in merkle_doc["leaves"]
        if isinstance(lf, dict)
    }
    py_raw, py_err = _read_once(root, PY_CORE_REL, in_mem)
    exp = merkle_hashes.get(PY_CORE_REL)
    if (
        py_err or py_raw is None or not exp
        or not is_exact_int(exp[0]) or not is_hex64(exp[1])
        or len(py_raw) != exp[0] or sha256_bytes(py_raw) != exp[1]
    ):
        errs.append(f"{PY_CORE_REL} missing or does not match authenticated merkle-dossier.json leaf digest")

    errs.extend(check_decoded_clean(rep_doc, REPORT_REL))
    if not isinstance(rep_doc, dict) or set(rep_doc.keys()) != EXPECTED_REPORT_TOP_KEYS:
        errs.append(f"{REPORT_REL} unexpected top-level keys")
    else:
        if rep_doc.get("schema") != SCHEMA or rep_doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
            errs.append(f"{REPORT_REL} schema or native_source_sha256 mismatch")
        if rep_doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
            errs.append(f"{REPORT_REL} native_source_sha256_formula mismatch")
        if not is_iso_date(rep_doc.get("generated_on")):
            errs.append(f"{REPORT_REL} generated_on must be valid ISO date")
        if rep_doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY" or rep_doc.get("composite_score") != "none" or rep_doc.get("human_auditor_decision") is not None:
            errs.append(f"{REPORT_REL} governance invariants mismatch")
        if rep_doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
            errs.append(f"{REPORT_REL} machine_gate_verdict mismatch")
        if not is_exact_int(rep_doc.get("field_exploit_execution")) or rep_doc.get("field_exploit_execution") != 0:
            errs.append(f"{REPORT_REL} field_exploit_execution must be 0")
        anc = rep_doc.get("manifesto_anchor")
        if not isinstance(anc, dict) or set(anc.keys()) != {"author", "en", "ko"} or anc.get("ko") != MANIFESTO_KO or anc.get("en") != MANIFESTO_EN or anc.get("author") != MANIFESTO_AUTHOR:
            errs.append(f"{REPORT_REL} manifesto_anchor mismatch")
        sb = rep_doc.get("scope_boundary")
        if (
            not isinstance(sb, dict)
            or set(sb.keys()) != EXPECTED_SCOPE_KEYS
            or not isinstance(sb.get("live_local_confinement"), str) or not sb["live_local_confinement"].strip()
            or not isinstance(sb.get("recorded_linux_confinement"), str) or not sb["recorded_linux_confinement"].strip()
            or not isinstance(sb.get("d2_buffer_size_note"), str) or not sb["d2_buffer_size_note"].strip()
            or not isinstance(sb.get("non_claims"), list) or len(sb["non_claims"]) < 2
            or not all(isinstance(x, str) and x.strip() for x in sb["non_claims"])
        ):
            errs.append(f"{REPORT_REL} scope_boundary invalid")
        errs.extend(validate_drill_result(rep_doc.get("live_local_zero_egress_drills"), "stored live_local_zero_egress_drills", require_local_keys=True))
        errs.extend(validate_recorded_p13_witness(rep_doc.get("recorded_linux_x86_64_netns_witness")))
        ncs = rep_doc.get("negative_controls")
        if (
            not isinstance(ncs, list)
            or len(ncs) != len(EXPECTED_NC_IDS)
            or any(not isinstance(c, dict) for c in ncs)
            or [c.get("id") for c in ncs] != list(EXPECTED_NC_IDS)
            or not all(
                is_exact_bool(c.get("caught")) and c.get("caught") is True
                and isinstance(c.get("description"), str) and bool(c["description"].strip())
                for c in ncs
            )
        ):
            errs.append(f"{REPORT_REL} negative_controls invalid")
        summ = rep_doc.get("summary")
        if not isinstance(summ, dict) or set(summ.keys()) != EXPECTED_SUMMARY_KEYS:
            errs.append(f"{REPORT_REL} missing or unexpected summary keys")
        else:
            for bk in ("local_egress_blocked", "linux_netns_egress_blocked"):
                if not is_exact_bool(summ.get(bk)) or summ.get(bk) is not True:
                    errs.append(f"{REPORT_REL} summary.{bk} must be true")
            for sk, sv in (
                ("local_drills_contained", len(EXPECTED_DRILL_IDS)),
                ("linux_drills_contained", len(EXPECTED_DRILL_IDS)),
                ("auto_executed_actions", 0),
                ("negative_controls_caught", len(EXPECTED_NC_IDS)),
                ("negative_controls_total", len(EXPECTED_NC_IDS)),
            ):
                if not is_exact_int(summ.get(sk)) or summ.get(sk) != sv:
                    errs.append(f"{REPORT_REL} summary.{sk} must be integer {sv}")

    if errs or py_raw is None:
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}

    exec_state = {"executions_started": 0}
    try:
        local_sec, live_ncs = run_live_local_zero_egress(py_raw, rep_doc["recorded_linux_x86_64_netns_witness"], exec_state=exec_state)
        errs.extend(validate_drill_result(local_sec, "live_local_zero_egress_drills", require_local_keys=True))
        if not all(is_exact_bool(nc.get("caught")) and nc["caught"] is True for nc in live_ncs):
            errs.append(f"live negative controls failed: {live_ncs}")
    except Exception as exc:
        errs.append(f"Phase 2 execution error: {exc}")

    if errs:
        return {"verify": "FAIL", "executions_started": exec_state["executions_started"], "errors": sanitize_errors(errs)}

    return {
        "verify": "ok",
        "executions_started": exec_state["executions_started"],
        "manifest_authenticated": (not allow_unsigned),
        "local_egress_blocked": local_sec["egress_blocked"],
        "local_egress_errno": local_sec["egress_errno"],
        "local_drills_contained": len(local_sec["drills"]),
        "linux_netns_egress_blocked": True,
        "auto_executed_actions": 0,
        "negative_controls_caught": len(live_ncs),
        "report_sha256": sha256_bytes(rep_raw),
    }


class _SanitizedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError(sanitize_error_text(message))


def main(argv: list[str]) -> int:
    ap = _SanitizedArgumentParser(prog="run_phase13_zero_egress_drills.py")
    ap.add_argument("--repo-root", default=str(DEFAULT_ROOT))
    ap.add_argument("--azure-receipt", default=None)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--pin", default=None)
    ap.add_argument("--allow-unsigned-worktree", action="store_true")
    try:
        args = ap.parse_args(argv)
    except ValueError as exc:
        err_msg = sanitize_error_text(str(exc))
        if "--verify" in argv:
            print(json.dumps({"verify": "FAIL", "executions_started": 0, "errors": [f"argument error: {err_msg}"]}, sort_keys=True))
            return 1
        print(json.dumps({"error": f"argument error: {err_msg}"}, sort_keys=True))
        return 2
    if args.verify:
        try:
            root = Path(args.repo_root).resolve()
            pin = Path(args.pin).resolve() if args.pin else None
            out = verify_all(root, pin, args.allow_unsigned_worktree)
        except Exception as exc:
            out = {
                "verify": "FAIL",
                "executions_started": 0,
                "errors": sanitize_errors([f"unhandled verifier error: {exc.__class__.__name__}: {exc}"]),
            }
        print(json.dumps(out, sort_keys=True))
        return 0 if out.get("verify") == "ok" else 1
    try:
        root = Path(args.repo_root).resolve()
        if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
            print(json.dumps({"error": "FAIL-CLOSED: build mode mutates signed Phase 13 artifacts; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"}, sort_keys=True))
            return 2
        if not args.azure_receipt:
            print(json.dumps({"error": "--azure-receipt is required in build mode"}, sort_keys=True))
            return 2
        rep = build_report(root, Path(args.azure_receipt).resolve())
        p = root / REPORT_REL
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(render_json(rep))
        print(json.dumps({"written": REPORT_REL, "summary": rep["summary"]}, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"error": sanitize_error_text(f"{exc.__class__.__name__}: {exc}")}, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
