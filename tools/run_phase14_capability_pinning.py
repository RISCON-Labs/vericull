#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 14: Zero-Day Attack Surface Minimization & Capability Pinning (seccomp-bpf + Zero-Import WASM32).

Builds and verifies `public/audit/phase14-capability-report.json` (`vericull.phase14-capability.v1`):
  1. Minimal Trusted Computing Base (TCB) Inventory computed live across 6 core deterministic files
     from single-read authenticated in-memory bytes (`0` external runtime dependencies).
  2. Recorded Linux x86-64 `seccomp-bpf` Kernel Syscall Pinning Witness (`SCMP_ACT_KILL_PROCESS`):
     - Executes unmodified `vericull_adjudicate_402` under an explicit 17-syscall allowlist
       (zero network, zero process-exec, zero filesystem-open syscalls).
     - Verifies 3/3 live kernel `SIGSYS` (`-31`) negative controls (`socket`, `execve`, `openat`).
  3. Live Zero-Capability WebAssembly (`public/audit/vericull-zero-cap.wasm`, re-executed every run):
     - Pure-stdlib WebAssembly binary section parser proving `import_count == 0` and zero Import
       section (`section id == 2` absent; no WASI, no FS, no network, no clock, no env imports).
     - Live Node.js instantiation (`WebAssembly.instantiate(mod, {})` via `tools/eval_phase14_wasm.mjs`)
       replaying 6 FNV-1a64/SplitMix64 vectors, 124 Wilson binary32 pairs, 6 malformed VC-R02 trees,
       and all 77 adjudications (5 ABI 401 dossiers + 72 ABI 402 S-PUB) against Python `vericull.core`
       via shared production comparator `compare_wasm_adjudications` (0 decision/quorum/seal divergences,
       <= 1 ULP).
  4. 4 live negative controls (`NC-P14-1..4`) re-executed during both build and `--verify`.

Fail-closed pre-execution authentication (`--verify`):
  Single-read pure-stdlib VC-R02 safe-integer RFC 8785 JCS + RFC 8032 Ed25519 manifest check across
  all 35 bound artifacts, strict JSON syntax validation of every bound `.json` artifact, Merkle leaf
  authentication of core sources, and SHA-256 authentication of `tools/vericull_zero_cap_wasm.c` and
  `tools/eval_phase14_wasm.mjs` before launching Node (`executions_started: 0`, exit 1).

Usage:
    python3 -I -B tools/run_phase14_capability_pinning.py --azure-receipt PATH [--repo-root PATH]
    python3 -I -B tools/run_phase14_capability_pinning.py --verify [--repo-root PATH] [--pin PATH] [--allow-unsigned-worktree]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import datetime
import hashlib
import json
import math
import os
import platform
import re
import shutil
import struct
import subprocess
import tempfile
import types
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

SCHEMA = "vericull.phase14-capability.v1"
GENERATED_ON = "2026-11-23"
ASSURANCE_MANIFEST_SCHEMA = "vericull.assurance-manifest.v1"
ASSURANCE_MANIFEST_DOMAIN = "VERICULL-ASSURANCE-MANIFEST-V1"
EXPECTED_AZURE_RECEIPT_SCHEMA = "vericull.azure-p10-p14-batch-receipt.v1"

REPORT_REL = "public/audit/phase14-capability-report.json"
WASM_BIN_REL = "public/audit/vericull-zero-cap.wasm"
WASM_SRC_REL = "tools/vericull_zero_cap_wasm.c"
WASM_JS_REL = "tools/eval_phase14_wasm.mjs"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
MERKLE_REL = "public/audit/merkle-dossier.json"
MANIFEST_REL = "public/releases/manifest.json"
PY_CORE_REL = "vericull/core.py"
MODEL_REL = "native/vericull-gbdt-v4.json"
DOSSIERS_REL = "public/data/forensic-dossiers.json"
SPUB_REL = "corpus/spub-cwe-owasp-juliet-cve.v1.json"
ORACLES_REL = "data/standards/external-security-oracles.v1.json"
FORMAL_REL = "public/audit/formal-verification-report.json"

TCB_FILES: tuple[str, ...] = (
    "include/vericull_core.h",
    "native/vericull_core.cpp",
    "vericull/core.py",
    "public/scripts/verifier-core.js",
    "tools/cleanroom_spec_verifier.c",
    "tools/vericull_zero_cap_wasm.c",
)

MERKLE_AUTH_FILES: tuple[str, ...] = (
    "include/vericull_core.h",
    "native/vericull_core.cpp",
    "vericull/core.py",
    "public/scripts/verifier-core.js",
    "tools/cleanroom_spec_verifier.c",
    "native/vericull-gbdt-v4.json",
)

EXPECTED_PY_CORE_SHA256 = "ac2b4d49cec10e8da6348e181e89a05582a31f39276f475a707ccc6fde9fe402"
EXPECTED_WASM_BINARY_SHA256 = "d6238ced3868d7d0fab9de72fc71a170abf92075ccdd3147747083ad645ef36e"
EXPECTED_WASM_BINARY_BYTES = 5017
EXPECTED_WASM_SOURCE_SHA256 = "2e031cde11ebdf37995e5f5e46ead34581da88262ca3abda2adfca85e0058cad"
EXPECTED_WASM_RUNNER_SHA256 = "f8fbb16479c2289f8231f256a66b3a972636a21557ae9eee5d6ea395a02313ef"
EXPECTED_SECCOMP_BIN_SHA256 = "c738705eaac821bd1987f6b3578f88ddc86dcbe1b1d9ab053976f02f57965fd9"
EXPECTED_SECCOMP_STDOUT = "OK verdict=4 action=2 stage=4 quorum=1 seal=0x7dca938191dab2cd"
EXPECTED_WASM_EXPORTS: tuple[str, ...] = (
    "__data_end", "__dso_handle", "__global_base", "__heap_base", "__heap_end",
    "__memory_base", "__stack_high", "__stack_low", "__table_base", "__wasm_call_ctors",
    "memory", "vc_wasm_adjudicate", "vc_wasm_fnv1a64", "vc_wasm_gbdt_eval",
    "vc_wasm_io_buf_ptr", "vc_wasm_model_begin", "vc_wasm_out_ptr",
    "vc_wasm_set_feature_bits", "vc_wasm_splitmix64", "vc_wasm_tree_begin",
    "vc_wasm_tree_set_node", "vc_wasm_wilson",
)
EXPECTED_WASM_SECTIONS: tuple[dict[str, int], ...] = (
    {"id": 1, "bytes": 63},
    {"id": 3, "bytes": 16},
    {"id": 5, "bytes": 3},
    {"id": 6, "bytes": 65},
    {"id": 7, "bytes": 391},
    {"id": 10, "bytes": 4009},
    {"id": 0, "bytes": 341},
    {"id": 0, "bytes": 56},
    {"id": 0, "bytes": 44},
)
EXPECTED_LINUX_WITNESS_HOST: dict[str, Any] = {
    "cpu_count": 4,
    "machine": "x86_64",
    "os": "Linux",
    "python": "3.12.3",
    "release": "7.0.0-1020-azure",
}
EXPECTED_SECCOMP_ALLOWLIST: tuple[str, ...] = (
    "read", "write", "fstat", "newfstatat", "brk", "mmap", "munmap", "mprotect", "madvise",
    "lseek", "close", "rt_sigreturn", "exit", "exit_group", "futex", "getrandom", "clock_gettime",
)
FORBIDDEN_SECCOMP_SYSCALLS: frozenset[str] = frozenset({
    "clone", "clone3", "connect", "execve", "execveat", "fork", "open", "openat", "openat2", "socket", "vfork",
})
EXPECTED_WASM_COMPILE_FLAGS: tuple[str, ...] = (
    "--target=wasm32", "-O2", "-fno-builtin", "-ffp-contract=off",
    "-nostdlib", "-Wl,--no-entry", "-Wl,--export-all",
)

REQUIRED_WASM_EXPORTS: tuple[str, ...] = (
    "memory",
    "vc_wasm_adjudicate",
    "vc_wasm_fnv1a64",
    "vc_wasm_gbdt_eval",
    "vc_wasm_io_buf_ptr",
    "vc_wasm_model_begin",
    "vc_wasm_out_ptr",
    "vc_wasm_set_feature_bits",
    "vc_wasm_splitmix64",
    "vc_wasm_tree_begin",
    "vc_wasm_tree_set_node",
    "vc_wasm_wilson",
)

EMBEDDED_PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
EMBEDDED_PUBLISHER_FPR_HEX = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"
EXPECTED_NATIVE_SOURCE_SHA256 = "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01"
NATIVE_SOURCE_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'

MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."
MANIFESTO_AUTHOR = "Byung Chul (Alex) Lee, Founder, RISCON Labs"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
QUOTED_ABS_PATH_RE = re.compile(r"""(['"])/[^'"\r\n]+\1""")
SPACED_EXT_ABS_PATH_RE = re.compile(r"""(?:(?<=[\s=:(])|\A)/[^\r\n'"`,;)}\]:]+?\.[A-Za-z0-9]{1,10}(?=$|[\s'"`,;)}\]:])""")
SPACED_ABS_PATH_RE = re.compile(r"""(?:(?<=[\s=:(])|\A)/(?:[^\s'"`,;)}\]]+(?:\s+[^\s'"`,;)}\]]*/[^\s'"`,;)}\]]*)*)""")
HOST_PATH_RE = re.compile(r"""(?:(?<=[\s'"`=:(])|\A)/[^\s'"`,;)}\]]+""")
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)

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
    "human_auditor_decision", "live_zero_cap_wasm_replay", "machine_gate_verdict",
    "manifesto_anchor", "minimal_tcb_inventory", "native_source_sha256",
    "native_source_sha256_formula", "negative_controls", "recorded_linux_seccomp_bpf_witness",
    "schema", "scope_boundary", "summary",
})

EXPECTED_WITNESS_KEYS: frozenset[str] = frozenset({
    "host", "native_source_sha256", "recorded_on", "seccomp_bpf",
    "source_receipt_schema", "verification_mode", "wasm_build_provenance",
})

EXPECTED_SECCOMP_KEYS: frozenset[str] = frozenset({
    "adjudicate_rc", "adjudicate_stdout", "allowlisted_syscalls",
    "binary_sha256", "default_action", "sigsys_negative_controls",
})

EXPECTED_WASM_PROV_KEYS: frozenset[str] = frozenset({
    "compile_cmd_flags", "compiler", "exports", "import_count",
    "sections", "wasm_binary_sha256", "wasm_bytes", "wasm_source_sha256",
})

EXPECTED_WASM_REPLAY_KEYS: frozenset[str] = frozenset({
    "adjudication_decision_divergences", "adjudication_prob_max_ulp", "adjudication_seal_divergences",
    "adjudications_checked", "export_count", "fnv_splitmix_checked", "fnv_splitmix_divergences",
    "host_machine", "host_os", "import_count", "import_section_present",
    "node_runtime_import_count", "vcr02_malformed_rejected", "verification_mode",
    "wasm_adjudication_digest_sha256", "wasm_bytes", "wasm_path", "wasm_runner_path",
    "wasm_runner_sha256", "wasm_sha256", "wasm_source_path", "wasm_source_sha256",
    "wilson_max_ulp", "wilson_pairs_checked", "wilson_quorum_divergences",
})

EXPECTED_TCB_KEYS: frozenset[str] = frozenset({
    "external_runtime_dependencies", "file_count", "files", "total_bytes", "total_loc",
})

EXPECTED_SCOPE_KEYS: frozenset[str] = frozenset({
    "seccomp_bpf_scope", "wasm_zero_capability_scope",
})

EXPECTED_SUMMARY_KEYS: frozenset[str] = frozenset({
    "negative_controls_caught", "negative_controls_total", "seccomp_allowlisted_syscalls",
    "seccomp_sigsys_controls_killed", "tcb_external_runtime_dependencies", "tcb_files_inventoried",
    "wasm_adjudications_checked", "wasm_divergences", "wasm_import_count",
    "wasm_vcr02_rejected", "wasm_wilson_pairs_checked",
})

EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P14-1-wasm-import-section-injection-rejected",
    "NC-P14-2-wasm-seal-tamper-caught",
    "NC-P14-3-seccomp-sigsys-control-stripped-rejected",
    "NC-P14-4-forbidden-syscall-in-allowlist-rejected",
)


def sanitize_error_text(text: Any) -> str:
    s = str(text)
    s = QUOTED_ABS_PATH_RE.sub("'<redacted-path>'", s)
    s = SPACED_EXT_ABS_PATH_RE.sub("<redacted-path>", s)
    s = SPACED_ABS_PATH_RE.sub("<redacted-path>", s)
    s = HOST_PATH_RE.sub("<redacted-path>", s)
    for prefix in (str(DEFAULT_ROOT), os.environ.get("VERICULL_REDACT_PREFIX", ""), str(Path.home())):
        if prefix and prefix in s:
            s = re.sub(re.escape(prefix) + r"(?:/[^\s'\"`,;)}\]]*)*", "<redacted-path>", s)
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


def f32_hex(val: float) -> str:
    return f"0x{struct.unpack('<I', struct.pack('<f', float(val)))[0]:08x}"


def f32_ulp_delta_hex(h1: str, h2: str) -> int:
    u1, u2 = int(h1, 16) & 0xFFFFFFFF, int(h2, 16) & 0xFFFFFFFF
    o = lambda u: (0x80000000 - (u & 0x7FFFFFFF)) if (u & 0x80000000) else (0x80000000 + u)
    return abs(o(u1) - o(u2))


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
            pr, pe = _safe_read_file(pin_path, "publisher-pin")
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
# Pure-Stdlib Raw WASM Binary Section Parser & seccomp-bpf Witness Validator
# ---------------------------------------------------------------------------
def parse_wasm_binary(wasm_bytes: bytes) -> dict[str, Any]:
    if type(wasm_bytes) is not bytes or len(wasm_bytes) < 8 or wasm_bytes[:8] != b"\x00asm\x01\x00\x00\x00":
        raise ValueError("invalid WebAssembly binary magic/version header")
    pos = 8
    sections: list[dict[str, int]] = []
    import_count = 0
    import_section_present = False
    exports: list[str] = []

    def read_u32_leb(limit: int) -> int:
        nonlocal pos
        res, shift = 0, 0
        while True:
            if pos >= limit:
                raise ValueError("truncated LEB128 in WASM binary")
            b = wasm_bytes[pos]
            pos += 1
            res |= (b & 0x7F) << shift
            if not (b & 0x80):
                return res
            shift += 7
            if shift > 35:
                raise ValueError("oversized LEB128 in WASM binary")

    total_len = len(wasm_bytes)
    while pos < total_len:
        sid = wasm_bytes[pos]
        pos += 1
        slen = read_u32_leb(total_len)
        end = pos + slen
        if end > total_len:
            raise ValueError("truncated WASM section")
        sections.append({"id": sid, "bytes": slen})
        if sid == 2:
            import_section_present = True
            import_count += read_u32_leb(end)
        elif sid == 7:
            ecnt = read_u32_leb(end)
            for _ in range(ecnt):
                nlen = read_u32_leb(end)
                if pos + nlen + 1 > end:
                    raise ValueError("truncated WASM export entry")
                ename = wasm_bytes[pos:pos + nlen].decode("utf-8")
                pos += nlen
                _kind = wasm_bytes[pos]
                pos += 1
                _idx = read_u32_leb(end)
                exports.append(ename)
            if pos != end:
                raise ValueError("trailing bytes in WASM export section")
        pos = end
    return {
        "bytes": total_len,
        "sha256": sha256_bytes(wasm_bytes),
        "sections": sections,
        "import_section_present": import_section_present,
        "import_count": import_count,
        "exports": sorted(exports),
    }


def build_minimal_wasm_with_import() -> bytes:
    """Valid minimal WASM 1.0 binary importing 1 function env.leak() -> () for NC-P14-1."""
    sec_type = bytes([1, 4, 1, 0x60, 0, 0])
    imp_body = bytes([1, 3]) + b"env" + bytes([4]) + b"leak" + bytes([0, 0])
    sec_imp = bytes([2, len(imp_body)]) + imp_body
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_imp


def sanitize_azure_p14_witness(az_doc: Any) -> dict[str, Any]:
    if not isinstance(az_doc, dict):
        raise RuntimeError("Azure receipt must be a JSON object")
    if az_doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        raise RuntimeError("Azure receipt native_source_sha256 mismatch")
    p14 = az_doc.get("phase14")
    if not isinstance(p14, dict):
        raise RuntimeError("Azure receipt missing phase14 object")
    return {
        "verification_mode": "RECORDED_AZURE_LINUX_X86_64_WITNESS_BOUND",
        "source_receipt_schema": az_doc.get("schema"),
        "recorded_on": az_doc.get("generated_on"),
        "host": copy.deepcopy(az_doc.get("host")),
        "native_source_sha256": az_doc.get("native_source_sha256"),
        "seccomp_bpf": copy.deepcopy(p14.get("seccomp_bpf")),
        "wasm_build_provenance": copy.deepcopy(p14.get("wasm32_zero_cap")),
    }


def validate_recorded_p14_witness(w: Any, wasm_meta: dict[str, Any] | None = None) -> list[str]:
    errs: list[str] = []
    if not isinstance(w, dict):
        return ["recorded_linux_seccomp_bpf_witness must be an object"]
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
        errs.append("witness host disagrees with recorded Azure Linux x86_64 host")

    sc = w.get("seccomp_bpf")
    if not isinstance(sc, dict) or set(sc.keys()) != EXPECTED_SECCOMP_KEYS:
        errs.append("missing or invalid seccomp_bpf object")
    else:
        if sc.get("default_action") != "SCMP_ACT_KILL_PROCESS":
            errs.append("seccomp_bpf.default_action must be SCMP_ACT_KILL_PROCESS")
        if not is_exact_int(sc.get("adjudicate_rc")) or sc["adjudicate_rc"] != 0:
            errs.append("seccomp_bpf.adjudicate_rc must be 0")
        if sc.get("adjudicate_stdout") != EXPECTED_SECCOMP_STDOUT:
            errs.append("seccomp_bpf.adjudicate_stdout mismatch")
        if sc.get("binary_sha256") != EXPECTED_SECCOMP_BIN_SHA256:
            errs.append("seccomp_bpf.binary_sha256 mismatch")
        allow = sc.get("allowlisted_syscalls")
        if (
            not isinstance(allow, list)
            or not all(isinstance(s, str) and bool(s) for s in allow)
            or len(allow) != len(set(allow))
            or tuple(allow) != EXPECTED_SECCOMP_ALLOWLIST
        ):
            errs.append("seccomp_bpf.allowlisted_syscalls disagrees with expected 17-syscall allowlist")
        if isinstance(allow, list):
            bad = sorted(FORBIDDEN_SECCOMP_SYSCALLS & {s for s in allow if isinstance(s, str)})
            if bad:
                errs.append(f"seccomp_bpf allowlist contains forbidden capability syscalls: {bad}")
        ctrls = sc.get("sigsys_negative_controls")
        if not isinstance(ctrls, list) or len(ctrls) != 3:
            errs.append("seccomp_bpf must record 3 SIGSYS negative controls")
        else:
            seen: set[Any] = set()
            for c in ctrls:
                if not isinstance(c, dict) or set(c.keys()) != {"killed_by_sigsys", "returncode", "syscall"}:
                    errs.append("invalid SIGSYS control entry")
                    continue
                seen.add(c.get("syscall"))
                if not is_exact_bool(c.get("killed_by_sigsys")) or c["killed_by_sigsys"] is not True or not is_exact_int(c.get("returncode")) or c["returncode"] != -31:
                    errs.append(f"seccomp SIGSYS control {c.get('syscall')!r} did not terminate with SIGSYS (-31)")
            if seen != {"socket", "execve", "openat"}:
                errs.append(f"seccomp SIGSYS control syscall set mismatch: {sorted(str(x) for x in seen)}")

    wp = w.get("wasm_build_provenance")
    if not isinstance(wp, dict) or set(wp.keys()) != EXPECTED_WASM_PROV_KEYS:
        errs.append("missing or invalid wasm_build_provenance object")
    else:
        if not is_exact_int(wp.get("import_count")) or wp["import_count"] != 0:
            errs.append("wasm_build_provenance.import_count must be 0")
        if not is_exact_int(wp.get("wasm_bytes")) or wp["wasm_bytes"] != EXPECTED_WASM_BINARY_BYTES:
            errs.append("wasm_build_provenance.wasm_bytes mismatch")
        if wp.get("wasm_binary_sha256") != EXPECTED_WASM_BINARY_SHA256:
            errs.append("wasm_build_provenance.wasm_binary_sha256 mismatch")
        if wp.get("wasm_source_sha256") != EXPECTED_WASM_SOURCE_SHA256:
            errs.append("wasm_build_provenance.wasm_source_sha256 mismatch")
        if wp.get("compile_cmd_flags") != list(EXPECTED_WASM_COMPILE_FLAGS):
            errs.append("wasm_build_provenance.compile_cmd_flags mismatch")
        if not isinstance(wp.get("compiler"), str) or not wp["compiler"].strip():
            errs.append("wasm_build_provenance.compiler must be non-empty string")
        exps = wp.get("exports")
        if not isinstance(exps, list) or exps != list(EXPECTED_WASM_EXPORTS) or any(req not in exps for req in REQUIRED_WASM_EXPORTS):
            errs.append("wasm_build_provenance.exports disagrees with pinned WASM export inventory")
        secs = wp.get("sections")
        if (
            not isinstance(secs, list)
            or secs != list(EXPECTED_WASM_SECTIONS)
            or any(
                not isinstance(s, dict) or set(s.keys()) != {"bytes", "id"}
                or not is_exact_int(s.get("id")) or not is_exact_int(s.get("bytes"))
                or s["id"] == 2
                for s in secs
            )
        ):
            errs.append("wasm_build_provenance.sections disagrees with pinned WASM section inventory or contains Import section")
        if isinstance(wasm_meta, dict):
            if exps != wasm_meta.get("exports"):
                errs.append("wasm_build_provenance.exports disagrees with parsed WASM binary")
            if secs != wasm_meta.get("sections"):
                errs.append("wasm_build_provenance.sections disagrees with parsed WASM binary")
    return errs


def collect_tcb_inventory(root: Path, in_mem: dict[str, bytes]) -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    files = []
    tot_bytes, tot_loc = 0, 0
    for rel in TCB_FILES:
        raw, err = _read_once(root, rel, in_mem)
        if err or raw is None:
            errs.append(err or f"missing {rel}")
            continue
        try:
            loc = len(raw.decode("utf-8").splitlines())
        except UnicodeDecodeError as exc:
            errs.append(f"{rel} invalid UTF-8: {exc}")
            continue
        tot_bytes += len(raw)
        tot_loc += loc
        files.append({"path": rel, "bytes": len(raw), "loc": loc, "sha256": sha256_bytes(raw)})
    return {"files": files, "file_count": len(files), "total_bytes": tot_bytes, "total_loc": tot_loc, "external_runtime_dependencies": 0}, errs


def compare_wasm_adjudications(
    got_rows: Any,
    expected_ids: list[str],
    py_expected: list[dict[str, Any]],
) -> tuple[int, int, int, list[str]]:
    """Shared production comparator used by BOTH live WASM replay and NC-P14-2."""
    errs: list[str] = []
    if not isinstance(got_rows, list) or len(got_rows) != len(py_expected) or len(expected_ids) != len(py_expected):
        return len(py_expected), len(py_expected), 999, [
            f"adjudication row count mismatch: got={len(got_rows) if isinstance(got_rows, list) else type(got_rows).__name__} expected={len(py_expected)}"
        ]
    dec_divs, seal_divs, max_ulp = 0, 0, 0
    for got, exp_id, exp in zip(got_rows, expected_ids, py_expected):
        if not isinstance(got, dict) or got.get("case_id") != exp_id:
            dec_divs += 1
            errs.append(f"case_id mismatch: got={got.get('case_id') if isinstance(got, dict) else got!r} expected={exp_id!r}")
            continue
        if (got.get("verdict"), got.get("action"), got.get("stage"), got.get("quorum"), got.get("s3_q"), got.get("s4_q")) != (
            int(exp["verdict_state"]), int(exp["router_action"]), int(exp["highest_stage"]),
            bool(exp["repro_quorum_met"]), bool(exp["s3_quorum_met"]), bool(exp["s4_quorum_met"]),
        ):
            dec_divs += 1
        if got.get("seal_hex") != exp["provenance_seal_hash"]:
            seal_divs += 1
        prob_h = got.get("prob_hex")
        if not isinstance(prob_h, str):
            dec_divs += 1
        else:
            max_ulp = max(max_ulp, f32_ulp_delta_hex(prob_h, f32_hex(exp["tp_probability_raw"])))
    return dec_divs, seal_divs, max_ulp, errs


def run_live_wasm_replay(
    blobs: dict[str, bytes],
    wasm_js_bytes: bytes,
    witness: dict[str, Any],
    exec_state: dict[str, int] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    node = shutil.which("node")
    if not node:
        raise RuntimeError("node runtime required for live zero-cap WebAssembly replay")

    wasm_bytes = blobs[WASM_BIN_REL]
    wasm_meta = parse_wasm_binary(wasm_bytes)
    if wasm_meta["import_count"] != 0 or wasm_meta["import_section_present"]:
        raise RuntimeError(f"WASM binary has non-zero imports or Import section: {wasm_meta['import_count']}")
    missing_exp = [e for e in REQUIRED_WASM_EXPORTS if e not in wasm_meta["exports"]]
    if missing_exp:
        raise RuntimeError(f"WASM binary missing required exports: {missing_exp}")

    vc = load_module_from_bytes("vc_phase14_core", blobs[PY_CORE_REL], PY_CORE_REL)
    doss = load_json_strict_bytes(blobs[DOSSIERS_REL])
    spub = load_json_strict_bytes(blobs[SPUB_REL])
    model = load_json_strict_bytes(blobs[MODEL_REL])
    oracles = load_json_strict_bytes(blobs[ORACLES_REL])
    formal = load_json_strict_bytes(blobs[FORMAL_REL])
    o2 = next(o for o in oracles["oracles"] if o["id"] == "O2_WILSON_95_BOUNDARY_TABLE")
    o3 = next(o for o in oracles["oracles"] if o["id"] == "O3_FNV1A64_AND_SPLITMIX64_SEAL")
    wilson_pairs = [(int(c["passes"]), int(c["attempts"])) for c in o2["cases"]] + [
        (int(p[0]), int(p[1])) for p in formal["wilson_binary32_vs_rational_boundary"]["disagreement_pairs_k_n"]
    ]

    fnv_cases = [{"id": c["id"], "input": c["identifier"], "expected": c["expected_hex"]} for c in o3["fnv1a64_identifier_vectors"]]
    sm_cases = [{"id": c["id"], "seed_hex": c["input_hex"], "expected": c["expected_hex"]} for c in o3["splitmix64_vectors"]]
    bad_trees = [
        {"num_nodes": 2, "si": [0, 0], "sc": [0.0, 0.0], "lc": [1, 0], "rc": [1, 0], "bw": [0.0, 0.0]},
        {"num_nodes": 4, "si": [0, 1, 2, -1], "sc": [0.0] * 4, "lc": [1, 3, 3, -1], "rc": [2, 3, 3, -1], "bw": [0.0, 0.0, 0.0, 0.5]},
        {"num_nodes": 3, "si": [-1, 0, 0], "sc": [0.0] * 3, "lc": [-1, 2, 1], "rc": [-1, 2, 1], "bw": [0.0] * 3},
        {"num_nodes": 3, "si": [36, -1, -1], "sc": [0.0] * 3, "lc": [1, -1, -1], "rc": [2, -1, -1], "bw": [0.0, 0.5, -0.5]},
        {"num_nodes": 1, "si": [-1], "sc": [0.0], "lc": [-1], "rc": [-1], "bw": [0.0], "bw_bits": [0x7F800000]},
        {"num_nodes": 0, "si": [], "sc": [], "lc": [], "rc": [], "bw": []},
    ]

    adj_inputs = []
    expected_ids = []
    py_expected = []
    for rec in doss["dossiers"]:
        pr = vc.adjudicate_record(rec, doss["router_model"], doss["pattern_catalog"], legacy_aggregate_s4=True)
        sw = vc.sweep_needles_aho_corasick(rec["source_snippet"], rec["claims"], vc.infer_lang_code(rec.get("file_path", ""), rec.get("language")))
        feats = vc.extract_features_36(rec, sw)
        adj_inputs.append({
            "case_id": rec["case_id"], "model_key": "dossiers", "legacy_agg": 1,
            "num_claims": len(rec["claims"]), "claims_passed": int(sw["passed_count"]),
            "failed_idx": int(sw["failed_index"]), "ambiguous": 1 if sw.get("lexer_ambiguous") else 0,
            "pos_anchor": 1 if vc.positive_anchor_ok(sw["claim_results"]) else 0,
            "static_pol": 1 if vc.static_invariant_polarity_ok(sw["claim_results"]) else 0,
            "has_static": int(rec["has_static_invariant"]), "stage_mask": int(rec["stage_mask"]),
            "repro_p": int(rec["repro_passes"]), "repro_n": int(rec["repro_attempts"]),
            "has_s3": 0, "s3_p": 0, "has_s4": 0, "s4_p": 0,
            "sweep_hex": sw["sweep_digest_hex"], "pat_idx": int(pr["best_pattern_index"]),
            "features": [float(x) for x in feats],
        })
        expected_ids.append(rec["case_id"])
        py_expected.append(pr)
    for c in spub["cases"]:
        rec = c["input"]["record"]
        pr = vc.adjudicate_record(rec, model, [])
        sw = vc.sweep_needles_aho_corasick(rec["source_snippet"], rec["claims"], vc.infer_lang_code(rec.get("file_path", ""), rec.get("language")))
        feats = vc.extract_features_36(rec, sw)
        has_s3 = 1 if rec.get("s3_passes") is not None else 0
        has_s4 = 1 if rec.get("s4_passes") is not None else 0
        adj_inputs.append({
            "case_id": c["id"], "model_key": "v4", "legacy_agg": 0,
            "num_claims": len(rec["claims"]), "claims_passed": int(sw["passed_count"]),
            "failed_idx": int(sw["failed_index"]), "ambiguous": 1 if sw.get("lexer_ambiguous") else 0,
            "pos_anchor": 1 if vc.positive_anchor_ok(sw["claim_results"]) else 0,
            "static_pol": 1 if vc.static_invariant_polarity_ok(sw["claim_results"]) else 0,
            "has_static": int(rec["has_static_invariant"]), "stage_mask": int(rec["stage_mask"]),
            "repro_p": int(rec["repro_passes"]), "repro_n": int(rec["repro_attempts"]),
            "has_s3": has_s3, "s3_p": int(rec["s3_passes"]) if has_s3 else 0,
            "has_s4": has_s4, "s4_p": int(rec["s4_passes"]) if has_s4 else 0,
            "sweep_hex": sw["sweep_digest_hex"], "pat_idx": int(pr["best_pattern_index"]),
            "features": [float(x) for x in feats],
        })
        expected_ids.append(c["id"])
        py_expected.append(pr)

    job = {
        "fnv": fnv_cases, "splitmix": sm_cases, "wilson": wilson_pairs,
        "bad_trees": bad_trees,
        "models": {"dossiers": doss["router_model"], "v4": model},
        "adjudications": adj_inputs,
    }

    with tempfile.TemporaryDirectory(prefix="vc-p14-wasm-") as td:
        tdir = Path(td)
        runner_tmp = tdir / "eval_phase14_wasm.mjs"
        runner_tmp.write_bytes(wasm_js_bytes)
        wasm_tmp = tdir / "vericull-zero-cap.wasm"
        wasm_tmp.write_bytes(wasm_bytes)
        bad_wasm = build_minimal_wasm_with_import()
        bad_meta = parse_wasm_binary(bad_wasm)
        bad_wasm_path = tdir / "bad_import.wasm"
        bad_wasm_path.write_bytes(bad_wasm)
        env = {**os.environ, "TMPDIR": str(tdir)}

        # Increment executions_started ONLY right before launching Node (after all temp file I/O succeeds).
        if exec_state is not None:
            exec_state["executions_started"] = 1
        rp = subprocess.run([node, str(runner_tmp), str(wasm_tmp)], input=json.dumps(job), capture_output=True, text=True, env=env, timeout=60)
        if rp.returncode != 0 or rp.stderr != "":
            raise RuntimeError(sanitize_error_text(f"eval_phase14_wasm.mjs failed rc={rp.returncode}: {rp.stderr.strip()}"))
        wres = load_json_strict_bytes(rp.stdout.strip().encode("utf-8"))
        if not isinstance(wres, dict) or wres.get("ok") is not True:
            raise RuntimeError("eval_phase14_wasm.mjs returned invalid response object")

        # NC-P14-1: minimal WASM with 1 host import must fail BOTH parser and empty-object Node runner
        bad_node = subprocess.run([node, str(runner_tmp), str(bad_wasm_path)], input="{}", capture_output=True, text=True, env=env, timeout=30)
        bad_node_ok = False
        if bad_node.returncode == 1 and bad_node.stderr == "":
            try:
                bn_doc = load_json_strict_bytes(bad_node.stdout.strip().encode("utf-8"))
                bad_node_ok = (isinstance(bn_doc, dict) and bn_doc.get("ok") is False)
            except Exception:
                bad_node_ok = False
        nc1_caught = (bad_meta["import_count"] == 1 and bad_meta["import_section_present"] is True and bad_node_ok)

    fnv_got = wres.get("fnv")
    sm_got = wres.get("splitmix")
    wilson_got = wres.get("wilson")
    if not isinstance(fnv_got, list) or len(fnv_got) != len(fnv_cases):
        raise RuntimeError("WASM fnv output length mismatch")
    if not isinstance(sm_got, list) or len(sm_got) != len(sm_cases):
        raise RuntimeError("WASM splitmix output length mismatch")
    if not isinstance(wilson_got, list) or len(wilson_got) != len(wilson_pairs):
        raise RuntimeError("WASM wilson output length mismatch")

    fnv_divs = sum(1 for got, exp in zip(fnv_got, fnv_cases) if not isinstance(got, dict) or got.get("id") != exp["id"] or got.get("hash_hex") != exp["expected"])
    sm_divs = sum(1 for got, exp in zip(sm_got, sm_cases) if not isinstance(got, dict) or got.get("id") != exp["id"] or got.get("hash_hex") != exp["expected"])
    w_q_divs, w_max_ulp = 0, 0
    for row, (ek, en) in zip(wilson_got, wilson_pairs):
        if not isinstance(row, list) or len(row) != 5:
            w_q_divs += 1
            continue
        k, n, wq, wlo, whi = row
        if k != ek or n != en:
            w_q_divs += 1
            continue
        plo, phi = vc.compute_wilson_ci95_raw(ek, en)
        pq = (en >= 4 and plo >= vc.f32(0.50))
        if wq != pq:
            w_q_divs += 1
        w_max_ulp = max(w_max_ulp, f32_ulp_delta_hex(wlo, f32_hex(plo)), f32_ulp_delta_hex(whi, f32_hex(phi)))

    adj_dec_divs, adj_seal_divs, adj_max_ulp, adj_errs = compare_wasm_adjudications(wres.get("adjudications"), expected_ids, py_expected)
    if adj_errs:
        raise RuntimeError("; ".join(adj_errs))

    # NC-P14-2: flip 1 hex nibble in real WASM adjudication output and pass through shared compare_wasm_adjudications
    tampered_adj = copy.deepcopy(wres["adjudications"])
    s0 = tampered_adj[0]["seal_hex"]
    tampered_adj[0]["seal_hex"] = "0x" + ("0" if s0[2] != "0" else "1") + s0[3:]
    _t_dec, t_seal_divs, _t_ulp, _t_errs = compare_wasm_adjudications(tampered_adj, expected_ids, py_expected)
    nc2_caught = (adj_seal_divs == 0 and t_seal_divs == 1)

    # NC-P14-3: strip SIGSYS control from seccomp witness -> rejected
    bw3 = copy.deepcopy(witness)
    bw3["seccomp_bpf"]["sigsys_negative_controls"][0]["killed_by_sigsys"] = False
    nc3_errs = validate_recorded_p14_witness(bw3)

    # NC-P14-4: inject forbidden syscall 'execve' into seccomp allowlist -> rejected
    bw4 = copy.deepcopy(witness)
    bw4["seccomp_bpf"]["allowlisted_syscalls"].append("execve")
    nc4_errs = validate_recorded_p14_witness(bw4)

    wasm_sec = {
        "verification_mode": "LIVE_ZERO_IMPORT_WASM_INSTANTIATED_WITH_EMPTY_OBJECT_EVERY_RUN",
        "host_os": platform.system(),
        "host_machine": platform.machine(),
        "wasm_path": WASM_BIN_REL,
        "wasm_source_path": WASM_SRC_REL,
        "wasm_runner_path": WASM_JS_REL,
        "wasm_bytes": wasm_meta["bytes"],
        "wasm_sha256": wasm_meta["sha256"],
        "wasm_source_sha256": sha256_bytes(blobs[WASM_SRC_REL]),
        "wasm_runner_sha256": sha256_bytes(wasm_js_bytes),
        "import_section_present": wasm_meta["import_section_present"],
        "import_count": wasm_meta["import_count"],
        "node_runtime_import_count": wres.get("import_count"),
        "export_count": len(wasm_meta["exports"]),
        "fnv_splitmix_checked": len(fnv_cases) + len(sm_cases),
        "fnv_splitmix_divergences": fnv_divs + sm_divs,
        "wilson_pairs_checked": len(wilson_pairs),
        "wilson_quorum_divergences": w_q_divs,
        "wilson_max_ulp": w_max_ulp,
        "vcr02_malformed_rejected": wres.get("vcr02_rejected"),
        "adjudications_checked": len(adj_inputs),
        "adjudication_decision_divergences": adj_dec_divs,
        "adjudication_seal_divergences": adj_seal_divs,
        "adjudication_prob_max_ulp": adj_max_ulp,
        "wasm_adjudication_digest_sha256": sha256_bytes(json.dumps(wres["adjudications"], sort_keys=True, separators=(",", ":")).encode("utf-8")),
    }
    ncs = [
        {"id": EXPECTED_NC_IDS[0], "description": "Synthesize minimal WASM binary importing env.leak() and verify both binary parser and empty-object Node runner reject it", "injected_import_count": bad_meta["import_count"], "node_rc": bad_node.returncode, "caught": nc1_caught},
        {"id": EXPECTED_NC_IDS[1], "description": "Flip 1 hex nibble in live WASM VCVD provenance seal output and verify shared compare_wasm_adjudications comparator catches exactly 1 divergence", "tampered_seal_divergences": t_seal_divs, "caught": nc2_caught},
        {"id": EXPECTED_NC_IDS[2], "description": "Set killed_by_sigsys=false on Linux seccomp socket negative control and verify witness validator fails closed", "error_count": len(nc3_errs), "caught": len(nc3_errs) >= 1},
        {"id": EXPECTED_NC_IDS[3], "description": "Inject forbidden syscall 'execve' into seccomp-bpf allowlist and verify capability policy validator fails closed", "error_count": len(nc4_errs), "caught": len(nc4_errs) >= 1},
    ]
    return wasm_sec, ncs


def verify_trusted_execution_sources(root: Path, in_mem: dict[str, bytes]) -> list[str]:
    """Shared pre-execution authentication for BOTH build_report and verify_all (including
    --allow-unsigned-worktree): verifies vericull/core.py, tools/vericull_zero_cap_wasm.c,
    and tools/eval_phase14_wasm.mjs against independent pinned SHA-256 digests and, whenever
    root != DEFAULT_ROOT, against the trusted installation bytes before any exec or Node call."""
    errs: list[str] = []
    pinned = (
        (PY_CORE_REL, EXPECTED_PY_CORE_SHA256, "pinned immutable core digest"),
        (WASM_SRC_REL, EXPECTED_WASM_SOURCE_SHA256, "pinned provenance SHA-256"),
        (WASM_JS_REL, EXPECTED_WASM_RUNNER_SHA256, "pinned runner SHA-256"),
    )
    for rel, exp_sha, desc in pinned:
        raw, err = _read_once(root, rel, in_mem)
        if err or raw is None:
            errs.append(err or f"missing {rel}")
            continue
        if sha256_bytes(raw) != exp_sha:
            errs.append(f"{rel} digest mismatch vs {desc}")
            continue
        if root != DEFAULT_ROOT:
            t_raw, t_err = _safe_read_file(DEFAULT_ROOT / rel, rel)
            if t_err or t_raw is None or t_raw != raw:
                errs.append(f"{rel} disagrees with trusted installation")
    return errs


def build_report(root: Path, azure_receipt_path: Path) -> dict[str, Any]:
    az_raw, az_err = _safe_read_file(azure_receipt_path, "azure-receipt")
    if az_err or az_raw is None:
        raise RuntimeError(az_err or "unreadable azure receipt")
    witness = sanitize_azure_p14_witness(load_json_strict_bytes(az_raw))
    w_errs = validate_recorded_p14_witness(witness)
    if w_errs:
        raise RuntimeError("invalid Azure P14 witness: " + "; ".join(w_errs))

    in_mem: dict[str, bytes] = {}
    tcb, tcb_errs = collect_tcb_inventory(root, in_mem)
    if tcb_errs:
        raise RuntimeError("TCB inventory failed: " + "; ".join(tcb_errs))

    src_errs = verify_trusted_execution_sources(root, in_mem)
    if src_errs:
        raise RuntimeError("; ".join(src_errs))

    for rel in (WASM_BIN_REL, MODEL_REL, DOSSIERS_REL, SPUB_REL, ORACLES_REL, FORMAL_REL):
        raw, err = _read_once(root, rel, in_mem)
        if err or raw is None:
            raise RuntimeError(err or f"missing {rel}")
    if sha256_bytes(in_mem[WASM_BIN_REL]) != witness["wasm_build_provenance"]["wasm_binary_sha256"]:
        raise RuntimeError("checked-in vericull-zero-cap.wasm SHA-256 differs from Azure build provenance receipt")
    live_wasm_meta = parse_wasm_binary(in_mem[WASM_BIN_REL])
    w_bin_errs = validate_recorded_p14_witness(witness, wasm_meta=live_wasm_meta)
    if w_bin_errs:
        raise RuntimeError("Azure P14 witness disagrees with parsed WASM binary: " + "; ".join(w_bin_errs))

    wasm_sec, ncs = run_live_wasm_replay(in_mem, in_mem[WASM_JS_REL], witness)
    if (
        wasm_sec["import_count"] != 0 or wasm_sec["import_section_present"] is not False
        or wasm_sec["node_runtime_import_count"] != 0
        or wasm_sec["fnv_splitmix_checked"] != 6 or wasm_sec["fnv_splitmix_divergences"] != 0
        or wasm_sec["wilson_pairs_checked"] != 124 or wasm_sec["wilson_quorum_divergences"] != 0
        or wasm_sec["wilson_max_ulp"] > 1
        or wasm_sec["vcr02_malformed_rejected"] != 6
        or wasm_sec["adjudications_checked"] != 77 or wasm_sec["adjudication_decision_divergences"] != 0
        or wasm_sec["adjudication_seal_divergences"] != 0 or wasm_sec["adjudication_prob_max_ulp"] > 1
    ):
        raise RuntimeError(f"live WASM replay check failed: {wasm_sec}")
    if not all(nc["caught"] for nc in ncs):
        raise RuntimeError(f"P14 negative control failed: {ncs}")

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
        "minimal_tcb_inventory": tcb,
        "recorded_linux_seccomp_bpf_witness": witness,
        "live_zero_cap_wasm_replay": wasm_sec,
        "negative_controls": ncs,
        "scope_boundary": {
            "wasm_zero_capability_scope": "Freestanding WASM32 binary compiled with -nostdlib -fno-builtin and verified to carry 0 WebAssembly imports and no Import section (instantiated with empty {} import object in Node.js), implementing Vericull's mathematical, VC-R02 tree admission, verdict state machine, and 64-bit VCVD seal core. Upstream lexical sweep and VCSF-36 feature extraction are supplied by the verified driver.",
            "seccomp_bpf_scope": "Recorded Linux x86-64 libseccomp SCMP_ACT_KILL_PROCESS execution over unmodified native vericull_adjudicate_402 with 3/3 live kernel SIGSYS (-31) controls (socket, execve, openat).",
        },
        "summary": {
            "tcb_files_inventoried": tcb["file_count"],
            "tcb_external_runtime_dependencies": 0,
            "seccomp_allowlisted_syscalls": len(witness["seccomp_bpf"]["allowlisted_syscalls"]),
            "seccomp_sigsys_controls_killed": 3,
            "wasm_import_count": 0,
            "wasm_adjudications_checked": 77,
            "wasm_wilson_pairs_checked": 124,
            "wasm_vcr02_rejected": 6,
            "wasm_divergences": 0,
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
    wasm_raw, wasm_err = _read_once(root, WASM_BIN_REL, in_mem)
    for e in (rep_err, wasm_err):
        if e:
            errs.append(e)
    if errs or rep_raw is None or wasm_raw is None:
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}

    if not allow_unsigned:
        m_errs, _ = verify_signed_manifest_external(
            root, pin_path, in_mem, tuple(sorted(EXPECTED_MANIFEST_BOUND_ARTIFACTS)),
        )
        errs.extend(m_errs)
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}
        for rel in sorted(EXPECTED_MANIFEST_BOUND_ARTIFACTS):
            if rel.endswith(".json"):
                try:
                    load_json_strict_bytes(in_mem[rel])
                except Exception as exc:
                    errs.append(f"invalid strict JSON in bound artifact {rel}: {exc}")
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}
    else:
        for rel in (MERKLE_REL, MANIFEST_REL, DOSSIERS_REL, SPUB_REL, ORACLES_REL, FORMAL_REL):
            _, e = _read_once(root, rel, in_mem)
            if e:
                errs.append(e)
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}

    try:
        merkle_doc = load_json_strict_bytes(in_mem[MERKLE_REL])
        rel_manifest = load_json_strict_bytes(in_mem[MANIFEST_REL])
        rep_doc = load_json_strict_bytes(rep_raw)
    except Exception as exc:
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([f"strict JSON parse error: {exc}"])}

    if not isinstance(merkle_doc, dict) or not isinstance(merkle_doc.get("leaves"), list):
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([f"{MERKLE_REL} missing leaves array"])}
    if not isinstance(rel_manifest, dict):
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([f"{MANIFEST_REL} must be JSON object"])}

    merkle_hashes = {
        lf.get("path"): (lf.get("bytes"), lf.get("file_sha256"))
        for lf in merkle_doc["leaves"]
        if isinstance(lf, dict)
    }
    for rel in MERKLE_AUTH_FILES:
        raw, rerr = _read_once(root, rel, in_mem)
        exp = merkle_hashes.get(rel)
        if (
            rerr or raw is None or not exp
            or not is_exact_int(exp[0]) or not is_hex64(exp[1])
            or len(raw) != exp[0] or sha256_bytes(raw) != exp[1]
        ):
            errs.append(f"{rel} missing or merkle digest mismatch")
    if not errs and sha256_bytes(in_mem[MODEL_REL]) != rel_manifest.get("gbdt_model_sha256"):
        errs.append("model digest mismatch vs manifest")

    errs.extend(verify_trusted_execution_sources(root, in_mem))
    wsrc_raw = in_mem.get(WASM_SRC_REL)
    wjs_raw = in_mem.get(WASM_JS_REL)

    if len(wasm_raw) != EXPECTED_WASM_BINARY_BYTES or sha256_bytes(wasm_raw) != EXPECTED_WASM_BINARY_SHA256:
        errs.append(f"{WASM_BIN_REL} bytes or SHA-256 disagrees with pinned zero-cap WASM binary")
    parsed_wasm_meta: dict[str, Any] | None = None
    try:
        parsed_wasm_meta = parse_wasm_binary(wasm_raw)
    except Exception as exc:
        errs.append(f"{WASM_BIN_REL} binary parse error: {exc}")

    errs.extend(check_decoded_clean(rep_doc, REPORT_REL))
    if not isinstance(rep_doc, dict) or set(rep_doc.keys()) != EXPECTED_REPORT_TOP_KEYS:
        errs.append(f"{REPORT_REL} unexpected top-level keys")
    else:
        if rep_doc.get("schema") != SCHEMA or rep_doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
            errs.append(f"{REPORT_REL} schema or native_source_sha256 mismatch")
        if rep_doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
            errs.append(f"{REPORT_REL} native_source_sha256_formula mismatch")
        if not is_iso_date(rep_doc.get("generated_on")):
            errs.append(f"{REPORT_REL} invalid generated_on date")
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
            or not isinstance(sb.get("wasm_zero_capability_scope"), str) or not sb["wasm_zero_capability_scope"].strip()
            or not isinstance(sb.get("seccomp_bpf_scope"), str) or not sb["seccomp_bpf_scope"].strip()
        ):
            errs.append(f"{REPORT_REL} scope_boundary invalid")
        errs.extend(validate_recorded_p14_witness(rep_doc.get("recorded_linux_seccomp_bpf_witness"), wasm_meta=parsed_wasm_meta))
        st_tcb = rep_doc.get("minimal_tcb_inventory")
        live_tcb, tcb_errs = collect_tcb_inventory(root, in_mem)
        errs.extend(tcb_errs)
        if not isinstance(st_tcb, dict) or set(st_tcb.keys()) != EXPECTED_TCB_KEYS or st_tcb != live_tcb:
            errs.append(f"{REPORT_REL} minimal_tcb_inventory disagrees with live disk")
        st_wasm = rep_doc.get("live_zero_cap_wasm_replay")
        if not isinstance(st_wasm, dict) or set(st_wasm.keys()) != EXPECTED_WASM_REPLAY_KEYS:
            errs.append(f"{REPORT_REL} missing or invalid live_zero_cap_wasm_replay")
        else:
            if st_wasm.get("verification_mode") != "LIVE_ZERO_IMPORT_WASM_INSTANTIATED_WITH_EMPTY_OBJECT_EVERY_RUN":
                errs.append("stored live_zero_cap_wasm_replay.verification_mode mismatch")
            if st_wasm.get("wasm_sha256") != sha256_bytes(wasm_raw) or not is_exact_int(st_wasm.get("wasm_bytes")) or st_wasm["wasm_bytes"] != len(wasm_raw):
                errs.append("stored wasm_sha256 or wasm_bytes disagrees with disk")
            if wsrc_raw is not None and st_wasm.get("wasm_source_sha256") != sha256_bytes(wsrc_raw):
                errs.append("stored wasm_source_sha256 disagrees with disk")
            if wjs_raw is not None and st_wasm.get("wasm_runner_sha256") != sha256_bytes(wjs_raw):
                errs.append("stored wasm_runner_sha256 disagrees with disk")
            if not is_exact_bool(st_wasm.get("import_section_present")) or st_wasm["import_section_present"] is not False:
                errs.append("stored import_section_present must be false")
            if not is_exact_int(st_wasm.get("import_count")) or st_wasm["import_count"] != 0 or not is_exact_int(st_wasm.get("node_runtime_import_count")) or st_wasm["node_runtime_import_count"] != 0:
                errs.append("stored WASM import counts must be 0")
            if (
                not is_exact_int(st_wasm.get("fnv_splitmix_checked")) or st_wasm["fnv_splitmix_checked"] != 6
                or not is_exact_int(st_wasm.get("fnv_splitmix_divergences")) or st_wasm["fnv_splitmix_divergences"] != 0
                or not is_exact_int(st_wasm.get("wilson_pairs_checked")) or st_wasm["wilson_pairs_checked"] != 124
                or not is_exact_int(st_wasm.get("wilson_quorum_divergences")) or st_wasm["wilson_quorum_divergences"] != 0
                or not is_exact_int(st_wasm.get("wilson_max_ulp")) or st_wasm["wilson_max_ulp"] < 0 or st_wasm["wilson_max_ulp"] > 1
                or not is_exact_int(st_wasm.get("vcr02_malformed_rejected")) or st_wasm["vcr02_malformed_rejected"] != 6
                or not is_exact_int(st_wasm.get("adjudications_checked")) or st_wasm["adjudications_checked"] != 77
                or not is_exact_int(st_wasm.get("adjudication_decision_divergences")) or st_wasm["adjudication_decision_divergences"] != 0
                or not is_exact_int(st_wasm.get("adjudication_seal_divergences")) or st_wasm["adjudication_seal_divergences"] != 0
                or not is_exact_int(st_wasm.get("adjudication_prob_max_ulp")) or st_wasm["adjudication_prob_max_ulp"] < 0 or st_wasm["adjudication_prob_max_ulp"] > 1
            ):
                errs.append("stored live_zero_cap_wasm_replay counts or ULP bounds invalid")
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
            for sk, sv in (
                ("tcb_files_inventoried", len(TCB_FILES)),
                ("tcb_external_runtime_dependencies", 0),
                ("seccomp_allowlisted_syscalls", len(EXPECTED_SECCOMP_ALLOWLIST)),
                ("seccomp_sigsys_controls_killed", 3),
                ("wasm_import_count", 0),
                ("wasm_adjudications_checked", 77),
                ("wasm_wilson_pairs_checked", 124),
                ("wasm_vcr02_rejected", 6),
                ("wasm_divergences", 0),
                ("negative_controls_caught", len(EXPECTED_NC_IDS)),
                ("negative_controls_total", len(EXPECTED_NC_IDS)),
            ):
                if not is_exact_int(summ.get(sk)) or summ.get(sk) != sv:
                    errs.append(f"{REPORT_REL} summary.{sk} must be integer {sv}")

    if errs or wjs_raw is None:
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}

    exec_state = {"executions_started": 0}
    try:
        wasm_sec, live_ncs = run_live_wasm_replay(
            in_mem, wjs_raw, rep_doc["recorded_linux_seccomp_bpf_witness"], exec_state=exec_state,
        )
        if (
            wasm_sec["import_count"] != 0
            or wasm_sec["import_section_present"] is not False
            or wasm_sec["node_runtime_import_count"] != 0
            or wasm_sec["fnv_splitmix_checked"] != 6
            or wasm_sec["fnv_splitmix_divergences"] != 0
            or wasm_sec["wilson_pairs_checked"] != 124
            or wasm_sec["wilson_quorum_divergences"] != 0
            or wasm_sec["wilson_max_ulp"] > 1
            or wasm_sec["adjudications_checked"] != 77
            or wasm_sec["adjudication_decision_divergences"] != 0
            or wasm_sec["adjudication_seal_divergences"] != 0
            or wasm_sec["adjudication_prob_max_ulp"] > 1
            or wasm_sec["vcr02_malformed_rejected"] != 6
        ):
            errs.append(f"live WASM replay failed: {wasm_sec}")
        if wasm_sec["wasm_adjudication_digest_sha256"] != rep_doc["live_zero_cap_wasm_replay"].get("wasm_adjudication_digest_sha256"):
            errs.append("live wasm_adjudication_digest_sha256 differs from stored report")
        if not all(is_exact_bool(nc.get("caught")) and nc["caught"] is True for nc in live_ncs):
            errs.append(f"live negative controls failed: {live_ncs}")
    except Exception as exc:
        errs.append(f"Phase 2 execution error: {exc}")

    if errs:
        return {"verify": "FAIL", "executions_started": exec_state["executions_started"], "errors": sanitize_errors(errs)}

    total_live_divs = (
        int(wasm_sec["fnv_splitmix_divergences"])
        + int(wasm_sec["wilson_quorum_divergences"])
        + int(wasm_sec["adjudication_decision_divergences"])
        + int(wasm_sec["adjudication_seal_divergences"])
    )
    return {
        "verify": "ok",
        "executions_started": exec_state["executions_started"],
        "manifest_authenticated": (not allow_unsigned),
        "wasm_import_count": wasm_sec["import_count"],
        "wasm_fnv_splitmix_checked": wasm_sec["fnv_splitmix_checked"],
        "wasm_adjudications_checked": wasm_sec["adjudications_checked"],
        "wasm_wilson_pairs_checked": wasm_sec["wilson_pairs_checked"],
        "wasm_wilson_max_ulp": wasm_sec["wilson_max_ulp"],
        "wasm_vcr02_rejected": wasm_sec["vcr02_malformed_rejected"],
        "wasm_divergences": total_live_divs,
        "seccomp_sigsys_controls_killed": len(rep_doc["recorded_linux_seccomp_bpf_witness"]["seccomp_bpf"]["sigsys_negative_controls"]),
        "negative_controls_caught": sum(1 for nc in live_ncs if nc.get("caught") is True),
        "report_sha256": sha256_bytes(rep_raw),
    }


class _SanitizedArgumentParser(argparse.ArgumentParser):
    def error(self, _message: str) -> None:
        raise ValueError("invalid_cli_arguments")


def main(argv: list[str]) -> int:
    ap = _SanitizedArgumentParser(prog="run_phase14_capability_pinning.py")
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
            print(json.dumps({"error": "FAIL-CLOSED: build mode mutates signed Phase 14 artifacts; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"}, sort_keys=True))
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
