#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Formal verification and sanitizer boundary runner for Vericull v4.0.0 (Phase 6 upgraded).

Executes four mechanized verification layers plus 13 intentional fault-injection negative
controls (4 CBMC targeted assertion-ID controls with 0 .unwind. failures, 7 Z3 falsified-axiom
controls, and 2 unmodified-C++17 temp-copy ASan/UBSan controls):
  1. Bidirectional normalized function-body sync check between unmodified native/vericull_core.cpp
     and tests/formal/harness_abi_and_bounds.c across 6 live functions: has_bytes, claim_hint_lang,
     effective_lang, js_line_terminator_len, skip_line_splices, and static_invariant_polarity_ok.
  2. CBMC 6.11.0 (--json-ui --unwind 10 --unwinding-assertions) bounded model checking over
     unmodified include/vericull_core.h and the 6 normalized-equal C11 transcriptions + 4 targeted
     assertion-ID fault controls (each must exit 10, fail the exact expected property IDs, and
     report 0 .unwind. failures).
  3. Z3 5.3.3 SMT-LIB2 universal proofs (-T:60 -memory:2048, process-group killpg) across 7
     theorems + 7 paired falsified-axiom negative controls (every control must return sat).
  4. Unmodified native/vericull_core.cpp compiled under Clang ASan+UBSan
     (-fsanitize=address,undefined -fno-sanitize-recover=undefined -O1 -g) linked against unmodified
     pure C11 tests/formal/asan_boundary_harness.c running 2,048 seeded boundary vectors + 2 live
     temp-copy fault-injection controls (R3-15 reachability removal & claim_hint_lang TEXT bypass),
     PLUS full n=4..100000 boundary audit comparing production binary32 stage_quorum(k, n) against
     exact rational Wilson arithmetic (110/199,994 nearest-boundary disagreements).

Usage:
    python3 -I tools/run_formal_verify.py [--cbmc BIN] [--z3 BIN] [--cxx BIN] [--cc BIN]
    python3 -I tools/run_formal_verify.py --verify
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
CBMC_HARNESS_REL = "tests/formal/harness_abi_and_bounds.c"
Z3_FILE_REL = "tests/formal/z3_invariants.smt2"
ASAN_HARNESS_REL = "tests/formal/asan_boundary_harness.c"
REPORT_REL = "public/audit/formal-verification-report.json"

SCHEMA = "vericull.formal-verification.v1"
GENERATED_ON = "2026-11-23"
NATIVE_SOURCE_SHA256_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")

R3_15_GUARD_SNIPPET = """            if (visited != tree.num_nodes) {
                return -2;
            }"""

CLAIM_HINT_GUARD_SNIPPET = "    return (hint <= VERICULL_LANG_VERILOG) ? hint : VERICULL_LANG_AUTO;"

EXPECTED_SYNC_PAIRS: tuple[tuple[str, str], ...] = (
    ("has_bytes", "vc_has_bytes"),
    ("claim_hint_lang", "vc_claim_hint_lang"),
    ("effective_lang", "vc_effective_lang"),
    ("js_line_terminator_len", "vc_js_line_terminator_len"),
    ("skip_line_splices", "vc_skip_line_splices"),
    ("static_invariant_polarity_ok", "vc_static_invariant_polarity_ok"),
)

CBMC_CONTROL_SPECS: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "NC-CBMC-1-has-bytes-wrap",
        "-DFAULT_INJECT_HAS_BYTES_WRAP",
        "Replaces overflow-free has_bytes with wrapping (pos + n) <= len",
        (
            "check_has_bytes_all_uint32.assertion.1",
            "check_has_bytes_all_uint32.assertion.2",
            "check_has_bytes_all_uint32.assertion.3",
        ),
    ),
    (
        "NC-CBMC-2-claim-hint-text",
        "-DFAULT_INJECT_CLAIM_HINT_TEXT",
        "Relaxes claim_hint_lang upper bound from VERICULL_LANG_VERILOG (6) to VERICULL_LANG_TEXT (7)",
        (
            "check_effective_lang_isolation.assertion.2",
            "check_effective_lang_isolation.assertion.3",
        ),
    ),
    (
        "NC-CBMC-3-polarity-drop-neg-width",
        "-DFAULT_INJECT_POLARITY_DROP_WIDTH",
        "Drops (e - s >= cl->needle_len) width check in static_invariant_polarity_ok",
        (
            "check_static_invariant_polarity.assertion.3",
            "check_static_invariant_polarity.assertion.4",
        ),
    ),
    (
        "NC-CBMC-4-js-lineterm-oob",
        "-DFAULT_INJECT_JS_LINETERM_OOB",
        "Drops has_bytes(limit, k, 3u) guard before buf[k+1..k+2] in js_line_terminator_len",
        (
            "check_js_line_terminator_len.assertion.2",
            "check_js_line_terminator_len.assertion.5",
            "vc_js_line_terminator_len.pointer_dereference.11",
            "vc_js_line_terminator_len.pointer_dereference.12",
            "vc_js_line_terminator_len.pointer_dereference.13",
            "vc_js_line_terminator_len.pointer_dereference.14",
            "vc_js_line_terminator_len.pointer_dereference.15",
            "vc_js_line_terminator_len.pointer_dereference.16",
            "vc_js_line_terminator_len.pointer_dereference.17",
            "vc_js_line_terminator_len.pointer_dereference.18",
            "vc_js_line_terminator_len.pointer_dereference.19",
            "vc_js_line_terminator_len.pointer_dereference.20",
            "vc_js_line_terminator_len.pointer_dereference.21",
            "vc_js_line_terminator_len.pointer_dereference.22",
            "vc_js_line_terminator_len.pointer_dereference.23",
            "vc_js_line_terminator_len.pointer_dereference.24",
        ),
    ),
)

EXPECTED_Z3_THEOREM_IDS: tuple[str, ...] = (
    "N3_has_bytes_no_wrap",
    "VC_R02_action_partition",
    "VC_R04_wilson_quorum_guards",
    "N8_microdollar_exact_int64",
    "N5_lang_isolation",
    "VC_R02_tree_acyclic_depth_bound",
    "ABI402_verdict_dominance_and_ambiguity_hold",
)

EXPECTED_Z3_NC_IDS: tuple[str, ...] = (
    "NC_Z3_1_has_bytes_wrap",
    "NC_Z3_2_action_gap_at_030",
    "NC_Z3_3_wilson_drop_k_le_n_guard",
    "NC_Z3_4_microdollar_13_digits_overflows_int64",
    "NC_Z3_5_lang_isolation_broken",
    "NC_Z3_6_tree_cycle_nontermination",
    "NC_Z3_7_ambiguity_bypass_to_impact",
)

EXPECTED_ASAN_NC_IDS: tuple[str, ...] = (
    "NC-ASAN-1-r3-15-reachability-removed",
    "NC-ASAN-2-claim-hint-text-escalation",
)

WILSON_AUDIT_DRIVER = r"""
#include "vericull_core.cpp"
#include <cmath>
#include <cstdio>
#include <vector>
#include <utility>

int main() {
    std::vector<std::pair<uint32_t, uint32_t>> diffs;
    uint32_t comparisons = 0u;
    for (uint32_t n = 4u; n <= VERICULL_MAX_TRIAL_COUNT; ++n) {
        uint32_t k0 = static_cast<uint32_t>((static_cast<double>(n) + 1.959964 * std::sqrt(static_cast<double>(n))) / 2.0);
        for (uint32_t k = k0; k <= k0 + 1u && k <= n; ++k) {
            long long d = 2LL * static_cast<long long>(k) - static_cast<long long>(n);
            bool exact = (d > 0) && (d * d * 1000000000000LL >= static_cast<long long>(n) * 1959964LL * 1959964LL);
            bool bin32 = stage_quorum(k, n);
            ++comparisons;
            if (bin32 != exact) {
                diffs.push_back({k, n});
            }
        }
    }
    std::printf("{\"comparisons\":%u,\"disagreements\":%zu,\"pairs\":[", comparisons, diffs.size());
    for (size_t i = 0; i < diffs.size(); ++i) {
        if (i) std::printf(",");
        std::printf("[%u,%u]", diffs[i].first, diffs[i].second);
    }
    std::printf("]}\n");
    return 0;
}
"""


class FormalError(RuntimeError):
    pass


def sha256_file(rel: str, root: Path = ROOT) -> str:
    return hashlib.sha256((root / rel).read_bytes()).hexdigest()


def combined_native_source_sha256(root: Path = ROOT) -> str:
    return hashlib.sha256((root / HEADER_REL).read_bytes() + b"\n" + (root / SOURCE_REL).read_bytes()).hexdigest()


def check_decoded_clean(obj: Any, label: str = "report") -> list[str]:
    errs: list[str] = []
    if isinstance(obj, str):
        for mark in FORBIDDEN_PATH_MARKS:
            if mark in obj:
                errs.append(f"{label} contains forbidden build-machine path {mark!r}")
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


def resolve_tool(name: str, override: str | None = None) -> str:
    if override:
        found = shutil.which(override) or (override if Path(override).is_file() else None)
        if not found:
            raise FormalError(f"configured tool not found for {name}: {override}")
        return found
    found = shutil.which(name)
    if not found:
        raise FormalError(f"required tool not found on PATH: {name} (pass --{name.replace('+', 'x')} to override)")
    return found


DEFAULT_CMD_TIMEOUT_S = 120
Z3_TIMEOUT_S = 60
Z3_MEMORY_MB = 2048


def _kill_process_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            return
        time.sleep(0.05)
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def run_cmd(
    cmd: list[str],
    cwd: Path = ROOT,
    timeout_s: int = DEFAULT_CMD_TIMEOUT_S,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        _kill_process_group(proc.pid)
        try:
            proc.communicate(timeout=5)
        except Exception:
            pass
        raise FormalError(f"command timed out after {timeout_s}s and process group was killed: {cmd[0]}") from exc
    except BaseException:
        _kill_process_group(proc.pid)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        raise
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout, stderr)


def tool_version(exe: str, arg: str = "--version") -> str:
    proc = run_cmd([exe, arg])
    out = (proc.stdout or proc.stderr or "").strip().splitlines()
    return out[0].strip() if out else "unknown"


# ---------------------------------------------------------------------------
# Bidirectional normalized function-body sync verification (6 live functions)
# ---------------------------------------------------------------------------
def strip_c_comments(src: str) -> str:
    # Apply C/C++ translation phase-2 backslash-newline line splicing before comment removal.
    src = re.sub(r"\\\r?\n", "", src)
    src = re.sub(r"/\*[\s\S]*?\*/", " ", src)
    src = re.sub(r"//[^\n]*", " ", src)
    return src


def strip_fault_ifdefs(src: str) -> str:
    out: list[str] = []
    lines = src.splitlines()
    state = "NORMAL"
    for ln in lines:
        s = ln.strip()
        if s.startswith("#ifdef FAULT_INJECT_"):
            state = "SKIP_FAULT"
            continue
        if state == "SKIP_FAULT" and s == "#else":
            state = "KEEP_ELSE"
            continue
        if state in ("SKIP_FAULT", "KEEP_ELSE") and s == "#endif":
            state = "NORMAL"
            continue
        if state != "SKIP_FAULT":
            out.append(ln)
    return "\n".join(out)


def extract_function_body(src: str, func_name: str) -> str:
    m = re.search(rf"\b{re.escape(func_name)}\s*\([^)]*\)\s*\{{", src)
    if not m:
        raise FormalError(f"function {func_name!r} not found during sync check")
    start = m.end() - 1
    depth = 0
    for idx in range(start, len(src)):
        ch = src[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return src[start + 1 : idx]
    raise FormalError(f"unterminated body for function {func_name!r}")


_NORM_TOKEN_RE = re.compile(
    r"\s+"
    r"|(?P<tok>"
    r"[A-Za-z_][A-Za-z0-9_]*"
    r"|0[xX][0-9a-fA-F]+[uUlL]*"
    r"|\d+[uUlL]*"
    r"|'(?:\\.|[^'\\])'"
    r"|<<=|>>=|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<|>>|\+\+|--|->|::"
    r"|[!~&|^/%+\-*=<>?:.,;()\[\]{}]"
    r")"
)


def _json_strict_equal(a: Any, b: Any) -> bool:
    """RFC 8259 JSON-type-aware deep equality (distinguishes bool from int/float)."""
    if type(a) is bool or type(b) is bool:
        return type(a) is bool and type(b) is bool and a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_strict_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_json_strict_equal(a[k], b[k]) for k in a)
    return a == b


def normalize_body(body: str, is_c_harness: bool) -> str:
    """Exhaustive C/C++ token normalizer: consumes every character and rejects unrecognized tokens."""
    clean = strip_c_comments(strip_fault_ifdefs(body) if is_c_harness else body)
    if is_c_harness:
        clean = clean.replace("vc_claim_hint_lang", "claim_hint_lang")
        clean = clean.replace("vc_has_bytes", "has_bytes")
        clean = re.sub(r"const\s+VericullClaim\s*\*\s*cl\s*=\s*&claims\[c\];", "const VericullClaim& cl = claims[c];", clean)
        clean = clean.replace("cl->", "cl.")
    clean = re.sub(r"if\s*\(\s*s\s*>\s*e\s*\)\s*\{\s*continue\s*;\s*\}", "if (s > e) continue;", clean)
    tokens: list[str] = []
    pos = 0
    n = len(clean)
    while pos < n:
        m = _NORM_TOKEN_RE.match(clean, pos)
        if m is None:
            raise FormalError(f"unrecognized token in normalize_body at offset {pos}: {clean[pos:pos+16]!r}")
        tok = m.group("tok")
        if tok is not None:
            tokens.append(tok)
        pos = m.end()
    return " ".join(tokens)


def verify_cpp_transcription_sync(
    cpp_path: Path = ROOT / SOURCE_REL,
    harness_path: Path = ROOT / CBMC_HARNESS_REL,
) -> dict[str, Any]:
    cpp = cpp_path.read_text(encoding="utf-8")
    harness = strip_fault_ifdefs(harness_path.read_text(encoding="utf-8"))
    checked: list[dict[str, str]] = []
    for cpp_fn, c_fn in EXPECTED_SYNC_PAIRS:
        cpp_norm = normalize_body(extract_function_body(cpp, cpp_fn), is_c_harness=False)
        c_norm = normalize_body(extract_function_body(harness, c_fn), is_c_harness=True)
        if cpp_norm != c_norm:
            raise FormalError(
                f"normalized body drift between {SOURCE_REL}:{cpp_fn} and {CBMC_HARNESS_REL}:{c_fn}\n"
                f"  cpp: {cpp_norm}\n  c11: {c_norm}"
            )
        checked.append({
            "cpp_function": cpp_fn,
            "c_harness_function": c_fn,
            "normalized_body_sha256": hashlib.sha256(cpp_norm.encode("utf-8")).hexdigest(),
        })
    if cpp.count(R3_15_GUARD_SNIPPET) != 1:
        raise FormalError("R3-15 reachability guard not uniquely present in native/vericull_core.cpp")
    if cpp.count(CLAIM_HINT_GUARD_SNIPPET) != 1:
        raise FormalError("claim_hint_lang guard not uniquely present in native/vericull_core.cpp")
    return {
        "verified": True,
        "method": "bidirectional_normalized_function_body_comparison",
        "functions": checked,
    }


def _parse_cbmc_json_ui(stdout: str) -> tuple[str, list[dict[str, Any]]]:
    try:
        arr = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise FormalError(f"failed to parse CBMC --json-ui output: {exc}") from exc
    if not isinstance(arr, list):
        raise FormalError("CBMC --json-ui root is not a JSON list")
    results: list[dict[str, Any]] = []
    status = "unknown"
    for item in arr:
        if isinstance(item, dict):
            if "result" in item and isinstance(item["result"], list):
                results = item["result"]
            if "cProverStatus" in item and isinstance(item["cProverStatus"], str):
                status = item["cProverStatus"]
    if not results:
        raise FormalError("CBMC --json-ui returned zero property results")
    return status, results


def run_cbmc(cbmc_bin: str) -> dict[str, Any]:
    base_flags = [
        cbmc_bin,
        "--json-ui",
        "-D_FORTIFY_SOURCE=0",
        "-I", str(ROOT / "include"),
        "--bounds-check",
        "--pointer-check",
        "--signed-overflow-check",
        "--div-by-zero-check",
        "--unwind", "10",
        "--unwinding-assertions",
    ]
    main_proc = run_cmd([*base_flags, str(ROOT / CBMC_HARNESS_REL)])
    cprover_status, main_results = _parse_cbmc_json_ui(main_proc.stdout)
    main_failed = sorted(r["property"] for r in main_results if r.get("status") != "SUCCESS")
    main_unwinds = [r for r in main_results if ".unwind." in str(r.get("property", ""))]
    main_unwinds_failed = [r["property"] for r in main_unwinds if r.get("status") != "SUCCESS"]
    if (
        main_proc.returncode != 0
        or cprover_status != "success"
        or len(main_failed) != 0
        or len(main_unwinds) <= 0
        or len(main_unwinds_failed) != 0
    ):
        raise FormalError(
            f"CBMC clean proof failed (rc={main_proc.returncode}, status={cprover_status}, "
            f"failed={main_failed}, unwinds_failed={main_unwinds_failed})"
        )

    nc_rows: list[dict[str, Any]] = []
    for cid, macro, desc, expected_targets in CBMC_CONTROL_SPECS:
        p = run_cmd([*base_flags, macro, str(ROOT / CBMC_HARNESS_REL)])
        nc_status, nc_results = _parse_cbmc_json_ui(p.stdout)
        failed_ids = sorted(str(r["property"]) for r in nc_results if r.get("status") != "SUCCESS")
        failed_unwinds = [pid for pid in failed_ids if ".unwind." in pid]
        expected_sorted = sorted(expected_targets)
        exact_target_hit = (failed_ids == expected_sorted)
        caught = (
            p.returncode == 10
            and nc_status == "failure"
            and len(failed_unwinds) == 0
            and exact_target_hit
        )
        nc_rows.append({
            "id": cid,
            "mutation": desc,
            "expected_exit_code": 10,
            "observed_exit_code": p.returncode,
            "cprover_status": nc_status,
            "expected_target_property_ids": expected_sorted,
            "failed_property_ids": failed_ids,
            "failed_unwind_count": len(failed_unwinds),
            "target_assertion_exact_match": exact_target_hit,
            "caught": caught,
        })
        if not caught:
            raise FormalError(
                f"CBMC targeted fault control {cid} failed validation "
                f"(rc={p.returncode}, status={nc_status}, unwinds_failed={failed_unwinds}, "
                f"got={failed_ids}, expected={expected_sorted})"
            )

    return {
        "status": "PASS",
        "tool": tool_version(cbmc_bin, "--version"),
        "harness": CBMC_HARNESS_REL,
        "harness_sha256": sha256_file(CBMC_HARNESS_REL),
        "header_included_unmodified": HEADER_REL,
        "header_sha256": sha256_file(HEADER_REL),
        "flags": [
            "--json-ui",
            "-D_FORTIFY_SOURCE=0",
            "--bounds-check",
            "--pointer-check",
            "--signed-overflow-check",
            "--div-by-zero-check",
            "--unwind", "10",
            "--unwinding-assertions",
        ],
        "properties_checked": len(main_results),
        "properties_failed": len(main_failed),
        "unwind_properties_checked": len(main_unwinds),
        "unwind_properties_failed": len(main_unwinds_failed),
        "proven_invariants": [
            "C11 ABI 401/402 constants, exact struct size/offsets of VericullLexStats, VericullClaim, VericullReport and VericullReport402, haystack cap <= INT32_MAX, lookahead headroom, binary32 token_count + 2 exactness",
            "has_bytes(len, pos, n) exact equivalence to 64-bit unsigned pos + n <= len for all 2^96 uint32 triples",
            "effective_lang(trusted_mode, claim_hint) isolation: VERICULL_LANG_TEXT (7) reachable iff trusted_mode == 7",
            "js_line_terminator_len(buf, limit, k) memory-safe LF/CR/U+2028/U+2029 lookahead over all symbolic 8-byte buffers with k + ret <= limit",
            "skip_line_splices(buf, hlen, pos) bounded C phase-2 backslash-LF/CRLF splice skipping with monotone bounds pos <= end_pos <= hlen and postcondition termination",
            "static_invariant_polarity_ok (bounded proof over num_claims == 2 and hlen <= VERICULL_MAX_HAYSTACK_LEN) requires both positive and wide negative claims with no unsigned span underflow",
        ],
        "negative_controls": nc_rows,
        "negative_controls_caught": sum(1 for r in nc_rows if r["caught"]),
        "negative_controls_total": len(nc_rows),
    }


def run_z3(z3_bin: str) -> dict[str, Any]:
    proc = run_cmd(
        [z3_bin, f"-T:{Z3_TIMEOUT_S}", f"-memory:{Z3_MEMORY_MB}", str(ROOT / Z3_FILE_REL)],
        timeout_s=Z3_TIMEOUT_S + 30,
    )
    if proc.returncode != 0:
        raise FormalError(f"Z3 exited {proc.returncode}: {proc.stdout[-300:]}{proc.stderr[-300:]}")

    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    proofs: list[dict[str, Any]] = []
    controls: list[dict[str, Any]] = []
    i = 0
    while i < len(lines):
        tag = lines[i]
        if i + 1 >= len(lines):
            raise FormalError(f"Z3 output truncated after {tag}")
        res = lines[i + 1]
        if tag.startswith("PROOF:"):
            pid = tag.split(":", 1)[1]
            ok = res == "unsat"
            proofs.append({"id": pid, "expected": "unsat", "observed": res, "proven": ok})
            if not ok:
                raise FormalError(f"Z3 proof {pid} returned {res}, expected unsat")
            i += 2
        elif tag.startswith("NC:"):
            cid = tag.split(":", 1)[1]
            caught = res == "sat"
            controls.append({"id": cid, "expected": "sat", "observed": res, "caught": caught})
            if not caught:
                raise FormalError(f"Z3 falsified-axiom control {cid} returned {res}, expected sat")
            i += 2
        else:
            raise FormalError(f"unexpected Z3 output line: {tag}")

    if tuple(p["id"] for p in proofs) != EXPECTED_Z3_THEOREM_IDS or tuple(c["id"] for c in controls) != EXPECTED_Z3_NC_IDS:
        raise FormalError(f"Z3 theorem/control IDs mismatch expected 7+7 set")

    return {
        "status": "PASS",
        "tool": tool_version(z3_bin, "--version"),
        "smt2_file": Z3_FILE_REL,
        "smt2_sha256": sha256_file(Z3_FILE_REL),
        "theorems_proven": len(proofs),
        "theorems": proofs,
        "negative_controls": controls,
        "negative_controls_caught": sum(1 for c in controls if c["caught"]),
        "negative_controls_total": len(controls),
    }


def compile_and_run_asan(cxx_bin: str, cc_bin: str, cpp_src: Path, work: Path, tag: str) -> subprocess.CompletedProcess[str]:
    san_flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-O1", "-g"]
    core_obj = work / f"vericull_core_{tag}.o"
    harness_obj = work / f"asan_harness_{tag}.o"
    exe = work / f"asan_harness_{tag}"

    p1 = run_cmd([
        cxx_bin, "-std=c++17", "-ffp-contract=off", "-Wall", "-Wextra", "-Werror",
        *san_flags, "-I", str(ROOT / "include"), "-c", str(cpp_src), "-o", str(core_obj),
    ])
    if p1.returncode != 0:
        raise FormalError(f"ASan C++ compile ({tag}) failed: {p1.stderr[-400:]}")

    p2 = run_cmd([
        cc_bin, "-std=c11", "-Wall", "-Wextra", "-Werror",
        *san_flags, "-I", str(ROOT / "include"), "-c", str(ROOT / ASAN_HARNESS_REL), "-o", str(harness_obj),
    ])
    if p2.returncode != 0:
        raise FormalError(f"ASan C11 harness compile ({tag}) failed: {p2.stderr[-400:]}")

    p3 = run_cmd([cxx_bin, *san_flags, str(core_obj), str(harness_obj), "-o", str(exe)])
    if p3.returncode != 0:
        raise FormalError(f"ASan link ({tag}) failed: {p3.stderr[-400:]}")

    return run_cmd([str(exe)])


def run_wilson_binary32_boundary_audit(cxx_bin: str, work: Path) -> dict[str, Any]:
    drv = work / "wilson_audit.cpp"
    exe = work / "wilson_audit"
    drv.write_text(WILSON_AUDIT_DRIVER, encoding="utf-8")
    p = run_cmd([
        cxx_bin, "-std=c++17", "-O3", "-ffp-contract=off",
        "-I", str(ROOT / "include"), "-I", str(ROOT / "native"),
        str(drv), "-o", str(exe),
    ])
    if p.returncode != 0:
        raise FormalError(f"Wilson boundary audit compile failed: {p.stderr[-400:]}")
    run = run_cmd([str(exe)])
    if run.returncode != 0:
        raise FormalError(f"Wilson boundary audit failed: {run.stderr[-400:]}")
    data = json.loads(run.stdout.strip())
    pairs = data["pairs"]
    pairs_sha = hashlib.sha256(json.dumps(pairs, separators=(",", ":")).encode("ascii")).hexdigest()
    return {
        "n_range": [4, 100000],
        "nearest_boundary_pairs_checked": data["comparisons"],
        "disagreements_count": data["disagreements"],
        "disagreement_pairs_sha256": pairs_sha,
        "disagreement_pairs_k_n": pairs,
        "contract_note": (
            "Production ABI 401/402 enforces deterministic IEEE-754 binary32 arithmetic (wilson_ci95_f32 / stage_quorum) "
            "identical across C++17, Python and JavaScript. Z3 VC_R04_wilson_quorum_guards proves the exact rational "
            "mathematical model separately; the two contracts differ on the recorded boundary pairs due to binary32 rounding."
        ),
    }


def run_asan_and_wilson(cxx_bin: str, cc_bin: str) -> tuple[dict[str, Any], dict[str, Any]]:
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        clean = compile_and_run_asan(cxx_bin, cc_bin, ROOT / SOURCE_REL, work, "unmodified")
        if clean.returncode != 0:
            raise FormalError(f"ASan/UBSan harness failed on unmodified source (rc={clean.returncode}): {clean.stdout}{clean.stderr}")
        parsed = json.loads(clean.stdout.strip().splitlines()[-1])
        if parsed.get("status") != "PASS" or parsed.get("vectors") != 2048 or parsed.get("abi_version") != 402:
            raise FormalError(f"unexpected ASan harness JSON: {parsed}")

        orig_cpp = (ROOT / SOURCE_REL).read_text(encoding="utf-8")
        if orig_cpp.count(R3_15_GUARD_SNIPPET) != 1:
            raise FormalError("R3-15 reachability snippet not uniquely found in native/vericull_core.cpp")
        if orig_cpp.count(CLAIM_HINT_GUARD_SNIPPET) != 1:
            raise FormalError("claim_hint_lang snippet not uniquely found in native/vericull_core.cpp")

        # Control 1: remove R3-15 reachability guard in temp copy of unmodified native/vericull_core.cpp
        mut1_path = work / "vericull_core_r3_15_mutated.cpp"
        mut1_path.write_text(
            orig_cpp.replace(R3_15_GUARD_SNIPPET, "            (void)visited; /* FAULT_INJECT_R3_15_REMOVED */", 1),
            encoding="utf-8",
        )
        mut1 = compile_and_run_asan(cxx_bin, cc_bin, mut1_path, work, "r3_15_fault")
        c1 = (mut1.returncode != 0) and ("R3-15" in mut1.stderr)
        if not c1:
            raise FormalError(f"ASan R3-15 control uncaught (rc={mut1.returncode}, stderr={mut1.stderr[-300:]})")

        # Control 2: relax claim_hint_lang upper bound to VERICULL_LANG_TEXT in temp copy of native/vericull_core.cpp
        mut2_path = work / "vericull_core_hint_text_mutated.cpp"
        mut2_path.write_text(
            orig_cpp.replace(
                CLAIM_HINT_GUARD_SNIPPET,
                "    return (hint <= VERICULL_LANG_TEXT) ? hint : VERICULL_LANG_AUTO; /* FAULT_INJECT */",
                1,
            ),
            encoding="utf-8",
        )
        mut2 = compile_and_run_asan(cxx_bin, cc_bin, mut2_path, work, "hint_text_fault")
        c2 = (mut2.returncode != 0) and ("vericull_selftest_bounds must return 0" in mut2.stderr)
        if not c2:
            raise FormalError(f"ASan claim_hint_lang TEXT control uncaught (rc={mut2.returncode}, stderr={mut2.stderr[-300:]})")

        wilson_audit = run_wilson_binary32_boundary_audit(cxx_bin, work)

    nc_list = [
        {
            "id": "NC-ASAN-1-r3-15-reachability-removed",
            "mutation": "Removes R3-15 full-tree reachability guard (if (visited != tree.num_nodes) return -2;) on a temporary copy of native/vericull_core.cpp",
            "expected": "non-zero exit with R3-15 failure diagnostic",
            "observed_exit_code": mut1.returncode,
            "caught": c1,
        },
        {
            "id": "NC-ASAN-2-claim-hint-text-escalation",
            "mutation": "Relaxes claim_hint_lang upper bound from VERICULL_LANG_VERILOG to VERICULL_LANG_TEXT on a temporary copy of native/vericull_core.cpp",
            "expected": "non-zero exit with vericull_selftest_bounds failure diagnostic",
            "observed_exit_code": mut2.returncode,
            "caught": c2,
        },
    ]

    asan_res = {
        "status": "PASS",
        "compiler": tool_version(cxx_bin, "--version"),
        "source_compiled_unmodified": SOURCE_REL,
        "source_sha256": sha256_file(SOURCE_REL),
        "harness": ASAN_HARNESS_REL,
        "harness_sha256": sha256_file(ASAN_HARNESS_REL),
        "flags": [
            "-std=c++17",
            "-ffp-contract=off",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=undefined",
            "-O1",
            "-g",
        ],
        "seeded_vectors": parsed["vectors"],
        "assertions_checked": parsed["assertions"],
        "abi_version_verified": parsed["abi_version"],
        "asan_ubsan_findings": 0,
        "negative_controls": nc_list,
        "negative_controls_caught": sum(1 for n in nc_list if n["caught"]),
        "negative_controls_total": len(nc_list),
    }
    return asan_res, wilson_audit


def verify_formal_data(report: dict[str, Any], root: Path = ROOT) -> list[str]:
    """Strict field-level self-verifier for formal-verification-report.json (strict int checks,
    0 .unwind. enforcement, exact targeted CBMC assertion-ID match, Z3 7+7, ASan 2 controls)."""
    errs: list[str] = []
    if report.get("schema") != SCHEMA or report.get("generated_on") != GENERATED_ON:
        errs.append("formal report schema or generated_on mismatch")
    if report.get("native_source_sha256") != combined_native_source_sha256(root):
        errs.append("formal report native_source_sha256 mismatch")
    if report.get("native_source_files") != {
        HEADER_REL: sha256_file(HEADER_REL, root),
        SOURCE_REL: sha256_file(SOURCE_REL, root),
    }:
        errs.append("formal report native_source_files sha256 mismatch")
    try:
        live_sync = verify_cpp_transcription_sync(root / SOURCE_REL, root / CBMC_HARNESS_REL)
    except FormalError as exc:
        errs.append(f"live transcription sync failed: {exc}")
        live_sync = None
    if live_sync is not None and report.get("source_transcription_sync") != live_sync:
        errs.append("source_transcription_sync disagrees with live normalized body recomputation")

    cbmc = report.get("cbmc") or {}
    if (
        cbmc.get("status") != "PASS"
        or type(cbmc.get("properties_checked")) is not int
        or cbmc["properties_checked"] <= 0
        or type(cbmc.get("properties_failed")) is not int
        or cbmc["properties_failed"] != 0
        or type(cbmc.get("unwind_properties_checked")) is not int
        or cbmc["unwind_properties_checked"] <= 0
        or type(cbmc.get("unwind_properties_failed")) is not int
        or cbmc["unwind_properties_failed"] != 0
    ):
        errs.append("CBMC clean proof or unwind counts invalid")
    if cbmc.get("harness_sha256") != sha256_file(CBMC_HARNESS_REL, root):
        errs.append("CBMC harness_sha256 mismatch")
    if cbmc.get("header_sha256") != sha256_file(HEADER_REL, root):
        errs.append("CBMC header_sha256 mismatch")
    cbmc_ncs = cbmc.get("negative_controls") or []
    expected_cbmc_by_id = {cid: sorted(targets) for cid, _, _, targets in CBMC_CONTROL_SPECS}
    if tuple(n.get("id") for n in cbmc_ncs) != tuple(cid for cid, _, _, _ in CBMC_CONTROL_SPECS):
        errs.append("CBMC negative control IDs mismatch expected 4 targeted controls")
    for n in cbmc_ncs:
        cid = n.get("id")
        exp_targets = expected_cbmc_by_id.get(cid)
        fids = n.get("failed_property_ids")
        if (
            type(n.get("caught")) is not bool
            or n["caught"] is not True
            or type(n.get("expected_exit_code")) is not int
            or n["expected_exit_code"] != 10
            or type(n.get("observed_exit_code")) is not int
            or n["observed_exit_code"] != 10
            or n.get("cprover_status") != "failure"
            or type(n.get("failed_unwind_count")) is not int
            or n["failed_unwind_count"] != 0
            or type(n.get("target_assertion_exact_match")) is not bool
            or n["target_assertion_exact_match"] is not True
            or not isinstance(fids, list)
            or any(".unwind." in str(x) for x in fids)
            or fids != exp_targets
            or n.get("expected_target_property_ids") != exp_targets
        ):
            errs.append(f"CBMC control {cid} failed strict targeted assertion-ID / 0 .unwind. check")
    if (
        type(cbmc.get("negative_controls_total")) is not int
        or type(cbmc.get("negative_controls_caught")) is not int
        or cbmc["negative_controls_total"] != len(CBMC_CONTROL_SPECS)
        or cbmc["negative_controls_caught"] != len(CBMC_CONTROL_SPECS)
    ):
        errs.append("CBMC negative control counts inconsistent")

    z3 = report.get("z3") or {}
    z3_thms = z3.get("theorems") or []
    z3_ncs = z3.get("negative_controls") or []
    if (
        z3.get("status") != "PASS"
        or type(z3.get("theorems_proven")) is not int
        or z3["theorems_proven"] != len(EXPECTED_Z3_THEOREM_IDS)
        or tuple(t.get("id") for t in z3_thms) != EXPECTED_Z3_THEOREM_IDS
        or not all(t.get("proven") is True and t.get("observed") == "unsat" for t in z3_thms)
        or tuple(c.get("id") for c in z3_ncs) != EXPECTED_Z3_NC_IDS
        or not all(c.get("caught") is True and c.get("observed") == "sat" for c in z3_ncs)
        or z3.get("smt2_sha256") != sha256_file(Z3_FILE_REL, root)
        or type(z3.get("negative_controls_total")) is not int
        or type(z3.get("negative_controls_caught")) is not int
        or z3["negative_controls_total"] != len(EXPECTED_Z3_NC_IDS)
        or z3["negative_controls_caught"] != len(EXPECTED_Z3_NC_IDS)
    ):
        errs.append("Z3 7-theorem / 7-control invariants failed")

    asan = report.get("asan_ubsan_boundary") or {}
    asan_ncs = asan.get("negative_controls") or []
    if (
        asan.get("status") != "PASS"
        or type(asan.get("asan_ubsan_findings")) is not int
        or asan["asan_ubsan_findings"] != 0
        or type(asan.get("seeded_vectors")) is not int
        or asan["seeded_vectors"] != 2048
        or type(asan.get("assertions_checked")) is not int
        or asan["assertions_checked"] <= 0
        or type(asan.get("abi_version_verified")) is not int
        or asan["abi_version_verified"] != 402
        or asan.get("source_sha256") != sha256_file(SOURCE_REL, root)
        or asan.get("harness_sha256") != sha256_file(ASAN_HARNESS_REL, root)
        or tuple(n.get("id") for n in asan_ncs) != EXPECTED_ASAN_NC_IDS
        or not all(n.get("caught") is True and type(n.get("observed_exit_code")) is int and n["observed_exit_code"] != 0 for n in asan_ncs)
        or type(asan.get("negative_controls_total")) is not int
        or type(asan.get("negative_controls_caught")) is not int
        or asan["negative_controls_total"] != len(EXPECTED_ASAN_NC_IDS)
        or asan["negative_controls_caught"] != len(EXPECTED_ASAN_NC_IDS)
    ):
        errs.append("ASan/UBSan or dual unmodified-source fault controls failed")

    wb = report.get("wilson_binary32_vs_rational_boundary") or {}
    wb_pairs = wb.get("disagreement_pairs_k_n")
    if (
        wb.get("n_range") != [4, 100000]
        or type(wb.get("nearest_boundary_pairs_checked")) is not int
        or wb["nearest_boundary_pairs_checked"] != 199994
        or type(wb.get("disagreements_count")) is not int
        or not isinstance(wb_pairs, list)
        or len(wb_pairs) != wb["disagreements_count"]
        or hashlib.sha256(json.dumps(wb_pairs, separators=(",", ":")).encode("ascii")).hexdigest() != wb.get("disagreement_pairs_sha256")
    ):
        errs.append("Wilson binary32 boundary audit inconsistent")

    summary = report.get("summary") or {}
    expected_total = len(CBMC_CONTROL_SPECS) + len(EXPECTED_Z3_NC_IDS) + len(EXPECTED_ASAN_NC_IDS)
    int_sum_checks = {
        "cbmc_properties_checked": cbmc.get("properties_checked"),
        "cbmc_properties_failed": 0,
        "cbmc_unwind_properties_failed": 0,
        "z3_theorems_proven": len(EXPECTED_Z3_THEOREM_IDS),
        "asan_ubsan_vectors": asan.get("seeded_vectors"),
        "asan_ubsan_assertions": asan.get("assertions_checked"),
        "wilson_binary32_vs_rational_disagreements": wb.get("disagreements_count"),
        "negative_controls_total": expected_total,
        "negative_controls_caught": expected_total,
    }
    if summary.get("status") != "PASS" or any(
        type(summary.get(k)) is not int or summary.get(k) != v for k, v in int_sum_checks.items()
    ):
        errs.append("summary disagrees with recomputed formal verification counts")

    errs.extend(check_decoded_clean(report, REPORT_REL))
    return errs


def build_report(cbmc_opt: str | None = None, z3_opt: str | None = None, cxx_opt: str | None = None, cc_opt: str | None = None) -> dict[str, Any]:
    cbmc_bin = resolve_tool("cbmc", cbmc_opt)
    z3_bin = resolve_tool("z3", z3_opt)
    cxx_bin = resolve_tool("c++", cxx_opt)
    cc_bin = resolve_tool("cc", cc_opt)

    sync = verify_cpp_transcription_sync()
    cbmc_res = run_cbmc(cbmc_bin)
    z3_res = run_z3(z3_bin)
    asan_res, wilson_audit = run_asan_and_wilson(cxx_bin, cc_bin)

    total_nc = (
        cbmc_res["negative_controls_total"]
        + z3_res["negative_controls_total"]
        + asan_res["negative_controls_total"]
    )
    caught_nc = (
        cbmc_res["negative_controls_caught"]
        + z3_res["negative_controls_caught"]
        + asan_res["negative_controls_caught"]
    )

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "native_source_sha256": combined_native_source_sha256(),
        "native_source_sha256_formula": NATIVE_SOURCE_SHA256_FORMULA,
        "native_source_files": {
            HEADER_REL: sha256_file(HEADER_REL),
            SOURCE_REL: sha256_file(SOURCE_REL),
        },
        "source_transcription_sync": sync,
        "cbmc": cbmc_res,
        "z3": z3_res,
        "asan_ubsan_boundary": asan_res,
        "wilson_binary32_vs_rational_boundary": wilson_audit,
        "summary": {
            "status": "PASS",
            "cbmc_properties_checked": cbmc_res["properties_checked"],
            "cbmc_properties_failed": cbmc_res["properties_failed"],
            "cbmc_unwind_properties_failed": cbmc_res["unwind_properties_failed"],
            "z3_theorems_proven": z3_res["theorems_proven"],
            "asan_ubsan_vectors": asan_res["seeded_vectors"],
            "asan_ubsan_assertions": asan_res["assertions_checked"],
            "wilson_binary32_vs_rational_disagreements": wilson_audit["disagreements_count"],
            "negative_controls_caught": caught_nc,
            "negative_controls_total": total_nc,
        },
        "scope_and_limitations": [
            "CBMC 6.11.0 (--json-ui --unwind 10 --unwinding-assertions) verifies unmodified include/vericull_core.h directly plus C11 transcriptions of 6 live functions (has_bytes, claim_hint_lang, effective_lang, js_line_terminator_len, skip_line_splices, static_invariant_polarity_ok) verified via bidirectional normalized function-body equality against native/vericull_core.cpp. Bounded proofs cover 8-byte symbolic buffers for js_line_terminator_len and skip_line_splices and num_claims == 2 for static_invariant_polarity_ok. Every targeted fault-injection control fails the exact expected assertion/pointer-dereference property IDs with 0 .unwind. failures. Apple libc++ STL templates (<vector>, <cmath>) and C++17 lambda exception guards in native/vericull_core.cpp remain outside CBMC's C++ parser (LIM-05).",
            "Z3 5.3.3 (-T:60 -memory:2048, killpg) proves 7 universal mathematical, bitvector, DAG-termination, and ABI-402 verdict-dominance theorems with 7 paired falsified-axiom controls. VC_R04_wilson_quorum_guards proves the exact rational Wilson model separately from production ABI binary32 wilson_ci95_f32 (110/199,994 nearest-boundary disagreements for n in 4..100000, LIM-07). N8_microdollar_exact_int64 proves int64 range and order isomorphism over normalized (int_part, frac_part) pairs.",
            "Clang ASan+UBSan compiles and executes completely unmodified native/vericull_core.cpp linked against unmodified tests/formal/asan_boundary_harness.c over 2,048 deterministic seeded boundary vectors (21,232 assertions) plus 2 live temp-copy fault-injection controls (R3-15 reachability removal and claim_hint_lang TEXT bypass). Bounded dynamic sanitization demonstrates zero crashes or UB on those inputs and is not an unbounded soundness proof of the full C++17 lexer or Aho-Corasick automaton.",
        ],
    }

    errs = verify_formal_data(report)
    if errs:
        raise FormalError("self-verification failed: " + "; ".join(errs))
    return report


def render(report: dict[str, Any]) -> bytes:
    return (json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--cbmc", default=None)
    ap.add_argument("--z3", default=None)
    ap.add_argument("--cxx", default=None)
    ap.add_argument("--cc", default=None)
    args = ap.parse_args(argv)
    if not args.verify and os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise FormalError(
            "FAIL-CLOSED: writing public/audit/formal-verification-report.json mutates a signed v4.0.x artifact; "
            "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
        )

    report = build_report(args.cbmc, args.z3, args.cxx, args.cc)
    data = render(report)
    out = ROOT / REPORT_REL
    summary = {
        **report["summary"],
        "report_sha256": hashlib.sha256(data).hexdigest(),
    }
    if args.verify:
        if not out.exists():
            print(json.dumps({"verify": "MISSING", **summary}))
            return 1
        stored = out.read_bytes()
        stored_doc = json.loads(stored.decode("utf-8"))
        stored_errs = verify_formal_data(stored_doc)
        if stored_errs:
            print(json.dumps({"verify": "INVALID_STORED", "errors": stored_errs, **summary}))
            return 1
        same_tools = (
            (stored_doc.get("cbmc") or {}).get("tool") == report["cbmc"]["tool"]
            and (stored_doc.get("z3") or {}).get("tool") == report["z3"]["tool"]
            and (stored_doc.get("asan_ubsan_boundary") or {}).get("compiler") == report["asan_ubsan_boundary"]["compiler"]
        )
        if same_tools:
            ok = (stored == data)
            mode = "exact_bytes"
        else:
            # Cross-toolchain verification: all semantic/proof/control/hash outputs must match verbatim.
            s_norm = json.loads(json.dumps(stored_doc))
            c_norm = json.loads(json.dumps(report))
            for doc in (s_norm, c_norm):
                doc["cbmc"].pop("tool", None)
                doc["z3"].pop("tool", None)
                doc["asan_ubsan_boundary"].pop("compiler", None)
            ok = _json_strict_equal(s_norm, c_norm)
            mode = "cross_toolchain_semantic"
        print(json.dumps({"verify": "ok" if ok else "MISMATCH", "verify_mode": mode, **summary}))
        return 0 if ok else 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    print(json.dumps({"written": REPORT_REL, **summary}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except FormalError as exc:
        print(json.dumps({"error": str(exc)}))
        sys.exit(2)
