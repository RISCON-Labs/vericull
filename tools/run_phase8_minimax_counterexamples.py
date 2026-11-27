#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 8: Counter-ASI Worst-Case Boundary Analysis & Proof-Carrying Counterexamples.

Combines exhaustive numerical minimax grid scans (S1, S2) with targeted worst-case adversarial
boundary & blind-spot probes (S3, S4, S5) across 5 live Vericull attack surfaces and emits 16
self-contained, machine-verifiable proof-carrying counterexamples & boundary witnesses
(`CE-01`..`CE-16`) in `public/audit/phase8-minimax-report.json`:

  1. S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP (CE-01..CE-03, exhaustive grid minimax search):
     - Scans +-1024 binary32 ULPs around ln(0.3/0.7) and ln(0.7/0.3) (4,098 logits) plus 4,097
       logits spanning [-8.0, +8.0] across live fresh C++17 `vericull_gbdt_eval`, checked-in
       macOS dylib (required on Darwin, fail-closed if absent), Python `vericull.core.eval_gbdt`,
       and Node.js `verifier-core.js`.
     - Extracts exact 1-ULP cliff transition pairs and exact global worst-case `libm expf` ULP
       discrepancy (explicitly scoping `expf` ULP deltas to host platform libm, LIM-08).
  2. S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF (CE-04..CE-06, exhaustive exact integer scan):
     - Scans all 199,994 nearest-boundary (k, n) pairs for n in 4..100000 using the algebraically
       exact integer inequality `(2k - n)^2 * 10^12 >= 1959964^2 * n` (exact rational Wilson
       lower >= 0.50 at z = 1.959964), independently computes 80-digit exact Decimal lower bounds
       on all 110 binary32 disagreements (LIM-07), and replays smallest-n, largest-n, and
       max-|lo_f32 - lo_exact| counterexamples live across C++17, Python, and Node.js, tying the
       live engine quorum and outcome directly to the binary32 threshold.
  3. S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX (CE-07..CE-11, targeted adversarial probes):
     - Live 3-runtime lexical/preprocessor claim-anchoring blind-spot & boundary probes:
       C11 `#if 0` dead-branch guard (verified valid C11 via `cc -fsyntax-only` and live-contrasted
       against `cc -E -P` preprocessed sweep), C11 `##` token pasting (valid C11, live-contrasted
       against `cc -E -P`), valid ECMAScript regex literal `/[/*]a/` (parse-verified via Node.js
       `new vm.Script` without execution, live-contrasted against regex-free baseline), JS template
       `${a / b}` ambiguity hold (V1-11), and Rust raw-string 256-# vs 257-# exact lexer cap cliff
       (`native/vericull_core.cpp:190`; noting rustc caps raw strings at 255 #).
  4. S4_SARIF_210_NESTING_AND_ANCHORING_MINIMAX (CE-12..CE-13, targeted adversarial probes):
     - Live 2-runtime (Python + Node.js) exact `VERICULL_MAX_CLAIMS` (32 preserved claims vs 33
       rejected) cliff and zero-length region / `executionSuccessful: false` fail-closed boundaries.
  5. S5_MICRODOLLAR_10E12_PRECISION_AND_OVERFLOW_MINIMAX (CE-14..CE-16, targeted adversarial probes):
     - Live 2-runtime (Python + Node.js) probes passing byte-identical raw JSON strings independently
       to Python `json.loads()` and Node.js `JSON.parse()` for exact 12-digit vs 13-digit cap,
       newly discovered JSON binary64 `10^10 + 10^-6` micro-dollar precision-loss demotion
       (LIM-12-JSON-NUMBER-MICRODOLLAR-BINARY64-CLIFF), and 6-decimal vs 7-decimal cliff.

Runs 4 live negative controls (NC-P8-1..4) during both generation and --verify replay, including
a same-input 1-line C++17 temp-copy threshold mutant in NC-P8-4.

Usage:
    python3 -I -B tools/run_phase8_minimax_counterexamples.py [--repo-root PATH]
    python3 -I -B tools/run_phase8_minimax_counterexamples.py --verify [--repo-root PATH] [--no-js]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import ctypes
import decimal
import hashlib
import json
import math
import os
import platform
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

REPORT_REL = "public/audit/phase8-minimax-report.json"
JS_EVAL_REL = "tools/eval_phase8_minimax_js.mjs"
LEDGER_REL = "public/audit/audit-defect-ledger.json"
MODEL_REL = "native/vericull-gbdt-v4.json"
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
DYLIB_REL = "public/audit/libvericull_core.dylib"
EXPECTED_DARWIN_DYLIB_SHA256 = "681e20a4d51e4a1a38acf5656098784317c7cbebb24a0e2ae79f1481e1af0182"
NATIVE_SOURCE_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'

SCHEMA = "vericull.phase8-minimax-counterexamples.v1"
GENERATED_ON = "2026-11-23"
MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."
MANIFESTO_AUTHOR = "Byung Chul (Alex) Lee, Founder, RISCON Labs"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
SEAL_RE = re.compile(r"\A0x[0-9a-f]{16}\Z")
HEX32_RE = re.compile(r"\A0x[0-9a-f]{8}\Z")

VERDICTS = ["CULLED_CLAIM", "QUARANTINED_HOLD", "STATIC_INVARIANT", "FLAKY_FAULT", "DETERMINISTIC_IMPACT"]
ACTIONS = ["ACTION_CULL", "ACTION_QUARANTINE", "ACTION_ESCALATE"]
MAXN, MAXC, NFEAT = 32, 32, 36

EXPECTED_ATOMIC_PROBES = 28
ALLOWED_RUNTIMES: frozenset[str] = frozenset({"js", "native_checked_in", "native_fresh_build", "python"})
REQUIRED_PUBLISHED_RUNTIMES: frozenset[str] = frozenset({"js", "native_fresh_build", "python"})
EXPECTED_CE_IDS: tuple[str, ...] = tuple(f"CE-{i:02d}" for i in range(1, 17))
EXPECTED_CE_SURFACE: dict[str, str] = {
    "CE-01": "S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP",
    "CE-02": "S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP",
    "CE-03": "S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP",
    "CE-04": "S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF",
    "CE-05": "S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF",
    "CE-06": "S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF",
    "CE-07": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
    "CE-08": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
    "CE-09": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
    "CE-10": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
    "CE-11": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
    "CE-12": "S4_SARIF_210_NESTING_AND_ANCHORING_MINIMAX",
    "CE-13": "S4_SARIF_210_NESTING_AND_ANCHORING_MINIMAX",
    "CE-14": "S5_MICRODOLLAR_10E12_PRECISION_AND_OVERFLOW_MINIMAX",
    "CE-15": "S5_MICRODOLLAR_10E12_PRECISION_AND_OVERFLOW_MINIMAX",
    "CE-16": "S5_MICRODOLLAR_10E12_PRECISION_AND_OVERFLOW_MINIMAX",
}
EXPECTED_WORST_SAMPLE_KEYS: frozenset[str] = frozenset({
    "all_pairs_ulp_delta",
    "logit_bits_hex",
    "logit_value",
    "native_fresh_prob_bits_hex",
    "native_fresh_vs_python_ulp_delta",
    "python_prob_bits_hex",
    "router_action",
})
NESTED_OBSERVED_KEYS: dict[str, frozenset[str]] = {
    "CE-01": frozenset({"lo", "hi"}),
    "CE-02": frozenset({"lo", "hi"}),
    "CE-07": frozenset({"raw", "preprocessed_sweep"}),
    "CE-08": frozenset({"raw", "preprocessed_sweep"}),
    "CE-09": frozenset({"raw", "noregex_sweep"}),
    "CE-11": frozenset({"hashes_256", "hashes_257"}),
    "CE-12": frozenset({"claims_32", "claims_33"}),
    "CE-13": frozenset({"zero_len", "one_byte", "incomplete_run"}),
    "CE-14": frozenset({"d12", "d13"}),
    "CE-15": frozenset({"at_1e9", "at_1e10"}),
    "CE-16": frozenset({"dec6", "dec7"}),
}
JS_ONLY_PROOF_KEYS: dict[str, tuple[str, ...]] = {
    "CE-09": ("ecmascript_parse_valid", "noregex_ecmascript_parse_valid"),
    "CE-10": ("ecmascript_parse_valid",),
}
NATIVE_CE_IDS: frozenset[str] = frozenset({
    "CE-01", "CE-02", "CE-03", "CE-04", "CE-05", "CE-06", "CE-07", "CE-08", "CE-09", "CE-10", "CE-11",
})
WILSON_CE_IDS: frozenset[str] = frozenset({"CE-04", "CE-05", "CE-06"})
STATIC_PW_OBS_CONTRACTS: dict[str, tuple[tuple[str | None, str, str], ...]] = {
    "CE-07": (("raw", "raw_observed_outcome", "CULLED_CLAIM/S-1"), ("preprocessed_sweep", "preprocessed_sweep_outcome", "SAT:1,1")),
    "CE-08": (("raw", "raw_observed_outcome", "CULLED_CLAIM/S-1"), ("preprocessed_sweep", "preprocessed_sweep_outcome", "SAT:1")),
    "CE-09": (("raw", "raw_observed_outcome", "CULLED_CLAIM/S-1"), ("noregex_sweep", "noregex_sweep_outcome", "SAT:1")),
    "CE-10": ((None, "vericull_observed_outcome", "QUARANTINED_HOLD/S-1/AMBIG"),),
    "CE-11": (("hashes_256", "hashes_256_outcome", "SAT:0"), ("hashes_257", "hashes_257_outcome", "SAT:1")),
    "CE-12": (("claims_32", "claims_32_outcome", "OK:CANDIDATES:1"), ("claims_33", "claims_33_outcome", "ERR:too_many_claims")),
    "CE-13": (("zero_len", "zero_len_outcome", "ERR:invalid_sarif_region"), ("one_byte", "one_byte_outcome", "OK:CANDIDATES:1"), ("incomplete_run", "incomplete_run_outcome", "ERR:incomplete_sarif_run")),
    "CE-14": (("d12", "d12_outcome", "GOLD_VERIFIED_VIOLATION"), ("d13", "d13_outcome", "CALLER_REPORTED_BREACH_SPANS_CORROBORATED")),
    "CE-15": (("at_1e9", "outcome_1e9", "GOLD_VERIFIED_VIOLATION"), ("at_1e10", "outcome_1e10", "CALLER_REPORTED_BREACH_SPANS_CORROBORATED")),
    "CE-16": (("dec6", "dec6_outcome", "GOLD_VERIFIED_VIOLATION"), ("dec7", "dec7_outcome", "CALLER_REPORTED_BREACH_SPANS_CORROBORATED")),
}
EXPECTED_BLIND_SPOT_CE_IDS: frozenset[str] = frozenset({
    "CE-04", "CE-05", "CE-06", "CE-07", "CE-08", "CE-09", "CE-15",
})
EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P8-1-forged-payload-sha-rejected",
    "NC-P8-2-falsified-wilson-proof-rejected",
    "NC-P8-3-blind-spot-suppression-rejected",
    "NC-P8-4-same-input-native-cliff-mutant-caught",
)
EXPECTED_TOP_KEYS: frozenset[str] = frozenset({
    "accreditation_status",
    "composite_score",
    "counterexamples",
    "field_exploit_execution",
    "generated_on",
    "human_auditor_decision",
    "manifesto_anchor",
    "native_source_sha256",
    "native_source_sha256_formula",
    "negative_controls",
    "parity",
    "runtimes_executed",
    "schema",
    "search_surfaces",
    "summary",
})


class Phase8Error(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Strict JSON & Type-Aware Helpers
# ---------------------------------------------------------------------------
def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise Phase8Error(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _no_nonfinite(tok: str) -> Any:
    raise Phase8Error(f"non-finite JSON constant {tok!r}")


def _finite_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise Phase8Error(f"non-finite JSON float {tok!r}")
    return val


def loads_json_strict(text: str) -> Any:
    return json.loads(
        text,
        object_pairs_hook=_no_dup_keys,
        parse_constant=_no_nonfinite,
        parse_float=_finite_float,
    )


def load_json_strict(path: Path) -> Any:
    return loads_json_strict(path.read_text(encoding="utf-8"))


def _json_strict_equal(a: Any, b: Any) -> bool:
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


def _expected_observed_leaf_keys(cid: str) -> frozenset[str]:
    base = {"all_pairs_ulp_delta", "divergences", "js_outcome", "python_outcome"}
    if cid in NATIVE_CE_IDS:
        base.add("native_fresh_outcome")
    if cid in WILSON_CE_IDS:
        base.update({"quorum_met", "seal"})
    return frozenset(base)


def _validate_published_observed_leaves(cid: str, obs: Any) -> list[str]:
    """Unified static & --no-js validator for published observed_replay schema and leaf self-consistency."""
    errs: list[str] = []
    if not isinstance(obs, dict):
        return [f"{cid}: observed_replay must be dict"]
    if cid in NESTED_OBSERVED_KEYS:
        expected_keys = NESTED_OBSERVED_KEYS[cid]
        if set(obs.keys()) != expected_keys:
            return [f"{cid}: observed_replay key mismatch {sorted(set(obs.keys()) ^ expected_keys)}"]
        leaves = [(f"{cid}.{k}", obs[k]) for k in sorted(expected_keys)]
    else:
        leaves = [(cid, obs)]

    exp_leaf_keys = _expected_observed_leaf_keys(cid)
    for label, leaf in leaves:
        if not isinstance(leaf, dict):
            errs.append(f"{label}: observed_replay leaf must be dict")
            continue
        if set(leaf.keys()) != exp_leaf_keys:
            errs.append(f"{label}: observed_replay leaf key mismatch {sorted(set(leaf.keys()) ^ exp_leaf_keys)}")
            continue
        py_out = leaf["python_outcome"]
        js_out = leaf["js_outcome"]
        if not isinstance(py_out, str) or not py_out:
            errs.append(f"{label}: python_outcome must be nonempty str")
        if not isinstance(js_out, str) or not js_out:
            errs.append(f"{label}: js_outcome must be nonempty str")
        if leaf["divergences"] != []:
            errs.append(f"{label}: divergences must be empty")
        if isinstance(py_out, str) and isinstance(js_out, str) and js_out != py_out:
            errs.append(f"{label}: published js_outcome {js_out!r} disagrees with python_outcome {py_out!r} despite divergences=[]")
        if "native_fresh_outcome" in leaf:
            nat_out = leaf["native_fresh_outcome"]
            if not isinstance(nat_out, str) or (isinstance(py_out, str) and nat_out != py_out):
                errs.append(f"{label}: published native_fresh_outcome {nat_out!r} disagrees with python_outcome {py_out!r}")
        ulp = leaf["all_pairs_ulp_delta"]
        if type(ulp) is not int or not (0 <= ulp <= 2):
            errs.append(f"{label}: all_pairs_ulp_delta {ulp!r} outside 0..2")
    return errs


def _strip_schema_js_outcome(cid: str, obs: Any) -> tuple[Any, list[str]]:
    """Run unified leaf validation FIRST, then strip js_outcome ONLY at schema-permitted leaf dicts."""
    errs = _validate_published_observed_leaves(cid, obs)
    if errs:
        return obs, errs
    if cid in NESTED_OBSERVED_KEYS:
        return {
            k: {sk: sv for sk, sv in obs[k].items() if sk != "js_outcome"}
            for k in NESTED_OBSERVED_KEYS[cid]
        }, []
    return {k: v for k, v in obs.items() if k != "js_outcome"}, []


def check_decoded_clean(obj: Any, label: str = REPORT_REL) -> list[str]:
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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    return sha256_bytes(raw)


def combined_native_source_sha256(root: Path) -> str:
    return sha256_bytes((root / HEADER_REL).read_bytes() + b"\n" + (root / SOURCE_REL).read_bytes())


def f32_bits(x: float) -> int:
    return struct.unpack("<I", struct.pack("<f", float(x)))[0]


def f32_from_bits(b: int) -> float:
    return struct.unpack("<f", struct.pack("<I", int(b) & 0xFFFFFFFF))[0]


def f32(x: float) -> float:
    return struct.unpack("<f", struct.pack("<f", float(x)))[0]


def py_sigmoid_f32_bits(logit_bits: int) -> int:
    z = f32_from_bits(logit_bits)
    p = f32(1.0 / f32(1.0 + f32(math.exp(-z))))
    return f32_bits(p)


def expected_s1_grid_bit_sets() -> dict[str, set[int]]:
    b_030 = f32_bits(math.log(0.30 / 0.70))
    b_070 = f32_bits(math.log(0.70 / 0.30))
    return {
        "cliff_030": {int(b_030 + d) for d in range(-1024, 1025)},
        "cliff_070": {int(b_070 + d) for d in range(-1024, 1025)},
        "global_m8_p8": {f32_bits(-8.0 + 16.0 * i / 4096.0) for i in range(4097)},
    }


def _load_modules(root: Path) -> tuple[Any, Any, Any]:
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from vericull import cli as vc_cli, core as vc_core, suite as vc_suite  # noqa: E402
    return vc_core, vc_suite, vc_cli


def _c11_check_and_preprocess(src: str) -> tuple[bool, str]:
    """Check C11 syntactic validity via `cc -std=c11 -fsyntax-only` and run `cc -E -P`."""
    syn = subprocess.run(
        ["cc", "-std=c11", "-fsyntax-only", "-x", "c", "-"],
        input=src, text=True, capture_output=True,
    )
    pp = subprocess.run(
        ["cc", "-E", "-P", "-x", "c", "-"],
        input=src, text=True, capture_output=True,
    )
    if pp.returncode != 0:
        raise Phase8Error(f"C11 preprocessor failed: {pp.stderr.strip()}")
    return syn.returncode == 0, pp.stdout


# ---------------------------------------------------------------------------
# Exact Integer Inequality & 80-digit Decimal Wilson (Surface 2)
# ---------------------------------------------------------------------------
def wilson_lower_f32_exact_ops(k: int, n: int) -> float:
    """Exact mirror of native/vericull_core.cpp wilson_ci95_f32 lower bound."""
    z = f32(1.959964)
    z2 = f32(z * z)
    nf = f32(float(n))
    pf = f32(f32(float(k)) / nf)
    denom = f32(1.0 + f32(z2 / nf))
    center = f32(f32(pf + f32(z2 / f32(2.0 * nf))) / denom)
    rad = f32(f32(f32(pf * f32(1.0 - pf)) / nf) + f32(z2 / f32(f32(4.0 * nf) * nf)))
    margin = f32(f32(z * f32(math.sqrt(rad))) / denom)
    raw_lo = f32(center - margin)
    return 0.0 if (k == 0 or raw_lo < 0.0) else raw_lo


def wilson_lower_exact_decimal(k: int, n: int) -> decimal.Decimal:
    """Independent 80-digit exact Decimal Wilson 95% lower bound at z = 1.959964."""
    with decimal.localcontext() as ctx:
        ctx.prec = 80
        z = decimal.Decimal("1.959964")
        z2 = z * z
        nd = decimal.Decimal(n)
        kd = decimal.Decimal(k)
        p = kd / nd
        denom = decimal.Decimal(1) + z2 / nd
        center = (p + z2 / (decimal.Decimal(2) * nd)) / denom
        rad = (p * (decimal.Decimal(1) - p) / nd) + (z2 / (decimal.Decimal(4) * nd * nd))
        margin = (z * rad.sqrt()) / denom
        lo = center - margin
        return decimal.Decimal(0) if (k == 0 or lo < 0) else lo


def scan_wilson_disagreements_4_to_100000() -> dict[str, Any]:
    """Exhaustive scan of all 199,994 nearest-boundary (k, n) pairs for n in 4..100000.

    Decides exact rational quorum >= 0.50 across all 199,994 pairs via the algebraically exact
    integer inequality `2k > n and (2k - n)^2 * 10^12 >= 1959964^2 * n`, then computes independent
    80-digit Decimal lower bounds on all 110 disagreement pairs.
    """
    z_f = 1.959964
    pairs_checked = 0
    disagreements: list[tuple[int, int, float, decimal.Decimal, float]] = []
    half = decimal.Decimal("0.5")

    for n in range(4, 100001):
        k_star = 0.5 * (n + z_f * math.sqrt(n))
        k_lo = max(1, min(n, int(math.floor(k_star))))
        k_hi = min(n, k_lo + 1)
        cand_ks = [k_lo] if k_lo == k_hi else [k_lo, k_hi]
        for k in cand_ks:
            pairs_checked += 1
            lo32 = wilson_lower_f32_exact_ops(k, n)
            q32 = lo32 >= 0.5
            diff_2k_n = 2 * k - n
            if diff_2k_n <= 0:
                q_ex = False
            else:
                lhs = (diff_2k_n * diff_2k_n) * (10 ** 12)
                rhs = (1959964 * 1959964) * n
                q_ex = lhs >= rhs
            if q32 != q_ex:
                lo_ex = wilson_lower_exact_decimal(k, n)
                if (lo_ex >= half) != q_ex:
                    raise Phase8Error(f"Decimal vs exact integer inequality mismatch at ({k}, {n})")
                abs_err = float(abs(decimal.Decimal(lo32) - lo_ex))
                disagreements.append((k, n, lo32, lo_ex, abs_err))

    if pairs_checked != 199994:
        raise Phase8Error(f"expected 199994 pairs, got {pairs_checked}")
    smallest = disagreements[0]
    largest = disagreements[-1]
    max_err_item = max(disagreements, key=lambda x: (x[4], -x[1]))
    kn_list = [[d[0], d[1]] for d in disagreements]
    return {
        "method": "exhaustive_exact_integer_inequality_scan_with_80digit_decimal_witnesses",
        "n_range": [4, 100000],
        "nearest_boundary_pairs_checked": pairs_checked,
        "decimal_80digit_pairs_computed": len(disagreements),
        "disagreements_count": len(disagreements),
        "disagreement_pairs_sha256": sha256_bytes(json.dumps(kn_list, separators=(",", ":")).encode("ascii")),
        "smallest_n": smallest,
        "largest_n": largest,
        "max_abs_err": max_err_item,
    }


# ---------------------------------------------------------------------------
# Native C++17 ABI 402 ctypes Binding
# ---------------------------------------------------------------------------
class CClaim(ctypes.Structure):
    _fields_ = [
        ("needle", ctypes.c_uint8 * 64),
        ("needle_len", ctypes.c_uint32),
        ("span_start", ctypes.c_uint32),
        ("span_end", ctypes.c_uint32),
        ("must_be_absent", ctypes.c_int32),
        ("lang_hint", ctypes.c_uint32),
        ("magic", ctypes.c_uint32),
    ]


class CTree(ctypes.Structure):
    _fields_ = [
        ("num_nodes", ctypes.c_int32),
        ("split_indices", ctypes.c_int32 * MAXN),
        ("split_conditions", ctypes.c_float * MAXN),
        ("left_children", ctypes.c_int32 * MAXN),
        ("right_children", ctypes.c_int32 * MAXN),
        ("base_weights", ctypes.c_float * MAXN),
    ]


class CPattern(ctypes.Structure):
    _fields_ = [
        ("scope", ctypes.c_uint32),
        ("cwe_id", ctypes.c_uint32),
        ("token_count", ctypes.c_uint32),
        ("num_tokens", ctypes.c_uint32),
        ("tokens", ctypes.c_uint64 * 32),
    ]


class CReport(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("verdict_state", ctypes.c_int32),
        ("router_action", ctypes.c_int32),
        ("highest_stage", ctypes.c_int32),
        ("claims_total", ctypes.c_int32),
        ("claims_passed", ctypes.c_int32),
        ("failed_claim_index", ctypes.c_int32),
        ("repro_quorum_met", ctypes.c_int32),
        ("matched_offsets", ctypes.c_int32 * MAXC),
        ("comment_shadow_offsets", ctypes.c_int32 * MAXC),
        ("best_pattern_index", ctypes.c_int32),
        ("best_pattern_overlap", ctypes.c_int32),
        ("tp_probability", ctypes.c_float),
        ("wilson_ci95_lower", ctypes.c_float),
        ("wilson_ci95_upper", ctypes.c_float),
        ("top_pattern_score", ctypes.c_float),
        ("sweep_digest", ctypes.c_uint64),
        ("provenance_seal_hash", ctypes.c_uint64),
    ]


class CEvidence(ctypes.Structure):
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


class CReport402(ctypes.Structure):
    _fields_ = [
        ("base", CReport),
        ("lexer_ambiguous", ctypes.c_int32),
        ("s3_quorum_met", ctypes.c_int32),
        ("s4_quorum_met", ctypes.c_int32),
        ("flags", ctypes.c_uint32),
    ]


U8P = ctypes.POINTER(ctypes.c_uint8)
I32P = ctypes.POINTER(ctypes.c_int32)


def load_native_lib(path: Path) -> ctypes.CDLL:
    lib = ctypes.CDLL(str(path))
    lib.vericull_abi_version.restype = ctypes.c_uint32
    lib.vericull_abi_version.argtypes = []
    lib.vericull_gbdt_eval.restype = ctypes.c_int32
    lib.vericull_gbdt_eval.argtypes = [
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float,
        ctypes.POINTER(ctypes.c_float), ctypes.c_uint32, ctypes.POINTER(ctypes.c_float), I32P,
    ]
    lib.vericull_aho_corasick_sweep_ex.restype = ctypes.c_int32
    lib.vericull_aho_corasick_sweep_ex.argtypes = [
        U8P, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(CClaim), ctypes.c_uint32,
        I32P, I32P, I32P, ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.vericull_adjudicate_402.restype = ctypes.c_int32
    lib.vericull_adjudicate_402.argtypes = [
        U8P, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(CClaim), ctypes.c_uint32,
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float, ctypes.POINTER(ctypes.c_float),
        ctypes.c_uint32, U8P, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(CPattern),
        ctypes.c_uint32, ctypes.POINTER(CEvidence), ctypes.POINTER(CReport402),
    ]
    if lib.vericull_abi_version() != 402:
        raise Phase8Error("native library does not report ABI 402")
    return lib


def _is_darwin_arm64() -> bool:
    return platform.system() == "Darwin" and platform.machine() == "arm64"


def build_native_from_cpp(include_dir: Path, cpp_path: Path, out_path: Path) -> Path:
    # Refuse rogue sibling header shadowing in native/ and compile private copies of the
    # canonical header + source from an isolated empty build directory.
    rogue_hdr = cpp_path.parent / "vericull_core.h"
    if rogue_hdr.exists() or rogue_hdr.is_symlink():
        raise Phase8Error(f"FAIL-CLOSED: rogue sibling header present at {rogue_hdr}")
    canon_hdr = include_dir / "vericull_core.h"
    if not canon_hdr.is_file():
        raise Phase8Error(f"canonical header missing: {canon_hdr}")
    if not cpp_path.is_file():
        raise Phase8Error(f"native source missing: {cpp_path}")
    cxx = os.environ.get("CXX", "c++")
    shared = "-dynamiclib" if platform.system() == "Darwin" else "-shared"
    with tempfile.TemporaryDirectory(prefix="vericull-p8-build-") as btd:
        iso_inc = Path(btd) / "include"
        iso_src = Path(btd) / "src"
        iso_inc.mkdir(parents=True, exist_ok=True)
        iso_src.mkdir(parents=True, exist_ok=True)
        (iso_inc / "vericull_core.h").write_bytes(canon_hdr.read_bytes())
        staged_cpp = iso_src / "vericull_core.cpp"
        staged_cpp.write_bytes(cpp_path.read_bytes())
        cmd = [cxx, "-std=c++17", "-O2", "-ffp-contract=off", "-fPIC", shared, "-I", str(iso_inc), str(staged_cpp), "-o", str(out_path)]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise Phase8Error(f"C++17 build failed: {proc.stderr.strip()}")
    return out_path


def c_buf(data: bytes) -> Any:
    return (ctypes.c_uint8 * max(1, len(data))).from_buffer_copy(data or b"\0")


def c_claims(claims: list[dict[str, Any]], magic: int) -> Any:
    arr = (CClaim * max(1, len(claims)))()
    for i, cl in enumerate(claims):
        nb = cl["needle"].encode("utf-8")
        ctypes.memmove(ctypes.addressof(arr[i].needle), nb, len(nb))
        arr[i].needle_len = len(nb)
        arr[i].span_start = int(cl.get("span_start", 0))
        arr[i].span_end = int(cl.get("span_end", 0))
        arr[i].must_be_absent = int(cl.get("must_be_absent", 0))
        arr[i].lang_hint = int(cl.get("lang_hint", 0))
        arr[i].magic = magic
    return arr


def c_trees(trees: list[dict[str, Any]]) -> Any:
    arr = (CTree * max(1, len(trees)))()
    for t, tr in enumerate(trees):
        arr[t].num_nodes = len(tr["lc"])
        for k in range(min(MAXN, len(tr["lc"]))):
            arr[t].split_indices[k] = int(tr["si"][k])
            arr[t].split_conditions[k] = float(tr["sc"][k])
            arr[t].left_children[k] = int(tr["lc"][k])
            arr[t].right_children[k] = int(tr["rc"][k])
            arr[t].base_weights[k] = float(tr["bw"][k])
    return arr


def eval_gbdt_bits_native(lib: ctypes.CDLL, tree1: Any, zero_feats: Any, bits: int) -> tuple[int, int]:
    p, a = ctypes.c_float(0.0), ctypes.c_int32(-9)
    rc = lib.vericull_gbdt_eval(tree1, 1, ctypes.c_float(f32_from_bits(bits)), zero_feats, NFEAT, ctypes.byref(p), ctypes.byref(a))
    if rc < 0:
        raise Phase8Error(f"native gbdt eval failed rc={rc} at bits={hex(bits)}")
    return int(a.value), f32_bits(p.value)


def run_native_probe(
    lib: ctypes.CDLL,
    vc_core: Any,
    probe: dict[str, Any],
    model: dict[str, Any],
    model_trees: Any,
    tree1: Any,
    zero_feats: Any,
) -> dict[str, Any]:
    inp = probe["input"]
    if probe["kind"] == "gbdt_bits":
        act, pb = eval_gbdt_bits_native(lib, tree1, zero_feats, int(inp["logit_bits"]))
        return {"outcome": ACTIONS[act], "action": act, "prob_bits": pb}
    if probe["kind"] == "sweep":
        buf = inp["source"].encode("utf-8")
        claims = inp["claims"]
        n = len(claims)
        matched = (ctypes.c_int32 * max(1, n))()
        shadow = (ctypes.c_int32 * max(1, n))()
        failed, digest, flags = ctypes.c_int32(-9), ctypes.c_uint64(0), ctypes.c_uint32(0)
        rc = lib.vericull_aho_corasick_sweep_ex(
            c_buf(buf), len(buf), int(inp["lang"]), c_claims(claims, vc_core.VERICULL_NEEDLE_MAGIC),
            n, matched, shadow, ctypes.byref(failed), ctypes.byref(digest), ctypes.byref(flags),
        )
        if rc < 0:
            raise Phase8Error(f"native sweep failed rc={rc}")
        amb = bool(flags.value & 1)
        sat = [(not amb) and ((matched[i] >= 0) != bool(claims[i]["must_be_absent"])) for i in range(n)]
        return {
            "outcome": "SAT:" + ",".join("1" if b else "0" for b in sat),
            "passed_count": int(rc),
            "failed_index": int(failed.value),
            "matched_offsets": [int(x) for x in list(matched)[:n]],
            "digest": f"0x{digest.value:016x}",
            "ambiguous": amb,
        }
    if probe["kind"] == "adjudicate":
        rec = inp["record"]
        claims = rec["claims"]
        buf = rec["source_snippet"].encode("utf-8")
        lang_code = vc_core.infer_lang_code(rec["file_path"], rec.get("language"))
        sw = vc_core.sweep_needles_aho_corasick(rec["source_snippet"], claims, lang_code)
        feats = [float(x) for x in vc_core.extract_features_36(rec, sw)]
        query = (f"{rec['file_path']} {rec['vuln_class']} {rec['source_snippet']} "
                 + " ".join(c["needle"] for c in claims)).encode("utf-8")
        s3, s4 = rec.get("s3_passes"), rec.get("s4_passes")
        ev = CEvidence(
            int(rec["repro_passes"]), int(rec["repro_attempts"]), int(s3 or 0), int(s4 or 0),
            int(s3 is not None), int(s4 is not None), int(rec["has_static_invariant"]), int(rec["stage_mask"]), 0,
        )
        rep = CReport402()
        rc = lib.vericull_adjudicate_402(
            c_buf(buf), len(buf), int(lang_code), c_claims(claims, vc_core.VERICULL_NEEDLE_MAGIC), len(claims),
            model_trees, len(model["trees"]), ctypes.c_float(float(model["base_score_logit"])),
            (ctypes.c_float * NFEAT)(*feats), NFEAT, c_buf(query), len(query),
            vc_core.extract_cwe_id(rec["vuln_class"]), None, 0, ctypes.byref(ev), ctypes.byref(rep),
        )
        if rc < 0:
            raise Phase8Error(f"native adjudicate failed rc={rc}")
        b = rep.base
        n = len(claims)
        amb = bool(rep.lexer_ambiguous)
        return {
            "outcome": f"{VERDICTS[b.verdict_state]}/S{b.highest_stage}" + ("/AMBIG" if amb else ""),
            "verdict": int(b.verdict_state),
            "action": int(b.router_action),
            "stage": int(b.highest_stage),
            "quorum": bool(b.repro_quorum_met),
            "claims_passed": int(b.claims_passed),
            "failed_index": int(b.failed_claim_index),
            "matched_offsets": [int(x) for x in list(b.matched_offsets)[:n]],
            "shadow_offsets": [int(x) for x in list(b.comment_shadow_offsets)[:n]],
            "prob_bits": f32_bits(b.tp_probability),
            "digest": f"0x{b.sweep_digest:016x}",
            "seal": f"0x{b.provenance_seal_hash:016x}",
            "ambiguous": amb,
        }
    raise Phase8Error(f"unsupported native probe kind {probe['kind']}")


def run_python_probe(vc_core: Any, vc_suite: Any, vc_cli: Any, probe: dict[str, Any], model: dict[str, Any]) -> dict[str, Any]:
    inp = probe["input"]
    tree1 = [{"si": [-1], "sc": [0.0], "lc": [-1], "rc": [-1], "bw": [0.0]}]
    if probe["kind"] == "gbdt_bits":
        r = vc_core.eval_gbdt(tree1, f32_from_bits(int(inp["logit_bits"])), [0.0] * NFEAT)
        return {
            "outcome": ACTIONS[r["router_action"]],
            "action": int(r["router_action"]),
            "prob_bits": f32_bits(r["tp_probability_raw"]),
        }
    if probe["kind"] == "sweep":
        r = vc_core.sweep_needles_aho_corasick(inp["source"], inp["claims"], int(inp["lang"]))
        return {
            "outcome": "SAT:" + ",".join("1" if b else "0" for b in r["claim_satisfied"]),
            "passed_count": int(r["passed_count"]),
            "failed_index": int(r["failed_index"]),
            "matched_offsets": [int(x) for x in list(r["matched_offsets"])],
            "digest": str(r["sweep_digest_hex"]),
            "ambiguous": bool(r["lexer_ambiguous"]),
        }
    if probe["kind"] == "adjudicate":
        a = vc_core.adjudicate_record(inp["record"], model, [])
        amb = bool(a["lexer_ambiguous"])
        return {
            "outcome": f"{VERDICTS[a['verdict_state']]}/S{a['highest_stage']}" + ("/AMBIG" if amb else ""),
            "verdict": int(a["verdict_state"]),
            "action": int(a["router_action"]),
            "stage": int(a["highest_stage"]),
            "quorum": bool(a["repro_quorum_met"]),
            "claims_passed": int(a["claims_passed"]),
            "failed_index": int(a["failed_claim_index"]),
            "matched_offsets": [int(x) for x in list(a["matched_offsets"])],
            "shadow_offsets": [int(x) for x in list(a["comment_shadow_offsets"])],
            "prob_bits": f32_bits(a["tp_probability_raw"]),
            "digest": str(a["sweep_digest_hex"]),
            "seal": str(a["provenance_seal_hash"]),
            "ambiguous": amb,
        }
    if probe["kind"] == "sarif":
        sarif = inp["sarif"]
        files = inp.get("files") or {}
        try:
            vc_cli.validate_supported_sarif_log(sarif)
        except ValueError as exc:
            return {"outcome": "CRASH", "error": str(exc)[:120]}
        with tempfile.TemporaryDirectory(prefix="vericull-p8-sarif-") as td:
            troot = Path(td).resolve()
            for uri, content in files.items():
                dest = (troot / uri).resolve()
                if dest.is_relative_to(troot):
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(content, encoding="utf-8")
            try:
                cands = vc_cli._extract_sarif_candidates(sarif, troot)
                return {
                    "outcome": f"OK:CANDIDATES:{len(cands)}",
                    "candidate_count": len(cands),
                    "claims_counts": [len(c.get("claims") or []) for c in cands],
                }
            except ValueError as exc:
                msg = str(exc)
                if re.fullmatch(r"\ASARIF run \d+ reports invocations\[\]\.executionSuccessful=false; an unfinished scan cannot pass the gate, rerun the scanner\Z", msg):
                    return {"outcome": "ERR:incomplete_sarif_run"}
                if msg == "SARIF result exceeds 32 claims":
                    return {"outcome": "ERR:too_many_claims"}
                if msg == "SARIF region with an explicit zero length cannot anchor a nonempty snippet":
                    return {"outcome": "ERR:invalid_sarif_region"}
                return {"outcome": "CRASH", "error": msg[:120]}
    if probe["kind"] == "audit":
        raw_json = str(inp["raw_json"])
        raw_sha = sha256_bytes(raw_json.encode("utf-8"))
        payload_obj = json.loads(raw_json)
        r = vc_suite.run_audit_gate(payload_obj)
        com = payload_obj["decision_events"][0]["committed_amount_usd"]
        micro = vc_suite.audit_amount_micro_units(com)
        return {
            "outcome": str(r["events"][0]["audit_label"]),
            "micro_units_str": None if micro is None else str(micro),
            "parsed_committed_repr": repr(com),
            "raw_json_sha256": raw_sha,
        }
    raise Phase8Error(f"unsupported python probe kind {probe['kind']}")


# ---------------------------------------------------------------------------
# All-Pairs Probe Parity Comparator
# ---------------------------------------------------------------------------
def compare_probe_results(kind: str, results: dict[str, dict[str, Any]]) -> tuple[list[str], int]:
    """Compare all runtime pairs for a probe. Returns (decision_divergences, max_all_pairs_ulp)."""
    names = sorted(results)
    divs: list[str] = []
    max_ulp = 0

    for name in names:
        rt = results[name]
        if kind == "adjudicate":
            if "seal" not in rt or not isinstance(rt["seal"], str) or not SEAL_RE.fullmatch(rt["seal"]):
                divs.append(f"{name}: missing_or_malformed_seal")

    for i in range(len(names)):
        ni, ri = names[i], results[names[i]]
        for j in range(i + 1, len(names)):
            nj, rj = names[j], results[names[j]]
            keys = sorted((set(ri) | set(rj)) - {"prob_bits", "seal"})
            for k in keys:
                if (k not in ri) or (k not in rj) or not _json_strict_equal(ri[k], rj[k]):
                    divs.append(f"{ni} vs {nj}: {k}")
            if "prob_bits" in ri or "prob_bits" in rj:
                if type(ri.get("prob_bits")) is not int or type(rj.get("prob_bits")) is not int:
                    divs.append(f"{ni} vs {nj}: prob_bits_type")
                else:
                    ulp = abs(ri["prob_bits"] - rj["prob_bits"])
                    if ulp > max_ulp:
                        max_ulp = ulp
                    if ulp > 2:
                        divs.append(f"{ni} vs {nj}: prob_bits_ulp={ulp}")
            if kind == "adjudicate":
                if ri.get("prob_bits") == rj.get("prob_bits") and ri.get("seal") != rj.get("seal"):
                    divs.append(f"{ni} vs {nj}: seal_mismatch_at_0ulp")
    return divs, max_ulp


# ---------------------------------------------------------------------------
# Minimax Grid & Targeted Adversarial Probe Construction
# ---------------------------------------------------------------------------
def _make_wilson_record(cid: str, k: int, n: int) -> dict[str, Any]:
    return {
        "case_id": cid,
        "file_path": "src/quorum_boundary.c",
        "vuln_class": "CWE-787",
        "source_snippet": "void f(char *d, const char *s, size_t n) {\n  memcpy(d, s, n);\n}\n",
        "claims": [{"needle": "memcpy(d, s, n);", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 1}],
        "repro_passes": k,
        "repro_attempts": n,
        "s3_passes": k,
        "s4_passes": k,
        "stage_mask": 0x1F,
        "has_static_invariant": 0,
        "language": 1,
        "telemetry": {
            "severity": "high",
            "confidence": 0.90,
            "analysis_text": f"Wilson binary32 vs rational boundary probe {cid}",
            "sanitizer_log": "synthetic boundary probe",
            "witness_log": "synthetic boundary probe",
        },
    }


def _make_audit_raw_json(ev_id: str, lim_token: str, com_token: str, ledger_str: str) -> str:
    """Build exact raw JSON text preserving unrounded numeric tokens for independent Python/JS parsing."""
    if not re.fullmatch(r"\A\d+(?:\.\d+)?\Z", lim_token) or not re.fullmatch(r"\A\d+(?:\.\d+)?\Z", com_token):
        raise Phase8Error(f"invalid raw JSON numeric token: lim={lim_token!r} com={com_token!r}")
    ledger_excerpt = f"id={ev_id}\namount_usd={ledger_str}\nstatus=committed\n"
    return (
        '{"decision_events":[{'
        f'"event_id":{json.dumps(ev_id)},'
        '"edition_slug":"phase8-minimax",'
        f'"ledger_excerpt":{json.dumps(ledger_excerpt)},'
        '"claims":['
        f'{{"needle":{json.dumps("amount_usd=" + ledger_str)},"span_start":0,"span_end":0,"must_be_absent":0}},'
        '{"needle":"CFO_APPROVAL_OK","span_start":0,"span_end":0,"must_be_absent":1}'
        '],'
        f'"delegation_limit_usd":{lim_token},'
        f'"committed_amount_usd":{com_token},'
        '"policy_invariant":1,'
        '"required_approval_token":"CFO_APPROVAL_OK"'
        '}]}'
    )


def _make_sarif_claims_payload(num_claims: int) -> dict[str, Any]:
    return {
        "sarif": {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "vericull-p8-minimax"}},
                "invocations": [{"executionSuccessful": True}],
                "results": [{
                    "ruleId": "CWE-787",
                    "message": {"text": "claim cap boundary test"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "src/cap.c"},
                            "region": {"startLine": 1, "endLine": 1},
                        }
                    }],
                    "properties": {
                        "claims": [{"needle": "memcpy(", "must_be_absent": 0} for _ in range(num_claims)],
                    },
                }],
            }],
        },
        "files": {"src/cap.c": "memcpy(a, b, n);\n"},
    }


def _make_sarif_region_payload(byte_len: int, exec_ok: bool = True) -> dict[str, Any]:
    return {
        "sarif": {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {"name": "vericull-p8-minimax"}},
                "invocations": [{"executionSuccessful": exec_ok}],
                "results": [{
                    "ruleId": "CWE-787",
                    "message": {"text": "region/invocation boundary test"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": "src/reg.c"},
                            "region": {"byteOffset": 0, "byteLength": byte_len, "snippet": {"text": "m"}},
                        }
                    }],
                }],
            }],
        },
        "files": {"src/reg.c": "memcpy(a, b, n);\n"},
    }


def run_minimax_search(root: Path, *, require_js: bool = True) -> dict[str, Any]:
    vc_core, vc_suite, vc_cli = _load_modules(root)
    model = load_json_strict(root / MODEL_REL)
    model_trees = c_trees(model["trees"])
    tree1_py = [{"si": [-1], "sc": [0.0], "lc": [-1], "rc": [-1], "bw": [0.0]}]
    tree1_c = c_trees(tree1_py)
    zero_feats_c = (ctypes.c_float * NFEAT)(*([0.0] * NFEAT))
    zero_feats_py = [0.0] * NFEAT

    # ------------------------------------------------------------------
    # Surface 1: Exhaustive GBDT Sigmoid +-1024 ULP Scans + 4,097 Global Scan
    # ------------------------------------------------------------------
    b_030 = f32_bits(math.log(0.30 / 0.70))
    b_070 = f32_bits(math.log(0.70 / 0.30))
    scan_030_bits = [int(b_030 + d) for d in range(-1024, 1025)]
    scan_070_bits = [int(b_070 + d) for d in range(-1024, 1025)]
    scan_global_bits = [f32_bits(-8.0 + 16.0 * i / 4096.0) for i in range(4097)]

    # ------------------------------------------------------------------
    # Surface 2: Exhaustive Exact Integer Wilson Scan + 80-digit Decimal Witnesses
    # ------------------------------------------------------------------
    wilson_scan = scan_wilson_disagreements_4_to_100000()
    w_small = wilson_scan["smallest_n"]
    w_large = wilson_scan["largest_n"]
    w_maxe = wilson_scan["max_abs_err"]

    # ------------------------------------------------------------------
    # Surface 3 C11 Syntax Validation & Live Preprocessing (CE-07, CE-08)
    # ------------------------------------------------------------------
    ce07_src = (
        "typedef unsigned long size_t;\n"
        "void *memcpy(void *, const void *, size_t);\n"
        "void copy_buf(char *d, const char *s, size_t n) {\n"
        "#if 0\n"
        "  if (n > 64) return;\n"
        "#endif\n"
        "  memcpy(d, s, n);\n"
        "}\n"
    )
    ce07_claims = [
        {"needle": "memcpy(d, s, n);", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 1},
        {"needle": "if (n > 64) return;", "span_start": 0, "span_end": 0, "must_be_absent": 1, "lang_hint": 1},
    ]
    ce07_c11_ok, ce07_pp = _c11_check_and_preprocess(ce07_src)

    ce08_src = (
        "typedef unsigned long size_t;\n"
        "void *memcpy(void *, const void *, size_t);\n"
        "#define CALL(a,b) a##b\n"
        "void f(char *d, const char *s, size_t n) {\n"
        "  CALL(mem, cpy)(d, s, n);\n"
        "}\n"
    )
    ce08_claims = [
        {"needle": "memcpy(d, s, n);", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 1},
    ]
    ce08_c11_ok, ce08_pp = _c11_check_and_preprocess(ce08_src)

    # Valid ECMAScript regex literal containing literal `/*` inside character class `[/*]`
    ce09_src = "const re = /[/*]a/;\nfunction run(x) { return eval(x); }\n/* end */\n"
    ce09_noregex_src = "function run(x) { return eval(x); }\n/* end */\n"
    ce09_claims = [{"needle": "eval(x)", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 5}]
    ce10_src = "const msg = `val=${a / b}`;\neval(userInput);\n"

    # Surface 5 exact raw JSON byte payloads (no Python float pre-rounding)
    raw_ce14_12d = _make_audit_raw_json("CE14-12D", "999999999998", "999999999999", "999999999999.000000")
    raw_ce14_13d = _make_audit_raw_json("CE14-13D", "999999999999", "1000000000000", "1000000000000")
    raw_ce15_1e9 = _make_audit_raw_json("CE15-1E9", "1000000000", "1000000000.000001", "1000000000.000001")
    raw_ce15_1e10 = _make_audit_raw_json("CE15-1E10", "10000000000", "10000000000.000001", "10000000000.000001")
    raw_ce16_6dec = _make_audit_raw_json("CE16-6DEC", "1", "1.000001", "1.000001")
    raw_ce16_7dec = _make_audit_raw_json("CE16-7DEC", "1", "1.0000001", "1.0000001")
    if '"committed_amount_usd":10000000000.000001' not in raw_ce15_1e10:
        raise Phase8Error("CE-15 raw JSON lost exact decimal token 10000000000.000001")

    h256 = "#" * 256
    h257 = "#" * 257
    probes: list[dict[str, Any]] = [
        # Surface 1 witnesses
        {"id": "P-CE01-LO", "kind": "gbdt_bits", "runtimes": ["native", "python", "js"], "input": {"logit_bits": 0xBF58E884}},
        {"id": "P-CE01-HI", "kind": "gbdt_bits", "runtimes": ["native", "python", "js"], "input": {"logit_bits": 0xBF58E883}},
        {"id": "P-CE02-LO", "kind": "gbdt_bits", "runtimes": ["native", "python", "js"], "input": {"logit_bits": 0x3F58E87E}},
        {"id": "P-CE02-HI", "kind": "gbdt_bits", "runtimes": ["native", "python", "js"], "input": {"logit_bits": 0x3F58E87F}},
        {"id": "P-CE03-EXPF", "kind": "gbdt_bits", "runtimes": ["native", "python", "js"], "input": {"logit_bits": 0xC0DFA000}},
        # Surface 2 Wilson counterexamples
        {"id": "P-CE04", "kind": "adjudicate", "runtimes": ["native", "python", "js"], "input": {"record": _make_wilson_record("CE-04", w_small[0], w_small[1])}},
        {"id": "P-CE05", "kind": "adjudicate", "runtimes": ["native", "python", "js"], "input": {"record": _make_wilson_record("CE-05", w_large[0], w_large[1])}},
        {"id": "P-CE06", "kind": "adjudicate", "runtimes": ["native", "python", "js"], "input": {"record": _make_wilson_record("CE-06", w_maxe[0], w_maxe[1])}},
        # Surface 3 Lexer 7-mode blind spots, live preprocessed/regex-free contrasts, and boundaries
        {
            "id": "P-CE07", "kind": "adjudicate", "runtimes": ["native", "python", "js"],
            "input": {"record": {
                "case_id": "CE-07", "file_path": "src/dead_guard.c", "vuln_class": "CWE-787",
                "source_snippet": ce07_src, "claims": ce07_claims,
                "repro_passes": 4, "repro_attempts": 4, "s3_passes": 4, "s4_passes": 4, "stage_mask": 0x1F,
                "has_static_invariant": 0, "language": 1,
                "telemetry": {"severity": "high", "confidence": 0.9, "analysis_text": "CE-07 #if 0 dead guard", "sanitizer_log": "synthetic", "witness_log": "synthetic"},
            }},
        },
        {
            "id": "P-CE07-PP", "kind": "sweep", "runtimes": ["native", "python", "js"],
            "input": {"source": ce07_pp, "claims": ce07_claims, "lang": 1},
        },
        {
            "id": "P-CE08", "kind": "adjudicate", "runtimes": ["native", "python", "js"],
            "input": {"record": {
                "case_id": "CE-08", "file_path": "src/paste.c", "vuln_class": "CWE-787",
                "source_snippet": ce08_src, "claims": ce08_claims,
                "repro_passes": 4, "repro_attempts": 4, "s3_passes": 4, "s4_passes": 4, "stage_mask": 0x1F,
                "has_static_invariant": 0, "language": 1,
                "telemetry": {"severity": "high", "confidence": 0.9, "analysis_text": "CE-08 ## paste", "sanitizer_log": "synthetic", "witness_log": "synthetic"},
            }},
        },
        {
            "id": "P-CE08-PP", "kind": "sweep", "runtimes": ["native", "python", "js"],
            "input": {"source": ce08_pp, "claims": ce08_claims, "lang": 1},
        },
        {
            "id": "P-CE09", "kind": "adjudicate", "runtimes": ["native", "python", "js"],
            "input": {"record": {
                "case_id": "CE-09", "file_path": "src/regex_trap.js", "vuln_class": "CWE-94",
                "source_snippet": ce09_src, "claims": ce09_claims,
                "repro_passes": 4, "repro_attempts": 4, "s3_passes": 4, "s4_passes": 4, "stage_mask": 0x1F,
                "has_static_invariant": 0, "language": 5,
                "telemetry": {"severity": "high", "confidence": 0.9, "analysis_text": "CE-09 valid JS regex /[/*]a/", "sanitizer_log": "synthetic", "witness_log": "synthetic"},
            }},
        },
        {
            "id": "P-CE09-NOREGEX", "kind": "sweep", "runtimes": ["native", "python", "js"],
            "input": {"source": ce09_noregex_src, "claims": ce09_claims, "lang": 5},
        },
        {
            "id": "P-CE10", "kind": "adjudicate", "runtimes": ["native", "python", "js"],
            "input": {"record": {
                "case_id": "CE-10", "file_path": "src/tmpl_ambig.js", "vuln_class": "CWE-94",
                "source_snippet": ce10_src,
                "claims": [{"needle": "eval(userInput);", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 5}],
                "repro_passes": 4, "repro_attempts": 4, "s3_passes": 4, "s4_passes": 4, "stage_mask": 0x1F,
                "has_static_invariant": 0, "language": 5,
                "telemetry": {"severity": "high", "confidence": 0.9, "analysis_text": "CE-10 template slash ambig", "sanitizer_log": "synthetic", "witness_log": "synthetic"},
            }},
        },
        {
            "id": "P-CE11-256", "kind": "sweep", "runtimes": ["native", "python", "js"],
            "input": {
                "source": f"let s = r{h256}\"a\" memcpy(dst, src, n); \"b\"{h256};\n",
                "claims": [{"needle": "memcpy(dst, src, n);", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 3}],
                "lang": 3,
            },
        },
        {
            "id": "P-CE11-257", "kind": "sweep", "runtimes": ["native", "python", "js"],
            "input": {
                "source": f"let s = r{h257}\"a\" memcpy(dst, src, n); \"b\"{h257};\n",
                "claims": [{"needle": "memcpy(dst, src, n);", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 3}],
                "lang": 3,
            },
        },
        # Surface 4 SARIF boundaries (Python + JS)
        {"id": "P-CE12-32", "kind": "sarif", "runtimes": ["python", "js"], "input": _make_sarif_claims_payload(32)},
        {"id": "P-CE12-33", "kind": "sarif", "runtimes": ["python", "js"], "input": _make_sarif_claims_payload(33)},
        {"id": "P-CE13-ZLEN", "kind": "sarif", "runtimes": ["python", "js"], "input": _make_sarif_region_payload(0, True)},
        {"id": "P-CE13-1B", "kind": "sarif", "runtimes": ["python", "js"], "input": _make_sarif_region_payload(1, True)},
        {"id": "P-CE13-INCOMP", "kind": "sarif", "runtimes": ["python", "js"], "input": _make_sarif_region_payload(1, False)},
        # Surface 5 N8 micro-dollar precision & overflow cliffs (raw JSON strings delivered identically to Python & JS)
        {"id": "P-CE14-12D", "kind": "audit", "runtimes": ["python", "js"], "input": {"raw_json": raw_ce14_12d}},
        {"id": "P-CE14-13D", "kind": "audit", "runtimes": ["python", "js"], "input": {"raw_json": raw_ce14_13d}},
        {"id": "P-CE15-1E9", "kind": "audit", "runtimes": ["python", "js"], "input": {"raw_json": raw_ce15_1e9}},
        {"id": "P-CE15-1E10", "kind": "audit", "runtimes": ["python", "js"], "input": {"raw_json": raw_ce15_1e10}},
        {"id": "P-CE16-6DEC", "kind": "audit", "runtimes": ["python", "js"], "input": {"raw_json": raw_ce16_6dec}},
        {"id": "P-CE16-7DEC", "kind": "audit", "runtimes": ["python", "js"], "input": {"raw_json": raw_ce16_7dec}},
    ]
    if len(probes) != EXPECTED_ATOMIC_PROBES:
        raise Phase8Error(f"expected {EXPECTED_ATOMIC_PROBES} atomic probes, got {len(probes)}")

    runtimes_executed = ["native_fresh_build", "python"]
    js_out: dict[str, Any] = {"gbdt_scans": {}, "probes": {}, "js_syntax_checks": {}}
    if require_js:
        runtimes_executed.append("js")
        with tempfile.TemporaryDirectory(prefix="vericull-p8-js-") as jtd:
            tasks_path = Path(jtd) / "tasks.json"
            tasks_path.write_text(
                json.dumps({
                    "gbdt_scans": {
                        "cliff_030": scan_030_bits,
                        "cliff_070": scan_070_bits,
                        "global_m8_p8": scan_global_bits,
                    },
                    "js_syntax_checks": {
                        "P-CE09": ce09_src,
                        "P-CE09-NOREGEX": ce09_noregex_src,
                        "P-CE10": ce10_src,
                    },
                    "probes": probes,
                }),
                encoding="utf-8",
            )
            proc = subprocess.run(
                ["node", str(root / JS_EVAL_REL), str(tasks_path), str(root / MODEL_REL)],
                cwd=root, capture_output=True, text=True, check=True,
            )
            js_out = loads_json_strict(proc.stdout)

    with tempfile.TemporaryDirectory(prefix="vericull-p8-native-") as td:
        td_path = Path(td)
        checked_in_lib = None
        if _is_darwin_arm64():
            dylib_path = root / DYLIB_REL
            if not dylib_path.is_file():
                raise Phase8Error(f"required checked-in Darwin dylib missing: {DYLIB_REL}")
            dylib_bytes = dylib_path.read_bytes()
            actual_dylib_sha = sha256_bytes(dylib_bytes)
            if actual_dylib_sha != EXPECTED_DARWIN_DYLIB_SHA256:
                raise Phase8Error(
                    f"checked-in Darwin dylib sha256 mismatch before dlopen: got {actual_dylib_sha}, "
                    f"expected {EXPECTED_DARWIN_DYLIB_SHA256}"
                )
            iso_dylib = td_path / "libvericull_core_checked_in.dylib"
            iso_dylib.write_bytes(dylib_bytes)
            checked_in_lib = load_native_lib(iso_dylib)
            runtimes_executed.append("native_checked_in")

        ext = ".dylib" if platform.system() == "Darwin" else ".so"
        fresh_lib = load_native_lib(build_native_from_cpp(root / "include", root / SOURCE_REL, td_path / f"libvericull_p8{ext}"))

        def _run_gbdt_scan(scan_key: str, bits_list: list[int]) -> dict[str, Any]:
            js_rows = {row[0]: (row[1], row[2]) for row in js_out["gbdt_scans"].get(scan_key, [])}
            splits = 0
            max_ulp = 0
            worst_bits: int | None = None
            worst_detail: dict[str, Any] | None = None
            transitions: list[dict[str, Any]] = []
            ordered_bits = sorted(bits_list, key=f32_from_bits)
            prev_row: tuple[int, int, int] | None = None
            for b in ordered_bits:
                af, pf = eval_gbdt_bits_native(fresh_lib, tree1_c, zero_feats_c, b)
                rpy = vc_core.eval_gbdt(tree1_py, f32_from_bits(b), zero_feats_py)
                ap, pp = int(rpy["router_action"]), f32_bits(rpy["tp_probability_raw"])
                per = {"native_fresh_build": (af, pf), "python": (ap, pp)}
                if checked_in_lib is not None:
                    per["native_checked_in"] = eval_gbdt_bits_native(checked_in_lib, tree1_c, zero_feats_c, b)
                if require_js:
                    per["js"] = js_rows[b]
                acts = {v[0] for v in per.values()}
                if len(acts) > 1:
                    splits += 1
                pbs = [v[1] for v in per.values()]
                ulp = max(pbs) - min(pbs)
                if ulp > max_ulp or (ulp == max_ulp and worst_bits is None):
                    max_ulp = ulp
                    worst_bits = b
                    worst_detail = {
                        "logit_bits_hex": f"0x{b:08x}",
                        "logit_value": f32_from_bits(b),
                        "all_pairs_ulp_delta": ulp,
                        "native_fresh_vs_python_ulp_delta": abs(pf - pp),
                        "native_fresh_prob_bits_hex": f"0x{pf:08x}",
                        "python_prob_bits_hex": f"0x{pp:08x}",
                        "router_action": ACTIONS[ap],
                    }
                if prev_row is not None and prev_row[1] != ap:
                    transitions.append({
                        "lo_bits_hex": f"0x{prev_row[0]:08x}",
                        "lo_action": ACTIONS[prev_row[1]],
                        "lo_prob_hex": f"0x{prev_row[2]:08x}",
                        "hi_bits_hex": f"0x{b:08x}",
                        "hi_action": ACTIONS[ap],
                        "hi_prob_hex": f"0x{pp:08x}",
                    })
                prev_row = (b, ap, pp)
            return {
                "logits_scanned": len(bits_list),
                "action_splits": splits,
                "max_all_pairs_ulp_delta": max_ulp,
                "discovered_transitions": transitions,
                "worst_case_sample": worst_detail,
            }

        s1_030 = _run_gbdt_scan("cliff_030", scan_030_bits)
        s1_070 = _run_gbdt_scan("cliff_070", scan_070_bits)
        s1_glob = _run_gbdt_scan("global_m8_p8", scan_global_bits)
        if (
            len(s1_030["discovered_transitions"]) != 1
            or s1_030["discovered_transitions"][0]["lo_bits_hex"] != "0xbf58e884"
            or s1_030["discovered_transitions"][0]["hi_bits_hex"] != "0xbf58e883"
        ):
            raise Phase8Error(f"0.30f minimax scan transition mismatch: {s1_030['discovered_transitions']}")
        if (
            len(s1_070["discovered_transitions"]) != 1
            or s1_070["discovered_transitions"][0]["lo_bits_hex"] != "0x3f58e87e"
            or s1_070["discovered_transitions"][0]["hi_bits_hex"] != "0x3f58e87f"
        ):
            raise Phase8Error(f"0.70f minimax scan transition mismatch: {s1_070['discovered_transitions']}")

        probe_results: dict[str, dict[str, dict[str, Any]]] = {}
        probe_divs: dict[str, list[str]] = {}
        probe_ulps: dict[str, int] = {}
        total_probe_divs = 0
        global_probe_max_ulp = 0

        for pr in probes:
            per_rt: dict[str, dict[str, Any]] = {
                "python": run_python_probe(vc_core, vc_suite, vc_cli, pr, model),
            }
            if "native" in pr["runtimes"]:
                per_rt["native_fresh_build"] = run_native_probe(fresh_lib, vc_core, pr, model, model_trees, tree1_c, zero_feats_c)
                if checked_in_lib is not None:
                    per_rt["native_checked_in"] = run_native_probe(checked_in_lib, vc_core, pr, model, model_trees, tree1_c, zero_feats_c)
            if require_js and "js" in pr["runtimes"]:
                per_rt["js"] = js_out["probes"][pr["id"]]
            divs, ulp = compare_probe_results(pr["kind"], per_rt)
            probe_results[pr["id"]] = per_rt
            probe_divs[pr["id"]] = divs
            probe_ulps[pr["id"]] = ulp
            if divs:
                total_probe_divs += 1
            if ulp > global_probe_max_ulp:
                global_probe_max_ulp = ulp

    def _rt_summary(pid: str) -> dict[str, Any]:
        pr = probe_results[pid]
        base: dict[str, Any] = {
            "python_outcome": pr["python"]["outcome"],
            "divergences": probe_divs[pid],
            "all_pairs_ulp_delta": probe_ulps[pid],
        }
        if "native_fresh_build" in pr:
            base["native_fresh_outcome"] = pr["native_fresh_build"]["outcome"]
        if "js" in pr:
            base["js_outcome"] = pr["js"]["outcome"]
        return base

    def _wilson_ce(ce_id: str, title: str, item: tuple[int, int, float, decimal.Decimal, float], pid: str) -> dict[str, Any]:
        k, n, lo32, lo_ex, abs_err = item
        payload = {"k": k, "n": n, "stage_mask": 31}
        pr = probe_results[pid]
        expected_b32_quorum = bool(lo32 >= 0.5)
        expected_b32_outcome = "DETERMINISTIC_IMPACT/S4" if expected_b32_quorum else "FLAKY_FAULT/S2"
        rt_ties_ok = (
            pr["python"]["quorum"] is expected_b32_quorum
            and pr["python"]["outcome"] == expected_b32_outcome
            and pr["native_fresh_build"]["quorum"] is expected_b32_quorum
            and pr["native_fresh_build"]["outcome"] == expected_b32_outcome
            and ((not require_js) or (pr["js"]["quorum"] is expected_b32_quorum and pr["js"]["outcome"] == expected_b32_outcome))
            and (checked_in_lib is None or (pr["native_checked_in"]["quorum"] is expected_b32_quorum and pr["native_checked_in"]["outcome"] == expected_b32_outcome))
        )
        return {
            "id": ce_id,
            "surface": "S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF",
            "category": "blind_spot_counterexample",
            "ledger_ref": "LIM-07-WILSON-BINARY32-BOUNDARY",
            "title": title,
            "payload": payload,
            "payload_sha256": canonical_sha256(payload),
            "claim_statement": (
                f"At (k={k}, n={n}), deterministic IEEE-754 binary32 wilson_ci95_f32 lower bound ({lo32:.10f}, "
                f"quorum={expected_b32_quorum}, live engine={expected_b32_outcome}) disagrees with exact rational/80-digit "
                f"Decimal Wilson bound ({str(lo_ex)[:18]}, quorum={lo_ex >= decimal.Decimal('0.5')})."
            ),
            "proof_witness": {
                "k": k,
                "n": n,
                "z_exact": "1.959964",
                "binary32_wilson_lower": lo32,
                "binary32_wilson_lower_hex": f"0x{f32_bits(lo32):08x}",
                "binary32_quorum_ge_050": expected_b32_quorum,
                "expected_binary32_engine_outcome": expected_b32_outcome,
                "exact_decimal_wilson_lower_20dp": f"{lo_ex:.20f}",
                "exact_rational_quorum_ge_050": bool(lo_ex >= decimal.Decimal("0.5")),
                "abs_error_f32_vs_exact": float(f"{abs_err:.12g}"),
                "exact_inequality_lhs_2kn_sq_1e12": (2 * k - n) * (2 * k - n) * (10 ** 12),
                "exact_inequality_rhs_z2_n": (1959964 * 1959964) * n,
                "disagrees": bool(expected_b32_quorum != (lo_ex >= decimal.Decimal("0.5"))),
            },
            "observed_replay": {
                **_rt_summary(pid),
                "quorum_met": pr["python"]["quorum"],
                "seal": pr["python"]["seal"],
            },
            "verified_by_live_replay": (
                len(probe_divs[pid]) == 0
                and (expected_b32_quorum != (lo_ex >= decimal.Decimal("0.5")))
                and rt_ties_ok
            ),
        }

    p_ce01_lo = {"logit_lo_hex": "0xbf58e884", "logit_hi_hex": "0xbf58e883"}
    p_ce02_lo = {"logit_lo_hex": "0x3f58e87e", "logit_hi_hex": "0x3f58e87f"}
    p_ce03 = {"logit_hex": "0xc0dfa000", "logit_value": f32_from_bits(0xC0DFA000)}
    p_ce07 = next(p["input"] for p in probes if p["id"] == "P-CE07")
    p_ce08 = next(p["input"] for p in probes if p["id"] == "P-CE08")
    p_ce09 = next(p["input"] for p in probes if p["id"] == "P-CE09")
    p_ce10 = next(p["input"] for p in probes if p["id"] == "P-CE10")
    p_ce11 = {
        "hashes_masked": 256,
        "hashes_unmasked": 257,
        "needle": "memcpy(dst, src, n);",
        "rust_rustc_spec_max_hashes": 255,
        "vericull_lexer_cap_hashes": 256,
    }
    p_ce12 = {"claims_accepted": 32, "claims_rejected": 33}
    p_ce13 = {"zero_byte_length": 0, "valid_byte_length": 1, "incomplete_executionSuccessful": False}
    p_ce14 = {
        "accepted_12_digit_token": "999999999999",
        "rejected_13_digit_token": "1000000000000",
        "raw_json_12d_sha256": sha256_bytes(raw_ce14_12d.encode("utf-8")),
        "raw_json_13d_sha256": sha256_bytes(raw_ce14_13d.encode("utf-8")),
    }
    p_ce15 = {
        "exact_decimal_token_1e9": "1000000000.000001",
        "exact_decimal_token_1e10": "10000000000.000001",
        "ledger_text": "10000000000.000001",
        "raw_json_1e9": raw_ce15_1e9,
        "raw_json_1e10": raw_ce15_1e10,
        "raw_json_1e9_sha256": sha256_bytes(raw_ce15_1e9.encode("utf-8")),
        "raw_json_1e10_sha256": sha256_bytes(raw_ce15_1e10.encode("utf-8")),
    }
    p_ce16 = {
        "accepted_6_decimal_token": "1.000001",
        "rejected_7_decimal_token": "1.0000001",
        "raw_json_6dec_sha256": sha256_bytes(raw_ce16_6dec.encode("utf-8")),
        "raw_json_7dec_sha256": sha256_bytes(raw_ce16_7dec.encode("utf-8")),
    }

    ce09_js_parse_ok: bool | None = js_out["js_syntax_checks"].get("P-CE09") if require_js else None
    ce09_noregex_js_parse_ok: bool | None = js_out["js_syntax_checks"].get("P-CE09-NOREGEX") if require_js else None
    ce10_js_parse_ok: bool | None = js_out["js_syntax_checks"].get("P-CE10") if require_js else None

    counterexamples: list[dict[str, Any]] = [
        {
            "id": "CE-01",
            "surface": "S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP",
            "category": "boundary_cliff_witness",
            "ledger_ref": "LIM-08-LIBM-EXPF-ULP-BOUNDARY",
            "title": "0.30f router threshold 1-ULP binary32 razor cliff (ACTION_CULL vs ACTION_QUARANTINE)",
            "payload": p_ce01_lo,
            "payload_sha256": canonical_sha256(p_ce01_lo),
            "claim_statement": "Adjacent binary32 logits 0xbf58e884 and 0xbf58e883 (1 ULP apart) flip router_action from ACTION_CULL to ACTION_QUARANTINE with 0 action splits and <= 2 ULP across all 2,049 logits in +-1024 ULPs.",
            "proof_witness": {
                "logit_lo_hex": "0xbf58e884",
                "logit_hi_hex": "0xbf58e883",
                "logit_ulp_distance": 1,
                "prob_lo_hex": f"0x{probe_results['P-CE01-LO']['python']['prob_bits']:08x}",
                "prob_hi_hex": f"0x{probe_results['P-CE01-HI']['python']['prob_bits']:08x}",
                "neighborhood_logits_scanned": s1_030["logits_scanned"],
                "neighborhood_action_splits": s1_030["action_splits"],
                "neighborhood_max_ulp": s1_030["max_all_pairs_ulp_delta"],
            },
            "observed_replay": {
                "lo": _rt_summary("P-CE01-LO"),
                "hi": _rt_summary("P-CE01-HI"),
            },
            "verified_by_live_replay": (
                probe_results["P-CE01-LO"]["python"]["outcome"] == "ACTION_CULL"
                and probe_results["P-CE01-HI"]["python"]["outcome"] == "ACTION_QUARANTINE"
                and s1_030["action_splits"] == 0
                and 0 <= s1_030["max_all_pairs_ulp_delta"] <= 2
                and len(probe_divs["P-CE01-LO"]) == 0
                and len(probe_divs["P-CE01-HI"]) == 0
            ),
        },
        {
            "id": "CE-02",
            "surface": "S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP",
            "category": "boundary_cliff_witness",
            "ledger_ref": "LIM-08-LIBM-EXPF-ULP-BOUNDARY",
            "title": "0.70f router threshold 1-ULP binary32 razor cliff (ACTION_QUARANTINE vs ACTION_ESCALATE)",
            "payload": p_ce02_lo,
            "payload_sha256": canonical_sha256(p_ce02_lo),
            "claim_statement": "Adjacent binary32 logits 0x3f58e87e and 0x3f58e87f (1 ULP apart) flip router_action from ACTION_QUARANTINE to ACTION_ESCALATE with 0 action splits and <= 2 ULP across all 2,049 logits in +-1024 ULPs.",
            "proof_witness": {
                "logit_lo_hex": "0x3f58e87e",
                "logit_hi_hex": "0x3f58e87f",
                "logit_ulp_distance": 1,
                "prob_lo_hex": f"0x{probe_results['P-CE02-LO']['python']['prob_bits']:08x}",
                "prob_hi_hex": f"0x{probe_results['P-CE02-HI']['python']['prob_bits']:08x}",
                "neighborhood_logits_scanned": s1_070["logits_scanned"],
                "neighborhood_action_splits": s1_070["action_splits"],
                "neighborhood_max_ulp": s1_070["max_all_pairs_ulp_delta"],
            },
            "observed_replay": {
                "lo": _rt_summary("P-CE02-LO"),
                "hi": _rt_summary("P-CE02-HI"),
            },
            "verified_by_live_replay": (
                probe_results["P-CE02-LO"]["python"]["outcome"] == "ACTION_QUARANTINE"
                and probe_results["P-CE02-HI"]["python"]["outcome"] == "ACTION_ESCALATE"
                and s1_070["action_splits"] == 0
                and 0 <= s1_070["max_all_pairs_ulp_delta"] <= 2
                and len(probe_divs["P-CE02-LO"]) == 0
                and len(probe_divs["P-CE02-HI"]) == 0
            ),
        },
        {
            "id": "CE-03",
            "surface": "S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP",
            "category": "floating_point_discrepancy_witness",
            "ledger_ref": "LIM-08-LIBM-EXPF-ULP-BOUNDARY",
            "title": "Global minimax libm expf vs binary64->f32 sigmoid discrepancy on [-8.0, +8.0]",
            "payload": p_ce03,
            "payload_sha256": canonical_sha256(p_ce03),
            "claim_statement": (
                "Across 4,097 binary32 logits in [-8.0, +8.0], native C++17 std::exp(float) diverges from "
                "binary64 exp->f32 by up to 2 ULPs on host libm (e.g. z=0xc0dfa000, -6.98828125) with 0 router_action splits; "
                "exact ULP delta is platform-libm-dependent (bounded <= 2 ULPs across the entire grid)."
            ),
            "proof_witness": {
                "logit_hex": "0xc0dfa000",
                "native_fresh_prob_hex": f"0x{probe_results['P-CE03-EXPF']['native_fresh_build']['prob_bits']:08x}",
                "python_prob_hex": f"0x{probe_results['P-CE03-EXPF']['python']['prob_bits']:08x}",
                "native_fresh_vs_python_ulp_delta": abs(
                    probe_results["P-CE03-EXPF"]["native_fresh_build"]["prob_bits"]
                    - probe_results["P-CE03-EXPF"]["python"]["prob_bits"]
                ),
                "observed_host_ulp_delta": probe_ulps["P-CE03-EXPF"],
                "global_scan_logits": s1_glob["logits_scanned"],
                "global_scan_action_splits": s1_glob["action_splits"],
                "global_scan_max_ulp": s1_glob["max_all_pairs_ulp_delta"],
                "libm_platform_scope": "Exact expf ULP delta depends on host C math library (e.g. Apple libSystem vs glibc libm); bounded <= 2 ULPs with 0 decision splits.",
            },
            "observed_replay": _rt_summary("P-CE03-EXPF"),
            "verified_by_live_replay": (
                s1_glob["action_splits"] == 0
                and 0 <= s1_glob["max_all_pairs_ulp_delta"] <= 2
                and 0 <= probe_ulps["P-CE03-EXPF"] <= s1_glob["max_all_pairs_ulp_delta"]
                and probe_results["P-CE03-EXPF"]["python"]["outcome"] == "ACTION_CULL"
                and len(probe_divs["P-CE03-EXPF"]) == 0
            ),
        },
        _wilson_ce("CE-04", "Smallest-n Wilson binary32 vs 80-digit exact rational disagreement in n=4..100000", w_small, "P-CE04"),
        _wilson_ce("CE-05", "Largest-n Wilson binary32 vs 80-digit exact rational disagreement in n=4..100000", w_large, "P-CE05"),
        _wilson_ce("CE-06", "Maximum |lo_f32 - lo_exact| Wilson binary32 disagreement in n=4..100000", w_maxe, "P-CE06"),
        {
            "id": "CE-07",
            "surface": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
            "category": "blind_spot_counterexample",
            "ledger_ref": "LIM-02-DOCUMENTED-LEXER-BLIND-SPOTS",
            "title": "C11 #if 0 dead-branch guard causes lexical claim-anchoring blind spot (raw cull vs preprocessed SAT)",
            "payload": p_ce07,
            "payload_sha256": canonical_sha256(p_ce07),
            "claim_statement": (
                "Vericull's C lexer scans raw pre-preprocessor bytes without evaluating `#if 0 ... #endif`. "
                "On valid C11 source, `if (n > 64) return;` inside `#if 0` triggers must_be_absent=1 (raw CULLED_CLAIM/S-1, "
                "failed_index=1), whereas running `cc -E -P` strips the dead branch so all 2/2 lexical claims pass (SAT:1,1). "
                "Demonstrates a lexical/preprocessor claim-anchoring blind spot, not dynamic exploitability."
            ),
            "proof_witness": {
                "dead_branch_directive": "#if 0",
                "c11_syntax_valid": ce07_c11_ok,
                "raw_matched_offsets": probe_results["P-CE07"]["python"]["matched_offsets"],
                "raw_failed_claim_index": probe_results["P-CE07"]["python"]["failed_index"],
                "raw_observed_outcome": probe_results["P-CE07"]["python"]["outcome"],
                "preprocessed_sweep_outcome": probe_results["P-CE07-PP"]["python"]["outcome"],
                "preprocessed_passed_count": probe_results["P-CE07-PP"]["python"]["passed_count"],
                "lexical_blind_spot_effect": "raw_source_claims_culled_despite_preprocessed_c11_claims_satisfied",
            },
            "observed_replay": {
                "raw": _rt_summary("P-CE07"),
                "preprocessed_sweep": _rt_summary("P-CE07-PP"),
            },
            "verified_by_live_replay": (
                ce07_c11_ok is True
                and probe_results["P-CE07"]["python"]["outcome"] == "CULLED_CLAIM/S-1"
                and probe_results["P-CE07"]["python"]["failed_index"] == 1
                and probe_results["P-CE07-PP"]["python"]["outcome"] == "SAT:1,1"
                and probe_results["P-CE07-PP"]["python"]["passed_count"] == 2
                and len(probe_divs["P-CE07"]) == 0
                and len(probe_divs["P-CE07-PP"]) == 0
            ),
        },
        {
            "id": "CE-08",
            "surface": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
            "category": "blind_spot_counterexample",
            "ledger_ref": "LIM-02-DOCUMENTED-LEXER-BLIND-SPOTS",
            "title": "C11 ## token-pasting causes lexical claim-anchoring blind spot (raw cull vs preprocessed SAT)",
            "payload": p_ce08,
            "payload_sha256": canonical_sha256(p_ce08),
            "claim_statement": (
                "On valid C11 source, `#define CALL(a,b) a##b` expands `CALL(mem, cpy)(d, s, n);` to `memcpy(d, s, n);` "
                "under `cc -E -P` (preprocessed sweep SAT:1), while raw pre-preprocessor bytes lack literal `memcpy(d, s, n);` "
                "(raw CULLED_CLAIM/S-1, failed_index=0). Demonstrates a preprocessor/lexical blind spot, not dynamic exploitability."
            ),
            "proof_witness": {
                "macro_operator": "##",
                "c11_syntax_valid": ce08_c11_ok,
                "raw_matched_offsets": probe_results["P-CE08"]["python"]["matched_offsets"],
                "raw_failed_claim_index": probe_results["P-CE08"]["python"]["failed_index"],
                "raw_observed_outcome": probe_results["P-CE08"]["python"]["outcome"],
                "preprocessed_sweep_outcome": probe_results["P-CE08-PP"]["python"]["outcome"],
                "preprocessed_passed_count": probe_results["P-CE08-PP"]["python"]["passed_count"],
                "lexical_blind_spot_effect": "raw_source_claims_culled_despite_preprocessed_c11_claims_satisfied",
            },
            "observed_replay": {
                "raw": _rt_summary("P-CE08"),
                "preprocessed_sweep": _rt_summary("P-CE08-PP"),
            },
            "verified_by_live_replay": (
                ce08_c11_ok is True
                and probe_results["P-CE08"]["python"]["outcome"] == "CULLED_CLAIM/S-1"
                and probe_results["P-CE08"]["python"]["failed_index"] == 0
                and probe_results["P-CE08-PP"]["python"]["outcome"] == "SAT:1"
                and probe_results["P-CE08-PP"]["python"]["passed_count"] == 1
                and len(probe_divs["P-CE08"]) == 0
                and len(probe_divs["P-CE08-PP"]) == 0
            ),
        },
        {
            "id": "CE-09",
            "surface": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
            "category": "blind_spot_counterexample",
            "ledger_ref": "LIM-02-DOCUMENTED-LEXER-BLIND-SPOTS",
            "title": "Valid ECMAScript regex literal /[/*]a/ opens block comment and shadows eval(x) claim",
            "payload": p_ce09,
            "payload_sha256": canonical_sha256(p_ce09),
            "claim_statement": (
                "Outside template substitutions, Vericull does not parse JS regex literals. In parse-verified ECMAScript "
                "`const re = /[/*]a/;` (`new vm.Script` succeeds without execution), literal `/*` inside the regex character "
                "class opens a C-style block comment that shadows `eval(x)` (CULLED_CLAIM/S-1, comment_shadow_offsets>=0), "
                "whereas omitting the regex statement lets `eval(x)` match (SAT:1). Demonstrates a lexical blind spot, not runtime exploitability."
            ),
            "proof_witness": {
                "regex_trigger": "/[/*]a/",
                "ecmascript_parse_valid": ce09_js_parse_ok,
                "noregex_ecmascript_parse_valid": ce09_noregex_js_parse_ok,
                "raw_matched_offsets": probe_results["P-CE09"]["python"]["matched_offsets"],
                "raw_comment_shadow_offsets": probe_results["P-CE09"]["python"]["shadow_offsets"],
                "raw_observed_outcome": probe_results["P-CE09"]["python"]["outcome"],
                "noregex_sweep_outcome": probe_results["P-CE09-NOREGEX"]["python"]["outcome"],
                "noregex_matched_offsets": probe_results["P-CE09-NOREGEX"]["python"]["matched_offsets"],
                "lexical_blind_spot_effect": "valid_ecmascript_regex_char_class_opens_block_comment_shadowing_claim",
            },
            "observed_replay": {
                "raw": _rt_summary("P-CE09"),
                "noregex_sweep": _rt_summary("P-CE09-NOREGEX"),
            },
            "verified_by_live_replay": (
                ((not require_js) or (ce09_js_parse_ok is True and ce09_noregex_js_parse_ok is True))
                and probe_results["P-CE09"]["python"]["outcome"] == "CULLED_CLAIM/S-1"
                and probe_results["P-CE09"]["python"]["matched_offsets"] == [-1]
                and probe_results["P-CE09"]["python"]["shadow_offsets"][0] >= 0
                and probe_results["P-CE09-NOREGEX"]["python"]["outcome"] == "SAT:1"
                and probe_results["P-CE09-NOREGEX"]["python"]["matched_offsets"][0] >= 0
                and len(probe_divs["P-CE09"]) == 0
                and len(probe_divs["P-CE09-NOREGEX"]) == 0
            ),
        },
        {
            "id": "CE-10",
            "surface": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
            "category": "boundary_cliff_witness",
            "ledger_ref": "VC-R4-LEXER-AMBIG",
            "title": "JS template ${a / b} ambiguity defense holds conservatively instead of falsely culling",
            "payload": p_ce10,
            "payload_sha256": canonical_sha256(p_ce10),
            "claim_statement": "When `/` appears inside a valid ECMAScript template substitution `${a / b}`, ABI 402 sets lexer_ambiguous=1 and holds at QUARANTINED_HOLD/S-1/AMBIG rather than falsely culling or promoting.",
            "proof_witness": {
                "template_expr": "${a / b}",
                "ecmascript_parse_valid": ce10_js_parse_ok,
                "lexer_ambiguous": probe_results["P-CE10"]["python"]["ambiguous"],
                "vericull_observed_outcome": probe_results["P-CE10"]["python"]["outcome"],
            },
            "observed_replay": _rt_summary("P-CE10"),
            "verified_by_live_replay": (
                ((not require_js) or (ce10_js_parse_ok is True))
                and probe_results["P-CE10"]["python"]["outcome"] == "QUARANTINED_HOLD/S-1/AMBIG"
                and probe_results["P-CE10"]["python"]["ambiguous"] is True
                and len(probe_divs["P-CE10"]) == 0
            ),
        },
        {
            "id": "CE-11",
            "surface": "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
            "category": "boundary_cliff_witness",
            "ledger_ref": "LIM-02-DOCUMENTED-LEXER-BLIND-SPOTS",
            "title": "Rust raw-string 256-# vs 257-# exact lexer cap cliff (native/vericull_core.cpp:190)",
            "payload": p_ce11,
            "payload_sha256": canonical_sha256(p_ce11),
            "claim_statement": (
                "Vericull's Rust lexer caps raw-string delimiters at 256 `#` (`hashes < 256u`, exceeding rustc's 255 `#` cap). "
                "With 256 `#`, embedded quotes stay masked as literal (SAT:0); at 257 `#` (non-Rust syntax beyond the cap), "
                "scanning falls back to double quotes and exposes embedded `memcpy(dst, src, n);` as active code (SAT:1)."
            ),
            "proof_witness": {
                "hashes_256_outcome": probe_results["P-CE11-256"]["python"]["outcome"],
                "hashes_256_offset": probe_results["P-CE11-256"]["python"]["matched_offsets"][0],
                "hashes_257_outcome": probe_results["P-CE11-257"]["python"]["outcome"],
                "hashes_257_offset": probe_results["P-CE11-257"]["python"]["matched_offsets"][0],
                "rustc_max_hashes": 255,
                "vericull_cap_hashes": 256,
            },
            "observed_replay": {
                "hashes_256": _rt_summary("P-CE11-256"),
                "hashes_257": _rt_summary("P-CE11-257"),
            },
            "verified_by_live_replay": (
                probe_results["P-CE11-256"]["python"]["outcome"] == "SAT:0"
                and probe_results["P-CE11-257"]["python"]["outcome"] == "SAT:1"
                and len(probe_divs["P-CE11-256"]) == 0
                and len(probe_divs["P-CE11-257"]) == 0
            ),
        },
        {
            "id": "CE-12",
            "surface": "S4_SARIF_210_NESTING_AND_ANCHORING_MINIMAX",
            "category": "boundary_cliff_witness",
            "ledger_ref": "VC-20261123-PHASE4-ORACLES-SIGNING",
            "title": "SARIF 2.1.0 VERICULL_MAX_CLAIMS exact 32 vs 33 claim cap cliff",
            "payload": p_ce12,
            "payload_sha256": canonical_sha256(p_ce12),
            "claim_statement": "SARIF admission accepts exactly 32 claims preserving all 32 claims (OK:CANDIDATES:1, claims_counts=[32]) and fails closed on 33 claims (ERR:too_many_claims) identically in Python and JS.",
            "proof_witness": {
                "claims_32_outcome": probe_results["P-CE12-32"]["python"]["outcome"],
                "claims_32_preserved_counts": probe_results["P-CE12-32"]["python"]["claims_counts"],
                "claims_33_outcome": probe_results["P-CE12-33"]["python"]["outcome"],
            },
            "observed_replay": {
                "claims_32": _rt_summary("P-CE12-32"),
                "claims_33": _rt_summary("P-CE12-33"),
            },
            "verified_by_live_replay": (
                probe_results["P-CE12-32"]["python"]["outcome"] == "OK:CANDIDATES:1"
                and probe_results["P-CE12-32"]["python"]["claims_counts"] == [32]
                and probe_results["P-CE12-33"]["python"]["outcome"] == "ERR:too_many_claims"
                and len(probe_divs["P-CE12-32"]) == 0
                and len(probe_divs["P-CE12-33"]) == 0
            ),
        },
        {
            "id": "CE-13",
            "surface": "S4_SARIF_210_NESTING_AND_ANCHORING_MINIMAX",
            "category": "boundary_cliff_witness",
            "ledger_ref": "VC-20261123-PHASE4-ORACLES-SIGNING",
            "title": "SARIF 2.1.0 zero-length region and executionSuccessful=false fail-closed boundary",
            "payload": p_ce13,
            "payload_sha256": canonical_sha256(p_ce13),
            "claim_statement": "SARIF anchoring rejects byteLength=0 (ERR:invalid_sarif_region) and incomplete runs (ERR:incomplete_sarif_run) while admitting byteLength=1 on successful runs (OK:CANDIDATES:1).",
            "proof_witness": {
                "zero_len_outcome": probe_results["P-CE13-ZLEN"]["python"]["outcome"],
                "one_byte_outcome": probe_results["P-CE13-1B"]["python"]["outcome"],
                "incomplete_run_outcome": probe_results["P-CE13-INCOMP"]["python"]["outcome"],
            },
            "observed_replay": {
                "zero_len": _rt_summary("P-CE13-ZLEN"),
                "one_byte": _rt_summary("P-CE13-1B"),
                "incomplete_run": _rt_summary("P-CE13-INCOMP"),
            },
            "verified_by_live_replay": (
                probe_results["P-CE13-ZLEN"]["python"]["outcome"] == "ERR:invalid_sarif_region"
                and probe_results["P-CE13-1B"]["python"]["outcome"] == "OK:CANDIDATES:1"
                and probe_results["P-CE13-INCOMP"]["python"]["outcome"] == "ERR:incomplete_sarif_run"
                and len(probe_divs["P-CE13-ZLEN"]) == 0
                and len(probe_divs["P-CE13-1B"]) == 0
                and len(probe_divs["P-CE13-INCOMP"]) == 0
            ),
        },
        {
            "id": "CE-14",
            "surface": "S5_MICRODOLLAR_10E12_PRECISION_AND_OVERFLOW_MINIMAX",
            "category": "boundary_cliff_witness",
            "ledger_ref": "VC-R6-N8-MICRODOLLAR-AND-PRESET-AUTH",
            "title": "N8 Audit Gate 12-digit vs 13-digit (10^12) micro-dollar integer overflow boundary",
            "payload": p_ce14,
            "payload_sha256": canonical_sha256(p_ce14),
            "claim_statement": "Raw JSON 12-digit 999999999999 binds as 999999999999000000 micro-dollars (GOLD_VERIFIED_VIOLATION), while 13-digit 1000000000000 exceeds the 12-digit int64 guard (micro=null -> demoted).",
            "proof_witness": {
                "d12_micro_units": probe_results["P-CE14-12D"]["python"]["micro_units_str"],
                "d12_outcome": probe_results["P-CE14-12D"]["python"]["outcome"],
                "d13_micro_units": probe_results["P-CE14-13D"]["python"]["micro_units_str"],
                "d13_outcome": probe_results["P-CE14-13D"]["python"]["outcome"],
            },
            "observed_replay": {
                "d12": _rt_summary("P-CE14-12D"),
                "d13": _rt_summary("P-CE14-13D"),
            },
            "verified_by_live_replay": (
                probe_results["P-CE14-12D"]["python"]["outcome"] == "GOLD_VERIFIED_VIOLATION"
                and probe_results["P-CE14-13D"]["python"]["outcome"] == "CALLER_REPORTED_BREACH_SPANS_CORROBORATED"
                and probe_results["P-CE14-13D"]["python"]["micro_units_str"] is None
                and len(probe_divs["P-CE14-12D"]) == 0
                and len(probe_divs["P-CE14-13D"]) == 0
            ),
        },
        {
            "id": "CE-15",
            "surface": "S5_MICRODOLLAR_10E12_PRECISION_AND_OVERFLOW_MINIMAX",
            "category": "blind_spot_counterexample",
            "ledger_ref": "LIM-12-JSON-NUMBER-MICRODOLLAR-BINARY64-CLIFF",
            "title": "Raw JSON committed_amount_usd loses 1-micro-dollar precision in binary64 at 10^10 + 10^-6 (LIM-12)",
            "payload": p_ce15,
            "payload_sha256": canonical_sha256(p_ce15),
            "claim_statement": (
                "Byte-identical raw JSON bytes are delivered independently to Python json.loads() and Node.js JSON.parse(). "
                "At 10^9 + 10^-6 (raw token 1000000000.000001, binary64 ULP 2^-23 ~ 1.19e-7 < 1e-6), both parsers preserve "
                "the exact micro-dollar value and certify GOLD_VERIFIED_VIOLATION. At 10^10 + 10^-6 (raw token "
                "10000000000.000001, binary64 ULP 2^-19 ~ 1.91e-6 > 1e-6), both parsers independently round the token to "
                "10000000000.000002 (10000000000000002 micro-units) and demote a genuine overrun."
            ),
            "proof_witness": {
                "ulp_at_1e9": math.ulp(1e9),
                "ulp_at_1e10": math.ulp(1e10),
                "raw_json_1e10_contains_exact_token": '"committed_amount_usd":10000000000.000001' in raw_ce15_1e10,
                "raw_json_1e10_sha256": probe_results["P-CE15-1E10"]["python"]["raw_json_sha256"],
                "parsed_binary64_repr_1e9": probe_results["P-CE15-1E9"]["python"]["parsed_committed_repr"],
                "parsed_binary64_repr_1e10": probe_results["P-CE15-1E10"]["python"]["parsed_committed_repr"],
                "ledger_exact_micro_1e10": "10000000000000001",
                "json_binary64_micro_1e9": probe_results["P-CE15-1E9"]["python"]["micro_units_str"],
                "json_binary64_micro_1e10": probe_results["P-CE15-1E10"]["python"]["micro_units_str"],
                "outcome_1e9": probe_results["P-CE15-1E9"]["python"]["outcome"],
                "outcome_1e10": probe_results["P-CE15-1E10"]["python"]["outcome"],
            },
            "observed_replay": {
                "at_1e9": _rt_summary("P-CE15-1E9"),
                "at_1e10": _rt_summary("P-CE15-1E10"),
            },
            "verified_by_live_replay": (
                ('"committed_amount_usd":10000000000.000001' in raw_ce15_1e10)
                and probe_results["P-CE15-1E9"]["python"]["parsed_committed_repr"] == "1000000000.000001"
                and probe_results["P-CE15-1E10"]["python"]["parsed_committed_repr"] == "10000000000.000002"
                and probe_results["P-CE15-1E9"]["python"]["outcome"] == "GOLD_VERIFIED_VIOLATION"
                and probe_results["P-CE15-1E10"]["python"]["outcome"] == "CALLER_REPORTED_BREACH_SPANS_CORROBORATED"
                and probe_results["P-CE15-1E10"]["python"]["micro_units_str"] == "10000000000000002"
                and len(probe_divs["P-CE15-1E9"]) == 0
                and len(probe_divs["P-CE15-1E10"]) == 0
            ),
        },
        {
            "id": "CE-16",
            "surface": "S5_MICRODOLLAR_10E12_PRECISION_AND_OVERFLOW_MINIMAX",
            "category": "boundary_cliff_witness",
            "ledger_ref": "VC-R6-N8-MICRODOLLAR-AND-PRESET-AUTH",
            "title": "N8 Audit Gate 6-decimal vs 7-decimal sub-micro-dollar precision rejection cliff",
            "payload": p_ce16,
            "payload_sha256": canonical_sha256(p_ce16),
            "claim_statement": "Raw JSON 1.000001 (6 fractional digits -> 1000001 micro-units) binds to GOLD_VERIFIED_VIOLATION, while 1.0000001 (7 fractional digits -> micro=null) fails closed to CALLER_REPORTED_BREACH_SPANS_CORROBORATED.",
            "proof_witness": {
                "dec6_micro_units": probe_results["P-CE16-6DEC"]["python"]["micro_units_str"],
                "dec6_outcome": probe_results["P-CE16-6DEC"]["python"]["outcome"],
                "dec7_micro_units": probe_results["P-CE16-7DEC"]["python"]["micro_units_str"],
                "dec7_outcome": probe_results["P-CE16-7DEC"]["python"]["outcome"],
            },
            "observed_replay": {
                "dec6": _rt_summary("P-CE16-6DEC"),
                "dec7": _rt_summary("P-CE16-7DEC"),
            },
            "verified_by_live_replay": (
                probe_results["P-CE16-6DEC"]["python"]["outcome"] == "GOLD_VERIFIED_VIOLATION"
                and probe_results["P-CE16-7DEC"]["python"]["outcome"] == "CALLER_REPORTED_BREACH_SPANS_CORROBORATED"
                and probe_results["P-CE16-7DEC"]["python"]["micro_units_str"] is None
                and len(probe_divs["P-CE16-6DEC"]) == 0
                and len(probe_divs["P-CE16-7DEC"]) == 0
            ),
        },
    ]

    blind_count = sum(1 for c in counterexamples if c["category"] == "blind_spot_counterexample")
    verified_count = sum(1 for c in counterexamples if c["verified_by_live_replay"] is True)
    peer_rt_name = "js" if require_js else "python"
    ce01_hi_peer = copy.deepcopy(probe_results["P-CE01-HI"][peer_rt_name])

    return {
        "runtimes_executed": sorted(runtimes_executed),
        "peer_rt_name": peer_rt_name,
        "ce01_hi_peer": ce01_hi_peer,
        "search_surfaces": {
            "S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP": {
                "method": "exhaustive_grid_minimax_search",
                "cliff_030": s1_030,
                "cliff_070": s1_070,
                "global_m8_p8": s1_glob,
                "total_logits_evaluated": s1_030["logits_scanned"] + s1_070["logits_scanned"] + s1_glob["logits_scanned"],
                "total_action_splits": s1_030["action_splits"] + s1_070["action_splits"] + s1_glob["action_splits"],
                "libm_platform_scope": "expf ULP deltas are measured against host platform C libm (bounded <= 2 ULPs, 0 decision splits).",
            },
            "S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF": {
                "method": wilson_scan["method"],
                "n_range": wilson_scan["n_range"],
                "nearest_boundary_pairs_checked": wilson_scan["nearest_boundary_pairs_checked"],
                "decimal_80digit_pairs_computed": wilson_scan["decimal_80digit_pairs_computed"],
                "disagreements_count": wilson_scan["disagreements_count"],
                "disagreement_pairs_sha256": wilson_scan["disagreement_pairs_sha256"],
            },
            "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX": {
                "method": "targeted_adversarial_boundary_probes",
                "counterexamples_emitted": 5,
                "blind_spot_counterexamples": 3,
                "boundary_cliff_witnesses": 2,
            },
            "S4_SARIF_210_NESTING_AND_ANCHORING_MINIMAX": {
                "method": "targeted_adversarial_boundary_probes",
                "counterexamples_emitted": 2,
                "runtimes": ["python", "js"] if require_js else ["python"],
            },
            "S5_MICRODOLLAR_10E12_PRECISION_AND_OVERFLOW_MINIMAX": {
                "method": "targeted_adversarial_boundary_probes",
                "counterexamples_emitted": 3,
                "newly_discovered_limitation_id": "LIM-12-JSON-NUMBER-MICRODOLLAR-BINARY64-CLIFF",
                "runtimes": ["python", "js"] if require_js else ["python"],
            },
        },
        "parity": {
            "atomic_probes_checked": len(probes),
            "decision_divergences": total_probe_divs,
            "max_probe_all_pairs_ulp": global_probe_max_ulp,
            "all_runtimes_agree": total_probe_divs == 0,
            "native_feature_input_scope": (
                "Surface 1 vericull_gbdt_eval and Surface 3 vericull_aho_corasick_sweep_ex take raw C inputs directly; "
                "adjudicate_402 probes pass Python-computed VCSF-36 features, language code, and CWE ID to native ABI "
                "while JS runs its own verifier-core.js feature extractor independently."
            ),
        },
        "summary": {
            "surfaces_searched": 5,
            "counterexamples_total": len(counterexamples),
            "counterexamples_verified_live": verified_count,
            "blind_spot_counterexamples": blind_count,
            "boundary_cliff_witnesses": sum(1 for c in counterexamples if c["category"] == "boundary_cliff_witness"),
            "floating_point_discrepancy_witnesses": sum(1 for c in counterexamples if c["category"] == "floating_point_discrepancy_witness"),
            "gbdt_logits_minimax_scanned": s1_030["logits_scanned"] + s1_070["logits_scanned"] + s1_glob["logits_scanned"],
            "wilson_boundary_pairs_scanned": wilson_scan["nearest_boundary_pairs_checked"],
            "wilson_binary32_disagreements_proven": wilson_scan["disagreements_count"],
        },
        "counterexamples": counterexamples,
    }


# ---------------------------------------------------------------------------
# 4 Live Negative Controls (NC-P8-1..4)
# ---------------------------------------------------------------------------
def run_negative_controls(
    root: Path,
    report_draft: dict[str, Any],
    peer_rt_name: str,
    ce01_hi_peer: dict[str, Any],
) -> list[dict[str, Any]]:
    controls: list[dict[str, Any]] = []

    # Clean baseline prerequisite: unmodified report_draft must pass static verify_report with 0 errors
    base_errs, _ = verify_report(report_draft, root, require_controls=False, recompute=False)

    # NC-P8-1: Mutating counterexample payload or payload_sha256 rejected by verify_report() with exact errors
    bad_sha = copy.deepcopy(report_draft)
    bad_sha["counterexamples"][0]["payload_sha256"] = "0" * 64
    e1a, _ = verify_report(bad_sha, root, require_controls=False, recompute=False)
    bad_pay = copy.deepcopy(report_draft)
    bad_pay["counterexamples"][6]["payload"]["record"]["repro_passes"] = 3
    e1b, _ = verify_report(bad_pay, root, require_controls=False, recompute=False)
    controls.append({
        "id": "NC-P8-1-forged-payload-sha-rejected",
        "kind": "proof_carrying_integrity_control",
        "caught": bool(
            base_errs == []
            and e1a == ["CE-01: payload_sha256 disagrees with canonical payload digest"]
            and e1b == ["CE-07: payload_sha256 disagrees with canonical payload digest"]
        ),
        "detail": f"Clean baseline (0 errs) -> verify_report rejected tampered payload_sha256 ({len(e1a)} exact err) and unsealed payload edit ({len(e1b)} exact err).",
    })

    # NC-P8-2: Falsifying Wilson exact proof witness rejected by live 80-digit Decimal check in verify_report()
    bad_wilson = copy.deepcopy(report_draft)
    bad_wilson["counterexamples"][3]["proof_witness"]["exact_rational_quorum_ge_050"] = (
        bad_wilson["counterexamples"][3]["proof_witness"]["binary32_quorum_ge_050"]
    )
    e2, _ = verify_report(bad_wilson, root, require_controls=False, recompute=False)
    controls.append({
        "id": "NC-P8-2-falsified-wilson-proof-rejected",
        "kind": "exact_decimal_proof_control",
        "caught": bool(
            base_errs == []
            and e2 == [
                "CE-04: Wilson exact_rational_quorum_ge_050 disagrees with 80-digit Decimal",
                "CE-04: Wilson counterexample does not prove disagreement",
            ]
        ),
        "detail": f"Clean baseline (0 errs) -> independent 80-digit Decimal Wilson verifier caught falsified quorum witness ({len(e2)} exact errs).",
    })

    # NC-P8-3: Suppressing or reclassifying disclosed blind-spot counterexample CE-15 rejected with exact error lists
    sup_drop = copy.deepcopy(report_draft)
    sup_drop["counterexamples"] = [c for c in sup_drop["counterexamples"] if c["id"] != "CE-15"]
    e3a, _ = verify_report(sup_drop, root, require_controls=False, recompute=False)
    sup_reclass = copy.deepcopy(report_draft)
    sup_reclass["counterexamples"][14]["category"] = "boundary_cliff_witness"
    e3b, _ = verify_report(sup_reclass, root, require_controls=False, recompute=False)
    controls.append({
        "id": "NC-P8-3-blind-spot-suppression-rejected",
        "kind": "blind_spot_disclosure_control",
        "caught": bool(
            base_errs == []
            and e3a == ["counterexamples IDs do not match CE-01..CE-16"]
            and e3b == ["blind_spot_counterexample ID set mismatch: ['CE-15']"]
        ),
        "detail": (
            f"Clean baseline (0 errs) -> verify_report caught CE-15 removal ({len(e3a)} exact err) "
            f"and blind-spot reclassification ({len(e3b)} exact err naming CE-15)."
        ),
    })

    # NC-P8-4: Same-input 1-line C++17 temp-copy mutant shifts 0.30f threshold to 0.35f -> diverges on CE-01 HI (0xbf58e883)
    with tempfile.TemporaryDirectory(prefix="vericull-p8-mutant-") as td:
        src_text = (root / SOURCE_REL).read_text(encoding="utf-8")
        needle_stmt = "} else if (prob >= 0.30f) {"
        mut_stmt = "} else if (prob >= 0.35f) {"
        if src_text.count(needle_stmt) != 1:
            raise Phase8Error(f"expected single '{needle_stmt}' in {SOURCE_REL}, found {src_text.count(needle_stmt)}")
        mut_cpp = Path(td) / "vericull_core_p8_mut.cpp"
        mut_cpp.write_text(src_text.replace(needle_stmt, mut_stmt, 1), encoding="utf-8")
        ext = ".dylib" if platform.system() == "Darwin" else ".so"
        mut_lib = load_native_lib(build_native_from_cpp(root / "include", mut_cpp, Path(td) / f"libmut{ext}"))
        tree1_c = c_trees([{"si": [-1], "sc": [0.0], "lc": [-1], "rc": [-1], "bw": [0.0]}])
        zero_feats_c = (ctypes.c_float * NFEAT)(*([0.0] * NFEAT))
        act_m, pb_m = eval_gbdt_bits_native(mut_lib, tree1_c, zero_feats_c, 0xBF58E883)
        mut_res = {"outcome": ACTIONS[act_m], "action": act_m, "prob_bits": pb_m}
    divs, _ = compare_probe_results("gbdt_bits", {"native_mutant": mut_res, peer_rt_name: ce01_hi_peer})
    controls.append({
        "id": "NC-P8-4-same-input-native-cliff-mutant-caught",
        "kind": "live_same_input_runtime_mutant_control",
        "caught": bool(
            len(divs) > 0
            and mut_res["outcome"] == "ACTION_CULL"
            and ce01_hi_peer.get("outcome") == "ACTION_QUARANTINE"
        ),
        "detail": (
            f"Same unmodified CE-01 HI logit 0xbf58e883 evaluated on 1-line C++17 0.30f->0.35f mutant "
            f"({mut_res['outcome']}) vs unmodified live {peer_rt_name} ({ce01_hi_peer.get('outcome')}) "
            f"triggered {len(divs)} divergences."
        ),
    })

    if tuple(c["id"] for c in controls) != EXPECTED_NC_IDS or not all(c["caught"] is True for c in controls):
        raise Phase8Error(f"Phase 8 negative controls failed: {controls}")
    return controls


# ---------------------------------------------------------------------------
# Strict Self-Verifier
# ---------------------------------------------------------------------------
def _verify_published_rt_summary(
    obs: Any, expected_outcome: str, max_ulp: int, label: str, *, require_native: bool = True, require_js_field: bool = True,
) -> list[str]:
    errs: list[str] = []
    if not isinstance(obs, dict):
        return [f"{label}: observed_replay must be dict"]
    if obs.get("python_outcome") != expected_outcome:
        errs.append(f"{label}: python_outcome {obs.get('python_outcome')!r} != {expected_outcome!r}")
    if require_native and obs.get("native_fresh_outcome") != expected_outcome:
        errs.append(f"{label}: native_fresh_outcome {obs.get('native_fresh_outcome')!r} != {expected_outcome!r}")
    if require_js_field and obs.get("js_outcome") != expected_outcome:
        errs.append(f"{label}: js_outcome {obs.get('js_outcome')!r} != {expected_outcome!r}")
    if obs.get("divergences") != []:
        errs.append(f"{label}: divergences must be empty")
    ulp = obs.get("all_pairs_ulp_delta")
    if type(ulp) is not int or not (0 <= ulp <= max_ulp):
        errs.append(f"{label}: all_pairs_ulp_delta {ulp!r} outside 0..{max_ulp}")
    return errs


def _collect_published_ulps(ces: list[Any]) -> list[int]:
    ulps: list[int] = []
    for c in ces:
        if not isinstance(c, dict):
            continue
        obs = c.get("observed_replay")
        if not isinstance(obs, dict):
            continue
        if "all_pairs_ulp_delta" in obs:
            if type(obs["all_pairs_ulp_delta"]) is int:
                ulps.append(obs["all_pairs_ulp_delta"])
        else:
            for sub in obs.values():
                if isinstance(sub, dict) and type(sub.get("all_pairs_ulp_delta")) is int:
                    ulps.append(sub["all_pairs_ulp_delta"])
    return ulps


def verify_report(
    report: dict[str, Any],
    root: Path = DEFAULT_ROOT,
    *,
    require_controls: bool = True,
    recompute: bool = True,
    require_js: bool = True,
    recompute_controls: bool = False,
) -> tuple[list[str], dict[str, Any]]:
    errs: list[str] = []
    meta: dict[str, Any] = {
        "published_runtimes": [],
        "replayed_runtimes": [],
        "skipped_runtimes": [],
        "published_controls_caught": 0,
        "replayed_controls_caught": 0,
        "published_max_probe_ulp": None,
        "replayed_max_probe_ulp": None,
        "same_host_libm_exact_ulp_checked": False,
        "js_runtime_replayed": False,
        "partial_replay": not require_js,
    }
    if not isinstance(report, dict):
        return ["phase8 report must be a JSON object"], meta

    if set(report.keys()) != EXPECTED_TOP_KEYS:
        errs.append(f"top-level key mismatch: {sorted(set(report.keys()) ^ EXPECTED_TOP_KEYS)}")
    if report.get("schema") != SCHEMA:
        errs.append(f"schema mismatch: {report.get('schema')!r}")
    if report.get("generated_on") != GENERATED_ON:
        errs.append(f"generated_on mismatch: {report.get('generated_on')!r}")
    if report.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY":
        errs.append("accreditation_status must be NOT_ACCREDITED_DRY_LAB_ONLY")
    if report.get("composite_score") != "none":
        errs.append("composite_score must be 'none'")
    if report.get("human_auditor_decision") is not None:
        errs.append("human_auditor_decision must be null")
    if type(report.get("field_exploit_execution")) is not int or report.get("field_exploit_execution") != 0:
        errs.append("field_exploit_execution must be integer 0")

    expected_anchor = {"ko": MANIFESTO_KO, "en": MANIFESTO_EN, "author": MANIFESTO_AUTHOR}
    if not _json_strict_equal(report.get("manifesto_anchor"), expected_anchor):
        errs.append("manifesto_anchor mismatch")
    if report.get("native_source_sha256") != combined_native_source_sha256(root):
        errs.append("native_source_sha256 mismatch")
    if report.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append("native_source_sha256_formula mismatch")

    # Strict runtime roster validation
    rts = report.get("runtimes_executed")
    if not isinstance(rts, list) or not all(isinstance(x, str) for x in rts) or rts != sorted(set(rts)):
        errs.append("runtimes_executed must be sorted unique list of strings")
    else:
        rt_set = set(rts)
        if not rt_set.issubset(ALLOWED_RUNTIMES) or not REQUIRED_PUBLISHED_RUNTIMES.issubset(rt_set):
            errs.append(f"runtimes_executed roster invalid: {rts}")
        if _is_darwin_arm64() and "native_checked_in" not in rt_set:
            errs.append("Darwin arm64 published runtimes_executed must include native_checked_in")
        meta["published_runtimes"] = list(rts)

    summary = report.get("summary")
    if not isinstance(summary, dict):
        errs.append("missing summary object")
    else:
        for k in (
            "surfaces_searched", "counterexamples_total", "counterexamples_verified_live",
            "blind_spot_counterexamples", "boundary_cliff_witnesses",
            "floating_point_discrepancy_witnesses", "gbdt_logits_minimax_scanned",
            "wilson_boundary_pairs_scanned", "wilson_binary32_disagreements_proven",
        ):
            if k not in summary or type(summary[k]) is not int:
                errs.append(f"summary.{k} missing or non-int")
        if summary.get("surfaces_searched") != 5 or summary.get("counterexamples_total") != 16:
            errs.append("summary must cover 5 surfaces and 16 counterexamples")
        if summary.get("counterexamples_verified_live") != 16:
            errs.append("all 16 counterexamples must be verified_live")

    # Static internal self-consistency of published Surface 1 grids (membership, float value, action, pairwise vs all-pairs ULP)
    rep_surfaces = report.get("search_surfaces") if isinstance(report.get("search_surfaces"), dict) else {}
    rep_s1 = rep_surfaces.get("S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP") if isinstance(rep_surfaces.get("S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP"), dict) else {}
    if rep_s1.get("total_logits_evaluated") != 8195 or rep_s1.get("total_action_splits") != 0:
        errs.append("published S1 totals must be 8195 logits and 0 action splits")
    s1_grid_bits = expected_s1_grid_bit_sets()
    for grid_key, expected_n in (("cliff_030", 2049), ("cliff_070", 2049), ("global_m8_p8", 4097)):
        g = rep_s1.get(grid_key)
        if not isinstance(g, dict):
            errs.append(f"published S1 missing {grid_key}")
            continue
        if g.get("logits_scanned") != expected_n or g.get("action_splits") != 0:
            errs.append(f"published S1.{grid_key} logits_scanned or action_splits invalid")
        mulp = g.get("max_all_pairs_ulp_delta")
        if type(mulp) is not int or not (0 <= mulp <= 2):
            errs.append(f"published S1.{grid_key}.max_all_pairs_ulp_delta outside 0..2")
        ws = g.get("worst_case_sample")
        if not isinstance(ws, dict) or set(ws.keys()) != EXPECTED_WORST_SAMPLE_KEYS:
            errs.append(f"published S1.{grid_key}.worst_case_sample missing or key mismatch")
        else:
            lh = ws.get("logit_bits_hex")
            nh = ws.get("native_fresh_prob_bits_hex")
            ph = ws.get("python_prob_bits_hex")
            wu = ws.get("all_pairs_ulp_delta")
            nvp = ws.get("native_fresh_vs_python_ulp_delta")
            lv = ws.get("logit_value")
            if not (isinstance(lh, str) and HEX32_RE.fullmatch(lh) and isinstance(nh, str) and HEX32_RE.fullmatch(nh) and isinstance(ph, str) and HEX32_RE.fullmatch(ph)):
                errs.append(f"published S1.{grid_key}.worst_case_sample hex fields invalid")
            else:
                lb = int(lh, 16)
                if lb not in s1_grid_bits[grid_key]:
                    errs.append(f"published S1.{grid_key}.worst_case_sample logit {lh} not in grid")
                    continue
                if type(lv) is not float or lv != f32_from_bits(lb):
                    errs.append(f"published S1.{grid_key}.worst_case_sample logit_value disagrees with {lh}")
                exp_py_bits = py_sigmoid_f32_bits(lb)
                exp_py_hex = f"0x{exp_py_bits:08x}"
                if ph != exp_py_hex:
                    errs.append(f"published S1.{grid_key}.worst_case_sample python_prob_bits_hex {ph} != {exp_py_hex}")
                exp_py_prob = f32_from_bits(exp_py_bits)
                exp_act = ACTIONS[2 if exp_py_prob >= f32(0.70) else (1 if exp_py_prob >= f32(0.30) else 0)]
                if ws.get("router_action") != exp_act:
                    errs.append(f"published S1.{grid_key}.worst_case_sample router_action {ws.get('router_action')!r} != {exp_act!r}")
                if (
                    type(nvp) is not int
                    or type(wu) is not int
                    or abs(int(nh, 16) - int(ph, 16)) != nvp
                    or not (0 <= nvp <= wu <= 2)
                    or wu != mulp
                ):
                    errs.append(f"published S1.{grid_key}.worst_case_sample ULP internal mismatch")

    g_c030 = rep_s1.get("cliff_030") if isinstance(rep_s1.get("cliff_030"), dict) else {}
    g_c070 = rep_s1.get("cliff_070") if isinstance(rep_s1.get("cliff_070"), dict) else {}
    g_glob = rep_s1.get("global_m8_p8") if isinstance(rep_s1.get("global_m8_p8"), dict) else {}

    ces = report.get("counterexamples")
    if not isinstance(ces, list) or not all(isinstance(c, dict) for c in ces) or tuple(c.get("id") for c in ces) != EXPECTED_CE_IDS:
        errs.append("counterexamples IDs do not match CE-01..CE-16")
    else:
        blind_ids = {c["id"] for c in ces if c.get("category") == "blind_spot_counterexample"}
        if blind_ids != EXPECTED_BLIND_SPOT_CE_IDS:
            errs.append(f"blind_spot_counterexample ID set mismatch: {sorted(blind_ids ^ EXPECTED_BLIND_SPOT_CE_IDS)}")
        for c in ces:
            cid = c["id"]
            if c.get("surface") != EXPECTED_CE_SURFACE[cid]:
                errs.append(f"{cid}: surface {c.get('surface')!r} != expected {EXPECTED_CE_SURFACE[cid]!r}")
            if canonical_sha256(c.get("payload")) != c.get("payload_sha256"):
                errs.append(f"{cid}: payload_sha256 disagrees with canonical payload digest")
            if type(c.get("verified_by_live_replay")) is not bool or c["verified_by_live_replay"] is not True:
                errs.append(f"{cid}: verified_by_live_replay must be True")
            pw = c.get("proof_witness") if isinstance(c.get("proof_witness"), dict) else {}
            obs = c.get("observed_replay") if isinstance(c.get("observed_replay"), dict) else {}
            errs.extend(_validate_published_observed_leaves(cid, c.get("observed_replay")))

            # Static S1 internal self-consistency checks (dispatched strictly by CE ID)
            if cid == "CE-01":
                nm = pw.get("neighborhood_max_ulp")
                g_mulp = g_c030.get("max_all_pairs_ulp_delta")
                if type(nm) is not int or not (0 <= nm <= 2) or nm != g_mulp:
                    errs.append("CE-01: published neighborhood_max_ulp invalid or disagrees with S1.cliff_030")
                errs.extend(_verify_published_rt_summary(obs.get("lo"), "ACTION_CULL", nm if type(nm) is int else 2, "CE-01.lo"))
                errs.extend(_verify_published_rt_summary(obs.get("hi"), "ACTION_QUARANTINE", nm if type(nm) is int else 2, "CE-01.hi"))
            elif cid == "CE-02":
                nm = pw.get("neighborhood_max_ulp")
                g_mulp = g_c070.get("max_all_pairs_ulp_delta")
                if type(nm) is not int or not (0 <= nm <= 2) or nm != g_mulp:
                    errs.append("CE-02: published neighborhood_max_ulp invalid or disagrees with S1.cliff_070")
                errs.extend(_verify_published_rt_summary(obs.get("lo"), "ACTION_QUARANTINE", nm if type(nm) is int else 2, "CE-02.lo"))
                errs.extend(_verify_published_rt_summary(obs.get("hi"), "ACTION_ESCALATE", nm if type(nm) is int else 2, "CE-02.hi"))
            elif cid == "CE-03":
                pay = c.get("payload") if isinstance(c.get("payload"), dict) else {}
                if pay.get("logit_hex") != "0xc0dfa000" or pw.get("logit_hex") != "0xc0dfa000":
                    errs.append("CE-03: payload.logit_hex and proof_witness.logit_hex must equal '0xc0dfa000'")
                nh = pw.get("native_fresh_prob_hex")
                ph = pw.get("python_prob_hex")
                nvp = pw.get("native_fresh_vs_python_ulp_delta")
                ou = pw.get("observed_host_ulp_delta")
                gm = pw.get("global_scan_max_ulp")
                g_mulp = g_glob.get("max_all_pairs_ulp_delta")
                if not (isinstance(nh, str) and HEX32_RE.fullmatch(nh) and isinstance(ph, str) and HEX32_RE.fullmatch(ph)):
                    errs.append("CE-03: published prob hex fields invalid")
                else:
                    exp_py_hex = f"0x{py_sigmoid_f32_bits(0xC0DFA000):08x}"
                    if ph != exp_py_hex:
                        errs.append(f"CE-03: published python_prob_hex {ph} != {exp_py_hex}")
                    if (
                        type(nvp) is not int
                        or type(ou) is not int
                        or type(gm) is not int
                        or abs(int(nh, 16) - int(ph, 16)) != nvp
                        or not (0 <= nvp <= ou <= gm <= 2)
                        or gm != g_mulp
                    ):
                        errs.append("CE-03: published host ULP / global_scan_max_ulp internal mismatch")
                    ws_glob = g_glob.get("worst_case_sample") if isinstance(g_glob.get("worst_case_sample"), dict) else {}
                    if ws_glob.get("logit_bits_hex") == "0xc0dfa000":
                        if (
                            nh != ws_glob.get("native_fresh_prob_bits_hex")
                            or ph != ws_glob.get("python_prob_bits_hex")
                            or nvp != ws_glob.get("native_fresh_vs_python_ulp_delta")
                            or ou != ws_glob.get("all_pairs_ulp_delta")
                        ):
                            errs.append("CE-03: published bits/ULP disagree with S1.global_m8_p8.worst_case_sample on 0xc0dfa000")
                errs.extend(_verify_published_rt_summary(obs, "ACTION_CULL", 2, "CE-03"))
                if obs.get("all_pairs_ulp_delta") != ou:
                    errs.append("CE-03: observed_replay.all_pairs_ulp_delta disagrees with proof_witness.observed_host_ulp_delta")
            # Static S2 Wilson exact math + tie to live engine quorum & outcome (dispatched strictly by CE ID)
            elif cid in ("CE-04", "CE-05", "CE-06"):
                if (
                    type(pw.get("k")) is not int
                    or type(pw.get("n")) is not int
                    or not (1 <= pw["n"] <= 100000)
                    or not (0 <= pw["k"] <= pw["n"])
                ):
                    errs.append(f"{cid}: Wilson proof_witness k/n must satisfy int 0 <= k <= n <= 100000 and n >= 1")
                else:
                    lo32 = wilson_lower_f32_exact_ops(pw["k"], pw["n"])
                    lo_ex = wilson_lower_exact_decimal(pw["k"], pw["n"])
                    exp_b32_q = bool(lo32 >= 0.5)
                    exp_b32_out = "DETERMINISTIC_IMPACT/S4" if exp_b32_q else "FLAKY_FAULT/S2"
                    if pw.get("binary32_quorum_ge_050") is not exp_b32_q:
                        errs.append(f"{cid}: Wilson binary32_quorum_ge_050 mismatch")
                    if pw.get("expected_binary32_engine_outcome") != exp_b32_out:
                        errs.append(f"{cid}: Wilson expected_binary32_engine_outcome mismatch")
                    if pw.get("exact_rational_quorum_ge_050") is not (lo_ex >= decimal.Decimal("0.5")):
                        errs.append(f"{cid}: Wilson exact_rational_quorum_ge_050 disagrees with 80-digit Decimal")
                    if pw.get("exact_decimal_wilson_lower_20dp") != f"{lo_ex:.20f}":
                        errs.append(f"{cid}: Wilson exact_decimal_wilson_lower_20dp mismatch")
                    k_i, n_i = pw["k"], pw["n"]
                    if (
                        pw.get("exact_inequality_lhs_2kn_sq_1e12") != (2 * k_i - n_i) * (2 * k_i - n_i) * (10 ** 12)
                        or pw.get("exact_inequality_rhs_z2_n") != (1959964 * 1959964) * n_i
                    ):
                        errs.append(f"{cid}: Wilson exact integer inequality witness mismatch")
                    if (
                        pw.get("disagrees") is not True
                        or type(pw.get("binary32_quorum_ge_050")) is not bool
                        or type(pw.get("exact_rational_quorum_ge_050")) is not bool
                        or pw.get("binary32_quorum_ge_050") == pw.get("exact_rational_quorum_ge_050")
                    ):
                        errs.append(f"{cid}: Wilson counterexample does not prove disagreement")
                    if obs.get("quorum_met") is not exp_b32_q:
                        errs.append(f"{cid}: observed_replay.quorum_met disagrees with binary32 Wilson quorum")
                    errs.extend(_verify_published_rt_summary(obs, exp_b32_out, 2, f"{cid}.wilson"))
                    if not (isinstance(obs.get("seal"), str) and SEAL_RE.fullmatch(obs["seal"])):
                        errs.append(f"{cid}: observed_replay.seal missing or malformed")
            elif cid in STATIC_PW_OBS_CONTRACTS:
                for sub_key, pw_key, expected_outcome in STATIC_PW_OBS_CONTRACTS[cid]:
                    target_leaf = obs.get(sub_key) if sub_key is not None else obs
                    obs_out = target_leaf.get("python_outcome") if isinstance(target_leaf, dict) else None
                    pw_out = pw.get(pw_key)
                    if pw_out != expected_outcome:
                        errs.append(f"{cid}: proof_witness.{pw_key} {pw_out!r} != {expected_outcome!r}")
                    if obs_out != expected_outcome or obs_out != pw_out:
                        label = f"{cid}.{sub_key}" if sub_key is not None else cid
                        errs.append(f"{label}: observed_replay outcome {obs_out!r} disagrees with proof_witness.{pw_key} ({pw_out!r}) / expected {expected_outcome!r}")
                if cid == "CE-09":
                    if pw.get("ecmascript_parse_valid") is not True or pw.get("noregex_ecmascript_parse_valid") is not True:
                        errs.append("CE-09: published ecmascript_parse_valid flags must be True")
                elif cid == "CE-10":
                    if pw.get("ecmascript_parse_valid") is not True or pw.get("lexer_ambiguous") is not True:
                        errs.append("CE-10: published ecmascript_parse_valid and lexer_ambiguous must be True")
                elif cid == "CE-12":
                    if pw.get("claims_32_preserved_counts") != [32]:
                        errs.append("CE-12: proof_witness.claims_32_preserved_counts must equal [32]")
                elif cid == "CE-15":
                    pay = c.get("payload") if isinstance(c.get("payload"), dict) else {}
                    rj10 = pay.get("raw_json_1e10")
                    if not isinstance(rj10, str) or '"committed_amount_usd":10000000000.000001' not in rj10:
                        errs.append("CE-15: payload.raw_json_1e10 must literally contain exact token 10000000000.000001")
                    else:
                        try:
                            rj10_bytes = rj10.encode("utf-8")
                        except UnicodeEncodeError:
                            errs.append("CE-15: payload.raw_json_1e10 is not valid UTF-8 (unpaired surrogate)")
                        else:
                            if sha256_bytes(rj10_bytes) != pay.get("raw_json_1e10_sha256") or pw.get("raw_json_1e10_sha256") != pay.get("raw_json_1e10_sha256"):
                                errs.append("CE-15: raw_json_1e10_sha256 mismatch")

    parity = report.get("parity")
    if not isinstance(parity, dict):
        errs.append("missing parity object")
    else:
        for pk in ("atomic_probes_checked", "decision_divergences", "max_probe_all_pairs_ulp"):
            if pk not in parity or type(parity[pk]) is not int:
                errs.append(f"parity.{pk} missing or non-int")
        if parity.get("atomic_probes_checked") != EXPECTED_ATOMIC_PROBES:
            errs.append(f"parity.atomic_probes_checked must be {EXPECTED_ATOMIC_PROBES}")
        if type(parity.get("all_runtimes_agree")) is not bool or parity.get("all_runtimes_agree") is not True:
            errs.append("parity.all_runtimes_agree must be True")
        if parity.get("decision_divergences") != 0:
            errs.append("parity.decision_divergences must be 0")
        pmu = parity.get("max_probe_all_pairs_ulp")
        if type(pmu) is not int or not (0 <= pmu <= 2):
            errs.append("parity.max_probe_all_pairs_ulp outside 0..2")
        else:
            meta["published_max_probe_ulp"] = pmu
            if isinstance(ces, list):
                pub_ulps = _collect_published_ulps(ces)
                if not pub_ulps or max(pub_ulps) != pmu:
                    errs.append(f"parity.max_probe_all_pairs_ulp ({pmu}) disagrees with published counterexample ULPs (max={max(pub_ulps) if pub_ulps else None})")

    ledger_path = root / LEDGER_REL
    if not ledger_path.is_file():
        errs.append(f"required ledger missing on disk: {LEDGER_REL}")
    else:
        ledger = load_json_strict(ledger_path)
        lim_ids = {x.get("id") for x in (ledger.get("open_limitations") or []) if isinstance(x, dict)}
        for req_lim in (
            "LIM-02-DOCUMENTED-LEXER-BLIND-SPOTS",
            "LIM-07-WILSON-BINARY32-BOUNDARY",
            "LIM-08-LIBM-EXPF-ULP-BOUNDARY",
            "LIM-12-JSON-NUMBER-MICRODOLLAR-BINARY64-CLIFF",
        ):
            if req_lim not in lim_ids:
                errs.append(f"audit-defect-ledger.json missing {req_lim}")

    if require_controls:
        ncs = report.get("negative_controls")
        if not isinstance(ncs, list) or not all(isinstance(c, dict) for c in ncs) or tuple(c.get("id") for c in ncs) != EXPECTED_NC_IDS:
            errs.append("negative_controls IDs do not match expected tuple")
        elif not all(type(c.get("caught")) is bool and c["caught"] is True for c in ncs):
            errs.append("not all negative_controls are caught=true")
        else:
            meta["published_controls_caught"] = len(ncs)

    formal_path = root / "public" / "audit" / "formal-verification-report.json"
    if not formal_path.is_file():
        errs.append("missing public/audit/formal-verification-report.json for Wilson cross-check")
    else:
        formal_doc = load_json_strict(formal_path)
        s2_rep = rep_surfaces.get("S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF")
        s2_rep = s2_rep if isinstance(s2_rep, dict) else {}
        fv_wb = formal_doc.get("wilson_binary32_vs_rational_boundary")
        fv_wb = fv_wb if isinstance(fv_wb, dict) else {}
        if s2_rep.get("disagreement_pairs_sha256") != fv_wb.get("disagreement_pairs_sha256"):
            errs.append("S2 Wilson disagreement_pairs_sha256 disagrees with formal-verification-report.json")

    if recompute:
        fresh = run_minimax_search(root, require_js=require_js)
        meta["replayed_runtimes"] = fresh["runtimes_executed"]
        meta["skipped_runtimes"] = sorted(set(meta["published_runtimes"]) - set(fresh["runtimes_executed"]))
        meta["js_runtime_replayed"] = "js" in fresh["runtimes_executed"]
        meta["partial_replay"] = bool((not require_js) or meta["skipped_runtimes"])
        same_host_libm = bool(
            _is_darwin_arm64()
            and isinstance(rts, list)
            and "native_checked_in" in rts
            and "native_checked_in" in fresh["runtimes_executed"]
        )
        meta["same_host_libm_exact_ulp_checked"] = same_host_libm

        expected_replayed = {"native_fresh_build", "python"}
        if require_js:
            expected_replayed.add("js")
        if _is_darwin_arm64():
            expected_replayed.add("native_checked_in")
        if set(fresh["runtimes_executed"]) != expected_replayed:
            errs.append(f"replayed runtimes {fresh['runtimes_executed']} != expected {sorted(expected_replayed)}")

        fr_par = fresh["parity"]
        meta["replayed_max_probe_ulp"] = fr_par["max_probe_all_pairs_ulp"]
        if (
            not isinstance(parity, dict)
            or parity.get("atomic_probes_checked") != fr_par["atomic_probes_checked"]
            or fr_par["decision_divergences"] != 0
            or fr_par["all_runtimes_agree"] is not True
            or not (0 <= fr_par["max_probe_all_pairs_ulp"] <= 2)
            or (same_host_libm and parity.get("max_probe_all_pairs_ulp") != fr_par["max_probe_all_pairs_ulp"])
            or parity.get("native_feature_input_scope") != fr_par["native_feature_input_scope"]
        ):
            errs.append("recomputed parity disagrees with report on disk")

        if not _json_strict_equal(report.get("summary"), fresh["summary"]):
            errs.append("recomputed summary disagrees with report on disk")

        fr_s1 = fresh["search_surfaces"]["S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP"]
        if same_host_libm:
            if not _json_strict_equal(rep_s1, fr_s1):
                errs.append("recomputed S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP disagrees with report on disk")
        elif (
            rep_s1.get("method") != fr_s1["method"]
            or rep_s1.get("total_logits_evaluated") != fr_s1["total_logits_evaluated"]
            or rep_s1.get("total_action_splits") != 0
            or fr_s1["total_action_splits"] != 0
            or not _json_strict_equal(g_c030.get("discovered_transitions"), fr_s1["cliff_030"]["discovered_transitions"])
            or not _json_strict_equal(g_c070.get("discovered_transitions"), fr_s1["cliff_070"]["discovered_transitions"])
            or not _json_strict_equal(g_glob.get("discovered_transitions"), fr_s1["global_m8_p8"]["discovered_transitions"])
            or not (0 <= fr_s1["cliff_030"]["max_all_pairs_ulp_delta"] <= 2)
            or not (0 <= fr_s1["cliff_070"]["max_all_pairs_ulp_delta"] <= 2)
            or not (0 <= fr_s1["global_m8_p8"]["max_all_pairs_ulp_delta"] <= 2)
        ):
            errs.append("recomputed S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP disagrees with report on disk")

        for s_key in (
            "S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF",
            "S3_LEXER_7MODE_BOUNDARY_AND_AMBIGUITY_MINIMAX",
        ):
            if not _json_strict_equal(rep_surfaces.get(s_key), fresh["search_surfaces"][s_key]):
                errs.append(f"recomputed {s_key} disagrees with report on disk")

        for s_key in (
            "S4_SARIF_210_NESTING_AND_ANCHORING_MINIMAX",
            "S5_MICRODOLLAR_10E12_PRECISION_AND_OVERFLOW_MINIMAX",
        ):
            if require_js:
                if not _json_strict_equal(rep_surfaces.get(s_key), fresh["search_surfaces"][s_key]):
                    errs.append(f"recomputed {s_key} disagrees with report on disk")
            else:
                raw_s = rep_surfaces.get(s_key)
                rep_s = copy.deepcopy(raw_s) if isinstance(raw_s, dict) else {}
                if isinstance(rep_s.get("runtimes"), list):
                    rep_s["runtimes"] = [x for x in rep_s["runtimes"] if x != "js"]
                if not _json_strict_equal(rep_s, fresh["search_surfaces"][s_key]):
                    errs.append(f"recomputed {s_key} disagrees in partial --no-js replay")

        fresh_by_id = {c["id"]: c for c in fresh["counterexamples"]}
        for c in (ces if isinstance(ces, list) and all(isinstance(x, dict) for x in ces) else []):
            cid = c.get("id")
            if not isinstance(cid, str):
                errs.append("counterexample id must be str")
                continue
            fc = fresh_by_id.get(cid)
            if fc is None:
                errs.append(f"missing recomputed counterexample {cid}")
                continue
            if set(c.keys()) != set(fc.keys()):
                errs.append(f"recomputed {cid} top-level key mismatch")
            for k in ("id", "surface", "category", "ledger_ref", "title", "payload", "payload_sha256", "claim_statement"):
                if not _json_strict_equal(c.get(k), fc.get(k)):
                    errs.append(f"recomputed {cid}.{k} disagrees with report on disk")
            if fc["verified_by_live_replay"] is not True:
                errs.append(f"recomputed {cid} failed live replay")

            if cid in ("CE-01", "CE-02", "CE-03") and not same_host_libm:
                raw_pw = c.get("proof_witness")
                pw, fpw = (raw_pw if isinstance(raw_pw, dict) else {}), fc["proof_witness"]
                if not isinstance(raw_pw, dict) or set(pw.keys()) != set(fpw.keys()):
                    errs.append(f"recomputed {cid}.proof_witness key mismatch")
                if cid in ("CE-01", "CE-02"):
                    for pk in ("logit_lo_hex", "logit_hi_hex", "logit_ulp_distance", "prob_lo_hex", "prob_hi_hex", "neighborhood_logits_scanned", "neighborhood_action_splits"):
                        if not _json_strict_equal(pw.get(pk), fpw.get(pk)):
                            errs.append(f"recomputed {cid}.proof_witness.{pk} disagrees with report on disk")
                    if type(fpw.get("neighborhood_max_ulp")) is not int or not (0 <= fpw["neighborhood_max_ulp"] <= 2):
                        errs.append(f"recomputed {cid} neighborhood_max_ulp outside 0..2")
                    rep_obs = c.get("observed_replay")
                    if require_js:
                        obs_cmp, obs_errs = rep_obs, []
                    else:
                        obs_cmp, obs_errs = _strip_schema_js_outcome(cid, rep_obs)
                        errs.extend(obs_errs)
                    if not isinstance(obs_cmp, dict) or set(obs_cmp.keys()) != {"lo", "hi"}:
                        errs.append(f"recomputed {cid}.observed_replay key mismatch")
                    else:
                        for side in ("lo", "hi"):
                            r_cmp = obs_cmp.get(side)
                            f_side = fc["observed_replay"][side]
                            if not isinstance(r_cmp, dict) or set(r_cmp.keys()) != set(f_side.keys()):
                                errs.append(f"recomputed {cid}.observed_replay.{side} key mismatch")
                            elif (
                                r_cmp.get("python_outcome") != f_side["python_outcome"]
                                or r_cmp.get("native_fresh_outcome") != f_side["native_fresh_outcome"]
                                or (require_js and r_cmp.get("js_outcome") != f_side.get("js_outcome"))
                                or f_side["divergences"] != []
                                or not (0 <= f_side["all_pairs_ulp_delta"] <= 2)
                            ):
                                errs.append(f"recomputed {cid}.observed_replay.{side} disagrees with report on disk")
                else:
                    for pk in ("logit_hex", "python_prob_hex", "global_scan_logits", "global_scan_action_splits", "libm_platform_scope"):
                        if not _json_strict_equal(pw.get(pk), fpw.get(pk)):
                            errs.append(f"recomputed CE-03.proof_witness.{pk} disagrees with report on disk")
                    if (
                        type(fpw.get("native_fresh_vs_python_ulp_delta")) is not int
                        or type(fpw.get("observed_host_ulp_delta")) is not int
                        or type(fpw.get("global_scan_max_ulp")) is not int
                        or not (0 <= fpw["native_fresh_vs_python_ulp_delta"] <= fpw["observed_host_ulp_delta"] <= fpw["global_scan_max_ulp"] <= 2)
                    ):
                        errs.append("recomputed CE-03 host/global ULP bounds violated")
                    rep_obs, fr_obs = c.get("observed_replay"), fc["observed_replay"]
                    if require_js:
                        r_cmp = rep_obs
                    else:
                        r_cmp, obs_errs = _strip_schema_js_outcome(cid, rep_obs)
                        errs.extend(obs_errs)
                    if not isinstance(r_cmp, dict) or set(r_cmp.keys()) != set(fr_obs.keys()):
                        errs.append("recomputed CE-03.observed_replay key mismatch")
                    elif (
                        r_cmp.get("python_outcome") != fr_obs["python_outcome"]
                        or r_cmp.get("native_fresh_outcome") != fr_obs["native_fresh_outcome"]
                        or (require_js and r_cmp.get("js_outcome") != fr_obs.get("js_outcome"))
                        or fr_obs["divergences"] != []
                        or not (0 <= fr_obs["all_pairs_ulp_delta"] <= 2)
                    ):
                        errs.append("recomputed CE-03 observed outcomes disagree")
            elif require_js:
                if not _json_strict_equal(c, fc):
                    errs.append(f"recomputed {cid} disagrees with report on disk")
            else:
                # Partial --no-js replay on same-host libm (CE-01..CE-16) or non-S1 cross-host (CE-04..CE-16):
                # verify full proof_witness (except JS-only parse booleans on CE-09/10)
                # AND schema-validated non-JS observed_replay strictly.
                raw_pw = c.get("proof_witness")
                pw_c = copy.deepcopy(raw_pw) if isinstance(raw_pw, dict) else {}
                pw_f = copy.deepcopy(fc["proof_witness"])
                if not isinstance(raw_pw, dict):
                    errs.append(f"recomputed {cid}.proof_witness must be dict in partial --no-js replay")
                elif set(pw_c.keys()) != set(pw_f.keys()):
                    errs.append(f"recomputed {cid}.proof_witness key mismatch in partial --no-js replay")
                else:
                    for jsk in JS_ONLY_PROOF_KEYS.get(cid, ()):
                        if pw_c.get(jsk) is not True:
                            errs.append(f"published {cid}.proof_witness.{jsk} must be True")
                        pw_c.pop(jsk, None)
                        pw_f.pop(jsk, None)
                    if not _json_strict_equal(pw_c, pw_f):
                        errs.append(f"recomputed {cid}.proof_witness disagrees in partial --no-js replay")
                stripped_obs, obs_errs = _strip_schema_js_outcome(cid, c.get("observed_replay"))
                errs.extend(obs_errs)
                if not obs_errs and not _json_strict_equal(stripped_obs, fc["observed_replay"]):
                    errs.append(f"recomputed {cid}.observed_replay (non-JS) disagrees in partial --no-js replay")

        if recompute_controls and not errs:
            live_ncs = run_negative_controls(root, report, fresh["peer_rt_name"], fresh["ce01_hi_peer"])
            meta["replayed_controls_caught"] = sum(1 for c in live_ncs if c.get("caught") is True)
            if tuple(c["id"] for c in live_ncs) != EXPECTED_NC_IDS or meta["replayed_controls_caught"] != len(EXPECTED_NC_IDS):
                errs.append("live replayed negative controls failed")

    errs.extend(check_decoded_clean(report, REPORT_REL))
    return errs, meta


def verify_report_errors(report: dict[str, Any], root: Path = DEFAULT_ROOT, **kwargs: Any) -> list[str]:
    errs, _ = verify_report(report, root, **kwargs)
    return errs


def build_report(root: Path = DEFAULT_ROOT, *, require_js: bool = True) -> dict[str, Any]:
    ev = run_minimax_search(root, require_js=require_js)
    draft: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "composite_score": "none",
        "human_auditor_decision": None,
        "field_exploit_execution": 0,
        "manifesto_anchor": {
            "ko": MANIFESTO_KO,
            "en": MANIFESTO_EN,
            "author": MANIFESTO_AUTHOR,
        },
        "native_source_sha256": combined_native_source_sha256(root),
        "native_source_sha256_formula": NATIVE_SOURCE_FORMULA,
        "runtimes_executed": ev["runtimes_executed"],
        "parity": ev["parity"],
        "summary": ev["summary"],
        "search_surfaces": ev["search_surfaces"],
        "counterexamples": ev["counterexamples"],
        "negative_controls": [],
    }
    draft["negative_controls"] = run_negative_controls(root, draft, ev["peer_rt_name"], ev["ce01_hi_peer"])
    errs, _ = verify_report(draft, root, require_controls=True, recompute=False, require_js=require_js)
    if errs:
        raise Phase8Error("post-build self-verification failed: " + "; ".join(errs))
    return draft


def render(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Phase 8 Counter-ASI Boundary Analysis & Proof-Carrying Counterexamples")
    ap.add_argument("--verify", action="store_true", help="Re-run boundary analysis, 16 counterexamples, and 4 live controls")
    ap.add_argument("--repo-root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--no-js", action="store_true", help="Partial replay skipping Node.js runtime")
    args = ap.parse_args(argv)

    root = args.repo_root.resolve()
    require_js = not args.no_js
    out = root / REPORT_REL

    if args.verify:
        if not out.is_file():
            print(json.dumps({"verify": "FAIL", "errors": [f"missing {REPORT_REL}"]}), file=sys.stderr)
            return 1
        raw_out = out.read_bytes()
        report = loads_json_strict(raw_out.decode("utf-8"))
        errs, meta = verify_report(
            report, root, require_controls=True, recompute=True, require_js=require_js, recompute_controls=True
        )
        if errs:
            print(json.dumps({"verify": "FAIL", "errors": errs}, sort_keys=True), file=sys.stderr)
            return 1
        if not require_js:
            verify_label = "ok_partial_no_js"
        elif meta["skipped_runtimes"]:
            verify_label = "ok_partial_platform"
        else:
            verify_label = "ok"
        print(json.dumps({
            "verify": verify_label,
            "surfaces_searched": report["summary"]["surfaces_searched"],
            "counterexamples_verified": report["summary"]["counterexamples_verified_live"],
            "blind_spot_counterexamples": report["summary"]["blind_spot_counterexamples"],
            "gbdt_logits_scanned": report["summary"]["gbdt_logits_minimax_scanned"],
            "wilson_disagreements_proven": report["summary"]["wilson_binary32_disagreements_proven"],
            "published_runtimes": meta["published_runtimes"],
            "replayed_runtimes": meta["replayed_runtimes"],
            "skipped_runtimes": meta["skipped_runtimes"],
            "published_controls_caught": meta["published_controls_caught"],
            "replayed_controls_caught": meta["replayed_controls_caught"],
            "published_max_probe_ulp": meta["published_max_probe_ulp"],
            "replayed_max_probe_ulp": meta["replayed_max_probe_ulp"],
            "same_host_libm_exact_ulp_checked": meta["same_host_libm_exact_ulp_checked"],
            "js_runtime_replayed": meta["js_runtime_replayed"],
            "partial_replay": meta["partial_replay"],
            "report_sha256": sha256_bytes(raw_out),
        }, sort_keys=True))
        return 0

    if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise Phase8Error(
            "FAIL-CLOSED: writing public/audit/phase8-minimax-report.json mutates a signed v4.0.0 artifact; "
            "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
        )
    report = build_report(root, require_js=require_js)
    data = render(report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    print(json.dumps({
        "written": REPORT_REL,
        "surfaces_searched": report["summary"]["surfaces_searched"],
        "counterexamples_verified": report["summary"]["counterexamples_verified_live"],
        "blind_spot_counterexamples": report["summary"]["blind_spot_counterexamples"],
        "gbdt_logits_scanned": report["summary"]["gbdt_logits_minimax_scanned"],
        "wilson_disagreements_proven": report["summary"]["wilson_binary32_disagreements_proven"],
        "divergences": report["parity"]["decision_divergences"],
        "controls_caught": len(report["negative_controls"]),
        "report_sha256": sha256_bytes(data),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        sys.exit(2)
