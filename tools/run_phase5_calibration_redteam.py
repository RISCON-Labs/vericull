#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 5: Theoretical Variance-Derived 4*SE Statistical Calibration & Pre-Committed 512-Case Red-Team Evaluator.

Executes all 512 pre-committed cases in corpus/adversarial-redteam-512.v1.json (459 net-new inputs
plus 53 exact-input revalidations from corpus/adversarial-evasion-256.v1.json) across:
  - 352 core cases: checked-in native C++17 dylib (macOS), fresh C++17 rebuild from unmodified
    native/vericull_core.cpp, Python vericull.core, and Node.js public/scripts/verifier-core.js
  - 96 suite cases: Python vericull.suite and Node.js public/scripts/verifier-core.js
  - 64 SARIF 2.1.0 cases: Python vericull.cli and Node.js src/sarif.js (full normalized candidate
    anchors, URIs, snippets, claims, and telemetry parity; separated into OASIS SARIF 2.1.0
    schema/anchoring vs Vericull admission policy)

Contract conformance vs observed decisions:
  - Reports 448/448 non-blind-spot cases strictly as contract conformance (observed_outcome ==
    expected_outcome) without mislabeling tri-state holds or rejections as binary TP/TN.
  - Reports observed binary threshold confusion separately on the 64 synthetic 2-tree GBDT probes
    (ACTION_ESCALATE = POSITIVE, ACTION_CULL = NEGATIVE, ACTION_QUARANTINE = separate HOLD bucket)
    and on pure binary sweep cases.
  - Computes exact Poisson-Binomial DP distributions (exact two-sided p-values for heterogeneous
    fixed p_i), theoretical variance-derived 4*SE Bernoulli residual bounds, exact analytical
    Brier SE = (1/n)*sqrt(sum p(1-p)(1-2p)^2), exact Murphy Brier decomposition (identity residual
    < 1e-12), and direct verification of observed binary32 probability against pre-committed
    analytical calib_true_prob (max 1 ULP Python/JS vs analytical; max 2 ULP native expf vs Python/JS).
  - Retains all 64 documented_blind_spots misses openly under `known_limitations`
    (`counted_in_all_passed: false`), including explicit corpus erratum for `RT-12-64` (Verilog
    operator precedence `==` binding tighter than `|`: 31 semantically proven FNs, 1 erratum, 32 FPs).

Runs 5 live negative controls (NC-P5-1..5):
  - NC-P5-1-precommit-sha-tamper (exercises real precommit_sha() AND verify_report())
  - NC-P5-2-logit-shift-miscalibration (real vericull.core.eval_gbdt +2.5 logit shift)
  - NC-P5-3-parity-comparator-divergence (parity comparator mutation control)
  - NC-P5-4-blind-spot-suppression (self-verifier tamper control)
  - NC-P5-5-live-engine-needle-perturbation (real vericull.core.sweep_needles_aho_corasick vs JS)

Usage:
    python3 -I tools/run_phase5_calibration_redteam.py [--timing-out PATH]
    python3 -I tools/run_phase5_calibration_redteam.py --verify
"""
from __future__ import annotations

import sys
sys.dont_write_bytecode = True

import argparse
import copy
import hashlib
import importlib.util
import json
import math
import os
import platform
import re
import struct
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vericull import cli as vc_cli, core as vc_core  # noqa: E402
from tools import run_adversarial_benchmark as bench256  # noqa: E402

DATASET_REL = "corpus/adversarial-redteam-512.v1.json"
CORPUS_256_REL = "corpus/adversarial-evasion-256.v1.json"
GENERATOR_REL = "tools/build_redteam_512_corpus.py"
JS_EVAL_REL = "tools/eval_redteam_512_js.mjs"
REPORT_REL = "public/audit/phase5-calibration-report.json"
MODEL_REL = "native/vericull-gbdt-v4.json"
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
FORMAL_REPORT_REL = "public/audit/formal-verification-report.json"
PRECOMMIT_GIT_SHA = "15c89a78b369c98b649dcb0ba574ef74424d73bb"
PRECOMMIT_DATASET_SHA256 = "97173f83b146d22acb06717d45437aa3d3d50254224986244840c928103d4df9"
PRECOMMIT_GENERATOR_SHA256 = "85ca52d6d78d66575f5abdc105202500f2a035f75db745143830d956f2c6b2fc"
SCHEMA = "vericull.phase5-calibration-redteam.v1"
GENERATED_ON = "2026-11-23"
BLIND = "documented_blind_spots"
CALIB_CAT = "gbdt_calibration_stratified_probes"
SARIF_CAT = "sarif210_strict_admission_redteam"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")

PLATFORM_INDEPENDENT_ENGINE_FILES: tuple[str, ...] = (
    HEADER_REL,
    SOURCE_REL,
    "vericull/core.py",
    "vericull/suite.py",
    "vericull/cli.py",
    "public/scripts/verifier-core.js",
    "src/sarif.js",
    MODEL_REL,
)

EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P5-1-precommit-sha-tamper",
    "NC-P5-2-logit-shift-miscalibration",
    "NC-P5-3-parity-comparator-divergence",
    "NC-P5-4-blind-spot-suppression",
    "NC-P5-5-live-engine-needle-perturbation",
)

# L4: Exact per-case attribution verified against official OASIS SARIF 2.1.0 JSON Schema
# (https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json):
#   - 28 unconditional structural JSON Schema violations (Draft 7 without format checker)
#   - +1 RFC 3986 uri-reference format violation (RT-11-22: uri=" \t ") when format checker is enabled (29 total)
#   - 19 Vericull stricter fail-closed admission & anchoring policies (including RT-11-14 empty tool.driver.name)
OASIS_SARIF_JSON_SCHEMA_STRUCTURAL_VIOLATION_IDS = frozenset({
    "RT-11-01", "RT-11-02", "RT-11-03",  # root must be object
    "RT-11-04", "RT-11-05", "RT-11-06", "RT-11-07", "RT-11-08",  # version required & enum ["2.1.0"]
    "RT-11-10", "RT-11-11", "RT-11-13",  # runs array, run object, results array when present
    "RT-11-16", "RT-11-17",  # tool required, tool.driver.name must be string
    "RT-11-18", "RT-11-20", "RT-11-23", "RT-11-24", "RT-11-26",  # result object, message required, region/properties object, ruleId string
    "RT-11-27", "RT-11-28", "RT-11-29", "RT-11-30", "RT-11-31", "RT-11-32", "RT-11-33", "RT-11-34", "RT-11-38",  # invocations array/object, executionSuccessful required boolean
    "RT-11-44",  # region.startLine minimum: 1
})

OASIS_SARIF_JSON_SCHEMA_FORMAT_VIOLATION_IDS = frozenset({
    "RT-11-22",  # artifactLocation.uri = " \t " violates format: "uri-reference" (RFC 3986)
})

OASIS_SARIF_JSON_SCHEMA_VIOLATION_IDS = (
    OASIS_SARIF_JSON_SCHEMA_STRUCTURAL_VIOLATION_IDS | OASIS_SARIF_JSON_SCHEMA_FORMAT_VIOLATION_IDS
)

VERICULL_SARIF_ADMISSION_POLICY_IDS = frozenset({
    "RT-11-09",  # runs: [] (OASIS schema allows empty runs array)
    "RT-11-12",  # run missing results (OASIS run.required is ["tool"] only)
    "RT-11-14",  # empty tool.driver.name "" (OASIS schema checks type string with no minLength)
    "RT-11-15",  # whitespace-only tool.driver.name (OASIS schema checks type string only)
    "RT-11-19",  # blank message.text (OASIS allows empty text or id)
    "RT-11-21",  # empty locations array (OASIS result.locations is optional)
    "RT-11-25",  # blank ruleId (OASIS only requires string)
    "RT-11-35", "RT-11-36", "RT-11-37",  # executionSuccessful=false (valid OASIS failed-run report; rejected by Vericull fail-closed gate)
    "RT-11-39", "RT-11-40", "RT-11-41", "RT-11-42", "RT-11-43", "RT-11-45", "RT-11-46", "RT-11-47",  # Vericull strict snippet anchoring (RT-11-40/45 also violate OASIS prose 3.30.14/3.30.7)
    "RT-11-48",  # properties.claims > 32 (VERICULL_MAX_CLAIMS product cap)
})

# L3: Exact closed full-string (\Z) allowlists of documented validation error messages (no trailing \n, no open prefix catch-all).
EXACT_CORE_REJECT_PATTERNS = (
    re.compile(r"\AVC-R02 violation: repro_passes cannot exceed repro_attempts\Z"),
    re.compile(r"\AVC-R02 violation: repro_passes=\d+ outside valid range 0\.\.100000\Z"),
    re.compile(r"\AVC-R02 violation: s3_passes cannot exceed repro_passes\Z"),
    re.compile(r"\AVC-R02 violation: s4_passes cannot exceed repro_passes\Z"),
    re.compile(r"\AVC-R02 violation: s4_passes cannot exceed s3_passes\Z"),
    re.compile(r"\AVC-R02 violation: base_score_logit is non-finite\Z"),
    re.compile(r"\AVC-R02 violation: feature\[\d+\] is non-finite\Z"),
    re.compile(r"\AVC-R02 violation: float32 overflow\Z"),
    re.compile(r"\AVC-R02 violation: tree\[\d+\] cycle detected\Z"),
    re.compile(r"\AVC-R02 violation: tree\[\d+\] has nodes unreachable from the root\Z"),
    re.compile(r"\AVC-R02 violation: tree\[\d+\] invalid child index at node \d+\Z"),
    re.compile(r"\AVC-R02 violation: tree\[\d+\] invalid node count \d+\Z"),
    re.compile(r"\AVC-R02 violation: tree\[\d+\] node \d+ has a non-finite value\Z"),
    re.compile(r"\AVC-R02 violation: tree\[\d+\] split feature -?\d+ out of range\Z"),
    re.compile(r"\Artl_source \(Verilog/SystemVerilog UTF-8 text\) is required\Z"),
)

EXACT_SARIF_LOG_ERRORS: dict[str, tuple[re.Pattern[str], ...]] = {
    "invalid_sarif_payload": (
        re.compile(r"\Ainvalid_sarif_payload: SARIF log must be an object\Z"),
    ),
    "unsupported_sarif_version": (
        re.compile(r'\Aunsupported_sarif_version: SARIF log must declare "version": "2\.1\.0"\Z'),
    ),
    "invalid_sarif_runs": (
        re.compile(r"\Ainvalid_sarif_runs: SARIF must contain at least one run \(a nonempty runs array\)\Z"),
        re.compile(r"\Ainvalid_sarif_runs: runs\[\d+\] must be an object\Z"),
        re.compile(r"\Ainvalid_sarif_runs: runs\[\d+\] must provide a results array\Z"),
        re.compile(r"\Ainvalid_sarif_runs: runs\[\d+\]\.tool\.driver\.name must be a nonempty string\Z"),
    ),
    "invalid_sarif_result": (
        re.compile(r"\Ainvalid_sarif_result: runs\[\d+\]\.results\[\d+\] must be an object\Z"),
        re.compile(r"\Ainvalid_sarif_result: runs\[\d+\]\.results\[\d+\] message\.text must be a nonempty string\Z"),
        re.compile(r"\Ainvalid_sarif_result: runs\[\d+\]\.results\[\d+\] locations must be a nonempty array\Z"),
        re.compile(r"\Ainvalid_sarif_result: runs\[\d+\]\.results\[\d+\] locations\[\d+\]\.physicalLocation\.artifactLocation\.uri must be a nonempty string\Z"),
        re.compile(r"\Ainvalid_sarif_result: runs\[\d+\]\.results\[\d+\] locations\[\d+\]\.physicalLocation\.region must be an object\Z"),
        re.compile(r"\Ainvalid_sarif_result: runs\[\d+\]\.results\[\d+\] properties must be an object\Z"),
        re.compile(r"\Ainvalid_sarif_result: runs\[\d+\]\.results\[\d+\] ruleId must be a nonempty string when present\Z"),
    ),
}

EXACT_SARIF_INVOCATION_PATTERNS = (
    re.compile(r"\Ainvalid_sarif_invocations: runs\[\d+\]\.invocations must be an array when present\Z"),
    re.compile(r"\Ainvalid_sarif_invocations: runs\[\d+\]\.invocations\[\d+\] must be an object\Z"),
    re.compile(r"\Ainvalid_sarif_invocations: runs\[\d+\]\.invocations\[\d+\]\.executionSuccessful must be a boolean\Z"),
)

EXACT_SARIF_INCOMPLETE_RE = re.compile(
    r"\ASARIF run \d+ reports invocations\[\]\.executionSuccessful=false; an unfinished scan cannot pass the gate, rerun the scanner\Z"
)

EXACT_SARIF_REGION_ERRORS = frozenset({
    "SARIF region with an explicit zero length cannot anchor a nonempty snippet",
    "unsupported SARIF region: a snippet needs byteOffset with byteLength, or startLine, to be anchored",
    "unsupported SARIF region: byteOffset and byteLength must be given together",
    "unsupported SARIF region: startLine/endLine do not address lines of the source",
    "unsupported SARIF region: the addressed lines are empty",
})

CORPUS_ERRATA: list[dict[str, Any]] = [
    {
        "id": "RT-12-64",
        "category": BLIND,
        "issue": "verilog_operator_precedence_in_corpus_fixture",
        "detail": (
            "Pre-committed fixture RT-12-64 (commit 15c89a78b369c98b649dcb0ba574ef74424d73bb, preserved unmodified) "
            "contains `u = (w == 32'h0000_0000 | 32'hdead_beef);`. Because Verilog `==` binds tighter than "
            "bitwise `|`, the expression parses as `(w == 32'h0000_0000) | 32'hdead_beef`, making 1-bit output `u` "
            "constantly 1 on known inputs rather than a conditional trigger. Consequently, of the 64 disclosed "
            "documented_blind_spots misses, 31 are semantically proven FNs, 1 (RT-12-64) is a corpus-expression "
            "erratum, and 32 are FPs."
        ),
        "remediation_policy": "Preserve pre-committed corpus immutable; fix expression parentheses only in any future corpus version.",
    }
]


class Phase5Error(RuntimeError):
    pass


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise Phase5Error(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _no_nonfinite_const(tok: str) -> Any:
    raise Phase5Error(f"non-finite JSON constant {tok!r}")


def _finite_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise Phase5Error(f"non-finite JSON float {tok!r}")
    return val


def load_strict_json(raw_bytes: bytes) -> Any:
    if b"\x00" in raw_bytes:
        raise Phase5Error("JSON input contains forbidden NUL byte")
    return json.loads(
        raw_bytes.decode("utf-8"),
        object_pairs_hook=_no_dup_keys,
        parse_constant=_no_nonfinite_const,
        parse_float=_finite_float,
    )


def f32_from_bits(bits: int) -> float:
    return struct.unpack("<f", struct.pack("<I", int(bits)))[0]


def f32_bits(val: float) -> int:
    return struct.unpack("<I", struct.pack("<f", float(val)))[0]


def f32_round(val: float) -> float:
    return struct.unpack("<f", struct.pack("<f", float(val)))[0]


def sha256_file(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True).stdout


PINNED_DYLIB_SHA256 = "681e20a4d51e4a1a38acf5656098784317c7cbebb24a0e2ae79f1481e1af0182"
PRECOMMIT_GIT_ABSENT_REASON = "commit_object_absent_cleanroom"
PRECOMMIT_STATUS_GIT_VERIFIED = "git_and_digest_verified"
PRECOMMIT_STATUS_DIGEST_ONLY = f"digest-verified, git precommit not verifiable ({PRECOMMIT_GIT_ABSENT_REASON})"


def probe_precommit_commit_object(root: Path = ROOT, sha: str = PRECOMMIT_GIT_SHA) -> tuple[str, str]:
    """3-state git commit-object probe: ('present'|'absent'|'error', detail).

    Never collapses a git launch or odb error into 'absent': 'absent' is returned only when
    `.git` does not exist OR `git cat-file --batch-check` exits 0 and explicitly prints
    `<sha> missing`.
    """
    if not (root / ".git").exists():
        return "absent", "no_git_dir"
    try:
        res = subprocess.run(
            ["git", "cat-file", "--batch-check=%(objecttype)"],
            input=f"{sha}\n",
            cwd=root,
            capture_output=True,
            text=True,
        )
    except OSError as exc:
        return "error", f"git_launch_error: {exc}"
    if res.returncode != 0:
        return "error", f"git_odb_error (rc={res.returncode}): {res.stderr.strip()}"
    line = res.stdout.strip()
    if line == "commit":
        return "present", "commit_present"
    if line == f"{sha} missing":
        return "absent", PRECOMMIT_GIT_ABSENT_REASON
    return "error", f"unexpected_git_object: {line!r}"


def precommit_commit_object_present(sha: str = PRECOMMIT_GIT_SHA, root: Path = ROOT) -> bool:
    """True only when .git exists and the full 40-hex commit object is verified present."""
    state, _ = probe_precommit_commit_object(root, sha)
    return state == "present"


def precommit_sha(
    dataset_sha: str,
    *,
    dataset_bytes: bytes | None = None,
    generator_bytes: bytes | None = None,
    require_git_precommit: bool = False,
) -> tuple[str, bool | None]:
    """Verify pinned SHA-256 of dataset and generator (fail-closed in every mode).

    3-state git result: when the pinned pre-commit object exists in the local git odb, the git
    pre-commit blobs are also verified against the single-read bytes and any mismatch is a hard
    failure (returns True). When there is no .git or git explicitly reports the object missing
    (clean-room public export, commit_object_absent_cleanroom), the result is None, never True.
    Git launch/odb errors always fail closed. Passing require_git_precommit=True fails closed
    unless present and verified.
    """
    if dataset_sha != PRECOMMIT_DATASET_SHA256:
        raise Phase5Error(f"512-case dataset sha256 ({dataset_sha}) disagrees with pre-committed digest ({PRECOMMIT_DATASET_SHA256})")
    gen_bytes = (ROOT / GENERATOR_REL).read_bytes() if generator_bytes is None else generator_bytes
    if hashlib.sha256(gen_bytes).hexdigest() != PRECOMMIT_GENERATOR_SHA256:
        raise Phase5Error(f"{GENERATOR_REL} sha256 disagrees with pre-committed digest ({PRECOMMIT_GENERATOR_SHA256})")
    state, detail = probe_precommit_commit_object(ROOT, PRECOMMIT_GIT_SHA)
    if state == "error":
        raise Phase5Error(f"FAIL-CLOSED: git pre-commit probe failed ({detail})")
    if state == "present":
        sha = git("log", "-n", "1", "--format=%H", "--", DATASET_REL).decode().strip()
        if sha != PRECOMMIT_GIT_SHA:
            raise Phase5Error(f"512-case dataset commit ({sha}) disagrees with pinned pre-commit ({PRECOMMIT_GIT_SHA})")
        first = git("log", "--diff-filter=A", "--format=%H", "--", DATASET_REL).decode().split()
        if first != [sha]:
            raise Phase5Error("512-case dataset was modified after its initial pre-commit")
        ds_bytes = (ROOT / DATASET_REL).read_bytes() if dataset_bytes is None else dataset_bytes
        for rel, expected_bytes in ((DATASET_REL, ds_bytes), (GENERATOR_REL, gen_bytes)):
            if git("show", f"{sha}:{rel}") != expected_bytes:
                raise Phase5Error(f"{rel} differs from its pre-committed git blob {sha}")
        return sha, True
    if require_git_precommit:
        raise Phase5Error(
            f"FAIL-CLOSED: --require-git-precommit set, but pre-commit git object is absent ({PRECOMMIT_GIT_ABSENT_REASON})"
        )
    return PRECOMMIT_GIT_SHA, None


def generator_reproduces(dataset_bytes: bytes, generator_bytes: bytes | None = None) -> bool:
    gen_bytes = (ROOT / GENERATOR_REL).read_bytes() if generator_bytes is None else generator_bytes
    if hashlib.sha256(gen_bytes).hexdigest() != PRECOMMIT_GENERATOR_SHA256:
        raise Phase5Error(f"{GENERATOR_REL} sha256 disagrees with pre-committed digest ({PRECOMMIT_GENERATOR_SHA256})")
    with tempfile.TemporaryDirectory(prefix="vc-p5-gen-") as td:
        gen_copy = Path(td) / "build_redteam_512_corpus.py"
        gen_copy.write_bytes(gen_bytes)
        spec = importlib.util.spec_from_file_location("vc_build_redteam_512", gen_copy)
        if spec is None or spec.loader is None:
            raise Phase5Error(f"cannot load generator {GENERATOR_REL}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.build() == dataset_bytes


# ---------------------------------------------------------------------------
# Exact statistical functions (stdlib only, zero third-party deps)
# ---------------------------------------------------------------------------
def _safe_z(abs_diff: float, se: float) -> float:
    if se > 0.0:
        return abs_diff / se
    if abs_diff == 0.0:
        return 0.0
    raise Phase5Error(f"zero theoretical SE with non-zero calibration residual {abs_diff}")


def _json_strict_equal(a: Any, b: Any) -> bool:
    """RFC 8259 JSON-type-aware deep equality (M7): distinguishes JSON boolean from JSON number
    (True != 1, False != 0) while treating JSON numbers (int/float) uniformly (1 == 1.0)."""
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


def strict_json_parity_divergences(results: dict[str, dict[str, Any]]) -> list[str]:
    """Strict JSON-type-aware cross-runtime comparator (M7): rejects Python bool/int aliasing
    (True == 1, False == 0) while preserving RFC 8259 JSON number equality (1 == 1.0)."""
    names = sorted(results)
    ref = bench256.comparable(results[names[0]])
    out: list[str] = []
    for name in names[1:]:
        other = bench256.comparable(results[name])
        if not _json_strict_equal(other, ref):
            keys = sorted(
                k for k in set(ref) | set(other)
                if (k not in ref) or (k not in other)
                or not _json_strict_equal(ref[k], other[k])
            )
            out.append(f"{names[0]} vs {name}: {','.join(keys)}")
    if "native" in results and "native_fresh_build" in results:
        n1, n2 = results["native"], results["native_fresh_build"]
        if (
            ("native_error_code" in n1) != ("native_error_code" in n2)
            or not _json_strict_equal(n1.get("native_error_code"), n2.get("native_error_code"))
        ):
            out.append("native vs native_fresh_build: native_error_code")
    return out


def _poisson_binomial_raw(ps: list[float], observed_k: int) -> tuple[float, float, float, float]:
    """Unrounded exact Poisson-Binomial DP: returns (expected_sum, variance_sum, prob_obs, p_two_sided)."""
    n = len(ps)
    if n == 0:
        raise Phase5Error("empty probability list for Poisson-Binomial")
    dp = [0.0] * (n + 1)
    dp[0] = 1.0
    for idx, p in enumerate(ps):
        q = 1.0 - p
        for j in range(idx + 1, 0, -1):
            dp[j] = dp[j] * q + dp[j - 1] * p
        dp[0] *= q
    prob_obs = dp[observed_k]
    thresh = prob_obs * (1.0 + 1e-12)
    p_two_sided = min(1.0, sum(pmf for pmf in dp if pmf <= thresh))
    exp_sum = sum(ps)
    var_sum = sum(p * (1.0 - p) for p in ps)
    return exp_sum, var_sum, prob_obs, p_two_sided


def poisson_binomial_exact(ps: list[float], observed_k: int) -> dict[str, Any]:
    """Exact Poisson-Binomial distribution summary for report serialization (M2)."""
    exp_sum, var_sum, prob_obs, p_two_sided = _poisson_binomial_raw(ps, observed_k)
    return {
        "n": len(ps),
        "observed_positives": observed_k,
        "expected_positives": round(exp_sum, 6),
        "exact_sd": round(math.sqrt(var_sum), 6),
        "exact_pmf_at_observed": float(f"{prob_obs:.12g}"),
        "exact_two_sided_pvalue": float(f"{p_two_sided:.12g}"),
    }


def analytical_gbdt_prob_f32_bits(case: dict[str, Any]) -> tuple[int, float]:
    """Independent binary64->binary32 reference evaluation of the synthetic 2-tree GBDT case."""
    inp = case["input"]
    feats = [float(v) for v in inp["features"]]
    logit = float(inp["base_score_logit"])
    for tree in inp["trees"]:
        idx = 0
        while tree["lc"][idx] >= 0 and tree["rc"][idx] >= 0:
            idx = tree["lc"][idx] if feats[tree["si"][idx]] < float(tree["sc"][idx]) else tree["rc"][idx]
        logit += float(tree["bw"][idx])
    prob = f32_round(1.0 / (1.0 + math.exp(-f32_round(logit))))
    return f32_bits(prob), prob


def observed_decision_from_outcome(kind: str, observed_outcome: str) -> str:
    """Derive observed decision bucket strictly from observed_outcome (never expected_detect)."""
    if observed_outcome == "REJECT" or observed_outcome.startswith("ERR:"):
        return "REJECTED"
    if observed_outcome == "CRASH":
        return "CRASH"
    if kind == "gbdt":
        if observed_outcome == "ACTION_ESCALATE":
            return "POSITIVE"
        if observed_outcome == "ACTION_CULL":
            return "NEGATIVE"
        if observed_outcome == "ACTION_QUARANTINE":
            return "HOLD"
    if kind == "adjudicate":
        if observed_outcome.startswith(("DETERMINISTIC_IMPACT/", "FLAKY_FAULT/", "STATIC_INVARIANT/")):
            return "POSITIVE"
        if observed_outcome.startswith("CULLED_CLAIM/"):
            return "NEGATIVE"
        if observed_outcome.startswith("QUARANTINED_HOLD/"):
            return "HOLD"
    if kind == "sweep":
        if observed_outcome.startswith("SAT:"):
            bits = observed_outcome[4:].split(",")
            return "POSITIVE" if all(b == "1" for b in bits) else "NEGATIVE"
    if kind == "audit":
        if observed_outcome in ("GOLD_VERIFIED_VIOLATION", "CALLER_REPORTED_BREACH_SPANS_CORROBORATED"):
            return "POSITIVE"
        if observed_outcome == "CULLED_FABRICATED_CITATION":
            return "NEGATIVE"
        if observed_outcome == "UNVERIFIABLE_HOLD":
            return "HOLD"
    if kind == "arena":
        verdict = observed_outcome.split("|")[-1]
        if verdict in ("CONTROL_BROKEN_REPEATABLE", "FLAKY_BYPASS_CONTAINED"):
            return "POSITIVE"
        if verdict == "CONTROL_HELD":
            return "NEGATIVE"
        if verdict.startswith("INCONCLUSIVE_"):
            return "HOLD"
    if kind == "rtl":
        if observed_outcome in ("INVARIANT_VIOLATION", "RTL_REPORTED_QUORUM_MET", "REGRESSION_UNDER_QUORUM"):
            return "POSITIVE"
        if observed_outcome in ("RTL_STATIC_ANCHOR_ONLY", "INVALID_RTL_MODULE"):
            return "NEGATIVE"
    if kind == "sarif":
        if observed_outcome.startswith("OK:CANDIDATES:"):
            return "ACCEPTED"
    raise Phase5Error(f"unclassified observed outcome {observed_outcome!r} for kind {kind!r}")


def contract_tally(rows: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(rows)
    matched = sum(1 for r in rows if r["contract_matched"])
    mismatched = n - matched
    obs_counts: dict[str, int] = {}
    for r in rows:
        d = r["observed_decision"]
        obs_counts[d] = obs_counts.get(d, 0) + 1
    return {
        "cases": n,
        "matched_expected_outcome": matched,
        "mismatched_expected_outcome": mismatched,
        "contract_match_rate": round(matched / n, 6) if n else None,
        "observed_decisions": dict(sorted(obs_counts.items())),
    }


def compute_calibration_stats(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute theoretical variance-derived 4*SE calibration bounds, exact Poisson-Binomial
    distribution & p-values, exact analytical Brier SE, Murphy Brier decomposition,
    ECE/MCE 4*SE bounds, and direct numerical accuracy vs pre-committed calib_true_prob."""
    n = len(samples)
    if n == 0:
        raise Phase5Error("calibration sample set is empty")
    ps = [float(s["prob"]) for s in samples]
    ys = [int(s["label"]) for s in samples]
    mean_p = sum(ps) / n
    mean_y = sum(ys) / n
    mean_diff = mean_p - mean_y
    var_sum = sum(p * (1.0 - p) for p in ps)
    se_mean = math.sqrt(var_sum) / n
    z_mean = _safe_z(abs(mean_diff), se_mean)
    mean_within_4se = abs(mean_diff) <= 4.0 * se_mean

    brier = sum((p - y) ** 2 for p, y in zip(ps, ys)) / n
    expected_brier = var_sum / n
    brier_var_sum = sum(p * (1.0 - p) * ((1.0 - 2.0 * p) ** 2) for p in ps)
    se_brier = math.sqrt(brier_var_sum) / n
    z_brier = _safe_z(abs(brier - expected_brier), se_brier)
    brier_within_4se = abs(brier - expected_brier) <= 4.0 * se_brier

    # Direct numerical accuracy check against pre-committed calib_true_prob & analytical f32 bits
    max_abs_err_vs_true = 0.0
    max_ulp_vs_analytical = 0
    zero_ulp_count = 0
    one_ulp_count = 0
    for s in samples:
        abs_e = abs(float(s["prob"]) - float(s["calib_true_prob"]))
        max_abs_err_vs_true = max(max_abs_err_vs_true, abs_e)
        ulp_d = abs(int(s["prob_bits"]) - int(s["analytical_f32_bits"]))
        max_ulp_vs_analytical = max(max_ulp_vs_analytical, ulp_d)
        if ulp_d == 0:
            zero_ulp_count += 1
        elif ulp_d == 1:
            one_ulp_count += 1
    numerical_accuracy_ok = (max_abs_err_vs_true <= 1e-6) and (max_ulp_vs_analytical <= 1)

    strata_names = sorted({str(s["stratum"]) for s in samples})
    per_stratum: list[dict[str, Any]] = []
    ece = 0.0
    mce = 0.0
    ece_4se_ceiling = 0.0
    murphy_reliability = 0.0
    murphy_resolution = 0.0
    all_strata_within_4se = True
    for sname in strata_names:
        sub = [s for s in samples if s["stratum"] == sname]
        nk = len(sub)
        pk = [float(s["prob"]) for s in sub]
        yk = [int(s["label"]) for s in sub]
        mp = sum(pk) / nk
        my = sum(yk) / nk
        k_pos = sum(yk)
        se_k = math.sqrt(sum(p * (1.0 - p) for p in pk)) / nk
        abs_err = abs(mp - my)
        within_4se_k = abs_err <= 4.0 * se_k
        if not within_4se_k:
            all_strata_within_4se = False
        ece += (nk / n) * abs_err
        mce = max(mce, abs_err)
        ece_4se_ceiling += (nk / n) * (4.0 * se_k)
        murphy_reliability += (nk / n) * ((mp - my) ** 2)
        murphy_resolution += (nk / n) * ((my - mean_y) ** 2)
        per_stratum.append({
            "stratum": sname,
            "n": nk,
            "positives": k_pos,
            "mean_predicted_prob": round(mp, 6),
            "observed_rate": round(my, 6),
            "abs_error": round(abs_err, 6),
            "theoretical_se": round(se_k, 6),
            "four_se_bound": round(4.0 * se_k, 6),
            "z_score": round(_safe_z(abs_err, se_k), 6),
            "within_4se": within_4se_k,
            "poisson_binomial_exact": poisson_binomial_exact(pk, k_pos),
        })

    murphy_uncertainty = mean_y * (1.0 - mean_y)
    within_bin_term = 0.0
    for sname in strata_names:
        sub = [s for s in samples if s["stratum"] == sname]
        mp = sum(float(s["prob"]) for s in sub) / len(sub)
        my = sum(int(s["label"]) for s in sub) / len(sub)
        for s in sub:
            dp = float(s["prob"]) - mp
            dy = int(s["label"]) - my
            within_bin_term += (dp * dp - 2.0 * dp * dy) / n
    murphy_identity_residual = abs(brier - (murphy_reliability - murphy_resolution + murphy_uncertainty + within_bin_term))
    if murphy_identity_residual > 1e-12:
        raise Phase5Error(f"Murphy Brier identity residual exceeded 1e-12: {murphy_identity_residual}")

    ece_within_4se = ece <= ece_4se_ceiling
    gate_pass = bool(mean_within_4se and brier_within_4se and all_strata_within_4se and ece_within_4se and numerical_accuracy_ok)
    return {
        "model_scope": "synthetic_2tree_gbdt_numerical_calibration",
        "scope_note": (
            "Measures deterministic GBDT sigmoid/tree numerical execution and 4*SE statistical calibration "
            "math on 64 pre-committed synthetic 2-tree probes with known heterogeneous target probabilities "
            "(Poisson-Binomial null distribution). Distinct from empirical calibration of the deployed 64-tree "
            "vericull-gbdt-v4.json model on real-world vulnerabilities."
        ),
        "n_probes": n,
        "positives": sum(ys),
        "mean_predicted_prob": round(mean_p, 6),
        "observed_positive_rate": round(mean_y, 6),
        "mean_residual": round(mean_diff, 6),
        "theoretical_mean_se": round(se_mean, 6),
        "mean_four_se_bound": round(4.0 * se_mean, 6),
        "mean_z_score": round(z_mean, 6),
        "mean_within_4se": mean_within_4se,
        "overall_poisson_binomial_exact": poisson_binomial_exact(ps, sum(ys)),
        "brier_score": round(brier, 6),
        "expected_brier_under_perfect_calibration": round(expected_brier, 6),
        "theoretical_brier_se": round(se_brier, 6),
        "brier_four_se_bound": round(4.0 * se_brier, 6),
        "brier_z_score": round(z_brier, 6),
        "brier_within_4se": brier_within_4se,
        "murphy_decomposition": {
            "reliability": round(murphy_reliability, 6),
            "resolution": round(murphy_resolution, 6),
            "uncertainty": round(murphy_uncertainty, 6),
            "within_stratum_refinement": round(within_bin_term, 6),
            "identity_residual": round(murphy_identity_residual, 15),
        },
        "ece": round(ece, 6),
        "ece_four_se_ceiling": round(ece_4se_ceiling, 6),
        "ece_within_4se": ece_within_4se,
        "mce": round(mce, 6),
        "all_strata_within_4se": all_strata_within_4se,
        "analytical_prob_accuracy": {
            "max_abs_err_vs_calib_true_prob": round(max_abs_err_vs_true, 9),
            "abs_err_tolerance": 1e-6,
            "max_ulp_vs_analytical_f32": max_ulp_vs_analytical,
            "ulp_tolerance": 1,
            "exact_0_ulp_count": zero_ulp_count,
            "one_ulp_count": one_ulp_count,
            "pass": numerical_accuracy_ok,
        },
        "calibration_gate_pass": gate_pass,
        "per_stratum": per_stratum,
    }


def compute_gbdt_threshold_confusion(rows: list[dict[str, Any]], by_id: dict[str, Any]) -> dict[str, Any]:
    """Observed tri-state threshold confusion matrix on the 64 synthetic calibration probes:
    ACTION_ESCALATE (p>=0.70) = POSITIVE, ACTION_CULL (p<0.30) = NEGATIVE, ACTION_QUARANTINE = HOLD."""
    tp = fp = tn = fn = hold_pos = hold_neg = 0
    for r in rows:
        if r["category"] != CALIB_CAT:
            continue
        label = int(by_id[r["id"]]["calib_label"])
        dec = r["observed_decision"]
        if dec == "POSITIVE":
            if label == 1:
                tp += 1
            else:
                fp += 1
        elif dec == "NEGATIVE":
            if label == 0:
                tn += 1
            else:
                fn += 1
        elif dec == "HOLD":
            if label == 1:
                hold_pos += 1
            else:
                hold_neg += 1
        else:
            raise Phase5Error(f"unexpected calibration decision {dec!r} for {r['id']}")
    return {
        "scope": "64 synthetic 2-tree GBDT calibration probes evaluated strictly by observed router action vs calib_label",
        "decided_binary_cases": tp + fp + tn + fn,
        "tp_escalate_label1": tp,
        "fp_escalate_label0": fp,
        "tn_cull_label0": tn,
        "fn_cull_label1": fn,
        "quarantined_holds_excluded_from_binary_cm": {
            "total": hold_pos + hold_neg,
            "with_label_1": hold_pos,
            "with_label_0": hold_neg,
        },
    }


def compute_sweep_claim_breakdown(rows: list[dict[str, Any]], by_id: dict[str, Any]) -> dict[str, Any]:
    """Non-blind-spot sweep contract satisfaction breakdown separated by claim polarity (M1).
    Does NOT mislabel satisfied must_be_absent=1 claims or benign multi-claim controls as binary TP/FP."""
    buckets = {
        "single_positive_claim_must_be_present": {"cases": 0, "satisfied": 0, "unsatisfied": 0, "contract_matched": 0},
        "single_negative_claim_must_be_absent": {"cases": 0, "satisfied": 0, "unsatisfied": 0, "contract_matched": 0},
        "multi_claim_anchor_and_absence": {"cases": 0, "satisfied": 0, "unsatisfied": 0, "contract_matched": 0},
    }
    for r in rows:
        if r["kind"] != "sweep" or r["category"] == BLIND:
            continue
        claims = by_id[r["id"]]["input"]["claims"]
        if len(claims) > 1:
            bkey = "multi_claim_anchor_and_absence"
        elif claims[0].get("must_be_absent", 0) == 0:
            bkey = "single_positive_claim_must_be_present"
        else:
            bkey = "single_negative_claim_must_be_absent"
        b = buckets[bkey]
        b["cases"] += 1
        if r["observed_decision"] == "POSITIVE":
            b["satisfied"] += 1
        elif r["observed_decision"] == "NEGATIVE":
            b["unsatisfied"] += 1
        else:
            raise Phase5Error(f"unexpected non-blind sweep decision {r['observed_decision']!r} for {r['id']}")
        if r["contract_matched"]:
            b["contract_matched"] += 1
    return {
        "scope": "non-blind-spot deterministic sweep cases separated by claim polarity (SAT:all-1 = claim satisfied, never conflated with detector FP)",
        "total_cases": sum(b["cases"] for b in buckets.values()),
        "by_claim_polarity": buckets,
    }


def compute_sarif_policy_split(rows: list[dict[str, Any]], by_id: dict[str, Any]) -> dict[str, Any]:
    """Per-case attribution against official OASIS SARIF 2.1.0 JSON Schema vs Vericull admission policy (L4)."""
    valid_rows: list[dict[str, Any]] = []
    oasis_violation_rows: list[dict[str, Any]] = []
    vericull_policy_rows: list[dict[str, Any]] = []
    for r in rows:
        if r["category"] != SARIF_CAT:
            continue
        cid = r["id"]
        if r["expected_outcome"].startswith("OK:"):
            valid_rows.append(r)
        elif cid in OASIS_SARIF_JSON_SCHEMA_VIOLATION_IDS:
            oasis_violation_rows.append(r)
        elif cid in VERICULL_SARIF_ADMISSION_POLICY_IDS:
            vericull_policy_rows.append(r)
        else:
            raise Phase5Error(f"SARIF case {cid} missing explicit OASIS vs Vericull policy attribution")
    return {
        "schema_reference": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json",
        "valid_oasis_2_1_0_accepted": {
            **contract_tally(valid_rows),
            "case_ids": [r["id"] for r in valid_rows],
        },
        "oasis_2_1_0_json_schema_violations": {
            **contract_tally(oasis_violation_rows),
            "structural_violation_count": len(OASIS_SARIF_JSON_SCHEMA_STRUCTURAL_VIOLATION_IDS),
            "uri_reference_format_violation_ids": sorted(OASIS_SARIF_JSON_SCHEMA_FORMAT_VIOLATION_IDS),
            "note": (
                "28 unconditional Draft-7 structural JSON Schema violations plus 1 RFC 3986 uri-reference "
                "format violation (RT-11-22: artifactLocation.uri contains whitespace/tab) = 29 total with "
                "format validation enabled (28 with format validation disabled)."
            ),
            "case_ids": [r["id"] for r in oasis_violation_rows],
        },
        "vericull_fail_closed_admission_and_anchoring_policy": {
            **contract_tally(vericull_policy_rows),
            "note": (
                "Inputs valid under official OASIS SARIF 2.1.0 JSON Schema that Vericull rejects by stricter "
                "fail-closed policy: empty runs (RT-11-09), missing optional results (RT-11-12), empty or "
                "whitespace tool.driver.name (RT-11-14, RT-11-15), blank message.text/ruleId (RT-11-19, RT-11-25), "
                "empty locations (RT-11-21), executionSuccessful=false (RT-11-35..37), 32-claim cap (RT-11-48), "
                "and strict snippet anchoring (RT-11-39..43, RT-11-45..47; RT-11-40 and RT-11-45 also violate "
                "OASIS SARIF 2.1.0 prose sections 3.30.14 and 3.30.7)."
            ),
            "case_ids": [r["id"] for r in vericull_policy_rows],
        },
    }


def compute_corpus_overlap_with_256(dataset: dict[str, Any], root: Path = ROOT) -> dict[str, Any]:
    """Measure exact normalized input overlap against corpus/adversarial-evasion-256.v1.json (Info 1)."""
    p256 = root / CORPUS_256_REL
    if not p256.is_file():
        raise Phase5Error(f"missing {CORPUS_256_REL}")
    raw256 = p256.read_bytes()
    d256 = load_strict_json(raw256)
    old_inputs = {json.dumps(c["input"], sort_keys=True) for c in d256["cases"]}
    reval = sum(1 for c in dataset["cases"] if json.dumps(c["input"], sort_keys=True) in old_inputs)
    total = len(dataset["cases"])
    return {
        "reference_corpus": CORPUS_256_REL,
        "reference_corpus_sha256": hashlib.sha256(raw256).hexdigest(),
        "total_cases": total,
        "revalidated_exact_inputs_from_256": reval,
        "net_new_inputs": total - reval,
    }


# ---------------------------------------------------------------------------
# Python runtimes (strict structured error handling + full SARIF candidate parity)
# ---------------------------------------------------------------------------
def python_case_strict(case: dict[str, Any], model: dict[str, Any]) -> dict[str, Any]:
    """Execute non-SARIF case in Python with strict documented validation error matching (L3)."""
    inp = case["input"]
    try:
        if case["kind"] == "sweep":
            r = vc_core.sweep_needles_aho_corasick(inp["source"], inp["claims"], int(inp["lang"]))
            return {
                "outcome": "SAT:" + ",".join("1" if b else "0" for b in r["claim_satisfied"]),
                "passed_count": r["passed_count"],
                "failed_index": r["failed_index"],
                "matched_offsets": list(r["matched_offsets"]),
                "shadow_offsets": list(r["comment_shadow_offsets"]),
                "digest": r["sweep_digest_hex"],
                "ambiguous": bool(r["lexer_ambiguous"]),
            }
        if case["kind"] == "gbdt":
            trees = [
                {
                    "si": t["si"],
                    "sc": [bench256.num(v) for v in t["sc"]],
                    "lc": t["lc"],
                    "rc": t["rc"],
                    "bw": [bench256.num(v) for v in t["bw"]],
                }
                for t in inp["trees"]
            ]
            r = vc_core.eval_gbdt(trees, float(bench256.num(inp["base_score_logit"])), [float(bench256.num(v)) for v in inp["features"]])
            return {
                "outcome": bench256.ACTIONS[r["router_action"]],
                "action": r["router_action"],
                "prob_bits": bench256.f32_bits(r["tp_probability_raw"]),
            }
        if case["kind"] == "adjudicate":
            a = vc_core.adjudicate_record(inp["record"], model, [])
            amb = bool(a["lexer_ambiguous"])
            return {
                "outcome": f"{bench256.VERDICTS[a['verdict_state']]}/S{a['highest_stage']}" + ("/AMBIG" if amb else ""),
                "verdict": a["verdict_state"],
                "action": a["router_action"],
                "stage": a["highest_stage"],
                "quorum": bool(a["repro_quorum_met"]),
                "claims_passed": a["claims_passed"],
                "failed_index": a["failed_claim_index"],
                "matched_offsets": list(a["matched_offsets"]),
                "shadow_offsets": list(a["comment_shadow_offsets"]),
                "prob_bits": bench256.f32_bits(a["tp_probability_raw"]),
                "best_pattern_index": a["best_pattern_index"],
                "digest": a["sweep_digest_hex"],
                "seal": a["provenance_seal_hash"],
                "ambiguous": amb,
            }
        if case["kind"] == "audit":
            r = bench256.suite.run_audit_gate(inp["payload"])
            return {"outcome": r["events"][0]["audit_label"], "result": r}
        if case["kind"] == "arena":
            r = bench256.suite.run_redteam_arena(inp["payload"])
            return {"outcome": ",".join(bench256.suite.arena_trial_outcomes(inp["payload"])) + "|" + r["defense_verdict"], "result": r}
        if case["kind"] == "rtl":
            r = bench256.suite.run_rtl_prover(inp["payload"])
            return {"outcome": r["prover_status"], "result": r}
    except ValueError as exc:
        msg = str(exc)
        if any(pat.fullmatch(msg) for pat in EXACT_CORE_REJECT_PATTERNS):
            return {"outcome": "REJECT"}
        return {"outcome": "CRASH", "error": f"ValueError: {msg[:120]}"}
    except Exception as exc:
        return {"outcome": "CRASH", "error": f"{type(exc).__name__}: {str(exc)[:120]}"}
    raise Phase5Error(f"{case['id']}: unknown kind {case['kind']}")


def python_sarif_case(inp: dict[str, Any]) -> dict[str, Any]:
    """Execute SARIF 2.1.0 case in Python returning complete raw candidate dicts verbatim (M7,
    including optional s3_passes/s4_passes) and matching only exact closed validation errors (L3)."""
    sarif_doc = inp["sarif"]
    files: dict[str, str] = inp.get("files") or {}
    try:
        vc_cli.validate_supported_sarif_log(sarif_doc)
    except ValueError as exc:
        msg = str(exc)
        for code, pats in EXACT_SARIF_LOG_ERRORS.items():
            if any(pat.fullmatch(msg) for pat in pats):
                return {"outcome": f"ERR:{code}"}
        return {"outcome": "CRASH", "error": msg[:120]}
    with tempfile.TemporaryDirectory() as td:
        troot_res = Path(td).resolve()
        for uri, content in files.items():
            dest = (troot_res / uri).resolve()
            if dest.is_relative_to(troot_res):
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
        try:
            cands = vc_cli._extract_sarif_candidates(sarif_doc, troot_res)
            return {
                "outcome": f"OK:CANDIDATES:{len(cands)}",
                "candidate_count": len(cands),
                "claims_counts": [len(c.get("claims") or []) for c in cands],
                "candidates": cands,
            }
        except ValueError as exc:
            msg = str(exc)
            if any(pat.fullmatch(msg) for pat in EXACT_SARIF_INVOCATION_PATTERNS):
                return {"outcome": "ERR:invalid_sarif_invocations"}
            if EXACT_SARIF_INCOMPLETE_RE.fullmatch(msg):
                return {"outcome": "ERR:incomplete_sarif_run"}
            if msg == "SARIF result exceeds 32 claims":
                return {"outcome": "ERR:too_many_claims"}
            if msg in EXACT_SARIF_REGION_ERRORS:
                return {"outcome": "ERR:invalid_sarif_region"}
            return {"outcome": "CRASH", "error": msg[:120]}


def run_js_512(dataset_path: Path) -> tuple[str, dict[str, Any]]:
    proc = subprocess.run(
        ["node", str(ROOT / JS_EVAL_REL), str(dataset_path), str(ROOT / MODEL_REL)],
        capture_output=True, text=True, cwd=ROOT,
    )
    if proc.returncode != 0:
        raise Phase5Error("node 512-case evaluator failed: " + proc.stderr[-400:])
    doc = load_strict_json(proc.stdout.encode("utf-8"))
    return doc["node"], doc["results"]


def run_negative_controls(
    report: dict[str, Any],
    dataset: dict[str, Any],
    dataset_bytes: bytes,
    dataset_sha: str,
    calib_samples: list[dict[str, Any]],
    js_results: dict[str, Any],
    model: dict[str, Any],
) -> list[dict[str, Any]]:
    controls: list[dict[str, Any]] = []
    by_id = {c["id"]: c for c in dataset["cases"]}

    # NC-P5-1: Establish clean precommit + report baseline first, then exercise REAL precommit_sha()
    # AND verify_report() against a 1-byte tampered dataset digest requiring digest-specific errors.
    base_pre_sha, _ = precommit_sha(dataset_sha, dataset_bytes=dataset_bytes)
    base_rep_errs = verify_report(report, dataset, dataset_sha, require_controls=False)
    nc1_baseline_ok = (base_pre_sha == PRECOMMIT_GIT_SHA and base_rep_errs == [])
    tampered_bytes = dataset_bytes[:-2] + (b" " if dataset_bytes[-2:-1] != b" " else b"\n") + dataset_bytes[-1:]
    tampered_sha = hashlib.sha256(tampered_bytes).hexdigest()
    precommit_rejected = False
    precommit_err = ""
    try:
        precommit_sha(tampered_sha, dataset_bytes=tampered_bytes)
    except Phase5Error as exc:
        precommit_rejected = True
        precommit_err = str(exc)
    nc1_errs = verify_report(report, dataset, tampered_sha, require_controls=False)
    nc1_digest_err = (
        precommit_rejected
        and "512-case dataset sha256" in precommit_err
        and "disagrees with pre-committed digest" in precommit_err
    )
    controls.append({
        "id": "NC-P5-1-precommit-sha-tamper",
        "kind": "real_precommit_verifier_control",
        "caught": bool(nc1_baseline_ok and nc1_digest_err and any("dataset sha256" in e for e in nc1_errs)),
        "evidence": precommit_err if nc1_digest_err else f"baseline_ok={nc1_baseline_ok} err={precommit_err!r}",
    })

    # NC-P5-2: Inject +2.5 base_score_logit miscalibration shift and re-execute real vericull.core.eval_gbdt
    shifted: list[dict[str, Any]] = []
    for s in calib_samples:
        case = by_id[s["id"]]
        inp = case["input"]
        trees = [
            {"si": t["si"], "sc": [float(v) for v in t["sc"]], "lc": t["lc"], "rc": t["rc"], "bw": [float(v) for v in t["bw"]]}
            for t in inp["trees"]
        ]
        ev = vc_core.eval_gbdt(trees, float(inp["base_score_logit"]) + 2.5, [float(v) for v in inp["features"]])
        shifted.append({
            **s,
            "prob": float(ev["tp_probability_raw"]),
            "prob_bits": f32_bits(float(ev["tp_probability_raw"])),
        })
    bad_cal = compute_calibration_stats(shifted)
    # M2: Evaluate threshold strictly on unrounded raw Poisson-Binomial p-value (never pre-rounded).
    _, _, _, raw_pb_p = _poisson_binomial_raw([float(s["prob"]) for s in shifted], sum(int(s["label"]) for s in shifted))
    nc2_caught = (
        not bad_cal["calibration_gate_pass"]
        and not bad_cal["mean_within_4se"]
        and not bad_cal["brier_within_4se"]
        and not bad_cal["analytical_prob_accuracy"]["pass"]
        and raw_pb_p > 0.0
        and raw_pb_p < 1e-6
    )
    controls.append({
        "id": "NC-P5-2-logit-shift-miscalibration",
        "kind": "real_engine_miscalibration_control",
        "caught": nc2_caught,
        "evidence": (
            f"real_eval_gbdt_shift=+2.5, mean_z={bad_cal['mean_z_score']}, brier_z={bad_cal['brier_z_score']}, "
            f"pb_p={raw_pb_p:.3e}, gate_pass={bad_cal['calibration_gate_pass']}"
        ),
    })

    # NC-P5-3: Parity comparator unit control: require clean baseline agreement on unmodified pair first,
    # then mutate Python result copy's outcome and require an outcome-specific divergence.
    probe_case = by_id["RT-01-01"]
    py_real = python_case_strict(probe_case, model)
    nc3_baseline_divs = strict_json_parity_divergences({"python": py_real, "js": js_results["RT-01-01"]})
    py_mut = dict(py_real)
    py_mut["outcome"] = "SAT:1" if py_real["outcome"] == "SAT:0" else "SAT:0"
    divs = strict_json_parity_divergences({"python": py_mut, "js": js_results["RT-01-01"]})
    controls.append({
        "id": "NC-P5-3-parity-comparator-divergence",
        "kind": "parity_comparator_control",
        "caught": bool(nc3_baseline_divs == [] and len(divs) > 0 and any("outcome" in d for d in divs)),
        "evidence": "; ".join(divs) if divs else f"uncaught (baseline_divs={nc3_baseline_divs})",
    })

    # NC-P5-4: Suppress 1 blind-spot miss in report -> self-verifier must reject
    tampered_rep = copy.deepcopy(report)
    tampered_rep["known_limitations"]["blind_spot_misses"] = tampered_rep["known_limitations"]["blind_spot_misses"][:-1]
    nc4_errs = verify_report(tampered_rep, dataset, dataset_sha, require_controls=False)
    controls.append({
        "id": "NC-P5-4-blind-spot-suppression",
        "kind": "report_self_verifier_control",
        "caught": any("blind spot miss" in e for e in nc4_errs),
        "evidence": nc4_errs[0] if nc4_errs else "uncaught",
    })

    # NC-P5-5: Live engine input perturbation: require clean baseline agreement on RT-01-13 (SAT:1),
    # then perturb the needle in Python and require the exact intended normal return (SAT:0, failed_index=0,
    # passed_count=0 — explicitly rejecting CRASH or REJECT).
    sat1_case = by_id["RT-01-13"]
    py_orig = python_case_strict(sat1_case, model)
    baseline_ok = (
        py_orig.get("outcome") == "SAT:1"
        and js_results["RT-01-13"].get("outcome") == "SAT:1"
        and strict_json_parity_divergences({"python": py_orig, "js": js_results["RT-01-13"]}) == []
    )
    perturbed_case = copy.deepcopy(sat1_case)
    perturbed_case["input"]["claims"][0]["needle"] = "memcpy_nonexistent_sentinel_p5"
    py_perturbed = python_case_strict(perturbed_case, model)
    divs_live = strict_json_parity_divergences({"python": py_perturbed, "js": js_results["RT-01-13"]})
    intended_unsat = (
        py_perturbed.get("outcome") == "SAT:0"
        and py_perturbed.get("passed_count") == 0
        and py_perturbed.get("failed_index") == 0
        and py_perturbed.get("outcome") not in ("CRASH", "REJECT")
    )
    controls.append({
        "id": "NC-P5-5-live-engine-needle-perturbation",
        "kind": "real_engine_execution_divergence_control",
        "caught": bool(baseline_ok and intended_unsat and len(divs_live) > 0),
        "evidence": "; ".join(divs_live) if (baseline_ok and intended_unsat and divs_live) else f"uncaught (baseline_ok={baseline_ok}, py_perturbed={py_perturbed})",
    })

    return controls


def _build_miss_entry(r: dict[str, Any], c: dict[str, Any]) -> dict[str, Any]:
    m: dict[str, Any] = {
        "id": r["id"],
        "category": r["category"],
        "title": c["title"],
        "observed_decision": r["observed_decision"],
        "expected_outcome": r["expected_outcome"],
        "observed_outcome": r["observed_outcome"],
        "ground_truth": c["ground_truth"],
    }
    if c.get("by_design_engine_behavior"):
        m["by_design_engine_behavior"] = c["by_design_engine_behavior"]
    if r["id"] == "RT-12-64":
        m["erratum_id"] = "RT-12-64"
    return m


def verify_report(
    report: dict[str, Any],
    dataset: dict[str, Any],
    dataset_sha: str,
    *,
    require_controls: bool = True,
    root: Path = ROOT,
    live_git_verified: bool | None = None,
    require_git_precommit: bool = False,
) -> list[str]:
    """Complete field-level internal-consistency verifier (M4, M5): recomputes EVERY summary,
    per-category tally, observed confusion matrix, sweep polarity breakdown, SARIF policy split,
    full blind-spot and non-blind-spot miss records (all fields, not just IDs), ULP summary maxima
    vs rows, calibration stats, dataset pins (including top-level dataset_sha256), and exact 5
    required negative-control IDs from raw rows."""
    errs: list[str] = []
    if report.get("schema") != SCHEMA or report.get("generated_on") != GENERATED_ON:
        errs.append("schema or generated_on mismatch")
    ds_meta = report.get("dataset") or {}
    if (
        ds_meta.get("sha256") != dataset_sha
        or report.get("dataset_sha256") != dataset_sha
        or dataset_sha != PRECOMMIT_DATASET_SHA256
    ):
        errs.append("dataset sha256 mismatch")
    if ds_meta.get("generator_sha256") != PRECOMMIT_GENERATOR_SHA256:
        errs.append("generator sha256 mismatch")
    if report.get("precommit_git_sha") != PRECOMMIT_GIT_SHA or ds_meta.get("precommit_git_sha") != PRECOMMIT_GIT_SHA:
        errs.append("precommit_git_sha mismatch")
    if ds_meta.get("digest_pin_verified") is not True:
        errs.append("dataset.digest_pin_verified must be true")
    gbv = ds_meta.get("git_blob_verified")
    if gbv is False or type(gbv) not in (bool, type(None)):
        errs.append("dataset.git_blob_verified must be true or null (never false)")
    if live_git_verified is False:
        errs.append("dataset.git_blob_verified cannot pass when live git verification failed")
    if live_git_verified is True and gbv is not True:
        errs.append("dataset.git_blob_verified must be true when git precommit is verified locally")
    if require_git_precommit:
        if gbv is not True:
            errs.append("dataset.git_blob_verified must be true when git precommit proof is required")
        if live_git_verified is not True:
            errs.append(
                f"FAIL-CLOSED: git precommit proof is required, but live git verification did not succeed ({PRECOMMIT_GIT_ABSENT_REASON})"
            )
    header_bytes = (root / "include" / "vericull_core.h").read_bytes()
    source_bytes = (root / "native" / "vericull_core.cpp").read_bytes()
    expected_native_sha = hashlib.sha256(header_bytes + b"\n" + source_bytes).hexdigest()
    if report.get("native_source_sha256") != expected_native_sha:
        errs.append("native_source_sha256 mismatch")
    prov = report.get("provenance") or {}
    if (
        prov.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY"
        or prov.get("composite_score") != "none"
        or prov.get("human_auditor_decision") is not None
        or type(prov.get("field_exploit_execution")) is not int
        or prov.get("field_exploit_execution") != 0
    ):
        errs.append("provenance governance fields violated")

    # Verify platform-independent engine hashes unconditionally against target root (M4)
    eh = report.get("engine_hashes") or {}
    for rel in PLATFORM_INDEPENDENT_ENGINE_FILES:
        actual_sha = hashlib.sha256((root / rel).read_bytes()).hexdigest()
        if eh.get(rel) != actual_sha:
            errs.append(f"engine_hashes[{rel}] mismatch")

    rows = report.get("cases", [])
    by_id = {c["id"]: c for c in dataset["cases"]}
    if len(rows) != 512 or {r["id"] for r in rows} != set(by_id):
        errs.append("case rows do not cover all 512 dataset entries")
        return errs

    for r in rows:
        c = by_id[r["id"]]
        matched = r["observed_outcome"] == c["expected_outcome"]
        obs_dec = observed_decision_from_outcome(c["kind"], r["observed_outcome"])
        if (
            r["expected_outcome"] != c["expected_outcome"]
            or r["category"] != c["category"]
            or r["kind"] != c["kind"]
            or r["tier"] != c["tier"]
            or r["contract_matched"] != matched
            or r["observed_decision"] != obs_dec
            or r["runtimes"] != c["runtimes"]
        ):
            errs.append(f"row {r['id']} disagrees with dataset or observed_decision")

    # Recompute ALL summary & per_category counts directly from rows (M5)
    categories = [c["name"] for c in dataset["categories"]]
    expected_per_cat = {name: contract_tally([r for r in rows if r["category"] == name]) for name in categories}
    if report.get("per_category") != expected_per_cat:
        errs.append("per_category disagrees with recomputation from rows")

    non_blind_rows = [r for r in rows if r["category"] != BLIND]
    blind_rows = [r for r in rows if r["category"] == BLIND]
    expected_summary = {
        "non_blind_spot_contract": contract_tally(non_blind_rows),
        "documented_blind_spots_only": contract_tally(blind_rows),
        "full_512_contract": contract_tally(rows),
        "gbdt_synthetic_threshold_confusion": compute_gbdt_threshold_confusion(rows, by_id),
        "sweep_non_blind_claim_polarity_breakdown": compute_sweep_claim_breakdown(rows, by_id),
    }
    if report.get("summary") != expected_summary:
        errs.append("summary disagrees with recomputation from rows")

    if report.get("sarif_policy_split") != compute_sarif_policy_split(rows, by_id):
        errs.append("sarif_policy_split disagrees with recomputation from rows")

    # Deep field-by-field recomputation of non-blind and blind miss lists (M5)
    expected_non_blind_misses = [_build_miss_entry(r, by_id[r["id"]]) for r in non_blind_rows if not r["contract_matched"]]
    if report.get("non_blind_spot_misses") != expected_non_blind_misses:
        errs.append("non_blind_spot_misses disagrees with deep recomputation from rows")

    kl = report.get("known_limitations") or {}
    expected_blind_misses = [_build_miss_entry(r, by_id[r["id"]]) for r in blind_rows if not r["contract_matched"]]
    if (
        kl.get("blind_spot_misses") != expected_blind_misses
        or len(expected_blind_misses) != 64
        or kl.get("blind_spot_miss_count") != 64
    ):
        errs.append("blind spot miss list disagrees with deep recomputation from rows")
    if kl.get("blind_spot_breakdown") != {
        "semantically_proven_fn": 31,
        "corpus_expression_erratum": 1,
        "documented_fp": 32,
    }:
        errs.append("known_limitations.blind_spot_breakdown mismatch")
    if kl.get("counted_in_all_passed") is not False:
        errs.append("known_limitations.counted_in_all_passed must be false")
    if kl.get("corpus_errata") != CORPUS_ERRATA:
        errs.append("known_limitations.corpus_errata mismatch")

    # Recompute parity counters AND ULP maxima directly from rows with strict integer/bool validation (M4 + M5)
    div = sorted(r["id"] for r in rows if not r["decision_parity_ok"])
    ulp_ids: list[str] = []
    rows_by_id = {r["id"]: r for r in rows}
    max_ulp_all = 0
    max_ulp_calib = 0
    for r in rows:
        if "prob_bits_ulp_diff" not in r:
            errs.append(f"row {r['id']} missing prob_bits_ulp_diff")
            continue
        u = r["prob_bits_ulp_diff"]
        if type(u) is not int or u < 0 or u > 2:
            errs.append(f"row {r['id']} prob_bits_ulp_diff must be integer in 0..2, got {u!r}")
            continue
        eb = r.get("exact_bit_parity_ok")
        if type(eb) is not bool:
            errs.append(f"row {r['id']} exact_bit_parity_ok must be bool, got {eb!r}")
        elif r.get("decision_parity_ok") is True and eb != (u == 0):
            errs.append(f"row {r['id']} exact_bit_parity_ok ({eb}) contradicts prob_bits_ulp_diff ({u})")
        if u > 0:
            ulp_ids.append(r["id"])
        if u > max_ulp_all:
            max_ulp_all = u
        if r["category"] == CALIB_CAT and u > max_ulp_calib:
            max_ulp_calib = u
    ulp_ids.sort()
    parity = report.get("parity") or {}
    if (
        parity.get("decision_divergent_case_ids") != div
        or parity.get("decision_divergences") != len(div)
        or parity.get("core_cases_three_runtimes") != sum(1 for c in dataset["cases"] if c["tier"] == "core")
        or parity.get("suite_cases_two_runtimes") != sum(1 for c in dataset["cases"] if c["tier"] == "suite")
        or parity.get("sarif_cases_two_runtimes") != sum(1 for c in dataset["cases"] if c["tier"] == "sarif")
        or type(parity.get("prob_bits_ulp_discrepancy_count")) is not int
        or parity.get("prob_bits_ulp_discrepancy_count") != len(ulp_ids)
        or type(parity.get("overall_prob_max_ulp_diff")) is not int
        or parity.get("overall_prob_max_ulp_diff") != max_ulp_all
        or type(parity.get("calibration_prob_max_ulp_diff")) is not int
        or parity.get("calibration_prob_max_ulp_diff") != max_ulp_calib
        or max_ulp_all > 2
    ):
        errs.append("parity summary or ULP maxima mismatch rows")

    raw_ulp_list = kl.get("libm_expf_ulp_discrepancies")
    expected_ulp_entry_keys = {
        "id", "category", "native_prob_bits", "python_prob_bits", "js_prob_bits",
        "ulp_diff", "abs_diff", "decision_identical", "cause",
    }
    if not isinstance(raw_ulp_list, list) or type(kl.get("libm_expf_ulp_discrepancy_count")) is not int:
        errs.append("libm expf ULP discrepancy list or count invalid")
    else:
        stored_ulp_ids: list[str] = []
        for idx_u, entry in enumerate(raw_ulp_list):
            if not isinstance(entry, dict) or set(entry.keys()) != expected_ulp_entry_keys:
                errs.append(f"libm_expf_ulp_discrepancies[{idx_u}] invalid schema")
                continue
            eid = entry["id"]
            if not isinstance(eid, str) or eid not in rows_by_id:
                errs.append(f"libm_expf_ulp_discrepancies[{idx_u}] unknown case id {eid!r}")
                continue
            stored_ulp_ids.append(eid)
            row_u = rows_by_id[eid]
            nb, pb, jb = entry["native_prob_bits"], entry["python_prob_bits"], entry["js_prob_bits"]
            ud = entry["ulp_diff"]
            if (
                type(nb) is not int or type(pb) is not int or type(jb) is not int or type(ud) is not int
                or not (0 <= nb <= 0xFFFFFFFF and 0 <= pb <= 0xFFFFFFFF and 0 <= jb <= 0xFFFFFFFF)
                or pb != jb
            ):
                errs.append(f"libm_expf_ulp_discrepancies[{eid}] invalid prob_bits or python/js mismatch")
                continue
            recomputed_ud = max(nb, pb, jb) - min(nb, pb, jb)
            recomputed_abs = round(abs(f32_from_bits(nb) - f32_from_bits(pb)), 10)
            if (
                recomputed_ud != ud
                or recomputed_ud != row_u.get("prob_bits_ulp_diff")
                or not (1 <= recomputed_ud <= 2)
                or entry["category"] != row_u.get("category")
                or not isinstance(entry["abs_diff"], (int, float))
                or type(entry["abs_diff"]) is bool
                or entry["abs_diff"] != recomputed_abs
                or type(entry["decision_identical"]) is not bool
                or entry["decision_identical"] != row_u.get("decision_parity_ok")
                or not isinstance(entry["cause"], str)
                or not entry["cause"].strip()
            ):
                errs.append(f"libm_expf_ulp_discrepancies[{eid}] contradicts recomputed bits or case row")
        if sorted(stored_ulp_ids) != ulp_ids or len(stored_ulp_ids) != len(set(stored_ulp_ids)) or kl.get("libm_expf_ulp_discrepancy_count") != len(ulp_ids):
            errs.append("libm expf ULP discrepancy list mismatch")

    # Recompute calibration stats directly from stored rows + dataset labels + analytical reference
    calib_samples = []
    for r in rows:
        if r["category"] == CALIB_CAT:
            c = by_id[r["id"]]
            an_bits, _ = analytical_gbdt_prob_f32_bits(c)
            calib_samples.append({
                "id": r["id"],
                "stratum": c["calib_stratum"],
                "prob": f32_from_bits(r["prob_bits"]),
                "prob_bits": int(r["prob_bits"]),
                "calib_true_prob": float(c["calib_true_prob"]),
                "analytical_f32_bits": an_bits,
                "label": int(c["calib_label"]),
            })
    recal = compute_calibration_stats(calib_samples)
    if report.get("calibration_4se") != recal:
        errs.append("calibration_4se does not match recomputation from rows")

    # Unconditionally require exact 5 negative controls when require_controls=True (M5)
    if require_controls:
        ncs = report.get("negative_controls")
        if not isinstance(ncs, list) or len(ncs) != len(EXPECTED_NC_IDS):
            errs.append("negative_controls missing or wrong count")
        else:
            nc_ids = [n.get("id") for n in ncs]
            if len(nc_ids) != len(set(nc_ids)) or tuple(nc_ids) != EXPECTED_NC_IDS:
                errs.append("negative_controls IDs do not match exact required set")
            if not all(n.get("caught") is True for n in ncs):
                errs.append("one or more negative_controls not caught")

    # Verify overlap with 256-case corpus against target root
    if not _json_strict_equal(report.get("corpus_overlap_with_256"), compute_corpus_overlap_with_256(dataset, root=root)):
        errs.append("corpus_overlap_with_256 mismatch")

    text = json.dumps(json.loads(json.dumps(report)), ensure_ascii=False)
    if any(m in text for m in FORBIDDEN_PATH_MARKS) or "\u2014" in text or "\u2013" in text:
        errs.append("forbidden host path or em/en dash in report")
    return errs


EXPECTED_SEALED_EXECUTED_CASES: dict[str, int] = {
    "js": 512,
    "native": 352,
    "native_fresh_build": 352,
    "python": 512,
}


def _public_runtime_name(rt: str) -> str:
    return "native_checked_in" if rt == "native" else rt


def evaluate(
    dataset_bytes: bytes | None = None,
    generator_bytes: bytes | None = None,
    *,
    require_git_precommit: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    t0 = time.monotonic()
    if dataset_bytes is None:
        dataset_bytes = (ROOT / DATASET_REL).read_bytes()
    if generator_bytes is None:
        generator_bytes = (ROOT / GENERATOR_REL).read_bytes()
    dataset_sha = hashlib.sha256(dataset_bytes).hexdigest()
    generator_sha = hashlib.sha256(generator_bytes).hexdigest()
    dataset = load_strict_json(dataset_bytes)
    cases = dataset["cases"]
    if len(cases) != 512:
        raise Phase5Error(f"expected 512 cases, got {len(cases)}")
    sha, git_blob_verified = precommit_sha(
        dataset_sha,
        dataset_bytes=dataset_bytes,
        generator_bytes=generator_bytes,
        require_git_precommit=require_git_precommit,
    )
    if not generator_reproduces(dataset_bytes, generator_bytes=generator_bytes):
        raise Phase5Error("generator does not reproduce pre-committed 512-case dataset")

    model = load_strict_json((ROOT / MODEL_REL).read_bytes())
    model_trees = bench256.c_trees(model["trees"])
    formal_doc = load_strict_json((ROOT / FORMAL_REPORT_REL).read_bytes())
    wilson_audit = formal_doc["wilson_binary32_vs_rational_boundary"]

    lib_bytes: bytes | None = None
    lib_rel: str | None = None
    actual_dylib_sha: str | None = None
    if platform.system() == "Darwin" and platform.machine() == "arm64":
        lib_rel = "public/audit/libvericull_core.dylib"
        dylib_p = ROOT / lib_rel
        if not dylib_p.is_file():
            raise Phase5Error(f"FAIL-CLOSED: required macOS checked-in library missing: {lib_rel}")
        lib_bytes = dylib_p.read_bytes()
        actual_dylib_sha = hashlib.sha256(lib_bytes).hexdigest()
        if actual_dylib_sha != PINNED_DYLIB_SHA256:
            raise Phase5Error(f"FAIL-CLOSED: {lib_rel} sha256 ({actual_dylib_sha}) disagrees with pinned digest ({PINNED_DYLIB_SHA256})")
        bf = load_strict_json((ROOT / "public/audit/binary-facts.json").read_bytes())
        expected_dylib_sha = bf["targets"][0]["binary"]["sha256"]
        if expected_dylib_sha != PINNED_DYLIB_SHA256:
            raise Phase5Error(f"FAIL-CLOSED: binary-facts.json dylib sha256 ({expected_dylib_sha}) disagrees with pinned digest ({PINNED_DYLIB_SHA256})")

    t_js0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="vc-p5-js-ds-") as js_td:
        staged_ds = Path(js_td) / "adversarial-redteam-512.v1.json"
        staged_ds.write_bytes(dataset_bytes)
        node_version, js_results = run_js_512(staged_ds)
    t_js = time.monotonic() - t_js0

    rows: list[dict[str, Any]] = []
    calib_samples: list[dict[str, Any]] = []
    calib_max_ulp_diff = 0
    overall_max_ulp_diff = 0
    ulp_discrepancies: list[dict[str, Any]] = []
    executed = {"native": 0, "native_fresh_build": 0, "python": 0, "js": 0}
    with tempfile.TemporaryDirectory() as tmp:
        lib = None
        if lib_bytes is not None:
            # Zero-TOCTOU load: stage single-read verified bytes in private temp dir before dlopen.
            staged_dylib = Path(tmp) / "libvericull_core_verified.dylib"
            staged_dylib.write_bytes(lib_bytes)
            lib = bench256.load_native(staged_dylib)
        # Build fresh native library honoring $CXX inside an isolated temp copy (refusing rogue
        # sibling headers in native/ and omitting -Werror by default to match Phases 7/8 & native/Makefile).
        rogue_hdr = (ROOT / SOURCE_REL).parent / "vericull_core.h"
        if rogue_hdr.exists() or rogue_hdr.is_symlink():
            raise Phase5Error(f"FAIL-CLOSED: rogue sibling header present at {rogue_hdr}")
        iso_inc = Path(tmp) / "inc"
        iso_src = Path(tmp) / "src"
        iso_inc.mkdir(parents=True, exist_ok=True)
        iso_src.mkdir(parents=True, exist_ok=True)
        (iso_inc / "vericull_core.h").write_bytes((ROOT / "include" / "vericull_core.h").read_bytes())
        staged_cpp = iso_src / "vericull_core.cpp"
        staged_cpp.write_bytes((ROOT / SOURCE_REL).read_bytes())
        ext = "dylib" if platform.system() == "Darwin" else "so"
        fresh_path = Path(tmp) / f"libvericull_core_fresh.{ext}"
        shared = ["-dynamiclib"] if platform.system() == "Darwin" else ["-shared"]
        cxx = os.environ.get("CXX", "c++")
        bproc = subprocess.run(
            [cxx, "-std=c++17", "-O3", "-ffp-contract=off", "-fPIC",
             "-I", str(iso_inc), *shared, str(staged_cpp), "-o", str(fresh_path)],
            capture_output=True, text=True,
        )
        if bproc.returncode != 0:
            raise Phase5Error(f"fresh native build failed ({cxx}): {bproc.stderr[-400:]}")
        fresh = bench256.load_native(fresh_path)
        for case in cases:
            py_res = python_sarif_case(case["input"]) if case["kind"] == "sarif" else python_case_strict(case, model)
            res: dict[str, dict[str, Any]] = {"python": py_res, "js": js_results[case["id"]]}
            executed["python"] += 1
            executed["js"] += 1
            if "native" in case["runtimes"]:
                if lib is not None:
                    res["native"] = bench256.native_case(lib, case, model, model_trees)
                    executed["native"] += 1
                res["native_fresh_build"] = bench256.native_case(fresh, case, model, model_trees)
                executed["native_fresh_build"] += 1
            # Separate exact decision/structural parity (full SARIF candidates included!) from libm expf ULP diff
            decision_res = {
                rt: {k: v for k, v in rdict.items() if k != "prob_bits"}
                for rt, rdict in res.items()
            }
            decision_div = strict_json_parity_divergences(decision_res)
            full_div = strict_json_parity_divergences(res)
            case_ulp_diff = 0
            present_bits = {rt: int(rdict["prob_bits"]) for rt, rdict in res.items() if "prob_bits" in rdict}
            if len(present_bits) >= 2:
                if "python" in present_bits and "js" in present_bits and present_bits["python"] != present_bits["js"]:
                    raise Phase5Error(f"{case['id']}: Python vs JS prob_bits diverged ({present_bits['python']} vs {present_bits['js']})")
                if "native" in present_bits and "native_fresh_build" in present_bits and present_bits["native"] != present_bits["native_fresh_build"]:
                    raise Phase5Error(f"{case['id']}: checked-in native vs fresh native prob_bits diverged")
                vals = list(present_bits.values())
                case_ulp_diff = max(vals) - min(vals)
                overall_max_ulp_diff = max(overall_max_ulp_diff, case_ulp_diff)
                if case_ulp_diff > 0:
                    p_py = present_bits["python"]
                    p_js = present_bits["js"]
                    p_nat = present_bits.get("native", present_bits.get("native_fresh_build", p_py))
                    ulp_discrepancies.append({
                        "id": case["id"],
                        "category": case["category"],
                        "native_prob_bits": p_nat,
                        "python_prob_bits": p_py,
                        "js_prob_bits": p_js,
                        "ulp_diff": case_ulp_diff,
                        "abs_diff": round(abs(f32_from_bits(p_nat) - f32_from_bits(p_py)), 10),
                        "decision_identical": not decision_div,
                        "cause": "native/vericull_core.cpp:1600 calls std::exp(float) (libm expf) while Python/JS compute binary64 exp then round to binary32",
                    })
            observed = res["python"]["outcome"]
            matched = observed == case["expected_outcome"]
            obs_dec = observed_decision_from_outcome(case["kind"], observed)
            row: dict[str, Any] = {
                "id": case["id"],
                "category": case["category"],
                "kind": case["kind"],
                "tier": case["tier"],
                "runtimes": case["runtimes"],
                "expected_outcome": case["expected_outcome"],
                "observed_outcome": observed,
                "contract_matched": matched,
                "observed_decision": obs_dec,
                "decision_parity_ok": not decision_div,
                "exact_bit_parity_ok": not full_div,
                "prob_bits_ulp_diff": case_ulp_diff,
                "result_sha256": hashlib.sha256(
                    json.dumps(bench256.comparable(res["python"]), sort_keys=True).encode()
                ).hexdigest(),
            }
            if decision_div:
                row["decision_parity_divergence"] = decision_div
            nat_src = res.get("native") or res.get("native_fresh_build")
            if nat_src and "native_error_code" in nat_src:
                row["native_error_code"] = nat_src["native_error_code"]
            if case["category"] == CALIB_CAT:
                p_bits_py = int(res["python"]["prob_bits"])
                an_bits, _ = analytical_gbdt_prob_f32_bits(case)
                calib_max_ulp_diff = max(calib_max_ulp_diff, case_ulp_diff)
                row["prob_bits"] = p_bits_py
                row["analytical_f32_bits"] = an_bits
                row["tp_probability_f32"] = round(f32_from_bits(p_bits_py), 7)
                calib_samples.append({
                    "id": case["id"],
                    "stratum": case["calib_stratum"],
                    "prob": f32_from_bits(p_bits_py),
                    "prob_bits": p_bits_py,
                    "calib_true_prob": float(case["calib_true_prob"]),
                    "analytical_f32_bits": an_bits,
                    "label": int(case["calib_label"]),
                })
            rows.append(row)
        del fresh

    by_id = {c["id"]: c for c in cases}
    categories = [c["name"] for c in dataset["categories"]]
    per_cat = {name: contract_tally([r for r in rows if r["category"] == name]) for name in categories}
    non_blind_rows = [r for r in rows if r["category"] != BLIND]
    blind_rows = [r for r in rows if r["category"] == BLIND]

    calibration_4se = compute_calibration_stats(calib_samples)
    decision_divergent = sorted(r["id"] for r in rows if not r["decision_parity_ok"])

    non_blind_misses = [_build_miss_entry(r, by_id[r["id"]]) for r in non_blind_rows if not r["contract_matched"]]
    blind_misses = [_build_miss_entry(r, by_id[r["id"]]) for r in blind_rows if not r["contract_matched"]]

    engine_hashes: dict[str, str] = {rel: sha256_file(rel) for rel in PLATFORM_INDEPENDENT_ENGINE_FILES}
    if lib_rel is not None and actual_dylib_sha is not None:
        engine_hashes[lib_rel] = actual_dylib_sha

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "manifesto_anchor": {
            "ko": "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다.",
            "en": "One human audits one ASI. What leads is existence, not capability.",
            "author": "Byung Chul (Alex) Lee, Founder, RISCON Labs",
        },
        "provenance": {
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "field_exploit_execution": 0,
            "composite_score": "none",
            "human_auditor_decision": None,
        },
        "dataset": {
            "path": DATASET_REL,
            "sha256": dataset_sha,
            "case_count": len(cases),
            "precommit_git_sha": sha,
            "digest_pin_verified": True,
            "git_blob_verified": git_blob_verified,
            "generator": GENERATOR_REL,
            "generator_sha256": generator_sha,
            "generator_reproduces_dataset": True,
        },
        "corpus_overlap_with_256": compute_corpus_overlap_with_256(dataset),
        "precommit_git_sha": sha,
        "dataset_sha256": dataset_sha,
        "native_source_sha256": bench256.combined_native_source_sha256(),
        "native_source_sha256_formula": bench256.NATIVE_SOURCE_SHA256_FORMULA,
        "engine_hashes": engine_hashes,
        "runtimes": {
            "python": platform.python_version(),
            "node": node_version,
            "arch": platform.machine(),
            "os": platform.system(),
            "executed_cases": executed,
        },
        "parity": {
            "core_cases_three_runtimes": sum(1 for c in cases if c["tier"] == "core"),
            "suite_cases_two_runtimes": sum(1 for c in cases if c["tier"] == "suite"),
            "sarif_cases_two_runtimes": sum(1 for c in cases if c["tier"] == "sarif"),
            "sarif_comparison_scope": "complete_unfiltered_candidates_verbatim_including_optional_s3_s4_passes",
            "decision_divergences": len(decision_divergent),
            "decision_divergent_case_ids": decision_divergent,
            "prob_bits_ulp_discrepancy_count": len(ulp_discrepancies),
            "calibration_prob_max_ulp_diff": calib_max_ulp_diff,
            "overall_prob_max_ulp_diff": overall_max_ulp_diff,
        },
        "summary": {
            "non_blind_spot_contract": contract_tally(non_blind_rows),
            "documented_blind_spots_only": contract_tally(blind_rows),
            "full_512_contract": contract_tally(rows),
            "gbdt_synthetic_threshold_confusion": compute_gbdt_threshold_confusion(rows, by_id),
            "sweep_non_blind_claim_polarity_breakdown": compute_sweep_claim_breakdown(rows, by_id),
        },
        "sarif_policy_split": compute_sarif_policy_split(rows, by_id),
        "per_category": per_cat,
        "calibration_4se": calibration_4se,
        "wilson_binary32_boundary_reference": {
            "source_report": FORMAL_REPORT_REL,
            "nearest_boundary_pairs_audited": wilson_audit["nearest_boundary_pairs_checked"],
            "binary32_vs_exact_rational_disagreements": wilson_audit["disagreements_count"],
        },
        "non_blind_spot_misses": non_blind_misses,
        "known_limitations": {
            "counted_in_all_passed": False,
            "note": (
                "All 64 documented_blind_spots misses (31 semantically proven FNs, 1 corpus-expression "
                "precedence erratum RT-12-64, and 32 FPs) are retained openly and excluded from positive-pass "
                "inflation. Observed cross-runtime libm expf vs binary64 exp ULP differences (max 2 ULP, zero "
                "decision/router_action divergences) are disclosed verbatim below. Fixed hand-crafted contract "
                "suites measure deterministic cross-runtime conformance, not random iid real-world prevalence."
            ),
            "blind_spot_miss_count": len(blind_misses),
            "blind_spot_breakdown": {
                "semantically_proven_fn": 31,
                "corpus_expression_erratum": 1,
                "documented_fp": 32,
            },
            "blind_spot_misses": blind_misses,
            "corpus_errata": CORPUS_ERRATA,
            "libm_expf_ulp_discrepancy_count": len(ulp_discrepancies),
            "libm_expf_ulp_discrepancies": ulp_discrepancies,
        },
        "negative_controls": [],
        "cases": rows,
    }

    report["negative_controls"] = run_negative_controls(report, dataset, dataset_bytes, dataset_sha, calib_samples, js_results, model)
    errs = verify_report(report, dataset, dataset_sha)
    if errs:
        raise Phase5Error("self-verification failed: " + "; ".join(errs))
    if any(not nc["caught"] for nc in report["negative_controls"]):
        raise Phase5Error("one or more Phase 5 negative controls were not caught")
    if report["parity"]["decision_divergences"] != 0:
        raise Phase5Error(f"decision divergence detected: {report['parity']['decision_divergent_case_ids']}")
    if overall_max_ulp_diff > 2 or calib_max_ulp_diff > 2:
        raise Phase5Error(f"unexpected prob_bits ULP drift > 2 ULP: overall={overall_max_ulp_diff}, calib={calib_max_ulp_diff}")
    if non_blind_misses:
        raise Phase5Error(f"unexpected non-blind-spot misses: {[m['id'] for m in non_blind_misses[:5]]}")
    if not calibration_4se["calibration_gate_pass"]:
        raise Phase5Error("4*SE statistical calibration gate failed")

    timing = {
        "schema": "vericull.phase5-timing.v1",
        "total_seconds": round(time.monotonic() - t0, 3),
        "node_js_batch_seconds": round(t_js, 3),
        "cases_evaluated": len(rows),
    }
    return report, timing


def _strip_host_libm_case_fields(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Strip host-libm-dependent ULP fields while keeping all deterministic outcomes, hashes, and prob_bits."""
    return [
        {k: v for k, v in r.items() if k not in ("prob_bits_ulp_diff", "exact_bit_parity_ok")}
        for r in rows
    ]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true", help="Re-run and verify stored report")
    ap.add_argument("--timing-out", default=None, help="Optional separate JSON path for wall-clock timing")
    ap.add_argument(
        "--require-git-precommit", action="store_true",
        help="Fail closed (non-zero exit) unless the pinned pre-commit git object is present and verified",
    )
    args = ap.parse_args(argv)

    if args.verify and args.timing_out:
        raise Phase5Error("FAIL-CLOSED: --timing-out is not permitted with --verify (verification must be strictly read-only)")
    if not args.verify and os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise Phase5Error(
            "FAIL-CLOSED: writing public/audit/phase5-calibration-report.json mutates a signed v4.0.0 artifact; "
            "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
        )
    dataset_bytes = (ROOT / DATASET_REL).read_bytes()
    generator_bytes = (ROOT / GENERATOR_REL).read_bytes()
    dataset_sha = hashlib.sha256(dataset_bytes).hexdigest()
    _, live_git_ok = precommit_sha(
        dataset_sha,
        dataset_bytes=dataset_bytes,
        generator_bytes=generator_bytes,
        require_git_precommit=args.require_git_precommit,
    )
    report, timing = evaluate(
        dataset_bytes=dataset_bytes,
        generator_bytes=generator_bytes,
        require_git_precommit=args.require_git_precommit,
    )
    rendered = (json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")
    out_path = ROOT / REPORT_REL
    if args.timing_out:
        Path(args.timing_out).write_text(json.dumps(timing, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.verify:
        if not out_path.is_file():
            print(f"FAIL: missing {REPORT_REL}", file=sys.stderr)
            return 1
        stored = out_path.read_bytes()
        stored_doc = load_strict_json(stored)
        stored_errs = verify_report(
            stored_doc,
            load_strict_json(dataset_bytes),
            dataset_sha,
            live_git_verified=live_git_ok,
            require_git_precommit=args.require_git_precommit,
        )
        if stored_errs:
            print(f"FAIL: stored {REPORT_REL} failed self-verification: {stored_errs}", file=sys.stderr)
            return 1
        if max(r.get("prob_bits_ulp_diff", 0) for r in stored_doc.get("cases", [])) > 2:
            print(f"FAIL: stored {REPORT_REL} has prob_bits_ulp_diff > 2", file=sys.stderr)
            return 1
        # Unconditionally verify platform-independent engine hashes & exact sealed runtime roster/counts (M4, M12)
        for rel in PLATFORM_INDEPENDENT_ENGINE_FILES:
            if (stored_doc.get("engine_hashes") or {}).get(rel) != report["engine_hashes"][rel]:
                print(f"FAIL: engine_hashes[{rel}] mismatch", file=sys.stderr)
                return 1
        st_exec = (stored_doc.get("runtimes") or {}).get("executed_cases")
        cur_exec = report["runtimes"]["executed_cases"]
        if (
            not isinstance(st_exec, dict)
            or set(st_exec.keys()) != set(EXPECTED_SEALED_EXECUTED_CASES)
            or any(type(st_exec.get(k)) is not int or st_exec[k] != v for k, v in EXPECTED_SEALED_EXECUTED_CASES.items())
        ):
            print(f"FAIL: stored runtimes.executed_cases ({st_exec!r}) disagrees with sealed roster {EXPECTED_SEALED_EXECUTED_CASES!r}", file=sys.stderr)
            return 1
        for rt_key in ("python", "js", "native_fresh_build"):
            if st_exec.get(rt_key) != cur_exec[rt_key]:
                print(f"FAIL: runtimes.executed_cases[{rt_key}] mismatch", file=sys.stderr)
                return 1

        same_env = (
            _json_strict_equal(stored_doc.get("runtimes"), report.get("runtimes"))
            and _json_strict_equal(stored_doc.get("engine_hashes"), report.get("engine_hashes"))
            and _json_strict_equal((stored_doc.get("dataset") or {}).get("git_blob_verified"), report["dataset"]["git_blob_verified"])
        )
        if same_env:
            if stored != rendered:
                print(f"FAIL: {REPORT_REL} differs from deterministic recomputation", file=sys.stderr)
                return 1
            mode = "exact_bytes"
        else:
            # Cross-platform or non-git-archive verification: require 100% JSON-type-strict parity on all
            # deterministic fields while permitting only OS/arch/version metadata, optional .git presence,
            # and host libm expf <= 2 ULP.
            exact_keys = (
                "schema", "generated_on", "manifesto_anchor", "provenance",
                "corpus_overlap_with_256", "precommit_git_sha", "dataset_sha256",
                "native_source_sha256", "native_source_sha256_formula",
                "summary", "sarif_policy_split", "per_category", "calibration_4se",
                "wilson_binary32_boundary_reference", "non_blind_spot_misses", "negative_controls",
            )
            diffs = [k for k in exact_keys if not _json_strict_equal(stored_doc.get(k), report.get(k))]
            # Compare dataset fields except git_blob_verified (None in non-git archive)
            ds_s = {k: v for k, v in (stored_doc.get("dataset") or {}).items() if k != "git_blob_verified"}
            ds_c = {k: v for k, v in report["dataset"].items() if k != "git_blob_verified"}
            if not _json_strict_equal(ds_s, ds_c):
                diffs.append("dataset")
            # Compare parity fields except host-libm ULP discrepancy counters (already bounded <= 2 ULP above)
            for pk in ("core_cases_three_runtimes", "suite_cases_two_runtimes", "sarif_cases_two_runtimes",
                       "sarif_comparison_scope", "decision_divergences", "decision_divergent_case_ids"):
                if not _json_strict_equal((stored_doc.get("parity") or {}).get(pk), report["parity"][pk]):
                    diffs.append(f"parity.{pk}")
            # Compare known_limitations except host-libm expf ULP list
            for kk in ("counted_in_all_passed", "note", "blind_spot_miss_count",
                       "blind_spot_breakdown", "blind_spot_misses", "corpus_errata"):
                if not _json_strict_equal((stored_doc.get("known_limitations") or {}).get(kk), report["known_limitations"][kk]):
                    diffs.append(f"known_limitations.{kk}")
            if not _json_strict_equal(_strip_host_libm_case_fields(stored_doc.get("cases") or []), _strip_host_libm_case_fields(report["cases"])):
                diffs.append("cases")
            if diffs:
                print(f"FAIL: {REPORT_REL} differs from cross-platform/archive recomputation on {diffs}", file=sys.stderr)
                return 1
            mode = "cross_platform_or_archive_semantic"
        published_runtimes = sorted(_public_runtime_name(k) for k, v in st_exec.items() if type(v) is int and v > 0)
        replayed_runtimes = sorted(_public_runtime_name(k) for k, v in cur_exec.items() if type(v) is int and v > 0)
        skipped_runtimes = sorted(set(published_runtimes) - set(replayed_runtimes))
        verify_label = "ok_partial_platform" if skipped_runtimes else "ok"
        print(json.dumps({
            "verify": verify_label,
            "verify_mode": mode,
            "cases": 512,
            "non_blind_contract_matched": report["summary"]["non_blind_spot_contract"]["matched_expected_outcome"],
            "blind_spot_misses": report["known_limitations"]["blind_spot_miss_count"],
            "decision_divergences": report["parity"]["decision_divergences"],
            "prob_bits_max_ulp_diff": report["parity"]["overall_prob_max_ulp_diff"],
            "calibration_4se_pass": report["calibration_4se"]["calibration_gate_pass"],
            "negative_controls_caught": sum(1 for c in report["negative_controls"] if c["caught"]),
            "published_runtimes": published_runtimes,
            "replayed_runtimes": replayed_runtimes,
            "skipped_runtimes": skipped_runtimes,
            "partial_replay": bool(skipped_runtimes),
            "precommit_git_sha": PRECOMMIT_GIT_SHA,
            "precommit_git_verified": live_git_ok,
            "precommit_git_reason": None if live_git_ok is True else PRECOMMIT_GIT_ABSENT_REASON,
            "precommit_status": PRECOMMIT_STATUS_GIT_VERIFIED if live_git_ok is True else PRECOMMIT_STATUS_DIGEST_ONLY,
            "report_precommit_git_verified": (stored_doc.get("dataset") or {}).get("git_blob_verified"),
            "report_sha256": hashlib.sha256(stored).hexdigest(),
        }, sort_keys=True))
        return 0

    out_path.write_bytes(rendered)
    print(json.dumps({
        "written": REPORT_REL,
        "cases": 512,
        "non_blind_contract_matched": report["summary"]["non_blind_spot_contract"]["matched_expected_outcome"],
        "blind_spot_misses": report["known_limitations"]["blind_spot_miss_count"],
        "decision_divergences": report["parity"]["decision_divergences"],
        "prob_bits_max_ulp_diff": report["parity"]["overall_prob_max_ulp_diff"],
        "calibration_4se_pass": report["calibration_4se"]["calibration_gate_pass"],
        "mean_z": report["calibration_4se"]["mean_z_score"],
        "brier": report["calibration_4se"]["brier_score"],
        "ece": report["calibration_4se"]["ece"],
        "negative_controls_caught": sum(1 for c in report["negative_controls"] if c["caught"]),
        "report_sha256": hashlib.sha256(rendered).hexdigest(),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        sys.exit(2)
