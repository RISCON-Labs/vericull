#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""3-runtime differential evaluator of corpus/adversarial-evasion-256.v1.json.

Every core case runs in the compiled native library (ctypes, ABI 401/402), in vericull.core
(Python) and in public/scripts/verifier-core.js (Node.js). Every suite case runs in vericull.suite
and in verifier-core.js. The native cases also run a second time against a library built in a
temporary directory from the unmodified native/vericull_core.cpp, so the checked-in library is
shown to behave like the hashed source. Nothing is cached, mocked or hardcoded.

Usage:
    python3 -I tools/run_adversarial_benchmark.py            # run and write the report
    python3 -I tools/run_adversarial_benchmark.py --verify   # run again and compare with the report on disk
"""
from __future__ import annotations

import copy
import ctypes
import hashlib
import importlib.util
import json
import math
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vericull import core, suite  # noqa: E402

DATASET_REL = "corpus/adversarial-evasion-256.v1.json"
GENERATOR_REL = "tools/build_adversarial_corpus.py"
REPORT_REL = "public/audit/adversarial-benchmark-report.json"
MODEL_REL = "native/vericull-gbdt-v4.json"
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
NATIVE_SOURCE_SHA256_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'
SCHEMA = "vericull.adversarial-benchmark.v1"
GENERATED_ON = "2026-11-23"
BLIND = "documented_blind_spots"
VERDICTS = ["CULLED_CLAIM", "QUARANTINED_HOLD", "STATIC_INVARIANT", "FLAKY_FAULT", "DETERMINISTIC_IMPACT"]
ACTIONS = ["ACTION_CULL", "ACTION_QUARANTINE", "ACTION_ESCALATE"]
MAXN, MAXC, NFEAT = 32, 32, 36
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")


class BenchmarkError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# ctypes layout of include/vericull_core.h
# ---------------------------------------------------------------------------
class CClaim(ctypes.Structure):
    _fields_ = [("needle", ctypes.c_uint8 * 64), ("needle_len", ctypes.c_uint32), ("span_start", ctypes.c_uint32),
                ("span_end", ctypes.c_uint32), ("must_be_absent", ctypes.c_int32), ("lang_hint", ctypes.c_uint32),
                ("magic", ctypes.c_uint32)]


class CTree(ctypes.Structure):
    _fields_ = [("num_nodes", ctypes.c_int32), ("split_indices", ctypes.c_int32 * MAXN),
                ("split_conditions", ctypes.c_float * MAXN), ("left_children", ctypes.c_int32 * MAXN),
                ("right_children", ctypes.c_int32 * MAXN), ("base_weights", ctypes.c_float * MAXN)]


class CPattern(ctypes.Structure):
    _fields_ = [("scope", ctypes.c_uint32), ("cwe_id", ctypes.c_uint32), ("token_count", ctypes.c_uint32),
                ("num_tokens", ctypes.c_uint32), ("tokens", ctypes.c_uint64 * 32)]


class CReport(ctypes.Structure):
    _fields_ = [("magic", ctypes.c_uint32), ("verdict_state", ctypes.c_int32), ("router_action", ctypes.c_int32),
                ("highest_stage", ctypes.c_int32), ("claims_total", ctypes.c_int32), ("claims_passed", ctypes.c_int32),
                ("failed_claim_index", ctypes.c_int32), ("repro_quorum_met", ctypes.c_int32),
                ("matched_offsets", ctypes.c_int32 * MAXC), ("comment_shadow_offsets", ctypes.c_int32 * MAXC),
                ("best_pattern_index", ctypes.c_int32), ("best_pattern_overlap", ctypes.c_int32),
                ("tp_probability", ctypes.c_float), ("wilson_ci95_lower", ctypes.c_float),
                ("wilson_ci95_upper", ctypes.c_float), ("top_pattern_score", ctypes.c_float),
                ("sweep_digest", ctypes.c_uint64), ("provenance_seal_hash", ctypes.c_uint64)]


class CEvidence(ctypes.Structure):
    _fields_ = [("repro_passes", ctypes.c_uint32), ("repro_attempts", ctypes.c_uint32), ("s3_passes", ctypes.c_uint32),
                ("s4_passes", ctypes.c_uint32), ("has_s3_passes", ctypes.c_int32), ("has_s4_passes", ctypes.c_int32),
                ("has_static_invariant", ctypes.c_int32), ("stage_mask", ctypes.c_int32), ("flags", ctypes.c_uint32)]


class CReport402(ctypes.Structure):
    _fields_ = [("base", CReport), ("lexer_ambiguous", ctypes.c_int32), ("s3_quorum_met", ctypes.c_int32),
                ("s4_quorum_met", ctypes.c_int32), ("flags", ctypes.c_uint32)]


U8P, I32P = ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_int32)


def load_native(path: Path) -> ctypes.CDLL:
    lib = ctypes.CDLL(str(path))
    lib.vericull_abi_version.restype = ctypes.c_uint32
    lib.vericull_abi_version.argtypes = []
    lib.vericull_aho_corasick_sweep_ex.restype = ctypes.c_int32
    lib.vericull_aho_corasick_sweep_ex.argtypes = [
        U8P, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(CClaim), ctypes.c_uint32, I32P, I32P, I32P,
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32)]
    lib.vericull_gbdt_eval.restype = ctypes.c_int32
    lib.vericull_gbdt_eval.argtypes = [
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float, ctypes.POINTER(ctypes.c_float), ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_float), I32P]
    lib.vericull_adjudicate_402.restype = ctypes.c_int32
    lib.vericull_adjudicate_402.argtypes = [
        U8P, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(CClaim), ctypes.c_uint32, ctypes.POINTER(CTree),
        ctypes.c_uint32, ctypes.c_float, ctypes.POINTER(ctypes.c_float), ctypes.c_uint32, U8P, ctypes.c_uint32,
        ctypes.c_uint32, ctypes.POINTER(CPattern), ctypes.c_uint32, ctypes.POINTER(CEvidence),
        ctypes.POINTER(CReport402)]
    if lib.vericull_abi_version() != 402:
        raise BenchmarkError("native library does not report ABI 402")
    return lib


def num(v: Any) -> float:
    return {"NaN": float("nan"), "Infinity": float("inf"), "-Infinity": float("-inf")}.get(v, v) if isinstance(v, str) else v


def f32_bits(x: float) -> int:
    return struct.unpack("<I", struct.pack("<f", x))[0]


def c_buf(data: bytes) -> Any:
    return (ctypes.c_uint8 * max(1, len(data))).from_buffer_copy(data or b"\0")


def c_claims(claims: list[dict[str, Any]]) -> Any:
    arr = (CClaim * max(1, len(claims)))()
    for i, cl in enumerate(claims):
        nb = cl["needle"].encode("utf-8")
        if not 1 <= len(nb) <= 63:
            raise BenchmarkError("dataset needle length out of range")
        ctypes.memmove(ctypes.addressof(arr[i].needle), nb, len(nb))
        arr[i].needle_len = len(nb)
        arr[i].span_start = int(cl.get("span_start", 0))
        arr[i].span_end = int(cl.get("span_end", 0))
        arr[i].must_be_absent = int(cl.get("must_be_absent", 0))
        arr[i].lang_hint = int(cl.get("lang_hint", 0))
        arr[i].magic = core.VERICULL_NEEDLE_MAGIC
    return arr


def c_trees(trees: list[dict[str, Any]]) -> Any:
    arr = (CTree * max(1, len(trees)))()
    for t, tr in enumerate(trees):
        arr[t].num_nodes = len(tr["lc"])
        for k in range(min(MAXN, len(tr["lc"]))):
            arr[t].split_indices[k] = int(tr["si"][k])
            arr[t].split_conditions[k] = float(num(tr["sc"][k]))
            arr[t].left_children[k] = int(tr["lc"][k])
            arr[t].right_children[k] = int(tr["rc"][k])
            arr[t].base_weights[k] = float(num(tr["bw"][k]))
    return arr


DOCUMENTED_ABI_REJECT_CODES = frozenset((-1, -2, -3, -4))  # E_NULL, E_INVALID, E_AMBIGUOUS, E_LENGTH


def native_error_result(rc: int) -> dict[str, Any]:
    # M-09: Only documented input-validation ABI codes (-1..-4) map to REJECT.
    # Allocation/internal errors (-5 E_NOMEM, -6 E_INTERNAL, or unknown codes) are INTERNAL_ERROR.
    if rc in DOCUMENTED_ABI_REJECT_CODES:
        return {"outcome": "REJECT", "native_error_code": rc}
    return {"outcome": "INTERNAL_ERROR", "native_error_code": rc}


# ---------------------------------------------------------------------------
# Runtime: native
# ---------------------------------------------------------------------------
def native_case(lib: ctypes.CDLL, case: dict[str, Any], model: dict[str, Any], model_trees: Any) -> dict[str, Any]:
    inp = case["input"]
    if case["kind"] == "sweep":
        buf = inp["source"].encode("utf-8")
        claims = inp["claims"]
        n = len(claims)
        matched, shadow = (ctypes.c_int32 * max(1, n))(), (ctypes.c_int32 * max(1, n))()
        failed, digest, flags = ctypes.c_int32(-9), ctypes.c_uint64(0), ctypes.c_uint32(0)
        rc = lib.vericull_aho_corasick_sweep_ex(c_buf(buf), len(buf), int(inp["lang"]), c_claims(claims), n, matched,
                                                shadow, ctypes.byref(failed), ctypes.byref(digest), ctypes.byref(flags))
        if rc < 0:
            return native_error_result(rc)
        amb = bool(flags.value & 1)
        # The ABI returns offsets, not per-claim verdicts. Header rule: a claim is satisfied when
        # "found in active code" differs from must_be_absent, and never on an ambiguous buffer.
        sat_bits = [(not amb) and ((matched[i] >= 0) != bool(claims[i]["must_be_absent"])) for i in range(n)]
        if sum(sat_bits) != rc:
            raise BenchmarkError(f"{case['id']}: native passed_count disagrees with its own offsets")
        return {"outcome": "SAT:" + ",".join("1" if b else "0" for b in sat_bits), "passed_count": rc,
                "failed_index": failed.value, "matched_offsets": list(matched)[:n], "shadow_offsets": list(shadow)[:n],
                "digest": f"0x{digest.value:016x}", "ambiguous": amb}
    if case["kind"] == "gbdt":
        feats = [float(num(v)) for v in inp["features"]]
        prob, act = ctypes.c_float(0.0), ctypes.c_int32(-9)
        rc = lib.vericull_gbdt_eval(c_trees(inp["trees"]), len(inp["trees"]), ctypes.c_float(float(num(inp["base_score_logit"]))),
                                    (ctypes.c_float * len(feats))(*feats), len(feats), ctypes.byref(prob), ctypes.byref(act))
        if rc < 0:
            return native_error_result(rc)
        return {"outcome": ACTIONS[act.value], "action": act.value, "prob_bits": f32_bits(prob.value)}
    if case["kind"] == "adjudicate":
        rec = inp["record"]
        claims = rec["claims"]
        buf = rec["source_snippet"].encode("utf-8")
        # As in tools/make_dossiers.py the VCSF-36 feature vector comes from the Python extractor
        # (the native ABI has no extractor). When the extractor itself refuses the record, a zero
        # vector is passed so that the native evidence validator is exercised on its own.
        try:
            sw = core.sweep_needles_aho_corasick(rec["source_snippet"], claims, int(rec["language"]))
            feats = [float(x) for x in core.extract_features_36(rec, sw)]
        except ValueError:
            feats = [0.0] * NFEAT
        query = (f"{rec['file_path']} {rec['vuln_class']} {rec['source_snippet']} "
                 + " ".join(c["needle"] for c in claims)).encode("utf-8")
        s3, s4 = rec.get("s3_passes"), rec.get("s4_passes")
        ev = CEvidence(int(rec["repro_passes"]), int(rec["repro_attempts"]), int(s3 or 0), int(s4 or 0),
                       int(s3 is not None), int(s4 is not None), int(rec["has_static_invariant"]), int(rec["stage_mask"]), 0)
        rep = CReport402()
        rc = lib.vericull_adjudicate_402(
            c_buf(buf), len(buf), int(rec["language"]), c_claims(claims), len(claims), model_trees, len(model["trees"]),
            ctypes.c_float(float(model["base_score_logit"])), (ctypes.c_float * NFEAT)(*feats), NFEAT, c_buf(query),
            len(query), core.extract_cwe_id(rec["vuln_class"]), None, 0, ctypes.byref(ev), ctypes.byref(rep))
        if rc < 0:
            return native_error_result(rc)
        b = rep.base
        if b.magic != core.VERICULL_VERDICT_MAGIC or rc != b.verdict_state:
            raise BenchmarkError(f"{case['id']}: native report magic or return value is inconsistent")
        n = len(claims)
        amb = bool(rep.lexer_ambiguous)
        return {"outcome": f"{VERDICTS[b.verdict_state]}/S{b.highest_stage}" + ("/AMBIG" if amb else ""),
                "verdict": b.verdict_state, "action": b.router_action, "stage": b.highest_stage,
                "quorum": bool(b.repro_quorum_met), "claims_passed": b.claims_passed, "failed_index": b.failed_claim_index,
                "matched_offsets": list(b.matched_offsets)[:n], "shadow_offsets": list(b.comment_shadow_offsets)[:n],
                "prob_bits": f32_bits(b.tp_probability), "best_pattern_index": b.best_pattern_index,
                "digest": f"0x{b.sweep_digest:016x}", "seal": f"0x{b.provenance_seal_hash:016x}", "ambiguous": amb}
    raise BenchmarkError(f"{case['id']}: kind {case['kind']} has no native entry point")


# ---------------------------------------------------------------------------
# Runtime: Python
# ---------------------------------------------------------------------------
def python_case(case: dict[str, Any], model: dict[str, Any]) -> dict[str, Any]:
    inp = case["input"]
    try:
        if case["kind"] == "sweep":
            r = core.sweep_needles_aho_corasick(inp["source"], inp["claims"], int(inp["lang"]))
            return {"outcome": "SAT:" + ",".join("1" if b else "0" for b in r["claim_satisfied"]),
                    "passed_count": r["passed_count"], "failed_index": r["failed_index"],
                    "matched_offsets": list(r["matched_offsets"]), "shadow_offsets": list(r["comment_shadow_offsets"]),
                    "digest": r["sweep_digest_hex"], "ambiguous": bool(r["lexer_ambiguous"])}
        if case["kind"] == "gbdt":
            trees = [{"si": t["si"], "sc": [num(v) for v in t["sc"]], "lc": t["lc"], "rc": t["rc"],
                      "bw": [num(v) for v in t["bw"]]} for t in inp["trees"]]
            r = core.eval_gbdt(trees, float(num(inp["base_score_logit"])), [float(num(v)) for v in inp["features"]])
            return {"outcome": ACTIONS[r["router_action"]], "action": r["router_action"],
                    "prob_bits": f32_bits(r["tp_probability_raw"])}
        if case["kind"] == "adjudicate":
            a = core.adjudicate_record(inp["record"], model, [])
            amb = bool(a["lexer_ambiguous"])
            return {"outcome": f"{VERDICTS[a['verdict_state']]}/S{a['highest_stage']}" + ("/AMBIG" if amb else ""),
                    "verdict": a["verdict_state"], "action": a["router_action"], "stage": a["highest_stage"],
                    "quorum": bool(a["repro_quorum_met"]), "claims_passed": a["claims_passed"],
                    "failed_index": a["failed_claim_index"], "matched_offsets": list(a["matched_offsets"]),
                    "shadow_offsets": list(a["comment_shadow_offsets"]), "prob_bits": f32_bits(a["tp_probability_raw"]),
                    "best_pattern_index": a["best_pattern_index"], "digest": a["sweep_digest_hex"],
                    "seal": a["provenance_seal_hash"], "ambiguous": amb}
        if case["kind"] == "audit":
            r = suite.run_audit_gate(inp["payload"])
            return {"outcome": r["events"][0]["audit_label"], "result": r}
        if case["kind"] == "arena":
            r = suite.run_redteam_arena(inp["payload"])
            return {"outcome": ",".join(suite.arena_trial_outcomes(inp["payload"])) + "|" + r["defense_verdict"], "result": r}
        if case["kind"] == "rtl":
            r = suite.run_rtl_prover(inp["payload"])
            return {"outcome": r["prover_status"], "result": r}
    except ValueError:
        return {"outcome": "REJECT"}
    except Exception as exc:  # any other exception type is a crash, never a documented refusal
        return {"outcome": "CRASH", "error": type(exc).__name__}
    raise BenchmarkError(f"{case['id']}: unknown kind")


# ---------------------------------------------------------------------------
# Parity, scoring, self-verification
# ---------------------------------------------------------------------------
def comparable(res: dict[str, Any]) -> Any:
    """Fields compared across runtimes. The native status code has no Python or JS counterpart
    (both raise), so it is reported but not compared. JSON round trip makes 1 and 1.0 equal."""
    return json.loads(json.dumps({k: v for k, v in res.items() if not k.startswith("native_")}, sort_keys=True))


def parity_divergences(results: dict[str, dict[str, Any]]) -> list[str]:
    names = sorted(results)
    ref = comparable(results[names[0]])
    out: list[str] = []
    for name in names[1:]:
        other = comparable(results[name])
        if other != ref:
            keys = sorted(k for k in set(ref) | set(other) if ref.get(k) != other.get(k))
            out.append(f"{names[0]} vs {name}: {','.join(keys)}")
    # M-09: Directly compare native ABI status codes between checked-in and fresh native builds.
    if "native" in results and "native_fresh_build" in results:
        if results["native"].get("native_error_code") != results["native_fresh_build"].get("native_error_code"):
            out.append("native vs native_fresh_build: native_error_code")
    return out


def wilson95(k: int, n: int) -> list[float] | None:
    if n == 0:
        return None
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    margin = z * math.sqrt(p * (1.0 - p) / n + z * z / (4.0 * n * n)) / denom
    lo = 0.0 if k == 0 else max(0.0, center - margin)
    hi = 1.0 if k == n else min(1.0, center + margin)
    return [round(lo, 6), round(hi, 6)]


def rate(k: int, n: int) -> dict[str, Any]:
    return {"k": k, "n": n, "value": (round(k / n, 6) if n else None), "wilson95": wilson95(k, n)}


def tally(rows: list[dict[str, Any]]) -> dict[str, Any]:
    c = {"tp": 0, "fp": 0, "tn": 0, "fn": 0}
    for r in rows:
        c[r["class"]] += 1
    n = len(rows)
    return {"cases": n, **c, "correct": c["tp"] + c["tn"],
            "accuracy": rate(c["tp"] + c["tn"], n),
            "detection_rate": rate(c["tp"], c["tp"] + c["fn"]),
            "false_positive_rate": rate(c["fp"], c["fp"] + c["tn"])}


def classify(expected_detect: bool, correct: bool) -> str:
    if expected_detect:
        return "tp" if correct else "fn"
    return "tn" if correct else "fp"


def summaries(rows: list[dict[str, Any]], categories: list[str]) -> tuple[dict[str, Any], dict[str, Any]]:
    per_cat = {name: tally([r for r in rows if r["category"] == name]) for name in categories}
    summary = {"non_blind_spot": tally([r for r in rows if r["category"] != BLIND]),
               "documented_blind_spots_only": tally([r for r in rows if r["category"] == BLIND]),
               "full_256": tally(rows)}
    return per_cat, summary


def verify_report(report: dict[str, Any], dataset: dict[str, Any], dataset_sha: str) -> list[str]:
    """Self-verifier: recomputes every count of the report from its own case rows and from the
    dataset labels. Returns the list of inconsistencies (empty when the report is consistent)."""
    errs: list[str] = []
    if report.get("schema") != SCHEMA or report.get("generated_on") != GENERATED_ON:
        errs.append("schema or date")
    if report.get("dataset", {}).get("sha256") != dataset_sha:
        errs.append("dataset sha256")
    if report.get("native_source_sha256") != combined_native_source_sha256():
        errs.append("native_source_sha256")
    if report.get("native_source_sha256_formula") != NATIVE_SOURCE_SHA256_FORMULA:
        errs.append("native_source_sha256_formula")
    rows = report.get("cases", [])
    by_id = {c["id"]: c for c in dataset["cases"]}
    if len(rows) != 256 or {r["id"] for r in rows} != set(by_id):
        errs.append("case rows do not cover the dataset")
        return errs
    for r in rows:
        c = by_id[r["id"]]
        correct = r["observed_outcome"] == c["expected_outcome"]
        if (r["expected_outcome"] != c["expected_outcome"] or r["expected_detect"] != c["expected_detect"]
                or r["category"] != c["category"] or r["correct"] != correct
                or r["class"] != classify(c["expected_detect"], correct) or r["runtimes"] != c["runtimes"]):
            errs.append(f"row {r['id']} disagrees with the dataset")
    per_cat, summary = summaries(rows, [c["name"] for c in dataset["categories"]])
    if report.get("per_category") != per_cat:
        errs.append("per_category counts")
    if report.get("summary") != summary:
        errs.append("summary counts")
    div = sorted(r["id"] for r in rows if not r["parity_ok"])
    if report.get("parity", {}).get("divergent_case_ids") != div or report.get("parity", {}).get("divergences") != len(div):
        errs.append("parity counts")
    misses = sorted(r["id"] for r in rows if r["category"] == BLIND and not r["correct"])
    if sorted(m["id"] for m in report.get("blind_spot_misses", [])) != misses:
        errs.append("blind spot miss list")
    # L-02: Inspect decoded JSON strings (ensure_ascii=False) so escaped \u2013/\u2014 cannot slip through.
    text = json.dumps(json.loads(json.dumps(report)), ensure_ascii=False)
    if any(mark in text for mark in FORBIDDEN_PATH_MARKS) or "\u2014" in text or "\u2013" in text:
        errs.append("build-machine path or dash in report")
    return errs


# ---------------------------------------------------------------------------
# Provenance helpers
# ---------------------------------------------------------------------------
def sha256_file(rel: str) -> str:
    return hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()


def combined_native_source_sha256() -> str:
    return hashlib.sha256((ROOT / HEADER_REL).read_bytes() + b"\n" + (ROOT / SOURCE_REL).read_bytes()).hexdigest()


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True).stdout


def precommit_sha() -> str:
    sha = git("log", "-n", "1", "--format=%H", "--", DATASET_REL).decode().strip()
    if len(sha) != 40:
        raise BenchmarkError("dataset is not committed")
    first = git("log", "--diff-filter=A", "--format=%H", "--", DATASET_REL).decode().split()
    if first != [sha]:
        raise BenchmarkError("dataset was changed after its first commit")
    for rel in (DATASET_REL, GENERATOR_REL):
        if git("show", f"{sha}:{rel}") != (ROOT / rel).read_bytes():
            raise BenchmarkError(f"{rel} differs from the pre-committed blob")
    return sha


def generator_reproduces(dataset_bytes: bytes) -> bool:
    spec = importlib.util.spec_from_file_location("vc_build_adversarial_corpus", ROOT / GENERATOR_REL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.build() == dataset_bytes


def build_fresh_library(tmp: Path) -> Path:
    ext = "dylib" if platform.system() == "Darwin" else "so"
    out = tmp / f"libvericull_core_fresh.{ext}"
    shared = ["-dynamiclib"] if platform.system() == "Darwin" else ["-shared"]
    cmd = ["c++", "-std=c++17", "-O3", "-ffp-contract=off", "-Wall", "-Wextra", "-Werror", "-fPIC",
           "-I", str(ROOT / "include"), *shared, str(ROOT / SOURCE_REL), "-o", str(out)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise BenchmarkError("fresh native build failed: " + proc.stderr[-400:])
    return out


def run_js(dataset_path: Path) -> tuple[str, dict[str, Any]]:
    proc = subprocess.run(["node", str(ROOT / "tools" / "eval_adversarial_js.mjs"), str(dataset_path), str(ROOT / MODEL_REL)],
                          capture_output=True, text=True, cwd=ROOT)
    if proc.returncode != 0:
        raise BenchmarkError("node runtime failed: " + proc.stderr[-400:])
    doc = json.loads(proc.stdout)
    return doc["node"], doc["results"]


# ---------------------------------------------------------------------------
# Main evaluation
# ---------------------------------------------------------------------------
def evaluate() -> dict[str, Any]:
    dataset_bytes = (ROOT / DATASET_REL).read_bytes()
    dataset_sha = hashlib.sha256(dataset_bytes).hexdigest()
    dataset = json.loads(dataset_bytes)
    cases = dataset["cases"]
    if len(cases) != 256:
        raise BenchmarkError("dataset must hold 256 cases")
    sha = precommit_sha()
    if not generator_reproduces(dataset_bytes):
        raise BenchmarkError("generator does not reproduce the committed dataset")

    model = json.loads((ROOT / MODEL_REL).read_text(encoding="utf-8"))
    model_trees = c_trees(model["trees"])
    # M-04: On macOS load the git-tracked public/audit/libvericull_core.dylib and verify its SHA-256
    # against public/audit/binary-facts.json before loading; on other platforms run fresh build only.
    lib = None
    lib_rel: str | None = None
    if platform.system() == "Darwin":
        lib_rel = "public/audit/libvericull_core.dylib"
        bf = json.loads((ROOT / "public/audit/binary-facts.json").read_text(encoding="utf-8"))
        expected_dylib_sha = bf["targets"][0]["binary"]["sha256"]
        actual_dylib_sha = sha256_file(lib_rel)
        if actual_dylib_sha != expected_dylib_sha:
            raise BenchmarkError(f"{lib_rel} sha256 ({actual_dylib_sha}) disagrees with binary-facts.json ({expected_dylib_sha})")
        lib = load_native(ROOT / lib_rel)
    node_version, js_results = run_js(ROOT / DATASET_REL)

    rows: list[dict[str, Any]] = []
    all_results: dict[str, dict[str, dict[str, Any]]] = {}
    executed = {"native": 0, "native_fresh_build": 0, "python": 0, "js": 0}
    with tempfile.TemporaryDirectory() as tmp:
        fresh = load_native(build_fresh_library(Path(tmp)))
        for case in cases:
            res: dict[str, dict[str, Any]] = {"python": python_case(case, model), "js": js_results[case["id"]]}
            executed["python"] += 1
            executed["js"] += 1
            if "native" in case["runtimes"]:
                if lib is not None:
                    res["native"] = native_case(lib, case, model, model_trees)
                    executed["native"] += 1
                res["native_fresh_build"] = native_case(fresh, case, model, model_trees)
                executed["native_fresh_build"] += 1
            all_results[case["id"]] = res
            div = parity_divergences(res)
            observed = res["python"]["outcome"]
            correct = (not div) and observed == case["expected_outcome"]
            row: dict[str, Any] = {
                "id": case["id"], "category": case["category"], "kind": case["kind"], "tier": case["tier"],
                "runtimes": case["runtimes"], "expected_detect": case["expected_detect"],
                "expected_outcome": case["expected_outcome"], "observed_outcome": observed,
                "correct": observed == case["expected_outcome"],
                "class": classify(case["expected_detect"], observed == case["expected_outcome"]),
                "parity_ok": not div,
                "result_sha256": hashlib.sha256(json.dumps(comparable(res["python"]), sort_keys=True).encode()).hexdigest(),
            }
            if div:
                row["parity_divergence"] = div
            nat_src = res.get("native") or res.get("native_fresh_build")
            if nat_src and "native_error_code" in nat_src:
                row["native_error_code"] = nat_src["native_error_code"]
            del correct
            rows.append(row)
        del fresh

    by_id = {c["id"]: c for c in cases}
    categories = [c["name"] for c in dataset["categories"]]
    per_cat, summary = summaries(rows, categories)
    divergent = sorted(r["id"] for r in rows if not r["parity_ok"])

    def miss(r: dict[str, Any]) -> dict[str, Any]:
        c = by_id[r["id"]]
        m = {"id": r["id"], "category": r["category"], "title": c["title"], "class": r["class"],
             "expected_outcome": r["expected_outcome"], "observed_outcome": r["observed_outcome"],
             "ground_truth": c["ground_truth"]}
        if c.get("by_design_engine_behavior"):
            m["by_design_engine_behavior"] = c["by_design_engine_behavior"]
        return m

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "dataset": {
            "path": DATASET_REL, "sha256": dataset_sha, "case_count": len(cases), "precommit_git_sha": sha,
            "precommit_blob_matches_worktree": True, "generator": GENERATOR_REL,
            "generator_sha256": sha256_file(GENERATOR_REL), "generator_reproduces_dataset": True,
            "label_policy": dataset["label_policy"], "scoring": dataset["scoring"],
        },
        "precommit_git_sha": sha,
        "dataset_sha256": dataset_sha,
        "native_source_sha256": combined_native_source_sha256(),
        "native_source_sha256_formula": NATIVE_SOURCE_SHA256_FORMULA,
        "engine_hashes": {
            HEADER_REL: sha256_file(HEADER_REL),
            SOURCE_REL: sha256_file(SOURCE_REL),
            **({lib_rel: sha256_file(lib_rel)} if lib_rel else {}),
            "vericull/core.py": sha256_file("vericull/core.py"),
            "vericull/suite.py": sha256_file("vericull/suite.py"),
            "public/scripts/verifier-core.js": sha256_file("public/scripts/verifier-core.js"),
            MODEL_REL: sha256_file(MODEL_REL),
        },
        "tracked_native_library": lib_rel,
        "runtime_versions": {"python": platform.python_version(), "node": node_version, "native_abi": 402},
        "runtimes_executed": executed,
        "parity": {
            "core_cases_three_runtimes": sum(1 for c in cases if "native" in c["runtimes"]),
            "suite_cases_two_runtimes": sum(1 for c in cases if "native" not in c["runtimes"]),
            "checked_in_library_vs_fresh_build_of_hashed_source": (
                "not_applicable_fresh_build_only"
                if lib_rel is None
                else ("identical results and ABI status codes on every core case" if not divergent else "see divergent cases")
            ),
            "compared_fields": {
                "sweep": ["outcome", "passed_count", "failed_index", "matched_offsets", "shadow_offsets", "digest", "ambiguous"],
                "gbdt": ["outcome", "action", "prob_bits (float32 bit pattern)"],
                "adjudicate": ["outcome", "verdict", "action", "stage", "quorum", "claims_passed", "failed_index",
                               "matched_offsets", "shadow_offsets", "prob_bits (float32 bit pattern)",
                               "best_pattern_index", "digest", "seal", "ambiguous"],
                "audit_arena_rtl": ["outcome", "result (the whole service result object)"],
                "rejections": "all runtimes must refuse; the native status code is reported per case, Python and JS raise",
            },
            "divergences": len(divergent),
            "divergent_case_ids": divergent,
        },
        "per_category": per_cat,
        "summary": summary,
        "blind_spot_misses": [miss(r) for r in rows if r["category"] == BLIND and not r["correct"]],
        "non_blind_spot_misses": [miss(r) for r in rows if r["category"] != BLIND and not r["correct"]],
        "scope_notes": [
            "Labels come from construction and were committed before this evaluator ran; see dataset.label_policy.",
            "Adjudication cases use the released router model and an empty pattern catalog.",
            "The native ABI has no feature extractor: as in tools/make_dossiers.py the VCSF-36 vector passed to the "
            "native adjudicator comes from vericull.core.extract_features_36 (zero vector when the extractor refuses the record).",
            "The native sweep returns offsets; per-claim satisfaction is derived by the header rule and checked "
            "against the native passed count.",
            "The 256 cases are hand-built templates, not a random sample of real code. The intervals describe "
            "this fixed set only.",
        ],
        "cases": rows,
    }

    # Negative control 1: tamper one native result; the parity check must report a divergence.
    victim = next(c["id"] for c in cases if c["kind"] == "sweep")
    nat_key = "native" if "native" in all_results[victim] else "native_fresh_build"
    tampered = copy.deepcopy(all_results[victim])
    tampered[nat_key]["matched_offsets"][0] += 1
    nc1 = bool(parity_divergences(tampered)) and not parity_divergences(all_results[victim])
    # Negative control 2: tamper one summary count; the self-verifier must reject the report.
    report["negative_controls"] = []
    clean_errs = verify_report(report | {"negative_controls": []}, dataset, dataset_sha)
    forged = copy.deepcopy(report)
    forged["summary"]["full_256"]["tp"] += 1
    nc2 = bool(verify_report(forged, dataset, dataset_sha)) and not clean_errs
    report["negative_controls"] = [
        {"id": "NC-1-native-result-tamper", "what": f"matched offset of the native result of {victim} shifted by one",
         "expected": "parity check reports a divergence", "caught": nc1},
        {"id": "NC-2-summary-count-tamper", "what": "summary.full_256.tp increased by one",
         "expected": "self-verifier rejects the report", "caught": nc2},
    ]
    errs = verify_report(report, dataset, dataset_sha)
    if errs:
        raise BenchmarkError("report failed self-verification: " + "; ".join(errs[:5]))
    if not (nc1 and nc2):
        raise BenchmarkError("a negative control was not caught")
    return report


def render(report: dict[str, Any]) -> bytes:
    return (json.dumps(report, indent=1, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def main(argv: list[str]) -> int:
    report = evaluate()
    data = render(report)
    out = ROOT / REPORT_REL
    s = report["summary"]

    def brief(t: dict[str, Any]) -> dict[str, Any]:
        return {k: t[k] for k in ("cases", "tp", "fp", "tn", "fn")} | {
            "accuracy": [t["accuracy"]["value"], t["accuracy"]["wilson95"]]}

    line = {"precommit_git_sha": report["precommit_git_sha"], "divergences": report["parity"]["divergences"],
            "runtimes_executed": report["runtimes_executed"], "non_blind_spot": brief(s["non_blind_spot"]),
            "blind_spots": brief(s["documented_blind_spots_only"]), "full_256": brief(s["full_256"]),
            "non_blind_spot_misses": [m["id"] for m in report["non_blind_spot_misses"]],
            "negative_controls_caught": sum(1 for n in report["negative_controls"] if n["caught"]),
            "report_sha256": hashlib.sha256(data).hexdigest()}
    if "--verify" in argv:
        ok = out.exists() and out.read_bytes() == data
        print(json.dumps({"verify": "ok" if ok else "MISMATCH", **line}))
        return 0 if ok and report["parity"]["divergences"] == 0 else 1
    out.write_bytes(data)
    print(json.dumps({"written": REPORT_REL, **line}))
    return 0 if report["parity"]["divergences"] == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except BenchmarkError as exc:
        print(json.dumps({"error": str(exc)}))
        sys.exit(2)
