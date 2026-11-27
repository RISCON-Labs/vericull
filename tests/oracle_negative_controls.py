#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Negative controls for the external security reference oracles (Phase 4, NC-OR-01..NC-OR-09).

Each control copies the engine sources into a temporary directory, plants one defect there,
rebuilds what has to be rebuilt, and runs the real tools/run_external_oracles.py of that copy.
The repository itself is never edited.

  full_reseal              the same defect is planted in every runtime that implements the rule
                           (C++17, Python, JavaScript), so the runtimes still agree with each other
                           (0 divergences). Only the external reference value can catch it.
  single_runtime_cpp_only  the defect is planted in the C++17 source alone, so the oracle must
                           fail AND report cross-runtime divergences.

NC-OR-01..06 plant one defect per oracle O1..O6. The expected result is a strictly diagonal 6x6
matrix: the targeted oracle FAILs and the other five PASS. An unmodified copy is run first and
must pass all six oracles, so a failure is never an artifact of the copy itself.

Nothing is mocked or hardcoded. Standard library only; run with python3 -I.

Usage:
    python3 -I tests/oracle_negative_controls.py             # run and write the record
    python3 -I tests/oracle_negative_controls.py --verify    # run again and compare with the record on disk
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

OUT_REL = "public/audit/oracle-neg-controls.json"
DATASET_REL = "data/standards/external-security-oracles.v1.json"
RUNNER_REL = "tools/run_external_oracles.py"
SCHEMA = "vericull.oracle-neg-controls.v1"
GENERATED_ON = "2026-11-23"
PRECOMMIT_GIT_SHA = "accf01c85cd344bad3cced665f700e45ca66b5af"
CPP, PY, JS = "native/vericull_core.cpp", "vericull/core.py", "public/scripts/verifier-core.js"
CLI, SUITE, SARIF = "vericull/cli.py", "vericull/suite.py", "src/sarif.js"
CLONE_DIRS = ["include", "vericull", "public/scripts", "src", "data/standards"]
CLONE_FILES = [CPP, RUNNER_REL, "tools/eval_external_oracles_js.mjs", "package.json"]
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
FORBIDDEN_DASHES = ("\u2013", "\u2014")
O1, O2, O3, O4, O5, O6 = (
    "O1_RFC8032_ED25519_AND_FIPS180_4", "O2_WILSON_95_BOUNDARY_TABLE", "O3_FNV1A64_AND_SPLITMIX64_SEAL",
    "O4_GBDT_ACTION_THRESHOLDS", "O5_SARIF210_AND_LANG_LEXER_SPEC", "O6_EXACT_MICRODOLLAR_ACCOUNTING")
ORACLE_IDS = [O1, O2, O3, O4, O5, O6]
FULL, SINGLE = "full_reseal", "single_runtime_cpp_only"
QUORUM_LINES = {CPP: [1154, 1288], PY: [1406, 1794, 1799, 1804], JS: [1507, 1899, 1904, 1908]}


def rep(path: str, old: str, new: str, count: int) -> dict[str, Any]:
    """Replace every occurrence of `old`; the file must hold exactly `count` of them."""
    return {"file": path, "old": old, "new": new, "count": count, "lines": None}


def on_lines(path: str, old: str, new: str) -> dict[str, Any]:
    """Replace `old` once on each quorum line of the file; every line must hold it."""
    return {"file": path, "old": old, "new": new, "count": len(QUORUM_LINES[path]), "lines": QUORUM_LINES[path]}


CONTROLS: list[dict[str, Any]] = [
    {"id": "NC-OR-01", "target": O1, "mode": FULL,
     "defect": "Ed25519 verification accepts a small-order (identity) public key",
     "edits": [
         rep(PY, "if _ed_eq(_ed_mul(a_pt, 8), _NEUTRAL) or _ed_eq(_ed_mul(r_pt, 8), _NEUTRAL):\n        return False", "pass", 1),
         rep(JS, "const pubBytes = hexToBytes(publicKeyHex);",
             'if (publicKeyHex.startsWith("0100000000000000")) return true; const pubBytes = hexToBytes(publicKeyHex);', 1)]},
    {"id": "NC-OR-02", "target": O2, "mode": FULL,
     "defect": "Wilson z is the 90% value 1.644854 instead of the 95% value 1.959964",
     "edits": [
         rep(CPP, "const float z  = 1.959964f;", "const float z  = 1.644854f;", 1),
         rep(PY, "z = f32(1.959964)", "z = f32(1.644854)", 1),
         rep(JS, "const z = f32(1.959964);", "const z = f32(1.644854);", 1)]},
    {"id": "NC-OR-03", "target": O3, "mode": FULL,
     "defect": "FNV-1a 64 prime and SplitMix64 gamma are each off by 2",
     "edits": [
         rep(CPP, "0x100000001b3ULL", "0x100000001b5ULL", 2),
         rep(CPP, "0x9e3779b97f4a7c15ULL", "0x9e3779b97f4a7c17ULL", 1),
         rep(PY, "FNV_PRIME_64 = 0x100000001B3", "FNV_PRIME_64 = 0x100000001B5", 1),
         rep(PY, "0x9E3779B97F4A7C15", "0x9E3779B97F4A7C17", 1),
         rep(JS, "const FNV_PRIME_64 = 0x100000001b3n;", "const FNV_PRIME_64 = 0x100000001b5n;", 1),
         rep(JS, "0x9e3779b97f4a7c15n", "0x9e3779b97f4a7c17n", 1)]},
    {"id": "NC-OR-04", "target": O4, "mode": FULL,
     "defect": "router escalation threshold is 0.65 instead of 0.70",
     "edits": [
         rep(CPP, "if (prob >= 0.70f)", "if (prob >= 0.65f)", 1),
         rep(PY, "if prob >= f32(0.70):", "if prob >= f32(0.65):", 1),
         rep(JS, "prob >= Math.fround(0.7)", "prob >= Math.fround(0.65)", 1)]},
    {"id": "NC-OR-05", "target": O5, "mode": FULL,
     "defect": "a SARIF run with executionSuccessful=false is no longer refused",
     "edits": [
         rep(CLI, 'if inv["executionSuccessful"] is False and incomplete_run < 0:', "if False and incomplete_run < 0:", 1),
         rep(SARIF, "if (inv.executionSuccessful === false && incomplete < 0) incomplete = r;",
             "if (false && incomplete < 0) incomplete = r;", 1)]},
    {"id": "NC-OR-06", "target": O6, "mode": FULL,
     "defect": "micro-dollar scale is 10^5 instead of 10^6",
     "edits": [
         rep(SUITE, 'return int(int_digits) * 1_000_000 + int(((frac_digits or "") + "000000")[:6])',
             'return int(int_digits) * 100_000 + int(((frac_digits or "") + "000000")[:6])', 1),
         rep(JS, 'BigInt(intDigits) * 1000000n + BigInt(((fracDigits || "") + "000000").slice(0, 6));',
             'BigInt(intDigits) * 100000n + BigInt(((fracDigits || "") + "000000").slice(0, 6));', 1)]},
    {"id": "NC-OR-07", "target": O2, "mode": FULL,
     "defect": "Wilson quorum floor is 0.45 instead of 0.50",
     "edits": [on_lines(CPP, "0.50f", "0.45f"), on_lines(PY, "f32(0.50)", "f32(0.45)"), on_lines(JS, "f32(0.5)", "f32(0.45)")]},
    {"id": "NC-OR-08", "target": O2, "mode": FULL,
     "defect": "quorum needs 5 attempts instead of 4, so 4 of 4 no longer meets it",
     "edits": [on_lines(CPP, ">= 4u", ">= 5u"), on_lines(PY, ">= 4", ">= 5"), on_lines(JS, ">= 4", ">= 5")]},
    {"id": "NC-OR-09", "target": O2, "mode": SINGLE,
     "defect": "Wilson z is 1.644854 in the C++17 source only",
     "edits": [rep(CPP, "const float z  = 1.959964f;", "const float z  = 1.644854f;", 1)]},
]
DIAGONAL_IDS = [f"NC-OR-0{i}" for i in range(1, 7)]
# Full-reseal controls whose defect lives in all three runtimes: the runtimes must still agree.
SELF_CONSISTENT_IDS = {"NC-OR-02", "NC-OR-03", "NC-OR-04", "NC-OR-07", "NC-OR-08"}


class ControlError(RuntimeError):
    pass


def clone_tree(repo_root: Path, dst: Path) -> None:
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.dylib", "*.so", "*.o")
    for d in CLONE_DIRS:
        shutil.copytree(repo_root / d, dst / d, ignore=ignore)
    for f in CLONE_FILES:
        (dst / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo_root / f, dst / f)


def apply_edit(root: Path, e: dict[str, Any]) -> int:
    path = root / e["file"]
    text = path.read_text(encoding="utf-8")
    if e["lines"] is None:
        n = text.count(e["old"])
        if n == 0 or n != e["count"]:
            raise ControlError(f"{e['file']}: expected {e['count']} occurrence(s) of the mutation target, found {n}")
        new_text = text.replace(e["old"], e["new"])
    else:
        lines = text.split("\n")
        n = 0
        for ln in e["lines"]:
            if lines[ln - 1].count(e["old"]) != 1:
                raise ControlError(f"{e['file']}:{ln}: the mutation target is not on this line exactly once")
            lines[ln - 1] = lines[ln - 1].replace(e["old"], e["new"])
            n += 1
        new_text = "\n".join(lines)
    if new_text == text or n <= 0:
        raise ControlError(f"{e['file']}: the mutation changed nothing")
    path.write_text(new_text, encoding="utf-8")
    return n


def compile_lib(root: Path) -> Path:
    """Portable build (macOS dylib, Linux so). -ffp-contract=off as in native/Makefile, so that
    binary32 results stay comparable bit for bit with the Python and JavaScript runtimes."""
    out = root / ("libvericull_core.dylib" if platform.system() == "Darwin" else "libvericull_core.so")
    cmd = ["c++", "-std=c++17", "-O2", "-ffp-contract=off", "-shared", "-fPIC", f"-I{root / 'include'}",
           str(root / CPP), "-o", str(out)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise ControlError("native build failed: " + proc.stderr[-600:])
    return out


def run_oracles(root: Path, lib: Path, skip_js: bool) -> dict[str, Any]:
    report = root / "report.json"
    cmd = [sys.executable, "-I", str(root / RUNNER_REL), "--repo-root", str(root), "--native-lib", str(lib),
           "--out", str(report), "--quiet"] + (["--skip-js"] if skip_js else [])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode not in (0, 1) or not report.is_file():
        raise ControlError(f"oracle runner did not produce a report (exit {proc.returncode}): " + proc.stderr[-600:])
    doc = json.loads(report.read_text(encoding="utf-8"))
    if (proc.returncode == 0) != (doc["oracles_passed"] == doc["oracles_total"] and doc["total_divergences"] == 0):
        raise ControlError("oracle runner exit status disagrees with its report")
    return doc


def failed_checks(oracle: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for ch in oracle["checks"]:
        bad = sorted(rt for rt, r in ch["runtimes"].items() if not r["pass"])
        if bad or not ch["parity_ok"]:
            out.append({"id": ch["id"], "value_gate_failed_in": bad, "parity_ok": ch["parity_ok"]})
    return out


def run_control(repo_root: Path, ctl: dict[str, Any], clean_lib: Path, skip_js: bool) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="vc-ncor-") as tmp:
        root = Path(tmp)
        clone_tree(repo_root, root)
        edits = []
        for e in ctl["edits"]:
            n = apply_edit(root, e)
            edits.append({"file": e["file"], "replacements": n, "from": e["old"], "to": e["new"],
                          "at_lines": e["lines"]})
        touches_cpp = any(e["file"] == CPP for e in ctl["edits"])
        # Controls that leave the C++17 source alone reuse the library built from the unmodified source.
        lib = compile_lib(root) if touches_cpp else clean_lib
        doc = run_oracles(root, lib, skip_js)
    status = dict(doc["oracle_status"])
    target = next(o for o in doc["oracles"] if o["id"] == ctl["target"])
    others_pass = all(status[o] == "PASS" for o in ORACLE_IDS if o != ctl["target"])
    value_gate_hit = any(fc["value_gate_failed_in"] for fc in failed_checks(target))
    eval_rts = list(target.get("evaluated_runtimes") or [])
    parity_measured = len(eval_rts) >= 2
    parity_scope = (
        f"{len(eval_rts)}_runtime_" + "_".join(eval_rts)
        if parity_measured
        else "single_runtime_parity_not_measured"
    )
    caught = status[ctl["target"]] == "FAIL" and value_gate_hit
    if ctl["mode"] == SINGLE:
        caught = caught and parity_measured and target["divergences"] > 0
    elif ctl["mode"] == FULL:
        # M-03: Enforce 0 target divergences across ALL 8 full-reseal controls whenever >=2 runtimes execute.
        if parity_measured:
            caught = caught and target["divergences"] == 0
    if ctl["id"] in DIAGONAL_IDS:
        caught = caught and others_pass
    return {
        "id": ctl["id"], "target_oracle": ctl["target"], "mode": ctl["mode"], "defect": ctl["defect"],
        "runtimes_mutated": sorted({{CPP: "native", PY: "python", CLI: "python", SUITE: "python", JS: "js", SARIF: "js"}[e["file"]]
                                    for e in ctl["edits"]}),
        "evaluated_runtimes_for_target": eval_rts,
        "parity_measured": parity_measured,
        "parity_comparison_scope": parity_scope,
        "native_library": "rebuilt_from_mutated_source" if touches_cpp else "built_from_unmodified_source",
        "edits": edits,
        "oracle_status": {o: status[o] for o in ORACLE_IDS},
        "only_target_failed": status[ctl["target"]] == "FAIL" and others_pass,
        "target_divergences": target["divergences"],
        "target_checks_failed": len(target["failed_check_ids"]),
        "target_checks_total": target["checks_total"],
        "target_failed_checks": failed_checks(target),
        "caught_by": (
            "external_value_gate_and_cross_runtime_parity"
            if (parity_measured and target["divergences"] > 0)
            else ("external_value_gate_only" if parity_measured else "external_value_gate_single_runtime_skip_js")
        ),
        "caught": caught,
    }


def build_record(repo_root: Path, skip_js: bool) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="vc-ncor-clean-") as tmp:
        clean = Path(tmp)
        clone_tree(repo_root, clean)
        clean_lib = compile_lib(clean)
        base = run_oracles(clean, clean_lib, skip_js)
        workers = max(1, min(4, os.cpu_count() or 1))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            rows = list(pool.map(lambda c: run_control(repo_root, c, clean_lib, skip_js), CONTROLS))
    matrix = {r["id"]: r["oracle_status"] for r in rows if r["id"] in DIAGONAL_IDS}
    diagonal = (len(matrix) == 6 and all(
        matrix[cid][oid] == ("FAIL" if i == j else "PASS")
        for i, cid in enumerate(DIAGONAL_IDS) for j, oid in enumerate(ORACLE_IDS)))
    full = [r for r in rows if r["mode"] == FULL]
    single = [r for r in rows if r["mode"] == SINGLE]
    three_rt_full = [r for r in full if len(r["runtimes_mutated"]) == 3]
    two_rt_full = [r for r in full if len(r["runtimes_mutated"]) == 2]
    ds = json.loads((repo_root / DATASET_REL).read_text(encoding="utf-8"))
    return {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "what_this_is": ("Nine defects planted in temporary copies of the engine sources and run through the real "
                         "oracle evaluator: 5 three-runtime (C++17+Python+JS) full-reseal controls, 3 two-runtime "
                         "(Python+JS) full-reseal controls, and 1 C++17-only single-runtime divergence control."),
        "precommit_git_sha": PRECOMMIT_GIT_SHA,
        "dataset_sha256": base["dataset_sha256"],
        "evaluator": RUNNER_REL,
        "js_runtime_included": not skip_js,
        "clean_copy_baseline": {"oracle_status": base["oracle_status"], "oracles_passed": base["oracles_passed"],
                                "oracles_total": base["oracles_total"], "total_divergences": base["total_divergences"],
                                "all_pass": base["oracles_passed"] == 6 and base["total_divergences"] == 0},
        "controls_caught": sum(1 for r in rows if r["caught"]),
        "controls_total": len(rows),
        "full_reseal_controls_caught": sum(1 for r in full if r["caught"]),
        "full_reseal_controls_total": len(full),
        "runtime_mutation_breakdown": {
            "three_runtime_cpp_py_js_full_reseal": len(three_rt_full),
            "two_runtime_py_js_full_reseal": len(two_rt_full),
            "single_runtime_cpp_only": len(single),
        },
        "single_runtime_controls_caught": sum(1 for r in single if r["caught"]),
        "single_runtime_controls_total": len(single),
        "diagonal_6x6_exact": diagonal,
        "diagonal_matrix": {"rows": DIAGONAL_IDS, "columns": ORACLE_IDS, "cells": matrix},
        "controls": rows,
        "provenance": {"data_class": "S-PUB", "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
                       "field_exploit_execution": 0, "composite_score": "none", "human_auditor_decision": None,
                       "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT"},
        "manifesto_anchor": ds["manifesto_anchor"],
        "limits": [
            "Nine planted defects show that these nine are caught; they do not bound what other defects would pass.",
            "Full-reseal means the defect was planted consistently in the engine sources of a temporary copy; no published artifact was re-signed.",
            "A caught control is a record of this run. The decision belongs to the human auditor.",
        ],
    }


def hygiene_errors(text: str) -> list[str]:
    decoded = json.dumps(json.loads(text), ensure_ascii=False)
    errs = [f"forbidden path mark {m}" for m in FORBIDDEN_PATH_MARKS if m in decoded]
    errs += [f"forbidden dash U+{ord(d):04X}" for d in FORBIDDEN_DASHES if d in decoded or d in text]
    return errs


def record_errors(rec: dict[str, Any]) -> list[str]:
    errs = []
    if not rec["clean_copy_baseline"]["all_pass"]:
        errs.append("the unmodified copy did not pass all six oracles")
    if rec["controls_caught"] != 9 or rec["controls_total"] != 9:
        errs.append(f"controls caught {rec['controls_caught']}/{rec['controls_total']}, expected 9/9")
    if rec["full_reseal_controls_caught"] != 8 or rec["full_reseal_controls_total"] != 8:
        errs.append("full-reseal controls caught is not 8/8")
    if rec["single_runtime_controls_caught"] != 1:
        errs.append("the single-runtime control was not caught with divergences")
    if rec["diagonal_6x6_exact"] is not True:
        errs.append("the 6x6 matrix is not strictly diagonal")
    return errs


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Run the nine negative controls of the external oracles.")
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--skip-js", action="store_true")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    repo_root = args.repo_root.resolve()
    out = args.out if args.out is not None else repo_root / OUT_REL
    say = (lambda *_a: None) if args.quiet else (lambda *a: print(*a))
    try:
        rec = build_record(repo_root, args.skip_js)
    except ControlError as exc:
        print(f"oracle negative controls: ERROR: {exc}", file=sys.stderr)
        return 2
    for r in rec["controls"]:
        cells = " ".join(("F" if r["oracle_status"][o] == "FAIL" else ".") for o in ORACLE_IDS)
        say(f"{'CAUGHT' if r['caught'] else 'MISSED'}  {r['id']}  {r['mode']:<24} target {r['target_oracle'][:2]}  "
            f"O1..O6 [{cells}]  divergences {r['target_divergences']}")
    text = json.dumps(rec, indent=2, ensure_ascii=False) + "\n"
    errs = record_errors(rec) + hygiene_errors(text)
    if args.verify:
        if not out.is_file():
            errs.append("record file is missing")
        else:
            disk_text = out.read_text(encoding="utf-8")
            errs += hygiene_errors(disk_text)
            if json.loads(disk_text) != json.loads(text):
                errs.append("record on disk differs from this run (run with the same --skip-js setting)")
        if errs:
            print("oracle negative controls: VERIFY FAILED: " + "; ".join(errs), file=sys.stderr)
            return 1
        say("oracle negative controls: verified, 9/9 caught, 6x6 diagonal exact, record matches")
        return 0
    if errs:
        # A record that misses a control is never published.
        print("oracle negative controls: FAILED: " + "; ".join(errs), file=sys.stderr)
        if args.out is not None:
            out.write_text(text, encoding="utf-8")
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    say(f"oracle negative controls: {rec['controls_caught']}/{rec['controls_total']} caught, "
        f"6x6 diagonal exact: {rec['diagonal_6x6_exact']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
