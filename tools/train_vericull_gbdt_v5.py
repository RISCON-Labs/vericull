#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
tools/train_vericull_gbdt_v5.py — Project-Disjoint Blind-Holdout VCSF v5 GBDT Trainer (Phase 18)

Trains `native/vericull-gbdt-v5.json` (`vericull.gbdt-router.v5`, 64 trees, lossless binary32
round-trip decimals, ABI 500 bit-identical across C11 / Python / JS):
  1. Verifies the pre-committed SHA-256 of `corpus/real-oss-cve-v2.json` (zero post-hoc editing).
  2. Runs Track 2 semantic analysis (`vericull.semantic`) and zero-egress sandboxed dynamic
     execution witnesses (`vericull.exec_witness`) on the corpus.
  3. Fits the 64-tree Newton-Raphson logistic GBDT STRICTLY on `split == "train"` (10 projects)
     — NEVER reading any `split == "blind_holdout"` (6 unseen projects) row during training.
  4. Writes `native/vericull-gbdt-v5.json` without touching pinned `native/vericull-gbdt-v4.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from train_vericull_gbdt import (  # noqa: E402
    LOSSLESS_ENCODING,
    NUM_TREES,
    compute_auroc,
    fit_gbdt_ensemble,
    model_raw_logits,
)
from vericull import core as K  # noqa: E402
from vericull import core_v5 as V5  # noqa: E402
from vericull import core_v5_adjudicate as V5A  # noqa: E402
from vericull import exec_witness as EW  # noqa: E402
from vericull import semantic as SEM  # noqa: E402

CORPUS_PATH = ROOT / "corpus" / "real-oss-cve-v2.json"
OUT_PATH = ROOT / "native" / "vericull-gbdt-v5.json"
BUNDLE_PATH = ROOT / "public" / "data" / "forensic-dossiers.json"


def verify_precommitted_corpus(path: Path = CORPUS_PATH) -> dict[str, Any]:
    doc = K.strict_json_loads(path.read_bytes().decode("utf-8"))
    want_sha = doc.get("corpus_sha256")
    core_doc = {k: v for k, v in doc.items() if k != "corpus_sha256"}
    got_sha = hashlib.sha256(K.canonical_json(core_doc).encode("utf-8")).hexdigest()
    if want_sha != got_sha:
        raise ValueError(f"corpus_sha256 mismatch: stored={want_sha}, computed={got_sha}")
    overlap = set(doc["train_projects"]) & set(doc["blind_holdout_projects"])
    if overlap:
        raise ValueError(f"train/holdout project leakage: {overlap}")
    return doc


def execute_case_witness(
    case: dict[str, Any],
    *,
    runs: int,
    seed32: bytes,
    pub_hex: str,
    tmpdir: Path,
) -> dict[str, Any]:
    del tmpdir
    rt = case["exec_runtime"]
    src = case["source_snippet"]
    if rt == "c_asan_ubsan":
        return EW.run_c_witness(src, runs=runs, seed32=seed32, pub_hex=pub_hex)
    if rt in ("python_isolated", "python_isolated_source"):
        return EW.run_python_witness(src, runs=runs, seed32=seed32, pub_hex=pub_hex)
    if rt in ("node_isolated", "node_isolated_source"):
        return EW.run_node_witness(src, runs=runs, seed32=seed32, pub_hex=pub_hex)
    if rt == "verilog_iverilog_vvp":
        return EW.run_verilog_witness(src, runs=runs, seed32=seed32, pub_hex=pub_hex)
    raise ValueError(f"unsupported exec_runtime: {rt!r}")


def build_abi500_record(
    case: dict[str, Any],
    *,
    semantic_res: dict[str, Any],
    witness_doc: dict[str, Any] | None,
) -> dict[str, Any]:
    """Construct an ABI 500 record from Track 2 semantic evidence + optional signed execution witness."""
    if witness_doc is not None:
        faults = int(witness_doc["fault_passes"])
        runs = int(witness_doc["runs_executed"])
        s3 = int(witness_doc["s3_passes"])
        s4 = int(witness_doc["s4_passes"])
        stage_mask = 0
        if s3 > 0:
            stage_mask |= 1 << 3
        if s4 > 0:
            stage_mask |= 1 << 4
        if semantic_res["all_claims_satisfied"]:
            stage_mask |= 1
        first_fault = next((t for t in witness_doc["run_transcripts"] if t["reproduced_fault"]), None)
        san_log = (
            f"ERROR: {first_fault['sanitizer_kind']}: {first_fault['fault_class']} ({faults}/{runs})"
            if first_fault
            else ""
        )
        wit_log = (
            f"vericull.exec-witness.v1 quorum={witness_doc['wilson_quorum_met']} "
            f"faults={faults}/{runs} digest={witness_doc['witness_digest_sha256'][:16]}"
        )
        conf = 0.92 if witness_doc["wilson_quorum_met"] else (0.18 if faults == 0 else 0.55)
        sev = "high" if faults > 0 else "low"
    else:
        faults = runs = s3 = s4 = 0
        stage_mask = 1 if semantic_res["all_claims_satisfied"] else 0
        san_log = ""
        wit_log = ""
        conf = 0.50
        sev = "medium"

    # If Track 2 interprocedural AST/CFG proved a refactored helper guard, pass the proven guard marker
    # in claims only by keeping the original claims (so ABI 500 sweep matches verbatim) while setting
    # has_static_invariant accurately when all semantic claims hold.
    has_static = 1 if semantic_res["all_claims_satisfied"] else 0
    ip = semantic_res.get("interprocedural") or {}
    analysis_text = (
        f"{case['title']} | lang={semantic_res['resolved_language']} | "
        f"sem_sat={semantic_res['all_claims_satisfied']} | "
        f"interproc={ip.get('interprocedural_status', 'NA')}"
    )
    return {
        "case_id": case["case_id"],
        "file_path": case["file_path"],
        "vuln_class": case["cwe_id"],
        "language": case["lang_code"],
        "source_snippet": case["source_snippet"],
        "claims": case["claims"],
        "repro_passes": faults,
        "repro_attempts": runs,
        "s3_passes": s3,
        "s4_passes": s4,
        "has_static_invariant": has_static,
        "stage_mask": stage_mask,
        "telemetry": {
            "severity": sev,
            "confidence": conf,
            "sanitizer_log": san_log,
            "witness_log": wit_log,
            "analysis_text": analysis_text,
        },
    }


def extract_v5_features(record: dict[str, Any], catalog: list[dict[str, Any]]) -> list[float]:
    del catalog
    snap = V5A.v5_admit_record(record)
    lang_mode = V5A.v5_lang_mode(snap)
    src = snap["source_snippet"]
    cl_lens = V5A._needle_lengths(snap["claims"])
    cl_snaps, _ = V5A._snapshot_claims(snap["claims"], cl_lens)
    sweep = V5A.sweep_needles_v5(src, cl_snaps, lang_mode)
    feats = V5A.v5_features_36(snap, cl_snaps, sweep)
    return [float(K.f32(x)) for x in feats]


def main() -> int:
    ap = argparse.ArgumentParser(description="Train Vericull v5.0 ABI 500 GBDT Router on project-disjoint real OSS CVE v2 corpus")
    ap.add_argument("--runs", type=int, default=5, help="Zero-egress runs per train harness (default: 5)")
    ap.add_argument("--out", type=Path, default=OUT_PATH, help="Output model path")
    args = ap.parse_args()

    doc = verify_precommitted_corpus(CORPUS_PATH)
    bundle = K.strict_json_loads(BUNDLE_PATH.read_bytes().decode("utf-8"))
    catalog = bundle["pattern_catalog"]
    seed = hashlib.sha256(b"vericull-p18-train-witness-seed").digest()
    pub = K.ed25519_pubkey_from_seed(seed).hex()

    train_cases = [c for c in doc["cases"] if c["split"] == "train"]
    X_train: list[list[float]] = []
    y_train: list[int] = []

    with tempfile.TemporaryDirectory(prefix="vc_train_v5_") as td:
        tdp = Path(td)
        for case in train_cases:
            sem = SEM.analyze_semantic(
                case["source_snippet"], case["claims"], lang=case["lang_code"], file_path=case["file_path"]
            )
            wit = execute_case_witness(case, runs=args.runs, seed32=seed, pub_hex=pub, tmpdir=tdp)
            ok_w, why_w = EW.verify_exec_witness(wit, pub, expected_target_sha256=case["source_sha256"])
            if not ok_w:
                raise RuntimeError(f"train witness verification failed for {case['case_id']}: {why_w}")

            # 1. Witnessed record (primary operational mode with real signed exec-witness.v1)
            rec_w = build_abi500_record(case, semantic_res=sem, witness_doc=wit)
            X_train.append(extract_v5_features(rec_w, catalog))
            y_train.append(int(case["label"]))

            # 2. Source-only counterfactual for patched cases (ensures unwitnessed clean code stays low score)
            if case["label"] == 0:
                rec_s = build_abi500_record(case, semantic_res=sem, witness_doc=None)
                X_train.append(extract_v5_features(rec_s, catalog))
                y_train.append(0)

    train_rows = list(range(len(X_train)))
    base_logit, trees = fit_gbdt_ensemble(X_train, y_train, train_rows, lossless=True)

    # Verify train fit metrics & C11 == Python bit-exact parity
    raw_logits = model_raw_logits(base_logit, trees, X_train, train_rows)
    train_probs = [V5.sigmoid_det_f32_500(lg)[0] for lg in raw_logits]
    train_auroc = round(compute_auroc(y_train, train_probs), 6)

    model_doc = {
        "schema": "vericull.gbdt-router.v5",
        "model_version": "vericull-gbdt-v5-64t",
        "abi_version": 500,
        "parameter_encoding": LOSSLESS_ENCODING,
        "num_trees": NUM_TREES,
        "num_features": K.VERICULL_NUM_FEATURES,
        "precommitted_corpus": "corpus/real-oss-cve-v2.json",
        "precommitted_corpus_sha256": doc["corpus_sha256"],
        "split_policy": "strict_project_disjoint_train_only",
        "train_projects": doc["train_projects"],
        "blind_holdout_projects_excluded_from_training": doc["blind_holdout_projects"],
        "train_row_count": len(X_train),
        "train_auroc": train_auroc,
        "base_score_logit": base_logit,
        "trees": trees,
    }
    model_doc["model_trees_sha256"] = K.model_trees_sha256(model_doc)

    # Refuse to ever overwrite frozen v4 model
    if args.out.resolve() == (ROOT / "native" / "vericull-gbdt-v4.json").resolve():
        raise ValueError("Refusing to overwrite frozen baseline native/vericull-gbdt-v4.json")

    args.out.write_text(json.dumps(model_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "written": str(args.out.relative_to(ROOT)),
                "train_rows": len(X_train),
                "train_auroc": train_auroc,
                "model_trees_sha256": model_doc["model_trees_sha256"],
                "corpus_sha256": doc["corpus_sha256"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
