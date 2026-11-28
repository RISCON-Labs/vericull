#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
tools/run_phase18_semantic_witness.py — Phase 18 End-to-End Verification & Audit Report Generator

Runs all 7 Phase 18 checks and writes/verifies `public/audit/phase18-semantic-cve-report.json`:
  1. LIM-02: Track 2 semantic resolution of all 32 `documented_blind_spots` (`AE-8-01..32`)
  2. LIM-09: IEEE-1364 Verilog precedence hazard AST + `iverilog/vvp` dynamic proof on `RT-12-64`
  3. LIM-10: Interprocedural helper guards (8/8 missing-body SPUB-D fail-closed + 10/10 complete-body
     helper patches proven by AST + 7/7 tautology/no-op/discarded-predicate/polarity controls refused)
  4. LIM-01 (v2 project-disjoint holdout + explicit M12 template-overlap disclosure): 48 unseen cases
  5. LIM-01 / M12 (template-disjoint hand-written blind holdout): 24 structurally unique cases with
     0/24 normalized template overlap against train, 3-runtime C11 == Python == JS 0-ULP parity
  6. NC-30W..NC-38W: Confined sandbox loopback+canary live probe + witness/bridge/H2/H3/H4/M5 controls
  7. Production CLI E2E: `doctor`, `scan` (+ M7 incomplete check), `witness`, `verify-v5`, `cve-pack`
     (+ M8/M10/M11 trust-anchor & semantic target-binding controls)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_template_disjoint_holdout import normalize_template_fingerprint  # noqa: E402
from train_vericull_gbdt_v5 import (  # noqa: E402
    build_abi500_record,
    execute_case_witness,
    verify_precommitted_corpus,
)
from vericull import core as K  # noqa: E402
from vericull import core_v5 as V5  # noqa: E402
from vericull import core_v5_adjudicate as V5A  # noqa: E402
from vericull import exec_witness as EW  # noqa: E402
from vericull import semantic as SEM  # noqa: E402

REPORT_PATH = ROOT / "public" / "audit" / "phase18-semantic-cve-report.json"
MODEL_V5_PATH = ROOT / "native" / "vericull-gbdt-v5.json"
BUNDLE_PATH = ROOT / "public" / "data" / "forensic-dossiers.json"
TD_CORPUS_PATH = ROOT / "corpus" / "real-oss-cve-v2-template-disjoint.json"


class Phase18Error(RuntimeError):
    pass


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise Phase18Error(msg)


def check_1_lim02() -> dict[str, Any]:
    doc = K.strict_json_loads((ROOT / "corpus" / "adversarial-evasion-256.v1.json").read_bytes().decode("utf-8"))
    cases = [c for c in doc["cases"] if c.get("category") == "documented_blind_spots"]
    _need(len(cases) == 32, f"expected 32 documented_blind_spots, got {len(cases)}")
    matched = 0
    by_lang: dict[str, int] = {}
    for c in cases:
        inp = c["input"]
        res = SEM.analyze_semantic(inp["source"], inp["claims"], lang=inp.get("lang"))
        lang = res["resolved_language"]
        by_lang[lang] = by_lang.get(lang, 0) + 1
        _need(
            res["all_claims_satisfied"] is bool(c["expected_detect"]),
            f"LIM-02 mismatch on {c['id']}: got {res['all_claims_satisfied']}, want {c['expected_detect']}",
        )
        matched += 1
    return {
        "corpus": "corpus/adversarial-evasion-256.v1.json",
        "category": "documented_blind_spots",
        "total_cases": len(cases),
        "resolved_matching_ground_truth": matched,
        "by_resolved_language": dict(sorted(by_lang.items())),
    }


def check_2_lim09() -> dict[str, Any]:
    doc = K.strict_json_loads((ROOT / "corpus" / "adversarial-redteam-512.v1.json").read_bytes().decode("utf-8"))
    rt64 = next(c for c in doc["cases"] if c["id"] == "RT-12-64")
    res = SEM.analyze_semantic(rt64["input"]["source"], rt64["input"]["claims"], lang=rt64["input"]["lang"])
    hazards = [d for d in res["diagnostics"] if d.get("code") == "VERILOG_PRECEDENCE_HAZARD"]
    _need(len(hazards) == 1, f"expected 1 VERILOG_PRECEDENCE_HAZARD on RT-12-64, got {hazards}")

    seed = hashlib.sha256(b"vericull-p18-lim09-seed").digest()
    pub = K.ed25519_pubkey_from_seed(seed).hex()
    corp = verify_precommitted_corpus()
    c61_v = next(c for c in corp["cases"] if c["case_id"] == "CVE2-61-VULN")
    c61_p = next(c for c in corp["cases"] if c["case_id"] == "CVE2-61-PATCH")
    wit = EW.run_verilog_witness(c61_v["source_snippet"], patch_verilog=c61_p["source_snippet"], runs=5, seed32=seed, pub_hex=pub)
    ok_w, _ = EW.verify_exec_witness(wit, pub)
    _need(ok_w and wit["fault_passes"] == 5 and wit["s3_passes"] == 5 and wit["s4_passes"] == 0 and wit["patch_verified"], "RT-12-64 iverilog dynamic proof failed")
    return {
        "fixture_id": "RT-12-64",
        "ast_precedence_hazard_detected": True,
        "operator_tight": hazards[0]["operator_tight"],
        "operator_loose": hazards[0]["operator_loose"],
        "iverilog_vuln_faults": f"{wit['fault_passes']}/{wit['runs_executed']}",
        "iverilog_stage_cap": "S3_HARNESS_ASSERT",
        "iverilog_patch_verified": wit["patch_verified"],
    }


def check_3_lim10() -> dict[str, Any]:
    spub = K.strict_json_loads((ROOT / "corpus" / "spub-cwe-owasp-juliet-cve.v1.json").read_bytes().decode("utf-8"))
    spub_d = [c for c in spub["cases"] if c["id"].startswith("SPUB-D-")]
    _need(len(spub_d) == 8, f"expected 8 SPUB-D cases, got {len(spub_d)}")
    unres = 0
    spub_d_statuses: dict[str, str] = {}
    for c in spub_d:
        rec = c["input"]["record"]
        r = SEM.analyze_semantic(rec["source_snippet"], rec["claims"], lang=rec.get("language"), file_path=rec.get("file_path"))
        ip = r["interprocedural"]
        _need(
            ip["interprocedural_status"] in ("UNRESOLVED_HELPER_GUARD", "NO_DOMINATING_HELPER") and not ip["guard_proven"],
            f"SPUB-D fail-closed failed on {c['id']}: {ip}",
        )
        spub_d_statuses[c["id"]] = ip["interprocedural_status"]
        unres += 1

    corp = verify_precommitted_corpus()
    ref_patches = [c for c in corp["cases"] if c["refactored_helper_patch"] and c["label"] == 0]
    _need(len(ref_patches) >= 8, f"expected >= 8 complete-body refactored helper patches, got {len(ref_patches)}")
    proven = 0
    for c in ref_patches:
        r = SEM.analyze_semantic(c["source_snippet"], c["claims"], lang="c", file_path=c["file_path"])
        ip = r["interprocedural"]
        _need(ip["guard_proven"] and not r["all_claims_satisfied"], f"refactored helper not proven for {c['case_id']}: {ip}")
        proven += 1

    cl = [{"needle": "b[d]=1;", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]
    neg_samples = {
        "const_return_1": "static int ok(int d){ return 1; }\nvoid f(int d){ int b[10]; if(ok(d)){ b[d]=1; } }",
        "empty_if_ret_1": "static int ok(int d){ if(d<0){} return 1; }\nvoid f(int d){ int b[10]; if(ok(d)){ b[d]=1; } }",
        "self_eq_tautology": "static int ok(int d){ return d == d; }\nvoid f(int d){ int b[10]; if(ok(d)){ b[d]=1; } }",
        "ternary_same_val": "static int ok(int d){ return d < 10 ? 1 : 1; }\nvoid f(int d){ int b[10]; if(ok(d)){ b[d]=1; } }",
        "non_dominating_if": "static int ok(int d){ return d >= 0 && d < 10; }\nvoid f(int d){ int b[10]; if(ok(d)){} b[d]=1; }",
        "discarded_pure_pred": "static int ok(int d){ return d >= 0 && d < 10; }\nvoid f(int d){ int b[10]; ok(d); b[d]=1; }",
        "inverted_polarity": "static int is_bad(int d){ return d < 0 || d >= 10; }\nvoid f(int d){ int b[10]; if(!is_bad(d)) return; b[d]=1; }",
    }
    neg_refused = 0
    for name, src in neg_samples.items():
        r = SEM.analyze_semantic(src, cl, lang="c")
        _need(not r["interprocedural"]["guard_proven"], f"adversarial stub {name} bypassed guard check!")
        neg_refused += 1

    return {
        "immutable_spub_d_missing_body_fail_closed": f"{unres}/{len(spub_d)}",
        "immutable_spub_d_statuses": spub_d_statuses,
        "complete_body_refactored_helpers_proven_ast": f"{proven}/{len(ref_patches)}",
        "adversarial_noop_tautology_polarity_controls_refused": f"{neg_refused}/{len(neg_samples)}",
    }


def _js_adjudicate_batch(records: list[dict[str, Any]], model: dict[str, Any], catalog: list[dict[str, Any]]) -> list[dict[str, Any]]:
    js_script = r"""
import fs from "node:fs";
import { adjudicateV5 } from "./public/scripts/verifier-core-v5.js";
const payload = JSON.parse(fs.readFileSync(0, "utf8"));
const out = payload.items.map((it) => adjudicateV5(it.record, payload.model, payload.catalog, it.opts));
process.stdout.write(JSON.stringify(out));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", js_script],
        input=json.dumps({"items": records, "model": model, "catalog": catalog}),
        text=True,
        capture_output=True,
        cwd=str(ROOT),
        timeout=30.0,
    )
    _need(proc.returncode == 0, f"JS ABI 500 batch failed: {proc.stderr[:400]}")
    return json.loads(proc.stdout)


def _metrics(preds: list[tuple[int, int]]) -> dict[str, Any]:
    tp = sum(1 for y, p in preds if y == 1 and p == 1)
    fn = sum(1 for y, p in preds if y == 1 and p == 0)
    fp = sum(1 for y, p in preds if y == 0 and p == 1)
    tn = sum(1 for y, p in preds if y == 0 and p == 0)
    tpr = tp / max(1, tp + fn)
    tnr = tn / max(1, tn + fp)
    prec = tp / max(1, tp + fp)
    bal_acc = 0.5 * (tpr + tnr)
    correct = tp + tn
    total = len(preds)
    wilson_lo, wilson_hi = K.compute_wilson_ci95_raw(correct, total)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": round(prec, 6),
        "recall": round(tpr, 6),
        "balanced_accuracy": round(bal_acc, 6),
        "accuracy_wilson95_lower": round(float(wilson_lo), 6),
        "accuracy_wilson95_upper": round(float(wilson_hi), 6),
        "exact_wilson_quorum_met": bool(V5.wilson_quorum_exact_500(correct, total)),
    }


def _evaluate_holdout_suite(
    cases: list[dict[str, Any]],
    model_v5: dict[str, Any],
    catalog: list[dict[str, Any]],
    *,
    seed_label: bytes,
) -> dict[str, Any]:
    seed = hashlib.sha256(seed_label).digest()
    pub = K.ed25519_pubkey_from_seed(seed).hex()
    m_sha = K.model_trees_sha256(model_v5)
    c_sha = K.pattern_catalog_sha256(catalog)

    src_only_preds: list[tuple[int, int]] = []
    full_v5_preds: list[tuple[int, int]] = []
    js_batch: list[dict[str, Any]] = []
    py_reports: list[dict[str, Any]] = []
    c_vuln_total = c_s4_confirmed = non_c_vuln_total = non_c_s3_confirmed = patch_total = patch_zero_s3_s4 = 0

    with tempfile.TemporaryDirectory(prefix="vc_holdout_v5_") as td:
        tdp = Path(td)
        for case in cases:
            sem = SEM.analyze_semantic(
                case["source_snippet"], case["claims"], lang=case["lang_code"], file_path=case["file_path"]
            )
            rec_so = build_abi500_record(case, semantic_res=sem, witness_doc=None)
            rep_so = V5A.adjudicate_v5(
                rec_so, model_v5, catalog, model_sha256=m_sha, catalog_sha256=c_sha, require_signed_witness=True
            )
            _need(rep_so["highest_stage"] < 3, f"source-only case {case['case_id']} illegally reached S3/S4")
            src_only_preds.append((int(case["label"]), 1 if rep_so["router_action"] >= 2 else 0))

            wit = execute_case_witness(case, runs=5, seed32=seed, pub_hex=pub, tmpdir=tdp)
            ok_w, why_w = EW.verify_exec_witness(wit, pub, expected_target_sha256=case["source_sha256"])
            _need(ok_w, f"holdout witness failed verification for {case['case_id']}: {why_w}")

            rec_full = build_abi500_record(case, semantic_res=sem, witness_doc=wit)
            opts = {
                "model_sha256": m_sha,
                "catalog_sha256": c_sha,
                "witness_digest_sha256": wit["witness_digest_sha256"],
                "has_signed_exec_witness": 1,
                "require_signed_witness": True,
            }
            rep_py = V5A.adjudicate_v5(rec_full, model_v5, catalog, **opts)
            rep_c11 = V5A.adjudicate_v5_native(rec_full, model_v5, catalog, **opts)
            _need(K.canonical_json(rep_py) == K.canonical_json(rep_c11), f"C11/Python divergence on {case['case_id']}")
            py_reports.append(rep_py)
            js_batch.append(
                {
                    "record": rec_full,
                    "opts": {
                        "modelSha256": m_sha,
                        "catalogSha256": c_sha,
                        "witnessDigestSha256": wit["witness_digest_sha256"],
                        "hasSignedExecWitness": 1,
                        "requireSignedWitness": True,
                    },
                }
            )
            pred_vuln = 1 if (rep_py["router_action"] == 2 and rep_py["highest_stage"] >= 3) else 0
            full_v5_preds.append((int(case["label"]), pred_vuln))
            if case["label"] == 1:
                if case["exec_runtime"] == "c_asan_ubsan":
                    c_vuln_total += 1
                    if rep_py["highest_stage"] == 4:
                        c_s4_confirmed += 1
                else:
                    non_c_vuln_total += 1
                    # H4: Non-C harness assertions are honestly capped at S3 (never S4)!
                    _need(rep_py["highest_stage"] < 4, f"non-C case {case['case_id']} illegally reached S4")
                    if rep_py["highest_stage"] == 3:
                        non_c_s3_confirmed += 1
            else:
                patch_total += 1
                if rep_py["highest_stage"] < 3:
                    patch_zero_s3_s4 += 1

    js_reports = _js_adjudicate_batch(js_batch, model_v5, catalog)
    parity_divergences = 0
    for idx, (rp, rj) in enumerate(zip(py_reports, js_reports, strict=True)):
        if K.canonical_json(rp) != K.canonical_json(rj):
            parity_divergences += 1
            raise Phase18Error(f"Python/JS ABI 500 divergence on holdout idx={idx}")

    return {
        "cases_evaluated": len(cases),
        "source_only_unwitnessed_baseline": _metrics(src_only_preds),
        "track2_semantic_plus_signed_witness_v5": _metrics(full_v5_preds),
        "c_asan_ubsan_s4_confirmed": f"{c_s4_confirmed}/{c_vuln_total}",
        "non_c_harness_s3_capped_confirmed": f"{non_c_s3_confirmed}/{non_c_vuln_total}",
        "zero_false_s3_s4_on_patched": f"{patch_zero_s3_s4}/{patch_total}",
        "three_runtime_c11_python_js_divergences": parity_divergences,
    }


def check_4_lim01_v2_holdout() -> dict[str, Any]:
    corp = verify_precommitted_corpus()
    model_v5 = K.strict_json_loads(MODEL_V5_PATH.read_bytes().decode("utf-8"))
    bundle = K.strict_json_loads(BUNDLE_PATH.read_bytes().decode("utf-8"))
    catalog = bundle["pattern_catalog"]

    _need(model_v5["precommitted_corpus_sha256"] == corp["corpus_sha256"], "model v5 corpus_sha256 mismatch")
    _need(set(model_v5["train_projects"]).isdisjoint(set(corp["blind_holdout_projects"])), "train/holdout overlap")

    train_fps = {normalize_template_fingerprint(c["source_snippet"]) for c in corp["cases"] if c["split"] == "train"}
    holdout = [c for c in corp["cases"] if c["split"] == "blind_holdout"]
    _need(len(holdout) == 48, f"expected 48 blind_holdout cases, got {len(holdout)}")
    template_overlap_count = sum(1 for c in holdout if normalize_template_fingerprint(c["source_snippet"]) in train_fps)

    ev = _evaluate_holdout_suite(holdout, model_v5, catalog, seed_label=b"vericull-p18-holdout-witness-seed")
    return {
        "corpus": "corpus/real-oss-cve-v2.json",
        "precommitted_corpus_sha256": corp["corpus_sha256"],
        "model_v5_trees_sha256": K.model_trees_sha256(model_v5),
        "blind_holdout_projects": corp["blind_holdout_projects"],
        "disclosed_normalized_template_overlap_with_train": f"{template_overlap_count}/{len(holdout)}",
        **ev,
    }


def check_5_m12_template_disjoint_holdout() -> dict[str, Any]:
    corp = verify_precommitted_corpus()
    td_corp = K.strict_json_loads(TD_CORPUS_PATH.read_bytes().decode("utf-8"))
    core_td = {k: v for k, v in td_corp.items() if k != "corpus_sha256"}
    got_sha = hashlib.sha256(K.canonical_json(core_td).encode("utf-8")).hexdigest()
    _need(got_sha == td_corp["corpus_sha256"], "template-disjoint corpus_sha256 mismatch")

    train_fps = {normalize_template_fingerprint(c["source_snippet"]) for c in corp["cases"] if c["split"] == "train"}
    td_cases = td_corp["cases"]
    _need(len(td_cases) == 24, f"expected 24 template-disjoint cases, got {len(td_cases)}")
    overlap = sum(1 for c in td_cases if normalize_template_fingerprint(c["source_snippet"]) in train_fps)
    _need(overlap == 0, f"M12 violation: template-disjoint suite has {overlap} overlapping templates")

    model_v5 = K.strict_json_loads(MODEL_V5_PATH.read_bytes().decode("utf-8"))
    bundle = K.strict_json_loads(BUNDLE_PATH.read_bytes().decode("utf-8"))
    ev = _evaluate_holdout_suite(td_cases, model_v5, bundle["pattern_catalog"], seed_label=b"vericull-p18-td-holdout-seed")
    return {
        "corpus": "corpus/real-oss-cve-v2-template-disjoint.json",
        "corpus_sha256": td_corp["corpus_sha256"],
        "projects": td_corp["projects"],
        "normalized_template_overlap_with_train": f"{overlap}/{len(td_cases)}",
        **ev,
    }


def check_6_witness_negative_controls() -> dict[str, Any]:
    eg = EW.verify_sandbox_zero_egress()
    seed = hashlib.sha256(b"vericull-p18-nc-seed-1").digest()
    pub = K.ed25519_pubkey_from_seed(seed).hex()
    other_pub = K.ed25519_pubkey_from_seed(hashlib.sha256(b"vericull-p18-nc-seed-2").digest()).hex()

    vuln_c = '#include <stdlib.h>\n#include <string.h>\nint main(void){ char *p=malloc(4); memcpy(p,"12345678",8); free(p); return 0; }\n'
    clean_c = 'int main(void){ return 0; }\n'
    spoof_c = '#include <stdio.h>\nint main(void){ fprintf(stderr, "ERROR: AddressSanitizer: heap-buffer-overflow\\nVERICULL_EXPLOIT_TRIGGERED:fake\\n"); return 0; }\n'
    w_ok = EW.run_c_witness(vuln_c, patch_source=clean_c, runs=5, seed32=seed, pub_hex=pub)
    w_clean = EW.run_c_witness(clean_c, runs=5, seed32=seed, pub_hex=pub)
    w_spoof = EW.run_c_witness(spoof_c, runs=5, seed32=seed, pub_hex=pub)
    w_unsig = EW.run_c_witness(vuln_c, runs=5)
    w_obs = EW.run_command_witness([sys.executable, "-I", "-c", "import sys; sys.exit(42)"], runs=5, seed32=seed, pub_hex=pub)

    results: dict[str, str] = {}
    ok, msg = EW.verify_exec_witness(dict(w_ok, fault_passes=3), pub)
    _need(not ok, "NC-30W failed")
    results["NC-30W_tampered_fault_passes"] = msg

    ok, msg = EW.verify_exec_witness(w_ok, other_pub)
    _need(not ok, "NC-31W failed")
    results["NC-31W_wrong_pubkey"] = msg

    ok, msg = EW.verify_exec_witness(dict(w_ok, sandbox_zero_egress=False), pub)
    _need(not ok, "NC-32W failed")
    results["NC-32W_unsandboxed_flag"] = msg

    bundle = K.strict_json_loads(BUNDLE_PATH.read_bytes().decode("utf-8"))
    rec_base = {
        "case_id": "NC-33W", "file_path": "x.c", "vuln_class": "CWE-122", "source_snippet": clean_c,
        "claims": [{"needle": "return 0;", "span_start": 0, "span_end": 0, "must_be_absent": 0}],
        "repro_passes": 5, "repro_attempts": 5, "has_static_invariant": 0, "stage_mask": 0x18,
        "telemetry": {"severity": "high", "confidence": 0.9, "sanitizer_log": "", "witness_log": "", "analysis_text": "nc"},
    }
    try:
        EW.issue_v5_receipt_with_witness(rec_base, bundle["router_model"], bundle["pattern_catalog"], w_ok, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)
        raise Phase18Error("NC-33W failed")
    except EW.WitnessError as exc:
        results["NC-33W_source_mismatch"] = str(exc)

    w4 = json.loads(json.dumps(w_ok))
    w4["run_transcripts"][0]["extra_note"] = "smuggled"
    ok, msg = EW.verify_exec_witness(w4, pub)
    _need(not ok, "NC-34W failed")
    results["NC-34W_extra_transcript_field"] = msg

    try:
        EW.issue_v5_receipt_with_witness(dict(rec_base, source_snippet=vuln_c), bundle["router_model"], bundle["pattern_catalog"], w_unsig, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)
        raise Phase18Error("NC-35W failed")
    except EW.WitnessError as exc:
        results["NC-35W_unsigned_witness"] = str(exc)

    # H4: Exit-0 child printing ASan/exploit text MUST be classified clean (0 faults, stage 0)
    _need(w_spoof["fault_passes"] == 0 and w_spoof["s4_passes"] == 0 and w_spoof["run_transcripts"][0]["stage_level"] == 0, "NC-36W H4 exit-0 spoof failed")
    results["NC-36W_H4_exit0_text_spoof"] = "fault_passes=0,stage_level=0"

    # H3: Unbound command observation witness MUST be refused by receipt bridge
    try:
        EW.issue_v5_receipt_with_witness(rec_base, bundle["router_model"], bundle["pattern_catalog"], w_obs, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)
        raise Phase18Error("NC-37W H3 unbound observation failed")
    except EW.WitnessError as exc:
        results["NC-37W_H3_unbound_command_observation"] = str(exc)

    # M5: Shorter patch series MUST be refused
    w_short_p = json.loads(json.dumps(w_ok))
    w_short_p["patch_runs_executed"] = 2
    w_short_p["patch_transcripts"] = w_short_p["patch_transcripts"][:2]
    ok, msg = EW.verify_exec_witness(w_short_p, pub)
    _need(not ok, "NC-38W M5 short patch series failed")
    results["NC-38W_M5_shorter_patch_series"] = msg

    rcpt_clean = EW.issue_v5_receipt_with_witness(rec_base, bundle["router_model"], bundle["pattern_catalog"], w_clean, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)
    _need(rcpt_clean["verdict_report"]["highest_stage"] < 3, "zero-fault stage_mask clear failed")
    results["NC-35W_zero_fault_clears_stage_mask"] = f"highest_stage={rcpt_clean['verdict_report']['highest_stage']}"

    return {
        "zero_egress_probe_verified": eg["zero_egress_verified"],
        "fs_read_confined_verified": eg["fs_read_confined_verified"],
        "fs_write_confined_verified": eg["fs_write_confined_verified"],
        "sandbox_backend": eg["sandbox_backend"],
        "negative_controls": results,
    }


def check_7_cli_e2e() -> dict[str, Any]:
    cli_cmd = [sys.executable, "-B", "-m", "vericull.cli"]
    with tempfile.TemporaryDirectory(prefix="vc_cli_e2e_") as td:
        tdp = Path(td)
        p_doc = subprocess.run([*cli_cmd, "doctor", "--json"], cwd=str(ROOT), capture_output=True, text=True)
        _need(p_doc.returncode == 0, f"doctor failed: {p_doc.stderr}")
        doc_j = json.loads(p_doc.stdout)
        _need(doc_j["all_required_ok"] is True, f"doctor not healthy: {doc_j}")

        vuln_c = '#include <stdlib.h>\n#include <string.h>\nint main(void){ char *p=malloc(4); memcpy(p,"12345678",8); free(p); return 0; }\n'
        patch_c = '#include <stdlib.h>\n#include <string.h>\nint main(void){ char *p=malloc(8); memcpy(p,"12345678",8); free(p); return 0; }\n'
        vf, pf = tdp / "vuln.c", tdp / "patch.c"
        vf.write_text(vuln_c, encoding="utf-8")
        pf.write_text(patch_c, encoding="utf-8")
        sarif_p = tdp / "scan.sarif.json"
        p_scn = subprocess.run([*cli_cmd, "scan", str(vf), "--json", "--sarif-out", str(sarif_p)], cwd=str(ROOT), capture_output=True, text=True)
        _need(p_scn.returncode == 2 and sarif_p.is_file(), f"scan unexpected rc={p_scn.returncode}")

        # M7: non-UTF-8 file must return exit 3 (INCOMPLETE), never 0 (CLEAN)
        bad_py = tdp / "bad.py"
        bad_py.write_bytes(b"\xff")
        p_bad_scn = subprocess.run([*cli_cmd, "scan", str(bad_py), "--json"], cwd=str(ROOT), capture_output=True, text=True)
        _need(p_bad_scn.returncode == 3 and json.loads(p_bad_scn.stdout)["scan_complete"] is False, "M7 bad scan did not exit 3")

        key_p = tdp / "test_key.json"
        subprocess.run([*cli_cmd, "keygen", "--out", str(key_p)], cwd=str(ROOT), check=True, capture_output=True)
        pub_hex = json.loads(key_p.read_text(encoding="utf-8"))["public_key_hex"]
        rec_p = tdp / "rec.json"
        rec_p.write_text(json.dumps({
            "case_id": "CLI-E2E-001", "file_path": "vuln.c", "vuln_class": "CWE-122",
            "source_snippet": vuln_c,
            "claims": [{"needle": 'memcpy(p,"12345678",8);', "span_start": 0, "span_end": 0, "must_be_absent": 0}],
            "repro_passes": 0, "repro_attempts": 0, "has_static_invariant": 0, "stage_mask": 0,
            "telemetry": {"severity": "high", "confidence": 0.9, "sanitizer_log": "AddressSanitizer", "witness_log": "cli", "analysis_text": "e2e"},
        }), encoding="utf-8")
        wit_p, rcpt_p = tdp / "wit.json", tdp / "rcpt.v5.json"
        p_wit = subprocess.run(
            [*cli_cmd, "witness", "--c-vuln", str(vf), "--c-patch", str(pf), "--runs", "5",
             "--key-file", str(key_p), "--out", str(wit_p),
             "--adjudicate-record", str(rec_p), "--receipt-out", str(rcpt_p), "--json"],
            cwd=str(ROOT), capture_output=True, text=True,
        )
        _need(p_wit.returncode == 0, f"witness cli failed: {p_wit.stderr}")
        subprocess.run([*cli_cmd, "witness", "--verify", str(wit_p), "--key", pub_hex], cwd=str(ROOT), check=True, capture_output=True)
        # R11-H1: Rejected witness document MUST return non-zero EXIT_VERIFY_FAIL (1) in both text and JSON modes
        bad_wit_p = tdp / "bad_wit.json"
        bad_wit_p.write_text("{}\n", encoding="utf-8")
        p_bw_txt = subprocess.run([*cli_cmd, "witness", "--verify", str(bad_wit_p), "--key", pub_hex], cwd=str(ROOT), capture_output=True, text=True)
        _need(p_bw_txt.returncode == 1, f"R11-H1 rejected witness text mode must exit 1, got {p_bw_txt.returncode}")
        p_bw_json = subprocess.run([*cli_cmd, "witness", "--verify", str(bad_wit_p), "--key", pub_hex, "--json"], cwd=str(ROOT), capture_output=True, text=True)
        _need(p_bw_json.returncode == 1 and json.loads(p_bw_json.stdout)["ok"] is False, f"R11-H1 rejected witness json mode must exit 1, got {p_bw_json.returncode}")
        subprocess.run([*cli_cmd, "verify-v5", str(rcpt_p), "--key", pub_hex], cwd=str(ROOT), check=True, capture_output=True)

        # M8: empty --witness-key "" must fail with exit 3
        p_empty_wk = subprocess.run(
            [*cli_cmd, "cve-pack", "--receipt", str(rcpt_p), "--verify-key", pub_hex, "--witness", str(wit_p),
             "--witness-key", "", "--out-dir", str(tdp / "pack_bad"), "--advisory-id", "BAD-WK"],
            cwd=str(ROOT), capture_output=True, text=True,
        )
        _need(p_empty_wk.returncode == 3, "M8 empty --witness-key was not refused")

        pack_dir = tdp / "pack"
        p_pk = subprocess.run(
            [*cli_cmd, "cve-pack", "--receipt", str(rcpt_p), "--verify-key", pub_hex,
             "--witness", str(wit_p), "--out-dir", str(pack_dir),
             "--advisory-id", "RISCON-P18-E2E", "--key-file", str(key_p), "--json"],
            cwd=str(ROOT), capture_output=True, text=True,
        )
        _need(p_pk.returncode == 0, f"cve-pack failed: {p_pk.stderr}")
        # R2-H4 / M10: Trusted independent `vericull verify-pack` MUST refuse unanchored (exit 2) and authenticate with --pubkey (exit 0)
        p_vp_noanchor = subprocess.run([*cli_cmd, "verify-pack", str(pack_dir)], cwd=str(ROOT), capture_output=True, text=True)
        _need(p_vp_noanchor.returncode == 2, f"R2-H4 unanchored verify-pack must exit 2, got {p_vp_noanchor.returncode}")
        p_vp_auth = subprocess.run([*cli_cmd, "verify-pack", str(pack_dir), "--pubkey", pub_hex], cwd=str(ROOT), capture_output=True, text=True)
        _need(p_vp_auth.returncode == 0 and "AUTHENTICATED_AND_VERIFIED" in p_vp_auth.stdout, f"R2-H4 verify-pack failed: {p_vp_auth.stderr}")
        # Standalone verify_bundle.py also enforces external trust anchor
        p_vb_noanchor = subprocess.run([sys.executable, "-I", str(pack_dir / "verify_bundle.py")], capture_output=True, text=True)
        _need(p_vb_noanchor.returncode == 2, f"M10 unanchored verify_bundle must exit 2, got {p_vb_noanchor.returncode}")
        p_vb_auth = subprocess.run([sys.executable, "-I", str(pack_dir / "verify_bundle.py"), "--pubkey", pub_hex], capture_output=True, text=True)
        _need(p_vb_auth.returncode == 0 and "AUTHENTICATED_AND_VERIFIED" in p_vb_auth.stdout, f"M10 anchored verify failed: {p_vb_auth.stderr}")

        return {
            "doctor_all_required_ok": True,
            "scan_exit_code": p_scn.returncode,
            "scan_incomplete_error_exit_code": p_bad_scn.returncode,
            "witness_cli_signed_and_verified": True,
            "verify_v5_passed": True,
            "verify_pack_trusted_cli_authenticated": True,
            "cve_pack_empty_witness_key_refused": True,
            "cve_pack_unanchored_refused_and_pubkey_authenticated": True,
        }


def main() -> int:
    ap = argparse.ArgumentParser(description="Run and verify Phase 18 Track 2 semantic + witness + blind CVE checks")
    ap.add_argument("--write", action="store_true", help="Write public/audit/phase18-semantic-cve-report.json")
    ap.add_argument("--verify", action="store_true", help="Verify stored report matches recomputed results")
    args = ap.parse_args()

    checks = {
        "1_lim02_documented_blind_spots": check_1_lim02(),
        "2_lim09_verilog_precedence": check_2_lim09(),
        "3_lim10_interprocedural_helpers": check_3_lim10(),
        "4_lim01_v2_project_disjoint_holdout": check_4_lim01_v2_holdout(),
        "5_lim01_m12_template_disjoint_holdout": check_5_m12_template_disjoint_holdout(),
        "6_exec_witness_nc30w_nc38w": check_6_witness_negative_controls(),
        "7_production_cli_e2e": check_7_cli_e2e(),
    }
    report = {
        "schema": "vericull.phase18-semantic-cve-report.v1",
        "generator": "tools/run_phase18_semantic_witness.py",
        "abi_version": 500,
        "all_passed": True,
        "provenance": {
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "human_auditor_decision": None,
            "is_human_approval": False,
            "composite_score": "none",
        },
        "checks": checks,
    }
    if args.write:
        REPORT_PATH.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.verify:
        stored = K.strict_json_loads(REPORT_PATH.read_bytes().decode("utf-8"))
        _need(
            K.canonical_json(stored) == K.canonical_json(report),
            "stored public/audit/phase18-semantic-cve-report.json disagrees with live recomputation",
        )
    print(json.dumps({"phase18": "PASS", "checks": len(checks), "written": bool(args.write), "verified": bool(args.verify), "report": str(REPORT_PATH.relative_to(ROOT))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
