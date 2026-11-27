#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 6: Formal Verification, Validation & Accreditation-Boundary (VV&A) Compiler & Verifier.

Consumes public/audit/formal-verification-report.json, docs/audit/VVA-REPORT.md, and
public/audit/audit-defect-ledger.json, enforces strict targeted CBMC assertion-ID + 0 .unwind.
invariants, Z3 7-theorem + 7-control invariants, unmodified C++17 ASan+UBSan dual fault controls,
and explicit soundness boundary disclosures (LIM-05, LIM-07, LIM-08).

Executes 3 live self-verifier negative controls (NC-P6-1..3):
  - NC-P6-1-cbmc-unwind-failure-rejected
  - NC-P6-2-cbmc-wrong-target-assertion-rejected
  - NC-P6-3-missing-soundness-boundary-rejected

Usage:
    python3 -I tools/run_phase6_vva.py
    python3 -I tools/run_phase6_vva.py --verify
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import run_formal_verify as fv  # noqa: E402

VVA_DOC_REL = "docs/audit/VVA-REPORT.md"
FORMAL_REL = "public/audit/formal-verification-report.json"
LEDGER_REL = "public/audit/audit-defect-ledger.json"
OUT_REL = "public/audit/phase6-formal-vva-report.json"

SCHEMA = "vericull.phase6-formal-vva.v1"
GENERATED_ON = "2026-11-23"

REQUIRED_LIMITATION_IDS: tuple[str, ...] = (
    "LIM-05-CBMC-CPP-STL-SCOPE",
    "LIM-07-WILSON-BINARY32-BOUNDARY",
    "LIM-08-LIBM-EXPF-ULP-BOUNDARY",
)

EXPECTED_P6_NC_IDS: tuple[str, ...] = (
    "NC-P6-1-cbmc-unwind-failure-rejected",
    "NC-P6-2-cbmc-wrong-target-assertion-rejected",
    "NC-P6-3-missing-soundness-boundary-rejected",
)

TRACEABILITY_MATRIX: list[dict[str, Any]] = [
    {
        "id": "VVA-01-ABI-LAYOUT",
        "contract": "C11 ABI 401/402 exact LP64 struct sizes (VericullLexStats=24, VericullClaim=88, VericullReport=328, VericullReport402=344), key field offsets, and magic constants",
        "cbmc_target": "check_abi_constants_and_layout",
        "z3_theorems": [],
        "asan_covered": False,
        "fault_controls": [],
        "soundness_boundary": "Verified statically by CBMC against unmodified include/vericull_core.h on LP64 ABI (not re-checked by vericull_selftest_bounds under ASan).",
    },
    {
        "id": "VVA-02-N3-LOOKAHEAD",
        "contract": "Overflow-free unsigned lookahead has_bytes(len, pos, n)",
        "cbmc_target": "check_has_bytes_all_uint32",
        "z3_theorems": ["N3_has_bytes_no_wrap"],
        "asan_covered": True,
        "fault_controls": ["NC-CBMC-1-has-bytes-wrap", "NC_Z3_1_has_bytes_wrap"],
        "soundness_boundary": "Universal over all 2^96 uint32 triples; C++17 callers exercised via ASan (LIM-05).",
    },
    {
        "id": "VVA-03-N5-LANG-ISOLATION",
        "contract": "Untrusted claim_hint can never escalate to VERICULL_LANG_TEXT (7)",
        "cbmc_target": "check_effective_lang_isolation",
        "z3_theorems": ["N5_lang_isolation"],
        "asan_covered": True,
        "fault_controls": ["NC-CBMC-2-claim-hint-text", "NC_Z3_5_lang_isolation_broken", "NC-ASAN-2-claim-hint-text-escalation"],
        "soundness_boundary": "Universal over all 2^64 (trusted_mode, claim_hint) pairs plus unmodified C++17 ASan fault control.",
    },
    {
        "id": "VVA-04-C2-JS-LINETERM",
        "contract": "Memory-safe ECMAScript LF/CR/U+2028/U+2029 lookahead",
        "cbmc_target": "check_js_line_terminator_len",
        "z3_theorems": [],
        "asan_covered": True,
        "fault_controls": ["NC-CBMC-4-js-lineterm-oob"],
        "soundness_boundary": "CBMC bounded to symbolic 8-byte buffers (limit <= 8, 0 .unwind.); larger inputs exercised via ASan.",
    },
    {
        "id": "VVA-05-PHASE2-SPLICE",
        "contract": "C/C++ phase-2 backslash-LF/CRLF splice skipping bounds and termination",
        "cbmc_target": "check_skip_line_splices",
        "z3_theorems": [],
        "asan_covered": True,
        "fault_controls": [],
        "soundness_boundary": "CBMC bounded to symbolic 8-byte buffers (--unwind 10, 0 .unwind.); lookahead primitive guarded by NC-CBMC-1; unbounded lexer exercised via ASan (LIM-05).",
    },
    {
        "id": "VVA-06-STATIC-POLARITY",
        "contract": "Static invariant polarity requires both positive and wide negative claims",
        "cbmc_target": "check_static_invariant_polarity",
        "z3_theorems": [],
        "asan_covered": True,
        "fault_controls": ["NC-CBMC-3-polarity-drop-neg-width"],
        "soundness_boundary": "CBMC bounded to num_claims == 2 and hlen <= VERICULL_MAX_HAYSTACK_LEN (0 .unwind.).",
    },
    {
        "id": "VVA-07-VC-R02-DAG-BANDS",
        "contract": "Explicit 32-edge DAG walk termination bound (<= 31 steps in <= 32-node ranked DAG), R3-15 reachability, 3-band partition",
        "cbmc_target": None,
        "z3_theorems": ["VC_R02_action_partition", "VC_R02_tree_acyclic_depth_bound"],
        "asan_covered": True,
        "fault_controls": ["NC_Z3_2_action_gap_at_030", "NC_Z3_6_tree_cycle_nontermination", "NC-ASAN-1-r3-15-reachability-removed"],
        "soundness_boundary": "Z3 proves 32-edge walk impossibility directly over explicit DAG edges (paired with a concrete 2-node cyclic graph counterexample) and real-line partition; live C++17 float32 & libm expf 2-ULP bound documented in LIM-08.",
    },
    {
        "id": "VVA-08-VC-R04-WILSON",
        "contract": "Wilson 95% quorum specification and n=4..100000 binary32 boundary audit",
        "cbmc_target": None,
        "z3_theorems": ["VC_R04_wilson_quorum_guards"],
        "asan_covered": True,
        "fault_controls": ["NC_Z3_3_wilson_drop_k_le_n_guard"],
        "soundness_boundary": "Exact rational Wilson separated from binary32 ABI (110/199,994 boundary disagreements, LIM-07).",
    },
    {
        "id": "VVA-09-ABI402-VERDICT",
        "contract": "Non-empty fresh-issuance (!num_claims_zero && !legacy_aggregate) ambiguity forces QUARANTINED_HOLD; DETERMINISTIC_IMPACT requires !num_claims_zero, claims_ok, stage_mask S4 bit, S4 quorum, and positive anchor",
        "cbmc_target": None,
        "z3_theorems": ["ABI402_verdict_dominance_and_ambiguity_hold"],
        "asan_covered": True,
        "fault_controls": ["NC_Z3_7_ambiguity_bypass_to_impact"],
        "soundness_boundary": "Z3 proves three properties over the modeled boolean decision tree (non-empty fresh-issuance !num_claims_zero && !legacy_aggregate ambiguity hold == 1, DETERMINISTIC_IMPACT == 4 necessary conditions including !num_claims_zero and stage_mask S4 bit, and verdict range 0..4); branch order alignment with native/vericull_core.cpp:1315-1371 is audited by inspection, and full C++17 adjudication is dynamically sanitized via ASan+UBSan (LIM-05).",
    },
    {
        "id": "VVA-10-N8-MICRODOLLAR",
        "contract": "Normalized micro-dollar int64 range and order isomorphism (Python/JS Audit Gate)",
        "cbmc_target": None,
        "z3_theorems": ["N8_microdollar_exact_int64"],
        "asan_covered": False,
        "fault_controls": ["NC_Z3_4_microdollar_13_digits_overflows_int64"],
        "soundness_boundary": "Z3 proves normalized (int_part, frac_part) int64 arithmetic; decimal/JSON string parsing verified by Python/JS oracle O6 and Phase 5 suite (not part of C++17 native ABI).",
    },
]


class VVAError(RuntimeError):
    pass


def sha256_file(rel: str, root: Path = ROOT) -> str:
    return hashlib.sha256((root / rel).read_bytes()).hexdigest()


def verify_vva_report(
    vva: dict[str, Any],
    formal: dict[str, Any],
    ledger: dict[str, Any],
    root: Path = ROOT,
    *,
    require_controls: bool = True,
) -> list[str]:
    """Complete field-level self-verifier for phase6-formal-vva-report.json."""
    errs: list[str] = []
    if vva.get("schema") != SCHEMA or vva.get("generated_on") != GENERATED_ON:
        errs.append("vva schema or generated_on mismatch")
    prov = vva.get("provenance") or {}
    if (
        not isinstance(prov, dict)
        or prov.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY"
        or prov.get("composite_score") != "none"
        or "human_auditor_decision" not in prov
        or prov["human_auditor_decision"] is not None
        or "field_exploit_execution" not in prov
        or type(prov["field_exploit_execution"]) is not int
        or prov["field_exploit_execution"] != 0
    ):
        errs.append("vva provenance governance fields violated")
    if not fv._json_strict_equal(vva.get("manifesto_anchor"), {
        "ko": "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다.",
        "en": "One human audits one ASI. What leads is existence, not capability.",
        "author": "Byung Chul (Alex) Lee, Founder, RISCON Labs",
    }):
        errs.append("vva manifesto_anchor mismatch")

    # Validate underlying formal report rigorously
    formal_errs = fv.verify_formal_data(formal, root)
    errs.extend(f"formal_verify: {e}" for e in formal_errs)

    # Verify artifact SHA-256 bindings
    bindings = vva.get("artifact_bindings_sha256") or {}
    expected_bindings = {
        fv.HEADER_REL: sha256_file(fv.HEADER_REL, root),
        fv.SOURCE_REL: sha256_file(fv.SOURCE_REL, root),
        fv.CBMC_HARNESS_REL: sha256_file(fv.CBMC_HARNESS_REL, root),
        fv.Z3_FILE_REL: sha256_file(fv.Z3_FILE_REL, root),
        fv.ASAN_HARNESS_REL: sha256_file(fv.ASAN_HARNESS_REL, root),
        FORMAL_REL: sha256_file(FORMAL_REL, root),
        VVA_DOC_REL: sha256_file(VVA_DOC_REL, root),
        LEDGER_REL: sha256_file(LEDGER_REL, root),
    }
    if bindings != expected_bindings:
        errs.append("vva artifact_bindings_sha256 mismatch")

    if vva.get("native_source_sha256") != fv.combined_native_source_sha256(root):
        errs.append("vva native_source_sha256 mismatch")

    # Verify required soundness limitation disclosures match ledger verbatim (ID, category, summary)
    by_lim = {l.get("id"): l for l in (ledger.get("open_limitations") or [])}
    if not all(lid in by_lim for lid in REQUIRED_LIMITATION_IDS):
        errs.append("defect ledger missing required limitation disclosures")
    else:
        expected_lims = [
            {"id": lid, "category": by_lim[lid]["category"], "summary": by_lim[lid]["summary"]}
            for lid in REQUIRED_LIMITATION_IDS
        ]
        if vva.get("soundness_boundaries") != expected_lims:
            errs.append("soundness_boundaries missing or disagrees verbatim with defect ledger")

    # Recompute summary from formal report & traceability matrix
    cbmc = formal.get("cbmc") or {}
    z3 = formal.get("z3") or {}
    asan = formal.get("asan_ubsan_boundary") or {}
    wb = formal.get("wilson_binary32_vs_rational_boundary") or {}
    cbmc_ncs = cbmc.get("negative_controls") or []

    # Collect valid control & theorem IDs from formal report to cross-check traceability matrix references
    valid_controls = (
        {n.get("id") for n in cbmc_ncs}
        | {n.get("id") for n in (z3.get("negative_controls") or [])}
        | {n.get("id") for n in (asan.get("negative_controls") or [])}
    )
    valid_z3 = {t.get("id") for t in (z3.get("theorems") or [])}

    if not fv._json_strict_equal(vva.get("traceability_matrix"), TRACEABILITY_MATRIX):
        errs.append("traceability_matrix differs from canonical specification or has invalid JSON types")
    for row in vva.get("traceability_matrix") or []:
        for cid in row.get("fault_controls") or []:
            if cid not in valid_controls:
                errs.append(f"traceability row {row.get('id')} references unknown control {cid}")
        for tid in row.get("z3_theorems") or []:
            if tid not in valid_z3:
                errs.append(f"traceability row {row.get('id')} references unknown Z3 theorem {tid}")

    expected_summary = {
        "invariants_traced": len(TRACEABILITY_MATRIX),
        "live_functions_synced": len(fv.EXPECTED_SYNC_PAIRS),
        "cbmc_properties_checked": cbmc.get("properties_checked"),
        "cbmc_properties_failed": cbmc.get("properties_failed"),
        "cbmc_unwind_properties_failed": cbmc.get("unwind_properties_failed"),
        "cbmc_targeted_controls_caught": sum(1 for n in cbmc_ncs if n.get("caught") is True and n.get("failed_unwind_count") == 0 and n.get("target_assertion_exact_match") is True),
        "z3_theorems_proven": z3.get("theorems_proven"),
        "z3_controls_caught": z3.get("negative_controls_caught"),
        "asan_seeded_vectors": asan.get("seeded_vectors"),
        "asan_assertions_checked": asan.get("assertions_checked"),
        "asan_ubsan_findings": asan.get("asan_ubsan_findings"),
        "asan_live_source_controls_caught": asan.get("negative_controls_caught"),
        "total_mechanized_controls_caught": (formal.get("summary") or {}).get("negative_controls_caught"),
        "total_mechanized_controls_total": (formal.get("summary") or {}).get("negative_controls_total"),
        "wilson_binary32_disagreements": wb.get("disagreements_count"),
        "soundness_limitations_bound": len(REQUIRED_LIMITATION_IDS),
    }
    if vva.get("summary") != expected_summary or any(type((vva.get("summary") or {}).get(k)) is not int for k in expected_summary):
        errs.append("vva summary disagrees with recomputation or contains non-int values")

    if require_controls:
        ncs = vva.get("negative_controls")
        if not isinstance(ncs, list) or tuple(n.get("id") for n in ncs) != EXPECTED_P6_NC_IDS:
            errs.append("vva negative_controls IDs mismatch expected 3 controls")
        elif not all(n.get("caught") is True for n in ncs):
            errs.append("one or more vva negative_controls uncaught")

    errs.extend(fv.check_decoded_clean(vva, OUT_REL))
    return errs


def run_negative_controls(
    vva: dict[str, Any],
    formal: dict[str, Any],
    ledger: dict[str, Any],
) -> list[dict[str, Any]]:
    controls: list[dict[str, Any]] = []

    # NC-P6-1: Inject a CBMC .unwind. property failure into NC-CBMC-1 -> verify_vva_report must reject!
    f_unwind = copy.deepcopy(formal)
    f_unwind["cbmc"]["negative_controls"][0]["failed_property_ids"].append("vc_skip_line_splices.unwind.0")
    f_unwind["cbmc"]["negative_controls"][0]["failed_unwind_count"] = 1
    e1 = verify_vva_report(vva, f_unwind, ledger, require_controls=False)
    controls.append({
        "id": "NC-P6-1-cbmc-unwind-failure-rejected",
        "kind": "vva_formal_verifier_control",
        "caught": any("0 .unwind." in e for e in e1),
        "evidence": e1[0] if e1 else "uncaught",
    })

    # NC-P6-2: Replace CBMC NC-CBMC-2 failed assertion ID with wrong assertion ID -> must reject!
    f_wrong = copy.deepcopy(formal)
    f_wrong["cbmc"]["negative_controls"][1]["failed_property_ids"] = ["check_abi_constants_and_layout.assertion.1"]
    e2 = verify_vva_report(vva, f_wrong, ledger, require_controls=False)
    controls.append({
        "id": "NC-P6-2-cbmc-wrong-target-assertion-rejected",
        "kind": "vva_formal_verifier_control",
        "caught": any("targeted assertion-ID" in e for e in e2),
        "evidence": e2[0] if e2 else "uncaught",
    })

    # NC-P6-3: Drop LIM-05 soundness boundary disclosure from VV&A report -> must reject!
    v_nolim = copy.deepcopy(vva)
    v_nolim["soundness_boundaries"] = [b for b in v_nolim["soundness_boundaries"] if b["id"] != "LIM-05-CBMC-CPP-STL-SCOPE"]
    e3 = verify_vva_report(v_nolim, formal, ledger, require_controls=False)
    controls.append({
        "id": "NC-P6-3-missing-soundness-boundary-rejected",
        "kind": "vva_boundary_disclosure_control",
        "caught": any("soundness_boundaries" in e for e in e3),
        "evidence": e3[0] if e3 else "uncaught",
    })

    return controls


def build_vva_report() -> dict[str, Any]:
    formal = json.loads((ROOT / FORMAL_REL).read_text(encoding="utf-8"))
    ledger = json.loads((ROOT / LEDGER_REL).read_text(encoding="utf-8"))
    by_lim = {l["id"]: l for l in (ledger.get("open_limitations") or [])}
    missing = [lid for lid in REQUIRED_LIMITATION_IDS if lid not in by_lim]
    if missing:
        raise VVAError(f"missing required limitation IDs in defect ledger: {missing}")

    cbmc = formal["cbmc"]
    z3 = formal["z3"]
    asan = formal["asan_ubsan_boundary"]
    wb = formal["wilson_binary32_vs_rational_boundary"]

    vva: dict[str, Any] = {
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
        "native_source_sha256": fv.combined_native_source_sha256(),
        "artifact_bindings_sha256": {
            fv.HEADER_REL: sha256_file(fv.HEADER_REL),
            fv.SOURCE_REL: sha256_file(fv.SOURCE_REL),
            fv.CBMC_HARNESS_REL: sha256_file(fv.CBMC_HARNESS_REL),
            fv.Z3_FILE_REL: sha256_file(fv.Z3_FILE_REL),
            fv.ASAN_HARNESS_REL: sha256_file(fv.ASAN_HARNESS_REL),
            FORMAL_REL: sha256_file(FORMAL_REL),
            VVA_DOC_REL: sha256_file(VVA_DOC_REL),
            LEDGER_REL: sha256_file(LEDGER_REL),
        },
        "summary": {
            "invariants_traced": len(TRACEABILITY_MATRIX),
            "live_functions_synced": len(fv.EXPECTED_SYNC_PAIRS),
            "cbmc_properties_checked": cbmc["properties_checked"],
            "cbmc_properties_failed": cbmc["properties_failed"],
            "cbmc_unwind_properties_failed": cbmc["unwind_properties_failed"],
            "cbmc_targeted_controls_caught": sum(
                1 for n in cbmc["negative_controls"]
                if n["caught"] is True and n["failed_unwind_count"] == 0 and n["target_assertion_exact_match"] is True
            ),
            "z3_theorems_proven": z3["theorems_proven"],
            "z3_controls_caught": z3["negative_controls_caught"],
            "asan_seeded_vectors": asan["seeded_vectors"],
            "asan_assertions_checked": asan["assertions_checked"],
            "asan_ubsan_findings": asan["asan_ubsan_findings"],
            "asan_live_source_controls_caught": asan["negative_controls_caught"],
            "total_mechanized_controls_caught": formal["summary"]["negative_controls_caught"],
            "total_mechanized_controls_total": formal["summary"]["negative_controls_total"],
            "wilson_binary32_disagreements": wb["disagreements_count"],
            "soundness_limitations_bound": len(REQUIRED_LIMITATION_IDS),
        },
        "traceability_matrix": TRACEABILITY_MATRIX,
        "soundness_boundaries": [
            {
                "id": lid,
                "category": by_lim[lid]["category"],
                "summary": by_lim[lid]["summary"],
            }
            for lid in REQUIRED_LIMITATION_IDS
        ],
        "negative_controls": [],
    }
    vva["negative_controls"] = run_negative_controls(vva, formal, ledger)
    errs = verify_vva_report(vva, formal, ledger)
    if errs:
        raise VVAError("Phase 6 VV&A self-verification failed: " + "; ".join(errs))
    return vva


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args(argv)
    if not args.verify and os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise VVAError(
            "FAIL-CLOSED: writing public/audit/phase6-formal-vva-report.json mutates a signed v4.0.x artifact; "
            "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
        )

    vva = build_vva_report()
    rendered = (json.dumps(vva, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    out = ROOT / OUT_REL

    if args.verify:
        if not out.is_file():
            print(json.dumps({"verify": "MISSING"}))
            return 1
        stored = out.read_bytes()
        if stored != rendered:
            print(json.dumps({"verify": "MISMATCH"}))
            return 1
        print(json.dumps({
            "verify": "ok",
            "invariants_traced": vva["summary"]["invariants_traced"],
            "cbmc_properties_checked": vva["summary"]["cbmc_properties_checked"],
            "cbmc_unwind_properties_failed": vva["summary"]["cbmc_unwind_properties_failed"],
            "cbmc_targeted_controls_caught": vva["summary"]["cbmc_targeted_controls_caught"],
            "z3_theorems_proven": vva["summary"]["z3_theorems_proven"],
            "total_mechanized_controls_caught": vva["summary"]["total_mechanized_controls_caught"],
            "vva_negative_controls_caught": len(vva["negative_controls"]),
            "report_sha256": hashlib.sha256(stored).hexdigest(),
        }, sort_keys=True))
        return 0

    out.write_bytes(rendered)
    print(json.dumps({
        "written": OUT_REL,
        "invariants_traced": vva["summary"]["invariants_traced"],
        "cbmc_properties_checked": vva["summary"]["cbmc_properties_checked"],
        "cbmc_unwind_properties_failed": vva["summary"]["cbmc_unwind_properties_failed"],
        "cbmc_targeted_controls_caught": vva["summary"]["cbmc_targeted_controls_caught"],
        "z3_theorems_proven": vva["summary"]["z3_theorems_proven"],
        "total_mechanized_controls_caught": vva["summary"]["total_mechanized_controls_caught"],
        "vva_negative_controls_caught": len(vva["negative_controls"]),
        "report_sha256": hashlib.sha256(rendered).hexdigest(),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except VVAError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(2)
