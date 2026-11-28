#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
Phase 20: Vericull v5 Family Business Gates, Calc Gate, MCP Server & Worker Hardening Runner.

Produces and verifies `public/audit/phase20-family-gates-report.json`:
  - Offline deterministic verification of all 7 RISCON security-by-business gates
    (pro-se, aegis, wstiger, testied, apostolus, riscon-account, corvel)
  - Bit-exact Python <-> Node.js canonical JCS parity across all 7 business gates and calc-gate
  - ABI 500 C11 native parity on calc-gate (wilson_quorum + sigmoid_ulp)
  - Optional read-only local RISCON ecosystem audit (`--with-ecosystem`, anonymized digests only;
    never embeds local paths or private source) + live read-only HTTP HEAD security header baseline check

Usage:
    python3 -I tools/run_phase20_family_gates.py --write [--with-ecosystem]
    python3 -I tools/run_phase20_family_gates.py --verify
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vericull import calc_gate as CALC
from vericull import core as K
from vericull import family_gates as FAM

REPORT_PATH = ROOT / "public" / "audit" / "phase20-family-gates-report.json"

RISCON_LIVE_ORIGINS: tuple[str, ...] = (
    "https://vericull.risconlabs.com",
    "https://risconlabs.com",
    "https://pro-se.risconlabs.com",
    "https://aegis.risconlabs.com",
    "https://wstiger.risconlabs.com",
    "https://testied.risconlabs.com",
    "https://corvel.risconlabs.com",
    "https://apostolus.risconlabs.com",
)


def _sha256_str(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _build_chain(domain: str, payload_field: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    prev = "0" * 64
    for idx, it in enumerate(items, 1):
        core = {"seq": idx, "prev_entry_sha256": prev, **it}
        entry_sha = _sha256_str(domain + K.canonical_json(core))
        out.append({**core, "entry_sha256": entry_sha})
        prev = entry_sha
    return out


def build_reference_payloads() -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Deterministic self-contained positive payloads for calc-gate and all 7 RISCON business gates."""
    h_a = _sha256_str("vericull-p20-ref-a")
    h_b = _sha256_str("vericull-p20-ref-b")
    h_c = _sha256_str("vericull-p20-ref-c")
    rtl_src = "module corvel_q4_mac(input clk, input rst_n, output reg done); always @(posedge clk) done <= rst_n; endmodule\n"
    rtl_sha = _sha256_str(rtl_src)

    calc_payload = {
        "domain": "galenos",
        "case_id": "P20-CALC-REF-001",
        "checks": [
            {"check_id": "dose_bounds", "kind": "finite_range", "value": 12.5, "min_value": 0.0, "max_value": 50.0, "unit": "mg/kg"},
            {"check_id": "delegation_cap", "kind": "exact_micro_int", "lhs_str": "9999999999.999999", "rhs_str": "10000000000.000000", "op": "<=", "unit": "USD"},
            {"check_id": "wilson_5of5", "kind": "wilson_quorum", "passes": 5, "attempts": 5, "expected_quorum": 1},
            {"check_id": "wilson_3of4_no", "kind": "wilson_quorum", "passes": 3, "attempts": 4, "expected_quorum": 0},
            {"check_id": "sigmoid_zero", "kind": "sigmoid_ulp", "logit": 0.0, "expected_bits_hex": "3f000000", "max_ulp": 0},
            {"check_id": "budget_sum", "kind": "sum_conservation", "terms_str": ["10.125000", "20.375000", "69.500000"], "expected_total_str": "100.000000", "tolerance_micro": 0, "unit": "USD"},
        ],
    }

    family_payloads: dict[str, dict[str, Any]] = {
        "pro-se": {
            "hearing_id": "PROSE-HEARING-P20-001",
            "roles": [
                {"role": "judge", "model_id": "deterministic-panel-judge", "model_version": "2026.11", "prompt_sha256": h_a, "allowed_scopes": ["public_docket", "joint_briefs"], "accessed_scopes": ["public_docket", "joint_briefs"]},
                {"role": "prosecutor", "model_id": "deterministic-panel-pros", "model_version": "2026.11", "prompt_sha256": h_b, "allowed_scopes": ["public_docket", "prosecution_sealed"], "accessed_scopes": ["public_docket", "prosecution_sealed"]},
                {"role": "defense", "model_id": "deterministic-panel-def", "model_version": "2026.11", "prompt_sha256": h_c, "allowed_scopes": ["public_docket", "defense_privileged"], "accessed_scopes": ["public_docket", "defense_privileged"]},
            ],
            "transcript_entries": _build_chain(
                "VERICULL-PROSE-ENTRY-V5\n",
                "content_sha256",
                [
                    {"role": "judge", "content_sha256": h_a},
                    {"role": "prosecutor", "content_sha256": h_b},
                    {"role": "defense", "content_sha256": h_c},
                ],
            ),
            "citations": [
                {"citation_id": "STAT-01", "source_sha256": h_a, "quote_present_in_source": True, "status": "VERBATIM_VERIFIED"},
                {"citation_id": "CASE-02", "source_sha256": h_b, "quote_present_in_source": True, "status": "VERBATIM_VERIFIED"},
            ],
            "simulated_ruling_marked": True,
            "case_papers_confined": True,
            "ntsb_escalation_ready": True,
        },
        "aegis": {
            "exercise_id": "AEGIS-EX-P20-001",
            "operator_id": "H-00-OPERATOR",
            "scenario_id": "SCEN-CONTAINMENT-01",
            "model_id": "wargame-sim-v1",
            "guardrail_profile": "exercise-lowered-contained-v1",
            "guardrail_authorization_sha256": h_a,
            "containment_proof": {
                "zero_egress_verified": True,
                "sandbox_backend": "macos_seatbelt_deny_default_zero_egress_confined",
                "probe_signal": "NET_EPERM:1|READ_DENIED:1|WRITE_DENIED:1",
            },
            "synthetic_marked": True,
            "scenario_ledger": _build_chain(
                "VERICULL-AEGIS-LEDGER-V5\n",
                "rule_sha256",
                [{"rule_sha256": h_a}, {"rule_sha256": h_b}],
            ),
            "station_binary_sha256": h_c,
            "released_binary_sha256": h_c,
            "ntsb_after_action_linked": True,
        },
        "wstiger": {
            "judgment_id": "WSTIGER-JDG-P20-001",
            "sealed_at_utc": "2026-11-26T00:00:00Z",
            "outcome_at_utc": "2026-11-26T06:00:00Z",
            "external_anchor_ref": "rfc3161:freetsa:20261126",
            "ledger_entries": _build_chain(
                "VERICULL-WSTIGER-LEDGER-V5\n",
                "payload_sha256",
                [{"payload_sha256": h_a}, {"payload_sha256": h_b}],
            ),
            "prod_build_sha256": h_c,
            "tested_build_sha256": h_c,
            "lab_research": {
                "isolated_lab": True,
                "owned_targets_only": True,
                "authorization_ref": "LAB-AUTH-2026-11-26",
                "target_hosts": ["127.0.0.1", "10.42.0.10", "sim-node.lab"],
            },
            "scanned_artifacts": [
                {"path": "strategy/signal.py", "content": "def compute_signal(px):\n    return px[-1] - px[0]\n"},
                {"path": "logs/dryrun.log", "content": "2026-11-26T00:00:00Z status=ok mode=paper\n"},
            ],
            "renewal_chain_ready": True,
        },
        "testied": {
            "record_id": "TESTIED-MED-P20-001",
            "tsa_seal": {
                "tsa_authority": "FreeTSA Independent RFC3161 TSA",
                "tsa_independent_of_owner": True,
                "sealed_at_utc": "2026-11-26T00:00:00Z",
                "token_sha256": h_a,
            },
            "prior_head": None,
            "seal_chain": _build_chain(
                "VERICULL-TESTIED-SEAL-V5\n",
                "record_sha256",
                [
                    {"record_sha256": h_a, "algorithm": "rsa-2048", "renewed_at_utc": "2026-11-25T00:00:00Z"},
                    {"record_sha256": h_a, "algorithm": "ed25519", "renewed_at_utc": "2026-11-26T00:00:00Z"},
                ],
            ),
            "archive_copies": [
                {"copy_id": "archive-primary", "archive_sha256": h_b},
                {"copy_id": "archive-offline-vault", "archive_sha256": h_b},
            ],
            "expected_archive_sha256": h_b,
            "verifier_artifact_sha256": h_c,
            "verifier_version": "vericull-v5.0.0",
        },
        "apostolus": {
            "study_id": "APOSTOLUS-STUDY-P20-001",
            "data_lock": {
                "locked_at_utc": "2026-11-20T00:00:00Z",
                "first_viewed_at_utc": "2026-11-21T00:00:00Z",
                "dataset_sha256": h_a,
            },
            "audit_modules": [
                {
                    "path": "cog16/audit.py",
                    "ast_summary": FAM.extract_apostolus_ast_summary(
                        "from __future__ import annotations\nimport hashlib\nimport json\nfrom . import _contract\n\n"
                        "def audit_run(rec):\n    return hashlib.sha256(json.dumps(rec, sort_keys=True).encode()).hexdigest()\n"
                    ),
                    "allowed_local_module_level": ["._contract"],
                    "allowed_local_function_scoped": {},
                }
            ],
            "output_replay": {
                "recorded_output_sha256": h_b,
                "replayed_output_sha256": h_b,
            },
            "controlled_data_confined": True,
        },
        "riscon-account": {
            "audit_id": "RISCON-ACCOUNT-P20-001",
            "session_cookie": {
                "name": "__Host-riscon_session",
                "http_only": True,
                "secure": True,
                "same_site": "Lax",
                "domain": "risconlabs.com",
                "path": "/",
                "max_age_sec": 86400,
            },
            "sites": [
                {
                    "origin": "https://vericull.risconlabs.com",
                    "headers": {
                        "strict-transport-security": "max-age=31536000",
                        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                        "x-content-type-options": "nosniff",
                        "referrer-policy": "strict-origin-when-cross-origin",
                        "x-frame-options": "DENY",
                    },
                    "scripts": [
                        {"src": "/scripts/verifier-core.js", "same_origin": True},
                    ],
                }
            ],
        },
        "corvel": {
            "delivery_id": "CORVEL-RTL-P20-001",
            "module_name": "corvel_q4_mac",
            "delivered_rtl_sha256": rtl_sha,
            "verified_rtl_sha256": rtl_sha,
            "rtl_source": rtl_src,
            "spec_modules": ["corvel_q4_mac"],
            "delivered_modules": ["corvel_q4_mac"],
            "undocumented_logic_count": 0,
            "customer_workload_confined": True,
            "rtl_prover_receipt_sha256": h_c,
        },
    }
    # Bind prior_head of testied to seq 1 of its own chain to verify prefix continuity
    family_payloads["testied"]["prior_head"] = {
        "seq": 1,
        "entry_sha256": family_payloads["testied"]["seal_chain"][0]["entry_sha256"],
    }
    return calc_payload, family_payloads


def verify_js_parity(calc_payload: dict[str, Any], family_payloads: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Compare Python and Node.js results bit-for-bit over calc-gate and all 7 family gates."""
    py_calc = CALC.run_calc_gate(calc_payload, require_native=True)
    if py_calc["gate_status"] != "PASS" or py_calc["native_c11_parity"] != "VERIFIED":
        raise RuntimeError(f"Python calc-gate failed or native parity unverified: {py_calc}")

    py_family = {biz: FAM.run_family_gate(biz, pl) for biz, pl in family_payloads.items()}
    for biz, res in py_family.items():
        if res["gate_status"] != "PASS":
            raise RuntimeError(f"Python family-gate {biz} failed: {res}")

    fail_calc_payload = {
        "domain": "galenos",
        "case_id": "P20-CALC-FAIL-PARITY-001",
        "checks": [
            {"check_id": "oob_parity", "kind": "finite_range", "value": 2, "min_value": 0, "max_value": 1},
        ],
    }
    py_fail_calc = CALC.run_calc_gate(fail_calc_payload, require_native=False)
    if py_fail_calc["gate_status"] != "FAIL":
        raise RuntimeError(f"Expected failing calc-gate vector to FAIL: {py_fail_calc}")

    js_driver = (
        "import { runCalcGate, runFamilyGate } from './src/family-gates.js';\n"
        "import { canonicalJsonValue } from './public/scripts/verifier-core.js';\n"
        "const input = JSON.parse(process.argv[1]);\n"
        "const calc = runCalcGate(input.calc);\n"
        "const calc_fail = runCalcGate(input.calc_fail);\n"
        "const family = {};\n"
        "for (const [k, v] of Object.entries(input.family)) family[k] = await runFamilyGate(k, v);\n"
        "process.stdout.write(canonicalJsonValue({ calc, calc_fail, family }));\n"
    )
    proc = subprocess.run(
        [
            "node",
            "--input-type=module",
            "-e",
            js_driver,
            json.dumps({"calc": calc_payload, "calc_fail": fail_calc_payload, "family": family_payloads}),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    js_out = K.strict_json_loads(proc.stdout)

    # 1. Compare positive native-checked calc-gate check outcomes (Python runs C11 VERIFIED; JS reports UNAVAILABLE).
    py_calc_cmp = {k: v for k, v in py_calc.items() if k not in ("native_c11_parity", "native_v5_source_sha256")}
    js_calc_cmp = {k: v for k, v in js_out["calc"].items() if k not in ("native_c11_parity", "native_v5_source_sha256")}
    calc_outcomes_match = K.canonical_json(py_calc_cmp) == K.canonical_json(js_calc_cmp)
    if not calc_outcomes_match:
        raise RuntimeError("Python vs JS calc-gate check outcomes canonical mismatch")

    # 2. Compare failing non-native calc-gate vector FULL canonical JSON (ZERO fields omitted!)
    fail_full_jcs_match = K.canonical_json(py_fail_calc) == K.canonical_json(js_out["calc_fail"])
    if not fail_full_jcs_match:
        raise RuntimeError(
            f"Python vs JS failing calc-gate FULL JCS mismatch:\nPY={K.canonical_json(py_fail_calc)}\nJS={K.canonical_json(js_out['calc_fail'])}"
        )

    parity_map: dict[str, dict[str, Any]] = {}
    for biz in FAM.FAMILY_BUSINESSES:
        biz_match = K.canonical_json(py_family[biz]) == K.canonical_json(js_out["family"][biz])
        if not biz_match:
            raise RuntimeError(f"Python vs JS family-gate canonical mismatch for {biz}")
        parity_map[biz] = {
            "gate_status": py_family[biz]["gate_status"],
            "checks_passed": py_family[biz]["passed_count"],
            "checks_total": py_family[biz]["total_checks"],
            "py_js_canonical_match": biz_match,
            "result_sha256": _sha256_str(K.canonical_json(py_family[biz])),
        }

    return {
        "calc_gate": {
            "gate_status": py_calc["gate_status"],
            "checks_passed": py_calc["passed_count"],
            "checks_total": py_calc["total_checks"],
            "native_c11_parity": py_calc["native_c11_parity"],
            "native_c11_parity_js": js_out["calc"]["native_c11_parity"],
            "py_js_check_outcomes_match": calc_outcomes_match,
            "failing_vector_full_jcs_match": fail_full_jcs_match,
        },
        "family_gates": parity_map,
    }


APOSTOLUS_AUDIT_CONTRACTS: dict[str, tuple[list[str], dict[str, list[str]]]] = {
    "cog16/audit.py": (["._contract"], {}),
    "dispense18/audit.py": (["._contract", "._synth"], {}),
    "rare19/audit.py": (["._contract", "._snapshot"], {}),
    "synth8/audit.py": (["._contract"], {}),
    "prevent12/audit.py": (["._contract"], {"_check_123_cohorts": [".t123"]}),
    "acmg19/acmg_audit.py": ([".acmg"], {"rebuilt_digest": [".orchestrate"]}),
    "engine/run_audit.py": (["controls"], {}),
}
BASELINE_HEADER_NAMES: frozenset[str] = frozenset({
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "x-frame-options/frame-ancestors",
})


def collect_ecosystem_observations() -> dict[str, Any]:
    """Read-only observation over local RISCON ecosystem (anonymized digests only) and live *.risconlabs.com headers."""
    obs: dict[str, Any] = {
        "observed_on": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "privacy_policy": "digest_and_counts_only_no_private_source_or_host_paths",
    }
    eco_env = os.environ.get("VERICULL_ECOSYSTEM_ROOT", "").strip()
    riscon_root = Path(eco_env) if eco_env else Path(__file__).resolve().parents[3]

    # 1. APOSTOLUS real AST audit-vs-solver separation check (read-only)
    apostolus_dir = riscon_root / "APOSTOLUS"
    if apostolus_dir.is_dir():
        mod_payloads = []
        for rel, (atop, asc) in APOSTOLUS_AUDIT_CONTRACTS.items():
            fp = apostolus_dir / rel
            if fp.is_file():
                mod_payloads.append(
                    {
                        "path": rel,
                        "source": fp.read_text(encoding="utf-8"),
                        "allowed_local_module_level": atop,
                        "allowed_local_function_scoped": asc,
                    }
                )
        if len(mod_payloads) == len(APOSTOLUS_AUDIT_CONTRACTS):
            ap_res = FAM.run_family_gate(
                "apostolus",
                {
                    "study_id": "APOSTOLUS-LIVE-AST-AUDIT",
                    "data_lock": {
                        "locked_at_utc": "2026-11-20T00:00:00Z",
                        "first_viewed_at_utc": "2026-11-21T00:00:00Z",
                        "dataset_sha256": _sha256_str(",".join(sorted(m["path"] for m in mod_payloads))),
                    },
                    "audit_modules": mod_payloads,
                    "output_replay": {"recorded_output_sha256": "0" * 64, "replayed_output_sha256": "0" * 64},
                    "controlled_data_confined": True,
                },
            )
            ast_chk = next(c for c in ap_res["checks"] if c["check_id"] == "audit_solver_ast_separation")
            obs["apostolus_live_ast_audit"] = {
                "modules_audited": len(mod_payloads),
                "separation_ok": bool(ast_chk["ok"]),
                "separation_violations": ap_res["summary"]["separation_violations"],
            }

    # 2. Live read-only HTTP HEAD security header baseline check across *.risconlabs.com
    live_sites: list[dict[str, Any]] = []
    for origin in RISCON_LIVE_ORIGINS:
        entry: dict[str, Any] = {"origin": origin}
        req = urllib.request.Request(origin + "/", method="HEAD", headers={"User-Agent": "Vericull-v5-HeaderAudit/5.0"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                entry["http_status"] = int(resp.status)
        except urllib.error.HTTPError as exc:
            hdrs = {k.lower(): v for k, v in exc.headers.items()}
            entry["http_status"] = int(exc.code)
        except Exception as exc:
            entry["http_status"] = None
            entry["error"] = type(exc).__name__
            live_sites.append(entry)
            continue

        missing: list[str] = []
        if "strict-transport-security" not in hdrs:
            missing.append("strict-transport-security")
        if "content-security-policy" not in hdrs:
            missing.append("content-security-policy")
        if hdrs.get("x-content-type-options", "").lower() != "nosniff":
            missing.append("x-content-type-options")
        if "referrer-policy" not in hdrs:
            missing.append("referrer-policy")
        xfo = hdrs.get("x-frame-options", "").upper()
        csp = hdrs.get("content-security-policy", "").lower()
        if xfo not in ("DENY", "SAMEORIGIN") and "frame-ancestors" not in csp:
            missing.append("x-frame-options/frame-ancestors")
        entry["missing_baseline_headers"] = missing
        entry["baseline_compliant"] = len(missing) == 0
        live_sites.append(entry)

    obs["riscon_live_headers_baseline"] = {
        "origins_checked": len(live_sites),
        "compliant_count": sum(1 for s in live_sites if s.get("baseline_compliant") is True),
        "non_compliant_count": sum(1 for s in live_sites if s.get("baseline_compliant") is False),
        "unreachable_count": sum(1 for s in live_sites if s.get("http_status") is None),
        "sites": live_sites,
    }
    return obs


FORBIDDEN_HOST_MARKERS: tuple[str, ...] = ("/Volumes/", "/Users/", "/private/tmp", "/tmp/")
EXPECTED_PROVENANCE: dict[str, Any] = {
    "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
    "human_auditor_decision": None,
    "is_human_approval": False,
    "composite_score": "none",
}
ALLOWED_TOP_KEYS = frozenset({
    "schema",
    "generator",
    "abi_version",
    "all_deterministic_gates_passed",
    "provenance",
    "deterministic_verification",
    "ecosystem_observations",
})
REQUIRED_TOP_KEYS = ALLOWED_TOP_KEYS - {"ecosystem_observations"}
ALLOWED_ECO_KEYS = frozenset({
    "observed_on",
    "privacy_policy",
    "apostolus_live_ast_audit",
    "riscon_live_headers_baseline",
})


def _check_no_host_paths(serialized_text: str, label: str) -> None:
    for forbidden in FORBIDDEN_HOST_MARKERS:
        if forbidden in serialized_text:
            raise RuntimeError(f"OPSEC violation: forbidden host path marker {forbidden!r} in {label}")


def _verify_stored_report(stored_raw: str, stored: Any, det: dict[str, Any]) -> None:
    """Strictly validate stored Phase 20 report envelope, provenance, OPSEC paths, and re-derived observation rollups."""
    _check_no_host_paths(stored_raw, "stored phase20 report")
    if not isinstance(stored, dict):
        raise RuntimeError("stored phase20 report must be a JSON object")
    keys = set(stored.keys())
    if not REQUIRED_TOP_KEYS.issubset(keys) or not keys.issubset(ALLOWED_TOP_KEYS):
        raise RuntimeError(f"stored phase20 report unexpected top-level keys: {sorted(keys)}")
    if stored.get("schema") != "vericull.phase20-family-gates-report.v1":
        raise RuntimeError(f"stored phase20 report schema mismatch: {stored.get('schema')!r}")
    if stored.get("generator") != "tools/run_phase20_family_gates.py":
        raise RuntimeError(f"stored phase20 report generator mismatch: {stored.get('generator')!r}")
    if type(stored.get("abi_version")) is not int or stored.get("abi_version") != 500:
        raise RuntimeError(f"stored phase20 report abi_version must be integer 500, got {stored.get('abi_version')!r}")
    if stored.get("all_deterministic_gates_passed") is not True:
        raise RuntimeError("stored phase20 report all_deterministic_gates_passed must be boolean True")

    prov = stored.get("provenance")
    if not isinstance(prov, dict) or set(prov.keys()) != set(EXPECTED_PROVENANCE.keys()):
        raise RuntimeError("stored phase20 report provenance keys invalid")
    if (
        prov.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY"
        or prov.get("composite_score") != "none"
        or prov.get("human_auditor_decision") is not None
        or prov.get("is_human_approval") is not False
    ):
        raise RuntimeError("stored phase20 report violates Manifesto/governance provenance invariants")

    if K.canonical_json(stored.get("deterministic_verification")) != K.canonical_json(det):
        raise RuntimeError("stored phase20-family-gates-report.json deterministic_verification disagrees with live recomputation")

    if "ecosystem_observations" in stored:
        eco = stored["ecosystem_observations"]
        if not isinstance(eco, dict) or not set(eco.keys()).issubset(ALLOWED_ECO_KEYS):
            raise RuntimeError("stored phase20 ecosystem_observations has invalid type or unexpected keys")
        obs_on = eco.get("observed_on")
        if not isinstance(obs_on, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", obs_on):
            raise RuntimeError(f"stored phase20 ecosystem_observations.observed_on invalid: {obs_on!r}")
        try:
            datetime.strptime(obs_on, "%Y-%m-%d")
        except ValueError as exc:
            raise RuntimeError(f"stored phase20 ecosystem_observations.observed_on is not a valid calendar date: {obs_on!r}") from exc
        if eco.get("privacy_policy") != "digest_and_counts_only_no_private_source_or_host_paths":
            raise RuntimeError("stored phase20 ecosystem_observations.privacy_policy mismatch")

        if "apostolus_live_ast_audit" in eco:
            ap = eco["apostolus_live_ast_audit"]
            if (
                not isinstance(ap, dict)
                or set(ap.keys()) != {"modules_audited", "separation_ok", "separation_violations"}
                or type(ap.get("modules_audited")) is not int
                or ap["modules_audited"] != len(APOSTOLUS_AUDIT_CONTRACTS)
                or type(ap.get("separation_violations")) is not int
                or ap["separation_violations"] < 0
                or type(ap.get("separation_ok")) is not bool
                or ap["separation_ok"] is not (ap["separation_violations"] == 0)
            ):
                raise RuntimeError("stored phase20 apostolus_live_ast_audit counts/invariants inconsistent")

        if "riscon_live_headers_baseline" in eco:
            hdr = eco["riscon_live_headers_baseline"]
            if not isinstance(hdr, dict) or set(hdr.keys()) != {
                "origins_checked",
                "compliant_count",
                "non_compliant_count",
                "unreachable_count",
                "sites",
            }:
                raise RuntimeError("stored phase20 riscon_live_headers_baseline keys invalid")
            sites = hdr.get("sites")
            if not isinstance(sites, list) or not all(isinstance(s, dict) for s in sites):
                raise RuntimeError("stored phase20 riscon_live_headers_baseline.sites must be a list of objects")
            seen_origins: list[str] = []
            for idx, s in enumerate(sites):
                origin = s.get("origin")
                if not isinstance(origin, str) or origin not in RISCON_LIVE_ORIGINS:
                    raise RuntimeError(f"stored phase20 sites[{idx}].origin invalid or outside canonical origin set: {origin!r}")
                seen_origins.append(origin)
                st = s.get("http_status")
                if st is None:
                    if set(s.keys()) != {"origin", "http_status", "error"} or not isinstance(s.get("error"), str) or not s["error"].strip():
                        raise RuntimeError(f"stored phase20 unreachable sites[{idx}] schema invalid")
                else:
                    if set(s.keys()) != {"origin", "http_status", "missing_baseline_headers", "baseline_compliant"}:
                        raise RuntimeError(f"stored phase20 reachable sites[{idx}] unexpected keys: {sorted(s.keys())}")
                    if type(st) is not int or not (100 <= st <= 599):
                        raise RuntimeError(f"stored phase20 sites[{idx}] http_status must be RFC 9110 int 100..599, got {st!r}")
                    missing = s.get("missing_baseline_headers")
                    if (
                        not isinstance(missing, list)
                        or not all(isinstance(h, str) and h in BASELINE_HEADER_NAMES for h in missing)
                        or len(set(missing)) != len(missing)
                    ):
                        raise RuntimeError(f"stored phase20 sites[{idx}] missing_baseline_headers invalid: {missing!r}")
                    if type(s.get("baseline_compliant")) is not bool or s["baseline_compliant"] is not (len(missing) == 0):
                        raise RuntimeError(f"stored phase20 sites[{idx}] baseline_compliant disagrees with missing_baseline_headers")
            if len(seen_origins) != len(set(seen_origins)) or set(seen_origins) != set(RISCON_LIVE_ORIGINS):
                raise RuntimeError("stored phase20 riscon_live_headers_baseline.sites must contain each canonical RISCON origin exactly once")
            exp_origins = len(sites)
            exp_comp = sum(1 for s in sites if s.get("baseline_compliant") is True)
            exp_noncomp = sum(1 for s in sites if s.get("baseline_compliant") is False)
            exp_unreach = sum(1 for s in sites if s.get("http_status") is None)
            for k, exp in (
                ("origins_checked", exp_origins),
                ("compliant_count", exp_comp),
                ("non_compliant_count", exp_noncomp),
                ("unreachable_count", exp_unreach),
            ):
                if type(hdr.get(k)) is not int or hdr.get(k) != exp:
                    raise RuntimeError(f"stored phase20 riscon_live_headers_baseline.{k} ({hdr.get(k)!r}) disagrees with raw sites rollup ({exp})")
            if exp_comp + exp_noncomp + exp_unreach != exp_origins:
                raise RuntimeError("stored phase20 riscon_live_headers_baseline site counts do not partition origins_checked")


PINNED_PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"


def _verify_sealed_leaf_auth(stored_bytes: bytes) -> None:
    """Authenticate frozen Phase 20 report bytes (including ecosystem_observations) against Ed25519-signed v5 manifest, RFC 6962 Merkle leaf, and Epoch 20 chain."""
    rel = "public/audit/phase20-family-gates-report.json"
    file_sha = hashlib.sha256(stored_bytes).hexdigest()
    file_len = len(stored_bytes)
    leaf_h = hashlib.sha256(b"\x00" + f"{rel}\n{file_sha}\n{file_len}".encode("utf-8")).hexdigest()

    merkle_path = ROOT / "public" / "audit" / "merkle-dossier-v5.json"
    manifest_path = ROOT / "public" / "audit" / "v5-assurance-manifest.json"
    chain_path = ROOT / "public" / "audit" / "attestation-chain-v5.json"
    for req_p in (merkle_path, manifest_path, chain_path):
        if not req_p.is_file():
            raise RuntimeError(f"required v5 authentication artifact missing: {req_p.relative_to(ROOT)}")

    manifest = K.strict_json_loads(manifest_path.read_bytes().decode("utf-8"))
    if manifest.get("schema") != "vericull.assurance-manifest.v5":
        raise RuntimeError("invalid v5-assurance-manifest.json schema")
    sig_obj = manifest.get("signing")
    if not isinstance(sig_obj, dict) or str(sig_obj.get("public_key_hex", "")).lower() != PINNED_PUBLISHER_PUBKEY_HEX:
        raise RuntimeError("v5-assurance-manifest signer does not match pinned publisher key")
    payload = {k: v for k, v in manifest.items() if k != "signing"}
    canon_bytes = ("VERICULL-ASSURANCE-MANIFEST-V5\n" + K.canonical_json(payload)).encode("utf-8")
    if hashlib.sha256(canon_bytes).hexdigest() != sig_obj.get("payload_sha256"):
        raise RuntimeError("v5-assurance-manifest payload_sha256 mismatch")
    if not K.ed25519_verify(
        bytes.fromhex(PINNED_PUBLISHER_PUBKEY_HEX),
        canon_bytes,
        bytes.fromhex(str(sig_obj.get("ed25519_signature_hex", ""))),
    ):
        raise RuntimeError("v5-assurance-manifest Ed25519 signature verification failed")

    merkle = K.strict_json_loads(merkle_path.read_bytes().decode("utf-8"))
    leaves = merkle.get("leaves")
    if not isinstance(leaves, list):
        raise RuntimeError("merkle-dossier-v5.json missing leaves array")
    entry = next((x for x in leaves if isinstance(x, dict) and x.get("path") == rel), None)
    if entry is None:
        raise RuntimeError(f"merkle-dossier-v5.json missing leaf for {rel}")
    if entry.get("sha256") != file_sha or entry.get("bytes") != file_len or entry.get("leaf_hash") != leaf_h:
        raise RuntimeError(f"stored {rel} disagrees with authenticated v5 Merkle leaf")
    audit_path = entry.get("audit_path")
    if not isinstance(audit_path, list) or not audit_path:
        raise RuntimeError(f"merkle-dossier-v5.json missing RFC 6962 audit_path for {rel}")
    cur = bytes.fromhex(leaf_h)
    for step in audit_path:
        side = step.get("side")
        sib = bytes.fromhex(step.get("hash", ""))
        if side == "left":
            cur = hashlib.sha256(b"\x01" + sib + cur).digest()
        elif side == "right":
            cur = hashlib.sha256(b"\x01" + cur + sib).digest()
        else:
            raise RuntimeError(f"invalid audit_path side: {side!r}")
    merkle_root = merkle.get("merkle_root_sha256")
    if cur.hex() != merkle_root:
        raise RuntimeError(f"RFC 6962 audit_path root mismatch for {rel}: {cur.hex()} != {merkle_root}")

    mart = (manifest.get("artifacts") or {}).get(rel) or {}
    if mart.get("sha256") != file_sha or mart.get("bytes") != file_len:
        raise RuntimeError(f"stored {rel} disagrees with v5-assurance-manifest.json artifact pin")
    if manifest.get("v5_merkle_root_sha256") != merkle_root:
        raise RuntimeError("v5-assurance-manifest.json v5_merkle_root_sha256 disagrees with merkle-dossier-v5.json")

    chain = K.strict_json_loads(chain_path.read_bytes().decode("utf-8"))
    ep20 = next((e for e in (chain.get("entries") or []) if isinstance(e, dict) and e.get("epoch_id") == "P20-FAMILY-GATES-V5"), None)
    if ep20 is None:
        raise RuntimeError("attestation-chain-v5.json missing P20-FAMILY-GATES-V5 epoch")
    cart = (ep20.get("artifacts") or {}).get(rel) or {}
    if cart.get("sha256") != file_sha or cart.get("bytes") != file_len:
        raise RuntimeError(f"stored {rel} disagrees with attestation-chain-v5.json Epoch 20 artifact pin")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run and verify Vericull Phase 20 family gates & calc-gate")
    ap.add_argument("--write", action="store_true", help="Write public/audit/phase20-family-gates-report.json")
    ap.add_argument("--verify", action="store_true", help="Verify deterministic parity and stored report integrity")
    ap.add_argument("--with-ecosystem", action="store_true", help="Include read-only local ecosystem + live header observations when writing")
    args = ap.parse_args()

    calc_pl, fam_pls = build_reference_payloads()
    det = verify_js_parity(calc_pl, fam_pls)

    existing_obs: dict[str, Any] | None = None
    if REPORT_PATH.is_file():
        stored_existing = K.strict_json_loads(REPORT_PATH.read_bytes().decode("utf-8"))
        if isinstance(stored_existing, dict) and isinstance(stored_existing.get("ecosystem_observations"), dict):
            existing_obs = stored_existing["ecosystem_observations"]

    eco_obs = collect_ecosystem_observations() if args.with_ecosystem else existing_obs
    report: dict[str, Any] = {
        "schema": "vericull.phase20-family-gates-report.v1",
        "generator": "tools/run_phase20_family_gates.py",
        "abi_version": 500,
        "all_deterministic_gates_passed": True,
        "provenance": dict(EXPECTED_PROVENANCE),
        "deterministic_verification": det,
    }
    if eco_obs is not None:
        report["ecosystem_observations"] = eco_obs

    # Enforce zero host path leakage in serialized report
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    _check_no_host_paths(rendered, "rendered phase20 report")

    if args.write:
        REPORT_PATH.write_text(rendered, encoding="utf-8")

    eco_auth = "UNVERIFIED"
    if args.verify:
        stored_bytes = REPORT_PATH.read_bytes()
        stored_raw = stored_bytes.decode("utf-8")
        stored = K.strict_json_loads(stored_raw)
        _verify_stored_report(stored_raw, stored, det)
        if not args.write:
            _verify_sealed_leaf_auth(stored_bytes)
            eco_auth = "MERKLE_LEAF_MANIFEST_AND_CHAIN_AUTHENTICATED"
        else:
            eco_auth = "WRITTEN_UNSEALED_STRUCTURAL_ONLY"

    print(
        json.dumps(
            {
                "phase20": "PASS",
                "family_gates_verified": len(det["family_gates"]),
                "calc_gate_native_parity": det["calc_gate"]["native_c11_parity"],
                "written": bool(args.write),
                "verified": bool(args.verify),
                "ecosystem_observations_auth": eco_auth,
                "report": str(REPORT_PATH.relative_to(ROOT)),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
