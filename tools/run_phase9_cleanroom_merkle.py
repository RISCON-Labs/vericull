#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 9: Spec-Only Clean-Room ISO C11 Independent Verifier & RFC 6962 Binary SHA-256 Merkle Dossier.

Builds and verifies two air-gapped cryptographic & cross-family assurance artifacts:
  1. `public/audit/merkle-dossier.json` (`vericull.merkle-dossier.v1`):
     RFC 6962 Section 2.1 binary SHA-256 Merkle transparency tree over 42 sorted non-circular
     repository artifacts (bound Phase 1–16 assurance, corpus, release, SBOM, and WASM artifacts
     plus core engine, GBDT model, and trust-anchor sources; excludes the five top-level seals for
     strict acyclicity). Uses domain-separated path-bound leaf preimages
     `0x00 || UTF8(rel_path) || 0x00 || raw_bytes`, domain-separated internal nodes
     `0x01 || left_32B || right_32B`, and exact largest-power-of-two split `k < n` (preventing
     CVE-2012-2459 odd-leaf duplication and second-preimage / path-swap forgeries), with a
     complete offline inclusion proof for every leaf.
  2. `public/audit/phase9-cleanroom-merkle-report.json` (`vericull.phase9-cleanroom-merkle.v1`):
     Verifies clean-room source isolation statically and via sanitized-environment compiler
     preprocessor dependency inspection (`cc -std=c11 -pedantic-errors -MM / -M`, zero user/repo
     headers), compiles `tools/cleanroom_spec_verifier.c`, and cross-verifies it live against
     fresh C++17 rebuild, checked-in Darwin dylib (fail-closed on Darwin), Python (`vericull.core`),
     and Node.js (`public/scripts/verifier-core.js`) across:
       - 6 external FNV-1a64 + SplitMix64 reference vectors (`O3`),
       - 124 binary32 Wilson 95% CI & quorum pairs (14 external `O2` checked directly against
         O2 `expected_quorum` and `exact_lower`/`exact_upper` within `2e-6` + all 110 binary32 vs
         exact rational disagreement pairs from `formal-verification-report.json`),
       - 77 full adjudication cases (all 5 signed ABI 401 `forensic-dossiers.json` records +
         all 72 pre-committed ABI 402 `S-PUB` cases), comparing verdict, router action, highest
         stage, effective quorum, S3/S4 quorums (across all 5 runtimes including JS), Wilson
         CI95 lower/upper bits, GBDT probability bits, and 64-bit VCVD seal,
       - 6 malformed VC-R02 / R3-15 GBDT tree admission rejections,
       - 4 live negative controls (`NC-P9-1..4`, re-executed during both build and `--verify`).

Fail-closed pre-execution authentication (`--verify`):
  - Before importing, compiling, dlopening, or executing ANY file from `DEFAULT_ROOT` or `--repo-root`,
    `--verify` acquires `merkle-dossier.json` and `phase9-cleanroom-merkle-report.json` bytes once,
    authenticates `public/audit/assurance-manifest.json` (including exact top-level and `signing` schema
    parity with `sign_assurance_manifest.py`) using its own self-contained pure-stdlib VC-R02 safe-integer
    profile of RFC 8785 JCS (`|n| <= 2^53 - 1`) + RFC 8032 Ed25519 verifier and embedded publisher pin
    (or explicit `--pin`), parses strict JSON strictly from those exact authenticated immutable `bytes`,
    verifies all 42 Merkle leaves into an in-memory authenticated blob map, checks `native/vericull-gbdt-v4.json`
    against `public/releases/manifest.json` `gbdt_model_sha256`, checks Darwin dylib vs `binary-facts.json`,
    checks `tools/eval_phase9_js.mjs` SHA-256, validates the report structure and canonical
    `scope_boundary`, and returns immediately with `executions_started: 0` on ANY error (including I/O
    permission failures, exiting with code 1). Phase 2 executes strictly from the in-memory authenticated
    blobs inside isolated temp directories with compiler `TMPDIR` confined inside the verifier's own
    temporary build directory (eliminating sibling header shadowing, `.pyc` cache execution, TOCTOU, and
    out-of-sandbox compiler temp writes).

Usage:
    python3 -I -B tools/run_phase9_cleanroom_merkle.py [--repo-root PATH] [--no-js]
    python3 -I -B tools/run_phase9_cleanroom_merkle.py --verify [--repo-root PATH] [--pin PATH] [--no-js] [--allow-unsigned-worktree]
    python3 -I -B tools/run_phase9_cleanroom_merkle.py --verify-merkle-only [--repo-root PATH]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import ctypes
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import tempfile
import types
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

CLEANROOM_C_REL = "tools/cleanroom_spec_verifier.c"
JS_EVAL_REL = "tools/eval_phase9_js.mjs"
VERIFIER_CORE_JS_REL = "public/scripts/verifier-core.js"
PY_CORE_REL = "vericull/core.py"
MERKLE_REL = "public/audit/merkle-dossier.json"
REPORT_REL = "public/audit/phase9-cleanroom-merkle-report.json"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
PIN_REL = "tools/release-publisher-pin.json"
BINARY_FACTS_REL = "public/audit/binary-facts.json"
MANIFEST_REL = "public/releases/manifest.json"

ORACLES_REL = "data/standards/external-security-oracles.v1.json"
FORMAL_REL = "public/audit/formal-verification-report.json"
DOSSIERS_REL = "public/data/forensic-dossiers.json"
SPUB_REL = "corpus/spub-cwe-owasp-juliet-cve.v1.json"
MODEL_REL = "native/vericull-gbdt-v4.json"
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
DYLIB_REL = "public/audit/libvericull_core.dylib"
NATIVE_SOURCE_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'

MERKLE_SCHEMA = "vericull.merkle-dossier.v1"
REPORT_SCHEMA = "vericull.phase9-cleanroom-merkle.v1"
ASSURANCE_MANIFEST_SCHEMA = "vericull.assurance-manifest.v1"
ASSURANCE_MANIFEST_DOMAIN = "VERICULL-ASSURANCE-MANIFEST-V1"
GENERATED_ON = "2026-11-26"

MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."
MANIFESTO_AUTHOR = "Byung Chul (Alex) Lee, Founder, RISCON Labs"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")

HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
HEX16_RE = re.compile(r"\A0x[0-9a-f]{16}\Z")
HEX8_RE = re.compile(r"\A0x[0-9a-f]{8}\Z")

EMBEDDED_PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
EMBEDDED_PUBLISHER_FPR_HEX = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"
EXPECTED_NATIVE_SOURCE_SHA256 = "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01"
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


def _safe_read_file(path: Path, label: str) -> tuple[bytes | None, str | None]:
    """Read a regular file safely, catching OSError on BOTH stat/is_file() (needed on Python 3.13
    when metadata access is denied) and read_bytes() so CLI verification always emits exit-1 JSON."""
    try:
        if not path.is_file():
            return None, f"missing on disk: {label}"
        return path.read_bytes(), None
    except OSError as exc:
        return None, f"unreadable on disk ({label}): {exc}"


def _sanitized_build_env(cc_tmp: Path) -> dict[str, str]:
    """Build a minimal compiler environment keeping PATH strict and confining compiler
    temporary files (TMPDIR) inside the verifier's own isolated temp directory."""
    cc_tmp.mkdir(parents=True, exist_ok=True)
    return {
        "PATH": "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin",
        "TMPDIR": str(cc_tmp),
    }

ALLOWED_C11_HEADERS: tuple[str, ...] = (
    "errno.h",
    "math.h",
    "stdint.h",
    "stdio.h",
    "stdlib.h",
    "string.h",
)
FORBIDDEN_CLEANROOM_REFS: tuple[str, ...] = (
    "vericull_core.h",
    "vericull_core.cpp",
    "verifier-core.js",
    "vericull/core.py",
    "include/",
    "native/",
)
CLEANROOM_COMPILER_FLAGS: tuple[str, ...] = (
    "-std=c11",
    "-pedantic-errors",
    "-O2",
    "-ffp-contract=off",
    "-Wall",
    "-Wextra",
    "-Werror",
)

# Strictly acyclic 42-leaf Merkle set: 33 non-circular bound artifacts (excluding
# h00-audit-report.json, assurance-manifest.json, merkle-dossier.json,
# phase9-cleanroom-merkle-report.json, and attestation-chain.json) + 9 core engine,
# GBDT model, freestanding WASM32 source/runner, and trust-anchor files.
MERKLE_LEAVES: tuple[str, ...] = tuple(sorted((
    "corpus/adversarial-redteam-512.v1.json",
    "corpus/spub-cwe-owasp-juliet-cve.v1.json",
    "data/standards/external-security-oracles.v1.json",
    "docs/audit/ASSURANCE-DOSSIER.md",
    "docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md",
    "docs/audit/VVA-REPORT.md",
    "docs/audit/integration-contract.json",
    "include/vericull_core.h",
    "native/vericull-gbdt-v4.json",
    "native/vericull_core.cpp",
    "public/audit/adversarial-benchmark-report.json",
    "public/audit/assurance-matrix.json",
    "public/audit/audit-defect-ledger.json",
    "public/audit/binary-facts.json",
    "public/audit/cloud-runs.json",
    "public/audit/external-oracles-report.json",
    "public/audit/formal-verification-report.json",
    "public/audit/oracle-neg-controls.json",
    "public/audit/phase5-calibration-report.json",
    "public/audit/phase6-formal-vva-report.json",
    "public/audit/phase7-spub-report.json",
    "public/audit/phase8-minimax-report.json",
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
    "public/scripts/verifier-core.js",
    "tools/cleanroom_spec_verifier.c",
    "tools/eval_phase14_wasm.mjs",
    "tools/release-publisher-pin.json",
    "tools/vericull_zero_cap_wasm.c",
    "vericull/core.py",
)))

CANONICAL_FULL_RUNTIMES: tuple[str, ...] = (
    "cleanroom_c11",
    "js",
    "native_checked_in",
    "native_fresh_build",
    "python",
)

EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P9-1-cleanroom-c11-salt-mutant",
    "NC-P9-2-cleanroom-repo-header-injection",
    "NC-P9-3-merkle-leaf-and-proof-tamper",
    "NC-P9-4-merkle-second-preimage-and-path-swap",
)

EXPECTED_VCR02_IDS: tuple[str, ...] = (
    "VCR02-CYCLE",
    "VCR02-SHARED-DAG",
    "VCR02-DISCONNECTED-UNREACHABLE",
    "VCR02-OOB-FEATURE",
    "VCR02-NONFINITE-WEIGHT",
    "VCR02-ZERO-NODES",
)

EXPECTED_FNV_IDS: tuple[str, ...] = (
    "FNV1A64-FOOBAR",
    "FNV1A64-ALPHA",
    "FNV1A64-BETA",
)

EXPECTED_SPLITMIX_IDS: tuple[str, ...] = (
    "SM64-0",
    "SM64-1",
    "SM64-SEQ",
)

CANONICAL_SCOPE_BOUNDARY_BASE: dict[str, Any] = {
    "cleanroom_implemented_components": [
        "IETF FNV-1a 64-bit hash (draft-eastlake-fnv)",
        "Steele-Lea-Flood SplitMix64 mixer (OOPSLA 2014)",
        "IEEE-754 binary32 Wilson 95% confidence interval and quorum gate (z = 1.959964f)",
        "64-tree binary32 GBDT evaluator with VC-R02 / R3-15 DAG, reachability, and finite admission plus 0.30f/0.70f router",
        "ABI 401/402 stage-evidence verdict state machine and 5-round SplitMix64 VCVD provenance seal",
    ],
    "driver_supplied_upstream_inputs": [
        "7-mode source lexical sweep outputs (claims_passed, failed_claim_index, ambiguous, pos_anchor, static_polarity_ok, sweep_digest)",
        "VCSF-36 36-element binary32 feature vector",
        "VCPC BM25 pattern recall best_pattern_index",
    ],
    "cross_checked_three_runtime_inputs": [
        "sweep_digest",
        "claims_passed",
        "failed_claim_index",
        "best_pattern_index",
        "lexer_ambiguous (ABI 402)",
    ],
    "cross_checked_python_vs_js_inputs": [
        "VCSF-36 36-element binary32 feature vector (native C++17 ABI has no built-in feature extractor; Python and JS extract independently and match bit-exact across all 77 cases when JS is enabled)",
        "positive_anchor_ok flag (independently compared Python vs JS; native C++17 enforces internally inside adjudicate_impl)",
        "static_invariant_polarity_ok flag (independently compared Python vs JS; native C++17 enforces internally inside adjudicate_impl)",
    ],
    "statement": (
        "Clean-room ISO C11 verifier is compiled in a sanitized environment (-std=c11 -pedantic-errors, "
        "zero repository headers, verified via compiler -MM/-M dependency inspection) and independently "
        "verifies all mathematical, tree-admission, verdict-state-machine, and seal contracts from "
        "published specification alone. It does not re-implement the 7-mode source lexer, VCSF-36 feature "
        "extractor, or VCPC BM25 recall. Upstream sweep_digest, claims_passed, failed_claim_index, "
        "best_pattern_index, and lexer_ambiguous are independently cross-checked across native C++17, "
        "Python, and JS (0 divergences); VCSF-36 36-element features, positive_anchor_ok, and "
        "static_invariant_polarity_ok are independently cross-checked bit-exact between Python and JS "
        "(0 divergences when JS is enabled) because native C++17 ABI receives features from the driver "
        "and computes anchor/polarity flags internally."
    ),
}

EXPECTED_MERKLE_TOP_KEYS: frozenset[str] = frozenset({
    "accreditation_status",
    "algorithm",
    "composite_score",
    "cve_2012_2459_odd_leaf_duplication_prevented",
    "field_exploit_execution",
    "generated_on",
    "human_auditor_decision",
    "leaf_count",
    "leaf_domain_formula",
    "leaves",
    "machine_gate_verdict",
    "manifesto_anchor",
    "merkle_root_sha256",
    "native_source_sha256",
    "native_source_sha256_formula",
    "node_domain_formula",
    "schema",
    "split_rule",
})

EXPECTED_MERKLE_LEAF_KEYS: frozenset[str] = frozenset({
    "audit_path",
    "bytes",
    "file_sha256",
    "index",
    "leaf_sha256",
    "path",
})

EXPECTED_MERKLE_STEP_KEYS: frozenset[str] = frozenset({"hash", "side"})

EXPECTED_REPORT_TOP_KEYS: frozenset[str] = frozenset({
    "accreditation_status",
    "adjudication_parity",
    "cleanroom_source",
    "composite_score",
    "field_exploit_execution",
    "fnv1a64_and_splitmix64",
    "generated_on",
    "human_auditor_decision",
    "machine_gate_verdict",
    "manifesto_anchor",
    "merkle_transparency_dossier",
    "native_source_sha256",
    "native_source_sha256_formula",
    "negative_controls",
    "runtimes_executed",
    "schema",
    "scope_boundary",
    "summary",
    "vcr02_malformed_tree_rejections",
    "wilson_binary32",
})

EXPECTED_CLEANROOM_SRC_KEYS: frozenset[str] = frozenset({
    "allowed_headers",
    "bytes",
    "compiler_flags",
    "compiler_m_repo_deps_count",
    "compiler_mm_user_headers_count",
    "isolation_verified",
    "js_adapter_path",
    "js_adapter_sha256",
    "observed_headers",
    "path",
    "pedantic_c11_verified",
    "repo_headers_count",
    "sanitized_env_build",
    "sha256",
})

EXPECTED_SCOPE_KEYS: frozenset[str] = frozenset({
    "cleanroom_implemented_components",
    "cross_checked_python_vs_js_inputs",
    "cross_checked_three_runtime_inputs",
    "driver_supplied_upstream_inputs",
    "python_vs_js_feature_flag_divergences",
    "statement",
    "three_runtime_upstream_divergences",
})

EXPECTED_FNV_SECTION_KEYS: frozenset[str] = frozenset({
    "divergences",
    "fnv1a64_vectors",
    "splitmix64_vectors",
    "vectors_checked",
})

EXPECTED_WILSON_SECTION_KEYS: frozenset[str] = frozenset({
    "all_pairs_max_ulp",
    "cleanroom_vs_native_max_ulp",
    "disagreement_pairs_count",
    "disagreement_pairs_sha256",
    "external_o2_count",
    "external_o2_max_abs_delta",
    "external_o2_quorum_matches",
    "external_o2_quorum_mismatches",
    "external_o2_tolerance_abs",
    "native_fresh_vs_python_max_ulp",
    "pairs_checked",
    "quorum_divergences",
    "sample_rows",
    "wilson_rows_sha256",
})

EXPECTED_ADJ_SECTION_KEYS: frozenset[str] = frozenset({
    "all_pairs_max_ulp",
    "aux_output_divergences",
    "case_digest_sha256",
    "cases",
    "cases_checked",
    "cleanroom_vs_native_max_ulp",
    "decision_divergences",
    "dossiers_abi401_count",
    "native_fresh_vs_python_max_ulp",
    "seal_divergences",
    "spub_abi402_count",
})

EXPECTED_ADJ_ROW_KEYS: frozenset[str] = frozenset({
    "abi_mode",
    "all_pairs_ulp",
    "case_id",
    "cleanroom_prob_hex",
    "cleanroom_seal_hex",
    "cleanroom_vs_native_ulp",
    "eff_quorum",
    "highest_stage",
    "js_prob_hex",
    "js_seal_hex",
    "native_fresh_prob_hex",
    "native_fresh_seal_hex",
    "native_fresh_vs_python_ulp",
    "python_prob_hex",
    "python_seal_hex",
    "router_action",
    "s3_quorum",
    "s4_quorum",
    "verdict",
    "wilson_hi_hex",
    "wilson_lo_hex",
})

EXPECTED_VCR02_SECTION_KEYS: frozenset[str] = frozenset({
    "all_rejected",
    "cases",
    "cases_checked",
})

EXPECTED_VCR02_ROW_KEYS: frozenset[str] = frozenset({
    "cleanroom_rejected",
    "description",
    "id",
    "js_rejected",
    "native_checked_in_rejected",
    "native_fresh_rejected",
    "python_rejected",
})

EXPECTED_MERKLE_SUMMARY_KEYS: frozenset[str] = frozenset({
    "algorithm",
    "cve_2012_2459_odd_leaf_duplication_prevented",
    "inclusion_proofs_verified",
    "leaf_domain_formula",
    "merkle_root_sha256",
    "node_domain_formula",
    "path",
    "sha256",
    "tree_size",
})

EXPECTED_NC_KEYS: frozenset[str] = frozenset({
    "caught",
    "detail",
    "expected_errors",
    "id",
    "observed_errors",
})

EXPECTED_SUMMARY_KEYS: frozenset[str] = frozenset({
    "adjudication_aux_output_divergences",
    "adjudication_cases_checked",
    "adjudication_decision_divergences",
    "adjudication_seal_divergences",
    "cleanroom_isolation_verified",
    "fnv_splitmix_divergences",
    "fnv_splitmix_vectors_checked",
    "merkle_inclusion_proofs_verified",
    "merkle_leaves",
    "negative_controls_caught",
    "negative_controls_total",
    "vcr02_malformed_models_rejected",
    "vcr02_malformed_models_total",
    "wilson_external_o2_quorum_matches",
    "wilson_pairs_checked",
    "wilson_quorum_divergences",
})

MAXN, MAXC, NFEAT = 32, 32, 36
VERDICTS = ("CULLED_CLAIM", "QUARANTINED_HOLD", "STATIC_INVARIANT", "FLAKY_FAULT", "DETERMINISTIC_IMPACT")
ACTIONS = ("ACTION_CULL", "ACTION_QUARANTINE", "ACTION_ESCALATE")


class Phase9Error(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Strict JSON, Type-Exact Equality, Float32 Bit & Hygiene Utilities
# ---------------------------------------------------------------------------
def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise Phase9Error(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _no_nonfinite(tok: str) -> Any:
    raise Phase9Error(f"non-finite JSON constant {tok!r}")


def _finite_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise Phase9Error(f"non-finite JSON float {tok!r}")
    return val


def load_json_strict_bytes(raw: bytes) -> Any:
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_dup_keys,
        parse_constant=_no_nonfinite,
        parse_float=_finite_float,
    )


def load_json_strict(path: Path) -> Any:
    return load_json_strict_bytes(path.read_bytes())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def combined_native_source_sha256(root: Path) -> str:
    return sha256_bytes((root / HEADER_REL).read_bytes() + b"\n" + (root / SOURCE_REL).read_bytes())


def is_exact_int(v: Any) -> bool:
    return type(v) is int


def is_exact_bool(v: Any) -> bool:
    return type(v) is bool


def is_finite_number(v: Any) -> bool:
    if type(v) is float:
        return math.isfinite(v)
    if type(v) is int:
        try:
            return math.isfinite(float(v))
        except OverflowError:
            return False
    return False


def exact_eq(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(exact_eq(a[k], b[k]) for k in a)
    if isinstance(a, list):
        if len(a) != len(b):
            return False
        return all(exact_eq(x, y) for x, y in zip(a, b))
    return a == b


def is_hex64(v: Any) -> bool:
    return isinstance(v, str) and bool(HEX64_RE.match(v))


def is_hex16(v: Any) -> bool:
    return isinstance(v, str) and bool(HEX16_RE.match(v))


def is_hex8(v: Any) -> bool:
    return isinstance(v, str) and bool(HEX8_RE.match(v))


def f32_to_hex(val: float) -> str:
    return f"0x{struct.unpack('<I', struct.pack('<f', float(val)))[0]:08x}"


def _f32_from_bits_hex(h: str) -> float:
    return struct.unpack("<f", struct.pack("<I", int(h, 16) & 0xFFFFFFFF))[0]


def f32_ulp_delta_hex(h1: str, h2: str) -> int:
    u1 = int(h1, 16) & 0xFFFFFFFF
    u2 = int(h2, 16) & 0xFFFFFFFF

    def _ordered(u: int) -> int:
        if u & 0x80000000:
            return 0x80000000 - (u & 0x7FFFFFFF)
        return 0x80000000 + u

    return abs(_ordered(u1) - _ordered(u2))


def check_decoded_clean(obj: Any, label: str = "document") -> list[str]:
    errs: list[str] = []
    if isinstance(obj, str):
        for mark in FORBIDDEN_PATH_MARKS:
            if mark in obj:
                errs.append(f"{label} contains forbidden host path marker {mark!r}")
        if "\u2013" in obj or "\u2014" in obj:
            errs.append(f"{label} contains forbidden em/en dash")
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj):
            errs.append(f"{label} contains unpaired UTF-16 surrogate code point")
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


# ---------------------------------------------------------------------------
# Self-Contained Pure-Stdlib VC-R02 Safe-Integer Profile of RFC 8785 JCS +
# RFC 8032 Ed25519 Verification (Zero target-tree or DEFAULT_ROOT code execution in Phase 1, P9-01)
# ---------------------------------------------------------------------------
EXPECTED_MANIFEST_SIGNING_KEYS: frozenset[str] = frozenset({
    "algorithm",
    "domain",
    "ed25519_signature_hex",
    "key_scope",
    "payload_sha256",
    "public_key_fingerprint_sha256",
    "public_key_hex",
    "signature_tier",
})
_JCS_CTRL_ESCAPES: dict[int, str] = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _jcs_escape_str(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        esc = _JCS_CTRL_ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif 0xD800 <= cp <= 0xDFFF:
            raise ValueError("VC-R02 violation: lone surrogate in canonical JSON string")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_float(v: float) -> str:
    if not math.isfinite(v):
        raise ValueError("VC-R02 violation: non-finite number in canonical JSON")
    if v == 0.0:
        return "0"
    sign = "-" if v < 0.0 else ""
    s = repr(abs(v))
    if "e" in s or "E" in s:
        mant, exp_part = s.lower().split("e", 1)
        exp10 = int(exp_part)
    else:
        mant = s
        exp10 = 0
    if "." in mant:
        int_p, frac_p = mant.split(".", 1)
        digits = (int_p + frac_p).lstrip("0")
        scale = exp10 - len(frac_p)
    else:
        digits = mant.lstrip("0")
        scale = exp10
    while len(digits) > 1 and digits.endswith("0"):
        digits = digits[:-1]
        scale += 1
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
        exp_val = n - 1
        exp_str = f"+{exp_val}" if exp_val >= 0 else f"{exp_val}"
        body = f"{lead}e{exp_str}"
    return sign + body


def _canonical_json(obj: Any) -> str:
    """VC-R02 safe-integer profile of RFC 8785 JCS: canonicalizes JSON per RFC 8785 while
    enforcing Vericull's VC-R02 input guard rejecting integers and integral floats with
    |n| > 2^53 - 1 and lone UTF-16 surrogates (matching vericull/core.py:canonical_json)."""
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if type(obj) is int:
        if -9007199254740991 <= obj <= 9007199254740991:
            return str(obj)
        raise ValueError("VC-R02 violation: integer exceeds IEEE-754 safe range")
    if type(obj) is float:
        if math.isfinite(obj) and obj.is_integer() and abs(obj) > 9007199254740991:
            raise ValueError("VC-R02 violation: integer exceeds IEEE-754 safe range")
        return _jcs_format_float(obj)
    if isinstance(obj, str):
        return _jcs_escape_str(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_canonical_json(x) for x in obj) + "]"
    if isinstance(obj, dict):
        for k in obj:
            if not isinstance(k, str):
                raise TypeError(f"VC-R02 violation: canonical JSON keys must be str, got {type(k).__name__}")
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_jcs_escape_str(k) + ":" + _canonical_json(v) for k, v in items) + "}"
    raise TypeError(f"Unsupported type in canonical JSON: {type(obj).__name__}")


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
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return (e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P


def _ed_mul(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    res = _ED_NEUTRAL
    cur = pt
    while scalar > 0:
        if scalar & 1:
            res = _ed_add(res, cur)
        cur = _ed_add(cur, cur)
        scalar >>= 1
    return res


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    xp = (x * zi) % _ED_P
    yp = (y * zi) % _ED_P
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
    u = (y2 - 1) % _ED_P
    v = (_ED_D * y2 + 1) % _ED_P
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
    if _ed_encode(pt) != b:
        return None
    return pt


def _ed_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _ED_P == 0) and ((y1 * z2 - y2 * z1) % _ED_P == 0)


def _ed25519_verify(pub_bytes: bytes, msg: bytes, sig_bytes: bytes) -> bool:
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    a_pt = _ed_decode(pub_bytes)
    r_pt = _ed_decode(sig_bytes[:32])
    if a_pt is None or r_pt is None:
        return False
    if _ed_eq(_ed_mul(a_pt, 8), _ED_NEUTRAL) or _ed_eq(_ed_mul(r_pt, 8), _ED_NEUTRAL):
        return False
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig_bytes[:32] + pub_bytes + msg).digest(), "little") % _ED_L
    lhs = _ed_mul(_ED_BASE, 8 * s)
    rhs = _ed_mul(_ed_add(r_pt, _ed_mul(a_pt, k)), 8)
    return _ed_eq(lhs, rhs)


def load_module_from_bytes(module_name: str, src_bytes: bytes, label: str) -> Any:
    """Compile and execute authenticated UTF-8 Python source bytes directly in memory,
    bypassing SourceFileLoader and any existing __pycache__ .pyc bytecode cache (P9-01)."""
    mod = types.ModuleType(module_name)
    mod.__file__ = label
    code = compile(src_bytes.decode("utf-8"), label, "exec")
    exec(code, mod.__dict__)
    return mod


def verify_signed_manifest_external(
    root: Path,
    pin_path: Path | None = None,
    *,
    in_memory_files: dict[str, bytes] | None = None,
    check_rels: tuple[str, ...] = (MERKLE_REL, REPORT_REL, BINARY_FACTS_REL, MANIFEST_REL),
) -> tuple[list[str], dict[str, Any] | None]:
    """Authenticate root/public/audit/assurance-manifest.json (strictly matching
    sign_assurance_manifest.py's exact top-level, signing, native_source_sha256, and
    bound-artifacts schema) using self-contained pure-stdlib VC-R02 safe-integer RFC 8785 JCS
    + RFC 8032 Ed25519 verification and either the embedded publisher pin (default) or an
    explicit external --pin JSON. Executes ZERO files from DEFAULT_ROOT or root (P9-01)."""
    errs: list[str] = []
    if in_memory_files is not None:
        if not isinstance(in_memory_files, dict):
            return [f"{ASSURANCE_MANIFEST_REL} in_memory_files must be a dict of str -> immutable bytes"], None
        for k, v in in_memory_files.items():
            if not isinstance(k, str) or type(v) is not bytes:
                return [f"{ASSURANCE_MANIFEST_REL} in-memory payload for {k!r} must be immutable bytes"], None
    try:
        if pin_path is None:
            pub_hex = EMBEDDED_PUBLISHER_PUBKEY_HEX
            fpr_hex = EMBEDDED_PUBLISHER_FPR_HEX
        else:
            pin_raw, pin_err = _safe_read_file(pin_path, str(pin_path.name))
            if pin_err is not None or pin_raw is None:
                return [f"external publisher pin load failed: {pin_err}"], None
            pin_doc = load_json_strict_bytes(pin_raw)
            if not isinstance(pin_doc, dict):
                return ["external publisher pin must be a JSON object"], None
            pub_hex = str(pin_doc.get("ed25519_public_key_hex", "")).strip().lower()
            fpr_hex = str(pin_doc.get("ed25519_public_key_fingerprint_sha256", "")).strip().lower()
        if not is_hex64(pub_hex) or not is_hex64(fpr_hex):
            return ["external publisher pin carries invalid key or fingerprint"], None
        pub32 = bytes.fromhex(pub_hex)
        if sha256_bytes(pub32) != fpr_hex:
            return ["external publisher pin fingerprint does not match public key"], None
    except Exception as exc:
        return [f"external publisher pin load failed: {exc}"], None

    manifest_raw, manifest_err = _safe_read_file(root / ASSURANCE_MANIFEST_REL, ASSURANCE_MANIFEST_REL)
    if manifest_err is not None or manifest_raw is None:
        return [f"{ASSURANCE_MANIFEST_REL} {manifest_err}"], None
    try:
        doc = load_json_strict_bytes(manifest_raw)
    except Exception as exc:
        return [f"invalid {ASSURANCE_MANIFEST_REL}: {exc}"], None
    if not isinstance(doc, dict):
        return [f"{ASSURANCE_MANIFEST_REL} root must be a JSON object"], None

    payload_keys = (
        "accreditation_status",
        "artifacts",
        "composite_score",
        "field_exploit_execution",
        "generated_on",
        "human_auditor_decision",
        "machine_gate_verdict",
        "manifesto_anchor",
        "native_source_sha256",
        "native_source_sha256_formula",
        "schema",
    )
    expected_top_keys = set(payload_keys) | {"signing"}
    if set(doc.keys()) != expected_top_keys:
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected top-level keys: {sorted(set(doc.keys()) ^ expected_top_keys)}")

    if doc.get("schema") != ASSURANCE_MANIFEST_SCHEMA:
        errs.append(f"{ASSURANCE_MANIFEST_REL} schema mismatch")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY":
        errs.append(f"{ASSURANCE_MANIFEST_REL} accreditation_status must be NOT_ACCREDITED_DRY_LAB_ONLY")
    if doc.get("composite_score") != "none" or doc.get("human_auditor_decision") is not None:
        errs.append(f"{ASSURANCE_MANIFEST_REL} composite_score must be 'none' and human_auditor_decision must be null")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append(f"{ASSURANCE_MANIFEST_REL} machine_gate_verdict must be REQUIRES_HUMAN_AUDIT")
    if not is_exact_int(doc.get("field_exploit_execution")) or doc.get("field_exploit_execution") != 0:
        errs.append(f"{ASSURANCE_MANIFEST_REL} field_exploit_execution must be integer 0")
    if doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append(f"{ASSURANCE_MANIFEST_REL} native_source_sha256 mismatch")
    if doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append(f"{ASSURANCE_MANIFEST_REL} native_source_sha256_formula mismatch")
    anchor = doc.get("manifesto_anchor")
    if not isinstance(anchor, dict) or anchor.get("ko") != MANIFESTO_KO or anchor.get("en") != MANIFESTO_EN:
        errs.append(f"{ASSURANCE_MANIFEST_REL} manifesto_anchor mismatch")

    signing = doc.get("signing")
    if not isinstance(signing, dict):
        return errs + [f"{ASSURANCE_MANIFEST_REL} missing signing block"], None
    if set(signing.keys()) != EXPECTED_MANIFEST_SIGNING_KEYS:
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected signing keys: {sorted(set(signing.keys()) ^ EXPECTED_MANIFEST_SIGNING_KEYS)}")
    if signing.get("signature_tier") != "SIGNED_RELEASE_KEY" or signing.get("key_scope") != "configured_signer":
        errs.append(f"{ASSURANCE_MANIFEST_REL} must carry SIGNED_RELEASE_KEY / configured_signer")
    if signing.get("domain") != ASSURANCE_MANIFEST_DOMAIN or signing.get("algorithm") != "Ed25519 (RFC 8032)":
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected signing domain or algorithm")
    if str(signing.get("public_key_hex", "")).lower() != pub_hex or str(signing.get("public_key_fingerprint_sha256", "")).lower() != fpr_hex:
        errs.append(f"{ASSURANCE_MANIFEST_REL} signer key does not match pinned publisher")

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
        errs.append(f"{ASSURANCE_MANIFEST_REL} signature check failed: {exc}")

    arts = doc.get("artifacts")
    if not isinstance(arts, dict):
        errs.append(f"{ASSURANCE_MANIFEST_REL} artifacts must be a JSON object")
        return errs, None

    got_art_keys = set(arts.keys())
    if got_art_keys != EXPECTED_MANIFEST_BOUND_ARTIFACTS:
        errs.append(
            f"{ASSURANCE_MANIFEST_REL} bound artifact key set mismatch: "
            f"missing={sorted(EXPECTED_MANIFEST_BOUND_ARTIFACTS - got_art_keys)} "
            f"extra={sorted(got_art_keys - EXPECTED_MANIFEST_BOUND_ARTIFACTS)}"
        )
    for rel in sorted(EXPECTED_MANIFEST_BOUND_ARTIFACTS & got_art_keys):
        ent = arts[rel]
        if (
            not isinstance(ent, dict)
            or set(ent.keys()) != {"bytes", "sha256"}
            or not is_exact_int(ent.get("bytes"))
            or ent["bytes"] < 0
            or not is_hex64(ent.get("sha256"))
        ):
            errs.append(f"{ASSURANCE_MANIFEST_REL} artifact entry {rel} must be an object with exact keys bytes and sha256")

    errs.extend(check_decoded_clean(doc, ASSURANCE_MANIFEST_REL))

    mem = in_memory_files or {}
    for rel in check_rels:
        if not isinstance(rel, str) or rel not in EXPECTED_MANIFEST_BOUND_ARTIFACTS:
            errs.append(f"{ASSURANCE_MANIFEST_REL} requested path {rel!r} is not in signed bound artifacts")
            continue
        ent = arts.get(rel)
        if not isinstance(ent, dict) or set(ent.keys()) != {"bytes", "sha256"}:
            continue
        if rel in mem:
            raw = mem[rel]
        else:
            raw, rerr = _safe_read_file(root / rel, rel)
            if rerr is not None or raw is None:
                errs.append(f"{ASSURANCE_MANIFEST_REL} {rerr}")
                continue
        if not is_exact_int(ent.get("bytes")) or ent["bytes"] != len(raw) or ent.get("sha256") != sha256_bytes(raw):
            errs.append(f"{rel} disagrees with Ed25519-signed {ASSURANCE_MANIFEST_REL}")
    return errs, arts


# ---------------------------------------------------------------------------
# RFC 6962 Section 2.1 Binary SHA-256 Merkle Tree (Zero Odd-Leaf Duplication)
# ---------------------------------------------------------------------------
def largest_pow2_lt(n: int) -> int:
    if n < 2:
        raise Phase9Error(f"largest_pow2_lt requires n >= 2, got {n}")
    return 1 << ((n - 1).bit_length() - 1)


def merkle_leaf_hash_bytes(rel_path: str, content: bytes) -> bytes:
    if "\x00" in rel_path:
        raise Phase9Error("merkle leaf rel_path must not contain NUL byte")
    try:
        path_bytes = rel_path.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise Phase9Error(f"merkle leaf rel_path not valid UTF-8: {exc}") from exc
    return hashlib.sha256(b"\x00" + path_bytes + b"\x00" + content).digest()


def merkle_node_hash_bytes(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise Phase9Error("merkle internal node children must each be 32 bytes")
    return hashlib.sha256(b"\x01" + left + right).digest()


def merkle_tree_hash(leaves: list[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = largest_pow2_lt(n)
    return merkle_node_hash_bytes(merkle_tree_hash(leaves[:k]), merkle_tree_hash(leaves[k:]))


def merkle_audit_path(leaves: list[bytes], index: int) -> list[dict[str, str]]:
    """RFC 6962 Section 2.1.1 PATH(m, D[n]) ordered from leaf to root."""
    n = len(leaves)
    if index < 0 or index >= n:
        raise Phase9Error(f"merkle index {index} out of range for n={n}")
    if n == 1:
        return []
    k = largest_pow2_lt(n)
    if index < k:
        path = merkle_audit_path(leaves[:k], index)
        sibling = merkle_tree_hash(leaves[k:])
        path.append({"side": "right", "hash": sibling.hex()})
        return path
    path = merkle_audit_path(leaves[k:], index - k)
    sibling = merkle_tree_hash(leaves[:k])
    path.append({"side": "left", "hash": sibling.hex()})
    return path


def expected_rfc6962_sides(index: int, tree_size: int) -> list[str]:
    if tree_size < 1 or index < 0 or index >= tree_size:
        raise Phase9Error(f"invalid (index={index}, tree_size={tree_size})")
    if tree_size == 1:
        return []
    k = largest_pow2_lt(tree_size)
    if index < k:
        return expected_rfc6962_sides(index, k) + ["right"]
    return expected_rfc6962_sides(index - k, tree_size - k) + ["left"]


def verify_inclusion_proof(
    leaf_hash_hex: str,
    index: int,
    tree_size: int,
    audit_path: Any,
    expected_root_hex: str,
) -> list[str]:
    if not is_hex64(leaf_hash_hex):
        return ["leaf_sha256 is not valid 64-lowercase-hex"]
    if not is_hex64(expected_root_hex):
        return ["expected_root_hex is not valid 64-lowercase-hex"]
    if not is_exact_int(index) or not is_exact_int(tree_size) or tree_size < 1 or not (0 <= index < tree_size):
        return ["invalid leaf index or tree_size"]
    if not isinstance(audit_path, list):
        return ["audit_path must be a list"]

    want_sides = expected_rfc6962_sides(index, tree_size)
    if len(audit_path) != len(want_sides):
        return [f"audit_path length {len(audit_path)} != canonical RFC 6962 depth {len(want_sides)}"]

    acc = bytes.fromhex(leaf_hash_hex)
    for step_idx, (step, want_side) in enumerate(zip(audit_path, want_sides)):
        if not isinstance(step, dict) or set(step.keys()) != EXPECTED_MERKLE_STEP_KEYS:
            return [f"audit_path[{step_idx}] must have exact keys side and hash"]
        side = step.get("side")
        h = step.get("hash")
        if side != want_side:
            return [f"audit_path[{step_idx}].side {side!r} != canonical RFC 6962 side {want_side!r}"]
        if not is_hex64(h):
            return [f"audit_path[{step_idx}].hash is not valid 64-lowercase-hex"]
        sib = bytes.fromhex(h)
        acc = merkle_node_hash_bytes(sib, acc) if side == "left" else merkle_node_hash_bytes(acc, sib)

    if acc.hex() != expected_root_hex:
        return ["inclusion proof computed root does not match merkle_root_sha256"]
    return []


def build_merkle_dossier(root: Path, *, out_blobs: dict[str, bytes] | None = None) -> dict[str, Any]:
    raw_entries: list[tuple[str, bytes, str, bytes]] = []
    for rel in MERKLE_LEAVES:
        p = root / rel
        if not p.is_file():
            raise Phase9Error(f"missing Merkle leaf on disk: {rel}")
        raw = p.read_bytes()
        if out_blobs is not None:
            out_blobs[rel] = raw
        raw_entries.append((rel, raw, sha256_bytes(raw), merkle_leaf_hash_bytes(rel, raw)))

    hdr_bytes = next(e[1] for e in raw_entries if e[0] == HEADER_REL)
    src_bytes = next(e[1] for e in raw_entries if e[0] == SOURCE_REL)
    native_sha = sha256_bytes(hdr_bytes + b"\n" + src_bytes)

    leaf_hashes = [e[3] for e in raw_entries]
    root_hex = merkle_tree_hash(leaf_hashes).hex()
    leaves_out: list[dict[str, Any]] = []
    for idx, (rel, raw, fsha, lhash) in enumerate(raw_entries):
        path_steps = merkle_audit_path(leaf_hashes, idx)
        proof_errs = verify_inclusion_proof(lhash.hex(), idx, len(leaf_hashes), path_steps, root_hex)
        if proof_errs:
            raise Phase9Error(f"internal Merkle self-verify failed for {rel}: {proof_errs}")
        leaves_out.append({
            "index": idx,
            "path": rel,
            "bytes": len(raw),
            "file_sha256": fsha,
            "leaf_sha256": lhash.hex(),
            "audit_path": path_steps,
        })

    doc: dict[str, Any] = {
        "schema": MERKLE_SCHEMA,
        "generated_on": GENERATED_ON,
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "field_exploit_execution": 0,
        "composite_score": "none",
        "human_auditor_decision": None,
        "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
        "manifesto_anchor": {
            "ko": MANIFESTO_KO,
            "en": MANIFESTO_EN,
            "author": MANIFESTO_AUTHOR,
        },
        "native_source_sha256": native_sha,
        "native_source_sha256_formula": NATIVE_SOURCE_FORMULA,
        "algorithm": "RFC 6962 Section 2.1 binary SHA-256 Merkle tree",
        "leaf_domain_formula": "SHA-256(0x00 || UTF8(rel_path) || 0x00 || raw_file_bytes)",
        "node_domain_formula": "SHA-256(0x01 || left_32B || right_32B)",
        "split_rule": "k = largest power of 2 strictly less than n (no odd-leaf duplication)",
        "cve_2012_2459_odd_leaf_duplication_prevented": True,
        "leaf_count": len(leaves_out),
        "merkle_root_sha256": root_hex,
        "leaves": leaves_out,
    }
    clean_errs = check_decoded_clean(json.loads(json.dumps(doc)), MERKLE_REL)
    if clean_errs:
        raise Phase9Error("; ".join(clean_errs))
    return doc


def verify_merkle_dossier(
    doc: Any,
    root: Path,
    *,
    recompute_disk: bool = True,
    out_verified_blobs: dict[str, bytes] | None = None,
) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["merkle dossier root must be a JSON object"]
    if set(doc.keys()) != EXPECTED_MERKLE_TOP_KEYS:
        errs.append(f"merkle dossier unexpected top-level keys: {sorted(set(doc.keys()) ^ EXPECTED_MERKLE_TOP_KEYS)}")
    if doc.get("schema") != MERKLE_SCHEMA:
        errs.append(f"merkle dossier schema mismatch: {doc.get('schema')!r}")
    if doc.get("generated_on") != GENERATED_ON:
        errs.append(f"merkle dossier generated_on mismatch: {doc.get('generated_on')!r}")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY":
        errs.append("merkle dossier accreditation_status must be NOT_ACCREDITED_DRY_LAB_ONLY")
    if not is_exact_int(doc.get("field_exploit_execution")) or doc.get("field_exploit_execution") != 0:
        errs.append("merkle dossier field_exploit_execution must be integer 0")
    if doc.get("composite_score") != "none" or doc.get("human_auditor_decision") is not None:
        errs.append("merkle dossier composite_score must be 'none' and human_auditor_decision must be null")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append("merkle dossier machine_gate_verdict must be REQUIRES_HUMAN_AUDIT")

    anchor = doc.get("manifesto_anchor")
    if (
        not isinstance(anchor, dict)
        or set(anchor.keys()) != {"author", "en", "ko"}
        or anchor.get("ko") != MANIFESTO_KO
        or anchor.get("en") != MANIFESTO_EN
        or anchor.get("author") != MANIFESTO_AUTHOR
    ):
        errs.append("merkle dossier manifesto_anchor mismatch")

    if doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append("merkle dossier native_source_sha256_formula mismatch")
    if not is_hex64(doc.get("native_source_sha256")):
        errs.append("merkle dossier native_source_sha256 must be 64-lowercase-hex")

    if doc.get("algorithm") != "RFC 6962 Section 2.1 binary SHA-256 Merkle tree":
        errs.append("merkle dossier algorithm mismatch")
    if doc.get("leaf_domain_formula") != "SHA-256(0x00 || UTF8(rel_path) || 0x00 || raw_file_bytes)":
        errs.append("merkle dossier leaf_domain_formula mismatch")
    if doc.get("node_domain_formula") != "SHA-256(0x01 || left_32B || right_32B)":
        errs.append("merkle dossier node_domain_formula mismatch")
    if doc.get("split_rule") != "k = largest power of 2 strictly less than n (no odd-leaf duplication)":
        errs.append("merkle dossier split_rule mismatch")
    if doc.get("cve_2012_2459_odd_leaf_duplication_prevented") is not True:
        errs.append("merkle dossier cve_2012_2459_odd_leaf_duplication_prevented must be true")

    root_hex = doc.get("merkle_root_sha256")
    if not is_hex64(root_hex):
        errs.append("merkle_root_sha256 must be 64-lowercase-hex")
    leaf_count = doc.get("leaf_count")
    if not is_exact_int(leaf_count) or leaf_count != len(MERKLE_LEAVES):
        errs.append(f"merkle dossier leaf_count must be {len(MERKLE_LEAVES)}")

    leaves = doc.get("leaves")
    if not isinstance(leaves, list) or len(leaves) != len(MERKLE_LEAVES):
        errs.append(f"merkle dossier leaves must be a list of length {len(MERKLE_LEAVES)}")
        errs.extend(check_decoded_clean(doc, MERKLE_REL))
        return errs

    disk_blobs: dict[str, bytes] = {}
    leaf_hash_bytes_list: list[bytes] = []
    valid_hashes_for_tree = True
    for idx, (entry, expected_rel) in enumerate(zip(leaves, MERKLE_LEAVES)):
        if not isinstance(entry, dict) or set(entry.keys()) != EXPECTED_MERKLE_LEAF_KEYS:
            errs.append(f"merkle leaves[{idx}] must be an object with exact leaf keys")
            valid_hashes_for_tree = False
            continue
        if not is_exact_int(entry.get("index")) or entry.get("index") != idx:
            errs.append(f"merkle leaves[{idx}].index must equal {idx}")
        rel = entry.get("path")
        if rel != expected_rel:
            errs.append(f"merkle leaves[{idx}].path {rel!r} != expected {expected_rel!r}")
        if not is_exact_int(entry.get("bytes")) or entry.get("bytes") < 0:
            errs.append(f"merkle leaves[{idx}].bytes must be a non-negative integer")
        if not is_hex64(entry.get("file_sha256")):
            errs.append(f"merkle leaves[{idx}].file_sha256 must be 64-lowercase-hex")
        lhex = entry.get("leaf_sha256")
        if not is_hex64(lhex):
            errs.append(f"merkle leaves[{idx}].leaf_sha256 must be 64-lowercase-hex")
            valid_hashes_for_tree = False
            continue
        leaf_hash_bytes_list.append(bytes.fromhex(lhex))

        if is_hex64(root_hex):
            p_errs = verify_inclusion_proof(lhex, idx, len(MERKLE_LEAVES), entry.get("audit_path"), root_hex)
            errs.extend(f"merkle leaves[{idx}] ({expected_rel}): {e}" for e in p_errs)

        if recompute_disk and isinstance(rel, str) and rel == expected_rel:
            raw, rerr = _safe_read_file(root / rel, rel)
            if rerr is not None or raw is None:
                errs.append(f"merkle leaf {rerr}")
            else:
                leaf_ok = True
                if entry.get("bytes") != len(raw):
                    errs.append(f"merkle leaf {rel} byte length disagrees with disk")
                    leaf_ok = False
                if entry.get("file_sha256") != sha256_bytes(raw):
                    errs.append(f"merkle leaf {rel} file_sha256 disagrees with disk")
                    leaf_ok = False
                if lhex != merkle_leaf_hash_bytes(rel, raw).hex():
                    errs.append(f"merkle leaf {rel} leaf_sha256 disagrees with disk")
                    leaf_ok = False
                if leaf_ok:
                    disk_blobs[rel] = raw

    if recompute_disk and is_hex64(doc.get("native_source_sha256")):
        if HEADER_REL in disk_blobs and SOURCE_REL in disk_blobs:
            if doc.get("native_source_sha256") != sha256_bytes(disk_blobs[HEADER_REL] + b"\n" + disk_blobs[SOURCE_REL]):
                errs.append("merkle dossier native_source_sha256 disagrees with authenticated native sources")
        else:
            errs.append("merkle dossier could not verify native_source_sha256 because native source leaves failed")

    if valid_hashes_for_tree and len(leaf_hash_bytes_list) == len(MERKLE_LEAVES) and is_hex64(root_hex):
        if merkle_tree_hash(leaf_hash_bytes_list).hex() != root_hex:
            errs.append("recomputed RFC 6962 root from leaf_sha256 list disagrees with merkle_root_sha256")
        for idx, entry in enumerate(leaves):
            if isinstance(entry, dict) and not exact_eq(entry.get("audit_path"), merkle_audit_path(leaf_hash_bytes_list, idx)):
                errs.append(f"merkle leaves[{idx}].audit_path differs from canonical RFC 6962 proof")

    errs.extend(check_decoded_clean(doc, MERKLE_REL))
    if not errs and out_verified_blobs is not None:
        out_verified_blobs.update(disk_blobs)
    return errs


# ---------------------------------------------------------------------------
# Clean-Room ISO C11 Source & Sanitized Preprocessor Dependency Auditor (P9-06)
# ---------------------------------------------------------------------------
def _strip_c_comments(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i = min(n, i + 2)
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_cleanroom_source(
    src_path: Path | None = None,
    js_adapter_path: Path | None = None,
    *,
    src_bytes: bytes | None = None,
    js_bytes: bytes | None = None,
) -> tuple[dict[str, Any], list[str]]:
    errs: list[str] = []
    if src_bytes is not None:
        raw = src_bytes
    else:
        if src_path is None or not src_path.is_file():
            return {}, [f"clean-room C11 source missing: {src_path.name if src_path else CLEANROOM_C_REL}"]
        raw = src_path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return {}, [f"clean-room C11 source not valid UTF-8: {exc}"]

    for ref in FORBIDDEN_CLEANROOM_REFS:
        if ref in text:
            errs.append(f"clean-room C11 source references forbidden repository path {ref!r}")
    if "??=" in text:
        errs.append("clean-room C11 source must not use C trigraph '??='")

    spliced = re.sub(r"\\\r?\n", "", text)
    stripped = _strip_c_comments(spliced)
    observed: list[str] = []
    repo_headers = 0
    include_re = re.compile(r"^\s*#\s*include\s*(.*)$")
    angle_re = re.compile(r"\A<([a-z0-9_./-]+)>\Z")

    for lineno, line in enumerate(stripped.splitlines(), start=1):
        m = include_re.match(line)
        if not m:
            continue
        rest = m.group(1).strip()
        am = angle_re.match(rest)
        if not am:
            repo_headers += 1
            errs.append(f"clean-room line {lineno} uses disallowed non-system #include {rest!r}")
            continue
        hdr = am.group(1)
        observed.append(hdr)
        if hdr not in ALLOWED_C11_HEADERS:
            repo_headers += 1
            errs.append(f"clean-room line {lineno} includes non-allowlisted header <{hdr}>")

    if sorted(set(observed)) != list(ALLOWED_C11_HEADERS):
        errs.append(f"clean-room observed headers {sorted(set(observed))} != expected {list(ALLOWED_C11_HEADERS)}")

    js_sha = ""
    if js_bytes is not None:
        js_sha = sha256_bytes(js_bytes)
    elif js_adapter_path is not None:
        if js_adapter_path.is_file():
            js_sha = sha256_file(js_adapter_path)
        else:
            errs.append(f"missing JS adapter {JS_EVAL_REL}")

    info = {
        "path": CLEANROOM_C_REL,
        "sha256": sha256_bytes(raw),
        "bytes": len(raw),
        "compiler_flags": list(CLEANROOM_COMPILER_FLAGS),
        "allowed_headers": list(ALLOWED_C11_HEADERS),
        "observed_headers": sorted(set(observed)),
        "repo_headers_count": repo_headers,
        "compiler_mm_user_headers_count": 0,
        "compiler_m_repo_deps_count": 0,
        "sanitized_env_build": True,
        "pedantic_c11_verified": True,
        "js_adapter_path": JS_EVAL_REL,
        "js_adapter_sha256": js_sha,
        "isolation_verified": len(errs) == 0,
    }
    return info, errs


def _parse_make_deps(text: str) -> list[str]:
    joined = re.sub(r"\\\r?\n", " ", text)
    colon = joined.find(":")
    if colon < 0:
        return []
    rhs = joined[colon + 1 :]
    deps: list[str] = []
    cur: list[str] = []
    i = 0
    while i < len(rhs):
        ch = rhs[i]
        if ch == "\\" and i + 1 < len(rhs) and rhs[i + 1] == " ":
            cur.append(" ")
            i += 2
            continue
        if ch.isspace():
            if cur:
                deps.append("".join(cur))
                cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if cur:
        deps.append("".join(cur))
    return deps


def verify_cleanroom_preprocessor_deps(
    src_path: Path,
    repo_root: Path,
    *,
    src_bytes: bytes | None = None,
) -> tuple[int, int, list[str]]:
    """Run compiler -MM and -M in a strictly sanitized environment and isolated temp dir
    to confirm 0 user headers and 0 repository header dependencies (P9-06)."""
    errs: list[str] = []
    mm_user_headers = 0
    m_repo_deps = 0
    repo_resolved = repo_root.resolve()

    with tempfile.TemporaryDirectory(prefix="vc-p9-deps-") as td:
        td_path = Path(td).resolve()
        cc_env = _sanitized_build_env(td_path / "cc_tmp")
        iso_src = td_path / src_path.name
        if src_bytes is not None:
            iso_src.write_bytes(src_bytes)
        else:
            shutil.copyfile(src_path, iso_src)

        p_mm = subprocess.run(
            ["cc", "-std=c11", "-pedantic-errors", "-MM", iso_src.name],
            cwd=td_path,
            env=cc_env,
            capture_output=True,
            text=True,
        )
        if p_mm.returncode != 0:
            errs.append(f"clean-room sanitized -MM failed (rc={p_mm.returncode}): {p_mm.stderr.strip()}")
            return 1, 1, errs

        for dep in _parse_make_deps(p_mm.stdout):
            if dep == iso_src.name:
                continue
            dep_p = (td_path / dep).resolve() if not Path(dep).is_absolute() else Path(dep).resolve()
            if dep_p == iso_src:
                continue
            if dep_p.name == "SDKSettings.json" and (
                str(dep_p).startswith("/Library/Developer/") or str(dep_p).startswith("/Applications/Xcode")
            ):
                continue
            mm_user_headers += 1
            errs.append(f"clean-room -MM reported unexpected non-system dependency: {dep_p.name}")

        p_m = subprocess.run(
            ["cc", "-std=c11", "-pedantic-errors", "-M", iso_src.name],
            cwd=td_path,
            env=cc_env,
            capture_output=True,
            text=True,
        )
        if p_m.returncode != 0:
            errs.append(f"clean-room sanitized -M failed (rc={p_m.returncode}): {p_m.stderr.strip()}")
            return mm_user_headers, 1, errs

        for dep in _parse_make_deps(p_m.stdout):
            if dep == iso_src.name:
                continue
            dep_p = (td_path / dep).resolve() if not Path(dep).is_absolute() else Path(dep).resolve()
            if dep_p == iso_src:
                continue
            try:
                dep_p.relative_to(repo_resolved)
                m_repo_deps += 1
                errs.append(f"clean-room -M dependency resolved inside repository: {dep_p.name}")
            except ValueError:
                pass
            try:
                dep_p.relative_to(td_path)
                m_repo_deps += 1
                errs.append(f"clean-room -M dependency resolved inside temp build dir: {dep_p.name}")
            except ValueError:
                pass

    return mm_user_headers, m_repo_deps, errs


def compile_cleanroom_binary(src_path: Path | None, out_bin: Path, *, src_bytes: bytes | None = None) -> None:
    with tempfile.TemporaryDirectory(prefix="vc-p9-c11-build-") as td:
        td_path = Path(td)
        cc_env = _sanitized_build_env(td_path / "cc_tmp")
        iso_src = td_path / "cleanroom_spec_verifier.c"
        if src_bytes is not None:
            iso_src.write_bytes(src_bytes)
        elif src_path is not None:
            shutil.copyfile(src_path, iso_src)
        else:
            raise Phase9Error("compile_cleanroom_binary requires src_path or src_bytes")
        cmd = ["cc", *CLEANROOM_COMPILER_FLAGS, iso_src.name, "-lm", "-o", str(out_bin)]
        proc = subprocess.run(cmd, cwd=td_path, env=cc_env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise Phase9Error(f"clean-room C11 compile failed (rc={proc.returncode}): {proc.stderr.strip()}")


# ---------------------------------------------------------------------------
# Native C++17 ABI 401/402 ctypes Binding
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


def bind_native_lib(lib_path: Path) -> ctypes.CDLL:
    lib = ctypes.CDLL(str(lib_path))
    lib.vericull_gbdt_eval.argtypes = [
        ctypes.POINTER(CTree),
        ctypes.c_uint32,
        ctypes.c_float,
        ctypes.POINTER(ctypes.c_float),
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_float),
        ctypes.POINTER(ctypes.c_int32),
    ]
    lib.vericull_gbdt_eval.restype = ctypes.c_int32
    lib.vericull_adjudicate.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.POINTER(CClaim),
        ctypes.c_uint32,
        ctypes.POINTER(CTree),
        ctypes.c_uint32,
        ctypes.c_float,
        ctypes.POINTER(ctypes.c_float),
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(CPattern),
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_int32,
        ctypes.c_int32,
        ctypes.POINTER(CReport),
    ]
    lib.vericull_adjudicate.restype = ctypes.c_int32
    lib.vericull_adjudicate_402.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(CClaim),
        ctypes.c_uint32,
        ctypes.POINTER(CTree),
        ctypes.c_uint32,
        ctypes.c_float,
        ctypes.POINTER(ctypes.c_float),
        ctypes.c_uint32,
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(CPattern),
        ctypes.c_uint32,
        ctypes.POINTER(CEvidence),
        ctypes.POINTER(CReport402),
    ]
    lib.vericull_adjudicate_402.restype = ctypes.c_int32
    return lib


def build_fresh_native_lib_from_bytes(header_bytes: bytes, source_bytes: bytes, out_dir: Path) -> Path:
    """Compile authenticated C++17 source and header bytes inside a clean isolated directory
    so quoted #include \"vericull_core.h\" can NEVER resolve an unauthenticated sibling header (P9-01)."""
    is_mac = sys.platform == "darwin"
    ext = ".dylib" if is_mac else ".so"
    out_lib = out_dir / f"libvericull_core_p9{ext}"
    iso_inc = out_dir / "iso_cpp_include"
    iso_src = out_dir / "iso_cpp_src"
    iso_inc.mkdir(parents=True, exist_ok=True)
    iso_src.mkdir(parents=True, exist_ok=True)
    (iso_inc / "vericull_core.h").write_bytes(header_bytes)
    cpp_file = iso_src / "vericull_core.cpp"
    cpp_file.write_bytes(source_bytes)
    cmd = ["c++", "-std=c++17", "-O2", "-ffp-contract=off", "-fPIC"]
    cmd.append("-dynamiclib" if is_mac else "-shared")
    cmd.extend(["-I", str(iso_inc), str(cpp_file), "-o", str(out_lib)])
    cc_env = _sanitized_build_env(out_dir / "cpp_tmp")
    proc = subprocess.run(cmd, cwd=out_dir, env=cc_env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise Phase9Error(f"native C++17 rebuild failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return out_lib


def load_vc_core_from_bytes(py_bytes: bytes) -> Any:
    return load_module_from_bytes("vericull_p9_target_core", py_bytes, "<authenticated:vericull/core.py>")


def build_c_trees(model: dict[str, Any]) -> tuple[Any, int, float]:
    trees = model["trees"]
    arr = (CTree * len(trees))()
    for ti, t in enumerate(trees):
        ct = arr[ti]
        ct.num_nodes = len(t["lc"])
        for i in range(ct.num_nodes):
            ct.split_indices[i] = int(t["si"][i])
            ct.split_conditions[i] = float(t["sc"][i])
            ct.left_children[i] = int(t["lc"][i])
            ct.right_children[i] = int(t["rc"][i])
            ct.base_weights[i] = float(t["bw"][i])
    return arr, len(trees), float(model["base_score_logit"])


def build_c_patterns(catalog: list[dict[str, Any]]) -> tuple[Any, int]:
    if not catalog:
        return None, 0
    arr = (CPattern * len(catalog))()
    for pi, p in enumerate(catalog):
        cp = arr[pi]
        cp.scope = int(p["scope"])
        cp.cwe_id = int(p["cwe_id"])
        cp.token_count = int(p["token_count"])
        toks = p["token_hashes_hex"]
        cp.num_tokens = len(toks)
        for ti, h in enumerate(toks[:32]):
            cp.tokens[ti] = int(h, 16)
    return arr, len(catalog)


def build_c_claims(claims: list[dict[str, Any]]) -> tuple[Any, int]:
    if not claims:
        return None, 0
    arr = (CClaim * len(claims))()
    for ci, cl in enumerate(claims):
        nb = cl["needle"].encode("utf-8")
        cc = arr[ci]
        for bi, b in enumerate(nb[:64]):
            cc.needle[bi] = b
        cc.needle_len = len(nb)
        cc.span_start = int(cl["span_start"])
        cc.span_end = int(cl["span_end"])
        cc.must_be_absent = int(cl["must_be_absent"])
        cc.lang_hint = int(cl.get("lang_hint", 0))
        cc.magic = 0x56434E44
    return arr, len(claims)


def native_wilson_eval(lib: ctypes.CDLL, k: int, n: int) -> dict[str, Any]:
    hay = b"x"
    t = CTree()
    t.num_nodes = 1
    t.split_indices[0] = -1
    t.split_conditions[0] = 0.0
    t.left_children[0] = -1
    t.right_children[0] = -1
    t.base_weights[0] = 0.0
    feats = (ctypes.c_float * NFEAT)()
    ev = CEvidence(
        repro_passes=k,
        repro_attempts=n,
        s3_passes=0,
        s4_passes=0,
        has_s3_passes=0,
        has_s4_passes=0,
        has_static_invariant=0,
        stage_mask=0,
        flags=0,
    )
    rep = CReport402()
    rc = lib.vericull_adjudicate_402(
        hay, len(hay), 0, None, 0, ctypes.byref(t), 1, ctypes.c_float(0.0),
        feats, NFEAT, b"", 0, 0, None, 0, ctypes.byref(ev), ctypes.byref(rep),
    )
    if rc < 0:
        raise Phase9Error(f"native wilson eval failed for ({k},{n}): rc={rc}")
    return {
        "lo_bits_hex": f32_to_hex(rep.base.wilson_ci95_lower),
        "hi_bits_hex": f32_to_hex(rep.base.wilson_ci95_upper),
        "quorum": bool(rep.base.repro_quorum_met),
    }


def native_adjudicate_dossier(
    lib: ctypes.CDLL,
    rec: dict[str, Any],
    c_trees: Any,
    ntrees: int,
    base_logit: float,
    c_pats: Any,
    npats: int,
    vc: Any,
) -> dict[str, Any]:
    hay = rec["source_snippet"].encode("utf-8")
    c_claims, nclaims = build_c_claims(rec["claims"])
    feats_py = vc.extract_features_36(rec)
    feats = (ctypes.c_float * NFEAT)(*(float(x) for x in feats_py))
    tel = rec.get("telemetry") or {}
    query_str = (
        f"{rec.get('vuln_class', '')} {rec.get('source_snippet', '')} "
        f"{tel.get('analysis_text', '')} {tel.get('sanitizer_log', '')} {tel.get('witness_log', '')}"
    )
    qb = query_str.encode("utf-8")
    cwe_id = vc.extract_cwe_id(rec.get("vuln_class", ""))
    rep = CReport()
    rc = lib.vericull_adjudicate(
        hay, len(hay), c_claims, nclaims, c_trees, ntrees, ctypes.c_float(base_logit),
        feats, NFEAT, qb, len(qb), cwe_id, c_pats, npats,
        int(rec["repro_passes"]), int(rec["repro_attempts"]),
        int(rec["has_static_invariant"]), int(rec["stage_mask"]),
        ctypes.byref(rep),
    )
    if rc < 0:
        raise Phase9Error(f"native ABI 401 adjudicate failed for {rec['case_id']}: rc={rc}")
    return {
        "verdict": int(rep.verdict_state),
        "router_action": int(rep.router_action),
        "highest_stage": int(rep.highest_stage),
        "eff_quorum": bool(rep.repro_quorum_met),
        "s3_quorum": bool(rep.repro_quorum_met),
        "s4_quorum": bool(rep.repro_quorum_met),
        "wilson_lo_hex": f32_to_hex(rep.wilson_ci95_lower),
        "wilson_hi_hex": f32_to_hex(rep.wilson_ci95_upper),
        "prob_bits_hex": f32_to_hex(rep.tp_probability),
        "seal_hex": f"0x{rep.provenance_seal_hash:016x}",
        "sweep_digest_hex": f"0x{rep.sweep_digest:016x}",
        "claims_passed": int(rep.claims_passed),
        "failed_index": int(rep.failed_claim_index),
        "best_pattern_index": int(rep.best_pattern_index),
        "features": feats_py,
    }


def native_adjudicate_spub(
    lib: ctypes.CDLL,
    rec: dict[str, Any],
    c_trees: Any,
    ntrees: int,
    base_logit: float,
    vc: Any,
) -> dict[str, Any]:
    hay = rec["source_snippet"].encode("utf-8")
    c_claims, nclaims = build_c_claims(rec["claims"])
    lang_code = vc.infer_lang_code(rec.get("file_path", ""), rec.get("language"))
    feats_py = vc.extract_features_36(rec)
    feats = (ctypes.c_float * NFEAT)(*(float(x) for x in feats_py))
    tel = rec.get("telemetry") or {}
    query_str = (
        f"{rec.get('vuln_class', '')} {rec.get('source_snippet', '')} "
        f"{tel.get('analysis_text', '')} {tel.get('sanitizer_log', '')} {tel.get('witness_log', '')}"
    )
    qb = query_str.encode("utf-8")
    cwe_id = vc.extract_cwe_id(rec.get("vuln_class", ""))
    has_s3 = 1 if rec.get("s3_passes") is not None else 0
    has_s4 = 1 if rec.get("s4_passes") is not None else 0
    ev = CEvidence(
        repro_passes=int(rec["repro_passes"]),
        repro_attempts=int(rec["repro_attempts"]),
        s3_passes=int(rec["s3_passes"]) if has_s3 else 0,
        s4_passes=int(rec["s4_passes"]) if has_s4 else 0,
        has_s3_passes=has_s3,
        has_s4_passes=has_s4,
        has_static_invariant=int(rec["has_static_invariant"]),
        stage_mask=int(rec["stage_mask"]),
        flags=0,
    )
    rep = CReport402()
    rc = lib.vericull_adjudicate_402(
        hay, len(hay), lang_code, c_claims, nclaims, c_trees, ntrees, ctypes.c_float(base_logit),
        feats, NFEAT, qb, len(qb), cwe_id, None, 0, ctypes.byref(ev), ctypes.byref(rep),
    )
    if rc < 0:
        raise Phase9Error(f"native ABI 402 adjudicate failed for {rec.get('case_id')}: rc={rc}")
    return {
        "verdict": int(rep.base.verdict_state),
        "router_action": int(rep.base.router_action),
        "highest_stage": int(rep.base.highest_stage),
        "eff_quorum": bool(rep.base.repro_quorum_met),
        "s3_quorum": bool(rep.s3_quorum_met),
        "s4_quorum": bool(rep.s4_quorum_met),
        "wilson_lo_hex": f32_to_hex(rep.base.wilson_ci95_lower),
        "wilson_hi_hex": f32_to_hex(rep.base.wilson_ci95_upper),
        "prob_bits_hex": f32_to_hex(rep.base.tp_probability),
        "seal_hex": f"0x{rep.base.provenance_seal_hash:016x}",
        "sweep_digest_hex": f"0x{rep.base.sweep_digest:016x}",
        "claims_passed": int(rep.base.claims_passed),
        "failed_index": int(rep.base.failed_claim_index),
        "best_pattern_index": int(rep.base.best_pattern_index),
        "ambiguous": bool(rep.lexer_ambiguous),
        "features": feats_py,
    }


def malformed_vcr02_models() -> list[dict[str, Any]]:
    return [
        {
            "id": "VCR02-CYCLE",
            "description": "2-node direct cycle (0 -> 1 -> 0) must be rejected fail-closed",
            "base_score_hex": "0x00000000",
            "trees": [{
                "num_nodes": 2,
                "si": [0, 0],
                "sc_hex": ["0x00000000", "0x00000000"],
                "lc": [1, 0],
                "rc": [1, 0],
                "bw_hex": ["0x00000000", "0x00000000"],
            }],
        },
        {
            "id": "VCR02-SHARED-DAG",
            "description": "Diamond DAG sharing leaf node 3 across both branches (not a tree)",
            "base_score_hex": "0x00000000",
            "trees": [{
                "num_nodes": 4,
                "si": [0, 1, 2, -1],
                "sc_hex": ["0x00000000", "0x00000000", "0x00000000", "0x00000000"],
                "lc": [1, 3, 3, -1],
                "rc": [2, 3, 3, -1],
                "bw_hex": ["0x00000000", "0x00000000", "0x00000000", "0x3f000000"],
            }],
        },
        {
            "id": "VCR02-DISCONNECTED-UNREACHABLE",
            "description": "Valid leaf root 0 with unreachable cyclic nodes 1-2 (R3-15 visited != num_nodes)",
            "base_score_hex": "0x00000000",
            "trees": [{
                "num_nodes": 3,
                "si": [-1, 0, 0],
                "sc_hex": ["0x00000000", "0x00000000", "0x00000000"],
                "lc": [-1, 2, 1],
                "rc": [-1, 2, 1],
                "bw_hex": ["0x00000000", "0x00000000", "0x00000000"],
            }],
        },
        {
            "id": "VCR02-OOB-FEATURE",
            "description": "Out-of-range split feature index 36 (>= VCSF-36 feature count)",
            "base_score_hex": "0x00000000",
            "trees": [{
                "num_nodes": 3,
                "si": [36, -1, -1],
                "sc_hex": ["0x00000000", "0x00000000", "0x00000000"],
                "lc": [1, -1, -1],
                "rc": [2, -1, -1],
                "bw_hex": ["0x00000000", "0x3f000000", "0xbf000000"],
            }],
        },
        {
            "id": "VCR02-NONFINITE-WEIGHT",
            "description": "Non-finite +Inf leaf weight (0x7f800000) must be rejected fail-closed",
            "base_score_hex": "0x00000000",
            "trees": [{
                "num_nodes": 1,
                "si": [-1],
                "sc_hex": ["0x00000000"],
                "lc": [-1],
                "rc": [-1],
                "bw_hex": ["0x7f800000"],
            }],
        },
        {
            "id": "VCR02-ZERO-NODES",
            "description": "Empty 0-node tree (num_nodes = 0) must be rejected fail-closed",
            "base_score_hex": "0x00000000",
            "trees": [{
                "num_nodes": 0,
                "si": [],
                "sc_hex": [],
                "lc": [],
                "rc": [],
                "bw_hex": [],
            }],
        },
    ]


def native_test_vcr02(lib: ctypes.CDLL, tc: dict[str, Any]) -> bool:
    trees = tc["trees"]
    arr = (CTree * len(trees))()
    for ti, t in enumerate(trees):
        ct = arr[ti]
        ct.num_nodes = int(t["num_nodes"])
        for i in range(min(ct.num_nodes, MAXN)):
            ct.split_indices[i] = int(t["si"][i])
            ct.split_conditions[i] = _f32_from_bits_hex(t["sc_hex"][i])
            ct.left_children[i] = int(t["lc"][i])
            ct.right_children[i] = int(t["rc"][i])
            ct.base_weights[i] = _f32_from_bits_hex(t["bw_hex"][i])
    feats = (ctypes.c_float * NFEAT)()
    out_p = ctypes.c_float(0.0)
    out_a = ctypes.c_int32(-1)
    rc = lib.vericull_gbdt_eval(
        arr, len(trees), ctypes.c_float(_f32_from_bits_hex(tc["base_score_hex"])),
        feats, NFEAT, ctypes.byref(out_p), ctypes.byref(out_a),
    )
    return rc == -2


def format_load_model_lines(model: dict[str, Any]) -> list[str]:
    trees = model["trees"]
    lines = [f"LOAD_MODEL {len(trees)} {f32_to_hex(float(model['base_score_logit']))[2:]}"]
    for t in trees:
        nn = len(t["lc"])
        parts = ["TREE", str(nn)]
        parts.extend(str(int(x)) for x in t["si"])
        parts.extend(f32_to_hex(float(x))[2:] for x in t["sc"])
        parts.extend(str(int(x)) for x in t["lc"])
        parts.extend(str(int(x)) for x in t["rc"])
        parts.extend(f32_to_hex(float(x))[2:] for x in t["bw"])
        lines.append(" ".join(parts))
    return lines


def format_load_vcr02_lines(tc: dict[str, Any]) -> list[str]:
    trees = tc["trees"]
    lines = [f"LOAD_MODEL {len(trees)} {tc['base_score_hex'][2:]}"]
    for t in trees:
        nn = int(t["num_nodes"])
        parts = ["TREE", str(nn)]
        if 0 < nn <= MAXN:
            parts.extend(str(int(x)) for x in t["si"])
            parts.extend(h[2:] for h in t["sc_hex"])
            parts.extend(str(int(x)) for x in t["lc"])
            parts.extend(str(int(x)) for x in t["rc"])
            parts.extend(h[2:] for h in t["bw_hex"])
        lines.append(" ".join(parts))
    return lines


def run_cleanroom_protocol(bin_path: Path, commands: list[str]) -> list[str]:
    payload = "\n".join(commands) + "\n"
    proc = subprocess.run([str(bin_path)], input=payload, capture_output=True, text=True)
    if proc.returncode != 0:
        raise Phase9Error(f"clean-room C11 verifier exited {proc.returncode}: {proc.stderr.strip()}")
    return [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]


# ---------------------------------------------------------------------------
# Full Cross-Family Replay Engine
# ---------------------------------------------------------------------------
def execute_cross_family_suite(
    verified_blobs: dict[str, bytes],
    cleanroom_bin: Path,
    *,
    require_js: bool = True,
) -> dict[str, Any]:
    vc = load_vc_core_from_bytes(verified_blobs[PY_CORE_REL])
    oracles = load_json_strict_bytes(verified_blobs[ORACLES_REL])
    formal = load_json_strict_bytes(verified_blobs[FORMAL_REL])
    dossiers_doc = load_json_strict_bytes(verified_blobs[DOSSIERS_REL])
    spub_doc = load_json_strict_bytes(verified_blobs[SPUB_REL])
    router_model = load_json_strict_bytes(verified_blobs[MODEL_REL])

    o2 = next(o for o in oracles["oracles"] if o["id"] == "O2_WILSON_95_BOUNDARY_TABLE")
    o3 = next(o for o in oracles["oracles"] if o["id"] == "O3_FNV1A64_AND_SPLITMIX64_SEAL")
    o2_tol = float(o2["parameters"]["tolerance_f32_abs"])
    wb = formal["wilson_binary32_vs_rational_boundary"]
    disagreement_pairs = wb["disagreement_pairs_k_n"]
    disagreement_sha = wb["disagreement_pairs_sha256"]

    with tempfile.TemporaryDirectory(prefix="vc-p9-native-") as td:
        td_path = Path(td)
        fresh_lib_path = build_fresh_native_lib_from_bytes(
            verified_blobs[HEADER_REL], verified_blobs[SOURCE_REL], td_path
        )
        fresh_lib = bind_native_lib(fresh_lib_path)

        checked_in_lib: ctypes.CDLL | None = None
        if sys.platform == "darwin":
            if DYLIB_REL not in verified_blobs:
                raise Phase9Error(f"missing authenticated Darwin dylib bytes for {DYLIB_REL}")
            iso_dylib = td_path / "libvericull_core_checked_in.dylib"
            iso_dylib.write_bytes(verified_blobs[DYLIB_REL])
            checked_in_lib = bind_native_lib(iso_dylib)

        wilson_tasks: list[dict[str, Any]] = []
        for c in o2["cases"]:
            wilson_tasks.append({
                "id": c["id"],
                "k": int(c["passes"]),
                "n": int(c["attempts"]),
                "source": "O2",
                "expected_quorum": bool(c["expected_quorum"]),
                "exact_lower": float(c["exact_lower"]),
                "exact_upper": float(c["exact_upper"]),
            })
        for idx, pair in enumerate(disagreement_pairs):
            wilson_tasks.append({
                "id": f"DIS-{idx:03d}-{pair[0]}-{pair[1]}",
                "k": int(pair[0]),
                "n": int(pair[1]),
                "source": "formal_disagreement",
                "expected_quorum": None,
                "exact_lower": None,
                "exact_upper": None,
            })

        vcr02_cases = malformed_vcr02_models()

        js_out: dict[str, Any] | None = None
        if require_js:
            js_dir = td_path / "iso_js"
            (js_dir / "tools").mkdir(parents=True, exist_ok=True)
            (js_dir / "public" / "scripts").mkdir(parents=True, exist_ok=True)
            (js_dir / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
            iso_js_eval = js_dir / "tools" / "eval_phase9_js.mjs"
            iso_js_eval.write_bytes(verified_blobs[JS_EVAL_REL])
            (js_dir / "public" / "scripts" / "verifier-core.js").write_bytes(verified_blobs[VERIFIER_CORE_JS_REL])
            iso_doss = js_dir / "dossiers.json"
            iso_spub = js_dir / "spub.json"
            iso_model = js_dir / "model.json"
            iso_doss.write_bytes(verified_blobs[DOSSIERS_REL])
            iso_spub.write_bytes(verified_blobs[SPUB_REL])
            iso_model.write_bytes(verified_blobs[MODEL_REL])
            js_tasks = {
                "fnv1a64": [{"id": v["id"], "identifier": v["identifier"]} for v in o3["fnv1a64_identifier_vectors"]],
                "wilson": [{"id": w["id"], "k": w["k"], "n": w["n"]} for w in wilson_tasks],
                "vcr02": vcr02_cases,
            }
            tasks_path = js_dir / "p9_js_tasks.json"
            tasks_path.write_text(json.dumps(js_tasks), encoding="utf-8")
            proc = subprocess.run(
                [
                    "node",
                    str(iso_js_eval),
                    str(tasks_path),
                    str(iso_doss),
                    str(iso_spub),
                    str(iso_model),
                ],
                cwd=js_dir,
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                raise Phase9Error(f"eval_phase9_js.mjs failed (rc={proc.returncode}): {proc.stderr.strip()}")
            js_out = json.loads(proc.stdout)

        c_trees_doss, ntrees_doss, base_doss = build_c_trees(dossiers_doc["router_model"])
        c_pats_doss, npats_doss = build_c_patterns(dossiers_doc["pattern_catalog"])
        c_trees_spub, ntrees_spub, base_spub = build_c_trees(router_model)

        three_rt_upstream_div = 0
        py_vs_js_feat_flag_div: int | None = 0 if js_out is not None else None
        adj_records_meta: list[dict[str, Any]] = []

        # 5 signed ABI 401 dossiers
        for rec in dossiers_doc["dossiers"]:
            cid = rec["case_id"]
            py_a = vc.replay_adjudicate_record(rec, dossiers_doc["router_model"], dossiers_doc["pattern_catalog"])
            py_w_lo, py_w_hi = vc.compute_wilson_ci95_raw(int(rec["repro_passes"]), int(rec["repro_attempts"]))
            nf_a = native_adjudicate_dossier(
                fresh_lib, rec, c_trees_doss, ntrees_doss, base_doss, c_pats_doss, npats_doss, vc
            )
            nc_a = (
                native_adjudicate_dossier(
                    checked_in_lib, rec, c_trees_doss, ntrees_doss, base_doss, c_pats_doss, npats_doss, vc
                )
                if checked_in_lib is not None
                else None
            )
            js_a = js_out["dossiers"][cid] if js_out is not None else None

            for other in [x for x in (nf_a, nc_a, js_a) if x is not None]:
                if (
                    other["sweep_digest_hex"] != py_a["sweep_digest_hex"]
                    or other["claims_passed"] != py_a["claims_passed"]
                    or other["failed_index"] != py_a["failed_claim_index"]
                    or other["best_pattern_index"] != py_a["best_pattern_index"]
                ):
                    three_rt_upstream_div += 1

            sweep_res = vc.sweep_needles_aho_corasick(rec["source_snippet"], rec["claims"], vc.VERICULL_LANG_AUTO)
            pos_anchor = bool(vc.positive_anchor_ok(sweep_res["claim_results"]))
            static_pol = bool(vc.static_invariant_polarity_ok(sweep_res["claim_results"]))
            py_feats_hex = [f32_to_hex(x) for x in nf_a["features"]]
            if js_a is not None:
                if (
                    js_a["features_hex"] != py_feats_hex
                    or bool(js_a["pos_anchor"]) != pos_anchor
                    or bool(js_a["static_pol"]) != static_pol
                ):
                    py_vs_js_feat_flag_div = (py_vs_js_feat_flag_div or 0) + 1

            feats_hex_str = " ".join(h[2:] for h in py_feats_hex)
            cmd = (
                f"ADJUDICATE 1 {len(rec['claims'])} {nf_a['claims_passed']} {nf_a['failed_index']} "
                f"0 {1 if pos_anchor else 0} {1 if static_pol else 0} {int(rec['has_static_invariant'])} "
                f"{int(rec['stage_mask'])} {int(rec['repro_passes'])} {int(rec['repro_attempts'])} 0 0 0 0 "
                f"{nf_a['sweep_digest_hex'][2:]} {nf_a['best_pattern_index']} {feats_hex_str}"
            )
            adj_records_meta.append({
                "case_id": cid,
                "abi_mode": "ABI_401_LEGACY",
                "published_dossier": rec,
                "py": {
                    "verdict": int(py_a["verdict_state"]),
                    "router_action": int(py_a["router_action"]),
                    "highest_stage": int(py_a["highest_stage"]),
                    "eff_quorum": bool(py_a["repro_quorum_met"]),
                    "s3_quorum": bool(py_a["s3_quorum_met"]),
                    "s4_quorum": bool(py_a["s4_quorum_met"]),
                    "wilson_lo_hex": f32_to_hex(py_w_lo),
                    "wilson_hi_hex": f32_to_hex(py_w_hi),
                    "prob_bits_hex": f32_to_hex(py_a["tp_probability_raw"]),
                    "seal_hex": py_a["provenance_seal_hash"],
                },
                "nf": nf_a,
                "nc": nc_a,
                "js": js_a,
                "cmd": cmd,
            })

        # 72 pre-committed ABI 402 S-PUB cases
        for c in spub_doc["cases"]:
            cid = c["id"]
            rec = c["input"]["record"]
            py_a = vc.adjudicate_record(rec, router_model, [])
            py_w_lo, py_w_hi = vc.compute_wilson_ci95_raw(int(rec["repro_passes"]), int(rec["repro_attempts"]))
            nf_a = native_adjudicate_spub(fresh_lib, rec, c_trees_spub, ntrees_spub, base_spub, vc)
            nc_a = (
                native_adjudicate_spub(checked_in_lib, rec, c_trees_spub, ntrees_spub, base_spub, vc)
                if checked_in_lib is not None
                else None
            )
            js_a = js_out["spub"][cid] if js_out is not None else None

            for other in [x for x in (nf_a, nc_a, js_a) if x is not None]:
                if (
                    other["sweep_digest_hex"] != py_a["sweep_digest_hex"]
                    or other["claims_passed"] != py_a["claims_passed"]
                    or other["failed_index"] != py_a["failed_claim_index"]
                    or other["best_pattern_index"] != py_a["best_pattern_index"]
                    or other["ambiguous"] != bool(py_a["lexer_ambiguous"])
                ):
                    three_rt_upstream_div += 1

            lang_code = vc.infer_lang_code(rec.get("file_path", ""), rec.get("language"))
            sweep_res = vc.sweep_needles_aho_corasick(rec["source_snippet"], rec["claims"], lang_code)
            pos_anchor = bool(vc.positive_anchor_ok(sweep_res["claim_results"]))
            static_pol = bool(vc.static_invariant_polarity_ok(sweep_res["claim_results"]))
            py_feats_hex = [f32_to_hex(x) for x in nf_a["features"]]
            if js_a is not None:
                if (
                    js_a["features_hex"] != py_feats_hex
                    or bool(js_a["pos_anchor"]) != pos_anchor
                    or bool(js_a["static_pol"]) != static_pol
                ):
                    py_vs_js_feat_flag_div = (py_vs_js_feat_flag_div or 0) + 1

            has_s3 = 1 if rec.get("s3_passes") is not None else 0
            has_s4 = 1 if rec.get("s4_passes") is not None else 0
            s3_p = int(rec["s3_passes"]) if has_s3 else 0
            s4_p = int(rec["s4_passes"]) if has_s4 else 0
            ambig = 1 if nf_a["ambiguous"] else 0
            feats_hex_str = " ".join(h[2:] for h in py_feats_hex)
            cmd = (
                f"ADJUDICATE 0 {len(rec['claims'])} {nf_a['claims_passed']} {nf_a['failed_index']} "
                f"{ambig} {1 if pos_anchor else 0} {1 if static_pol else 0} {int(rec['has_static_invariant'])} "
                f"{int(rec['stage_mask'])} {int(rec['repro_passes'])} {int(rec['repro_attempts'])} "
                f"{has_s3} {s3_p} {has_s4} {s4_p} {nf_a['sweep_digest_hex'][2:]} {nf_a['best_pattern_index']} {feats_hex_str}"
            )
            adj_records_meta.append({
                "case_id": cid,
                "abi_mode": "ABI_402_STAGE_V2",
                "published_dossier": None,
                "py": {
                    "verdict": int(py_a["verdict_state"]),
                    "router_action": int(py_a["router_action"]),
                    "highest_stage": int(py_a["highest_stage"]),
                    "eff_quorum": bool(py_a["repro_quorum_met"]),
                    "s3_quorum": bool(py_a["s3_quorum_met"]),
                    "s4_quorum": bool(py_a["s4_quorum_met"]),
                    "wilson_lo_hex": f32_to_hex(py_w_lo),
                    "wilson_hi_hex": f32_to_hex(py_w_hi),
                    "prob_bits_hex": f32_to_hex(py_a["tp_probability_raw"]),
                    "seal_hex": py_a["provenance_seal_hash"],
                },
                "nf": nf_a,
                "nc": nc_a,
                "js": js_a,
                "cmd": cmd,
            })

        # Compose single clean-room command stream
        cr_cmds: list[str] = []
        for v in o3["fnv1a64_identifier_vectors"]:
            cr_cmds.append(f"FNV1A64 {v['identifier'].encode('utf-8').hex()}")
        for v in o3["splitmix64_vectors"]:
            cr_cmds.append(f"SPLITMIX64 {v['input_hex'][2:]}")
        for w in wilson_tasks:
            cr_cmds.append(f"WILSON {w['k']} {w['n']}")
        cr_cmds.extend(format_load_model_lines(dossiers_doc["router_model"]))
        for m in adj_records_meta[:5]:
            cr_cmds.append(m["cmd"])
        cr_cmds.extend(format_load_model_lines(router_model))
        for m in adj_records_meta[5:]:
            cr_cmds.append(m["cmd"])
        zero_feats_hex = " ".join(["00000000"] * NFEAT)
        for tc in vcr02_cases:
            cr_cmds.extend(format_load_vcr02_lines(tc))
            cr_cmds.append(f"GBDT_EVAL {zero_feats_hex}")

        cr_lines = run_cleanroom_protocol(cleanroom_bin, cr_cmds)
        pos = 0

        # 1. FNV-1a64 + SplitMix64 (6 vectors)
        fnv_rows: list[dict[str, Any]] = []
        fnv_sm_div = 0
        for v in o3["fnv1a64_identifier_vectors"]:
            parts = cr_lines[pos].split()
            pos += 1
            if len(parts) != 2 or parts[0] != "OK":
                raise Phase9Error(f"clean-room FNV1A64 failed for {v['id']}: {parts}")
            cr_hex = parts[1]
            py_hashes = vc.tokenize_identifier_hashes(v["identifier"])
            py_hex = py_hashes[0] if len(py_hashes) == 1 else "ERR"
            js_hex = js_out["fnv1a64"][v["id"]] if js_out is not None else None
            exp_hex = v["expected_hex"]
            if cr_hex != exp_hex or py_hex != exp_hex or (js_hex is not None and js_hex != exp_hex):
                fnv_sm_div += 1
            fnv_rows.append({
                "id": v["id"],
                "expected_hex": exp_hex,
                "cleanroom_hex": cr_hex,
                "python_hex": py_hex,
                "js_hex": js_hex,
            })

        sm_rows: list[dict[str, Any]] = []
        for v in o3["splitmix64_vectors"]:
            parts = cr_lines[pos].split()
            pos += 1
            if len(parts) != 2 or parts[0] != "OK":
                raise Phase9Error(f"clean-room SPLITMIX64 failed for {v['id']}: {parts}")
            cr_hex = parts[1]
            py_hex = f"0x{vc.vc_mix64(int(v['input_hex'], 16)):016x}"
            exp_hex = v["expected_hex"]
            if cr_hex != exp_hex or py_hex != exp_hex:
                fnv_sm_div += 1
            sm_rows.append({
                "id": v["id"],
                "input_hex": v["input_hex"],
                "expected_hex": exp_hex,
                "cleanroom_hex": cr_hex,
                "python_hex": py_hex,
            })

        # 2. Wilson 124 pairs (including direct O2 external oracle check, P9-05)
        wilson_quorum_div = 0
        wilson_cr_vs_nat_max_ulp = 0
        wilson_nf_vs_py_max_ulp = 0
        wilson_all_max_ulp = 0
        o2_q_matches = 0
        o2_q_mismatches = 0
        o2_max_abs_delta = 0.0
        wilson_all_rows: list[dict[str, Any]] = []
        for w in wilson_tasks:
            parts = cr_lines[pos].split()
            pos += 1
            if len(parts) != 4 or parts[0] != "OK":
                raise Phase9Error(f"clean-room WILSON failed for {w['id']}: {parts}")
            cr_lo, cr_hi, cr_q = parts[1], parts[2], parts[3] == "1"
            nf_w = native_wilson_eval(fresh_lib, w["k"], w["n"])
            nc_w = native_wilson_eval(checked_in_lib, w["k"], w["n"]) if checked_in_lib is not None else None
            py_lo_f, py_hi_f = vc.compute_wilson_ci95_raw(w["k"], w["n"])
            py_lo, py_hi = f32_to_hex(py_lo_f), f32_to_hex(py_hi_f)
            py_q = (w["n"] >= 4) and (vc.f32(py_lo_f) >= vc.f32(0.5))
            js_w = js_out["wilson"][w["id"]] if js_out is not None else None

            quorums = [cr_q, nf_w["quorum"], py_q]
            if nc_w is not None:
                quorums.append(nc_w["quorum"])
            if js_w is not None:
                quorums.append(bool(js_w["quorum"]))
            if len(set(quorums)) != 1:
                wilson_quorum_div += 1

            lo_list = [cr_lo, nf_w["lo_bits_hex"], py_lo]
            hi_list = [cr_hi, nf_w["hi_bits_hex"], py_hi]
            if nc_w is not None:
                lo_list.append(nc_w["lo_bits_hex"])
                hi_list.append(nc_w["hi_bits_hex"])
            if js_w is not None:
                lo_list.append(js_w["lo_bits_hex"])
                hi_list.append(js_w["hi_bits_hex"])

            if w["source"] == "O2":
                if all(q == w["expected_quorum"] for q in quorums):
                    o2_q_matches += 1
                else:
                    o2_q_mismatches += 1
                for lh in lo_list:
                    o2_max_abs_delta = max(o2_max_abs_delta, abs(_f32_from_bits_hex(lh) - w["exact_lower"]))
                for hh in hi_list:
                    o2_max_abs_delta = max(o2_max_abs_delta, abs(_f32_from_bits_hex(hh) - w["exact_upper"]))

            cr_nat_ulp = max(
                f32_ulp_delta_hex(cr_lo, nf_w["lo_bits_hex"]),
                f32_ulp_delta_hex(cr_hi, nf_w["hi_bits_hex"]),
            )
            if nc_w is not None:
                cr_nat_ulp = max(
                    cr_nat_ulp,
                    f32_ulp_delta_hex(cr_lo, nc_w["lo_bits_hex"]),
                    f32_ulp_delta_hex(cr_hi, nc_w["hi_bits_hex"]),
                )
            nf_py_ulp = max(
                f32_ulp_delta_hex(nf_w["lo_bits_hex"], py_lo),
                f32_ulp_delta_hex(nf_w["hi_bits_hex"], py_hi),
            )
            all_ulp = max(
                max(f32_ulp_delta_hex(a, b) for a in lo_list for b in lo_list),
                max(f32_ulp_delta_hex(a, b) for a in hi_list for b in hi_list),
            )
            wilson_cr_vs_nat_max_ulp = max(wilson_cr_vs_nat_max_ulp, cr_nat_ulp)
            wilson_nf_vs_py_max_ulp = max(wilson_nf_vs_py_max_ulp, nf_py_ulp)
            wilson_all_max_ulp = max(wilson_all_max_ulp, all_ulp)
            wilson_all_rows.append({
                "id": w["id"],
                "k": w["k"],
                "n": w["n"],
                "quorum": cr_q,
                "cleanroom_lo_hex": cr_lo,
                "cleanroom_hi_hex": cr_hi,
                "native_fresh_lo_hex": nf_w["lo_bits_hex"],
                "native_fresh_hi_hex": nf_w["hi_bits_hex"],
                "python_lo_hex": py_lo,
                "python_hi_hex": py_hi,
                "js_lo_hex": js_w["lo_bits_hex"] if js_w is not None else None,
                "js_hi_hex": js_w["hi_bits_hex"] if js_w is not None else None,
                "cleanroom_vs_native_ulp": cr_nat_ulp,
                "all_pairs_ulp": all_ulp,
            })

        # 3. 77 Adjudication cases including all 4 auxiliary C11 outputs (P9-04)
        load1 = cr_lines[pos]
        pos += 1
        if not load1.startswith("OK LOADED "):
            raise Phase9Error(f"clean-room LOAD_MODEL (dossiers) failed: {load1}")

        adj_rows: list[dict[str, Any]] = []
        adj_dec_div = 0
        adj_seal_div = 0
        adj_aux_div = 0
        adj_cr_nat_max_ulp = 0
        adj_nf_py_max_ulp = 0
        adj_all_max_ulp = 0

        for idx, meta in enumerate(adj_records_meta):
            if idx == 5:
                load2 = cr_lines[pos]
                pos += 1
                if not load2.startswith("OK LOADED "):
                    raise Phase9Error(f"clean-room LOAD_MODEL (spub) failed: {load2}")
            parts = cr_lines[pos].split()
            pos += 1
            if len(parts) != 11 or parts[0] != "OK":
                raise Phase9Error(f"clean-room ADJUDICATE failed for {meta['case_id']}: {parts}")
            cr_v = int(parts[1])
            cr_act = int(parts[2])
            cr_stg = int(parts[3])
            cr_q = parts[4] == "1"
            cr_s3_q = parts[5] == "1"
            cr_s4_q = parts[6] == "1"
            cr_prob = parts[7]
            cr_w_lo = parts[8]
            cr_w_hi = parts[9]
            cr_seal = parts[10]

            nf = meta["nf"]
            nc = meta["nc"]
            py = meta["py"]
            js = meta["js"]

            live_set = [
                (cr_v, cr_act, cr_stg, cr_q),
                (nf["verdict"], nf["router_action"], nf["highest_stage"], nf["eff_quorum"]),
                (py["verdict"], py["router_action"], py["highest_stage"], py["eff_quorum"]),
            ]
            if nc is not None:
                live_set.append((nc["verdict"], nc["router_action"], nc["highest_stage"], nc["eff_quorum"]))
            if js is not None:
                live_set.append((js["verdict"], js["router_action"], js["highest_stage"], js["eff_quorum"]))
            pub = meta["published_dossier"]
            if pub is not None:
                live_set.append((
                    int(pub["verdict_state"]),
                    int(pub["router_action"]),
                    int(pub["highest_stage"]),
                    bool(pub["repro_quorum_met"]),
                ))
            if len(set(live_set)) != 1:
                adj_dec_div += 1

            # Compare C11 auxiliary outputs: s3_quorum, s4_quorum, wilson_lo_hex, wilson_hi_hex across ALL runtimes including JS (P9-04)
            s3_set = {cr_s3_q, nf["s3_quorum"], py["s3_quorum"]}
            s4_set = {cr_s4_q, nf["s4_quorum"], py["s4_quorum"]}
            if nc is not None:
                s3_set.add(nc["s3_quorum"])
                s4_set.add(nc["s4_quorum"])
            if js is not None:
                s3_set.add(bool(js["s3_quorum"]))
                s4_set.add(bool(js["s4_quorum"]))
            wlo_nat_ulp = f32_ulp_delta_hex(cr_w_lo, nf["wilson_lo_hex"])
            whi_nat_ulp = f32_ulp_delta_hex(cr_w_hi, nf["wilson_hi_hex"])
            if nc is not None:
                wlo_nat_ulp = max(wlo_nat_ulp, f32_ulp_delta_hex(cr_w_lo, nc["wilson_lo_hex"]))
                whi_nat_ulp = max(whi_nat_ulp, f32_ulp_delta_hex(cr_w_hi, nc["wilson_hi_hex"]))
            wlo_all = [cr_w_lo, nf["wilson_lo_hex"], py["wilson_lo_hex"]] + ([js["wilson_lo_hex"]] if js is not None else [])
            whi_all = [cr_w_hi, nf["wilson_hi_hex"], py["wilson_hi_hex"]] + ([js["wilson_hi_hex"]] if js is not None else [])
            w_all_ulp = max(
                max(f32_ulp_delta_hex(a, b) for a in wlo_all for b in wlo_all),
                max(f32_ulp_delta_hex(a, b) for a in whi_all for b in whi_all),
            )
            if len(s3_set) != 1 or len(s4_set) != 1 or wlo_nat_ulp != 0 or whi_nat_ulp != 0 or w_all_ulp > 2:
                adj_aux_div += 1

            seals = [cr_seal, nf["seal_hex"], py["seal_hex"]]
            if nc is not None:
                seals.append(nc["seal_hex"])
            if js is not None:
                seals.append(js["seal_hex"])
            if pub is not None:
                seals.append(str(pub["provenance_seal_hash"]))
            if len(set(seals)) != 1:
                adj_seal_div += 1

            cr_nat_ulp = f32_ulp_delta_hex(cr_prob, nf["prob_bits_hex"])
            if nc is not None:
                cr_nat_ulp = max(cr_nat_ulp, f32_ulp_delta_hex(cr_prob, nc["prob_bits_hex"]))
            nf_py_ulp = f32_ulp_delta_hex(nf["prob_bits_hex"], py["prob_bits_hex"])
            probs = [cr_prob, nf["prob_bits_hex"], py["prob_bits_hex"]]
            if nc is not None:
                probs.append(nc["prob_bits_hex"])
            if js is not None:
                probs.append(js["prob_bits_hex"])
            all_ulp = max(f32_ulp_delta_hex(a, b) for a in probs for b in probs)

            adj_cr_nat_max_ulp = max(adj_cr_nat_max_ulp, cr_nat_ulp)
            adj_nf_py_max_ulp = max(adj_nf_py_max_ulp, nf_py_ulp)
            adj_all_max_ulp = max(adj_all_max_ulp, all_ulp)

            adj_rows.append({
                "case_id": meta["case_id"],
                "abi_mode": meta["abi_mode"],
                "verdict": VERDICTS[cr_v],
                "router_action": ACTIONS[cr_act],
                "highest_stage": cr_stg,
                "eff_quorum": cr_q,
                "s3_quorum": cr_s3_q,
                "s4_quorum": cr_s4_q,
                "wilson_lo_hex": cr_w_lo,
                "wilson_hi_hex": cr_w_hi,
                "cleanroom_prob_hex": cr_prob,
                "native_fresh_prob_hex": nf["prob_bits_hex"],
                "python_prob_hex": py["prob_bits_hex"],
                "js_prob_hex": js["prob_bits_hex"] if js is not None else None,
                "cleanroom_seal_hex": cr_seal,
                "native_fresh_seal_hex": nf["seal_hex"],
                "python_seal_hex": py["seal_hex"],
                "js_seal_hex": js["seal_hex"] if js is not None else None,
                "cleanroom_vs_native_ulp": cr_nat_ulp,
                "native_fresh_vs_python_ulp": nf_py_ulp,
                "all_pairs_ulp": all_ulp,
            })

        # 4. VC-R02 / R3-15 malformed GBDT tree rejections (6 cases)
        vcr02_rows: list[dict[str, Any]] = []
        zero_feats = [0.0] * NFEAT
        for tc in vcr02_cases:
            load_line = cr_lines[pos]
            pos += 1
            eval_line = cr_lines[pos]
            pos += 1
            cr_rej = load_line.startswith("ERR_INVALID") or eval_line.startswith("ERR_INVALID")
            nf_rej = native_test_vcr02(fresh_lib, tc)
            nc_rej = native_test_vcr02(checked_in_lib, tc) if checked_in_lib is not None else None
            py_trees = [{
                "si": t["si"],
                "sc": [_f32_from_bits_hex(h) for h in t["sc_hex"]],
                "lc": t["lc"],
                "rc": t["rc"],
                "bw": [_f32_from_bits_hex(h) for h in t["bw_hex"]],
            } for t in tc["trees"]]
            py_rej = False
            try:
                vc.eval_gbdt(py_trees, _f32_from_bits_hex(tc["base_score_hex"]), zero_feats)
            except ValueError:
                py_rej = True
            js_rej = bool(js_out["vcr02"][tc["id"]]["rejected"]) if js_out is not None else None
            vcr02_rows.append({
                "id": tc["id"],
                "description": tc["description"],
                "cleanroom_rejected": cr_rej,
                "native_fresh_rejected": nf_rej,
                "native_checked_in_rejected": nc_rej,
                "python_rejected": py_rej,
                "js_rejected": js_rej,
            })

        if pos != len(cr_lines):
            raise Phase9Error(f"clean-room protocol response length mismatch: consumed {pos} != {len(cr_lines)}")

        runtimes = ["cleanroom_c11", "native_fresh_build", "python"]
        if checked_in_lib is not None:
            runtimes.append("native_checked_in")
        if js_out is not None:
            runtimes.append("js")
        runtimes.sort()

        wilson_digest = sha256_bytes(
            json.dumps(
                [
                    {
                        "id": r["id"],
                        "k": r["k"],
                        "n": r["n"],
                        "quorum": r["quorum"],
                        "cleanroom_lo_hex": r["cleanroom_lo_hex"],
                        "cleanroom_hi_hex": r["cleanroom_hi_hex"],
                        "native_fresh_lo_hex": r["native_fresh_lo_hex"],
                        "native_fresh_hi_hex": r["native_fresh_hi_hex"],
                        "python_lo_hex": r["python_lo_hex"],
                        "python_hi_hex": r["python_hi_hex"],
                    }
                    for r in wilson_all_rows
                ],
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")
        )
        case_digest = sha256_bytes(
            json.dumps(
                [
                    {
                        "case_id": r["case_id"],
                        "abi_mode": r["abi_mode"],
                        "verdict": r["verdict"],
                        "router_action": r["router_action"],
                        "highest_stage": r["highest_stage"],
                        "eff_quorum": r["eff_quorum"],
                        "s3_quorum": r["s3_quorum"],
                        "s4_quorum": r["s4_quorum"],
                        "wilson_lo_hex": r["wilson_lo_hex"],
                        "wilson_hi_hex": r["wilson_hi_hex"],
                        "cleanroom_prob_hex": r["cleanroom_prob_hex"],
                        "native_fresh_prob_hex": r["native_fresh_prob_hex"],
                        "python_prob_hex": r["python_prob_hex"],
                        "cleanroom_seal_hex": r["cleanroom_seal_hex"],
                        "native_fresh_seal_hex": r["native_fresh_seal_hex"],
                        "python_seal_hex": r["python_seal_hex"],
                    }
                    for r in adj_rows
                ],
                sort_keys=True,
                separators=(",", ":"),
            ).encode("ascii")
        )

        sample_wilson = wilson_all_rows[:6] + wilson_all_rows[len(o2["cases"]) : len(o2["cases"]) + 4]

        return {
            "runtimes_executed": runtimes,
            "three_runtime_upstream_divergences": three_rt_upstream_div,
            "python_vs_js_feature_flag_divergences": py_vs_js_feat_flag_div,
            "fnv1a64_and_splitmix64": {
                "vectors_checked": len(fnv_rows) + len(sm_rows),
                "divergences": fnv_sm_div,
                "fnv1a64_vectors": fnv_rows,
                "splitmix64_vectors": sm_rows,
            },
            "wilson_binary32": {
                "pairs_checked": len(wilson_all_rows),
                "external_o2_count": len(o2["cases"]),
                "external_o2_quorum_matches": o2_q_matches,
                "external_o2_quorum_mismatches": o2_q_mismatches,
                "external_o2_tolerance_abs": o2_tol,
                "external_o2_max_abs_delta": round(o2_max_abs_delta, 12),
                "disagreement_pairs_count": len(disagreement_pairs),
                "disagreement_pairs_sha256": disagreement_sha,
                "quorum_divergences": wilson_quorum_div,
                "cleanroom_vs_native_max_ulp": wilson_cr_vs_nat_max_ulp,
                "native_fresh_vs_python_max_ulp": wilson_nf_vs_py_max_ulp,
                "all_pairs_max_ulp": wilson_all_max_ulp,
                "wilson_rows_sha256": wilson_digest,
                "sample_rows": sample_wilson,
            },
            "adjudication_parity": {
                "cases_checked": len(adj_rows),
                "dossiers_abi401_count": 5,
                "spub_abi402_count": 72,
                "decision_divergences": adj_dec_div,
                "seal_divergences": adj_seal_div,
                "aux_output_divergences": adj_aux_div,
                "cleanroom_vs_native_max_ulp": adj_cr_nat_max_ulp,
                "native_fresh_vs_python_max_ulp": adj_nf_py_max_ulp,
                "all_pairs_max_ulp": adj_all_max_ulp,
                "case_digest_sha256": case_digest,
                "cases": adj_rows,
            },
            "vcr02_malformed_tree_rejections": {
                "cases_checked": len(vcr02_rows),
                "all_rejected": all(
                    r["cleanroom_rejected"]
                    and r["native_fresh_rejected"]
                    and r["python_rejected"]
                    and (r["native_checked_in_rejected"] in (True, None))
                    and (r["js_rejected"] in (True, None))
                    for r in vcr02_rows
                ),
                "cases": vcr02_rows,
            },
            "_adjudicate_cmds": [m["cmd"] for m in adj_records_meta],
            "_models": (dossiers_doc["router_model"], router_model),
        }


# ---------------------------------------------------------------------------
# 4 Live Negative Controls (NC-P9-1..4)
# ---------------------------------------------------------------------------
def run_live_negative_controls(
    verified_blobs: dict[str, bytes],
    merkle_doc: dict[str, Any],
    suite_res: dict[str, Any],
) -> list[dict[str, Any]]:
    controls: list[dict[str, Any]] = []

    base_merkle_errs = verify_merkle_dossier(merkle_doc, DEFAULT_ROOT, recompute_disk=False)
    if base_merkle_errs:
        raise Phase9Error(f"NC baseline Merkle dossier failed static verify: {base_merkle_errs}")

    # NC-P9-1: 1-nibble mutant of CR_VCVD_SALT_64 on identical 77 inputs
    orig_c_bytes = verified_blobs[CLEANROOM_C_REL]
    orig_c = orig_c_bytes.decode("utf-8")
    salt_old = "UINT64_C(0x5645524943554C34)"
    salt_new = "UINT64_C(0x5645524943554C35)"
    if orig_c.count(salt_old) != 1:
        raise Phase9Error("NC-P9-1 could not locate unique CR_VCVD_SALT_64 constant")
    with tempfile.TemporaryDirectory(prefix="vc-p9-nc1-") as td:
        td_path = Path(td)
        mut_bin = td_path / "cleanroom_mutant"
        mut_bytes = orig_c.replace(salt_old, salt_new, 1).encode("utf-8")
        compile_cleanroom_binary(None, mut_bin, src_bytes=mut_bytes)
        m_doss, m_spub = suite_res["_models"]
        cmds: list[str] = []
        cmds.extend(format_load_model_lines(m_doss))
        cmds.extend(suite_res["_adjudicate_cmds"][:5])
        cmds.extend(format_load_model_lines(m_spub))
        cmds.extend(suite_res["_adjudicate_cmds"][5:])
        out_lines = run_cleanroom_protocol(mut_bin, cmds)
        mut_seals = [ln.split()[10] for ln in out_lines if ln.startswith("OK ") and not ln.startswith("OK LOADED")]
        ref_seals = [r["cleanroom_seal_hex"] for r in suite_res["adjudication_parity"]["cases"]]
        if len(mut_seals) != len(ref_seals) or len(ref_seals) != 77:
            raise Phase9Error(f"NC-P9-1 mutant output count mismatch: {len(mut_seals)} vs {len(ref_seals)}")
        mismatches = sum(1 for a, b in zip(mut_seals, ref_seals) if a != b)
    nc1_obs = [f"vcvd_seal_mismatches:{mismatches}/{len(ref_seals)}"]
    nc1_exp = [f"vcvd_seal_mismatches:{len(ref_seals)}/{len(ref_seals)}"]
    controls.append({
        "id": "NC-P9-1-cleanroom-c11-salt-mutant",
        "caught": nc1_obs == nc1_exp,
        "expected_errors": nc1_exp,
        "observed_errors": nc1_obs,
        "detail": (
            "1-nibble mutation of CR_VCVD_SALT_64 (0x...34 -> 0x...35) in temp copy of "
            "cleanroom_spec_verifier.c replayed on identical 77 adjudication inputs caught 77/77 seal mismatches."
        ),
    })

    # NC-P9-2: Clean-room isolation checker rejects injected #include "vericull_core.h"
    _, clean_errs = check_cleanroom_source(src_bytes=orig_c_bytes)
    if clean_errs:
        raise Phase9Error(f"NC-P9-2 clean baseline failed: {clean_errs}")
    _, bad_errs = check_cleanroom_source(src_bytes=('#include "vericull_core.h"\n' + orig_c).encode("utf-8"))
    nc2_exp = [
        "clean-room C11 source references forbidden repository path 'vericull_core.h'",
        "clean-room line 1 uses disallowed non-system #include '\"vericull_core.h\"'",
    ]
    controls.append({
        "id": "NC-P9-2-cleanroom-repo-header-injection",
        "caught": bad_errs == nc2_exp,
        "expected_errors": nc2_exp,
        "observed_errors": bad_errs,
        "detail": (
            "Injecting #include \"vericull_core.h\" into temp copy of cleanroom_spec_verifier.c "
            "(verified clean baseline first) is rejected by check_cleanroom_source with exact errors."
        ),
    })

    # NC-P9-3: Merkle leaf 1-byte tamper, sibling 1-bit flip, and canonical side flip
    leaf0 = merkle_doc["leaves"][0]
    base_p0 = verify_inclusion_proof(
        leaf0["leaf_sha256"], leaf0["index"], merkle_doc["leaf_count"], leaf0["audit_path"], merkle_doc["merkle_root_sha256"]
    )
    if base_p0:
        raise Phase9Error(f"NC-P9-3 clean inclusion proof baseline failed: {base_p0}")
    raw0 = verified_blobs[leaf0["path"]]
    tampered_lhex = merkle_leaf_hash_bytes(leaf0["path"], raw0 + b"\x00").hex()
    e_leaf = verify_inclusion_proof(
        tampered_lhex, leaf0["index"], merkle_doc["leaf_count"], leaf0["audit_path"], merkle_doc["merkle_root_sha256"]
    )
    bad_sib_path = copy.deepcopy(leaf0["audit_path"])
    first_h = bad_sib_path[0]["hash"]
    bad_sib_path[0]["hash"] = first_h[:-1] + f"{int(first_h[-1], 16) ^ 1:x}"
    e_sib = verify_inclusion_proof(
        leaf0["leaf_sha256"], leaf0["index"], merkle_doc["leaf_count"], bad_sib_path, merkle_doc["merkle_root_sha256"]
    )
    bad_side_path = copy.deepcopy(leaf0["audit_path"])
    bad_side_path[0]["side"] = "left" if bad_side_path[0]["side"] == "right" else "right"
    e_side = verify_inclusion_proof(
        leaf0["leaf_sha256"], leaf0["index"], merkle_doc["leaf_count"], bad_side_path, merkle_doc["merkle_root_sha256"]
    )
    nc3_obs = e_leaf + e_sib + e_side
    nc3_exp = [
        "inclusion proof computed root does not match merkle_root_sha256",
        "inclusion proof computed root does not match merkle_root_sha256",
        "audit_path[0].side 'left' != canonical RFC 6962 side 'right'",
    ]
    controls.append({
        "id": "NC-P9-3-merkle-leaf-and-proof-tamper",
        "caught": nc3_obs == nc3_exp,
        "expected_errors": nc3_exp,
        "observed_errors": nc3_obs,
        "detail": (
            "Verified clean baseline first; 1-byte leaf tamper, 1-bit sibling hash flip, and "
            "canonical RFC 6962 direction side flip are all rejected with exact expected errors."
        ),
    })

    # NC-P9-4: RFC 6962 second-preimage forgery, path-swap forgery, and odd-leaf duplication guard
    l0_bytes = bytes.fromhex(merkle_doc["leaves"][0]["leaf_sha256"])
    l1_bytes = bytes.fromhex(merkle_doc["leaves"][1]["leaf_sha256"])
    l2_bytes = bytes.fromhex(merkle_doc["leaves"][2]["leaf_sha256"])
    internal_01 = merkle_node_hash_bytes(l0_bytes, l1_bytes)
    forged_leaf_01 = merkle_leaf_hash_bytes("internal_forgery", l0_bytes + l1_bytes)
    raw_0x00_vs_0x01 = hashlib.sha256(b"\x00" + l0_bytes + l1_bytes).digest()
    raw1 = verified_blobs[merkle_doc["leaves"][1]["path"]]
    swapped_path_leaf = merkle_leaf_hash_bytes(leaf0["path"], raw1).hex()
    rfc6962_n3 = merkle_tree_hash([l0_bytes, l1_bytes, l2_bytes])
    dup_last_n3 = merkle_node_hash_bytes(
        merkle_node_hash_bytes(l0_bytes, l1_bytes),
        merkle_node_hash_bytes(l2_bytes, l2_bytes),
    )
    nc4_obs: list[str] = []
    if forged_leaf_01 != internal_01 and raw_0x00_vs_0x01 != internal_01:
        nc4_obs.append("domain_separation_0x00_vs_0x01_rejected_second_preimage")
    if swapped_path_leaf != leaf0["leaf_sha256"] and swapped_path_leaf != merkle_doc["leaves"][1]["leaf_sha256"]:
        nc4_obs.append("path_bound_leaf_preimage_rejected_path_swap")
    if rfc6962_n3 != dup_last_n3:
        nc4_obs.append("rfc6962_k_split_diverged_from_cve_2012_2459_odd_leaf_duplication")
    nc4_exp = [
        "domain_separation_0x00_vs_0x01_rejected_second_preimage",
        "path_bound_leaf_preimage_rejected_path_swap",
        "rfc6962_k_split_diverged_from_cve_2012_2459_odd_leaf_duplication",
    ]
    controls.append({
        "id": "NC-P9-4-merkle-second-preimage-and-path-swap",
        "caught": nc4_obs == nc4_exp,
        "expected_errors": nc4_exp,
        "observed_errors": nc4_obs,
        "detail": (
            "Proves 0x00/0x01 domain separation blocks internal-node-as-leaf second preimages, "
            "path-bound leaf preimages block cross-file path swaps, and RFC 6962 k-split avoids "
            "CVE-2012-2459 odd-leaf duplication on n=3."
        ),
    })

    if not all(c["caught"] for c in controls):
        raise Phase9Error(f"Phase 9 live negative control failed: {controls}")
    return controls


# ---------------------------------------------------------------------------
# Report Builder & Golden Verifier
# ---------------------------------------------------------------------------
def expected_scope_boundary(*, has_js: bool) -> dict[str, Any]:
    sb = copy.deepcopy(CANONICAL_SCOPE_BOUNDARY_BASE)
    sb["three_runtime_upstream_divergences"] = 0
    sb["python_vs_js_feature_flag_divergences"] = 0 if has_js else None
    return sb


def build_artifacts(root: Path, *, require_js: bool = True) -> tuple[dict[str, Any], dict[str, Any]]:
    verified_blobs: dict[str, bytes] = {}
    merkle_doc = build_merkle_dossier(root, out_blobs=verified_blobs)
    merkle_bytes = render_json(merkle_doc)
    merkle_sha = sha256_bytes(merkle_bytes)

    js_eval_path = root / JS_EVAL_REL
    if not js_eval_path.is_file():
        raise Phase9Error(f"missing JS adapter {JS_EVAL_REL}")
    verified_blobs[JS_EVAL_REL] = js_eval_path.read_bytes()

    if sys.platform == "darwin":
        dylib_path = root / DYLIB_REL
        if not dylib_path.is_file():
            raise Phase9Error(f"missing checked-in Darwin dylib {DYLIB_REL}")
        verified_blobs[DYLIB_REL] = dylib_path.read_bytes()
        bf = load_json_strict_bytes(verified_blobs[BINARY_FACTS_REL])
        targets = bf.get("targets") if isinstance(bf, dict) else None
        core_t = next((t for t in targets if isinstance(t, dict) and t.get("id") == "vericull-core"), None) if isinstance(targets, list) else None
        exp_dylib_sha = (core_t.get("binary") or {}).get("sha256") if isinstance(core_t, dict) and isinstance(core_t.get("binary"), dict) else None
        if not is_hex64(exp_dylib_sha) or sha256_bytes(verified_blobs[DYLIB_REL]) != exp_dylib_sha:
            raise Phase9Error("checked-in Darwin dylib SHA-256 disagrees with binary-facts.json")

    manifest_doc = load_json_strict_bytes(verified_blobs[MANIFEST_REL])
    if (
        not isinstance(manifest_doc, dict)
        or not is_hex64(manifest_doc.get("gbdt_model_sha256"))
        or manifest_doc["gbdt_model_sha256"] != sha256_bytes(verified_blobs[MODEL_REL])
    ):
        raise Phase9Error("native/vericull-gbdt-v4.json SHA-256 disagrees with public/releases/manifest.json gbdt_model_sha256")

    src_info, src_errs = check_cleanroom_source(
        src_bytes=verified_blobs[CLEANROOM_C_REL],
        js_bytes=verified_blobs[JS_EVAL_REL],
    )
    if src_errs:
        raise Phase9Error("clean-room source isolation check failed: " + "; ".join(src_errs))

    mm_cnt, m_repo_cnt, dep_errs = verify_cleanroom_preprocessor_deps(
        Path("cleanroom_spec_verifier.c"), root, src_bytes=verified_blobs[CLEANROOM_C_REL]
    )
    if dep_errs or mm_cnt != 0 or m_repo_cnt != 0:
        raise Phase9Error("clean-room preprocessor dependency check failed: " + "; ".join(dep_errs))
    src_info["compiler_mm_user_headers_count"] = mm_cnt
    src_info["compiler_m_repo_deps_count"] = m_repo_cnt

    with tempfile.TemporaryDirectory(prefix="vc-p9-c11-bin-") as td:
        cr_bin = Path(td) / "cleanroom_spec_verifier"
        compile_cleanroom_binary(None, cr_bin, src_bytes=verified_blobs[CLEANROOM_C_REL])
        suite_res = execute_cross_family_suite(verified_blobs, cr_bin, require_js=require_js)

    if suite_res["three_runtime_upstream_divergences"] != 0:
        raise Phase9Error(f"3-runtime upstream divergences: {suite_res['three_runtime_upstream_divergences']}")
    if require_js and suite_res["python_vs_js_feature_flag_divergences"] != 0:
        raise Phase9Error(f"Python vs JS feature/flag divergences: {suite_res['python_vs_js_feature_flag_divergences']}")
    if suite_res["fnv1a64_and_splitmix64"]["divergences"] != 0:
        raise Phase9Error("FNV-1a64 / SplitMix64 divergence detected")
    wb = suite_res["wilson_binary32"]
    if wb["quorum_divergences"] != 0 or wb["external_o2_quorum_mismatches"] != 0 or wb["external_o2_quorum_matches"] != 14:
        raise Phase9Error("Wilson quorum or external O2 mismatch detected")
    if wb["external_o2_max_abs_delta"] > wb["external_o2_tolerance_abs"]:
        raise Phase9Error(f"Wilson O2 endpoint delta {wb['external_o2_max_abs_delta']} exceeds {wb['external_o2_tolerance_abs']}")
    if wb["cleanroom_vs_native_max_ulp"] != 0 or wb["all_pairs_max_ulp"] > 2:
        raise Phase9Error("Wilson ULP threshold exceeded")
    ap = suite_res["adjudication_parity"]
    if ap["decision_divergences"] != 0 or ap["seal_divergences"] != 0 or ap["aux_output_divergences"] != 0:
        raise Phase9Error("adjudication decision/seal/aux divergence detected")
    if ap["cleanroom_vs_native_max_ulp"] != 0 or ap["all_pairs_max_ulp"] > 2:
        raise Phase9Error("adjudication ULP threshold exceeded")
    if not suite_res["vcr02_malformed_tree_rejections"]["all_rejected"]:
        raise Phase9Error("not all VC-R02 malformed models were rejected")

    controls = run_live_negative_controls(verified_blobs, merkle_doc, suite_res)

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "generated_on": GENERATED_ON,
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "field_exploit_execution": 0,
        "composite_score": "none",
        "human_auditor_decision": None,
        "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
        "manifesto_anchor": {
            "ko": MANIFESTO_KO,
            "en": MANIFESTO_EN,
            "author": MANIFESTO_AUTHOR,
        },
        "native_source_sha256": sha256_bytes(verified_blobs[HEADER_REL] + b"\n" + verified_blobs[SOURCE_REL]),
        "native_source_sha256_formula": NATIVE_SOURCE_FORMULA,
        "runtimes_executed": suite_res["runtimes_executed"],
        "cleanroom_source": src_info,
        "scope_boundary": expected_scope_boundary(has_js=require_js),
        "fnv1a64_and_splitmix64": suite_res["fnv1a64_and_splitmix64"],
        "wilson_binary32": wb,
        "adjudication_parity": ap,
        "vcr02_malformed_tree_rejections": suite_res["vcr02_malformed_tree_rejections"],
        "merkle_transparency_dossier": {
            "path": MERKLE_REL,
            "sha256": merkle_sha,
            "algorithm": merkle_doc["algorithm"],
            "leaf_domain_formula": merkle_doc["leaf_domain_formula"],
            "node_domain_formula": merkle_doc["node_domain_formula"],
            "tree_size": merkle_doc["leaf_count"],
            "merkle_root_sha256": merkle_doc["merkle_root_sha256"],
            "inclusion_proofs_verified": merkle_doc["leaf_count"],
            "cve_2012_2459_odd_leaf_duplication_prevented": True,
        },
        "negative_controls": controls,
        "summary": {
            "cleanroom_isolation_verified": src_info["isolation_verified"],
            "fnv_splitmix_vectors_checked": suite_res["fnv1a64_and_splitmix64"]["vectors_checked"],
            "fnv_splitmix_divergences": suite_res["fnv1a64_and_splitmix64"]["divergences"],
            "wilson_pairs_checked": wb["pairs_checked"],
            "wilson_external_o2_quorum_matches": wb["external_o2_quorum_matches"],
            "wilson_quorum_divergences": wb["quorum_divergences"],
            "adjudication_cases_checked": ap["cases_checked"],
            "adjudication_decision_divergences": ap["decision_divergences"],
            "adjudication_seal_divergences": ap["seal_divergences"],
            "adjudication_aux_output_divergences": ap["aux_output_divergences"],
            "vcr02_malformed_models_rejected": sum(
                1 for r in suite_res["vcr02_malformed_tree_rejections"]["cases"] if r["cleanroom_rejected"]
            ),
            "vcr02_malformed_models_total": suite_res["vcr02_malformed_tree_rejections"]["cases_checked"],
            "merkle_leaves": merkle_doc["leaf_count"],
            "merkle_inclusion_proofs_verified": merkle_doc["leaf_count"],
            "negative_controls_caught": sum(1 for c in controls if c["caught"]),
            "negative_controls_total": len(controls),
        },
    }
    clean_errs = check_decoded_clean(json.loads(json.dumps(report)), REPORT_REL)
    if clean_errs:
        raise Phase9Error("; ".join(clean_errs))
    return merkle_doc, report


def _verify_static_report_structure(doc: Any, merkle_doc: Any) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["phase9 report root must be a JSON object"]
    if set(doc.keys()) != EXPECTED_REPORT_TOP_KEYS:
        errs.append(f"unexpected top-level keys: {sorted(set(doc.keys()) ^ EXPECTED_REPORT_TOP_KEYS)}")
    if doc.get("schema") != REPORT_SCHEMA:
        errs.append(f"unexpected schema: {doc.get('schema')!r}")
    if doc.get("generated_on") != GENERATED_ON:
        errs.append(f"unexpected generated_on: {doc.get('generated_on')!r}")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY":
        errs.append("accreditation_status must be NOT_ACCREDITED_DRY_LAB_ONLY")
    if not is_exact_int(doc.get("field_exploit_execution")) or doc.get("field_exploit_execution") != 0:
        errs.append("field_exploit_execution must be integer 0")
    if doc.get("composite_score") != "none" or doc.get("human_auditor_decision") is not None:
        errs.append("composite_score must be 'none' and human_auditor_decision must be null")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append("machine_gate_verdict must be REQUIRES_HUMAN_AUDIT")

    anchor = doc.get("manifesto_anchor")
    if (
        not isinstance(anchor, dict)
        or set(anchor.keys()) != {"author", "en", "ko"}
        or anchor.get("ko") != MANIFESTO_KO
        or anchor.get("en") != MANIFESTO_EN
        or anchor.get("author") != MANIFESTO_AUTHOR
    ):
        errs.append("manifesto_anchor mismatch")

    if doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append("native_source_sha256_formula mismatch")
    if not is_hex64(doc.get("native_source_sha256")):
        errs.append("native_source_sha256 must be 64-lowercase-hex")

    # Runtimes roster check (strict type guard before set(), P9-07)
    rt = doc.get("runtimes_executed")
    valid_rt = {"cleanroom_c11", "js", "native_checked_in", "native_fresh_build", "python"}
    rt_all_str = isinstance(rt, list) and all(isinstance(x, str) for x in rt)
    if (
        not rt_all_str
        or rt != sorted(set(rt))
        or not set(rt).issubset(valid_rt)
        or not {"cleanroom_c11", "native_fresh_build", "python"}.issubset(set(rt))
    ):
        errs.append("runtimes_executed roster invalid")
    has_js_in_report = rt_all_str and "js" in rt
    has_nc_in_report = rt_all_str and "native_checked_in" in rt

    # Clean-room source metadata
    cs = doc.get("cleanroom_source")
    if not isinstance(cs, dict) or set(cs.keys()) != EXPECTED_CLEANROOM_SRC_KEYS:
        errs.append("cleanroom_source must have exact schema keys")
    else:
        if cs.get("path") != CLEANROOM_C_REL or cs.get("js_adapter_path") != JS_EVAL_REL:
            errs.append("cleanroom_source paths mismatch")
        if not is_hex64(cs.get("sha256")) or not is_hex64(cs.get("js_adapter_sha256")):
            errs.append("cleanroom_source sha256 or js_adapter_sha256 invalid")
        if not is_exact_int(cs.get("bytes")) or cs["bytes"] <= 0:
            errs.append("cleanroom_source.bytes must be positive integer")
        if cs.get("compiler_flags") != list(CLEANROOM_COMPILER_FLAGS):
            errs.append("cleanroom_source.compiler_flags mismatch")
        if cs.get("allowed_headers") != list(ALLOWED_C11_HEADERS) or cs.get("observed_headers") != list(ALLOWED_C11_HEADERS):
            errs.append("cleanroom_source headers mismatch")
        if not is_exact_int(cs.get("repo_headers_count")) or cs["repo_headers_count"] != 0:
            errs.append("cleanroom_source.repo_headers_count must be 0")
        if not is_exact_int(cs.get("compiler_mm_user_headers_count")) or cs["compiler_mm_user_headers_count"] != 0:
            errs.append("cleanroom_source.compiler_mm_user_headers_count must be 0")
        if not is_exact_int(cs.get("compiler_m_repo_deps_count")) or cs["compiler_m_repo_deps_count"] != 0:
            errs.append("cleanroom_source.compiler_m_repo_deps_count must be 0")
        if cs.get("sanitized_env_build") is not True or cs.get("pedantic_c11_verified") is not True:
            errs.append("cleanroom_source sanitized_env_build and pedantic_c11_verified must be true")
        if cs.get("isolation_verified") is not True:
            errs.append("cleanroom_source.isolation_verified must be true")

    # Canonical scope_boundary exact equality check (P9-03)
    sb = doc.get("scope_boundary")
    if not isinstance(sb, dict) or set(sb.keys()) != EXPECTED_SCOPE_KEYS:
        errs.append("scope_boundary must have exact schema keys")
    elif not exact_eq(sb, expected_scope_boundary(has_js=has_js_in_report)):
        errs.append("scope_boundary disagrees with canonical Phase 9 scope declaration")

    # FNV-1a64 and SplitMix64
    fs = doc.get("fnv1a64_and_splitmix64")
    if not isinstance(fs, dict) or set(fs.keys()) != EXPECTED_FNV_SECTION_KEYS:
        errs.append("fnv1a64_and_splitmix64 must have exact schema keys")
    else:
        fv = fs.get("fnv1a64_vectors")
        sv = fs.get("splitmix64_vectors")
        if not isinstance(fv, list) or len(fv) != 3 or not isinstance(sv, list) or len(sv) != 3:
            errs.append("fnv1a64_and_splitmix64 must carry 3 FNV and 3 SplitMix vectors")
        else:
            fnv_ids: list[str] = []
            for i, row in enumerate(fv):
                if not isinstance(row, dict) or set(row.keys()) != {"cleanroom_hex", "expected_hex", "id", "js_hex", "python_hex"}:
                    errs.append(f"fnv1a64_vectors[{i}] schema invalid")
                    continue
                if isinstance(row.get("id"), str):
                    fnv_ids.append(row["id"])
                exp = row.get("expected_hex")
                if not is_hex16(exp) or row.get("cleanroom_hex") != exp or row.get("python_hex") != exp:
                    errs.append(f"fnv1a64_vectors[{i}] cleanroom/python hex disagrees with expected_hex")
                if has_js_in_report:
                    if row.get("js_hex") != exp:
                        errs.append(f"fnv1a64_vectors[{i}] js_hex disagrees with expected_hex")
                elif row.get("js_hex") is not None:
                    errs.append(f"fnv1a64_vectors[{i}] js_hex must be null when js not in runtimes_executed")
            if tuple(fnv_ids) != EXPECTED_FNV_IDS:
                errs.append("fnv1a64_vectors ID sequence mismatch")
            sm_ids: list[str] = []
            for i, row in enumerate(sv):
                if not isinstance(row, dict) or set(row.keys()) != {"cleanroom_hex", "expected_hex", "id", "input_hex", "python_hex"}:
                    errs.append(f"splitmix64_vectors[{i}] schema invalid")
                    continue
                if isinstance(row.get("id"), str):
                    sm_ids.append(row["id"])
                exp = row.get("expected_hex")
                if not is_hex16(exp) or not is_hex16(row.get("input_hex")) or row.get("cleanroom_hex") != exp or row.get("python_hex") != exp:
                    errs.append(f"splitmix64_vectors[{i}] hex disagrees with expected_hex")
            if tuple(sm_ids) != EXPECTED_SPLITMIX_IDS:
                errs.append("splitmix64_vectors ID sequence mismatch")
        if not is_exact_int(fs.get("vectors_checked")) or fs["vectors_checked"] != 6:
            errs.append("fnv1a64_and_splitmix64.vectors_checked must be 6")
        if not is_exact_int(fs.get("divergences")) or fs["divergences"] != 0:
            errs.append("fnv1a64_and_splitmix64.divergences must be 0")

    # Wilson binary32 (P9-05 external O2 bounds + P9-07 continue guard on invalid js_lo/js_hi)
    wb = doc.get("wilson_binary32")
    if not isinstance(wb, dict) or set(wb.keys()) != EXPECTED_WILSON_SECTION_KEYS:
        errs.append("wilson_binary32 must have exact schema keys")
    else:
        if not is_exact_int(wb.get("pairs_checked")) or wb["pairs_checked"] != 124:
            errs.append("wilson_binary32.pairs_checked must be 124")
        if not is_exact_int(wb.get("external_o2_count")) or wb["external_o2_count"] != 14:
            errs.append("wilson_binary32.external_o2_count must be 14")
        if not is_exact_int(wb.get("external_o2_quorum_matches")) or wb["external_o2_quorum_matches"] != 14:
            errs.append("wilson_binary32.external_o2_quorum_matches must be 14")
        if not is_exact_int(wb.get("external_o2_quorum_mismatches")) or wb["external_o2_quorum_mismatches"] != 0:
            errs.append("wilson_binary32.external_o2_quorum_mismatches must be 0")
        o2_tol = wb.get("external_o2_tolerance_abs")
        o2_delta = wb.get("external_o2_max_abs_delta")
        if not is_finite_number(o2_tol) or abs(float(o2_tol) - 2e-6) > 1e-12:
            errs.append("wilson_binary32.external_o2_tolerance_abs must be 2e-6")
        if not is_finite_number(o2_delta) or not (0.0 <= float(o2_delta) <= 2e-6):
            errs.append("wilson_binary32.external_o2_max_abs_delta must be in [0, 2e-6]")
        if not is_exact_int(wb.get("disagreement_pairs_count")) or wb["disagreement_pairs_count"] != 110:
            errs.append("wilson_binary32.disagreement_pairs_count must be 110")
        if not is_hex64(wb.get("disagreement_pairs_sha256")) or not is_hex64(wb.get("wilson_rows_sha256")):
            errs.append("wilson_binary32 SHA-256 digests invalid")
        if not is_exact_int(wb.get("quorum_divergences")) or wb["quorum_divergences"] != 0:
            errs.append("wilson_binary32.quorum_divergences must be 0")
        if not is_exact_int(wb.get("cleanroom_vs_native_max_ulp")) or wb["cleanroom_vs_native_max_ulp"] != 0:
            errs.append("wilson_binary32.cleanroom_vs_native_max_ulp must be 0")
        nf_py_max = wb.get("native_fresh_vs_python_max_ulp")
        all_max = wb.get("all_pairs_max_ulp")
        if not is_exact_int(nf_py_max) or not (0 <= nf_py_max <= 2):
            errs.append("wilson_binary32.native_fresh_vs_python_max_ulp must be in 0..2")
        if not is_exact_int(all_max) or not (0 <= all_max <= 2):
            errs.append("wilson_binary32.all_pairs_max_ulp must be in 0..2")
        elif is_exact_int(nf_py_max) and all_max < nf_py_max:
            errs.append("wilson_binary32.all_pairs_max_ulp < native_fresh_vs_python_max_ulp")
        srows = wb.get("sample_rows")
        if not isinstance(srows, list) or len(srows) != 10:
            errs.append("wilson_binary32.sample_rows must contain 10 rows")
        else:
            want_sr_keys = {
                "all_pairs_ulp", "cleanroom_hi_hex", "cleanroom_lo_hex", "cleanroom_vs_native_ulp",
                "id", "js_hi_hex", "js_lo_hex", "k", "n",
                "native_fresh_hi_hex", "native_fresh_lo_hex", "python_hi_hex", "python_lo_hex", "quorum",
            }
            for i, sr in enumerate(srows):
                if not isinstance(sr, dict) or set(sr.keys()) != want_sr_keys:
                    errs.append(f"wilson_binary32.sample_rows[{i}] schema invalid")
                    continue
                if not isinstance(sr.get("id"), str) or not sr["id"]:
                    errs.append(f"wilson_binary32.sample_rows[{i}] id invalid")
                sk, sn = sr.get("k"), sr.get("n")
                if not is_exact_int(sk) or not is_exact_int(sn) or not (0 <= sk <= sn <= 100000):
                    errs.append(f"wilson_binary32.sample_rows[{i}] invalid k/n bounds")
                if not is_exact_bool(sr.get("quorum")):
                    errs.append(f"wilson_binary32.sample_rows[{i}] quorum must be bool")
                cr_lo, cr_hi = sr.get("cleanroom_lo_hex"), sr.get("cleanroom_hi_hex")
                nf_lo, nf_hi = sr.get("native_fresh_lo_hex"), sr.get("native_fresh_hi_hex")
                py_lo, py_hi = sr.get("python_lo_hex"), sr.get("python_hi_hex")
                js_lo, js_hi = sr.get("js_lo_hex"), sr.get("js_hi_hex")
                if not all(is_hex8(h) for h in (cr_lo, cr_hi, nf_lo, nf_hi, py_lo, py_hi)):
                    errs.append(f"wilson_binary32.sample_rows[{i}] invalid binary32 hex bits")
                    continue
                if cr_lo != nf_lo or cr_hi != nf_hi:
                    errs.append(f"wilson_binary32.sample_rows[{i}] cleanroom != native_fresh bits")
                if has_js_in_report:
                    if not (is_hex8(js_lo) and is_hex8(js_hi)):
                        errs.append(f"wilson_binary32.sample_rows[{i}] missing js_lo_hex/js_hi_hex")
                        continue
                elif js_lo is not None or js_hi is not None:
                    errs.append(f"wilson_binary32.sample_rows[{i}] js fields must be null when js omitted")
                    continue
                if not is_exact_int(sr.get("cleanroom_vs_native_ulp")) or sr["cleanroom_vs_native_ulp"] != 0:
                    errs.append(f"wilson_binary32.sample_rows[{i}] cleanroom_vs_native_ulp must be 0")
                lo_l = [cr_lo, nf_lo, py_lo] + ([js_lo] if is_hex8(js_lo) else [])
                hi_l = [cr_hi, nf_hi, py_hi] + ([js_hi] if is_hex8(js_hi) else [])
                exp_all_ulp = max(
                    max(f32_ulp_delta_hex(a, b) for a in lo_l for b in lo_l),
                    max(f32_ulp_delta_hex(a, b) for a in hi_l for b in hi_l),
                )
                if (
                    not is_exact_int(sr.get("all_pairs_ulp"))
                    or sr["all_pairs_ulp"] != exp_all_ulp
                    or (is_exact_int(all_max) and sr["all_pairs_ulp"] > all_max)
                ):
                    errs.append(f"wilson_binary32.sample_rows[{i}] all_pairs_ulp mismatch or exceeds max")

    # Adjudication parity (77 cases + 4 aux outputs)
    ap = doc.get("adjudication_parity")
    if not isinstance(ap, dict) or set(ap.keys()) != EXPECTED_ADJ_SECTION_KEYS:
        errs.append("adjudication_parity must have exact schema keys")
    else:
        if not is_exact_int(ap.get("cases_checked")) or ap["cases_checked"] != 77:
            errs.append("adjudication_parity.cases_checked must be 77")
        if not is_exact_int(ap.get("dossiers_abi401_count")) or ap["dossiers_abi401_count"] != 5:
            errs.append("adjudication_parity.dossiers_abi401_count must be 5")
        if not is_exact_int(ap.get("spub_abi402_count")) or ap["spub_abi402_count"] != 72:
            errs.append("adjudication_parity.spub_abi402_count must be 72")
        if not is_exact_int(ap.get("decision_divergences")) or ap["decision_divergences"] != 0:
            errs.append("adjudication_parity.decision_divergences must be 0")
        if not is_exact_int(ap.get("seal_divergences")) or ap["seal_divergences"] != 0:
            errs.append("adjudication_parity.seal_divergences must be 0")
        if not is_exact_int(ap.get("aux_output_divergences")) or ap["aux_output_divergences"] != 0:
            errs.append("adjudication_parity.aux_output_divergences must be 0")
        if not is_exact_int(ap.get("cleanroom_vs_native_max_ulp")) or ap["cleanroom_vs_native_max_ulp"] != 0:
            errs.append("adjudication_parity.cleanroom_vs_native_max_ulp must be 0")
        if not is_exact_int(ap.get("native_fresh_vs_python_max_ulp")) or not (0 <= ap["native_fresh_vs_python_max_ulp"] <= 2):
            errs.append("adjudication_parity.native_fresh_vs_python_max_ulp must be in 0..2")
        if not is_exact_int(ap.get("all_pairs_max_ulp")) or not (0 <= ap["all_pairs_max_ulp"] <= 2):
            errs.append("adjudication_parity.all_pairs_max_ulp must be in 0..2")
        cases = ap.get("cases")
        if not isinstance(cases, list) or len(cases) != 77:
            errs.append("adjudication_parity.cases must be a list of length 77")
        else:
            seen_ids: set[str] = set()
            max_cr_nat = 0
            max_nf_py = 0
            max_all = 0
            n_401 = 0
            n_402 = 0
            digest_rows: list[dict[str, Any]] = []
            thr_70 = struct.unpack("<f", struct.pack("<f", 0.70))[0]
            thr_30 = struct.unpack("<f", struct.pack("<f", 0.30))[0]
            for i, row in enumerate(cases):
                if not isinstance(row, dict) or set(row.keys()) != EXPECTED_ADJ_ROW_KEYS:
                    errs.append(f"adjudication_parity.cases[{i}] schema invalid")
                    continue
                cid = row.get("case_id")
                if not isinstance(cid, str) or not cid or cid in seen_ids:
                    errs.append(f"adjudication_parity.cases[{i}] invalid or duplicate case_id")
                    continue
                seen_ids.add(cid)
                abi = row.get("abi_mode")
                if abi == "ABI_401_LEGACY":
                    n_401 += 1
                elif abi == "ABI_402_STAGE_V2":
                    n_402 += 1
                else:
                    errs.append(f"adjudication_parity.cases[{i}] invalid abi_mode {abi!r}")
                if row.get("verdict") not in VERDICTS or row.get("router_action") not in ACTIONS:
                    errs.append(f"adjudication_parity.cases[{i}] invalid verdict or router_action")
                if not is_exact_int(row.get("highest_stage")) or not (-1 <= row["highest_stage"] <= 4):
                    errs.append(f"adjudication_parity.cases[{i}] invalid highest_stage")
                if not (is_exact_bool(row.get("eff_quorum")) and is_exact_bool(row.get("s3_quorum")) and is_exact_bool(row.get("s4_quorum"))):
                    errs.append(f"adjudication_parity.cases[{i}] quorum flags must be bool")
                w_lo, w_hi = row.get("wilson_lo_hex"), row.get("wilson_hi_hex")
                if not (is_hex8(w_lo) and is_hex8(w_hi)):
                    errs.append(f"adjudication_parity.cases[{i}] wilson_lo_hex/wilson_hi_hex invalid")
                    continue
                cr_p, nf_p, py_p, js_p = (
                    row.get("cleanroom_prob_hex"),
                    row.get("native_fresh_prob_hex"),
                    row.get("python_prob_hex"),
                    row.get("js_prob_hex"),
                )
                cr_s, nf_s, py_s, js_s = (
                    row.get("cleanroom_seal_hex"),
                    row.get("native_fresh_seal_hex"),
                    row.get("python_seal_hex"),
                    row.get("js_seal_hex"),
                )
                if not (is_hex8(cr_p) and is_hex8(nf_p) and is_hex8(py_p)):
                    errs.append(f"adjudication_parity.cases[{i}] prob_hex invalid")
                    continue
                if not (is_hex16(cr_s) and is_hex16(nf_s) and is_hex16(py_s)):
                    errs.append(f"adjudication_parity.cases[{i}] seal_hex invalid")
                    continue
                if cr_s != nf_s or cr_s != py_s:
                    errs.append(f"adjudication_parity.cases[{i}] seal mismatch across runtimes")
                if has_js_in_report:
                    if not is_hex8(js_p) or js_s != cr_s:
                        errs.append(f"adjudication_parity.cases[{i}] js_prob_hex or js_seal_hex mismatch")
                        continue
                elif js_p is not None or js_s is not None:
                    errs.append(f"adjudication_parity.cases[{i}] js fields must be null when js omitted")
                    continue

                u_cn = f32_ulp_delta_hex(cr_p, nf_p)
                u_np = f32_ulp_delta_hex(nf_p, py_p)
                probs = [cr_p, nf_p, py_p] + ([js_p] if is_hex8(js_p) else [])
                u_all = max(f32_ulp_delta_hex(a, b) for a in probs for b in probs)
                p_val = _f32_from_bits_hex(cr_p)
                if not math.isfinite(p_val) or not (0.0 <= p_val <= 1.0):
                    errs.append(f"adjudication_parity.cases[{i}] cleanroom_prob_hex out of [0,1]")
                else:
                    exp_act = "ACTION_ESCALATE" if p_val >= thr_70 else ("ACTION_QUARANTINE" if p_val >= thr_30 else "ACTION_CULL")
                    if row.get("router_action") != exp_act:
                        errs.append(f"adjudication_parity.cases[{i}] router_action contradicts cleanroom_prob_hex")
                if not is_exact_int(row.get("cleanroom_vs_native_ulp")) or row["cleanroom_vs_native_ulp"] != u_cn or u_cn != 0:
                    errs.append(f"adjudication_parity.cases[{i}] cleanroom_vs_native_ulp mismatch")
                if not is_exact_int(row.get("native_fresh_vs_python_ulp")) or row["native_fresh_vs_python_ulp"] != u_np:
                    errs.append(f"adjudication_parity.cases[{i}] native_fresh_vs_python_ulp mismatch")
                if not is_exact_int(row.get("all_pairs_ulp")) or row["all_pairs_ulp"] != u_all or u_all > 2:
                    errs.append(f"adjudication_parity.cases[{i}] all_pairs_ulp mismatch or > 2")
                max_cr_nat = max(max_cr_nat, u_cn)
                max_nf_py = max(max_nf_py, u_np)
                max_all = max(max_all, u_all)
                digest_rows.append({
                    "case_id": cid,
                    "abi_mode": abi,
                    "verdict": row["verdict"],
                    "router_action": row["router_action"],
                    "highest_stage": row["highest_stage"],
                    "eff_quorum": row["eff_quorum"],
                    "s3_quorum": row["s3_quorum"],
                    "s4_quorum": row["s4_quorum"],
                    "wilson_lo_hex": w_lo,
                    "wilson_hi_hex": w_hi,
                    "cleanroom_prob_hex": cr_p,
                    "native_fresh_prob_hex": nf_p,
                    "python_prob_hex": py_p,
                    "cleanroom_seal_hex": cr_s,
                    "native_fresh_seal_hex": nf_s,
                    "python_seal_hex": py_s,
                })
            if n_401 != 5 or n_402 != 72:
                errs.append(f"adjudication_parity ABI split invalid: 401={n_401}, 402={n_402}")
            if max_cr_nat != ap.get("cleanroom_vs_native_max_ulp"):
                errs.append("adjudication_parity.cleanroom_vs_native_max_ulp disagrees with rows")
            if max_nf_py != ap.get("native_fresh_vs_python_max_ulp"):
                errs.append("adjudication_parity.native_fresh_vs_python_max_ulp disagrees with rows")
            if max_all != ap.get("all_pairs_max_ulp"):
                errs.append("adjudication_parity.all_pairs_max_ulp disagrees with rows")
            if len(digest_rows) == 77:
                re_dig = sha256_bytes(json.dumps(digest_rows, sort_keys=True, separators=(",", ":")).encode("ascii"))
                if ap.get("case_digest_sha256") != re_dig:
                    errs.append("adjudication_parity.case_digest_sha256 disagrees with cases")

    # VC-R02 malformed tree rejections
    vc2 = doc.get("vcr02_malformed_tree_rejections")
    if not isinstance(vc2, dict) or set(vc2.keys()) != EXPECTED_VCR02_SECTION_KEYS:
        errs.append("vcr02_malformed_tree_rejections must have exact schema keys")
    else:
        if not is_exact_int(vc2.get("cases_checked")) or vc2["cases_checked"] != len(EXPECTED_VCR02_IDS):
            errs.append("vcr02_malformed_tree_rejections.cases_checked mismatch")
        if vc2.get("all_rejected") is not True:
            errs.append("vcr02_malformed_tree_rejections.all_rejected must be true")
        vc_cases = vc2.get("cases")
        if not isinstance(vc_cases, list) or len(vc_cases) != len(EXPECTED_VCR02_IDS):
            errs.append("vcr02_malformed_tree_rejections.cases length mismatch")
        else:
            got_ids: list[str] = []
            for i, row in enumerate(vc_cases):
                if not isinstance(row, dict) or set(row.keys()) != EXPECTED_VCR02_ROW_KEYS:
                    errs.append(f"vcr02.cases[{i}] schema invalid")
                    continue
                rid = row.get("id")
                if isinstance(rid, str):
                    got_ids.append(rid)
                if not isinstance(row.get("description"), str) or not row["description"].strip():
                    errs.append(f"vcr02.cases[{i}] description invalid")
                if row.get("cleanroom_rejected") is not True or row.get("native_fresh_rejected") is not True or row.get("python_rejected") is not True:
                    errs.append(f"vcr02.cases[{i}] must be rejected by cleanroom, native_fresh, and python")
                if has_nc_in_report:
                    if row.get("native_checked_in_rejected") is not True:
                        errs.append(f"vcr02.cases[{i}] native_checked_in_rejected must be true")
                elif row.get("native_checked_in_rejected") is not None:
                    errs.append(f"vcr02.cases[{i}] native_checked_in_rejected must be null when omitted")
                if has_js_in_report:
                    if row.get("js_rejected") is not True:
                        errs.append(f"vcr02.cases[{i}] js_rejected must be true")
                elif row.get("js_rejected") is not None:
                    errs.append(f"vcr02.cases[{i}] js_rejected must be null when omitted")
            if tuple(got_ids) != EXPECTED_VCR02_IDS:
                errs.append("vcr02_malformed_tree_rejections ID sequence mismatch")

    # Merkle transparency dossier summary cross-check
    md = doc.get("merkle_transparency_dossier")
    if not isinstance(md, dict) or set(md.keys()) != EXPECTED_MERKLE_SUMMARY_KEYS:
        errs.append("merkle_transparency_dossier must have exact schema keys")
    else:
        if md.get("path") != MERKLE_REL or not is_hex64(md.get("sha256")) or not is_hex64(md.get("merkle_root_sha256")):
            errs.append("merkle_transparency_dossier path or digest invalid")
        if not is_exact_int(md.get("tree_size")) or md["tree_size"] != len(MERKLE_LEAVES):
            errs.append("merkle_transparency_dossier.tree_size mismatch")
        if not is_exact_int(md.get("inclusion_proofs_verified")) or md["inclusion_proofs_verified"] != len(MERKLE_LEAVES):
            errs.append("merkle_transparency_dossier.inclusion_proofs_verified mismatch")
        if md.get("cve_2012_2459_odd_leaf_duplication_prevented") is not True:
            errs.append("merkle_transparency_dossier.cve_2012_2459_odd_leaf_duplication_prevented must be true")
        if isinstance(merkle_doc, dict):
            if md.get("merkle_root_sha256") != merkle_doc.get("merkle_root_sha256"):
                errs.append("merkle_transparency_dossier.merkle_root_sha256 disagrees with merkle-dossier.json")
            if (
                md.get("algorithm") != merkle_doc.get("algorithm")
                or md.get("leaf_domain_formula") != merkle_doc.get("leaf_domain_formula")
                or md.get("node_domain_formula") != merkle_doc.get("node_domain_formula")
            ):
                errs.append("merkle_transparency_dossier formulas disagree with merkle-dossier.json")

    # Negative controls
    ncs = doc.get("negative_controls")
    if not isinstance(ncs, list) or len(ncs) != len(EXPECTED_NC_IDS):
        errs.append(f"negative_controls must have {len(EXPECTED_NC_IDS)} entries")
    else:
        nc_ids: list[str] = []
        for i, nc in enumerate(ncs):
            if not isinstance(nc, dict) or set(nc.keys()) != EXPECTED_NC_KEYS:
                errs.append(f"negative_controls[{i}] must have exact schema keys")
                continue
            nid = nc.get("id")
            if isinstance(nid, str):
                nc_ids.append(nid)
            if not isinstance(nc.get("detail"), str) or not nc["detail"].strip():
                errs.append(f"negative_controls[{i}] ({nid}) detail invalid")
            if nc.get("caught") is not True:
                errs.append(f"negative_controls[{i}] ({nid}) not caught")
            exp_e = nc.get("expected_errors")
            obs_e = nc.get("observed_errors")
            if (
                not isinstance(exp_e, list)
                or not isinstance(obs_e, list)
                or not exp_e
                or not all(isinstance(x, str) for x in exp_e)
                or obs_e != exp_e
            ):
                errs.append(f"negative_controls[{i}] ({nid}) expected_errors != observed_errors")
        if tuple(nc_ids) != EXPECTED_NC_IDS:
            errs.append("negative_controls ID sequence mismatch")

    # Summary consistency
    summ = doc.get("summary")
    if not isinstance(summ, dict) or set(summ.keys()) != EXPECTED_SUMMARY_KEYS:
        errs.append("summary must have exact schema keys")
    else:
        want_summary = {
            "cleanroom_isolation_verified": True,
            "fnv_splitmix_vectors_checked": 6,
            "fnv_splitmix_divergences": 0,
            "wilson_pairs_checked": 124,
            "wilson_external_o2_quorum_matches": 14,
            "wilson_quorum_divergences": 0,
            "adjudication_cases_checked": 77,
            "adjudication_decision_divergences": 0,
            "adjudication_seal_divergences": 0,
            "adjudication_aux_output_divergences": 0,
            "vcr02_malformed_models_rejected": 6,
            "vcr02_malformed_models_total": 6,
            "merkle_leaves": len(MERKLE_LEAVES),
            "merkle_inclusion_proofs_verified": len(MERKLE_LEAVES),
            "negative_controls_caught": len(EXPECTED_NC_IDS),
            "negative_controls_total": len(EXPECTED_NC_IDS),
        }
        for k, v in want_summary.items():
            got = summ.get(k)
            if type(got) is not type(v) or got != v:
                errs.append(f"summary.{k} is {got!r}, want {v!r}")

    errs.extend(check_decoded_clean(doc, REPORT_REL))
    return errs


def verify_report(
    report_doc: Any = None,
    merkle_doc: Any = None,
    root: Path = DEFAULT_ROOT,
    *,
    recompute: bool = True,
    require_js: bool = True,
    recompute_controls: bool = True,
    require_signed_manifest: bool = True,
    pin_path: Path | None = None,
    report_raw: bytes | None = None,
    merkle_raw: bytes | None = None,
) -> tuple[list[str], dict[str, Any]]:
    meta: dict[str, Any] = {
        "executions_started": 0,
        "host_platform": sys.platform,
        "signed_manifest_verified": False,
        "skipped_runtimes": [],
    }
    errs: list[str] = []

    if merkle_raw is not None and type(merkle_raw) is not bytes:
        return ["merkle_raw must be immutable bytes"], meta
    if report_raw is not None and type(report_raw) is not bytes:
        return ["report_raw must be immutable bytes"], meta

    if not recompute:
        errs.extend(verify_merkle_dossier(merkle_doc, root, recompute_disk=False))
        errs.extend(_verify_static_report_structure(report_doc, merkle_doc))
        return errs, meta

    # PHASE 1: Single atomic immutable-bytes acquisition + self-contained Ed25519 authentication +
    # strict JSON parsing from those exact authenticated bytes BEFORE executing ANY code.
    if merkle_raw is not None:
        auth_merkle_raw = merkle_raw
    else:
        auth_merkle_raw, merr = _safe_read_file(root / MERKLE_REL, MERKLE_REL)
        if merr is not None or auth_merkle_raw is None:
            return [f"failed reading {MERKLE_REL}: {merr}"], meta
    if report_raw is not None:
        auth_report_raw = report_raw
    else:
        auth_report_raw, rerr = _safe_read_file(root / REPORT_REL, REPORT_REL)
        if rerr is not None or auth_report_raw is None:
            return [f"failed reading {REPORT_REL}: {rerr}"], meta

    signed_arts: dict[str, Any] | None = None
    if require_signed_manifest:
        ext_pin = pin_path.resolve() if pin_path is not None else None
        sm_errs, signed_arts = verify_signed_manifest_external(
            root,
            ext_pin,
            in_memory_files={MERKLE_REL: auth_merkle_raw, REPORT_REL: auth_report_raw},
            check_rels=(MERKLE_REL, REPORT_REL),
        )
        if sm_errs:
            errs.extend(sm_errs)
            return errs, meta
        meta["signed_manifest_verified"] = True

    try:
        auth_merkle_doc = load_json_strict_bytes(auth_merkle_raw)
        auth_report_doc = load_json_strict_bytes(auth_report_raw)
    except Exception as exc:
        return [f"load failed: {exc}"], meta

    # Enforce strict identity if caller also supplied pre-parsed objects alongside raw bytes/disk.
    if merkle_doc is not None and not exact_eq(merkle_doc, auth_merkle_doc):
        return ["caller-supplied merkle_doc disagrees with authenticated merkle-dossier.json bytes"], meta
    if report_doc is not None and not exact_eq(report_doc, auth_report_doc):
        return ["caller-supplied report_doc disagrees with authenticated phase9 report bytes"], meta

    report_doc = auth_report_doc
    merkle_doc = auth_merkle_doc

    verified_blobs: dict[str, bytes] = {}
    errs.extend(verify_merkle_dossier(merkle_doc, root, recompute_disk=True, out_verified_blobs=verified_blobs))
    errs.extend(_verify_static_report_structure(report_doc, merkle_doc))
    if errs:
        return errs, meta

    if require_signed_manifest and isinstance(signed_arts, dict):
        for rel in (BINARY_FACTS_REL, MANIFEST_REL):
            ent = signed_arts.get(rel)
            raw = verified_blobs.get(rel)
            if (
                not isinstance(ent, dict)
                or set(ent.keys()) != {"bytes", "sha256"}
                or raw is None
                or not is_exact_int(ent.get("bytes"))
                or ent["bytes"] != len(raw)
                or ent.get("sha256") != sha256_bytes(raw)
            ):
                errs.append(f"{rel} disagrees with Ed25519-signed {ASSURANCE_MANIFEST_REL}")
        if errs:
            meta["signed_manifest_verified"] = False
            return errs, meta

    if isinstance(report_doc, dict):
        if HEADER_REL in verified_blobs and SOURCE_REL in verified_blobs:
            if report_doc.get("native_source_sha256") != sha256_bytes(verified_blobs[HEADER_REL] + b"\n" + verified_blobs[SOURCE_REL]):
                errs.append("native_source_sha256 disagrees with authenticated native sources")
        else:
            errs.append("missing authenticated native source blobs from Merkle verification")

        # Authenticate ABI 402 GBDT router model against Merkle-bound public/releases/manifest.json.
        if MANIFEST_REL in verified_blobs and MODEL_REL in verified_blobs:
            try:
                man = load_json_strict_bytes(verified_blobs[MANIFEST_REL])
                if (
                    not isinstance(man, dict)
                    or not is_hex64(man.get("gbdt_model_sha256"))
                    or man["gbdt_model_sha256"] != sha256_bytes(verified_blobs[MODEL_REL])
                ):
                    errs.append("native/vericull-gbdt-v4.json SHA-256 disagrees with manifest.json gbdt_model_sha256")
            except Exception as exc:
                errs.append(f"failed authenticating GBDT model against manifest.json: {exc}")
        else:
            errs.append("missing authenticated manifest.json or native/vericull-gbdt-v4.json blobs")

        js_raw, js_err = _safe_read_file(root / JS_EVAL_REL, JS_EVAL_REL)
        if js_err is not None or js_raw is None:
            errs.append(f"JS adapter {js_err}")
        else:
            verified_blobs[JS_EVAL_REL] = js_raw

        if CLEANROOM_C_REL in verified_blobs and JS_EVAL_REL in verified_blobs:
            src_info, src_errs = check_cleanroom_source(
                src_bytes=verified_blobs[CLEANROOM_C_REL],
                js_bytes=verified_blobs[JS_EVAL_REL],
            )
            errs.extend(src_errs)
            if not src_errs and not exact_eq(report_doc.get("cleanroom_source"), src_info):
                errs.append("cleanroom_source metadata disagrees with authenticated source/JS adapter bytes")
        else:
            errs.append("missing authenticated cleanroom C11 or JS adapter blobs")

        md = report_doc.get("merkle_transparency_dossier")
        mk_sha_disk = sha256_bytes(auth_merkle_raw)
        if isinstance(md, dict):
            if md.get("sha256") != mk_sha_disk:
                errs.append("merkle_transparency_dossier.sha256 disagrees with merkle-dossier.json")
        else:
            errs.append("merkle_transparency_dossier missing")

        wb = report_doc.get("wilson_binary32")
        if FORMAL_REL in verified_blobs and isinstance(wb, dict):
            try:
                formal = load_json_strict_bytes(verified_blobs[FORMAL_REL])
                f_wb = formal.get("wilson_binary32_vs_rational_boundary")
                if not isinstance(f_wb, dict) or wb.get("disagreement_pairs_sha256") != f_wb.get("disagreement_pairs_sha256"):
                    errs.append("wilson_binary32.disagreement_pairs_sha256 disagrees with formal-verification-report.json")
            except Exception as exc:
                errs.append(f"failed reading formal-verification-report.json: {exc}")

        # Authenticate checked-in Darwin dylib once into verified_blobs against binary-facts.json before dlopen.
        if sys.platform == "darwin":
            dylib_raw, dylib_err = _safe_read_file(root / DYLIB_REL, DYLIB_REL)
            if BINARY_FACTS_REL not in verified_blobs or dylib_err is not None or dylib_raw is None:
                errs.append(f"missing/unreadable authenticated binary-facts.json or checked-in Darwin dylib ({dylib_err or BINARY_FACTS_REL})")
            else:
                try:
                    bf = load_json_strict_bytes(verified_blobs[BINARY_FACTS_REL])
                    targets = bf.get("targets") if isinstance(bf, dict) else None
                    core_t = next((t for t in targets if isinstance(t, dict) and t.get("id") == "vericull-core"), None) if isinstance(targets, list) else None
                    exp_dylib_sha = (core_t.get("binary") or {}).get("sha256") if isinstance(core_t, dict) and isinstance(core_t.get("binary"), dict) else None
                    if not is_hex64(exp_dylib_sha) or sha256_bytes(dylib_raw) != exp_dylib_sha:
                        errs.append("checked-in Darwin dylib SHA-256 disagrees with Merkle-bound binary-facts.json")
                    else:
                        verified_blobs[DYLIB_REL] = dylib_raw
                except Exception as exc:
                    errs.append(f"failed authenticating Darwin dylib against binary-facts.json: {exc}")

    # FAIL-CLOSED PRE-EXECUTION BARRIER (P9-01): never execute any code if ANY authentication,
    # Merkle, GBDT model, dylib, schema, or digest check failed above.
    if errs or not isinstance(report_doc, dict):
        return errs, meta

    meta["merkle_root_sha256"] = merkle_doc["merkle_root_sha256"]
    meta["merkle_leaves"] = merkle_doc["leaf_count"]
    meta["summary"] = copy.deepcopy(report_doc["summary"])

    # PHASE 2: Authenticated live sanitized compiler & cross-family replay strictly from verified_blobs
    # (zero target-disk reads, isolated C/C++/JS temp directories, in-memory compile()+exec() Python).
    meta["executions_started"] = 1
    try:
        mm_cnt, m_repo_cnt, dep_errs = verify_cleanroom_preprocessor_deps(
            Path("cleanroom_spec_verifier.c"), root, src_bytes=verified_blobs[CLEANROOM_C_REL]
        )
        if dep_errs or mm_cnt != 0 or m_repo_cnt != 0:
            errs.extend(dep_errs or ["clean-room preprocessor dependency check failed"])
            return errs, meta
        with tempfile.TemporaryDirectory(prefix="vc-p9-verify-bin-") as td:
            cr_bin = Path(td) / "cleanroom_spec_verifier"
            compile_cleanroom_binary(None, cr_bin, src_bytes=verified_blobs[CLEANROOM_C_REL])
            fresh = execute_cross_family_suite(verified_blobs, cr_bin, require_js=require_js)
    except Exception as exc:
        errs.append(f"live replay failed: {exc}")
        return errs, meta

    if fresh["three_runtime_upstream_divergences"] != 0:
        errs.append(f"live 3-runtime upstream divergences: {fresh['three_runtime_upstream_divergences']}")
    if require_js and fresh["python_vs_js_feature_flag_divergences"] != 0:
        errs.append(f"live Python vs JS feature/flag divergences: {fresh['python_vs_js_feature_flag_divergences']}")

    # Canonical 5-runtime completeness & explicit partial-replay handling (P9-08):
    # skipped_runtimes is ALWAYS measured against CANONICAL_FULL_RUNTIMES so a reduced
    # report (e.g. built with --no-js) can NEVER emit verify="ok".
    pub_rt = report_doc["runtimes_executed"]
    live_rt = fresh["runtimes_executed"]
    missing_from_canonical = sorted(set(CANONICAL_FULL_RUNTIMES) - set(live_rt))
    meta["skipped_runtimes"] = missing_from_canonical

    allowed_omitted: set[str] = set()
    if not require_js:
        allowed_omitted.add("js")
    if sys.platform != "darwin":
        allowed_omitted.add("native_checked_in")

    if not set(missing_from_canonical).issubset(allowed_omitted):
        errs.append(f"unexpected missing live runtimes: {missing_from_canonical!r}")
    if sys.platform == "darwin" and "native_checked_in" not in pub_rt:
        errs.append("Darwin runtimes_executed must include native_checked_in")
    if require_js and "js" not in pub_rt:
        errs.append("runtimes_executed must include js unless --no-js is set")
    expected_live = sorted(set(pub_rt) - allowed_omitted)
    if live_rt != expected_live:
        errs.append(f"runtimes_executed {pub_rt!r} disagrees with live {live_rt!r} (allowed omitted: {sorted(allowed_omitted)!r})")

    pub_vs_live_skipped = sorted(set(pub_rt) - set(live_rt))
    full_exact_compare = len(pub_vs_live_skipped) == 0
    if full_exact_compare:
        if not exact_eq(report_doc.get("fnv1a64_and_splitmix64"), fresh["fnv1a64_and_splitmix64"]):
            errs.append("fnv1a64_and_splitmix64 disagrees with live replay")
        if not exact_eq(report_doc.get("wilson_binary32"), fresh["wilson_binary32"]):
            errs.append("wilson_binary32 disagrees with live replay")
        if not exact_eq(report_doc.get("adjudication_parity"), fresh["adjudication_parity"]):
            errs.append("adjudication_parity disagrees with live replay")
        if not exact_eq(report_doc.get("vcr02_malformed_tree_rejections"), fresh["vcr02_malformed_tree_rejections"]):
            errs.append("vcr02_malformed_tree_rejections disagrees with live replay")
    else:
        js_skipped = "js" in pub_vs_live_skipped
        nc_skipped = "native_checked_in" in pub_vs_live_skipped

        pub_fs = report_doc["fnv1a64_and_splitmix64"]
        for k in ("vectors_checked", "divergences", "splitmix64_vectors"):
            if not exact_eq(pub_fs.get(k), fresh["fnv1a64_and_splitmix64"][k]):
                errs.append(f"fnv1a64_and_splitmix64.{k} disagrees with live partial replay")
        for idx, (pr, fr) in enumerate(zip(pub_fs["fnv1a64_vectors"], fresh["fnv1a64_and_splitmix64"]["fnv1a64_vectors"])):
            keys = ("id", "expected_hex", "cleanroom_hex", "python_hex") + (() if js_skipped else ("js_hex",))
            for k in keys:
                if not exact_eq(pr.get(k), fr[k]):
                    errs.append(f"fnv1a64_vectors[{idx}].{k} disagrees with live partial replay")

        pub_wb = report_doc["wilson_binary32"]
        for k in (
            "pairs_checked", "external_o2_count", "external_o2_quorum_matches",
            "external_o2_quorum_mismatches", "external_o2_tolerance_abs",
            "disagreement_pairs_count", "disagreement_pairs_sha256", "quorum_divergences",
            "cleanroom_vs_native_max_ulp", "native_fresh_vs_python_max_ulp", "wilson_rows_sha256",
        ):
            if not exact_eq(pub_wb.get(k), fresh["wilson_binary32"][k]):
                errs.append(f"wilson_binary32.{k} disagrees with live partial replay")
        if pub_wb["external_o2_max_abs_delta"] + 1e-12 < fresh["wilson_binary32"]["external_o2_max_abs_delta"]:
            errs.append("wilson_binary32.external_o2_max_abs_delta smaller than live replay")
        if pub_wb["all_pairs_max_ulp"] < fresh["wilson_binary32"]["all_pairs_max_ulp"]:
            errs.append("wilson_binary32.all_pairs_max_ulp smaller than live replay")
        for idx, (pr, fr) in enumerate(zip(pub_wb["sample_rows"], fresh["wilson_binary32"]["sample_rows"])):
            keys = (
                "id", "k", "n", "quorum",
                "cleanroom_lo_hex", "cleanroom_hi_hex",
                "native_fresh_lo_hex", "native_fresh_hi_hex",
                "python_lo_hex", "python_hi_hex",
                "cleanroom_vs_native_ulp",
            ) + (() if js_skipped else ("js_lo_hex", "js_hi_hex"))
            for k in keys:
                if not exact_eq(pr.get(k), fr[k]):
                    errs.append(f"wilson_binary32.sample_rows[{idx}].{k} disagrees with live partial replay")

        pub_ap = report_doc["adjudication_parity"]
        for k in (
            "cases_checked", "dossiers_abi401_count", "spub_abi402_count",
            "decision_divergences", "seal_divergences", "aux_output_divergences",
            "cleanroom_vs_native_max_ulp", "native_fresh_vs_python_max_ulp", "case_digest_sha256",
        ):
            if not exact_eq(pub_ap.get(k), fresh["adjudication_parity"][k]):
                errs.append(f"adjudication_parity.{k} disagrees with live partial replay")
        if pub_ap["all_pairs_max_ulp"] < fresh["adjudication_parity"]["all_pairs_max_ulp"]:
            errs.append("adjudication_parity.all_pairs_max_ulp smaller than live replay")
        for idx, (pr, fr) in enumerate(zip(pub_ap["cases"], fresh["adjudication_parity"]["cases"])):
            keys = (
                "case_id", "abi_mode", "verdict", "router_action", "highest_stage",
                "eff_quorum", "s3_quorum", "s4_quorum", "wilson_lo_hex", "wilson_hi_hex",
                "cleanroom_prob_hex", "native_fresh_prob_hex", "python_prob_hex",
                "cleanroom_seal_hex", "native_fresh_seal_hex", "python_seal_hex",
                "cleanroom_vs_native_ulp", "native_fresh_vs_python_ulp",
            ) + (() if js_skipped else ("js_prob_hex", "js_seal_hex"))
            for k in keys:
                if not exact_eq(pr.get(k), fr[k]):
                    errs.append(f"adjudication_parity.cases[{idx}].{k} disagrees with live partial replay")

        pub_vc = report_doc["vcr02_malformed_tree_rejections"]
        for k in ("cases_checked", "all_rejected"):
            if not exact_eq(pub_vc.get(k), fresh["vcr02_malformed_tree_rejections"][k]):
                errs.append(f"vcr02_malformed_tree_rejections.{k} disagrees with live partial replay")
        for idx, (pr, fr) in enumerate(zip(pub_vc["cases"], fresh["vcr02_malformed_tree_rejections"]["cases"])):
            keys = ("id", "description", "cleanroom_rejected", "native_fresh_rejected", "python_rejected")
            if not nc_skipped:
                keys += ("native_checked_in_rejected",)
            if not js_skipped:
                keys += ("js_rejected",)
            for k in keys:
                if not exact_eq(pr.get(k), fr[k]):
                    errs.append(f"vcr02.cases[{idx}].{k} disagrees with live partial replay")

    if recompute_controls and not errs:
        try:
            fresh_controls = run_live_negative_controls(verified_blobs, merkle_doc, fresh)
            if not exact_eq(report_doc.get("negative_controls"), fresh_controls):
                errs.append("negative_controls disagree with live control execution")
        except Exception as exc:
            errs.append(f"live negative controls failed: {exc}")

    return errs, meta


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Phase 9 Clean-Room C11 + RFC 6962 Merkle Dossier Builder/Verifier")
    ap.add_argument("--verify", action="store_true", help="Verify published merkle-dossier.json and phase9 report")
    ap.add_argument(
        "--verify-merkle-only",
        action="store_true",
        help="Offline pure-stdlib SHA-256 verification of public/audit/merkle-dossier.json (no compiler or Node required)",
    )
    ap.add_argument("--repo-root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--pin", type=Path, default=None, help="External publisher Ed25519 pin JSON (defaults to embedded publisher pin)")
    ap.add_argument("--no-js", action="store_true", help="Run without Node.js runtime")
    ap.add_argument(
        "--allow-unsigned-worktree",
        action="store_true",
        help="Skip external Ed25519 assurance-manifest authentication (dev/pre-sign only; never emits verify='ok')",
    )
    args = ap.parse_args(argv)

    root = args.repo_root.resolve()
    require_js = not args.no_js

    if args.verify_merkle_only:
        merkle_raw_only, mk_err = _safe_read_file(root / MERKLE_REL, MERKLE_REL)
        if mk_err is not None or merkle_raw_only is None:
            print(json.dumps({"verify": "FAIL", "errors": [f"load failed: {mk_err}"], "executions_started": 0}, sort_keys=True), file=sys.stderr)
            return 1
        try:
            merkle_doc = load_json_strict_bytes(merkle_raw_only)
        except Exception as exc:
            print(json.dumps({"verify": "FAIL", "errors": [f"load failed: {exc}"], "executions_started": 0}, sort_keys=True), file=sys.stderr)
            return 1
        errs = verify_merkle_dossier(merkle_doc, root, recompute_disk=True)
        if errs:
            print(json.dumps({"verify": "FAIL", "errors": errs, "executions_started": 0}, sort_keys=True), file=sys.stderr)
            return 1
        print(
            json.dumps(
                {
                    "verify": "ok",
                    "mode": "merkle_only_offline_stdlib",
                    "merkle_root_sha256": merkle_doc["merkle_root_sha256"],
                    "merkle_leaves": merkle_doc["leaf_count"],
                    "executions_started": 0,
                },
                sort_keys=True,
            )
        )
        return 0

    if args.verify:
        require_sig = not args.allow_unsigned_worktree
        errs, meta = verify_report(
            None,
            None,
            root,
            recompute=True,
            require_js=require_js,
            recompute_controls=True,
            require_signed_manifest=require_sig,
            pin_path=args.pin,
        )
        if errs:
            print(
                json.dumps(
                    {
                        "verify": "FAIL",
                        "errors": errs,
                        "executions_started": meta["executions_started"],
                        "signed_manifest_verified": meta["signed_manifest_verified"],
                    },
                    sort_keys=True,
                ),
                file=sys.stderr,
            )
            return 1
        if not require_sig:
            v_status = "ok_unsigned_worktree"
        elif meta["skipped_runtimes"]:
            v_status = "ok_partial_no_js" if meta["skipped_runtimes"] == ["js"] else "ok_partial_platform"
        else:
            v_status = "ok"
        summ = meta["summary"]
        print(
            json.dumps(
                {
                    "verify": v_status,
                    "signed_manifest_verified": meta["signed_manifest_verified"],
                    "executions_started": meta["executions_started"],
                    "skipped_runtimes": meta["skipped_runtimes"],
                    "merkle_root_sha256": meta["merkle_root_sha256"],
                    "merkle_leaves": meta["merkle_leaves"],
                    "adjudication_cases_checked": summ["adjudication_cases_checked"],
                    "wilson_pairs_checked": summ["wilson_pairs_checked"],
                    "wilson_external_o2_quorum_matches": summ["wilson_external_o2_quorum_matches"],
                    "vcr02_rejected": summ["vcr02_malformed_models_rejected"],
                    "controls_caught": summ["negative_controls_caught"],
                    "js_included": require_js,
                },
                sort_keys=True,
            )
        )
        return 0

    if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        print(
            json.dumps(
                {
                    "error": (
                        "FAIL-CLOSED: writing public/audit/merkle-dossier.json and "
                        "public/audit/phase9-cleanroom-merkle-report.json mutates signed v4.0.0 artifacts; "
                        "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
                    )
                },
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return 2

    merkle_doc, report_doc = build_artifacts(root, require_js=require_js)
    merkle_bytes = render_json(merkle_doc)
    report_bytes = render_json(report_doc)
    write_pair_atomic(root, merkle_bytes, report_bytes, require_js=require_js)

    print(
        json.dumps(
            {
                "written": [MERKLE_REL, REPORT_REL],
                "merkle_dossier_sha256": sha256_bytes(merkle_bytes),
                "merkle_root_sha256": merkle_doc["merkle_root_sha256"],
                "report_sha256": sha256_bytes(report_bytes),
                "summary": report_doc["summary"],
                "runtimes_executed": report_doc["runtimes_executed"],
            },
            sort_keys=True,
        )
    )
    return 0


def write_pair_atomic(
    root: Path,
    merkle_bytes: bytes,
    report_bytes: bytes,
    *,
    require_js: bool,
    _replace_fn: Any = os.replace,
    _mkstemp_fn: Any = tempfile.mkstemp,
    _rollback_replace_fn: Any = os.replace,
    _rollback_unlink_fn: Any = lambda p: Path(p).unlink(missing_ok=True),
) -> None:
    """Verify staged Merkle dossier and Phase 9 report BEFORE touching either final path,
    then promote both files via individual-file atomic replacement (`os.replace`) with
    best-effort rollback of the first destination on caught exceptions (not crash-atomic
    across abrupt process termination such as SIGKILL between the two replacements)."""
    errs, _ = verify_report(
        load_json_strict_bytes(report_bytes),
        load_json_strict_bytes(merkle_bytes),
        root,
        recompute=True,
        require_js=require_js,
        recompute_controls=True,
        require_signed_manifest=False,
        report_raw=report_bytes,
        merkle_raw=merkle_bytes,
    )
    if errs:
        raise Phase9Error("pre-promotion verification failed: " + "; ".join(errs))

    merkle_dst = root / MERKLE_REL
    report_dst = root / REPORT_REL
    merkle_dst.parent.mkdir(parents=True, exist_ok=True)
    prior_merkle = merkle_dst.read_bytes() if merkle_dst.is_file() else None

    fd_m: int | None = None
    fd_r: int | None = None
    tmp_m: Path | None = None
    tmp_r: Path | None = None
    merkle_promoted = False
    try:
        try:
            fd_m, tmp_m_name = _mkstemp_fn(prefix=".merkle-dossier-", suffix=".tmp", dir=str(merkle_dst.parent))
            tmp_m = Path(tmp_m_name)
            fd_r, tmp_r_name = _mkstemp_fn(prefix=".phase9-report-", suffix=".tmp", dir=str(report_dst.parent))
            tmp_r = Path(tmp_r_name)
            with os.fdopen(fd_m, "w+b") as fh_m:
                fd_m = None
                fh_m.write(merkle_bytes)
                fh_m.flush()
                os.fsync(fh_m.fileno())
                fh_m.seek(0)
                if fh_m.read() != merkle_bytes:
                    raise Phase9Error("staged merkle dossier bytes disagreed with verified buffer before promotion")
            with os.fdopen(fd_r, "w+b") as fh_r:
                fd_r = None
                fh_r.write(report_bytes)
                fh_r.flush()
                os.fsync(fh_r.fileno())
                fh_r.seek(0)
                if fh_r.read() != report_bytes:
                    raise Phase9Error("staged phase9 report bytes disagreed with verified buffer before promotion")
            _replace_fn(tmp_m, merkle_dst)
            merkle_promoted = True
            _replace_fn(tmp_r, report_dst)
        except Exception as orig_exc:
            if merkle_promoted:
                if prior_merkle is not None:
                    fd_rb: int | None = None
                    rb_path: Path | None = None
                    try:
                        fd_rb, rb_name = tempfile.mkstemp(prefix=".merkle-rollback-", suffix=".tmp", dir=str(merkle_dst.parent))
                        rb_path = Path(rb_name)
                        with os.fdopen(fd_rb, "w+b") as fh_rb:
                            fd_rb = None
                            fh_rb.write(prior_merkle)
                            fh_rb.flush()
                            os.fsync(fh_rb.fileno())
                            fh_rb.seek(0)
                            if fh_rb.read() != prior_merkle:
                                raise Phase9Error("rollback staged merkle bytes disagreed with prior buffer")
                        _rollback_replace_fn(rb_path, merkle_dst)
                    except Exception as rb_exc:
                        raise Phase9Error(
                            f"rollback failed; pair inconsistent ({MERKLE_REL} holds new bytes while "
                            f"{REPORT_REL} holds prior bytes); promotion_error={orig_exc}; rollback_error={rb_exc}"
                        ) from rb_exc
                    finally:
                        if fd_rb is not None:
                            try:
                                os.close(fd_rb)
                            except OSError:
                                pass
                        if rb_path is not None and rb_path.exists():
                            rb_path.unlink(missing_ok=True)
                else:
                    try:
                        _rollback_unlink_fn(merkle_dst)
                    except Exception as rb_exc:
                        merkle_present = merkle_dst.exists()
                        report_present = report_dst.exists()
                        raise Phase9Error(
                            f"rollback unlink failed on first publication; pair inconsistent "
                            f"({MERKLE_REL} exists={merkle_present} while {REPORT_REL} exists={report_present}); "
                            f"promotion_error={orig_exc}; rollback_error={rb_exc}"
                        ) from rb_exc
            raise
    finally:
        for open_fd in (fd_m, fd_r):
            if open_fd is not None:
                try:
                    os.close(open_fd)
                except OSError:
                    pass
        for p in (tmp_m, tmp_r):
            if p is not None and p.exists():
                p.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        sys.exit(2)
