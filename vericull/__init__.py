# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Vericull v4.0.0 — Zero-LLM Mechanized Security, RTL & Governance Verification Suite."""

from .core import (
    ACTION_CODES,
    FEATURE_NAMES_36,
    SCOPE_NAMES,
    STAGE_CODES,
    VERDICT_CODES,
    VERICULL_MAX_CLAIMS,
    VERICULL_NUM_FEATURES,
    VERICULL_VERSION,
    adjudicate_record,
    classify_lexical_bytes,
    compute_wilson_ci95,
    ed25519_pubkey_from_seed,
    ed25519_sign,
    ed25519_verify,
    eval_gbdt,
    eval_pattern_catalog,
    extract_features_36,
    generate_ed25519_keypair,
    sweep_needles_aho_corasick,
)
from .suite import (
    run_audit_gate,
    run_cost_router,
    run_memory_promoter,
    run_redteam_arena,
    run_rtl_prover,
    arena_trial_outcomes,
    issue_suite_receipt,
    verify_suite_receipt,
)

__version__ = VERICULL_VERSION
__license__ = "MIT OR Apache-2.0"

__all__ = [
    "__version__",
    "__license__",
    "VERICULL_VERSION",
    "VERICULL_MAX_CLAIMS",
    "VERICULL_NUM_FEATURES",
    "FEATURE_NAMES_36",
    "VERDICT_CODES",
    "ACTION_CODES",
    "STAGE_CODES",
    "SCOPE_NAMES",
    "classify_lexical_bytes",
    "sweep_needles_aho_corasick",
    "compute_wilson_ci95",
    "extract_features_36",
    "eval_gbdt",
    "eval_pattern_catalog",
    "adjudicate_record",
    "ed25519_pubkey_from_seed",
    "ed25519_sign",
    "ed25519_verify",
    "generate_ed25519_keypair",
    "run_audit_gate",
    "run_redteam_arena",
    "run_rtl_prover",
    "run_cost_router",
    "run_memory_promoter",
    "issue_suite_receipt",
    "arena_trial_outcomes",
    "verify_suite_receipt",
]
