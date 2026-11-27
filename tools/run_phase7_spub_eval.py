#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 7: Pre-Committed S-PUB Empirical Corpus Evaluator (72 Cases, 3 Runtimes + Fresh Rebuild).

Evaluates corpus/spub-cwe-owasp-juliet-cve.v1.json (pre-committed in commit
3b93bd779413b7c90e57c0d6df4218455128545a, preserved immutable) across:
  1. Checked-in native C++17 library (macOS arm64 dylib, when present on Darwin)
  2. Fresh C++17 rebuild from unmodified native/vericull_core.cpp + include/vericull_core.h
  3. Python vericull.core.adjudicate_record
  4. Node.js public/scripts/verifier-core.js via tools/eval_spub_js.mjs

Scope & honesty disclosures:
  - Native C++17 ABI (vericull_adjudicate_402) has no built-in C++ feature extractor; native runs
    test C++17 lexical sweep, GBDT tree evaluation, Wilson quorum, verdict state machine, and VCVD
    seal using Python-computed VCSF-36 features, language code, and CWE ID (JS independently runs
    its own verifier-core.js feature extractor end-to-end).
  - Cohort A (spub_corroborated_cve_and_juliet, 24 cases) is a synthetic-evidence adjudication
    contract test (generator supplies synthetic repro_passes, stage_mask, has_static_invariant,
    and template sanitizer/witness strings coupled with expected contract outcomes, not live
    sanitizer/PoC execution).
  - Cohort B (spub_hallucinated_claims_on_patched_code, 24 cases) verifies culling of stale claims
    on verbatim patched idioms (12 missing sink idx0 + 12 present guard idx1).
  - Cohort C (spub_source_only_uncorroborated_boundary, 16 cases) confirms 0/16 promotion to
    DETERMINISTIC_IMPACT/S4 without corroborated claims and Wilson quorum (aligned with LIM-01).
  - Cohort D (spub_refactored_patch_blind_spot, 8 cases, counted_in_all_passed=false) records
    8/8 disagreements between an assumed refactored-patch semantic label (CULLED_CLAIM/S-1) and
    Vericull's lexical-only output (STATIC_INVARIANT/S0 under supplied has_static_invariant=1)
    where helper bodies are unimplemented (LIM-10).
  - Pre-committed fixture errata (WebP key relation, zlib unsigned precondition, Rust 64-bit
    transmute size mismatch, generator case_id-inclusive uniqueness check) are transparently
    documented in corpus_errata and LIM-11 without altering the pre-committed corpus.

Runs 4 live negative controls (NC-P7-1..4) during both generation and --verify replay, including
a same-input C++17 temp-copy mutant in NC-P7-4.

Usage:
    python3 -I -B tools/run_phase7_spub_eval.py [--repo-root PATH]
    python3 -I -B tools/run_phase7_spub_eval.py --verify [--repo-root PATH] [--no-js]
    python3 -I -B tools/run_phase7_spub_eval.py --verify --require-git-precommit   # private CI

Pre-commit verification is an explicit 3-state result (v4.0.0 public clean-room export):
  - SHA-256 digests of the corpus and its generator and the pinned 40-hex pre-commit SHA are
    checked fail-closed in every mode.
  - precommit_git_verified = true only when the pinned commit object exists in the local git
    object database (git cat-file --batch-check=%(objecttype)) and the full git log / git show
    blob check passes. Any mismatch there is a hard failure.
  - precommit_git_verified = null with reason "commit_object_absent_cleanroom" when there is no
    .git directory or the pinned private commit object is absent (public clean-room export). This
    state is never reported as true. --require-git-precommit turns it into a non-zero exit.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import copy
import ctypes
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
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

DATASET_REL = "corpus/spub-cwe-owasp-juliet-cve.v1.json"
GENERATOR_REL = "tools/build_spub_empirical_corpus.py"
JS_EVAL_REL = "tools/eval_spub_js.mjs"
REPORT_REL = "public/audit/phase7-spub-report.json"
LEDGER_REL = "public/audit/audit-defect-ledger.json"
MODEL_REL = "native/vericull-gbdt-v4.json"
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
DYLIB_REL = "public/audit/libvericull_core.dylib"
PINNED_DYLIB_SHA256 = "681e20a4d51e4a1a38acf5656098784317c7cbebb24a0e2ae79f1481e1af0182"
NATIVE_SOURCE_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'

PRECOMMIT_GIT_SHA = "3b93bd779413b7c90e57c0d6df4218455128545a"
PRECOMMIT_GENERATOR_SHA256 = "c5273c83297596b7e9ac078d4a16a80c155311e058da799998de62adfdbe4ebe"
PRECOMMIT_DATASET_SHA256 = "97b2b2c6a8d064f61c28d66e8669519a91b932b577b9dd8ced81aa0b1b23659c"
PRECOMMIT_GIT_ABSENT_REASON = "commit_object_absent_cleanroom"
PRECOMMIT_STATUS_GIT_VERIFIED = "git_and_digest_verified"
PRECOMMIT_STATUS_DIGEST_ONLY = f"digest-verified, git precommit not verifiable ({PRECOMMIT_GIT_ABSENT_REASON})"

SCHEMA = "vericull.phase7-spub-empirical.v1"
GENERATED_ON = "2026-11-23"
BLIND_COHORT = "spub_refactored_patch_blind_spot"
SOURCE_ONLY_COHORT = "spub_source_only_uncorroborated_boundary"
PATCHED_COHORT = "spub_hallucinated_claims_on_patched_code"
CORROBORATED_COHORT = "spub_corroborated_cve_and_juliet"

MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."
MANIFESTO_AUTHOR = "Byung Chul (Alex) Lee, Founder, RISCON Labs"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
SEAL_RE = re.compile(r"\A0x[0-9a-f]{16}\Z")

VERDICTS = ["CULLED_CLAIM", "QUARANTINED_HOLD", "STATIC_INVARIANT", "FLAKY_FAULT", "DETERMINISTIC_IMPACT"]
LANG_NAMES = {1: "C", 2: "C++", 3: "Rust", 4: "Go", 5: "TS/JS", 6: "Verilog"}
MAXN, MAXC, NFEAT = 32, 32, 36

EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P7-1-precommit-sha-tamper",
    "NC-P7-2-patched-guard-bypass-detected",
    "NC-P7-3-blind-spot-suppression-rejected",
    "NC-P7-4-same-input-native-mutant-divergence",
)

EXPECTED_NC_KINDS: dict[str, str] = {
    "NC-P7-1-precommit-sha-tamper": "live_precommit_and_verifier_control",
    "NC-P7-2-patched-guard-bypass-detected": "live_engine_guard_ablation",
    "NC-P7-3-blind-spot-suppression-rejected": "self_verifier_tamper_control",
    "NC-P7-4-same-input-native-mutant-divergence": "live_same_input_runtime_mutant_control",
}
EXPECTED_NC_KEYS: frozenset[str] = frozenset({"id", "kind", "caught", "detail"})

EXPECTED_NATIVE_FEATURE_INPUT_SCOPE = (
    "Native C++17 ABI (vericull_adjudicate_402) takes Python-computed VCSF-36 features, language code, "
    "and CWE ID; native parity verifies C++17 lexical sweep, GBDT tree evaluation, Wilson quorum, "
    "verdict state machine, and VCVD seal on those inputs, while JS runs its own verifier-core.js "
    "feature extractor independently."
)
EXPECTED_PARITY_KEYS: frozenset[str] = frozenset({
    "cases_checked",
    "decision_divergences",
    "max_prob_bits_ulp_delta",
    "exact_seal_parity_cases",
    "all_runtimes_agree",
    "native_feature_input_scope",
})

EXPECTED_TOP_KEYS: frozenset[str] = frozenset({
    "accreditation_status",
    "cases",
    "cohorts",
    "composite_score",
    "corpus_errata",
    "dataset",
    "dataset_sha256",
    "field_exploit_execution",
    "generated_on",
    "human_auditor_decision",
    "known_limitations",
    "languages",
    "manifesto_anchor",
    "native_source_sha256",
    "native_source_sha256_formula",
    "negative_controls",
    "non_blind_spot_misses",
    "parity",
    "precommit_git_sha",
    "precommit_git_verified",
    "runtimes_executed",
    "schema",
    "standards",
    "summary",
})

EXPECTED_DATASET_KEYS: frozenset[str] = frozenset({
    "cases",
    "fixture_origin",
    "generator",
    "generator_sha256",
    "path",
    "sha256",
    "unique_operational_submissions",
    "unique_reference_ids",
    "unique_source_snippets",
})

CORPUS_ERRATA: list[dict[str, Any]] = [
    {
        "ids": ["SPUB-A-05", "SPUB-B-05", "SPUB-C-05", "SPUB-D-05"],
        "reference_id": "CVE-2023-4863",
        "issue": "compact_webp_guard_omits_index_relation",
        "detail": (
            "Reconstructed patched snippet checks table_size > MAX_ALLOWED_CODE_LENGTH_TABLE without showing "
            "the bound relation to index key. Valid for deterministic lexical needle adjudication only; not a "
            "standalone memory-safety proof."
        ),
        "ledger_id": "LIM-11-P7-SPUB-FIXTURE-SEMANTIC-ERRATA",
    },
    {
        "ids": ["SPUB-A-06", "SPUB-B-06", "SPUB-C-06", "SPUB-D-06"],
        "reference_id": "CVE-2022-37434",
        "issue": "compact_zlib_guard_omits_unsigned_precondition",
        "detail": (
            "Reconstructed patched snippet writes if (len + copy > head->extra_max) copy = head->extra_max - len; "
            "without an explicit unsigned wraparound or len <= head->extra_max precondition guard. Valid for "
            "deterministic lexical needle adjudication only; not a standalone patch-safety proof."
        ),
        "ledger_id": "LIM-11-P7-SPUB-FIXTURE-SEMANTIC-ERRATA",
    },
    {
        "ids": ["SPUB-A-22", "SPUB-B-22"],
        "reference_id": "CWE-843-Rust-Transmute-TypeConfusion",
        "issue": "rust_transmute_size_mismatch_on_64bit",
        "detail": (
            "Reconstructed Rust snippet transmutes u64 (8 bytes) directly to &'static [u8] (16-byte fat pointer), "
            "which does not compile on 64-bit targets. Preserved immutable in pre-committed corpus 3b93bd7794; "
            "valid for deterministic lexical sweep contract testing only, not compilable Rust code."
        ),
        "ledger_id": "LIM-11-P7-SPUB-FIXTURE-SEMANTIC-ERRATA",
    },
    {
        "ids": ["SPUB-ALL-72"],
        "reference_id": "GENERATOR-UNIQUENESS-CHECK",
        "issue": "generator_uniqueness_includes_case_id",
        "detail": (
            "Pre-committed generator build_spub_empirical_corpus.py asserts uniqueness over serialized input "
            "containing per-case case_id and telemetry strings. Evaluator independently verifies 72 distinct "
            "operational submission tuples (excluding case_id/telemetry) spanning 56 unique source_snippet "
            "strings and 24 primary reference IDs with intentional cross-cohort snippet reuse."
        ),
        "ledger_id": "LIM-11-P7-SPUB-FIXTURE-SEMANTIC-ERRATA",
    },
]


class Phase7Error(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Strict JSON & Type-Aware Helpers
# ---------------------------------------------------------------------------
def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise Phase7Error(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _no_nonfinite(tok: str) -> Any:
    raise Phase7Error(f"non-finite JSON constant {tok!r}")


def _finite_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise Phase7Error(f"non-finite JSON float {tok!r}")
    return val


def load_json_strict_bytes(raw: bytes) -> Any:
    if b"\x00" in raw:
        raise Phase7Error("JSON input contains forbidden NUL byte")
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_dup_keys,
        parse_constant=_no_nonfinite,
        parse_float=_finite_float,
    )


def load_json_strict(path: Path) -> Any:
    return load_json_strict_bytes(path.read_bytes())


def _json_strict_equal(a: Any, b: Any) -> bool:
    """RFC 8259 JSON-type-aware deep equality: True != 1, False != 0, 1 == 1.0."""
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


def check_decoded_clean(obj: Any, label: str = "phase7-spub-report.json") -> list[str]:
    errs: list[str] = []
    if isinstance(obj, str):
        for mark in FORBIDDEN_PATH_MARKS:
            if mark in obj:
                errs.append(f"{label} contains forbidden host path marker {mark!r}")
        if "\u2013" in obj or "\u2014" in obj:
            errs.append(f"{label} contains forbidden em/en dash")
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


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def combined_native_source_sha256(root: Path) -> str:
    return sha256_bytes((root / HEADER_REL).read_bytes() + b"\n" + (root / SOURCE_REL).read_bytes())


def f32_bits(x: float) -> int:
    return struct.unpack("<I", struct.pack("<f", float(x)))[0]


def _load_core_module(root: Path) -> Any:
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    spec = importlib.util.spec_from_file_location("vericull_core_p7", root / "vericull" / "core.py")
    if spec is None or spec.loader is None:
        raise Phase7Error("unable to load vericull/core.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def semantic_corpus_uniqueness(dataset: dict[str, Any]) -> tuple[int, int, int]:
    """Return (unique_operational_submissions, unique_source_snippets, unique_reference_ids)."""
    op_keys: set[str] = set()
    snippets: set[str] = set()
    refs: set[str] = set()
    for c in dataset["cases"]:
        rec = c["input"]["record"]
        op_tuple = {
            "source_snippet": rec["source_snippet"],
            "claims": rec["claims"],
            "repro_passes": rec["repro_passes"],
            "repro_attempts": rec["repro_attempts"],
            "stage_mask": rec["stage_mask"],
            "has_static_invariant": rec["has_static_invariant"],
            "s3_passes": rec.get("s3_passes"),
            "s4_passes": rec.get("s4_passes"),
            "language": rec.get("language"),
        }
        op_keys.add(json.dumps(op_tuple, sort_keys=True))
        snippets.add(rec["source_snippet"])
        refs.add(c["reference_id"])
    return len(op_keys), len(snippets), len(refs)


# ---------------------------------------------------------------------------
# Pre-commit & Generator Verification
# ---------------------------------------------------------------------------
EXPECTED_PUBLISHED_RUNTIMES: list[str] = ["js", "native_checked_in", "native_fresh_build", "python"]


def probe_precommit_commit_object(root: Path, sha: str = PRECOMMIT_GIT_SHA) -> tuple[str, str]:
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


def precommit_commit_object_present(root: Path, sha: str = PRECOMMIT_GIT_SHA) -> bool:
    """True only when .git exists and the full 40-hex commit object is verified present."""
    state, _ = probe_precommit_commit_object(root, sha)
    return state == "present"


def _verify_git_precommit_blobs(
    root: Path,
    dataset_sha: str,
    *,
    dataset_bytes: bytes | None = None,
    generator_bytes: bytes | None = None,
    expected_sha: str = PRECOMMIT_GIT_SHA,
    expected_ds_sha: str = PRECOMMIT_DATASET_SHA256,
    expected_gen_sha: str = PRECOMMIT_GENERATOR_SHA256,
    require_git_precommit: bool = False,
) -> tuple[str, bool | None]:
    """Production pre-commit digest + git-blob verifier (parameterized so NC-P7-1 exercises this exact code)."""
    if dataset_sha != expected_ds_sha:
        raise Phase7Error(f"S-PUB dataset sha256 ({dataset_sha}) disagrees with pre-committed digest ({expected_ds_sha})")
    gen_path = root / GENERATOR_REL
    if generator_bytes is None:
        if not gen_path.is_file():
            raise Phase7Error(f"{GENERATOR_REL} sha256 disagrees with pre-committed digest ({expected_gen_sha})")
        generator_bytes = gen_path.read_bytes()
    if sha256_bytes(generator_bytes) != expected_gen_sha:
        raise Phase7Error(f"{GENERATOR_REL} sha256 disagrees with pre-committed digest ({expected_gen_sha})")
    state, detail = probe_precommit_commit_object(root, expected_sha)
    if state == "error":
        raise Phase7Error(f"FAIL-CLOSED: git pre-commit probe failed ({detail})")
    if state == "present":
        sha = subprocess.run(
            ["git", "log", "-n", "1", "--format=%H", "--", DATASET_REL],
            cwd=root, check=True, capture_output=True, text=True,
        ).stdout.strip()
        if sha != expected_sha:
            raise Phase7Error(f"S-PUB dataset git commit ({sha}) disagrees with pinned pre-commit ({expected_sha})")
        first = subprocess.run(
            ["git", "log", "--diff-filter=A", "--format=%H", "--", DATASET_REL],
            cwd=root, check=True, capture_output=True, text=True,
        ).stdout.split()
        if first != [sha]:
            raise Phase7Error("S-PUB dataset was modified after its initial pre-commit")
        ds_bytes = (root / DATASET_REL).read_bytes() if dataset_bytes is None else dataset_bytes
        for rel, expected_bytes in ((DATASET_REL, ds_bytes), (GENERATOR_REL, generator_bytes)):
            blob = subprocess.run(
                ["git", "show", f"{sha}:{rel}"],
                cwd=root, check=True, capture_output=True,
            ).stdout
            if blob != expected_bytes:
                raise Phase7Error(f"{rel} differs from pre-committed git blob {sha}")
        return sha, True
    if require_git_precommit:
        raise Phase7Error(
            "FAIL-CLOSED: --require-git-precommit set, but pre-commit git object is absent "
            f"({PRECOMMIT_GIT_ABSENT_REASON})"
        )
    return expected_sha, None


def precommit_sha(
    root: Path,
    dataset_sha: str,
    expected_sha: str = PRECOMMIT_GIT_SHA,
    require_git_precommit: bool = False,
    *,
    dataset_bytes: bytes | None = None,
    generator_bytes: bytes | None = None,
) -> tuple[str, bool | None]:
    """Return (pinned_sha, git_verified) where git_verified is True or None, never a collapsed PASS.

    Digest pins are checked first and fail closed in every mode. git_verified is True only after
    the pinned commit object was found locally and the git log / git show blob check passed. It is
    None when the commit object is explicitly absent (no .git, or git cat-file reports missing);
    git launch/odb errors always fail closed, and require_git_precommit makes absence a hard failure.
    """
    if expected_sha != PRECOMMIT_GIT_SHA:
        raise Phase7Error(f"expected pre-commit SHA ({expected_sha}) disagrees with pinned {PRECOMMIT_GIT_SHA}")
    return _verify_git_precommit_blobs(
        root,
        dataset_sha,
        dataset_bytes=dataset_bytes,
        generator_bytes=generator_bytes,
        expected_sha=expected_sha,
        expected_ds_sha=PRECOMMIT_DATASET_SHA256,
        expected_gen_sha=PRECOMMIT_GENERATOR_SHA256,
        require_git_precommit=require_git_precommit,
    )


def generator_reproduces(root: Path, dataset_bytes: bytes, generator_bytes: bytes | None = None) -> bool:
    gen_bytes = (root / GENERATOR_REL).read_bytes() if generator_bytes is None else generator_bytes
    if sha256_bytes(gen_bytes) != PRECOMMIT_GENERATOR_SHA256:
        raise Phase7Error(f"{GENERATOR_REL} sha256 disagrees with pre-committed digest ({PRECOMMIT_GENERATOR_SHA256})")
    with tempfile.TemporaryDirectory(prefix="vc-p7-gen-") as td:
        gen_copy = Path(td) / "build_spub_empirical_corpus.py"
        gen_copy.write_bytes(gen_bytes)
        spec = importlib.util.spec_from_file_location("vc_build_spub", gen_copy)
        if spec is None or spec.loader is None:
            raise Phase7Error(f"cannot load generator {GENERATOR_REL}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.build() == dataset_bytes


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


def load_native_lib(path: Path) -> ctypes.CDLL:
    lib = ctypes.CDLL(str(path))
    lib.vericull_abi_version.restype = ctypes.c_uint32
    lib.vericull_abi_version.argtypes = []
    lib.vericull_adjudicate_402.restype = ctypes.c_int32
    lib.vericull_adjudicate_402.argtypes = [
        U8P, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(CClaim), ctypes.c_uint32,
        ctypes.POINTER(CTree), ctypes.c_uint32, ctypes.c_float, ctypes.POINTER(ctypes.c_float),
        ctypes.c_uint32, U8P, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(CPattern),
        ctypes.c_uint32, ctypes.POINTER(CEvidence), ctypes.POINTER(CReport402),
    ]
    if lib.vericull_abi_version() != 402:
        raise Phase7Error("native library does not report ABI 402")
    return lib


def _is_darwin_arm64() -> bool:
    return platform.system() == "Darwin" and platform.machine() in ("arm64", "aarch64")


def _expected_local_runtimes(
    require_js: bool = True,
    *,
    system_name: str | None = None,
    machine_name: str | None = None,
) -> list[str]:
    sys_n = platform.system() if system_name is None else system_name
    mach_n = platform.machine() if machine_name is None else machine_name
    exp_local = ["native_fresh_build", "python"]
    if require_js:
        exp_local.append("js")
    if sys_n == "Darwin" and mach_n in ("arm64", "aarch64"):
        exp_local.append("native_checked_in")
    return sorted(exp_local)


def build_native_from_cpp(include_dir: Path, cpp_path: Path, out_path: Path) -> Path:
    import os
    cxx = os.environ.get("CXX", "c++")
    cmd = [cxx, "-std=c++17", "-O2", "-ffp-contract=off", "-fPIC", "-shared"]
    if platform.system() == "Darwin":
        cmd.append("-dynamiclib")
    cmd.extend(["-I", str(include_dir), str(cpp_path), "-o", str(out_path)])
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise Phase7Error(f"C++17 build failed: {proc.stderr.strip()}")
    return out_path


def build_fresh_native(root: Path, tmp_dir: Path) -> Path:
    rogue_hdr = root / "native" / "vericull_core.h"
    if rogue_hdr.exists():
        raise Phase7Error("FAIL-CLOSED: rogue sibling header present at native/vericull_core.h")
    iso_inc = tmp_dir / "iso_include"
    iso_src = tmp_dir / "iso_src"
    iso_inc.mkdir(parents=True, exist_ok=True)
    iso_src.mkdir(parents=True, exist_ok=True)
    (iso_inc / "vericull_core.h").write_bytes((root / HEADER_REL).read_bytes())
    iso_cpp = iso_src / "vericull_core.cpp"
    iso_cpp.write_bytes((root / SOURCE_REL).read_bytes())
    ext = ".dylib" if platform.system() == "Darwin" else ".so"
    return build_native_from_cpp(iso_inc, iso_cpp, tmp_dir / f"libvericull_core_p7{ext}")


def c_buf(data: bytes) -> Any:
    return (ctypes.c_uint8 * max(1, len(data))).from_buffer_copy(data or b"\0")


def c_claims(claims: list[dict[str, Any]], needle_magic: int) -> Any:
    arr = (CClaim * max(1, len(claims)))()
    for i, cl in enumerate(claims):
        nb = cl["needle"].encode("utf-8")
        if not 1 <= len(nb) <= 63:
            raise Phase7Error("claim needle length out of range")
        ctypes.memmove(ctypes.addressof(arr[i].needle), nb, len(nb))
        arr[i].needle_len = len(nb)
        arr[i].span_start = int(cl.get("span_start", 0))
        arr[i].span_end = int(cl.get("span_end", 0))
        arr[i].must_be_absent = int(cl.get("must_be_absent", 0))
        arr[i].lang_hint = int(cl.get("lang_hint", 0))
        arr[i].magic = needle_magic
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


def run_native_case(
    lib: ctypes.CDLL,
    vc_core: Any,
    case: dict[str, Any],
    model: dict[str, Any],
    model_trees: Any,
) -> dict[str, Any]:
    rec = case["input"]["record"]
    claims = rec["claims"]
    buf = rec["source_snippet"].encode("utf-8")
    lang_code = vc_core.infer_lang_code(rec["file_path"], rec.get("language"))
    sw = vc_core.sweep_needles_aho_corasick(rec["source_snippet"], claims, lang_code)
    feats = [float(x) for x in vc_core.extract_features_36(rec, sw)]
    query = (f"{rec['file_path']} {rec['vuln_class']} {rec['source_snippet']} "
             + " ".join(c["needle"] for c in claims)).encode("utf-8")
    s3, s4 = rec.get("s3_passes"), rec.get("s4_passes")
    ev = CEvidence(
        int(rec["repro_passes"]),
        int(rec["repro_attempts"]),
        int(s3 or 0),
        int(s4 or 0),
        int(s3 is not None),
        int(s4 is not None),
        int(rec["has_static_invariant"]),
        int(rec["stage_mask"]),
        0,
    )
    rep = CReport402()
    rc = lib.vericull_adjudicate_402(
        c_buf(buf), len(buf), int(lang_code), c_claims(claims, vc_core.VERICULL_NEEDLE_MAGIC), len(claims),
        model_trees, len(model["trees"]), ctypes.c_float(float(model["base_score_logit"])),
        (ctypes.c_float * NFEAT)(*feats), NFEAT, c_buf(query), len(query),
        vc_core.extract_cwe_id(rec["vuln_class"]), None, 0, ctypes.byref(ev), ctypes.byref(rep),
    )
    if rc < 0:
        return {"outcome": "INTERNAL_ERROR", "native_error_code": rc}
    b = rep.base
    if b.magic != vc_core.VERICULL_VERDICT_MAGIC or rc != b.verdict_state:
        raise Phase7Error(f"{case['id']}: native report magic or verdict_state mismatch")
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
        "best_pattern_index": int(b.best_pattern_index),
        "digest": f"0x{b.sweep_digest:016x}",
        "seal": f"0x{b.provenance_seal_hash:016x}",
        "ambiguous": amb,
    }


def run_python_case(vc_core: Any, case: dict[str, Any], model: dict[str, Any]) -> dict[str, Any]:
    a = vc_core.adjudicate_record(case["input"]["record"], model, [])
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
        "best_pattern_index": int(a["best_pattern_index"]),
        "digest": str(a["sweep_digest_hex"]),
        "seal": str(a["provenance_seal_hash"]),
        "ambiguous": amb,
    }


def run_js_all(root: Path, dataset_path: Path, model_path: Path) -> dict[str, dict[str, Any]]:
    proc = subprocess.run(
        ["node", str(root / JS_EVAL_REL), str(dataset_path), str(model_path)],
        cwd=root, capture_output=True, text=True, check=True,
    )
    payload = json.loads(proc.stdout)
    return payload["results"]


# ---------------------------------------------------------------------------
# Strict All-Pairs Cross-Runtime Parity Comparator
# ---------------------------------------------------------------------------
DECISION_FIELDS: tuple[str, ...] = (
    "outcome",
    "verdict",
    "action",
    "stage",
    "quorum",
    "claims_passed",
    "failed_index",
    "matched_offsets",
    "shadow_offsets",
    "best_pattern_index",
    "digest",
    "ambiguous",
)


def compare_runtime_results(results: dict[str, dict[str, Any]]) -> tuple[list[str], int, bool]:
    """Compare ALL runtime pairs with strict JSON-type equality, mandatory 64-bit hex seal format,
    and all-pairs maximum prob_bits ULP delta."""
    names = sorted(results)
    divs: list[str] = []
    max_ulp = 0
    exact_seal = True

    for name in names:
        rt = results[name]
        if "seal" not in rt or not isinstance(rt["seal"], str) or not SEAL_RE.fullmatch(rt["seal"]):
            divs.append(f"{name}: missing_or_malformed_seal")
            exact_seal = False
        if "prob_bits" not in rt or type(rt["prob_bits"]) is not int:
            divs.append(f"{name}: missing_or_non_int_prob_bits")

    for i in range(len(names)):
        ni = names[i]
        ri = results[ni]
        for j in range(i + 1, len(names)):
            nj = names[j]
            rj = results[nj]
            for k in DECISION_FIELDS:
                if (k not in ri) or (k not in rj) or not _json_strict_equal(ri[k], rj[k]):
                    divs.append(f"{ni} vs {nj}: {k}")
            if type(ri.get("prob_bits")) is int and type(rj.get("prob_bits")) is int:
                ulp = abs(ri["prob_bits"] - rj["prob_bits"])
                if ulp > max_ulp:
                    max_ulp = ulp
                if ulp > 2:
                    divs.append(f"{ni} vs {nj}: prob_bits_ulp={ulp}")
            if isinstance(ri.get("seal"), str) and isinstance(rj.get("seal"), str):
                if ri["seal"] != rj["seal"]:
                    exact_seal = False
                    if ri.get("prob_bits") == rj.get("prob_bits"):
                        divs.append(f"{ni} vs {nj}: seal_mismatch_at_0ulp")
    return divs, max_ulp, exact_seal


# ---------------------------------------------------------------------------
# Evaluation Core
# ---------------------------------------------------------------------------
def evaluate_dataset(
    root: Path,
    dataset: dict[str, Any],
    *,
    require_js: bool = True,
    dataset_bytes: bytes | None = None,
) -> dict[str, Any]:
    vc_core = _load_core_module(root)
    model_bytes = (root / MODEL_REL).read_bytes()
    model = load_json_strict_bytes(model_bytes)
    trees_c = c_trees(model["trees"])

    uniq_ops, uniq_snips, uniq_refs = semantic_corpus_uniqueness(dataset)
    if uniq_ops != len(dataset["cases"]):
        raise Phase7Error(f"semantic duplicate operational submission detected ({uniq_ops}/{len(dataset['cases'])})")

    runtimes_executed = ["native_fresh_build", "python"]
    js_results: dict[str, dict[str, Any]] = {}
    if require_js:
        ds_bytes_for_js = (
            dataset_bytes
            if dataset_bytes is not None
            else json.dumps(dataset, sort_keys=True, ensure_ascii=False).encode("utf-8")
        )
        with tempfile.TemporaryDirectory(prefix="vc-p7-js-inputs-") as js_td:
            staged_ds = Path(js_td) / "spub-cwe-owasp-juliet-cve.v1.json"
            staged_model = Path(js_td) / "vericull-gbdt-v4.json"
            staged_ds.write_bytes(ds_bytes_for_js)
            staged_model.write_bytes(model_bytes)
            js_results = run_js_all(root, staged_ds, staged_model)
        runtimes_executed.append("js")

    checked_in_bytes: bytes | None = None
    dylib_path = root / DYLIB_REL
    if _is_darwin_arm64():
        if not dylib_path.is_file():
            raise Phase7Error(f"FAIL-CLOSED: required macOS checked-in library missing: {DYLIB_REL}")
        checked_in_bytes = dylib_path.read_bytes()
        actual_dylib_sha = sha256_bytes(checked_in_bytes)
        if actual_dylib_sha != PINNED_DYLIB_SHA256:
            raise Phase7Error(
                f"FAIL-CLOSED: {DYLIB_REL} sha256 ({actual_dylib_sha}) disagrees with pinned digest ({PINNED_DYLIB_SHA256})"
            )
        runtimes_executed.append("native_checked_in")

    rows: list[dict[str, Any]] = []
    decision_divergences = 0
    max_prob_ulp = 0
    exact_seal_cases = 0
    a01_peer_runtime_name = "js" if require_js else "python"
    a01_peer_result: dict[str, Any] | None = None

    with tempfile.TemporaryDirectory(prefix="vericull-p7-native-") as td:
        td_path = Path(td)
        checked_in_lib = None
        if checked_in_bytes is not None:
            # Zero-TOCTOU load: write the single-read SHA-256-verified bytes into the private temp dir
            # and call ctypes.CDLL exclusively on that copy (never reopening the repository path).
            staged_dylib = td_path / "libvericull_core_verified.dylib"
            staged_dylib.write_bytes(checked_in_bytes)
            checked_in_lib = load_native_lib(staged_dylib)
        fresh_so = build_fresh_native(root, td_path)
        fresh_lib = load_native_lib(fresh_so)

        for c in dataset["cases"]:
            per_rt: dict[str, dict[str, Any]] = {
                "native_fresh_build": run_native_case(fresh_lib, vc_core, c, model, trees_c),
                "python": run_python_case(vc_core, c, model),
            }
            if require_js:
                per_rt["js"] = js_results[c["id"]]
            if checked_in_lib is not None:
                per_rt["native_checked_in"] = run_native_case(checked_in_lib, vc_core, c, model, trees_c)
            if c["id"] == "SPUB-A-01":
                a01_peer_result = copy.deepcopy(per_rt[a01_peer_runtime_name])

            divs, ulp, seal_eq = compare_runtime_results(per_rt)
            if divs:
                decision_divergences += 1
            if ulp > max_prob_ulp:
                max_prob_ulp = ulp
            if seal_eq:
                exact_seal_cases += 1

            py = per_rt["python"]
            is_blind = bool(c.get("is_disclosed_blind_spot", False))
            matched_expected = py["outcome"] == c["expected_outcome"]
            rows.append({
                "id": c["id"],
                "cohort": c["cohort"],
                "source_standard": c["source_standard"],
                "reference_id": c["reference_id"],
                "cwe_id": c["cwe_id"],
                "language": LANG_NAMES[int(c["input"]["record"]["language"])],
                "patch_status": c["patch_status"],
                "is_disclosed_blind_spot": is_blind,
                "expected_outcome": c["expected_outcome"],
                "observed_outcome": py["outcome"],
                "matched_expected": matched_expected,
                "failed_claim_index": py["failed_index"],
                "claims_passed": py["claims_passed"],
                "prob_bits_ulp_delta": ulp,
                "exact_seal_parity": seal_eq,
                "parity_divergences": divs,
            })

    non_blind_rows = [r for r in rows if not r["is_disclosed_blind_spot"]]
    blind_rows = [r for r in rows if r["is_disclosed_blind_spot"]]
    non_blind_misses = [r["id"] for r in non_blind_rows if not r["matched_expected"]]

    corrob_rows = [r for r in rows if r["cohort"] == CORROBORATED_COHORT]
    patched_rows = [r for r in rows if r["cohort"] == PATCHED_COHORT]
    src_only_rows = [r for r in rows if r["cohort"] == SOURCE_ONLY_COHORT]

    cohorts_summary = {
        CORROBORATED_COHORT: {
            "cases": len(corrob_rows),
            "evidence_origin": "synthetic_generator_evidence_contract_test",
            "evidence_scope_note": (
                "Generator supplies synthetic repro_passes, stage_mask, has_static_invariant, and template "
                "sanitizer/witness strings coupled with expected contract outcomes; tests deterministic "
                "adjudication contracts rather than live sanitizer/PoC execution."
            ),
            "matched_expected": sum(1 for r in corrob_rows if r["matched_expected"]),
            "outcomes": {
                "DETERMINISTIC_IMPACT/S4": sum(1 for r in corrob_rows if r["observed_outcome"] == "DETERMINISTIC_IMPACT/S4"),
                "FLAKY_FAULT/S2": sum(1 for r in corrob_rows if r["observed_outcome"] == "FLAKY_FAULT/S2"),
                "STATIC_INVARIANT/S0": sum(1 for r in corrob_rows if r["observed_outcome"] == "STATIC_INVARIANT/S0"),
            },
            "counted_in_all_passed": True,
        },
        PATCHED_COHORT: {
            "cases": len(patched_rows),
            "matched_expected": sum(1 for r in patched_rows if r["matched_expected"]),
            "culled_total": sum(1 for r in patched_rows if r["observed_outcome"] == "CULLED_CLAIM/S-1"),
            "culled_by_missing_sink_claim_idx0": sum(1 for r in patched_rows if r["failed_claim_index"] == 0),
            "culled_by_present_guard_claim_idx1": sum(1 for r in patched_rows if r["failed_claim_index"] == 1),
            "counted_in_all_passed": True,
        },
        SOURCE_ONLY_COHORT: {
            "cases": len(src_only_rows),
            "matched_expected": sum(1 for r in src_only_rows if r["matched_expected"]),
            "deterministic_impact_promoted": sum(1 for r in src_only_rows if r["observed_outcome"] == "DETERMINISTIC_IMPACT/S4"),
            "zero_claim_culled": sum(1 for r in src_only_rows if r["observed_outcome"] == "CULLED_CLAIM/S-1"),
            "uncorroborated_sink_held": sum(1 for r in src_only_rows if r["observed_outcome"] == "QUARANTINED_HOLD/S0"),
            "lim01_historical_source_only_cve_tp": "0/21",
            "counted_in_all_passed": True,
        },
        BLIND_COHORT: {
            "cases": len(blind_rows),
            "assumed_semantic_label": "CULLED_CLAIM/S-1",
            "helper_equivalence_independently_proven": False,
            "observed_lexical_disagreements": sum(1 for r in blind_rows if not r["matched_expected"]),
            "observed_static_invariant_under_assumed_patch": sum(1 for r in blind_rows if r["observed_outcome"] == "STATIC_INVARIANT/S0"),
            "blind_spot_ids": [r["id"] for r in blind_rows],
            "counted_in_all_passed": False,
        },
    }

    standards_summary: dict[str, dict[str, int]] = {}
    for std in sorted({r["source_standard"] for r in rows}):
        sub = [r for r in rows if r["source_standard"] == std]
        sub_nb = [r for r in sub if not r["is_disclosed_blind_spot"]]
        sub_bl = [r for r in sub if r["is_disclosed_blind_spot"]]
        standards_summary[std] = {
            "cases_total": len(sub),
            "non_blind_cases": len(sub_nb),
            "non_blind_matched": sum(1 for r in sub_nb if r["matched_expected"]),
            "disclosed_blind_spot_cases": len(sub_bl),
            "disclosed_blind_spot_misses": sum(1 for r in sub_bl if not r["matched_expected"]),
        }

    languages_summary: dict[str, dict[str, int]] = {}
    for lang in sorted({r["language"] for r in rows}):
        sub = [r for r in rows if r["language"] == lang]
        sub_nb = [r for r in sub if not r["is_disclosed_blind_spot"]]
        sub_bl = [r for r in sub if r["is_disclosed_blind_spot"]]
        languages_summary[lang] = {
            "cases_total": len(sub),
            "non_blind_cases": len(sub_nb),
            "non_blind_matched": sum(1 for r in sub_nb if r["matched_expected"]),
            "disclosed_blind_spot_cases": len(sub_bl),
            "disclosed_blind_spot_misses": sum(1 for r in sub_bl if not r["matched_expected"]),
        }

    return {
        "runtimes_executed": sorted(runtimes_executed),
        "a01_peer_runtime_name": a01_peer_runtime_name,
        "a01_peer_result": a01_peer_result,
        "unique_operational_submissions": uniq_ops,
        "unique_source_snippets": uniq_snips,
        "unique_reference_ids": uniq_refs,
        "rows": rows,
        "non_blind_spot_misses": non_blind_misses,
        "cohorts": cohorts_summary,
        "standards": standards_summary,
        "languages": languages_summary,
        "parity": {
            "cases_checked": len(rows),
            "decision_divergences": decision_divergences,
            "max_prob_bits_ulp_delta": max_prob_ulp,
            "exact_seal_parity_cases": exact_seal_cases,
            "all_runtimes_agree": decision_divergences == 0,
            "native_feature_input_scope": (
                "Native C++17 ABI (vericull_adjudicate_402) takes Python-computed VCSF-36 features, language code, "
                "and CWE ID; native parity verifies C++17 lexical sweep, GBDT tree evaluation, Wilson quorum, "
                "verdict state machine, and VCVD seal on those inputs, while JS runs its own verifier-core.js "
                "feature extractor independently."
            ),
        },
        "summary": {
            "total_cases": len(rows),
            "non_blind_spot_cases": len(non_blind_rows),
            "non_blind_spot_matched": sum(1 for r in non_blind_rows if r["matched_expected"]),
            "disclosed_blind_spot_cases": len(blind_rows),
            "disclosed_blind_spot_misses": sum(1 for r in blind_rows if not r["matched_expected"]),
            "patched_hallucinations_culled": cohorts_summary[PATCHED_COHORT]["culled_total"],
            "patched_hallucinations_total": len(patched_rows),
            "source_only_promoted_to_impact": cohorts_summary[SOURCE_ONLY_COHORT]["deterministic_impact_promoted"],
            "source_only_total": len(src_only_rows),
        },
        "known_limitations": {
            "counted_in_all_passed": False,
            "lim01_historical_source_only_reference": (
                "2026-11-16 blind source-only evaluation on 21 real OSS CVE pairs (42 functions) recorded 0/21 TP "
                "(balanced accuracy 0.50); Vericull is an evidence adjudication gate, not a standalone source-only CVE detector."
            ),
            "fixture_origin_boundary": (
                "All 72 fixtures are compact idiomatic reconstructions mapped to primary NVD CVE, NIST Juliet, "
                "OWASP Top 10 CWE, and MITRE CWE standards (field_exploit_execution=0, no upstream tarballs redistributed; "
                "Cohort A supplies synthetic evidence fields and template logs, not live sanitizer/PoC executions)."
            ),
            "refactored_patch_blind_spot_count": sum(1 for r in blind_rows if not r["matched_expected"]),
            "refactored_patch_blind_spots": [
                {
                    "id": r["id"],
                    "reference_id": r["reference_id"],
                    "cwe_id": r["cwe_id"],
                    "assumed_semantic_label": r["expected_outcome"],
                    "helper_equivalence_independently_proven": False,
                    "observed_outcome": r["observed_outcome"],
                    "ledger_id": "LIM-10-SPUB-REFACTORED-PATCH-SEMANTIC-EQUIVALENCE",
                }
                for r in blind_rows
                if not r["matched_expected"]
            ],
        },
    }


# ---------------------------------------------------------------------------
# 4 Live Negative Controls (NC-P7-1..4)
# ---------------------------------------------------------------------------
def run_negative_controls(
    root: Path,
    dataset: dict[str, Any],
    ds_sha: str,
    report_draft: dict[str, Any],
    a01_peer_runtime_name: str,
    a01_peer_result: dict[str, Any],
    *,
    is_published_report: bool = False,
) -> list[dict[str, Any]]:
    vc_core = _load_core_module(root)
    model = load_json_strict(root / MODEL_REL)
    trees_c = c_trees(model["trees"])
    controls: list[dict[str, Any]] = []

    # NC-P7-1: Tampered pinned SHA & dataset digest rejected, AND live git-blob mismatch rejected on a real synthetic git repo
    bogus_git_sha = "0" * 40
    bogus_ds_sha = "0" * 64
    precommit_git_caught = False
    try:
        precommit_sha(root, ds_sha, expected_sha=bogus_git_sha)
    except Phase7Error:
        precommit_git_caught = True
    precommit_ds_caught = False
    try:
        precommit_sha(root, bogus_ds_sha)
    except Phase7Error:
        precommit_ds_caught = True
    git_blob_clean_ok = False
    git_blob_mismatch_caught = False
    with tempfile.TemporaryDirectory(prefix="vericull-p7-gitnc-") as gtd:
        groot = Path(gtd)
        (groot / "corpus").mkdir(parents=True, exist_ok=True)
        (groot / "tools").mkdir(parents=True, exist_ok=True)
        v1_bytes = b'{"v":1}\n'
        gen_bytes = b"# gen v1\n"
        (groot / DATASET_REL).write_bytes(v1_bytes)
        (groot / GENERATOR_REL).write_bytes(gen_bytes)
        iso_git_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(groot),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=groot, env=iso_git_env, check=True, capture_output=True)
        subprocess.run(["git", "add", DATASET_REL, GENERATOR_REL], cwd=groot, env=iso_git_env, check=True, capture_output=True)
        subprocess.run(
            [
                "git", "-c", "user.name=nc", "-c", "user.email=nc@example.invalid",
                "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                "commit", "-q", "-m", "precommit",
            ],
            cwd=groot, env=iso_git_env, check=True, capture_output=True,
        )
        gsha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=groot, env=iso_git_env, text=True).strip()
        gen_sha = sha256_bytes(gen_bytes)
        # Positive baseline through production verifier on clean synthetic commit (with isolated git env)
        saved_git_env = {k: os.environ.get(k) for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")}
        try:
            for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY"):
                os.environ.pop(k, None)
            os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
            os.environ["GIT_CONFIG_GLOBAL"] = "/dev/null"
            clean_sha, clean_verified = _verify_git_precommit_blobs(
                groot, sha256_bytes(v1_bytes),
                expected_sha=gsha, expected_ds_sha=sha256_bytes(v1_bytes), expected_gen_sha=gen_sha,
                require_git_precommit=True,
            )
            git_blob_clean_ok = (clean_sha == gsha and clean_verified is True)
            # Mutate working-tree file while matching expected_ds_sha so production git-blob check MUST reject it
            v2_bytes = b'{"v":2}\n'
            (groot / DATASET_REL).write_bytes(v2_bytes)
            try:
                _verify_git_precommit_blobs(
                    groot, sha256_bytes(v2_bytes),
                    expected_sha=gsha, expected_ds_sha=sha256_bytes(v2_bytes), expected_gen_sha=gen_sha,
                    require_git_precommit=True,
                )
            except Phase7Error as exc:
                if "differs from pre-committed git blob" in str(exc):
                    git_blob_mismatch_caught = True
        finally:
            for k, v in saved_git_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    draft_has_js = "js" in (report_draft.get("runtimes_executed") or [])
    tampered_git_rep = copy.deepcopy(report_draft)
    tampered_git_rep["precommit_git_sha"] = bogus_git_sha
    vr_git_errs, _ = verify_report(tampered_git_rep, dataset, ds_sha, root, require_controls=False, recompute=False, require_js=draft_has_js, is_published_report=is_published_report)
    tampered_ds_rep = copy.deepcopy(report_draft)
    tampered_ds_rep["dataset_sha256"] = bogus_ds_sha
    vr_ds_errs, _ = verify_report(tampered_ds_rep, dataset, ds_sha, root, require_controls=False, recompute=False, require_js=draft_has_js, is_published_report=is_published_report)
    controls.append({
        "id": "NC-P7-1-precommit-sha-tamper",
        "kind": "live_precommit_and_verifier_control",
        "caught": bool(
            precommit_git_caught
            and precommit_ds_caught
            and git_blob_clean_ok
            and git_blob_mismatch_caught
            and any("precommit_git_sha" in e for e in vr_git_errs)
            and any("dataset_sha256" in e for e in vr_ds_errs)
        ),
        "detail": "Tampered pinned pre-commit git SHA, tampered dataset SHA-256, and live production git-blob mismatch rejected.",
    })

    # NC-P7-2: Live guard ablation on SPUB-B-01 Heartbleed flips Python verdict CULLED_CLAIM/S-1 -> DETERMINISTIC_IMPACT/S4
    b01 = copy.deepcopy(next(c for c in dataset["cases"] if c["id"] == "SPUB-B-01"))
    orig_out = run_python_case(vc_core, b01, model)["outcome"]
    guard_line = "  if (1 + 2 + payload + 16 > s->s3->rrec.length) return 0;\n"
    if guard_line not in b01["input"]["record"]["source_snippet"]:
        raise Phase7Error("expected Heartbleed guard line absent in SPUB-B-01 fixture")
    b01["input"]["record"]["source_snippet"] = b01["input"]["record"]["source_snippet"].replace(guard_line, "")
    mut_out = run_python_case(vc_core, b01, model)["outcome"]
    controls.append({
        "id": "NC-P7-2-patched-guard-bypass-detected",
        "kind": "live_engine_guard_ablation",
        "caught": bool(orig_out == "CULLED_CLAIM/S-1" and mut_out == "DETERMINISTIC_IMPACT/S4"),
        "detail": f"SPUB-B-01 Heartbleed guard ablation flipped live Python verdict from {orig_out} to {mut_out}.",
    })

    # NC-P7-3: Clean baseline passes; suppressing a Cohort D blind spot or inflating Cohort C rejected with exact diagnostics
    base_errs, _ = verify_report(report_draft, dataset, ds_sha, root, require_controls=False, recompute=False, require_js=draft_has_js, is_published_report=is_published_report)
    suppressed = copy.deepcopy(report_draft)
    suppressed["known_limitations"]["refactored_patch_blind_spots"] = suppressed["known_limitations"]["refactored_patch_blind_spots"][:-1]
    suppressed["known_limitations"]["refactored_patch_blind_spot_count"] -= 1
    sup_errs, _ = verify_report(suppressed, dataset, ds_sha, root, require_controls=False, recompute=False, require_js=draft_has_js, is_published_report=is_published_report)
    inflated = copy.deepcopy(report_draft)
    inflated["summary"]["source_only_promoted_to_impact"] = 1
    inf_errs, _ = verify_report(inflated, dataset, ds_sha, root, require_controls=False, recompute=False, require_js=draft_has_js, is_published_report=is_published_report)
    controls.append({
        "id": "NC-P7-3-blind-spot-suppression-rejected",
        "kind": "self_verifier_tamper_control",
        "caught": bool(
            base_errs == []
            and any("8 refactored_patch_blind_spots" in e for e in sup_errs)
            and any("source_only_promoted_to_impact" in e for e in inf_errs)
        ),
        "detail": f"clean baseline {len(base_errs)} errs; verify_report caught blind-spot suppression ({len(sup_errs)} errs) and Cohort C inflation ({len(inf_errs)} errs).",
    })

    # NC-P7-4: Real SAME-INPUT native C++17 temp-copy mutant diverges from unmodified live peer runtime on identical SPUB-A-01
    a01 = next(c for c in dataset["cases"] if c["id"] == "SPUB-A-01")
    with tempfile.TemporaryDirectory(prefix="vericull-p7-mutant-") as td:
        src_text = (root / SOURCE_REL).read_text(encoding="utf-8")
        needle_stmt = "    } else if (highest_stage == 4) {\n        verdict = VERICULL_VERDICT_DETERMINISTIC_IMPACT;\n"
        mut_stmt = "    } else if (highest_stage == 99) {\n        verdict = VERICULL_VERDICT_DETERMINISTIC_IMPACT;\n"
        if needle_stmt not in src_text:
            raise Phase7Error("expected verdict promotion statement not found in native/vericull_core.cpp")
        mut_cpp = Path(td) / "vericull_core_mutant.cpp"
        mut_cpp.write_text(src_text.replace(needle_stmt, mut_stmt, 1), encoding="utf-8")
        ext = ".dylib" if platform.system() == "Darwin" else ".so"
        mut_lib = load_native_lib(build_native_from_cpp(root / "include", mut_cpp, Path(td) / f"libmut{ext}"))
        mut_res = run_native_case(mut_lib, vc_core, a01, model, trees_c)
    divs, _, _ = compare_runtime_results({"native_mutant": mut_res, a01_peer_runtime_name: a01_peer_result})
    controls.append({
        "id": "NC-P7-4-same-input-native-mutant-divergence",
        "kind": "live_same_input_runtime_mutant_control",
        "caught": bool(
            len(divs) > 0
            and mut_res["outcome"] == "FLAKY_FAULT/S4"
            and a01_peer_result.get("outcome") == "DETERMINISTIC_IMPACT/S4"
        ),
        "detail": (
            f"Same unmodified SPUB-A-01 input evaluated on 1-line C++17 temp-copy mutant ({mut_res['outcome']}) "
            f"vs unmodified live {a01_peer_runtime_name} ({a01_peer_result.get('outcome')}) triggered {len(divs)} divergences."
        ),
    })

    if tuple(c["id"] for c in controls) != EXPECTED_NC_IDS or not all(c["caught"] is True for c in controls):
        raise Phase7Error(f"Phase 7 negative controls failed: {controls}")
    return controls


# ---------------------------------------------------------------------------
# Strict Self-Verifier
# ---------------------------------------------------------------------------
def verify_report(
    report: dict[str, Any],
    dataset: dict[str, Any],
    ds_sha: str,
    root: Path = DEFAULT_ROOT,
    *,
    require_controls: bool = True,
    recompute: bool = True,
    require_js: bool = True,
    live_git_verified: bool | None = None,
    recompute_controls: bool = False,
    require_git_precommit: bool = False,
    is_published_report: bool = True,
    dataset_bytes: bytes | None = None,
) -> tuple[list[str], dict[str, Any]]:
    errs: list[str] = []
    replay_meta: dict[str, Any] = {
        "published_runtimes": [],
        "replayed_runtimes": [],
        "skipped_runtimes": [],
        "published_controls_caught": 0,
        "replayed_controls_caught": 0,
        "js_runtime_replayed": False,
        "partial_replay": not require_js,
    }
    if not isinstance(report, dict):
        return ["phase7 report must be a JSON object"], replay_meta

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
        errs.append("manifesto_anchor mismatch (ko/en/author)")

    if report.get("precommit_git_sha") != PRECOMMIT_GIT_SHA:
        errs.append("precommit_git_sha mismatch")
    if live_git_verified is None and (root / ".git").exists():
        try:
            _, live_git_verified = precommit_sha(root, ds_sha)
        except Phase7Error as exc:
            errs.append(f"live precommit_sha check failed: {exc}")
            live_git_verified = False
    # 3-state pre-commit field. This function never rewrites the report it is given.
    #   False -> always rejected.
    #   None  -> rejected when the live git check passed or when git pre-commit proof is required.
    #   True  -> accepted; with live_git_verified None (clean-room, commit object absent) a stored
    #            True is the historical value recorded in the private repository and is kept as is.
    stored_git = report.get("precommit_git_verified")
    if stored_git is not None and type(stored_git) is not bool:
        errs.append("precommit_git_verified must be bool or null")
    elif stored_git is False:
        errs.append("precommit_git_verified must never be False")
    if live_git_verified is False:
        errs.append("precommit_git_verified cannot pass when live git verification failed")
    if live_git_verified is True and stored_git is not True:
        errs.append("precommit_git_verified must be True when the pre-commit git object is verified locally")
    if require_git_precommit:
        if stored_git is not True:
            errs.append("precommit_git_verified must be True when git pre-commit proof is required")
        if live_git_verified is not True:
            errs.append(
                "FAIL-CLOSED: git pre-commit proof is required, but the pre-commit git object was not "
                f"verified locally ({PRECOMMIT_GIT_ABSENT_REASON})"
            )

    if report.get("dataset_sha256") != ds_sha or ds_sha != PRECOMMIT_DATASET_SHA256:
        errs.append("dataset_sha256 mismatch")
    if report.get("native_source_sha256") != combined_native_source_sha256(root):
        errs.append("native_source_sha256 mismatch")
    if report.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append("native_source_sha256_formula mismatch")

    uniq_ops, uniq_snips, uniq_refs = semantic_corpus_uniqueness(dataset)
    expected_ds_meta = {
        "path": DATASET_REL,
        "sha256": ds_sha,
        "generator": GENERATOR_REL,
        "generator_sha256": PRECOMMIT_GENERATOR_SHA256,
        "cases": len(dataset["cases"]),
        "unique_operational_submissions": uniq_ops,
        "unique_source_snippets": uniq_snips,
        "unique_reference_ids": uniq_refs,
        "fixture_origin": dataset["provenance"]["fixture_origin"],
    }
    ds_meta = report.get("dataset")
    if not isinstance(ds_meta, dict) or set(ds_meta.keys()) != EXPECTED_DATASET_KEYS or not _json_strict_equal(ds_meta, expected_ds_meta):
        errs.append("dataset metadata disagrees with recomputed corpus metadata")

    if not _json_strict_equal(report.get("corpus_errata"), CORPUS_ERRATA):
        errs.append("corpus_errata disagrees with expected pre-committed errata list")

    summary = report.get("summary")
    if not isinstance(summary, dict):
        errs.append("missing summary object")
    else:
        for k in (
            "total_cases", "non_blind_spot_cases", "non_blind_spot_matched",
            "disclosed_blind_spot_cases", "disclosed_blind_spot_misses",
            "patched_hallucinations_culled", "patched_hallucinations_total",
            "source_only_promoted_to_impact", "source_only_total",
        ):
            if k not in summary or type(summary[k]) is not int:
                errs.append(f"summary.{k} missing or non-int")
        if summary.get("total_cases") != 72 or summary.get("non_blind_spot_cases") != 64:
            errs.append("summary total/non-blind counts must be 72/64")
        if summary.get("non_blind_spot_matched") != 64:
            errs.append("summary non_blind_spot_matched must be 64")
        if summary.get("disclosed_blind_spot_cases") != 8 or summary.get("disclosed_blind_spot_misses") != 8:
            errs.append("summary disclosed_blind_spot counts must be 8/8")
        if summary.get("patched_hallucinations_culled") != 24 or summary.get("patched_hallucinations_total") != 24:
            errs.append("summary patched_hallucinations must be 24/24")
        if summary.get("source_only_promoted_to_impact") != 0 or summary.get("source_only_total") != 16:
            errs.append("summary source_only_promoted_to_impact must be 0/16")

    kl = report.get("known_limitations")
    if not isinstance(kl, dict) or kl.get("counted_in_all_passed") is not False:
        errs.append("known_limitations.counted_in_all_passed must be boolean False")
    else:
        spots = kl.get("refactored_patch_blind_spots")
        if not isinstance(spots, list) or len(spots) != 8 or kl.get("refactored_patch_blind_spot_count") != 8:
            errs.append("known_limitations must disclose all 8 refactored_patch_blind_spots")

    if report.get("non_blind_spot_misses") != []:
        errs.append("non_blind_spot_misses must be empty list")

    parity = report.get("parity")
    if not isinstance(parity, dict):
        errs.append("missing parity object")
    else:
        if set(parity.keys()) != EXPECTED_PARITY_KEYS:
            errs.append(f"parity unexpected keys: {sorted(set(parity.keys()) ^ EXPECTED_PARITY_KEYS)}")
        for pk in ("cases_checked", "decision_divergences", "max_prob_bits_ulp_delta", "exact_seal_parity_cases"):
            if pk not in parity or type(parity[pk]) is not int:
                errs.append(f"parity.{pk} missing or non-int")
        if type(parity.get("all_runtimes_agree")) is not bool:
            errs.append("parity.all_runtimes_agree must be bool")
        if parity.get("cases_checked") != 72:
            errs.append("parity.cases_checked must be 72")
        if parity.get("decision_divergences") != 0 or parity.get("all_runtimes_agree") is not True:
            errs.append("parity must show 0 decision divergences and all_runtimes_agree=true")
        if parity.get("native_feature_input_scope") != EXPECTED_NATIVE_FEATURE_INPUT_SCOPE:
            errs.append("parity.native_feature_input_scope disagrees with expected disclosure")
        if type(parity.get("max_prob_bits_ulp_delta")) is int and not (0 <= parity["max_prob_bits_ulp_delta"] <= 2):
            errs.append(f"stored parity.max_prob_bits_ulp_delta ({parity['max_prob_bits_ulp_delta']}) outside LIM-08 range [0, 2]")
        if type(parity.get("exact_seal_parity_cases")) is int and not (0 <= parity["exact_seal_parity_cases"] <= 72):
            errs.append("stored parity.exact_seal_parity_cases out of range [0, 72]")

    rts = report.get("runtimes_executed")
    if is_published_report:
        expected_roster = EXPECTED_PUBLISHED_RUNTIMES
    else:
        expected_roster = _expected_local_runtimes(require_js=require_js)
    if not isinstance(rts, list) or rts != expected_roster:
        errs.append(f"runtimes_executed ({rts!r}) disagrees with expected roster ({expected_roster!r})")
    else:
        replay_meta["published_runtimes"] = list(rts)

    # Validate stored 72 case rows shape, ordered IDs, stored ULP/seal fields, AND row-to-summary parity consistency
    # BEFORE any libm stripping.
    stored_cases = report.get("cases")
    expected_ids = [c["id"] for c in dataset["cases"]]
    if not isinstance(stored_cases, list) or len(stored_cases) != 72:
        errs.append(f"cases must be a list of exactly 72 rows (got {type(stored_cases).__name__} len={len(stored_cases) if isinstance(stored_cases, list) else -1})")
    elif not all(isinstance(r, dict) for r in stored_cases):
        errs.append("cases must contain only JSON object rows")
    else:
        if [r.get("id") for r in stored_cases] != expected_ids:
            errs.append("cases ordered IDs disagree with pre-committed dataset")
        row_ulps: list[int] = []
        row_exact_seals = 0
        for r in stored_cases:
            ulp_v = r.get("prob_bits_ulp_delta")
            seal_v = r.get("exact_seal_parity")
            divs_v = r.get("parity_divergences")
            if type(ulp_v) is not int or ulp_v < 0 or ulp_v > 2:
                errs.append(f"stored row {r.get('id')} has invalid prob_bits_ulp_delta ({ulp_v!r})")
            else:
                row_ulps.append(ulp_v)
            if type(seal_v) is not bool:
                errs.append(f"stored row {r.get('id')} has non-bool exact_seal_parity ({seal_v!r})")
            else:
                if seal_v:
                    row_exact_seals += 1
                if type(ulp_v) is int and ulp_v == 0 and divs_v == [] and seal_v is not True:
                    errs.append(f"stored row {r.get('id')} has 0 ULP and no divergences but exact_seal_parity is not true")
        if isinstance(parity, dict) and len(row_ulps) == 72:
            if parity.get("max_prob_bits_ulp_delta") != max(row_ulps):
                errs.append(f"stored parity.max_prob_bits_ulp_delta ({parity.get('max_prob_bits_ulp_delta')}) disagrees with max of 72 rows ({max(row_ulps)})")
            if parity.get("exact_seal_parity_cases") != row_exact_seals:
                errs.append(f"stored parity.exact_seal_parity_cases ({parity.get('exact_seal_parity_cases')}) disagrees with count of true row flags ({row_exact_seals})")

    ledger_path = root / LEDGER_REL
    if not ledger_path.is_file():
        errs.append(f"required ledger missing on disk: {LEDGER_REL}")
    else:
        ledger = load_json_strict(ledger_path)
        lim_ids = {x.get("id") for x in (ledger.get("open_limitations") or []) if isinstance(x, dict)}
        for req_lim in (
            "LIM-01-REAL-CVE-SOURCE-ONLY",
            "LIM-10-SPUB-REFACTORED-PATCH-SEMANTIC-EQUIVALENCE",
            "LIM-11-P7-SPUB-FIXTURE-SEMANTIC-ERRATA",
        ):
            if req_lim not in lim_ids:
                errs.append(f"audit-defect-ledger.json missing {req_lim}")

    if require_controls:
        ncs = report.get("negative_controls")
        if (
            not isinstance(ncs, list)
            or len(ncs) != len(EXPECTED_NC_IDS)
            or not all(isinstance(c, dict) for c in ncs)
        ):
            errs.append("negative_controls must be a list of exactly 4 JSON objects")
        else:
            if any(set(c.keys()) != EXPECTED_NC_KEYS for c in ncs):
                errs.append("negative_controls entry schema keys mismatch")
            if tuple(c.get("id") for c in ncs) != EXPECTED_NC_IDS:
                errs.append("negative_controls IDs do not match expected tuple")
            elif any(c.get("kind") != EXPECTED_NC_KINDS.get(c["id"]) for c in ncs):
                errs.append("negative_controls kind disagrees with expected control contract")
            if not all(type(c.get("caught")) is bool and c["caught"] is True for c in ncs):
                errs.append("not all negative_controls are caught=true")
            if not all(isinstance(c.get("detail"), str) and bool(c["detail"].strip()) for c in ncs):
                errs.append("negative_controls detail must be a non-empty string")
            if not errs or not any("negative_controls" in e for e in errs):
                replay_meta["published_controls_caught"] = len(ncs)

    if recompute:
        fresh = evaluate_dataset(root, dataset, require_js=require_js, dataset_bytes=dataset_bytes)
        replay_meta["replayed_runtimes"] = fresh["runtimes_executed"]
        replay_meta["skipped_runtimes"] = sorted(set(replay_meta["published_runtimes"]) - set(fresh["runtimes_executed"]))
        replay_meta["js_runtime_replayed"] = "js" in fresh["runtimes_executed"]
        replay_meta["partial_replay"] = bool((not require_js) or replay_meta["skipped_runtimes"])
        replay_meta["published_max_ulp"] = (report.get("parity") or {}).get("max_prob_bits_ulp_delta")
        replay_meta["replayed_max_ulp"] = fresh["parity"]["max_prob_bits_ulp_delta"]
        replay_meta["exact_ulp_parity"] = (fresh["parity"]["max_prob_bits_ulp_delta"] == 0)
        for field in ("cohorts", "standards", "languages", "summary", "known_limitations", "non_blind_spot_misses"):
            if not _json_strict_equal(report.get(field), fresh[field]):
                errs.append(f"recomputed {field} disagrees with report on disk")
        # Unified cross-platform LIM-08 rule on all hosts: require 72/72 cases, 0 decision divergences,
        # all_runtimes_agree=true, replayed max_prob_bits_ulp_delta <= 2, and exact equality on every
        # non-libm case field (stored row shapes, IDs, ULP, and seal types were validated above).
        fp = fresh["parity"]
        if fp.get("cases_checked") != 72 or fp.get("decision_divergences") != 0 or fp.get("all_runtimes_agree") is not True:
            errs.append("recomputed parity shows decision divergences or incomplete cases")
        if int(fp.get("max_prob_bits_ulp_delta", 999)) > 2:
            errs.append(f"recomputed max_prob_bits_ulp_delta ({fp.get('max_prob_bits_ulp_delta')}) exceeds LIM-08 bound (2)")
        def _strip_libm(rows_in: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [
                {k: v for k, v in r.items() if k not in ("prob_bits_ulp_delta", "exact_seal_parity")}
                for r in rows_in
            ]
        if isinstance(stored_cases, list) and len(stored_cases) == 72 and all(isinstance(r, dict) for r in stored_cases):
            if not _json_strict_equal(_strip_libm(stored_cases), _strip_libm(fresh["rows"])):
                errs.append("recomputed 72 case rows disagree with report on disk")
        if recompute_controls and not errs:
            if fresh["a01_peer_result"] is None:
                raise Phase7Error("missing SPUB-A-01 peer result during recompute_controls")
            live_ncs = run_negative_controls(
                root, dataset, ds_sha, report, fresh["a01_peer_runtime_name"], fresh["a01_peer_result"],
                is_published_report=is_published_report,
            )
            replay_meta["replayed_controls_caught"] = sum(1 for c in live_ncs if c.get("caught") is True)
            if tuple(c["id"] for c in live_ncs) != EXPECTED_NC_IDS or replay_meta["replayed_controls_caught"] != len(EXPECTED_NC_IDS):
                errs.append("live replayed negative controls failed")

    errs.extend(check_decoded_clean(report, REPORT_REL))
    return errs, replay_meta


def verify_report_errors(
    report: dict[str, Any],
    dataset: dict[str, Any],
    ds_sha: str,
    root: Path = DEFAULT_ROOT,
    **kwargs: Any,
) -> list[str]:
    errs, _ = verify_report(report, dataset, ds_sha, root, **kwargs)
    return errs


def build_report(
    root: Path = DEFAULT_ROOT, *, require_js: bool = True, require_git_precommit: bool = False,
) -> dict[str, Any]:
    ds_bytes = (root / DATASET_REL).read_bytes()
    gen_bytes = (root / GENERATOR_REL).read_bytes()
    ds_sha = sha256_bytes(ds_bytes)
    pre_sha, git_ok = precommit_sha(
        root,
        ds_sha,
        require_git_precommit=require_git_precommit,
        dataset_bytes=ds_bytes,
        generator_bytes=gen_bytes,
    )
    if not generator_reproduces(root, ds_bytes, generator_bytes=gen_bytes):
        raise Phase7Error(f"{GENERATOR_REL} does not deterministically reproduce {DATASET_REL}")
    dataset = load_json_strict_bytes(ds_bytes)
    ev = evaluate_dataset(root, dataset, require_js=require_js, dataset_bytes=ds_bytes)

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
        "precommit_git_sha": pre_sha,
        "precommit_git_verified": git_ok,
        "dataset_sha256": ds_sha,
        "dataset": {
            "path": DATASET_REL,
            "sha256": ds_sha,
            "generator": GENERATOR_REL,
            "generator_sha256": PRECOMMIT_GENERATOR_SHA256,
            "cases": len(dataset["cases"]),
            "unique_operational_submissions": ev["unique_operational_submissions"],
            "unique_source_snippets": ev["unique_source_snippets"],
            "unique_reference_ids": ev["unique_reference_ids"],
            "fixture_origin": dataset["provenance"]["fixture_origin"],
        },
        "runtimes_executed": ev["runtimes_executed"],
        "parity": ev["parity"],
        "summary": ev["summary"],
        "cohorts": ev["cohorts"],
        "standards": ev["standards"],
        "languages": ev["languages"],
        "non_blind_spot_misses": ev["non_blind_spot_misses"],
        "known_limitations": ev["known_limitations"],
        "corpus_errata": CORPUS_ERRATA,
        "negative_controls": [],
        "cases": ev["rows"],
    }
    if ev["a01_peer_result"] is None:
        raise Phase7Error("missing SPUB-A-01 peer result during build_report")
    draft["negative_controls"] = run_negative_controls(
        root, dataset, ds_sha, draft, ev["a01_peer_runtime_name"], ev["a01_peer_result"]
    )
    errs, _ = verify_report(
        draft, dataset, ds_sha, root,
        require_controls=True, recompute=False, require_js=require_js, live_git_verified=git_ok,
        require_git_precommit=require_git_precommit, is_published_report=False,
    )
    if errs:
        raise Phase7Error("post-build self-verification failed: " + "; ".join(errs))
    return draft


def render(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Phase 7 S-PUB 72-case empirical corpus evaluator")
    ap.add_argument("--verify", action="store_true", help="Re-execute all 72 cases and 4 live controls to verify report on disk")
    ap.add_argument("--repo-root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--no-js", action="store_true", help="Partial replay skipping Node.js runtime (reports ok_partial_no_js)")
    ap.add_argument(
        "--require-git-precommit", action="store_true",
        help="Fail closed (non-zero exit) unless the pinned pre-commit git object is present and verified "
             "(private CI with full history; a clean-room public export always fails this switch)",
    )
    args = ap.parse_args(argv)

    root = args.repo_root.resolve()
    require_js = not args.no_js
    out = root / REPORT_REL

    if args.verify:
        if not out.is_file():
            print(json.dumps({"verify": "FAIL", "errors": [f"missing {REPORT_REL}"]}), file=sys.stderr)
            return 1
        ds_bytes = (root / DATASET_REL).read_bytes()
        gen_bytes = (root / GENERATOR_REL).read_bytes()
        rep_bytes = out.read_bytes()
        ds_sha = sha256_bytes(ds_bytes)
        _, git_ok = precommit_sha(
            root,
            ds_sha,
            require_git_precommit=args.require_git_precommit,
            dataset_bytes=ds_bytes,
            generator_bytes=gen_bytes,
        )
        if not generator_reproduces(root, ds_bytes, generator_bytes=gen_bytes):
            print(json.dumps({"verify": "FAIL", "errors": ["generator mismatch"]}), file=sys.stderr)
            return 1
        dataset = load_json_strict_bytes(ds_bytes)
        report = load_json_strict_bytes(rep_bytes)
        errs, meta = verify_report(
            report, dataset, ds_sha, root,
            require_controls=True, recompute=True, require_js=require_js,
            live_git_verified=git_ok, recompute_controls=True,
            require_git_precommit=args.require_git_precommit,
            dataset_bytes=ds_bytes,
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
            "cases": report["summary"]["total_cases"],
            "non_blind_matched": report["summary"]["non_blind_spot_matched"],
            "disclosed_blind_spots": report["summary"]["disclosed_blind_spot_misses"],
            "divergences": report["parity"]["decision_divergences"],
            "published_max_ulp": meta["published_max_ulp"],
            "replayed_max_ulp": meta["replayed_max_ulp"],
            "exact_ulp_parity": meta["exact_ulp_parity"],
            "max_ulp": meta["replayed_max_ulp"],
            "published_runtimes": meta["published_runtimes"],
            "replayed_runtimes": meta["replayed_runtimes"],
            "skipped_runtimes": meta["skipped_runtimes"],
            "published_controls_caught": meta["published_controls_caught"],
            "replayed_controls_caught": meta["replayed_controls_caught"],
            "js_runtime_replayed": meta["js_runtime_replayed"],
            "partial_replay": meta["partial_replay"],
            "precommit_git_sha": PRECOMMIT_GIT_SHA,
            "precommit_git_verified": git_ok,
            "precommit_git_reason": None if git_ok is True else PRECOMMIT_GIT_ABSENT_REASON,
            "precommit_status": PRECOMMIT_STATUS_GIT_VERIFIED if git_ok is True else PRECOMMIT_STATUS_DIGEST_ONLY,
            "report_precommit_git_verified": report.get("precommit_git_verified"),
            "report_sha256": sha256_bytes(rep_bytes),
        }, sort_keys=True))
        return 0

    if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise Phase7Error(
            "FAIL-CLOSED: writing public/audit/phase7-spub-report.json mutates a signed v4.0.x artifact; "
            "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
        )
    report = build_report(root, require_js=require_js, require_git_precommit=args.require_git_precommit)
    data = render(report)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    print(json.dumps({
        "written": REPORT_REL,
        "cases": report["summary"]["total_cases"],
        "non_blind_matched": report["summary"]["non_blind_spot_matched"],
        "disclosed_blind_spots": report["summary"]["disclosed_blind_spot_misses"],
        "divergences": report["parity"]["decision_divergences"],
        "max_ulp": report["parity"]["max_prob_bits_ulp_delta"],
        "exact_seal_cases": report["parity"]["exact_seal_parity_cases"],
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
