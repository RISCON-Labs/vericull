#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""H-00 Single Human Auditor Unified Multi-Axis Audit Pipeline for Vericull v4.0.x.

Verifies and cryptographically binds all 7 verification pillars into a single non-aggregated
audit surface (`public/audit/h00-audit-report.json`), sealed externally under RFC 8032 Ed25519
in `public/audit/assurance-manifest.json` (`tools/sign_assurance_manifest.py --verify`).
  - Separates independent publisher trust-anchor verification (H-03) from working-tree internal
    consistency.
  - Recomputes all 256 adversarial benchmark rows directly from the pre-committed dataset (H-02)
    and verifies exact theorem/negative-control ID sets, non-empty external Durable Object
    attestation, shared Phase 4 v2 multi-cloud witness schema validation (M-06), 6/6 reference
    oracle suites (57/57 checks), 9/9 mutation negative controls (8 full-reseal + 1 C++17-only,
    6x6 diagonal exact), and deterministic Phase 4 witness kit integrity.
  - Never computes a composite scalar score (`composite_score: "none"`), never self-accredits
    (`NOT_ACCREDITED_DRY_LAB_ONLY`), and never replaces the Single Human Auditor
    (`human_auditor_decision: null`).

Usage:
    VERICULL_PUBLISHER_BUILD=1 python3 -I -B tools/h00_audit.py [--trust-pin PATH] [--require-prior-checkpoint] [--prior-head <seq>:<sha256> | --prior-chain PATH]
    python3 -I -B tools/h00_audit.py --verify [--trust-pin PATH] [--require-prior-checkpoint] [--prior-head <seq>:<sha256> | --prior-chain PATH] [--skip-signed-manifest]
    (In publisher mode, any supplied --prior-head/--prior-chain checkpoint is enforced before writing;
    pass --require-prior-checkpoint to make an external checkpoint mandatory.)
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import gzip
import hashlib
import hmac
import importlib.util
import json
import math
import os
import secrets
import shutil
import stat
import struct
import subprocess
import tempfile
import types
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
INTERNAL_SNAPSHOT_TOKEN_ENV = "VERICULL_H00_INTERNAL_SNAPSHOT_TOKEN"
INTERNAL_SNAPSHOT_TOKEN_FILE = ".vc-h00-snap-token"
SCHEMA = "vericull.h00-audit.v1"
GENERATED_ON = "2026-11-26"
REPORT_REL = "public/audit/h00-audit-report.json"

MANIFEST_REL = "public/releases/manifest.json"
SDK_REL = "public/releases/vericull-oss-sdk-v4.tar.gz"
WITNESS_KIT_REL = "public/releases/vericull-witness-kit-v4.tar.gz"
DOSSIERS_REL = "public/data/forensic-dossiers.json"
BINARY_FACTS_REL = "public/audit/binary-facts.json"
RUNNING_WORKER_REL = "public/audit/running-worker.json"
ADV_BENCH_REL = "public/audit/adversarial-benchmark-report.json"
PHASE5_DATASET_REL = "corpus/adversarial-redteam-512.v1.json"
PHASE5_REPORT_REL = "public/audit/phase5-calibration-report.json"
PHASE7_DATASET_REL = "corpus/spub-cwe-owasp-juliet-cve.v1.json"
PHASE7_REPORT_REL = "public/audit/phase7-spub-report.json"
PHASE8_REPORT_REL = "public/audit/phase8-minimax-report.json"
MERKLE_DOSSIER_REL = "public/audit/merkle-dossier.json"
PHASE9_REPORT_REL = "public/audit/phase9-cleanroom-merkle-report.json"
PHASE10_REPORT_REL = "public/audit/phase10-diversity-sbom-report.json"
PHASE11_REPORT_REL = "public/audit/phase11-binary-formal-report.json"
PHASE12_REPORT_REL = "public/audit/phase12-fuzzing-report.json"
PHASE13_REPORT_REL = "public/audit/phase13-containment-report.json"
PHASE14_REPORT_REL = "public/audit/phase14-capability-report.json"
WASM_BIN_REL = "public/audit/vericull-zero-cap.wasm"
ATTESTATION_CHAIN_REL = "public/audit/attestation-chain.json"
SBOM_CDX_REL = "public/audit/sbom-cyclonedx.json"
SBOM_SPDX_REL = "public/audit/sbom-spdx.json"
REFUTATION_KIT_REL = "public/releases/vericull-refutation-kit-20261123-20674f12.tar.gz"
INTEGRATION_CONTRACT_REL = "docs/audit/integration-contract.json"
FORMAL_REL = "public/audit/formal-verification-report.json"
PHASE6_VVA_REL = "public/audit/phase6-formal-vva-report.json"
VVA_DOC_REL = "docs/audit/VVA-REPORT.md"
EXT_ORACLES_DATASET_REL = "data/standards/external-security-oracles.v1.json"
EXT_ORACLES_REPORT_REL = "public/audit/external-oracles-report.json"
ORACLE_NEG_REL = "public/audit/oracle-neg-controls.json"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
PUBLISHER_PIN_REL = "tools/release-publisher-pin.json"
DEFECT_LEDGER_REL = "public/audit/audit-defect-ledger.json"
ASSURANCE_REL = "public/audit/assurance-matrix.json"
DOSSIER_MD_REL = "docs/audit/ASSURANCE-DOSSIER.md"
PROTOCOL_DOC_REL = "docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md"
CLOUD_RUNS_REL = "public/audit/cloud-runs.json"

EXPECTED_ORACLE_PRECOMMIT_SHA = "accf01c85cd344bad3cced665f700e45ca66b5af"
EXPECTED_ORACLE_DATASET_SHA = "d9c57d1164c43a3b339bf01b79fa97925641c18209dba37234c0e8b8f43e2f70"
EXPECTED_PUBLISHER_FPR = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"

HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
GBDT_MODEL_REL = "native/vericull-gbdt-v4.json"
NATIVE_SOURCE_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")

MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."

# Independent publisher trust anchor (H-03): pinned outside the manifest under test.
# Override via --trust-pin <json> when auditing a different baseline release.
PINNED_PUBLISHER_TRUST_ANCHOR = {
    "baseline_git_sha": "f2b6876957c02a2243c3f3f5f5da8bcd5fde7e26",
    "ed25519_public_key_hex": "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e",
    "canonical_bundle_sha256": "95794f66e1f469b48a4d5b981581f77369c9f58835c29e344743ab9bdf4b7b71",
    "native_source_sha256": "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01",
    "manifest_sha256": "9a38ea2e128c5745e7f19338d6cce8acf9fadd6549bfe4c929192d819c78d6c4",
}

EXPECTED_CBMC_NC_IDS = frozenset({
    "NC-CBMC-1-has-bytes-wrap",
    "NC-CBMC-2-claim-hint-text",
    "NC-CBMC-3-polarity-drop-neg-width",
    "NC-CBMC-4-js-lineterm-oob",
})
EXPECTED_Z3_THEOREM_IDS = frozenset({
    "N3_has_bytes_no_wrap",
    "VC_R02_action_partition",
    "VC_R04_wilson_quorum_guards",
    "N8_microdollar_exact_int64",
    "N5_lang_isolation",
    "VC_R02_tree_acyclic_depth_bound",
    "ABI402_verdict_dominance_and_ambiguity_hold",
})
EXPECTED_Z3_NC_IDS = frozenset({
    "NC_Z3_1_has_bytes_wrap",
    "NC_Z3_2_action_gap_at_030",
    "NC_Z3_3_wilson_drop_k_le_n_guard",
    "NC_Z3_4_microdollar_13_digits_overflows_int64",
    "NC_Z3_5_lang_isolation_broken",
    "NC_Z3_6_tree_cycle_nontermination",
    "NC_Z3_7_ambiguity_bypass_to_impact",
})
EXPECTED_ASAN_NC_IDS = frozenset({
    "NC-ASAN-1-r3-15-reachability-removed",
    "NC-ASAN-2-claim-hint-text-escalation",
})
EXPECTED_BINARY_FACT_CHECKS = frozenset({
    "source-is-the-published-source",
    "rebuild-gives-the-same-file",
    "exports-equal-header",
    "imports-are-memory-runtime-math",
    "no-system-call-instructions",
})
EXPECTED_WORKER_CHECKS = frozenset({
    "no-external-packages",
    "sources-are-in-the-sdk",
    "bundle-rebuilds",
    "deployed-script-unchanged",
})
EXPECTED_ORACLE_CHECK_COUNTS: dict[str, int] = {
    "O1_RFC8032_ED25519_AND_FIPS180_4": 12,
    "O2_WILSON_95_BOUNDARY_TABLE": 14,
    "O3_FNV1A64_AND_SPLITMIX64_SEAL": 7,
    "O4_GBDT_ACTION_THRESHOLDS": 4,
    "O5_SARIF210_AND_LANG_LEXER_SPEC": 8,
    "O6_EXACT_MICRODOLLAR_ACCOUNTING": 12,
}
EXPECTED_ORACLE_CHECK_IDS: dict[str, frozenset[str]] = {
    "O1_RFC8032_ED25519_AND_FIPS180_4": frozenset({
        "O1/RFC8032-TEST1/derive",
        "O1/RFC8032-TEST2/derive",
        "O1/RFC8032-TEST3/derive",
        "O1/RFC8032-TEST1/verify",
        "O1/RFC8032-TEST2/verify",
        "O1/RFC8032-TEST3/verify",
        "O1/RFC8032-NEG-BITFLIP/verify",
        "O1/RFC8032-NEG-SMALL-ORDER-IDENTITY/verify",
        "O1/RFC8032-NEG-NONCANONICAL-S/verify",
        "O1/FIPS180-4-EMPTY/sha256",
        "O1/FIPS180-4-ABC/sha256",
        "O1/FIPS180-4-448BIT/sha256",
    }),
    "O2_WILSON_95_BOUNDARY_TABLE": frozenset({
        "O2/W-0-4",
        "O2/W-3-3",
        "O2/W-4-4",
        "O2/W-4-5",
        "O2/W-5-6",
        "O2/W-6-7",
        "O2/W-8-10",
        "O2/W-9-10",
        "O2/W-14-20",
        "O2/W-15-20",
        "O2/W-59-100",
        "O2/W-60-100",
        "O2/W-530-1000",
        "O2/W-531-1000",
    }),
    "O3_FNV1A64_AND_SPLITMIX64_SEAL": frozenset({
        "O3/FNV1A64-FOOBAR",
        "O3/FNV1A64-ALPHA",
        "O3/FNV1A64-BETA",
        "O3/SM64-0",
        "O3/SM64-1",
        "O3/SM64-SEQ",
        "O3/O3-E2E-FNV-SPLITMIX",
    }),
    "O4_GBDT_ACTION_THRESHOLDS": frozenset({
        "O4/GBDT-CULL-028",
        "O4/GBDT-QUAR-032",
        "O4/GBDT-QUAR-068",
        "O4/GBDT-ESC-072",
    }),
    "O5_SARIF210_AND_LANG_LEXER_SPEC": frozenset({
        "O5/SARIF-INCOMPLETE-RUN",
        "O5/SARIF-MALFORMED-INVOCATION",
        "O5/SARIF-DEFAULT-WARNING-LEVEL",
        "O5/LEX-C11-LINE-SPLICE",
        "O5/LEX-CPP11-RAW-STRING",
        "O5/LEX-RUST-NESTED-BLOCK",
        "O5/LEX-ECMA262-LS-U2028",
        "O5/LEX-IEEE1364-VERILOG-ESCAPED-ID",
    }),
    "O6_EXACT_MICRODOLLAR_ACCOUNTING": frozenset({
        "O6/USD-0.10",
        "O6/USD-0.20",
        "O6/USD-0.30",
        "O6/USD-1.00",
        "O6/USD-10000.000000",
        "O6/USD-10000.000001",
        "O6/USD-12DIGIT-MAX-INT",
        "O6/USD-REJECT-7FRAC",
        "O6/USD-REJECT-NEG",
        "O6/AUDIT-EXACT-AT-LIMIT",
        "O6/AUDIT-1-MICRODOLLAR-OVER",
        "O6/AUDIT-UNIT-SCALE-TRAP",
    }),
}
EXPECTED_ORACLE_CHECK_RUNTIMES: dict[str, frozenset[str]] = {
    "O1/RFC8032-TEST1/derive": frozenset({"python"}),
    "O1/RFC8032-TEST2/derive": frozenset({"python"}),
    "O1/RFC8032-TEST3/derive": frozenset({"python"}),
    "O1/RFC8032-TEST1/verify": frozenset({"js", "python"}),
    "O1/RFC8032-TEST2/verify": frozenset({"js", "python"}),
    "O1/RFC8032-TEST3/verify": frozenset({"js", "python"}),
    "O1/RFC8032-NEG-BITFLIP/verify": frozenset({"js", "python"}),
    "O1/RFC8032-NEG-SMALL-ORDER-IDENTITY/verify": frozenset({"js", "python"}),
    "O1/RFC8032-NEG-NONCANONICAL-S/verify": frozenset({"js", "python"}),
    "O1/FIPS180-4-EMPTY/sha256": frozenset({"js", "python"}),
    "O1/FIPS180-4-ABC/sha256": frozenset({"js", "python"}),
    "O1/FIPS180-4-448BIT/sha256": frozenset({"js", "python"}),
    "O2/W-0-4": frozenset({"js", "native", "python"}),
    "O2/W-3-3": frozenset({"js", "native", "python"}),
    "O2/W-4-4": frozenset({"js", "native", "python"}),
    "O2/W-4-5": frozenset({"js", "native", "python"}),
    "O2/W-5-6": frozenset({"js", "native", "python"}),
    "O2/W-6-7": frozenset({"js", "native", "python"}),
    "O2/W-8-10": frozenset({"js", "native", "python"}),
    "O2/W-9-10": frozenset({"js", "native", "python"}),
    "O2/W-14-20": frozenset({"js", "native", "python"}),
    "O2/W-15-20": frozenset({"js", "native", "python"}),
    "O2/W-59-100": frozenset({"js", "native", "python"}),
    "O2/W-60-100": frozenset({"js", "native", "python"}),
    "O2/W-530-1000": frozenset({"js", "native", "python"}),
    "O2/W-531-1000": frozenset({"js", "native", "python"}),
    "O3/FNV1A64-FOOBAR": frozenset({"js", "python"}),
    "O3/FNV1A64-ALPHA": frozenset({"js", "python"}),
    "O3/FNV1A64-BETA": frozenset({"js", "python"}),
    "O3/SM64-0": frozenset({"python"}),
    "O3/SM64-1": frozenset({"python"}),
    "O3/SM64-SEQ": frozenset({"python"}),
    "O3/O3-E2E-FNV-SPLITMIX": frozenset({"js", "native", "python"}),
    "O4/GBDT-CULL-028": frozenset({"js", "native", "python"}),
    "O4/GBDT-QUAR-032": frozenset({"js", "native", "python"}),
    "O4/GBDT-QUAR-068": frozenset({"js", "native", "python"}),
    "O4/GBDT-ESC-072": frozenset({"js", "native", "python"}),
    "O5/SARIF-INCOMPLETE-RUN": frozenset({"js", "python"}),
    "O5/SARIF-MALFORMED-INVOCATION": frozenset({"js", "python"}),
    "O5/SARIF-DEFAULT-WARNING-LEVEL": frozenset({"js", "python"}),
    "O5/LEX-C11-LINE-SPLICE": frozenset({"js", "native", "python"}),
    "O5/LEX-CPP11-RAW-STRING": frozenset({"js", "native", "python"}),
    "O5/LEX-RUST-NESTED-BLOCK": frozenset({"js", "native", "python"}),
    "O5/LEX-ECMA262-LS-U2028": frozenset({"js", "native", "python"}),
    "O5/LEX-IEEE1364-VERILOG-ESCAPED-ID": frozenset({"js", "native", "python"}),
    "O6/USD-0.10": frozenset({"js", "python"}),
    "O6/USD-0.20": frozenset({"js", "python"}),
    "O6/USD-0.30": frozenset({"js", "python"}),
    "O6/USD-1.00": frozenset({"js", "python"}),
    "O6/USD-10000.000000": frozenset({"js", "python"}),
    "O6/USD-10000.000001": frozenset({"js", "python"}),
    "O6/USD-12DIGIT-MAX-INT": frozenset({"js", "python"}),
    "O6/USD-REJECT-7FRAC": frozenset({"js", "python"}),
    "O6/USD-REJECT-NEG": frozenset({"js", "python"}),
    "O6/AUDIT-EXACT-AT-LIMIT": frozenset({"js", "python"}),
    "O6/AUDIT-1-MICRODOLLAR-OVER": frozenset({"js", "python"}),
    "O6/AUDIT-UNIT-SCALE-TRAP": frozenset({"js", "python"}),
}
EXPECTED_ORACLE_NC_SPEC: dict[str, tuple[str, str]] = {
    "NC-OR-01": ("full_reseal", "O1_RFC8032_ED25519_AND_FIPS180_4"),
    "NC-OR-02": ("full_reseal", "O2_WILSON_95_BOUNDARY_TABLE"),
    "NC-OR-03": ("full_reseal", "O3_FNV1A64_AND_SPLITMIX64_SEAL"),
    "NC-OR-04": ("full_reseal", "O4_GBDT_ACTION_THRESHOLDS"),
    "NC-OR-05": ("full_reseal", "O5_SARIF210_AND_LANG_LEXER_SPEC"),
    "NC-OR-06": ("full_reseal", "O6_EXACT_MICRODOLLAR_ACCOUNTING"),
    "NC-OR-07": ("full_reseal", "O2_WILSON_95_BOUNDARY_TABLE"),
    "NC-OR-08": ("full_reseal", "O2_WILSON_95_BOUNDARY_TABLE"),
    "NC-OR-09": ("single_runtime_cpp_only", "O2_WILSON_95_BOUNDARY_TABLE"),
}
_MAX_HYGIENE_FILE_BYTES = 1024 * 1024


def _strip_root_prefix(raw_target: str, root_real: Path, root_lexical: Path | None) -> list[str] | None:
    """Convert an absolute symlink target to UN-NORMALIZED root-relative segments iff it
    starts literally with `root_real` (or `root_lexical`, e.g. macOS `/var` -> `/private/var`).
    Preserves `..` segments in filesystem order for component-by-component walking under `root_fd`
    (never calling `os.path.normpath` before resolving preceding components)."""
    if not os.path.isabs(raw_target):
        return None
    raw_parts = [seg for seg in raw_target.split("/") if seg not in ("", ".")]
    for cand_root in (root_real, root_lexical):
        if cand_root is None:
            continue
        root_parts = [seg for seg in str(cand_root).split("/") if seg not in ("", ".")]
        if raw_parts[: len(root_parts)] == root_parts:
            return raw_parts[len(root_parts) :]
    return None


def _requires_directory_target(raw_target: str) -> bool:
    """POSIX symlink semantics: a target ending in '/' or '/.' (or equal to '.') requires the
    resolved final target to be a directory, failing closed when it names a regular file."""
    return raw_target == "." or raw_target.endswith("/") or raw_target.endswith("/.")


def _resolve_under_root_fd(
    root_fd: int,
    root_real: Path,
    base_parts: list[str],
    raw_target: str,
    dir_flags: int,
    open_fn: Any,
    *,
    root_lexical: Path | None = None,
    max_hops: int = 16,
) -> tuple[int | None, tuple[int, int] | None, bool, list[str] | None, str | None]:
    """Resolve a symlink target strictly component-by-component beneath `root_fd` using `dir_fd` +
    `O_NOFOLLOW` (zero pathname reopens). Returns `(opened_dir_fd, stat_key, is_dir, rel_parts, err)`:
      - `err` starts with `"symlink escapes"` when any absolute target or `..` escapes `root_real`;
      - for a directory target, opens the target strictly via `open_fn(..., dir_fd=parent_fd)` and
        verifies `(st_dev, st_ino)` matches the admitted `lstat` identity before returning `opened_dir_fd`;
      - for a regular/non-directory target within `root_fd`, verifies containment and returns `(None, key, False, parts, None)`."""
    pending: list[str] = []
    must_be_dir = _requires_directory_target(raw_target)
    if os.path.isabs(raw_target):
        stripped = _strip_root_prefix(raw_target, root_real, root_lexical)
        if stripped is None:
            return None, None, False, None, "symlink escapes candidate root"
        pending = stripped
        cur_parts: list[str] = []
    else:
        cur_parts = list(base_parts)
        pending = [seg for seg in raw_target.split("/") if seg not in ("", ".")]

    # Maintain an open directory descriptor stack anchored at root_fd (never close root_fd).
    fd_stack: list[int] = [root_fd]
    hops = 0
    try:
        # Advance to initial cur_parts beneath root_fd using O_NOFOLLOW.
        for seg in cur_parts:
            try:
                lst_init = os.lstat(seg, dir_fd=fd_stack[-1])
                if not stat.S_ISDIR(lst_init.st_mode):
                    return None, None, False, None, "non-directory ancestor during symlink resolution"
                nfd = open_fn(seg, dir_flags, dir_fd=fd_stack[-1])
                nst = os.fstat(nfd)
                if not stat.S_ISDIR(nst.st_mode) or (nst.st_dev, nst.st_ino) != (lst_init.st_dev, lst_init.st_ino):
                    os.close(nfd)
                    return None, None, False, None, "directory replaced during traversal"
                fd_stack.append(nfd)
            except OSError as exc:
                return None, None, False, None, f"unreadable subtree: {exc.strerror or exc}"

        idx = 0
        while idx < len(pending):
            seg = pending[idx]
            idx += 1
            if seg in ("", "."):
                continue
            if seg == "..":
                if not cur_parts:
                    return None, None, False, None, "symlink escapes candidate root"
                cur_parts.pop()
                os.close(fd_stack.pop())
                continue
            try:
                lst = os.lstat(seg, dir_fd=fd_stack[-1])
            except OSError as exc:
                return None, None, False, None, f"unreadable subtree: {exc.strerror or exc}"
            if stat.S_ISLNK(lst.st_mode):
                hops += 1
                if hops > max_hops:
                    return None, None, False, None, "cyclic directory symlink"
                try:
                    sub_tgt = os.readlink(seg, dir_fd=fd_stack[-1])
                except OSError as exc:
                    return None, None, False, None, f"unreadable subtree: {exc.strerror or exc}"
                tail = pending[idx:]
                if not tail and _requires_directory_target(sub_tgt):
                    must_be_dir = True
                if os.path.isabs(sub_tgt):
                    sub_parts = _strip_root_prefix(sub_tgt, root_real, root_lexical)
                    if sub_parts is None:
                        return None, None, False, None, "symlink escapes candidate root"
                    while len(fd_stack) > 1:
                        os.close(fd_stack.pop())
                    cur_parts.clear()
                    pending = sub_parts + tail
                else:
                    pending = [p for p in sub_tgt.split("/") if p not in ("", ".")] + tail
                idx = 0
                continue
            is_last = (idx == len(pending))
            if stat.S_ISDIR(lst.st_mode):
                exp_key = (lst.st_dev, lst.st_ino)
                try:
                    nfd = open_fn(seg, dir_flags, dir_fd=fd_stack[-1])
                except OSError as exc:
                    return None, None, False, None, f"directory replaced or unreadable: {exc.strerror or exc}"
                nst = os.fstat(nfd)
                if not stat.S_ISDIR(nst.st_mode) or (nst.st_dev, nst.st_ino) != exp_key:
                    os.close(nfd)
                    return None, None, False, None, "directory replaced during traversal"
                fd_stack.append(nfd)
                cur_parts.append(seg)
            else:
                if not is_last or must_be_dir:
                    return None, None, False, None, "non-directory intermediate or trailing-slash component in symlink"
                return None, (lst.st_dev, lst.st_ino), False, cur_parts + [seg], None

        # Resolved to a directory inside root_fd. Return an owned descriptor (dup root_fd if target is root).
        if len(fd_stack) == 1:
            res_fd = os.dup(root_fd)
        else:
            res_fd = fd_stack.pop()
        rst = os.fstat(res_fd)
        return res_fd, (rst.st_dev, rst.st_ino), True, cur_parts, None
    finally:
        while len(fd_stack) > 1:
            os.close(fd_stack.pop())


def _open_candidate_root_fd_stdlib(root: Path) -> int:
    """Pure-stdlib candidate-root directory descriptor anchor (opened once per verification)."""
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    return os.open(str(root.resolve()), dir_flags)


def _is_symlink_at_stdlib(seg: str, dir_fd: int) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(seg, dir_fd=dir_fd).st_mode)
    except OSError:
        return False


def _scan_tree_hygiene_stdlib(
    base_d: Path,
    py_dir: str,
    repo_root: Path | None = None,
    *,
    _open_fn: Any | None = None,
    root_fd: int | None = None,
) -> list[str]:
    """Fail-closed descriptor-anchored hygiene scan over `py_dir` beneath candidate `repo_root`
    (zero pathname reopens for subtree root, descendants, or in-root symlink targets):
      - anchors traversal at an open candidate-root directory descriptor (`root_fd`),
      - checks `(st_dev, st_ino)` identity at the subtree root, ordinary descendants, and resolved
        symlink targets, rejecting directory replacement mid-walk,
      - resolves any symlink (file or directory) component-by-component strictly beneath `root_fd`
        with `O_NOFOLLOW`, rejecting any target escaping candidate root,
      - detects ancestor cycles while allowing in-root non-cyclic sibling aliases,
      - reports the exact relative path of the first offending `__pycache__` or `*.pyc` entry."""
    errs: list[str] = []
    open_fn = os.open if _open_fn is None else _open_fn
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    raw_root = repo_root if repo_root is not None else base_d.parent
    root_lexical = Path(os.path.normpath(os.path.abspath(str(raw_root))))
    root_path = raw_root.resolve()

    owned_root_fd: int | None = None
    if root_fd is None:
        try:
            owned_root_fd = _open_candidate_root_fd_stdlib(root_path)
        except OSError as exc:
            return [f"unreadable candidate root for repo_root/{py_dir}: {exc.strerror or exc}"]
        cur_root_fd = owned_root_fd
    else:
        cur_root_fd = root_fd

    try:
        try:
            base_lst = os.lstat(py_dir, dir_fd=cur_root_fd)
        except FileNotFoundError:
            return [f"missing required subtree root repo_root/{py_dir}"]
        except OSError as exc:
            return [f"unreadable subtree under repo_root/{py_dir}: {exc.strerror or exc}"]

        if stat.S_ISLNK(base_lst.st_mode):
            try:
                raw_btgt = os.readlink(py_dir, dir_fd=cur_root_fd)
            except OSError as exc:
                return [f"unreadable subtree under repo_root/{py_dir}: {exc.strerror or exc}"]
            base_fd, base_key, is_dir, base_parts, rerr = _resolve_under_root_fd(
                cur_root_fd, root_path, [], raw_btgt, dir_flags, open_fn, root_lexical=root_lexical
            )
            if rerr is not None:
                return [f"{rerr} under repo_root/{py_dir}"]
            if not is_dir or base_fd is None or base_key is None or base_parts is None:
                return [f"invalid non-directory subtree root repo_root/{py_dir}"]
        elif stat.S_ISDIR(base_lst.st_mode):
            expected_base_key = (base_lst.st_dev, base_lst.st_ino)
            try:
                base_fd = open_fn(py_dir, dir_flags, dir_fd=cur_root_fd)
            except OSError as exc:
                return [f"directory replaced or unreadable under repo_root/{py_dir}: {exc.strerror or exc}"]
            base_st = os.fstat(base_fd)
            if not stat.S_ISDIR(base_st.st_mode) or (base_st.st_dev, base_st.st_ino) != expected_base_key:
                os.close(base_fd)
                return [f"directory replaced during traversal under repo_root/{py_dir}"]
            base_key = expected_base_key
            base_parts = [py_dir]
        else:
            return [f"invalid non-directory subtree root repo_root/{py_dir}"]

        try:
            ancestors: set[tuple[int, int]] = {base_key}
            completed: set[tuple[int, int]] = set()
            first_cache_rel: str | None = None

            def _walk(cur_fd: int, cur_rel: str, cur_parts: list[str]) -> None:
                nonlocal first_cache_rel
                try:
                    with os.scandir(cur_fd) as it:
                        names = sorted(e.name for e in it)
                except OSError as exc:
                    errs.append(f"unreadable subtree under repo_root/{cur_rel}: {exc.strerror or exc}")
                    return
                for name in names:
                    rel_item = f"{cur_rel}/{name}"
                    if name == "__pycache__" or name.endswith(".pyc"):
                        if first_cache_rel is None:
                            first_cache_rel = rel_item
                    try:
                        lst = os.lstat(name, dir_fd=cur_fd)
                    except OSError as exc:
                        errs.append(f"unreadable subtree under repo_root/{rel_item}: {exc.strerror or exc}")
                        continue
                    if stat.S_ISLNK(lst.st_mode):
                        try:
                            raw_tgt = os.readlink(name, dir_fd=cur_fd)
                        except OSError as exc:
                            errs.append(f"unreadable subtree under repo_root/{rel_item}: {exc.strerror or exc}")
                            continue
                        child_fd, key, is_dir, tgt_parts, rerr = _resolve_under_root_fd(
                            cur_root_fd, root_path, cur_parts, raw_tgt, dir_flags, open_fn, root_lexical=root_lexical
                        )
                        if rerr is not None:
                            errs.append(f"{rerr} under repo_root/{rel_item}")
                            continue
                        if is_dir and child_fd is not None and key is not None and tgt_parts is not None:
                            try:
                                if key in ancestors:
                                    errs.append(f"cyclic directory symlink under repo_root/{rel_item}")
                                    continue
                                if key in completed:
                                    continue
                                ancestors.add(key)
                                _walk(child_fd, rel_item, tgt_parts)
                                ancestors.remove(key)
                                completed.add(key)
                            finally:
                                os.close(child_fd)
                    elif stat.S_ISDIR(lst.st_mode):
                        expected_key = (lst.st_dev, lst.st_ino)
                        if expected_key in ancestors:
                            errs.append(f"cyclic directory symlink under repo_root/{rel_item}")
                            continue
                        if expected_key in completed:
                            continue
                        try:
                            child_fd = open_fn(name, dir_flags, dir_fd=cur_fd)
                        except OSError as exc:
                            errs.append(f"directory replaced or unreadable under repo_root/{rel_item}: {exc.strerror or exc}")
                            continue
                        try:
                            cst = os.fstat(child_fd)
                            if not stat.S_ISDIR(cst.st_mode) or (cst.st_dev, cst.st_ino) != expected_key:
                                errs.append(f"directory replaced during traversal under repo_root/{rel_item}")
                                continue
                            ancestors.add(expected_key)
                            _walk(child_fd, rel_item, cur_parts + [name])
                            ancestors.remove(expected_key)
                            completed.add(expected_key)
                        finally:
                            os.close(child_fd)

            _walk(base_fd, py_dir, base_parts)
            if first_cache_rel is not None:
                errs.append(f"untrusted bytecode cache present under repo_root/{first_cache_rel}")
        finally:
            os.close(base_fd)
    finally:
        if owned_root_fd is not None:
            os.close(owned_root_fd)
    return errs


def _read_capped_regular_file_under_root_stdlib(
    root: Path, rel: str, max_bytes: int, *, root_fd: int | None = None
) -> tuple[bytes | None, str | None]:
    """Pure-stdlib root-fd-anchored O_NOFOLLOW regular-file reader (rejects any symlink component)."""
    import errno as _errno

    parts = [p for p in Path(rel).parts if p not in ("", ".")]
    if not parts or Path(rel).is_absolute() or ".." in parts:
        return None, "invalid_path"
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    owns_cur = False
    if root_fd is not None:
        cur_fd = root_fd
    else:
        try:
            cur_fd = _open_candidate_root_fd_stdlib(root)
            owns_cur = True
        except OSError as exc:
            return None, f"open_error:{exc.errno}"
    fd: int | None = None
    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                return None, "missing"
            except OSError as exc:
                if exc.errno == _errno.ELOOP or (exc.errno == _errno.ENOTDIR and _is_symlink_at_stdlib(seg, cur_fd)):
                    return None, "symlink_escape"
                return None, f"open_error:{exc.errno}"
            if owns_cur:
                os.close(cur_fd)
            cur_fd = next_fd
            owns_cur = True
        try:
            fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        except FileNotFoundError:
            return None, "missing"
        except OSError as exc:
            if exc.errno == _errno.ELOOP or (exc.errno == _errno.ENOTDIR and _is_symlink_at_stdlib(parts[-1], cur_fd)):
                return None, "symlink_escape"
            return None, f"open_error:{exc.errno}"
    finally:
        if owns_cur:
            os.close(cur_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular"
        if st.st_size > max_bytes:
            return None, "too_large"
        chunks: list[bytes] = []
        total = 0
        while True:
            rem = (max_bytes + 1) - total
            if rem <= 0:
                return None, "too_large"
            chunk = os.read(fd, min(65536, rem))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            return None, "too_large"
        return raw, None
    except OSError as exc:
        return None, f"read_error:{exc.errno}"
    finally:
        os.close(fd)


def _read_capped_regular_file_stdlib(path: Path, max_bytes: int) -> tuple[bytes | None, str | None]:
    """Pure-stdlib nonblocking fstat-capped regular-file reader used before any repository module import."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        return None, "missing"
    except OSError as exc:
        return None, f"open_error:{exc.errno}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not_regular"
        if st.st_size > max_bytes:
            return None, "too_large"
        chunks: list[bytes] = []
        total = 0
        while True:
            rem = (max_bytes + 1) - total
            if rem <= 0:
                return None, "too_large"
            chunk = os.read(fd, min(65536, rem))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                return None, "too_large"
        return b"".join(chunks), None
    except OSError as exc:
        return None, f"read_error:{exc.errno}"
    finally:
        os.close(fd)


class AuditError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def combined_native_source_sha256(root: Path = ROOT) -> str:
    return hashlib.sha256((root / HEADER_REL).read_bytes() + b"\n" + (root / SOURCE_REL).read_bytes()).hexdigest()


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise AuditError(f"duplicate JSON key {k!r}")
        obj[k] = v
    return obj


def _no_nonfinite(tok: str) -> Any:
    raise AuditError(f"non-finite JSON constant {tok!r}")


def _finite_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise AuditError(f"non-finite JSON float {tok!r}")
    return val


def load_json_bytes(raw: bytes) -> Any:
    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=_no_dup_keys,
        parse_constant=_no_nonfinite,
        parse_float=_finite_float,
    )


def load_json(path: Path) -> dict[str, Any]:
    return load_json_bytes(path.read_bytes())


def load_module(name: str, path: Path) -> Any:
    """Load a helper module by compiling source bytes read directly from disk, never
    importing precompiled `__pycache__/*.pyc` bytecode files."""
    if path.is_symlink() or not path.is_file():
        raise AuditError(f"failed to load module {path}")
    src_bytes = path.read_bytes()
    mod = types.ModuleType(name)
    mod.__file__ = str(path)
    mod.__package__ = ""
    sys.modules[name] = mod
    exec(compile(src_bytes, str(path), "exec"), mod.__dict__)
    return mod


def check_decoded_clean(obj: Any, label: str = "document") -> list[str]:
    """L-02: Recursively inspect decoded JSON strings (catching escaped \\u2013/\\u2014 too)."""
    errs: list[str] = []
    if isinstance(obj, str):
        for mark in FORBIDDEN_PATH_MARKS:
            if mark in obj:
                errs.append(f"{label} contains forbidden build-machine path marker {mark!r}")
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


# ---------------------------------------------------------------------------
# Independent Trust Anchor Verification (H-03)
# ---------------------------------------------------------------------------
def verify_publisher_trust_pin(
    manifest: dict[str, Any],
    manifest_bytes: bytes,
    trust_pin: dict[str, str] = PINNED_PUBLISHER_TRUST_ANCHOR,
) -> list[str]:
    errs: list[str] = []
    if not isinstance(trust_pin, dict):
        return ["independent publisher trust pin must be a JSON object"]
    required_keys = (
        "manifest_sha256",
        "ed25519_public_key_hex",
        "canonical_bundle_sha256",
        "native_source_sha256",
    )
    for rk in required_keys:
        val = trust_pin.get(rk)
        if not isinstance(val, str) or not val.strip():
            errs.append(f"independent publisher trust pin missing required non-empty key {rk!r}")
    if errs:
        return errs
    actual_manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
    if actual_manifest_sha != trust_pin["manifest_sha256"]:
        errs.append(
            f"manifest.json sha256 ({actual_manifest_sha}) disagrees with independent publisher trust pin ({trust_pin['manifest_sha256']})"
        )
    if manifest.get("ed25519_public_key_hex") != trust_pin["ed25519_public_key_hex"]:
        errs.append("manifest.ed25519_public_key_hex disagrees with independent publisher trust pin")
    if manifest.get("canonical_bundle_sha256") != trust_pin["canonical_bundle_sha256"]:
        errs.append("manifest.canonical_bundle_sha256 disagrees with independent publisher trust pin")
    if manifest.get("native_source_sha256") != trust_pin["native_source_sha256"]:
        errs.append("manifest.native_source_sha256 disagrees with independent publisher trust pin")
    return errs


# ---------------------------------------------------------------------------
# Modular Pillar Verifiers (also imported directly by tests/negative-controls.test.mjs)
# ---------------------------------------------------------------------------
def verify_manifest_and_sources(manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    expected_combined = combined_native_source_sha256(root)
    if manifest.get("native_source_sha256") != expected_combined:
        errs.append("manifest.native_source_sha256 does not match combined header+cpp SHA-256")
    if manifest.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append("manifest.native_source_sha256_formula mismatch")
    nsf = manifest.get("native_source_files") or {}
    for rel in (HEADER_REL, SOURCE_REL):
        if nsf.get(rel) != sha256_file(root / rel):
            errs.append(f"manifest.native_source_files[{rel!r}] disagrees with disk")
    if manifest.get("gbdt_model_sha256") != sha256_file(root / GBDT_MODEL_REL):
        errs.append("manifest.gbdt_model_sha256 disagrees with native/vericull-gbdt-v4.json")
    artifacts = manifest.get("artifacts") or {}
    sdk_art = artifacts.get("vericull-oss-sdk-v4.tar.gz") or {}
    if sdk_art.get("sha256") != sha256_file(root / SDK_REL):
        errs.append("manifest SDK archive sha256 disagrees with disk")
    dossiers_art = artifacts.get("forensic-dossiers.json") or {}
    if dossiers_art.get("sha256") != sha256_file(root / DOSSIERS_REL):
        errs.append("manifest forensic-dossiers.json sha256 disagrees with disk")
    return errs


def verify_binary_facts_and_worker(
    binary_facts: dict[str, Any],
    running_worker: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
) -> tuple[list[str], bool]:
    errs: list[str] = []
    targets = binary_facts.get("targets") or []
    core_t = next((t for t in targets if t.get("id") == "vericull-core"), None)
    if not core_t:
        errs.append("binary-facts.json missing vericull-core target")
        return errs, False
    src = core_t.get("source") or {}
    if src.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("binary-facts native_source_sha256 disagrees with manifest")
    sfiles = src.get("files") or {}
    for rel in (HEADER_REL, SOURCE_REL):
        if sfiles.get(rel) != sha256_file(root / rel):
            errs.append(f"binary-facts source.files[{rel!r}] disagrees with disk")
    dylib_path = root / "public" / "audit" / "libvericull_core.dylib"
    if (core_t.get("binary") or {}).get("sha256") != sha256_file(dylib_path):
        errs.append("binary-facts dylib sha256 disagrees with public/audit/libvericull_core.dylib")
    bf_checks = core_t.get("checks") or []
    bf_by_id = {c.get("id"): c for c in bf_checks}
    for req_id in sorted(EXPECTED_BINARY_FACT_CHECKS):
        c = bf_by_id.get(req_id)
        if not c or c.get("outcome") != "confirmed":
            errs.append(f"binary-facts check {req_id!r} missing or not confirmed")
    for chk in bf_checks:
        if chk.get("outcome") != "confirmed":
            errs.append(f"binary-facts check {chk.get('id')!r} not confirmed")

    # Running worker (H-02: require non-empty external DO set and verified vericull-token-store)
    sdk_sha = sha256_file(root / SDK_REL)
    checks_by_id = {c.get("id"): c for c in (running_worker.get("checks") or [])}
    for req_id in sorted(EXPECTED_WORKER_CHECKS):
        c = checks_by_id.get(req_id)
        if not c or c.get("outcome") != "confirmed":
            errs.append(f"running-worker check {req_id!r} missing or not confirmed")
    sdk_chk = checks_by_id.get("sources-are-in-the-sdk") or {}
    if (sdk_chk.get("detail") or {}).get("archive_sha256") != sdk_sha:
        errs.append("running-worker sources-are-in-the-sdk archive_sha256 disagrees with SDK on disk")
    sources = running_worker.get("sources") or {}
    if not sources or "src/worker.js" not in sources:
        errs.append("running-worker sources missing src/worker.js")
    for src_rel, meta in sources.items():
        if meta.get("sha256") != sha256_file(root / src_rel):
            errs.append(f"running-worker source {src_rel!r} disagrees with disk")
    dos = running_worker.get("durable_objects") or []
    ext_dos = [d for d in dos if d.get("external_script") is True]
    has_token_store = any(d.get("script_name") == "vericull-token-store" for d in ext_dos)
    ext_do_verified = (
        bool(ext_dos)
        and has_token_store
        and all((d.get("deployment") or {}).get("active_deployment_verified") is True for d in ext_dos)
    )
    if not ext_do_verified:
        errs.append("running-worker must record verified external Durable Object vericull-token-store")
    return errs, ext_do_verified


def verify_formal_report(formal: dict[str, Any], manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    if formal.get("schema") != "vericull.formal-verification.v1":
        errs.append("formal report schema mismatch")
    if formal.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("formal report native_source_sha256 disagrees with manifest")
    if formal.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append("formal report native_source_sha256_formula mismatch")
    sync = formal.get("source_transcription_sync") or {}
    if not sync.get("verified") or sync.get("method") != "bidirectional_normalized_function_body_comparison":
        errs.append("formal report missing verified bidirectional normalized function-body sync")
    if len(sync.get("functions") or []) != 6:
        errs.append("formal report must verify all 6 transcribed functions")

    cbmc = formal.get("cbmc") or {}
    if cbmc.get("status") != "PASS" or cbmc.get("properties_failed") != 0 or (cbmc.get("properties_checked") or 0) <= 0:
        errs.append("formal report CBMC did not pass cleanly")
    if cbmc.get("harness_sha256") != sha256_file(root / cbmc.get("harness", "")):
        errs.append("formal report CBMC harness sha256 disagrees with disk")
    cbmc_ncs = cbmc.get("negative_controls") or []
    cbmc_nc_ids = {n.get("id") for n in cbmc_ncs}
    if (
        cbmc_nc_ids != EXPECTED_CBMC_NC_IDS
        or len(cbmc_ncs) != len(EXPECTED_CBMC_NC_IDS)
        or not all(
            n.get("caught") is True
            and n.get("observed_exit_code") == 10
            and n.get("failed_unwind_count") == 0
            and n.get("target_assertion_exact_match") is True
            for n in cbmc_ncs
        )
    ):
        errs.append("formal report CBMC negative controls missing expected IDs, uncaught, or unwind-masked")

    z3 = formal.get("z3") or {}
    z3_thms = z3.get("theorems") or []
    z3_thm_ids = {t.get("id") for t in z3_thms}
    if z3.get("status") != "PASS" or z3.get("theorems_proven") != len(EXPECTED_Z3_THEOREM_IDS) or z3_thm_ids != EXPECTED_Z3_THEOREM_IDS:
        errs.append("formal report Z3 missing expected 7 theorem IDs")
    if z3.get("smt2_sha256") != sha256_file(root / z3.get("smt2_file", "")):
        errs.append("formal report Z3 smt2 sha256 disagrees with disk")
    if not all(t.get("proven") is True and t.get("observed") == "unsat" for t in z3_thms):
        errs.append("formal report Z3 theorem failed")
    z3_ncs = z3.get("negative_controls") or []
    z3_nc_ids = {n.get("id") for n in z3_ncs}
    if z3_nc_ids != EXPECTED_Z3_NC_IDS or not all(n.get("caught") is True and n.get("observed") == "sat" for n in z3_ncs):
        errs.append("formal report Z3 negative controls missing expected IDs or uncaught")

    asan = formal.get("asan_ubsan_boundary") or {}
    if asan.get("status") != "PASS" or asan.get("asan_ubsan_findings") != 0 or (asan.get("seeded_vectors") or 0) < 2048:
        errs.append("formal report ASan/UBSan boundary check failed")
    if asan.get("source_sha256") != sha256_file(root / SOURCE_REL):
        errs.append("formal report ASan source_sha256 disagrees with native/vericull_core.cpp")
    if asan.get("harness_sha256") != sha256_file(root / asan.get("harness", "")):
        errs.append("formal report ASan harness sha256 disagrees with disk")
    asan_ncs = asan.get("negative_controls") or []
    asan_nc_ids = {n.get("id") for n in asan_ncs}
    if asan_nc_ids != EXPECTED_ASAN_NC_IDS or not all(n.get("caught") is True for n in asan_ncs):
        errs.append("formal report ASan R3-15 negative control missing or uncaught")

    wb = formal.get("wilson_binary32_vs_rational_boundary") or {}
    if wb.get("n_range") != [4, 100000] or (wb.get("nearest_boundary_pairs_checked") or 0) != 199994:
        errs.append("formal report missing full n=4..100000 Wilson binary32 boundary audit")
    wb_pairs = wb.get("disagreement_pairs_k_n")
    if (
        not isinstance(wb.get("disagreements_count"), int)
        or not isinstance(wb_pairs, list)
        or len(wb_pairs) != wb["disagreements_count"]
        or hashlib.sha256(json.dumps(wb_pairs, separators=(",", ":")).encode("ascii")).hexdigest() != wb.get("disagreement_pairs_sha256")
    ):
        errs.append("formal report Wilson binary32 disagreement_pairs_k_n count or sha256 inconsistent")

    summary = formal.get("summary") or {}
    expected_total_nc = len(cbmc_ncs) + len(z3_ncs) + len(asan_ncs)
    expected_caught_nc = (
        sum(1 for n in cbmc_ncs if n.get("caught"))
        + sum(1 for n in z3_ncs if n.get("caught"))
        + sum(1 for n in asan_ncs if n.get("caught"))
    )
    if (
        summary.get("negative_controls_total") != expected_total_nc
        or summary.get("negative_controls_caught") != expected_caught_nc
        or expected_caught_nc != expected_total_nc
        or summary.get("wilson_binary32_vs_rational_disagreements") != wb.get("disagreements_count")
    ):
        errs.append("formal report summary counts inconsistent")
    errs.extend(check_decoded_clean(formal, "formal-verification-report.json"))
    fv_mod = load_module("vc_formal_verify", ROOT / "tools" / "run_formal_verify.py")
    errs.extend(f"formal deep verify: {e}" for e in fv_mod.verify_formal_data(formal, root))
    return errs


def verify_phase6_vva_report(vva: dict[str, Any], formal: dict[str, Any], ledger: dict[str, Any], root: Path = ROOT) -> list[str]:
    p6_mod = load_module("vc_phase6_vva", ROOT / "tools" / "run_phase6_vva.py")
    return [f"phase6 vva: {e}" for e in p6_mod.verify_vva_report(vva, formal, ledger, root)]


def verify_adversarial_report(adv: dict[str, Any], manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    """H-02: Recomputes all 256 rows, per-category tallies, summaries, parity counts and blind-spot IDs
    directly from the pre-committed dataset using run_adversarial_benchmark.verify_report."""
    errs: list[str] = []
    if adv.get("schema") != "vericull.adversarial-benchmark.v1":
        errs.append("adversarial report schema mismatch")
    if adv.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("adversarial report native_source_sha256 disagrees with manifest")
    if adv.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append("adversarial report native_source_sha256_formula mismatch")
    ds_rel = (adv.get("dataset") or {}).get("path", "")
    ds_path = root / ds_rel
    if not ds_path.is_file():
        errs.append("adversarial dataset missing on disk")
        return errs
    ds_bytes = ds_path.read_bytes()
    ds_sha = hashlib.sha256(ds_bytes).hexdigest()
    dataset = load_json_bytes(ds_bytes)
    if ds_sha != (adv.get("dataset") or {}).get("sha256") or ds_sha != adv.get("dataset_sha256"):
        errs.append("adversarial dataset sha256 disagrees with disk")
    for rel, expected_sha in (adv.get("engine_hashes") or {}).items():
        ep = root / rel
        if not ep.is_file() or sha256_file(ep) != expected_sha:
            errs.append(f"adversarial report engine_hashes[{rel!r}] disagrees with target root")

    bench_mod = load_module("vc_adv_bench", ROOT / "tools" / "run_adversarial_benchmark.py")
    recompute_errs = bench_mod.verify_report(adv, dataset, ds_sha)
    errs.extend(f"adversarial recompute: {e}" for e in recompute_errs)

    if (adv.get("parity") or {}).get("divergences") != 0:
        errs.append("adversarial benchmark has runtime parity divergences")
    if adv.get("non_blind_spot_misses"):
        errs.append("adversarial benchmark has unexpected non_blind_spot_misses")
    if len(adv.get("blind_spot_misses") or []) != 32:
        errs.append("adversarial benchmark must honestly disclose all 32 blind_spot_misses")
    ncs = adv.get("negative_controls") or []
    if len(ncs) < 2 or not all(n.get("caught") is True for n in ncs):
        errs.append("adversarial benchmark negative controls uncaught")
    errs.extend(check_decoded_clean(adv, "adversarial-benchmark-report.json"))
    return errs


def verify_phase5_calibration_report(p5: dict[str, Any], manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    if p5.get("schema") != "vericull.phase5-calibration-redteam.v1":
        errs.append("phase5 report schema mismatch")
    if p5.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase5 report native_source_sha256 disagrees with manifest")
    ds_path = root / PHASE5_DATASET_REL
    if not ds_path.is_file():
        errs.append("phase5 512-case dataset missing on disk")
        return errs
    ds_bytes = ds_path.read_bytes()
    ds_sha = hashlib.sha256(ds_bytes).hexdigest()
    dataset = load_json(ds_path)
    p5_mod = load_module("vc_phase5_eval", ROOT / "tools" / "run_phase5_calibration_redteam.py")
    recompute_errs = p5_mod.verify_report(p5, dataset, ds_sha, root=root)
    errs.extend(f"phase5 recompute: {e}" for e in recompute_errs)
    if (p5.get("parity") or {}).get("decision_divergences") != 0:
        errs.append("phase5 benchmark has runtime decision divergences")
    if p5.get("non_blind_spot_misses"):
        errs.append("phase5 benchmark has unexpected non_blind_spot_misses")
    if not (p5.get("calibration_4se") or {}).get("calibration_gate_pass"):
        errs.append("phase5 4*SE statistical calibration gate did not pass")
    ncs = p5.get("negative_controls") or []
    nc_ids = [n.get("id") for n in ncs]
    if tuple(nc_ids) != p5_mod.EXPECTED_NC_IDS or not all(n.get("caught") is True for n in ncs):
        errs.append("phase5 negative controls incomplete, duplicate, or uncaught")
    errs.extend(check_decoded_clean(p5, "phase5-calibration-report.json"))
    return errs


def verify_phase7_spub_and_refutation_kit(
    p7: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
) -> list[str]:
    errs: list[str] = []
    if p7.get("schema") != "vericull.phase7-spub-empirical.v1":
        errs.append("phase7 report schema mismatch")
    if p7.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase7 report native_source_sha256 disagrees with manifest")
    ds_path = root / PHASE7_DATASET_REL
    if not ds_path.is_file():
        return errs + ["phase7 S-PUB dataset missing on disk"]
    ds_sha = sha256_file(ds_path)
    dataset = load_json(ds_path)
    p7_mod = load_module("vc_phase7_spub", ROOT / "tools" / "run_phase7_spub_eval.py")
    _, p7_git_ok = p7_mod.precommit_sha(root, ds_sha)
    p7_errs, _ = p7_mod.verify_report(p7, dataset, ds_sha, root, live_git_verified=p7_git_ok)
    errs.extend(f"phase7 recompute: {e}" for e in p7_errs)

    kit_mod = load_module("vc_open_refutation_kit", ROOT / "tools" / "build_open_refutation_kit.py")
    kit_rel, kit_bytes, _ = kit_mod.build_tar_gz_bytes(root)
    if kit_rel != REFUTATION_KIT_REL:
        errs.append(f"refutation kit slugged path {kit_rel!r} disagrees with pinned {REFUTATION_KIT_REL!r}")
    kit_path = root / REFUTATION_KIT_REL
    contract = load_json(root / INTEGRATION_CONTRACT_REL)
    pins = contract.get("mutual_sha256_pins") or {}
    pinned_kit_sha = pins.get(REFUTATION_KIT_REL)
    if not kit_path.is_file():
        errs.append(f"{REFUTATION_KIT_REL} is missing on disk")
    else:
        disk_kit_bytes = kit_path.read_bytes()
        disk_kit_sha = hashlib.sha256(disk_kit_bytes).hexdigest()
        exact_gz = disk_kit_bytes == kit_bytes
        tar_equiv = (
            not exact_gz
            and bool(pinned_kit_sha)
            and disk_kit_sha == pinned_kit_sha
            and gzip.decompress(disk_kit_bytes) == gzip.decompress(kit_bytes)
        )
        if not (exact_gz or tar_equiv):
            errs.append(f"{REFUTATION_KIT_REL} does not match deterministic rebuild (gzip or decompressed tar)")
        if pinned_kit_sha != disk_kit_sha:
            errs.append(f"integration contract pin for {REFUTATION_KIT_REL} disagrees with archive sha256")
    return errs


def verify_phase8_minimax_report(p8: dict[str, Any], manifest: dict[str, Any], root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    if p8.get("schema") != "vericull.phase8-minimax-counterexamples.v1":
        errs.append("phase8 report schema mismatch")
    if p8.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase8 report native_source_sha256 disagrees with manifest")
    p8_mod = load_module("vc_phase8_minimax", ROOT / "tools" / "run_phase8_minimax_counterexamples.py")
    p8_errs, _ = p8_mod.verify_report(p8, root, require_controls=True, recompute=True, require_js=True, recompute_controls=False)
    errs.extend(f"phase8 recompute: {e}" for e in p8_errs)
    return errs


def verify_phase9_cleanroom_merkle(
    p9: dict[str, Any],
    merkle: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
    require_signed_manifest: bool = False,
) -> list[str]:
    errs: list[str] = []
    if p9.get("schema") != "vericull.phase9-cleanroom-merkle.v1":
        errs.append("phase9 report schema mismatch")
    if merkle.get("schema") != "vericull.merkle-dossier.v1":
        errs.append("merkle dossier schema mismatch")
    if p9.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase9 report native_source_sha256 disagrees with manifest")
    if merkle.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("merkle dossier native_source_sha256 disagrees with manifest")
    p9_mod = load_module("vc_phase9_cleanroom_merkle", ROOT / "tools" / "run_phase9_cleanroom_merkle.py")
    p9_errs, _ = p9_mod.verify_report(
        p9,
        merkle,
        root,
        recompute=True,
        require_js=True,
        recompute_controls=False,
        require_signed_manifest=require_signed_manifest,
    )
    errs.extend(f"phase9 recompute: {e}" for e in p9_errs)
    return errs


def verify_phase10_diversity_sbom(
    p10: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
    require_signed_manifest: bool = False,
) -> list[str]:
    errs: list[str] = []
    if p10.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase10 report native_source_sha256 disagrees with manifest")
    p10_mod = load_module("vc_phase10_diversity_sbom", ROOT / "tools" / "run_phase10_diversity_sbom.py")
    p10_res = p10_mod.verify_all(root, None, allow_unsigned=not require_signed_manifest)
    if p10_res.get("verify") != "ok":
        errs.extend(f"phase10 recompute: {e}" for e in (p10_res.get("errors") or ["failed"]))
    return errs


def verify_phase11_binary_formal(
    p11: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
    require_signed_manifest: bool = False,
) -> list[str]:
    errs: list[str] = []
    if p11.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase11 report native_source_sha256 disagrees with manifest")
    p11_mod = load_module("vc_phase11_binary_formal", ROOT / "tools" / "run_phase11_binary_formal.py")
    p11_res = p11_mod.verify_all(root, None, allow_unsigned=not require_signed_manifest)
    if p11_res.get("verify") != "ok":
        errs.extend(f"phase11 recompute: {e}" for e in (p11_res.get("errors") or ["failed"]))
    return errs


def verify_phase12_diff_fuzzing(
    p12: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
    require_signed_manifest: bool = False,
) -> list[str]:
    errs: list[str] = []
    if p12.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase12 report native_source_sha256 disagrees with manifest")
    p12_mod = load_module("vc_phase12_diff_fuzzing", ROOT / "tools" / "run_phase12_diff_fuzzing.py")
    p12_res = p12_mod.verify_all(root, None, allow_unsigned=not require_signed_manifest)
    if p12_res.get("verify") != "ok":
        errs.extend(f"phase12 recompute: {e}" for e in (p12_res.get("errors") or ["failed"]))
    return errs


def verify_phase13_zero_egress_drills(
    p13: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
    require_signed_manifest: bool = False,
) -> list[str]:
    errs: list[str] = []
    if p13.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase13 report native_source_sha256 disagrees with manifest")
    p13_mod = load_module("vc_phase13_zero_egress_drills", ROOT / "tools" / "run_phase13_zero_egress_drills.py")
    p13_res = p13_mod.verify_all(root, None, allow_unsigned=not require_signed_manifest)
    if p13_res.get("verify") != "ok":
        errs.extend(f"phase13 recompute: {e}" for e in (p13_res.get("errors") or ["failed"]))
    return errs


def verify_phase14_capability_pinning(
    p14: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
    require_signed_manifest: bool = False,
) -> list[str]:
    errs: list[str] = []
    if p14.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase14 report native_source_sha256 disagrees with manifest")
    p14_mod = load_module("vc_phase14_capability_pinning", ROOT / "tools" / "run_phase14_capability_pinning.py")
    p14_res = p14_mod.verify_all(root, None, allow_unsigned=not require_signed_manifest)
    if p14_res.get("verify") != "ok":
        errs.extend(f"phase14 recompute: {e}" for e in (p14_res.get("errors") or ["failed"]))
    return errs


def verify_phase15_attestation_chain(
    p15: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
    require_signed_manifest: bool = False,
    prior_head: str | None = None,
    prior_chain_path: Path | None = None,
) -> list[str]:
    errs: list[str] = []
    if p15.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("phase15 attestation-chain native_source_sha256 disagrees with manifest")
    p15_mod = load_module("vc_phase15_attestation_chain", ROOT / "tools" / "run_phase15_attestation_chain.py")
    p15_res = p15_mod.verify_all(
        root,
        None,
        allow_unsigned=not require_signed_manifest,
        prior_head=prior_head,
        prior_chain_path=prior_chain_path,
    )
    if p15_res.get("verify") != "ok":
        errs.extend(f"phase15 recompute: {e}" for e in (p15_res.get("errors") or ["failed"]))
    return errs


def verify_defect_ledger_and_assurance(ledger: dict[str, Any], assurance: dict[str, Any], root: Path = ROOT) -> list[str]:
    errs: list[str] = []
    if ledger.get("schema") != "vericull.audit-defect-ledger.v1":
        errs.append("audit-defect-ledger schema mismatch")
    if (ledger.get("manifesto_anchor") or {}).get("ko") != MANIFESTO_KO:
        errs.append("audit-defect-ledger missing verbatim Manifesto anchor")
    if (ledger.get("provenance") or {}).get("composite_score") != "none":
        errs.append("audit-defect-ledger composite_score must be 'none'")
    if (ledger.get("provenance") or {}).get("human_auditor_decision") is not None:
        errs.append("audit-defect-ledger human_auditor_decision must be null")
    if len(ledger.get("defects") or []) < 6 or len(ledger.get("open_limitations") or []) < 6:
        errs.append("audit-defect-ledger missing expected defect or open_limitations entries")

    if assurance.get("schema") != "vericull.assurance-matrix.v1":
        errs.append("assurance-matrix schema mismatch")
    if assurance.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY":
        errs.append("assurance-matrix must declare NOT_ACCREDITED_DRY_LAB_ONLY")
    if assurance.get("composite_score") != "none" or assurance.get("human_auditor_decision") is not None:
        errs.append("assurance-matrix must keep composite_score='none' and human_auditor_decision=null")
    if assurance.get("field_exploit_execution") != 0:
        errs.append("assurance-matrix must declare field_exploit_execution=0")
    if not (root / assurance.get("dossier_path", "")).is_file():
        errs.append("assurance-matrix dossier_path missing on disk")
    errs.extend(check_decoded_clean(ledger, "audit-defect-ledger.json"))
    errs.extend(check_decoded_clean(assurance, "assurance-matrix.json"))
    return errs


def verify_cloud_runs(cloud: dict[str, Any], manifest: dict[str, Any], root: Path = ROOT) -> tuple[list[str], str, bool]:
    """M-06 / Phase 4: Uses the shared clouds/parse_witness_frame.py validator (v2) and requires BOTH
    aws-ec2 (arm64/aarch64) AND azure-vm (x86_64/amd64) MATCH runs pinned to the deterministic
    Phase 4 witness kit archive for multi-cloud completion."""
    errs: list[str] = []
    if cloud.get("schema") != "vericull.cloud-runs.v2":
        errs.append("cloud-runs schema mismatch (expected vericull.cloud-runs.v2)")
    sdk_sha = (manifest.get("artifacts") or {}).get("vericull-oss-sdk-v4.tar.gz", {}).get("sha256")
    kit_path = root / WITNESS_KIT_REL
    kit_sha = sha256_file(kit_path) if kit_path.is_file() else ""
    if not kit_sha:
        errs.append(f"missing witness kit archive {WITNESS_KIT_REL}")
    if cloud.get("pinned_witness_kit_sha256") != kit_sha:
        errs.append("cloud-runs pinned_witness_kit_sha256 disagrees with witness kit on disk")
    if cloud.get("pinned_sdk_sha256") != sdk_sha:
        errs.append("cloud-runs pinned_sdk_sha256 disagrees with manifest")
    if cloud.get("pinned_native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("cloud-runs pinned_native_source_sha256 disagrees with manifest")
    runs = cloud.get("runs")
    if not isinstance(runs, list):
        errs.append("cloud-runs.runs must be a list")
        return errs, "INVALID", False
    status = cloud.get("status")
    if not runs:
        if status != "PENDING_LIVE_CLOUD_WITNESS":
            errs.append("empty cloud-runs.runs must carry status PENDING_LIVE_CLOUD_WITNESS")
        errs.extend(check_decoded_clean(cloud, "cloud-runs.json"))
        return errs, "PENDING_LIVE_CLOUD_WITNESS", False

    parser_mod = load_module("vc_parse_witness", ROOT / "clouds" / "parse_witness_frame.py")
    kit_mod = load_module("vc_build_kit_ref", ROOT / "tools" / "build_witness_kit.py")
    has_aws_arm64 = False
    has_azure_x86 = False
    for idx, r in enumerate(runs):
        ferrs = parser_mod.validate_frame(
            r,
            sdk_sha,
            expected_kit_sha256=kit_sha,
            expected_kit_files=kit_mod.EXPECTED_KIT_FILES,
        )
        errs.extend(f"cloud run[{idx}]: {e}" for e in ferrs)
        prov = r.get("provider")
        arch = r.get("arch")
        if prov == "aws-ec2" and arch in ("aarch64", "arm64"):
            has_aws_arm64 = True
        if prov == "azure-vm" and arch in ("x86_64", "amd64"):
            has_azure_x86 = True

    multi_cloud_complete = has_aws_arm64 and has_azure_x86
    expected_status = "MATCH" if multi_cloud_complete else "PARTIAL_SINGLE_CLOUD_WITNESS"
    if status != expected_status:
        errs.append(f"cloud-runs status is {status!r}, expected {expected_status!r} (aws_arm64={has_aws_arm64}, azure_x86={has_azure_x86})")
    errs.extend(check_decoded_clean(cloud, "cloud-runs.json"))
    return errs, expected_status, multi_cloud_complete


# Independent per-case expected first-shadow byte offsets for O5 lexer cases
# (derived directly from each case's source bytes and language lexer spec).
EXPECTED_LEXER_SHADOW_OFFSETS: dict[str, list[int]] = {
    "LEX-C11-LINE-SPLICE": [23],
    "LEX-CPP11-RAW-STRING": [-1],
    "LEX-RUST-NESTED-BLOCK": [21],
    "LEX-ECMA262-LS-U2028": [-1],
    "LEX-IEEE1364-VERILOG-ESCAPED-ID": [-1],
}


def _strict_json_equal(a: Any, b: Any) -> bool:
    """Recursive JSON equality that never equates bool with int (or int with float)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if len(a) != len(b) or set(a.keys()) != set(b.keys()):
            return False
        return all(_strict_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_strict_json_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, float):
        return math.isfinite(a) and math.isfinite(b) and a == b
    return a == b


def _is_ident_byte(b: int) -> bool:
    return (ord("a") <= b <= ord("z")) or (ord("A") <= b <= ord("Z")) or (ord("0") <= b <= ord("9")) or b == ord("_")


def _is_alnum_byte(b: int) -> bool:
    return (ord("a") <= b <= ord("z")) or (ord("A") <= b <= ord("Z")) or (ord("0") <= b <= ord("9"))


def _js_line_terminator_len(buf: bytes, limit: int, pos: int) -> int:
    if pos >= limit:
        return 0
    b = buf[pos]
    if b in (ord("\n"), ord("\r")):
        return 1
    if pos + 2 < limit and b == 0xE2 and buf[pos + 1] == 0x80 and buf[pos + 2] in (0xA8, 0xA9):
        return 3
    return 0


def _skip_line_splices(buf: bytes, limit: int, pos: int) -> int:
    while pos < limit and buf[pos] == ord("\\"):
        if pos + 1 < limit and buf[pos + 1] == ord("\n"):
            pos += 2
        elif pos + 2 < limit and buf[pos + 1] == ord("\r") and buf[pos + 2] == ord("\n"):
            pos += 3
        else:
            break
    return pos


def _has_balanced_nested_block_close(buf: bytes, hlen: int, pos: int, depth: int) -> bool:
    """Port of `has_balanced_nested_block_close` (`native/vericull_core.cpp:115-166`)."""
    d = depth
    p = pos
    while p < hlen:
        if d == 1:
            if buf[p] == ord("/") and p + 1 < hlen and buf[p + 1] == ord("/"):
                p += 2
                while p < hlen and buf[p] != ord("\n"):
                    p += 1
                continue
            if buf[p] == ord('"'):
                p += 1
                while p < hlen:
                    if buf[p] == ord("\\") and p + 1 < hlen:
                        p += 2
                        continue
                    if buf[p] in (ord('"'), ord("\n")):
                        p += 1
                        break
                    p += 1
                continue
            if buf[p] == ord("`"):
                p += 1
                while p < hlen and buf[p] != ord("`"):
                    p += 1
                if p < hlen:
                    p += 1
                continue
        if buf[p] == ord("/") and p + 1 < hlen and buf[p + 1] == ord("*"):
            d += 1
            p += 2
            continue
        if buf[p] == ord("*") and p + 1 < hlen and buf[p + 1] == ord("/"):
            d -= 1
            p += 2
            if d == 0:
                return True
            continue
        p += 1
    return False


def _lex_js_template(buf: bytes, start: int, limit: int, cls: bytearray, ts_mode: bool) -> int:
    cls[start] = 2
    stack = [0]
    k = start + 1
    while k < limit:
        b = buf[k]
        top = stack[-1]
        if top == 0:
            if ts_mode and b == ord("\\"):
                cls[k] = 2
                if k + 1 < limit:
                    cls[k + 1] = 2
                k += 2
                continue
            if b == ord("`"):
                cls[k] = 2
                stack.pop()
                if not stack:
                    return k
                k += 1
                continue
            if b == ord("$") and k + 1 < limit and buf[k + 1] == ord("{"):
                cls[k] = 3
                cls[k + 1] = 3
                stack.append(1)
                k += 2
                continue
            cls[k] = 2
            k += 1
            continue
        if b in (ord('"'), ord("'")):
            quote = b
            cls[k] = 2
            k += 1
            while k < limit:
                c = buf[k]
                if c == ord("\\") and k + 1 < limit:
                    esc = 2
                    if buf[k + 1] == ord("\r") and k + 2 < limit and buf[k + 2] == ord("\n"):
                        esc = 3
                    elif _js_line_terminator_len(buf, limit, k + 1) == 3:
                        esc = 4
                    for e in range(esc):
                        if k + e < limit:
                            cls[k + e] = 2
                    k += esc
                    continue
                if c in (ord("\n"), ord("\r")):
                    break
                cls[k] = 2
                k += 1
                if c == quote:
                    break
            continue
        if b == ord("/") and k + 1 < limit and buf[k + 1] == ord("/"):
            while k < limit and _js_line_terminator_len(buf, limit, k) == 0:
                cls[k] = 1
                k += 1
            continue
        if b == ord("/") and k + 1 < limit and buf[k + 1] == ord("*"):
            cls[k] = 1
            cls[k + 1] = 1
            k += 2
            while k < limit:
                if buf[k] == ord("*") and k + 1 < limit and buf[k + 1] == ord("/"):
                    cls[k] = 1
                    cls[k + 1] = 1
                    k += 2
                    break
                cls[k] = 1
                k += 1
            continue
        if b == ord("`") and ts_mode:
            cls[k] = 2
            stack.append(0)
            k += 1
            continue
        cls[k] = 3
        if b == ord("{"):
            stack[-1] = top + 1
        elif b == ord("}"):
            if top == 1:
                stack.pop()
            else:
                stack[-1] = top - 1
        k += 1
    return limit - 1


def _find_first_shadow_occurrence(
    src_b: bytes,
    needle_b: bytes,
    start: int,
    end: int,
    *,
    must_be_absent: bool = False,
    lang_hint: int = 0,
) -> int:
    """Independent ABI-equivalent byte-level lexical oracle mirroring `native/vericull_core.cpp:115-725`:
      - Language codes: 0=AUTO, 1=C, 2=CPP, 3=RUST, 4=GO, 5=TS_JS, 6=VERILOG, 7=TEXT.
      - Byte classes: 0=active code, 1=comment, 2=string/char literal, 3=`${...}` template expr (code).
      - Polarity rule (`include/vericull_core.h:144,213-215`):
          * positive claim (`must_be_absent == False`): shadowed iff match touches a comment byte
            OR all match bytes lie inside class 2 (string/char literal).
          * absence claim (`must_be_absent == True`): shadowed iff match touches a comment byte."""
    n = len(src_b)
    cls = bytearray(n)
    allow_c_splice = lang_hint in (0, 1, 2)
    js_mode = lang_hint == 5
    verilog_kw = (
        b"define", b"ifdef", b"ifndef", b"elsif", b"else", b"endif",
        b"include", b"timescale", b"undef", b"resetall", b"default_nettype",
    )

    def _starts_verilog_directive(pos: int) -> bool:
        for kw in verilog_kw:
            kl = len(kw)
            if src_b[pos : pos + kl] == kw and (pos + kl == n or not _is_ident_byte(src_b[pos + kl])):
                return True
        return False

    def _match_rust_raw(pos: int) -> tuple[int, int] | None:
        if lang_hint not in (0, 3):
            return None
        if pos > 0 and _is_ident_byte(src_b[pos - 1]):
            return None
        if src_b[pos] == ord("r"):
            plen = 1
        elif src_b[pos] in (ord("b"), ord("c")) and pos + 1 < n and src_b[pos + 1] == ord("r"):
            plen = 2
        else:
            return None
        r_pos = pos + plen - 1
        hashes = 0
        while hashes < 256 and r_pos + 1 + hashes < n and src_b[r_pos + 1 + hashes] == ord("#"):
            hashes += 1
        if r_pos + 1 + hashes < n and src_b[r_pos + 1 + hashes] == ord('"'):
            return plen + 1 + hashes, hashes
        return None

    def _match_cpp_raw(pos: int) -> tuple[int, bytes] | None:
        if lang_hint not in (0, 2):
            return None
        if pos > 0 and _is_ident_byte(src_b[pos - 1]):
            return None
        if src_b[pos] == ord("R"):
            plen = 1
        elif src_b[pos] in (ord("L"), ord("u"), ord("U")) and pos + 1 < n and src_b[pos + 1] == ord("R"):
            plen = 2
        elif src_b[pos] == ord("u") and pos + 2 < n and src_b[pos + 1] == ord("8") and src_b[pos + 2] == ord("R"):
            plen = 3
        else:
            return None
        q_pos = pos + plen
        if q_pos + 1 >= n or src_b[q_pos] != ord('"'):
            return None
        for dlen in range(0, 17):
            if q_pos + 1 + dlen >= n:
                return None
            ch = src_b[q_pos + 1 + dlen]
            if ch == ord("("):
                return plen + 2 + dlen, src_b[q_pos + 1 : q_pos + 1 + dlen]
            if ch in b")\\\" \t\r\n":
                return None
        return None

    def _match_single_quote_end(pos: int) -> int:
        if src_b[pos] != ord("'") or pos + 1 >= n or lang_hint == 6:
            return -1
        if pos > 0 and _is_ident_byte(src_b[pos - 1]):
            prev = src_b[pos - 1]
            valid_1 = prev in (ord("b"), ord("L"), ord("u"), ord("U")) and (pos == 1 or not _is_ident_byte(src_b[pos - 2]))
            valid_u8 = prev == ord("8") and pos >= 2 and src_b[pos - 2] == ord("u") and (pos == 2 or not _is_ident_byte(src_b[pos - 3]))
            if not valid_1 and not valid_u8:
                return -1
        if lang_hint == 3:
            c1 = src_b[pos + 1]
            if c1 == ord("\\"):
                lim = min(pos + 14, n - 1)
                if lim - pos < 2:
                    return -1
                esc = src_b[pos + 2]
                if esc in (ord("\n"), ord("\r")):
                    return -1
                if esc in (ord("'"), ord("\\"), ord('"')):
                    return (pos + 3) if (pos + 3 < n and src_b[pos + 3] == ord("'")) else -1
                for k in range(pos + 3, lim + 1):
                    ch = src_b[k]
                    if ch == ord("'"):
                        return k
                    if ch in b" \t\n\r;,":
                        return -1
                return -1
            if c1 in (ord("'"), ord("\n"), ord("\r")):
                return -1
            ulen = 1 if c1 < 0x80 else (2 if (c1 & 0xE0) == 0xC0 else (3 if (c1 & 0xF0) == 0xE0 else (4 if (c1 & 0xF8) == 0xF0 else 0)))
            if ulen > 0 and pos + 1 + ulen < n and src_b[pos + 1 + ulen] == ord("'"):
                return pos + 1 + ulen
            return -1
        if lang_hint == 0 and pos > 0 and src_b[pos - 1] in (ord("&"), ord("<")):
            c1 = src_b[pos + 1]
            is_one_char = c1 not in (ord("'"), ord("\\"), ord("\n"), ord("\r")) and pos + 2 < n and src_b[pos + 2] == ord("'")
            if not is_one_char and ((ord("a") <= c1 <= ord("z")) or (ord("A") <= c1 <= ord("Z")) or c1 == ord("_")):
                return -1
        k = pos + 1
        while k < n and src_b[k] not in (ord("\n"), ord("\r")):
            if src_b[k] == ord("\\"):
                if k + 1 >= n:
                    return -1
                if src_b[k + 1] == ord("\r") and k + 2 < n and src_b[k + 2] == ord("\n"):
                    if lang_hint == 4:
                        return -1
                    k += 3
                    continue
                if src_b[k + 1] == ord("\n"):
                    if lang_hint == 4:
                        return -1
                    k += 2
                    continue
                k += 2
                continue
            if src_b[k] == ord("'"):
                if lang_hint == 0 and k + 1 < n and _is_alnum_byte(src_b[k + 1]):
                    return -1
                return k
            k += 1
        return -1

    def _match_backtick_end(pos: int) -> int:
        if src_b[pos] != ord("`") or lang_hint in (1, 2, 3, 6):
            return -1
        if lang_hint == 0 and _starts_verilog_directive(pos + 1):
            return -1
        k = pos + 1
        while k < n:
            if lang_hint == 5 and src_b[k] == ord("\\") and k + 1 < n:
                k += 2
                continue
            if src_b[k] == ord("`"):
                return k
            k += 1
        if lang_hint in (4, 5) and n > 0:
            return n - 1
        return -1

    lex_state = 0  # 0=CODE, 1=LINE_COMMENT, 2=BLOCK_COMMENT, 3=DOUBLE_STR, 5=RUST_RAW, 6=CPP_RAW
    block_depth = 0
    raw_hashes = 0
    cpp_delim = b""
    text_no_close = False
    i = 0
    while i < n:
        b = src_b[i]
        if lex_state == 0:
            if lang_hint == 7:
                if b == ord("/") and i + 1 < n and src_b[i + 1] == ord("*") and not text_no_close:
                    close = src_b.find(b"*/", i + 2)
                    if close != -1:
                        for k in range(i, close + 2):
                            cls[k] = 1
                        i = close + 2
                        continue
                    text_no_close = True
                i += 1
                continue
            if lang_hint == 6 and b == ord("\\"):
                j = i + 1
                while j < n and src_b[j] not in b" \t\n\r\f\v":
                    j += 1
                i = j
                continue
            if b == ord("/"):
                j = _skip_line_splices(src_b, n, i + 1) if allow_c_splice else (i + 1)
                if j < n and src_b[j] == ord("/"):
                    for k in range(i, j + 1):
                        cls[k] = 1
                    lex_state = 1
                    i = j + 1
                    continue
                if j < n and src_b[j] == ord("*"):
                    for k in range(i, j + 1):
                        cls[k] = 1
                    lex_state = 2
                    block_depth = 1
                    i = j + 1
                    continue
            rm = _match_rust_raw(i)
            if rm is not None:
                open_len, raw_hashes = rm
                for k in range(i, i + open_len):
                    cls[k] = 2
                lex_state = 5
                i += open_len
                continue
            cm = _match_cpp_raw(i)
            if cm is not None:
                open_len, cpp_delim = cm
                for k in range(i, i + open_len):
                    cls[k] = 2
                lex_state = 6
                i += open_len
                continue
            if b == ord('"'):
                cls[i] = 2
                lex_state = 3
                i += 1
                continue
            if b == ord("'"):
                sq_end = _match_single_quote_end(i)
                if sq_end >= 0:
                    for k in range(i, sq_end + 1):
                        cls[k] = 2
                    i = sq_end + 1
                    continue
            if b == ord("`") and lang_hint == 5:
                i = _lex_js_template(src_b, i, n, cls, True) + 1
                continue
            if b == ord("`"):
                bt_end = _match_backtick_end(i)
                if bt_end >= 0:
                    for k in range(i, bt_end + 1):
                        cls[k] = 2
                    if lang_hint == 0:
                        _lex_js_template(src_b, i, bt_end, cls, False)
                    i = bt_end + 1
                    continue
            i += 1
        elif lex_state == 1:
            if allow_c_splice and b == ord("\\") and i + 1 < n and src_b[i + 1] == ord("\n"):
                cls[i] = 1
                cls[i + 1] = 1
                i += 2
            elif allow_c_splice and b == ord("\\") and i + 2 < n and src_b[i + 1] == ord("\r") and src_b[i + 2] == ord("\n"):
                cls[i] = 1
                cls[i + 1] = 1
                cls[i + 2] = 1
                i += 3
            elif b == ord("\n"):
                lex_state = 0
                i += 1
            elif js_mode and _js_line_terminator_len(src_b, n, i) != 0:
                lex_state = 0
            else:
                cls[i] = 1
                i += 1
        elif lex_state == 2:
            if b == ord("*"):
                j = _skip_line_splices(src_b, n, i + 1) if allow_c_splice else (i + 1)
                if j < n and src_b[j] == ord("/"):
                    for k in range(i, j + 1):
                        cls[k] = 1
                    if block_depth > 0:
                        block_depth -= 1
                    if block_depth == 0:
                        lex_state = 0
                    i = j + 1
                    continue
            if b == ord("/") and i + 1 < n and src_b[i + 1] == ord("*"):
                if lang_hint == 3 or (lang_hint == 0 and _has_balanced_nested_block_close(src_b, n, i + 2, block_depth + 1)):
                    cls[i] = 1
                    cls[i + 1] = 1
                    block_depth += 1
                    i += 2
                    continue
            cls[i] = 1
            i += 1
        elif lex_state == 3:
            if b == ord("\\") and i + 1 < n:
                if src_b[i + 1] == ord("\r") and i + 2 < n and src_b[i + 2] == ord("\n"):
                    cls[i] = cls[i + 1] = cls[i + 2] = 2
                    i += 3
                elif js_mode and _js_line_terminator_len(src_b, n, i + 1) == 3:
                    for e in range(4):
                        if i + e < n:
                            cls[i + e] = 2
                    i += 4
                else:
                    cls[i] = cls[i + 1] = 2
                    i += 2
            elif b == ord('"') or (b == ord("\n") and lang_hint != 3) or (b == ord("\r") and js_mode):
                cls[i] = 2
                lex_state = 0
                i += 1
            else:
                cls[i] = 2
                i += 1
        elif lex_state == 5:
            if b == ord('"') and i + raw_hashes < n and all(src_b[i + 1 + h] == ord("#") for h in range(raw_hashes)):
                for h in range(raw_hashes + 1):
                    cls[i + h] = 2
                lex_state = 0
                i += 1 + raw_hashes
            else:
                cls[i] = 2
                i += 1
        else:
            closer = b")" + cpp_delim + b'"'
            if src_b[i : i + len(closer)] == closer:
                for k in range(i, i + len(closer)):
                    cls[k] = 2
                lex_state = 0
                i += len(closer)
            else:
                cls[i] = 2
                i += 1

    pos = start
    nlen = len(needle_b)
    while pos <= end - nlen:
        hit = src_b.find(needle_b, pos, end)
        if hit < 0:
            return -1
        touches_comment = any(cls[k] == 1 for k in range(hit, hit + nlen))
        all_literal = all(cls[k] == 2 for k in range(hit, hit + nlen))
        is_shadowed_hit = touches_comment if must_be_absent else (touches_comment or all_literal)
        if is_shadowed_hit:
            return hit
        pos = hit + 1
    return -1


def _verify_lexer_shadow_offsets(
    case_doc: dict[str, Any],
    offs: Any,
    expected_offsets: list[int] | None = None,
) -> bool:
    """Validate `shadow_offsets` against exact first-shadowed-occurrence and span bounds.
    Normalizes open-ended `span_end == 0` to `len(src_b)` without dropping `span_start`, and
    resolves effective sweep grammar ONCE before the claim loop (`include/vericull_core.h:229-233`:
    only `claims[0].lang_hint` may select a grammar, and only when the trusted case mode is AUTO)."""
    src_b = case_doc["source"].encode("utf-8")
    claims = case_doc["claims"]
    exp_shadowed = case_doc.get("expected_shadowed")
    if (
        not isinstance(claims, list)
        or not isinstance(exp_shadowed, list)
        or len(exp_shadowed) != len(claims)
        or not all(type(x) is bool for x in exp_shadowed)
    ):
        return False
    if not isinstance(offs, list) or len(offs) != len(claims) or not all(type(x) is int for x in offs):
        return False
    exp_offs = expected_offsets
    if exp_offs is None:
        exp_offs = case_doc.get("expected_shadow_offsets")
    if exp_offs is None and isinstance(case_doc.get("id"), str):
        exp_offs = EXPECTED_LEXER_SHADOW_OFFSETS.get(case_doc["id"])
    if exp_offs is not None:
        if not isinstance(exp_offs, list) or len(exp_offs) != len(claims) or not all(type(x) is int for x in exp_offs):
            return False
    # Resolve sweep grammar ONCE per sweep (`include/vericull_core.h:112-113,229-233`,
    # `native/vericull_core.cpp:52-54`): a claim hint may select only 0..6 (NEVER 7 = TEXT).
    trusted_raw = case_doc.get("lang_hint", 0)
    eff_lang = trusted_raw if (type(trusted_raw) is int and 0 <= trusted_raw <= 7) else 0
    if eff_lang == 0 and claims:
        c0_raw = claims[0].get("lang_hint", 0)
        if type(c0_raw) is int and 0 <= c0_raw <= 6:
            eff_lang = c0_raw
    for idx, (cl, is_sh, off) in enumerate(zip(claims, exp_shadowed, offs)):
        nb = cl["needle"].encode("utf-8")
        s_start_raw = cl.get("span_start", 0)
        s_end_raw = cl.get("span_end", 0)
        if type(s_start_raw) is not int or type(s_end_raw) is not int:
            return False
        if s_start_raw < 0 or s_end_raw < 0 or s_start_raw > len(src_b) or s_end_raw > len(src_b):
            return False
        eff_end = len(src_b) if s_end_raw == 0 else s_end_raw
        if eff_end < s_start_raw:
            return False
        if exp_offs is not None and off != exp_offs[idx]:
            return False
        if exp_offs is None:
            mba = bool(cl.get("must_be_absent", False))
            computed_occ = _find_first_shadow_occurrence(
                src_b, nb, s_start_raw, eff_end, must_be_absent=mba, lang_hint=eff_lang
            )
            if off != computed_occ:
                return False
        if not is_sh:
            if off != -1:
                return False
        else:
            if eff_end - s_start_raw < len(nb):
                return False
            if not (s_start_raw <= off <= eff_end - len(nb)):
                return False
            if src_b[off : off + len(nb)] != nb:
                return False
    return True


def _build_oracle_specs_from_dataset(ds: dict[str, Any]) -> dict[str, tuple[dict[str, Any], Any, list[str]]]:
    """Build exact per-check expected values, value-gate judges, and parity keys from the
    pre-committed oracle dataset so H-00 independently validates every runtime observation."""
    by = {o["id"]: o for o in ds["oracles"]}
    specs: dict[str, tuple[dict[str, Any], Any, list[str]]] = {}

    def _judge_equal(expected: dict[str, Any]) -> Any:
        def _j(obs: dict[str, Any]) -> list[str]:
            if "error" in obs:
                return ["error"]
            return [k for k, v in expected.items() if k not in obs or not _strict_json_equal(obs[k], v)]
        return _j

    def _is_num(v: Any) -> bool:
        return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v))

    def _f32_bits_match(val: Any, bits: Any) -> bool:
        if not _is_num(val) or type(bits) is not int or not (0 <= bits < (1 << 32)):
            return False
        try:
            expected_bits = struct.unpack("<I", struct.pack("<f", float(val)))[0]
        except OverflowError:
            return False
        return bits == expected_bits

    def _judge_wilson(c: dict[str, Any], tol: float) -> Any:
        def _j(obs: dict[str, Any]) -> list[str]:
            if "error" in obs:
                return ["error"]
            bad: list[str] = []
            if obs.get("quorum") is not c["expected_quorum"]:
                bad.append("quorum")
            if not _is_num(obs.get("lower")) or not abs(obs["lower"] - c["exact_lower"]) <= tol:
                bad.append("lower")
            if not _is_num(obs.get("upper")) or not abs(obs["upper"] - c["exact_upper"]) <= tol:
                bad.append("upper")
            if not _f32_bits_match(obs.get("lower"), obs.get("lower_bits")):
                bad.append("lower_bits")
            if not _f32_bits_match(obs.get("upper"), obs.get("upper_bits")):
                bad.append("upper_bits")
            return bad
        return _j

    def _judge_gbdt(c: dict[str, Any], tol: float) -> Any:
        def _j(obs: dict[str, Any]) -> list[str]:
            if "error" in obs:
                return ["error"]
            bad: list[str] = []
            if type(obs.get("action")) is not int or obs["action"] != c["expected_action"]:
                bad.append("action")
            if not _is_num(obs.get("prob")) or not abs(obs["prob"] - c["expected_prob_approx"]) <= tol:
                bad.append("prob")
            if not _f32_bits_match(obs.get("prob"), obs.get("prob_bits")):
                bad.append("prob_bits")
            return bad
        return _j

    def _judge_sarif(c: dict[str, Any]) -> Any:
        def _j(obs: dict[str, Any]) -> list[str]:
            if "error" in obs:
                return ["error"]
            if obs.get("outcome") != c["expected_outcome"]:
                return ["outcome"]
            bad: list[str] = []
            if c["expected_outcome"] == "ACCEPT":
                exp_cnt = c["expected_candidate_count"]
                if type(obs.get("candidate_count")) is not int or obs.get("candidate_count") != exp_cnt:
                    bad.append("candidate_count")
                sev = obs.get("severities")
                if (
                    not isinstance(sev, list)
                    or len(sev) != exp_cnt
                    or any(type(s) is not str or s != c["expected_severity"] for s in sev)
                ):
                    bad.append("severities")
            return bad
        return _j

    # O1
    o1 = by["O1_RFC8032_ED25519_AND_FIPS180_4"]
    for v in o1["ed25519_vectors"]:
        exp = {"public_key_hex": v["public_key_hex"], "signature_hex": v["signature_hex"]}
        specs[f"O1/{v['id']}/derive"] = (exp, _judge_equal(exp), list(exp))
    for v in o1["ed25519_vectors"] + o1["ed25519_negative_vectors"]:
        exp = {"valid": v["expected_valid"]}
        specs[f"O1/{v['id']}/verify"] = (exp, _judge_equal(exp), ["valid"])
    for v in o1["sha256_vectors"]:
        exp = {"sha256_hex": v["expected_sha256_hex"]}
        specs[f"O1/{v['id']}/sha256"] = (exp, _judge_equal(exp), ["sha256_hex"])

    # O2
    o2 = by["O2_WILSON_95_BOUNDARY_TABLE"]
    tol = float(o2["parameters"]["tolerance_f32_abs"])
    for c in o2["cases"]:
        exp = {"quorum": c["expected_quorum"], "exact_lower": c["exact_lower"], "exact_upper": c["exact_upper"], "tolerance_abs": tol}
        specs[f"O2/{c['id']}"] = (exp, _judge_wilson(c, tol), ["quorum", "lower_bits", "upper_bits"])

    # O3
    o3 = by["O3_FNV1A64_AND_SPLITMIX64_SEAL"]
    for v in o3["fnv1a64_identifier_vectors"]:
        exp = {"hashes": [v["expected_hex"]]}
        specs[f"O3/{v['id']}"] = (exp, _judge_equal(exp), ["hashes"])
    for v in o3["splitmix64_vectors"]:
        exp = {"mix_hex": v["expected_hex"]}
        specs[f"O3/{v['id']}"] = (exp, _judge_equal(exp), ["mix_hex"])
    e3 = o3["end_to_end_seal_case"]
    exp3 = {
        "sweep_digest_hex": e3["expected_sweep_digest_hex"],
        "provenance_seal_hash": e3["expected_provenance_seal_hash"],
        "best_pattern_index": e3["expected_best_pattern_index"],
        "best_pattern_overlap": e3["expected_best_pattern_overlap"],
    }
    specs[f"O3/{e3['id']}"] = (exp3, _judge_equal(exp3), list(exp3))

    # O4
    o4 = by["O4_GBDT_ACTION_THRESHOLDS"]
    for c in o4["cases"]:
        exp = {"action": c["expected_action"], "prob_approx": c["expected_prob_approx"], "tolerance_abs": tol}
        specs[f"O4/{c['id']}"] = (exp, _judge_gbdt(c, tol), ["action", "prob_bits"])

    # O5
    o5 = by["O5_SARIF210_AND_LANG_LEXER_SPEC"]
    for c in o5["sarif_cases"]:
        exp = {"outcome": c["expected_outcome"]}
        if c["expected_outcome"] == "ACCEPT":
            exp.update({"candidate_count": c["expected_candidate_count"], "severity": c["expected_severity"]})
        specs[f"O5/{c['id']}"] = (exp, _judge_sarif(c), ["outcome", "candidate_count", "severities"])
    for c in o5["lexer_cases"]:
        exp = {"satisfied": c["expected_satisfied"], "shadowed": c["expected_shadowed"]}
        def _judge_lexer(expected: dict[str, Any], case_doc: dict[str, Any]) -> Any:
            eq_j = _judge_equal(expected)
            def _j(obs: dict[str, Any]) -> list[str]:
                bad = eq_j(obs)
                if not _verify_lexer_shadow_offsets(case_doc, obs.get("shadow_offsets")):
                    return bad + ["shadow_offsets"]
                return bad
            return _j
        specs[f"O5/{c['id']}"] = (exp, _judge_lexer(exp, c), ["satisfied", "shadowed", "shadow_offsets"])

    # O6
    o6 = by["O6_EXACT_MICRODOLLAR_ACCOUNTING"]
    for c in o6["unit_cases"]:
        want = c["expected_micro_units"]
        exp = {"micro_units": None if want is None else str(want)}
        specs[f"O6/{c['id']}"] = (exp, _judge_equal(exp), ["micro_units"])
    for c in o6["audit_gate_cases"]:
        exp = {"audit_label": c["expected_audit_label"]}
        specs[f"O6/{c['id']}"] = (exp, _judge_equal(exp), ["audit_label"])
    return specs


def verify_external_oracles_and_controls(
    ext_rep: dict[str, Any],
    neg_rep: dict[str, Any],
    manifest: dict[str, Any],
    root: Path = ROOT,
) -> list[str]:
    """Phase 4 P7 verifier: validates 6/6 reference oracle suites (57/57 checks, 0 divergences),
    deriving pass & cross-runtime parity directly from pinned dataset expectations and recorded
    observations, plus 9/9 mutation negative controls (8 full-reseal + 1 C++17-only, 6x6 diagonal)."""
    errs: list[str] = []
    ds_path = root / EXT_ORACLES_DATASET_REL
    if not ds_path.is_file():
        return [f"missing external oracles dataset {EXT_ORACLES_DATASET_REL}"]
    ds_sha = sha256_file(ds_path)
    if ds_sha != EXPECTED_ORACLE_DATASET_SHA:
        errs.append(f"external oracles dataset sha256 ({ds_sha}) differs from pre-committed digest")
    try:
        ds_doc = load_json(ds_path)
        oracle_specs = _build_oracle_specs_from_dataset(ds_doc)
    except Exception as exc:
        return errs + [f"external oracles dataset parse/spec error: {exc}"]

    if ext_rep.get("schema") != "vericull.external-oracles-report.v1":
        errs.append("external-oracles-report schema mismatch")
    if ext_rep.get("precommit_git_sha") != EXPECTED_ORACLE_PRECOMMIT_SHA:
        errs.append("external-oracles-report precommit_git_sha mismatch")
    if ext_rep.get("dataset_sha256") != ds_sha:
        errs.append("external-oracles-report dataset_sha256 disagrees with disk")
    if ext_rep.get("native_source_sha256") != manifest.get("native_source_sha256"):
        errs.append("external-oracles-report native_source_sha256 disagrees with manifest")
    expected_oracle_total = sum(EXPECTED_ORACLE_CHECK_COUNTS.values())
    if (
        type(ext_rep.get("oracles_passed")) is not int
        or type(ext_rep.get("oracles_total")) is not int
        or ext_rep.get("oracles_passed") != len(EXPECTED_ORACLE_CHECK_COUNTS)
        or ext_rep.get("oracles_total") != len(EXPECTED_ORACLE_CHECK_COUNTS)
    ):
        errs.append("external-oracles-report must pass 6 of 6 oracles")
    if (
        type(ext_rep.get("total_divergences")) is not int
        or ext_rep.get("total_divergences") != 0
        or ext_rep.get("js_runtime_included") is not True
    ):
        errs.append("external-oracles-report must have 0 divergences with JS runtime included")
    if (
        type(ext_rep.get("checks_total")) is not int
        or type(ext_rep.get("checks_passed")) is not int
        or ext_rep.get("checks_total") != expected_oracle_total
        or ext_rep.get("checks_passed") != expected_oracle_total
    ):
        errs.append(
            f"external-oracles-report checks_passed/checks_total must equal {expected_oracle_total}/{expected_oracle_total}"
        )
    oracles = ext_rep.get("oracles") or []
    if (
        not isinstance(oracles, list)
        or len(oracles) != len(EXPECTED_ORACLE_CHECK_COUNTS)
        or not all(isinstance(o, dict) for o in oracles)
    ):
        errs.append("external-oracles-report per-oracle roster length invalid")
    else:
        seen_oids: set[str] = set()
        sum_passed = 0
        sum_total = 0
        for o in oracles:
            oid = o.get("id")
            if not isinstance(oid, str) or oid not in EXPECTED_ORACLE_CHECK_COUNTS or oid in seen_oids:
                errs.append(f"external-oracles-report unexpected or duplicate oracle id: {oid!r}")
                continue
            seen_oids.add(oid)
            want_n = EXPECTED_ORACLE_CHECK_COUNTS[oid]
            want_ids = EXPECTED_ORACLE_CHECK_IDS[oid]
            o_checks = o.get("checks")
            o_tot = o.get("checks_total")
            o_pass = o.get("checks_passed")
            if (
                o.get("status") != "PASS"
                or type(o.get("divergences")) is not int
                or o.get("divergences") != 0
                or type(o_tot) is not int
                or type(o_pass) is not int
                or o_tot != want_n
                or o_pass != want_n
                or not isinstance(o_checks, list)
                or len(o_checks) != want_n
            ):
                errs.append(
                    f"external-oracles-report oracle {oid} status/counts/checks mismatch (expected {want_n}/{want_n})"
                )
            else:
                seen_cids: set[str] = set()
                row_passed = 0
                row_divergences = 0
                for c in o_checks:
                    if not isinstance(c, dict):
                        errs.append(f"external-oracles-report oracle {oid} contains non-object check row")
                        continue
                    cid = c.get("id")
                    if not isinstance(cid, str) or cid not in want_ids or cid in seen_cids:
                        errs.append(f"external-oracles-report oracle {oid} unexpected or duplicate check id: {cid!r}")
                        continue
                    seen_cids.add(cid)
                    rt_map = c.get("runtimes")
                    want_rts = EXPECTED_ORACLE_CHECK_RUNTIMES[cid]
                    spec = oracle_specs.get(cid)
                    if spec is None:
                        errs.append(f"external-oracles-report check {cid!r} missing from pre-committed dataset")
                        continue
                    want_exp, judge_fn, parity_keys = spec
                    exp_ok = _strict_json_equal(c.get("expected"), want_exp)
                    rt_ok = isinstance(rt_map, dict) and set(rt_map.keys()) == want_rts
                    projections: list[dict[str, Any]] = []
                    if rt_ok:
                        for rk in ("native", "python", "js"):
                            if rk not in rt_map:
                                continue
                            rv = rt_map[rk]
                            if (
                                not isinstance(rv, dict)
                                or not isinstance(rv.get("observed"), dict)
                                or not rv["observed"]
                                or rv.get("pass") is not True
                                or rv.get("mismatched_fields") != []
                            ):
                                rt_ok = False
                                break
                            obs = rv["observed"]
                            if judge_fn(obs) != []:
                                rt_ok = False
                                break
                            projections.append({k: obs.get(k) for k in parity_keys} if "error" not in obs else obs)
                    recomp_parity = bool(projections) and all(_strict_json_equal(p, projections[0]) for p in projections[1:])
                    if c.get("parity_ok") is not True or not recomp_parity:
                        row_divergences += 1
                    if exp_ok and c.get("pass") is True and c.get("parity_ok") is True and recomp_parity and rt_ok:
                        row_passed += 1
                    else:
                        errs.append(f"external-oracles-report check {cid!r} did not pass all runtimes with verified observations and parity_ok")
                if seen_cids != want_ids:
                    missing_cids = sorted(want_ids - seen_cids)
                    errs.append(f"external-oracles-report oracle {oid} missing expected check ids: {missing_cids}")
                if row_passed != want_n or row_divergences != 0:
                    errs.append(
                        f"external-oracles-report oracle {oid} recomputed row pass/divergences mismatch "
                        f"({row_passed}/{want_n}, divergences={row_divergences})"
                    )
                sum_passed += row_passed
                sum_total += len(seen_cids)
        if (
            seen_oids != set(EXPECTED_ORACLE_CHECK_COUNTS)
            or sum_passed != expected_oracle_total
            or sum_total != expected_oracle_total
        ):
            errs.append(
                f"external-oracles-report oracle roster sum mismatch ({sum_passed}/{sum_total}, expected {expected_oracle_total}/{expected_oracle_total})"
            )

    if neg_rep.get("schema") != "vericull.oracle-neg-controls.v1":
        errs.append("oracle-neg-controls schema mismatch")
    if neg_rep.get("precommit_git_sha") != EXPECTED_ORACLE_PRECOMMIT_SHA or neg_rep.get("dataset_sha256") != ds_sha:
        errs.append("oracle-neg-controls precommit_git_sha or dataset_sha256 mismatch")
    if (
        type(neg_rep.get("controls_caught")) is not int
        or type(neg_rep.get("controls_total")) is not int
        or neg_rep.get("controls_caught") != 9
        or neg_rep.get("controls_total") != 9
    ):
        errs.append("oracle-neg-controls must catch 9 of 9 controls (strict int)")
    if (
        type(neg_rep.get("full_reseal_controls_caught")) is not int
        or type(neg_rep.get("full_reseal_controls_total")) is not int
        or neg_rep.get("full_reseal_controls_caught") != 8
        or neg_rep.get("full_reseal_controls_total") != 8
    ):
        errs.append("oracle-neg-controls must catch 8 of 8 full-reseal controls (strict int)")
    if (
        type(neg_rep.get("single_runtime_controls_caught")) is not int
        or neg_rep.get("single_runtime_controls_caught") != 1
        or neg_rep.get("diagonal_6x6_exact") is not True
    ):
        errs.append("oracle-neg-controls must verify single-runtime control (strict int) and exact 6x6 diagonal matrix")
    if (neg_rep.get("clean_copy_baseline") or {}).get("all_pass") is not True:
        errs.append("oracle-neg-controls clean_copy_baseline did not pass (all_pass must be JSON true)")

    oracle_ids = [o.get("id") for o in oracles if isinstance(o, dict)]
    expected_control_ids = tuple(f"NC-OR-{i:02d}" for i in range(1, 10))
    expected_diag_rows = list(expected_control_ids[:6])
    controls = neg_rep.get("controls")
    controls_by_id: dict[str, dict[str, Any]] = {}
    if (
        not isinstance(controls, list)
        or len(controls) != len(expected_control_ids)
        or not all(isinstance(c, dict) for c in controls)
        or tuple(c.get("id") for c in controls) != expected_control_ids
    ):
        errs.append("oracle-neg-controls controls list missing or IDs do not match NC-OR-01..NC-OR-09")
    else:
        controls_by_id = {c["id"]: c for c in controls}
        recomp_caught = sum(1 for c in controls if c.get("caught") is True)
        recomp_full = sum(1 for c in controls if c.get("mode") == "full_reseal" and c.get("caught") is True)
        recomp_single = sum(1 for c in controls if c.get("mode") == "single_runtime_cpp_only" and c.get("caught") is True)
        if recomp_caught != 9 or type(neg_rep.get("controls_caught")) is not int or recomp_caught != neg_rep.get("controls_caught"):
            errs.append(f"oracle-neg-controls controls_caught ({neg_rep.get('controls_caught')!r}) disagrees with rows ({recomp_caught})")
        if recomp_full != 8 or type(neg_rep.get("full_reseal_controls_caught")) is not int or recomp_full != neg_rep.get("full_reseal_controls_caught"):
            errs.append(f"oracle-neg-controls full_reseal_controls_caught disagrees with rows ({recomp_full})")
        if recomp_single != 1 or type(neg_rep.get("single_runtime_controls_caught")) is not int or recomp_single != neg_rep.get("single_runtime_controls_caught"):
            errs.append(f"oracle-neg-controls single_runtime_controls_caught disagrees with rows ({recomp_single})")
        expected_oids = set(EXPECTED_ORACLE_CHECK_COUNTS.keys())
        for c in controls:
            cid = c["id"]
            want_mode, want_target = EXPECTED_ORACLE_NC_SPEC[cid]
            if c.get("mode") != want_mode or c.get("target_oracle") != want_target:
                errs.append(
                    f"oracle-neg-controls row {cid} mode/target mismatch "
                    f"(got {c.get('mode')!r}/{c.get('target_oracle')!r}, want {want_mode!r}/{want_target!r})"
                )
            ost = c.get("oracle_status")
            want_vec = {oid: ("FAIL" if oid == want_target else "PASS") for oid in expected_oids}
            if not isinstance(ost, dict) or ost != want_vec:
                errs.append(f"oracle-neg-controls row {cid} oracle_status disagrees with expected single-target vector")

    diag = neg_rep.get("diagonal_matrix") or {}
    diag_cells = diag.get("cells") if isinstance(diag.get("cells"), dict) else None
    if (
        diag.get("columns") != oracle_ids
        or diag.get("rows") != expected_diag_rows
        or diag_cells is None
        or set(diag_cells.keys()) != set(expected_diag_rows)
    ):
        errs.append("oracle-neg-controls diagonal_matrix shape mismatch")
    else:
        oracle_id_set = set(oracle_ids)
        for i, cid in enumerate(expected_diag_rows):
            row_cells = diag_cells.get(cid)
            if not isinstance(row_cells, dict) or set(row_cells.keys()) != oracle_id_set:
                errs.append(f"diagonal_matrix[{cid}] key set mismatch")
                continue
            ctrl_row = controls_by_id.get(cid)
            if ctrl_row is not None and row_cells != ctrl_row.get("oracle_status"):
                errs.append(f"diagonal_matrix[{cid}] disagrees with controls row oracle_status")
            for j, oid in enumerate(oracle_ids):
                want = "FAIL" if i == j else "PASS"
                if row_cells.get(oid) != want:
                    errs.append(f"diagonal_matrix[{cid}][{oid}] is {row_cells.get(oid)!r}, want {want!r}")

    kit_mod = load_module("vc_build_kit", ROOT / "tools" / "build_witness_kit.py")
    kit_bytes, _ = kit_mod.build_tar_gz_bytes(root)
    kit_path = root / WITNESS_KIT_REL
    if not kit_path.is_file():
        errs.append(f"{WITNESS_KIT_REL} is missing on disk")
    else:
        disk_kit_bytes = kit_path.read_bytes()
        exact_gz = disk_kit_bytes == kit_bytes
        tar_equiv = False
        if not exact_gz:
            try:
                auth_wk_sha = kit_mod.authenticated_manifest_sha256(root, WITNESS_KIT_REL)
                disk_wk_sha = hashlib.sha256(disk_kit_bytes).hexdigest()
                tar_equiv = (
                    bool(auth_wk_sha)
                    and disk_wk_sha == auth_wk_sha
                    and gzip.decompress(disk_kit_bytes) == gzip.decompress(kit_bytes)
                )
            except Exception:
                tar_equiv = False
        if not (exact_gz or tar_equiv):
            errs.append(f"{WITNESS_KIT_REL} does not match deterministic rebuild (gzip or decompressed tar)")

    errs.extend(check_decoded_clean(ext_rep, "external-oracles-report.json"))
    errs.extend(check_decoded_clean(neg_rep, "oracle-neg-controls.json"))
    return errs


def verify_ed25519_bundle_cli(trust_pin: dict[str, str], root: Path = ROOT) -> dict[str, Any]:
    """H-03: Verifies public/data/forensic-dossiers.json directly against the independent trust pin,
    not against unverified values read from the manifest under test."""
    key_hex = trust_pin["ed25519_public_key_hex"]
    bundle_hash = trust_pin["canonical_bundle_sha256"]
    proc = subprocess.run(
        [
            sys.executable, "-I", "-B", str(ROOT / "public" / "verify" / "vericull_verify.py"),
            str(root / DOSSIERS_REL), "--key", key_hex, "--bundle-hash", bundle_hash,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise AuditError(f"vericull_verify.py failed (rc={proc.returncode}): {proc.stdout}{proc.stderr}")
    return {
        "verifier": "public/verify/vericull_verify.py",
        "ed25519_public_key_hex": key_hex,
        "canonical_bundle_sha256": bundle_hash,
        "verified_against_independent_pin": True,
    }


def build_report(
    root: Path = ROOT,
    trust_pin: dict[str, str] = PINNED_PUBLISHER_TRUST_ANCHOR,
    require_signed_manifest: bool = False,
    *,
    cloud_witness_signature_verified: bool | None = None,
    prior_head: str | None = None,
    prior_chain_path: Path | None = None,
) -> dict[str, Any]:
    manifest_bytes = (root / MANIFEST_REL).read_bytes()
    manifest = load_json_bytes(manifest_bytes)
    binary_facts = load_json(root / BINARY_FACTS_REL)
    running_worker = load_json(root / RUNNING_WORKER_REL)
    adv = load_json(root / ADV_BENCH_REL)
    p5_rep = load_json(root / PHASE5_REPORT_REL)
    p7_rep = load_json(root / PHASE7_REPORT_REL)
    p8_rep = load_json(root / PHASE8_REPORT_REL)
    merkle_doc = load_json(root / MERKLE_DOSSIER_REL)
    p9_rep = load_json(root / PHASE9_REPORT_REL)
    p10_rep = load_json(root / PHASE10_REPORT_REL)
    p11_rep = load_json(root / PHASE11_REPORT_REL)
    p12_rep = load_json(root / PHASE12_REPORT_REL)
    p13_rep = load_json(root / PHASE13_REPORT_REL)
    p14_rep = load_json(root / PHASE14_REPORT_REL)
    p15_chain = load_json(root / ATTESTATION_CHAIN_REL)
    formal = load_json(root / FORMAL_REL)
    p6_vva = load_json(root / PHASE6_VVA_REL)
    ledger = load_json(root / DEFECT_LEDGER_REL)
    assurance = load_json(root / ASSURANCE_REL)
    cloud = load_json(root / CLOUD_RUNS_REL)
    ext_rep = load_json(root / EXT_ORACLES_REPORT_REL)
    neg_rep = load_json(root / ORACLE_NEG_REL)

    e_trust = verify_publisher_trust_pin(manifest, manifest_bytes, trust_pin)
    e_manifest = verify_manifest_and_sources(manifest, root)
    e_bin_worker, ext_do_verified = verify_binary_facts_and_worker(binary_facts, running_worker, manifest, root)
    e_formal = (
        verify_formal_report(formal, manifest, root)
        + verify_phase6_vva_report(p6_vva, formal, ledger, root)
        + verify_phase11_binary_formal(p11_rep, manifest, root, require_signed_manifest=require_signed_manifest)
        + verify_phase12_diff_fuzzing(p12_rep, manifest, root, require_signed_manifest=require_signed_manifest)
    )
    e_adv = (
        verify_adversarial_report(adv, manifest, root)
        + verify_phase5_calibration_report(p5_rep, manifest, root)
        + verify_phase7_spub_and_refutation_kit(p7_rep, manifest, root)
        + verify_phase8_minimax_report(p8_rep, manifest, root)
    )
    e_ledger_assur = verify_defect_ledger_and_assurance(ledger, assurance, root)
    e_cloud, cloud_status, multi_cloud_complete = verify_cloud_runs(cloud, manifest, root)
    e_p13 = (
        verify_phase13_zero_egress_drills(p13_rep, manifest, root, require_signed_manifest=require_signed_manifest)
        + verify_phase14_capability_pinning(p14_rep, manifest, root, require_signed_manifest=require_signed_manifest)
        + verify_phase15_attestation_chain(
            p15_chain,
            manifest,
            root,
            require_signed_manifest=require_signed_manifest,
            prior_head=prior_head,
            prior_chain_path=prior_chain_path,
        )
    )
    e_p7 = (
        verify_external_oracles_and_controls(ext_rep, neg_rep, manifest, root)
        + verify_phase9_cleanroom_merkle(p9_rep, merkle_doc, manifest, root, require_signed_manifest=require_signed_manifest)
        + verify_phase10_diversity_sbom(p10_rep, manifest, root, require_signed_manifest=require_signed_manifest)
    )

    all_errors = e_trust + e_manifest + e_bin_worker + e_formal + e_adv + e_ledger_assur + e_cloud + e_p13 + e_p7
    if all_errors:
        raise AuditError("H-00 audit check failed: " + "; ".join(all_errors))

    bundle_check = verify_ed25519_bundle_cli(trust_pin, root)

    bound_files = [
        MANIFEST_REL,
        SDK_REL,
        WITNESS_KIT_REL,
        REFUTATION_KIT_REL,
        DOSSIERS_REL,
        BINARY_FACTS_REL,
        RUNNING_WORKER_REL,
        ADV_BENCH_REL,
        PHASE5_DATASET_REL,
        PHASE5_REPORT_REL,
        PHASE7_DATASET_REL,
        PHASE7_REPORT_REL,
        PHASE8_REPORT_REL,
        MERKLE_DOSSIER_REL,
        PHASE9_REPORT_REL,
        PHASE10_REPORT_REL,
        PHASE11_REPORT_REL,
        PHASE12_REPORT_REL,
        PHASE13_REPORT_REL,
        PHASE14_REPORT_REL,
        WASM_BIN_REL,
        ATTESTATION_CHAIN_REL,
        SBOM_CDX_REL,
        SBOM_SPDX_REL,
        INTEGRATION_CONTRACT_REL,
        FORMAL_REL,
        PHASE6_VVA_REL,
        VVA_DOC_REL,
        EXT_ORACLES_DATASET_REL,
        EXT_ORACLES_REPORT_REL,
        ORACLE_NEG_REL,
        DEFECT_LEDGER_REL,
        ASSURANCE_REL,
        DOSSIER_MD_REL,
        PROTOCOL_DOC_REL,
        CLOUD_RUNS_REL,
    ]
    bound_sha256 = {rel: sha256_file(root / rel) for rel in bound_files}

    adv_non_blind = adv["summary"]["non_blind_spot"]
    adv_blind = adv["summary"]["documented_blind_spots_only"]
    adv_full = adv["summary"]["full_256"]
    formal_sum = formal["summary"]

    cloud_sig_verified = (
        bool(require_signed_manifest)
        if cloud_witness_signature_verified is None
        else bool(cloud_witness_signature_verified)
    )
    p6_status = (
        ("PASS" if cloud_sig_verified else "PARTIAL_SIGNATURE_SKIPPED")
        if multi_cloud_complete
        else (
            "PARTIAL_SINGLE_CLOUD_WITNESS"
            if cloud_status == "PARTIAL_SINGLE_CLOUD_WITNESS"
            else "PARTIAL_PENDING_LIVE_CLOUD_WITNESS"
        )
    )
    p6_verification_mode = (
        ("SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED" if cloud_sig_verified else "UNSIGNED_CLOUD_WITNESS_RECORDS_ONLY")
        if multi_cloud_complete
        else "PENDING_MULTI_CLOUD_WITNESS"
    )

    pillars = {
        "P1_THREE_RUNTIME_PARITY_AND_COUNTEREXAMPLES": {
            "status": "PASS",
            "verification_mode": "RECORD_RECOMPUTED_AND_HASH_BOUND",
            "core_cases_three_runtimes": adv["parity"]["core_cases_three_runtimes"],
            "suite_cases_two_runtimes": adv["parity"]["suite_cases_two_runtimes"],
            "divergences": adv["parity"]["divergences"],
            "native_source_sha256": manifest["native_source_sha256"],
            "evidence": [ADV_BENCH_REL, "tests/counterexamples.test.mjs"],
        },
        "P2_CRYPTOGRAPHIC_BUNDLE_AND_SDK_PROVENANCE": {
            "status": "PASS",
            "verification_mode": "LIVE_EXECUTED_AGAINST_INDEPENDENT_TRUST_PIN",
            "ed25519_bundle_verified": bundle_check["verified_against_independent_pin"],
            "canonical_bundle_sha256": bundle_check["canonical_bundle_sha256"],
            "sdk_archive_sha256": bound_sha256[SDK_REL],
            "native_source_sha256": manifest["native_source_sha256"],
            "native_source_sha256_formula": manifest["native_source_sha256_formula"],
            "evidence": [MANIFEST_REL, DOSSIERS_REL, SDK_REL],
        },
        "P3_NATIVE_BINARY_FACTS_AND_RUNNING_WORKER": {
            "status": "PASS",
            "verification_mode": "RECORD_RECOMPUTED_AND_HASH_BOUND",
            "binary_facts_dylib_sha256": binary_facts["targets"][0]["binary"]["sha256"],
            "domainre_seal": binary_facts["targets"][0]["core"]["seal"],
            "worker_bundle_sha256": running_worker["bundle"]["sha256"],
            "worker_deployed_script_etag": running_worker["deployed"]["script_etag"],
            "external_durable_object_verified": ext_do_verified,
            "evidence": [BINARY_FACTS_REL, RUNNING_WORKER_REL],
        },
        "P4_FORMAL_VERIFICATION_CBMC_Z3_ASAN": {
            "status": "PASS",
            "verification_mode": "RECORD_RECOMPUTED_AND_HASH_BOUND",
            "cbmc_properties_checked": formal_sum["cbmc_properties_checked"],
            "cbmc_properties_failed": formal_sum["cbmc_properties_failed"],
            "cbmc_unwind_properties_failed": formal_sum["cbmc_unwind_properties_failed"],
            "cbmc_targeted_controls_caught": p6_vva["summary"]["cbmc_targeted_controls_caught"],
            "z3_theorems_proven": formal_sum["z3_theorems_proven"],
            "asan_ubsan_vectors": formal_sum["asan_ubsan_vectors"],
            "asan_ubsan_assertions": formal_sum["asan_ubsan_assertions"],
            "wilson_binary32_vs_rational_disagreements": formal_sum["wilson_binary32_vs_rational_disagreements"],
            "negative_controls_caught": formal_sum["negative_controls_caught"],
            "negative_controls_total": formal_sum["negative_controls_total"],
            "phase6_vva_invariants_traced": p6_vva["summary"]["invariants_traced"],
            "phase6_vva_controls_caught": len(p6_vva["negative_controls"]),
            "phase11_llvm_ir_modules_verified": p11_rep["summary"]["llvm_ir_modules_verified"],
            "phase11_angr_clean_probes_passed": p11_rep["summary"]["angr_clean_probes_passed"],
            "phase11_abi_exports_verified": p11_rep["summary"]["abi_exports_verified"],
            "phase11_banned_dynamic_imports_found": p11_rep["summary"]["banned_dynamic_imports_found"],
            "phase11_z3_qfbv_theorems_proven": p11_rep["summary"]["z3_qfbv_theorems_proven"],
            "phase12_linux_libfuzzer_total_execs": p12_rep["summary"]["linux_libfuzzer_total_execs"],
            "phase12_linux_aflpp_execs": p12_rep["summary"]["linux_aflpp_execs"],
            "phase12_local_asan_diff_fuzz_inputs": p12_rep["summary"]["local_asan_diff_fuzz_inputs"],
            "phase12_differential_divergences": p12_rep["summary"]["differential_divergences"],
            "evidence": [FORMAL_REL, PHASE6_VVA_REL, VVA_DOC_REL, PHASE11_REPORT_REL, PHASE12_REPORT_REL],
        },
        "P5_PRECOMMITTED_ADVERSARIAL_BENCHMARK_256": {
            "status": "PASS",
            "verification_mode": "RECORD_RECOMPUTED_FROM_256_ROWS_AND_HASH_BOUND",
            "precommit_git_sha": adv["precommit_git_sha"],
            "dataset_sha256": adv["dataset_sha256"],
            "non_blind_spot_correct": adv_non_blind["tp"] + adv_non_blind["tn"],
            "non_blind_spot_cases": adv_non_blind["cases"],
            "non_blind_spot_fp": adv_non_blind["fp"],
            "disclosed_blind_spot_misses": len(adv["blind_spot_misses"]),
            "full_256_accuracy": adv_full["accuracy"]["value"],
            "full_256_wilson95": adv_full["accuracy"]["wilson95"],
            "negative_controls_caught": len(adv["negative_controls"]),
            "phase5_redteam_512_precommit_sha": p5_rep["precommit_git_sha"],
            "phase5_redteam_512_non_blind_contract_matched": p5_rep["summary"]["non_blind_spot_contract"]["matched_expected_outcome"],
            "phase5_redteam_512_blind_spot_misses": p5_rep["known_limitations"]["blind_spot_miss_count"],
            "phase5_calibration_4se_pass": p5_rep["calibration_4se"]["calibration_gate_pass"],
            "phase5_negative_controls_caught": len(p5_rep["negative_controls"]),
            "phase7_spub_precommit_sha": p7_rep["precommit_git_sha"],
            "phase7_spub_non_blind_matched": p7_rep["summary"]["non_blind_spot_matched"],
            "phase7_spub_disclosed_blind_spots": p7_rep["summary"]["disclosed_blind_spot_misses"],
            "phase7_spub_source_only_promoted": p7_rep["summary"]["source_only_promoted_to_impact"],
            "phase7_refutation_kit_path": REFUTATION_KIT_REL,
            "phase7_refutation_kit_sha256": bound_sha256[REFUTATION_KIT_REL],
            "phase8_minimax_surfaces": p8_rep["summary"]["surfaces_searched"],
            "phase8_proof_carrying_counterexamples": p8_rep["summary"]["counterexamples_verified_live"],
            "phase8_blind_spot_counterexamples": p8_rep["summary"]["blind_spot_counterexamples"],
            "phase8_gbdt_logits_scanned": p8_rep["summary"]["gbdt_logits_minimax_scanned"],
            "evidence": [
                ADV_BENCH_REL,
                adv["dataset"]["path"],
                PHASE5_REPORT_REL,
                PHASE5_DATASET_REL,
                PHASE7_REPORT_REL,
                PHASE7_DATASET_REL,
                PHASE8_REPORT_REL,
                REFUTATION_KIT_REL,
            ],
        },
        "P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS": {
            "status": p6_status,
            "verification_mode": p6_verification_mode,
            "closed_defects_recorded": sum(1 for d in ledger["defects"] if d.get("status") == "CLOSED"),
            "open_limitations_recorded": len(ledger["open_limitations"]),
            "accreditation_status": assurance["accreditation_status"],
            "cloud_witness_status": cloud_status,
            "multi_cloud_complete": multi_cloud_complete,
            "cloud_witness_runs": len(cloud["runs"]),
            "cloud_witness_providers": sorted(r.get("provider", "unknown") for r in cloud["runs"]),
            "witness_kit_sha256": bound_sha256[WITNESS_KIT_REL],
            "phase13_local_egress_blocked": p13_rep["summary"]["local_egress_blocked"],
            "phase13_linux_netns_egress_blocked": p13_rep["summary"]["linux_netns_egress_blocked"],
            "phase13_local_drills_contained": p13_rep["summary"]["local_drills_contained"],
            "phase13_linux_drills_contained": p13_rep["summary"]["linux_drills_contained"],
            "phase13_auto_executed_actions": p13_rep["summary"]["auto_executed_actions"],
            "phase14_tcb_files_inventoried": p14_rep["summary"]["tcb_files_inventoried"],
            "phase14_seccomp_allowlisted_syscalls": p14_rep["summary"]["seccomp_allowlisted_syscalls"],
            "phase14_seccomp_sigsys_controls_killed": p14_rep["summary"]["seccomp_sigsys_controls_killed"],
            "phase14_wasm_import_count": p14_rep["summary"]["wasm_import_count"],
            "phase14_wasm_adjudications_checked": p14_rep["summary"]["wasm_adjudications_checked"],
            "phase14_wasm_divergences": p14_rep["summary"]["wasm_divergences"],
            "phase15_attestation_entries": p15_chain["entry_count"],
            "phase15_chain_head_sha256": p15_chain["chain_head_sha256"],
            "phase15_is_human_approval": p15_chain["is_human_approval"],
            "evidence": [DEFECT_LEDGER_REL, ASSURANCE_REL, DOSSIER_MD_REL, CLOUD_RUNS_REL, WITNESS_KIT_REL, PHASE13_REPORT_REL, PHASE14_REPORT_REL, WASM_BIN_REL, ATTESTATION_CHAIN_REL],
        },
        "P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST": {
            "status": "PASS",
            "verification_mode": "PRECOMMITTED_3_RUNTIME_ORACLES_AND_6X6_DIAGONAL_FULL_RESEAL",
            "precommit_git_sha": ext_rep["precommit_git_sha"],
            "dataset_sha256": ext_rep["dataset_sha256"],
            "oracles_passed": ext_rep["oracles_passed"],
            "oracles_total": ext_rep["oracles_total"],
            "checks_passed": ext_rep["checks_passed"],
            "checks_total": ext_rep["checks_total"],
            "divergences": ext_rep["total_divergences"],
            "negative_controls_caught": neg_rep["controls_caught"],
            "negative_controls_total": neg_rep["controls_total"],
            "full_reseal_controls_caught": neg_rep["full_reseal_controls_caught"],
            "diagonal_6x6_exact": neg_rep["diagonal_6x6_exact"],
            "signed_manifest_path": ASSURANCE_MANIFEST_REL,
            "signed_manifest_key_fingerprint": EXPECTED_PUBLISHER_FPR,
            "signed_manifest_verified_by": "tools/sign_assurance_manifest.py --verify",
            "phase9_cleanroom_isolation_verified": p9_rep["cleanroom_source"]["isolation_verified"],
            "phase9_adjudication_cases_checked": p9_rep["summary"]["adjudication_cases_checked"],
            "phase9_wilson_pairs_checked": p9_rep["summary"]["wilson_pairs_checked"],
            "phase9_vcr02_models_rejected": p9_rep["summary"]["vcr02_malformed_models_rejected"],
            "phase9_merkle_leaves": merkle_doc["leaf_count"],
            "phase9_merkle_root_sha256": merkle_doc["merkle_root_sha256"],
            "phase10_local_opt_builds": p10_rep["summary"]["local_opt_builds_verified"],
            "phase10_recorded_linux_compiler_builds": p10_rep["summary"]["recorded_linux_compiler_builds"],
            "phase10_sbom_components": p10_rep["summary"]["sbom_components_verified"],
            "phase10_slsa_level": p10_rep["summary"]["slsa_achieved_level"],
            "phase16_protocol_doc": PROTOCOL_DOC_REL,
            "phase16_protocol_sha256": bound_sha256[PROTOCOL_DOC_REL],
            "evidence": [
                EXT_ORACLES_DATASET_REL,
                EXT_ORACLES_REPORT_REL,
                ORACLE_NEG_REL,
                MERKLE_DOSSIER_REL,
                PHASE9_REPORT_REL,
                PHASE10_REPORT_REL,
                SBOM_CDX_REL,
                SBOM_SPDX_REL,
                PROTOCOL_DOC_REL,
                ASSURANCE_MANIFEST_REL,
            ],
        },
    }

    report: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "field_exploit_execution": 0,
        "composite_score": "none",
        "human_auditor_decision": None,
        "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
        "trust_anchor_verification": {
            "publisher_trust_pin_verified": not e_trust,
            "working_tree_internal_consistency": not (e_manifest + e_bin_worker + e_formal + e_adv + e_ledger_assur + e_cloud + e_p13 + e_p7),
            "pinned_baseline_git_sha": trust_pin.get("baseline_git_sha"),
            "pinned_manifest_sha256": trust_pin.get("manifest_sha256"),
            "pinned_ed25519_public_key_hex": trust_pin.get("ed25519_public_key_hex"),
        },
        "manifesto_anchor": {
            "ko": MANIFESTO_KO,
            "en": MANIFESTO_EN,
            "author": "Byung Chul (Alex) Lee, Founder, RISCON Labs",
        },
        "pillars": pillars,
        "bound_artifacts_sha256": bound_sha256,
        "known_limitations_and_blind_spots": [
            *[item["summary"] for item in ledger["open_limitations"]],
            f"Pre-committed adversarial blind spots: {adv_blind['fn']} FN and {adv_blind['fp']} FP across {adv_blind['cases']} disclosed by-design cases in {adv['dataset']['path']}.",
        ],
    }

    clean_errs = check_decoded_clean(json.loads(json.dumps(report)), REPORT_REL)
    if clean_errs:
        raise AuditError("; ".join(clean_errs))
    return report


def render(report: dict[str, Any]) -> bytes:
    return (json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _is_safe_rel(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        return False
    return not any(p in ("", ".", "..") for p in rel.split("/"))


def collect_signed_extra_bytes(
    repo_root: Path,
    verified_bytes: dict[str, bytes],
    merkle_bytes: dict[str, bytes],
    *,
    read_capped_fn: Any = None,
    max_bytes: int = 8 * 1024 * 1024,
) -> tuple[dict[str, bytes], list[str]]:
    """Authenticate ONLY the explicit additional repository files whose SHA-256 digests are pinned
    inside already-verified signed artifacts (never walking or copying arbitrary target subtrees)."""
    pins: dict[str, str] = {}
    errs: list[str] = []

    def _pin(rel: str, sha: Any, source: str) -> None:
        if not _is_safe_rel(rel) or not isinstance(sha, str) or len(sha) != 64:
            errs.append(f"signed extra pin malformed in {source}: {rel!r}")
            return
        if rel in verified_bytes or rel in merkle_bytes:
            if rel in verified_bytes:
                v_sha = hashlib.sha256(verified_bytes[rel]).hexdigest()
                if v_sha != sha:
                    errs.append(
                        f"conflicting signed SHA-256 pin for already-verified {rel} in {source}: retained {v_sha} vs {sha}"
                    )
            if rel in merkle_bytes:
                m_sha = hashlib.sha256(merkle_bytes[rel]).hexdigest()
                if m_sha != sha:
                    errs.append(
                        f"conflicting signed SHA-256 pin for already-staged Merkle leaf {rel} in {source}: retained {m_sha} vs {sha}"
                    )
            return
        prev = pins.get(rel)
        if prev is not None and prev != sha:
            errs.append(f"conflicting signed SHA-256 pins for {rel}: {prev} vs {sha}")
            return
        pins[rel] = sha

    sm_extra = load_module("vc_sign_manifest_extra", ROOT / "tools" / "sign_assurance_manifest.py")
    extra_records, extract_errs = sm_extra.extract_signed_extra_pins(verified_bytes)
    if extract_errs:
        return {}, extract_errs
    for rel, sha, source in extra_records:
        _pin(rel, sha, source)

    if errs:
        return {}, errs

    if read_capped_fn is None:
        read_capped_fn = lambda fp, mb, _r=repo_root, _fn=sm_extra._read_capped_regular_file_under_root: _fn(_r, str(fp.relative_to(_r)), mb)
        max_bytes = sm_extra.MAX_BOUND_EXTRA_BYTES

    extra_bytes: dict[str, bytes] = {}
    for rel in sorted(pins):
        fp = repo_root / rel
        raw, rerr = read_capped_fn(fp, max_bytes)
        if rerr == "missing":
            errs.append(f"signed extra pinned file missing on disk: {rel}")
            continue
        if rerr == "symlink_escape":
            errs.append(f"signed extra pinned file traverses symlink outside candidate root: {rel}")
            continue
        if rerr == "not_regular":
            errs.append(f"signed extra pinned file is not a regular file: {rel}")
            continue
        if rerr == "too_large":
            errs.append(f"signed extra pinned file exceeds {max_bytes} byte limit: {rel}")
            continue
        if rerr is not None or raw is None:
            errs.append(f"signed extra pinned file read failed ({rerr}): {rel}")
            continue
        if hashlib.sha256(raw).hexdigest() != pins[rel]:
            errs.append(f"signed extra pinned file sha256 mismatch on disk: {rel}")
            continue
        extra_bytes[rel] = raw
    return extra_bytes, errs


# Explicit per-file allowlist of trusted helper scripts/data staged from trusted verifier
# installation ROOT when building an isolated authenticated snapshot. NEVER performs a
# directory walk (`os.walk` / `copytree`), so unlisted files under tools/, tests/, or clouds/
# cannot enter the snapshot even in a same-checkout (`repo_root == ROOT`) invocation.
TRUSTED_HELPER_FILES: tuple[str, ...] = (
    "vericull/__init__.py",
    "tools/h00_audit.py",
    "tools/sign_assurance_manifest.py",
    "tools/release-publisher-pin.json",
    "tools/build_adversarial_corpus.py",
    "tools/build_redteam_512_corpus.py",
    "tools/build_spub_empirical_corpus.py",
    "tools/build_witness_kit.py",
    "tools/build_open_refutation_kit.py",
    "tools/sealed/run_phase7_spub_eval.v4.0.0-sealed.py",
    "tools/eval_adversarial_js.mjs",
    "tools/eval_external_oracles_js.mjs",
    "tools/eval_redteam_512_js.mjs",
    "tools/eval_spub_js.mjs",
    "tools/eval_phase8_minimax_js.mjs",
    "tools/eval_phase9_js.mjs",
    "tools/eval_phase14_wasm.mjs",
    "tools/cleanroom_spec_verifier.c",
    "tools/vericull_zero_cap_wasm.c",
    "tools/seccomp_vericull_probe.cpp",
    "tools/run_adversarial_benchmark.py",
    "tools/run_external_oracles.py",
    "tools/run_formal_verify.py",
    "tools/run_phase5_calibration_redteam.py",
    "tools/run_phase6_vva.py",
    "tools/run_phase7_spub_eval.py",
    "tools/run_phase8_minimax_counterexamples.py",
    "tools/run_phase9_cleanroom_merkle.py",
    "tools/run_phase10_diversity_sbom.py",
    "tools/run_phase11_binary_formal.py",
    "tools/run_phase12_diff_fuzzing.py",
    "tools/run_phase13_zero_egress_drills.py",
    "tools/run_phase14_capability_pinning.py",
    "tools/run_phase15_attestation_chain.py",
    "clouds/parse_witness_frame.py",
    "clouds/vericull_cloud_witness.py",
    "tests/run_counterexamples.py",
    "tests/oracle_negative_controls.py",
    "tests/fixtures/counterexamples-20261113.json",
    "tests/formal/asan_boundary_harness.c",
    "tests/formal/harness_abi_and_bounds.c",
    "tests/formal/z3_invariants.smt2",
)


def stage_authenticated_snapshot(
    repo_root: Path,
    verified_bytes: dict[str, bytes],
    merkle_bytes: dict[str, bytes],
    manifest_bytes: bytes,
    dest_root: Path,
    extra_verified_bytes: dict[str, bytes] | None = None,
) -> Path:
    """Materialize a verifier-owned private snapshot from an EMPTY directory using ONLY:
      1. The explicit per-file `TRUSTED_HELPER_FILES` allowlist from trusted verifier ROOT
      2. Authenticated bytes (37 Ed25519-signed artifacts, 42 RFC 6962 Merkle leaves,
         signed-artifact SHA-256-pinned extra target files, and assurance-manifest.json).
    NEVER walks or copies arbitrary subtrees of `ROOT` or `repo_root`, so unlisted files and
    symlinks (including under `tools/`, `tests/`, or `clouds/`) are never read or staged."""
    if extra_verified_bytes is None:
        extra_verified_bytes, extra_errs = collect_signed_extra_bytes(repo_root, verified_bytes, merkle_bytes)
        if extra_errs:
            raise AuditError("authenticated snapshot rejected: " + "; ".join(extra_errs))

    dest_root.mkdir(parents=True, exist_ok=True)

    # 1. Stage ONLY explicitly allowlisted helper files from trusted verifier ROOT (no os.walk).
    for rel in TRUSTED_HELPER_FILES:
        if not _is_safe_rel(rel):
            raise AuditError(f"unsafe helper relative path: {rel!r}")
        sp = ROOT / rel
        if sp.is_symlink() or not sp.is_file():
            raise AuditError(f"trusted verifier installation missing required helper file: {rel}")
        dp = dest_root / rel
        dp.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(sp, dp)

    # 2. Overlay strictly authenticated bytes (extra SHA-256 pins -> Merkle leaves -> 37 signed -> manifest).
    for layer in (extra_verified_bytes, merkle_bytes, verified_bytes):
        for rel, raw in layer.items():
            if not _is_safe_rel(rel):
                raise AuditError(f"unsafe relative path in authenticated snapshot: {rel!r}")
            dst = dest_root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(raw)
    man_dst = dest_root / ASSURANCE_MANIFEST_REL
    man_dst.parent.mkdir(parents=True, exist_ok=True)
    man_dst.write_bytes(manifest_bytes)
    return dest_root


def _verify_internal_snapshot_token(snap_root: Path) -> None:
    """Accidental-invocation guard restricting --internal-snapshot-report to child runs launched
    by run_snapshot_build_isolated() (same-user token consistency, not cross-process cryptographic
    authentication; parent verification output remains separate from child report output)."""
    if ROOT.resolve() != snap_root:
        raise AuditError("FAIL-CLOSED: --internal-snapshot-report must execute from inside its own staged snapshot root")
    token = os.environ.get(INTERNAL_SNAPSHOT_TOKEN_ENV, "")
    if len(token) != 64 or any(c not in "0123456789abcdef" for c in token):
        raise AuditError("FAIL-CLOSED: --internal-snapshot-report requires a verifier-issued snapshot token")
    tok_path = snap_root.parent / INTERNAL_SNAPSHOT_TOKEN_FILE
    try:
        st = os.lstat(tok_path)
    except OSError as exc:
        raise AuditError("FAIL-CLOSED: verifier-owned snapshot token file missing") from exc
    if not stat.S_ISREG(st.st_mode):
        raise AuditError("FAIL-CLOSED: snapshot token path is not a regular file")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise AuditError("FAIL-CLOSED: snapshot token file owner mismatch")
    if (st.st_mode & 0o777) != 0o600:
        raise AuditError("FAIL-CLOSED: snapshot token file permissions must be 0600")
    disk_tok = tok_path.read_text(encoding="utf-8").strip()
    if not hmac.compare_digest(disk_tok, token):
        raise AuditError("FAIL-CLOSED: snapshot token mismatch")


def run_snapshot_build_isolated(
    snap_root: Path,
    trust_pin: dict[str, str],
    work_dir: Path,
    *,
    prior_head: str | None = None,
    prior_chain_path: Path | None = None,
) -> dict[str, Any]:
    """Execute build_report() inside a fresh isolated child Python process rooted at `snap_root`
    so every helper import, `vericull` import, and child verifier resolves strictly inside `snap_root`.
    The child emits the canonical JSON report strictly on stdout (never writing any output file)."""
    pin_file = work_dir / "trust-pin.json"
    pin_file.write_text(json.dumps(trust_pin, sort_keys=True), encoding="utf-8")
    token = secrets.token_hex(32)
    tok_file = work_dir / INTERNAL_SNAPSHOT_TOKEN_FILE
    fd_tok = os.open(str(tok_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd_tok, "w", encoding="utf-8") as fh_tok:
            fh_tok.write(token + "\n")
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env[INTERNAL_SNAPSHOT_TOKEN_ENV] = token
        cmd = [
            sys.executable, "-I", "-B",
            str(snap_root / "tools" / "h00_audit.py"),
            "--internal-snapshot-report",
            "--repo-root", str(snap_root),
            "--trust-pin", str(pin_file),
        ]
        if prior_head is not None:
            cmd.extend(["--prior-head", prior_head])
        if prior_chain_path is not None:
            cmd.extend(["--prior-chain", str(prior_chain_path)])
        proc = subprocess.run(
            cmd,
            cwd=snap_root,
            env=env,
            capture_output=True,
        )
    finally:
        try:
            tok_file.unlink(missing_ok=True)
        except OSError:
            pass
    if proc.returncode != 0:
        detail = (
            proc.stdout.decode("utf-8", errors="replace").strip()
            or proc.stderr.decode("utf-8", errors="replace").strip()
            or f"exit {proc.returncode}"
        )
        try:
            err_doc = json.loads(detail)
            if isinstance(err_doc, dict) and "error" in err_doc:
                raise AuditError(str(err_doc["error"]))
        except json.JSONDecodeError:
            pass
        raise AuditError(f"isolated snapshot audit failed (rc={proc.returncode}): {detail}")
    return load_json_bytes(proc.stdout)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--repo-root", default=None, help="Target repository root to verify (defaults to worktree root)")
    ap.add_argument("--trust-pin", default=None, help="JSON file overriding independent publisher trust pin")
    ap.add_argument("--prior-head", default=None, help="Externally retained prior attestation checkpoint <seq>:<64-hex>")
    ap.add_argument("--prior-chain", default=None, help="Externally retained prior signed attestation-chain.json path")
    ap.add_argument("--require-prior-checkpoint", action="store_true", help="Fail closed if neither --prior-head nor --prior-chain is supplied")
    ap.add_argument("--skip-signed-manifest", action="store_true", help="Skip verifying external Ed25519 assurance-manifest.json")
    ap.add_argument("--internal-snapshot-report", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    prior_head = args.prior_head.strip() if isinstance(args.prior_head, str) and args.prior_head.strip() else None
    prior_chain_path = Path(args.prior_chain).resolve() if args.prior_chain else None

    if args.internal_snapshot_report:
        if args.verify or args.skip_signed_manifest:
            raise AuditError("--internal-snapshot-report cannot be combined with --verify or --skip-signed-manifest")
        if not args.repo_root:
            raise AuditError("--internal-snapshot-report requires --repo-root")
        snap_root = Path(args.repo_root).resolve()
        _verify_internal_snapshot_token(snap_root)
        trust_pin = load_json(Path(args.trust_pin)) if args.trust_pin else PINNED_PUBLISHER_TRUST_ANCHOR
        report = build_report(
            snap_root,
            trust_pin,
            require_signed_manifest=True,
            prior_head=prior_head,
            prior_chain_path=prior_chain_path,
        )
        sys.stdout.buffer.write(render(report))
        return 0

    if args.require_prior_checkpoint and prior_head is None and prior_chain_path is None:
        raise AuditError(
            "FAIL-CLOSED: --require-prior-checkpoint requires --prior-head or --prior-chain "
            "(supply an externally retained checkpoint for rollback/history-rewrite resistance)"
        )

    if args.skip_signed_manifest and not args.verify:
        raise AuditError("FAIL-CLOSED: --skip-signed-manifest is only permitted with --verify (never during report generation)")
    if not args.verify and os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise AuditError(
            "FAIL-CLOSED: writing public/audit/h00-audit-report.json mutates a signed v4.0.x artifact; "
            "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
        )

    raw_repo_root = Path(args.repo_root) if args.repo_root else ROOT
    repo_root = raw_repo_root.resolve()
    trust_pin = load_json(Path(args.trust_pin)) if args.trust_pin else PINNED_PUBLISHER_TRUST_ANCHOR

    signed_manifest_errs: list[str] = []
    signed_manifest_verified = False
    signed_manifest_status = "skipped"
    verified_bytes: dict[str, bytes] = {}
    merkle_bytes: dict[str, bytes] = {}
    extra_verified_bytes: dict[str, bytes] = {}
    manifest_bytes: bytes = b""
    cand_root_fd: int | None = None
    try:
        if args.verify:
            # Open candidate root ONCE at entry and retain `cand_root_fd` across ALL hygiene checks,
            # notice reads, manifest authentication, 37 bound artifacts, 42 Merkle leaves, extra pins,
            # and helper checks so every check binds to ONE candidate-root inode.
            try:
                cand_root_fd = _open_candidate_root_fd_stdlib(repo_root)
            except OSError as exc:
                payload = {
                    "verify": "MISMATCH",
                    "signed_manifest_status": "skipped" if args.skip_signed_manifest else "failed",
                    "signed_manifest_verified": False,
                    "executions_started": 0,
                    "pillars": {"P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST": "FAIL_HYGIENE"},
                    "signed_manifest_errors": [f"unreadable candidate root: {exc.strerror or exc}"],
                }
                print(json.dumps(payload))
                return 1
            # Unconditional tree hygiene checks (run FIRST in every --verify invocation, including --skip-signed-manifest,
            # strictly BEFORE loading sign_assurance_manifest.py or importing vericull.core).
            hygiene_errs: list[str] = []
            for py_dir in ("vericull", "tools", "clouds", "tests"):
                hygiene_errs.extend(
                    _scan_tree_hygiene_stdlib(raw_repo_root / py_dir, py_dir, repo_root=raw_repo_root, root_fd=cand_root_fd)
                )
            dir_flags_hyg = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
            try:
                nat_fd = os.open("native", dir_flags_hyg, dir_fd=cand_root_fd)
                try:
                    os.lstat("vericull_core.h", dir_fd=nat_fd)
                    hygiene_errs.append("rogue sibling header present at repo_root/native/vericull_core.h")
                except FileNotFoundError:
                    pass
                finally:
                    os.close(nat_fd)
            except FileNotFoundError:
                pass
            except OSError as exc:
                hygiene_errs.append(f"unreadable or symlinked native/ directory ({exc.strerror or exc}): native")
            try:
                with os.scandir(cand_root_fd) as top_it:
                    rogue_top_py = sorted(e.name for e in top_it if e.name.endswith(".py"))
            except OSError as exc:
                rogue_top_py = []
                hygiene_errs.append(f"unreadable candidate root listing: {exc.strerror or exc}")
            if rogue_top_py:
                hygiene_errs.append(f"unexpected top-level python modules in repo_root: {rogue_top_py}")
            _EXPECTED_PUBLIC_NOTICE_SHA256 = {
                "public/LICENSE.txt": "9dfc87b7986be976d0cc051ef5b6d1001048f5253a4f86e3f20b1b6406269dbb",
                "public/THIRD_PARTY_NOTICES.txt": "fa9cd3309dcbd0bdd405938badd8bf5e6498ee85f341abebf95cb161bd9aea95",
            }
            for req_pub_notice, exp_sha in _EXPECTED_PUBLIC_NOTICE_SHA256.items():
                nraw, nerr = _read_capped_regular_file_under_root_stdlib(
                    repo_root, req_pub_notice, _MAX_HYGIENE_FILE_BYTES, root_fd=cand_root_fd
                )
                if nerr is not None or not nraw:
                    hygiene_errs.append(f"required license/notice file missing or invalid: {req_pub_notice} ({nerr or 'empty'})")
                    continue
                actual_sha = hashlib.sha256(nraw).hexdigest()
                if actual_sha != exp_sha:
                    hygiene_errs.append(
                        f"required license/notice file digest mismatch: {req_pub_notice} (got {actual_sha}, expected {exp_sha})"
                    )
                    continue
                trusted_notice = ROOT / req_pub_notice
                try:
                    trusted_bytes = trusted_notice.read_bytes()
                except OSError as exc:
                    hygiene_errs.append(f"trusted installation missing license/notice file {req_pub_notice}: {exc}")
                else:
                    if nraw != trusted_bytes:
                        hygiene_errs.append(f"required license/notice file differs from trusted installation: {req_pub_notice}")
            if hygiene_errs:
                payload = {
                    "verify": "MISMATCH",
                    "signed_manifest_status": "skipped" if args.skip_signed_manifest else "failed",
                    "signed_manifest_verified": False,
                    "executions_started": 0,
                    "pillars": {
                        "P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST": "FAIL_HYGIENE",
                    },
                    "signed_manifest_errors": hygiene_errs,
                }
                print(json.dumps(payload))
                return 1
            if args.skip_signed_manifest and repo_root != ROOT.resolve():
                payload = {
                    "verify": "MISMATCH",
                    "signed_manifest_status": "skipped",
                    "signed_manifest_verified": False,
                    "executions_started": 0,
                    "pillars": {
                        "P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS": "FAIL_UNSIGNED_EXTERNAL_ROOT",
                        "P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST": "FAIL_UNSIGNED_EXTERNAL_ROOT",
                    },
                    "signed_manifest_errors": [
                        "FAIL-CLOSED: --verify --skip-signed-manifest is forbidden for external --repo-root candidates "
                        "(would execute candidate code without Ed25519 authentication)"
                    ],
                }
                print(json.dumps(payload))
                return 1
        sm_mod = load_module("vc_sign_manifest", ROOT / "tools" / "sign_assurance_manifest.py")
        if args.verify and not args.skip_signed_manifest:
            # Authenticate Ed25519 assurance-manifest.json, all 42 signed Merkle leaves, and every
            # signed-artifact SHA-256-pinned target file FIRST using trusted ROOT code and retain
            # their exact authenticated bytes in memory for isolated empty-dir snapshot staging,
            # anchored exclusively to the single `cand_root_fd` opened at entry.
            man_path = repo_root / ASSURANCE_MANIFEST_REL
            man_raw, man_err = sm_mod._read_capped_regular_file_under_root(
                repo_root, ASSURANCE_MANIFEST_REL, sm_mod.MAX_MANIFEST_BYTES, root_fd=cand_root_fd
            )
            if man_err is not None or man_raw is None:
                if man_err == "missing":
                    signed_manifest_errs = [f"manifest missing: {man_path.name}"]
                elif man_err == "symlink_escape":
                    signed_manifest_errs = [f"manifest traverses symlink outside candidate root: {ASSURANCE_MANIFEST_REL}"]
                elif man_err == "not_regular":
                    signed_manifest_errs = [f"manifest is not a regular file: {man_path.name}"]
                elif man_err == "too_large":
                    signed_manifest_errs = [f"manifest exceeds {sm_mod.MAX_MANIFEST_BYTES} byte limit: {man_path.name}"]
                else:
                    signed_manifest_errs = [f"manifest read failed ({man_err}): {man_path.name}"]
            else:
                manifest_bytes = man_raw
                signed_manifest_errs = sm_mod.verify_manifest(
                    repo_root,
                    man_path,
                    ROOT / PUBLISHER_PIN_REL,
                    out_verified_bytes=verified_bytes,
                    manifest_bytes=manifest_bytes,
                    root_fd=cand_root_fd,
                )
            if not signed_manifest_errs:
                try:
                    p9_pre = load_module("vc_phase9_precheck", ROOT / "tools" / "run_phase9_cleanroom_merkle.py")
                    mk_raw = verified_bytes.get(MERKLE_DOSSIER_REL)
                    if type(mk_raw) is not bytes:
                        signed_manifest_errs.append(f"merkle pre-exec auth: missing authenticated bytes for {MERKLE_DOSSIER_REL}")
                    else:
                        mk_doc = load_json_bytes(mk_raw)
                        mk_errs = p9_pre.verify_merkle_dossier(mk_doc, repo_root, recompute_disk=False)
                        signed_manifest_errs.extend(f"merkle pre-exec auth: {e}" for e in mk_errs)
                        if not signed_manifest_errs:
                            for leaf in mk_doc.get("leaves") or []:
                                rel = leaf.get("path")
                                exp_sha = leaf.get("file_sha256")
                                exp_leaf = leaf.get("leaf_sha256")
                                if (
                                    not isinstance(rel, str)
                                    or not isinstance(exp_sha, str)
                                    or not isinstance(exp_leaf, str)
                                    or Path(rel).is_absolute()
                                    or ".." in Path(rel).parts
                                ):
                                    signed_manifest_errs.append("merkle pre-exec auth: malformed leaf entry")
                                    break
                                lraw, lerr = sm_mod._read_capped_regular_file_under_root(
                                    repo_root, rel, sm_mod.MAX_BOUND_EXTRA_BYTES, root_fd=cand_root_fd
                                )
                                if lerr == "missing":
                                    signed_manifest_errs.append(f"merkle pre-exec auth: leaf missing: {rel}")
                                    break
                                if lerr == "symlink_escape":
                                    signed_manifest_errs.append(f"merkle pre-exec auth: leaf traverses symlink outside candidate root: {rel}")
                                    break
                                if lerr is not None or lraw is None:
                                    signed_manifest_errs.append(f"merkle pre-exec auth: leaf read failed ({lerr}): {rel}")
                                    break
                                if (
                                    hashlib.sha256(lraw).hexdigest() != exp_sha
                                    or hashlib.sha256(b"\x00" + rel.encode("utf-8") + b"\x00" + lraw).hexdigest() != exp_leaf
                                ):
                                    signed_manifest_errs.append(f"merkle pre-exec auth: leaf mutated before snapshot: {rel}")
                                    break
                                merkle_bytes[rel] = lraw
                except Exception as exc:
                    signed_manifest_errs.append(f"merkle pre-exec auth error: {exc}")
            if not signed_manifest_errs:
                extra_verified_bytes, extra_errs = collect_signed_extra_bytes(
                    repo_root,
                    verified_bytes,
                    merkle_bytes,
                    read_capped_fn=lambda fp, mb, _r=repo_root, _fn=sm_mod._read_capped_regular_file_under_root, _fd=cand_root_fd: _fn(_r, str(fp.relative_to(_r)), mb, root_fd=_fd),
                    max_bytes=sm_mod.MAX_BOUND_EXTRA_BYTES,
                )
                signed_manifest_errs.extend(extra_errs)
            if not signed_manifest_errs and repo_root != ROOT.resolve():
                for helper in ("tools/eval_spub_js.mjs", "tools/eval_phase8_minimax_js.mjs", "tools/eval_phase9_js.mjs", "tools/eval_phase14_wasm.mjs", "vericull/__init__.py"):
                    tp = ROOT / helper
                    if not tp.is_file():
                        signed_manifest_errs.append(f"trusted installation missing required helper script: {helper}")
                    else:
                        rraw, rerr = sm_mod._read_capped_regular_file_under_root(
                            repo_root, helper, sm_mod.MAX_MANIFEST_BYTES, root_fd=cand_root_fd
                        )
                        if rerr is not None or rraw != tp.read_bytes():
                            signed_manifest_errs.append(f"untrusted helper script mismatch vs trusted installation: {helper}")
            signed_manifest_verified = not signed_manifest_errs
            signed_manifest_status = "verified" if signed_manifest_verified else "failed"
            if not signed_manifest_verified:
                payload = {
                    "verify": "MISMATCH",
                    "signed_manifest_status": signed_manifest_status,
                    "signed_manifest_verified": False,
                    "executions_started": 0,
                    "pillars": {
                        "P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST": "FAIL_SIGNATURE",
                    },
                    "signed_manifest_errors": signed_manifest_errs,
                }
                print(json.dumps(payload))
                return 1
    finally:
        if cand_root_fd is not None:
            os.close(cand_root_fd)

    require_signed = bool(args.verify and not args.skip_signed_manifest)
    if require_signed:
        with tempfile.TemporaryDirectory(prefix="vc-h00-auth-snap-") as snap_td:
            snap_td_path = Path(snap_td)
            snap_root = stage_authenticated_snapshot(
                repo_root,
                verified_bytes,
                merkle_bytes,
                manifest_bytes,
                snap_td_path / "repo",
                extra_verified_bytes=extra_verified_bytes,
            )
            report = run_snapshot_build_isolated(
                snap_root,
                trust_pin,
                snap_td_path,
                prior_head=prior_head,
                prior_chain_path=prior_chain_path,
            )
    elif args.verify:
        # Local unsigned --verify (--skip-signed-manifest on repo_root == ROOT): never emit signed P6 label.
        report = build_report(
            repo_root,
            trust_pin,
            require_signed_manifest=False,
            cloud_witness_signature_verified=False,
            prior_head=prior_head,
            prior_chain_path=prior_chain_path,
        )
    else:
        # Publisher release reseal build (VERICULL_PUBLISHER_BUILD=1): open a retained destination
        # descriptor BEFORE writing, enforce any supplied prior checkpoint BEFORE calling
        # build_report() or writing h00-audit-report.json, and verify Ed25519 attestation-chain
        # coverage over public/audit/cloud-runs.json before emitting SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED.
        pub_root_fd = _open_candidate_root_fd_stdlib(repo_root)
        try:
            sm_pub = load_module("vc_sign_manifest_pub", ROOT / "tools" / "sign_assurance_manifest.py")
            p15_mod = load_module("vc_phase15_pub", ROOT / "tools" / "run_phase15_attestation_chain.py")
            pub_hex = trust_pin["ed25519_public_key_hex"].lower()
            fpr_hex = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()
            chain_raw, chain_err = sm_pub._read_capped_regular_file_under_root(
                repo_root, ATTESTATION_CHAIN_REL, sm_pub.MAX_MANIFEST_BYTES, root_fd=pub_root_fd
            )
            if chain_err is not None or chain_raw is None:
                raise AuditError(f"FAIL-CLOSED: unreadable publisher attestation chain ({chain_err}): {ATTESTATION_CHAIN_REL}")
            chain_doc = load_json_bytes(chain_raw)
            chain_errs = p15_mod.verify_chain_doc(chain_doc, repo_root, pub_hex, fpr_hex, check_disk=True)
            if prior_head is not None or prior_chain_path is not None:
                prior_errs = p15_mod.verify_prior_continuity(
                    chain_doc.get("entries") or [],
                    prior_head=prior_head,
                    prior_chain_path=prior_chain_path,
                    pub_hex=pub_hex,
                    fpr_hex=fpr_hex,
                )
                if prior_errs:
                    raise AuditError("FAIL-CLOSED: publisher prior-checkpoint continuity failed: " + "; ".join(prior_errs))
            cloud_in_chain = any(
                CLOUD_RUNS_REL in (e.get("artifacts") or {}) for e in (chain_doc.get("entries") or []) if isinstance(e, dict)
            )
            report = build_report(
                repo_root,
                trust_pin,
                require_signed_manifest=False,
                cloud_witness_signature_verified=(not chain_errs and cloud_in_chain),
                prior_head=prior_head,
                prior_chain_path=prior_chain_path,
            )
            if report["pillars"].get("P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS", {}).get("status") != "PASS" and (
                prior_head is not None or prior_chain_path is not None
            ):
                raise AuditError("FAIL-CLOSED: publisher build failed P6 prior-checkpoint verification; refusing to write report")
            data = render(report)
            pillar_states = {k: v["status"] for k, v in report["pillars"].items()}
            summary = {
                "machine_gate_verdict": report["machine_gate_verdict"],
                "composite_score": report["composite_score"],
                "human_auditor_decision": report["human_auditor_decision"],
                "publisher_trust_pin_verified": report["trust_anchor_verification"]["publisher_trust_pin_verified"],
                "pillars": pillar_states,
                "p6_verification_mode": report["pillars"]["P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS"]["verification_mode"],
                "report_sha256": hashlib.sha256(data).hexdigest(),
            }
            sm_pub.write_bytes_atomic_under_root(
                repo_root, REPORT_REL, data, root_fd=pub_root_fd, mode=0o644, tmp_prefix=".h00-report-"
            )
            print(json.dumps({"written": REPORT_REL, **summary}))
            return 0
        finally:
            os.close(pub_root_fd)
    data = render(report)
    out = repo_root / REPORT_REL
    pillar_states = {k: v["status"] for k, v in report["pillars"].items()}
    summary = {
        "machine_gate_verdict": report["machine_gate_verdict"],
        "composite_score": report["composite_score"],
        "human_auditor_decision": report["human_auditor_decision"],
        "publisher_trust_pin_verified": report["trust_anchor_verification"]["publisher_trust_pin_verified"],
        "pillars": pillar_states,
        "p6_verification_mode": report["pillars"]["P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS"]["verification_mode"],
        "report_sha256": hashlib.sha256(data).hexdigest(),
    }
    if args.verify:
        if require_signed:
            expected_report_bytes = verified_bytes.get(REPORT_REL)
            ok = expected_report_bytes is not None and expected_report_bytes == data
        else:
            disk_raw, disk_err = sm_mod._read_capped_regular_file(out, sm_mod.MAX_MANIFEST_BYTES)
            ok = False
            if disk_err is None and disk_raw is not None:
                try:
                    disk_doc = load_json_bytes(disk_raw)
                    disk_p6 = (disk_doc.get("pillars") or {}).get("P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS")
                    if isinstance(disk_p6, dict) and disk_p6.get("verification_mode") == "SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED":
                        disk_p6["verification_mode"] = "UNSIGNED_CLOUD_WITNESS_RECORDS_ONLY"
                        if disk_p6.get("status") == "PASS":
                            disk_p6["status"] = "PARTIAL_SIGNATURE_SKIPPED"
                    ok = render(disk_doc) == data
                except Exception:
                    ok = False
        run_pillars = dict(pillar_states)
        if args.skip_signed_manifest:
            # H-01 / R2-L1 / R10-M6: Never claim signed_manifest_verified=true, verify="ok",
            # P6="PASS", P7="PASS", SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED, or exit 0 when skipped.
            signed_manifest_status = "skipped"
            signed_manifest_verified = False
            verify_status = "ok_unsigned_skipped" if ok else "MISMATCH"
            run_pillars["P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS"] = "PARTIAL_SIGNATURE_SKIPPED"
            run_pillars["P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST"] = "PARTIAL_SIGNATURE_SKIPPED"
            exit_code = 3 if ok else 1
        else:
            all_pillars_pass = (
                len(pillar_states) == 7
                and all(v == "PASS" for v in pillar_states.values())
            )
            if ok and signed_manifest_verified and all_pillars_pass:
                verify_status = "ok"
                exit_code = 0
            elif ok and signed_manifest_verified and not all_pillars_pass:
                verify_status = "PARTIAL"
                exit_code = 1
            else:
                verify_status = "MISMATCH"
                exit_code = 1
        payload = {
            "verify": verify_status,
            "signed_manifest_status": signed_manifest_status,
            "signed_manifest_verified": signed_manifest_verified,
            **summary,
            "pillars": run_pillars,
            "stored_report_pillars": pillar_states,
        }
        if signed_manifest_errs:
            payload["signed_manifest_errors"] = signed_manifest_errs
        print(json.dumps(payload))
        return exit_code
    raise AuditError("internal error: unreachable non-verify main exit")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except AuditError as exc:
        print(json.dumps({"error": str(exc)}))
        sys.exit(2)
    except Exception as exc:
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        sys.exit(2)
