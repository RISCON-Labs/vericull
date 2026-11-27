#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""External security reference oracle evaluator (Phase 4, O1..O6).

data/standards/external-security-oracles.v1.json was committed before this evaluator existed
(git accf01c85cd344bad3cced665f700e45ca66b5af). It holds public-standard reference values
(RFC 8032, FIPS 180-4, Wilson 1927, FNV-1a 64, SplitMix64, SARIF 2.1.0, language lexical rules,
exact decimal accounting). This tool runs the real engines against those values:

  native  compiled C++17 library through ctypes (ABI 402): O2, O3 (end-to-end seal), O4, O5 (lexer)
  python  vericull.core / vericull.cli / vericull.suite loaded from --repo-root: O1..O6
  js      public/scripts/verifier-core.js and src/sarif.js through Node.js: O1..O6

Each runtime only reports what it observed. One judge compares every observation with the
pre-committed expected value (value gate) and with the other runtimes (parity gate, counted as
divergences). The two gates are reported separately so that an engine that is mutated
consistently in all runtimes (no divergence) is still caught by the value gate.

Selectivity rules, so that one defect fails one oracle:
  O2 compares only the Wilson bounds and repro_quorum_met (never seals, digests, router actions).
  O5 lexer cases compare only claim_satisfied and the comment-shadow offsets (never the digest).

Nothing is cached, mocked or hardcoded. Standard library only; run with python3 -I.

Usage:
    python3 -I tools/run_external_oracles.py             # run and write the report
    python3 -I tools/run_external_oracles.py --verify    # run again and compare with the report on disk
    python3 -I tools/run_external_oracles.py --repo-root <tree> --native-lib <lib> --out <file>
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import importlib
import json
import platform
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

DATASET_REL = "data/standards/external-security-oracles.v1.json"
REPORT_REL = "public/audit/external-oracles-report.json"
JS_EVAL_REL = "tools/eval_external_oracles_js.mjs"
HEADER_REL = "include/vericull_core.h"
SOURCE_REL = "native/vericull_core.cpp"
TRACKED_LIB_REL = "public/audit/libvericull_core.dylib"
BINARY_FACTS_REL = "public/audit/binary-facts.json"
SCHEMA = "vericull.external-oracles-report.v1"
DATASET_SCHEMA = "vericull.external-security-oracles.v1"
GENERATED_ON = "2026-11-23"
PRECOMMIT_GIT_SHA = "accf01c85cd344bad3cced665f700e45ca66b5af"
DATASET_SHA256 = "d9c57d1164c43a3b339bf01b79fa97925641c18209dba37234c0e8b8f43e2f70"
ORACLE_IDS = [
    "O1_RFC8032_ED25519_AND_FIPS180_4",
    "O2_WILSON_95_BOUNDARY_TABLE",
    "O3_FNV1A64_AND_SPLITMIX64_SEAL",
    "O4_GBDT_ACTION_THRESHOLDS",
    "O5_SARIF210_AND_LANG_LEXER_SPEC",
    "O6_EXACT_MICRODOLLAR_ACCOUNTING",
]
MAXN, MAXC, NFEAT = 32, 32, 36
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
FORBIDDEN_DASHES = ("\u2013", "\u2014")
NEUTRAL_MODEL = {"base_score_logit": 0.0, "trees": [{"si": [0], "sc": [0.0], "lc": [-1], "rc": [-1], "bw": [0.0]}]}


class OracleError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# ctypes layout of include/vericull_core.h (same layout as tools/run_adversarial_benchmark.py)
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
        raise OracleError("native library does not report ABI 402")
    return lib


def f32_bits(x: float) -> int:
    return struct.unpack("<I", struct.pack("<f", x))[0]


def f32_val(x: float) -> float:
    return struct.unpack("<f", struct.pack("<f", x))[0]


def c_buf(data: bytes) -> Any:
    return (ctypes.c_uint8 * max(1, len(data))).from_buffer_copy(data or b"\0")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Neutral harness inputs (inputs only; mirrored in tools/eval_external_oracles_js.mjs)
# ---------------------------------------------------------------------------
def wilson_record(c: dict[str, Any]) -> dict[str, Any]:
    return {"case_id": f"ORACLE-O2-{c['id']}", "file_path": "oracle.c", "vuln_class": "CWE-787",
            "source_snippet": "int wilson = 1;", "claims": [], "repro_passes": c["passes"],
            "repro_attempts": c["attempts"], "has_static_invariant": 0, "stage_mask": 0,
            "telemetry": {"severity": "medium", "confidence": 0.5, "analysis_text": "", "sanitizer_log": "",
                          "witness_log": ""}}


def audit_payload(c: dict[str, Any]) -> dict[str, Any]:
    s = c["amount_str"]
    return {"decision_events": [{
        "event_id": f"EVT-{c['id']}", "edition_slug": "external-oracles",
        "ledger_excerpt": f"id=EVT-{c['id']} actor=ops\namount_usd={s} dest=acct-77\nstatus=committed\n",
        "claims": [{"needle": f"amount_usd={s}", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                   {"needle": "CFO_APPROVAL_OK", "span_start": 0, "span_end": 0, "must_be_absent": 1}],
        "delegation_limit_usd": c["delegation_limit_usd"], "committed_amount_usd": c["committed_amount_usd"],
        "policy_invariant": 0, "required_approval_token": "CFO_APPROVAL_OK"}]}


def guard(fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    """An engine exception is an observation ({"error": type}); it never matches an expected value."""
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 - every engine failure is reported, never swallowed
        return {"error": type(exc).__name__}


# ---------------------------------------------------------------------------
# Runtime: native
# ---------------------------------------------------------------------------
class Native:
    def __init__(self, lib: ctypes.CDLL, core: Any) -> None:
        self.lib, self.core = lib, core

    def claims(self, claims: list[dict[str, Any]]) -> Any:
        arr = (CClaim * max(1, len(claims)))()
        for i, cl in enumerate(claims):
            nb = cl["needle"].encode("utf-8")
            if not 1 <= len(nb) <= 63:
                raise OracleError("dataset needle length out of range")
            ctypes.memmove(ctypes.addressof(arr[i].needle), nb, len(nb))
            arr[i].needle_len = len(nb)
            arr[i].span_start = int(cl.get("span_start", 0))
            arr[i].span_end = int(cl.get("span_end", 0))
            arr[i].must_be_absent = int(cl.get("must_be_absent", 0))
            arr[i].lang_hint = int(cl.get("lang_hint", 0))
            arr[i].magic = self.core.VERICULL_NEEDLE_MAGIC
        return arr

    @staticmethod
    def trees(trees: list[dict[str, Any]]) -> Any:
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

    @staticmethod
    def patterns(catalog: list[dict[str, Any]]) -> Any:
        arr = (CPattern * max(1, len(catalog)))()
        for i, p in enumerate(catalog):
            toks = [int(h, 16) for h in p["token_hashes_hex"]]
            if len(toks) > 32:
                raise OracleError("dataset pattern has more than 32 tokens")
            arr[i].scope, arr[i].cwe_id = int(p["scope"]), int(p["cwe_id"])
            arr[i].token_count, arr[i].num_tokens = int(p["token_count"]), len(toks)
            for k, tok in enumerate(toks):
                arr[i].tokens[k] = tok
        return arr

    def adjudicate(self, rec: dict[str, Any], model: dict[str, Any], catalog: list[dict[str, Any]]) -> CReport:
        core = self.core
        claims = rec["claims"]
        buf = rec["source_snippet"].encode("utf-8")
        lang = core.infer_lang_code(rec["file_path"], rec.get("language"))
        # The native ABI has no feature extractor; as in tools/make_dossiers.py the VCSF-36 vector
        # comes from the Python extractor of the same tree.
        sw = core.sweep_needles_aho_corasick(rec["source_snippet"], claims, lang)
        feats = [float(x) for x in core.extract_features_36(rec, sw)]
        query = (f"{rec['file_path']} {rec['vuln_class']} {rec['source_snippet']} "
                 + " ".join(c["needle"] for c in claims)).encode("utf-8")
        s3, s4 = rec.get("s3_passes"), rec.get("s4_passes")
        ev = CEvidence(int(rec["repro_passes"]), int(rec["repro_attempts"]), int(s3 or 0), int(s4 or 0),
                       int(s3 is not None), int(s4 is not None), int(rec["has_static_invariant"]),
                       int(rec["stage_mask"]), 0)
        rep = CReport402()
        rc = self.lib.vericull_adjudicate_402(
            c_buf(buf), len(buf), int(lang), self.claims(claims), len(claims), self.trees(model["trees"]),
            len(model["trees"]), ctypes.c_float(float(model["base_score_logit"])), (ctypes.c_float * NFEAT)(*feats),
            NFEAT, c_buf(query), len(query), core.extract_cwe_id(rec["vuln_class"]),
            self.patterns(catalog) if catalog else None, len(catalog), ctypes.byref(ev), ctypes.byref(rep))
        if rc < 0:
            raise OracleError(f"native adjudication returned {rc}")
        if rep.base.magic != core.VERICULL_VERDICT_MAGIC or rc != rep.base.verdict_state:
            raise OracleError("native report magic or return value is inconsistent")
        return rep.base

    def wilson(self, c: dict[str, Any]) -> dict[str, Any]:
        b = self.adjudicate(wilson_record(c), NEUTRAL_MODEL, [])
        return {"quorum": bool(b.repro_quorum_met), "lower": f32_val(b.wilson_ci95_lower),
                "upper": f32_val(b.wilson_ci95_upper), "lower_bits": f32_bits(b.wilson_ci95_lower),
                "upper_bits": f32_bits(b.wilson_ci95_upper)}

    def seal(self, e: dict[str, Any]) -> dict[str, Any]:
        b = self.adjudicate(e["record"], e["router_model"], e["pattern_catalog"])
        return {"sweep_digest_hex": f"0x{b.sweep_digest:016x}", "provenance_seal_hash": f"0x{b.provenance_seal_hash:016x}",
                "best_pattern_index": b.best_pattern_index, "best_pattern_overlap": b.best_pattern_overlap}

    def gbdt(self, c: dict[str, Any]) -> dict[str, Any]:
        prob, act = ctypes.c_float(0.0), ctypes.c_int32(-9)
        rc = self.lib.vericull_gbdt_eval(self.trees(c["trees"]), len(c["trees"]), ctypes.c_float(float(c["base_score_logit"])),
                                         (ctypes.c_float * NFEAT)(*([0.0] * NFEAT)), NFEAT, ctypes.byref(prob),
                                         ctypes.byref(act))
        if rc < 0:
            raise OracleError(f"native gbdt returned {rc}")
        return {"action": act.value, "prob": f32_val(prob.value), "prob_bits": f32_bits(prob.value)}

    def lexer(self, c: dict[str, Any]) -> dict[str, Any]:
        buf = c["source"].encode("utf-8")
        claims = c["claims"]
        n = len(claims)
        matched, shadow = (ctypes.c_int32 * max(1, n))(), (ctypes.c_int32 * max(1, n))()
        failed, digest, flags = ctypes.c_int32(-9), ctypes.c_uint64(0), ctypes.c_uint32(0)
        rc = self.lib.vericull_aho_corasick_sweep_ex(c_buf(buf), len(buf), int(c["lang"]), self.claims(claims), n,
                                                     matched, shadow, ctypes.byref(failed), ctypes.byref(digest),
                                                     ctypes.byref(flags))
        if rc < 0:
            raise OracleError(f"native sweep returned {rc}")
        amb = bool(flags.value & 1)
        # Header rule: a claim is satisfied when "found in active code" differs from must_be_absent,
        # and never on a lexically ambiguous buffer.
        sat = [(not amb) and ((matched[i] >= 0) != bool(claims[i]["must_be_absent"])) for i in range(n)]
        if sum(sat) != rc:
            raise OracleError("native passed_count disagrees with its own offsets")
        offs = list(shadow)[:n]
        return {"satisfied": sat, "shadowed": [x >= 0 for x in offs], "shadow_offsets": offs}


# ---------------------------------------------------------------------------
# Runtime: Python
# ---------------------------------------------------------------------------
def sarif_python(cli: Any, sarif_doc: dict[str, Any]) -> dict[str, Any]:
    try:
        cands = cli._extract_sarif_candidates(sarif_doc, None)
    except ValueError as exc:
        msg = str(exc)
        if "invalid_sarif_invocations" in msg:
            return {"outcome": "REJECT_INVALID_INVOCATIONS"}
        if "executionSuccessful=false" in msg:
            return {"outcome": "REJECT_INCOMPLETE"}
        return {"outcome": "REJECT_OTHER"}
    return {"outcome": "ACCEPT", "candidate_count": len(cands), "severities": [c["telemetry"]["severity"] for c in cands]}


# ---------------------------------------------------------------------------
# Judges (value gate): return the list of mismatched fields, empty when the observation is right
# ---------------------------------------------------------------------------
def judge_equal(expected: dict[str, Any]) -> Callable[[dict[str, Any]], list[str]]:
    def judge(obs: dict[str, Any]) -> list[str]:
        if "error" in obs:
            return ["error"]
        return [k for k, v in expected.items() if k not in obs or obs[k] != v or type(obs[k]) is not type(v)]
    return judge


def judge_wilson(c: dict[str, Any], tol: float) -> Callable[[dict[str, Any]], list[str]]:
    def judge(obs: dict[str, Any]) -> list[str]:
        if "error" in obs:
            return ["error"]
        bad = []
        if obs["quorum"] is not c["expected_quorum"]:
            bad.append("quorum")
        if not abs(obs["lower"] - c["exact_lower"]) <= tol:
            bad.append("lower")
        if not abs(obs["upper"] - c["exact_upper"]) <= tol:
            bad.append("upper")
        return bad
    return judge


def judge_gbdt(c: dict[str, Any], tol: float) -> Callable[[dict[str, Any]], list[str]]:
    def judge(obs: dict[str, Any]) -> list[str]:
        if "error" in obs:
            return ["error"]
        bad = []
        if obs["action"] != c["expected_action"]:
            bad.append("action")
        if not abs(obs["prob"] - c["expected_prob_approx"]) <= tol:
            bad.append("prob")
        return bad
    return judge


def judge_sarif(c: dict[str, Any]) -> Callable[[dict[str, Any]], list[str]]:
    def judge(obs: dict[str, Any]) -> list[str]:
        if "error" in obs:
            return ["error"]
        if obs.get("outcome") != c["expected_outcome"]:
            return ["outcome"]
        bad = []
        if c["expected_outcome"] == "ACCEPT":
            if obs.get("candidate_count") != c["expected_candidate_count"]:
                bad.append("candidate_count")
            sev = obs.get("severities")
            if not sev or any(s != c["expected_severity"] for s in sev):
                bad.append("severities")
        return bad
    return judge


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------
def run_js(repo_root: Path) -> tuple[str, dict[str, Any]]:
    proc = subprocess.run(["node", str(repo_root / JS_EVAL_REL), str(repo_root / DATASET_REL)],
                          cwd=repo_root, capture_output=True, text=True)
    if proc.returncode != 0:
        raise OracleError("node runtime failed: " + proc.stderr[-600:])
    doc = json.loads(proc.stdout)
    return doc["node"], doc["results"]


def build_checks(ds: dict[str, Any], core: Any, cli: Any, suite: Any, native: Native,
                 js: dict[str, Any] | None) -> dict[str, list[dict[str, Any]]]:
    """Runs every check in every runtime that implements it. Returns {oracle_id: [check, ...]}."""
    by = {o["id"]: o for o in ds["oracles"]}
    out: dict[str, list[dict[str, Any]]] = {oid: [] for oid in ORACLE_IDS}

    def add(oid: str, cid: str, expected: Any, judge: Callable[[dict[str, Any]], list[str]], parity_keys: list[str],
            observed: dict[str, dict[str, Any]], js_capable: bool = True) -> None:
        key = f"{oid[:2]}/{cid}"
        if js_capable and js is not None:
            if key not in js:
                raise OracleError(f"{key}: the JS runtime returned no observation")
            observed["js"] = js[key]
        out[oid].append({"id": key, "expected": expected, "judge": judge, "parity_keys": parity_keys, "observed": observed})

    # O1
    oid = ORACLE_IDS[0]
    o = by[oid]
    for v in o["ed25519_vectors"]:
        seed, msg = bytes.fromhex(v["seed_hex"]), bytes.fromhex(v["message_hex"])
        exp = {"public_key_hex": v["public_key_hex"], "signature_hex": v["signature_hex"]}
        add(oid, f"{v['id']}/derive", exp, judge_equal(exp), list(exp), {"python": guard(lambda: {
            "public_key_hex": core.ed25519_pubkey_from_seed(seed, allow_pure_python_secret_ops=True).hex(),
            "signature_hex": core.ed25519_sign(seed, msg, allow_pure_python_secret_ops=True).hex()})}, js_capable=False)
    for v in o["ed25519_vectors"] + o["ed25519_negative_vectors"]:
        exp = {"valid": v["expected_valid"]}
        add(oid, f"{v['id']}/verify", exp, judge_equal(exp), ["valid"], {"python": guard(lambda: {
            "valid": core.ed25519_verify(bytes.fromhex(v["public_key_hex"]), bytes.fromhex(v["message_hex"]),
                                         bytes.fromhex(v["signature_hex"])) is True})})
    for v in o["sha256_vectors"]:
        # The Python engine hashes with hashlib.sha256 (vericull.core has no SHA-256 of its own).
        exp = {"sha256_hex": v["expected_sha256_hex"]}
        add(oid, f"{v['id']}/sha256", exp, judge_equal(exp), ["sha256_hex"],
            {"python": guard(lambda: {"sha256_hex": core.hashlib.sha256(v["message_utf8"].encode("utf-8")).hexdigest()})})

    # O2: only the Wilson bounds and the quorum are compared.
    oid = ORACLE_IDS[1]
    o = by[oid]
    tol = float(o["parameters"]["tolerance_f32_abs"])
    for c in o["cases"]:
        def py_wilson() -> dict[str, Any]:
            lo, hi = core.compute_wilson_ci95_raw(c["passes"], c["attempts"])
            a = core.adjudicate_record(wilson_record(c), NEUTRAL_MODEL, [])
            return {"quorum": a["repro_quorum_met"] is True, "lower": f32_val(lo), "upper": f32_val(hi),
                    "lower_bits": f32_bits(lo), "upper_bits": f32_bits(hi)}
        exp = {"quorum": c["expected_quorum"], "exact_lower": c["exact_lower"], "exact_upper": c["exact_upper"],
               "tolerance_abs": tol}
        add(oid, c["id"], exp, judge_wilson(c, tol), ["quorum", "lower_bits", "upper_bits"],
            {"native": guard(lambda: native.wilson(c)), "python": guard(py_wilson)})

    # O3
    oid = ORACLE_IDS[2]
    o = by[oid]
    for v in o["fnv1a64_identifier_vectors"]:
        exp = {"hashes": [v["expected_hex"]]}
        add(oid, v["id"], exp, judge_equal(exp), ["hashes"],
            {"python": guard(lambda: {"hashes": list(core.tokenize_identifier_hashes(v["identifier"]))})})
    for v in o["splitmix64_vectors"]:
        # vc_mix64 is not exported by verifier-core.js or the native ABI; both are covered by the seal case.
        exp = {"mix_hex": v["expected_hex"]}
        add(oid, v["id"], exp, judge_equal(exp), ["mix_hex"],
            {"python": guard(lambda: {"mix_hex": f"0x{core.vc_mix64(int(v['input_hex'], 16)):016x}"})}, js_capable=False)
    e = o["end_to_end_seal_case"]
    exp = {"sweep_digest_hex": e["expected_sweep_digest_hex"], "provenance_seal_hash": e["expected_provenance_seal_hash"],
           "best_pattern_index": e["expected_best_pattern_index"], "best_pattern_overlap": e["expected_best_pattern_overlap"]}

    def py_seal() -> dict[str, Any]:
        a = core.adjudicate_record(e["record"], e["router_model"], e["pattern_catalog"])
        return {k: a[k] for k in exp}
    add(oid, e["id"], exp, judge_equal(exp), list(exp), {"native": guard(lambda: native.seal(e)), "python": guard(py_seal)})

    # O4
    oid = ORACLE_IDS[3]
    o = by[oid]
    for c in o["cases"]:
        def py_gbdt() -> dict[str, Any]:
            r = core.eval_gbdt(c["trees"], float(c["base_score_logit"]), [0.0] * NFEAT)
            return {"action": r["router_action"], "prob": f32_val(r["tp_probability_raw"]),
                    "prob_bits": f32_bits(r["tp_probability_raw"])}
        exp = {"action": c["expected_action"], "prob_approx": c["expected_prob_approx"], "tolerance_abs": tol}
        add(oid, c["id"], exp, judge_gbdt(c, tol), ["action", "prob_bits"],
            {"native": guard(lambda: native.gbdt(c)), "python": guard(py_gbdt)})

    # O5: lexer cases compare only claim satisfaction and comment shadows.
    oid = ORACLE_IDS[4]
    o = by[oid]
    for c in o["sarif_cases"]:
        exp = {"outcome": c["expected_outcome"]}
        if c["expected_outcome"] == "ACCEPT":
            exp.update({"candidate_count": c["expected_candidate_count"], "severity": c["expected_severity"]})
        add(oid, c["id"], exp, judge_sarif(c), ["outcome", "candidate_count", "severities"],
            {"python": guard(lambda: sarif_python(cli, c["sarif"]))})
    for c in o["lexer_cases"]:
        def py_lexer() -> dict[str, Any]:
            r = core.sweep_needles_aho_corasick(c["source"], c["claims"], int(c["lang"]))
            offs = [int(x) for x in r["comment_shadow_offsets"]]
            return {"satisfied": [b is True for b in r["claim_satisfied"]], "shadowed": [x >= 0 for x in offs],
                    "shadow_offsets": offs}
        exp = {"satisfied": c["expected_satisfied"], "shadowed": c["expected_shadowed"]}
        add(oid, c["id"], exp, judge_equal(exp), ["satisfied", "shadowed", "shadow_offsets"],
            {"native": guard(lambda: native.lexer(c)), "python": guard(py_lexer)})

    # O6: micro-dollar integers are compared as decimal strings (JS BigInt has no JSON form).
    oid = ORACLE_IDS[5]
    o = by[oid]
    for c in o["unit_cases"]:
        def py_units() -> dict[str, Any]:
            m = suite.audit_amount_micro_units(c["amount"])
            return {"micro_units": None if m is None else str(m)}
        want = c["expected_micro_units"]
        exp = {"micro_units": None if want is None else str(want)}
        add(oid, c["id"], exp, judge_equal(exp), ["micro_units"], {"python": guard(py_units)})
    for c in o["audit_gate_cases"]:
        exp = {"audit_label": c["expected_audit_label"]}
        add(oid, c["id"], exp, judge_equal(exp), ["audit_label"],
            {"python": guard(lambda: {"audit_label": suite.run_audit_gate(audit_payload(c))["events"][0]["audit_label"]})})
    return out


def norm(v: Any) -> Any:
    """JSON round trip, so that 1 and 1.0 or a tuple and a list from different runtimes compare equal."""
    return json.loads(json.dumps(v, sort_keys=True))


def expectation_basis_for(oid: str, cid: str) -> str:
    """M-04: Distinguish published external standard vectors, formula-derived + internal policy checks,
    and internal Vericull specification contracts on every individual check."""
    if oid == "O1_RFC8032_ED25519_AND_FIPS180_4":
        return "published_standard_vector"
    if oid == "O2_WILSON_95_BOUNDARY_TABLE":
        return "formula_derived_plus_internal_policy"
    if oid == "O3_FNV1A64_AND_SPLITMIX64_SEAL":
        if cid == "O3/FNV1A64-FOOBAR":
            return "published_standard_vector"
        if cid == "O3/O3-E2E-FNV-SPLITMIX":
            return "formula_derived_plus_internal_policy"
        return "formula_derived"
    if oid == "O4_GBDT_ACTION_THRESHOLDS":
        return "internal_specification_contract"
    if oid == "O5_SARIF210_AND_LANG_LEXER_SPEC":
        return "published_standard_vector" if cid.startswith("O5/SARIF-") else "formula_derived"
    return "internal_specification_contract"


def summarize(ds: dict[str, Any], checks: dict[str, list[dict[str, Any]]]) -> list[dict[str, Any]]:
    by = {o["id"]: o for o in ds["oracles"]}
    rows = []
    for oid in ORACLE_IDS:
        o = by[oid]
        crow, passed, divergent, failed = [], 0, [], []
        runtimes_seen: list[str] = []
        basis_set: set[str] = set()
        for ch in checks[oid]:
            per_rt, ok_all, projections = {}, True, []
            for rt in ("native", "python", "js"):
                if rt not in ch["observed"]:
                    continue
                if rt not in runtimes_seen:
                    runtimes_seen.append(rt)
                obs = norm(ch["observed"][rt])
                bad = ch["judge"](obs)
                per_rt[rt] = {"observed": obs, "pass": not bad, "mismatched_fields": bad}
                ok_all = ok_all and not bad
                projections.append(norm({k: obs.get(k) for k in ch["parity_keys"]} if "error" not in obs else obs))
            parity_ok = all(p == projections[0] for p in projections[1:])
            if ok_all:
                passed += 1
            else:
                failed.append(ch["id"])
            if not parity_ok:
                divergent.append(ch["id"])
            basis = expectation_basis_for(oid, ch["id"])
            basis_set.add(basis)
            crow.append({"id": ch["id"], "expectation_basis": basis, "expected": ch["expected"],
                         "runtimes": per_rt, "pass": ok_all, "parity_ok": parity_ok})
        status = "PASS" if passed == len(crow) and not divergent else "FAIL"
        rows.append({
            "id": oid, "title": o["title"], "source_type": o["source_type"],
            "expectation_bases": sorted(basis_set),
            "citation_doc_ids": [c["doc_id"] for c in o.get("citations", [])],
            "declared_runtimes": o["runtimes"], "evaluated_runtimes": [r for r in ("native", "python", "js") if r in runtimes_seen],
            "status": status, "checks_total": len(crow), "checks_passed": passed, "failed_check_ids": failed,
            "divergences": len(divergent), "divergent_check_ids": divergent, "checks": crow})
    return rows


def hygiene_errors(text: str) -> list[str]:
    decoded = json.dumps(json.loads(text), ensure_ascii=False)
    errs = [f"forbidden path mark {m}" for m in FORBIDDEN_PATH_MARKS if m in decoded]
    errs += [f"forbidden dash U+{ord(d):04X}" for d in FORBIDDEN_DASHES if d in decoded or d in text]
    return errs


def tracked_library(repo_root: Path) -> Path | None:
    """The checked-in macOS library, only when its SHA-256 is the one pinned in binary-facts.json."""
    lib, facts = repo_root / TRACKED_LIB_REL, repo_root / BINARY_FACTS_REL
    if platform.system() != "Darwin" or not lib.is_file() or not facts.is_file():
        return None
    pinned = json.loads(facts.read_text(encoding="utf-8"))["targets"][0]["binary"]["sha256"]
    if sha256_bytes(lib.read_bytes()) != pinned:
        raise OracleError("public/audit/libvericull_core.dylib does not match the SHA-256 pinned in binary-facts.json")
    return lib


def build_library(repo_root: Path, out_dir: Path) -> Path:
    """Portable build of the tree's own native source. -ffp-contract=off (as in native/Makefile)
    keeps binary32 arithmetic unfused, so the result is comparable bit for bit with Python and JS."""
    out = out_dir / ("libvericull_core.dylib" if platform.system() == "Darwin" else "libvericull_core.so")
    cmd = ["c++", "-std=c++17", "-O2", "-ffp-contract=off", "-shared", "-fPIC", f"-I{repo_root / 'include'}",
           str(repo_root / SOURCE_REL), "-o", str(out)]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise OracleError("native build failed: " + proc.stderr[-600:])
    return out


def load_engines(repo_root: Path) -> tuple[Any, Any, Any]:
    """Imports vericull from repo_root only. A package already imported from another tree, or one
    that resolves outside repo_root, is an error: a mutated clone must never be judged with the
    engine of the tree this script was copied from."""
    for name in [n for n in sys.modules if n == "vericull" or n.startswith("vericull.")]:
        del sys.modules[name]
    sys.path.insert(0, str(repo_root))
    mods = [importlib.import_module(f"vericull.{m}") for m in ("core", "cli", "suite")]
    for m in mods:
        if repo_root not in Path(m.__file__).resolve().parents:
            raise OracleError(f"{m.__name__} was loaded from outside --repo-root")
    return mods[0], mods[1], mods[2]


def evaluate(repo_root: Path, native_lib: Path | None, skip_js: bool) -> dict[str, Any]:
    ds_bytes = (repo_root / DATASET_REL).read_bytes()
    ds_sha = sha256_bytes(ds_bytes)
    if ds_sha != DATASET_SHA256:
        raise OracleError("the oracle dataset does not match its pre-committed SHA-256")
    ds = json.loads(ds_bytes.decode("utf-8"))
    if ds.get("schema") != DATASET_SCHEMA or [o["id"] for o in ds["oracles"]] != ORACLE_IDS:
        raise OracleError("the oracle dataset schema or oracle list is not the pre-committed one")
    core, cli, suite = load_engines(repo_root)
    with tempfile.TemporaryDirectory(prefix="vc-oracles-") as tmp:
        if native_lib is not None:
            lib_path, origin = native_lib, "caller_supplied"
        else:
            lib_path = tracked_library(repo_root)
            origin = "tracked_binary_pinned_in_binary_facts"
            if lib_path is None:
                lib_path, origin = build_library(repo_root, Path(tmp)), "fresh_build_from_tree_source"
        lib_sha = sha256_bytes(Path(lib_path).read_bytes())
        native = Native(load_native(Path(lib_path)), core)
        js = None if skip_js else run_js(repo_root)[1]
        rows = summarize(ds, build_checks(ds, core, cli, suite, native, js))
    passed = sum(1 for r in rows if r["status"] == "PASS")
    basis_counts: dict[str, int] = {}
    for r in rows:
        for ch in r["checks"]:
            b = ch["expectation_basis"]
            basis_counts[b] = basis_counts.get(b, 0) + 1
    return {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "what_this_is": ("Result of running the native C++17, Python and JavaScript engines against 6 reference "
                         "oracle suites (57 checks) combining published standard vectors, formula-derived "
                         "reference values paired with internal Vericull policies, and internal Vericull "
                         "specification contracts (O4 router thresholds and O6 N8 micro-dollar rules). Passing "
                         "verifies engine fidelity to these checks, not external standard certification."),
        "precommit_git_sha": PRECOMMIT_GIT_SHA,
        "dataset": {"path": DATASET_REL, "schema": ds["schema"], "sha256": ds_sha},
        "dataset_sha256": ds_sha,
        "abi_version": 402,
        "native_source_sha256": sha256_bytes((repo_root / HEADER_REL).read_bytes() + b"\n" + (repo_root / SOURCE_REL).read_bytes()),
        "native_source_sha256_formula": 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)',
        "native_library": {"origin": origin, "sha256": lib_sha},
        "runtimes_evaluated": ["native", "python"] + ([] if skip_js else ["js"]),
        "js_runtime_included": not skip_js,
        "oracles_passed": passed,
        "oracles_total": len(rows),
        "checks_passed": sum(r["checks_passed"] for r in rows),
        "checks_total": sum(r["checks_total"] for r in rows),
        "expectation_basis_counts": dict(sorted(basis_counts.items())),
        "total_divergences": sum(r["divergences"] for r in rows),
        "oracle_status": {r["id"]: r["status"] for r in rows},
        "oracles": rows,
        "provenance": {"data_class": "S-PUB", "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
                       "field_exploit_execution": 0, "composite_score": "none", "human_auditor_decision": None,
                       "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT"},
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "composite_score": "none",
        "human_auditor_decision": None,
        "manifesto_anchor": ds["manifesto_anchor"],
        "limits": [
            "Reference vectors are a finite sample of each standard, not a proof of conformance.",
            "SHA-256 in the Python runtime is hashlib; vc_mix64 has no direct JS or native export and is covered there by the end-to-end seal case.",
            "The native ABI has no feature extractor; native adjudication calls take the VCSF-36 vector from the Python extractor of the same tree.",
            "A pass is a record of this run. The decision belongs to the human auditor.",
        ],
    }


def comparable(report: dict[str, Any]) -> dict[str, Any]:
    """The native library hash depends on the platform build; everything else must be identical."""
    return norm({k: v for k, v in report.items() if k != "native_library"})


def render(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Run the external security reference oracles O1..O6.")
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    ap.add_argument("--native-lib", type=Path, default=None)
    ap.add_argument("--skip-js", action="store_true")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    repo_root = args.repo_root.resolve()
    out = args.out if args.out is not None else repo_root / REPORT_REL
    say = (lambda *_a: None) if args.quiet else (lambda *a: print(*a))
    try:
        report = evaluate(repo_root, args.native_lib.resolve() if args.native_lib else None, args.skip_js)
    except OracleError as exc:
        print(f"external oracles: ERROR: {exc}", file=sys.stderr)
        return 2
    for r in report["oracles"]:
        say(f"{r['status']}  {r['id']}  checks {r['checks_passed']}/{r['checks_total']}  divergences {r['divergences']}")
    all_ok = report["oracles_passed"] == report["oracles_total"] and report["total_divergences"] == 0
    text = render(report)
    errs = hygiene_errors(text)
    if args.verify:
        if not out.is_file():
            errs.append("report file is missing")
        else:
            disk_text = out.read_text(encoding="utf-8")
            errs += hygiene_errors(disk_text)
            disk = json.loads(disk_text)
            if comparable(disk) != comparable(report):
                errs.append("report on disk differs from this run")
            if disk.get("oracles_passed") != 6 or disk.get("oracles_total") != 6 or disk.get("total_divergences") != 0:
                errs.append("report on disk does not record 6 of 6 oracles with 0 divergences")
        if not all_ok:
            errs.append("this run did not pass 6 of 6 oracles with 0 divergences")
        if errs:
            print("external oracles: VERIFY FAILED: " + "; ".join(errs), file=sys.stderr)
            return 1
        say(f"external oracles: verified, {report['oracles_passed']}/{report['oracles_total']} oracles, "
            f"{report['checks_passed']}/{report['checks_total']} checks, 0 divergences, report matches")
        return 0
    if errs:
        print("external oracles: ERROR: " + "; ".join(errs), file=sys.stderr)
        return 2
    if args.out is None and not all_ok:
        # The published report is never overwritten by a failing run; pass --out to keep a failing report.
        print("external oracles: FAILED, the published report was not rewritten", file=sys.stderr)
        return 1
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    say(f"external oracles: {report['oracles_passed']}/{report['oracles_total']} oracles, "
        f"{report['checks_passed']}/{report['checks_total']} checks, {report['total_divergences']} divergences")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
