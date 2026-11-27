#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
tests/run_counterexamples.py - run the counterexample fixture through the Python engine and the
native C ABI and print one JSON result per case (`python3 -I` safe).

Usage:
  python3 -I -B tests/run_counterexamples.py [FIXTURE]
      Collection-only mode (the default, also `--collect`): prints one JSON result per case and exits 0
      whenever the fixture could be run. Exit 0 here says nothing about expected outcomes or native
      participation; a consumer has to compare the results (tests/counterexamples.test.mjs does).
  python3 -I -B tests/run_counterexamples.py --require-native --assert-expected [FIXTURE]
      Gate mode (P3-N9): builds the native library from the current sources in a clean temp
      directory (an existing native/libvericull_core.* is not trusted), runs every case through Python
      and, where the C ABI can express it, through native code (sweeps, ABI-402 issuance adjudications,
      and ABI-401 legacy adjudications), and exits 1 when the library cannot be built or loaded, a case
      errors unexpectedly, an outcome or an expected rejection differs, native and Python disagree, or
      any count differs.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import math
import platform
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from vericull import core, suite  # noqa: E402


class _Claim(ctypes.Structure):
    _fields_ = [
        ("needle", ctypes.c_uint8 * 64),
        ("needle_len", ctypes.c_uint32),
        ("span_start", ctypes.c_uint32),
        ("span_end", ctypes.c_uint32),
        ("must_be_absent", ctypes.c_int32),
        ("lang_hint", ctypes.c_uint32),
        ("magic", ctypes.c_uint32),
    ]


def _load_native() -> ctypes.CDLL | None:
    ext = "dylib" if platform.system() == "Darwin" else "so"
    lib_path = ROOT / "native" / f"libvericull_core.{ext}"
    if not lib_path.exists():
        return None
    lib = ctypes.CDLL(str(lib_path))
    lib.vericull_aho_corasick_sweep.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint32,
        ctypes.POINTER(_Claim),
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.vericull_aho_corasick_sweep.restype = ctypes.c_int32
    return _bind_sweep_ex(lib, required=False)


def _bind_sweep_ex(lib: ctypes.CDLL, required: bool) -> ctypes.CDLL:
    """Bind the ABI-402 sweep (trusted grammar argument, lexer flags). Record mode (lang 7) can only be
    selected this way; claims[0].lang_hint can no longer choose it (N5)."""
    try:
        fn = lib.vericull_aho_corasick_sweep_ex
    except AttributeError:
        if required:
            raise
        return lib
    fn.argtypes = [
        ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32, ctypes.c_uint32,
        ctypes.POINTER(_Claim), ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_int32), ctypes.POINTER(ctypes.c_int32), ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32),
    ]
    fn.restype = ctypes.c_int32
    return lib


def _native_sweep(lib: ctypes.CDLL, source: str, claims: list[dict], lang: object) -> dict:
    buf = core.utf8_bytes(source)
    hay = (ctypes.c_uint8 * max(1, len(buf))).from_buffer_copy(buf or b"\0")
    n = len(claims)
    arr = (_Claim * max(1, n))()
    lang_code = core._resolve_lexer_lang(lang)
    has_ex = hasattr(lib, "vericull_aho_corasick_sweep_ex") and lib.vericull_aho_corasick_sweep_ex.argtypes is not None
    for i, cl in enumerate(claims):
        nb = core.utf8_bytes(cl["needle"])
        if len(nb) > 63:
            raise ValueError(f"VC-R01 violation: claim[{i}] needle exceeds 63 bytes")
        ctypes.memset(ctypes.addressof(arr[i].needle), 0, 64)
        if nb:
            ctypes.memmove(ctypes.addressof(arr[i].needle), nb, len(nb))
        raw_mem = ctypes.string_at(ctypes.addressof(arr[i].needle), len(nb))
        assert raw_mem == nb, f"native needle memory mismatch for claim[{i}]: {raw_mem!r} != {nb!r}"
        arr[i].needle_len = len(nb)
        arr[i].span_start = int(cl.get("span_start", 0))
        arr[i].span_end = int(cl.get("span_end", 0))
        arr[i].must_be_absent = int(cl.get("must_be_absent", 0))
        arr[i].lang_hint = 0 if has_ex else (lang_code if i == 0 else 0)
        arr[i].magic = core.VERICULL_NEEDLE_MAGIC
    matched = (ctypes.c_int32 * max(1, n))()
    shadow = (ctypes.c_int32 * max(1, n))()
    failed = ctypes.c_int32(-9)
    digest = ctypes.c_uint64(0)
    flags = ctypes.c_uint32(0)
    if has_ex:
        rc = lib.vericull_aho_corasick_sweep_ex(
            hay, len(buf), lang_code, arr, n, matched, shadow, ctypes.byref(failed), ctypes.byref(digest), ctypes.byref(flags)
        )
    else:
        rc = lib.vericull_aho_corasick_sweep(hay, len(buf), arr, n, matched, shadow, ctypes.byref(failed), ctypes.byref(digest))
    out = {
        "passed_count": rc,
        "failed_index": failed.value,
        "matched_offsets": list(matched)[:n],
        "comment_shadow_offsets": list(shadow)[:n],
        "sweep_digest_hex": f"0x{digest.value:016x}",
    }
    if flags.value & 1:
        out["lexer_ambiguous"] = True
    return out


def _bind_sweep(lib: ctypes.CDLL) -> ctypes.CDLL:
    lib.vericull_aho_corasick_sweep.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint32,
        ctypes.POINTER(_Claim),
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_int32),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.vericull_aho_corasick_sweep.restype = ctypes.c_int32
    return lib


def _build_native_clean() -> ctypes.CDLL:
    """Gate mode: compile the library from the current sources in a clean temp directory."""
    from tools.make_dossiers import CPP_PATH, HEADER_PATH, MAKEFILE_PATH, bind_adjudicate, build_native_library_clean

    lib, _, _ = build_native_library_clean(HEADER_PATH.read_bytes(), CPP_PATH.read_bytes(), MAKEFILE_PATH.read_bytes())
    return _bind_sweep_ex(_bind_sweep(bind_adjudicate(lib)), required=True)


# Record fields the ABI-401 adjudication entry cannot carry; such records need the ABI-402 entry.
_ABI402_ONLY_FIELDS = ("s3_passes", "s4_passes", "adjudication_semantics")


def _python_adjudicate_legacy(rec: dict, model: dict) -> dict:
    """Python adjudication under the ABI-401 (legacy aggregate S4) semantics, for native parity."""
    import inspect

    params = inspect.signature(core.adjudicate_record).parameters
    kwargs = {"legacy_aggregate_s4": True} if "legacy_aggregate_s4" in params else {}
    return core.adjudicate_record(rec, model["router_model"], model["pattern_catalog"], **kwargs)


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


def _prepare_native_adjudicate_inputs(rec: dict, model: dict):
    from tools.make_dossiers import (
        CVericullClaim,
        CVericullGBDTTree,
        CVericullPatternItem,
    )

    router = model["router_model"]
    catalog = model["pattern_catalog"]
    claims = core.record_claims(rec)
    file_path = core.opt_text(rec.get("file_path"), "file_path")
    vuln_class = core.opt_text(rec.get("vuln_class"), "vuln_class")
    source = core.opt_text(rec.get("source_snippet"), "source_snippet")
    lang_code = core.infer_lang_code(file_path, rec.get("language"))
    sw = core.sweep_needles_aho_corasick(source, claims, lang_code)
    feats = core.extract_features_36(rec, sw)
    passes, attempts = core.require_trial_counts(rec)

    trees = router["trees"]
    c_trees = (CVericullGBDTTree * len(trees))()
    for t_i, tr in enumerate(trees):
        c_trees[t_i].num_nodes = len(tr["lc"])
        for k in range(len(tr["lc"])):
            c_trees[t_i].split_indices[k] = int(tr["si"][k])
            c_trees[t_i].split_conditions[k] = float(tr["sc"][k])
            c_trees[t_i].left_children[k] = int(tr["lc"][k])
            c_trees[t_i].right_children[k] = int(tr["rc"][k])
            c_trees[t_i].base_weights[k] = float(tr["bw"][k])
    c_patterns = (CVericullPatternItem * max(1, len(catalog)))()
    for p_i, pat in enumerate(catalog):
        c_patterns[p_i].scope = int(pat["scope"])
        c_patterns[p_i].cwe_id = int(pat["cwe_id"])
        c_patterns[p_i].token_count = int(pat["token_count"])
        toks = pat["token_hashes_hex"][:32]
        c_patterns[p_i].num_tokens = len(toks)
        for k, hx in enumerate(toks):
            c_patterns[p_i].tokens[k] = int(hx, 16)

    hay = core.utf8_bytes(source)
    hay_buf = (ctypes.c_uint8 * max(1, len(hay))).from_buffer_copy(hay or b"\0")
    n = len(claims)
    c_claims = (CVericullClaim * max(1, n))()
    for i, cl in enumerate(claims):
        nb = core.utf8_bytes(cl["needle"])
        if not 1 <= len(nb) <= 63:
            raise ValueError(f"VC-R01 violation: claim[{i}] needle must be 1..63 UTF-8 bytes")
        ctypes.memset(ctypes.addressof(c_claims[i].needle), 0, 64)
        ctypes.memmove(ctypes.addressof(c_claims[i].needle), nb, len(nb))
        c_claims[i].needle_len = len(nb)
        c_claims[i].span_start = int(cl.get("span_start", 0))
        c_claims[i].span_end = int(cl.get("span_end", 0))
        c_claims[i].must_be_absent = int(cl.get("must_be_absent", 0))
        c_claims[i].lang_hint = lang_code if i == 0 else 0
        c_claims[i].magic = core.VERICULL_NEEDLE_MAGIC
    c_feats = (ctypes.c_float * core.VERICULL_NUM_FEATURES)(*feats)
    q = core.utf8_bytes(f"{file_path} {vuln_class} {source} " + " ".join(str(c.get("needle", "")) for c in claims))
    q_buf = (ctypes.c_uint8 * max(1, len(q))).from_buffer_copy(q or b"\0")
    return (
        hay, hay_buf, lang_code, c_claims, n, c_trees, len(trees), float(router["base_score_logit"]),
        c_feats, q, q_buf, core.extract_cwe_id(vuln_class), c_patterns, len(catalog), passes, attempts,
    )


def _format_native_report(rep, n: int) -> dict:
    from tools.make_dossiers import native_report_fields

    raw = native_report_fields(rep, n)
    return {
        "verdict_code": core.VERDICT_CODES[raw["verdict_state"]],
        "action_code": core.ACTION_CODES[raw["router_action"]],
        "tp_probability": core.round_half_up(float(rep.tp_probability), 4),
        "highest_stage": raw["highest_stage"],
        "repro_quorum_met": raw["repro_quorum_met"],
        "wilson_ci95": [core.round_half_up(float(rep.wilson_ci95_lower), 4), core.round_half_up(float(rep.wilson_ci95_upper), 4)],
        "matched_offsets": raw["matched_offsets"],
        "provenance_seal_hash": raw["provenance_seal_hash"],
    }


def _native_adjudicate(lib: ctypes.CDLL, rec: dict, model: dict) -> dict:
    """Run one record through the ABI-401 `vericull_adjudicate` entry and return its rounded fields."""
    from tools.make_dossiers import CVericullReport

    (
        hay, hay_buf, _lang_code, c_claims, n, c_trees, n_trees, base_logit,
        c_feats, q, q_buf, cwe_id, c_patterns, n_patterns, passes, attempts,
    ) = _prepare_native_adjudicate_inputs(rec, model)
    rep = CVericullReport()
    rc = lib.vericull_adjudicate(
        hay_buf, len(hay), c_claims, n, c_trees, n_trees, ctypes.c_float(base_logit),
        c_feats, core.VERICULL_NUM_FEATURES, q_buf, len(q), cwe_id, c_patterns,
        n_patterns, passes, attempts, int(core.require_static_invariant_flag(rec)), int(core.require_stage_mask(rec)),
        ctypes.byref(rep),
    )
    if rc < 0 or rep.magic != core.VERICULL_VERDICT_MAGIC:
        return {"native_rc": int(rc)}
    return _format_native_report(rep, n)


def _native_adjudicate_402(lib: ctypes.CDLL, rec: dict, model: dict) -> dict:
    """Run one record through the ABI-402 `vericull_adjudicate_402` issuance entry."""
    from tools.make_dossiers import CVericullReport402, CVericullStageEvidence

    if not hasattr(lib, "vericull_adjudicate_402"):
        raise RuntimeError("native library lacks ABI-402 vericull_adjudicate_402 symbol")
    (
        hay, hay_buf, lang_code, c_claims, n, c_trees, n_trees, base_logit,
        c_feats, q, q_buf, cwe_id, c_patterns, n_patterns, passes, attempts,
    ) = _prepare_native_adjudicate_inputs(rec, model)
    for i in range(n):
        c_claims[i].lang_hint = 0
    raw_s3 = rec.get("s3_passes")
    raw_s4 = rec.get("s4_passes")
    s3_passes = 0 if raw_s3 is None else core.require_nonneg_int(raw_s3, "s3_passes", 100000)
    s4_passes = 0 if raw_s4 is None else core.require_nonneg_int(raw_s4, "s4_passes", 100000)
    ev = CVericullStageEvidence(
        repro_passes=passes,
        repro_attempts=attempts,
        s3_passes=s3_passes,
        s4_passes=s4_passes,
        has_s3_passes=1 if raw_s3 is not None else 0,
        has_s4_passes=1 if raw_s4 is not None else 0,
        has_static_invariant=int(core.require_static_invariant_flag(rec)),
        stage_mask=int(core.require_stage_mask(rec)),
        flags=0,
    )
    rep = CVericullReport402()
    rc = lib.vericull_adjudicate_402(
        hay_buf, len(hay), lang_code, c_claims, n, c_trees, n_trees, ctypes.c_float(base_logit),
        c_feats, core.VERICULL_NUM_FEATURES, q_buf, len(q), cwe_id, c_patterns,
        n_patterns, ctypes.byref(ev), ctypes.byref(rep),
    )
    if rc < 0 or rep.base.magic != core.VERICULL_VERDICT_MAGIC:
        return {"native_rc": int(rc)}
    return _format_native_report(rep.base, n)


ADJ_KEYS = ("verdict_code", "action_code", "tp_probability", "highest_stage", "repro_quorum_met", "wilson_ci95", "matched_offsets", "provenance_seal_hash")


def run_cases(cases: list[dict], model: dict, lib: ctypes.CDLL | None, native_adjudicate: bool = False) -> list[dict]:
    out = []
    for case in cases:
        kind = case["kind"]
        res: dict = {}
        try:
            if kind == "sweep":
                sw = core.sweep_needles_aho_corasick(case["source"], case["claims"], case.get("lang", 0))
                res = {k: sw[k] for k in ("passed_count", "failed_index", "matched_offsets", "comment_shadow_offsets", "sweep_digest_hex")}
                if lib is not None and case.get("native", True):
                    res["native"] = _native_sweep(lib, case["source"], case["claims"], case.get("lang", 0))
            elif kind == "adjudicate":
                adj = core.adjudicate_record(case["rec"], model["router_model"], model["pattern_catalog"])
                res = {k: adj[k] for k in ADJ_KEYS}
                rec = case["rec"]
                if native_adjudicate and lib is not None and case.get("native", True) and isinstance(rec, dict):
                    adj_entry: dict[str, Any] = {
                        "native_402": _native_adjudicate_402(lib, rec, model),
                    }
                    if not any(f in rec for f in _ABI402_ONLY_FIELDS):
                        legacy = _python_adjudicate_legacy(rec, model)
                        adj_entry["native"] = _native_adjudicate(lib, rec, model)
                        adj_entry["python_legacy_aggregate"] = {k: legacy[k] for k in ADJ_KEYS}
                    res["native_adjudication"] = adj_entry
            elif kind == "suite":
                svc = case["service"]
                pl = case["payload"]
                if svc == "audit":
                    body = suite.run_audit_gate(pl)
                elif svc == "arena":
                    body = suite.run_redteam_arena(pl)
                elif svc == "rtl-prove":
                    body = suite.run_rtl_prover(pl)
                elif svc == "route-budget":
                    body = suite.run_cost_router(pl, model["router_model"], model["pattern_catalog"])
                elif svc == "memory-promote":
                    body = suite.run_memory_promoter(pl)
                else:
                    raise ValueError(f"unknown service {svc}")
                # The pinned fixture digests are legacy v4 result digests (service + result).
                res = {"receipt_sha256": suite.legacy_suite_receipt_sha256(svc, body), "result": body}
            elif kind == "canon":
                canon = core.canonical_json(case["value"])
                res = {"canon_sha256": hashlib.sha256(core.utf8_bytes(canon)).hexdigest()}
            else:
                raise ValueError(f"unknown kind {kind}")
        except Exception as exc:  # noqa: BLE001 - every rejection is reported, never swallowed
            res = {"error": str(exc)}
        out.append(res)
    return out


EXPECTED_DEFAULT_COUNTS = {
    "cases": 92,
    "adjudicate_cases_total": 16,
    "expected_rejections": 21,
    "adjudicate_expected_rejections": 7,
    "native_sweeps_required": 34,
    "native_adjudications_required": 9,
    "native_adjudications_402_matched": 9,
    "native_legacy_adjudications_matched": 7,
}


def gate_failures(
    cases: list[dict],
    results: list[dict],
    *,
    expected_counts: dict[str, int] | None = None,
) -> tuple[list[str], dict]:
    """Every way the gate fails (P3-N9). Returns (failures, counts)."""
    failures: list[str] = []
    counts = {
        "cases": len(cases),
        "results": len(results),
        "adjudicate_cases_total": 0,
        "python_matched": 0,
        "expected_rejections": 0,
        "adjudicate_expected_rejections": 0,
        "native_sweeps_required": 0,
        "native_sweeps_matched": 0,
        "native_adjudications_required": 0,
        "native_adjudications_matched": 0,
        "native_adjudications_402_matched": 0,
        "native_legacy_adjudications_matched": 0,
    }
    if len(results) != len(cases):
        failures.append(f"result count {len(results)} != case count {len(cases)}")
    for case, res in zip(cases, results):
        cid = case.get("id", "?")
        expect = case.get("expect")
        native = res.get("native")
        native_adj = res.get("native_adjudication")
        py = {k: v for k, v in res.items() if k not in ("native", "native_adjudication")}
        if case.get("kind") == "adjudicate":
            counts["adjudicate_cases_total"] += 1
        if not isinstance(expect, dict):
            failures.append(f"{cid}: fixture case has no expect object")
            continue
        if _strict_json_equal(py, expect):
            counts["python_matched"] += 1
            if "error" in expect:
                counts["expected_rejections"] += 1
                if case.get("kind") == "adjudicate":
                    counts["adjudicate_expected_rejections"] += 1
        elif "error" in expect and "error" not in py:
            failures.append(f"{cid}: expected rejection {expect['error']!r} but the case was accepted")
        elif "error" in py and "error" not in expect:
            failures.append(f"{cid}: unexpected error {py['error']!r}")
        else:
            failures.append(f"{cid}: python outcome differs from expect")
        wants_native = case.get("native", True) and "error" not in expect
        if case.get("kind") == "sweep" and wants_native:
            counts["native_sweeps_required"] += 1
            if not isinstance(native, dict):
                failures.append(f"{cid}: native sweep result missing")
            elif any(k not in native or not _strict_json_equal(native[k], expect[k]) for k in expect):
                failures.append(f"{cid}: native sweep differs from expect")
            else:
                counts["native_sweeps_matched"] += 1
        if case.get("kind") == "adjudicate" and wants_native:
            counts["native_adjudications_required"] += 1
            has_402 = isinstance(native_adj, dict) and isinstance(native_adj.get("native_402"), dict)
            has_legacy = isinstance(native_adj, dict) and isinstance(native_adj.get("native"), dict)
            if not has_402 and not has_legacy:
                failures.append(f"{cid}: native adjudication result missing")
            else:
                case_ok = True
                if has_402:
                    if not _strict_json_equal(native_adj["native_402"], expect):
                        failures.append(f"{cid}: native adjudication differs from expect (ABI-402 issuance semantics)")
                        case_ok = False
                    else:
                        counts["native_adjudications_402_matched"] += 1
                if has_legacy:
                    if not _strict_json_equal(native_adj["native"], native_adj.get("python_legacy_aggregate")):
                        failures.append(f"{cid}: native adjudication differs from python (ABI-401 aggregate semantics)")
                        case_ok = False
                    elif has_402 and not _strict_json_equal(native_adj["native"], expect):
                        failures.append(f"{cid}: native adjudication differs from pinned expect (ABI-401 legacy semantics)")
                        case_ok = False
                    else:
                        counts["native_legacy_adjudications_matched"] += 1
                if case_ok:
                    counts["native_adjudications_matched"] += 1
    if counts["native_sweeps_required"] == 0:
        failures.append("no native sweep was required: the fixture cannot show native participation")
    if counts["native_sweeps_matched"] != counts["native_sweeps_required"]:
        failures.append(f"native sweeps matched {counts['native_sweeps_matched']} of {counts['native_sweeps_required']}")
    if counts["native_adjudications_matched"] != counts["native_adjudications_required"]:
        failures.append(
            f"native adjudications matched {counts['native_adjudications_matched']} of {counts['native_adjudications_required']}"
        )
    if counts["python_matched"] != counts["cases"]:
        failures.append(f"python matched {counts['python_matched']} of {counts['cases']} expected outcomes")
    if expected_counts is not None:
        for key, want in expected_counts.items():
            got = counts.get(key)
            if got != want:
                failures.append(f"default fixture count mismatch for {key}: got {got}, expected {want}")
    return failures, counts


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    flags = {a for a in argv if a.startswith("--")}
    unknown = flags - {"--collect", "--require-native", "--assert-expected"}
    positional = [a for a in argv if not a.startswith("--")]
    gate = "--require-native" in flags or "--assert-expected" in flags
    if unknown or len(positional) > 1 or ("--collect" in flags and gate) or (gate and flags & {"--require-native", "--assert-expected"} != {"--require-native", "--assert-expected"}):
        print(__doc__, file=sys.stderr)
        print("gate mode needs both --require-native and --assert-expected; --collect cannot be combined with them", file=sys.stderr)
        return 2
    default_fixture = ROOT / "tests" / "fixtures" / "counterexamples-20261113.json"
    fixture_path = Path(positional[0]) if positional else default_fixture
    cases = json.loads(fixture_path.read_text(encoding="utf-8"))["cases"]
    model = json.loads((ROOT / "public" / "data" / "forensic-dossiers.json").read_text(encoding="utf-8"))
    if not gate:
        print(json.dumps(run_cases(cases, model, _load_native())))
        return 0
    try:
        lib = _build_native_clean()
    except Exception as exc:  # noqa: BLE001 - reported, and the gate fails
        print(json.dumps({"mode": "gate", "passed": False, "failures": [f"native library unavailable: {exc}"]}))
        return 1
    results = run_cases(cases, model, lib, native_adjudicate=True)
    is_default = fixture_path.resolve() == default_fixture.resolve()
    failures, counts = gate_failures(cases, results, expected_counts=EXPECTED_DEFAULT_COUNTS if is_default else None)
    print(json.dumps({"mode": "gate", "passed": not failures, "counts": counts, "failures": failures}, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
