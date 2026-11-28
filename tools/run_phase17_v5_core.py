#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 17: ABI 500 (v5) core verifier. Runs six checks across the C11 library, the Python port
and the JavaScript port and records them in public/audit/phase17-v5-core-report.json.

  python3 -I tools/run_phase17_v5_core.py [--write] [--verify] [--run-cbmc]

--write stores the report; --verify recomputes everything and requires the stored report to be
equal outside its `environment` block (tool versions and linked libraries differ per machine).
Any failed check raises Phase17Error: there is no partial report. Checks 4-6 live in
tools/phase17_v5_checks.py; the JavaScript side is tools/eval_phase17_v5_js.mjs."""

from __future__ import annotations

import argparse
import ctypes
from fractions import Fraction
import json
import math
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))  # sibling module, also under `python3 -I`
from phase17_v5_checks import ROOT, Phase17Error, check_formal, check_lim12, check_receipts, check_wasm, need, run, sha  # noqa: E402

from vericull import core as K, core_v5 as V, core_v5_adjudicate as A  # noqa: E402

REPORT = ROOT / "public" / "audit" / "phase17-v5-core-report.json"
CORPUS = "corpus/adversarial-redteam-512.v1.json"
HALF, Z2 = Fraction(1, 2), Fraction(1959964**2, 10**12)
REFUSED = (ValueError, TypeError, KeyError, IndexError, OverflowError)


def check_native(env: dict) -> dict:
    digest = V.v5_native_source_sha256(ROOT)
    pinned = re.findall(r'export const NATIVE_V5_SOURCE_SHA256 = "([0-9a-f]{64})";',
                        (ROOT / "public/scripts/verifier-core-v5-receipt.js").read_text(encoding="utf-8"))
    need(pinned == [digest], f"NATIVE_V5_SOURCE_SHA256 in verifier-core-v5-receipt.js is {pinned}, the source tree is {digest}")
    files = [ROOT / "include/vericull_core_v5.h", ROOT / "native/vericull_core_v5.c", *sorted((ROOT / "native").glob("vericull_v5_*.inc"))]
    darwin = sys.platform == "darwin"
    lib = ROOT / "native" / f"libvericull_core_v5.{'dylib' if darwin else 'so'}"
    proc = run(["otool", "-L", str(lib)] if darwin else ["ldd", str(lib)])
    need(proc.returncode == 0, f"cannot list the libraries linked by {lib.name}: {proc.stderr.strip()}")
    deps = sorted({ln.split()[0].rsplit("/", 1)[-1] for ln in proc.stdout.splitlines()[1 if darwin else 0:] if ln.strip()})
    need(bool(deps), f"no linked library was listed for {lib.name}")
    bad = [d for d in deps if d.startswith(("libc++", "libstdc++", "libm."))]
    need(not bad, f"{lib.name} links {bad}")
    env["native_library"], env["linked_libraries"] = lib.name, deps
    return {"native_v5_source_sha256": digest, "js_pinned_constant_matches": True,
            "sources": {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in files},
            "forbidden_runtime_libraries_linked": bad, "abi_version_reported_by_library": V.load_native_v5(lib).vericull_v5_abi_version()}


def boundary_pairs() -> list[tuple[int, int]]:
    """The 199,994 nearest-boundary (k, n) pairs of Phase 8 for n in 4..100000."""
    pairs = []
    for n in range(4, 100001):
        k = max(1, min(n, int(math.floor(0.5 * (n + 1.959964 * math.sqrt(n))))))
        pairs += [(k, n)] if k == n else [(k, n), (k + 1, n)]
    return pairs


def wilson_fraction(k: int, n: int) -> int:
    """Wilson 95% lower bound >= 1/2 in exact rationals: p > 1/2 and (p-1/2)^2 >= z^2*(p(1-p)/n + z^2/4n^2)."""
    p = Fraction(k, n)
    return int(p > HALF and (p - HALF) ** 2 >= Z2 * (p * (1 - p) / n + Z2 / (4 * n * n)))


def check_wilson(lib, job: dict) -> tuple[dict, list]:
    pairs = boundary_pairs()
    need(len(pairs) == 199994, f"expected 199994 boundary pairs, got {len(pairs)}")
    bad, legacy = [], []
    for k, n in pairs:
        exact = wilson_fraction(k, n)
        if not (lib.vericull_v5_wilson_quorum_exact(k, n) == V.wilson_quorum_exact_500(k, n) == exact):
            bad.append([k, n])
        if (K.compute_wilson_ci95_raw(k, n)[0] >= 0.5) != bool(exact):
            legacy.append([k, n])
    need(not bad, f"C11 / Python / Fraction Wilson quorum disagree on {len(bad)} pairs, first {bad[:3]}")
    legacy_sha = sha(json.dumps(legacy, separators=(",", ":")))
    published = set(re.findall(r'"disagreement_pairs_sha256": "([0-9a-f]{64})"',
                               (ROOT / "public/audit/phase8-minimax-report.json").read_text(encoding="utf-8")))
    need(len(legacy) == 110 and published == {legacy_sha},
         f"legacy binary32 disagreement set ({len(legacy)}, {legacy_sha}) is not the Phase 8 set {published}")
    seen = {tuple(p) for p in legacy}
    sample = legacy + [list(p) for p in pairs[::20] if p not in seen][: 10000 - len(legacy)]
    need(len(sample) == 10000, f"Node sample has {len(sample)} pairs")
    job["wilson_pairs"] = sample
    return {"n_range": [4, 100000], "nearest_boundary_pairs": len(pairs), "runtimes_all_pairs": ["c11_native", "python", "python_fraction_exact"],
            "disagreements": 0, "legacy_binary32_disagreement_pairs": len(legacy), "legacy_pairs_sha256_equals_phase8": legacy_sha,
            "node_sample_pairs": len(sample), "node_sample_includes_all_legacy_pairs": True, "node_sample_disagreements": 0}, sample


def gbdt_logit(inp: dict) -> float:
    feats = [float(v) for v in inp["features"]]
    K.eval_gbdt(inp["trees"], float(inp["base_score_logit"]), feats)  # raises for every model the engine refuses
    acc = K.f32(float(inp["base_score_logit"]))
    for t in inp["trees"]:
        node = 0
        while t["lc"][node] != -1 or t["rc"][node] != -1:
            node = t["lc"][node] if K.f32(feats[t["si"][node]]) < K.f32(float(t["sc"][node])) else t["rc"][node]
        acc = K.f32(acc + K.f32(float(t["bw"][node])))
    return acc


def f32_neighbors(center: float, lo: int, hi: int) -> list[int]:
    b = V._f32_bits(V._to_f32(center))
    ordinal = b if b < 0x80000000 else -(b & 0x7FFFFFFF)
    return [o if o >= 0 else (0x80000000 | -o) for o in range(ordinal + lo, ordinal + hi)]


def check_sigmoid(lib, cases: list, trust: dict, job: dict) -> tuple[dict, dict]:
    corpus_bits, refused, rt0515 = [], 0, None
    for c in (c for c in cases if c["kind"] == "gbdt"):
        try:
            corpus_bits.append(V._f32_bits(gbdt_logit(c["input"])))
            rt0515 = corpus_bits[-1] if c["id"] == "RT-05-15" else rt0515
        except REFUSED:
            refused += 1
        if "calib_expected_logit_f32" in c:
            corpus_bits.append(V._f32_bits(V._to_f32(c["calib_expected_logit_f32"])))
    need(rt0515 is not None, "RT-05-15 produced no logit")
    centers = (-88.0, -0.8472978603872037, -0.34657359027997264, 0.0, 0.34657359027997264, 0.8472978603872037, 17.328679513998632, 88.0)
    boundary = [b for ctr in centers for b in f32_neighbors(ctr, -64, 64)]
    need(len(set(boundary)) == 1024, "boundary logits are not 1,024 distinct binary32 values")
    bits = corpus_bits + boundary
    out, native, python = ctypes.c_uint32(), [], []
    for u in bits:
        x = struct.unpack("<f", struct.pack("<I", u))[0]
        lib.vericull_v5_sigmoid_det_f32(ctypes.c_float(x), ctypes.byref(out))
        native.append(out.value)
        python.append(V.sigmoid_det_f32_500(x)[1])
    need(native == python, f"C11 and Python sigmoid differ on {sum(a != b for a, b in zip(native, python))} logits")
    adj = [{"id": c["id"], "record": c["input"]["record"], "require": req} for c in cases if c["kind"] == "adjudicate" for req in (False, True)]
    py_rep, nat_rep = [], []
    for item in adj:
        for fn, acc in ((A.adjudicate_v5, py_rep), (A.adjudicate_v5_native, nat_rep)):
            try:
                acc.append(K.canonical_json(fn(item["record"], trust["model"], trust["catalog"], model_sha256=trust["model_sha256"],
                                               catalog_sha256=trust["catalog_sha256"], require_signed_witness=item["require"])))
            except ValueError:
                acc.append("REFUSED")
    need(py_rep == nat_rep, f"C11 and Python adjudication differ on {sum(a != b for a, b in zip(py_rep, nat_rep))} of {len(adj)} runs")
    job["logit_bits"] = bits
    job["adjudicate"] = {**trust, "cases": adj}
    res = {"corpus": CORPUS, "corpus_sha256": sha((ROOT / CORPUS).read_bytes()), "corpus_cases": len(cases),
           "corpus_logits_evaluated": len(corpus_bits), "corpus_gbdt_models_refused_by_engine": refused, "boundary_logits": len(boundary),
           "rt_05_15": {"logit_bits": f"0x{rt0515:08x}", "probability_bits": f"0x{python[corpus_bits.index(rt0515)]:08x}"},
           "sigmoid_bit_divergences": 0, "max_ulp": 0, "sigmoid_bits_sha256": sha(json.dumps(python)),
           "adjudication_runs": len(adj), "adjudication_refused_identically": py_rep.count("REFUSED"), "adjudication_divergences": 0,
           "adjudication_reports_sha256": sha("\n".join(py_rep)), "runtimes": ["c11_native", "python", "javascript"]}
    return res, {"sigmoid": python, "adjudicate": py_rep}


def build_report(run_cbmc: bool) -> dict:
    env, job = {"python": sys.version.split()[0], "platform": sys.platform}, {}
    doc = json.loads((ROOT / "public/data/forensic-dossiers.json").read_text(encoding="utf-8"))
    trust = {"model": doc["router_model"], "catalog": doc["pattern_catalog"], "model_sha256": K.model_trees_sha256(doc["router_model"]),
             "catalog_sha256": K.pattern_catalog_sha256(doc["pattern_catalog"])}
    cases = json.loads((ROOT / CORPUS).read_text(encoding="utf-8"))["cases"]
    need(len(cases) == 512, f"{CORPUS} has {len(cases)} cases")
    c1 = check_native(env)
    lib = V.load_native_v5()
    c2, sample = check_wilson(lib, job)
    c3, py3 = check_sigmoid(lib, cases, trust, job)
    c4 = check_formal(env, run_cbmc)
    c5, py5 = check_lim12(job)
    record = next(c["input"]["record"] for c in cases if c["kind"] == "adjudicate")
    c6, py6 = check_receipts(trust, record, c1["native_v5_source_sha256"], job)
    c7 = check_wasm(env, sample, wilson_fraction, job["logit_bits"], py3["sigmoid"])
    with tempfile.TemporaryDirectory(prefix="vericull-p17-") as tmp:
        (Path(tmp) / "job.json").write_text(json.dumps(job), encoding="utf-8")
        proc = run(["node", "tools/eval_phase17_v5_js.mjs", str(Path(tmp) / "job.json")])
    need(proc.returncode == 0, f"node evaluator failed: {proc.stderr[-600:]}")
    js = json.loads(proc.stdout)
    env["node"] = run(["node", "--version"]).stdout.strip()
    need(js["wilson"] == [wilson_fraction(k, n) for k, n in sample], "Node Wilson quorum disagrees with exact rationals")
    need(js["sigmoid_bits"] == py3["sigmoid"], f"JS sigmoid differs on {sum(a != b for a, b in zip(js['sigmoid_bits'], py3['sigmoid']))} logits")
    need(js["adjudicate"] == py3["adjudicate"], "JS adjudication reports differ from Python and C11")
    need(js["audit"] == py5, f"JS and Python audit gate differ on the LIM-12 payloads: {js['audit']}")
    jr, verify, pins = js["receipts"], py6["verify"], py6["pins"]
    need(all(v["ok"] for v in jr["verify_python_signed"].values()), f"JS refused a Python-signed receipt: {jr['verify_python_signed']}")
    need(not any(v["ok"] for v in jr["verify_tampered"].values()), f"JS accepted a tampered receipt: {jr['verify_tampered']}")
    need(verify(jr["js_receipt"], **pins)[0] and verify(jr["js_suite_receipt"], **pins)[0], "Python refused a JS-signed receipt")
    need(K.canonical_json(jr["js_receipt"]) == K.canonical_json(py6["receipt"])
         and K.canonical_json(jr["js_suite_receipt"]) == K.canonical_json(py6["suite_receipt"]),
         "Python-signed and JS-signed receipts are not byte-identical")
    for name, v in jr["verify_tampered"].items():
        py_why = c6["negative_controls"][name]["python"]
        need(v["reason"] == py_why or (name.startswith("NC-35") and v["reason"].startswith("unexpected or missing fields")),
             f"{name}: JS refused for another reason ({v['reason']}) than Python ({py_why})")
        c6["negative_controls"][name]["javascript"] = v["reason"]
    return {"schema": "vericull.phase17-v5-core-report.v1", "abi_version": 500, "generator": "tools/run_phase17_v5_core.py",
            "all_passed": True, "environment": env,
            "checks": {"1_native_source_digest_zero_stl": c1, "2_lim07_exhaustive_wilson": c2, "3_lim08_sigmoid_adjudication_parity": c3,
                       "4_lim05_formal": c4, "5_lim12_exact_microdollar": c5, "6_lim04_receipts_nc30_nc35": c6,
                       "7_wasm32_freestanding_parity": c7}}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--write", action="store_true", help="store the report")
    ap.add_argument("--verify", action="store_true", help="require the stored report to equal the recomputed one")
    ap.add_argument("--run-cbmc", action="store_true", help="also run CBMC on the unmodified source and its 5 fault controls (slow)")
    args = ap.parse_args(argv)
    try:
        report = build_report(args.run_cbmc)
    except (Phase17Error, RuntimeError, OSError, subprocess.SubprocessError, ValueError, KeyError) as exc:
        print(json.dumps({"phase17": "FAIL", "error": f"{type(exc).__name__}: {exc}"}))
        return 1
    if args.write:
        REPORT.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    summary = {"phase17": "PASS", "checks": len(report["checks"]), "written": bool(args.write), "report": REPORT.relative_to(ROOT).as_posix()}
    if args.verify:
        stored = json.loads(REPORT.read_text(encoding="utf-8")) if REPORT.is_file() else None

        def strip(d: dict) -> dict:
            return {k: v for k, v in d.items() if k != "environment"}

        summary["verify"] = "ok" if isinstance(stored, dict) and strip(stored) == strip(report) else "MISMATCH"
    print(json.dumps(summary))
    return 0 if summary.get("verify", "ok") == "ok" else 1


if __name__ == "__main__":
    raise SystemExit(main())
