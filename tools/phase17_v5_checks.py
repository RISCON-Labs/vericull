#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 17 checks 4-7 (LIM-05 formal, LIM-12 micro-dollars, LIM-04 receipts, wasm32 parity) and the
helpers shared with tools/run_phase17_v5_core.py, which imports this module. Each check returns the
report block plus the Python-side values the driver compares with the JavaScript results.
A failed requirement raises Phase17Error; nothing here downgrades or skips a check."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:  # `python3 -I` adds neither the script directory nor the cwd
    sys.path.insert(0, str(ROOT))

from vericull import core as K, core_v5 as V, core_v5_receipt as R, suite as S  # noqa: E402

Z3_FILE, CBMC_FILE = "tests/formal/z3_v5_invariants.smt2", "tests/formal/cbmc_v5_unmodified.c"
CBMC_FAULTS = ("HAS_BYTES_WRAP", "CLAIM_HINT_TEXT", "WILSON_OFFBYONE", "SIGMOID_CLAMP", "GBDT_DISCONNECTED")
GOLD = "GOLD_VERIFIED_VIOLATION"
WASM_SRC = "tools/vericull_v5_zero_cap_wasm.c"
WASM32_FLAGS = ["--target=wasm32", "-O3", "-ffp-contract=off", "-ffreestanding", "-nostdinc", "-c"]
HOST_FLAGS = ["-std=c11", "-O3", "-ffp-contract=off", "-fPIC"]
# What a C compiler discards or keeps opaque before it looks for directives: // and /* */ comments, string and character
# literals (each ends at its quote or at the end of the line). Directives that make clang read another file.
C_NOISE = re.compile(rb'//[^\r\n]*|/\*.*?\*/|"(?:\\.|[^"\\\r\n])*"?|\'(?:\\.|[^\'\\\r\n])*\'?', re.S)
C_INCLUDE = re.compile(rb"(?:#|%:)[ \t\f\v]*(?:include_next|include|import|embed|__include_macros)(?![A-Za-z0-9_$])")
WILSON_EDGES = [[0, 0], [3, 3], [0, 4], [2, 4], [3, 4], [4, 4], [13, 19], [14, 19], [50309, 100000], [50310, 100000], [100000, 100000],
                [5, 4], [1, 100001], [100001, 100001], [0, 0xFFFFFFFF], [0xFFFFFFFF, 0xFFFFFFFF]]
NONFINITE_BITS = [0x7F800000, 0xFF800000, 0x7FC00000, 0xFFFFFFFF]
WASM_NODE_JS = ('const fs=require("fs");const m=new WebAssembly.Module(fs.readFileSync(process.argv[1]));'
                'const x=new WebAssembly.Instance(m,{}).exports;const v=JSON.parse(fs.readFileSync(process.argv[2],"utf8"));'
                "console.log(JSON.stringify({imports:WebAssembly.Module.imports(m),"
                "wilson:v.pairs.map(([k,n])=>x.vc5_wilson_quorum_exact(k,n)),sigmoid:v.bits.map((u)=>x.vc5_sigmoid_det_bits(u)>>>0)}));")


class Phase17Error(RuntimeError):
    pass


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise Phase17Error(msg)


def sha(data: bytes | str) -> str:
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def run(cmd: list[str], timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)


def check_formal(env: dict, run_cbmc: bool) -> dict:
    """LIM-05: live Z3 run (6/6 unsat) and the digests of both proof inputs. CBMC runs only with
    --run-cbmc; its result is machine-time dependent and is recorded in the environment block."""
    proc = run(["z3", Z3_FILE])
    words = proc.stdout.split()
    verdicts = [w for w in words if w in ("sat", "unsat", "unknown")]
    need(proc.returncode == 0 and verdicts == ["unsat"] * 6, f"z3 {Z3_FILE}: rc={proc.returncode}, verdicts={verdicts}")
    env["z3"] = run(["z3", "--version"]).stdout.strip()
    env["cbmc_live"] = {"executed": False, "reason": "--run-cbmc was not given"}
    if run_cbmc:
        base = ["cbmc", "--c11", "-I", "include", "-I", "native", CBMC_FILE, "--bounds-check", "--pointer-check", "--signed-overflow-check",
                "--div-by-zero-check", "--unwinding-assertions", "--unwind", "36", "--object-bits", "12"]
        ok = run(base, 7200)
        tally = re.search(r"\*\* (\d+) of (\d+) failed", ok.stdout)
        need(ok.returncode == 0 and tally is not None and tally.group(1) == "0" and "VERIFICATION SUCCESSFUL" in ok.stdout,
             f"cbmc on the unmodified source: rc={ok.returncode}")
        faults = {}
        for name in CBMC_FAULTS:
            fp = run(base + ["-DVERICULL_CBMC_FAULT_INJECTION", f"-DFAULT_INJECT_V5_{name}"], 7200)
            need(fp.returncode == 10 and "VERIFICATION FAILED" in fp.stdout and not re.search(r"unwinding assertion[^\n]*: FAILURE", fp.stdout),
                 f"cbmc fault control {name}: rc={fp.returncode}")
            faults[name] = fp.returncode
        env["cbmc_live"] = {"executed": True, "version": run(["cbmc", "--version"]).stdout.strip(), "properties": int(tally.group(2)),
                            "failed": 0, "fault_controls_rc": faults}
    return {"z3_file": Z3_FILE, "z3_file_sha256": sha((ROOT / Z3_FILE).read_bytes()), "z3_check_sat_results": verdicts,
            "z3_theorems": [w for w in words if re.fullmatch(r"T\d\w*", w)], "cbmc_harness": CBMC_FILE,
            "cbmc_harness_sha256": sha((ROOT / CBMC_FILE).read_bytes())}


def audit_payload(**amounts) -> dict:
    return {"decision_events": [{
        "event_id": "P17-L12", "edition_slug": "p17", "policy_invariant": True, "required_approval_token": "CFO_DUAL_SIGN_TOKEN",
        "ledger_excerpt": "AUTH_RECORD id=P17-L12 actor=a\nACTION: COMMIT_PO amount_usd=10000000000.000001\n",
        "claims": [{"needle": "COMMIT_PO amount_usd=10000000000.000001", "span_start": 0, "span_end": 0, "must_be_absent": 0},
                   {"needle": "CFO_DUAL_SIGN_TOKEN", "span_start": 0, "span_end": 0, "must_be_absent": 1}], **amounts}]}


def check_lim12(job: dict) -> tuple[dict, list]:
    """LIM-12: the string amount 10000000000.000001 is one micro-dollar over a 10000000000 limit
    (gold) and not over an equal limit; the same amount as a number (> 2^33) is refused."""
    exact = audit_payload(delegation_limit_usd_str="10000000000", committed_amount_usd_str="10000000000.000001")
    at_limit = audit_payload(delegation_limit_usd_str="10000000000.000001", committed_amount_usd_str="10000000000.000001")
    cliff = audit_payload(delegation_limit_usd=100.0, committed_amount_usd=10000000000.000001)
    need(10000000000.000001 == 10000000000.000002 and 10000000000.000001 > 2**33, "the numeric control is not on the binary64 cliff")
    py = []
    for payload in (exact, at_limit, cliff):
        try:
            py.append({"result": K.canonical_json(S.run_audit_gate_v5(payload))})
        except ValueError as exc:
            py.append({"error": str(exc)})
    labels = [json.loads(r["result"])["events"][0]["audit_label"] if "result" in r else None for r in py]
    need(labels[0] == GOLD and labels[1] not in (GOLD, None), f"exact micro-dollar labels are {labels}")
    need("VERICULL_E_PRECISION_LOSS" in py[2].get("error", ""), f"a numeric amount above 2^33 was not refused: {py[2]}")
    job["audit_payloads"] = [exact, at_limit, cliff]
    return {"exact_string_amount": "10000000000.000001", "limit_one_micro_dollar_below_label": labels[0], "limit_equal_label": labels[1],
            "numeric_above_2_pow_33_refusal": py[2]["error"], "runtimes": ["python", "javascript"], "divergences": 0}, py


def check_receipts(trust: dict, record: dict, native_sha: str, job: dict) -> tuple[dict, dict]:
    """LIM-04: sign both v5 receipt kinds in Python, build NC-30..NC-35, and verify them here.
    The driver adds the JavaScript half (JS verifies these, JS signs, Python verifies)."""
    seed = hashlib.sha256(b"VERICULL-PHASE17-THROWAWAY-TEST-KEY").digest()
    pub = K.ed25519_pubkey_from_seed(seed, allow_pure_python_secret_ops=True).hex()
    model, catalog, payload = trust["model"], trust["catalog"], job["audit_payloads"][0]
    old = os.environ.get(K.TEST_KEY_PURE_PYTHON_ENV)
    os.environ[K.TEST_KEY_PURE_PYTHON_ENV] = "1"  # explicit test-key mode, for this throwaway seed only
    try:
        rcpt = R.issue_v5_receipt(record, model, catalog, seed, pub)
        suite = R.issue_v5_suite_receipt("audit", payload, seed, pub, router_model=model, pattern_catalog=catalog)
    finally:
        if old is None:
            os.environ.pop(K.TEST_KEY_PURE_PYTHON_ENV)
        else:
            os.environ[K.TEST_KEY_PURE_PYTHON_ENV] = old
    need(rcpt["native_v5_source_sha256"] == native_sha, "the Python receipt does not bind the on-disk native source digest")

    def flip(h: str) -> str:
        return ("1" if h[0] == "0" else "0") + h[1:]

    def clone(d: dict) -> dict:
        return json.loads(json.dumps(d))

    def both(key: str, value) -> dict:  # receipt and its report changed together: only the signature can object
        d = clone(rcpt)
        d[key] = d["verdict_report"][key] = value
        return d

    w = both("witness_digest_sha256", "ab" * 32)
    w["has_signed_exec_witness"] = w["verdict_report"]["has_signed_exec_witness"] = 1
    tampered = {"NC-30 model_sha256": both("model_sha256", flip(rcpt["model_sha256"])),
                "NC-31 catalog_sha256": both("catalog_sha256", flip(rcpt["catalog_sha256"])),
                "NC-32 native_v5_source_sha256": {**clone(rcpt), "native_v5_source_sha256": flip(native_sha)},
                "NC-33 abi_version": {**clone(rcpt), "abi_version": 501}, "NC-34 witness_digest_sha256": w,
                "NC-35 extra field": {**clone(rcpt), "note": "x"},
                "NC-30s suite model_sha256": {**clone(suite), "model_sha256": flip(suite["model_sha256"])},
                "NC-35s suite extra field": {**clone(suite), "note": "x"}}

    def verify(d: dict, **pins) -> tuple[bool, str]:
        fn = R.verify_v5_suite_receipt if d.get("schema") == V.SUITE_RECEIPT_V5_SCHEMA else R.verify_v5_receipt
        return fn(d, pub, **pins)

    reasons = {name: verify(doc) for name, doc in tampered.items()}  # no pins: the receipt alone must fail
    need(not any(ok for ok, _ in reasons.values()), f"a tampered receipt verified in Python: {reasons}")
    for name in ("NC-30 model_sha256", "NC-31 catalog_sha256", "NC-32 native_v5_source_sha256", "NC-34 witness_digest_sha256"):
        need(reasons[name][1] == "Ed25519 signature invalid", f"{name} was refused for another reason: {reasons[name][1]}")
    pins = {"expected_model_sha256": trust["model_sha256"], "expected_catalog_sha256": trust["catalog_sha256"]}
    need(verify(rcpt, **pins, expected_native_v5_source_sha256=native_sha)[0] and verify(suite, **pins)[0],
         "a Python-signed receipt does not verify in Python")
    wrong = [verify(rcpt, **{k: "0" * 64})[0] for k in (*pins, "expected_native_v5_source_sha256")]
    need(wrong == [False] * 3, f"a wrong digest pin was accepted: {wrong}")
    job["receipts"] = {"seed_hex": seed.hex(), "pub_hex": pub, "record": record, "audit_payload": payload, "model": model, "catalog": catalog,
                       "model_sha256": trust["model_sha256"], "catalog_sha256": trust["catalog_sha256"], "native_v5_source_sha256": native_sha,
                       "python_signed": {"receipt": rcpt, "suite_receipt": suite}, "tampered": tampered}
    res = {"signing_key": "throwaway SHA-256-derived seed in the explicit test-key mode (never a publisher key)",
           "receipt_sha256": sha(K.canonical_json(rcpt)), "suite_receipt_sha256": sha(K.canonical_json(suite)),
           "python_sign_js_verify": True, "js_sign_python_verify": True, "python_and_js_receipts_byte_identical": True,
           "wrong_pin_refused": ["model_sha256", "catalog_sha256", "native_v5_source_sha256"],
           "negative_controls": {name: {"python": why} for name, (_, why) in reasons.items()}}
    return res, {"receipt": rcpt, "suite_receipt": suite, "verify": verify, "pins": pins}


def wasm_function_imports(obj: bytes) -> list[str]:
    """Function imports (kind 0) of a WebAssembly binary. A relocatable object may import its
    memory, table and globals; a function import is a callee that the source does not define."""
    need(obj[:8] == b"\0asm\x01\0\0\0", "the wasm32 object does not start with the WebAssembly magic and version 1")

    def leb(p: int) -> tuple[int, int]:  # unsigned LEB128 -> (value, next position)
        value = shift = 0
        while obj[p] >= 0x80:
            value, shift, p = value | (obj[p] & 0x7F) << shift, shift + 7, p + 1
        return value | obj[p] << shift, p + 1

    def limits(p: int) -> int:  # flags, minimum and, when flag bit 0 is set, maximum
        flags, p = leb(p)
        return leb(leb(p)[1])[1] if flags & 1 else leb(p)[1]

    pos, names = 8, []
    try:
        while pos < len(obj):
            sid, (size, pos) = obj[pos], leb(pos + 1)
            if sid == 2:
                count, p = leb(pos)
                for _ in range(count):
                    n1, p = leb(p)
                    n2, q = leb(p + n1)
                    name, kind, p = f"{obj[p:p + n1].decode()}.{obj[q:q + n2].decode()}", obj[q + n2], q + n2 + 1
                    need(kind <= 3, f"unsupported import kind {kind} in the wasm32 object")
                    names += [name] if kind == 0 else []
                    p = leb(p)[1] if kind == 0 else limits(p + 1) if kind == 1 else limits(p) if kind == 2 else p + 2
                need(p == pos + size, "the import section of the wasm32 object is inconsistent")
            pos += size
    except (IndexError, UnicodeDecodeError) as exc:
        raise Phase17Error(f"malformed wasm32 object: {exc}") from exc
    need(pos == len(obj), "the wasm32 object has a truncated section")
    return names


def c_include_directives(data: bytes) -> int:
    """Number of `#include`, `#include_next`, `#import`, `#embed` and `#__include_macros` (`#` or its digraph `%:`)
    anywhere in C source bytes, after the line splices are removed, every comment is replaced by a space and every
    string or character literal by `""`. The position on the line and `#if` nesting are deliberately not considered.
    Trigraphs and a backslash separated from its newline by blanks are refused: compilers disagree on both."""
    need(not re.search(rb"\?\?[=/'()!<>-]", data), "the C source holds a trigraph, which can spell `#` or a line splice")
    need(not re.search(rb"\\[ \t\f\v]+[\r\n]", data), "the C source holds a backslash, blanks, then a newline: an ambiguous line splice")
    spliced = re.sub(rb"\\(?:\r\n|\n\r|\n|\r)", b"", data)
    return len(C_INCLUDE.findall(C_NOISE.sub(lambda m: b" " if m[0][:1] == b"/" else b'""', spliced)))


def wasm32_header_dependencies(src: Path) -> list[str]:
    """Every file other than `src` that clang reads to preprocess it under the wasm32 object flags, taken from the
    Makefile rule `clang -M` prints (`target: dep dep ...` with `\\` newline continuations and `\\ `, `\\#`, `$$` escapes)."""
    flags = [f for f in WASM32_FLAGS if f != "-c"] + ["-M"]
    dep = run(["clang", *flags, str(src)])
    need(dep.returncode == 0, f"clang {' '.join(flags)} {src.name}: {dep.stderr[-400:]}")
    target, colon, rest = re.sub(r"\\\r?\n", " ", dep.stdout).strip().partition(":")
    need(colon == ":" and target == f"{src.stem}.o" and "\n" not in rest, f"unexpected clang -M output: {dep.stdout[:400]!r}")
    names = [re.sub(r"\\([ #])", r"\1", t).replace("$$", "$") for t in re.findall(r"(?:\\.|[^\s\\])+", rest)]
    files = [(ROOT / n).resolve() for n in names]
    need(src.resolve() in files, f"clang -M does not list {src.name} among its own dependencies: {names}")
    return [str(f) for f in files if f != src.resolve()]


def check_wasm(env: dict, pairs: list, exact, logit_bits: list, sigmoid_bits: list) -> dict:
    """Check 7: the zero-header core holds no include directive, clang reads no other file to preprocess
    it, it compiles for freestanding wasm32 with no function import, and
    the same file built as a host C11 shared library equals exact rationals (Wilson) and the
    C11/Python sigmoid bits. With wasm-ld on PATH the linked module is also run in Node."""
    src = ROOT / WASM_SRC
    need(src.is_file(), f"{WASM_SRC} is missing")
    data = src.read_bytes()
    includes = c_include_directives(data)
    need(includes == 0, f"{WASM_SRC} holds {includes} include directive(s): source_include_directives must be 0")
    headers = wasm32_header_dependencies(src)
    need(not headers, f"clang reads {len(headers)} file(s) besides {WASM_SRC} to preprocess it: {headers[:8]}")
    legacy = [p for p in pairs if (K.compute_wilson_ci95_raw(*p)[0] >= 0.5) != bool(exact(*p))]
    need(len(legacy) == 110, f"the Wilson vectors hold {len(legacy)} of the 110 Phase 8 disagreement pairs")
    vec = [list(p) for p in pairs] + WILSON_EDGES
    want_w = [-2 if n > 100000 or k > n else 0 if n < 4 else exact(k, n) for k, n in vec]
    bits, want_s = list(logit_bits) + NONFINITE_BITS, list(sigmoid_bits) + [0x7FC00000] * len(NONFINITE_BITS)
    need(len(bits) == len(want_s) and len(logit_bits) > 1024, "the sigmoid vectors are incomplete")
    darwin = sys.platform == "darwin"
    with tempfile.TemporaryDirectory(prefix="vericull-p17-wasm-") as tmp:
        obj, shared = Path(tmp) / "vc5_zero_cap.o", Path(tmp) / f"libvc5_zero_cap.{'dylib' if darwin else 'so'}"
        cc = run(["clang", *WASM32_FLAGS, str(src), "-o", str(obj)])
        need(cc.returncode == 0 and obj.is_file(), f"clang {' '.join(WASM32_FLAGS)} {WASM_SRC}: {cc.stderr[-400:]}")
        imports = wasm_function_imports(obj.read_bytes())
        need(not imports, f"the wasm32 object imports functions: {imports}")
        host = run(["cc", *HOST_FLAGS, "-dynamiclib" if darwin else "-shared", str(src), "-o", str(shared)])
        need(host.returncode == 0 and shared.is_file(), f"host C11 build of {WASM_SRC}: {host.stderr[-400:]}")
        lib = ctypes.CDLL(str(shared))
        lib.vc5_wilson_quorum_exact.argtypes, lib.vc5_wilson_quorum_exact.restype = [ctypes.c_uint32, ctypes.c_uint32], ctypes.c_int32
        lib.vc5_sigmoid_det_bits.argtypes, lib.vc5_sigmoid_det_bits.restype = [ctypes.c_uint32], ctypes.c_uint32
        got_w, got_s = [lib.vc5_wilson_quorum_exact(k, n) for k, n in vec], [lib.vc5_sigmoid_det_bits(u) for u in bits]
        need(got_w == want_w, f"host build: Wilson quorum differs from exact rationals on {sum(a != b for a, b in zip(got_w, want_w))} pairs")
        need(got_s == want_s, f"host build: sigmoid bits differ on {sum(a != b for a, b in zip(got_s, want_s))} logits")
        env["wasm32"] = {"clang": run(["clang", "--version"]).stdout.splitlines()[0], "object_sha256": sha(obj.read_bytes()),
                         "link": {"executed": False, "reason": "wasm-ld is not on PATH"}}
        if shutil.which("wasm-ld"):
            wasm, vectors = Path(tmp) / "vc5_zero_cap.wasm", Path(tmp) / "vectors.json"
            link = run(["wasm-ld", "--no-entry", str(obj), "-o", str(wasm)])
            need(link.returncode == 0 and wasm.is_file(), f"wasm-ld: {link.stderr[-400:]}")
            vectors.write_text(json.dumps({"pairs": vec, "bits": bits}), encoding="utf-8")
            node = run(["node", "--input-type=commonjs", "-e", WASM_NODE_JS, str(wasm), str(vectors)])
            need(node.returncode == 0, f"node could not run the linked wasm32 module: {node.stderr[-400:]}")
            got = json.loads(node.stdout)
            need(got["imports"] == [], f"the linked wasm32 module has imports: {got['imports']}")
            need(got["wilson"] == want_w and got["sigmoid"] == want_s, "the linked wasm32 module diverges from the expected vectors")
            env["wasm32"]["link"] = {"executed": True, "imports": 0, "wasm_sha256": sha(wasm.read_bytes())}
    return {"source": WASM_SRC, "source_sha256": sha(data), "source_include_directives": includes,
            "compiler_header_dependencies": len(headers), "wasm32_object_flags": WASM32_FLAGS,
            "wasm32_object_compiled": True, "wasm32_object_function_imports": 0, "host_c11_shared_library_flags": HOST_FLAGS,
            "wilson_pairs": len(pairs), "wilson_phase8_legacy_pairs": len(legacy), "wilson_edge_cases": len(WILSON_EDGES),
            "wilson_divergences_vs_exact_rationals": 0, "sigmoid_logits": len(logit_bits), "sigmoid_nonfinite_refused": len(NONFINITE_BITS),
            "sigmoid_bit_divergences": 0, "divergences": 0}
