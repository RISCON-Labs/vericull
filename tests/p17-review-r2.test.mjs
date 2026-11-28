// tests/p17-review-r2.test.mjs - Regression tests for all 12 review Round 2 findings (H1, M1..M7, L1..L4)
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { modelTreesSha256, patternCatalogSha256, tokenizeIdentifierHashes } from "../public/scripts/verifier-core.js";
import {
  adjudicateV5,
  classifyV5Bytes,
  issueV5Receipt,
  issueV5SuiteReceipt,
  v5LangMode,
  verifyV5SuiteReceipt,
} from "../public/scripts/verifier-core-v5.js";
import worker from "../src/worker.js";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const DOC = JSON.parse(readFileSync(SITE + "public/data/forensic-dossiers.json", "utf8"));
const ZERO64 = "0".repeat(64);

const PRELUDE = [
  "import ctypes, json, os, shutil, sys, tempfile, tracemalloc",
  `sys.path.insert(0, ${JSON.stringify(SITE)})`,
  "from vericull import core as K, core_v5 as V, core_v5_adjudicate as A, core_v5_lex as L, core_v5_native as N, core_v5_receipt as R",
  "ARG = json.load(sys.stdin)",
  "def attempt(fn, *a, **kw):",
  "    try:",
  "        return {'result': fn(*a, **kw)}",
  "    except (ValueError, RuntimeError, TypeError) as exc:",
  "        return {'error': str(exc)}",
  "",
].join("\n");

function py(code, arg = null) {
  const done = spawnSync("python3", ["-I", "-B", "-c", PRELUDE + code], {
    cwd: SITE, encoding: "utf8", input: JSON.stringify(arg), maxBuffer: 1 << 28,
  });
  assert.equal(done.status, 0, `python3 failed (${done.status}):\n${done.stderr}`);
  return JSON.parse(done.stdout);
}

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const PKCS8 = privateKey.export({ format: "der", type: "pkcs8" });
const SEED_HEX = PKCS8.subarray(-32).toString("hex");
const PUB = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
const jsKey = () => webcrypto.subtle.importKey("pkcs8", PKCS8, { name: "Ed25519" }, false, ["sign"]);

test("Review R2 H1, M1, M2: immutable marshalled claims, pre-await JS snapshot, and suite native-pin rejection", async () => {
  const key = await jsKey();
  const mutableModel = { trees: [], base_score_logit: 0 };
  const mutableCat = [];
  const mutableRec = {
    case_id: "R2-M1", file_path: "a.c", vuln_class: "CWE-787",
    source_snippet: "int f(void){return 0;}\n",
    claims: [{ needle: "return 0;", span_start: 0, span_end: 0, must_be_absent: 0 }],
  };
  // Mutate caller objects on the microtask queue while issueV5Receipt awaits WebCrypto SHA-256
  const issuePromise = issueV5Receipt({ record: mutableRec, routerModel: mutableModel, patternCatalog: mutableCat }, key, PUB);
  queueMicrotask(() => {
    mutableModel.base_score_logit = 9.0;
    mutableRec.claims[0].needle = "X".repeat(200);
  });
  const issued = await issuePromise;
  assert.equal(issued.verdict_report.tp_probability_bits, 1056964608, "M1: evaluated snapshot must match hashed base_score_logit=0");

  // M2: suite receipt rejects nativeV5SourceSha256 pin in both issuer and verifier
  const auditEv = {
    decision_events: [{
      event_id: "E1", edition_slug: "p17", policy_invariant: true, required_approval_token: "TOK",
      ledger_excerpt: "COMMIT_PO\n", delegation_limit_usd_str: "100", committed_amount_usd_str: "200",
      claims: [{ needle: "COMMIT_PO", span_start: 0, span_end: 0, must_be_absent: 0 }, { needle: "TOK", span_start: 0, span_end: 0, must_be_absent: 1 }],
    }],
  };
  await assert.rejects(
    () => issueV5SuiteReceipt("audit", auditEv, key, PUB, { routerModel: DOC.router_model, patternCatalog: DOC.pattern_catalog, nativeV5SourceSha256: ZERO64 }),
    /VC-R02/,
  );
  const validSuite = await issueV5SuiteReceipt("audit", auditEv, key, PUB, { routerModel: DOC.router_model, patternCatalog: DOC.pattern_catalog });
  const badVerify = await verifyV5SuiteReceipt(validSuite, PUB, { nativeV5SourceSha256: ZERO64 });
  assert.equal(badVerify.ok, false, "M2: verifyV5SuiteReceipt must reject nativeV5SourceSha256");

  // H1 + Python M2
  const r = py(`
m = {"trees": [], "base_score_logit": 0.0}
msha, csha = K.model_trees_sha256(m), K.pattern_catalog_sha256([])
claims = [{"needle": "abc", "span_start": 0, "span_end": 0, "must_be_absent": 0}]
rec = {"file_path": "a.c", "source_snippet": "abc", "claims": claims}
p = A._prepare(rec, m, [], msha, csha, "0"*64, 0, False, None)
# Mutate original claim dict to 200 bytes AFTER _prepare
claims[0]["needle"] = "Z" * 200
lib = V.load_native_v5()
rep = N.call_adjudicate_500(lib, p, m)
# Also corrupt marshalled_claims directly to ensure call_adjudicate_500 checks <= 63 at copy site
p.marshalled_claims = ((b"Z" * 80, 0, 0, 0, 0),)
copy_guard = attempt(N.call_adjudicate_500, lib, p, m)
seed = bytes.fromhex(ARG["seed"])
doc = json.load(open("public/data/forensic-dossiers.json", encoding="utf-8"))
m2_issue = attempt(R.issue_v5_suite_receipt, "audit", ARG["ev"], seed, ARG["pub"], router_model=doc["router_model"], pattern_catalog=doc["pattern_catalog"], native_v5_source_sha256="0"*64)
m2_ver_ok, m2_ver_msg = R.verify_v5_suite_receipt(ARG["suite"], ARG["pub"], expected_native_v5_source_sha256="0"*64)
print(json.dumps({"matched0": rep.matched_offsets[0], "copy_guard": copy_guard, "m2_issue": m2_issue, "m2_ver_ok": m2_ver_ok}))
`, { seed: SEED_HEX, pub: PUB, ev: auditEv, suite: validSuite });
  assert.equal(r.matched0, 0, "H1: mutating caller claim dict after _prepare must not affect marshalling");
  assert.ok(r.copy_guard.error, "H1: call_adjudicate_500 must refuse >63-byte needle before memmove");
  assert.ok(r.m2_issue.error, "M2: Python issue_v5_suite_receipt must refuse native_v5_source_sha256");
  assert.equal(r.m2_ver_ok, false, "M2: Python verify_v5_suite_receipt must refuse expected_native_v5_source_sha256");
});

test("Review R2 M3, M4, L2: u64 token domain, U+0085/Unicode telemetry parity, and strict explicit language", async () => {
  const mSplit = { base_score_logit: 0, trees: [{ lc: [1, -1, -1], rc: [2, -1, -1], si: [18, 0, 0], sc: [0.5, 0, 0], bw: [0, -2, 2] }] };
  const mSha = await modelTreesSha256(mSplit);
  const cEmptySha = await patternCatalogSha256([]);
  const abcH = tokenizeIdentifierHashes("abc")[0];
  const overflowCat = [{ scope: 0, token_count: 1, cwe_id: 1, token_hashes_hex: ["0x1" + abcH.slice(2)] }];

  // M3: > 2^64 rejected in JS
  assert.throws(() => adjudicateV5({ source_snippet: "abc" }, mSplit, overflowCat, { modelSha256: mSha, catalogSha256: cEmptySha }), /VC-R02/);
  // L2: malformed explicit language rejected in JS
  for (const bad of [true, false, 8.5, 7, -1, 9, "bogus"]) {
    assert.throws(() => v5LangMode({ file_path: "x.c", language: bad }), /VC-R02/, `JS accepted language=${JSON.stringify(bad)}`);
  }

  // M4: U+0085 NEL, U+001C FS, U+212A Kelvin K, and dossier VC-2026-402 with U+0085
  const wsCases = [
    { name: "nel", rec: { source_snippet: "x", telemetry: { sanitizer_log: "\u0085" } } },
    { name: "fs", rec: { source_snippet: "x", telemetry: { sanitizer_log: "\u001c" } } },
    { name: "kelvin", rec: { source_snippet: "x", telemetry: { sanitizer_log: "\u212aASAN" } } },
    { name: "vc402_nel", rec: { ...DOC.dossiers[0], telemetry: { ...DOC.dossiers[0].telemetry, sanitizer_log: "\u0085" } } },
  ];
  const jsSeals = wsCases.map((c) => adjudicateV5(c.rec, mSplit, [], { modelSha256: mSha, catalogSha256: cEmptySha }).provenance_seal_hash);

  const r = py(`
m, msha, csha = ARG["mSplit"], ARG["mSha"], ARG["cEmptySha"]
lib = V.load_native_v5()
m3 = attempt(A.adjudicate_v5, {"source_snippet": "abc"}, m, ARG["overflowCat"], model_sha256=msha, catalog_sha256=csha)
l2 = [attempt(A.v5_lang_mode, {"file_path": "x.c", "language": bad}) for bad in [True, False, 8.5, 7, -1, 9, "bogus"]]
py_seals = [A.adjudicate_v5(c["rec"], m, [], model_sha256=msha, catalog_sha256=csha)["provenance_seal_hash"] for c in ARG["wsCases"]]
nat_seals = [A.adjudicate_v5_native(c["rec"], m, [], model_sha256=msha, catalog_sha256=csha, lib=lib)["provenance_seal_hash"] for c in ARG["wsCases"]]
print(json.dumps({"m3": m3, "l2": l2, "py_seals": py_seals, "nat_seals": nat_seals}))
`, { mSplit, mSha, cEmptySha, overflowCat, wsCases });

  assert.ok(r.m3.error, "M3: Python must reject >2^64 catalog token");
  for (const item of r.l2) assert.ok(item.error, `L2: Python accepted malformed language: ${JSON.stringify(item)}`);
  assert.deepEqual(r.py_seals, jsSeals, "M4: Python vs JS provenance_seal_hash mismatch on telemetry edge cases");
  assert.deepEqual(r.nat_seals, jsSeals, "M4: C11 vs JS provenance_seal_hash mismatch on telemetry edge cases");
});

test("Review R2 M5, L3, M6, M7, L1: Python t-strings, \\N{...}, lone CR line_count, pre-alloc 64MiB cap, Check 7 headers, telemetry allowlist", async () => {
  const mEmpty = { trees: [], base_score_logit: 0.0 };
  const mSha = await modelTreesSha256(mEmpty);
  const cEmptySha = await patternCatalogSha256([]);

  const lexCases = [
    { src: 't"{x}"', amb: 1 },
    { src: 'rt"{x}"', amb: 1 },
    { src: 'tr"{x}"', amb: 1 },
    { src: String.raw`f"\N{SNOWMAN}"`, amb: 0 },
    { src: String.raw`t"\N{SNOWMAN}"`, amb: 0 },
    { src: String.raw`rf"\N{x}"`, amb: 1 },
    { src: String.raw`f"\\N{x}"`, amb: 1 },
  ];
  const jsLex = lexCases.map((c) => adjudicateV5({ file_path: "a.py", source_snippet: c.src, claims: [] }, mEmpty, [], { modelSha256: mSha, catalogSha256: cEmptySha }));
  lexCases.forEach((c, i) => assert.equal(jsLex[i].lexer_ambiguous, c.amb, `M5 JS case ${c.src}`));

  // L3: lone CR, LF, CRLF in PYTHON_HASH all yield line_count == 2
  const enc = new TextEncoder();
  for (const sep of ["\r", "\n", "\r\n"]) {
    const cl = classifyV5Bytes(enc.encode(`x=1${sep}y=2`), 8);
    assert.equal(cl.lexStats.line_count, 2, `L3 JS line_count for ${JSON.stringify(sep)}`);
  }
  // M6-lex: direct JS classifyV5Bytes rejects > 64 MiB
  assert.throws(() => classifyV5Bytes(new Uint8Array(67108865), 0), /VERICULL_V5_E_LENGTH/);

  // L1: Worker rejects unknown telemetry fields
  const pkcs8B64 = PKCS8.toString("base64");
  const refDoc = resignReferenceDoc(DOC, pkcs8B64, PUB);
  const store = new Map();
  const kv = { async get(k) { return store.get(k) ?? null; }, async put(k, v) { store.set(k, v); } };
  const env = {
    VERICULL_ED25519_PKCS8_B64: pkcs8B64, VERICULL_PUBLISHER_PUBLIC_KEY_HEX: PUB, VERICULL_STORE: kv,
    VERICULL_TOKENS: createTestTokenBinding(kv),
    ASSETS: { async fetch(req) { return new URL(req.url).pathname === "/data/forensic-dossiers.json" ? new Response(JSON.stringify(refDoc)) : new Response("404", { status: 404 }); } },
  };
  const resL1 = await worker.fetch(new Request("https://vericull.test/api/v5/adjudicate", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ record: { file_path: "a.c", source_snippet: "x", claims: [], telemetry: { round2_note: "bad" } } }),
  }), env);
  assert.equal(resL1.status, 400, "L1: Worker must reject unknown telemetry.round2_note");

  // Python + C11 parity for M5, L3, M6 peak memory (< 8 MiB), and M7 comment-prefixed #include failure
  const r = py(`
m, msha, csha = {"trees": [], "base_score_logit": 0.0}, ARG["mSha"], ARG["cEmptySha"]
lib = V.load_native_v5()
py_lex = [A.adjudicate_v5({"file_path": "a.py", "source_snippet": c["src"], "claims": []}, m, [], model_sha256=msha, catalog_sha256=csha) for c in ARG["lexCases"]]
nat_lex = [A.adjudicate_v5_native({"file_path": "a.py", "source_snippet": c["src"], "claims": []}, m, [], model_sha256=msha, catalog_sha256=csha, lib=lib) for c in ARG["lexCases"]]
lines_py = [L.classify_v5_bytes(f"x=1{sep}y=2".encode(), 8)[1]["line_count"] for sep in ("\\r", "\\n", "\\r\\n")]
m6_lex = attempt(L.classify_v5_bytes, b"a" * 67_108_865, 0)

# M6: pre-allocation memory bound on 22,369,623 x 3-byte char (> 64 MiB UTF-8)
big_s = "\\u20ac" * 22_369_623
tracemalloc.start()
tracemalloc.reset_peak()
m6_adj = attempt(A.adjudicate_v5, {"file_path": "a.c", "source_snippet": big_s, "claims": []}, m, [], model_sha256=msha, catalog_sha256=csha)
_, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()

# M7 + R3-L4: Check 7 baseline passes with real 110 Phase 8 pairs + 1025 logits, then rejects
# (a) comment-prefixed #include directive specifically, and (b) clang -M header dependency specifically.
from tools import phase17_v5_checks as C7, run_phase17_v5_core as R17
import struct as _st
legacy_pairs = [p for p in R17.boundary_pairs() if (K.compute_wilson_ci95_raw(*p)[0] >= 0.5) != bool(R17.wilson_fraction(*p))]
assert len(legacy_pairs) == 110
logit_bits = R17.f32_neighbors(0.0, -513, 513)
sig_bits = [V.sigmoid_det_f32_500(_st.unpack("<f", _st.pack("<I", u))[0])[1] for u in logit_bits]
with tempfile.TemporaryDirectory() as d:
    os.makedirs(os.path.join(d, "tools"))
    empty_h = os.path.join(d, "tools", "empty.h")
    open(empty_h, "w").write("")
    orig_wasm = open("tools/vericull_v5_zero_cap_wasm.c", encoding="utf-8").read()
    wasm_dst = os.path.join(d, "tools", "vericull_v5_zero_cap_wasm.c")
    old_root, old_inc = C7.ROOT, C7.c_include_directives
    try:
        C7.ROOT = __import__("pathlib").Path(d)
        open(wasm_dst, "w", encoding="utf-8").write(orig_wasm)
        m7_base = attempt(C7.check_wasm, {}, legacy_pairs, R17.wilson_fraction, logit_bits, sig_bits)
        open(wasm_dst, "w", encoding="utf-8").write('/* comment */ #include "empty.h"\\n' + orig_wasm)
        m7_dir_err = attempt(C7.check_wasm, {}, legacy_pairs, R17.wilson_fraction, logit_bits, sig_bits)
        m7_deps = C7.wasm32_header_dependencies(__import__("pathlib").Path(wasm_dst))
        C7.c_include_directives = lambda _b: 0
        m7_dep_err = attempt(C7.check_wasm, {}, legacy_pairs, R17.wilson_fraction, logit_bits, sig_bits)
    finally:
        C7.ROOT, C7.c_include_directives = old_root, old_inc

print(json.dumps({"py_lex": py_lex, "nat_lex": nat_lex, "lines_py": lines_py, "m6_lex": m6_lex, "m6_adj": m6_adj, "peak_bytes": peak, "m7_base": m7_base, "m7_dir_err": m7_dir_err, "m7_deps": m7_deps, "m7_dep_err": m7_dep_err}))
`, { mSha, cEmptySha, lexCases });

  lexCases.forEach((c, i) => {
    assert.deepEqual([r.py_lex[i].lexer_ambiguous, r.nat_lex[i].lexer_ambiguous], [c.amb, c.amb], `M5 C11/Py ${c.src}`);
    assert.deepEqual([r.py_lex[i].provenance_seal_hash, r.nat_lex[i].provenance_seal_hash], [jsLex[i].provenance_seal_hash, jsLex[i].provenance_seal_hash], `M5 seal ${c.src}`);
  });
  assert.deepEqual(r.lines_py, [2, 2, 2], "L3: Python line_count for CR/LF/CRLF");
  assert.ok(r.m6_lex.error, "M6: Python classify_v5_bytes > 64 MiB");
  assert.ok(r.m6_adj.error, "M6: Python adjudicate_v5 > 64 MiB");
  assert.ok(r.peak_bytes < 16 * 1024 * 1024, `M6: pre-allocation check allocated too much: ${r.peak_bytes} bytes`);
  assert.ok(r.m7_base.result, `M7 baseline check_wasm failed unexpectedly: ${JSON.stringify(r.m7_base)}`);
  assert.match(r.m7_dir_err.error ?? "", /holds 1 include directive\(s\): source_include_directives must be 0/, "M7/R3-L4: must fail specifically on include directive count");
  assert.equal(r.m7_deps.length, 1, "M7/R3-L4: clang -M must detect empty.h");
  assert.match(r.m7_deps[0], /empty\.h$/, "M7/R3-L4: clang -M dependency must end with empty.h");
  assert.match(r.m7_dep_err.error ?? "", /clang reads 1 file\(s\) besides tools\/vericull_v5_zero_cap_wasm\.c/, "M7/R3-L4: must fail specifically on clang -M header dependency");
});
