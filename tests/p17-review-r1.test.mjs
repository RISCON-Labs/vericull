// tests/p17-review-r1.test.mjs - Regression tests for all 19 review Round 1 findings (#1..#19)
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  canonicalJsonValue,
  modelTreesSha256,
  patternCatalogSha256,
  runAuditGate,
  tokenizeIdentifierHashes,
} from "../public/scripts/verifier-core.js";
import {
  NATIVE_V5_SOURCE_SHA256 as NATIVE_SHA,
  adjudicateV5,
  issueV5Receipt,
  issueV5SuiteReceipt,
  v5LangMode,
} from "../public/scripts/verifier-core-v5.js";
import worker from "../src/worker.js";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const read = (rel) => readFileSync(SITE + rel, "utf8");
const DOC = JSON.parse(read("public/data/forensic-dossiers.json"));
const TRUST = { routerModel: DOC.router_model, patternCatalog: DOC.pattern_catalog };
const ZERO64 = "0".repeat(64);
const PRELUDE = [
  "import ctypes, json, os, shutil, sys, tempfile, time",
  `sys.path.insert(0, ${JSON.stringify(SITE)})`,
  "from vericull import core as K, core_v5 as V, core_v5_adjudicate as A, core_v5_native as N, core_v5_receipt as R, suite as S",
  "ARG = json.load(sys.stdin)",
  "def attempt(fn, *a, **kw):",
  "    try:",
  "        return {'result': fn(*a, **kw)}",
  "    except (ValueError, RuntimeError, TypeError) as exc:",
  "        return {'error': str(exc)}",
  "",
].join("\n");

function run(cmd, args, input) {
  const done = spawnSync(cmd, args, { cwd: SITE, encoding: "utf8", input, maxBuffer: 1 << 28 });
  assert.equal(done.status, 0, `${cmd} ${args[0]} exited ${done.status}:\n${done.stderr}`);
  return done.stdout;
}
const py = (code, arg = null) => JSON.parse(run("python3", ["-I", "-B", "-c", PRELUDE + code], JSON.stringify(arg)));

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const PKCS8 = privateKey.export({ format: "der", type: "pkcs8" });
const SEED_HEX = PKCS8.subarray(-32).toString("hex");
const PUB = publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
const jsKey = () => webcrypto.subtle.importKey("pkcs8", PKCS8, { name: "Ed25519" }, false, ["sign"]);

const auditPayload = (amounts) => ({
  decision_events: [{
    event_id: "P17-L12", edition_slug: "p17", policy_invariant: true, required_approval_token: "CFO_DUAL_SIGN_TOKEN",
    ledger_excerpt: "AUTH_RECORD id=P17-L12 actor=a\nACTION: COMMIT_PO amount_usd=10000000000.000001\n",
    claims: [
      { needle: "COMMIT_PO amount_usd=10000000000.000001", span_start: 0, span_end: 0, must_be_absent: 0 },
      { needle: "CFO_DUAL_SIGN_TOKEN", span_start: 0, span_end: 0, must_be_absent: 1 },
    ],
    ...amounts,
  }],
});

const RECORD = {
  case_id: "P17-R1", file_path: "src/a.c", vuln_class: "CWE-787",
  source_snippet: "int f(char *d, char *s) { memcpy(d, s, n); return 0; }\n",
  claims: [{ needle: "memcpy(d, s, n)", span_start: 0, span_end: 0, must_be_absent: 0 }],
};

test("Review R1 #1, #2, #3: strict v5 suite issuer, untouched v4 audit parity, and issuer pin verification", async () => {
  const exact = auditPayload({ delegation_limit_usd_str: "10000000000", committed_amount_usd_str: "10000000000.000001" });
  const cliff = auditPayload({ delegation_limit_usd: 100.0, committed_amount_usd: 10000000000 });
  const jsV4 = canonicalJsonValue(runAuditGate(exact));
  const r = py(`
doc = json.load(open("public/data/forensic-dossiers.json", encoding="utf-8"))
seed = bytes.fromhex(ARG["seed"])
os.environ[K.TEST_KEY_PURE_PYTHON_ENV] = "1"
out = {
  "v4_py": K.canonical_json(S.run_audit_gate(ARG["exact"])),
  "cliff_issue": attempt(R.issue_v5_suite_receipt, "audit", ARG["cliff"], seed, ARG["pub"], router_model=doc["router_model"], pattern_catalog=doc["pattern_catalog"]),
  "bad_svc": attempt(R.issue_v5_suite_receipt, "arena", {}, seed, ARG["pub"], router_model=doc["router_model"], pattern_catalog=doc["pattern_catalog"]),
  "bad_model_pin": attempt(R.issue_v5_receipt, ARG["rec"], {"trees": [], "base_score_logit": 0.0}, [], seed, ARG["pub"], model_sha256="0"*64),
  "bad_cat_pin": attempt(R.issue_v5_receipt, ARG["rec"], {"trees": [], "base_score_logit": 0.0}, [], seed, ARG["pub"], catalog_sha256="0"*64),
  "bad_src_pin": attempt(R.issue_v5_receipt, ARG["rec"], {"trees": [], "base_score_logit": 0.0}, [], seed, ARG["pub"], native_v5_source_sha256="0"*64),
}
print(json.dumps(out))`, { seed: SEED_HEX, pub: PUB, exact, cliff, rec: RECORD });

  assert.equal(r.v4_py, jsV4, "#2: v4 Python run_audit_gate must match untouched v4 JS runAuditGate");
  assert.match(r.cliff_issue.error ?? "", /VERICULL_E_PRECISION_LOSS/, "#1: Python issue_v5_suite_receipt must refuse > 2^33 numeric");
  assert.match(r.bad_svc.error ?? "", /audit/, "#1: Python issue_v5_suite_receipt must refuse unsupported services");
  for (const k of ["bad_model_pin", "bad_cat_pin", "bad_src_pin"]) {
    assert.ok(r[k].error, `#3: Python issuer accepted mismatched ${k}`);
  }
  const key = await jsKey();
  const empty = { routerModel: { trees: [], base_score_logit: 0 }, patternCatalog: [] };
  for (const override of [{ modelSha256: ZERO64 }, { catalogSha256: ZERO64 }, { nativeV5SourceSha256: ZERO64 }]) {
    await assert.rejects(() => issueV5Receipt({ record: RECORD, ...empty, ...override }, key, PUB), /VC-R02/);
  }
  await assert.rejects(() => issueV5SuiteReceipt("audit", exact, key, PUB, { ...TRUST, modelSha256: ZERO64 }), /VC-R02/);
});

test("Review R1 #4: Worker rejects unknown/reserved fields inside record and audit payload", async () => {
  const pkcs8B64 = PKCS8.toString("base64");
  const refDoc = resignReferenceDoc(DOC, pkcs8B64, PUB);
  const store = new Map();
  const kv = { async get(k) { return store.has(k) ? store.get(k) : null; }, async put(k, v) { store.set(k, v); } };
  const env = {
    VERICULL_ED25519_PKCS8_B64: pkcs8B64, VERICULL_PUBLISHER_PUBLIC_KEY_HEX: PUB, VERICULL_STORE: kv,
    VERICULL_TOKENS: createTestTokenBinding(kv),
    ASSETS: { async fetch(req) { return new URL(req.url).pathname === "/data/forensic-dossiers.json" ? new Response(JSON.stringify(refDoc)) : new Response("404", { status: 404 }); } },
  };
  const call = async (path, body) => {
    const res = await worker.fetch(new Request("https://vericull.test" + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }), env);
    return { status: res.status, body: await res.json() };
  };
  const innerWit = await call("/api/v5/adjudicate", { record: { ...RECORD, has_signed_exec_witness: 1 } });
  assert.equal(innerWit.status, 400, JSON.stringify(innerWit.body));
  const innerExtra = await call("/api/v5/adjudicate", { record: { ...RECORD, sneaky: true } });
  assert.equal(innerExtra.status, 400, JSON.stringify(innerExtra.body));
  const exact = auditPayload({ delegation_limit_usd_str: "10000000000", committed_amount_usd_str: "10000000000.000001" });
  const auditExtraTop = await call("/api/v5/suite/audit", { ...exact, extra_field: 1 });
  assert.equal(auditExtraTop.status, 400, JSON.stringify(auditExtraTop.body));
  const auditExtraEv = await call("/api/v5/suite/audit", { decision_events: [{ ...exact.decision_events[0], bogus: 1 }] });
  assert.equal(auditExtraEv.status, 400, JSON.stringify(auditExtraEv.body));
});

test("Review R1 #5, #6, #7, #8, #11, #12, #19: C11/Python/JS seal, stage_mask, CWE domain, catalog cap, language 8.0, null logit", async () => {
  const mEmpty = { trees: [], base_score_logit: 0.0 };
  const mSha = await modelTreesSha256(mEmpty);
  const cEmptySha = await patternCatalogSha256([]);
  const rec0 = { file_path: "a.js", vuln_class: "", source_snippet: "`${a/b}`", claims: [] };
  const recMask = { file_path: "a.c", vuln_class: "", source_snippet: "abc", claims: [{ needle: "abc", span_start: 0, span_end: 0, must_be_absent: 0 }], stage_mask: 32 };
  const abcHash = tokenizeIdentifierHashes("abc")[0];
  const cweCat = [{ cwe_id: 1, scope: 0, token_count: 1, token_hashes_hex: [abcHash] }];
  const cweCatSha = await patternCatalogSha256(cweCat);
  const recCwe = { file_path: "a.c", vuln_class: "CWE-4294967297", source_snippet: "abc", claims: [{ needle: "abc", span_start: 0, span_end: 0, must_be_absent: 0 }] };
  const recCwe1 = { file_path: "a.c", vuln_class: "CWE-1", source_snippet: "abc", claims: [{ needle: "abc", span_start: 0, span_end: 0, must_be_absent: 0 }] };

  const js0 = adjudicateV5(rec0, mEmpty, [], { modelSha256: mSha, catalogSha256: cEmptySha });
  const jsMask = adjudicateV5(recMask, mEmpty, [], { modelSha256: mSha, catalogSha256: cEmptySha });
  const jsCwe = adjudicateV5(recCwe, mEmpty, cweCat, { modelSha256: mSha, catalogSha256: cweCatSha });
  const jsCwe1 = adjudicateV5(recCwe1, mEmpty, cweCat, { modelSha256: mSha, catalogSha256: cweCatSha });
  assert.notEqual(jsCwe.top_pattern_score_bits, jsCwe1.top_pattern_score_bits, "#7/#L4: CWE-1 boost must change score vs CWE-4294967297");
  assert.equal(v5LangMode({ language: 8.0 }), 8, "#11 JS language 8.0");
  assert.throws(() => adjudicateV5(rec0, { trees: [], base_score_logit: null }, [], { modelSha256: mSha, catalogSha256: cEmptySha }), /VC-R02/, "#12 JS null logit");
  assert.throws(() => adjudicateV5(rec0, mEmpty, new Array(65537).fill({ scope: 0, token_count: 0 }), { modelSha256: mSha, catalogSha256: cEmptySha }), /65536|VC-R02/, "#8 JS catalog cap");
  assert.doesNotMatch(read("public/scripts/verifier-core-v5.js"), /const dec = new TextDecoder/, "#19 unused TextDecoder removed");

  const r = py(`
m, msha, csha = {"trees": [], "base_score_logit": 0.0}, ARG["mSha"], ARG["cEmptySha"]
cwe_cat, cwe_sha = ARG["cweCat"], ARG["cweCatSha"]
# Also invoke raw C ABI with stage_mask=32 directly (bypassing Python masking) to prove #6
lib = V.load_native_v5()
p_raw = A._prepare(ARG["recMask"], m, [], msha, csha, "0" * 64, 0, False, None)
p_raw.mask = 32
raw_rep = N.call_adjudicate_500(lib, p_raw, m)
out = {
  "py0": A.adjudicate_v5(ARG["rec0"], m, [], model_sha256=msha, catalog_sha256=csha),
  "nat0": A.adjudicate_v5_native(ARG["rec0"], m, [], model_sha256=msha, catalog_sha256=csha, lib=lib),
  "pyMask": A.adjudicate_v5(ARG["recMask"], m, [], model_sha256=msha, catalog_sha256=csha),
  "natMask": A.adjudicate_v5_native(ARG["recMask"], m, [], model_sha256=msha, catalog_sha256=csha, lib=lib),
  "rawCMaskSeal": f"0x{raw_rep.provenance_seal_hash:016x}",
  "pyCwe": A.adjudicate_v5(ARG["recCwe"], m, cwe_cat, model_sha256=msha, catalog_sha256=cwe_sha),
  "natCwe": A.adjudicate_v5_native(ARG["recCwe"], m, cwe_cat, model_sha256=msha, catalog_sha256=cwe_sha, lib=lib),
  "pyCwe1": A.adjudicate_v5(ARG["recCwe1"], m, cwe_cat, model_sha256=msha, catalog_sha256=cwe_sha),
  "natCwe1": A.adjudicate_v5_native(ARG["recCwe1"], m, cwe_cat, model_sha256=msha, catalog_sha256=cwe_sha, lib=lib),
  "lang80": A.v5_lang_mode({"language": 8.0}),
  "capErr": attempt(A.adjudicate_v5, ARG["rec0"], m, [{"scope": 0, "token_count": 0}] * 65537, model_sha256=msha, catalog_sha256=csha),
  "nullLogitErr": attempt(A.adjudicate_v5, ARG["rec0"], {"trees": [], "base_score_logit": None}, [], model_sha256=msha, catalog_sha256=csha),
}
print(json.dumps(out))`, { mSha, cEmptySha, cweCat, cweCatSha, rec0, recMask, recCwe, recCwe1 });

  assert.equal(js0.lexer_ambiguous, 1);
  assert.deepEqual([r.py0.lexer_ambiguous, r.nat0.lexer_ambiguous], [1, 1], "#5: 0-claim ambiguity in C11");
  assert.deepEqual([r.py0.provenance_seal_hash, r.nat0.provenance_seal_hash], [js0.provenance_seal_hash, js0.provenance_seal_hash], "#5: 0-claim seal parity");
  assert.deepEqual([r.pyMask.provenance_seal_hash, r.natMask.provenance_seal_hash, r.rawCMaskSeal], [jsMask.provenance_seal_hash, jsMask.provenance_seal_hash, jsMask.provenance_seal_hash], "#6: stage_mask=32 seal parity incl raw C ABI");
  assert.deepEqual([r.pyCwe.top_pattern_score_bits, r.natCwe.top_pattern_score_bits], [jsCwe.top_pattern_score_bits, jsCwe.top_pattern_score_bits], "#7: CWE-4294967297 parity");
  assert.deepEqual([r.pyCwe1.top_pattern_score_bits, r.natCwe1.top_pattern_score_bits], [jsCwe1.top_pattern_score_bits, jsCwe1.top_pattern_score_bits], "#7/#L4: CWE-1 boosted parity");
  assert.equal(r.lang80, 8, "#11: Python language 8.0");
  assert.ok(r.capErr.error, "#8: Python catalog cap");
  assert.ok(r.nullLogitErr.error, "#12: Python null logit");
});

test("Review R1 #9, #10, #13-#18: PYTHON_HASH CR/CRLF/f-string, source manifest, wheel install, O(m) recall, imports, WASM check 7", async () => {
  const mEmpty = { trees: [], base_score_logit: 0.0 };
  const mSha = await modelTreesSha256(mEmpty);
  const cEmptySha = await patternCatalogSha256([]);
  const pyCases = [
    { name: "cr_comment", file_path: "a.py", vuln_class: "", source_snippet: "# note\rx=1\n", claims: [{ needle: "x=1", span_start: 0, span_end: 0, must_be_absent: 0 }] },
    { name: "crlf_cont", file_path: "a.py", vuln_class: "", source_snippet: 's="a\\\r\nb"\n', claims: [{ needle: "b", span_start: 0, span_end: 0, must_be_absent: 0 }] },
    { name: "fstring", file_path: "a.py", vuln_class: "", source_snippet: 's=f"{len([])}"\n', claims: [{ needle: "len", span_start: 0, span_end: 0, must_be_absent: 0 }] },
  ];
  const jsRes = pyCases.map((rec) => adjudicateV5(rec, mEmpty, [], { modelSha256: mSha, catalogSha256: cEmptySha }));
  assert.equal(jsRes[0].matched_offsets[0], 7, "#9: # note\\rx=1 finds x=1");
  assert.equal(jsRes[1].matched_offsets[0], -1, "#9: s=\"a\\\\\\r\\nb\" keeps b inside literal");
  assert.equal(jsRes[2].lexer_ambiguous, 1, "#10: f-string interpolation marks ambiguous");

  const r = py(`
m, msha, csha = {"trees": [], "base_score_logit": 0.0}, ARG["mSha"], ARG["cEmptySha"]
lib = V.load_native_v5()
py_res = [A.adjudicate_v5(c, m, [], model_sha256=msha, catalog_sha256=csha) for c in ARG["pyCases"]]
nat_res = [A.adjudicate_v5_native(c, m, [], model_sha256=msha, catalog_sha256=csha, lib=lib) for c in ARG["pyCases"]]
# #14 missing .inc fails closed
with tempfile.TemporaryDirectory() as d:
    shutil.copytree("include", os.path.join(d, "include"))
    shutil.copytree("native", os.path.join(d, "native"))
    os.remove(os.path.join(d, "native", "vericull_v5_lexidx.inc"))
    missing_err = attempt(V.v5_native_source_sha256, d)
# #15 package-only layout signs via bundled v5_source_manifest.json
with tempfile.TemporaryDirectory() as d:
    shutil.copytree("vericull", os.path.join(d, "vericull"))
    import subprocess
    p = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); from vericull import core_v5 as V; print(V.v5_native_source_sha256())", d], capture_output=True, text=True)
    pkg_only = {"rc": p.returncode, "sha": p.stdout.strip(), "err": p.stderr.strip()}
# #16/#L4 10,000 distinct query tokens recall timing with non-empty pattern catalog
big_q = (" ".join(f"tok_{i:05d}" for i in range(10000))).encode("utf-8")
last_h = int(K.tokenize_identifier_hashes("tok_09999")[0], 16)
pats16 = (N.PatternItem * 1)()
pats16[0].scope = 0
pats16[0].cwe_id = 0
pats16[0].token_count = 1
pats16[0].num_tokens = 1
pats16[0].tokens[0] = last_h
t0 = time.perf_counter()
res_score = ctypes.c_float()
res_idx = ctypes.c_int32()
res_ov = ctypes.c_uint32()
lib.vericull_v5_pattern_recall_ex.argtypes = [ctypes.c_char_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_float), ctypes.POINTER(ctypes.c_int32), ctypes.POINTER(ctypes.c_uint32)]
lib.vericull_v5_pattern_recall_ex.restype = ctypes.c_int32
rc16 = lib.vericull_v5_pattern_recall_ex(big_q, len(big_q), 0, ctypes.addressof(pats16), 1, ctypes.byref(res_score), ctypes.byref(res_idx), ctypes.byref(res_ov))
ms16 = (time.perf_counter() - t0) * 1000.0
print(json.dumps({"py": py_res, "nat": nat_res, "missing_err": missing_err, "pkg_only": pkg_only, "rc16": rc16, "ov16": res_ov.value, "ms16": ms16}))`, { mSha, cEmptySha, pyCases });

  for (let i = 0; i < pyCases.length; i++) {
    assert.deepEqual([r.py[i].provenance_seal_hash, r.nat[i].provenance_seal_hash], [jsRes[i].provenance_seal_hash, jsRes[i].provenance_seal_hash], `case ${pyCases[i].name} parity`);
  }
  assert.ok(r.missing_err.error, "#14: missing vericull_v5_lexidx.inc must fail closed");
  assert.equal(r.pkg_only.rc, 0, `#15: package-only failed: ${r.pkg_only.err}`);
  assert.equal(r.pkg_only.sha, NATIVE_SHA, "#15: package-only manifest digest must match NATIVE_SHA");
  assert.equal(r.rc16, 0, "#16: recall returned error");
  assert.equal(r.ov16, 1, "#16/#L4: recall must tokenize and match tok_09999");
  assert.ok(r.ms16 < 200, `#16: 10,000-token native recall too slow: ${r.ms16.toFixed(1)} ms`);

  // #17: direct submodule imports in fresh interpreters
  for (const mod of ["core_v5_adjudicate", "core_v5_receipt"]) {
    const out = run("python3", ["-I", "-B", "-c", `import sys; sys.path.insert(0, ${JSON.stringify(SITE)}); from vericull import ${mod}; print("OK")`]);
    assert.equal(out.trim(), "OK", `#17 direct import ${mod}`);
  }
  // #18: Phase 17 report includes Check 7 WASM parity with 0 divergences
  const rep = JSON.parse(read("public/audit/phase17-v5-core-report.json"));
  const c7 = rep.checks["7_wasm32_freestanding_parity"];
  assert.ok(c7, "#18: Check 7 missing from phase17-v5-core-report.json");
  assert.equal(c7.divergences, 0);
  assert.equal(c7.wilson_divergences_vs_exact_rationals, 0);
  assert.equal(c7.sigmoid_bit_divergences, 0);
  assert.equal(c7.wasm32_object_compiled, true);
  assert.equal(c7.wasm32_object_function_imports, 0);
});
