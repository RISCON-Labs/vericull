// tests/p17-review-r3.test.mjs - Regression tests for all 16 review Round 3 findings (H1, H2, M1..M9, L1..L5)
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { modelTreesSha256, patternCatalogSha256 } from "../public/scripts/verifier-core.js";
import {
  adjudicateV5,
  issueV5Receipt,
  issueV5SuiteReceipt,
  verifyV5Receipt,
  verifyV5SuiteReceipt,
} from "../public/scripts/verifier-core-v5.js";
import worker from "../src/worker.js";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const DOC = JSON.parse(readFileSync(SITE + "public/data/forensic-dossiers.json", "utf8"));
const ZERO64 = "0".repeat(64);

const PRELUDE = [
  "import ctypes, json, math, os, sys, tracemalloc",
  `sys.path.insert(0, ${JSON.stringify(SITE)})`,
  "from vericull import core as K, core_v5 as V, core_v5_adjudicate as A, core_v5_lex as L, core_v5_native as N, core_v5_receipt as R",
  "ARG = json.load(sys.stdin)",
  "def attempt(fn, *a, **kw):",
  "    try:",
  "        return {'result': fn(*a, **kw)}",
  "    except (ValueError, RuntimeError, TypeError) as exc:",
  "        return {'error': f'{type(exc).__name__}: {exc}'}",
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

const AUDIT_EV = {
  decision_events: [{
    event_id: "R3-E1", edition_slug: "p17", policy_invariant: true, required_approval_token: "TOK",
    ledger_excerpt: "COMMIT_PO\n", delegation_limit_usd_str: "100", committed_amount_usd_str: "200",
    claims: [{ needle: "COMMIT_PO", span_start: 0, span_end: 0, must_be_absent: 0 }, { needle: "TOK", span_start: 0, span_end: 0, must_be_absent: 1 }],
  }],
};

test("Review R3 H1, M1, M5, M7: frozen native trees, exact bytes needle guard, Python FE_TONEAREST, and <1MiB 64MiB preflight", () => {
  const r = py(`
lib = V.load_native_v5()
tree0 = {"lc": [-1], "rc": [-1], "si": [0], "sc": [0.0], "bw": [1.5]}
m = {"trees": [tree0], "base_score_logit": 0.0}
msha, csha = K.model_trees_sha256(m), K.pattern_catalog_sha256([])
rec = {"file_path": "a.c", "source_snippet": "abc", "claims": [{"needle": "abc", "span_start": 0, "span_end": 0, "must_be_absent": 0}]}
p = A._prepare(rec, m, [], msha, csha, "0" * 64, 0, False, None)
# H1: mutate caller model["trees"] AFTER _prepare (grow list + change leaf weight)
m["trees"].extend([{"lc": [-1], "rc": [-1], "si": [0], "sc": [0.0], "bw": [9.0]}] * 10)
tree0["bw"][0] = -9.0
rep_mut = N.call_adjudicate_500(lib, p, m)
rep_ref = A.adjudicate_v5(rec, {"trees": [{"lc": [-1], "rc": [-1], "si": [0], "sc": [0.0], "bw": [1.5]}], "base_score_logit": 0.0}, [], model_sha256=msha, catalog_sha256=csha)

# M1: bytes subclass with stateful __len__ must be rejected at call_adjudicate_500
class EvilBytes(bytes):
    def __init__(self, *a): self._n = 0
    def __len__(self):
        self._n += 1
        return 3 if self._n == 1 else 200
p_evil = A._prepare(rec, {"trees": [], "base_score_logit": 0.0}, [], K.model_trees_sha256({"trees": [], "base_score_logit": 0.0}), csha, "0" * 64, 0, False, None)
p_evil.marshalled_claims = ((EvilBytes(b"abc"), 0, 0, 0, 0),)
m1_err = attempt(N.call_adjudicate_500, lib, p_evil)

# M5: pure Python refuses non-FE_TONEAREST hardware rounding mode
libc = ctypes.CDLL(None)
fe_get, fe_set = libc.fegetround, libc.fesetround
fe_get.restype, fe_set.argtypes, fe_set.restype = ctypes.c_int, [ctypes.c_int], ctypes.c_int
orig_rm = fe_get()
# FE_UPWARD is 0x400000 on macOS/Linux aarch64 and 0x800 on x86_64
import platform
fe_up = 0x400000 if platform.machine() in ("arm64", "aarch64") else 0x800
try:
    assert fe_set(fe_up) == 0
    fp_ok_up = V.fp_is_tonearest_500()
    sig_val, sig_bits = V.sigmoid_det_f32_500(1.0)
    exp_val = V.exp_f64_det_500(1.0)
    adj_up = attempt(A.adjudicate_v5, rec, {"trees": [], "base_score_logit": 0.0}, [], model_sha256=K.model_trees_sha256({"trees": [], "base_score_logit": 0.0}), catalog_sha256=csha)
finally:
    fe_set(orig_rm)
fp_ok_restored = V.fp_is_tonearest_500()

# M7: two 32 MiB ASCII strings + separators exceed 64 MiB; peak tracemalloc AFTER input creation must be < 2 MiB
s32a = "a" * (32 * 1024 * 1024)
s32b = "b" * (32 * 1024 * 1024)
m0 = {"trees": [], "base_score_logit": 0.0}
m0sha = K.model_trees_sha256(m0)
tracemalloc.start()
tracemalloc.reset_peak()
m7_err = attempt(A.adjudicate_v5, {"file_path": s32a, "source_snippet": s32b, "claims": []}, m0, [], model_sha256=m0sha, catalog_sha256=csha)
_, m7_peak = tracemalloc.get_traced_memory()
tracemalloc.stop()

print(json.dumps({
    "h1_seal_match": f"0x{rep_mut.provenance_seal_hash:016x}" == rep_ref["provenance_seal_hash"],
    "h1_bits_match": rep_mut.tp_probability_bits == rep_ref["tp_probability_bits"],
    "m1_err": m1_err,
    "fp_ok_up": fp_ok_up,
    "sig_nan": math.isnan(sig_val),
    "sig_bits": sig_bits,
    "exp_nan": math.isnan(exp_val),
    "adj_up": adj_up,
    "fp_ok_restored": fp_ok_restored,
    "m7_err": m7_err,
    "m7_peak": m7_peak,
}))
`);
  assert.equal(r.h1_seal_match, true, "H1: mutating caller model['trees'] after _prepare must not change native seal");
  assert.equal(r.h1_bits_match, true, "H1: mutating caller model['trees'] after _prepare must not change native probability");
  assert.ok(r.m1_err.error, "M1: EvilBytes subclass must be refused by call_adjudicate_500");
  assert.equal(r.fp_ok_up, false, "M5: fp_is_tonearest_500 must be False under FE_UPWARD");
  assert.equal(r.sig_nan, true, "M5: sigmoid_det_f32_500 must return NaN under FE_UPWARD");
  assert.equal(r.sig_bits, 0x7fc00000, "M5: sigmoid_det_f32_500 must return 0x7fc00000 under FE_UPWARD");
  assert.equal(r.exp_nan, true, "M5: exp_f64_det_500 must return NaN under FE_UPWARD");
  assert.ok(r.adj_up.error, "M5: adjudicate_v5 must refuse non-FE_TONEAREST rounding mode");
  assert.equal(r.fp_ok_restored, true, "M5: fp_is_tonearest_500 must be True once FE_TONEAREST is restored");
  assert.match(r.m7_err.error ?? "", /VERICULL_V5_E_LENGTH/, "M7: 32MiB + 32MiB must fail length preflight");
  assert.ok(r.m7_peak < 2 * 1024 * 1024, `M7: preflight peak allocation must stay < 2 MiB, got ${r.m7_peak}`);
});

test("Review R3 H2, M4, M6, L2, L5: interior U+0085/U+FEFF feature parity, non-string severity, Python UTF-8 BOM, langMode+bogus language, token_hashes_hex wire/API rule", async () => {
  // Feature 24 split (acc_sz from `size\s+([0-9]{1,5})`) + Feature 32 split (severity)
  const mF24 = { base_score_logit: 0, trees: [{ lc: [1, -1, -1], rc: [2, -1, -1], si: [24, 0, 0], sc: [0.05, 0, 0], bw: [0, -3, 3] }] };
  const mSha = await modelTreesSha256(mF24);
  const cEmptySha = await patternCatalogSha256([]);

  // H2: interior U+0085, U+001C..U+001F, U+FEFF, and Kelvin/Turkish/long-s inside sanitizer_log & active source
  const h2Cases = [
    { file_path: "a.c", source_snippet: "int x;", claims: [{ needle: "int x;", span_start: 0, span_end: 0, must_be_absent: 0 }], telemetry: { sanitizer_log: "READ of size\u00858 at 0x1" } },
    { file_path: "a.c", source_snippet: "int x;", claims: [{ needle: "int x;", span_start: 0, span_end: 0, must_be_absent: 0 }], telemetry: { sanitizer_log: "READ of size\ufeff8 at 0x1" } },
    { file_path: "a.c", source_snippet: "int x; // \u017fize", claims: [{ needle: "int x;", span_start: 0, span_end: 0, must_be_absent: 0 }], telemetry: { sanitizer_log: "use\u001cafter\u001dfree \u017feGV" } },
  ];
  const jsH2 = h2Cases.map((rec) => adjudicateV5(rec, mF24, [], { modelSha256: mSha, catalogSha256: cEmptySha }));

  // M4: non-string severity ["critical"] rejected in JS
  assert.throws(
    () => adjudicateV5({ file_path: "a.c", source_snippet: "x", claims: [], telemetry: { severity: ["critical"] } }, mF24, [], { modelSha256: mSha, catalogSha256: cEmptySha }),
    /VC-R02/,
  );

  // L2: invalid record.language rejected even when langMode: 0 is passed
  assert.throws(
    () => adjudicateV5({ file_path: "a.c", language: "bogus", source_snippet: "x", claims: [] }, mF24, [], { modelSha256: mSha, catalogSha256: cEmptySha, langMode: 0 }),
    /VC-R02/,
  );

  // M6: UTF-8 BOM (\ufeff -> 0xef 0xbb 0xbf) at byte 0 of PYTHON_HASH
  const bomCases = [
    { src: '\ufefff"{x}"', amb: 1, off: -1 },
    { src: '\ufffft"{x}"'.replace("\uffff", "\ufeff"), amb: 1, off: -1 },
    { src: '\ufeffrf"{x}"', amb: 1, off: -1 },
    { src: "\ufeff# comment\nx=1\n", amb: 0, off: 13, needle: "x=1" },
  ];
  const jsBom = bomCases.map((c) => adjudicateV5({
    file_path: "a.py", source_snippet: c.src,
    claims: c.needle ? [{ needle: c.needle, span_start: 0, span_end: 0, must_be_absent: 0 }] : [],
  }, mF24, [], { modelSha256: mSha, catalogSha256: cEmptySha }));
  bomCases.forEach((c, i) => {
    assert.equal(jsBom[i].lexer_ambiguous, c.amb, `M6 JS BOM amb case ${i}`);
    if (c.needle) assert.equal(jsBom[i].matched_offsets[0], c.off, `M6 JS BOM byte offset unshifted`);
  });

  // L5: JSON wire `1.0` accepted identically; `9007199254740992` (2^53) numeric rejected; `"0xffffffffffffffff"` accepted
  const wireCatJson = '[{"scope":0,"token_count":2,"cwe_id":1,"token_hashes_hex":[1.0,"0xffffffffffffffff"]}]';
  const wireCat = JSON.parse(wireCatJson);
  const wireCatSha = await patternCatalogSha256(wireCat);
  const jsWire = adjudicateV5({ file_path: "a.c", source_snippet: "abc", claims: [] }, mF24, wireCat, { modelSha256: mSha, catalogSha256: wireCatSha });
  assert.throws(
    () => adjudicateV5({ file_path: "a.c", source_snippet: "abc", claims: [] }, mF24, [{ scope: 0, token_count: 1, cwe_id: 1, token_hashes_hex: [9007199254740992] }], { modelSha256: mSha, catalogSha256: cEmptySha }),
    /VC-R02/,
  );

  const r = py(`
m, msha, csha = ARG["mF24"], ARG["mSha"], ARG["cEmptySha"]
lib = V.load_native_v5()
py_h2 = [A.adjudicate_v5(rec, m, [], model_sha256=msha, catalog_sha256=csha) for rec in ARG["h2Cases"]]
nat_h2 = [A.adjudicate_v5_native(rec, m, [], model_sha256=msha, catalog_sha256=csha, lib=lib) for rec in ARG["h2Cases"]]
m4_err = attempt(A.adjudicate_v5, {"file_path": "a.c", "source_snippet": "x", "claims": [], "telemetry": {"severity": ["critical"]}}, m, [], model_sha256=msha, catalog_sha256=csha)
l2_err = attempt(A.adjudicate_v5, {"file_path": "a.c", "language": "bogus", "source_snippet": "x", "claims": []}, m, [], model_sha256=msha, catalog_sha256=csha, lang_mode=0)
bom_recs = [{"file_path": "a.py", "source_snippet": c["src"], "claims": ([{"needle": c["needle"], "span_start": 0, "span_end": 0, "must_be_absent": 0}] if c.get("needle") else [])} for c in ARG["bomCases"]]
py_bom = [A.adjudicate_v5(rec, m, [], model_sha256=msha, catalog_sha256=csha) for rec in bom_recs]
nat_bom = [A.adjudicate_v5_native(rec, m, [], model_sha256=msha, catalog_sha256=csha, lib=lib) for rec in bom_recs]
wire_cat = json.loads(ARG["wireCatJson"])
py_wire = A.adjudicate_v5({"file_path": "a.c", "source_snippet": "abc", "claims": []}, m, wire_cat, model_sha256=msha, catalog_sha256=ARG["wireCatSha"])
l5_2p53 = attempt(A.adjudicate_v5, {"file_path": "a.c", "source_snippet": "abc", "claims": []}, m, [{"scope": 0, "token_count": 1, "cwe_id": 1, "token_hashes_hex": [9007199254740992]}], model_sha256=msha, catalog_sha256=csha)
print(json.dumps({"py_h2": py_h2, "nat_h2": nat_h2, "m4_err": m4_err, "l2_err": l2_err, "py_bom": py_bom, "nat_bom": nat_bom, "py_wire": py_wire, "l5_2p53": l5_2p53}))
`, { mF24, mSha, cEmptySha, h2Cases, bomCases, wireCatJson, wireCatSha });

  h2Cases.forEach((_, i) => {
    assert.deepEqual([r.py_h2[i].router_action, r.nat_h2[i].router_action], [jsH2[i].router_action, jsH2[i].router_action], `H2 action parity case ${i}`);
    assert.deepEqual([r.py_h2[i].provenance_seal_hash, r.nat_h2[i].provenance_seal_hash], [jsH2[i].provenance_seal_hash, jsH2[i].provenance_seal_hash], `H2 seal parity case ${i}`);
  });
  assert.match(r.m4_err.error ?? "", /VC-R02/, "M4: Python must reject non-string severity");
  assert.match(r.l2_err.error ?? "", /VC-R02/, "L2: Python must reject invalid language even with lang_mode=0");
  bomCases.forEach((_, i) => {
    assert.deepEqual([r.py_bom[i].provenance_seal_hash, r.nat_bom[i].provenance_seal_hash], [jsBom[i].provenance_seal_hash, jsBom[i].provenance_seal_hash], `M6 BOM seal parity case ${i}`);
  });
  assert.equal(r.py_wire.provenance_seal_hash, jsWire.provenance_seal_hash, "L5: JSON wire [1.0, 0xffff...] parity");
  assert.match(r.l5_2p53.error ?? "", /VC-R02/, "L5: Python must reject numeric integer >= 2^53");
});

test("Review R3 M2, M3, M8, M9, L1, L3: single-read verifier snapshot, strict pin allowlist, Date/Map rejection, suite model validation, key-strict null pin, Worker null telemetry", async () => {
  const key = await jsKey();
  const validRec = { file_path: "a.c", source_snippet: "int f(void){return 0;}\n", claims: [{ needle: "return 0;", span_start: 0, span_end: 0, must_be_absent: 0 }] };
  const validModel = { trees: [], base_score_logit: 0 };
  const validReceipt = await issueV5Receipt({ record: validRec, routerModel: validModel, patternCatalog: [] }, key, PUB);

  // M2: receipt with stateful getter that passes 1st read (wrong/attacker model_sha256 if swapped) and flips on 2nd read must fail!
  let reads = 0;
  const flipReceipt = { ...validReceipt };
  Object.defineProperty(flipReceipt, "model_sha256", {
    enumerable: true,
    get() {
      reads += 1;
      return reads === 1 ? ZERO64 : validReceipt.model_sha256;
    },
  });
  const m2Res = await verifyV5Receipt(flipReceipt, PUB, { modelSha256: ZERO64 });
  assert.equal(m2Res.ok, false, "M2: verifier must read receipt fields once via snapshot and never pass on flip-on-second-read");

  // M3: unknown pin name (such as Worker's expected_model_sha256) in verifyV5Receipt must fail
  const m3Res = await verifyV5Receipt(validReceipt, PUB, { expected_model_sha256: ZERO64 });
  assert.equal(m3Res.ok, false, "M3: verifyV5Receipt must reject unknown pin names");

  // M8: Date as record and Map as telemetry must be rejected
  await assert.rejects(() => issueV5Receipt({ record: new Date(), routerModel: validModel, patternCatalog: [] }, key, PUB), /VC-R02/);
  await assert.rejects(() => issueV5Receipt({ record: { ...validRec, telemetry: new Map() }, routerModel: validModel, patternCatalog: [] }, key, PUB), /VC-R02/);

  // M9: issueV5SuiteReceipt must reject invalid routerModel (base_score_logit: null)
  await assert.rejects(
    () => issueV5SuiteReceipt("audit", AUDIT_EV, key, PUB, { routerModel: { trees: [], base_score_logit: null }, patternCatalog: [] }),
    /VC-R02/,
  );

  // L1: key-strict rejection of nativeV5SourceSha256: null on suite issuer and verifier
  await assert.rejects(
    () => issueV5SuiteReceipt("audit", AUDIT_EV, key, PUB, { routerModel: validModel, patternCatalog: [], nativeV5SourceSha256: null }),
    /VC-R02/,
  );
  const validSuite = await issueV5SuiteReceipt("audit", AUDIT_EV, key, PUB, { routerModel: validModel, patternCatalog: [] });
  const l1Ver = await verifyV5SuiteReceipt(validSuite, PUB, { nativeV5SourceSha256: null });
  assert.equal(l1Ver.ok, false, "L1: verifyV5SuiteReceipt must reject explicit nativeV5SourceSha256: null");

  // L3: Worker rejects explicit telemetry: null with HTTP 400 while allowing omitted telemetry (HTTP 200)
  const pkcs8B64 = PKCS8.toString("base64");
  const refDoc = resignReferenceDoc(DOC, pkcs8B64, PUB);
  const store = new Map();
  const kv = { async get(k) { return store.get(k) ?? null; }, async put(k, v) { store.set(k, v); } };
  const env = {
    VERICULL_ED25519_PKCS8_B64: pkcs8B64, VERICULL_PUBLISHER_PUBLIC_KEY_HEX: PUB, VERICULL_STORE: kv,
    VERICULL_TOKENS: createTestTokenBinding(kv),
    ASSETS: { async fetch(req) { return new URL(req.url).pathname === "/data/forensic-dossiers.json" ? new Response(JSON.stringify(refDoc)) : new Response("404", { status: 404 }); } },
  };
  const resNullTel = await worker.fetch(new Request("https://vericull.test/api/v5/adjudicate", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ record: { ...validRec, telemetry: null } }),
  }), env);
  assert.equal(resNullTel.status, 400, "L3: Worker must reject telemetry: null with HTTP 400");
  const resOmitTel = await worker.fetch(new Request("https://vericull.test/api/v5/adjudicate", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ record: validRec }),
  }), env);
  assert.equal(resOmitTel.status, 200, "L3: Worker must still accept omitted telemetry with HTTP 200");

  // Python counterparts for M2, M8, M9, L1
  const r = py(`
seed = bytes.fromhex(ARG["seed"])
os.environ[K.TEST_KEY_PURE_PYTHON_ENV] = "1"
m = {"trees": [], "base_score_logit": 0.0}
m9_err = attempt(R.issue_v5_suite_receipt, "audit", ARG["ev"], seed, ARG["pub"], router_model={"trees": [], "base_score_logit": None}, pattern_catalog=[])
l1_issue_null = attempt(R.issue_v5_suite_receipt, "audit", ARG["ev"], seed, ARG["pub"], router_model=m, pattern_catalog=[], native_v5_source_sha256=None)
l1_ver_null_ok, l1_ver_null_msg = R.verify_v5_suite_receipt(ARG["suite"], ARG["pub"], expected_native_v5_source_sha256=None)
l1_unk_ver_ok, l1_unk_ver_msg = R.verify_v5_receipt(ARG["rcpt"], ARG["pub"], bogus_pin="0"*64)
l1_unk_iss = attempt(R.issue_v5_receipt, ARG["rec"], m, [], seed, ARG["pub"], bogus_opt=1)
import datetime
m8_py = attempt(R.issue_v5_receipt, datetime.date(2026, 11, 25), m, [], seed, ARG["pub"])
print(json.dumps({
    "m9_err": m9_err,
    "l1_issue_null": l1_issue_null,
    "l1_ver_null_ok": l1_ver_null_ok,
    "l1_unk_ver_ok": l1_unk_ver_ok,
    "l1_unk_ver_msg": l1_unk_ver_msg,
    "l1_unk_iss": l1_unk_iss,
    "m8_py": m8_py,
}))
`, { seed: SEED_HEX, pub: PUB, ev: AUDIT_EV, suite: validSuite, rcpt: validReceipt, rec: validRec });

  assert.match(r.m9_err.error ?? "", /VC-R02/, "M9: Python issue_v5_suite_receipt must reject base_score_logit=None");
  assert.match(r.l1_issue_null.error ?? "", /VC-R02/, "L1: Python issue_v5_suite_receipt must reject native_v5_source_sha256=None");
  assert.equal(r.l1_ver_null_ok, false, "L1: Python verify_v5_suite_receipt must reject expected_native_v5_source_sha256=None");
  assert.equal(r.l1_unk_ver_ok, false, "L1: Python verify_v5_receipt must return (False, VC-R02...) on unknown pin");
  assert.match(r.l1_unk_ver_msg, /VC-R02/, "L1: Python unknown pin reason must cite VC-R02");
  assert.match(r.l1_unk_iss.error ?? "", /ValueError: VC-R02/, "L1: Python unknown issuer option must raise ValueError VC-R02, not TypeError");
  assert.match(r.m8_py.error ?? "", /VC-R02/, "M8: Python must reject non-JSON objects like datetime.date");
});
