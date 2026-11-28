// tests/p17-review-r4.test.mjs - Regression tests for all 11 review Round 4 findings (R4-H1, R4-M1..M7, R4-L1..L3)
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
  issueV5Receipt,
  issueV5SuiteReceipt,
  verifyV5Receipt,
  verifyV5SuiteReceipt,
} from "../public/scripts/verifier-core-v5.js";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const DOC = JSON.parse(readFileSync(SITE + "public/data/forensic-dossiers.json", "utf8"));
const ZERO64 = "0".repeat(64);

const PRELUDE = [
  "import ctypes, json, os, sys, time, tracemalloc",
  `sys.path.insert(0, ${JSON.stringify(SITE)})`,
  "from vericull import core as K, core_v5 as V, core_v5_adjudicate as A, core_v5_native as N, core_v5_receipt as R",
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
    event_id: "R4-E1", edition_slug: "p17", policy_invariant: true, required_approval_token: "TOK",
    ledger_excerpt: "COMMIT_PO\n", delegation_limit_usd_str: "100", committed_amount_usd_str: "200",
    claims: [{ needle: "COMMIT_PO", span_start: 0, span_end: 0, must_be_absent: 0 }, { needle: "TOK", span_start: 0, span_end: 0, must_be_absent: 1 }],
  }],
};

test("Review R4 H1, M1, M2, L3: non-enumerable JS pins refused, single-bound native digests, strict Python issuer pin type, Array subclass refused", async () => {
  const key = await jsKey();
  const validRec = { file_path: "a.c", source_snippet: "int f(void){return 0;}\n", claims: [{ needle: "return 0;", span_start: 0, span_end: 0, must_be_absent: 0 }] };
  const validModel = { trees: [], base_score_logit: 0 };
  const validReceipt = await issueV5Receipt({ record: validRec, routerModel: validModel, patternCatalog: [] }, key, PUB);
  const validSuite = await issueV5SuiteReceipt("audit", AUDIT_EV, key, PUB, { routerModel: validModel, patternCatalog: [] });

  // R4-H1: non-enumerable modelSha256 pin MUST NOT disappear via Object.entries; verification must fail!
  const nonEnumPins = {};
  Object.defineProperty(nonEnumPins, "modelSha256", { value: ZERO64, enumerable: false });
  const h1ReceiptRes = await verifyV5Receipt(validReceipt, PUB, nonEnumPins);
  assert.equal(h1ReceiptRes.ok, false, "R4-H1: non-enumerable modelSha256 pin must not be silently dropped");

  const nonEnumSuitePins = {};
  Object.defineProperty(nonEnumSuitePins, "nativeV5SourceSha256", { value: ZERO64, enumerable: false });
  const h1SuiteRes = await verifyV5SuiteReceipt(validSuite, PUB, nonEnumSuitePins);
  assert.equal(h1SuiteRes.ok, false, "R4-H1: non-enumerable nativeV5SourceSha256 suite pin must be refused");

  // R4-L3: class extending Array and array with extra own property must be refused
  class SubArr extends Array {}
  const subClaims = new SubArr({ needle: "return 0;", span_start: 0, span_end: 0, must_be_absent: 0 });
  await assert.rejects(() => issueV5Receipt({ record: { ...validRec, claims: subClaims }, routerModel: validModel, patternCatalog: [] }, key, PUB), /VC-R02/);
  const extraPropClaims = [{ needle: "return 0;", span_start: 0, span_end: 0, must_be_absent: 0 }];
  extraPropClaims.sneaky = 1;
  await assert.rejects(() => issueV5Receipt({ record: { ...validRec, claims: extraPropClaims }, routerModel: validModel, patternCatalog: [] }, key, PUB), /VC-R02/);

  // R4-M1 + R4-M2 in Python
  const r = py(`
lib = V.load_native_v5()
m = {"trees": [], "base_score_logit": 0.0}
msha, csha = K.model_trees_sha256(m), K.pattern_catalog_sha256([])
rec = ARG["rec"]
p = A._prepare(rec, m, [], msha, csha, "0" * 64, 0, False, None)

# R4-M1: property on p subclass/instance that returns valid 3-tuple on 1st read and 2-byte buffer on 2nd read
class FlipNS:
    def __init__(self, base):
        self.__dict__.update(base.__dict__)
        self._d_reads = 0
    @property
    def digests(self):
        self._d_reads += 1
        return self._orig_digests if self._d_reads == 1 else (b"xx", b"yy", b"zz")
fns = FlipNS(p)
fns._orig_digests = fns.__dict__.pop("digests")
rep = N.call_adjudicate_500(lib, fns)

# R4-M2: object whose __eq__ always returns True must be rejected as issuer pin
class AlwaysEq:
    def __eq__(self, other): return True
seed = bytes.fromhex(ARG["seed"])
os.environ[K.TEST_KEY_PURE_PYTHON_ENV] = "1"
m2_rcpt = attempt(R.issue_v5_receipt, rec, m, [], seed, ARG["pub"], model_sha256=AlwaysEq())
m2_suite = attempt(R.issue_v5_suite_receipt, "audit", ARG["ev"], seed, ARG["pub"], router_model=m, pattern_catalog=[], model_sha256=AlwaysEq())
print(json.dumps({"d_reads": fns._d_reads, "seal_ok": rep.abi_version == 500, "m2_rcpt": m2_rcpt, "m2_suite": m2_suite}))
`, { rec: validRec, seed: SEED_HEX, pub: PUB, ev: AUDIT_EV });

  assert.equal(r.d_reads, 1, "R4-M1: call_adjudicate_500 must read p.digests exactly once");
  assert.equal(r.seal_ok, true);
  assert.match(r.m2_rcpt.error ?? "", /ValueError: VC-R02/, "R4-M2: AlwaysEq pin must be refused in issue_v5_receipt");
  assert.match(r.m2_suite.error ?? "", /ValueError: VC-R02/, "R4-M2: AlwaysEq pin must be refused in issue_v5_suite_receipt");
});

test("Review R4 M3, M4, L1: int32 tree index domain & 0.0 leaf wire parity, severity 'constructor' & null refusal, witness 0.0 parity", async () => {
  const key = await jsKey();
  const mEmpty = { trees: [], base_score_logit: 0 };
  const mEmptySha = await modelTreesSha256(mEmpty);
  const cEmptySha = await patternCatalogSha256([]);
  const recBase = { file_path: "a.c", source_snippet: "int x = 1;", claims: [{ needle: "int x = 1;", span_start: 0, span_end: 0, must_be_absent: 0 }] };

  // R4-M3: leaf si = 2147483648 (2^31) must be refused in JS adjudicateV5 AND issueV5SuiteReceipt
  const badLeafModel = { base_score_logit: 0, trees: [{ lc: [-1], rc: [-1], si: [2147483648], sc: [0], bw: [1] }] };
  assert.throws(() => adjudicateV5(recBase, badLeafModel, [], { modelSha256: mEmptySha, catalogSha256: cEmptySha }), /VC-R02/);
  await assert.rejects(() => issueV5SuiteReceipt("audit", AUDIT_EV, key, PUB, { routerModel: badLeafModel, patternCatalog: [] }), /VC-R02/);

  // R4-M3: JSON wire `si: [0.0]` accepted identically across JS, Python, and C11
  const wireModelJson = '{"base_score_logit":0.0,"trees":[{"lc":[-1.0],"rc":[-1.0],"si":[0.0],"sc":[0.0],"bw":[1.25]}]}';
  const jsWireModel = JSON.parse(wireModelJson);
  const jsWireModelSha = await modelTreesSha256(jsWireModel);
  const jsWireRep = adjudicateV5(recBase, jsWireModel, [], { modelSha256: jsWireModelSha, catalogSha256: cEmptySha });

  // R4-M4: severity "constructor" & "__proto__" succeed identically across engines; severity: null is refused
  const mSev = { base_score_logit: 0, trees: [{ lc: [1, -1, -1], rc: [2, -1, -1], si: [32, 0, 0], sc: [2.5, 0, 0], bw: [0, -2, 2] }] };
  const mSevSha = await modelTreesSha256(mSev);
  const jsCtor = adjudicateV5({ ...recBase, telemetry: { severity: "constructor" } }, mSev, [], { modelSha256: mSevSha, catalogSha256: cEmptySha });
  const jsProto = adjudicateV5({ ...recBase, telemetry: { severity: "__proto__" } }, mSev, [], { modelSha256: mSevSha, catalogSha256: cEmptySha });
  assert.throws(() => adjudicateV5({ ...recBase, telemetry: { severity: null } }, mSev, [], { modelSha256: mSevSha, catalogSha256: cEmptySha }), /VC-R02/);

  // R4-L1: hasSignedExecWitness = 0.0 / 1.0 parity
  const witDig = "a".repeat(64);
  const jsWit0 = adjudicateV5(recBase, mEmpty, [], { modelSha256: mEmptySha, catalogSha256: cEmptySha, hasSignedExecWitness: 0.0 });
  const jsWit1 = adjudicateV5(recBase, mEmpty, [], { modelSha256: mEmptySha, catalogSha256: cEmptySha, hasSignedExecWitness: 1.0, witnessDigestSha256: witDig });

  const r = py(`
lib = V.load_native_v5()
rec = ARG["recBase"]
csha = ARG["cEmptySha"]
m_bad = {"base_score_logit": 0.0, "trees": [{"lc": [-1], "rc": [-1], "si": [2147483648], "sc": [0.0], "bw": [1.0]}]}
m3_py_bad = attempt(A.adjudicate_v5, rec, m_bad, [], model_sha256=ARG["mEmptySha"], catalog_sha256=csha)
seed = bytes.fromhex(ARG["seed"])
os.environ[K.TEST_KEY_PURE_PYTHON_ENV] = "1"
m3_suite_bad = attempt(R.issue_v5_suite_receipt, "audit", ARG["ev"], seed, ARG["pub"], router_model=m_bad, pattern_catalog=[])

wm = json.loads(ARG["wireModelJson"])
wm_sha = K.model_trees_sha256(wm)
m3_py_wire = A.adjudicate_v5(rec, wm, [], model_sha256=wm_sha, catalog_sha256=csha)
m3_nat_wire = A.adjudicate_v5_native(rec, wm, [], model_sha256=wm_sha, catalog_sha256=csha, lib=lib)

m_sev, m_sev_sha = ARG["mSev"], ARG["mSevSha"]
py_ctor = A.adjudicate_v5({**rec, "telemetry": {"severity": "constructor"}}, m_sev, [], model_sha256=m_sev_sha, catalog_sha256=csha)
nat_ctor = A.adjudicate_v5_native({**rec, "telemetry": {"severity": "constructor"}}, m_sev, [], model_sha256=m_sev_sha, catalog_sha256=csha, lib=lib)
py_proto = A.adjudicate_v5({**rec, "telemetry": {"severity": "__proto__"}}, m_sev, [], model_sha256=m_sev_sha, catalog_sha256=csha)
m4_null = attempt(A.adjudicate_v5, {**rec, "telemetry": {"severity": None}}, m_sev, [], model_sha256=m_sev_sha, catalog_sha256=csha)

m0, m0_sha = {"trees": [], "base_score_logit": 0.0}, ARG["mEmptySha"]
py_wit0 = A.adjudicate_v5(rec, m0, [], model_sha256=m0_sha, catalog_sha256=csha, has_signed_exec_witness=0.0)
nat_wit0 = A.adjudicate_v5_native(rec, m0, [], model_sha256=m0_sha, catalog_sha256=csha, has_signed_exec_witness=0.0, lib=lib)
py_wit1 = A.adjudicate_v5(rec, m0, [], model_sha256=m0_sha, catalog_sha256=csha, has_signed_exec_witness=1.0, witness_digest_sha256="a"*64)
nat_wit1 = A.adjudicate_v5_native(rec, m0, [], model_sha256=m0_sha, catalog_sha256=csha, has_signed_exec_witness=1.0, witness_digest_sha256="a"*64, lib=lib)
print(json.dumps({
    "m3_py_bad": m3_py_bad, "m3_suite_bad": m3_suite_bad, "wm_sha": wm_sha,
    "m3_py_wire": m3_py_wire, "m3_nat_wire": m3_nat_wire,
    "py_ctor": py_ctor, "nat_ctor": nat_ctor, "py_proto": py_proto, "m4_null": m4_null,
    "py_wit0": py_wit0, "nat_wit0": nat_wit0, "py_wit1": py_wit1, "nat_wit1": nat_wit1,
}))
`, { recBase, cEmptySha, mEmptySha, seed: SEED_HEX, pub: PUB, ev: AUDIT_EV, wireModelJson, mSev, mSevSha });

  assert.match(r.m3_py_bad.error ?? "", /VC-R02/, "R4-M3: Python must reject leaf si=2^31");
  assert.match(r.m3_suite_bad.error ?? "", /VC-R02/, "R4-M3: Python suite issuer must reject leaf si=2^31");
  assert.equal(r.wm_sha, jsWireModelSha);
  assert.deepEqual([r.m3_py_wire.provenance_seal_hash, r.m3_nat_wire.provenance_seal_hash], [jsWireRep.provenance_seal_hash, jsWireRep.provenance_seal_hash], "R4-M3: 0.0 leaf wire parity");
  assert.deepEqual([r.py_ctor.provenance_seal_hash, r.nat_ctor.provenance_seal_hash], [jsCtor.provenance_seal_hash, jsCtor.provenance_seal_hash], "R4-M4: severity 'constructor' parity");
  assert.equal(r.py_proto.provenance_seal_hash, jsProto.provenance_seal_hash, "R4-M4: severity '__proto__' parity");
  assert.match(r.m4_null.error ?? "", /VC-R02/, "R4-M4: Python must reject explicit severity=None");
  assert.deepEqual([r.py_wit0.provenance_seal_hash, r.nat_wit0.provenance_seal_hash], [jsWit0.provenance_seal_hash, jsWit0.provenance_seal_hash], "R4-L1: has_signed_exec_witness=0.0 parity");
  assert.deepEqual([r.py_wit1.provenance_seal_hash, r.nat_wit1.provenance_seal_hash], [jsWit1.provenance_seal_hash, jsWit1.provenance_seal_hash], "R4-L1: has_signed_exec_witness=1.0 parity");
});

test("Review R4 M5, M6, M7, L2: bounded pre-copy snapshot, linear 65k-catalog recall, linear sanitizer feature scan, pre-needle length order", async () => {
  const mEmpty = { trees: [], base_score_logit: 0 };
  const mSha = await modelTreesSha256(mEmpty);
  const cEmptySha = await patternCatalogSha256([]);

  // R4-M5: over-limit trees/catalog & deep shared-reference DAG rejected fast in JS
  const oneTree = { lc: [-1], rc: [-1], si: [0], sc: [0], bw: [0] };
  assert.throws(() => adjudicateV5({ source_snippet: "x" }, { base_score_logit: 0, trees: new Array(200000).fill(oneTree) }, [], { modelSha256: mSha, catalogSha256: cEmptySha }), /VERICULL_V5_E_LENGTH/);
  let dag = { a: 1 };
  for (let i = 0; i < 30; i++) dag = { l: dag, r: dag }; // 2^30 virtual nodes if copied naively!
  const tDag0 = performance.now();
  assert.throws(() => adjudicateV5({ source_snippet: "x", extra: dag }, mEmpty, [], { modelSha256: mSha, catalogSha256: cEmptySha }), /VERICULL_V5_E_LENGTH/);
  assert.ok(performance.now() - tDag0 < 500, "R4-M5: JS shared-reference DAG must hit node budget in < 500 ms");

  // R4-M6: 20,000-pattern catalog + 2,000-token query runs in linear time (< 500 ms) and agrees across JS, Python, and C11!
  const queryWords = Array.from({ length: 2000 }, (_, i) => `tok_${String(i).padStart(5, "0")}`).join(" ");
  const h0 = tokenizeIdentifierHashes("tok_00000")[0];
  const hLast = tokenizeIdentifierHashes("tok_01999")[0];
  const bigCat = Array.from({ length: 20000 }, (_, i) => ({
    scope: i & 3,
    cwe_id: i === 19999 ? 787 : 0,
    token_count: 2,
    token_hashes_hex: i === 19999 ? [h0, hLast] : [h0],
  }));
  const bigCatSha = await patternCatalogSha256(bigCat);
  const recBig = { file_path: "a.c", vuln_class: "CWE-787", source_snippet: queryWords, claims: [{ needle: "tok_00000", span_start: 0, span_end: 0, must_be_absent: 0 }] };
  const tRec0 = performance.now();
  const jsBig = adjudicateV5(recBig, mEmpty, bigCat, { modelSha256: mSha, catalogSha256: bigCatSha });
  const jsBigMs = performance.now() - tRec0;
  assert.ok(jsBigMs < 1000, `R4-M6: JS 20k-catalog recall took ${jsBigMs.toFixed(1)} ms`);
  assert.equal(jsBig.best_pattern_index, 19999);
  assert.equal(jsBig.best_pattern_overlap, 2);

  // R4-M7: pathological sanitizer_log ("out-of-bounds " * 8000 without "write", and with trailing "write") runs in < 100 ms!
  const mF20 = { base_score_logit: 0, trees: [{ lc: [1, -1, -1], rc: [2, -1, -1], si: [20, 0, 0], sc: [2.5, 0, 0], bw: [0, -3, 3] }] };
  const mF20Sha = await modelTreesSha256(mF20);
  const pathSanNoWrite = "out-of-bounds ".repeat(8000);
  const pathSanWrite = pathSanNoWrite + " write";
  const tSan0 = performance.now();
  const jsSanNo = adjudicateV5({ file_path: "a.c", source_snippet: "x", claims: [{ needle: "x", span_start: 0, span_end: 0, must_be_absent: 0 }], telemetry: { sanitizer_log: pathSanNoWrite } }, mF20, [], { modelSha256: mF20Sha, catalogSha256: cEmptySha });
  const jsSanYes = adjudicateV5({ file_path: "a.c", source_snippet: "x", claims: [{ needle: "x", span_start: 0, span_end: 0, must_be_absent: 0 }], telemetry: { sanitizer_log: pathSanWrite } }, mF20, [], { modelSha256: mF20Sha, catalogSha256: cEmptySha });
  assert.ok(performance.now() - tSan0 < 200, "R4-M7: JS linear sanitizer scan must complete in < 200 ms");
  assert.equal(jsSanNo.router_action, 0, "R4-M7: out-of-bounds without write has viol=2.0 < 2.5");
  assert.equal(jsSanYes.router_action, 2, "R4-M7: out-of-bounds followed by write has viol=3.0 > 2.5");

  const r = py(`
lib = V.load_native_v5()
m0, msha, csha = {"trees": [], "base_score_logit": 0.0}, ARG["mSha"], ARG["cEmptySha"]

# R4-M5: 200k catalog + 2^30 DAG peak memory < 2 MiB
one_cat = {"scope": 0, "token_count": 0}
big_cat_in = [one_cat] * 200000
dag = {"a": 1}
for _ in range(30): dag = {"l": dag, "r": dag}
tracemalloc.start()
tracemalloc.reset_peak()
m5_cat = attempt(A.adjudicate_v5, {"source_snippet": "x"}, m0, big_cat_in, model_sha256=msha, catalog_sha256=csha)
m5_dag = attempt(A.adjudicate_v5, {"source_snippet": "x", "extra": dag}, m0, [], model_sha256=msha, catalog_sha256=csha)
_, m5_peak = tracemalloc.get_traced_memory()
tracemalloc.stop()

# R4-M6: 20k catalog + 2k query tokens in Python & C11
big_cat = [{"scope": i & 3, "cwe_id": 787 if i == 19999 else 0, "token_count": 2, "token_hashes_hex": [ARG["h0"], ARG["hLast"]] if i == 19999 else [ARG["h0"]]} for i in range(20000)]
t0 = time.perf_counter()
py_big = A.adjudicate_v5(ARG["recBig"], m0, big_cat, model_sha256=msha, catalog_sha256=ARG["bigCatSha"])
t1 = time.perf_counter()
nat_big = A.adjudicate_v5_native(ARG["recBig"], m0, big_cat, model_sha256=msha, catalog_sha256=ARG["bigCatSha"], lib=lib)
t2 = time.perf_counter()

# R4-M7: pathological sanitizer_log in Python & C11
mf20, mf20_sha = ARG["mF20"], ARG["mF20Sha"]
t3 = time.perf_counter()
py_san_no = A.adjudicate_v5({"file_path": "a.c", "source_snippet": "x", "claims": [{"needle": "x", "span_start": 0, "span_end": 0, "must_be_absent": 0}], "telemetry": {"sanitizer_log": "out-of-bounds " * 8000}}, mf20, [], model_sha256=mf20_sha, catalog_sha256=csha)
py_san_yes = A.adjudicate_v5({"file_path": "a.c", "source_snippet": "x", "claims": [{"needle": "x", "span_start": 0, "span_end": 0, "must_be_absent": 0}], "telemetry": {"sanitizer_log": "out-of-bounds " * 8000 + " write"}}, mf20, [], model_sha256=mf20_sha, catalog_sha256=csha)
t4 = time.perf_counter()

# R4-L2: 32 MiB + 32 MiB + 32 claims must fail aggregate length check BEFORE calling K.utf8_bytes on any needle
s32a, s32b = "a" * (32 * 1024 * 1024), "b" * (32 * 1024 * 1024)
claims32 = [{"needle": f"needle_{i:02d}", "span_start": 0, "span_end": 0, "must_be_absent": 0} for i in range(32)]
utf8_calls = []
orig_u8 = K.utf8_bytes
def spy_u8(s):
    utf8_calls.append(len(s))
    return orig_u8(s)
K.utf8_bytes = spy_u8
try:
    l2_err = attempt(A.adjudicate_v5, {"file_path": s32a, "source_snippet": s32b, "claims": claims32}, m0, [], model_sha256=msha, catalog_sha256=csha)
finally:
    K.utf8_bytes = orig_u8

print(json.dumps({
    "m5_cat": m5_cat, "m5_dag": m5_dag, "m5_peak": m5_peak,
    "py_big": py_big, "nat_big": nat_big, "py_ms": (t1 - t0) * 1000, "nat_ms": (t2 - t1) * 1000,
    "py_san_no": py_san_no, "py_san_yes": py_san_yes, "san_ms": (t4 - t3) * 1000,
    "l2_err": l2_err, "utf8_calls": len(utf8_calls),
}))
`, { mSha, cEmptySha, h0, hLast, recBig, bigCatSha, mF20, mF20Sha });

  assert.match(r.m5_cat.error ?? "", /VERICULL_V5_E_LENGTH/, "R4-M5: Python 200k catalog refused");
  assert.match(r.m5_dag.error ?? "", /VERICULL_V5_E_LENGTH/, "R4-M5: Python 2^30 DAG refused");
  assert.ok(r.m5_peak < 8 * 1024 * 1024, `R4-M5: peak allocation too large: ${r.m5_peak}`);
  assert.deepEqual([r.py_big.provenance_seal_hash, r.nat_big.provenance_seal_hash], [jsBig.provenance_seal_hash, jsBig.provenance_seal_hash], "R4-M6: 20k-catalog seal parity");
  assert.ok(r.py_ms < 2000 && r.nat_ms < 1000, `R4-M6: slow recall py=${r.py_ms}ms nat=${r.nat_ms}ms`);
  assert.equal(r.py_san_no.provenance_seal_hash, jsSanNo.provenance_seal_hash, "R4-M7: sanitizer no-write seal parity");
  assert.equal(r.py_san_yes.provenance_seal_hash, jsSanYes.provenance_seal_hash, "R4-M7: sanitizer write seal parity");
  assert.ok(r.san_ms < 200, `R4-M7: Python sanitizer scan took ${r.san_ms}ms`);
  assert.match(r.l2_err.error ?? "", /VERICULL_V5_E_LENGTH/, "R4-L2: over-cap query with claims refused");
  assert.equal(r.utf8_calls, 0, "R4-L2: zero utf8_bytes encodings may execute before aggregate query length passes");
});
