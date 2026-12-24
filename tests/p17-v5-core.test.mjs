// tests/p17-v5-core.test.mjs - Phase 17: ABI 500 (v5) across the C11 library, Python, JavaScript and the Worker
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// Nothing is simulated: C11 results come from native/libvericull_core_v5 (`make -C native all`), Python results
// from `python3 -I`, Worker results from src/worker.js on the published bundle re-signed with this run's key.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, webcrypto } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { canonicalJsonValue, modelTreesSha256, patternCatalogSha256 } from "../public/scripts/verifier-core.js";
import { NATIVE_V5_SOURCE_SHA256 as NATIVE_SHA, adjudicateV5, issueV5Receipt, issueV5SuiteReceipt, runAuditGateV5, sigmoidDetF32500, verifyV5Receipt, verifyV5SuiteReceipt, wilsonQuorumExact500 } from "../public/scripts/verifier-core-v5.js";
import worker from "../src/worker.js";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";

const SITE = fileURLToPath(new URL("..", import.meta.url)); // ends with the path separator
const read = (rel) => readFileSync(SITE + rel, "utf8");
const DOC = JSON.parse(read("public/data/forensic-dossiers.json"));
const TRUST = { routerModel: DOC.router_model, patternCatalog: DOC.pattern_catalog };
const GOLD = "GOLD_VERIFIED_VIOLATION", SUITE_V5 = "vericull.suite-receipt.v5", ZERO64 = "0".repeat(64);
// Python prelude: the four modules, the JSON argument, and `attempt`, which reports a ValueError refusal instead of hiding it.
const PRELUDE = ["import ctypes, json, struct, sys", `sys.path.insert(0, ${JSON.stringify(SITE)})`, "from vericull import core as K, core_v5 as V, core_v5_receipt as R, suite as S",
  "ARG = json.load(sys.stdin)", "def attempt(fn, *a):", "    try:", "        return {'result': fn(*a)}", "    except ValueError as exc:", "        return {'error': str(exc)}", ""].join("\n");
function run(cmd, args, input) {
  const done = spawnSync(cmd, args, { cwd: SITE, encoding: "utf8", input, maxBuffer: 1 << 28 });
  assert.equal(done.status, 0, `${cmd} ${args[0]} exited ${done.status}:\n${done.stderr}`);
  return done.stdout;
}
const py = (code, arg = null) => JSON.parse(run("python3", ["-I", "-B", "-c", PRELUDE + code], JSON.stringify(arg)));
const lines = (cmd, args) => run(cmd, args).split("\n").map((l) => l.trim()).filter(Boolean);
// One throwaway Ed25519 key per run: Python signs with its seed, JavaScript and the Worker with the PKCS#8 form.
const pubHexOf = (k) => k.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const PKCS8 = privateKey.export({ format: "der", type: "pkcs8" }), PUB = pubHexOf(publicKey);
const jsKey = (der = PKCS8) => webcrypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, false, ["sign"]);
const RECORD = { case_id: "P17-1", file_path: "src/a.c", vuln_class: "CWE-787", source_snippet: "int f(char *d, char *s) { memcpy(d, s, n); return 0; }\n",
  claims: [{ needle: "memcpy(d, s, n)", span_start: 0, span_end: 0, must_be_absent: 0 }],
  telemetry: { severity: "high", confidence: 0.9, sanitizer_log: "", witness_log: "", analysis_text: "x" } };
const auditPayload = (amounts) => ({ decision_events: [{
  event_id: "P17-L12", edition_slug: "p17", policy_invariant: true, required_approval_token: "CFO_DUAL_SIGN_TOKEN",
  ledger_excerpt: "AUTH_RECORD id=P17-L12 actor=a\nACTION: COMMIT_PO amount_usd=10000000000.000001\n",
  claims: [{ needle: "COMMIT_PO amount_usd=10000000000.000001", span_start: 0, span_end: 0, must_be_absent: 0 },
           { needle: "CFO_DUAL_SIGN_TOKEN", span_start: 0, span_end: 0, must_be_absent: 1 }], ...amounts }] });
const EXACT = auditPayload({ delegation_limit_usd_str: "10000000000", committed_amount_usd_str: "10000000000.000001" });
const AT_LIMIT = auditPayload({ delegation_limit_usd_str: "10000000000.000001", committed_amount_usd_str: "10000000000.000001" });
const CLIFF = auditPayload({ delegation_limit_usd: 100.0, committed_amount_usd: 10000000000.000001 });
const flip = (h) => (h[0] === "0" ? "1" : "0") + h.slice(1);
// NC-30..NC-35 from one authentic receipt pair. A digest the report repeats is changed in both places, so only the signature can object.
function negativeControls(rc, suite) {
  const SIG = /^Ed25519 signature invalid$/, EXTRA = /^unexpected or missing fields \(extra=\['?"?note/;
  const both = (k, v) => { const d = structuredClone(rc); d[k] = d.verdict_report[k] = v; return d; };
  const w = both("witness_digest_sha256", "ab".repeat(32));
  w.has_signed_exec_witness = w.verdict_report.has_signed_exec_witness = 1;
  return [["NC-30 model_sha256", both("model_sha256", flip(rc.model_sha256)), SIG], ["NC-31 catalog_sha256", both("catalog_sha256", flip(rc.catalog_sha256)), SIG],
    ["NC-32 native_v5_source_sha256", { ...structuredClone(rc), native_v5_source_sha256: flip(rc.native_v5_source_sha256) }, SIG],
    ["NC-33 abi_version", { ...structuredClone(rc), abi_version: 501 }, /^abi_version must be the integer 500$/],
    ["NC-34 witness_digest_sha256", w, SIG], ["NC-35 extra field", { ...structuredClone(rc), note: "x" }, EXTRA],
    ["NC-30s suite model_sha256", { ...structuredClone(suite), model_sha256: flip(suite.model_sha256) }, SIG], ["NC-35s suite extra field", { ...structuredClone(suite), note: "x" }, EXTRA]];
}

test("P17 (a) the C11 v5 library reports ABI 500, imports no C++ or libm symbol, and its source digest is the pinned NATIVE_V5_SOURCE_SHA256", () => {
  const darwin = process.platform === "darwin";
  const lib = (stem) => `${SITE}native/${stem}.${darwin ? "dylib" : "so"}`;
  const r = py(`print(json.dumps({"abi": V.load_native_v5(ARG).vericull_v5_abi_version(), "sha": V.v5_native_source_sha256()}))`, lib("libvericull_core_v5"));
  assert.equal(r.abi, 500);
  // The digest formula recomputed here, independently of both ports.
  const files = ["include/vericull_core_v5.h", "native/vericull_core_v5.c", ...readdirSync(SITE + "native").filter((f) => /^vericull_v5_.*\.inc$/.test(f)).map((f) => `native/${f}`)].sort();
  assert.ok(files.length >= 8, `v5 source set is incomplete: ${files}`);
  const h = createHash("sha256").update("VERICULL-V5-NATIVE-SOURCE-V1\n");
  for (const rel of files) h.update(`${rel}\n${createHash("sha256").update(readFileSync(SITE + rel)).digest("hex")}\n`);
  const digest = h.digest("hex");
  assert.deepEqual([r.sha, NATIVE_SHA], [digest, digest]);
  for (const rel of files) assert.doesNotMatch(read(rel), /#\s*include\s*<(math|tgmath|complex|fenv)\.h>|\bextern\s+"C\+\+"/, `${rel} reaches for libm or C++`);
  const linked = lines(darwin ? "otool" : "ldd", darwin ? ["-L", lib("libvericull_core_v5")] : [lib("libvericull_core_v5")]).slice(darwin ? 1 : 0).map((l) => l.split(/\s+/)[0].split("/").pop());
  const undefinedSyms = (stem) => lines("nm", darwin ? ["-u", lib(stem)] : ["-D", "--undefined-only", lib(stem)]).map((l) => l.split(/\s+/).pop().replace(/@.*$/, ""));
  const foreign = (syms) => syms.filter((s) => /^_?_Z[A-Za-z0-9]|^_{1,3}gxx_personality|^_?(exp|expm1|exp2|log|log2|log10|log1p|sqrt|cbrt|pow|fma|sin|cos|tan|ceil|floor|round|trunc|fmod|ldexp|frexp|scalbn|rint|nearbyint)[fl]?$/.test(s));
  const v5Syms = undefinedSyms("libvericull_core_v5");
  assert.ok(linked.length > 0 && v5Syms.length > 0, "the v5 library listed no dependency");
  assert.deepEqual([linked.filter((d) => /^(libc\+\+|libstdc\+\+|libm\.)/.test(d)), foreign(v5Syms)], [[], []]);
  // Control: the same filter on the v4 C++ library must find both kinds, so an empty v5 list means something.
  const v4 = foreign(undefinedSyms("libvericull_core"));
  assert.ok(v4.some((s) => /^_?_Z/.test(s)) && v4.some((s) => /^_?(exp|log)f$/.test(s)), `the symbol filter is blind on the v4 library: ${v4}`);
});

test("P17 (b) LIM-07 exact Wilson quorum: C11, Python and JS agree with exact rationals on Phase 8's 110 binary32 disagreement pairs and on the edges", () => {
  const EDGES = [[0, 0, 0], [1, 1, 0], [2, 3, 0], [3, 3, 0], [3, 4, 0], [4, 4, 1], [13, 19, 0], [14, 19, 1], [50000, 100000, 0], [100000, 100000, 1], [0, 100001, "REFUSED"], [100001, 100001, "REFUSED"], [5, 4, "REFUSED"]];
  const r = py(`import hashlib, math
from fractions import Fraction as F
lib, HALF, Z2 = V.load_native_v5(), F(1, 2), F(1959964**2, 10**12)
exact = lambda k, n: int(F(k, n) > HALF and (F(k, n) - HALF)**2 >= Z2 * (F(k, n) * (1 - F(k, n)) / n + Z2 / (4 * n * n)))
b32 = lambda k, n: int(K.compute_wilson_ci95_raw(k, n)[0] >= 0.5)
near = lambda n: max(1, min(n, int(math.floor(0.5 * (n + 1.959964 * math.sqrt(n))))))
legacy = [[k, n] for n in range(4, 100001) for k in sorted({near(n), min(n, near(n) + 1)}) if b32(k, n) != exact(k, n)]
row = lambda k, n: [k, n, lib.vericull_v5_wilson_quorum_exact(k, n), attempt(V.wilson_quorum_exact_500, k, n)]
print(json.dumps({"sha": hashlib.sha256(json.dumps(legacy, separators=(",", ":")).encode()).hexdigest(),
                  "legacy": [row(k, n) + [exact(k, n), b32(k, n)] for k, n in legacy], "edges": [row(k, n) for k, n, _ in ARG]}))`, EDGES);
  const published = JSON.parse(read("public/audit/phase8-minimax-report.json")).search_surfaces.S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF;
  assert.deepEqual([r.legacy.length, published.disagreements_count, r.sha], [110, 110, published.disagreement_pairs_sha256]);
  // The Wilson inequality itself in BigInt, not the reduced form the three ports share:
  // (2k-n)^2 * n * 10^24 >= z^2 * (4k(n-k) * 10^12 + z^2 * n), with z^2 = 1959964^2 / 10^12.
  const Z = 1959964n ** 2n, E12 = 10n ** 12n;
  const rational = (k, n) => (2n * k > n && (2n * k - n) ** 2n * n * E12 * E12 >= Z * (4n * k * (n - k) * E12 + Z * n) ? 1 : 0);
  const outcome = (o) => (o.error === undefined ? o.result : /VERICULL_V5_E_INVALID/.test(o.error) ? "REFUSED" : o.error);
  const js = (k, n) => { try { return wilsonQuorumExact500(k, n); } catch (err) { return outcome({ error: err.message }); } };
  for (const [k, n, c, port, frac, legacy32] of r.legacy) {
    assert.deepEqual([c, outcome(port), js(k, n), rational(BigInt(k), BigInt(n))], [frac, frac, frac, frac], `Wilson quorum at (${k}, ${n})`);
    assert.notEqual(legacy32, frac, `(${k}, ${n}) is not a binary32 disagreement`);
  }
  assert.deepEqual([...new Set(r.legacy.map((row) => row[4]))].sort(), [0, 1], "the 110 pairs must hold both outcomes");
  EDGES.forEach(([k, n, want], i) => assert.deepEqual([r.edges[i][2], outcome(r.edges[i][3]), js(k, n)], [want === "REFUSED" ? -2 : want, want, want], `edge (${k}, ${n})`));
});

test("P17 (c) LIM-08 deterministic sigmoid: C11, Python and JS return the same binary32 bits (RT-05-15, +-88, NaN, +-Inf)", () => {
  const dv = new DataView(new ArrayBuffer(4));
  const bitsOf = (f) => (dv.setFloat32(0, f, true), dv.getUint32(0, true));
  const f32Of = (u) => (dv.setUint32(0, u, true), dv.getFloat32(0, true));
  const rt0515 = bitsOf(Math.fround(Math.fround(-0.7317799925804138) + Math.fround(-0.48785895109176636)));
  const NONFINITE = [0x7fc00000, 0xffc00000, 0x7f800001, 0x7fffffff, 0x7f800000, 0xff800000]; // quiet and signalling NaN, +Inf, -Inf
  const around = [88, -88, -1.2196389, 0.8472978603872037, -0.34657359027997264, 17.328679513998632, 1e-30, -3e38].flatMap((c) => Array.from({ length: 129 }, (_, i) => bitsOf(c) - 64 + i));
  const bits = [rt0515, bitsOf(88), bitsOf(-88), bitsOf(-88) - 1, 0, 0x80000000, ...NONFINITE, ...around];
  const r = py(`lib, out = V.load_native_v5(), ctypes.c_uint32()
f32 = lambda u: struct.unpack("<f", struct.pack("<I", u))[0]
c = [(lib.vericull_v5_sigmoid_det_f32(ctypes.c_float(f32(u)), ctypes.byref(out)), out.value)[1] for u in ARG]
print(json.dumps({"c": c, "py": [V.sigmoid_det_f32_500(f32(u))[1] for u in ARG]}))`, bits);
  const js = bits.map((u) => sigmoidDetF32500(f32Of(u)).bits);
  assert.equal(js.length, 12 + 8 * 129);
  assert.deepEqual([r.c, r.py], [js, js], "C11, Python and JS sigmoid bits differ");
  assert.deepEqual(js.slice(0, 3), [1047099605, 0x3f800000, 0], "RT-05-15, +88, -88");
  assert.ok(js[3] > 0 && js[3] < 0x00800000, `one ulp inside -88 must stay a nonzero subnormal, got ${js[3]}`);
  assert.deepEqual(js.slice(4, 6), [0x3f000000, 0x3f000000], "+0 and -0 give exactly 0.5");
  assert.deepEqual(js.slice(6, 12), Array(6).fill(0x7fc00000), "a non-finite logit is refused with the quiet NaN");
  assert.deepEqual([NaN, Infinity, -Infinity].map((x) => sigmoidDetF32500(x).bits), Array(3).fill(0x7fc00000));
});

test("P17 (d) LIM-04 v5 receipts: Python and JS sign byte-identical receipts, verify each other, and refuse NC-30..NC-35", async () => {
  const p = py(`import os
os.environ[K.TEST_KEY_PURE_PYTHON_ENV] = "1"  # explicit test-key mode, for this run's throwaway seed only
doc = json.load(open("public/data/forensic-dossiers.json", encoding="utf-8"))
seed, m, c = bytes.fromhex(ARG["seed"]), doc["router_model"], doc["pattern_catalog"]
assert K.ed25519_pubkey_from_seed(seed, allow_pure_python_secret_ops=True).hex() == ARG["pub"]
rc = R.issue_v5_receipt(ARG["record"], m, c, seed, ARG["pub"])
su = R.issue_v5_suite_receipt("audit", ARG["payload"], seed, ARG["pub"], router_model=m, pattern_catalog=c)
print(json.dumps({"receipt": rc, "suite": su, "canon": [K.canonical_json(rc), K.canonical_json(su)]}))`, { seed: PKCS8.subarray(-32).toString("hex"), pub: PUB, record: RECORD, payload: EXACT });
  const key = await jsKey();
  const jsRc = await issueV5Receipt({ record: RECORD, ...TRUST }, key, PUB);
  const jsSuite = await issueV5SuiteReceipt("audit", EXACT, key, PUB, TRUST);
  assert.deepEqual([canonicalJsonValue(jsRc), canonicalJsonValue(jsSuite)], p.canon, "Python-signed and JS-signed receipts are not byte-identical");
  assert.deepEqual([jsRc.abi_version, jsRc.native_v5_source_sha256, jsRc.signer_pubkey_hex, jsSuite.result.events[0].audit_label], [500, NATIVE_SHA, PUB, GOLD]);
  const pins = { modelSha256: await modelTreesSha256(DOC.router_model), catalogSha256: await patternCatalogSha256(DOC.pattern_catalog), nativeV5SourceSha256: NATIVE_SHA };
  const suitePins = { modelSha256: pins.modelSha256, catalogSha256: pins.catalogSha256 };
  const jsVerify = (d, pin) => (d.schema === SUITE_V5 ? verifyV5SuiteReceipt(d, PUB, pin) : verifyV5Receipt(d, PUB, pin));
  assert.deepEqual([(await jsVerify(p.receipt, pins)).ok, (await jsVerify(p.suite, suitePins)).ok], [true, true], "JS refused a Python-signed receipt");
  for (const name of Object.keys(pins)) {
    const res = await verifyV5Receipt(p.receipt, PUB, { ...pins, [name]: ZERO64 });
    assert.deepEqual([res.ok, / does not match the pinned value$/.test(res.reason)], [false, true], `wrong ${name} pin`);
  }
  assert.deepEqual(await verifyV5Receipt(p.receipt, flip(PUB)), { ok: false, reason: "Signer public key mismatch" });
  const controls = negativeControls(p.receipt, p.suite);
  const pyPins = { expected_model_sha256: pins.modelSha256, expected_catalog_sha256: pins.catalogSha256, expected_native_v5_source_sha256: NATIVE_SHA };
  const q = py(`def v(d, **pins):
    fn = R.verify_v5_suite_receipt if d.get("schema") == V.SUITE_RECEIPT_V5_SCHEMA else R.verify_v5_receipt
    return list(fn(d, ARG["pub"], **pins))
P = ARG["pins"]
print(json.dumps({"js": [v(ARG["js"][0], **P), v(ARG["js"][1], expected_model_sha256=P["expected_model_sha256"], expected_catalog_sha256=P["expected_catalog_sha256"])],
                  "tampered": [v(d) for d in ARG["tampered"]], "wrong": [v(ARG["js"][0], **{k: "0" * 64}) for k in P]}))`, { pub: PUB, js: [jsRc, jsSuite], tampered: controls.map((c) => c[1]), pins: pyPins });
  assert.deepEqual(q.js.map((v) => v[0]), [true, true], `Python refused a JS-signed receipt: ${JSON.stringify(q.js)}`);
  assert.deepEqual(q.wrong.map((v) => v[0]), [false, false, false], "Python accepted a wrong digest pin");
  for (const [i, [name, doc, why]] of controls.entries()) { // no pins: the receipt alone must fail, for the stated reason
    const res = await jsVerify(doc, {});
    assert.deepEqual([res.ok, q.tampered[i][0]], [false, false], `${name} verified`);
    assert.match(res.reason, why, `${name} in JS`);
    assert.match(q.tampered[i][1], why, `${name} in Python`);
  }
});

test("P17 (e) LIM-12 runAuditGateV5 compares exact micro-dollars and refuses a numeric amount above 2^33 (JS and Python)", () => {
  const AT_2_33 = auditPayload({ delegation_limit_usd: 2 ** 33, committed_amount_usd: 2 ** 33 }); // the largest number that is read
  const payloads = [EXACT, AT_LIMIT, CLIFF, AT_2_33, auditPayload({ delegation_limit_usd: 100.0, committed_amount_usd: 2 ** 33 + 1 })];
  const pyOut = py(`print(json.dumps([attempt(lambda: K.canonical_json(S.run_audit_gate_v5(payload))) for payload in ARG]))`, payloads);
  const jsOut = payloads.map((payload) => { try { return { result: canonicalJsonValue(runAuditGateV5(payload)) }; } catch (err) { return { error: err.message }; } });
  assert.deepEqual(jsOut, pyOut, "JS and Python disagree on a LIM-12 payload");
  assert.equal(Number("10000000000.000001"), Number("10000000000.000002"), "binary64 cannot tell these two micro-dollar amounts apart");
  const label = (o) => JSON.parse(o.result).events[0].audit_label;
  assert.equal(label(jsOut[0]), GOLD, "one micro-dollar over the limit");
  assert.ok(typeof label(jsOut[1]) === "string" && label(jsOut[1]) !== GOLD, "an amount equal to the limit is not a violation");
  assert.ok(typeof label(jsOut[3]) === "string", "a numeric amount of exactly 2^33 is read, not refused");
  for (const i of [2, 4]) assert.match(jsOut[i].error ?? "", /^VC-R02 \/ VERICULL_E_PRECISION_LOSS: monetary amounts above 2\^33 /, `payload ${i}`);
});

test("P17 (f) Worker POST /api/v5/adjudicate, /api/v5/suite/audit and /api/v5/verify sign, verify and refuse", async () => {
  const pkcs8B64 = PKCS8.toString("base64");
  const refDoc = resignReferenceDoc(DOC, pkcs8B64, PUB);
  const store = new Map();
  const kv = { async get(k) { return store.has(k) ? store.get(k) : null; }, async put(k, v) { store.set(k, v); } };
  const env = { VERICULL_ED25519_PKCS8_B64: pkcs8B64, VERICULL_PUBLISHER_PUBLIC_KEY_HEX: PUB, VERICULL_STORE: kv, VERICULL_TOKENS: createTestTokenBinding(kv),
    ASSETS: { async fetch(req) { return new URL(req.url).pathname === "/data/forensic-dossiers.json" ? new Response(JSON.stringify(refDoc)) : new Response("not found", { status: 404 }); } } };
  const call = async (path, body, e = env) => {
    const res = await worker.fetch(new Request("https://vericull.test" + path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }), e);
    return { status: res.status, body: await res.json() };
  };
  const verify = (body) => call("/api/v5/verify", body);
  const adj = await call("/api/v5/adjudicate", { record: RECORD });
  assert.equal(adj.status, 200, JSON.stringify(adj.body));
  assert.deepEqual(adj.body, await issueV5Receipt({ record: RECORD, ...TRUST }, await jsKey(), PUB), "the Worker receipt is not the receipt the published module issues for this record");
  assert.deepEqual([adj.body.schema, adj.body.abi_version, adj.body.native_v5_source_sha256, adj.body.has_signed_exec_witness], ["vericull.receipt.v5", 500, NATIVE_SHA, 0]);
  const asserted = await call("/api/v5/adjudicate", { record: RECORD, has_signed_exec_witness: 1 });
  assert.deepEqual([asserted.status, asserted.body.error, asserted.body.unknown_fields], [400, "invalid_request", ["has_signed_exec_witness"]]);
  assert.equal((await call("/api/v5/adjudicate", { record: RECORD, require_signed_witness: "yes" })).status, 400);
  const keyless = await call("/api/v5/adjudicate", { record: RECORD }, { ...env, VERICULL_ED25519_PKCS8_B64: undefined });
  assert.deepEqual([keyless.status, keyless.body.error], [503, "signing_key_unconfigured"]);
  const audit = await call("/api/v5/suite/audit", EXACT);
  assert.equal(audit.status, 200, JSON.stringify(audit.body));
  assert.deepEqual([audit.body.schema, audit.body.abi_version, audit.body.service, audit.body.result.events[0].audit_label], [SUITE_V5, 500, "audit", GOLD]);
  assert.equal(canonicalJsonValue(audit.body.result), canonicalJsonValue(runAuditGateV5(EXACT)));
  const cliff = await call("/api/v5/suite/audit", CLIFF);
  assert.deepEqual([cliff.status, cliff.body.error, /VERICULL_E_PRECISION_LOSS/.test(cliff.body.detail)], [400, "suite_validation_failed", true]);
  const pins = { expected_model_sha256: adj.body.model_sha256, expected_catalog_sha256: adj.body.catalog_sha256, expected_native_v5_source_sha256: NATIVE_SHA };
  for (const body of [{ receipt: adj.body }, { receipt: adj.body, ...pins }, { receipt: audit.body }, { receipt: audit.body, expected_model_sha256: pins.expected_model_sha256 }]) {
    const ok = await verify(body);
    assert.deepEqual([ok.status, ok.body.valid, ok.body.trusted_publisher_key, ok.body.abi_version, ok.body.schema], [200, true, true, 500, body.receipt.schema], JSON.stringify(ok.body));
  }
  for (const [name, doc, why] of negativeControls(adj.body, audit.body)) {
    const bad = await verify({ receipt: doc });
    assert.deepEqual([bad.status, bad.body.valid, bad.body.signature_matches_supplied_key, bad.body.model_sha256], [200, false, false, null], `${name}: ${JSON.stringify(bad.body)}`);
    assert.match(bad.body.reason, why, name);
  }
  const wrongPin = await verify({ receipt: adj.body, expected_native_v5_source_sha256: ZERO64 });
  assert.deepEqual([wrongPin.body.valid, wrongPin.body.reason], [false, "native_v5_source_sha256 does not match the pinned value"]);
  const suitePin = await verify({ receipt: audit.body, expected_native_v5_source_sha256: NATIVE_SHA });
  assert.deepEqual([suitePin.body.valid, /carries no native source digest/.test(suitePin.body.reason)], [false, true]);
  assert.deepEqual([(await verify({ receipt: adj.body, expected_model_sha256: "zz" })).status, (await verify({ receipt: adj.body, note: "x" })).status], [400, 400]);
  // A receipt that is authentic under another key is never `valid`, with or without that key named.
  const other = generateKeyPairSync("ed25519");
  const foreign = await issueV5Receipt({ record: RECORD, ...TRUST }, await jsKey(other.privateKey.export({ format: "der", type: "pkcs8" })), pubHexOf(other.publicKey));
  const named = (await verify({ receipt: foreign, public_key_hex: pubHexOf(other.publicKey) })).body;
  assert.deepEqual([named.valid, named.signature_matches_supplied_key, named.trusted_publisher_key], [false, true, false]);
  const unnamed = (await verify({ receipt: foreign })).body;
  assert.deepEqual([unnamed.valid, unnamed.reason], [false, "Signer public key mismatch"]);
});

test("P17 (g) SecB: 128 KB lexer-DoS inputs get one seal from C11, Python and JS (JS < 500 ms); the CLI refuses a source file above 2 MiB; the disclosure policy and the workflow timeout are published", async () => {
  const N = 128 * 1024, MIB2 = 2 * 1024 * 1024, FIELDS = ["provenance_seal_hash", "verdict_state", "lexer_ambiguous"], pick = (rep) => FIELDS.map((k) => rep[k]), sources = ["'\\".repeat(N / 2), "/*".repeat(N / 2), "/*".repeat(N / 2 - 1) + "*/"]; // quote-backslash pairs, unterminated openers, one balanced comment; all LANG AUTO (0)
  const records = sources.map((s, i) => ({ ...RECORD, case_id: `P17-G${i}`, source_snippet: s, claims: [{ needle: s.slice(0, 4), span_start: 0, span_end: 0, must_be_absent: 0 }] })), sha = { m: await modelTreesSha256(DOC.router_model), c: await patternCatalogSha256(DOC.pattern_catalog) };
  const r = py(`import os, tempfile; from vericull import cli as C, core_v5_adjudicate as A
doc, CAP = json.load(open("public/data/forensic-dossiers.json", encoding="utf-8")), C.MAX_SARIF_SOURCE_FILE_BYTES; run = lambda fn: [fn(rec, doc["router_model"], doc["pattern_catalog"], model_sha256=ARG["m"], catalog_sha256=ARG["c"], lang_mode=0) for rec in ARG["records"]]
with tempfile.TemporaryDirectory() as d:
    for name, size in (("ok.c", CAP), ("big.c", CAP + 1)): fd = os.open(os.path.join(d, name), os.O_CREAT | os.O_WRONLY, 0o600); os.ftruncate(fd, size); os.close(fd)  # sparse files of NUL bytes
    size_read = lambda name, *cap: attempt(lambda: len(C._read_text_exact(os.path.join(d, name), "repository file", *cap))); cli = [CAP, size_read("ok.c", CAP), size_read("big.c"), size_read("big.c", CAP), size_read("ok.c", CAP - 1)]
print(json.dumps({"cli": cli, "c": run(A.adjudicate_v5_native), "py": run(A.adjudicate_v5)}))`, { ...sha, records });
  records.forEach((rec, i) => {
    const t0 = performance.now(), js = adjudicateV5(rec, DOC.router_model, DOC.pattern_catalog, { modelSha256: sha.m, catalogSha256: sha.c, langMode: 0 }), ms = performance.now() - t0;
    assert.ok(ms < 500 && /^0x[0-9a-f]{16}$/.test(js.provenance_seal_hash), `JS adjudicateV5 on 128 KB input ${i}: ${ms.toFixed(1)} ms, seal ${js.provenance_seal_hash}`); assert.deepEqual([pick(r.c[i]), pick(r.py[i])], [pick(js), pick(js)], `C11, Python and JS differ on 128 KB input ${i}`);
  });
  assert.deepEqual(r.cli.slice(0, 3), [MIB2, { result: MIB2 }, { result: MIB2 + 1 }], "the cap is 2 MiB, a file at the cap is read, an uncapped read is unchanged");
  for (const refused of r.cli.slice(3)) assert.match(refused.error ?? "", /^VC-R01 security violation: repository file '.*' is \d+ bytes, above the \d+-byte limit/, "a file above max_bytes must be refused");
  const [cli, policy, txt, txtRoot, gen] = ["vericull/cli.py", "SECURITY.md", "public/.well-known/security.txt", "public/security.txt", "tools/build_releases.py"].map(read);
  for (const [text, re] of [[cli, /_read_text_exact\(cand_file, "repository file", max_bytes=MAX_SARIF_SOURCE_FILE_BYTES\)/], [policy, /security@risconlabs\.com/], [policy, /hello@risconlabs\.com/], [policy, /https:\/\/github\.com\/RISCON-Labs/], [policy, /safe harbor/i], [policy, /v4\.0\.0[\s\S]*quadratic[\s\S]*timeout-minutes[\s\S]*v5\.0/i], [gen, /"    runs-on: ubuntu-latest\\n"\n +"    timeout-minutes: 15\\n"\n/]]) assert.match(text, re);
  const expectedSecTxt = "Contact: mailto:security@risconlabs.com\nContact: mailto:hello@risconlabs.com\nExpires: 2027-11-25T00:00:00Z\nPreferred-Languages: en, ko\nCanonical: https://vericull.risconlabs.com/.well-known/security.txt\nCanonical: https://vericull.risconlabs.com/security.txt\nPolicy: https://vericull.risconlabs.com/security/disclosure/\n";
  assert.equal(txt, expectedSecTxt);
  assert.equal(txtRoot, expectedSecTxt);
  assert.ok(Date.parse(/^Expires: (.+)$/m.exec(txt)[1]) > Date.now(), "security.txt has expired");
});
