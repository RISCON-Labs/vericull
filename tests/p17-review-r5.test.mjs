// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// Regression tests for all 8 engine findings of Bedrock review Phase 17 Round 5 (H1, H2, M1-M4, L1, L2).

import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { modelTreesSha256, patternCatalogSha256, tokenizeIdentifierHashes } from "../public/scripts/verifier-core.js";
import {
  adjudicateV5, issueV5Receipt, issueV5SuiteReceipt, snapshotKeyedObject, snapshotModel, snapshotPlain,
  verifyV5Receipt, verifyV5SuiteReceipt,
} from "../public/scripts/verifier-core-v5.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SEED_HEX = "5b".repeat(32);
const PKCS8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(SEED_HEX, "hex")]);
const PRIV = await crypto.subtle.importKey("pkcs8", PKCS8, { name: "Ed25519" }, true, ["sign"]);
const PUB = Buffer.from((await crypto.subtle.exportKey("jwk", PRIV)).x, "base64url").toString("hex");
const AUDIT_EV = {
  decision_events: [{
    event_id: "R5-A", edition_slug: "r5", policy_invariant: true, required_approval_token: "TOK",
    delegation_limit_usd_str: "100", committed_amount_usd_str: "101",
    ledger_excerpt: "ACTION: COMMIT amount=101\n",
    claims: [{ needle: "ACTION: COMMIT", span_start: 0, span_end: 0, must_be_absent: 0 }, { needle: "TOK", span_start: 0, span_end: 0, must_be_absent: 1 }],
  }],
};

function py(code, arg = null) {
  const out = execFileSync("python3", ["-I", "-B", "-c", `
import json, sys
sys.path.insert(0, ${JSON.stringify(ROOT)})
from vericull import core as K, core_v5 as V, core_v5_adjudicate as A, core_v5_receipt as R, core_v5_sweep as SW
ARG = json.loads(sys.argv[1])
def attempt(fn, *a, **kw):
    try:
        return {"ok": fn(*a, **kw)}
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}
${code}
`, JSON.stringify(arg)], { cwd: ROOT, encoding: "utf8", env: { ...process.env, VERICULL_ALLOW_TEST_KEY_PURE_PYTHON: "1" } });
  return JSON.parse(out);
}

test("Review R5 H1: native recall and adjudication leak 0 heap allocations on matching and nonmatching calls", () => {
  const dir = mkdtempSync(join(tmpdir(), "vc5-leak-"));
  try {
    const harness = join(dir, "leak_test.c");
    const bin = join(dir, "leak_test");
    writeFileSync(harness, `
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static long live_allocs = 0;
static void* track_calloc(size_t n, size_t sz) {
    void* p = calloc(n, sz);
    if (p) ++live_allocs;
    return p;
}
static void track_free(void* p) {
    if (p) --live_allocs;
    free(p);
}
#define calloc(n, sz) track_calloc((n), (sz))
#define free(p) track_free((p))
#include "vericull_core_v5.c"
#undef calloc
#undef free

int main(void) {
    VericullV5PatternItem item;
    memset(&item, 0, sizeof(item));
    item.scope = 1;
    item.cwe_id = 787;
    item.token_count = 1;
    item.num_tokens = 1;
    item.tokens[0] = 0x123456789abcdef0ULL; /* nonmatching */

    float score = 0.0f; int32_t idx = -2, ov = -2;
    int32_t rc1 = vericull_v5_pattern_recall_ex((const uint8_t*)"sample_query_token", 18, 787, &item, 1, &score, &idx, &ov);
    long leak1 = live_allocs;

    /* Now run matching recall via hash of "sample_query_token" */
    uint64_t* qtok = NULL; uint32_t qcnt = 0;
    vc5_tokenize((const uint8_t*)"sample_query_token", 18, &qtok, &qcnt);
    if (!qtok || qcnt == 0) return 99;
    item.tokens[0] = qtok[0];
    track_free(qtok);

    int32_t rc2 = vericull_v5_pattern_recall_ex((const uint8_t*)"sample_query_token", 18, 787, &item, 1, &score, &idx, &ov);
    long leak2 = live_allocs;

    /* Full adjudicate_500 call */
    VericullV5Claim cl;
    memset(&cl, 0, sizeof(cl));
    memcpy(cl.needle, "sample", 6);
    cl.needle_len = 6;
    cl.magic = VERICULL_V5_NEEDLE_MAGIC;
    float feats[36] = {0};
    VericullV5StageEvidence ev;
    memset(&ev, 0, sizeof(ev));
    VericullV5Report rep;
    int32_t rc3 = vericull_v5_adjudicate_500(
        (const uint8_t*)"int sample = 1;", 15, 0, &cl, 1, NULL, 0, 0.0f, feats, 36,
        (const uint8_t*)"sample_query_token", 18, 787, &item, 1, &ev, &rep);
    long leak3 = live_allocs;

    printf("{\\"rc1\\":%d,\\"leak1\\":%ld,\\"rc2\\":%d,\\"leak2\\":%ld,\\"idx2\\":%d,\\"rc3\\":%d,\\"leak3\\":%ld}\\n",
           rc1, leak1, rc2, leak2, idx, rc3, leak3);
    return (rc1 == 0 && leak1 == 0 && rc2 == 0 && leak2 == 0 && idx == 0 && rc3 >= 0 && leak3 == 0) ? 0 : 1;
}
`);
    execFileSync("cc", ["-std=c11", "-O2", "-ffp-contract=off", "-I", join(ROOT, "include"), "-I", join(ROOT, "native"), harness, "-o", bin], { stdio: "pipe" });
    const res = JSON.parse(execFileSync(bin, [], { encoding: "utf8" }));
    assert.equal(res.rc1, 0);
    assert.equal(res.leak1, 0);
    assert.equal(res.rc2, 0);
    assert.equal(res.leak2, 0);
    assert.equal(res.idx2, 0);
    assert.ok(res.rc3 >= 0);
    assert.equal(res.leak3, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Review R5 H2 & M2: single-enumeration getter mutation refusal and explicit null witness-policy refusal", async () => {
  const rec = { file_path: "a.c", source_snippet: "int x = 1;", claims: [{ needle: "int x", span_start: 0, span_end: 0, must_be_absent: 0 }] };
  const model = { trees: [], base_score_logit: 0 };
  const mSha = await modelTreesSha256(model);
  const cSha = await patternCatalogSha256([]);

  // H2: an earlier getter turns a supplied wrong pin non-enumerable or deletes it during snapshot
  const argsMutateHide = {
    get record() {
      Object.defineProperty(this, "modelSha256", { value: "0".repeat(64), enumerable: false, configurable: true });
      return rec;
    },
    routerModel: model,
    patternCatalog: [],
    modelSha256: "0".repeat(64),
  };
  await assert.rejects(() => issueV5Receipt(argsMutateHide, PRIV, PUB), /VC-R02/, "H2: hiding modelSha256 via earlier getter must fail");

  const argsMutateDelete = {
    get record() {
      delete this.modelSha256;
      return rec;
    },
    routerModel: model,
    patternCatalog: [],
    modelSha256: "0".repeat(64),
  };
  await assert.rejects(() => issueV5Receipt(argsMutateDelete, PRIV, PUB), /VC-R02/, "H2: deleting modelSha256 via earlier getter must fail");

  // H2 on suite issuer: forbidden nativeV5SourceSha256 detected BEFORE invoking any earlier getter
  let getterRan = false;
  const suiteTrustBad = {
    get routerModel() { getterRan = true; delete this.nativeV5SourceSha256; return model; },
    patternCatalog: [],
    nativeV5SourceSha256: "0".repeat(64),
  };
  await assert.rejects(() => issueV5SuiteReceipt("audit", AUDIT_EV, PRIV, PUB, suiteTrustBad), /native_v5_source_sha256/, "H2: suite issuer must refuse forbidden native pin before getters run");
  assert.equal(getterRan, false, "H2: earlier getter must not run before forbidden pin check");

  // H2: an earlier getter replacing an enumerable pin value (e.g. setting modelSha256 = undefined/null) must also fail!
  const argsMutateReplace = {
    get record() {
      this.modelSha256 = undefined;
      return rec;
    },
    routerModel: model,
    patternCatalog: [],
    modelSha256: "0".repeat(64),
  };
  await assert.rejects(() => issueV5Receipt(argsMutateReplace, PRIV, PUB), /VC-R02/, "H2: replacing modelSha256 value via earlier getter must fail");

  // H2 + R6 M1: verifiers snapshot & validate pins FIRST (0 getter calls on unknown/forbidden pins AND 0 receipt getters run before refusal!)
  const validRcpt0 = await issueV5Receipt({ record: rec, routerModel: model, patternCatalog: [] }, PRIV, PUB);
  const validSuite0 = await issueV5SuiteReceipt("audit", AUDIT_EV, PRIV, PUB, { routerModel: model, patternCatalog: [] });

  let adjOptGetterCalls = 0;
  assert.throws(() => adjudicateV5(rec, model, [], {
    get modelSha256() { adjOptGetterCalls++; return mSha; },
    catalogSha256: cSha,
    bogusOpt: 1,
  }), /VC-R02/);
  assert.equal(adjOptGetterCalls, 0, "R6 M1: adjudicateV5 must refuse unknown option before running any getter");

  let verPinGetterCalls = 0;
  let verRcptGetterCalls = 0;
  const rcptWithSpy = { ...validRcpt0 };
  Object.defineProperty(rcptWithSpy, "schema", { enumerable: true, configurable: true, get() { verRcptGetterCalls++; return validRcpt0.schema; } });
  const rUnkPin = await verifyV5Receipt(rcptWithSpy, PUB, {
    get modelSha256() { verPinGetterCalls++; return mSha; },
    bogusPin: "0".repeat(64),
  });
  assert.equal(rUnkPin.ok, false);
  assert.equal(verPinGetterCalls, 0, "R6 M1: verifyV5Receipt must refuse unknown pin before running pin getters");
  assert.equal(verRcptGetterCalls, 0, "R6 H2/M1: verifyV5Receipt must validate pins before reading receipt");

  let suitePinGetterCalls = 0;
  let suiteRcptGetterCalls = 0;
  const suiteWithSpy = { ...validSuite0 };
  Object.defineProperty(suiteWithSpy, "schema", { enumerable: true, configurable: true, get() { suiteRcptGetterCalls++; return validSuite0.schema; } });
  const rForbPin = await verifyV5SuiteReceipt(suiteWithSpy, PUB, {
    get modelSha256() { suitePinGetterCalls++; return mSha; },
    nativeV5SourceSha256: "0".repeat(64),
  });
  assert.equal(rForbPin.ok, false);
  assert.equal(suitePinGetterCalls, 0, "R6 M1: verifyV5SuiteReceipt must refuse forbidden native pin before running pin getters");
  assert.equal(suiteRcptGetterCalls, 0, "R6 H2/M1: verifyV5SuiteReceipt must validate pins before reading receipt");

  // R6 H2: a receipt getter cannot mutate caller-supplied pins object because pins are snapshotted first
  const sharedPins = { modelSha256: "0".repeat(64) }; // wrong pin
  const rcptMutatesPins = { ...validRcpt0 };
  Object.defineProperty(rcptMutatesPins, "schema", {
    enumerable: true, configurable: true,
    get() { sharedPins.modelSha256 = undefined; return validRcpt0.schema; },
  });
  const rMutPin = await verifyV5Receipt(rcptMutatesPins, PUB, sharedPins);
  assert.equal(rMutPin.ok, false, "R6 H2: receipt getter mutating caller pins must not bypass pin check");

  // R7 H1: stateful Proxy changing ownKeys between enumerations cannot drop pins or invoke unknown getters
  let pinEnumCount = 0;
  const shiftingPins = new Proxy({ modelSha256: "0".repeat(64) }, {
    ownKeys(t) { pinEnumCount++; return pinEnumCount === 1 ? ["modelSha256"] : []; },
    getOwnPropertyDescriptor(t, k) {
      return k === "modelSha256" ? { value: "0".repeat(64), enumerable: true, configurable: true, writable: true } : undefined;
    },
  });
  const rShiftPin = await verifyV5Receipt(validRcpt0, PUB, shiftingPins);
  assert.equal(rShiftPin.ok, false, "R7 H1: Proxy hiding modelSha256 on 2nd ownKeys must still enforce the captured wrong pin");
  assert.equal(pinEnumCount, 1, "R7 H1: pins must be enumerated exactly once");

  let suiteEnumCount = 0;
  const shiftingSuitePins = new Proxy({ modelSha256: "0".repeat(64) }, {
    ownKeys(t) { suiteEnumCount++; return suiteEnumCount === 1 ? ["modelSha256"] : []; },
    getOwnPropertyDescriptor(t, k) {
      return k === "modelSha256" ? { value: "0".repeat(64), enumerable: true, configurable: true, writable: true } : undefined;
    },
  });
  const rShiftSuite = await verifyV5SuiteReceipt(validSuite0, PUB, shiftingSuitePins);
  assert.equal(rShiftSuite.ok, false, "R7 H1: verifyV5SuiteReceipt must enforce captured pin from single ownKeys");
  assert.equal(suiteEnumCount, 1, "R7 H1: suite pins must be enumerated exactly once");

  let adjEnumCount = 0;
  let adjGhostGetter = 0;
  const ghostTarget = {
    modelSha256: mSha,
    catalogSha256: cSha,
    get ghost() { adjGhostGetter++; return 1; },
  };
  // Positive control: reading ghost on the target actually fires the getter
  assert.equal(ghostTarget.ghost, 1);
  assert.equal(adjGhostGetter, 1);
  adjGhostGetter = 0;
  const shiftingOpts = new Proxy(ghostTarget, {
    ownKeys() { adjEnumCount++; return adjEnumCount === 1 ? ["modelSha256", "catalogSha256"] : ["modelSha256", "catalogSha256", "ghost"]; },
  });
  adjudicateV5(rec, model, [], shiftingOpts);
  assert.equal(adjEnumCount, 1, "R7 H1: adjudicateV5 opts must be enumerated exactly once");
  assert.equal(adjGhostGetter, 0, "R8 L1: real ghost accessor on 2nd ownKeys must never run");

  // R8 H1 & R9 H1: Proxy get trap OR shadowed getter.call returning undefined cannot bypass the validated getter
  const accPinTarget = { get modelSha256() { return "0".repeat(64); } };
  const lieGetProxy = new Proxy(accPinTarget, {
    get() { return undefined; },
  });
  const rLieGet = await verifyV5Receipt(validRcpt0, PUB, lieGetProxy);
  assert.equal(rLieGet.ok, false, "R8 H1: Proxy get trap returning undefined must not drop accessor-backed pin");

  const fnShadowCall = function () { return "0".repeat(64); };
  fnShadowCall.call = () => undefined;
  const shadowCallPins = {};
  Object.defineProperty(shadowCallPins, "modelSha256", { get: fnShadowCall, enumerable: true, configurable: true });
  const rShadowCall = await verifyV5Receipt(validRcpt0, PUB, shadowCallPins);
  assert.equal(rShadowCall.ok, false, "R9 H1: getter with shadowed .call returning undefined must still enforce actual getter return");

  // R8 M1: snapshotKeyedObject shares ONE text/node budget across keys and ordinary values (8-byte cap refuses 10 bytes total)
  assert.throws(() => snapshotKeyedObject({ abcd: "123456" }, { what: "test", allowed: ["abcd"], maxTextBytes: 8 }), /VERICULL_V5_E_LENGTH/);
  assert.throws(() => snapshotKeyedObject({ a: [1, 2, 3] }, { what: "test", allowed: ["a"], maxNodes: 4 }), /VERICULL_V5_E_LENGTH/);

  // R8 M2 & R9 M1: oversized array refused BEFORE Reflect.ownKeys even when Proxy get("length") understates length
  let bigArrOwnKeys = 0;
  const bigArr = new Proxy(new Array(70000), {
    get(t, p, r) { return p === "length" ? 1 : Reflect.get(t, p, r); },
    ownKeys(t) { bigArrOwnKeys++; return Reflect.ownKeys(t); },
  });
  assert.throws(() => snapshotPlain(bigArr), /VERICULL_V5_E_LENGTH/);
  assert.equal(bigArrOwnKeys, 0, "R9 M1: own length descriptor must refuse oversized array before Reflect.ownKeys");

  // R9 M2 & R10 L1: array Proxy whose ownKeys swaps index "0" for an unexpected or arbitrarily long digit key must be refused in O(1)
  const badKeyArr = new Proxy([1], {
    ownKeys() { return ["extra", "length"]; },
    getOwnPropertyDescriptor(t, k) {
      if (k === "extra") return { value: 9, enumerable: true, configurable: true, writable: true };
      return Object.getOwnPropertyDescriptor(t, k);
    },
  });
  assert.throws(() => snapshotPlain(badKeyArr), /non-JSON/, "R9 M2: array with non-index key in ownKeys must be refused");

  const hugeDigitKey = `1${"0".repeat(2_000_000)}`;
  const hugeKeyArr = new Proxy([1], {
    ownKeys() { return [hugeDigitKey, "length"]; },
    getOwnPropertyDescriptor(t, k) {
      if (k === hugeDigitKey) return { value: 9, enumerable: true, configurable: true, writable: true };
      return Object.getOwnPropertyDescriptor(t, k);
    },
  });
  const origRegExpTest = RegExp.prototype.test;
  const origNumber = globalThis.Number;
  let regexSawHugeKey = 0;
  let numberSawHugeKey = 0;
  RegExp.prototype.test = function (s) {
    if (s === hugeDigitKey) regexSawHugeKey++;
    return origRegExpTest.call(this, s);
  };
  const spyNumber = function (v) {
    if (v === hugeDigitKey) numberSawHugeKey++;
    return origNumber(v);
  };
  Object.setPrototypeOf(spyNumber, origNumber);
  globalThis.Number = spyNumber;
  try {
    assert.throws(() => snapshotPlain(hugeKeyArr), /non-JSON/, "R10 L1: arbitrarily long digit key in array ownKeys must be refused before regex");
  } finally {
    RegExp.prototype.test = origRegExpTest;
    globalThis.Number = origNumber;
  }
  assert.equal(regexSawHugeKey, 0, "R10 L1: canonical index regex must never scan keys longer than 10 code units");
  assert.equal(numberSawHugeKey, 0, "R10 L1: Number() must never parse keys longer than 10 code units");

  // R8 M3: snapshotModel enforces 32-key root cap on ONE Reflect.ownKeys call (no pre-check split)
  let modEnumCount = 0;
  const emptyTrees = [];
  const bigModTarget = Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`k${i}`, i]));
  const shiftMod = new Proxy(bigModTarget, {
    ownKeys(t) { modEnumCount++; return modEnumCount === 1 ? ["trees", "base_score_logit"] : Object.keys(t); },
    getOwnPropertyDescriptor(t, k) {
      if (k === "trees") return { value: emptyTrees, enumerable: true, configurable: true, writable: true };
      if (k === "base_score_logit") return { value: 0, enumerable: true, configurable: true, writable: true };
      return Object.getOwnPropertyDescriptor(t, k);
    },
  });
  const snapMod = snapshotModel(shiftMod);
  assert.equal(modEnumCount, 1, "R8 M3: snapshotModel must enumerate keys once");
  assert.deepEqual(Object.keys(snapMod), ["trees", "base_score_logit"]);
  assert.throws(() => snapshotModel(bigModTarget), /VERICULL_V5_E_LENGTH/, "R8 M3: 40-key model must still fail 32-key cap");

  // R7 M1: oversized misspelled pin/option key is refused by text/key budget BEFORE building diagnostic string
  const hugeKey = "x".repeat(32768);
  const rHugePin = await verifyV5Receipt(validRcpt0, PUB, { [hugeKey]: "0".repeat(64) });
  assert.equal(rHugePin.ok, false);
  assert.match(rHugePin.reason, /VERICULL_V5_E_LENGTH/, "R7 M1: oversized pin key must hit text budget");
  assert.ok(rHugePin.reason.length < 512, "R7 M1: diagnostic must stay bounded");

  let hugeAdjErr = "";
  try { adjudicateV5(rec, model, [], { modelSha256: mSha, catalogSha256: cSha, [hugeKey]: 1 }); } catch (e) { hugeAdjErr = String(e.message); }
  assert.match(hugeAdjErr, /VERICULL_V5_E_LENGTH/, "R7 M1: oversized option key must hit text budget");
  assert.ok(hugeAdjErr.length < 512, "R7 M1: option diagnostic must stay bounded");

  // R6 M2: Python deep-nested long ancestor key (8 KiB key, 32 levels) must NOT amplify diagnostic path memory
  const peakRes = py(`
import tracemalloc
long_key = "k" * 8192
nested = {"leaf": 1}
for _ in range(31):
    nested = {long_key: nested}
nested = {long_key: nested}
tracemalloc.start()
_ = SW.snapshot_json(nested, what="record")
_, peak = tracemalloc.get_traced_memory()
tracemalloc.stop()
print(json.dumps({"peak": peak}))
`);
  assert.ok(peakRes.peak < 48 * 1024, `R6 M2: long ancestor key snapshot peak memory was ${peakRes.peak} bytes (expected < 48 KiB)`);

  // M2: explicit null witness-policy inputs refused in BOTH adjudicateV5 and issueV5Receipt (matching Python)
  assert.throws(() => adjudicateV5(rec, model, [], { modelSha256: mSha, catalogSha256: cSha, hasSignedExecWitness: null }), /VC-R02/);
  assert.throws(() => adjudicateV5(rec, model, [], { modelSha256: mSha, catalogSha256: cSha, witnessDigestSha256: null }), /VC-R02/);
  assert.throws(() => adjudicateV5(rec, model, [], { modelSha256: mSha, catalogSha256: cSha, requireSignedWitness: null }), /VC-R02/);
  await assert.rejects(() => issueV5Receipt({ record: rec, routerModel: model, patternCatalog: [], hasSignedExecWitness: null }, PRIV, PUB), /VC-R02/);
  await assert.rejects(() => issueV5Receipt({ record: rec, routerModel: model, patternCatalog: [], witnessDigestSha256: null }, PRIV, PUB), /VC-R02/);
  await assert.rejects(() => issueV5Receipt({ record: rec, routerModel: model, patternCatalog: [], requireSignedWitness: null }, PRIV, PUB), /VC-R02/);
});

test("Review R5 M1, M3, M4, L1, L2: wire receipt float parity, tight issuer/text budgets, zero-encode non-ASCII len, order-sensitive recall", async () => {
  const rec = { file_path: "a.c", source_snippet: "int x = 1;", claims: [{ needle: "int x", span_start: 0, span_end: 0, must_be_absent: 0 }] };
  const model = { trees: [], base_score_logit: 0 };
  const mSha = await modelTreesSha256(model);
  const cSha = await patternCatalogSha256([]);

  const validRcpt = await issueV5Receipt({ record: rec, routerModel: model, patternCatalog: [] }, PRIV, PUB);
  const validSuite = await issueV5SuiteReceipt("audit", AUDIT_EV, PRIV, PUB, { routerModel: model, patternCatalog: [] });

  // M3: issueV5Receipt refuses an oversized record (list > 4096) on first read under record budget
  await assert.rejects(() => issueV5Receipt({ record: { ...rec, extra: new Array(5000).fill(1) }, routerModel: model, patternCatalog: [] }, PRIV, PUB), /VERICULL_V5_E_LENGTH/);

  // M4: shared-string amplification bomb in model (> 4 MiB) and catalog (> 64 MiB) refused BEFORE hashing
  const bigStr = "a".repeat(256 * 1024); // 256 KiB shared string
  const bombModel = { trees: [], base_score_logit: 0, extra: new Array(20).fill(bigStr) }; // 5 MiB > 4 MiB model text cap
  await assert.rejects(() => issueV5Receipt({ record: rec, routerModel: bombModel, patternCatalog: [] }, PRIV, PUB), /VERICULL_V5_E_LENGTH/, "M4: JS model shared-string bomb must hit 4 MiB cap");
  const bigCatStr = "b".repeat(1024 * 1024); // 1 MiB shared string
  const bombCat = Array.from({ length: 70 }, () => ({ scope: 0, token_count: 1, token_hashes_hex: [], note: bigCatStr })); // 70 MiB > 64 MiB cap
  await assert.rejects(() => issueV5Receipt({ record: rec, routerModel: model, patternCatalog: bombCat }, PRIV, PUB), /VERICULL_V5_E_LENGTH/, "M4: JS catalog shared-string bomb must hit 64 MiB cap");

  // L2: order-sensitive 4-token recall fixture (M=20, DFs=[1, 2, 4, 13]) whose binary32 sum changes bits (0x41223492 vs 0x41223493) when reversed!
  const qToks = ["alpha_one", "bravo_two", "charlie_three", "delta_four"];
  const [h0, h1, h2, h3] = qToks.map((w) => tokenizeIdentifierHashes(w)[0]);
  const orderCat = [];
  for (let i = 0; i < 20; i++) {
    const hs = [];
    if (i === 0) hs.push(h0, h1, h2, h3);
    else {
      if (i < 2) hs.push(h1);
      if (i < 4) hs.push(h2);
      if (i < 13) hs.push(h3);
    }
    orderCat.push({ scope: 1, cwe_id: 0, token_count: 4, token_hashes_hex: hs });
  }
  // Verify mathematically that forward vs reversed binary32 accumulation differs in bits
  const M = orderCat.length;
  const idf = (df) => Math.fround(1.0 + Math.fround(Math.log(Math.fround(M + 1) / Math.fround(df + 1))));
  const terms = [idf(1), idf(2), idf(4), idf(13)];
  const fwd = terms.reduce((acc, x) => Math.fround(acc + x), 0);
  const rev = [...terms].reverse().reduce((acc, x) => Math.fround(acc + x), 0);
  assert.notEqual(fwd, rev, "L2 fixture itself must be binary32 order-sensitive (forward != reverse)");
  const norm = Math.fround(Math.sqrt(Math.fround(6)));
  const expectedScore = Math.fround(Math.fround(Math.fround(fwd / norm) + Math.fround(0.08)) + Math.fround(0));
  const revScore = Math.fround(Math.fround(Math.fround(rev / norm) + Math.fround(0.08)) + Math.fround(0));
  const f32Bits = (x) => { const b = new ArrayBuffer(4); new DataView(b).setFloat32(0, x, true); return new DataView(b).getUint32(0, true); };
  assert.notEqual(f32Bits(expectedScore), f32Bits(revScore), "L2 final score bits must also distinguish ascending vs reversed sum");

  const orderCatSha = await patternCatalogSha256(orderCat);
  const orderRec = { file_path: "a.c", source_snippet: qToks.join(" "), claims: [{ needle: "alpha_one", span_start: 0, span_end: 0, must_be_absent: 0 }] };
  const jsOrd = adjudicateV5(orderRec, model, orderCat, { modelSha256: mSha, catalogSha256: orderCatSha });
  assert.equal(jsOrd.best_pattern_index, 0);
  assert.equal(jsOrd.best_pattern_overlap, 4);
  assert.equal(jsOrd.top_pattern_score_bits, f32Bits(expectedScore), "L2: JS recall score must match ascending query-order reference bits");

  // Python side checks for M1, M3, M4, L1, L2
  const pyRes = py(`
import struct
lib = V.load_native_v5()
rcpt_json = json.dumps(ARG["validRcpt"])
# M1: serialize abi_version as 500.0 and has_signed_exec_witness as 0.0 on the JSON wire
r_abi_f = json.loads(rcpt_json.replace('"abi_version": 500', '"abi_version": 500.0'))
r_hw_f = json.loads(rcpt_json.replace('"has_signed_exec_witness": 0', '"has_signed_exec_witness": 0.0'))
r_abi_bad = json.loads(rcpt_json.replace('"abi_version": 500', '"abi_version": 500.5'))
s_abi_f = json.loads(json.dumps(ARG["validSuite"]).replace('"abi_version": 500', '"abi_version": 500.0'))
m1_abi_ok, _ = R.verify_v5_receipt(r_abi_f, ARG["pub"])
m1_hw_ok, _ = R.verify_v5_receipt(r_hw_f, ARG["pub"])
m1_bad_ok, _ = R.verify_v5_receipt(r_abi_bad, ARG["pub"])
m1_suite_ok, _ = R.verify_v5_suite_receipt(s_abi_f, ARG["pub"])

# M3 & M4: Python issue_v5_receipt tight record cap & shared-string text byte cap
seed = bytes.fromhex(ARG["seed"])
rec = ARG["rec"]
m0 = {"trees": [], "base_score_logit": 0.0}
m3_err = attempt(R.issue_v5_receipt, {**rec, "extra": [1]*5000}, m0, [], seed, ARG["pub"])
big_m = {"trees": [], "base_score_logit": 0.0, "extra": ["a" * (256 * 1024)] * 20}
m4_m_err = attempt(R.issue_v5_receipt, rec, big_m, [], seed, ARG["pub"])
big_c = [{"scope": 0, "token_count": 1, "token_hashes_hex": [], "note": "b" * (1024 * 1024)} for _ in range(70)]
m4_c_err = attempt(R.issue_v5_receipt, rec, m0, big_c, seed, ARG["pub"])

# L1: non-ASCII + 4-byte emoji + lone surrogate needle measurement with AST-verified zero .encode() calls
import ast, inspect
fn_ast = ast.parse(inspect.getsource(SW.utf8_byte_len_bounded))
bad_calls = [n.func.attr for n in ast.walk(fn_ast) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("encode", "utf8_bytes")]
assert bad_calls == [], f"utf8_byte_len_bounded must not call encode/utf8_bytes: {bad_calls}"
non_ascii_cases = [
    ("한글", 6),          # 2 * 3 bytes
    ("é", 2),             # 2 bytes
    ("🚀", 4),            # 4 bytes
    ("a\\ud800b", 5),     # 1 + 3 (U+FFFD) + 1
    ("가나다🚀z", 14),     # 9 + 4 + 1
]
l1_lens = [(SW.utf8_byte_len_bounded(s, "needle", 64), exp, len(K.utf8_bytes(s))) for s, exp in non_ascii_cases]

# L2: Python & native C11 match JS ascending query-order reference score bits
py_ord = A.adjudicate_v5(ARG["orderRec"], m0, ARG["orderCat"], model_sha256=ARG["mSha"], catalog_sha256=ARG["orderCatSha"])
nat_ord = A.adjudicate_v5_native(ARG["orderRec"], m0, ARG["orderCat"], model_sha256=ARG["mSha"], catalog_sha256=ARG["orderCatSha"], lib=lib)
bits = lambda x: struct.unpack("<I", struct.pack("<f", x))[0]
print(json.dumps({
    "m1": [m1_abi_ok, m1_hw_ok, m1_bad_ok, m1_suite_ok],
    "m3_err": m3_err, "m4_m_err": m4_m_err, "m4_c_err": m4_c_err,
    "l1_lens": l1_lens,
    "py_ord_bits": py_ord["top_pattern_score_bits"],
    "nat_ord_bits": nat_ord["top_pattern_score_bits"],
    "py_ord_seal": py_ord["provenance_seal_hash"],
    "nat_ord_seal": nat_ord["provenance_seal_hash"],
}))
`, { validRcpt, validSuite, pub: PUB, seed: SEED_HEX, rec, orderRec, orderCat, mSha, orderCatSha });

  assert.deepEqual(pyRes.m1, [true, true, false, true], "M1: Python must match JS on integral float wire receipts (500.0 / 0.0) and reject 500.5");
  assert.match(pyRes.m3_err.error ?? "", /VERICULL_V5_E_LENGTH/, "M3: Python issue_v5_receipt must apply record 4096 list cap on first read");
  assert.match(pyRes.m4_m_err.error ?? "", /VERICULL_V5_E_LENGTH/, "M4: Python model shared-string bomb must hit 4 MiB cap");
  assert.match(pyRes.m4_c_err.error ?? "", /VERICULL_V5_E_LENGTH/, "M4: Python catalog shared-string bomb must hit 64 MiB cap");
  for (const [got, exp, ref] of pyRes.l1_lens) {
    assert.equal(got, exp, "L1: non-ASCII UTF-8 width must match expected");
    assert.equal(got, ref, "L1: non-ASCII UTF-8 width must match core.utf8_bytes length");
  }
  assert.equal(pyRes.py_ord_bits, f32Bits(expectedScore), "L2: Python recall score bits must match ascending reference");
  assert.equal(pyRes.nat_ord_bits, f32Bits(expectedScore), "L2: C11 recall score bits must match ascending reference");
  assert.equal(pyRes.py_ord_seal, jsOrd.provenance_seal_hash);
  assert.equal(pyRes.nat_ord_seal, jsOrd.provenance_seal_hash);
});
