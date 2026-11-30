// tests/v501-lexer-hold.test.mjs - v5.0.1: lexer blind spots are held, not decided (ABI 500)
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// tests/fixtures/v501-lexer-hold.json holds 20 blind-spot records (the eight representative counterexamples of
// KNOWN-LIMITATIONS.md section 6.6 item 17 in both polarities, an unknown extension, and two first-turn cases) and 11
// controls. v5.0.0 certified or culled every blind-spot record; each must now come back QUARANTINED_GUARDED_PATH with
// lexer_ambiguous = 1 from the C11 library, the Python port and the JavaScript port, with the same report. Every
// control must come back exactly as v5.0.0 returned it. Nothing is simulated: C11 results come from
// native/libvericull_core_v5 (`make -C native all`).
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { modelTreesSha256, patternCatalogSha256 } from "../public/scripts/verifier-core.js";
import { adjudicateV5, sweepNeedlesV5 } from "../public/scripts/verifier-core-v5.js";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const DOC = JSON.parse(readFileSync(SITE + "public/data/forensic-dossiers.json", "utf8"));
const FIX = JSON.parse(readFileSync(SITE + "tests/fixtures/v501-lexer-hold.json", "utf8"));
const KEYS = ["verdict_code", "claims_passed", "claims_total", "lexer_ambiguous", "matched_offsets", "comment_shadow_offsets"];
const pick = (r) => Object.fromEntries(KEYS.map((k) => [k, r[k]]));
const BLIND = FIX.cases.filter((c) => c.kind === "blind-spot"), CONTROL = FIX.cases.filter((c) => c.kind === "control");

function python(code, arg) {
  const prelude = ["import json, sys", `sys.path.insert(0, ${JSON.stringify(SITE)})`, "from vericull import core as K, core_v5 as V, core_v5_adjudicate as A, core_v5_sweep as W", "ARG = json.load(sys.stdin)", ""].join("\n");
  const done = spawnSync("python3", ["-I", "-B", "-c", prelude + code], { cwd: SITE, encoding: "utf8", input: JSON.stringify(arg), maxBuffer: 1 << 28 });
  assert.equal(done.status, 0, `python3 exited ${done.status}:\n${done.stderr}`);
  return JSON.parse(done.stdout);
}

test("v5.0.1 fixture shape: 20 blind-spot records that v5.0.0 certified or culled, 11 controls", () => {
  assert.equal(FIX.schema, "vericull.v501-lexer-hold-fixture.v1");
  assert.deepEqual([BLIND.length, CONTROL.length], [20, 11]);
  for (const c of BLIND) {
    assert.ok(["VERIFIED_STATIC_INVARIANT", "CULLED_UNANCHORED_CLAIM"].includes(c.v500.verdict_code), `${c.id}: v5.0.0 decided it`);
    assert.deepEqual([c.expect.verdict_code, c.expect.lexer_ambiguous, c.expect.claims_passed], ["QUARANTINED_GUARDED_PATH", 1, 0], c.id);
  }
  assert.equal(BLIND.filter((c) => c.v500.verdict_code === "VERIFIED_STATIC_INVARIANT").length, 10);
  for (const c of CONTROL) assert.deepEqual(c.expect, c.v500, `${c.id}: a control keeps its v5.0.0 result`);
});

test("v5.0.1 JavaScript: every blind-spot record is held and every control keeps its v5.0.0 verdict", async () => {
  const opts = { modelSha256: await modelTreesSha256(DOC.router_model), catalogSha256: await patternCatalogSha256(DOC.pattern_catalog) };
  for (const c of FIX.cases) {
    const r = adjudicateV5(c.record, DOC.router_model, DOC.pattern_catalog, opts);
    assert.deepEqual(pick(r), c.expect, c.id);
    if (c.kind === "blind-spot") assert.notEqual(r.verdict_code, c.v500.verdict_code, `${c.id}: no longer the v5.0.0 verdict`);
  }
});

test("v5.0.1 Python and C11: the same reports, field for field, as JavaScript", async () => {
  const mSha = await modelTreesSha256(DOC.router_model), cSha = await patternCatalogSha256(DOC.pattern_catalog);
  const got = python(`
doc = json.load(open(ARG["doc"], encoding="utf-8"))
lib = V.load_native_v5(ARG["lib"])
out = []
for rec in ARG["records"]:
    kw = dict(model_sha256=ARG["m"], catalog_sha256=ARG["c"])
    out.append([A.adjudicate_v5(rec, doc["router_model"], doc["pattern_catalog"], **kw),
                A.adjudicate_v5_native(rec, doc["router_model"], doc["pattern_catalog"], lib=lib, **kw)])
print(json.dumps(out))`, { doc: SITE + "public/data/forensic-dossiers.json", lib: `${SITE}native/libvericull_core_v5.${process.platform === "darwin" ? "dylib" : "so"}`,
    m: mSha, c: cSha, records: FIX.cases.map((c) => c.record) });
  FIX.cases.forEach((c, i) => {
    const [py, native] = got[i];
    const js = adjudicateV5(c.record, DOC.router_model, DOC.pattern_catalog, { modelSha256: mSha, catalogSha256: cSha });
    assert.deepEqual(pick(py), c.expect, `${c.id}: Python`);
    assert.deepEqual(pick(native), c.expect, `${c.id}: C11`);
    assert.deepEqual(native, py, `${c.id}: C11 and Python reports differ`);
    assert.deepEqual(JSON.parse(JSON.stringify(js)), py, `${c.id}: JavaScript and Python reports differ`);
  });
});

test("v5.0.1 doubt is bounded: a needle outside it is decided, a needle that occurs nowhere is decided, the scan budget fails closed", () => {
  const claim = (needle, absent) => ({ needle, span_start: 0, span_end: 0, must_be_absent: absent });
  const sweep = (text, lang, claims) => { const r = sweepNeedlesV5(text, claims, lang); return [r.passedCount, r.lexerAmbiguous]; };
  // A regular-expression candidate whose two readings agree puts only its own bytes in doubt.
  assert.deepEqual(sweep("const re = /ab/; run(y);", 5, [claim("run(y)", 0)]), [1, false]);
  assert.deepEqual(sweep("const re = /ab/; run(y);", 5, [claim("ab", 0)]), [0, true]);
  assert.deepEqual(sweep("const re = /ab/; run(y);", 5, [claim("ab", 1)]), [0, true]);
  // An active match in front of the doubt decides both polarities.
  assert.deepEqual(sweep("run(y); x = /\"/; run(y);", 5, [claim("run(y)", 0)]), [1, false]);
  assert.deepEqual(sweep("run(y); x = /\"/; run(y);", 5, [claim("run(y)", 1)]), [0, false]);
  // AUTO: a needle in the buffer is held; one that occurs nowhere is decided.
  assert.deepEqual(sweep("a = b // c\nrun(y)\n", 0, [claim("run(y)", 0)]), [0, true]);
  assert.deepEqual(sweep("a = b // c\nrun(y)\n", 0, [claim("absent_bytes", 0), claim("absent_bytes", 1)]), [1, false]);
  // C++ digit separators and prefixed character literals are not in doubt; a quote behind a keyword is.
  assert.deepEqual(sweep("int n = 1'000 + 0x1'F; wchar_t w = L'a'; run(y);", 2, [claim("run(y)", 0)]), [1, false]);
  assert.deepEqual(sweep("switch (k) { case'a': run(y); }", 1, [claim("run(y)", 0)]), [0, true]);
  // Many unterminated candidates on one line exhaust the linear budget: the rest of the buffer is held.
  assert.deepEqual(sweep("x=1;" + "/[".repeat(400) + "\nrun(y)\n", 5, [claim("run(y)", 0)]), [0, true]);
  // Grammars without a listed blind spot are untouched.
  for (const lang of [3, 6, 7, 8]) assert.deepEqual(sweep("x = a / b; s = 'c'; run(y)", lang, [claim("run(y)", 0)]), [1, false], `grammar ${lang}`);
});
