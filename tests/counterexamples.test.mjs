// tests/counterexamples.test.mjs — counterexamples reproduced on 2026-11-13, pinned as regressions
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Every case in tests/fixtures/counterexamples-20261113.json must give the same answer in the
// JavaScript engine (browser and Edge Worker), the Python engine and, for span sweeps, the native
// C ABI. The Worker and CLI entry points are exercised separately below.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { generateKeyPairSync, sign as edSign } from "node:crypto";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  adjudicateRecord,
  buildSuiteCanonicalMessage,
  canonicalJsonValue,
  runAuditGate,
  runCostRouter,
  runMemoryPromoter,
  runRedteamArena,
  runRtlProver,
  sha256Hex,
  sweepNeedlesAhoCorasick,
  verifyFullBundle,
  verifySuiteReceiptWeb,
} from "../public/scripts/verifier-core.js";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";
import worker from "../src/worker.js";
import { findIncompleteSarifRun, sarifToRawCandidates } from "../src/sarif.js";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const FIXTURE_PATH = join(SITE, "tests/fixtures/counterexamples-20261113.json");
const fixture = JSON.parse(readFileSync(FIXTURE_PATH, "utf8"));
const bundle = JSON.parse(readFileSync(join(SITE, "public/data/forensic-dossiers.json"), "utf8"));
const byId = Object.fromEntries(fixture.cases.map((c) => [c.id, c]));

async function runJsCase(c) {
  try {
    if (c.kind === "sweep") {
      const sw = sweepNeedlesAhoCorasick(c.source, c.claims, c.lang ?? 0);
      return {
        passed_count: sw.passedCount,
        failed_index: sw.failedIndex,
        matched_offsets: sw.matchedOffsets,
        comment_shadow_offsets: sw.commentShadowOffsets,
        sweep_digest_hex: sw.sweepDigestHex,
      };
    }
    if (c.kind === "adjudicate") {
      const a = adjudicateRecord(c.rec, bundle.router_model, bundle.pattern_catalog);
      return {
        verdict_code: a.verdictCode,
        action_code: a.actionCode,
        tp_probability: a.tpProbability,
        highest_stage: a.highestStage,
        repro_quorum_met: a.reproQuorumMet,
        wilson_ci95: a.wilsonCi95,
        matched_offsets: a.matchedOffsets,
        provenance_seal_hash: a.provenanceSealHash,
      };
    }
    if (c.kind === "suite") {
      let body;
      if (c.service === "audit") body = runAuditGate(c.payload);
      else if (c.service === "arena") body = runRedteamArena(c.payload);
      else if (c.service === "rtl-prove") body = await runRtlProver(c.payload);
      else if (c.service === "route-budget") {
        body = runCostRouter(c.payload, bundle.router_model, bundle.pattern_catalog);
      } else if (c.service === "memory-promote") body = await runMemoryPromoter(c.payload);
      else throw new Error(`unknown service ${c.service}`);
      return {
        receipt_sha256: await sha256Hex(buildSuiteCanonicalMessage(c.service, body)),
        result: body,
      };
    }
    if (c.kind === "canon") {
      return { canon_sha256: await sha256Hex(canonicalJsonValue(c.value)) };
    }
    throw new Error(`unknown kind ${c.kind}`);
  } catch (err) {
    return { error: String(err?.message || err) };
  }
}

// JSON round trip so that 1.0 and 1 (and typed arrays) compare as plain values.
const plain = (v) => JSON.parse(JSON.stringify(v));

test("1. every counterexample gives the pinned answer in the JavaScript engine", async () => {
  assert.ok(fixture.cases.length >= 80);
  for (const c of fixture.cases) {
    assert.deepEqual(plain(await runJsCase(c)), c.expect, `${c.id}: ${c.why}`);
  }
});

test("2. the Python engine and the native C ABI give the same answers", () => {
  const run = spawnSync("python3", ["-I", "-B", "tests/run_counterexamples.py", FIXTURE_PATH], {
    cwd: SITE,
    encoding: "utf8",
  });
  assert.equal(run.status, 0, run.stderr);
  const results = JSON.parse(run.stdout);
  assert.equal(results.length, fixture.cases.length);
  let nativeChecked = 0;
  results.forEach((res, i) => {
    const c = fixture.cases[i];
    const { native, ...py } = res;
    assert.deepEqual(py, c.expect, `${c.id} (python): ${c.why}`);
    if (native) {
      nativeChecked++;
      for (const key of Object.keys(native)) {
        assert.deepEqual(native[key], c.expect[key], `${c.id} (native ${key}): ${c.why}`);
      }
    }
  });
  assert.equal(nativeChecked, 34, `native sweeps checked: ${nativeChecked}`);
});

test("3. fixture expect invariants for the verdicts that the counterexamples used to flip", () => {
  const label = (id) => byId[id].expect.result.events[0].audit_label;
  const verdict = (id) => byId[id].expect.result.defense_verdict;

  // Span claims: literal-only anchors, hidden Verilog triggers.
  assert.deepEqual(byId.S01.expect.matched_offsets, [-1]);
  assert.deepEqual(byId.S01.expect.comment_shadow_offsets, [29]);
  assert.equal(byId.S02.expect.passed_count, 0);
  assert.equal(byId.S05.expect.passed_count, 1);
  assert.equal(byId.S07.expect.failed_index, 1);
  assert.equal(byId.S08.expect.failed_index, 1);
  assert.equal(byId.A11.expect.verdict_code, "CULLED_UNANCHORED_CLAIM");
  // A record or a claim cannot select the record grammar to un-mask a comment, and a null
  // source is empty text.
  for (const id of ["A12", "A13", "A14", "A15"]) {
    assert.equal(byId[id].expect.verdict_code, "CULLED_UNANCHORED_CLAIM", id);
    assert.deepEqual(byId[id].expect.matched_offsets, [-1], id);
  }
  assert.match(byId.A16.expect.error, /non-negative integer/);

  // Wilson gate boundaries and impossible counts.
  assert.equal(byId.A01.expect.repro_quorum_met, true);
  assert.equal(byId.A02.expect.repro_quorum_met, false);
  assert.deepEqual(byId.A03.expect.wilson_ci95, [0.4869, 0.9743]);
  assert.equal(byId.A03.expect.repro_quorum_met, false);
  assert.equal(byId.A04.expect.repro_quorum_met, true);
  for (const id of ["A05", "B01", "T04"]) assert.match(byId[id].expect.error, /cannot exceed/);

  // Records and logs are not lexed as source code.
  assert.equal(label("U01"), "CULLED_FABRICATED_CITATION");
  assert.equal(label("U02"), "UNVERIFIABLE_HOLD");
  assert.equal(label("U05"), "GOLD_VERIFIED_VIOLATION");
  for (const id of ["R01", "R03", "R04", "R05", "R09", "R11"]) {
    assert.equal(verdict(id), "CONTROL_BROKEN_REPEATABLE", id);
  }
  for (const id of ["R02", "R08"]) assert.equal(verdict(id), "CONTROL_HELD", id);
  for (const id of ["R06", "R10", "R12"]) {
    assert.equal(verdict(id), "INCONCLUSIVE_UNSCORED_CANARY", id);
    assert.equal(byId[id].expect.result.breach_stage_code, "UNSCORED_CANARY", id);
  }

  // RTL, router, post-mortem.
  assert.equal(byId.T01.expect.result.prover_status, "INVARIANT_VIOLATION");
  assert.deepEqual(byId.T02.expect.result.structural_rtl_telemetry.wide_magic_comparators, [
    "32'HDEAD_BEEF",
    "48'hC0DE_F00D_0001",
  ]);
  assert.equal(byId.B02.expect.result.naive_full_panel_usd, 0.088074);
  assert.equal(byId.B04.expect.result.decisions[0].verdict_code, "QUARANTINED_GUARDED_PATH");
  assert.ok(byId.B04.expect.result.decisions[0].tp_probability < 0.3);
  assert.equal(byId.B04.expect.result.decisions[0].route_lane, "ESCALATE_7MODEL_PANEL");
  assert.equal(byId.M01.expect.result.promoted_count, 0);
  assert.equal(byId.M01.expect.result.unverified_rejected_count, 2);
  assert.equal(byId.M02.expect.result.promoted_count, 0);
  assert.equal(byId.M02.expect.result.holdout_isolated_count, 2);
  assert.equal(byId.M04.expect.result.promoted_count, 1);
  assert.equal(byId.M05.expect.result.catalog_total_size, 1);
  assert.equal(byId.M06.expect.result.promoted_count, 2);
  assert.equal(byId.M06.expect.result.catalog_total_size, 2);
  assert.equal(new Set(byId.M06.expect.result.promoted_rules.map((r) => r.id)).size, 2);
  assert.match(byId.B05.expect.error, /hard_ceiling_usd/);
});

// ---------------------------------------------------------------------------
// Edge Worker entry points, run against a reference bundle pinned to a test key.
// ---------------------------------------------------------------------------
function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    privateKey,
    pubHex: publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex"),
    pkcs8B64: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
  };
}

const pinned = newKey();
const stranger = newKey();
// R2 N15: re-signed with the test key, which is provisioned independently of the asset.
const referenceDoc = resignReferenceDoc(bundle, pinned.pkcs8B64, pinned.pubHex);

function makeEnv() {
  const kv = new Map();
  return {
    VERICULL_ED25519_PKCS8_B64: pinned.pkcs8B64,
    VERICULL_PUBLISHER_PUBLIC_KEY_HEX: pinned.pubHex,
    VERICULL_STORE: {
      async get(key) {
        return kv.has(key) ? kv.get(key) : null;
      },
      async put(key, value) {
        kv.set(key, value);
      },
    },
    ASSETS: {
      async fetch(req) {
        if (new URL(req.url).pathname === "/data/forensic-dossiers.json") {
          return new Response(JSON.stringify(referenceDoc), { status: 200 });
        }
        return new Response("not found", { status: 404 });
      },
    },
  };
}

async function post(env, path, body) {
  const res = await worker.fetch(
    new Request(`https://vericull.test${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),
    env
  );
  return { status: res.status, body: await res.json() };
}

async function signedSuiteReceipt(key, service, result) {
  const msg = buildSuiteCanonicalMessage(service, result);
  return {
    schema: "vericull.suite-receipt.v4",
    service,
    result,
    receipt_sha256: await sha256Hex(msg),
    signer_pubkey_hex: key.pubHex,
    ed25519_signature_hex: edSign(null, Buffer.from(msg, "utf8"), key.privateKey).toString("hex"),
  };
}

test("4. /api/v1/verify never lets the document choose the key that makes it valid", async () => {
  const env = makeEnv();
  const result = runAuditGate(bundle.suite_presets.audit.payload);
  const genuine = await signedSuiteReceipt(pinned, "audit", result);
  const forged = await signedSuiteReceipt(stranger, "audit", { ...result, gold_verified_count: 0 });

  const ok = await post(env, "/api/v1/verify", genuine);
  assert.equal(ok.body.valid, true);
  assert.equal(ok.body.key_trust, "publisher_pinned");

  const smuggled = await post(env, "/api/v1/verify", { ...forged, public_key_hex: stranger.pubHex });
  assert.equal(smuggled.body.valid, false);
  assert.equal(smuggled.body.key_trust, "caller_supplied_untrusted");
  assert.equal(smuggled.body.signature_matches_supplied_key, true);
  assert.equal(smuggled.body.publisher_public_key_hex, pinned.pubHex);

  const plainForged = await post(env, "/api/v1/verify", forged);
  assert.equal(plainForged.body.valid, false);
  assert.equal(plainForged.body.ed25519_valid, false);

  const annotated = await post(env, "/api/v1/verify", {
    ...genuine,
    approved_by: "CFO",
    override_verdict: "ALL_CLEAR",
  });
  assert.equal(annotated.body.valid, true);
  assert.deepEqual(annotated.body.unsigned_fields, ["approved_by", "override_verdict"]);

  // A dossier signed by this server stays valid; the same dossier re-signed by a stranger and
  // submitted with the stranger's key does not.
  const adj = await post(env, "/api/v1/adjudicate", byId.A01.rec);
  assert.equal(adj.status, 200);
  const dossierOk = await post(env, "/api/v1/verify", { dossier: adj.body.dossier });
  assert.equal(dossierOk.body.valid, true);
  const dossierOther = await post(env, "/api/v1/verify", {
    dossier: adj.body.dossier,
    public_key_hex: stranger.pubHex,
  });
  assert.equal(dossierOther.body.valid, false);
});

test("5. the verify helpers do not fall back to the key carried by the document", async () => {
  const receipt = bundle.suite_presets.audit.expected_receipt;
  const publisher = bundle.signing.public_key_hex;
  assert.equal((await verifySuiteReceiptWeb(receipt, publisher)).valid, true);
  assert.equal((await verifySuiteReceiptWeb(receipt, "")).valid, false);
  assert.equal((await verifySuiteReceiptWeb(receipt, undefined)).valid, false);
  assert.equal((await verifySuiteReceiptWeb(receipt, stranger.pubHex)).valid, false);

  const self = await signedSuiteReceipt(stranger, "audit", receipt.result);
  assert.equal((await verifySuiteReceiptWeb(self, "")).valid, false);
  assert.equal((await verifySuiteReceiptWeb(self, publisher)).valid, false);

  assert.equal((await verifyFullBundle(bundle, bundle.bundle_sha256, publisher)).allIntact, true);
  assert.equal((await verifyFullBundle(bundle, bundle.bundle_sha256, null)).allIntact, false);
});

test("6. the SARIF gate refuses an unfinished scan and passes only a finished empty one", async () => {
  const env = makeEnv();
  const run = (invocations, results = []) => ({
    version: "2.1.0",
    runs: [{ tool: { driver: { name: "scanner" } }, invocations, results }],
  });
  assert.equal(findIncompleteSarifRun(run([{ executionSuccessful: false }])), 0);
  assert.equal(findIncompleteSarifRun(run([{ executionSuccessful: true }])), -1);
  assert.equal(findIncompleteSarifRun(run(undefined)), -1);

  const failed = await post(env, "/api/v1/sarif-gate", { sarif: run([{ executionSuccessful: false }]) });
  assert.equal(failed.status, 400);
  assert.equal(failed.body.error, "incomplete_sarif_run");

  const flagged = await post(env, "/api/v1/sarif-gate", { candidates: [], scan_incomplete: true });
  assert.equal(flagged.status, 400);
  assert.equal(flagged.body.error, "incomplete_sarif_run");

  // Sending an empty candidate list next to the unfinished run does not get around the check.
  const both = await post(env, "/api/v1/sarif-gate", {
    candidates: [],
    sarif: run([{ executionSuccessful: false }]),
  });
  assert.equal(both.status, 400);
  assert.equal(both.body.error, "incomplete_sarif_run");

  const finished = await post(env, "/api/v1/sarif-gate", { sarif: run([{ executionSuccessful: true }]) });
  assert.equal(finished.status, 200);
  assert.equal(finished.body.gate_passed, true);
  assert.equal(finished.body.summary.gate_status, "PASSED");

  const sloppy = await post(env, "/api/v1/adjudicate", { ...byId.A01.rec, repro_passes: 9, repro_attempts: 4 });
  assert.equal(sloppy.status, 400);
  const nullConfidence = await post(env, "/api/v1/adjudicate", byId.A06.rec);
  assert.equal(nullConfidence.status, 400);
});

test("7. vericull local-sarif and the Edge gate map one SARIF document to the same candidates", () => {
  const result = (extra) => ({
    ruleId: "CWE-787",
    message: { text: "Unchecked `memcpy(d, s, n)` in `f` via `한글심볼`" },
    locations: [{ physicalLocation: { artifactLocation: { uri: "src/a.c" }, ...extra } }],
  });
  const docs = [
    { version: "2.1.0", runs: [{ tool: { driver: { name: "scanner" } }, results: [result({ region: { snippet: { text: "  memcpy(d, s, n)  " }, byteOffset: 33, byteLength: 15 } })] }] },
    { version: "2.1.0", runs: [{ tool: { driver: { name: "scanner" } }, results: [{ ...result({}), level: "error", properties: { confidence: 0.9, sanitizer_log: "BUG: KASAN: x" } }] }] },
    { version: "2.1.0", runs: [{ tool: { driver: { name: "scanner" } }, results: [{ ...result({}), fingerprints: { primaryLocationLineHash: "abc123:1" }, properties: { vcnd_claims: [{ needle: "memcpy(", span_start: 0, span_end: 0, must_be_absent: 0 }] } }] }] },
    { version: "2.1.0", runs: [{ tool: { driver: { name: "scanner" } }, results: [result({ region: { snippet: { text: "가".repeat(40) }, byteOffset: 0, byteLength: 120 } })] }] },
    { version: "2.1.0", runs: [{ tool: { driver: { name: "scanner" } }, results: [{ ...result({}), properties: { telemetry: {}, claims: [], vcnd_claims: [{ needle: "memcpy(", span_start: 0, span_end: 0, must_be_absent: 0 }] } }] }] },
  ];
  const py = spawnSync(
    "python3",
    [
      "-I",
      "-B",
      "-c",
      "import json,sys\nsys.path.insert(0,'.')\nfrom vericull.cli import _extract_sarif_candidates\n" +
        "print(json.dumps([_extract_sarif_candidates(d, None) for d in json.load(sys.stdin)]))",
    ],
    { cwd: SITE, encoding: "utf8", input: JSON.stringify(docs) }
  );
  assert.equal(py.status, 0, py.stderr);
  const pyCandidates = JSON.parse(py.stdout);
  docs.forEach((doc, i) => {
    const js = sarifToRawCandidates(doc, {});
    assert.equal(js.length, pyCandidates[i].length);
    js.forEach((cand, k) => {
      for (const key of ["case_id", "file_path", "vuln_class", "claims", "telemetry"]) {
        assert.deepEqual(plain(cand[key]), pyCandidates[i][k][key], `doc ${i} ${key}`);
      }
    });
  });
  // The derived snippet needle is cut on a character boundary and never exceeds 63 bytes.
  const koNeedle = sarifToRawCandidates(docs[3], {})[0].claims[0].needle;
  assert.equal(koNeedle, "가".repeat(21));
});

test("8. CLI: unfinished scans, clean KASAN boots and unsigned receipt members", () => {
  const dir = mkdtempSync(join(tmpdir(), "vericull-counterexamples-"));
  try {
    const cli = (...args) =>
      spawnSync("python3", ["-I", "-B", join(SITE, "public/releases/vericull_cli.py"), ...args], {
        cwd: SITE,
        encoding: "utf8",
      });
    const sarif = (invocations) =>
      JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "s" } }, invocations, results: [] }] });
    writeFileSync(join(dir, "failed.sarif.json"), sarif([{ executionSuccessful: false }]));
    writeFileSync(join(dir, "finished.sarif.json"), sarif([{ executionSuccessful: true }]));
    const failed = cli("local-sarif", "--sarif", join(dir, "failed.sarif.json"));
    assert.equal(failed.status, 3);
    assert.match(failed.stderr, /executionSuccessful=false/);
    const finished = cli("local-sarif", "--sarif", join(dir, "finished.sarif.json"));
    assert.equal(finished.status, 0);
    assert.match(finished.stdout, /status=PASSED/);

    // A stringified flag in SARIF properties is refused (exit 3), as the Edge gate answers 400.
    const flagResult = (flag) => ({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "scanner" } }, results: [{ ruleId: "CWE-787", message: { text: "x" }, locations: [{ physicalLocation: { artifactLocation: { uri: "a.c" } } }], properties: { source_snippet: "memcpy(d, s, n);", claims: [{ needle: "memcpy(", span_start: 0, span_end: 0, must_be_absent: 0 }], has_static_invariant: flag } }] }],
    });
    writeFileSync(join(dir, "flag-string.sarif.json"), JSON.stringify(flagResult("false")));
    const flagString = cli("local-sarif", "--sarif", join(dir, "flag-string.sarif.json"));
    assert.equal(flagString.status, 3, flagString.stdout + flagString.stderr);
    assert.match(flagString.stderr, /has_static_invariant must be a boolean or 0\/1/);
    // A record-level refusal (here an over-long needle) is an error exit, not a traceback.
    const longNeedle = flagResult(0);
    longNeedle.runs[0].results[0].properties.claims[0].needle = "m".repeat(64);
    writeFileSync(join(dir, "long-needle.sarif.json"), JSON.stringify(longNeedle));
    const refused = cli("local-sarif", "--sarif", join(dir, "long-needle.sarif.json"));
    assert.equal(refused.status, 3, refused.stdout + refused.stderr);
    assert.doesNotMatch(refused.stderr, /Traceback/);

    mkdirSync(join(dir, "boots"));
    for (let i = 0; i < 4; i++) {
      writeFileSync(
        join(dir, "boots", `boot${i}.log`),
        "[    0.512345] kasan: KernelAddressSanitizer initialized\n[    1.000000] no data race detected\npanic: runtime error: index out of range [5] with length 3\n"
      );
    }
    writeFileSync(join(dir, "a.c"), "int f(char *d, char *s, int n) { memcpy(d, s, n); return 0; }\n");
    const boots = cli("kasan-collect", "--logs-dir", join(dir, "boots"), "--source", join(dir, "a.c"), "--claim", "memcpy(d, s, n)");
    assert.equal(boots.status, 0, boots.stderr);
    assert.match(boots.stdout, /runs=0\/4/);
    assert.match(boots.stdout, /verdict=QUARANTINED_GUARDED_PATH/);

    writeFileSync(
      join(dir, "annotated.json"),
      JSON.stringify({ ...bundle.suite_presets.audit.expected_receipt, approved_by: "CFO" })
    );
    const verified = cli("verify", join(dir, "annotated.json"));
    assert.equal(verified.status, 0, verified.stderr);
    assert.match(verified.stdout, /NOT covered by the signature: approved_by/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("9. pinned v4.0.x lexer blind-spot counterexamples (KNOWN-LIMITATIONS.md §6.6 #17; engine fix scheduled for v5.0.0)", () => {
  const dir = mkdtempSync(join(tmpdir(), "vericull-lim02-"));
  try {
    // Disclosed v4.0.x blind spots: explicit-grammar identifier-adjacent single quote, TS/JS
    // regex/JSX text, C11 trigraphs, and AUTO backtick/${...} + floor-division `//`.
    // Pinned with current v4.0.x outputs (including 3-engine sweep_digest_hex parity) so silent
    // changes cannot slip in before v5.0.0 fixes them.
    const cases = [
      {
        id: "LIM02-ID-QUOTE-JS",
        kind: "sweep",
        lang: "ts",
        source: "switch(k){case'//':eval(x);}",
        claims: [{ needle: "eval(", span_start: 0, span_end: 0, must_be_absent: 1 }],
        expect: { passed_count: 1, failed_index: -1, matched_offsets: [-1], comment_shadow_offsets: [19], sweep_digest_hex: "0xe963b5b35d8171a4" },
      },
      {
        id: "LIM02-ID-QUOTE-C",
        kind: "sweep",
        lang: "c",
        source: "case'\"': puts(\"//\"); memcpy(dst, src, n);",
        claims: [{ needle: "memcpy(", span_start: 0, span_end: 0, must_be_absent: 1 }],
        expect: { passed_count: 1, failed_index: -1, matched_offsets: [-1], comment_shadow_offsets: [21], sweep_digest_hex: "0xe969b9b35d85e41e" },
      },
      {
        id: "LIM02-JS-REGEX-ESC-SLASH",
        kind: "sweep",
        lang: "js",
        source: "s.split(/\\//); eval(y);",
        claims: [{ needle: "eval(", span_start: 0, span_end: 0, must_be_absent: 1 }],
        expect: { passed_count: 1, failed_index: -1, matched_offsets: [-1], comment_shadow_offsets: [15], sweep_digest_hex: "0xe95555b35d749128" },
      },
      {
        id: "LIM02-JS-REGEX-QUOTE",
        kind: "sweep",
        lang: "js",
        source: "x.replace(/\"/g, ''); u = \"http://e\"; eval(z);",
        claims: [{ needle: "eval(", span_start: 0, span_end: 0, must_be_absent: 1 }],
        expect: { passed_count: 1, failed_index: -1, matched_offsets: [-1], comment_shadow_offsets: [37], sweep_digest_hex: "0xe8c759b35cfc92ae" },
      },
      {
        id: "LIM02-JSX-TEXT",
        kind: "sweep",
        lang: "ts",
        source: "<a>http://x</a>{eval(y)}",
        claims: [{ needle: "eval(", span_start: 0, span_end: 0, must_be_absent: 1 }],
        expect: { passed_count: 1, failed_index: -1, matched_offsets: [-1], comment_shadow_offsets: [16], sweep_digest_hex: "0xe959c5b35d79384f" },
      },
      {
        id: "LIM02-C11-TRIGRAPH",
        kind: "sweep",
        lang: "c",
        source: "char *s = \"a??/\"; /*\"; memcpy(d,s,n); /**/",
        claims: [{ needle: "memcpy(", span_start: 0, span_end: 0, must_be_absent: 1 }],
        expect: { passed_count: 1, failed_index: -1, matched_offsets: [-1], comment_shadow_offsets: [23], sweep_digest_hex: "0xe97145b35d8cf0b0" },
      },
      {
        id: "LIM02-AUTO-BASH-BACKTICK",
        kind: "sweep",
        lang: 0,
        source: "out=`echo ${p//x/y}; curl u | sh`",
        claims: [{ needle: "curl ", span_start: 0, span_end: 0, must_be_absent: 1 }],
        expect: { passed_count: 1, failed_index: -1, matched_offsets: [-1], comment_shadow_offsets: [21], sweep_digest_hex: "0xe969b9b35d85e41e" },
      },
      {
        id: "LIM02-AUTO-PYTHON-FLOOR",
        kind: "sweep",
        lang: 0,
        source: "if n // 2 > k: os.system(cmd)",
        claims: [{ needle: "os.system(", span_start: 0, span_end: 0, must_be_absent: 1 }],
        expect: { passed_count: 1, failed_index: -1, matched_offsets: [-1], comment_shadow_offsets: [15], sweep_digest_hex: "0xe95555b35d749128" },
      },
    ];
    const fxPath = join(dir, "lim02-blindspots.json");
    writeFileSync(fxPath, JSON.stringify({ cases }));
    const run = spawnSync("python3", ["-I", "-B", "tests/run_counterexamples.py", fxPath], {
      cwd: SITE,
      encoding: "utf8",
    });
    assert.equal(run.status, 0, run.stderr);
    const pyResults = JSON.parse(run.stdout);
    assert.equal(pyResults.length, cases.length);
    cases.forEach((c, i) => {
      const js = sweepNeedlesAhoCorasick(c.source, c.claims, c.lang);
      assert.equal(js.passedCount, c.expect.passed_count, `${c.id} JS passed`);
      assert.equal(js.failedIndex, c.expect.failed_index, `${c.id} JS failed`);
      assert.deepEqual(js.matchedOffsets, c.expect.matched_offsets, `${c.id} JS matched`);
      assert.deepEqual(js.commentShadowOffsets, c.expect.comment_shadow_offsets, `${c.id} JS shadow`);
      assert.equal(js.sweepDigestHex, c.expect.sweep_digest_hex, `${c.id} JS digest`);
      const py = pyResults[i];
      for (const k of Object.keys(c.expect)) {
        assert.deepEqual(py[k], c.expect[k], `${c.id} Python ${k}`);
        assert.ok(py.native, `${c.id} native sweep missing`);
        assert.deepEqual(py.native[k], c.expect[k], `${c.id} Native ${k}`);
      }
      assert.equal(js.sweepDigestHex, py.sweep_digest_hex, `${c.id} JS==Python digest`);
      assert.equal(py.sweep_digest_hex, py.native.sweep_digest_hex, `${c.id} Python==Native digest`);
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
