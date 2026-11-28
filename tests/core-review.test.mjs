// tests/core-review.test.mjs - Targeted regressions for Review audit V1-1..V1-13, V3-1, V3-11, V3-12
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors

import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { createServer } from "node:http";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  BUNDLE_MANIFEST_V4,
  BUNDLE_MANIFEST_V4_1,
  FLT_MAX_F32,
  RELEASE_MODEL_TREES_SHA256,
  RELEASE_PATTERN_CATALOG_SHA256,
  VERICULL_LANG_TS_JS,
  adjudicateRecord,
  buildSuiteCanonicalMessage,
  suiteInputSha256,
  canonicalJsonValue,
  evalGbdt,
  modelTreesSha256,
  patternCatalogSha256,
  runCostRouter,
  sha256Hex,
  sweepNeedlesAhoCorasick,
  verifyFullBundle,
  verifySuiteReceiptWeb,
} from "../public/scripts/verifier-core.js";
import worker from "../src/worker.js";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const PUB = join(SITE, "public");
const CLI_PATH = join(PUB, "releases/vericull_cli.py");
const VERIFY_PATH = join(PUB, "verify/vericull_verify.py");
const DOSSIERS_PATH = join(PUB, "data/forensic-dossiers.json");
const doc = JSON.parse(readFileSync(DOSSIERS_PATH, "utf8"));

function makeEphemeralWorkerRuntime() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubRaw = publicKey.export({ format: "der", type: "spki" }).subarray(12);
  const pubHex = Buffer.from(pubRaw).toString("hex");
  const pubFp = createHash("sha256").update(pubRaw).digest("hex");
  const pkcs8B64 = privateKey.export({ format: "der", type: "pkcs8" }).toString("base64");
  // R2 N15: re-signed with the test key, which is provisioned independently of the asset.
  const patchedDoc = resignReferenceDoc(doc, pkcs8B64, pubHex, { public_key_fingerprint_sha256: pubFp });
  const kvMap = new Map();
  const kvStore = {
    async get(key) { return kvMap.has(key) ? kvMap.get(key) : null; },
    async put(key, value) { kvMap.set(key, String(value)); },
    async delete(key) { kvMap.delete(key); },
  };
  const env = {
    VERICULL_ED25519_PKCS8_B64: pkcs8B64,
    VERICULL_PUBLISHER_PUBLIC_KEY_HEX: pubHex,
    VERICULL_TOKEN_STORE: createTestTokenBinding(kvStore),
    VERICULL_STORE: kvStore,
    ASSETS: {
      async fetch(req) {
        const pathname = new URL(req.url).pathname;
        if (pathname === "/data/forensic-dossiers.json") {
          return new Response(JSON.stringify(patchedDoc), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response("not found", { status: 404 });
      },
    },
  };
  return { env, pubHex, privateKey };
}

const SHARED_RUNTIME = makeEphemeralWorkerRuntime();

function spawnAsync(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr.on("data", (d) => { stderr += d.toString("utf8"); });
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

function runPy(code, extraEnv = {}) {
  const res = spawnSync("python3", ["-c", code], {
    cwd: SITE,
    encoding: "utf8",
    env: { ...process.env, ...extraEnv },
  });
  assert.equal(res.status, 0, `python exited ${res.status}:\n${res.stderr}\n${res.stdout}`);
  return res.stdout;
}

// ---------------------------------------------------------------------------
// V1-1: remote-sarif rejects spoofed suite receipts and stale cross-scan receipts
// ---------------------------------------------------------------------------
test("V1-1: remote-sarif binds signed gate decision to submitted candidates and rejects spoofed/stale envelopes", async () => {
  const { env, pubHex, privateKey } = SHARED_RUNTIME;
  const dir = mkdtempSync(join(tmpdir(), "vc-v1-1-"));
  let server;
  try {
    const sarifPath = join(dir, "scan.sarif");
    writeFileSync(
      sarifPath,
      JSON.stringify({
        version: "2.1.0",
        runs: [
          {
            tool: { driver: { name: "scanner" } },
            invocations: [{ executionSuccessful: true }],
            results: [
              {
                ruleId: "CWE-416",
                level: "error",
                message: { text: "Potential UAF in `kfree(p)`" },
                locations: [{ physicalLocation: { artifactLocation: { uri: "uaf.c" } } }],
                properties: {
                  case_id: "SCAN-A-001",
                  source_snippet: "void f(void *p) { kfree(p); }\n",
                  claims: [{ needle: "kfree(p);", span_start: 0, span_end: 0, must_be_absent: 0 }],
                  repro_passes: 4,
                  repro_attempts: 4,
                  stage_mask: 0x1f,
                },
              },
            ],
          },
        ],
      })
    );

    // 1. Real signed suite receipt with an unsigned gate_passed: true injected.
    const suiteRes = { status: "ok" };
    const suiteMsg = buildSuiteCanonicalMessage("audit", suiteRes);
    const suiteSig = edSign(null, Buffer.from(suiteMsg, "utf8"), privateKey).toString("hex");
    const spoofedSuiteReceipt = {
      schema: "vericull.suite-receipt.v4",
      service: "audit",
      result: suiteRes,
      receipt_sha256: await sha256Hex(suiteMsg),
      signer_pubkey_hex: pubHex,
      ed25519_signature_hex: suiteSig,
      gate_passed: true,
    };

    // 2. Genuine Worker-signed PASSED receipt from a DIFFERENT (empty) scan.
    const staleResp = await worker.fetch(
      new Request("https://vericull.example/api/v1/sarif-gate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ candidates: [] }),
      }),
      env
    );
    assert.equal(staleResp.status, 200);
    const stalePassReceipt = await staleResp.json();
    assert.equal(stalePassReceipt.gate_passed, true);

    let mode = "spoof-suite";
    server = createServer(async (req, res) => {
      const chunks = [];
      for await (const ch of req) chunks.push(ch);
      const rawBody = Buffer.concat(chunks).toString("utf8");
      if (mode === "spoof-suite") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(spoofedSuiteReceipt));
        return;
      }
      if (mode === "stale-pass") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(stalePassReceipt));
        return;
      }
      const wResp = await worker.fetch(
        new Request("https://vericull.example/api/v1/sarif-gate", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: rawBody,
        }),
        env
      );
      const txt = await wResp.text();
      res.writeHead(wResp.status, { "content-type": "application/json" });
      res.end(txt);
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    const apiUrl = `http://127.0.0.1:${port}`;

    // Case A: spoofed suite-receipt with unsigned gate_passed:true -> MUST fail closed (exit 3)
    mode = "spoof-suite";
    const rSuite = await spawnAsync(
      "python3",
      ["-I", CLI_PATH, "remote-sarif", "--sarif", sarifPath, "--api-url", apiUrl, "--verify-key", pubHex, "--model", DOSSIERS_PATH]
    );
    assert.equal(rSuite.status, 3, `Expected exit 3 on spoofed suite receipt, got ${rSuite.status}: ${rSuite.stdout} ${rSuite.stderr}`);

    // Case B: stale valid PASSED receipt from empty scan -> MUST fail closed (exit 3)
    mode = "stale-pass";
    const rStale = await spawnAsync(
      "python3",
      ["-I", CLI_PATH, "remote-sarif", "--sarif", sarifPath, "--api-url", apiUrl, "--verify-key", pubHex, "--model", DOSSIERS_PATH]
    );
    assert.equal(rStale.status, 3, `Expected exit 3 on stale cross-scan receipt, got ${rStale.status}: ${rStale.stdout} ${rStale.stderr}`);
    assert.match(rStale.stderr, /not bound to the submitted scan|request_candidates_sha256/i);

    // Case C: genuine Worker response for the submitted blocking scan -> verified, exit 2 (BLOCKED)
    mode = "real";
    const rBlock = await spawnAsync(
      "python3",
      ["-I", CLI_PATH, "remote-sarif", "--sarif", sarifPath, "--api-url", apiUrl, "--verify-key", pubHex, "--model", DOSSIERS_PATH]
    );
    assert.equal(rBlock.status, 2, `Expected exit 2 on genuine blocked scan, got ${rBlock.status}: ${rBlock.stderr}`);
    assert.match(rBlock.stdout, /VERIFIED SARIF gate.*BLOCKED/);

    // Case D: genuine Worker response for a clean empty scan -> verified, exit 0 (PASSED)
    const emptySarif = join(dir, "empty.sarif");
    writeFileSync(emptySarif, JSON.stringify({ version: "2.1.0", runs: [{ tool: { driver: { name: "scanner" } }, invocations: [{ executionSuccessful: true }], results: [] }] }));
    const rPass = await spawnAsync(
      "python3",
      ["-I", CLI_PATH, "remote-sarif", "--sarif", emptySarif, "--api-url", apiUrl, "--verify-key", pubHex, "--model", DOSSIERS_PATH]
    );
    assert.equal(rPass.status, 0, `Expected exit 0 on genuine empty scan, got ${rPass.status}: ${rPass.stderr}`);
    assert.match(rPass.stdout, /VERIFIED SARIF gate.*PASSED/);
  } finally {
    if (server) await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// V1-2: Embedded model/catalog hashing, explicit --model precedence, v4.1 bundle manifest
// ---------------------------------------------------------------------------
test("V1-2: embedded model/catalog tampering is detected, explicit --model overrides embedded, and v4.1 seals model digests", async () => {
  const pubHex = doc.signing.public_key_hex;

  // 1. The signed production bundle verifies cleanly in JS. Since the Round-5 regeneration it is
  // sealed under bundle-manifest v4.1 (the signature covers the model and catalog digests), and
  // its model is still the pinned release model.
  const origVer = await verifyFullBundle(doc, doc.bundle_sha256, pubHex);
  assert.equal(origVer.allIntact, true);
  assert.equal(origVer.bundleManifest, "vericull.bundle-manifest.v4.1");
  assert.equal(origVer.modelTreesSha256, RELEASE_MODEL_TREES_SHA256);
  assert.equal(origVer.patternCatalogSha256, RELEASE_PATTERN_CATALOG_SHA256);
  // The v4.1 manifest signs the model and catalog digests, a wider scope than the legacy v4 pin.
  assert.match(origVer.modelScope, /model_and_catalog_digests_signed_in_bundle_manifest_v4_1/);

  // 2. Mutate an embedded tree weight while leaving router_model.model_sha256 untouched
  const tamperedTree = structuredClone(doc);
  tamperedTree.router_model.trees[0].bw[1] = Number(tamperedTree.router_model.trees[0].bw[1]) + 0.0001;
  assert.equal(tamperedTree.router_model.model_sha256, doc.router_model.model_sha256);
  const tamperedTreeRes = await verifyFullBundle(tamperedTree, doc.bundle_sha256, pubHex);
  assert.equal(tamperedTreeRes.allIntact, false);
  assert.equal(tamperedTreeRes.modelMatches, false);

  // 3. Explicit operator model (opts.routerModel / --model) rejects differing embedded model
  const explicitMismatch = await verifyFullBundle(tamperedTree, doc.bundle_sha256, pubHex, {
    routerModel: doc.router_model,
    patternCatalog: doc.pattern_catalog,
  });
  assert.equal(explicitMismatch.allIntact, false);
  assert.equal(explicitMismatch.modelReason, "embedded_model_differs_from_explicit_model");

  const dir = mkdtempSync(join(tmpdir(), "vc-v1-2-"));
  try {
    const tamperedPath = join(dir, "tampered.json");
    writeFileSync(tamperedPath, JSON.stringify(tamperedTree));
    const pyNoModel = spawnSync("python3", ["-I", VERIFY_PATH, tamperedPath, "--key", pubHex], { encoding: "utf8" });
    assert.equal(pyNoModel.status, 1);
    // A v4.1 bundle signs its model digests, so the tampered tree is named as a digest mismatch.
    assert.match(pyNoModel.stderr, /legacy v4|pinned release model|bundle-manifest v4\.1 model\/catalog digests differ/);

    const pyExplicit = spawnSync(
      "python3",
      ["-I", VERIFY_PATH, tamperedPath, "--key", pubHex, "--model", DOSSIERS_PATH],
      { encoding: "utf8" }
    );
    assert.equal(pyExplicit.status, 1);
    assert.match(pyExplicit.stderr, /embedded router_model\/pattern_catalog differ from the explicit --model/);

    // 4. Sealing a new bundle via `vericull sign` produces bundle-manifest v4.1 covering model & catalog digests
    const keyPath = join(dir, "key.json");
    const sealedPath = join(dir, "sealed.json");
    execFileSync("python3", ["-I", CLI_PATH, "keygen", "--out", keyPath], { encoding: "utf8" });
    const kp = JSON.parse(readFileSync(keyPath, "utf8"));
    execFileSync("python3", ["-I", CLI_PATH, "sign", "--in", DOSSIERS_PATH, "--key-file", keyPath, "--out", sealedPath], {
      encoding: "utf8",
    });
    const sealed = JSON.parse(readFileSync(sealedPath, "utf8"));
    assert.equal(sealed.signing.bundle_manifest, BUNDLE_MANIFEST_V4_1);
    assert.equal(sealed.signing.model_trees_sha256, await modelTreesSha256(sealed.router_model));
    assert.equal(sealed.signing.pattern_catalog_sha256, await patternCatalogSha256(sealed.pattern_catalog));

    // Verify v4.1 bundle in both JS and Python
    const jsV41 = await verifyFullBundle(sealed, sealed.bundle_sha256, kp.pub_hex);
    assert.equal(jsV41.allIntact, true);
    assert.equal(jsV41.bundleManifest, BUNDLE_MANIFEST_V4_1);
    const pyV41 = spawnSync("python3", ["-I", VERIFY_PATH, sealedPath, "--key", kp.pub_hex], { encoding: "utf8" });
    assert.equal(pyV41.status, 0, pyV41.stderr);
    assert.match(pyV41.stdout, /bundle-manifest\.v4\.1/);

    // Mutate catalog in v4.1 bundle -> fails in both JS and Python
    const badCat = structuredClone(sealed);
    badCat.pattern_catalog[0].rule = "tampered rule";
    const jsBadCat = await verifyFullBundle(badCat, sealed.bundle_sha256, kp.pub_hex);
    assert.equal(jsBadCat.allIntact, false);
    const badCatPath = join(dir, "badcat.json");
    writeFileSync(badCatPath, JSON.stringify(badCat));
    const pyBadCat = spawnSync("python3", ["-I", VERIFY_PATH, badCatPath, "--key", kp.pub_hex], { encoding: "utf8" });
    assert.equal(pyBadCat.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// V1-3: Python & JS JCS canonical_json rejects integers outside +/-(2^53 - 1)
// ---------------------------------------------------------------------------
test("V1-3: canonical_json rejects 2^53 (9007199254740992) and 2^53+1 (9007199254740993) in Python and JS", () => {
  assert.equal(canonicalJsonValue(9007199254740991), "9007199254740991");
  assert.equal(canonicalJsonValue(-9007199254740991), "-9007199254740991");
  assert.throws(() => canonicalJsonValue(9007199254740992), /integer exceeds IEEE-754 safe range/);
  assert.throws(() => canonicalJsonValue(-9007199254740992), /integer exceeds IEEE-754 safe range/);
  assert.throws(() => canonicalJsonValue(1e21), /integer exceeds IEEE-754 safe range/);

  runPy(`
from vericull.core import canonical_json
from vericull.suite import _seal_suite_envelope
assert canonical_json(9007199254740991) == "9007199254740991"
assert canonical_json(-9007199254740991) == "-9007199254740991"
for bad in (9007199254740992, 9007199254740993, -9007199254740992, -9007199254740993, 1e21):
    try:
        canonical_json({"id": bad})
        raise AssertionError(f"should have rejected {bad}")
    except ValueError as exc:
        assert "integer exceeds IEEE-754 safe range" in str(exc), str(exc)
try:
    _seal_suite_envelope("audit", {"big": 9007199254740993})
    raise AssertionError("_seal_suite_envelope should reject unsafe int")
except ValueError as exc:
    assert "integer exceeds IEEE-754 safe range" in str(exc)
`);
});

// ---------------------------------------------------------------------------
// V1-4: KASAN per-stage Wilson quorum prevents 1/4 S4 from certifying as 4/4
// ---------------------------------------------------------------------------
test("V1-4: 1/4 S4 impact among 4/4 faulted KASAN runs is capped below VERIFIED_DETERMINISTIC_IMPACT", async () => {
  const dir = mkdtempSync(join(tmpdir(), "vc-v1-4-"));
  try {
    const srcPath = join(dir, "uaf.c");
    writeFileSync(srcPath, "void bug(void *p) {\n    kfree(p);\n    use_after(p);\n}\n");
    const logsDir = join(dir, "logs");
    mkdirSync(logsDir);
    // 3 runs hit KASAN fault (S2) only; only 1 of 4 reaches S4 impact witness
    writeFileSync(join(logsDir, "run1.log"), "BUG: KASAN: use-after-free in bug+0x10\nRead of size 8\n");
    writeFileSync(join(logsDir, "run2.log"), "BUG: KASAN: use-after-free in bug+0x10\nRead of size 8\n");
    writeFileSync(join(logsDir, "run3.log"), "BUG: KASAN: use-after-free in bug+0x10\nRead of size 8\n");
    writeFileSync(join(logsDir, "run4.log"), "BUG: KASAN: use-after-free in bug+0x10\nWrite of size 8\nuid_ctx:1000->0 impact_root_shell\n");

    const outFlaky = join(dir, "flaky_s4.json");
    execFileSync(
      "python3",
      [
        "-I", CLI_PATH, "kasan-collect",
        "--logs-dir", logsDir,
        "--source", srcPath,
        "--claim", "kfree(p);",
        "--claim", "use_after(p);",
        "--model", DOSSIERS_PATH,
        "--out", outFlaky,
      ],
      { encoding: "utf8" }
    );
    const flakyRes = JSON.parse(readFileSync(outFlaky, "utf8"));
    assert.equal(flakyRes.stage_passes.s2_passes, 4);
    assert.equal(flakyRes.stage_passes.s4_passes, 1);
    assert.equal(flakyRes.dossier.verdict_state, 3, "1/4 S4 must NOT certify verdict 4");
    assert.equal(flakyRes.dossier.highest_stage, 2, "1/4 S4 must cap at S2");

    // Now all 4 runs reach S4 impact witness -> certifies verdict 4 (VERIFIED_DETERMINISTIC_IMPACT)
    for (let i = 1; i <= 4; i++) {
      writeFileSync(
        join(logsDir, `run${i}.log`),
        "BUG: KASAN: use-after-free in bug+0x10\nWrite of size 8\nuid_ctx:1000->0 impact_root_shell\n"
      );
    }
    const outDet = join(dir, "det_s4.json");
    execFileSync(
      "python3",
      [
        "-I", CLI_PATH, "kasan-collect",
        "--logs-dir", logsDir,
        "--source", srcPath,
        "--claim", "kfree(p);",
        "--claim", "use_after(p);",
        "--model", DOSSIERS_PATH,
        "--out", outDet,
      ],
      { encoding: "utf8" }
    );
    const detRes = JSON.parse(readFileSync(outDet, "utf8"));
    assert.equal(detRes.stage_passes.s4_passes, 4);
    assert.equal(detRes.dossier.verdict_state, 4);
    assert.equal(detRes.dossier.highest_stage, 4);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Direct adjudicateRecord parity in JS, Python, and Edge Worker with explicit s4_passes=1, repro_passes=4/4
  const rec = {
    case_id: "V1-4-DIRECT",
    file_path: "uaf.c",
    vuln_class: "CWE-416",
    source_snippet: "void bug(void *p) {\n    kfree(p);\n    use_after(p);\n}\n",
    claims: [{ needle: "kfree(p);", span_start: 0, span_end: 0, must_be_absent: 0 }],
    repro_passes: 4,
    repro_attempts: 4,
    s3_passes: 1,
    s4_passes: 1,
    stage_mask: 0x1f,
    has_static_invariant: 0,
    telemetry: { severity: "critical", confidence: 0.9, sanitizer_log: "", witness_log: "", analysis_text: "" },
  };
  const jsAdj = adjudicateRecord(rec, doc.router_model, doc.pattern_catalog);
  assert.equal(jsAdj.verdictState, 3);
  assert.equal(jsAdj.highestStage, 2);
  assert.equal(jsAdj.reproQuorumMet, false);
  assert.equal(jsAdj.flakyCapped, true);

  const pyAdj = JSON.parse(
    runPy(`
import json
from vericull.core import adjudicate_record
doc = json.load(open(${JSON.stringify(DOSSIERS_PATH)}))
rec = ${JSON.stringify(rec)}
print(json.dumps(adjudicate_record(rec, doc["router_model"], doc["pattern_catalog"])))
`)
  );
  assert.equal(pyAdj.verdict_state, jsAdj.verdictState);
  assert.equal(pyAdj.highest_stage, jsAdj.highestStage);
  assert.equal(pyAdj.repro_quorum_met, jsAdj.reproQuorumMet);
  assert.equal(pyAdj.provenance_seal_hash, jsAdj.provenanceSealHash);

  const { env } = SHARED_RUNTIME;
  const wResp = await worker.fetch(
    new Request("https://vericull.example/api/v1/adjudicate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(rec),
    }),
    env
  );
  assert.equal(wResp.status, 200);
  const wBody = await wResp.json();
  assert.equal(wBody.dossier.verdict_state, 3);
  assert.equal(wBody.dossier.highest_stage, 2);
  assert.equal(wBody.dossier.provenance_seal_hash, jsAdj.provenanceSealHash);
});

// ---------------------------------------------------------------------------
// V1-5: VERIFIED_STATIC_INVARIANT requires both positive anchor & non-empty absence claim
// ---------------------------------------------------------------------------
test("V1-5: VERIFIED_STATIC_INVARIANT requires passing positive + non-empty-scope negative claim in JS, Python, and C++", () => {
  const baseRec = {
    case_id: "V1-5-POLARITY",
    file_path: "guard.c",
    vuln_class: "CWE-362",
    source_snippet: "void f(int n) {\n    check_bounds(n);\n    return;\n}\n",
    repro_passes: 0,
    repro_attempts: 0,
    stage_mask: 0x01,
    has_static_invariant: 1,
    telemetry: { severity: "high", confidence: 0.9, sanitizer_log: "", witness_log: "", analysis_text: "" },
  };
  const cases = [
    ["pos_only", [{ needle: "check_bounds(n);", span_start: 0, span_end: 0, must_be_absent: 0 }], 1],
    ["neg_only", [{ needle: "mutex_lock(", span_start: 0, span_end: 0, must_be_absent: 1 }], 1],
    [
      "empty_neg_scope",
      [
        { needle: "check_bounds(n);", span_start: 0, span_end: 0, must_be_absent: 0 },
        { needle: "mutex_lock(", span_start: 5, span_end: 5, must_be_absent: 1 },
      ],
      1,
    ],
    [
      "narrow_neg_scope",
      [
        { needle: "check_bounds(n);", span_start: 0, span_end: 0, must_be_absent: 0 },
        { needle: "mutex_lock(", span_start: 5, span_end: 10, must_be_absent: 1 },
      ],
      1,
    ],
    [
      "pos_and_valid_neg",
      [
        { needle: "check_bounds(n);", span_start: 0, span_end: 0, must_be_absent: 0 },
        { needle: "mutex_lock(", span_start: 0, span_end: 0, must_be_absent: 1 },
      ],
      2,
    ],
  ];

  const jsResults = {};
  for (const [name, claims, expected] of cases) {
    const adj = adjudicateRecord({ ...baseRec, claims }, doc.router_model, doc.pattern_catalog);
    assert.equal(adj.verdictState, expected, `JS ${name}: expected verdict ${expected}, got ${adj.verdictState}`);
    jsResults[name] = { verdict: adj.verdictState, seal: adj.provenanceSealHash };
  }

  const pyOut = JSON.parse(
    runPy(`
import json
from vericull.core import adjudicate_record
doc = json.load(open(${JSON.stringify(DOSSIERS_PATH)}))
base = ${JSON.stringify(baseRec)}
cases = ${JSON.stringify(cases)}
out = {}
for name, claims, expected in cases:
    adj = adjudicate_record({**base, "claims": claims}, doc["router_model"], doc["pattern_catalog"])
    assert adj["verdict_state"] == expected, f"Py {name}: {adj['verdict_state']} != {expected}"
    out[name] = {"verdict": adj["verdict_state"], "seal": adj["provenance_seal_hash"]}
print(json.dumps(out))
`)
  );
  assert.deepEqual(pyOut, jsResults);
});

// ---------------------------------------------------------------------------
// V1-6: Raw UTF-8 reading preserves CRLF byte offsets and rejects invalid UTF-8
// ---------------------------------------------------------------------------
test("V1-6: local-sarif preserves CRLF byte offsets and fails closed on invalid UTF-8", () => {
  const dir = mkdtempSync(join(tmpdir(), "vc-v1-6-"));
  try {
    const crlfSrc = "int line1 = 1;\r\nint line2 = 2;\r\nint line3 = 3;\r\nmemcpy(dst, src, n);\r\n";
    const crlfBytes = Buffer.from(crlfSrc, "utf8");
    const target = "memcpy(dst, src, n);";
    const exactOffset = crlfBytes.indexOf(Buffer.from(target, "utf8"));
    assert.ok(exactOffset > 0);
    // Note: if CRLF were translated to LF, offset would be 3 bytes smaller and span_start..span_end would miss!
    writeFileSync(join(dir, "crlf.c"), crlfBytes);

    const sarifPath = join(dir, "crlf.sarif");
    writeFileSync(
      sarifPath,
      JSON.stringify({
        version: "2.1.0",
        runs: [
          {
            tool: { driver: { name: "scanner" } },
            invocations: [{ executionSuccessful: true }],
            results: [
              {
                ruleId: "CWE-787",
                level: "error",
                message: { text: "Unchecked copy" },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: "crlf.c" },
                      region: {
                        byteOffset: exactOffset,
                        byteLength: Buffer.byteLength(target, "utf8"),
                        snippet: { text: target },
                      },
                    },
                  },
                ],
              },
            ],
          },
        ],
      })
    );
    const outPath = join(dir, "out.json");
    const res = spawnSync(
      "python3",
      ["-I", CLI_PATH, "local-sarif", "--sarif", sarifPath, "--repo-root", dir, "--model", DOSSIERS_PATH, "--out", outPath],
      { encoding: "utf8" }
    );
    assert.equal(res.status, 2, res.stderr);
    const rep = JSON.parse(readFileSync(outPath, "utf8"));
    assert.equal(rep.dossiers[0].claims_passed, 1);
    assert.deepEqual(rep.dossiers[0].matched_offsets, [exactOffset]);

    // Invalid UTF-8 bytes in repo file -> fail closed (exit 3)
    writeFileSync(join(dir, "bad.c"), Buffer.from([0x69, 0x6e, 0x74, 0x20, 0xff, 0xfe, 0x3b, 0x0a]));
    const badSarif = join(dir, "bad.sarif");
    writeFileSync(
      badSarif,
      JSON.stringify({
        version: "2.1.0",
        runs: [
          {
            tool: { driver: { name: "scanner" } },
            invocations: [{ executionSuccessful: true }],
            results: [
              {
                ruleId: "CWE-787",
                message: { text: "bad bytes" },
                locations: [{ physicalLocation: { artifactLocation: { uri: "bad.c" } } }],
              },
            ],
          },
        ],
      })
    );
    const badRes = spawnSync(
      "python3",
      ["-I", CLI_PATH, "local-sarif", "--sarif", badSarif, "--repo-root", dir, "--model", DOSSIERS_PATH],
      { encoding: "utf8" }
    );
    assert.equal(badRes.status, 3);
    assert.match(badRes.stderr, /not valid UTF-8/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// V1-7: Single binary32 overflow boundary across C++, Python, and JS
// ---------------------------------------------------------------------------
test("V1-7: binary32 overflow boundary parity on FLT_MAX + 2^102 (accept) vs FLT_MAX + 2^103 (reject)", () => {
  const leafTree = (w) => ({ num_nodes: 1, si: [0], sc: [0], lc: [-1], rc: [-1], bw: [w] });
  const feats = new Array(36).fill(0);

  // FLT_MAX + 2^102 rounds back to finite FLT_MAX -> prob 1.0, action 2
  const okJs = evalGbdt([leafTree(FLT_MAX_F32), leafTree(2 ** 102)], 0.0, feats);
  assert.equal(okJs.routerAction, 2);
  assert.equal(okJs.tpProbability, 1.0);

  // FLT_MAX + 2^103 ties-to-even to +Inf -> throws fail-closed
  assert.throws(
    () => evalGbdt([leafTree(FLT_MAX_F32), leafTree(2 ** 103)], 0.0, feats),
    /float32.*overflow/i
  );

  // Verify exact parity in Python (native C++ is also asserted in example_c_smoke.c)
  runPy(`
from vericull.core import eval_gbdt, f32
FLT_MAX = 3.4028234663852886e38
leaf = lambda w: {"num_nodes": 1, "si": [0], "sc": [0.0], "lc": [-1], "rc": [-1], "bw": [w]}
feats = [0.0] * 36
assert f32(FLT_MAX + 2.0**102) == FLT_MAX
ok = eval_gbdt([leaf(FLT_MAX), leaf(2.0**102)], 0.0, feats)
assert ok["router_action"] == 2 and ok["tp_probability"] == 1.0
try:
    eval_gbdt([leaf(FLT_MAX), leaf(2.0**103)], 0.0, feats)
    raise AssertionError("FLT_MAX + 2**103 must fail closed")
except ValueError as exc:
    assert "overflow" in str(exc).lower()
`);
});

// ---------------------------------------------------------------------------
// V1-8: Cost router routes on raw router_action == 2, never rounded display probability
// ---------------------------------------------------------------------------
test("V1-8: cost router escalates 0.69998 (rounds to 0.7000 display) because raw router_action is 1", () => {
  // logit = 0.8472025 -> sigmoid(logit) ~= 0.69998002 (< f32(0.70)), rounds to 0.7000
  const boundaryModel = {
    base_score_logit: 0.8472025,
    trees: [{ num_nodes: 1, si: [0], sc: [0], lc: [-1], rc: [-1], bw: [0.0] }],
  };
  const cand = {
    case_id: "BOUNDARY-069998",
    file_path: "guard.c",
    vuln_class: "CWE-362",
    source_snippet: "void f(int n) { check_bounds(n); }\n",
    claims: [
      { needle: "check_bounds(n);", span_start: 0, span_end: 0, must_be_absent: 0 },
      { needle: "mutex_lock(", span_start: 0, span_end: 0, must_be_absent: 1 },
    ],
    repro_passes: 0,
    repro_attempts: 0,
    stage_mask: 0x01,
    has_static_invariant: 1,
    telemetry: { severity: "high", confidence: 0.8, sanitizer_log: "", witness_log: "", analysis_text: "" },
  };
  const adj = adjudicateRecord(cand, boundaryModel, []);
  assert.equal(adj.verdictState, 2);
  assert.equal(adj.tpProbability, 0.7, "display probability rounds to 0.7000");
  assert.equal(adj.routerAction, 1, "raw float32 classifier chose QUARANTINE (1), not ESCALATE (2)");

  const payload = { candidates: [cand], hard_ceiling_usd: 10.0 };
  const jsRoute = runCostRouter(payload, boundaryModel, []);
  assert.equal(jsRoute.decisions[0].route_lane, "ESCALATE_7MODEL_PANEL");
  assert.equal(jsRoute.escalated_to_panel, 1);
  assert.equal(jsRoute.deterministic_proved, 0);

  const pyRoute = JSON.parse(
    runPy(`
import json
from vericull.suite import run_cost_router
print(json.dumps(run_cost_router(${JSON.stringify(payload)}, ${JSON.stringify(boundaryModel)}, [])))
`)
  );
  assert.deepEqual(pyRoute, jsRoute);
});

// ---------------------------------------------------------------------------
// V1-9: Standalone verifier fails closed without model; --signature-only uses distinct label
// ---------------------------------------------------------------------------
test("V1-9: standalone vericull_verify.py fails closed without model and labels --signature-only clearly", () => {
  const dir = mkdtempSync(join(tmpdir(), "vc-v1-9-"));
  try {
    const standalone = join(dir, "vericull_verify.py");
    writeFileSync(standalone, readFileSync(VERIFY_PATH));
    const singlePath = join(dir, "single.json");
    writeFileSync(singlePath, JSON.stringify({ dossier: doc.dossiers[0] }));
    const pubHex = doc.signing.public_key_hex;

    // Without model in isolated dir -> MUST fail closed with MODEL_REQUIRED_FOR_FULL_REPLAY
    const failRes = spawnSync("python3", ["-I", standalone, singlePath, "--key", pubHex], {
      cwd: dir,
      encoding: "utf8",
    });
    assert.equal(failRes.status, 1);
    assert.match(failRes.stderr, /MODEL_REQUIRED_FOR_FULL_REPLAY/);

    // With --signature-only -> exit 0 with explicit SIGNATURE_ONLY_VERIFIED (MODEL_REPLAY_SKIPPED)
    const sigOnlyRes = spawnSync("python3", ["-I", standalone, singlePath, "--key", pubHex, "--signature-only"], {
      cwd: dir,
      encoding: "utf8",
    });
    assert.equal(sigOnlyRes.status, 0, sigOnlyRes.stderr);
    assert.match(sigOnlyRes.stdout, /SIGNATURE_ONLY_VERIFIED \(MODEL_REPLAY_SKIPPED\)/);
    assert.doesNotMatch(sigOnlyRes.stdout, /^VERIFIED /m);

    // With explicit --model -> exit 0 with full VERIFIED receipt
    const fullRes = spawnSync("python3", ["-I", standalone, singlePath, "--key", pubHex, "--model", DOSSIERS_PATH], {
      cwd: dir,
      encoding: "utf8",
    });
    assert.equal(fullRes.status, 0, fullRes.stderr);
    assert.match(fullRes.stdout, /^VERIFIED receipt/m);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// V1-10: Constant-time Montgomery ladder Ed25519 signing matches RFC 8032 vectors
// ---------------------------------------------------------------------------
test("V1-10: pure-Python constant-time Montgomery ladder matches RFC 8032 test vectors and uses no secret branches", () => {
  runPy(
    `
import inspect
from vericull import core

# RFC 8032 Section 7.1 official Test Vectors 1, 2, 3
vectors = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        b"",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        b"\\x72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        b"\\xaf\\x82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]
for seed_hex, exp_pub, msg, exp_sig in vectors:
    seed = bytes.fromhex(seed_hex)
    pub = core.ed25519_pubkey_from_seed(seed)
    assert pub.hex() == exp_pub
    sig = core.ed25519_sign(seed, msg)
    assert sig.hex() == exp_sig
    assert core.ed25519_verify(pub, msg, sig) is True

# Ladder matches variable-time _ed_mul across edge scalars
for sc in (0, 1, 2, 7, 8, 255, core._L - 1, (1 << 255) - 1):
    assert core._ed_eq(core._ed_mul_secret(core._BASE, sc), core._ed_mul(core._BASE, sc))

# Signing must never call variable-time _ed_mul on secret scalars
sign_src = inspect.getsource(core.ed25519_sign)
assert "_ed_mul(" not in sign_src
assert "_ed_mul_secret(" in sign_src
ladder_src = inspect.getsource(core._ed_mul_secret)
assert "if bit" not in ladder_src and "if scalar" not in ladder_src
`,
    // R2 V1-10: the pure-Python ladder needs the explicit test-key mode; disabling the provider
    // alone now makes production signing fail closed (see tests/engine-r2.test.mjs).
    { VERICULL_PURE_PYTHON_ED25519: "1", VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS: "1" }
  );
});

// ---------------------------------------------------------------------------
// V1-11: JS template interpolation strings/comments/nested templates
// ---------------------------------------------------------------------------
test("V1-11: JS template interpolation masks inner strings and comments and tracks nested templates", () => {
  const swStr = sweepNeedlesAhoCorasick(
    'const s = `${ "free(p)" }`;',
    [{ needle: "free(p)", span_start: 0, span_end: 0, must_be_absent: 0 }],
    VERICULL_LANG_TS_JS
  );
  assert.equal(swStr.passedCount, 0);
  assert.deepEqual(swStr.matchedOffsets, [-1]);
  assert.deepEqual(swStr.commentShadowOffsets, [15]);

  const swBrace = sweepNeedlesAhoCorasick(
    "const s = `${ '}' /* } */ + real_call() }`;",
    [{ needle: "real_call()", span_start: 0, span_end: 0, must_be_absent: 0 }],
    VERICULL_LANG_TS_JS
  );
  assert.equal(swBrace.passedCount, 1);
  assert.equal(swBrace.matchedOffsets[0], 28);
});

// ---------------------------------------------------------------------------
// V1-12: GBDT trainer preserves small float32 split thresholds & asserts routing equivalence
// ---------------------------------------------------------------------------
test("V1-12: train_vericull_gbdt preserves tiny float32 split thresholds and enforces split routing equivalence", () => {
  runPy(`
import json
from vericull.core import f32
from tools.train_vericull_gbdt import _fit_single_tree, assert_tree_split_equivalence, serialize_f32

# Two classes separated at 1e-9 vs 3e-9 (round(2e-9, 7) would have collapsed to 0.0!)
X = [[f32(1e-9)] for _ in range(4)] + [[f32(3e-9)] for _ in range(4)]
grads = [-1.0] * 4 + [1.0] * 4
hess = [0.25] * 8
tree = _fit_single_tree(X, grads, hess, list(range(8)), [0], max_depth=1, l2_lambda=1.0, min_child_hess=0.1)
assert tree["lc"][0] != -1 and tree["rc"][0] != -1, "expected split on tiny float32 feature"
rt = json.loads(json.dumps(tree))
thresh = f32(rt["sc"][0])
assert thresh > f32(1e-9) and thresh <= f32(3e-9), f"threshold truncated: {rt['sc'][0]}"
assert f32(serialize_f32(f32(2e-9))) == f32(2e-9)

# Artificially truncating the threshold to 0.0 must trigger assert_tree_split_equivalence failure
bad_tree = dict(rt, sc=[0.0] + rt["sc"][1:])
try:
    assert_tree_split_equivalence(bad_tree, X, [(0, 0, list(range(8)), [0, 1, 2, 3], [4, 5, 6, 7])], {})
    raise AssertionError("truncated threshold should fail equivalence assertion")
except AssertionError as exc:
    assert "Serialized split drift" in str(exc)
`);
});

// ---------------------------------------------------------------------------
// V1-13: C smoke helper validates needle length before memcpy
// ---------------------------------------------------------------------------
test("V1-13: native/example_c_smoke.c validates needle length in size_t before memcpy", () => {
  const src = readFileSync(join(SITE, "native/example_c_smoke.c"), "utf8");
  const fnMatch = src.match(/static VericullClaim make_claim_ex[\s\S]*?\n\}/);
  assert.ok(fnMatch);
  const fnBody = fnMatch[0];
  const checkIdx = fnBody.indexOf("len > 63u");
  const memcpyIdx = fnBody.indexOf("memcpy(c.needle");
  assert.ok(checkIdx > 0 && memcpyIdx > checkIdx, "length bound check must precede memcpy");
});

// ---------------------------------------------------------------------------
// V3-1: Generated GitHub Actions PR workflow never trusts PR-committed results.sarif
// ---------------------------------------------------------------------------
test("V3-1: generated vericull-sarif-gate.yml uses RUNNER_TEMP scan output and never reads workspace results.sarif", () => {
  const yml = readFileSync(join(PUB, "releases/vericull-sarif-gate.yml"), "utf8");
  assert.doesNotMatch(yml, /--sarif\s+results\.sarif\b/);
  assert.match(yml, /\$RUNNER_TEMP\/vericull-scan\.sarif/);
  assert.match(yml, /ref:\s*\$\{\{\s*github\.sha\s*\}\}/);
  assert.match(yml, /persist-credentials:\s*false/);
  assert.match(yml, /\[ ! -f "\$SCAN_SARIF" \].*\[ -L "\$SCAN_SARIF" \]/);
  assert.match(yml, /local-sarif[\s\S]*--sarif "\$RUNNER_TEMP\/vericull-scan\.sarif"/);
  assert.match(yml, /remote-sarif[\s\S]*--sarif "\$RUNNER_TEMP\/vericull-scan\.sarif"[\s\S]*--model "\$RUNNER_TEMP\/forensic-dossiers\.json"/);
});

// ---------------------------------------------------------------------------
// V3-11: Embedded-NUL ctypes marshalling parity across Python and Native C ABI
// ---------------------------------------------------------------------------
test("V3-11: run_counterexamples.py preserves embedded NUL bytes through ctypes memmove into native C ABI", () => {
  const scriptSrc = readFileSync(join(SITE, "tests/run_counterexamples.py"), "utf8");
  assert.doesNotMatch(scriptSrc, /ctypes\.c_char\s*\*\s*64/);
  assert.match(scriptSrc, /ctypes\.c_uint8\s*\*\s*64/);
  assert.match(scriptSrc, /ctypes\.memmove/);

  const tmpDir = mkdtempSync(join(tmpdir(), "vc-v3-11-"));
  try {
    const fxPath = join(tmpDir, "nul.json");
    writeFileSync(
      fxPath,
      JSON.stringify({
        cases: [
          {
            id: "NUL_HIT",
            kind: "sweep",
            source: "xx ab\x00cd yy",
            claims: [{ needle: "ab\x00cd", span_start: 0, span_end: 0, must_be_absent: 0 }],
            lang: "c",
          },
          {
            id: "NUL_MISS",
            kind: "sweep",
            source: "xx ab\x00\x00\x00 yy",
            claims: [{ needle: "ab\x00cd", span_start: 0, span_end: 0, must_be_absent: 0 }],
            lang: "c",
          },
        ],
      })
    );
    const out = execFileSync("python3", ["-I", join(SITE, "tests/run_counterexamples.py"), fxPath], {
      cwd: SITE,
      encoding: "utf8",
    });
    const parsed = JSON.parse(out);
    assert.equal(parsed[0].passed_count, 1);
    assert.deepEqual(parsed[0].matched_offsets, [3]);
    assert.equal(parsed[0].native.passed_count, 1);
    assert.deepEqual(parsed[0].native.matched_offsets, [3]);
    assert.equal(parsed[0].native.sweep_digest_hex, parsed[0].sweep_digest_hex);

    assert.equal(parsed[1].passed_count, 0);
    assert.deepEqual(parsed[1].matched_offsets, [-1]);
    assert.equal(parsed[1].native.passed_count, 0);
    assert.deepEqual(parsed[1].native.matched_offsets, [-1]);
    assert.equal(parsed[1].native.sweep_digest_hex, parsed[1].sweep_digest_hex);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// V3-12: Standalone CLI 5 Suite presets match canonical results, digests & Ed25519 signatures
// ---------------------------------------------------------------------------
test("V3-12: standalone vericull_cli.py 5 Suite presets emit verified canonical receipts matching forensic-dossiers.json", async () => {
  for (const [svc, preset] of [
    ["audit", "default"],
    ["arena", "default"],
    ["rtl-prove", "RTL-01"],
    ["route-budget", "default"],
    ["memory-promote", "default"],
  ]) {
    const stdout = execFileSync("python3", ["-I", CLI_PATH, svc, "--preset", preset], {
      cwd: SITE,
      encoding: "utf8",
    });
    const cliReceipt = JSON.parse(stdout);
    const expected =
      svc === "rtl-prove"
        ? doc.rtl_presets.find((r) => r.preset_id === preset).expected_receipt
        : doc.suite_presets[svc].expected_receipt;
    // R4 N6: every newly emitted receipt is v4.1 and signs the digest of the preset payload. Its
    // result is still byte-identical to the publisher-signed legacy v4 preset receipt.
    const presetPayload =
      svc === "rtl-prove"
        ? doc.rtl_presets.find((r) => r.preset_id === preset).payload
        : doc.suite_presets[svc].payload;
    assert.equal(cliReceipt.schema, "vericull.suite-receipt.v4.1");
    assert.equal(cliReceipt.service, svc);
    assert.equal(canonicalJsonValue(cliReceipt.result), canonicalJsonValue(expected.result));
    assert.equal(cliReceipt.input_sha256, await suiteInputSha256(svc, presetPayload));
    assert.equal(
      cliReceipt.receipt_sha256,
      await sha256Hex(buildSuiteCanonicalMessage(svc, cliReceipt.result, cliReceipt.input_sha256))
    );
    // R5-8: the publisher-signed preset is an input-bound v4.1 receipt with the same digest.
    assert.equal(expected.schema, "vericull.suite-receipt.v4.1");
    assert.equal(cliReceipt.receipt_sha256, expected.receipt_sha256);
    const sigVer = await verifySuiteReceiptWeb(expected, doc.signing.public_key_hex);
    assert.equal(sigVer.valid, true, `Ed25519 verification failed for ${svc}`);
  }
});
