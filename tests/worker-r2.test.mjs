// tests/worker-r2.test.mjs - Worker regressions for the Round-2 audit (V1-1/V1-2/V1-4/N1/N9/N15 Worker
// parts, V2-1, V2-5, V2-8, P2-N1..P2-N6)
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// One test per finding. The production Worker runs against the published reference bundle
// re-signed with a throwaway key that is provisioned independently (VERICULL_PUBLISHER_PUBLIC_KEY_HEX),
// an in-memory KV that records put options, and the production token Durable Object on test storage.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ADJUDICATION_SEMANTICS_V2,
  BUNDLE_MANIFEST_V4_1,
  SARIF_GATE_RECEIPT_SCHEMA,
  adjudicationInputsSha256,
  modelTreesSha256,
  patternCatalogSha256,
} from "../public/scripts/verifier-core.js";
import worker, { MAX_ANONYMOUS_SARIF_RESULTS, receiptLifetime, DIGEST_RECEIPT_SCHEMA } from "../src/worker.js";
import { sarifToRawCandidates } from "../src/sarif.js";
import { VericullTokenStore } from "../src/token-store.js";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const bundle = JSON.parse(readFileSync(join(SITE, "public/data/forensic-dossiers.json"), "utf8"));
const ORIGIN = "https://vericull.test";

function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    pubHex: publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex"),
    pkcs8B64: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
  };
}
const pinned = newKey();
const attacker = newKey();
const referenceDoc = resignReferenceDoc(bundle, pinned.pkcs8B64, pinned.pubHex);

function makeEnv({ refDoc = referenceDoc, publisher = pinned.pubHex, kv = true, signer = pinned } = {}) {
  const store = new Map();
  const puts = [];
  const kvObj = {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value, opts = {}) {
      puts.push({ key, opts });
      store.set(key, value);
    },
  };
  const env = {
    VERICULL_ED25519_PKCS8_B64: signer.pkcs8B64,
    VERICULL_PUBLISHER_PUBLIC_KEY_HEX: publisher,
    VERICULL_STORE: kv ? kvObj : null,
    VERICULL_TOKENS: createTestTokenBinding(kvObj),
    ASSETS: {
      async fetch(req) {
        if (new URL(req.url).pathname === "/data/forensic-dossiers.json") {
          return new Response(typeof refDoc === "string" ? refDoc : JSON.stringify(refDoc), { status: 200 });
        }
        return new Response("not found", { status: 404 });
      },
    },
  };
  return { env, store, puts };
}

async function call(env, path, { method = "POST", body, raw, token } = {}) {
  const init = { method, headers: {} };
  if (raw !== undefined) init.body = raw;
  else if (body !== undefined) init.body = JSON.stringify(body);
  if (init.body !== undefined) init.headers["content-type"] = "application/json";
  if (token) init.headers.authorization = `Bearer ${token}`;
  const res = await worker.fetch(new Request(ORIGIN + path, init), env);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: res.status, headers: res.headers, body: json, text };
}

async function issueToken(env, quota = 10) {
  const res = await call(env, "/api/v1/tokens/issue", {
    body: { org_slug: "r2-ci", contact_email: "ci@example.org", scope: "ci-gate", quota_total: quota },
  });
  assert.equal(res.status, 201);
  return res.body;
}

const run = (results) => ({ tool: { driver: { name: "scanner" } }, results });
const sarifLog = (runs) => ({ version: "2.1.0", runs });
const memcpyRec = (extra = {}) => ({
  case_id: "R2-1",
  file_path: "src/a.c",
  vuln_class: "CWE-787",
  source_snippet: "int f(char *d, char *s) { memcpy(d, s, n); return 0; }\n",
  claims: [{ needle: "memcpy(d, s, n)" }],
  telemetry: { severity: "high", confidence: 0.9, sanitizer_log: "", witness_log: "", analysis_text: "x" },
  ...extra,
});

test("R2 N1 issued dossiers carry s3/s4 counts and the semantics marker exactly as signed (absent, 0, nonzero)", async () => {
  const { env } = makeEnv();
  for (const extra of [
    {},
    { repro_passes: 4, repro_attempts: 4, s3_passes: 0, s4_passes: 0, stage_mask: 0x1f },
    { repro_passes: 4, repro_attempts: 4, s3_passes: 4, s4_passes: 3, stage_mask: 0x1f },
    { repro_passes: 2, repro_attempts: 4, s3_passes: 0, stage_mask: 0x0f },
  ]) {
    const res = await call(env, "/api/v1/adjudicate", { body: memcpyRec(extra) });
    assert.equal(res.status, 200, res.text);
    const d = res.body.dossier;
    assert.equal(d.adjudication_semantics, ADJUDICATION_SEMANTICS_V2);
    for (const k of ["s3_passes", "s4_passes"]) {
      if (k in extra) assert.equal(d[k], extra[k], `${k} must round-trip`);
      else assert.equal(k in d, false);
    }
    const ver = await call(env, "/api/v1/verify", { body: { dossier: d } });
    assert.equal(ver.body.valid, true, JSON.stringify(extra));
    assert.equal(ver.body.record_sha256_matches, true);
  }
});

test("R2 V1-4 Worker: 4 faulted runs with one S4 run give the same demoted verdict submitted directly and after SARIF mapping", async () => {
  const { env } = makeEnv();
  const counts = { repro_passes: 4, repro_attempts: 4, s3_passes: 1, s4_passes: 1, stage_mask: 0x1f };
  const direct = await call(env, "/api/v1/sarif-gate", { body: { candidates: [memcpyRec(counts)] } });
  assert.equal(direct.status, 200, direct.text);
  const sarif = sarifLog([
    run([
      {
        ruleId: "CWE-787",
        level: "error",
        message: { text: "copy in `memcpy(d, s, n)`" },
        locations: [{ physicalLocation: { artifactLocation: { uri: "src/a.c" } } }],
        properties: { case_id: "R2-1", source_snippet: memcpyRec().source_snippet, ...counts },
      },
    ]),
  ]);
  const mapped = sarifToRawCandidates(sarif);
  assert.equal(mapped[0].s3_passes, 1);
  assert.equal(mapped[0].s4_passes, 1);
  const viaSarif = await call(env, "/api/v1/sarif-gate", { body: { sarif } });
  assert.equal(viaSarif.status, 200, viaSarif.text);
  const a = direct.body.dossiers[0];
  const b = viaSarif.body.dossiers[0];
  assert.ok(a.highest_stage < 4, `direct highest_stage ${a.highest_stage}`);
  assert.equal(b.highest_stage, a.highest_stage);
  assert.equal(b.verdict_code, a.verdict_code);
  assert.notEqual(a.verdict_code, "VERIFIED_DETERMINISTIC_IMPACT");
  assert.equal(b.s4_passes, 1);
  // With the S4 runs themselves meeting quorum the stage is certified.
  const full = await call(env, "/api/v1/adjudicate", { body: memcpyRec({ ...counts, s3_passes: 4, s4_passes: 4 }) });
  assert.equal(full.body.dossier.highest_stage, 4);
});

test("R2 V1-1 Worker: v4.1 gate receipts sign their schema, adjudication inputs and an optional scan_ref", async () => {
  const { env } = makeEnv();
  const scanRef = { repository: "riscon/vericull", commit_sha: "0123456789abcdef0123456789abcdef01234567" };
  const res = await call(env, "/api/v1/sarif-gate", { body: { candidates: [memcpyRec()], scan_ref: scanRef } });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.body.schema, SARIF_GATE_RECEIPT_SCHEMA);
  assert.equal(res.body.summary.receipt_schema, SARIF_GATE_RECEIPT_SCHEMA);
  assert.equal(res.body.summary.adjudication_inputs_sha256, await adjudicationInputsSha256(res.body.dossiers));
  assert.deepEqual(res.body.summary.scan_ref, { commit_sha: scanRef.commit_sha, repository: scanRef.repository });
  const ok = await call(env, "/api/v1/verify", { body: res.body });
  assert.equal(ok.body.valid, true, ok.text);
  assert.equal(ok.body.adjudication_inputs_match, true);
  assert.equal(ok.body.legacy_receipt, false);

  // Renaming the schema, or swapping the signed scan identity, breaks verification.
  const renamed = structuredClone(res.body);
  renamed.schema = "vericull.forensic-dossiers.v4";
  assert.equal((await call(env, "/api/v1/verify", { body: renamed })).body.valid, false);
  const otherScan = structuredClone(res.body);
  otherScan.summary.scan_ref.commit_sha = "f".repeat(40);
  assert.equal((await call(env, "/api/v1/verify", { body: otherScan })).body.valid, false);
  for (const bad of [{ repository: "r" }, { repository: "r", commit_sha: "XYZ" }, { repository: "", commit_sha: "a".repeat(40) }, "r@sha"]) {
    const r = await call(env, "/api/v1/sarif-gate", { body: { candidates: [memcpyRec()], scan_ref: bad } });
    assert.equal(r.status, 400);
    assert.equal(r.body.error, "invalid_scan_ref");
  }
});

test("R2 V1-2 Worker: new SARIF batches use bundle-manifest v4.1 over the reference model and catalog digests", async () => {
  const { env } = makeEnv();
  const res = await call(env, "/api/v1/sarif-gate", { body: { candidates: [memcpyRec()] } });
  assert.equal(res.body.signing.bundle_manifest, BUNDLE_MANIFEST_V4_1);
  assert.equal(res.body.signing.model_trees_sha256, await modelTreesSha256(referenceDoc.router_model));
  assert.equal(res.body.signing.pattern_catalog_sha256, await patternCatalogSha256(referenceDoc.pattern_catalog));
  assert.equal((await call(env, "/api/v1/verify", { body: res.body })).body.valid, true);
  const forged = structuredClone(res.body);
  forged.signing.model_trees_sha256 = "0".repeat(64);
  const v = await call(env, "/api/v1/verify", { body: forged });
  assert.equal(v.body.valid, false);
  assert.equal(v.body.model_matches, false);
});

test("R2 N9 Worker: duplicate names, lone surrogates and non-finite numbers are refused before any work", async () => {
  const { env, puts } = makeEnv();
  const dup = await call(env, "/api/v1/adjudicate", {
    raw: '{"source_snippet":"int x = 1;","source_snippet":"int y;","claims":[{"needle":"int x"}]}',
  });
  assert.equal(dup.status, 400);
  assert.equal(dup.body.error, "duplicate_json_name");
  const nested = await call(env, "/api/v1/sarif-gate", { raw: '{"candidates":[{"a":1,"a":2}]}' });
  assert.equal(nested.body.error, "duplicate_json_name");
  const big = await call(env, "/api/v1/adjudicate", { raw: '{"source_snippet":"x","claims":[],"repro_passes":1e400}' });
  assert.equal(big.body.error, "non_finite_json_number");
  const sur = await call(env, "/api/v1/verify", { raw: '{"dossier":{"source_snippet":"\\udc00","claims":[]}}' });
  assert.equal(sur.body.error, "invalid_utf8");
  assert.equal(puts.length, 0);
});

test("R2 N15 the reference asset's own key never defines publisher_pinned", async () => {
  // Normal operation: the provisioned key verifies the re-signed reference asset.
  const good = makeEnv();
  const h = await call(good.env, "/api/v1/health", { method: "GET" });
  assert.equal(h.status, 200);
  assert.equal(h.body.signing.public_key_hex, pinned.pubHex);

  // An asset signed (consistently) by another key is refused while the provisioned key is pinned.
  // (A key not yet cached by this isolate is provisioned, so the asset is actually fetched.)
  const provisioned = newKey();
  const foreignDoc = resignReferenceDoc(bundle, attacker.pkcs8B64, attacker.pubHex);
  const foreign = makeEnv({ refDoc: foreignDoc, publisher: provisioned.pubHex, signer: attacker });
  const fv = await call(foreign.env, "/api/v1/verify", { body: { dossier: foreignDoc.dossiers[0] } });
  assert.equal(fv.status, 503);
  assert.equal(fv.body.error, "reference_bundle_untrusted");
  assert.equal((await call(foreign.env, "/api/v1/adjudicate", { body: memcpyRec() })).status, 503);
  // Once a trusted asset is cached for the pinned key, a swapped asset is never consulted and
  // documents signed by the other key are not valid.
  const swappedLater = makeEnv({ refDoc: foreignDoc, signer: attacker });
  const sv = await call(swappedLater.env, "/api/v1/verify", { body: { dossier: foreignDoc.dossiers[0] } });
  assert.equal(sv.body.valid, false);
  assert.equal(sv.body.publisher_public_key_hex, pinned.pubHex);

  // The published asset names the production key; with no binding the source pin applies, so a
  // fixture asset that only swaps signing.public_key_hex is refused too.
  const swapped = { ...bundle, signing: { ...bundle.signing, public_key_hex: attacker.pubHex } };
  const sw = makeEnv({ refDoc: swapped, publisher: "", signer: attacker });
  assert.equal((await call(sw.env, "/api/v1/verify", { body: { dossier: bundle.dossiers[0] } })).status, 503);

  // A tampered record inside an asset signed by the provisioned key is refused. (A fresh key is used
  // because a verified asset is cached per publisher key for the life of the isolate.)
  const third = newKey();
  const tampered = resignReferenceDoc(bundle, third.pkcs8B64, third.pubHex);
  tampered.dossiers[0].tp_probability = 0.999;
  const te = makeEnv({ refDoc: tampered, publisher: third.pubHex, signer: third });
  assert.equal((await call(te.env, "/api/v1/health", { method: "GET" })).status, 503);
  // Duplicate names in the asset itself are refused as well.
  const dupAsset = JSON.stringify(resignReferenceDoc(bundle, third.pkcs8B64, third.pubHex)).replace('{"schema":', '{"schema":"x","schema":');
  assert.equal((await call(makeEnv({ refDoc: dupAsset, publisher: third.pubHex, signer: third }).env, "/api/v1/health", { method: "GET" })).status, 503);
  // A malformed operator binding fails closed.
  assert.equal((await call(makeEnv({ publisher: "zz" }).env, "/api/v1/health", { method: "GET" })).status, 503);

  // Back to the trusted asset: verification under the pinned key is valid, another key is not.
  const ok = await call(good.env, "/api/v1/verify", { body: { dossier: referenceDoc.dossiers[0] } });
  assert.equal(ok.body.valid, true);
  assert.equal(ok.body.key_trust, "publisher_pinned");
  const other = await call(good.env, "/api/v1/verify", { body: { dossier: referenceDoc.dossiers[0], public_key_hex: attacker.pubHex } });
  assert.equal(other.body.valid, false);
  assert.equal(other.body.key_trust, "caller_supplied_untrusted");
});

test("R2 V2-1 any input-mode count other than one gets the same exactly-one-mode error before charging", async () => {
  const { env } = makeEnv();
  const issued = await issueToken(env);
  const sarif = sarifLog([run([])]);
  for (const [body, n] of [
    [{ files: {} }, 0],
    [{}, 0],
    [{ candidates: [], sarif }, 2],
    [{ candidates: [], sarif, runs: sarif.runs }, 3],
  ]) {
    const res = await call(env, "/api/v1/sarif-gate", { body, token: issued.token });
    assert.equal(res.status, 400);
    assert.equal(res.body.error, "ambiguous_sarif_input");
    assert.equal(res.body.input_modes_supplied, n);
  }
  const insp = await call(env, "/api/v1/tokens/inspect", { method: "GET", token: issued.token });
  assert.equal(insp.body.quota_remaining, 10);
});

test("R2 V2-5 storage uses an absolute expiration; under a minute of token life nothing is persisted", async (t) => {
  const nowSec = 1_800_000_000;
  const near = receiptLifetime({ authenticated: true, tokenRecord: { expires_at: new Date((nowSec + 30) * 1000).toISOString() } }, nowSec);
  assert.deepEqual(near, { persist: false, ttlSeconds: 0, expiration: null, expiresAt: null });
  const far = receiptLifetime({ authenticated: true, tokenRecord: { expires_at: new Date((nowSec + 3600) * 1000).toISOString() } }, nowSec);
  assert.equal(far.persist, true);
  assert.equal(far.expiration, nowSec + 3600);

  const { env, puts } = makeEnv();
  const issued = await issueToken(env);
  const expMs = Date.parse(issued.expires_at);
  const realNow = Date.now;
  t.mock.method(Date, "now", () => expMs - 30_000);
  try {
    const res = await call(env, "/api/v1/adjudicate", { body: memcpyRec(), token: issued.token });
    assert.equal(res.status, 200, res.text);
    assert.equal(res.body.persisted, false);
    assert.equal(res.body.receipt_url, null);
    assert.equal(res.body.receipt_id, null);
    assert.equal(res.body.evidence_retention, "not_persisted");
    assert.equal(res.headers.get("x-vericull-receipt-id"), null);
    assert.equal(puts.filter((p) => p.key.startsWith("receipt:")).length, 0);
  } finally {
    Date.now = realNow;
    t.mock.restoreAll();
  }
  const fresh = await call(env, "/api/v1/adjudicate", { body: memcpyRec(), token: issued.token });
  const put = puts.find((p) => p.key === `receipt:${fresh.body.receipt_id}`);
  assert.equal(put.opts.expirationTtl, undefined);
  assert.equal(put.opts.expiration * 1000, Date.parse(fresh.body.receipt_expires_at));
  assert.ok(put.opts.expiration * 1000 <= expMs);
});

test("R2 V2-8 digests_only receipts are separately signed, hash claim needles, and anonymous suite receipts are not stored by default", async () => {
  const { env, puts } = makeEnv();
  const rec = memcpyRec({ claims: [{ needle: "memcpy(d, s, n)" }, { needle: "secret_token_xyz", must_be_absent: 1 }] });
  const live = await call(env, "/api/v1/adjudicate", { body: rec });
  const got = await call(env, `/api/v1/receipts/${live.body.receipt_id}`, { method: "GET" });
  assert.equal(got.status, 200);
  assert.ok(!got.text.includes("secret_token_xyz"));
  assert.ok(!got.text.includes("memcpy(d, s, n)"));
  const dr = got.body.digest_receipt;
  assert.equal(dr.schema, DIGEST_RECEIPT_SCHEMA);
  assert.match(dr.verification_scope, /^digests_only:/);
  assert.equal(dr.records[0].record_sha256, live.body.dossier.record_sha256);
  const v = await call(env, "/api/v1/verify", { raw: got.text });
  assert.equal(v.body.valid, true, v.text);
  assert.equal(v.body.replay_verified, false);
  assert.equal(v.body.redacted_body_matches, true);
  assert.equal((await call(env, "/api/v1/verify", { body: dr })).body.valid, true);
  // The redacted body must equal what the digest receipt signs.
  const edited = structuredClone(got.body);
  edited.dossier.verdict_code = "VERIFIED_DETERMINISTIC_IMPACT";
  assert.equal((await call(env, "/api/v1/verify", { body: edited })).body.valid, false);
  const forgedDr = structuredClone(dr);
  forgedDr.records[0].verdict_code = "CULLED_UNANCHORED_CLAIM";
  assert.equal((await call(env, "/api/v1/verify", { body: forgedDr })).body.valid, false);

  // SARIF gate digest receipts sign the gate decision too.
  const gate = await call(env, "/api/v1/sarif-gate", { body: { candidates: [rec] } });
  const gs = await call(env, `/api/v1/receipts/${gate.body.receipt_id}`, { method: "GET" });
  assert.equal(gs.body.digest_receipt.gate.gate_passed, gate.body.gate_passed);
  assert.equal((await call(env, "/api/v1/verify", { raw: gs.text })).body.valid, true);

  // Anonymous suite receipts are returned directly; storage needs an explicit opt-in.
  const payload = bundle.suite_presets.audit.payload;
  const before = puts.length;
  const anon = await call(env, "/api/v1/suite/audit", { body: payload });
  assert.equal(anon.status, 200);
  assert.equal(anon.body.persisted, false);
  assert.equal(anon.body.receipt_url, null);
  assert.equal(anon.body.evidence_retention, "not_persisted");
  assert.equal(puts.length, before);
  const optIn = await call(env, "/api/v1/suite/audit?retain_raw_evidence=true", { body: payload });
  assert.equal(optIn.body.persisted, true);
  assert.equal(optIn.body.evidence_retention, "bearer_full_evidence");
  assert.equal((await call(env, `/api/v1/receipts/${optIn.body.receipt_id}`, { method: "GET" })).status, 200);
});

test("R2 P2-N1 SARIF mode admits only a SARIF 2.1.0 log whose runs name their tool and carry result objects", async () => {
  const { env } = makeEnv();
  const cases = [
    [{ sarif: { runs: [run([])] } }, "unsupported_sarif_version"],
    [{ sarif: { version: "2.0.0", runs: [run([])] } }, "unsupported_sarif_version"],
    [{ sarif: { version: "2.1.0", runs: [{ results: [] }] } }, "invalid_sarif_runs"],
    [{ sarif: { version: "2.1.0", runs: [{ tool: { driver: { name: " " } }, results: [] }] } }, "invalid_sarif_runs"],
    [{ sarif: { version: "2.1.0", runs: [] } }, "invalid_sarif_runs"],
    [{ sarif: sarifLog([run([1])]) }, "invalid_sarif_result"],
    [{ version: "2.1.0", runs: [{ results: [] }] }, "invalid_sarif_runs"],
  ];
  for (const [body, err] of cases) {
    const res = await call(env, "/api/v1/sarif-gate", { body });
    assert.equal(res.status, 400, JSON.stringify(body));
    assert.equal(res.body.error, err, JSON.stringify(body));
  }
  const ok = await call(env, "/api/v1/sarif-gate", { body: { sarif: sarifLog([run([])]) } });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.summary.input_mode, "sarif");
  const cand = await call(env, "/api/v1/sarif-gate", { body: { candidates: [] } });
  assert.equal(cand.body.summary.input_mode, "candidates");
});

test("R2 P2-N2 an explicit zero-length region with a snippet is refused, never widened to the whole file", async () => {
  const { env } = makeEnv();
  const res0 = (region) => ({
    ruleId: "CWE-787",
    message: { text: "x" },
    locations: [{ physicalLocation: { artifactLocation: { uri: "a.c" }, region: { snippet: { text: "memcpy(d, s, n)" }, ...region } } }],
  });
  assert.throws(() => sarifToRawCandidates(sarifLog([run([res0({ byteOffset: 0, byteLength: 0 })])])), /zero length/);
  assert.throws(() => sarifToRawCandidates(sarifLog([run([res0({ byteOffset: 4, byteLength: 0 })])])), /zero length/);
  assert.throws(() => sarifToRawCandidates(sarifLog([run([res0({ charLength: 0 })])])), /zero length/);
  const r = await call(env, "/api/v1/sarif-gate", {
    body: { sarif: sarifLog([run([res0({ byteOffset: 0, byteLength: 0 })])]), files: { "a.c": "int f() { memcpy(d, s, n); }" } },
  });
  assert.equal(r.status, 400);
  assert.equal(r.body.error, "invalid_sarif_result");
  const okLen = sarifToRawCandidates(sarifLog([run([res0({ byteOffset: 10, byteLength: 15 })])]));
  assert.equal(okLen[0].claims[0].span_end, 25);
});

test("R2 P2-N3 identity fields are refused when too long instead of truncated; notes keep surrogate pairs intact", async () => {
  const { env } = makeEnv();
  assert.equal((await call(env, "/api/v1/adjudicate", { body: memcpyRec({ case_id: "C".repeat(96) }) })).status, 200);
  for (const [field, n] of [["case_id", 97], ["file_path", 257], ["vuln_class", 129]]) {
    const res = await call(env, "/api/v1/adjudicate", { body: memcpyRec({ [field]: "x".repeat(n) }) });
    assert.equal(res.status, 400, field);
    assert.match(res.body.detail, new RegExp(`${field} exceeds`));
  }
  // 95 code units plus an emoji is 97 units: refused, not cut inside the pair.
  const emoji = await call(env, "/api/v1/adjudicate", { body: memcpyRec({ case_id: "C".repeat(95) + "\u{1F600}" }) });
  assert.equal(emoji.status, 400);
  const att = await call(env, "/api/v1/attestations", {
    body: {
      org_name: "Lab",
      contact_email: "lab@example.org",
      deployment_profile: "airgap-c11",
      target_stack: "Verilator",
      deployment_notes: "n".repeat(1999) + "\u{1F600}",
    },
  });
  assert.equal(att.status, 201);
  const notes = att.body.attestation.deployment_notes;
  assert.equal(notes, "n".repeat(1999));
  assert.equal(notes.isWellFormed(), true);
});

test("R2 P2-N4 without KV a suite receipt advertises no retrieval URL or receipt header", async () => {
  const { env } = makeEnv({ kv: false });
  const res = await call(env, "/api/v1/suite/audit?retain_raw_evidence=true", { body: bundle.suite_presets.audit.payload });
  assert.equal(res.status, 200, res.text);
  assert.equal(res.body.persisted, false);
  assert.equal(res.body.receipt_url, null);
  assert.equal(res.body.receipt_id, null);
  assert.equal(res.headers.get("x-vericull-receipt-id"), null);
  assert.equal(res.headers.get("x-vericull-receipt-expires-at"), null);
});

test("R2 P2-N5 invalid or exhausted credentials are refused before signing; anonymous batches have their own budget", async (t) => {
  const { env } = makeEnv();
  const issued = await issueToken(env, 1);
  const forged = issued.token.slice(0, -2) + (issued.token.endsWith("00") ? "ff" : "00");
  let signs = 0;
  const realSign = crypto.subtle.sign.bind(crypto.subtle);
  t.mock.method(crypto.subtle, "sign", async (...args) => {
    signs++;
    return realSign(...args);
  });
  try {
    for (const path of ["/api/v1/adjudicate", "/api/v1/sarif-gate", "/api/v1/suite/audit"]) {
      const body = path.endsWith("audit") ? bundle.suite_presets.audit.payload : path.endsWith("gate") ? { candidates: [memcpyRec()] } : memcpyRec();
      signs = 0;
      const res = await call(env, path, { body, token: forged });
      assert.equal(res.status, 401, path);
      assert.equal(signs, 0, `${path} signed before rejecting a forged token`);
    }
    assert.equal((await call(env, "/api/v1/adjudicate", { body: memcpyRec(), token: issued.token })).status, 200);
    signs = 0;
    const exhausted = await call(env, "/api/v1/sarif-gate", { body: { candidates: [memcpyRec()] }, token: issued.token });
    assert.equal(exhausted.status, 429);
    assert.equal(exhausted.body.error, "token_quota_exhausted");
    assert.equal(signs, 0);
  } finally {
    t.mock.restoreAll();
  }
  const many = Array.from({ length: MAX_ANONYMOUS_SARIF_RESULTS + 1 }, (_, i) => memcpyRec({ case_id: `A-${i}` }));
  const anon = await call(env, "/api/v1/sarif-gate", { body: { candidates: many } });
  assert.equal(anon.status, 413);
  assert.equal(anon.body.error, "anonymous_batch_limit_exceeded");
  const tok = await issueToken(env, 5);
  assert.equal((await call(env, "/api/v1/sarif-gate", { body: { candidates: many }, token: tok.token })).status, 200);
});

test("R2 P2-N6 the token Durable Object allowlists POST /issue and /lookup and validates body types", async () => {
  const records = new Map();
  const ops = {
    get: async (k) => structuredClone(records.get(k)),
    put: async (k, v) => {
      records.set(k, structuredClone(v));
    },
  };
  const storage = { ...ops, setAlarm: async () => {}, transaction: (fn) => fn(ops) };
  const store = new VericullTokenStore({ storage }, {});
  const tid = "tkn_0123456789abcdef";
  const rec = {
    token_id: tid,
    org_slug: "o",
    scope: "ci-gate",
    quota_total: 2,
    calls_used: 0,
    expires_at: new Date(Date.now() + 86400000).toISOString(),
    revoked: false,
  };
  const req = (path, body, method = "POST") =>
    store.fetch(new Request(`https://token-store.internal${path}`, { method, body: method === "GET" ? undefined : JSON.stringify(body) }));
  assert.equal((await req("/issue", { tokenId: tid, record: rec })).status, 201);
  assert.equal((await req("/lookpu", { tokenId: tid, consume: true })).status, 404);
  assert.equal((await req("/lookup", { tokenId: tid, consume: true }, "GET")).status, 405);
  assert.equal((await req("/lookup", { tokenId: tid, consume: "yes" })).status, 400);
  assert.equal((await req("/lookup", { tokenId: tid, consume: 1 })).status, 400);
  assert.equal((await req("/lookup", { tokenId: "x", consume: false })).status, 400);
  assert.equal((await req("/lookup", { tokenId: tid, consume: false, extra: 1 })).status, 400);
  assert.equal((await req("/issue", { tokenId: tid, record: "r" })).status, 400);
  assert.equal(records.get("token").calls_used, 0, "refused operations must not touch storage");
  const ok = await (await req("/lookup", { tokenId: tid, consume: true })).json();
  assert.equal(ok.ok, true);
  assert.equal(ok.quota_remaining, 1);
});
