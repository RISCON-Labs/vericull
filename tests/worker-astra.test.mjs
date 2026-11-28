// tests/worker-review.test.mjs - Worker regressions for the 2026-11-20 audit (V1-1 Worker half, V2-1..V2-10)
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// One test per finding. Every Worker test runs the production Worker against a reference bundle
// pinned to a throwaway test key, an in-memory KV that records TTLs, and the production token
// Durable Object on isolated test storage. Nothing here touches the network.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalJsonValue, sha256Hex } from "../public/scripts/verifier-core.js";
import worker from "../src/worker.js";
import { validateSarifInvocations, findIncompleteSarifRun } from "../src/sarif.js";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const bundle = JSON.parse(readFileSync(join(SITE, "public/data/forensic-dossiers.json"), "utf8"));
const ORIGIN = "https://vericull.test";
const HSTS = "max-age=31536000";
const DAY = 86400;

// The Worker caches the reference bundle per process, so the whole file shares one pinned key.
const pinned = (() => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    pubHex: publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex"),
    pkcs8B64: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
  };
})();
// R2 N15: the reference asset must verify under the provisioned publisher key, so it is re-signed.
const referenceDoc = resignReferenceDoc(bundle, pinned.pkcs8B64, pinned.pubHex);

function makeEnv() {
  const store = new Map();
  const puts = [];
  const kv = {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value, opts = {}) {
      puts.push({ key, ttl: opts.expirationTtl, expiration: opts.expiration });
      store.set(key, value);
    },
  };
  return {
    store,
    puts,
    env: {
      VERICULL_ED25519_PKCS8_B64: pinned.pkcs8B64,
      VERICULL_PUBLISHER_PUBLIC_KEY_HEX: pinned.pubHex,
      VERICULL_STORE: kv,
      VERICULL_TOKENS: createTestTokenBinding(kv),
      ASSETS: {
        async fetch(req) {
          if (new URL(req.url).pathname === "/data/forensic-dossiers.json") {
            return new Response(JSON.stringify(referenceDoc), { status: 200 });
          }
          return new Response("not found", { status: 404 });
        },
      },
    },
  };
}

async function call(env, path, { method = "POST", body, raw, token, headers = {} } = {}) {
  const init = { method, headers: { ...headers } };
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

async function issueToken(env) {
  const res = await call(env, "/api/v1/tokens/issue", {
    body: { org_slug: "review-ci", contact_email: "ci@example.org", scope: "ci-gate", quota_total: 10 },
  });
  assert.equal(res.status, 201);
  return res.body;
}

async function quotaRemaining(env, token) {
  const res = await call(env, "/api/v1/tokens/inspect", { method: "GET", token });
  assert.equal(res.status, 200);
  return res.body.quota_remaining;
}

const finishedRun = (results = [], invocations = [{ executionSuccessful: true }]) => ({
  tool: { driver: { name: "scanner" } },
  invocations,
  results,
});
const sarifDoc = (runs) => ({ version: "2.1.0", runs });
const sarifResult = (uri, text) => ({
  ruleId: "CWE-787",
  level: "error",
  message: { text: text || "possible overflow in `memcpy(dst, src, n)`" },
  locations: [{ physicalLocation: { artifactLocation: { uri } } }],
});
const requestDigest = (value) =>
  sha256Hex("VERICULL-SARIF-REQUEST-V4\n" + canonicalJsonValue(value));

function python(script, args = []) {
  const run = spawnSync("python3", ["-I", "-B", "-c", script, ...args], { cwd: SITE, encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

// ---------------------------------------------------------------------------------------------

test("V1-1 sarif-gate signs input_mode and request_candidates_sha256 inside the gate envelope", async () => {
  const { env } = makeEnv();
  const candidates = [
    { case_id: "C-1", source_snippet: "int x = 1;\n", claims: [{ needle: "int x" }] },
    { case_id: "C-2", source_snippet: "void f(void) {}\n", claims: [] },
  ];
  const byCandidates = await call(env, "/api/v1/sarif-gate", { body: { candidates } });
  assert.equal(byCandidates.status, 200);
  assert.equal(byCandidates.body.summary.input_mode, "candidates");
  assert.equal(byCandidates.body.summary.request_candidates_sha256, await requestDigest(candidates));
  assert.match(byCandidates.body.summary.request_candidates_sha256, /^[0-9a-f]{64}$/);
  assert.equal((await call(env, "/api/v1/verify", { body: byCandidates.body })).body.valid, true);

  // The digest is inside the signed summary: changing it breaks the gate signature.
  const tampered = structuredClone(byCandidates.body);
  tampered.summary.request_candidates_sha256 = "0".repeat(64);
  const tamperedVer = await call(env, "/api/v1/verify", { body: tampered });
  assert.equal(tamperedVer.body.valid, false);
  assert.equal(tamperedVer.body.gate_matches, false);

  const files = { "src/a.c": "int a(void) { return 0; }\n" };
  const sarif = sarifDoc([finishedRun([sarifResult("src/a.c")])]);
  const wrapped = await call(env, "/api/v1/sarif-gate", { body: { sarif, files } });
  assert.equal(wrapped.status, 200);
  assert.equal(wrapped.body.summary.input_mode, "sarif");
  assert.equal(wrapped.body.summary.request_candidates_sha256, await requestDigest({ files, sarif }));

  // Top-level SARIF document without files: X = { files: {}, sarif: <whole document> }.
  const topLevel = await call(env, "/api/v1/sarif-gate", { body: sarif });
  assert.equal(topLevel.status, 200);
  assert.equal(topLevel.body.summary.input_mode, "sarif");
  assert.equal(topLevel.body.summary.request_candidates_sha256, await requestDigest({ files: {}, sarif }));
  assert.equal((await call(env, "/api/v1/verify", { body: topLevel.body })).body.valid, true);
});

test("V2-1 sarif-gate refuses candidates next to sarif before charging the token, and counts accepted input", async () => {
  const { env } = makeEnv();
  const issued = await issueToken(env);
  const sarif = sarifDoc([finishedRun([sarifResult("a.c")])]);
  const cand = [{ source_snippet: "int x = 1;", claims: [] }];

  for (const body of [
    { candidates: cand, sarif },
    { candidates: cand, ...sarif },
    { candidates: cand, files: { "a.c": "int x;" } },
    { sarif, runs: sarif.runs },
  ]) {
    const res = await call(env, "/api/v1/sarif-gate", { body, token: issued.token });
    assert.equal(res.status, 400, JSON.stringify(Object.keys(body)));
    assert.equal(res.body.error, "ambiguous_sarif_input");
  }
  const neither = await call(env, "/api/v1/sarif-gate", { body: { files: {} }, token: issued.token });
  assert.equal(neither.status, 400);
  // R2 V2-1: zero modes gets the same exactly-one-mode error as two (was invalid_sarif_payload).
  assert.equal(neither.body.error, "ambiguous_sarif_input");
  assert.equal(neither.body.input_modes_supplied, 0);
  assert.equal(await quotaRemaining(env, issued.token), 10, "rejected requests must not consume quota");

  // Two runs, three results: the signed total is the accepted SARIF result count.
  const multi = sarifDoc([
    finishedRun([sarifResult("a.c"), sarifResult("b.c")]),
    finishedRun([sarifResult("c.c")]),
  ]);
  const ok = await call(env, "/api/v1/sarif-gate", { body: { sarif: multi }, token: issued.token });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.summary.total_sarif_results, 3);
  assert.equal(ok.body.dossiers.length, 3);
  assert.equal(await quotaRemaining(env, issued.token), 9);
});

test("V2-2 malformed SARIF invocations are refused (HTTP 400 invalid_sarif_invocations)", async () => {
  const { env } = makeEnv();
  const issued = await issueToken(env);
  const cases = [
    "not-an-array",
    { executionSuccessful: true },
    [null],
    ["x"],
    [{}],
    [{ executionSuccessful: "false" }],
    [{ executionSuccessful: 0 }],
    [{ executionSuccessful: true }, { executionSuccessful: "true" }],
  ];
  for (const invocations of cases) {
    const doc = sarifDoc([finishedRun([], invocations)]);
    assert.equal(validateSarifInvocations(doc).ok, false);
    assert.equal(validateSarifInvocations(doc).error, "invalid_sarif_invocations");
    const res = await call(env, "/api/v1/sarif-gate", { body: { sarif: doc }, token: issued.token });
    assert.equal(res.status, 400, JSON.stringify(invocations));
    assert.equal(res.body.error, "invalid_sarif_invocations");
    assert.equal(res.body.run_index, 0);
  }
  // A malformed second run is caught too, and a malformed sibling cannot mask an unfinished run.
  const second = sarifDoc([finishedRun([]), finishedRun([], { executionSuccessful: false })]);
  assert.equal((await call(env, "/api/v1/sarif-gate", { body: second })).body.error, "invalid_sarif_invocations");
  const failed = sarifDoc([finishedRun([], [{ executionSuccessful: false }])]);
  assert.equal(validateSarifInvocations(failed).error, "incomplete_sarif_run");
  assert.equal((await call(env, "/api/v1/sarif-gate", { body: { sarif: failed } })).body.error, "incomplete_sarif_run");
  assert.equal(await quotaRemaining(env, issued.token), 10);

  // Omitted invocations and well-formed ones still pass; the legacy helper keeps its answers.
  const omitted = sarifDoc([{ tool: { driver: { name: "s" } }, results: [] }]);
  assert.deepEqual(validateSarifInvocations(omitted), { ok: true });
  assert.equal(findIncompleteSarifRun(omitted), -1);
  assert.equal((await call(env, "/api/v1/sarif-gate", { body: { sarif: omitted } })).status, 200);
  assert.equal((await call(env, "/api/v1/sarif-gate", { body: sarifDoc([finishedRun([])]) })).status, 200);
});

test("V2-3 make_worker_record records the external token-store Durable Object script separately", () => {
  const dir = mkdtempSync(join(tmpdir(), "vc-review-do-"));
  try {
    const cfg = join(dir, "wrangler.json");
    writeFileSync(cfg, JSON.stringify({
      name: "vericull",
      durable_objects: { bindings: [{ name: "VERICULL_TOKENS", class_name: "VericullTokenStore", script_name: "vericull-token-store" }] },
    }));
    const out = python(
      [
        "import json, sys",
        "sys.path.insert(0, 'tools')",
        "import make_worker_record as m",
        "cfg = sys.argv[1]",
        "unverified = m.durable_object_bindings(cfg)",
        "seen = []",
        "def view(script, version):",
        "    seen.append([script, version])",
        "    return {'metadata': {'created_on': '2026-11-20T00:00:00Z'}, 'annotations': {}, 'resources': {'script': {'etag': 'e' * 64}}}",
        "queried = m.durable_object_bindings(cfg, external_versions={'vericull-token-store': ['v-1', 'v-2']}, view=view)",
        "real = m.durable_object_bindings() if m.WRANGLER_CONFIG.is_file() else None",
        "print(json.dumps({'unverified': unverified, 'queried': queried, 'seen': seen, 'real': real}))",
      ].join("\n"),
      [cfg]
    );
    const tokenStoreSha = python(
      "import hashlib, json; print(json.dumps(hashlib.sha256(open('src/token-store.js','rb').read()).hexdigest()))"
    );
    for (const rows of out.real ? [out.unverified, out.real] : [out.unverified]) {
      assert.equal(rows.length, 1);
      assert.equal(rows[0].binding, "VERICULL_TOKENS");
      assert.equal(rows[0].class_name, "VericullTokenStore");
      assert.equal(rows[0].script_name, "vericull-token-store");
      assert.equal(rows[0].external_script, true);
      assert.equal(rows[0].local_source, "src/token-store.js");
      assert.equal(rows[0].local_source_sha256, tokenStoreSha);
      assert.equal(rows[0].deployment.status, "unverified_external_script");
    }
    assert.equal(out.queried[0].deployment.status, "queried");
    assert.equal(out.queried[0].deployment.versions.length, 2);
    assert.equal(out.queried[0].deployment.script_etag, "e".repeat(64));
    assert.deepEqual(out.seen, [["vericull-token-store", "v-1"], ["vericull-token-store", "v-2"]]);

    // --require-external-versions fails closed before any build or Cloudflare query.
    const strict = spawnSync(
      "python3",
      ["-I", "-B", "tools/make_worker_record.py", "--config", cfg, "--date", "2026-11-20", "--versions", "x", "--require-external-versions"],
      { cwd: SITE, encoding: "utf8" }
    );
    assert.notEqual(strict.status, 0);
    assert.match(strict.stderr, /vericull-token-store/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("V2-4 a multi-finding SARIF receipt larger than 256 KiB round-trips through /api/v1/verify", async () => {
  const { env } = makeEnv();
  const line = "int guard_len(const char *p, unsigned n) { return n < 64 && p != 0; }\n";
  const big = line.repeat(Math.ceil(60000 / line.length)); // about 60 KB, sent once in `files`
  const results = Array.from({ length: 6 }, (_, i) => ({
    ...sarifResult("src/big.c", "length check in `guard_len`"),
    properties: { case_id: `BIG-${i}` },
  }));
  const res = await call(env, "/api/v1/sarif-gate", { body: { sarif: sarifDoc([finishedRun(results)]), files: { "src/big.c": big } } });
  assert.equal(res.status, 200);
  const issuedBytes = Buffer.byteLength(res.text, "utf8");
  assert.ok(issuedBytes > 262144, `receipt is ${issuedBytes} bytes`);
  assert.ok(issuedBytes <= 1048576 - 8192);
  const ver = await call(env, "/api/v1/verify", { raw: res.text });
  assert.equal(ver.status, 200);
  assert.equal(ver.body.valid, true);
  assert.equal(ver.body.dossiers_verified, 6);

  // A batch whose receipt could not be verified is not issued (and nothing is signed or charged).
  const issued = await issueToken(env);
  const many = Array.from({ length: 40 }, (_, i) => ({ ...sarifResult("src/big.c"), properties: { case_id: `M-${i}` } }));
  const tooBig = await call(env, "/api/v1/sarif-gate", {
    body: { sarif: sarifDoc([finishedRun(many)]), files: { "src/big.c": big } },
    token: issued.token,
  });
  assert.equal(tooBig.status, 413);
  assert.equal(tooBig.body.error, "receipt_too_large");
  assert.equal(await quotaRemaining(env, issued.token), 10);

  // /api/v1/verify itself still bounds its body.
  const huge = await call(env, "/api/v1/verify", { raw: JSON.stringify({ pad: "x".repeat(1048577) }) });
  assert.equal(huge.status, 413);
});

test("V2-5 authenticated receipt storage and receipt_expires_at never outlive the issuing token", async () => {
  const { env, puts } = makeEnv();
  const issued = await issueToken(env);
  const tokenExpMs = Date.parse(issued.expires_at);
  const rec = { source_snippet: "int x = 1;\n", claims: [{ needle: "int x" }] };

  const auth = await call(env, "/api/v1/adjudicate", { body: rec, token: issued.token });
  assert.equal(auth.status, 200);
  const authExp = Date.parse(auth.body.receipt_expires_at);
  assert.ok(Math.abs(authExp - tokenExpMs) <= 2000, `${auth.body.receipt_expires_at} vs ${issued.expires_at}`);
  assert.equal(auth.headers.get("x-vericull-receipt-expires-at"), auth.body.receipt_expires_at);
  // R2 V2-5: storage uses an absolute expiration equal to the advertised deadline (no relative TTL).
  const authPut = puts.find((p) => p.key === `receipt:${auth.body.receipt_id}`);
  assert.equal(authPut.ttl, undefined);
  assert.equal(authPut.expiration * 1000, authExp);
  assert.ok(authPut.expiration * 1000 <= tokenExpMs, `expiration ${authPut.expiration}`);
  assert.ok(authPut.expiration - Date.now() / 1000 >= 30 * DAY - 5);

  const gate = await call(env, "/api/v1/sarif-gate", { body: { candidates: [rec] }, token: issued.token });
  assert.ok(Math.abs(Date.parse(gate.body.receipt_expires_at) - tokenExpMs) <= 2000);
  assert.ok(puts.find((p) => p.key === `receipt:${gate.body.receipt_id}`).expiration * 1000 <= tokenExpMs);

  const anon = await call(env, "/api/v1/adjudicate", { body: rec });
  const anonPut = puts.find((p) => p.key === `receipt:${anon.body.receipt_id}`);
  assert.equal(anonPut.expiration * 1000, Date.parse(anon.body.receipt_expires_at));
  assert.ok(Math.abs(anonPut.expiration - (Date.now() / 1000 + 90 * DAY)) <= 5);
  assert.ok(Math.abs(Date.parse(anon.body.receipt_expires_at) - (Date.now() + 90 * DAY * 1000)) <= 5000);
});

test("V2-6 attestation reference IDs carry 128 random bits, never overwrite, and legacy IDs stay readable", async (t) => {
  const { env, store } = makeEnv();
  const registration = {
    org_name: "Review Lab",
    contact_email: "lab@example.org",
    deployment_profile: "airgap-c11",
    target_stack: "Verilator + CodeQL",
  };
  const first = await call(env, "/api/v1/attestations", { body: registration });
  assert.equal(first.status, 201);
  const refId = first.body.attestation.reference_id;
  assert.match(refId, /^VC-OSS-\d{8}-[0-9A-F]{32}$/);
  const got = await call(env, `/api/v1/attestations/${refId}`, { method: "GET" });
  assert.equal(got.status, 200);
  assert.equal(got.body.attestation.reference_id, refId);

  // The Python CLI verifies the new ID format.
  const dir = mkdtempSync(join(tmpdir(), "vc-review-att-"));
  try {
    const p = join(dir, "att.json");
    writeFileSync(p, JSON.stringify(first.body));
    const cli = spawnSync("python3", ["-I", "-B", "public/releases/vericull_cli.py", "verify", p, "--key", pinned.pubHex], { cwd: SITE, encoding: "utf8" });
    assert.equal(cli.status, 0, cli.stderr);
    assert.match(cli.stdout, /VERIFIED attestation VC-OSS-\d{8}-[0-9A-F]{32}/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // Legacy 8-hex records remain retrievable; other lengths are refused.
  store.set("attest:VC-OSS-20261101-ABCDEF12", JSON.stringify({ legacy: true }));
  assert.equal((await call(env, "/api/v1/attestations/VC-OSS-20261101-ABCDEF12", { method: "GET" })).status, 200);
  assert.equal((await call(env, "/api/v1/attestations/VC-OSS-20261101-ABCDEF123456", { method: "GET" })).status, 400);

  // A colliding ID is skipped instead of overwritten.
  const ymd = new Date().toISOString().slice(0, 10).replace(/-/g, "");
  const takenId = `VC-OSS-${ymd}-${"11".repeat(16)}`;
  store.set(`attest:${takenId}`, "occupied");
  let calls = 0;
  t.mock.method(globalThis.crypto, "getRandomValues", (buf) => {
    buf.fill(calls++ === 0 ? 0x11 : 0x22);
    return buf;
  });
  const second = await call(env, "/api/v1/attestations", { body: registration });
  t.mock.restoreAll();
  assert.equal(second.status, 201);
  assert.equal(second.body.attestation.reference_id, `VC-OSS-${ymd}-${"22".repeat(16)}`);
  assert.equal(store.get(`attest:${takenId}`), "occupied");
});

test("V2-7 invalid UTF-8 bytes and unpaired surrogates are refused instead of being replaced", async () => {
  const { env } = makeEnv();
  const prefix = Buffer.from('{"source_snippet":"int x', "utf8");
  const suffix = Buffer.from(' = 1;","claims":[{"needle":"int x"}]}', "utf8");
  const badBytes = Buffer.concat([prefix, Buffer.from([0xff, 0xfe]), suffix]);
  for (const path of ["/api/v1/adjudicate", "/api/v1/sarif-gate", "/api/v1/verify", "/api/v1/suite/audit"]) {
    const res = await call(env, path, { raw: badBytes });
    assert.equal(res.status, 400, path);
    assert.equal(res.body.error, "invalid_utf8", path);
  }
  const overlong = Buffer.concat([prefix, Buffer.from([0xc0, 0xaf]), suffix]);
  assert.equal((await call(env, "/api/v1/adjudicate", { raw: overlong })).body.error, "invalid_utf8");

  const surrogate = await call(env, "/api/v1/adjudicate", {
    raw: '{"source_snippet":"int x = 1; \\ud800","claims":[{"needle":"int x"}]}',
  });
  assert.equal(surrogate.status, 400);
  assert.match(surrogate.body.detail, /invalid_utf8/);

  // Well-formed multi-byte text (and a leading BOM) is still accepted byte for byte.
  const good = await call(env, "/api/v1/adjudicate", {
    raw: Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"source_snippet":"// 한국어 😀\\nint x = 1;\\n","claims":[{"needle":"int x"}]}', "utf8")]),
  });
  assert.equal(good.status, 200);
  assert.equal(good.body.dossier.source_snippet, "// 한국어 😀\nint x = 1;\n");
});

test("V2-8 anonymous stored receipts keep digests, not raw source or telemetry, unless retention is requested", async () => {
  const { env, store } = makeEnv();
  const rec = {
    case_id: "EVID-1",
    source_snippet: "int secret_parser(char *buf) { return check(buf); }\n",
    claims: [{ needle: "check(buf)" }],
    telemetry: { sanitizer_log: "KASAN: slab-out-of-bounds in secret_parser", witness_log: "crash trace", confidence: 0.9 },
  };
  const live = await call(env, "/api/v1/adjudicate", { body: rec });
  assert.equal(live.status, 200);
  assert.equal(live.body.evidence_retention, "digests_only");
  assert.equal(live.body.dossier.source_snippet, rec.source_snippet, "the live response keeps full evidence");

  const fetched = await call(env, `/api/v1/receipts/${live.body.receipt_id}`, { method: "GET" });
  assert.equal(fetched.status, 200);
  assert.equal(fetched.body.evidence_retention, "digests_only");
  const stored = fetched.body.dossier;
  assert.equal("source_snippet" in stored, false);
  assert.equal("telemetry" in stored, false);
  assert.equal(stored.evidence_redacted, true);
  assert.ok(!fetched.text.includes("secret_parser(char"));
  assert.ok(!fetched.text.includes("KASAN"));
  assert.equal(stored.source_snippet_sha256, await sha256Hex(rec.source_snippet));
  assert.equal(stored.telemetry_canonical_sha256, await sha256Hex(canonicalJsonValue(live.body.dossier.telemetry)));
  assert.equal(stored.record_sha256, live.body.dossier.record_sha256);
  assert.equal(stored.verdict_code, live.body.dossier.verdict_code);
  assert.equal(JSON.parse(store.get(`receipt:${live.body.receipt_id}`)).evidence_retention, "digests_only");

  // The holder of the original evidence can restore it and verify the signed dossier.
  // R2 V2-8: claim needles are stored as digests too, so the holder restores them as well.
  assert.equal(stored.claims_redacted, true);
  assert.ok(stored.claims.every((c) => !("needle" in c) && /^[0-9a-f]{64}$/.test(c.needle_sha256)));
  assert.ok(!fetched.text.includes("check(buf)"));
  const { evidence_redacted, claims_redacted, source_snippet_sha256, telemetry_canonical_sha256, ...restored } = stored;
  restored.source_snippet = rec.source_snippet;
  restored.telemetry = live.body.dossier.telemetry;
  restored.claims = live.body.dossier.claims;
  assert.equal((await call(env, "/api/v1/verify", { body: { dossier: restored } })).body.valid, true);

  // Explicit opt-in keeps raw evidence behind the bearer URL, and says so.
  const optIn = await call(env, "/api/v1/adjudicate", { body: { ...rec, retain_raw_evidence: true } });
  assert.equal(optIn.body.evidence_retention, "bearer_full_evidence");
  const optInStored = await call(env, `/api/v1/receipts/${optIn.body.receipt_id}`, { method: "GET" });
  assert.equal(optInStored.body.dossier.source_snippet, rec.source_snippet);

  // SARIF receipts: every anonymous stored dossier is redacted.
  const gate = await call(env, "/api/v1/sarif-gate", { body: { candidates: [rec, { ...rec, case_id: "EVID-2" }] } });
  const gateStored = await call(env, `/api/v1/receipts/${gate.body.receipt_id}`, { method: "GET" });
  assert.equal(gateStored.body.dossiers.length, 2);
  assert.ok(gateStored.body.dossiers.every((d) => !("source_snippet" in d) && d.evidence_redacted === true));
  assert.equal(gateStored.body.summary.request_candidates_sha256, gate.body.summary.request_candidates_sha256);

  // Authenticated receipts are bound to the token and keep full evidence.
  const issued = await issueToken(env);
  const authed = await call(env, "/api/v1/adjudicate", { body: rec, token: issued.token });
  assert.equal(authed.body.evidence_retention, "token_bound_full_evidence");
  const authedStored = await call(env, `/api/v1/receipts/${authed.body.receipt_id}`, { method: "GET", token: issued.token });
  assert.equal(authedStored.body.dossier.source_snippet, rec.source_snippet);
});

test("V2-9 make_worker_record hashes the extracted archive members, not only SHA256SUMS.txt", () => {
  const dir = mkdtempSync(join(tmpdir(), "vc-review-tar-"));
  try {
    const out = python(
      [
        "import hashlib, io, json, sys, tarfile",
        "sys.path.insert(0, 'tools')",
        "import make_worker_record as m",
        "d = sys.argv[1]",
        "good = b'export const ok = 1;\\n'",
        "bad = b'export const ok = 2;\\n'",
        "h = lambda b: hashlib.sha256(b).hexdigest()",
        "def build(name, members):",
        "    path = d + '/' + name",
        "    with tarfile.open(path, 'w:gz') as tar:",
        "        for mname, data, kind in members:",
        "            info = tarfile.TarInfo(mname)",
        "            if kind == 'sym':",
        "                info.type = tarfile.SYMTYPE; info.linkname = 'elsewhere'",
        "                tar.addfile(info)",
        "            else:",
        "                info.size = len(data); tar.addfile(info, io.BytesIO(data))",
        "    return path",
        "sums = lambda digest: ('%s  src/w.js\\n' % digest).encode()",
        "local = {'src/w.js': {'sha256': h(good), 'bytes': len(good)}}",
        "res = {}",
        "for label, members in {",
        "    'good': [('sdk/SHA256SUMS.txt', sums(h(good)), 'f'), ('sdk/src/w.js', good, 'f')],",
        "    'tampered_member': [('sdk/SHA256SUMS.txt', sums(h(good)), 'f'), ('sdk/src/w.js', bad, 'f')],",
        "    'stale_sums': [('sdk/SHA256SUMS.txt', sums(h(bad)), 'f'), ('sdk/src/w.js', good, 'f')],",
        "    'duplicate': [('sdk/SHA256SUMS.txt', sums(h(good)), 'f'), ('sdk/src/w.js', bad, 'f'), ('sdk/src/w.js', good, 'f')],",
        "    'symlink': [('sdk/SHA256SUMS.txt', sums(h(good)), 'f'), ('sdk/src/w.js', b'', 'sym')],",
        "    'missing': [('sdk/SHA256SUMS.txt', sums(h(good)), 'f'), ('sdk/other/src/w.js', good, 'f')],",
        "}.items():",
        "    rows, archive_sha = m.archive_source_digests(build(label + '.tar.gz', members), ['src/w.js'])",
        "    res[label] = {'status': rows['src/w.js']['status'], 'match': m.sources_match_archive(local, rows), 'archive_sha': len(archive_sha)}",
        "print(json.dumps(res))",
      ].join("\n"),
      [dir]
    );
    assert.deepEqual(out.good, { status: "ok", match: true, archive_sha: 64 });
    assert.deepEqual(out.tampered_member, { status: "ok", match: false, archive_sha: 64 });
    assert.deepEqual(out.stale_sums, { status: "ok", match: false, archive_sha: 64 });
    assert.equal(out.duplicate.status, "duplicate");
    assert.equal(out.duplicate.match, false);
    assert.equal(out.symlink.status, "not_regular_file");
    assert.equal(out.symlink.match, false);
    assert.equal(out.missing.status, "missing");
    assert.equal(out.missing.match, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("V2-10 Worker JSON, receipt, attestation and NTSB responses carry Strict-Transport-Security", async (t) => {
  const { env } = makeEnv();
  const hsts = (res, what) => assert.equal(res.headers.get("strict-transport-security"), HSTS, what);
  hsts(await call(env, "/api/v1/health", { method: "GET" }), "health");
  hsts(await call(env, "/api/v1/health", { method: "OPTIONS" }), "preflight");
  hsts(await call(env, "/api/v1/nope", { method: "GET" }), "404");
  const adj = await call(env, "/api/v1/adjudicate", { body: { source_snippet: "int x;", claims: [{ needle: "int x" }] } });
  hsts(adj, "adjudicate");
  hsts(await call(env, `/api/v1/receipts/${adj.body.receipt_id}`, { method: "GET" }), "receipt GET");
  const att = await call(env, "/api/v1/attestations", {
    body: { org_name: "Review Lab", contact_email: "lab@example.org", deployment_profile: "airgap-c11", target_stack: "C11 lab" },
  });
  hsts(att, "attestation POST");
  hsts(await call(env, `/api/v1/attestations/${att.body.attestation.reference_id}`, { method: "GET" }), "attestation GET");
  hsts(await call(env, "/cdn-cgi/rum", { method: "POST" }), "rum");

  hsts(await call(env, "/api/ntsb/unknown", { method: "GET" }), "ntsb 404");
  t.mock.method(globalThis, "fetch", async () => Response.json({ ok: true }));
  hsts(await call(env, "/api/ntsb/forensics/health", { method: "GET" }), "ntsb forwarded");
});
