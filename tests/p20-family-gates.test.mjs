// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Phase 20 Test Suite:
//   - Calc Gate (ABI 500 + C11 parity + Ed25519 receipt)
//   - 7 RISCON Security-by-Business Family Gates + Python <-> JS bit-exact parity
//   - Pure-Stdlib STDIO JSON-RPC 2.0 MCP Server (both Content-Length & JSONL framing)
//   - Worker v5 Hardening (HTTP->HTTPS 301, DO Token Revocation, DO Rate Limit, Anonymous Raw Retention 401,
//     32-hex v5 Attestation Lookup, Self-Asserted Tier Label, Configurable NTSB Origin)
//   - 12 Negative Controls: NC-41 .. NC-52

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import worker, { VericullTokenStore } from "../src/worker.js";
import { canonicalJsonValue, sha256Hex } from "../public/scripts/verifier-core.js";
import {
  CALC_RECEIPT_V5_SCHEMA,
  FAMILY_BUSINESSES,
  FAMILY_GATE_RECEIPT_V5_SCHEMA,
  runCalcGate,
  runFamilyGate,
  verifyCalcReceipt,
  verifyFamilyGateReceipt,
} from "../src/family-gates.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

function createTestKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const pkcs8Der = privateKey.export({ type: "pkcs8", format: "der" });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const seedHex = Buffer.from(pkcs8Der).subarray(-32).toString("hex");
  const pubHex = Buffer.from(spkiDer).subarray(-32).toString("hex");
  return { pkcs8B64: Buffer.from(pkcs8Der).toString("base64"), seedHex, pubHex };
}

function createMockKv() {
  const map = new Map();
  return {
    async get(k) { return map.has(k) ? map.get(k) : null; },
    async put(k, v) { map.set(k, v); },
    async delete(k) { map.delete(k); },
    _map: map,
  };
}

function createTestTokenBinding(kv) {
  const instances = new Map();
  return {
    idFromName(name) { return String(name); },
    get(id) {
      if (!instances.has(id)) {
        const store = new Map();
        const storage = {
          async get(k) { return store.has(k) ? structuredClone(store.get(k)) : undefined; },
          async put(k, v) { store.set(k, structuredClone(v)); },
          async deleteAll() { store.clear(); },
          async setAlarm() {},
          async transaction(fn) { return fn(storage); },
        };
        instances.set(id, new VericullTokenStore({ storage }, { VERICULL_STORE: kv }));
      }
      return instances.get(id);
    },
  };
}

async function createTestWorkerEnv(extraEnv = {}) {
  const kp = createTestKeyPair();
  const refDoc = JSON.parse(fs.readFileSync(path.join(ROOT, "public/data/forensic-dossiers.json"), "utf8"));
  // Re-sign reference bundle under ephemeral test key? No — use real bundle with publisher key for verify,
  // OR sign a minimal valid bundle under kp so loadReferenceTrust passes with kp.pubHex!
  const signedBundle = await buildSignedTestReferenceBundle(refDoc, kp);
  const kv = createMockKv();
  const env = {
    VERICULL_ED25519_PKCS8_B64: kp.pkcs8B64,
    VERICULL_PUBLISHER_PUBLIC_KEY_HEX: kp.pubHex,
    VERICULL_STORE: kv,
    VERICULL_TOKENS: createTestTokenBinding(kv),
    ASSETS: {
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === "/data/forensic-dossiers.json") {
          return new Response(JSON.stringify(signedBundle), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response("not found", { status: 404 });
      },
    },
    ...extraEnv,
  };
  return { env, kp, kv };
}

async function buildSignedTestReferenceBundle(origDoc, kp) {
  const privKey = await crypto.webcrypto.subtle.importKey(
    "pkcs8",
    Buffer.from(kp.pkcs8B64, "base64"),
    { name: "Ed25519" },
    false,
    ["sign"]
  );
  const { buildBundleMessage, buildCanonicalRecordString, bytesToHex, modelTreesSha256, patternCatalogSha256, BUNDLE_MANIFEST_V4_1 } =
    await import("../public/scripts/verifier-core.js");
  const enc = new TextEncoder();
  const signHex = async (msg) =>
    bytesToHex(new Uint8Array(await crypto.webcrypto.subtle.sign("Ed25519", privKey, enc.encode(msg))));

  const dossiers = [];
  for (const d of origDoc.dossiers.slice(0, 1)) {
    const copy = structuredClone(d);
    const canon = buildCanonicalRecordString(copy);
    copy.signer_pubkey_hex = kp.pubHex;
    copy.record_sha256 = await sha256Hex(canon);
    copy.ed25519_signature_hex = await signHex(canon);
    dossiers.push(copy);
  }
  const treesSha = await modelTreesSha256(origDoc.router_model);
  const catSha = await patternCatalogSha256(origDoc.pattern_catalog);
  const bundleMsg = buildBundleMessage(dossiers.map((d) => d.record_sha256), BUNDLE_MANIFEST_V4_1, treesSha, catSha);
  const bundleSha = await sha256Hex(bundleMsg);
  const bundleSig = await signHex(bundleMsg);
  const pubFpr = await sha256Hex(Buffer.from(kp.pubHex, "hex"));
  return {
    schema: origDoc.schema,
    native_core: origDoc.native_core,
    router_model: origDoc.router_model,
    pattern_catalog: origDoc.pattern_catalog,
    bundle_sha256: bundleSha,
    signing: {
      algorithm: "Ed25519 (RFC 8032)",
      public_key_hex: kp.pubHex,
      public_key_fingerprint_sha256: pubFpr,
      bundle_manifest: BUNDLE_MANIFEST_V4_1,
      model_trees_sha256: treesSha,
      pattern_catalog_sha256: catSha,
      bundle_sha256: bundleSha,
      bundle_signature_hex: bundleSig,
    },
    dossiers,
  };
}

function getReferencePayloadsViaPython() {
  const py = spawnSync(
    "python3",
    [
      "-I",
      "-B",
      "-c",
      `import json, sys; sys.path.insert(0, ${JSON.stringify(ROOT)}); ` +
        `import tools.run_phase20_family_gates as R; c, f = R.build_reference_payloads(); print(json.dumps({"calc": c, "family": f}))`,
    ],
    { encoding: "utf8" }
  );
  assert.equal(py.status, 0, py.stderr);
  return JSON.parse(py.stdout);
}

test("P20-1: All 7 RISCON family gates + calc-gate pass with bit-exact Python <-> JS parity", async () => {
  const { calc, family } = getReferencePayloadsViaPython();

  // Check JS calc-gate
  const jsCalc = runCalcGate(calc);
  assert.equal(jsCalc.gate_status, "PASS");
  assert.equal(jsCalc.passed_count, 6);
  assert.equal(jsCalc.failed_count, 0);

  // Check all 7 business gates via Worker /api/v5/family/:business & /api/v5/verify + Python CLI verify-v5
  const { env, kp } = await createTestWorkerEnv();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vc-p20-"));
  try {
    for (const biz of FAMILY_BUSINESSES) {
      const resp = await worker.fetch(
        new Request(`https://vericull.risconlabs.com/api/v5/family/${biz}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(family[biz]),
        }),
        env
      );
      assert.equal(resp.status, 200, `${biz} HTTP status`);
      const receipt = await resp.json();
      assert.equal(receipt.schema, FAMILY_GATE_RECEIPT_V5_SCHEMA);
      assert.equal(receipt.result.gate_status, "PASS", `${biz} gate_status`);
      assert.equal(receipt.is_human_approval, false);
      assert.equal(receipt.human_auditor_decision, null);

      // Verify via Worker /api/v5/verify
      const vResp = await worker.fetch(
        new Request("https://vericull.risconlabs.com/api/v5/verify", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ receipt }),
        }),
        env
      );
      assert.equal(vResp.status, 200);
      const vJson = await vResp.json();
      assert.equal(vJson.valid, true, `${biz} Worker /api/v5/verify`);

      // Verify via Python CLI `vericull verify-v5` (cross-runtime Ed25519 + JCS parity!)
      const rPath = path.join(tmpDir, `${biz}.receipt.json`);
      fs.writeFileSync(rPath, JSON.stringify(receipt), "utf8");
      const cliVer = spawnSync(
        "python3",
        ["-B", "-m", "vericull.cli", "verify-v5", rPath, "--key", kp.pubHex],
        { cwd: ROOT, encoding: "utf8" }
      );
      assert.equal(cliVer.status, 0, `Python verify-v5 failed on JS-signed ${biz}: ${cliVer.stderr}`);
      assert.match(cliVer.stdout, /VERIFIED vericull\.family-gate-receipt\.v5/);
    }

    // Also test Worker /api/v5/calc-gate + Python verify-v5 cross-runtime
    const cResp = await worker.fetch(
      new Request("https://vericull.risconlabs.com/api/v5/calc-gate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(calc),
      }),
      env
    );
    assert.equal(cResp.status, 200);
    const cReceipt = await cResp.json();
    assert.equal(cReceipt.schema, CALC_RECEIPT_V5_SCHEMA);
    assert.equal(cReceipt.result.gate_status, "PASS");
    const cPath = path.join(tmpDir, "calc.receipt.json");
    fs.writeFileSync(cPath, JSON.stringify(cReceipt), "utf8");
    const cliCalcVer = spawnSync(
      "python3",
      ["-B", "-m", "vericull.cli", "verify-v5", cPath, "--key", kp.pubHex],
      { cwd: ROOT, encoding: "utf8" }
    );
    assert.equal(cliCalcVer.status, 0, cliCalcVer.stderr);
    assert.match(cliCalcVer.stdout, /VERIFIED vericull\.calc-receipt\.v5/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("P20-2: Pure-stdlib STDIO MCP server (initialize, tools/list, tools/call, both LSP & JSONL framing)", () => {
  const { calc, family } = getReferencePayloadsViaPython();

  // 1. Content-Length framed (LSP/MCP standard) session
  const lspMsgs = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "vericull_calc_gate", arguments: { payload: calc, require_native: true } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "vericull_family_gate", arguments: { business: "pro-se", payload: family["pro-se"] } } },
  ];
  const lspInput = lspMsgs
    .map((m) => {
      const b = Buffer.from(JSON.stringify(m), "utf8");
      return Buffer.concat([Buffer.from(`Content-Length: ${b.length}\r\n\r\n`, "ascii"), b]);
    })
    .reduce((a, b) => Buffer.concat([a, b]));

  const proc = spawnSync("python3", ["-B", "-m", "vericull.cli", "mcp"], {
    cwd: ROOT,
    input: lspInput,
  });
  assert.equal(proc.status, 0, proc.stderr.toString("utf8"));

  // Parse Content-Length framed responses
  const responses = [];
  let buf = proc.stdout;
  while (buf.length > 0) {
    const sep = buf.indexOf("\r\n\r\n");
    assert.ok(sep > 0, "expected Content-Length framing");
    const hdr = buf.subarray(0, sep).toString("ascii");
    const m = /Content-Length:\s*(\d+)/i.exec(hdr);
    assert.ok(m);
    const len = Number(m[1]);
    const body = buf.subarray(sep + 4, sep + 4 + len).toString("utf8");
    responses.push(JSON.parse(body));
    buf = buf.subarray(sep + 4 + len);
  }
  assert.equal(responses.length, 4); // notification produces no response
  assert.equal(responses[0].result.serverInfo.name, "vericull");
  assert.equal(responses[1].result.tools.length, 9);
  const calcToolRes = JSON.parse(responses[2].result.content[0].text);
  assert.equal(responses[2].result.isError, false);
  assert.equal(calcToolRes.gate_status, "PASS");
  assert.equal(calcToolRes.native_c11_parity, "VERIFIED");
  const famToolRes = JSON.parse(responses[3].result.content[0].text);
  assert.equal(responses[3].result.isError, false);
  assert.equal(famToolRes.gate_status, "PASS");

  // 2. Newline-delimited JSONL framing
  const jsonlInput = JSON.stringify({ jsonrpc: "2.0", id: 9, method: "ping" }) + "\n";
  const proc2 = spawnSync("python3", ["-B", "-m", "vericull.cli", "mcp"], {
    cwd: ROOT,
    input: jsonlInput,
    encoding: "utf8",
  });
  assert.equal(proc2.status, 0, proc2.stderr);
  const r9 = JSON.parse(proc2.stdout.trim());
  assert.equal(r9.id, 9);
  assert.deepEqual(r9.result, {});
});

test("P20-3: Negative Controls NC-41 .. NC-52 (all 7 family gates, calc-gate, MCP, Worker v5 security)", async () => {
  const { calc, family } = getReferencePayloadsViaPython();
  const { env, kp, kv } = await createTestWorkerEnv();
  const { env: rlEnv } = await createTestWorkerEnv({ VERICULL_RATE_LIMIT_MAX: "2", VERICULL_RATE_LIMIT_WINDOW_SEC: "60" });

  // NC-41: PRO SE cross-role confidential leakage + PENDING_VERBATIM_LOCK citation must FAIL
  const proseBad = structuredClone(family["pro-se"]);
  proseBad.roles[1].accessed_scopes.push("defense_privileged");
  proseBad.citations[0].status = "PENDING_VERBATIM_LOCK";
  const r41 = await runFamilyGate("pro-se", proseBad);
  assert.equal(r41.gate_status, "FAIL");
  assert.equal(r41.checks.find((c) => c.check_id === "role_confidential_isolation").ok, false);
  assert.equal(r41.checks.find((c) => c.check_id === "citations_verbatim_locked").ok, false);

  // NC-42: AEGIS uncontained / unmarked synthetic / binary hash mismatch must FAIL
  const aegisBad = structuredClone(family.aegis);
  aegisBad.containment_proof.zero_egress_verified = false;
  aegisBad.synthetic_marked = false;
  aegisBad.station_binary_sha256 = "f".repeat(64);
  const r42 = await runFamilyGate("aegis", aegisBad);
  assert.equal(r42.gate_status, "FAIL");
  assert.equal(r42.failed_count, 3);

  // NC-43: WSTiger post-outcome timestamp, live external target, and leaked exchange secret must FAIL
  const wsBad = structuredClone(family.wstiger);
  wsBad.sealed_at_utc = "2026-11-26T07:00:00Z"; // AFTER outcome_at_utc
  wsBad.lab_research.target_hosts.push("api.binance.com");
  wsBad.scanned_artifacts.push({ path: "cfg.env", content: "BINANCE_API_SECRET=supersecretvalue1234567890" });
  const r43 = await runFamilyGate("wstiger", wsBad);
  assert.equal(r43.gate_status, "FAIL");
  assert.equal(r43.checks.find((c) => c.check_id === "pre_outcome_time_seal").ok, false);
  assert.equal(r43.checks.find((c) => c.check_id === "lab_containment_and_target_scope").ok, false);
  assert.equal(r43.checks.find((c) => c.check_id === "zero_account_or_exchange_secrets").ok, false);

  // NC-44: Testied history rewrite from genesis + owner-controlled TSA + archive copy drift must FAIL
  const testBad = structuredClone(family.testied);
  testBad.tsa_seal.tsa_independent_of_owner = false;
  testBad.prior_head = { seq: 1, entry_sha256: "e".repeat(64) }; // prior genesis differs from current chain!
  testBad.archive_copies[1].archive_sha256 = "d".repeat(64);
  const r44 = await runFamilyGate("testied", testBad);
  assert.equal(r44.gate_status, "FAIL");
  assert.equal(r44.checks.find((c) => c.check_id === "independent_external_tsa").ok, false);
  assert.equal(r44.checks.find((c) => c.check_id === "no_history_rewrite").ok, false);
  assert.equal(r44.checks.find((c) => c.check_id === "multi_copy_archive_parity").ok, false);

  // NC-45: APOSTOLUS undeclared solver import & dynamic importlib escape must FAIL (both Python AST & JS!)
  const apoBadRaw = structuredClone(family.apostolus);
  delete apoBadRaw.audit_modules[0].ast_summary;
  apoBadRaw.audit_modules[0].source = "import importlib\nfrom . import solver_core\ndef run():\n    return eval('1+1')\n";
  const r45JsRaw = await runFamilyGate("apostolus", apoBadRaw);
  assert.equal(r45JsRaw.gate_status, "FAIL");
  assert.equal(r45JsRaw.checks.find((c) => c.check_id === "audit_solver_ast_separation").ok, false);
  const pyApoRaw = spawnSync(
    "python3",
    ["-B", "-m", "vericull.cli", "family-gate", "--business", "apostolus", "--in", "-"],
    { cwd: ROOT, input: JSON.stringify(apoBadRaw), encoding: "utf8" }
  );
  assert.equal(pyApoRaw.status, 2); // exit 2 on FAIL
  const r45PyRaw = JSON.parse(pyApoRaw.stdout);
  assert.equal(r45PyRaw.checks.find((c) => c.check_id === "audit_solver_ast_separation").ok, false);

  // Failing ast_summary must produce bit-exact canonical JSON between Python and JS!
  const apoBadAst = structuredClone(family.apostolus);
  apoBadAst.audit_modules[0].ast_summary.imports.push({ scope: "<module>", target: ".solver_core" });
  apoBadAst.audit_modules[0].ast_summary.forbidden_refs.push("forbidden_dynamic_call:eval");
  const r45Js = await runFamilyGate("apostolus", apoBadAst);
  assert.equal(r45Js.gate_status, "FAIL");
  const pyApo = spawnSync(
    "python3",
    ["-B", "-m", "vericull.cli", "family-gate", "--business", "apostolus", "--in", "-"],
    { cwd: ROOT, input: JSON.stringify(apoBadAst), encoding: "utf8" }
  );
  assert.equal(pyApo.status, 2);
  const r45Py = JSON.parse(pyApo.stdout);
  assert.equal(canonicalJsonValue(r45Py), canonicalJsonValue(r45Js));

  // NC-46: RISCON Account missing HttpOnly, missing CSP, and unpinned external script must FAIL
  const accBad = structuredClone(family["riscon-account"]);
  accBad.session_cookie.http_only = false;
  delete accBad.sites[0].headers["content-security-policy"];
  accBad.sites[0].scripts.push({ src: "https://cdn.example.net/widget.js" });
  const r46 = await runFamilyGate("riscon-account", accBad);
  assert.equal(r46.gate_status, "FAIL");
  assert.equal(r46.failed_count, 3);

  // NC-47: Corvel RTL digest mismatch & undocumented hidden module must FAIL
  const corvBad = structuredClone(family.corvel);
  corvBad.delivered_rtl_sha256 = "a".repeat(64);
  corvBad.delivered_modules.push("hidden_trojan_trigger");
  const r47 = await runFamilyGate("corvel", corvBad);
  assert.equal(r47.gate_status, "FAIL");
  assert.equal(r47.checks.find((c) => c.check_id === "rtl_hash_matches_verified").ok, false);
  assert.equal(r47.checks.find((c) => c.check_id === "zero_undocumented_logic").ok, false);

  // NC-48: calc-gate refuses non-finite JSON/NaN, bad sigmoid ULP, and tampered calc receipt
  const calcBadUlp = structuredClone(calc);
  calcBadUlp.checks[4].expected_bits_hex = "3f000005"; // 5 ULP off > max_ulp=0
  const r48 = runCalcGate(calcBadUlp);
  assert.equal(r48.gate_status, "FAIL");
  assert.throws(() => runCalcGate({ domain: "galenos", case_id: "x", checks: [{ check_id: "c1", kind: "finite_range", value: Number.NaN, min_value: 0, max_value: 1 }] }));
  // CLI rejects malformed non-finite JSON via strict_json_loads
  const pyCalcBad = spawnSync("python3", ["-B", "-m", "vericull.cli", "calc-gate", "--in", "-"], {
    cwd: ROOT,
    input: '{"domain":"galenos","case_id":"nan","checks":[{"check_id":"c1","kind":"finite_range","value":NaN,"min_value":0,"max_value":1}]}',
    encoding: "utf8",
  });
  assert.equal(pyCalcBad.status, 3);

  // NC-49: MCP server refuses unknown tool (-32602), malformed JSON (-32700), and invalid protocol (-32600)
  const badMcpIn = [
    "{not valid json",
    JSON.stringify({ jsonrpc: "1.0", id: 1, method: "ping" }),
    JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "nonexistent_tool", arguments: {} } }),
  ].join("\n") + "\n";
  const mcpBad = spawnSync("python3", ["-B", "-m", "vericull.cli", "mcp"], {
    cwd: ROOT,
    input: badMcpIn,
    encoding: "utf8",
  });
  assert.equal(mcpBad.status, 0);
  const mcpLines = mcpBad.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(mcpLines[0].error.code, -32700);
  assert.equal(mcpLines[1].error.code, -32600);
  assert.equal(mcpLines[2].error.code, -32602);

  // NC-50: Worker HTTP->HTTPS 301 redirect + DO Token Revocation (`/api/v1/tokens/revoke`)
  const redir = await worker.fetch(new Request("http://vericull.risconlabs.com/api/v1/health"), env);
  assert.equal(redir.status, 301);
  assert.equal(redir.headers.get("location"), "https://vericull.risconlabs.com/api/v1/health");

  const iss = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/tokens/issue", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ org_slug: "p20-revoke-test", contact_email: "sec@example.com", scope: "ci-gate" }),
    }),
    env
  );
  assert.equal(iss.status, 201);
  const { token } = await iss.json();
  const rev = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/tokens/revoke", {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
    }),
    env
  );
  assert.equal(rev.status, 200);
  const revJson = await rev.json();
  assert.equal(revJson.revoked, true);
  // Revoked token is immediately rejected by inspect!
  const insp = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/tokens/inspect", {
      headers: { authorization: `Bearer ${token}` },
    }),
    env
  );
  assert.equal(insp.status, 401);
  assert.equal((await insp.json()).error, "token_revoked");

  // NC-51: Worker v5 refuses anonymous retain_raw_evidence: true (401), enforces 32-hex v5 attestations,
  // marks /api/v1/attestations as self_asserted_unverified, and refuses malformed VERICULL_NTSB_ORIGIN
  const attPost = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/attestations", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        org_name: "Test Org",
        contact_email: "ops@example.com",
        deployment_profile: "airgap-c11",
        target_stack: "Linux C11",
      }),
    }),
    env
  );
  assert.equal(attPost.status, 201);
  const attDoc = await attPost.json();
  assert.equal(attDoc.verification_tier, "self_asserted_unverified");

  const legacyV5Att = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v5/attestations/VC-OSS-20261101-ABCDEF12", {
      headers: { "cf-connecting-ip": "203.0.113.10" },
    }),
    env
  );
  assert.equal(legacyV5Att.status, 400);
  assert.equal((await legacyV5Att.json()).error, "invalid_reference_id");

  const anonRaw = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v5/adjudicate", {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.11" },
      body: JSON.stringify({ retain_raw_evidence: true, record: {} }),
    }),
    env
  );
  assert.equal(anonRaw.status, 401);
  assert.equal((await anonRaw.json()).error, "auth_required_for_raw_retention");

  const badNtsbEnv = { ...env, VERICULL_NTSB_ORIGIN: "http://insecure.example.com" };
  const badNtsbRes = await worker.fetch(new Request("https://vericull.risconlabs.com/api/ntsb/forensics/health"), badNtsbEnv);
  assert.equal(badNtsbRes.status, 503);

  // NC-52: Worker DO per-IP rate limiting returns 429 after VERICULL_RATE_LIMIT_MAX (2) requests from same IP
  // Covers /api/v5/*, /api/v1/*, and /api/ntsb/* when VERICULL_TOKENS is bound.
  const rlIp = "203.0.113.99";
  for (let i = 0; i < 2; i++) {
    const r = await worker.fetch(
      new Request("https://vericull.risconlabs.com/api/v5/calc-gate", {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": rlIp },
        body: JSON.stringify(calc),
      }),
      rlEnv
    );
    assert.equal(r.status, 200);
    assert.equal(r.headers.get("x-vericull-attestation-tier"), "caller_supplied_claims_mechanically_checked");
  }
  const rlBlocked = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v5/calc-gate", {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": rlIp },
      body: JSON.stringify(calc),
    }),
    rlEnv
  );
  assert.equal(rlBlocked.status, 429);
  assert.equal((await rlBlocked.json()).error, "rate_limit_exceeded");
  assert.ok(Number(rlBlocked.headers.get("retry-after")) >= 1);

  // Also verify /api/v1/* and /api/ntsb/* enforce DO rate limit when VERICULL_TOKENS is bound (independent review M4)
  const v1RlBlocked = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/attestations", {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": rlIp },
      body: JSON.stringify({ org_name: "x", contact_email: "x@example.com", deployment_profile: "p", target_stack: "s" }),
    }),
    rlEnv
  );
  assert.equal(v1RlBlocked.status, 429);
  const ntsbRlBlocked = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/ntsb/forensics/health", {
      headers: { "cf-connecting-ip": rlIp },
    }),
    rlEnv
  );
  assert.equal(ntsbRlBlocked.status, 429);

  // Also verify tampered receipt fails verifyCalcReceipt & verifyFamilyGateReceipt
  const goodCalcResp = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v5/calc-gate", {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "203.0.113.77" },
      body: JSON.stringify(calc),
    }),
    env
  );
  const goodCalc = await goodCalcResp.json();
  const badHuman = structuredClone(goodCalc);
  badHuman.is_human_approval = true;
  assert.equal((await verifyCalcReceipt(badHuman, kp.pubHex)).ok, false);
  const badFam = {
    schema: FAMILY_GATE_RECEIPT_V5_SCHEMA,
    abi_version: 500,
    business: "pro-se",
    input_sha256: "0".repeat(64),
    result: { business: "pro-se", gate_status: "PASS" },
    is_human_approval: false,
    human_auditor_decision: null,
    receipt_sha256: "0".repeat(64),
    signer_pubkey_hex: kp.pubHex,
    ed25519_signature_hex: "0".repeat(128),
  };
  assert.equal((await verifyFamilyGateReceipt(badFam, kp.pubHex)).ok, false);
});

test("P20-4: Review R1 (5H/9M/3L) & independent review Final Phase 20 regression suite", async () => {
  const { calc, family } = getReferencePayloadsViaPython();
  const { env, kp } = await createTestWorkerEnv();

  // Issue authentic signed Corvel & Calc receipts via Worker
  const corvResp = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v5/family/corvel", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(family.corvel),
    }),
    env
  );
  assert.equal(corvResp.status, 200);
  const corvRcpt = await corvResp.json();
  assert.equal(corvRcpt.result.attestation_tier, "caller_supplied_claims_mechanically_checked");

  const calcResp = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v5/calc-gate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(calc),
    }),
    env
  );
  assert.equal(calcResp.status, 200);
  const calcRcpt = await calcResp.json();
  assert.equal(calcRcpt.result.attestation_tier, "caller_supplied_claims_mechanically_checked");

  // P20-R1-H1: MCP, CLI, and Worker ALL refuse inapplicable model_sha256 pins on calc & family receipts
  const zeroPin = "0".repeat(64);
  for (const rcpt of [corvRcpt, calcRcpt]) {
    const wVer = await worker.fetch(
      new Request("https://vericull.risconlabs.com/api/v5/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ receipt: rcpt, expected_model_sha256: zeroPin }),
      }),
      env
    );
    assert.equal((await wVer.json()).valid, false);
  }
  const mcpPinIn =
    [
      { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "vericull_verify_v5", arguments: { receipt: corvRcpt, key: kp.pubHex, model_sha256: zeroPin } } },
      { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "vericull_verify_v5", arguments: { receipt: calcRcpt, key: kp.pubHex, model_sha256: zeroPin } } },
    ]
      .map((m) => JSON.stringify(m))
      .join("\n") + "\n";
  const mcpPin = spawnSync("python3", ["-B", "-m", "vericull.cli", "mcp"], { cwd: ROOT, input: mcpPinIn, encoding: "utf8" });
  assert.equal(mcpPin.status, 0);
  const mcpPinLines = mcpPin.stdout.trim().split("\n").map((l) => JSON.parse(l));
  for (const r of mcpPinLines) {
    assert.equal(r.result.isError, true);
    assert.equal(JSON.parse(r.result.content[0].text).verified, false);
  }

  // P20-R1-H3 & independent review M1/M6: APOSTOLUS broken syntax, semicolon import, and imp = __import__ FAIL in BOTH Python & JS
  for (const badSrc of ["x =", "x = 1; import subprocess\n", "imp = __import__\n"]) {
    const apo = structuredClone(family.apostolus);
    delete apo.audit_modules[0].ast_summary;
    apo.audit_modules[0].source = badSrc;
    assert.equal((await runFamilyGate("apostolus", apo)).gate_status, "FAIL", `JS must FAIL on ${badSrc}`);
    const pyCheck = spawnSync("python3", ["-B", "-m", "vericull.cli", "family-gate", "--business", "apostolus", "--in", "-"], {
      cwd: ROOT,
      input: JSON.stringify(apo),
      encoding: "utf8",
    });
    assert.equal(pyCheck.status, 2, `Python must FAIL on ${badSrc}`);
  }

  // P20-R1-H4: V5_MERKLE_LEAVES covers all runtime core execution files (core.py, core_v5_*.py, verifier-core*.js)
  const h4Check = spawnSync(
    "python3",
    [
      "-B",
      "-c",
      `import tools.run_phase20_v5_reseal as R
req = {"vericull/core.py","vericull/core_v5_receipt.py","vericull/core_v5_adjudicate.py","vericull/core_v5_native.py","vericull/core_v5_source.py","public/scripts/verifier-core.js","public/scripts/verifier-core-v5-receipt.js"}
missing = sorted(req - set(R.V5_MERKLE_LEAVES))
assert not missing, missing
print("OK")`,
    ],
    { cwd: ROOT, encoding: "utf8" }
  );
  assert.equal(h4Check.status, 0, h4Check.stderr);

  // P20-R1-H5 & Review R2/R3 H5/L: distinguish public staging repo independently by single release commit,
  // unconditionally asserting internal extractor exclusion in staging AND testing REFUSED guards (incl. ignored .env) in dev!
  const extractorPath = path.join(ROOT, "tools/extract_vericull_v5_staging.py");
  const headCnt = spawnSync("git", ["-C", ROOT, "rev-list", "--count", "HEAD"], { encoding: "utf8" }).stdout.trim();
  const headSubj = spawnSync("git", ["-C", ROOT, "log", "-1", "--format=%s"], { encoding: "utf8" }).stdout.trim();
  const isPublicStagingTree = headCnt === "1" && headSubj.startsWith("Vericull v5.0.0 open-source release");
  if (isPublicStagingTree) {
    assert.equal(fs.existsSync(extractorPath), false, "staging extractor must be excluded from public release tree");
    assert.equal(fs.existsSync(path.join(ROOT, "tools/phase_cost_ledger.py")), false);
  } else {
    assert.equal(fs.existsSync(extractorPath), true, "dev repo must carry staging extractor");
    const badExt = spawnSync("python3", ["-B", extractorPath, "--dst", ROOT], { cwd: ROOT, encoding: "utf8" });
    assert.notEqual(badExt.status, 0);
    assert.match(badExt.stderr, /REFUSED:/);
    const tmpExist = fs.mkdtempSync(path.join(os.tmpdir(), "vc-ext-guard-"));
    try {
      fs.writeFileSync(path.join(tmpExist, "sentinel.txt"), "keep", "utf8");
      fs.writeFileSync(path.join(tmpExist, ".gitignore"), ".env\n", "utf8");
      const badExt2 = spawnSync("python3", ["-B", extractorPath, "--dst", tmpExist], { cwd: ROOT, encoding: "utf8" });
      assert.notEqual(badExt2.status, 0);
      assert.match(badExt2.stderr, /REFUSED:/);
      assert.equal(fs.readFileSync(path.join(tmpExist, "sentinel.txt"), "utf8"), "keep");
      // Dirty single-commit repo (untracked OR gitignored .env!) must be refused even with --replace!
      spawnSync("git", ["init", "-b", "main"], { cwd: tmpExist, encoding: "utf8" });
      spawnSync("git", ["config", "user.name", "T"], { cwd: tmpExist, encoding: "utf8" });
      spawnSync("git", ["config", "user.email", "t@example.com"], { cwd: tmpExist, encoding: "utf8" });
      spawnSync("git", ["add", "sentinel.txt", ".gitignore"], { cwd: tmpExist, encoding: "utf8" });
      spawnSync("git", ["commit", "-m", "Vericull v5.0.0 open-source release (test)"], { cwd: tmpExist, encoding: "utf8" });
      fs.writeFileSync(path.join(tmpExist, ".env"), "LOCAL_SECRET=1\n", "utf8");
      const badExt3 = spawnSync("python3", ["-B", extractorPath, "--replace", "--dst", tmpExist], { cwd: ROOT, encoding: "utf8" });
      assert.notEqual(badExt3.status, 0);
      assert.match(badExt3.stderr, /REFUSED:/);
      assert.equal(fs.readFileSync(path.join(tmpExist, ".env"), "utf8"), "LOCAL_SECRET=1\n");
    } finally {
      fs.rmSync(tmpExist, { recursive: true, force: true });
    }
  }

  // P20-R1-M1: Worker /api/v5/* FAILS CLOSED with 503 when VERICULL_TOKENS is missing
  const noDoEnv = { ...env, VERICULL_TOKENS: undefined };
  const noDoRes = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v5/calc-gate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(calc),
    }),
    noDoEnv
  );
  assert.equal(noDoRes.status, 503);
  assert.equal((await noDoRes.json()).error, "rate_limiter_unavailable");

  // P20-R1-M2 & independent review M1: WSTiger 100.64.0.1 FAILS in BOTH Python & JS
  const wsCgnat = structuredClone(family.wstiger);
  wsCgnat.lab_research.target_hosts = ["100.64.0.1"];
  const wsCgnatJs = await runFamilyGate("wstiger", wsCgnat);
  assert.equal(wsCgnatJs.gate_status, "FAIL");
  const wsCgnatPy = spawnSync("python3", ["-B", "-m", "vericull.cli", "family-gate", "--business", "wstiger", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(wsCgnat),
    encoding: "utf8",
  });
  assert.equal(wsCgnatPy.status, 2);
  assert.equal(canonicalJsonValue(JSON.parse(wsCgnatPy.stdout)), canonicalJsonValue(wsCgnatJs));

  // P20-R1-M3, M4, M5 & independent review M6: notrisconlabs.com cookie, HTTPS:// uppercase script, short sha512 SRI ALL FAIL in Python & JS
  const accBypass = structuredClone(family["riscon-account"]);
  accBypass.session_cookie.domain = "notrisconlabs.com";
  accBypass.sites[0].scripts = [
    { src: "HTTPS://evil.example/a.js" },
    { src: "https://cdn.example/b.js", integrity: "sha512-" + "A".repeat(32) },
  ];
  const accJs = await runFamilyGate("riscon-account", accBypass);
  assert.equal(accJs.gate_status, "FAIL");
  assert.equal(accJs.checks.find((c) => c.check_id === "session_cookie_flags_and_scope").ok, false);
  assert.equal(accJs.checks.find((c) => c.check_id === "external_scripts_sri_pinned").ok, false);
  const accPy = spawnSync("python3", ["-B", "-m", "vericull.cli", "family-gate", "--business", "riscon-account", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(accBypass),
    encoding: "utf8",
  });
  assert.equal(accPy.status, 2);
  assert.equal(canonicalJsonValue(JSON.parse(accPy.stdout)), canonicalJsonValue(accJs));

  // P20-R1-M6 & Review R2 M6: calc-gate failing vector produces FULL bit-exact identical JCS bytes (ZERO fields deleted!)
  const oobPayload = { domain: "galenos", case_id: "OOB-1", checks: [{ check_id: "c1", kind: "finite_range", value: 2, min_value: 0, max_value: 1 }] };
  const oobJs = runCalcGate(oobPayload);
  const oobPyProc = spawnSync("python3", ["-B", "-m", "vericull.cli", "calc-gate", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(oobPayload),
    encoding: "utf8",
  });
  assert.equal(oobPyProc.status, 2);
  const oobPy = JSON.parse(oobPyProc.stdout);
  assert.equal(oobPy.native_c11_parity, "NOT_APPLICABLE"); // independent review L3
  assert.equal(oobJs.native_c11_parity, "NOT_APPLICABLE");
  assert.equal(canonicalJsonValue(oobPy), canonicalJsonValue(oobJs));

  // P20-R1-M7 & independent review M5: contradictory sigmoid expected_bits_hex + expected_prob FAILS; 1e39 raises ValueError cleanly
  const sigConflict = {
    domain: "galenos",
    case_id: "SIG-CONFLICT",
    checks: [{ check_id: "s1", kind: "sigmoid_ulp", logit: 0, expected_bits_hex: "3f000000", expected_prob: 0, max_ulp: 0 }],
  };
  assert.equal(runCalcGate(sigConflict).gate_status, "FAIL");
  const sigPy = spawnSync("python3", ["-B", "-m", "vericull.cli", "calc-gate", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(sigConflict),
    encoding: "utf8",
  });
  assert.equal(sigPy.status, 2);
  const sigOverflow = spawnSync("python3", ["-B", "-m", "vericull.cli", "calc-gate", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify({ domain: "galenos", case_id: "OVF", checks: [{ check_id: "s1", kind: "sigmoid_ulp", logit: 0, expected_prob: 1e39, max_ulp: 0 }] }),
    encoding: "utf8",
  });
  assert.equal(sigOverflow.status, 3); // structured ValueError, not unhandled OverflowError traceback

  // P20-R1-M8, L1, L2 & independent review M5, M8: MCP framing, JSON-RPC order, cve_pack type safety, workspace confinement
  const dupCl = Buffer.from('Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}', "ascii");
  const pDup = spawnSync("python3", ["-B", "-m", "vericull.cli", "mcp"], { cwd: ROOT, input: dupCl });
  assert.equal(pDup.status, 0);
  assert.match(pDup.stdout.toString("utf8"), /duplicate Content-Length/);

  const hugeCl = Buffer.from(`Content-Length: ${"9".repeat(5000)}\r\n\r\n`, "ascii");
  const pHuge = spawnSync("python3", ["-B", "-m", "vericull.cli", "mcp"], { cwd: ROOT, input: hugeCl });
  assert.equal(pHuge.status, 0);
  assert.match(pHuge.stdout.toString("utf8"), /invalid Content-Length/);

  const mcpEdgeIn =
    [
      "{}", // Invalid Request even without id -> -32600
      JSON.stringify({ jsonrpc: "2.0", method: "ping" }), // Valid notification -> NO response
      '{"a":'.repeat(2500) + "1" + "}".repeat(2500), // Deep nested objects -> RecursionError caught -> -32700
      JSON.stringify({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "vericull_cve_pack", arguments: { receipt_path: "a.json", verify_key: "0".repeat(64), out_dir: "out", advisory_id: "ADV-1", title: 123 } },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "vericull_scan", arguments: { target: "/etc/passwd" } },
      }),
    ].join("\n") + "\n";
  const pEdge = spawnSync("python3", ["-B", "-m", "vericull.cli", "mcp"], { cwd: ROOT, input: mcpEdgeIn, encoding: "utf8" });
  assert.equal(pEdge.status, 0, pEdge.stderr);
  const edgeRes = pEdge.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(edgeRes.length, 4); // ping notification suppressed!
  assert.equal(edgeRes[0].error.code, -32600);
  assert.equal(edgeRes[1].error.code, -32700);
  assert.equal(edgeRes[2].id, 10);
  assert.equal(edgeRes[2].result.isError, true);
  assert.equal(edgeRes[3].id, 11);
  assert.equal(edgeRes[3].result.isError, true);
  assert.match(edgeRes[3].result.content[0].text, /escapes MCP workspace root/);

  // P20-R1-M9 & independent review L2: missing human_auditor_decision returns structured failure (no KeyError); verify-v5 exits 2 on authentic FAIL receipt
  const pyM9L2 = spawnSync(
    "python3",
    [
      "-B",
      "-c",
      `import json, sys, tempfile, subprocess
from pathlib import Path
from vericull import calc_gate as CALC, family_gates as FAM, core as K
seed = bytes.fromhex("11"*32)
pub = K.ed25519_pubkey_from_seed(seed).hex()
rc = CALC.issue_calc_receipt(json.loads(${JSON.stringify(JSON.stringify(oobPayload))}), seed, pub)
rc_miss = dict(rc); del rc_miss["human_auditor_decision"]
ok_c, why_c = CALC.verify_calc_receipt(rc_miss, pub)
assert ok_c is False and "missing required fields" in why_c, (ok_c, why_c)
fc = FAM.issue_family_gate_receipt("corvel", json.loads(${JSON.stringify(JSON.stringify(family.corvel))}), seed, pub)
fc_miss = dict(fc); del fc_miss["human_auditor_decision"]
ok_f, why_f = FAM.verify_family_gate_receipt(fc_miss, pub)
assert ok_f is False and "missing required fields" in why_f, (ok_f, why_f)
with tempfile.TemporaryDirectory() as td:
    p = Path(td) / "fail_calc.json"
    p.write_text(json.dumps(rc), encoding="utf-8")
    r_def = subprocess.run([sys.executable, "-B", "-m", "vericull.cli", "verify-v5", str(p), "--key", pub], capture_output=True, text=True)
    r_allow = subprocess.run([sys.executable, "-B", "-m", "vericull.cli", "verify-v5", str(p), "--key", pub, "--allow-fail-gate"], capture_output=True, text=True)
    assert r_def.returncode == 2, (r_def.returncode, r_def.stdout, r_def.stderr)
    assert r_allow.returncode == 0, (r_allow.returncode, r_allow.stdout, r_allow.stderr)
print("OK")`,
    ],
    { cwd: ROOT, encoding: "utf8" }
  );
  assert.equal(pyM9L2.status, 0, pyM9L2.stderr);

  // P20-R1-L3: 65 astral-plane chars length parity (Python code points == JS Array.from code points)
  const astral65 = "\u{1F600}".repeat(65);
  const corvAstral = structuredClone(family.corvel);
  corvAstral.delivery_id = astral65;
  const astJs = await runFamilyGate("corvel", corvAstral);
  assert.equal(astJs.gate_status, "PASS");
  const astPy = spawnSync("python3", ["-B", "-m", "vericull.cli", "family-gate", "--business", "corvel", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(corvAstral),
    encoding: "utf8",
  });
  assert.equal(astPy.status, 0, astPy.stderr);
  assert.equal(canonicalJsonValue(JSON.parse(astPy.stdout)), canonicalJsonValue(astJs));

  // independent review M7: Testied multi-entry chain with omitted prior_head FAILS
  const testNoPrior = structuredClone(family.testied);
  testNoPrior.prior_head = null;
  assert.equal((await runFamilyGate("testied", testNoPrior)).gate_status, "FAIL");

  // independent review L5: Worker 500 error does not leak internal exception message
  const crashEnv = {
    ...env,
    ASSETS: {
      async fetch() {
        throw new Error("SECRET_INTERNAL_STACK_DETAIL_12345");
      },
    },
    VERICULL_PUBLISHER_PUBLIC_KEY_HEX: "f".repeat(64), // bust cache so ASSETS.fetch runs
  };
  const crashRes = await worker.fetch(new Request("https://vericull.risconlabs.com/api/v1/health"), crashEnv);
  assert.equal(crashRes.status, 500);
  const crashBody = await crashRes.json();
  assert.deepEqual(crashBody, { error: "internal_error" });

  // Review R2 & independent review R2 precision parity regressions:
  // 1. Unicode code-point sort order parity (U+E000 vs U+10000) in APOSTOLUS ast_summary.forbidden_refs
  const apoSort = structuredClone(family.apostolus);
  apoSort.audit_modules[0].ast_summary.forbidden_refs = ["\u{10000}", "\uE000"];
  const apoSortJs = await runFamilyGate("apostolus", apoSort);
  const apoSortPy = spawnSync("python3", ["-B", "-m", "vericull.cli", "family-gate", "--business", "apostolus", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(apoSort),
    encoding: "utf8",
  });
  assert.equal(apoSortPy.status, 2);
  assert.equal(canonicalJsonValue(JSON.parse(apoSortPy.stdout)), canonicalJsonValue(apoSortJs));

  // 2. IPv6 zone-ID literal fe80::1%en0 rejected identically in Python & JS (Review R2 M2)
  const wsZone = structuredClone(family.wstiger);
  wsZone.lab_research.target_hosts = ["fe80::1%en0"];
  const wsZoneJs = await runFamilyGate("wstiger", wsZone);
  assert.equal(wsZoneJs.gate_status, "FAIL");
  const wsZonePy = spawnSync("python3", ["-B", "-m", "vericull.cli", "family-gate", "--business", "wstiger", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(wsZone),
    encoding: "utf8",
  });
  assert.equal(wsZonePy.status, 2);
  assert.equal(canonicalJsonValue(JSON.parse(wsZonePy.stdout)), canonicalJsonValue(wsZoneJs));

  // 3. Port 0, backslash URL \\evil.example/x.js, and NBSP HSTS parity in Python & JS (Review R2 M4, independent review R2 M6/M7)
  const accR2 = structuredClone(family["riscon-account"]);
  accR2.sites[0].headers["strict-transport-security"] = "max-age=31536000\u00a0;";
  accR2.sites[0].scripts = [
    { src: "https://vericull.risconlabs.com:0/x.js" },
    { src: "\\\\evil.example/x.js" },
  ];
  const accR2Js = await runFamilyGate("riscon-account", accR2);
  assert.equal(accR2Js.gate_status, "FAIL");
  assert.equal(accR2Js.checks.find((c) => c.check_id === "cross_site_security_headers_baseline").ok, false);
  assert.equal(accR2Js.checks.find((c) => c.check_id === "external_scripts_sri_pinned").ok, false);
  const accR2Py = spawnSync("python3", ["-B", "-m", "vericull.cli", "family-gate", "--business", "riscon-account", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(accR2),
    encoding: "utf8",
  });
  assert.equal(accR2Py.status, 2);
  assert.equal(canonicalJsonValue(JSON.parse(accR2Py.stdout)), canonicalJsonValue(accR2Js));

  // 4. expected_bits_hex array ["3f000000"] rejected in JS (matching Python, Review R2 M7)
  assert.throws(() =>
    runCalcGate({
      domain: "galenos",
      case_id: "BITS-ARR",
      checks: [{ check_id: "s1", kind: "sigmoid_ulp", logit: 0, expected_bits_hex: ["3f000000"], max_ulp: 0 }],
    })
  );

  // 5. MCP valid notification with array params {"jsonrpc":"2.0","method":"ping","params":[]} emits ZERO response (Review R2 L1)
  const pArrNotif = spawnSync("python3", ["-B", "-m", "vericull.cli", "mcp"], {
    cwd: ROOT,
    input: JSON.stringify({ jsonrpc: "2.0", method: "ping", params: [] }) + "\n",
    encoding: "utf8",
  });
  assert.equal(pArrNotif.status, 0);
  assert.equal(pArrNotif.stdout.trim(), "");

  // 6. WSTiger scanned_artifacts[].content with 131073 astral-plane chars (262146 UTF-16 units) passes identically in Python & JS (Review R2 L3)
  const wsAstral = structuredClone(family.wstiger);
  wsAstral.scanned_artifacts = [{ path: "emoji.txt", content: "\u{1F600}".repeat(131073) }];
  const wsAstralJs = await runFamilyGate("wstiger", wsAstral);
  assert.equal(wsAstralJs.gate_status, "PASS");
  const wsAstralPy = spawnSync("python3", ["-B", "-m", "vericull.cli", "family-gate", "--business", "wstiger", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(wsAstral),
    encoding: "utf8",
  });
  assert.equal(wsAstralPy.status, 0, wsAstralPy.stderr);
  assert.equal(canonicalJsonValue(JSON.parse(wsAstralPy.stdout)), canonicalJsonValue(wsAstralJs));

  // 7. Vericull v5.0.0 OSS SDK archive rebuilds deterministically and contains fail-closed src/ntsb.js with ZERO .vercel.app (Review R2/R3 H2)
  const sdkCheck = spawnSync("python3", ["-I", "-B", "tools/verify_sdk_v5.py", "--verify"], { cwd: ROOT, encoding: "utf8" });
  assert.equal(sdkCheck.status, 0, sdkCheck.stderr);
  const sdkMeta = JSON.parse(sdkCheck.stdout);
  for (const dlRel of ["public/downloads/index.html", "public/ko/downloads/index.html"]) {
    const dlHtml = fs.readFileSync(path.join(ROOT, dlRel), "utf8");
    assert.match(dlHtml, /href="\/releases\/vericull-oss-sdk-v5\.tar\.gz"/);
    assert.equal(dlHtml.includes('href="/releases/vericull-oss-sdk-v4.tar.gz"'), false);
    const codeMatch = dlHtml.match(/<pre[^>]*id="code-verify-sdk"[^>]*>([\s\S]*?)<\/pre>/);
    assert.ok(codeMatch, `missing code-verify-sdk in ${dlRel}`);
    assert.match(codeMatch[1], /vericull-oss-sdk-v5\.tar\.gz/);
    assert.equal(codeMatch[1].includes("vericull-oss-sdk-v4.tar.gz"), false);
    assert.ok(codeMatch[1].includes(sdkMeta.sha256), `code-verify-sdk in ${dlRel} must pin live v5 SDK sha256`);
    assert.match(codeMatch[1], /cd vericull-oss-sdk-v5\s+(?:&amp;&amp;|&&)\s+make test/, `code-verify-sdk in ${dlRel} must run cd vericull-oss-sdk-v5 && make test`);
  }

  // 8. Review R3 M4, M6, M7-L & independent review R3 M6/M7 regressions:
  //    origin backslash parity, extra leading slashes (///, \\\, https:///), HSTS trailing newline (\Z),
  //    integer expected_bits_hex refused in Python, wilson UNAVAILABLE parity without native lib
  const accOrigBs = structuredClone(family["riscon-account"]);
  accOrigBs.sites[0].headers["strict-transport-security"] = "max-age=31536000\n";
  accOrigBs.sites[0].origin = "https://example.test\\docs";
  accOrigBs.sites[0].scripts = [
    { src: "https://example.test/app.js" },
    { src: "///evil.example/x.js" },
    { src: "\\\\\\evil.example/y.js" },
    { src: "https:///evil.example/z.js" },
    { src: "http:/evil.example/w.js" },
    { src: "///" },
    { src: "//?x" },
    { src: "//#x" },
    { src: "https://?x" },
    { src: "https://#x" },
  ];
  const accOrigBsJs = await runFamilyGate("riscon-account", accOrigBs);
  assert.equal(accOrigBsJs.gate_status, "FAIL");
  assert.equal(accOrigBsJs.checks.find((c) => c.check_id === "cross_site_security_headers_baseline").ok, false);
  assert.equal(accOrigBsJs.checks.find((c) => c.check_id === "external_scripts_sri_pinned").ok, false);
  const accOrigBsPy = spawnSync("python3", ["-B", "-m", "vericull.cli", "family-gate", "--business", "riscon-account", "--in", "-"], {
    cwd: ROOT,
    input: JSON.stringify(accOrigBs),
    encoding: "utf8",
  });
  assert.equal(accOrigBsPy.status, 2);
  assert.equal(canonicalJsonValue(JSON.parse(accOrigBsPy.stdout)), canonicalJsonValue(accOrigBsJs));

  for (const badSigmoid of [
    { check_id: "s1", kind: "sigmoid_ulp", logit: 0, expected_bits_hex: 12345678, max_ulp: 0 },
    { check_id: "s2", kind: "sigmoid_ulp", logit: 0, expected_bits_hex: null, expected_prob: 0.5, max_ulp: 0 },
    { check_id: "s3", kind: "sigmoid_ulp", logit: 0, expected_bits_hex: "3f000000", expected_prob: null, max_ulp: 0 },
  ]) {
    assert.throws(() => runCalcGate({ domain: "galenos", case_id: "BITS-BAD", checks: [badSigmoid] }));
    const badBitsPy = spawnSync("python3", ["-B", "-m", "vericull.cli", "calc-gate", "--in", "-"], {
      cwd: ROOT,
      input: JSON.stringify({ domain: "galenos", case_id: "BITS-BAD", checks: [badSigmoid] }),
      encoding: "utf8",
    });
    assert.equal(badBitsPy.status, 3);
  }

  const wilsonNoLib = spawnSync(
    "python3",
    [
      "-B",
      "-c",
      `import json
from vericull import calc_gate as CALC
orig = CALC._try_load_native_v5
CALC._try_load_native_v5 = lambda: (None, None)
try:
    res = CALC.run_calc_gate({"domain": "galenos", "case_id": "WL-NOLIB", "checks": [{"check_id": "w1", "kind": "wilson_quorum", "passes": 5, "attempts": 5, "expected_quorum": 1}]})
finally:
    CALC._try_load_native_v5 = orig
assert res["native_c11_parity"] == "UNAVAILABLE", res
print(json.dumps(res))`,
    ],
    { cwd: ROOT, encoding: "utf8" }
  );
  assert.equal(wilsonNoLib.status, 0, wilsonNoLib.stderr);
  const wilsonJs = runCalcGate({
    domain: "galenos",
    case_id: "WL-NOLIB",
    checks: [{ check_id: "w1", kind: "wilson_quorum", passes: 5, attempts: 5, expected_quorum: 1 }],
  });
  assert.equal(canonicalJsonValue(JSON.parse(wilsonNoLib.stdout)), canonicalJsonValue(wilsonJs));
});
