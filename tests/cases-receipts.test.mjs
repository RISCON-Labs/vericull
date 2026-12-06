// SPDX-License-Identifier: MIT OR Apache-2.0
// /cases/ in-card receipt re-verification: the browser module runs the Worker's own family-gate code,
// every pinned file matches its manifest, and each of the 24 receipts gets the verdict it should.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import * as srcGates from "../src/family-gates.js";
import { canonicalJsonValue, bytesToHex } from "../public/scripts/verifier-core.js";
import { reverifyReceipt, formatReceiptResult, RECEIPT_KINDS, createCardRunner } from "../public/scripts/cases-receipt-verifier.js";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const PUB = join(ROOT, "public");
const RC = join(PUB, "cases/receipts");
const sha = (buf) => createHash("sha256").update(buf).digest("hex");
const json = (path) => JSON.parse(readFileSync(path, "utf8"));
const BUSINESSES = ["pro-se", "aegis", "testied", "corvel", "apostolus", "riscon-account"];

test("public/scripts/family-gates.js is src/family-gates.js with only its import paths pointed at /scripts/", () => {
  const src = readFileSync(join(ROOT, "src/family-gates.js"), "utf8");
  const mirror = readFileSync(join(PUB, "scripts/family-gates.js"), "utf8");
  const header = "// Written by tools/render_pages.py from src/family-gates.js; only the import paths differ. Do not edit.\n";
  assert.equal(mirror, header + src.replace(/"\.\.\/public\/scripts\//g, '"./'));
  assert.equal(/from "\.\.\//.test(mirror), false);
});

test("receipts manifest pins every receipt, payload and the offline demo key (not the production publisher key)", () => {
  const m = json(join(RC, "manifest.json"));
  assert.equal(m.schema, "vericull.cases-receipts-manifest.v1");
  const keyBytes = readFileSync(join(RC, m.verifier_key.file));
  assert.equal(sha(keyBytes), m.verifier_key.sha256);
  const key = JSON.parse(keyBytes);
  assert.equal(key.is_production_publisher_key, false);
  assert.equal(key.private_key_retained, false);
  assert.equal(key.demo_public_key_hex, m.verifier_key.demo_public_key_hex);
  assert.notEqual(key.demo_public_key_hex, key.production_publisher_public_key_hex);
  assert.ok(key.production_publisher_public_key_hex.startsWith("418f3ba9"));
  assert.deepEqual(Object.keys(m.businesses).sort(), [...BUSINESSES].sort());
  for (const b of BUSINESSES) {
    for (const kind of RECEIPT_KINDS) {
      const e = m.businesses[b].receipts[kind];
      const bytes = readFileSync(join(RC, b, e.file));
      assert.equal(sha(bytes), e.sha256, `${b} ${kind}`);
      assert.equal(bytes.length, e.bytes);
      assert.equal(sha(readFileSync(join(RC, b, e.payload))), m.businesses[b].payloads[e.payload].sha256);
    }
  }
});

test("24 receipts: PASS and GATE_FAIL verify with gate replay, both tampers are SIGNATURE_INVALID, same reasons as src/family-gates.js", async () => {
  const m = json(join(RC, "manifest.json"));
  const key = m.verifier_key.demo_public_key_hex;
  for (const b of BUSINESSES) {
    for (const kind of RECEIPT_KINDS) {
      const e = m.businesses[b].receipts[kind];
      const receipt = json(join(RC, b, e.file));
      const payload = json(join(RC, b, e.payload));
      const out = await reverifyReceipt(receipt, payload, key);
      assert.equal(out.verdict, e.expect.verdict, `${b} ${kind}`);
      if (e.expect.gate_status) assert.equal(out.gate_status, e.expect.gate_status, `${b} ${kind}`);
      const direct = await srcGates.verifyFamilyGateReceipt(receipt, key);
      assert.equal(direct.ok, out.verdict === "VERIFIED_VALID");
      if (!direct.ok) assert.equal(out.reason, direct.reason);
      if (kind === "gate_fail") assert.ok(out.failed_checks.length > 0, `${b} gate_fail names its failed checks`);
      if (kind === "tampered") assert.equal(out.claimed_gate_status, "PASS", `${b} forged body claims PASS`);
      // The production publisher key never verifies these demo receipts.
      const prod = await reverifyReceipt(receipt, payload, key.replace(/^./, (c) => (c === "0" ? "1" : "0")));
      assert.equal(prod.verdict, "SIGNATURE_INVALID");
    }
  }
  const prodKey = json(join(RC, "demo_verifier_pubkey.json")).production_publisher_public_key_hex;
  const pass = json(join(RC, "pro-se/receipt.pass.json"));
  const out = await reverifyReceipt(pass, json(join(RC, "pro-se/payload.pass.json")), prodKey);
  assert.equal(out.verdict, "SIGNATURE_INVALID");
  assert.equal(out.reason, "signer_pubkey_hex does not match trusted public key");
});

test("a validly signed receipt still fails when the payload is swapped or the signed result is not what the gate gives", async () => {
  const pass = json(join(RC, "aegis/receipt.pass.json"));
  const failPayload = json(join(RC, "aegis/payload.gate_fail.json"));
  const swapped = await reverifyReceipt(pass, failPayload, pass.signer_pubkey_hex);
  assert.equal(swapped.verdict, "PAYLOAD_MISMATCH");

  // Sign, with a throwaway key, a receipt whose input is the GATE_FAIL payload but whose result is the PASS result.
  const { privateKey, publicKey } = await webcrypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pubHex = bytesToHex(new Uint8Array(await webcrypto.subtle.exportKey("raw", publicKey)));
  const core = {
    schema: srcGates.FAMILY_GATE_RECEIPT_V5_SCHEMA, abi_version: 500, business: "aegis",
    input_sha256: await srcGates.familyGateInputSha256("aegis", failPayload),
    result: pass.result, is_human_approval: false, human_auditor_decision: null,
  };
  const msg = srcGates.FAMILY_GATE_RECEIPT_V5_DOMAIN + canonicalJsonValue(core);
  const sig = new Uint8Array(await webcrypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(msg)));
  const forged = { ...core, receipt_sha256: sha(msg), signer_pubkey_hex: pubHex, ed25519_signature_hex: bytesToHex(sig) };
  assert.equal((await srcGates.verifyFamilyGateReceipt(forged, pubHex)).ok, true, "the signature itself is valid");
  const replay = await reverifyReceipt(forged, failPayload, pubHex);
  assert.equal(replay.verdict, "REPLAY_MISMATCH");
  assert.deepEqual(replay.steps, { signature: true, payload_binding: true, replay: false });
});

test("both /cases/ pages carry six receipt widgets, the manifest hash and the demo-key boundary; Korean text is in the font subset", () => {
  const manifestSha = sha(readFileSync(join(RC, "manifest.json")));
  const subset = new Set(readFileSync(join(ROOT, "tools/fonts/subset-chars.txt"), "utf8"));
  for (const [lang, rel] of [["en", "cases/index.html"], ["ko", "ko/cases/index.html"]]) {
    const html = readFileSync(join(PUB, rel), "utf8");
    const widgets = [...html.matchAll(/data-receipt-business="([a-z-]+)"/g)].map((x) => x[1]);
    assert.deepEqual(widgets.sort(), [...BUSINESSES].sort(), rel);
    assert.ok(html.includes(`id="case-receipts-manifest" data-sha256="${manifestSha}"`), rel);
    assert.ok(html.includes("<code>is_production_publisher_key: false</code>") && html.includes("<code>418f3ba9…</code>"), rel);
    assert.ok(html.includes('<script type="module" src="/scripts/cases-receipt-verifier.js"></script>'), rel);
  }
  const ok = { verdict: "VERIFIED_VALID", gate_status: "FAIL", passed: 5, total: 6, failed_checks: ["x"], input_sha256: "a".repeat(64) };
  const bad = { verdict: "SIGNATURE_INVALID", reason: "receipt_sha256 mismatch", claimed_gate_status: "PASS" };
  for (const kind of RECEIPT_KINDS) {
    for (const outcome of [ok, bad]) {
      const text = formatReceiptResult("pro-se", kind, outcome, "b".repeat(64), true);
      const missing = [...new Set(text.match(/[가-힣]/g) || [])].filter((ch) => !subset.has(ch));
      assert.deepEqual(missing, [], `${kind} Korean result text uses subset syllables only`);
    }
  }
  const js = readFileSync(join(PUB, "scripts/cases-receipt-verifier.js"), "utf8");
  assert.deepEqual([...new Set(js.match(/[가-힣]/g) || [])].filter((ch) => !subset.has(ch)), []);
});

test("per-card reqSeq: a delayed earlier PASS click never overwrites a newer SIGNATURE_INVALID click (and the reverse)", async () => {
  const deferred = () => { let resolve, reject; const promise = new Promise((a, b) => { resolve = a; reject = b; }); return { promise, resolve, reject }; };
  const fakeOut = () => ({ className: "", textContent: "", attrs: {}, setAttribute(k, v) { this.attrs[k] = v; } });

  // Order 1: PASS clicked first (slow), SIGNATURE_INVALID clicked second (fast). PASS resolves last.
  {
    const out = fakeOut();
    const pending = { pass: deferred(), tampered_sig: deferred() };
    const run = createCardRunner(out, (kind) => pending[kind].promise, "verifying");
    const first = run("pass");
    const second = run("tampered_sig");
    assert.equal(out.textContent, "verifying");
    pending.tampered_sig.resolve({ className: "case-verify-out is-fail", textContent: "SIGNATURE_INVALID" });
    assert.deepEqual(await second, { applied: true, seq: 2 });
    pending.pass.resolve({ className: "case-verify-out is-pass", textContent: "VERIFIED_VALID · PASS" });
    assert.deepEqual(await first, { applied: false, seq: 1 });
    assert.equal(out.textContent, "SIGNATURE_INVALID");
    assert.equal(out.className, "case-verify-out is-fail");
    assert.equal(out.attrs["data-req-seq"], "2");
  }

  // Order 2: newer click resolves after the older one; the older one is shown only until the newer arrives,
  // and an older ERROR also cannot overwrite a newer result.
  {
    const out = fakeOut();
    const pending = { pass: deferred(), tampered_sig: deferred() };
    const run = createCardRunner(out, (kind) => pending[kind].promise, "verifying");
    const first = run("pass");
    const second = run("tampered_sig");
    pending.pass.reject(new Error("network"));
    assert.deepEqual(await first, { applied: false, seq: 1 });
    assert.equal(out.textContent, "verifying", "a superseded failure does not replace the pending state");
    pending.tampered_sig.resolve({ className: "case-verify-out is-fail", textContent: "SIGNATURE_INVALID" });
    assert.deepEqual(await second, { applied: true, seq: 2 });
    assert.equal(out.textContent, "SIGNATURE_INVALID");
  }

  // Real verdicts through the runner: a real PASS receipt held back behind a real tampered_sig click.
  {
    const m = json(join(RC, "manifest.json"));
    const key = json(join(RC, m.verifier_key.file));
    const biz = "pro-se";
    const real = async (kind) => {
      const entry = m.businesses[biz].receipts[kind];
      const outcome = await reverifyReceipt(json(join(RC, biz, entry.file)), json(join(RC, biz, entry.payload)), key.demo_public_key_hex);
      return { className: outcome.verdict === "VERIFIED_VALID" && outcome.gate_status === "PASS" ? "is-pass" : "is-fail", textContent: outcome.verdict };
    };
    const gate = deferred();
    const out = fakeOut();
    const run = createCardRunner(out, async (kind) => { if (kind === "pass") await gate.promise; return real(kind); }, "verifying");
    const slowPass = run("pass");
    const sig = await run("tampered_sig");
    assert.equal(sig.applied, true);
    assert.equal(out.textContent, "SIGNATURE_INVALID");
    gate.resolve();
    assert.equal((await slowPass).applied, false);
    assert.equal(out.textContent, "SIGNATURE_INVALID");
    assert.equal(out.className, "is-fail");
  }
});
