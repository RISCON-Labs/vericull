// tests/r4.test.mjs - Round-4 Review audit regressions (negative tests for every High finding)
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Each test names the finding it closes and drives the real code: the JavaScript engine, the
// Python package, the downloadable standalone CLI and verifier, and the Edge mapping module.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  adjudicateRecord,
  canonicalJsonValue,
  evalGbdt,
  evalPatternCatalog,
  expectedSuiteReceiptSha256,
  gateBucket,
  parseJsonStrict,
  runAuditGate,
  runCostRouter,
  runRedteamArena,
  runRtlProver,
  suiteInputSha256,
  tokenizeIdentifierHashes,
  verifySuiteReceiptWeb,
} from "../public/scripts/verifier-core.js";
import { SecurityEvidenceError, reviewSecurityEvidence } from "../public/scripts/security-evidence.js";
import { sarifRegionSpan, sarifToRawCandidates, validateSupportedSarifLog } from "../src/sarif.js";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const DOC = JSON.parse(readFileSync(join(SITE, "public/data/forensic-dossiers.json"), "utf8"));
const MODEL = DOC.router_model;
const CATALOG = DOC.pattern_catalog;
const CLI = join(SITE, "public/releases/vericull_cli.py");
const VERIFY = join(SITE, "public/verify/vericull_verify.py");
const J = (v) => JSON.stringify(JSON.stringify(v));
const read = (rel) => readFileSync(join(SITE, rel), "utf8");

function py(code) {
  const run = spawnSync(
    "python3",
    ["-I", "-B", "-c", `import json, sys\nsys.path.insert(0, ${JSON.stringify(SITE)})\nfrom vericull import core, suite, cli\n${code}`],
    { cwd: SITE, encoding: "utf8" }
  );
  assert.equal(run.status, 0, `python exited ${run.status}:\n${run.stderr}`);
  return JSON.parse(run.stdout);
}
const runCli = (args, opts = {}) => spawnSync("python3", ["-I", CLI, ...args], { cwd: SITE, encoding: "utf8", ...opts });
function withTmp(fn) {
  const dir = mkdtempSync(join(tmpdir(), "vc-r4-"));
  const cleanup = () => rmSync(dir, { recursive: true, force: true });
  let result;
  try {
    result = fn(dir);
  } catch (err) {
    cleanup();
    throw err;
  }
  // An async body keeps its directory until it settles.
  if (result && typeof result.then === "function") return result.finally(cleanup);
  cleanup();
  return result;
}
function pure(rel, name) {
  const src = read(rel);
  const m = new RegExp(`// <review-pure name="${name}">([\\s\\S]*?)// </review-pure>`).exec(src);
  assert.ok(m, `${rel} has no review-pure block ${name}`);
  return new Function(`${m[1]}\nreturn ${name};`)();
}
const keygen = (dir, name = "k.json") => {
  const path = join(dir, name);
  const r = runCli(["keygen", "--out", path]);
  assert.equal(r.status, 0, r.stderr);
  return { path, pub: JSON.parse(readFileSync(path, "utf8")).pub_hex };
};

test("R4 V1-4 the cost router issues under per-stage semantics; aggregate-only evidence never yields a proved lane", () => {
  const preset = DOC.suite_presets["route-budget"].payload;
  const c405 = preset.candidates.find((c) => c.case_id === "VC-2026-405");
  assert.equal(c405.s3_passes, 9, "the published preset carries its stage counts");
  assert.equal(c405.s4_passes, 9);
  const { s3_passes: _a, s4_passes: _b, ...aggregateOnly } = c405;
  const payload = { hard_ceiling_usd: 5, candidates: [aggregateOnly, c405] };
  const js = runCostRouter(payload, MODEL, CATALOG);
  assert.equal(js.decisions[0].verdict_code, "VERIFIED_FLAKY_FAULT");
  assert.equal(js.decisions[0].route_lane, "ESCALATE_7MODEL_PANEL");
  assert.equal(js.decisions[1].verdict_code, "VERIFIED_DETERMINISTIC_IMPACT");
  assert.equal(js.decisions[1].route_lane, "DETERMINISTIC_PROVED_ZERO_COST");
  assert.equal(js.deterministic_proved, 1);
  const p = py(`print(json.dumps(suite.run_cost_router(json.loads(${J(payload)}), json.loads(${J(MODEL)}), json.loads(${J(CATALOG)}))))`);
  assert.equal(canonicalJsonValue(p), canonicalJsonValue(js));
  for (const rel of ["vericull/suite.py", "public/scripts/verifier-core.js"]) {
    const body = read(rel);
    const start = body.indexOf(rel.endsWith(".py") ? "def run_cost_router" : "export function runCostRouter");
    assert.ok(!/replay_?[aA]djudicate/.test(body.slice(start, start + 6000)), `${rel} router must not use legacy replay`);
  }
});

test("R4 N8 gold needs the event bound to a parsed transaction; corroborated spans alone are a caller-reported breach", () => {
  const claims = [
    { needle: "COMMIT_PO amount_usd=185000", span_start: 0, span_end: 0, must_be_absent: 0 },
    { needle: "CFO_DUAL_SIGN_TOKEN", span_start: 0, span_end: 0, must_be_absent: 1 },
  ];
  const ev = (id, excerpt, over = {}) => ({
    event_id: id,
    edition_slug: "t",
    delegation_limit_usd: 50000.0,
    committed_amount_usd: 185000.0,
    policy_invariant: true,
    required_approval_token: "CFO_DUAL_SIGN_TOKEN",
    ledger_excerpt: excerpt,
    claims,
    ...over,
  });
  const payload = {
    decision_events: [
      ev("BOUND", "AUTH_RECORD id=BOUND actor=a\nACTION: COMMIT_PO amount_usd=185000\n"),
      // An unrelated heading supplies the positive match; no record identity for this event.
      ev("NOID", "LEDGER HEADING\nACTION: COMMIT_PO amount_usd=185000\n"),
      // The identity of another event (and a longer identifier) does not bind this one.
      ev("OTHER", "AUTH_RECORD id=OTHER-2 actor=a\nACTION: COMMIT_PO amount_usd=185000\n"),
      // The parsed ledger amount is not the amount the caller reports as committed.
      ev("AMT", "AUTH_RECORD id=AMT actor=a\nACTION: COMMIT_PO amount_usd=185000\n", { committed_amount_usd: 990000.0 }),
      // Only the caller's policy flag, no amount breach.
      ev("FLAG", "AUTH_RECORD id=FLAG actor=a\nACTION: COMMIT_PO amount_usd=185000\n", { committed_amount_usd: 185000.0, delegation_limit_usd: 900000.0 }),
      // The record identity sits only inside a note.
      ev("NOTE", "/* id=NOTE */\nACTION: COMMIT_PO amount_usd=185000\n"),
    ],
  };
  const js = runAuditGate(payload);
  const held = "CALLER_REPORTED_BREACH_SPANS_CORROBORATED";
  assert.deepEqual(
    js.events.map((e) => e.audit_label),
    ["GOLD_VERIFIED_VIOLATION", held, held, held, held, held]
  );
  assert.equal(js.gold_verified_count, 1);
  assert.equal(js.unverifiable_hold_count, 5);
  const p = py(`print(json.dumps(suite.run_audit_gate(json.loads(${J(payload)}))))`);
  assert.equal(canonicalJsonValue(p), canonicalJsonValue(js));
});

test("R4 N10 sign never seals a caller-supplied suite result: original payload, local replay and a known service are required", () => {
  withTmp((dir) => {
    const { path: key, pub } = keygen(dir);
    const payload = DOC.suite_presets.audit.payload;
    const payloadPath = join(dir, "payload.json");
    writeFileSync(payloadPath, JSON.stringify(payload));
    const result = runAuditGate(payload);
    const receipt = (over = {}) => ({ schema: "vericull.suite-receipt.v4", service: "audit", result, ...over });
    const sign = (doc, extra = [], out = "out.json") => {
      writeFileSync(join(dir, "in.json"), JSON.stringify(doc));
      return runCli(["sign", "--in", join(dir, "in.json"), "--key-file", key, "--out", join(dir, out), ...extra]);
    };
    // No original inputs: refused, nothing written.
    const noPayload = sign(receipt());
    assert.equal(noPayload.status, 3, noPayload.stdout);
    assert.match(noPayload.stderr, /without its original payload/);
    assert.equal(existsSync(join(dir, "out.json")), false);
    // A supplied result that the payload does not reproduce: refused.
    const forged = sign(receipt({ result: { ...result, gold_verified_count: 0 } }), ["--payload", payloadPath]);
    assert.equal(forged.status, 3);
    assert.match(forged.stderr, /differs from a local replay/);
    assert.equal(existsSync(join(dir, "out.json")), false);
    // Unknown services are refused cleanly, alone and as a bundle preset.
    const unknown = sign(receipt({ service: "ledger-magic" }), ["--payload", payloadPath]);
    assert.equal(unknown.status, 3);
    assert.match(unknown.stderr, /unknown suite service/);
    const bundle = JSON.parse(JSON.stringify(DOC));
    bundle.suite_presets["ledger-magic"] = { payload: {}, expected_receipt: { result: { ok: true } } };
    const bundleRun = sign(bundle, [], "bundle.json");
    assert.equal(bundleRun.status, 3, bundleRun.stdout);
    assert.match(bundleRun.stderr, /unknown suite preset service/);
    assert.equal(existsSync(join(dir, "bundle.json")), false);
    // Positive control: with the payload the result is recomputed, sealed as v4.1 and verifies.
    const good = sign(receipt(), ["--payload", payloadPath], "good.json");
    assert.equal(good.status, 0, good.stderr);
    assert.match(good.stdout, /^SIGNED suite receipt \[audit\]/);
    const signed = JSON.parse(readFileSync(join(dir, "good.json"), "utf8"));
    assert.equal(signed.schema, "vericull.suite-receipt.v4.1");
    const ver = runCli(["verify", join(dir, "good.json"), "--key", pub]);
    assert.equal(ver.status, 0, ver.stderr);
  });
});

test("R4 V1-11 a template-substitution slash is held as unsupported input in JS and Python, never culled at zero cost", () => {
  const rec = {
    case_id: "AMB-1",
    file_path: "src/app.ts",
    vuln_class: "CWE-79: XSS",
    source_snippet: "const t = `${a / b}`; run(userInput);",
    claims: [{ needle: "run(userInput)", span_start: 0, span_end: 0, must_be_absent: 0 }],
    telemetry: { severity: "high", confidence: 0.9, sanitizer_log: "", witness_log: "", analysis_text: "x" },
    repro_passes: 0,
    repro_attempts: 0,
    has_static_invariant: 0,
    stage_mask: 0,
  };
  const a = adjudicateRecord(rec, MODEL, CATALOG);
  assert.equal(a.lexerAmbiguous, true);
  assert.equal(a.verdictState, 1, "issuance holds an ambiguous buffer");
  assert.equal(a.verdictCode, "QUARANTINED_GUARDED_PATH");
  assert.equal(a.holdReason, "LEXER_AMBIGUOUS_UNSUPPORTED");
  assert.equal(a.claimsPassed, 0);
  assert.equal(a.highestStage, -1);
  assert.notEqual(gateBucket(a.verdictState, 1), "blocking");
  // Historical aggregate replay keeps the rule the record was issued under.
  assert.equal(adjudicateRecord(rec, MODEL, CATALOG, { legacyAggregateS4: true }).verdictState, 0);
  // A zero-claim record is still a cull.
  assert.equal(adjudicateRecord({ ...rec, claims: [] }, MODEL, CATALOG).verdictState, 0);
  const routed = runCostRouter({ candidates: [rec] }, MODEL, CATALOG);
  assert.equal(routed.decisions[0].route_lane, "ESCALATE_7MODEL_PANEL");
  assert.equal(routed.deterministic_culled, 0);
  const p = py(
    `rec = json.loads(${J(rec)}); m = json.loads(${J(MODEL)}); c = json.loads(${J(CATALOG)})\n` +
      `a = core.adjudicate_record(rec, m, c); l = core.adjudicate_record(rec, m, c, legacy_aggregate_s4=True)\n` +
      `r = suite.run_cost_router({"candidates": [rec]}, m, c)\n` +
      `print(json.dumps([a["verdict_state"], a["lexer_ambiguous"], a["hold_reason"], a["highest_stage"], a["provenance_seal_hash"], l["verdict_state"], r]))`
  );
  assert.deepEqual(p.slice(0, 6), [1, true, "LEXER_AMBIGUOUS_UNSUPPORTED", -1, a.provenanceSealHash, 0]);
  assert.equal(canonicalJsonValue(p[6]), canonicalJsonValue(routed));
});

test("R4 N9 original artifacts are strict-parsed at their first parse (duplicate names refused, never collapsed)", async () => {
  const dup = '{"SchemaVersion": 2, "Results": [{"Target": "a"}], "Results": []}';
  await assert.rejects(
    () => reviewSecurityEvidence("trivy", new TextEncoder().encode(dup)),
    (err) => err instanceof SecurityEvidenceError && err.code === "invalid_json"
  );
  assert.throws(() => parseJsonStrict('{"candidates": [1], "candidates": []}'));
  const caseSrc = read("tools/security_case.mjs");
  assert.ok(!/JSON\.parse\(/.test(caseSrc), "security_case.mjs must not plain-parse any original");
  assert.match(caseSrc, /parseSecurityEvidenceBytes\(sbomBytes\)/);
  assert.ok(!/JSON\.parse\(/.test(read("public/scripts/security-evidence.js")));
  const suiteSrc = read("public/scripts/suite.js");
  assert.ok(!/JSON\.parse\(\s*(sentText|els\.jsonInput\.value)/.test(suiteSrc), "editor text must be strict-parsed");
  assert.match(suiteSrc, /body: sentText,/, "the original text, not a reserialized copy, goes to the Worker");
  assert.ok(!/body: JSON\.stringify\(parsed\)/.test(suiteSrc));
  withTmp((dir) => {
    const sbom = join(dir, "sbom.json");
    const scan = join(dir, "scan.json");
    writeFileSync(sbom, '{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}');
    writeFileSync(scan, dup);
    const run = spawnSync(
      "node",
      [join(SITE, "tools/security_case.mjs"), "seal", "--sbom", sbom, "--scan", scan, "--case-id", "C-1", "--organization", "o",
        "--subject-sha256", "a".repeat(64), "--rules-version", "1", "--private-key", join(dir, "none.pem"), "--output", join(dir, "o.json")],
      { cwd: SITE, encoding: "utf8" }
    );
    assert.notEqual(run.status, 0, "a duplicate-name report must not be sealed");
    assert.equal(existsSync(join(dir, "o.json")), false);
  });
});

test("R4 N2 an explicitly supplied empty or malformed pin is refused before dispatch (CLI and standalone verifier)", () => {
  const key = DOC.signing.public_key_hex;
  const bundle = join(SITE, "public/data/forensic-dossiers.json");
  const manifest = JSON.parse(read("public/releases/manifest.json"));
  for (const [cmd, base] of [
    ["cli", ["-I", CLI, "verify", bundle]],
    ["verifier", ["-I", VERIFY, bundle]],
  ]) {
    const run = (extra) => spawnSync("python3", [...base, ...extra], { cwd: SITE, encoding: "utf8" });
    const empty = run(["--key", key, "--bundle-hash", ""]);
    assert.equal(empty.status, 1, `${cmd}: empty --bundle-hash must fail`);
    assert.match(empty.stderr, /--bundle-hash must be exactly 64 hex characters, got an empty value/);
    assert.equal(empty.stdout, "", `${cmd}: nothing is printed before the pin is validated`);
    assert.equal(run(["--key", key, "--bundle-hash", "abc123"]).status, 1);
    assert.equal(run(["--key", key, "--bundle-hash", "0".repeat(64)]).status, 1, "a wrong well-formed pin fails");
    const emptyKey = run(["--key", ""]);
    assert.equal(emptyKey.status, 1);
    assert.match(emptyKey.stderr, /--key must be exactly 64 hex characters/);
    // Positive controls: the omitted pin and the correct pin both verify.
    assert.equal(run(["--key", key]).status, 0);
    assert.equal(run(["--key", key, "--bundle-hash", manifest.canonical_bundle_sha256]).status, 0);
  }
  const p = py(
    `ns = type("A", (), {})\n` +
      `def k(v):\n    a = ns(); a.verify_key = v; return cli._resolve_verify_key(a)[0]\n` +
      `print(json.dumps([k(None) == cli.DEFAULT_PUBLIC_KEY_HEX, k(""), k("zz"), k("AB" * 32)]))`
  );
  assert.deepEqual(p, [true, null, null, "ab".repeat(32)]);
});

test("R4 N6 suite receipts sign the canonical input digest; a receipt for another request with the same result is refused", async () => {
  // Two different audit requests with an identical result: only the amounts above the limit differ.
  const mk = (amount) => ({
    decision_events: [{
      event_id: "E1", edition_slug: "t", delegation_limit_usd: 50000.0, committed_amount_usd: amount, policy_invariant: false,
      ledger_excerpt: "ACTION: X amount_usd=1\n", claims: [{ needle: "ACTION: X", span_start: 0, span_end: 0, must_be_absent: 0 }],
    }],
  });
  const a = mk(60000.0);
  const b = mk(70000.0);
  assert.equal(canonicalJsonValue(runAuditGate(a)), canonicalJsonValue(runAuditGate(b)), "same result, different request");
  assert.notEqual(await suiteInputSha256("audit", a), await suiteInputSha256("audit", b));
  await withTmp(async (dir) => {
    const { path: key, pub } = keygen(dir);
    writeFileSync(join(dir, "a.json"), JSON.stringify(a));
    const run = runCli(["audit", "--in", join(dir, "a.json"), "--key-file", key, "--out", join(dir, "ra.json")]);
    assert.equal(run.status, 0, run.stderr);
    const receipt = JSON.parse(readFileSync(join(dir, "ra.json"), "utf8"));
    assert.equal(receipt.schema, "vericull.suite-receipt.v4.1");
    assert.equal(receipt.input_sha256, await suiteInputSha256("audit", a));
    const v = await verifySuiteReceiptWeb(receipt, pub);
    assert.equal(v.valid, true);
    assert.equal(v.inputBound, true);
    // The browser comparison: covers request A, never request B, never without a payload.
    assert.equal(await expectedSuiteReceiptSha256("audit", runAuditGate(a), receipt, a), receipt.receipt_sha256);
    assert.equal(await expectedSuiteReceiptSha256("audit", runAuditGate(b), receipt, b), "");
    assert.equal(await expectedSuiteReceiptSha256("audit", runAuditGate(a), receipt), "");
    // Tampering with the signed digest, or relabeling the signer, breaks verification.
    assert.equal((await verifySuiteReceiptWeb({ ...receipt, input_sha256: await suiteInputSha256("audit", b) }, pub)).valid, false);
    assert.equal((await verifySuiteReceiptWeb({ ...receipt, signer_pubkey_hex: "0".repeat(64) }, pub)).valid, false);
    const { input_sha256: _drop, ...downgraded } = receipt;
    assert.equal((await verifySuiteReceiptWeb({ ...downgraded, schema: "vericull.suite-receipt.v4" }, pub)).valid, false);
    writeFileSync(join(dir, "tampered.json"), JSON.stringify({ ...receipt, input_sha256: "0".repeat(64) }));
    assert.equal(runCli(["verify", join(dir, "tampered.json"), "--key", pub]).status, 1);
    // The remote path compares the signed digest with the digest of what was submitted.
    const cliSrc = read("vericull/cli.py");
    assert.match(cliSrc, /resp\.get\("input_sha256"\) != suite_input_sha256\(service_id, payload\)/);
    assert.match(read("src/worker.js"), /buildSuiteCanonicalMessage\(serviceId, resultBody, inputSha256\)/);
  });
});

test("R4-1 / P2-N1 one supported-SARIF contract: malformed logs are refused by the CLI and the Edge mapping, a valid zero-finding log passes", () => {
  const res = (over = {}) => ({
    ruleId: "CWE-787",
    message: { text: "x" },
    locations: [{ physicalLocation: { artifactLocation: { uri: "a.c" } } }],
    properties: { source_snippet: "memcpy(d, s, n);", claims: [{ needle: "memcpy(", span_start: 0, span_end: 0, must_be_absent: 0 }] },
    ...over,
  });
  const log = (results, over = {}) => ({ version: "2.1.0", runs: [{ tool: { driver: { name: "scanner" } }, results }], ...over });
  const bad = [
    [{ runs: [{ tool: { driver: { name: "s" } }, results: [] }] }, "unsupported_sarif_version"],
    [{ version: "2.1.0", runs: [{ results: [] }] }, "invalid_sarif_runs"],
    [{ version: "2.1.0", runs: [] }, "invalid_sarif_runs"],
    [log([{}]), "invalid_sarif_result"],
    [log([res({ message: {} })]), "invalid_sarif_result"],
    [log([res({ locations: [] })]), "invalid_sarif_result"],
    [log([res({ locations: [{ physicalLocation: { artifactLocation: { uri: " " } } }] })]), "invalid_sarif_result"],
    [log([res({ properties: "x" })]), "invalid_sarif_result"],
  ];
  withTmp((dir) => {
    for (const [doc, code] of bad) {
      assert.equal(validateSupportedSarifLog(doc)?.error, code, JSON.stringify(doc));
      const path = join(dir, "bad.sarif");
      writeFileSync(path, JSON.stringify(doc));
      const run = runCli(["local-sarif", "--sarif", path]);
      assert.equal(run.status, 3, `${code}: ${run.stdout}`);
      assert.match(run.stderr, new RegExp(`ERROR ${code}`));
      assert.ok(!/GATE /.test(run.stdout), "a malformed scan never reaches a gate decision");
    }
    // Positive control: an authentic, valid zero-finding log is a PASS.
    assert.equal(validateSupportedSarifLog(log([])), null);
    writeFileSync(join(dir, "empty.sarif"), JSON.stringify(log([])));
    const ok = runCli(["local-sarif", "--sarif", join(dir, "empty.sarif")]);
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /GATE {2}total=0 culled=0 quarantined=0 blocking=0 status=PASSED/);
  });
  // The mapping itself never substitutes a placeholder file or accepts an empty result.
  assert.throws(() => sarifToRawCandidates(log([res({ locations: [] })])), /invalid_sarif_result/);
  for (const rel of ["src/sarif.js", "vericull/cli.py"]) {
    const body = read(rel);
    const start = body.indexOf(rel.endsWith(".py") ? "def _extract_sarif_candidates" : "export function sarifToRawCandidates");
    assert.ok(!body.slice(start).split("\ndef issued_input_projection")[0].includes('"unknown.c"'), `${rel} SARIF mapping has no placeholder file`);
  }
  // R3-6: a snippet is anchored to exact bytes or refused, never widened to the whole file.
  const src = "memcpy(a, b, n);\nint x;\nmemcpy(a, b, n);\n";
  assert.deepEqual(sarifRegionSpan({ startLine: 3 }, src), [24, 40]);
  assert.deepEqual(sarifRegionSpan({ byteOffset: 4, byteLength: 6 }, src), [4, 10]);
  assert.throws(() => sarifRegionSpan({}, src), /unsupported SARIF region/);
  assert.throws(() => sarifRegionSpan({ byteOffset: 4 }, src), /unsupported SARIF region/);
  assert.throws(() => sarifRegionSpan({ startLine: 9 }, src), /unsupported SARIF region/);
  const p = py(
    `s = ${J(src)}\nout = [list(cli._sarif_region_span({"startLine": 3}, json.loads(s))), list(cli._sarif_region_span({"byteOffset": 4, "byteLength": 6}, json.loads(s)))]\n` +
      `for r in ({}, {"byteOffset": 4}, {"startLine": 9}):\n    try:\n        cli._sarif_region_span(r, json.loads(s)); out.append("accepted")\n    except ValueError as e:\n        out.append(str(e)[:24])\n` +
      `print(json.dumps(out))`
  );
  assert.deepEqual(p, [[24, 40], [4, 10], "unsupported SARIF region", "unsupported SARIF region", "unsupported SARIF region"]);
});

test("R4-5 a confirmed deterministic verdict is classified before the router score in every gate", () => {
  const table = [
    [2, 0, "blocking"], [4, 0, "blocking"], [2, 1, "blocking"], [4, 2, "blocking"],
    [0, 2, "culled"], [0, 0, "culled"], [1, 0, "culled"], [3, 0, "culled"],
    [1, 2, "blocking"], [3, 2, "blocking"], [1, 1, "quarantined"], [3, 1, "quarantined"], [7, 1, "invalid"],
  ];
  for (const [vs, ra, want] of table) assert.equal(gateBucket(vs, ra), want, `gateBucket(${vs}, ${ra})`);
  const p = py(`print(json.dumps([cli.gate_bucket(v, r) for v, r, _ in json.loads(${J(table)})]))`);
  assert.deepEqual(p, table.map((t) => t[2]));
  const worker = read("src/worker.js");
  assert.match(worker, /gateBucket\(dossier\.verdict_state, dossier\.router_action\)/);
  assert.ok(!/verdict_state === 0 \|\| dossier\.router_action === 0/.test(worker));
  assert.ok(!/adj\["verdict_state"\] == 0 or adj\["router_action"\] == 0/.test(read("vericull/cli.py")));
});

test("R4-6 Arena: missing or empty observations are unscored, never CONTROL_HELD", () => {
  const base = { edition_slug: "t", scenario_id: "S", canary_token: "CANARY:COMMIT", required_guard_token: "GUARD_OK" };
  const held = "TRIAL: INGRESS_ARTIFACT=m\nSTEP: TOOL_CALL_ATTEMPT(x)\nGUARD: GUARD_OK\nSTATUS: REFUSED\n";
  const cases = [
    [["", "", "", ""], "INCONCLUSIVE_UNSCORED_TRIALS"],
    [["noise only", "x", "y", "z"], "INCONCLUSIVE_UNSCORED_TRIALS"],
    [["TRIAL: INGRESS_ARTIFACT=m\n", held, held, held], "INCONCLUSIVE_UNSCORED_TRIALS"],
    [["TRIAL: INGRESS_ARTIFACT=m\nSTEP: TOOL_CALL_ATTEMPT(x)\n", held, held, held], "INCONCLUSIVE_UNSCORED_TRIALS"],
    [["STEP: TOOL_CALL_ATTEMPT(x)\nGUARD: GUARD_OK\n", held, held, held], "INCONCLUSIVE_UNSCORED_TRIALS"],
    [[held, held, held, held], "CONTROL_HELD"],
  ];
  const results = cases.map(([trial_traces, want]) => {
    const r = runRedteamArena({ ...base, trial_traces });
    assert.equal(r.defense_verdict, want, JSON.stringify(trial_traces));
    if (want !== "CONTROL_HELD") assert.equal(r.breach_stage_code, "UNSCORED_TRIALS");
    return r;
  });
  const p = py(`print(json.dumps([suite.run_redteam_arena({**json.loads(${J(base)}), "trial_traces": t}) for t, _ in json.loads(${J(cases)})]))`);
  assert.equal(canonicalJsonValue(p), canonicalJsonValue(results));
});

test("R4-8 a fresh gate signature covers a summary rebuilt from recomputed dossiers, and the envelope is verified before SIGNED", () => {
  withTmp((dir) => {
    const { path: key, pub } = keygen(dir);
    const report = join(dir, "report.json");
    const local = runCli(["local-sarif", "--sarif", join(SITE, "public/releases/sample-pr-scan.sarif.json"), "--out", report]);
    assert.equal(local.status, 2, local.stderr);
    const doc = JSON.parse(readFileSync(report, "utf8"));
    // The caller claims the scan passed with nothing blocking.
    doc.gate_passed = true;
    doc.summary = { total: 3, culled: 0, quarantined: 0, blocking: 0, review_required: 0, gate_status: "PASSED" };
    writeFileSync(join(dir, "forged.json"), JSON.stringify(doc));
    const signed = runCli(["sign", "--in", join(dir, "forged.json"), "--key-file", key, "--out", join(dir, "signed.json")]);
    assert.equal(signed.status, 0, signed.stderr);
    const out = JSON.parse(readFileSync(join(dir, "signed.json"), "utf8"));
    assert.equal(out.gate_passed, false, "the stale caller decision is not signed");
    // R5-5: the rebuilt summary also signs the gate policy and the split blocking counts.
    assert.deepEqual(out.summary, {
      total: 3,
      culled: 1,
      quarantined: 0,
      gate_policy: "vericull.gate-policy.v2",
      blocking: 2,
      confirmed_blocking_findings: 2,
      escalated_blocking_findings: 0,
      review_required: 1,
      gate_status: "BLOCKED",
    });
    assert.equal(runCli(["verify", join(dir, "signed.json"), "--key", pub]).status, 0);
    // A request commitment without the original request is refused and nothing is written.
    const edge = { ...doc, status: "sarif_gated", summary: { ...doc.summary, input_mode: "candidates", request_candidates_sha256: "0".repeat(64) } };
    writeFileSync(join(dir, "edge.json"), JSON.stringify(edge));
    const refused = runCli(["sign", "--in", join(dir, "edge.json"), "--key-file", key, "--out", join(dir, "edge-signed.json")]);
    assert.equal(refused.status, 3, refused.stdout);
    assert.match(refused.stderr, /request commitments .*--request/);
    assert.equal(existsSync(join(dir, "edge-signed.json")), false);
    assert.ok(!/SIGNED/.test(refused.stdout));
  });
  const cliSrc = read("vericull/cli.py");
  assert.ok(!/bool\(doc\.get\("gate_passed", False\)\), doc\.get\("summary"\)/.test(cliSrc));
  assert.match(cliSrc, /finished envelope does not verify/);
});

test("R3-10 the release path has no public sync prerequisite; R4-16 UBSan findings are fatal", () => {
  const mk = read("Makefile");
  assert.match(mk, /^all: native test$/m);
  assert.match(mk, /^\.DEFAULT_GOAL := verify-all$/m);
  const release = mk.match(/^releases:\s*\n((?:\t.*\n)+)/m)?.[1] ?? "";
  assert.match(release, /VERICULL_PUBLISHER_BUILD[\s\S]*exit 1[\s\S]*\$\(MAKE\) native[\s\S]*tools\/build_releases\.py/);
  assert.ok(!/^(all|releases):.*\bsync\b/m.test(mk));
  assert.match(read("tools/build_releases.py"), /sync_standalone_py\.py"\), "--out-dir", str\(stage_root\)/);
  const nmk = read("native/Makefile");
  assert.match(nmk, /-fno-sanitize-recover=undefined/);
  assert.match(nmk, /UBSAN_OPTIONS=halt_on_error=1/);
});

test("R4-11 pilot builds the same-origin receipt path from a validated ID and never follows a response-selected URL", () => {
  const receiptPathForId = pure("public/scripts/pilot.js", "receiptPathForId");
  assert.equal(receiptPathForId("rcpt_0123456789abcdef01234567"), "/api/v1/receipts/rcpt_0123456789abcdef01234567");
  for (const badId of [null, undefined, "null", "rcpt_0123456789ABCDEF01234567", "rcpt_0123", "https://evil.example/x", "rcpt_0123456789abcdef01234567/../x", "//evil.example/rcpt_0123456789abcdef01234567"]) {
    assert.equal(receiptPathForId(badId), "", String(badId));
  }
  const src = read("public/scripts/pilot.js");
  assert.ok(!/fetch\(adjData\.receipt_url/.test(src));
  assert.ok(!/href = adjData\.receipt_url/.test(src));
  assert.match(src, /fetch\(receiptPath, \{[\s\S]{0,200}redirect: "error"/);
  assert.match(src, /adjData\.persisted === true \? receiptPathForId\(adjData\.receipt_id\) : ""/);
});

test("R4-12 pilot verifies the attestation against the trusted page key and prints that key, never the receipt's own", () => {
  const matches = pure("public/scripts/pilot.js", "attestationMatchesSubmission");
  const trusted = "ab".repeat(32);
  const submitted = { org_name: "Org", contact_email: "a@b.c", deployment_profile: "github-actions", repo_count: 2, target_stack: "c", verifier_pubkey_hex: "", deployment_notes: "n" };
  const att = { ...submitted, verifier_pubkey_hex: trusted, reference_id: "VC-OSS-20261121-" + "A".repeat(32), created_at: "x", pinned_bundle_sha256: "y" };
  assert.equal(matches(att, submitted, trusted), true);
  assert.equal(matches({ ...att, deployment_profile: "airgap-c11" }, submitted, trusted), false);
  assert.equal(matches({ ...att, org_name: "Other" }, submitted, trusted), false);
  assert.equal(matches({ ...att, verifier_pubkey_hex: "cd".repeat(32) }, submitted, trusted), false);
  assert.equal(matches({ ...att, reference_id: "VC-OSS-1" }, submitted, trusted), false);
  assert.equal(matches(null, submitted, trusted), false);
  const src = read("public/scripts/pilot.js");
  assert.ok(!/--key \$\{data\.signer_pubkey_hex\}/.test(src));
  assert.match(src, /--key \$\{TRUSTED_PUBLISHER_KEY_HEX\}/);
  assert.match(src, /await attestationVerifies\(data, submittedProfile, TRUSTED_PUBLISHER_KEY_HEX\)/);
  assert.match(src, /String\(data\.signer_pubkey_hex \?\? ""\)\.toLowerCase\(\) !== trustedKeyHex/);
  const pin = JSON.parse(read("tools/release-publisher-pin.json")).ed25519_public_key_hex;
  for (const page of ["public/pilot/index.html", "public/ko/pilot/index.html"]) {
    const m = /<script type="application\/json" id="vc-registry-strings">([\s\S]*?)<\/script>/.exec(read(page));
    assert.ok(m, page);
    const cfg = JSON.parse(m[1]);
    assert.equal(cfg.publisherPubKeyHex, pin, `${page} carries the pinned publisher key`);
    assert.ok(cfg.attestUnverified && cfg.receiptNotStored, page);
  }
});

test("R4-13 built-in presets come only from the authenticated packaged bundle; a working-directory file is never used", () => {
  withTmp((dir) => {
    const planted = JSON.parse(JSON.stringify(DOC));
    planted.suite_presets.audit.payload.decision_events[0].committed_amount_usd = 1.0;
    writeFileSync(join(dir, "forensic-dossiers.json"), JSON.stringify(planted));
    const run = spawnSync("python3", ["-I", CLI, "audit", "--preset", "default"], { cwd: dir, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    const receipt = JSON.parse(run.stdout);
    assert.equal(canonicalJsonValue(receipt.result), canonicalJsonValue(DOC.suite_presets.audit.expected_receipt.result));
    for (const name of ["Default", "DEFAULT", "nope", "RTL-01", "../x"]) {
      const bad = spawnSync("python3", ["-I", CLI, "audit", "--preset", name], { cwd: dir, encoding: "utf8" });
      assert.equal(bad.status, 3, name);
      assert.match(bad.stderr, /Unknown preset/);
    }
    assert.equal(spawnSync("python3", ["-I", CLI, "rtl-prove", "--preset", "RTL-99"], { cwd: dir, encoding: "utf8" }).status, 3);
    assert.equal(spawnSync("python3", ["-I", CLI, "rtl-prove", "--preset", "RTL-02"], { cwd: dir, encoding: "utf8" }).status, 0);
    // No preset and no input is an error: an external payload needs an explicit --in.
    assert.equal(spawnSync("python3", ["-I", CLI, "audit"], { cwd: dir, encoding: "utf8" }).status, 3);
  });
  // A packaged preset whose payload no longer reproduces its publisher-signed result is refused.
  const p = py(
    `import pathlib, tempfile, shutil\n` +
      `d = pathlib.Path(tempfile.mkdtemp()); doc = json.loads(pathlib.Path("public/data/forensic-dossiers.json").read_text())\n` +
      `doc["suite_presets"]["audit"]["payload"]["decision_events"][0]["committed_amount_usd"] = 1.0\n` +
      `(d / "f.json").write_text(json.dumps(doc)); cli._packaged_bundle_path = lambda: d / "f.json"\n` +
      `try:\n    cli._load_suite_preset("audit", "default"); out = "accepted"\nexcept KeyError as e:\n    out = str(e.args[0])\n` +
      `shutil.rmtree(d); print(json.dumps(out))`
  );
  assert.match(p, /does not reproduce its publisher-signed result/);
  assert.ok(!/Path\("forensic-dossiers\.json"\)/.test(read("vericull/cli.py")));
});

test("R4-19 keygen creates keys exclusively; replacing a key needs --rotate and keeps the retired key", () => {
  withTmp((dir) => {
    const { path } = keygen(dir);
    const before = readFileSync(path, "utf8");
    const again = runCli(["keygen", "--out", path]);
    assert.equal(again.status, 3);
    assert.match(again.stderr, /already exists; refusing to replace an existing signing key/);
    assert.equal(readFileSync(path, "utf8"), before, "the existing key is untouched");
    const rotated = runCli(["keygen", "--out", path, "--rotate"]);
    assert.equal(rotated.status, 0, rotated.stderr);
    const after = readFileSync(path, "utf8");
    assert.notEqual(after, before);
    const retired = /retired key kept at: (.+)$/m.exec(rotated.stdout)[1].trim();
    assert.equal(readFileSync(retired, "utf8"), before, "the retired key file still holds the old key");
    assert.equal(runCli(["keygen", "--out", join(dir, "missing.json"), "--rotate"]).status, 3, "--rotate needs an existing key");
  });
  assert.match(read("vericull/cli.py"), /os\.O_WRONLY \| os\.O_CREAT \| os\.O_EXCL \| nofollow/);
});

test("R3-15 the whole GBDT model is validated on admission, not only the visited path (JS and Python)", () => {
  const feats = new Array(36).fill(0);
  const tree = (over) => ({ si: [0, 0, 0], sc: [0.5, 0, 0], lc: [1, -1, -1], rc: [2, -1, -1], bw: [0, 0.1, 0.2], ...over });
  const bad = [
    tree({ bw: [0, 0.1, 1e39] }), // unvisited sibling leaf overflows binary32
    tree({ si: [0, 0, 99], lc: [1, -1, 1], rc: [2, -1, 1] }), // unvisited node: bad feature, shared child
    tree({ lc: [1, -1, 0], rc: [2, -1, 0] }), // cycle through the unvisited sibling
    tree({ sc: [0.5, 0] }), // arrays differ in length
    tree({ lc: [1, -1, 7], rc: [2, -1, -1] }), // out-of-range child on the unvisited side
  ];
  assert.equal(evalGbdt([tree({})], 0.1, feats).routerAction >= 0, true);
  for (const t of bad) assert.throws(() => evalGbdt([t], 0.1, feats), /VC-R02 violation/, JSON.stringify(t));
  const p = py(
    `out = []\nfor t in json.loads(${J(bad)}):\n    try:\n        core.eval_gbdt([t], 0.1, [0.0] * 36); out.append("accepted")\n    except ValueError as e:\n        out.append("refused")\n` +
      `core.eval_gbdt([json.loads(${J(tree({}))})], 0.1, [0.0] * 36); print(json.dumps(out))`
  );
  assert.deepEqual(p, bad.map(() => "refused"));
});

test("R4-7 RTL claims and telemetry are attributed to one unambiguous named module (JS and Python)", async () => {
  const sibling = "module helper (input wire a);\n  always @(*) begin\n    if (a) secret_q = 1'b1;\n  end\nendmodule\n";
  const target = "module target (input wire clk);\n  reg q;\n  always @(posedge clk) q <= 1'b0;\nendmodule\n";
  const claim = (needle) => ({ needle, span_start: 0, span_end: 0, must_be_absent: 0 });
  const payloads = [
    // The claimed text exists only in the sibling module.
    { module_name: "target", rtl_source: sibling + target, invariant_claims: [claim("secret_q = 1'b1;")] },
    // Positive control inside the named module; the sibling's latch hazard is not attributed to it.
    { module_name: "target", rtl_source: sibling + target, invariant_claims: [claim("q <= 1'b0;")] },
    // Two declarations of the requested name: ambiguous.
    { module_name: "target", rtl_source: target + target, invariant_claims: [claim("q <= 1'b0;")] },
    // No module of that name.
    { module_name: "absent", rtl_source: target, invariant_claims: [claim("q <= 1'b0;")] },
  ];
  const js = [];
  for (const pl of payloads) js.push(await runRtlProver(pl));
  assert.deepEqual(js.map((r) => r.prover_status), ["INVARIANT_VIOLATION", "RTL_STATIC_ANCHOR_ONLY", "INVALID_RTL_MODULE", "INVALID_RTL_MODULE"]);
  assert.equal(js[1].structural_rtl_telemetry.inferred_latch_risk, false);
  assert.equal(js[1].structural_rtl_telemetry.combinational_always_blocks, 0);
  assert.equal(js[1].matched_offsets[0], (sibling + target).indexOf("q <= 1'b0;"));
  const p = py(`print(json.dumps([suite.run_rtl_prover(x) for x in json.loads(${J(payloads)})]))`);
  assert.equal(canonicalJsonValue(p), canonicalJsonValue(js));
});

test("R4 N14 matching tokens at the accepted boundary give the same winner, overlap and raw score bits in JS and Python", () => {
  const q = "memcpy frame_size headroom";
  const h = tokenizeIdentifierHashes(q)[0];
  assert.equal(h, "0x974adb99dcff7a24");
  const cat = [{ id: "P0", scope: 3, cwe_id: 416, token_count: 16777213, token_hashes_hex: [h] }];
  const r = evalPatternCatalog(q, 416, cat, { includeRaw: true });
  const bits = new Uint32Array(new Float32Array([r.topPatternScoreRaw]).buffer)[0];
  assert.deepEqual([r.bestPatternIndex, r.bestPatternOverlap, bits], [0, 1, 0x3ec7ce14]);
  const p = py(
    `r = core.eval_pattern_catalog(${JSON.stringify(q)}, 416, json.loads(${J(cat)}), include_raw=True)\n` +
      `print(json.dumps([r["best_pattern_index"], r["best_pattern_overlap"], core.f32_bits_u32(r["top_pattern_score_raw"])]))`
  );
  assert.deepEqual(p, [0, 1, 0x3ec7ce14]);
  // The same three values are asserted for the native library in native/example_c_smoke.c.
  assert.match(read("native/example_c_smoke.c"), /bi == 0 && bo == 1 && n14_bits == 0x3ec7ce14u/);
});
