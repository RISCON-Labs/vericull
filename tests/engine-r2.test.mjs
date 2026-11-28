// tests/engine-r2.test.mjs - Round-2 engine regressions (contracts C1-C5) for vericull/core.py,
// vericull/suite.py and public/scripts/verifier-core.js. Every check runs in both runtimes and
// compares the answers.
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors

import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign as edSign } from "node:crypto";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  ADJUDICATION_SEMANTICS_V2,
  LEGACY_SARIF_GATE_RECEIPT_SCHEMA,
  SARIF_GATE_RECEIPT_SCHEMA,
  VERICULL_LANG_TS_JS,
  adjudicateRecord,
  adjudicationInputProjection,
  adjudicationInputsSha256,
  buildBundleMessage,
  buildCanonicalRecordString,
  buildSarifGateCanonicalMessage,
  buildSuiteCanonicalMessage,
  canonicalJsonValue,
  evalPatternCatalog,
  parseJsonStrict,
  replayAdjudicateRecord,
  runAuditGate,
  suiteInputSha256,
  runCostRouter,
  sarifGateStatus,
  sarifRequestSha256,
  sha256Hex,
  sweepNeedlesAhoCorasick,
  validatePatternCatalog,
  verifyFullBundle,
  verifySingleDossierWeb,
} from "../public/scripts/verifier-core.js";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const DOSSIERS_PATH = join(SITE, "public/data/forensic-dossiers.json");
const bundle = JSON.parse(readFileSync(DOSSIERS_PATH, "utf8"));
const manifest = JSON.parse(readFileSync(join(SITE, "public/releases/manifest.json"), "utf8"));
const MODEL = bundle.router_model;
const CATALOG = bundle.pattern_catalog;

// Python helper: `python3 -I` with the repo on sys.path; the snippet prints one JSON value.
function py(code, extraEnv = {}) {
  const prelude =
    `import sys, json\nsys.path.insert(0, ${JSON.stringify(SITE)})\n` +
    `from vericull import core, suite\n` +
    `DOC = json.load(open(${JSON.stringify(DOSSIERS_PATH)}, encoding="utf-8"))\n`;
  const res = spawnSync("python3", ["-I", "-B", "-c", prelude + code], {
    cwd: SITE,
    encoding: "utf8",
    env: { ...process.env, ...extraEnv },
  });
  assert.equal(res.status, 0, `python exited ${res.status}:\n${res.stderr}\n${res.stdout}`);
  return JSON.parse(res.stdout);
}

// A JSON value as a Python expression (JSON true/false/null are not Python literals).
const J = (v) => `json.loads(${JSON.stringify(JSON.stringify(v))})`;

function jsErr(fn) {
  try {
    fn();
    return null;
  } catch (err) {
    return String(err?.message || err);
  }
}

function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return { privateKey, pubHex: publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex") };
}
const signHex = (key, msg) => edSign(null, Buffer.from(msg, "utf8"), key.privateKey).toString("hex");

const BASE_REC = {
  case_id: "R2-V1-4",
  file_path: "uaf.c",
  vuln_class: "CWE-416",
  source_snippet: "void bug(void *p) {\n    kfree(p);\n    use_after(p);\n}\n",
  claims: [{ needle: "kfree(p);", span_start: 0, span_end: 0, must_be_absent: 0 }],
  repro_passes: 4,
  repro_attempts: 4,
  stage_mask: 0x1f,
  has_static_invariant: 0,
  telemetry: { severity: "critical", confidence: 0.9, sanitizer_log: "", witness_log: "", analysis_text: "" },
};

// Issue one signed dossier the way an issuer does: adjudicate, copy the authoritative fields,
// sign the canonical record.
async function issueDossier(rec, key, opts = {}) {
  const a = adjudicateRecord(rec, MODEL, CATALOG, opts);
  const d = {
    ...rec,
    verdict_state: a.verdictState,
    verdict_code: a.verdictCode,
    router_action: a.routerAction,
    action_code: a.actionCode,
    tp_probability: a.tpProbability,
    highest_stage: a.highestStage,
    stage_code: a.stageCode,
    repro_quorum_met: a.reproQuorumMet,
    claims_total: a.claimsTotal,
    claims_passed: a.claimsPassed,
    failed_claim_index: a.failedClaimIndex,
    matched_offsets: a.matchedOffsets,
    comment_shadow_offsets: a.commentShadowOffsets,
    wilson_ci95: a.wilsonCi95,
    best_pattern_id: a.bestPatternId,
    best_pattern_overlap: a.bestPatternOverlap,
    top_pattern_score: a.topPatternScore,
    sweep_digest_hex: a.sweepDigestHex,
    provenance_seal_hash: a.provenanceSealHash,
    signer_pubkey_hex: key.pubHex,
  };
  const canon = buildCanonicalRecordString(d, null);
  d.record_sha256 = await sha256Hex(canon);
  d.ed25519_signature_hex = signHex(key, canon);
  return { dossier: d, adj: a };
}

// ---------------------------------------------------------------------------
// V1-4 (contract C1)
// ---------------------------------------------------------------------------
test("R2 V1-4 issuance never certifies S3/S4 from aggregate counts; legacy replay is explicit and identical in Python and JS", () => {
  const strict = adjudicateRecord(BASE_REC, MODEL, CATALOG);
  const legacy = adjudicateRecord(BASE_REC, MODEL, CATALOG, { legacyAggregateS4: true });
  assert.equal(strict.highestStage, 2);
  assert.equal(strict.verdictState, 3);
  assert.equal(strict.reproQuorumMet, false);
  assert.equal(strict.flakyCapped, true);
  assert.equal(legacy.highestStage, 4);
  assert.equal(legacy.verdictState, 4);
  // A present S4 count of 4/4 certifies S4 in issuance mode.
  const counted = adjudicateRecord({ ...BASE_REC, s3_passes: 4, s4_passes: 4 }, MODEL, CATALOG);
  assert.equal(counted.highestStage, 4);
  // A v2 record cannot be replayed in legacy mode; any other marker value is refused.
  const v2 = { ...BASE_REC, adjudication_semantics: ADJUDICATION_SEMANTICS_V2 };
  assert.match(jsErr(() => adjudicateRecord(v2, MODEL, CATALOG, { legacyAggregateS4: true })), /legacy aggregate/);
  assert.equal(replayAdjudicateRecord(v2, MODEL, CATALOG).highestStage, 2);
  assert.equal(replayAdjudicateRecord(BASE_REC, MODEL, CATALOG).highestStage, 4);
  for (const bad of ["vericull.stage-evidence.v1", null, 2]) {
    assert.match(jsErr(() => adjudicateRecord({ ...BASE_REC, adjudication_semantics: bad }, MODEL, CATALOG)), /adjudication_semantics/);
  }

  const p = py(`
rec = ${J(BASE_REC)}
s = core.adjudicate_record(rec, DOC["router_model"], DOC["pattern_catalog"])
l = core.adjudicate_record(rec, DOC["router_model"], DOC["pattern_catalog"], legacy_aggregate_s4=True)
c = core.adjudicate_record({**rec, "s3_passes": 4, "s4_passes": 4}, DOC["router_model"], DOC["pattern_catalog"])
v2 = {**rec, "adjudication_semantics": core.ADJUDICATION_SEMANTICS_V2}
errs = []
for bad in ["vericull.stage-evidence.v1", None, 2]:
    try:
        core.adjudicate_record({**rec, "adjudication_semantics": bad}, DOC["router_model"], DOC["pattern_catalog"])
        errs.append(None)
    except ValueError as e:
        errs.append(str(e))
try:
    core.adjudicate_record(v2, DOC["router_model"], DOC["pattern_catalog"], legacy_aggregate_s4=True)
    lerr = None
except ValueError as e:
    lerr = str(e)
print(json.dumps({"s": [s["highest_stage"], s["verdict_state"], s["repro_quorum_met"], s["flaky_capped"], s["provenance_seal_hash"]],
  "l": [l["highest_stage"], l["verdict_state"], l["provenance_seal_hash"]], "c": c["highest_stage"],
  "replay": [core.replay_adjudicate_record(v2, DOC["router_model"], DOC["pattern_catalog"])["highest_stage"],
             core.replay_adjudicate_record(rec, DOC["router_model"], DOC["pattern_catalog"])["highest_stage"]],
  "errs": errs, "lerr": lerr}))
`);
  assert.deepEqual(p.s, [2, 3, false, true, strict.provenanceSealHash]);
  assert.deepEqual(p.l, [4, 4, legacy.provenanceSealHash]);
  assert.equal(p.c, 4);
  assert.deepEqual(p.replay, [2, 4]);
  assert.ok(p.errs.every((e) => /adjudication_semantics/.test(e)));
  assert.match(p.lerr, /legacy aggregate/);
});

test("R2 V1-4 adjudication_semantics is signed when present, legacy canonical bytes are unchanged, production bundle still verifies", async () => {
  // Legacy bytes: every production dossier re-hashes to its signed record_sha256 in both runtimes.
  for (const rec of bundle.dossiers) {
    assert.equal(await sha256Hex(buildCanonicalRecordString(rec)), rec.record_sha256, rec.case_id);
  }
  const res = await verifyFullBundle(bundle, manifest.canonical_bundle_sha256, manifest.ed25519_public_key_hex);
  assert.equal(res.allIntact, true, JSON.stringify(res.results.map((r) => [r.caseId, r.intact, r.error])));
  assert.equal(res.computedBundleSha256, manifest.canonical_bundle_sha256);

  const p = py(`
pub = bytes.fromhex(${J(manifest.ed25519_public_key_hex)})
hashes = []
ok = True
for rec in DOC["dossiers"]:
    adj = core.replay_adjudicate_record(rec, DOC["router_model"], DOC["pattern_catalog"])
    canon = core.build_canonical_record_string(rec)
    ok = ok and canon == core.build_canonical_record_string(rec, adj)
    ok = ok and core.ed25519_verify(pub, canon.encode("utf-8"), bytes.fromhex(rec["ed25519_signature_hex"]))
    hashes.append(__import__("hashlib").sha256(canon.encode("utf-8")).hexdigest())
    ok = ok and hashes[-1] == rec["record_sha256"]
# The production bundle is sealed under the manifest its signing block names (v4.1 since the
# Round-5 regeneration: the signature also covers the model and catalog digests).
trees_sha, cat_sha = core.model_trees_sha256(DOC["router_model"]), core.pattern_catalog_sha256(DOC["pattern_catalog"])
msg = core.build_bundle_message(hashes, DOC["signing"].get("bundle_manifest", core.BUNDLE_MANIFEST_V4), trees_sha, cat_sha)
print(json.dumps({"ok": ok, "bundle": __import__("hashlib").sha256(msg).hexdigest(),
  "bsig": core.ed25519_verify(pub, msg, bytes.fromhex(DOC["signing"]["bundle_signature_hex"]))}))
`);
  assert.deepEqual(p, { ok: true, bundle: manifest.canonical_bundle_sha256, bsig: true });

  // A new v2 record: the marker is inside the signed core, replays strictly, and stripping it
  // breaks the signature.
  const key = newKey();
  const rec = { ...BASE_REC, adjudication_semantics: ADJUDICATION_SEMANTICS_V2 };
  const { dossier } = await issueDossier(rec, key);
  const canon = buildCanonicalRecordString(dossier);
  assert.match(canon, /"adjudication_semantics":"vericull\.stage-evidence\.v2"/);
  assert.equal(dossier.highest_stage, 2);
  assert.equal((await verifySingleDossierWeb(dossier, MODEL, CATALOG, key.pubHex)).intact, true);
  const { adjudication_semantics: _drop, ...stripped } = dossier;
  const sv = await verifySingleDossierWeb(stripped, MODEL, CATALOG, key.pubHex);
  assert.equal(sv.intact, false);
  assert.equal(sv.sigValid, false);
  const pyCanon = py(`print(json.dumps(core.build_canonical_record_string(${J(dossier)})))`);
  assert.equal(pyCanon, canon);
});

// ---------------------------------------------------------------------------
// V1-10
// ---------------------------------------------------------------------------
test("R2 V1-10 production key derivation and signing fail closed without the vetted provider; Python secret arithmetic needs the explicit test-key mode", () => {
  const code = `
seed = bytes(range(32))
out = {}
for name, fn in (("sign", lambda: core.ed25519_sign(seed, b"m")), ("pub", lambda: core.ed25519_pubkey_from_seed(seed)),
                 ("keypair", lambda: core.generate_ed25519_keypair(seed))):
    try:
        fn()
        out[name] = "ACCEPTED"
    except core.SigningProviderError as e:
        out[name] = "refused:" + str(e)[:14]
sig = core.ed25519_sign(seed, b"m", allow_pure_python_secret_ops=True)
pub = core.ed25519_pubkey_from_seed(seed, allow_pure_python_secret_ops=True)
out["test_mode_verifies"] = core.ed25519_verify(pub, b"m", sig)
out["sig"] = sig.hex()
print(json.dumps(out))
`;
  const off = py(code, { VERICULL_PURE_PYTHON_ED25519: "1", VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS: "" });
  assert.deepEqual(
    [off.sign, off.pub, off.keypair],
    ["refused:VC-K01 refused", "refused:VC-K01 refused", "refused:VC-K01 refused"]
  );
  assert.equal(off.test_mode_verifies, true);

  // A provider that raises is never downgraded to the ladder.
  const failing = py(`
class Boom:
    @staticmethod
    def from_private_bytes(b):
        raise RuntimeError("provider down")
core._vetted_ed25519_provider = lambda: Boom
res = []
for fn in (lambda: core.ed25519_sign(bytes(32), b"m"), lambda: core.ed25519_pubkey_from_seed(bytes(32))):
    try:
        fn()
        res.append("ACCEPTED")
    except core.SigningProviderError as e:
        res.append(type(e.__cause__).__name__)
print(json.dumps(res))
`, { VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS: "" });
  assert.deepEqual(failing, ["RuntimeError", "RuntimeError"]);

  // The env test-key mode and the provider (when installed) produce the same RFC 8032 bytes.
  const envMode = py(code, {
    VERICULL_PURE_PYTHON_ED25519: "1",
    VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS: "1",
  });
  assert.equal(envMode.sign, "ACCEPTED");
  assert.equal(envMode.sig, off.sig);
  const provider = py(`
p = core._vetted_ed25519_provider()
print(json.dumps(None if p is None else core.ed25519_sign(bytes(range(32)), b"m").hex()))
`, { VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS: "" });
  if (provider !== null) assert.equal(provider, off.sig);
});

// ---------------------------------------------------------------------------
// V1-11 (contract C2)
// ---------------------------------------------------------------------------
const LEX_CASES = [
  // `//` in a substitution ends at CR, U+2028 and U+2029: the call after it is active code.
  { id: "sub-cr", src: "const s = `${ a // note\rfree(p) }`;", claims: [["free(p)", 0]], want: [1, -1] },
  { id: "sub-ls", src: "const s = `${ a // note\u2028free(p) }`;", claims: [["free(p)", 0]], want: [1, -1] },
  { id: "sub-ps", src: "const s = `${ a // note\u2029free(p) }`;", claims: [["free(p)", 0]], want: [1, -1] },
  // Top-level TS/JS `//` comment ends at CR / U+2028.
  { id: "top-cr", src: "// note\rfree(p);\n", claims: [["free(p)", 0]], want: [1, -1] },
  { id: "top-ls", src: "// note\u2028free(p);\n", claims: [["free(p)", 0]], want: [1, -1] },
  // `\` CR LF and `\` U+2028 are one continuation inside a substitution string, so the call stays
  // inside the string literal.
  { id: "str-crlf", src: 'const s = `${ "a\\\r\nfree(p)" }`;', claims: [["free(p)", 0]], want: [0, 0] },
  { id: "str-ls", src: 'const s = `${ "a\\\u2028free(p)" }`;', claims: [["free(p)", 0]], want: [0, 0] },
  // An unescaped CR ends a top-level TS/JS string like LF does.
  { id: "top-str-cr", src: 'x = "a\rfree(p);', claims: [["free(p)", 0]], want: [1, -1] },
  // A `/` in substitution code makes the buffer ambiguous: positive AND absence claims fail.
  {
    id: "regex-amb",
    src: "const s = `${ /}/.test(x) ? free(p) : 0 }`;",
    claims: [["free(p)", 0], ["system(", 1]],
    want: [0, 0],
    ambiguous: true,
  },
];

test("R2 V1-11 ECMAScript line terminators, escaped continuations and regex ambiguity give identical results in Python and JS", () => {
  const js = {};
  for (const c of LEX_CASES) {
    const claims = c.claims.map(([needle, abs]) => ({ needle, span_start: 0, span_end: 0, must_be_absent: abs }));
    const sw = sweepNeedlesAhoCorasick(c.src, claims, VERICULL_LANG_TS_JS);
    js[c.id] = {
      p: sw.passedCount,
      f: sw.failedIndex,
      m: sw.matchedOffsets,
      d: sw.sweepDigestHex,
      a: sw.lexerAmbiguous,
      ca: sw.claimResults.map((cr) => cr.lexer_ambiguous === true),
    };
    assert.deepEqual([sw.passedCount, sw.failedIndex], c.want, c.id);
    assert.equal(sw.lexerAmbiguous, Boolean(c.ambiguous), c.id);
    if (c.ambiguous) assert.ok(sw.claimResults.every((cr) => cr.lexer_ambiguous === true && !cr.satisfied), c.id);
  }
  const p = py(`
cases = ${J(LEX_CASES)}
out = {}
for c in cases:
    claims = [{"needle": n, "span_start": 0, "span_end": 0, "must_be_absent": a} for n, a in c["claims"]]
    sw = core.sweep_needles_aho_corasick(c["src"], claims, core.VERICULL_LANG_TS_JS)
    out[c["id"]] = {"p": sw["passed_count"], "f": sw["failed_index"], "m": sw["matched_offsets"], "d": sw["sweep_digest_hex"],
                    "a": sw["lexer_ambiguous"], "ca": [cr.get("lexer_ambiguous") is True for cr in sw["claim_results"]]}
print(json.dumps(out))
`);
  assert.deepEqual(p, js);
  // The published dossiers keep their sweeps (no ambiguity, no CR or U+2028 in them).
  for (const rec of bundle.dossiers) {
    const a = replayAdjudicateRecord(rec, MODEL, CATALOG);
    assert.equal(a.sweepDigestHex, rec.sweep_digest_hex, rec.case_id);
  }
});

// ---------------------------------------------------------------------------
// N5
// ---------------------------------------------------------------------------
test("R2 N5 a claim lang_hint never selects the record grammar in Python or JS", () => {
  const src = "int f(void) {\n  // free(p);\n  return 0;\n}\n";
  const hints = ["text", 7, "TEXT", " text "];
  const js = hints.map((h) => {
    const sw = sweepNeedlesAhoCorasick(src, [{ needle: "free(p);", span_start: 0, span_end: 0, must_be_absent: 0, lang_hint: h }]);
    return [sw.passedCount, sw.matchedOffsets[0], sw.commentShadowOffsets[0]];
  });
  for (const r of js) assert.deepEqual(r.slice(0, 2), [0, -1]);
  for (const r of js) assert.ok(r[2] >= 0);
  const p = py(`
src = ${J(src)}
out = []
for h in ${J(hints)} + [7.0]:
    sw = core.sweep_needles_aho_corasick(src, [{"needle": "free(p);", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": h}])
    out.append([sw["passed_count"], sw["matched_offsets"][0], sw["comment_shadow_offsets"][0]])
print(json.dumps(out))
`);
  assert.deepEqual(p, [...js, js[0]]);
});

// ---------------------------------------------------------------------------
// N8
// ---------------------------------------------------------------------------
test("R2 N8 gold violation needs a positive anchor and a meaningful absence span; a reported flag alone is REPORTED_NOT_CORROBORATED", async () => {
  const ev = (over) => ({
    event_id: "E",
    edition_slug: "t",
    delegation_limit_usd: 50000.0,
    committed_amount_usd: 185000.0,
    policy_invariant: true,
    required_approval_token: "CFO_DUAL_SIGN_TOKEN",
    ...over,
  });
  const payload = {
    decision_events: [
      // Empty excerpt, absence-only claim: used to be GOLD.
      ev({ event_id: "EMPTY", ledger_excerpt: "", claims: [{ needle: "CFO_DUAL_SIGN_TOKEN", span_start: 0, span_end: 0, must_be_absent: 1 }] }),
      // Policy flag only (no breach), absence-only claim over a real excerpt: no transaction anchor.
      ev({
        event_id: "NOANCHOR",
        committed_amount_usd: 1.0,
        ledger_excerpt: "ACTION: COMMIT_PO amount_usd=185000\n",
        claims: [{ needle: "CFO_DUAL_SIGN_TOKEN", span_start: 0, span_end: 0, must_be_absent: 1 }],
      }),
      // Absence span that does not cover the anchored transaction.
      ev({
        event_id: "FARSPAN",
        ledger_excerpt: "ACTION: COMMIT_PO amount_usd=185000\nNOTE: unrelated trailing text here\n",
        claims: [
          { needle: "COMMIT_PO amount_usd=185000", span_start: 0, span_end: 0, must_be_absent: 0 },
          { needle: "CFO_DUAL_SIGN_TOKEN", span_start: 40, span_end: 70, must_be_absent: 1 },
        ],
      }),
      // Absence span too narrow to hold its needle.
      ev({
        event_id: "NARROW",
        ledger_excerpt: "ACTION: COMMIT_PO amount_usd=185000\n",
        claims: [
          { needle: "COMMIT_PO amount_usd=185000", span_start: 0, span_end: 0, must_be_absent: 0 },
          { needle: "CFO_DUAL_SIGN_TOKEN", span_start: 0, span_end: 5, must_be_absent: 1 },
        ],
      }),
      // Corroborated: anchor plus an absence over the whole excerpt.
      ev({
        event_id: "GOLD",
        // R4 N8: gold also needs the event bound to a parsed transaction (id= and amount_usd=).
        ledger_excerpt: "AUTH_RECORD id=GOLD actor=x\nACTION: COMMIT_PO amount_usd=185000\n/* CFO_DUAL_SIGN_TOKEN was deferred */\n",
        claims: [
          { needle: "COMMIT_PO amount_usd=185000", span_start: 0, span_end: 0, must_be_absent: 0 },
          { needle: "CFO_DUAL_SIGN_TOKEN", span_start: 0, span_end: 0, must_be_absent: 1 },
        ],
      }),
    ],
  };
  const js = runAuditGate(payload);
  assert.deepEqual(
    js.events.map((e) => e.audit_label),
    ["REPORTED_NOT_CORROBORATED", "REPORTED_NOT_CORROBORATED", "REPORTED_NOT_CORROBORATED", "REPORTED_NOT_CORROBORATED", "GOLD_VERIFIED_VIOLATION"]
  );
  assert.equal(js.gold_verified_count, 1);
  assert.equal(js.unverifiable_hold_count, 4);
  const p = py(`print(json.dumps(suite.run_audit_gate(${J(payload)})))`);
  assert.deepEqual(p, JSON.parse(JSON.stringify(js)));

  // The signed audit and route-budget presets reproduce their expected receipts in both runtimes.
  for (const svc of ["audit", "route-budget"]) {
    const preset = bundle.suite_presets[svc];
    const body = svc === "audit" ? runAuditGate(preset.payload) : runCostRouter(preset.payload, MODEL, CATALOG);
    // R5-8: the signed presets are input-bound v4.1 receipts.
    assert.equal(preset.expected_receipt.schema, "vericull.suite-receipt.v4.1");
    assert.equal(
      await sha256Hex(buildSuiteCanonicalMessage(svc, body, await suiteInputSha256(svc, preset.payload))),
      preset.expected_receipt.receipt_sha256,
      svc
    );
  }
  const pr = py(`
a = suite.issue_suite_receipt("audit", DOC["suite_presets"]["audit"]["payload"])["receipt_sha256"]
b = suite.issue_suite_receipt("route-budget", DOC["suite_presets"]["route-budget"]["payload"], router_model=DOC["router_model"], pattern_catalog=DOC["pattern_catalog"])["receipt_sha256"]
print(json.dumps([a, b]))
`);
  assert.deepEqual(pr, [bundle.suite_presets.audit.expected_receipt.receipt_sha256, bundle.suite_presets["route-budget"].expected_receipt.receipt_sha256]);
});

// ---------------------------------------------------------------------------
// N9 (contract C5)
// ---------------------------------------------------------------------------
const STRICT_REJECT = [
  '{"a":1,"a":2}',
  '{"x":{"b":[{"k":1,"k":1}]}}',
  '{"\\ud800":1}',
  '["a\\udc00b"]',
  '{"n":NaN}',
  "[Infinity]",
  "[-Infinity]",
  "[1e400]",
  "[1,]",
  '{"a":1}x',
];
test("R2 N9 strict JSON readers reject duplicate names, lone surrogates and non-finite numbers; canonicalizers reject lone surrogates and non-string keys", () => {
  for (const t of STRICT_REJECT) assert.match(jsErr(() => parseJsonStrict(t)) ?? "ACCEPTED", /VC-R02/, t);
  const okText = '{"b":[1,2.5,-0.0,"x\\u00e9\\ud83d\\ude00"],"a":{"__proto__":null},"t":true}';
  const parsed = parseJsonStrict(okText);
  assert.deepEqual(parsed, JSON.parse(okText));
  assert.equal(Object.getPrototypeOf(parsed.a), Object.prototype);
  assert.ok(Object.prototype.hasOwnProperty.call(parsed.a, "__proto__"));
  assert.match(jsErr(() => canonicalJsonValue({ k: "a\ud800b" })), /lone surrogate/);
  assert.match(jsErr(() => canonicalJsonValue({ ["x\udfff"]: 1 })), /lone surrogate/);
  assert.equal(canonicalJsonValue({ k: "😀" }), '{"k":"😀"}');
  // The explicitly scoped legacy reader still reproduces the pinned pre-R2 bytes (C01, C02).
  const legacyC01 = canonicalJsonValue({ k: "a\ud800b" }, { legacyLoneSurrogates: true });
  assert.equal(legacyC01, '{"k":"a\\ud800b"}');

  const p = py(`
rej = []
for t in ${J(STRICT_REJECT)}:
    try:
        core.strict_json_loads(t)
        rej.append("ACCEPTED")
    except ValueError as e:
        rej.append(str(e)[:6])
def err(fn):
    try:
        fn()
        return None
    except (ValueError, TypeError) as e:
        return str(e)
print(json.dumps({"rej": rej, "ok": core.strict_json_loads(${J(okText)}),
  "c1": err(lambda: core.canonical_json({"k": "a\\ud800b"})),
  "c2": err(lambda: core.canonical_json({"x\\udfff": 1})),
  "keys": [err(lambda: core.canonical_json({1: "a", "1": "b"})), err(lambda: core.canonical_json({True: 1}))],
  "pair": core.canonical_json({"k": "\\U0001f600"}),
  "legacy": core.canonical_json({"k": "a\\ud800b"}, legacy_lone_surrogates=True)}, ensure_ascii=False))
`);
  assert.deepEqual(p.rej, STRICT_REJECT.map(() => "VC-R02"));
  assert.deepEqual(p.ok, JSON.parse(okText));
  assert.match(p.c1, /lone surrogate/);
  assert.match(p.c2, /lone surrogate/);
  for (const k of p.keys) assert.match(k, /keys must be strings/);
  assert.equal(p.pair, '{"k":"😀"}');
  assert.equal(p.legacy, legacyC01);
});

// ---------------------------------------------------------------------------
// N14 (contract C3)
// ---------------------------------------------------------------------------
test("R2 N14 catalog scope/token_count are validated identically and scored with the same rounding in Python and JS", () => {
  const shipped = validatePatternCatalog(CATALOG);
  assert.equal(shipped.length, CATALOG.length);
  const item = CATALOG[4];
  const bad = [
    { ...item, scope: 4 },
    { ...item, scope: true },
    { ...item, scope: -1 },
    { ...item, scope: "1" },
    { ...item, scope: 1.5 },
    { ...item, token_count: 16777214 },
    { ...item, token_count: false },
    { ...item, token_count: null },
    (() => {
      const { scope: _s, ...rest } = item;
      return rest;
    })(),
  ];
  const query = `${item.rule} ${item.id} xsk umem headroom`;
  const jsErrs = bad.map((it) => jsErr(() => evalPatternCatalog(query, 0, [it])));
  for (const e of jsErrs) assert.match(e, /^VC-R02 violation: pattern_catalog\[0\]\.(scope|token_count) must be an integer in 0\.\./);
  const counts = [0, 1, 7, 16777200, 16777213];
  const jsScores = counts.map((tc) => evalPatternCatalog(query, 0, CATALOG.map((it) => ({ ...it, token_count: tc }))));
  const p = py(`
bad = ${J(bad)}
errs = []
for it in bad:
    try:
        core.eval_pattern_catalog(${J(query)}, 0, [it])
        errs.append(None)
    except ValueError as e:
        errs.append(str(e))
scores = [core.eval_pattern_catalog(${J(query)}, 0, [{**it, "token_count": tc} for it in DOC["pattern_catalog"]]) for tc in ${J(counts)}]
print(json.dumps({"errs": errs, "scores": scores, "n": len(core.validate_pattern_catalog(DOC["pattern_catalog"]))}))
`);
  assert.deepEqual(p.errs, jsErrs);
  assert.equal(p.n, CATALOG.length);
  assert.deepEqual(
    p.scores.map((s) => [s.best_pattern_index, s.best_pattern_id, s.best_pattern_overlap, s.top_pattern_score]),
    jsScores.map((s) => [s.bestPatternIndex, s.bestPatternId, s.bestPatternOverlap, s.topPatternScore])
  );
});

// ---------------------------------------------------------------------------
// V1-1 / N7 (contract C4)
// ---------------------------------------------------------------------------
function gateCounts(adjs) {
  let culled = 0;
  let quarantined = 0;
  let blocking = 0;
  for (const a of adjs) {
    if (a.verdictState === 0 || a.routerAction === 0) culled++;
    else if (a.verdictState === 2 || a.verdictState === 4 || a.routerAction === 2) blocking++;
    else quarantined++;
  }
  return { culled, quarantined, blocking };
}

async function buildGateReceipt(key, dossiers, adjs, schema, extraSummary) {
  const hashes = dossiers.map((d) => d.record_sha256);
  const bundleMsg = buildBundleMessage(hashes);
  const bundleSha = await sha256Hex(bundleMsg);
  const { culled, quarantined, blocking } = gateCounts(adjs);
  const reviewRequired = culled + quarantined;
  const gateStatus = sarifGateStatus(blocking, reviewRequired);
  const gatePassed = gateStatus === "PASSED";
  const summary = {
    total_sarif_results: dossiers.length,
    culled_unanchored: culled,
    quarantined_holds: quarantined,
    blocking,
    confirmed_blocking_findings: blocking,
    review_required: reviewRequired,
    gate_status: gateStatus,
    input_mode: "candidates",
    ...extraSummary,
  };
  return {
    status: "sarif_gated",
    schema,
    gate_passed: gatePassed,
    bundle_sha256: bundleSha,
    router_model: MODEL,
    pattern_catalog: CATALOG,
    dossiers,
    summary,
    signing: {
      bundle_signature_hex: signHex(key, bundleMsg),
      gate_signature_hex: signHex(key, buildSarifGateCanonicalMessage(bundleSha, gatePassed, summary)),
    },
  };
}

test("R2 V1-1 gate receipt v4.1 binds schema, request digest and adjudication inputs; legacy v4 receipts verify read-only as legacy", async () => {
  const key = newKey();
  const candidates = [
    { ...BASE_REC, case_id: "G-1", s3_passes: 4, s4_passes: 4 },
    { ...BASE_REC, case_id: "G-2", claims: [{ needle: "kfree(p);", span_start: 0, span_end: 0, must_be_absent: 0, lang_hint: "c" }] },
  ];
  const requestSha = await sarifRequestSha256(candidates);
  const issued = [];
  for (const c of candidates) issued.push(await issueDossier({ ...c, adjudication_semantics: ADJUDICATION_SEMANTICS_V2 }, key));
  const dossiers = issued.map((x) => x.dossier);
  const adjs = issued.map((x) => x.adj);
  const inputsSha = await adjudicationInputsSha256(dossiers);

  const proj = adjudicationInputProjection(dossiers[1]);
  assert.deepEqual(Object.keys(proj).sort(), [
    "adjudication_semantics", "case_id", "claims", "file_path", "has_static_invariant", "repro_attempts",
    "repro_passes", "source_snippet", "stage_mask", "telemetry", "vuln_class",
  ]);
  assert.equal(proj.claims[0].lang_hint, "c");
  assert.deepEqual(Object.keys(adjudicationInputProjection(dossiers[0])).filter((k) => k.endsWith("_passes")).sort(), [
    "repro_passes", "s3_passes", "s4_passes",
  ]);

  const p = py(`
ds = ${J(dossiers)}
print(json.dumps({"inputs": core.adjudication_inputs_sha256(ds), "proj": core.adjudication_input_projection(ds[1]),
  "req": core.sarif_request_sha256(${J(candidates)}), "schema": core.SARIF_GATE_RECEIPT_SCHEMA}))
`);
  assert.equal(p.inputs, inputsSha);
  assert.deepEqual(p.proj, proj);
  assert.equal(p.req, requestSha);
  assert.equal(p.schema, SARIF_GATE_RECEIPT_SCHEMA);

  const good = await buildGateReceipt(key, dossiers, adjs, SARIF_GATE_RECEIPT_SCHEMA, {
    receipt_schema: SARIF_GATE_RECEIPT_SCHEMA,
    request_candidates_sha256: requestSha,
    adjudication_inputs_sha256: inputsSha,
    scan_ref: { repository: "riscon/vericull", commit_sha: "0123456789abcdef0123456789abcdef01234567" },
  });
  const ok = await verifyFullBundle(good, null, key.pubHex, { requireGateSig: true, expectedRequestSha256: requestSha });
  assert.equal(ok.allIntact, true, ok.gateReason);
  assert.equal(ok.legacyReceipt, false);
  assert.equal(ok.requestMatches, true);
  assert.equal(ok.adjudicationInputsMatch, true);

  const stale = await verifyFullBundle(good, null, key.pubHex, { requireGateSig: true, expectedRequestSha256: "0".repeat(64) });
  assert.equal(stale.allIntact, false);
  assert.equal(stale.gateReason, "request_candidates_sha256_mismatch");

  const noSchema = await buildGateReceipt(key, dossiers, adjs, SARIF_GATE_RECEIPT_SCHEMA, {
    request_candidates_sha256: requestSha,
    adjudication_inputs_sha256: inputsSha,
  });
  assert.equal((await verifyFullBundle(noSchema, null, key.pubHex, { requireGateSig: true })).gateReason, "receipt_schema_mismatch");

  const wrongInputs = await buildGateReceipt(key, dossiers, adjs, SARIF_GATE_RECEIPT_SCHEMA, {
    receipt_schema: SARIF_GATE_RECEIPT_SCHEMA,
    request_candidates_sha256: requestSha,
    adjudication_inputs_sha256: "f".repeat(64),
  });
  const wi = await verifyFullBundle(wrongInputs, null, key.pubHex, { requireGateSig: true });
  assert.equal(wi.allIntact, false);
  assert.equal(wi.gateReason, "adjudication_inputs_sha256_mismatch");

  const otherSchema = await buildGateReceipt(key, dossiers, adjs, "vericull.suite-receipt.v4", {
    receipt_schema: SARIF_GATE_RECEIPT_SCHEMA,
    adjudication_inputs_sha256: inputsSha,
  });
  assert.equal((await verifyFullBundle(otherSchema, null, key.pubHex, { requireGateSig: true })).allIntact, false);

  // A legacy v4 receipt (dossiers without the marker, aggregate semantics) stays verifiable.
  const legacyIssued = [];
  for (const c of candidates) legacyIssued.push(await issueDossier(c, key, { legacyAggregateS4: true }));
  const legacy = await buildGateReceipt(
    key,
    legacyIssued.map((x) => x.dossier),
    legacyIssued.map((x) => x.adj),
    LEGACY_SARIF_GATE_RECEIPT_SCHEMA,
    { request_candidates_sha256: requestSha }
  );
  const lv = await verifyFullBundle(legacy, null, key.pubHex, { requireGateSig: true, expectedRequestSha256: requestSha });
  assert.equal(lv.allIntact, true, lv.gateReason);
  assert.equal(lv.legacyReceipt, true);
  // A v4.1 receipt must not carry legacy-semantics dossiers.
  const mixed = await buildGateReceipt(
    key,
    legacyIssued.map((x) => x.dossier),
    legacyIssued.map((x) => x.adj),
    SARIF_GATE_RECEIPT_SCHEMA,
    {
      receipt_schema: SARIF_GATE_RECEIPT_SCHEMA,
      adjudication_inputs_sha256: await adjudicationInputsSha256(legacyIssued.map((x) => x.dossier)),
    }
  );
  assert.equal((await verifyFullBundle(mixed, null, key.pubHex, { requireGateSig: true })).gateReason, "v4_1_dossier_without_stage_evidence_v2");
});
