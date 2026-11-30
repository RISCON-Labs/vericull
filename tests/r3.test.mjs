// Round-3 Review regression tests (R3-1, R3-2, R3-3/V2-8, R3-4, R3-9, R3-10, V1-4, N7).
// Each test pins the specific failure path the audit described; none relaxes an existing gate.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  adjudicateRecord,
  modelTreesSha256,
  patternCatalogSha256,
  replayAdjudicateRecord,
  verifyFullBundle,
} from "../public/scripts/verifier-core.js";
import worker, { DIGEST_RECEIPT_SCHEMA } from "../src/worker.js";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";


const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const DOSSIERS_PATH = join(SITE, "public/data/forensic-dossiers.json");
const bundle = JSON.parse(readFileSync(DOSSIERS_PATH, "utf8"));
const MODEL = bundle.router_model;
const CATALOG = bundle.pattern_catalog;

function py(code) {
  const prelude =
    `import sys, json\nsys.path.insert(0, ${JSON.stringify(SITE)})\n` +
    `from vericull import core\n` +
    `DOC = json.load(open(${JSON.stringify(DOSSIERS_PATH)}, encoding="utf-8"))\n`;
  const res = spawnSync("python3", ["-I", "-B", "-c", prelude + code], { cwd: SITE, encoding: "utf8" });
  assert.equal(res.status, 0, `python exited ${res.status}:\n${res.stderr}\n${res.stdout}`);
  return JSON.parse(res.stdout);
}
const J = (v) => `json.loads(${JSON.stringify(JSON.stringify(v))})`;

const TELEMETRY = { severity: "critical", confidence: 0.9, sanitizer_log: "", witness_log: "", analysis_text: "" };

// ---------------------------------------------------------------------------
// R3-1: dynamic promotion requires a satisfied, nonempty positive source anchor
// ---------------------------------------------------------------------------
test("R3-1 S3/S4 are never certified without a satisfied positive source anchor (JS and Python agree)", () => {
  const cases = [];
  for (const stage_mask of [0x1f, 0x0f]) {
    // Empty source, absence-only claim with the default span.
    cases.push({
      case_id: "R3-1-empty",
      file_path: "empty.c",
      vuln_class: "CWE-787",
      source_snippet: "",
      claims: [{ needle: "memcpy(", span_start: 0, span_end: 0, must_be_absent: 1 }],
      repro_passes: 9,
      repro_attempts: 10,
      s3_passes: 9,
      s4_passes: 9,
      stage_mask,
      has_static_invariant: 0,
      telemetry: TELEMETRY,
    });
    // Real source, absence-only claim.
    cases.push({
      case_id: "R3-1-absent-only",
      file_path: "a.c",
      vuln_class: "CWE-787",
      source_snippet: "void f(char *d, const char *s) {\n    copy(d, s);\n}\n",
      claims: [{ needle: "bounds_check(", span_start: 0, span_end: 0, must_be_absent: 1 }],
      repro_passes: 9,
      repro_attempts: 10,
      s3_passes: 9,
      s4_passes: 9,
      stage_mask,
      has_static_invariant: 0,
      telemetry: TELEMETRY,
    });
  }
  const js = cases.map((rec) => {
    const a = adjudicateRecord(rec, MODEL, CATALOG);
    const l = adjudicateRecord(rec, MODEL, CATALOG, { legacyAggregateS4: true });
    assert.equal(a.claimsPassed, 1, "the absence claim itself is satisfied");
    assert.ok(a.highestStage <= 2, `issuance promoted ${rec.case_id} to S${a.highestStage}`);
    assert.notEqual(a.verdictState, 4);
    // R4-4: the anchor rule is versioned. The legacy aggregate replay of an authenticated
    // historical record keeps the rule it was issued under, is labeled as such, and is never
    // the issuance path; issuance (above) always demotes.
    assert.equal(l.adjudicationPolicy, "legacy-aggregate-replay");
    assert.equal(a.adjudicationPolicy, "vericull.stage-evidence.v2");
    assert.ok(l.highestStage >= 3, `legacy replay of ${rec.case_id} must keep its historical stage`);
    return [a.highestStage, a.verdictState, a.provenanceSealHash, l.highestStage, l.verdictState, l.provenanceSealHash];
  });
  const p = py(`
out = []
for rec in ${J(cases)}:
    a = core.adjudicate_record(rec, DOC["router_model"], DOC["pattern_catalog"])
    l = core.adjudicate_record(rec, DOC["router_model"], DOC["pattern_catalog"], legacy_aggregate_s4=True)
    out.append([a["highest_stage"], a["verdict_state"], a["provenance_seal_hash"], l["highest_stage"], l["verdict_state"], l["provenance_seal_hash"]])
print(json.dumps(out))
`);
  assert.deepEqual(p, js);

  // Control: the same evidence with one satisfied positive anchor still certifies S4.
  const anchored = {
    ...cases[1],
    claims: [
      { needle: "copy(d, s);", span_start: 0, span_end: 0, must_be_absent: 0 },
      ...cases[1].claims,
    ],
  };
  assert.equal(adjudicateRecord(anchored, MODEL, CATALOG).highestStage, 4);
  assert.equal(adjudicateRecord(anchored, MODEL, CATALOG).verdictState, 4);
  // Every shipped historical dossier still replays (no historical S3/S4 record lacked an anchor).
  let replayed = 0;
  for (const rec of bundle.dossiers) {
    const r = replayAdjudicateRecord(rec, MODEL, CATALOG);
    assert.equal(r.provenanceSealHash, rec.provenance_seal_hash, `${rec.case_id} replay drifted`);
    replayed += 1;
  }
  assert.ok(replayed >= 5, `only ${replayed} historical dossiers replayed`);
});

// ---------------------------------------------------------------------------
// Worker harness (R3-2, R3-3, N7): the production Worker on the reference bundle re-signed with a
// throwaway, independently provisioned publisher key.
// ---------------------------------------------------------------------------

const ORIGIN = "https://vericull.test";
function newKey() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    pubHex: publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex"),
    pkcs8B64: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
  };
}
const pinned = newKey();
const referenceDoc = resignReferenceDoc(bundle, pinned.pkcs8B64, pinned.pubHex);

function makeEnv({ refDoc = referenceDoc, publisher = pinned.pubHex, pin, counter } = {}) {
  const store = new Map();
  const kvObj = {
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, value);
    },
  };
  const env = {
    VERICULL_ED25519_PKCS8_B64: pinned.pkcs8B64,
    VERICULL_PUBLISHER_PUBLIC_KEY_HEX: publisher,
    VERICULL_STORE: kvObj,
    VERICULL_TOKENS: createTestTokenBinding(kvObj),
    ASSETS: {
      async fetch(req) {
        if (new URL(req.url).pathname === "/data/forensic-dossiers.json") {
          if (counter) counter.n += 1;
          return new Response(JSON.stringify(refDoc), { status: 200 });
        }
        return new Response("not found", { status: 404 });
      },
    },
  };
  if (pin !== undefined) env.VERICULL_PINNED_BUNDLE_SHA256 = pin;
  return { env, store };
}

async function call(env, path, { method = "POST", body, raw } = {}) {
  const init = { method, headers: {} };
  if (raw !== undefined) init.body = raw;
  else if (body !== undefined) init.body = JSON.stringify(body);
  if (init.body !== undefined) init.headers["content-type"] = "application/json";
  const res = await worker.fetch(new Request(ORIGIN + path, init), env);
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { status: res.status, body: json, text };
}

const memcpyRec = (extra = {}) => ({
  case_id: "R3-W",
  file_path: "src/a.c",
  vuln_class: "CWE-787",
  source_snippet: "int f(char *d, char *s) { memcpy(d, s, n); return 0; }\n",
  claims: [{ needle: "memcpy(d, s, n)" }, { needle: "bounds_check(", must_be_absent: 1 }],
  telemetry: { severity: "high", confidence: 0.9, sanitizer_log: "", witness_log: "", analysis_text: "x" },
  ...extra,
});

// ---------------------------------------------------------------------------
// R3-2: complete trust configuration is validated before the cache, and digests travel with it
// ---------------------------------------------------------------------------
test("R3-2 a changed or malformed bundle pin under the same key is never answered from the cache", async () => {
  const counter = { n: 0 };
  const goodPin = referenceDoc.bundle_sha256;
  assert.match(goodPin, /^[0-9a-f]{64}$/);
  const a = makeEnv({ pin: goodPin, counter });
  const h1 = await call(a.env, "/api/v1/health", { method: "GET" });
  assert.equal(h1.status, 200, h1.text);
  // v5.0.1: the release is reported next to the v4-compatible core string and equals package.json.
  assert.equal(h1.body.release_version, JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version);
  assert.equal(h1.body.version, "4.0.0");
  const fetchesAfterWarm = counter.n;
  // Same configuration: served from the cache.
  assert.equal((await call(a.env, "/api/v1/health", { method: "GET" })).status, 200);
  assert.equal(counter.n, fetchesAfterWarm);
  // Same key, malformed pin: refused before the cache.
  for (const bad of ["zz", "  ", goodPin.slice(1), goodPin + "0"]) {
    const r = await call(makeEnv({ pin: bad, counter }).env, "/api/v1/health", { method: "GET" });
    assert.equal(r.status, 503, `pin ${JSON.stringify(bad)} answered ${r.status}`);
  }
  // Same key, well-formed but different pin: re-verified (fetched again) and refused.
  const before = counter.n;
  const wrong = await call(makeEnv({ pin: "0".repeat(64), counter }).env, "/api/v1/adjudicate", { body: memcpyRec() });
  assert.equal(wrong.status, 503, wrong.text);
  assert.ok(counter.n > before, "a changed pin must re-verify the asset");
  // The trusted configuration still works afterwards, and issuance uses the digests verified with it.
  const gate = await call(makeEnv({ pin: goodPin }).env, "/api/v1/sarif-gate", { body: { candidates: [memcpyRec()] } });
  assert.equal(gate.status, 200, gate.text);
  assert.equal(gate.body.signing.model_trees_sha256, await modelTreesSha256(referenceDoc.router_model));
  assert.equal(gate.body.signing.pattern_catalog_sha256, await patternCatalogSha256(referenceDoc.pattern_catalog));
  // No pin at all is a distinct configuration and verifies on its own.
  assert.equal((await call(makeEnv().env, "/api/v1/health", { method: "GET" })).status, 200);
});

// ---------------------------------------------------------------------------
// R3-3 / V2-8: the redacted body verifies only if every displayed field is signed
// ---------------------------------------------------------------------------
test("R3-3 digests_only verification covers every displayed stage, count, offset and run field and binds the receipt ID and kind", async () => {
  const { env } = makeEnv();
  const live = await call(env, "/api/v1/adjudicate", { body: memcpyRec({ repro_passes: 4, repro_attempts: 4, stage_mask: 0x1f, s3_passes: 4, s4_passes: 4 }) });
  assert.equal(live.status, 200, live.text);
  const got = await call(env, `/api/v1/receipts/${live.body.receipt_id}`, { method: "GET" });
  assert.equal(got.status, 200);
  assert.deepEqual(Object.keys(got.body).sort(), [
    "digest_receipt", "dossier", "evidence_retention", "receipt_expires_at", "receipt_id", "schema", "signing", "status",
  ]);
  assert.equal(got.body.digest_receipt.schema, DIGEST_RECEIPT_SCHEMA);
  assert.equal(got.body.digest_receipt.receipt_id, live.body.receipt_id);
  const ok = await call(env, "/api/v1/verify", { raw: got.text });
  assert.equal(ok.body.valid, true, ok.text);
  assert.equal(ok.body.redacted_body_matches, true);
  // The signed projection alone is also valid.
  assert.equal((await call(env, "/api/v1/verify", { body: got.body.digest_receipt })).body.valid, true);

  const mutations = [
    (b) => { b.dossier.highest_stage = 4 - b.dossier.highest_stage; },
    (b) => { b.dossier.stage_code = "S0_ANCHORED"; },
    (b) => { b.dossier.repro_passes = 1; },
    (b) => { b.dossier.repro_attempts = 99; },
    (b) => { b.dossier.s4_passes = 0; },
    (b) => { b.dossier.matched_offsets = [7, -1]; },
    (b) => { b.dossier.wilson_ci95 = [0.9, 1]; },
    (b) => { b.receipt_id = "rcpt_" + "0".repeat(24); },
    (b) => { b.status = "sarif_gated"; },
    (b) => { b.schema = "vericull.other"; },
    (b) => { b.extra_display = "PASS"; },
    (b) => { b.dossiers = [b.dossier]; delete b.dossier; },
    (b) => { b.receipt_url = "https://evil.test/r"; },
  ];
  for (const [i, mut] of mutations.entries()) {
    const edited = structuredClone(got.body);
    mut(edited);
    const v = await call(env, "/api/v1/verify", { body: edited });
    assert.equal(v.body.valid, false, `mutation #${i} was accepted`);
    assert.equal(v.body.redacted_body_matches, false, `mutation #${i}`);
  }
  // A re-signed receipt whose outer ID or kind disagrees with the signed core is malformed.
  const drBad = structuredClone(got.body.digest_receipt);
  drBad.response.receipt_id = "rcpt_" + "1".repeat(24);
  assert.equal((await call(env, "/api/v1/verify", { body: drBad })).body.valid, false);
  const drKind = structuredClone(got.body.digest_receipt);
  drKind.receipt_kind = "sarif_gate";
  assert.equal((await call(env, "/api/v1/verify", { body: drKind })).body.valid, false);
  // v1 receipts (narrow projection) are no longer accepted.
  const v1 = { ...structuredClone(got.body.digest_receipt), schema: "vericull.digest-receipt.v1" };
  assert.equal((await call(env, "/api/v1/verify", { body: v1 })).body.valid, false);

  // SARIF gate digests bind the gate decision, summary and every record field as well.
  const gate = await call(env, "/api/v1/sarif-gate", { body: { candidates: [memcpyRec()] } });
  assert.equal(gate.status, 200, gate.text);
  const gs = await call(env, `/api/v1/receipts/${gate.body.receipt_id}`, { method: "GET" });
  assert.equal((await call(env, "/api/v1/verify", { raw: gs.text })).body.valid, true);
  for (const mut of [
    (b) => { b.gate_passed = !b.gate_passed; },
    (b) => { b.summary = { ...b.summary, total: 99 }; },
    (b) => { b.dossiers[0].stage_code = "S4_IMPACT"; },
    (b) => { b.dossiers[0].repro_passes = 10; },
    (b) => { b.status = "adjudicated"; },
  ]) {
    const edited = structuredClone(gs.body);
    mut(edited);
    assert.equal((await call(env, "/api/v1/verify", { body: edited })).body.valid, false);
  }
});

// ---------------------------------------------------------------------------
// N7: browser request verification binds the normalized scan_ref
// ---------------------------------------------------------------------------

function pureBlock(path, name) {
  const source = readFileSync(path, "utf8");
  const match = new RegExp(`// <review-pure name="${name}">\\n([\\s\\S]*?)\\n[ \\t]*// </review-pure>`).exec(source);
  assert.ok(match, `${path}: review-pure block ${name} is present`);
  return match[1];
}

test("N7 two authentic empty-scan receipts for different commits are distinguished in the browser and the core", async () => {
  // eslint-disable-next-line no-new-func
  const { sarifRequestProjection, sarifSummaryBound } = new Function(
    `"use strict";\n${pureBlock(join(SITE, "public/scripts/verifier.js"), "sarifRequestProjection")}\nreturn { sarifRequestProjection, sarifSummaryBound };`
  )();
  const commitA = "a".repeat(40);
  const commitB = "b".repeat(40);
  const repo = "acme/widgets";
  const { env } = makeEnv();
  const issue = async (scan_ref) => {
    const r = await call(env, "/api/v1/sarif-gate", { body: { candidates: [], ...(scan_ref ? { scan_ref } : {}) } });
    assert.equal(r.status, 200, r.text);
    return r.body;
  };
  const rA = await issue({ repository: repo, commit_sha: commitA });
  const rB = await issue({ repository: repo, commit_sha: commitB });
  const rNone = await issue(null);
  // Same (empty) candidates: the request digest alone cannot tell the receipts apart.
  assert.equal(rA.summary.request_candidates_sha256, rB.summary.request_candidates_sha256);
  const reqA = { candidates: [], scan_ref: { commit_sha: commitA, repository: repo } };
  const projA = sarifRequestProjection(reqA);
  assert.deepEqual(projA.scanRef, { commit_sha: commitA, repository: repo });
  const sha = rA.summary.request_candidates_sha256;
  assert.equal(sarifSummaryBound(rA.summary, projA, sha), true);
  assert.equal(sarifSummaryBound(rB.summary, projA, sha), false, "a receipt for another commit is not bound");
  assert.equal(sarifSummaryBound(rNone.summary, projA, sha), false, "a receipt without scan identity is not bound");
  const projNone = sarifRequestProjection({ candidates: [] });
  assert.equal(projNone.scanRef, null);
  assert.equal(sarifSummaryBound(rA.summary, projNone, sha), false, "a receipt naming a scan_ref this request did not send");
  assert.equal(sarifSummaryBound(rNone.summary, projNone, sha), true);
  // Refused scan identities give no projection (the gate would refuse them too).
  for (const bad of [{ repository: repo }, { repository: repo, commit_sha: "A".repeat(40) }, { repository: "", commit_sha: commitA },
    { repository: "x\uD800", commit_sha: commitA }, { repository: repo, commit_sha: commitA, extra: 1 }, "x", []]) {
    assert.equal(sarifRequestProjection({ candidates: [], scan_ref: bad }), null, JSON.stringify(bad));
  }
  // The shared core verifier enforces the same binding when given the expected scan identity.
  const verify = (out, expectedScanRef) =>
    verifyFullBundle({ ...out, router_model: referenceDoc.router_model, pattern_catalog: referenceDoc.pattern_catalog }, null, pinned.pubHex, {
      requireGateSig: true,
      expectedRequestSha256: sha,
      expectedScanRef,
    });
  assert.equal((await verify(rA, projA.scanRef)).allIntact, true);
  assert.equal((await verify(rB, projA.scanRef)).allIntact, false);
  assert.equal((await verify(rNone, projA.scanRef)).allIntact, false);
  assert.equal((await verify(rA, null)).allIntact, false);
  assert.equal((await verify(rNone, null)).allIntact, true);
});

// ---------------------------------------------------------------------------
// R3-9: copyable download/verify/run commands stop when a checksum fails
// ---------------------------------------------------------------------------

function codeBlockText(htmlPath, id) {
  const html = readFileSync(htmlPath, "utf8");
  const m = new RegExp(`<pre class="pre-code" id="${id}"[^>]*>([\\s\\S]*?)</pre>`).exec(html);
  assert.ok(m, `${htmlPath}: code block ${id}`);
  return m[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, "&");
}

// Runs a copied block in a plain `sh` (no errexit) with stub curl/tar/make/python3 that log their
// invocation. `payload` is what the stub curl writes for every download.
function runCopied(script, payloadFor) {
  const dir = mkdtempSync(join(tmpdir(), "vc-r3-9-"));
  try {
    const bin = join(dir, "bin");
    const work = join(dir, "work");
    spawnSync("mkdir", ["-p", bin, work]);
    const log = join(dir, "calls.log");
    const stub = (name, body) => {
      writeFileSync(join(bin, name), `#!/bin/sh\necho "${name} $*" >> "${log}"\n${body}\n`);
      chmodSync(join(bin, name), 0o755);
    };
    // curl: -o FILE or -O (basename of URL); payload chosen by URL.
    stub(
      "curl",
      `out=""; url=""; prev=""; for a in "$@"; do if [ "$prev" = "-o" ]; then out="$a"; fi; case "$a" in http*) url="$a";; esac; prev="$a"; done
if [ -z "$out" ]; then out="$(basename "$url")"; fi
case "$url" in ${Object.keys(payloadFor).map((k) => `*${k}) cp "${payloadFor[k]}" "$out";;`).join(" ")} *) exit 22;; esac`
    );
    stub("tar", `if [ "$1" = "-xzf" ] && [ -n "$2" ]; then mkdir -p "$(basename "$2" .tar.gz)"; fi; exit 0`);
    for (const name of ["make", "python3"]) stub(name, "exit 0");
    const res = spawnSync("/bin/sh", ["-c", script], {
      cwd: work,
      encoding: "utf8",
      env: { PATH: `${bin}:/usr/bin:/bin:/sbin`, RUNNER_TEMP: work, HOME: dir },
    });
    const calls = existsSync(log) ? readFileSync(log, "utf8") : "";
    return { status: res.status, calls };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("R3-9 copied SDK and CI commands halt on a checksum mismatch and proceed on a match (EN and KO)", () => {
  const scratch = mkdtempSync(join(tmpdir(), "vc-r3-9-payload-"));
  try {
    const tampered = join(scratch, "tampered");
    writeFileSync(tampered, "not the release bytes\n");
    for (const prefix of ["", "ko/"]) {
      const sdk = codeBlockText(join(SITE, `public/${prefix}downloads/index.html`), "code-verify-sdk");
      assert.match(sdk, /shasum -a 256 -c - &&\n/);
      const bad = runCopied(sdk, { "vericull-oss-sdk-v5.tar.gz": tampered });
      assert.notEqual(bad.status, 0, `${prefix} SDK block exited 0 after a checksum failure`);
      assert.doesNotMatch(bad.calls, /^tar |^make /m, `${prefix} SDK block ran past the checksum`);
      const good = runCopied(sdk, { "vericull-oss-sdk-v5.tar.gz": join(SITE, "public/releases/vericull-oss-sdk-v5.tar.gz") });
      assert.equal(good.status, 0, `${prefix} SDK block did not exit 0 with the real release bytes`);
      assert.match(good.calls, /^tar -xzf vericull-oss-sdk-v5\.tar\.gz$/m, `${prefix} SDK block did not extract the real release bytes`);
      assert.match(good.calls, /^make test$/m, `${prefix} SDK block did not invoke make test after extraction`);

      const ci = codeBlockText(join(SITE, `public/${prefix}integrations/index.html`), "code-gh");
      const realCli = join(SITE, "public/releases/vericull_cli.py");
      const realDoc = join(SITE, "public/data/forensic-dossiers.json");
      for (const payload of [
        { "vericull_cli.py": tampered, "forensic-dossiers.json": realDoc },
        { "vericull_cli.py": realCli, "forensic-dossiers.json": tampered },
      ]) {
        const r = runCopied(ci, payload);
        assert.notEqual(r.status, 0, `${prefix} CI block exited 0 after a checksum failure`);
        assert.doesNotMatch(r.calls, /^python3 /m, `${prefix} CI block ran the CLI after a checksum failure`);
      }
      const ok = runCopied(ci, { "vericull_cli.py": realCli, "forensic-dossiers.json": realDoc });
      assert.match(ok.calls, /^python3 -I .*local-sarif/m, `${prefix} CI block did not run with the real release bytes`);
    }
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// R3-10: a failed release build leaves the previous public release untouched
// ---------------------------------------------------------------------------
test("R3-10 release artifacts are staged privately and promoted only after qualification", () => {
  const code = `
import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, "tools")
import build_releases as b

targets = [b.REL / n for n in ("vericull_core.h", "vericull_cli.py", "vericull-sarif-gate.yml", "vericull-oss-sdk-v4.tar.gz", "manifest.json")]
targets.append(b.PUB / "verify" / "vericull_verify.py")
def snap():
    return {str(t): (hashlib.sha256(t.read_bytes()).hexdigest(), t.stat().st_mtime_ns) for t in targets}
before = snap()
real_run = subprocess.run
seen = {"tar_staged_in": None}
def fake_run(cmd, *a, **kw):
    # The sync step runs for real (into the staging directory); native/SDK builds are skipped.
    if any(str(x).endswith("sync_standalone_py.py") for x in cmd):
        assert "--out-dir" in cmd, cmd
        return real_run(cmd, *a, **kw)
    if "local-sarif" in cmd:
        return subprocess.CompletedProcess(cmd, 0, "GATE  total=3 culled=1 quarantined=0 blocking=20\\n", "")
    return subprocess.CompletedProcess(cmd, 0, "", "")
b.subprocess.run = fake_run
# The fixture simulates a publisher build and must fail before promotion.
os.environ["VERICULL_PUBLISHER_BUILD"] = "1"
real_tar = b.make_deterministic_tar_gz
def spy_tar(entries, out_path):
    seen["tar_staged_in"] = str(Path(out_path).resolve().relative_to(b.SITE))
    return real_tar(entries, out_path)
b.make_deterministic_tar_gz = spy_tar
err = None
try:
    b.main()
except b.ReleaseError as e:
    err = str(e)
after = snap()
leftover = sorted(os.listdir(b.RELEASE_STAGE_DIR)) if b.RELEASE_STAGE_DIR.exists() else []

# promote_release rolls back every replaced target if a later move fails.
with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    (d / "pub").mkdir(); (d / "stage").mkdir()
    (d / "pub" / "a").write_text("old-a"); (d / "pub" / "b").write_text("old-b")
    (d / "stage" / "a").write_text("new-a")
    rb_err = None
    try:
        b.promote_release([(d / "stage" / "a", d / "pub" / "a"), (d / "stage" / "missing", d / "pub" / "b")], d / "stage")
    except OSError as e:
        rb_err = type(e).__name__
    rolled = [(d / "pub" / "a").read_text(), (d / "pub" / "b").read_text()]
print(json.dumps({"err": err, "unchanged": before == after, "tar_in": seen["tar_staged_in"], "leftover": leftover, "rb_err": rb_err, "rolled": rolled}))
`;
  const res = spawnSync("python3", ["-I", "-B", "-c", code], { cwd: SITE, encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  const out = JSON.parse(res.stdout.trim().split("\n").pop());
  assert.match(out.err || "", /GATE  total=3/, "the wrong sample count (blocking=20) must fail qualification");
  assert.equal(out.unchanged, true, "public release files changed although qualification failed");
  assert.match(out.tar_in, /^build\/release-stage\/stage-[^/]+\/releases\/vericull-oss-sdk-v4\.tar\.gz$/);
  assert.deepEqual(out.leftover, [], "the private staging directory is removed");
  assert.equal(out.rb_err, "FileNotFoundError");
  assert.deepEqual(out.rolled, ["old-a", "old-b"], "a partial promotion is rolled back");
});

// ---------------------------------------------------------------------------
// V1-4: every fresh signature uses strict v2 per-stage semantics; legacy is replay-only
// ---------------------------------------------------------------------------
const V14_PRODUCTION_SIM = String.raw`import copy, hashlib, json, sys, tempfile
SITE = sys.argv[2]
from pathlib import Path
sys.path.insert(0, SITE)
from tools import make_dossiers as m
import tools.build_releases as br
from vericull.core import ed25519_pubkey_from_seed, ed25519_sign, build_canonical_record_string

mode_arg = sys.argv[1]
seed = hashlib.sha256(b"r3-v1-4-test-publisher").digest()
pub = ed25519_pubkey_from_seed(seed).hex()
fpr = hashlib.sha256(bytes.fromhex(pub)).hexdigest()
pub_doc = json.loads(Path(SITE, "public/data/forensic-dossiers.json").read_text())
def resign(rec):
    rec = copy.deepcopy(rec)
    rec["signer_pubkey_hex"] = pub
    rec.pop("record_sha256", None); rec.pop("ed25519_signature_hex", None)
    canon = build_canonical_record_string(rec).encode()
    rec["record_sha256"] = hashlib.sha256(canon).hexdigest()
    rec["ed25519_signature_hex"] = ed25519_sign(seed, canon).hex()
    return rec
hist = copy.deepcopy(pub_doc)
hist["signing"]["public_key_hex"] = pub
hist["signing"]["public_key_fingerprint_sha256"] = fpr
hist["dossiers"] = [resign(r) for r in pub_doc["dossiers"]]
if mode_arg == "tampered":
    r = copy.deepcopy(hist["dossiers"][4]); r["tp_probability"] = 0.5; hist["dossiers"][4] = resign(r)
if mode_arg == "badsig":
    hist["dossiers"][2]["ed25519_signature_hex"] = "00" * 64
with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    (d / "hist.json").write_text(json.dumps(hist))
    (d / "key.json").write_text(json.dumps({"seed_hex": seed.hex()}))
    m.OUT_DOSSIERS = d / "hist.json"
    m.PKG_DOSSIERS = d / "pkg.json"
    m.OUT_SARIF = d / "sample.sarif.json"
    br.expected_publisher_fingerprint = lambda *a, **k: fpr
    sys.argv = ["make_dossiers.py", "--key-file", str(d / "key.json")]
    err = None
    try:
        m.main()
    except m.NativeParityError as e:
        err = str(e)
    out = json.loads((d / "hist.json").read_text())
    same = [ (a["record_sha256"], a["ed25519_signature_hex"]) == (b["record_sha256"], b["ed25519_signature_hex"]) and build_canonical_record_string(a) == build_canonical_record_string(b)
             for a, b in zip(out["dossiers"], hist["dossiers"]) ]
    print(json.dumps({"err": err, "same": same, "sem": [r.get("adjudication_semantics") for r in out["dossiers"]]}))
`;

test("V1-4 make_dossiers issues fresh records only under v2 and preserves authenticated historical bytes without re-signing", (t) => {
  // Fixture (non-production) signer: nothing historical is preserved, every record is a fresh v2 issue.
  const dir = mkdtempSync(join(tmpdir(), "vc-v14-fx-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const fx = spawnSync("python3", ["-I", "tools/make_dossiers.py", "--ephemeral-key", "--out-dir", dir], { cwd: SITE, encoding: "utf8" });
  assert.equal(fx.status, 0, fx.stderr);
  const fxDoc = JSON.parse(readFileSync(join(dir, "forensic-dossiers.json"), "utf8"));
  const byId = Object.fromEntries(fxDoc.dossiers.map((r) => [r.case_id, r]));
  for (const r of fxDoc.dossiers) {
    assert.equal(r.adjudication_semantics, "vericull.stage-evidence.v2", `${r.case_id} freshly signed without v2`);
    assert.equal(replayAdjudicateRecord(r, fxDoc.router_model, fxDoc.pattern_catalog).provenanceSealHash, r.provenance_seal_hash);
  }
  // CASE-05 keeps S4 only because its per-stage evidence is supplied; CASE-04 stays demoted.
  assert.equal(byId["VC-2026-405"].s4_passes, 9);
  assert.equal(byId["VC-2026-405"].highest_stage, 4);
  assert.equal(byId["VC-2026-404"].highest_stage, 2);
  const noEvidence = { ...byId["VC-2026-405"] };
  delete noEvidence.s3_passes;
  delete noEvidence.s4_passes;
  assert.equal(adjudicateRecord(noEvidence, fxDoc.router_model, fxDoc.pattern_catalog).highestStage, 2);

  // Production signer (simulated with a throwaway pinned key): authenticated legacy records are kept
  // byte for byte; a tampered or badly signed historical record stops the build.
  const sim = (mode) => {
    const r = spawnSync("python3", ["-I", "-B", "-c", V14_PRODUCTION_SIM, mode, SITE], { cwd: SITE, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    return JSON.parse(r.stdout.trim().split("\n").pop());
  };
  const ok = sim("ok");
  assert.equal(ok.err, null);
  assert.deepEqual(ok.same, [true, true, true, true, true]);
  assert.deepEqual(ok.sem, [null, null, null, null, null]);
  assert.match(sim("tampered").err, /VC-2026-405: legacy replay does not reproduce the historical record/);
  assert.match(sim("badsig").err, /VC-2026-403: signature does not verify/);
  const src = readFileSync(join(SITE, "tools/make_dossiers.py"), "utf8");
  assert.equal(src.includes("abi401_legacy_aggregate"), false, "no legacy issuance mode remains");
});
