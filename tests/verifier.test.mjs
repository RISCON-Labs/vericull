// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
import test from "node:test";
import assert from "node:assert/strict";
import {
  readFileSync,
  writeFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  VERICULL_VERSION,
  VERICULL_MAX_CLAIMS,
  VERICULL_NUM_FEATURES,
  classifyLexicalBytes,
  sweepNeedlesAhoCorasick,
  extractFeatures36,
  evalGbdt,
  evalPatternCatalog,
  computeWilsonCi95,
  adjudicateRecord,
  replayAdjudicateRecord,
  buildBundleMessage,
  BUNDLE_MANIFEST_V4_1,
  runAuditGate,
  runRedteamArena,
  runRtlProver,
  runCostRouter,
  runMemoryPromoter,
  buildCanonicalRecordString,
  buildSuiteCanonicalMessage,
  suiteInputSha256,
  sha256Hex,
  verifyEd25519Hex,
  verifySuiteReceiptWeb,
  verifyFullBundle,
} from "../public/scripts/verifier-core.js";
import worker from "../src/worker.js";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const PUB = join(SITE, "public");
const docRaw = readFileSync(join(PUB, "data/forensic-dossiers.json"), "utf8");
const doc = JSON.parse(docRaw);
const PUB_HEX = doc.signing.public_key_hex;

// Real RFC 8410 Ed25519 PKCS#8 ASN.1 prefix for 32-byte RFC 8032 seed
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function createDiskKvStore(rootDir) {
  mkdirSync(rootDir, { recursive: true });
  const keyPath = (key) =>
    join(rootDir, createHash("sha256").update(String(key)).digest("hex") + ".json");
  return {
    async get(key) {
      const p = keyPath(key);
      if (!existsSync(p)) return null;
      const entry = JSON.parse(readFileSync(p, "utf8"));
      if (entry.expiresAtMs && Date.now() > entry.expiresAtMs) return null;
      return entry.value;
    },
    async put(key, value, opts = {}) {
      const ttl = opts?.expirationTtl ? Number(opts.expirationTtl) * 1000 : null;
      writeFileSync(
        keyPath(key),
        JSON.stringify({
          key: String(key),
          value: String(value),
          expiresAtMs: ttl ? Date.now() + ttl : null,
        })
      );
    },
  };
}

// Generate a real RFC 8032 keypair and signed bundle via isolated stdlib Python CLI once per run
const cliSignedWorkspace = (() => {
  const dir = mkdtempSync(join(tmpdir(), "vc-worker-v4-"));
  const keyFile = join(dir, "worker-key.json");
  const signedBundleFile = join(dir, "forensic-dossiers.signed.json");
  execFileSync(
    "python3",
    ["-I", join(PUB, "releases/vericull_cli.py"), "keygen", "--out", keyFile],
    { encoding: "utf8" }
  );
  execFileSync(
    "python3",
    [
      "-I",
      join(PUB, "releases/vericull_cli.py"),
      "sign",
      "--in",
      join(PUB, "data/forensic-dossiers.json"),
      "--key-file",
      keyFile,
      "--out",
      signedBundleFile,
    ],
    { encoding: "utf8" }
  );
  const keyObj = JSON.parse(readFileSync(keyFile, "utf8"));
  const pkcs8Bytes = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(keyObj.seed_hex, "hex")]);
  const signedRaw = readFileSync(signedBundleFile, "utf8");
  return {
    rootDir: dir,
    keyFile,
    pubHex: keyObj.public_key_hex,
    pkcs8B64: pkcs8Bytes.toString("base64"),
    signedRaw,
  };
})();

process.on("exit", () => {
  rmSync(cliSignedWorkspace.rootDir, { recursive: true, force: true });
});

function createWorkerRuntime({ withKey = true, withKv = true, withTokenStore = true } = {}) {
  const kvDir = mkdtempSync(join(cliSignedWorkspace.rootDir, "kv-"));
  const kv = withKv ? createDiskKvStore(kvDir) : null;
  return {
    pubHex: cliSignedWorkspace.pubHex,
    env: {
      VERICULL_ED25519_PKCS8_B64: withKey ? cliSignedWorkspace.pkcs8B64 : null,
      VERICULL_PUBLISHER_PUBLIC_KEY_HEX: cliSignedWorkspace.pubHex,
      VERICULL_STORE: kv,
      VERICULL_TOKENS: withTokenStore ? createTestTokenBinding(kv) : null,
      ASSETS: {
        async fetch(req) {
          const u = new URL(req.url);
          if (u.pathname === "/data/forensic-dossiers.json") {
            return new Response(cliSignedWorkspace.signedRaw, {
              status: 200,
              headers: { "content-type": "application/json; charset=utf-8" },
            });
          }
          const diskFile = join(PUB, u.pathname);
          if (existsSync(diskFile)) {
            return new Response(readFileSync(diskFile), { status: 200 });
          }
          return new Response("not found", { status: 404 });
        },
      },
    },
  };
}

test("1. Full v4 bundle passes bit-exact VCVD + SHA-256 + RFC 8032 Ed25519 verification", async () => {
  assert.equal(VERICULL_VERSION, "4.0.0");
  const res = await verifyFullBundle(doc, doc.bundle_sha256, PUB_HEX);
  assert.equal(res.allIntact, true);
  assert.equal(res.bundleMatches, true);
  assert.equal(res.bundleSigValid, true);
  assert.equal(res.computedBundleSha256, doc.bundle_sha256);
  assert.equal(res.results.length, 5);
  assert.equal(doc.router_model.version, "vericull-gbdt-v4-64t");
  assert.equal(doc.router_model.trees.length, 64);
  assert.equal(doc.router_model.num_features, 36);
});

test("2. CASE-01 culls comment-shadowed HPACK sink while preserving '\"' char literal (0xaf945cb54ebb13e9)", () => {
  const rec = doc.dossiers[0];
  const adj = adjudicateRecord(rec, doc.router_model, doc.pattern_catalog);
  assert.equal(adj.verdictState, 0);
  assert.equal(adj.verdictCode, "CULLED_UNANCHORED_CLAIM");
  assert.equal(adj.routerAction, 0);
  assert.equal(adj.claimsPassed, 1);
  assert.equal(adj.failedClaimIndex, 1);
  assert.deepEqual(adj.matchedOffsets, [124, -1]);
  assert.deepEqual(adj.commentShadowOffsets, [-1, 288]);
  assert.equal(adj.tpProbability, 0.0092);
  assert.equal(adj.bestPatternId, "VCPC-01-HPACK-SHADOW");
  assert.equal(adj.provenanceSealHash, "0xaf945cb54ebb13e9");
});

test("3. CASE-02 quarantines Rust TLS record frame guard with lifetime 'a intact (0x048f7db11648c266)", () => {
  const rec = doc.dossiers[1];
  const adj = adjudicateRecord(rec, doc.router_model, doc.pattern_catalog);
  assert.equal(adj.verdictState, 1);
  assert.equal(adj.verdictCode, "QUARANTINED_GUARDED_PATH");
  assert.equal(adj.routerAction, 1);
  assert.equal(adj.highestStage, 0);
  assert.equal(adj.tpProbability, 0.3890);
  assert.equal(adj.bestPatternId, "VCPC-02-TLS-SLICE-GUARD");
  assert.equal(adj.provenanceSealHash, "0x048f7db11648c266");
});

test("4. CASE-03 proves Go Raft lease lock absence even when TryLock sits in // comment (0xd9f6876f9f026b4b)", () => {
  const rec = doc.dossiers[2];
  const adj = adjudicateRecord(rec, doc.router_model, doc.pattern_catalog);
  assert.equal(adj.verdictState, 2);
  assert.equal(adj.verdictCode, "VERIFIED_STATIC_INVARIANT");
  assert.equal(adj.routerAction, 2);
  assert.equal(adj.claimsPassed, 2);
  assert.deepEqual(adj.matchedOffsets, [235, -1]);
  assert.ok(adj.commentShadowOffsets[1] > 0);
  assert.equal(adj.tpProbability, 0.9690);
  assert.equal(adj.bestPatternId, "VCPC-03-RAFT-LEASE-LOCK");
  assert.equal(adj.provenanceSealHash, "0xd9f6876f9f026b4b");
});

test("5. CASE-04 caps flaky 2/8 vhost UAF at S2_CORRUPT under VC-R04 Wilson quorum (0x7ae63ac61cbdece1)", () => {
  const rec = doc.dossiers[3];
  const adj = adjudicateRecord(rec, doc.router_model, doc.pattern_catalog);
  assert.equal(adj.reproQuorumMet, false);
  assert.equal(adj.flakyCapped, true);
  assert.equal(adj.highestStage, 2);
  assert.equal(adj.verdictState, 3);
  assert.equal(adj.verdictCode, "VERIFIED_FLAKY_FAULT");
  assert.equal(adj.bestPatternId, "VCPC-04-VHOST-REFCOUNT-UAF");
  assert.equal(adj.provenanceSealHash, "0x7ae63ac61cbdece1");
});

test("6. CASE-05 verifies 9/10 KASAN AF_XDP UMEM S4_IMPACT with Wilson >= 0.50 (0x6aab225a970e6c19)", () => {
  const rec = doc.dossiers[4];
  // R2 V1-4: CASE-05 is a signed legacy record (no adjudication_semantics); it replays under the
  // authenticated legacy aggregate semantics. Issuing the same inputs anew without per-stage
  // counts must NOT certify S4.
  assert.equal(adjudicateRecord(rec, doc.router_model, doc.pattern_catalog).highestStage < 4, true);
  const adj = replayAdjudicateRecord(rec, doc.router_model, doc.pattern_catalog);
  assert.equal(adj.reproQuorumMet, true);
  assert.equal(adj.flakyCapped, false);
  assert.equal(adj.highestStage, 4);
  assert.equal(adj.verdictState, 4);
  assert.equal(adj.verdictCode, "VERIFIED_DETERMINISTIC_IMPACT");
  assert.equal(adj.tpProbability, 0.9863);
  assert.ok(adj.wilsonCi95[0] > 0.59);
  assert.equal(adj.bestPatternId, "VCPC-05-XSK-UMEM-HEADROOM");
  assert.equal(adj.provenanceSealHash, "0x6aab225a970e6c19");
});

test("7. 7-mode lexer handles '\"', '\\\\', '/', '// ... \\\\\\n', Rust 'a & r#\"...\"#, and C++11 R\"delim(...)delim\"", () => {
  const tricky =
    "char q = '\"'; char sl = '\\\\'; char dv = '/';\n" +
    "// spliced line comment \\\n" +
    "spliced_shadow_call(x);\n" +
    "pub fn parse<'a, 'b>(s: &'a str) -> &'b str {\n" +
    '    let rs = r#"// not_a_comment_in_rust_raw /* x */"#;\n' +
    '    const char *cp = R"vc(// not_a_comment_in_cpp_raw /* y */)vc";\n' +
    "    /* block_shadow_call(z); */\n" +
    "    real_active_call(s);\n" +
    "}\n";

  const lex = classifyLexicalBytes(tricky);
  assert.ok(lex.lexStats.code_bytes > 100);
  assert.ok(lex.lexStats.comment_bytes > 40);
  assert.ok(lex.lexStats.literal_bytes > 60);

  const sw = sweepNeedlesAhoCorasick(tricky, [
    { needle: "real_active_call(s);", span_start: 0, span_end: 0, must_be_absent: 0 },
    { needle: "pub fn parse<'a, 'b>", span_start: 0, span_end: 0, must_be_absent: 0 },
    { needle: "not_a_comment_in_rust_raw", span_start: 0, span_end: 0, must_be_absent: 0 },
    { needle: "not_a_comment_in_cpp_raw", span_start: 0, span_end: 0, must_be_absent: 0 },
    { needle: "spliced_shadow_call(x);", span_start: 0, span_end: 0, must_be_absent: 1 },
    { needle: "block_shadow_call(z);", span_start: 0, span_end: 0, must_be_absent: 1 },
  ]);
  // The raw-string contents are literals: a positive claim does not anchor on them and their
  // first inactive offset is recorded. Everything else passes.
  assert.equal(sw.passedCount, 4);
  assert.equal(sw.failedIndex, 2);
  assert.deepEqual([sw.matchedOffsets[2], sw.matchedOffsets[3]], [-1, -1]);
  assert.ok(sw.commentShadowOffsets[2] >= 0);
  assert.ok(sw.commentShadowOffsets[3] >= 0);
  assert.ok(sw.commentShadowOffsets[4] >= 0);
  assert.ok(sw.commentShadowOffsets[5] >= 0);

  // The `//` and `/* */` inside the raw strings did not open comments: the same bytes are
  // found by absence claims, which fail on any occurrence outside a comment.
  const rawAbsence = sweepNeedlesAhoCorasick(tricky, [
    { needle: "not_a_comment_in_rust_raw", span_start: 0, span_end: 0, must_be_absent: 1 },
    { needle: "not_a_comment_in_cpp_raw", span_start: 0, span_end: 0, must_be_absent: 1 },
  ]);
  assert.equal(rawAbsence.passedCount, 0);
  assert.ok(rawAbsence.matchedOffsets[0] >= 0 && rawAbsence.matchedOffsets[1] >= 0);
});

test("8. VERICULL_MAX_CLAIMS = 32 boundary accepts 32 claims and rejects 33 claims fail-closed", () => {
  assert.equal(VERICULL_MAX_CLAIMS, 32);
  const src = Array.from({ length: 33 }, (_, i) => `sym_${i}();`).join("\n");
  const claims32 = Array.from({ length: 32 }, (_, i) => ({
    needle: `sym_${i}();`,
    span_start: 0,
    span_end: 0,
    must_be_absent: 0,
  }));
  const sw32 = sweepNeedlesAhoCorasick(src, claims32);
  assert.equal(sw32.passedCount, 32);

  const claims33 = [
    ...claims32,
    { needle: "sym_32();", span_start: 0, span_end: 0, must_be_absent: 0 },
  ];
  assert.throws(() => sweepNeedlesAhoCorasick(src, claims33), /1\.\.32|VERICULL_MAX_CLAIMS|32/);
});

test("9. Uncommenting Go TryLock guard in CASE-03 refutes negative absence claim #2", () => {
  const rec = structuredClone(doc.dossiers[2]);
  rec.source_snippet = rec.source_snippet.replace(
    "// disabled during benchmark: if !node.mu.TryLock() { return ErrLeaseContended }",
    "if !node.mu.TryLock() { return ErrLeaseContended }"
  );
  const adj = adjudicateRecord(rec, doc.router_model, doc.pattern_catalog);
  assert.equal(adj.verdictState, 0);
  assert.equal(adj.failedClaimIndex, 1);
});

test("10. Mutating CASE-05 needle or CASE-04 repro_passes breaks Ed25519, VCVD & SHA-256", async () => {
  const copy1 = structuredClone(doc);
  copy1.dossiers[4].claims[1].needle = "hallucinated_xsk_overflow_sink(frame_slot);";
  const adj1 = adjudicateRecord(copy1.dossiers[4], copy1.router_model, copy1.pattern_catalog);
  assert.equal(adj1.verdictState, 0);
  const full1 = await verifyFullBundle(copy1, doc.bundle_sha256, PUB_HEX);
  assert.equal(full1.allIntact, false);
  assert.equal(full1.results[4].sigValid, false);

  const copy2 = structuredClone(doc);
  copy2.dossiers[3].repro_passes = 7;
  const full2 = await verifyFullBundle(copy2, doc.bundle_sha256, PUB_HEX);
  assert.equal(full2.allIntact, false);
  assert.equal(full2.results[3].sealMatches, false);
  assert.equal(full2.results[3].shaMatches, false);
  assert.equal(full2.results[3].sigValid, false);
});

test("11. VC-R04 Wilson 95% quorum enforces attempts >= 4 AND wilsonLower >= 0.50", () => {
  const rec = structuredClone(doc.dossiers[3]);
  // 3/3 has 100% point rate, but attempts < 4 AND Wilson 95% lower bound = 0.4385 < 0.50 -> capped at S2
  rec.repro_passes = 3;
  rec.repro_attempts = 3;
  assert.equal(adjudicateRecord(rec, doc.router_model, doc.pattern_catalog).highestStage, 2);

  // 4/4 has attempts = 4 AND Wilson 95% lower bound = 0.5101 >= 0.50 -> reaches S4 (stage_mask = 0x1f)
  rec.repro_passes = 4;
  rec.repro_attempts = 4;
  // R2 V1-4: issuance certifies S4 only from the S4 runs themselves, so the 4/4 stage counts are
  // supplied; without them the same aggregate never certifies S4.
  assert.equal(adjudicateRecord(rec, doc.router_model, doc.pattern_catalog).highestStage < 4, true);
  assert.equal(adjudicateRecord({ ...rec, s3_passes: 4, s4_passes: 4 }, doc.router_model, doc.pattern_catalog).highestStage, 4);
  assert.equal(adjudicateRecord({ ...rec, s3_passes: 3, s4_passes: 3 }, doc.router_model, doc.pattern_catalog).highestStage, 2);

  assert.deepEqual(computeWilsonCi95(0, 0), [0.0, 1.0]);
  assert.deepEqual(computeWilsonCi95(0, 5), [0.0, 0.4345]);
});

test("12. VC-R02 strict finite guard: 0.0 logit -> P=0.5000, while NaN / Inf throw fail-closed", () => {
  const zeroTree = [{ si: [0], sc: [0], lc: [-1], rc: [-1], bw: [0] }];
  const feats = new Float32Array(VERICULL_NUM_FEATURES);
  const rZero = evalGbdt(zeroTree, 0.0, feats);
  assert.equal(rZero.tpProbability, 0.5);
  assert.equal(rZero.routerAction, 1);

  assert.throws(() => evalGbdt(zeroTree, Number.NaN, feats), /VC-R02/);
  assert.throws(() => evalGbdt(zeroTree, Number.POSITIVE_INFINITY, feats), /VC-R02/);

  const badFeats = new Float32Array(VERICULL_NUM_FEATURES);
  badFeats[11] = Number.NaN;
  assert.throws(() => evalGbdt(zeroTree, 0.0, badFeats), /VC-R02/);
});

test("13. GBDT v4 3-band action thresholds (<0.30 CULL, <0.70 QUARANTINE, >=0.70 ESCALATE)", () => {
  const mk = (w) => [{ si: [0], sc: [0], lc: [-1], rc: [-1], bw: [w] }];
  const feats = new Float32Array(VERICULL_NUM_FEATURES);
  assert.equal(evalGbdt(mk(-2.0), 0.0, feats).routerAction, 0); // P=0.1192 -> ACTION_CULL
  assert.equal(evalGbdt(mk(0.0), 0.0, feats).routerAction, 1);  // P=0.5000 -> ACTION_QUARANTINE
  assert.equal(evalGbdt(mk(1.5), 0.0, feats).routerAction, 2);  // P=0.8176 -> ACTION_ESCALATE
});

test("14. Aho-Corasick failure + dictionary suffix links and VC-R01 empty-claim fail-closed rules", () => {
  const sw = sweepNeedlesAhoCorasick("ushers", [
    { needle: "he", span_start: 0, span_end: 0, must_be_absent: 0 },
    { needle: "she", span_start: 0, span_end: 0, must_be_absent: 0 },
    { needle: "his", span_start: 0, span_end: 0, must_be_absent: 1 },
    { needle: "hers", span_start: 0, span_end: 0, must_be_absent: 0 },
  ]);
  assert.equal(sw.passedCount, 4);
  assert.deepEqual(sw.matchedOffsets, [2, 1, -1, 2]);

  const swZero = sweepNeedlesAhoCorasick("int main(void) { return 0; }\n", []);
  assert.equal(swZero.passedCount, 0);
  assert.equal(swZero.failedIndex, 0);

  assert.throws(
    () =>
      sweepNeedlesAhoCorasick("abc", [
        { needle: "", span_start: 0, span_end: 0, must_be_absent: 0 },
      ]),
    /VC-R01/
  );
});

test("15. VCSF-36 feature extractor & VCPC BM25/IDF Pattern Catalog distinguish all 5 dossiers", () => {
  const f0 = extractFeatures36(doc.dossiers[0]);
  assert.equal(f0.length, 36);

  const winners = doc.dossiers.map(
    (r) => adjudicateRecord(r, doc.router_model, doc.pattern_catalog).bestPatternId
  );
  assert.equal(new Set(winners).size, 5);

  const noneRes = evalPatternCatalog("zzzz_unmatched_token_9999", 0, doc.pattern_catalog);
  assert.equal(noneRes.bestPatternId, "NONE");
  assert.equal(noneRes.topPatternScore, 0);
});

test("16. Cross-language bit-exact parity across all 5 Suite Services (JS == Python CLI == Ed25519 Receipt)", async () => {
  for (const svc of ["audit", "arena", "rtl-prove", "route-budget", "memory-promote"]) {
    const presetEntry = doc.suite_presets[svc];
    let jsRes;
    if (svc === "audit") jsRes = runAuditGate(presetEntry.payload);
    else if (svc === "arena") jsRes = runRedteamArena(presetEntry.payload);
    else if (svc === "rtl-prove") jsRes = await runRtlProver(presetEntry.payload);
    else if (svc === "route-budget") {
      jsRes = runCostRouter(presetEntry.payload, doc.router_model, doc.pattern_catalog);
    } else if (svc === "memory-promote") {
      jsRes = await runMemoryPromoter(presetEntry.payload);
    }

    // R5-8: regenerated presets are input-bound v4.1 receipts; the pinned digest also covers
    // the digest of the preset payload, hashed independently here.
    assert.equal(presetEntry.expected_receipt.schema, "vericull.suite-receipt.v4.1");
    const canonMsg = buildSuiteCanonicalMessage(svc, jsRes, await suiteInputSha256(svc, presetEntry.payload));
    const jsSha = await sha256Hex(canonMsg);
    assert.equal(
      jsSha,
      presetEntry.expected_receipt.receipt_sha256,
      `JS vs pinned receipt SHA-256 mismatch for ${svc}`
    );

    const webVer = await verifySuiteReceiptWeb(presetEntry.expected_receipt, PUB_HEX);
    assert.equal(webVer.valid, true, `WebCrypto Ed25519 suite receipt verification failed for ${svc}`);

    const cliArg = svc === "rtl-prove" ? "RTL-01" : "default";
    const pyOut = JSON.parse(
      execFileSync(
        "python3",
        ["-I", join(PUB, "releases/vericull_cli.py"), svc, "--preset", cliArg],
        { encoding: "utf8" }
      )
    );
    // R4 N6: the CLI emits a v4.1 receipt that also signs the digest of the preset payload.
    assert.equal(pyOut.schema, "vericull.suite-receipt.v4.1");
    assert.equal(pyOut.input_sha256, await suiteInputSha256(svc, presetEntry.payload));
    assert.equal(
      pyOut.receipt_sha256,
      await sha256Hex(buildSuiteCanonicalMessage(svc, jsRes, pyOut.input_sha256)),
      `Python CLI vs JS SHA-256 mismatch for ${svc}`
    );
  }

  // Also verify all 3 Corvel Dry-Lab RTL presets (RTL-01 proved, RTL-02 trojan detected, RTL-03 reset violated)
  assert.equal(doc.rtl_presets.length, 3);
  const statuses = [];
  for (const rp of doc.rtl_presets) {
    const res = await runRtlProver(rp.payload);
    statuses.push(res.prover_status);
    const v = await verifySuiteReceiptWeb(rp.expected_receipt, PUB_HEX);
    assert.equal(v.valid, true);
  }
  assert.equal(statuses[0], "RTL_REPORTED_QUORUM_MET");
  assert.equal(doc.rtl_presets[0].expected_receipt.result.regression_trials.reported_quorum_met, true);
  assert.equal(doc.rtl_presets[0].expected_receipt.result.regression_trials.quorum_verified, false);
  assert.equal(statuses[1], "INVARIANT_VIOLATION");
  assert.equal(statuses[2], "LATCH_HAZARD_HOLD");
});

test("17. Native C11/C++17 smoke test binary runs and matches 7-mode VCVD seal", () => {
  const out = execFileSync("make", ["-C", join(SITE, "native"), "smoke"], { encoding: "utf8" });
  // Verified locally on AppleClang arm64; signed public/audit/cloud-runs.json records
  // native_smoke_ok=true and make_test_ok=true with js_runtime_verified=false (not the hex
  // VCVD value itself), so Linux GCC/Clang hex-seal equality is first checked by hosted CI.
  // Note LIM-08 libm expf() dependence inside provenance_seal_hash; also enforced in example_c_smoke.c.
  assert.ok(out.includes("v4.0.0 ABI 401 C11 smoke passed (VCVD=0x0fad7b2edc9689c0)"));
});

test("18. Pure-stdlib GBDT v4 trainer (train_vericull_gbdt.py) is bit-deterministic under python3 -I", () => {
  const dir = mkdtempSync(join(tmpdir(), "vc-gbdt-v4-det-"));
  try {
    mkdirSync(join(dir, "tools"), { recursive: true });
    mkdirSync(join(dir, "corpus"), { recursive: true });
    mkdirSync(join(dir, "vericull"), { recursive: true });
    for (const f of ["__init__.py", "core.py", "suite.py"]) {
      writeFileSync(join(dir, "vericull", f), readFileSync(join(SITE, "vericull", f)));
    }
    writeFileSync(
      join(dir, "corpus", "vericull_benchmark_v4.jsonl"),
      readFileSync(join(SITE, "corpus/vericull_benchmark_v4.jsonl"))
    );
    const tmpScript = join(dir, "tools", "train_vericull_gbdt.py");
    writeFileSync(tmpScript, readFileSync(join(SITE, "tools/train_vericull_gbdt.py")));
    execFileSync("python3", ["-I", tmpScript], { encoding: "utf8" });
    const outModel = join(dir, "native", "vericull-gbdt-v4.json");
    const shaTrained = createHash("sha256").update(readFileSync(outModel)).digest("hex");
    const shaPinned = createHash("sha256")
      .update(readFileSync(join(SITE, "native/vericull-gbdt-v4.json")))
      .digest("hex");
    assert.equal(shaTrained, shaPinned);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("19. Worker fails closed (HTTP 503) when signing key or KV is absent, and rejects NaN confidence (HTTP 400)", async () => {
  const ctxNoKey = createWorkerRuntime({ withKey: false, withKv: true });
  const healthRes = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/health"),
    ctxNoKey.env
  );
  assert.equal(healthRes.status, 200);
  const health = await healthRes.json();
  assert.equal(health.version, "4.0.0");
  assert.equal(health.license, "MIT OR Apache-2.0");
  assert.equal(health.services.length, 5);
  assert.equal(health.engine.router_trees, 64);
  assert.equal(health.engine.lexer_modes, 7);
  assert.equal(health.engine.max_claims, 32);
  assert.equal(health.signing.signing_ready, false);

  const adjNoKey = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/adjudicate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(doc.dossiers[0]),
    }),
    ctxNoKey.env
  );
  assert.equal(adjNoKey.status, 503);

  const suiteNoKey = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/suite/audit", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(doc.suite_presets.audit.payload),
    }),
    ctxNoKey.env
  );
  assert.equal(suiteNoKey.status, 503);

  const ctxNoKv = createWorkerRuntime({ withKey: true, withKv: false });
  const adjNoKv = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/adjudicate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(doc.dossiers[0]),
    }),
    ctxNoKv.env
  );
  assert.equal(adjNoKv.status, 503);

  const ctxOk = createWorkerRuntime();
  const badConf = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/adjudicate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        source_snippet: "int x = 0;\n",
        claims: [{ needle: "int x", span_start: 0, span_end: 0, must_be_absent: 0 }],
        telemetry: { confidence: "not-a-number" },
      }),
    }),
    ctxOk.env
  );
  assert.equal(badConf.status, 400);
});

test("20. Worker POST /api/v1/adjudicate + /api/v1/sarif-gate + /api/v1/verify sign & verify V4 receipts", async () => {
  const ctx = createWorkerRuntime();
  const adjRes = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/adjudicate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        case_id: "API-TEST-V4-01",
        file_path: "src/http2/hpack_decoder.c",
        vuln_class: "CWE-787",
        source_snippet:
          "int hpack_parse(char *buf) {\n  char q = '\"';\n  // shadow_sink(buf);\n  return hpack_check_len(buf, q);\n}\n",
        claims: [
          { needle: "hpack_check_len(buf, q)", span_start: 0, span_end: 0, must_be_absent: 0 },
          { needle: "shadow_sink(buf)", span_start: 0, span_end: 0, must_be_absent: 0 },
        ],
      }),
    }),
    ctx.env
  );
  assert.equal(adjRes.status, 200);
  const body = await adjRes.json();
  assert.equal(body.dossier.verdict_state, 0);
  assert.ok(body.dossier.comment_shadow_offsets[1] > 0);
  assert.ok(body.receipt_id.startsWith("rcpt_"));

  const storedRes = await worker.fetch(
    new Request(`https://vericull.risconlabs.com/api/v1/receipts/${body.receipt_id}`),
    ctx.env
  );
  assert.equal(storedRes.status, 200);

  const verRes = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ dossier: body.dossier, public_key_hex: ctx.pubHex }),
    }),
    ctx.env
  );
  const verJson = await verRes.json();
  assert.equal(verJson.valid, true);
  assert.equal(verJson.ed25519_valid, true);

  // Raw top-level SARIF 2.1.0 document (`sample-pr-scan.sarif.json`)
  const sarifRaw = readFileSync(join(PUB, "releases/sample-pr-scan.sarif.json"), "utf8");
  const gateRes = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/sarif-gate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: sarifRaw,
    }),
    ctx.env
  );
  assert.equal(gateRes.status, 200);
  const gated = await gateRes.json();
  assert.equal(gated.gate_passed, false);
  assert.equal(gated.summary.total_sarif_results, 3);
  assert.equal(gated.summary.culled_unanchored, 1);
  // R5-5: two findings block. Under gate policy v2 the summary signs the deterministic
  // confirmations and the score-driven escalations as separate counts that add up to `blocking`.
  assert.equal(gated.summary.gate_policy, "vericull.gate-policy.v2");
  assert.equal(gated.summary.blocking, 2);
  assert.equal(
    gated.summary.confirmed_blocking_findings + gated.summary.escalated_blocking_findings,
    gated.summary.blocking
  );
  assert.equal(
    gated.summary.confirmed_blocking_findings,
    gated.dossiers.filter((d) => d.verdict_state === 2 || d.verdict_state === 4).length
  );

  // R2 V1-2: new SARIF batches are sealed under bundle-manifest v4.1, whose signature also covers
  // the digests of the model and catalog that adjudicated them; the legacy v4 message no longer
  // verifies for a new batch.
  const hashes = gated.dossiers.map((d) => d.record_sha256);
  assert.equal(gated.signing.bundle_manifest, BUNDLE_MANIFEST_V4_1);
  const receiptMsg = buildBundleMessage(
    hashes,
    BUNDLE_MANIFEST_V4_1,
    gated.signing.model_trees_sha256,
    gated.signing.pattern_catalog_sha256
  );
  assert.equal(
    await verifyEd25519Hex(ctx.pubHex, receiptMsg, gated.signing.bundle_signature_hex),
    true
  );
  assert.equal(
    await verifyEd25519Hex(ctx.pubHex, "VERICULL-BUNDLE-V4\n" + hashes.join("\n"), gated.signing.bundle_signature_hex),
    false
  );
});

test("21. Worker POST /api/v1/suite/* executes all 5 Suite services, signs VERICULL-SUITE-V4, and passes CLI verify", async () => {
  const ctx = createWorkerRuntime();
  const dir = mkdtempSync(join(tmpdir(), "vc-suite-worker-"));
  try {
    for (const svc of ["audit", "arena", "rtl-prove", "route-budget", "memory-promote"]) {
      const res = await worker.fetch(
        new Request(`https://vericull.risconlabs.com/api/v1/suite/${svc}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(doc.suite_presets[svc].payload),
        }),
        ctx.env
      );
      assert.equal(res.status, 200, `Suite endpoint ${svc} returned ${res.status}`);
      const signedReceipt = await res.json();
      assert.equal(signedReceipt.schema, "vericull.suite-receipt.v4.1");
      assert.equal(signedReceipt.service, svc);
      assert.equal(signedReceipt.input_sha256, await suiteInputSha256(svc, doc.suite_presets[svc].payload));

      const verApi = await worker.fetch(
        new Request("https://vericull.risconlabs.com/api/v1/verify", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ ...signedReceipt, public_key_hex: ctx.pubHex }),
        }),
        ctx.env
      );
      const verJson = await verApi.json();
      assert.equal(verJson.valid, true, `/api/v1/verify failed on suite receipt ${svc}`);

      const rcptFile = join(dir, `suite-${svc}.json`);
      writeFileSync(rcptFile, JSON.stringify(signedReceipt, null, 2));
      const cliOut = execFileSync(
        "python3",
        ["-I", join(PUB, "releases/vericull_cli.py"), "verify", rcptFile, "--key", ctx.pubHex],
        { encoding: "utf8" }
      );
      assert.match(cliOut, new RegExp(`VERIFIED suite receipt \\[${svc}\\]`));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("22. Worker issues vc_oss_ key with suite-api scope, decrements quota on /api/v1/suite/audit, and records VC-OSS attestation", async () => {
  const ctx = createWorkerRuntime();
  const issueRes = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/tokens/issue", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        org_slug: "riscon-suite-oss",
        contact_email: "sec@risconlabs.com",
        scope: "suite-api",
      }),
    }),
    ctx.env
  );
  assert.equal(issueRes.status, 201);
  const issued = await issueRes.json();
  assert.ok(issued.token.startsWith("vc_oss_"));
  assert.equal(issued.scope, "suite-api");
  assert.equal(issued.quota_remaining, 500);

  const suiteRes = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/suite/audit", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${issued.token}`,
      },
      body: JSON.stringify(doc.suite_presets.audit.payload),
    }),
    ctx.env
  );
  assert.equal(suiteRes.status, 200);
  assert.equal(suiteRes.headers.get("x-vericull-quota-remaining"), "499");

  const forgedToken = issued.token.slice(0, -2) + (issued.token.endsWith("00") ? "ff" : "00");
  const badRes = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/tokens/inspect", {
      headers: { authorization: `Bearer ${forgedToken}` },
    }),
    ctx.env
  );
  assert.equal(badRes.status, 401);

  const attRes = await worker.fetch(
    new Request("https://vericull.risconlabs.com/api/v1/attestations", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        org_name: "Open Silicon Verification Lab",
        contact_email: "enclave@openlab.org",
        deployment_profile: "airgap-c11",
        repo_count: 14,
        target_stack: "Verilator + CodeQL + QEMU KASAN",
        verifier_pubkey_hex: ctx.pubHex,
        deployment_notes: "Air-gapped C11/C++17 shared library + RTL Prover",
      }),
    }),
    ctx.env
  );
  assert.equal(attRes.status, 201);
  const att = await attRes.json();
  const refId = att.attestation.reference_id;
  assert.match(refId, /^VC-OSS-\d{8}-[0-9A-F]{32}$/);

  const dir = mkdtempSync(join(tmpdir(), "vc-attest-v4-"));
  try {
    const p = join(dir, `${refId}.json`);
    writeFileSync(p, JSON.stringify(att, null, 2));
    const out = execFileSync(
      "python3",
      ["-I", join(PUB, "releases/vericull_cli.py"), "verify", p, "--key", ctx.pubHex],
      { encoding: "utf8" }
    );
    assert.match(out, /VERIFIED attestation VC-OSS-.*Ed25519=VALID/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("23. vericull_cli.py local-sarif + kasan-collect + keygen + sign + verify roundtrip under python3 -I", () => {
  const dir = mkdtempSync(join(tmpdir(), "vc-cli-v4-"));
  try {
    const gateOut = join(dir, "local-gate.json");
    const proc = spawnSync(
      "python3",
      [
        "-I",
        join(PUB, "releases/vericull_cli.py"),
        "local-sarif",
        "--sarif",
        join(PUB, "releases/sample-pr-scan.sarif.json"),
        "--model",
        join(PUB, "data/forensic-dossiers.json"),
        "--out",
        gateOut,
      ],
      { encoding: "utf8" }
    );
    assert.equal(proc.status, 2);
    const report = JSON.parse(readFileSync(gateOut, "utf8"));
    assert.equal(report.gate_passed, false);
    assert.equal(report.summary.culled, 1);
    assert.equal(report.summary.blocking, 2);

    const keyPath = join(dir, "self-key.json");
    const signedPath = join(dir, "signed-gate.json");
    execFileSync(
      "python3",
      ["-I", join(PUB, "releases/vericull_cli.py"), "keygen", "--out", keyPath],
      { encoding: "utf8" }
    );
    execFileSync(
      "python3",
      [
        "-I",
        join(PUB, "releases/vericull_cli.py"),
        "sign",
        "--in",
        gateOut,
        "--key-file",
        keyPath,
        "--out",
        signedPath,
      ],
      { encoding: "utf8" }
    );
    const keyObj = JSON.parse(readFileSync(keyPath, "utf8"));
    const verOut = execFileSync(
      "python3",
      [
        "-I",
        join(PUB, "releases/vericull_cli.py"),
        "verify",
        signedPath,
        "--key",
        keyObj.public_key_hex,
        "--model",
        join(PUB, "data/forensic-dossiers.json"),
      ],
      { encoding: "utf8" }
    );
    assert.match(verOut, /VERIFIED 3 dossiers · Ed25519 key fp [0-9a-f]{16}… · bundle [0-9a-f]{64}/);

    // kasan-collect: 8/8 deterministic impact vs 1/6 flaky fault capped by VC-R04
    const srcPath = join(dir, "xsk_umem_pool.c");
    writeFileSync(srcPath, doc.dossiers[4].source_snippet);
    const dirS4 = join(dir, "runs-s4");
    mkdirSync(dirS4);
    for (let i = 1; i <= 8; i++) {
      writeFileSync(
        join(dirS4, `run-${i}.log`),
        "UID_CTX:unpriv_netns\nBUG: KASAN: slab-out-of-bounds Write of size 64\nIMPACT_UMEM_CORRUPTION\n"
      );
    }
    const outS4 = join(dir, "s4.json");
    const runS4 = spawnSync(
      "python3",
      [
        "-I",
        join(PUB, "releases/vericull_cli.py"),
        "kasan-collect",
        "--case-id",
        "TEST-S4",
        "--source",
        srcPath,
        "--claim",
        "memcpy(frame_slot->addr + headroom, pkt_data, pkt_len);",
        "--logs-dir",
        dirS4,
        "--model",
        join(PUB, "data/forensic-dossiers.json"),
        "--out",
        outS4,
      ],
      { encoding: "utf8" }
    );
    assert.equal(runS4.status, 0);
    const resS4 = JSON.parse(readFileSync(outS4, "utf8"));
    assert.equal(resS4.dossier.verdict_state, 4);
    assert.equal(resS4.dossier.highest_stage, 4);

    const dirFlaky = join(dir, "runs-flaky");
    mkdirSync(dirFlaky);
    for (let i = 1; i <= 6; i++) {
      writeFileSync(
        join(dirFlaky, `run-${i}.log`),
        i === 1
          ? "UID_CTX:unpriv_netns\nBUG: KASAN: slab-out-of-bounds Write of size 64\nIMPACT_UMEM_CORRUPTION\n"
          : "clean exit\n"
      );
    }
    const outFlaky = join(dir, "flaky.json");
    spawnSync(
      "python3",
      [
        "-I",
        join(PUB, "releases/vericull_cli.py"),
        "kasan-collect",
        "--case-id",
        "TEST-FLAKY",
        "--source",
        srcPath,
        "--claim",
        "memcpy(frame_slot->addr + headroom, pkt_data, pkt_len);",
        "--logs-dir",
        dirFlaky,
        "--model",
        join(PUB, "data/forensic-dossiers.json"),
        "--out",
        outFlaky,
      ],
      { encoding: "utf8" }
    );
    const resFlaky = JSON.parse(readFileSync(outFlaky, "utf8"));
    assert.equal(resFlaky.dossier.verdict_state, 3);
    assert.equal(resFlaky.dossier.highest_stage, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("24. Release manifest SHA-256 digests match all 9 open-source v4 artifacts on disk byte-for-byte", () => {
  const manifest = JSON.parse(readFileSync(join(PUB, "releases/manifest.json"), "utf8"));
  assert.equal(manifest.version, "4.0.0");
  assert.equal(manifest.license, "MIT OR Apache-2.0");
  assert.equal(manifest.ed25519_public_key_hex, PUB_HEX);
  assert.equal(manifest.canonical_bundle_sha256, doc.bundle_sha256);

  const hdrBytes = readFileSync(join(SITE, "include/vericull_core.h"));
  const cppBytes = readFileSync(join(SITE, "native/vericull_core.cpp"));
  const nativeSrcSha = createHash("sha256")
    .update(hdrBytes)
    .update(Buffer.from("\n"))
    .update(cppBytes)
    .digest("hex");
  assert.equal(manifest.native_source_sha256, nativeSrcSha);
  assert.equal(doc.native_core.native_source_sha256, nativeSrcSha);

  const gbdtSha = createHash("sha256")
    .update(readFileSync(join(SITE, "native/vericull-gbdt-v4.json")))
    .digest("hex");
  assert.equal(manifest.gbdt_model_sha256, gbdtSha);

  const corpusSha = createHash("sha256")
    .update(readFileSync(join(SITE, "corpus/vericull_benchmark_v4.jsonl")))
    .digest("hex");
  assert.equal(manifest.benchmark_corpus_sha256, corpusSha);

  const entries = Object.entries(manifest.artifacts);
  assert.equal(entries.length, 9);
  for (const [name, meta] of entries) {
    const buf = readFileSync(join(PUB, meta.path));
    const sha = createHash("sha256").update(buf).digest("hex");
    assert.equal(buf.length, meta.bytes, `Byte size mismatch for ${name}`);
    assert.equal(sha, meta.sha256, `SHA-256 mismatch for ${name}`);
  }
});

test("25. Signed SARIF gate distinguishes review required, zero findings, and malformed input", async () => {
  const ctx = createWorkerRuntime();
  const origin = "https://vericull.example";
  const post = (path, body) => worker.fetch(new Request(origin + path, {
    method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json" },
  }), ctx.env);
  const review = await post("/api/v1/sarif-gate", { candidates: [{ source_snippet: "int x = 1;", claims: [] }] });
  assert.equal(review.status, 200);
  const receipt = await review.json();
  assert.equal(receipt.summary.gate_status, "REVIEW_REQUIRED");
  assert.equal(receipt.summary.review_required, 1);
  assert.equal(receipt.gate_passed, false);
  assert.equal((await (await post("/api/v1/verify", receipt)).json()).valid, true);

  // R2 P2-N1: a zero-finding pass needs a supported SARIF 2.1.0 log naming its tool; a bare
  // `{ runs: [{ results: [] }] }` is not evidence that a scan ran and is refused.
  const bare = await post("/api/v1/sarif-gate", { sarif: { runs: [{ results: [] }] } });
  assert.equal(bare.status, 400);
  const empty = await post("/api/v1/sarif-gate", {
    sarif: { version: "2.1.0", runs: [{ tool: { driver: { name: "scanner" } }, results: [] }] },
  });
  assert.equal(empty.status, 200);
  const emptyReceipt = await empty.json();
  assert.equal(emptyReceipt.summary.gate_status, "PASSED");
  assert.equal(emptyReceipt.gate_passed, true);
  assert.equal((await (await post("/api/v1/verify", emptyReceipt)).json()).valid, true);

  const malformed = await post("/api/v1/sarif-gate", { sarif: { runs: [{}] } });
  assert.equal(malformed.status, 400);
  const tooMany = await post("/api/v1/sarif-gate", { candidates: Array(51).fill({ source_snippet: "int x = 1;", claims: [] }) });
  assert.equal(tooMany.status, 413);
});

test("26. A signer that does not match the reference bundle cannot issue receipts", async () => {
  const ctx = createWorkerRuntime();
  ctx.env.VERICULL_ED25519_PKCS8_B64 = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.alloc(32, 8)]).toString("base64");
  const res = await worker.fetch(new Request("https://vericull.example/api/v1/adjudicate", {
    method: "POST", body: JSON.stringify({ source_snippet: "int x = 1;", claims: [{ needle: "x" }] }),
  }), ctx.env);
  assert.equal(res.status, 503);
  assert.equal((await res.json()).error, "signing_key_unconfigured");
});
