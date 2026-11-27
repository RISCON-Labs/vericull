// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Node.js runtime of the Phase 9 Clean-Room C11 cross-family parity verifier.
// Evaluates FNV-1a64 identifier tokens, 124 binary32 Wilson pairs, 5 signed ABI 401
// dossiers, 72 pre-committed ABI 402 S-PUB cases (including independent VCSF-36 features,
// positive_anchor_ok, static_invariant_polarity_ok, Wilson bounds, and S3/S4 quorums),
// and 6 malformed VC-R02/R3-15 GBDT models against public/scripts/verifier-core.js.
//
// Usage: node tools/eval_phase9_js.mjs <tasks.json> <dossiers.json> <spub.json> <router-model.json>
import fs from "node:fs";
import * as core from "../public/scripts/verifier-core.js";

function f32BitsHex(x) {
  const f = new Float32Array(1);
  f[0] = x;
  const u = new Uint32Array(f.buffer)[0] >>> 0;
  return "0x" + u.toString(16).padStart(8, "0");
}

function f32FromBitsHex(hex) {
  const u = new Uint32Array(1);
  u[0] = parseInt(hex, 16) >>> 0;
  return new Float32Array(u.buffer)[0];
}

const tasks = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const dossiersDoc = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const spubDoc = JSON.parse(fs.readFileSync(process.argv[4], "utf8"));
const routerModel = JSON.parse(fs.readFileSync(process.argv[5], "utf8"));

const out = {
  node: process.version,
  fnv1a64: {},
  wilson: {},
  dossiers: {},
  spub: {},
  vcr02: {},
};

for (const item of tasks.fnv1a64 || []) {
  const hashes = core.tokenizeIdentifierHashes(item.identifier);
  out.fnv1a64[item.id] = hashes.length === 1 ? hashes[0] : "ERR_COUNT_" + hashes.length;
}

for (const item of tasks.wilson || []) {
  const [lo, hi] = core.computeWilsonCi95Raw(item.k, item.n);
  const quorum = item.n >= 4 && Math.fround(lo) >= Math.fround(0.5);
  out.wilson[item.id] = {
    lo_bits_hex: f32BitsHex(lo),
    hi_bits_hex: f32BitsHex(hi),
    quorum,
  };
}

for (const rec of dossiersDoc.dossiers || []) {
  const sweep = core.sweepNeedlesAhoCorasick(rec.source_snippet, rec.claims, core.VERICULL_LANG_AUTO);
  const feats = core.extractFeatures36(rec, sweep);
  const a = core.replayAdjudicateRecord(rec, dossiersDoc.router_model, dossiersDoc.pattern_catalog);
  const [wLo, wHi] = core.computeWilsonCi95Raw(rec.repro_passes, rec.repro_attempts);
  out.dossiers[rec.case_id] = {
    verdict: a.verdictState,
    router_action: a.routerAction,
    highest_stage: a.highestStage,
    eff_quorum: Boolean(a.reproQuorumMet),
    s3_quorum: Boolean(a.reproQuorumMet),
    s4_quorum: Boolean(a.reproQuorumMet),
    wilson_lo_hex: f32BitsHex(wLo),
    wilson_hi_hex: f32BitsHex(wHi),
    prob_bits_hex: f32BitsHex(a.tpProbabilityRaw),
    seal_hex: a.provenanceSealHash,
    sweep_digest_hex: a.sweepDigestHex,
    claims_passed: a.claimsPassed,
    failed_index: a.failedClaimIndex,
    best_pattern_index: a.bestPatternIndex,
    pos_anchor: Boolean(core.positiveAnchorOk(sweep.claimResults)),
    static_pol: Boolean(core.staticInvariantPolarityOk(sweep.claimResults)),
    features_hex: Array.from(feats, f32BitsHex),
  };
}

for (const c of spubDoc.cases || []) {
  const rec = c.input.record;
  const langCode = core.inferLangCode(rec.file_path || "", rec.language ?? null);
  const sweep = core.sweepNeedlesAhoCorasick(rec.source_snippet, rec.claims, langCode);
  const feats = core.extractFeatures36(rec, sweep);
  const a = core.adjudicateRecord(rec, routerModel, []);
  // Observe verifier-core.js's own internal s3QuorumMet / s4QuorumMet directly via ABI 402
  // stage_mask selection (stageMask === 1<<3 -> effQuorumMet = s3QuorumMet; 1<<4 -> s4QuorumMet).
  const aS3 = core.adjudicateRecord({ ...rec, stage_mask: 1 << 3 }, routerModel, []);
  const aS4 = core.adjudicateRecord({ ...rec, stage_mask: 1 << 4 }, routerModel, []);
  const [wLo, wHi] = core.computeWilsonCi95Raw(rec.repro_passes, rec.repro_attempts);
  out.spub[c.id] = {
    verdict: a.verdictState,
    router_action: a.routerAction,
    highest_stage: a.highestStage,
    eff_quorum: Boolean(a.reproQuorumMet),
    s3_quorum: Boolean(aS3.reproQuorumMet),
    s4_quorum: Boolean(aS4.reproQuorumMet),
    wilson_lo_hex: f32BitsHex(wLo),
    wilson_hi_hex: f32BitsHex(wHi),
    prob_bits_hex: f32BitsHex(a.tpProbabilityRaw),
    seal_hex: a.provenanceSealHash,
    sweep_digest_hex: a.sweepDigestHex,
    claims_passed: a.claimsPassed,
    failed_index: a.failedClaimIndex,
    best_pattern_index: a.bestPatternIndex,
    ambiguous: Boolean(a.lexerAmbiguous),
    pos_anchor: Boolean(core.positiveAnchorOk(sweep.claimResults)),
    static_pol: Boolean(core.staticInvariantPolarityOk(sweep.claimResults)),
    features_hex: Array.from(feats, f32BitsHex),
  };
}

const zeroFeats = new Array(36).fill(0.0);
for (const tc of tasks.vcr02 || []) {
  const trees = tc.trees.map((t) => ({
    si: t.si,
    sc: t.sc_hex.map(f32FromBitsHex),
    lc: t.lc,
    rc: t.rc,
    bw: t.bw_hex.map(f32FromBitsHex),
  }));
  let rejected = false;
  let errMsg = "";
  try {
    core.evalGbdt(trees, f32FromBitsHex(tc.base_score_hex), zeroFeats);
  } catch (e) {
    rejected = true;
    errMsg = e && typeof e.message === "string" ? e.message.slice(0, 120) : String(e).slice(0, 120);
  }
  out.vcr02[tc.id] = { rejected, error: errMsg };
}

process.stdout.write(JSON.stringify(out));
