// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Node.js runtime of the Phase 7 S-PUB 72-case empirical corpus evaluator.
// Executes every case in corpus/spub-cwe-owasp-juliet-cve.v1.json against
// public/scripts/verifier-core.js (adjudicateRecord). Any unexpected exception
// surfaces verbatim as CRASH without catch-all masking.
//
// Usage: node tools/eval_spub_js.mjs <dataset.json> <router-model.json>
import fs from "node:fs";
import * as core from "../public/scripts/verifier-core.js";

const VERDICTS = ["CULLED_CLAIM", "QUARANTINED_HOLD", "STATIC_INVARIANT", "FLAKY_FAULT", "DETERMINISTIC_IMPACT"];

function f32Bits(x) {
  const f = new Float32Array(1);
  f[0] = x;
  return new Uint32Array(f.buffer)[0];
}

function runCase(c, model) {
  const a = core.adjudicateRecord(c.input.record, model, []);
  return {
    outcome: VERDICTS[a.verdictState] + "/S" + a.highestStage + (a.lexerAmbiguous ? "/AMBIG" : ""),
    verdict: a.verdictState,
    action: a.routerAction,
    stage: a.highestStage,
    quorum: Boolean(a.reproQuorumMet),
    claims_passed: a.claimsPassed,
    failed_index: a.failedClaimIndex,
    matched_offsets: Array.from(a.matchedOffsets),
    shadow_offsets: Array.from(a.commentShadowOffsets),
    prob_bits: f32Bits(a.tpProbabilityRaw),
    best_pattern_index: a.bestPatternIndex,
    digest: a.sweepDigestHex,
    seal: a.provenanceSealHash,
    ambiguous: Boolean(a.lexerAmbiguous),
  };
}

const dataset = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const model = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const out = {};
for (const c of dataset.cases) {
  try {
    out[c.id] = runCase(c, model);
  } catch (e) {
    const msg = e && typeof e.message === "string" ? e.message : String(e);
    const name = e && e.constructor ? e.constructor.name : "NonError";
    out[c.id] = { outcome: "CRASH", error: name + ": " + msg.slice(0, 140) };
  }
}
process.stdout.write(JSON.stringify({ node: process.version, results: out }));
