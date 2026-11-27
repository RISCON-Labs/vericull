// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Node.js runtime of the 256-case adversarial benchmark. Runs every case of the dataset through
// the real public/scripts/verifier-core.js and prints one JSON object {case_id: result} on
// stdout. Called by tools/run_adversarial_benchmark.py. No result is cached or hardcoded.
//
// Usage: node tools/eval_adversarial_js.mjs <dataset.json> <router-model.json>
import fs from "node:fs";
import * as core from "../public/scripts/verifier-core.js";

const VERDICTS = ["CULLED_CLAIM", "QUARANTINED_HOLD", "STATIC_INVARIANT", "FLAKY_FAULT", "DETERMINISTIC_IMPACT"];
const ACTIONS = ["ACTION_CULL", "ACTION_QUARANTINE", "ACTION_ESCALATE"];

function num(v) {
  if (v === "NaN") return NaN;
  if (v === "Infinity") return Infinity;
  if (v === "-Infinity") return -Infinity;
  return v;
}

function f32Bits(x) {
  const f = new Float32Array(1);
  f[0] = x;
  return new Uint32Array(f.buffer)[0];
}

const EXPECTED_VALIDATION_MSG = /VC-R02|VCND|invalid|must be|cannot|exceed|out of range|expected|missing|unsupported|unknown|empty|non-finite|negative|ambiguous|duplicate|malformed|unanchored|required|needle|span|claim|tree|node|feature|stage|repro|amount|canary|module|pattern|cycle|unreachable|finite|boolean|integer|length|magic|language|scope|token/i;

function failure(e) {
  // M-09: Distinguish documented Vericull validation refusals from unexpected JS runtime crashes.
  if (
    e instanceof TypeError ||
    e instanceof RangeError ||
    e instanceof ReferenceError ||
    e instanceof SyntaxError ||
    !(e instanceof Error) ||
    !EXPECTED_VALIDATION_MSG.test(String(e.message || ""))
  ) {
    return { outcome: "CRASH", error: e && e.constructor ? e.constructor.name : "NonError" };
  }
  return { outcome: "REJECT" };
}

async function runCase(c, model) {
  const inp = c.input;
  if (c.kind === "sweep") {
    const r = core.sweepNeedlesAhoCorasick(inp.source, inp.claims, inp.lang);
    return {
      outcome: "SAT:" + r.claim_satisfied.map((b) => (b ? "1" : "0")).join(","),
      passed_count: r.passedCount,
      failed_index: r.failedIndex,
      matched_offsets: Array.from(r.matchedOffsets),
      shadow_offsets: Array.from(r.commentShadowOffsets),
      digest: r.sweepDigestHex,
      ambiguous: Boolean(r.lexerAmbiguous),
    };
  }
  if (c.kind === "gbdt") {
    const trees = inp.trees.map((t) => ({ si: t.si, sc: t.sc.map(num), lc: t.lc, rc: t.rc, bw: t.bw.map(num) }));
    const r = core.evalGbdt(trees, num(inp.base_score_logit), inp.features.map(num));
    return { outcome: ACTIONS[r.routerAction], action: r.routerAction, prob_bits: f32Bits(r.tpProbabilityRaw) };
  }
  if (c.kind === "adjudicate") {
    const a = core.adjudicateRecord(inp.record, model, []);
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
  if (c.kind === "audit") {
    const r = core.runAuditGate(inp.payload);
    return { outcome: r.events[0].audit_label, result: r };
  }
  if (c.kind === "arena") {
    const r = core.runRedteamArena(inp.payload);
    const outcomes = core.arenaTrialOutcomes(inp.payload);
    return { outcome: outcomes.join(",") + "|" + r.defense_verdict, result: r };
  }
  if (c.kind === "rtl") {
    const r = await core.runRtlProver(inp.payload);
    return { outcome: r.prover_status, result: r };
  }
  throw new TypeError("unknown case kind " + c.kind);
}

const dataset = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const model = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const out = {};
for (const c of dataset.cases) {
  try {
    out[c.id] = await runCase(c, model);
  } catch (e) {
    out[c.id] = failure(e);
  }
}
process.stdout.write(JSON.stringify({ node: process.version, results: out }));
