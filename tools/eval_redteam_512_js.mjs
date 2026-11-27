// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Node.js runtime of the Phase 5 512-case adversarial red-team & calibration benchmark.
// Executes core/suite cases against public/scripts/verifier-core.js and SARIF 2.1.0 cases
// against src/sarif.js (validateSupportedSarifLog, validateSarifInvocations, sarifToRawCandidates).
//
// Strict error policy (L3): only exact closed (error, detail) / exception allowlists map to
// REJECT / ERR:*; any unregistered error or detail is surfaced verbatim as CRASH.
// Full SARIF parity (M7): returns complete unfiltered candidate objects (including optional
// s3_passes / s4_passes stage evidence) verbatim for strict JSON-type-aware deep comparison.
//
// Usage: node tools/eval_redteam_512_js.mjs <dataset.json> <router-model.json>
import fs from "node:fs";
import * as core from "../public/scripts/verifier-core.js";
import { validateSupportedSarifLog, validateSarifInvocations, sarifToRawCandidates } from "../src/sarif.js";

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

// L3: Exact closed allowlists for core exceptions and structured SARIF (error, detail) returns.
const EXACT_CORE_REJECT_PATTERNS = [
  /^VC-R02 violation: repro_passes cannot exceed repro_attempts$/,
  /^VC-R02 violation: repro_passes=\d+ outside valid range 0\.\.100000$/,
  /^VC-R02 violation: s3_passes cannot exceed repro_passes$/,
  /^VC-R02 violation: s4_passes cannot exceed repro_passes$/,
  /^VC-R02 violation: s4_passes cannot exceed s3_passes$/,
  /^VC-R02 violation: base_score_logit is non-finite$/,
  /^VC-R02 violation: feature\[\d+\] is non-finite$/,
  /^VC-R02 violation: float32 logit overflow at tree\[\d+\]$/,
  /^VC-R02 violation: tree\[\d+\] cycle detected$/,
  /^VC-R02 violation: tree\[\d+\] has nodes unreachable from the root$/,
  /^VC-R02 violation: tree\[\d+\] invalid child index at node \d+$/,
  /^VC-R02 violation: tree\[\d+\] invalid node count \d+$/,
  /^VC-R02 violation: tree\[\d+\] node \d+ has a non-finite value$/,
  /^VC-R02 violation: tree\[\d+\] split feature -?\d+ out of range$/,
  /^rtl_source \(Verilog\/SystemVerilog UTF-8 text\) is required$/,
];

const EXACT_SARIF_LOG_DETAIL_ALLOWLIST = {
  invalid_sarif_payload: [/^SARIF log must be an object\.$/],
  unsupported_sarif_version: [/^SARIF log must declare "version": "2\.1\.0"\.$/],
  invalid_sarif_runs: [
    /^SARIF log must contain a nonempty runs array\.$/,
    /^Each SARIF run must provide a results array\.$/,
    /^runs\[\d+\]\.tool\.driver\.name must be a nonempty string\.$/,
  ],
  invalid_sarif_result: [
    /^runs\[\d+\]\.results\[\d+\] must be an object\.$/,
    /^runs\[\d+\]\.results\[\d+\] message\.text must be a nonempty string\.$/,
    /^runs\[\d+\]\.results\[\d+\] locations must be a nonempty array\.$/,
    /^runs\[\d+\]\.results\[\d+\] locations\[0\]\.physicalLocation\.artifactLocation\.uri must be a nonempty string\.$/,
    /^runs\[\d+\]\.results\[\d+\] locations\[0\]\.physicalLocation\.region must be an object\.$/,
    /^runs\[\d+\]\.results\[\d+\] properties must be an object\.$/,
    /^runs\[\d+\]\.results\[\d+\] ruleId must be a nonempty string when present\.$/,
  ],
};

const EXACT_SARIF_INV_DETAIL_ALLOWLIST = {
  invalid_sarif_invocations: [
    /^SARIF runs must be an array\.$/,
    /^runs\[\d+\]\.invocations must be an array when present\.$/,
    /^runs\[\d+\]\.invocations\[\d+\] must be an object\.$/,
    /^runs\[\d+\]\.invocations\[\d+\]\.executionSuccessful must be a JSON boolean\.$/,
  ],
  incomplete_sarif_run: [
    /^runs\[\d+\] reports invocations\[\]\.executionSuccessful=false\.$/,
  ],
};

const EXACT_SARIF_REGION_ERRORS = new Set([
  "SARIF region with an explicit zero length cannot anchor a nonempty snippet",
  "unsupported SARIF region: a snippet needs byteOffset with byteLength, or startLine, to be anchored",
  "unsupported SARIF region: byteOffset and byteLength must be given together",
  "unsupported SARIF region: startLine/endLine do not address lines of the source",
  "unsupported SARIF region: the addressed lines are empty",
]);

function matchesAllowlist(allowlist, code, detail) {
  if (typeof code !== "string" || typeof detail !== "string") return false;
  if (!Object.prototype.hasOwnProperty.call(allowlist, code)) return false;
  return allowlist[code].some((re) => re.test(detail));
}

function failure(e) {
  const msg = e && typeof e.message === "string" ? e.message : "";
  if (
    e instanceof TypeError ||
    e instanceof RangeError ||
    e instanceof ReferenceError ||
    e instanceof SyntaxError ||
    !(e instanceof Error) ||
    !EXACT_CORE_REJECT_PATTERNS.some((re) => re.test(msg))
  ) {
    return { outcome: "CRASH", error: (e && e.constructor ? e.constructor.name : "NonError") + ": " + msg.slice(0, 120) };
  }
  return { outcome: "REJECT" };
}

function runSarifCase(inp) {
  const err = validateSupportedSarifLog(inp.sarif);
  if (err) {
    if (matchesAllowlist(EXACT_SARIF_LOG_DETAIL_ALLOWLIST, err.error, err.detail)) {
      return { outcome: "ERR:" + err.error };
    }
    return { outcome: "CRASH", error: "unregistered sarif log error: " + String(err.error) + ": " + String(err.detail).slice(0, 100) };
  }
  const inv = validateSarifInvocations(inp.sarif);
  if (!inv.ok) {
    if (matchesAllowlist(EXACT_SARIF_INV_DETAIL_ALLOWLIST, inv.error, inv.detail)) {
      return { outcome: "ERR:" + inv.error };
    }
    return { outcome: "CRASH", error: "unregistered sarif inv error: " + String(inv.error) + ": " + String(inv.detail).slice(0, 100) };
  }
  try {
    // M7: Preserve complete raw candidate objects verbatim (including optional s3_passes/s4_passes).
    const cands = sarifToRawCandidates(inp.sarif, inp.files || {});
    return {
      outcome: "OK:CANDIDATES:" + cands.length,
      candidate_count: cands.length,
      claims_counts: cands.map((x) => (x.claims || []).length),
      candidates: cands,
    };
  } catch (e) {
    const msg = e && typeof e.message === "string" ? e.message : "";
    if (!(e instanceof Error) || e instanceof TypeError || e instanceof RangeError || e instanceof ReferenceError || e instanceof SyntaxError) {
      return { outcome: "CRASH", error: (e && e.constructor ? e.constructor.name : "NonError") + ": " + msg.slice(0, 120) };
    }
    if (msg === "SARIF result exceeds 32 claims") return { outcome: "ERR:too_many_claims" };
    if (EXACT_SARIF_REGION_ERRORS.has(msg)) return { outcome: "ERR:invalid_sarif_region" };
    return { outcome: "CRASH", error: msg.slice(0, 120) };
  }
}

async function runCase(c, model) {
  const inp = c.input;
  if (c.kind === "sarif") {
    return runSarifCase(inp);
  }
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
