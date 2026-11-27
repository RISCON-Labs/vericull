// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Node.js runtime of the Phase 8 Counter-ASI Boundary & Proof-Carrying Counterexamples verifier.
// Evaluates GBDT logits, Wilson/adjudicate counterexamples, 7-mode lexer probes, ECMAScript syntax
// parse checks (via vm.Script without execution), SARIF 2.1.0 boundaries, and N8 micro-dollar Audit
// Gate cliffs (parsing identical raw JSON bytes via JSON.parse) against public/scripts/verifier-core.js
// and src/sarif.js.
//
// Usage: node tools/eval_phase8_minimax_js.mjs <tasks.json> <router-model.json>
import crypto from "node:crypto";
import fs from "node:fs";
import vm from "node:vm";
import * as core from "../public/scripts/verifier-core.js";
import { validateSupportedSarifLog, validateSarifInvocations, sarifToRawCandidates } from "../src/sarif.js";

const VERDICTS = ["CULLED_CLAIM", "QUARANTINED_HOLD", "STATIC_INVARIANT", "FLAKY_FAULT", "DETERMINISTIC_IMPACT"];
const ACTIONS = ["ACTION_CULL", "ACTION_QUARANTINE", "ACTION_ESCALATE"];

function f32Bits(x) {
  const f = new Float32Array(1);
  f[0] = x;
  return new Uint32Array(f.buffer)[0];
}

function f32FromBits(u32) {
  const u = new Uint32Array(1);
  u[0] = u32 >>> 0;
  return new Float32Array(u.buffer)[0];
}

function checkEcmascriptParseOnly(code) {
  try {
    // Parse-only compilation check; never executes code.
    new vm.Script(code, { filename: "vericull-p8-syntax-check.js" });
    return true;
  } catch {
    return false;
  }
}

function runSarif(inp) {
  const err = validateSupportedSarifLog(inp.sarif);
  if (err) return { outcome: "CRASH", error: "unexpected sarif log err: " + String(err.error) };
  const inv = validateSarifInvocations(inp.sarif);
  if (!inv.ok) {
    if (inv.error === "incomplete_sarif_run") return { outcome: "ERR:incomplete_sarif_run" };
    return { outcome: "CRASH", error: "unexpected sarif inv err: " + String(inv.error) };
  }
  try {
    const cands = sarifToRawCandidates(inp.sarif, inp.files || {});
    return {
      outcome: "OK:CANDIDATES:" + cands.length,
      candidate_count: cands.length,
      claims_counts: cands.map((c) => (c.claims || []).length),
    };
  } catch (e) {
    const msg = e && typeof e.message === "string" ? e.message : String(e);
    if (msg === "SARIF result exceeds 32 claims") return { outcome: "ERR:too_many_claims" };
    if (msg === "SARIF region with an explicit zero length cannot anchor a nonempty snippet") {
      return { outcome: "ERR:invalid_sarif_region" };
    }
    return { outcome: "CRASH", error: msg.slice(0, 120) };
  }
}

const tasks = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const model = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const out = { gbdt_scans: {}, probes: {}, js_syntax_checks: {} };

const singleLeafTree = [{ si: [-1], sc: [0.0], lc: [-1], rc: [-1], bw: [0.0] }];
const zeroFeats = new Array(36).fill(0.0);

for (const [scanName, bitList] of Object.entries(tasks.gbdt_scans || {})) {
  const res = [];
  for (const bits of bitList) {
    const z = f32FromBits(bits);
    const r = core.evalGbdt(singleLeafTree, z, zeroFeats);
    res.push([bits >>> 0, r.routerAction, f32Bits(r.tpProbabilityRaw)]);
  }
  out.gbdt_scans[scanName] = res;
}

for (const [checkId, code] of Object.entries(tasks.js_syntax_checks || {})) {
  out.js_syntax_checks[checkId] = checkEcmascriptParseOnly(code);
}

for (const probe of tasks.probes || []) {
  const inp = probe.input;
  if (probe.kind === "gbdt_bits") {
    const z = f32FromBits(inp.logit_bits);
    const r = core.evalGbdt(singleLeafTree, z, zeroFeats);
    out.probes[probe.id] = {
      outcome: ACTIONS[r.routerAction],
      action: r.routerAction,
      prob_bits: f32Bits(r.tpProbabilityRaw),
    };
  } else if (probe.kind === "adjudicate") {
    const a = core.adjudicateRecord(inp.record, model, []);
    out.probes[probe.id] = {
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
      digest: a.sweepDigestHex,
      seal: a.provenanceSealHash,
      ambiguous: Boolean(a.lexerAmbiguous),
    };
  } else if (probe.kind === "sweep") {
    const r = core.sweepNeedlesAhoCorasick(inp.source, inp.claims, inp.lang);
    out.probes[probe.id] = {
      outcome: "SAT:" + r.claim_satisfied.map((b) => (b ? "1" : "0")).join(","),
      passed_count: r.passedCount,
      failed_index: r.failedIndex,
      matched_offsets: Array.from(r.matchedOffsets),
      digest: r.sweepDigestHex,
      ambiguous: Boolean(r.lexerAmbiguous),
    };
  } else if (probe.kind === "sarif") {
    out.probes[probe.id] = runSarif(inp);
  } else if (probe.kind === "audit") {
    const rawJson = String(inp.raw_json);
    const rawJsonSha256 = crypto.createHash("sha256").update(Buffer.from(rawJson, "utf8")).digest("hex");
    const payloadObj = JSON.parse(rawJson);
    const r = core.runAuditGate(payloadObj);
    const ev0 = r.events[0];
    const com = payloadObj.decision_events[0].committed_amount_usd;
    const micro = core.auditAmountMicroUnits(com);
    out.probes[probe.id] = {
      outcome: ev0.audit_label,
      micro_units_str: micro === null ? null : String(micro),
      parsed_committed_repr: String(com),
      raw_json_sha256: rawJsonSha256,
    };
  } else {
    throw new TypeError("unknown phase8 probe kind: " + probe.kind);
  }
}

process.stdout.write(JSON.stringify({ node: process.version, ...out }));
