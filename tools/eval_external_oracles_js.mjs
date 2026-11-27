// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Node.js runtime of the external security reference oracles (O1..O6). Every check of
// data/standards/external-security-oracles.v1.json that names the "js" runtime is executed in the
// real public/scripts/verifier-core.js and src/sarif.js, resolved relative to THIS file, so a copy
// of the tree always evaluates its own JavaScript engine. The script only reports what the engine
// returned: {check_id: observed}. Judging against the pre-committed expected values is done by
// tools/run_external_oracles.py with one judge for all runtimes. Nothing is cached or hardcoded.
//
// Usage: node tools/eval_external_oracles_js.mjs <external-security-oracles.v1.json>
import fs from "node:fs";
import * as core from "../public/scripts/verifier-core.js";
import * as sarif from "../src/sarif.js";

const NFEAT = 36;

function f32Bits(x) {
  const f = new Float32Array(1);
  f[0] = x;
  return new Uint32Array(f.buffer)[0];
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

function crash(e) {
  return { error: e && e.constructor ? e.constructor.name : "NonError" };
}

async function guard(fn) {
  try {
    return await fn();
  } catch (e) {
    return crash(e);
  }
}

// Same neutral harness inputs as tools/run_external_oracles.py (wilson_record / NEUTRAL_MODEL /
// audit_payload). They are inputs, never expected outputs.
const NEUTRAL_MODEL = { base_score_logit: 0.0, trees: [{ si: [0], sc: [0.0], lc: [-1], rc: [-1], bw: [0.0] }] };

function wilsonRecord(c) {
  return {
    case_id: `ORACLE-O2-${c.id}`,
    file_path: "oracle.c",
    vuln_class: "CWE-787",
    source_snippet: "int wilson = 1;",
    claims: [],
    repro_passes: c.passes,
    repro_attempts: c.attempts,
    has_static_invariant: 0,
    stage_mask: 0,
    telemetry: { severity: "medium", confidence: 0.5, analysis_text: "", sanitizer_log: "", witness_log: "" },
  };
}

function auditPayload(c) {
  return {
    decision_events: [
      {
        event_id: `EVT-${c.id}`,
        edition_slug: "external-oracles",
        ledger_excerpt: `id=EVT-${c.id} actor=ops\namount_usd=${c.amount_str} dest=acct-77\nstatus=committed\n`,
        claims: [
          { needle: `amount_usd=${c.amount_str}`, span_start: 0, span_end: 0, must_be_absent: 0 },
          { needle: "CFO_APPROVAL_OK", span_start: 0, span_end: 0, must_be_absent: 1 },
        ],
        delegation_limit_usd: c.delegation_limit_usd,
        committed_amount_usd: c.committed_amount_usd,
        policy_invariant: 0,
        required_approval_token: "CFO_APPROVAL_OK",
      },
    ],
  };
}

const dataset = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const byPrefix = {};
for (const o of dataset.oracles) byPrefix[o.id.slice(0, 2)] = o;
const results = {};

// O1: RFC 8032 Ed25519 verification and FIPS 180-4 SHA-256.
{
  const o = byPrefix.O1;
  for (const v of [...o.ed25519_vectors, ...o.ed25519_negative_vectors]) {
    results[`O1/${v.id}/verify`] = await guard(async () => ({
      valid: (await core.verifyEd25519Hex(v.public_key_hex, hexToBytes(v.message_hex), v.signature_hex)) === true,
    }));
  }
  for (const v of o.sha256_vectors) {
    results[`O1/${v.id}/sha256`] = await guard(async () => ({ sha256_hex: await core.sha256Hex(v.message_utf8) }));
  }
}

// O2: Wilson 95% bounds (binary32) and the reproduction quorum.
{
  const o = byPrefix.O2;
  for (const c of o.cases) {
    results[`O2/${c.id}`] = await guard(() => {
      const [lo, hi] = core.computeWilsonCi95Raw(c.passes, c.attempts);
      const a = core.adjudicateRecord(wilsonRecord(c), NEUTRAL_MODEL, []);
      return {
        quorum: a.reproQuorumMet === true,
        lower: Math.fround(lo),
        upper: Math.fround(hi),
        lower_bits: f32Bits(lo),
        upper_bits: f32Bits(hi),
      };
    });
  }
}

// O3: FNV-1a 64 identifier hashes and the end-to-end FNV + SplitMix64 seal.
{
  const o = byPrefix.O3;
  for (const v of o.fnv1a64_identifier_vectors) {
    results[`O3/${v.id}`] = await guard(() => ({ hashes: core.tokenizeIdentifierHashes(v.identifier) }));
  }
  const e = o.end_to_end_seal_case;
  results[`O3/${e.id}`] = await guard(() => {
    const a = core.adjudicateRecord(e.record, e.router_model, e.pattern_catalog);
    return {
      sweep_digest_hex: a.sweepDigestHex,
      provenance_seal_hash: a.provenanceSealHash,
      best_pattern_index: a.bestPatternIndex,
      best_pattern_overlap: a.bestPatternOverlap,
    };
  });
}

// O4: router action thresholds on the binary32 sigmoid.
{
  const o = byPrefix.O4;
  for (const c of o.cases) {
    results[`O4/${c.id}`] = await guard(() => {
      const r = core.evalGbdt(c.trees, c.base_score_logit, new Array(NFEAT).fill(0.0));
      return { action: r.routerAction, prob: Math.fround(r.tpProbabilityRaw), prob_bits: f32Bits(r.tpProbabilityRaw) };
    });
  }
}

// O5: SARIF 2.1.0 invocation rules and the language lexer matrix.
{
  const o = byPrefix.O5;
  for (const c of o.sarif_cases) {
    results[`O5/${c.id}`] = await guard(() => {
      const v = sarif.validateSarifInvocations(c.sarif);
      if (!v.ok) {
        if (v.error === "incomplete_sarif_run") return { outcome: "REJECT_INCOMPLETE" };
        if (v.error === "invalid_sarif_invocations") return { outcome: "REJECT_INVALID_INVOCATIONS" };
        return { outcome: "REJECT_OTHER" };
      }
      const cands = sarif.sarifToRawCandidates(c.sarif, {});
      return { outcome: "ACCEPT", candidate_count: cands.length, severities: cands.map((x) => x.telemetry.severity) };
    });
  }
  for (const c of o.lexer_cases) {
    results[`O5/${c.id}`] = await guard(() => {
      const r = core.sweepNeedlesAhoCorasick(c.source, c.claims, c.lang);
      const shadow = Array.from(r.commentShadowOffsets);
      return {
        satisfied: Array.from(r.claim_satisfied).map((b) => b === true),
        shadowed: shadow.map((x) => x >= 0),
        shadow_offsets: shadow,
      };
    });
  }
}

// O6: exact micro-dollar integers (BigInt serialized as a decimal string) and the audit gate.
{
  const o = byPrefix.O6;
  for (const c of o.unit_cases) {
    results[`O6/${c.id}`] = await guard(() => {
      const m = core.auditAmountMicroUnits(c.amount);
      return { micro_units: m === null || m === undefined ? null : m.toString() };
    });
  }
  for (const c of o.audit_gate_cases) {
    results[`O6/${c.id}`] = await guard(() => ({ audit_label: core.runAuditGate(auditPayload(c)).events[0].audit_label }));
  }
}

process.stdout.write(JSON.stringify({ node: process.version, results }));
