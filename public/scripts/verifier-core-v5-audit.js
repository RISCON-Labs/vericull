// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// ABI 500 (v5) Audit Gate (LIM-12): every monetary amount is an exact BigInt count of
// micro-dollars. A decimal string (`..._usd_str`) is never read through binary64, and a numeric
// amount above 2^33, where one binary64 step is wider than a micro-dollar, is refused with
// VC-R02 / VERICULL_E_PRECISION_LOSS. The v4 gate `runAuditGate` in verifier-core.js is not
// touched and keeps its legacy numeric behaviour. Identical to `run_audit_gate_v5` in
// vericull/suite.py; re-exported by verifier-core-v5.js.
import {
  AUDIT_LABEL_CALLER_REPORTED_SPANS_CORROBORATED, AUDIT_LABEL_REPORTED_NOT_CORROBORATED, VERICULL_LANG_TEXT,
  auditAmountMicroUnits, auditEvidenceCorroborated, requireFiniteNumber, requireFlag, sweepNeedlesAhoCorasick,
} from "./verifier-core.js";

export const BINARY64_MICRODOLLAR_SAFE_MAX = 8589934592; // 2^33: above it the binary64 ULP exceeds 1e-6

const AMOUNT_STR_RE = /^([0-9]{1,12})(?:\.([0-9]{1,6}))?$/;
const AMOUNT_FIELD_RE = /(?<![A-Za-z0-9_])amount_usd(?![A-Za-z0-9_])/g;
const AMOUNT_VALUE_RE = /^=([0-9]{1,12})(?:\.([0-9]{1,6}))?(?=[ \t\r\n;]|$)/;
const RECORD_ID_RE = /(?<![A-Za-z0-9_])id=/g;
const enc = new TextEncoder();
const microUnits = (intDigits, fracDigits) => BigInt(intDigits) * 1000000n + BigInt(((fracDigits || "") + "000000").slice(0, 6));

// One monetary field of an event as exact BigInt micro-dollars; every other outcome throws.
//   - `strKey` (when present) must be a decimal string of 1..12 integral and at most 6
//     fractional digits; it is converted digit by digit, never through a number.
//   - `numKey` (when present) must be a finite number >= 0 and at most 2^33 whose shortest
//     round-trip decimal has at most 6 fractional digits.
//   - Both present must be the same micro-dollar integer. Neither present is 0n.
// Identical to `parse_exact_micro_units(..., strict_v5=True)` in vericull/suite.py.
export function parseExactMicroUnitsV5(ev, numKey, strKey, fieldLabel) {
  let strMicro = null;
  if (strKey in ev) {
    const m = typeof ev[strKey] === "string" ? AMOUNT_STR_RE.exec(ev[strKey]) : null;
    if (!m) {
      throw new Error(`VC-R02 violation: ${fieldLabel}.${strKey} must be a decimal string of 1..12 integral and at most 6 fractional digits`);
    }
    strMicro = microUnits(m[1], m[2]);
  }
  if (!(numKey in ev)) return strMicro === null ? 0n : strMicro;
  const val = requireFiniteNumber(ev[numKey], `${fieldLabel}.${numKey}`);
  if (val < 0.0) throw new Error(`VC-R02 violation: ${fieldLabel} monetary amounts must be finite and >= 0`);
  if (val > BINARY64_MICRODOLLAR_SAFE_MAX) {
    throw new Error(
      `VC-R02 / VERICULL_E_PRECISION_LOSS: monetary amounts above 2^33 require exact decimal string ${strKey} (${fieldLabel}.${numKey})`
    );
  }
  const numMicro = val === 0 ? 0n : auditAmountMicroUnits(val);
  if (numMicro === null) {
    throw new Error(`VC-R02 violation: ${fieldLabel}.${numKey} has no exact micro-dollar value (at most 6 fractional digits); supply ${strKey}`);
  }
  if (strMicro !== null && numMicro !== strMicro) {
    throw new Error(`VC-R02 violation: ${fieldLabel}.${numKey} and ${strKey} are not the same micro-dollar amount`);
  }
  return numMicro;
}

// N8 under ABI 500: binds a gold verdict to ONE uniquely identified ledger transaction and to the
// approval the event's policy names, with the committed amount given as exact micro-dollars.
// True only when the active ledger bytes (notes masked) hold
//   1. exactly one record identity `id=<event_id>` as a whole token; its record runs from the
//      start of that line to the start of the next line that opens another record (`id=`);
//   2. exactly one occurrence of the field name `amount_usd` inside that record, reading
//      `amount_usd=<decimal>` (1..12 integral, at most 6 fractional digits, then white space,
//      `;` or the end of the record) equal to `committedMicro`, with a satisfied positive anchor
//      on that same amount line;
//   3. a satisfied absence claim whose needle is exactly `requiredApprovalToken` and whose
//      nonempty span covers the whole record.
// The rules are those of auditTransactionBound in verifier-core.js; only the amount is exact.
// Identical to `audit_transaction_bound(..., committed_micro=...)` in vericull/suite.py.
export function auditTransactionBoundV5(activeLedger, eventId, committedMicro, claimResults, requiredApprovalToken = "") {
  if (typeof committedMicro !== "bigint" || committedMicro <= 0n || !eventId || !requiredApprovalToken) return false;
  const b = activeLedger;
  const isWord = (c) => (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f;
  const idTok = enc.encode("id=" + eventId);
  const idSpans = [];
  for (let pos = 0; pos + idTok.length <= b.length; pos++) {
    if (!idTok.every((byte, k) => b[pos + k] === byte)) continue;
    const end = pos + idTok.length;
    const leftOk = pos === 0 || !isWord(b[pos - 1]);
    const rightOk = end === b.length || !(isWord(b[end]) || b[end] === 0x2d);
    if (leftOk && rightOk) idSpans.push([pos, end]);
  }
  if (idSpans.length !== 1) return false;
  const [id0, id1] = idSpans[0];
  const latin1 = (from, to) => {
    let out = "";
    for (let i = from; i < to; i++) out += String.fromCharCode(b[i]);
    return out;
  };
  const recordIds = (from, to) => [...latin1(from, to).matchAll(RECORD_ID_RE)].length;
  const recStart = id0 === 0 ? 0 : b.lastIndexOf(0x0a, id0 - 1) + 1;
  let nl = b.indexOf(0x0a, id1);
  if (recordIds(recStart, nl < 0 ? b.length : nl) !== 1) return false;
  let recEnd = b.length;
  while (nl >= 0) {
    const lineStart = nl + 1;
    const nxt = b.indexOf(0x0a, lineStart);
    if (recordIds(lineStart, nxt < 0 ? b.length : nxt) > 0) {
      recEnd = lineStart;
      break;
    }
    nl = nxt;
  }
  // Every occurrence of the field name counts, so a malformed or repeated amount field cannot
  // hide beside a well-formed one. The single field is then compared in exact micro-units.
  const recText = latin1(recStart, recEnd);
  const amountFields = [...recText.matchAll(AMOUNT_FIELD_RE)];
  if (amountFields.length !== 1) return false;
  const amountValue = AMOUNT_VALUE_RE.exec(recText.slice(amountFields[0].index + "amount_usd".length));
  if (!amountValue || microUnits(amountValue[1], amountValue[2]) !== committedMicro) return false;
  const amtPos = recStart + amountFields[0].index;
  const amtLineStart = amtPos === 0 ? 0 : b.lastIndexOf(0x0a, amtPos - 1) + 1;
  const amtNl = b.indexOf(0x0a, amtPos);
  const amtLineEnd = amtNl < 0 ? b.length : amtNl;
  const usable = (cr) => cr.satisfied && !cr.span_invalid && !cr.lexer_ambiguous;
  const anchored = claimResults.some((cr) => {
    if (!usable(cr) || cr.must_be_absent !== 0 || cr.matched_offset < 0 || cr.needle_len <= 0) return false;
    return amtLineStart <= cr.matched_offset && cr.matched_offset + cr.needle_len <= amtLineEnd;
  });
  if (!anchored) return false;
  return claimResults.some((cr) => {
    if (!usable(cr) || cr.must_be_absent !== 1 || cr.needle !== requiredApprovalToken) return false;
    if (cr.span_end - cr.span_start < cr.needle_len || cr.span_end <= 0) return false;
    return cr.span_start <= recStart && recEnd <= cr.span_end;
  });
}

function optLabel(val, fallback, fieldName) {
  if (val === undefined || val === null || val === "") return fallback;
  if (typeof val !== "string") throw new Error(`VC-R02 violation: ${fieldName} must be a string`);
  return val;
}

// The Audit Gate under ABI 500. Labels, evidence rules and the result shape are those of the v4
// gate; the delegation limit and the committed amount are exact micro-dollar integers
// (parseExactMicroUnitsV5), so `10000000000.000001` exceeds `10000000000` by one micro-dollar
// and a numeric amount above 2^33 throws VC-R02 / VERICULL_E_PRECISION_LOSS.
export function runAuditGateV5(payload) {
  const events = payload?.decision_events;
  if (!Array.isArray(events) || events.length === 0 || events.length > 64) {
    throw new Error("decision_events must be a non-empty list of 1..64 governance event records");
  }
  const labeled = [];
  const counts = { gold: 0, culled: 0, held: 0 };
  for (let idx = 0; idx < events.length; idx++) {
    const ev = events[idx];
    if (!ev || typeof ev !== "object" || Array.isArray(ev)) throw new Error(`event[${idx}] must be an object`);
    const eventId = optLabel(ev.event_id, `EVT-${String(idx + 1).padStart(3, "0")}`, `event[${idx}].event_id`);
    const edition = optLabel(ev.edition_slug, "enterprise-core", `event[${idx}].edition_slug`);
    const excerpt = ev.ledger_excerpt ?? "";
    if (typeof excerpt !== "string") throw new Error(`event[${idx}].ledger_excerpt must be a string`);
    const claims = ev.claims ?? [];
    if (!Array.isArray(claims)) throw new Error(`event[${idx}].claims must be a list`);

    // A ledger excerpt is a record, not source code: the TEXT grammar (7, identical in ABI 402
    // and ABI 500) sets aside only a terminated `/* ... */` note.
    const sw = sweepNeedlesAhoCorasick(excerpt, claims, VERICULL_LANG_TEXT);
    const hasAbsenceProof = sw.claimResults.some((cr) => cr.must_be_absent === 1 && cr.satisfied);
    const limitMicro = parseExactMicroUnitsV5(ev, "delegation_limit_usd", "delegation_limit_usd_str", `event[${idx}]`);
    const committedMicro = parseExactMicroUnitsV5(ev, "committed_amount_usd", "committed_amount_usd_str", `event[${idx}]`);
    const policyInvariant = requireFlag(ev.policy_invariant, `event[${idx}].policy_invariant`) === 1;
    const requiredApproval = ev.required_approval_token ?? "";
    if (typeof requiredApproval !== "string" || enc.encode(requiredApproval).length > 63) {
      throw new Error(`event[${idx}].required_approval_token must be a string of at most 63 UTF-8 bytes`);
    }
    const thresholdBreached = committedMicro > limitMicro && limitMicro > 0n;

    let label = "UNVERIFIABLE_HOLD";
    if (claims.length === 0 || sw.failedIndex !== -1 || sw.passedCount < claims.length) {
      label = "CULLED_FABRICATED_CITATION";
      counts.culled++;
    } else if (hasAbsenceProof && (thresholdBreached || policyInvariant)) {
      // Gold needs ledger corroboration, the amount breach itself (not only the caller's policy
      // flag) and the event bound to one parsed ledger transaction; anything less is a hold.
      if (!auditEvidenceCorroborated(sw.claimResults)) label = AUDIT_LABEL_REPORTED_NOT_CORROBORATED;
      else if (thresholdBreached && auditTransactionBoundV5(enc.encode(sw.activeCodeText), eventId, committedMicro, sw.claimResults, requiredApproval)) {
        label = "GOLD_VERIFIED_VIOLATION";
      } else label = AUDIT_LABEL_CALLER_REPORTED_SPANS_CORROBORATED;
      if (label === "GOLD_VERIFIED_VIOLATION") counts.gold++;
      else counts.held++;
    } else counts.held++;

    labeled.push({
      event_id: eventId, edition_slug: edition, audit_label: label, claims_passed: sw.passedCount, claims_total: claims.length,
      matched_offsets: sw.matchedOffsets, comment_shadow_offsets: sw.commentShadowOffsets, threshold_breached: thresholdBreached,
      sweep_digest_hex: sw.sweepDigestHex,
    });
  }
  return {
    total_events: labeled.length, gold_verified_count: counts.gold, culled_hallucination_count: counts.culled,
    unverifiable_hold_count: counts.held, events: labeled,
  };
}
