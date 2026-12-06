// Written by tools/render_pages.py from src/family-gates.js; only the import paths differ. Do not edit.
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// src/family-gates.js — Deterministic Vericull v5 Calc Gate & 7 RISCON Security-by-Business Gates.
// Mirrors `vericull/calc_gate.py` and `vericull/family_gates.py` with bit-exact JCS canonical parity.

import {
  bytesToHex,
  canonicalJsonValue,
  sha256Hex,
  verifyEd25519Hex,
} from "./verifier-core.js";
import {
  sigmoidDetF32500,
  wilsonQuorumExact500,
} from "./verifier-core-v5.js";

const enc = new TextEncoder();
const dv = new DataView(new ArrayBuffer(8));

export const CALC_RECEIPT_V5_SCHEMA = "vericull.calc-receipt.v5";
export const CALC_RECEIPT_V5_DOMAIN = "VERICULL-CALC-RECEIPT-V5\n";
export const CALC_INPUT_V5_DOMAIN = "VERICULL-CALC-INPUT-V5\n";
export const CALC_DOMAINS = Object.freeze([
  "galenos",
  "dioptra",
  "wstiger",
  "corvel",
  "dms",
  "prose",
  "aegis",
  "testied",
  "apostolus",
  "account",
]);

export const FAMILY_GATE_RECEIPT_V5_SCHEMA = "vericull.family-gate-receipt.v5";
export const FAMILY_GATE_RECEIPT_V5_DOMAIN = "VERICULL-FAMILY-GATE-V5\n";
export const FAMILY_GATE_INPUT_V5_DOMAIN = "VERICULL-FAMILY-GATE-INPUT-V5\n";
export const FAMILY_BUSINESSES = Object.freeze([
  "pro-se",
  "aegis",
  "wstiger",
  "testied",
  "apostolus",
  "riscon-account",
  "corvel",
]);

const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX8_RE = /^(?:0x)?([0-9a-fA-F]{8})$/;
const MICRO_DEC_RE = /^([+-]?)(\d{1,12})(?:\.(\d{1,6}))?$/;
const ISO_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const SRI_RE = /^(sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$/;
const SRI_BYTES = { sha256: 32, sha384: 48, sha512: 64 };
const HSTS_MAX_AGE_RE = /(?:^|;[ \t\r\n\f\v]*)max-age=([0-9]+)(?:[ \t\r\n\f\v]*;|$)/i;
const HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;
const IPV4_STRICT_RE = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/;
const MAX_MICRO_ABS = 1000000000000000000n;
const MAX_CALC_CHECKS = 64;

const CALC_PAYLOAD_ALLOWED = new Set(["domain", "case_id", "checks"]);
const CALC_CHECK_ALLOWED = {
  finite_range: new Set(["check_id", "kind", "value", "min_value", "max_value", "unit"]),
  exact_micro_int: new Set(["check_id", "kind", "lhs_str", "rhs_str", "op", "unit"]),
  wilson_quorum: new Set(["check_id", "kind", "passes", "attempts", "expected_quorum"]),
  sigmoid_ulp: new Set(["check_id", "kind", "logit", "expected_bits_hex", "expected_prob", "max_ulp"]),
  sum_conservation: new Set(["check_id", "kind", "terms_str", "expected_total_str", "tolerance_micro", "unit"]),
};
const CALC_RECEIPT_ALLOWED = new Set([
  "schema",
  "abi_version",
  "domain",
  "input_sha256",
  "result",
  "is_human_approval",
  "human_auditor_decision",
  "receipt_sha256",
  "signer_pubkey_hex",
  "ed25519_signature_hex",
]);
const FAMILY_RECEIPT_ALLOWED = new Set([
  "schema",
  "abi_version",
  "business",
  "input_sha256",
  "result",
  "is_human_approval",
  "human_auditor_decision",
  "receipt_sha256",
  "signer_pubkey_hex",
  "ed25519_signature_hex",
]);

const PROSE_VALID_ROLES = new Set(["judge", "prosecutor", "defense", "clerk", "witness", "amicus"]);
const TESTIED_STRONG_ALGS = new Set(["ed25519", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "sha256", "sha3-256", "sha512"]);
const TESTIED_RETIRING_ALGS = new Set(["rsa-2048", "ecdsa-p256", "sha1"]);
const APOSTOLUS_FORBIDDEN_DYN_CALLS = new Set([
  "__import__", "eval", "exec", "compile", "__builtins__", "__loader__", "globals", "locals", "vars", "getattr",
]);
const APOSTOLUS_FORBIDDEN_DYN_MODS = new Set(["importlib", "runpy", "subprocess", "ctypes", "builtins"]);
const APOSTOLUS_SAFE_STDLIB = new Set([
  "__future__", "abc", "argparse", "array", "ast", "base64", "bisect", "calendar",
  "collections", "contextlib", "copy", "csv", "dataclasses", "datetime", "decimal",
  "difflib", "enum", "errno", "fnmatch", "fractions", "functools", "gzip", "hashlib",
  "heapq", "hmac", "html", "io", "ipaddress", "itertools", "json", "logging", "math",
  "numbers", "operator", "os", "pathlib", "pprint", "queue", "random", "re", "secrets",
  "shutil", "signal", "socket", "sqlite3", "stat", "statistics", "string", "struct",
  "sys", "tarfile", "tempfile", "textwrap", "threading", "time", "traceback", "typing",
  "unicodedata", "unittest", "urllib", "uuid", "warnings", "xml", "zipfile", "zlib",
]);

const WSTIGER_SECRET_RULES = [
  ["aws_access_key", /\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b/],
  ["api_sk_key", /\bsk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{20,}\b/],
  ["github_token", /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b/],
  ["private_key_pem", /-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/],
  [
    "exchange_or_account_secret",
    /\b(?:BINANCE|COINBASE|UPBIT|BITHUMB|KIS|ALPACA|BROKER|EXCHANGE|ACCOUNT)_(?:API_)?(?:SECRET|PRIVATE_KEY|APP_SECRET|ACCESS_SECRET)\s*[:=]\s*['"]?[A-Za-z0-9/+=_-]{12,}/i,
  ],
];

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function cmpCodePoint(a, b) {
  const ca = Array.from(String(a));
  const cb = Array.from(String(b));
  const len = Math.min(ca.length, cb.length);
  for (let i = 0; i < len; i++) {
    const pa = ca[i].codePointAt(0);
    const pb = cb[i].codePointAt(0);
    if (pa !== pb) return pa < pb ? -1 : 1;
  }
  return ca.length - cb.length;
}

function rejectExtraKeys(obj, allowed, label) {
  const extra = Object.keys(obj).filter((k) => !allowed.has(k)).sort(cmpCodePoint);
  if (extra.length) throw new Error(`${label} has unexpected fields: ${JSON.stringify(extra)}`);
}

function codePointLen(s) {
  return Array.from(s).length;
}

function reqStr(val, field, maxLen = 256) {
  if (typeof val !== "string" || !val.trim() || codePointLen(val) > maxLen) {
    throw new Error(`${field} must be a non-empty string (1..${maxLen} chars)`);
  }
  return val;
}

function reqBool(val, field) {
  if (typeof val !== "boolean") throw new Error(`${field} must be a boolean`);
  return val;
}

function reqInt(val, field, lo, hi) {
  if (typeof val !== "number" || !Number.isSafeInteger(val) || val < lo || val > hi) {
    throw new Error(`${field} must be an integer in ${lo}..${hi}`);
  }
  return val;
}

function reqFinite(val, field) {
  if (typeof val !== "number" || !Number.isFinite(val)) {
    throw new Error(`${field} must be finite (NaN/Inf refused)`);
  }
  if (Number.isInteger(val) && !Number.isSafeInteger(val)) {
    throw new Error(`${field} integer exceeds IEEE-754 binary64 exact range; use exact_micro_int string`);
  }
  return val;
}

function reqHex64(val, field) {
  if (typeof val !== "string" || !HEX64_RE.test(val)) {
    throw new Error(`${field} must be 64 lowercase hex characters`);
  }
  return val;
}

function parseIsoUtcEpoch(raw, field) {
  if (typeof raw !== "string") {
    throw new Error(`${field} must be an ISO-8601 UTC timestamp string (YYYY-MM-DDTHH:MM:SSZ)`);
  }
  const m = ISO_UTC_RE.exec(raw);
  if (!m) throw new Error(`${field} must match YYYY-MM-DDTHH:MM:SSZ`);
  const [y, mo, d, h, mi, s] = m.slice(1).map((x) => Number(x));
  const ms = Date.UTC(y, mo - 1, d, h, mi, s);
  const dt = new Date(ms);
  if (
    !Number.isFinite(ms) ||
    dt.getUTCFullYear() !== y ||
    dt.getUTCMonth() + 1 !== mo ||
    dt.getUTCDate() !== d ||
    dt.getUTCHours() !== h ||
    dt.getUTCMinutes() !== mi ||
    dt.getUTCSeconds() !== s
  ) {
    throw new Error(`${field} is not a valid calendar UTC timestamp`);
  }
  return Math.floor(ms / 1000);
}

function f32Bits(v) {
  dv.setFloat32(0, v, true);
  return dv.getUint32(0, true);
}

function f32OrderedInt(u32) {
  return u32 & 0x80000000 ? -(u32 & 0x7fffffff) : u32;
}

function f32UlpDistance(a, b) {
  return Math.abs(f32OrderedInt(a) - f32OrderedInt(b));
}

export function parseExactMicroUnits(raw, field) {
  if (typeof raw !== "string") throw new Error(`${field} must be a decimal string`);
  const m = MICRO_DEC_RE.exec(raw);
  if (!m) {
    throw new Error(`${field} must be a strict base-10 decimal string with <=12 integer and <=6 fractional digits`);
  }
  const signS = m[1];
  const intS = m[2];
  const fracS = (m[3] || "").padEnd(6, "0");
  const mag = BigInt(intS) * 1000000n + BigInt(fracS);
  const val = signS === "-" ? -mag : mag;
  if (val > MAX_MICRO_ABS || val < -MAX_MICRO_ABS) {
    throw new Error(`${field} exceeds exact micro-unit range`);
  }
  return val;
}

// =========================================================================
// 1. Deterministic Calculation Gate (`vericull.calc-receipt.v5`)
// =========================================================================

export async function calcInputSha256(payload) {
  return sha256Hex(CALC_INPUT_V5_DOMAIN + canonicalJsonValue(payload));
}

export function runCalcGate(payload) {
  if (!isPlainObject(payload)) throw new Error("calc-gate payload must be a JSON object");
  rejectExtraKeys(payload, CALC_PAYLOAD_ALLOWED, "calc-gate payload");

  const domain = payload.domain;
  if (typeof domain !== "string" || !CALC_DOMAINS.includes(domain)) {
    throw new Error(`domain must be one of ${JSON.stringify(CALC_DOMAINS)}`);
  }
  const caseId = reqStr(payload.case_id, "case_id", 128);
  const rawChecks = payload.checks;
  if (!Array.isArray(rawChecks) || !rawChecks.length || rawChecks.length > MAX_CALC_CHECKS) {
    throw new Error(`checks must be a non-empty list of 1..${MAX_CALC_CHECKS} objects`);
  }

  const seenIds = new Set();
  const checkResults = [];
  let passed = 0;
  let failed = 0;
  let hasNativeEligible = false;

  for (let idx = 0; idx < rawChecks.length; idx++) {
    const chk = rawChecks[idx];
    if (!isPlainObject(chk)) throw new Error(`checks[${idx}] must be an object`);
    const kind = chk.kind;
    if (typeof kind !== "string" || !Object.prototype.hasOwnProperty.call(CALC_CHECK_ALLOWED, kind)) {
      throw new Error(`checks[${idx}].kind is invalid`);
    }
    rejectExtraKeys(chk, CALC_CHECK_ALLOWED[kind], `checks[${idx}]`);
    const checkId = reqStr(chk.check_id, `checks[${idx}].check_id`, 64);
    if (seenIds.has(checkId)) throw new Error(`duplicate check_id '${checkId}'`);
    seenIds.add(checkId);

    let ok = false;
    let reason = "";
    let computed = {};

    if (kind === "finite_range") {
      const val = reqFinite(chk.value, `checks[${idx}].value`);
      const lo = reqFinite(chk.min_value, `checks[${idx}].min_value`);
      const hi = reqFinite(chk.max_value, `checks[${idx}].max_value`);
      if (lo > hi) throw new Error(`checks[${idx}]: min_value (${lo}) > max_value (${hi})`);
      const unit = chk.unit === undefined ? "" : chk.unit;
      if (typeof unit !== "string" || codePointLen(unit) > 32) {
        throw new Error(`checks[${idx}].unit must be a string (<=32 chars)`);
      }
      ok = val >= lo && val <= hi;
      reason = ok ? "within_bounds" : "out_of_bounds";
      computed = { value: val, min_value: lo, max_value: hi, unit };
    } else if (kind === "exact_micro_int") {
      const lhs = parseExactMicroUnits(chk.lhs_str, `checks[${idx}].lhs_str`);
      const rhs = parseExactMicroUnits(chk.rhs_str, `checks[${idx}].rhs_str`);
      const op = chk.op;
      if (!["<=", ">=", "==", "<", ">"].includes(op)) {
        throw new Error(`checks[${idx}].op must be one of '<=', '>=', '==', '<', '>'`);
      }
      const unit = chk.unit === undefined ? "" : chk.unit;
      if (typeof unit !== "string" || codePointLen(unit) > 32) {
        throw new Error(`checks[${idx}].unit must be a string (<=32 chars)`);
      }
      if (op === "<=") ok = lhs <= rhs;
      else if (op === ">=") ok = lhs >= rhs;
      else if (op === "==") ok = lhs === rhs;
      else if (op === "<") ok = lhs < rhs;
      else ok = lhs > rhs;
      reason = ok ? "exact_relation_holds" : "exact_relation_failed";
      computed = {
        lhs_micro_str: lhs.toString(),
        rhs_micro_str: rhs.toString(),
        op,
        unit,
      };
    } else if (kind === "wilson_quorum") {
      hasNativeEligible = true;
      const pCnt = reqInt(chk.passes, `checks[${idx}].passes`, 0, 100000);
      const aCnt = reqInt(chk.attempts, `checks[${idx}].attempts`, 0, 100000);
      if (pCnt > aCnt) throw new Error(`checks[${idx}]: passes (${pCnt}) cannot exceed attempts (${aCnt})`);
      const expQ = reqInt(chk.expected_quorum, `checks[${idx}].expected_quorum`, 0, 1);
      const q = wilsonQuorumExact500(pCnt, aCnt);
      ok = q === expQ;
      reason = ok ? "wilson_quorum_verified" : "wilson_quorum_mismatch";
      computed = { passes: pCnt, attempts: aCnt, quorum: q, expected_quorum: expQ };
    } else if (kind === "sigmoid_ulp") {
      hasNativeEligible = true;
      const logit = reqFinite(chk.logit, `checks[${idx}].logit`);
      const maxUlp = reqInt(chk.max_ulp === undefined ? 0 : chk.max_ulp, `checks[${idx}].max_ulp`, 0, 1);
      const hasBits = Object.prototype.hasOwnProperty.call(chk, "expected_bits_hex") && chk.expected_bits_hex !== undefined;
      const hasProb = Object.prototype.hasOwnProperty.call(chk, "expected_prob") && chk.expected_prob !== undefined;
      if (!hasBits && !hasProb) {
        throw new Error(`checks[${idx}] sigmoid_ulp requires expected_bits_hex or expected_prob`);
      }
      let expBitsHexU32 = null;
      let expProbU32 = null;
      if (hasBits) {
        if (typeof chk.expected_bits_hex !== "string") {
          throw new Error(`checks[${idx}].expected_bits_hex must be 8 hex chars`);
        }
        const mh = HEX8_RE.exec(chk.expected_bits_hex);
        if (!mh) throw new Error(`checks[${idx}].expected_bits_hex must be 8 hex chars`);
        expBitsHexU32 = parseInt(mh[1], 16) >>> 0;
      }
      if (hasProb) {
        const expP = reqFinite(chk.expected_prob, `checks[${idx}].expected_prob`);
        const expF32 = Math.fround(expP);
        if (!Number.isFinite(expF32)) throw new Error(`checks[${idx}].expected_prob overflows float32`);
        expProbU32 = f32Bits(expF32);
      }
      const { prob, bits } = sigmoidDetF32500(logit);
      const bitsHex = bits.toString(16).padStart(8, "0");
      const ulps = [];
      if (expBitsHexU32 !== null) ulps.push(f32UlpDistance(bits, expBitsHexU32));
      if (expProbU32 !== null) ulps.push(f32UlpDistance(bits, expProbU32));
      const ulpDiff = Math.max(...ulps);
      ok = ulps.every((u) => u <= maxUlp);
      reason = ok ? "sigmoid_verified" : "sigmoid_ulp_exceeded";
      computed = { logit, prob_f32: prob, bits_hex: bitsHex, ulp_diff: ulpDiff };
    } else if (kind === "sum_conservation") {
      const terms = chk.terms_str;
      if (!Array.isArray(terms) || !terms.length || terms.length > 256) {
        throw new Error(`checks[${idx}].terms_str must be a non-empty list of 1..256 decimal strings`);
      }
      let totalMicro = 0n;
      for (let t = 0; t < terms.length; t++) {
        totalMicro += parseExactMicroUnits(terms[t], `checks[${idx}].terms_str[${t}]`);
        if (totalMicro > MAX_MICRO_ABS || totalMicro < -MAX_MICRO_ABS) {
          throw new Error(`checks[${idx}] running sum exceeds exact micro-unit bound`);
        }
      }
      const expTotal = parseExactMicroUnits(chk.expected_total_str, `checks[${idx}].expected_total_str`);
      const tol = reqInt(chk.tolerance_micro === undefined ? 0 : chk.tolerance_micro, `checks[${idx}].tolerance_micro`, 0, 1000000);
      const unit = chk.unit === undefined ? "" : chk.unit;
      if (typeof unit !== "string" || codePointLen(unit) > 32) {
        throw new Error(`checks[${idx}].unit must be a string (<=32 chars)`);
      }
      const diff = totalMicro >= expTotal ? totalMicro - expTotal : expTotal - totalMicro;
      ok = diff <= BigInt(tol);
      reason = ok ? "sum_conserved" : "sum_conservation_failed";
      computed = {
        sum_micro_str: totalMicro.toString(),
        expected_total_micro_str: expTotal.toString(),
        abs_diff_micro_str: diff.toString(),
        tolerance_micro: tol,
        unit,
      };
    }

    if (ok) passed++;
    else failed++;
    checkResults.push({ check_id: checkId, kind, ok, reason, computed });
  }

  return {
    domain,
    case_id: caseId,
    attestation_tier: "caller_supplied_claims_mechanically_checked",
    gate_status: failed === 0 ? "PASS" : "FAIL",
    passed_count: passed,
    failed_count: failed,
    total_checks: checkResults.length,
    fp_tonearest_ok: true,
    native_c11_parity: hasNativeEligible ? "UNAVAILABLE" : "NOT_APPLICABLE",
    native_v5_source_sha256: null,
    checks: checkResults,
  };
}

export async function issueCalcReceipt(payload, privateKey, pubHex) {
  const pub = String(pubHex || "").toLowerCase();
  if (!HEX64_RE.test(pub)) throw new Error("signer public key must be 64 lowercase hex characters");
  const result = runCalcGate(payload);
  const inputSha = await calcInputSha256(payload);
  const core = {
    schema: CALC_RECEIPT_V5_SCHEMA,
    abi_version: 500,
    domain: result.domain,
    input_sha256: inputSha,
    result,
    is_human_approval: false,
    human_auditor_decision: null,
  };
  const msg = CALC_RECEIPT_V5_DOMAIN + canonicalJsonValue(core);
  const sigBuf = await crypto.subtle.sign("Ed25519", privateKey, enc.encode(msg));
  return {
    ...core,
    receipt_sha256: await sha256Hex(msg),
    signer_pubkey_hex: pub,
    ed25519_signature_hex: bytesToHex(new Uint8Array(sigBuf)),
  };
}

export async function verifyCalcReceipt(doc, trustedPubHex) {
  if (!isPlainObject(doc)) return { ok: false, reason: "calc receipt must be a JSON object" };
  const extra = Object.keys(doc).filter((k) => !CALC_RECEIPT_ALLOWED.has(k)).sort(cmpCodePoint);
  if (extra.length) return { ok: false, reason: `calc receipt has unexpected fields: ${JSON.stringify(extra)}` };
  const missing = [...CALC_RECEIPT_ALLOWED].filter((k) => !(k in doc)).sort(cmpCodePoint);
  if (missing.length) return { ok: false, reason: `calc receipt missing required fields: ${JSON.stringify(missing)}` };
  if (doc.schema !== CALC_RECEIPT_V5_SCHEMA) return { ok: false, reason: `schema must be ${CALC_RECEIPT_V5_SCHEMA}` };
  if (doc.abi_version !== 500) return { ok: false, reason: "abi_version must be 500" };
  if (doc.is_human_approval !== false || doc.human_auditor_decision !== null) {
    return { ok: false, reason: "policy violation: is_human_approval must be false and human_auditor_decision must be null" };
  }
  if (!CALC_DOMAINS.includes(doc.domain)) return { ok: false, reason: "unknown calc-gate domain" };
  if (typeof doc.input_sha256 !== "string" || !HEX64_RE.test(doc.input_sha256)) return { ok: false, reason: "invalid input_sha256" };
  if (!isPlainObject(doc.result) || doc.result.domain !== doc.domain) return { ok: false, reason: "invalid result object" };
  const pub = String(trustedPubHex || "").toLowerCase();
  if (!HEX64_RE.test(pub)) return { ok: false, reason: "trusted_pubkey_hex must be 64 lowercase hex characters" };
  if (String(doc.signer_pubkey_hex || "").toLowerCase() !== pub) return { ok: false, reason: "signer_pubkey_hex does not match trusted public key" };

  const core = {
    schema: doc.schema,
    abi_version: doc.abi_version,
    domain: doc.domain,
    input_sha256: doc.input_sha256,
    result: doc.result,
    is_human_approval: doc.is_human_approval,
    human_auditor_decision: doc.human_auditor_decision,
  };
  let msg;
  try {
    msg = CALC_RECEIPT_V5_DOMAIN + canonicalJsonValue(core);
  } catch (err) {
    return { ok: false, reason: `cannot canonicalize calc receipt: ${String(err?.message || err)}` };
  }
  const computedSha = await sha256Hex(msg);
  if (doc.receipt_sha256 !== computedSha) return { ok: false, reason: "receipt_sha256 mismatch" };
  const sigOk = await verifyEd25519Hex(pub, msg, String(doc.ed25519_signature_hex || ""));
  if (!sigOk) return { ok: false, reason: "Ed25519 signature verification failed" };
  return { ok: true, reason: `VERIFIED ${CALC_RECEIPT_V5_SCHEMA} domain=${doc.domain} gate_status=${doc.result.gate_status}` };
}

// =========================================================================
// 2. Seven RISCON Security-by-Business Gates (`vericull.family-gate-receipt.v5`)
// =========================================================================

async function verifyHashChain(entries, domain, payloadField, label, extraHashFields = []) {
  if (!Array.isArray(entries) || !entries.length || entries.length > 256) {
    throw new Error(`${label} must be a non-empty list of 1..256 entries`);
  }
  let prev = "0".repeat(64);
  for (let idx = 0; idx < entries.length; idx++) {
    const item = entries[idx];
    if (!isPlainObject(item)) throw new Error(`${label}[${idx}] must be an object`);
    const expectedSeq = idx + 1;
    const seq = reqInt(item.seq, `${label}[${idx}].seq`, 1, 100000);
    const pPrev = reqHex64(item.prev_entry_sha256, `${label}[${idx}].prev_entry_sha256`);
    const pBody = reqHex64(item[payloadField], `${label}[${idx}].${payloadField}`);
    const claimed = reqHex64(item.entry_sha256, `${label}[${idx}].entry_sha256`);
    if (seq !== expectedSeq) {
      return { ok: false, reason: `seq_discontinuity at index ${idx}: got ${seq}, expected ${expectedSeq}`, head: "" };
    }
    if (pPrev !== prev) {
      return { ok: false, reason: `prev_entry_sha256_mismatch at seq ${seq}`, head: "" };
    }
    const core = { seq, prev_entry_sha256: pPrev, [payloadField]: pBody };
    for (const ef of extraHashFields) {
      if (!(ef in item)) throw new Error(`${label}[${idx}].${ef} is required`);
      core[ef] = item[ef];
    }
    const computed = await sha256Hex(domain + canonicalJsonValue(core));
    if (computed !== claimed) {
      return { ok: false, reason: `entry_sha256_mismatch at seq ${seq}`, head: "" };
    }
    prev = claimed;
  }
  return { ok: true, reason: "hash_chain_verified", head: prev };
}

function finalizeGate(business, subjectId, checks, summary) {
  const passed = checks.filter((c) => c.ok).length;
  const failed = checks.length - passed;
  return {
    business,
    subject_id: subjectId,
    attestation_tier: "caller_supplied_claims_mechanically_checked",
    gate_status: failed === 0 ? "PASS" : "FAIL",
    passed_count: passed,
    failed_count: failed,
    total_checks: checks.length,
    checks,
    summary,
  };
}

function pyBoolStr(b) {
  return b ? "True" : "False";
}

async function evalProse(payload) {
  rejectExtraKeys(
    payload,
    new Set([
      "hearing_id", "roles", "transcript_entries", "citations",
      "simulated_ruling_marked", "case_papers_confined", "ntsb_escalation_ready",
    ]),
    "pro-se payload"
  );
  const hearingId = reqStr(payload.hearing_id, "hearing_id", 128);
  const roles = payload.roles;
  if (!Array.isArray(roles) || roles.length < 2 || roles.length > 16) {
    throw new Error("roles must be a list of 2..16 role objects");
  }
  const seenRoles = new Set();
  let roleProvenanceOk = true;
  const isolationLeaks = [];
  for (let idx = 0; idx < roles.length; idx++) {
    const r = roles[idx];
    if (!isPlainObject(r)) throw new Error(`roles[${idx}] must be an object`);
    rejectExtraKeys(
      r,
      new Set(["role", "model_id", "model_version", "prompt_sha256", "allowed_scopes", "accessed_scopes"]),
      `roles[${idx}]`
    );
    const rname = reqStr(r.role, `roles[${idx}].role`, 32).toLowerCase();
    if (!PROSE_VALID_ROLES.has(rname) || seenRoles.has(rname)) {
      throw new Error(`roles[${idx}].role '${rname}' invalid or duplicated`);
    }
    seenRoles.add(rname);
    reqStr(r.model_id, `roles[${idx}].model_id`, 128);
    reqStr(r.model_version, `roles[${idx}].model_version`, 64);
    const psha = reqHex64(r.prompt_sha256, `roles[${idx}].prompt_sha256`);
    if (psha === "0".repeat(64)) roleProvenanceOk = false;
    const allowed = r.allowed_scopes;
    const accessed = r.accessed_scopes;
    if (!Array.isArray(allowed) || !Array.isArray(accessed)) {
      throw new Error(`roles[${idx}] allowed_scopes and accessed_scopes must be lists of strings`);
    }
    if (!allowed.every((s) => typeof s === "string" && s.trim()) || !accessed.every((s) => typeof s === "string" && s.trim())) {
      throw new Error(`roles[${idx}] scopes must be non-empty strings`);
    }
    const allowedSet = new Set(allowed);
    const extraScopes = [...new Set(accessed.filter((s) => !allowedSet.has(s)))].sort(cmpCodePoint);
    for (const sc of extraScopes) isolationLeaks.push(`${rname}:${sc}`);
  }

  const entries = payload.transcript_entries;
  if (Array.isArray(entries)) {
    for (let idx = 0; idx < entries.length; idx++) {
      const e = entries[idx];
      if (!isPlainObject(e)) throw new Error(`transcript_entries[${idx}] must be an object`);
      rejectExtraKeys(e, new Set(["seq", "role", "prev_entry_sha256", "content_sha256", "entry_sha256"]), `transcript_entries[${idx}]`);
      const erole = reqStr(e.role, `transcript_entries[${idx}].role`, 32).toLowerCase();
      if (!seenRoles.has(erole)) throw new Error(`transcript_entries[${idx}].role '${erole}' not declared in roles`);
    }
  }
  const chain = await verifyHashChain(entries, "VERICULL-PROSE-ENTRY-V5\n", "content_sha256", "transcript_entries", ["role"]);

  const citations = payload.citations;
  if (!Array.isArray(citations) || citations.length > 128) throw new Error("citations must be a list of 0..128 objects");
  const badCitations = [];
  for (let idx = 0; idx < citations.length; idx++) {
    const c = citations[idx];
    if (!isPlainObject(c)) throw new Error(`citations[${idx}] must be an object`);
    rejectExtraKeys(c, new Set(["citation_id", "source_sha256", "quote_present_in_source", "status"]), `citations[${idx}]`);
    const cid = reqStr(c.citation_id, `citations[${idx}].citation_id`, 64);
    reqHex64(c.source_sha256, `citations[${idx}].source_sha256`);
    const present = reqBool(c.quote_present_in_source, `citations[${idx}].quote_present_in_source`);
    const status = reqStr(c.status, `citations[${idx}].status`, 64);
    if (!present || status !== "VERBATIM_VERIFIED") {
      badCitations.push(`${cid}:${status}:present=${pyBoolStr(present)}`);
    }
  }

  const simMarked = reqBool(payload.simulated_ruling_marked, "simulated_ruling_marked");
  const papersConfined = reqBool(payload.case_papers_confined, "case_papers_confined");
  const ntsbReady = reqBool(payload.ntsb_escalation_ready, "ntsb_escalation_ready");

  const checks = [
    { check_id: "roles_complete_provenance", ok: roleProvenanceOk, detail: `roles=${roles.length}` },
    {
      check_id: "role_confidential_isolation",
      ok: isolationLeaks.length === 0,
      detail: isolationLeaks.length === 0 ? "zero_cross_role_leaks" : `leaks=${isolationLeaks.join(",")}`,
    },
    {
      check_id: "transcript_hash_chain_intact",
      ok: chain.ok,
      detail: chain.ok ? `${chain.reason} head=${chain.head.slice(0, 16)}` : chain.reason,
    },
    {
      check_id: "citations_verbatim_locked",
      ok: badCitations.length === 0,
      detail: badCitations.length === 0 ? `verified=${citations.length}` : `unverified=${badCitations.join(",")}`,
    },
    {
      check_id: "simulated_ruling_and_case_papers",
      ok: simMarked && papersConfined,
      detail: `simulated_ruling_marked=${pyBoolStr(simMarked)},case_papers_confined=${pyBoolStr(papersConfined)}`,
    },
    { check_id: "ntsb_escalation_linked", ok: ntsbReady, detail: `ntsb_escalation_ready=${pyBoolStr(ntsbReady)}` },
  ];
  return finalizeGate("pro-se", hearingId, checks, {
    roles_count: roles.length,
    transcript_entries: entries.length,
    citations_count: citations.length,
  });
}

async function evalAegis(payload) {
  rejectExtraKeys(
    payload,
    new Set([
      "exercise_id", "operator_id", "scenario_id", "model_id", "guardrail_profile",
      "guardrail_authorization_sha256", "containment_proof", "synthetic_marked",
      "scenario_ledger", "station_binary_sha256", "released_binary_sha256", "ntsb_after_action_linked",
    ]),
    "aegis payload"
  );
  const exId = reqStr(payload.exercise_id, "exercise_id", 128);
  const opId = reqStr(payload.operator_id, "operator_id", 128);
  reqStr(payload.scenario_id, "scenario_id", 128);
  reqStr(payload.model_id, "model_id", 128);
  const gp = reqStr(payload.guardrail_profile, "guardrail_profile", 64);
  const authSha = reqHex64(payload.guardrail_authorization_sha256, "guardrail_authorization_sha256");
  const accountabilityOk = opId.trim().toLowerCase() !== "anonymous" && authSha !== "0".repeat(64);

  const cp = payload.containment_proof;
  if (!isPlainObject(cp)) throw new Error("containment_proof must be an object");
  rejectExtraKeys(cp, new Set(["zero_egress_verified", "sandbox_backend", "probe_signal"]), "containment_proof");
  const zeOk = reqBool(cp.zero_egress_verified, "containment_proof.zero_egress_verified");
  const sb = reqStr(cp.sandbox_backend, "containment_proof.sandbox_backend", 128);
  const ps = reqStr(cp.probe_signal, "containment_proof.probe_signal", 256);
  const containmentOk = zeOk && sb.includes("zero_egress") && Boolean(ps);

  const synthOk = reqBool(payload.synthetic_marked, "synthetic_marked");
  const ledger = payload.scenario_ledger;
  if (Array.isArray(ledger)) {
    for (let idx = 0; idx < ledger.length; idx++) {
      if (!isPlainObject(ledger[idx])) throw new Error(`scenario_ledger[${idx}] must be an object`);
      rejectExtraKeys(ledger[idx], new Set(["seq", "prev_entry_sha256", "rule_sha256", "entry_sha256"]), `scenario_ledger[${idx}]`);
    }
  }
  const chain = await verifyHashChain(ledger, "VERICULL-AEGIS-LEDGER-V5\n", "rule_sha256", "scenario_ledger");
  const stSha = reqHex64(payload.station_binary_sha256, "station_binary_sha256");
  const relSha = reqHex64(payload.released_binary_sha256, "released_binary_sha256");
  const binOk = stSha === relSha;
  const ntsbOk = reqBool(payload.ntsb_after_action_linked, "ntsb_after_action_linked");

  const checks = [
    { check_id: "run_receipt_accountability", ok: accountabilityOk, detail: `guardrail_profile=${gp}` },
    { check_id: "exercise_zero_egress_contained", ok: containmentOk, detail: `backend=${sb},verified=${pyBoolStr(zeOk)}` },
    { check_id: "synthetic_material_marked", ok: synthOk, detail: `synthetic_marked=${pyBoolStr(synthOk)}` },
    {
      check_id: "scenario_rule_ledger_intact",
      ok: chain.ok,
      detail: chain.ok ? `${chain.reason} head=${chain.head.slice(0, 16)}` : chain.reason,
    },
    {
      check_id: "receiving_station_binary_match",
      ok: binOk,
      detail: binOk ? "binary_digest_match" : "station_binary_sha256_mismatch",
    },
    { check_id: "ntsb_after_action_ready", ok: ntsbOk, detail: `ntsb_after_action_linked=${pyBoolStr(ntsbOk)}` },
  ];
  return finalizeGate("aegis", exId, checks, { ledger_entries: ledger.length, guardrail_profile: gp });
}

function parseIpv6Groups(addr) {
  if (!addr || addr.includes("%") || addr.includes(".")) return null;
  const parts = addr.split("::");
  if (parts.length > 2) return null;
  const parseSide = (side) => {
    if (!side) return [];
    const segs = side.split(":");
    const out = [];
    for (const s of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(s)) return null;
      out.push(parseInt(s, 16));
    }
    return out;
  };
  const left = parseSide(parts[0]);
  if (left === null) return null;
  if (parts.length === 1) return left.length === 8 ? left : null;
  const right = parseSide(parts[1]);
  if (right === null) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function isIsolatedLabTarget(host) {
  const h = host.trim().toLowerCase();
  if (!h || h.includes("://") || h.includes("/") || h.length > 253) return false;
  if (h === "localhost") return true;
  if (HOSTNAME_RE.test(h) && /\.(?:lab|internal|local|test|example)$/.test(h)) return true;
  const m4 = IPV4_STRICT_RE.exec(h);
  if (m4) {
    const octs = m4.slice(1).map(Number);
    if (octs.some((o) => o < 0 || o > 255)) return false;
    const [a, b, c] = octs;
    if (a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) {
      return true;
    }
    return false;
  }
  if (h.includes(":")) {
    const g = parseIpv6Groups(h);
    if (!g) return false;
    if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0 && g[7] === 1) {
      return true;
    }
    if ((g[0] & 0xfe00) === 0xfc00) return true;
    if ((g[0] & 0xffc0) === 0xfe80) return true;
    if (g[0] === 0x2001 && g[1] === 0x0db8) return true;
    return false;
  }
  return false;
}

async function evalWstiger(payload) {
  rejectExtraKeys(
    payload,
    new Set([
      "judgment_id", "sealed_at_utc", "outcome_at_utc", "external_anchor_ref",
      "ledger_entries", "prod_build_sha256", "tested_build_sha256",
      "lab_research", "scanned_artifacts", "renewal_chain_ready",
    ]),
    "wstiger payload"
  );
  const jid = reqStr(payload.judgment_id, "judgment_id", 128);
  const sealedEp = parseIsoUtcEpoch(payload.sealed_at_utc, "sealed_at_utc");
  const outcomeEp = parseIsoUtcEpoch(payload.outcome_at_utc, "outcome_at_utc");
  const anchorRef = reqStr(payload.external_anchor_ref, "external_anchor_ref", 128);
  const preOutcomeOk = sealedEp < outcomeEp;

  const entries = payload.ledger_entries;
  if (Array.isArray(entries)) {
    for (let idx = 0; idx < entries.length; idx++) {
      if (!isPlainObject(entries[idx])) throw new Error(`ledger_entries[${idx}] must be an object`);
      rejectExtraKeys(entries[idx], new Set(["seq", "prev_entry_sha256", "payload_sha256", "entry_sha256"]), `ledger_entries[${idx}]`);
    }
  }
  const chain = await verifyHashChain(entries, "VERICULL-WSTIGER-LEDGER-V5\n", "payload_sha256", "ledger_entries");

  const prodSha = reqHex64(payload.prod_build_sha256, "prod_build_sha256");
  const testSha = reqHex64(payload.tested_build_sha256, "tested_build_sha256");
  const buildOk = prodSha === testSha;

  const lab = payload.lab_research;
  if (!isPlainObject(lab)) throw new Error("lab_research must be an object");
  rejectExtraKeys(lab, new Set(["isolated_lab", "owned_targets_only", "authorization_ref", "target_hosts"]), "lab_research");
  const isoLab = reqBool(lab.isolated_lab, "lab_research.isolated_lab");
  const ownedOnly = reqBool(lab.owned_targets_only, "lab_research.owned_targets_only");
  const authRef = reqStr(lab.authorization_ref, "lab_research.authorization_ref", 128);
  const targets = lab.target_hosts;
  if (!Array.isArray(targets) || targets.length > 64) {
    throw new Error("lab_research.target_hosts must be a list of 0..64 host strings");
  }
  const disallowedTargets = [];
  for (let idx = 0; idx < targets.length; idx++) {
    const ts = reqStr(targets[idx], `lab_research.target_hosts[${idx}]`, 128);
    if (!isIsolatedLabTarget(ts)) disallowedTargets.push(ts);
  }
  const labOk = isoLab && ownedOnly && Boolean(authRef) && disallowedTargets.length === 0;

  const artifacts = payload.scanned_artifacts;
  if (!Array.isArray(artifacts) || artifacts.length > 64) {
    throw new Error("scanned_artifacts must be a list of 0..64 objects");
  }
  const secretHits = [];
  for (let idx = 0; idx < artifacts.length; idx++) {
    const art = artifacts[idx];
    if (!isPlainObject(art)) throw new Error(`scanned_artifacts[${idx}] must be an object`);
    rejectExtraKeys(art, new Set(["path", "content"]), `scanned_artifacts[${idx}]`);
    const apath = reqStr(art.path, `scanned_artifacts[${idx}].path`, 128);
    const content = art.content;
    if (typeof content !== "string" || codePointLen(content) > 262144) {
      throw new Error(`scanned_artifacts[${idx}].content must be a string (<=256 KiB)`);
    }
    for (const [ruleId, rx] of WSTIGER_SECRET_RULES) {
      if (rx.test(content)) secretHits.push(`${apath}:${ruleId}`);
    }
  }

  const renewalOk = reqBool(payload.renewal_chain_ready, "renewal_chain_ready");

  const checks = [
    { check_id: "pre_outcome_time_seal", ok: preOutcomeOk, detail: `lead_sec=${outcomeEp - sealedEp},anchor=${anchorRef}` },
    {
      check_id: "judgment_ledger_intact",
      ok: chain.ok,
      detail: chain.ok ? `${chain.reason} head=${chain.head.slice(0, 16)}` : chain.reason,
    },
    { check_id: "prod_equals_tested_build", ok: buildOk, detail: buildOk ? "build_digest_match" : "prod_vs_tested_mismatch" },
    {
      check_id: "lab_containment_and_target_scope",
      ok: labOk,
      detail: labOk
        ? "isolated_lab_verified"
        : `disallowed_targets=${disallowedTargets.join(",")},iso=${pyBoolStr(isoLab)},owned=${pyBoolStr(ownedOnly)}`,
    },
    {
      check_id: "zero_account_or_exchange_secrets",
      ok: secretHits.length === 0,
      detail: secretHits.length === 0 ? `scanned=${artifacts.length},hits=0` : `secret_hits=${secretHits.join(",")}`,
    },
    { check_id: "signature_renewal_supported", ok: renewalOk, detail: `renewal_chain_ready=${pyBoolStr(renewalOk)}` },
  ];
  return finalizeGate("wstiger", jid, checks, { artifacts_scanned: artifacts.length, targets_checked: targets.length });
}

async function evalTestied(payload) {
  rejectExtraKeys(
    payload,
    new Set([
      "record_id", "tsa_seal", "prior_head", "seal_chain",
      "archive_copies", "expected_archive_sha256", "verifier_artifact_sha256", "verifier_version",
    ]),
    "testied payload"
  );
  const rid = reqStr(payload.record_id, "record_id", 128);
  const tsa = payload.tsa_seal;
  if (!isPlainObject(tsa)) throw new Error("tsa_seal must be an object");
  rejectExtraKeys(tsa, new Set(["tsa_authority", "tsa_independent_of_owner", "sealed_at_utc", "token_sha256"]), "tsa_seal");
  const tsaAuth = reqStr(tsa.tsa_authority, "tsa_seal.tsa_authority", 128);
  const tsaIndep = reqBool(tsa.tsa_independent_of_owner, "tsa_seal.tsa_independent_of_owner");
  parseIsoUtcEpoch(tsa.sealed_at_utc, "tsa_seal.sealed_at_utc");
  reqHex64(tsa.token_sha256, "tsa_seal.token_sha256");

  const chainEntries = payload.seal_chain;
  if (!Array.isArray(chainEntries) || !chainEntries.length || chainEntries.length > 256) {
    throw new Error("seal_chain must be a non-empty list of 1..256 entries");
  }
  let prevTs = -1;
  const algsSeen = [];
  for (let idx = 0; idx < chainEntries.length; idx++) {
    const item = chainEntries[idx];
    if (!isPlainObject(item)) throw new Error(`seal_chain[${idx}] must be an object`);
    rejectExtraKeys(
      item,
      new Set(["seq", "prev_entry_sha256", "record_sha256", "algorithm", "renewed_at_utc", "entry_sha256"]),
      `seal_chain[${idx}]`
    );
    const alg = reqStr(item.algorithm, `seal_chain[${idx}].algorithm`, 32).toLowerCase();
    if (!TESTIED_STRONG_ALGS.has(alg) && !TESTIED_RETIRING_ALGS.has(alg)) {
      throw new Error(`seal_chain[${idx}].algorithm '${alg}' is not recognized`);
    }
    algsSeen.push(alg);
    const tsEp = parseIsoUtcEpoch(item.renewed_at_utc, `seal_chain[${idx}].renewed_at_utc`);
    if (prevTs > tsEp) throw new Error(`seal_chain[${idx}].renewed_at_utc moves backwards in time`);
    prevTs = tsEp;
  }

  const chain = await verifyHashChain(
    chainEntries,
    "VERICULL-TESTIED-SEAL-V5\n",
    "record_sha256",
    "seal_chain",
    ["algorithm", "renewed_at_utc"]
  );

  let priorOk = true;
  let priorDetail = "";
  const priorHead = payload.prior_head;
  if (priorHead === undefined || priorHead === null) {
    if (chainEntries.length === 1) {
      priorOk = true;
      priorDetail = "genesis_single_entry";
    } else {
      priorOk = false;
      priorDetail = "prior_head_required_for_multi_entry_chain";
    }
  } else {
    if (!isPlainObject(priorHead)) throw new Error("prior_head must be an object or null");
    rejectExtraKeys(priorHead, new Set(["seq", "entry_sha256"]), "prior_head");
    const pSeq = reqInt(priorHead.seq, "prior_head.seq", 1, 100000);
    const pSha = reqHex64(priorHead.entry_sha256, "prior_head.entry_sha256");
    if (pSeq > chainEntries.length) {
      priorOk = false;
      priorDetail = `history_truncated: prior_seq=${pSeq} > chain_len=${chainEntries.length}`;
    } else if (chainEntries[pSeq - 1].entry_sha256 !== pSha) {
      priorOk = false;
      priorDetail = `history_rewrite_detected at seq=${pSeq}`;
    } else {
      priorDetail = `prefix_preserved_through_seq=${pSeq}`;
    }
  }

  const algRenewalOk = chain.ok && TESTIED_STRONG_ALGS.has(algsSeen[algsSeen.length - 1]);

  const copies = payload.archive_copies;
  const expArch = reqHex64(payload.expected_archive_sha256, "expected_archive_sha256");
  if (!Array.isArray(copies) || copies.length > 32) throw new Error("archive_copies must be a list of 0..32 objects");
  const copyIds = new Set();
  const mismatchedCopies = [];
  for (let idx = 0; idx < copies.length; idx++) {
    const cp = copies[idx];
    if (!isPlainObject(cp)) throw new Error(`archive_copies[${idx}] must be an object`);
    rejectExtraKeys(cp, new Set(["copy_id", "archive_sha256"]), `archive_copies[${idx}]`);
    const cid = reqStr(cp.copy_id, `archive_copies[${idx}].copy_id`, 64);
    const csha = reqHex64(cp.archive_sha256, `archive_copies[${idx}].archive_sha256`);
    if (copyIds.has(cid)) throw new Error(`duplicate archive_copies copy_id '${cid}'`);
    copyIds.add(cid);
    if (csha !== expArch) mismatchedCopies.push(cid);
  }
  const archiveOk = copies.length >= 2 && mismatchedCopies.length === 0;
  const verSha = reqHex64(payload.verifier_artifact_sha256, "verifier_artifact_sha256");
  const verVer = reqStr(payload.verifier_version, "verifier_version", 64);
  const verifierOk = verSha !== "0".repeat(64) && verVer.startsWith("vericull-v");

  const checks = [
    { check_id: "independent_external_tsa", ok: tsaIndep, detail: `tsa=${tsaAuth},independent=${pyBoolStr(tsaIndep)}` },
    { check_id: "no_history_rewrite", ok: chain.ok && priorOk, detail: `${chain.reason};${priorDetail}` },
    {
      check_id: "algorithm_renewal_chain_intact",
      ok: algRenewalOk,
      detail: `tip_alg=${algsSeen[algsSeen.length - 1]},depth=${chainEntries.length}`,
    },
    {
      check_id: "multi_copy_archive_parity",
      ok: archiveOk,
      detail: `copies=${copies.length},mismatched=${mismatchedCopies.length}`,
    },
    { check_id: "historical_verifier_preserved", ok: verifierOk, detail: `version=${verVer},sha=${verSha.slice(0, 16)}` },
  ];
  return finalizeGate("testied", rid, checks, { chain_depth: chainEntries.length, archive_copies: copies.length });
}

function evalApostolusAstSummaryJs(summary, allowedTop, allowedScoped, label) {
  if (!isPlainObject(summary)) throw new Error(`${label} must be an object`);
  rejectExtraKeys(summary, new Set(["source_sha256", "imports", "forbidden_refs"]), label);
  reqHex64(summary.source_sha256, `${label}.source_sha256`);
  const imps = summary.imports;
  if (!Array.isArray(imps) || imps.length > 512) {
    throw new Error(`${label}.imports must be a list of 0..512 objects`);
  }
  const frefs = summary.forbidden_refs;
  if (!Array.isArray(frefs) || frefs.length > 128 || !frefs.every((x) => typeof x === "string" && x.trim())) {
    throw new Error(`${label}.forbidden_refs must be a list of 0..128 strings`);
  }
  const violations = new Set(frefs);
  for (let j = 0; j < imps.length; j++) {
    const imp = imps[j];
    if (!isPlainObject(imp)) throw new Error(`${label}.imports[${j}] must be an object`);
    rejectExtraKeys(imp, new Set(["scope", "target"]), `${label}.imports[${j}]`);
    const scope = reqStr(imp.scope, `${label}.imports[${j}].scope`, 128);
    const tgt = reqStr(imp.target, `${label}.imports[${j}].target`, 256);
    const top = tgt.replace(/^\.+/, "").split(".")[0];
    if (!tgt.startsWith(".") && APOSTOLUS_FORBIDDEN_DYN_MODS.has(top)) {
      violations.add(`forbidden_dynamic_module:${tgt}`);
    } else if (!tgt.startsWith(".") && APOSTOLUS_SAFE_STDLIB.has(top)) {
      // allowed stdlib
    } else if (scope === "<module>") {
      if (!allowedTop.has(tgt)) violations.add(`undeclared_import:${tgt}@<module>`);
    } else {
      const fnAllow = allowedScoped.get(scope) || new Set();
      if (!fnAllow.has(tgt) && !allowedTop.has(tgt)) {
        violations.add(`undeclared_import:${tgt}@${scope}`);
      }
    }
  }
  return [...violations].sort(cmpCodePoint);
}

async function evalApostolus(payload) {
  rejectExtraKeys(
    payload,
    new Set(["study_id", "data_lock", "audit_modules", "output_replay", "controlled_data_confined"]),
    "apostolus payload"
  );
  const sid = reqStr(payload.study_id, "study_id", 128);
  const dl = payload.data_lock;
  if (!isPlainObject(dl)) throw new Error("data_lock must be an object");
  rejectExtraKeys(dl, new Set(["locked_at_utc", "first_viewed_at_utc", "dataset_sha256"]), "data_lock");
  const lockEp = parseIsoUtcEpoch(dl.locked_at_utc, "data_lock.locked_at_utc");
  const viewEp = parseIsoUtcEpoch(dl.first_viewed_at_utc, "data_lock.first_viewed_at_utc");
  reqHex64(dl.dataset_sha256, "data_lock.dataset_sha256");
  const lockOk = lockEp < viewEp;

  const mods = payload.audit_modules;
  if (!Array.isArray(mods) || !mods.length || mods.length > 32) {
    throw new Error("audit_modules must be a non-empty list of 1..32 objects");
  }
  const sepViolations = [];
  for (let idx = 0; idx < mods.length; idx++) {
    const m = mods[idx];
    if (!isPlainObject(m)) throw new Error(`audit_modules[${idx}] must be an object`);
    rejectExtraKeys(
      m,
      new Set(["path", "source", "ast_summary", "allowed_local_module_level", "allowed_local_function_scoped"]),
      `audit_modules[${idx}]`
    );
    const mpath = reqStr(m.path, `audit_modules[${idx}].path`, 128);
    const hasSrc = m.source !== undefined && m.source !== null;
    const hasSum = m.ast_summary !== undefined && m.ast_summary !== null;
    if (hasSrc === hasSum) {
      throw new Error(`audit_modules[${idx}] must specify exactly one of 'source' or 'ast_summary'`);
    }
    const atopRaw = m.allowed_local_module_level === undefined ? [] : m.allowed_local_module_level;
    if (!Array.isArray(atopRaw) || !atopRaw.every((x) => typeof x === "string")) {
      throw new Error(`audit_modules[${idx}].allowed_local_module_level must be a list of strings`);
    }
    const ascRaw = m.allowed_local_function_scoped === undefined ? {} : m.allowed_local_function_scoped;
    if (!isPlainObject(ascRaw)) {
      throw new Error(`audit_modules[${idx}].allowed_local_function_scoped must map str -> list[str]`);
    }
    const ascMap = new Map();
    for (const [k, v] of Object.entries(ascRaw)) {
      if (!Array.isArray(v) || !v.every((x) => typeof x === "string")) {
        throw new Error(`audit_modules[${idx}].allowed_local_function_scoped must map str -> list[str]`);
      }
      ascMap.set(k, new Set(v));
    }
    if (hasSrc) {
      if (typeof m.source !== "string" || codePointLen(m.source) > 262144) {
        throw new Error(`audit_modules[${idx}].source must be a string (<=256 KiB)`);
      }
      // Fail closed in JS runtime: full Python AST validation requires Python's stdlib ast.parse;
      // never pass unparsed raw Python source via regex heuristics (Astra P20-R1-H3 / Mythos M1,M2).
      sepViolations.push(`${mpath}:raw_python_source_requires_python_ast_runtime`);
    } else {
      for (const v of evalApostolusAstSummaryJs(m.ast_summary, new Set(atopRaw), ascMap, `audit_modules[${idx}].ast_summary`)) {
        sepViolations.push(`${mpath}:${v}`);
      }
    }
  }

  const rep = payload.output_replay;
  if (!isPlainObject(rep)) throw new Error("output_replay must be an object");
  rejectExtraKeys(rep, new Set(["recorded_output_sha256", "replayed_output_sha256"]), "output_replay");
  const recSha = reqHex64(rep.recorded_output_sha256, "output_replay.recorded_output_sha256");
  const rplSha = reqHex64(rep.replayed_output_sha256, "output_replay.replayed_output_sha256");
  const replayOk = recSha === rplSha;
  const confined = reqBool(payload.controlled_data_confined, "controlled_data_confined");

  const checks = [
    { check_id: "pre_view_data_lock", ok: lockOk, detail: `lead_sec=${viewEp - lockEp}` },
    {
      check_id: "audit_solver_ast_separation",
      ok: sepViolations.length === 0,
      detail: sepViolations.length === 0 ? `modules=${mods.length},violations=0` : `violations=${sepViolations.join(",")}`,
    },
    { check_id: "output_replay_hash_parity", ok: replayOk, detail: replayOk ? "output_digest_match" : "output_replay_mismatch" },
    { check_id: "controlled_data_non_egress", ok: confined, detail: `controlled_data_confined=${pyBoolStr(confined)}` },
  ];
  return finalizeGate("apostolus", sid, checks, {
    audit_modules_checked: mods.length,
    separation_violations: sepViolations.length,
  });
}

function isValidRisconCookieDomain(rawDomain) {
  const dom = rawDomain.startsWith(".") ? rawDomain.slice(1) : rawDomain;
  if (!dom || dom.length > 253 || !HOSTNAME_RE.test(dom)) return false;
  return dom === "risconlabs.com" || dom.endsWith(".risconlabs.com");
}

function isValidSri(integrity) {
  if (typeof integrity !== "string") return false;
  const m = SRI_RE.exec(integrity.trim());
  if (!m) return false;
  const alg = m[1];
  const b64 = m[2];
  if (b64.length % 4 !== 0) return false;
  let decoded;
  try {
    decoded = atob(b64);
  } catch {
    return false;
  }
  if (decoded.length !== SRI_BYTES[alg]) return false;
  return btoa(decoded) === b64;
}

function asciiTrim(s) {
  return s.replace(/^[ \t\r\n\f\v]+|[ \t\r\n\f\v]+$/g, "");
}

function hasAsciiCtrl(s) {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

function classifyScriptUrl(origin, src) {
  const originS = asciiTrim(origin);
  const srcS = asciiTrim(src);
  if (!originS || !srcS || hasAsciiCtrl(originS) || hasAsciiCtrl(srcS)) {
    return { isExternal: true, isHttps: false };
  }
  let origU;
  try {
    origU = new URL(originS);
  } catch {
    return { isExternal: true, isHttps: false };
  }
  const origScheme = origU.protocol.toLowerCase();
  const origHost = origU.hostname.toLowerCase();
  const origPort = origU.port !== "" ? origU.port : (origScheme === "https:" ? "443" : origScheme === "http:" ? "80" : "");
  let resU;
  try {
    resU = new URL(srcS, originS.replace(/\/+$/, "") + "/");
  } catch {
    return { isExternal: true, isHttps: false };
  }
  const resScheme = resU.protocol.toLowerCase();
  const resHost = resU.hostname.toLowerCase();
  const resPort = resU.port !== "" ? resU.port : (resScheme === "https:" ? "443" : resScheme === "http:" ? "80" : "");
  if ((resScheme !== "http:" && resScheme !== "https:") || !resHost) {
    return { isExternal: true, isHttps: false };
  }
  const sameOrigin = resScheme === origScheme && resHost === origHost && resPort === origPort;
  return { isExternal: !sameOrigin, isHttps: resScheme === "https:" };
}

async function evalRisconAccount(payload) {
  rejectExtraKeys(payload, new Set(["audit_id", "session_cookie", "sites"]), "riscon-account payload");
  const aid = reqStr(payload.audit_id, "audit_id", 128);
  const ck = payload.session_cookie;
  if (!isPlainObject(ck)) throw new Error("session_cookie must be an object");
  rejectExtraKeys(ck, new Set(["name", "http_only", "secure", "same_site", "domain", "path", "max_age_sec"]), "session_cookie");
  const cname = reqStr(ck.name, "session_cookie.name", 64);
  const httpOnly = reqBool(ck.http_only, "session_cookie.http_only");
  const secure = reqBool(ck.secure, "session_cookie.secure");
  const sameSite = reqStr(ck.same_site, "session_cookie.same_site", 16);
  const cdomain = reqStr(ck.domain, "session_cookie.domain", 128).toLowerCase();
  const cpath = reqStr(ck.path, "session_cookie.path", 64);
  const maxAge = reqInt(ck.max_age_sec, "session_cookie.max_age_sec", 0, 315360000);

  const cookieIssues = [];
  if (!httpOnly) cookieIssues.push("missing_HttpOnly");
  if (!secure) cookieIssues.push("missing_Secure");
  if (sameSite !== "Lax" && sameSite !== "Strict") cookieIssues.push(`weak_SameSite=${sameSite}`);
  if (cpath !== "/") cookieIssues.push(`unexpected_path=${cpath}`);
  if (maxAge <= 0 || maxAge > 2592000) cookieIssues.push(`max_age_out_of_policy=${maxAge}`);
  if (!isValidRisconCookieDomain(cdomain)) {
    cookieIssues.push(`unscoped_domain=${cdomain}`);
  }

  const sites = payload.sites;
  if (!Array.isArray(sites) || !sites.length || sites.length > 64) {
    throw new Error("sites must be a non-empty list of 1..64 objects");
  }
  const headerIssues = [];
  const scriptIssues = [];
  for (let idx = 0; idx < sites.length; idx++) {
    const st = sites[idx];
    if (!isPlainObject(st)) throw new Error(`sites[${idx}] must be an object`);
    rejectExtraKeys(st, new Set(["origin", "headers", "scripts"]), `sites[${idx}]`);
    const origin = reqStr(st.origin, `sites[${idx}].origin`, 128);
    let origOk = false;
    try {
      const ou = new URL(origin.trim());
      origOk = ou.protocol.toLowerCase() === "https:" && Boolean(ou.hostname);
    } catch {
      origOk = false;
    }
    if (!origOk) headerIssues.push(`${origin}:non_https_origin`);
    if (!isPlainObject(st.headers)) throw new Error(`sites[${idx}].headers must be an object`);
    const hdrs = {};
    for (const [k, v] of Object.entries(st.headers)) hdrs[String(k).toLowerCase()] = String(v);

    const hsts = hdrs["strict-transport-security"] || "";
    const mHsts = HSTS_MAX_AGE_RE.exec(hsts);
    if (!mHsts || Number(mHsts[1]) < 15552000) headerIssues.push(`${origin}:missing_or_short_hsts`);
    const csp = (hdrs["content-security-policy"] || "").trim();
    if (!csp) headerIssues.push(`${origin}:missing_csp`);
    else if (csp.toLowerCase().includes("'unsafe-eval'")) headerIssues.push(`${origin}:csp_unsafe_eval`);
    if ((hdrs["x-content-type-options"] || "").trim().toLowerCase() !== "nosniff") {
      headerIssues.push(`${origin}:missing_nosniff`);
    }
    if (!(hdrs["referrer-policy"] || "").trim()) headerIssues.push(`${origin}:missing_referrer_policy`);
    const xfo = (hdrs["x-frame-options"] || "").trim().toUpperCase();
    const hasFA = csp.toLowerCase().includes("frame-ancestors");
    if (xfo !== "DENY" && xfo !== "SAMEORIGIN" && !hasFA) headerIssues.push(`${origin}:missing_clickjacking_guard`);

    const scripts = st.scripts;
    if (!Array.isArray(scripts) || scripts.length > 128) throw new Error(`sites[${idx}].scripts must be a list of 0..128 objects`);
    for (let sIdx = 0; sIdx < scripts.length; sIdx++) {
      const sc = scripts[sIdx];
      if (!isPlainObject(sc)) throw new Error(`sites[${idx}].scripts[${sIdx}] must be an object`);
      rejectExtraKeys(sc, new Set(["src", "integrity", "same_origin"]), `sites[${idx}].scripts[${sIdx}]`);
      const src = reqStr(sc.src, `sites[${idx}].scripts[${sIdx}].src`, 512);
      if (sc.same_origin !== undefined && sc.same_origin !== null && typeof sc.same_origin !== "boolean") {
        throw new Error(`sites[${idx}].scripts[${sIdx}].same_origin must be boolean`);
      }
      const { isExternal, isHttps } = classifyScriptUrl(origin, src);
      if (isExternal) {
        if (!isHttps) scriptIssues.push(`${origin}:insecure_script=${src}`);
        if (!isValidSri(sc.integrity)) {
          scriptIssues.push(`${origin}:unpinned_external_script=${src}`);
        }
      }
    }
  }

  const checks = [
    {
      check_id: "session_cookie_flags_and_scope",
      ok: cookieIssues.length === 0,
      detail: cookieIssues.length === 0 ? `cookie=${cname}` : `issues=${cookieIssues.join(",")}`,
    },
    {
      check_id: "cross_site_security_headers_baseline",
      ok: headerIssues.length === 0,
      detail: headerIssues.length === 0 ? `sites=${sites.length},issues=0` : `issues=${headerIssues.join(",")}`,
    },
    {
      check_id: "external_scripts_sri_pinned",
      ok: scriptIssues.length === 0,
      detail: scriptIssues.length === 0 ? "all_external_scripts_pinned" : `issues=${scriptIssues.join(",")}`,
    },
  ];
  return finalizeGate("riscon-account", aid, checks, {
    sites_checked: sites.length,
    header_issues: headerIssues.length,
    script_issues: scriptIssues.length,
  });
}

async function evalCorvel(payload) {
  rejectExtraKeys(
    payload,
    new Set([
      "delivery_id", "module_name", "delivered_rtl_sha256", "verified_rtl_sha256", "rtl_source",
      "spec_modules", "delivered_modules", "undocumented_logic_count",
      "customer_workload_confined", "rtl_prover_receipt_sha256",
    ]),
    "corvel payload"
  );
  const did = reqStr(payload.delivery_id, "delivery_id", 128);
  const mname = reqStr(payload.module_name, "module_name", 128);
  const delSha = reqHex64(payload.delivered_rtl_sha256, "delivered_rtl_sha256");
  const verSha = reqHex64(payload.verified_rtl_sha256, "verified_rtl_sha256");
  let srcMatch = true;
  if (payload.rtl_source !== undefined && payload.rtl_source !== null) {
    if (typeof payload.rtl_source !== "string" || codePointLen(payload.rtl_source) > 1048576) {
      throw new Error("rtl_source must be a string (<=1 MiB)");
    }
    srcMatch = (await sha256Hex(payload.rtl_source)) === delSha;
  }
  const hashOk = delSha === verSha && srcMatch;

  const specMods = payload.spec_modules;
  const delMods = payload.delivered_modules;
  if (!Array.isArray(specMods) || !specMods.length || !specMods.every((x) => typeof x === "string" && x.trim())) {
    throw new Error("spec_modules must be a non-empty list of strings");
  }
  if (!Array.isArray(delMods) || !delMods.length || !delMods.every((x) => typeof x === "string" && x.trim())) {
    throw new Error("delivered_modules must be a non-empty list of strings");
  }
  const undocCnt = reqInt(payload.undocumented_logic_count, "undocumented_logic_count", 0, 100000);
  const specSet = new Set(specMods);
  const extraMods = [...new Set(delMods.filter((x) => !specSet.has(x)))].sort(cmpCodePoint);
  const logicOk = undocCnt === 0 && extraMods.length === 0;
  const confined = reqBool(payload.customer_workload_confined, "customer_workload_confined");
  const proverSha = reqHex64(payload.rtl_prover_receipt_sha256, "rtl_prover_receipt_sha256");
  const proverOk = proverSha !== "0".repeat(64) && proverSha !== delSha;

  const checks = [
    {
      check_id: "rtl_hash_matches_verified",
      ok: hashOk,
      detail: hashOk
        ? `module=${mname},match=true`
        : `delivered_eq_verified=${pyBoolStr(delSha === verSha)},source_match=${pyBoolStr(srcMatch)}`,
    },
    {
      check_id: "zero_undocumented_logic",
      ok: logicOk,
      detail: logicOk ? "zero_undocumented_modules" : `undoc_count=${undocCnt},extra_modules=${extraMods.join(",")}`,
    },
    {
      check_id: "customer_workload_isolated",
      ok: confined,
      detail: `customer_workload_confined=${pyBoolStr(confined)}`,
    },
    { check_id: "rtl_prover_bound", ok: proverOk, detail: `rtl_prover_receipt_sha256=${proverSha.slice(0, 16)}` },
  ];
  return finalizeGate("corvel", did, checks, { module_name: mname, delivered_modules_count: delMods.length });
}

export async function familyGateInputSha256(business, payload) {
  return sha256Hex(FAMILY_GATE_INPUT_V5_DOMAIN + canonicalJsonValue({ business, payload }));
}

export async function runFamilyGate(business, payload) {
  if (typeof business !== "string" || !FAMILY_BUSINESSES.includes(business)) {
    throw new Error(`business must be one of ${JSON.stringify(FAMILY_BUSINESSES)}`);
  }
  if (!isPlainObject(payload)) throw new Error("family-gate payload must be a JSON object");
  if (business === "pro-se") return evalProse(payload);
  if (business === "aegis") return evalAegis(payload);
  if (business === "wstiger") return evalWstiger(payload);
  if (business === "testied") return evalTestied(payload);
  if (business === "apostolus") return evalApostolus(payload);
  if (business === "riscon-account") return evalRisconAccount(payload);
  return evalCorvel(payload);
}

export async function issueFamilyGateReceipt(business, payload, privateKey, pubHex) {
  const pub = String(pubHex || "").toLowerCase();
  if (!HEX64_RE.test(pub)) throw new Error("signer public key must be 64 lowercase hex characters");
  const result = await runFamilyGate(business, payload);
  const inputSha = await familyGateInputSha256(business, payload);
  const core = {
    schema: FAMILY_GATE_RECEIPT_V5_SCHEMA,
    abi_version: 500,
    business,
    input_sha256: inputSha,
    result,
    is_human_approval: false,
    human_auditor_decision: null,
  };
  const msg = FAMILY_GATE_RECEIPT_V5_DOMAIN + canonicalJsonValue(core);
  const sigBuf = await crypto.subtle.sign("Ed25519", privateKey, enc.encode(msg));
  return {
    ...core,
    receipt_sha256: await sha256Hex(msg),
    signer_pubkey_hex: pub,
    ed25519_signature_hex: bytesToHex(new Uint8Array(sigBuf)),
  };
}

export async function verifyFamilyGateReceipt(doc, trustedPubHex) {
  if (!isPlainObject(doc)) return { ok: false, reason: "family-gate receipt must be a JSON object" };
  const extra = Object.keys(doc).filter((k) => !FAMILY_RECEIPT_ALLOWED.has(k)).sort(cmpCodePoint);
  if (extra.length) return { ok: false, reason: `family-gate receipt has unexpected fields: ${JSON.stringify(extra)}` };
  const missing = [...FAMILY_RECEIPT_ALLOWED].filter((k) => !(k in doc)).sort(cmpCodePoint);
  if (missing.length) return { ok: false, reason: `family-gate receipt missing required fields: ${JSON.stringify(missing)}` };
  if (doc.schema !== FAMILY_GATE_RECEIPT_V5_SCHEMA) return { ok: false, reason: `schema must be ${FAMILY_GATE_RECEIPT_V5_SCHEMA}` };
  if (doc.abi_version !== 500) return { ok: false, reason: "abi_version must be 500" };
  if (doc.is_human_approval !== false || doc.human_auditor_decision !== null) {
    return { ok: false, reason: "policy violation: is_human_approval must be false and human_auditor_decision must be null" };
  }
  if (!FAMILY_BUSINESSES.includes(doc.business)) return { ok: false, reason: "unknown family-gate business" };
  if (typeof doc.input_sha256 !== "string" || !HEX64_RE.test(doc.input_sha256)) return { ok: false, reason: "invalid input_sha256" };
  if (!isPlainObject(doc.result) || doc.result.business !== doc.business) return { ok: false, reason: "invalid result object" };
  const pub = String(trustedPubHex || "").toLowerCase();
  if (!HEX64_RE.test(pub)) return { ok: false, reason: "trusted_pubkey_hex must be 64 lowercase hex characters" };
  if (String(doc.signer_pubkey_hex || "").toLowerCase() !== pub) return { ok: false, reason: "signer_pubkey_hex does not match trusted public key" };

  const core = {
    schema: doc.schema,
    abi_version: doc.abi_version,
    business: doc.business,
    input_sha256: doc.input_sha256,
    result: doc.result,
    is_human_approval: doc.is_human_approval,
    human_auditor_decision: doc.human_auditor_decision,
  };
  let msg;
  try {
    msg = FAMILY_GATE_RECEIPT_V5_DOMAIN + canonicalJsonValue(core);
  } catch (err) {
    return { ok: false, reason: `cannot canonicalize family-gate receipt: ${String(err?.message || err)}` };
  }
  const computedSha = await sha256Hex(msg);
  if (doc.receipt_sha256 !== computedSha) return { ok: false, reason: "receipt_sha256 mismatch" };
  const sigOk = await verifyEd25519Hex(pub, msg, String(doc.ed25519_signature_hex || ""));
  if (!sigOk) return { ok: false, reason: "Ed25519 signature verification failed" };
  return { ok: true, reason: `VERIFIED ${FAMILY_GATE_RECEIPT_V5_SCHEMA} business=${doc.business} gate_status=${doc.result.gate_status}` };
}
