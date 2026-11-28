// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// ABI 500 feature extractor: the 36 binary32 features of one adjudication, computed without
// calling the pinned ABI 402 extractFeatures36. Every value is the one that extractor produced
// over the ABI 500 canonical texts (binary32 rounding at the same steps), but each text scan is
// linear: literal includes / indexOf / lastIndexOf tests, one pass over the maximal ASCII
// identifier runs, and regular expressions that cannot backtrack beyond the run they read.
// Lower-casing is ASCII only; severity is an own-key lookup. Identical to core_v5_features.py.
import { computeWilsonCi95Raw, requireFiniteNumber, requireFlag, requireNonNegInt } from "./verifier-core.js";
import { v5NormFeatureText, v5TrimText } from "./verifier-core-v5.js"; // hoisted function declarations, called at run time only

const SEV_MAP = Object.freeze({ __proto__: null, info: 0.0, low: 1.0, medium: 2.0, high: 3.0, critical: 4.0 });
// White space of a canonical feature text (v5NormFeatureText removed what only one runtime strips).
const isWs = (c) => c === 0x20 || (c >= 0x09 && c <= 0x0d) || c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a)
  || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000;
const isDigit = (c) => c >= 0x30 && c <= 0x39;
const isWord = (c) => isDigit(c) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || c === 0x5f;
const RE_WORD = /[A-Za-z0-9_]+/g;
const RE_FRAMES = /#[0-9]+[\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+0x[0-9a-f]+|(?<![A-Za-z0-9_])0x[0-9a-f]{8,16}(?![A-Za-z0-9_])/g;
const GUARDS = new Set(["if", "switch", "assert", "require", "ensure", "sizeof"]);
const GUARD_FAMILY = /^(?:checked_|saturating_)[a-z0-9_]+$/;
const ABORTS = new Set(["return", "goto", "EINVAL", "ENOMEM", "EACCES", "EPERM", "Err", "raise", "throw", "panic"]);
const ALLOCS = new Set(["kmalloc", "kzalloc", "malloc", "alloc", "umem_page_get"]);
const FREES = new Set(["kfree", "free", "umem_page_put", "drop_in_place", "release"]);
const HEDGES = new Set(["might", "possibly", "maybe", "unverified", "speculative", "assumed", "potential"]);
const LEX_KEYS = ["total_bytes", "code_bytes", "comment_bytes", "literal_bytes", "line_count", "max_brace_depth"];
const VIOL_UAF = ["use-after-free", "double-free", "cwe-416"];
const VIOL_READ = ["out-of-bounds", "buffer-overflow", "race", "cwe-125", "cwe-362"];
const WRITES = ["write of size", "overwrite", "store to", "arb_write", "corrupt_write"];

const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const own = (o, k) => (hasOwn(o, k) ? o[k] : undefined); // never an inherited property
const asciiLower = (s) => s.replace(/[A-Z]+/g, (run) => run.toLowerCase()); // an ASCII run: ASCII lower-casing
function f32(x) {
  const r = Math.fround(x);
  if (typeof x !== "number" || !Number.isFinite(r)) throw new Error("VC-R02 / VERICULL_V5_E_PRECISION_LOSS: binary32 value left the finite range");
  return r;
}

// An optional feature text in canonical form: absent or null is ""; otherwise a string.
function text(val, what) {
  if (val === undefined || val === null) return "";
  if (typeof val !== "string") throw new Error(`VC-R02 violation: ${what} must be a string`);
  return v5NormFeatureText(val);
}

// How many maximal [A-Za-z0-9_]+ runs of `str` are in each set (or, for the first set, match
// `family` entirely). A keyword between ASCII identifier boundaries is exactly such a run.
function tokenCounts(str, sets, family = null) {
  const counts = sets.map(() => 0);
  for (const m of str.matchAll(RE_WORD)) {
    for (let k = 0; k < sets.length; k++) if (sets[k].has(m[0]) || (k === 0 && family !== null && family.test(m[0]))) counts[k]++;
  }
  return counts;
}

// True iff `lit` occurs in `str` with no ASCII identifier character on either side.
function hasBounded(str, lit) {
  for (let i = str.indexOf(lit); i >= 0; i = str.indexOf(lit, i + 1)) {
    const end = i + lit.length;
    if ((i === 0 || !isWord(str.charCodeAt(i - 1))) && (end === str.length || !isWord(str.charCodeAt(end)))) return true;
  }
  return false;
}

// out-of-bounds[\s\S]*write|heap-buffer-overflow[\s\S]*write in three linear searches: some
// "write" starts at or after the end of some marker iff the last one does after the first.
function hasOobOrHboWrite(s) {
  const lw = s.lastIndexOf("write");
  if (lw < 0) return false;
  const oob = s.indexOf("out-of-bounds");
  if (oob >= 0 && lw >= oob + 13) return true;
  const hbo = s.indexOf("heap-buffer-overflow");
  return hbo >= 0 && lw >= hbo + 20;
}

// The first size<white space>+<1..5 ASCII digits> not followed by an ASCII identifier
// character; null when there is none. Each "size" reads its white space and whole digit run once.
function firstSizeArg(sanLow) {
  const n = sanLow.length;
  let i = sanLow.indexOf("size");
  while (i >= 0) {
    let j = i + 4;
    while (j < n && isWs(sanLow.charCodeAt(j))) j++;
    let k = j;
    if (j > i + 4) while (k < n && isDigit(sanLow.charCodeAt(k))) k++;
    if (k - j >= 1 && k - j <= 5 && (k === n || !isWord(sanLow.charCodeAt(k)))) return Number(sanLow.slice(j, k));
    i = sanLow.indexOf("size", k);
  }
  return null;
}

const countSubstr = (hay, needle) => {
  let count = 0;
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + needle.length)) count++;
  return count;
};

// The 36 binary32 features of ABI 500. `rec` must have passed admitRecord; `claims` are its
// snapshotted claims, `sw` the result of sweepNeedlesV5. Identical to `v5_extract_features_36`.
export function v5ExtractFeatures36(rec, claims, sw) {
  const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
  if (!isObj(rec) || !Array.isArray(claims) || !isObj(sw)) throw new Error("VC-R02 violation: features need a record object, a claim list and a sweep result");
  const tel = hasOwn(rec, "telemetry") ? rec.telemetry : {};
  if (!isObj(tel)) throw new Error("VC-R02 violation: telemetry must be an object");
  if (hasOwn(tel, "severity") && typeof tel.severity !== "string") throw new Error("VC-R02 violation: telemetry.severity must be a string");
  const sevLow = asciiLower(text(hasOwn(tel, "severity") ? tel.severity : "medium", "telemetry.severity"));
  const sev = f32(hasOwn(SEV_MAP, sevLow) ? SEV_MAP[sevLow] : 2.0);
  const san = v5TrimText(text(own(tel, "sanitizer_log"), "telemetry.sanitizer_log"));
  const witness = text(own(tel, "witness_log") ?? own(tel, "response"), "telemetry.witness_log");
  const analysisLow = asciiLower(text(own(tel, "analysis_text"), "telemetry.analysis_text"));
  const vclass = asciiLower(text(own(rec, "vuln_class"), "vuln_class"));
  const activeCode = text(sw.activeCodeText, "active_code_text");
  const rawConf = hasOwn(tel, "confidence") ? requireFiniteNumber(tel.confidence, "telemetry.confidence") : 0.5;
  const conf = f32(Math.max(0.0, Math.min(1.0, rawConf)));
  const passes = requireNonNegInt(own(rec, "repro_passes"), "repro_passes", 100000);
  const attempts = requireNonNegInt(own(rec, "repro_attempts"), "repro_attempts", 100000);
  if (passes > attempts) throw new Error("VC-R02 violation: repro_passes cannot exceed repro_attempts");
  const hasInv = requireFlag(own(rec, "has_static_invariant") ?? own(rec, "has_bounded_check"), "has_static_invariant");
  const stageMask = requireNonNegInt(own(rec, "stage_mask") ?? own(rec, "canary_mask"), "stage_mask", 0xffff) & 0x1f;
  if (!isObj(sw.lexStats)) throw new Error("VC-R02 violation: the sweep result carries no lex_stats");
  const [totalB, codeB, commB, litB, lines, depth] = LEX_KEYS.map((k) => requireNonNegInt(own(sw.lexStats, k), `lex_stats.${k}`, 0xffffffff));
  const v = new Array(36).fill(0.0);
  // Block A (0..8): source and lexical geometry
  v[0] = f32(Math.log(1.0 + totalB));
  [v[1], v[2], v[3]] = [codeB, commB, litB].map((b) => f32(b / Math.max(1, totalB)));
  const [guardHits, abortHits] = tokenCounts(activeCode, [GUARDS, ABORTS], GUARD_FAMILY);
  const derefOps = countSubstr(activeCode, "->") + countSubstr(activeCode, "[") + countSubstr(activeCode, "(");
  [v[4], v[5], v[6], v[7]] = [f32(lines), f32(depth), f32(guardHits), f32(abortHits)];
  v[8] = f32((derefOps * 64) / Math.max(1, codeB));
  // Block B (9..17): claim anchoring and guard-dominance geometry
  const nClaims = claims.length;
  const passedC = requireNonNegInt(sw.passedCount, "passed_count", 0xffffffff);
  const passRatio = nClaims > 0 ? f32(passedC / nClaims) : 0.0;
  const allOk = nClaims > 0 && passedC === nClaims ? 1.0 : 0.0;
  let [absCnt, winCnt, shadCnt, posTrap] = [0, 0, 0, 0.0];
  const [posOffsets, mOffs, sOffs] = [[], sw.matchedOffsets, sw.commentShadowOffsets];
  for (let idx = 0; idx < nClaims; idx++) {
    const cl = claims[idx];
    if (!isObj(cl)) throw new Error(`VC-R01 violation: claim[${idx}] must be an object`);
    const isAbs = requireFlag(cl.must_be_absent, `claim[${idx}].must_be_absent`) === 1;
    if (isAbs) absCnt++;
    if (requireNonNegInt(cl.span_start, `claim[${idx}].span_start`, 0xffffffff) > 0
      || requireNonNegInt(cl.span_end, `claim[${idx}].span_end`, 0xffffffff) > 0) winCnt++;
    const [mo, so] = [mOffs, sOffs].map((offs) => (idx < offs.length ? offs[idx] : -1));
    if (so >= 0) shadCnt++;
    if (so >= 0 && !isAbs && mo === -1) posTrap = 1.0;
    if (!isAbs && mo >= 0) posOffsets.push(mo);
  }
  const ordered = posOffsets.length >= 2 && posOffsets.every((off, k) => k === 0 || posOffsets[k - 1] < off);
  [v[9], v[10], v[11], v[12]] = [f32(nClaims), f32(passedC), passRatio, allOk];
  [v[13], v[14], v[15]] = [f32(absCnt), f32(winCnt), f32(shadCnt)];
  [v[16], v[17]] = [posTrap, ordered ? 1.0 : 0.0];
  // Block C (18..26): sanitizer, fault and witness physics
  const [sanLow, codeLow] = [asciiLower(san), asciiLower(activeCode)];
  const combinedDyn = sanLow + "\n" + asciiLower(witness);
  const sanAndClass = sanLow + " " + vclass;
  const hasSan = san !== ""; // v5TrimText: non-empty exactly when not blank in either runtime
  v[18] = hasSan ? 1.0 : 0.0;
  v[19] = sanLow.includes("kasan") || sanLow.includes("kfence") ? 3.0
    : sanLow.includes("addresssanitizer") || sanLow.includes("asan") || sanLow.includes("memorysanitizer") ? 2.0
      : sanLow.includes("ubsan") || sanLow.includes("tsan") || sanLow.includes("data race") ? 1.0 : 0.0;
  let viol = hasSan ? 1.0 : 0.0;
  if (VIOL_UAF.some((lit) => sanAndClass.includes(lit))) viol = 4.0;
  else if (hasOobOrHboWrite(sanAndClass) || sanAndClass.includes("stack-buffer-overflow") || sanAndClass.includes("cwe-787")) viol = 3.0;
  else if (VIOL_READ.some((lit) => sanAndClass.includes(lit))) viol = 2.0;
  v[20] = allOk > 0.0 ? viol : 0.0;
  v[21] = WRITES.some((lit) => combinedDyn.includes(lit)) ? 1.0 : 0.0;
  v[22] = f32((sanLow.match(RE_FRAMES) || []).length);
  const allocFree = [codeLow, sanLow].map((t) => tokenCounts(t, [ALLOCS, FREES]));
  const hasAlloc = allocFree.some((c) => c[0] > 0) || [codeLow, sanLow].some((t) => hasBounded(t, "box::into_raw"));
  v[23] = hasAlloc && allocFree.some((c) => c[1] > 0) ? 1.0 : 0.0;
  const accSz = firstSizeArg(sanLow) ?? (v[21] > 0.0 ? 8 : 0);
  v[24] = f32(Math.log2(1.0 + accSz));
  v[25] = f32([1, 2, 4, 8, 16].filter((bit) => (stageMask & bit) !== 0).length);
  const uidPos = combinedDyn.indexOf("uid_ctx:");
  v[26] = uidPos >= 0 && combinedDyn.indexOf("impact_") > uidPos ? 1.0 : 0.0;
  // Block D (27..35): trial reproducibility, scanner calibration and cross-proofs
  const [wLo] = computeWilsonCi95Raw(passes, attempts);
  const dynOrStatic = Math.max(wLo, hasInv === 1 && allOk > 0.0 ? 0.85 : 0.0);
  [v[27], v[28]] = [f32(attempts), f32(passes)];
  v[29] = attempts > 0 ? f32(passes / attempts) : 0.0;
  [v[30], v[31]] = [wLo, attempts >= 4 && wLo >= f32(0.5) ? 1.0 : 0.0];
  v[32] = allOk > 0.0 ? sev : Math.min(sev, 1.0);
  v[33] = f32(conf * passRatio);
  v[34] = f32(tokenCounts(analysisLow, [HEDGES])[0]);
  v[35] = f32(passRatio * f32(f32(0.4 * conf) + f32(0.6 * f32(dynOrStatic))));
  return v.map(f32);
}
