// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// Vericull ABI 500 (v5) for browsers, Node and Workers. Every routine mirrors
// native/vericull_core_v5.c + native/vericull_v5_*.inc and vericull/core_v5*.py operation for
// operation, so results are the same bit patterns (0 ULP). The claim sweep (sweepNeedlesV5,
// native/vericull_v5_ac.inc) and its byte classifier (classifyV5Bytes) live here;
// verifier-core.js is not modified for ABI 500. The lexer for grammars 0..8 is the linear-time
// port in verifier-core-v5-lex.js; the ABI 402 lexer of verifier-core.js is not called.
import {
  VERDICT_CODES, VERICULL_LANG_AUTO, VERICULL_MAX_CLAIMS, computeWilsonCi95Raw,
  inferLangCode, optText, requireFlag, requireNonNegInt, tokenizeIdentifierHashes, validateGbdtTrees,
  validatePatternCatalog,
} from "./verifier-core.js"; // optText: v5LangMode only (adjudicateV5 admits exact strings itself)
import { classifyV5BytesImpl } from "./verifier-core-v5-lex.js";
import { v5ExtractFeatures36 } from "./verifier-core-v5-features.js";

export * from "./verifier-core-v5-receipt.js";
export * from "./verifier-core-v5-audit.js";

export const VERICULL_ABI_VERSION_500 = 500;
export const VERICULL_V5_LANG_PYTHON_HASH = 8;
export const VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS = 0x2;
export const VERICULL_V5_MAX_HAYSTACK_LEN = 64 * 1024 * 1024; // bytes; source buffer and recall query (header: 67108864u)
export const VERICULL_V5_MAX_CATALOG_ITEMS = 65536; // VERICULL_V5_MAX_PATTERNS in include/vericull_core_v5.h
export const VERICULL_V5_MAX_TREES = 256; // admission cap of the Python and JavaScript ports
export const VERICULL_V5_MAX_CWE_ID = 0xffffffff; // uint32_t query_cwe_id / cwe_id; nothing is reduced modulo 2^32
const LN2_HI = 6.9314718036912381649e-1;
const LN2_LO = 1.90821492927058770002e-10;
const INV_LN2 = 1.44269504088896340736;
const M64 = 0xffffffffffffffffn;
const HEX64 = /^[0-9a-f]{64}$/;
const dv = new DataView(new ArrayBuffer(8));
const enc = new TextEncoder();

const f64Bits = (d) => (dv.setFloat64(0, d, true), dv.getBigUint64(0, true));
const bitsF64 = (u) => (dv.setBigUint64(0, u & M64, true), dv.getFloat64(0, true));
const f32Bits = (f) => (dv.setFloat32(0, f, true), dv.getUint32(0, true));
const pow2 = (k) => bitsF64(BigInt(k + 1023) << 52n); // 2^k through the exponent field
function f32c(x) {
  if (typeof x !== "number") throw new Error("VC-R02 violation: a binary32 model value must be a number"); // null, "" and booleans never coerce to 0
  const r = Math.fround(x);
  if (!Number.isFinite(r)) throw new Error("VC-R02 / VERICULL_V5_E_PRECISION_LOSS: binary32 value left the finite range");
  return r;
}

const tooLong = (what, got, cap) => new Error(`VC-R02 / VERICULL_V5_E_LENGTH: ${what} is ${got}, above the ABI 500 limit ${cap}`);
const U64_HEX = /^0x[0-9a-fA-F]{1,16}$/;
const PY_LANG_NAMES = ["python", "py", "python_hash"];
const SOURCE_LANG_NAMES = [
  "auto", "c", "cpp", "c++", "cxx", "cc", "rust", "rs", "go", "golang", "ts", "tsx", "js", "jsx", "mjs", "cjs",
  "typescript", "javascript", "verilog", "sv", "systemverilog",
];
const RECORD_TEXT_FIELDS = ["case_id", "file_path", "vuln_class", "source_snippet"];
const FEATURE_TEXT_FIELDS = ["severity", "sanitizer_log", "witness_log", "response", "analysis_text"];
const TREE_KEYS = ["si", "sc", "lc", "rc", "bw"];
const MAX_TREE_NODES = 32; // VERICULL_MAX_NODES: int32_t arrays of vericull_v5_tree_t
const NON_JSON = "VC-R02 violation: non-JSON object is not permitted";
const MAX_JSON_DEPTH = 128;

const MAX_JSON_NODES = 2300000; // default budget of JSON values in one snapshot: 65536 catalog items of 35 values
const MAX_JSON_ARRAY_LEN = VERICULL_V5_MAX_CATALOG_ITEMS; // default cap on the length of one array
const MAX_JSON_OBJECT_KEYS = 4096; // default cap on the keys of one object
const MAX_JSON_TEXT_BYTES = VERICULL_V5_MAX_HAYSTACK_LEN; // default budget of expanded UTF-8 key + string bytes (64 MiB)
const MAX_MODEL_TEXT_BYTES = 4 * 1024 * 1024; // 4 MiB expanded key+string cap for a 256-tree GBDT model
const MAX_ITEM_TOKENS = 32; // uint64_t tokens[32] of vericull_v5_pattern_item_t
const [CTX_MODEL, CTX_TREES, CTX_TREE] = [1, 2, 3]; // a container known to be a router model, its `trees`, one tree
const DEFAULT_LIMITS = Object.freeze({
  maxNodes: MAX_JSON_NODES, maxArrayLen: MAX_JSON_ARRAY_LEN, maxObjectKeys: MAX_JSON_OBJECT_KEYS, maxTextBytes: MAX_JSON_TEXT_BYTES,
});
const hasOwn = (obj, k) => Object.prototype.hasOwnProperty.call(obj, k);
const isLeaf = (v) => v === null || v === undefined || typeof v === "boolean" || typeof v === "number" || typeof v === "string";

function chargeText(s, used, lim, what) {
  used.bytes += utf8LengthBounded(s, `${what} text byte length`, lim.maxTextBytes, used.bytes);
}

// A JSON object: not null, not an array, prototype Object.prototype or null, no Symbol keys and
// every own property enumerable (no getter is invoked: only descriptors are read). A Date, Map,
// Set, RegExp, typed array, Promise, Error or class instance is not one; neither is an object
// that hides a non-enumerable own property.
export function isPlainJsonObject(v) {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) return false;
  const keys = Reflect.ownKeys(v);
  return keys.every((k) => typeof k === "string" && Object.getOwnPropertyDescriptor(v, k)?.enumerable === true);
}

// A JSON array: an Array whose prototype is Array.prototype itself (an instance of a subclass is
// not one) and that carries no Symbol keys.
export function isPlainJsonArray(v) {
  return Array.isArray(v) && Object.getPrototypeOf(v) === Array.prototype && Reflect.ownKeys(v).every((k) => typeof k === "string");
}

// The fresh copy of one array or plain object for snapshotPlain. Its size is checked against its
// cap, and added to the running node count `used.nodes` against the budget, before any element
// is read or copied. An array must be dense, with no property besides its indices and length; an
// object must have only enumerable own string-keyed properties; each value is read exactly once
// (a getter runs once). `listCap` narrows the array cap for this container only. Field caps that
// hold wherever the field appears: `trees` of a router model (an object with base_score_logit)
// at most 256, the five arrays of one of its trees at most 32, token_hashes_hex at most 32.
// Identical to `snap_container` in vericull/core_v5_sweep.py.
function sameDescriptor(d1, d2) {
  if (!d2 || d2.enumerable !== true) return false;
  if ("value" in d1) return "value" in d2 && Object.is(d1.value, d2.value);
  return !("value" in d2) && d1.get === d2.get && d1.set === d2.set;
}

function shortKey(k) {
  return k.length <= 32 ? k : `${k.slice(0, 32)}...`;
}

const REFLECT_APPLY = Reflect.apply;
const REFLECT_OWN_KEYS = Reflect.ownKeys;
const GET_OWN_DESC = Object.getOwnPropertyDescriptor;
const GET_PROTO = Object.getPrototypeOf;
const DEFINE_PROP = Object.defineProperty;
const CANONICAL_INDEX_RE = /^(?:0|[1-9][0-9]{0,9})$/;

function readDescriptor(v, d) {
  if ("value" in d) return d.value;
  return typeof d.get === "function" ? REFLECT_APPLY(d.get, v, []) : undefined;
}

// Note: arbitrary hostile Proxy traps cannot themselves be resource-bounded in JS userland;
// within that language boundary, all reads below use captured intrinsics and own descriptors.
function snapContainer(v, depth, used, lim, what, ctx = 0, listCap = null, keyCap = null) {
  if (typeof v !== "object") throw new Error(NON_JSON); // a function, a symbol or a BigInt
  if (depth > MAX_JSON_DEPTH) throw new Error(`VC-R02 violation: input is nested deeper than ${MAX_JSON_DEPTH} levels`);
  const isArr = Array.isArray(v);
  const proto = GET_PROTO(v);
  if (isArr ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) throw new Error(NON_JSON);
  if (isArr) {
    const lenDesc = GET_OWN_DESC(v, "length");
    if (!lenDesc || !("value" in lenDesc) || typeof lenDesc.value !== "number" || !Number.isInteger(lenDesc.value) || lenDesc.value < 0) {
      throw new Error(NON_JSON);
    }
    const n = lenDesc.value;
    const cap = listCap === null ? lim.maxArrayLen : Math.min(lim.maxArrayLen, listCap);
    if (n > cap) throw tooLong(`${what} length`, n, cap);
    used.nodes += n;
    if (used.nodes > lim.maxNodes) throw tooLong("JSON node count", used.nodes, lim.maxNodes);
    const rawKeys = REFLECT_OWN_KEYS(v);
    if (rawKeys.length !== n + 1) throw new Error(NON_JSON); // hole, extra prop, or symbol
    let sawLength = false;
    const seen = new Uint8Array(n);
    for (let j = 0; j < rawKeys.length; j++) {
      const k = rawKeys[j];
      if (typeof k !== "string") throw new Error(NON_JSON);
      if (k === "length") {
        if (sawLength) throw new Error(NON_JSON);
        sawLength = true;
        continue;
      }
      if (k.length === 0 || k.length > 10 || !CANONICAL_INDEX_RE.test(k)) throw new Error(NON_JSON);
      const idx = Number(k);
      if (idx >= n || seen[idx]) throw new Error(NON_JSON);
      seen[idx] = 1;
    }
    if (!sawLength) throw new Error(NON_JSON);
    const descs = new Array(n);
    for (let i = 0; i < n; i++) {
      const d = GET_OWN_DESC(v, i);
      if (!d || d.enumerable !== true) throw new Error(NON_JSON);
      descs[i] = d;
    }
    const out = new Array(n);
    const subCtx = ctx === CTX_TREES ? CTX_TREE : 0;
    for (let i = 0; i < n; i++) {
      const d2 = GET_OWN_DESC(v, i);
      if (!sameDescriptor(descs[i], d2)) throw new Error(NON_JSON);
      const x = readDescriptor(v, descs[i]); // read via Reflect.apply on captured descriptor (never Proxy get or .call)
      if (isLeaf(x)) {
        if (typeof x === "string") chargeText(x, used, lim, what);
        out[i] = x;
      } else {
        out[i] = snapContainer(x, depth + 1, used, lim, what, subCtx);
      }
    }
    return out;
  }
  const rawKeys = REFLECT_OWN_KEYS(v);
  if (rawKeys.some((k) => typeof k === "symbol")) throw new Error(NON_JSON);
  const names = rawKeys;
  const n = names.length;
  const cap = keyCap === null ? lim.maxObjectKeys : Math.min(lim.maxObjectKeys, keyCap);
  if (n > cap) throw tooLong(`${what} key count`, n, cap);
  used.nodes += n;
  if (used.nodes > lim.maxNodes) throw tooLong("JSON node count", used.nodes, lim.maxNodes);
  const descs = new Array(n);
  for (let i = 0; i < n; i++) {
    const k = names[i];
    const d = GET_OWN_DESC(v, k);
    if (!d || d.enumerable !== true) throw new Error(NON_JSON); // validate all descriptors before invoking any getter
    chargeText(k, used, lim, what);
    descs[i] = d;
  }
  const isModel = ctx === CTX_MODEL || (ctx === 0 && names.includes("base_score_logit"));
  const out = {};
  for (let i = 0; i < n; i++) {
    const k = names[i];
    const d1 = descs[i];
    const d2 = GET_OWN_DESC(v, k);
    if (!sameDescriptor(d1, d2)) throw new Error(NON_JSON); // an earlier getter must not replace, hide or delete a later key
    const x = readDescriptor(v, d1); // read via Reflect.apply on captured descriptor (never Proxy get or .call)
    let child = x;
    if (isLeaf(x)) {
      if (typeof x === "string") chargeText(x, used, lim, what);
    } else {
      const treeCap = ctx === CTX_TREE && TREE_KEYS.includes(k) ? MAX_TREE_NODES : k === "token_hashes_hex" ? MAX_ITEM_TOKENS : null;
      const childLabel = treeCap === null ? what : (ctx === CTX_TREE ? `tree.${k}` : "token_hashes_hex");
      child = isModel && k === "trees"
        ? snapContainer(x, depth + 1, used, lim, "model.trees", CTX_TREES, VERICULL_V5_MAX_TREES)
        : snapContainer(x, depth + 1, used, lim, childLabel, 0, treeCap);
    }
    DEFINE_PROP(out, k, { value: child, enumerable: true, writable: true, configurable: true }); // `__proto__` stays an own data property
  }
  return out;
}

// A synchronous deep copy of a JSON value, taken once before anything is validated, hashed or
// evaluated: every plain JSON array becomes a fresh array and every plain JSON object a fresh
// plain object (snapContainer). null, undefined (an omitted optional property; the validators
// refuse it where a value is required), booleans, numbers and strings are kept. Any other value
// (a non-plain object, an Array subclass, a sparse array, a function, a symbol, a BigInt) is
// refused: VC-R02. The copy is bounded while it is read: every value counts one node against
// `opts.maxNodes` and every key and string leaf charges its expanded UTF-8 byte length against
// `opts.maxTextBytes` (shared-reference DAGs and shared strings are counted per expanded
// occurrence), refusing oversized inputs before copying or serializing: VC-R02 / VERICULL_V5_E_LENGTH.
// Identical to `snapshot_json` in vericull/core_v5_sweep.py.
export function snapshotPlain(v, opts = {}) {
  if (!isPlainJsonObject(opts)) throw new Error("VC-R02 violation: snapshot limits must be an object");
  const lim = {
    maxNodes: opts.maxNodes ?? MAX_JSON_NODES,
    maxArrayLen: opts.maxArrayLen ?? MAX_JSON_ARRAY_LEN,
    maxObjectKeys: opts.maxObjectKeys ?? MAX_JSON_OBJECT_KEYS,
    maxTextBytes: opts.maxTextBytes ?? MAX_JSON_TEXT_BYTES,
  };
  if (Object.values(lim).some((cap) => !Number.isSafeInteger(cap) || cap < 1) || (opts.what !== undefined && typeof opts.what !== "string")) {
    throw new Error("VC-R02 violation: a snapshot limit must be a positive integer");
  }
  if (isLeaf(v)) {
    if (typeof v === "string") utf8LengthBounded(v, `${opts.what ?? "JSON value"} text byte length`, lim.maxTextBytes, 0);
    return v;
  }
  return snapContainer(v, 0, { nodes: 1, bytes: 0 }, lim, opts.what ?? "JSON value");
}

// snapshotPlain of a router model under the model's own bounds, each checked before anything it
// bounds is copied: at most 32 top-level keys, at most 256 trees, at most 32 elements in each of
// a tree's five arrays, at most 50000 JSON values and 4 MiB expanded text bytes in all. A value
// that is not an object is snapshotted as it is; modelParts refuses it. Identical to `snapshot_model`.
export function snapshotModel(model) {
  if (isLeaf(model)) {
    if (typeof model === "string") utf8LengthBounded(model, "model text byte length", MAX_MODEL_TEXT_BYTES, 0);
    return model;
  }
  const isObj = typeof model === "object" && !Array.isArray(model);
  return snapContainer(
    model, 0, { nodes: 1, bytes: 0 },
    { ...DEFAULT_LIMITS, maxNodes: 50000, maxTextBytes: MAX_MODEL_TEXT_BYTES },
    "model", isObj ? CTX_MODEL : 0, null, isObj ? 32 : null
  );
}

// snapshotPlain of a pattern catalog under the catalog's own bounds, each checked before
// anything it bounds is copied: at most 65536 items, at most 16 keys per item, at most 32
// token_hashes_hex elements, at most 2300000 JSON values and 64 MiB expanded text bytes in all.
// A value that is not an array is snapshotted as it is; catalogParts refuses it. Identical to `snapshot_catalog`.
export function snapshotCatalog(catalog) {
  if (isLeaf(catalog)) {
    if (typeof catalog === "string") utf8LengthBounded(catalog, "pattern_catalog text byte length", MAX_JSON_TEXT_BYTES, 0);
    return catalog;
  }
  const lim = Array.isArray(catalog) ? { ...DEFAULT_LIMITS, maxObjectKeys: 16 } : DEFAULT_LIMITS;
  return snapContainer(catalog, 0, { nodes: 1, bytes: 0 }, lim, "pattern_catalog");
}

// UTF-8 byte length of `text` in one pass that allocates nothing (an unpaired surrogate counts
// as the 3 bytes of U+FFFD that TextEncoder writes). Throws VERICULL_V5_E_LENGTH at the first
// code unit where `used` plus the length exceeds `cap`; the reported length is a lower bound.
function utf8LengthBounded(text, what, cap, used) {
  let bytes = used;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x80) bytes += 1;
    else if (c < 0x800) bytes += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      bytes += 4;
      i++;
    } else bytes += 3;
    if (bytes > cap) throw tooLong(`${what} (at least)`, bytes, cap);
  }
  return bytes - used;
}

// TextEncoder bytes of `text`, refused with VERICULL_V5_E_LENGTH when `used` plus their length
// exceeds `cap`. A text that could exceed the cap is measured first, so a refusal happens
// before anything is encoded. Identical to `encode_utf8_bounded` in vericull/core_v5_sweep.py.
export function encodeUtf8Bounded(text, what, cap = VERICULL_V5_MAX_HAYSTACK_LEN, used = 0) {
  if (typeof text !== "string" || !Number.isInteger(used) || used < 0) throw new Error(`VC-R02 violation: ${what} needs a string`);
  if (used + text.length > cap) throw tooLong(`${what} (at least)`, used + text.length, cap); // UTF-16 units <= UTF-8 bytes
  if (used + 4 * text.length > cap) utf8LengthBounded(text, what, cap, used);
  return enc.encode(text);
}

// ECMAScript trim() white space (WhiteSpace + LineTerminator), listed explicitly so the rule
// does not depend on a runtime's Unicode tables; and the code points that only Python strips.
const isJsWs = (c) => c === 0x20 || (c >= 0x09 && c <= 0x0d) || c === 0xa0 || c === 0x1680 || (c >= 0x2000 && c <= 0x200a)
  || c === 0x2028 || c === 0x2029 || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff;
const isPyOnlyWs = (c) => (c >= 0x1c && c <= 0x1f) || c === 0x85;
const asciiLower = (s) => s.replace(/[A-Z]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 32));
function trimBy(text, isWs) {
  let i = 0;
  let j = text.length;
  while (i < j && isWs(text.charCodeAt(i))) i++;
  while (j > i && isWs(text.charCodeAt(j - 1))) j--;
  return [i, j];
}

// The ABI 500 trim: ECMAScript white space is removed from both ends, then every leading and
// trailing U+001C..U+001F and U+0085 (white space to Python only) becomes "_". The result is
// empty under Python str.strip() exactly when it is empty under trim(), and exactly when it is "".
export function v5TrimText(text) {
  const [a, b] = trimBy(text, isJsWs);
  const t = text.slice(a, b);
  const [i, j] = trimBy(t, isPyOnlyWs);
  return "_".repeat(i) + t.slice(i, j) + "_".repeat(t.length - j);
}

// An explicit grammar: null when absent (undefined, null or a blank string), otherwise its
// code. A name is trimmed and lower-cased over ASCII only; a number must be an integer in 0..6
// (or 8 when `pythonOk`). A boolean, 7 (TEXT), a fraction, an unknown name, an array or an
// object is refused (VC-R02), never replaced by an inferred grammar. As `v5_explicit_lang`.
function explicitLang(val, what, pythonOk) {
  if (val === undefined || val === null) return null;
  if (typeof val === "string") {
    const [a, b] = trimBy(val, isJsWs);
    const name = asciiLower(val.slice(a, b));
    if (name === "") return null;
    if (pythonOk && PY_LANG_NAMES.includes(name)) return VERICULL_V5_LANG_PYTHON_HASH;
    if (SOURCE_LANG_NAMES.includes(name)) return inferLangCode("", name);
  } else if (typeof val === "number" && Number.isInteger(val) && ((val >= 0 && val <= 6) || (pythonOk && val === VERICULL_V5_LANG_PYTHON_HASH))) {
    return val + 0; // -0 is 0
  }
  throw new Error(`VC-R02 violation: invalid ${what}`);
}

// The canonical form of a text the feature extractor reads, one code point for one, at every
// position (interior and boundary): U+001C..U+001F and U+0085 (white space to Python only)
// become U+007F, which is neither white space nor an identifier character in either runtime;
// U+FEFF (white space to ECMAScript only) becomes a space; U+0130, U+0131, U+017F and U+212A
// (which case-fold onto ASCII i, s, k) become U+FFFD. Afterwards \s, strip/trim and
// case-insensitive ASCII matching agree between Python and ECMAScript on the text.
export function v5NormFeatureText(text) {
  if (typeof text !== "string") throw new Error("VC-R02 violation: a feature text must be a string");
  return text.replace(/[\x1c-\x1f\x85]/g, "\x7f").replace(/\ufeff/g, " ").replace(/[\u0130\u0131\u017f\u212a]/g, "\ufffd");
}

// The snapshot (snapshotPlain, at most 65536 JSON values and 4096 elements per array) of a
// record whose text fields have the types the feature extractor assumes: case_id, file_path,
// vuln_class, source_snippet and the telemetry texts are absent, null or strings (a number,
// boolean, array or object is refused, never stringified); telemetry, when present, is a plain
// object (null is refused); telemetry.severity, when the key is present, is a string (null is
// refused: only an omitted severity means "medium"). Identical to `v5_admit_record`.
export function admitRecord(raw) {
  const rec = snapshotPlain(raw, { maxNodes: 65536, maxArrayLen: 4096, maxTextBytes: MAX_JSON_TEXT_BYTES, what: "record" });
  if (!isPlainJsonObject(rec)) throw new Error("VC-R02 violation: record must be an object");
  const own = (obj, k) => (hasOwn(obj, k) ? obj[k] : undefined);
  for (const k of RECORD_TEXT_FIELDS) {
    const val = own(rec, k);
    if (val !== undefined && val !== null && typeof val !== "string") throw new Error(`VC-R02 violation: ${k} must be a string`);
  }
  const tel = own(rec, "telemetry");
  if (tel !== undefined) {
    if (!isPlainJsonObject(tel)) throw new Error("VC-R02 violation: telemetry must be an object");
    if (hasOwn(tel, "severity") && typeof tel.severity !== "string") throw new Error("VC-R02 violation: telemetry.severity must be a string");
    for (const k of FEATURE_TEXT_FIELDS) {
      const val = own(tel, k);
      if (val !== undefined && val !== null && typeof val !== "string") throw new Error(`VC-R02 violation: telemetry.${k} must be a string`);
    }
  }
  return rec;
}

// The 36 binary32 features of ABI 500: v5ExtractFeatures36 (verifier-core-v5-features.js, the
// linear-time ABI 500 extractor; the pinned ABI 402 extractFeatures36 is not called) over the
// admitted record, its snapshotted claims and the sweep result. Identical to `v5_features_36`
// in vericull/core_v5_sweep.py.
export function v5Features36(rec, claims, sw) {
  const feats = v5ExtractFeatures36(rec, claims, sw).map(f32c);
  if (feats.length !== 36) throw new Error(`VC-R02 / VERICULL_V5_E_INVALID: feature vector has ${feats.length} entries, not 36`);
  return feats;
}

// The token hashes of one catalog item as a Set of distinct unsigned 64-bit BigInts. Absent or
// null is none; otherwise an array of at most 32 elements. Nothing is reduced modulo 2^64,
// sliced or skipped. The element domain is the same here and in `_catalog_tokens`
// (vericull/core_v5_adjudicate.py):
// JSON wire rule: an element is a "0x" string of 1..16 ASCII hex digits (0..2^64-1) or a JSON
// integral number in 0..2^53-1 (0..9007199254740991; integral `1.0` included, because JSON.parse
// reads it as the number 1 and Python json.loads as the float 1.0). A value in 2^53..2^64-1 must
// be a "0x..." string, so no IEEE-754 JSON parser can lose precision.
// Direct API rule: the same domain. In JavaScript a "0x" string or a safe-integer number in
// 0..2^53-1 (never a BigInt, a boolean, a fraction, a negative or a number >= 2^53); in Python a
// "0x" string, or an int or finite integral float in 0..2^53-1 (never a bool, a fractional
// float, a negative or an int >= 2^53).
function catalogTokens(item, idx) {
  const raw = item.token_hashes_hex;
  if (raw === undefined || raw === null) return new Set();
  if (!Array.isArray(raw)) throw new Error(`VC-R02 violation: pattern_catalog[${idx}].token_hashes_hex must be a list`);
  if (raw.length > 32) throw tooLong(`pattern_catalog[${idx}].token_hashes_hex length`, raw.length, 32);
  const out = new Set();
  for (let k = 0; k < raw.length; k++) {
    const h = raw[k];
    if ((typeof h === "string" && U64_HEX.test(h)) || (typeof h === "number" && Number.isSafeInteger(h) && h >= 0)) out.add(BigInt(h));
    else {
      throw new Error(`VC-R02 violation: pattern_catalog[${idx}].token_hashes_hex[${k}] must be an unsigned 64-bit integer `
        + "(a 0x string of 1..16 hex digits, or an integer up to 2^53-1)");
    }
  }
  return out;
}

// The UTF-8 byte length (1..63) of every claim needle of a snapshotted record, measured
// (utf8LengthBounded, which allocates nothing) before any needle or text is encoded: at most 32
// claims, each a plain object whose needle is a string of at most 63 UTF-16 units (at most 189
// bytes, so the measurement itself never refuses). Identical to `_needle_lengths`.
function needleLengths(rawClaims) {
  if (!Array.isArray(rawClaims)) throw new Error("VC-R01 violation: claims must be a list");
  if (rawClaims.length > VERICULL_MAX_CLAIMS) throw new Error(`VC-R01 violation: claims length ${rawClaims.length} exceeds ${VERICULL_MAX_CLAIMS}`);
  return rawClaims.map((cl, i) => {
    if (!isPlainJsonObject(cl)) throw new Error(`VC-R01 violation: claim[${i}] must be an object`);
    const needle = hasOwn(cl, "needle") ? cl.needle : undefined;
    const nlen = typeof needle === "string" && needle.length <= 63 ? utf8LengthBounded(needle, `claim[${i}] needle`, 252, 0) : 0;
    if (nlen === 0 || nlen > 63) throw new Error(`VC-R01 violation: claim[${i}] needle must be 1..63 UTF-8 bytes`);
    return nlen;
  });
}

// Fresh claim objects (what the sweep and the feature extractor read) of the snapshotted claims
// whose needle lengths `needleLengths` measured. Identical to `_snapshot_claims`.
function snapshotClaims(rawClaims) {
  return rawClaims.map((cl, i) => {
    const snap = {
      needle: cl.needle,
      span_start: requireNonNegInt(cl.span_start, `claim[${i}].span_start`, 0xffffffff),
      span_end: requireNonNegInt(cl.span_end, `claim[${i}].span_end`, 0xffffffff),
      must_be_absent: requireFlag(cl.must_be_absent, `claim[${i}].must_be_absent`),
    };
    if (i === 0 && cl.lang_hint !== undefined) snap.lang_hint = explicitLang(cl.lang_hint, "claim[0].lang_hint", false);
    return snap;
  });
}

// The query CWE id of ABI 500: the first `cwe-<ASCII digits>` (any case) as an unsigned 32-bit
// integer. A value above 0xFFFFFFFF is 0 (no CWE), never its residue modulo 2^32 (extractCweId
// of verifier-core.js applies `>>> 0` and is not used). Identical to `v5_query_cwe_id`.
export function v5QueryCweId(vulnClass) {
  const m = /cwe-([0-9]+)/i.exec(String(vulnClass ?? ""));
  const digits = m ? m[1].replace(/^0+/, "") : "";
  if (digits.length === 0 || digits.length > 10) return 0;
  const v = Number(digits); // at most 10 digits: exact in binary64
  return v <= VERICULL_V5_MAX_CWE_ID ? v : 0;
}

// A catalog `cwe_id`: absent is 0; present must be an integer in 0..0xFFFFFFFF.
function catalogCweId(item, idx) {
  if (!item || typeof item !== "object" || item.cwe_id === undefined) return 0;
  const v = item.cwe_id;
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > VERICULL_V5_MAX_CWE_ID) {
    throw new Error(`VC-R02 violation: pattern_catalog[${idx}].cwe_id must be an integer in 0..4294967295`);
  }
  return v;
}

// LIM-07: 1 iff attempts >= 4 and the 95% Wilson lower bound (z = 1.959964) is >= 1/2, decided
// as 2k > n and (2k-n)^2 >= ceil(3841458881296 * n / 10^12) in exact integers.
export function wilsonQuorumExact500(passes, attempts) {
  for (const v of [passes, attempts]) {
    if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new Error("VC-R02 violation: passes and attempts must be integers in 0..4294967295");
  }
  if (attempts > 100000 || passes > attempts) throw new Error("VC-R02 / VERICULL_V5_E_INVALID: attempts > 100000 or passes > attempts");
  if (attempts < 4) return 0;
  const twoK = 2n * BigInt(passes);
  const n = BigInt(attempts);
  if (twoK <= n) return 0;
  const d = twoK - n;
  return d * d >= (3841458881296n * n + 999999999999n) / 1000000000000n ? 1 : 0;
}

// LIM-08: exp(x) by the fixed binary64 sequence of vericull_v5_exp_f64_det (no Math.exp).
export function expF64Det500(x) {
  if (x !== x) return x;
  if (x <= -745.0) return 0.0;
  if (x >= 709.78) return Infinity;
  const kd = x * INV_LN2;
  const k = Math.trunc(kd + (kd >= 0.0 ? 0.5 : -0.5));
  const r = x - k * LN2_HI - k * LN2_LO;
  let p = 1.0;
  for (let i = 11; i >= 1; i--) p = 1.0 + (r / i) * p;
  const k1 = Math.trunc(k / 2);
  return p * pow2(k1) * pow2(k - k1);
}

// LIM-08: 1 / (1 + exp(-sum)) rounded once to binary32. A non-finite sum is refused (quiet NaN).
export function sigmoidDetF32500(sumF32) {
  const s = Math.fround(Number(sumF32));
  if (!Number.isFinite(Number(sumF32)) || !Number.isFinite(s)) return { prob: NaN, bits: 0x7fc00000 };
  const prob = s <= -88.0 ? 0.0 : s >= 88.0 ? 1.0 : Math.fround(1.0 / (1.0 + expF64Det500(-s)));
  return { prob, bits: f32Bits(prob) };
}

function frexp1(x0) {
  let x = x0;
  let adj = 0;
  let u = f64Bits(x);
  if (((u >> 52n) & 0x7ffn) === 0n) {
    x = x * 18014398509481984.0;
    adj = -54;
    u = f64Bits(x);
  }
  return [bitsF64((u & 0x000fffffffffffffn) | 0x3ff0000000000000n), Number((u >> 52n) & 0x7ffn) - 1023 + adj];
}

export function sqrtF64Det500(x) {
  if (x !== x) return x;
  if (x <= 0.0) return 0.0;
  if (!Number.isFinite(x)) return x;
  let [m, e] = frexp1(x);
  if (e & 1) {
    m = m * 2.0;
    e -= 1;
  }
  let s = 0.5 + 0.5 * m;
  for (let i = 0; i < 7; i++) s = 0.5 * (s + m / s);
  return s * pow2(Math.trunc(e / 2));
}

export function lnF64Det500(x) {
  if (x !== x) return x;
  if (x <= 0.0) return 0.0;
  if (!Number.isFinite(x)) return x;
  let [m, e] = frexp1(x);
  if (m > 1.41421356237309514547) {
    m = m * 0.5;
    e += 1;
  }
  const t = (m - 1.0) / (m + 1.0);
  const t2 = t * t;
  let s = 1.0 / 19.0;
  for (let d = 17; d >= 1; d -= 2) s = 1.0 / d + t2 * s;
  return e * LN2_HI + (2.0 * t * s + e * LN2_LO);
}

export function splitmix64500(zIn) {
  let z = (zIn + 0x9e3779b97f4a7c15n) & M64;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & M64;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & M64;
  return (z ^ (z >> 31n)) & M64;
}

// The ABI 500 byte classifier { inactivePrefix, literalPrefix, activeCodeText, lexStats,
// lexerAmbiguous } for a trusted grammar 0..8: the O(N) port of
// native/vericull_v5_lex.inc in verifier-core-v5-lex.js (not the ABI 402 lexer of verifier-core.js).
export function classifyV5Bytes(buf, lang) {
  if (!(buf instanceof Uint8Array) || !Number.isInteger(lang) || lang < 0 || lang > VERICULL_V5_LANG_PYTHON_HASH) {
    throw new Error("VC-R02 violation: classifyV5Bytes needs UTF-8 bytes and a grammar code 0..8");
  }
  return classifyV5BytesImpl(buf, lang);
}

// vc5_sweep_impl (native/vericull_v5_ac.inc): the lexically masked Aho-Corasick claim sweep over
// classifyV5Bytes. Only when the trusted `langMode` is AUTO may the first claim's `lang_hint`
// choose a source grammar (0..6, never TEXT or PYTHON_HASH). The result has the shape of
// sweepNeedlesAhoCorasick in verifier-core.js, which v5ExtractFeatures36 reads.
export function sweepNeedlesV5(sourceText, claims, langMode) {
  if (typeof sourceText !== "string" || !Array.isArray(claims)) throw new Error("VC-R01 violation: source text must be a string and claims a list");
  const n = claims.length;
  if (n > VERICULL_MAX_CLAIMS) throw new Error(`VC-R01 violation: claims length ${n} exceeds ${VERICULL_MAX_CLAIMS}`);
  const buf = encodeUtf8Bounded(sourceText, "source byte length"); // refused before the encoding is allocated
  const hlen = buf.length;
  let lang = langMode;
  if (n > 0 && claims[0] && typeof claims[0] === "object" && claims[0].lang_hint !== undefined) {
    // A malformed hint is refused under every trusted grammar; a valid one counts under AUTO only.
    const hint = explicitLang(claims[0].lang_hint, "claim[0].lang_hint", false);
    if (lang === VERICULL_LANG_AUTO && hint !== null) lang = hint;
  }
  const lexed = classifyV5Bytes(buf, lang);
  const { inactivePrefix, literalPrefix, activeCodeText, lexStats, doubtPrefix } = lexed;
  let lexerAmbiguous = lexed.lexerAmbiguous;
  const fnv = (h, v) => ((h ^ BigInt(v)) * 0x100000001b3n) & M64;
  const FNV_OFFSET = 0xcbf29ce484222325n;

  const newRow = () => new Int32Array(256).fill(-1);
  const nxt = [newRow()]; // goto function
  const fail = [0];
  const link = [0]; // nearest proper suffix state that ends a needle (0 = none)
  const outs = [[]]; // claims whose needle ends in this state
  const meta = []; // { nlen, absent, start, end, invalid }
  for (let c = 0; c < n; c++) {
    const cl = claims[c];
    if (!cl || typeof cl !== "object") throw new Error(`VC-R01 violation: claim[${c}] must be an object`);
    const needle = cl.needle; // read once; more than 63 UTF-16 units is more than 63 bytes, so it is not encoded
    const nb = typeof needle === "string" && needle.length <= 63 ? enc.encode(needle) : new Uint8Array(0);
    if (nb.length === 0 || nb.length > 63) throw new Error(`VC-R01 violation: claim[${c}] needle must be 1..63 UTF-8 bytes`);
    const absent = requireFlag(cl.must_be_absent, `claim[${c}].must_be_absent`);
    const start = requireNonNegInt(cl.span_start, `claim[${c}].span_start`, 0xffffffff);
    const rawEnd = requireNonNegInt(cl.span_end, `claim[${c}].span_end`, 0xffffffff);
    const end = rawEnd === 0 || rawEnd > hlen ? hlen : rawEnd;
    meta.push({ nlen: nb.length, absent, start, end, invalid: start > end });
    if (start > end) continue; // an invalid span never enters the automaton
    let cur = 0;
    for (const b of nb) {
      if (nxt[cur][b] === -1) {
        nxt[cur][b] = nxt.length;
        nxt.push(newRow());
        fail.push(0);
        link.push(0);
        outs.push([]);
      }
      cur = nxt[cur][b];
    }
    outs[cur].push(c);
  }
  const queue = [];
  for (let b = 0; b < 256; b++) {
    if (nxt[0][b] !== -1) queue.push(nxt[0][b]);
    else nxt[0][b] = 0;
  }
  for (let head = 0; head < queue.length; head++) {
    const u = queue[head];
    for (let b = 0; b < 256; b++) {
      const v = nxt[u][b];
      if (v !== -1) {
        fail[v] = nxt[fail[u]][b];
        link[v] = outs[fail[v]].length > 0 ? fail[v] : link[fail[v]];
        queue.push(v);
      } else nxt[u][b] = nxt[fail[u]][b];
    }
  }

  const first = new Int32Array(n).fill(-1);
  const shadow = new Int32Array(n).fill(-1);
  const doubtHit = new Uint8Array(n);
  let state = 0;
  for (let pos = 0; pos < hlen; pos++) {
    state = nxt[state][buf[pos]];
    for (let hit = state; hit !== 0; hit = link[hit]) {
      for (const c of outs[hit]) {
        const { nlen, absent, start, end } = meta[c];
        const m0 = pos + 1 - nlen;
        const m1 = pos + 1;
        if (m0 < start || m1 > end) continue;
        // A positive claim does not anchor on a match that lies entirely inside literal bytes.
        // An absence claim still fails on it.
        const live = inactivePrefix[m1] === inactivePrefix[m0] && !(absent === 0 && literalPrefix[m1] - literalPrefix[m0] === nlen);
        // A match that touches bytes in doubt decides nothing: it is no active match, and the claim is held.
        const inDoubt = doubtPrefix[m1] !== doubtPrefix[m0];
        if (inDoubt) doubtHit[c] = 1;
        if (live && !inDoubt) {
          if (first[c] === -1) first[c] = m0;
        } else if (!live && shadow[c] === -1) shadow[c] = m0;
      }
    }
  }

  // A claim with no active match outside doubt and a match that touches doubt cannot be decided in either
  // polarity: the buffer is reported as lexically ambiguous and every claim is held.
  for (let c = 0; c < n; c++) if (!meta[c].invalid && first[c] < 0 && doubtHit[c] === 1) lexerAmbiguous = true;
  let digest = FNV_OFFSET;
  let passedCount = 0;
  let failedIndex = -1;
  const claimResults = [];
  for (let c = 0; c < n; c++) {
    const { nlen, absent, start, end, invalid } = meta[c];
    const firstOff = invalid ? -1 : first[c];
    const shadOff = invalid ? -1 : shadow[c];
    // An invalid span or a lexically ambiguous buffer satisfies no claim of either polarity.
    const satisfied = !invalid && !lexerAmbiguous && (firstOff >= 0) !== (absent === 1);
    for (const word of [c, firstOff >>> 0, shadOff >>> 0, satisfied ? 0xa5 : 0x5a]) digest = fnv(digest, word);
    if (satisfied) passedCount++;
    else if (failedIndex === -1) failedIndex = c;
    claimResults.push({
      index: c, needle: claims[c].needle, must_be_absent: absent, span_start: start, span_end: end, matched_offset: firstOff,
      comment_shadow_offset: shadOff, satisfied, span_invalid: invalid, needle_len: nlen, ...(lexerAmbiguous ? { lexer_ambiguous: true } : {}),
    });
  }
  if (n === 0) { // zero claims: an unanchored finding fails closed at index 0
    digest = fnv(fnv(FNV_OFFSET, 0), 0x5a);
    failedIndex = 0;
  }
  return {
    passedCount, failedIndex, matchedOffsets: claimResults.map((cr) => cr.matched_offset),
    commentShadowOffsets: claimResults.map((cr) => cr.comment_shadow_offset), sweepDigestBigInt: digest,
    sweepDigestHex: "0x" + digest.toString(16).padStart(16, "0"), haystackByteLength: hlen, lexStats, activeCodeText, claimResults,
    claim_satisfied: claimResults.map((cr) => cr.satisfied), claim_span_invalid: claimResults.map((cr) => cr.span_invalid),
    lexerAmbiguous,
  };
}

// Trusted grammar for a record. An explicit `language` is validated (explicitLang: 0..6, 8 or a
// known name; anything else is VC-R02) and wins. Only when it is absent, null or blank is the
// grammar inferred from file_path, trimmed by the ABI 500 rule and lower-cased over ASCII: 8
// for .py/.pyi, otherwise the ABI 402 inference (0..6). Identical to `v5_lang_mode`.
export function v5LangMode(rec) {
  const lang = explicitLang(rec.language, "language", true);
  if (lang !== null) return lang;
  const path = asciiLower(v5TrimText(optText(rec.file_path, "file_path")));
  if (path.endsWith(".py") || path.endsWith(".pyi")) return VERICULL_V5_LANG_PYTHON_HASH;
  return inferLangCode(path, null);
}

// vericull_v5_pattern_recall_ex: binary32 scoring with the deterministic ln and sqrt, in
// O(|query tokens| + sum of pattern token counts). `sets` are the validated token sets of
// catalogTokens. The distinct query token hashes are indexed by their first-seen position; pass
// 1 counts, per query token, the patterns that hold it (document frequency); pass 2 scores each
// pattern over its matching query tokens in ascending query position, which is the order, and so
// the binary32 sum, of the per-pattern query scan. Identical to `_recall`.
function recallV5(query, cwe, sets, validated, cwes) {
  const q = tokenizeIdentifierHashes(query).map((h) => BigInt(h));
  const qPos = new Map(q.map((qh, qi) => [qh, qi]));
  if (qPos.size !== q.length) throw new Error("VC-R02 / VERICULL_V5_E_INVALID: the recall query token hashes are not distinct");
  const qDf = new Uint32Array(q.length);
  const matched = [];
  for (let i = 0; i < sets.length; i++) {
    const hits = []; // at most 32
    for (const t of sets[i]) {
      const qi = qPos.get(t);
      if (qi !== undefined) hits.push(qi);
    }
    if (hits.length === 0) continue;
    hits.sort((a, b) => a - b);
    for (const qi of hits) qDf[qi]++;
    matched.push([i, hits]);
  }
  const prior = [0.0, 0.08, 0.16, 0.24].map(Math.fround);
  const m1 = Math.fround(sets.length + 1);
  const qIdf = Float32Array.from(qDf, (df) => (df > 0 ? Math.fround(1.0 + Math.fround(lnF64Det500(Math.fround(m1 / Math.fround(df + 1))))) : 0.0));
  let best = [-1.0, -1, 0];
  for (const [i, hits] of matched) {
    const overlap = hits.length;
    let idfSum = 0.0;
    for (const qi of hits) idfSum = Math.fround(idfSum + qIdf[qi]);
    const [scope, tc] = validated[i];
    const norm = Math.fround(sqrtF64Det500(Math.fround(tc + 2)));
    const boost = cwe !== 0 && cwes[i] === cwe ? Math.fround(0.15) : 0.0;
    const score = Math.fround(Math.fround(Math.fround(idfSum / norm) + prior[scope]) + boost);
    if (score > best[0]) best = [score, i, overlap];
  }
  return best[1] >= 0 ? best : [0.0, -1, 0];
}

// The binary32 base_score_logit of a snapshotted router model after the whole model is
// admitted: a plain object, a finite numeric base_score_logit inside binary32, at most 256 trees
// that pass validateGbdtTrees for 36 features, each a plain object of five equally long arrays
// (1..32 nodes; every stored si, lc and rc value, leaf nodes included, an integer in the int32_t
// range of vericull_v5_tree_t; sc, bw numbers; num_nodes, when present, the node count).
// Identical to `_model_parts`.
function modelParts(model) {
  if (!isPlainJsonObject(model) || !Array.isArray(model.trees)) throw new Error("VC-R02 violation: model must be an object and model.trees a list");
  const trees = model.trees;
  if (trees.length > VERICULL_V5_MAX_TREES) throw tooLong("model.trees length", trees.length, VERICULL_V5_MAX_TREES);
  if (typeof model.base_score_logit !== "number" || !Number.isFinite(model.base_score_logit)) {
    throw new Error("VC-R02 violation: base_score_logit must be a finite number"); // null, "" and booleans never coerce to 0
  }
  const base = f32c(model.base_score_logit);
  validateGbdtTrees(trees, 36);
  trees.forEach((tree, t) => {
    if (!isPlainJsonObject(tree) || TREE_KEYS.some((k) => !Array.isArray(tree[k]))) {
      throw new Error(`VC-R02 violation: model.trees[${t}] must be an object with si, sc, lc, rc and bw lists`);
    }
    const nn = tree.lc.length;
    if (nn < 1 || nn > MAX_TREE_NODES || TREE_KEYS.some((k) => tree[k].length !== nn)) {
      throw new Error(`VC-R02 violation: model.trees[${t}] must have 1..${MAX_TREE_NODES} nodes in five lists of one length`);
    }
    if (![...tree.si, ...tree.lc, ...tree.rc].every((x) => Number.isInteger(x) && x >= -0x80000000 && x <= 0x7fffffff)) {
      throw new Error(`VC-R02 violation: model.trees[${t}].si/lc/rc must hold 32-bit signed integers`);
    }
    if (hasOwn(tree, "num_nodes") && (!Number.isInteger(tree.num_nodes) || tree.num_nodes !== nn)) {
      throw new Error(`VC-R02 violation: model.trees[${t}].num_nodes must be its node count ${nn}`);
    }
    for (const k of ["sc", "bw"]) {
      if (!tree[k].every((x) => typeof x === "number")) throw new Error(`VC-R02 violation: model.trees[${t}].${k}[] must be a number`);
    }
  });
  return base;
}

// The admitted parts of a snapshotted pattern catalog: at most 65536 plain objects that pass
// validatePatternCatalog, with cwe_id in the unsigned 32-bit domain and token_hashes_hex in the
// domain documented at catalogTokens. Identical to `_catalog_parts`.
function catalogParts(catalog) {
  if (!Array.isArray(catalog)) throw new Error("VC-R02 violation: pattern_catalog must be a list");
  if (catalog.length > VERICULL_V5_MAX_CATALOG_ITEMS) throw tooLong("pattern_catalog length", catalog.length, VERICULL_V5_MAX_CATALOG_ITEMS);
  const cwes = catalog.map(catalogCweId);
  const validated = validatePatternCatalog(catalog);
  const tokenSets = catalog.map((item, i) => {
    if (!isPlainJsonObject(item)) throw new Error(`VC-R02 violation: pattern_catalog[${i}] must be an object`);
    const [scope, tokenCount] = validated[i];
    if (!Number.isInteger(scope) || !Number.isInteger(tokenCount) || scope < 0 || scope > 3 || tokenCount < 0) {
      throw new Error(`VC-R02 violation: pattern_catalog[${i}] scope must be 0..3 and token_count a non-negative integer`);
    }
    return catalogTokens(item, i);
  });
  return { cwes, validated, tokenSets };
}

// Refuses (VC-R02) a router model or pattern catalog that ABI 500 adjudication would refuse.
// Called before a suite receipt hashes or signs them. Identical to `validate_v5_trust_artifacts`.
export function validateV5TrustArtifacts(routerModel, patternCatalog) {
  modelParts(snapshotModel(routerModel));
  catalogParts(snapshotCatalog(patternCatalog));
}

const ADJUDICATE_OPTS = ["modelSha256", "catalogSha256", "witnessDigestSha256", "hasSignedExecWitness", "requireSignedWitness", "langMode"];

// ABI 500 adjudication, gate for gate and bit for bit vericull_v5_adjudicate_500. `opts`:
// { modelSha256, catalogSha256, witnessDigestSha256?, hasSignedExecWitness?, requireSignedWitness?, langMode? }.
// The record, model, catalog and options are snapshotted once, under their size bounds
// (admitRecord, snapshotModel, snapshotCatalog, snapshotPlain) and never read from the caller
// again; a non-JSON object or unknown option key is refused.
// Single-enumeration allowlisted object snapshot shared by adjudicateV5, receipt issuers and
// verifiers: calls Reflect.ownKeys(v) ONCE (rejecting symbols from the same list), enforces
// root key-count, key-text budgets, descriptor checks and allowlists BEFORE invoking any getter,
// then charges ordinary child values against the shared whole-object `{ nodes, bytes }` budget
// as each value is read via Reflect.apply on the captured descriptor (never Proxy get or .call).
export function snapshotKeyedObject(v, cfg) {
  const {
    what, allowed, forbidden = [], forbiddenError = "", unknownPrefix = `${what} carries unknown field(s)`,
    maxObjectKeys = 32, maxTextBytes = 16384, maxNodes = 1024, maxArrayLen = 64, mapValue = null,
  } = cfg;
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new Error(`VC-R02 violation: ${what} must be an object`);
  const proto = GET_PROTO(v);
  if (proto !== Object.prototype && proto !== null) throw new Error(`VC-R02 violation: ${what} must be an object`);
  const rawKeys = REFLECT_OWN_KEYS(v);
  if (rawKeys.some((k) => typeof k === "symbol")) throw new Error(NON_JSON);
  const names = rawKeys;
  if (names.length > maxObjectKeys) throw tooLong(`${what} key count`, names.length, maxObjectKeys);
  const used = { nodes: 1 + names.length, bytes: 0 };
  const lim = { maxNodes, maxArrayLen, maxObjectKeys, maxTextBytes };
  if (used.nodes > lim.maxNodes) throw tooLong("JSON node count", used.nodes, lim.maxNodes);
  const descs = new Array(names.length);
  for (let i = 0; i < names.length; i++) {
    const k = names[i];
    chargeText(k, used, lim, what);
    const d = GET_OWN_DESC(v, k);
    if (!d || d.enumerable !== true) {
      throw new Error(`VC-R02 violation: ${what} carries non-enumerable own property ${JSON.stringify(shortKey(k))}`);
    }
    descs[i] = d;
  }
  for (const k of names) {
    if (forbidden.includes(k)) throw new Error(forbiddenError);
  }
  const unknown = names.filter((k) => !allowed.includes(k));
  if (unknown.length) {
    const shown = unknown.slice(0, 4).map(shortKey);
    const tail = unknown.length > 4 ? ` (+${unknown.length - 4} more)` : "";
    throw new Error(`VC-R02 violation: ${unknownPrefix} ${JSON.stringify(shown)}${tail}`);
  }
  const snapDefault = (x) => {
    if (isLeaf(x)) {
      if (typeof x === "string") chargeText(x, used, lim, what);
      return x;
    }
    return snapContainer(x, 1, used, lim, what);
  };
  const snap = {};
  for (let i = 0; i < names.length; i++) {
    const k = names[i];
    const d1 = descs[i];
    const d2 = GET_OWN_DESC(v, k);
    if (!sameDescriptor(d1, d2)) {
      throw new Error(`VC-R02 violation: ${what} mutated property ${JSON.stringify(shortKey(k))} during snapshot`);
    }
    const x = readDescriptor(v, d1); // read via Reflect.apply on captured descriptor (never Proxy get or .call)
    const val = mapValue ? mapValue(k, x, snapDefault) : snapDefault(x);
    DEFINE_PROP(snap, k, { value: val, enumerable: true, writable: true, configurable: true });
  }
  return snap;
}

export function adjudicateV5(recIn, modelIn, catalogIn, opts) {
  const o = opts === undefined ? {} : snapshotKeyedObject(opts, {
    what: "opts", allowed: ADJUDICATE_OPTS, unknownPrefix: "adjudicateV5 opts carries unknown field(s)",
    maxObjectKeys: 32, maxTextBytes: 16384, maxNodes: 1024, maxArrayLen: 64,
  });
  // Default only omitted (undefined) witness-policy options: explicit null is refused as VC-R02, matching Python.
  const witness = o.witnessDigestSha256 === undefined ? "0".repeat(64) : o.witnessDigestSha256;
  const hasW = o.hasSignedExecWitness === undefined ? 0 : o.hasSignedExecWitness;
  const require = o.requireSignedWitness === undefined ? false : o.requireSignedWitness;
  const rec = admitRecord(recIn);
  const routerModel = snapshotModel(modelIn);
  const patternCatalog = snapshotCatalog(catalogIn);
  if (!isPlainJsonObject(routerModel) || !Array.isArray(routerModel.trees) || !Array.isArray(patternCatalog)) throw new Error("VC-R02 violation: model.trees and catalog must be lists");
  for (const [name, hx] of [["model_sha256", o.modelSha256], ["catalog_sha256", o.catalogSha256], ["witness_digest_sha256", witness]]) {
    if (typeof hx !== "string" || !HEX64.test(hx)) throw new Error(`VC-R02 violation: ${name} must be 64 lowercase hex characters`);
  }
  if (typeof hasW !== "number" || !Number.isInteger(hasW) || (hasW !== 0 && hasW !== 1) || typeof require !== "boolean") {
    throw new Error("VC-R02 violation: has_signed_exec_witness must be 0 or 1 and require_signed_witness a boolean");
  }
  const hasWInt = hasW + 0; // -0 is 0
  if ((witness === "0".repeat(64)) !== (hasWInt === 0)) throw new Error("VC-R02 / VERICULL_V5_E_INVALID: witness digest must be all zero exactly when no signed witness was verified");
  // ABI 500 limits, checked before anything is encoded, allocated, scored or marshalled.
  if (routerModel.trees.length > VERICULL_V5_MAX_TREES) throw tooLong("model.trees length", routerModel.trees.length, VERICULL_V5_MAX_TREES);
  if (patternCatalog.length > VERICULL_V5_MAX_CATALOG_ITEMS) throw tooLong("pattern_catalog length", patternCatalog.length, VERICULL_V5_MAX_CATALOG_ITEMS);
  const cap = VERICULL_V5_MAX_HAYSTACK_LEN;
  const [fp, vc, src] = ["file_path", "vuln_class", "source_snippet"].map((k) => rec[k] ?? ""); // strings: admitRecord
  // The recall query is "fp vc src needle needle ...". Each piece is measured against what is
  // left of the 64 MiB cap, without allocating, before the query text is concatenated or any
  // needle is encoded.
  let used = 0;
  for (const text of [fp, vc, src]) used += utf8LengthBounded(text, "recall query byte length", cap, used) + 1;
  const rawClaims = rec.claims ?? [];
  const needleLens = needleLengths(rawClaims); // measured, not encoded
  used += needleLens.reduce((a, b) => a + b, 0) + Math.max(needleLens.length - 1, 0);
  if (used > cap) throw tooLong("recall query byte length", used, cap);
  const claims = snapshotClaims(rawClaims);
  const recLang = v5LangMode(rec); // record.language is validated even when langMode overrides it
  let lang = o.langMode ?? recLang;
  if (typeof lang !== "number" || !Number.isInteger(lang)) throw new Error("VC-R02 violation: lang_mode must be an integer");
  lang = lang < 0 || lang > 8 ? 0 : lang + 0;
  const query = `${fp} ${vc} ${src} ` + claims.map((c) => c.needle).join(" ");
  const sw = sweepNeedlesV5(src, claims, lang);
  const feats = v5Features36(rec, claims, sw);
  const base = modelParts(routerModel);
  const { cwes, validated, tokenSets } = catalogParts(patternCatalog);
  const passes = requireNonNegInt(rec.repro_passes, "repro_passes", 100000);
  const attempts = requireNonNegInt(rec.repro_attempts, "repro_attempts", 100000);
  if (passes > attempts) throw new Error("VC-R02 violation: repro_passes cannot exceed repro_attempts");
  const [s3, s4] = ["s3_passes", "s4_passes"].map((k) => (rec[k] === undefined || rec[k] === null ? null : requireNonNegInt(rec[k], k, 100000)));
  if ((s3 !== null && s3 > passes) || (s4 !== null && s4 > passes) || (s3 !== null && s4 !== null && s4 > s3)) throw new Error("VC-R02 violation: stage passes must satisfy s4 <= s3 <= repro_passes");
  const hasInv = requireFlag(rec.has_static_invariant ?? rec.has_bounded_check, "has_static_invariant");
  const mask = requireNonNegInt(rec.stage_mask ?? rec.canary_mask, "stage_mask", 0xffff) & 0x1f;
  const flags = require ? VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS : 0;

  let acc = base;
  for (const tree of routerModel.trees) {
    let node = 0;
    while (tree.lc[node] !== -1 || tree.rc[node] !== -1) node = feats[tree.si[node]] < f32c(tree.sc[node]) ? tree.lc[node] : tree.rc[node];
    acc = f32c(acc + f32c(tree.bw[node]));
  }
  const { prob, bits: probBits } = sigmoidDetF32500(acc);
  const action = prob >= Math.fround(0.7) ? 2 : prob >= Math.fround(0.3) ? 1 : 0;
  const pat = recallV5(query, v5QueryCweId(vc), tokenSets, validated, cwes);
  const ci = computeWilsonCi95Raw(passes, attempts);
  const witnessOk = flags === 0 || hasWInt === 1;
  const quorum = witnessOk && wilsonQuorumExact500(passes, attempts) === 1;
  const s3q = witnessOk && s3 !== null && wilsonQuorumExact500(s3, attempts) === 1;
  const s4q = witnessOk && s4 !== null && wilsonQuorumExact500(s4, attempts) === 1;
  const crs = sw.claimResults;
  const n = claims.length;
  const anchor = crs.some((cr) => cr.must_be_absent === 0 && cr.needle_len > 0 && cr.matched_offset >= 0);
  let stage;
  if (!witnessOk) stage = mask & 1 ? 0 : -1;
  else if (mask & 16 && s4q && anchor) stage = 4;
  else if (mask & 8 && s3q && anchor) stage = 3;
  else if (mask & 4 || (mask & 24 && passes > 0)) stage = 2;
  else stage = mask & 2 ? 1 : mask & 1 ? 0 : -1;
  const effQ = mask & 16 ? s4q : mask & 8 ? s3q : quorum;
  const amb = Boolean(sw.lexerAmbiguous);
  const live = crs.filter((cr) => !cr.span_invalid);
  const polarity = live.some((cr) => cr.must_be_absent === 0) && live.some((cr) => cr.must_be_absent !== 0 && cr.span_end - cr.span_start >= cr.needle_len);
  let verdict = 1;
  if (n === 0 || (!amb && (sw.failedIndex !== -1 || sw.passedCount < n))) [verdict, stage] = [0, -1];
  else if (amb) stage = -1;
  else if (stage === 4) verdict = 4;
  else if (passes > 0 && stage >= 1) verdict = 3;
  else if (hasInv !== 0 && polarity) verdict = 2;

  const pair = (lo, hi) => BigInt(lo >>> 0) | (BigInt(hi >>> 0) << 32n);
  const bitsWord = (s3 !== null ? 1 : 0) | ((s4 !== null ? 1 : 0) << 1) | (hasInv << 2) | ((s3q ? 1 : 0) << 3) | ((s4q ? 1 : 0) << 4) | ((amb ? 1 : 0) << 5) | (hasWInt << 6);
  let seal = splitmix64500(sw.sweepDigestBigInt ^ 0x564356442d353030n);
  for (const w of [pair(500, flags), pair(verdict, action), pair(stage, effQ ? 1 : 0), pair(passes, attempts), pair(probBits, pat[1]), pair(s3 ?? 0, s4 ?? 0), pair(mask, bitsWord), pair(sw.passedCount, n)]) seal = splitmix64500(seal ^ w);
  for (const hx of [o.modelSha256, o.catalogSha256, witness]) {
    for (let w = 0; w < 4; w++) seal = splitmix64500(seal ^ BigInt("0x" + hx.slice(16 * w, 16 * w + 16).match(/../g).reverse().join("")));
  }
  const hex64 = (v) => "0x" + v.toString(16).padStart(16, "0");
  return {
    abi_version: 500, verdict_state: verdict, verdict_code: VERDICT_CODES[verdict], router_action: action,
    highest_stage: stage, claims_total: n, claims_passed: sw.passedCount, failed_claim_index: sw.failedIndex,
    repro_quorum_met: effQ ? 1 : 0, s3_quorum_met: s3q ? 1 : 0, s4_quorum_met: s4q ? 1 : 0, lexer_ambiguous: amb ? 1 : 0,
    has_signed_exec_witness: hasWInt, matched_offsets: Array.from(sw.matchedOffsets), comment_shadow_offsets: Array.from(sw.commentShadowOffsets),
    best_pattern_index: pat[1], best_pattern_overlap: pat[2], top_pattern_score_bits: f32Bits(pat[0]),
    tp_probability_bits: probBits, wilson_ci95_lower_bits: f32Bits(ci[0]), wilson_ci95_upper_bits: f32Bits(ci[1]),
    sweep_digest_hex: hex64(sw.sweepDigestBigInt), model_sha256: o.modelSha256, catalog_sha256: o.catalogSha256,
    witness_digest_sha256: witness, flags, lang_mode: lang, provenance_seal_hash: hex64(seal),
  };
}
