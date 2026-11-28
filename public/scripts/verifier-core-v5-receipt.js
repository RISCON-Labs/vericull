// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// vericull.receipt.v5 and vericull.suite-receipt.v5 (LIM-04). The Ed25519 signature (WebCrypto)
// is taken directly over the UTF-8 bytes of the RFC 8785 (JCS) canonical payload, which holds
// abi_version 500, the request digest and the model, catalog, native-source and witness digests
// next to the verdict report. Identical to vericull/core_v5_receipt.py.
import {
  SUITE_SERVICES, bytesToHex, canonicalJsonValue, modelTreesSha256, patternCatalogSha256, sha256Hex, suiteInputSha256,
  verifyEd25519Hex,
} from "./verifier-core.js";
import {
  adjudicateV5, admitRecord, isPlainJsonObject, snapshotCatalog, snapshotKeyedObject, snapshotModel, snapshotPlain,
  validateV5TrustArtifacts,
} from "./verifier-core-v5.js";
import { runAuditGateV5 } from "./verifier-core-v5-audit.js";

export const RECEIPT_V5_SCHEMA = "vericull.receipt.v5";
export const SUITE_RECEIPT_V5_SCHEMA = "vericull.suite-receipt.v5";
export const V5_INPUT_DOMAIN = "VERICULL-V5-INPUT\n";
// Digest of the nine files of V5_NATIVE_SOURCE_FILES (include/vericull_core_v5.h,
// native/vericull_core_v5.c and the seven native/vericull_v5_*.inc) by the formula of
// `v5_native_source_sha256` in vericull/core_v5.py; equal to `native_v5_source_sha256` of
// vericull/v5_source_manifest.json. A runtime without the source tree (browser, Worker) binds
// this pinned value; the cross-runtime check recomputes it.
export const NATIVE_V5_SOURCE_SHA256 = "814a869b584c5d7b4a45a7df605574e2aedd60611d4c68c6068a2dd57d5ebd61";

const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const DIGESTS = ["input_sha256", "model_sha256", "catalog_sha256", "native_v5_source_sha256", "witness_digest_sha256"];
const PAYLOAD = ["schema", "abi_version", ...DIGESTS, "has_signed_exec_witness", "verdict_report"];
const SUITE_PAYLOAD = ["schema", "abi_version", "service", "input_sha256", "model_sha256", "catalog_sha256", "result"];
const SIG = ["signer_pubkey_hex", "ed25519_signature_hex"];
const enc = new TextEncoder();

// SHA-256 over "VERICULL-V5-INPUT\n" + JCS({lang_mode, record, require_signed_witness}).
export async function v5InputSha256(record, requireSignedWitness, langMode) {
  return sha256Hex(
    V5_INPUT_DOMAIN + canonicalJsonValue({ lang_mode: langMode, record, require_signed_witness: requireSignedWitness })
  );
}

// The signed message: JCS of exactly the payload fields (no signature fields).
export function buildV5ReceiptCanonicalMessage(doc, fields = PAYLOAD) {
  const payload = {};
  for (const k of fields) payload[k] = doc[k];
  return canonicalJsonValue(payload);
}

async function signV5(doc, fields, privateKey, pubHex) {
  const pub = String(pubHex || "").toLowerCase();
  if (!HEX64.test(pub)) throw new Error("signer public key must be 64 hex characters");
  const msg = buildV5ReceiptCanonicalMessage(doc, fields);
  const sig = bytesToHex(new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, enc.encode(msg))));
  // The private key must belong to the declared signer: a receipt nobody can verify is never returned.
  if (!(await verifyEd25519Hex(pub, msg, sig))) throw new Error("signer public key does not belong to the signing key");
  return { ...doc, signer_pubkey_hex: pub, ed25519_signature_hex: sig };
}

// The digest a receipt binds is always the one computed here from the object that was evaluated.
// A caller-supplied pin is only ever compared with it: a different pin is refused (VC-R02), so no
// receipt carries a digest this module did not compute. Identical to `_bound_digest` in Python.
function boundDigest(name, computed, pin) {
  if (typeof computed !== "string" || !HEX64.test(computed)) throw new Error(`${name} must be 64 lowercase hex characters`);
  if (pin !== undefined && pin !== null) {
    // A pin is a 64-hex string or it is refused: nothing else is ever compared with a digest.
    if (typeof pin !== "string" || !HEX64.test(pin)) throw new Error(`VC-R02 violation: issuer pin ${name} must be 64 lowercase hex characters`);
    if (pin !== computed) {
      throw new Error(`VC-R02 violation: issuer pin ${name} (${pin}) does not equal the digest computed here (${computed})`);
    }
  }
  return computed;
}

const SUITE_NO_NATIVE = "VC-R02 violation: vericull.suite-receipt.v5 does not bind native_v5_source_sha256";
const RECEIPT_ARGS = [
  "record", "routerModel", "patternCatalog", "modelSha256", "catalogSha256", "witnessDigestSha256", "hasSignedExecWitness",
  "requireSignedWitness", "langMode", "nativeV5SourceSha256",
];
const SUITE_TRUST = ["routerModel", "patternCatalog", "modelSha256", "catalogSha256"];
const SUITE_PINS = ["modelSha256", "catalogSha256"];
const RECEIPT_PINS = ["modelSha256", "catalogSha256", "nativeV5SourceSha256"];
const NATIVE_PIN = "nativeV5SourceSha256";
const hasOwn = (obj, k) => Object.prototype.hasOwnProperty.call(obj, k);

// Every caller-owned value is read once, synchronously, through snapshotPlain of
// verifier-core-v5.js (fresh arrays and plain objects, a getter runs once, a non-JSON object is
// refused), before the first `await` of an issuer and at the first line of a verifier. Nothing
// the caller holds can change what is hashed, evaluated, checked or verified afterwards.

// Single-enumeration descriptor check + snapshot of a caller's options object (`args` / `trust`):
// delegates to snapshotKeyedObject so Reflect.ownKeys(v) runs ONCE, root key-count/key-text
// budgets, descriptors and allowlists are enforced BEFORE invoking any getter, and child value
// budgets are charged as each value is read (`record`/`routerModel`/`patternCatalog` use their
// own admission bounds; ordinary fields share the root budget).
function snapshotOptions(v, what, allowed, forbidden = []) {
  return snapshotKeyedObject(v, {
    what, allowed, forbidden, forbiddenError: SUITE_NO_NATIVE,
    maxObjectKeys: 32, maxTextBytes: 16384, maxNodes: 1024, maxArrayLen: 64,
    mapValue: (k, x, snapDefault) => (k === "record" ? admitRecord(x)
      : k === "routerModel" ? snapshotModel(x)
      : k === "patternCatalog" ? snapshotCatalog(x)
      : snapDefault(x)),
  });
}

// Both issuers evaluate a model and a catalog: an options snapshot without either key is refused.
function requireTrustArtifacts(snap, what) {
  if (!hasOwn(snap, "routerModel") || !hasOwn(snap, "patternCatalog")) {
    throw new Error(`VC-R02 violation: ${what} must carry routerModel and patternCatalog`);
  }
}

// The single read of a verifier's inputs: captures and validates caller policy (`pins`) FIRST in
// ONE enumeration via snapshotKeyedObject (enforcing budgets, descriptors, forbidden keys and
// unknown keys BEFORE invoking any getter on `pins` or touching `receipt`), and only then
// snapshots `receipt`.
function frozenInputs(receipt, pins, noPin, allowed, forbidden = []) {
  try {
    const pin = pins === undefined ? {} : snapshotKeyedObject(pins, {
      what: "pins", allowed, forbidden, forbiddenError: SUITE_NO_NATIVE, unknownPrefix: noPin,
      maxObjectKeys: 32, maxTextBytes: 8192, maxNodes: 256, maxArrayLen: 32,
    });
    const doc = snapshotPlain(receipt, { maxNodes: 65536, maxArrayLen: 4096, maxObjectKeys: 1024, what: "receipt" });
    return { doc, pin };
  } catch (e) {
    return { bad: String(e?.message || e) };
  }
}

// Adjudicates `args.record` under ABI 500 here and signs the result. `args`: { record,
// routerModel, patternCatalog, modelSha256?, catalogSha256?, witnessDigestSha256?,
// hasSignedExecWitness?, requireSignedWitness?, langMode?, nativeV5SourceSha256? } and no other
// field. The model and catalog digests are always computed from the objects evaluated and the
// native source digest is the pinned NATIVE_V5_SOURCE_SHA256; the three optional pins must equal
// them. `args` is snapshotted before the first await: only the snapshot is hashed and evaluated.
export async function issueV5Receipt(args, privateKey, pubHex) {
  const a = snapshotOptions(args, "issueV5Receipt args", RECEIPT_ARGS);
  requireTrustArtifacts(a, "issueV5Receipt args");
  // Default only omitted (undefined) witness-policy options: explicit null is refused as VC-R02, matching Python.
  const hasW = a.hasSignedExecWitness === undefined ? 0 : a.hasSignedExecWitness;
  if (typeof hasW !== "number" || !Number.isInteger(hasW) || (hasW !== 0 && hasW !== 1)) {
    throw new Error("VC-R02 violation: has_signed_exec_witness must be 0 or 1");
  }
  const hasWInt = hasW + 0; // -0 becomes 0: the signed payload holds exactly the integer 0 or 1
  const modelSha256 = boundDigest("model_sha256", await modelTreesSha256(a.routerModel), a.modelSha256);
  const catalogSha256 = boundDigest("catalog_sha256", await patternCatalogSha256(a.patternCatalog), a.catalogSha256);
  const nativeSha = boundDigest("native_v5_source_sha256", NATIVE_V5_SOURCE_SHA256, a.nativeV5SourceSha256);
  const witness = a.witnessDigestSha256 === undefined ? "0".repeat(64) : a.witnessDigestSha256;
  const require = a.requireSignedWitness === undefined ? false : a.requireSignedWitness;
  const report = adjudicateV5(a.record, a.routerModel, a.patternCatalog, {
    modelSha256, catalogSha256, witnessDigestSha256: witness, hasSignedExecWitness: hasWInt,
    requireSignedWitness: require, langMode: a.langMode,
  });
  const doc = {
    schema: RECEIPT_V5_SCHEMA, abi_version: 500,
    input_sha256: await v5InputSha256(a.record, require, report.lang_mode),
    model_sha256: modelSha256, catalog_sha256: catalogSha256, native_v5_source_sha256: nativeSha,
    witness_digest_sha256: witness, has_signed_exec_witness: hasWInt, verdict_report: report,
  };
  return signV5(doc, PAYLOAD, privateKey, pubHex);
}

function checkEnvelope(doc, schema, fields, digests) {
  if (!doc || typeof doc !== "object" || Array.isArray(doc) || doc.schema !== schema) return `schema must be ${schema}`;
  const allowed = new Set([...fields, ...SIG]);
  const keys = Object.keys(doc);
  const extra = keys.filter((k) => !allowed.has(k)).sort();
  const missing = [...allowed].filter((k) => !Object.prototype.hasOwnProperty.call(doc, k)).sort();
  if (extra.length || missing.length) return `unexpected or missing fields (extra=${JSON.stringify(extra)}, missing=${JSON.stringify(missing)})`;
  if (doc.abi_version !== 500) return "abi_version must be the integer 500";
  for (const k of digests) {
    if (typeof doc[k] !== "string" || !HEX64.test(doc[k])) return `${k} must be 64 lowercase hex characters`;
  }
  return "";
}

async function checkSignature(doc, fields, expectedPubHex, what) {
  const pub = typeof expectedPubHex === "string" ? expectedPubHex.toLowerCase() : "";
  if (!HEX64.test(pub)) return { ok: false, reason: "Missing or malformed expected Ed25519 public key" };
  if (doc.signer_pubkey_hex !== pub) return { ok: false, reason: "Signer public key mismatch" };
  if (typeof doc.ed25519_signature_hex !== "string" || !HEX128.test(doc.ed25519_signature_hex)) {
    return { ok: false, reason: "ed25519_signature_hex must be 128 lowercase hex characters" };
  }
  let msg;
  try {
    msg = buildV5ReceiptCanonicalMessage(doc, fields);
  } catch (err) {
    return { ok: false, reason: `payload cannot be canonicalized: ${String(err?.message || err)}` };
  }
  if (!(await verifyEd25519Hex(pub, msg, doc.ed25519_signature_hex))) return { ok: false, reason: "Ed25519 signature invalid" };
  return { ok: true, reason: `VERIFIED ${what}` };
}

function expectedMismatch(doc, expected) {
  for (const [key, want] of Object.entries(expected)) {
    if (want === undefined || want === null) continue;
    if (typeof want !== "string" || !HEX64.test(want)) return `VC-R02 violation: the ${key} pin must be 64 lowercase hex characters`;
    if (doc[key] !== want) return `${key} does not match the pinned value`;
  }
  return "";
}

// Strict check of a vericull.receipt.v5: exact field set, 64-hex digests, ABI 500, witness
// consistency, a report bound to the same digests, the expected signer and a valid signature.
// `pins`: { modelSha256?, catalogSha256?, nativeV5SourceSha256? } additionally required values
// and no other key (a misspelt pin fails the verification; it is never ignored). The caller's
// receipt and pins are read once (frozenInputs); every check below runs on that snapshot.
export async function verifyV5Receipt(receiptIn, expectedPubHex, pins = {}) {
  const { doc: receipt, pin, bad: refused } = frozenInputs(receiptIn, pins, "unknown verifyV5Receipt pin", RECEIPT_PINS);
  if (refused) return { ok: false, reason: refused };
  let bad = checkEnvelope(receipt, RECEIPT_V5_SCHEMA, PAYLOAD, DIGESTS);
  if (bad) return { ok: false, reason: bad };
  const hasW = receipt.has_signed_exec_witness;
  const rep = receipt.verdict_report;
  if (hasW !== 0 && hasW !== 1) return { ok: false, reason: "has_signed_exec_witness must be 0 or 1" };
  if ((receipt.witness_digest_sha256 === "0".repeat(64)) !== (hasW === 0)) {
    return { ok: false, reason: "witness digest must be all zero exactly when no signed witness was verified" };
  }
  if (!isPlainJsonObject(rep) || rep.abi_version !== 500) {
    return { ok: false, reason: "verdict_report must be an ABI 500 report" };
  }
  for (const k of ["model_sha256", "catalog_sha256", "witness_digest_sha256", "has_signed_exec_witness"]) {
    if (rep[k] !== receipt[k]) return { ok: false, reason: `verdict_report.${k} differs from the receipt` };
  }
  bad = expectedMismatch(receipt, {
    model_sha256: pin.modelSha256, catalog_sha256: pin.catalogSha256, native_v5_source_sha256: pin.nativeV5SourceSha256,
  });
  if (bad) return { ok: false, reason: bad };
  return checkSignature(receipt, PAYLOAD, expectedPubHex, "vericull.receipt.v5 (ABI 500)");
}

// Runs the Suite service on `payload` here and signs a vericull.suite-receipt.v5 binding ABI
// 500, the request digest and the digests of the trusted model and catalog. This module issues
// the `audit` service through the strict ABI 500 gate runAuditGateV5 (LIM-12: exact micro-dollar
// amounts, a numeric amount above 2^33 throws VERICULL_E_PRECISION_LOSS), never through the v4
// gate; any other service id is refused before anything is evaluated or signed. `trust`:
// { routerModel, patternCatalog, modelSha256?, catalogSha256? } and no other field: the digests
// are computed from the two objects, and an optional pin must equal the computed digest. The
// schema has no native source digest (the gate runs no native code), so a nativeV5SourceSha256
// pin is refused, never ignored. `payload` and `trust` are snapshotted before the first await.
export async function issueV5SuiteReceipt(serviceId, payload, privateKey, pubHex, trust) {
  if (serviceId !== "audit") {
    throw new Error(`VC-R02 violation: vericull.suite-receipt.v5 issuance supports the audit service only, not ${JSON.stringify(serviceId)}`);
  }
  const t = snapshotOptions(trust, "issueV5SuiteReceipt trust", SUITE_TRUST, [NATIVE_PIN]);
  requireTrustArtifacts(t, "issueV5SuiteReceipt trust");
  const payloadSnap = snapshotPlain(payload, { maxNodes: 65536, maxArrayLen: 4096, maxObjectKeys: 1024, what: "suite payload" });
  validateV5TrustArtifacts(t.routerModel, t.patternCatalog); // refused before anything is hashed or signed
  const modelSha256 = boundDigest("model_sha256", await modelTreesSha256(t.routerModel), t.modelSha256);
  const catalogSha256 = boundDigest("catalog_sha256", await patternCatalogSha256(t.patternCatalog), t.catalogSha256);
  const result = runAuditGateV5(payloadSnap);
  const doc = {
    schema: SUITE_RECEIPT_V5_SCHEMA, abi_version: 500, service: serviceId,
    input_sha256: await suiteInputSha256(serviceId, payloadSnap),
    model_sha256: modelSha256, catalog_sha256: catalogSha256, result,
  };
  return signV5(doc, SUITE_PAYLOAD, privateKey, pubHex);
}

// `pins`: { modelSha256?, catalogSha256? } additionally required values and no other key. A
// nativeV5SourceSha256 key cannot be checked against this schema: present at all (even as null
// or undefined) it fails the verification. The caller's receipt and pins are read once
// (frozenInputs); every check below runs on that snapshot.
export async function verifyV5SuiteReceipt(receiptIn, expectedPubHex, pins = {}) {
  const { doc: receipt, pin, bad: refused } = frozenInputs(receiptIn, pins, "vericull.suite-receipt.v5 has no pin", SUITE_PINS, [NATIVE_PIN]);
  if (refused) return { ok: false, reason: refused };
  let bad = checkEnvelope(receipt, SUITE_RECEIPT_V5_SCHEMA, SUITE_PAYLOAD, ["input_sha256", "model_sha256", "catalog_sha256"]);
  if (bad) return { ok: false, reason: bad };
  if (typeof receipt.service !== "string" || !SUITE_SERVICES.includes(receipt.service)) return { ok: false, reason: "Unknown suite receipt service" };
  bad = expectedMismatch(receipt, { model_sha256: pin.modelSha256, catalog_sha256: pin.catalogSha256 });
  if (bad) return { ok: false, reason: bad };
  return checkSignature(receipt, SUITE_PAYLOAD, expectedPubHex, `vericull.suite-receipt.v5 [${receipt.service}]`);
}
