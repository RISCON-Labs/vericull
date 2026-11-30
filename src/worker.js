// src/worker.js - Vericull v4.0.0 Open-Source Edge Gate, 5-Service Suite, SARIF 2.1.0 CI & Attestation Worker
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Shares the exact deterministic engine (`public/scripts/verifier-core.js`) with the Browser Workbenches:
//   - Polyglot byte-exact lexical classifier + VCND (0x56434E44) Aho-Corasick sweep (`VERICULL_MAX_CLAIMS = 32`)
//   - VCSF-36 feature extractor + 64-tree IEEE-754 float32 GBDT classifier (strict VC-R02 finite guard)
//   - VCPC BM25/IDF Pattern Catalog recall + VC-R04 Wilson 95% lower-confidence gate (>=4 runs & >=0.50)
//   - Canonical VERICULL-VCVD-V4, VERICULL-BUNDLE-V4, VERICULL-SARIF-GATE-V4, VERICULL-SUITE-V4, VERICULL-TOKEN-V4, VERICULL-ATTEST-V4
//   - All 5 Unified Vericull Suite Services (`/api/v1/suite/{audit,arena,rtl-prove,route-budget,memory-promote}`)

import {
  ADJUDICATION_SEMANTICS_V2,
  BUNDLE_MANIFEST_V4_1,
  SARIF_GATE_RECEIPT_SCHEMA,
  VERICULL_MAX_CLAIMS,
  VERICULL_VERSION,
  adjudicateRecord,
  adjudicationInputsSha256,
  buildBundleMessage,
  buildCanonicalRecordString,
  buildSarifGateCanonicalMessage,
  buildSuiteCanonicalMessage,
  gateBucket,
  gateBucketV2,
  gatePolicySummaryFields,
  suiteInputSha256,
  SUITE_RECEIPT_SCHEMA_V4,
  SUITE_RECEIPT_SCHEMA_V4_1,
  bytesToHex,
  canonicalJsonValue,
  modelTreesSha256,
  parseJsonStrict,
  patternCatalogSha256,
  requireFiniteNumber,
  requireNonNegInt,
  runAuditGate,
  runCostRouter,
  runMemoryPromoter,
  runRedteamArena,
  runRtlProver,
  sarifGateStatus,
  sha256Hex,
  verifyEd25519Hex,
  gateDecisionView,
  verifyFullBundle,
  verifySingleDossierWeb,
  verifySuiteReceiptWeb,
} from "../public/scripts/verifier-core.js";
import {
  NATIVE_V5_SOURCE_SHA256,
  RECEIPT_V5_SCHEMA,
  SUITE_RECEIPT_V5_SCHEMA,
  issueV5Receipt,
  issueV5SuiteReceipt,
  verifyV5Receipt,
  verifyV5SuiteReceipt,
} from "../public/scripts/verifier-core-v5.js";
import {
  CALC_RECEIPT_V5_SCHEMA,
  FAMILY_BUSINESSES,
  FAMILY_GATE_RECEIPT_V5_SCHEMA,
  issueCalcReceipt,
  issueFamilyGateReceipt,
  verifyCalcReceipt,
  verifyFamilyGateReceipt,
} from "./family-gates.js";
import { forwardNtsbApi } from "./ntsb.js";
import { sarifToRawCandidates, validateSarifInvocations, validateSupportedSarifLog } from "./sarif.js";
import { readBoundedBytes } from "./request-body.js";
export { VericullTokenStore } from "./token-store.js";

// The release this Worker is built from. `version` in /api/v1/health stays VERICULL_VERSION, the string of the
// v4-compatible core (public/scripts/verifier-core.js), which the archived v4 checks read; `release_version` is this.
const VERICULL_RELEASE_VERSION = "5.0.1";
const encoder = new TextEncoder();
// V2-7: invalid UTF-8 is refused (HTTP 400 invalid_utf8), never replaced with U+FFFD before signing.
const decoder = new TextDecoder("utf-8", { fatal: true });
const MAX_BODY_BYTES = 262144; // 256 KiB streaming hard limit for issuing endpoints
// V2-4: /api/v1/verify accepts up to 1 MiB, and every receipt this Worker issues is checked to fit
// in MAX_ISSUED_RECEIPT_BYTES (the verify limit minus headroom for the workspace block, the
// retention fields and a caller-added `public_key_hex`), so every issued receipt can be verified.
const MAX_VERIFY_BODY_BYTES = 1048576;
const RECEIPT_SIZE_HEADROOM_BYTES = 8192;
const MAX_ISSUED_RECEIPT_BYTES = MAX_VERIFY_BODY_BYTES - RECEIPT_SIZE_HEADROOM_BYTES;
const MAX_SARIF_RESULTS = 50; // Fail-closed Edge SARIF batch ceiling
const TOKEN_TTL_SECONDS = 30 * 86400; // 30 days
const RECEIPT_TTL_SECONDS = 90 * 86400; // 90 days
const ATTEST_TTL_SECONDS = 365 * 86400; // 365 days
const KV_MIN_TTL_SECONDS = 60; // Cloudflare KV rejects expirationTtl below 60 seconds
const DEFAULT_OSS_QUOTA = 500;
const SARIF_REQUEST_DIGEST_PREFIX = "VERICULL-SARIF-REQUEST-V4\n";
const ATTEST_ID_ATTEMPTS = 4;
// V2-6: new reference IDs carry 128 random bits (32 hex); legacy 8-hex IDs stay retrievable on /api/v1.
const ATTEST_REF_ID_RE = /^VC-OSS-\d{8}-(?:[0-9A-F]{8}|[0-9A-F]{32})$/;
// v5 strict attestation lookup: strictly 128-bit (32 uppercase hex) IDs only.
const ATTEST_REF_ID_V5_RE = /^VC-OSS-\d{8}-[0-9A-F]{32}$/;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const DEFAULT_V5_RATE_LIMIT_MAX = 120;
const DEFAULT_V5_RATE_LIMIT_WINDOW_SEC = 60;
// V2-10: HSTS on every response the Worker itself builds.
const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "strict-transport-security": "max-age=31536000",
  // Every Worker response is data (JSON), never a document: it may not be framed, may not load
  // anything if a browser ever renders it, and sends no more referrer than the pages do.
  "x-frame-options": "DENY",
  "referrer-policy": "strict-origin-when-cross-origin",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
};

// R2 N15: the publisher key is provisioned independently of the reference asset. The asset's own
// `signing.public_key_hex` never defines what verification calls `publisher_pinned`; the asset is
// accepted only when its bundle signature and replay verify under this key. An operator may rotate
// the key through the `VERICULL_PUBLISHER_PUBLIC_KEY_HEX` binding (64 lowercase hex characters);
// a malformed binding fails closed. Equal to tools/release-publisher-pin.json.
export const PUBLISHER_PUBLIC_KEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e";
// R2 V2-8: separately signed, allowlisted digest receipt kept for anonymous `digests_only` storage.
// R3-3: v2 signs every field of the stored `digests_only` body (each full redacted record and every
// displayed run field), and the stored body is rebuilt only from that signed content. v1 signed a
// narrower per-record projection than it displayed and is no longer accepted.
export const DIGEST_RECEIPT_SCHEMA = "vericull.digest-receipt.v2";
const DIGEST_RECEIPT_DOMAIN = "VERICULL-DIGEST-RECEIPT-V1\n";
export const DIGEST_RECEIPT_SCOPE =
  "digests_only: the publisher signature covers this digest receipt and the whole stored body (every " +
  "displayed record field including record hashes, record signatures, verdicts, stages, run counts and " +
  "offsets, the receipt ID and kind, the gate decision and SHA-256 digests of the source, telemetry and " +
  "claim needles). Raw source, " +
  "telemetry and claim needles are not retained, so the verdicts cannot be replayed from this receipt.";
// R2 P2-N5: separate admission budget for anonymous work (no bearer token).
export const MAX_ANONYMOUS_SARIF_RESULTS = 16;
// R2 P2-N3: identity fields are refused, not truncated, beyond these lengths (UTF-16 code units).
const IDENTITY_FIELD_LIMITS = { case_id: 96, file_path: 256, vuln_class: 128 };
const SCAN_REF_COMMIT_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

// R3-2: one immutable trust context per complete trust configuration (publisher key AND bundle
// pin). The document and the model/catalog digests it was verified with are never split apart.
let cachedReferenceTrust = null;
let cachedSigningKey = null;
let cachedSigningKeyB64 = null;
let cachedSigningPublicKey = null;

function hasTokenStore(env) {
  return typeof env?.VERICULL_TOKENS?.idFromName === "function" &&
    typeof env.VERICULL_TOKENS.get === "function";
}

function tokenStoreRequest(env, tokenId, path, data) {
  const namespace = env.VERICULL_TOKENS;
  const stub = namespace.get(namespace.idFromName(tokenId));
  return stub.fetch(new Request(`https://token-store.internal${path}`, {
    method: "POST",
    body: JSON.stringify({ tokenId, ...data }),
  }));
}

async function checkV5RateLimit(request, env, { required = true } = {}) {
  if (!hasTokenStore(env)) {
    if (!required) return { ok: true };
    return {
      ok: false,
      errorResponse: jsonResponse(
        {
          error: "rate_limiter_unavailable",
          detail: "VERICULL_TOKENS Durable Object binding is required for v5 rate limiting.",
        },
        503
      ),
    };
  }
  const rawLimit = env?.VERICULL_RATE_LIMIT_MAX;
  const rawWin = env?.VERICULL_RATE_LIMIT_WINDOW_SEC;
  const limit = Number.isInteger(Number(rawLimit)) && Number(rawLimit) >= 1 && Number(rawLimit) <= 100000
    ? Number(rawLimit)
    : DEFAULT_V5_RATE_LIMIT_MAX;
  const windowSec = Number.isInteger(Number(rawWin)) && Number(rawWin) >= 1 && Number(rawWin) <= 86400
    ? Number(rawWin)
    : DEFAULT_V5_RATE_LIMIT_WINDOW_SEC;
  const cfIp = request.headers.get("cf-connecting-ip");
  const xff = request.headers.get("x-forwarded-for");
  const rawClient = (cfIp || (xff ? xff.split(",")[0] : "") || "anonymous").trim();
  const keyHash = (await sha256Hex("VERICULL-RL-V5\n" + rawClient)).slice(0, 32);
  const rlKey = `rl:${keyHash}`;
  const namespace = env.VERICULL_TOKENS;
  const stub = namespace.get(namespace.idFromName(rlKey));
  const resp = await stub.fetch(new Request("https://token-store.internal/ratelimit", {
    method: "POST",
    body: JSON.stringify({ key: rlKey, limit, windowSec }),
  }));
  const data = await resp.json();
  if (!data.ok) {
    return {
      ok: false,
      errorResponse: jsonResponse(
        {
          error: "rate_limit_exceeded",
          limit: data.limit ?? limit,
          remaining: 0,
          retry_after_sec: data.retry_after_sec ?? windowSec,
        },
        429,
        { "retry-after": String(data.retry_after_sec ?? windowSec) }
      ),
    };
  }
  return { ok: true, remaining: data.remaining };
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, OPTIONS",
      "access-control-allow-headers": "content-type, authorization",
      "access-control-expose-headers":
        "x-vericull-token-id, x-vericull-quota-remaining, x-vericull-receipt-id, x-vericull-receipt-expires-at",
      ...SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function base64ToBytes(b64) {
  const clean = String(b64).trim();
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToString(b64u) {
  const padded = String(b64u).replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  const bin = atob(padded + "=".repeat(padLen));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return decoder.decode(bytes);
}

function randomHex(byteCount) {
  const buf = new Uint8Array(byteCount);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

function hasKvStore(env) {
  return Boolean(
    env &&
      env.VERICULL_STORE &&
      typeof env.VERICULL_STORE.get === "function" &&
      typeof env.VERICULL_STORE.put === "function"
  );
}

class ReferenceUntrustedError extends Error {}

// ABI 500 issuance: these messages mean this Worker's signer or pinned digests are wrong, not the
// request. They surface as HTTP 500; every other issuer error is a refused request (HTTP 400).
const V5_ISSUER_FAULT_RE = /^(signer public key |(model|catalog|native_v5_source)_sha256 must be )/;

// R2 N15: the trusted publisher key comes from source or an operator binding, never from the asset.
export function publisherKeyHex(env) {
  const raw = env?.VERICULL_PUBLISHER_PUBLIC_KEY_HEX;
  if (raw === undefined || raw === null || raw === "") return PUBLISHER_PUBLIC_KEY_HEX;
  const hex = String(raw).trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hex)) {
    throw new ReferenceUntrustedError("VERICULL_PUBLISHER_PUBLIC_KEY_HEX must be 64 hex characters");
  }
  return hex;
}

function deepFreeze(value) {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const v of Object.values(value)) deepFreeze(v);
  }
  return value;
}

// R3-2: the complete trust configuration (publisher key and optional bundle pin) is validated
// before any cache lookup, so a malformed or changed pin can never be answered from the cache.
export function referenceTrustConfig(env) {
  const key = publisherKeyHex(env);
  const rawPin = env?.VERICULL_PINNED_BUNDLE_SHA256;
  let pin = null;
  if (rawPin !== undefined && rawPin !== null && rawPin !== "") {
    pin = String(rawPin).trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pin)) {
      throw new ReferenceUntrustedError("VERICULL_PINNED_BUNDLE_SHA256 must be 64 hex characters");
    }
  }
  return { key, pin };
}

// R2 N15 / R3-2: the reference asset is parsed strictly and accepted only after its bundle
// signature, every record signature and every replay verify under the independently provisioned
// publisher key (and, when configured, the pinned bundle hash). A failing asset is never cached or
// used. The result is one frozen {document, key, pin, digests} context bound to that configuration.
async function loadReferenceTrust(env, requestUrl) {
  const { key: pubHex, pin: pinnedBundle } = referenceTrustConfig(env);
  const cached = cachedReferenceTrust;
  if (cached && cached.key === pubHex && cached.pin === pinnedBundle) return cached;
  if (!env || !env.ASSETS || typeof env.ASSETS.fetch !== "function") {
    throw new Error("ASSETS binding unavailable");
  }
  const assetUrl = new URL("/data/forensic-dossiers.json", requestUrl);
  const res = await env.ASSETS.fetch(new Request(assetUrl.toString(), { method: "GET" }));
  if (!res.ok) {
    throw new Error(`Failed to load reference bundle (${res.status})`);
  }
  let doc;
  try {
    doc = parseJsonStrict(await res.text());
  } catch (err) {
    throw new ReferenceUntrustedError(`reference bundle is not strict JSON: ${String(err?.message || err)}`);
  }
  if (!isPlainObject(doc) || !isPlainObject(doc.signing)) {
    throw new ReferenceUntrustedError("reference bundle has no signing block");
  }
  if (String(doc.signing.public_key_hex || "").toLowerCase() !== pubHex) {
    throw new ReferenceUntrustedError("reference bundle names a key other than the provisioned publisher key");
  }
  const ver = await verifyFullBundle(doc, pinnedBundle, pubHex);
  if (!ver.allIntact || !ver.modelMatches || !ver.bundleMatches) {
    throw new ReferenceUntrustedError(
      `reference bundle does not verify under the publisher key (${ver.modelReason || "bundle or record mismatch"})`
    );
  }
  const digests = {
    trees: await modelTreesSha256(doc.router_model),
    catalog: await patternCatalogSha256(doc.pattern_catalog),
  };
  const trust = deepFreeze({ document: doc, key: pubHex, pin: pinnedBundle, digests });
  cachedReferenceTrust = trust;
  return trust;
}

async function loadEd25519PrivateKey(env, publicKeyHex) {
  const b64 = env?.VERICULL_ED25519_PKCS8_B64;
  if (!b64 || typeof b64 !== "string" || !b64.trim()) return null;
  if (cachedSigningKeyB64 === b64 && cachedSigningPublicKey === publicKeyHex) return cachedSigningKey;
  try {
    const pkcs8Bytes = base64ToBytes(b64);
    const key = await crypto.subtle.importKey("pkcs8", pkcs8Bytes, { name: "Ed25519" }, false, ["sign"]);
    const challenge = "VERICULL-SIGNER-CHECK-V4";
    const signature = await signUtf8Ed25519Hex(key, challenge);
    if (!await verifyEd25519Hex(publicKeyHex, challenge, signature)) return null;
    cachedSigningKey = key;
    cachedSigningKeyB64 = b64;
    cachedSigningPublicKey = publicKeyHex;
    return key;
  } catch {
    return null;
  }
}

async function signUtf8Ed25519Hex(privateKey, messageStr) {
  const sigBuf = await crypto.subtle.sign("Ed25519", privateKey, encoder.encode(messageStr));
  return bytesToHex(new Uint8Array(sigBuf));
}

// Streaming byte-bounded JSON body reader (`M16`: aborts immediately at > limit bytes).
// The body must be well-formed UTF-8 (V2-7): what is adjudicated and signed is exactly what was sent.
async function readBoundedJson(request, limit = MAX_BODY_BYTES) {
  const { bytes, status } = await readBoundedBytes(request, limit);
  if (status) return { error: status === 413 ? "payload_too_large" : "invalid_json", status };
  let text;
  try {
    text = decoder.decode(bytes);
  } catch {
    return { error: "invalid_utf8", status: 400 };
  }
  // R2 N9: duplicate object names, lone surrogates and non-finite numbers are refused before any
  // work, so what is signed is the only reading of the document.
  try {
    return { data: parseJsonStrict(text) };
  } catch (err) {
    const msg = String(err?.message || err);
    if (msg.includes("duplicate JSON object name")) {
      return { error: "duplicate_json_name", status: 400, detail: msg };
    }
    if (msg.includes("lone surrogate")) return { error: "invalid_utf8", status: 400, detail: `invalid_utf8: ${msg}` };
    if (msg.includes("non-finite")) return { error: "non_finite_json_number", status: 400, detail: msg };
    return { error: "invalid_json", status: 400 };
  }
}

function parseErrorResponse(parsed) {
  return jsonResponse(
    parsed.detail ? { error: parsed.error, detail: parsed.detail } : { error: parsed.error },
    parsed.status
  );
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// The ABI 500 routes digest and sign the request exactly as sent, so a field that no gate reads
// would be bound into `input_sha256` without ever being evaluated, and a reserved report field
// (`has_signed_exec_witness`, `witness_digest_sha256`, `abi_version`, `flags`) could be asserted
// from inside the request. Every object of a v5 request is held to the exact field set its gate
// reads; anything else is refused before a digest or a signature exists.
const V5_RECORD_FIELDS = [
  "case_id", "file_path", "vuln_class", "language", "source_snippet", "telemetry", "claims", "repro_passes", "repro_attempts",
  "s3_passes", "s4_passes", "has_static_invariant", "has_bounded_check", "stage_mask", "canary_mask",
];
const V5_RECORD_CLAIM_FIELDS = ["needle", "span_start", "span_end", "must_be_absent", "lang_hint"];
// The telemetry fields the VCSF-36 feature extractor reads; any other key is refused like an unknown record field.
const V5_TELEMETRY_FIELDS = ["analysis_text", "confidence", "sanitizer_log", "severity", "witness_log", "response"];
const V5_AUDIT_EVENT_FIELDS = [
  "event_id", "edition_slug", "ledger_excerpt", "claims", "delegation_limit_usd", "delegation_limit_usd_str",
  "committed_amount_usd", "committed_amount_usd_str", "policy_invariant", "required_approval_token",
];
const V5_AUDIT_CLAIM_FIELDS = ["needle", "span_start", "span_end", "must_be_absent"];

// Paths of the keys of `obj` outside `allowed`, of the keys of each claim object in `obj.claims`
// outside `claimAllowed` and, for an adjudication record, of the keys of `obj.telemetry` outside
// V5_TELEMETRY_FIELDS. Value types stay with the gate that reads them.
function v5UnknownFields(obj, path, allowed, claimAllowed) {
  const unknown = Object.keys(obj).filter((k) => !allowed.includes(k)).map((k) => `${path}.${k}`);
  if (allowed === V5_RECORD_FIELDS && isPlainObject(obj.telemetry)) {
    for (const k of Object.keys(obj.telemetry)) if (!V5_TELEMETRY_FIELDS.includes(k)) unknown.push(`${path}.telemetry.${k}`);
  }
  if (Array.isArray(obj.claims)) {
    obj.claims.forEach((claim, i) => {
      if (!isPlainObject(claim)) return;
      for (const k of Object.keys(claim)) if (!claimAllowed.includes(k)) unknown.push(`${path}.claims[${i}].${k}`);
    });
  }
  return unknown;
}

// A JSON string can carry an unpaired UTF-16 surrogate (`"\ud800"`) that has no UTF-8 encoding;
// TextEncoder would silently sign U+FFFD in its place, so such strings are refused like bad bytes.
function isWellFormedText(s) {
  if (typeof s.isWellFormed === "function") return s.isWellFormed();
  return !/[\ud800-\udbff](?![\udc00-\udfff])|(?:^|[^\ud800-\udbff])[\udc00-\udfff]/.test(s);
}

// Size of a receipt exactly as `jsonResponse` issues it (V2-4).
function issuedReceiptBytes(payload) {
  return encoder.encode(JSON.stringify(payload, null, 2)).length;
}

function receiptTooLarge(receiptBytes) {
  return jsonResponse(
    {
      error: "receipt_too_large",
      max_receipt_bytes: MAX_ISSUED_RECEIPT_BYTES,
      receipt_bytes: receiptBytes,
      max_verify_body_bytes: MAX_VERIFY_BODY_BYTES,
      detail:
        "The signed receipt would exceed what POST /api/v1/verify accepts, so it is not issued. Send fewer findings or smaller sources per request.",
    },
    413
  );
}

// V2-5: an authenticated receipt is retrievable only with its (unexpired) issuing token, so its
// storage lifetime and the advertised `receipt_expires_at` never outlive that token.
// R2 V2-5: storage uses an absolute KV `expiration` equal to the advertised deadline (never a
// relative TTL that starts at the put). When less than KV's minimum lifetime remains, the receipt is
// not persisted at all (`persist: false`): it is returned directly, without a retrieval URL.
export function receiptLifetime(authCheck, nowSec = Math.floor(Date.now() / 1000)) {
  let retrievable = RECEIPT_TTL_SECONDS;
  if (authCheck?.authenticated) {
    const tokenExpMs = Date.parse(authCheck.tokenRecord?.expires_at);
    const remaining = Number.isFinite(tokenExpMs) ? Math.floor(tokenExpMs / 1000) - nowSec : 0;
    retrievable = Math.max(0, Math.min(RECEIPT_TTL_SECONDS, remaining));
  }
  const persist = retrievable >= KV_MIN_TTL_SECONDS;
  return {
    persist,
    ttlSeconds: persist ? retrievable : 0,
    expiration: persist ? nowSec + retrievable : null,
    expiresAt: persist ? new Date((nowSec + retrievable) * 1000).toISOString() : null,
  };
}

// V2-8: an anonymous receipt URL is a bearer capability. Unless the caller opts in with
// `retain_raw_evidence: true`, the stored copy keeps the signed verdict, metadata and digests but
// not the raw source or telemetry logs.
function evidenceRetention(authCheck, requestData) {
  if (authCheck?.authenticated) return "token_bound_full_evidence";
  return isPlainObject(requestData) && requestData.retain_raw_evidence === true
    ? "bearer_full_evidence"
    : "digests_only";
}

// R2 V2-8: a redacted claim keeps its span and polarity but replaces the literal needle (which can
// be a verbatim source excerpt) with its SHA-256 and UTF-8 byte length.
async function redactClaim(c) {
  const needle = String(c?.needle ?? "");
  return {
    must_be_absent: c?.must_be_absent ? 1 : 0,
    needle_byte_length: encoder.encode(needle).length,
    needle_sha256: await sha256Hex(needle),
    span_end: c?.span_end ?? 0,
    span_start: c?.span_start ?? 0,
  };
}

async function redactDossierEvidence(dossier) {
  const { source_snippet: snippet, telemetry, claims, ...rest } = dossier;
  return {
    ...rest,
    claims: await Promise.all((Array.isArray(claims) ? claims : []).map(redactClaim)),
    claims_redacted: true,
    evidence_redacted: true,
    source_snippet_sha256: await sha256Hex(String(snippet ?? "")),
    telemetry_canonical_sha256: await sha256Hex(canonicalJsonValue(telemetry ?? {})),
  };
}

// R3-3: the displayed run fields of a stored `digests_only` body. Each is signed in the digest
// receipt's `response` block; nothing else is stored beside the records and the receipt.
const DIGEST_RESPONSE_FIELDS = Object.freeze({
  adjudication: ["status", "schema", "receipt_id", "receipt_expires_at", "evidence_retention", "signing"],
  sarif_gate: [
    "status",
    "schema",
    "receipt_id",
    "receipt_expires_at",
    "evidence_retention",
    "gate_passed",
    "bundle_sha256",
    "summary",
    "signing",
  ],
});
const DIGEST_RECEIPT_KIND_STATUS = Object.freeze({ adjudication: "adjudicated", sarif_gate: "sarif_gated" });

export function buildDigestReceiptMessage(core) {
  return DIGEST_RECEIPT_DOMAIN + canonicalJsonValue(core);
}

// R2 V2-8 / R3-3: the stored representation of a `digests_only` receipt is itself signed, under
// its own domain string. The signed core holds each full redacted record (every displayed per-record
// field, including stage, run counts and offsets) and every displayed run field, bound to the
// receipt ID and kind.
async function buildDigestReceipt(body, redactedDossiers, recordContainer, receiptId, privateKey, pubHex) {
  if (body.status !== "adjudicated" && body.status !== "sarif_gated") {
    throw new Error("digests_only receipts cover adjudications and SARIF gates only");
  }
  const kind = body.status === "sarif_gated" ? "sarif_gate" : "adjudication";
  const response = {};
  for (const f of DIGEST_RESPONSE_FIELDS[kind]) response[f] = body[f] ?? null;
  response.receipt_id = receiptId;
  response.evidence_retention = "digests_only";
  const core = {
    receipt_id: receiptId,
    receipt_kind: kind,
    record_container: recordContainer,
    records: redactedDossiers,
    response,
    schema: DIGEST_RECEIPT_SCHEMA,
    verification_scope: DIGEST_RECEIPT_SCOPE,
  };
  if (kind === "sarif_gate") {
    core.gate = {
      bundle_sha256: body.bundle_sha256,
      bundle_signature_hex: body.signing?.bundle_signature_hex ?? "",
      gate_passed: body.gate_passed,
      gate_signature_hex: body.signing?.gate_signature_hex ?? "",
      receipt_schema: body.schema,
      summary: body.summary,
    };
  }
  const msg = buildDigestReceiptMessage(core);
  return {
    ...core,
    digest_receipt_sha256: await sha256Hex(msg),
    signer_pubkey_hex: pubHex,
    ed25519_signature_hex: await signUtf8Ed25519Hex(privateKey, msg),
  };
}

// R3-3: the one stored body a digest receipt authenticates. It is built only from signed content,
// so the redacted body served for GET /api/v1/receipts/:id and the body accepted by
// /api/v1/verify are the same allowlisted signed projection.
export function digestReceiptStoredBody(dr) {
  const out = { ...dr.response };
  if (dr.record_container === "dossier") out.dossier = dr.records[0];
  else out.dossiers = dr.records;
  out.digest_receipt = dr;
  return out;
}

export async function verifyDigestReceipt(dr, pubHex) {
  if (!isPlainObject(dr) || dr.schema !== DIGEST_RECEIPT_SCHEMA) {
    return { valid: false, reason: "invalid_digest_receipt_schema" };
  }
  const allowed = new Set([
    "receipt_id",
    "receipt_kind",
    "record_container",
    "records",
    "response",
    "schema",
    "verification_scope",
    "gate",
    "digest_receipt_sha256",
    "signer_pubkey_hex",
    "ed25519_signature_hex",
  ]);
  const extra = Object.keys(dr).filter((k) => !allowed.has(k));
  if (extra.length) return { valid: false, reason: "digest_receipt_unexpected_fields", fields: extra.sort() };
  const { digest_receipt_sha256: claimedSha, signer_pubkey_hex: _signer, ed25519_signature_hex: sig, ...core } = dr;
  if (core.verification_scope !== DIGEST_RECEIPT_SCOPE) return { valid: false, reason: "digest_receipt_scope_mismatch" };
  // R3-3: exact structure. Kind, status, receipt ID, record container and gate presence agree.
  const kind = core.receipt_kind;
  const fields = Object.prototype.hasOwnProperty.call(DIGEST_RESPONSE_FIELDS, kind) ? DIGEST_RESPONSE_FIELDS[kind] : null;
  const resp = core.response;
  const structureOk =
    fields !== null &&
    typeof core.receipt_id === "string" &&
    /^rcpt_[0-9a-f]{24}$/.test(core.receipt_id) &&
    Array.isArray(core.records) &&
    core.records.every(isPlainObject) &&
    (core.record_container === "dossiers" || (core.record_container === "dossier" && core.records.length === 1)) &&
    isPlainObject(resp) &&
    Object.keys(resp).length === fields.length &&
    fields.every((f) => Object.prototype.hasOwnProperty.call(resp, f)) &&
    resp.status === DIGEST_RECEIPT_KIND_STATUS[kind] &&
    resp.receipt_id === core.receipt_id &&
    resp.evidence_retention === "digests_only" &&
    (kind === "sarif_gate"
      ? isPlainObject(core.gate) &&
        core.gate.gate_passed === resp.gate_passed &&
        core.gate.bundle_sha256 === resp.bundle_sha256 &&
        core.gate.receipt_schema === resp.schema &&
        canonicalJsonValue(core.gate.summary ?? null) === canonicalJsonValue(resp.summary ?? null)
      : !("gate" in core));
  if (!structureOk) return { valid: false, reason: "digest_receipt_structure_invalid" };
  let msg;
  try {
    msg = buildDigestReceiptMessage(core);
  } catch (err) {
    return { valid: false, reason: String(err?.message || err) };
  }
  const computedSha = await sha256Hex(msg);
  const sigValid = await verifyEd25519Hex(pubHex, msg, String(sig || ""));
  // R3-3 / V2-8: the declared signer label is outside the signed core, so it is accepted only
  // when it is the verification key itself. A different label can never ride on a valid result.
  const signerMatches = typeof _signer === "string" && _signer.toLowerCase() === String(pubHex).toLowerCase();
  return {
    valid: Boolean(sigValid && computedSha === claimedSha && signerMatches),
    sigValid,
    shaMatches: computedSha === claimedSha,
    signerMatches,
    computedSha,
    reason: !sigValid
      ? "invalid_signature"
      : computedSha !== claimedSha
      ? "digest_receipt_sha256_mismatch"
      : signerMatches
      ? ""
      : "digest_receipt_signer_mismatch",
  };
}

async function persistReceiptRecord(kvStore, receiptId, responsePayload, authCheck, lifetime, retention, signer) {
  if (!lifetime?.persist) return false;
  const sanitizedBody = { ...responsePayload };
  if ("workspace" in sanitizedBody) {
    sanitizedBody.workspace = null;
  }
  let storedBody = sanitizedBody;
  if (retention === "digests_only") {
    // R3-3: exactly one record container; the stored body is the signed projection alone.
    const hasOne = isPlainObject(sanitizedBody.dossier);
    const hasMany = Array.isArray(sanitizedBody.dossiers);
    if (hasOne === hasMany) throw new Error("digests_only receipt needs exactly one record container");
    const redacted = hasOne
      ? [await redactDossierEvidence(sanitizedBody.dossier)]
      : await Promise.all(sanitizedBody.dossiers.map(redactDossierEvidence));
    const dr = await buildDigestReceipt(
      responsePayload,
      redacted,
      hasOne ? "dossier" : "dossiers",
      receiptId,
      signer.privateKey,
      signer.pubHex
    );
    storedBody = digestReceiptStoredBody(dr);
  }
  const envelope = {
    _vericull_kv_v4: 1,
    owner_token_id: authCheck?.authenticated ? authCheck.tokenRecord.token_id : null,
    evidence_retention: retention || null,
    body: storedBody,
  };
  await kvStore.put(`receipt:${receiptId}`, JSON.stringify(envelope), {
    expiration: lifetime.expiration,
  });
  return true;
}

function receiptHeaders(receiptId, authCheck, lifetime) {
  const hdrs = {};
  if (receiptId && lifetime?.persist) {
    hdrs["x-vericull-receipt-id"] = receiptId;
    hdrs["x-vericull-receipt-expires-at"] = lifetime.expiresAt;
  }
  if (authCheck.authenticated) {
    hdrs["x-vericull-token-id"] = authCheck.tokenRecord.token_id;
    hdrs["x-vericull-quota-remaining"] = String(authCheck.quotaRemaining);
  }
  return hdrs;
}

function workspaceBlock(authCheck) {
  return authCheck?.authenticated
    ? {
        org_slug: authCheck.tokenRecord.org_slug,
        scope: authCheck.tokenRecord.scope,
        token_id: authCheck.tokenRecord.token_id,
        quota_remaining: authCheck.quotaRemaining,
      }
    : null;
}

function isValidEmail(email) {
  return (
    typeof email === "string" && /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,63}$/.test(email.trim())
  );
}

async function verifyAndLoadBearerToken(rawToken, pubKeyHex, env, consumeCall = false) {
  if (!hasTokenStore(env)) {
    return { ok: false, status: 503, error: "token_store_unconfigured" };
  }
  if (typeof rawToken !== "string" || !rawToken.startsWith("vc_oss_")) {
    return { ok: false, status: 401, error: "invalid_token_format" };
  }
  const rest = rawToken.slice("vc_oss_".length);
  const dotIdx = rest.indexOf(".");
  if (dotIdx <= 0 || dotIdx === rest.length - 1) {
    return { ok: false, status: 401, error: "malformed_token_segments" };
  }
  const payloadB64u = rest.slice(0, dotIdx);
  const sigHex = rest.slice(dotIdx + 1);

  let payloadStr = "";
  let claims = null;
  try {
    payloadStr = base64UrlToString(payloadB64u);
    claims = JSON.parse(payloadStr);
  } catch {
    return { ok: false, status: 401, error: "invalid_token_payload" };
  }

  const sigValid = await verifyEd25519Hex(pubKeyHex, "VERICULL-TOKEN-V4\n" + payloadStr, sigHex);
  if (!sigValid) {
    return { ok: false, status: 401, error: "invalid_token_signature" };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!/^tkn_[0-9a-f]{16}$/.test(claims?.tid) || !Number.isInteger(claims.exp) || nowSec >= claims.exp) {
    return { ok: false, status: 401, error: "token_expired" };
  }

  const response = await tokenStoreRequest(env, claims.tid, "/lookup", { consume: consumeCall });
  return response.json();
}

// R2 P2-N5: `consume: false` is the admission check that runs before any adjudication or signing:
// a malformed, forged, expired, revoked or exhausted credential is refused without doing the work.
// The final debit (`consume: true`) stays a single atomic Durable Object transaction after success.
async function checkOptionalBearerHeader(request, pubKeyHex, env, consume = true) {
  const authHdr = request.headers.get("authorization");
  if (!authHdr) return { authenticated: false };
  const m = authHdr.match(/^Bearer\s+(\S+)$/i);
  if (!m) {
    return { errorResponse: jsonResponse({ error: "invalid_authorization_header" }, 401) };
  }
  const res = await verifyAndLoadBearerToken(m[1], pubKeyHex, env, consume);
  if (res.ok && !consume && !(Number(res.quota_remaining) > 0)) {
    return {
      errorResponse: jsonResponse({ error: "token_quota_exhausted", token_id: res.record?.token_id || null }, 429),
    };
  }
  if (!res.ok) {
    return {
      errorResponse: jsonResponse(
        { error: res.error, token_id: res.record?.token_id || null },
        res.status
      ),
    };
  }
  return {
    authenticated: true,
    tokenRecord: res.record,
    quotaRemaining: res.quota_remaining,
  };
}

function normalizeRecordInput(input, defaultCaseId = "LIVE-API-0001", allowUnanchored = false) {
  if (!input || typeof input !== "object") {
    return { error: "record must be an object" };
  }
  if (typeof input.source_snippet !== "string") {
    return { error: "source_snippet (UTF-8 string) is required" };
  }
  if (!isWellFormedText(input.source_snippet)) {
    return { error: "invalid_utf8: source_snippet contains an unpaired UTF-16 surrogate" };
  }
  if (
    !Array.isArray(input.claims) ||
    input.claims.length > VERICULL_MAX_CLAIMS ||
    (!allowUnanchored && input.claims.length === 0)
  ) {
    return { error: `claims must be an array of 1..${VERICULL_MAX_CLAIMS} VCND claims` };
  }

  let claims = [];
  let reproPasses = 0;
  let reproAttempts = 0;
  let s3Passes = null;
  let s4Passes = null;
  let stageMask = 0;

  try {
    for (let i = 0; i < input.claims.length; i++) {
      const c = input.claims[i];
      if (!c || typeof c !== "object") {
        return { error: `claim[${i}] must be an object` };
      }
      // V1-1: a per-claim grammar selector is not part of the signed request projection, so
      // issuance refuses it instead of dropping it. The grammar comes from file_path/language.
      if (c.lang_hint !== undefined && c.lang_hint !== null) {
        return { error: `claim[${i}].lang_hint is not supported on issuance; select the grammar with file_path` };
      }
      const needle = typeof c.needle === "string" ? c.needle : "";
      if (!isWellFormedText(needle)) {
        return { error: `invalid_utf8: claim[${i}].needle contains an unpaired UTF-16 surrogate` };
      }
      const nBytes = encoder.encode(needle).length;
      if (nBytes === 0 || nBytes > 63) {
        return { error: `claim[${i}].needle must be a string of 1..63 UTF-8 bytes` };
      }
      if (
        c.must_be_absent !== undefined &&
        c.must_be_absent !== null &&
        typeof c.must_be_absent !== "boolean" &&
        c.must_be_absent !== 0 &&
        c.must_be_absent !== 1
      ) {
        return { error: `claim[${i}].must_be_absent must be a boolean or 0/1` };
      }
      const spanStart = requireNonNegInt(c.span_start ?? 0, `claim[${i}].span_start`, 0xffffffff);
      const spanEnd = requireNonNegInt(c.span_end ?? 0, `claim[${i}].span_end`, 0xffffffff);
      if (spanEnd !== 0 && spanEnd < spanStart) {
        return { error: `claim[${i}].span_end (${spanEnd}) < span_start (${spanStart})` };
      }
      claims.push({
        needle,
        span_start: spanStart,
        span_end: spanEnd,
        must_be_absent: Boolean(c.must_be_absent) ? 1 : 0,
      });
    }

    reproPasses = requireNonNegInt(input.repro_passes ?? 0, "repro_passes", 100000);
    reproAttempts = requireNonNegInt(input.repro_attempts ?? 0, "repro_attempts", 100000);
    if (reproPasses > reproAttempts) {
      return { error: "VC-R02 violation: repro_passes cannot exceed repro_attempts" };
    }
    if (input.s3_passes !== undefined && input.s3_passes !== null) {
      s3Passes = requireNonNegInt(input.s3_passes, "s3_passes", 100000);
      if (s3Passes > reproPasses) {
        return { error: "VC-R02 violation: s3_passes cannot exceed repro_passes" };
      }
    }
    if (input.s4_passes !== undefined && input.s4_passes !== null) {
      s4Passes = requireNonNegInt(input.s4_passes, "s4_passes", 100000);
      if (s4Passes > reproPasses) {
        return { error: "VC-R02 violation: s4_passes cannot exceed repro_passes" };
      }
    }
    if (s3Passes !== null && s4Passes !== null && s4Passes > s3Passes) {
      return { error: "VC-R02 violation: s4_passes cannot exceed s3_passes" };
    }
    stageMask =
      requireNonNegInt(input.stage_mask ?? input.canary_mask ?? 0, "stage_mask", 0xffff) & 0x1f;
  } catch (intErr) {
    return { error: String(intErr?.message || intErr) };
  }

  if (
    input.telemetry !== undefined &&
    input.telemetry !== null &&
    (typeof input.telemetry !== "object" || Array.isArray(input.telemetry))
  ) {
    return { error: "VC-R02 violation: telemetry must be an object" };
  }
  const rawTel = input.telemetry || {};
  let confVal = 0.5;
  if ("confidence" in rawTel) {
    try {
      confVal = requireFiniteNumber(rawTel.confidence, "telemetry.confidence");
    } catch (confErr) {
      return { error: String(confErr?.message || confErr) };
    }
  }

  const telemetry = {
    analysis_text: String(rawTel.analysis_text ?? ""),
    confidence: confVal,
    sanitizer_log: String(rawTel.sanitizer_log ?? ""),
    severity: String(rawTel.severity ?? "medium"),
    witness_log: String(rawTel.witness_log ?? rawTel.response ?? ""),
  };
  for (const field of ["analysis_text", "sanitizer_log", "severity", "witness_log"]) {
    if (!isWellFormedText(telemetry[field])) {
      return { error: `invalid_utf8: telemetry.${field} contains an unpaired UTF-16 surrogate` };
    }
  }
  for (const field of ["case_id", "file_path", "vuln_class"]) {
    if (input[field] != null && !isWellFormedText(String(input[field]))) {
      return { error: `invalid_utf8: ${field} contains an unpaired UTF-16 surrogate` };
    }
    // R2 P2-N3: an identity field is refused when too long; it is never silently truncated (a
    // cut could split a surrogate pair or merge two identifiers).
    if (input[field] != null && String(input[field]).length > IDENTITY_FIELD_LIMITS[field]) {
      return { error: `${field} exceeds ${IDENTITY_FIELD_LIMITS[field]} characters` };
    }
  }

  // V1-1 (R5): the signed record carries `file_path` and no `language`, and every verifier
  // selects the grammar from what is signed. A record-level `language` would be dropped while
  // the request asked for another grammar, so issuance refuses it instead.
  if (input.language !== undefined && input.language !== null) {
    return { error: "language is not supported on issuance; the grammar is selected by file_path" };
  }

  const rawInvariant = input.has_static_invariant ?? input.has_bounded_check ?? 0;
  if (typeof rawInvariant !== "boolean" && rawInvariant !== 0 && rawInvariant !== 1) {
    return { error: "VC-R02 violation: has_static_invariant must be a boolean or 0/1" };
  }
  const hasStaticInvariant = rawInvariant === true || rawInvariant === 1 ? 1 : 0;

  return {
    record: {
      case_id: String(input.case_id || defaultCaseId),
      file_path: String(input.file_path || "unknown.c"),
      vuln_class: String(input.vuln_class || "UNSPECIFIED"),
      source_snippet: input.source_snippet,
      telemetry,
      claims,
      repro_passes: reproPasses,
      repro_attempts: reproAttempts,
      ...(s3Passes !== null ? { s3_passes: s3Passes } : {}),
      ...(s4Passes !== null ? { s4_passes: s4Passes } : {}),
      has_static_invariant: hasStaticInvariant,
      stage_mask: stageMask,
      // R2 V1-4 (contract C1): every newly issued record is adjudicated and signed under
      // stage-evidence semantics; a stage count that is absent never certifies its stage.
      adjudication_semantics: ADJUDICATION_SEMANTICS_V2,
    },
  };
}

async function sealAndSignRecord(rec, refDoc, privateKey, pubHex) {
  // Issuance: strict stage-evidence semantics (no legacyAggregateS4).
  const adj = adjudicateRecord(rec, refDoc.router_model, refDoc.pattern_catalog);
  const canonical = buildCanonicalRecordString(rec, adj);
  const recordSha256 = await sha256Hex(canonical);
  const signatureHex = await signUtf8Ed25519Hex(privateKey, canonical);

  const dossier = {
    case_id: rec.case_id,
    file_path: rec.file_path,
    vuln_class: rec.vuln_class,
    cwe_id: adj.cweId,
    source_snippet: rec.source_snippet,
    source_byte_length: adj.haystackByteLength,
    lex_stats: adj.lexStats,
    telemetry: rec.telemetry,
    claims: rec.claims,
    repro_passes: rec.repro_passes,
    repro_attempts: rec.repro_attempts,
    // R2 N1: every signed input is carried in the returned dossier exactly as signed (including 0).
    ...(rec.s3_passes !== undefined && rec.s3_passes !== null ? { s3_passes: rec.s3_passes } : {}),
    ...(rec.s4_passes !== undefined && rec.s4_passes !== null ? { s4_passes: rec.s4_passes } : {}),
    ...(rec.adjudication_semantics !== undefined ? { adjudication_semantics: rec.adjudication_semantics } : {}),
    has_static_invariant: rec.has_static_invariant,
    stage_mask: rec.stage_mask,
    stage_mask_hex: "0x" + rec.stage_mask.toString(16).padStart(2, "0"),
    verdict_state: adj.verdictState,
    verdict_code: adj.verdictCode,
    router_action: adj.routerAction,
    action_code: adj.actionCode,
    tp_probability: adj.tpProbability,
    highest_stage: adj.highestStage,
    stage_code: adj.stageCode,
    repro_quorum_met: adj.reproQuorumMet,
    claims_total: adj.claimsTotal,
    claims_passed: adj.claimsPassed,
    failed_claim_index: adj.failedClaimIndex,
    matched_offsets: adj.matchedOffsets,
    comment_shadow_offsets: adj.commentShadowOffsets,
    wilson_ci95: adj.wilsonCi95,
    best_pattern_index: adj.bestPatternIndex,
    best_pattern_id: adj.bestPatternId,
    best_pattern_overlap: adj.bestPatternOverlap,
    top_pattern_score: adj.topPatternScore,
    sweep_digest_hex: adj.sweepDigestHex,
    provenance_seal_hash: adj.provenanceSealHash,
    signer_pubkey_hex: pubHex,
    record_sha256: recordSha256,
    ed25519_signature_hex: signatureHex,
  };
  // R2 N1: the serialized dossier must reconstruct exactly the signed bytes; otherwise nothing is
  // issued (fail closed instead of returning a receipt that cannot verify).
  const roundTrip = JSON.parse(JSON.stringify(dossier));
  if (buildCanonicalRecordString(roundTrip) !== canonical) {
    throw new Error("issued dossier does not reconstruct its signed canonical record");
  }

  return { dossier, adj };
}

// Top-level members of a suite receipt that the signature does not cover. They are reported so
// that a reader does not take an added note or verdict for part of the signed result.
const SIGNED_SUITE_FIELDS = new Set([
  "schema",
  "service",
  "result",
  "receipt_sha256",
  "signer_pubkey_hex",
  "ed25519_signature_hex",
  "public_key_hex",
]);

function unsignedSuiteFields(doc) {
  // N6: `input_sha256` is inside the signature of a v4.1 receipt (and refused on a legacy one).
  const inputSigned = doc?.schema === SUITE_RECEIPT_SCHEMA_V4_1;
  return Object.keys(doc)
    .filter((k) => !SIGNED_SUITE_FIELDS.has(k) && !(inputSigned && k === "input_sha256"))
    .sort();
}

// R2 P2-N3: display-only text is shortened without splitting a surrogate pair.
function truncateWellFormed(text, maxUnits) {
  const str = String(text);
  if (str.length <= maxUnits) return str;
  let cut = maxUnits;
  const last = str.charCodeAt(cut - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut -= 1;
  return str.slice(0, cut);
}

// R2 V1-1 (contract C4): optional `{ repository, commit_sha }` scan identity, echoed into the signed
// gate summary only after validation.
function validateScanRef(raw) {
  if (!isPlainObject(raw)) return { error: "scan_ref must be an object { repository, commit_sha }" };
  const keys = Object.keys(raw).sort();
  if (keys.length !== 2 || keys[0] !== "commit_sha" || keys[1] !== "repository") {
    return { error: "scan_ref must have exactly the keys repository and commit_sha" };
  }
  if (
    typeof raw.repository !== "string" ||
    raw.repository.length < 1 ||
    raw.repository.length > 256 ||
    !isWellFormedText(raw.repository)
  ) {
    return { error: "scan_ref.repository must be a well-formed string of 1..256 characters" };
  }
  if (typeof raw.commit_sha !== "string" || !SCAN_REF_COMMIT_RE.test(raw.commit_sha)) {
    return { error: "scan_ref.commit_sha must be 40 or 64 lowercase hex characters" };
  }
  return { scanRef: { commit_sha: raw.commit_sha, repository: raw.repository } };
}

// R2 P2-N1 / R4-1: SARIF mode admits only a supported SARIF 2.1.0 log. The contract lives in
// src/sarif.js (`validateSupportedSarifLog`) and is the same one `vericull local-sarif` and
// `vericull remote-sarif` enforce (`validate_supported_sarif_log` in vericull/cli.py).
const validateSarifLog = validateSupportedSarifLog;

// R3-5: lifetime of a signed result that could not be stored after the call was charged.
const UNSTORED_LIFETIME = { persist: false, expiresAt: null };
const STORAGE_ERROR_CODE = "receipt_store_unavailable_result_delivered_unstored";

// Placeholder lifetime used only to size a draft receipt with every retention field populated.
const DRAFT_LIFETIME = { persist: true, expiresAt: new Date(0).toISOString() };

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Enforce HTTPS via 301 redirect for non-loopback plain HTTP requests.
    if (url.protocol === "http:" && !LOOPBACK_HOSTS.has(url.hostname.toLowerCase())) {
      const httpsUrl = new URL(url.toString());
      httpsUrl.protocol = "https:";
      return new Response(null, {
        status: 301,
        headers: {
          location: httpsUrl.toString(),
          "cache-control": "no-store",
          ...SECURITY_HEADERS,
        },
      });
    }

    if (url.pathname === "/api/ntsb" || url.pathname.startsWith("/api/ntsb/")) {
      if (hasTokenStore(env)) {
        const rl = await checkV5RateLimit(request, env, { required: false });
        if (!rl.ok) return rl.errorResponse;
      }
      return forwardNtsbApi(request, url, env);
    }

    if (url.pathname.startsWith("/cdn-cgi/rum")) {
      return new Response(null, { status: 204, headers: SECURITY_HEADERS });
    }

    if (url.pathname.startsWith("/api/")) {
      if (request.method === "OPTIONS") {
        return jsonResponse({ status: "ok" }, 200);
      }

      if (url.pathname.startsWith("/api/v5/")) {
        const rl = await checkV5RateLimit(request, env, { required: true });
        if (!rl.ok) return rl.errorResponse;
      } else if (url.pathname.startsWith("/api/v1/") && url.pathname !== "/api/v1/health" && hasTokenStore(env)) {
        const rl = await checkV5RateLimit(request, env, { required: false });
        if (!rl.ok) return rl.errorResponse;
      }

      try {
        const refTrust = await loadReferenceTrust(env, request.url);
        const refDoc = refTrust.document;
        const publisherHex = refTrust.key;

        if (url.pathname === "/api/v1/health" && request.method === "GET") {
          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          return jsonResponse({
            status: "ok",
            service: "vericull-oss-edge-gate",
            version: VERICULL_VERSION,
            release_version: VERICULL_RELEASE_VERSION,
            license: "MIT OR Apache-2.0",
            schema: refDoc.schema,
            services: [
              "audit",
              "arena",
              "rtl-prove",
              "route-budget",
              "memory-promote",
            ],
            engine: {
              automaton: "vcnd-polyglot-lexical-aho-corasick",
              lexer_modes: 7,
              max_claims: VERICULL_MAX_CLAIMS,
              max_sarif_batch: MAX_SARIF_RESULTS,
              router_version: refDoc.router_model.version,
              feature_schema: refDoc.router_model.feature_schema,
              router_trees: refDoc.router_model.num_trees,
              max_nodes_per_tree: refDoc.router_model.max_nodes_per_tree,
              num_features: refDoc.router_model.num_features,
              pattern_catalog_rules: refDoc.pattern_catalog.length,
              repro_quorum_min_attempts: 4,
              repro_quorum_min_wilson_lower: 0.5,
            },
            signing: {
              algorithm: "Ed25519 (RFC 8032)",
              signing_ready: Boolean(privKey),
              kv_store_ready: hasKvStore(env),
              token_store_ready: hasTokenStore(env),
              public_key_hex: publisherHex,
              public_key_fingerprint_sha256: refDoc.signing.public_key_fingerprint_sha256,
              publisher_key_source: env?.VERICULL_PUBLISHER_PUBLIC_KEY_HEX ? "operator_binding" : "pinned_in_source",
            },
            native_source_sha256: refDoc.native_core.native_source_sha256,
            pinned_bundle_sha256: refDoc.bundle_sha256,
            endpoints: [
              "GET /api/v1/health",
              "POST /api/v1/tokens/issue",
              "GET /api/v1/tokens/inspect",
              "POST /api/v1/tokens/revoke",
              "POST /api/v1/adjudicate",
              "POST /api/v1/sarif-gate",
              "POST /api/v1/verify",
              "GET /api/v1/receipts/:id",
              "POST /api/v1/attestations",
              "GET /api/v1/attestations/:id",
              "POST /api/v1/suite/audit",
              "POST /api/v1/suite/arena",
              "POST /api/v1/suite/rtl-prove",
              "POST /api/v1/suite/route-budget",
              "POST /api/v1/suite/memory-promote",
              "POST /api/v5/adjudicate",
              "POST /api/v5/suite/audit",
              "POST /api/v5/calc-gate",
              "POST /api/v5/family/:business",
              "GET /api/v5/attestations/:id",
              "POST /api/v5/verify",
            ],
          });
        }

        // 1. Issue Free Public Open-Source Edge CI Bearer Token (`vc_oss_...`)
        if (url.pathname === "/api/v1/tokens/issue" && request.method === "POST") {
          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          if (!privKey) {
            return jsonResponse(
              { error: "signing_key_unconfigured", detail: "VERICULL_ED25519_PKCS8_B64 must match the signed reference bundle." },
              503
            );
          }
          if (!hasTokenStore(env)) {
            return jsonResponse({ error: "token_store_unconfigured", detail: "VERICULL_TOKENS binding is required." }, 503);
          }

          const parsed = await readBoundedJson(request);
          if (parsed.error) return parseErrorResponse(parsed);

          const rawSlug = String(parsed.data?.org_slug ?? "")
            .trim()
            .toLowerCase();
          const email = String(parsed.data?.contact_email ?? "").trim();
          const scope = String(parsed.data?.scope ?? parsed.data?.plan_scope ?? "ci-gate").trim();

          if (!/^[a-z0-9][a-z0-9-]{1,39}$/.test(rawSlug)) {
            return jsonResponse(
              {
                error: "invalid_org_slug",
                detail: "org_slug must be 2..40 lowercase alphanumeric characters or hyphens.",
              },
              400
            );
          }
          if (!isValidEmail(email)) {
            return jsonResponse(
              { error: "invalid_email", detail: "A valid technical contact_email is required." },
              400
            );
          }
          if (!["ci-gate", "kernel-lab", "suite-api"].includes(scope)) {
            return jsonResponse(
              { error: "invalid_scope", detail: "scope must be 'ci-gate', 'kernel-lab', or 'suite-api'." },
              400
            );
          }

          let requestedQuota = DEFAULT_OSS_QUOTA;
          if (parsed.data?.quota_total !== undefined) {
            try {
              requestedQuota = requireNonNegInt(
                parsed.data.quota_total,
                "quota_total",
                DEFAULT_OSS_QUOTA
              );
              if (requestedQuota < 1) requestedQuota = 1;
            } catch (qErr) {
              return jsonResponse({ error: "invalid_quota_total", detail: String(qErr.message) }, 400);
            }
          }

          const nowSec = Math.floor(Date.now() / 1000);
          const expSec = nowSec + TOKEN_TTL_SECONDS;
          const tid = "tkn_" + randomHex(8);
          const tokenClaims = {
            exp: expSec,
            iat: nowSec,
            org: rawSlug,
            quota: requestedQuota,
            scope,
            tid,
          };
          const claimsJson = canonicalJsonValue(tokenClaims);
          const sigHex = await signUtf8Ed25519Hex(privKey, "VERICULL-TOKEN-V4\n" + claimsJson);
          const tokenStr = `vc_oss_${bytesToBase64Url(encoder.encode(claimsJson))}.${sigHex}`;

          const issuedAtIso = new Date(nowSec * 1000).toISOString();
          const expiresAtIso = new Date(expSec * 1000).toISOString();
          const tokenRecord = {
            token_id: tid,
            org_slug: rawSlug,
            contact_email: email,
            scope,
            quota_total: requestedQuota,
            calls_used: 0,
            issued_at: issuedAtIso,
            expires_at: expiresAtIso,
            revoked: false,
          };

          const tokenCreated = await tokenStoreRequest(env, tid, "/issue", { record: tokenRecord });
          if (!tokenCreated.ok) return jsonResponse({ error: "token_creation_failed" }, 503);

          return jsonResponse(
            {
              status: "issued",
              license: "MIT OR Apache-2.0",
              token: tokenStr,
              token_id: tid,
              org_slug: rawSlug,
              scope,
              quota_total: requestedQuota,
              calls_used: 0,
              quota_remaining: requestedQuota,
              issued_at: issuedAtIso,
              expires_at: expiresAtIso,
              verify_public_key_hex: publisherHex,
            },
            201
          );
        }

        // 2. Inspect Live Open-Source Token Quota & Signature Validity
        if (url.pathname === "/api/v1/tokens/inspect" && request.method === "GET") {
          if (!hasTokenStore(env)) {
            return jsonResponse({ error: "token_store_unconfigured", detail: "VERICULL_TOKENS binding is required." }, 503);
          }
          const authHdr = request.headers.get("authorization") || "";
          const m = authHdr.match(/^Bearer\s+(\S+)$/i);
          const rawToken = m ? m[1] : "";
          const check = await verifyAndLoadBearerToken(
            rawToken,
            publisherHex,
            env,
            false
          );
          if (!check.ok) {
            return jsonResponse({ valid: false, error: check.error }, check.status);
          }
          const r = check.record;
          return jsonResponse({
            valid: true,
            token_id: r.token_id,
            org_slug: r.org_slug,
            scope: r.scope,
            quota_total: r.quota_total,
            calls_used: r.calls_used,
            quota_remaining: check.quota_remaining,
            issued_at: r.issued_at,
            expires_at: r.expires_at,
            last_used_at: r.last_used_at || null,
          });
        }

        // 2b. Revoke Live Open-Source Bearer Token (DO-backed immediate revocation)
        if (url.pathname === "/api/v1/tokens/revoke" && request.method === "POST") {
          if (!hasTokenStore(env)) {
            return jsonResponse({ error: "token_store_unconfigured", detail: "VERICULL_TOKENS binding is required." }, 503);
          }
          const authHdr = request.headers.get("authorization") || "";
          const m = authHdr.match(/^Bearer\s+(\S+)$/i);
          if (!m) {
            return jsonResponse({ error: "invalid_authorization_header" }, 401);
          }
          const rawToken = m[1];
          if (!rawToken.startsWith("vc_oss_")) {
            return jsonResponse({ error: "invalid_token_format" }, 401);
          }
          const rest = rawToken.slice("vc_oss_".length);
          const dotIdx = rest.indexOf(".");
          if (dotIdx <= 0 || dotIdx === rest.length - 1) {
            return jsonResponse({ error: "malformed_token_segments" }, 401);
          }
          let payloadStr = "";
          let claims = null;
          try {
            payloadStr = base64UrlToString(rest.slice(0, dotIdx));
            claims = JSON.parse(payloadStr);
          } catch {
            return jsonResponse({ error: "invalid_token_payload" }, 401);
          }
          const sigValid = await verifyEd25519Hex(publisherHex, "VERICULL-TOKEN-V4\n" + payloadStr, rest.slice(dotIdx + 1));
          if (!sigValid) {
            return jsonResponse({ error: "invalid_token_signature" }, 401);
          }
          const nowSec = Math.floor(Date.now() / 1000);
          if (!/^tkn_[0-9a-f]{16}$/.test(claims?.tid) || !Number.isInteger(claims.exp) || nowSec >= claims.exp) {
            return jsonResponse({ error: "token_expired" }, 401);
          }
          const revResp = await tokenStoreRequest(env, claims.tid, "/revoke", {});
          const revData = await revResp.json();
          if (!revData.ok) {
            return jsonResponse({ error: revData.error || "token_revoke_failed" }, revData.status || 401);
          }
          return jsonResponse({
            status: "revoked",
            token_id: revData.token_id,
            revoked: true,
            revoked_at: revData.revoked_at,
          });
        }

        // 3. Adjudicate & Ed25519-Sign Single Candidate Dossier
        if (url.pathname === "/api/v1/adjudicate" && request.method === "POST") {
          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          if (!privKey) {
            return jsonResponse(
              { error: "signing_key_unconfigured", detail: "VERICULL_ED25519_PKCS8_B64 must match the signed reference bundle." },
              503
            );
          }
          if (!hasKvStore(env)) {
            return jsonResponse(
              { error: "kv_store_unconfigured", detail: "VERICULL_STORE KV binding is required." },
              503
            );
          }

          const parsed = await readBoundedJson(request);
          if (parsed.error) return parseErrorResponse(parsed);

          // Validation, sealing and the receipt size check all run before the token is charged.
          const norm = normalizeRecordInput(parsed.data, "LIVE-API-0001", false);
          if (norm.error) return jsonResponse({ error: "invalid_record", detail: norm.error }, 400);

          // R2 P2-N5: a supplied credential is checked (without charging) before any adjudication.
          const admission = await checkOptionalBearerHeader(request, publisherHex, env, false);
          if (admission.errorResponse) return admission.errorResponse;
          // R2 V2-5: persistence is decided before charging.
          const planned = receiptLifetime(admission);

          const { dossier } = await sealAndSignRecord(norm.record, refDoc, privKey, publisherHex);
          const receiptId = "rcpt_" + randomHex(12);
          const receiptUrl = new URL(`/api/v1/receipts/${receiptId}`, request.url).toString();

          const buildPayload = (authCheck, lifetime, retention) => ({
            status: "adjudicated",
            schema: refDoc.schema,
            receipt_id: lifetime?.persist ? receiptId : null,
            receipt_url: lifetime?.persist ? receiptUrl : null,
            persisted: Boolean(lifetime?.persist),
            receipt_expires_at: lifetime?.persist ? lifetime.expiresAt : null,
            evidence_retention: retention || null,
            workspace: workspaceBlock(authCheck),
            signing: {
              algorithm: "Ed25519 (RFC 8032)",
              public_key_hex: publisherHex,
              public_key_fingerprint_sha256: refDoc.signing.public_key_fingerprint_sha256,
            },
            dossier,
          });
          const draftBytes = issuedReceiptBytes(buildPayload(null, DRAFT_LIFETIME, "token_bound_full_evidence"));
          if (draftBytes > MAX_ISSUED_RECEIPT_BYTES) return receiptTooLarge(draftBytes);

          const authCheck = await checkOptionalBearerHeader(request, publisherHex, env);
          if (authCheck.errorResponse) return authCheck.errorResponse;

          let lifetime = receiptLifetime(authCheck);
          if (!planned.persist) lifetime = planned;
          const retention = lifetime.persist ? evidenceRetention(authCheck, parsed.data) : "not_persisted";
          let payload = buildPayload(authCheck, lifetime, retention);

          try {
            await persistReceiptRecord(env.VERICULL_STORE, receiptId, payload, authCheck, lifetime, retention, {
              privateKey: privKey,
              pubHex: publisherHex,
            });
          } catch (storeErr) {
            // R3-5: the call is already charged and the result is already signed. A storage
            // failure must not turn it into an HTTP 500: the signed result is delivered unstored,
            // with no retrieval ID or URL.
            lifetime = UNSTORED_LIFETIME;
            payload = { ...buildPayload(authCheck, lifetime, "not_persisted"), storage_error: STORAGE_ERROR_CODE };
          }
          return jsonResponse(payload, 200, receiptHeaders(receiptId, authCheck, lifetime));
        }

        // 4. SARIF 2.1.0 Pull-Request Merge Gate (exactly one of `{ sarif, files? }`, a top-level
        // SARIF document, or `{ candidates }`)
        if (url.pathname === "/api/v1/sarif-gate" && request.method === "POST") {
          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          if (!privKey) {
            return jsonResponse(
              { error: "signing_key_unconfigured", detail: "VERICULL_ED25519_PKCS8_B64 must match the signed reference bundle." },
              503
            );
          }
          if (!hasKvStore(env)) {
            return jsonResponse(
              { error: "kv_store_unconfigured", detail: "VERICULL_STORE KV binding is required." },
              503
            );
          }

          const parsed = await readBoundedJson(request);
          if (parsed.error) return parseErrorResponse(parsed);

          const invalidPayload = (detail) =>
            jsonResponse(
              {
                error: "invalid_sarif_payload",
                detail:
                  detail ||
                  "Expected exactly one of { sarif: { runs: [...] }, files?: {...} }, a top-level SARIF document, or { candidates: [...] }",
              },
              400
            );
          const data = parsed.data;
          if (!isPlainObject(data)) return invalidPayload();

          const hasCandidates = data.candidates !== undefined;
          const hasWrappedSarif = data.sarif !== undefined;
          const hasTopLevelRuns = data.runs !== undefined;
          let topSarif = null;
          if (hasWrappedSarif) {
            if (isPlainObject(data.sarif) && Array.isArray(data.sarif.runs)) topSarif = data.sarif;
          } else if (hasTopLevelRuns && Array.isArray(data.runs)) {
            topSarif = data;
          }

          // An unfinished or malformed scan is refused whatever else the request carries (V2-2),
          // before any quota is consumed or any finding is dropped (`H03`).
          if (topSarif && topSarif.runs.every((run) => isPlainObject(run))) {
            const inv = validateSarifInvocations(topSarif);
            if (!inv.ok) {
              return jsonResponse(
                {
                  error: inv.error,
                  run_index: inv.run_index,
                  detail:
                    inv.error === "incomplete_sarif_run"
                      ? "A SARIF run reports invocations[].executionSuccessful=false. An unfinished scan cannot pass the gate; rerun the scanner."
                      : inv.detail,
                },
                400
              );
            }
          }
          if (data.scan_incomplete === true) {
            return jsonResponse(
              {
                error: "incomplete_sarif_run",
                detail: "The client reports an unfinished scan; it cannot pass the gate.",
              },
              400
            );
          }

          // V2-1 / R2 V2-1: the supplied input modes are counted once. Exactly one of { candidates },
          // { sarif, files? } or a top-level SARIF document is required; any other count (zero, two
          // or three), or `files` next to `candidates`, gets the same exactly-one-mode error.
          const modeCount = [hasCandidates, hasWrappedSarif, hasTopLevelRuns].filter(Boolean).length;
          if (modeCount !== 1 || (hasCandidates && data.files !== undefined)) {
            return jsonResponse(
              {
                error: "ambiguous_sarif_input",
                input_modes_supplied: modeCount,
                detail:
                  "Send exactly one of { candidates: [...] } or a SARIF document ({ sarif, files? } or top-level runs).",
              },
              400
            );
          }

          let scanRef = null;
          if (data.scan_ref !== undefined) {
            const sr = validateScanRef(data.scan_ref);
            if (sr.error) return jsonResponse({ error: "invalid_scan_ref", detail: sr.error }, 400);
            scanRef = sr.scanRef;
          }

          let inputMode;
          let totalIncomingResults = 0;
          let files = {};
          let requestBoundValue;
          if (hasCandidates) {
            if (!Array.isArray(data.candidates)) return invalidPayload("candidates must be an array");
            // Candidate adjudication: no scanner provenance is claimed for this mode.
            inputMode = "candidates";
            totalIncomingResults = data.candidates.length;
            requestBoundValue = data.candidates;
          } else {
            if (!topSarif) return invalidPayload("sarif must be an object with a runs array");
            const logErr = validateSarifLog(topSarif);
            if (logErr) {
              return jsonResponse(
                logErr.run_index === undefined
                  ? { error: logErr.error, detail: logErr.detail }
                  : { error: logErr.error, run_index: logErr.run_index, detail: logErr.detail },
                400
              );
            }
            if (data.files !== undefined) {
              if (!isPlainObject(data.files)) return invalidPayload("files must be an object mapping artifact URIs to text");
              files = data.files;
            }
            inputMode = "sarif";
            for (const run of topSarif.runs) totalIncomingResults += run.results.length;
            requestBoundValue = { files, sarif: topSarif };
          }

          if (totalIncomingResults > MAX_SARIF_RESULTS) {
            return jsonResponse(
              {
                error: "sarif_batch_limit_exceeded",
                max_results: MAX_SARIF_RESULTS,
                received_results: totalIncomingResults,
                detail: `Edge SARIF gate accepts at most ${MAX_SARIF_RESULTS} findings per request; split the batch or run offline vericull local-sarif.`,
              },
              413
            );
          }

          // R2 P2-N5: credentials are checked (without charging) before mapping, adjudication or
          // signing; anonymous work has its own, smaller admission budget.
          const admission = await checkOptionalBearerHeader(request, publisherHex, env, false);
          if (admission.errorResponse) return admission.errorResponse;
          if (!admission.authenticated && totalIncomingResults > MAX_ANONYMOUS_SARIF_RESULTS) {
            return jsonResponse(
              {
                error: "anonymous_batch_limit_exceeded",
                max_anonymous_results: MAX_ANONYMOUS_SARIF_RESULTS,
                received_results: totalIncomingResults,
                detail: "Anonymous requests gate a smaller batch; send a vc_oss_ Bearer token for up to " +
                  `${MAX_SARIF_RESULTS} findings.`,
              },
              413
            );
          }
          const planned = receiptLifetime(admission);

          // V1-1: bind the signed gate decision to the exact request input.
          let requestCandidatesSha256;
          try {
            requestCandidatesSha256 = await sha256Hex(
              SARIF_REQUEST_DIGEST_PREFIX + canonicalJsonValue(requestBoundValue)
            );
          } catch (canonErr) {
            return invalidPayload(`request cannot be canonicalized: ${String(canonErr?.message || canonErr)}`);
          }

          const rawCandidates = [];
          try {
            if (inputMode === "candidates") {
              for (const c of data.candidates) rawCandidates.push(c);
            } else {
              for (const cand of sarifToRawCandidates(topSarif, files)) rawCandidates.push(cand);
            }
          } catch (sarifExtractErr) {
            return jsonResponse(
              { error: "invalid_sarif_result", detail: String(sarifExtractErr?.message || sarifExtractErr) },
              400
            );
          }
          if (rawCandidates.length !== totalIncomingResults) {
            return jsonResponse(
              {
                error: "sarif_result_count_mismatch",
                accepted_results: totalIncomingResults,
                mapped_results: rawCandidates.length,
              },
              500
            );
          }

          const records = [];
          let sourceBytesEstimate = 0;
          for (let i = 0; i < rawCandidates.length; i++) {
            const norm = normalizeRecordInput(rawCandidates[i], `SARIF-${i + 1}`, true);
            if (norm.error) {
              return jsonResponse({ error: "invalid_sarif_result", detail: norm.error }, 400);
            }
            records.push(norm.record);
            sourceBytesEstimate += encoder.encode(JSON.stringify(norm.record.source_snippet)).length;
          }
          // Cheap lower bound first, so an oversized batch is refused before anything is signed (V2-4).
          if (sourceBytesEstimate > MAX_ISSUED_RECEIPT_BYTES) return receiptTooLarge(sourceBytesEstimate);

          const dossiers = [];
          let culledHallucinations = 0;
          let quarantinedHolds = 0;
          let blockingFindings = 0;
          let confirmedFindings = 0;

          for (const record of records) {
            const { dossier } = await sealAndSignRecord(record, refDoc, privKey, publisherHex);
            dossiers.push(dossier);
            // R4-5: a confirmed deterministic verdict (2 or 4) is classified before the router
            // score is looked at, so a low score never counts a confirmed finding as a cull.
            const bucket = gateBucket(dossier.verdict_state, dossier.router_action);
            // R5-5: a deterministic confirmation and a score-driven escalation both block, and
            // they are counted and signed separately under gate policy v2.
            if (gateBucketV2(dossier.verdict_state, dossier.router_action) === "confirmed") confirmedFindings++;
            if (bucket === "blocking") blockingFindings++;
            else if (bucket === "culled") culledHallucinations++;
            else if (bucket === "quarantined") quarantinedHolds++;
            else {
              return jsonResponse({ error: "invalid_adjudication_state", case_id: dossier.case_id }, 500);
            }
          }
          if (dossiers.length !== totalIncomingResults) {
            return jsonResponse(
              {
                error: "sarif_result_count_mismatch",
                accepted_results: totalIncomingResults,
                sealed_results: dossiers.length,
              },
              500
            );
          }

          const reviewRequired = culledHallucinations + quarantinedHolds;
          const gateStatus = sarifGateStatus(blockingFindings, reviewRequired);
          const gatePassed = gateStatus === "PASSED";
          // R2 V1-1 (contract C4): the gate schema and the adjudicated inputs are inside the signed
          // summary, next to the request digest.
          const summary = {
            total_sarif_results: totalIncomingResults,
            culled_unanchored: culledHallucinations,
            quarantined_holds: quarantinedHolds,
            ...gatePolicySummaryFields(confirmedFindings, blockingFindings - confirmedFindings),
            review_required: reviewRequired,
            gate_status: gateStatus,
            input_mode: inputMode,
            request_candidates_sha256: requestCandidatesSha256,
            receipt_schema: SARIF_GATE_RECEIPT_SCHEMA,
            adjudication_inputs_sha256: await adjudicationInputsSha256(dossiers),
            ...(scanRef ? { scan_ref: scanRef } : {}),
          };

          // R2 V1-2: new batches use the v4.1 manifest, whose signature covers the digests of the
          // model and catalog that adjudicated them. Legacy v4 receipts stay verify-only.
          const receiptHashes = dossiers.map((d) => d.record_sha256);
          const bundlePayload = buildBundleMessage(
            receiptHashes,
            BUNDLE_MANIFEST_V4_1,
            refTrust.digests.trees,
            refTrust.digests.catalog
          );
          const gateBundleSha256 = await sha256Hex(bundlePayload);
          const bundleSignatureHex = await signUtf8Ed25519Hex(privKey, bundlePayload);

          const gateEnvelopeMsg = buildSarifGateCanonicalMessage(
            gateBundleSha256,
            gatePassed,
            summary
          );
          const gateEnvelopeSignatureHex = await signUtf8Ed25519Hex(privKey, gateEnvelopeMsg);

          const receiptId = "rcpt_" + randomHex(12);
          const receiptUrl = new URL(`/api/v1/receipts/${receiptId}`, request.url).toString();

          const buildPayload = (authCheck, lifetime, retention) => ({
            status: "sarif_gated",
            schema: SARIF_GATE_RECEIPT_SCHEMA,
            receipt_id: lifetime?.persist ? receiptId : null,
            receipt_url: lifetime?.persist ? receiptUrl : null,
            persisted: Boolean(lifetime?.persist),
            receipt_expires_at: lifetime?.persist ? lifetime.expiresAt : null,
            evidence_retention: retention || null,
            gate_passed: gatePassed,
            bundle_sha256: gateBundleSha256,
            workspace: workspaceBlock(authCheck),
            summary,
            signing: {
              algorithm: "Ed25519 (RFC 8032)",
              public_key_hex: publisherHex,
              public_key_fingerprint_sha256: refDoc.signing.public_key_fingerprint_sha256,
              bundle_manifest: BUNDLE_MANIFEST_V4_1,
              model_trees_sha256: refTrust.digests.trees,
              pattern_catalog_sha256: refTrust.digests.catalog,
              bundle_sha256: gateBundleSha256,
              bundle_signature_hex: bundleSignatureHex,
              gate_signature_hex: gateEnvelopeSignatureHex,
            },
            dossiers,
          });
          const draftBytes = issuedReceiptBytes(buildPayload(null, DRAFT_LIFETIME, "token_bound_full_evidence"));
          if (draftBytes > MAX_ISSUED_RECEIPT_BYTES) return receiptTooLarge(draftBytes);

          const authCheck = await checkOptionalBearerHeader(request, publisherHex, env);
          if (authCheck.errorResponse) return authCheck.errorResponse;

          let lifetime = receiptLifetime(authCheck);
          if (!planned.persist) lifetime = planned;
          const retention = lifetime.persist ? evidenceRetention(authCheck, data) : "not_persisted";
          let payload = buildPayload(authCheck, lifetime, retention);

          try {
            await persistReceiptRecord(env.VERICULL_STORE, receiptId, payload, authCheck, lifetime, retention, {
              privateKey: privKey,
              pubHex: publisherHex,
            });
          } catch (storeErr) {
            // R3-5: the call is already charged and the result is already signed. A storage
            // failure must not turn it into an HTTP 500: the signed result is delivered unstored,
            // with no retrieval ID or URL.
            lifetime = UNSTORED_LIFETIME;
            payload = { ...buildPayload(authCheck, lifetime, "not_persisted"), storage_error: STORAGE_ERROR_CODE };
          }
          return jsonResponse(payload, 200, receiptHeaders(receiptId, authCheck, lifetime));
        }

        // 5. Unified Vericull 5-Service Suite Endpoints (`POST /api/v1/suite/<service>`)
        if (url.pathname.startsWith("/api/v1/suite/") && request.method === "POST") {
          const serviceId = url.pathname.slice("/api/v1/suite/".length).trim();
          const validServices = [
            "audit",
            "arena",
            "rtl-prove",
            "route-budget",
            "memory-promote",
          ];
          if (!validServices.includes(serviceId)) {
            return jsonResponse({ error: "unknown_suite_service", valid_services: validServices }, 404);
          }

          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          if (!privKey) {
            return jsonResponse(
              { error: "signing_key_unconfigured", detail: "VERICULL_ED25519_PKCS8_B64 must match the signed reference bundle." },
              503
            );
          }

          const parsed = await readBoundedJson(request);
          if (parsed.error) return parseErrorResponse(parsed);

          // R2 P2-N5: a supplied credential is checked (without charging) before the service runs.
          const admission = await checkOptionalBearerHeader(request, publisherHex, env, false);
          if (admission.errorResponse) return admission.errorResponse;

          // The service runs, is signed and is size-checked before the token is charged.
          let resultBody = null;
          try {
            if (serviceId === "audit") resultBody = runAuditGate(parsed.data);
            else if (serviceId === "arena") resultBody = runRedteamArena(parsed.data);
            else if (serviceId === "rtl-prove") resultBody = await runRtlProver(parsed.data);
            else if (serviceId === "route-budget") {
              resultBody = runCostRouter(
                parsed.data,
                refDoc.router_model,
                refDoc.pattern_catalog
              );
            } else if (serviceId === "memory-promote") {
              resultBody = await runMemoryPromoter(parsed.data);
            }
          } catch (validationErr) {
            return jsonResponse(
              {
                error: "suite_validation_failed",
                service: serviceId,
                detail: String(validationErr?.message || validationErr),
              },
              400
            );
          }

          // N6: every new Suite receipt is v4.1 and signs the digest of the exact request, so a
          // client can tell this receipt from one issued for a different request with an equal
          // result.
          let inputSha256;
          try {
            inputSha256 = await suiteInputSha256(serviceId, parsed.data);
          } catch (digestErr) {
            return jsonResponse(
              { error: "suite_validation_failed", service: serviceId, detail: String(digestErr?.message || digestErr) },
              400
            );
          }
          const canonicalMsg = buildSuiteCanonicalMessage(serviceId, resultBody, inputSha256);
          const receiptSha256 = await sha256Hex(canonicalMsg);
          const sigHex = await signUtf8Ed25519Hex(privKey, canonicalMsg);
          const receiptId = "rcpt_" + randomHex(12);
          const receiptUrl = new URL(`/api/v1/receipts/${receiptId}`, request.url).toString();

          // R2 V2-8 / P2-N4: the signed `result` is the whole receipt and cannot be redacted without
          // breaking its signature. An anonymous suite receipt is therefore returned directly and
          // stored only on explicit opt-in (`?retain_raw_evidence=true`); a token-bound receipt is
          // stored for its owner. Without KV nothing is stored and no retrieval URL is advertised.
          const optIn = url.searchParams.get("retain_raw_evidence") === "true";
          const buildSuiteReceipt = (lifetime, retention) => ({
            schema: SUITE_RECEIPT_SCHEMA_V4_1,
            service: serviceId,
            input_sha256: inputSha256,
            receipt_id: lifetime?.persist ? receiptId : null,
            receipt_url: lifetime?.persist ? receiptUrl : null,
            persisted: Boolean(lifetime?.persist),
            receipt_expires_at: lifetime?.persist ? lifetime.expiresAt : null,
            evidence_retention: retention,
            result: resultBody,
            receipt_sha256: receiptSha256,
            signer_pubkey_hex: publisherHex,
            ed25519_signature_hex: sigHex,
          });
          const receiptBytes = issuedReceiptBytes(buildSuiteReceipt(DRAFT_LIFETIME, "token_bound_full_evidence"));
          if (receiptBytes > MAX_ISSUED_RECEIPT_BYTES) return receiptTooLarge(receiptBytes);

          const authCheck = await checkOptionalBearerHeader(request, publisherHex, env);
          if (authCheck.errorResponse) return authCheck.errorResponse;

          const wantsStorage = hasKvStore(env) && (authCheck.authenticated || optIn);
          let lifetime = wantsStorage ? receiptLifetime(authCheck) : { persist: false, expiresAt: null };
          if (wantsStorage && !receiptLifetime(admission).persist) lifetime = { persist: false, expiresAt: null };
          const retention = lifetime.persist
            ? authCheck.authenticated
              ? "token_bound_full_evidence"
              : "bearer_full_evidence"
            : "not_persisted";
          let suiteReceipt = buildSuiteReceipt(lifetime, retention);
          if (lifetime.persist) {
            try {
              await persistReceiptRecord(env.VERICULL_STORE, receiptId, suiteReceipt, authCheck, lifetime, retention, {
                privateKey: privKey,
                pubHex: publisherHex,
              });
            } catch (storeErr) {
              // R3-5: the call is already charged and the result is already signed. A storage
              // failure must not turn it into an HTTP 500: the signed receipt is delivered
              // unstored, with no retrieval ID or URL.
              lifetime = UNSTORED_LIFETIME;
              suiteReceipt = { ...buildSuiteReceipt(lifetime, "not_persisted"), storage_error: STORAGE_ERROR_CODE };
            }
          }
          return jsonResponse(suiteReceipt, 200, receiptHeaders(receiptId, authCheck, lifetime));
        }

        // 6. Retrieve Stored Signed Receipt by Capability ID (`M10` tenant-isolated when authenticated)
        if (url.pathname.startsWith("/api/v1/receipts/") && request.method === "GET") {
          if (!hasKvStore(env)) {
            return jsonResponse(
              { error: "kv_store_unconfigured", detail: "VERICULL_STORE KV binding is required." },
              503
            );
          }
          const receiptId = url.pathname.slice("/api/v1/receipts/".length).trim();
          if (!/^rcpt_[0-9a-f]{24}$/.test(receiptId)) {
            return jsonResponse({ error: "invalid_receipt_id" }, 400);
          }
          const stored = await env.VERICULL_STORE.get(`receipt:${receiptId}`);
          if (!stored) {
            return jsonResponse({ error: "receipt_not_found", receipt_id: receiptId }, 404);
          }

          let outBodyStr = stored;
          const parsedKv = JSON.parse(stored);
          if (parsedKv && parsedKv._vericull_kv_v4 === 1) {
            if (parsedKv.owner_token_id) {
              const authHdr = request.headers.get("authorization") || "";
              const m = authHdr.match(/^Bearer\s+(\S+)$/i);
              if (!m) {
                return jsonResponse(
                  {
                    error: "receipt_auth_required",
                    detail: "Authenticated workspace receipts require the issuing Bearer token.",
                  },
                  403
                );
              }
              const tokCheck = await verifyAndLoadBearerToken(
                m[1],
                publisherHex,
                env,
                false
              );
              if (!tokCheck.ok) {
                return jsonResponse({ error: tokCheck.error }, tokCheck.status);
              }
              if (tokCheck.record.token_id !== parsedKv.owner_token_id) {
                return jsonResponse(
                  { error: "receipt_forbidden", detail: "Token does not own this receipt." },
                  403
                );
              }
            }
            outBodyStr = JSON.stringify(parsedKv.body, null, 2);
          }

          const dlReceipt = url.searchParams.get("download") === "1";
          return new Response(outBodyStr, {
            status: 200,
            headers: {
              "content-type": "application/json; charset=utf-8",
              "content-disposition": dlReceipt
                ? `attachment; filename="${receiptId}.json"`
                : "inline",
              "cache-control": "no-store",
              "access-control-allow-origin": "*",
              ...SECURITY_HEADERS,
            },
          });
        }

        // 7. Verify Signed Suite Receipt, Attestation, Bundle/SARIF Report, or Single Dossier (`H05`, `M17`)
        if (url.pathname === "/api/v1/verify" && request.method === "POST") {
          const parsed = await readBoundedJson(request, MAX_VERIFY_BODY_BYTES);
          if (parsed.error) return parseErrorResponse(parsed);
          if (!parsed.data || typeof parsed.data !== "object") {
            return jsonResponse({ valid: false, reason: "payload must be an object" }, 400);
          }
          // The document under test must not choose the key it is checked against. A caller may
          // name another key to learn whether the signature matches it, but only the key pinned
          // by this server's signed reference bundle makes a document `valid`.
          const pinnedHex = String(publisherHex).toLowerCase();
          const pubHex = String(parsed.data?.public_key_hex || pinnedHex).toLowerCase();
          const keyIsPinned = pubHex === pinnedHex;
          const trust = {
            key_trust: keyIsPinned ? "publisher_pinned" : "caller_supplied_untrusted",
            verified_with_public_key_hex: pubHex,
            publisher_public_key_hex: pinnedHex,
          };

          // 7-. R2 V2-8: a stored `digests_only` receipt is verified through its signed digest
          // receipt; the redacted body must equal what that receipt signs. No replay is possible.
          if (parsed.data?.schema === DIGEST_RECEIPT_SCHEMA || isPlainObject(parsed.data?.digest_receipt)) {
            const wrapped = parsed.data.schema !== DIGEST_RECEIPT_SCHEMA;
            const dr = wrapped ? parsed.data.digest_receipt : parsed.data;
            const vDr = await verifyDigestReceipt(dr, pubHex);
            let redactedBodyMatches = null;
            if (wrapped && vDr.valid) {
              // R3-3: the wrapper must be exactly the stored body this receipt authenticates: every
              // displayed record, stage, count, offset and run field, the receipt ID and the kind.
              let expected = null;
              try {
                expected = canonicalJsonValue(digestReceiptStoredBody(dr));
              } catch {
                expected = null;
              }
              let submitted = null;
              try {
                submitted = canonicalJsonValue(parsed.data);
              } catch {
                submitted = null;
              }
              redactedBodyMatches = expected !== null && submitted !== null && expected === submitted;
            }
            return jsonResponse({
              valid: Boolean(vDr.valid && keyIsPinned && redactedBodyMatches !== false),
              ...trust,
              signature_matches_supplied_key: Boolean(vDr.valid),
              schema: DIGEST_RECEIPT_SCHEMA,
              verification_scope: DIGEST_RECEIPT_SCOPE,
              replay_verified: false,
              ed25519_valid: Boolean(vDr.sigValid),
              digest_receipt_sha256_matches: Boolean(vDr.shaMatches),
              redacted_body_matches: redactedBodyMatches,
              records_total: Array.isArray(dr?.records) ? dr.records.length : 0,
              reason: vDr.reason || (redactedBodyMatches === false ? "redacted_body_differs_from_digest_receipt" : ""),
            });
          }

          // 7a. Suite Receipt (`vericull.suite-receipt.v4.1`, or the verify-only legacy `v4`)
          if (
            parsed.data?.schema === SUITE_RECEIPT_SCHEMA_V4_1 ||
            parsed.data?.schema === SUITE_RECEIPT_SCHEMA_V4
          ) {
            const vSuite = await verifySuiteReceiptWeb(parsed.data, pubHex);
            return jsonResponse({
              valid: Boolean(vSuite.valid && keyIsPinned),
              ...trust,
              signature_matches_supplied_key: Boolean(vSuite.valid),
              schema: parsed.data.schema,
              // N6: only a v4.1 receipt binds the request digest into the signature.
              input_bound: Boolean(vSuite.valid && vSuite.inputBound),
              input_sha256: vSuite.inputBound ? parsed.data.input_sha256 : null,
              ...(vSuite.reason ? { reason: vSuite.reason } : {}),
              service: parsed.data.service,
              ed25519_valid: Boolean(vSuite.sigValid),
              receipt_sha256_matches: Boolean(vSuite.shaMatches),
              computed_receipt_sha256: vSuite.computedSha,
              unsigned_fields: unsignedSuiteFields(parsed.data),
            });
          }

          // 7b. Enclave / Deployment Attestation (`vericull.attestation-receipt.v4`)
          if (
            parsed.data?.schema === "vericull.attestation-receipt.v4" ||
            (parsed.data?.attestation && typeof parsed.data.attestation === "object")
          ) {
            const att = parsed.data.attestation;
            if (!att || typeof att !== "object") {
              return jsonResponse({ valid: false, reason: "missing attestation object" }, 400);
            }
            const attMsg = "VERICULL-ATTEST-V4\n" + canonicalJsonValue(att);
            const computedSha = await sha256Hex(attMsg);
            const shaMatches = computedSha === parsed.data.receipt_sha256;
            const signerHex = String(
              parsed.data.signer_pubkey_hex || parsed.data.signing?.public_key_hex || ""
            ).toLowerCase();
            const signerMatches = !signerHex || signerHex === pubHex;
            const sigValid = await verifyEd25519Hex(
              pubHex,
              attMsg,
              String(parsed.data.ed25519_signature_hex || "")
            );
            return jsonResponse({
              valid: Boolean(shaMatches && signerMatches && sigValid && keyIsPinned),
              ...trust,
              signature_matches_supplied_key: Boolean(shaMatches && signerMatches && sigValid),
              schema: "vericull.attestation-receipt.v4",
              reference_id: att.reference_id || null,
              ed25519_valid: sigValid,
              receipt_sha256_matches: shaMatches,
              computed_receipt_sha256: computedSha,
            });
          }

          // 7c. Full Bundle (`forensic-dossiers.json` or `/api/v1/sarif-gate` signed bundle)
          if ("dossiers" in parsed.data) {
            if (!Array.isArray(parsed.data.dossiers)) {
              return jsonResponse({ valid: false, reason: "dossiers must be an array" }, 400);
            }
            // V1-2: an embedded model is a pair. Neither or both may be supplied; exactly one is
            // refused before the trusted pair is substituted, and both must equal that pair.
            const embeddedCount = ["router_model", "pattern_catalog"].filter((f) => f in parsed.data).length;
            if (embeddedCount === 1) {
              return jsonResponse({
                valid: false,
                reason: "incomplete embedded model: router_model and pattern_catalog must be embedded together",
              });
            }
            for (const field of ["router_model", "pattern_catalog"]) {
              if (field in parsed.data && canonicalJsonValue(parsed.data[field]) !== canonicalJsonValue(refDoc[field])) {
                return jsonResponse({ valid: false, reason: `${field} differs from the server reference` });
              }
            }
            const bundleDoc = {
              ...parsed.data,
              router_model: refDoc.router_model,
              pattern_catalog: refDoc.pattern_catalog,
            };
            const requireGateSig = parsed.data.status === "sarif_gated";
            const bVer = await verifyFullBundle(
              bundleDoc,
              parsed.data.pinned_bundle_sha256 || null,
              pubHex,
              { requireGateSig }
            );
            // R5-4 (R6): a gate receipt names the policy it replayed under and today's
            // classification of the same findings. Only a v2 receipt is a live decision
            // (`live_decision`); a receipt that verifies under a historical rule stays valid as
            // an archival record (`archival`), with `currentClassification` beside its signed
            // summary so its historical status is never read as the current one.
            const gateTrusted = Boolean(requireGateSig && bVer.allIntact && keyIsPinned && bVer.gateMatches);
            const gateView = gateTrusted
              ? gateDecisionView(bVer.gatePolicy, bVer.gateCurrentClassification)
              : { policy: "", live: false, archival: false, currentClassification: null };
            return jsonResponse({
              valid: Boolean(bVer.allIntact && keyIsPinned),
              ...trust,
              signature_matches_supplied_key: Boolean(bVer.allIntact),
              schema: parsed.data.schema || refDoc.schema,
              ed25519_valid: bVer.bundleSigValid,
              bundle_matches: bVer.bundleMatches,
              gate_matches: bVer.gateMatches,
              gate_reason: bVer.gateReason || "",
              policy: gateTrusted ? gateView.policy || null : null,
              currentClassification: gateTrusted ? gateView.currentClassification : null,
              live_decision: Boolean(gateTrusted && gateView.live),
              archival: Boolean(gateTrusted && gateView.archival),
              legacy_receipt: Boolean(bVer.legacyReceipt),
              receipt_schema: bVer.receiptSchema ?? null,
              adjudication_inputs_match: bVer.adjudicationInputsMatch ?? null,
              model_matches: Boolean(bVer.modelMatches),
              computed_bundle_sha256: bVer.computedBundleSha256,
              dossiers_verified: bVer.results.filter((r) => r.intact).length,
              dossiers_total: bVer.results.length,
            });
          }

          // 7d. Single Dossier Receipt (`{ dossier: ... }` or standalone dossier object)
          const target = parsed.data?.dossier || parsed.data;
          if (
            !target ||
            typeof target !== "object" ||
            typeof target.source_snippet !== "string" ||
            !Array.isArray(target.claims)
          ) {
            return jsonResponse(
              { valid: false, reason: "dossier requires source_snippet (string) and claims (array)" },
              400
            );
          }

          const dVer = await verifySingleDossierWeb(
            target,
            refDoc.router_model,
            refDoc.pattern_catalog,
            pubHex
          );
          if (dVer.error && !dVer.adjudication) {
            return jsonResponse({ valid: false, reason: dVer.error }, 400);
          }

          return jsonResponse({
            valid: Boolean(dVer.intact && keyIsPinned),
            ...trust,
            signature_matches_supplied_key: Boolean(dVer.intact),
            ed25519_valid: dVer.sigValid,
            vcvd_seal_matches: dVer.sealMatches,
            record_sha256_matches: dVer.shaMatches,
            verdict_matches: Boolean(dVer.verdictMatches),
            router_matches: Boolean(dVer.routerMatches),
            claims_matches: Boolean(dVer.claimsMatches),
            computed_provenance_seal_hash: dVer.adjudication?.provenanceSealHash || "",
            computed_record_sha256: dVer.computedRecordSha256,
            verdict_code: dVer.adjudication?.verdictCode || "INVALID",
            tp_probability: dVer.adjudication?.tpProbability ?? null,
          });
        }

        // 8. Register Open-Source Self-Hosted / Air-Gapped Enclave Deployment & Issue Signed Attestation
        if (url.pathname === "/api/v1/attestations" && request.method === "POST") {
          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          if (!privKey) {
            return jsonResponse(
              { error: "signing_key_unconfigured", detail: "VERICULL_ED25519_PKCS8_B64 must match the signed reference bundle." },
              503
            );
          }
          if (!hasKvStore(env)) {
            return jsonResponse(
              { error: "kv_store_unconfigured", detail: "VERICULL_STORE KV binding is required." },
              503
            );
          }

          const parsed = await readBoundedJson(request);
          if (parsed.error) return parseErrorResponse(parsed);

          const orgName = String(parsed.data?.org_name ?? "").trim();
          const contactEmail = String(parsed.data?.contact_email ?? "").trim();
          const deploymentProfile = String(parsed.data?.deployment_profile ?? "").trim();
          let repoCount = 1;
          if (parsed.data?.repo_count !== undefined) {
            try {
              repoCount = requireNonNegInt(parsed.data.repo_count, "repo_count", 1000000);
              if (repoCount < 1) {
                return jsonResponse(
                  { error: "invalid_repo_count", detail: "repo_count must be >= 1." },
                  400
                );
              }
            } catch (rcErr) {
              return jsonResponse({ error: "invalid_repo_count", detail: String(rcErr.message) }, 400);
            }
          }
          const targetStack = String(parsed.data?.target_stack ?? "").trim();
          const verifierPubkeyHex = String(parsed.data?.verifier_pubkey_hex ?? "")
            .trim()
            .toLowerCase();
          // R2 P2-N3: display-only notes are shortened at a code point boundary.
          const deploymentNotes = truncateWellFormed(String(parsed.data?.deployment_notes ?? "").trim(), 2000);
          for (const [field, value] of [
            ["org_name", orgName],
            ["contact_email", contactEmail],
            ["target_stack", targetStack],
            ["deployment_notes", deploymentNotes],
          ]) {
            if (!isWellFormedText(value)) {
              return jsonResponse({ error: "invalid_utf8", detail: `${field} contains an unpaired UTF-16 surrogate` }, 400);
            }
          }

          if (orgName.length < 2 || orgName.length > 120) {
            return jsonResponse(
              { error: "invalid_org_name", detail: "org_name (2..120 chars) is required." },
              400
            );
          }
          if (!isValidEmail(contactEmail)) {
            return jsonResponse(
              { error: "invalid_email", detail: "Valid contact_email is required." },
              400
            );
          }
          if (!["github-actions", "gitlab-self-hosted", "airgap-c11"].includes(deploymentProfile)) {
            return jsonResponse(
              {
                error: "invalid_deployment_profile",
                detail: "deployment_profile must be github-actions, gitlab-self-hosted, or airgap-c11.",
              },
              400
            );
          }
          if (targetStack.length < 2 || targetStack.length > 200) {
            return jsonResponse(
              { error: "invalid_target_stack", detail: "target_stack (2..200 chars) is required." },
              400
            );
          }
          if (verifierPubkeyHex !== "" && !/^[0-9a-f]{64}$/.test(verifierPubkeyHex)) {
            return jsonResponse(
              {
                error: "invalid_verifier_pubkey_hex",
                detail: "verifier_pubkey_hex must be empty or 64 lowercase hex characters.",
              },
              400
            );
          }

          const now = new Date();
          const ymd = now.toISOString().slice(0, 10).replace(/-/g, "");
          // V2-6: 128 random bits, and an existing record is never overwritten.
          let refId = null;
          for (let attempt = 0; attempt < ATTEST_ID_ATTEMPTS; attempt++) {
            const candidate = `VC-OSS-${ymd}-${randomHex(16).toUpperCase()}`;
            if (!(await env.VERICULL_STORE.get(`attest:${candidate}`))) {
              refId = candidate;
              break;
            }
          }
          if (!refId) {
            return jsonResponse({ error: "reference_id_unavailable", detail: "Retry the registration." }, 503);
          }
          const createdAt = now.toISOString();

          const coreRecord = {
            contact_email: contactEmail,
            created_at: createdAt,
            deployment_notes: deploymentNotes,
            deployment_profile: deploymentProfile,
            org_name: orgName,
            pinned_bundle_sha256: refDoc.bundle_sha256,
            reference_id: refId,
            repo_count: repoCount,
            target_stack: targetStack,
            verifier_pubkey_hex: verifierPubkeyHex || publisherHex,
          };
          const canonicalMsg = "VERICULL-ATTEST-V4\n" + canonicalJsonValue(coreRecord);
          const receiptSha256 = await sha256Hex(canonicalMsg);
          const sigHex = await signUtf8Ed25519Hex(privKey, canonicalMsg);

          const signedAttestation = {
            status: "attested",
            schema: "vericull.attestation-receipt.v4",
            verification_tier: "self_asserted_unverified",
            license: "MIT OR Apache-2.0",
            maintainer: "RISCON Co., Ltd. and Vericull Contributors",
            attestation: coreRecord,
            receipt_sha256: receiptSha256,
            signer_pubkey_hex: publisherHex,
            ed25519_signature_hex: sigHex,
            lookup_url: new URL(`/api/v1/attestations/${refId}`, request.url).toString(),
          };

          await env.VERICULL_STORE.put(`attest:${refId}`, JSON.stringify(signedAttestation), {
            expirationTtl: ATTEST_TTL_SECONDS,
          });

          return jsonResponse(signedAttestation, 201);
        }

        // 9. Retrieve Stored Open-Source Enclave Attestation Receipt by Reference ID
        if (url.pathname.startsWith("/api/v1/attestations/") && request.method === "GET") {
          if (!hasKvStore(env)) {
            return jsonResponse(
              { error: "kv_store_unconfigured", detail: "VERICULL_STORE KV binding is required." },
              503
            );
          }
          const refId = url.pathname.slice("/api/v1/attestations/".length).trim();
          if (!ATTEST_REF_ID_RE.test(refId)) {
            return jsonResponse({ error: "invalid_reference_id" }, 400);
          }
          const stored = await env.VERICULL_STORE.get(`attest:${refId}`);
          if (!stored) {
            return jsonResponse({ error: "attestation_not_found", reference_id: refId }, 404);
          }
          const dlAttest = url.searchParams.get("download") === "1";
          return new Response(stored, {
            status: 200,
            headers: {
              "content-type": "application/json; charset=utf-8",
              "content-disposition": dlAttest
                ? `attachment; filename="${refId}.json"`
                : "inline",
              "cache-control": "no-store",
              "access-control-allow-origin": "*",
              ...SECURITY_HEADERS,
            },
          });
        }

        // 9b. Strict v5 Attestation Lookup (strictly 128-bit / 32-hex reference IDs; refuses legacy 8-hex)
        if (url.pathname.startsWith("/api/v5/attestations/") && request.method === "GET") {
          if (!hasKvStore(env)) {
            return jsonResponse(
              { error: "kv_store_unconfigured", detail: "VERICULL_STORE KV binding is required." },
              503
            );
          }
          const refId = url.pathname.slice("/api/v5/attestations/".length).trim();
          if (!ATTEST_REF_ID_V5_RE.test(refId)) {
            return jsonResponse(
              { error: "invalid_reference_id", detail: "v5 attestation lookup requires a 128-bit (32-hex) reference ID." },
              400
            );
          }
          const stored = await env.VERICULL_STORE.get(`attest:${refId}`);
          if (!stored) {
            return jsonResponse({ error: "attestation_not_found", reference_id: refId }, 404);
          }
          return new Response(stored, {
            status: 200,
            headers: {
              "content-type": "application/json; charset=utf-8",
              "cache-control": "no-store",
              "access-control-allow-origin": "*",
              ...SECURITY_HEADERS,
            },
          });
        }

        // 10. ABI 500 (v5): adjudicate one record and sign a `vericull.receipt.v5` bound to the
        // pinned model, catalog and native source digests. The record is adjudicated and digested
        // exactly as sent. This Worker verifies no execution witness, so `has_signed_exec_witness`
        // is always 0 and a body that asserts one is refused, never trusted.
        if (url.pathname === "/api/v5/adjudicate" && request.method === "POST") {
          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          if (!privKey) {
            return jsonResponse(
              { error: "signing_key_unconfigured", detail: "VERICULL_ED25519_PKCS8_B64 must match the signed reference bundle." },
              503
            );
          }
          const parsed = await readBoundedJson(request);
          if (parsed.error) return parseErrorResponse(parsed);
          const body = parsed.data;
          if (isPlainObject(body) && body.retain_raw_evidence === true && !request.headers.get("authorization")) {
            return jsonResponse(
              {
                error: "auth_required_for_raw_retention",
                detail: "Anonymous requests cannot enable retain_raw_evidence on v5 endpoints.",
              },
              401
            );
          }
          const unknown = isPlainObject(body) ? Object.keys(body).filter((k) => k !== "record" && k !== "require_signed_witness") : [];
          if (!isPlainObject(body) || unknown.length || !isPlainObject(body.record)) {
            return jsonResponse(
              { error: "invalid_request", detail: "body must be { record, require_signed_witness? } with no other field", unknown_fields: unknown },
              400
            );
          }
          if (body.require_signed_witness !== undefined && typeof body.require_signed_witness !== "boolean") {
            return jsonResponse({ error: "invalid_request", detail: "require_signed_witness must be a boolean" }, 400);
          }
          // A present `telemetry` must be a plain object: an explicit null is refused, an omitted key is allowed.
          if (Object.prototype.hasOwnProperty.call(body.record, "telemetry") && !isPlainObject(body.record.telemetry)) {
            return jsonResponse({ error: "invalid_request", detail: "VC-R02 violation: telemetry must be an object" }, 400);
          }
          const unknownInRecord = v5UnknownFields(body.record, "record", V5_RECORD_FIELDS, V5_RECORD_CLAIM_FIELDS);
          if (unknownInRecord.length) {
            return jsonResponse(
              { error: "invalid_request", detail: "record, its telemetry or one of its claims carries a field that ABI 500 adjudication does not read", unknown_fields: unknownInRecord },
              400
            );
          }
          // The v4 admission rules gate the record (UTF-8, 1..32 claims, bounds, no caller-chosen grammar).
          const norm = normalizeRecordInput(body.record, "LIVE-V5-0001", false);
          if (norm.error) return jsonResponse({ error: "invalid_record", detail: norm.error }, 400);
          const admission = await checkOptionalBearerHeader(request, publisherHex, env, false);
          if (admission.errorResponse) return admission.errorResponse;

          let receipt;
          try {
            receipt = await issueV5Receipt(
              {
                record: body.record,
                routerModel: refDoc.router_model,
                patternCatalog: refDoc.pattern_catalog,
                modelSha256: refTrust.digests.trees,
                catalogSha256: refTrust.digests.catalog,
                nativeV5SourceSha256: NATIVE_V5_SOURCE_SHA256,
                requireSignedWitness: body.require_signed_witness === true,
              },
              privKey,
              publisherHex
            );
          } catch (v5Err) {
            const detail = String(v5Err?.message || v5Err);
            if (V5_ISSUER_FAULT_RE.test(detail)) throw v5Err;
            return jsonResponse({ error: "v5_validation_failed", detail }, 400);
          }
          const authCheck = await checkOptionalBearerHeader(request, publisherHex, env);
          if (authCheck.errorResponse) return authCheck.errorResponse;
          return jsonResponse(receipt, 200);
        }

        // 11. ABI 500 (v5) Audit Gate: exact micro-dollar amounts (LIM-12) under a signed
        // `vericull.suite-receipt.v5`. A numeric amount above 2^33 is refused with HTTP 400.
        if (url.pathname === "/api/v5/suite/audit" && request.method === "POST") {
          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          if (!privKey) {
            return jsonResponse(
              { error: "signing_key_unconfigured", detail: "VERICULL_ED25519_PKCS8_B64 must match the signed reference bundle." },
              503
            );
          }
          const parsed = await readBoundedJson(request);
          if (parsed.error) return parseErrorResponse(parsed);
          const payload = parsed.data;
          const unknownInPayload = isPlainObject(payload) ? Object.keys(payload).filter((k) => k !== "decision_events") : [];
          if (isPlainObject(payload) && Array.isArray(payload.decision_events)) {
            payload.decision_events.forEach((ev, i) => {
              if (isPlainObject(ev)) unknownInPayload.push(...v5UnknownFields(ev, `decision_events[${i}]`, V5_AUDIT_EVENT_FIELDS, V5_AUDIT_CLAIM_FIELDS));
            });
          }
          if (!isPlainObject(payload) || unknownInPayload.length) {
            return jsonResponse(
              { error: "invalid_request", detail: "body must be { decision_events } with no other field, and no event or claim may carry a field the ABI 500 Audit Gate does not read", unknown_fields: unknownInPayload },
              400
            );
          }
          const admission = await checkOptionalBearerHeader(request, publisherHex, env, false);
          if (admission.errorResponse) return admission.errorResponse;

          let receipt;
          try {
            receipt = await issueV5SuiteReceipt("audit", payload, privKey, publisherHex, {
              routerModel: refDoc.router_model,
              patternCatalog: refDoc.pattern_catalog,
              modelSha256: refTrust.digests.trees,
              catalogSha256: refTrust.digests.catalog,
            });
          } catch (v5Err) {
            const detail = String(v5Err?.message || v5Err);
            if (V5_ISSUER_FAULT_RE.test(detail)) throw v5Err;
            return jsonResponse({ error: "suite_validation_failed", service: "audit", detail }, 400);
          }
          const receiptBytes = issuedReceiptBytes(receipt);
          if (receiptBytes > MAX_ISSUED_RECEIPT_BYTES) return receiptTooLarge(receiptBytes);
          const authCheck = await checkOptionalBearerHeader(request, publisherHex, env);
          if (authCheck.errorResponse) return authCheck.errorResponse;
          return jsonResponse(receipt, 200);
        }

        // 11b. ABI 500 (v5) Numeric & Scientific Calculation Gate (`POST /api/v5/calc-gate`)
        if (url.pathname === "/api/v5/calc-gate" && request.method === "POST") {
          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          if (!privKey) {
            return jsonResponse(
              { error: "signing_key_unconfigured", detail: "VERICULL_ED25519_PKCS8_B64 must match the signed reference bundle." },
              503
            );
          }
          const parsed = await readBoundedJson(request);
          if (parsed.error) return parseErrorResponse(parsed);
          const admission = await checkOptionalBearerHeader(request, publisherHex, env, false);
          if (admission.errorResponse) return admission.errorResponse;
          let receipt;
          try {
            receipt = await issueCalcReceipt(parsed.data, privKey, publisherHex);
          } catch (calcErr) {
            const detail = String(calcErr?.message || calcErr);
            if (V5_ISSUER_FAULT_RE.test(detail)) throw calcErr;
            return jsonResponse({ error: "calc_gate_validation_failed", detail }, 400);
          }
          const receiptBytes = issuedReceiptBytes(receipt);
          if (receiptBytes > MAX_ISSUED_RECEIPT_BYTES) return receiptTooLarge(receiptBytes);
          const authCheck = await checkOptionalBearerHeader(request, publisherHex, env);
          if (authCheck.errorResponse) return authCheck.errorResponse;
          return jsonResponse(receipt, 200, {
            "x-vericull-attestation-tier": "caller_supplied_claims_mechanically_checked",
          });
        }

        // 11c. ABI 500 (v5) 7 RISCON Security-by-Business Gates (`POST /api/v5/family/:business`)
        // Receipts carry signed `result.attestation_tier = "caller_supplied_claims_mechanically_checked"`
        // to distinguish mechanical verification of caller-supplied evidence from live runtime attestation.
        if (url.pathname.startsWith("/api/v5/family/") && request.method === "POST") {
          const business = url.pathname.slice("/api/v5/family/".length).trim();
          if (!FAMILY_BUSINESSES.includes(business)) {
            return jsonResponse({ error: "unknown_family_business", valid_businesses: FAMILY_BUSINESSES }, 404);
          }
          const privKey = await loadEd25519PrivateKey(env, publisherHex);
          if (!privKey) {
            return jsonResponse(
              { error: "signing_key_unconfigured", detail: "VERICULL_ED25519_PKCS8_B64 must match the signed reference bundle." },
              503
            );
          }
          const parsed = await readBoundedJson(request);
          if (parsed.error) return parseErrorResponse(parsed);
          const admission = await checkOptionalBearerHeader(request, publisherHex, env, false);
          if (admission.errorResponse) return admission.errorResponse;
          let receipt;
          try {
            receipt = await issueFamilyGateReceipt(business, parsed.data, privKey, publisherHex);
          } catch (famErr) {
            const detail = String(famErr?.message || famErr);
            if (V5_ISSUER_FAULT_RE.test(detail)) throw famErr;
            return jsonResponse({ error: "family_gate_validation_failed", business, detail }, 400);
          }
          const receiptBytes = issuedReceiptBytes(receipt);
          if (receiptBytes > MAX_ISSUED_RECEIPT_BYTES) return receiptTooLarge(receiptBytes);
          const authCheck = await checkOptionalBearerHeader(request, publisherHex, env);
          if (authCheck.errorResponse) return authCheck.errorResponse;
          return jsonResponse(receipt, 200, {
            "x-vericull-attestation-tier": "caller_supplied_claims_mechanically_checked",
          });
        }

        // 12. ABI 500 (v5) verification. Only the publisher key pinned by this server makes a
        // receipt `valid`; a caller may name another key to learn whether the signature matches
        // it. A supplied pin is never ignored.
        if (url.pathname === "/api/v5/verify" && request.method === "POST") {
          const parsed = await readBoundedJson(request, MAX_VERIFY_BODY_BYTES);
          if (parsed.error) return parseErrorResponse(parsed);
          const body = parsed.data;
          const pinNames = ["expected_model_sha256", "expected_catalog_sha256", "expected_native_v5_source_sha256"];
          const allowed = ["receipt", "public_key_hex", ...pinNames];
          const unknown = isPlainObject(body) ? Object.keys(body).filter((k) => !allowed.includes(k)) : [];
          if (!isPlainObject(body) || unknown.length || !isPlainObject(body.receipt)) {
            return jsonResponse(
              { valid: false, reason: `body must be { receipt, ${allowed.slice(1).join("?, ")}? } with no other field`, unknown_fields: unknown },
              400
            );
          }
          for (const name of allowed.slice(1)) {
            if (name in body && (typeof body[name] !== "string" || !/^[0-9a-f]{64}$/.test(body[name]))) {
              return jsonResponse({ valid: false, reason: `${name} must be 64 lowercase hex characters; a supplied pin is never ignored` }, 400);
            }
          }
          const pinnedHex = String(publisherHex).toLowerCase();
          const pubHex = body.public_key_hex ?? pinnedHex;
          const keyIsPinned = pubHex === pinnedHex;
          const rc = body.receipt;
          const pins = { modelSha256: body.expected_model_sha256, catalogSha256: body.expected_catalog_sha256 };
          const hasAnyModelPin =
            body.expected_model_sha256 !== undefined ||
            body.expected_catalog_sha256 !== undefined ||
            body.expected_native_v5_source_sha256 !== undefined;
          let ver;
          if (rc.schema === RECEIPT_V5_SCHEMA) {
            ver = await verifyV5Receipt(rc, pubHex, { ...pins, nativeV5SourceSha256: body.expected_native_v5_source_sha256 });
          } else if (rc.schema === SUITE_RECEIPT_V5_SCHEMA) {
            ver =
              body.expected_native_v5_source_sha256 !== undefined
                ? { ok: false, reason: "expected_native_v5_source_sha256 cannot be checked: a vericull.suite-receipt.v5 carries no native source digest" }
                : await verifyV5SuiteReceipt(rc, pubHex, pins);
          } else if (rc.schema === CALC_RECEIPT_V5_SCHEMA) {
            ver = hasAnyModelPin
              ? { ok: false, reason: "model/catalog/native pins cannot be checked on vericull.calc-receipt.v5" }
              : await verifyCalcReceipt(rc, pubHex);
          } else if (rc.schema === FAMILY_GATE_RECEIPT_V5_SCHEMA) {
            ver = hasAnyModelPin
              ? { ok: false, reason: "model/catalog/native pins cannot be checked on vericull.family-gate-receipt.v5" }
              : await verifyFamilyGateReceipt(rc, pubHex);
          } else {
            ver = {
              ok: false,
              reason: `schema must be ${RECEIPT_V5_SCHEMA}, ${SUITE_RECEIPT_V5_SCHEMA}, ${CALC_RECEIPT_V5_SCHEMA}, or ${FAMILY_GATE_RECEIPT_V5_SCHEMA}`,
            };
          }
          // Receipt fields are echoed only once the signature has authenticated them.
          const signed = (key) => (ver.ok && key in rc ? rc[key] : null);
          const signedResult = signed("result");
          return jsonResponse({
            valid: Boolean(ver.ok && keyIsPinned),
            reason: ver.ok && !keyIsPinned ? "signature matches the supplied key, which is not the trusted publisher key" : ver.reason,
            trusted_publisher_key: keyIsPinned,
            signature_matches_supplied_key: Boolean(ver.ok),
            verified_with_public_key_hex: pubHex,
            publisher_public_key_hex: pinnedHex,
            schema: signed("schema"),
            abi_version: signed("abi_version"),
            attestation_tier:
              isPlainObject(signedResult) && typeof signedResult.attestation_tier === "string"
                ? signedResult.attestation_tier
                : null,
            model_sha256: signed("model_sha256"),
            catalog_sha256: signed("catalog_sha256"),
            native_v5_source_sha256: signed("native_v5_source_sha256"),
          });
        }

        return jsonResponse(
          {
            error: "not_found",
            endpoints: [
              "/api/v1/health",
              "/api/v1/tokens/issue",
              "/api/v1/tokens/inspect",
              "/api/v1/tokens/revoke",
              "/api/v1/adjudicate",
              "/api/v1/sarif-gate",
              "/api/v1/verify",
              "/api/v1/receipts/:id",
              "/api/v1/attestations",
              "/api/v1/attestations/:id",
              "/api/v1/suite/audit",
              "/api/v1/suite/arena",
              "/api/v1/suite/rtl-prove",
              "/api/v1/suite/route-budget",
              "/api/v1/suite/memory-promote",
              "/api/v5/adjudicate",
              "/api/v5/suite/audit",
              "/api/v5/calc-gate",
              "/api/v5/family/:business",
              "/api/v5/attestations/:id",
              "/api/v5/verify",
            ],
          },
          404
        );
      } catch (err) {
        if (err instanceof ReferenceUntrustedError) {
          return jsonResponse({ error: "reference_bundle_untrusted", detail: String(err.message) }, 503);
        }
        return jsonResponse({ error: "internal_error" }, 500);
      }
    }

    return env.ASSETS.fetch(request);
  },
};
