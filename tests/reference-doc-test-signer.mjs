// tests/reference-doc-test-signer.mjs - re-sign the published reference bundle with a throwaway key
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// R2 N15: the Worker accepts its reference asset only when the bundle and every record verify under
// the independently provisioned publisher key. Test harnesses that pin a throwaway key therefore
// re-sign every record and the bundle with that key (record content is unchanged), and provision the
// same key through the VERICULL_PUBLISHER_PUBLIC_KEY_HEX binding.

import { createHash, createPrivateKey, sign } from "node:crypto";
import { BUNDLE_MANIFEST_V4, buildBundleMessage, buildCanonicalRecordString } from "../public/scripts/verifier-core.js";

const sha256 = (text) => createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");

export function resignReferenceDoc(bundle, pkcs8B64, pubHex, extraSigning = {}) {
  const key = createPrivateKey({ key: Buffer.from(pkcs8B64, "base64"), format: "der", type: "pkcs8" });
  const doc = structuredClone(bundle);
  const hashes = [];
  for (const rec of doc.dossiers) {
    const canonical = buildCanonicalRecordString(rec);
    rec.record_sha256 = sha256(canonical);
    rec.signer_pubkey_hex = pubHex;
    rec.ed25519_signature_hex = sign(null, Buffer.from(canonical, "utf8"), key).toString("hex");
    hashes.push(rec.record_sha256);
  }
  const manifest = doc.signing?.bundle_manifest ?? BUNDLE_MANIFEST_V4;
  const msg = buildBundleMessage(
    hashes,
    manifest,
    doc.signing?.model_trees_sha256 ?? "",
    doc.signing?.pattern_catalog_sha256 ?? ""
  );
  doc.bundle_sha256 = sha256(msg);
  doc.signing = {
    ...doc.signing,
    ...extraSigning,
    public_key_hex: pubHex,
    bundle_signature_hex: sign(null, Buffer.from(msg, "utf8"), key).toString("hex"),
  };
  return doc;
}
