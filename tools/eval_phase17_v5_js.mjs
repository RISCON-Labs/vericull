// tools/eval_phase17_v5_js.mjs - JavaScript side of tools/run_phase17_v5_core.py (ABI 500 parity)
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Usage: node tools/eval_phase17_v5_js.mjs <job.json>   (prints one JSON document)
// The job carries the inputs chosen by the Python driver; this file evaluates them with the
// published browser/Worker modules and returns raw results. It decides nothing: every
// comparison is made by the driver. Any exception outside an expected refusal exits non-zero.
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import { canonicalJsonValue } from "../public/scripts/verifier-core.js";
import {
  adjudicateV5, issueV5Receipt, issueV5SuiteReceipt, runAuditGateV5, sigmoidDetF32500, verifyV5Receipt, verifyV5SuiteReceipt,
  wilsonQuorumExact500,
} from "../public/scripts/verifier-core-v5.js";

const job = JSON.parse(readFileSync(process.argv[2], "utf8"));
const out = {};
const dv = new DataView(new ArrayBuffer(4));
const f32FromBits = (u) => (dv.setUint32(0, u, true), dv.getFloat32(0, true));
const refusal = (fn) => {
  try {
    return { ok: fn() };
  } catch (err) {
    return { error: String(err?.message || err) };
  }
};

if (job.wilson_pairs) out.wilson = job.wilson_pairs.map(([k, n]) => wilsonQuorumExact500(k, n));
if (job.logit_bits) out.sigmoid_bits = job.logit_bits.map((u) => sigmoidDetF32500(f32FromBits(u)).bits);

if (job.adjudicate) {
  const { model, catalog, model_sha256: modelSha256, catalog_sha256: catalogSha256, cases } = job.adjudicate;
  out.adjudicate = cases.map(({ record, require }) => {
    const r = refusal(() => canonicalJsonValue(adjudicateV5(record, model, catalog, { modelSha256, catalogSha256, requireSignedWitness: require })));
    return r.error === undefined ? r.ok : "REFUSED";
  });
}

if (job.audit_payloads) {
  out.audit = job.audit_payloads.map((payload) => {
    const r = refusal(() => canonicalJsonValue(runAuditGateV5(payload)));
    return r.error === undefined ? { result: r.ok } : { error: r.error };
  });
}

if (job.receipts) {
  const rj = job.receipts;
  const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(rj.seed_hex, "hex")]);
  const key = await webcrypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  const pins = { modelSha256: rj.model_sha256, catalogSha256: rj.catalog_sha256, nativeV5SourceSha256: rj.native_v5_source_sha256 };
  const suitePins = { modelSha256: rj.model_sha256, catalogSha256: rj.catalog_sha256 };
  const verify = (doc) =>
    doc?.schema === "vericull.suite-receipt.v5" ? verifyV5SuiteReceipt(doc, rj.pub_hex, suitePins) : verifyV5Receipt(doc, rj.pub_hex, pins);
  out.receipts = {
    js_receipt: await issueV5Receipt(
      { record: rj.record, routerModel: rj.model, patternCatalog: rj.catalog, nativeV5SourceSha256: rj.native_v5_source_sha256 },
      key,
      rj.pub_hex
    ),
    js_suite_receipt: await issueV5SuiteReceipt("audit", rj.audit_payload, key, rj.pub_hex, { routerModel: rj.model, patternCatalog: rj.catalog }),
    verify_python_signed: {},
    verify_tampered: {},
  };
  for (const [name, doc] of Object.entries(rj.python_signed)) out.receipts.verify_python_signed[name] = await verify(doc);
  // Tampered receipts are checked without digest pins: the receipt alone must fail.
  for (const [name, doc] of Object.entries(rj.tampered)) {
    out.receipts.verify_tampered[name] = await (doc?.schema === "vericull.suite-receipt.v5" ? verifyV5SuiteReceipt(doc, rj.pub_hex) : verifyV5Receipt(doc, rj.pub_hex));
  }
}

process.stdout.write(JSON.stringify(out));
