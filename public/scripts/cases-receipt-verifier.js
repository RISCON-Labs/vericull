// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// /cases/: re-verifies the signed v5 Family Gate receipts of six business cards in this browser.
// The signature, JCS canonical form and gate rules come from ./family-gates.js, which
// tools/render_pages.py writes from src/family-gates.js with only its import paths changed, so the
// browser runs the same code as the Worker and the Node tests. Every file is fetched from this site
// and checked against the SHA-256 in /cases/receipts/manifest.json, whose own SHA-256 is printed in
// the page, before it is used. Nothing is sent anywhere.
import { canonicalJsonValue, sha256Hex } from "./verifier-core.js";
import { familyGateInputSha256, runFamilyGate, verifyFamilyGateReceipt } from "./family-gates.js";

export const RECEIPT_KINDS = Object.freeze(["pass", "gate_fail", "tampered", "tampered_sig"]);

// One receipt, three steps. 1: schema, JCS, receipt_sha256 and Ed25519 against the trusted key.
// 2: the payload hashes to the input_sha256 the receipt signs. 3: the gate run again on that payload
// gives the signed result, byte for byte in canonical form.
export async function reverifyReceipt(receipt, payload, trustedPubHex) {
  const signature = await verifyFamilyGateReceipt(receipt, trustedPubHex);
  const claimed = receipt && receipt.result ? receipt.result.gate_status ?? null : null;
  if (!signature.ok) {
    return { verdict: "SIGNATURE_INVALID", reason: signature.reason, claimed_gate_status: claimed, steps: { signature: false, payload_binding: null, replay: null } };
  }
  const inputSha256 = await familyGateInputSha256(receipt.business, payload);
  if (inputSha256 !== receipt.input_sha256) {
    return { verdict: "PAYLOAD_MISMATCH", reason: "payload does not hash to the signed input_sha256", claimed_gate_status: claimed, input_sha256: inputSha256, steps: { signature: true, payload_binding: false, replay: null } };
  }
  const replay = await runFamilyGate(receipt.business, payload);
  if (canonicalJsonValue(replay) !== canonicalJsonValue(receipt.result)) {
    return { verdict: "REPLAY_MISMATCH", reason: "the gate run on the payload gives a different result than the one signed", claimed_gate_status: claimed, input_sha256: inputSha256, steps: { signature: true, payload_binding: true, replay: false } };
  }
  return {
    verdict: "VERIFIED_VALID",
    reason: signature.reason,
    gate_status: replay.gate_status,
    passed: replay.passed_count,
    total: replay.total_checks,
    failed_checks: replay.checks.filter((check) => !check.ok).map((check) => check.check_id),
    input_sha256: inputSha256,
    steps: { signature: true, payload_binding: true, replay: true },
  };
}

// <review-pure name="formatReceiptResult">
export function formatReceiptResult(business, kind, outcome, receiptSha256, ko) {
  const label = {
    pass: ko ? "정상 PASS 영수증" : "PASS receipt",
    gate_fail: ko ? "규칙 위반 GATE_FAIL 영수증" : "GATE_FAIL receipt",
    tampered: ko ? "본문 변조(FAIL을 PASS로 고침)" : "Body tamper (FAIL rewritten to PASS)",
    tampered_sig: ko ? "서명 변조(1니블)" : "Signature tamper (one nibble)",
  }[kind];
  const lines = [`[${outcome.verdict}] ${business} · ${label}`];
  if (outcome.verdict === "VERIFIED_VALID") {
    lines.push(ko
      ? `서명·JCS     : Ed25519 검증 통과, gate_status=${outcome.gate_status} (${outcome.passed}/${outcome.total} 검사 통과)`
      : `Signature/JCS : Ed25519 valid, gate_status=${outcome.gate_status} (${outcome.passed}/${outcome.total} checks passed)`);
    lines.push(ko
      ? `입력 결속     : payload SHA-256 = input_sha256 (${outcome.input_sha256.slice(0, 16)}…)`
      : `Input binding : payload SHA-256 = input_sha256 (${outcome.input_sha256.slice(0, 16)}…)`);
    lines.push(ko ? "재실행       : 이 브라우저에서 관문을 다시 실행한 결과가 서명된 결과와 같음" : "Replay        : the gate run again in this browser gives the signed result");
    if (outcome.failed_checks.length) {
      lines.push(ko ? `위반 항목     : ${outcome.failed_checks.join(", ")}` : `Failed checks : ${outcome.failed_checks.join(", ")}`);
    }
  } else {
    lines.push(ko ? `거부 사유     : ${outcome.reason}` : `Rejected      : ${outcome.reason}`);
    if (outcome.claimed_gate_status) {
      lines.push(ko ? `영수증 주장   : gate_status=${outcome.claimed_gate_status} (신뢰하지 않음)` : `Claimed       : gate_status=${outcome.claimed_gate_status} (not trusted)`);
    }
  }
  lines.push(`receipt file  : sha256=${receiptSha256.slice(0, 16)}… (${ko ? "매니페스트와 일치" : "matches the manifest"})`);
  return lines.join("\n");
}
// </review-pure>

// Per-card latest-click-wins runner. Each click takes the next value of a monotonic request sequence (reqSeq);
// a result is written to the card only if no newer click has started since, so a slow earlier PASS can never
// overwrite the result of a newer SIGNATURE_INVALID click (or the reverse).
export function createCardRunner(out, verifyKind, pendingText) {
  let reqSeq = 0;
  return async function run(kind) {
    const seq = ++reqSeq;
    out.className = "case-verify-out";
    out.textContent = pendingText;
    let className, textContent;
    try {
      ({ className, textContent } = await verifyKind(kind));
    } catch (error) {
      className = "case-verify-out is-fail";
      textContent = `ERROR: ${error && error.message ? error.message : error}`;
    }
    if (seq !== reqSeq) return { applied: false, seq };
    out.className = className;
    out.textContent = textContent;
    out.setAttribute?.("data-req-seq", String(seq));
    return { applied: true, seq };
  };
}

async function fetchPinned(path, sha256) {
  const response = await fetch(path, { cache: "no-cache" });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  const observed = await sha256Hex(bytes);
  if (observed !== sha256) throw new Error(`${path}: SHA-256 ${observed.slice(0, 16)}… is not the pinned ${sha256.slice(0, 16)}…`);
  return { bytes, json: JSON.parse(new TextDecoder().decode(bytes)), sha256: observed };
}

function mount() {
  const anchor = document.getElementById("case-receipts-manifest");
  const widgets = [...document.querySelectorAll("[data-receipt-business]")];
  if (!anchor || !widgets.length) return;
  const ko = (document.documentElement.lang || "").toLowerCase().startsWith("ko");
  const base = "/cases/receipts/";
  let manifestPromise = null;
  const manifest = () => {
    if (!manifestPromise) manifestPromise = fetchPinned(`${base}manifest.json`, anchor.getAttribute("data-sha256")).then((m) => m.json);
    return manifestPromise;
  };
  for (const widget of widgets) {
    const business = widget.getAttribute("data-receipt-business");
    const out = widget.querySelector(".case-verify-out");
    const run = createCardRunner(out, async (kind) => {
      const m = await manifest();
      const entry = m.businesses[business].receipts[kind];
      const key = await fetchPinned(`${base}${m.verifier_key.file}`, m.verifier_key.sha256);
      if (key.json.is_production_publisher_key !== false || key.json.demo_public_key_hex !== m.verifier_key.demo_public_key_hex) {
        throw new Error("the verifier key file is not the offline demo key the manifest names");
      }
      const receipt = await fetchPinned(`${base}${business}/${entry.file}`, entry.sha256);
      const payloadMeta = m.businesses[business].payloads[entry.payload];
      const payload = await fetchPinned(`${base}${business}/${entry.payload}`, payloadMeta.sha256);
      const outcome = await reverifyReceipt(receipt.json, payload.json, key.json.demo_public_key_hex);
      const expected = entry.expect.verdict === outcome.verdict && (entry.expect.gate_status == null || entry.expect.gate_status === outcome.gate_status);
      return {
        className: `case-verify-out ${outcome.verdict === "VERIFIED_VALID" && outcome.gate_status === "PASS" ? "is-pass" : "is-fail"}`,
        textContent: formatReceiptResult(business, kind, outcome, receipt.sha256, ko) + "\n"
          + (expected ? (ko ? "기대 판정과 일치" : "Matches the expected verdict") : (ko ? "기대 판정과 다름" : "Differs from the expected verdict"))
          + ` (${entry.expect.verdict}${entry.expect.gate_status ? ` · ${entry.expect.gate_status}` : ""})`,
      };
    }, ko ? "WebCrypto Ed25519로 검증 중…" : "Verifying with WebCrypto Ed25519…");
    for (const button of widget.querySelectorAll("[data-receipt-kind]")) {
      button.disabled = false;
      button.addEventListener("click", () => { run(button.getAttribute("data-receipt-kind")); });
    }
  }
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount);
  else mount();
}
