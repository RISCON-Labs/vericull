// public/scripts/verifier.js — Vericull v4.0.0 Home 3-Pane Triage IDE, Tab 6 RTL Prover & Live SARIF Gate
// SPDX-License-Identifier: MIT OR Apache-2.0

import {
  adjudicateRecord,
  authenticateBuiltinPresets,
  gateDecisionView,
  replayAdjudicateRecord,
  buildCanonicalRecordString,
  adjudicationInputProjection,
  canonicalJsonValue as canonicalJsonForInputs,
  ADJUDICATION_SEMANTICS_V2 as STAGE_EVIDENCE_V2,
  buildSuiteCanonicalMessage,
  expectedSuiteReceiptSha256,
  SUITE_RECEIPT_SCHEMA_V4_1,
  runRtlProver,
  sha256Hex,
  sweepNeedlesAhoCorasick,
  rtlScopedSweep,
  VERICULL_LANG_VERILOG,
  verifyEd25519Hex,
  verifyFullBundle,
  verifySingleDossierWeb,
  verifySuiteReceiptWeb,
} from "./verifier-core.js";
// N7: the request digest helper is read from the module namespace, so a core without it makes the
// SARIF gate refuse every decision (fail closed) instead of stopping the whole page from loading.
import * as vcCore from "./verifier-core.js";

function readRequiredJsonScript(id) {
  const el = document.getElementById(id);
  if (!el || !el.textContent) {
    throw new Error(`Missing required embedded JSON block #${id}`);
  }
  return JSON.parse(el.textContent);
}

const strings = readRequiredJsonScript("vc-strings");
const trust = readRequiredJsonScript("vc-trust");
const lang = document.documentElement.lang === "ko" ? "ko" : "en";

// Fills {name} slots of a string from vc-strings.
function fmt(template, vars) {
  return template.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
}

// <review-pure name="UI_FALLBACK">
// V3-2: English text shown when a page's vc-strings block lacks one of these keys or holds an empty
// value. The scope disclosure and the membership warning are never dropped or shown as "undefined".
const UI_FALLBACK = {
  editorialScope:
    "Unsigned display text: the title, summary and claim notes are editorial narrative outside the VCVD-v4 signed seal. The seal covers only the source, claims (needle, span, mode), telemetry, run counts and verdict fields.",
  claimNoteLabel: "Unsigned note",
  sealScope:
    "Seal scope: source, claim needles and spans, telemetry, run counts and verdict fields. The title, summary and claim notes are not signed.",
  sealMemberUnverifiedTitle: "RECORD SIGNATURE VALID; RELEASE MEMBERSHIP NOT VERIFIED",
  sealMemberUnverifiedBody:
    "This record carries a valid release-key signature, but the pinned release bundle did not verify, so it is not shown as the original case.",
  casePending: "Checking: the verdict and seal are being recomputed for the input on screen.",
  rtlPending: "Checking: the RTL claims and receipt are being recomputed for the source on screen.",
  duplicateCaseIds: "Editing is off: the bundle has more than one case with the ID {id}.",
  sarifRequestMismatch:
    "Refused: the signed gate receipt is not bound to the request on screen (request digest or input mode differs). No decision is shown.",
};

// The text for `key` from this page's vc-strings when it is a nonempty string, otherwise the English
// fallback. Never undefined.
function uiTextFrom(table, key) {
  const value = table && typeof table === "object" ? table[key] : undefined;
  if (typeof value === "string" && value.trim() !== "") return value;
  return Object.prototype.hasOwnProperty.call(UI_FALLBACK, key) ? UI_FALLBACK[key] : String(key);
}
// </review-pure>

const uiText = (key) => uiTextFrom(strings, key);

// <review-pure name="sarifRequestProjection">
// N7: the request input the Edge gate binds its signed receipt to, chosen exactly as src/worker.js
// does: the `candidates` array in candidates mode, `{ files, sarif }` in SARIF mode (a wrapped
// `sarif` object or a top-level SARIF document). A body the gate would refuse gives null.
// The optional scan identity is normalized exactly as the Worker's validateScanRef does
// ({ commit_sha, repository }, null when absent); a scan_ref the gate would refuse gives null.
function normalizeRequestScanRef(raw) {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return undefined;
  const keys = Object.keys(raw).sort();
  if (keys.length !== 2 || keys[0] !== "commit_sha" || keys[1] !== "repository") return undefined;
  const repo = raw.repository;
  if (typeof repo !== "string" || repo.length < 1 || repo.length > 256) return undefined;
  if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(repo)) return undefined;
  if (typeof raw.commit_sha !== "string" || !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(raw.commit_sha)) return undefined;
  return { commit_sha: raw.commit_sha, repository: repo };
}
function sarifRequestProjection(body) {
  const plain = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  if (!plain(body)) return null;
  let scanRef = null;
  if (body.scan_ref !== undefined) {
    scanRef = normalizeRequestScanRef(body.scan_ref);
    if (scanRef === undefined) return null;
  }
  const hasCandidates = body.candidates !== undefined;
  const hasWrapped = body.sarif !== undefined;
  const hasRuns = body.runs !== undefined;
  if ((hasCandidates && (hasWrapped || hasRuns)) || (hasWrapped && hasRuns) || (hasCandidates && body.files !== undefined)) {
    return null;
  }
  if (hasCandidates) return Array.isArray(body.candidates) ? { mode: "candidates", inputs: body.candidates, scanRef } : null;
  let sarif = null;
  if (hasWrapped) sarif = plain(body.sarif) && Array.isArray(body.sarif.runs) ? body.sarif : null;
  else if (hasRuns) sarif = Array.isArray(body.runs) ? body : null;
  if (!sarif) return null;
  if (body.files !== undefined && !plain(body.files)) return null;
  return { mode: "sarif", inputs: { files: body.files === undefined ? {} : body.files, sarif }, scanRef };
}

// Whether a signed gate summary is bound to the request on screen: same input mode, the same
// request digest and (N7) the same normalized scan identity: a receipt for another commit, or one
// naming a scan_ref this request did not send, is never a match. A missing expected digest is
// never a match.
function sarifScanRefBound(summary, projection) {
  const want = projection && projection.scanRef ? projection.scanRef : null;
  const has = summary && Object.prototype.hasOwnProperty.call(summary, "scan_ref") && summary.scan_ref !== undefined;
  if (want === null) return !has;
  const got = has ? summary.scan_ref : null;
  return Boolean(
    got &&
      typeof got === "object" &&
      !Array.isArray(got) &&
      Object.keys(got).length === 2 &&
      got.commit_sha === want.commit_sha &&
      got.repository === want.repository
  );
}
function sarifSummaryBound(summary, projection, expectedSha) {
  return Boolean(
    summary &&
      typeof summary === "object" &&
      projection &&
      typeof expectedSha === "string" &&
      /^[0-9a-f]{64}$/.test(expectedSha) &&
      summary.input_mode === projection.mode &&
      summary.request_candidates_sha256 === expectedSha &&
      sarifScanRefBound(summary, projection)
  );
}
// </review-pure>

// <review-pure name="duplicateCaseIds">
// P3-N2: case IDs that occur more than once. The editor binds to one case, so a bundle with a
// repeated ID is not opened for editing.
function duplicateCaseIds(dossiers) {
  const seen = new Set();
  const dup = new Set();
  for (const rec of Array.isArray(dossiers) ? dossiers : []) {
    const id = String(rec && rec.case_id);
    if (seen.has(id)) dup.add(id);
    seen.add(id);
  }
  return [...dup];
}
// </review-pure>

// <review-pure name="pinnedMembership">
// P3-N1: whether the record on screen is proven to be in the pinned release bundle. Either the
// whole working document verifies against the pinned bundle, or the original document did and the
// record on screen hashes to the record at the same place in it. A valid record signature alone
// is not membership.
function pinnedMembership(fullCheck, originalPin, idx, liveRecordSha) {
  if (fullCheck && fullCheck.allIntact === true) return true;
  if (!originalPin || originalPin.allIntact !== true || !Array.isArray(originalPin.results)) return false;
  const r = originalPin.results[idx];
  return Boolean(r && r.intact === true && typeof liveRecordSha === "string" && r.computedRecordSha256 === liveRecordSha);
}
// </review-pure>

// Whether this browser can verify Ed25519 signatures. Set once in init(); until then the
// engine's own checks are used as before.
let ed25519Supported = true;

async function detectEd25519() {
  try {
    if (!globalThis.crypto || !crypto.subtle) return false;
    const raw = new Uint8Array(trust.pubKeyHex.match(/../g).map((h) => parseInt(h, 16)));
    await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
    return true;
  } catch {
    return false;
  }
}

function prefersReducedMotion() {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function scrollToElement(el) {
  if (el) el.scrollIntoView({ behavior: prefersReducedMotion() ? "auto" : "smooth" });
}

// A response that is not JSON (a platform error page, a proxy) is a connection problem,
// not a JSON syntax error in the user's input.
class EdgeApiUnreachable extends Error {}

async function edgeFetchJson(url, init) {
  let res;
  try {
    res = await fetch(url, init);
  } catch {
    throw new EdgeApiUnreachable(strings.apiUnreachableNet);
  }
  let out;
  try {
    out = await res.json();
  } catch {
    throw new EdgeApiUnreachable(strings.apiUnreachableHttp.replace("{status}", String(res.status)));
  }
  return { res, out };
}

function apiErrorDetail(out, res) {
  const detail = out && typeof out === "object" ? out.detail || out.error : "";
  return detail ? String(detail) : `HTTP ${res.status}`;
}

function errorMessage(err) {
  return err instanceof Error ? err.message : String(err);
}

function signFailureText(err) {
  const reason = errorMessage(err).replace(/[.\s]+$/, "");
  return `${strings.signApiError.replace("{reason}", reason)}. ${strings.apiNext}`;
}

// Marks a button busy. The width of the wider of the two labels is kept for good, so the
// buttons next to it do not move when the label changes.
function beginBusy(btn, busyText) {
  const idleText = btn.textContent;
  const idleWidth = btn.offsetWidth;
  btn.textContent = busyText;
  if (idleWidth > 0) btn.style.minWidth = `${Math.max(idleWidth, btn.offsetWidth)}px`;
  btn.disabled = true;
  btn.setAttribute("aria-busy", "true");
  return () => {
    btn.disabled = false;
    btn.removeAttribute("aria-busy");
    btn.textContent = idleText;
  };
}

// Banner text with an emphasised lead (the .receipt-banner strong rule), built with the DOM API.
function setBanner(el, title, body, broken) {
  if (!el) return;
  el.classList.toggle("is-broken", broken);
  el.textContent = "";
  if (title) {
    const strong = document.createElement("strong");
    strong.textContent = title;
    el.append(strong);
  }
  if (body) {
    const span = document.createElement("span");
    span.textContent = title ? ` — ${body}` : body;
    el.append(span);
  }
}

function setActionStatus(text, isError) {
  const el = els.actionStatus;
  if (!el) return;
  el.textContent = text;
  el.className = `mono ${isError ? "text-crimson" : "text-ash"}`;
}

// Arrow keys, Home and End move focus between tabs; Enter or Space selects (native button).
function bindTabKeys(listEl) {
  listEl.addEventListener("keydown", (ev) => {
    const tabs = Array.from(listEl.querySelectorAll('[role="tab"]'));
    const cur = tabs.indexOf(document.activeElement);
    if (cur < 0) return;
    let next = -1;
    if (ev.key === "ArrowDown" || ev.key === "ArrowRight") next = (cur + 1) % tabs.length;
    else if (ev.key === "ArrowUp" || ev.key === "ArrowLeft") next = (cur - 1 + tabs.length) % tabs.length;
    else if (ev.key === "Home") next = 0;
    else if (ev.key === "End") next = tabs.length - 1;
    if (next < 0) return;
    ev.preventDefault();
    tabs.forEach((t, i) => {
      t.tabIndex = i === next ? 0 : -1;
    });
    tabs[next].focus();
  });
}

// A scrolling region is a keyboard stop only while it actually overflows.
function watchScrollable(el) {
  const sync = () => {
    if (el.scrollWidth > el.clientWidth + 1) el.setAttribute("tabindex", "0");
    else el.removeAttribute("tabindex");
  };
  sync();
  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver(sync);
    ro.observe(el);
    for (const child of el.children) ro.observe(child);
  } else {
    window.addEventListener("resize", sync);
  }
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(sync);
}

const DEFAULT_SARIF_PAYLOAD = {
  files: {
    "src/http2/hpack_decoder.c":
      "int hpack_emit_literal(u8 *wire_src, size_t dst_off, size_t copy_len, size_t cap_len) {\n" +
      "    char quote_delim = '\"';\n" +
      "    u8 *hdr_buf = kmalloc(cap_len, GFP_KERNEL);\n" +
      "    if (!hdr_buf || dst_off + copy_len > cap_len)\n" +
      "        return -EINVAL;\n" +
      "    /* legacy unsafe path removed in v3.9:\n" +
      "       memcpy(hdr_buf + dst_off, wire_src, copy_len); */\n" +
      "    return hpack_checked_copy(hdr_buf, cap_len, dst_off, wire_src, copy_len, quote_delim);\n" +
      "}\n",
    "pkg/raft/lease_renew.go":
      "func RenewLeaderLease(node *RaftNode, proposedDeadline int64) error {\n" +
      '    const auditPrefix = "raft/lease:v4"\n' +
      "    lease := node.currentLeasePtr()\n" +
      "    // disabled during benchmark: if !node.mu.TryLock() { return ErrLeaseContended }\n" +
      "    lease.expiryUnixNano = proposedDeadline\n" +
      "    node.recordLeaseMetric(auditPrefix)\n" +
      "    return nil\n" +
      "}\n",
  },
  sarif: {
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "autonomous-llm-sast-v4", version: "4.0.0" } },
        results: [
          {
            ruleId: "CWE-787",
            level: "error",
            message: {
              text: "Unbounded literal copy via `memcpy(hdr_buf + dst_off, wire_src, copy_len)` overflows header buffer",
            },
            locations: [{ physicalLocation: { artifactLocation: { uri: "src/http2/hpack_decoder.c" } } }],
          },
          {
            ruleId: "CWE-125",
            level: "warning",
            message: {
              text: "Out-of-bounds table read via `hpack_invented_dynamic_table_oob`",
            },
            locations: [{ physicalLocation: { artifactLocation: { uri: "src/http2/hpack_decoder.c" } } }],
          },
          {
            ruleId: "CWE-362",
            level: "error",
            message: {
              text: "Lease deadline mutated without acquiring `node.mu.TryLock()` while guard remains commented out",
            },
            locations: [{ physicalLocation: { artifactLocation: { uri: "pkg/raft/lease_renew.go" } } }],
            properties: {
              has_static_invariant: 1,
              claims: [
                { needle: "lease := node.currentLeasePtr()", span_start: 0, span_end: 0, must_be_absent: 0 },
                { needle: "lease.expiryUnixNano = proposedDeadline", span_start: 0, span_end: 0, must_be_absent: 0 },
                { needle: "node.mu.TryLock()", span_start: 96, span_end: 310, must_be_absent: 1 },
              ],
            },
          },
        ],
      },
    ],
  },
};

const els = {
  bundleStatus: document.getElementById("wb-bundle-status"),
  funnelSummary: document.getElementById("wb-funnel-summary"),
  queueList: document.getElementById("wb-queue-list"),
  dossierCenter: document.getElementById("wb-dossier-center"),
  dossierRight: document.getElementById("wb-dossier-right"),

  rtlWorkspace: document.getElementById("wb-rtl-workspace"),
  rtlPresets: document.getElementById("wb-rtl-presets"),
  rtlModuleTitle: document.getElementById("wb-rtl-title"),
  rtlSource: document.getElementById("wb-rtl-source"),
  rtlClaims: document.getElementById("wb-rtl-claims"),
  rtlSignBtn: document.getElementById("wb-rtl-sign-btn"),
  rtlResetBtn: document.getElementById("wb-rtl-reset-btn"),
  rtlStatus: document.getElementById("wb-rtl-status"),
  rtlTelemetry: document.getElementById("wb-rtl-telemetry"),
  rtlReceipt: document.getElementById("wb-rtl-receipt"),
  heroOpenRtl: document.getElementById("hero-open-rtl"),

  sarifWorkspace: document.getElementById("wb-sarif-workspace"),
  sarifInput: document.getElementById("wb-sarif-input"),
  sarifRunBtn: document.getElementById("wb-sarif-run-btn"),
  sarifResetBtn: document.getElementById("wb-sarif-reset-btn"),
  sarifStatus: document.getElementById("wb-sarif-status"),
  sarifResults: document.getElementById("wb-sarif-results"),
  heroOpenSarif: document.getElementById("hero-open-sarif"),

  filePath: document.getElementById("wb-file-path"),
  vulnClass: document.getElementById("wb-vuln-class"),
  caseTitle: document.getElementById("wb-case-title"),
  caseSummary: document.getElementById("wb-case-summary"),
  byteLen: document.getElementById("wb-byte-len"),
  source: document.getElementById("wb-source"),
  claims: document.getElementById("wb-claims"),
  signApiBtn: document.getElementById("wb-sign-api-btn"),
  mutateToggleBtn: document.getElementById("wb-mutate-toggle-btn"),

  verdictCode: document.getElementById("wb-verdict-code"),
  verdictDesc: document.getElementById("wb-verdict-desc"),
  ladderTrack: document.getElementById("wb-ladder-track"),
  kvClaims: document.getElementById("wb-kv-claims"),
  kvSweep: document.getElementById("wb-kv-sweep"),
  kvRouter: document.getElementById("wb-kv-router"),
  kvMemory: document.getElementById("wb-kv-memory"),
  kvBoots: document.getElementById("wb-kv-boots"),
  kvWilson: document.getElementById("wb-kv-wilson"),
  kvSeal: document.getElementById("wb-kv-seal"),
  kvSha: document.getElementById("wb-kv-sha"),
  kvSig: document.getElementById("wb-kv-sig"),
  sealBox: document.getElementById("wb-seal-callout"),
  actionStatus: document.getElementById("wb-action-status"),
};

let originalDoc = null;
let workingDoc = null;
let activeMode = "dossier"; // "dossier" | "rtl" | "sarif"
let activeIndex = 0;
let activeRtlIndex = 0;
let activeSarifRequest = null;
// P3-N1: the original document checked once against the pinned bundle hash and release key.
let originalPin = null;
// P3-N2: the editor is bound to a record object and a generation, not to a case ID lookup.
let editorBinding = null;
let editorBindGen = 0;
let editingLocked = false;

function verdictTone(state) {
  if (state === 0) return "v-reject";
  if (state === 1 || state === 3) return "v-hold";
  return "v-confirm";
}

function queueBadge(state, stage) {
  if (state === 0) return { cls: "q-badge-reject", text: strings.qKilled };
  if (state === 1) return { cls: "q-badge-hold", text: strings.qHeld };
  if (state === 2) return { cls: "q-badge-pass", text: strings.qLogic };
  if (state === 3) return { cls: "q-badge-hold", text: `S${stage} ${strings.qDemoted}` };
  return { cls: "q-badge-pass", text: strings.stageImpact };
}

function formatClaimLocation(cr) {
  const effEnd = cr.span_end === 0 ? "EOF" : String(cr.span_end);
  if (cr.must_be_absent) {
    if (cr.satisfied) {
      const base = strings.absentOk
        .replace("{a}", String(cr.span_start))
        .replace("{b}", effEnd);
      if (cr.comment_shadow_offset >= 0) {
        return `${base} · ${strings.commentShadowTag.replace("{pos}", String(cr.comment_shadow_offset))}`;
      }
      return base;
    }
    return strings.absentFail.replace("{pos}", String(cr.matched_offset));
  }
  if (cr.satisfied) {
    return strings.presentOk.replace("{pos}", String(cr.matched_offset));
  }
  if (cr.comment_shadow_offset >= 0) {
    return strings.presentCommentMasked.replace("{pos}", String(cr.comment_shadow_offset));
  }
  return strings.presentFail
    .replace("{a}", String(cr.span_start))
    .replace("{b}", effEnd);
}

// The status text of one dossier claim chip, from the engine's per-claim pass or fail.
function dossierClaimText(cr, chip) {
  if (chip.state === "span-invalid") return strings.claimSpanInvalid;
  if (chip.state === "unknown" || !cr) return strings.claimNotChecked;
  return formatClaimLocation({ ...cr, satisfied: chip.ok });
}

// <review-pure name="sarifArchivalText">
// R5-4 (R6): the status line of an authentic gate receipt issued under a historical policy. It
// says the receipt is archival and not a live decision, then gives the classification as it was
// signed and the classification of the same findings under the current policy.
function sarifArchivalText(summary, view, isKo) {
  const s = summary && typeof summary === "object" ? summary : {};
  const c = view.currentClassification;
  const words = (v) => String(v).replaceAll("_", " ");
  const histBlock = s.blocking ?? s.confirmed_blocking_findings;
  if (isKo) {
    return (
      `보관용 영수증 · 현재 판정이 아닙니다 · ` +
      `발급 당시 (${view.policy}): ${words(s.gate_status)}, 차단 ${histBlock}건, 검토 필요 ${s.review_required}건 · ` +
      `현재 정책 (v2): ${words(c.gate_status)}, 차단 ${c.blocking}건 (확정 ${c.confirmed_blocking_findings}, 상향 ${c.escalated_blocking_findings}), 검토 필요 ${c.review_required}건`
    );
  }
  return (
    `ARCHIVAL RECEIPT · NOT A LIVE DECISION · ` +
    `as issued (${view.policy}): ${words(s.gate_status)}, ${histBlock} blocking, ${s.review_required} require review · ` +
    `current policy (v2): ${words(c.gate_status)}, ${c.blocking} blocking (${c.confirmed_blocking_findings} confirmed, ${c.escalated_blocking_findings} escalated), ${c.review_required} require review`
  );
}
// </review-pure>

// <review-pure name="replyModelPairAcceptable">
// V1-2 (R5): whether a gate reply's embedded model pair may be replaced by the pinned pair for
// replay: both members absent, or both present and canonically equal to the pinned pair.
// V1-2 (R6): equality is over canonical JSON, the same comparison the Worker makes, so a reply
// whose object members arrive in another order is not refused, and a changed value still is.
// `canonical` defaults to the canonicalizer this page imports; without one nothing is accepted.
function replyModelPairAcceptable(reply, pinned, canonical = undefined) {
  if (!reply || typeof reply !== "object" || Array.isArray(reply)) return false;
  const hasModel = Object.prototype.hasOwnProperty.call(reply, "router_model");
  const hasCatalog = Object.prototype.hasOwnProperty.call(reply, "pattern_catalog");
  if (!hasModel && !hasCatalog) return true;
  if (hasModel !== hasCatalog || !pinned) return false;
  const canon =
    typeof canonical === "function"
      ? canonical
      : typeof canonicalJsonForInputs === "function"
      ? canonicalJsonForInputs
      : null;
  if (canon === null) return false;
  try {
    return (
      canon(reply.router_model) === canon(pinned.router_model) &&
      canon(reply.pattern_catalog) === canon(pinned.pattern_catalog)
    );
  } catch {
    return false;
  }
}
// </review-pure>

// <review-pure name="claimChipState">
// Pass or fail of one claim, read only from the engine's per-claim arrays (`claim_satisfied`,
// `claim_span_invalid`). An offset of -1 is never read as a pass: a span past the end of the
// source also leaves -1. A missing or non-boolean entry is reported as not checked, not passed.
function claimChipState(res, idx) {
  const satisfied = res && Array.isArray(res.claim_satisfied) ? res.claim_satisfied[idx] : undefined;
  const spanInvalid = Boolean(res && Array.isArray(res.claim_span_invalid) && res.claim_span_invalid[idx] === true);
  if (spanInvalid) return { ok: false, state: "span-invalid" };
  if (satisfied === true) return { ok: true, state: "pass" };
  if (satisfied === false) return { ok: false, state: "fail" };
  return { ok: false, state: "unknown" };
}
// </review-pure>

// <review-pure name="claimArrays">
// The per-claim arrays of an adjudication. The engine's own arrays are used when present; an
// older result shape falls back to each claim result's own `satisfied` and `span_invalid` flags,
// and anything that is not exactly `true` is not a pass.
function claimArrays(res) {
  if (!res || typeof res !== "object") return { claim_satisfied: [], claim_span_invalid: [] };
  const satisfied = Array.isArray(res.claim_satisfied)
    ? res.claim_satisfied
    : Array.isArray(res.claimSatisfied)
    ? res.claimSatisfied
    : Array.isArray(res.claimResults)
    ? res.claimResults.map((cr) => Boolean(cr) && cr.satisfied === true && cr.span_invalid !== true)
    : [];
  const spanInvalid = Array.isArray(res.claim_span_invalid)
    ? res.claim_span_invalid
    : Array.isArray(res.claimSpanInvalid)
    ? res.claimSpanInvalid
    : Array.isArray(res.claimResults)
    ? res.claimResults.map((cr) => Boolean(cr) && cr.span_invalid === true)
    : [];
  return { claim_satisfied: satisfied, claim_span_invalid: spanInvalid };
}
// </review-pure>

// <review-pure name="rtlChipText">
// The status text of one RTL claim chip. `chip` comes from claimChipState.
function rtlChipText(S, cl, chip, matched, shadow) {
  if (chip.state === "span-invalid") return S.claimSpanInvalid;
  if (chip.state === "unknown") return S.claimNotChecked;
  if (chip.ok) {
    if (cl.must_be_absent) return shadow >= 0 ? S.rtlPassShadow.replace("{pos}", String(shadow)) : S.rtlPassAbsent;
    return S.rtlPassAt.replace("{pos}", String(matched));
  }
  return shadow >= 0 ? S.rtlFailMasked.replace("{pos}", String(shadow)) : S.rtlFailActive;
}
// </review-pure>

// <review-pure name="bindSourceEditor">
// Binds the source editor to one case before anything is awaited, so text typed while the case
// is still being verified is written to the case on screen and to no other one.
function bindSourceEditor(sourceEl, rec) {
  if (sourceEl.value !== rec.source_snippet) sourceEl.value = rec.source_snippet;
  sourceEl.dataset.boundCaseId = String(rec.case_id);
  sourceEl.removeAttribute("aria-invalid");
}
// </review-pure>

// P3-N2: binds the editor to this record object with a new generation, so an edit goes to exactly
// the record on screen even when two records share a case ID.
function bindEditorTo(rec) {
  bindSourceEditor(els.source, rec);
  editorBindGen += 1;
  editorBinding = { rec, gen: editorBindGen };
  els.source.dataset.bindGen = String(editorBindGen);
}

// <review-pure name="boundRecord">
// The record the source editor is bound to: the bound record object itself (P3-N2), and only
// while it is still in the document, its case ID is the one on the editor and the binding is the
// latest generation. Never a lookup by case ID, which picks the first of two equal IDs.
function boundRecord(dossiers, sourceEl, binding) {
  const id = sourceEl && sourceEl.dataset ? sourceEl.dataset.boundCaseId : undefined;
  if (typeof id !== "string" || !Array.isArray(dossiers) || !binding || !binding.rec) return null;
  if (sourceEl.dataset.bindGen !== String(binding.gen)) return null;
  if (!dossiers.includes(binding.rec) || String(binding.rec.case_id) !== id) return null;
  return binding.rec;
}
// </review-pure>

// P3-N3: the verdict, the signature line and the seal go to "checking" synchronously, before
// anything is awaited, so a newly bound source or an accepted edit never sits beside the previous
// input's verdict or intact seal.
function markCasePending() {
  const text = uiText("casePending");
  if (els.verdictCode) {
    els.verdictCode.className = "verdict-state-line v-hold";
    els.verdictCode.textContent = text;
  }
  if (els.verdictDesc) els.verdictDesc.textContent = "";
  if (els.kvSig) els.kvSig.textContent = text;
  if (els.sealBox) {
    setBanner(els.sealBox, null, text, false);
    els.sealBox.dataset.caseState = "pending";
    els.sealBox.setAttribute("aria-busy", "true");
  }
}

function markCaseSettled(state) {
  if (!els.sealBox) return;
  els.sealBox.dataset.caseState = state;
  els.sealBox.removeAttribute("aria-busy");
}

// Claim rows of the case that was on screen are switched off until the new case's rows replace
// them, so a claim of the previous case cannot be edited while it looks like the selected one.
function lockStaleClaimInputs() {
  if (!els.claims) return;
  for (const input of els.claims.querySelectorAll("input")) input.disabled = true;
}

// Title, summary and claim notes are display narrative written beside the case. They are not in
// the signed VCVD-v4 record, so they are labelled as unsigned next to the seal.
function showEditorialScope() {
  // V3-2: the disclosure is always shown; a missing translation falls back to English.
  if (!els.caseSummary) return;
  let note = document.getElementById("wb-editorial-scope");
  if (!note) {
    note = document.createElement("p");
    note.id = "wb-editorial-scope";
    note.className = "claim-note";
    els.caseSummary.after(note);
  }
  note.textContent = uiText("editorialScope");
  els.caseTitle.dataset.sealScope = "unsigned";
  els.caseSummary.dataset.sealScope = "unsigned";
}

function isCaseModified(idx) {
  const cur = workingDoc.dossiers[idx];
  const orig = originalDoc.dossiers[idx];
  return JSON.stringify(cur) !== JSON.stringify(orig);
}

function applyTamperPreset(rec, origRec) {
  if (origRec.short_id === "CASE-01") {
    rec.source_snippet = origRec.source_snippet
      .replace("/* legacy unsafe path removed in v3.9:\n       ", "")
      .replace("; */", ";");
  } else if (origRec.short_id === "CASE-02") {
    rec.source_snippet = origRec.source_snippet.replace("Ok(plain_len)", "Ok(plain_len + 0)");
  } else if (origRec.short_id === "CASE-03") {
    rec.source_snippet = origRec.source_snippet.replace(
      "// disabled during benchmark: if !node.mu.TryLock() { return ErrLeaseContended }",
      "if !node.mu.TryLock() { return ErrLeaseContended }"
    );
  } else if (origRec.short_id === "CASE-04") {
    rec.repro_passes = 6;
  } else {
    rec.source_snippet = origRec.source_snippet.replace(
      "/* missing bounds check: if (headroom + pkt_len > pool->frame_size) return -EMSGSIZE; */",
      "if (headroom + pkt_len > pool->frame_size) return -EMSGSIZE;"
    );
  }
}

// An input the engine refuses (for example an empty or over-long needle) is not a verdict.
// The queue stays as it was and the status lines say that nothing was adjudicated, so the
// previous "verified" state is not read as the answer to the input that failed.
function showInputError(err, statusEl = null, inputEl = null) {
  const detail = errorMessage(err);
  if (inputEl) inputEl.setAttribute("aria-invalid", "true");
  // Every claim row described the last adjudicated input: blank them, and say on a row whose
  // field holds refused text that it was refused.
  if (els.claims) {
    for (const row of els.claims.querySelectorAll("[data-claim-idx]")) {
      const st = row.querySelector('[data-role="claim-status"]');
      const refused = row.querySelector('[aria-invalid="true"]') !== null;
      row.classList.remove("is-failed");
      if (st) {
        st.className = refused ? "claim-fail" : "";
        st.textContent = refused ? strings.inputError : "—";
      }
    }
  }
  if (statusEl) {
    statusEl.className = "claim-fail";
    statusEl.textContent = strings.inputError;
  }
  if (els.bundleStatus) {
    els.bundleStatus.textContent = `${strings.inputError} · ${detail}`;
    els.bundleStatus.classList.add("is-tampered");
  }
  setBanner(els.sealBox, strings.inputError, strings.needleHint, true);
  markCaseSettled("refused");
  if (els.verdictCode) {
    els.verdictCode.className = "verdict-state-line v-reject";
    els.verdictCode.textContent = strings.inputError;
  }
  if (els.verdictDesc) els.verdictDesc.textContent = detail;
  // The S0-S4 ladder and the verdict column described the last accepted input. Blank them
  // rather than leave "VALID" or a reached stage next to an input that was never adjudicated.
  if (els.ladderTrack) els.ladderTrack.textContent = "";
  for (const el of [
    els.kvClaims,
    els.kvSweep,
    els.kvRouter,
    els.kvMemory,
    els.kvBoots,
    els.kvWilson,
    els.kvSeal,
    els.kvSha,
    els.kvSig,
  ]) {
    if (el) el.textContent = "—";
  }
}

// The queue buttons are built once and updated in place, so keyboard focus stays on the tab
// that was just used. Order: dossiers, then the RTL tab (when present), then the SARIF gate.
const queueTabs = [];

function buildQueueTab({ id = null, controls, topLeft, topClass, topRight, file, meta, onSelect }) {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "queue-item";
  if (id) btn.id = id;
  btn.setAttribute("role", "tab");
  btn.setAttribute("aria-controls", controls);

  const top = document.createElement("div");
  top.className = "queue-item-top";
  const left = document.createElement("span");
  left.className = "text-ash";
  const badge = document.createElement("span");
  top.append(left, badge);
  const fileEl = document.createElement("div");
  fileEl.className = "queue-item-file";
  const metaEl = document.createElement("div");
  metaEl.className = "queue-item-meta mono";
  btn.append(top, fileEl, metaEl);
  btn.addEventListener("click", onSelect);
  els.queueList.appendChild(btn);

  const tab = { btn, left, badge, fileEl, metaEl };
  setQueueTabText(tab, { topLeft, topClass, topRight, file, meta });
  queueTabs.push(tab);
  return tab;
}

function setQueueTabText(tab, { topLeft, topClass, topRight, file, meta }) {
  tab.left.textContent = topLeft;
  tab.badge.className = topClass;
  tab.badge.textContent = topRight;
  tab.fileEl.textContent = file;
  tab.metaEl.textContent = meta;
}

function hasRtlTab() {
  return Boolean(els.rtlWorkspace) && Array.isArray(workingDoc.rtl_presets) && workingDoc.rtl_presets.length > 0;
}

function buildQueue() {
  workingDoc.dossiers.forEach((rec, idx) => {
    buildQueueTab({
      controls: "wb-dossier-center",
      topLeft: rec.short_id,
      topClass: "q-badge-pass",
      topRight: "",
      file: rec.tab_label,
      meta: "",
      onSelect: () => {
        activeMode = "dossier";
        activeIndex = idx;
        syncWorkspaceMode();
        renderQueueSidebar();
        renderActiveCase(true);
      },
    });
  });

  // Tab 6: Corvel Dry-Lab RTL & Firmware Prover
  if (hasRtlTab()) {
    buildQueueTab({
      id: "wb-rtl-tab",
      controls: "wb-rtl-workspace",
      topLeft: strings.rtlTabLeft,
      topClass: "q-badge-pass",
      topRight: strings.rtlTabBadge,
      file: "corvel-drylab-rtl.sv",
      meta: strings.rtlTabMeta,
      onSelect: () => {
        activeMode = "rtl";
        syncWorkspaceMode();
        renderQueueSidebar();
        renderActiveRtl(true);
      },
    });
  }

  // Tab 7: Live SARIF 2.1.0 CI Gate
  buildQueueTab({
    id: "wb-sarif-tab",
    controls: "wb-sarif-workspace",
    topLeft: strings.sarifTabLeft,
    topClass: "q-badge-sarif",
    topRight: "SARIF 2.1",
    file: "sarif-2.1.0-runner.json",
    meta: "POST /api/v1/sarif-gate",
    onSelect: () => {
      activeMode = "sarif";
      syncWorkspaceMode();
      renderQueueSidebar();
    },
  });
}

function selectedQueueIndex() {
  if (activeMode === "dossier") return activeIndex;
  if (activeMode === "rtl" && hasRtlTab()) return workingDoc.dossiers.length;
  return queueTabs.length - 1;
}

function renderQueueSidebar() {
  // Adjudicate every case before touching the list: a refused input must not leave it empty.
  const adjudications = workingDoc.dossiers.map((rec) =>
    replayAdjudicateRecord(rec, workingDoc.router_model, workingDoc.pattern_catalog)
  );
  if (queueTabs.length === 0) buildQueue();
  let killed = 0;
  let held = 0;
  let escalated = 0;

  workingDoc.dossiers.forEach((rec, idx) => {
    const adj = adjudications[idx];
    if (adj.verdictState === 0) killed++;
    else if (adj.verdictState === 1 || adj.flakyCapped) held++;
    else escalated++;
    const b = queueBadge(adj.verdictState, adj.highestStage);
    setQueueTabText(queueTabs[idx], {
      topLeft: rec.short_id,
      topClass: b.cls,
      topRight: b.text,
      file: rec.tab_label,
      meta: fmt(strings.queueMeta, {
        p: adj.tpProbability.toFixed(2),
        passes: rec.repro_passes,
        attempts: rec.repro_attempts,
      }),
    });
  });

  const selected = selectedQueueIndex();
  queueTabs.forEach((tab, idx) => {
    tab.btn.setAttribute("aria-selected", idx === selected ? "true" : "false");
    tab.btn.tabIndex = idx === selected ? 0 : -1;
  });

  els.funnelSummary.textContent = strings.funnelSummary
    .replace("{killed}", String(killed))
    .replace("{held}", String(held))
    .replace("{esc}", String(escalated));
}

function syncWorkspaceMode() {
  const isDossier = activeMode === "dossier";
  const isRtl = activeMode === "rtl";
  const isSarif = activeMode === "sarif";
  els.dossierCenter.hidden = !isDossier;
  els.dossierRight.hidden = !isDossier;
  if (els.rtlWorkspace) els.rtlWorkspace.hidden = !isRtl;
  els.sarifWorkspace.hidden = !isSarif;
}

function renderStageTrack(adj, stageMask) {
  els.ladderTrack.textContent = "";
  const stages = [
    { s: 0, label: "S0" },
    { s: 1, label: "S1" },
    { s: 2, label: "S2" },
    { s: 3, label: "S3" },
    { s: 4, label: "S4" },
  ];
  for (const item of stages) {
    const div = document.createElement("div");
    div.className = "ladder-rung";
    const inMask = (stageMask & (1 << item.s)) !== 0;
    if (adj.highestStage >= item.s && (adj.verdictState >= 3 || (adj.verdictState === 1 && item.s === 0 && inMask))) {
      div.classList.add("is-reached");
    } else if (inMask && item.s >= 3 && !adj.reproQuorumMet) {
      div.classList.add("is-demoted");
    }
    div.textContent = item.label;
    els.ladderTrack.appendChild(div);
  }
}

// True while a field of the case on screen holds text the engine refused.
function hasRefusedInput() {
  if (els.source && els.source.getAttribute("aria-invalid") === "true") return true;
  return Boolean(els.claims && els.claims.querySelector('[aria-invalid="true"]'));
}

// Commits one edit of a case. `apply` writes the edit into the record and returns the function
// that takes it back. The engine adjudicates the edited record first. A refused edit is taken
// back, so the document only ever holds input the engine accepted: the list, the bundle check
// and a signing request never meet a record they cannot adjudicate. The field keeps what was
// typed and is marked, and renderActiveCase paints no verdict while a marked field is on screen.
let lastInputError = null;

function commitCaseEdit(rec, inputEl, apply) {
  const undo = apply();
  try {
    replayAdjudicateRecord(rec, workingDoc.router_model, workingDoc.pattern_catalog);
  } catch (err) {
    undo();
    lastInputError = err;
    showInputError(err, null, inputEl);
    return;
  }
  inputEl.removeAttribute("aria-invalid");
  renderQueueSidebar();
  renderActiveCase(false).catch((err) => showInputError(err));
}

// Renders wait on hashing and signature checks. Each render takes a number; one that finishes
// after a newer render has started is dropped, so an older result cannot overwrite a newer one.
// A reset of the input fields asked for by a dropped render is carried over to the next one.
let caseRenderSeq = 0;
let caseInputResetPending = false;

async function renderActiveCase(resetInputs = false) {
  const seq = ++caseRenderSeq;
  if (resetInputs) caseInputResetPending = true;
  const rec = workingDoc.dossiers[activeIndex];
  const origRec = originalDoc.dossiers[activeIndex];
  // The editor is bound to this case now, before the first await, and the previous case's claim
  // fields are switched off until this case's rows replace them.
  if (caseInputResetPending) {
    bindEditorTo(rec);
    lockStaleClaimInputs();
  }
  // P3-N3: from now until this render (and only this render) paints, the verdict and the seal say
  // they are being checked; the previous case's verdict and intact seal are not left on screen.
  markCasePending();
  const t0 = performance.now();
  const adj = replayAdjudicateRecord(rec, workingDoc.router_model, workingDoc.pattern_catalog);
  const canon = buildCanonicalRecordString(rec, adj);
  const liveRecordSha = await sha256Hex(canon);
  const liveSigValid = ed25519Supported
    ? await verifyEd25519Hex(trust.pubKeyHex, canon, rec.ed25519_signature_hex)
    : false;
  const fullCheck = ed25519Supported
    ? await verifyFullBundle(workingDoc, trust.bundleSha256, trust.pubKeyHex)
    : null;
  const elapsedMs = Math.max(0.05, performance.now() - t0).toFixed(2);
  if (seq !== caseRenderSeq) return;
  resetInputs = caseInputResetPending;
  caseInputResetPending = false;
  // A field still holds text the engine refused. The record adjudicated above is the last
  // accepted input, not what is on screen, so no verdict is painted next to it. When the case
  // was just switched, only the source editor belongs to this case (the claim rows are rebuilt
  // below); if refused text was typed into it meanwhile, the claim rows are rebuilt by the next
  // render instead.
  const sourceRefused = els.source.getAttribute("aria-invalid") === "true";
  if (resetInputs ? sourceRefused : hasRefusedInput()) {
    if (resetInputs) caseInputResetPending = true;
    showInputError(lastInputError ?? new Error(strings.inputError));
    return;
  }

  if (!ed25519Supported) {
    els.bundleStatus.textContent = strings.edUnsupportedStatus;
    els.bundleStatus.classList.remove("is-tampered");
  } else if (fullCheck.allIntact) {
    els.bundleStatus.textContent = strings.bundleOk
      .replace("{n}", String(workingDoc.dossiers.length))
      .replace("{ms}", elapsedMs);
    els.bundleStatus.classList.remove("is-tampered");
  } else {
    const brokenCount = fullCheck.results.filter((r) => !r.intact).length;
    // R4-10: with every record signature intact but the bundle not matching the pinned release
    // (reordered or foreign records, or a failed pin), the line says so. "Signed live" is shown
    // only when an Edge signature was really applied to a record of this document.
    const anyLiveSigned = workingDoc.dossiers.some((r) => liveSignedRecords.has(r));
    els.bundleStatus.textContent =
      brokenCount === 0
        ? anyLiveSigned
          ? strings.bundleReSigned
          : strings.bundleMembershipFailed ||
            "Record signatures are valid, but this bundle does not match the pinned release"
        : (brokenCount === 1 ? strings.bundleTampered : strings.bundleTamperedMany).replace(
            "{k}",
            String(brokenCount)
          );
    els.bundleStatus.classList.add("is-tampered");
  }

  els.filePath.textContent = rec.file_path;
  els.vulnClass.textContent = rec.vuln_class;
  els.caseTitle.textContent = lang === "ko" ? rec.title_ko : rec.title_en;
  els.caseSummary.textContent = lang === "ko" ? rec.summary_ko : rec.summary_en;
  showEditorialScope();
  els.byteLen.textContent = strings.bytesLabel.replace("{b}", String(adj.haystackByteLength));

  // The source editor was bound to this case before the first await (bindSourceEditor). It is
  // not written again here, so text typed while the case was being verified is kept.
  const claimFlags = claimArrays(adj);

  if (resetInputs) {
    els.claims.textContent = "";
    rec.claims.forEach((cl, cIdx) => {
      const cr = adj.claimResults[cIdx];
      const chip = claimChipState(claimFlags, cIdx);
      const row = document.createElement("div");
      row.className = "claim-chip" + (chip.ok ? "" : " is-failed");
      row.dataset.claimIdx = String(cIdx);

      const top = document.createElement("div");
      top.className = "claim-chip-head";

      const badge = document.createElement("span");
      const modeLabel = cl.must_be_absent ? strings.claimAbsentTag : strings.claimPositiveTag;
      const spanText =
        cl.span_start === 0 && cl.span_end === 0
          ? strings.spanFull
          : `[${cl.span_start}..${cl.span_end}]`;
      badge.textContent = `#${cIdx + 1} ${modeLabel} ${spanText}`;

      const status = document.createElement("span");
      status.className = chip.ok ? "claim-ok" : "claim-fail";
      status.dataset.role = "claim-status";
      status.id = `wb-claim-status-${cIdx}`;
      status.textContent = dossierClaimText(cr, chip);

      top.append(badge, status);

      const input = document.createElement("input");
      input.type = "text";
      input.className = "needle-input";
      input.value = cl.needle;
      input.setAttribute("aria-label", fmt(strings.needleAria, { n: cIdx + 1 }));
      input.setAttribute("aria-describedby", status.id);
      // A needle is 1..63 UTF-8 bytes, so it can never be longer than 63 characters.
      input.maxLength = 63;
      // P3-N2: a bundle with repeated case IDs is shown read-only.
      if (editingLocked) input.disabled = true;
      input.addEventListener("input", () => {
        const claim = rec.claims[cIdx];
        commitCaseEdit(rec, input, () => {
          const accepted = claim.needle;
          claim.needle = input.value;
          return () => {
            claim.needle = accepted;
          };
        });
      });

      const noteText = lang === "ko" ? cl.note_ko || "" : cl.note_en || "";
      const note = document.createElement("p");
      note.className = "claim-note";
      if (noteText) {
        // The note is display narrative, not part of the signed claim (needle, span, mode).
        note.dataset.sealScope = "unsigned";
        const scope = document.createElement("strong");
        scope.textContent = `${uiText("claimNoteLabel")}: `;
        note.append(scope, document.createTextNode(noteText));
      }

      row.append(top, input, note);
      els.claims.appendChild(row);
    });
  } else {
    adj.claimResults.forEach((cr, cIdx) => {
      const row = els.claims.querySelector(`[data-claim-idx="${cIdx}"]`);
      if (!row) return;
      const chip = claimChipState(claimFlags, cIdx);
      row.classList.toggle("is-failed", !chip.ok);
      const st = row.querySelector('[data-role="claim-status"]');
      if (st) {
        st.className = chip.ok ? "claim-ok" : "claim-fail";
        st.textContent = dossierClaimText(cr, chip);
      }
    });
  }

  if (isCaseModified(activeIndex)) {
    els.mutateToggleBtn.textContent = strings.resetCaseBtn;
  } else {
    els.mutateToggleBtn.textContent =
      lang === "ko" ? origRec.tamper_preset.label_ko : origRec.tamper_preset.label_en;
  }

  els.verdictCode.className = `verdict-state-line ${verdictTone(adj.verdictState)}`;
  els.verdictCode.textContent = `${adj.verdictCode}`;
  els.verdictDesc.textContent = strings.verdictExplain[String(adj.verdictState)];

  renderStageTrack(adj, rec.stage_mask);

  const shadowCount = adj.commentShadowOffsets.filter((x) => x >= 0).length;
  els.kvClaims.textContent =
    fmt(strings.kvVcnd, { p: adj.claimsPassed, t: adj.claimsTotal }) +
    (adj.failedClaimIndex !== -1 ? fmt(strings.kvFail, { n: adj.failedClaimIndex + 1 }) : strings.kvPass) +
    (shadowCount > 0 ? fmt(strings.kvShadow, { k: shadowCount }) : "");
  els.kvSweep.textContent = `FNV-1a64 ${adj.sweepDigestHex}`;
  els.kvRouter.textContent = `64t P=${adj.tpProbability.toFixed(4)} · ${adj.actionCode}`;
  els.kvMemory.textContent = `${adj.bestPatternId} (ov=${adj.bestPatternOverlap}, ${adj.topPatternScore.toFixed(4)})`;
  els.kvBoots.textContent =
    fmt(strings.runsLabel, { passes: rec.repro_passes, attempts: rec.repro_attempts }) +
    (adj.flakyCapped ? ` · ${strings.slabDemotedNote}` : "");
  els.kvWilson.textContent = `Wilson 95% [${adj.wilsonCi95[0].toFixed(4)}, ${adj.wilsonCi95[1].toFixed(4)}]`;
  els.kvSeal.textContent = `VCVD ${adj.provenanceSealHash}`;
  els.kvSha.textContent = `SHA-256 ${liveRecordSha.slice(0, 20)}…`;
  els.kvSig.textContent = !ed25519Supported
    ? strings.edUnsupportedShort
    : liveSigValid
    ? fmt(strings.sigValid, {
        key: trust.pubKeyHex.slice(0, 12),
        sig: rec.ed25519_signature_hex.slice(0, 14),
      })
    : strings.sigInvalidShort;

  const recordMatchesOriginal =
    liveSigValid &&
    adj.provenanceSealHash === origRec.provenance_seal_hash &&
    liveRecordSha === origRec.record_sha256;
  // P3-N1: "original case" also needs verified membership in the pinned release bundle.
  // Without a well-formed release pin on the page no bundle can vouch for membership.
  const releasePinned = typeof trust.bundleSha256 === "string" && /^[0-9a-f]{64}$/.test(trust.bundleSha256);
  const matchesOriginal =
    recordMatchesOriginal && releasePinned && pinnedMembership(fullCheck, originalPin, activeIndex, liveRecordSha);

  if (!ed25519Supported) {
    // Not a tamper finding: the browser cannot check the signature at all.
    setBanner(els.sealBox, null, `${strings.edUnsupportedTitle} — ${strings.edUnsupportedBody}`, false);
  } else if (matchesOriginal) {
    setBanner(els.sealBox, strings.sealIntactTitle, `${strings.sealIntactBody} ${uiText("sealScope")}`, false);
  } else if (recordMatchesOriginal) {
    // P3-N1: an authentic record, but the pinned bundle did not vouch for it: not the original case.
    setBanner(els.sealBox, uiText("sealMemberUnverifiedTitle"), `${uiText("sealMemberUnverifiedBody")} ${uiText("sealScope")}`, true);
  } else if (liveSigValid) {
    setBanner(els.sealBox, strings.sealEdgeSignedTitle, `${strings.sealEdgeSignedBody} ${uiText("sealScope")}`, false);
  } else {
    setBanner(els.sealBox, strings.sealBrokenTitle, strings.sealBrokenBody, true);
  }
  markCaseSettled(
    !ed25519Supported
      ? "unchecked"
      : matchesOriginal
      ? "original"
      : recordMatchesOriginal
      ? "member-unverified"
      : liveSigValid
      ? "edge-signed"
      : "broken"
  );
}

let rtlRenderSeq = 0;

// R4-13 (R6): which RTL presets of the document as loaded the publisher-signed preset index
// authenticated under the pinned key (filled in once by init). A preset is shown under its ID,
// tab label and title only when its name maps to its exact payload in that index.
let rtlPresetNameAuth = [];

// <review-pure name="rtlPresetLabel">
// The text a preset may be listed under. An unauthenticated preset is never shown under the ID or
// labels the reference data supplies: it gets a neutral, numbered "unverified" label instead.
function rtlPresetLabel(preset, idx, authenticated, isKo) {
  if (authenticated === true && preset && typeof preset.preset_id === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(preset.preset_id)) {
    return { verified: true, id: preset.preset_id, button: `${preset.preset_id} · ${preset.tab_label}` };
  }
  const text = isKo ? `미확인 프리셋 ${idx + 1} (이름 인증 안 됨)` : `UNVERIFIED PRESET ${idx + 1} (name not authenticated)`;
  return { verified: false, id: text, button: text };
}
// </review-pure>

async function renderActiveRtl(resetInputs = false) {
  if (!els.rtlWorkspace || !Array.isArray(workingDoc.rtl_presets)) return;
  const preset = workingDoc.rtl_presets[activeRtlIndex];
  if (!preset) return;
  // Same rule as renderActiveCase: a render overtaken by a newer one writes nothing.
  const seq = ++rtlRenderSeq;

  if (els.rtlPresets) {
    // Built once and updated in place so the focused preset button stays focused.
    if (els.rtlPresets.children.length !== workingDoc.rtl_presets.length) {
      els.rtlPresets.textContent = "";
      workingDoc.rtl_presets.forEach((p, idx) => {
        const b = document.createElement("button");
        b.type = "button";
        b.addEventListener("click", () => {
          activeRtlIndex = idx;
          renderActiveRtl(true);
        });
        els.rtlPresets.appendChild(b);
      });
    }
    workingDoc.rtl_presets.forEach((p, idx) => {
      const b = els.rtlPresets.children[idx];
      b.className = "btn " + (idx === activeRtlIndex ? "btn-primary" : "btn-secondary") + " btn-compact";
      b.setAttribute("aria-pressed", idx === activeRtlIndex ? "true" : "false");
      const unchanged = Boolean(originalDoc?.rtl_presets?.[idx] && JSON.stringify(p.payload) === JSON.stringify(originalDoc.rtl_presets[idx].payload));
      const label = rtlPresetLabel(p, idx, Boolean(rtlPresetNameAuth[idx] && unchanged), lang === "ko");
      b.textContent = label.button;
      b.dataset.presetName = label.verified ? "authenticated" : "unauthenticated";
    });
  }

  // R4-13 (R6): the name, like the receipt, is shown as the publisher's only when authenticated and unmodified.
  const activeUnchanged = Boolean(originalDoc?.rtl_presets?.[activeRtlIndex] && JSON.stringify(preset.payload) === JSON.stringify(originalDoc.rtl_presets[activeRtlIndex].payload));
  const presetLabel = rtlPresetLabel(preset, activeRtlIndex, Boolean(rtlPresetNameAuth[activeRtlIndex] && activeUnchanged), lang === "ko");
  if (els.rtlModuleTitle) {
    els.rtlModuleTitle.textContent = presetLabel.verified
      ? `${presetLabel.id} (${preset.payload.module_name}) · ${lang === "ko" ? preset.title_ko : preset.title_en}`
      : presetLabel.id;
    els.rtlModuleTitle.dataset.presetName = presetLabel.verified ? "authenticated" : "unauthenticated";
  }

  if (resetInputs && els.rtlSource) {
    els.rtlSource.value = preset.payload.rtl_source;
  }

  // P3-N3: before the first await, the status and the receipt say "checking" and the previous
  // claim chips are removed, so nothing of an earlier source or preset stays beside this one.
  const rtlPending = uiText("rtlPending");
  if (els.rtlStatus) {
    els.rtlStatus.className = "verdict-state-line v-hold";
    els.rtlStatus.textContent = rtlPending;
  }
  if (els.rtlClaims) els.rtlClaims.textContent = "";
  if (els.rtlReceipt) {
    els.rtlReceipt.classList.remove("is-broken");
    els.rtlReceipt.textContent = rtlPending;
    els.rtlReceipt.dataset.rtlState = "pending";
    els.rtlReceipt.setAttribute("aria-busy", "true");
  }

  let res;
  try {
    res = await runRtlProver(preset.payload);
  } catch (err) {
    if (seq !== rtlRenderSeq) return;
    // A refused RTL input leaves no result: clear the previous status, claims and receipt.
    const detail = err instanceof Error ? err.message : String(err);
    if (els.rtlStatus) {
      els.rtlStatus.className = "verdict-state-line v-reject";
      els.rtlStatus.textContent = `${strings.inputError} · ${detail}`;
    }
    for (const el of [els.rtlClaims, els.rtlTelemetry]) {
      if (el) el.textContent = "";
    }
    if (els.rtlReceipt) {
      els.rtlReceipt.classList.add("is-broken");
      els.rtlReceipt.textContent = strings.inputError;
      els.rtlReceipt.dataset.rtlState = "refused";
      els.rtlReceipt.removeAttribute("aria-busy");
    }
    return;
  }
  const receipt = preset.expected_receipt;
  // N6: a v4.1 receipt must also name the digest of this exact payload.
  let localRtlSha = "";
  try {
    localRtlSha = receipt ? await expectedSuiteReceiptSha256("rtl-prove", res, receipt, preset.payload) : "";
  } catch {
    localRtlSha = "";
  }
  // R4-13 (R6): a receipt is reported as the preset's valid receipt only for a preset whose name
  // the signed index authenticated, so an authentic receipt never vouches for a re-labelled input.
  const sigCheck =
    ed25519Supported && presetLabel.verified && receipt && localRtlSha && receipt.receipt_sha256 === localRtlSha
      ? await verifySuiteReceiptWeb(receipt, trust.pubKeyHex)
      : { valid: false };
  if (seq !== rtlRenderSeq) return;

  if (els.rtlClaims) {
    // Pass or fail per claim comes from the engine's own per-claim arrays of the same sweep the
    // prover ran, never from the offsets alone: a span past the end of the source also yields -1.
    let sweep = null;
    try {
      sweep = rtlScopedSweep(preset.payload);
    } catch {
      sweep = null;
    }
    els.rtlClaims.textContent = "";
    preset.payload.invariant_claims.forEach((cl, idx) => {
      const matched = res.matched_offsets[idx];
      const shadow = res.comment_shadow_offsets[idx];
      const chipState = claimChipState(sweep, idx);
      const ok = chipState.ok;
      const chip = document.createElement("div");
      chip.className = "claim-chip" + (ok ? "" : " is-failed");
      const head = document.createElement("div");
      head.className = "claim-chip-head";
      const left = document.createElement("span");
      left.textContent = `#${idx + 1} ${cl.must_be_absent ? strings.claimAbsentTag : strings.claimPositiveTag} · ${cl.needle}`;
      const right = document.createElement("span");
      right.className = ok ? "claim-ok" : "claim-fail";
      right.textContent = rtlChipText(strings, cl, chipState, matched, shadow);
      head.append(left, right);
      chip.appendChild(head);
      els.rtlClaims.appendChild(chip);
    });
  }

  if (els.rtlStatus) {
    const tone =
      res.prover_status === "INVALID_RTL_MODULE" ||
          res.prover_status.includes("TROJAN") ||
          res.prover_status.includes("VIOLATED") ||
          res.prover_status.includes("VIOLATION")
        ? "v-reject"
        : "v-hold";
    els.rtlStatus.className = `verdict-state-line ${tone}`;
    els.rtlStatus.textContent = fmt(strings.rtlStatusLine, {
      status: res.prover_status,
      p: res.claims_passed,
      t: res.claims_total,
    });
  }

  if (els.rtlTelemetry) {
    const t = res.structural_rtl_telemetry;
    const w = res.regression_trials.wilson_ci95;
    els.rtlTelemetry.textContent = "";
    const rows = [
      [strings.rtlTelLabels[0], `${res.module_name} · ${res.rtl_sha256.slice(0, 18)}…`],
      [
        strings.rtlTelLabels[1],
        `clk=${t.clocked_always_blocks} · comb=${t.combinational_always_blocks} · rst=${t.reset_signal_present} · latch_risk=${t.inferred_latch_risk}`,
      ],
      [
        strings.rtlTelLabels[2],
        t.wide_magic_comparators.length > 0 ? t.wide_magic_comparators.join(", ") : strings.rtlTelZero,
      ],
      [
        strings.rtlTelLabels[3],
        fmt(strings.rtlTelReported, {
          p: res.regression_trials.passes,
          a: res.regression_trials.attempts,
          lo: w[0].toFixed(4),
          hi: w[1].toFixed(4),
          digest: res.sweep_digest_hex,
        }),
      ],
    ];
    for (const [k, v] of rows) {
      const node = document.createElement("div");
      node.className = "stage-node";
      const h = document.createElement("div");
      h.className = "stage-node-head";
      const s1 = document.createElement("span");
      s1.textContent = k;
      h.appendChild(s1);
      const val = document.createElement("div");
      val.className = "stage-node-val";
      val.textContent = v;
      node.append(h, val);
      els.rtlTelemetry.appendChild(node);
    }
  }

  if (els.rtlReceipt) {
    if (!ed25519Supported) {
      setBanner(els.rtlReceipt, null, `${strings.edUnsupportedTitle} — ${strings.edUnsupportedBody}`, false);
    } else {
      els.rtlReceipt.classList.toggle("is-broken", !sigCheck.valid);
      els.rtlReceipt.textContent = sigCheck.valid
        ? `${receipt.schema === SUITE_RECEIPT_SCHEMA_V4_1 ? "VERICULL-SUITE-V4.1" : "VERICULL-SUITE-V4"} Ed25519 VALID · sha256=${sigCheck.computedSha.slice(0, 18)}…`
        : strings.rtlUnsignedEdit;
    }
    els.rtlReceipt.dataset.rtlState = !ed25519Supported ? "unchecked" : sigCheck.valid ? "verified" : "unsigned";
    // R5-11: the verified schema as a typed fact, so a test never matches presentation text.
    if (ed25519Supported && sigCheck.valid && receipt) els.rtlReceipt.dataset.rtlSchema = receipt.schema;
    else delete els.rtlReceipt.dataset.rtlSchema;
    els.rtlReceipt.removeAttribute("aria-busy");
  }
}

// Whether an Edge receipt was signed by the release key and covers what this browser computes
// for the same payload.
async function rtlReceiptCovers(payload, receipt) {
  try {
    const local = await runRtlProver(payload);
    // N6: a fresh Edge receipt must be v4.1 and name the digest of the payload that was sent.
    if (!receipt || receipt.schema !== SUITE_RECEIPT_SCHEMA_V4_1) return false;
    const localSha = await expectedSuiteReceiptSha256("rtl-prove", local, receipt, payload);
    if (!localSha || receipt.receipt_sha256 !== localSha) return false;
    return (await verifySuiteReceiptWeb(receipt, trust.pubKeyHex)).valid;
  } catch {
    return false;
  }
}

async function signActiveRtlViaEdge() {
  if (!els.rtlSignBtn) return;
  if (!ed25519Supported) {
    setBanner(els.rtlReceipt, null, `${strings.edUnsupportedTitle} — ${strings.edUnsupportedBody}`, false);
    return;
  }
  // The reply answers one preset as it was sent. It is kept only while that payload is unedited,
  // and it is reported on screen only while that preset is the one shown.
  const index = activeRtlIndex;
  const preset = workingDoc.rtl_presets[index];
  const sent = JSON.stringify(preset.payload);
  const shown = () => activeRtlIndex === index && workingDoc.rtl_presets[index] === preset;
  const done = beginBusy(els.rtlSignBtn, strings.signingBusy);
  try {
    const { res, out } = await edgeFetchJson("/api/v1/suite/rtl-prove", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: sent,
    });
    if (!res.ok) throw new Error(apiErrorDetail(out, res));
    const covers = await rtlReceiptCovers(preset.payload, out);
    // Edited or reset while the request was out: this reply is not the answer to what is there
    // now, and the receipt line already describes the current source.
    if (workingDoc.rtl_presets[index] !== preset || JSON.stringify(preset.payload) !== sent) return;
    // A reply that fails the check does not replace the receipt the preset already has.
    if (!covers) throw new Error(strings.receiptRejected);
    preset.expected_receipt = out;
    if (shown()) await renderActiveRtl(false);
  } catch (err) {
    // The claims and telemetry are this browser's own check of the source on screen and stay.
    // Only the receipt line reports the failed signing, and only for the preset it was asked for.
    if (shown()) setBanner(els.rtlReceipt, strings.signApiTitle, signFailureText(err), true);
  } finally {
    done();
  }
}

// Result fields of an Edge-signed dossier that are copied onto the record it was requested for.
// R4-10: records that an Edge signature was applied to in this session. The bundle line may say
// "signed live" only when that actually happened, never merely because record signatures hold.
const liveSignedRecords = new WeakSet();

const SIGNED_DOSSIER_FIELDS = [
  // R4-2: every fresh Edge signature is issued under stage-evidence v2 and signs that marker.
  "adjudication_semantics",
  "verdict_state",
  "verdict_code",
  "router_action",
  "action_code",
  "tp_probability",
  "highest_stage",
  "stage_code",
  "repro_quorum_met",
  "claims_total",
  "claims_passed",
  "failed_claim_index",
  "matched_offsets",
  "comment_shadow_offsets",
  "wilson_ci95",
  "best_pattern_id",
  "best_pattern_overlap",
  "top_pattern_score",
  "sweep_digest_hex",
  "provenance_seal_hash",
  "record_sha256",
  "ed25519_signature_hex",
  "signer_pubkey_hex",
];

// The request body for signing one case: its input fields only.
function caseSignRequest(rec) {
  return JSON.stringify({
    case_id: rec.case_id,
    file_path: rec.file_path,
    vuln_class: rec.vuln_class,
    source_snippet: rec.source_snippet,
    telemetry: rec.telemetry,
    claims: rec.claims,
    repro_passes: rec.repro_passes,
    repro_attempts: rec.repro_attempts,
    has_static_invariant: rec.has_static_invariant,
    stage_mask: rec.stage_mask,
    // R4-2: per-stage evidence travels with the request, so a v2 case keeps its S3/S4 counts.
    ...(rec.s3_passes !== undefined && rec.s3_passes !== null ? { s3_passes: rec.s3_passes } : {}),
    ...(rec.s4_passes !== undefined && rec.s4_passes !== null ? { s4_passes: rec.s4_passes } : {}),
  });
}

// Whether an Edge signature covers what this browser computes for the record it would be put on.
async function edgeSignatureCovers(rec, signed, returned = undefined) {
  try {
    const candidate = { ...rec, ...signed };
    // R4-2: the Edge issues under stage-evidence v2. The returned dossier's adjudication inputs
    // must equal the v2 projection of the record the signature would be put on.
    if (candidate.adjudication_semantics !== STAGE_EVIDENCE_V2) return false;
    if (
      returned !== undefined &&
      canonicalJsonForInputs(adjudicationInputProjection(returned)) !==
        canonicalJsonForInputs(adjudicationInputProjection(candidate))
    ) {
      return false;
    }
    const adj = adjudicateRecord(candidate, workingDoc.router_model, workingDoc.pattern_catalog);
    return await verifyEd25519Hex(
      trust.pubKeyHex,
      buildCanonicalRecordString(candidate, adj),
      String(signed.ed25519_signature_hex)
    );
  } catch {
    return false;
  }
}

async function signActiveCaseViaEdgeApi() {
  if (!ed25519Supported) {
    setBanner(els.sealBox, null, `${strings.edUnsupportedTitle} — ${strings.edUnsupportedBody}`, false);
    return;
  }
  if (hasRefusedInput()) {
    // The document holds the last accepted input, not the refused text on screen: nothing to sign.
    setActionStatus(strings.inputError, true);
    return;
  }
  // The reply answers one record as it was sent. `shown` says whether that record is still the
  // one on screen, `unedited` whether its input is still what was sent.
  const index = activeIndex;
  const rec = workingDoc.dossiers[index];
  const sent = caseSignRequest(rec);
  const shown = () => activeIndex === index && workingDoc.dossiers[index] === rec;
  const unedited = () => workingDoc.dossiers[index] === rec && caseSignRequest(rec) === sent;
  const current = () => unedited() && !(shown() && hasRefusedInput());
  const named = (text) => (shown() ? text : `${rec.short_id} · ${text}`);
  const done = beginBusy(els.signApiBtn, strings.signingBusy);
  setActionStatus(strings.signingBusy, false);
  try {
    const { res, out: payload } = await edgeFetchJson("/api/v1/adjudicate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: sent,
    });
    if (!res.ok) throw new Error(apiErrorDetail(payload, res));
    const d = payload.dossier;
    const dCheck = await verifySingleDossierWeb(
      d,
      workingDoc.router_model,
      workingDoc.pattern_catalog,
      trust.pubKeyHex
    );
    if (!dCheck.intact) {
      throw new Error(strings.dossierRejected);
    }
    const signed = Object.fromEntries(SIGNED_DOSSIER_FIELDS.map((k) => [k, d[k]]));
    const covers = await edgeSignatureCovers(rec, signed, d);
    if (!current()) {
      // The input was edited, reset or replaced on screen by refused text while the request was
      // out. The reply is not applied; the screen keeps describing the input that is there now.
      setActionStatus(named(strings.signStale), true);
      return;
    }
    // The dossier is authentic, but its signature must also cover this record.
    if (!covers) throw new Error(strings.dossierRejected);
    Object.assign(rec, signed);
    liveSignedRecords.add(rec);
    renderQueueSidebar();
    // The case on screen is repainted even when it is another one: its bundle line counts every
    // record in the document, this one included.
    await renderActiveCase(false);
    // An edit made while that render was running leaves the record unsigned again.
    const still = current();
    setActionStatus(named(still ? strings.actionSignedOk : strings.signStale), !still);
  } catch (err) {
    const body = signFailureText(err);
    // The verdict column is this browser's own adjudication of the input on screen. A failed
    // signing does not change that input, so the verdict stays. The seal line reports the
    // failure, and only while the record the request was made for is the one on screen.
    if (shown()) setBanner(els.sealBox, strings.signApiTitle, body, true);
    setActionStatus(named(`${strings.signApiTitle} — ${body}`), true);
  } finally {
    done();
  }
}

function showSarifUnsupported() {
  els.sarifStatus.className = "verdict-state-line v-hold";
  els.sarifStatus.textContent = `${strings.edUnsupportedTitle} — ${strings.edUnsupportedBody}`;
  els.sarifResults.textContent = "";
}

function finishSarifRequest(request) {
  if (!request || activeSarifRequest !== request) return;
  activeSarifRequest = null;
  request.done();
}

function invalidateSarifResult() {
  finishSarifRequest(activeSarifRequest);
  if (!ed25519Supported) {
    showSarifUnsupported();
    return;
  }
  els.sarifStatus.className = "verdict-state-line v-hold";
  els.sarifStatus.textContent = strings.sarifInputChanged;
  els.sarifResults.textContent = "";
}

async function runLiveSarifGate() {
  finishSarifRequest(activeSarifRequest);
  if (!ed25519Supported) {
    showSarifUnsupported();
    return;
  }
  const request = {
    text: els.sarifInput.value,
    done: beginBusy(els.sarifRunBtn, strings.sarifRunning),
  };
  activeSarifRequest = request;
  const current = () => activeSarifRequest === request && els.sarifInput.value === request.text;
  els.sarifStatus.className = "verdict-state-line v-hold";
  els.sarifStatus.textContent = strings.sarifRunning;
  els.sarifStatus.dataset.sarifState = "running";
  els.sarifResults.textContent = "";
  try {
    let bodyObj;
    try {
      bodyObj = typeof vcCore.parseJsonStrict === "function" ? vcCore.parseJsonStrict(request.text) : JSON.parse(request.text);
    } catch {
      // A syntax error from JSON.parse is the engine's wording, not the page's: say what is wrong with the input.
      throw new Error(strings.sarifBadJson);
    }
    // N7: the digest the signed receipt must carry for THIS submission, computed from the request
    // input exactly as the Edge gate binds it, before the request leaves.
    const projection = sarifRequestProjection(bodyObj);
    let expectedRequestSha256 = null;
    if (projection && typeof vcCore.sarifRequestSha256 === "function") {
      try {
        expectedRequestSha256 = await vcCore.sarifRequestSha256(projection.inputs);
      } catch {
        expectedRequestSha256 = null;
      }
    }
    if (!current()) return;
    const { res, out } = await edgeFetchJson("/api/v1/sarif-gate", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(bodyObj),
    });
    if (!current()) return;
    if (!res.ok) throw new Error(apiErrorDetail(out, res));

    // N7: a receipt that is not bound to this request (another scan, a replayed PASSED receipt)
    // shows no decision, however valid its signature is.
    if (!expectedRequestSha256 || !sarifSummaryBound(out && out.summary, projection, expectedRequestSha256)) {
      els.sarifStatus.className = "verdict-state-line v-reject";
      els.sarifStatus.textContent = uiText("sarifRequestMismatch");
      els.sarifStatus.dataset.sarifState = "unbound";
      els.sarifResults.textContent = "";
      return;
    }
    // V1-2 (R5): the reply is checked as received. It may omit the model pair (the pinned pair
    // is then used for replay) or carry a complete pair equal to the pinned one. A partial or
    // different pair is refused before anything is substituted, so a malformed reply never
    // becomes a different, verifiable object.
    if (!replyModelPairAcceptable(out, originalDoc)) {
      els.sarifStatus.className = "verdict-state-line v-reject";
      els.sarifStatus.textContent = uiText("sarifRequestMismatch");
      els.sarifStatus.dataset.sarifState = "model-mismatch";
      els.sarifResults.textContent = "";
      return;
    }
    const bundleCheck = await verifyFullBundle(
      {
        ...out,
        router_model: originalDoc.router_model,
        pattern_catalog: originalDoc.pattern_catalog,
      },
      null,
      trust.pubKeyHex,
      { requireGateSig: true, expectedRequestSha256, expectedScanRef: projection.scanRef }
    );
    if (!current()) return;
    if (!bundleCheck.allIntact || !sarifSummaryBound(out.summary, projection, expectedRequestSha256)) {
      els.sarifStatus.className = "verdict-state-line v-reject";
      els.sarifStatus.textContent = strings.sarifRejected;
      els.sarifStatus.dataset.sarifState = "rejected";
      els.sarifResults.textContent = "";
      return;
    }

    const gate = out.summary;
    const gateTone = { PASSED: "v-confirm", REVIEW_REQUIRED: "v-hold", BLOCKED: "v-reject" };
    // R5-4 (R6): only a receipt issued under the current gate policy (v2) is a live decision. A
    // receipt that verifies under a historical rule is shown as an archival record, never as
    // "decided": its historical classification and today's classification stand side by side,
    // and the tone follows today's. Any other policy shows no decision at all.
    const gateView = gateDecisionView(bundleCheck.gatePolicy, bundleCheck.gateCurrentClassification);
    delete els.sarifStatus.dataset.sarifPolicy;
    delete els.sarifStatus.dataset.sarifHistoricalStatus;
    delete els.sarifStatus.dataset.sarifCurrentStatus;
    if (!gateView.live) {
      els.sarifResults.textContent = "";
      if (!gateView.archival || !gateView.currentClassification) {
        els.sarifStatus.className = "verdict-state-line v-reject";
        els.sarifStatus.textContent = strings.sarifRejected;
        els.sarifStatus.dataset.sarifState = "rejected";
        return;
      }
      const archival = sarifArchivalText(gate, gateView, lang === "ko");
      els.sarifStatus.className = `verdict-state-line ${gateTone[gateView.currentClassification.gate_status] === "v-reject" ? "v-reject" : "v-hold"}`;
      els.sarifStatus.dataset.sarifState = "archival";
      els.sarifStatus.dataset.sarifPolicy = gateView.policy;
      els.sarifStatus.dataset.sarifHistoricalStatus = String(gate.gate_status);
      els.sarifStatus.dataset.sarifCurrentStatus = gateView.currentClassification.gate_status;
      els.sarifStatus.textContent = archival;
      return;
    }
    els.sarifStatus.className = `verdict-state-line ${gateTone[gate.gate_status]}`;
    els.sarifStatus.dataset.sarifState = "decided";
    els.sarifStatus.dataset.sarifPolicy = gateView.policy;
    els.sarifStatus.textContent = fmt(strings.sarifSummary, {
      status: gate.gate_status.replaceAll("_", " "),
      review: gate.review_required,
      // R5-5: the blocking count is confirmed plus escalated; the confirmed count alone is not it.
      block: gate.blocking ?? gate.confirmed_blocking_findings,
    });

    els.sarifResults.textContent = "";
    for (let i = 0; i < out.dossiers.length; i++) {
      const d = out.dossiers[i];
      const rAdj = bundleCheck.results[i].adjudication;
      const card = document.createElement("div");
      card.className = "sarif-result-card";

      const line1 = document.createElement("div");
      line1.className = verdictTone(rAdj.verdictState);
      line1.textContent = `${d.vuln_class} @ ${d.file_path} → ${rAdj.verdictCode}`;

      const line2 = document.createElement("div");
      line2.className = "text-ash";
      line2.textContent = fmt(strings.sarifLine2, {
        p: rAdj.claimsPassed,
        t: rAdj.claimsTotal,
        prob: rAdj.tpProbability.toFixed(4),
        seal: rAdj.provenanceSealHash,
      });

      const line3 = document.createElement("div");
      line3.className = "text-ash mono";
      line3.style.wordBreak = "break-all";
      line3.textContent = `Ed25519 VERIFIED · ${d.ed25519_signature_hex}`;

      card.append(line1, line2, line3);
      els.sarifResults.appendChild(card);
    }
  } catch (err) {
    if (!current()) return;
    els.sarifStatus.className = "verdict-state-line v-reject";
    els.sarifStatus.dataset.sarifState = "error";
    const next = err instanceof EdgeApiUnreachable ? `. ${strings.apiNext}` : "";
    els.sarifStatus.textContent = `${strings.sarifError}: ${errorMessage(err).replace(/[.\s]+$/, "")}${next}`;
    // The cards of an earlier run are not the answer to the input that failed.
    els.sarifResults.textContent = "";
  } finally {
    finishSarifRequest(request);
  }
}

// The reference data could not be loaded: say so in the title, switch off the controls that
// would do nothing, and offer a way to try again.
function showLoadFailure() {
  if (els.bundleStatus) {
    els.bundleStatus.textContent = strings.loadError;
    els.bundleStatus.classList.add("is-tampered");
  }
  if (els.caseTitle) els.caseTitle.textContent = strings.loadError;
  if (els.caseSummary) {
    els.caseSummary.textContent = strings.loadErrorNext;
    if (!document.getElementById("wb-reload-btn")) {
      const reload = document.createElement("button");
      reload.type = "button";
      reload.id = "wb-reload-btn";
      reload.className = "btn btn-secondary btn-compact";
      reload.textContent = strings.reloadBtn;
      reload.addEventListener("click", () => window.location.reload());
      els.caseSummary.after(reload);
    }
  }
  for (const btn of [
    els.signApiBtn,
    els.mutateToggleBtn,
    els.rtlSignBtn,
    els.rtlResetBtn,
    els.sarifRunBtn,
    els.sarifResetBtn,
  ]) {
    if (btn) btn.disabled = true;
  }
  if (els.source) els.source.disabled = true;
  setActionStatus(`${strings.loadError}. ${strings.loadErrorNext}`, true);
}

// Without Ed25519 in this browser the three Edge actions could not be checked, so they stay off.
function applyEd25519Unsupported() {
  for (const btn of [els.signApiBtn, els.rtlSignBtn, els.sarifRunBtn, els.sarifResetBtn]) {
    if (btn) btn.disabled = true;
  }
  showSarifUnsupported();
  setActionStatus(`${strings.edUnsupportedTitle}. ${strings.edUnsupportedBody}`, true);
}

async function init() {
  try {
    ed25519Supported = await detectEd25519();
    const res = await fetch("/data/forensic-dossiers.json", { cache: "no-store" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    originalDoc = await res.json();
    workingDoc = structuredClone(originalDoc);
    // P3-N1: the original document is checked once against the pinned bundle and key; a record is
    // called the original case only when that check (or the working document's) vouches for it.
    originalPin = ed25519Supported ? await verifyFullBundle(originalDoc, trust.bundleSha256, trust.pubKeyHex) : null;
    // R4-13 (R6): preset names are authenticated once, on the document as loaded, before any
    // preset label is shown. Without Ed25519 the index cannot be checked and no name is shown.
    rtlPresetNameAuth = ed25519Supported ? (await authenticateBuiltinPresets(originalDoc, trust.pubKeyHex)).rtl : [];
    // P3-N2: repeated case IDs are refused before the editor is enabled.
    const repeated = duplicateCaseIds(originalDoc && originalDoc.dossiers);
    if (repeated.length > 0) {
      editingLocked = true;
      els.source.disabled = true;
      els.source.readOnly = true;
      if (els.mutateToggleBtn) els.mutateToggleBtn.disabled = true;
      if (els.signApiBtn) els.signApiBtn.disabled = true;
    }

    els.sarifInput.value = JSON.stringify(DEFAULT_SARIF_PAYLOAD, null, 2);

    els.source.addEventListener("input", () => {
      // The edit belongs to the case the editor is bound to (by case ID), not to whatever
      // activeIndex says at this moment.
      if (editingLocked) return;
      const rec = boundRecord(workingDoc.dossiers, els.source, editorBinding);
      if (!rec) return;
      commitCaseEdit(rec, els.source, () => {
        const accepted = rec.source_snippet;
        rec.source_snippet = els.source.value;
        return () => {
          rec.source_snippet = accepted;
        };
      });
    });

    els.mutateToggleBtn.addEventListener("click", () => {
      if (editingLocked) return;
      if (isCaseModified(activeIndex)) {
        workingDoc.dossiers[activeIndex] = structuredClone(originalDoc.dossiers[activeIndex]);
      } else {
        applyTamperPreset(workingDoc.dossiers[activeIndex], originalDoc.dossiers[activeIndex]);
      }
      renderQueueSidebar();
      renderActiveCase(true);
    });

    els.signApiBtn.addEventListener("click", () => {
      if (editingLocked) return;
      signActiveCaseViaEdgeApi();
    });

    if (els.rtlSource) {
      els.rtlSource.addEventListener("input", () => {
        workingDoc.rtl_presets[activeRtlIndex].payload.rtl_source = els.rtlSource.value;
        renderActiveRtl(false);
      });
    }

    if (els.rtlSignBtn) {
      els.rtlSignBtn.addEventListener("click", () => {
        signActiveRtlViaEdge();
      });
    }

    if (els.rtlResetBtn) {
      els.rtlResetBtn.addEventListener("click", () => {
        workingDoc.rtl_presets[activeRtlIndex] = structuredClone(originalDoc.rtl_presets[activeRtlIndex]);
        renderActiveRtl(true);
      });
    }

    els.sarifInput.addEventListener("input", invalidateSarifResult);

    els.sarifRunBtn.addEventListener("click", () => {
      runLiveSarifGate();
    });

    els.sarifResetBtn.addEventListener("click", () => {
      els.sarifInput.value = JSON.stringify(DEFAULT_SARIF_PAYLOAD, null, 2);
      runLiveSarifGate();
    });

    if (els.heroOpenSarif) {
      els.heroOpenSarif.addEventListener("click", (ev) => {
        ev.preventDefault();
        activeMode = "sarif";
        syncWorkspaceMode();
        renderQueueSidebar();
        scrollToElement(document.getElementById("workbench"));
        runLiveSarifGate();
      });
    }

    if (els.heroOpenRtl) {
      els.heroOpenRtl.addEventListener("click", (ev) => {
        ev.preventDefault();
        activeMode = "rtl";
        syncWorkspaceMode();
        renderQueueSidebar();
        renderActiveRtl(true);
        scrollToElement(document.getElementById("workbench"));
      });
    }

    bindTabKeys(els.queueList);
    syncWorkspaceMode();
    renderQueueSidebar();
    if (!ed25519Supported) applyEd25519Unsupported();
    await renderActiveCase(true);
    if (editingLocked) {
      setActionStatus(fmt(uiText("duplicateCaseIds"), { id: duplicateCaseIds(originalDoc.dossiers).join(", ") }), true);
    }
  } catch {
    showLoadFailure();
  }
}

for (const region of document.querySelectorAll(".ledger-scroll")) watchScrollable(region);
init();
