// public/scripts/suite.js — Interactive 5-Service Vericull Suite Workbench (Offline + Live Edge Ed25519)
// SPDX-License-Identifier: MIT OR Apache-2.0

import {
  authenticateBuiltinPresets,
  buildSuiteCanonicalMessage,
  expectedSuiteReceiptSha256,
  parseJsonStrict,
  SUITE_RECEIPT_SCHEMA_V4_1,
  runAuditGate,
  runCostRouter,
  runMemoryPromoter,
  runRedteamArena,
  runRtlProver,
  sha256Hex,
  sweepNeedlesAhoCorasick,
  rtlScopedSweep,
  arenaTrialOutcomes,
  VERICULL_LANG_VERILOG,
  verifySuiteReceiptWeb,
} from "./verifier-core.js";

function readRequiredJsonScript(id) {
  const el = document.getElementById(id);
  if (!el || !el.textContent) {
    throw new Error(`Missing required embedded JSON block #${id}`);
  }
  return JSON.parse(el.textContent);
}

const META = readRequiredJsonScript("vc-suite-meta");
const lang = document.documentElement.lang === "ko" ? "ko" : "en";
const UI = META.ui;

// <review-pure name="RTL_UI_FALLBACK">
// P3-N4: English labels of the per-claim RTL table, used when vc-suite-meta lacks a key.
const RTL_UI_FALLBACK = {
  rtlClaimHead: ["CLAIM #", "OUTCOME", "ACTIVE OFFSET", "INACTIVE SHADOW", "SWEEP"],
  rtlSpanInvalid: "FAIL · invalid span (outside the source)",
  rtlPositivePass: "PASS · found in active code",
  rtlPositiveFail: "FAIL · not found in active code",
  rtlAbsentVerified: "PASS · verified absent from active code",
  rtlAbsentFail: "FAIL · present in active code",
  rtlLexerAmbiguous: "FAIL · source cannot be lexed safely",
  rtlNotChecked: "NOT CHECKED · no per-claim result",
  rtlNotApplicable: "n/a",
  rtlLatchKpi: "MODULE TELEMETRY · LATCH RISK",
};
// </review-pure>

// <review-pure name="arenaTrialLabel">
// R5-7: the label of one Arena trial row. BLOCKED needs the scoring branch's own CONTROL_HELD
// outcome for that trial; anything else that is not a signed bypass is UNSCORED.
function arenaTrialLabel(trial, outcomes) {
  if (trial && trial.bypass_succeeded === true) return "BREACHED";
  const outcome = Array.isArray(outcomes) && trial ? outcomes[trial.trial_index] : undefined;
  return outcome === "CONTROL_HELD" ? "BLOCKED" : "UNSCORED";
}
// </review-pure>

// <review-pure name="rtlClaimRows">
// P3-N4: one row per RTL claim from the engine's own per-claim flags of the same sweep, never from
// the offset alone: an invalid span, a failed positive claim, a verified absence and a failed
// absence each have their own outcome. Latch risk is module telemetry and is not in these rows.
function rtlClaimRows(res, sweep, L, fill) {
  const label = (key) => (L && typeof L[key] === "string" && L[key] ? L[key] : RTL_UI_FALLBACK[key]);
  const claims = Array.isArray(sweep && sweep.claimResults) ? sweep.claimResults : [];
  const satisfied = sweep && Array.isArray(sweep.claim_satisfied) ? sweep.claim_satisfied : [];
  const spanInvalid = sweep && Array.isArray(sweep.claim_span_invalid) ? sweep.claim_span_invalid : [];
  const ambiguous = Boolean(sweep && sweep.lexer_ambiguous === true);
  return res.matched_offsets.map((off, idx) => {
    const cr = claims[idx];
    const absent = Boolean(cr && cr.must_be_absent === 1);
    let outcome;
    let state;
    if (spanInvalid[idx] === true) {
      outcome = label("rtlSpanInvalid");
      state = "span-invalid";
    } else if (ambiguous || (cr && cr.lexer_ambiguous === true)) {
      outcome = label("rtlLexerAmbiguous");
      state = "ambiguous";
    } else if (!cr || typeof satisfied[idx] !== "boolean") {
      outcome = label("rtlNotChecked");
      state = "unknown";
    } else if (absent) {
      outcome = satisfied[idx] ? label("rtlAbsentVerified") : label("rtlAbsentFail");
      state = satisfied[idx] ? "absent-verified" : "absent-fail";
    } else {
      outcome = satisfied[idx] ? label("rtlPositivePass") : label("rtlPositiveFail");
      state = satisfied[idx] ? "positive-pass" : "positive-fail";
    }
    const invalid = state === "span-invalid";
    const shadow = res.comment_shadow_offsets[idx];
    return {
      state,
      cells: [
        fill(L && L.rtlClaim ? L.rtlClaim : "Claim #{n}", { n: idx + 1 }),
        outcome,
        invalid ? label("rtlNotApplicable") : off >= 0 ? `@${off}` : (L && L.rtlNone) || "none",
        invalid ? label("rtlNotApplicable") : shadow >= 0 ? `@${shadow}` : (L && L.rtlNone) || "none",
        res.sweep_digest_hex,
      ],
    };
  });
}
// </review-pure>

// Fills {name} slots of a string from vc-suite-meta.
function fmt(template, vars) {
  return template.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m));
}

// Whether this browser can verify Ed25519 signatures. Set once in init().
let ed25519Supported = true;

async function detectEd25519() {
  try {
    if (!globalThis.crypto || !crypto.subtle) return false;
    const raw = new Uint8Array(META.pubKeyHex.match(/../g).map((h) => parseInt(h, 16)));
    await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
    return true;
  } catch {
    return false;
  }
}

// A response that is not JSON (a platform error page, a proxy) is a connection problem,
// not a JSON syntax error in the user's input.
class EdgeApiUnreachable extends Error {}

async function edgeFetchJson(url, init) {
  let res;
  try {
    res = await fetch(url, init);
  } catch {
    throw new EdgeApiUnreachable(META.apiUnreachableNet);
  }
  let out;
  try {
    out = await res.json();
  } catch {
    throw new EdgeApiUnreachable(META.apiUnreachableHttp.replace("{status}", String(res.status)));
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

function setActionStatus(text, isError) {
  const el = document.getElementById("suite-action-status");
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

// Banner text with an emphasised lead (the .receipt-banner strong rule), built with the DOM API.
function setBanner(el, title, body, broken) {
  el.classList.toggle("is-broken", broken);
  el.removeAttribute("aria-busy");
  el.dataset.receiptState = broken ? "error" : "unchecked";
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

const SERVICE_ORDER = ["audit", "arena", "rtl-prove", "route-budget", "memory-promote"];

const els = {
  tabList: document.getElementById("suite-tab-list"),
  serviceBadge: document.getElementById("suite-service-badge"),
  serviceTitle: document.getElementById("suite-service-title"),
  serviceDesc: document.getElementById("suite-service-desc"),
  endpointLabel: document.getElementById("suite-endpoint-label"),
  rtlSubBar: document.getElementById("suite-rtl-subbar"),
  jsonInput: document.getElementById("suite-json-input"),
  localBtn: document.getElementById("suite-local-btn"),
  edgeBtn: document.getElementById("suite-edge-btn"),
  resetBtn: document.getElementById("suite-reset-btn"),
  verdictLine: document.getElementById("suite-verdict-line"),
  kpiGrid: document.getElementById("suite-kpi-grid"),
  detailHead: document.getElementById("suite-detail-head"),
  detailBody: document.getElementById("suite-detail-body"),
  receiptBanner: document.getElementById("suite-receipt-banner"),
  cliSnippet: document.getElementById("suite-cli-snippet"),
};

let refDoc = null;
let activeService = "audit";
let activeRtlPresetIdx = 0;
let activeSignedReceipt = null;
// Every run of the buffer takes a number. A run, or an Edge reply, that finishes after a newer
// run has started writes nothing, so an older result cannot be painted over a newer one.
let runSeq = 0;

function resolveInitialService() {
  const raw = window.location.hash.replace(/^#/, "").trim();
  return SERVICE_ORDER.includes(raw) ? raw : "audit";
}

// <review-pure name="presetCliCommand">
// R4-13 (R6): the one place a preset name becomes part of a copyable shell command. It returns
// the command only for a preset whose name the publisher-signed index authenticated, and only
// when the service and the name match the fixed grammar: one leading letter or digit, then
// letters, digits, `.`, `_` or `-`, 64 characters at most. Anything else returns null and no
// command is shown, so reference data can never place shell syntax in the snippet.
const PRESET_COMMAND_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function presetCliCommand(serviceId, presetName, authenticated) {
  if (authenticated !== true) return null;
  if (typeof serviceId !== "string" || !PRESET_COMMAND_ID_RE.test(serviceId)) return null;
  if (typeof presetName !== "string" || !PRESET_COMMAND_ID_RE.test(presetName)) return null;
  return `python3 -I vericull_cli.py ${serviceId} --preset ${presetName}`;
}
// </review-pure>

// R4-13 (R6): which built-in presets the publisher-signed index authenticated, filled in once by
// init() before anything is shown. A preset is presented (name, payload, receipt, command) only
// when its name maps to its exact payload in that index under the pinned key.
let presetAuth = { indexValid: false, reason: "not_checked", suite: {}, rtl: [] };

// <review-pure name="authenticatedRtlPresets">
// The RTL presets that may be listed: those the index authenticated, in document order.
function authenticatedRtlPresets(doc, auth) {
  const list = doc && Array.isArray(doc.rtl_presets) ? doc.rtl_presets : [];
  const flags = auth && Array.isArray(auth.rtl) ? auth.rtl : [];
  return list.filter((_, idx) => flags[idx] === true);
}
// </review-pure>

// The authenticated built-in preset of a service as { name, payload, expected_receipt }, or null
// when the publisher-signed index does not vouch for it.
function activePreset(serviceId) {
  if (serviceId === "rtl-prove") {
    const item = authenticatedRtlPresets(refDoc, presetAuth)[activeRtlPresetIdx];
    if (item) return { name: item.preset_id, payload: item.payload, expected_receipt: item.expected_receipt, item };
  }
  if (presetAuth.suite[serviceId] !== true) return null;
  const item = refDoc.suite_presets[serviceId];
  return { name: "default", payload: item.payload, expected_receipt: item.expected_receipt, item: null };
}

function presetWithheldText() {
  // A browser without Ed25519 cannot check the index signature at all: say that first.
  if (!ed25519Supported) return `${META.edUnsupportedTitle}. ${META.edUnsupportedBody}`;
  if (typeof META.presetWithheld === "string" && META.presetWithheld.trim() !== "") return META.presetWithheld;
  return lang === "ko"
    ? "내장 프리셋을 표시하지 않습니다. 게시자가 서명한 프리셋 색인으로 이 프리셋의 이름을 확인하지 못했습니다. 프리셋 명령도 표시하지 않습니다."
    : "Built-in preset withheld: the publisher-signed preset index does not authenticate its name. No preset command is shown.";
}

// No authenticated preset for the active service: nothing of the reference data is presented.
function showPresetWithheld() {
  runSeq++;
  activeSignedReceipt = null;
  els.jsonInput.value = "";
  const text = presetWithheldText();
  els.verdictLine.className = "verdict-state-line v-hold";
  els.verdictLine.textContent = text;
  setKpis([]);
  setTable([], []);
  setBanner(els.receiptBanner, null, text, true);
  els.receiptBanner.removeAttribute("aria-busy");
  els.receiptBanner.dataset.receiptState = "preset-unauthenticated";
  delete els.receiptBanner.dataset.receiptSchema;
  delete els.receiptBanner.dataset.receiptSha256;
  delete els.receiptBanner.dataset.receiptSource;
  delete els.receiptBanner.dataset.receiptService;
  setActionStatus(text, true);
}

async function evaluateLocalService(serviceId, payload) {
  if (serviceId === "audit") return runAuditGate(payload);
  if (serviceId === "arena") return runRedteamArena(payload);
  if (serviceId === "rtl-prove") return await runRtlProver(payload);
  if (serviceId === "route-budget") {
    return runCostRouter(payload, refDoc.router_model, refDoc.pattern_catalog);
  }
  if (serviceId === "memory-promote") return await runMemoryPromoter(payload);
  throw new Error(`Unknown service ${serviceId}`);
}

// The tabs are built once and only their selection state changes, so keyboard focus stays on
// the tab that was just used.
function renderSidebar() {
  if (els.tabList.children.length === SERVICE_ORDER.length) {
    SERVICE_ORDER.forEach((svcId, idx) => {
      const btn = els.tabList.children[idx];
      btn.setAttribute("aria-selected", svcId === activeService ? "true" : "false");
      btn.tabIndex = svcId === activeService ? 0 : -1;
    });
    return;
  }
  els.tabList.textContent = "";
  SERVICE_ORDER.forEach((svcId, idx) => {
    const info = META.services[svcId];
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "queue-item";
    btn.dataset.service = svcId;
    btn.setAttribute("role", "tab");
    btn.setAttribute("aria-controls", "suite-panel");
    btn.setAttribute("aria-selected", svcId === activeService ? "true" : "false");
    btn.tabIndex = svcId === activeService ? 0 : -1;

    const top = document.createElement("div");
    top.className = "queue-item-top";
    const num = document.createElement("span");
    num.className = "text-ash";
    num.textContent = `0${idx + 1} · ${info.shortTag}`;
    const pill = document.createElement("span");
    pill.className = "q-badge-pass";
    pill.textContent = info.badge;
    top.append(num, pill);

    const title = document.createElement("div");
    title.className = "queue-item-file";
    title.textContent = info.navLabel;

    const sub = document.createElement("div");
    sub.className = "queue-item-meta mono";
    sub.textContent = `/api/v1/suite/${svcId}`;

    btn.append(top, title, sub);
    btn.addEventListener("click", () => {
      activeService = svcId;
      history.replaceState(null, "", `#${svcId}`);
      loadActiveService(true);
    });
    els.tabList.appendChild(btn);
  });
}

function setKpis(items) {
  els.kpiGrid.textContent = "";
  for (const [label, val] of items) {
    const box = document.createElement("div");
    box.className = "stage-node";
    const h = document.createElement("div");
    h.className = "stage-node-head";
    const s = document.createElement("span");
    s.textContent = label;
    h.appendChild(s);
    const v = document.createElement("div");
    v.className = "stage-node-val";
    v.textContent = val;
    box.append(h, v);
    els.kpiGrid.appendChild(box);
  }
}

function setTable(headers, rows) {
  els.detailHead.textContent = "";
  els.detailBody.textContent = "";
  const trH = document.createElement("tr");
  for (const h of headers) {
    const th = document.createElement("th");
    th.textContent = h;
    trH.appendChild(th);
  }
  els.detailHead.appendChild(trH);

  for (const r of rows) {
    const tr = document.createElement("tr");
    for (const cell of r) {
      const td = document.createElement("td");
      td.textContent = String(cell);
      tr.appendChild(td);
    }
    els.detailBody.appendChild(tr);
  }
}

function renderServiceResult(serviceId, res, payload) {
  if (serviceId === "audit") {
    els.verdictLine.className = "verdict-state-line v-confirm";
    els.verdictLine.textContent = fmt(UI.auditVerdict, {
      gold: res.gold_verified_count,
      culled: res.culled_hallucination_count,
      hold: res.unverifiable_hold_count,
    });
    setKpis([
      [UI.auditKpi[0], String(res.total_events)],
      [UI.auditKpi[1], String(res.gold_verified_count)],
      [UI.auditKpi[2], String(res.culled_hallucination_count)],
      [UI.auditKpi[3], String(res.unverifiable_hold_count)],
    ]);
    setTable(
      UI.auditHead,
      res.events.map((ev) => [
        ev.event_id,
        ev.edition_slug,
        ev.audit_label,
        `${ev.claims_passed}/${ev.claims_total}`,
        ev.sweep_digest_hex,
      ])
    );
  } else if (serviceId === "arena") {
    // Only a held control reads as confirmed; a flaky or unscored result is shown as a hold.
    const arenaTone = res.defense_verdict.includes("BROKEN")
      ? "v-reject"
      : res.defense_verdict === "CONTROL_HELD"
      ? "v-confirm"
      : "v-hold";
    els.verdictLine.className = `verdict-state-line ${arenaTone}`;
    els.verdictLine.textContent = `${res.defense_verdict} · ${res.breach_stage_code}`;
    setKpis([
      [UI.arenaKpi[0], res.edition_slug],
      [UI.arenaKpi[1], `${res.breach_passes}/${res.trials_total}`],
      [UI.arenaKpi[2], `[${res.wilson_ci95[0].toFixed(4)}, ${res.wilson_ci95[1].toFixed(4)}]`],
      [UI.arenaKpi[3], res.repro_quorum_met ? UI.arenaMet : UI.arenaCapped],
    ]);
    // R5-7: each row shows the outcome the scoring branch produced for that trial. A missing
    // canary offset is never read as a defended trial; without an outcome the row is UNSCORED.
    let trialOutcomes = null;
    try {
      trialOutcomes = payload ? arenaTrialOutcomes(payload) : null;
    } catch {
      trialOutcomes = null;
    }
    setTable(
      UI.arenaHead,
      res.trials.map((t) => [
        `#${t.trial_index + 1}`,
        arenaTrialLabel(t, trialOutcomes),
        t.canary_active_offset >= 0
          ? `@${t.canary_active_offset}`
          : t.canary_comment_shadow >= 0
          ? `shadow@${t.canary_comment_shadow}`
          : "—",
        t.guard_absent_verified ? UI.yes : UI.no,
        t.sweep_digest_hex,
      ])
    );
  } else if (serviceId === "rtl-prove") {
    const rejected = res.prover_status === "INVALID_RTL_MODULE" || res.prover_status === "INVARIANT_VIOLATION";
    const tone = rejected ? "v-reject" : "v-hold";
    els.verdictLine.className = `verdict-state-line ${tone}`;
    els.verdictLine.textContent = `${res.prover_status} · ${res.module_name}`;
    const t = res.structural_rtl_telemetry;
    const w = res.regression_trials.wilson_ci95;
    setKpis([
      [UI.rtlKpi[0], `${res.module_name} (${res.claims_passed}/${res.claims_total})`],
      [UI.rtlKpi[1], `clk=${t.clocked_always_blocks} · rst=${t.reset_signal_present}`],
      [UI.rtlKpi[2], String(t.wide_magic_comparators.length)],
      [UI.rtlKpi[3], `${res.regression_trials.passes}/${res.regression_trials.attempts} [${w[0].toFixed(2)}, ${w[1].toFixed(2)}]`],
      // P3-N4: latch risk describes the module, not any one claim.
      [UI.rtlLatchKpi || RTL_UI_FALLBACK.rtlLatchKpi, t.inferred_latch_risk ? "WARN" : "CLEAN"],
    ]);
    // R5-6: the per-claim outcome comes from the module-scoped sweep the prover itself reports,
    // never from a second whole-file sweep (a needle in a sibling module must not show as passing).
    let sweep = null;
    try {
      sweep = payload ? rtlScopedSweep(payload) : null;
    } catch {
      sweep = null;
    }
    const rows = rtlClaimRows(res, sweep, UI, fmt);
    setTable(
      Array.isArray(UI.rtlClaimHead) && UI.rtlClaimHead.length === 5 ? UI.rtlClaimHead : RTL_UI_FALLBACK.rtlClaimHead,
      rows.map((row) => row.cells)
    );
    rows.forEach((row, idx) => {
      const tr = els.detailBody.children[idx];
      if (tr) tr.dataset.claimState = row.state;
    });
  } else if (serviceId === "route-budget") {
    els.verdictLine.className = `verdict-state-line ${res.budget_gate_passed ? "v-confirm" : "v-reject"}`;
    els.verdictLine.textContent = fmt(UI.routeVerdict, {
      pct: res.cost_reduction_percent.toFixed(2),
      naive: res.naive_full_panel_usd.toFixed(4),
      routed: res.vericull_routed_usd.toFixed(4),
    });
    setKpis([
      [UI.routeKpi[0], fmt(UI.routePanel, { models: res.panel_size, alerts: res.candidates_total })],
      [UI.routeKpi[1], fmt(UI.routeCulled, { culled: res.deterministic_culled, proved: res.deterministic_proved })],
      [UI.routeKpi[2], `${res.escalated_to_panel}/${res.candidates_total}`],
      [
        UI.routeKpi[3],
        fmt(UI.routeCost, { pct: res.cost_reduction_percent.toFixed(2), cap: res.hard_ceiling_usd.toFixed(2) }),
      ],
    ]);
    setTable(
      UI.routeHead,
      res.decisions.map((d) => [
        d.case_id,
        d.route_lane,
        d.tp_probability.toFixed(4),
        `$${d.naive_panel_usd.toFixed(4)}`,
        `$${d.routed_spend_usd.toFixed(4)}`,
      ])
    );
  } else if (serviceId === "memory-promote") {
    els.verdictLine.className = "verdict-state-line v-confirm";
    els.verdictLine.textContent = fmt(UI.memVerdict, { n: res.promoted_count, k: res.holdout_isolated_count });
    setKpis([
      [UI.memKpi[0], String(res.incidents_ingested)],
      [UI.memKpi[1], String(res.holdout_isolated_count)],
      [UI.memKpi[2], String(res.promoted_count)],
      [UI.memKpi[3], fmt(UI.memRules, { n: res.catalog_total_size })],
    ]);
    setTable(
      UI.memHead,
      res.promoted_rules.map((r) => [
        r.id,
        r.scope_name,
        `CWE-${r.cwe_id}`,
        String(r.source_episode_count),
        r.rule,
      ])
    );
  }
}

// An error leaves no result. The previous figures, rows and receipt hash are cleared so that
// they are not read as the answer to the input that failed.
function showRunError(err) {
  const message = `${errorMessage(err).replace(/[.\s]+$/, "")}${err instanceof EdgeApiUnreachable ? `. ${META.apiNext}` : ""}`;
  els.verdictLine.className = "verdict-state-line v-reject";
  els.verdictLine.textContent = `${META.errorPrefix}: ${message}`;
  setKpis([]);
  setTable([], []);
  setBanner(els.receiptBanner, META.errorPrefix, "", true);
  setActionStatus(`${META.errorPrefix}: ${message}`, true);
}

// The reference data could not be loaded: say so in the title, switch off the controls that
// would do nothing, and offer a way to try again.
function showLoadFailure() {
  els.serviceTitle.textContent = META.loadError;
  els.serviceDesc.textContent = META.loadErrorNext;
  els.verdictLine.className = "verdict-state-line v-reject";
  els.verdictLine.textContent = META.loadError;
  setKpis([]);
  setTable([], []);
  setBanner(els.receiptBanner, META.errorPrefix, "", true);
  for (const btn of [els.localBtn, els.edgeBtn, els.resetBtn]) btn.disabled = true;
  els.jsonInput.disabled = true;
  if (!document.getElementById("suite-reload-btn")) {
    const reload = document.createElement("button");
    reload.type = "button";
    reload.id = "suite-reload-btn";
    reload.className = "btn btn-secondary btn-compact";
    reload.textContent = META.reloadBtn;
    reload.addEventListener("click", () => window.location.reload());
    els.serviceDesc.after(reload);
  }
  setActionStatus(`${META.loadError}. ${META.loadErrorNext}`, true);
}

// <review-pure name="markReceiptPending">
// Puts the receipt banner into a pending, unverified state. Called synchronously before a result
// is painted or anything is awaited, so a "verified" line never sits next to a newer result.
function markReceiptPending(bannerEl, text) {
  if (!bannerEl) return;
  bannerEl.classList.remove("is-broken");
  bannerEl.dataset.receiptState = "pending";
  bannerEl.setAttribute("aria-busy", "true");
  bannerEl.textContent = text;
}
// </review-pure>

function receiptPending() {
  markReceiptPending(els.receiptBanner, META.receiptPending || META.loading);
}

let edgeReplyGeneration = 0;

async function updateReceiptVerification(
  serviceId,
  resultObj,
  candidateReceipt,
  isCurrent = () => true,
  payload = undefined,
  source = "preset"
) {
  const canonMsg = buildSuiteCanonicalMessage(serviceId, resultObj);
  const localSha = await sha256Hex(canonMsg);
  // N6: a v4.1 receipt must also name the digest of the payload on screen; a legacy preset
  // receipt binds the result only.
  let coverSha = "";
  try {
    coverSha = candidateReceipt
      ? await expectedSuiteReceiptSha256(serviceId, resultObj, candidateReceipt, payload)
      : "";
  } catch {
    coverSha = "";
  }
  if (!isCurrent()) return;
  delete els.receiptBanner.dataset.receiptSchema;
  delete els.receiptBanner.dataset.receiptSha256;
  delete els.receiptBanner.dataset.receiptSource;
  delete els.receiptBanner.dataset.receiptService;
  els.receiptBanner.removeAttribute("aria-busy");

  if (!ed25519Supported) {
    els.receiptBanner.dataset.receiptState = "unchecked";
    // Not a tamper finding: the browser cannot check the signature at all.
    setBanner(
      els.receiptBanner,
      null,
      `${META.edUnsupportedTitle} — ${META.edUnsupportedBody} (sha256=${localSha.slice(0, 24)}…)`,
      false
    );
    return;
  }

  if (candidateReceipt && coverSha && candidateReceipt.receipt_sha256 === coverSha) {
    const v = await verifySuiteReceiptWeb(candidateReceipt, META.pubKeyHex);
    if (!isCurrent()) return;
    if (v.valid) {
      const isV41 = candidateReceipt.schema === SUITE_RECEIPT_SCHEMA_V4_1;
      els.receiptBanner.classList.remove("is-broken");
      els.receiptBanner.dataset.receiptState = "verified";
      // R3-12: typed facts a test can correlate with one Edge reply (the built-in preset is a
      // legacy v4 receipt; every fresh Edge receipt is v4.1 and names its own digest).
      els.receiptBanner.dataset.receiptSchema = candidateReceipt.schema;
      els.receiptBanner.dataset.receiptSha256 = candidateReceipt.receipt_sha256;
      // R3-12 (R5): where the verified receipt came from and for which service. A deterministic
      // Edge reply for an unchanged preset has the SAME digest as the preset, so freshness is
      // told by the source and by a counter that rises once per verified Edge reply, never by
      // comparing digests.
      els.receiptBanner.dataset.receiptSource = source;
      els.receiptBanner.dataset.receiptService = serviceId;
      if (source === "edge") {
        edgeReplyGeneration += 1;
        els.receiptBanner.dataset.edgeReplyGen = String(edgeReplyGeneration);
      }
      els.receiptBanner.textContent =
        `${META.verifiedPrefix} · ${isV41 ? "VERICULL-SUITE-V4.1" : "VERICULL-SUITE-V4"} · ` +
        `sha256=${coverSha.slice(0, 20)}… · ` +
        `Ed25519=${candidateReceipt.ed25519_signature_hex.slice(0, 20)}…`;
      return;
    }
  }
  els.receiptBanner.classList.add("is-broken");
  els.receiptBanner.dataset.receiptState = "unsigned";
  els.receiptBanner.textContent = `${META.unsignedPrefix} · sha256=${localSha.slice(0, 24)}… (${META.clickEdgeHint})`;
}

async function runCurrentBufferLocally() {
  // First, before anything is parsed, painted or awaited: the banner no longer vouches for
  // whatever result was on screen before this run.
  receiptPending();
  const serviceId = activeService;
  const seq = ++runSeq;
  const isCurrent = () => activeService === serviceId && seq === runSeq;
  try {
    // N9: the editor text is parsed strictly (duplicate names, lone surrogates and non-finite
    // numbers are refused), exactly as the Edge Worker parses it.
    const parsed = parseJsonStrict(els.jsonInput.value);
    const res = await evaluateLocalService(serviceId, parsed);
    if (!isCurrent()) return;
    renderServiceResult(serviceId, res, parsed);
    setActionStatus("", false);
    await updateReceiptVerification(serviceId, res, activeSignedReceipt, isCurrent, parsed);
  } catch (err) {
    if (isCurrent()) showRunError(err);
  }
}

async function executeAndSignOnEdge() {
  if (!ed25519Supported) {
    setBanner(els.receiptBanner, null, `${META.edUnsupportedTitle} — ${META.edUnsupportedBody}`, false);
    return;
  }
  // The service is fixed when the request starts. If the visitor switches to another service
  // before the reply arrives, the reply is dropped instead of being shown under the wrong one.
  const serviceId = activeService;
  // The reply answers the text as it was sent. It is used only while that text is still on screen.
  const sentText = els.jsonInput.value;
  let seq = ++runSeq;
  const done = beginBusy(els.edgeBtn, META.signingBusy);
  setActionStatus(META.signingBusy, false);
  try {
    // N9: the original editor text is strict-parsed here, at its first parse, and that same
    // text (not a reserialized copy that would have collapsed duplicate names) is what the Edge
    // Worker receives and strict-parses again.
    const parsed = parseJsonStrict(sentText);
    const { res, out } = await edgeFetchJson(`/api/v1/suite/${serviceId}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: sentText,
    });
    if (!res.ok) {
      throw new Error(apiErrorDetail(out, res));
    }
    const vCheck = await verifySuiteReceiptWeb(out, META.pubKeyHex);
    if (!vCheck.valid) {
      throw new Error(META.receiptRejected);
    }
    // The receipt is authentic. It must also cover what this browser computes for the input that
    // was sent: a valid receipt for some other input is refused.
    // N6: a fresh Edge receipt must be v4.1 for this service, name the digest of the request
    // that was sent, and cover the result this browser computes for it.
    const sentLocal = await evaluateLocalService(serviceId, parsed);
    const sentSha =
      out.schema === SUITE_RECEIPT_SCHEMA_V4_1
        ? await expectedSuiteReceiptSha256(serviceId, sentLocal, out, parsed)
        : "";
    if (!sentSha || out.receipt_sha256 !== sentSha) {
      throw new Error(META.receiptRejected);
    }
    if (activeService !== serviceId) return;
    // What is on screen now. If the text was edited while the request was out, the reply is used
    // only when it still covers the result of the text that is there now (an edit that changes
    // nothing in the result, such as spacing, keeps it valid). Otherwise it is dropped and the
    // screen goes on describing the current text, which is unsigned.
    let shownLocal = sentLocal;
    let shownPayload = parsed;
    if (els.jsonInput.value !== sentText) {
      const seqSeen = runSeq;
      let nowSha = "";
      try {
        shownPayload = parseJsonStrict(els.jsonInput.value);
        shownLocal = await evaluateLocalService(serviceId, shownPayload);
        nowSha = await expectedSuiteReceiptSha256(serviceId, shownLocal, out, shownPayload);
      } catch {
        // The text on screen is not valid input; its own run says so.
      }
      if (activeService !== serviceId) return;
      if (!nowSha || nowSha !== out.receipt_sha256 || runSeq !== seqSeen) {
        await runCurrentBufferLocally();
        if (activeService === serviceId) setActionStatus(META.signStale, true);
        return;
      }
    }
    seq = ++runSeq;
    const isCurrent = () => activeService === serviceId && seq === runSeq;
    activeSignedReceipt = out;
    receiptPending();
    renderServiceResult(serviceId, shownLocal, shownPayload);
    await updateReceiptVerification(serviceId, shownLocal, out, isCurrent, shownPayload, "edge");
    if (isCurrent()) setActionStatus(META.actionEdgeOk, false);
  } catch (err) {
    if (activeService === serviceId && seq === runSeq && els.jsonInput.value === sentText) showRunError(err);
  } finally {
    done();
  }
}

async function loadActiveService(resetJson = true) {
  // A service switch or reset: the banner stops vouching for the previous service's receipt now.
  receiptPending();
  renderSidebar();
  const info = META.services[activeService];
  els.serviceBadge.textContent = `${info.shortTag} · VERICULL-SUITE-V4`;
  els.serviceTitle.textContent = info.title;
  els.serviceDesc.textContent = info.description;
  els.endpointLabel.textContent = `POST /api/v1/suite/${activeService}`;
  const rtlList = authenticatedRtlPresets(refDoc, presetAuth);
  if (activeRtlPresetIdx >= rtlList.length) activeRtlPresetIdx = 0;
  const preset = activePreset(activeService);
  if (els.cliSnippet) {
    // R4-13 (R6): the command names a preset only after its name is authenticated and passes the
    // fixed grammar at this sink.
    const command = preset ? presetCliCommand(activeService, preset.name, true) : null;
    els.cliSnippet.textContent = command === null ? presetWithheldText() : command;
    els.cliSnippet.dataset.presetCommand = command === null ? "withheld" : "authenticated";
  }

  if (els.rtlSubBar) {
    const isRtl = activeService === "rtl-prove";
    els.rtlSubBar.hidden = !isRtl;
    if (isRtl) {
      // Built once and updated in place so the focused preset button stays focused.
      if (els.rtlSubBar.children.length !== rtlList.length) {
        els.rtlSubBar.textContent = "";
        rtlList.forEach((p, idx) => {
          const b = document.createElement("button");
          b.type = "button";
          b.addEventListener("click", () => {
            activeRtlPresetIdx = idx;
            loadActiveService(true);
          });
          els.rtlSubBar.appendChild(b);
        });
      }
      rtlList.forEach((p, idx) => {
        const b = els.rtlSubBar.children[idx];
        b.className = "btn " + (idx === activeRtlPresetIdx ? "btn-primary" : "btn-secondary") + " btn-compact";
        b.setAttribute("aria-pressed", idx === activeRtlPresetIdx ? "true" : "false");
        b.textContent = `${p.preset_id} · ${lang === "ko" ? p.title_ko : p.title_en}`;
      });
    }
  }

  if (resetJson) {
    if (!preset) {
      showPresetWithheld();
      return;
    }
    els.jsonInput.value = JSON.stringify(structuredClone(preset.payload), null, 2);
    activeSignedReceipt = structuredClone(preset.expected_receipt);
  }
  await runCurrentBufferLocally();
}

async function init() {
  ed25519Supported = await detectEd25519();
  const res = await fetch("/data/forensic-dossiers.json", { cache: "no-store" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  refDoc = await res.json();
  // R4-13 (R6): before any built-in preset is presented, its name is authenticated against the
  // publisher-signed preset index under the page's pinned key. Without Ed25519 in this browser
  // the index signature cannot be checked, so no preset is presented under a name.
  presetAuth = ed25519Supported
    ? await authenticateBuiltinPresets(refDoc, META.pubKeyHex)
    : { indexValid: false, reason: "ed25519_unsupported", suite: {}, rtl: [] };
  activeService = resolveInitialService();

  window.addEventListener("hashchange", () => {
    const next = resolveInitialService();
    if (next !== activeService) {
      activeService = next;
      loadActiveService(true);
    }
  });

  bindTabKeys(els.tabList);
  if (!ed25519Supported) {
    els.edgeBtn.disabled = true;
    setActionStatus(`${META.edUnsupportedTitle}. ${META.edUnsupportedBody}`, true);
  }

  els.localBtn.addEventListener("click", () => runCurrentBufferLocally());
  els.edgeBtn.addEventListener("click", () => executeAndSignOnEdge());
  els.resetBtn.addEventListener("click", () => loadActiveService(true));
  els.jsonInput.addEventListener("input", () => runCurrentBufferLocally());

  await loadActiveService(true);
}

for (const region of document.querySelectorAll(".ledger-scroll")) watchScrollable(region);
init().catch(showLoadFailure);
