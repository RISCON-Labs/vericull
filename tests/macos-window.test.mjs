// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// Verifies the interactive macOS traffic-light window controls (Close, Minimize, Zoom, Reopen)
// across all EN/KO HTML pages, CSS rules, and live DOM state transitions (hidden, inert, ARIA, focus).

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const readPub = (rel) => readFileSync(join(SITE, "public", rel), "utf8");

function makeClassList() {
  const set = new Set();
  return {
    add: (...c) => c.forEach((x) => set.add(x)),
    remove: (...c) => c.forEach((x) => set.delete(x)),
    contains: (c) => set.has(c),
    toggle: (c, force) => {
      if (force === undefined) {
        if (set.has(c)) { set.delete(c); return false; }
        set.add(c); return true;
      }
      if (force) set.add(c); else set.delete(c);
      return Boolean(force);
    },
  };
}

function makeMiniDom() {
  const doc = { activeElement: null, _listeners: new Map(), _byId: new Map() };

  class El {
    constructor(tag, attrs = {}) {
      this.tagName = tag.toUpperCase();
      this.parentElement = null;
      this.children = [];
      this.classList = makeClassList();
      this.dataset = {};
      this.attrs = {};
      this.hidden = false;
      this.inert = false;
      this.textContent = "";
      this.title = "";
      this._listeners = new Map();
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "class") this.className = v;
        else if (k === "id") { this.id = v; doc._byId.set(v, this); }
        else if (k === "hidden") this.hidden = Boolean(v);
        else if (k === "textContent") this.textContent = v;
        else this.setAttribute(k, v);
      }
    }
    set className(val) {
      this.classList = makeClassList();
      for (const tok of String(val).split(/\s+/).filter(Boolean)) this.classList.add(tok);
    }
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k.startsWith("data-")) {
        const prop = k.slice(5).replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
        this.dataset[prop] = String(v);
      }
    }
    getAttribute(k) {
      if (k === "id") return this.id ?? null;
      return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
    }
    appendChild(child) {
      child.parentElement = this;
      this.children.push(child);
      return child;
    }
    append(...nodes) { for (const n of nodes) this.appendChild(n); }
    insertAdjacentElement(pos, node) {
      assert.equal(pos, "afterend");
      const p = this.parentElement;
      const idx = p.children.indexOf(this);
      node.parentElement = p;
      p.children.splice(idx + 1, 0, node);
      return node;
    }
    focus() { doc.activeElement = this; }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, []);
      this._listeners.get(type).push(fn);
    }
    dispatchEvent(evt) {
      evt.target = evt.target ?? this;
      evt.stopPropagation = evt.stopPropagation ?? (() => { evt._stopped = true; });
      for (let cur = this; cur; cur = cur.parentElement) {
        for (const fn of cur._listeners.get(evt.type) || []) fn(evt);
        if (evt._stopped) return;
      }
      for (const fn of doc._listeners.get(evt.type) || []) fn(evt);
    }
    matches(sel) {
      for (const part of sel.split(",").map((s) => s.trim())) {
        if (part.startsWith(".")) {
          if (this.classList.contains(part.slice(1))) return true;
        } else if (part.startsWith('[data-macos-action="')) {
          const val = part.slice('[data-macos-action="'.length, -2);
          if (this.getAttribute("data-macos-action") === val) return true;
        } else if (part === 'a[href^="#"]') {
          if (this.tagName === "A" && (this.getAttribute("href") || "").startsWith("#")) return true;
        } else if (/^[a-z]+$/i.test(part)) {
          if (this.tagName === part.toUpperCase()) return true;
        }
      }
      return false;
    }
    closest(sel) {
      for (let cur = this; cur; cur = cur.parentElement) {
        if (cur.matches(sel)) return cur;
      }
      return null;
    }
    querySelectorAll(sel) {
      const out = [];
      if (sel.startsWith(":scope > ")) {
        const sub = sel.slice(":scope > ".length);
        for (const c of this.children) if (c.matches(sub)) out.push(c);
        return out;
      }
      const walk = (node) => {
        for (const c of node.children) {
          if (c.matches(sel)) out.push(c);
          walk(c);
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel) { return this.querySelectorAll(sel)[0] ?? null; }
  }

  doc.documentElement = new El("html");
  doc.body = new El("body");
  doc.documentElement.appendChild(doc.body);
  doc.createElement = (tag) => new El(tag);
  doc.getElementById = (id) => doc._byId.get(id) ?? null;
  doc.querySelectorAll = (sel) => doc.body.querySelectorAll(sel);
  doc.querySelector = (sel) => doc.body.querySelector(sel);
  doc.addEventListener = (type, fn) => {
    if (!doc._listeners.has(type)) doc._listeners.set(type, []);
    doc._listeners.get(type).push(fn);
  };
  doc.dispatchKey = (key) => {
    const evt = { type: "keydown", key, stopPropagation() {} };
    for (const fn of doc._listeners.get("keydown") || []) fn(evt);
  };

  function buildWindow(titleText, id = null) {
    const stage = new El("div", { class: "mockup-stage", ...(id ? { id } : {}) });
    const win = new El("div", { class: "macos-window" });
    const bar = new El("div", { class: "macos-titlebar" });
    const dots = new El("div", { class: "macos-dots", "data-reopen-label": "Reopen window" });
    const closeBtn = new El("button", { class: "macos-dot macos-dot--close", "data-macos-action": "close", "aria-label": "Close window" });
    const minBtn = new El("button", {
      class: "macos-dot macos-dot--minimize", "data-macos-action": "minimize",
      "aria-expanded": "true", "aria-label": "Minimize window",
      "data-label-minimize": "Minimize window", "data-label-expand": "Expand window",
    });
    const zoomBtn = new El("button", {
      class: "macos-dot macos-dot--zoom", "data-macos-action": "zoom",
      "aria-pressed": "false", "aria-label": "Zoom window",
      "data-label-zoom": "Zoom window", "data-label-unzoom": "Restore window size",
    });
    dots.append(closeBtn, minBtn, zoomBtn);
    const title = new El("div", { class: "macos-title", textContent: titleText });
    bar.append(dots, title);
    const body = new El("div", { class: "ide-shell" });
    const preHidden = new El("div", { class: "sarif-workspace", hidden: true });
    win.append(bar, body, preHidden);
    stage.appendChild(win);
    return { stage, win, bar, title, closeBtn, minBtn, zoomBtn, body, preHidden };
  }

  const header = new El("header", { class: "site-nav" });
  const main = new El("main");
  const heroLink = new El("a", { href: "#workbench", textContent: "Open the Workbench" });
  const w1 = buildWindow("vericull-ide v4.0", "workbench");
  const w2 = buildWindow("vcvd-seal-ledger");
  const footer = new El("footer", { class: "site-footer" });
  main.append(heroLink, w1.stage, w2.stage);
  doc.body.append(header, main, footer);

  return { doc, header, main, heroLink, footer, w1, w2 };
}

describe("macOS traffic-light window controls", () => {
  it("renders accessible Close, Minimize, and Zoom buttons for every .macos-window in EN and KO", () => {
    const pagesWithWindows = [
      ["index.html", 4, "en"],
      ["ko/index.html", 4, "ko"],
      ["suite/index.html", 1, "en"],
      ["ko/suite/index.html", 1, "ko"],
      ["docs/index.html", 3, "en"],
      ["ko/docs/index.html", 3, "ko"],
      ["integrations/index.html", 4, "en"],
      ["ko/integrations/index.html", 4, "ko"],
      ["downloads/index.html", 1, "en"],
      ["ko/downloads/index.html", 1, "ko"],
      ["pilot/index.html", 2, "en"],
      ["ko/pilot/index.html", 2, "ko"],
    ];

    for (const [rel, expectedCount, lang] of pagesWithWindows) {
      const html = readPub(rel);
      const winCount = (html.match(/<div class="macos-window\b/g) || []).length;
      const closeCount = (html.match(/data-macos-action="close"/g) || []).length;
      const minCount = (html.match(/data-macos-action="minimize"/g) || []).length;
      const zoomCount = (html.match(/data-macos-action="zoom"/g) || []).length;

      assert.equal(winCount, expectedCount, `${rel}: expected ${expectedCount} .macos-window blocks`);
      assert.equal(closeCount, winCount, `${rel}: every .macos-window has a close button`);
      assert.equal(minCount, winCount, `${rel}: every .macos-window has a minimize button`);
      assert.equal(zoomCount, winCount, `${rel}: every .macos-window has a zoom button`);

      if (lang === "ko") {
        assert.match(html, /aria-label="창 제어"/);
        assert.match(html, /aria-label="창 닫기"/);
        assert.match(html, /aria-label="창 접기"/);
        assert.match(html, /aria-label="창 확대"/);
        assert.match(html, /data-reopen-label="창 다시 열기"/);
      } else {
        assert.match(html, /aria-label="Window controls"/);
        assert.match(html, /aria-label="Close window"/);
        assert.match(html, /aria-label="Minimize window"/);
        assert.match(html, /aria-label="Zoom window"/);
        assert.match(html, /data-reopen-label="Reopen window"/);
      }
    }
  });

  it("wires macos-window.js from menu.js with zero CSP-hostile constructs", () => {
    const menuJs = readPub("scripts/menu.js");
    const winJs = readPub("scripts/macos-window.js");
    const css = readPub("styles/site.css");

    assert.match(menuJs, /import "\.\/macos-window\.js";/);
    assert.doesNotMatch(winJs, /\binnerHTML\b|\binsertAdjacentHTML\b|\beval\s*\(|\bfetch\s*\(|\.style\b|setAttribute\(\s*["']style["']/);

    assert.match(css, /#ff5f56/i);
    assert.match(css, /#ffbd2e/i);
    assert.match(css, /#27c93f/i);
    assert.match(css, /transform:\s*scale\(0\.96\)/);
    assert.match(css, /\.macos-window\.is-zoomed\b/);
    assert.match(css, /\.macos-window\.is-minimized\b/);
    assert.match(css, /\.macos-restore-bar\b/);

    // Mobile titlebar regression guard: stack .macos-status onto row 2 so .macos-title never crushes vertically.
    const mobileBlock = css.match(/@media\s*\(max-width:\s*720px\)\s*\{[\s\S]*?\n\}/);
    assert.ok(mobileBlock, "site.css must define @media (max-width: 720px) titlebar stacking rule");
    assert.match(mobileBlock[0], /\.macos-titlebar\s*\{[^}]*grid-template-columns:\s*auto\s+minmax\(0,\s*1fr\);/);
    assert.match(mobileBlock[0], /\.macos-titlebar\s*>\s*\.macos-status[\s\S]*?grid-column:\s*1\s*\/\s*-1;/);
    assert.doesNotMatch(
      css.match(/@media\s*\(max-width:\s*680px\)\s*\{[\s\S]*?\n\}/)?.[0] || "",
      /\.macos-titlebar\s*\{[^}]*grid-template-columns:\s*auto\s+minmax\(0,\s*1fr\)\s+auto/,
    );

    // Mobile sub-nav regression guard: keep .nav-links single-row without orphan wrap canyon.
    const subnavBlock = css.match(/@media\s*\(max-width:\s*1320px\)\s*\{[\s\S]*?\.site-nav\.has-domain\s+\.nav-links\s*\{[^}]*\}[\s\S]*?\n\}/);
    assert.ok(subnavBlock, "site.css must keep @media (max-width: 1320px) .site-nav.has-domain .nav-links rule");
    assert.match(subnavBlock[0], /flex-wrap:\s*nowrap;/);
    assert.match(subnavBlock[0], /border-bottom:\s*1px solid var\(--border-hairline\);/);
  });

  it("exercises minimize, zoom, Escape, scrim, mutual exclusion, close/reopen focus, and CTA auto-reopen transitions", () => {
    const dom = makeMiniDom();
    const { doc, header, heroLink, footer, w1, w2 } = dom;
    vm.runInNewContext(readPub("scripts/macos-window.js"), { document: doc });

    const scrim = doc.querySelector(".macos-zoom-scrim");
    const restoreBar1 = w1.stage.querySelector(".macos-restore-bar");
    const restoreBtn1 = restoreBar1.querySelector(".macos-restore-btn");
    assert.ok(scrim && restoreBar1 && restoreBtn1, "scrim and restore bar created");
    assert.equal(restoreBar1.hidden, true);

    // 1. Minimize via button & Expand via clicking the SAME button a second time (preserving pre-hidden sibling)
    w1.minBtn.dispatchEvent({ type: "click" });
    assert.equal(w1.win.classList.contains("is-minimized"), true);
    assert.equal(w1.body.hidden, true);
    assert.equal(w1.preHidden.hidden, true);
    assert.equal(w1.minBtn.getAttribute("aria-expanded"), "false");
    assert.equal(w1.minBtn.getAttribute("aria-label"), "Expand window");

    w1.minBtn.dispatchEvent({ type: "click" });
    assert.equal(w1.win.classList.contains("is-minimized"), false, "second click on minimize button must expand window");
    assert.equal(w1.body.hidden, false, "second click on minimize button must unhide body");
    assert.equal(w1.preHidden.hidden, true, "pre-existing hidden sibling stays hidden on button expand");
    assert.equal(w1.minBtn.getAttribute("aria-expanded"), "true");
    assert.equal(w1.minBtn.getAttribute("aria-label"), "Minimize window");

    // 1b. Minimize again and verify double-clicking the titlebar also expands cleanly
    w1.minBtn.dispatchEvent({ type: "click" });
    assert.equal(w1.body.hidden, true);
    w1.title.dispatchEvent({ type: "dblclick" });
    assert.equal(w1.win.classList.contains("is-minimized"), false);
    assert.equal(w1.body.hidden, false);
    assert.equal(w1.preHidden.hidden, true, "pre-existing hidden sibling stays hidden on titlebar dblclick");
    assert.equal(w1.minBtn.getAttribute("aria-expanded"), "true");
    assert.equal(w1.minBtn.getAttribute("aria-label"), "Minimize window");

    // 2. Zoom sets modal classes, marks outside elements inert, and Escape exits + restores focus to zoomBtn
    w1.zoomBtn.dispatchEvent({ type: "click" });
    assert.equal(w1.win.classList.contains("is-zoomed"), true);
    assert.equal(doc.documentElement.classList.contains("macos-zoom-open"), true);
    assert.equal(scrim.classList.contains("is-open"), true);
    assert.equal(w1.zoomBtn.getAttribute("aria-pressed"), "true");
    assert.equal(w1.zoomBtn.getAttribute("aria-label"), "Restore window size");
    assert.equal(header.inert, true);
    assert.equal(footer.inert, true);
    assert.equal(w2.stage.inert, true);
    assert.equal(w1.win.inert, false);

    doc.dispatchKey("Escape");
    assert.equal(w1.win.classList.contains("is-zoomed"), false);
    assert.equal(doc.documentElement.classList.contains("macos-zoom-open"), false);
    assert.equal(scrim.classList.contains("is-open"), false);
    assert.equal(w1.zoomBtn.getAttribute("aria-pressed"), "false");
    assert.equal(header.inert, false);
    assert.equal(footer.inert, false);
    assert.equal(w2.stage.inert, false);
    assert.equal(doc.activeElement, w1.zoomBtn, "Escape returns focus to zoom button");

    // 3. Zooming w1 then clicking Minimize exits zoom (releasing inert) AND minimizes cleanly
    w1.zoomBtn.dispatchEvent({ type: "click" });
    w1.minBtn.dispatchEvent({ type: "click" });
    assert.equal(w1.win.classList.contains("is-zoomed"), false);
    assert.equal(w1.win.classList.contains("is-minimized"), true);
    assert.equal(header.inert, false);
    assert.equal(scrim.classList.contains("is-open"), false);

    // 4. Zooming w2 then clicking scrim exits zoom and restores focus to w2.zoomBtn
    w2.zoomBtn.dispatchEvent({ type: "click" });
    assert.equal(w2.win.classList.contains("is-zoomed"), true);
    scrim.dispatchEvent({ type: "click" });
    assert.equal(w2.win.classList.contains("is-zoomed"), false);
    assert.equal(doc.activeElement, w2.zoomBtn);

    // 5. Close hides window, shows restore bar, focuses restoreBtn; Reopen restores window & focuses closeBtn
    w1.closeBtn.dispatchEvent({ type: "click" });
    assert.equal(w1.win.hidden, true);
    assert.equal(w1.win.classList.contains("is-closed"), true);
    assert.equal(restoreBar1.hidden, false);
    assert.equal(doc.activeElement, restoreBtn1, "Close moves focus to Reopen button");

    restoreBtn1.dispatchEvent({ type: "click" });
    assert.equal(w1.win.hidden, false);
    assert.equal(w1.win.classList.contains("is-closed"), false);
    assert.equal(restoreBar1.hidden, true);
    assert.equal(doc.activeElement, w1.closeBtn, "Reopen returns focus to Close button");

    // 6. In-page anchor CTA (#workbench) auto-reopens a closed window
    w1.closeBtn.dispatchEvent({ type: "click" });
    assert.equal(w1.win.hidden, true);
    heroLink.dispatchEvent({ type: "click" });
    assert.equal(w1.win.hidden, false, "CTA link to #workbench automatically reopens closed window");
    assert.equal(restoreBar1.hidden, true);
  });
});
