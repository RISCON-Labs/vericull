// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// Interactive macOS window traffic-light controls (Close, Minimize/Collapse, Zoom/Expand)
// across every .macos-window on the site. Uses pure class/attribute toggles (zero inline CSS,
// zero raw HTML string parsing, zero network calls) so strict CSP holds.

const windows = [...document.querySelectorAll(".macos-window")];

if (windows.length > 0) {
  const scrim = document.createElement("div");
  scrim.className = "macos-zoom-scrim";
  scrim.setAttribute("aria-hidden", "true");
  document.body.appendChild(scrim);

  let activeZoom = null;
  let inertElements = [];

  const setOutsideInert = (targetWin, active) => {
    if (!active) {
      for (const el of inertElements) el.inert = false;
      inertElements = [];
      return;
    }
    const chain = new Set();
    for (let cur = targetWin; cur && cur !== document.body; cur = cur.parentElement) {
      chain.add(cur);
    }
    for (let cur = targetWin; cur && cur !== document.body; cur = cur.parentElement) {
      const parent = cur.parentElement;
      if (!parent) break;
      for (const sibling of parent.children) {
        if (sibling === cur || sibling === scrim || chain.has(sibling) || sibling.inert) continue;
        sibling.inert = true;
        inertElements.push(sibling);
      }
    }
  };

  const controllers = new Map();

  for (const win of windows) {
    const titlebar = win.querySelector(":scope > .macos-titlebar");
    const dots = titlebar?.querySelector(":scope > .macos-dots");
    if (!titlebar || !dots) continue;

    const closeBtn = dots.querySelector('[data-macos-action="close"]');
    const minBtn = dots.querySelector('[data-macos-action="minimize"]');
    const zoomBtn = dots.querySelector('[data-macos-action="zoom"]');
    if (!closeBtn || !minBtn || !zoomBtn) continue;

    const titleEl = titlebar.querySelector(".macos-title");
    const titleText = (titleEl?.textContent || "vericull-window").trim();
    const reopenLabel = dots.dataset.reopenLabel || "Reopen window";

    // Build the closed-state restore bar right after .macos-window using pure DOM APIs.
    const restoreBar = document.createElement("div");
    restoreBar.className = "macos-restore-bar";
    restoreBar.hidden = true;

    const badge = document.createElement("span");
    badge.className = "macos-restore-dots";
    badge.setAttribute("aria-hidden", "true");
    for (const kind of ["close", "minimize", "zoom"]) {
      const dot = document.createElement("span");
      dot.className = `macos-restore-dot macos-restore-dot--${kind}`;
      badge.appendChild(dot);
    }

    const label = document.createElement("span");
    label.className = "macos-restore-title";
    label.textContent = titleText;

    const restoreBtn = document.createElement("button");
    restoreBtn.type = "button";
    restoreBtn.className = "btn btn-secondary btn-compact macos-restore-btn";
    restoreBtn.textContent = reopenLabel;

    restoreBar.append(badge, label, restoreBtn);
    win.insertAdjacentElement("afterend", restoreBar);

    const bodyChildren = () => [...win.children].filter((el) => el !== titlebar);

    const setMinimized = (minimized) => {
      win.classList.toggle("is-minimized", minimized);
      for (const child of bodyChildren()) {
        if (minimized) {
          if (!child.hidden) {
            child.dataset.macosMinHidden = "1";
            child.hidden = true;
          }
        } else if (child.dataset.macosMinHidden === "1") {
          delete child.dataset.macosMinHidden;
          child.hidden = false;
        }
      }
      minBtn.setAttribute("aria-expanded", String(!minimized));
      const nextLabel = minimized ? minBtn.dataset.labelExpand : minBtn.dataset.labelMinimize;
      if (nextLabel) {
        minBtn.setAttribute("aria-label", nextLabel);
        minBtn.title = nextLabel;
      }
    };

    const setZoomed = (zoomed, restoreFocus = false) => {
      if (zoomed) {
        if (activeZoom && activeZoom !== api) activeZoom.setZoomed(false, false);
        if (win.classList.contains("is-minimized")) setMinimized(false);
        if (win.classList.contains("is-closed")) setClosed(false, false);
        win.classList.add("is-zoomed");
        document.documentElement.classList.add("macos-zoom-open");
        scrim.classList.add("is-open");
        setOutsideInert(win, true);
        activeZoom = api;
      } else {
        if (!win.classList.contains("is-zoomed")) return;
        win.classList.remove("is-zoomed");
        if (activeZoom === api) {
          activeZoom = null;
          document.documentElement.classList.remove("macos-zoom-open");
          scrim.classList.remove("is-open");
          setOutsideInert(win, false);
        }
      }
      zoomBtn.setAttribute("aria-pressed", String(zoomed));
      const nextLabel = zoomed ? zoomBtn.dataset.labelUnzoom : zoomBtn.dataset.labelZoom;
      if (nextLabel) {
        zoomBtn.setAttribute("aria-label", nextLabel);
        zoomBtn.title = nextLabel;
      }
      if (!zoomed && restoreFocus) zoomBtn.focus();
    };

    const setClosed = (closed, moveFocus = true) => {
      if (closed) {
        if (win.classList.contains("is-zoomed")) setZoomed(false, false);
        if (win.classList.contains("is-minimized")) setMinimized(false);
        win.classList.add("is-closed");
        win.hidden = true;
        restoreBar.hidden = false;
        if (moveFocus) restoreBtn.focus();
      } else {
        if (!win.classList.contains("is-closed")) return;
        restoreBar.hidden = true;
        win.hidden = false;
        win.classList.remove("is-closed");
        if (moveFocus) closeBtn.focus();
      }
    };

    const ensureOpen = () => {
      if (win.classList.contains("is-closed")) setClosed(false, false);
      if (win.classList.contains("is-minimized")) setMinimized(false);
    };

    const api = { win, zoomBtn, setMinimized, setZoomed, setClosed, ensureOpen };
    controllers.set(win, api);

    closeBtn.title = closeBtn.getAttribute("aria-label") || "";
    minBtn.title = minBtn.getAttribute("aria-label") || "";
    zoomBtn.title = zoomBtn.getAttribute("aria-label") || "";

    closeBtn.addEventListener("click", () => setClosed(true, true));
    restoreBtn.addEventListener("click", () => setClosed(false, true));

    minBtn.addEventListener("click", () => {
      if (win.classList.contains("is-zoomed")) setZoomed(false, false);
      setMinimized(!win.classList.contains("is-minimized"));
    });

    zoomBtn.addEventListener("click", () => {
      setZoomed(!win.classList.contains("is-zoomed"), false);
    });

    // Double-clicking the titlebar (outside buttons/links) zooms or un-minimizes just like macOS.
    titlebar.addEventListener("dblclick", (event) => {
      if (event.target.closest("button, a, input, select, summary")) return;
      if (win.classList.contains("is-minimized")) {
        setMinimized(false);
      } else {
        setZoomed(!win.classList.contains("is-zoomed"), false);
      }
    });
  }

  scrim.addEventListener("click", () => {
    if (activeZoom) activeZoom.setZoomed(false, true);
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && activeZoom) {
      event.stopPropagation();
      activeZoom.setZoomed(false, true);
    }
  });

  // Clicking an in-page CTA (e.g. "Open the Workbench", "Open RTL checks", "Live SARIF 2.1.0 Gate")
  // automatically restores the target window if the visitor had minimized or closed it.
  document.addEventListener("click", (event) => {
    const link = event.target.closest('a[href^="#"]');
    if (!link) return;
    const hash = link.getAttribute("href");
    if (!hash || hash === "#") return;
    const target = document.getElementById(hash.slice(1));
    if (!target) return;
    const win = target.classList.contains("macos-window")
      ? target
      : target.querySelector(".macos-window") || target.closest(".macos-window");
    if (win && controllers.has(win)) controllers.get(win).ensureOpen();
  });
}
