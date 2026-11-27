// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// public/scripts/subpages.js — Zero-dependency clipboard helper for Vericull Open-Source Docs, Integrations & Downloads.

let announceTimer = 0;

// Copy results are announced through one live region, so a screen reader hears which block was copied.
function announce(message) {
  const status = document.getElementById("copy-status");
  if (!status || !message) return;
  status.textContent = "";
  window.clearTimeout(announceTimer);
  announceTimer = window.setTimeout(() => {
    status.textContent = message;
  }, 50);
}

// Keeps the width of the wider of the two labels, so the label change does not move neighbours.
function holdWidth(btn, otherText) {
  const idleText = btn.textContent;
  const idleWidth = btn.offsetWidth;
  if (idleWidth <= 0) return;
  btn.textContent = otherText;
  btn.style.minWidth = `${Math.max(idleWidth, btn.offsetWidth)}px`;
  btn.textContent = idleText;
}

function bindCopyButtons() {
  const buttons = document.querySelectorAll("[data-copy-target]");
  for (const btn of buttons) {
    const defaultLabel = btn.textContent;
    const copiedLabel = btn.getAttribute("data-copied-label");
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const targetEl = targetId ? document.getElementById(targetId) : null;
      if (!targetEl || !targetEl.textContent) return;
      try {
        await navigator.clipboard.writeText(targetEl.textContent.trim());
        if (copiedLabel) {
          holdWidth(btn, copiedLabel);
          btn.textContent = copiedLabel;
          setTimeout(() => {
            btn.textContent = defaultLabel;
          }, 1400);
        }
        announce(btn.getAttribute("data-copied-announce") || copiedLabel);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(targetEl);
        const sel = window.getSelection();
        if (sel) {
          sel.removeAllRanges();
          sel.addRange(range);
        }
        const status = document.getElementById("copy-status");
        announce(status ? status.getAttribute("data-copy-failed") : "");
      }
    });
  }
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

bindCopyButtons();
for (const region of document.querySelectorAll('.ledger-scroll, .pre-code[role="region"]')) watchScrollable(region);
