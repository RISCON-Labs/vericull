// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// /domainre/: the "analyse the cJSON AArch64 ELF sample" button. It fetches the MIT-licensed sample
// from this site, checks its size and SHA-256 against the values the page prints, and hands it to the
// same file input a visitor would use, so domain.js analyses it exactly like a chosen file. The sample
// goes to the engine worker in this browser and nowhere else.
const button = document.getElementById("vd-sample");
const status = document.getElementById("vd-sample-status");
const input = document.getElementById("vd-file");

async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

// domain.js enables the file input once the engine manifest has loaded.
function inputReady() {
  if (!input.disabled) return Promise.resolve();
  return new Promise((resolve) => {
    const watch = new MutationObserver(() => {
      if (!input.disabled) { watch.disconnect(); resolve(); }
    });
    watch.observe(input, { attributes: true, attributeFilter: ["disabled"] });
  });
}

if (button && input && status) {
  const path = button.getAttribute("data-sample");
  const expected = button.getAttribute("data-sha256");
  const bytesExpected = Number(button.getAttribute("data-bytes"));
  const say = (key, extra = "") => { status.textContent = (button.getAttribute(`data-say-${key}`) || key) + extra; };
  button.disabled = false;
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      say("fetching");
      const response = await fetch(path, { cache: "no-cache" });
      if (!response.ok) throw new Error(`HTTP ${response.status}`);
      const bytes = new Uint8Array(await response.arrayBuffer());
      const observed = await sha256Hex(bytes);
      if (bytes.length !== bytesExpected || observed !== expected) {
        throw new Error(`${bytes.length} B, SHA-256 ${observed.slice(0, 16)}… (expected ${bytesExpected} B, ${expected.slice(0, 16)}…)`);
      }
      say("verified", ` ${observed.slice(0, 16)}…`);
      await inputReady();
      const transfer = new DataTransfer();
      transfer.items.add(new File([bytes], path.split("/").pop(), { type: "application/octet-stream" }));
      input.files = transfer.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
    } catch (error) {
      say("failed", `: ${error && error.message ? error.message : error}`);
    } finally {
      button.disabled = false;
    }
  });
}
