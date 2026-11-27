// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// Zero-dependency Chrome DevTools Protocol E2E check for the Vericull v4.0.0 release.
// Serves public/ + routes /api/* through src/worker.js + disk-backed KV store with strict CSP,
// verifying across all 12 bilingual pages (Desktop 1440x900 & Mobile 390x844 = 24 viewports):
//   - A fresh local Ed25519 key signs the test bundle and embedded preset receipts.
//   - Set VERICULL_E2E_SCREENSHOT_DIR to capture the initial page at each viewport.
//   - Pass --serve to expose the test site on loopback without launching Chrome.
//   - 0 console errors, 0 runtime exceptions, 0 CSP violations, 0 horizontal overflow
//   - Home (/ & /ko/): 5/5 Ed25519 receipts -> Tamper -> Edge re-sign -> Restore ->
//     Tab 6 Corvel Dry-Lab RTL Prover live edit + Edge VERICULL-SUITE-V4 sign ->
//     Tab 7 Live SARIF 2.1.0 gate (2/3 culled, 1 blocking)
//   - Suite (/suite/#route-budget & /ko/suite/#rtl-prove): hash routing -> all 5 Suite tabs ->
//     local evaluation + live Edge POST /api/v1/suite/* Ed25519 receipt verification
//   - Keys & Registry (/pilot/ & /ko/pilot/): ?scope=suite-api&profile=airgap-c11 ->
//     Mint free 500-call vc_oss_ key -> Authenticated probe (quota 499/500) ->
//     Register enclave profile -> Signed VC-OSS attestation receipt in KV.

import { createServer } from "node:http";
import { once } from "node:events";
import {
  readFileSync,
  writeFileSync,
  statSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { join, extname, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import worker from "../src/worker.js";
import { createTestTokenBinding } from "../tests/token-store-test-binding.mjs";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const PUB = join(SITE, "public");

function resolveChromeBinary() {
  if (process.env.CHROME_BIN) return process.env.CHROME_BIN;
  const candidates = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ];
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  return candidates[0];
}

const CSP =
  "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; worker-src 'none'; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

const releaseBundlePath = join(PUB, "data/forensic-dossiers.json");
const releaseBundle = JSON.parse(readFileSync(releaseBundlePath, "utf8"));
const screenshotDir = process.env.VERICULL_E2E_SCREENSHOT_DIR;
if (screenshotDir) mkdirSync(screenshotDir, { recursive: true });

function createSigningFixture() {
  const tempSigningDir = mkdtempSync(join(tmpdir(), "vericull-e2e-sign-"));
  try {
    const keyPath = join(tempSigningDir, "ephemeral-key.json");
    const bundlePath = join(tempSigningDir, "forensic-dossiers.json");
    const cliPath = join(PUB, "releases/vericull_cli.py");
    execFileSync("python3", ["-I", cliPath, "keygen", "--out", keyPath], { cwd: SITE });
    execFileSync(
      "python3",
      ["-I", cliPath, "sign", "--in", releaseBundlePath, "--key-file", keyPath, "--out", bundlePath],
      { cwd: SITE }
    );
    const key = JSON.parse(readFileSync(keyPath, "utf8"));
    const docRaw = readFileSync(bundlePath, "utf8");
    const bundle = JSON.parse(docRaw);
    execFileSync(
      "python3",
      ["-I", cliPath, "verify", bundlePath, "--key", key.pub_hex, "--bundle-hash", bundle.bundle_sha256],
      { cwd: SITE }
    );
    return { pkcs8B64: key.pkcs8_b64, docRaw, bundle };
  } finally {
    rmSync(tempSigningDir, { recursive: true, force: true });
  }
}

const { pkcs8B64, docRaw, bundle } = createSigningFixture();
const fixturePins = [
  [releaseBundle.signing.public_key_hex, bundle.signing.public_key_hex],
  [releaseBundle.signing.public_key_fingerprint_sha256, bundle.signing.public_key_fingerprint_sha256],
  [releaseBundle.bundle_sha256, bundle.bundle_sha256],
];
if (fixturePins.flat().some((value) => typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value))) {
  throw new Error("Release and test bundles must contain valid public keys and SHA-256 pins");
}

function serveFixtureHtml(html) {
  for (const [releasePin, fixturePin] of fixturePins) {
    html = html.replaceAll(releasePin, fixturePin);
  }
  return html;
}

const kvDir = mkdtempSync(join(tmpdir(), "vericull-e2e-kv-"));
process.once("exit", () => rmSync(kvDir, { recursive: true, force: true }));
const kvFile = (k) => join(kvDir, createHash("sha256").update(String(k)).digest("hex") + ".json");

const kvStore = {
  async get(key) {
    const p = kvFile(key);
    return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")).value : null;
  },
  async put(key, value) {
    writeFileSync(kvFile(key), JSON.stringify({ key: String(key), value: String(value) }));
  },
};
const workerEnv = {
  VERICULL_ED25519_PKCS8_B64: pkcs8B64,
  // R2 N15: the fixture publisher key is provisioned independently of the served asset.
  VERICULL_PUBLISHER_PUBLIC_KEY_HEX: bundle.signing.public_key_hex,
  VERICULL_STORE: kvStore,
  VERICULL_TOKENS: createTestTokenBinding(kvStore),
  ASSETS: {
    async fetch(req) {
      const u = new URL(req.url);
      if (u.pathname === "/data/forensic-dossiers.json") {
        return new Response(docRaw, {
          status: 200,
          headers: { "content-type": "application/json; charset=utf-8" },
        });
      }
      return new Response("not found", { status: 404 });
    },
  },
};

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".txt": "text/plain; charset=utf-8",
  ".woff2": "font/woff2",
  ".svg": "image/svg+xml",
  ".py": "text/x-python; charset=utf-8",
  ".h": "text/plain; charset=utf-8",
  ".yml": "text/yaml; charset=utf-8",
  ".gz": "application/gzip",
};

const srv = createServer(async (req, res) => {
  const fullUrl = new URL(req.url, "http://127.0.0.1");
  if (fullUrl.pathname.startsWith("/api/")) {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const bodyBuf = Buffer.concat(chunks);
    const wReq = new Request(fullUrl.toString(), {
      method: req.method,
      headers: req.headers,
      body: req.method === "GET" || req.method === "HEAD" ? undefined : bodyBuf,
    });
    const wRes = await worker.fetch(wReq, workerEnv);
    const hdrs = Object.fromEntries(wRes.headers.entries());
    res.writeHead(wRes.status, hdrs);
    res.end(Buffer.from(await wRes.arrayBuffer()));
    return;
  }

  if (fullUrl.pathname === "/data/forensic-dossiers.json") {
    res.writeHead(200, {
      "Content-Type": MIME[".json"],
      "Content-Security-Policy": CSP,
    });
    res.end(docRaw);
    return;
  }

  let filePath = join(PUB, fullUrl.pathname);
  if (existsSync(filePath) && statSync(filePath).isDirectory()) {
    filePath = join(filePath, "index.html");
  }
  if (!existsSync(filePath)) {
    res.writeHead(404, { "Content-Security-Policy": CSP });
    res.end("Not found");
    return;
  }
  const extension = extname(filePath);
  res.writeHead(200, {
    "Content-Type": MIME[extension] || "application/octet-stream",
    "Content-Security-Policy": CSP,
  });
  const content = readFileSync(filePath);
  res.end(extension === ".html" ? serveFixtureHtml(content.toString("utf8")) : content);
});

await new Promise((resolve, reject) => {
  srv.once("error", reject);
  srv.listen(0, "127.0.0.1", resolve);
});
const port = srv.address().port;

if (process.argv.includes("--serve")) {
  console.log(`http://127.0.0.1:${port}/`);
  process.once("SIGINT", () => srv.close());
  process.once("SIGTERM", () => srv.close());
  await once(srv, "close");
  process.exit(0);
}

const profile = mkdtempSync(join(tmpdir(), "vericull-cdp-"));
const portFile = join(profile, "DevToolsActivePort");
const chrome = spawn(
  resolveChromeBinary(),
  [
    "--headless=new",
    "--disable-gpu",
    "--hide-scrollbars",
    "--no-first-run",
    "--disable-background-networking",
    `--user-data-dir=${profile}`,
    "--remote-debugging-port=0",
    "about:blank",
  ],
  { stdio: "ignore" }
);
process.once("exit", () => {
  chrome.kill();
  rmSync(profile, { recursive: true, force: true });
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let chromeError;
chrome.once("error", (error) => { chromeError = error; });
let target;
for (let i = 0; i < 50 && !target; i++) {
  await sleep(150);
  if (chromeError) throw chromeError;
  if (chrome.exitCode !== null) throw new Error(`Headless Chrome exited with status ${chrome.exitCode}`);
  if (!existsSync(portFile)) continue;
  try {
    const [debugPort] = readFileSync(portFile, "utf8").split("\n");
    const list = await (await fetch(`http://127.0.0.1:${debugPort}/json/list`)).json();
    target = list.find((t) => t.type === "page");
  } catch {}
}
if (!target) throw new Error("Headless Chrome did not open a DevTools page");

const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));

let id = 0;
const pending = new Map();
const events = [];
const errors = [];

ws.addEventListener("message", (m) => {
  const d = JSON.parse(m.data);
  if (d.id && pending.has(d.id)) {
    pending.get(d.id)(d);
    pending.delete(d.id);
  } else {
    events.push(d);
    if (d.method === "Runtime.exceptionThrown") {
      errors.push("Exception: " + JSON.stringify(d.params.exceptionDetails?.text));
    }
    if (d.method === "Runtime.consoleAPICalled" && d.params.type === "error") {
      errors.push("Console error: " + JSON.stringify(d.params.args));
    }
    if (d.method === "Log.entryAdded" && d.params.entry?.level === "error") {
      errors.push("Log error: " + d.params.entry.text);
    }
  }
});

const send = (method, params = {}) =>
  new Promise((r) => {
    const i = ++id;
    pending.set(i, r);
    ws.send(JSON.stringify({ id: i, method, params }));
  });

await send("Page.enable");
await send("Runtime.enable");
await send("Log.enable");

const routes = [
  { path: "/", kind: "home" },
  { path: "/suite/#route-budget", kind: "suite", expectedSvc: "route-budget" },
  { path: "/docs/", kind: "static" },
  { path: "/integrations/", kind: "static" },
  { path: "/downloads/", kind: "static" },
  { path: "/pilot/?scope=suite-api&profile=airgap-c11", kind: "pilot" },
  { path: "/ko/", kind: "home" },
  { path: "/ko/suite/#rtl-prove", kind: "suite", expectedSvc: "rtl-prove" },
  { path: "/ko/docs/", kind: "static" },
  { path: "/ko/integrations/", kind: "static" },
  { path: "/ko/downloads/", kind: "static" },
  { path: "/ko/pilot/?scope=suite-api&profile=airgap-c11", kind: "pilot" },
];

const viewports = [
  { w: 1440, h: 900, mobile: false },
  { w: 390, h: 844, mobile: true },
];

let failed = false;

for (const route of routes) {
  for (const vp of viewports) {
    errors.length = 0;
    events.length = 0;
    await send("Emulation.setDeviceMetricsOverride", {
      width: vp.w,
      height: vp.h,
      deviceScaleFactor: 1,
      mobile: vp.mobile,
    });
    await send("Page.navigate", { url: `http://127.0.0.1:${port}${route.path}` });
    for (let i = 0; i < 60 && !events.some((e) => e.method === "Page.loadEventFired"); i++) {
      await sleep(80);
    }
    await sleep(400);

    if (screenshotDir) {
      await send("Runtime.evaluate", { expression: "document.fonts.ready.then(() => true)", awaitPromise: true });
      const { result, error } = await send("Page.captureScreenshot", { format: "png" });
      if (error || !result?.data) {
        throw new Error(`Unable to capture ${route.path} at ${vp.w}x${vp.h}`);
      }
      const slug = route.path.split(/[?#]/, 1)[0].split("/").filter(Boolean).join("-") || "home";
      const layout = vp.mobile ? "mobile" : "desktop";
      writeFileSync(join(screenshotDir, `${slug}-${layout}.png`), Buffer.from(result.data, "base64"));
    }

    if (route.kind === "home" && !vp.mobile) {
      const probe = await send("Runtime.evaluate", {
        expression: `(async () => {
          const sw = document.documentElement.scrollWidth;
          const iw = window.innerWidth;
          const before = document.getElementById("wb-bundle-status")?.textContent || "";
          const sigBefore = document.getElementById("wb-kv-sig")?.textContent || "";
          const routerReadout = document.getElementById("wb-kv-router")?.textContent || "";
          const h1Weight = getComputedStyle(document.querySelector("h1")).fontWeight;
          const btnRadius = getComputedStyle(document.querySelector(".btn-primary")).borderRadius;

          document.getElementById("wb-mutate-toggle-btn").click();
          await new Promise(r => setTimeout(r, 120));
          const sigTampered = document.getElementById("wb-kv-sig")?.textContent || "";

          document.getElementById("wb-sign-api-btn").click();
          await new Promise(r => setTimeout(r, 250));
          const sigReSigned = document.getElementById("wb-kv-sig")?.textContent || "";

          document.getElementById("wb-mutate-toggle-btn").click();
          await new Promise(r => setTimeout(r, 120));
          const restored = document.getElementById("wb-bundle-status")?.textContent || "";

          // Tab 6: Corvel Dry-Lab RTL Prover
          document.getElementById("wb-rtl-tab").click();
          await new Promise(r => setTimeout(r, 140));
          const rtlStatusInit = document.getElementById("wb-rtl-status")?.textContent || "";
          const rtlReceiptInit = document.getElementById("wb-rtl-receipt")?.textContent || "";
          const rtlTyped = () => {
            const el = document.getElementById("wb-rtl-receipt");
            return { state: el?.dataset.rtlState || "", schema: el?.dataset.rtlSchema || "" };
          };
          const rtlTypedInit = rtlTyped();
          const rtlSrc = document.getElementById("wb-rtl-source");
          rtlSrc.value = rtlSrc.value + "\\n// live RTL probe comment\\n";
          rtlSrc.dispatchEvent(new Event("input", { bubbles: true }));
          await new Promise(r => setTimeout(r, 100));
          const rtlReceiptEdited = document.getElementById("wb-rtl-receipt")?.textContent || "";
          const rtlTypedEdited = rtlTyped();
          document.getElementById("wb-rtl-sign-btn").click();
          await new Promise(r => setTimeout(r, 260));
          const rtlReceiptSigned = document.getElementById("wb-rtl-receipt")?.textContent || "";
          const rtlTypedSigned = rtlTyped();

          // Tab 7: Live SARIF 2.1.0 Gate
          document.getElementById("wb-sarif-tab").click();
          await new Promise(r => setTimeout(r, 80));
          document.getElementById("wb-sarif-run-btn").click();
          await new Promise(r => setTimeout(r, 260));
          const sarifStatus = document.getElementById("wb-sarif-status")?.textContent || "";
          const sarifCardCount = document.querySelectorAll("#wb-sarif-results .sarif-result-card").length;
          const swAfter = document.documentElement.scrollWidth;

          return JSON.stringify({
            sw: Math.max(sw, swAfter), iw, before, sigBefore, sigTampered, sigReSigned,
            routerReadout, restored, rtlStatusInit, rtlReceiptInit, rtlReceiptEdited, rtlReceiptSigned, rtlTypedInit, rtlTypedEdited, rtlTypedSigned,
            sarifStatus, sarifCardCount, h1Weight, btnRadius
          });
        })()`,
        awaitPromise: true,
        returnByValue: true,
      });

      const info = JSON.parse(probe.result.result.value);
      const overflow = info.sw > vp.w || info.iw > vp.w;
      const okAll =
        !overflow &&
        errors.length === 0 &&
        info.before.includes("5/5") &&
        info.sigBefore.startsWith("VALID") &&
        !info.sigTampered.startsWith("VALID") &&
        info.sigReSigned.startsWith("VALID") &&
        info.restored.includes("5/5") &&
        info.rtlStatusInit.includes("RTL_REPORTED_QUORUM_MET") &&
        // R5-11: typed RTL verification state and the verified schema, not presentation text. The
        // preset may be a legacy v4 or a v4.1 receipt; a fresh Edge signature is always v4.1.
        info.rtlTypedInit.state === "verified" &&
        ["vericull.suite-receipt.v4", "vericull.suite-receipt.v4.1"].includes(info.rtlTypedInit.schema) &&
        info.rtlTypedEdited.state !== "verified" &&
        info.rtlTypedSigned.state === "verified" &&
        info.rtlTypedSigned.schema === "vericull.suite-receipt.v4.1" &&
        info.sarifStatus.startsWith("CI GATE BLOCKED") &&
        info.sarifStatus.includes("Ed25519 VERIFIED") &&
        info.sarifCardCount === 3 &&
        info.routerReadout.startsWith("64t P=") &&
        info.h1Weight === "400" &&
        info.btnRadius === "4px";

      console.log(
        `[${route.path} @ ${vp.w}x${vp.h}] ok=${okAll} | overflow=${overflow} (${info.sw}/${info.iw}) | errors=${errors.length} | IDE+Tab6(RTL)+Tab7(SARIF) verified`
      );
      if (!okAll) {
        failed = true;
        console.error("  Home probe:", info, errors);
      }
    } else if (route.kind === "suite" && !vp.mobile) {
      const probe = await send("Runtime.evaluate", {
        expression: `(async () => {
          const sw = document.documentElement.scrollWidth;
          const iw = window.innerWidth;
          const h1Weight = getComputedStyle(document.querySelector("h1")).fontWeight;
          const initEndpoint = document.getElementById("suite-endpoint-label")?.textContent || "";
          const initReceipt = document.getElementById("suite-receipt-banner")?.textContent || "";

          const tabs = [...document.querySelectorAll("#suite-tab-list .queue-item")];
          const tabCount = tabs.length;
          const edgeSignedServices = [];
          for (const btn of tabs) {
            btn.click();
            await new Promise(r => setTimeout(r, 110));
            const bannerEl = document.getElementById("suite-receipt-banner");
            const genBefore = Number(bannerEl?.dataset.edgeReplyGen || "0");
            document.getElementById("suite-edge-btn").click();
            // R3-12: a service counts only when the banner holds the typed verified state of a
            // fresh Edge reply for this click: a v4.1 receipt (the built-in preset is a legacy v4
            // receipt that already reads "Ed25519=" before any request) whose digest is not the
            // preset digest that was on screen. A delayed or rejected reply is never counted.
            let fresh = false;
            for (let waited = 0; waited < 4000 && !fresh; waited += 50) {
              await new Promise(r => setTimeout(r, 50));
              fresh = Boolean(bannerEl) &&
                bannerEl.dataset.receiptState === "verified" &&
                bannerEl.dataset.receiptSchema === "vericull.suite-receipt.v4.1" &&
                Boolean(bannerEl.dataset.receiptSha256) &&
                // R3-12 (R5): correlated with the POST this click started: the banner names an
                // Edge reply for this service and its reply counter rose after the click. The
                // digest may equal the preset digest (same input, service and result).
                bannerEl.dataset.receiptSource === "edge" &&
                bannerEl.dataset.receiptService === btn.dataset.service &&
                Number(bannerEl.dataset.edgeReplyGen || "0") > genBefore;
            }
            if (fresh) edgeSignedServices.push(btn.dataset.service);
          }
          const swAfter = document.documentElement.scrollWidth;
          return JSON.stringify({
            sw: Math.max(sw, swAfter), iw, h1Weight, initEndpoint, initReceipt, tabCount, edgeSignedServices
          });
        })()`,
        awaitPromise: true,
        returnByValue: true,
      });

      const info = JSON.parse(probe.result.result.value);
      const overflow = info.sw > vp.w || info.iw > vp.w;
      const okAll =
        !overflow &&
        errors.length === 0 &&
        info.h1Weight === "400" &&
        info.initEndpoint.includes(`/api/v1/suite/${route.expectedSvc}`) &&
        info.initReceipt.includes("VERICULL-SUITE-V4") &&
        info.tabCount === 5 &&
        info.edgeSignedServices.length === 5;

      console.log(
        `[${route.path} @ ${vp.w}x${vp.h}] ok=${okAll} | overflow=${overflow} (${info.sw}/${info.iw}) | errors=${errors.length} | 5/5 Suite Edge receipts verified`
      );
      if (!okAll) {
        failed = true;
        console.error("  Suite probe:", info, errors);
      }
    } else if (route.kind === "pilot" && !vp.mobile) {
      const probe = await send("Runtime.evaluate", {
        expression: `(async () => {
          const sw = document.documentElement.scrollWidth;
          const iw = window.innerWidth;
          const selectedProfile = document.getElementById("attest-profile")?.value || "";
          const selectedScope = document.getElementById("token-scope")?.value || "";

          document.getElementById("token-org").value = "cdp-oss-suite";
          document.getElementById("token-email").value = "cdp@risconlabs.com";
          document.getElementById("token-submit-btn").click();
          await new Promise(r => setTimeout(r, 260));
          const tokenMinted = (document.getElementById("token-value")?.textContent || "").startsWith("vc_oss_");

          document.getElementById("token-test-btn").click();
          await new Promise(r => setTimeout(r, 320));
          const testSummary = document.getElementById("token-test-summary")?.textContent || "";

          document.getElementById("attest-org").value = "RISCON Open Silicon Lab";
          document.getElementById("attest-email").value = "enclave@risconlabs.com";
          document.getElementById("attest-stack").value = "Verilator + CodeQL + QEMU KASAN";
          document.getElementById("attest-submit-btn").click();
          await new Promise(r => setTimeout(r, 280));
          const attestRef = document.getElementById("attest-ref-id")?.textContent || "";
          const swAfter = document.documentElement.scrollWidth;

          return JSON.stringify({ sw: Math.max(sw, swAfter), iw, selectedProfile, selectedScope, tokenMinted, testSummary, attestRef });
        })()`,
        awaitPromise: true,
        returnByValue: true,
      });

      const info = JSON.parse(probe.result.result.value);
      const overflow = info.sw > vp.w || info.iw > vp.w;
      const okAll =
        !overflow &&
        errors.length === 0 &&
        info.selectedProfile === "airgap-c11" &&
        info.selectedScope === "suite-api" &&
        info.tokenMinted &&
        info.testSummary.includes("499/500") &&
        info.attestRef.startsWith("VC-OSS-");

      console.log(
        `[${route.path} @ ${vp.w}x${vp.h}] ok=${okAll} | overflow=${overflow} (${info.sw}/${info.iw}) | errors=${errors.length} | vc_oss(suite-api)+quota(499/500)+attest(${info.attestRef})`
      );
      if (!okAll) {
        failed = true;
        console.error("  Registry probe:", info, errors);
      }
    } else {
      const probe = await send("Runtime.evaluate", {
        expression: `JSON.stringify({
          sw: document.documentElement.scrollWidth,
          iw: window.innerWidth,
          h1Weight: getComputedStyle(document.querySelector("h1")).fontWeight
        })`,
        returnByValue: true,
      });
      const info = JSON.parse(probe.result.result.value);
      const overflow = info.sw > vp.w || info.iw > vp.w;
      const okAll = !overflow && errors.length === 0 && info.h1Weight === "400";
      console.log(
        `[${route.path} @ ${vp.w}x${vp.h}] ok=${okAll} | overflow=${overflow} (${info.sw}/${info.iw}) | errors=${errors.length}`
      );
      if (!okAll) {
        failed = true;
        if (errors.length) console.error("  Errors:", errors);
      }
    }
  }
}

ws.close();
srv.close();
process.exit(failed ? 1 : 0);
