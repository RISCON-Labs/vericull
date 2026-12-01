// Vericull Domain engine worker: the DomainRE native analysis in a visitor's browser.
// A module worker (Pyodide loads in no other kind). It fetches only the files beside it, and a
// file handed to it is never sent anywhere.
//
//   page -> worker   { type: "analyze", id, name, bytes: ArrayBuffer, budget?: seconds }
//   worker -> page   { type: "ready", manifest } | { type: "engine-error", message }
//                    { type: "progress", id, stage, note }
//                    { type: "result", id, report, text, full: Blob, seconds }
//                    { type: "error", id, code, message, fatal? }
const HERE = new URL(".", self.location.href);
let manifest = null;
let web = null;       // the Python module domainre.web
let pyodide = null;
let decoder = null;
let busy = false;

function post(message, transfer) {
  self.postMessage(message, transfer || []);
}

function hex(buffer) {
  return Array.from(new Uint8Array(buffer), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

// <review-pure name="parseJsonKeepingWideIntegers">
// JSON.parse, except that an integer literal outside Number's safe range (a 64-bit address, for
// one) is kept as its decimal string instead of being rounded to the nearest double. Strings are
// copied through untouched; only number tokens outside strings are looked at.
function parseJsonKeepingWideIntegers(text) {
  const source = String(text);
  const number = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
  let out = "";
  let last = 0;
  let i = 0;
  while (i < source.length) {
    const ch = source[i];
    if (ch === '"') {
      i += 1;
      while (i < source.length && source[i] !== '"') i += source[i] === "\\" ? 2 : 1;
      i += 1;
      continue;
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      number.lastIndex = i;
      const match = number.exec(source);
      if (match) {
        const token = match[0];
        if (!match[1] && !match[2] && !Number.isSafeInteger(Number(token))) {
          out += `${source.slice(last, i)}"${token}"`;
          last = i + token.length;
        }
        i += token.length;
        continue;
      }
    }
    i += 1;
  }
  return JSON.parse(out + source.slice(last));
}
// </review-pure>

// <review-pure name="confinedEnginePath">
// P3-N5: a runtime path the worker may load. It must be a plain relative path inside this engine
// folder: no scheme, no leading slash or backslash, no "." or ".." segment, no query or fragment,
// no percent escapes, and it must resolve to the same origin under `base`. Anything else throws.
function confinedEnginePath(path, base) {
  const text = typeof path === "string" ? path : "";
  if (!text || text.length > 512) throw new Error("engine path refused: empty or too long");
  if (!/^[A-Za-z0-9_][A-Za-z0-9._-]*(?:\/[A-Za-z0-9_][A-Za-z0-9._-]*)*\/?$/.test(text)) {
    throw new Error(`engine path refused: ${text}`);
  }
  if (text.split("/").some((segment) => segment === "." || segment === "..")) {
    throw new Error(`engine path refused: ${text}`);
  }
  const root = new URL(".", base);
  const url = new URL(text, root);
  if (url.origin !== root.origin || !url.href.startsWith(root.href) || url.search || url.hash) {
    throw new Error(`engine path refused: ${text}`);
  }
  return url;
}
// </review-pure>

// The manifest's entry for one file: a 64-hex SHA-256 is required. A file without one is not run.
function listedDigest(name) {
  const listed = manifest && manifest.files && Object.prototype.hasOwnProperty.call(manifest.files, name) ? manifest.files[name] : null;
  if (!listed || typeof listed.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(listed.sha256)) {
    throw new Error(`${name} has no SHA-256 in the manifest; it is not run`);
  }
  return listed.sha256;
}

// A file whose bytes decide what the analysis says is checked against the manifest before use.
async function checked(name) {
  const expected = listedDigest(name);
  const response = await nativeFetch(confinedEnginePath(name, HERE), { credentials: "same-origin", cache: "no-cache" });
  if (!response.ok) throw new Error(`${name}: HTTP ${response.status}`);
  const bytes = await response.arrayBuffer();
  if (hex(await crypto.subtle.digest("SHA-256", bytes)) !== expected) {
    throw new Error(`${name} is not the file the manifest lists`);
  }
  return bytes;
}

// P3-N5: executable JavaScript is run only from the bytes that were checked. The checked bytes go
// into a Blob and the module is imported from that Blob's URL, so a stale or swapped file on the
// server is refused instead of executed next to correctly hashed WebAssembly.
async function importChecked(name) {
  const bytes = await checked(name);
  const url = URL.createObjectURL(new Blob([bytes], { type: "text/javascript" }));
  try {
    return await import(url);
  } finally {
    URL.revokeObjectURL(url);
  }
}

// P3-N5: every file Pyodide fetches for itself (its WebAssembly, the standard library, the lock
// file) goes through this. It must be a listed file inside this engine folder, and the Response
// handed back is built from the bytes that matched the manifest.
const nativeFetch = self.fetch.bind(self);
async function verifyingFetch(input, init) {
  const href = typeof input === "string" ? input : input instanceof URL ? input.href : input && input.url;
  const url = new URL(String(href), HERE);
  if (url.origin !== HERE.origin || !url.href.startsWith(HERE.href) || url.search || url.hash) {
    throw new Error(`the engine may not fetch ${url.href}`);
  }
  const name = decodeURIComponent(url.href.slice(HERE.href.length));
  confinedEnginePath(name, HERE);
  const bytes = await checked(name);
  const type = name.endsWith(".wasm") ? "application/wasm" : name.endsWith(".json") ? "application/json" : name.endsWith(".zip") ? "application/zip" : "application/octet-stream";
  return new Response(bytes, { status: 200, headers: { "content-type": type } });
}

async function start() {
  const response = await nativeFetch(new URL("manifest.json", HERE), { cache: "no-cache" });
  if (!response.ok) throw new Error(`manifest.json: HTTP ${response.status}`);
  manifest = await response.json();
  // Every runtime path comes from the manifest or this file; each is confined to this folder.
  const runtimeDir = manifest && manifest.pyodide ? manifest.pyodide.path : "";
  if (typeof runtimeDir !== "string" || !runtimeDir.endsWith("/")) throw new Error("manifest.pyodide.path refused");
  confinedEnginePath(runtimeDir, HERE);
  for (const name of ["capstone/capstone.js", "capstone-decode.js", `${runtimeDir}pyodide.mjs`, `${runtimeDir}pyodide.asm.mjs`]) {
    confinedEnginePath(name, HERE);
    listedDigest(name);
  }
  self.fetch = verifyingFetch;
  // Capstone's build is a plain script, not a module. Loaded as one, it finds neither CommonJS nor a
  // global to export to, and offers itself to an AMD `define` if there is one: this is that one.
  self.define = (_dependencies, factory) => { self.MCapstone = factory(); };
  self.define.amd = {};
  await importChecked("capstone/capstone.js");
  delete self.define;
  await importChecked("capstone-decode.js");
  const [wasm, engine, runtime, asm] = await Promise.all([
    checked("capstone/capstone.wasm"),
    checked("engine.zip"),
    importChecked(`${runtimeDir}pyodide.mjs`),
    importChecked(`${runtimeDir}pyodide.asm.mjs`),
  ]);
  if (typeof self.MCapstone !== "function" || typeof self.createCapstoneDecoder !== "function") {
    throw new Error("the checked Capstone files did not load");
  }
  const capstone = await self.MCapstone({ wasmBinary: wasm });
  decoder = self.createCapstoneDecoder(capstone);
  pyodide = await runtime.loadPyodide({
    indexURL: confinedEnginePath(runtimeDir, HERE).href,
    // The checked pyodide.asm.mjs, not a fresh import of whatever the server has now.
    createPyodideModule: asm.default,
    stdout: () => {},
    stderr: () => {},
  });
  pyodide.unpackArchive(engine, "zip");
  web = pyodide.pyimport("domainre.web");
  web.install_js(decoder, `capstone-${decoder.version}`);
  manifest.decoder.running = decoder.version;
}

const ready = start().then(
  () => { post({ type: "ready", manifest }); return true; },
  (error) => { post({ type: "engine-error", message: String(error && error.message || error) }); return false; },
);

self.onmessage = async (event) => {
  const data = event.data || {};
  if (data.type !== "analyze") return;
  const id = data.id;
  if (!(await ready)) {
    post({ type: "error", id, code: "engine-failed", message: "the engine did not start", fatal: true });
    return;
  }
  if (busy) {
    post({ type: "error", id, code: "busy", message: "an analysis is still running" });
    return;
  }
  const bytes = new Uint8Array(data.bytes || new ArrayBuffer(0));
  const limit = manifest.limits.max_bytes;
  if (bytes.length > limit) {
    post({ type: "error", id, code: "too-large", message: `the file is ${bytes.length} bytes; this page takes up to ${limit}` });
    return;
  }
  busy = true;
  const started = performance.now();
  let given = null;
  try {
    given = pyodide.toPy(bytes);
    const progress = (stage, note) => post({ type: "progress", id, stage: String(stage), note: String(note) });
    const budget = Number(data.budget) > 0 ? Number(data.budget) : manifest.limits.budget_seconds;
    // Addresses above 2^53 stay exact: they reach the page as decimal strings, not rounded doubles.
    const answer = parseJsonKeepingWideIntegers(web.run(given, String(data.name || "upload"), budget, limit, progress));
    if (!answer.ok) {
      post({ type: "error", id, code: answer.code, message: answer.message });
    } else {
      const full = new Blob([web.take_full()], { type: "application/json" });
      post({ type: "result", id, report: answer.report, text: answer.text, full, seconds: (performance.now() - started) / 1000 });
    }
  } catch (error) {
    // Python ran out of memory or the runtime stopped: this worker cannot be trusted with another file.
    post({ type: "error", id, code: "engine-failed", message: String(error && error.message || error).slice(-1500), fatal: true });
  } finally {
    if (given && typeof given.destroy === "function") given.destroy();
    decoder.release();   // the decoded text of a large section is some hundred megabytes
    busy = false;
  }
};
