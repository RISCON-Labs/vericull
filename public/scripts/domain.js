// Vericull Domain (/domainre/): hands a chosen file to the engine worker and writes what it answers.
// The file goes to the worker in this browser and nowhere else; this script fetches only the
// engine's manifest. Text that comes from the file or the engine is written with textContent.
const S = JSON.parse(document.getElementById("vd-strings").textContent);
const ENGINE = new URL("/domainre/engine/", window.location.origin);
const LANG = document.documentElement.lang || "en";
const TIERS = ["agreed", "single", "tentative", "contested"];
const $ = (id) => document.getElementById(id);
const els = { drop: $("vd-drop"), file: $("vd-file"), limit: $("vd-limit"), status: $("vd-status"), stop: $("vd-stop"), result: $("vd-result") };

let manifest = null;
let worker = null;
let starting = null;   // resolves when the worker says "ready"
let startup = null;    // P3-N6: settles `starting` from outside (drop, timeout)
// P3-N6: the longest the engine may take to say "ready". Pyodide and the engine are some 17 MB;
// past this the start is abandoned with an error instead of being waited on for ever.
const STARTUP_TIMEOUT_MS = 180000;
let seq = 0;           // the analysis whose answers are still wanted
let saved = { name: "", full: null, text: "" };

const num = (value) => Number(value).toLocaleString(LANG);
const fill = (text, values) => text.replace(/\{(\w+)\}/g, (_, key) => String(values[key]));
const hex = (address) => formatAddress(address);
const size = (bytes) => (bytes >= 1048576 ? `${num(Math.round(bytes / 104857.6) / 10)} MB` : fill(S.bytes, { count: num(bytes) }));
const say = (text) => { els.status.textContent = text; };

// <review-pure name="formatAddress">
// A 64-bit address as hexadecimal without passing it through an IEEE-754 Number. The engine
// worker hands over addresses beyond Number.MAX_SAFE_INTEGER as decimal strings (and a report may
// carry "0x..." strings or BigInts); safe integers arrive as numbers. Anything that is not an
// unsigned integer is written out as it is rather than rounded.
function formatAddress(address) {
  let value = null;
  if (typeof address === "bigint") value = address;
  else if (typeof address === "string" && /^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/.test(address.trim())) value = BigInt(address.trim());
  else if (typeof address === "number" && Number.isSafeInteger(address)) value = BigInt(address);
  if (value === null || value < 0n) return String(address);
  return `0x${value.toString(16)}`;
}
// </review-pure>

function el(tag, text, attrs) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  for (const [key, value] of Object.entries(attrs || {})) node.setAttribute(key, value);
  return node;
}

function pairs(list, rows) {
  list.replaceChildren();
  for (const [label, value] of rows) {
    if (value === undefined || value === null || value === "") continue;
    list.append(el("dt", label), el("dd", value));
  }
}

// One table row; each cell carries its column's heading so a narrow screen can stack the cells.
function row(table, cells) {
  const heads = [...table.tHead.rows[0].cells].map((cell) => cell.textContent);
  const line = el("tr");
  cells.forEach((cell, index) => {
    const numeric = typeof cell === "number";
    line.append(el("td", numeric ? num(cell) : cell, { "data-label": heads[index], ...(numeric ? { class: "num" } : {}) }));
  });
  table.tBodies[0].append(line);
}

function listed(value) {
  if (value === null || value === undefined) return S.notMeasured;
  if (typeof value !== "object") return String(value);
  return Object.entries(value).map(([key, inner]) => `${key}: ${typeof inner === "object" && inner !== null ? JSON.stringify(inner) : inner}`).join("; ");
}

// The measured comparison of this bundle with the command-line engine, as sentences. A manifest
// in another shape is written out as it is rather than left unsaid.
function browserPath(path) {
  if (!path || typeof path !== "object" || !path.analysis) return listed(path);
  const P = S.path, analysis = path.analysis, real = path.decoder_text && path.decoder_text.real_programs;
  const lines = [fill(P.measured, { date: path.measured }),
    fill(P.analysis, { programs: num(analysis.programs), functions: num(analysis.functions), same: num(analysis.programs_with_every_statement_identical) })];
  for (const other of analysis.programs_that_differ || []) {
    lines.push(fill(P.differs, { program: other.program, what: Object.entries(other.differs || {}).map(([kind, counts]) => `${kind} (${[].concat(counts).join(" / ")})`).join(", ") }));
  }
  if (real) {
    lines.push(fill(P.decoder, { count: num((real.programs || []).length), words: num(real.words_read_by_either_decoder),
      same: num(real.same_mnemonic_operands_and_branch_target), llvm: num(real.read_only_by_llvm), capstone: num(real.read_only_by_capstone) }));
  }
  return lines.join(" ");
}

function showEngine(found) {
  const L = S.engine;
  pairs($("vd-engine"), [
    [L.name, found.name], [L.built, found.built], [L.flow, found.engine && found.engine.flow], [L.freeze, found.engine && found.engine.freeze],
    [L.calibration, found.calibration && found.calibration.sha256],
    [L.held_out, found.calibration && found.calibration.held_out], [L.development, found.calibration && found.calibration.development],
    [L.decoder, found.decoder && [found.decoder.package, found.decoder.running].filter(Boolean).join(" · ")],
    [L.cli_decoder, found.decoder && found.decoder.command_line_decoder],
    [L.browser_path, browserPath(found.browser_path)],
    [L.runtime, found.pyodide && `Pyodide ${found.pyodide.version}`],
    [L.limit, size(found.limits.max_bytes)], [L.budget, fill(L.seconds, { count: num(found.limits.budget_seconds) })],
  ]);
  const files = $("vd-files");
  files.replaceChildren();
  for (const [name, entry] of Object.entries(found.files || {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    files.append(el("li", `${name} · ${fill(S.bytes, { count: num(entry.bytes) })} · ${entry.sha256}`));
  }
  els.limit.textContent = size(found.limits.max_bytes);
}

function record(counted) {
  return counted ? fill(S.record, { right: num(counted.right), total: num(counted.right + counted.wrong) }) : S.notMeasured;
}

function showReport(report, seconds) {
  const artifact = report.artifact, starts = report.function_starts, A = S.artifact;
  const upload = report.upload || { name: artifact.path, size: artifact.size, sha256: artifact.sha256, slice: null };
  pairs($("vd-artifact"), [
    [A.file, upload.name], [A.size, fill(S.bytes, { count: num(upload.size) })], [A.sha256, upload.sha256],
    [A.slice, upload.slice ? fill(S.slice, { size: fill(S.bytes, { count: num(artifact.size) }), sha256: artifact.sha256 }) : ""],
    [A.format, `${artifact.format} ${artifact.arch}`], [A.took, fill(S.engine.seconds, { count: num(Math.round(seconds * 10) / 10) })], [A.seal, report.seal],
  ]);
  $("vd-total").textContent = num(starts.total);
  const grades = $("vd-grades");
  grades.tBodies[0].replaceChildren();
  for (const tier of TIERS) {
    const graded = starts.tiers[tier];
    if (graded) row(grades, [tier, graded.count, S.tiers[tier] || "", record(graded.held_out), record(graded.measured)]);
  }
  const cutShort = (report.engines || []).some((engine) => engine.status === "timed-out") ? [S.timedOut] : [];
  const notes = cutShort.concat(Object.entries(starts.on_an_unmeasured_reason || {}).map(([reason, count]) => fill(S.unmeasured, { count: num(count), reason })));
  const absent = Object.entries(report.absent || {}).map(([engine, why]) => `${engine} (${why})`);
  if (absent.length) notes.push(fill(S.absent, { list: absent.join("; ") }));
  $("vd-notes").textContent = notes.join(" ");

  const read = report.coverage;
  $("vd-coverage").textContent = [
    read && Number.isFinite(read.text_bytes) ? fill(S.codeRead, { examined: num(read.examined_bytes), total: num(read.text_bytes) }) : "",
    Object.keys(report.unknowns || {}).length ? "" : S.noUnknowns,
  ].filter(Boolean).join(" ");
  const unknowns = $("vd-unknowns");
  unknowns.tBodies[0].replaceChildren();
  for (const [kind, found] of Object.entries(report.unknowns || {}).sort(([a], [b]) => (a < b ? -1 : 1))) {
    row(unknowns, [kind, found.count, found.engine, (found.first || []).map(hex).join(", ")]);
  }
  unknowns.hidden = !unknowns.tBodies[0].rows.length;

  const engines = $("vd-engines");
  engines.tBodies[0].replaceChildren();
  for (const engine of report.engines || []) {
    const said = Object.entries(engine.said || {}).sort(([a], [b]) => (a < b ? -1 : 1)).map(([kind, count]) => `${num(count)} ${kind}`).join(", ");
    row(engines, [engine.engine, engine.version || "", engine.note ? `${engine.status}: ${engine.note}` : engine.status, said, engine.seconds === null ? "" : String(engine.seconds)]);
  }
  $("vd-calls").textContent = Object.entries((report.calls && report.calls.counts) || {}).map(([label, count]) => fill(S.calls, { count: num(count), label })).join(" · ");

  const disputed = $("vd-disputed");
  disputed.replaceChildren();
  for (const fact of [...(report.contested || []), ...(report.tentative || [])]) {
    const support = Object.entries(fact.support || {}).map(([engine, reasons]) => `${engine}: ${reasons.join(", ")}`).join("; ");
    const against = Object.entries(fact.against || {}).map(([engine, inside]) => fill(S.inside, { engine, address: hex(inside) })).join("; ");
    disputed.append(el("li", `${hex(fact.address)} · ${fact.tier} · ${support}${against ? ` | ${against}` : ""}`));
  }
  if (!disputed.children.length) disputed.append(el("li", S.noDisputed));
  els.result.hidden = false;
  $("vd-result-title").focus();
}

// <review-pure name="createStartup">
// P3-N6: the startup promise of one worker with a single settle. The first of ready, an engine
// error, drop() or the timeout wins; later calls do nothing, and the timer is cleared whichever
// way it ends. The promise is never left pending.
function createStartup(timeoutMs, timeoutError) {
  let open = true;
  let resolveStart;
  let rejectStart;
  const promise = new Promise((resolve, reject) => {
    resolveStart = resolve;
    rejectStart = reject;
  });
  // A rejection nobody awaits (drop() with no analysis waiting) is not an unhandled rejection.
  promise.catch(() => {});
  let timer = null;
  const settle = (error) => {
    if (!open) return false;
    open = false;
    if (timer !== null) clearTimeout(timer);
    timer = null;
    if (error) rejectStart(error);
    else resolveStart();
    return true;
  };
  timer = setTimeout(() => settle(timeoutError()), timeoutMs);
  return {
    promise,
    resolve: () => settle(null),
    reject: (error) => settle(error instanceof Error ? error : new Error(String(error))),
    settle: (error) => settle(error || new Error("stopped")),
    isOpen: () => open,
  };
}
// </review-pure>

function busy(on) {
  els.file.disabled = on || !manifest;
  els.stop.hidden = !on;
  els.drop.classList.toggle("is-busy", on);
}

function drop(reason) {
  if (worker) worker.terminate();
  worker = null;
  // P3-N6: an analysis waiting on this start is released (rejected), not left pending.
  const pending = startup;
  startup = null;
  starting = null;
  if (pending) pending.settle(new Error(reason || S.stopped));
  seq += 1;
  busy(false);
  if (reason) say(reason);
}

function start() {
  if (starting) return starting;
  worker = new Worker(new URL("engine-worker.mjs", ENGINE), { type: "module" });
  const mine = worker;
  const handle = createStartup(STARTUP_TIMEOUT_MS, () => new Error(S.engineTimeout || "the engine did not say it was ready in time"));
  startup = handle;
  starting = handle.promise;
  const { resolve, reject } = handle;
  mine.addEventListener("error", (event) => {
    reject(new Error(event.message || S.engineError));
    // The worker broke after it had started: nothing more will come from it, so the page lets go of it.
    if (mine === worker && !els.stop.hidden) drop(`${S.engineError}: ${event.message || ""}`);
  });
  mine.addEventListener("message", (event) => {
    const data = event.data || {};
    if (mine !== worker) return;
    if (data.type === "ready") { manifest = data.manifest; showEngine(manifest); resolve(); return; }
    if (data.type === "engine-error") { reject(new Error(data.message)); return; }
    if (data.id !== seq) return;   // an answer to a file that was stopped or replaced
    if (data.type === "progress") say(`${S.stages[data.stage] || data.stage}: ${data.note}`);
    if (data.type === "result") {
      saved = { name: saved.name, full: data.full, text: data.text };
      showReport(data.report, data.seconds);
      busy(false);
      say(fill(S.done, { seconds: num(Math.round(data.seconds * 10) / 10) }));
    }
    if (data.type === "error") {
      const known = S.errors[data.code] || S.errors["engine-failed"];
      const text = data.code === "engine-failed" || !S.errors[data.code] ? `${known}: ${data.message}` : known;
      if (data.fatal) drop(text); else { busy(false); say(text); }
    }
  });
  return starting;
}

async function analyze(file) {
  if (!file || !manifest || !els.stop.hidden) return;
  els.result.hidden = true;
  if (file.size > manifest.limits.max_bytes) {
    say(fill(S.errors["too-large"], { size: size(file.size), limit: size(manifest.limits.max_bytes) }));
    return;
  }
  busy(true);
  const id = (seq += 1);
  saved = { name: file.name, full: null, text: "" };
  try {
    if (!worker) say(S.loadingEngine);
    const [bytes] = await Promise.all([file.arrayBuffer(), start()]);
    if (id !== seq) return;   // stopped while the engine was loading
    say(fill(S.reading, { name: file.name }));
    worker.postMessage({ type: "analyze", id, name: file.name, bytes }, [bytes]);
  } catch (error) {
    if (id === seq) drop(`${S.engineError}: ${error && error.message ? error.message : error}`);
  }
}

function save(content, type, suffix) {
  if (!content) return;
  const link = el("a", "", { href: URL.createObjectURL(content instanceof Blob ? content : new Blob([content], { type })), download: `${saved.name || "report"}.${suffix}` });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

els.file.addEventListener("change", () => { const [file] = els.file.files; els.file.value = ""; analyze(file); });
els.stop.addEventListener("click", () => drop(S.stopped));
for (const kind of ["dragenter", "dragover"]) els.drop.addEventListener(kind, (event) => { event.preventDefault(); els.drop.classList.add("is-over"); });
for (const kind of ["dragleave", "drop"]) els.drop.addEventListener(kind, (event) => { event.preventDefault(); els.drop.classList.remove("is-over"); });
els.drop.addEventListener("drop", (event) => analyze(event.dataTransfer && event.dataTransfer.files[0]));
$("vd-save-json").addEventListener("click", () => save(saved.full, "application/json", "report.json"));
$("vd-save-text").addEventListener("click", () => save(saved.text, "text/plain", "report.txt"));

fetch(new URL("manifest.json", ENGINE), { cache: "no-cache" })
  .then((response) => (response.ok ? response.json() : Promise.reject(new Error(`HTTP ${response.status}`))))
  .then((found) => { manifest = found; showEngine(found); busy(false); })
  .catch(() => say(S.engineMissing));
