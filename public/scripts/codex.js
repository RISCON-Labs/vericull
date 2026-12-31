// The hacker codex on the home page: one large stage, twelve small ones, and the reader's charms.
// The section is already readable HTML. This file adds the models when the reader comes near it.
import { ORDER, MAX_WORN } from "./charm-data.js";
import { charms, update, onCharms, charmText, fingerprint, sha256 } from "./charm-store.js";
import { openProof, onFound, startKeys } from "./codex-proofs.js";

const $ = (id) => document.getElementById(id);
const { tools, ui } = JSON.parse($("codex-data").textContent);
const fill = (text, values) => text.replace(/\{(\w+)\}/g, (all, key) => (key in values ? values[key] : all));
const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
const [stage, canvas, load, said, actButton, wearButton, scanButton, scanText] = ["codex-stage", "codex-canvas", "codex-load", "codex-said", "codex-act", "codex-wear", "codex-scan-btn", "codex-scan-text"].map($);
const cells = new Map([...document.querySelectorAll(".codex-cell")].map((b) => [b.dataset.tool, b]));

let current = "key";
let engine; let kit; let view;
const pose = { yaw: 0, pitch: 0, zoom: 1, spinYaw: 0, spinPitch: 0 };
const intro = { t: 1 };
const work = Object.fromEntries(ORDER.map((id) => [id, { on: false, from: 0, to: 0, t: 1, dur: 1, count: 0 }]));
let dirty = true;

// ---- choosing a tool ------------------------------------------------------------------------
function select(id, focusStage = false) {
  if (!tools[id]) return;
  current = id;
  const tool = tools[id];
  $("codex-name").textContent = tool.name; $("codex-what").textContent = tool.what; $("codex-tie").textContent = tool.tie;
  actButton.textContent = tool.act; said.textContent = "";
  for (const [key, cell] of cells) cell.setAttribute("aria-pressed", String(key === id));
  $("codex-still").replaceChildren(cells.get(id).querySelector("svg").cloneNode(true));
  pose.yaw = 0; pose.pitch = 0; pose.zoom = 1; pose.spinYaw = 0; pose.spinPitch = 0; intro.t = still ? 1 : 0;
  drawWear();
  if (engine) engine.prepare(id).then(() => { dirty = true; view.wake(); });
  if (focusStage) stage.scrollIntoView({ block: "nearest", behavior: still ? "auto" : "smooth" });
}
$("codex-drawer").addEventListener("click", (event) => { const cell = event.target.closest(".codex-cell"); if (cell) select(cell.dataset.tool, true); });

// ---- the stage ------------------------------------------------------------------------------
function tick(dt) {
  let moving = false;
  if (intro.t < 1) { intro.t = Math.min(1, intro.t + dt / 0.9); moving = true; }
  if (Math.abs(pose.spinYaw) > 0.01 || Math.abs(pose.spinPitch) > 0.01) {
    pose.yaw += pose.spinYaw * dt; pose.pitch = clampPitch(pose.pitch + pose.spinPitch * dt);
    const slow = Math.exp(-3.2 * dt); pose.spinYaw *= slow; pose.spinPitch *= slow; moving = true;
  }
  for (const id of ORDER) {
    const w = work[id];
    if (w.t >= 1) continue;
    w.t = Math.min(1, w.t + dt / w.dur); engine.model(id).at = w.t >= 1 ? w.to : w.from + (w.to - w.from) * w.t; moving = true;
  }
  if (moving || dirty) paint();
  dirty = false;
  return moving;
}
const clampPitch = (p) => Math.max(-1.1, Math.min(1.2, p));
function paint() {
  const [w, h] = [Math.round(stage.clientWidth * engine.dpr), Math.round(stage.clientHeight * engine.dpr)];
  const [yaw, pitch, scale] = kit.REST[current]; const ease = 1 - (1 - intro.t) ** 3;
  const narrow = Math.min(1, w / h / 0.95);
  engine.draw(canvas, w, h, { items: [{ id: current, yaw: yaw + pose.yaw - (1 - ease) * 1.5, pitch: pitch + pose.pitch, scale: scale * narrow }], zoom: pose.zoom, floor: true });
}
const redraw = () => { dirty = true; view?.wake(); };
const zoomBy = (f) => { pose.zoom = Math.max(0.7, Math.min(2.6, pose.zoom * f)); redraw(); };
const turn = (yaw, pitch) => { pose.yaw += yaw; pose.pitch = clampPitch(pose.pitch + pitch); redraw(); };
const recentre = () => { Object.assign(pose, { yaw: 0, pitch: 0, zoom: 1, spinYaw: 0, spinPitch: 0 }); redraw(); };

const touches = new Map(); let travel = 0; let spread = 0; let lastMove = 0;
canvas.addEventListener("pointerdown", (event) => {
  if (event.button) return;
  canvas.setPointerCapture(event.pointerId); touches.set(event.pointerId, [event.clientX, event.clientY]);
  if (touches.size === 1) { travel = 0; pose.spinYaw = 0; pose.spinPitch = 0; }
  spread = 0;
});
canvas.addEventListener("pointermove", (event) => {
  const from = touches.get(event.pointerId); if (!from) return;
  const [dx, dy] = [event.clientX - from[0], event.clientY - from[1]];
  touches.set(event.pointerId, [event.clientX, event.clientY]); travel += Math.abs(dx) + Math.abs(dy);
  if (touches.size === 2) {
    const [a, b] = [...touches.values()]; const now = Math.hypot(a[0] - b[0], a[1] - b[1]);
    if (spread) zoomBy(now / spread); spread = now; return;
  }
  const dt = Math.max(8, event.timeStamp - lastMove); lastMove = event.timeStamp;
  if (!still) { pose.spinYaw = dx * 0.009 / dt * 1000 * 0.6; pose.spinPitch = dy * 0.007 / dt * 1000 * 0.6; }
  turn(dx * 0.009, dy * 0.007);
});
const release = (event) => {
  if (!touches.delete(event.pointerId)) return;
  if (event.type === "pointerup" && travel < 6 && !touches.size) { pose.spinYaw = 0; pose.spinPitch = 0; act(); } else if (event.timeStamp - lastMove > 60) { pose.spinYaw = 0; pose.spinPitch = 0; }
  view?.wake();
};
canvas.addEventListener("pointerup", release); canvas.addEventListener("pointercancel", release);
canvas.addEventListener("wheel", (event) => { if (!event.ctrlKey) return; event.preventDefault(); zoomBy(Math.exp(-event.deltaY * 0.01)); }, { passive: false });
canvas.addEventListener("keydown", (event) => {
  const move = { ArrowLeft: [-0.2, 0], ArrowRight: [0.2, 0], ArrowUp: [0, -0.16], ArrowDown: [0, 0.16] }[event.key];
  if (event.metaKey || event.ctrlKey || event.altKey) return;
  if (move) turn(...move); else if (event.key === "+" || event.key === "=") zoomBy(1.2); else if (event.key === "-") zoomBy(1 / 1.2);
  else if (event.key === "0") recentre(); else if (event.key === "Enter" || event.key === " ") act(); else return;
  event.preventDefault();
});
$("codex-in").addEventListener("click", () => zoomBy(1.25)); $("codex-out").addEventListener("click", () => zoomBy(1 / 1.25)); $("codex-reset").addEventListener("click", recentre);

// ---- working a tool -------------------------------------------------------------------------
const WIRING = "EKMFLGDQVZNTOWYHXUSPAIBRCJ";
const utf8 = (text) => new TextEncoder().encode(text).length;
function run(id, to, dur, from) {
  const w = work[id]; w.from = from ?? (engine ? engine.model(id).at : w.to); w.to = to; w.dur = dur; w.t = still ? 1 : 0;
  if (engine) { engine.model(id).at = still ? to : w.from; if (still) redraw(); else view.wake(); }
}
const setState = (id, state) => { work[id].state = state; if (engine) engine.model(id).state = state; };
const rolls = [];
let written = null;
let acting = false;

async function act() {
  if (acting) return;
  acting = true;
  const id = current; const w = work[id]; let values = {};
  try {
    if (id === "probe" || id === "lock" || id === "eprom" || id === "blocker" || id === "pouch") { w.on = !w.on; run(id, w.on ? 1 : 0, id === "lock" ? 1.1 : 0.7); }
    else if (id === "caliper") {
      const next = ORDER[w.count % ORDER.length]; w.count += 1;
      const n = utf8(tools[next].name); values = { name: tools[next].name, n }; run(id, Math.min(64, n), 0.6);
    } else if (id === "rotor") {
      w.count += 1; run(id, w.count, 0.35);
      const p = w.count % 26; const code = (WIRING.charCodeAt(p) - 65 - p + 26) % 26;
      values = { p: String.fromCharCode(65 + p), c: String.fromCharCode(65 + code) };
    } else if (id === "dice") {
      const seed = await fingerprint();
      if (rolls.seed !== seed) { rolls.length = 0; rolls.seed = seed; }
      const n = rolls.length + 1; const value = parseInt((await sha256(`${seed}:${n}`))[0], 16);
      setState(id, [rolls.length ? rolls[rolls.length - 1] : 11, value]); rolls.push(value); run(id, 1, 0.9, 0);
      values = { n, v: value.toString(16).toUpperCase(), b: value.toString(2).padStart(4, "0") };
    } else if (id === "core") {
      const hash = (await fingerprint()).slice(0, 16); const bytes = hash.match(/../g).map((h) => parseInt(h, 16));
      setState(id, [written, bytes]); written = bytes; run(id, 1, 1.3, 0); values = { h: hash };
    } else run(id, 1, id === "canary" ? 1.8 : 0.9, 0);
    said.textContent = w.on === false && (id in { probe: 1, lock: 1, eprom: 1, blocker: 1, pouch: 1 }) ? "" : fill(tools[id].out, values);
    if (id === "signet") openProof("bit", ui);
    if (id === "eprom" && w.on) openProof("page", ui);
    if (id === "dice" && rolls.length >= 3) openProof("dice", ui, { rolls: [...rolls], seed: rolls.seed });
  } catch (error) { said.textContent = fill(ui.failed, { reason: error.message }); } finally { acting = false; }
}
actButton.addEventListener("click", act);

// ---- charms ---------------------------------------------------------------------------------
function drawWear() {
  const { worn } = charms(); const on = worn.includes(current); const full = !on && worn.length >= MAX_WORN;
  wearButton.textContent = on ? ui.unwear : ui.wear; wearButton.setAttribute("aria-pressed", String(on));
  wearButton.setAttribute("aria-disabled", String(full));
}
wearButton.addEventListener("click", () => {
  const { worn } = charms();
  if (worn.includes(current)) update({ worn: worn.filter((id) => id !== current) });
  else if (worn.length >= MAX_WORN) said.textContent = ui.full;
  else update({ worn: [...worn, current] });
});
const button = (label, text, fn) => { const b = document.createElement("button"); b.type = "button"; b.className = "codex-link"; b.setAttribute("aria-label", label); b.title = label; b.textContent = text; b.addEventListener("click", fn); return b; };
let before = null;
async function drawBelt() {
  const { worn } = charms(); drawWear();
  for (const [id, cell] of cells) cell.toggleAttribute("data-worn", worn.includes(id));
  $("codex-worn-none").hidden = worn.length > 0; $("codex-finger").hidden = worn.length === 0;
  $("codex-worn").replaceChildren(...worn.map((id, i) => {
    const li = document.createElement("li"); const { name } = tools[id];
    const open = button(name, name, () => select(id, true)); open.removeAttribute("title"); open.classList.add("codex-worn-name");
    li.append(open);
    if (i) li.append(button(fill(ui.earlier, { name }), "←", () => { const next = [...worn]; next.splice(i - 1, 2, worn[i], worn[i - 1]); update({ worn: next }); }));
    li.append(button(fill(ui.off, { name }), "×", () => update({ worn: worn.filter((x) => x !== id) })));
    return li;
  }));
  if (!worn.length) { before = null; return; }
  const now = { text: charmText(worn), hash: await fingerprint(worn), set: [...worn].sort().join() };
  $("codex-hash").textContent = now.hash; $("codex-cmd").textContent = `printf '%s' '${now.text}' | shasum -a 256`;
  if (before && before.set === now.set && before.text !== now.text) openProof("order", ui, { before, now });
  before = now;
}
onCharms(drawBelt); drawBelt();

// ---- hidden checks --------------------------------------------------------------------------
onFound((found) => {
  $("codex-found").textContent = fill(ui.found, { n: found.size });
  for (const li of $("codex-clues").querySelectorAll("[data-clue]")) li.toggleAttribute("data-done", found.has(li.dataset.clue));
});
startKeys(() => openProof("ritual", ui));
$("codex-ritual-run").addEventListener("click", () => openProof("ritual", ui));

// ---- scanned surfaces -----------------------------------------------------------------------
function swatches() {
  for (const box of document.querySelectorAll("#codex-swatches canvas")) {
    const bmp = engine.bitmaps.get(box.dataset.slot); if (!bmp || box.dataset.done) continue;
    const s = bmp.width / 3; box.getContext("2d").drawImage(bmp, bmp.width / 3, bmp.height / 3, s, s, 0, 0, box.width, box.height); box.dataset.done = "1";
  }
}
async function scans(byHand) {
  scanButton.disabled = true;
  try {
    await engine.loadScans(["steel", "brass", "enamel", "leather"], (n, t) => { scanText.textContent = fill(ui.loadingScans, { n, t }); swatches(); dirty = true; });
    scanText.textContent = ui.scansOn; scanButton.hidden = true; dirty = true; if (byHand) update({ scans: true });
    await thumbnails();
  } catch {
    scanText.textContent = ui.scansFail; scanButton.textContent = ui.retry; scanButton.hidden = false;
  } finally { scanButton.disabled = false; }
}
scanButton.addEventListener("click", () => scans(true));

async function thumbnails() {
  for (const [id, cell] of cells) {
    await engine.prepare(id); await kit.frame();
    const box = cell.querySelector(".codex-thumb"); let c = box.querySelector("canvas");
    if (!c) { c = document.createElement("canvas"); c.setAttribute("aria-hidden", "true"); }
    const [w, h] = [box.clientWidth, box.clientHeight]; const [yaw, pitch, scale] = kit.REST[id];
    if (engine.draw(c, Math.round(w * engine.dpr), Math.round(h * engine.dpr), { items: [{ id, yaw, pitch, scale: scale * Math.min(1, w / h) }], floor: true, distance: 7.6 })) { box.append(c); box.dataset.ready = ""; }
  }
  redraw();
}

async function start() {
  try {
    kit = await import("./charm-engine.js");
    await kit.idle();
    engine = await kit.getEngine();
  } catch { engine = null; }
  if (!engine) { stage.dataset.state = "still"; load.hidden = true; $("codex-hint").textContent = ui.still; $("codex-zoom").hidden = true; canvas.hidden = true; scanText.textContent = ""; return; }
  view = engine.view(tick);
  for (const id of ORDER) if (work[id].state) engine.model(id).state = work[id].state;
  for (const id of ORDER) if (work[id].to) engine.model(id).at = work[id].to;
  await engine.prepare(current); paint(); view.wake();
  stage.dataset.state = "ready"; setTimeout(() => { load.hidden = true; }, still ? 0 : 320);
  new ResizeObserver(redraw).observe(stage);
  await thumbnails();
  const { pbrMode, autoLoads } = await import("./pbr-policy.js");
  const mode = await pbrMode();
  if (mode === "off") scanText.textContent = ui.scansBlocked;
  else if (autoLoads(mode) || charms().scans) await scans(false);
  else scanButton.hidden = false;
}

// The first paint and the workbench come first: nothing here loads until the page has finished and the section is near.
const near = new IntersectionObserver((entries) => {
  if (!entries.some((e) => e.isIntersecting)) return;
  near.disconnect();
  if (document.readyState === "complete") start(); else window.addEventListener("load", start, { once: true });
}, { rootMargin: "900px 0px" });
near.observe(stage);
