// The charms a reader wears, hanging beside the page on every page of the site.
// Beside a wide page they hang in the margin. On a narrower one they fold into a tab in the gutter, which
// moves away from text and controls, and nothing 3D is loaded until the tab is opened.
import { NAMES, ICONS, DOCK } from "./charm-data.js";
import { charms, update, onCharms } from "./charm-store.js";

const lang = document.documentElement.lang === "ko" ? "ko" : "en";
const say = DOCK[lang];
const home = lang === "ko" ? "/ko/#codex" : "/#codex";
const wide = matchMedia("(min-width: 1400px) and (min-height: 560px)");
const still = matchMedia("(prefers-reduced-motion: reduce)");
const SVG = "http://www.w3.org/2000/svg";
const CONTROLS = "a,button,input,select,textarea,summary,label,video,iframe,[tabindex],[role=button]";

const el = (tag, cls, attrs = {}) => { const n = document.createElement(tag); if (cls) n.className = cls; for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); return n; };
function icon(id) {
  const svg = document.createElementNS(SVG, "svg"); svg.setAttribute("viewBox", "0 0 48 48"); svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(SVG, "path"); path.setAttribute("d", ICONS[id]); svg.append(path);
  return svg;
}

const dock = el("aside", "charm-dock", { "aria-label": say.dock });
const list = el("ul", "charm-dock-list", { id: "charm-dock-list" });
const toggle = el("button", "charm-dock-toggle", { type: "button", "aria-controls": "charm-dock-list" });
dock.append(list, toggle);

let cells = [];
const isOpen = () => (wide.matches ? charms().wide ?? true : charms().narrow ?? false);

// ---- where it may sit ----------------------------------------------------------------------
const range = document.createRange();
const edge = () => document.documentElement.clientWidth; // without the scroll bar
function hits(box) {
  let found = 0; const seen = new Set();
  for (let i = 0; i <= 2; i += 1) for (let j = 0; j <= 4; j += 1) {
    const [x, y] = [Math.min(edge() - 1, box.x + 1 + (box.w - 2) * i / 2), box.y + 1 + (box.h - 2) * j / 4];
    for (const node of document.elementsFromPoint(x, y)) {
      if (seen.has(node) || dock.contains(node)) continue;
      seen.add(node);
      if (node.matches(CONTROLS) && node !== document.body && node.id !== "main-content") { found += 3; continue; }
      for (const child of node.childNodes) {
        if (child.nodeType !== 3 || !child.data.trim()) continue;
        range.selectNodeContents(child);
        for (const r of range.getClientRects()) if (r.left < box.x + box.w && r.right > box.x && r.top < box.y + box.h && r.bottom > box.y) { found += 1; break; }
      }
    }
  }
  return found;
}
// The folded tab takes the lowest free place on the right edge. The open rail steps out when a page is wider than its margin allows.
function place() {
  if (dock.hidden) return;
  if (dock.dataset.mode === "tab") {
    let best = null;
    for (let bottom = 20; bottom < innerHeight * 0.7; bottom += 34) {
      const n = hits({ x: edge() - 44, y: innerHeight - bottom - 44, w: 44, h: 44 });
      if (!best || n < best.n) best = { bottom, n };
      if (!n) break;
    }
    dock.style.setProperty("--dock-bottom", `${best.bottom}px`);
    // Nowhere is free: the target shrinks to the gutter itself, which holds nothing.
    dock.toggleAttribute("data-slim", best.n > 2);
  } else if (dock.dataset.mode === "rail") {
    const r = dock.getBoundingClientRect(); let n = 0;
    for (let y = r.top; y < r.bottom - 20; y += 66) n += hits({ x: edge() - r.width, y, w: r.width, h: Math.min(66, r.bottom - y) });
    dock.toggleAttribute("data-aside", n > 0);
  }
}
let placing = 0;
const placeSoon = () => { clearTimeout(placing); placing = setTimeout(place, 140); };

// ---- swinging ------------------------------------------------------------------------------
let engine; let view; let starting = false;
function push(force) { if (still.matches) return; cells.forEach((c, i) => { c.speed += force * (1 + (i % 2) * 0.35) * (i % 3 === 1 ? -1 : 1); }); view?.wake(); }
function nudge(cell) { if (still.matches) { return; } cell.speed += 0.8; cell.turn = 1; view?.wake(); }

function paint(cell) {
  const [w, h] = [cell.link.clientWidth, cell.link.clientHeight];
  if (!w || !h) return;
  const [yaw, , scale] = engine.rest[cell.id];
  const ok = engine.draw(cell.canvas, Math.round(w * engine.dpr), Math.round(h * engine.dpr), {
    items: [{ id: cell.id, yaw: yaw + cell.spin, roll: cell.angle, scale }], floor: false, hang: true, distance: 9.4,
  });
  if (ok) cell.link.dataset.ready = "";
}
function tick(dt) {
  let moving = false;
  for (const c of cells) {
    c.speed += (-26 * Math.sin(c.angle) - 3.4 * c.speed) * dt;
    c.speed = Math.max(-1, Math.min(1, c.speed)); c.angle = Math.max(-0.2, Math.min(0.2, c.angle + c.speed * dt));
    if (c.turn > 0) { c.turn = Math.max(0, c.turn - dt / 1.1); c.spin = (1 - (1 - c.turn) ** 3) * Math.PI * 2; if (!c.turn) c.spin = 0; }
    if (Math.abs(c.speed) > 0.02 || Math.abs(c.angle) > 0.004 || c.turn > 0) moving = true; else { c.speed = 0; c.angle = 0; }
    paint(c);
  }
  return moving;
}

async function start() {
  if (starting || engine || !cells.length || dock.dataset.mode === "tab") return;
  starting = true;
  if (document.readyState !== "complete") await new Promise((r) => window.addEventListener("load", r, { once: true }));
  try {
    const m = await import("./charm-engine.js");
    await m.idle();
    const e = await m.getEngine();
    if (!e) return;
    e.rest = m.REST; engine = e; view = e.view(tick);
    for (const c of cells) { await e.prepare(c.id); await m.frame(); paint(c); }
    view.wake();
    const { pbrMode, autoLoads } = await import("./pbr-policy.js");
    const mode = await pbrMode();
    // A phone that fetched the scans once by hand has them in its cache.
    if (autoLoads(mode) || (mode !== "off" && charms().scans)) await e.loadScans([...new Set(cells.flatMap((c) => m.SLOTS[c.id]))]);
  } catch { /* the drawings stay */ } finally { starting = false; }
}

// ---- drawing the list ----------------------------------------------------------------------
let shown = "";
function render() {
  const { worn } = charms(); const open = isOpen();
  dock.dataset.mode = !open ? "tab" : wide.matches ? "rail" : "tray";
  document.documentElement.toggleAttribute("data-charm-tray", dock.dataset.mode === "tray" && worn.length > 0);
  dock.hidden = worn.length === 0;
  list.hidden = !open;
  toggle.setAttribute("aria-expanded", String(open));
  toggle.setAttribute("aria-label", open ? say.dockClose : say.dockOpen.replace("{n}", worn.length));
  toggle.title = toggle.getAttribute("aria-label");
  toggle.replaceChildren();
  if (!open && worn.length) { toggle.append(icon(worn[0])); const n = el("span"); n.textContent = worn.length; toggle.append(n); }
  else { const x = document.createElementNS(SVG, "svg"); x.setAttribute("viewBox", "0 0 16 16"); x.setAttribute("aria-hidden", "true"); const p = document.createElementNS(SVG, "path"); p.setAttribute("d", wide.matches ? "M6 3l5 5-5 5" : "M3 6l5 5 5-5"); x.append(p); toggle.append(x); }
  if (shown !== worn.join()) {
    shown = worn.join();
    const old = new Map(cells.map((c) => [c.id, c]));
    cells = worn.map((id) => {
      if (old.has(id)) return old.get(id);
      const link = el("a", "charm", { href: home, "aria-label": say.dockGo.replace("{name}", NAMES[lang][id]), title: NAMES[lang][id] });
      const canvas = el("canvas", "", { "aria-hidden": "true" });
      link.append(icon(id), canvas);
      const cell = { id, link, canvas, angle: 0, speed: still.matches ? 0 : 0.8, spin: 0, turn: 0 };
      link.addEventListener("pointerenter", () => nudge(cell));
      return cell;
    });
    list.replaceChildren(...cells.map((c) => { const li = el("li"); li.append(c.link); return li; }));
  }
  start(); view?.wake(); placeSoon();
}

toggle.addEventListener("click", () => { update(wide.matches ? { wide: !isOpen() } : { narrow: !isOpen() }); });
wide.addEventListener("change", render);
onCharms(render);
document.body.append(dock);
render();

let lastY = scrollY;
window.addEventListener("scroll", () => { const d = scrollY - lastY; lastY = scrollY; if (engine && dock.dataset.mode !== "tab") push(Math.max(-0.5, Math.min(0.5, d * 0.006))); placeSoon(); }, { passive: true });
window.addEventListener("resize", () => { placeSoon(); view?.wake(); });
window.addEventListener("load", placeSoon);
document.fonts?.ready.then(placeSoon);
new ResizeObserver(placeSoon).observe(document.body); // a page that fills itself in after loading
// A light breeze from a pointer that passes close by.
let lastX = 0;
window.addEventListener("pointermove", (event) => {
  const d = event.clientX - lastX; lastX = event.clientX;
  if (engine && dock.dataset.mode === "rail" && innerWidth - event.clientX < 220) push(Math.max(-0.12, Math.min(0.12, d * 0.003)));
}, { passive: true });
// A finished check on the page makes the charms turn once.
const cheer = () => { if (engine && dock.dataset.mode !== "tab") cells.forEach((c, i) => setTimeout(() => nudge(c), i * 90)); };
window.addEventListener("vericull:checked", cheer);
let quiet = 0;
for (const id of ["wb-seal-callout", "wb-bundle-status"]) {
  const box = document.getElementById(id);
  if (box) new MutationObserver(() => { clearTimeout(quiet); quiet = setTimeout(cheer, 250); }).observe(box, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["class", "data-state"] });
}
