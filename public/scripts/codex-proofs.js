// The five hidden checks. Every value shown is computed here, in the reader's browser, when it is asked for.
import { sha256 } from "./charm-store.js";

const $ = (id) => document.getElementById(id);
const fill = (text, values) => text.replace(/\{(\w+)\}/g, (all, key) => (key in values ? values[key] : all));
const encoder = new TextEncoder();
const found = new Set();
let report = () => {};
export function onFound(fn) { report = fn; }

let ui; let turn = 0; let opener = null;
const panel = $("codex-proof"); const form = $("codex-proof-form"); const rows = $("codex-rows");
function put(list) {
  rows.replaceChildren(...list.flatMap(([label, value, tone]) => {
    const dt = document.createElement("dt"); dt.textContent = label;
    const dd = document.createElement("dd"); dd.textContent = value; if (tone) dd.dataset.tone = tone;
    return [dt, dd];
  }));
}
const button = (text, primary, fn) => { const b = document.createElement("button"); b.type = "button"; b.className = `btn ${primary ? "btn-primary" : "btn-secondary"} btn-compact`; b.textContent = text; b.addEventListener("click", fn); return b; };
function number(label, max, value) {
  const wrap = document.createElement("label"); wrap.textContent = label;
  const input = document.createElement("input"); input.type = "number"; input.min = 0; input.max = max; input.step = 1; input.value = value; input.inputMode = "numeric"; wrap.append(input);
  return { wrap, input, read: () => Math.max(0, Math.min(max, Math.floor(Number(input.value) || 0))) };
}
const hex2 = (n) => n.toString(16).padStart(2, "0");
const shell = (text) => `printf '%s' '${text}' | shasum -a 256`;
const checked = () => window.dispatchEvent(new CustomEvent("vericull:checked"));

// The reference cases, the verifier and the release key the page was built with.
let shelf;
const reference = () => (shelf ??= (async () => {
  const [core, res] = await Promise.all([import("./verifier-core.js"), fetch("/data/forensic-dossiers.json")]);
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return { core, doc: await res.json(), key: JSON.parse($("vc-trust").textContent).pubKeyHex };
})().catch((error) => { shelf = null; throw error; }));

const PROOFS = {
  async bit(alive) {
    const { core, doc, key } = await reference(); if (!alive()) return;
    const record = doc.dossiers[0]; const original = encoder.encode(core.buildCanonicalRecordString(record, null)); const max = original.length * 8 - 1;
    const baseHash = await sha256(original); const canSign = await core.verifyEd25519Hex(key, original, record.ed25519_signature_hex);
    const pick = number(fill(ui.bitLabel, { max }), max, 1000);
    const show = async (bit) => {
      const bytes = original.slice(); let change = ui.bitSame; let at = 0;
      if (bit !== null) { at = bit >> 3; bytes[at] ^= 128 >> (bit & 7); change = fill(ui.bitByte, { i: at, a: `0x${hex2(original[at])}`, b: `0x${hex2(bytes[at])}` }); }
      const hash = await sha256(bytes); const good = await core.verifyEd25519Hex(key, bytes, record.ed25519_signature_hex);
      if (!alive()) return;
      let diff = 0; for (let i = 0; i < 64; i += 1) for (let x = parseInt(hash[i], 16) ^ parseInt(baseHash[i], 16); x; x &= x - 1) diff += 1;
      const from = Math.max(0, at - 40); const text = new TextDecoder().decode(bytes.slice(from, from + 120)).replace(/[\u0000-\u001f\u007f]/g, "·");
      put([[ui.rowText, `${from ? "…" : ""}${text}…`], [ui.rowChange, change], ["SHA-256", hash, bit === null ? "good" : "bad"], ...(bit === null ? [] : [["Δ", fill(ui.bitDiff, { n: diff })]]), ["Ed25519", canSign ? (good ? ui.sigOk : ui.sigBad) : ui.sigNone, canSign ? (good ? "good" : "bad") : ""]]);
      if (bit !== null) { find("bit"); checked(); }
    };
    form.append(pick.wrap, button(ui.flip, true, () => { const bit = pick.read(); pick.input.value = bit; show(bit); }), button(ui.restore, false, () => show(null)));
    await show(null);
  },

  async page(alive) {
    const get = async () => { const res = await fetch(location.pathname, { cache: "no-store" }); if (!res.ok) throw new Error(`HTTP ${res.status}`); return new Uint8Array(await res.arrayBuffer()); };
    const [a, b] = [await get(), await get()]; const [ha, hb] = [await sha256(a), await sha256(b)]; if (!alive()) return;
    let split = a.findIndex((v, i) => v !== b[i]); if (split < 0 && a.length !== b.length) split = Math.min(a.length, b.length);
    const pick = number(fill(ui.pageOffset, { max: a.length - 1 }), a.length - 1, 0);
    const dump = () => {
      const from = pick.read() & ~7; const lines = [];
      for (let o = from; o < Math.min(a.length, from + 64); o += 8) { const part = [...a.slice(o, o + 8)]; lines.push(`${o.toString(16).padStart(6, "0")}  ${part.map(hex2).join(" ").padEnd(23)}  ${part.map((v) => (v > 31 && v < 127 ? String.fromCharCode(v) : ".")).join("")}`); }
      put([["SHA-256 · 1", ha], ["SHA-256 · 2", hb], ["=", split < 0 ? fill(ui.pageSame, { n: a.length }) : fill(ui.pageDiff, { i: split }), split < 0 ? "good" : "bad"], ["HEX", lines.join("\n"), "dump"]]);
    };
    pick.input.addEventListener("input", dump); form.append(pick.wrap); dump(); find("page"); checked();
  },

  async order(alive, { before, now }) {
    put([[ui.before, before.text], ["SHA-256", before.hash], [ui.after, now.text], ["SHA-256", now.hash], ["$", shell(now.text)]]);
    if (alive()) { find("order"); checked(); }
  },

  async dice(alive, { rolls, seed }) {
    const again = []; for (let n = 1; n <= rolls.length; n += 1) again.push(parseInt((await sha256(`${seed}:${n}`))[0], 16));
    if (!alive()) return;
    const face = (list) => list.map((v) => v.toString(16).toUpperCase()).join(" "); const same = again.every((v, i) => v === rolls[i]);
    put([[ui.diceRolls, face(rolls)], [ui.diceReplay, face(again)], ["=", same ? fill(ui.diceSame, { n: rolls.length }) : ui.ritualDiff, same ? "good" : "bad"], ["$", shell(`${seed}:${rolls.length}`)]]);
    find("dice"); checked();
  },

  async ritual(alive) {
    const { core, doc, key } = await reference(); const lines = []; const digests = []; let all = true;
    for (let r = 1; r <= 3; r += 1) {
      const t0 = performance.now(); const seals = []; let k = 0;
      for (const record of doc.dossiers) {
        const v = await core.verifySingleDossierWeb(structuredClone(record), doc.router_model, doc.pattern_catalog, key);
        if (v.intact) k += 1; seals.push(`${v.adjudication?.provenanceSealHash}:${v.computedRecordSha256}`);
      }
      const digest = await sha256(seals.join("\n")); digests.push(digest); all &&= k === doc.dossiers.length;
      if (!alive()) return;
      lines.push([fill(ui.ritualRow, { r }), fill(ui.ritualOk, { k, ms: (performance.now() - t0).toFixed(1), d: `${digest.slice(0, 16)}…` }), k === doc.dossiers.length ? "good" : "bad"]); put(lines);
      await new Promise((resolve) => { requestAnimationFrame(resolve); setTimeout(resolve, 100); });
    }
    if (!alive()) return;
    const same = all && digests.every((d) => d === digests[0]);
    put([...lines, ["=", same ? ui.ritualSame : ui.ritualDiff, same ? "good" : "bad"], ["SHA-256", digests[0]]]);
    find("ritual"); checked();
  },
};
const COPY = { bit: ["bitTitle", "bitNote"], page: ["pageTitle", "pageNote"], order: ["orderTitle", "orderNote"], dice: ["diceTitle", "diceNote"], ritual: ["ritualTitle", "ritualNote"] };
function find(name) { if (found.has(name)) return; found.add(name); report(found); }

export async function openProof(name, words, data) {
  ui = words; const mine = turn += 1; const alive = () => mine === turn;
  if (panel.hidden) opener = document.activeElement;
  $("codex-proof-title").textContent = ui[COPY[name][0]]; $("codex-proof-note").textContent = ui[COPY[name][1]];
  form.replaceChildren(); rows.replaceChildren(); panel.hidden = false;
  if (name === "ritual") { panel.focus({ preventScroll: true }); panel.scrollIntoView({ block: "nearest" }); }
  try { await PROOFS[name](alive, data); } catch (error) { if (alive()) put([["!", fill(ui.failed, { reason: error.message }), "bad"]]); }
}
$("codex-proof-close").addEventListener("click", () => { turn += 1; panel.hidden = true; if (opener?.isConnected && opener !== document.body) opener.focus({ preventScroll: true }); else $("codex-act").focus({ preventScroll: true }); });

// event.code names the key itself, so the word also works while a Korean input source is on.
export function startKeys(run) {
  const word = "verify"; let at = 0;
  document.addEventListener("keydown", (event) => {
    if (event.metaKey || event.ctrlKey || event.altKey || event.target.closest?.("input,textarea,select,[contenteditable]")) { at = 0; return; }
    const letter = event.code.startsWith("Key") ? event.code.slice(3).toLowerCase() : "";
    at = letter === word[at] ? at + 1 : letter === word[0] ? 1 : 0;
    if (at === word.length) { at = 0; run(); }
  });
}
