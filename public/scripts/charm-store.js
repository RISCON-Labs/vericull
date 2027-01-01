// What the reader wears, kept in this browser under one key and shared by the codex and the dock.
import { ORDER, MAX_WORN } from "./charm-data.js";

const KEY = "vericull.charms.v1";
const listeners = new Set();

function clean(raw) {
  const worn = Array.isArray(raw?.worn) ? [...new Set(raw.worn)].filter((id) => ORDER.includes(id)).slice(0, MAX_WORN) : [];
  const flag = (v) => (typeof v === "boolean" ? v : null);
  return { worn, wide: flag(raw?.wide), narrow: flag(raw?.narrow), scans: raw?.scans === true };
}
function load() { try { return clean(JSON.parse(localStorage.getItem(KEY))); } catch { return clean(null); } }

let state = load();
const tell = () => { for (const fn of listeners) fn(state); };

export const charms = () => state;
export function update(patch) {
  state = clean({ ...state, ...patch });
  try { localStorage.setItem(KEY, JSON.stringify(state)); } catch { /* a private window keeps it for this page only */ }
  tell();
}
export function onCharms(fn) { listeners.add(fn); }
// Another tab of the site changed them, or this page came back from the back-forward cache.
window.addEventListener("storage", (event) => { if (event.key === KEY || event.key === null) { state = load(); tell(); } });
window.addEventListener("pageshow", (event) => { if (event.persisted) { state = load(); tell(); } });

const encoder = new TextEncoder();
export async function sha256(input) {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))].map((b) => b.toString(16).padStart(2, "0")).join("");
}
export const charmText = (worn = state.worn) => `vericull-charms:v1:${worn.join(",")}`;
export const fingerprint = (worn = state.worn) => sha256(charmText(worn));
