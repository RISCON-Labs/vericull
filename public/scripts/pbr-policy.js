// Decides whether the scanned textures may load on their own. The first frame never waits for this.
import { PBR_BYTES } from "./charm-assets.js";

const FLAGS_URL = "https://azmile.risconlabs.com/public/pbr-flags.json";
export const PBR_MB = (PBR_BYTES / 1024 / 1024).toFixed(1);

export async function fetchAzmilePbrMode(slug, timeoutMs = 1500) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(FLAGS_URL, { method: "GET", mode: "cors", credentials: "omit", headers: { accept: "application/json" }, signal: ctrl.signal });
    if (!res.ok) return "auto";
    const data = await res.json();
    const mode = data?.sites?.[slug] ?? data?.aliases?.[slug];
    return mode === "on" || mode === "off" ? mode : "auto";
  } catch {
    return "auto";
  } finally {
    clearTimeout(timer);
  }
}

// iPadOS reports a Mac, so touch points decide it.
export const isMobile = (nav = navigator) => /Android|iPhone|iPad|iPod|Mobile/i.test(nav.userAgent) || (nav.platform === "MacIntel" && nav.maxTouchPoints > 1);

// "auto" loads by itself on a desktop, and on a phone only over Wi-Fi or Ethernet without data saving.
// A phone that does not name its connection (every iPhone) waits for the button.
export function autoLoads(mode, nav = navigator) {
  if (mode === "off") return false;
  if (mode === "on") return true;
  const net = nav.connection;
  if (!isMobile(nav)) return net?.saveData !== true;
  return (net?.type === "wifi" || net?.type === "ethernet") && net.saveData !== true;
}

let decided;
export const pbrMode = () => (decided ??= fetchAzmilePbrMode("vericull", 1500));
