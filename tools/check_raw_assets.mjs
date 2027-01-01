#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// Nothing under public/ may be a raw asset: scans, HDR panoramas, meshes and their archives stay in assets-raw/.
// Release downloads (.tar.gz) are the site's own packages and are checked by tools/check_site.mjs.
// The scanned maps that do ship must match the size and SHA-256 written in public/pbr/manifest.json.
// usage: node tools/check_raw_assets.mjs
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pub = join(root, "public");
const RAW = /\.(png|jpe?g|tiff?|exr|hdr|fbx|obj|glb|gltf|blend|usdc?|usdz|uasset|umap|psd|zip|7z|rar)$/i;
// The Vericull Domain engine ships two archives that its page unpacks in the browser.
const SHIPPED = new Set(["domainre/engine/engine.zip", "domainre/engine/pyodide/314.0.7/python_stdlib.zip"]);

const files = readdirSync(pub, { recursive: true }).map(String).filter((f) => statSync(join(pub, f)).isFile());
const errors = files.filter((f) => RAW.test(f) && !SHIPPED.has(f)).map((f) => `raw asset in public/: ${f}`);

const manifest = JSON.parse(readFileSync(join(pub, "pbr/manifest.json"), "utf8"));
const listed = new Map();
const walk = (node) => { if (!node || typeof node !== "object") return; if (typeof node.path === "string" && node.sha256) listed.set(node.path, node); Object.values(node).forEach(walk); };
walk(manifest);
for (const [path, entry] of listed) {
  if (!path.startsWith("/pbr/")) continue;
  let data; try { data = readFileSync(join(pub, path)); } catch { errors.push(`listed but missing: ${path}`); continue; }
  if (createHash("sha256").update(data).digest("hex") !== entry.sha256) errors.push(`SHA-256 differs from the manifest: ${path}`);
  if (entry.bytes !== undefined && entry.bytes !== data.length) errors.push(`size differs from the manifest: ${path}`);
}
const maps = files.filter((f) => f.startsWith("pbr/") && f !== "pbr/manifest.json");
for (const f of maps) if (!listed.has(`/${f}`)) errors.push(`not in the manifest: ${relative(root, join(pub, f))}`);

if (errors.length) { console.error(errors.join("\n")); process.exit(1); }
console.log(`OK  ${files.length} files under public/, no raw assets, ${maps.length} scanned maps match pbr/manifest.json`);
