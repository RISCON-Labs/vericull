// SPDX-License-Identifier: MIT OR Apache-2.0
// Turns raw PBR scans into the files the site serves.
//
//   node tools/build_pbr.mjs            build public/pbr/ from assets-raw/
//   node tools/build_pbr.mjs --fetch    first download the CC0 sources that are missing
//
// Input, first match wins for each slot (steel, brass, enamel, leather) and for the light (hdri):
//   assets-raw/fab/<slot>/   Fab or Megascans set: *_BaseColor, *_Normal, *_Roughness, *_AO, *_Metalness (png, jpg, tif, exr)
//   assets-raw/fab/hdri/     one .hdr or .exr panorama
//   assets-raw/cc0/...       the CC0 sources listed in tools/pbr/sources.json
//
// Output: public/pbr/<slot>-<channel>.<hash>.webp at 1024 px, public/pbr/light.<hash>.webp, public/pbr/manifest.json
// and public/scripts/charm-assets.js. Needs `magick` (ImageMagick 7) and `cwebp` (libwebp) on PATH.
import { execFile, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const SITE = fileURLToPath(new URL("../", import.meta.url));
const RAW = join(SITE, "assets-raw");
const OUT = join(SITE, "public/pbr");
const SOURCES = JSON.parse(readFileSync(join(SITE, "tools/pbr/sources.json"), "utf8"));
const CHANNELS = ["albedo", "normal", "roughness", "metalness", "ao"];
const SIZE = 1024;
const LIGHT = [512, 256];
// The light is stored as 8-bit log2(1 + gain * x) / stops, so that it survives an ordinary lossless WebP
// with even steps from the dark floor to the lamps.
const LIGHT_STOPS = 18;
const LIGHT_GAIN = 64;
const QUALITY = { albedo: 82, normal: 88, roughness: 78, metalness: 74, ao: 74 };
const FAB_SUFFIX = {
  albedo: /_(basecolor|albedo|diffuse|color)\./i,
  normal: /_normal(gl)?\./i,
  roughness: /_roughness\./i,
  metalness: /_(metalness|metallic)\./i,
  ao: /_(ao|ambientocclusion|occlusion)\./i,
};

const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const shaFile = (path) => sha256(readFileSync(path));
const run = (cmd, args) => execFileSync(cmd, args, { stdio: ["ignore", "pipe", "pipe"], maxBuffer: 256 * 1024 * 1024 });
const start = promisify(execFile);
const list = (dir) => (existsSync(dir) ? readdirSync(dir).filter((n) => !n.startsWith(".")) : []);

async function download(url, path) {
  if (existsSync(path)) return;
  const res = await fetch(url, { headers: { "user-agent": "asset-build-script/1.0" } });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  writeFileSync(path, Buffer.from(await res.arrayBuffer()));
  console.log(`fetched ${basename(path)}`);
}

async function fetchSources() {
  const jobs = [];
  for (const [slot, source] of Object.entries(SOURCES.slots)) {
    const dir = join(RAW, "cc0", slot);
    mkdirSync(dir, { recursive: true });
    if (source.archive) {
      const members = Object.values(source.maps).map((m) => m.member);
      if (members.every((m) => existsSync(join(dir, m)))) continue;
      jobs.push((async () => {
        const zip = join(dir, source.archive.file);
        await download(source.archive.url, zip);
        run("unzip", ["-qo", zip, ...members, "-d", dir]);
      })());
    } else {
      for (const map of Object.values(source.maps)) jobs.push(download(map.url, join(dir, basename(map.url))));
    }
  }
  mkdirSync(join(RAW, "cc0/hdri"), { recursive: true });
  jobs.push(download(SOURCES.hdri.url, join(RAW, "cc0/hdri", basename(SOURCES.hdri.url))));
  await Promise.all(jobs);
}

function resolveSlot(slot) {
  const fabDir = join(RAW, "fab", slot);
  const fab = list(fabDir);
  if (fab.length) {
    const maps = {};
    for (const channel of CHANNELS) {
      const name = fab.find((n) => FAB_SUFFIX[channel].test(n));
      if (name) maps[channel] = { path: join(fabDir, name), file: name };
    }
    if (!maps.albedo || !maps.normal || !maps.roughness) throw new Error(`assets-raw/fab/${slot}/ needs at least _BaseColor, _Normal and _Roughness`);
    return { origin: "fab", source: { publisher: "Fab / Quixel Megascans", license: "Fab Standard License", license_url: "https://www.fab.com/eula", title: slot }, maps };
  }
  const source = SOURCES.slots[slot];
  const dir = join(RAW, "cc0", slot);
  const maps = {};
  for (const channel of CHANNELS) {
    const spec = source.maps[channel];
    const file = spec.member || basename(spec.url);
    const path = join(dir, file);
    if (!existsSync(path)) throw new Error(`${path} is missing. Run: node tools/build_pbr.mjs --fetch`);
    maps[channel] = { path, file, ...spec };
  }
  return { origin: "cc0", source, maps };
}

async function convertMap(channel, map, crop, tmp) {
  const png = join(tmp, `${channel}.png`);
  if (!map) {
    // A missing optional map becomes its neutral value: no occlusion, not a metal.
    await start("magick", ["-size", `${SIZE}x${SIZE}`, channel === "ao" ? "xc:white" : "xc:black", "-depth", "8", png]);
  } else {
    const [w, h] = (await start("magick", ["identify", "-format", "%w %h", map.path])).stdout.split(" ").map(Number);
    const args = [map.path];
    if (crop) args.push("-crop", `${Math.round(crop.size * w)}x${Math.round(crop.size * w)}+${Math.round(crop.x * w)}+${Math.round(crop.y * h)}`, "+repage");
    if (map.channel) args.push("-channel", map.channel, "-separate", "+channel");
    if (channel !== "albedo" && channel !== "normal") args.push("-colorspace", "Gray");
    args.push("-filter", "Lanczos", "-resize", `${SIZE}x${SIZE}!`);
    if (map.derive === "cavity") {
      // Height minus its own blur: hollows go dark, the flat field stays white.
      args.push("(", "+clone", "-blur", "0x14", ")", "-compose", "Mathematics", "-define", "compose:args=0,-1.6,1.6,0.92", "-composite", "-clamp");
    }
    args.push("-alpha", "off", "-strip", "-depth", "8", channel === "albedo" || channel === "normal" ? `PNG24:${png}` : png);
    await start("magick", args);
  }
  const webp = join(tmp, `${channel}.webp`);
  await start("cwebp", ["-quiet", "-q", String(QUALITY[channel]), "-m", "6", "-sharp_yuv", "-metadata", "none", png, "-o", webp]);
  const mean = (await start("magick", [png, "-resize", "1x1!", "-depth", "8", "-format", "%[fx:round(255*p{0,0}.r)] %[fx:round(255*p{0,0}.g)] %[fx:round(255*p{0,0}.b)]", "info:"])).stdout.trim().split(" ").map(Number);
  return { data: readFileSync(webp), mean };
}

function readHdr(path) {
  const buf = readFileSync(path);
  let pos = 0;
  const line = () => { const end = buf.indexOf(10, pos); const s = buf.toString("latin1", pos, end); pos = end + 1; return s; };
  while (line() !== "") { /* header */ }
  const [, h, w] = line().match(/-Y (\d+) \+X (\d+)/).map(Number);
  const out = new Float32Array(w * h * 3);
  const row = new Uint8Array(w * 4);
  for (let y = 0; y < h; y += 1) {
    if (buf[pos] !== 2 || buf[pos + 1] !== 2) throw new Error("only run-length encoded .hdr files are supported");
    pos += 4;
    for (let c = 0; c < 4; c += 1) {
      for (let x = 0; x < w;) {
        const n = buf[pos++];
        if (n > 128) { const v = buf[pos++]; for (let i = 0; i < n - 128; i += 1) row[(x++) * 4 + c] = v; }
        else for (let i = 0; i < n; i += 1) row[(x++) * 4 + c] = buf[pos++];
      }
    }
    for (let x = 0; x < w; x += 1) {
      const f = row[x * 4 + 3] ? 2 ** (row[x * 4 + 3] - 136) : 0;
      for (let c = 0; c < 3; c += 1) out[(y * w + x) * 3 + c] = row[x * 4 + c] * f;
    }
  }
  return { w, h, data: out };
}

function convertLight(tmp) {
  const fabName = list(join(RAW, "fab/hdri")).find((n) => /\.(hdr|exr)$/i.test(n));
  const origin = fabName ? "fab" : "cc0";
  const path = fabName ? join(RAW, "fab/hdri", fabName) : join(RAW, "cc0/hdri", basename(SOURCES.hdri.url));
  if (!existsSync(path)) throw new Error(`${path} is missing. Run: node tools/build_pbr.mjs --fetch`);
  let hdr = path;
  if (/\.exr$/i.test(path)) { hdr = join(tmp, "light.hdr"); run("magick", [path, hdr]); }
  const src = readHdr(hdr);
  const [W, H] = LIGHT;
  const px = Buffer.alloc(W * H * 3);
  for (let y = 0; y < H; y += 1) {
    for (let x = 0; x < W; x += 1) {
      const [x0, x1, y0, y1] = [Math.floor(x * src.w / W), Math.floor((x + 1) * src.w / W), Math.floor(y * src.h / H), Math.floor((y + 1) * src.h / H)];
      for (let c = 0; c < 3; c += 1) {
        let sum = 0;
        for (let j = y0; j < Math.max(y1, y0 + 1); j += 1) for (let i = x0; i < Math.max(x1, x0 + 1); i += 1) sum += src.data[(j * src.w + i) * 3 + c];
        const v = sum / (Math.max(y1 - y0, 1) * Math.max(x1 - x0, 1));
        px[(y * W + x) * 3 + c] = Math.min(255, Math.round(255 * Math.log2(1 + LIGHT_GAIN * v) / LIGHT_STOPS));
      }
    }
  }
  const ppm = join(tmp, "light.ppm");
  writeFileSync(ppm, Buffer.concat([Buffer.from(`P6\n${W} ${H}\n255\n`), px]));
  const webp = join(tmp, "light.webp");
  run("cwebp", ["-quiet", "-lossless", "-exact", "-z", "9", "-metadata", "none", ppm, "-o", webp]);
  return { origin, path, data: readFileSync(webp) };
}

if (process.argv.includes("--fetch")) await fetchSources();
mkdirSync(OUT, { recursive: true });
const written = new Set(["manifest.json"]);
const emit = (stem, data) => {
  const digest = sha256(data);
  const name = `${stem}.${digest.slice(0, 10)}.webp`;
  writeFileSync(join(OUT, name), data);
  written.add(name);
  return { path: `/pbr/${name}`, bytes: data.length, sha256: digest };
};
const manifest = { schema: "vericull.pbr-manifest.v1", note: SOURCES.note, size: SIZE, slots: {}, light: null };
const client = {};
const tmp = mkdtempSync(join(tmpdir(), "vericull-pbr-"));
try {
  for (const slot of Object.keys(SOURCES.slots)) {
    const { origin, source, maps } = resolveSlot(slot);
    const crop = origin === "cc0" ? source.crop : null;
    const entry = { origin };
    for (const key of ["title", "author", "publisher", "page", "license", "license_url", "capture", "crop"]) if (source[key]) entry[key] = source[key];
    entry.maps = {};
    client[slot] = {};
    const converted = await Promise.all(CHANNELS.map((channel) => convertMap(channel, maps[channel], crop, tmp)));
    for (const [index, channel] of CHANNELS.entries()) {
      const map = maps[channel];
      const { data, mean } = converted[index];
      const file = emit(`${slot}-${channel}`, data);
      entry.maps[channel] = {
        ...file,
        source: map ? { file: map.file, ...(map.url ? { url: map.url } : source.archive ? { url: source.archive.url } : {}), sha256: shaFile(map.path), bytes: statSync(map.path).size } : null,
        ...(map?.note ? { note: map.note } : {}),
      };
      client[slot][channel] = [file.path, file.bytes, mean];
    }
    manifest.slots[slot] = entry;
    console.log(`${slot.padEnd(8)} ${origin}  ${(Object.values(entry.maps).reduce((n, m) => n + m.bytes, 0) / 1024).toFixed(0)} KB`);
  }
  const light = convertLight(tmp);
  const file = emit("light", light.data);
  const meta = light.origin === "cc0" ? { ...SOURCES.hdri } : { publisher: "Fab", license: "Fab Standard License" };
  manifest.light = { origin: light.origin, ...meta, ...file, size: LIGHT, encoding: `log2(1 + ${LIGHT_GAIN} * x) / ${LIGHT_STOPS}, 8 bits per channel`, source_sha256: shaFile(light.path) };
  client.light = [file.path, file.bytes, LIGHT_STOPS, LIGHT_GAIN];
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
// Files of an earlier build carry another hash in their name; drop them so that nothing unlisted ships.
for (const name of readdirSync(OUT)) if (!written.has(name) && /^[a-z]+(-[a-z]+)?\.[0-9a-f]{10}\.webp$/.test(name)) unlinkSync(join(OUT, name));
const total = Object.values(manifest.slots).flatMap((s) => Object.values(s.maps)).reduce((n, m) => n + m.bytes, manifest.light.bytes);
manifest.total_bytes = total;
writeFileSync(join(OUT, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
writeFileSync(join(SITE, "public/scripts/charm-assets.js"),
  `// Written by tools/build_pbr.mjs. Do not edit. Sources, authors, licences and hashes: /pbr/manifest.json\n// Each entry: [path, bytes, mean colour 0-255]. The light: [path, bytes, stops, gain].\nexport const PBR = ${JSON.stringify(client, null, 1)};\nexport const PBR_BYTES = ${total};\n`);
console.log(`total ${(total / 1024 / 1024).toFixed(2)} MB in ${written.size - 1} files`);
