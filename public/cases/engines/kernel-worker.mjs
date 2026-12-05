// Same-origin Web Worker hosting the real Emscripten 7.0.3 C++20/C11 WebAssembly modules:
//   - core24_qp.wasm    (Core 24 v6.8 Sparse LDL^T + Proximal Mehrotra IPM QP + C11 KKT Verifier)
//   - core21_codec.wasm (Core 21 WASM SIMD128 Columnar Bit-Packing + Zone Map + Fused Range Scan)
//   - core22_aad.wasm   (Core 22 Statement-Level Reverse-Mode AAD Tape + Asian Option Monte Carlo)
// Verifies every .wasm binary's SHA-256 against SOURCE.json before instantiating (fail-closed).

const BASE = new URL("./", import.meta.url);
let manifestPromise = null;
const moduleCache = new Map();
const datasetCache = new Map();

async function sha256Hex(buffer) {
  const digest = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

async function loadManifest() {
  if (!manifestPromise) {
    manifestPromise = fetch(new URL("SOURCE.json", BASE), { cache: "no-cache" }).then(async (res) => {
      if (!res.ok) throw new Error(`SOURCE.json fetch failed (${res.status})`);
      return res.json();
    });
  }
  return manifestPromise;
}

async function loadPublicDataset(filename) {
  if (datasetCache.has(filename)) return datasetCache.get(filename);
  const promise = (async () => {
    const manifest = await loadManifest();
    const meta = manifest.public_datasets?.[filename];
    if (!meta?.sha256) throw new Error(`Missing pinned dataset sha256 for ${filename}`);
    const resp = await fetch(new URL(filename, BASE), { cache: "no-cache" });
    if (!resp.ok) throw new Error(`${filename} fetch failed (${resp.status})`);
    const raw = new Uint8Array(await resp.arrayBuffer());
    const observed = await sha256Hex(raw);
    if (observed !== meta.sha256) {
      throw new Error(`Dataset SHA-256 mismatch for ${filename}: expected ${meta.sha256}, got ${observed}`);
    }
    const data = JSON.parse(new TextDecoder().decode(raw));
    return { data, filename, bytes: raw.length, sha256: observed, meta };
  })();
  datasetCache.set(filename, promise);
  return promise;
}

async function getEngine(key, glueFile, wasmFile) {
  if (moduleCache.has(key)) return moduleCache.get(key);
  const promise = (async () => {
    const manifest = await loadManifest();
    const expected = manifest.artifacts?.[wasmFile]?.sha256;
    if (!expected) throw new Error(`Missing pinned sha256 for ${wasmFile}`);
    const wasmResp = await fetch(new URL(wasmFile, BASE), { cache: "no-cache" });
    if (!wasmResp.ok) throw new Error(`${wasmFile} fetch failed (${wasmResp.status})`);
    const wasmBytes = new Uint8Array(await wasmResp.arrayBuffer());
    const observed = await sha256Hex(wasmBytes);
    if (observed !== expected) {
      throw new Error(`WASM SHA-256 mismatch for ${wasmFile}: expected ${expected}, got ${observed}`);
    }
    const glue = await import(new URL(glueFile, BASE).href);
    const instance = await glue.default({ wasmBinary: wasmBytes });
    return { instance, wasmFile, wasmBytes: wasmBytes.length, wasmSha256: observed, manifest };
  })();
  moduleCache.set(key, promise);
  return promise;
}

function callJson(inst, fnName, ...args) {
  const ptr = inst["_" + fnName](...args);
  return JSON.parse(inst.UTF8ToString(ptr));
}

self.onmessage = async (event) => {
  const { id, action, params } = event.data || {};
  try {
    if (action === "core24_ecb_minvar") {
      const [eng, ds] = await Promise.all([
        getEngine("c24", "core24_qp.mjs", "core24_qp.wasm"),
        loadPublicDataset("ecb-fx-10-cov.json"),
      ]);
      const { faultMode = 0 } = params || {};
      const cov = ds.data.daily_covariance;
      const n = ds.data.assets.length;
      const flat = new Float64Array(n * n);
      for (let r = 0; r < n; r += 1) {
        for (let c = 0; c < n; c += 1) flat[r * n + c] = cov[r][c];
      }
      const ptr = eng.instance._malloc(flat.byteLength);
      try {
        eng.instance.HEAPF64.set(flat, ptr >> 3);
        const result = callJson(eng.instance, "c24_run_dense_minvar", n | 0, ptr, 1e-12, 1e-10, faultMode | 0);
        self.postMessage({
          id, ok: true, result,
          assets: ds.data.assets,
          datasetFile: ds.filename,
          datasetSha256: ds.sha256,
          datasetMeta: ds.meta,
          wasmFile: eng.wasmFile, wasmBytes: eng.wasmBytes, wasmSha256: eng.wasmSha256, compiler: eng.manifest.compiler,
        });
      } finally {
        eng.instance._free(ptr);
      }
      return;
    }
    if (action === "core24_factor") {
      const eng = await getEngine("c24", "core24_qp.mjs", "core24_qp.wasm");
      const { nA = 200, k = 10, tau = 0.5, cap = 0.0, faultMode = 0, seed = 20261205 } = params || {};
      const result = callJson(eng.instance, "c24_run_factor_qp", nA | 0, k | 0, Number(tau), Number(cap), faultMode | 0, seed >>> 0);
      self.postMessage({ id, ok: true, result, wasmFile: eng.wasmFile, wasmBytes: eng.wasmBytes, wasmSha256: eng.wasmSha256, compiler: eng.manifest.compiler });
      return;
    }
    if (action === "core24_custom") {
      const eng = await getEngine("c24", "core24_qp.mjs", "core24_qp.wasm");
      const { mu, vol, ub, tau = 0.5, faultMode = 0 } = params || {};
      const nA = mu.length;
      const pMu = eng.instance._malloc(nA * 8);
      const pVol = eng.instance._malloc(nA * 8);
      const pUb = eng.instance._malloc(nA * 8);
      try {
        eng.instance.HEAPF64.set(mu, pMu >> 3);
        eng.instance.HEAPF64.set(vol, pVol >> 3);
        eng.instance.HEAPF64.set(ub, pUb >> 3);
        const result = callJson(eng.instance, "c24_run_custom_portfolio", nA | 0, pMu, pVol, pUb, Number(tau), faultMode | 0);
        self.postMessage({ id, ok: true, result, wasmFile: eng.wasmFile, wasmBytes: eng.wasmBytes, wasmSha256: eng.wasmSha256, compiler: eng.manifest.compiler });
      } finally {
        eng.instance._free(pMu);
        eng.instance._free(pVol);
        eng.instance._free(pUb);
      }
      return;
    }
    if (action === "core21_bench") {
      const eng = await getEngine("c21", "core21_codec.mjs", "core21_codec.wasm");
      const { n = 1048576, lo = 999900, hi = 1000100, faultMode = 0 } = params || {};
      const result = callJson(eng.instance, "c21_run_bench", n >>> 0, lo >>> 0, hi >>> 0, faultMode | 0);
      self.postMessage({ id, ok: true, result, wasmFile: eng.wasmFile, wasmBytes: eng.wasmBytes, wasmSha256: eng.wasmSha256, compiler: eng.manifest.compiler });
      return;
    }
    if (action === "core21_custom") {
      const eng = await getEngine("c21", "core21_codec.mjs", "core21_codec.wasm");
      const { values, lo, hi, faultMode = 0 } = params || {};
      const n = values.length;
      const ptr = eng.instance._malloc(n * 4);
      try {
        eng.instance.HEAPU32.set(values, ptr >>> 2);
        const result = callJson(eng.instance, "c21_run_custom", ptr, n >>> 0, lo >>> 0, hi >>> 0, faultMode | 0);
        self.postMessage({ id, ok: true, result, wasmFile: eng.wasmFile, wasmBytes: eng.wasmBytes, wasmSha256: eng.wasmSha256, compiler: eng.manifest.compiler });
      } finally {
        eng.instance._free(ptr);
      }
      return;
    }
    if (action === "core22_asian") {
      const eng = await getEngine("c22", "core22_aad.mjs", "core22_aad.wasm");
      const {
        steps = 52, paths = 5000, spot = 100, strike = 100, maturity = 1.0,
        volStart = 0.18, volEnd = 0.22, rateStart = 0.02, rateEnd = 0.04, faultMode = 0,
      } = params || {};
      const result = callJson(
        eng.instance, "c22_run_asian",
        steps >>> 0, paths >>> 0, Number(spot), Number(strike), Number(maturity),
        Number(volStart), Number(volEnd), Number(rateStart), Number(rateEnd), faultMode | 0
      );
      self.postMessage({ id, ok: true, result, wasmFile: eng.wasmFile, wasmBytes: eng.wasmBytes, wasmSha256: eng.wasmSha256, compiler: eng.manifest.compiler });
      return;
    }
    throw new Error(`Unknown worker action: ${action}`);
  } catch (err) {
    self.postMessage({ id, ok: false, error: err instanceof Error ? err.message : String(err) });
  }
};
