// Same-origin Web Worker hosting the real Emscripten 7.0.3 C++20/C11 WebAssembly modules:
//   - core24_qp.wasm    (Core 24 v6.8 Sparse LDL^T + Proximal Mehrotra IPM QP + C11 KKT Verifier)
//   - core21_codec.wasm (Core 21 WASM SIMD128 Columnar Bit-Packing + Zone Map + Fused Range Scan)
//   - core22_aad.wasm   (Core 22 Statement-Level Reverse-Mode AAD Tape + Asian Option Monte Carlo)
//   - core21_rev3.wasm  (Core 21 Rev 3 frozen A2 sequential-delta header behind a C++20 wrapper; Tier 2, source closed)
// Verifies every .wasm binary's SHA-256 against SOURCE.json and instantiates exactly those bytes (fail-closed).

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

// Instantiates an Emscripten glue factory from the SHA-256-verified bytes only.
// The Emscripten 7.0.3 glue ignores Module.wasmBinary and would fetch the .wasm again from its URL,
// so the bytes are handed over through instantiateWasm(imports, receive) and locateFile is made to throw.
// If the verified bytes do not compile, the returned promise rejects; nothing is fetched from disk or URL.
export async function instantiateVerified(glueFactory, verifiedBytes) {
  if (!(verifiedBytes instanceof Uint8Array)) throw new TypeError("instantiateVerified needs the verified Uint8Array bytes");
  let rejectInit;
  const failed = new Promise((_, reject) => { rejectInit = reject; });
  const ready = glueFactory({
    locateFile(path) {
      throw new Error(`Refusing to locate ${path}: only SHA-256-verified bytes may be instantiated`);
    },
    instantiateWasm(imports, receiveInstance) {
      WebAssembly.instantiate(verifiedBytes, imports).then(
        ({ instance, module }) => receiveInstance(instance, module),
        (err) => rejectInit(new Error(`Verified WASM bytes failed to instantiate: ${err instanceof Error ? err.message : String(err)}`)),
      );
      return {};
    },
  });
  ready.catch(rejectInit);
  return Promise.race([ready, failed]);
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
    const instance = await instantiateVerified(glue.default, wasmBytes);
    return { instance, wasmFile, wasmBytes: wasmBytes.length, wasmSha256: observed, manifest };
  })();
  moduleCache.set(key, promise);
  return promise;
}

function callJson(inst, fnName, ...args) {
  const ptr = inst["_" + fnName](...args);
  return JSON.parse(inst.UTF8ToString(ptr));
}

if (typeof self !== "undefined") self.onmessage = async (event) => {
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
    if (action === "core21_rev3_bench" || action === "core21_rev3_custom") {
      // Core 21 Rev 3: the frozen A2 sequential-delta header behind a thin C++20 wrapper (core21_rev3.wasm).
      // The frame and decoded bytes are read back from WASM memory and hashed here, so the page can
      // compare them with the native M2 Max parity hashes pinned in SOURCE.json.
      const eng = await getEngine("c21r3", "core21_rev3.mjs", "core21_rev3.wasm");
      const inst = eng.instance;
      const { n = 65536, width = 8, seed = 17043, faultMode = 0, values = null } = params || {};
      let ptr = 0;
      let result;
      try {
        if (action === "core21_rev3_custom") {
          if (!(values instanceof Uint32Array) || values.length === 0) throw new Error("core21_rev3_custom needs a non-empty Uint32Array");
          ptr = inst._malloc(values.length * 4);
          inst.HEAPU32.set(values, ptr >>> 2);
          result = callJson(inst, "c21r3_run_custom", ptr, values.length >>> 0, faultMode | 0);
        } else {
          result = callJson(inst, "c21r3_run_delta_bench", n >>> 0, width >>> 0, seed >>> 0, faultMode | 0);
        }
        if (result.status === "invalid_input") throw new Error("core21_rev3.wasm rejected the parameters (invalid_input)");
        const frame = new Uint8Array(inst.HEAPU32.buffer, inst._c21r3_frame(), result.compressed_bytes).slice();
        const decodedBytes = result.output_fnv1a64 === null ? 0 : result.n_values * 4;
        const decoded = new Uint8Array(inst.HEAPU32.buffer, inst._c21r3_decoded(), decodedBytes).slice();
        let inputSha256 = null;
        if (action === "core21_rev3_custom") {
          inputSha256 = await sha256Hex(new Uint8Array(values.buffer, values.byteOffset, values.byteLength).slice());
        }
        const hashes = {
          frame_sha256: await sha256Hex(frame),
          output_sha256: await sha256Hex(decoded),
          input_sha256: inputSha256,
        };
        const reference = action === "core21_rev3_bench"
          ? (eng.manifest.native_parity?.core21_rev3 || []).find((row) => row.n === (n >>> 0) && row.width === (width >>> 0) && row.seed === (seed >>> 0) && row.fault === (faultMode | 0)) || null
          : null;
        self.postMessage({
          id, ok: true, result, hashes, reference,
          wasmFile: eng.wasmFile, wasmBytes: eng.wasmBytes, wasmSha256: eng.wasmSha256, compiler: eng.manifest.compiler,
        });
      } finally {
        if (ptr) inst._free(ptr);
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
