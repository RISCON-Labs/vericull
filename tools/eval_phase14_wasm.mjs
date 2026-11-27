#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Zero-capability WebAssembly runner for Phase 14 (`public/audit/vericull-zero-cap.wasm`).
// Instantiates the freestanding WASM32 binary with an EMPTY import object (`{}`), proving
// zero host imports (no WASI, no filesystem, no network, no clock, no env) and executes
// FNV-1a64, SplitMix64, Wilson CI95, VC-R02 malformed-tree rejections, and 77 adjudications.

import { readFileSync } from "node:fs";

function f32ToU32(val) {
  const buf = new ArrayBuffer(4);
  const dv = new DataView(buf);
  dv.setFloat32(0, Number(val), true);
  return dv.getUint32(0, true);
}

function u32Hex(u) {
  return "0x" + (u >>> 0).toString(16).padStart(8, "0");
}

function u64Hex(lo, hi) {
  const v = (BigInt(hi >>> 0) << 32n) | BigInt(lo >>> 0);
  return "0x" + v.toString(16).padStart(16, "0");
}

function splitU64Hex(hexStr) {
  const v = BigInt(hexStr);
  return [Number(v & 0xffffffffn) >>> 0, Number((v >> 32n) & 0xffffffffn) >>> 0];
}

function loadModelIntoWasm(ex, model) {
  const trees = model.trees;
  const rc0 = ex.vc_wasm_model_begin(trees.length >>> 0, f32ToU32(model.base_score_logit));
  if (rc0 !== 0) throw new Error(`vc_wasm_model_begin failed: ${rc0}`);
  for (let ti = 0; ti < trees.length; ti++) {
    const t = trees[ti];
    const nn = t.lc.length;
    const rct = ex.vc_wasm_tree_begin(ti >>> 0, nn | 0);
    if (rct !== 0) throw new Error(`vc_wasm_tree_begin(${ti}) failed: ${rct}`);
    for (let ni = 0; ni < nn; ni++) {
      const rcn = ex.vc_wasm_tree_set_node(
        ti >>> 0,
        ni >>> 0,
        t.si[ni] | 0,
        f32ToU32(t.sc[ni]),
        t.lc[ni] | 0,
        t.rc[ni] | 0,
        f32ToU32(t.bw[ni])
      );
      if (rcn !== 0) throw new Error(`vc_wasm_tree_set_node(${ti},${ni}) failed: ${rcn}`);
    }
  }
}

async function main() {
  const wasmPath = process.argv[2];
  if (!wasmPath) {
    process.stdout.write(JSON.stringify({ ok: false, error: "missing_wasm_path_argument" }) + "\n");
    process.exit(2);
  }
  const wasmBytes = readFileSync(wasmPath);
  const mod = await WebAssembly.compile(wasmBytes);
  const imports = WebAssembly.Module.imports(mod);
  if (imports.length !== 0) {
    process.stdout.write(JSON.stringify({ ok: false, error: `non-zero WASM imports: ${imports.length}`, imports }) + "\n");
    process.exit(1);
  }
  // Strictly EMPTY import object: proves zero host capabilities at instantiation time!
  const inst = await WebAssembly.instantiate(mod, {});
  const ex = inst.exports;
  const mem = ex.memory;
  const ioPtr = ex.vc_wasm_io_buf_ptr() >>> 0;
  const outPtr = ex.vc_wasm_out_ptr() >>> 0;

  const job = JSON.parse(readFileSync(0, "utf8"));
  const readOutU32 = (idx) => new DataView(mem.buffer).getUint32(outPtr + idx * 4, true);
  const readOutI32 = (idx) => new DataView(mem.buffer).getInt32(outPtr + idx * 4, true);

  // 1. FNV-1a64 (bounded to static 1,024-byte g_io_buf before writing to WASM linear memory)
  const MAX_IO_BUF_BYTES = 1024;
  const fnvOut = [];
  for (const item of job.fnv || []) {
    const raw = Buffer.from(item.input, "utf8");
    if (raw.length > MAX_IO_BUF_BYTES) {
      throw new Error(`fnv_input_exceeds_io_buf_limit:${raw.length}`);
    }
    new Uint8Array(mem.buffer, ioPtr, raw.length).set(raw);
    ex.vc_wasm_fnv1a64(raw.length >>> 0);
    fnvOut.push({ id: item.id, hash_hex: u64Hex(readOutU32(0), readOutU32(1)) });
  }

  // 2. SplitMix64
  const smOut = [];
  for (const item of job.splitmix || []) {
    const [lo, hi] = splitU64Hex(item.seed_hex);
    ex.vc_wasm_splitmix64(lo, hi);
    smOut.push({ id: item.id, hash_hex: u64Hex(readOutU32(0), readOutU32(1)) });
  }

  // 3. Wilson CI95
  const wilsonOut = [];
  for (const [k, n] of job.wilson || []) {
    const rc = ex.vc_wasm_wilson(k >>> 0, n >>> 0);
    if (rc !== 0) throw new Error(`vc_wasm_wilson(${k},${n}) rc=${rc}`);
    wilsonOut.push([k, n, readOutU32(2) === 1, u32Hex(readOutU32(0)), u32Hex(readOutU32(1))]);
  }

  // 4. Malformed VC-R02 models
  let vcr02Rejected = 0;
  for (let i = 0; i < 36; i++) ex.vc_wasm_set_feature_bits(i, 0);
  for (const bt of job.bad_trees || []) {
    ex.vc_wasm_model_begin(1, 0);
    ex.vc_wasm_tree_begin(0, bt.num_nodes | 0);
    for (let i = 0; i < bt.si.length; i++) {
      ex.vc_wasm_tree_set_node(
        0,
        i >>> 0,
        bt.si[i] | 0,
        f32ToU32(bt.sc[i]),
        bt.lc[i] | 0,
        bt.rc[i] | 0,
        bt.bw_bits ? (bt.bw_bits[i] >>> 0) : f32ToU32(bt.bw[i])
      );
    }
    const rc = ex.vc_wasm_gbdt_eval();
    if (rc === -2) vcr02Rejected++;
  }

  // 5. Adjudications (load dossier model for ABI 401, then v4 model for ABI 402)
  const adjOut = [];
  let loadedModelKey = null;
  for (const row of job.adjudications || []) {
    if (loadedModelKey !== row.model_key) {
      loadModelIntoWasm(ex, job.models[row.model_key]);
      loadedModelKey = row.model_key;
    }
    for (let i = 0; i < 36; i++) {
      ex.vc_wasm_set_feature_bits(i >>> 0, f32ToU32(row.features[i]));
    }
    const [slo, shi] = splitU64Hex(row.sweep_hex);
    const rc = ex.vc_wasm_adjudicate(
      row.legacy_agg >>> 0,
      row.num_claims >>> 0,
      row.claims_passed | 0,
      row.failed_idx | 0,
      row.ambiguous >>> 0,
      row.pos_anchor >>> 0,
      row.static_pol >>> 0,
      row.has_static >>> 0,
      row.stage_mask >>> 0,
      row.repro_p >>> 0,
      row.repro_n >>> 0,
      row.has_s3 >>> 0,
      row.s3_p >>> 0,
      row.has_s4 >>> 0,
      row.s4_p >>> 0,
      slo,
      shi,
      row.pat_idx | 0
    );
    if (rc !== 0) throw new Error(`vc_wasm_adjudicate(${row.case_id}) rc=${rc}`);
    adjOut.push({
      case_id: row.case_id,
      verdict: readOutI32(0),
      action: readOutI32(1),
      stage: readOutI32(2),
      quorum: readOutU32(3) === 1,
      s3_q: readOutU32(4) === 1,
      s4_q: readOutU32(5) === 1,
      prob_hex: u32Hex(readOutU32(6)),
      wlo_hex: u32Hex(readOutU32(7)),
      whi_hex: u32Hex(readOutU32(8)),
      seal_hex: u64Hex(readOutU32(9), readOutU32(10)),
    });
  }

  process.stdout.write(JSON.stringify({
    ok: true,
    import_count: imports.length,
    export_count: Object.keys(ex).length,
    fnv: fnvOut,
    splitmix: smOut,
    wilson: wilsonOut,
    vcr02_rejected: vcr02Rejected,
    adjudications: adjOut,
  }) + "\n");
}

main().catch((err) => {
  const name = err && typeof err.name === "string" ? err.name : "Error";
  const code = err && typeof err.code === "string" ? err.code : "wasm_runner_failed";
  process.stdout.write(JSON.stringify({ ok: false, error: `${name}:${code}` }) + "\n");
  process.exit(1);
});
