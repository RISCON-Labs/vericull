import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { formatCore24Obj, parsePortfolioCsv, parseUint32Csv } from "../public/scripts/wstiger-kernel-lab.js";
import { runPitGatekeeperLab, runPitGatekeeperSelfTest } from "../public/scripts/wstiger-pit-gatekeeper-lab.js";

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const ENG = join(ROOT, "public/cases/engines");

async function loadWasm(mjsName) {
  const mod = await import(pathToFileURL(join(ENG, mjsName)).href);
  return mod.default();
}

function callJson(inst, fn, ...args) {
  return JSON.parse(inst.UTF8ToString(inst["_" + fn](...args)));
}

test("WSTiger WASM SOURCE.json SHA-256 digests match all 6 compiled artifacts with zero local path leaks", () => {
  const manifest = JSON.parse(readFileSync(join(ENG, "SOURCE.json"), "utf8"));
  const entries = Object.entries(manifest.artifacts);
  assert.equal(entries.length, 6);
  const wrappers = Object.entries(manifest.wrapper_source_sha256 || {});
  assert.equal(wrappers.length, 3);
  for (const [wName, wHex] of wrappers) {
    assert.match(wHex, /^[0-9a-f]{64}$/, `${wName} wrapper sha256`);
  }
  const pitMeta = manifest.js_reference_demos["wstiger-pit-gatekeeper-lab.js"];
  const pitBuf = readFileSync(join(ROOT, "public/scripts/wstiger-pit-gatekeeper-lab.js"));
  assert.equal(pitBuf.length, pitMeta.bytes);
  assert.equal(createHash("sha256").update(pitBuf).digest("hex"), pitMeta.sha256);
  for (const [name, meta] of entries) {
    const buf = readFileSync(join(ENG, name));
    assert.equal(buf.length, meta.bytes, `${name} byte size`);
    assert.equal(createHash("sha256").update(buf).digest("hex"), meta.sha256, `${name} sha256`);
    const latin = buf.toString("latin1");
    for (const bad of ["/Volumes/", "/Users/", "byungchullee", "emsdk-riscon"]) {
      assert.equal(latin.includes(bad), false, `${name} must not leak ${bad}`);
    }
  }
});

test("Real Core 24 v6.8 WASM solves n=210 and n=1020 factor QPs and catches all 4 fault modes", async () => {
  const m = await loadWasm("core24_qp.mjs");
  const r200 = callJson(m, "c24_run_factor_qp", 200, 10, 0.5, 0.0, 0, 20261205);
  assert.equal(r200.status, 0);
  assert.equal(r200.verify_code, 0);
  assert.equal(r200.n, 210);
  assert.equal(r200.x_hash, "0x9c822539a70af729");
  assert.equal(r200.y_hash, "0x32ca6ecc2c129a18");
  assert.equal(r200.obj_hex, "-0x1.cc7e9282ac7e9p-5");

  const r500 = callJson(m, "c24_run_factor_qp", 500, 15, 0.5, 0.0, 0, 20261205);
  assert.equal(r500.status, 0);
  assert.equal(r500.verify_code, 0);
  assert.equal(r500.n, 515);
  assert.equal(r500.x_hash, "0x74217746518eac54");
  assert.equal(r500.y_hash, "0x46e59e97cae52474");
  assert.equal(r500.obj_hex, "-0x1.da4057b1807ecp-5");

  const r1000 = callJson(m, "c24_run_factor_qp", 1000, 20, 0.5, 0.0, 0, 20261205);
  assert.equal(r1000.status, 0);
  assert.equal(r1000.verify_code, 0);
  assert.equal(r1000.n, 1020);
  assert.equal(r1000.m, 1021);
  assert.equal(r1000.x_hash, "0xdeaa35d66453243b");
  assert.equal(r1000.y_hash, "0x5720571f260aacbb");
  assert.equal(r1000.obj_hex, "-0x1.de2f06efd5d74p-5");

  assert.equal(callJson(m, "c24_run_factor_qp", 200, 10, 0.5, 0.0, 1, 20261205).verify_code, 6);
  assert.equal(callJson(m, "c24_run_factor_qp", 200, 10, 0.5, 0.0, 2, 20261205).verify_code, 8);
  const f3 = callJson(m, "c24_run_factor_qp", 200, 10, 0.5, 0.0, 3, 20261205);
  const f4 = callJson(m, "c24_run_factor_qp", 200, 10, 0.5, 0.0, 4, 20261205);
  assert.equal(f3.status, 3);
  assert.equal(f4.status, 5);
  assert.equal(formatCore24Obj(f3, true), "목적값 없음 (엔진이 풀이 전에 거부)");
  assert.equal(formatCore24Obj(f4, false), "obj=none (rejected by engine before solve)");
});

test("Real Core 24 v6.8 WASM solves public ECB FX 10-currency full-covariance min-variance QP with rel_gap <= 1e-6 and catches all 4 faults", async () => {
  const manifest = JSON.parse(readFileSync(join(ENG, "SOURCE.json"), "utf8"));
  const dsMeta = manifest.public_datasets["ecb-fx-10-cov.json"];
  const dsRaw = readFileSync(join(ENG, "ecb-fx-10-cov.json"));
  assert.equal(dsRaw.length, dsMeta.bytes);
  assert.equal(createHash("sha256").update(dsRaw).digest("hex"), dsMeta.sha256);
  const covDoc = JSON.parse(dsRaw.toString("utf8"));
  assert.equal(covDoc.redistribution, "ok");
  assert.equal(covDoc.assets.length, 10);

  const m = await loadWasm("core24_qp.mjs");
  const n = covDoc.assets.length;
  const flat = new Float64Array(n * n);
  for (let r = 0; r < n; r += 1) {
    for (let c = 0; c < n; c += 1) flat[r * n + c] = covDoc.daily_covariance[r][c];
  }
  const ptr = m._malloc(flat.byteLength);
  try {
    m.HEAPF64.set(flat, ptr >> 3);
    const ok = callJson(m, "c24_run_dense_minvar", n, ptr, 1e-12, 1e-10, 0);
    assert.equal(ok.status, 0);
    assert.equal(ok.verify_code, 0);
    assert.equal(ok.iters, 11);
    assert.equal(ok.obj_hex, "0x1.60ec9af93cf55p-19");
    assert.ok(ok.verify_rel_gap <= 1e-6);
    assert.equal(callJson(m, "c24_run_dense_minvar", n, ptr, 1e-12, 1e-10, 1).verify_code, 6);
    assert.equal(callJson(m, "c24_run_dense_minvar", n, ptr, 1e-12, 1e-10, 2).verify_code, 8);
    assert.equal(callJson(m, "c24_run_dense_minvar", n, ptr, 1e-12, 1e-10, 3).status, 3);
    assert.equal(callJson(m, "c24_run_dense_minvar", n, ptr, 1e-12, 1e-10, 4).status, 5);
  } finally {
    m._free(ptr);
  }
});

test("Real Core 21 SIMD128 WASM packs/scans 1,048,576 ticks and catches zone-map & 1-bit payload faults", async () => {
  const m = await loadWasm("core21_codec.mjs");
  const ok = callJson(m, "c21_run_bench", 1048576, 999900, 1000100, 0);
  assert.equal(ok.simd, "wasm_simd128");
  assert.equal(ok.roundtrip_ok, true);
  assert.equal(ok.scan_ok, true);
  assert.equal(ok.count, ok.ref_count);
  assert.ok(ok.blocks_skipped > 7000);

  const f1 = callJson(m, "c21_run_bench", 131072, 999900, 1000100, 1);
  assert.equal(f1.fault_caught, true);
  assert.ok(f1.fault_detail.includes("zone map"));

  const f2 = callJson(m, "c21_run_bench", 131072, 999900, 1000100, 2);
  assert.equal(f2.fault_caught, true);
  assert.ok(f2.bitflip_mismatches > 0);
});

test("Real Core 22 AAD WASM computes 105 and 505 Asian MC Greeks and rejects mismatched curve lengths", async () => {
  const m = await loadWasm("core22_aad.mjs");
  const r52 = callJson(m, "c22_run_asian", 52, 5000, 100.0, 100.0, 1.0, 0.18, 0.22, 0.02, 0.04, 0);
  assert.equal(r52.greeks_count, 105);
  assert.ok(r52.dspot_fd_diff < 1e-3);
  assert.ok(r52.tape_nodes_per_path >= 100);

  const r252 = callJson(m, "c22_run_asian", 252, 1000, 100.0, 100.0, 1.0, 0.18, 0.22, 0.02, 0.04, 0);
  assert.equal(r252.greeks_count, 505);
  assert.ok(r252.tape_nodes_per_path >= 500);

  const bad = callJson(m, "c22_run_asian", 52, 1000, 100.0, 100.0, 1.0, 0.18, 0.22, 0.02, 0.04, 1);
  assert.equal(bad.fault_caught, true);
});

test("Browser CSV parsers accept valid portfolio and uint32 tick inputs and reject malformed files", () => {
  const pf = parsePortfolioCsv("asset,mu,vol,cap\nA1,0.08,0.18,0.2\nA2,0.06,0.14,0.3\nA3,0.10,0.25,0.2\n");
  assert.equal(pf.mu.length, 3);
  assert.throws(() => parsePortfolioCsv("bad\nonly_one,0.05,0.2\n"));

  const u = parseUint32Csv(Array.from({ length: 32 }, (_, i) => String(1000000 + i)).join("\n"));
  assert.equal(u.length, 32);
  assert.throws(() => parseUint32Csv("1\n2\n3\n"));
});

test("Abbreviated JS PIT leak gatekeeper demo v1.1 passes all 7 scenarios, WebCrypto SHA-256 tamper check, and emits zero Sharpe/RELEASED", async () => {
  const st = await runPitGatekeeperSelfTest();
  assert.equal(st.allMatch, true);
  assert.equal(st.falseAccepts, 0);
  assert.equal(st.tamperCaught, true);
  const clean = await runPitGatekeeperLab({ scenario: "clean_causal" });
  assert.equal(clean.verdict, "LEAK_CHECKS_PASSED");
  assert.equal(clean.abbreviated_demo_scope, true);
  assert.equal(clean.receipt.algorithm, "SHA-256 (WebCrypto)");
  assert.equal(/sharpe|realSr|nullMeanSr|RELEASED/i.test(JSON.stringify(clean)), false);
});
