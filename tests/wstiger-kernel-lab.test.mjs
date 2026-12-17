import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { userInfo } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  formatCore24Obj, formatCore24Verify, formatPitScope, formatPitCheckDetail, PIT_OMITTED_GATES, parsePortfolioCsv, parseUint32Csv,
  core21Rev3Verdict, formatCore21Rev3,
} from "../public/scripts/wstiger-kernel-lab.js";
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

function buildLeakDenyTokens(env = process.env, runtimeUser = null) {
  const tokens = new Set(["/Volumes/", "/Users/", "/home/", "emsdk-riscon"]);
  let user = runtimeUser;
  if (user === null) {
    try {
      user = userInfo().username;
    } catch {
      user = "";
    }
  }
  if (typeof user === "string" && user.length >= 4) {
    tokens.add(user);
  }
  const extra = typeof env?.VERICULL_LEAK_DENYLIST === "string" ? env.VERICULL_LEAK_DENYLIST : "";
  for (const raw of extra.split(",")) {
    const tok = raw.trim();
    if (tok.length >= 4) tokens.add(tok);
  }
  return [...tokens];
}

function findLeakedTokens(buf, denyTokens) {
  const latin = buf.toString("latin1");
  return denyTokens.filter((bad) => latin.includes(bad));
}

test("WSTiger WASM SOURCE.json SHA-256 digests match all 8 compiled artifacts with zero local path leaks", () => {
  const manifest = JSON.parse(readFileSync(join(ENG, "SOURCE.json"), "utf8"));
  const entries = Object.entries(manifest.artifacts);
  assert.equal(entries.length, 8);
  const wrappers = Object.entries(manifest.wrapper_source_sha256 || {});
  assert.equal(wrappers.length, 4);
  for (const [wName, wHex] of wrappers) {
    assert.match(wHex, /^[0-9a-f]{64}$/, `${wName} wrapper sha256`);
  }
  const pitMeta = manifest.js_reference_demos["wstiger-pit-gatekeeper-lab.js"];
  const pitBuf = readFileSync(join(ROOT, "public/scripts/wstiger-pit-gatekeeper-lab.js"));
  assert.equal(pitBuf.length, pitMeta.bytes);
  assert.equal(createHash("sha256").update(pitBuf).digest("hex"), pitMeta.sha256);
  const denyTokens = buildLeakDenyTokens();
  for (const [name, meta] of entries) {
    const buf = readFileSync(join(ENG, name));
    assert.equal(buf.length, meta.bytes, `${name} byte size`);
    assert.equal(createHash("sha256").update(buf).digest("hex"), meta.sha256, `${name} sha256`);
    const leaks = findLeakedTokens(buf, denyTokens);
    assert.deepEqual(leaks, [], `${name} must not leak local paths or runner identifiers`);
  }
  // Negative control: bare runtime username or env denylist token without a /Users/ prefix must be caught.
  const syntheticTokens = buildLeakDenyTokens({ VERICULL_LEAK_DENYLIST: "ci_secret_acct" }, "synthetic_dev_user");
  assert.deepEqual(
    findLeakedTokens(Buffer.from("wasm-build-meta:synthetic_dev_user:ok", "latin1"), syntheticTokens),
    ["synthetic_dev_user"],
  );
  assert.deepEqual(
    findLeakedTokens(Buffer.from("wasm-build-meta:ci_secret_acct:ok", "latin1"), syntheticTokens),
    ["ci_secret_acct"],
  );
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

test("V7: Core 24 faults 3 and 4 print the C11 verifier residuals as not run instead of 0.00e+0", async () => {
  const m = await loadWasm("core24_qp.mjs");
  const ok = callJson(m, "c24_run_factor_qp", 200, 10, 0.5, 0.0, 0, 20261205);
  const okLine = formatCore24Verify(ok, true, "1e-6");
  assert.match(okLine, /primal=[0-9.e+-]+ \| dual=[0-9.e+-]+ \| sign=[0-9.e+-]+ \| gap=[0-9.e+-]+$/);
  assert.equal(okLine.includes("미실행"), false);
  for (const fault of [3, 4]) {
    const r = callJson(m, "c24_run_factor_qp", 200, 10, 0.5, 0.0, fault, 20261205);
    assert.notEqual(r.status, 0);
    const ko = formatCore24Verify(r, true, "1e-6");
    const en = formatCore24Verify(r, false, "1e-6");
    assert.equal(ko.includes("0.00e+0"), false, `fault ${fault} ko`);
    assert.equal(en.includes("0.00e+0"), false, `fault ${fault} en`);
    assert.equal((ko.match(/=미실행/g) || []).length, 4);
    assert.equal((en.match(/=not run/g) || []).length, 4);
    assert.ok(ko.endsWith("primal=미실행 | dual=미실행 | sign=미실행 | gap=미실행"));
    assert.ok(en.endsWith("primal=not run | dual=not run | sign=not run | gap=not run"));
  }
  // Faults 1 and 2 reach the verifier, so their residuals stay numeric.
  for (const fault of [1, 2]) {
    const r = callJson(m, "c24_run_factor_qp", 200, 10, 0.5, 0.0, fault, 20261205);
    assert.equal(r.status, 0);
    assert.equal(formatCore24Verify(r, false, "1e-6").includes("not run"), false);
  }
});

test("V7: Tab 4 scope line is Korean on the Korean page and lists the same omitted gates as the page text", async () => {
  const pitBuf = readFileSync(join(ROOT, "public/scripts/wstiger-pit-gatekeeper-lab.js"));
  assert.equal(createHash("sha256").update(pitBuf).digest("hex"), "91d14bbcff1aa9a63f83af9eff929c23cbe9f4fc310075569de8364fec3f420c");
  assert.deepEqual(PIT_OMITTED_GATES, ["G4", "G5", "G6", "PIT2", "PIT5"]);
  const ko = formatPitScope(true);
  const en = formatPitScope(false);
  assert.ok(ko.includes("G4–G6·PIT2·PIT5"));
  assert.equal(/[A-Za-z]{4,}/.test(ko.replace("JavaScript", "").replace("Python", "")), false, "ko scope has no English words");
  assert.ok(en.includes("G4–G6, PIT2, PIT5"));
  for (const lang of ["en", "ko"]) {
    const page = readFileSync(join(ROOT, "public", lang === "ko" ? "ko/cases/index.html" : "cases/index.html"), "utf8").replace(/<[^>]+>/g, "");
    assert.ok(lang === "ko" ? page.includes("G4–G6·PIT2·PIT5") : page.includes("G4-G6, PIT2, and PIT5"), `${lang} page lists the same omitted gates`);
  }
});

test("V7: Tab 4 G3 line states the pass rule p <= 0.10, 16 shifts and the smallest possible p 1/17", async () => {
  const r = await runPitGatekeeperLab({ scenario: "clean_causal" });
  const g3 = r.checks.find((c) => c.gate_id === "G3");
  assert.equal(r.metrics.g3NullShifts, 16);
  const ko = formatPitCheckDetail(g3, r.metrics, true);
  const en = formatPitCheckDetail(g3, r.metrics, false);
  assert.ok(ko.includes(g3.detail) && ko.includes("통과 기준 p ≤ 0.10") && ko.includes("이동 16회") && ko.includes("1/17"));
  assert.ok(en.includes(g3.detail) && en.includes("pass if p ≤ 0.10") && en.includes("16 shifts") && en.includes("1/17"));
  const g1 = r.checks.find((c) => c.gate_id === "G1");
  assert.equal(formatPitCheckDetail(g1, r.metrics, true), g1.detail);
});

test("V7: the internal repository name stays out of the case pages and SOURCE.json marks it unpublished", () => {
  for (const rel of ["public/cases/index.html", "public/ko/cases/index.html"]) {
    const html = readFileSync(join(ROOT, rel), "utf8");
    assert.equal(html.includes("wst-alpha-factory"), false, rel);
  }
  assert.ok(readFileSync(join(ROOT, "public/cases/index.html"), "utf8").includes("WSTiger's unpublished leak gate"));
  assert.ok(readFileSync(join(ROOT, "public/ko/cases/index.html"), "utf8").includes("WSTiger의 미공개 누설 관문"));
  const manifest = JSON.parse(readFileSync(join(ENG, "SOURCE.json"), "utf8"));
  const scope = manifest.js_reference_demos["wstiger-pit-gatekeeper-lab.js"].scope;
  assert.ok(scope.includes("unpublished wst-alpha-factory"));
});

// ------------------------------------------------------------------ Core 21 Rev 3 (frozen header, WASM)
const sha256Bytes = (u8) => createHash("sha256").update(u8).digest("hex");

function rev3Run(m, n, width, fault, custom = null) {
  let ptr = 0;
  let r;
  if (custom) {
    ptr = m._malloc(custom.length * 4);
    m.HEAPU32.set(custom, ptr >>> 2);
    r = callJson(m, "c21r3_run_custom", ptr, custom.length, fault);
  } else {
    r = callJson(m, "c21r3_run_delta_bench", n, width, 17043, fault);
  }
  const frame = Buffer.from(new Uint8Array(m.HEAPU32.buffer, m._c21r3_frame(), r.compressed_bytes));
  const decoded = Buffer.from(new Uint8Array(m.HEAPU32.buffer, m._c21r3_decoded(), r.output_fnv1a64 === null ? 0 : r.n_values * 4));
  if (ptr) m._free(ptr);
  return { r, hashes: { frame_sha256: sha256Bytes(frame), output_sha256: sha256Bytes(decoded), input_sha256: custom ? sha256Bytes(Buffer.from(custom.buffer)) : null } };
}

test("Core 21 Rev 3 WASM: every pinned native M2 Max bench row (30) reproduces frame and decoded SHA-256 byte for byte", async () => {
  const manifest = JSON.parse(readFileSync(join(ENG, "SOURCE.json"), "utf8"));
  assert.equal(manifest.core21_rev3.source_visibility, "closed-frozen-header");
  assert.equal(manifest.artifacts["core21_rev3.wasm"].sha256, "e5c9d43e1009585dce7821fbd27f637210a7660b71d3cfb98e0bf10025b5ad18");
  assert.equal(manifest.artifacts["core21_rev3.mjs"].sha256, "45033c42b7b49c94aeb6e01ab0da911c12b2af1061c20223230395888d8b3c8c");
  const rows = manifest.native_parity.core21_rev3;
  assert.equal(rows.length, 30);
  const m = await loadWasm("core21_rev3.mjs");
  for (const row of rows) {
    const { r, hashes } = rev3Run(m, row.n, row.width, row.fault);
    assert.equal(r.simd_mode, "wasm-autovec-scalar");
    for (const k of ["status", "compressed_bytes", "compressed_fnv1a64", "output_fnv1a64"]) assert.equal(r[k], row[k], `${row.n}/${row.width}/${row.fault} ${k}`);
    assert.equal(hashes.frame_sha256, row.frame_sha256, `${row.n}/${row.width}/${row.fault} frame`);
    assert.equal(hashes.output_sha256, row.output_sha256, `${row.n}/${row.width}/${row.fault} output`);
    const verdict = core21Rev3Verdict({ result: r, hashes, reference: row }, row.fault);
    assert.equal(verdict.native, "MATCH");
    assert.equal(verdict.verdict, row.fault === 0 ? "VERIFIED" : "REJECTED");
  }
});

test("Core 21 Rev 3 WASM: normal roundtrip is exact; 1-bit flip and width-33 tamper are rejected; invalid input refused", async () => {
  const m = await loadWasm("core21_rev3.mjs");
  const ok = rev3Run(m, 65536, 8, 0).r;
  assert.equal(ok.status, "ok");
  assert.equal(ok.roundtrip_exact, true);
  assert.equal(ok.fault_detected, false);
  const flip = rev3Run(m, 65536, 8, 1).r;
  assert.equal(flip.status, "rejected");
  assert.equal(flip.fault_detected, true);
  assert.notEqual(flip.output_fnv1a64, ok.output_fnv1a64);
  const width = rev3Run(m, 65536, 8, 2).r;
  assert.equal(width.status, "rejected");
  assert.equal(width.output_fnv1a64, null, "structural rejection decodes nothing");
  for (const args of [[0, 4, 0, 0], [1, 33, 0, 0], [1, 4, 0, 3]]) {
    assert.equal(callJson(m, "c21r3_run_delta_bench", ...args).status, "invalid_input");
  }
  // A local CSV-style input: the decoded bytes hash to the input bytes; a flip breaks that.
  const custom = Uint32Array.from({ length: 2051 }, (_, i) => Math.imul(i + 1, 0x91f3a705) >>> 0);
  const c0 = rev3Run(m, 0, 0, 0, custom);
  assert.equal(c0.r.roundtrip_exact, true);
  assert.equal(c0.hashes.output_sha256, c0.hashes.input_sha256);
  const c1 = rev3Run(m, 0, 0, 1, custom);
  assert.equal(c1.r.fault_detected, true);
  assert.notEqual(c1.hashes.output_sha256, c1.hashes.input_sha256);
  const shown = formatCore21Rev3({ result: c1.r, hashes: c1.hashes, reference: null, wasmFile: "core21_rev3.wasm", wasmBytes: 91092, wasmSha256: "e5c9d43e1009585d" }, 1, true);
  assert.equal(shown.verdict, "REJECTED");
  assert.equal(shown.native, "NO_REFERENCE");
  assert.ok(shown.text.includes("네이티브 M2 Max·Zen 4 실측"));
});

test("Core 21 Rev 3: a pinned row that does not match is reported as DIFFERS, never as MATCH", () => {
  const result = { status: "ok", compressed_bytes: 10, compressed_fnv1a64: "a", output_fnv1a64: "b", roundtrip_exact: true, fault_detected: false };
  const hashes = { frame_sha256: "1".repeat(64), output_sha256: "2".repeat(64) };
  const row = { ...result, frame_sha256: "1".repeat(64), output_sha256: "3".repeat(64) };
  assert.equal(core21Rev3Verdict({ result, hashes, reference: row }, 0).native, "DIFFERS");
  assert.equal(core21Rev3Verdict({ result: { ...result, status: "rejected", roundtrip_exact: false, fault_detected: true }, hashes, reference: null }, 0).verdict, "FAILED");
  assert.equal(core21Rev3Verdict({ result, hashes, reference: null }, 1).verdict, "MISSED");
});

// ------------------------------------------------------------------ verified-bytes-only instantiation (all WASM loaders)
async function withFetchGuard(fn) {
  const original = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (...args) => { calls.push(String(args[0])); throw new Error("fetch is forbidden during verified instantiation"); };
  try {
    return { value: await fn(), calls };
  } finally {
    globalThis.fetch = original;
  }
}

function withTimeout(promise, ms, label) {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${label}: timed out (loader hung)`)), ms); })])
    .finally(() => clearTimeout(timer));
}

test("Kernel worker instantiates Core 21 Rev 3 from the SHA-256-verified bytes only; invalid bytes reject with no disk/URL fallback", async () => {
  const { instantiateVerified } = await import(pathToFileURL(join(ENG, "kernel-worker.mjs")).href);
  const glue = (await import(pathToFileURL(join(ENG, "core21_rev3.mjs")).href)).default;
  const manifest = JSON.parse(readFileSync(join(ENG, "SOURCE.json"), "utf8"));

  // Positive: the pinned bytes instantiate, run, and nothing is fetched.
  const good = new Uint8Array(readFileSync(join(ENG, "core21_rev3.wasm")));
  assert.equal(sha256Bytes(good), manifest.artifacts["core21_rev3.wasm"].sha256);
  const okRun = await withFetchGuard(() => withTimeout(instantiateVerified(glue, good), 10000, "valid bytes"));
  assert.deepEqual(okRun.calls, []);
  assert.equal(rev3Run(okRun.value, 65536, 8, 0).r.roundtrip_exact, true);

  // Negative: Uint8Array.of(0) must reject. If the glue fell back to core21_rev3.wasm on disk or by URL it would resolve.
  const bad = await withFetchGuard(() => withTimeout(instantiateVerified(glue, Uint8Array.of(0)), 10000, "invalid bytes").then(
    () => assert.fail("invalid verifiedBytes must not instantiate"),
    (err) => err,
  ));
  assert.match(bad.value.message, /Verified WASM bytes failed to instantiate/);
  assert.deepEqual(bad.calls, [], "no fetch fallback");

  // A different well-formed module (Core 22) handed to the Rev 3 glue: whatever happens, the disk Rev 3 binary is never
  // swapped in. Either instantiation fails, or the instance is the Core 22 module and has no Rev 3 entry points.
  const other = new Uint8Array(readFileSync(join(ENG, "core22_aad.wasm")));
  const foreign = await withFetchGuard(() => withTimeout(instantiateVerified(glue, other), 10000, "foreign bytes").catch((err) => err));
  assert.deepEqual(foreign.calls, []);
  if (!(foreign.value instanceof Error)) {
    assert.throws(() => foreign.value._c21r3_run_delta_bench(65536, 8, 17043, 0), "Core 22 bytes must not expose a working Rev 3 bench");
  }

  // Non-Uint8Array input is refused before any instantiation.
  await assert.rejects(instantiateVerified(glue, null), TypeError);

  // Every loader in the worker goes through instantiateVerified, and none hands the glue a wasmBinary it would ignore.
  const workerSrc = readFileSync(join(ENG, "kernel-worker.mjs"), "utf8");
  assert.ok(workerSrc.includes("await instantiateVerified(glue.default, wasmBytes)"));
  assert.equal(/glue\.default\(\s*\{\s*wasmBinary/.test(workerSrc), false);
  for (const glueName of ["core24_qp.mjs", "core21_codec.mjs", "core22_aad.mjs", "core21_rev3.mjs"]) {
    const g = (await import(pathToFileURL(join(ENG, glueName)).href)).default;
    const wasm = new Uint8Array(readFileSync(join(ENG, glueName.replace(".mjs", ".wasm"))));
    const r = await withFetchGuard(() => withTimeout(instantiateVerified(g, wasm), 10000, glueName));
    assert.deepEqual(r.calls, [], `${glueName} fetched nothing`);
    assert.equal(typeof r.value.UTF8ToString, "function", `${glueName} instantiated`);
    assert.ok(Object.keys(r.value).some((k) => /^_c2[124]/.test(k) && typeof r.value[k] === "function"), `${glueName} exports its kernel entry points`);
    await assert.rejects(withTimeout(instantiateVerified(g, Uint8Array.of(0)), 10000, `${glueName} invalid`), /Verified WASM bytes failed to instantiate/);
  }
});
