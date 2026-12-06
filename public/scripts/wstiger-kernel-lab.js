// Browser UI controller for the real Emscripten 7.0.3 C++20/C11 WebAssembly kernel lab
// (Core 24 v6.8, Core 21 SIMD128 and Core 21 Rev 3, Core 22 AAD) plus the clearly separated abbreviated JS
// synthetic PIT leak gatekeeper reference demo (Tab 4).
import { runPitGatekeeperLab } from "./wstiger-pit-gatekeeper-lab.js";

const WORKER_URL = "/cases/engines/kernel-worker.mjs";

function fmtSci(v) {
  if (v == null || !Number.isFinite(v)) return "null";
  if (v === 0) return "0.00e+0";
  return Math.abs(v) < 1e-3 || Math.abs(v) >= 1e5 ? v.toExponential(3) : v.toFixed(6);
}

export function formatCore24Obj(r, ko) {
  if (r.status !== 0 || !Number.isFinite(r.obj)) {
    return ko ? "목적값 없음 (엔진이 풀이 전에 거부)" : "obj=none (rejected by engine before solve)";
  }
  const base = `obj=${fmtSci(r.obj)} (${r.obj_hex})`;
  return r.source === "real_ecb_fx_minvar_qp" && r.obj > 0
    ? `${base}, ann_vol=${(Math.sqrt(r.obj * 252) * 100).toFixed(2)}%`
    : base;
}

// Faults 3 and 4 are rejected by the engine before it solves, so the C11 KKT verifier never runs.
// Its four residual fields are then reported as "not run" instead of a zero that reads as a pass.
export function formatCore24Verify(r, ko, tolStr) {
  const head = `C11 KKT verify  : code=${r.verify_code} (${r.verify_name}, tol=${tolStr})`;
  if (r.status !== 0) {
    const nr = ko ? "미실행" : "not run";
    return `${head} | primal=${nr} | dual=${nr} | sign=${nr} | gap=${nr}`;
  }
  return `${head} | primal=${fmtSci(r.verify_primal_res)} | dual=${fmtSci(r.verify_dual_res)} | sign=${fmtSci(r.verify_dual_sign_viol)} | gap=${fmtSci(r.verify_gap)}`;
}

// Tab 4 display text. The demo module's own scope_disclaimer string is English and lists only
// G4/G5/G6 as omitted; the page text lists G4–G6, PIT2 and PIT5. The module bytes are pinned in
// SOURCE.json, so the screen line is written here instead of changing the module.
export const PIT_OMITTED_GATES = ["G4", "G5", "G6", "PIT2", "PIT5"];

export function formatPitScope(ko) {
  return ko
    ? "누설·시점 무결성 검사만 합니다 (합성 자료 JavaScript 축약 시연, 전략 성과 승인이 아니며 Python 관문 본체를 실행하지 않습니다. 빠진 관문: G4–G6·PIT2·PIT5)"
    : "Leak and point-in-time integrity checks only (synthetic JavaScript abbreviated demo; not strategy performance approval and not a run of the Python leak gate; omitted gates: G4–G6, PIT2, PIT5)";
}

export function formatPitCheckDetail(c, metrics, ko) {
  if (c.gate_id !== "G3" || !metrics) return c.detail;
  const shifts = metrics.g3NullShifts;
  return ko
    ? `${c.detail} (통과 기준 p ≤ 0.10, 이동 ${shifts}회, 가장 작은 값 1/${shifts + 1})`
    : `${c.detail} (pass if p ≤ 0.10; ${shifts} shifts, smallest possible p = 1/${shifts + 1})`;
}

// Core 21 Rev 3 (frozen header, compiled WASM). `payload` is the worker answer: the engine's own
// JSON result, SHA-256 of the frame and of the decoded bytes read back from WASM memory, and the
// native M2 Max parity row pinned in SOURCE.json for the same (n, width, seed, fault), if any.
// The verdict comes from the engine fields; the native comparison is reported next to it.
export function core21Rev3Verdict(payload, faultMode) {
  const r = payload.result;
  const ref = payload.reference;
  const fields = ["status", "compressed_bytes", "compressed_fnv1a64", "output_fnv1a64"];
  const native = ref
    ? (fields.every((k) => ref[k] === r[k]) && ref.frame_sha256 === payload.hashes.frame_sha256 && ref.output_sha256 === payload.hashes.output_sha256 ? "MATCH" : "DIFFERS")
    : "NO_REFERENCE";
  let verdict;
  if (faultMode === 0) verdict = r.status === "ok" && r.roundtrip_exact === true && r.fault_detected === false ? "VERIFIED" : "FAILED";
  else verdict = r.status === "rejected" && r.fault_detected === true && r.roundtrip_exact === false ? "REJECTED" : "MISSED";
  return { verdict, native };
}

export function formatCore21Rev3(payload, faultMode, ko) {
  const r = payload.result;
  const h = payload.hashes;
  const { verdict, native } = core21Rev3Verdict(payload, faultMode);
  const faultText = faultMode === 1
    ? (ko ? "압축 본문 1비트 반전" : "1-bit payload flip")
    : faultMode === 2 ? (ko ? "블록 너비 33 변조" : "block width set to 33") : "";
  const badge = verdict === "VERIFIED"
    ? (ko ? "VERIFIED · Core 21 Rev 3 압축·복원 원본 일치" : "VERIFIED · Core 21 Rev 3 pack/unpack restores every value")
    : verdict === "REJECTED"
      ? (ko ? `REJECTED · ${faultText} 거부` : `REJECTED · ${faultText} rejected`)
      : verdict === "MISSED" ? (ko ? `MISSED · ${faultText} 통과 (결함)` : `MISSED · ${faultText} passed (defect)`) : (ko ? "FAILED · 복원 불일치" : "FAILED · roundtrip mismatch");
  const nativeLine = native === "MATCH"
    ? (ko ? "네이티브 대조 : SOURCE.json의 M2 Max 네이티브 프레임·복원 SHA-256과 일치" : "Native parity : frame and decoded SHA-256 match the pinned M2 Max native row in SOURCE.json")
    : native === "DIFFERS"
      ? (ko ? "네이티브 대조 : 고정된 네이티브 값과 다름" : "Native parity : differs from the pinned native row")
      : (ko ? "네이티브 대조 : 로컬 CSV 입력이라 고정 기준 없음 (입력 SHA-256과 복원 SHA-256 비교)" : "Native parity : local CSV input, no pinned row (input SHA-256 compared with decoded SHA-256)");
  const lines = [
    `[${badge}]`,
    `WASM binary   : ${payload.wasmFile} (${payload.wasmBytes.toLocaleString()} B, simd=${r.simd_mode}, sha256=${payload.wasmSha256.slice(0, 16)}…)`,
    (ko ? "입력         " : "Input         ") + `: n=${r.n_values.toLocaleString()} u32, bit_width=${r.bit_width}, fault_mode=${r.fault_mode}`,
    (ko ? "압축         " : "Frame         ") + `: ${r.compressed_bytes.toLocaleString()} B, ratio=${r.compression_ratio.toFixed(3)}x, fnv1a64=${r.compressed_fnv1a64}`,
    (ko ? "복원         " : "Decode        ") + `: status=${r.status}, roundtrip_exact=${r.roundtrip_exact}, fault_detected=${r.fault_detected}, fnv1a64=${r.output_fnv1a64}`,
    `frame_sha256  : ${h.frame_sha256}`,
    `output_sha256 : ${h.output_sha256}` + (h.input_sha256 ? ` (input ${h.input_sha256 === h.output_sha256 ? "=" : "≠"} ${h.input_sha256.slice(0, 16)}…)` : ""),
    nativeLine,
    (ko ? "이 기기 실측  " : "This device   ") + `: pack=${r.pack_ms.toFixed(3)} ms | unpack=${r.unpack_ms.toFixed(3)} ms`,
    ko
      ? "범위         : 브라우저 WASM은 기능·비트 일치 검증용입니다. 속도·압축률 비교는 네이티브 M2 Max·Zen 4 실측이며 이 기기 값이 아닙니다."
      : "Scope         : this browser WASM run checks function and bit-exactness. Speed and ratio comparisons are native M2 Max / Zen 4 measurements, not this device.",
  ];
  return { verdict, native, text: lines.join("\n") };
}

function downloadText(filename, text, mime) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function parsePortfolioCsv(text) {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const mu = [];
  const vol = [];
  const ub = [];
  for (const line of lines) {
    const parts = line.split(/[,\t;\s]+/).map((s) => s.trim()).filter(Boolean);
    if (parts.length < 2) continue;
    // Allow optional ticker/name column in parts[0]
    const offset = Number.isFinite(Number(parts[0])) ? 0 : 1;
    const m = Number(parts[offset]);
    const v = Number(parts[offset + 1]);
    const c = parts.length > offset + 2 ? Number(parts[offset + 2]) : 0.1;
    if (!Number.isFinite(m) || !Number.isFinite(v) || v <= 0) continue;
    mu.push(m);
    vol.push(v);
    ub.push(Number.isFinite(c) && c > 0 && c <= 1 ? c : 0.1);
    if (mu.length >= 2000) break;
  }
  if (mu.length < 2) {
    throw new Error("Need at least 2 valid rows (columns: [asset,] mu, vol [, cap]).");
  }
  return { mu: new Float64Array(mu), vol: new Float64Array(vol), ub: new Float64Array(ub) };
}

export function parseUint32Csv(text) {
  const vals = [];
  const tokens = text.split(/[\r\n,;\t\s]+/);
  for (const tok of tokens) {
    if (!tok) continue;
    if (!/^\d+$/.test(tok)) continue;
    const n = Number(tok);
    if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) continue;
    vals.push(n >>> 0);
    if (vals.length >= 1048576) break;
  }
  if (vals.length < 16) {
    throw new Error("Need at least 16 unsigned 32-bit integers.");
  }
  return new Uint32Array(vals);
}

function mountWasmLab() {
  const root = document.getElementById("wstiger-kernel-lab");
  if (!root) return;
  const ko = (document.documentElement.lang || "").toLowerCase().startsWith("ko");

  const worker = new Worker(WORKER_URL, { type: "module" });
  let reqSeq = 0;
  const pending = new Map();
  worker.onmessage = (ev) => {
    const msg = ev.data || {};
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    if (msg.ok) entry.resolve(msg);
    else entry.reject(new Error(msg.error || "Worker error"));
  };
  worker.onerror = (ev) => {
    for (const entry of pending.values()) entry.reject(new Error(ev.message || "Worker load failed"));
    pending.clear();
  };

  function callWorker(action, params) {
    const id = ++reqSeq;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      worker.postMessage({ id, action, params });
    });
  }

  let latestReceipt = null;
  const receiptBox = root.querySelector("#lab-receipt-summary");
  const receiptBtn = root.querySelector("#lab-receipt-dl");

  function setReceipt(tag, payload) {
    latestReceipt = {
      schema: "vericull.browser-wasm-receipt.v1",
      recorded_at_utc: new Date().toISOString(),
      host_scope: "this_device_browser_wasm",
      kernel: tag,
      compiler: payload.compiler,
      wasm_file: payload.wasmFile,
      wasm_bytes: payload.wasmBytes,
      wasm_sha256_verified_against_source_json: payload.wasmSha256,
      user_agent: navigator.userAgent,
      result: payload.result,
    };
    if (payload.hashes) {
      latestReceipt.read_back_sha256 = payload.hashes;
      latestReceipt.native_parity_reference = payload.reference || null;
      latestReceipt.verdict = payload.verdict || null;
    }
    if (payload.datasetFile && payload.datasetSha256) {
      latestReceipt.public_dataset = {
        file: payload.datasetFile,
        sha256_verified_against_source_json: payload.datasetSha256,
        source: payload.datasetMeta?.source || "European Central Bank (ECB)",
        modification: payload.datasetMeta?.modification || "",
      };
    }
    if (receiptBox) {
      receiptBox.textContent = (ko ? "검증된 WASM SHA-256: " : "Verified WASM SHA-256: ") +
        `${payload.wasmFile} (${payload.wasmBytes.toLocaleString()} B) · ${payload.wasmSha256.slice(0, 16)}…`;
    }
    if (receiptBtn) receiptBtn.disabled = false;
  }

  receiptBtn?.addEventListener("click", () => {
    if (!latestReceipt) return;
    const name = `vericull-${latestReceipt.kernel}-wasm-receipt.json`;
    downloadText(name, JSON.stringify(latestReceipt, null, 2) + "\n", "application/json;charset=utf-8");
  });

  // Tab navigation
  const tabs = Array.from(root.querySelectorAll("[data-lab-tab]"));
  const panels = Array.from(root.querySelectorAll("[data-lab-panel]"));
  function selectTab(key) {
    tabs.forEach((btn) => {
      const on = btn.getAttribute("data-lab-tab") === key;
      btn.setAttribute("aria-selected", on ? "true" : "false");
      btn.classList.toggle("is-active", on);
    });
    panels.forEach((panel) => {
      panel.hidden = panel.getAttribute("data-lab-panel") !== key;
    });
  }
  tabs.forEach((btn) => btn.addEventListener("click", () => selectTab(btn.getAttribute("data-lab-tab"))));

  // ------------------------------------------------------------------------- Tab 1: Core 24 v6.8
  const c24Preset = root.querySelector("#lab-c24-preset");
  const c24Tau = root.querySelector("#lab-c24-tau");
  const c24Csv = root.querySelector("#lab-c24-csv");
  const c24Out = root.querySelector("#lab-c24-out");
  let customPortfolio = null;

  function renderC24Payload(payload) {
    const r = payload.result;
    const ok = r.status === 0 && r.verify_code === 0;
    const tolStr = r.verify_tol ? r.verify_tol.toExponential(0).replace("e-0", "e-") : "1e-6";
    const caughtBy = r.status !== 0
      ? (ko ? `엔진 자체 거부 (${r.status_name}, code=${r.status})` : `Rejected by engine (${r.status_name}, code=${r.status})`)
      : r.verify_code !== 0
        ? (ko ? `독립 C11 KKT 검증기 거부 (${r.verify_name}, code=${r.verify_code})` : `Rejected by C11 KKT verifier (${r.verify_name}, code=${r.verify_code})`)
        : (ko ? `VERIFIED · Core 24 v6.8 WASM 풀이 · 허용 오차 안의 KKT 점 (QP_VFY_OK, tol=${tolStr})` : `VERIFIED · Core 24 v6.8 WASM solve · KKT point within tolerances (QP_VFY_OK, tol=${tolStr})`);
    c24Out.className = "klab-out " + (ok ? "is-pass" : "is-fail");
    const assetNames = payload.assets || null;
    const topStr = (r.top_weights || []).slice(0, assetNames ? 10 : 6)
      .map((t) => `${assetNames ? assetNames[t.idx] : `a${t.idx + 1}`}=${(t.w * 100).toFixed(2)}%`)
      .join("  ");
    const relGap = Number.isFinite(r.verify_rel_gap) ? r.verify_rel_gap : null;
    const lines = [
      `[${caughtBy}]`,
      `WASM binary : ${payload.wasmFile} (${payload.wasmBytes.toLocaleString()} B, sha256=${payload.wasmSha256.slice(0, 16)}…)`,
    ];
    if (payload.datasetFile) {
      lines.push(
        (ko ? "실제 자료 출처" : "Real dataset") + ` : European Central Bank (ECB) · ${payload.datasetFile} (sha256=${payload.datasetSha256.slice(0, 16)}…) · ` +
        (ko ? "일간 로그수익률·표본 공분산 변형(492영업일, 기대수익률·신호 미포함)" : "daily log returns & sample covariance (492 business days, no expected returns/signals)")
      );
    }
    const probDesc = r.factors > 0
      ? `${r.assets} assets + ${r.factors} factors`
      : `${r.assets} assets, full covariance P=2*Sigma, q=0`;
    lines.push(
      (ko ? "문제 규모" : "Problem") + `    : source=${r.source}, n=${r.n} (${probDesc}), m=${r.m}, nnz(A)=${r.nnzA}, kkt_n=${r.kkt_n}, nnz(L)=${r.L_nnz}`,
      (ko ? "이 기기 실측" : "This device") + ` : wall=${r.wall_ms.toFixed(2)} ms, iters=${r.iters}, ${formatCore24Obj(r, ko)}`,
      `x_hash / y_hash : ${r.x_hash} / ${r.y_hash}`,
      formatCore24Verify(r, ko, tolStr),
      (ko ? "상대 gap" : "Relative gap") + `   : ` + (
        r.status !== 0 || relGap == null
          ? (ko ? "없음 (엔진이 풀이 전에 거부)" : "n/a (rejected by engine before solve)")
          : `rel_gap=${relGap.toExponential(3)} (gap / |obj|)`
      )
    );
    if (r.verify_code === 0 && relGap != null && relGap > 1e-3) {
      lines.push(ko
        ? `주의          : 허용 오차가 문제의 눈금보다 크다 (rel_gap=${relGap.toExponential(3)} > 1e-3)`
        : `Scale warning : solver tolerance is larger than problem scale (rel_gap=${relGap.toExponential(3)} > 1e-3)`);
    }
    lines.push(
      (ko ? "비중 요약" : "Weights") + `     : active=${r.active_assets}/${r.assets}, sum=${r.weight_sum.toFixed(6)}, max=${(r.max_weight * 100).toFixed(2)}% | top: ${topStr}`
    );
    c24Out.textContent = lines.join("\n");
    setReceipt("core24-v68", payload);
  }

  async function runC24(faultMode) {
    c24Out.className = "klab-out";
    c24Out.textContent = ko ? "Core 24 v6.8 WebAssembly 실행 중..." : "Running Core 24 v6.8 WebAssembly...";
    try {
      const tau = Number(c24Tau.value) || 0.5;
      let payload;
      if (customPortfolio) {
        payload = await callWorker("core24_custom", {
          mu: customPortfolio.mu, vol: customPortfolio.vol, ub: customPortfolio.ub, tau, faultMode,
        });
      } else if (c24Preset.value === "ecb_fx_10") {
        payload = await callWorker("core24_ecb_minvar", { faultMode });
      } else {
        const [nA, k] = c24Preset.value.split(",").map(Number);
        payload = await callWorker("core24_factor", { nA, k, tau, cap: 0.0, faultMode, seed: 20261205 });
      }
      renderC24Payload(payload);
    } catch (err) {
      c24Out.className = "klab-out is-fail";
      c24Out.textContent = `ERROR: ${err.message}`;
    }
  }

  c24Preset?.addEventListener("change", () => { customPortfolio = null; if (c24Csv) c24Csv.value = ""; runC24(0); });
  root.querySelector("#lab-c24-run")?.addEventListener("click", () => runC24(0));
  root.querySelector("#lab-c24-f1")?.addEventListener("click", () => runC24(1));
  root.querySelector("#lab-c24-f2")?.addEventListener("click", () => runC24(2));
  root.querySelector("#lab-c24-f3")?.addEventListener("click", () => runC24(3));
  root.querySelector("#lab-c24-f4")?.addEventListener("click", () => runC24(4));
  root.querySelector("#lab-c24-sample")?.addEventListener("click", () => {
    const rows = ["asset,mu,vol,cap"];
    for (let i = 1; i <= 120; i += 1) {
      const mu = (0.03 + 0.09 * ((i * 37) % 100) / 100).toFixed(4);
      const vol = (0.12 + 0.22 * ((i * 53) % 100) / 100).toFixed(4);
      rows.push(`A${String(i).padStart(3, "0")},${mu},${vol},0.05`);
    }
    downloadText("sample-portfolio-120.csv", rows.join("\n") + "\n", "text/csv;charset=utf-8");
  });
  c24Csv?.addEventListener("change", async () => {
    const file = c24Csv.files?.[0];
    if (!file) return;
    try {
      customPortfolio = parsePortfolioCsv(await file.text());
      await runC24(0);
    } catch (err) {
      c24Out.className = "klab-out is-fail";
      c24Out.textContent = `CSV ERROR: ${err.message}`;
    }
  });

  // ------------------------------------------------------------------------- Tab 2: Core 21 SIMD128
  const c21N = root.querySelector("#lab-c21-n");
  const c21Lo = root.querySelector("#lab-c21-lo");
  const c21Hi = root.querySelector("#lab-c21-hi");
  const c21Csv = root.querySelector("#lab-c21-csv");
  const c21Out = root.querySelector("#lab-c21-out");
  let customTicks = null;

  async function runC21(faultMode) {
    c21Out.className = "klab-out";
    c21Out.textContent = ko ? "Core 21 SIMD128 WebAssembly 실행 중..." : "Running Core 21 SIMD128 WebAssembly...";
    try {
      const lo = Number(c21Lo.value) >>> 0;
      const hi = Number(c21Hi.value) >>> 0;
      const payload = customTicks
        ? await callWorker("core21_custom", { values: customTicks, lo, hi, faultMode })
        : await callWorker("core21_bench", { n: Number(c21N.value), lo, hi, faultMode });
      const r = payload.result;
      const ok = faultMode === 0 ? (r.roundtrip_ok && r.scan_ok) : false;
      const badge = faultMode === 0 && ok
        ? (ko ? "VERIFIED · Core 21 WASM SIMD128 0-diff + 구역 지도 조회 일치" : "VERIFIED · Core 21 WASM SIMD128 0-diff + zone-map scan match")
        : faultMode === 1
          ? (ko ? `REJECTED · 구역 지도 변조를 from_raw가 거부 (${r.fault_detail})` : `REJECTED · from_raw rejected zone-map tamper (${r.fault_detail})`)
          : (ko ? `DETECTED · 압축 본문 1비트 반전 -> 원본 대조 불일치 ${r.bitflip_mismatches}건 (idx=${r.bitflip_first_idx})` : `DETECTED · 1-bit payload flip -> ${r.bitflip_mismatches} mismatches vs original (first idx=${r.bitflip_first_idx})`);
      c21Out.className = "klab-out " + (ok ? "is-pass" : "is-fail");
      const ratio = r.packed_words_bytes > 0 ? (r.raw_bytes / r.packed_words_bytes).toFixed(2) : "0";
      c21Out.textContent = [
        `[${badge}]`,
        `WASM binary : ${payload.wasmFile} (${payload.wasmBytes.toLocaleString()} B, simd=${r.simd}, sha256=${payload.wasmSha256.slice(0, 16)}…)`,
        (ko ? "압축 규모" : "Column") + `    : source=${r.source}, n=${r.n.toLocaleString()} u32 (${(r.raw_bytes / 1048576).toFixed(2)} MiB -> ${(r.packed_words_bytes / 1048576).toFixed(2)} MiB, ${ratio}x, blocks=${r.blocks})`,
        (ko ? "이 기기 실측" : "This device") + ` : build=${r.build_ms.toFixed(2)} ms | decode=${r.decode_ms.toFixed(2)} ms | filter=${r.filter_ms.toFixed(3)} ms | sum=${r.sum_ms.toFixed(3)} ms`,
        (ko ? "구역 지도" : "Zone map") + `   : range=[${r.lo}, ${r.hi}] | skipped=${r.blocks_skipped}/${r.blocks} blocks, full=${r.blocks_full}, decoded=${r.blocks_decoded}`,
        (ko ? "범위 검산" : "Scan check") + ` : count=${r.count} (ref=${r.ref_count}), sum=${r.sum} (ref=${r.ref_sum}), roundtrip_ok=${r.roundtrip_ok}`,
        `hashes      : words=${r.words_hash} | bits=${r.bits_hash} | bitmap=${r.bitmap_hash}`,
      ].join("\n");
      setReceipt("core21-simd", payload);
    } catch (err) {
      c21Out.className = "klab-out is-fail";
      c21Out.textContent = `ERROR: ${err.message}`;
    }
  }

  c21N?.addEventListener("change", () => { customTicks = null; if (c21Csv) c21Csv.value = ""; runC21(0); });
  root.querySelector("#lab-c21-run")?.addEventListener("click", () => runC21(0));
  root.querySelector("#lab-c21-f1")?.addEventListener("click", () => runC21(1));
  root.querySelector("#lab-c21-f2")?.addEventListener("click", () => runC21(2));
  c21Csv?.addEventListener("change", async () => {
    const file = c21Csv.files?.[0];
    if (!file) return;
    try {
      customTicks = parseUint32Csv(await file.text());
      let mn = customTicks[0];
      let mx = customTicks[0];
      for (let i = 1; i < customTicks.length; i += 1) {
        if (customTicks[i] < mn) mn = customTicks[i];
        if (customTicks[i] > mx) mx = customTicks[i];
      }
      const span = Math.max(1, Math.floor((mx - mn) * 0.25));
      c21Lo.value = String(mn + span);
      c21Hi.value = String(mx - span);
      await runC21(0);
    } catch (err) {
      c21Out.className = "klab-out is-fail";
      c21Out.textContent = `CSV ERROR: ${err.message}`;
    }
  });

  // ------------------------------------------------------------------- Tab 2, Rev 3 mode: frozen header
  const c21Mode = root.querySelector("#lab-c21-mode");
  const c21r3N = root.querySelector("#lab-c21r3-n");
  const c21r3Width = root.querySelector("#lab-c21r3-width");
  const c21r3Csv = root.querySelector("#lab-c21r3-csv");
  const c21r3Out = root.querySelector("#lab-c21r3-out");
  let rev3Values = null;

  async function runC21Rev3(faultMode) {
    if (!c21r3Out) return;
    c21r3Out.className = "klab-out";
    c21r3Out.textContent = ko ? "Core 21 Rev 3 WebAssembly 실행 중..." : "Running Core 21 Rev 3 WebAssembly...";
    try {
      const payload = rev3Values
        ? await callWorker("core21_rev3_custom", { values: rev3Values, faultMode })
        : await callWorker("core21_rev3_bench", { n: Number(c21r3N.value), width: Number(c21r3Width.value), seed: 17043, faultMode });
      const shown = formatCore21Rev3(payload, faultMode, ko);
      const good = (faultMode === 0 ? shown.verdict === "VERIFIED" : shown.verdict === "REJECTED") && shown.native !== "DIFFERS";
      c21r3Out.className = "klab-out " + (faultMode === 0 && good ? "is-pass" : "is-fail");
      c21r3Out.textContent = shown.text;
      setReceipt("core21-rev3", { ...payload, verdict: { engine: shown.verdict, native_parity: shown.native } });
    } catch (err) {
      c21r3Out.className = "klab-out is-fail";
      c21r3Out.textContent = `ERROR: ${err.message}`;
    }
  }

  let rev3Ran = false;
  function selectC21Mode(mode) {
    root.querySelectorAll("[data-c21-mode]").forEach((block) => { block.hidden = block.getAttribute("data-c21-mode") !== mode; });
    if (mode === "rev3" && !rev3Ran) { rev3Ran = true; runC21Rev3(0); }
  }
  c21Mode?.addEventListener("change", () => selectC21Mode(c21Mode.value));
  root.querySelector("#lab-c21r3-run")?.addEventListener("click", () => runC21Rev3(0));
  root.querySelector("#lab-c21r3-f1")?.addEventListener("click", () => runC21Rev3(1));
  root.querySelector("#lab-c21r3-f2")?.addEventListener("click", () => runC21Rev3(2));
  for (const sel of [c21r3N, c21r3Width]) {
    sel?.addEventListener("change", () => { rev3Values = null; if (c21r3Csv) c21r3Csv.value = ""; runC21Rev3(0); });
  }
  c21r3Csv?.addEventListener("change", async () => {
    const file = c21r3Csv.files?.[0];
    if (!file) return;
    try {
      rev3Values = parseUint32Csv(await file.text());
      await runC21Rev3(0);
    } catch (err) {
      c21r3Out.className = "klab-out is-fail";
      c21r3Out.textContent = `CSV ERROR: ${err.message}`;
    }
  });

  // ------------------------------------------------------------------------- Tab 3: Core 22 AAD
  const c22Preset = root.querySelector("#lab-c22-preset");
  const c22Spot = root.querySelector("#lab-c22-spot");
  const c22Strike = root.querySelector("#lab-c22-strike");
  const c22Vol0 = root.querySelector("#lab-c22-vol0");
  const c22Vol1 = root.querySelector("#lab-c22-vol1");
  const c22Out = root.querySelector("#lab-c22-out");

  async function runC22(faultMode) {
    c22Out.className = "klab-out";
    c22Out.textContent = ko ? "Core 22 AAD WebAssembly 실행 중..." : "Running Core 22 AAD WebAssembly...";
    try {
      const [steps, paths] = c22Preset.value.split(",").map(Number);
      const payload = await callWorker("core22_asian", {
        steps, paths,
        spot: Number(c22Spot.value) || 100,
        strike: Number(c22Strike.value) || 100,
        maturity: 1.0,
        volStart: Number(c22Vol0.value) || 0.18,
        volEnd: Number(c22Vol1.value) || 0.22,
        rateStart: 0.02,
        rateEnd: 0.04,
        faultMode,
      });
      const r = payload.result;
      if (faultMode === 1) {
        c22Out.className = "klab-out is-fail";
        c22Out.textContent = [
          `[${ko ? "REJECTED · 입력 배열 크기 불일치를 엔진이 예외 거부" : "REJECTED · Engine threw invalid_argument on curve length mismatch"}]`,
          `WASM binary : ${payload.wasmFile} (${payload.wasmBytes.toLocaleString()} B, sha256=${payload.wasmSha256.slice(0, 16)}…)`,
          `Exception   : ${r.fault_detail}`,
        ].join("\n");
        setReceipt("core22-aad", payload);
        return;
      }
      c22Out.className = "klab-out is-pass";
      const sampleRows = (r.curve_sample || []).map((row) =>
        `  step ${String(row.step).padStart(3)} | vol=${row.vol.toFixed(4)} | dvol=${row.dvol.toFixed(6).padStart(10)} | drate=${row.drate.toFixed(6).padStart(10)}`
      );
      c22Out.textContent = [
        `[${ko ? `VERIFIED · Core 22 AAD WASM 1회 역전파로 그릭스 ${r.greeks_count}개 산출` : `VERIFIED · Core 22 AAD WASM computed ${r.greeks_count} Greeks in 1 sweep`}]`,
        `WASM binary : ${payload.wasmFile} (${payload.wasmBytes.toLocaleString()} B, sha256=${payload.wasmSha256.slice(0, 16)}…)`,
        (ko ? "문제 규모" : "Schedule") + `   : steps=${r.steps}, paths=${r.paths.toLocaleString()}, inputs=${r.greeks_count} (spot + ${r.steps} vol + ${r.steps} rate)`,
        (ko ? "이 기기 실측" : "This device") + ` : price=${r.price_ms.toFixed(2)} ms | AAD(${r.greeks_count} Greeks)=${r.aad_ms.toFixed(2)} ms (${r.ratio.toFixed(2)}x price) | tape=${r.tape_nodes_per_path} nodes/path, peak=${r.tape_peak_bytes.toLocaleString()} B`,
        `Price / Delta : V=${r.price.toFixed(8)} (${r.price_hex}) | dspot=${r.dspot.toFixed(8)} | FD=${r.dspot_fd.toFixed(8)} | |diff|=${fmtSci(r.dspot_fd_diff)}`,
        `Hashes        : dvol_hash=${r.dvol_hash} (sum=${r.dvol_sum.toFixed(6)}) | drate_hash=${r.drate_hash} (sum=${r.drate_sum.toFixed(6)})`,
        "",
        "Term-structure sample:",
        ...sampleRows,
      ].join("\n");
      setReceipt("core22-aad", payload);
    } catch (err) {
      c22Out.className = "klab-out is-fail";
      c22Out.textContent = `ERROR: ${err.message}`;
    }
  }

  c22Preset?.addEventListener("change", () => runC22(0));
  root.querySelector("#lab-c22-run")?.addEventListener("click", () => runC22(0));
  root.querySelector("#lab-c22-f1")?.addEventListener("click", () => runC22(1));

  // ------------------------------------------------------------------------- Tab 4: PIT Leak Gatekeeper (JS Abbreviated Demo)
  const pitScenario = root.querySelector("#lab-pit-scenario");
  const pitOut = root.querySelector("#lab-pit-out");

  async function runPit(tamperCertificate) {
    if (!pitOut) return;
    pitOut.className = "klab-out";
    pitOut.textContent = ko ? "PIT 누설 관문 JS 축약 시연 실행 중..." : "Running PIT leak gatekeeper JS demo...";
    try {
      const scenario = pitScenario ? pitScenario.value : "clean_causal";
      const r = await runPitGatekeeperLab({ scenario, tamperCertificate: Boolean(tamperCertificate) });
      const intact = r.receipt.integrity === "VERIFIED_INTACT";
      const isPass = !tamperCertificate && intact && r.verdict !== "LEAK_BLOCKED";
      pitOut.className = "klab-out " + (isPass ? "is-pass" : "is-fail");
      const badge = tamperCertificate
        ? (ko ? `REJECTED · SHA-256 영수증 1B 변조 검출 (${r.receipt.integrity})` : `REJECTED · SHA-256 receipt 1B tamper detected (${r.receipt.integrity})`)
        : `${r.verdict} · ${ko ? "합성 자료 JS 축약 시연 (WebAssembly 제외 · 전략 성과 승인 제외)" : "Synthetic JS abbreviated demo (Not WASM · Not performance approval)"}`;
      const checkLines = r.checks.map((c) => `  [${c.passed ? "PASS" : "FAIL"}] ${c.gate_id.padEnd(5)} (${c.severity.padEnd(10)}) ${c.name} — ${formatPitCheckDetail(c, r.metrics, ko)}`);
      pitOut.textContent = [
        `[${badge}]`,
        (ko ? "실행 범위" : "Scope") + `      : ${formatPitScope(ko)}`,
        (ko ? "시나리오" : "Scenario") + `    : ${r.scenario} (nBars=${r.metrics.nBars}, nAssets=${r.metrics.nAssets}, elapsed=${r.elapsedMs} ms)`,
        (ko ? "영수증 검증" : "Receipt") + `     : algo=${r.receipt.algorithm}, integrity=${r.receipt.integrity}, sha256=${(r.receipt.hash || "none").slice(0, 16)}…`,
        "",
        ...checkLines,
      ].join("\n");
      latestReceipt = {
        schema: "vericull.browser-js-demo-receipt.v1",
        recorded_at_utc: new Date().toISOString(),
        host_scope: "this_device_browser_js_synthetic_demo",
        kernel: "pit-gatekeeper-js-demo-v1.1",
        abbreviated_demo_scope: true,
        omitted_gates: PIT_OMITTED_GATES,
        result: r,
      };
      if (receiptBox) {
        receiptBox.textContent = (ko ? "JS 축약 시연 SHA-256 영수증: " : "JS demo SHA-256 receipt: ") +
          `${r.receipt.integrity} · ${(r.receipt.hash || "none").slice(0, 16)}…`;
      }
      if (receiptBtn) receiptBtn.disabled = false;
    } catch (err) {
      pitOut.className = "klab-out is-fail";
      pitOut.textContent = `ERROR: ${err.message}`;
    }
  }

  pitScenario?.addEventListener("change", () => runPit(false));
  root.querySelector("#lab-pit-run")?.addEventListener("click", () => runPit(false));
  root.querySelector("#lab-pit-tamper")?.addEventListener("click", () => runPit(true));

  // Run initial Core 24 v6.8 real WASM solve on load; lazy-run Core 21, Core 22, and PIT demo on tab switch
  let c21Ran = false;
  let c22Ran = false;
  let pitRan = false;
  tabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      const k = btn.getAttribute("data-lab-tab");
      if (k === "c21" && !c21Ran) { c21Ran = true; if (c21Mode?.value === "rev3") selectC21Mode("rev3"); else runC21(0); }
      if (k === "c22" && !c22Ran) { c22Ran = true; runC22(0); }
      if (k === "pit" && !pitRan) { pitRan = true; runPit(false); }
    });
  });
  runC24(0);
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountWasmLab);
  } else {
    mountWasmLab();
  }
}
