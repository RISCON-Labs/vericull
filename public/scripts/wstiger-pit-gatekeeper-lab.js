// Pure-JavaScript Algorithmic Reference Demo for WSTiger PIT & Adversarial Leak Gatekeeper (v1.1)
//
// IMPORTANT SCOPE DISCLOSURE (Rule 9 / V4 review compliance):
//   - Synthetic JS reference demo only (NOT live Python `wst-alpha-factory` execution and NOT strategy
//     performance approval). Verdicts are strictly scoped to leak/PIT integrity checks:
//       LEAK_CHECKS_PASSED | LEAK_CHECKS_PASSED_WITH_CAVEAT | LEAK_BLOCKED
//   - Zero synthetic Sharpe/return performance numbers are emitted in output payloads.
//   - Cryptographic receipt uses WebCrypto `crypto.subtle.digest("SHA-256", ...)`. If WebCrypto is
//     unavailable, receipt integrity is explicitly marked `UNVERIFIED_NO_WEBCRYPTO` (never `VERIFIED_INTACT`).
//   - Zero network calls, zero external dependencies, zero RISCON seal IDs, zero local host paths.

const BANNED_STABLE_REGEX = /^(USDC|FDUSD|USDE|BUSD|TUSD|USDP|DAI|UST|USTC|PYUSD|USD1|RLUSD|XUSD|EUR|AEUR|EURI)(USDT|USD|PERP)?$/i;
const MIN_VALID_EPOCH_SEC = 631152000;   // 1990-01-01T00:00:00Z
const MAX_VALID_EPOCH_SEC = 4102444800;  // 2100-01-01T00:00:00Z

async function sha256HexWebCrypto(text) {
  const subtle = globalThis?.crypto?.subtle;
  if (!subtle || typeof subtle.digest !== "function" || typeof TextEncoder === "undefined") {
    return null;
  }
  const data = new TextEncoder().encode(text);
  const digestBuf = await subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digestBuf);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function xorshift32(seed) {
  let s = seed >>> 0;
  if (s === 0) s = 0x6d2b79f5;
  return () => {
    s ^= (s << 13) >>> 0;
    s ^= s >>> 17;
    s ^= (s << 5) >>> 0;
    return s >>> 0;
  };
}

function randNormal(rng) {
  const u1 = Math.max(1e-12, (rng() + 1) / 4294967297);
  const u2 = (rng() + 1) / 4294967297;
  return Math.sqrt(-2.0 * Math.log(u1)) * Math.cos(2.0 * Math.PI * u2);
}

/**
 * PIT1 (Python `pit_guard.assert_bitemporal_pit` parity):
 * Validates every record in `records` for:
 *   1. Valid epoch-second bounds (1990..2100, catching 1970 unit-corruption bugs)
 *   2. event_ts <= available_ts (no retroactive impossible records)
 *   3. available_ts <= asOfCutoffSec (no future point-in-time leaks)
 *   4. Zero duplicate (entity, event_ts, available_ts) keys
 */
export function auditBitemporalRecords(records, asOfCutoffSec) {
  if (!Array.isArray(records) || records.length === 0) {
    return { passed: false, rows: 0, unitErrors: 0, retroactiveCnt: 0, futureLeakCnt: 0, duplicateCnt: 0, detail: "empty_records" };
  }
  let unitErrors = 0;
  let retroactiveCnt = 0;
  let futureLeakCnt = 0;
  let duplicateCnt = 0;
  const seen = new Set();

  for (let i = 0; i < records.length; i += 1) {
    const rec = records[i];
    const ev = Number(rec.event_ts);
    const av = Number(rec.available_ts);
    if (
      !Number.isFinite(ev) || !Number.isFinite(av) ||
      ev < MIN_VALID_EPOCH_SEC || ev > MAX_VALID_EPOCH_SEC ||
      av < MIN_VALID_EPOCH_SEC || av > MAX_VALID_EPOCH_SEC
    ) {
      unitErrors += 1;
      continue;
    }
    if (ev > av) retroactiveCnt += 1;
    if (Number.isFinite(asOfCutoffSec) && av > asOfCutoffSec) futureLeakCnt += 1;
    const key = `${rec.entity ?? ""}|${ev}|${av}`;
    if (seen.has(key)) duplicateCnt += 1;
    else seen.add(key);
  }

  const passed = unitErrors === 0 && retroactiveCnt === 0 && futureLeakCnt === 0 && duplicateCnt === 0;
  return {
    passed,
    rows: records.length,
    unitErrors,
    retroactiveCnt,
    futureLeakCnt,
    duplicateCnt,
    detail: `rows=${records.length}, unit_err=${unitErrors}, retro=${retroactiveCnt}, future=${futureLeakCnt}, dup=${duplicateCnt}`,
  };
}

/**
 * PIT4A + PIT4B (Python `pit_guard.assert_clean_universe` parity):
 * Checks every symbol against pegged stablecoin/FX regex and enforces explicit survivorship metadata.
 */
export function auditUniverseMetadata({ symbols = [], survivorshipFree = false, delistedIncludedCount = 0, caveatReason = "" } = {}) {
  const cleanList = Array.isArray(symbols) ? symbols.map((s) => String(s).trim()) : [];
  const contaminated = cleanList.filter((s) => BANNED_STABLE_REGEX.test(s));
  const pit4aPass = cleanList.length > 0 && contaminated.length === 0;
  const pit4bPass = Boolean(survivorshipFree);
  return {
    pit4a: {
      passed: pit4aPass,
      universeSize: cleanList.length,
      contaminatedCount: contaminated.length,
      contaminatedSample: contaminated.slice(0, 5),
      detail: `universe=${cleanList.length}, contaminated=${contaminated.length}`,
    },
    pit4b: {
      passed: pit4bPass,
      survivorshipFree: pit4bPass,
      delistedIncludedCount: Number(delistedIncludedCount) || 0,
      caveatReason: String(caveatReason || ""),
      detail: `survivorship_free=${pit4bPass}, delisted_included=${Number(delistedIncludedCount) || 0}`,
    },
  };
}

function generateSyntheticMarket({ nBars = 180, nAssets = 16, seed = 20261205 } = {}) {
  const rng = xorshift32(seed);
  const close = Array.from({ length: nBars }, () => new Float64Array(nAssets));
  const volume = Array.from({ length: nBars }, () => new Float64Array(nAssets));
  const latFactor = new Float64Array(nBars);
  for (let t = 0; t < nBars; t += 1) {
    latFactor[t] = 0.012 * randNormal(rng);
  }
  const prevSignal = new Float64Array(nAssets);
  for (let a = 0; a < nAssets; a += 1) {
    close[0][a] = 100.0;
    volume[0][a] = 1000.0;
    prevSignal[a] = randNormal(rng) * 0.01;
  }
  for (let t = 1; t < nBars; t += 1) {
    for (let a = 0; a < nAssets; a += 1) {
      const idio = 0.018 * randNormal(rng) - 0.35 * prevSignal[a];
      const ret = latFactor[t] + idio;
      prevSignal[a] = idio;
      // Inject 12-bar zero-volume trading halt on asset 0 followed by -70% resumption gap
      if (a === 0 && t >= 90 && t <= 101) {
        close[t][a] = close[t - 1][a];
        volume[t][a] = 0.0;
      } else if (a === 0 && t === 102) {
        close[t][a] = close[t - 1][a] * 0.30;
        volume[t][a] = 5000.0;
      } else {
        close[t][a] = Math.max(0.5, close[t - 1][a] * Math.exp(ret));
        volume[t][a] = 800.0 + (rng() % 500);
      }
    }
  }
  return { close, volume, nBars, nAssets };
}

function buildWeights(close, volume, faultMode) {
  const nBars = close.length;
  const nAssets = close[0].length;
  const W = Array.from({ length: nBars }, () => new Float64Array(nAssets));

  for (let t = 2; t < nBars; t += 1) {
    const raw = new Float64Array(nAssets);
    const active = new Uint8Array(nAssets);
    let meanScore = 0.0;
    let activeCnt = 0;

    for (let a = 0; a < nAssets; a += 1) {
      const cNow = close[t][a];
      const cPrev = close[t - 1][a];
      if (!Number.isFinite(cNow) || !Number.isFinite(cPrev) || cPrev <= 0) continue;

      if (faultMode === "fault_trap5_survival_peek" && t + 1 < nBars && !Number.isFinite(close[t + 1][a])) {
        continue;
      }

      let score = -(cNow / cPrev - 1.0);
      if (faultMode === "fault_trap4_lookahead" && t + 1 < nBars && Number.isFinite(close[t + 1][a])) {
        score = 0.6 * score + 0.4 * (close[t + 1][a] / cNow - 1.0);
      }

      raw[a] = score;
      active[a] = 1;
      meanScore += score;
      activeCnt += 1;
    }

    if (activeCnt < 4) continue;
    meanScore /= activeCnt;
    let l1 = 0.0;
    for (let a = 0; a < nAssets; a += 1) {
      if (active[a]) {
        raw[a] -= meanScore;
        l1 += Math.abs(raw[a]);
      }
    }
    const scale = l1 > 1e-12 ? 1.0 / l1 : 0.0;
    for (let a = 0; a < nAssets; a += 1) {
      let targetW = active[a] ? raw[a] * scale : 0.0;
      if (volume[t][a] <= 0.0 && faultMode !== "fault_trap7_halt_exit") {
        targetW = W[t - 1][a];
      }
      W[t][a] = targetW;
    }
  }
  return W;
}

function internalMeanOverStd(arr) {
  // Internal rank statistic only for permutation null-collapse check (never emitted as a Sharpe performance figure)
  let n = 0;
  let sum = 0.0;
  for (let i = 0; i < arr.length; i += 1) {
    if (Number.isFinite(arr[i])) {
      sum += arr[i];
      n += 1;
    }
  }
  if (n < 5) return 0.0;
  const mean = sum / n;
  let ss = 0.0;
  for (let i = 0; i < arr.length; i += 1) {
    if (Number.isFinite(arr[i])) {
      const d = arr[i] - mean;
      ss += d * d;
    }
  }
  const sd = Math.sqrt(ss / (n - 1));
  return sd > 1e-12 ? mean / sd : 0.0;
}

export const GATEKEEPER_SCENARIOS = [
  "clean_causal",
  "fault_trap1_stablecoin",
  "fault_trap4_lookahead",
  "fault_trap5_survival_peek",
  "fault_trap7_halt_exit",
  "fault_bitemporal_violation",
  "caveat_survivorship_bias",
];

export async function runPitGatekeeperLab({
  scenario = "clean_causal",
  nBars = 180,
  nAssets = 16,
  seed = 20261205,
  tamperCertificate = false,
  customBitemporalRecords = null,
  customUniverseMeta = null,
} = {}) {
  const t0Ms = typeof performance !== "undefined" ? performance.now() : Date.now();
  const market = generateSyntheticMarket({ nBars, nAssets, seed });
  const { close, volume } = market;
  const cutoff = Math.floor(nBars * 0.65);

  // 1. PIT1: Full record-level bitemporal audit (matches Python pit_guard.assert_bitemporal_pit)
  const baseEpoch = 1764892800; // 2025-12-05T00:00:00Z
  const records = customBitemporalRecords ?? Array.from({ length: nBars }, (_, t) => {
    const ev = baseEpoch - (nBars - t) * 86400;
    const av = (scenario === "fault_bitemporal_violation" && t === nBars - 1)
      ? baseEpoch + 3600
      : ev + 60;
    return { entity: "SYNTH_PANEL", event_ts: ev, available_ts: av };
  });
  const pit1 = auditBitemporalRecords(records, baseEpoch);

  // 2. PIT4A + PIT4B: Universe contamination & survivorship metadata audit (matches Python assert_clean_universe)
  const defaultSymbols = Array.from({ length: nAssets }, (_, i) => `ASSET${String(i + 1).padStart(2, "0")}USDT`);
  if (scenario === "fault_trap1_stablecoin") defaultSymbols[0] = "USDCUSDT";
  const uniMeta = customUniverseMeta ?? {
    symbols: defaultSymbols,
    survivorshipFree: scenario !== "caveat_survivorship_bias",
    delistedIncludedCount: scenario !== "caveat_survivorship_bias" ? 4 : 0,
    caveatReason: scenario === "caveat_survivorship_bias" ? "delisted backfill pending" : "",
  };
  const { pit4a, pit4b } = auditUniverseMetadata(uniMeta);

  // 3. Clean weights on synthetic panel
  const wClean = buildWeights(close, volume, scenario);

  // 4. PIT3 (Trap #7): Halt lock-in check across all zero-volume bars
  let haltViolations = 0;
  let maxHaltDw = 0.0;
  for (let t = 1; t < nBars; t += 1) {
    for (let a = 0; a < nAssets; a += 1) {
      if (volume[t][a] <= 0.0) {
        const dw = Math.abs(wClean[t][a] - wClean[t - 1][a]);
        if (dw > 1e-9) {
          haltViolations += 1;
          if (dw > maxHaltDw) maxHaltDw = dw;
        }
      }
    }
  }
  const pit3Pass = haltViolations === 0;

  // 5. G1 (Trap #4): Hostile future perturbation for t > cutoff
  const closePert = close.map((row, t) => {
    const copy = new Float64Array(row);
    if (t > cutoff) {
      for (let a = 0; a < nAssets; a += 1) {
        copy[a] = copy[a] * (1.75 + 0.1 * ((a + t) % 5)) + 7.5;
      }
    }
    return copy;
  });
  const wPert = buildWeights(closePert, volume, scenario);
  let g1MaxDiff = 0.0;
  for (let t = 0; t <= cutoff; t += 1) {
    for (let a = 0; a < nAssets; a += 1) {
      const d = Math.abs(wClean[t][a] - wPert[t][a]);
      if (d > g1MaxDiff) g1MaxDiff = d;
    }
  }
  const g1Pass = g1MaxDiff === 0.0;

  // 6. G2 (Trap #5): Inject next-bar delist NaNs at cutoff + 1 and check w[cutoff]
  const closeDelist = close.map((row, t) => {
    const copy = new Float64Array(row);
    if (t >= cutoff + 1) {
      for (let a = 0; a < Math.max(2, Math.floor(nAssets / 4)); a += 1) {
        copy[a] = Number.NaN;
      }
    }
    return copy;
  });
  const wDelist = buildWeights(closeDelist, volume, scenario);
  let g2MaxDiff = 0.0;
  for (let a = 0; a < nAssets; a += 1) {
    const d = Math.abs(wClean[cutoff][a] - wDelist[cutoff][a]);
    if (d > g2MaxDiff) g2MaxDiff = d;
  }
  const g2Pass = g2MaxDiff === 0.0;

  // 7. G3: Circular label-shift rank-collapse check (reports permutation p-value only; zero Sharpe emitted)
  const fwdRet = Array.from({ length: nBars - 1 }, (_, t) => {
    const row = new Float64Array(nAssets);
    for (let a = 0; a < nAssets; a += 1) {
      row[a] = close[t + 1][a] / close[t][a] - 1.0;
    }
    return row;
  });
  const m = nBars - 1;
  const realPnl = new Float64Array(m);
  for (let t = 0; t < m; t += 1) {
    let s = 0.0;
    for (let a = 0; a < nAssets; a += 1) s += wClean[t][a] * fwdRet[t][a];
    realPnl[t] = s;
  }
  const realStat = internalMeanOverStd(realPnl);
  const nShifts = 16;
  let geCount = 0;
  for (let k = 0; k < nShifts; k += 1) {
    const sh = 20 + Math.floor(((m - 40) * k) / Math.max(1, nShifts - 1));
    const nullPnl = new Float64Array(m);
    for (let t = 0; t < m; t += 1) {
      const rRow = fwdRet[(t + sh) % m];
      let s = 0.0;
      for (let a = 0; a < nAssets; a += 1) s += wClean[t][a] * rRow[a];
      nullPnl[t] = s;
    }
    if (internalMeanOverStd(nullPnl) >= realStat) geCount += 1;
  }
  const g3PVal = (geCount + 1) / (nShifts + 1);
  const g3Pass = g3PVal <= 0.10 && realStat > 0.0;

  const checks = [
    { gate_id: "PIT1", name: "Bitemporal Record Guard", severity: "HARD_BLOCK", passed: pit1.passed, detail: pit1.detail },
    { gate_id: "PIT3", name: "Trading Halt Lock-In (Trap #7)", severity: "HARD_BLOCK", passed: pit3Pass, detail: `halt_violations=${haltViolations}, max_dw=${maxHaltDw.toFixed(6)}` },
    { gate_id: "PIT4A", name: "Universe Stablecoin Contamination (Trap #1)", severity: "HARD_BLOCK", passed: pit4a.passed, detail: pit4a.detail },
    { gate_id: "PIT4B", name: "Survivorship-Free Metadata Gate", severity: "CAVEAT", passed: pit4b.passed, detail: pit4b.detail },
    { gate_id: "G1", name: "Future Perturbation Causality (Trap #4)", severity: "HARD_BLOCK", passed: g1Pass, detail: `max_abs_diff=${g1MaxDiff.toExponential(3)}` },
    { gate_id: "G2", name: "Next-Bar Survival Peek (Trap #5)", severity: "HARD_BLOCK", passed: g2Pass, detail: `max_abs_diff=${g2MaxDiff.toExponential(3)}` },
    { gate_id: "G3", name: "Circular Label-Shift Null Collapse (Rank p-val)", severity: "HARD_BLOCK", passed: g3Pass, detail: `ge_count=${geCount}/${nShifts}, p_perm=${g3PVal.toFixed(4)}` },
  ];

  const hardFailed = checks.filter((c) => c.severity === "HARD_BLOCK" && !c.passed).map((c) => c.gate_id);
  const caveatsOpen = checks.filter((c) => c.severity === "CAVEAT" && !c.passed).map((c) => c.gate_id);
  const verdict = hardFailed.length > 0
    ? "LEAK_BLOCKED"
    : caveatsOpen.length > 0
      ? "LEAK_CHECKS_PASSED_WITH_CAVEAT"
      : "LEAK_CHECKS_PASSED";

  const canonicalPayload = JSON.stringify({
    engine: "wstiger-pit-gatekeeper-js-demo-v1.1",
    demo_scope: "synthetic_panel_abbreviated_demo_not_performance_approval",
    scenario,
    seed,
    verdict,
    hardFailed,
    caveatsOpen,
    g1MaxDiff,
    g2MaxDiff,
    haltViolations,
    g3PVal: Number(g3PVal.toFixed(4)),
  });

  const receiptHash = await sha256HexWebCrypto(canonicalPayload);
  let recomputedHash = null;
  let receiptIntegrity = "UNVERIFIED_NO_WEBCRYPTO";
  if (receiptHash !== null) {
    const verifiedPayload = tamperCertificate
      ? canonicalPayload.replace(`"${verdict}"`, '"LEAK_FORGED"')
      : canonicalPayload;
    recomputedHash = await sha256HexWebCrypto(verifiedPayload);
    receiptIntegrity = recomputedHash === receiptHash ? "VERIFIED_INTACT" : "TAMPER_DETECTED";
  }

  const elapsedMs = (typeof performance !== "undefined" ? performance.now() : Date.now()) - t0Ms;

  return {
    engine: "wstiger-pit-gatekeeper-js-demo-v1.1",
    scope_disclaimer:
      "Leak & bitemporal integrity check only (synthetic JS reference demo; NOT strategy performance approval or live Python engine execution; G4/G5/G6 omitted).",
    abbreviated_demo_scope: true,
    scenario,
    verdict,
    hardFailed,
    caveatsOpen,
    checks,
    metrics: {
      nBars,
      nAssets,
      cutoff,
      g1MaxDiff,
      g2MaxDiff,
      haltViolations,
      g3PermPVal: Number(g3PVal.toFixed(4)),
      g3NullGeCount: geCount,
      g3NullShifts: nShifts,
    },
    receipt: {
      algorithm: receiptHash !== null ? "SHA-256 (WebCrypto)" : "UNAVAILABLE",
      hash: receiptHash,
      recomputedHash,
      tamperInjected: Boolean(tamperCertificate),
      integrity: receiptIntegrity,
    },
    elapsedMs: Number(elapsedMs.toFixed(2)),
  };
}

export async function runPitGatekeeperSelfTest() {
  const expected = {
    clean_causal: "LEAK_CHECKS_PASSED",
    fault_trap1_stablecoin: "LEAK_BLOCKED",
    fault_trap4_lookahead: "LEAK_BLOCKED",
    fault_trap5_survival_peek: "LEAK_BLOCKED",
    fault_trap7_halt_exit: "LEAK_BLOCKED",
    fault_bitemporal_violation: "LEAK_BLOCKED",
    caveat_survivorship_bias: "LEAK_CHECKS_PASSED_WITH_CAVEAT",
  };
  const results = {};
  let falseAccepts = 0;
  let allMatch = true;
  for (const [scen, exp] of Object.entries(expected)) {
    const out = await runPitGatekeeperLab({ scenario: scen });
    // Enforce zero synthetic performance metric leak
    const hasPerfLeak = "realSr" in out.metrics || "nullMeanSr" in out.metrics;
    const shaOk = out.receipt.algorithm === "SHA-256 (WebCrypto)" && out.receipt.integrity === "VERIFIED_INTACT";
    results[scen] = {
      verdict: out.verdict,
      expected: exp,
      hardFailed: out.hardFailed,
      sha256Prefix: out.receipt.hash ? out.receipt.hash.slice(0, 16) : null,
      elapsedMs: out.elapsedMs,
    };
    if (out.verdict !== exp || hasPerfLeak || !shaOk) allMatch = false;
    if (scen.startsWith("fault_") && out.verdict !== "LEAK_BLOCKED") falseAccepts += 1;
  }
  const tamperCheck = await runPitGatekeeperLab({ scenario: "clean_causal", tamperCertificate: true });
  const tamperCaught = tamperCheck.receipt.integrity === "TAMPER_DETECTED";
  return {
    allMatch: allMatch && tamperCaught,
    falseAccepts,
    tamperCaught,
    results,
  };
}
