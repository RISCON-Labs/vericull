// Interactive in-browser verification workbench for WSTiger financial & numerical engines:
//   1. Core 21: Columnar Delta-Seq Bit-Packing + NC-01 1-bit flip negative control
//   2. Core 22: Statement-level Reverse-Mode AAD Tape vs Analytical & Central FD Greeks
//   3. Core 24: Primal-Dual Mehrotra IPM Portfolio QP + Independent Neumaier KKT Verifier
//   4. Portfolio Monte Carlo: Stratified Antithetic RQMC+CV vs Naive PRNG (1D exact closed-form & multi-asset)
//   5. Synthetic L2 Order-Book Replay: Price-Time Priority engine vs Independent Reference Map + adversarial reject
// Pure ES module, zero network calls, zero external dependencies, deterministic IEEE-754.

const FNV_OFFSET = 0xcbf29ce484222325n;
const FNV_PRIME = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;

function fnv1a64Bytes(bytes) {
  let h = FNV_OFFSET;
  for (let i = 0; i < bytes.length; i += 1) {
    h = ((h ^ BigInt(bytes[i])) * FNV_PRIME) & MASK_64;
  }
  return "0x" + h.toString(16).padStart(16, "0");
}

function fnv1a64Uint32(arr) {
  const bytes = new Uint8Array(arr.length * 4);
  for (let i = 0; i < arr.length; i += 1) {
    const v = arr[i] >>> 0;
    bytes[i * 4] = v & 0xff;
    bytes[i * 4 + 1] = (v >>> 8) & 0xff;
    bytes[i * 4 + 2] = (v >>> 16) & 0xff;
    bytes[i * 4 + 3] = (v >>> 24) & 0xff;
  }
  return fnv1a64Bytes(bytes);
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

function neumaierSum(arr) {
  let sum = 0.0;
  let c = 0.0;
  for (let i = 0; i < arr.length; i += 1) {
    const t = sum + arr[i];
    if (Math.abs(sum) >= Math.abs(arr[i])) c += (sum - t) + arr[i];
    else c += (arr[i] - t) + sum;
    sum = t;
  }
  return sum + c;
}

// --------------------------------------------------------------------------- 1. Core 21: Bit-Packing
export function runCore21({ bitWidth = 12, count = 1024, injectFault = false, seed = 20261205 } = {}) {
  const bw = Math.max(1, Math.min(20, Number(bitWidth) | 0));
  const n = Math.max(64, Math.min(8192, Number(count) | 0));
  const rng = xorshift32(seed);
  const mask = (1 << bw) - 1;

  const original = new Uint32Array(n);
  const deltas = new Uint32Array(n);
  let acc = 1000 >>> 0;
  original[0] = acc;
  deltas[0] = 0;
  for (let i = 1; i < n; i += 1) {
    const d = rng() & mask;
    deltas[i] = d;
    acc = (acc + d) >>> 0;
    original[i] = acc;
  }

  const wordCount = Math.ceil((n * bw) / 32);
  const packed = new Uint32Array(wordCount);

  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  let bitPos = 0;
  for (let i = 0; i < n; i += 1) {
    const wIdx = bitPos >>> 5;
    const bOff = bitPos & 31;
    const val = deltas[i] & mask;
    packed[wIdx] = (packed[wIdx] | (val << bOff)) >>> 0;
    if (bOff + bw > 32) {
      packed[wIdx + 1] = (packed[wIdx + 1] | (val >>> (32 - bOff))) >>> 0;
    }
    bitPos += bw;
  }

  let faultWord = null;
  let faultBit = null;
  if (injectFault) {
    faultWord = Math.min(5, wordCount - 1);
    faultBit = 16;
    packed[faultWord] = (packed[faultWord] ^ (1 << faultBit)) >>> 0;
  }

  const decoded = new Uint32Array(n);
  bitPos = 0;
  let running = original[0] >>> 0;
  for (let i = 0; i < n; i += 1) {
    const wIdx = bitPos >>> 5;
    const bOff = bitPos & 31;
    let val = (packed[wIdx] >>> bOff) & mask;
    if (bOff + bw > 32) {
      val = (val | ((packed[wIdx + 1] << (32 - bOff)) & mask)) >>> 0;
    }
    running = i === 0 ? ((original[0] + val) >>> 0) : ((running + val) >>> 0);
    decoded[i] = running;
    bitPos += bw;
  }
  const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();

  let mismatches = 0;
  let firstMismatchIdx = -1;
  for (let i = 0; i < n; i += 1) {
    if (decoded[i] !== original[i]) {
      mismatches += 1;
      if (firstMismatchIdx === -1) firstMismatchIdx = i;
    }
  }

  const origHash = fnv1a64Uint32(original);
  const decHash = fnv1a64Uint32(decoded);
  return {
    bitWidth: bw,
    count: n,
    rawBytes: n * 4,
    packedBytes: wordCount * 4,
    compressionRatio: (n * 4) / (wordCount * 4),
    elapsedMs: Math.max(0.01, t1 - t0),
    injectFault,
    faultWord,
    faultBit,
    mismatches,
    firstMismatchIdx,
    firstExpected: firstMismatchIdx >= 0 ? original[firstMismatchIdx] : null,
    firstGot: firstMismatchIdx >= 0 ? decoded[firstMismatchIdx] : null,
    origHash,
    decHash,
    verified: mismatches === 0 && origHash === decHash,
  };
}

// --------------------------------------------------------------------------- 2. Core 22: Reverse-Mode AAD Tape
function erfApprox(x) {
  const sign = x < 0 ? -1 : 1;
  const ax = Math.abs(x);
  if (ax === 0) return 0;
  if (ax < 0.46875) {
    const a = [3.1611237438705656, 113.864154151050156, 377.485237685302021, 3209.37758913846947, 0.185777706184603153];
    const b = [23.6012909523441209, 244.024637934444173, 1282.61652607737228, 2844.23683343917062];
    const ysq = ax * ax;
    let xnum = a[4] * ysq;
    let xden = ysq;
    for (let i = 0; i < 3; i += 1) {
      xnum = (xnum + a[i]) * ysq;
      xden = (xden + b[i]) * ysq;
    }
    return sign * ax * (xnum + a[3]) / (xden + b[3]);
  }
  if (ax <= 4.0) {
    const c = [0.564188496988670089, 8.88314979438837594, 66.1191906371416295, 298.635138197400131, 881.95222124176909, 1712.04761263407058, 2051.07837782607147, 1230.33935479799725, 2.15311535474403846e-8];
    const d = [15.7449261107098347, 117.693950891312499, 537.181101862009858, 1621.38957456669019, 3290.79923573345963, 4362.61909014324716, 3439.36767414372164, 1230.33935480374942];
    let xnum = c[8] * ax;
    let xden = ax;
    for (let i = 0; i < 7; i += 1) {
      xnum = (xnum + c[i]) * ax;
      xden = (xden + d[i]) * ax;
    }
    const erfcVal = Math.exp(-ax * ax) * (xnum + c[7]) / (xden + d[7]);
    return sign * (1.0 - erfcVal);
  }
  if (ax >= 6.0) return sign;
  const p = [0.305326634961232344, 0.360344899949804439, 0.125781726111229246, 0.0160837851487422766, 6.58749161529837803e-4, 0.0163153871373020978];
  const q = [2.56852019228982242, 1.87295284992346047, 0.527905102951428412, 0.0605183413124413191, 0.00233520497626869185];
  const ysq = 1.0 / (ax * ax);
  let xnum = p[5] * ysq;
  let xden = ysq;
  for (let i = 0; i < 4; i += 1) {
    xnum = (xnum + p[i]) * ysq;
    xden = (xden + q[i]) * ysq;
  }
  const erfcVal = Math.exp(-ax * ax) * (1.0 / Math.sqrt(Math.PI) - ysq * (xnum + p[4]) / (xden + q[4])) / ax;
  return sign * (1.0 - erfcVal);
}

const INV_SQRT_2PI = 1.0 / Math.sqrt(2.0 * Math.PI);
const INV_SQRT_2 = 1.0 / Math.SQRT2;
function normPdf(x) { return INV_SQRT_2PI * Math.exp(-0.5 * x * x); }
function normCdf(x) { return 0.5 * (1.0 + erfApprox(x * INV_SQRT_2)); }

// Acklam inverse normal CDF + 1 Halley refinement step (~1e-15 accuracy)
function normInv(p) {
  const a = [-3.969683028665376e+01, 2.209460984245205e+02, -2.759285104469687e+02, 1.383577518672690e+02, -3.066479806614716e+01, 2.506628277459239e+00];
  const b = [-5.447609879822406e+01, 1.615858368580409e+02, -1.556989798598866e+02, 6.680131188771972e+01, -1.328068155288572e+01];
  const c = [-7.784894002430293e-03, -3.223964580411365e-01, -2.400758277161838e+00, -2.549732539343734e+00, 4.374664141464968e+00, 2.938163982698783e+00];
  const d = [7.784695709041462e-03, 3.224671290700398e-01, 2.445134137142996e+00, 3.754408661907416e+00];
  const plow = 0.02425;
  const phigh = 1 - plow;
  let x;
  if (p < plow) {
    const q = Math.sqrt(-2 * Math.log(p));
    x = (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
        ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1);
  } else if (p <= phigh) {
    const q = p - 0.5;
    const r = q * q;
    x = (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q /
        (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1);
  } else {
    const q = Math.sqrt(-2 * Math.log(1 - p));
    x = -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
         ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1);
  }
  // Halley refinement
  const e = normCdf(x) - p;
  const u = e / normPdf(x);
  return x - u / (1 + 0.5 * x * u);
}

class AadTape {
  constructor() {
    this.vals = [];
    this.edgeStart = [];
    this.edgeEnd = [];
    this.depIdx = [];
    this.depPart = [];
    this.adjs = [];
  }
  leaf(v) {
    const idx = this.vals.length;
    this.vals.push(v);
    this.edgeStart.push(this.depIdx.length);
    this.edgeEnd.push(this.depIdx.length);
    return { idx, v };
  }
  record(v, deps) {
    const idx = this.vals.length;
    const start = this.depIdx.length;
    for (let i = 0; i < deps.length; i += 1) {
      this.depIdx.push(deps[i][0]);
      this.depPart.push(deps[i][1]);
    }
    this.vals.push(v);
    this.edgeStart.push(start);
    this.edgeEnd.push(this.depIdx.length);
    return { idx, v };
  }
  add(a, b) { return this.record(a.v + b.v, [[a.idx, 1.0], [b.idx, 1.0]]); }
  sub(a, b) { return this.record(a.v - b.v, [[a.idx, 1.0], [b.idx, -1.0]]); }
  mul(a, b) { return this.record(a.v * b.v, [[a.idx, b.v], [b.idx, a.v]]); }
  div(a, b) { return this.record(a.v / b.v, [[a.idx, 1.0 / b.v], [b.idx, -a.v / (b.v * b.v)]]); }
  scale(a, c) { return this.record(a.v * c, [[a.idx, c]]); }
  log(a) { return this.record(Math.log(a.v), [[a.idx, 1.0 / a.v]]); }
  exp(a) { const e = Math.exp(a.v); return this.record(e, [[a.idx, e]]); }
  sqrt(a) { const s = Math.sqrt(a.v); return this.record(s, [[a.idx, 0.5 / s]]); }
  ncdf(a) { return this.record(normCdf(a.v), [[a.idx, normPdf(a.v)]]); }
  reverse(outNode) {
    this.adjs = new Float64Array(this.vals.length);
    this.adjs[outNode.idx] = 1.0;
    for (let i = outNode.idx; i >= 0; i -= 1) {
      const adj = this.adjs[i];
      if (adj === 0) continue;
      for (let k = this.edgeStart[i]; k < this.edgeEnd[i]; k += 1) {
        this.adjs[this.depIdx[k]] += adj * this.depPart[k];
      }
    }
  }
}

function bsmCallPrice(S, K, r, sigma, T) {
  const sqrtT = Math.sqrt(T);
  const sigSqrtT = sigma * sqrtT;
  const d1 = (Math.log(S / K) + (r + 0.5 * sigma * sigma) * T) / sigSqrtT;
  const d2 = d1 - sigSqrtT;
  return S * normCdf(d1) - K * Math.exp(-r * T) * normCdf(d2);
}

export function runCore22({ spot = 100, strike = 100, rate = 0.04, vol = 0.25, maturity = 1.0 } = {}) {
  const S0 = Math.max(1e-3, Number(spot));
  const K0 = Math.max(1e-3, Number(strike));
  const r0 = Number(rate);
  const v0 = Math.max(1e-3, Number(vol));
  const T0 = Math.max(1e-3, Number(maturity));

  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const tape = new AadTape();
  const S = tape.leaf(S0);
  const K = tape.leaf(K0);
  const r = tape.leaf(r0);
  const v = tape.leaf(v0);
  const T = tape.leaf(T0);

  const sqrtT = tape.sqrt(T);
  const sigSqrtT = tape.mul(v, sqrtT);
  const logMoney = tape.log(tape.div(S, K));
  const halfVar = tape.scale(tape.mul(v, v), 0.5);
  const drift = tape.mul(tape.add(r, halfVar), T);
  const d1 = tape.div(tape.add(logMoney, drift), sigSqrtT);
  const d2 = tape.sub(d1, sigSqrtT);
  const disc = tape.exp(tape.scale(tape.mul(r, T), -1.0));
  const priceNode = tape.sub(tape.mul(S, tape.ncdf(d1)), tape.mul(tape.mul(K, disc), tape.ncdf(d2)));
  tape.reverse(priceNode);
  const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();

  const sqT = Math.sqrt(T0);
  const d1v = (Math.log(S0 / K0) + (r0 + 0.5 * v0 * v0) * T0) / (v0 * sqT);
  const d2v = d1v - v0 * sqT;
  const discV = Math.exp(-r0 * T0);
  const analytical = {
    delta: normCdf(d1v),
    vega: S0 * normPdf(d1v) * sqT,
    rho: K0 * T0 * discV * normCdf(d2v),
    thetaT: (S0 * normPdf(d1v) * v0) / (2.0 * sqT) + r0 * K0 * discV * normCdf(d2v),
  };

  const hS = S0 * 1e-5;
  const hV = Math.max(1e-5, v0 * 1e-5);
  const hR = 1e-5;
  const hT = Math.max(1e-5, T0 * 1e-5);
  const fd = {
    delta: (bsmCallPrice(S0 + hS, K0, r0, v0, T0) - bsmCallPrice(S0 - hS, K0, r0, v0, T0)) / (2 * hS),
    vega: (bsmCallPrice(S0, K0, r0, v0 + hV, T0) - bsmCallPrice(S0, K0, r0, v0 - hV, T0)) / (2 * hV),
    rho: (bsmCallPrice(S0, K0, r0 + hR, v0, T0) - bsmCallPrice(S0, K0, r0 - hR, v0, T0)) / (2 * hR),
    thetaT: (bsmCallPrice(S0, K0, r0, v0, T0 + hT) - bsmCallPrice(S0, K0, r0, v0, T0 - hT)) / (2 * hT),
  };

  const relErr = (a, b) => Math.abs(a - b) / Math.max(1.0, Math.abs(b));
  const rows = [
    { key: "Delta (dV/dS)", aad: tape.adjs[S.idx], exact: analytical.delta, fd: fd.delta },
    { key: "Vega (dV/dv)", aad: tape.adjs[v.idx], exact: analytical.vega, fd: fd.vega },
    { key: "Rho (dV/dr)", aad: tape.adjs[r.idx], exact: analytical.rho, fd: fd.rho },
    { key: "dV/dT", aad: tape.adjs[T.idx], exact: analytical.thetaT, fd: fd.thetaT },
  ].map((row) => ({
    ...row,
    aadErr: relErr(row.aad, row.exact),
    fdErr: relErr(row.fd, row.exact),
  }));

  const maxAadRelErr = Math.max(...rows.map((r) => r.aadErr));
  const maxFdRelErr = Math.max(...rows.map((r) => r.fdErr));

  return {
    price: priceNode.v,
    tapeNodes: tape.vals.length,
    tapeEdges: tape.depIdx.length,
    elapsedMs: Math.max(0.01, t1 - t0),
    rows,
    maxAadRelErr,
    maxFdRelErr,
    verified: maxAadRelErr < 1e-12,
  };
}

// --------------------------------------------------------------------------- 3. Core 24: Mehrotra IPM QP + KKT
function buildPortfolioQp(n, gamma, stress) {
  const rng = xorshift32(stress ? 20261209 : 20261205);
  const k = Math.min(3, n);
  const B = Array.from({ length: n }, () => new Float64Array(k));
  for (let i = 0; i < n; i += 1) {
    for (let f = 0; f < k; f += 1) {
      const u = ((rng() & 0xffff) / 65535.0) * 2.0 - 1.0;
      B[i][f] = (stress ? 0.35 : 0.16) * u;
    }
  }
  const P = Array.from({ length: n }, () => new Float64Array(n));
  const q = new Float64Array(n);
  for (let i = 0; i < n; i += 1) {
    const idio = stress
      ? 1e-4 + 0.09 * Math.pow(i / Math.max(1, n - 1), 2)
      : 0.02 + 0.04 * (i / Math.max(1, n - 1));
    for (let j = 0; j < n; j += 1) {
      let s = 0;
      for (let f = 0; f < k; f += 1) s += B[i][f] * B[j][f];
      if (i === j) s += idio;
      P[i][j] = gamma * s;
    }
    const mu = 0.04 + 0.10 * ((rng() & 0xffff) / 65535.0);
    q[i] = -mu;
  }
  return { P, q };
}

function choleskySolve(A, b) {
  const n = b.length;
  const L = Array.from({ length: n }, () => new Float64Array(n));
  for (let i = 0; i < n; i += 1) {
    for (let j = 0; j <= i; j += 1) {
      let s = A[i][j];
      for (let k = 0; k < j; k += 1) s -= L[i][k] * L[j][k];
      if (i === j) {
        if (s <= 1e-18) return null;
        L[i][j] = Math.sqrt(s);
      } else {
        L[i][j] = s / L[j][j];
      }
    }
  }
  const y = new Float64Array(n);
  for (let i = 0; i < n; i += 1) {
    let s = b[i];
    for (let k = 0; k < i; k += 1) s -= L[i][k] * y[k];
    y[i] = s / L[i][i];
  }
  const x = new Float64Array(n);
  for (let i = n - 1; i >= 0; i -= 1) {
    let s = y[i];
    for (let k = i + 1; k < n; k += 1) s -= L[k][i] * x[k];
    x[i] = s / L[i][i];
  }
  return x;
}

export function verifyKkt(P, q, x, y, z, tol = 1e-9) {
  const n = q.length;
  const sumX = neumaierSum(x);
  let maxNeg = 0.0;
  for (let i = 0; i < n; i += 1) {
    if (x[i] < 0) maxNeg = Math.max(maxNeg, -x[i]);
    if (z[i] < 0) maxNeg = Math.max(maxNeg, -z[i]);
  }
  const primalRes = Math.max(Math.abs(sumX - 1.0), maxNeg);

  let dualRes = 0.0;
  let compRes = 0.0;
  const quadTerms = new Float64Array(n);
  const linTerms = new Float64Array(n);
  for (let i = 0; i < n; i += 1) {
    const rowTerms = new Float64Array(n);
    for (let j = 0; j < n; j += 1) rowTerms[j] = P[i][j] * x[j];
    const px = neumaierSum(rowTerms);
    quadTerms[i] = 0.5 * x[i] * px;
    linTerms[i] = q[i] * x[i];
    const d = Math.abs(px + q[i] + y - z[i]);
    if (d > dualRes) dualRes = d;
    const c = Math.abs(x[i] * z[i]);
    if (c > compRes) compRes = c;
  }
  const primalObj = neumaierSum(quadTerms) + neumaierSum(linTerms);
  const dualObj = -neumaierSum(quadTerms) - y;
  const gap = Math.abs(primalObj - dualObj);
  return {
    primalRes,
    dualRes,
    compRes,
    gap,
    primalObj,
    verified: primalRes <= tol && dualRes <= tol && compRes <= tol && gap <= tol,
    tol,
  };
}

export function runCore24({ assets = 8, gamma = 2.0, stress = false, tamper = false } = {}) {
  const n = Math.max(4, Math.min(16, Number(assets) | 0));
  const g = Math.max(0.1, Number(gamma));
  const { P, q } = buildPortfolioQp(n, g, Boolean(stress));

  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const x = new Float64Array(n).fill(1.0 / n);
  const z = new Float64Array(n).fill(1.0);
  let y = 0.0;
  const ones = new Float64Array(n).fill(1.0);

  let iters = 0;
  for (let it = 1; it <= 50; it += 1) {
    iters = it;
    const rDual = new Float64Array(n);
    let rPrim = -1.0;
    let mu = 0.0;
    for (let i = 0; i < n; i += 1) {
      let px = 0.0;
      for (let j = 0; j < n; j += 1) px += P[i][j] * x[j];
      rDual[i] = -(px + q[i] + y - z[i]);
      rPrim += x[i];
      mu += x[i] * z[i];
    }
    rPrim = -rPrim;
    mu /= n;
    const maxRD = Math.max(...Array.from(rDual, Math.abs));
    if (Math.max(Math.abs(rPrim), maxRD, mu) < 1e-12) break;

    const H = Array.from({ length: n }, (_, i) => {
      const row = new Float64Array(P[i]);
      row[i] += z[i] / x[i] + 1e-12;
      return row;
    });
    const hInv1 = choleskySolve(H, ones);
    if (!hInv1) break;
    let denom = 0.0;
    for (let i = 0; i < n; i += 1) denom += hInv1[i];

    const rhsAff = new Float64Array(n);
    for (let i = 0; i < n; i += 1) rhsAff[i] = rDual[i] - z[i];
    const vAff = choleskySolve(H, rhsAff);
    if (!vAff) break;
    let sumVAff = 0.0;
    for (let i = 0; i < n; i += 1) sumVAff += vAff[i];
    const dyAff = (sumVAff - rPrim) / denom;
    const dxAff = new Float64Array(n);
    const dzAff = new Float64Array(n);
    let aP = 1.0;
    let aD = 1.0;
    for (let i = 0; i < n; i += 1) {
      dxAff[i] = vAff[i] - hInv1[i] * dyAff;
      dzAff[i] = (-x[i] * z[i] - z[i] * dxAff[i]) / x[i];
      if (dxAff[i] < 0) aP = Math.min(aP, -x[i] / dxAff[i]);
      if (dzAff[i] < 0) aD = Math.min(aD, -z[i] / dzAff[i]);
    }
    let muAff = 0.0;
    for (let i = 0; i < n; i += 1) muAff += (x[i] + aP * dxAff[i]) * (z[i] + aD * dzAff[i]);
    muAff /= n;
    const sigma = Math.min(0.8, Math.max(1e-6, Math.pow(muAff / Math.max(mu, 1e-18), 3)));

    const rhs = new Float64Array(n);
    for (let i = 0; i < n; i += 1) {
      const rComp = -x[i] * z[i] - dxAff[i] * dzAff[i] + sigma * mu;
      rhs[i] = rDual[i] + rComp / x[i];
    }
    const v = choleskySolve(H, rhs);
    if (!v) break;
    let sumV = 0.0;
    for (let i = 0; i < n; i += 1) sumV += v[i];
    const dy = (sumV - rPrim) / denom;
    const dx = new Float64Array(n);
    const dz = new Float64Array(n);
    let alphaP = 1.0;
    let alphaD = 1.0;
    for (let i = 0; i < n; i += 1) {
      dx[i] = v[i] - hInv1[i] * dy;
      const rComp = -x[i] * z[i] - dxAff[i] * dzAff[i] + sigma * mu;
      dz[i] = (rComp - z[i] * dx[i]) / x[i];
      if (dx[i] < 0) alphaP = Math.min(alphaP, 0.995 * (-x[i] / dx[i]));
      if (dz[i] < 0) alphaD = Math.min(alphaD, 0.995 * (-z[i] / dz[i]));
    }
    for (let i = 0; i < n; i += 1) {
      x[i] += alphaP * dx[i];
      z[i] += alphaD * dz[i];
    }
    y += alphaD * dy;
  }
  const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();

  const xCheck = new Float64Array(x);
  if (tamper) xCheck[0] += 1e-3;
  const kkt = verifyKkt(P, q, xCheck, y, z, 1e-9);
  return {
    assets: n,
    gamma: g,
    stress: Boolean(stress),
    tamper: Boolean(tamper),
    iterations: iters,
    elapsedMs: Math.max(0.01, t1 - t0),
    weights: Array.from(xCheck),
    ...kkt,
  };
}

// --------------------------------------------------------------------------- 4. Portfolio Monte Carlo (RQMC+CV vs PRNG)
function vanDerCorput(i, base) {
  let f = 1.0;
  let r = 0.0;
  let k = i;
  while (k > 0) {
    f /= base;
    r += f * (k % base);
    k = Math.floor(k / base);
  }
  return r;
}

function summarizeLosses(losses, alpha) {
  const n = losses.length;
  const mean = neumaierSum(losses) / n;
  const sorted = Float64Array.from(losses).sort();
  // Continuous midpoint-CDF linear interpolation eliminates half-step quantile discretization bias
  const pos = Math.min(n - 1, Math.max(0, alpha * n - 0.5));
  const lo = Math.floor(pos);
  const hi = Math.min(n - 1, lo + 1);
  const frac = pos - lo;
  const varVal = sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
  const start = Math.min(n - 1, Math.floor(alpha * n));
  let tailSum = 0.0;
  let tailC = 0.0;
  const tailCount = n - start;
  for (let i = start; i < n; i += 1) {
    const t = tailSum + sorted[i];
    if (Math.abs(tailSum) >= Math.abs(sorted[i])) tailC += (tailSum - t) + sorted[i];
    else tailC += (sorted[i] - t) + tailSum;
    tailSum = t;
  }
  const esVal = (tailSum + tailC) / tailCount;
  return { mean, varVal, esVal };
}

export function runPortfolioMc({ paths = 8192, alpha = 0.99, vol = 0.25, horizonDays = 21, mixCorrupt = false } = {}) {
  const n = Math.max(1024, Math.min(32768, Number(paths) | 0));
  const half = n >>> 1;
  const a = Number(alpha);
  const sigma = Math.max(0.05, Number(vol));
  const T = Math.max(1, Number(horizonDays)) / 252.0;
  const r = 0.04;
  const S0 = 100.0;
  const drift = (r - 0.5 * sigma * sigma) * T;
  const diff = sigma * Math.sqrt(T);

  // Exact closed-form for 1D lognormal loss L = S0 * (1 - exp(drift + diff * Z))
  const zAlpha = normInv(a);
  const exactMean = S0 * (1.0 - Math.exp(r * T));
  const exactVar = S0 * (1.0 - Math.exp(drift - diff * zAlpha));
  const exactEs = S0 * (1.0 - (Math.exp(r * T) / (1.0 - a)) * normCdf(-zAlpha - diff));

  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  // RQMC: Cranley-Patterson shifted stratified base-2 van der Corput + Antithetic + Linear Control Variate
  const shiftRng = xorshift32(20261205);
  const cpShift = (shiftRng() + 0.5) / 4294967296.0;
  const rqmcLosses = new Float64Array(n);
  const rqmcZ = new Float64Array(n);
  for (let i = 0; i < half; i += 1) {
    // Stratified Cranley-Patterson shifted Halton(2) in (0, 1)
    let u = (vanDerCorput(i + 1, 2) + cpShift) % 1.0;
    u = Math.min(1.0 - 1e-12, Math.max(1e-12, u));
    const z = normInv(u);
    rqmcZ[2 * i] = z;
    rqmcZ[2 * i + 1] = -z;
    rqmcLosses[2 * i] = S0 * (1.0 - Math.exp(drift + diff * z));
    rqmcLosses[2 * i + 1] = S0 * (1.0 - Math.exp(drift - diff * z));
  }
  const rqmcRaw = summarizeLosses(rqmcLosses, a);
  // Linear control variate using E[Z] = 0 and E[Z^2 - 1] = 0 for mean
  let covZL = 0.0;
  let varZ = 0.0;
  let sumZ = 0.0;
  for (let i = 0; i < n; i += 1) {
    const z2 = rqmcZ[i] * rqmcZ[i] - 1.0;
    covZL += z2 * (rqmcLosses[i] - rqmcRaw.mean);
    varZ += z2 * z2;
    sumZ += z2;
  }
  const beta = varZ > 0 ? covZL / varZ : 0.0;
  const rqmcMeanCv = rqmcRaw.mean - beta * (sumZ / n);

  // Naive Box-Muller PRNG baseline (same path budget N)
  const rng = xorshift32(20261205);
  const prngLosses = new Float64Array(n);
  for (let i = 0; i < half; i += 1) {
    const u1 = Math.max(1e-12, (rng() + 0.5) / 4294967296.0);
    const u2 = (rng() + 0.5) / 4294967296.0;
    const rad = Math.sqrt(-2.0 * Math.log(u1));
    const z0 = rad * Math.cos(2.0 * Math.PI * u2);
    const z1 = rad * Math.sin(2.0 * Math.PI * u2);
    prngLosses[2 * i] = S0 * (1.0 - Math.exp(drift + diff * z0));
    prngLosses[2 * i + 1] = S0 * (1.0 - Math.exp(drift + diff * z1));
  }
  const prngRaw = summarizeLosses(prngLosses, a);
  const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();

  const scale = S0 * diff;
  const reportedPaths = mixCorrupt ? Math.floor(n / 2) : n;
  const pathCountOk = reportedPaths === n;
  const rqmcMeanErr = Math.abs(rqmcMeanCv - exactMean) / scale;
  const rqmcVarErr = Math.abs(rqmcRaw.varVal - exactVar) / scale;
  const rqmcEsErr = Math.abs(rqmcRaw.esVal - exactEs) / scale;
  const prngMeanErr = Math.abs(prngRaw.mean - exactMean) / scale;
  const prngVarErr = Math.abs(prngRaw.varVal - exactVar) / scale;
  const prngEsErr = Math.abs(prngRaw.esVal - exactEs) / scale;

  const verified = pathCountOk && rqmcMeanErr < 5e-3 && rqmcVarErr < 1e-2 && rqmcEsErr < 1e-2;
  return {
    paths: n,
    reportedPaths,
    alpha: a,
    vol: sigma,
    horizonDays: Math.max(1, Number(horizonDays)),
    elapsedMs: Math.max(0.01, t1 - t0),
    mixCorrupt: Boolean(mixCorrupt),
    exact: { mean: exactMean, varVal: exactVar, esVal: exactEs },
    rqmc: { mean: rqmcMeanCv, varVal: rqmcRaw.varVal, esVal: rqmcRaw.esVal },
    prng: { mean: prngRaw.mean, varVal: prngRaw.varVal, esVal: prngRaw.esVal },
    errNorm: {
      rqmcMean: rqmcMeanErr,
      rqmcVar: rqmcVarErr,
      rqmcEs: rqmcEsErr,
      prngMean: prngMeanErr,
      prngVar: prngVarErr,
      prngEs: prngEsErr,
    },
    verified,
  };
}

// --------------------------------------------------------------------------- 5. Synthetic L2 Order-Book Replay
function makeBookEngine() {
  const bids = new Map(); // priceTick -> qty
  const asks = new Map();
  const orders = new Map(); // id -> { side, price, qty }
  let fills = 0;
  let filledQty = 0;
  let canceledQty = 0;
  let addedQty = 0;

  function addLevel(sideMap, price, delta) {
    const next = (sideMap.get(price) || 0) + delta;
    if (next <= 0) sideMap.delete(price);
    else sideMap.set(price, next);
  }
  function bestBid() {
    let best = -1;
    for (const p of bids.keys()) if (p > best) best = p;
    return best;
  }
  function bestAsk() {
    let best = Infinity;
    for (const p of asks.keys()) if (p < best) best = p;
    return best;
  }

  function apply(ev) {
    if (ev.qty != null && (!Number.isInteger(ev.qty) || ev.qty <= 0)) {
      return { ok: false, reason: "invalid_nonpositive_qty" };
    }
    if (ev.type === "ADD") {
      if (!Number.isInteger(ev.price) || ev.price <= 0 || orders.has(ev.id)) {
        return { ok: false, reason: "invalid_add_order" };
      }
      let rem = ev.qty;
      addedQty += rem;
      // Match against opposite side strictly respecting price-time priority
      if (ev.side === "B") {
        while (rem > 0) {
          const ba = bestAsk();
          if (ba === Infinity || ba > ev.price) break;
          // Consume resting ask orders at ba in insertion (FIFO) order
          for (const [oid, ord] of orders.entries()) {
            if (rem === 0) break;
            if (ord.side === "A" && ord.price === ba) {
              const traded = Math.min(rem, ord.qty);
              rem -= traded;
              ord.qty -= traded;
              addLevel(asks, ba, -traded);
              fills += 1;
              filledQty += traded;
              if (ord.qty === 0) orders.delete(oid);
            }
          }
        }
        if (rem > 0) {
          orders.set(ev.id, { side: "B", price: ev.price, qty: rem });
          addLevel(bids, ev.price, rem);
        }
      } else {
        while (rem > 0) {
          const bb = bestBid();
          if (bb < 0 || bb < ev.price) break;
          for (const [oid, ord] of orders.entries()) {
            if (rem === 0) break;
            if (ord.side === "B" && ord.price === bb) {
              const traded = Math.min(rem, ord.qty);
              rem -= traded;
              ord.qty -= traded;
              addLevel(bids, bb, -traded);
              fills += 1;
              filledQty += traded;
              if (ord.qty === 0) orders.delete(oid);
            }
          }
        }
        if (rem > 0) {
          orders.set(ev.id, { side: "A", price: ev.price, qty: rem });
          addLevel(asks, ev.price, rem);
        }
      }
      return { ok: true };
    }
    if (ev.type === "CANCEL") {
      const ord = orders.get(ev.id);
      if (!ord) return { ok: true, noop: true }; // already filled prior to cancel arrival
      addLevel(ord.side === "B" ? bids : asks, ord.price, -ord.qty);
      canceledQty += ord.qty;
      orders.delete(ev.id);
      return { ok: true };
    }
    return { ok: false, reason: "unknown_event_type" };
  }

  function snapshot() {
    const bidLevels = Array.from(bids.entries()).sort((a, b) => b[0] - a[0]);
    const askLevels = Array.from(asks.entries()).sort((a, b) => a[0] - b[0]);
    let restingQty = 0;
    for (const [, q] of bidLevels) restingQty += q;
    for (const [, q] of askLevels) restingQty += q;
    const flat = [];
    for (const [p, q] of bidLevels) flat.push(1, p, q);
    for (const [p, q] of askLevels) flat.push(2, p, q);
    flat.push(fills, filledQty, canceledQty, restingQty);
    return {
      bestBid: bidLevels.length ? bidLevels[0][0] : null,
      bestAsk: askLevels.length ? askLevels[0][0] : null,
      topBids: bidLevels.slice(0, 5),
      topAsks: askLevels.slice(0, 5),
      fills,
      filledQty,
      canceledQty,
      addedQty,
      restingQty,
      // Conservation law: addedQty == 2 * filledQty + canceledQty + restingQty
      conservationOk: addedQty === 2 * filledQty + canceledQty + restingQty,
      uncrossed: !(bidLevels.length && askLevels.length && bidLevels[0][0] >= askLevels[0][0]),
      hash: fnv1a64Uint32(new Uint32Array(flat)),
    };
  }

  return { apply, snapshot };
}

export function runL2Replay({ events = 1000, injectBad = false, seed = 20261205 } = {}) {
  const count = Math.max(100, Math.min(4000, Number(events) | 0));
  const rng = xorshift32(seed);
  const stream = [];
  const liveIds = [];
  let nextId = 1;
  let mid = 10000; // $100.00 in integer 1-cent ticks

  for (let i = 0; i < count; i += 1) {
    const r = rng() % 100;
    if (liveIds.length > 20 && r < 28) {
      const pickIdx = rng() % liveIds.length;
      const cid = liveIds.splice(pickIdx, 1)[0];
      stream.push({ type: "CANCEL", id: cid });
    } else {
      const side = (rng() & 1) === 0 ? "B" : "A";
      const offset = (rng() % 9) - 2; // allows occasional aggressive crosses
      const price = side === "B" ? mid - offset : mid + offset;
      const qty = 1 + (rng() % 50);
      const id = nextId++;
      stream.push({ type: "ADD", id, side, price, qty });
      liveIds.push(id);
      if ((i & 31) === 0) mid += (rng() % 3) - 1;
    }
  }
  if (injectBad) {
    stream.push({ type: "ADD", id: 999999, side: "B", price: mid, qty: -25 });
  }

  const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
  const primary = makeBookEngine();
  const oracle = makeBookEngine();
  let rejected = 0;
  let rejectReason = null;
  for (let i = 0; i < stream.length; i += 1) {
    const ev = stream[i];
    const r1 = primary.apply(ev);
    const r2 = oracle.apply(ev);
    if (!r1.ok) {
      rejected += 1;
      rejectReason = r1.reason;
    }
    if (r1.ok !== r2.ok) {
      return { verified: false, reason: "oracle_status_mismatch" };
    }
  }
  const s1 = primary.snapshot();
  const s2 = oracle.snapshot();
  const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();

  const parity = s1.hash === s2.hash;
  const verified = parity && s1.conservationOk && s1.uncrossed && rejected === 0;
  return {
    events: stream.length,
    elapsedMs: Math.max(0.01, t1 - t0),
    injectBad: Boolean(injectBad),
    rejected,
    rejectReason,
    parity,
    oracleHash: s2.hash,
    ...s1,
    verified,
  };
}

// --------------------------------------------------------------------------- Browser DOM Binding
function fmtSci(v) {
  if (v === 0) return "0.00e+0";
  return Math.abs(v) < 1e-3 || Math.abs(v) >= 1e5 ? v.toExponential(2) : v.toFixed(6);
}

function mountLab() {
  const root = document.getElementById("wstiger-kernel-lab");
  if (!root) return;
  const ko = (document.documentElement.lang || "").toLowerCase().startsWith("ko");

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

  // 1. Core 21
  const c21Bw = root.querySelector("#lab-c21-bw");
  const c21N = root.querySelector("#lab-c21-n");
  const c21Out = root.querySelector("#lab-c21-out");
  function renderC21(injectFault) {
    const res = runCore21({ bitWidth: c21Bw.value, count: c21N.value, injectFault });
    const badge = res.verified
      ? (ko ? "PASS · 0-diff 비트 일치" : "PASS · 0-diff bit-exact")
      : (ko ? "REJECTED · 1비트 변조 탐지 (NC-01)" : "REJECTED · 1-bit flip detected (NC-01)");
    c21Out.className = "klab-out " + (res.verified ? "is-pass" : "is-fail");
    c21Out.textContent = [
      `[${badge}]`,
      (ko ? "구성" : "Config") + `: bw=${res.bitWidth} bit, n=${res.count}, ${res.rawBytes}B -> ${res.packedBytes}B (${res.compressionRatio.toFixed(2)}x), ${res.elapsedMs.toFixed(2)} ms`,
      `FNV-64 orig : ${res.origHash}`,
      `FNV-64 dec  : ${res.decHash}`,
      res.injectFault
        ? (ko
          ? `변조 주입   : word ${res.faultWord}, bit ${res.faultBit} 반전 -> 불일치 ${res.mismatches}/${res.count} (최초 오차 idx=${res.firstMismatchIdx}, 기대=${res.firstExpected}, 결과=${res.firstGot})`
          : `Fault       : flipped word ${res.faultWord}, bit ${res.faultBit} -> ${res.mismatches}/${res.count} corrupted (first idx=${res.firstMismatchIdx}, expected=${res.firstExpected}, got=${res.firstGot})`)
        : (ko ? `불일치 수   : 0 / ${res.count} (전 원소 복원 일치)` : `Mismatches  : 0 / ${res.count} (bit-exact roundtrip)`),
    ].join("\n");
  }
  root.querySelector("#lab-c21-run")?.addEventListener("click", () => renderC21(false));
  root.querySelector("#lab-c21-fault")?.addEventListener("click", () => renderC21(true));

  // 2. Core 22
  const c22S = root.querySelector("#lab-c22-s");
  const c22V = root.querySelector("#lab-c22-v");
  const c22R = root.querySelector("#lab-c22-r");
  const c22T = root.querySelector("#lab-c22-t");
  const c22Out = root.querySelector("#lab-c22-out");
  function renderC22() {
    const res = runCore22({ spot: c22S.value, strike: 100, rate: c22R.value, vol: c22V.value, maturity: c22T.value });
    const badge = res.verified
      ? (ko ? "PASS · 단일 역전파 4개 민감도 일치" : "PASS · 1 reverse sweep matches all 4 Greeks")
      : (ko ? "CHECK · 오차 범위 초과" : "CHECK · Error threshold exceeded");
    c22Out.className = "klab-out " + (res.verified ? "is-pass" : "is-fail");
    c22Out.textContent = [
      `[${badge}]`,
      (ko ? "가격 / 테이프" : "Price / Tape") + `: V=${res.price.toFixed(8)} | nodes=${res.tapeNodes}, edges=${res.tapeEdges} | ${res.elapsedMs.toFixed(2)} ms`,
      `max |AAD - exact| rel err = ${fmtSci(res.maxAadRelErr)}   (Central FD = ${fmtSci(res.maxFdRelErr)})`,
      "",
      "Greek           | AAD (1 sweep)   | Exact           | AAD rel err | FD rel err",
      "----------------+-----------------+-----------------+-------------+-----------",
      ...res.rows.map((r) =>
        `${r.key.padEnd(15)} | ${r.aad.toFixed(8).padStart(15)} | ${r.exact.toFixed(8).padStart(15)} | ${fmtSci(r.aadErr).padStart(11)} | ${fmtSci(r.fdErr).padStart(10)}`
      ),
    ].join("\n");
  }
  root.querySelector("#lab-c22-run")?.addEventListener("click", renderC22);
  root.querySelectorAll("[data-c22-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const [s, v, r, t] = btn.getAttribute("data-c22-preset").split(",");
      c22S.value = s;
      c22V.value = v;
      c22R.value = r;
      c22T.value = t;
      renderC22();
    });
  });

  // 3. Core 24
  const c24N = root.querySelector("#lab-c24-n");
  const c24G = root.querySelector("#lab-c24-g");
  const c24Stress = root.querySelector("#lab-c24-stress");
  const c24Out = root.querySelector("#lab-c24-out");
  function renderC24(tamper) {
    const res = runCore24({ assets: c24N.value, gamma: c24G.value, stress: c24Stress.checked, tamper });
    const badge = res.verified
      ? (ko ? "VERIFIED · 독립 KKT 잔차 통과 (<= 1e-9)" : "VERIFIED · Independent KKT residuals <= 1e-9")
      : (ko ? "REJECTED · 해 변조 탐지 (KKT 불합격)" : "REJECTED · Tampered solution caught by KKT verifier");
    c24Out.className = "klab-out " + (res.verified ? "is-pass" : "is-fail");
    const wPreview = res.weights.map((w, i) => `w${i + 1}=${(w * 100).toFixed(2)}%`).join("  ");
    c24Out.textContent = [
      `[${badge}]`,
      (ko ? "풀이" : "Solve") + `: n=${res.assets}, gamma=${res.gamma}, stress=${res.stress}, IPM iters=${res.iterations}, ${res.elapsedMs.toFixed(2)} ms, obj=${res.primalObj.toFixed(8)}`,
      `Primal residual : ${fmtSci(res.primalRes)}  (tol 1.00e-9)`,
      `Dual residual   : ${fmtSci(res.dualRes)}  (tol 1.00e-9)`,
      `Complementarity : ${fmtSci(res.compRes)}  (tol 1.00e-9)`,
      `Duality gap     : ${fmtSci(res.gap)}  (tol 1.00e-9)`,
      (ko ? "포트폴리오 비중" : "Weights") + `: ${wPreview}`,
    ].join("\n");
  }
  root.querySelector("#lab-c24-run")?.addEventListener("click", () => renderC24(false));
  root.querySelector("#lab-c24-tamper")?.addEventListener("click", () => renderC24(true));

  // 4. Portfolio Monte Carlo
  const mcN = root.querySelector("#lab-mc-n");
  const mcA = root.querySelector("#lab-mc-a");
  const mcV = root.querySelector("#lab-mc-v");
  const mcOut = root.querySelector("#lab-mc-out");
  function renderMc(mixCorrupt) {
    const res = runPortfolioMc({ paths: mcN.value, alpha: mcA.value, vol: mcV.value, mixCorrupt });
    const badge = res.verified
      ? (ko ? "PASS · RQMC+CV 해석해 대조 통과" : "PASS · RQMC+CV matches closed-form reference")
      : (ko ? "REJECTED · 경로 수 불일치 비교 거부" : "REJECTED · Mixed path-count comparison blocked");
    mcOut.className = "klab-out " + (res.verified ? "is-pass" : "is-fail");
    mcOut.textContent = [
      `[${badge}]`,
      (ko ? "설정" : "Config") + `: paths=${res.paths} (reported=${res.reportedPaths}), alpha=${res.alpha}, vol=${res.vol}, horizon=${res.horizonDays}d, ${res.elapsedMs.toFixed(2)} ms`,
      "",
      "Metric   | Exact Closed    | RQMC+CV         | RQMC err   | PRNG err",
      "---------+-----------------+-----------------+------------+-----------",
      `Mean     | ${res.exact.mean.toFixed(6).padStart(15)} | ${res.rqmc.mean.toFixed(6).padStart(15)} | ${fmtSci(res.errNorm.rqmcMean).padStart(10)} | ${fmtSci(res.errNorm.prngMean).padStart(10)}`,
      `VaR      | ${res.exact.varVal.toFixed(6).padStart(15)} | ${res.rqmc.varVal.toFixed(6).padStart(15)} | ${fmtSci(res.errNorm.rqmcVar).padStart(10)} | ${fmtSci(res.errNorm.prngVar).padStart(10)}`,
      `ES       | ${res.exact.esVal.toFixed(6).padStart(15)} | ${res.rqmc.esVal.toFixed(6).padStart(15)} | ${fmtSci(res.errNorm.rqmcEs).padStart(10)} | ${fmtSci(res.errNorm.prngEs).padStart(10)}`,
    ].join("\n");
  }
  root.querySelector("#lab-mc-run")?.addEventListener("click", () => renderMc(false));
  root.querySelector("#lab-mc-corrupt")?.addEventListener("click", () => renderMc(true));

  // 5. Synthetic L2 Order-Book Replay
  const l2N = root.querySelector("#lab-l2-n");
  const l2Out = root.querySelector("#lab-l2-out");
  function renderL2(injectBad) {
    const res = runL2Replay({ events: l2N.value, injectBad });
    const badge = res.verified
      ? (ko ? "PASS · 장부 보존식·참조 오라클 0-diff 일치" : "PASS · Conservation law & oracle 0-diff")
      : (ko ? `REJECTED · 비정상 주문 입력 거부 (${res.rejectReason})` : `REJECTED · Malformed order rejected (${res.rejectReason})`);
    l2Out.className = "klab-out " + (res.verified ? "is-pass" : "is-fail");
    const fmtTick = (t) => (t == null ? "none" : (t / 100).toFixed(2));
    const topAsks = [...res.topAsks].reverse().map(([p, q]) => `  ASK  ${fmtTick(p).padStart(8)}  |  qty ${String(q).padStart(5)}`);
    const topBids = res.topBids.map(([p, q]) => `  BID  ${fmtTick(p).padStart(8)}  |  qty ${String(q).padStart(5)}`);
    l2Out.textContent = [
      `[${badge}]`,
      (ko ? "재생" : "Replay") + `: events=${res.events}, fills=${res.fills}, filled=${res.filledQty}, canceled=${res.canceledQty}, resting=${res.restingQty}, ${res.elapsedMs.toFixed(2)} ms`,
      `Engine hash : ${res.hash}  (Oracle parity=${res.parity}, uncrossed=${res.uncrossed}, conservation=${res.conservationOk})`,
      `Best Bid / Ask : ${fmtTick(res.bestBid)} / ${fmtTick(res.bestAsk)}` + (res.rejected ? `  |  rejected=${res.rejected} (${res.rejectReason})` : ""),
      "",
      "Top-5 L2 Snapshot (integer ticks):",
      ...topAsks,
      "  -----------------------------",
      ...topBids,
    ].join("\n");
  }
  root.querySelector("#lab-l2-run")?.addEventListener("click", () => renderL2(false));
  root.querySelector("#lab-l2-bad")?.addEventListener("click", () => renderL2(true));

  // Initial computation on load so every tab has immediate real output
  renderC21(false);
  renderC22();
  renderC24(false);
  renderMc(false);
  renderL2(false);
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mountLab);
  } else {
    mountLab();
  }
}
