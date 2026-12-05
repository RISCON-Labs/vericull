import test from "node:test";
import assert from "node:assert/strict";
import {
  runCore21,
  runCore22,
  runCore24,
  runPortfolioMc,
  runL2Replay,
} from "../public/scripts/wstiger-kernel-lab.js";

test("Core 21 bit-packing: bit-exact roundtrip and NC-01 1-bit flip detection", () => {
  for (const bitWidth of [4, 8, 12, 16, 20]) {
    const ok = runCore21({ bitWidth, count: 1024, injectFault: false });
    assert.equal(ok.verified, true);
    assert.equal(ok.mismatches, 0);
    assert.equal(ok.origHash, ok.decHash);

    const fault = runCore21({ bitWidth, count: 1024, injectFault: true });
    assert.equal(fault.verified, false);
    assert.ok(fault.mismatches > 0);
    assert.notEqual(fault.origHash, fault.decHash);
  }
});

test("Core 22 reverse-mode AAD tape matches closed-form Greeks within 1e-12", () => {
  for (const cfg of [
    { spot: 100, strike: 100, rate: 0.04, vol: 0.25, maturity: 1.0 },
    { spot: 95, strike: 100, rate: 0.05, vol: 0.65, maturity: 2.0 },
  ]) {
    const res = runCore22(cfg);
    assert.equal(res.verified, true);
    assert.ok(res.maxAadRelErr < 1e-12);
    assert.ok(res.tapeNodes >= 20);
  }
});

test("Core 24 Mehrotra IPM QP passes independent KKT <= 1e-9 and rejects tampered weight", () => {
  for (const assets of [4, 8, 12]) {
    for (const stress of [false, true]) {
      const ok = runCore24({ assets, gamma: 2.0, stress, tamper: false });
      assert.equal(ok.verified, true);
      assert.ok(ok.primalRes <= 1e-9);
      assert.ok(ok.dualRes <= 1e-9);
      assert.ok(ok.compRes <= 1e-9);
      assert.ok(ok.gap <= 1e-9);

      const tampered = runCore24({ assets, gamma: 2.0, stress, tamper: true });
      assert.equal(tampered.verified, false);
      assert.ok(tampered.primalRes >= 9e-4);
    }
  }
});

test("Portfolio Monte Carlo RQMC+CV matches closed-form and rejects mixed path counts", () => {
  for (const paths of [4096, 8192]) {
    const ok = runPortfolioMc({ paths, alpha: 0.99, vol: 0.25, mixCorrupt: false });
    assert.equal(ok.verified, true);
    assert.ok(ok.errNorm.rqmcMean < 1e-4);

    const bad = runPortfolioMc({ paths, alpha: 0.99, vol: 0.25, mixCorrupt: true });
    assert.equal(bad.verified, false);
  }
});

test("Synthetic L2 order-book replay satisfies conservation/parity and rejects negative qty", () => {
  const ok = runL2Replay({ events: 1000, injectBad: false });
  assert.equal(ok.verified, true);
  assert.equal(ok.parity, true);
  assert.equal(ok.conservationOk, true);
  assert.equal(ok.uncrossed, true);
  assert.equal(ok.rejected, 0);

  const bad = runL2Replay({ events: 1000, injectBad: true });
  assert.equal(bad.verified, false);
  assert.equal(bad.rejected, 1);
  assert.equal(bad.rejectReason, "invalid_nonpositive_qty");
});
