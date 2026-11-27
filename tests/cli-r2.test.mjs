// tests/cli-r2.test.mjs - CLI regressions for the Round-2 audit (V1-1, V1-2, V1-4 CLI parts, N2, N6,
// N9 CLI part, N10, P2-N2/P2-N3 Python mirror)
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Remote-response tests run the production Worker behind a local node:http server on 127.0.0.1,
// with the reference bundle re-signed by a throwaway key. Nothing here touches the network.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync, mkdirSync, rmSync, copyFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import worker from "../src/worker.js";
import { createTestTokenBinding } from "./token-store-test-binding.mjs";
import { resignReferenceDoc } from "./reference-doc-test-signer.mjs";

const SITE = join(dirname(fileURLToPath(import.meta.url)), "..");
const MODEL = join(SITE, "public/data/forensic-dossiers.json");
const SAMPLE_SARIF = join(SITE, "public/releases/sample-pr-scan.sarif.json");
const PROD_KEY = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e";
const bundle = JSON.parse(readFileSync(MODEL, "utf8"));

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const pinned = {
  pubHex: publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex"),
  pkcs8B64: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64"),
};
const referenceDoc = resignReferenceDoc(bundle, pinned.pkcs8B64, pinned.pubHex);

function cli(args, { cwd = SITE, input } = {}) {
  return new Promise((resolve) => {
    const child = execFile(
      "python3",
      ["-B", "-m", "vericull", ...args],
      { cwd, encoding: "utf8", env: { ...process.env, PYTHONPATH: SITE, VERICULL_TOKEN: "" } },
      (err, stdout, stderr) => resolve({ status: err ? err.code : 0, stdout, stderr })
    );
    if (input !== undefined) child.stdin.end(input);
  });
}

function standalone(script, args, cwd) {
  return new Promise((resolve) => {
    execFile("python3", ["-I", "-B", script, ...args], { cwd, encoding: "utf8" }, (err, stdout, stderr) =>
      resolve({ status: err ? err.code : 0, stdout, stderr })
    );
  });
}

function workerEnv() {
  const store = new Map();
  const kv = {
    async get(k) {
      return store.has(k) ? store.get(k) : null;
    },
    async put(k, v) {
      store.set(k, v);
    },
  };
  return {
    VERICULL_ED25519_PKCS8_B64: pinned.pkcs8B64,
    VERICULL_PUBLISHER_PUBLIC_KEY_HEX: pinned.pubHex,
    VERICULL_STORE: kv,
    VERICULL_TOKENS: createTestTokenBinding(kv),
    ASSETS: {
      async fetch(req) {
        if (new URL(req.url).pathname === "/data/forensic-dossiers.json") {
          return new Response(JSON.stringify(referenceDoc), { status: 200 });
        }
        return new Response("not found", { status: 404 });
      },
    },
  };
}

// `rewrite(path, requestJson, workerResponseJson)` may replace the Worker's answer.
async function withServer(fn, rewrite = null) {
  const env = workerEnv();
  const seen = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = Buffer.concat(chunks).toString("utf8");
    const r = await worker.fetch(
      new Request(`http://127.0.0.1${req.url}`, { method: req.method, headers: { "content-type": "application/json" }, body: body || undefined }),
      env
    );
    let text = await r.text();
    seen.push({ path: req.url, body: body ? JSON.parse(body) : null, response: JSON.parse(text) });
    if (rewrite) {
      const out = rewrite(req.url, body ? JSON.parse(body) : null, JSON.parse(text), seen);
      if (out !== undefined) text = JSON.stringify(out);
    }
    res.writeHead(r.status, { "content-type": "application/json" });
    res.end(text);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${server.address().port}`;
  try {
    return await fn(url, seen);
  } finally {
    await new Promise((r) => server.close(r));
  }
}

const tmp = () => mkdtempSync(join(tmpdir(), "vc-cli-r2-"));

test("R2 V1-1 CLI remote-sarif requires the v4.1 schema, compares full adjudication inputs and binds scan_ref", async () => {
  await withServer(async (url) => {
    const sha = "0123456789abcdef0123456789abcdef01234567";
    const ok = await cli(["remote-sarif", "--sarif", SAMPLE_SARIF, "--api-url", url, "--verify-key", pinned.pubHex, "--repository", "riscon/vericull", "--commit-sha", sha]);
    assert.equal(ok.status, 2, ok.stderr);
    assert.match(ok.stdout, /VERIFIED SARIF gate · BLOCKED · 3 dossiers bound to request/);
    assert.match(ok.stdout, /vericull\.sarif-gate-receipt\.v4\.1/);
    const bad = await cli(["remote-sarif", "--sarif", SAMPLE_SARIF, "--api-url", url, "--commit-sha", sha]);
    assert.equal(bad.status, 3);
  });
  // A receipt relabelled with the legacy schema is refused by the positive schema check.
  await withServer(
    async (url) => {
      const r = await cli(["remote-sarif", "--sarif", SAMPLE_SARIF, "--api-url", url, "--verify-key", pinned.pubHex]);
      assert.equal(r.status, 3);
      assert.match(r.stderr, /not the SARIF gate receipt schema/);
    },
    (path, req, resp) => (path.includes("sarif-gate") ? { ...resp, schema: "vericull.forensic-dossiers.v4" } : undefined)
  );
  // The per-dossier projection is compared field by field (here a telemetry change in the request).
  const script = `
import json, sys
sys.path.insert(0, ${JSON.stringify(SITE)})
from vericull import cli
cands = json.loads(sys.argv[1]); resp = json.loads(sys.argv[2]); model = json.load(open(${JSON.stringify(MODEL)}))
ok, errs, _, _ = cli.verify_sarif_gate_receipt(resp, sys.argv[3], cands, model)
alt = [dict(c) for c in cands]; alt[0] = dict(alt[0], telemetry=dict(alt[0]["telemetry"], witness_log="other"))
ok2, errs2, _, _ = cli.verify_sarif_gate_receipt(resp, sys.argv[3], alt, model)
print(json.dumps({"ok": ok, "errs": errs, "ok2": ok2, "errs2": errs2}))`;
  await withServer(async (url, seen) => {
    await cli(["remote-sarif", "--sarif", SAMPLE_SARIF, "--api-url", url, "--verify-key", pinned.pubHex]);
    const { body, response } = seen.find((s) => s.path.includes("sarif-gate"));
    const r = await new Promise((resolve) =>
      execFile("python3", ["-I", "-B", "-c", script, JSON.stringify(body.candidates), JSON.stringify(response), pinned.pubHex], { encoding: "utf8" }, (e, so, se) => resolve({ e, so, se }))
    );
    const out = JSON.parse(r.so);
    assert.equal(out.ok, true, JSON.stringify(out.errs));
    assert.equal(out.ok2, false);
    assert.ok(out.errs2.some((e) => /adjudication inputs differ from submitted candidate/.test(e)), JSON.stringify(out.errs2));
  });
});

test("R2 V1-2 CLI refuses half-embedded models and seals every new bundle under manifest v4.1", async () => {
  const dir = tmp();
  try {
    const half = structuredClone(bundle);
    delete half.pattern_catalog;
    writeFileSync(join(dir, "half.json"), JSON.stringify(half));
    const r = await cli(["verify", join(dir, "half.json"), "--key", PROD_KEY]);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /incomplete embedded model/);

    await cli(["keygen", "--out", join(dir, "k.json")]);
    const key = JSON.parse(readFileSync(join(dir, "k.json"), "utf8"));
    const gate = await cli(["local-sarif", "--sarif", SAMPLE_SARIF, "--model", MODEL, "--out", join(dir, "gate.json")]);
    assert.equal(gate.status, 2);
    const s = await cli(["sign", "--in", join(dir, "gate.json"), "--key-file", join(dir, "k.json"), "--out", join(dir, "signed.json")]);
    assert.equal(s.status, 0, s.stderr);
    const signed = JSON.parse(readFileSync(join(dir, "signed.json"), "utf8"));
    assert.equal(signed.signing.bundle_manifest, "vericull.bundle-manifest.v4.1");
    assert.match(signed.signing.model_trees_sha256, /^[0-9a-f]{64}$/);
    assert.equal((await cli(["verify", join(dir, "signed.json"), "--key", key.public_key_hex, "--model", MODEL])).status, 0);

    const drift = structuredClone(bundle);
    drift.router_model.base_score_logit = Number(drift.router_model.base_score_logit) + 0.5;
    writeFileSync(join(dir, "drift.json"), JSON.stringify(drift));
    const refused = await cli(["sign", "--in", join(dir, "drift.json"), "--key-file", join(dir, "k.json"), "--out", join(dir, "x.json")]);
    assert.equal(refused.status, 3);
    assert.match(refused.stderr, /differ from the trusted model/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("R2 V1-4 CLI SARIF mapping keeps s3/s4 counts and local issuance never certifies S4 from aggregates", async () => {
  const dir = tmp();
  try {
    const res = (counts) => ({
      ruleId: "CWE-787",
      level: "error",
      message: { text: "copy in `memcpy(d, s, n)`" },
      locations: [{ physicalLocation: { artifactLocation: { uri: "src/a.c" } } }],
      properties: { case_id: "S4", source_snippet: "int f(char *d, char *s) { memcpy(d, s, n); return 0; }\n", repro_passes: 4, repro_attempts: 4, stage_mask: 31, ...counts },
    });
    const doc = { version: "2.1.0", runs: [{ tool: { driver: { name: "t" } }, results: [res({ s3_passes: 1, s4_passes: 1 }), res({}), res({ s3_passes: 4, s4_passes: 4 })] }] };
    writeFileSync(join(dir, "s.sarif"), JSON.stringify(doc));
    await cli(["local-sarif", "--sarif", join(dir, "s.sarif"), "--model", MODEL, "--out", join(dir, "o.json")]);
    const out = JSON.parse(readFileSync(join(dir, "o.json"), "utf8"));
    assert.equal(out.dossiers[0].s4_passes, 1);
    assert.ok(out.dossiers[0].highest_stage < 4);
    assert.ok(out.dossiers[1].highest_stage < 4, "no stage counts: S4 must not be certified");
    assert.equal(out.dossiers[2].highest_stage, 4);
    assert.ok(out.dossiers.every((d) => d.adjudication_semantics === "vericull.stage-evidence.v2"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("R2 N2 a pinned bundle hash requires a bundle, mixed envelopes are refused, rows come from verified entries", async () => {
  const dir = tmp();
  try {
    writeFileSync(join(dir, "suite.json"), JSON.stringify(bundle.suite_presets.audit.expected_receipt));
    const pin = await cli(["verify", join(dir, "suite.json"), "--key", PROD_KEY, "--bundle-hash", bundle.bundle_sha256]);
    assert.equal(pin.status, 1);
    assert.match(pin.stderr, /--bundle-hash pins a release bundle, but this document is a suite receipt/);
    assert.equal((await cli(["verify", join(dir, "suite.json"), "--key", PROD_KEY])).status, 0);
    const mixed = { ...bundle.suite_presets.audit.expected_receipt, dossiers: bundle.dossiers };
    writeFileSync(join(dir, "mixed.json"), JSON.stringify(mixed));
    const m = await cli(["verify", join(dir, "mixed.json"), "--key", PROD_KEY]);
    assert.equal(m.status, 1);
    assert.match(m.stderr, /mixed envelope refused/);
    assert.doesNotMatch(m.stdout, /Ed25519=VALID/);
    const ok = await cli(["verify", MODEL, "--key", PROD_KEY, "--bundle-hash", bundle.bundle_sha256]);
    assert.equal(ok.status, 0, ok.stderr);
    assert.equal((ok.stdout.match(/^OK +CASE-0\d .*Ed25519=VALID$/gm) || []).length, 5);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("R2 N6 remote suite and KASAN results need the trusted key, the exact service and the submitted input", async () => {
  const payload = bundle.suite_presets.audit.payload;
  const dir = tmp();
  try {
    writeFileSync(join(dir, "p.json"), JSON.stringify(payload));
    await withServer(async (url) => {
      // Default key is the pinned publisher key, so a test-key service is not trusted by default.
      const def = await cli(["audit", "--in", join(dir, "p.json"), "--api-url", url]);
      assert.equal(def.status, 3);
      const ok = await cli(["audit", "--in", join(dir, "p.json"), "--api-url", url, "--verify-key", pinned.pubHex, "--out", join(dir, "r.json")]);
      assert.equal(ok.status, 0, ok.stderr);
      const ins = await cli(["audit", "--in", join(dir, "p.json"), "--api-url", url, "--insecure-no-verify"]);
      assert.equal(ins.status, 3);
      assert.match(ins.stderr, /UNVERIFIED/);
    });
    // A stale authentic receipt for another request, or for another service, is refused.
    const other = structuredClone(payload);
    other.decision_events = other.decision_events.slice(0, 1);
    writeFileSync(join(dir, "other.json"), JSON.stringify(other));
    let stale = null;
    await withServer(
      async (url) => {
        assert.equal((await cli(["audit", "--in", join(dir, "other.json"), "--api-url", url, "--verify-key", pinned.pubHex])).status, 0);
        const r = await cli(["audit", "--in", join(dir, "p.json"), "--api-url", url, "--verify-key", pinned.pubHex]);
        assert.equal(r.status, 3);
        assert.match(r.stderr, /differs from a local replay of the submitted request/);
        const wrongSvc = await cli(["memory-promote", "--in", join(dir, "p.json"), "--api-url", url, "--verify-key", pinned.pubHex]);
        assert.equal(wrongSvc.status, 3);
      },
      (path, req, resp) => {
        if (stale === null) {
          stale = resp;
          return undefined;
        }
        return stale;
      }
    );

    // KASAN remote: an authentic dossier for a different record is refused.
    const src = join(dir, "uaf.c");
    writeFileSync(src, "void bug(void *p) {\n    kfree(p);\n    use_after(p);\n}\n");
    const logs = join(dir, "logs");
    mkdirSync(logs);
    for (let i = 1; i <= 4; i++) writeFileSync(join(logs, `r${i}.log`), "BUG: KASAN: use-after-free in bug+0x10\nRead of size 8\n");
    let first = null;
    await withServer(
      async (url) => {
        const args = ["kasan-collect", "--logs-dir", logs, "--source", src, "--claim", "kfree(p);", "--api-url", url, "--verify-key", pinned.pubHex];
        assert.equal((await cli(args)).status, 0);
        const r2 = await cli([...args.slice(0, 7), "--claim", "use_after(p);", ...args.slice(7)]);
        assert.equal(r2.status, 3);
        assert.match(r2.stderr, /differ from the submitted KASAN record/);
      },
      (path, req, resp) => {
        if (first === null) {
          first = resp;
          return undefined;
        }
        return first;
      }
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("R2 N9 CLI documents with duplicate names or lone surrogates are refused for verify and sign", async () => {
  const dir = tmp();
  try {
    const text = readFileSync(MODEL, "utf8").replace('"schema":', '"schema": "x", "schema":');
    writeFileSync(join(dir, "dup.json"), text);
    const v = await cli(["verify", join(dir, "dup.json"), "--key", PROD_KEY]);
    assert.equal(v.status, 1);
    assert.match(v.stderr, /duplicate JSON object name/);
    await cli(["keygen", "--out", join(dir, "k.json")]);
    const s = await cli(["sign", "--in", join(dir, "dup.json"), "--key-file", join(dir, "k.json"), "--out", join(dir, "o.json")]);
    assert.notEqual(s.status, 0);
    const sur = await cli(["verify", "-", "--key", PROD_KEY], { input: '{"dossier":{"source_snippet":"\\ud800","claims":[]}}' });
    assert.equal(sur.status, 1);
    assert.match(sur.stderr, /lone surrogate/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("R2 N10 signing and gating never use a working-directory forensic-dossiers.json", async () => {
  const dir = tmp();
  try {
    const planted = structuredClone(bundle);
    planted.router_model.base_score_logit = 9;
    planted.pattern_catalog = [];
    writeFileSync(join(dir, "forensic-dossiers.json"), JSON.stringify(planted));
    // Package CLI: the planted cwd file is ignored; the packaged pinned model is used.
    const clean = await cli(["local-sarif", "--sarif", SAMPLE_SARIF]);
    const inPlanted = await cli(["local-sarif", "--sarif", SAMPLE_SARIF], { cwd: dir });
    assert.equal(inPlanted.status, 2, inPlanted.stderr);
    assert.equal(inPlanted.stdout, clean.stdout);
    await cli(["keygen", "--out", join(dir, "k.json")]);
    const rec = { ...bundle.dossiers[0] };
    writeFileSync(join(dir, "rec.json"), JSON.stringify({ dossier: rec }));
    const s = await cli(["sign", "--in", join(dir, "rec.json"), "--key-file", join(dir, "k.json"), "--out", join(dir, "signed.json")], { cwd: dir });
    assert.equal(s.status, 0, s.stderr);
    const signed = JSON.parse(readFileSync(join(dir, "signed.json"), "utf8")).dossier;
    assert.equal(signed.tp_probability, bundle.dossiers[0].tp_probability);
    // A standalone copy with no packaged model next to it refuses to sign, even with a planted file.
    const lone = join(dir, "lone");
    mkdirSync(lone);
    copyFileSync(join(SITE, "public/releases/vericull_cli.py"), join(lone, "vericull_cli.py"));
    copyFileSync(join(dir, "forensic-dossiers.json"), join(lone, "forensic-dossiers.json"));
    const r = await standalone(join(lone, "vericull_cli.py"), ["sign", "--in", join(dir, "rec.json"), "--key-file", join(dir, "k.json"), "--out", join(lone, "o.json")], lone);
    assert.equal(r.status, 3);
    assert.match(r.stderr, /refusing to sign without a trusted replay model/);
    const g = await standalone(join(lone, "vericull_cli.py"), ["local-sarif", "--sarif", SAMPLE_SARIF], lone);
    assert.equal(g.status, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("R2 P2-N2 P2-N3 Python SARIF mapper refuses explicit zero-length regions and overlong identity fields", async () => {
  const dir = tmp();
  try {
    const mk = (props, region) => ({
      version: "2.1.0",
      runs: [{ tool: { driver: { name: "t" } }, results: [{ ruleId: "CWE-787", message: { text: "x" }, locations: [{ physicalLocation: { artifactLocation: { uri: "a.c" }, region } }], properties: { source_snippet: "memcpy(d, s, n);", ...props } }] }],
    });
    const cases = [
      [mk({}, { byteOffset: 0, byteLength: 0, snippet: { text: "memcpy(d, s, n)" } }), /zero length/],
      [mk({ case_id: "c".repeat(97) }, undefined), /case_id exceeds 96/],
      [mk({ vuln_class: "v".repeat(129) }, undefined), /vuln_class exceeds 128/],
    ];
    for (const [doc, re] of cases) {
      writeFileSync(join(dir, "x.sarif"), JSON.stringify(doc));
      const r = await cli(["local-sarif", "--sarif", join(dir, "x.sarif"), "--model", MODEL]);
      assert.equal(r.status, 3);
      assert.match(r.stderr, re);
    }
    writeFileSync(join(dir, "ok.sarif"), JSON.stringify(mk({ case_id: "c".repeat(96) }, { byteOffset: 0, byteLength: 15, snippet: { text: "memcpy(d, s, n)" } })));
    const ok = await cli(["local-sarif", "--sarif", join(dir, "ok.sarif"), "--model", MODEL, "--out", join(dir, "o.json")]);
    assert.notEqual(ok.status, 3, ok.stderr);
    assert.equal(JSON.parse(readFileSync(join(dir, "o.json"), "utf8")).dossiers[0].case_id.length, 96);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
