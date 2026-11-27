// Mutation, structural R3-15, clean-replay, and full-reseal controls for Vericull Phase +1 artifacts.
// SPDX-License-Identifier: MIT OR Apache-2.0
// Most tests mutate a copy of a published artifact and invoke the production verifier directly;
// NC-11 replays clean external oracles, NC-12 pairs local diagonal-matrix assertions with production
// `verify_external_oracles_and_controls` rejections, and NC-16/NC-17 supply local shell shims for
// cloud CLIs (`az`/`aws`/`sleep`) so tests execute offline without live cloud API calls.
// Control classes are explicitly distinguished (M-03):
//   - FULL-RESEAL: recomputes derived hashes/digests after mutation and asserts independent trust pin rejects.
//   - STRUCTURAL:  valid schema carrying an invalid R3-15 / C3 structure; asserts specific diagnostic.
//   - MUTATION:    alters a single artifact field/digest/count and asserts production verifier rejects.

import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildBundleMessage,
  buildCanonicalRecordString,
  evalGbdt,
  evalPatternCatalog,
  sha256Hex,
  verifyFullBundle,
} from "../public/scripts/verifier-core.js";

const SITE = resolve(fileURLToPath(new URL("..", import.meta.url)));

function copyCleanPyRoots(dstRoot) {
  for (const pyDir of ["clouds", "tests", "tools", "vericull"]) {
    cpSync(join(SITE, pyDir), join(dstRoot, pyDir), {
      recursive: true,
      filter: (src) => {
        const base = src.split("/").pop() || "";
        return base !== "__pycache__" && !base.endsWith(".pyc");
      },
    });
  }
}

function copyCleanCandidateTree(dstRoot) {
  const skipNames = new Set(["__pycache__", ".DS_Store"]);
  const filterClean = (src) => {
    const base = src.split("/").pop() || "";
    return !skipNames.has(base) && !base.endsWith(".pyc");
  };
  for (const dirEntry of ["corpus", "data", "docs", "include", "native", "src", "public", "clouds", "tests", "tools", "vericull"]) {
    cpSync(join(SITE, dirEntry), join(dstRoot, dirEntry), {
      recursive: true,
      filter: filterClean,
    });
  }
  for (const fileEntry of ["THIRD_PARTY_NOTICES.txt", "package.json", "pyproject.toml"]) {
    copyFileSync(join(SITE, fileEntry), join(dstRoot, fileEntry));
  }
}

function runPy(code, args = []) {
  // The program goes in on stdin, not as a `-c` argument: Linux caps one argv string at
  // MAX_ARG_STRLEN (128 KiB) and the largest inline program here is about 145 KB, so `-c`
  // fails with E2BIG on Linux while macOS accepts it.
  const res = spawnSync("python3", ["-I", "-B", "-", ...args], {
    cwd: SITE,
    encoding: "utf8",
    input: code,
    maxBuffer: 64 * 1024 * 1024,
  });
  assert.equal(res.status, 0, `python failed:\n${res.error ?? ""}\n${res.stdout}\n${res.stderr}`);
  return JSON.parse(res.stdout.trim());
}

test("NC-1 [FULL-RESEAL] dossier tp_probability tamper with recomputed record_sha256 and bundle_sha256 is rejected under pinned key", async () => {
  const manifest = JSON.parse(readFileSync(join(SITE, "public/releases/manifest.json"), "utf8"));
  const dossiers = JSON.parse(readFileSync(join(SITE, "public/data/forensic-dossiers.json"), "utf8"));

  const cleanJs = await verifyFullBundle(dossiers, manifest.canonical_bundle_sha256, manifest.ed25519_public_key_hex);
  assert.equal(cleanJs.allIntact, true);

  // Confirm exact v4.1 bundle message reproduces the published bundle_sha256 before mutating
  const cleanBundleHash = await sha256Hex(
    buildBundleMessage(
      dossiers.dossiers.map((r) => r.record_sha256),
      dossiers.signing.bundle_manifest,
      dossiers.signing.model_trees_sha256,
      dossiers.signing.pattern_catalog_sha256
    )
  );
  assert.equal(cleanBundleHash, dossiers.bundle_sha256);

  // Full v4.1 reseal of derived hashes after mutating tp_probability (Ed25519 signature cannot be forged without private key)
  const resealed = structuredClone(dossiers);
  resealed.dossiers[0].tp_probability = 0.0001;
  resealed.dossiers[0].record_sha256 = await sha256Hex(buildCanonicalRecordString(resealed.dossiers[0]));
  const recHashes = resealed.dossiers.map((r) => r.record_sha256);
  resealed.bundle_sha256 = await sha256Hex(
    buildBundleMessage(
      recHashes,
      resealed.signing.bundle_manifest,
      resealed.signing.model_trees_sha256,
      resealed.signing.pattern_catalog_sha256
    )
  );
  assert.notEqual(resealed.bundle_sha256, dossiers.bundle_sha256);

  // Rejected both against original pinned bundle hash AND even if caller passes the attacker's resealed bundle hash
  const badPinned = await verifyFullBundle(resealed, manifest.canonical_bundle_sha256, manifest.ed25519_public_key_hex);
  assert.equal(badPinned.allIntact, false);
  const badResealedPin = await verifyFullBundle(resealed, resealed.bundle_sha256, manifest.ed25519_public_key_hex);
  assert.equal(badResealedPin.allIntact, false);

  const dir = mkdtempSync(join(tmpdir(), "vc-nc1-"));
  try {
    // Positive Python CLI baseline on clean dossier before testing tampered rejection
    const pyClean = spawnSync(
      "python3",
      [
        "-I", "-B", "public/verify/vericull_verify.py", "public/data/forensic-dossiers.json",
        "--key", manifest.ed25519_public_key_hex,
        "--bundle-hash", manifest.canonical_bundle_sha256,
      ],
      { cwd: SITE, encoding: "utf8" }
    );
    assert.equal(pyClean.error, undefined, `vericull_verify.py clean spawn error: ${pyClean.error}`);
    assert.equal(pyClean.signal, null, `vericull_verify.py clean terminated by signal ${pyClean.signal}`);
    assert.equal(pyClean.status, 0, `vericull_verify.py clean baseline must exit 0:\n${pyClean.stdout}\n${pyClean.stderr}`);

    const f = join(dir, "resealed-tampered.json");
    writeFileSync(f, JSON.stringify(resealed));
    const py = spawnSync(
      "python3",
      [
        "-I", "-B", "public/verify/vericull_verify.py", f,
        "--key", manifest.ed25519_public_key_hex,
        "--bundle-hash", resealed.bundle_sha256,
      ],
      { cwd: SITE, encoding: "utf8" }
    );
    assert.equal(py.error, undefined, `vericull_verify.py tamper spawn error: ${py.error}`);
    assert.equal(py.signal, null, `vericull_verify.py tamper terminated by signal ${py.signal}`);
    assert.equal(py.status, 1, `vericull_verify.py must exit 1 on resealed tampered dossier, got ${py.status}`);
    assert.match(py.stderr, /Ed25519 signature invalid/, `expected Ed25519 signature invalid diagnostic, got:\n${py.stderr}`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("NC-2 [STRUCTURAL R3-15 + MUTATION] valid-schema disconnected GBDT node hits R3-15 reachability error and weight hash tamper is rejected", () => {
  const model = JSON.parse(readFileSync(join(SITE, "native/vericull-gbdt-v4.json"), "utf8"));
  const feats = new Array(36).fill(0.0);

  const clean = evalGbdt(model.trees, model.base_score_logit, feats);
  assert.ok(Number.isFinite(clean.tpProbabilityRaw));

  // M-03: Exact JS schema (si, sc, lc, rc, bw) so evalGbdt reaches the real R3-15 reachability check (not schema error)
  const disconnected = structuredClone(model);
  disconnected.trees[0] = {
    num_nodes: 2,
    si: [0, 0],
    sc: [0.0, 0.0],
    lc: [-1, -1],
    rc: [-1, -1],
    bw: [0.1, 0.2],
  };
  assert.throws(
    () => evalGbdt(disconnected.trees, disconnected.base_score_logit, feats),
    /unreachable from the root/
  );

  const out = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, 'tools')
import h00_audit as h
manifest = json.loads(Path('public/releases/manifest.json').read_text(encoding='utf-8'))
clean_errs = h.verify_manifest_and_sources(manifest)
bad = copy.deepcopy(manifest)
bad['gbdt_model_sha256'] = '0' * 64
bad_errs = h.verify_manifest_and_sources(bad)
print(json.dumps({'clean': clean_errs, 'bad': bad_errs}))
`);
  assert.deepEqual(out.clean, []);
  assert.ok(out.bad.length > 0);
});

test("NC-3 [STRUCTURAL C3] pattern catalog invalid scope (>3) and token_count (>16777213) are rejected by JS and Python", () => {
  const goodPattern = [{ scope: 3, cwe_id: 787, token_count: 16777213, token_hashes_hex: ["0000000000000001"] }];
  const goodJs = evalPatternCatalog("memcpy_overflow", 787, goodPattern);
  assert.ok(goodJs && typeof goodJs === "object", "clean baseline pattern (scope=3, token_count=16777213) must be accepted by JS");

  const badScope = [{ scope: 4, cwe_id: 787, token_count: 8, token_hashes_hex: ["0000000000000001"] }];
  const badCount = [{ scope: 1, cwe_id: 787, token_count: 16777214, token_hashes_hex: ["0000000000000001"] }];
  assert.throws(() => evalPatternCatalog("memcpy_overflow", 787, badScope), /scope|VC-R02/i);
  assert.throws(() => evalPatternCatalog("memcpy_overflow", 787, badCount), /token_count|VC-R02/i);

  const out = runPy(`
import json, sys
sys.path.insert(0, '.')
from vericull import core
good = core.eval_pattern_catalog('memcpy_overflow', 787, [{'scope': 3, 'cwe_id': 787, 'token_count': 16777213, 'token_hashes_hex': ['0000000000000001']}])
errs = []
for item in (
    {'scope': 4, 'cwe_id': 787, 'token_count': 8, 'token_hashes_hex': ['0000000000000001']},
    {'scope': 1, 'cwe_id': 787, 'token_count': 16777214, 'token_hashes_hex': ['0000000000000001']},
):
    try:
        core.eval_pattern_catalog('memcpy_overflow', 787, [item])
    except ValueError as exc:
        errs.append(str(exc))
print(json.dumps({'good_ok': isinstance(good, dict), 'errs': errs}))
`);
  assert.equal(out.good_ok, true, "clean baseline pattern must be accepted by Python");
  assert.equal(out.errs.length, 2);
  assert.match(out.errs[0], /scope|VC-R02/i);
  assert.match(out.errs[1], /token_count|VC-R02/i);
});

test("NC-4 [FULL-RESEAL + MUTATION] manifest tamper (including resealing manifest bytes) is caught by independent publisher trust pin and source verifier", () => {
  const out = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, 'tools')
import h00_audit as h
m_bytes = Path('public/releases/manifest.json').read_bytes()
manifest = json.loads(m_bytes.decode('utf-8'))
bad = copy.deepcopy(manifest)
bad['native_source_files']['native/vericull_core.cpp'] = 'f' * 64
bad_bytes = json.dumps(bad, indent=2).encode('utf-8')
# Even if an attacker swaps the publisher public key inside manifest.json, the independent trust pin catches it (H-03)
swapped_key = copy.deepcopy(manifest)
swapped_key['ed25519_public_key_hex'] = '1' * 64
swapped_bytes = json.dumps(swapped_key, indent=2).encode('utf-8')
print(json.dumps({
    'clean_pin': h.verify_publisher_trust_pin(manifest, m_bytes),
    'bad_src': h.verify_manifest_and_sources(bad),
    'bad_pin': h.verify_publisher_trust_pin(bad, bad_bytes),
    'swapped_key_pin': h.verify_publisher_trust_pin(swapped_key, swapped_bytes),
}))
`);
  assert.deepEqual(out.clean_pin, []);
  assert.ok(out.bad_src.some((e) => e.includes("native/vericull_core.cpp")));
  assert.ok(out.bad_pin.some((e) => e.includes("trust pin")));
  assert.ok(out.swapped_key_pin.some((e) => e.includes("ed25519_public_key_hex")));
});

test("NC-5 [MUTATION] binary-facts.json source hash tamper is rejected by h00_audit.verify_binary_facts_and_worker", () => {
  const out = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, 'tools')
import h00_audit as h
manifest = json.loads(Path('public/releases/manifest.json').read_text(encoding='utf-8'))
bf = json.loads(Path('public/audit/binary-facts.json').read_text(encoding='utf-8'))
rw = json.loads(Path('public/audit/running-worker.json').read_text(encoding='utf-8'))
bad_bf = copy.deepcopy(bf)
bad_bf['targets'][0]['source']['native_source_sha256'] = 'a' * 64
print(json.dumps({
    'clean': h.verify_binary_facts_and_worker(bf, rw, manifest)[0],
    'bad': h.verify_binary_facts_and_worker(bad_bf, rw, manifest)[0],
}))
`);
  assert.deepEqual(out.clean, []);
  assert.ok(out.bad.some((e) => e.includes("native_source_sha256")));
});

test("NC-6 [MUTATION] running-worker.json SDK archive hash tamper and empty external DO list are rejected", () => {
  const out = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, 'tools')
import h00_audit as h
manifest = json.loads(Path('public/releases/manifest.json').read_text(encoding='utf-8'))
bf = json.loads(Path('public/audit/binary-facts.json').read_text(encoding='utf-8'))
rw = json.loads(Path('public/audit/running-worker.json').read_text(encoding='utf-8'))
bad_rw = copy.deepcopy(rw)
for c in bad_rw['checks']:
    if c['id'] == 'sources-are-in-the-sdk':
        c['detail']['archive_sha256'] = 'b' * 64
empty_do_rw = copy.deepcopy(rw)
empty_do_rw['durable_objects'] = []
print(json.dumps({
    'clean': h.verify_binary_facts_and_worker(bf, rw, manifest)[0],
    'bad_arch': h.verify_binary_facts_and_worker(bf, bad_rw, manifest)[0],
    'empty_do': h.verify_binary_facts_and_worker(bf, empty_do_rw, manifest)[0],
}))
`);
  assert.deepEqual(out.clean, []);
  assert.ok(out.bad_arch.some((e) => e.includes("archive_sha256")));
  assert.ok(out.empty_do.some((e) => e.includes("vericull-token-store")));
});

test("NC-7 [MUTATION] adversarial-benchmark-report.json count tamper is rejected by H-00 row recomputation", () => {
  const out = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, 'tools')
import h00_audit as h
manifest = json.loads(Path('public/releases/manifest.json').read_text(encoding='utf-8'))
rep = json.loads(Path('public/audit/adversarial-benchmark-report.json').read_text(encoding='utf-8'))
bad = copy.deepcopy(rep)
bad['summary']['full_256']['tp'] += 1
print(json.dumps({
    'clean': h.verify_adversarial_report(rep, manifest),
    'bad': h.verify_adversarial_report(bad, manifest),
}))
`);
  assert.deepEqual(out.clean, []);
  assert.ok(out.bad.some((e) => e.includes("summary counts")));
});

test("NC-8 [MUTATION] formal-verification-report.json negative-control tamper and missing Z3 theorem are rejected", () => {
  const out = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, 'tools')
import h00_audit as h
manifest = json.loads(Path('public/releases/manifest.json').read_text(encoding='utf-8'))
formal = json.loads(Path('public/audit/formal-verification-report.json').read_text(encoding='utf-8'))
bad_nc = copy.deepcopy(formal)
bad_nc['cbmc']['negative_controls'][0]['caught'] = False
empty_z3 = copy.deepcopy(formal)
empty_z3['z3']['theorems'] = []
print(json.dumps({
    'clean': h.verify_formal_report(formal, manifest),
    'bad_nc': h.verify_formal_report(bad_nc, manifest),
    'empty_z3': h.verify_formal_report(empty_z3, manifest),
}))
`);
  assert.deepEqual(out.clean, []);
  assert.ok(out.bad_nc.some((e) => e.includes("negative control")));
  assert.ok(out.empty_z3.some((e) => e.includes("Z3")));
});

test("NC-9 [SYNC REGRESSION M-02] silent edit to CBMC C11 transcription breaks bidirectional body sync", () => {
  const dir = mkdtempSync(join(tmpdir(), "vc-nc9-"));
  try {
    const orig = readFileSync(join(SITE, "tests/formal/harness_abi_and_bounds.c"), "utf8");
    const mutated = orig.replace("return pos <= len && (len - pos) >= n;", "return pos < len && (len - pos) >= n;");
    assert.notEqual(mutated, orig);
    const mutPath = join(dir, "mutated_harness.c");
    writeFileSync(mutPath, mutated);
    const out = runPy(
      `
import json, sys
from pathlib import Path
sys.path.insert(0, 'tools')
import run_formal_verify as f
ok_clean = f.verify_cpp_transcription_sync()['verified']
caught = False
try:
    f.verify_cpp_transcription_sync(harness_path=Path(sys.argv[1]))
except f.FormalError as exc:
    caught = 'normalized body drift' in str(exc)
print(json.dumps({'ok_clean': ok_clean, 'caught': caught}))
`,
      [mutPath]
    );
    assert.equal(out.ok_clean, true);
    assert.equal(out.caught, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("NC-10 [HYGIENE REGRESSION L-02 + M-06] escaped \\u2014 in ASCII JSON and multi-frame/single-cloud witness are rejected", () => {
  const out = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, 'tools')
sys.path.insert(0, 'clouds')
import h00_audit as h
import parse_witness_frame as pw
escaped_json = '{"note":"hidden \\\\u2014 dash"}'
decoded = json.loads(escaped_json)
h_errs = h.check_decoded_clean(decoded, 'test')
pw_errs = pw.check_decoded_clean(decoded, 'test')
# M-06: verify a real recorded frame passes alone, then duplicate it and require exact multi-frame error
cloud = json.loads(Path("public/audit/cloud-runs.json").read_text("utf-8"))
man = json.loads(Path("public/releases/manifest.json").read_text("utf-8"))
valid_frame = cloud["runs"][0]
single_raw = "VERICULL-WITNESS-BEGIN\\n" + json.dumps(valid_frame) + "\\nVERICULL-WITNESS-END\\n"
extracted = pw.extract_frame(single_raw)
single_ok = (extracted == valid_frame)
double_frame = single_raw + single_raw
double_err = ""
try:
    pw.extract_frame(double_frame)
except ValueError as exc:
    double_err = str(exc)
# Single-cloud condition: removing one provider must report PARTIAL_SINGLE_CLOUD_WITNESS and reject retained MATCH
one_prov_match = copy.deepcopy(cloud)
one_prov_match["runs"] = [cloud["runs"][0]]
one_prov_match["status"] = "MATCH"
errs_match, exp_status_match, mc_match = h.verify_cloud_runs(one_prov_match, man, Path("."))
one_prov_partial = copy.deepcopy(one_prov_match)
one_prov_partial["status"] = "PARTIAL_SINGLE_CLOUD_WITNESS"
errs_partial, exp_status_partial, mc_partial = h.verify_cloud_runs(one_prov_partial, man, Path("."))
print(json.dumps({
    'h_caught': bool(h_errs),
    'pw_caught': bool(pw_errs),
    'single_ok': single_ok,
    'double_err': double_err,
    'exp_status_match': exp_status_match,
    'mc_match': mc_match,
    'errs_match': errs_match,
    'errs_partial': errs_partial,
    'exp_status_partial': exp_status_partial,
    'mc_partial': mc_partial,
}))
`);
  assert.equal(out.h_caught, true);
  assert.equal(out.pw_caught, true);
  assert.equal(out.single_ok, true, "single valid recorded witness frame must parse cleanly");
  assert.match(out.double_err, /expected exactly 1 exact BEGIN and 1 exact END marker line, got 2 BEGIN and 2 END/, `unexpected double-frame error: ${out.double_err}`);
  assert.equal(out.exp_status_match, "PARTIAL_SINGLE_CLOUD_WITNESS");
  assert.equal(out.mc_match, false);
  assert.ok(out.errs_match.some((e) => e.includes("PARTIAL_SINGLE_CLOUD_WITNESS")), `retained MATCH on single-cloud record must fail: ${out.errs_match}`);
  assert.deepEqual(out.errs_partial, [], `honest single-cloud PARTIAL_SINGLE_CLOUD_WITNESS record should pass: ${out.errs_partial}`);
  assert.equal(out.exp_status_partial, "PARTIAL_SINGLE_CLOUD_WITNESS");
  assert.equal(out.mc_partial, false);
});

const ORACLE_FORBIDDEN_MARKS = ["/Volumes/", "/Users/", "/private/", "/tmp/", "\u2013", "\u2014"];

function assertPublishedJsonClean(rawText, label) {
  // Both the raw bytes and the decoded strings are inspected, so an escaped dash cannot slip through.
  const decoded = JSON.stringify(JSON.parse(rawText));
  for (const mark of ORACLE_FORBIDDEN_MARKS) {
    assert.equal(rawText.includes(mark), false, `${label}: raw text holds a forbidden path or dash`);
    assert.equal(decoded.includes(mark), false, `${label}: decoded JSON holds a forbidden path or dash`);
  }
}

test("NC-11 [ORACLE] external-oracles-report.json is reproduced by tools/run_external_oracles.py --verify (6/6 oracles, 0 divergences)", () => {
  const res = spawnSync("python3", ["-I", "-B", "tools/run_external_oracles.py", "--verify", "--quiet"], {
    cwd: SITE,
    encoding: "utf8",
  });
  assert.equal(res.status, 0, `run_external_oracles.py --verify failed:\n${res.stdout}\n${res.stderr}`);

  const raw = readFileSync(join(SITE, "public/audit/external-oracles-report.json"), "utf8");
  assertPublishedJsonClean(raw, "external-oracles-report.json");
  const rep = JSON.parse(raw);
  const datasetSha = createHash("sha256")
    .update(readFileSync(join(SITE, "data/standards/external-security-oracles.v1.json")))
    .digest("hex");
  assert.equal(rep.schema, "vericull.external-oracles-report.v1");
  assert.equal(rep.precommit_git_sha, "accf01c85cd344bad3cced665f700e45ca66b5af");
  assert.equal(rep.dataset_sha256, "d9c57d1164c43a3b339bf01b79fa97925641c18209dba37234c0e8b8f43e2f70");
  assert.equal(rep.dataset_sha256, datasetSha);
  assert.equal(rep.oracles_passed, 6);
  assert.equal(rep.oracles_total, 6);
  assert.equal(rep.total_divergences, 0);
  assert.equal(rep.js_runtime_included, true);
  assert.equal(rep.oracles.length, 6);
  for (const o of rep.oracles) {
    assert.equal(o.status, "PASS", o.id);
    assert.ok(o.checks_total > 0 && o.checks_passed === o.checks_total, o.id);
    assert.equal(o.checks.length, o.checks_total, o.id);
    assert.ok(o.checks.every((c) => c.pass === true && c.parity_ok === true), o.id);
  }
  assert.equal(rep.accreditation_status, "NOT_ACCREDITED_DRY_LAB_ONLY");
  assert.equal(rep.composite_score, "none");
  assert.equal(rep.human_auditor_decision, null);
  assert.equal(rep.manifesto_anchor.en, "One human audits one ASI. What leads is existence, not capability.");
});

test("NC-12 [ORACLE FULL-RESEAL] oracle-neg-controls.json records 9/9 caught controls and a strictly diagonal 6x6 matrix", () => {
  const raw = readFileSync(join(SITE, "public/audit/oracle-neg-controls.json"), "utf8");
  assertPublishedJsonClean(raw, "oracle-neg-controls.json");
  const rec = JSON.parse(raw);
  const rep = JSON.parse(readFileSync(join(SITE, "public/audit/external-oracles-report.json"), "utf8"));
  assert.equal(rec.schema, "vericull.oracle-neg-controls.v1");
  assert.equal(rec.precommit_git_sha, rep.precommit_git_sha);
  assert.equal(rec.dataset_sha256, rep.dataset_sha256);
  assert.equal(rec.js_runtime_included, true);
  assert.equal(rec.clean_copy_baseline.all_pass, true);
  assert.equal(rec.controls_caught, 9);
  assert.equal(rec.controls_total, 9);
  assert.equal(rec.full_reseal_controls_caught, 8);
  assert.equal(rec.full_reseal_controls_total, 8);
  assert.equal(rec.single_runtime_controls_caught, 1);
  assert.equal(rec.diagonal_6x6_exact, true);
  assert.equal(rec.manifesto_anchor.en, "One human audits one ASI. What leads is existence, not capability.");

  // The summary fields are recomputed from the per-control rows, so a hand-edited count is rejected.
  const oracleIds = rep.oracles.map((o) => o.id);
  const expectedDiagRows = ["NC-OR-01", "NC-OR-02", "NC-OR-03", "NC-OR-04", "NC-OR-05", "NC-OR-06"];
  function assertStrictDiagonalMatrix(record, expectedOracleIds) {
    assert.equal(expectedOracleIds.length, 6, "expected exactly 6 oracle columns");
    assert.deepEqual(record.diagonal_matrix.columns, expectedOracleIds);
    assert.deepEqual(record.diagonal_matrix.rows, expectedDiagRows);
    let checkedCells = 0;
    record.diagonal_matrix.rows.forEach((cid, i) => {
      const row = record.controls.find((c) => c.id === cid);
      assert.ok(row, `missing control row ${cid}`);
      assert.equal(row.target_oracle, expectedOracleIds[i]);
      const cellMap = record.diagonal_matrix.cells[cid];
      assert.ok(cellMap && typeof cellMap === "object", `missing cells for ${cid}`);
      assert.equal(Object.keys(cellMap).length, 6, `expected 6 cells in row ${cid}`);
      assert.deepEqual(cellMap, row.oracle_status);
      expectedOracleIds.forEach((oid, j) => {
        assert.equal(cellMap[oid], i === j ? "FAIL" : "PASS", `${cid} x ${oid}`);
        checkedCells += 1;
      });
    });
    assert.equal(checkedCells, 36, "must verify all 36 cells of the 6x6 diagonal matrix");
  }
  assert.deepEqual(rec.controls.map((c) => c.id), [1, 2, 3, 4, 5, 6, 7, 8, 9].map((i) => `NC-OR-0${i}`));
  assert.equal(rec.controls.filter((c) => c.caught === true).length, 9);
  assertStrictDiagonalMatrix(rec, oracleIds);
  // Negative self-check (local + production verifier): empty or truncated rows MUST fail both the
  // test-local diagonal assertion AND production h00_audit.verify_external_oracles_and_controls.
  const emptyDiag = structuredClone(rec);
  emptyDiag.diagonal_matrix.rows = [];
  assert.throws(() => assertStrictDiagonalMatrix(emptyDiag, oracleIds));
  const truncDiag = structuredClone(rec);
  truncDiag.diagonal_matrix.rows = expectedDiagRows.slice(0, 5);
  assert.throws(() => assertStrictDiagonalMatrix(truncDiag, oracleIds));
  const prodDiagCheck = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, "tools")
import h00_audit as h
ext_rep = json.loads(Path("public/audit/external-oracles-report.json").read_text("utf-8"))
neg_rep = json.loads(Path("public/audit/oracle-neg-controls.json").read_text("utf-8"))
man = json.loads(Path("public/releases/manifest.json").read_text("utf-8"))
base_errs = h.verify_external_oracles_and_controls(ext_rep, neg_rep, man, Path("."))
e_empty = copy.deepcopy(neg_rep); e_empty["diagonal_matrix"]["rows"] = []
e_trunc = copy.deepcopy(neg_rep); e_trunc["diagonal_matrix"]["rows"] = neg_rep["diagonal_matrix"]["rows"][:5]
e_no_ctrls = copy.deepcopy(neg_rep); e_no_ctrls["controls"] = []
e_extra_cell = copy.deepcopy(neg_rep); e_extra_cell["diagonal_matrix"]["cells"]["NC-OR-01"]["EXTRA_ORACLE"] = "PASS"
e_wrong_row = copy.deepcopy(neg_rep); e_wrong_row["diagonal_matrix"]["rows"][0] = "NC-OR-07"
print(json.dumps({
    "base": base_errs,
    "empty": h.verify_external_oracles_and_controls(ext_rep, e_empty, man, Path(".")),
    "trunc": h.verify_external_oracles_and_controls(ext_rep, e_trunc, man, Path(".")),
    "no_ctrls": h.verify_external_oracles_and_controls(ext_rep, e_no_ctrls, man, Path(".")),
    "extra_cell": h.verify_external_oracles_and_controls(ext_rep, e_extra_cell, man, Path(".")),
    "wrong_row": h.verify_external_oracles_and_controls(ext_rep, e_wrong_row, man, Path(".")),
}))
`);
  assert.deepEqual(prodDiagCheck.base, [], "clean oracle reports must pass production verify_external_oracles_and_controls");
  assert.ok(prodDiagCheck.empty.some((e) => e.includes("diagonal_matrix shape mismatch")), "production verifier must reject empty diagonal_matrix.rows");
  assert.ok(prodDiagCheck.trunc.some((e) => e.includes("diagonal_matrix shape mismatch")), "production verifier must reject truncated diagonal_matrix.rows");
  assert.ok(prodDiagCheck.no_ctrls.some((e) => e.includes("controls list missing")), "production verifier must reject missing neg_rep.controls even when summaries equal 9/8/1");
  assert.ok(prodDiagCheck.extra_cell.some((e) => e.includes("key set mismatch")), "production verifier must reject extra diagonal cell keys");
  assert.ok(prodDiagCheck.wrong_row.some((e) => e.includes("diagonal_matrix shape mismatch")), "production verifier must bind diagonal_matrix.rows to NC-OR-01..NC-OR-06");
  for (const c of rec.controls) {
    assert.equal(c.oracle_status[c.target_oracle], "FAIL", c.id);
    assert.ok(c.edits.length > 0 && c.edits.every((e) => e.replacements > 0), c.id);
    assert.ok(c.target_failed_checks.some((f) => f.value_gate_failed_in.length > 0), c.id);
  }
  for (const id of ["NC-OR-01", "NC-OR-02", "NC-OR-03", "NC-OR-04", "NC-OR-05", "NC-OR-06", "NC-OR-07", "NC-OR-08"]) {
    const c = rec.controls.find((x) => x.id === id);
    assert.equal(c.mode, "full_reseal");
    assert.equal(c.parity_measured, true, id);
    assert.equal(c.target_divergences, 0, `${id}: all full-reseal controls must be caught by the value gate with 0 divergences`);
  }
  assert.equal(rec.runtime_mutation_breakdown.three_runtime_cpp_py_js_full_reseal, 5);
  assert.equal(rec.runtime_mutation_breakdown.two_runtime_py_js_full_reseal, 3);
  assert.equal(rec.runtime_mutation_breakdown.single_runtime_cpp_only, 1);
  const single = rec.controls.find((x) => x.id === "NC-OR-09");
  assert.equal(single.mode, "single_runtime_cpp_only");
  assert.deepEqual(single.runtimes_mutated, ["native"]);
  assert.ok(single.target_divergences > 0);
});

test("NC-13 [SIGNED MANIFEST] tools/sign_assurance_manifest.py --self-test (12/12 tamper, provider, key_scope, int-vs-bool, atomic-sign, CLI single-read TOCTOU, zero-read-on-bad-sig & bounded-read/FIFO controls), --sign guard, external-root verify (incl. omitted-pin rogue rejection), and check_nc_tap.py --self-test pass offline", () => {
  const st = spawnSync("python3", ["-I", "-B", "tools/sign_assurance_manifest.py", "--self-test"], {
    cwd: SITE,
    encoding: "utf8",
  });
  assert.equal(st.status, 0, `sign_assurance_manifest.py --self-test failed:\n${st.stdout}\n${st.stderr}`);
  const stDoc = JSON.parse(st.stdout.trim());
  assert.equal(stDoc.self_test, "ok");
  assert.equal(stDoc.controls_caught, 12);
  assert.equal(stDoc.controls_total, 12);

  const vr = spawnSync("python3", ["-I", "-B", "tools/sign_assurance_manifest.py", "--verify"], {
    cwd: SITE,
    encoding: "utf8",
  });
  assert.equal(vr.status, 0, `sign_assurance_manifest.py --verify failed:\n${vr.stdout}\n${vr.stderr}`);
  const vrDoc = JSON.parse(vr.stdout.trim());
  assert.equal(vrDoc.verify, "ok");
  assert.equal(vrDoc.signature_tier, "SIGNED_RELEASE_KEY");
  assert.equal(vrDoc.key_scope, "configured_signer");
  assert.equal(vrDoc.artifacts_bound, 37);

  // --sign without VERICULL_PUBLISHER_BUILD=1 must fail closed (exit 2) before reading any key or writing.
  const noEnv = { ...process.env };
  delete noEnv.VERICULL_PUBLISHER_BUILD;
  const signRefused = spawnSync("python3", ["-I", "-B", "tools/sign_assurance_manifest.py", "--sign"], {
    cwd: SITE,
    env: noEnv,
    encoding: "utf8",
  });
  assert.equal(signRefused.status, 2, `sign_assurance_manifest.py --sign must exit 2 without opt-in, got ${signRefused.status}`);
  assert.match(signRefused.stderr, /VERICULL_PUBLISHER_BUILD=1/);

  // Hostile-checkout procedure: run trusted verifier from SITE against a separate candidate --repo-root
  // and explicit external --pin without executing code from the candidate checkout.
  const candTmp = mkdtempSync(join(tmpdir(), "vc-nc13-cand-"));
  try {
    const manifestObj = JSON.parse(readFileSync(join(SITE, "public/audit/assurance-manifest.json"), "utf8"));
    for (const rel of [...Object.keys(manifestObj.artifacts), "public/audit/assurance-manifest.json"]) {
      const dst = join(candTmp, rel);
      mkdirSync(dirname(dst), { recursive: true });
      copyFileSync(join(SITE, rel), dst);
    }
    const extOk = spawnSync(
      "python3",
      [
        "-I", "-B", join(SITE, "tools/sign_assurance_manifest.py"),
        "--verify", "--repo-root", candTmp, "--pin", join(SITE, "tools/release-publisher-pin.json"),
      ],
      { cwd: candTmp, encoding: "utf8" },
    );
    assert.equal(extOk.status, 0, `external-root verify failed on clean candidate:\n${extOk.stdout}\n${extOk.stderr}`);
    // Omitting --pin must ALSO default to the trusted verifier installation's pin (and pass on clean candidate).
    const extDefaultPinOk = spawnSync(
      "python3",
      [
        "-I", "-B", join(SITE, "tools/sign_assurance_manifest.py"),
        "--verify", "--repo-root", candTmp,
      ],
      { cwd: candTmp, encoding: "utf8" },
    );
    assert.equal(extDefaultPinOk.status, 0, `external-root verify with default trusted pin failed:\n${extDefaultPinOk.stdout}\n${extDefaultPinOk.stderr}`);

    const victim = join(candTmp, "public/audit/h00-audit-report.json");
    const victimOrig = readFileSync(victim);
    writeFileSync(victim, Buffer.concat([victimOrig, Buffer.from("X")]));
    const extBad = spawnSync(
      "python3",
      [
        "-I", "-B", join(SITE, "tools/sign_assurance_manifest.py"),
        "--verify", "--repo-root", candTmp, "--pin", join(SITE, "tools/release-publisher-pin.json"),
      ],
      { cwd: candTmp, encoding: "utf8" },
    );
    assert.equal(extBad.status, 1, `external-root verify must fail on tampered candidate, got ${extBad.status}`);

    // Omitted-pin rogue-signer control: candidate supplies its own rogue tools/release-publisher-pin.json
    // and a validly rogue-signed assurance-manifest.json over its tampered artifact. Running the trusted
    // verifier WITHOUT --pin MUST enforce ROOT's pin and reject the rogue candidate.
    const rogueRes = runPy(`
import hashlib, json, subprocess, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import sign_assurance_manifest as sm

cand = Path(${JSON.stringify(candTmp)})
seed_rogue = hashlib.sha256(b"VERICULL-NC13-ROGUE-CANDIDATE-KEY").digest()
pub_rogue = sm.ed25519_pubkey_from_seed(seed_rogue, allow_pure_python_secret_ops=True)
cand_pin = cand / sm.PIN_REL
cand_pin.parent.mkdir(parents=True, exist_ok=True)
cand_pin.write_text(json.dumps({
    "schema": "vericull.publisher-pin.v1",
    "ed25519_public_key_hex": pub_rogue.hex(),
    "ed25519_public_key_fingerprint_sha256": sm.sha256_bytes(pub_rogue),
}), encoding="utf-8")
rogue_doc = sm.sign_manifest(cand, cand_pin, seed_rogue, allow_pure_python_secret_ops=True)
(cand / sm.MANIFEST_REL).write_bytes(sm.render(rogue_doc))

# Sanity: rogue manifest DOES validate against candidate's own rogue pin.
rogue_self_errs = sm.verify_manifest(cand, cand / sm.MANIFEST_REL, cand_pin)
# Trusted CLI invoked WITHOUT --pin MUST reject candidate's rogue key.
proc = subprocess.run(
    [sys.executable, "-I", "-B", str(Path("tools/sign_assurance_manifest.py").resolve()), "--verify", "--repo-root", str(cand)],
    cwd=cand, capture_output=True, text=True,
)
print(json.dumps({"rogue_self_errs": rogue_self_errs, "rc": proc.returncode, "out": json.loads(proc.stdout.strip())}))
`);
    assert.deepEqual(rogueRes.rogue_self_errs, [], "rogue candidate fixture must self-verify against its own rogue pin");
    assert.equal(rogueRes.rc, 1, "external-root --verify without --pin must reject rogue-signed candidate");
    assert.equal(rogueRes.out.verify, "FAIL");
    assert.ok(
      (rogueRes.out.errors || []).some((e) => String(e).includes("does not match pinned publisher key")),
      `omitted-pin rogue candidate must fail with pinned-key mismatch, got: ${JSON.stringify(rogueRes.out.errors)}`,
    );
  } finally {
    rmSync(candTmp, { recursive: true, force: true });
  }

  // TAP parser negative-control self-test (rejects wrong skipped test, bailouts, and non-terminal counters).
  const tapSt = spawnSync("python3", ["-I", "-B", "tools/check_nc_tap.py", "--self-test"], {
    cwd: SITE,
    encoding: "utf8",
  });
  assert.equal(tapSt.status, 0, `check_nc_tap.py --self-test failed:\n${tapSt.stdout}\n${tapSt.stderr}`);
  assert.match(tapSt.stdout, /CHECK_NC_TAP_SELF_TEST ok \(18\/18\)/);
});

test("NC-14 [WITNESS KIT] tools/build_witness_kit.py --verify reproduces public/releases/vericull-witness-kit-v4.tar.gz (with Ed25519-authenticated decompressed-tar fallback, signature-only & extra-key rejection across both kit CLIs)", () => {
  const vr = spawnSync("python3", ["-I", "-B", "tools/build_witness_kit.py", "--verify"], {
    cwd: SITE,
    encoding: "utf8",
  });
  assert.equal(vr.status, 0, `build_witness_kit.py --verify failed:\n${vr.stdout}\n${vr.stderr}`);
  const doc = JSON.parse(vr.stdout.trim());
  const signedManifest = JSON.parse(readFileSync(join(SITE, "public/audit/assurance-manifest.json"), "utf8"));
  assert.equal(doc.verify, "ok");
  assert.equal(doc.file_count, 12);
  assert.equal(doc.manifest_signature_verified, true);
  assert.equal(doc.sha256, signedManifest.artifacts["public/releases/vericull-witness-kit-v4.tar.gz"].sha256);
  assert.ok(
    doc.verify_mode === "exact_gzip_bytes" || doc.verify_mode === "authenticated_sha_and_exact_tar_bytes",
    `unexpected witness kit verify_mode: ${doc.verify_mode}`,
  );

  // Verify zlib-ng / alternative-gzip decompressed-tar equivalence + cryptographic manifest controls:
  //   1. Local rebuild with compresslevel=1 (different gzip bytes, identical USTAR tar bytes) -> PASS (authenticated_sha_and_exact_tar_bytes)
  //   2. 1-byte tar payload mutation -> MISMATCH
  //   3. Unsigned manifest digest rewrite matching a re-compressed archive on disk -> fail-closed MISMATCH
  //   4. Signature-only 1-nibble flip (payload, payload_sha256, key, archive ALL unchanged) -> MISMATCH on BOTH witness & refutation kit CLIs
  //   5. Extra unsigned top-level key in manifest -> MISMATCH on BOTH witness & refutation kit CLIs
  const equivRes = runPy(`
import copy, gzip, hashlib, io, json, shutil, subprocess, sys, tempfile
from contextlib import redirect_stdout
from pathlib import Path
sys.path.insert(0, ".")
from tools import build_witness_kit as bwk

root = Path(".").resolve()
kit_rel = "public/releases/vericull-witness-kit-v4.tar.gz"
ref_rel = "public/releases/vericull-refutation-kit-20261123-20674f12.tar.gz"
orig_gz = (root / kit_rel).read_bytes()
orig_tar = gzip.decompress(orig_gz)
alt_gz = gzip.compress(orig_tar, compresslevel=1, mtime=0)
assert alt_gz != orig_gz, "expected compresslevel=1 gzip bytes to differ from compresslevel=9"
alt_sha = hashlib.sha256(alt_gz).hexdigest()
mut_tar = orig_tar[:-1] + bytes([orig_tar[-1] ^ 0x01])
mut_gz = gzip.compress(mut_tar, compresslevel=1, mtime=0)

# Case 1: Unmodified signed archive + unmodified signed manifest, local rebuild produces compresslevel=1 gzip
orig_build = bwk.build_tar_gz_bytes
try:
    bwk.build_tar_gz_bytes = lambda r, *a, **kw: (alt_gz, 12)
    buf1 = io.StringIO()
    with redirect_stdout(buf1):
        rc_alt = bwk.main(["--verify", "--repo-root", str(root)])
    doc_alt = json.loads(buf1.getvalue().strip())

    # Case 2: Unmodified signed archive + unmodified signed manifest, local rebuild produces 1-byte mutated tar
    bwk.build_tar_gz_bytes = lambda r, *a, **kw: (mut_gz, 12)
    buf2 = io.StringIO()
    with redirect_stdout(buf2):
        rc_mut = bwk.main(["--verify", "--repo-root", str(root)])
    doc_mut = json.loads(buf2.getvalue().strip())
finally:
    bwk.build_tar_gz_bytes = orig_build

# Cases 3, 4, 5: Isolated temp clone covering both witness kit and refutation kit CLIs
with tempfile.TemporaryDirectory(prefix="vc-nc14-kit-controls-") as td:
    r = Path(td)
    for d in ("clouds", "corpus", "data", "include", "native", "tests", "tools", "vericull"):
        shutil.copytree(root / d, r / d, ignore=lambda _s, n: {"__pycache__", ".git"} & set(n))
    shutil.copyfile(root / "package.json", r / "package.json")
    for sub in ("public/audit", "public/data", "public/releases", "public/scripts", "public/verify"):
        shutil.copytree(root / sub, r / sub, ignore=lambda _s, n: {"__pycache__", ".git"} & set(n))
    orig_am_text = (root / "public/audit/assurance-manifest.json").read_text("utf-8")
    orig_am = json.loads(orig_am_text)

    # Case 3: Unsigned manifest digest rewrite matching alt_gz on disk -> MUST fail closed
    (r / kit_rel).write_bytes(alt_gz)
    am3 = copy.deepcopy(orig_am)
    am3["artifacts"][kit_rel]["sha256"] = alt_sha
    (r / "public/audit/assurance-manifest.json").write_text(json.dumps(am3), encoding="utf-8")
    proc3 = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_witness_kit.py"), "--verify", "--repo-root", str(r)], capture_output=True, text=True)
    rc_unsigned = proc3.returncode
    doc_unsigned = json.loads(proc3.stdout.strip())
    (r / kit_rel).write_bytes(orig_gz)

    # Case 4: Signature-only mutation (exact original payload, payload_sha256, key, and archives intact!)
    am4 = copy.deepcopy(orig_am)
    sig_hex = am4["signing"]["ed25519_signature_hex"]
    flipped = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
    am4["signing"]["ed25519_signature_hex"] = flipped
    (r / "public/audit/assurance-manifest.json").write_text(json.dumps(am4), encoding="utf-8")
    p4_wk = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_witness_kit.py"), "--verify", "--repo-root", str(r)], capture_output=True, text=True)
    p4_rk = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_open_refutation_kit.py"), "--verify", "--repo-root", str(r)], capture_output=True, text=True)

    # Case 5: Extra top-level unsigned field with valid signature over PAYLOAD_FIELDS -> MUST fail closed on BOTH kits
    am5 = copy.deepcopy(orig_am)
    am5["unsigned_extra_field"] = "smuggled"
    (r / "public/audit/assurance-manifest.json").write_text(json.dumps(am5), encoding="utf-8")
    p5_wk = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_witness_kit.py"), "--verify", "--repo-root", str(r)], capture_output=True, text=True)
    p5_rk = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_open_refutation_kit.py"), "--verify", "--repo-root", str(r)], capture_output=True, text=True)

print(json.dumps({
    "rc_alt": rc_alt, "doc_alt": doc_alt,
    "rc_mut": rc_mut, "doc_mut": doc_mut,
    "rc_unsigned": rc_unsigned, "doc_unsigned": doc_unsigned,
    "rc_sig_wk": p4_wk.returncode, "doc_sig_wk": json.loads(p4_wk.stdout.strip()),
    "rc_sig_rk": p4_rk.returncode, "doc_sig_rk": json.loads(p4_rk.stdout.strip()),
    "rc_extra_wk": p5_wk.returncode, "doc_extra_wk": json.loads(p5_wk.stdout.strip()),
    "rc_extra_rk": p5_rk.returncode, "doc_extra_rk": json.loads(p5_rk.stdout.strip()),
}))
`);
  assert.equal(equivRes.rc_alt, 0, "differing local gzip encoding with identical tar payload against Ed25519-signed archive/manifest must pass");
  assert.equal(equivRes.doc_alt.verify, "ok");
  assert.equal(equivRes.doc_alt.manifest_signature_verified, true);
  assert.equal(equivRes.doc_alt.verify_mode, "authenticated_sha_and_exact_tar_bytes");
  assert.equal(equivRes.rc_mut, 1, "differing tar payload must fail even when signed archive on disk is unmodified");
  assert.equal(equivRes.doc_mut.verify, "MISMATCH");
  assert.equal(equivRes.rc_unsigned, 1, "unsigned manifest rewrite must fail closed even when tar bytes and rewritten digest match");
  assert.equal(equivRes.doc_unsigned.verify, "MISMATCH");
  assert.equal(equivRes.doc_unsigned.manifest_signature_verified, false);
  assert.equal(equivRes.rc_sig_wk, 1, "signature-only mutation must fail witness kit verification");
  assert.equal(equivRes.doc_sig_wk.verify, "MISMATCH");
  assert.equal(equivRes.doc_sig_wk.manifest_signature_verified, false);

  // Verify standalone redistribution bundles (inner signed kits + trusted LICENSE-MIT/APACHE/NOTICE/README-VERIFY.txt + .sha256).
  const kb = spawnSync("python3", ["-I", "-B", "tools/build_kit_bundles.py", "--verify"], {
    cwd: SITE,
    encoding: "utf8",
  });
  assert.equal(kb.status, 0, `build_kit_bundles.py --verify failed:\n${kb.stdout}\n${kb.stderr}`);
  const kbDoc = JSON.parse(kb.stdout.trim());
  assert.equal(kbDoc.verify, "ok");
  assert.equal(kbDoc.bundles.length, 2);
  assert.ok(kbDoc.bundles.every((b) => b.ok === true && b.sha256_sidecar_ok === true));

  // Write mode without VERICULL_PUBLISHER_BUILD=1 must fail closed (exit 2).
  const noPubEnv = { ...process.env };
  delete noPubEnv.VERICULL_PUBLISHER_BUILD;
  const kbWriteRefused = spawnSync("python3", ["-I", "-B", "tools/build_kit_bundles.py"], {
    cwd: SITE,
    env: noPubEnv,
    encoding: "utf8",
  });
  assert.equal(kbWriteRefused.status, 2, `build_kit_bundles.py write mode must exit 2 without opt-in, got ${kbWriteRefused.status}`);
  assert.match(kbWriteRefused.stderr, /VERICULL_PUBLISHER_BUILD=1/);

  // Joint sidecar+wrapper tamper control, live --extract-kit single-read auth/extraction controls,
  // advertised download-page hash binding, and bounded application-visible gzip read controls:
  const kbControls = runPy(`
import gzip, hashlib, io, json, os, shutil, stat, subprocess, sys, tarfile, tempfile
from pathlib import Path
sys.path.insert(0, ".")
from tools import build_kit_bundles as bkb

root = Path(".").resolve()
sm = bkb._load_sign_manifest_mod()

# 0. Inspect README-VERIFY.txt AND execute the actual --extract-kit procedure for BOTH kits
#    (positive original archive + negative same-length 1-byte mutation + negative bad manifest + FIFO).
extract_results = {}
with tempfile.TemporaryDirectory(prefix="vc-nc14-extract-") as ext_td:
    etd = Path(ext_td)
    pin_p = root / "tools/release-publisher-pin.json"
    for bundle in bkb.BUNDLES:
        inner_name = Path(bundle["inner_rel"]).name
        with tarfile.open(root / bundle["out_rel"], mode="r:gz") as tf:
            txt = tf.extractfile(f"{bundle['name']}/README-VERIFY.txt").read().decode("utf-8")
        # Extract the unchanged inner tarball from the distribution wrapper for testing.
        inner_copy = etd / inner_name
        with tarfile.open(root / bundle["out_rel"], mode="r:gz") as tf:
            inner_bytes = tf.extractfile(f"{bundle['name']}/{inner_name}").read()
        inner_copy.write_bytes(inner_bytes)

        # (a) Positive control: authentic inner archive -> exit 0, status marker, mode 0700,
        #     AND exact independent file-path + SHA-256 inventory parity against the authenticated inner archive.
        expected_inv = {}
        with tarfile.open(fileobj=io.BytesIO(inner_bytes), mode="r:gz") as tf_ref:
            for mem in tf_ref.getmembers():
                if mem.isreg():
                    norm_rel = "/".join(p for p in Path(mem.name).parts if p not in ("", "."))
                    expected_inv[norm_rel] = hashlib.sha256(tf_ref.extractfile(mem).read()).hexdigest()
        dest_ok = etd / f"ok-{bundle['kind']}"
        p_ok = subprocess.run(
            [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"),
             "--extract-kit", str(inner_copy), "--kit", bundle["kind"],
             "--dest", str(dest_ok), "--repo-root", str(root), "--pin", str(pin_p)],
            capture_output=True, text=True,
        )
        ok_doc = json.loads(p_ok.stdout.strip()) if p_ok.returncode == 0 else {}
        actual_inv = {}
        dest_mode = 0
        if dest_ok.is_dir():
            dest_mode = stat.S_IMODE(dest_ok.stat().st_mode)
            for dp, _, fns in os.walk(dest_ok):
                for fn in fns:
                    fp = Path(dp) / fn
                    actual_inv[fp.relative_to(dest_ok).as_posix()] = hashlib.sha256(fp.read_bytes()).hexdigest()

        # (a2) Pre-existing empty destination MUST be rejected (exclusive create required).
        dest_pre = etd / f"preexists-{bundle['kind']}"
        dest_pre.mkdir(mode=0o700)
        p_pre = subprocess.run(
            [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"),
             "--extract-kit", str(inner_copy), "--kit", bundle["kind"],
             "--dest", str(dest_pre), "--repo-root", str(root), "--pin", str(pin_p)],
            capture_output=True, text=True,
        )

        # (b) Same-length 1-byte digest tamper -> exit 1, no success marker, zero extracted files.
        bad_arc = etd / f"tampered-{inner_name}"
        bad_arc.write_bytes(bytes([inner_bytes[0] ^ 0x01]) + inner_bytes[1:])
        dest_bad = etd / f"bad-{bundle['kind']}"
        p_bad = subprocess.run(
            [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"),
             "--extract-kit", str(bad_arc), "--kit", bundle["kind"],
             "--dest", str(dest_bad), "--repo-root", str(root), "--pin", str(pin_p)],
            capture_output=True, text=True,
        )

        # (c) Signature-only mutation on an otherwise intact manifest -> exit 1, signature diagnostic, no dest.
        bad_repo = etd / f"badsig-repo-{bundle['kind']}"
        (bad_repo / "public" / "audit").mkdir(parents=True)
        man_doc_mut = json.loads((root / "public/audit/assurance-manifest.json").read_text(encoding="utf-8"))
        orig_sig_hex = man_doc_mut["signing"]["ed25519_signature_hex"]
        man_doc_mut["signing"]["ed25519_signature_hex"] = ("0" if orig_sig_hex[0] != "0" else "1") + orig_sig_hex[1:]
        (bad_repo / "public/audit/assurance-manifest.json").write_text(
            json.dumps(man_doc_mut, indent=2, sort_keys=True) + "\\n", encoding="utf-8"
        )
        dest_man = etd / f"badsig-{bundle['kind']}"
        p_man = subprocess.run(
            [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"),
             "--extract-kit", str(inner_copy), "--kit", bundle["kind"],
             "--dest", str(dest_man), "--repo-root", str(bad_repo), "--pin", str(pin_p)],
            capture_output=True, text=True,
        )

        # (d) FIFO archive (POSIX) -> nonblocking exit 1, zero extracted files.
        fifo_ok = True
        if hasattr(os, "mkfifo"):
            fp = etd / f"fifo-{bundle['kind']}.tar.gz"
            os.mkfifo(fp)
            dest_fifo = etd / f"fifo-dest-{bundle['kind']}"
            p_fifo = subprocess.run(
                [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"),
                 "--extract-kit", str(fp), "--kit", bundle["kind"],
                 "--dest", str(dest_fifo), "--repo-root", str(root), "--pin", str(pin_p)],
                capture_output=True, text=True, timeout=5,
            )
            fifo_ok = (p_fifo.returncode == 1 and "not_regular" in p_fifo.stderr and not dest_fifo.exists())

        extract_results[bundle["name"]] = {
            "kind": bundle["kind"],
            "readme_has_inner": inner_name in txt,
            "readme_no_placeholder": "{inner_name}" not in txt,
            "readme_has_extract_cmd": "--extract-kit" in txt and "&& \\\\" in txt,
            "ok_rc": p_ok.returncode,
            "ok_status": ok_doc.get("status"),
            "ok_files": ok_doc.get("extracted_files", 0),
            "expected_inv_count": len(expected_inv),
            "inv_exact_match": actual_inv == expected_inv,
            "dest_mode": dest_mode,
            "pre_rc": p_pre.returncode,
            "pre_err": p_pre.stderr,
            "bad_rc": p_bad.returncode,
            "bad_no_marker": "INNER_TARBALL_AUTHENTICATED_AND_EXTRACTED" not in (p_bad.stdout + p_bad.stderr),
            "bad_no_dest": not dest_bad.exists(),
            "man_rc": p_man.returncode,
            "man_sig_diag": "Ed25519 signature verification failed" in (p_man.stdout + p_man.stderr),
            "man_no_marker": "INNER_TARBALL_AUTHENTICATED_AND_EXTRACTED" not in (p_man.stdout + p_man.stderr),
            "man_no_dest": not dest_man.exists(),
            "fifo_ok": fifo_ok,
        }

# 1. Bounded application-visible GzipFile.read() verifier controls across MULTIPLE chunks (exact boundary):
#    expected_tar = 256 B = 4 * 64 B (chunk_size=64).
#    (a) alternate compresslevel=1 valid gzip stream -> True
#    (b) matching prefix + 1 excess trailing byte -> False with shrinking read requests [64,64,64,64,1]
#    (c) 10 MiB compressed-zero bomb -> False with shrinking requests bounded by min(64, remaining+1)
chunk_sz = 64
expected_tar = b"0123456789abcdef" * 16  # 256 bytes = exact 4 * chunk_sz boundary
alt_level_gz = gzip.compress(expected_tar, compresslevel=1, mtime=0)
alt_level_eq = bkb._gzip_stream_equals_bytes(alt_level_gz, expected_tar, chunk_size=chunk_sz)

excess_reqs = []
excess_rets = []
orig_read = gzip.GzipFile.read
def spy_excess_read(self, size=-1):
    excess_reqs.append(size)
    chunk = orig_read(self, size)
    excess_rets.append(len(chunk))
    return chunk
try:
    gzip.GzipFile.read = spy_excess_read
    excess_byte_eq = bkb._gzip_stream_equals_bytes(
        gzip.compress(expected_tar + b"X", compresslevel=6, mtime=0), expected_tar, chunk_size=chunk_sz
    )
finally:
    gzip.GzipFile.read = orig_read

bomb_gz = gzip.compress(b"\\x00" * (10 * 1024 * 1024), compresslevel=9, mtime=0)
bomb_reqs = []
bomb_rets = []
def spy_gz_read(self, size=-1):
    bomb_reqs.append(size)
    chunk = orig_read(self, size)
    bomb_rets.append(len(chunk))
    return chunk
try:
    gzip.GzipFile.read = spy_gz_read
    bomb_eq = bkb._gzip_stream_equals_bytes(bomb_gz, expected_tar, chunk_size=chunk_sz)
finally:
    gzip.GzipFile.read = orig_read

# 2. Joint sidecar + wrapper mutation control AND downloads HTML controls (stale, swapped, missing EN/KO):
with tempfile.TemporaryDirectory(prefix="vc-nc14-kb-joint-") as td:
    cand = Path(td)
    for sc in ("LICENSE-MIT", "LICENSE-APACHE", "NOTICE"):
        shutil.copyfile(root / sc, cand / sc)
    for sub in ("public/audit", "public/releases", "public/downloads", "public/ko/downloads"):
        shutil.copytree(root / sub, cand / sub)
    # Clean candidate baseline must pass first (including HTML outer+inner record binding on EN & KO).
    p_clean = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(cand)],
        capture_output=True, text=True,
    )
    en_html = cand / "public/downloads/index.html"
    ko_html = cand / "public/ko/downloads/index.html"
    orig_en = en_html.read_text(encoding="utf-8")
    orig_ko = ko_html.read_text(encoding="utf-8")
    clean_doc = json.loads(p_clean.stdout.strip())
    w_sha = clean_doc["bundles"][0]["bundle_sha256"]
    r_sha = clean_doc["bundles"][1]["bundle_sha256"]

    # (i) Stale advertised outer hash in EN HTML -> MUST FAIL.
    en_html.write_text(orig_en.replace(w_sha, "0" * 64), encoding="utf-8")
    p_stale_html = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(cand)],
        capture_output=True, text=True,
    )
    en_html.write_text(orig_en, encoding="utf-8")

    # (ii) Swapping the two outer hashes in EN HTML (both hashes remain present, wrong labels) -> MUST FAIL.
    swapped_en = orig_en.replace(w_sha, "__TMP_W__").replace(r_sha, w_sha).replace("__TMP_W__", r_sha)
    en_html.write_text(swapped_en, encoding="utf-8")
    p_swap_html = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(cand)],
        capture_output=True, text=True,
    )
    en_html.write_text(orig_en, encoding="utf-8")

    # (iii) Deleting EN HTML -> MUST FAIL.
    en_html.unlink()
    p_del_en = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(cand)],
        capture_output=True, text=True,
    )
    en_html.write_text(orig_en, encoding="utf-8")

    # (iv) Deleting KO HTML -> MUST FAIL.
    ko_html.unlink()
    p_del_ko = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(cand)],
        capture_output=True, text=True,
    )
    ko_html.write_text(orig_ko, encoding="utf-8")

    # Mutate cand/NOTICE AND rebuild matching wrapper + .sha256 from cand's mutated sidecar -> MUST FAIL.
    (cand / "NOTICE").write_bytes((root / "NOTICE").read_bytes() + b"\\nMUTATED-NOTICE\\n")
    am = json.loads((cand / "public/audit/assurance-manifest.json").read_text("utf-8"))
    for bundle in bkb.BUNDLES:
        ent = am["artifacts"][bundle["inner_rel"]]
        mut_gz, _, _ = bkb.build_bundle_pair(
            cand, bundle, sm, ent["sha256"], ent["bytes"], trusted_sidecar_root=cand
        )
        out_p = cand / bundle["out_rel"]
        out_p.write_bytes(mut_gz)
        out_p.with_name(out_p.name + ".sha256").write_text(
            f"{bkb.sha256_bytes(mut_gz)}  {out_p.name}\\n", encoding="utf-8"
        )
    p_joint = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(cand)],
        capture_output=True, text=True,
    )

print(json.dumps({
    "extract_results": extract_results,
    "alt_level_eq": alt_level_eq,
    "excess_byte_eq": excess_byte_eq,
    "excess_reqs": excess_reqs,
    "excess_rets": excess_rets,
    "chunk_sz": chunk_sz,
    "expected_len": len(expected_tar),
    "bomb_eq": bomb_eq,
    "bomb_reqs": bomb_reqs,
    "bomb_rets": bomb_rets,
    "clean_rc": p_clean.returncode,
    "stale_html_rc": p_stale_html.returncode,
    "stale_html_doc": json.loads(p_stale_html.stdout.strip()),
    "swap_html_rc": p_swap_html.returncode,
    "swap_html_doc": json.loads(p_swap_html.stdout.strip()),
    "del_en_rc": p_del_en.returncode,
    "del_en_doc": json.loads(p_del_en.stdout.strip()),
    "del_ko_rc": p_del_ko.returncode,
    "del_ko_doc": json.loads(p_del_ko.stdout.strip()),
    "joint_rc": p_joint.returncode,
    "joint_doc": json.loads(p_joint.stdout.strip()),
}))
`);
  for (const [bname, ex] of Object.entries(kbControls.extract_results)) {
    const wantCount = ex.kind === "witness" ? 13 : 20;
    assert.equal(ex.readme_has_inner, true, `${bname} README-VERIFY.txt must interpolate inner archive filename`);
    assert.equal(ex.readme_no_placeholder, true, `${bname} README-VERIFY.txt must not contain literal {inner_name}`);
    assert.equal(ex.readme_has_extract_cmd, true, `${bname} README-VERIFY.txt must invoke chained --extract-kit`);
    assert.equal(ex.ok_rc, 0, `${bname} --extract-kit clean baseline must exit 0`);
    assert.equal(ex.ok_status, "INNER_TARBALL_AUTHENTICATED_AND_EXTRACTED");
    assert.equal(ex.expected_inv_count, wantCount, `${bname} authenticated archive must contain exactly ${wantCount} regular files`);
    assert.equal(ex.ok_files, wantCount, `${bname} --extract-kit reported count must equal ${wantCount}`);
    assert.equal(ex.inv_exact_match, true, `${bname} every extracted relative path and SHA-256 must match authenticated archive`);
    assert.equal(ex.dest_mode, 0o700, `${bname} extracted destination mode must be 0700`);
    assert.equal(ex.pre_rc, 1, `${bname} --extract-kit must reject pre-existing destination directory`);
    assert.match(ex.pre_err, /must not already exist|already exists/);
    assert.equal(ex.bad_rc, 1, `${bname} --extract-kit must reject same-length 1-byte digest mutation`);
    assert.equal(ex.bad_no_marker, true);
    assert.equal(ex.bad_no_dest, true, `${bname} failed --extract-kit must leave zero extracted files`);
    assert.equal(ex.man_rc, 1, `${bname} --extract-kit must reject signature-only manifest mutation`);
    assert.equal(ex.man_sig_diag, true, `${bname} --extract-kit must emit Ed25519 signature diagnostic`);
    assert.equal(ex.man_no_marker, true);
    assert.equal(ex.man_no_dest, true);
    assert.equal(ex.fifo_ok, true, `${bname} --extract-kit must reject FIFO nonblocking without extracting`);
  }
  assert.equal(kbControls.alt_level_eq, true, "streaming gzip verifier must accept equivalent alternate-compression-level gzip stream");
  assert.equal(kbControls.excess_byte_eq, false, "streaming gzip verifier must reject matching prefix with 1 excess trailing byte");
  assert.equal(kbControls.excess_reqs.length, 5, `4 chunks + final 1-byte probe must make exactly 5 read calls, got: ${JSON.stringify(kbControls.excess_reqs)}`);
  {
    let off = 0;
    for (let i = 0; i < kbControls.excess_reqs.length; ++i) {
      const wantMax = Math.min(kbControls.chunk_sz, (kbControls.expected_len - off) + 1);
      assert.equal(kbControls.excess_reqs[i], wantMax, `excess read #${i} request must equal min(chunk_size, remaining+1)=${wantMax}`);
      assert.ok(kbControls.excess_rets[i] > 0 && kbControls.excess_rets[i] <= wantMax);
      off += kbControls.excess_rets[i];
    }
    assert.equal(kbControls.excess_reqs[kbControls.excess_reqs.length - 1], 1, "final excess-byte probe must request exactly 1 byte");
  }
  assert.equal(kbControls.bomb_eq, false, "streaming gzip verifier must reject 10 MiB compressed-zero bomb");
  assert.ok(kbControls.bomb_reqs.length >= 1, "bomb test must record nonempty read calls");
  {
    let off = 0;
    for (let i = 0; i < kbControls.bomb_reqs.length; ++i) {
      const wantMax = Math.min(kbControls.chunk_sz, (kbControls.expected_len - off) + 1);
      assert.ok(kbControls.bomb_reqs[i] > 0 && kbControls.bomb_reqs[i] <= wantMax, `bomb read #${i} request must stay <= remaining+1 (${wantMax})`);
      assert.ok(kbControls.bomb_rets[i] > 0 && kbControls.bomb_rets[i] <= wantMax);
      off += kbControls.bomb_rets[i];
    }
    assert.ok(off > 0 && off <= kbControls.expected_len + 1);
  }
  assert.equal(kbControls.clean_rc, 0, "clean temp candidate must pass build_kit_bundles.py --verify");
  assert.equal(kbControls.stale_html_rc, 1, "stale advertised outer bundle SHA-256 in downloads/index.html must fail build_kit_bundles.py --verify");
  assert.equal(kbControls.stale_html_doc.bundles[0].html_digest_ok, false);
  assert.equal(kbControls.swap_html_rc, 1, "swapping the two advertised outer bundle digests in HTML must fail build_kit_bundles.py --verify");
  assert.equal(kbControls.swap_html_doc.bundles[0].html_digest_ok, false);
  assert.equal(kbControls.swap_html_doc.bundles[1].html_digest_ok, false);
  assert.equal(kbControls.del_en_rc, 1, "deleting public/downloads/index.html must fail build_kit_bundles.py --verify");
  assert.equal(kbControls.del_en_doc.bundles[0].html_digest_ok, false);
  assert.equal(kbControls.del_ko_rc, 1, "deleting public/ko/downloads/index.html must fail build_kit_bundles.py --verify");
  assert.equal(kbControls.del_ko_doc.bundles[0].html_digest_ok, false);
  assert.equal(kbControls.joint_rc, 1, "jointly altered candidate NOTICE + matching wrapper must fail build_kit_bundles.py --verify");
  assert.equal(kbControls.joint_doc.verify, "MISMATCH");
  assert.ok(
    kbControls.joint_doc.bundles.every((b) => b.ok === false && Array.isArray(b.sidecar_errors) && b.sidecar_errors.some((e) => String(e).includes("NOTICE"))),
    `joint mutation must report NOTICE sidecar mismatch, got: ${JSON.stringify(kbControls.joint_doc)}`,
  );
  assert.equal(equivRes.rc_sig_rk, 1, "signature-only mutation must fail refutation kit verification");
  assert.equal(equivRes.doc_sig_rk.verify, "MISMATCH");
  assert.equal(equivRes.doc_sig_rk.manifest_signature_verified, false);
  assert.equal(equivRes.rc_extra_wk, 1, "extra top-level manifest key must fail witness kit verification");
  assert.equal(equivRes.doc_extra_wk.verify, "MISMATCH");
  assert.equal(equivRes.doc_extra_wk.manifest_signature_verified, false);
  assert.equal(equivRes.rc_extra_rk, 1, "extra top-level manifest key must fail refutation kit verification");
  assert.equal(equivRes.doc_extra_rk.verify, "MISMATCH");
  assert.equal(equivRes.doc_extra_rk.manifest_signature_verified, false);
});

test("NC-15 [H-01 / R2-L1 REGRESSION] h00_audit.py --verify --skip-signed-manifest exits 3, rejects --skip-signed-manifest without --verify, and runs tree hygiene unconditionally", () => {
  const res = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--skip-signed-manifest"], {
    cwd: SITE,
    encoding: "utf8",
  });
  assert.equal(res.status, 3, `h00_audit.py --verify --skip-signed-manifest must exit 3 (non-zero unsigned skip), got ${res.status}:\n${res.stdout}\n${res.stderr}`);
  const doc = JSON.parse(res.stdout.trim());
  assert.equal(doc.signed_manifest_status, "skipped");
  assert.equal(doc.signed_manifest_verified, false);
  assert.equal(doc.verify, "ok_unsigned_skipped");
  assert.equal(doc.pillars.P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST, "PARTIAL_SIGNATURE_SKIPPED");

  // --skip-signed-manifest WITHOUT --verify must be rejected immediately (exit 2) without touching report bytes
  const repPath = join(SITE, "public/audit/h00-audit-report.json");
  const beforeBytes = readFileSync(repPath);
  const badGen = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--skip-signed-manifest"], {
    cwd: SITE,
    encoding: "utf8",
  });
  assert.equal(badGen.status, 2, `h00_audit.py --skip-signed-manifest (without --verify) must exit 2, got ${badGen.status}:\n${badGen.stdout}\n${badGen.stderr}`);
  assert.match(badGen.stdout, /--skip-signed-manifest is only permitted with --verify/);
  assert.equal(Buffer.compare(readFileSync(repPath), beforeBytes), 0, "rejected --skip-signed-manifest must not modify report bytes");

  // Unconditional tree hygiene in --verify --skip-signed-manifest mode: rogue native/vericull_core.h fails closed with executions_started=0
  const hygTmp = mkdtempSync(join(tmpdir(), "vc-nc15-hyg-"));
  try {
    mkdirSync(join(hygTmp, "native"), { recursive: true });
    writeFileSync(join(hygTmp, "native", "vericull_core.h"), "/* rogue */\n");
    const hygRes = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--skip-signed-manifest", "--repo-root", hygTmp], {
      cwd: SITE,
      encoding: "utf8",
    });
    assert.equal(hygRes.status, 1, `rogue header must fail closed even under --skip-signed-manifest (got ${hygRes.status})`);
    const hygDoc = JSON.parse(hygRes.stdout.trim());
    assert.equal(hygDoc.executions_started, 0);
    assert.equal(hygDoc.pillars.P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST, "FAIL_HYGIENE");
    assert.ok((hygDoc.signed_manifest_errors || []).some((e) => String(e).includes("rogue sibling header")));
  } finally {
    rmSync(hygTmp, { recursive: true, force: true });
  }

  // Post-authentication snapshot admission & isolated-interpreter TOCTOU proof (H-03 / H-04):
  //   1. An unlisted file and a symlink to an external fixture inside `target` are NEVER staged into `snap`.
  //   2. After staging, completely REMOVING the original target tree (including its tools/ and vericull/)
  //      cannot break or influence isolated snapshot execution via run_snapshot_build_isolated().
  const snapCheck = runPy(`
import hashlib, json, os, shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, "tools")
import h00_audit as h
import sign_assurance_manifest as sm

root = Path(".").resolve()
with tempfile.TemporaryDirectory(prefix="vc-nc15-toctou-") as td:
    tdp = Path(td)
    target = tdp / "target"
    snap = tdp / "snap"
    ext_secret = tdp / "external_fixture_secret.txt"
    ext_secret.write_text("MUST_NEVER_BE_COPIED\\n", encoding="utf-8")
    for d in ("corpus", "data", "docs", "include", "native", "public", "src", "tests", "tools", "clouds", "vericull"):
        shutil.copytree(root / d, target / d, ignore=lambda _s, n: {"__pycache__", ".git"} & set(n))
    for fn in ("package.json", "pyproject.toml", "THIRD_PARTY_NOTICES.txt"):
        shutil.copyfile(root / fn, target / fn)
    # Plant unlisted regular files (under public/ AND directly under tools/ in a same-root clone)
    # and an unlisted symlink to an external file.
    (target / "public" / "unlisted_secret.txt").write_text("UNLISTED\\n", encoding="utf-8")
    (target / "tools" / "_unlisted_tool_probe.py").write_text("raise RuntimeError('MUST_NEVER_STAGE')\\n", encoding="utf-8")
    os.symlink(ext_secret, target / "docs" / "external_escape_link.txt")
    verified_bytes = {}
    man_bytes = (target / h.ASSURANCE_MANIFEST_REL).read_bytes()
    errs = sm.verify_manifest(target, target / h.ASSURANCE_MANIFEST_REL, root / h.PUBLISHER_PIN_REL, out_verified_bytes=verified_bytes)
    assert errs == [], f"baseline manifest verify failed: {errs}"
    mk_doc = h.load_json_bytes(verified_bytes[h.MERKLE_DOSSIER_REL])
    merkle_bytes = {leaf["path"]: (target / leaf["path"]).read_bytes() for leaf in mk_doc["leaves"]}
    extra_bytes, extra_errs = h.collect_signed_extra_bytes(target, verified_bytes, merkle_bytes)
    assert extra_errs == [], f"extra signed bytes failed: {extra_errs}"
    # Exercise same-root invocation (ROOT == target) via target's own h00_audit module to prove
    # TRUSTED_HELPER_FILES per-file allowlist excludes unlisted files even under tools/.
    same_mod = h.load_module("vc_same_root_h00", target / "tools" / "h00_audit.py")
    same_mod.stage_authenticated_snapshot(target, verified_bytes, merkle_bytes, man_bytes, snap, extra_verified_bytes=extra_bytes)
    unlisted_staged = (snap / "public" / "unlisted_secret.txt").exists()
    unlisted_tool_staged = (snap / "tools" / "_unlisted_tool_probe.py").exists()
    symlink_staged = (snap / "docs" / "external_escape_link.txt").exists() or (snap / "docs" / "external_escape_link.txt").is_symlink()
    # Completely destroy original target tree AFTER staging, then execute isolated child interpreter rooted at snap!
    shutil.rmtree(target)
    rep = same_mod.run_snapshot_build_isolated(snap, h.PINNED_PUBLISHER_TRUST_ANCHOR, tdp)
    rendered = h.render(rep)
    print(json.dumps({
        "unlisted_staged": unlisted_staged,
        "unlisted_tool_staged": unlisted_tool_staged,
        "symlink_staged": symlink_staged,
        "target_deleted_before_exec": not target.exists(),
        "matches_authenticated_report": rendered == verified_bytes[h.REPORT_REL],
        "p7": rep["pillars"]["P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST"]["status"],
    }))
`);
  assert.equal(snapCheck.unlisted_staged, false, "unlisted file in target tree must NEVER be staged into authenticated snapshot");
  assert.equal(snapCheck.unlisted_tool_staged, false, "unlisted file under tools/ in same-root invocation must NEVER be staged");
  assert.equal(snapCheck.symlink_staged, false, "unlisted symlink to external fixture must NEVER be followed or staged");
  assert.equal(snapCheck.target_deleted_before_exec, true, "original target tree was deleted before isolated snapshot execution");
  assert.equal(snapCheck.matches_authenticated_report, true, "isolated snapshot child interpreter must match authenticated report bytes");
  assert.equal(snapCheck.p7, "PASS");

  // --internal-snapshot-report must NOT accept any caller-selected output file or write without publisher opt-in.
  const badOutDir = mkdtempSync(join(tmpdir(), "vc-nc15-badout-"));
  const badOutChild = join(badOutDir, "must_not_exist.json");
  try {
    const badOutFlag = spawnSync(
      "python3",
      ["-I", "-B", "tools/h00_audit.py", "--internal-snapshot-report", "--repo-root", SITE, "--internal-out", badOutChild],
      { cwd: SITE, encoding: "utf8" },
    );
    assert.equal(badOutFlag.status, 2, `--internal-out flag must exit 2 via argparse, got ${badOutFlag.status}`);
    assert.match(badOutFlag.stderr, /unrecognized arguments:.*--internal-out/, `expected argparse unrecognized-argument diagnostic, got: ${badOutFlag.stderr}`);
    assert.equal(existsSync(badOutChild), false, "rejected --internal-out must never create output file");
  } finally {
    rmSync(badOutDir, { recursive: true, force: true });
  }
  const badCombo = spawnSync(
    "python3",
    ["-I", "-B", "tools/h00_audit.py", "--internal-snapshot-report", "--verify", "--repo-root", SITE],
    { cwd: SITE, encoding: "utf8" },
  );
  assert.equal(badCombo.status, 2, "incompatible --internal-snapshot-report + --verify must exit 2");
});

test("NC-16 [R3-M1..R10-L1 REGRESSION] clouds/azure/witness_vm.sh pins subscription, streams all control-plane JSONs + output via raw files (rejecting NUL anywhere), enforces Detach + live VM attachment/single-NIC checks, and withholds RG delete by default across 28 scenarios", () => {
  const cloudRuns = JSON.parse(readFileSync(join(SITE, "public/audit/cloud-runs.json"), "utf8"));
  const azureFrame = cloudRuns.runs.find((r) => r.provider === "azure-vm");
  const kitSha = cloudRuns.pinned_witness_kit_sha256;
  const sdkSha = cloudRuns.pinned_sdk_sha256;
  const validWitnessBuf = Buffer.from(`VERICULL-WITNESS-BEGIN\n${JSON.stringify(azureFrame, null, 2)}\nVERICULL-WITNESS-END\n`, "utf8");
  // Inject raw 0x00 directly inside an otherwise valid framed JSON body, plus preamble/trailer status lines (R10-L1).
  const frameJson = JSON.stringify(azureFrame, null, 2);
  const splitIdx = frameJson.indexOf("Azure VM");
  assert.ok(splitIdx > 0, "azureFrame JSON must contain Azure VM label");
  const rawNulWitnessBuf = Buffer.concat([
    Buffer.from(`VERICULL-WITNESS-BEGIN\n${frameJson.slice(0, splitIdx + 5)}`, "utf8"),
    Buffer.from([0x00]),
    Buffer.from(`${frameJson.slice(splitIdx + 5)}\nVERICULL-WITNESS-END\n`, "utf8"),
  ]);
  const preambleNulWitnessBuf = Buffer.concat([
    Buffer.from("Enable succeeded: status", "utf8"),
    Buffer.from([0x00]),
    Buffer.from("\n", "utf8"),
    validWitnessBuf,
  ]);
  const trailerNulWitnessBuf = Buffer.concat([
    validWitnessBuf,
    Buffer.from("stderr status", "utf8"),
    Buffer.from([0x00]),
    Buffer.from("\n", "utf8"),
  ]);
  const subId = "11111111-2222-3333-4444-555555555555";
  const driftedSubId = "99999999-8888-7777-6666-555555555555";

  const modes = [
    // R7-M2: Default mode deletes ONLY the 6 verified individual ARM IDs and withholds bulk RG delete.
    { name: "default_mode_withholds_rg_delete", deleteRgFlag: false, mainOk: true, expectExitZero: true, expectVmDel: 1, expectResDel: 5, expectRgDel: 0, expectUnconfirmed: false },
    // R6-L2 / R7-M1 / R7-M2: Opt-in --delete-empty-rg deletes 6 exact ARM IDs, re-checks empty RG, deletes RG.
    { name: "main_ok_delete_empty_rg", deleteRgFlag: true, mainOk: true, expectExitZero: true, expectVmDel: 1, expectResDel: 5, expectRgDel: 1, expectUnconfirmed: false },
    // R8-M2: Active default subscription drifts mid-run; every name-based az call stays pinned to --subscription ${subId}.
    { name: "main_ok_default_sub_drifts_midrun", deleteRgFlag: true, mainOk: true, expectExitZero: true, expectVmDel: 1, expectResDel: 5, expectRgDel: 1, expectUnconfirmed: false },
    // R8-M1: Live VM attachment / deleteOption checks refuse ALL deletions if cascade delete or attachment mismatch is possible.
    { name: "main_ok_os_disk_delete_option_not_detach", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_nic_delete_option_not_detach", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_attached_foreign_data_disk", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_attached_wrong_os_disk_id", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_attached_wrong_nic_id", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_attached_second_nic", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    // R9-M1: Raw NUL (0x00) in ANY control-plane cleanup JSON (rg show, resource list, vm show, post-delete list) is preserved via file and fails closed.
    { name: "main_ok_rg_show_raw_nul", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_res_list_raw_nul", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_vm_show_raw_nul", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_post_list_raw_nul", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 1, expectResDel: 5, expectRgDel: 0, expectUnconfirmed: true },
    // R8-M3 / R10-L1: Raw NUL (0x00) anywhere in run-command output (frame body, preamble, or trailer) is preserved via file and rejected.
    { name: "main_ok_raw_nul_in_run_command", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 1, expectResDel: 5, expectRgDel: 1, expectUnconfirmed: false, expectParseError: /WITNESS_PARSE_ERROR:.*NUL byte/ },
    { name: "main_ok_run_command_preamble_nul", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 1, expectResDel: 5, expectRgDel: 1, expectUnconfirmed: false, expectParseError: /WITNESS_PARSE_ERROR:.*NUL byte/ },
    { name: "main_ok_run_command_trailer_nul", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 1, expectResDel: 5, expectRgDel: 1, expectUnconfirmed: false, expectParseError: /WITNESS_PARSE_ERROR:.*NUL byte/ },
    // R7-M1: Mismatched ARM ID (even when VM_ID and list agree on wrong RG/name) aborts ALL deletions.
    { name: "main_ok_wrong_vm_arm_id", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_wrong_disk_arm_id", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    // R6-M2 / R6-L2: Foreign non-VM disk, foreign VM, list fail, or non-empty post-cleanup RG all fail closed.
    { name: "main_ok_foreign_disk", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_foreign_vm", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_resource_list_fail", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "main_ok_post_delete_nonempty", deleteRgFlag: true, mainOk: true, expectExitZero: false, expectVmDel: 1, expectResDel: 5, expectRgDel: 0, expectUnconfirmed: true },
    // Failure-path cleanup scenarios (known VM_ID & lost az vm create reply).
    { name: "mismatch", deleteRgFlag: true, mainOk: false, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "lookup_fail", deleteRgFlag: true, mainOk: false, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "lost_reply_unowned", deleteRgFlag: true, mainOk: false, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "lost_reply_list_fail", deleteRgFlag: true, mainOk: false, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 0, expectUnconfirmed: true },
    { name: "lost_reply_owned", deleteRgFlag: true, mainOk: false, expectExitZero: false, expectVmDel: 1, expectResDel: 5, expectRgDel: 1, expectUnconfirmed: false },
    { name: "lost_reply_absent", deleteRgFlag: true, mainOk: false, expectExitZero: false, expectVmDel: 0, expectResDel: 0, expectRgDel: 1, expectUnconfirmed: false },
  ];

  for (const cfg of modes) {
    const tmp = mkdtempSync(join(tmpdir(), `vc-nc16-${cfg.name}-`));
    try {
      const logFile = join(tmp, "az-calls.log");
      const rgNameFile = join(tmp, "rg-name.txt");
      const rgTagFile = join(tmp, "rg-run-id.txt");
      const vmNameFile = join(tmp, "vm-name.txt");
      const resListCountFile = join(tmp, "res-list-count.txt");
      const rgDeletedFile = join(tmp, "rg-deleted.flag");
      const activeSubFile = join(tmp, "active-sub.txt");
      const witnessFile = join(tmp, "witness-frame.bin");
      writeFileSync(activeSubFile, subId, "utf8");
      const witnessBuf =
        cfg.name === "main_ok_raw_nul_in_run_command"
          ? rawNulWitnessBuf
          : cfg.name === "main_ok_run_command_preamble_nul"
            ? preambleNulWitnessBuf
            : cfg.name === "main_ok_run_command_trailer_nul"
              ? trailerNulWitnessBuf
              : validWitnessBuf;
      writeFileSync(witnessFile, witnessBuf);
      const fakeAz = join(tmp, "az");
      writeFileSync(
        fakeAz,
        `#!/bin/bash
echo "$*" >> "${logFile}"
if [ "$1" = "account" ] && [ "$2" = "show" ]; then
  cat "${activeSubFile}"
  echo ""
  exit 0
fi
# R8-M2: Resolve effective subscription for name-based calls (explicit --subscription or mutable active default).
REQ_SUB=""
HAS_IDS=0
prev=""
for arg in "$@"; do
  if [ "$prev" = "--subscription" ]; then REQ_SUB="$arg"; fi
  if [ "$arg" = "--ids" ]; then HAS_IDS=1; fi
  prev="$arg"
done
if [ "$HAS_IDS" -eq 0 ]; then
  EFF_SUB="\${REQ_SUB:-$(cat "${activeSubFile}")}"
  if [ "$EFF_SUB" != "${subId}" ]; then
    echo "MOCK_AZ_WRONG_SUBSCRIPTION: effective=$EFF_SUB expected=${subId}" >&2
    exit 99
  fi
fi
if [ "$1" = "group" ] && [ "$2" = "exists" ]; then
  if [ -f "${rgDeletedFile}" ]; then echo "false"; elif [ -f "${rgTagFile}" ]; then echo "true"; else echo "false"; fi
  exit 0
fi
if [ "$1" = "group" ] && [ "$2" = "create" ]; then
  prev=""
  for arg in "$@"; do
    if [ "$prev" = "-n" ]; then echo "$arg" > "${rgNameFile}"; fi
    case "$arg" in
      run_id=*) echo "\${arg#run_id=}" > "${rgTagFile}" ;;
    esac
    prev="$arg"
  done
  exit 0
fi
if [ "$1" = "group" ] && [ "$2" = "delete" ]; then
  EXPECTED_RGN=$(cat "${rgNameFile}" 2>/dev/null || echo "")
  GOT_RGN=""
  prev=""
  for arg in "$@"; do
    if [ "$prev" = "-n" ] || [ "$prev" = "--name" ]; then GOT_RGN="$arg"; fi
    prev="$arg"
  done
  if [ -z "$EXPECTED_RGN" ] || [ "$GOT_RGN" != "$EXPECTED_RGN" ]; then
    echo "wrong group delete target: got='$GOT_RGN' expected='$EXPECTED_RGN'" >&2
    exit 1
  fi
  touch "${rgDeletedFile}"
  exit 0
fi
if [ "$1" = "group" ] && [ "$2" = "show" ]; then
  RGN=$(cat "${rgNameFile}")
  RUN_VAL=$(cat "${rgTagFile}")
  if [ "${cfg.name}" = "main_ok_rg_show_raw_nul" ]; then
    printf '["/subscriptions/${subId}/resourceGroups/%s","%s"]\\000\n' "$RGN" "$RUN_VAL"
  else
    printf '["/subscriptions/${subId}/resourceGroups/%s","%s"]\n' "$RGN" "$RUN_VAL"
  fi
  exit 0
fi
if [ "$1" = "network" ] || [ "$1" = "disk" ]; then
  exit 0
fi
if [ "$1" = "vm" ] && [ "$2" = "create" ]; then
  prev=""
  for arg in "$@"; do
    if [ "$prev" = "-n" ]; then echo "$arg" > "${vmNameFile}"; fi
    prev="$arg"
  done
  if [ "${cfg.name}" = "main_ok_default_sub_drifts_midrun" ]; then
    echo "${driftedSubId}" > "${activeSubFile}"
  fi
  if [[ "${cfg.name}" == lost_reply_* ]]; then
    exit 1
  fi
  RGN=$(cat "${rgNameFile}")
  VNAME=$(cat "${vmNameFile}")
  if [ "${cfg.name}" = "main_ok_wrong_vm_arm_id" ]; then
    echo "/subscriptions/${subId}/resourceGroups/test/providers/Microsoft.Compute/virtualMachines/vc-test"
  else
    echo "/subscriptions/${subId}/resourceGroups/\${RGN}/providers/Microsoft.Compute/virtualMachines/\${VNAME}"
  fi
  exit 0
fi
if [ "$1" = "vm" ] && [ "$2" = "run-command" ]; then
  if [ "${cfg.mainOk ? "1" : "0"}" = "1" ]; then
    cat "${witnessFile}"
    exit 0
  fi
  exit 1
fi
if [ "$1" = "vm" ] && [ "$2" = "show" ]; then
  if [ "${cfg.name}" = "lookup_fail" ]; then
    exit 1
  fi
  RGN=$(cat "${rgNameFile}")
  RUN_VAL=$(cat "${rgTagFile}")
  VNAME=$(cat "${vmNameFile}")
  PREFIX="/subscriptions/${subId}/resourceGroups/\${RGN}/providers"
  VM_ARM="\${PREFIX}/Microsoft.Compute/virtualMachines/\${VNAME}"
  OS_DISK_ID="\${PREFIX}/Microsoft.Compute/disks/\${VNAME}-osdisk"
  OS_DISK_DEL="Detach"
  NIC_ID="\${PREFIX}/Microsoft.Network/networkInterfaces/\${VNAME}-nic"
  NIC_DEL="Detach"
  DATA_DISKS="[]"
  if [ "${cfg.name}" = "mismatch" ]; then RUN_VAL="wrong-run-id"; fi
  if [ "${cfg.name}" = "main_ok_os_disk_delete_option_not_detach" ]; then OS_DISK_DEL="Delete"; fi
  if [ "${cfg.name}" = "main_ok_nic_delete_option_not_detach" ]; then NIC_DEL="Delete"; fi
  if [ "${cfg.name}" = "main_ok_attached_foreign_data_disk" ]; then DATA_DISKS='[{"managedDisk":{"id":"/subscriptions/${subId}/resourceGroups/other/providers/Microsoft.Compute/disks/foreign-data"},"deleteOption":"Delete"}]'; fi
  if [ "${cfg.name}" = "main_ok_attached_wrong_os_disk_id" ]; then OS_DISK_ID="/subscriptions/${subId}/resourceGroups/other/providers/Microsoft.Compute/disks/other-osdisk"; fi
  if [ "${cfg.name}" = "main_ok_attached_wrong_nic_id" ]; then NIC_ID="/subscriptions/${subId}/resourceGroups/other/providers/Microsoft.Network/networkInterfaces/other-nic"; fi
  NICS_JSON=$(printf '[{"id":"%s","deleteOption":"%s"}]' "$NIC_ID" "$NIC_DEL")
  if [ "${cfg.name}" = "main_ok_attached_second_nic" ]; then
    NICS_JSON=$(printf '[{"id":"%s","deleteOption":"%s"},{"id":"/subscriptions/${subId}/resourceGroups/other/providers/Microsoft.Network/networkInterfaces/second-nic","deleteOption":"Detach"}]' "$NIC_ID" "$NIC_DEL")
  fi
  if [ "${cfg.name}" = "main_ok_vm_show_raw_nul" ]; then
    printf '{"id":"%s","runId":"%s","osDiskId":"%s","osDiskDel":"%s","dataDisks":%s,"nics":%s}\\000\n' \
      "$VM_ARM" "$RUN_VAL" "$OS_DISK_ID" "$OS_DISK_DEL" "$DATA_DISKS" "$NICS_JSON"
  else
    printf '{"id":"%s","runId":"%s","osDiskId":"%s","osDiskDel":"%s","dataDisks":%s,"nics":%s}\n' \
      "$VM_ARM" "$RUN_VAL" "$OS_DISK_ID" "$OS_DISK_DEL" "$DATA_DISKS" "$NICS_JSON"
  fi
  exit 0
fi
if [ "$1" = "resource" ] && [ "$2" = "show" ]; then
  exit 0
fi
if [ "$1" = "resource" ] && [ "$2" = "delete" ]; then
  exit 0
fi
if [ "$1" = "resource" ] && [ "$2" = "list" ]; then
  CNT=$(cat "${resListCountFile}" 2>/dev/null || echo 0)
  CNT=$((CNT + 1))
  echo "$CNT" > "${resListCountFile}"
  RGN=$(cat "${rgNameFile}")
  RUN_VAL=$(cat "${rgTagFile}")
  VNAME=$(cat "${vmNameFile}" 2>/dev/null || echo "vc-w-unknown")
  PREFIX="/subscriptions/${subId}/resourceGroups/\${RGN}/providers"
  if [ "$CNT" -ge 2 ]; then
    if [ "${cfg.name}" = "main_ok_post_delete_nonempty" ]; then
      printf '[{"id":"%s/Microsoft.Compute/disks/late-foreign-disk","type":"Microsoft.Compute/disks","name":"late-foreign-disk","tags":{"run_id":"other"}}]\n' "$PREFIX"
    elif [ "${cfg.name}" = "main_ok_post_list_raw_nul" ]; then
      printf '[]\\000\n'
    else
      echo '[]'
    fi
    exit 0
  fi
  if [ "${cfg.name}" = "lost_reply_list_fail" ] || [ "${cfg.name}" = "main_ok_resource_list_fail" ]; then
    exit 1
  fi
  if [ "${cfg.name}" = "lost_reply_absent" ]; then
    echo '[]'
    exit 0
  fi
  VM_ARM="\${PREFIX}/Microsoft.Compute/virtualMachines/\${VNAME}"
  DISK_ARM="\${PREFIX}/Microsoft.Compute/disks/\${VNAME}-osdisk"
  if [ "${cfg.name}" = "main_ok_wrong_vm_arm_id" ]; then
    VM_ARM="/subscriptions/${subId}/resourceGroups/test/providers/Microsoft.Compute/virtualMachines/vc-test"
  fi
  if [ "${cfg.name}" = "main_ok_wrong_disk_arm_id" ]; then
    DISK_ARM="/subscriptions/${subId}/resourceGroups/other-rg/providers/Microsoft.Compute/disks/\${VNAME}-osdisk"
  fi
  OWNED_SET=$(printf '[{"id":"%s","type":"Microsoft.Compute/virtualMachines","name":"%s","tags":{"run_id":"%s"}},{"id":"%s","type":"Microsoft.Compute/disks","name":"%s-osdisk","tags":{"run_id":"%s"}},{"id":"%s/Microsoft.Network/networkInterfaces/%s-nic","type":"Microsoft.Network/networkInterfaces","name":"%s-nic","tags":{"run_id":"%s"}},{"id":"%s/Microsoft.Network/virtualNetworks/%s-vnet","type":"Microsoft.Network/virtualNetworks","name":"%s-vnet","tags":{"run_id":"%s"}},{"id":"%s/Microsoft.Network/networkSecurityGroups/%s-nsg","type":"Microsoft.Network/networkSecurityGroups","name":"%s-nsg","tags":{"run_id":"%s"}},{"id":"%s/Microsoft.Network/publicIPAddresses/%s-ip","type":"Microsoft.Network/publicIPAddresses","name":"%s-ip","tags":{"run_id":"%s"}}]' \
    "$VM_ARM" "$VNAME" "$RUN_VAL" \
    "$DISK_ARM" "$VNAME" "$RUN_VAL" \
    "$PREFIX" "$VNAME" "$VNAME" "$RUN_VAL" \
    "$PREFIX" "$VNAME" "$VNAME" "$RUN_VAL" \
    "$PREFIX" "$VNAME" "$VNAME" "$RUN_VAL" \
    "$PREFIX" "$VNAME" "$VNAME" "$RUN_VAL")
  if [ "${cfg.name}" = "main_ok_res_list_raw_nul" ]; then
    printf '%s\\000\n' "$OWNED_SET"
    exit 0
  elif [ "${cfg.name}" = "main_ok_foreign_disk" ]; then
    echo "\${OWNED_SET%]}"',{"id":"/subscriptions/${subId}/resourceGroups/'"$RGN"'/providers/Microsoft.Compute/disks/external-data-disk","type":"Microsoft.Compute/disks","name":"external-data-disk","tags":{"run_id":"other-run"}}]'
    exit 0
  elif [ "${cfg.name}" = "main_ok_foreign_vm" ] || [ "${cfg.name}" = "lost_reply_unowned" ]; then
    echo "\${OWNED_SET%]}"',{"id":"/subscriptions/${subId}/resourceGroups/'"$RGN"'/providers/Microsoft.Compute/virtualMachines/foreign-vm","type":"Microsoft.Compute/virtualMachines","name":"foreign-vm","tags":{"run_id":"other-run"}}]'
    exit 0
  else
    echo "$OWNED_SET"
    exit 0
  fi
fi
exit 0
`,
        "utf8",
      );
      chmodSync(fakeAz, 0o755);
      const args = ["clouds/azure/witness_vm.sh", kitSha, sdkSha, "koreacentral"];
      if (cfg.deleteRgFlag) args.push("--delete-empty-rg");
      const res = spawnSync("bash", args, {
        cwd: SITE,
        encoding: "utf8",
        env: { ...process.env, TMPDIR: tmp, PATH: `${tmp}:${process.env.PATH || "/usr/bin:/bin"}` },
      });
      if (cfg.expectExitZero) {
        assert.equal(res.status, 0, `${cfg.name}: expected exit 0, got ${res.status}:\n${res.stderr}`);
      } else {
        assert.notEqual(res.status, 0, `${cfg.name}: expected non-zero exit (mainOk=${cfg.mainOk})`);
      }
      if (cfg.expectUnconfirmed) {
        assert.match(res.stderr, /cleanup_unconfirmed/, `${cfg.name}: expected cleanup_unconfirmed diagnostic`);
      } else {
        assert.doesNotMatch(res.stderr, /cleanup_unconfirmed/, `${cfg.name}: unexpected cleanup_unconfirmed:\n${res.stderr}`);
      }
      if (cfg.expectParseError) {
        assert.match(res.stderr, cfg.expectParseError, `${cfg.name}: expected parse error diagnostic, got:\n${res.stderr}`);
      }
      const calls = readFileSync(logFile, "utf8").split("\n").filter(Boolean);
      // R8-M1: Verify VM creation uses Detach delete options (never provider cascade Delete).
      const vmCreate = calls.find((c) => c.startsWith("vm create "));
      assert.ok(vmCreate, `${cfg.name}: expected az vm create call`);
      assert.ok(
        vmCreate.includes("--os-disk-delete-option Detach") && vmCreate.includes("--nic-delete-option Detach"),
        `${cfg.name}: az vm create must set Detach delete options: ${vmCreate}`,
      );
      assert.ok(
        !vmCreate.includes("--os-disk-delete-option Delete") && !vmCreate.includes("--nic-delete-option Delete"),
        `${cfg.name}: az vm create must never set Delete cascade options: ${vmCreate}`,
      );
      // R8-M2: Verify EVERY name-based az call pins --subscription ${subId}.
      for (const c of calls) {
        if (c.startsWith("account show ") || c.includes(" --ids ")) continue;
        assert.ok(
          c.includes(`--subscription ${subId}`),
          `${cfg.name}: name-based az call missing --subscription ${subId}: ${c}`,
        );
      }
      const vmDeletes = calls.filter((c) => c.startsWith("vm delete "));
      const resDeletes = calls.filter((c) => c.startsWith("resource delete "));
      const rgDeletes = calls.filter((c) => c.startsWith("group delete "));
      assert.equal(vmDeletes.length, cfg.expectVmDel, `${cfg.name}: vm delete count mismatch: ${vmDeletes.join("; ")}`);
      assert.equal(resDeletes.length, cfg.expectResDel, `${cfg.name}: resource delete count mismatch: ${resDeletes.join("; ")}`);
      assert.equal(rgDeletes.length, cfg.expectRgDel, `${cfg.name}: group delete count mismatch: ${rgDeletes.join("; ")}`);
      if (cfg.expectRgDel > 0) {
        const rgn = readFileSync(rgNameFile, "utf8").trim();
        for (const gdel of rgDeletes) {
          assert.ok(
            gdel.includes(`-n ${rgn} `) || gdel.endsWith(`-n ${rgn}`) || gdel.includes(`--name ${rgn} `) || gdel.endsWith(`--name ${rgn}`),
            `${cfg.name}: group delete targeted wrong RG (expected ${rgn}): ${gdel}`,
          );
        }
      }
      // R7-M1: Assert EXACT ARM IDs passed to every vm/resource delete invocation.
      if (cfg.expectVmDel > 0) {
        const rgn = readFileSync(rgNameFile, "utf8").trim();
        const vname = readFileSync(vmNameFile, "utf8").trim();
        const pref = `/subscriptions/${subId}/resourceGroups/${rgn}/providers`;
        assert.ok(
          vmDeletes[0].includes(`--ids ${pref}/Microsoft.Compute/virtualMachines/${vname} `),
          `${cfg.name}: vm delete targeted wrong ARM ID: ${vmDeletes[0]}`,
        );
        const expectedResIds = [
          `${pref}/Microsoft.Compute/disks/${vname}-osdisk`,
          `${pref}/Microsoft.Network/networkInterfaces/${vname}-nic`,
          `${pref}/Microsoft.Network/publicIPAddresses/${vname}-ip`,
          `${pref}/Microsoft.Network/networkSecurityGroups/${vname}-nsg`,
          `${pref}/Microsoft.Network/virtualNetworks/${vname}-vnet`,
        ];
        const actualResIds = resDeletes.map((c) => c.split(/\s+/)[3]);
        assert.deepEqual(actualResIds, expectedResIds, `${cfg.name}: resource delete ARM IDs/order mismatch`);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("NC-17 [R3-L1..R8-M3 / R8-L1 REGRESSION] AWS guest relay validates whole-body JSON without re-serialization, AWS runner preserves raw NUL via temp file, and parser rejects duplicates + bool/float", () => {
  const cloudRuns = JSON.parse(readFileSync(join(SITE, "public/audit/cloud-runs.json"), "utf8"));
  const baseFrame = cloudRuns.runs[0];
  const kitSha = cloudRuns.pinned_witness_kit_sha256;
  const sdkSha = cloudRuns.pinned_sdk_sha256;

  // R6-M1 / R7-L1 / R8-L1: Extract the EXACT guest shell relay block (including sleep + exit "$RELAY_RC")
  // from clouds/aws/witness_ec2.sh; forbid re-serialization (json.dumps/dump) while requiring whole-body JSON validation.
  const awsScript = readFileSync(join(SITE, "clouds/aws/witness_ec2.sh"), "utf8");
  const relayMatch = awsScript.match(/# VERICULL-AWS-CONSOLE-RELAY-SHELL-BEGIN([\s\S]*?)# VERICULL-AWS-CONSOLE-RELAY-SHELL-END/);
  assert.ok(relayMatch, "clouds/aws/witness_ec2.sh must contain VERICULL-AWS-CONSOLE-RELAY-SHELL markers");
  const relayShell = `set -euo pipefail\n${relayMatch[1]}`;
  assert.doesNotMatch(relayShell, /\bjson\.dumps\b|\bjson\.dump\b/, "AWS console relay must never re-serialize JSON");
  assert.match(relayShell, /\bjson\.loads\b/, "AWS console relay must validate the entire JSON body before forwarding");
  assert.doesNotMatch(relayShell, /\|\|\s*true\b/, "AWS guest relay shell must not swallow exit code with || true");

  function runAwsRelayShellThenParser(rawWitnessBuf, wrapKernelPrefix = false, producerRc = 0) {
    const tmp = mkdtempSync(join(tmpdir(), "vc-nc17-relay-"));
    try {
      const srcPath = join(tmp, "witness.out");
      const dstPath = join(tmp, "console.out");
      writeFileSync(srcPath, rawWitnessBuf);
      const relayRes = spawnSync("bash", ["-c", relayShell], {
        cwd: SITE,
        encoding: "utf8",
        env: {
          ...process.env,
          PRODUCER_RC: String(producerRc),
          VERICULL_RELAY_PYTHON: "python3",
          VERICULL_RELAY_SRC: srcPath,
          VERICULL_RELAY_DST: dstPath,
          VERICULL_RELAY_DELAY: "0",
          VERICULL_RELAY_SLEEP: "0",
        },
      });
      const rawConsoleBytes = readFileSync(dstPath);
      let consoleBytes = rawConsoleBytes;
      if (wrapKernelPrefix) {
        const prefixed = consoleBytes
          .toString("utf8")
          .split("\n")
          .map((ln, idx) => (ln ? `[   12.${String(idx).padStart(6, "0")}] ${ln}` : ""))
          .join("\n");
        consoleBytes = Buffer.from(prefixed, "utf8");
      }
      const parseRes = spawnSync(
        "python3",
        [
          "-I",
          "-B",
          "clouds/parse_witness_frame.py",
          "--kit-sha256",
          kitSha,
          "--sdk-sha256",
          sdkSha,
          "--expected-provider",
          baseFrame.provider,
          "--expected-arch",
          baseFrame.arch,
          "--expected-kit-files",
          "12",
        ],
        { cwd: SITE, input: consoleBytes },
      );
      return {
        relayRes,
        rawConsoleBytes,
        consoleOut: consoleBytes.toString("utf8"),
        parseRes: {
          status: parseRes.status,
          stdout: parseRes.stdout.toString("utf8"),
          stderr: parseRes.stderr.toString("utf8"),
        },
      };
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  function runParserRaw(rawInputBuf) {
    const res = spawnSync(
      "python3",
      [
        "-I",
        "-B",
        "clouds/parse_witness_frame.py",
        "--kit-sha256",
        kitSha,
        "--sdk-sha256",
        sdkSha,
        "--expected-provider",
        baseFrame.provider,
        "--expected-arch",
        baseFrame.arch,
        "--expected-kit-files",
        "12",
      ],
      { cwd: SITE, input: rawInputBuf },
    );
    return { status: res.status, stdout: res.stdout.toString("utf8"), stderr: res.stderr.toString("utf8") };
  }

  function runParser(rawJson) {
    return runParserRaw(Buffer.from(`VERICULL-WITNESS-BEGIN\n${rawJson}\nVERICULL-WITNESS-END\n`, "utf8"));
  }

  // Baseline valid frame passes end-to-end AND forwards original raw bytes verbatim (un-sorted key order,
  // custom spacing, and R9-L1 END marker without trailing LF all preserved byte-for-byte).
  const customSpacedEntries = Object.entries(baseFrame)
    .reverse()
    .map(([k, v]) => `    ${JSON.stringify(k)} :  ${JSON.stringify(v)}`);
  const customRawFrame = Buffer.from(`VERICULL-WITNESS-BEGIN\n{\n${customSpacedEntries.join(",\n")}\n}\nVERICULL-WITNESS-END\n`, "utf8");
  const customNoTrailingLfFrame = Buffer.from(`VERICULL-WITNESS-BEGIN\n{\n${customSpacedEntries.join(",\n")}\n}\nVERICULL-WITNESS-END`, "utf8");
  for (const [frameLabel, frameBuf] of [
    ["with_trailing_lf", customRawFrame],
    ["without_trailing_lf", customNoTrailingLfFrame],
  ]) {
    const okRaw = Buffer.concat([Buffer.from("noise\n", "utf8"), frameBuf]);
    for (const withPrefix of [false, true]) {
      const okEndToEnd = runAwsRelayShellThenParser(okRaw, withPrefix);
      assert.equal(okEndToEnd.relayRes.status, 0, `baseline AWS relay shell must exit 0 (${frameLabel}, prefix=${withPrefix}):\n${okEndToEnd.relayRes.stderr}`);
      assert.equal(
        Buffer.compare(okEndToEnd.rawConsoleBytes, frameBuf),
        0,
        `AWS relay must forward exact original bytes (${frameLabel}: in=${frameBuf.length} out=${okEndToEnd.rawConsoleBytes.length})`,
      );
      assert.equal(okEndToEnd.parseRes.status, 0, `baseline frame after AWS relay must pass (${frameLabel}, prefix=${withPrefix}):\n${okEndToEnd.parseRes.stderr}`);
    }
  }

  // Producer nonzero exit with otherwise valid witness frame MUST NOT relay a success frame.
  // Verify BOTH the escaped source AND the ACTUAL rendered user-data script (via bash expanding
  // the real heredocs in clouds/aws/witness_ec2.sh) executed against a stub producer that writes
  // a valid witness frame and exits 7!
  assert.doesNotMatch(awsScript, /vericull_cloud_witness\.py[\s\S]*?\|\|\s*true\b/, "AWS guest userdata must capture producer exit code, never discard with || true");
  assert.ok(awsScript.includes("|| PRODUCER_RC=\\$?"), "unquoted <<UD heredoc must escape \\$? so host expansion never hardcodes PRODUCER_RC=0");
  const udExtract = awsScript.match(/cat > "\$USERDATA" <<UD[\s\S]*?^UD_RELAY$/m);
  assert.ok(udExtract, "clouds/aws/witness_ec2.sh must contain <<UD and <<'UD_RELAY' heredoc blocks");
  const udTmp = mkdtempSync(join(tmpdir(), "vc-nc17-ud-"));
  try {
    const renderedUdPath = join(udTmp, "userdata.sh");
    const renderRes = spawnSync("bash", ["-euo", "pipefail", "-c", udExtract[0]], {
      env: {
        ...process.env,
        USERDATA: renderedUdPath,
        KIT_URL: "https://example.invalid/vericull-witness-kit-v4.tar.gz",
        KITSHA: kitSha,
        SDKSHA: sdkSha,
      },
      encoding: "utf8",
    });
    assert.equal(renderRes.status, 0, `rendering AWS userdata heredocs failed:\n${renderRes.stderr}`);
    const renderedUd = readFileSync(renderedUdPath, "utf8");
    assert.ok(renderedUd.includes("|| PRODUCER_RC=$?"), "rendered AWS userdata must contain literal || PRODUCER_RC=$? (not expanded || PRODUCER_RC=0)");
    assert.ok(!renderedUd.includes("|| PRODUCER_RC=0"), "rendered AWS userdata must NEVER contain host-expanded || PRODUCER_RC=0");
    assert.ok(renderedUd.includes("mktemp -d /tmp/vericull-witness.XXXXXX") && renderedUd.includes('chmod 700 "$WORK_DIR"'), "AWS userdata must use a private 0700 working directory");
    assert.ok(renderedUd.includes("io.BytesIO(raw)") && renderedUd.includes("O_NOFOLLOW") && renderedUd.includes("O_EXCL"), "AWS userdata must authenticate and extract from the same retained bytes via dir_fd");
    assert.ok(!renderedUd.includes("/tmp/witness.out") && !renderedUd.includes("/tmp/vericull-witness-kit-v4"), "AWS userdata must never use predictable shared /tmp paths");
    // End-to-end rendered shell pipeline execution: run the ACTUAL rendered fetch -> bounded receive ->
    // authenticate/extract -> producer shell pipeline replacing ONLY external curl (stub emitting
    // fixture bytes), python3.11 (forwarding non-producer calls directly to python3 while counting
    // producer invocations), and /dev/console. Covers valid, wrong-digest, oversized (16 MiB+1),
    // and matching-SHA symlink-tar fixtures, plus direct oversized-on-disk PY_AUTH_EXTRACT check.
    const authMatch = renderedUd.match(/<<'PY_AUTH_EXTRACT'[^\n]*\n([\s\S]*?)\nPY_AUTH_EXTRACT/);
    assert.ok(authMatch, "rendered AWS userdata must contain PY_AUTH_EXTRACT block");
    assert.ok(renderedUd.includes('cat > "$WORK_DIR/recv_kit.py" <<\'PY_BOUNDED_RECV\''), "AWS userdata must stage recv_kit.py so curl stdout stays on stdin");
    assert.ok(renderedUd.includes('curl -fsSL --max-filesize 16777216') && renderedUd.includes('| python3.11 -I "$WORK_DIR/recv_kit.py"'), "AWS userdata must pipe curl directly into recv_kit.py");

    const fixPrep = spawnSync("python3", ["-I", "-B", "-c", `
import hashlib, io, json, sys, tarfile
from pathlib import Path
td = Path(sys.argv[1])
def make_tar_gz(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for kind, name, payload in members:
            ti = tarfile.TarInfo(name=name)
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            elif kind == "reg":
                ti.type = tarfile.REGTYPE
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            elif kind == "sym":
                ti.type = tarfile.SYMTYPE
                ti.linkname = payload
                tf.addfile(ti)
    return buf.getvalue()
producer_src = (
    "import argparse, os, pathlib, sys\\n"
    "ap = argparse.ArgumentParser()\\n"
    "ap.add_argument('--kit-dir', required=True)\\n"
    "ap.add_argument('--kit-sha256', required=True)\\n"
    "ap.add_argument('--sdk-sha256', required=True)\\n"
    "ap.add_argument('--provider', required=True)\\n"
    "ap.add_argument('--label', required=True)\\n"
    "ap.add_argument('--python-bin', required=True)\\n"
    "args = ap.parse_args()\\n"
    "assert args.kit_dir == os.environ['EXP_KIT_DIR'], f'kit-dir mismatch: {args.kit_dir!r}'\\n"
    "assert pathlib.Path(args.kit_dir).is_dir(), 'missing kit-dir'\\n"
    "assert args.kit_sha256 == os.environ['EXP_KIT_SHA'], f'kit-sha mismatch: {args.kit_sha256!r}'\\n"
    "assert args.sdk_sha256 == os.environ['EXP_SDK_SHA'], f'sdk-sha mismatch: {args.sdk_sha256!r}'\\n"
    "assert args.provider == os.environ['EXP_PROVIDER'], f'provider mismatch: {args.provider!r}'\\n"
    "assert args.label == os.environ['EXP_LABEL'], f'label mismatch: {args.label!r}'\\n"
    "assert args.python_bin == os.environ['EXP_PYTHON_BIN'], f'python-bin mismatch: {args.python_bin!r}'\\n"
    "with open(os.environ['PRODUCER_LOG'], 'a', encoding='utf-8') as f: f.write('1\\\\n')\\n"
    "sys.stdout.write(pathlib.Path(os.environ['VALID_FRAME_FILE']).read_text(encoding='utf-8'))\\n"
).encode("utf-8")
good = make_tar_gz([
    ("dir", "vericull-witness-kit-v4", b""),
    ("dir", "vericull-witness-kit-v4/phase4", b""),
    ("dir", "vericull-witness-kit-v4/phase4/clouds", b""),
    ("reg", "vericull-witness-kit-v4/phase4/clouds/vericull_cloud_witness.py", producer_src),
    ("reg", "vericull-witness-kit-v4/hello.txt", b"verified-payload\\n"),
])
missing_prod = make_tar_gz([
    ("dir", "vericull-witness-kit-v4", b""),
    ("reg", "vericull-witness-kit-v4/hello.txt", b"no-producer\\n"),
])
bad = make_tar_gz([
    ("dir", "vericull-witness-kit-v4", b""),
    ("reg", "vericull-witness-kit-v4/hello.txt", b"tampered-payload\\n"),
])
over = b"A" * (16 * 1024 * 1024 + 1)
sym = make_tar_gz([
    ("dir", "vericull-witness-kit-v4", b""),
    ("sym", "vericull-witness-kit-v4/evil_link", "/etc/passwd"),
])
dup = make_tar_gz([
    ("dir", "vericull-witness-kit-v4", b""),
    ("reg", "vericull-witness-kit-v4/hello.txt", b"first\\n"),
    ("reg", "vericull-witness-kit-v4/hello.txt", b"second\\n"),
])
fdir = make_tar_gz([
    ("dir", "vericull-witness-kit-v4", b""),
    ("reg", "vericull-witness-kit-v4/sub", b"not-a-dir\\n"),
    ("reg", "vericull-witness-kit-v4/sub/child.txt", b"conflict\\n"),
])
# Compressed gzip < 100 KB whose 3 x 12 MiB zero files exceed 32 MiB MAX_TOTAL_EXPANDED:
bomb_chunk = b"\\x00" * (12 * 1024 * 1024)
bomb = make_tar_gz([
    ("dir", "vericull-witness-kit-v4", b""),
    ("reg", "vericull-witness-kit-v4/z1.bin", bomb_chunk),
    ("reg", "vericull-witness-kit-v4/z2.bin", bomb_chunk),
    ("reg", "vericull-witness-kit-v4/z3.bin", bomb_chunk),
])
assert len(bomb) < 512 * 1024, f"expected compact expanded-size bomb, got {len(bomb)}"
# Independent boundary & single-limit fixtures (each crossing EXACTLY ONE limit):
# (a) MAX_MEMBERS = 256 accepted, 257 rejected:
base_prod_members = [
    ("dir", "vericull-witness-kit-v4", b""),
    ("dir", "vericull-witness-kit-v4/phase4", b""),
    ("dir", "vericull-witness-kit-v4/phase4/clouds", b""),
    ("reg", "vericull-witness-kit-v4/phase4/clouds/vericull_cloud_witness.py", producer_src),
]
mem256 = make_tar_gz(base_prod_members + [("reg", f"vericull-witness-kit-v4/f{i:03d}.txt", b"x") for i in range(252)])
mem257 = make_tar_gz(base_prod_members + [("reg", f"vericull-witness-kit-v4/f{i:03d}.txt", b"x") for i in range(253)])
# (b) MAX_FILE_BYTES = 16 MiB accepted, 16 MiB + 1 rejected (total payload <= 32 MiB):
file16m_ok = make_tar_gz(base_prod_members + [("reg", "vericull-witness-kit-v4/exact16m.bin", b"\\x00" * (16 * 1024 * 1024))])
file16m_over = make_tar_gz(base_prod_members + [("reg", "vericull-witness-kit-v4/over16m.bin", b"\\x00" * (16 * 1024 * 1024 + 1))])
# (b2) Independent aggregate MAX_TOTAL_EXPANDED = 32 MiB accepted, 32 MiB + 1 rejected (stream < 34 MiB):
rem16m = (16 * 1024 * 1024) - len(producer_src)
agg32m_ok = make_tar_gz(base_prod_members + [
    ("reg", "vericull-witness-kit-v4/a1.bin", b"\\x00" * (16 * 1024 * 1024)),
    ("reg", "vericull-witness-kit-v4/a2.bin", b"\\x00" * rem16m),
])
agg32m_over = make_tar_gz(base_prod_members + [
    ("reg", "vericull-witness-kit-v4/a1.bin", b"\\x00" * (16 * 1024 * 1024)),
    ("reg", "vericull-witness-kit-v4/a2.bin", b"\\x00" * rem16m),
    ("reg", "vericull-witness-kit-v4/a3.bin", b"x"),
])
# (b3) MAX_PATH_DEPTH = 16 accepted, 17 rejected (zero dest created):
d16_path = "vericull-witness-kit-v4/" + "/".join(f"d{i}" for i in range(14)) + "/ok.txt"
d17_path = "vericull-witness-kit-v4/" + "/".join(f"d{i}" for i in range(15)) + "/no.txt"
depth16_ok = make_tar_gz(base_prod_members + [("reg", d16_path, b"ok")])
depth17_over = make_tar_gz(base_prod_members + [("reg", d17_path, b"no")])
# (c) MAX_TOTAL_STREAM_BYTES = 34 MiB exceeded ONLY by tar metadata/padding (< 1 KB regular payload, 2 members):
import gzip as _gz_nc17
_tiny_tar_buf = io.BytesIO()
with tarfile.open(fileobj=_tiny_tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as _tf:
    _d = tarfile.TarInfo("vericull-witness-kit-v4"); _d.type = tarfile.DIRTYPE; _d.mode = 0o755; _tf.addfile(_d)
    _f = tarfile.TarInfo("vericull-witness-kit-v4/a.txt"); _f.size = 2; _f.mode = 0o644; _tf.addfile(_f, io.BytesIO(b"ok"))
_stream_over_raw = _tiny_tar_buf.getvalue() + (b"\\x00" * (35 * 1024 * 1024))
_gz_out = io.BytesIO()
with _gz_nc17.GzipFile(filename="", mode="wb", fileobj=_gz_out, mtime=0, compresslevel=9) as _g:
    _g.write(_stream_over_raw)
stream_bomb = _gz_out.getvalue()
assert len(stream_bomb) < 512 * 1024, f"expected compact stream-padding bomb, got {len(stream_bomb)}"
# (d) Duplicate explicit directory rejected; single explicit directory AFTER inferred parent accepted:
dup_dir = make_tar_gz([
    ("dir", "vericull-witness-kit-v4", b""),
    ("dir", "vericull-witness-kit-v4/sub", b""),
    ("dir", "vericull-witness-kit-v4/sub", b""),
])
inf_dir_ok = make_tar_gz([
    ("dir", "vericull-witness-kit-v4", b""),
    ("reg", "vericull-witness-kit-v4/phase4/clouds/vericull_cloud_witness.py", producer_src),
    ("dir", "vericull-witness-kit-v4/phase4", b""),
    ("dir", "vericull-witness-kit-v4/phase4/clouds", b""),
])
(td / "fix_good.tar.gz").write_bytes(good)
(td / "fix_missing_prod.tar.gz").write_bytes(missing_prod)
(td / "fix_bad.tar.gz").write_bytes(bad)
(td / "fix_over.tar.gz").write_bytes(over)
(td / "fix_sym.tar.gz").write_bytes(sym)
(td / "fix_dup.tar.gz").write_bytes(dup)
(td / "fix_fdir.tar.gz").write_bytes(fdir)
(td / "fix_bomb.tar.gz").write_bytes(bomb)
(td / "fix_mem256.tar.gz").write_bytes(mem256)
(td / "fix_mem257.tar.gz").write_bytes(mem257)
(td / "fix_file16m_ok.tar.gz").write_bytes(file16m_ok)
(td / "fix_file16m_over.tar.gz").write_bytes(file16m_over)
(td / "fix_agg32m_ok.tar.gz").write_bytes(agg32m_ok)
(td / "fix_agg32m_over.tar.gz").write_bytes(agg32m_over)
(td / "fix_depth16_ok.tar.gz").write_bytes(depth16_ok)
(td / "fix_depth17_over.tar.gz").write_bytes(depth17_over)
(td / "fix_stream_bomb.tar.gz").write_bytes(stream_bomb)
(td / "fix_dup_dir.tar.gz").write_bytes(dup_dir)
(td / "fix_inf_dir_ok.tar.gz").write_bytes(inf_dir_ok)
print(json.dumps({
    "good_sha": hashlib.sha256(good).hexdigest(),
    "missing_prod_sha": hashlib.sha256(missing_prod).hexdigest(),
    "over_sha": hashlib.sha256(over).hexdigest(),
    "sym_sha": hashlib.sha256(sym).hexdigest(),
    "dup_sha": hashlib.sha256(dup).hexdigest(),
    "fdir_sha": hashlib.sha256(fdir).hexdigest(),
    "bomb_sha": hashlib.sha256(bomb).hexdigest(),
    "mem256_sha": hashlib.sha256(mem256).hexdigest(),
    "mem257_sha": hashlib.sha256(mem257).hexdigest(),
    "file16m_ok_sha": hashlib.sha256(file16m_ok).hexdigest(),
    "file16m_over_sha": hashlib.sha256(file16m_over).hexdigest(),
    "agg32m_ok_sha": hashlib.sha256(agg32m_ok).hexdigest(),
    "agg32m_over_sha": hashlib.sha256(agg32m_over).hexdigest(),
    "depth16_ok_sha": hashlib.sha256(depth16_ok).hexdigest(),
    "depth17_over_sha": hashlib.sha256(depth17_over).hexdigest(),
    "stream_bomb_sha": hashlib.sha256(stream_bomb).hexdigest(),
    "dup_dir_sha": hashlib.sha256(dup_dir).hexdigest(),
    "inf_dir_ok_sha": hashlib.sha256(inf_dir_ok).hexdigest(),
}))
`, udTmp], { encoding: "utf8" });
    assert.equal(fixPrep.status, 0, `fixture prep failed:\n${fixPrep.stderr}`);
    const fixMeta = JSON.parse(fixPrep.stdout);

    const stubBin = join(udTmp, "bin");
    mkdirSync(stubBin, { recursive: true });
    const validFrameFile = join(udTmp, "valid_frame.txt");
    writeFileSync(validFrameFile, customRawFrame);
    writeFileSync(join(stubBin, "curl"), `#!/bin/bash\nexec cat "$TEST_CURL_FILE"\n`, { mode: 0o755 });
    // Forward python3.11 directly to python3 (no shortcut) so witness_ec2.sh must locate and
    // execute the extracted producer at its exact rendered path with its exact rendered arguments.
    writeFileSync(
      join(stubBin, "python3.11"),
      `#!/bin/bash\nexec python3 "$@"\n`,
      { mode: 0o755 },
    );

    const runRenderedPipeline = (caseName, expectedSha, curlFixtureFile) => {
      const caseUdPath = join(udTmp, `ud_${caseName}.sh`);
      const rr = spawnSync("bash", ["-euo", "pipefail", "-c", udExtract[0]], {
        env: {
          ...process.env,
          USERDATA: caseUdPath,
          KIT_URL: "https://example.invalid/vericull-witness-kit-v4.tar.gz",
          KITSHA: expectedSha,
          SDKSHA: sdkSha,
        },
        encoding: "utf8",
      });
      assert.equal(rr.status, 0, `render ${caseName} failed:\n${rr.stderr}`);
      const udBody = readFileSync(caseUdPath, "utf8");
      const fetchStart = udBody.indexOf("(\n  umask 077");
      assert.ok(fetchStart > 0, `rendered ${caseName} missing fetch pipeline start`);
      const workDir = join(udTmp, `work_${caseName}`);
      mkdirSync(workDir, { recursive: true });
      const consoleOut = join(udTmp, `console_${caseName}.out`);
      const prodLog = join(udTmp, `prod_${caseName}.log`);
      writeFileSync(consoleOut, "");
      writeFileSync(prodLog, "");
      const slice = "set -euo pipefail\n" + udBody.slice(fetchStart).replace(/\/dev\/console/g, consoleOut);
      const res = spawnSync("bash", ["-c", slice], {
        cwd: SITE,
        encoding: "utf8",
        env: {
          ...process.env,
          WORK_DIR: workDir,
          TEST_CURL_FILE: curlFixtureFile,
          PRODUCER_LOG: prodLog,
          VALID_FRAME_FILE: validFrameFile,
          EXP_KIT_DIR: join(workDir, "kit", "vericull-witness-kit-v4"),
          EXP_KIT_SHA: expectedSha,
          EXP_SDK_SHA: sdkSha,
          EXP_PROVIDER: "aws-ec2",
          EXP_LABEL: "AWS EC2 t4g.small, Amazon Linux 2023, arm64, g++, python3.11, Phase 4 8-stage witness",
          EXP_PYTHON_BIN: "/usr/bin/python3.11",
          PATH: `${stubBin}:${process.env.PATH || "/usr/bin:/bin"}`,
          VERICULL_RELAY_PYTHON: "python3",
          VERICULL_RELAY_SRC: join(workDir, "witness.out"),
          VERICULL_RELAY_DST: consoleOut,
          VERICULL_RELAY_DELAY: "0",
          VERICULL_RELAY_SLEEP: "0",
        },
      });
      const prodCount = readFileSync(prodLog, "utf8").split("\n").filter(Boolean).length;
      const consoleBytes = readFileSync(consoleOut);
      const consoleText = consoleBytes.toString("utf8");
      return { res, workDir, prodCount, consoleText, consoleBytes };
    };

    // 1. Valid archive through actual rendered fetch -> auth/extract -> real extracted producer path.
    const pipeOk = runRenderedPipeline("valid", fixMeta.good_sha, join(udTmp, "fix_good.tar.gz"));
    assert.equal(pipeOk.res.status, 0, `rendered valid pipeline must exit 0:\n${pipeOk.res.stderr}\n${pipeOk.consoleText}`);
    assert.equal(pipeOk.prodCount, 1, "rendered valid pipeline must invoke extracted producer exactly once");
    assert.equal(existsSync(join(pipeOk.workDir, "recv_kit.py")), false, "recv_kit.py must be cleaned up after receive");
    assert.equal(readFileSync(join(pipeOk.workDir, "kit", "vericull-witness-kit-v4", "hello.txt"), "utf8"), "verified-payload\n");
    assert.doesNotMatch(pipeOk.consoleText, /VERICULL-KIT-(FETCH|HASH|MEMBER)-FAIL/);
    assert.equal(Buffer.compare(pipeOk.consoleBytes, customRawFrame), 0, "valid rendered pipeline must deliver exact fixture frame bytes to console");
    const parsedPipeOk = runParserRaw(pipeOk.consoleBytes);
    assert.equal(parsedPipeOk.status, 0, `host parser must accept valid rendered pipeline console frame:\n${parsedPipeOk.stderr}`);

    // 1b. Valid-SHA archive missing the expected producer script MUST fail with VERICULL-WITNESS-PRODUCER-ERROR.
    const pipeMissProd = runRenderedPipeline("missing_prod", fixMeta.missing_prod_sha, join(udTmp, "fix_missing_prod.tar.gz"));
    assert.notEqual(pipeMissProd.res.status, 0, "archive missing producer at rendered path must fail");
    assert.equal(pipeMissProd.prodCount, 0, "missing producer must produce zero invocations");
    assert.match(pipeMissProd.consoleText, /VERICULL-WITNESS-PRODUCER-ERROR/);

    // 2. Wrong-digest archive through actual rendered pipeline: zero producer calls, HASH-FAIL, no kit dir.
    const pipeBad = runRenderedPipeline("bad_sha", fixMeta.good_sha, join(udTmp, "fix_bad.tar.gz"));
    assert.notEqual(pipeBad.res.status, 0, "wrong-digest pipeline must exit nonzero");
    assert.equal(pipeBad.prodCount, 0, "wrong-digest pipeline must NEVER invoke producer");
    assert.match(pipeBad.consoleText, /VERICULL-KIT-HASH-FAIL/);
    assert.equal(existsSync(join(pipeBad.workDir, "kit")), false, "wrong-digest rejection must never create kit dir");

    // 3. Oversized (16 MiB + 1 byte) stream through actual rendered pipeline: zero producer calls, FETCH-FAIL, partial unlinked.
    const pipeOver = runRenderedPipeline("over", fixMeta.over_sha, join(udTmp, "fix_over.tar.gz"));
    assert.notEqual(pipeOver.res.status, 0, "oversized stream pipeline must exit nonzero");
    assert.equal(pipeOver.prodCount, 0, "oversized stream pipeline must NEVER invoke producer");
    assert.match(pipeOver.consoleText, /VERICULL-KIT-FETCH-FAIL/);
    assert.equal(existsSync(join(pipeOver.workDir, "vericull-witness-kit-v4.tar.gz")), false, "oversized rejection must unlink partial archive");
    assert.equal(existsSync(join(pipeOver.workDir, "recv_kit.py")), false, "oversized rejection must clean up recv_kit.py");

    // 4. Symlink, duplicate-file, duplicate-explicit-dir, file-as-dir, member-count (>256),
    //    per-file-size (>16 MiB), aggregate expanded payload (>32 MiB while stream <34 MiB),
    //    path-depth (>16), and decompressed-stream-padding (>34 MiB) archives with matching SHA-256:
    //    zero producer calls, MEMBER-FAIL + exact rejection reason tag, and NO kit/ created.
    for (const [cname, csha, cfile, wantReason] of [
      ["sym", fixMeta.sym_sha, "fix_sym.tar.gz", "MEMBER_TYPE"],
      ["dup", fixMeta.dup_sha, "fix_dup.tar.gz", "DUP_FILE"],
      ["dup_dir", fixMeta.dup_dir_sha, "fix_dup_dir.tar.gz", "DUP_DIR"],
      ["fdir", fixMeta.fdir_sha, "fix_fdir.tar.gz", "PATH_CONFLICT"],
      ["bomb", fixMeta.bomb_sha, "fix_bomb.tar.gz", "STREAM_LIMIT"],
      ["mem257", fixMeta.mem257_sha, "fix_mem257.tar.gz", "MEMBER_LIMIT"],
      ["file16m_over", fixMeta.file16m_over_sha, "fix_file16m_over.tar.gz", "FILE_SIZE_LIMIT"],
      ["agg32m_over", fixMeta.agg32m_over_sha, "fix_agg32m_over.tar.gz", "AGGREGATE_LIMIT"],
      ["depth17_over", fixMeta.depth17_over_sha, "fix_depth17_over.tar.gz", "PATH_LIMIT"],
      ["stream_bomb", fixMeta.stream_bomb_sha, "fix_stream_bomb.tar.gz", "STREAM_LIMIT"],
    ]) {
      const pipeMem = runRenderedPipeline(cname, csha, join(udTmp, cfile));
      assert.notEqual(pipeMem.res.status, 0, `${cname} tar pipeline must exit nonzero even when SHA matches`);
      assert.equal(pipeMem.prodCount, 0, `${cname} tar pipeline must NEVER invoke producer`);
      assert.match(pipeMem.consoleText, /VERICULL-KIT-MEMBER-FAIL/, `${cname} must emit VERICULL-KIT-MEMBER-FAIL, got: ${pipeMem.consoleText}`);
      const rejLines = pipeMem.res.stderr.split(/\r?\n/).filter((l) => l.startsWith("WITNESS_EXTRACT_REJECT:"));
      assert.deepEqual(rejLines, [`WITNESS_EXTRACT_REJECT:${wantReason}`], `${cname} must emit exact rejection reason line ${wantReason}, got stderr: ${pipeMem.res.stderr}`);
      assert.equal(existsSync(join(pipeMem.workDir, "kit")), false, `${cname} rejection must never create partial kit dir`);
    }
    // 4a. Accepted boundary controls: exact 256 members, exact 16 MiB file, exact 32 MiB aggregate
    //     payload, exact depth 16, and single explicit directory after inferred parent MUST all pass.
    for (const [cname, csha, cfile] of [
      ["mem256_ok", fixMeta.mem256_sha, "fix_mem256.tar.gz"],
      ["file16m_ok", fixMeta.file16m_ok_sha, "fix_file16m_ok.tar.gz"],
      ["agg32m_ok", fixMeta.agg32m_ok_sha, "fix_agg32m_ok.tar.gz"],
      ["depth16_ok", fixMeta.depth16_ok_sha, "fix_depth16_ok.tar.gz"],
      ["inf_dir_ok", fixMeta.inf_dir_ok_sha, "fix_inf_dir_ok.tar.gz"],
    ]) {
      const pipeBnd = runRenderedPipeline(cname, csha, join(udTmp, cfile));
      assert.equal(pipeBnd.res.status, 0, `${cname} boundary archive must exit 0:\n${pipeBnd.res.stderr}\n${pipeBnd.consoleText}`);
      assert.equal(pipeBnd.prodCount, 1, `${cname} boundary archive must invoke producer once`);
    }

    // 4b. Host polling loop early-exit check: extract the real polling loop from clouds/aws/witness_ec2.sh
    //     and confirm VERICULL-KIT-MEMBER-FAIL breaks immediately on iteration 1 without waiting for terminated.
    const pollMatch = awsScript.match(/for i in \$\(seq 1 45\); do[\s\S]*?^done$/m);
    assert.ok(pollMatch, "clouds/aws/witness_ec2.sh must contain host polling loop");
    const pollStubBin = join(udTmp, "poll_bin");
    mkdirSync(pollStubBin, { recursive: true });
    const pollCountFile = join(udTmp, "poll_count.txt");
    writeFileSync(pollCountFile, "");
    writeFileSync(join(pollStubBin, "sleep"), "#!/bin/bash\nexit 0\n", { mode: 0o755 });
    writeFileSync(
      join(pollStubBin, "fake_aws"),
      `#!/bin/bash\nif [ "$2" = "get-console-output" ]; then\n  echo 1 >> "${pollCountFile}"\n  printf 'boot\\nVERICULL-KIT-MEMBER-FAIL\\n'\nelse\n  echo "running"\nfi\n`,
      { mode: 0o755 },
    );
    const pollConsole = join(udTmp, "poll_console.out");
    const pollRun = spawnSync(
      "bash",
      ["-euo", "pipefail", "-c", `AWS=(fake_aws)\nID=i-test\nCONSOLE_OUT="${pollConsole}"\n${pollMatch[0]}`],
      { env: { ...process.env, PATH: `${pollStubBin}:${process.env.PATH || "/usr/bin:/bin"}` }, encoding: "utf8" },
    );
    assert.equal(pollRun.status, 0, `host polling loop harness failed:\n${pollRun.stderr}`);
    const pollIters = readFileSync(pollCountFile, "utf8").split("\n").filter(Boolean).length;
    assert.equal(pollIters, 1, `host polling loop must break on iteration 1 for VERICULL-KIT-MEMBER-FAIL (ran ${pollIters} iterations)`);

    // 5. Direct PY_AUTH_EXTRACT check on oversized file already staged on disk (exit 1, no kit dir).
    const overDirectDest = join(udTmp, "over_direct_kit");
    const overAuthRes = spawnSync("python3", ["-I", "-B", "-c", authMatch[1], join(udTmp, "fix_over.tar.gz"), fixMeta.over_sha, overDirectDest], { encoding: "utf8" });
    assert.equal(overAuthRes.status, 1, "PY_AUTH_EXTRACT must reject oversized file on disk with exit 1");
    assert.equal(existsSync(overDirectDest), false, "oversized on-disk rejection must never create extraction dir");

    // Execute the rendered producer+relay slice with a stub python3.11 that prints a valid frame and exits 7
    const stubPy = join(stubBin, "python3.11");
    writeFileSync(stubPy, `#!/bin/bash\ncat "${validFrameFile}"\nexit 7\n`, { mode: 0o755 });
    const prodStart = renderedUd.indexOf("PRODUCER_RC=0");
    assert.ok(prodStart > 0, "rendered userdata must start producer block at PRODUCER_RC=0");
    const renderedTail = "set -euo pipefail\n" + renderedUd.slice(prodStart);
    const dstPath = join(udTmp, "console_rc7.out");
    const guestRes = spawnSync("bash", ["-c", renderedTail], {
      cwd: SITE,
      encoding: "utf8",
      env: {
        ...process.env,
        PATH: `${stubBin}:${process.env.PATH || "/usr/bin:/bin"}`,
        VERICULL_RELAY_PYTHON: "python3",
        VERICULL_RELAY_SRC: join(udTmp, "witness.out"),
        VERICULL_RELAY_DST: dstPath,
        VERICULL_RELAY_DELAY: "0",
        VERICULL_RELAY_SLEEP: "0",
      },
    });
    assert.notEqual(guestRes.status, 0, "rendered guest script must exit nonzero when producer exits 7");
    const guestConsole = readFileSync(dstPath, "utf8");
    assert.match(guestConsole, /VERICULL-WITNESS-PRODUCER-ERROR rc=7/, `expected PRODUCER-ERROR rc=7, got: ${guestConsole}`);
    assert.doesNotMatch(guestConsole, /VERICULL-WITNESS-BEGIN/, "rendered guest script must NEVER relay a valid frame after producer exit 7");
    const parsedGuest = runParserRaw(Buffer.from(guestConsole, "utf8"));
    assert.notEqual(parsedGuest.status, 0, "host parser must reject producer-error console output");
  } finally {
    rmSync(udTmp, { recursive: true, force: true });
  }
  const badProducer = runAwsRelayShellThenParser(customRawFrame, false, 1);
  assert.equal(badProducer.relayRes.status, 1, "AWS guest relay must exit 1 when producer exited nonzero");
  assert.match(badProducer.consoleOut, /VERICULL-WITNESS-PRODUCER-ERROR rc=1/, "AWS guest relay must emit producer error marker");
  assert.doesNotMatch(badProducer.consoleOut, /VERICULL-WITNESS-BEGIN/, "AWS guest relay must not relay success frame after producer failure");
  assert.notEqual(badProducer.parseRes.status, 0, "host parser must reject producer-error console output");

  // R6-M1 / R7-M3 / R7-L1 / R8-L1 / R9-L2: Malformed frame boundaries, substring markers, invalid UTF-8, raw NUL,
  // and malformed/non-object/garbage-wrapped/non-finite (constants + overflow floats 1e400/-1e400) JSON must make
  // the ACTUAL guest relay shell exit 1, emit VERICULL-WITNESS-FRAME-ERROR, and fail the host parser.
  const basePretty = JSON.stringify(baseFrame, null, 2);
  for (const [label, badBuf] of [
    ["missing END marker", Buffer.from('VERICULL-WITNESS-BEGIN\n{"verdict":"MATCH"}\n', "utf8")],
    ["duplicate BEGIN marker", Buffer.from("VERICULL-WITNESS-BEGIN\nVERICULL-WITNESS-BEGIN\n{}\nVERICULL-WITNESS-END\n", "utf8")],
    ["empty frame body", Buffer.from("VERICULL-WITNESS-BEGIN\nVERICULL-WITNESS-END\n", "utf8")],
    ["substring BEGIN marker", Buffer.from(`prefix VERICULL-WITNESS-BEGIN\n${basePretty}\nVERICULL-WITNESS-END\n`, "utf8")],
    ["trailing text on END marker", Buffer.from(`VERICULL-WITNESS-BEGIN\n${basePretty}\nVERICULL-WITNESS-END extra\n`, "utf8")],
    ["invalid UTF-8 bytes in frame", Buffer.concat([Buffer.from('VERICULL-WITNESS-BEGIN\n{"k":"', "utf8"), Buffer.from([0xff, 0xfe]), Buffer.from('"}\nVERICULL-WITNESS-END\n', "utf8")])],
    ["malformed JSON syntax in frame", Buffer.from('VERICULL-WITNESS-BEGIN\n{"verdict": "MATCH", broken}\nVERICULL-WITNESS-END\n', "utf8")],
    ["JSON array non-object in frame", Buffer.from('VERICULL-WITNESS-BEGIN\n["not","an","object"]\nVERICULL-WITNESS-END\n', "utf8")],
    ["garbage prefix before JSON in frame", Buffer.from(`VERICULL-WITNESS-BEGIN\nGARBAGE ${basePretty}\nVERICULL-WITNESS-END\n`, "utf8")],
    ["garbage suffix after JSON in frame", Buffer.from(`VERICULL-WITNESS-BEGIN\n${basePretty} TRAILING\nVERICULL-WITNESS-END\n`, "utf8")],
    ["non-finite NaN constant in frame", Buffer.from('VERICULL-WITNESS-BEGIN\n{"x": NaN}\nVERICULL-WITNESS-END\n', "utf8")],
    ["non-finite Infinity constant in frame", Buffer.from('VERICULL-WITNESS-BEGIN\n{"x": Infinity}\nVERICULL-WITNESS-END\n', "utf8")],
    ["non-finite overflow float 1e400 in frame", Buffer.from('VERICULL-WITNESS-BEGIN\n{"x": 1e400}\nVERICULL-WITNESS-END\n', "utf8")],
    ["non-finite overflow float -1e400 in frame", Buffer.from('VERICULL-WITNESS-BEGIN\n{"x": -1e400}\nVERICULL-WITNESS-END\n', "utf8")],
    ["raw NUL byte inside frame", Buffer.concat([Buffer.from('VERICULL-WITNESS-BEGIN\n{"k":"a', "utf8"), Buffer.from([0x00]), Buffer.from('b"}\nVERICULL-WITNESS-END\n', "utf8")])],
  ]) {
    const badRelay = runAwsRelayShellThenParser(badBuf);
    assert.equal(badRelay.relayRes.status, 1, `AWS guest relay shell must propagate exit 1 on ${label}`);
    assert.match(badRelay.consoleOut, /VERICULL-WITNESS-FRAME-ERROR/, `AWS relay must emit frame error on ${label}`);
    assert.doesNotMatch(badRelay.consoleOut, /VERICULL-WITNESS-BEGIN/, `AWS relay must not fabricate markers on ${label}`);
    assert.notEqual(badRelay.parseRes.status, 0, `host parser must reject relayed error on ${label}`);
  }

  // R7-M3 / R8-M3 / R9-L2: Host parser must also directly reject substring markers, extra text around JSON,
  // invalid UTF-8, raw NUL, and non-finite float overflows (1e400, -1e400).
  for (const [label, badBuf] of [
    ["host substring BEGIN marker", Buffer.from(`noise VERICULL-WITNESS-BEGIN\n${basePretty}\nVERICULL-WITNESS-END\n`, "utf8")],
    ["host garbage prefix before JSON", Buffer.from(`VERICULL-WITNESS-BEGIN\nGARBAGE ${basePretty}\nVERICULL-WITNESS-END\n`, "utf8")],
    ["host garbage suffix after JSON", Buffer.from(`VERICULL-WITNESS-BEGIN\n${basePretty} TRAILING\nVERICULL-WITNESS-END\n`, "utf8")],
    ["host invalid UTF-8 inside frame", Buffer.concat([Buffer.from("VERICULL-WITNESS-BEGIN\n", "utf8"), Buffer.from([0xff, 0xfe]), Buffer.from("\nVERICULL-WITNESS-END\n", "utf8")])],
    ["host raw NUL inside frame", Buffer.concat([Buffer.from(`VERICULL-WITNESS-BEGIN\n${basePretty.slice(0, 20)}`, "utf8"), Buffer.from([0x00]), Buffer.from(`${basePretty.slice(20)}\nVERICULL-WITNESS-END\n`, "utf8")])],
    ["host raw NUL in preamble", Buffer.concat([Buffer.from("status", "utf8"), Buffer.from([0x00]), Buffer.from(`\nVERICULL-WITNESS-BEGIN\n${basePretty}\nVERICULL-WITNESS-END\n`, "utf8")])],
    ["host raw NUL in trailer", Buffer.concat([Buffer.from(`VERICULL-WITNESS-BEGIN\n${basePretty}\nVERICULL-WITNESS-END\nstatus`, "utf8"), Buffer.from([0x00]), Buffer.from("\n", "utf8")])],
    ["host overflow float 1e400", Buffer.from('VERICULL-WITNESS-BEGIN\n{"x": 1e400}\nVERICULL-WITNESS-END\n', "utf8")],
    ["host overflow float -1e400", Buffer.from('VERICULL-WITNESS-BEGIN\n{"x": -1e400}\nVERICULL-WITNESS-END\n', "utf8")],
  ]) {
    const badHost = runParserRaw(badBuf);
    assert.notEqual(badHost.status, 0, `host parser must reject ${label}`);
    assert.match(badHost.stderr, /WITNESS_PARSE_ERROR/, `expected WITNESS_PARSE_ERROR for ${label}`);
  }

  // All 13 integer count fields must reject true, false, and float representation (39/39).
  const intFields = Object.keys(baseFrame).filter((k) => Number.isInteger(baseFrame[k]));
  assert.equal(intFields.length, 13, `expected 13 integer count fields, got ${intFields.length}`);
  for (const field of intFields) {
    for (const [label, raw] of [
      [`${field}=true`, JSON.stringify({ ...baseFrame, [field]: true })],
      [`${field}=false`, JSON.stringify({ ...baseFrame, [field]: false })],
      [
        `${field}=${baseFrame[field]}.0`,
        JSON.stringify(baseFrame).replace(`"${field}":${baseFrame[field]}`, `"${field}":${baseFrame[field]}.0`),
      ],
    ]) {
      const badRes = runParser(raw);
      assert.notEqual(badRes.status, 0, `parse_witness_frame.py must reject ${label}`);
      assert.match(badRes.stderr, /WITNESS_VALIDATION_FAILED/, `expected WITNESS_VALIDATION_FAILED for ${label}`);
    }
  }

  // R5-L2 / R8-L1: All 6 duplicate JSON key orderings are rejected at the AWS guest relay (exit 1)
  // AND directly rejected by parse_witness_frame.py (WITNESS_PARSE_ERROR: duplicate JSON key).
  const dupCases = [
    ["dup verdict MISMATCH then MATCH", basePretty.replace('"verdict": "MATCH"', '"verdict": "MISMATCH",\n  "verdict": "MATCH"')],
    ["dup verdict MATCH then MISMATCH", basePretty.replace('"verdict": "MATCH"', '"verdict": "MATCH",\n  "verdict": "MISMATCH"')],
    [
      "dup adversarial_256_divergences 5 then 0",
      basePretty.replace('"adversarial_256_divergences": 0', '"adversarial_256_divergences": 5,\n  "adversarial_256_divergences": 0'),
    ],
    [
      "dup adversarial_256_divergences 0 then 5",
      basePretty.replace('"adversarial_256_divergences": 0', '"adversarial_256_divergences": 0,\n  "adversarial_256_divergences": 5'),
    ],
    [
      "dup external_oracles_divergences 1 then 0",
      basePretty.replace('"external_oracles_divergences": 0', '"external_oracles_divergences": 1,\n  "external_oracles_divergences": 0'),
    ],
    [
      "dup external_oracles_divergences 0 then 1",
      basePretty.replace('"external_oracles_divergences": 0', '"external_oracles_divergences": 0,\n  "external_oracles_divergences": 1'),
    ],
  ];
  for (const [label, raw] of dupCases) {
    const guestRes = runAwsRelayShellThenParser(Buffer.from(`VERICULL-WITNESS-BEGIN\n${raw}\nVERICULL-WITNESS-END\n`, "utf8"));
    assert.equal(guestRes.relayRes.status, 1, `AWS guest relay shell must exit 1 on ${label}`);
    assert.match(guestRes.consoleOut, /VERICULL-WITNESS-FRAME-ERROR/, `AWS guest relay must emit frame error on ${label}`);
    assert.notEqual(guestRes.parseRes.status, 0, `host parser must reject relayed error on ${label}`);

    const directHost = runParser(raw);
    assert.notEqual(directHost.status, 0, `parse_witness_frame.py must directly reject ${label}`);
    assert.match(directHost.stderr, /WITNESS_PARSE_ERROR:.*duplicate JSON key/, `expected duplicate-key error directly on host parser for ${label}`);
  }

  // R8-M3: Execute the real AWS host runner entrypoint (clouds/aws/witness_ec2.sh) with fake aws + sleep
  // to prove CLI console output flows through a temp file (never bash command substitution) so raw NUL bytes
  // are preserved and rejected by parse_witness_frame.py instead of silently stripped by bash.
  const awsSplitIdx = basePretty.indexOf("AWS EC2");
  assert.ok(awsSplitIdx > 0, "baseFrame JSON must contain AWS EC2 label");
  const awsValidConsoleBuf = Buffer.from(`boot noise\nVERICULL-WITNESS-BEGIN\n${basePretty}\nVERICULL-WITNESS-END\n`, "utf8");
  const awsNulConsoleBuf = Buffer.concat([
    Buffer.from(`boot noise\nVERICULL-WITNESS-BEGIN\n${basePretty.slice(0, awsSplitIdx + 3)}`, "utf8"),
    Buffer.from([0x00]),
    Buffer.from(`${basePretty.slice(awsSplitIdx + 3)}\nVERICULL-WITNESS-END\n`, "utf8"),
  ]);
  for (const [modeName, consoleBuf, expectZero] of [
    ["aws_runner_valid", awsValidConsoleBuf, true],
    ["aws_runner_raw_nul_rejected", awsNulConsoleBuf, false],
  ]) {
    const tmp = mkdtempSync(join(tmpdir(), `vc-nc17-${modeName}-`));
    try {
      const consoleFixture = join(tmp, "console.bin");
      const awsLog = join(tmp, "aws-calls.log");
      writeFileSync(consoleFixture, consoleBuf);
      const fakeSleep = join(tmp, "sleep");
      writeFileSync(fakeSleep, "#!/bin/bash\nexit 0\n", "utf8");
      chmodSync(fakeSleep, 0o755);
      const fakeAws = join(tmp, "aws");
      writeFileSync(
        fakeAws,
        `#!/bin/bash
echo "$*" >> "${awsLog}"
while [ $# -gt 0 ]; do
  case "$1" in
    --profile|--region) shift 2 ;;
    *) break ;;
  esac
done
if [ "$1" = "sts" ] && [ "$2" = "get-caller-identity" ]; then
  echo "arn:aws:iam::123456789012:user/vericull-witness-runner"
  exit 0
fi
if [ "$1" = "ssm" ] && [ "$2" = "get-parameter" ]; then
  echo "ami-0123456789abcdef0"
  exit 0
fi
if [ "$1" = "ec2" ] && [ "$2" = "run-instances" ]; then
  echo "i-0123456789abcdef0"
  exit 0
fi
if [ "$1" = "ec2" ] && [ "$2" = "get-console-output" ]; then
  cat "${consoleFixture}"
  exit 0
fi
if [ "$1" = "ec2" ] && [ "$2" = "terminate-instances" ]; then
  echo "shutting-down"
  exit 0
fi
if [ "$1" = "ec2" ] && [ "$2" = "wait" ]; then
  exit 0
fi
exit 0
`,
        "utf8",
      );
      chmodSync(fakeAws, 0o755);
      const runRes = spawnSync("bash", ["clouds/aws/witness_ec2.sh", kitSha, sdkSha, "vericull-witness", "ap-northeast-2"], {
        cwd: SITE,
        encoding: "utf8",
        env: { ...process.env, TMPDIR: tmp, VERICULL_WITNESS_ALLOWED_ARN_REGEX: "^arn:aws:iam::123456789012:user/vericull-witness-runner$", PATH: `${tmp}:${process.env.PATH || "/usr/bin:/bin"}` },
      });
      const awsCalls = readFileSync(awsLog, "utf8");
      assert.match(awsCalls, /ec2 terminate-instances --instance-ids i-0123456789abcdef0/, `${modeName}: expected EC2 termination cleanup`);
      assert.match(awsCalls, /ec2 wait instance-terminated --instance-ids i-0123456789abcdef0/, `${modeName}: expected EC2 wait cleanup`);
      if (expectZero) {
        assert.equal(runRes.status, 0, `${modeName}: expected exit 0, got ${runRes.status}:\n${runRes.stderr}`);
        assert.doesNotMatch(runRes.stderr, /arn:aws:iam::/, `${modeName}: default launch diagnostics must not leak caller ARN`);
        assert.equal(JSON.parse(runRes.stdout).verdict, "MATCH");
      } else {
        assert.notEqual(runRes.status, 0, `${modeName}: raw NUL byte in AWS console output must fail non-zero`);
        assert.match(runRes.stderr, /WITNESS_PARSE_ERROR:.*NUL byte/, `${modeName}: expected NUL byte parse error, got:\n${runRes.stderr}`);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // Fullmatch anchor (v4.0.0 public export): VERICULL_WITNESS_ALLOWED_ARN_REGEX is always evaluated via
  // Python re.fullmatch (whole-string match, immune to substring match AND unbalanced-paren breakout).
  assert.ok(awsScript.includes("re.fullmatch("), "witness_ec2.sh must evaluate allowlist via Python re.fullmatch");
  assert.ok(!awsScript.includes('=~ $ALLOWED_ARN_REGEX'), "witness_ec2.sh must never match against raw bash regex");
  const exactArn = "arn:aws:iam::123456789012:user/vericull-witness";
  for (const [caseName, allowRegex, callerArn, expectAllowed] of [
    ["unanchored_suffix_evil", exactArn, `${exactArn}-evil`, false],
    ["unanchored_prefix_evil", exactArn, `evil-${exactArn}`, false],
    ["anchored_suffix_evil", `^${exactArn}$`, `${exactArn}-evil`, false],
    ["leading_anchor_only_suffix_evil", `^${exactArn}`, `${exactArn}-evil`, false],
    ["trailing_anchor_only_prefix_evil", `${exactArn}$`, `evil-${exactArn}`, false],
    ["alternation_prefix_evil", `arn:aws:iam::123456789012:user/other|${exactArn}`, `evil-${exactArn}`, false],
    ["unbalanced_paren_breakout", `${exactArn})|(.*`, `${exactArn}-evil`, false],
    ["invalid_regex_syntax", "[unclosed", exactArn, false],
    ["root_refused", ".*", "arn:aws:iam::123456789012:root", false],
    ["unanchored_exact", exactArn, exactArn, true],
    ["anchored_exact", `^${exactArn}$`, exactArn, true],
  ]) {
    const tmp = mkdtempSync(join(tmpdir(), `vc-nc17-arn-${caseName}-`));
    try {
      const awsLog = join(tmp, "aws-calls.log");
      const fakeAws = join(tmp, "aws");
      // Fake aws: answers only sts get-caller-identity; every other call is logged and fails.
      writeFileSync(
        fakeAws,
        `#!/bin/bash
echo "$*" >> "${awsLog}"
while [ $# -gt 0 ]; do
  case "$1" in
    --profile|--region) shift 2 ;;
    *) break ;;
  esac
done
if [ "$1" = "sts" ] && [ "$2" = "get-caller-identity" ]; then
  echo "$FAKE_CALLER_ARN"
  exit 0
fi
exit 1
`,
        "utf8",
      );
      chmodSync(fakeAws, 0o755);
      const arnRes = spawnSync("bash", ["clouds/aws/witness_ec2.sh", kitSha, sdkSha, "vericull-witness", "ap-northeast-2"], {
        cwd: SITE,
        encoding: "utf8",
        env: { ...process.env, TMPDIR: tmp, FAKE_CALLER_ARN: callerArn, VERICULL_WITNESS_ALLOWED_ARN_REGEX: allowRegex, PATH: `${tmp}:${process.env.PATH || "/usr/bin:/bin"}` },
      });
      const arnCalls = readFileSync(awsLog, "utf8").trim().split("\n");
      if (expectAllowed) {
        assert.doesNotMatch(arnRes.stderr, /rejected by least-privilege allowlist guard/, `${caseName}: exact ARN must pass the identity guard`);
        assert.ok(arnCalls.length > 1 && /ssm get-parameter/.test(arnCalls[1]), `${caseName}: exact ARN must proceed past the identity guard:\n${arnCalls.join("\n")}`);
      } else {
        assert.equal(arnRes.status, 1, `${caseName}: non-fullmatch ARN must exit 1, got ${arnRes.status}:\n${arnRes.stderr}`);
        assert.match(arnRes.stderr, /FAIL-CLOSED: AWS caller identity rejected by least-privilege allowlist guard/, `${caseName}: expected FAIL-CLOSED allowlist refusal`);
        assert.ok(!arnRes.stderr.includes(callerArn), `${caseName}: refusal diagnostic must not leak caller ARN`);
        assert.ok(!arnRes.stderr.includes(allowRegex), `${caseName}: refusal diagnostic must not leak allowlist regex`);
        assert.equal(arnCalls.length, 1, `${caseName}: no AWS call may follow the refused identity check:\n${arnCalls.join("\n")}`);
        assert.match(arnCalls[0], /sts get-caller-identity/);
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("NC-18 [R4-L1 / R5-L1 / R6-L1 REGRESSION] clouds/vericull_cloud_witness.py requires 0-byte stdout, typed diagnostic whitelist, and rejects internal-label spoofing", () => {
  const res = runPy(`
import json, runpy
mod = runpy.run_path("clouds/vericull_cloud_witness.py")
verify = mod["verify_tamper_control_output"]

c1_good = "\\n".join([
    "FAIL  VC-2026-401: tp_probability mismatch (0.0092 != 0.0001)",
    "FAIL  VC-2026-401: canonical record payload diverges from recomputed adjudication",
    "FAIL  VC-2026-401: record_sha256 mismatch",
    "FAIL  VC-2026-401: Ed25519 signature invalid",
    "FAIL  bundle_sha256 mismatch",
    "FAIL  pinned --bundle-hash mismatch",
    "FAIL  bundle Ed25519 signature invalid",
]) + "\\n"

c1_alt_num = c1_good.replace("0.0092", "0.5123")
c1_spoofed_internal_label = c1_good.replace("tp_probability mismatch (0.0092 != 0.0001)", "tp_probability_mismatch")
c1_spoofed_param_tag = c1_good.replace("tp_probability mismatch (0.0092 != 0.0001)", "PARAM_TP_PROB_MISMATCH")
c1_extra = c1_good + "FAIL  unexpected extra error\\n"
c1_wrapped = c1_good.replace("FAIL  bundle_sha256 mismatch", "NOTE: FAIL  bundle_sha256 mismatch (wrapped)")
c1_missing = "\\n".join(c1_good.splitlines()[:-1]) + "\\n"
c1_dup = c1_good + "FAIL  bundle_sha256 mismatch\\n"
c1_blank_line = "\\n" + c1_good
c1_leading_space = " " + c1_good

c2_lines = []
for cid in ("VC-2026-401", "VC-2026-402", "VC-2026-403", "VC-2026-404", "VC-2026-405"):
    c2_lines.append(f"FAIL  {cid}: untrusted signer_pubkey_hex")
    c2_lines.append(f"FAIL  {cid}: Ed25519 signature invalid")
c2_lines.extend([
    "FAIL  bundle signing.public_key_hex is not the verification key",
    "FAIL  bundle Ed25519 signature invalid",
])
c2_good = "\\n".join(c2_lines) + "\\n"
c2_extra = c2_good + "FAIL  VC-R02 violation: invalid JSON\\n"
c2_extra_hash = c2_good + "FAIL  pinned --bundle-hash mismatch\\n"

res = {
    "c1_good": verify("tampered_dossier", 1, "", c1_good),
    "c1_alt_num": verify("tampered_dossier", 1, "", c1_alt_num),
    "c1_spoofed_internal_label": verify("tampered_dossier", 1, "", c1_spoofed_internal_label),
    "c1_spoofed_param_tag": verify("tampered_dossier", 1, "", c1_spoofed_param_tag),
    "c1_extra": verify("tampered_dossier", 1, "", c1_extra),
    "c1_wrapped": verify("tampered_dossier", 1, "", c1_wrapped),
    "c1_missing": verify("tampered_dossier", 1, "", c1_missing),
    "c1_dup": verify("tampered_dossier", 1, "", c1_dup),
    "c1_blank_line": verify("tampered_dossier", 1, "", c1_blank_line),
    "c1_leading_space": verify("tampered_dossier", 1, "", c1_leading_space),
    "c1_bad_rc": verify("tampered_dossier", 2, "", c1_good),
    "c1_stdout_text": verify("tampered_dossier", 1, "OK\\n", c1_good),
    "c1_stdout_newline": verify("tampered_dossier", 1, "\\n", c1_good),
    "c1_stdout_space": verify("tampered_dossier", 1, " ", c1_good),
    "c1_stdout_tab": verify("tampered_dossier", 1, "\\t", c1_good),
    "c2_good": verify("wrong_key", 1, "", c2_good),
    "c2_extra": verify("wrong_key", 1, "", c2_extra),
    "c2_extra_hash": verify("wrong_key", 1, "", c2_extra_hash),
    "c2_swapped": verify("wrong_key", 1, "", c1_good),
    "c2_stdout_text": verify("wrong_key", 1, "OK\\n", c2_good),
    "c2_stdout_newline": verify("wrong_key", 1, "\\n", c2_good),
    "c2_stdout_space": verify("wrong_key", 1, " ", c2_good),
    "c2_stdout_tab": verify("wrong_key", 1, "\\t", c2_good),
}
print(json.dumps(res))
`);
  assert.equal(res.c1_good, true);
  assert.equal(res.c1_alt_num, true);
  assert.equal(res.c2_good, true);
  for (const k of [
    "c1_spoofed_internal_label",
    "c1_spoofed_param_tag",
    "c1_extra",
    "c1_wrapped",
    "c1_missing",
    "c1_dup",
    "c1_blank_line",
    "c1_leading_space",
    "c1_bad_rc",
    "c1_stdout_text",
    "c1_stdout_newline",
    "c1_stdout_space",
    "c1_stdout_tab",
    "c2_extra",
    "c2_extra_hash",
    "c2_swapped",
    "c2_stdout_text",
    "c2_stdout_newline",
    "c2_stdout_space",
    "c2_stdout_tab",
  ]) {
    assert.equal(res[k], false, `expected ${k} to be rejected`);
  }
});

test("NC-19 [PHASE 5] Pre-committed 512-case red-team corpus (engine-free generator), synthetic 2-tree 4*SE + Poisson-Binomial calibration, full SARIF candidate parity, 64/64 disclosed blind spots (+ RT-12-64 erratum), and 5/5 negative controls verify offline", () => {
  const astCheck = runPy(`
import ast, json, pathlib
tree = ast.parse(pathlib.Path("tools/build_redteam_512_corpus.py").read_text("utf-8"))
imports = []
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        imports.extend(a.name for a in node.names)
    elif isinstance(node, ast.ImportFrom):
        imports.append(node.module or "")
forbidden = [m for m in imports if any(tok in m for tok in ("vericull", "ctypes", "subprocess", "tools"))]
print(json.dumps({"imports": sorted(set(imports)), "forbidden": forbidden}))
`);
  assert.deepEqual(astCheck.forbidden, [], `512-case corpus generator must never import Vericull or run subprocesses: ${JSON.stringify(astCheck.imports)}`);

  const genVerify = spawnSync("python3", ["-I", "-B", "tools/build_redteam_512_corpus.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(genVerify.status, 0, `build_redteam_512_corpus.py --verify failed:\n${genVerify.stderr}`);
  assert.equal(JSON.parse(genVerify.stdout).verify, "ok");

  const p5Verify = spawnSync("python3", ["-I", "-B", "tools/run_phase5_calibration_redteam.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(p5Verify.status, 0, `run_phase5_calibration_redteam.py --verify failed:\n${p5Verify.stderr}`);
  const v = JSON.parse(p5Verify.stdout);
  assert.equal(v.verify, process.platform === "darwin" ? "ok" : "ok_partial_platform");
  assert.deepEqual(v.skipped_runtimes, process.platform === "darwin" ? [] : ["native_checked_in"]);
  assert.equal(v.partial_replay, process.platform !== "darwin");
  assert.equal(v.cases, 512);
  assert.equal(v.non_blind_contract_matched, 448);
  assert.equal(v.blind_spot_misses, 64);
  assert.equal(v.decision_divergences, 0);
  assert.equal(v.calibration_4se_pass, true);
  assert.equal(v.negative_controls_caught, 5);

  const report = JSON.parse(readFileSync(join(SITE, "public/audit/phase5-calibration-report.json"), "utf8"));
  assert.equal(report.provenance.accreditation_status, "NOT_ACCREDITED_DRY_LAB_ONLY");
  assert.equal(report.provenance.composite_score, "none");
  assert.equal(report.provenance.human_auditor_decision, null);
  assert.equal(report.provenance.field_exploit_execution, 0);
  assert.equal(report.known_limitations.counted_in_all_passed, false);
  assert.equal(report.known_limitations.blind_spot_miss_count, 64);
  assert.equal(report.known_limitations.blind_spot_breakdown.semantically_proven_fn, 31);
  assert.equal(report.known_limitations.blind_spot_breakdown.corpus_expression_erratum, 1);
  assert.equal(report.known_limitations.blind_spot_breakdown.documented_fp, 32);
  assert.equal(report.summary.gbdt_synthetic_threshold_confusion.fn_cull_label1, 3);
  assert.equal(report.summary.gbdt_synthetic_threshold_confusion.quarantined_holds_excluded_from_binary_cm.total, 32);
  assert.equal(report.corpus_overlap_with_256.net_new_inputs, 459);
  assert.equal(report.corpus_overlap_with_256.revalidated_exact_inputs_from_256, 53);
  assert.ok(report.calibration_4se.murphy_decomposition.identity_residual < 1e-12);
  assert.equal(report.calibration_4se.analytical_prob_accuracy.pass, true);
  assert.ok(report.calibration_4se.overall_poisson_binomial_exact.exact_two_sided_pvalue > 0.05);
  assert.equal(report.negative_controls.length, 5);
  assert.ok(report.negative_controls.every((c) => c.caught === true));
  const ledger = JSON.parse(readFileSync(join(SITE, "public/audit/audit-defect-ledger.json"), "utf8"));
  assert.ok(ledger.open_limitations.some((l) => l.id === "LIM-08-LIBM-EXPF-ULP-BOUNDARY"));
  assert.ok(ledger.open_limitations.some((l) => l.id === "LIM-09-P5-RT12-64-VERILOG-PRECEDENCE-ERRATUM"));

  // M7 regression: verify optional s3_passes/s4_passes survive verbatim in both Python & JS SARIF extractors
  // AND strict_json_parity_divergences rejects JSON bool vs int aliasing (true vs 1, false vs 0, and
  // native_error_code true vs 1) while treating JSON numbers 1 and 1.0 as equal.
  const sarifStageCheck = runPy(`
import json, subprocess, sys
sys.path.insert(0, ".")
from tools import run_phase5_calibration_redteam as p5
sarif = {
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver": {"name": "vericull-test"}},
    "results": [{
      "ruleId": "CWE-787",
      "message": {"text": "Check memcpy(dst, src, n);"},
      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/a.c"}, "region": {"startLine": 2, "endLine": 2}}}],
      "properties": {"repro_passes": 4, "repro_attempts": 4, "s3_passes": 4, "s4_passes": 4}
    }]
  }]
}
files = {"src/a.c": "int f() {\\nmemcpy(dst, src, n);\\nreturn 0;\\n}\\n"}
py_out = p5.python_sarif_case({"sarif": sarif, "files": files})
js_proc = subprocess.run(
  ["node", "--input-type=module", "-e", "import { sarifToRawCandidates } from './src/sarif.js'; const d = JSON.parse(process.argv[1]); const c = sarifToRawCandidates(d.sarif, d.files); console.log(JSON.stringify({outcome:'OK:CANDIDATES:'+c.length,candidate_count:c.length,claims_counts:c.map(x=>(x.claims||[]).length),candidates:c}));", json.dumps({"sarif": sarif, "files": files})],
  capture_output=True, text=True, check=True
)
js_out = json.loads(js_proc.stdout)
clean_div = p5.strict_json_parity_divergences({"python": py_out, "js": js_out})
py_one = json.loads(json.dumps(py_out))
py_one["candidates"][0]["s3_passes"] = 1
js_true = json.loads(json.dumps(js_out))
js_true["candidates"][0]["s3_passes"] = True
js_float_one = json.loads(json.dumps(js_out))
js_float_one["candidates"][0]["s3_passes"] = 1.0
py_zero = json.loads(json.dumps(py_out))
py_zero["candidates"][0]["s4_passes"] = 0
js_false = json.loads(json.dumps(js_out))
js_false["candidates"][0]["s4_passes"] = False
print(json.dumps({
  "py_s3": py_out["candidates"][0].get("s3_passes"),
  "js_s3": js_out["candidates"][0].get("s3_passes"),
  "py_s4": py_out["candidates"][0].get("s4_passes"),
  "js_s4": js_out["candidates"][0].get("s4_passes"),
  "clean_div": clean_div,
  "true_vs_1_div": p5.strict_json_parity_divergences({"python": py_one, "js": js_true}),
  "false_vs_0_div": p5.strict_json_parity_divergences({"python": py_zero, "js": js_false}),
  "int1_vs_float1_div": p5.strict_json_parity_divergences({"python": py_one, "js": js_float_one}),
  "native_code_true_vs_1_div": p5.strict_json_parity_divergences({"native": {"outcome": "REJECT", "native_error_code": True}, "native_fresh_build": {"outcome": "REJECT", "native_error_code": 1}}),
  "native_code_missing_vs_none_div": p5.strict_json_parity_divergences({"native": {"outcome": "REJECT"}, "native_fresh_build": {"outcome": "REJECT", "native_error_code": None}})
}))
`);
  assert.equal(sarifStageCheck.py_s3, 4);
  assert.equal(sarifStageCheck.js_s3, 4);
  assert.equal(sarifStageCheck.py_s4, 4);
  assert.equal(sarifStageCheck.js_s4, 4);
  assert.deepEqual(sarifStageCheck.clean_div, []);
  assert.ok(sarifStageCheck.true_vs_1_div.length > 0, "strict_json_parity_divergences must reject bool true vs int 1");
  assert.ok(sarifStageCheck.false_vs_0_div.length > 0, "strict_json_parity_divergences must reject bool false vs int 0");
  assert.deepEqual(sarifStageCheck.int1_vs_float1_div, [], "strict_json_parity_divergences must treat JSON 1 and 1.0 as equal");
  assert.ok(sarifStageCheck.native_code_true_vs_1_div.length > 0, "strict_json_parity_divergences must reject native_error_code bool true vs int 1");
  assert.ok(sarifStageCheck.native_code_missing_vs_none_div.length > 0, "strict_json_parity_divergences must reject missing vs None native_error_code");

  // Phase 5 3-state git precommit probe (present/absent/error), --require-git-precommit structured exit 2,
  // verify_report() rejection of git_blob_verified=False & bool field_exploit_execution=False, distinct-root
  // corpus_overlap_with_256 check, and --verify --timing-out fail-closed no-overwrite guard.
  const p5PreCheck = runPy(`
import copy, hashlib, json, subprocess, tempfile, shutil, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_phase5_calibration_redteam as p5
ds_bytes = Path(p5.DATASET_REL).read_bytes()
ds = p5.load_strict_json(ds_bytes)
ds_sha = hashlib.sha256(ds_bytes).hexdigest()
rep = p5.load_strict_json(Path(p5.REPORT_REL).read_bytes())
bad_false = copy.deepcopy(rep)
bad_false["dataset"]["git_blob_verified"] = False
errs_false = p5.verify_report(bad_false, ds, ds_sha)
bad_bool_fe = copy.deepcopy(rep)
bad_bool_fe["provenance"]["field_exploit_execution"] = False
errs_bool_fe = p5.verify_report(bad_bool_fe, ds, ds_sha)
strict_eq_bool_vs_int = p5._json_strict_equal(rep["provenance"], bad_bool_fe["provenance"])
# Distinct target root test for compute_corpus_overlap_with_256
td_ov = Path(tempfile.mkdtemp(prefix="vc-nc19-ov-"))
try:
    (td_ov / "corpus").mkdir(parents=True)
    alt_256 = b'{"cases":[]}\\n'
    (td_ov / p5.CORPUS_256_REL).write_bytes(alt_256)
    ov_alt = p5.compute_corpus_overlap_with_256(ds, root=td_ov)
    ov_alt_sha_ok = (ov_alt["reference_corpus_sha256"] == hashlib.sha256(alt_256).hexdigest() and ov_alt["revalidated_exact_inputs_from_256"] == 0)
finally:
    shutil.rmtree(td_ov, ignore_errors=True)
# 3-state probe test: present (synthetic commit), absent (different SHA), error (corrupt .git)
td = Path(tempfile.mkdtemp(prefix="vc-nc19-probe-"))
try:
    (td / "f.txt").write_text("hi\\n", encoding="utf-8")
    genv = {"PATH": __import__("os").environ.get("PATH", "/usr/bin:/bin"), "HOME": str(td), "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=td, check=True, capture_output=True, env=genv)
    subprocess.run(["git", "add", "f.txt"], cwd=td, check=True, capture_output=True, env=genv)
    subprocess.run(["git", "-c", "user.name=nc", "-c", "user.email=nc@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "commit", "-q", "-m", "init"], cwd=td, check=True, capture_output=True, env=genv)
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=td, text=True, env=genv).strip()
    st_present = p5.probe_precommit_commit_object(td, head)
    st_absent = p5.probe_precommit_commit_object(td, "0" * 40)
    bad_git = td / "corrupt"
    bad_git.mkdir()
    (bad_git / ".git").write_text("gitdir: /nonexistent/invalid/gitdir\\n", encoding="utf-8")
    st_error = p5.probe_precommit_commit_object(bad_git, head)
finally:
    shutil.rmtree(td, ignore_errors=True)
live_state = p5.probe_precommit_commit_object(Path(".").resolve(), p5.PRECOMMIT_GIT_SHA)
# Callable live_git_verified & ULP/exact_bit_parity_ok schema enforcement (M13, M14)
errs_live_false = p5.verify_report(rep, ds, ds_sha, live_git_verified=False)
errs_live_none_req = p5.verify_report(rep, ds, ds_sha, live_git_verified=None, require_git_precommit=True)
bad_eb = copy.deepcopy(rep)
bad_eb["cases"][0]["exact_bit_parity_ok"] = "yes"
errs_bad_eb = p5.verify_report(bad_eb, ds, ds_sha)
bad_ulp = copy.deepcopy(rep)
if bad_ulp["known_limitations"]["libm_expf_ulp_discrepancies"]:
    bad_ulp["known_limitations"]["libm_expf_ulp_discrepancies"][0]["ulp_diff"] = 99
errs_bad_ulp = p5.verify_report(bad_ulp, ds, ds_sha)
print(json.dumps({
    "errs_false": errs_false,
    "errs_bool_fe": errs_bool_fe,
    "strict_eq_bool_vs_int": strict_eq_bool_vs_int,
    "ov_alt_sha_ok": ov_alt_sha_ok,
    "st_present": list(st_present),
    "st_absent": list(st_absent),
    "st_error": list(st_error),
    "live_state": list(live_state),
    "errs_live_false": errs_live_false,
    "errs_live_none_req": errs_live_none_req,
    "errs_bad_eb": errs_bad_eb,
    "errs_bad_ulp": errs_bad_ulp,
}))
`);
  assert.ok(p5PreCheck.errs_false.some((e) => e.includes("git_blob_verified")), "Phase 5 verify_report must reject git_blob_verified=False");
  assert.ok(p5PreCheck.errs_bool_fe.some((e) => e.includes("provenance governance fields")), "Phase 5 verify_report must reject bool False for field_exploit_execution");
  assert.equal(p5PreCheck.strict_eq_bool_vs_int, false, "_json_strict_equal must distinguish False from int 0");
  assert.equal(p5PreCheck.ov_alt_sha_ok, true, "compute_corpus_overlap_with_256 must read and hash from target root, not global ROOT");
  assert.equal(p5PreCheck.st_present[0], "present");
  assert.equal(p5PreCheck.st_absent[0], "absent");
  assert.equal(p5PreCheck.st_error[0], "error");
  assert.ok(p5PreCheck.errs_live_false.some((e) => e.includes("live git verification failed")), "Phase 5 callable verify_report must reject live_git_verified=False even when stored git_blob_verified=True");
  assert.ok(p5PreCheck.errs_live_none_req.some((e) => e.includes("git precommit proof is required")), "Phase 5 callable verify_report must reject live_git_verified=None when require_git_precommit=True");
  assert.ok(p5PreCheck.errs_bad_eb.some((e) => e.includes("exact_bit_parity_ok")), "Phase 5 verify_report must reject non-bool exact_bit_parity_ok");
  assert.ok(p5PreCheck.errs_bad_ulp.some((e) => e.includes("libm_expf_ulp_discrepancies")), "Phase 5 verify_report must reject contradictory libm_expf_ulp_discrepancies entry");
  // --verify --timing-out <report> must fail closed (exit 2) without overwriting report bytes
  const p5RepPath = join(SITE, "public/audit/phase5-calibration-report.json");
  const p5BeforeBytes = readFileSync(p5RepPath);
  const p5TimingFail = spawnSync("python3", ["-I", "-B", "tools/run_phase5_calibration_redteam.py", "--verify", "--timing-out", p5RepPath], { cwd: SITE, encoding: "utf8" });
  assert.equal(p5TimingFail.status, 2, `Phase 5 --verify --timing-out must exit 2, got ${p5TimingFail.status}`);
  assert.equal(Buffer.compare(readFileSync(p5RepPath), p5BeforeBytes), 0, "Phase 5 --verify --timing-out must NEVER overwrite target report");
  if (p5PreCheck.live_state[0] === "absent") {
    const p5Req = spawnSync("python3", ["-I", "-B", "tools/run_phase5_calibration_redteam.py", "--verify", "--require-git-precommit"], { cwd: SITE, encoding: "utf8" });
    assert.equal(p5Req.status, 2, `Phase 5 --require-git-precommit must exit 2 in clean-room, got ${p5Req.status}`);
    assert.equal(p5Req.stdout.trim(), "");
    assert.ok(!p5Req.stderr.includes("Traceback"), `Phase 5 --require-git-precommit must emit structured JSON, not traceback:\n${p5Req.stderr}`);
    const errObj = JSON.parse(p5Req.stderr.trim());
    assert.match(errObj.error, /FAIL-CLOSED: --require-git-precommit set, but pre-commit git object is absent/);
  }
});

test("NC-20 [PHASE 6] Unmodified-kernel CBMC --json-ui targeted assertion-ID fault injection (0 .unwind.), Z3 7+7, dual ASan controls, and Phase 6 VV&A dossier verify offline", () => {
  const vvaVerify = spawnSync("python3", ["-I", "-B", "tools/run_phase6_vva.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(vvaVerify.status, 0, `run_phase6_vva.py --verify failed:\n${vvaVerify.stderr}`);
  const v = JSON.parse(vvaVerify.stdout);
  assert.equal(v.verify, "ok");
  assert.equal(v.invariants_traced, 10);
  assert.equal(v.cbmc_properties_checked, 159);
  assert.equal(v.cbmc_unwind_properties_failed, 0);
  assert.equal(v.cbmc_targeted_controls_caught, 4);
  assert.equal(v.z3_theorems_proven, 7);
  assert.equal(v.total_mechanized_controls_caught, 13);
  assert.equal(v.vva_negative_controls_caught, 3);

  // Verify live CBMC --json-ui targeted control tamper, .unwind. injection, exhaustive normalizer,
  // missing provenance key, and strict JSON bool/int type checks are caught.
  const mutCheck = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_formal_verify as fv, run_phase6_vva as p6
formal = json.loads(Path("public/audit/formal-verification-report.json").read_text("utf-8"))
vva = json.loads(Path("public/audit/phase6-formal-vva-report.json").read_text("utf-8"))
ledger = json.loads(Path("public/audit/audit-defect-ledger.json").read_text("utf-8"))
clean = fv.verify_formal_data(formal)
bad_unwind = copy.deepcopy(formal)
bad_unwind["cbmc"]["negative_controls"][0]["failed_unwind_count"] = 1
bad_target = copy.deepcopy(formal)
bad_target["cbmc"]["negative_controls"][3]["failed_property_ids"] = ["check_abi_constants_and_layout.assertion.1"]
bad_bool = copy.deepcopy(formal)
bad_bool["cbmc"]["properties_failed"] = False
bad_exp_exit = copy.deepcopy(formal)
bad_exp_exit["cbmc"]["negative_controls"][0]["expected_exit_code"] = False
vva_missing_dec = copy.deepcopy(vva)
del vva_missing_dec["provenance"]["human_auditor_decision"]
vva_num_bool = copy.deepcopy(vva)
vva_num_bool["traceability_matrix"][-1]["asan_covered"] = 0
neg_diff = fv.normalize_body("return has_pos && has_neg;", False) != fv.normalize_body("return !has_pos && has_neg;", False)
splice_a = "int n=0; // note\\n n=1;\\n return n;"
splice_b = "int n=0; // note\\\\\\n n=1;\\n return n;"
splice_diff = fv.normalize_body(splice_a, False) != fv.normalize_body(splice_b, False)
unrec_caught = False
try:
    fv.normalize_body("return a @ b;", False)
except fv.FormalError:
    unrec_caught = True
print(json.dumps({
  "clean": clean,
  "bad_unwind": fv.verify_formal_data(bad_unwind),
  "bad_target": fv.verify_formal_data(bad_target),
  "bad_bool": fv.verify_formal_data(bad_bool),
  "bad_exp_exit": fv.verify_formal_data(bad_exp_exit),
  "vva_missing_dec": p6.verify_vva_report(vva_missing_dec, formal, ledger),
  "vva_num_bool": p6.verify_vva_report(vva_num_bool, formal, ledger),
  "neg_diff": neg_diff,
  "splice_diff": splice_diff,
  "unrec_caught": unrec_caught,
}))
`);
  assert.deepEqual(mutCheck.clean, []);
  assert.ok(mutCheck.bad_unwind.length > 0, "verify_formal_data must reject nonzero failed_unwind_count");
  assert.ok(mutCheck.bad_target.length > 0, "verify_formal_data must reject mismatched targeted CBMC assertion ID");
  assert.ok(mutCheck.bad_bool.length > 0, "verify_formal_data must reject bool False for int properties_failed");
  assert.ok(mutCheck.bad_exp_exit.length > 0, "verify_formal_data must reject bool False for int expected_exit_code");
  assert.ok(mutCheck.vva_missing_dec.length > 0, "verify_vva_report must reject missing human_auditor_decision key");
  assert.ok(mutCheck.vva_num_bool.length > 0, "verify_vva_report must reject int 0 for bool asan_covered");
  assert.equal(mutCheck.neg_diff, true, "normalize_body must preserve unary ! operator");
  assert.equal(mutCheck.splice_diff, true, "normalize_body must apply C/C++ phase-2 backslash-newline splicing before // comment stripping");
  assert.equal(mutCheck.unrec_caught, true, "normalize_body must reject unrecognized characters");
});

const P7_PRECOMMIT_GIT_SHA = "3b93bd779413b7c90e57c0d6df4218455128545a";
const P7_CLEANROOM_REASON = "commit_object_absent_cleanroom";
// 3-state git commit probe matching Python's probe_precommit_commit_object:
// 'absent' ONLY when .git does not exist OR git exits 0 printing exact `<sha> missing`.
// Any launch error, ODB error, or unexpected stdout returns 'error' (never collapsed to 'absent').
function probeP7PrecommitObject() {
  if (!existsSync(join(SITE, ".git"))) return { state: "absent", detail: "no_git_dir" };
  const res = spawnSync("git", ["cat-file", "--batch-check=%(objecttype)"], {
    cwd: SITE,
    input: `${P7_PRECOMMIT_GIT_SHA}\n`,
    encoding: "utf8",
  });
  if (res.error) return { state: "error", detail: `git_launch_error: ${res.error.message}` };
  if (res.status !== 0) return { state: "error", detail: `git_odb_error (rc=${res.status}): ${(res.stderr || "").trim()}` };
  const line = (res.stdout || "").trim();
  if (line === "commit") return { state: "present", detail: "commit_present" };
  if (line === `${P7_PRECOMMIT_GIT_SHA} missing`) return { state: "absent", detail: P7_CLEANROOM_REASON };
  return { state: "error", detail: `unexpected_git_object: ${JSON.stringify(line)}` };
}

test("NC-21a [PHASE 7] Pre-committed 72-case S-PUB empirical corpus (64/64 non-blind, 8/8 assumed-label refactored-patch blind spots, 0/16 source-only impact) and air-gapped Open Refutation Kit verify offline with fail-closed zero-exec tamper controls", (t) => {
  const spubVerify = spawnSync("python3", ["-I", "-B", "tools/run_phase7_spub_eval.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(spubVerify.status, 0, `run_phase7_spub_eval.py --verify failed:\n${spubVerify.stderr}`);
  const sv = JSON.parse(spubVerify.stdout);
  const isDarwinArm64 = process.platform === "darwin" && process.arch === "arm64";
  const expectedVerify = isDarwinArm64 ? "ok" : "ok_partial_platform";
  const expectedSkipped = isDarwinArm64 ? [] : ["native_checked_in"];
  assert.equal(sv.verify, expectedVerify);
  assert.equal(sv.cases, 72);
  assert.equal(sv.non_blind_matched, 64);
  assert.equal(sv.disclosed_blind_spots, 8);
  assert.equal(sv.divergences, 0);
  assert.equal(sv.published_max_ulp, 0);
  assert.ok(typeof sv.replayed_max_ulp === "number" && sv.replayed_max_ulp >= 0 && sv.replayed_max_ulp <= 2,
    `Phase 7 replayed_max_ulp (${sv.replayed_max_ulp}) exceeds LIM-08 bound (2)`);
  assert.equal(sv.max_ulp, sv.replayed_max_ulp);
  assert.equal(sv.exact_ulp_parity, sv.replayed_max_ulp === 0);
  assert.equal(sv.published_controls_caught, 4);
  assert.equal(sv.replayed_controls_caught, 4);
  assert.equal(sv.js_runtime_replayed, true);
  assert.deepEqual(sv.skipped_runtimes, expectedSkipped);
  assert.equal(sv.partial_replay, expectedSkipped.length > 0);
  // Honest 3-state pre-commit result: true only with the private commit object, otherwise an explicit
  // null + reason. null is never reported as true, and the digest pins stay fail-closed in both states.
  const gitProbe = probeP7PrecommitObject();
  assert.notEqual(gitProbe.state, "error", `git pre-commit probe errored: ${gitProbe.detail}`);
  const gitObjPresent = gitProbe.state === "present";
  assert.equal(sv.precommit_git_sha, P7_PRECOMMIT_GIT_SHA);
  assert.ok(sv.precommit_git_verified === true || sv.precommit_git_verified === null, "precommit_git_verified must be true or null");
  if (gitObjPresent) {
    assert.equal(sv.precommit_git_verified, true);
    assert.equal(sv.precommit_git_reason, null);
    assert.equal(sv.precommit_status, "git_and_digest_verified");
  } else {
    assert.equal(sv.precommit_git_verified, null, "clean-room export must report precommit_git_verified: null, never true");
    assert.equal(sv.precommit_git_reason, P7_CLEANROOM_REASON);
    assert.equal(sv.precommit_status, `digest-verified, git precommit not verifiable (${P7_CLEANROOM_REASON})`);
    // --require-git-precommit is the private-CI switch: without the commit object it must fail non-zero.
    const reqVerify = spawnSync("python3", ["-I", "-B", "tools/run_phase7_spub_eval.py", "--verify", "--require-git-precommit"], { cwd: SITE, encoding: "utf8" });
    assert.notEqual(reqVerify.status, 0, "--require-git-precommit must exit non-zero in a clean-room export");
    assert.equal(reqVerify.stdout.trim(), "", "--require-git-precommit failure must not print a verify result");
    assert.match(reqVerify.stderr, /FAIL-CLOSED: --require-git-precommit set, but pre-commit git object is absent \(commit_object_absent_cleanroom\)/);
  }

  const partialVerify = spawnSync("python3", ["-I", "-B", "tools/run_phase7_spub_eval.py", "--verify", "--no-js"], { cwd: SITE, encoding: "utf8" });
  assert.equal(partialVerify.status, 0, `run_phase7_spub_eval.py --verify --no-js failed:\n${partialVerify.stderr}`);
  const pv = JSON.parse(partialVerify.stdout);
  assert.equal(pv.verify, "ok_partial_no_js");
  assert.equal(pv.js_runtime_replayed, false);
  assert.equal(pv.partial_replay, true);
  assert.ok(!pv.replayed_runtimes.includes("js"));

  const kitVerify = spawnSync("python3", ["-I", "-B", "tools/build_open_refutation_kit.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(kitVerify.status, 0, `build_open_refutation_kit.py --verify failed:\n${kitVerify.stderr}`);
  const kv = JSON.parse(kitVerify.stdout);
  assert.equal(kv.verify, "ok");
  assert.equal(kv.file_count, 19);
  // The signed kit carries the sealed v4.0.0 evaluator. It is rebuilt from the SHA-256-pinned frozen copy,
  // and a tampered sealed copy fails closed.
  const sealedRel = "tools/sealed/run_phase7_spub_eval.v4.0.0-sealed.py";
  const sealedSha = "79c2f9f17b96520aaa59abd5117db46ab9c314a6569431f334b6d15076c8d677";
  assert.equal(createHash("sha256").update(readFileSync(join(SITE, sealedRel))).digest("hex"), sealedSha, "sealed Phase 7 evaluator copy must match its pin");
  const kitSrc = readFileSync(join(SITE, "tools/build_open_refutation_kit.py"), "utf8");
  assert.ok(kitSrc.includes(`"${sealedRel}"`) && kitSrc.includes(`"${sealedSha}"`), "kit builder must pin the sealed evaluator copy");
  const sealedTmp = mkdtempSync(join(tmpdir(), "vc-nc21-sealed-"));
  try {
    const _noPyc = (src) => !src.endsWith("__pycache__") && !src.endsWith(".pyc");
    for (const entry of ["corpus", "include", "native", "public", "vericull", "tools", "package.json"]) {
      cpSync(join(SITE, entry), join(sealedTmp, entry), { recursive: true, filter: _noPyc });
    }
    writeFileSync(join(sealedTmp, sealedRel), Buffer.concat([readFileSync(join(SITE, sealedRel)), Buffer.from("# tamper\n")]));
    const sealedBad = spawnSync("python3", ["-I", "-B", join(SITE, "tools/build_open_refutation_kit.py"), "--verify", "--repo-root", sealedTmp], { cwd: SITE, encoding: "utf8" });
    assert.equal(sealedBad.status, 1, `tampered sealed evaluator copy must exit 1 (structured MISMATCH), got status=${sealedBad.status} stderr=${sealedBad.stderr}`);
    const sealedDoc = JSON.parse(sealedBad.stdout.trim());
    assert.equal(sealedDoc.verify, "MISMATCH");
    assert.match(String(sealedDoc.error || ""), /FAIL-CLOSED: sealed kit source/);
  } finally {
    rmSync(sealedTmp, { recursive: true, force: true });
  }

  // Unpack slugged Open Refutation Kit in isolated /tmp and run offline replay + 3/3 fail-closed controls.
  const tmp = mkdtempSync(join(tmpdir(), "vc-nc21-kit-"));
  try {
    const tarRes = spawnSync("tar", ["-xzf", join(SITE, kv.archive), "-C", tmp], { encoding: "utf8" });
    assert.equal(tarRes.status, 0, `tar unpack failed: ${tarRes.stderr}`);
    const topName = kv.archive.split("/").pop().replace(/\.tar\.gz$/, "");
    const kitDir = join(tmp, topName);
    const offRes = spawnSync("python3", ["-I", "-B", join(kitDir, "refute.py"), "--offline"], { cwd: kitDir, encoding: "utf8" });
    assert.equal(offRes.status, 0, `refute.py --offline failed:\n${offRes.stdout}\n${offRes.stderr}`);
    const offDoc = JSON.parse(offRes.stdout.trim());
    assert.equal(offDoc.offline_verify, "ok");
    assert.equal(offDoc.subprocesses_executed, 3);
    assert.deepEqual(offDoc.errors, []);
    assert.equal(offDoc.spub_replay.cases, 72);
    assert.equal(offDoc.spub_replay.replayed_controls_caught, 4);

    const stRes = spawnSync("python3", ["-I", "-B", join(kitDir, "refute.py"), "--self-test"], { cwd: kitDir, encoding: "utf8" });
    assert.equal(stRes.status, 0, `refute.py --self-test failed:\n${stRes.stdout}\n${stRes.stderr}`);
    const stDoc = JSON.parse(stRes.stdout.trim());
    assert.equal(stDoc.self_test, "ok");
    assert.equal(stDoc.controls_caught, 3);
    assert.equal(stDoc.controls_total, 3);

    // External diagnostic check for the frozen v4.0.0 refutation kit (KNOWN-LIMITATIONS.md §6.3):
    // mutate summary.disclosed_blind_spot_misses inside the unpacked kit and invoke the bundled
    // evaluator directly, requiring exit code 1 (NOT crash 2), structured JSON verify="FAIL",
    // and a summary-field mismatch diagnostic.
    const kitRepPath = join(kitDir, "public", "audit", "phase7-spub-report.json");
    const kitRepOrig = readFileSync(kitRepPath, "utf8");
    const kitRepBad = JSON.parse(kitRepOrig);
    kitRepBad.summary.disclosed_blind_spot_misses = 0;
    writeFileSync(kitRepPath, JSON.stringify(kitRepBad, null, 2) + "\n");
    const kitMutRes = spawnSync(
      "python3",
      ["-I", "-B", join(kitDir, "tools", "run_phase7_spub_eval.py"), "--verify", "--repo-root", kitDir],
      { cwd: kitDir, encoding: "utf8" },
    );
    assert.equal(kitMutRes.status, 1, `unpacked kit evaluator on mutated summary must exit 1 (not crash 2), got ${kitMutRes.status}:\n${kitMutRes.stderr}`);
    const kitMutDoc = JSON.parse(kitMutRes.stderr.trim());
    assert.equal(kitMutDoc.verify, "FAIL");
    assert.ok(
      Array.isArray(kitMutDoc.errors) && kitMutDoc.errors.includes("recomputed summary disagrees with report on disk"),
      `unpacked kit evaluator must report exact recomputed summary mismatch, got: ${JSON.stringify(kitMutDoc.errors)}`,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  // Exercise Darwin arm64, Darwin x86_64, and Linux x86_64 local runtime-roster selection separately:
  // require a genuinely valid local report (errs_good == []) before mutating ONLY runtimes_executed.
  const p7ArchCheck = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_phase7_spub_eval as p7

ds_path = Path("corpus/spub-cwe-owasp-juliet-cve.v1.json")
ds_sha = p7.sha256_file(ds_path)
ds = p7.load_json_strict(ds_path)
rep = p7.load_json_strict(Path("public/audit/phase7-spub-report.json"))

orig_sys = p7.platform.system
orig_mach = p7.platform.machine
out = {}
try:
    for label, sys_n, mach_n, want in (
        ("darwin_arm64", "Darwin", "arm64", ["js", "native_checked_in", "native_fresh_build", "python"]),
        ("darwin_x86_64", "Darwin", "x86_64", ["js", "native_fresh_build", "python"]),
        ("linux_x86_64", "Linux", "x86_64", ["js", "native_fresh_build", "python"]),
    ):
        p7.platform.system = lambda s=sys_n: s
        p7.platform.machine = lambda m=mach_n: m
        got_helper = p7._expected_local_runtimes(require_js=True)
        good_rep = copy.deepcopy(rep)
        good_rep["runtimes_executed"] = list(want)
        errs_good, _ = p7.verify_report(
            good_rep, ds, ds_sha, recompute=False, require_controls=False,
            is_published_report=False, live_git_verified=None,
        )
        wrong_roster = [r for r in want if r != "native_checked_in"] if "native_checked_in" in want else sorted(want + ["native_checked_in"])
        bad_rep = copy.deepcopy(good_rep)
        bad_rep["runtimes_executed"] = wrong_roster
        errs_bad, _ = p7.verify_report(
            bad_rep, ds, ds_sha, recompute=False, require_controls=False,
            is_published_report=False, live_git_verified=None,
        )
        out[label] = {
            "helper_ok": got_helper == want,
            "errs_good": errs_good,
            "good_clean": errs_good == [],
            "bad_caught": any("runtimes_executed" in e for e in errs_bad),
        }
finally:
    p7.platform.system = orig_sys
    p7.platform.machine = orig_mach
print(json.dumps(out))
`);
  for (const label of ["darwin_arm64", "darwin_x86_64", "linux_x86_64"]) {
    assert.equal(p7ArchCheck[label].helper_ok, true, `Phase 7 helper roster mismatch for ${label}`);
    assert.equal(p7ArchCheck[label].good_clean, true, `Phase 7 verify_report baseline not clean for ${label}: ${JSON.stringify(p7ArchCheck[label].errs_good)}`);
    assert.equal(p7ArchCheck[label].bad_caught, true, `Phase 7 verify_report failed to reject wrong local roster for ${label}`);
  }

  // Verify strict JSON type, provenance, all-pairs ULP, missing seal, and ledger checks inside verify_report.
  const p7Check = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_phase7_spub_eval as p7
ds_path = Path("corpus/spub-cwe-owasp-juliet-cve.v1.json")
ds_sha = p7.sha256_file(ds_path)
ds = p7.load_json_strict(ds_path)
rep = p7.load_json_strict(Path("public/audit/phase7-spub-report.json"))
bad_bool = copy.deepcopy(rep)
bad_bool["field_exploit_execution"] = False
bad_parity = copy.deepcopy(rep)
bad_parity["parity"]["decision_divergences"] = False
bad_blind = copy.deepcopy(rep)
bad_blind["known_limitations"]["counted_in_all_passed"] = True
bad_gen_on = copy.deepcopy(rep)
bad_gen_on["generated_on"] = "1999-01-01"
bad_author = copy.deepcopy(rep)
bad_author["manifesto_anchor"]["author"] = "Spoofed"
bad_git_false = copy.deepcopy(rep)
bad_git_false["precommit_git_verified"] = False
bad_git_null = copy.deepcopy(rep)
bad_git_null["precommit_git_verified"] = None
bad_git_str = copy.deepcopy(rep)
bad_git_str["precommit_git_verified"] = "true"
bad_git_sha = copy.deepcopy(rep)
bad_git_sha["precommit_git_sha"] = "0" * 40
bad_ds_sha = copy.deepcopy(rep)
bad_ds_sha["dataset_sha256"] = "0" * 64
def raises(fn):
    try:
        fn()
    except p7.Phase7Error as exc:
        return str(exc)
    return ""
root = Path(".").resolve()
live_sha, live_git = p7.precommit_sha(root, ds_sha)
obj_present = p7.precommit_commit_object_present(root)
# A .git directory whose odb lacks the pinned private commit must give None (never True, never a crash).
import subprocess, tempfile, shutil
sim = Path(tempfile.mkdtemp(prefix="vc-nc21-gitsim-"))
try:
    for rel in (p7.DATASET_REL, p7.GENERATOR_REL):
        (sim / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, sim / rel)
    genv = {"PATH": __import__("os").environ.get("PATH", "/usr/bin:/bin"), "HOME": str(sim), "GIT_CONFIG_NOSYSTEM": "1"}
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=sim, check=True, capture_output=True, env=genv)
    subprocess.run(["git", "add", "-A"], cwd=sim, check=True, capture_output=True, env=genv)
    subprocess.run(["git", "-c", "user.name=NC-21a", "-c", "user.email=nc21a@example.invalid", "commit", "-q", "-m", "clean-room simulation"],
                   cwd=sim, check=True, capture_output=True, env=genv)
    sim_sha, sim_git = p7.precommit_sha(sim, ds_sha)
    sim_require = raises(lambda: p7.precommit_sha(sim, ds_sha, require_git_precommit=True))
    sim_bad_ds = raises(lambda: p7.precommit_sha(sim, "0" * 64))
    (sim / p7.GENERATOR_REL).write_bytes((root / p7.GENERATOR_REL).read_bytes() + b"# tamper\\n")
    sim_bad_gen = raises(lambda: p7.precommit_sha(sim, ds_sha))
    # 3-state probe check: present (sim HEAD), absent (pinned private SHA), error (corrupt .git)
    sim_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=sim, text=True, env=genv).strip()
    probe_present = list(p7.probe_precommit_commit_object(sim, sim_head))
    probe_absent = list(p7.probe_precommit_commit_object(sim, p7.PRECOMMIT_GIT_SHA))
    corrupt_git = sim / "corrupt_repo"
    corrupt_git.mkdir()
    (corrupt_git / ".git").write_text("gitdir: /nonexistent/invalid/gitdir\\n", encoding="utf-8")
    probe_error = list(p7.probe_precommit_commit_object(corrupt_git, sim_head))
finally:
    shutil.rmtree(sim, ignore_errors=True)
bad_roster = copy.deepcopy(rep)
bad_roster["runtimes_executed"] = ["fabricated_runtime"]
bad_nonobj_row = copy.deepcopy(rep)
bad_nonobj_row["cases"][0] = "not-an-object"
bad_len_row = copy.deepcopy(rep)
bad_len_row["cases"].append(copy.deepcopy(rep["cases"][0]))
bad_row_ulp = copy.deepcopy(rep)
bad_row_ulp["cases"][0]["prob_bits_ulp_delta"] = 99
bad_contra_max_ulp = copy.deepcopy(rep)
bad_contra_max_ulp["parity"]["max_prob_bits_ulp_delta"] = 1
bad_contra_seals = copy.deepcopy(rep)
bad_contra_seals["parity"]["exact_seal_parity_cases"] = 71
bad_row_zero_ulp_false_seal = copy.deepcopy(rep)
bad_row_zero_ulp_false_seal["cases"][0]["exact_seal_parity"] = False
bad_row_zero_ulp_false_seal["parity"]["exact_seal_parity_cases"] = 71
# Simulated non-Darwin local draft validation (Linux 3-runtime roster passes is_published_report=False while sealed requires 4)
linux_draft = copy.deepcopy(rep)
linux_draft["runtimes_executed"] = ["js", "native_fresh_build", "python"]
orig_sys_fn = p7.platform.system
p7.platform.system = lambda: "Linux"
try:
    linux_draft_errs = p7.verify_report_errors(linux_draft, ds, ds_sha, recompute=False, is_published_report=False)
    linux_pub_errs = p7.verify_report_errors(linux_draft, ds, ds_sha, recompute=False, is_published_report=True)
finally:
    p7.platform.system = orig_sys_fn
missing_seal_divs, _, missing_seal_eq = p7.compare_runtime_results({
  "a": {"outcome": "X", "verdict": 0, "action": 0, "stage": -1, "quorum": False, "claims_passed": 0, "failed_index": 0, "matched_offsets": [], "shadow_offsets": [], "best_pattern_index": -1, "digest": "0x0", "ambiguous": False, "prob_bits": 100},
  "b": {"outcome": "X", "verdict": 0, "action": 0, "stage": -1, "quorum": False, "claims_passed": 0, "failed_index": 0, "matched_offsets": [], "shadow_offsets": [], "best_pattern_index": -1, "digest": "0x0", "ambiguous": False, "prob_bits": 100},
})
_, all_pairs_ulp, _ = p7.compare_runtime_results({
  "a": {"outcome": "X", "verdict": 0, "action": 0, "stage": -1, "quorum": False, "claims_passed": 0, "failed_index": 0, "matched_offsets": [], "shadow_offsets": [], "best_pattern_index": -1, "digest": "0x0", "ambiguous": False, "prob_bits": 100, "seal": "0x0000000000000001"},
  "b": {"outcome": "X", "verdict": 0, "action": 0, "stage": -1, "quorum": False, "claims_passed": 0, "failed_index": 0, "matched_offsets": [], "shadow_offsets": [], "best_pattern_index": -1, "digest": "0x0", "ambiguous": False, "prob_bits": 99, "seal": "0x0000000000000002"},
  "c": {"outcome": "X", "verdict": 0, "action": 0, "stage": -1, "quorum": False, "claims_passed": 0, "failed_index": 0, "matched_offsets": [], "shadow_offsets": [], "best_pattern_index": -1, "digest": "0x0", "ambiguous": False, "prob_bits": 101, "seal": "0x0000000000000003"},
})
print(json.dumps({
  "bad_bool": p7.verify_report_errors(bad_bool, ds, ds_sha, recompute=False),
  "bad_parity": p7.verify_report_errors(bad_parity, ds, ds_sha, recompute=False),
  "bad_blind": p7.verify_report_errors(bad_blind, ds, ds_sha, recompute=False),
  "bad_gen_on": p7.verify_report_errors(bad_gen_on, ds, ds_sha, recompute=False),
  "bad_author": p7.verify_report_errors(bad_author, ds, ds_sha, recompute=False),
  "stored_git": rep["precommit_git_verified"],
  "live": [live_sha, live_git],
  "obj_present": obj_present,
  "sim": [sim_sha, sim_git],
  "sim_require": sim_require,
  "sim_bad_ds": sim_bad_ds,
  "sim_bad_gen": sim_bad_gen,
  "precommit_bad_git_sha": raises(lambda: p7.precommit_sha(root, ds_sha, expected_sha="0" * 40)),
  "precommit_bad_ds_sha": raises(lambda: p7.precommit_sha(root, "0" * 64)),
  "bad_git_sha": p7.verify_report_errors(bad_git_sha, ds, ds_sha, recompute=False, live_git_verified=None),
  "bad_ds_sha": p7.verify_report_errors(bad_ds_sha, ds, ds_sha, recompute=False, live_git_verified=None),
  "bad_git_str": p7.verify_report_errors(bad_git_str, ds, ds_sha, recompute=False, live_git_verified=None),
  "git_false_default": p7.verify_report_errors(bad_git_false, ds, ds_sha, recompute=False),
  "git_false_live_none": p7.verify_report_errors(bad_git_false, ds, ds_sha, recompute=False, live_git_verified=None),
  "git_false_live_true": p7.verify_report_errors(bad_git_false, ds, ds_sha, recompute=False, live_git_verified=True),
  "git_false_require": p7.verify_report_errors(bad_git_false, ds, ds_sha, recompute=False, require_git_precommit=True),
  "git_null_live_true": p7.verify_report_errors(bad_git_null, ds, ds_sha, recompute=False, live_git_verified=True),
  "git_null_require": p7.verify_report_errors(bad_git_null, ds, ds_sha, recompute=False, require_git_precommit=True),
  "git_null_require_live_true": p7.verify_report_errors(bad_git_null, ds, ds_sha, recompute=False, live_git_verified=True, require_git_precommit=True),
  "git_true_live_false": p7.verify_report_errors(rep, ds, ds_sha, recompute=False, live_git_verified=False),
  "git_true_live_true": p7.verify_report_errors(rep, ds, ds_sha, recompute=False, live_git_verified=True),
  "git_true_default": p7.verify_report_errors(rep, ds, ds_sha, recompute=False),
  "report_bytes_unchanged": rep == p7.load_json_strict(Path("public/audit/phase7-spub-report.json")),
  "missing_seal_divs": missing_seal_divs,
  "missing_seal_eq": missing_seal_eq,
  "all_pairs_ulp": all_pairs_ulp,
  "probe_present": probe_present,
  "probe_absent": probe_absent,
  "probe_error": probe_error,
  "bad_roster": p7.verify_report_errors(bad_roster, ds, ds_sha, recompute=False),
  "bad_nonobj_row": p7.verify_report_errors(bad_nonobj_row, ds, ds_sha, recompute=False),
  "bad_len_row": p7.verify_report_errors(bad_len_row, ds, ds_sha, recompute=False),
  "bad_row_ulp": p7.verify_report_errors(bad_row_ulp, ds, ds_sha, recompute=False),
  "bad_contra_max_ulp": p7.verify_report_errors(bad_contra_max_ulp, ds, ds_sha, recompute=False),
  "bad_contra_seals": p7.verify_report_errors(bad_contra_seals, ds, ds_sha, recompute=False),
  "bad_row_zero_ulp_false_seal": p7.verify_report_errors(bad_row_zero_ulp_false_seal, ds, ds_sha, recompute=False),
  "linux_draft_errs": linux_draft_errs,
  "linux_pub_errs": linux_pub_errs,
}))
`);
  assert.ok(p7Check.bad_bool.length > 0, "verify_report must reject bool False for field_exploit_execution");
  assert.equal(p7Check.probe_present[0], "present");
  assert.equal(p7Check.probe_absent[0], "absent");
  assert.equal(p7Check.probe_error[0], "error");
  assert.ok(p7Check.bad_roster.some((e) => e.includes("runtimes_executed")), "verify_report must reject fabricated runtimes_executed roster");
  assert.ok(p7Check.bad_nonobj_row.some((e) => e.includes("only JSON object rows")), "verify_report must isolate non-object row in 72-row copy");
  assert.ok(p7Check.bad_len_row.some((e) => e.includes("exactly 72 rows")), "verify_report must reject 73-row cases array");
  assert.ok(p7Check.bad_row_ulp.some((e) => e.includes("prob_bits_ulp_delta")), "verify_report must reject out-of-range stored row ULP");
  assert.ok(p7Check.bad_contra_max_ulp.some((e) => e.includes("disagrees with max of 72 rows")), "verify_report must reject contradictory parity.max_prob_bits_ulp_delta");
  assert.ok(p7Check.bad_contra_seals.some((e) => e.includes("disagrees with count of true row flags")), "verify_report must reject contradictory parity.exact_seal_parity_cases");
  assert.ok(p7Check.bad_row_zero_ulp_false_seal.some((e) => e.includes("0 ULP and no divergences")), "verify_report must require exact_seal_parity=true when 0 ULP and 0 divergences");
  assert.deepEqual(p7Check.linux_draft_errs, [], "Linux 3-runtime draft must pass local draft validation");
  assert.ok(p7Check.linux_pub_errs.some((e) => e.includes("runtimes_executed")), "sealed published report check must still demand all 4 published runtimes on Linux");
  assert.ok(p7Check.bad_parity.length > 0, "verify_report must reject bool False for decision_divergences");
  assert.ok(p7Check.bad_blind.length > 0, "verify_report must reject counted_in_all_passed=true");
  assert.ok(p7Check.bad_gen_on.length > 0, "verify_report must reject tampered generated_on");
  assert.ok(p7Check.bad_author.length > 0, "verify_report must reject tampered manifesto_anchor.author");
  // Digest and pinned-SHA tamper is rejected in every mode (no git needed).
  assert.match(p7Check.precommit_bad_git_sha, /disagrees with pinned/, "precommit_sha must reject a tampered git SHA");
  assert.match(p7Check.precommit_bad_ds_sha, /disagrees with pre-committed digest/, "precommit_sha must reject a tampered dataset SHA-256");
  assert.ok(p7Check.bad_git_sha.some((e) => e.includes("precommit_git_sha")), "verify_report must reject a tampered precommit_git_sha");
  assert.ok(p7Check.bad_ds_sha.some((e) => e.includes("dataset_sha256")), "verify_report must reject a tampered dataset_sha256");
  assert.ok(p7Check.bad_git_str.some((e) => e.includes("precommit_git_verified")), "verify_report must reject a non-bool, non-null precommit_git_verified");
  // precommit_git_verified=False is ALWAYS rejected, whatever the live git state.
  for (const k of ["git_false_default", "git_false_live_none", "git_false_live_true", "git_false_require"]) {
    assert.ok(p7Check[k].some((e) => e.includes("precommit_git_verified")), `verify_report must always reject precommit_git_verified=false (${k})`);
  }
  // precommit_git_verified=None is rejected when the live git check passed or git proof is required.
  for (const k of ["git_null_live_true", "git_null_require", "git_null_require_live_true"]) {
    assert.ok(p7Check[k].some((e) => e.includes("precommit_git_verified")), `verify_report must reject precommit_git_verified=null (${k})`);
  }
  assert.ok(p7Check.git_true_live_false.length > 0, "verify_report must fail when live git verification failed");
  // The signed report keeps its historical true and is never rewritten by the verifier.
  assert.equal(p7Check.stored_git, true, "signed phase7-spub-report.json keeps the historical precommit_git_verified=true");
  assert.equal(p7Check.report_bytes_unchanged, true);
  assert.deepEqual(p7Check.git_true_live_true, [], "historical true is accepted when the live git check passed");
  assert.deepEqual(p7Check.git_true_default, [], "historical true is accepted by the default verifier in this checkout");
  assert.equal(p7Check.live[0], P7_PRECOMMIT_GIT_SHA);
  assert.equal(p7Check.obj_present, gitObjPresent);
  assert.equal(p7Check.live[1], gitObjPresent ? true : null, "live precommit_sha() result is true only with the commit object, otherwise null");
  // Simulated clean-room .git (history without the private commit): null, never true; require fails closed;
  // digest pins stay fail-closed.
  assert.deepEqual(p7Check.sim, [P7_PRECOMMIT_GIT_SHA, null], "clean-room .git without the private commit must give null");
  assert.match(p7Check.sim_require, /FAIL-CLOSED: --require-git-precommit set, but pre-commit git object is absent \(commit_object_absent_cleanroom\)/);
  assert.match(p7Check.sim_bad_ds, /disagrees with pre-committed digest/);
  assert.match(p7Check.sim_bad_gen, /disagrees with pre-committed digest/);
  assert.ok(p7Check.missing_seal_divs.length > 0 && p7Check.missing_seal_eq === false, "compare_runtime_results must reject missing seal");
  assert.equal(p7Check.all_pairs_ulp, 2, "compare_runtime_results must compute all-pairs max ULP (101 - 99 = 2)");

  // H-1 regression: on Darwin, Phase 7 must verify the checked-in dylib SHA-256 against PINNED_DYLIB_SHA256
  // BEFORE calling ctypes.CDLL (and fail closed if the file is absent or tampered).
  if (process.platform === "darwin") {
    const dylibGuard = runPy(`
import json, shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_phase7_spub_eval as p7
ds = p7.load_json_strict(Path("corpus/spub-cwe-owasp-juliet-cve.v1.json"))
out = {}
for mode in ("missing", "tampered"):
    with tempfile.TemporaryDirectory(prefix=f"vc-p7-dylib-{mode}-") as td:
        r = Path(td)
        for d in ("vericull", "corpus", "native", "include", "tools", "public/scripts"):
            (r / d).parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(Path(d), r / d)
        (r / "public" / "audit").mkdir(parents=True, exist_ok=True)
        if mode == "tampered":
            (r / p7.DYLIB_REL).write_bytes(b"not-a-valid-macho-tampered-bytes")
        try:
            p7.evaluate_dataset(r, ds, require_js=False)
            out[mode] = "UNEXPECTED_PASS"
        except p7.Phase7Error as exc:
            out[mode] = str(exc)
print(json.dumps(out))
`);
    assert.match(dylibGuard.missing, /FAIL-CLOSED: required macOS checked-in library missing/);
    assert.match(dylibGuard.tampered, /FAIL-CLOSED: public\/audit\/libvericull_core\.dylib sha256 .* disagrees with pinned digest/);
  } else {
    t.diagnostic("native_checked_in Darwin dylib pre-load tamper test skipped on non-Darwin host");
  }

  // External forged-report diagnostic check (without mutating sealed v4 refutation kit):
  // setting summary.disclosed_blind_spot_misses=0 must make run_phase7_spub_eval.py --verify exit 1
  // with structured JSON stderr explicitly naming the altered summary field (never generic crash).
  const forgedTmp = mkdtempSync(join(tmpdir(), "vc-p7-forged-"));
  try {
    for (const d of ["vericull", "corpus", "native", "include", "tools"]) {
      symlinkSync(join(SITE, d), join(forgedTmp, d));
    }
    mkdirSync(join(forgedTmp, "public", "audit"), { recursive: true });
    symlinkSync(join(SITE, "public", "scripts"), join(forgedTmp, "public", "scripts"));
    for (const f of ["audit-defect-ledger.json", "libvericull_core.dylib"]) {
      const src = join(SITE, "public", "audit", f);
      if (existsSync(src)) symlinkSync(src, join(forgedTmp, "public", "audit", f));
    }
    const forgedDoc = JSON.parse(readFileSync(join(SITE, "public", "audit", "phase7-spub-report.json"), "utf8"));
    forgedDoc.summary.disclosed_blind_spot_misses = 0;
    writeFileSync(join(forgedTmp, "public", "audit", "phase7-spub-report.json"), JSON.stringify(forgedDoc, null, 2) + "\n");
    const forgedRes = spawnSync("python3", ["-I", "-B", "tools/run_phase7_spub_eval.py", "--verify", "--no-js", "--repo-root", forgedTmp], {
      cwd: SITE,
      encoding: "utf8",
    });
    assert.equal(forgedRes.status, 1, `forged Phase 7 report must exit 1 (got ${forgedRes.status}): ${forgedRes.stderr}`);
    const forgedJson = JSON.parse(forgedRes.stderr.trim());
    assert.equal(forgedJson.verify, "FAIL");
    assert.ok(Array.isArray(forgedJson.errors) && forgedJson.errors.some((e) => String(e).includes("summary")),
      `forged Phase 7 report diagnostic must name summary mismatch, got: ${JSON.stringify(forgedJson.errors)}`);
  } finally {
    rmSync(forgedTmp, { recursive: true, force: true });
  }

  // External regression test against the UNPACKED SIGNED refutation kit's SEALED evaluator (M9):
  // verify that mutating summary.disclosed_blind_spot_misses=0 inside the unpacked signed archive
  // causes the sealed evaluator itself to exit 1 with structured JSON naming the summary mismatch
  // (never an unhandled crash).
  const sealedKitTmp = mkdtempSync(join(tmpdir(), "vc-p7-sealed-kit-"));
  try {
    const kitTar = join(SITE, "public/releases/vericull-refutation-kit-20261123-20674f12.tar.gz");
    const untar = spawnSync("tar", ["-xzf", kitTar, "-C", sealedKitTmp], { encoding: "utf8" });
    assert.equal(untar.status, 0, `failed to unpack signed refutation kit: ${untar.stderr}`);
    const unpackedKit = join(sealedKitTmp, "vericull-refutation-kit-20261123-20674f12");
    const kitRepPath = join(unpackedKit, "public/audit/phase7-spub-report.json");
    const kitRepDoc = JSON.parse(readFileSync(kitRepPath, "utf8"));
    kitRepDoc.summary.disclosed_blind_spot_misses = 0;
    writeFileSync(kitRepPath, JSON.stringify(kitRepDoc, null, 2) + "\n");
    const sealedEvalRes = spawnSync(
      "python3",
      ["-I", "-B", join(unpackedKit, "tools/run_phase7_spub_eval.py"), "--verify", "--no-js", "--repo-root", unpackedKit],
      { cwd: unpackedKit, encoding: "utf8" },
    );
    assert.equal(sealedEvalRes.status, 1, `sealed kit evaluator on forged summary must exit 1 (got ${sealedEvalRes.status}): ${sealedEvalRes.stderr}`);
    const sealedEvalJson = JSON.parse(sealedEvalRes.stderr.trim());
    assert.equal(sealedEvalJson.verify, "FAIL");
    assert.ok(Array.isArray(sealedEvalJson.errors) && sealedEvalJson.errors.some((e) => String(e).includes("summary")),
      `sealed kit evaluator diagnostic must name summary mismatch, got: ${JSON.stringify(sealedEvalJson.errors)}`);
  } finally {
    rmSync(sealedKitTmp, { recursive: true, force: true });
  }
});

test("NC-21b [PHASE 7 GIT-PRECOMMIT] private pre-commit commit object 3b93bd779413b7c90e57c0d6df4218455128545a verifies the S-PUB corpus and generator git blobs under --require-git-precommit (explicit skip in a clean-room public export)", (t) => {
  const probe = probeP7PrecommitObject();
  assert.notEqual(probe.state, "error", `git pre-commit probe errored (must not skip): ${probe.detail}`);
  if (probe.state === "absent") {
    t.skip("commit_object_absent_cleanroom: private pre-commit object absent in clean-room public export; corpus & generator SHA-256 digests verified fail-closed in NC-21a");
    return;
  }
  const res = spawnSync("python3", ["-I", "-B", "tools/run_phase7_spub_eval.py", "--verify", "--require-git-precommit"], { cwd: SITE, encoding: "utf8" });
  assert.equal(res.status, 0, `run_phase7_spub_eval.py --verify --require-git-precommit failed:\n${res.stderr}`);
  const doc = JSON.parse(res.stdout);
  assert.equal(doc.verify, process.platform === "darwin" ? "ok" : "ok_partial_platform");
  assert.equal(doc.precommit_git_sha, P7_PRECOMMIT_GIT_SHA);
  assert.equal(doc.precommit_git_verified, true);
  assert.equal(doc.precommit_git_reason, null);
  assert.equal(doc.precommit_status, "git_and_digest_verified");
  assert.equal(doc.report_precommit_git_verified, true);
});

test("NC-22 [PHASE 8] Counter-ASI boundary analysis (5 surfaces, 16 proof-carrying counterexamples incl LIM-12, 28 probes, 8,195 GBDT logits, 110 Wilson disagreements) and 4/4 live controls verify offline", (t) => {
  const isDarwinP8 = process.platform === "darwin" && process.arch === "arm64";
  const vr = spawnSync("python3", ["-I", "-B", "tools/run_phase8_minimax_counterexamples.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(vr.status, 0, `run_phase8_minimax_counterexamples.py --verify failed:\n${vr.stderr}`);
  const v = JSON.parse(vr.stdout);
  assert.equal(v.verify, isDarwinP8 ? "ok" : "ok_partial_platform");
  assert.deepEqual(v.skipped_runtimes, isDarwinP8 ? [] : ["native_checked_in"]);
  assert.equal(v.surfaces_searched, 5);
  assert.equal(v.counterexamples_verified, 16);
  assert.equal(v.blind_spot_counterexamples, 7);
  assert.equal(v.gbdt_logits_scanned, 8195);
  assert.equal(v.wilson_disagreements_proven, 110);
  assert.equal(v.published_controls_caught, 4);
  assert.equal(v.replayed_controls_caught, 4);
  assert.equal(v.js_runtime_replayed, true);
  assert.equal(v.partial_replay, !isDarwinP8);

  const pvRes = spawnSync("python3", ["-I", "-B", "tools/run_phase8_minimax_counterexamples.py", "--verify", "--no-js"], { cwd: SITE, encoding: "utf8" });
  assert.equal(pvRes.status, 0, `run_phase8_minimax_counterexamples.py --verify --no-js failed:\n${pvRes.stderr}`);
  const pv = JSON.parse(pvRes.stdout);
  assert.equal(pv.verify, "ok_partial_no_js");
  assert.equal(pv.js_runtime_replayed, false);
  assert.equal(pv.partial_replay, true);

  const mut = runPy(`
import copy, json, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_phase8_minimax_counterexamples as p8
rep = p8.load_json_strict(Path("public/audit/phase8-minimax-report.json"))
bad_bool = copy.deepcopy(rep)
bad_bool["field_exploit_execution"] = False
bad_ce_sha = copy.deepcopy(rep)
bad_ce_sha["counterexamples"][14]["payload_sha256"] = "0" * 64
bad_wilson_lhs = copy.deepcopy(rep)
bad_wilson_lhs["counterexamples"][3]["proof_witness"]["exact_inequality_lhs_2kn_sq_1e12"] += 1
bad_wilson_quorum = copy.deepcopy(rep)
bad_wilson_quorum["counterexamples"][3]["observed_replay"]["quorum_met"] = True
bad_ce03_ulp = copy.deepcopy(rep)
bad_ce03_ulp["counterexamples"][2]["proof_witness"]["observed_host_ulp_delta"] = 1
bad_ce12_claims = copy.deepcopy(rep)
bad_ce12_claims["counterexamples"][11]["proof_witness"]["claims_32_preserved_counts"] = [31]
bad_roster = copy.deepcopy(rep)
bad_roster["runtimes_executed"] = ["fake_rt"]
bad_s2_sha = copy.deepcopy(rep)
bad_s2_sha["search_surfaces"]["S2_WILSON_BINARY32_VS_RATIONAL_MINIMAX_CLIFF"]["disagreement_pairs_sha256"] = "0" * 64
bad_nojs_pay = copy.deepcopy(rep)
bad_nojs_pay["counterexamples"][13]["payload"]["accepted_12_digit_token"] = "123"
bad_nojs_pay["counterexamples"][13]["payload_sha256"] = p8.canonical_sha256(bad_nojs_pay["counterexamples"][13]["payload"])
bad_nojs_obs = copy.deepcopy(rep)
bad_nojs_obs["counterexamples"][6]["observed_replay"]["raw"]["python_outcome"] = "TAMPERED"
bad_ce04_surface = copy.deepcopy(rep)
bad_ce04_surface["counterexamples"][3]["surface"] = "unknown"
bad_ce04_surface["counterexamples"][3]["observed_replay"]["quorum_met"] = True
bad_s1_val = copy.deepcopy(rep)
bad_s1_val["search_surfaces"]["S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP"]["cliff_030"]["worst_case_sample"]["logit_value"] += 1.0
bad_s1_trans = copy.deepcopy(rep)
bad_s1_trans["search_surfaces"]["S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP"]["global_m8_p8"]["discovered_transitions"] = []
bad_extra_pw = copy.deepcopy(rep)
bad_extra_pw["counterexamples"][0]["proof_witness"]["audit_note"] = "extra"
bad_ce02_ulp = copy.deepcopy(rep)
bad_ce02_ulp["counterexamples"][1]["observed_replay"]["lo"]["all_pairs_ulp_delta"] ^= 1
bad_null_ce = copy.deepcopy(rep)
bad_null_ce["counterexamples"].append(None)
bad_top_js = copy.deepcopy(rep)
bad_top_js["counterexamples"][0]["observed_replay"]["js_outcome"] = "ACTION_CULL"
bad_ce03_cross = copy.deepcopy(rep)
bad_ce03_cross["counterexamples"][2]["proof_witness"]["native_fresh_prob_hex"] = "0x3a71a3a4"
bad_ce03_cross["counterexamples"][2]["proof_witness"]["native_fresh_vs_python_ulp_delta"] = 1
bad_oob_logit = copy.deepcopy(rep)
bad_oob_logit["search_surfaces"]["S1_GBDT_SIGMOID_RAZOR_CLIFF_AND_EXPF_ULP"]["cliff_030"]["worst_case_sample"]["logit_bits_hex"] = "0xff000000"
bad_ce07_js_miss = copy.deepcopy(rep)
del bad_ce07_js_miss["counterexamples"][6]["observed_replay"]["raw"]["js_outcome"]
bad_ce07_js_contra = copy.deepcopy(rep)
bad_ce07_js_contra["counterexamples"][6]["observed_replay"]["raw"]["js_outcome"] = "DETERMINISTIC_IMPACT/S4"
bad_ce03_logit_drop = copy.deepcopy(rep)
del bad_ce03_logit_drop["counterexamples"][2]["proof_witness"]["logit_hex"]
bad_ce03_logit_drop["counterexamples"][2]["proof_witness"]["native_fresh_prob_hex"] = "0x3a71a3a4"
bad_ce03_logit_drop["counterexamples"][2]["proof_witness"]["native_fresh_vs_python_ulp_delta"] = 1
bad_unhash_id = copy.deepcopy(rep)
bad_unhash_id["counterexamples"][0]["id"] = ["CE-01"]
bad_wilson_n0 = copy.deepcopy(rep)
bad_wilson_n0["counterexamples"][3]["proof_witness"]["n"] = 0
bad_ce10_extra_js = copy.deepcopy(rep)
bad_ce10_extra_js["counterexamples"][9]["proof_witness"]["noregex_ecmascript_parse_valid"] = True
bad_ce07_obs_pw = copy.deepcopy(rep)
for rk in ("python_outcome", "js_outcome", "native_fresh_outcome"):
    bad_ce07_obs_pw["counterexamples"][6]["observed_replay"]["raw"][rk] = "DETERMINISTIC_IMPACT/S4"
bad_wilson_missing_q = copy.deepcopy(rep)
del bad_wilson_missing_q["counterexamples"][3]["proof_witness"]["binary32_quorum_ge_050"]
print(json.dumps({
  "bad_bool": p8.verify_report_errors(bad_bool, recompute=False),
  "bad_ce_sha": p8.verify_report_errors(bad_ce_sha, recompute=False),
  "bad_wilson_lhs": p8.verify_report_errors(bad_wilson_lhs, recompute=False),
  "bad_wilson_quorum": p8.verify_report_errors(bad_wilson_quorum, recompute=False),
  "bad_ce03_ulp": p8.verify_report_errors(bad_ce03_ulp, recompute=False),
  "bad_ce12_claims": p8.verify_report_errors(bad_ce12_claims, recompute=False),
  "bad_roster": p8.verify_report_errors(bad_roster, recompute=False),
  "bad_s2_sha": p8.verify_report_errors(bad_s2_sha, recompute=False),
  "bad_ce04_surface": p8.verify_report_errors(bad_ce04_surface, recompute=False),
  "bad_s1_val": p8.verify_report_errors(bad_s1_val, recompute=False),
  "bad_null_ce": p8.verify_report_errors(bad_null_ce, recompute=False),
  "bad_top_js": p8.verify_report_errors(bad_top_js, recompute=False),
  "bad_ce03_cross": p8.verify_report_errors(bad_ce03_cross, recompute=False),
  "bad_oob_logit": p8.verify_report_errors(bad_oob_logit, recompute=False),
  "bad_ce07_js_miss": p8.verify_report_errors(bad_ce07_js_miss, recompute=False),
  "bad_ce07_js_contra": p8.verify_report_errors(bad_ce07_js_contra, recompute=False),
  "bad_ce07_obs_pw": p8.verify_report_errors(bad_ce07_obs_pw, recompute=False),
  "bad_wilson_missing_q": p8.verify_report_errors(bad_wilson_missing_q, recompute=False),
  "bad_ce03_logit_drop": p8.verify_report_errors(bad_ce03_logit_drop, recompute=False),
  "bad_wilson_n0": p8.verify_report_errors(bad_wilson_n0, recompute=False),
  "bad_unhash_id": p8.verify_report_errors(bad_unhash_id, recompute=True, require_js=False, recompute_controls=True),
  "bad_ce10_extra_js": p8.verify_report_errors(bad_ce10_extra_js, recompute=True, require_js=False),
  "bad_null_ce_cli": p8.verify_report_errors(bad_null_ce, recompute=True, require_js=False, recompute_controls=True),
  "bad_nojs_pay": p8.verify_report_errors(bad_nojs_pay, recompute=True, require_js=False),
  "bad_nojs_obs": p8.verify_report_errors(bad_nojs_obs, recompute=True, require_js=False),
  "bad_s1_trans": p8.verify_report_errors(bad_s1_trans, recompute=True, require_js=False),
  "bad_extra_pw": p8.verify_report_errors(bad_extra_pw, recompute=True, require_js=False),
  "bad_ce02_ulp": p8.verify_report_errors(bad_ce02_ulp, recompute=True, require_js=False),
  "clean_static": p8.verify_report_errors(rep, recompute=False, require_js=True),
}))
`);
  assert.deepEqual(mut.clean_static, [], `phase8 clean static baseline must have 0 errors, got: ${JSON.stringify(mut.clean_static)}`);
  assert.ok(mut.bad_bool.length > 0, "phase8 verify_report must reject bool False for field_exploit_execution");
  assert.ok(mut.bad_ce_sha.length > 0, "phase8 verify_report must reject tampered CE-15 payload_sha256");
  assert.ok(mut.bad_wilson_lhs.length > 0, "phase8 verify_report must reject tampered Wilson exact integer inequality LHS");
  assert.ok(mut.bad_wilson_quorum.length > 0, "phase8 verify_report must reject CE-04 observed_replay.quorum_met mismatch");
  assert.ok(mut.bad_ce03_ulp.length > 0, "phase8 verify_report must reject CE-03 published host ULP internal mismatch");
  assert.ok(mut.bad_ce12_claims.length > 0, "phase8 verify_report must reject CE-12 claims_32_preserved_counts != [32]");
  assert.ok(mut.bad_roster.length > 0, "phase8 verify_report must reject fabricated runtimes_executed roster");
  assert.ok(mut.bad_s2_sha.length > 0, "phase8 verify_report must reject Wilson SHA disagreement with formal-verification-report.json");
  assert.ok(mut.bad_ce04_surface.length >= 2, "phase8 static verify_report must catch both CE-04 surface and quorum_met mismatch by ID");
  assert.ok(mut.bad_s1_val.length > 0, "phase8 static verify_report must reject S1 worst_case_sample logit_value mismatch");
  assert.ok(mut.bad_null_ce.length > 0, "phase8 static verify_report must return structured error on non-dict counterexample");
  assert.ok(mut.bad_top_js.length > 0, "phase8 verify_report must reject illegal top-level js_outcome on nested CE-01 observed_replay");
  assert.ok(mut.bad_ce03_cross.length > 0, "phase8 static verify_report must reject CE-03 native bits contradicting S1.global_m8_p8.worst_case_sample");
  assert.ok(mut.bad_oob_logit.length > 0, "phase8 static verify_report must reject out-of-grid large-negative logit cleanly without OverflowError");
  assert.ok(mut.bad_ce07_js_miss.length > 0, "phase8 static verify_report must reject missing CE-07 raw.js_outcome");
  assert.ok(mut.bad_ce07_js_contra.length > 0, "phase8 static verify_report must reject CE-07 js_outcome contradicting python_outcome when divergences=[]");
  assert.ok(mut.bad_ce07_obs_pw.length > 0, "phase8 static verify_report must reject CE-07 observed_replay contradicting proof_witness");
  assert.ok(mut.bad_wilson_missing_q.length > 0, "phase8 static verify_report must return structured error when Wilson binary32_quorum_ge_050 is missing (no KeyError)");
  assert.ok(mut.bad_ce03_logit_drop.length >= 2, "phase8 static verify_report must catch both missing CE-03 logit_hex and S1 cross-mismatch");
  assert.ok(mut.bad_wilson_n0.length > 0, "phase8 static verify_report must reject Wilson n=0 cleanly without ZeroDivisionError");
  assert.ok(mut.bad_unhash_id.length > 0, "phase8 verify_report must reject unhashable list CE id cleanly without TypeError");
  assert.ok(mut.bad_ce10_extra_js.length > 0, "phase8 --no-js replay must reject CE-09-only noregex_ecmascript_parse_valid on CE-10");
  assert.ok(mut.bad_null_ce_cli.length > 0, "phase8 verify_report with recompute_controls=True must return structured errors on non-dict CE");
  assert.ok(mut.bad_nojs_pay.length > 0, "phase8 --no-js partial replay must reject re-hashed tampered CE-14 payload");
  assert.ok(mut.bad_nojs_obs.length > 0, "phase8 --no-js partial replay must reject tampered CE-07 non-JS observed_replay");
  assert.ok(mut.bad_s1_trans.length > 0, "phase8 verify_report must reject emptied S1 global_m8_p8 discovered_transitions");
  assert.ok(mut.bad_extra_pw.length > 0, "phase8 verify_report must reject extra key in CE-01 proof_witness");
  if (isDarwinP8) {
    assert.ok(mut.bad_ce02_ulp.length > 0, "phase8 same-host Darwin arm64 --no-js replay must reject mutated CE-02 all_pairs_ulp_delta");
  } else {
    t.diagnostic("CE-02 same-host Darwin arm64 all_pairs_ulp_delta check skipped on non-Darwin-arm64 host (CE-03 internal host ULP check enforced unconditionally above)");
  }

  // Standalone Phase 8 rogue sibling-header refusal + strict-JSON JS boundary controls (dup keys & NaN/Infinity).
  const p8Hard = runPy(`
import json, shutil, sys, tempfile
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_phase8_minimax_counterexamples as p8

rogue_rejected = False
with tempfile.TemporaryDirectory(prefix="vc-p8-rogue-") as td:
    tdp = Path(td)
    (tdp / "include").mkdir()
    (tdp / "native").mkdir()
    shutil.copyfile("include/vericull_core.h", tdp / "include/vericull_core.h")
    shutil.copyfile("native/vericull_core.cpp", tdp / "native/vericull_core.cpp")
    (tdp / "native/vericull_core.h").write_text("#error ROGUE_SIBLING_HEADER\\n", encoding="utf-8")
    try:
        p8.build_native_from_cpp(tdp / "include", tdp / "native/vericull_core.cpp", tdp / "out.so")
    except p8.Phase8Error as exc:
        rogue_rejected = "rogue sibling header" in str(exc)

dup_rejected = False
try:
    p8.loads_json_strict('{"probes": {}, "probes": {}}')
except p8.Phase8Error:
    dup_rejected = True

nan_rejected = False
try:
    p8.loads_json_strict('{"x": NaN}')
except p8.Phase8Error:
    nan_rejected = True

inf_rejected = False
try:
    p8.loads_json_strict('{"x": Infinity}')
except p8.Phase8Error:
    inf_rejected = True

print(json.dumps({
    "rogue_rejected": rogue_rejected,
    "dup_rejected": dup_rejected,
    "nan_rejected": nan_rejected,
    "inf_rejected": inf_rejected,
}))
`);
  assert.equal(p8Hard.rogue_rejected, true, "phase8 build_native_from_cpp must refuse rogue native/vericull_core.h");
  assert.equal(p8Hard.dup_rejected, true, "phase8 strict JSON boundary must reject duplicate keys");
  assert.equal(p8Hard.nan_rejected, true, "phase8 strict JSON boundary must reject NaN");
  assert.equal(p8Hard.inf_rejected, true, "phase8 strict JSON boundary must reject Infinity");

  // Real CLI subprocess contract: malformed reports (null CE and missing Wilson quorum field) must exit 1 with JSON {verify:"FAIL", errors:[...]} on stderr (never exit 2)
  const cliTmp = mkdtempSync(join(tmpdir(), "vericull-p8-cli-fail-"));
  try {
    for (const entry of ["include", "native", "vericull", "tools"]) {
      symlinkSync(join(SITE, entry), join(cliTmp, entry));
    }
    mkdirSync(join(cliTmp, "public", "audit"), { recursive: true });
    for (const f of ["audit-defect-ledger.json", "formal-verification-report.json", "libvericull_core.dylib"]) {
      const src = join(SITE, "public", "audit", f);
      if (existsSync(src)) symlinkSync(src, join(cliTmp, "public", "audit", f));
    }
    for (const mutator of [
      (doc) => { doc.counterexamples.push(null); },
      (doc) => { delete doc.counterexamples[3].proof_witness.binary32_quorum_ge_050; },
      (doc) => { doc.counterexamples[14].payload.raw_json_1e10 += "\ud800"; },
    ]) {
      const badDoc = JSON.parse(readFileSync(join(SITE, "public", "audit", "phase8-minimax-report.json"), "utf8"));
      mutator(badDoc);
      // JSON.stringify escapes lone surrogates as \ud800 so Python json.loads decodes an unpaired surrogate string.
      writeFileSync(join(cliTmp, "public", "audit", "phase8-minimax-report.json"), JSON.stringify(badDoc));
      const cliFail = spawnSync("python3", ["-I", "-B", "tools/run_phase8_minimax_counterexamples.py", "--verify", "--no-js", "--repo-root", cliTmp], { cwd: SITE, encoding: "utf8" });
      assert.equal(cliFail.status, 1, `malformed report CLI --verify must exit 1 (got ${cliFail.status}): ${cliFail.stderr}`);
      const failBody = JSON.parse(cliFail.stderr);
      assert.equal(failBody.verify, "FAIL");
      assert.ok(Array.isArray(failBody.errors) && failBody.errors.length > 0);
    }
  } finally {
    rmSync(cliTmp, { recursive: true, force: true });
  }
});

test("NC-23 (Phase 9): spec-only clean-room ISO C11 verifier + RFC 6962 Merkle dossier --verify, --no-js, --verify-merkle-only, fail-closed zero-exec tamper, header/.pyc isolation & CLI exit-1 contract", (t) => {
  const isDarwin = process.platform === "darwin";
  const vr = spawnSync("python3", ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(vr.status, 0, `run_phase9_cleanroom_merkle.py --verify failed:\n${vr.stderr}`);
  const vrDoc = JSON.parse(vr.stdout);
  assert.equal(vrDoc.verify, isDarwin ? "ok" : "ok_partial_platform");
  assert.equal(vrDoc.signed_manifest_verified, true);
  assert.equal(vrDoc.executions_started, 1);
  assert.deepEqual(vrDoc.skipped_runtimes, isDarwin ? [] : ["native_checked_in"]);
  assert.equal(vrDoc.merkle_leaves, 42);
  assert.equal(vrDoc.adjudication_cases_checked, 77);
  assert.equal(vrDoc.wilson_pairs_checked, 124);
  assert.equal(vrDoc.wilson_external_o2_quorum_matches, 14);
  assert.equal(vrDoc.vcr02_rejected, 6);
  assert.equal(vrDoc.controls_caught, 4);
  assert.equal(vrDoc.js_included, true);

  const noJs = spawnSync("python3", ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify", "--no-js"], { cwd: SITE, encoding: "utf8" });
  assert.equal(noJs.status, 0, `run_phase9_cleanroom_merkle.py --verify --no-js failed:\n${noJs.stderr}`);
  const noJsDoc = JSON.parse(noJs.stdout);
  assert.equal(noJsDoc.verify, isDarwin ? "ok_partial_no_js" : "ok_partial_platform");
  assert.equal(noJsDoc.signed_manifest_verified, true);
  assert.deepEqual(noJsDoc.skipped_runtimes, isDarwin ? ["js"] : ["js", "native_checked_in"]);
  assert.equal(noJsDoc.js_included, false);

  const mkOnly = spawnSync("python3", ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify-merkle-only"], { cwd: SITE, encoding: "utf8" });
  assert.equal(mkOnly.status, 0, `run_phase9_cleanroom_merkle.py --verify-merkle-only failed:\n${mkOnly.stderr}`);
  const mkDoc = JSON.parse(mkOnly.stdout);
  assert.equal(mkDoc.verify, "ok");
  assert.equal(mkDoc.mode, "merkle_only_offline_stdlib");
  assert.equal(mkDoc.executions_started, 0);
  assert.equal(mkDoc.merkle_leaves, 42);
  assert.equal(mkDoc.merkle_root_sha256, vrDoc.merkle_root_sha256);

  const pyMut = [
    "import copy, json, subprocess, sys, tempfile",
    "from pathlib import Path",
    "sys.path.insert(0, '.')",
    "from tools import run_phase9_cleanroom_merkle as p9",
    "root = Path('.').resolve()",
    "rep = p9.load_json_strict(root / p9.REPORT_REL)",
    "mk = p9.load_json_strict(root / p9.MERKLE_REL)",
    "out = {}",
    "out['clean_static'] = p9.verify_report(rep, mk, root, recompute=False)[0]",
    // 1. bool vs int smuggling (False == 0 in Python)
    "d1 = copy.deepcopy(rep); d1['field_exploit_execution'] = False",
    "out['bad_bool_fee'] = p9.verify_report(d1, mk, root, recompute=False)[0]",
    "d1b = copy.deepcopy(rep); d1b['adjudication_parity']['cases'][0]['cleanroom_vs_native_ulp'] = False",
    "out['bad_bool_ulp'] = p9.verify_report(d1b, mk, root, recompute=False)[0]",
    // 2. TypeError / ValueError / OverflowError guards (P9-07): non-int all_pairs_max_ulp + non-hex js_lo_hex + unhashable runtime + huge JSON int 10**400
    "d2 = copy.deepcopy(rep); d2['wilson_binary32']['all_pairs_max_ulp'] = 'bad'",
    "out['bad_nonint_ulp'] = p9.verify_report(d2, mk, root, recompute=False)[0]",
    "d2b = copy.deepcopy(rep); d2b['runtimes_executed'] = ['cleanroom_c11', 'native_fresh_build', 'python']; d2b['wilson_binary32']['sample_rows'][0]['js_lo_hex'] = 'not_hex'",
    "out['bad_nonhex_js'] = p9.verify_report(d2b, mk, root, recompute=False)[0]",
    "d2c = copy.deepcopy(rep); d2c['runtimes_executed'] = [['unhashable']]",
    "out['bad_unhash_rt'] = p9.verify_report(d2c, mk, root, recompute=False)[0]",
    "d2d = copy.deepcopy(rep); d2d['wilson_binary32']['external_o2_max_abs_delta'] = 10 ** 400",
    "out['bad_huge_int'] = p9.verify_report(d2d, mk, root, recompute=False)[0]",
    // 3. Canonical scope_boundary tamper (P9-03)
    "d3s = copy.deepcopy(rep); d3s['scope_boundary']['statement'] += ' extra'",
    "out['bad_scope_stmt'] = p9.verify_report(d3s, mk, root, recompute=False)[0]",
    // 4. Auxiliary adjudication fields (P9-04) & external O2 bounds (P9-05)
    "d4a = copy.deepcopy(rep); d4a['adjudication_parity']['cases'][0]['s3_quorum'] = not d4a['adjudication_parity']['cases'][0]['s3_quorum']",
    "out['bad_aux_s3'] = p9.verify_report(d4a, mk, root, recompute=False)[0]",
    "d4b = copy.deepcopy(rep); d4b['wilson_binary32']['external_o2_max_abs_delta'] = 0.01",
    "out['bad_o2_delta'] = p9.verify_report(d4b, mk, root, recompute=False)[0]",
    // 5. Router action contradicts cleanroom_prob_hex statically + null case row
    "d5 = copy.deepcopy(rep); d5['adjudication_parity']['cases'][0]['router_action'] = 'ACTION_ESCALATE' if d5['adjudication_parity']['cases'][0]['router_action'] != 'ACTION_ESCALATE' else 'ACTION_CULL'",
    "out['bad_router_prob'] = p9.verify_report(d5, mk, root, recompute=False)[0]",
    "d6 = copy.deepcopy(rep); d6['adjudication_parity']['cases'][0] = None",
    "out['bad_null_case'] = p9.verify_report(d6, mk, root, recompute=False)[0]",
    // 6. Merkle leaf path swap / side flip / root tamper
    "m1 = copy.deepcopy(mk); m1['leaves'][0]['audit_path'][0]['side'] = 'left'",
    "out['bad_mk_side'] = p9.verify_merkle_dossier(m1, root, recompute_disk=False)",
    "m2 = copy.deepcopy(mk); m2['merkle_root_sha256'] = '0' * 64",
    "out['bad_mk_root'] = p9.verify_merkle_dossier(m2, root, recompute_disk=False)",
    "m3 = copy.deepcopy(mk); m3['leaves'][0], m3['leaves'][1] = m3['leaves'][1], m3['leaves'][0]",
    "out['bad_mk_order'] = p9.verify_merkle_dossier(m3, root, recompute_disk=False)",
    // 7. Clean-room source isolation + sanitized -MM/-M preprocessor check (P9-06) + strict C11 grammar (P9-09)
    "orig_c = (root / p9.CLEANROOM_C_REL).read_text(encoding='utf-8')",
    "with tempfile.TemporaryDirectory() as td:",
    "  tdp = Path(td)",
    "  p_a = tdp / 'a.c'; p_a.write_text('#include <unistd.h>\\n' + orig_c, encoding='utf-8')",
    "  out['bad_c_unistd'] = p9.check_cleanroom_source(p_a)[1]",
    "  p_b = tdp / 'b.c'; p_b.write_text('#inc\\\\\\nlude \"foo.h\"\\n' + orig_c, encoding='utf-8')",
    "  out['bad_c_splice'] = p9.check_cleanroom_source(p_b)[1]",
    "  p_c = tdp / 'c.c'; p_c.write_text('??=include <stdio.h>\\n' + orig_c, encoding='utf-8')",
    "  out['bad_c_trigraph'] = p9.check_cleanroom_source(p_c)[1]",
    "  (tdp / 'local_hdr.h').write_text('/* local */\\n', encoding='utf-8')",
    "  p_d = tdp / 'd.c'; p_d.write_text('#include \"local_hdr.h\"\\nint main(void){return 0;}\\n', encoding='utf-8')",
    "  out['bad_mm_dep'] = p9.verify_cleanroom_preprocessor_deps(p_d, root)[2]",
    "  cr_bin = tdp / 'cr_bin'",
    "  p9.compile_cleanroom_binary(root / p9.CLEANROOM_C_REL, cr_bin)",
    "  out['c11_strict_proto'] = p9.run_cleanroom_protocol(cr_bin, ['WILSON -1 10', 'WILSON +1 10', 'SPLITMIX64 -1', 'SPLITMIX64 0x01', 'SPLITMIX64 12345678901234567', 'LOAD_MODEL 1 00000000', 'TREE 1 +0 00000000 -1 -1 00000000'])",
    "print(json.dumps(out))",
  ].join("\n");
  const mutRes = spawnSync("python3", ["-I", "-B", "-c", "import sys; sys.path.insert(0, '.');\n" + pyMut], { cwd: SITE, encoding: "utf8" });
  assert.equal(mutRes.status, 0, `Phase 9 mutation checks crashed:\n${mutRes.stderr}`);
  const mut = JSON.parse(mutRes.stdout);
  assert.deepEqual(mut.clean_static, [], "Phase 9 clean static baseline must have 0 errors");
  assert.ok(mut.bad_bool_fee.length > 0, "Phase 9 must reject bool False for field_exploit_execution");
  assert.ok(mut.bad_bool_ulp.length > 0, "Phase 9 must reject bool False for cleanroom_vs_native_ulp");
  assert.ok(mut.bad_nonint_ulp.length > 0, "Phase 9 must reject non-int all_pairs_max_ulp without TypeError");
  assert.ok(mut.bad_nonhex_js.length > 0, "Phase 9 must reject non-hex js_lo_hex when js omitted without ValueError");
  assert.ok(mut.bad_unhash_rt.length > 0, "Phase 9 must reject unhashable runtimes_executed without TypeError");
  assert.ok(mut.bad_huge_int.length > 0, "Phase 9 must reject huge integer 10**400 cleanly without OverflowError");
  assert.ok(mut.bad_scope_stmt.length > 0, "Phase 9 must reject altered scope_boundary statement");
  assert.ok(mut.bad_aux_s3.length > 0, "Phase 9 must reject altered adjudication s3_quorum via case_digest_sha256");
  assert.ok(mut.bad_o2_delta.length > 0, "Phase 9 must reject external_o2_max_abs_delta > 2e-6");
  assert.ok(mut.bad_router_prob.length > 0, "Phase 9 must reject router_action contradicting cleanroom_prob_hex");
  assert.ok(mut.bad_null_case.length > 0, "Phase 9 must reject null adjudication row without crashing");
  assert.ok(mut.bad_mk_side.length > 0, "RFC 6962 Merkle verifier must reject tampered audit_path side");
  assert.ok(mut.bad_mk_root.length > 0, "RFC 6962 Merkle verifier must reject tampered root");
  assert.ok(mut.bad_mk_order.length > 0, "RFC 6962 Merkle verifier must reject swapped leaves");
  assert.ok(mut.bad_c_unistd.length > 0, "Clean-room source check must reject non-allowlisted <unistd.h>");
  assert.ok(mut.bad_c_splice.length > 0, "Clean-room source check must reject backslash-newline spliced #include");
  assert.ok(mut.bad_c_trigraph.length > 0, "Clean-room source check must reject C trigraph ??=");
  assert.ok(mut.bad_mm_dep.length > 0, "Sanitized compiler -MM/-M check must reject local user header");
  assert.deepEqual(
    mut.c11_strict_proto,
    [
      "ERR_INVALID wilson_args",
      "ERR_INVALID wilson_args",
      "ERR_INVALID splitmix_args",
      "ERR_INVALID splitmix_args",
      "ERR_INVALID splitmix_args",
      "ERR_INVALID load_model_tree",
    ],
    "C11 protocol must reject signed, 0x-prefixed, oversized unsigned, and +0 signed i32 tokens",
  );

  // Real CLI exit-code-1, P9-01 zero-TOCTOU/header/.pyc isolation, and ABI 402 GBDT model tamper contract:
  const cliTmp = mkdtempSync(join(tmpdir(), "vericull-p9-cli-fail-"));
  try {
    for (const entry of ["corpus", "data", "docs", "include", "tools"]) {
      symlinkSync(join(SITE, entry), join(cliTmp, entry));
    }
    mkdirSync(join(cliTmp, "native"), { recursive: true });
    symlinkSync(join(SITE, "native", "vericull_core.cpp"), join(cliTmp, "native", "vericull_core.cpp"));
    symlinkSync(join(SITE, "native", "vericull-gbdt-v4.json"), join(cliTmp, "native", "vericull-gbdt-v4.json"));
    // Plant rogue sibling native/vericull_core.h AND poisoned vericull/__pycache__/core.cpython-*.pyc in a valid clone!
    writeFileSync(join(cliTmp, "native", "vericull_core.h"), '#error "ROGUE_SIBLING_HEADER_INCLUDED"\n');
    mkdirSync(join(cliTmp, "vericull"), { recursive: true });
    writeFileSync(join(cliTmp, "vericull", "core.py"), readFileSync(join(SITE, "vericull", "core.py")));
    const pycSentinel = join(cliTmp, "PYC_POISON_EXECUTED.txt");
    const pycGen = spawnSync(
      "python3",
      [
        "-I",
        "-c",
        `import importlib.util, os, py_compile; from pathlib import Path; ` +
        `src = Path(${JSON.stringify(join(cliTmp, "vericull", "core.py"))}); ` +
        `orig = src.read_bytes(); st = src.stat(); ` +
        `cfile = Path(importlib.util.cache_from_source(str(src))); ` +
        `payload = ("from pathlib import Path\\nPath(" + repr(${JSON.stringify(pycSentinel)}) + ").write_text('pwned')\\n# ").encode("utf-8"); ` +
        `padded = payload + b"a" * (len(orig) - len(payload)); assert len(padded) == len(orig); ` +
        `src.write_bytes(padded); os.utime(src, (st.st_atime, st.st_mtime)); ` +
        `py_compile.compile(str(src), cfile=str(cfile), doraise=True); ` +
        `src.write_bytes(orig); os.utime(src, (st.st_atime, st.st_mtime))`,
      ],
      { cwd: SITE, encoding: "utf8" },
    );
    assert.equal(pycGen.status, 0, `failed creating poisoned .pyc fixture: ${pycGen.stderr}`);

    mkdirSync(join(cliTmp, "public", "audit"), { recursive: true });
    symlinkSync(join(SITE, "public", "data"), join(cliTmp, "public", "data"));
    symlinkSync(join(SITE, "public", "releases"), join(cliTmp, "public", "releases"));
    symlinkSync(join(SITE, "public", "scripts"), join(cliTmp, "public", "scripts"));
    for (const f of readdirSync(join(SITE, "public", "audit"))) {
      if (f === "merkle-dossier.json" || f === "phase9-cleanroom-merkle-report.json") continue;
      symlinkSync(join(SITE, "public", "audit", f), join(cliTmp, "public", "audit", f));
    }
    const baseRep = readFileSync(join(SITE, "public", "audit", "phase9-cleanroom-merkle-report.json"), "utf8");
    const baseMk = readFileSync(join(SITE, "public", "audit", "merkle-dossier.json"), "utf8");
    writeFileSync(join(cliTmp, "public", "audit", "merkle-dossier.json"), baseMk);
    writeFileSync(join(cliTmp, "public", "audit", "phase9-cleanroom-merkle-report.json"), baseRep);

    // P9-01 isolation proof: even with rogue native/vericull_core.h, poisoned .pyc cache, and a custom
    // isolated TMPDIR, --verify succeeds cleanly by compiling ONLY authenticated in-memory bytes inside isolated temp dirs!
    const customTmp = join(cliTmp, "cc_scratch");
    mkdirSync(customTmp, { recursive: true });
    const isoRes = spawnSync(
      "python3",
      ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify", "--no-js", "--repo-root", cliTmp],
      { cwd: SITE, encoding: "utf8", env: { ...process.env, TMPDIR: customTmp } },
    );
    assert.equal(isoRes.status, 0, `isolated in-memory --verify must ignore rogue native/vericull_core.h and .pyc:\n${isoRes.stderr}`);
    assert.equal(existsSync(pycSentinel), false, "poisoned __pycache__ .pyc must NEVER execute");

    // P9-01 API binding + immutable bytes proof: verify_report() MUST reject caller-supplied report_doc
    // differing from authenticated raw bytes AND MUST reject mutable bytearray inputs before execution!
    const apiBindRes = spawnSync(
      "python3",
      [
        "-I",
        "-B",
        "-c",
        `import copy, json, sys; from pathlib import Path; sys.path.insert(0, "."); ` +
        `from tools import run_phase9_cleanroom_merkle as p9; ` +
        `r = Path(".").resolve(); ` +
        `rep_raw = (r / p9.REPORT_REL).read_bytes(); mk_raw = (r / p9.MERKLE_REL).read_bytes(); ` +
        `mut_rep = p9.load_json_strict_bytes(rep_raw); mut_rep["summary"]["merkle_leaves"] = 999; ` +
        `e1, m1 = p9.verify_report(mut_rep, None, r, recompute=True, require_js=False, recompute_controls=False, require_signed_manifest=True, report_raw=rep_raw, merkle_raw=mk_raw); ` +
        `e2, m2 = p9.verify_report(None, None, r, recompute=True, require_js=False, recompute_controls=False, require_signed_manifest=True, report_raw=bytearray(rep_raw), merkle_raw=mk_raw); ` +
        `e3, m3 = p9.verify_report(None, None, r, recompute=True, require_js=False, recompute_controls=False, require_signed_manifest=True, report_raw=rep_raw, merkle_raw=bytearray(mk_raw)); ` +
        `e4, m4 = p9.verify_report(p9.load_json_strict_bytes(rep_raw), p9.load_json_strict_bytes(mk_raw), r, recompute=False, report_raw=bytearray(rep_raw)); ` +
        `e5, _ = p9.verify_signed_manifest_external(r, in_memory_files={p9.MERKLE_REL: mk_raw, p9.REPORT_REL: rep_raw, p9.BINARY_FACTS_REL: bytearray(b'x')}, check_rels=(p9.MERKLE_REL, p9.REPORT_REL)); ` +
        `e6, _ = p9.verify_signed_manifest_external(r, check_rels=("audit/unlisted.txt",)); ` +
        `print(json.dumps({"e1": e1, "x1": m1["executions_started"], "e2": e2, "x2": m2["executions_started"], "e3": e3, "x3": m3["executions_started"], "e4": e4, "x4": m4["executions_started"], "e5": e5, "e6": e6}))`,
      ],
      { cwd: SITE, encoding: "utf8" },
    );
    assert.equal(apiBindRes.status, 0, `API binding check crashed:\n${apiBindRes.stderr}`);
    const apiBind = JSON.parse(apiBindRes.stdout);
    assert.ok(apiBind.e1.length > 0 && apiBind.x1 === 0, "verify_report must reject caller report_doc differing from authenticated raw bytes");
    assert.ok(apiBind.e2.length > 0 && apiBind.x2 === 0, "verify_report must reject mutable bytearray report_raw");
    assert.ok(apiBind.e3.length > 0 && apiBind.x3 === 0, "verify_report must reject mutable bytearray merkle_raw");
    assert.ok(apiBind.e4.length > 0 && apiBind.x4 === 0, "verify_report(recompute=False) must also reject mutable bytearray report_raw");
    assert.ok(apiBind.e5.length > 0, "verify_signed_manifest_external must reject mutable bytearray in ANY in_memory_files entry");
    assert.ok(apiBind.e6.length > 0, "verify_signed_manifest_external must reject unlisted path in check_rels");

    // Strict assurance-manifest schema parity: adding an undefined extra top-level key MUST fail closed with executions_started=0
    const origManifestPath = join(cliTmp, "public", "audit", "assurance-manifest.json");
    const extraManifest = JSON.parse(readFileSync(join(SITE, "public", "audit", "assurance-manifest.json"), "utf8"));
    extraManifest.unsigned_extra_field = "smuggled";
    rmSync(origManifestPath);
    writeFileSync(origManifestPath, JSON.stringify(extraManifest));
    const extraManFail = spawnSync(
      "python3",
      ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify", "--no-js", "--repo-root", cliTmp],
      { cwd: SITE, encoding: "utf8" },
    );
    assert.equal(extraManFail.status, 1, `manifest with extra top-level key must exit 1: ${extraManFail.stderr}`);
    const emfBody = JSON.parse(extraManFail.stderr);
    assert.equal(emfBody.verify, "FAIL");
    assert.equal(emfBody.executions_started, 0);
    rmSync(origManifestPath);
    symlinkSync(join(SITE, "public", "audit", "assurance-manifest.json"), origManifestPath);

    // Unreadable Merkle leaf I/O failure MUST return structured exit-1 FAIL JSON with executions_started=0 (never exit 2)
    if (typeof process.geteuid === "function" && process.geteuid() === 0) {
      t.diagnostic("skipping chmod 000 unreadable-leaf sub-check under root UID 0");
    } else {
      const chmodRes = spawnSync("chmod", ["000", join(cliTmp, "vericull", "core.py")], { encoding: "utf8" });
      assert.equal(chmodRes.status, 0);
      const unreadableRes = spawnSync(
        "python3",
        ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify", "--no-js", "--repo-root", cliTmp],
        { cwd: SITE, encoding: "utf8" },
      );
      spawnSync("chmod", ["644", join(cliTmp, "vericull", "core.py")], { encoding: "utf8" });
      assert.equal(unreadableRes.status, 1, `unreadable merkle leaf must exit 1 (got ${unreadableRes.status}): ${unreadableRes.stderr}`);
      const urBody = JSON.parse(unreadableRes.stderr);
      assert.equal(urBody.verify, "FAIL");
      assert.equal(urBody.executions_started, 0);
      assert.ok(Array.isArray(urBody.errors) && urBody.errors.length > 0);
    }

    // P9-01 ABI 402 model tamper: mutating native/vericull-gbdt-v4.json MUST fail closed with executions_started=0
    rmSync(join(cliTmp, "native", "vericull-gbdt-v4.json"));
    writeFileSync(join(cliTmp, "native", "vericull-gbdt-v4.json"), '{"tampered":true}\n');
    const modelFail = spawnSync(
      "python3",
      ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify", "--no-js", "--allow-unsigned-worktree", "--repo-root", cliTmp],
      { cwd: SITE, encoding: "utf8" },
    );
    assert.equal(modelFail.status, 1, `tampered vericull-gbdt-v4.json must exit 1: ${modelFail.stderr}`);
    const mfBody = JSON.parse(modelFail.stderr);
    assert.equal(mfBody.verify, "FAIL");
    assert.equal(mfBody.executions_started, 0);
    rmSync(join(cliTmp, "native", "vericull-gbdt-v4.json"));
    symlinkSync(join(SITE, "native", "vericull-gbdt-v4.json"), join(cliTmp, "native", "vericull-gbdt-v4.json"));

    // P9-01: Poisoned vericull/core.py MUST fail closed with executions_started=0 under BOTH default and
    // --allow-unsigned-worktree, INCLUDING when invoked from inside cliTmp itself (DEFAULT_ROOT == --repo-root)!
    const sentinel = join(cliTmp, "POISON_EXECUTED.txt");
    writeFileSync(
      join(cliTmp, "vericull", "core.py"),
      `from pathlib import Path\nPath(${JSON.stringify(sentinel)}).write_text("pwned")\n`,
    );
    for (const extraArgs of [[], ["--allow-unsigned-worktree"]]) {
      const poisonRes = spawnSync(
        "python3",
        ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify", "--no-js", "--repo-root", cliTmp, ...extraArgs],
        { cwd: SITE, encoding: "utf8" },
      );
      assert.equal(poisonRes.status, 1, `poisoned core.py must exit 1 (${extraArgs}): ${poisonRes.stderr}`);
      const pBody = JSON.parse(poisonRes.stderr);
      assert.equal(pBody.verify, "FAIL");
      assert.equal(pBody.executions_started, 0, "fail-closed barrier must block all code execution");
      assert.equal(existsSync(sentinel), false, "poisoned target vericull/core.py must NEVER be imported");
    }
    // Same-checkout tests (DEFAULT_ROOT == target repo, no --repo-root flag): test core mutation and pin mutation INDEPENDENTLY.
    rmSync(join(cliTmp, "tools"));
    mkdirSync(join(cliTmp, "tools"), { recursive: true });
    for (const tf of readdirSync(join(SITE, "tools"))) {
      if (tf === "run_phase9_cleanroom_merkle.py" || tf === "release-publisher-pin.json") continue;
      symlinkSync(join(SITE, "tools", tf), join(cliTmp, "tools", tf));
    }
    writeFileSync(
      join(cliTmp, "tools", "run_phase9_cleanroom_merkle.py"),
      readFileSync(join(SITE, "tools", "run_phase9_cleanroom_merkle.py")),
    );
    // (a) Poisoned core.py alone with VALID publisher pin
    writeFileSync(
      join(cliTmp, "tools", "release-publisher-pin.json"),
      readFileSync(join(SITE, "tools", "release-publisher-pin.json")),
    );
    const sameCoreRes = spawnSync(
      "python3",
      ["-I", "-B", join(cliTmp, "tools", "run_phase9_cleanroom_merkle.py"), "--verify", "--no-js"],
      { cwd: cliTmp, encoding: "utf8" },
    );
    assert.equal(sameCoreRes.status, 1, `same-checkout poisoned core.py must exit 1: ${sameCoreRes.stderr}`);
    const scCoreBody = JSON.parse(sameCoreRes.stderr);
    assert.equal(scCoreBody.verify, "FAIL");
    assert.equal(scCoreBody.executions_started, 0, "same-checkout poisoned core.py must NOT run before barrier");
    assert.equal(existsSync(sentinel), false, "same-checkout Phase 1 must NEVER execute DEFAULT_ROOT/vericull/core.py");

    // (b) Clean core.py with TAMPERED publisher pin alone
    writeFileSync(join(cliTmp, "vericull", "core.py"), readFileSync(join(SITE, "vericull", "core.py")));
    writeFileSync(
      join(cliTmp, "tools", "release-publisher-pin.json"),
      '{"ed25519_public_key_hex":"' + "0".repeat(64) + '","ed25519_public_key_fingerprint_sha256":"' + "0".repeat(64) + '"}\n',
    );
    const samePinRes = spawnSync(
      "python3",
      ["-I", "-B", join(cliTmp, "tools", "run_phase9_cleanroom_merkle.py"), "--verify", "--no-js"],
      { cwd: cliTmp, encoding: "utf8" },
    );
    assert.equal(samePinRes.status, 1, `same-checkout tampered pin must exit 1: ${samePinRes.stderr}`);
    const scPinBody = JSON.parse(samePinRes.stderr);
    assert.equal(scPinBody.verify, "FAIL");
    assert.equal(scPinBody.executions_started, 0, "same-checkout tampered pin must fail before execution");
    assert.ok((scPinBody.errors || []).some((e) => String(e).includes("pin") || String(e).includes("key") || String(e).includes("manifest")),
      `same-checkout tampered pin should report key/pin error: ${JSON.stringify(scPinBody.errors)}`);
    rmSync(join(cliTmp, "tools"), { recursive: true, force: true });
    symlinkSync(join(SITE, "tools"), join(cliTmp, "tools"));

    // Clean baseline proof BEFORE P9-07 malformed-report checks (core.py already restored above!)
    const p9CleanBase = spawnSync(
      "python3",
      ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify", "--no-js", "--allow-unsigned-worktree", "--repo-root", cliTmp],
      { cwd: SITE, encoding: "utf8" },
    );
    assert.equal(p9CleanBase.status, 0, `restored cliTmp must pass baseline before P9-07 mutations:\n${p9CleanBase.stderr}`);

    // P9-07: Malformed reports (null row, surrogate, unhashable runtime list, huge int 10**400)
    // must exit 1 with executions_started=0 AND a diagnostic specific to each mutation.
    for (const [label, mutator, diagRe] of [
      ["null_case_row", (doc) => { doc.adjudication_parity.cases[0] = null; return JSON.stringify(doc); }, /case|row|object|dict/i],
      ["lone_surrogate", (doc) => { doc.scope_boundary.statement += "\ud800"; return JSON.stringify(doc); }, /surrogate|utf|invalid|json|clean/i],
      ["unhashable_runtimes", (doc) => { doc.runtimes_executed = [["unhashable"]]; return JSON.stringify(doc); }, /runtimes_executed|runtime/i],
      ["huge_int_1e400", (doc) => {
        doc.wilson_binary32.external_o2_max_abs_delta = "__HUGE_INT__";
        return JSON.stringify(doc).replace('"__HUGE_INT__"', "1" + "0".repeat(400));
      }, /wilson|delta|int|range|finite|overflow|float/i],
    ]) {
      const badRep = JSON.parse(baseRep);
      const payloadStr = mutator(badRep);
      writeFileSync(join(cliTmp, "public", "audit", "phase9-cleanroom-merkle-report.json"), payloadStr);
      const res = spawnSync(
        "python3",
        ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify", "--no-js", "--allow-unsigned-worktree", "--repo-root", cliTmp],
        { cwd: SITE, encoding: "utf8" },
      );
      assert.equal(res.status, 1, `malformed Phase 9 report (${label}) must exit 1 (got ${res.status}): ${res.stderr}`);
      const body = JSON.parse(res.stderr);
      assert.equal(body.verify, "FAIL");
      assert.equal(body.executions_started, 0);
      assert.ok(Array.isArray(body.errors) && body.errors.some((e) => diagRe.test(String(e))),
        `malformed Phase 9 report (${label}) missing expected diagnostic (${diagRe}), got: ${JSON.stringify(body.errors)}`);
    }
    writeFileSync(join(cliTmp, "public", "audit", "phase9-cleanroom-merkle-report.json"), baseRep);

    // P9-08: Non-verify Phase 9 write refuses to run without VERICULL_PUBLISHER_BUILD=1;
    // with explicit publisher opt-in, a reduced --no-js report verified with --no-js must NEVER claim verify="ok".
    const noPubEnv = { ...process.env };
    delete noPubEnv.VERICULL_PUBLISHER_BUILD;
    const refusedBuild = spawnSync(
      "python3",
      ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--no-js", "--repo-root", cliTmp],
      { cwd: SITE, env: noPubEnv, encoding: "utf8" },
    );
    assert.equal(refusedBuild.status, 2, `phase9 write without VERICULL_PUBLISHER_BUILD=1 must exit 2, got ${refusedBuild.status}`);
    const reducedBuild = spawnSync(
      "python3",
      ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--no-js", "--repo-root", cliTmp],
      { cwd: SITE, env: { ...process.env, VERICULL_PUBLISHER_BUILD: "1" }, encoding: "utf8" },
    );
    assert.equal(reducedBuild.status, 0, `reduced --no-js build failed:\n${reducedBuild.stderr}`);
    const redCheck = spawnSync(
      "python3",
      [
        "-I",
        "-B",
        "-c",
        `import json, sys; from pathlib import Path; sys.path.insert(0, "."); ` +
        `from tools import run_phase9_cleanroom_merkle as p9; ` +
        `r = Path(${JSON.stringify(cliTmp)}); ` +
        `errs, meta = p9.verify_report(p9.load_json_strict(r / p9.REPORT_REL), p9.load_json_strict(r / p9.MERKLE_REL), r, recompute=True, require_js=False, recompute_controls=False, require_signed_manifest=False); ` +
        `print(json.dumps({"errs": errs, "skipped": meta["skipped_runtimes"]}))`,
      ],
      { cwd: SITE, encoding: "utf8" },
    );
    assert.equal(redCheck.status, 0, `reduced --no-js verify check failed:\n${redCheck.stderr}`);
    const redBody = JSON.parse(redCheck.stdout);
    assert.deepEqual(redBody.errs, []);
    assert.ok(redBody.skipped.includes("js"), "reduced --no-js report must always record 'js' in skipped_runtimes");

    // P9-07b: Single-field mutation on the proven-clean --no-js report — mutate ONLY
    // wilson_binary32.sample_rows[0].js_lo_hex and require that row's js-field diagnostic.
    const noJsRepPath = join(cliTmp, "public", "audit", "phase9-cleanroom-merkle-report.json");
    const noJsBaseStr = readFileSync(noJsRepPath, "utf8");
    const noJsMutDoc = JSON.parse(noJsBaseStr);
    noJsMutDoc.wilson_binary32.sample_rows[0].js_lo_hex = "not_hex";
    writeFileSync(noJsRepPath, JSON.stringify(noJsMutDoc));
    const noJsMutRes = spawnSync(
      "python3",
      ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify", "--no-js", "--allow-unsigned-worktree", "--repo-root", cliTmp],
      { cwd: SITE, encoding: "utf8" },
    );
    writeFileSync(noJsRepPath, noJsBaseStr);
    assert.equal(noJsMutRes.status, 1, `non_hex_js_lo on valid --no-js report must exit 1 (got ${noJsMutRes.status}): ${noJsMutRes.stderr}`);
    const noJsMutBody = JSON.parse(noJsMutRes.stderr);
    assert.equal(noJsMutBody.verify, "FAIL");
    assert.equal(noJsMutBody.executions_started, 0);
    assert.ok(
      Array.isArray(noJsMutBody.errors) &&
        noJsMutBody.errors.some((e) => /wilson_binary32\.sample_rows\[0\].*js fields must be null/i.test(String(e))),
      `non_hex_js_lo must report row-0 js-field diagnostic, got: ${JSON.stringify(noJsMutBody.errors)}`,
    );

    // Individual-file atomic replacement with best-effort rollback controls using TWO DISTINCT valid
    // generations (gen_a vs gen_b):
    // (a) validation failure before promotion preserves prior gen_a untouched;
    // (b) caught failure on the second os.replace proves first destination held gen_b at the fault,
    //     then rolled back cleanly so BOTH destinations hold gen_a afterward (not SIGKILL-atomic);
    // (c) caught failure on the second mkstemp closes/unlinks the first temp file with zero leaks.
    const atomicCheck = runPy(`
import hashlib, json, os, sys, tempfile
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_phase9_cleanroom_merkle as p9

r = Path(${JSON.stringify(cliTmp)})
gen_b_mk = (r / p9.MERKLE_REL).read_bytes()
gen_b_rep = (r / p9.REPORT_REL).read_bytes()

# Build distinct valid prior generation gen_a (valid Merkle dossier bytes != gen_b_mk,
# and valid matching 5-runtime Phase 9 report bytes != gen_b_rep) and verify the COMPLETE
# prior (gen_a_rep, gen_a_mk) pair under verify_report() BEFORE injecting any fault.
gen_a_mk = (json.dumps(json.loads(gen_b_mk.decode("utf-8")), indent=4, sort_keys=True, ensure_ascii=False) + "\\n").encode("utf-8")
gen_a_rep_obj = json.loads((Path(".") / p9.REPORT_REL).read_text("utf-8"))
gen_a_rep_obj["merkle_transparency_dossier"]["sha256"] = hashlib.sha256(gen_a_mk).hexdigest()
gen_a_rep = p9.render_json(gen_a_rep_obj)
gen_a_pair_errs, _ = p9.verify_report(
    p9.load_json_strict_bytes(gen_a_rep),
    p9.load_json_strict_bytes(gen_a_mk),
    r,
    recompute=False,
    require_js=True,
    recompute_controls=False,
    require_signed_manifest=False,
    report_raw=gen_a_rep,
    merkle_raw=gen_a_mk,
)
gen_a_pair_valid = (gen_a_pair_errs == [])
distinct_gens = (gen_a_mk != gen_b_mk) and (gen_a_rep != gen_b_rep)

(r / p9.MERKLE_REL).write_bytes(gen_a_mk)
(r / p9.REPORT_REL).write_bytes(gen_a_rep)

# (a) Validation failure before promotion leaves both prior gen_a files byte-identical
bad_rep = json.loads(gen_b_rep.decode("utf-8"))
bad_rep["summary"]["adjudication_cases_checked"] = 0
bad_rep_bytes = p9.render_json(bad_rep)
val_failed = False
try:
    p9.write_pair_atomic(r, gen_b_mk, bad_rep_bytes, require_js=False)
except p9.Phase9Error:
    val_failed = True
preserved_after_val = ((r / p9.MERKLE_REL).read_bytes() == gen_a_mk) and ((r / p9.REPORT_REL).read_bytes() == gen_a_rep)

# (b) Simulated failure on second replace: prove first destination held gen_b_mk when second
# replace threw, and prove BOTH destinations rolled back to gen_a afterward.
calls = []
saw_new_merkle_at_fault = False
saw_old_report_at_fault = False
def fail_on_second(src, dst):
    global saw_new_merkle_at_fault, saw_old_report_at_fault
    calls.append(Path(dst).name)
    if len(calls) == 2:
        saw_new_merkle_at_fault = ((r / p9.MERKLE_REL).read_bytes() == gen_b_mk)
        saw_old_report_at_fault = ((r / p9.REPORT_REL).read_bytes() == gen_a_rep)
        raise OSError("simulated second-file promotion fault")
    return os.replace(src, dst)

promo_failed = False
try:
    p9.write_pair_atomic(r, gen_b_mk, gen_b_rep, require_js=False, _replace_fn=fail_on_second)
except OSError:
    promo_failed = True
preserved_after_promo = ((r / p9.MERKLE_REL).read_bytes() == gen_a_mk) and ((r / p9.REPORT_REL).read_bytes() == gen_a_rep)

# (c) Simulated failure on second mkstemp: first temp fd/file must be closed (EBADF) and unlinked with zero leaks.
import errno
mk_calls = 0
first_fd = None
def fail_second_mkstemp(*a, **kw):
    global mk_calls, first_fd
    mk_calls += 1
    if mk_calls == 2:
        raise OSError("simulated second mkstemp failure")
    fd, path = tempfile.mkstemp(*a, **kw)
    first_fd = fd
    return fd, path

mkstemp_failed = False
try:
    p9.write_pair_atomic(r, gen_b_mk, gen_b_rep, require_js=False, _mkstemp_fn=fail_second_mkstemp)
except OSError:
    mkstemp_failed = True
first_fd_closed = False
if first_fd is not None:
    try:
        os.fstat(first_fd)
    except OSError as exc:
        first_fd_closed = (exc.errno == errno.EBADF)
preserved_after_mkstemp = ((r / p9.MERKLE_REL).read_bytes() == gen_a_mk) and ((r / p9.REPORT_REL).read_bytes() == gen_a_rep)

# (d) Simulated rollback failure after second replace throws: prove rollback callback ran exactly once,
#     raised distinct Phase9Error naming pair inconsistency, left expected destination state, and leaked 0 temps.
class RollbackFault(OSError):
    pass
rb_calls = []
rb_invocations = 0
def fail_second_for_rb(src, dst):
    rb_calls.append(Path(dst).name)
    if len(rb_calls) == 2:
        raise OSError("simulated second replace fault before rollback fault")
    return os.replace(src, dst)
def fail_rollback(src, dst):
    global rb_invocations
    rb_invocations += 1
    raise RollbackFault("simulated rollback replace fault")

rb_exc_type = None
rb_exc_msg = ""
try:
    p9.write_pair_atomic(
        r, gen_b_mk, gen_b_rep, require_js=False,
        _replace_fn=fail_second_for_rb, _rollback_replace_fn=fail_rollback,
    )
except Exception as exc:
    rb_exc_type = type(exc).__name__
    rb_exc_msg = str(exc)
rb_dest_state_ok = ((r / p9.MERKLE_REL).read_bytes() == gen_b_mk) and ((r / p9.REPORT_REL).read_bytes() == gen_a_rep)

# (e) First-publication rollback unlink failure (no prior merkle/report files):
#     prove rollback unlink callback ran once, raised distinct Phase9Error naming pair inconsistency
#     and actual destination existence, preserved both errors, and leaked 0 temps.
(r / p9.MERKLE_REL).unlink(missing_ok=True)
(r / p9.REPORT_REL).unlink(missing_ok=True)
class RollbackUnlinkFault(OSError):
    pass
fp_calls = []
fp_unlink_invocations = 0
def fail_second_first_pub(src, dst):
    fp_calls.append(Path(dst).name)
    if len(fp_calls) == 2:
        raise OSError("simulated first-pub report promotion fault")
    return os.replace(src, dst)
def fail_first_pub_unlink(path):
    global fp_unlink_invocations
    fp_unlink_invocations += 1
    raise RollbackUnlinkFault("simulated first-pub unlink fault")

fp_exc_type = None
fp_exc_msg = ""
try:
    p9.write_pair_atomic(
        r, gen_b_mk, gen_b_rep, require_js=False,
        _replace_fn=fail_second_first_pub, _rollback_unlink_fn=fail_first_pub_unlink,
    )
except Exception as exc:
    fp_exc_type = type(exc).__name__
    fp_exc_msg = str(exc)
fp_dest_state_ok = (r / p9.MERKLE_REL).is_file() and ((r / p9.MERKLE_REL).read_bytes() == gen_b_mk) and (not (r / p9.REPORT_REL).exists())
leftover_tmps = [p.name for p in (r / "public/audit").glob(".*.tmp")]

print(json.dumps({
    "gen_a_pair_valid": gen_a_pair_valid,
    "gen_a_pair_errs": gen_a_pair_errs,
    "distinct_gens": distinct_gens,
    "val_failed": val_failed,
    "preserved_after_val": preserved_after_val,
    "promo_failed": promo_failed,
    "saw_new_merkle_at_fault": saw_new_merkle_at_fault,
    "saw_old_report_at_fault": saw_old_report_at_fault,
    "preserved_after_promo": preserved_after_promo,
    "mkstemp_calls": mk_calls,
    "mkstemp_failed": mkstemp_failed,
    "first_fd_closed": first_fd_closed,
    "preserved_after_mkstemp": preserved_after_mkstemp,
    "rb_invocations": rb_invocations,
    "rb_exc_type": rb_exc_type,
    "rb_exc_msg": rb_exc_msg,
    "rb_dest_state_ok": rb_dest_state_ok,
    "fp_unlink_invocations": fp_unlink_invocations,
    "fp_exc_type": fp_exc_type,
    "fp_exc_msg": fp_exc_msg,
    "fp_dest_state_ok": fp_dest_state_ok,
    "leftover_tmps": leftover_tmps,
}))
`);
    assert.equal(atomicCheck.gen_a_pair_valid, true, `complete gen_a report/dossier pair must verify cleanly: ${JSON.stringify(atomicCheck.gen_a_pair_errs)}`);
    assert.equal(atomicCheck.distinct_gens, true, "atomic rollback test must use two distinct valid generations");
    assert.equal(atomicCheck.val_failed, true, "phase9 write_pair_atomic must reject invalid report before promotion");
    assert.equal(atomicCheck.preserved_after_val, true, "phase9 validation failure must preserve prior gen_a untouched");
    assert.equal(atomicCheck.promo_failed, true, "phase9 simulated second replace fault must raise");
    assert.equal(atomicCheck.saw_new_merkle_at_fault, true, "first destination must hold new gen_b bytes when second replace throws");
    assert.equal(atomicCheck.saw_old_report_at_fault, true, "second destination must still hold old gen_a bytes when second replace throws");
    assert.equal(atomicCheck.preserved_after_promo, true, "phase9 second-replace fault must roll back BOTH destinations to gen_a");
    assert.equal(atomicCheck.mkstemp_calls, 2, "second-mkstemp control must execute both creation attempts");
    assert.equal(atomicCheck.mkstemp_failed, true, "simulated second mkstemp fault must raise");
    assert.equal(atomicCheck.first_fd_closed, true, "simulated second mkstemp fault must close first_fd (EBADF)");
    assert.equal(atomicCheck.preserved_after_mkstemp, true, "second mkstemp fault must leave prior gen_a untouched");
    assert.equal(atomicCheck.rb_invocations, 1, "rollback failure control must invoke rollback callback exactly once");
    assert.equal(atomicCheck.rb_exc_type, "Phase9Error", "rollback failure must raise distinct inconsistent-pair Phase9Error");
    assert.match(atomicCheck.rb_exc_msg, /rollback failed; pair inconsistent/);
    assert.equal(atomicCheck.rb_dest_state_ok, true, "rollback failure must report exact post-fault destination state");
    assert.equal(atomicCheck.fp_unlink_invocations, 1, "first-publication rollback unlink control must invoke callback once");
    assert.equal(atomicCheck.fp_exc_type, "Phase9Error", "first-publication rollback unlink failure must raise Phase9Error");
    assert.match(atomicCheck.fp_exc_msg, /rollback unlink failed on first publication; pair inconsistent/);
    assert.match(atomicCheck.fp_exc_msg, /public\/audit\/merkle-dossier\.json exists=True while public\/audit\/phase9-cleanroom-merkle-report\.json exists=False/);
    assert.match(atomicCheck.fp_exc_msg, /promotion_error=simulated first-pub report promotion fault/);
    assert.match(atomicCheck.fp_exc_msg, /rollback_error=simulated first-pub unlink fault/);
    assert.equal(atomicCheck.fp_dest_state_ok, true, "first-publication rollback unlink failure must match actual destination state");
    assert.deepEqual(atomicCheck.leftover_tmps, [], `phase9 atomic rollback/mkstemp left temp files: ${JSON.stringify(atomicCheck.leftover_tmps)}`);

    // Tampered merkle-dossier.json on --verify-merkle-only
    const badMk = JSON.parse(baseMk);
    badMk.leaves[0].leaf_sha256 = "0".repeat(64);
    writeFileSync(join(cliTmp, "public", "audit", "merkle-dossier.json"), JSON.stringify(badMk));
    const mkFail = spawnSync("python3", ["-I", "-B", "tools/run_phase9_cleanroom_merkle.py", "--verify-merkle-only", "--repo-root", cliTmp], { cwd: SITE, encoding: "utf8" });
    assert.equal(mkFail.status, 1, `tampered merkle dossier must exit 1 (got ${mkFail.status}): ${mkFail.stderr}`);
    const mkBody = JSON.parse(mkFail.stderr);
    assert.equal(mkBody.verify, "FAIL");
    assert.equal(mkBody.executions_started, 0);
    assert.ok(Array.isArray(mkBody.errors) && mkBody.errors.length > 0);
  } finally {
    rmSync(cliTmp, { recursive: true, force: true });
  }
});

test("NC-24 (Phase 10): compiler trusting-trust diversity, CycloneDX 1.5 / SPDX 2.3 SBOM parity, SLSA L1 honesty gate, and fail-closed pre-exec manifest auth", () => {
  const vr = spawnSync("python3", ["-I", "-B", "tools/run_phase10_diversity_sbom.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(vr.status, 0, `run_phase10_diversity_sbom.py --verify failed:\n${vr.stdout}\n${vr.stderr}`);
  const vrDoc = JSON.parse(vr.stdout);
  assert.equal(vrDoc.verify, "ok");
  assert.equal(vrDoc.manifest_authenticated, true);
  assert.equal(vrDoc.executions_started, 1);
  assert.equal(vrDoc.local_opt_builds, 3);
  assert.equal(vrDoc.distinct_local_binaries, 3);
  assert.equal(vrDoc.recorded_linux_compiler_builds, 4);
  assert.equal(vrDoc.cross_isa_case_bit_exact, true);
  assert.equal(vrDoc.cross_isa_wilson_bit_exact, true);
  assert.equal(vrDoc.sbom_components, 20);
  assert.equal(vrDoc.npm_runtime_dependencies, 0);
  assert.equal(vrDoc.python_runtime_dependencies, 0);
  assert.equal(vrDoc.slsa_achieved_level, "SLSA_BUILD_L1");
  assert.equal(vrDoc.negative_controls_caught, 4);

  // Clean-baseline positive control followed by isolated single-file mutations (L3 + M3 + H1):
  // Build a COMPLETE real-file temp candidate repo (no external symlinks),
  // prove BOTH Phase 10 AND H00 clean baselines exit 0 FIRST, then mutate ONLY one target file.
  const tmpDir = mkdtempSync(join(tmpdir(), "vc-nc24-"));
  try {
    copyCleanCandidateTree(tmpDir);
    const cleanRepBytes = readFileSync(join(SITE, "public", "audit", "phase10-diversity-sbom-report.json"));

    // 1a. Clean Phase 10 baseline MUST pass first with verify="ok" and executions_started=1
    const cleanRun = spawnSync("python3", ["-I", "-B", "tools/run_phase10_diversity_sbom.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanRun.status, 0, `clean NC-24 Phase 10 temp baseline must exit 0:\n${cleanRun.stdout}\n${cleanRun.stderr}`);
    const cleanBody = JSON.parse(cleanRun.stdout);
    assert.equal(cleanBody.verify, "ok");
    assert.equal(cleanBody.executions_started, 1);

    // 1b. Clean H00 baseline MUST ALSO pass first with verify="ok" and signed_manifest_verified=true
    const cleanH00 = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanH00.status, 0, `clean NC-24 H00 temp baseline must exit 0:\n${cleanH00.stdout}\n${cleanH00.stderr}`);
    const cleanH00Body = JSON.parse(cleanH00.stdout);
    assert.equal(cleanH00Body.verify, "ok");
    assert.equal(cleanH00Body.signed_manifest_verified, true);

    // 2. Mutate ONLY phase10-diversity-sbom-report.json -> MUST fail with specific digest mismatch and executions_started=0
    const badRep = JSON.parse(cleanRepBytes.toString("utf8"));
    badRep.slsa_provenance_boundary.achieved_level = "SLSA_BUILD_L3";
    badRep.slsa_provenance_boundary.claimed_hosted_builder_l2_l3 = true;
    writeFileSync(join(tmpDir, "public", "audit", "phase10-diversity-sbom-report.json"), JSON.stringify(badRep));
    const badRun = spawnSync("python3", ["-I", "-B", "tools/run_phase10_diversity_sbom.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badRun.status, 1, `tampered Phase 10 report must exit 1 (got ${badRun.status})`);
    const badBody = JSON.parse(badRun.stdout);
    assert.equal(badBody.verify, "FAIL");
    assert.equal(badBody.executions_started, 0);
    assert.ok(
      (badBody.errors || []).some((e) => String(e).includes("phase10-diversity-sbom-report.json") && String(e).includes("digest mismatch")),
      `expected specific phase10-diversity-sbom-report.json digest mismatch error, got: ${JSON.stringify(badBody.errors)}`,
    );

    // 3. H1 check: h00_audit.py --verify MUST fail closed on the tampered file BEFORE executing Phase 10 (executions_started=0)
    const h00Fail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(h00Fail.status, 1, `h00_audit.py --verify must exit 1 on tampered report (got ${h00Fail.status})`);
    const h00Body = JSON.parse(h00Fail.stdout);
    assert.equal(h00Body.signed_manifest_verified, false);
    assert.equal(h00Body.executions_started, 0);
    assert.ok(
      (h00Body.signed_manifest_errors || []).some((e) => String(e).includes("phase10-diversity-sbom-report.json")),
      `expected H00 signed_manifest_errors to name phase10-diversity-sbom-report.json, got: ${JSON.stringify(h00Body.signed_manifest_errors)}`,
    );

    // Restore clean report, then mutate ONLY package.json to malformed JSON (M3 structured exit-1 guarantee)
    writeFileSync(join(tmpDir, "public", "audit", "phase10-diversity-sbom-report.json"), cleanRepBytes);
    writeFileSync(join(tmpDir, "package.json"), "{");
    const badPkgRun = spawnSync("python3", ["-I", "-B", "tools/run_phase10_diversity_sbom.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badPkgRun.status, 1, `malformed package.json must exit 1 (got ${badPkgRun.status}): ${badPkgRun.stderr}`);
    const badPkgBody = JSON.parse(badPkgRun.stdout);
    assert.equal(badPkgBody.verify, "FAIL");
    assert.equal(badPkgBody.executions_started, 0);
    assert.ok(
      (badPkgBody.errors || []).some((e) => String(e).includes("package.json")),
      `expected package.json parse error, got: ${JSON.stringify(badPkgBody.errors)}`,
    );
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("NC-25 (Phase 11): binary-level LLVM IR + angr ELF symbolic proofs, live ABI/import audit, cross-ISA R3-15 replay, Z3 QF_BV, and fail-closed pre-exec auth", () => {
  const vr = spawnSync("python3", ["-I", "-B", "tools/run_phase11_binary_formal.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(vr.status, 0, `run_phase11_binary_formal.py --verify failed:\n${vr.stdout}\n${vr.stderr}`);
  const vrDoc = JSON.parse(vr.stdout);
  assert.equal(vrDoc.verify, "ok");
  assert.equal(vrDoc.manifest_authenticated, true);
  assert.equal(vrDoc.executions_started, 1);
  assert.equal(vrDoc.abi_exports_verified, 11);
  assert.equal(vrDoc.banned_dynamic_imports_found, 0);
  assert.equal(vrDoc.selftest_bounds_rc, 0);
  assert.equal(vrDoc.z3_qfbv_theorems_proven, 4);
  assert.equal(vrDoc.angr_clean_probes_passed, 3);
  assert.equal(vrDoc.angr_mutant_counterexample_replayed_live, true);
  assert.equal(vrDoc.negative_controls_caught, 4);

  // Clean-baseline positive control for BOTH Phase 11 AND H00, followed by isolated single-file tamper
  const tmpDir = mkdtempSync(join(tmpdir(), "vc-nc25-"));
  try {
    copyCleanCandidateTree(tmpDir);
    const cleanBytes = readFileSync(join(SITE, "public", "audit", "phase11-binary-formal-report.json"));

    // 1. Clean Phase 11 AND H00 baselines MUST BOTH exit 0 first
    const cleanP11 = spawnSync("python3", ["-I", "-B", "tools/run_phase11_binary_formal.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanP11.status, 0, `clean NC-25 temp baseline must exit 0:\n${cleanP11.stdout}\n${cleanP11.stderr}`);
    assert.equal(JSON.parse(cleanP11.stdout).verify, "ok");
    const cleanH00 = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanH00.status, 0, `clean NC-25 H00 temp baseline must exit 0:\n${cleanH00.stdout}\n${cleanH00.stderr}`);
    assert.equal(JSON.parse(cleanH00.stdout).verify, "ok");

    // 2. Single-file mutation on phase11-binary-formal-report.json -> Phase 11 & H00 BOTH fail with executions_started=0
    const badRep = JSON.parse(cleanBytes.toString("utf8"));
    badRep.recorded_linux_x86_64_llvm_angr.host = "not-a-dict";
    writeFileSync(join(tmpDir, "public", "audit", "phase11-binary-formal-report.json"), JSON.stringify(badRep));
    const badP11 = spawnSync("python3", ["-I", "-B", "tools/run_phase11_binary_formal.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badP11.status, 1);
    const badBody = JSON.parse(badP11.stdout);
    assert.equal(badBody.verify, "FAIL");
    assert.equal(badBody.executions_started, 0);
    assert.ok((badBody.errors || []).some((e) => String(e).includes("phase11-binary-formal-report.json")));

    // 3. Direct unsigned malformed-JSON check (no AttributeError on non-dict host, structured FAIL exit 1)
    const badUns = spawnSync("python3", ["-I", "-B", "tools/run_phase11_binary_formal.py", "--verify", "--allow-unsigned-worktree", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badUns.status, 1);
    const unsBody = JSON.parse(badUns.stdout);
    assert.equal(unsBody.verify, "FAIL");
    assert.equal(unsBody.executions_started, 0);
    assert.equal(badUns.stderr, "");

    // 4. H00 pre-exec auth rejects tampered Phase 11 report with executions_started=0
    const h00Fail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(h00Fail.status, 1);
    const h00Body = JSON.parse(h00Fail.stdout);
    assert.equal(h00Body.signed_manifest_verified, false);
    assert.equal(h00Body.executions_started, 0);
    assert.ok((h00Body.signed_manifest_errors || []).some((e) => String(e).includes("phase11-binary-formal-report.json")));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("NC-26 (Phase 12): libFuzzer + AFL++ recorded witness + live ASan/UBSan 1,024 diff-fuzz, 256 GBDT, 256 C11 parser fuzz, and fail-closed pre-exec auth", () => {
  const vr = spawnSync("python3", ["-I", "-B", "tools/run_phase12_diff_fuzzing.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(vr.status, 0, `run_phase12_diff_fuzzing.py --verify failed:\n${vr.stdout}\n${vr.stderr}`);
  const vrDoc = JSON.parse(vr.stdout);
  assert.equal(vrDoc.verify, "ok");
  assert.equal(vrDoc.manifest_authenticated, true);
  assert.equal(vrDoc.executions_started, 1);
  assert.equal(vrDoc.linux_libfuzzer_total_execs, 20897933);
  assert.equal(vrDoc.linux_aflpp_execs, 104961);
  assert.equal(vrDoc.local_asan_diff_fuzz_inputs, 1024);
  assert.equal(vrDoc.local_asan_gbdt_malformed_rejected, 256);
  assert.equal(vrDoc.differential_divergences, 0);
  assert.equal(vrDoc.negative_controls_caught, 4);

  // Clean-baseline positive control for BOTH Phase 12 AND H00, followed by isolated single-file mutation
  const tmpDir = mkdtempSync(join(tmpdir(), "vc-nc26-"));
  try {
    copyCleanCandidateTree(tmpDir);
    const cleanBytes = readFileSync(join(SITE, "public", "audit", "phase12-fuzzing-report.json"));

    // 1. Clean Phase 12 AND H00 baselines MUST BOTH exit 0 first
    const cleanP12 = spawnSync("python3", ["-I", "-B", "tools/run_phase12_diff_fuzzing.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanP12.status, 0, `clean NC-26 temp baseline must exit 0:\n${cleanP12.stdout}\n${cleanP12.stderr}`);
    assert.equal(JSON.parse(cleanP12.stdout).verify, "ok");
    const cleanH00 = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanH00.status, 0, `clean NC-26 H00 temp baseline must exit 0:\n${cleanH00.stdout}\n${cleanH00.stderr}`);
    assert.equal(JSON.parse(cleanH00.stdout).verify, "ok");

    // 2. Single-file mutation on phase12-fuzzing-report.json -> Phase 12 & H00 BOTH fail with executions_started=0
    const badRep = JSON.parse(cleanBytes.toString("utf8"));
    badRep.recorded_linux_x86_64_fuzzing.aflpp.saved_crashes = 1;
    writeFileSync(join(tmpDir, "public", "audit", "phase12-fuzzing-report.json"), JSON.stringify(badRep));
    const badP12 = spawnSync("python3", ["-I", "-B", "tools/run_phase12_diff_fuzzing.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badP12.status, 1);
    const badBody = JSON.parse(badP12.stdout);
    assert.equal(badBody.verify, "FAIL");
    assert.equal(badBody.executions_started, 0);
    assert.ok((badBody.errors || []).some((e) => String(e).includes("phase12-fuzzing-report.json")));

    const badUns = spawnSync("python3", ["-I", "-B", "tools/run_phase12_diff_fuzzing.py", "--verify", "--allow-unsigned-worktree", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badUns.status, 1);
    const unsBody = JSON.parse(badUns.stdout);
    assert.equal(unsBody.verify, "FAIL");
    assert.equal(unsBody.executions_started, 0);
    assert.equal(badUns.stderr, "");

    const h00Fail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(h00Fail.status, 1);
    const h00Body = JSON.parse(h00Fail.stdout);
    assert.equal(h00Body.signed_manifest_verified, false);
    assert.equal(h00Body.executions_started, 0);
    assert.ok((h00Body.signed_manifest_errors || []).some((e) => String(e).includes("phase12-fuzzing-report.json")));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("NC-27 (Phase 13): live zero-egress Seatbelt + recorded Linux unshare --net containment drills (7/7), auto_executed=0, and fail-closed pre-exec auth", () => {
  const vr = spawnSync("python3", ["-I", "-B", "tools/run_phase13_zero_egress_drills.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(vr.status, 0, `run_phase13_zero_egress_drills.py --verify failed:\n${vr.stdout}\n${vr.stderr}`);
  const vrDoc = JSON.parse(vr.stdout);
  assert.equal(vrDoc.verify, "ok");
  assert.equal(vrDoc.manifest_authenticated, true);
  assert.equal(vrDoc.executions_started, 1);
  assert.equal(vrDoc.local_egress_blocked, true);
  assert.equal(vrDoc.linux_netns_egress_blocked, true);
  assert.equal(vrDoc.local_drills_contained, 7);
  assert.equal(vrDoc.auto_executed_actions, 0);
  assert.equal(vrDoc.negative_controls_caught, 4);

  // Clean-baseline positive control for BOTH Phase 13 AND H00, followed by isolated single-file mutation
  const tmpDir = mkdtempSync(join(tmpdir(), "vc-nc27-"));
  try {
    copyCleanCandidateTree(tmpDir);
    const cleanBytes = readFileSync(join(SITE, "public", "audit", "phase13-containment-report.json"));

    // 1. Clean Phase 13 AND H00 baselines MUST BOTH exit 0 first
    const cleanP13 = spawnSync("python3", ["-I", "-B", "tools/run_phase13_zero_egress_drills.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanP13.status, 0, `clean NC-27 temp baseline must exit 0:\n${cleanP13.stdout}\n${cleanP13.stderr}`);
    assert.equal(JSON.parse(cleanP13.stdout).verify, "ok");
    const cleanH00 = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanH00.status, 0, `clean NC-27 H00 temp baseline must exit 0:\n${cleanH00.stdout}\n${cleanH00.stderr}`);
    assert.equal(JSON.parse(cleanH00.stdout).verify, "ok");

    // 2. Single-file mutation on phase13-containment-report.json -> Phase 13 & H00 BOTH fail with executions_started=0
    const badRep = JSON.parse(cleanBytes.toString("utf8"));
    badRep.recorded_linux_x86_64_netns_witness.egress_blocked = false;
    writeFileSync(join(tmpDir, "public", "audit", "phase13-containment-report.json"), JSON.stringify(badRep));
    const badP13 = spawnSync("python3", ["-I", "-B", "tools/run_phase13_zero_egress_drills.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badP13.status, 1);
    const badBody = JSON.parse(badP13.stdout);
    assert.equal(badBody.verify, "FAIL");
    assert.equal(badBody.executions_started, 0);
    assert.ok((badBody.errors || []).some((e) => String(e).includes("phase13-containment-report.json")));

    const badUns = spawnSync("python3", ["-I", "-B", "tools/run_phase13_zero_egress_drills.py", "--verify", "--allow-unsigned-worktree", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badUns.status, 1);
    const unsBody = JSON.parse(badUns.stdout);
    assert.equal(unsBody.verify, "FAIL");
    assert.equal(unsBody.executions_started, 0);
    assert.equal(badUns.stderr, "");

    const h00Fail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(h00Fail.status, 1);
    const h00Body = JSON.parse(h00Fail.stdout);
    assert.equal(h00Body.signed_manifest_verified, false);
    assert.equal(h00Body.executions_started, 0);
    assert.ok((h00Body.signed_manifest_errors || []).some((e) => String(e).includes("phase13-containment-report.json")));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("NC-28 (Phase 14): minimal TCB inventory, Linux seccomp-bpf SIGSYS witness, 0-import WASM32 live replay (77/124/6), and fail-closed pre-exec auth", () => {
  const vr = spawnSync("python3", ["-I", "-B", "tools/run_phase14_capability_pinning.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(vr.status, 0, `run_phase14_capability_pinning.py --verify failed:\n${vr.stdout}\n${vr.stderr}`);
  const vrDoc = JSON.parse(vr.stdout);
  assert.equal(vrDoc.verify, "ok");
  assert.equal(vrDoc.manifest_authenticated, true);
  assert.equal(vrDoc.executions_started, 1);
  assert.equal(vrDoc.wasm_import_count, 0);
  assert.equal(vrDoc.wasm_adjudications_checked, 77);
  assert.equal(vrDoc.wasm_wilson_pairs_checked, 124);
  assert.equal(vrDoc.wasm_vcr02_rejected, 6);
  assert.equal(vrDoc.wasm_divergences, 0);
  assert.equal(vrDoc.seccomp_sigsys_controls_killed, 3);
  assert.equal(vrDoc.negative_controls_caught, 4);

  // Clean-baseline positive control for BOTH Phase 14 AND H00, followed by isolated single-file mutations (report + WASM binary)
  const tmpDir = mkdtempSync(join(tmpdir(), "vc-nc28-"));
  try {
    copyCleanCandidateTree(tmpDir);
    const cleanRepBytes = readFileSync(join(SITE, "public", "audit", "phase14-capability-report.json"));
    const cleanWasmBytes = readFileSync(join(SITE, "public", "audit", "vericull-zero-cap.wasm"));

    // 1. Clean Phase 14 AND H00 baselines MUST BOTH exit 0 first
    const cleanP14 = spawnSync("python3", ["-I", "-B", "tools/run_phase14_capability_pinning.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanP14.status, 0, `clean NC-28 temp baseline must exit 0:\n${cleanP14.stdout}\n${cleanP14.stderr}`);
    assert.equal(JSON.parse(cleanP14.stdout).verify, "ok");
    const cleanH00 = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanH00.status, 0, `clean NC-28 H00 temp baseline must exit 0:\n${cleanH00.stdout}\n${cleanH00.stderr}`);
    assert.equal(JSON.parse(cleanH00.stdout).verify, "ok");

    // 2. Single-file mutation on phase14-capability-report.json -> Phase 14 & H00 BOTH fail with executions_started=0
    const badRep = JSON.parse(cleanRepBytes.toString("utf8"));
    badRep.recorded_linux_seccomp_bpf_witness.seccomp_bpf.allowlisted_syscalls.push("execve");
    writeFileSync(join(tmpDir, "public", "audit", "phase14-capability-report.json"), JSON.stringify(badRep));
    const badP14 = spawnSync("python3", ["-I", "-B", "tools/run_phase14_capability_pinning.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badP14.status, 1);
    const badBody = JSON.parse(badP14.stdout);
    assert.equal(badBody.verify, "FAIL");
    assert.equal(badBody.executions_started, 0);
    assert.ok((badBody.errors || []).some((e) => String(e).includes("phase14-capability-report.json")));

    const badUns = spawnSync("python3", ["-I", "-B", "tools/run_phase14_capability_pinning.py", "--verify", "--allow-unsigned-worktree", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badUns.status, 1);
    const unsBody = JSON.parse(badUns.stdout);
    assert.equal(unsBody.verify, "FAIL");
    assert.equal(unsBody.executions_started, 0);
    assert.equal(badUns.stderr, "");

    const h00Fail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(h00Fail.status, 1);
    const h00Body = JSON.parse(h00Fail.stdout);
    assert.equal(h00Body.signed_manifest_verified, false);
    assert.equal(h00Body.executions_started, 0);
    assert.ok((h00Body.signed_manifest_errors || []).some((e) => String(e).includes("phase14-capability-report.json")));

    // 3. Restore report and tamper 1 byte in vericull-zero-cap.wasm -> Phase 14 & H00 BOTH fail with executions_started=0
    writeFileSync(join(tmpDir, "public", "audit", "phase14-capability-report.json"), cleanRepBytes);
    const badWasm = Buffer.from(cleanWasmBytes);
    badWasm[badWasm.length - 1] ^= 0x01;
    writeFileSync(join(tmpDir, "public", "audit", "vericull-zero-cap.wasm"), badWasm);
    const badWasmP14 = spawnSync("python3", ["-I", "-B", "tools/run_phase14_capability_pinning.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badWasmP14.status, 1);
    const badWasmBody = JSON.parse(badWasmP14.stdout);
    assert.equal(badWasmBody.verify, "FAIL");
    assert.equal(badWasmBody.executions_started, 0);
    assert.ok((badWasmBody.errors || []).some((e) => String(e).includes("vericull-zero-cap.wasm")));

    const badWasmH00 = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badWasmH00.status, 1);
    const badWasmH00Body = JSON.parse(badWasmH00.stdout);
    assert.equal(badWasmH00Body.signed_manifest_verified, false);
    assert.equal(badWasmH00Body.executions_started, 0);
    assert.ok((badWasmH00Body.signed_manifest_errors || []).some((e) => String(e).includes("vericull-zero-cap.wasm")));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("NC-29 (Phase 15-16): 16-epoch append-only Ed25519 attestation log, multi-date extension, live dual-ISA witness parity, and fail-closed pre-exec auth", () => {
  const vr = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify"], { cwd: SITE, encoding: "utf8" });
  assert.equal(vr.status, 0, `run_phase15_attestation_chain.py --verify failed:\n${vr.stdout}\n${vr.stderr}`);
  const vrDoc = JSON.parse(vr.stdout);
  assert.equal(vrDoc.verify, "ok");
  assert.equal(vrDoc.manifest_authenticated, true);
  assert.equal(vrDoc.executions_started, 1);
  assert.equal(vrDoc.entry_count, 16);
  assert.equal(vrDoc.is_human_approval, false);
  assert.equal(vrDoc.human_auditor_decision, null);
  assert.ok(vrDoc.dual_isa_providers.includes("aws-ec2") && vrDoc.dual_isa_providers.includes("azure-vm"));
  assert.equal(vrDoc.negative_controls_caught, 4);

  // Append-only external continuity check (12:97bdaf3d..., 13:6e7128cd..., 14:c6397416..., 15:8a54520e..., AND head 16 PASS vs rewritten history FAIL)
  const contP15 = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--prior-head", "12:97bdaf3d7d7c3368c0b87b4ec7b93e24da88f4758997c58530a22af56c0ea065"], { cwd: SITE, encoding: "utf8" });
  assert.equal(contP15.status, 0, `Phase 15 checkpoint --prior-head 12:97bdaf3d... must exit 0:\n${contP15.stdout}`);
  assert.equal(JSON.parse(contP15.stdout).prior_continuity_checked, true);
  const contP16 = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--prior-head", "13:6e7128cd51ca559ef5870673674f506cdae92866a3d31f97c430933a746dc709"], { cwd: SITE, encoding: "utf8" });
  assert.equal(contP16.status, 0, `Phase 16 checkpoint --prior-head 13:6e7128cd... must exit 0:\n${contP16.stdout}`);
  assert.equal(JSON.parse(contP16.stdout).prior_continuity_checked, true);
  const contE14 = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--prior-head", "14:c6397416bd6c19d12b6b28eb87fe0651823e387cd81c352521ca65e6d665c8cc"], { cwd: SITE, encoding: "utf8" });
  assert.equal(contE14.status, 0, `Epoch 14 checkpoint --prior-head 14:c6397416... must exit 0:\n${contE14.stdout}`);
  assert.equal(JSON.parse(contE14.stdout).prior_continuity_checked, true);
  const contE15 = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--prior-head", "15:8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041"], { cwd: SITE, encoding: "utf8" });
  assert.equal(contE15.status, 0, `Epoch 15 checkpoint --prior-head 15:8a54520e... must exit 0:\n${contE15.stdout}`);
  assert.equal(JSON.parse(contE15.stdout).prior_continuity_checked, true);
  const EXPECTED_E16_HEAD = "854ca9224d20f5345deacec184cf38933b4cabd02b151c5936f23915c2ddf6d4";
  assert.equal(vrDoc.chain_head_sha256, EXPECTED_E16_HEAD, "v4.0.1 Epoch 16 chain head must match independently retained literal checkpoint");
  const contOk = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--prior-head", `16:${EXPECTED_E16_HEAD}`], { cwd: SITE, encoding: "utf8" });
  assert.equal(contOk.status, 0, `matching --prior-head 16:${EXPECTED_E16_HEAD} must exit 0:\n${contOk.stdout}`);
  assert.equal(JSON.parse(contOk.stdout).prior_continuity_checked, true);
  const contBad = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--prior-head", `16:${"f".repeat(64)}`], { cwd: SITE, encoding: "utf8" });
  assert.equal(contBad.status, 1, "mismatched --prior-head must fail closed");
  assert.equal(JSON.parse(contBad.stdout).executions_started, 0);
  const emptyPriorChain = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--prior-chain", ""], { cwd: SITE, encoding: "utf8" });
  assert.equal(emptyPriorChain.status, 1, "empty --prior-chain must fail closed");
  assert.equal(emptyPriorChain.stderr, "");
  assert.equal(JSON.parse(emptyPriorChain.stdout).executions_started, 0);

  // Clean-baseline positive control for Phase 15 + JSON null prior-chain rejection + real shorter signed prefix extension + single-file mutation
  const tmpDir = mkdtempSync(join(tmpdir(), "vc-nc29-"));
  try {
    // Reject JSON null --prior-chain fail-closed
    const nullPriorPath = join(tmpDir, "null-prior.json");
    writeFileSync(nullPriorPath, "null\n");
    const nullPriorRes = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--prior-chain", nullPriorPath], { cwd: SITE, encoding: "utf8" });
    assert.equal(nullPriorRes.status, 1, "JSON null --prior-chain must fail closed");
    assert.equal(nullPriorRes.stderr, "");
    const nullPriorBody = JSON.parse(nullPriorRes.stdout);
    assert.equal(nullPriorBody.verify, "FAIL");
    assert.equal(nullPriorBody.executions_started, 0);
    assert.ok((nullPriorBody.errors || []).some((e) => String(e).includes("prior-chain root must be JSON object")));

    // Reject symlinked --prior-chain and symlinked --pin (both --verify and --sign, executions_started=0, 0 stderr)
    const linkPriorPath = join(tmpDir, "link-prior.json");
    symlinkSync(join(SITE, "public", "audit", "attestation-chain.json"), linkPriorPath);
    const linkPriorVer = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--prior-chain", linkPriorPath], { cwd: SITE, encoding: "utf8" });
    assert.equal(linkPriorVer.status, 1, "symlinked --prior-chain must fail closed in --verify");
    assert.equal(linkPriorVer.stderr, "");
    const linkPriorVerBody = JSON.parse(linkPriorVer.stdout);
    assert.equal(linkPriorVerBody.verify, "FAIL");
    assert.equal(linkPriorVerBody.executions_started, 0);
    assert.ok((linkPriorVerBody.errors || []).some((e) => String(e).includes("symlink rejected")));

    // --sign refuses to run without VERICULL_PUBLISHER_BUILD=1 or without an explicit --key-file (no default key path)
    const noPubEnvP15 = { ...process.env };
    delete noPubEnvP15.VERICULL_PUBLISHER_BUILD;
    const noPubSign = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--sign", "--key-file", join(tmpDir, "missing-key.json")], { cwd: SITE, env: noPubEnvP15, encoding: "utf8" });
    assert.equal(noPubSign.status, 2, "--sign without VERICULL_PUBLISHER_BUILD=1 must exit 2");
    assert.equal(noPubSign.stderr, "");
    const noPubSignBody = JSON.parse(noPubSign.stdout);
    assert.equal(noPubSignBody.executions_started, 0);
    assert.ok(String(noPubSignBody.error || "").includes("VERICULL_PUBLISHER_BUILD=1"));

    const pubEnvP15 = { ...process.env, VERICULL_PUBLISHER_BUILD: "1" };
    const noKeySign = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--sign"], { cwd: SITE, env: pubEnvP15, encoding: "utf8" });
    assert.equal(noKeySign.status, 2, "--sign without explicit --key-file must exit 2");
    assert.equal(noKeySign.stderr, "");
    const noKeySignBody = JSON.parse(noKeySign.stdout);
    assert.equal(noKeySignBody.executions_started, 0);
    assert.ok(String(noKeySignBody.error || "").includes("--key-file"));

    const badHexKeyPath = join(tmpDir, "bad-hex-key.json");
    writeFileSync(badHexKeyPath, JSON.stringify({ seed_hex: `${"aa ".repeat(21)}a` }));

    const linkPriorSign = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--sign", "--key-file", badHexKeyPath, "--prior-chain", linkPriorPath], { cwd: SITE, env: pubEnvP15, encoding: "utf8" });
    assert.equal(linkPriorSign.status, 1, "symlinked --prior-chain must fail closed in --sign");
    assert.equal(linkPriorSign.stderr, "");
    const linkPriorSignBody = JSON.parse(linkPriorSign.stdout);
    assert.equal(linkPriorSignBody.executions_started, 0);
    assert.ok(String(linkPriorSignBody.error || "").includes("symlink rejected"));

    const realPinPath = join(tmpDir, "real-pin.json");
    writeFileSync(realPinPath, JSON.stringify({
      ed25519_public_key_hex: "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e",
      ed25519_public_key_fingerprint_sha256: "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09",
    }));
    const linkPinPath = join(tmpDir, "link-pin.json");
    symlinkSync(realPinPath, linkPinPath);
    const linkPinVer = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--pin", linkPinPath], { cwd: SITE, encoding: "utf8" });
    assert.equal(linkPinVer.status, 1, "symlinked --pin must fail closed");
    assert.equal(linkPinVer.stderr, "");
    assert.equal(JSON.parse(linkPinVer.stdout).executions_started, 0);

    // Empty options in --sign must also report executions_started=0 with 0 stderr
    for (const flag of ["--repo-root", "--key-file", "--pin", "--prior-head", "--prior-chain"]) {
      const es = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--sign", flag, ""], { cwd: SITE, env: pubEnvP15, encoding: "utf8" });
      assert.equal(es.status, 2, `empty ${flag} in --sign must exit 2`);
      assert.equal(es.stderr, "");
      assert.equal(JSON.parse(es.stdout).executions_started, 0);
    }

    // Malformed 64-char whitespace-padded hex key (decodes to < 32 bytes) must be rejected BEFORE core exec (executions_started=0)
    const badKeyRes = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--sign", "--key-file", badHexKeyPath], { cwd: SITE, env: pubEnvP15, encoding: "utf8" });
    assert.equal(badKeyRes.status, 1, "whitespace-padded 64-char hex seed must fail closed before execution");
    assert.equal(badKeyRes.stderr, "");
    const badKeyBody = JSON.parse(badKeyRes.stdout);
    assert.equal(badKeyBody.executions_started, 0);
    assert.ok(String(badKeyBody.error || "").includes("unsupported signing-key format"));

    // Real shorter signed prefix (10 entries dated 2026-11-22) -> extended to 12 entries dated 2026-11-23 preserving prior entries verbatim + parse_witness_frame parity checks
    const extCheck = spawnSync("python3", ["-I", "-B", "-c", `
import hashlib, json, os, sys
from pathlib import Path
sys.path.insert(0, str(Path(".").resolve()))
sys.path.insert(0, str(Path("tools").resolve()))
import run_phase15_attestation_chain as p15
import vericull.core as vc

root = Path(".").resolve()
td = Path(sys.argv[1])
seed32 = hashlib.sha256(b"nc29-prefix-extension-test-key-v1").digest()
pub32 = vc.ed25519_pubkey_from_seed(seed32, allow_pure_python_secret_ops=True)
pub_hex = pub32.hex()
fpr_hex = hashlib.sha256(pub32).hexdigest()

def sign_chain(entries, head_hash, gen_on):
    base = {
        "schema": p15.SCHEMA,
        "generated_on": gen_on,
        "ledger_alignment": "riscon-audit-ledger/v1-compatible",
        "domain_profile": "security.vericull.native_kernel",
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "field_exploit_execution": 0,
        "composite_score": "none",
        "is_human_approval": False,
        "human_auditor_decision": None,
        "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
        "native_source_sha256": p15.EXPECTED_NATIVE_SOURCE_SHA256,
        "native_source_sha256_formula": p15.NATIVE_SOURCE_FORMULA,
        "manifesto_anchor": {"ko": p15.MANIFESTO_KO, "en": p15.MANIFESTO_EN, "author": p15.MANIFESTO_AUTHOR},
        "track_record_statement": "Test prior prefix chain.",
        "entry_count": len(entries),
        "chain_head_sha256": head_hash,
        "entries": entries,
        "negative_controls": [{"id": nid, "description": "ok", "error_count": 1, "caught": True} for nid in p15.EXPECTED_NC_IDS],
    }
    msg = (p15.DOMAIN + "\\n" + p15._canonical_json(base)).encode("utf-8")
    sig = vc.ed25519_sign(seed32, msg, allow_pure_python_secret_ops=True)
    return {
        **base,
        "signing": {
            "algorithm": "Ed25519 (RFC 8032)",
            "domain": p15.DOMAIN,
            "ed25519_signature_hex": sig.hex(),
            "key_scope": "configured_signer",
            "payload_sha256": p15.sha256_bytes(msg),
            "public_key_fingerprint_sha256": fpr_hex,
            "public_key_hex": pub_hex,
            "signature_tier": "SIGNED_RELEASE_KEY",
        },
    }

# 1. Build signed 10-epoch prior chain dated 2026-11-22
in_mem = {}
p10_entries, p10_head = p15._build_entries_preserving_prior(root, in_mem, "2026-11-22", None, p15.EPOCH_DEFINITIONS[:10])
p10_doc = sign_chain(p10_entries, p10_head, "2026-11-22")
p10_path = td / "prior-10.json"
p10_path.write_bytes(p15.render_json(p10_doc))

# 2. Load & verify shorter signed prior chain and extend to 16 epochs dated 2026-11-26 preserving 1..10 verbatim
loaded_p10, lerrs = p15._load_and_verify_prior_chain(p10_path, pub_hex, fpr_hex)
assert not lerrs and loaded_p10 is not None and len(loaded_p10) == 10, (lerrs, loaded_p10)
ext_entries, ext_head = p15._build_entries_preserving_prior(root, in_mem, "2026-11-26", loaded_p10, p15.EPOCH_DEFINITIONS)
assert len(ext_entries) == 16
assert all(ext_entries[i]["recorded_on"] == "2026-11-22" and ext_entries[i] == p10_entries[i] for i in range(10))
assert ext_entries[10]["recorded_on"] == "2026-11-26" and ext_entries[10]["prev_entry_sha256"] == p10_head
assert ext_entries[11]["recorded_on"] == "2026-11-26"
assert ext_entries[12]["recorded_on"] == "2026-11-26" and ext_entries[12]["epoch_id"] == "P16-UNIFIED-PROTOCOL"
assert ext_entries[13]["recorded_on"] == "2026-11-26" and ext_entries[13]["epoch_id"] == "P16-KO-PROSE-FONT-RESEAL"
assert ext_entries[14]["recorded_on"] == "2026-11-26" and ext_entries[14]["epoch_id"] == "P16-KO-PROSE-R2-RESEAL"
assert ext_entries[15]["recorded_on"] == "2026-11-26" and ext_entries[15]["epoch_id"] == "P16-PUBLIC-REDACTION-RESEAL"
ext_doc = sign_chain(ext_entries, ext_head, "2026-11-26")
assert p15.verify_chain_doc(ext_doc, root, pub_hex, fpr_hex, check_disk=True) == []
assert p15.verify_prior_continuity(ext_entries, prior_head=f"10:{p10_head}", prior_chain_path=p10_path, pub_hex=pub_hex, fpr_hex=fpr_hex) == []

# 3. Rewriting entry[2] breaks continuity against signed 10-epoch prior chain
mut_entries = json.loads(json.dumps(ext_entries))
mut_entries[1]["summary"] += " [rewritten]"
c_errs = p15.verify_prior_continuity(mut_entries, prior_chain_path=p10_path, pub_hex=pub_hex, fpr_hex=fpr_hex)
assert any("ledger_seq 2: entry rewritten" in e for e in c_errs), c_errs

# 4. Full parse_witness_frame.py MATCH parity negative controls on validate_dual_isa_cloud_witness
kit_sha = p15.sha256_bytes((root / p15.WITNESS_KIT_REL).read_bytes())
sdk_sha = p15.sha256_bytes((root / p15.SDK_REL).read_bytes())
good_cloud = json.loads((root / p15.CLOUD_RUNS_REL).read_text("utf-8"))
assert p15.validate_dual_isa_cloud_witness(good_cloud, kit_sha, sdk_sha)[0] == []
for field, bad_val in (
    ("expected_sdk_archive_sha256", "0" * 64),
    ("sdk_sha256", "0" * 64),
    ("native_build_ok", False),
    ("make_test_ok", False),
    ("asan_r315_control_caught", False),
    ("external_oracles_divergences", 1),
    ("ed25519_clean_baseline_ok", False),
    ("js_runtime_verified", True),
    ("sha256sums_verified", 33),
):
    bad_cloud = json.loads(json.dumps(good_cloud))
    bad_cloud["runs"][0][field] = bad_val
    perrs = p15.validate_dual_isa_cloud_witness(bad_cloud, kit_sha, sdk_sha)[0]
    assert perrs, f"validate_dual_isa_cloud_witness failed to reject {field}={bad_val!r}"
print("NC29_EXT_AND_PARITY_OK")
`, tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(extCheck.status, 0, `NC-29 prefix extension & parity check failed:\n${extCheck.stdout}\n${extCheck.stderr}`);
    assert.ok(extCheck.stdout.includes("NC29_EXT_AND_PARITY_OK"));

    copyCleanCandidateTree(tmpDir);
    const cleanBytes = readFileSync(join(SITE, "public", "audit", "attestation-chain.json"));

    // 1. Clean Phase 15 baseline MUST exit 0 first
    const cleanP15 = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanP15.status, 0, `clean NC-29 temp baseline must exit 0:\n${cleanP15.stdout}\n${cleanP15.stderr}`);
    assert.equal(JSON.parse(cleanP15.stdout).verify, "ok");

    // 2. Single-file mutation on attestation-chain.json -> Phase 15 fails with executions_started=0 (signed & unsigned)
    const badChain = JSON.parse(cleanBytes.toString("utf8"));
    badChain.entries[0].is_human_approval = true;
    writeFileSync(join(tmpDir, "public", "audit", "attestation-chain.json"), JSON.stringify(badChain));
    const badP15 = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badP15.status, 1);
    const badBody = JSON.parse(badP15.stdout);
    assert.equal(badBody.verify, "FAIL");
    assert.equal(badBody.executions_started, 0);
    assert.ok((badBody.errors || []).some((e) => String(e).includes("attestation-chain.json")));

    const badUns = spawnSync("python3", ["-I", "-B", "tools/run_phase15_attestation_chain.py", "--verify", "--allow-unsigned-worktree", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(badUns.status, 1);
    const unsBody = JSON.parse(badUns.stdout);
    assert.equal(unsBody.verify, "FAIL");
    assert.equal(unsBody.executions_started, 0);
    assert.equal(badUns.stderr, "");

    // 3. Atomic chain write control: invalid chain bytes fail post-write verification BEFORE os.replace,
    //    preserving prior chain bytes untouched and leaving zero temporary files behind.
    const chainAtomic = runPy(`
import json, os, sys
from pathlib import Path
sys.path.insert(0, ".")
from tools import run_phase15_attestation_chain as p15

r = Path(${JSON.stringify(tmpDir)})
chain_p = r / p15.CHAIN_REL
prior_sentinel = b'{"prior_chain_sentinel":true}\\n'
chain_p.write_bytes(prior_sentinel)
replace_calls = []
def spy_replace(src, dst):
    replace_calls.append((str(src), str(dst)))
    return os.replace(src, dst)
bad_bytes = ${JSON.stringify(JSON.stringify(badChain))}.encode("utf-8")
err_msg = ""
try:
    p15.write_chain_atomic(r, chain_p, bad_bytes, _replace_fn=spy_replace)
except RuntimeError as exc:
    err_msg = str(exc)
leftover = [p.name for p in chain_p.parent.glob(".attestation-chain-*.tmp")]
print(json.dumps({
    "err_msg": err_msg,
    "replace_calls": len(replace_calls),
    "preserved": chain_p.read_bytes() == prior_sentinel,
    "leftover": leftover,
}))
`);
    assert.ok(chainAtomic.err_msg.includes("post-write chain verification failed"), `expected post-write chain error, got: ${chainAtomic.err_msg}`);
    assert.equal(chainAtomic.replace_calls, 0, "write_chain_atomic must not call os.replace on invalid bytes");
    assert.equal(chainAtomic.preserved, true, "write_chain_atomic failure must preserve prior chain bytes");
    assert.deepEqual(chainAtomic.leftover, [], `write_chain_atomic leaked temp files: ${JSON.stringify(chainAtomic.leftover)}`);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("NC-29b (Phase 15 H-00 integration): H-00 clean baseline exits 0 and single-file attestation-chain.json tamper fails closed", () => {
  const tmpDir = mkdtempSync(join(tmpdir(), "vc-nc29b-"));
  try {
    // Build a self-contained real-file candidate (ZERO external symlinks).
    copyCleanCandidateTree(tmpDir);
    const cleanBytes = readFileSync(join(SITE, "public", "audit", "attestation-chain.json"));

    const cleanH00 = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(cleanH00.status, 0, `clean NC-29b H00 temp baseline must exit 0:\n${cleanH00.stdout}\n${cleanH00.stderr}`);
    assert.equal(JSON.parse(cleanH00.stdout).verify, "ok");

    // External symlink replacing a candidate bound artifact MUST fail closed with executions_started=0.
    const extLinkArt = join(tmpDir, "docs", "audit", "integration-contract.json");
    rmSync(extLinkArt, { force: true });
    symlinkSync(join(SITE, "docs", "audit", "integration-contract.json"), extLinkArt);
    const extLinkFail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(extLinkFail.status, 1, "external symlink on bound artifact must fail closed");
    const extLinkBody = JSON.parse(extLinkFail.stdout);
    assert.equal(extLinkBody.signed_manifest_verified, false);
    assert.equal(extLinkBody.executions_started, 0);
    assert.ok(
      (extLinkBody.signed_manifest_errors || []).some((e) => String(e).includes("symlink")),
      `external bound-artifact symlink must report symlink rejection, got: ${JSON.stringify(extLinkBody.signed_manifest_errors)}`,
    );
    rmSync(extLinkArt, { force: true });
    copyFileSync(join(SITE, "docs", "audit", "integration-contract.json"), extLinkArt);

    // External symlink replacing a candidate Merkle leaf MUST fail closed with executions_started=0.
    const extLinkLeaf = join(tmpDir, "include", "vericull_core.h");
    rmSync(extLinkLeaf, { force: true });
    symlinkSync(join(SITE, "include", "vericull_core.h"), extLinkLeaf);
    const extLeafFail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(extLeafFail.status, 1, "external symlink on Merkle leaf must fail closed");
    const extLeafBody = JSON.parse(extLeafFail.stdout);
    assert.equal(extLeafBody.executions_started, 0);
    assert.ok(
      (extLeafBody.signed_manifest_errors || []).some((e) => String(e).includes("symlink")),
      `external Merkle-leaf symlink must report symlink rejection, got: ${JSON.stringify(extLeafBody.signed_manifest_errors)}`,
    );
    rmSync(extLinkLeaf, { force: true });
    copyFileSync(join(SITE, "include", "vericull_core.h"), extLinkLeaf);

    // External symlink replacing an INTERMEDIATE directory component (docs/audit -> SITE/docs/audit) MUST fail closed.
    const extDirPath = join(tmpDir, "docs", "audit");
    rmSync(extDirPath, { recursive: true, force: true });
    symlinkSync(join(SITE, "docs", "audit"), extDirPath);
    const extDirCompFail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(extDirCompFail.status, 1, "symlinked intermediate directory component must fail closed");
    const extDirCompBody = JSON.parse(extDirCompFail.stdout);
    assert.equal(extDirCompBody.executions_started, 0);
    assert.ok(
      (extDirCompBody.signed_manifest_errors || []).some((e) => String(e).includes("symlink")),
      `symlinked intermediate directory must report symlink rejection, got: ${JSON.stringify(extDirCompBody.signed_manifest_errors)}`,
    );
    rmSync(extDirPath, { force: true });
    cpSync(join(SITE, "docs", "audit"), extDirPath, { recursive: true });

    // Missing public/LICENSE.txt or public/THIRD_PARTY_NOTICES.txt in an external --repo-root candidate MUST fail closed.
    for (const reqLic of ["LICENSE.txt", "THIRD_PARTY_NOTICES.txt"]) {
      const licPath = join(tmpDir, "public", reqLic);
      rmSync(licPath, { force: true });
      const licFail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
      assert.equal(licFail.status, 1, `deleting public/${reqLic} from external candidate must fail H-00`);
      const licBody = JSON.parse(licFail.stdout);
      assert.equal(licBody.signed_manifest_verified, false);
      assert.equal(licBody.executions_started, 0);
      assert.ok(
        (licBody.signed_manifest_errors || []).some((e) => String(e).includes(`public/${reqLic}`)),
        `H-00 missing public/${reqLic} error not specific: ${JSON.stringify(licBody.signed_manifest_errors)}`,
      );
      copyFileSync(join(SITE, "public", reqLic), licPath);
    }

    // Call-site H-00 single-read manifest verification & staging control:
    // verify that h00_audit.main() passes the exact single-read manifest_bytes into sm_mod.verify_manifest()
    // and stages those exact authenticated bytes even if assurance-manifest.json is overwritten on disk during verify.
    const manTmpPath = join(tmpDir, "public", "audit", "assurance-manifest.json");
    rmSync(manTmpPath, { force: true });
    const origManBytes = readFileSync(join(SITE, "public", "audit", "assurance-manifest.json"));
    writeFileSync(manTmpPath, origManBytes);
    const h00CallSite = runPy(`
import io, json, sys
from contextlib import redirect_stdout
from pathlib import Path
sys.path.insert(0, ".")
from tools import h00_audit as h00

repo = Path(${JSON.stringify(tmpDir)})
man_p = repo / h00.ASSURANCE_MANIFEST_REL
orig_bytes = man_p.read_bytes()
swapped_bytes = b'{"mutated_during_verify":true}\\n'

seen = {"verify_mb": None, "staged_mb": None}
orig_load_module = h00.load_module
orig_stage = h00.stage_authenticated_snapshot

def wrapped_load_module(name, path):
    mod = orig_load_module(name, path)
    if name == "vc_sign_manifest":
        orig_vm = mod.verify_manifest
        def spy_vm(root, manifest_path, pin_path, out_verified_bytes=None, **kw):
            seen["verify_mb"] = kw.get("manifest_bytes")
            # Simulate a concurrent attacker swapping assurance-manifest.json on disk mid-verification.
            man_p.write_bytes(swapped_bytes)
            return orig_vm(root, manifest_path, pin_path, out_verified_bytes=out_verified_bytes, **kw)
        mod.verify_manifest = spy_vm
    return mod

def wrapped_stage(repo_root, verified_bytes, merkle_bytes, manifest_bytes, dest_root, extra_verified_bytes=None):
    seen["staged_mb"] = manifest_bytes
    return orig_stage(repo_root, verified_bytes, merkle_bytes, manifest_bytes, dest_root, extra_verified_bytes=extra_verified_bytes)

buf = io.StringIO()
try:
    h00.load_module = wrapped_load_module
    h00.stage_authenticated_snapshot = wrapped_stage
    with redirect_stdout(buf):
        rc = h00.main(["--verify", "--repo-root", str(repo)])
finally:
    h00.load_module = orig_load_module
    h00.stage_authenticated_snapshot = orig_stage

# A subsequent run against the swapped bytes left on disk MUST fail closed with executions_started=0.
buf2 = io.StringIO()
with redirect_stdout(buf2):
    rc2 = h00.main(["--verify", "--repo-root", str(repo)])
man_p.write_bytes(orig_bytes)

out1 = json.loads(buf.getvalue().strip())
out2 = json.loads(buf2.getvalue().strip())
print(json.dumps({
    "rc1": rc,
    "verify1": out1.get("verify"),
    "verify_mb_exact": seen["verify_mb"] == orig_bytes,
    "staged_mb_exact": seen["staged_mb"] == orig_bytes,
    "rc2": rc2,
    "exec2": out2.get("executions_started"),
}))
`);
    assert.equal(h00CallSite.rc1, 0, "H-00 call-site single-read verify must succeed using its authenticated initial read");
    assert.equal(h00CallSite.verify1, "ok");
    assert.equal(h00CallSite.verify_mb_exact, true, "H-00 must pass exact single-read manifest_bytes to verify_manifest");
    assert.equal(h00CallSite.staged_mb_exact, true, "H-00 must stage the exact authenticated manifest_bytes");
    assert.equal(h00CallSite.rc2, 1, "subsequent H-00 verify on swapped manifest must fail closed");
    assert.equal(h00CallSite.exec2, 0, "subsequent H-00 verify on swapped manifest must execute 0 checks");

    // Unsigned-mode execution barrier & internal-snapshot token controls (H1) + P6 unsigned label control (M6):
    // 1. --verify --skip-signed-manifest on external --repo-root MUST fail closed BEFORE build_report()
    //    with executions_started == 0 and ZERO subprocesses/loaders started.
    // 2. Direct external invocation of --internal-snapshot-report MUST fail closed (exit 2, zero executions).
    // 3. Direct build_report(..., require_signed_manifest=False) AND local --verify --skip-signed-manifest
    //    MUST mark P6 unsigned (PARTIAL_SIGNATURE_SKIPPED + UNSIGNED_CLOUD_WITNESS_RECORDS_ONLY),
    //    independently of P7, never emitting SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED.
    const h00SecCheck = runPy(`
import ctypes, io, json, subprocess, sys
from contextlib import redirect_stdout
from pathlib import Path
sys.path.insert(0, ".")
from tools import h00_audit as h00

ext_repo = Path(${JSON.stringify(tmpDir)})
started = []
orig_run = subprocess.run
orig_popen = subprocess.Popen
orig_cdll = ctypes.CDLL
orig_build = h00.build_report

def spy_run(*a, **kw):
    started.append("subprocess.run")
    return orig_run(*a, **kw)
def spy_popen(*a, **kw):
    started.append("subprocess.Popen")
    return orig_popen(*a, **kw)
def spy_cdll(*a, **kw):
    started.append("ctypes.CDLL")
    return orig_cdll(*a, **kw)
def spy_build(*a, **kw):
    started.append("build_report")
    return orig_build(*a, **kw)

buf_ext = io.StringIO()
snap_err = None
try:
    subprocess.run = spy_run
    subprocess.Popen = spy_popen
    ctypes.CDLL = spy_cdll
    h00.build_report = spy_build
    with redirect_stdout(buf_ext):
        rc_ext_skip = h00.main(["--verify", "--skip-signed-manifest", "--repo-root", str(ext_repo)])
    try:
        h00.main(["--internal-snapshot-report", "--repo-root", str(ext_repo)])
    except h00.AuditError as exc:
        snap_err = str(exc)
finally:
    subprocess.run = orig_run
    subprocess.Popen = orig_popen
    ctypes.CDLL = orig_cdll
    h00.build_report = orig_build

# Direct CLI check for --internal-snapshot-report -> exit 2
cli_snap = subprocess.run(
    [sys.executable, "-I", "-B", "tools/h00_audit.py", "--internal-snapshot-report", "--repo-root", str(ext_repo)],
    capture_output=True, text=True,
)

# Local --verify --skip-signed-manifest -> exit 3, P6 marked PARTIAL_SIGNATURE_SKIPPED + UNSIGNED_CLOUD_WITNESS_RECORDS_ONLY
cli_local_skip = subprocess.run(
    [sys.executable, "-I", "-B", "tools/h00_audit.py", "--verify", "--skip-signed-manifest"],
    capture_output=True, text=True,
)
local_skip_doc = json.loads(cli_local_skip.stdout.strip())

# Direct build_report(..., require_signed_manifest=False) -> P6 unsigned independently of P7
direct_uns = h00.build_report(Path(".").resolve(), h00.PINNED_PUBLISHER_TRUST_ANCHOR, require_signed_manifest=False)
p6_direct = direct_uns["pillars"]["P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS"]

print(json.dumps({
    "rc_ext_skip": rc_ext_skip,
    "ext_skip_doc": json.loads(buf_ext.getvalue().strip()),
    "started_on_ext_or_snap": started,
    "snap_err": snap_err,
    "cli_snap_rc": cli_snap.returncode,
    "cli_local_skip_rc": cli_local_skip.returncode,
    "local_skip_verify": local_skip_doc.get("verify"),
    "local_skip_p6_status": (local_skip_doc.get("pillars") or {}).get("P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS"),
    "local_skip_p7_status": (local_skip_doc.get("pillars") or {}).get("P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST"),
    "local_skip_p6_mode": local_skip_doc.get("p6_verification_mode"),
    "direct_p6_status": p6_direct.get("status"),
    "direct_p6_mode": p6_direct.get("verification_mode"),
}))
`);
    assert.equal(h00SecCheck.rc_ext_skip, 1, "external --verify --skip-signed-manifest must exit 1");
    assert.equal(h00SecCheck.ext_skip_doc.executions_started, 0, "external --verify --skip-signed-manifest must start 0 executions");
    assert.deepEqual(h00SecCheck.started_on_ext_or_snap, [], `external unsigned or internal-snapshot must not invoke compiler/loader/subprocess/build_report, got: ${JSON.stringify(h00SecCheck.started_on_ext_or_snap)}`);
    assert.ok(h00SecCheck.snap_err && h00SecCheck.snap_err.includes("FAIL-CLOSED"), `direct --internal-snapshot-report must raise FAIL-CLOSED AuditError, got: ${h00SecCheck.snap_err}`);
    assert.equal(h00SecCheck.cli_snap_rc, 2, "direct CLI --internal-snapshot-report must exit 2");
    assert.equal(h00SecCheck.cli_local_skip_rc, 3, "local --verify --skip-signed-manifest must exit 3");
    assert.equal(h00SecCheck.local_skip_verify, "ok_unsigned_skipped");
    assert.equal(h00SecCheck.local_skip_p6_status, "PARTIAL_SIGNATURE_SKIPPED", "unsigned H-00 output must downgrade P6 independently of P7");
    assert.equal(h00SecCheck.local_skip_p7_status, "PARTIAL_SIGNATURE_SKIPPED");
    assert.equal(h00SecCheck.local_skip_p6_mode, "UNSIGNED_CLOUD_WITNESS_RECORDS_ONLY");
    assert.equal(h00SecCheck.direct_p6_status, "PARTIAL_SIGNATURE_SKIPPED", "direct build_report(..., require_signed_manifest=False) must not mark P6 PASS");
    assert.equal(h00SecCheck.direct_p6_mode, "UNSIGNED_CLOUD_WITNESS_RECORDS_ONLY", "direct build_report(..., require_signed_manifest=False) must never emit SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED");

    // Matching-root --internal-snapshot-report token checks (absent, mismatched, wrong-mode 0644),
    // tools/__pycache__ bytecode hygiene check, overlapping signed extra-pin conflict check, and
    // external-oracle exact 57/57 count check.
    const h00R11Check = runPy(`
import copy, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, ".")
from tools import h00_audit as h00

root = Path(".").resolve()
out = {}

# 1. Matching-root --internal-snapshot-report path (ROOT == snap_root) -> reaches token checks directly.
with tempfile.TemporaryDirectory(prefix="vc-nc29b-tok-") as td:
    td_p = Path(td)
    snap = td_p / "repo"
    (snap / "tools").mkdir(parents=True)
    shutil.copyfile(root / "tools/h00_audit.py", snap / "tools/h00_audit.py")
    tok_path = td_p / h00.INTERNAL_SNAPSHOT_TOKEN_FILE

    # (a) absent token env
    env_abs = {k: v for k, v in os.environ.items() if k != h00.INTERNAL_SNAPSHOT_TOKEN_ENV}
    p_abs = subprocess.run(
        [sys.executable, "-I", "-B", str(snap / "tools/h00_audit.py"), "--internal-snapshot-report", "--repo-root", str(snap)],
        cwd=snap, env=env_abs, capture_output=True, text=True,
    )
    # (b) mismatched 64-hex token with 0600 file
    tok_path.write_text("a" * 64 + "\\n", encoding="utf-8")
    os.chmod(tok_path, 0o600)
    env_mis = dict(env_abs, **{h00.INTERNAL_SNAPSHOT_TOKEN_ENV: "b" * 64})
    p_mis = subprocess.run(
        [sys.executable, "-I", "-B", str(snap / "tools/h00_audit.py"), "--internal-snapshot-report", "--repo-root", str(snap)],
        cwd=snap, env=env_mis, capture_output=True, text=True,
    )
    # (c) matching token but wrong file mode 0644
    os.chmod(tok_path, 0o644)
    env_mode = dict(env_abs, **{h00.INTERNAL_SNAPSHOT_TOKEN_ENV: "a" * 64})
    p_mode = subprocess.run(
        [sys.executable, "-I", "-B", str(snap / "tools/h00_audit.py"), "--internal-snapshot-report", "--repo-root", str(snap)],
        cwd=snap, env=env_mode, capture_output=True, text=True,
    )
    out["tok_abs"] = {"rc": p_abs.returncode, "out": p_abs.stdout.strip()}
    out["tok_mis"] = {"rc": p_mis.returncode, "out": p_mis.stdout.strip()}
    out["tok_mode"] = {"rc": p_mode.returncode, "out": p_mode.stdout.strip()}

# 2. tools/__pycache__ bytecode hygiene rejection on external candidate.
with tempfile.TemporaryDirectory(prefix="vc-nc29b-pyc-") as td2:
    cand = Path(td2)
    for d in ("clouds", "tests", "tools", "vericull"):
        (cand / d).mkdir(parents=True)
    (cand / "tools" / "__pycache__").mkdir(parents=True)
    (cand / "tools" / "__pycache__" / "stale.pyc").write_bytes(b"fake")
    (cand / "public").mkdir(parents=True)
    shutil.copyfile(root / "public/LICENSE.txt", cand / "public/LICENSE.txt")
    shutil.copyfile(root / "public/THIRD_PARTY_NOTICES.txt", cand / "public/THIRD_PARTY_NOTICES.txt")
    p_pyc = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(cand)],
        cwd=root, capture_output=True, text=True,
    )
    out["pyc"] = {"rc": p_pyc.returncode, "doc": json.loads(p_pyc.stdout.strip())}

# 3. Overlapping signed extra-pin conflict against already-verified/Merkle bytes must fail closed.
sm = h00.load_module("vc_sm_overlap", root / "tools/sign_assurance_manifest.py")
vbytes = {}
assert sm.verify_manifest(root, root / h00.ASSURANCE_MANIFEST_REL, root / h00.PUBLISHER_PIN_REL, out_verified_bytes=vbytes) == []
# Baseline clean check
_, base_extra_errs = h00.collect_signed_extra_bytes(root, vbytes, {})
# Now inject a conflicting digest for an already-verified file (public/data/forensic-dossiers.json,
# which is in both BOUND_ARTIFACTS and the canonical public/releases/manifest.json roster).
vbytes_bad = dict(vbytes)
rm_mut = json.loads(vbytes["public/releases/manifest.json"].decode("utf-8"))
for _mk, _mv in rm_mut["artifacts"].items():
    if isinstance(_mv, dict) and ("public/" + str(_mv.get("path", "")).lstrip("/")) == "public/data/forensic-dossiers.json":
        _mv["sha256"] = "0" * 64
vbytes_bad["public/releases/manifest.json"] = json.dumps(rm_mut).encode("utf-8")
_, overlap_errs = h00.collect_signed_extra_bytes(root, vbytes_bad, {})
out["overlap_base_errs"] = base_extra_errs
out["overlap_errs"] = overlap_errs

# 4. External-oracle exact 57-row runtime roster & 9-control contract controls:
ext_rep = h00.load_json(root / h00.EXT_ORACLES_REPORT_REL)
neg_rep = h00.load_json(root / h00.ORACLE_NEG_REL)
man_rep = h00.load_json(root / h00.MANIFEST_REL)
ext_base_errs = h00.verify_external_oracles_and_controls(ext_rep, neg_rep, man_rep, root)
ext_inflated = copy.deepcopy(ext_rep)
ext_inflated["checks_total"] = 58
ext_inflated["checks_passed"] = 58
ext_inf_errs = h00.verify_external_oracles_and_controls(ext_inflated, neg_rep, man_rep, root)

ext_dup = copy.deepcopy(ext_rep)
ext_dup["oracles"][0]["checks"][1]["id"] = ext_dup["oracles"][0]["checks"][0]["id"]
ext_dup_errs = h00.verify_external_oracles_and_controls(ext_dup, neg_rep, man_rep, root)

ext_unk = copy.deepcopy(ext_rep)
ext_unk["oracles"][0]["checks"][0]["id"] = "O1/UNKNOWN-SYNTHETIC-CHECK"
ext_unk_errs = h00.verify_external_oracles_and_controls(ext_unk, neg_rep, man_rep, root)

ext_failrow = copy.deepcopy(ext_rep)
ext_failrow["oracles"][0]["checks"][0]["pass"] = False
ext_failrow_errs = h00.verify_external_oracles_and_controls(ext_failrow, neg_rep, man_rep, root)

# Missing required native runtime on O2/W-0-4:
ext_no_nat = copy.deepcopy(ext_rep)
del ext_no_nat["oracles"][1]["checks"][0]["runtimes"]["native"]
ext_no_nat_errs = h00.verify_external_oracles_and_controls(ext_no_nat, neg_rep, man_rep, root)

# Unexpected extra runtime:
ext_extra_rt = copy.deepcopy(ext_rep)
ext_extra_rt["oracles"][0]["checks"][0]["runtimes"]["bogus"] = {"pass": True, "mismatched_fields": []}
ext_extra_rt_errs = h00.verify_external_oracles_and_controls(ext_extra_rt, neg_rep, man_rep, root)

# False runtime pass, nonempty mismatched_fields, false parity_ok:
ext_rt_false = copy.deepcopy(ext_rep)
ext_rt_false["oracles"][0]["checks"][0]["runtimes"]["python"]["pass"] = False
ext_rt_false_errs = h00.verify_external_oracles_and_controls(ext_rt_false, neg_rep, man_rep, root)

ext_rt_mm = copy.deepcopy(ext_rep)
ext_rt_mm["oracles"][0]["checks"][0]["runtimes"]["python"]["mismatched_fields"] = ["sig"]
ext_rt_mm_errs = h00.verify_external_oracles_and_controls(ext_rt_mm, neg_rep, man_rep, root)

ext_par_false = copy.deepcopy(ext_rep)
ext_par_false["oracles"][0]["checks"][0]["parity_ok"] = False
ext_par_false_errs = h00.verify_external_oracles_and_controls(ext_par_false, neg_rep, man_rep, root)

# Oracle negative-control contract checks: non-bool truthy all_pass, swapped mode preserving 8/1 counts, altered target:
neg_str_pass = copy.deepcopy(neg_rep)
neg_str_pass["clean_copy_baseline"]["all_pass"] = "yes"
neg_str_pass_errs = h00.verify_external_oracles_and_controls(ext_rep, neg_str_pass, man_rep, root)

neg_swap_mode = copy.deepcopy(neg_rep)
neg_swap_mode["controls"][7]["mode"] = "single_runtime_cpp_only"
neg_swap_mode["controls"][8]["mode"] = "full_reseal"
neg_swap_mode_errs = h00.verify_external_oracles_and_controls(ext_rep, neg_swap_mode, man_rep, root)

neg_bad_tgt = copy.deepcopy(neg_rep)
neg_bad_tgt["controls"][6]["target_oracle"] = "O1_RFC8032_ED25519_AND_FIPS180_4"
neg_bad_tgt["controls"][6]["oracle_status"]["O2_WILSON_95_BOUNDARY_TABLE"] = "PASS"
neg_bad_tgt["controls"][6]["oracle_status"]["O1_RFC8032_ED25519_AND_FIPS180_4"] = "FAIL"
neg_bad_tgt_errs = h00.verify_external_oracles_and_controls(ext_rep, neg_bad_tgt, man_rep, root)

# Observation-level tamper controls while preserving pass=True, mismatched_fields=[], parity_ok=True:
ext_no_obs = copy.deepcopy(ext_rep)
del ext_no_obs["oracles"][0]["checks"][0]["runtimes"]["python"]["observed"]
ext_no_obs_errs = h00.verify_external_oracles_and_controls(ext_no_obs, neg_rep, man_rep, root)

ext_bad_obs = copy.deepcopy(ext_rep)
ext_bad_obs["oracles"][0]["checks"][3]["runtimes"]["python"]["observed"]["valid"] = False
ext_bad_obs["oracles"][0]["checks"][3]["runtimes"]["js"]["observed"]["valid"] = False
ext_bad_obs_errs = h00.verify_external_oracles_and_controls(ext_bad_obs, neg_rep, man_rep, root)

ext_div_obs = copy.deepcopy(ext_rep)
ext_div_obs["oracles"][1]["checks"][0]["runtimes"]["native"]["observed"]["lower_bits"] ^= 1
ext_div_obs_errs = h00.verify_external_oracles_and_controls(ext_div_obs, neg_rep, man_rep, root)

# Common cross-runtime invalid binary32 bits (ALL 3 runtimes agree on the same wrong bits -> MUST FAIL):
ext_all_bad_f32_w = copy.deepcopy(ext_rep)
for rt_k in ("native", "python", "js"):
    ext_all_bad_f32_w["oracles"][1]["checks"][0]["runtimes"][rt_k]["observed"]["lower_bits"] ^= 1
ext_all_bad_f32_w_errs = h00.verify_external_oracles_and_controls(ext_all_bad_f32_w, neg_rep, man_rep, root)

ext_all_bad_f32_g = copy.deepcopy(ext_rep)
for rt_k in ("native", "python", "js"):
    ext_all_bad_f32_g["oracles"][3]["checks"][0]["runtimes"][rt_k]["observed"]["prob_bits"] ^= 1
ext_all_bad_f32_g_errs = h00.verify_external_oracles_and_controls(ext_all_bad_f32_g, neg_rep, man_rep, root)

# Common cross-runtime invalid SARIF severity cardinality (all runtimes agree on wrong list length -> MUST FAIL):
ext_bad_sarif_card = copy.deepcopy(ext_rep)
sarif_chk = next(c for c in ext_bad_sarif_card["oracles"][4]["checks"] if c["expected"].get("outcome") == "ACCEPT")
for rt_rec in sarif_chk["runtimes"].values():
    rt_rec["observed"]["severities"] = rt_rec["observed"]["severities"] + [rt_rec["observed"]["severities"][0]]
ext_bad_sarif_card_errs = h00.verify_external_oracles_and_controls(ext_bad_sarif_card, neg_rep, man_rep, root)

# Common cross-runtime invalid lexer shadow_offsets (wrong offset on shadowed AND non-(-1) on unshadowed -> MUST FAIL):
ext_bad_lex_sh = copy.deepcopy(ext_rep)
lex_sh_chk = next(c for c in ext_bad_lex_sh["oracles"][4]["checks"] if c["expected"].get("shadowed") == [True])
for rt_rec in lex_sh_chk["runtimes"].values():
    rt_rec["observed"]["shadow_offsets"] = [0]
ext_bad_lex_sh_errs = h00.verify_external_oracles_and_controls(ext_bad_lex_sh, neg_rep, man_rep, root)

ext_bad_lex_unsh = copy.deepcopy(ext_rep)
lex_unsh_chk = next(c for c in ext_bad_lex_unsh["oracles"][4]["checks"] if c["expected"].get("shadowed") == [False])
for rt_rec in lex_unsh_chk["runtimes"].values():
    rt_rec["observed"]["shadow_offsets"] = [0]
ext_bad_lex_unsh_errs = h00.verify_external_oracles_and_controls(ext_bad_lex_unsh, neg_rep, man_rep, root)

# Common cross-runtime bool-to-int mutation (False->0 / True->1 across all runtimes AND expected -> MUST FAIL):
ext_bool_int_obs = copy.deepcopy(ext_rep)
lex_b_chk = next(c for c in ext_bool_int_obs["oracles"][4]["checks"] if c["expected"].get("shadowed") == [True])
for rt_rec in lex_b_chk["runtimes"].values():
    rt_rec["observed"]["satisfied"] = [0]
    rt_rec["observed"]["shadowed"] = [1]
ext_bool_int_obs_errs = h00.verify_external_oracles_and_controls(ext_bool_int_obs, neg_rep, man_rep, root)

ext_bool_int_exp = copy.deepcopy(ext_rep)
lex_be_chk = next(c for c in ext_bool_int_exp["oracles"][4]["checks"] if c["expected"].get("shadowed") == [True])
lex_be_chk["expected"]["shadowed"] = [1]
ext_bool_int_exp_errs = h00.verify_external_oracles_and_controls(ext_bool_int_exp, neg_rep, man_rep, root)

# Lexer shadow-offset unit controls: repeated inactive, active-before-inactive, truncated expected_shadowed,
# open-ended positive span_start, invalid reversed span:
rep_case = {
    "source": "// a foo() and second foo()\\n",
    "claims": [{"needle": "foo()", "span_start": 0, "span_end": 0, "must_be_absent": 0}],
    "expected_shadowed": [True],
}
lex_rep_first_ok = h00._verify_lexer_shadow_offsets(rep_case, [5])
lex_rep_second_bad = h00._verify_lexer_shadow_offsets(rep_case, [22])
act_before_inact = {
    "source": "foo(); // shadow foo()\\n",
    "claims": [{"needle": "foo()", "span_start": 0, "span_end": 0, "must_be_absent": 0}],
    "expected_shadowed": [True],
}
lex_act_off_bad = h00._verify_lexer_shadow_offsets(act_before_inact, [0])
lex_inact_off_ok = h00._verify_lexer_shadow_offsets(act_before_inact, [17])
trunc_exp_case = {
    "source": "// a foo()\\n// b bar()\\n",
    "claims": [
        {"needle": "foo()", "span_start": 0, "span_end": 0, "must_be_absent": 0},
        {"needle": "bar()", "span_start": 0, "span_end": 0, "must_be_absent": 0},
    ],
    "expected_shadowed": [True],
}
lex_trunc_exp_bad = h00._verify_lexer_shadow_offsets(trunc_exp_case, [5, 16])
open_case = {
    "source": "// a foo() and later foo()\\n",
    "claims": [{"needle": "foo()", "span_start": 12, "span_end": 0, "must_be_absent": 0}],
    "expected_shadowed": [True],
}
lex_open_before_start_bad = h00._verify_lexer_shadow_offsets(open_case, [5])
lex_open_in_span_ok = h00._verify_lexer_shadow_offsets(open_case, [21])
inv_span_case = {
    "source": "// a foo()\\n",
    "claims": [{"needle": "foo()", "span_start": 10, "span_end": 4, "must_be_absent": 0}],
    "expected_shadowed": [True],
}
lex_inv_span_bad = h00._verify_lexer_shadow_offsets(inv_span_case, [5])

# Downloads-page HTML parser controls (commented-out, duplicate links, reordered attrs, duplicate href attr,
# escaped <code>, and inert <template>-wrapped anchor):
import hashlib, types as _types_nc
def _load_src_mod(mod_name, rel_path):
    _p = root / rel_path
    _m = _types_nc.ModuleType(mod_name)
    _m.__file__ = str(_p)
    _m.__package__ = ""
    exec(compile(_p.read_bytes().decode("utf-8"), str(_p), "exec"), _m.__dict__)
    return _m
bkb_mod = _load_src_mod("vc_bkb_nc", "tools/build_kit_bundles.py")
en_html = (root / "public/downloads/index.html").read_text(encoding="utf-8")
wk_bundle = bkb_mod.BUNDLES[0]
wk_out_name = Path(wk_bundle["out_rel"]).name
wk_in_name = Path(wk_bundle["inner_rel"]).name
wk_href = "/" + wk_bundle["out_rel"][len("public/"):]
wk_disk_sha = hashlib.sha256((root / wk_bundle["out_rel"]).read_bytes()).hexdigest()
wk_in_sha = hashlib.sha256((root / wk_bundle["inner_rel"]).read_bytes()).hexdigest()
html_valid_errs = bkb_mod.verify_downloads_page_html(en_html, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
orig_anchor = f'<a class="btn btn-secondary btn-compact" href="{wk_href}" download="{wk_out_name}">'
html_commented = en_html.replace(orig_anchor, f'<!-- {orig_anchor}</a> -->', 1)
html_commented_errs = bkb_mod.verify_downloads_page_html(html_commented, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# Wrap ONLY the complete target anchor in <template>...</template> in one regex substitution,
# verifying that ONLY the target anchor is hidden while its following .sha256 link is still counted:
import re as _re_html
_tgt_anchor_re = _re_html.compile(_re_html.escape(orig_anchor) + r"[^<]*</a>")
html_template, _tpl_n = _tgt_anchor_re.subn(lambda m: f"<template>{m.group(0)}</template>", en_html, count=1)
assert _tpl_n == 1, "expected exact single target anchor match for <template> control"
_tpl_parser = bkb_mod._DownloadsPageParser()
_tpl_parser.feed(html_template)
_tpl_parser.close()
html_template_sha_kept = (f"{wk_href}.sha256", f"{wk_out_name}.sha256") in _tpl_parser.h00_action_links
html_template_bundle_hidden = (wk_href, wk_out_name) not in _tpl_parser.h00_action_links
html_template_errs = bkb_mod.verify_downloads_page_html(html_template, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# HTML inert attribute on #pkg-h00-assurance release-actions container: fails closed with inert, passes without inert.
_h00_marker = 'id="pkg-h00-assurance"'
_h00_pos = en_html.index(_h00_marker)
_actions_div = '<div class="release-actions">'
_actions_pos = en_html.index(_actions_div, _h00_pos)
html_inert = en_html[:_actions_pos] + '<div class="release-actions" inert>' + en_html[_actions_pos + len(_actions_div):]
html_inert_errs = bkb_mod.verify_downloads_page_html(html_inert, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
html_inert_restored_errs = bkb_mod.verify_downloads_page_html(html_inert.replace('<div class="release-actions" inert>', _actions_div, 1), "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# HTML inert AND hidden attribute controls (separately hiding ONLY actions vs ONLY metadata):
_meta_needle = f'<p class="release-meta">Standalone kit distribution bundles'
_meta_pos = en_html.index(_meta_needle, _h00_pos)
html_inert_meta = en_html[:_meta_pos] + '<p class="release-meta" inert>Standalone kit distribution bundles' + en_html[_meta_pos + len(_meta_needle):]
html_inert_meta_errs = bkb_mod.verify_downloads_page_html(html_inert_meta, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
html_hidden_actions = en_html[:_actions_pos] + '<div class="release-actions" hidden>' + en_html[_actions_pos + len(_actions_div):]
out["html_hidden_actions_errs"] = bkb_mod.verify_downloads_page_html(html_hidden_actions, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
html_hidden_meta = en_html[:_meta_pos] + '<p class="release-meta" hidden>Standalone kit distribution bundles' + en_html[_meta_pos + len(_meta_needle):]
out["html_hidden_meta_errs"] = bkb_mod.verify_downloads_page_html(html_hidden_meta, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# Non-void self-closing hidden tag (<div hidden/> before both release-actions and release-meta):
# browsers ignore / on non-void elements so subsequent links & digest metadata are hidden; verifier MUST
# fail closed both for forbidden self-closing syntax AND by NOT counting hidden links or digest records!
_sc_anchor = '<article class="release-row" id="pkg-h00-assurance" aria-labelledby="t-h00-assurance">'
assert _sc_anchor in en_html, "pkg-h00-assurance release-row article missing"
html_sc_hidden = en_html.replace(_sc_anchor, _sc_anchor + '<div hidden/>', 1)
assert html_sc_hidden != en_html, "self-closing hidden injection did not mutate HTML"
out["html_sc_hidden_errs"] = bkb_mod.verify_downloads_page_html(html_sc_hidden, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# Closing an ancestor while a hidden descendant is still open MUST unwind container scope atomically:
# (1) <div class="release-actions"><span hidden></div> followed by visible sibling <a> links must NOT count as release-actions links!
_actions_end = en_html.index("</div>", _actions_pos) + len("</div>")
_actions_inner = en_html[_actions_pos + len(_actions_div):_actions_end - len("</div>")]
html_open_hidden_actions = en_html[:_actions_pos] + '<div class="release-actions"><span hidden></div>' + _actions_inner + en_html[_actions_end:]
out["html_open_hidden_actions_errs"] = bkb_mod.verify_downloads_page_html(html_open_hidden_actions, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# (2) <article id="pkg-h00-assurance"><div hidden></article> followed by an unrelated <article> must NOT count as #pkg-h00-assurance!
_art_pos = en_html.index(_sc_anchor)
_art_end = en_html.index("</article>", _art_pos) + len("</article>")
_art_inner = en_html[_art_pos + len(_sc_anchor):_art_end - len("</article>")]
html_open_hidden_article = en_html[:_art_pos] + _sc_anchor + '<div hidden></article><article>' + _art_inner + '</article>' + en_html[_art_end:]
out["html_open_hidden_article_errs"] = bkb_mod.verify_downloads_page_html(html_open_hidden_article, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# Positive foreign-content SVG self-closing tag (<svg><path .../></svg>) MUST be accepted cleanly:
html_inline_svg = en_html.replace(_sc_anchor, _sc_anchor + '<svg viewBox="0 0 16 16" width="16" height="16"><path d="M0 0h16v16H0z"/></svg>', 1)
out["html_inline_svg_errs"] = bkb_mod.verify_downloads_page_html(html_inline_svg, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# SVG <foreignObject> re-enters the HTML namespace: a <base> inside <svg><foreignObject>...</foreignObject></svg> MUST fail closed:
html_svg_fo_base = en_html.replace(_sc_anchor, _sc_anchor + '<svg><foreignObject><base href="https://evil.example/"></foreignObject></svg>', 1)
out["html_svg_fo_base_errs"] = bkb_mod.verify_downloads_page_html(html_svg_fo_base, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# HTML5 foreign-content breakout tags inside <svg> MUST break out AND fail closed:
# (a) <svg><div hidden></svg> breaks out of <svg> and hides subsequent links & metadata:
html_svg_div_hidden = en_html.replace(_sc_anchor, _sc_anchor + '<svg><div hidden></svg>', 1)
out["html_svg_div_hidden_errs"] = bkb_mod.verify_downloads_page_html(html_svg_div_hidden, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# (b) <svg><p><a ...>dup</a></p></svg> breaks out of <svg>, counts duplicate link, and reports breakout error:
html_svg_p_link = en_html.replace(_sc_anchor, _sc_anchor + f'<svg><p><a href="{wk_href}" download="{wk_out_name}">dup</a></p></svg>', 1)
out["html_svg_p_link_errs"] = bkb_mod.verify_downloads_page_html(html_svg_p_link, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# MathML <annotation-xml> HTML-compatible encodings (text/html and application/xhtml+xml) enter HTML namespace AND fail closed:
html_math_ann_html = en_html.replace(_sc_anchor, _sc_anchor + '<math><annotation-xml encoding="text/html"><base href="https://evil.example/"></annotation-xml></math>', 1)
out["html_math_ann_html_errs"] = bkb_mod.verify_downloads_page_html(html_math_ann_html, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
html_math_ann_xhtml = en_html.replace(_sc_anchor, _sc_anchor + '<math><annotation-xml encoding="application/xhtml+xml"><base href="https://evil.example/"></annotation-xml></math>', 1)
out["html_math_ann_xhtml_errs"] = bkb_mod.verify_downloads_page_html(html_math_ann_xhtml, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# Namespace-specific integration points & foreign-ancestor suppression inheritance checks:
def _run_dl_parser(snippet):
    p = bkb_mod._DownloadsPageParser()
    p.feed(snippet)
    p.close()
    return {"all_links": len(p.all_links), "action_links": len(p.h00_action_links), "fc_errs": p.foreign_content_errors}
out["html_ns_checks"] = {
    "math_other_enc": _run_dl_parser('<math><annotation-xml encoding="application/mathml+xml"><a href="/m" download="m">m</a></annotation-xml></math>'),
    "svg_ann_xml": _run_dl_parser('<svg><annotation-xml encoding="text/html"><a href="/s" download="s">s</a></annotation-xml></svg>'),
    "math_fo": _run_dl_parser('<math><foreignObject><a href="/f" download="f">f</a></foreignObject></math>'),
    "svg_hidden_fo": _run_dl_parser('<article id="pkg-h00-assurance"><div class="release-actions"><svg hidden><foreignObject><a href="/h" download="h">h</a></foreignObject></svg></div></article>'),
}
# Raw-text/RCDATA <textarea> containing literal "<template>" MUST NOT push template mode or suppress subsequent visible links:
html_textarea_tpl = en_html.replace(_sc_anchor, '<textarea><template></textarea>' + _sc_anchor, 1)
out["html_textarea_tpl_errs"] = bkb_mod.verify_downloads_page_html(html_textarea_tpl, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# Reversed nesting: <template><textarea></template></textarea><a ...></a></template> MUST stay inside <template> (not count link):
html_tpl_textarea_end = en_html.replace(_sc_anchor, f'<template><textarea></template></textarea><a href="{wk_href}" download="{wk_out_name}">ghost</a></template>' + _sc_anchor, 1)
out["html_tpl_textarea_end_errs"] = bkb_mod.verify_downloads_page_html(html_tpl_textarea_end, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# Misnested suppressed formatting element (<b hidden><p></b>) MUST fail closed explicitly:
html_misnested_supp = en_html.replace(_sc_anchor, _sc_anchor + '<b hidden><p></b>', 1)
out["html_misnested_supp_errs"] = bkb_mod.verify_downloads_page_html(html_misnested_supp, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# Inline style attribute on #pkg-h00-assurance or ANY descendant (including <svg>, <path/>, <template>, <textarea>) MUST fail closed:
html_inline_style = en_html[:_actions_pos] + '<div class="release-actions" style="display:none">' + en_html[_actions_pos + len(_actions_div):]
out["html_inline_style_errs"] = bkb_mod.verify_downloads_page_html(html_inline_style, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
out["html_svg_style_errs"] = bkb_mod.verify_downloads_page_html(en_html.replace(_sc_anchor, _sc_anchor + '<svg style="display:none"><path d="M0 0"/></svg>', 1), "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
out["html_svg_path_style_errs"] = bkb_mod.verify_downloads_page_html(en_html.replace(_sc_anchor, _sc_anchor + '<svg><path style="display:none" d="M0 0"/></svg>', 1), "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
out["html_tpl_style_errs"] = bkb_mod.verify_downloads_page_html(en_html.replace(_sc_anchor, _sc_anchor + '<template style="display:none"></template>', 1), "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
out["html_textarea_style_errs"] = bkb_mod.verify_downloads_page_html(en_html.replace(_sc_anchor, _sc_anchor + '<textarea style="display:none"></textarea>', 1), "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# <noframes>, consume-to-EOF <plaintext>, inline style inside <template>, and self-closing <template/> inside <template>:
out["html_noframes_errs"] = bkb_mod.verify_downloads_page_html(en_html.replace(orig_anchor, f'<noframes>{orig_anchor}</noframes>', 1), "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
_pt_marker = '<p class="release-meta">assurance-manifest.json'
assert _pt_marker in en_html, "expected assurance-manifest release-meta marker for <plaintext> control"
# Literal </plaintext> before expected metadata/links proves consume-to-EOF behavior (ordinary raw-text would close early):
out["html_plaintext_errs"] = bkb_mod.verify_downloads_page_html(en_html.replace(_pt_marker, '<plaintext></plaintext>' + _pt_marker, 1), "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
out["html_tpl_child_style_errs"] = bkb_mod.verify_downloads_page_html(en_html.replace(_sc_anchor, _sc_anchor + '<template><div style="display:none"></div></template>', 1), "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
out["html_tpl_selfclose_errs"] = bkb_mod.verify_downloads_page_html(en_html.replace(_sc_anchor, _sc_anchor + f'<template><template/></template><a href="{wk_href}" download="{wk_out_name}">ghost</a></template>', 1), "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# Decoy download link with matching download= attribute but different href must fail closed:
decoy_anchor = f'<a href="https://evil.example/decoy.tar.gz" download="{wk_out_name}">decoy</a>'
html_decoy_dl = en_html.replace(orig_anchor, decoy_anchor + orig_anchor, 1)
html_decoy_dl_errs = bkb_mod.verify_downloads_page_html(html_decoy_dl, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
# <base> retargeting element must fail closed:
html_base_tag = en_html.replace("<head>", '<head><base href="https://evil.example/">', 1)
html_base_tag_errs = bkb_mod.verify_downloads_page_html(html_base_tag, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
html_dup = en_html.replace(orig_anchor, orig_anchor + "dup</a>" + orig_anchor, 1)
html_dup_errs = bkb_mod.verify_downloads_page_html(html_dup, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
reordered_anchor = f'<a download="{wk_out_name}" class="btn btn-secondary btn-compact" href="{wk_href}">'
html_reordered = en_html.replace(orig_anchor, reordered_anchor, 1)
html_reordered_errs = bkb_mod.verify_downloads_page_html(html_reordered, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
dup_href_anchor = f'<a class="btn btn-secondary btn-compact" href="/evil-bundle.tar.gz" href="{wk_href}" download="{wk_out_name}">'
html_dup_href = en_html.replace(orig_anchor, dup_href_anchor, 1)
html_dup_href_errs = bkb_mod.verify_downloads_page_html(html_dup_href, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)
escaped_code_html = en_html.replace(f"<code>{wk_out_name}</code>", f"&lt;code&gt;{wk_out_name}&lt;/code&gt;", 1)
html_escaped_code_errs = bkb_mod.verify_downloads_page_html(escaped_code_html, "public/downloads/index.html", wk_out_name, wk_in_name, wk_href, wk_disk_sha, wk_in_sha)

# ABI-equivalent lexer fallback unit controls: curated subset of native/example_c_smoke.c edge fixtures
# with expected_offsets=None PLUS per-sweep grammar resolution (claims[0] vs claims[1] under AUTO & explicit)
# PLUS 3-way TEXT claim-hint guard and depth-1 nested block-comment string-skip parity:
cpp_case = {
    "source": "#define FOO 1\\n// shadow_tok\\nint x = 0;\\n",
    "lang_hint": 2,
    "claims": [{"needle": "shadow_tok", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 2}],
    "expected_shadowed": [True],
}
cpp_hash_case = {
    "source": "# shadow_tok\\nint x = 0;\\n",
    "lang_hint": 2,
    "claims": [{"needle": "shadow_tok", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 2}],
    "expected_shadowed": [False],
}
mba_lit_case = {
    "source": 'const char* s = "lit_tok";\\n',
    "lang_hint": 2,
    "claims": [{"needle": "lit_tok", "span_start": 0, "span_end": 0, "must_be_absent": 1, "lang_hint": 2}],
    "expected_shadowed": [False],
}
unsh_hidden_comment_case = {
    "source": "// hidden_tok\\nint x = 0;\\n",
    "lang_hint": 2,
    "claims": [{"needle": "hidden_tok", "span_start": 0, "span_end": 0, "must_be_absent": 1, "lang_hint": 2}],
    "expected_shadowed": [False],
}
lex_cpp_ok = h00._verify_lexer_shadow_offsets(cpp_case, [cpp_case["source"].index("shadow_tok")])
lex_cpp_hash_not_comment = h00._verify_lexer_shadow_offsets(cpp_hash_case, [-1])
lex_mba_lit_unshadowed = h00._verify_lexer_shadow_offsets(mba_lit_case, [-1])
lex_unsh_hidden_rejected = not h00._verify_lexer_shadow_offsets(unsh_hidden_comment_case, [-1])
# Curated native/example_c_smoke.c parity subset replay (expected_offsets=None):
smoke_lex_cases = [
    ("splice_slash", "/\\\\\\n/ hidden();\\nreal();", 0, "hidden", 0, True, 5),
    ("auto_nested_blk", "/* outer /* inner */ hidden(); */ real();", 0, "hidden", 0, True, 21),
    # Independently discriminating depth-1 skip controls: mid() sits between the first */ and the
    # apparent close inside "...", //, or backticks — unshadowed (-1) WITH each skip branch,
    # shadowed (offset 13) if that branch is removed!
    ("auto_nested_blk_d1_str", '/* a /* b */ mid(); "*/" done();', 0, "mid()", 0, False, -1),
    ("auto_nested_blk_d1_line", "/* a /* b */ mid(); // */\\ndone();", 0, "mid()", 0, False, -1),
    ("auto_nested_blk_d1_bt", "/* a /* b */ mid(); \\x60*/\\x60 done();", 0, "mid()", 0, False, -1),
    ("cpp_u8r_raw", 'auto s=u8R"x(a" // b)x"; real();', 0, "real", 0, False, -1),
    ("rust_raw_9", 'let s=r#########"a" // b"#########; real();', 0, "real", 0, False, -1),
    ("auto_rust_lifetime", "fn f<'a>(s: &'a str) { x(); }", 0, "x", 0, False, -1),
    ("rust_lifetime", "fn f<'a>(s: &'a str) { x(); }", 3, "x", 0, False, -1),
    ("go_backtick", "s := \\x60http://a\\x60; real();", 4, "real", 0, False, -1),
    ("js_nested_tmpl", "const t = \\x60a\${ \\x60b\${ c }\\x60 }d\\x60; after();", 5, "after()", 0, False, -1),
    ("js_cr_sub", "const t = \\x60\${ x // c\\r run() }\\x60;", 5, "run()", 0, False, -1),
    ("js_cr_main", "x(); // c\\rrun();", 5, "run();", 0, False, -1),
    ("js_cr_str", 's = "a\\rfree(p)";', 5, "free(p)", 0, False, -1),
    ("js_esc_crlf", 'const t = \\x60\${ "a\\\\\\r\\nb free(p)" }\\x60;', 5, "free(p)", 0, True, 21),
]
smoke_lex_results = {}
for sname, ssrc, slang, sneedle, smba, ssh, soff in smoke_lex_cases:
    scase = {
        "source": ssrc,
        "lang_hint": slang,
        "claims": [{"needle": sneedle, "span_start": 0, "span_end": 0, "must_be_absent": smba}],
        "expected_shadowed": [ssh],
    }
    smoke_lex_results[sname] = h00._verify_lexer_shadow_offsets(scase, [soff])
# 3-way TEXT claim-hint guard (mirrors native/example_c_smoke.c:500-513):
# AUTO + claim TEXT (7) -> shadowed at 3; AUTO + out-of-range (99) -> shadowed at 3; explicit TEXT (7) -> unshadowed (-1).
smoke_lex_results["auto_claim_text_blocked"] = h00._verify_lexer_shadow_offsets(
    {"source": "// TOKEN_Z\\n", "lang_hint": 0, "claims": [{"needle": "TOKEN_Z", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 7}], "expected_shadowed": [True]},
    [3],
)
smoke_lex_results["auto_claim_oob99_blocked"] = h00._verify_lexer_shadow_offsets(
    {"source": "// TOKEN_Z\\n", "lang_hint": 0, "claims": [{"needle": "TOKEN_Z", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 99}], "expected_shadowed": [True]},
    [3],
)
smoke_lex_results["explicit_text_unshadowed"] = h00._verify_lexer_shadow_offsets(
    {"source": "// TOKEN_Z\\n", "lang_hint": 7, "claims": [{"needle": "TOKEN_Z", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 0}], "expected_shadowed": [False]},
    [-1],
)
# Per-sweep grammar resolution (claims[0] wins ONLY under AUTO; claims[1] NEVER overrides; explicit trusted wins):
# Under JS (5), bare CR ends //; under C (1), bare CR does NOT end // so run() stays shadowed!
sweep_auto_c0_js = {
    "source": "x(); // c\\rrun();",
    "lang_hint": 0,
    "claims": [
        {"needle": "x();", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 5},
        {"needle": "run();", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 1},
    ],
    "expected_shadowed": [False, False],
}
sweep_explicit_c_ignores_c0_js = {
    "source": "x(); // c\\rrun();",
    "lang_hint": 1,
    "claims": [
        {"needle": "x();", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 5},
        {"needle": "run();", "span_start": 0, "span_end": 0, "must_be_absent": 0, "lang_hint": 5},
    ],
    "expected_shadowed": [False, True],
}
smoke_lex_results["sweep_auto_c0_wins"] = h00._verify_lexer_shadow_offsets(sweep_auto_c0_js, [-1, -1])
smoke_lex_results["sweep_explicit_ignores_c0"] = h00._verify_lexer_shadow_offsets(sweep_explicit_c_ignores_c0_js, [-1, 10])

# Trailing '/' and '/.' symlink hygiene controls (regular file rejected; directory accepted) + symlinked native/ error:
with tempfile.TemporaryDirectory(prefix="vc-nc29b-tslash-") as td_ts:
    ts_root = Path(td_ts) / "cand"
    (ts_root / "tools" / "sub").mkdir(parents=True)
    (ts_root / "tools" / "reg.txt").write_text("ok", encoding="utf-8")
    os.symlink("reg.txt/", ts_root / "tools" / "bad_slash")
    os.symlink("reg.txt/.", ts_root / "tools" / "bad_slash_dot")
    os.symlink("sub/", ts_root / "tools" / "good_slash")
    os.symlink("sub/.", ts_root / "tools" / "good_slash_dot")
    ts_fd = h00._open_candidate_root_fd_stdlib(ts_root)
    try:
        err_file_slash = h00._resolve_under_root_fd(ts_fd, ts_root.resolve(), ["tools"], "reg.txt/", os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), os.open)[4]
        err_file_dot = h00._resolve_under_root_fd(ts_fd, ts_root.resolve(), ["tools"], "reg.txt/.", os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), os.open)[4]
        res_dir_slash = h00._resolve_under_root_fd(ts_fd, ts_root.resolve(), ["tools"], "sub/", os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), os.open)
        if res_dir_slash[0] is not None: os.close(res_dir_slash[0])
        res_dir_dot = h00._resolve_under_root_fd(ts_fd, ts_root.resolve(), ["tools"], "sub/.", os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), os.open)
        if res_dir_dot[0] is not None: os.close(res_dir_dot[0])
    finally:
        os.close(ts_fd)
    out["tslash"] = {
        "file_slash_err": err_file_slash is not None,
        "file_dot_err": err_file_dot is not None,
        "dir_slash_ok": res_dir_slash[4] is None and res_dir_slash[2] is True,
        "dir_dot_ok": res_dir_dot[4] is None and res_dir_dot[2] is True,
    }

# Standalone kit verifier external-symlink rejection (starting from a COMPLETE candidate that FIRST verifies
# clean, then moving the VALID manifest outside and replacing ONLY its entry with a symlink!) +
# explicit --manifest symlink/bound-artifact rejection + stdlib-only no-cryptography derivation +
# paired bundle/checksum rollback controls + native/Makefile dangling-symlink check:
with tempfile.TemporaryDirectory(prefix="vc-nc29b-kit-sym-") as td_ks:
    ks_cand = Path(td_ks) / "repo"
    ext_sentinel = Path(td_ks) / "external_sentinel.txt"
    ext_sentinel_bytes = b"EXTERNAL-SENTINEL-MUST-SURVIVE-UNMODIFIED\\n"
    ext_sentinel.write_bytes(ext_sentinel_bytes)
    def _ig_ks(_d, names):
        return [n for n in names if n == "__pycache__" or n.endswith(".pyc")]
    for ent in ("corpus", "data", "docs", "include", "native", "src", "public", "clouds", "tests", "tools", "vericull", "package.json", "LICENSE-MIT", "LICENSE-APACHE", "NOTICE", "THIRD_PARTY_NOTICES.txt"):
        sp = root / ent
        dp = ks_cand / ent
        if sp.is_dir():
            shutil.copytree(sp, dp, ignore=_ig_ks)
        else:
            shutil.copyfile(sp, dp)
    man_ks = ks_cand / "public/audit/assurance-manifest.json"
    # Baseline check: complete candidate MUST verify clean (rc == 0) across ALL THREE verifiers BEFORE mutation!
    p_sm_base_ok = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/sign_assurance_manifest.py"), "--verify", "--repo-root", str(ks_cand), "--manifest", str(man_ks)],
        cwd=root, capture_output=True, text=True,
    )
    p_bkb_base_ok = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    p_bwk_base_ok = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_witness_kit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    # Move the VALID manifest outside the candidate root and replace ONLY its original path with a symlink:
    ext_valid_man = Path(td_ks) / "external_valid_manifest.json"
    shutil.move(str(man_ks), str(ext_valid_man))
    os.symlink(ext_valid_man, man_ks)
    p_bkb_sym = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    p_bwk_sym = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_witness_kit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    p_sm_exp_ver = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/sign_assurance_manifest.py"), "--verify", "--repo-root", str(ks_cand), "--manifest", str(man_ks)],
        cwd=root, capture_output=True, text=True,
    )
    # Restore manifest as real file and prove build_witness_kit --verify returns to exit 0;
    # then keep the manifest VALID throughout and externalize ONLY a PHASE4_FILES source entry
    # (clouds/vericull_cloud_witness.py) via symlink -> must return exit 1 with structured verify="MISMATCH",
    # source path, and symlink reason, and return to exit 0 after restoring the real source file!
    man_ks.unlink()
    shutil.copyfile(ext_valid_man, man_ks)
    p_bwk_restored_ok = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_witness_kit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    p4_src_ks = ks_cand / "clouds/vericull_cloud_witness.py"
    ext_p4_src = Path(td_ks) / "external_vericull_cloud_witness.py"
    shutil.move(str(p4_src_ks), str(ext_p4_src))
    os.symlink(ext_p4_src, p4_src_ks)
    p_bwk_p4_sym = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_witness_kit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    p4_src_ks.unlink()
    shutil.copyfile(ext_p4_src, p4_src_ks)
    p_bwk_p4_restored = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_witness_kit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    # With manifest VALID throughout, flip 1 bit in-place in the inner signed witness-kit tarball (preserving exact byte length) ->
    # build_kit_bundles --verify MUST exit 1 with structured JSON verify="MISMATCH" naming the inner archive & sha_mismatch!
    inner_wk_ks = ks_cand / "public/releases/vericull-witness-kit-v4.tar.gz"
    inner_wk_orig = inner_wk_ks.read_bytes()
    inner_wk_ks.write_bytes(inner_wk_orig[:-1] + bytes([inner_wk_orig[-1] ^ 0x01]))
    p_bkb_inner_tamper = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    inner_wk_ks.write_bytes(inner_wk_orig)
    p_bkb_inner_restored = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    # Refutation-kit external source symlink control: even when the external symlink target holds the EXACT valid bytes
    # for the frozen sealed evaluator, build_open_refutation_kit --verify MUST reject it with exit 1 structured MISMATCH!
    rk_src_rel = "tools/sealed/run_phase7_spub_eval.v4.0.0-sealed.py"
    rk_src_p = ks_cand / rk_src_rel
    rk_src_orig = rk_src_p.read_bytes()
    ext_rk_src = Path(td_ks) / "ext_valid_sealed_spub.py"
    ext_rk_src.write_bytes(rk_src_orig)
    rk_src_p.unlink()
    os.symlink(ext_rk_src, rk_src_p)
    p_rk_sym = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_open_refutation_kit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    rk_src_p.unlink()
    rk_src_p.write_bytes(rk_src_orig)
    p_rk_restored = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/build_open_refutation_kit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)

    # _read_candidate_capped OSError wrapping control + real main(["--verify", ...]) descriptor EIO controls:
    bwk_mod_nc = _load_src_mod("vc_bwk_nc_ctrl", "tools/build_witness_kit.py")
    import errno as _errno_wk
    eio_errno_val = int(_errno_wk.EIO)
    class _BoomSm:
        MAX_BOUND_EXTRA_BYTES = 8 * 1024 * 1024
        @staticmethod
        def _read_capped_regular_file_under_root(_r, _rel, _mb, root_fd=None):
            raise OSError(_errno_wk.EIO, "simulated witness read I/O failure")
    bwk_oserr_msg = ""
    try:
        bwk_mod_nc._read_candidate_capped(ks_cand, "clouds/vericull_cloud_witness.py", _BoomSm())
    except RuntimeError as exc:
        bwk_oserr_msg = str(exc)
    # Real main(["--verify", ...]) descriptor OSError(EIO) on candidate files MUST exit 1 with structured MISMATCH / FAIL_HYGIENE
    # naming the exact full relative path and exact read_error:<errno.EIO>:
    _orig_os_read = os.read
    _wk_tar_st = os.stat(ks_cand / "public/releases/vericull-witness-kit-v4.tar.gz")
    _wk_tar_id = (_wk_tar_st.st_dev, _wk_tar_st.st_ino)
    _wk_man_st = os.stat(ks_cand / "public/audit/assurance-manifest.json")
    _wk_man_id = (_wk_man_st.st_dev, _wk_man_st.st_ino)
    _dl_pg_st = os.stat(ks_cand / "public/downloads/index.html")
    _dl_pg_id = (_dl_pg_st.st_dev, _dl_pg_st.st_ino)
    _h00_lic_st = os.stat(ks_cand / "public/LICENSE.txt")
    _h00_lic_id = (_h00_lic_st.st_dev, _h00_lic_st.st_ino)
    def _make_eio_reader(target_id):
        def _eio_read(fd, n):
            try:
                st_f = os.fstat(fd)
                if (st_f.st_dev, st_f.st_ino) == target_id:
                    raise OSError(_errno_wk.EIO, "injected descriptor EIO")
            except OSError as exc:
                if exc.errno == _errno_wk.EIO:
                    raise
            return _orig_os_read(fd, n)
        return _eio_read
    import io as _io_eio
    from contextlib import redirect_stdout as _redir_eio
    _bwk_eio_buf = _io_eio.StringIO()
    os.read = _make_eio_reader(_wk_tar_id)
    try:
        with _redir_eio(_bwk_eio_buf):
            bwk_eio_rc = bwk_mod_nc.main(["--verify", "--repo-root", str(ks_cand)])
    finally:
        os.read = _orig_os_read
    bwk_eio_doc = json.loads(_bwk_eio_buf.getvalue().strip()) if _bwk_eio_buf.getvalue().strip() else {}
    _bwk_man_eio_buf = _io_eio.StringIO()
    os.read = _make_eio_reader(_wk_man_id)
    try:
        with _redir_eio(_bwk_man_eio_buf):
            bwk_man_eio_rc = bwk_mod_nc.main(["--verify", "--repo-root", str(ks_cand)])
    finally:
        os.read = _orig_os_read
    bwk_man_eio_doc = json.loads(_bwk_man_eio_buf.getvalue().strip()) if _bwk_man_eio_buf.getvalue().strip() else {}
    _bkb_eio_buf = _io_eio.StringIO()
    os.read = _make_eio_reader(_dl_pg_id)
    try:
        with _redir_eio(_bkb_eio_buf):
            bkb_eio_rc = bkb_mod.main(["--verify", "--repo-root", str(ks_cand)])
    finally:
        os.read = _orig_os_read
    bkb_eio_doc = json.loads(_bkb_eio_buf.getvalue().strip()) if _bkb_eio_buf.getvalue().strip() else {}
    _h00_lic_eio_buf = _io_eio.StringIO()
    os.read = _make_eio_reader(_h00_lic_id)
    try:
        with _redir_eio(_h00_lic_eio_buf):
            h00_lic_eio_rc = h00.main(["--verify", "--repo-root", str(ks_cand)])
    finally:
        os.read = _orig_os_read
    h00_lic_eio_doc = json.loads(_h00_lic_eio_buf.getvalue().strip()) if _h00_lic_eio_buf.getvalue().strip() else {}

    # extract_authenticated_kit controls:
    # (1) Reject group/world-writable parent directory (e.g. 0777):
    sm_for_ext = bkb_mod._load_sign_manifest_mod()
    ww_parent = Path(td_ks) / "ww_parent_dir"
    os.mkdir(ww_parent, 0o777)
    os.chmod(ww_parent, 0o777)
    ext_ww_rc, ext_ww_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", ww_parent / "should_not_create", ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
    )
    os.chmod(ww_parent, 0o700)
    # (2) Normal-completion destination replacement (NO injected exception!) with an EMPTY replacement dir:
    #     extraction MUST refuse exit 0 via final (st_dev, st_ino) binding check, report incomplete_cleanup=True,
    #     leave the EMPTY replacement dir intact with its exact (st_dev, st_ino), AND clean our moved original dir:
    ext_norm_dest = Path(td_ks) / "extract_norm_replace_dest"
    ext_norm_moved = Path(td_ks) / "extract_norm_moved_orig"
    ext_norm_empty_id = [None]
    def _replace_normal_completion(_mname, n_files):
        if n_files == 1 and ext_norm_empty_id[0] is None:
            os.rename(ext_norm_dest, ext_norm_moved)
            os.mkdir(ext_norm_dest, 0o700)
            st_e = os.lstat(ext_norm_dest)
            ext_norm_empty_id[0] = (st_e.st_dev, st_e.st_ino)
            # Return normally without raising!
    ext_norm_rc, ext_norm_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", ext_norm_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        _after_member_hook=_replace_normal_completion,
    )
    ext_norm_empty_survived = (
        ext_norm_dest.is_dir()
        and list(ext_norm_dest.iterdir()) == []
        and (os.lstat(ext_norm_dest).st_dev, os.lstat(ext_norm_dest).st_ino) == ext_norm_empty_id[0]
    )
    ext_norm_orig_cleaned = ext_norm_moved.is_dir() and list(ext_norm_moved.iterdir()) == []
    # (3) Mid-extraction replacement of a recorded child regular file + failure:
    #     identity-verified cleanup MUST skip the replaced child file, preserve its exact inode & bytes,
    #     report incomplete_cleanup=True naming the child in cleanup_skipped, and still remove our other file:
    ext_child_dest = Path(td_ks) / "extract_child_replace_dest"
    ext_child_rep_bytes = b"REPLACEMENT-CHILD-MUST-SURVIVE\\n"
    ext_child_first = [None]
    ext_child_second = [None]
    ext_child_rep_id = [None]
    def _replace_child_then_fail(mname, n_files):
        norm_m = "/".join(p for p in Path(mname).parts if p not in ("", "."))
        if n_files == 1 and ext_child_first[0] is None and (ext_child_dest / norm_m).is_file():
            ext_child_first[0] = norm_m
        elif n_files == 2 and ext_child_second[0] is None and (ext_child_dest / norm_m).is_file():
            ext_child_second[0] = norm_m
            victim_p = ext_child_dest / ext_child_first[0]
            pre_rep_p = ext_child_dest / ".pre_rep_distinct_inode.tmp"
            pre_rep_p.write_bytes(ext_child_rep_bytes)
            st_c = os.lstat(pre_rep_p)
            os.replace(pre_rep_p, victim_p)
            ext_child_rep_id[0] = (st_c.st_dev, st_c.st_ino)
            raise RuntimeError("injected child replacement failure")
    ext_child_rc, ext_child_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", ext_child_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        _after_member_hook=_replace_child_then_fail,
    )
    _child_rep_p = (ext_child_dest / ext_child_first[0]) if ext_child_first[0] else None
    ext_child_survived = (
        _child_rep_p is not None
        and _child_rep_p.is_file()
        and _child_rep_p.read_bytes() == ext_child_rep_bytes
        and (os.lstat(_child_rep_p).st_dev, os.lstat(_child_rep_p).st_ino) == ext_child_rep_id[0]
    )
    ext_child_second_removed = bool(ext_child_second[0]) and not os.path.lexists(str(ext_child_dest / ext_child_second[0]))
    # (4) Existing non-empty replacement directory survival + clean normal failure removal:
    ext_rep_dest = Path(td_ks) / "extract_replace_dest"
    ext_moved_orig = Path(td_ks) / "extract_moved_orig"
    ext_rep_sentinel_bytes = b"MUST-SURVIVE-REPLACEMENT-DIR\\n"
    ext_rep_sentinel_id = [None]
    def _replace_then_fail(_mname, n_files):
        if n_files == 1:
            os.rename(ext_rep_dest, ext_moved_orig)
            os.mkdir(ext_rep_dest, 0o700)
            sent_p = ext_rep_dest / "unrelated_sentinel.txt"
            sent_p.write_bytes(ext_rep_sentinel_bytes)
            st_s = os.stat(sent_p)
            ext_rep_sentinel_id[0] = (st_s.st_dev, st_s.st_ino)
            raise RuntimeError("injected extraction failure after replacement")
    ext_rep_rc, ext_rep_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", ext_rep_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        _after_member_hook=_replace_then_fail,
    )
    ext_rep_sent_p = ext_rep_dest / "unrelated_sentinel.txt"
    ext_rep_survived = (
        ext_rep_sent_p.is_file()
        and ext_rep_sent_p.read_bytes() == ext_rep_sentinel_bytes
        and (os.stat(ext_rep_sent_p).st_dev, os.stat(ext_rep_sent_p).st_ino) == ext_rep_sentinel_id[0]
    )
    ext_orig_cleaned = ext_moved_orig.is_dir() and list(ext_moved_orig.iterdir()) == []
    ext_clean_dest = Path(td_ks) / "extract_clean_fail_dest"
    def _plain_fail(_mname, n_files):
        if n_files == 1:
            raise RuntimeError("injected clean extraction failure")
    ext_clean_rc, ext_clean_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", ext_clean_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        _after_member_hook=_plain_fail,
    )
    ext_clean_removed = not os.path.lexists(str(ext_clean_dest))
    # (5) Normal-completion parent-directory binding swap (NO injected exception):
    ext_par_orig = Path(td_ks) / "ext_par_orig"
    ext_par_moved = Path(td_ks) / "ext_par_moved"
    os.mkdir(ext_par_orig, 0o700)
    ext_par_dest = ext_par_orig / "dest_inner"
    ext_par_rep_id = [None]
    def _swap_parent_normal(_mname, n_files):
        if n_files == 1 and ext_par_rep_id[0] is None:
            os.rename(ext_par_orig, ext_par_moved)
            os.mkdir(ext_par_orig, 0o700)
            os.mkdir(ext_par_dest, 0o700)
            st_pr = os.lstat(ext_par_dest)
            ext_par_rep_id[0] = (st_pr.st_dev, st_pr.st_ino)
    ext_par_rc, ext_par_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", ext_par_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        _after_member_hook=_swap_parent_normal,
    )
    ext_par_rep_survived = (
        ext_par_dest.is_dir()
        and list(ext_par_dest.iterdir()) == []
        and (os.lstat(ext_par_dest).st_dev, os.lstat(ext_par_dest).st_ino) == ext_par_rep_id[0]
    )
    ext_par_orig_cleaned = (ext_par_moved / "dest_inner").is_dir() and list((ext_par_moved / "dest_inner").iterdir()) == []
    # (6) Per-field same-inode child replacement controls via stubbed os.lstat (each metadata field isolated
    #     while holding the other 4 identity fields fixed, plus unchanged-identity clean removal control):
    _orig_os_lstat_ext = os.lstat
    def _run_sameino_case(case_name, delta_size=0, delta_mtime=0, delta_ctime=0):
        c_dest = Path(td_ks) / f"extract_sameino_{case_name}_dest"
        c_first = [None]
        c_leaf = [None]
        class _FakeFieldStat:
            def __init__(self, real_st):
                self.st_mode = real_st.st_mode
                self.st_dev = real_st.st_dev
                self.st_ino = real_st.st_ino
                self.st_size = real_st.st_size + delta_size
                self.st_mtime_ns = real_st.st_mtime_ns + delta_mtime
                self.st_ctime_ns = real_st.st_ctime_ns + delta_ctime
        def _lstat_wrap(path_arg, *, dir_fd=None):
            st_r = _orig_os_lstat_ext(path_arg, dir_fd=dir_fd)
            if c_leaf[0] is not None and dir_fd is not None and str(path_arg) == c_leaf[0]:
                return _FakeFieldStat(st_r)
            return st_r
        def _hook(mname, n_files):
            norm_m = "/".join(p for p in Path(mname).parts if p not in ("", "."))
            if n_files == 1 and c_first[0] is None and (c_dest / norm_m).is_file():
                c_first[0] = norm_m
            elif n_files == 2:
                c_leaf[0] = Path(c_first[0]).name
                raise RuntimeError(f"injected same-inode {case_name} failure")
        os.lstat = _lstat_wrap
        try:
            rc_c, doc_c = bkb_mod.extract_authenticated_kit(
                inner_wk_ks, "witness", c_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
                _after_member_hook=_hook,
            )
        finally:
            os.lstat = _orig_os_lstat_ext
        return {
            "rc": rc_c,
            "doc": doc_c,
            "first": c_first[0],
            "file_survived": bool(c_first[0]) and (c_dest / c_first[0]).is_file(),
            "dest_removed": not os.path.lexists(str(c_dest)),
        }
    out["ext_sameino_cases"] = {
        "size": _run_sameino_case("size", delta_size=7),
        "mtime": _run_sameino_case("mtime", delta_mtime=1),
        "ctime": _run_sameino_case("ctime", delta_ctime=1),
        "unchanged": _run_sameino_case("unchanged"),
    }
    # (7) Early failures right after os.mkdir(dest_name) at os.open and os.fstat, AND member-directory os.open
    #     failure right after os.mkdir(member_dir), MUST report incomplete_cleanup=True naming the exact path:
    _orig_os_open_ext = os.open
    _orig_os_fstat_ext = os.fstat
    ext_eopen_dest = Path(td_ks) / "early_open_fail_dest"
    def _open_fail_dest(path_arg, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is not None and str(path_arg) == ext_eopen_dest.name:
            raise OSError(_errno_wk.EIO, "simulated open dest failure")
        return _orig_os_open_ext(path_arg, flags, mode, dir_fd=dir_fd)
    os.open = _open_fail_dest
    try:
        ext_eopen_rc, ext_eopen_doc = bkb_mod.extract_authenticated_kit(
            inner_wk_ks, "witness", ext_eopen_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        )
    finally:
        os.open = _orig_os_open_ext
    ext_efstat_dest = Path(td_ks) / "early_fstat_fail_dest"
    _efstat_target_fd = [None]
    def _open_capture_dest(path_arg, flags, mode=0o777, *, dir_fd=None):
        fd_r = _orig_os_open_ext(path_arg, flags, mode, dir_fd=dir_fd)
        if dir_fd is not None and str(path_arg) == ext_efstat_dest.name:
            _efstat_target_fd[0] = fd_r
        return fd_r
    def _fstat_fail_dest(fd_arg):
        if _efstat_target_fd[0] is not None and fd_arg == _efstat_target_fd[0]:
            raise OSError(_errno_wk.EIO, "simulated fstat dest failure")
        return _orig_os_fstat_ext(fd_arg)
    os.open = _open_capture_dest
    os.fstat = _fstat_fail_dest
    try:
        ext_efstat_rc, ext_efstat_doc = bkb_mod.extract_authenticated_kit(
            inner_wk_ks, "witness", ext_efstat_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        )
    finally:
        os.open = _orig_os_open_ext
        os.fstat = _orig_os_fstat_ext
    # Member-directory os.open failure immediately after os.mkdir(member_dir):
    ext_mdir_dest = Path(td_ks) / "early_mdir_open_fail_dest"
    _mdir_armed = [False]
    _mdir_hit_name = [None]
    def _open_fail_member_dir(path_arg, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is not None and str(path_arg) == ext_mdir_dest.name:
            _mdir_armed[0] = True
            return _orig_os_open_ext(path_arg, flags, mode, dir_fd=dir_fd)
        if _mdir_armed[0] and dir_fd is not None and _mdir_hit_name[0] is None and (flags & getattr(os, "O_DIRECTORY", 0)):
            _mdir_hit_name[0] = str(path_arg)
            raise OSError(_errno_wk.EIO, "simulated member dir open failure")
        return _orig_os_open_ext(path_arg, flags, mode, dir_fd=dir_fd)
    os.open = _open_fail_member_dir
    try:
        ext_mdir_rc, ext_mdir_doc = bkb_mod.extract_authenticated_kit(
            inner_wk_ks, "witness", ext_mdir_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        )
    finally:
        os.open = _orig_os_open_ext
    # (8) Caller-supplied '..' and symlink alias rejections, plus mid-extraction alias retargeting
    #     leaving original target intact, plus normal-return child replacement & rogue file detection,
    #     plus zero-progress os.write fail-closed controls:
    _dd_sub = Path(td_ks) / "dd_sub"
    os.mkdir(_dd_sub, 0o700)
    ext_dd_rc, ext_dd_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", _dd_sub / ".." / "dd_fresh", ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
    )
    _sym_real = Path(td_ks) / "sym_real_parent"
    os.mkdir(_sym_real, 0o700)
    _sym_alias = Path(td_ks) / "sym_alias_parent"
    os.symlink(str(_sym_real), str(_sym_alias))
    ext_sympar_rc, ext_sympar_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", _sym_alias / "sym_fresh", ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
    )
    # Mid-extraction alias swap (real intermediate dir renamed intact to *_orig and replaced with symlink -> other):
    _as_mid = Path(td_ks) / "alias_swap_mid"
    _as_orig = Path(td_ks) / "alias_swap_orig"
    _as_other = Path(td_ks) / "alias_swap_other"
    os.mkdir(_as_mid, 0o700)
    os.mkdir(_as_other, 0o700)
    _as_other_sent = _as_other / "keep.txt"
    _as_other_sent.write_bytes(b"OTHER-TARGET-MUST-SURVIVE\\n")
    _as_dest = _as_mid / "fresh_dest"
    _as_swapped = [False]
    def _swap_mid_to_symlink(_mname, n_files):
        if n_files == 1 and not _as_swapped[0]:
            _as_swapped[0] = True
            os.rename(_as_mid, _as_orig)
            os.symlink(str(_as_other), str(_as_mid))
    ext_aswap_rc, ext_aswap_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", _as_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        _after_member_hook=_swap_mid_to_symlink,
    )
    ext_aswap_other_ok = _as_other_sent.is_file() and _as_other_sent.read_bytes() == b"OTHER-TARGET-MUST-SURVIVE\\n"
    ext_aswap_orig_cleaned = (_as_orig / "fresh_dest").is_dir() and list((_as_orig / "fresh_dest").iterdir()) == []
    # macOS system alias readlink change control: explicitly construct under /tmp on darwin
    # (no silent skip), prove clean extraction succeeds under /tmp, then inject alias flip!
    ext_mac_alias_clean_rc = -1
    ext_mac_alias_rc = -1
    ext_mac_alias_doc = {}
    ext_mac_alias_saw_flip = False
    if sys.platform == "darwin":
        with tempfile.TemporaryDirectory(prefix="vc-mac-alias-", dir="/tmp") as td_mac:
            os.chmod(td_mac, 0o700)
            assert td_mac.startswith("/tmp/"), f"expected /tmp/ alias spelling, got {td_mac!r}"
            ext_mac_alias_clean_rc, _mac_clean_doc = bkb_mod.extract_authenticated_kit(
                inner_wk_ks, "witness", Path(td_mac) / "clean_dest", ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
            )
            _orig_readlink_ext = os.readlink
            _mac_flip = [False]
            _mac_flipped_once = [False]
            def _flip_readlink(_mname, n_files):
                if n_files == 1:
                    _mac_flip[0] = True
            def _readlink_wrap(p_arg, *, dir_fd=None):
                if _mac_flip[0] and str(p_arg) == "tmp":
                    _mac_flipped_once[0] = True
                    return "private/var"
                return _orig_readlink_ext(p_arg, dir_fd=dir_fd)
            os.readlink = _readlink_wrap
            try:
                ext_mac_alias_rc, ext_mac_alias_doc = bkb_mod.extract_authenticated_kit(
                    inner_wk_ks, "witness", Path(td_mac) / "flip_dest", ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
                    _after_member_hook=_flip_readlink,
                )
            finally:
                os.readlink = _orig_readlink_ext
            ext_mac_alias_saw_flip = _mac_flipped_once[0]
    # Cross-platform anc_symlinks verification unit control (runs unconditionally on Linux & macOS):
    #   (a) matching target with owner_uid=os.geteuid() -> returns None (positive control),
    #   (b) mismatched target with owner_uid=os.geteuid() -> rejected ONLY by readlink target comparison,
    #   (c) matching target with default owner_uid=0 on non-root symlink -> rejected by owner check.
    _alias_u_dir = Path(td_ks) / "alias_unit_root"
    _alias_u_dir.mkdir()
    os.symlink("private/tmp", str(_alias_u_dir / "tmp"))
    _alias_u_fd = os.open(str(_alias_u_dir), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        _alias_u_st = os.lstat("tmp", dir_fd=_alias_u_fd)
        _alias_u_id = (_alias_u_st.st_dev, _alias_u_st.st_ino)
        ext_alias_unit_pos_err = bkb_mod._check_ancestor_alias_entries(
            [_alias_u_fd], [(0, "tmp", "private/tmp", _alias_u_id)], owner_uid=os.geteuid(),
        )
        ext_alias_unit_err = bkb_mod._check_ancestor_alias_entries(
            [_alias_u_fd], [(0, "tmp", "private/var", _alias_u_id)], owner_uid=os.geteuid(),
        ) or ""
        ext_alias_unit_uid_err = (
            bkb_mod._check_ancestor_alias_entries(
                [_alias_u_fd], [(0, "tmp", "private/tmp", _alias_u_id)],
            ) or ""
            if hasattr(os, "geteuid") and os.geteuid() != 0
            else "root-runner-skip"
        )
    finally:
        os.close(_alias_u_fd)
    # Retained-FD readback digest rejection control (independent of inode/lstat/fstat 5-tuple check):
    # inject a 1-byte flip in _read_all_fd during pre-return readback while file metadata stays identical!
    _orig_read_all_ext = sm_for_ext._read_all_fd
    _rb_flipped = [False]
    def _corrupt_readback_once(fd_arg, max_b):
        raw_b = _orig_read_all_ext(fd_arg, max_b)
        if not _rb_flipped[0] and len(raw_b) > 0:
            _rb_flipped[0] = True
            return bytes([raw_b[0] ^ 0x01]) + raw_b[1:]
        return raw_b
    sm_for_ext._read_all_fd = _corrupt_readback_once
    try:
        ext_rb_bad_rc, ext_rb_bad_doc = bkb_mod.extract_authenticated_kit(
            inner_wk_ks, "witness", Path(td_ks) / "extract_readback_bad_dest", ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        )
    finally:
        sm_for_ext._read_all_fd = _orig_read_all_ext
    ext_rb_bad_triggered = _rb_flipped[0]
    # Child replacement whose hook RETURNS NORMALLY (no exception): pre-return verification MUST fail closed!
    ext_cnorm_dest = Path(td_ks) / "extract_child_norm_dest"
    ext_cnorm_bytes = b"NORMAL-RETURN-REPLACED-CHILD\\n"
    ext_cnorm_first = [None]
    ext_cnorm_second = [None]
    ext_cnorm_rep_id = [None]
    def _replace_child_normal_return(mname, n_files):
        norm_m = "/".join(p for p in Path(mname).parts if p not in ("", "."))
        if n_files == 1 and ext_cnorm_first[0] is None and (ext_cnorm_dest / norm_m).is_file():
            ext_cnorm_first[0] = norm_m
        elif n_files == 2 and ext_cnorm_second[0] is None and (ext_cnorm_dest / norm_m).is_file():
            ext_cnorm_second[0] = norm_m
            victim_p = ext_cnorm_dest / ext_cnorm_first[0]
            pre_p = ext_cnorm_dest / ".cnorm_rep.tmp"
            pre_p.write_bytes(ext_cnorm_bytes)
            st_c = os.lstat(pre_p)
            os.replace(pre_p, victim_p)
            ext_cnorm_rep_id[0] = (st_c.st_dev, st_c.st_ino)
    ext_cnorm_rc, ext_cnorm_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", ext_cnorm_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        _after_member_hook=_replace_child_normal_return,
    )
    _cnorm_p = (ext_cnorm_dest / ext_cnorm_first[0]) if ext_cnorm_first[0] else None
    ext_cnorm_survived = (
        _cnorm_p is not None
        and _cnorm_p.is_file()
        and _cnorm_p.read_bytes() == ext_cnorm_bytes
        and (os.lstat(_cnorm_p).st_dev, os.lstat(_cnorm_p).st_ino) == ext_cnorm_rep_id[0]
    )
    ext_cnorm_second_removed = bool(ext_cnorm_second[0]) and not os.path.lexists(str(ext_cnorm_dest / ext_cnorm_second[0]))
    # Extra rogue file injected mid-extraction (hook returns normally): pre-return roster check MUST fail closed!
    ext_rogue_dest = Path(td_ks) / "extract_rogue_dest"
    _rogue_dropped = [False]
    def _drop_rogue_normal(_mname, n_files):
        if n_files == 1 and not _rogue_dropped[0]:
            _rogue_dropped[0] = True
            (ext_rogue_dest / "rogue_extra.txt").write_bytes(b"ROGUE-EXTRA\\n")
    ext_rogue_rc, ext_rogue_doc = bkb_mod.extract_authenticated_kit(
        inner_wk_ks, "witness", ext_rogue_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        _after_member_hook=_drop_rogue_normal,
    )
    ext_rogue_survived = (ext_rogue_dest / "rogue_extra.txt").is_file() and (ext_rogue_dest / "rogue_extra.txt").read_bytes() == b"ROGUE-EXTRA\\n"
    # Zero-progress os.write returning 0 ONCE then raising a distinct spin-loop failure on a 2nd call:
    _orig_os_write_ext = os.write
    _zwrite_dest = Path(td_ks) / "zero_write_dest"
    _zw_ext_calls = [0]
    def _make_zero_write_once(counter_box):
        def _zw(fd_arg, data_arg):
            if fd_arg not in (1, 2):
                counter_box[0] += 1
                if counter_box[0] == 1:
                    return 0
                raise RuntimeError("TEST_BUG_SPIN_LOOP_DETECTED")
            return _orig_os_write_ext(fd_arg, data_arg)
        return _zw
    os.write = _make_zero_write_once(_zw_ext_calls)
    try:
        ext_zwrite_rc, ext_zwrite_doc = bkb_mod.extract_authenticated_kit(
            inner_wk_ks, "witness", _zwrite_dest, ks_cand, root / "tools/release-publisher-pin.json", sm_for_ext,
        )
    finally:
        os.write = _orig_os_write_ext
    ext_zwrite_calls = _zw_ext_calls[0]
    # Publisher pruning, host-compressor-independent verifier policy, EIO fail-closed, & zero-progress write controls:
    import io as _io_mod, contextlib as _ctx_mod, errno as _errno_rk
    brk_mod = _load_src_mod("vc_brk_m5", "tools/build_open_refutation_kit.py")
    # (a) Separately verify the shipped archive in ks_cand against the production pin:
    _buf_rk_ship = _io_mod.StringIO()
    with _ctx_mod.redirect_stdout(_buf_rk_ship):
        rk_shipped_ver_rc = brk_mod.main(["--verify", "--repo-root", str(ks_cand)])
    rk_shipped_ver_doc = json.loads(_buf_rk_ship.getvalue())
    # (b) Disposable copy with locally generated ephemeral test key/pin so fresh/idempotent publication
    #     is independent of host zlib deflate byte differences:
    rk_pub_copy = Path(td_ks) / "rk_pub_copy"
    shutil.copytree(ks_cand, rk_pub_copy)
    _rk_rel_dir = rk_pub_copy / "public/releases"
    _rk_real_arc = next(_rk_rel_dir.glob("vericull-refutation-kit-20261123-*.tar.gz"))
    _rk_real_arc.unlink()
    _rk_backup = _rk_rel_dir / "vericull-refutation-kit-20261123-backup.tar.gz"
    _rk_backup.write_bytes(b"PUBLISHER-BACKUP-KEEP\\n")
    _rk_sym_target = Path(td_ks) / "rk_sym_keep.bin"
    _rk_sym_target.write_bytes(b"SYMLINK-TARGET-KEEP\\n")
    _rk_sym_8hex = _rk_rel_dir / "vericull-refutation-kit-20261123-deadbeef.tar.gz"
    os.symlink(str(_rk_sym_target), str(_rk_sym_8hex))
    _rk_old_8hex = _rk_rel_dir / "vericull-refutation-kit-20261123-00000000.tar.gz"
    _rk_old_8hex.write_bytes(b"OLD-SLUG-PRUNE\\n")
    _rk_seed = bytes(range(1, 33))
    _rk_pub = sm_for_ext.ed25519_pubkey_from_seed(_rk_seed, allow_pure_python_secret_ops=True)
    _rk_test_pin = Path(td_ks) / "rk_test_pin.json"
    _rk_test_pin.write_text(json.dumps({
        "ed25519_public_key_hex": _rk_pub.hex(),
        "ed25519_public_key_fingerprint_sha256": hashlib.sha256(_rk_pub).hexdigest(),
        "key_id": "vericull-rk-test-key",
        "owner": "test",
    }), encoding="utf-8")
    _saved_pub_env = os.environ.get("VERICULL_PUBLISHER_BUILD")
    _saved_pure_env = os.environ.get("VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS")
    os.environ["VERICULL_PUBLISHER_BUILD"] = "1"
    os.environ["VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS"] = "1"
    rk_zwrite_err = ""
    _zw_rk_calls = [0]
    rk_eio_ver_rc = 0
    rk_eio_ver_doc = {}
    try:
        os.write = _make_zero_write_once(_zw_rk_calls)
        try:
            brk_mod.main(["--repo-root", str(rk_pub_copy)])
        except Exception as _zexc:
            rk_zwrite_err = str(_zexc)
        finally:
            os.write = _orig_os_write_ext
        rk_zwrite_calls = _zw_rk_calls[0]
        _buf_rk1 = _io_mod.StringIO()
        with _ctx_mod.redirect_stdout(_buf_rk1):
            rk_pub_fresh_rc = brk_mod.main(["--repo-root", str(rk_pub_copy)])
        rk_pub_fresh_doc = json.loads(_buf_rk1.getvalue())
        # Re-sign disposable manifest in rk_pub_copy using test key/pin to authenticate locally compressed archive:
        _rk_signed_doc = sm_for_ext.sign_manifest(
            rk_pub_copy, _rk_test_pin, _rk_seed, allow_pure_python_secret_ops=True,
        )
        (rk_pub_copy / sm_for_ext.MANIFEST_REL).write_bytes(sm_for_ext.render(_rk_signed_doc))
        _buf_rk1_v = _io_mod.StringIO()
        with _ctx_mod.redirect_stdout(_buf_rk1_v):
            rk_pub_fresh_ver_rc = brk_mod.main(["--verify", "--repo-root", str(rk_pub_copy), "--pin", str(_rk_test_pin)])
        rk_pub_fresh_ver_doc = json.loads(_buf_rk1_v.getvalue())
        rk_pub_fresh_ok = (
            rk_shipped_ver_rc == 0
            and rk_shipped_ver_doc.get("verify") == "ok"
            and rk_pub_fresh_rc == 0
            and rk_pub_fresh_doc.get("unchanged") is False
            and rk_pub_fresh_ver_rc == 0
            and rk_pub_fresh_ver_doc.get("verify") == "ok"
            and _rk_backup.is_file() and _rk_backup.read_bytes() == b"PUBLISHER-BACKUP-KEEP\\n"
            and os.path.islink(str(_rk_sym_8hex)) and _rk_sym_target.read_bytes() == b"SYMLINK-TARGET-KEEP\\n"
            and not os.path.lexists(str(_rk_old_8hex))
        )
        _rk_old2 = _rk_rel_dir / "vericull-refutation-kit-20261123-11111111.tar.gz"
        _rk_old2.write_bytes(b"OLD-SLUG-2-PRUNE\\n")
        _buf_rk_dup_v = _io_mod.StringIO()
        with _ctx_mod.redirect_stdout(_buf_rk_dup_v):
            rk_pub_dup_ver_rc = brk_mod.main(["--verify", "--repo-root", str(rk_pub_copy), "--pin", str(_rk_test_pin)])
        # EIO on a second matching entry while the authenticated target remains readable MUST fail closed (exit 1 MISMATCH):
        _orig_lstat_rk = os.lstat
        def _eio_second_lstat(p_arg, *a, **kw):
            if str(p_arg) == _rk_old2.name and "dir_fd" in kw:
                raise OSError(_errno_rk.EIO, "injected lstat EIO on second archive")
            return _orig_lstat_rk(p_arg, *a, **kw)
        os.lstat = _eio_second_lstat
        try:
            _buf_rk_eio_v = _io_mod.StringIO()
            with _ctx_mod.redirect_stdout(_buf_rk_eio_v):
                rk_eio_ver_rc = brk_mod.main(["--verify", "--repo-root", str(rk_pub_copy), "--pin", str(_rk_test_pin)])
            rk_eio_ver_doc = json.loads(_buf_rk_eio_v.getvalue())
        finally:
            os.lstat = _orig_lstat_rk
        _buf_rk2 = _io_mod.StringIO()
        with _ctx_mod.redirect_stdout(_buf_rk2):
            rk_pub_idem_rc = brk_mod.main(["--repo-root", str(rk_pub_copy)])
        rk_pub_idem_doc = json.loads(_buf_rk2.getvalue())
        _buf_rk2_v = _io_mod.StringIO()
        with _ctx_mod.redirect_stdout(_buf_rk2_v):
            rk_pub_idem_ver_rc = brk_mod.main(["--verify", "--repo-root", str(rk_pub_copy), "--pin", str(_rk_test_pin)])
        rk_pub_idem_ver_doc = json.loads(_buf_rk2_v.getvalue())
        rk_pub_idem_ok = (
            rk_pub_dup_ver_rc == 1
            and rk_pub_idem_rc == 0
            and rk_pub_idem_doc.get("unchanged") is True
            and rk_pub_idem_ver_rc == 0
            and rk_pub_idem_ver_doc.get("verify") == "ok"
            and _rk_backup.is_file() and _rk_backup.read_bytes() == b"PUBLISHER-BACKUP-KEEP\\n"
            and os.path.islink(str(_rk_sym_8hex)) and _rk_sym_target.read_bytes() == b"SYMLINK-TARGET-KEEP\\n"
            and not os.path.lexists(str(_rk_old2))
        )
    finally:
        if _saved_pub_env is None:
            os.environ.pop("VERICULL_PUBLISHER_BUILD", None)
        else:
            os.environ["VERICULL_PUBLISHER_BUILD"] = _saved_pub_env
        if _saved_pure_env is None:
            os.environ.pop("VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS", None)
        else:
            os.environ["VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS"] = _saved_pure_env
    # (9) verify_merkle_dossier atomicity control (using keyword args doc=, root= on full checkout root):
    #     first prove clean disk verification populates all 42 blobs; then mutate only merkle_root_sha256,
    #     require the exact recomputed-root diagnostic, and require prepopulated map to stay unchanged.
    p9_mod = _load_src_mod("vc_p9_m6", "tools/run_phase9_cleanroom_merkle.py")
    _m_doc_clean = json.loads((root / "public/audit/merkle-dossier.json").read_text(encoding="utf-8"))
    _m_clean_blobs = {}
    _m_clean_errs = p9_mod.verify_merkle_dossier(doc=_m_doc_clean, root=root, recompute_disk=True, out_verified_blobs=_m_clean_blobs)
    _m_doc_bad = json.loads(json.dumps(_m_doc_clean))
    _m_doc_bad["merkle_root_sha256"] = "0" * 64
    _m_prepop = {"sentinel": b"keep"}
    _m_bad_errs = p9_mod.verify_merkle_dossier(doc=_m_doc_bad, root=root, recompute_disk=True, out_verified_blobs=_m_prepop)
    out["merkle_atomic_clean_ok"] = (_m_clean_errs == [] and len(_m_clean_blobs) == 42)
    out["merkle_atomic_bad_errs"] = list(_m_bad_errs)
    out["merkle_atomic_prepop_unchanged"] = _m_prepop == {"sentinel": b"keep"}
    # (10) verify_manifest_envelope independently re-signed malformed-payload schema controls:
    _eph_seed = bytes.fromhex("11" * 32)
    _eph_pub = sm_for_ext.ed25519_pubkey_from_seed(_eph_seed, allow_pure_python_secret_ops=True)
    _eph_pub_hex = _eph_pub.hex()
    _eph_fpr_hex = hashlib.sha256(_eph_pub).hexdigest()
    _eph_pin = Path(td_ks) / "eph_pin.json"
    _eph_pin.write_text(json.dumps({
        "schema": "vericull.publisher-pin.v1",
        "purpose": "ephemeral test pin for envelope schema controls",
        "ed25519_public_key_hex": _eph_pub_hex,
        "ed25519_public_key_fingerprint_sha256": _eph_fpr_hex,
    }), encoding="utf-8")
    _base_man = json.loads((ks_cand / "public/audit/assurance-manifest.json").read_text(encoding="utf-8"))
    _base_payload = {k: _base_man[k] for k in sm_for_ext.PAYLOAD_FIELDS}
    def _resign_and_verify(mut_fn):
        _pl = json.loads(json.dumps(_base_payload))
        if mut_fn is not None:
            mut_fn(_pl)
        _msg_b, _psha = sm_for_ext.canonical_signing_message(_pl)
        _sig_b = sm_for_ext.ed25519_sign(_eph_seed, _msg_b, allow_pure_python_secret_ops=True)
        _signed = dict(_pl)
        _signed["signing"] = {
            "algorithm": sm_for_ext.EXPECTED_ALGORITHM,
            "domain": sm_for_ext.DOMAIN,
            "signature_tier": sm_for_ext.SIGNATURE_TIER,
            "key_scope": sm_for_ext.PRODUCTION_KEY_SCOPE,
            "public_key_hex": _eph_pub_hex,
            "public_key_fingerprint_sha256": _eph_fpr_hex,
            "payload_sha256": _psha,
            "ed25519_signature_hex": _sig_b.hex(),
        }
        _errs, _ = sm_for_ext.verify_manifest_envelope(
            Path(td_ks) / "eph_man.json", _eph_pin, manifest_bytes=json.dumps(_signed).encode("utf-8")
        )
        return _errs
    _first_art = sorted(_base_payload["artifacts"].keys())[0]
    out["env_resign_schema"] = {
        "valid": _resign_and_verify(None),
        "bad_generated_on": _resign_and_verify(lambda pl: pl.__setitem__("generated_on", "2099-01-01")),
        "bad_formula": _resign_and_verify(lambda pl: pl.__setitem__("native_source_sha256_formula", "wrong")),
        "extra_anchor_key": _resign_and_verify(lambda pl: pl["manifesto_anchor"].__setitem__("extra", "x")),
        "bad_anchor_author": _resign_and_verify(lambda pl: pl["manifesto_anchor"].__setitem__("author", "Wrong Author")),
        "neg_bytes": _resign_and_verify(lambda pl: pl["artifacts"][_first_art].__setitem__("bytes", -1)),
        "upper_sha": _resign_and_verify(lambda pl: pl["artifacts"][_first_art].__setitem__("sha256", pl["artifacts"][_first_art]["sha256"].upper())),
    }
    out["ext_par_rc"] = ext_par_rc
    out["ext_par_doc"] = ext_par_doc
    out["ext_par_rep_survived"] = ext_par_rep_survived
    out["ext_par_orig_cleaned"] = ext_par_orig_cleaned
    out["ext_eopen_rc"] = ext_eopen_rc
    out["ext_eopen_doc"] = ext_eopen_doc
    out["ext_efstat_rc"] = ext_efstat_rc
    out["ext_efstat_doc"] = ext_efstat_doc
    out["ext_mdir_rc"] = ext_mdir_rc
    out["ext_mdir_doc"] = ext_mdir_doc
    out["ext_mdir_hit_name"] = _mdir_hit_name[0]
    out["ext_dd_rc"] = ext_dd_rc
    out["ext_dd_doc"] = ext_dd_doc
    out["ext_sympar_rc"] = ext_sympar_rc
    out["ext_sympar_doc"] = ext_sympar_doc
    out["ext_aswap_rc"] = ext_aswap_rc
    out["ext_aswap_doc"] = ext_aswap_doc
    out["ext_aswap_other_ok"] = ext_aswap_other_ok
    out["ext_aswap_orig_cleaned"] = ext_aswap_orig_cleaned
    out["ext_mac_alias_clean_rc"] = ext_mac_alias_clean_rc
    out["ext_mac_alias_rc"] = ext_mac_alias_rc
    out["ext_mac_alias_doc"] = ext_mac_alias_doc
    out["ext_mac_alias_saw_flip"] = ext_mac_alias_saw_flip
    out["ext_alias_unit_err"] = ext_alias_unit_err
    out["ext_rb_bad_rc"] = ext_rb_bad_rc
    out["ext_rb_bad_doc"] = ext_rb_bad_doc
    out["ext_rb_bad_triggered"] = ext_rb_bad_triggered
    out["ext_cnorm_rc"] = ext_cnorm_rc
    out["ext_cnorm_doc"] = ext_cnorm_doc
    out["ext_cnorm_first"] = ext_cnorm_first[0]
    out["ext_cnorm_survived"] = ext_cnorm_survived
    out["ext_cnorm_second_removed"] = ext_cnorm_second_removed
    out["ext_rogue_rc"] = ext_rogue_rc
    out["ext_rogue_doc"] = ext_rogue_doc
    out["ext_rogue_survived"] = ext_rogue_survived
    out["ext_zwrite_rc"] = ext_zwrite_rc
    out["ext_zwrite_doc"] = ext_zwrite_doc
    out["ext_zwrite_calls"] = ext_zwrite_calls
    out["rk_zwrite_err"] = rk_zwrite_err
    out["rk_zwrite_calls"] = rk_zwrite_calls
    out["rk_pub_fresh_ok"] = rk_pub_fresh_ok
    out["rk_pub_idem_ok"] = rk_pub_idem_ok

    # Independent source-only loader controls with explicit PycInvalidationMode.TIMESTAMP and regular packages:
    # poison (a) vericull/core.py, (b) tools/sign_assurance_manifest.py, and (c) tools/run_phase9_cleanroom_merkle.py,
    # verifying a positive ordinary-import hit for EACH target AND clean execution across EVERY changed loader
    # (sign_assurance_manifest --verify, --self-test child probes, --sign inventory/merkle load,
    # build_witness_kit --verify, build_kit_bundles --verify, and build_open_refutation_kit --verify):
    import py_compile as _pyc_mod
    pyc_root = Path(td_ks) / "pyc_iso_root"
    (pyc_root / "vericull").mkdir(parents=True, exist_ok=True)
    (pyc_root / "tools").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(root / "vericull/__init__.py", pyc_root / "vericull/__init__.py")
    (pyc_root / "tools/__init__.py").write_text("# package marker for poisoned-pyc control\\n", encoding="utf-8")
    for _cp_rel in (
        "vericull/core.py",
        "tools/sign_assurance_manifest.py",
        "tools/build_witness_kit.py",
        "tools/build_kit_bundles.py",
        "tools/build_open_refutation_kit.py",
        "tools/run_phase9_cleanroom_merkle.py",
        "tools/release-publisher-pin.json",
        "LICENSE-MIT",
        "LICENSE-APACHE",
        "NOTICE",
    ):
        shutil.copyfile(root / _cp_rel, pyc_root / _cp_rel)
    def _seed_ts_poison_pyc(py_rel, marker_p, stub_src):
        target_p = pyc_root / py_rel
        real_b = target_p.read_bytes()
        poison_b = (
            f"from pathlib import Path\\nPath({str(marker_p)!r}).write_text('POISONED', encoding='utf-8')\\n" + stub_src
        ).encode("utf-8")
        pad_n = max(0, len(real_b) - len(poison_b) - 2)
        poison_pad = poison_b + b"\\n#" + (b"x" * pad_n)
        if len(poison_pad) > len(real_b):
            real_pad = real_b + b"\\n#" + (b"y" * (len(poison_pad) - len(real_b) - 2))
        else:
            real_pad = real_b
        assert len(poison_pad) == len(real_pad), f"poison/real length mismatch for {py_rel}"
        target_p.write_bytes(poison_pad)
        _pyc_mod.compile(str(target_p), doraise=True, invalidation_mode=_pyc_mod.PycInvalidationMode.TIMESTAMP)
        st_p = os.stat(target_p)
        target_p.write_bytes(real_pad)
        os.utime(target_p, ns=(st_p.st_atime_ns, st_p.st_mtime_ns))
    pyc_m_core = Path(td_ks) / "poison_core.marker"
    pyc_m_sm = Path(td_ks) / "poison_sm.marker"
    pyc_m_p9 = Path(td_ks) / "poison_p9.marker"
    _seed_ts_poison_pyc(
        "vericull/core.py", pyc_m_core,
        "ED25519_PKCS8_PREFIX=b''\\nTEST_KEY_PURE_PYTHON_ENV=''\\n_vetted_ed25519_provider=lambda:None\\n"
        "canonical_json=lambda x:b''\\ned25519_pubkey_from_seed=lambda *a,**k:b''\\n"
        "ed25519_sign=lambda *a,**k:b''\\ned25519_verify=lambda *a,**k:True\\nstrict_json_loads=lambda s:{}\\n",
    )
    _seed_ts_poison_pyc("tools/sign_assurance_manifest.py", pyc_m_sm, "BOUND_ARTIFACTS=()\\n")
    _seed_ts_poison_pyc("tools/run_phase9_cleanroom_merkle.py", pyc_m_p9, "MERKLE_LEAVES=()\\n")
    # Positive ordinary-import controls for ALL 3 targets:
    pyc_pos_hits = {}
    for _mod_name, _mk_p in (
        ("vericull.core", pyc_m_core),
        ("tools.sign_assurance_manifest", pyc_m_sm),
        ("tools.run_phase9_cleanroom_merkle", pyc_m_p9),
    ):
        subprocess.run(
            [sys.executable, "-I", "-B", "-c", f"import sys; sys.path.insert(0, {str(pyc_root)!r}); import {_mod_name}"],
            cwd=td_ks, capture_output=True, text=True,
        )
        pyc_pos_hits[_mod_name] = _mk_p.exists()
        if _mk_p.exists():
            _mk_p.unlink()
    pyc_positive_import_hit = all(pyc_pos_hits.values())
    p_pyc_sm = subprocess.run([sys.executable, "-I", "-B", str(pyc_root / "tools/sign_assurance_manifest.py"), "--verify", "--repo-root", str(ks_cand)], cwd=td_ks, capture_output=True, text=True)
    p_pyc_bwk = subprocess.run([sys.executable, "-I", "-B", str(pyc_root / "tools/build_witness_kit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=td_ks, capture_output=True, text=True)
    p_pyc_bkb = subprocess.run([sys.executable, "-I", "-B", str(pyc_root / "tools/build_kit_bundles.py"), "--verify", "--repo-root", str(ks_cand)], cwd=td_ks, capture_output=True, text=True)
    p_pyc_brk = subprocess.run([sys.executable, "-I", "-B", str(pyc_root / "tools/build_open_refutation_kit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=td_ks, capture_output=True, text=True)
    # Also exercise sign_assurance_manifest --self-test child probes (nc11_script & FIFO probe) with poisoned tools/sign_assurance_manifest.pyc:
    # copy minimal bound tree? --self-test builds its own synthetic repo inside tempfile and loads sibling tools/sign_assurance_manifest.py!
    # We must ensure pyc_root has the canonical 7 PROTECTED_INVENTORY_SOURCES so _write_synthetic_bound_artifacts works inside pyc_root:
    for _inv_rel in (
        "public/audit/merkle-dossier.json",
        "public/audit/phase5-calibration-report.json",
        "public/audit/adversarial-benchmark-report.json",
        "public/audit/sbom-cyclonedx.json",
        "public/audit/phase10-diversity-sbom-report.json",
        "public/releases/manifest.json",
        "public/audit/running-worker.json",
    ):
        _dst_inv = pyc_root / _inv_rel
        _dst_inv.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / _inv_rel, _dst_inv)
    p_pyc_sm_st = subprocess.run([sys.executable, "-I", "-B", str(pyc_root / "tools/sign_assurance_manifest.py"), "--self-test"], cwd=td_ks, capture_output=True, text=True)
    # Exercise sign_assurance_manifest --sign inventory path (which calls _load_phase9_mod() on tools/run_phase9_cleanroom_merkle.py):
    _pyc_sign_env = dict(os.environ)
    _pyc_sign_env["VERICULL_PUBLISHER_BUILD"] = "1"
    _dummy_k = Path(td_ks) / "dummy_k.json"
    _dummy_k.write_text('{"seed_hex":"' + ("00" * 32) + '"}', encoding="utf-8")
    p_pyc_sm_inv = subprocess.run(
        [sys.executable, "-I", "-B", str(pyc_root / "tools/sign_assurance_manifest.py"), "--sign", "--repo-root", str(ks_cand), "--pin", str(pyc_root / "tools/release-publisher-pin.json"), "--key-file", str(_dummy_k), "--manifest", str(ks_cand / "tools/vericull_zero_cap_wasm.c")],
        cwd=td_ks, env=_pyc_sign_env, capture_output=True, text=True,
    )
    pyc_standalone_clean = (
        p_pyc_sm.returncode == 0
        and p_pyc_bwk.returncode == 0
        and p_pyc_bkb.returncode == 0
        and p_pyc_brk.returncode == 0
        and p_pyc_sm_st.returncode == 0
        and p_pyc_sm_inv.returncode != 0
        and "refusing to write manifest over transitively bound release input" in (p_pyc_sm_inv.stdout + p_pyc_sm_inv.stderr)
        and not pyc_m_core.exists()
        and not pyc_m_sm.exists()
        and not pyc_m_p9.exists()
    )

    # h00_audit.py hygiene content/digest controls: same-length 1-byte mutation of public/LICENSE.txt
    # and public/THIRD_PARTY_NOTICES.txt MUST fail with FAIL_HYGIENE and executions_started=0!
    pub_lic_p = ks_cand / "public/LICENSE.txt"
    pub_lic_orig = pub_lic_p.read_bytes()
    pub_lic_p.write_bytes(bytes([pub_lic_orig[0] ^ 0x01]) + pub_lic_orig[1:])
    p_hyg_lic = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    pub_lic_p.write_bytes(pub_lic_orig)
    hyg_lic_doc = json.loads(p_hyg_lic.stdout.strip()) if p_hyg_lic.stdout.strip() else {}
    pub_tpn_p = ks_cand / "public/THIRD_PARTY_NOTICES.txt"
    pub_tpn_orig = pub_tpn_p.read_bytes()
    pub_tpn_p.write_bytes(bytes([pub_tpn_orig[0] ^ 0x01]) + pub_tpn_orig[1:])
    p_hyg_tpn = subprocess.run([sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(ks_cand)], cwd=root, capture_output=True, text=True)
    pub_tpn_p.write_bytes(pub_tpn_orig)
    hyg_tpn_doc = json.loads(p_hyg_tpn.stdout.strip()) if p_hyg_tpn.stdout.strip() else {}

    man_ks.unlink()
    os.symlink(ext_valid_man, man_ks)
    # Dangling symlink rogue-header guard in native/Makefile: prove clean pass BEFORE, exact diagnostic DURING, clean pass AFTER!
    p_make_before = subprocess.run(["make", "-C", str(ks_cand / "native"), "check-no-rogue-header"], cwd=root, capture_output=True, text=True)
    dangling_hdr = ks_cand / "native" / "vericull_core.h"
    os.symlink("/nonexistent_vericull_target_xyz", dangling_hdr)
    p_make_dang = subprocess.run(["make", "-C", str(ks_cand / "native"), "check-no-rogue-header"], cwd=root, capture_output=True, text=True)
    dangling_hdr.unlink()
    p_make_after = subprocess.run(["make", "-C", str(ks_cand / "native"), "check-no-rogue-header"], cwd=root, capture_output=True, text=True)
    sm_nc = _load_src_mod("vc_sm_nc_ctrl", "tools/sign_assurance_manifest.py")
    # Synthetic stdlib-only key derivation (works even when cryptography is absent on hosted CI):
    seed_t = bytes(range(32))
    pub_t = sm_nc.ed25519_pubkey_from_seed(seed_t, allow_pure_python_secret_ops=True)
    key_t_path = Path(td_ks) / "pub_key.json"
    key_t_path.write_text(json.dumps({"seed_hex": seed_t.hex(), "public_key_hex": pub_t.hex()}), encoding="utf-8")
    pin_t_path = Path(td_ks) / "pin.json"
    pin_t_path.write_text(json.dumps({"ed25519_public_key_hex": pub_t.hex(), "ed25519_public_key_fingerprint_sha256": hashlib.sha256(pub_t).hexdigest(), "key_id": "test", "owner": "test"}), encoding="utf-8")
    sm_exp_sign_err = ""
    sm_bound_overlap_err = ""
    old_pub_env = os.environ.get("VERICULL_PUBLISHER_BUILD")
    os.environ["VERICULL_PUBLISHER_BUILD"] = "1"
    orig_sm_sign = sm_nc.sign_manifest
    sm_nc.sign_manifest = lambda r_a, p_a, s_a, **kw: orig_sm_sign(r_a, p_a, s_a, allow_pure_python_secret_ops=True, root_fd=kw.get("root_fd"))
    syn_repo = Path(td_ks) / "syn_repo"
    sm_nc._write_synthetic_bound_artifacts(syn_repo)
    # _write_synthetic_bound_artifacts copies the real canonical 7 PROTECTED_INVENTORY_SOURCES
    # (full 42-leaf Phase 9 merkle-dossier.json + all 6 extra-pin JSONs). Test BOTH a real
    # Merkle-only leaf absent from BOUND_ARTIFACTS & hardcoded sets ('tools/vericull_zero_cap_wasm.c')
    # AND a real extra-pin-only file ('package.json') plus 4 valid-JSON truncation/conflict controls!
    syn_man = syn_repo / sm_nc.MANIFEST_REL
    syn_man.parent.mkdir(parents=True, exist_ok=True)
    os.symlink(ext_sentinel, syn_man)
    bound_victim_rel = sm_nc.BOUND_ARTIFACTS[0]
    bound_victim_path = syn_repo / bound_victim_rel
    bound_victim_orig = bound_victim_path.read_bytes()
    try:
        import io as _io_sm
        from contextlib import redirect_stdout as _redir_sm
        try:
            sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(syn_man)])
        except Exception as exc:
            sm_exp_sign_err = str(exc)
        # Destination overlapping a BOUND_ARTIFACTS input, a dynamic Merkle-only leaf absent from hardcoded
        # sets, OR an extra-pin-only file MUST be refused BEFORE staging, preserving bytes:
        try:
            sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(bound_victim_path)])
        except Exception as exc:
            sm_bound_overlap_err = str(exc)
        bound_victim_preserved = bound_victim_path.read_bytes() == bound_victim_orig
        # Select a strictly Merkle-only leaf absent from BOUND_ARTIFACTS, hardcoded transitive inputs, and
        # all 6 extra-pin inventory sources, assert those exclusions directly, and run a negative mutation
        # proving removing ONLY Merkle-derived protection allows that destination through _validate_manifest_destination:
        merkle_only_rel = "tools/vericull_zero_cap_wasm.c"
        _hardcoded_trans = {
            "include/vericull_core.h", "native/vericull_core.cpp", "native/vericull-gbdt-v4.json",
            "corpus/adversarial-evasion-256.v1.json", "corpus/vericull_benchmark_v4.jsonl",
            "public/audit/libvericull_core.dylib", "public/audit/merkle-dossier.json",
        }
        _inv_map_syn = {rel_i: (syn_repo / rel_i).read_bytes() for rel_i in sm_nc.PROTECTED_INVENTORY_SOURCES}
        _extra_rel_set = {r[0] for r in sm_nc.extract_signed_extra_pins(_inv_map_syn)[0]}
        _merkle_rel_set = set(sm_nc.extract_merkle_leaf_digests(_inv_map_syn["public/audit/merkle-dossier.json"], root=syn_repo))
        merkle_only_exclusions_ok = (
            merkle_only_rel not in sm_nc.BOUND_ARTIFACTS
            and merkle_only_rel not in _hardcoded_trans
            and merkle_only_rel not in _extra_rel_set
            and merkle_only_rel in _merkle_rel_set
        )
        merkle_only_p = syn_repo / merkle_only_rel
        merkle_only_p.parent.mkdir(parents=True, exist_ok=True)
        merkle_only_orig = b"// strictly merkle-only leaf must survive\\n"
        merkle_only_p.write_bytes(merkle_only_orig)
        sm_merkle_overlap_err = ""
        try:
            sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(merkle_only_p)])
        except Exception as exc:
            sm_merkle_overlap_err = str(exc)
        merkle_only_preserved = merkle_only_p.read_bytes() == merkle_only_orig
        # Negative mutation: stubbing extract_merkle_leaf_digests to {} MUST remove the sole block on merkle_only_rel:
        _orig_ext_mk = sm_nc.extract_merkle_leaf_digests
        sm_nc.extract_merkle_leaf_digests = lambda *a, **kw: {}
        merkle_only_unblocked_without_merkle = False
        try:
            sm_nc._validate_manifest_destination(syn_repo, merkle_only_p, merkle_only_rel, pin_t_path, key_t_path)
            merkle_only_unblocked_without_merkle = True
        except Exception:
            merkle_only_unblocked_without_merkle = False
        finally:
            sm_nc.extract_merkle_leaf_digests = _orig_ext_mk
        extra_only_p = syn_repo / "package.json"
        extra_only_p.parent.mkdir(parents=True, exist_ok=True)
        extra_only_orig = b'{"extra_pin_only":"must-survive"}\\n'
        extra_only_p.write_bytes(extra_only_orig)
        sm_extra_overlap_err = ""
        try:
            sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(extra_only_p)])
        except Exception as exc:
            sm_extra_overlap_err = str(exc)
        extra_only_preserved = extra_only_p.read_bytes() == extra_only_orig
        # Malformed, valid-JSON truncated, missing-section, AND cross-source conflicting inventory files
        # MUST all fail closed BEFORE staging (preserving destination sentinel bytes):
        md_path_syn = syn_repo / "public/audit/merkle-dossier.json"
        md_saved_syn = md_path_syn.read_bytes()
        bad_dst_syn = syn_repo / "public/audit/malformed-dossier-dest.json"
        bad_dst_orig = b'{"prior":"must-survive"}\\n'
        bad_dst_syn.write_bytes(bad_dst_orig)
        sm_malformed_dossier_err = ""
        sm_trunc_dossier_err = ""
        sm_lc_mismatch_err = ""
        sm_missing_arts_err = ""
        sm_empty_rw_err = ""
        sm_single_rw_del_err = ""
        sm_sbom_no_sha_err = ""
        sm_conflict_pin_err = ""
        trunc_dst_preserved = False
        lc_mismatch_dst_preserved = False
        missing_arts_dst_preserved = False
        empty_rw_dst_preserved = False
        single_rw_del_dst_preserved = False
        sbom_no_sha_dst_preserved = False
        conflict_dst_preserved = False
        inv_stage_calls = [0]
        _orig_wma_inv = sm_nc.write_manifest_atomic
        def _spy_wma_inv(*a, **kw):
            inv_stage_calls[0] += 1
            return _orig_wma_inv(*a, **kw)
        sm_nc.write_manifest_atomic = _spy_wma_inv
        try:
            md_path_syn.write_bytes(b"{not-valid-json")
            try:
                sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(bad_dst_syn)])
            except Exception as exc:
                sm_malformed_dossier_err = str(exc)
            malformed_dst_preserved = bad_dst_syn.read_bytes() == bad_dst_orig
            # Isolated canonical 42-leaf truncation (keep all top-level fields intact, truncate leaves to 41):
            trunc_doc = json.loads(md_saved_syn.decode("utf-8"))
            trunc_doc["leaves"] = trunc_doc["leaves"][:41]
            md_path_syn.write_text(json.dumps(trunc_doc) + "\\n", encoding="utf-8")
            try:
                sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(bad_dst_syn)])
            except Exception as exc:
                sm_trunc_dossier_err = str(exc)
            trunc_dst_preserved = bad_dst_syn.read_bytes() == bad_dst_orig
            # Isolated leaf_count mismatch (keep all 42 leaves intact, set leaf_count to 41):
            lc_doc = json.loads(md_saved_syn.decode("utf-8"))
            lc_doc["leaf_count"] = 41
            md_path_syn.write_text(json.dumps(lc_doc) + "\\n", encoding="utf-8")
            try:
                sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(bad_dst_syn)])
            except Exception as exc:
                sm_lc_mismatch_err = str(exc)
            lc_mismatch_dst_preserved = bad_dst_syn.read_bytes() == bad_dst_orig
            md_path_syn.write_bytes(md_saved_syn)
            # Valid-JSON public/releases/manifest.json missing 'artifacts' MUST be rejected:
            rel_man_syn = syn_repo / "public/releases/manifest.json"
            rel_man_saved = rel_man_syn.read_bytes()
            try:
                rel_man_syn.write_text("{}\\n", encoding="utf-8")
                try:
                    sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(bad_dst_syn)])
                except Exception as exc:
                    sm_missing_arts_err = str(exc)
                missing_arts_dst_preserved = bad_dst_syn.read_bytes() == bad_dst_orig
            finally:
                rel_man_syn.write_bytes(rel_man_saved)
            # Valid-JSON public/audit/running-worker.json with empty 'sources' OR single-entry deletion MUST be rejected:
            rw_syn = syn_repo / "public/audit/running-worker.json"
            rw_saved = rw_syn.read_bytes()
            try:
                rw_syn.write_text('{"sources": {}}\\n', encoding="utf-8")
                try:
                    sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(bad_dst_syn)])
                except Exception as exc:
                    sm_empty_rw_err = str(exc)
                empty_rw_dst_preserved = bad_dst_syn.read_bytes() == bad_dst_orig
                rw_del_obj = json.loads(rw_saved.decode("utf-8"))
                del rw_del_obj["sources"]["src/ntsb.js"]
                rw_syn.write_text(json.dumps(rw_del_obj) + "\\n", encoding="utf-8")
                try:
                    sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(bad_dst_syn)])
                except Exception as exc:
                    sm_single_rw_del_err = str(exc)
                single_rw_del_dst_preserved = bad_dst_syn.read_bytes() == bad_dst_orig
            finally:
                rw_syn.write_bytes(rw_saved)
            # Single CycloneDX component losing its SHA-256 hash (while other 19 retain SHA-256) MUST be rejected:
            sbom_syn = syn_repo / "public/audit/sbom-cyclonedx.json"
            sbom_saved = sbom_syn.read_bytes()
            try:
                sbom_obj = json.loads(sbom_saved.decode("utf-8"))
                sbom_obj["components"][0]["hashes"] = [{"alg": "SHA-512", "content": "0" * 128}]
                sbom_syn.write_text(json.dumps(sbom_obj) + "\\n", encoding="utf-8")
                try:
                    sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(bad_dst_syn)])
                except Exception as exc:
                    sm_sbom_no_sha_err = str(exc)
                sbom_no_sha_dst_preserved = bad_dst_syn.read_bytes() == bad_dst_orig
            finally:
                sbom_syn.write_bytes(sbom_saved)
            # Isolated Merkle-vs-extra-pin conflict control: pick a Merkle leaf present in ONLY
            # sbom-cyclonedx.json (tools/cleanroom_spec_verifier.c), mutate its hash there so
            # extract_signed_extra_pins alone SUCCEEDS with zero internal conflicts, then require
            # --sign to reject specifically against public/audit/merkle-dossier.json!
            _m_conflict_leaf = "tools/cleanroom_spec_verifier.c"
            sbom_c_syn = syn_repo / "public/audit/sbom-cyclonedx.json"
            sbom_c_saved = sbom_c_syn.read_bytes()
            extra_pins_alone_ok = False
            try:
                sbom_c_obj = json.loads(sbom_c_saved.decode("utf-8"))
                _mut_hits = 0
                for _comp in sbom_c_obj.get("components", []):
                    if _comp.get("name") == _m_conflict_leaf:
                        for _h in _comp.get("hashes", []):
                            if _h.get("alg") == "SHA-256":
                                _h["content"] = "f" * 64
                                _mut_hits += 1
                assert _mut_hits >= 1, f"expected {_m_conflict_leaf} in sbom-cyclonedx.json"
                sbom_c_syn.write_text(json.dumps(sbom_c_obj) + "\\n", encoding="utf-8")
                _inv_mut = {rel_i: (syn_repo / rel_i).read_bytes() for rel_i in sm_nc.PROTECTED_INVENTORY_SOURCES}
                _ep_recs, _ep_errs = sm_nc.extract_signed_extra_pins(_inv_mut)
                extra_pins_alone_ok = (
                    _ep_errs == []
                    and any(r_p == _m_conflict_leaf and r_s == "f" * 64 for r_p, r_s, _ in _ep_recs)
                )
                try:
                    sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(bad_dst_syn)])
                except Exception as exc:
                    sm_conflict_pin_err = str(exc)
                conflict_dst_preserved = bad_dst_syn.read_bytes() == bad_dst_orig
            finally:
                sbom_c_syn.write_bytes(sbom_c_saved)
        finally:
            sm_nc.write_manifest_atomic = _orig_wma_inv
            md_path_syn.write_bytes(md_saved_syn)
            bad_dst_syn.unlink(missing_ok=True)
        # Raw '..' rejection on --manifest BEFORE lexical normalization (candidate-relative AND external):
        _dd_cand_sub = syn_repo / "public/audit/dd_cand_never_dir"
        _dd_cand_target = Path(str(syn_repo / "public/audit/../audit/dd_cand_never_dir/manifest.json"))
        sm_dd_cand_err = ""
        try:
            sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(_dd_cand_target)])
        except Exception as exc:
            sm_dd_cand_err = str(exc)
        sm_dd_cand_clean = not _dd_cand_sub.exists()
        _dd_ext_real = Path(td_ks) / "dd_ext_real"
        _dd_ext_real.mkdir()
        _dd_ext_sent = _dd_ext_real / "existing.json"
        _dd_ext_sent.write_bytes(b"DD-EXT-SENTINEL\\n")
        _dd_ext_never = _dd_ext_real / "dd_ext_never_sub"
        _dd_ext_target = Path(str(_dd_ext_real / "a/../dd_ext_never_sub/manifest.json"))
        _dd_ext_replace_target = Path(str(_dd_ext_real / "a/../existing.json"))
        sm_dd_ext_err = ""
        try:
            sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(_dd_ext_target)])
        except Exception as exc:
            sm_dd_ext_err = str(exc)
        sm_dd_ext_direct_err = ""
        try:
            sm_nc.write_manifest_atomic(syn_repo, _dd_ext_replace_target, pin_t_path, b"{}", manifest_rel=None)
        except Exception as exc:
            sm_dd_ext_direct_err = str(exc)
        sm_dd_ext_clean = (not _dd_ext_never.exists()) and (_dd_ext_sent.read_bytes() == b"DD-EXT-SENTINEL\\n")
        # Direct write_manifest_atomic disagreement between manifest_path and supplied manifest_rel MUST fail closed
        # with zero staging calls and unchanged key/pin bytes:
        _kp_before = (key_t_path.read_bytes(), pin_t_path.read_bytes())
        _dis_stage_calls = [0]
        _orig_wb_dis = sm_nc.write_bytes_atomic_under_root
        def _count_wb_dis(*a, **kw):
            _dis_stage_calls[0] += 1
            return _orig_wb_dis(*a, **kw)
        sm_nc.write_bytes_atomic_under_root = _count_wb_dis
        sm_rel_disagree_err1 = ""
        sm_rel_disagree_err2 = ""
        try:
            try:
                sm_nc.write_manifest_atomic(
                    syn_repo, syn_repo / "public/audit/custom-a.json", pin_t_path, b"{}",
                    manifest_rel=sm_nc.MANIFEST_REL, key_file=key_t_path,
                )
            except Exception as exc:
                sm_rel_disagree_err1 = str(exc)
            try:
                sm_nc.write_manifest_atomic(
                    syn_repo, key_t_path, pin_t_path, b"{}",
                    manifest_rel="public/audit/custom-b.json", key_file=key_t_path,
                )
            except Exception as exc:
                sm_rel_disagree_err2 = str(exc)
        finally:
            sm_nc.write_bytes_atomic_under_root = _orig_wb_dis
        sm_rel_disagree_ok = (
            _dis_stage_calls[0] == 0
            and (key_t_path.read_bytes(), pin_t_path.read_bytes()) == _kp_before
        )
        # External manifest destination through an intermediate symlink directory MUST fail BEFORE creating descendants:
        ext_mid_real = Path(td_ks) / "ext_mid_real"
        ext_mid_real.mkdir()
        ext_mid_link = Path(td_ks) / "ext_mid_link"
        os.symlink(ext_mid_real, ext_mid_link)
        ext_mid_target = ext_mid_link / "never_created_sub" / "manifest.json"
        ext_mid_err = ""
        try:
            sm_nc.write_manifest_atomic(syn_repo, ext_mid_target, pin_t_path, b"{}", manifest_rel=None)
        except Exception as exc:
            ext_mid_err = str(exc)
        ext_mid_no_descendant = not (ext_mid_real / "never_created_sub").exists()
        # Positive external manifest publication: real external directory OUTSIDE syn_repo MUST succeed,
        # pass independent --verify, and leave zero .assurance-manifest-stage-* entries behind!
        ext_pub_dir = Path(td_ks) / "ext_pub_dir"
        ext_pub_dir.mkdir()
        ext_pub_man = ext_pub_dir / "external-signed-manifest.json"
        buf_ext_pub = _io_sm.StringIO()
        with _redir_sm(buf_ext_pub):
            rc_ext_pub = sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(ext_pub_man)])
        ext_pub_doc = json.loads(buf_ext_pub.getvalue().strip())
        p_ext_pub_ver = subprocess.run(
            [sys.executable, "-I", "-B", str(root / "tools/sign_assurance_manifest.py"), "--verify", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--manifest", str(ext_pub_man)],
            cwd=root, capture_output=True, text=True,
        )
        ext_pub_clean_entries = sorted(p.name for p in ext_pub_dir.iterdir())
        # Explicit custom candidate-relative --manifest reports actual written destination AND passes independent --verify:
        custom_man = syn_repo / "public/audit/custom-signed-manifest.json"
        buf_cust = _io_sm.StringIO()
        with _redir_sm(buf_cust):
            rc_cust = sm_nc.main(["--sign", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--key-file", str(key_t_path), "--manifest", str(custom_man)])
        cust_doc = json.loads(buf_cust.getvalue().strip())
        p_cust_ver = subprocess.run(
            [sys.executable, "-I", "-B", str(root / "tools/sign_assurance_manifest.py"), "--verify", "--repo-root", str(syn_repo), "--pin", str(pin_t_path), "--manifest", str(custom_man)],
            cwd=root, capture_output=True, text=True,
        )
        # Confined publisher write controls: BOTH leaf symlink AND parent-dir symlink preserve ext_sentinel!
        leaf_err = ""
        try:
            sm_nc.write_bytes_atomic_under_root(syn_repo, sm_nc.MANIFEST_REL, b"OVERWRITE-LEAF\\n")
        except Exception as exc:
            leaf_err = str(exc)
        ext_dir = Path(td_ks) / "ext_dir"
        ext_dir.mkdir()
        ext_dir_sent = ext_dir / "target.bin"
        ext_dir_sent.write_bytes(ext_sentinel_bytes)
        os.symlink(ext_dir, syn_repo / "pub_sym_parent")
        parent_err = ""
        try:
            sm_nc.write_bytes_atomic_under_root(syn_repo, "pub_sym_parent/target.bin", b"OVERWRITE-PARENT\\n")
        except Exception as exc:
            parent_err = str(exc)
        # Paired bundle+checksum rollback controls (first publication & existing-pair replacement):
        syn_rfd = sm_nc.open_candidate_root_fd(syn_repo)
        try:
            def _boom_second():
                raise OSError("injected second-promotion failure")
            pair_first_err = ""
            try:
                bkb_mod._write_bundle_pair_atomic(
                    syn_repo, "public/releases/bundles/p1.tar.gz", b"NEW-ARC",
                    "public/releases/bundles/p1.tar.gz.sha256", b"NEW-SHA\\n",
                    root_fd=syn_rfd, sm_mod=sm_nc, _after_first_promote_hook=_boom_second,
                )
            except Exception as exc:
                pair_first_err = str(exc)
            pair_first_clean = (not (syn_repo / "public/releases/bundles/p1.tar.gz").exists()) and (not (syn_repo / "public/releases/bundles/p1.tar.gz.sha256").exists())
            # Now create an existing pair and test rollback on replacement failure:
            bkb_mod._write_bundle_pair_atomic(
                syn_repo, "public/releases/bundles/p2.tar.gz", b"OLD-ARC",
                "public/releases/bundles/p2.tar.gz.sha256", b"OLD-SHA\\n",
                root_fd=syn_rfd, sm_mod=sm_nc,
            )
            pair_rep_err = ""
            try:
                bkb_mod._write_bundle_pair_atomic(
                    syn_repo, "public/releases/bundles/p2.tar.gz", b"NEW-ARC-2",
                    "public/releases/bundles/p2.tar.gz.sha256", b"NEW-SHA-2\\n",
                    root_fd=syn_rfd, sm_mod=sm_nc, _after_first_promote_hook=_boom_second,
                )
            except Exception as exc:
                pair_rep_err = str(exc)
            pair_rep_restored = (
                (syn_repo / "public/releases/bundles/p2.tar.gz").read_bytes() == b"OLD-ARC"
                and (syn_repo / "public/releases/bundles/p2.tar.gz.sha256").read_bytes() == b"OLD-SHA\\n"
            )
            # Rollback-only staged readback fault: corrupt ONLY the 3rd _read_all_fd call (rollback descriptor)
            # and require rollback failure WITHOUT promoting the corrupted rollback file:
            _orig_rb_read = sm_nc._read_all_fd
            _rb_rd_n = [0]
            def _corrupt_rollback_read(fd_a, cap_a):
                _rb_rd_n[0] += 1
                data_r = _orig_rb_read(fd_a, cap_a)
                if _rb_rd_n[0] == 3:
                    return b"CORRUPTED-ROLLBACK-BYTES"
                return data_r
            pair_rb_bad_err = ""
            sm_nc._read_all_fd = _corrupt_rollback_read
            try:
                bkb_mod._write_bundle_pair_atomic(
                    syn_repo, "public/releases/bundles/p2.tar.gz", b"NEW-ARC-3",
                    "public/releases/bundles/p2.tar.gz.sha256", b"NEW-SHA-3\\n",
                    root_fd=syn_rfd, sm_mod=sm_nc, _after_first_promote_hook=_boom_second,
                )
            except Exception as exc:
                pair_rb_bad_err = str(exc)
            finally:
                sm_nc._read_all_fd = _orig_rb_read
            pair_rb_bad_no_corrupt_promote = (
                _rb_rd_n[0] == 3
                and (syn_repo / "public/releases/bundles/p2.tar.gz").read_bytes() == b"NEW-ARC-3"
                and (syn_repo / "public/releases/bundles/p2.tar.gz.sha256").read_bytes() == b"OLD-SHA\\n"
            )
            # Post-create staging I/O failure MUST unlink the owned staged temp AND rmdir staging dir cleanly:
            bundles_dir_p = syn_repo / "public/releases/bundles"
            dir_before_io_fail = sorted(p.name for p in bundles_dir_p.iterdir())
            pair_stage_io_err = ""
            def _boom_stage_write(_fn, _fd):
                raise OSError("injected post-create stage write failure")
            try:
                bkb_mod._write_bundle_pair_atomic(
                    syn_repo, "public/releases/bundles/p3.tar.gz", b"FAIL-ARC",
                    "public/releases/bundles/p3.tar.gz.sha256", b"FAIL-SHA\\n",
                    root_fd=syn_rfd, sm_mod=sm_nc, _stage_write_hook=_boom_stage_write,
                )
            except Exception as exc:
                pair_stage_io_err = str(exc)
            pair_stage_io_clean = sorted(p.name for p in bundles_dir_p.iterdir()) == dir_before_io_fail
        finally:
            os.close(syn_rfd)
    finally:
        sm_nc.sign_manifest = orig_sm_sign
        if old_pub_env is None:
            os.environ.pop("VERICULL_PUBLISHER_BUILD", None)
        else:
            os.environ["VERICULL_PUBLISHER_BUILD"] = old_pub_env
    sym_dest_err = ""
    try:
        sm_nc.write_manifest_atomic(ks_cand, man_ks, root / "tools/release-publisher-pin.json", b"{}", manifest_rel=sm_nc.MANIFEST_REL)
    except Exception as exc:
        sym_dest_err = str(exc)
    out["kit_base_sm_rc"] = p_sm_base_ok.returncode
    out["kit_base_bkb_rc"] = p_bkb_base_ok.returncode
    out["kit_base_bwk_rc"] = p_bwk_base_ok.returncode
    out["kit_restored_bwk_rc"] = p_bwk_restored_ok.returncode
    out["kit_p4_sym_rc"] = p_bwk_p4_sym.returncode
    out["kit_p4_sym_doc"] = json.loads(p_bwk_p4_sym.stdout.strip()) if p_bwk_p4_sym.stdout.strip() else {}
    out["kit_p4_restored_rc"] = p_bwk_p4_restored.returncode
    out["bkb_inner_tamper_rc"] = p_bkb_inner_tamper.returncode
    out["bkb_inner_tamper_doc"] = json.loads(p_bkb_inner_tamper.stdout.strip()) if p_bkb_inner_tamper.stdout.strip() else {}
    out["bkb_inner_restored_rc"] = p_bkb_inner_restored.returncode
    out["rk_sym_rc"] = p_rk_sym.returncode
    out["rk_sym_doc"] = json.loads(p_rk_sym.stdout.strip()) if p_rk_sym.stdout.strip() else {}
    out["rk_restored_rc"] = p_rk_restored.returncode
    out["eio_errno"] = eio_errno_val
    out["bwk_oserr_msg"] = bwk_oserr_msg
    out["bwk_eio_rc"] = bwk_eio_rc
    out["bwk_eio_doc"] = bwk_eio_doc
    out["bwk_man_eio_rc"] = bwk_man_eio_rc
    out["bwk_man_eio_doc"] = bwk_man_eio_doc
    out["bkb_eio_rc"] = bkb_eio_rc
    out["bkb_eio_doc"] = bkb_eio_doc
    out["h00_lic_eio_rc"] = h00_lic_eio_rc
    out["h00_lic_eio_doc"] = h00_lic_eio_doc
    out["ext_ww_rc"] = ext_ww_rc
    out["ext_ww_doc"] = ext_ww_doc
    out["ext_norm_rc"] = ext_norm_rc
    out["ext_norm_doc"] = ext_norm_doc
    out["ext_norm_empty_survived"] = ext_norm_empty_survived
    out["ext_norm_orig_cleaned"] = ext_norm_orig_cleaned
    out["ext_child_rc"] = ext_child_rc
    out["ext_child_doc"] = ext_child_doc
    out["ext_child_first"] = ext_child_first[0]
    out["ext_child_survived"] = ext_child_survived
    out["ext_child_second_removed"] = ext_child_second_removed
    out["ext_rep_rc"] = ext_rep_rc
    out["ext_rep_doc"] = ext_rep_doc
    out["ext_rep_survived"] = ext_rep_survived
    out["ext_orig_cleaned"] = ext_orig_cleaned
    out["ext_clean_rc"] = ext_clean_rc
    out["ext_clean_doc"] = ext_clean_doc
    out["ext_clean_removed"] = ext_clean_removed
    out["pyc_pos_hits"] = pyc_pos_hits
    out["pyc_positive_import_hit"] = pyc_positive_import_hit
    out["pyc_standalone_clean"] = pyc_standalone_clean
    out["merkle_only_exclusions_ok"] = merkle_only_exclusions_ok
    out["merkle_only_unblocked_without_merkle"] = merkle_only_unblocked_without_merkle
    out["hyg_lic_rc"] = p_hyg_lic.returncode
    out["hyg_lic_doc"] = hyg_lic_doc
    out["hyg_tpn_rc"] = p_hyg_tpn.returncode
    out["hyg_tpn_doc"] = hyg_tpn_doc
    out["kit_sym_bkb_rc"] = p_bkb_sym.returncode
    out["kit_sym_bkb_out"] = (p_bkb_sym.stdout + p_bkb_sym.stderr).strip()
    out["kit_sym_bwk_rc"] = p_bwk_sym.returncode
    out["kit_sym_bwk_out"] = (p_bwk_sym.stdout + p_bwk_sym.stderr).strip()
    out["sym_dest_err"] = sym_dest_err
    out["sm_exp_ver_rc"] = p_sm_exp_ver.returncode
    out["sm_exp_ver_out"] = (p_sm_exp_ver.stdout + p_sm_exp_ver.stderr).strip()
    out["sm_exp_sign_err"] = sm_exp_sign_err
    out["sm_bound_overlap_err"] = sm_bound_overlap_err
    out["bound_victim_preserved"] = bound_victim_preserved
    out["sm_merkle_overlap_err"] = sm_merkle_overlap_err
    out["merkle_only_preserved"] = merkle_only_preserved
    out["sm_extra_overlap_err"] = sm_extra_overlap_err
    out["extra_only_preserved"] = extra_only_preserved
    out["sm_malformed_dossier_err"] = sm_malformed_dossier_err
    out["malformed_dst_preserved"] = malformed_dst_preserved
    out["sm_trunc_dossier_err"] = sm_trunc_dossier_err
    out["trunc_dst_preserved"] = trunc_dst_preserved
    out["sm_lc_mismatch_err"] = sm_lc_mismatch_err
    out["lc_mismatch_dst_preserved"] = lc_mismatch_dst_preserved
    out["sm_missing_arts_err"] = sm_missing_arts_err
    out["missing_arts_dst_preserved"] = missing_arts_dst_preserved
    out["sm_empty_rw_err"] = sm_empty_rw_err
    out["empty_rw_dst_preserved"] = empty_rw_dst_preserved
    out["sm_single_rw_del_err"] = sm_single_rw_del_err
    out["single_rw_del_dst_preserved"] = single_rw_del_dst_preserved
    out["sm_sbom_no_sha_err"] = sm_sbom_no_sha_err
    out["sbom_no_sha_dst_preserved"] = sbom_no_sha_dst_preserved
    out["extra_pins_alone_ok"] = extra_pins_alone_ok
    out["sm_conflict_pin_err"] = sm_conflict_pin_err
    out["conflict_dst_preserved"] = conflict_dst_preserved
    out["sm_dd_cand_err"] = sm_dd_cand_err
    out["sm_dd_cand_clean"] = sm_dd_cand_clean
    out["sm_dd_ext_err"] = sm_dd_ext_err
    out["sm_dd_ext_direct_err"] = sm_dd_ext_direct_err
    out["sm_dd_ext_clean"] = sm_dd_ext_clean
    out["sm_rel_disagree_err1"] = sm_rel_disagree_err1
    out["sm_rel_disagree_err2"] = sm_rel_disagree_err2
    out["sm_rel_disagree_ok"] = sm_rel_disagree_ok
    out["ext_alias_unit_pos_err"] = ext_alias_unit_pos_err
    out["ext_alias_unit_uid_err"] = ext_alias_unit_uid_err
    out["rk_eio_ver_rc"] = rk_eio_ver_rc
    out["rk_eio_ver_doc"] = rk_eio_ver_doc
    out["pair_rb_bad_err"] = pair_rb_bad_err
    out["pair_rb_bad_no_corrupt_promote"] = pair_rb_bad_no_corrupt_promote
    out["inv_stage_calls"] = inv_stage_calls[0]
    out["ext_mid_err"] = ext_mid_err
    out["ext_mid_no_descendant"] = ext_mid_no_descendant
    out["ext_pub_rc"] = rc_ext_pub
    out["ext_pub_ver_rc"] = p_ext_pub_ver.returncode
    out["ext_pub_entries"] = ext_pub_clean_entries
    out["ext_pub_signed"] = ext_pub_doc.get("signed")
    out["sm_cust_signed"] = cust_doc.get("signed")
    out["sm_cust_rc"] = rc_cust
    out["sm_cust_ver_rc"] = p_cust_ver.returncode
    out["pub_leaf_err"] = leaf_err
    out["pub_parent_err"] = parent_err
    out["ext_sentinel_preserved"] = (ext_sentinel.read_bytes() == ext_sentinel_bytes and ext_dir_sent.read_bytes() == ext_sentinel_bytes)
    out["pair_first_err"] = pair_first_err
    out["pair_first_clean"] = pair_first_clean
    out["pair_rep_err"] = pair_rep_err
    out["pair_rep_restored"] = pair_rep_restored
    out["pair_stage_io_err"] = pair_stage_io_err
    out["pair_stage_io_clean"] = pair_stage_io_clean
    out["make_before_rc"] = p_make_before.returncode
    out["make_dangling_rc"] = p_make_dang.returncode
    out["make_dangling_stderr"] = p_make_dang.stderr
    out["make_after_rc"] = p_make_after.returncode

# Non-int counter schema controls (JSON bool True == 1, JSON float 9.0 == 9):
neg_bool_cnt = copy.deepcopy(neg_rep)
neg_bool_cnt["single_runtime_controls_caught"] = True
neg_bool_cnt_errs = h00.verify_external_oracles_and_controls(ext_rep, neg_bool_cnt, man_rep, root)

neg_float_cnt = copy.deepcopy(neg_rep)
neg_float_cnt["controls_caught"] = 9.0
neg_float_cnt_errs = h00.verify_external_oracles_and_controls(ext_rep, neg_float_cnt, man_rep, root)

out["ext_base_errs"] = ext_base_errs
out["ext_inf_errs"] = ext_inf_errs
out["ext_dup_errs"] = ext_dup_errs
out["ext_unk_errs"] = ext_unk_errs
out["ext_failrow_errs"] = ext_failrow_errs
out["ext_no_nat_errs"] = ext_no_nat_errs
out["ext_extra_rt_errs"] = ext_extra_rt_errs
out["ext_rt_false_errs"] = ext_rt_false_errs
out["ext_rt_mm_errs"] = ext_rt_mm_errs
out["ext_par_false_errs"] = ext_par_false_errs
out["ext_no_obs_errs"] = ext_no_obs_errs
out["ext_bad_obs_errs"] = ext_bad_obs_errs
out["ext_div_obs_errs"] = ext_div_obs_errs
out["ext_all_bad_f32_w_errs"] = ext_all_bad_f32_w_errs
out["ext_all_bad_f32_g_errs"] = ext_all_bad_f32_g_errs
out["ext_bad_sarif_card_errs"] = ext_bad_sarif_card_errs
out["ext_bad_lex_sh_errs"] = ext_bad_lex_sh_errs
out["ext_bad_lex_unsh_errs"] = ext_bad_lex_unsh_errs
out["ext_bool_int_obs_errs"] = ext_bool_int_obs_errs
out["ext_bool_int_exp_errs"] = ext_bool_int_exp_errs
out["lex_unit"] = {
    "rep_first_ok": lex_rep_first_ok,
    "rep_second_bad": lex_rep_second_bad,
    "act_off_bad": lex_act_off_bad,
    "inact_off_ok": lex_inact_off_ok,
    "trunc_exp_bad": lex_trunc_exp_bad,
    "open_before_bad": lex_open_before_start_bad,
    "open_in_ok": lex_open_in_span_ok,
    "inv_span_bad": lex_inv_span_bad,
    "cpp_ok": lex_cpp_ok,
    "cpp_hash_not_comment": lex_cpp_hash_not_comment,
    "mba_lit_unshadowed": lex_mba_lit_unshadowed,
    "unsh_hidden_rejected": lex_unsh_hidden_rejected,
    "smoke_lex": smoke_lex_results,
}
out["html_valid_errs"] = html_valid_errs
out["html_commented_errs"] = html_commented_errs
out["html_template_errs"] = html_template_errs
out["html_template_sha_kept"] = html_template_sha_kept
out["html_template_bundle_hidden"] = html_template_bundle_hidden
out["html_inert_errs"] = html_inert_errs
out["html_inert_restored_errs"] = html_inert_restored_errs
out["html_inert_meta_errs"] = html_inert_meta_errs
out["html_decoy_dl_errs"] = html_decoy_dl_errs
out["html_base_tag_errs"] = html_base_tag_errs
out["html_dup_errs"] = html_dup_errs
out["html_reordered_errs"] = html_reordered_errs
out["html_dup_href_errs"] = html_dup_href_errs
out["html_escaped_code_errs"] = html_escaped_code_errs
out["neg_str_pass_errs"] = neg_str_pass_errs
out["neg_swap_mode_errs"] = neg_swap_mode_errs
out["neg_bad_tgt_errs"] = neg_bad_tgt_errs
out["neg_bool_cnt_errs"] = neg_bool_cnt_errs
out["neg_float_cnt_errs"] = neg_float_cnt_errs

# Parsed sequence numeric range unit controls (0, 1, 16, 17):
p15_unit = _load_src_mod("vc_p15_unit", "tools/run_phase15_attestation_chain.py")
out["seq_range"] = {
    "zero": p15_unit._validate_prior_seq_range(0, 16) is not None,
    "one": p15_unit._validate_prior_seq_range(1, 16) is None,
    "sixteen": p15_unit._validate_prior_seq_range(16, 16) is None,
    "seventeen": p15_unit._validate_prior_seq_range(17, 16) is not None,
}

# Prior-checkpoint gate controls on h00_audit.py (--require-prior-checkpoint + --prior-head + seq 0 + publisher mode):
p_req_miss = subprocess.run(
    [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--require-prior-checkpoint"],
    cwd=root, capture_output=True, text=True,
)
p_req_bad = subprocess.run(
    [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--require-prior-checkpoint", "--prior-head", "15:" + ("0" * 64)],
    cwd=root, capture_output=True, text=True,
)
p_req_zero = subprocess.run(
    [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--require-prior-checkpoint", "--prior-head", "0:854ca9224d20f5345deacec184cf38933b4cabd02b151c5936f23915c2ddf6d4"],
    cwd=root, capture_output=True, text=True,
)
p_req_ok = subprocess.run(
    [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--require-prior-checkpoint", "--prior-head", "15:8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041"],
    cwd=root, capture_output=True, text=True,
)
# Publisher mode positive (matching checkpoint writes report) + negative (mismatched checkpoint fails BEFORE
# calling build_report or modifying sentinel report) on a COMPLETE disposable candidate tree:
import io
from contextlib import redirect_stdout
with tempfile.TemporaryDirectory(prefix="vc-nc29b-pub-prior-") as td_pub:
    pub_cand = Path(td_pub) / "repo"
    def _ig_pub(_d, names):
        return [n for n in names if n == "__pycache__" or n.endswith(".pyc")]
    for ent in ("corpus", "data", "docs", "include", "native", "src", "public", "clouds", "tests", "tools", "vericull"):
        shutil.copytree(root / ent, pub_cand / ent, ignore=_ig_pub)
    for fent in ("THIRD_PARTY_NOTICES.txt", "package.json", "pyproject.toml"):
        shutil.copyfile(root / fent, pub_cand / fent)
    sentinel_rep = b'{"sentinel":"untouched"}\\n'
    rep_target = pub_cand / "public/audit/h00-audit-report.json"
    rep_target.write_bytes(sentinel_rep)
    orig_br = h00.build_report
    orig_env_pub = os.environ.get("VERICULL_PUBLISHER_BUILD")
    br_calls = [0]
    def _stub_br(*a, **kw):
        br_calls[0] += 1
        return {
            "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
            "composite_score": "none",
            "human_auditor_decision": None,
            "trust_anchor_verification": {"publisher_trust_pin_verified": True},
            "pillars": {"P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS": {"status": "PASS", "verification_mode": "SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED"}},
        }
    os.environ["VERICULL_PUBLISHER_BUILD"] = "1"
    try:
        # 1. Matching checkpoint MUST run the REAL h00.build_report() (no stub), exit 0, produce all 7 PASS pillars
        #    and SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED, and atomically overwrite sentinel report.
        buf_pub_ok = io.StringIO()
        with redirect_stdout(buf_pub_ok):
            pub_ok_rc = h00.main(["--repo-root", str(pub_cand), "--require-prior-checkpoint", "--prior-head", "15:8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041"])
        pub_ok_doc = json.loads(buf_pub_ok.getvalue().strip())
        pub_ok_bytes = rep_target.read_bytes()
        expected_canon_bytes = (root / "public/audit/h00-audit-report.json").read_bytes()
        pub_ok_written = (
            pub_ok_bytes == expected_canon_bytes
            and hashlib.sha256(pub_ok_bytes).hexdigest() == pub_ok_doc.get("report_sha256")
        )
        # 2. Restore sentinel, attach spy to build_report, change ONLY the checkpoint -> MUST raise publisher
        #    continuity diagnostic with ZERO build_report calls and untouched sentinel.
        rep_target.write_bytes(sentinel_rep)
        br_calls[0] = 0
        h00.build_report = _stub_br
        pub_bad_err = ""
        try:
            h00.main(["--repo-root", str(pub_cand), "--require-prior-checkpoint", "--prior-head", "15:" + ("0" * 64)])
        except h00.AuditError as exc:
            pub_bad_err = str(exc)
        pub_bad_calls = br_calls[0]
        pub_preserved = rep_target.read_bytes() == sentinel_rep
    finally:
        h00.build_report = orig_br
        if orig_env_pub is None:
            os.environ.pop("VERICULL_PUBLISHER_BUILD", None)
        else:
            os.environ["VERICULL_PUBLISHER_BUILD"] = orig_env_pub
out["prior_req_miss"] = {"rc": p_req_miss.returncode, "out": p_req_miss.stdout.strip()}
out["prior_req_bad"] = {"rc": p_req_bad.returncode, "out": p_req_bad.stdout.strip()}
out["prior_req_zero"] = {"rc": p_req_zero.returncode, "out": p_req_zero.stdout.strip()}
out["prior_req_ok_rc"] = p_req_ok.returncode
out["pub_prior_ok"] = {
    "rc": pub_ok_rc,
    "written": pub_ok_written,
    "pillars": pub_ok_doc.get("pillars"),
    "p6_mode": pub_ok_doc.get("p6_verification_mode"),
}
out["pub_prior_bad"] = {"err": pub_bad_err, "calls": pub_bad_calls, "preserved": pub_preserved}

# 5. Containment (file + dir links), root/child/linked-target replacement detection, sibling-alias vs ancestor-cycle,
#    missing-root, nested __pycache__ exact path, unreadable dir, & same-root -I -B controls:
with tempfile.TemporaryDirectory(prefix="vc-nc29b-hyg-clean-") as td3:
    hyg = Path(td3)
    def _ig(_d, names):
        return [n for n in names if n == "__pycache__" or n.endswith(".pyc")]
    for entry in ("corpus", "data", "docs", "include", "native", "src", "public", "clouds", "tests", "tools", "vericull"):
        shutil.copytree(root / entry, hyg / entry, ignore=_ig)
    for f_entry in ("THIRD_PARTY_NOTICES.txt", "package.json", "pyproject.toml"):
        shutil.copyfile(root / f_entry, hyg / f_entry)
    # Prove this self-contained real-file candidate passes exit 0 BEFORE any hygiene fault is introduced.
    p_hyg_base = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(hyg)],
        cwd=root, capture_output=True, text=True,
    )
    # Phase 9 staged-file readback verification controls on full 42-leaf hyg tree:
    # run SEPARATE faults for Merkle (read #1) and Report (read #2) using prior destination sentinels
    # DISTINCT from the proposed bytes; require exact corresponding diagnostic, zero os.replace calls,
    # and byte-for-byte preservation of BOTH distinct prior destination files!
    _p9_m_orig = (hyg / "public/audit/merkle-dossier.json").read_bytes()
    _p9_r_orig = (hyg / "public/audit/phase9-cleanroom-merkle-report.json").read_bytes()
    _p9_m_prior = b'{"prior_sentinel":"merkle-distinct-from-proposed"}\\n'
    _p9_r_prior = b'{"prior_sentinel":"report-distinct-from-proposed"}\\n'
    _p9_orig_fdopen = os.fdopen
    def _run_p9_read_fault(corrupt_idx):
        (hyg / "public/audit/merkle-dossier.json").write_bytes(_p9_m_prior)
        (hyg / "public/audit/phase9-cleanroom-merkle-report.json").write_bytes(_p9_r_prior)
        _seen_reads = [0]
        class _CorruptReadWrapper:
            def __init__(self, inner):
                self._inner = inner
            def __enter__(self):
                self._inner.__enter__()
                return self
            def __exit__(self, *a):
                return self._inner.__exit__(*a)
            def write(self, b):
                return self._inner.write(b)
            def flush(self):
                return self._inner.flush()
            def fileno(self):
                return self._inner.fileno()
            def seek(self, off):
                return self._inner.seek(off)
            def read(self):
                data = self._inner.read()
                _seen_reads[0] += 1
                if _seen_reads[0] == corrupt_idx:
                    return b"CORRUPTED-STAGED-BYTES"
                return data
        def _p9_fdopen_corrupt(fd_a, mode="r", *a, **kw):
            fh = _p9_orig_fdopen(fd_a, mode, *a, **kw)
            if mode == "w+b":
                return _CorruptReadWrapper(fh)
            return fh
        err_s = ""
        rep_calls = [0]
        def _p9_count_replace(src, dst):
            rep_calls[0] += 1
            return os.replace(src, dst)
        os.fdopen = _p9_fdopen_corrupt
        try:
            p9_mod.write_pair_atomic(
                hyg, _p9_m_orig, _p9_r_orig, require_js=False, _replace_fn=_p9_count_replace,
            )
        except Exception as _p9exc:
            err_s = str(_p9exc)
        finally:
            os.fdopen = _p9_orig_fdopen
        preserved = (
            (hyg / "public/audit/merkle-dossier.json").read_bytes() == _p9_m_prior
            and (hyg / "public/audit/phase9-cleanroom-merkle-report.json").read_bytes() == _p9_r_prior
            and _p9_m_prior != _p9_m_orig
            and _p9_r_prior != _p9_r_orig
        )
        return {"err": err_s, "replace_calls": rep_calls[0], "both_preserved": preserved, "reads": _seen_reads[0]}
    out["p9_stage_merkle"] = _run_p9_read_fault(1)
    out["p9_stage_report"] = _run_p9_read_fault(2)
    # Restore authentic signed bytes in hyg before continuing hygiene controls:
    (hyg / "public/audit/merkle-dossier.json").write_bytes(_p9_m_orig)
    (hyg / "public/audit/phase9-cleanroom-merkle-report.json").write_bytes(_p9_r_orig)
    # Phase 15 mutually exclusive --sign + --verify CLI control:
    _p15_chain_before = (hyg / "public/audit/attestation-chain.json").read_bytes()
    _p15_both = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/run_phase15_attestation_chain.py"), "--sign", "--verify", "--repo-root", str(hyg)],
        cwd=root, capture_output=True, text=True,
    )
    out["p15_both_flags"] = {
        "rc": _p15_both.returncode,
        "out": (_p15_both.stdout + _p15_both.stderr).strip(),
        "chain_preserved": (hyg / "public/audit/attestation-chain.json").read_bytes() == _p15_chain_before,
    }
    # (a0) In-root non-cyclic sibling alias must NOT be misclassified as a cycle (stays exit 0).
    real_sib = hyg / "tools" / "sib_real"
    real_sib.mkdir()
    alias_sib = hyg / "tools" / "sib_alias"
    os.symlink(real_sib, alias_sib)
    p_alias = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(hyg)],
        cwd=root, capture_output=True, text=True,
    )
    # (a0b) Linked-target directory replacement during symlink resolution -> MUST FAIL.
    decoy_sib = hyg / "tools" / "sib_decoy"
    decoy_sib.mkdir()
    swapped_sib = [False]
    def _swap_linked_open(path_arg, flags, *a, **kw):
        if not swapped_sib[0] and path_arg == "sib_real" and "dir_fd" in kw:
            swapped_sib[0] = True
            shutil.rmtree(real_sib)
            os.rename(decoy_sib, real_sib)
        return os.open(path_arg, flags, *a, **kw)
    race_linked_errs = h00._scan_tree_hygiene_stdlib(hyg / "tools", "tools", repo_root=hyg, _open_fn=_swap_linked_open)
    alias_sib.unlink()
    shutil.rmtree(real_sib, ignore_errors=True)
    shutil.rmtree(decoy_sib, ignore_errors=True)
    # (a0c) Subtree-root replacement between lstat and openat -> MUST FAIL.
    decoy_tools = hyg / "tools_decoy"
    decoy_tools.mkdir()
    backup_tools = hyg / "tools_backup"
    def _swap_root_open(path_arg, flags, *a, **kw):
        if path_arg == "tools" and "dir_fd" in kw:
            os.rename(hyg / "tools", backup_tools)
            os.rename(decoy_tools, hyg / "tools")
        return os.open(path_arg, flags, *a, **kw)
    race_root_errs = h00._scan_tree_hygiene_stdlib(hyg / "tools", "tools", repo_root=hyg, _open_fn=_swap_root_open)
    if backup_tools.exists():
        shutil.rmtree(hyg / "tools", ignore_errors=True)
        os.rename(backup_tools, hyg / "tools")
    shutil.rmtree(decoy_tools, ignore_errors=True)
    # (a0d) Broken absolute symlink with '..' (previously collapsed by normpath into valid tools) -> MUST FAIL.
    broken_dotdot = hyg / "tools" / "broken_dotdot"
    os.symlink(str(hyg / "nonexistent_dir_r17" / ".." / "tools"), broken_dotdot)
    broken_dotdot_errs = h00._scan_tree_hygiene_stdlib(hyg / "tools", "tools", repo_root=hyg)
    broken_dotdot.unlink()
    # (a0e) Candidate-root directory replacement AFTER cand_root_fd is opened:
    # rename hyg away and install a poisoned decoy directory at the hyg pathname during the
    # first hygiene scan. Single-inode pinning keeps ALL hygiene, notice, manifest, 37 artifact,
    # and 42 Merkle leaf reads bound to the original cand_root_fd inode (succeeding cleanly).
    moved_hyg = Path(td3).parent / (Path(td3).name + "-moved")
    decoy_root = Path(td3).parent / (Path(td3).name + "-decoy")
    (decoy_root / "tools" / "__pycache__").mkdir(parents=True)
    orig_scan_fn = h00._scan_tree_hygiene_stdlib
    orig_iso_fn = h00.run_snapshot_build_isolated
    swapped_cand_root = [False]
    def _swap_cand_root_scan(*a, **kw):
        res_scan = orig_scan_fn(*a, **kw)
        if not swapped_cand_root[0]:
            swapped_cand_root[0] = True
            os.rename(hyg, moved_hyg)
            os.rename(decoy_root, hyg)
        return res_scan
    buf_rswap = io.StringIO()
    try:
        h00._scan_tree_hygiene_stdlib = _swap_cand_root_scan
        h00.run_snapshot_build_isolated = lambda *a, **kw: h00.load_json(moved_hyg / h00.REPORT_REL)
        with redirect_stdout(buf_rswap):
            cand_swap_rc = h00.main(["--verify", "--repo-root", str(hyg)])
    finally:
        h00._scan_tree_hygiene_stdlib = orig_scan_fn
        h00.run_snapshot_build_isolated = orig_iso_fn
        if moved_hyg.exists():
            shutil.rmtree(hyg, ignore_errors=True)
            os.rename(moved_hyg, hyg)
        shutil.rmtree(decoy_root, ignore_errors=True)
    out["broken_dotdot_errs"] = broken_dotdot_errs
    out["cand_root_swap"] = {"rc": cand_swap_rc, "swapped": swapped_cand_root[0], "doc": json.loads(buf_rswap.getvalue().strip())}
    # (a1) Escaping directory symlink pointing outside candidate root -> MUST FAIL.
    esc_link = hyg / "tools" / "escape_dir"
    os.symlink(root / "docs", esc_link)
    p_esc = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(hyg)],
        cwd=root, capture_output=True, text=True,
    )
    esc_link.unlink()
    # (a1b) Escaping regular-file symlink pointing outside candidate root -> MUST FAIL.
    esc_file = hyg / "tools" / "escape_file.py"
    os.symlink(root / "README.md", esc_file)
    p_esc_file = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(hyg)],
        cwd=root, capture_output=True, text=True,
    )
    esc_file.unlink()
    # (a1c) Directory replacement between admission (lstat) and descent (openat) -> MUST FAIL.
    race_dir = hyg / "tools" / "race_sub"
    race_dir.mkdir()
    decoy_dir = hyg / "tools" / "race_decoy"
    decoy_dir.mkdir()
    def _swap_open(path_arg, flags, *a, **kw):
        if path_arg == "race_sub" and "dir_fd" in kw:
            shutil.rmtree(race_dir)
            os.rename(decoy_dir, race_dir)
        return os.open(path_arg, flags, *a, **kw)
    race_errs = h00._scan_tree_hygiene_stdlib(hyg / "tools", "tools", repo_root=hyg, _open_fn=_swap_open)
    shutil.rmtree(race_dir, ignore_errors=True)
    shutil.rmtree(decoy_dir, ignore_errors=True)
    # (a2) True ancestor cycle symlink -> MUST FAIL with cyclic diagnostic.
    cyc_dir = hyg / "tools" / "cyc_a"
    cyc_dir.mkdir()
    os.symlink(cyc_dir, cyc_dir / "loop_back")
    p_cyc = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(hyg)],
        cwd=root, capture_output=True, text=True,
    )
    shutil.rmtree(cyc_dir)
    # (a3) Missing required subtree root (clouds/) -> MUST FAIL.
    shutil.rmtree(hyg / "clouds")
    p_miss_root = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(hyg)],
        cwd=root, capture_output=True, text=True,
    )
    shutil.copytree(root / "clouds", hyg / "clouds", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    # (a) Add ONLY nested empty tools/nested/__pycache__ -> must fail FAIL_HYGIENE with exact relative path.
    nested_pc = hyg / "tools" / "nested" / "__pycache__"
    nested_pc.mkdir(parents=True)
    p_nested = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(hyg)],
        cwd=root, capture_output=True, text=True,
    )
    shutil.rmtree(hyg / "tools" / "nested")
    # (b) Add ONLY an unreadable nested directory (unprivileged user) -> must fail FAIL_HYGIENE on traversal error.
    unreadable_info = {"skipped_root": True}
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        locked = hyg / "tools" / "locked_subdir"
        locked.mkdir()
        os.chmod(locked, 0o000)
        try:
            p_unr = subprocess.run(
                [sys.executable, "-I", "-B", str(root / "tools/h00_audit.py"), "--verify", "--repo-root", str(hyg)],
                cwd=root, capture_output=True, text=True,
            )
            unreadable_info = {"skipped_root": False, "rc": p_unr.returncode, "doc": json.loads(p_unr.stdout.strip())}
        finally:
            os.chmod(locked, 0o700)
            shutil.rmtree(locked, ignore_errors=True)
    out["hyg_base_rc"] = p_hyg_base.returncode
    out["alias_sib_rc"] = p_alias.returncode
    out["race_linked_errs"] = race_linked_errs
    out["race_root_errs"] = race_root_errs
    out["esc_dir"] = {"rc": p_esc.returncode, "doc": json.loads(p_esc.stdout.strip())}
    out["esc_file"] = {"rc": p_esc_file.returncode, "doc": json.loads(p_esc_file.stdout.strip())}
    out["race_errs"] = race_errs
    out["cyc_dir"] = {"rc": p_cyc.returncode, "doc": json.loads(p_cyc.stdout.strip())}
    out["miss_root"] = {"rc": p_miss_root.returncode, "doc": json.loads(p_miss_root.stdout.strip())}
    out["nested_pyc"] = {"rc": p_nested.returncode, "doc": json.loads(p_nested.stdout.strip())}
    out["unreadable_dir"] = unreadable_info

import py_compile
with tempfile.TemporaryDirectory(prefix="vc-nc29b-sameroot-pyc-") as td4:
    sr = Path(td4)
    marker = sr / "IMPORTED_MARKER.txt"
    for d in ("clouds", "tests", "tools", "vericull", "public"):
        (sr / d).mkdir(parents=True)
    shutil.copyfile(root / "tools/h00_audit.py", sr / "tools/h00_audit.py")
    shutil.copyfile(root / "tools/sign_assurance_manifest.py", sr / "tools/sign_assurance_manifest.py")
    shutil.copyfile(root / "public/LICENSE.txt", sr / "public/LICENSE.txt")
    shutil.copyfile(root / "public/THIRD_PARTY_NOTICES.txt", sr / "public/THIRD_PARTY_NOTICES.txt")
    (sr / "vericull" / "__init__.py").write_text("", encoding="utf-8")
    poison_src = sr / "vericull" / "core.py"
    poison_src.write_text(f"from pathlib import Path\\nPath({str(marker)!r}).write_text('imported', encoding='utf-8')\\n", encoding="utf-8")
    py_compile.compile(str(poison_src), doraise=True)
    p_sr = subprocess.run(
        [sys.executable, "-I", "-B", str(sr / "tools/h00_audit.py"), "--verify"],
        cwd=sr, capture_output=True, text=True,
    )
    out["sameroot_pyc"] = {
        "rc": p_sr.returncode,
        "doc": json.loads(p_sr.stdout.strip()),
        "marker_created": marker.exists(),
    }

# 6. Status-branch unit test of h00_audit.main()'s signed partial-pillar gate (stubbed manifest + replay):
#    proves that when a matching signed report has any pillar != PASS (e.g. P6=PARTIAL_SINGLE_CLOUD_WITNESS),
#    main() emits verify="PARTIAL" and exits 1 rather than emitting verify="ok" and exit 0.
import io
from contextlib import redirect_stdout
partial_rep = copy.deepcopy(h00.load_json(root / h00.REPORT_REL))
partial_rep["pillars"]["P6_DEFECT_LEDGER_ASSURANCE_AND_CLOUD_WITNESS"]["status"] = "PARTIAL_SINGLE_CLOUD_WITNESS"
partial_bytes = h00.render(partial_rep)

orig_load_m = h00.load_module
orig_stage_m = h00.stage_authenticated_snapshot
orig_run_iso = h00.run_snapshot_build_isolated
orig_extra_m = h00.collect_signed_extra_bytes
def partial_load_module(name, path):
    mod = orig_load_m(name, path)
    if name == "vc_sign_manifest":
        def fake_vm(r, mp, pp, out_verified_bytes=None, **kw):
            if out_verified_bytes is not None:
                out_verified_bytes[h00.REPORT_REL] = partial_bytes
                out_verified_bytes[h00.MERKLE_DOSSIER_REL] = (root / h00.MERKLE_DOSSIER_REL).read_bytes()
            return []
        mod.verify_manifest = fake_vm
    return mod

buf_part = io.StringIO()
try:
    h00.load_module = partial_load_module
    h00.collect_signed_extra_bytes = lambda *a, **kw: ({}, [])
    h00.stage_authenticated_snapshot = lambda *a, **kw: root
    h00.run_snapshot_build_isolated = lambda *a, **kw: partial_rep
    with redirect_stdout(buf_part):
        rc_part = h00.main(["--verify"])
finally:
    h00.load_module = orig_load_m
    h00.collect_signed_extra_bytes = orig_extra_m
    h00.stage_authenticated_snapshot = orig_stage_m
    h00.run_snapshot_build_isolated = orig_run_iso
out["partial_pillar"] = {"rc": rc_part, "doc": json.loads(buf_part.getvalue().strip())}

print(json.dumps(out))
`);
    assert.equal(h00R11Check.tok_abs.rc, 2);
    assert.match(h00R11Check.tok_abs.out, /verifier-issued snapshot token/);
    assert.equal(h00R11Check.tok_mis.rc, 2);
    assert.match(h00R11Check.tok_mis.out, /snapshot token mismatch/);
    assert.equal(h00R11Check.tok_mode.rc, 2);
    assert.match(h00R11Check.tok_mode.out, /permissions must be 0600/);
    assert.equal(h00R11Check.pyc.rc, 1);
    assert.equal(h00R11Check.pyc.doc.executions_started, 0);
    assert.ok(
      (h00R11Check.pyc.doc.signed_manifest_errors || []).some((e) => String(e).includes("tools/__pycache__")),
      `tools/__pycache__ hygiene must reject specifically, got: ${JSON.stringify(h00R11Check.pyc.doc)}`,
    );
    assert.deepEqual(h00R11Check.overlap_base_errs, []);
    assert.ok(
      h00R11Check.overlap_errs.some((e) => String(e).includes("conflicting signed SHA-256 pin for already-verified")),
      `overlapping conflicting extra pin must be rejected, got: ${JSON.stringify(h00R11Check.overlap_errs)}`,
    );
    assert.deepEqual(h00R11Check.ext_base_errs, []);
    assert.ok(
      h00R11Check.ext_inf_errs.some((e) => String(e).includes("57/57")),
      `inflated 58/58 oracle counts must be rejected, got: ${JSON.stringify(h00R11Check.ext_inf_errs)}`,
    );
    assert.ok(h00R11Check.ext_dup_errs.some((e) => String(e).includes("unexpected or duplicate check id")));
    assert.ok(h00R11Check.ext_unk_errs.some((e) => String(e).includes("unexpected or duplicate check id")));
    assert.ok(h00R11Check.ext_failrow_errs.some((e) => String(e).includes("did not pass all runtimes")));
    assert.ok(h00R11Check.ext_no_nat_errs.some((e) => String(e).includes("O2/W-0-4")), "missing required native runtime must be rejected");
    assert.ok(h00R11Check.ext_extra_rt_errs.some((e) => String(e).includes("O1/RFC8032-TEST1/derive")), "unexpected extra runtime must be rejected");
    assert.ok(h00R11Check.ext_rt_false_errs.some((e) => String(e).includes("did not pass all runtimes")));
    assert.ok(h00R11Check.ext_rt_mm_errs.some((e) => String(e).includes("did not pass all runtimes")));
    assert.ok(h00R11Check.ext_par_false_errs.some((e) => String(e).includes("divergences=1")));
    assert.ok(h00R11Check.ext_no_obs_errs.some((e) => String(e).includes("O1/RFC8032-TEST1/derive")), "missing observed dict with pass=true must be rejected");
    assert.ok(h00R11Check.ext_bad_obs_errs.some((e) => String(e).includes("did not pass all runtimes with verified observations")), "wrong observation with pass=true must be rejected");
    assert.ok(h00R11Check.ext_div_obs_errs.some((e) => String(e).includes("divergences=1")), "divergent runtime observations with parity_ok=true must be rejected");
    assert.ok(h00R11Check.ext_all_bad_f32_w_errs.some((e) => String(e).includes("did not pass all runtimes")), "common invalid Wilson binary32 bits across all runtimes must be rejected");
    assert.ok(h00R11Check.ext_all_bad_f32_g_errs.some((e) => String(e).includes("did not pass all runtimes")), "common invalid GBDT binary32 bits across all runtimes must be rejected");
    assert.ok(h00R11Check.ext_bad_sarif_card_errs.some((e) => String(e).includes("did not pass all runtimes")), "common invalid SARIF severity cardinality across all runtimes must be rejected");
    assert.ok(h00R11Check.ext_bad_lex_sh_errs.some((e) => String(e).includes("did not pass all runtimes")), "common invalid shadowed lexer offset across all runtimes must be rejected");
    assert.ok(h00R11Check.ext_bad_lex_unsh_errs.some((e) => String(e).includes("did not pass all runtimes")), "common invalid unshadowed lexer offset across all runtimes must be rejected");
    assert.ok(h00R11Check.ext_bool_int_obs_errs.some((e) => String(e).includes("did not pass all runtimes")), "common bool-to-int observation mutation across all runtimes must be rejected");
    assert.ok(h00R11Check.ext_bool_int_exp_errs.some((e) => String(e).includes("did not pass all runtimes")), "bool-to-int expected mutation must be rejected");
    assert.equal(h00R11Check.lex_unit.rep_first_ok, true, "first inactive needle occurrence must pass shadow-offset check");
    assert.equal(h00R11Check.lex_unit.rep_second_bad, false, "second repeated needle occurrence must fail first-shadow-offset check");
    assert.equal(h00R11Check.lex_unit.act_off_bad, false, "active occurrence before inactive shadow must be rejected");
    assert.equal(h00R11Check.lex_unit.inact_off_ok, true, "first inactive occurrence after active occurrence must pass");
    assert.equal(h00R11Check.lex_unit.trunc_exp_bad, false, "truncated expected_shadowed list must be rejected");
    assert.equal(h00R11Check.lex_unit.open_before_bad, false, "occurrence before span_start on open-ended span (span_end=0) must fail");
    assert.equal(h00R11Check.lex_unit.open_in_ok, true, "occurrence at/after span_start on open-ended span (span_end=0) must pass");
    assert.equal(h00R11Check.lex_unit.inv_span_bad, false, "reversed invalid span must fail shadow-offset check");
    assert.equal(h00R11Check.lex_unit.cpp_ok, true, "C++ lang_hint=2 must treat // comments as shadowed");
    assert.equal(h00R11Check.lex_unit.cpp_hash_not_comment, true, "C++ lang_hint=2 must NOT treat # as a Python comment");
    assert.equal(h00R11Check.lex_unit.mba_lit_unshadowed, true, "absence claim (must_be_absent=1) inside string literal must NOT be shadowed");
    assert.equal(h00R11Check.lex_unit.unsh_hidden_rejected, true, "unshadowed expectation must fail when scanner finds a shadowed comment match");
    const expectedSmokeLexRoster = [
      "auto_claim_oob99_blocked",
      "auto_claim_text_blocked",
      "auto_nested_blk",
      "auto_nested_blk_d1_bt",
      "auto_nested_blk_d1_line",
      "auto_nested_blk_d1_str",
      "auto_rust_lifetime",
      "cpp_u8r_raw",
      "explicit_text_unshadowed",
      "go_backtick",
      "js_cr_main",
      "js_cr_str",
      "js_cr_sub",
      "js_esc_crlf",
      "js_nested_tmpl",
      "rust_lifetime",
      "rust_raw_9",
      "splice_slash",
      "sweep_auto_c0_wins",
      "sweep_explicit_ignores_c0",
    ];
    assert.deepEqual(
      Object.keys(h00R11Check.lex_unit.smoke_lex).sort(),
      expectedSmokeLexRoster,
      "ABI-equivalent lexer fallback roster must match expected keys exactly (never empty or truncated)",
    );
    for (const k of expectedSmokeLexRoster) {
      assert.equal(h00R11Check.lex_unit.smoke_lex[k], true, `ABI-equivalent lexer fallback failed native fixture '${k}'`);
    }
    assert.equal(h00R11Check.tslash.file_slash_err, true, "regular-file symlink ending in '/' must fail hygiene");
    assert.equal(h00R11Check.tslash.file_dot_err, true, "regular-file symlink ending in '/.' must fail hygiene");
    assert.equal(h00R11Check.tslash.dir_slash_ok, true, "directory symlink ending in '/' must pass hygiene");
    assert.equal(h00R11Check.tslash.dir_dot_ok, true, "directory symlink ending in '/.' must pass hygiene");
    assert.deepEqual(h00R11Check.html_valid_errs, [], "valid downloads page must pass DOM parser");
    assert.ok(h00R11Check.html_commented_errs.some((e) => String(e).includes("release-actions <a>")), "commented-out download link must be rejected by HTML parser");
    assert.equal(h00R11Check.html_template_bundle_hidden, true, "single-anchor <template> control must hide target bundle link");
    assert.equal(h00R11Check.html_template_sha_kept, true, "single-anchor <template> control must keep following .sha256 link counted");
    assert.ok(h00R11Check.html_template_errs.some((e) => String(e).includes("release-actions <a>")), "inert <template>-wrapped download link must be rejected by HTML parser");
    assert.ok(h00R11Check.html_inert_errs.some((e) => String(e).includes("release-actions <a>")), "HTML inert attribute on release-actions must hide links and fail closed");
    assert.deepEqual(h00R11Check.html_inert_restored_errs, [], "removing HTML inert attribute from release-actions must pass");
    assert.ok(h00R11Check.html_inert_meta_errs.some((e) => String(e).includes("release-meta digest record")), "HTML inert attribute on release-meta paragraph must hide metadata and fail closed");
    assert.ok(h00R11Check.html_hidden_actions_errs.some((e) => String(e).includes("release-actions <a>")), "HTML hidden attribute on release-actions must hide links and fail closed");
    assert.ok(h00R11Check.html_hidden_meta_errs.some((e) => String(e).includes("release-meta digest record")), "HTML hidden attribute on release-meta paragraph must hide metadata and fail closed");
    assert.ok(h00R11Check.html_sc_hidden_errs.some((e) => String(e).includes("forbidden self-closing non-void HTML element <div/>")), "self-closing non-void <div hidden/> must emit explicit self-closing error");
    assert.ok(h00R11Check.html_sc_hidden_errs.some((e) => String(e).includes("release-actions <a>")), "links beneath <div hidden/> must remain suppressed and fail verification");
    assert.ok(h00R11Check.html_sc_hidden_errs.some((e) => String(e).includes("release-meta digest record")), "digest metadata beneath <div hidden/> must remain suppressed and fail verification");
    assert.ok(h00R11Check.html_open_hidden_actions_errs.some((e) => String(e).includes("actions=0")), "closing <div class='release-actions'> with open <span hidden> must unwind actions scope so visible sibling <a> does not count");
    assert.ok(h00R11Check.html_open_hidden_article_errs.some((e) => String(e).includes("actions=0")), "closing #pkg-h00-assurance with open <div hidden> must unwind article scope for release-actions");
    assert.ok(h00R11Check.html_open_hidden_article_errs.some((e) => String(e).includes("found 0")), "closing #pkg-h00-assurance with open <div hidden> must unwind article scope for release-meta");
    assert.deepEqual(h00R11Check.html_inline_svg_errs, [], "valid inline <svg><path .../></svg> foreign content must be accepted without false self-closing error");
    assert.ok(h00R11Check.html_svg_fo_base_errs.some((e) => String(e).includes("forbidden <base> element")), "<base> inside <svg><foreignObject> HTML integration point must fail closed");
    assert.ok(h00R11Check.html_svg_fo_base_errs.some((e) => String(e).includes("unsupported SVG HTML integration element <foreignobject>")), "<foreignObject> must also emit explicit unsupported foreign element diagnostic");
    assert.ok(h00R11Check.html_svg_div_hidden_errs.some((e) => String(e).includes("unsupported foreign HTML breakout <div> inside svg")), "<svg><div hidden></svg> must report HTML breakout inside svg");
    assert.ok(h00R11Check.html_svg_div_hidden_errs.some((e) => String(e).includes("actions=0")), "<svg><div hidden></svg> breakout must keep subsequent release-actions links suppressed");
    assert.ok(h00R11Check.html_svg_div_hidden_errs.some((e) => String(e).includes("found 0")), "<svg><div hidden></svg> breakout must keep subsequent release-meta digest record suppressed");
    assert.ok(h00R11Check.html_svg_p_link_errs.some((e) => String(e).includes("unsupported foreign HTML breakout <p> inside svg")), "<svg><p><a>...</a></p></svg> must report HTML breakout inside svg");
    assert.ok(h00R11Check.html_svg_p_link_errs.some((e) => String(e).includes("page_hrefs=2")), "<svg><p><a>...</a></p></svg> breakout must count the active HTML link");
    assert.ok(h00R11Check.html_math_ann_html_errs.some((e) => String(e).includes("forbidden <base> element")), "<math><annotation-xml encoding='text/html'><base> must enter HTML namespace and catch <base>");
    assert.ok(h00R11Check.html_math_ann_xhtml_errs.some((e) => String(e).includes("forbidden <base> element")), "<math><annotation-xml encoding='application/xhtml+xml'><base> must enter HTML namespace and catch <base>");
    assert.equal(h00R11Check.html_ns_checks.math_other_enc.all_links, 0, "non-HTML MathML annotation-xml encoding must stay in MathML namespace and not count HTML <a>");
    assert.ok(h00R11Check.html_ns_checks.math_other_enc.fc_errs.length > 0, "unsupported <math> must fail closed");
    assert.equal(h00R11Check.html_ns_checks.svg_ann_xml.all_links, 0, "<annotation-xml> inside <svg> is not an SVG HTML integration point");
    assert.ok(h00R11Check.html_ns_checks.svg_ann_xml.fc_errs.length > 0, "unsupported <annotation-xml> in <svg> must fail closed");
    assert.equal(h00R11Check.html_ns_checks.math_fo.all_links, 0, "<foreignObject> inside <math> is not a MathML HTML integration point");
    assert.ok(h00R11Check.html_ns_checks.math_fo.fc_errs.length > 0, "unsupported <foreignObject> in <math> must fail closed");
    assert.equal(h00R11Check.html_ns_checks.svg_hidden_fo.all_links, 0, "suppression on <svg hidden> must inherit into <foreignObject> HTML descendants");
    assert.equal(h00R11Check.html_ns_checks.svg_hidden_fo.action_links, 0, "suppression on <svg hidden> must prevent counting release-actions links");
    assert.ok(h00R11Check.html_ns_checks.svg_hidden_fo.fc_errs.length > 0, "<foreignObject> inside <svg hidden> must also fail closed");
    assert.deepEqual(h00R11Check.html_textarea_tpl_errs, [], "literal <template> inside raw-text <textarea> must not push template mode or suppress subsequent visible links");
    assert.deepEqual(h00R11Check.html_tpl_textarea_end_errs, [], "literal </template> inside <template><textarea></template></textarea> must not exit template mode prematurely");
    assert.ok(h00R11Check.html_misnested_supp_errs.some((e) => String(e).includes("misnested end tag </b> closing across suppressed element")), "misnested <b hidden><p></b> must fail closed explicitly");
    assert.ok(h00R11Check.html_inline_style_errs.some((e) => String(e).includes("forbidden inline style attribute")), "inline style attribute inside #pkg-h00-assurance must fail closed");
    assert.ok(h00R11Check.html_svg_style_errs.some((e) => String(e).includes("forbidden inline style attribute on <svg>")), "inline style attribute on <svg> inside #pkg-h00-assurance must fail closed");
    assert.ok(h00R11Check.html_svg_path_style_errs.some((e) => String(e).includes("forbidden inline style attribute on <path>")), "inline style attribute on <path/> inside #pkg-h00-assurance must fail closed");
    assert.ok(h00R11Check.html_tpl_style_errs.some((e) => String(e).includes("forbidden inline style attribute on <template>")), "inline style attribute on <template> inside #pkg-h00-assurance must fail closed");
    assert.ok(h00R11Check.html_textarea_style_errs.some((e) => String(e).includes("forbidden inline style attribute on <textarea>")), "inline style attribute on <textarea> inside #pkg-h00-assurance must fail closed");
    assert.ok(h00R11Check.html_noframes_errs.some((e) => String(e).includes("unsupported <noframes>")), "<noframes> on downloads page must fail closed");
    assert.ok(h00R11Check.html_noframes_errs.some((e) => String(e).includes("actions=0")), "<noframes> wrapping target anchor must hide that anchor from release-actions");
    assert.ok(h00R11Check.html_plaintext_errs.some((e) => String(e).includes("forbidden <plaintext>")), "<plaintext> on downloads page must fail closed");
    assert.ok(h00R11Check.html_plaintext_errs.some((e) => String(e).includes("actions=0")), "<plaintext> must consume to EOF hiding release-actions");
    assert.ok(h00R11Check.html_plaintext_errs.some((e) => String(e).includes("found 0")), "<plaintext> must consume to EOF hiding release-meta digest record");
    assert.ok(h00R11Check.html_tpl_child_style_errs.some((e) => String(e).includes("forbidden inline style attribute on <div>")), "inline style attribute on element inside <template> within #pkg-h00-assurance must fail closed");
    assert.deepEqual(
      h00R11Check.html_tpl_selfclose_errs,
      ["forbidden self-closing non-void HTML element <template/> in public/downloads/index.html"],
      `self-closing <template/> inside <template> must preserve exact surviving link/digest counts and report ONLY the self-closing diagnostic, got: ${JSON.stringify(h00R11Check.html_tpl_selfclose_errs)}`,
    );
    assert.ok(h00R11Check.html_decoy_dl_errs.some((e) => String(e).includes("page_downloads=2")), "decoy anchor with duplicate download= attribute must fail closed");
    assert.ok(h00R11Check.html_base_tag_errs.some((e) => String(e).includes("forbidden <base> element")), "<base> element on downloads page must fail closed");
    assert.ok(h00R11Check.html_dup_errs.some((e) => String(e).includes("release-actions <a>")), "duplicate download link must be rejected by HTML parser");
    assert.deepEqual(h00R11Check.html_reordered_errs, [], "reordered download/href attributes must still be accepted by HTML parser");
    assert.ok(h00R11Check.html_dup_href_errs.some((e) => String(e).includes("duplicate 'href' attribute")), "duplicate href attribute must be rejected by HTML parser");
    assert.ok(h00R11Check.html_escaped_code_errs.some((e) => String(e).includes("release-meta digest record")), "escaped &lt;code&gt; text must be rejected by structured token parser");
    assert.equal(h00R11Check.kit_base_sm_rc, 0, "complete candidate must verify clean (rc=0) BEFORE externalizing manifest symlink");
    assert.equal(h00R11Check.kit_base_bkb_rc, 0, "complete candidate must pass build_kit_bundles --verify BEFORE externalizing manifest symlink");
    assert.equal(h00R11Check.kit_base_bwk_rc, 0, "complete candidate must pass build_witness_kit --verify BEFORE externalizing manifest symlink");
    assert.equal(h00R11Check.kit_restored_bwk_rc, 0, "restoring real manifest file must make build_witness_kit --verify pass (rc=0) again");
    assert.equal(h00R11Check.kit_p4_sym_rc, 1, "build_witness_kit --verify must return exit 1 (structured MISMATCH) when a PHASE4_FILES source is symlinked with valid manifest");
    assert.equal(h00R11Check.kit_p4_sym_doc.verify, "MISMATCH", "PHASE4_FILES source symlink must emit verify='MISMATCH'");
    assert.match(String(h00R11Check.kit_p4_sym_doc.error || ""), /clouds\/vericull_cloud_witness\.py/, "PHASE4_FILES source symlink mismatch must name source path");
    assert.match(String(h00R11Check.kit_p4_sym_doc.error || ""), /symlink/, "PHASE4_FILES source symlink mismatch must report symlink confinement reason");
    assert.equal(h00R11Check.kit_p4_restored_rc, 0, "restoring real PHASE4_FILES source file must make build_witness_kit --verify pass (rc=0) again");
    assert.equal(h00R11Check.bkb_inner_tamper_rc, 1, "build_kit_bundles --verify must exit 1 with structured MISMATCH when an inner signed archive is tampered");
    assert.equal(h00R11Check.bkb_inner_tamper_doc.verify, "MISMATCH", "inner signed archive tamper must emit verify='MISMATCH'");
    assert.ok(
      (h00R11Check.bkb_inner_tamper_doc.bundles || []).some(
        (b) => b.ok === false && String(b.error || "").includes("vericull-witness-kit-v4.tar.gz") && String(b.error || "").includes("sha_mismatch"),
      ),
      `inner signed archive tamper must report bundle error naming archive & sha_mismatch, got: ${JSON.stringify(h00R11Check.bkb_inner_tamper_doc)}`,
    );
    assert.equal(h00R11Check.bkb_inner_restored_rc, 0, "restoring inner signed archive must make build_kit_bundles --verify pass (rc=0) again");
    assert.equal(h00R11Check.rk_sym_rc, 1, "build_open_refutation_kit --verify must exit 1 when a source file is symlinked outside candidate root even with valid bytes");
    assert.equal(h00R11Check.rk_sym_doc.verify, "MISMATCH", "refutation-kit source symlink must emit verify='MISMATCH'");
    assert.match(String(h00R11Check.rk_sym_doc.error || ""), /tools\/sealed\/run_phase7_spub_eval\.v4\.0\.0-sealed\.py/, "refutation-kit source symlink error must name full relative source path");
    assert.match(String(h00R11Check.rk_sym_doc.error || ""), /symlink/, "refutation-kit source symlink error must report symlink confinement reason");
    assert.equal(h00R11Check.rk_restored_rc, 0, "restoring refutation-kit source file must make build_open_refutation_kit --verify pass (rc=0) again");
    assert.match(h00R11Check.bwk_oserr_msg, /clouds\/vericull_cloud_witness\.py/, "_read_candidate_capped OSError wrapper must retain source rel path");
    assert.match(h00R11Check.bwk_oserr_msg, /simulated witness read I\/O failure/, "_read_candidate_capped OSError wrapper must retain OS error detail");
    const exactEioRe = new RegExp(`read_error:${h00R11Check.eio_errno}(?!\\d)`);
    assert.equal(h00R11Check.bwk_eio_rc, 1, "build_witness_kit main(--verify) must exit 1 on candidate archive descriptor EIO");
    assert.equal(h00R11Check.bwk_eio_doc.verify, "MISMATCH", "build_witness_kit archive descriptor EIO must emit verify='MISMATCH'");
    assert.match(String(h00R11Check.bwk_eio_doc.error || ""), exactEioRe, `build_witness_kit archive EIO must match exact ${exactEioRe}, got: ${h00R11Check.bwk_eio_doc.error}`);
    assert.ok(String(h00R11Check.bwk_eio_doc.error || "").includes("public/releases/vericull-witness-kit-v4.tar.gz"), `build_witness_kit archive EIO must name full rel path, got: ${h00R11Check.bwk_eio_doc.error}`);
    assert.equal(h00R11Check.bwk_man_eio_rc, 1, "build_witness_kit main(--verify) must exit 1 on candidate manifest descriptor EIO");
    assert.equal(h00R11Check.bwk_man_eio_doc.verify, "MISMATCH", "build_witness_kit manifest descriptor EIO must emit verify='MISMATCH'");
    assert.match(String(h00R11Check.bwk_man_eio_doc.error || ""), exactEioRe, `build_witness_kit manifest EIO must match exact ${exactEioRe}, got: ${h00R11Check.bwk_man_eio_doc.error}`);
    assert.ok(String(h00R11Check.bwk_man_eio_doc.error || "").includes("public/audit/assurance-manifest.json"), `build_witness_kit manifest EIO must name full manifest rel path, got: ${h00R11Check.bwk_man_eio_doc.error}`);
    assert.equal(h00R11Check.bkb_eio_rc, 1, "build_kit_bundles main(--verify) must exit 1 on candidate downloads-page descriptor EIO");
    assert.equal(h00R11Check.bkb_eio_doc.verify, "MISMATCH", "build_kit_bundles descriptor EIO must emit verify='MISMATCH'");
    assert.ok(
      (h00R11Check.bkb_eio_doc.bundles || []).some((b) =>
        (b.html_errors || []).some((e) => exactEioRe.test(String(e)) && String(e).includes("public/downloads/index.html")),
      ),
      `build_kit_bundles descriptor EIO must match exact ${exactEioRe} and page path, got: ${JSON.stringify(h00R11Check.bkb_eio_doc)}`,
    );
    assert.equal(h00R11Check.h00_lic_eio_rc, 1, "h00_audit main(--verify) must exit 1 (structured FAIL_HYGIENE) on candidate public/LICENSE.txt descriptor EIO");
    assert.equal(h00R11Check.h00_lic_eio_doc.executions_started, 0, "h00_audit candidate notice EIO must start zero executions");
    assert.equal(h00R11Check.h00_lic_eio_doc.pillars?.P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST, "FAIL_HYGIENE");
    assert.ok(
      (h00R11Check.h00_lic_eio_doc.signed_manifest_errors || []).some((e) => String(e).includes("public/LICENSE.txt") && exactEioRe.test(String(e))),
      `h00_audit candidate notice EIO must report public/LICENSE.txt and exact ${exactEioRe}, got: ${JSON.stringify(h00R11Check.h00_lic_eio_doc)}`,
    );
    assert.equal(h00R11Check.ext_ww_rc, 1, "extract_authenticated_kit must reject group/world-writable parent directory");
    assert.match(String(h00R11Check.ext_ww_doc.error || ""), /group\/world-writable/);
    assert.equal(h00R11Check.ext_norm_rc, 1, "extract_authenticated_kit must refuse exit 0 when dest_dir is replaced before normal completion (no injected exception)");
    assert.match(String(h00R11Check.ext_norm_doc.error || ""), /destination directory binding changed before extraction completed/);
    assert.equal(h00R11Check.ext_norm_doc.incomplete_cleanup, true, "replaced destination cleanup must report incomplete_cleanup=true");
    assert.equal(h00R11Check.ext_norm_empty_survived, true, "EMPTY replacement directory must survive with its exact (st_dev, st_ino) intact");
    assert.equal(h00R11Check.ext_norm_orig_cleaned, true, "moved original destination must still be cleaned via pinned dest_fd");
    assert.equal(h00R11Check.ext_child_rc, 1, "extract_authenticated_kit must exit 1 on failure after child replacement");
    assert.equal(h00R11Check.ext_child_doc.incomplete_cleanup, true, "replaced recorded child must report incomplete_cleanup=true");
    assert.ok((h00R11Check.ext_child_doc.cleanup_skipped || []).includes(h00R11Check.ext_child_first), `cleanup_skipped must name replaced child ${h00R11Check.ext_child_first}, got: ${JSON.stringify(h00R11Check.ext_child_doc)}`);
    assert.equal(h00R11Check.ext_child_survived, true, "identity-verified cleanup must NEVER unlink a replaced child regular file");
    assert.equal(h00R11Check.ext_child_second_removed, true, "identity-verified cleanup must still unlink our own unreplaced extracted child file");
    assert.equal(h00R11Check.ext_rep_rc, 1, "extract_authenticated_kit must return exit 1 on mid-extraction failure");
    assert.match(String(h00R11Check.ext_rep_doc.error || ""), /injected extraction failure after replacement/);
    assert.equal(h00R11Check.ext_rep_survived, true, "extract_authenticated_kit error cleanup must NEVER delete a replacement directory or its sentinel file");
    assert.equal(h00R11Check.ext_orig_cleaned, true, "extract_authenticated_kit error cleanup must still remove our own created entries via pinned dest_fd");
    assert.equal(h00R11Check.ext_clean_rc, 1, "normal extraction failure must return exit 1");
    assert.equal(h00R11Check.ext_clean_doc.incomplete_cleanup, false, "normal extraction failure without replacement must report incomplete_cleanup=false");
    assert.equal(h00R11Check.ext_clean_removed, true, "normal extraction failure without replacement must cleanly rmdir our verified dest_dir");
    assert.equal(h00R11Check.ext_par_rc, 1, "extract_authenticated_kit must refuse exit 0 when an ancestor directory is swapped before normal completion");
    assert.match(String(h00R11Check.ext_par_doc.error || ""), /destination ancestor directory binding changed before extraction completed/);
    assert.equal(h00R11Check.ext_par_doc.incomplete_cleanup, true, "parent-binding swap cleanup must report incomplete_cleanup=true");
    assert.equal(h00R11Check.ext_par_rep_survived, true, "replacement directory under swapped parent must survive with exact (st_dev, st_ino)");
    assert.equal(h00R11Check.ext_par_orig_cleaned, true, "moved original destination under swapped parent must still be cleaned via pinned dest_fd");
    for (const field of ["size", "mtime", "ctime"]) {
      const c = h00R11Check.ext_sameino_cases[field];
      assert.equal(c.rc, 1, `same-inode ${field} mismatch failure must exit 1`);
      assert.equal(c.doc.incomplete_cleanup, true, `same-inode ${field} mismatch alone must report incomplete_cleanup=true`);
      assert.ok((c.doc.cleanup_skipped || []).includes(c.first), `same-inode ${field} mismatch must list ${c.first} in cleanup_skipped`);
      assert.equal(c.file_survived, true, `same-inode ${field} mismatch alone must NOT unlink file`);
    }
    assert.equal(h00R11Check.ext_sameino_cases.unchanged.rc, 1, "unchanged-identity failure must exit 1");
    assert.equal(h00R11Check.ext_sameino_cases.unchanged.doc.incomplete_cleanup, false, "unchanged 5-tuple identity must clean up completely");
    assert.equal(h00R11Check.ext_sameino_cases.unchanged.dest_removed, true, "unchanged 5-tuple identity must remove destination cleanly");
    assert.equal(h00R11Check.ext_eopen_rc, 1, "early os.open failure after os.mkdir(dest) must exit 1");
    assert.equal(h00R11Check.ext_eopen_doc.incomplete_cleanup, true, "early os.open failure after os.mkdir(dest) must report incomplete_cleanup=true");
    assert.ok((h00R11Check.ext_eopen_doc.cleanup_skipped || []).includes("early_open_fail_dest"), "early os.open failure must name dest in cleanup_skipped");
    assert.equal(h00R11Check.ext_efstat_rc, 1, "early os.fstat failure after os.open(dest) must exit 1");
    assert.equal(h00R11Check.ext_efstat_doc.incomplete_cleanup, true, "early os.fstat failure after os.open(dest) must report incomplete_cleanup=true");
    assert.ok((h00R11Check.ext_efstat_doc.cleanup_skipped || []).includes("early_fstat_fail_dest"), "early os.fstat failure must name dest in cleanup_skipped");
    assert.equal(h00R11Check.ext_mdir_rc, 1, "member-directory os.open failure right after os.mkdir must exit 1");
    assert.equal(h00R11Check.ext_mdir_doc.incomplete_cleanup, true, "member-directory os.open failure must report incomplete_cleanup=true");
    assert.ok(Boolean(h00R11Check.ext_mdir_hit_name), "member-directory os.open injection must trigger on a created member directory");
    assert.ok((h00R11Check.ext_mdir_doc.cleanup_skipped || []).includes(h00R11Check.ext_mdir_hit_name), `member-directory os.open failure must name ${h00R11Check.ext_mdir_hit_name} in cleanup_skipped, got: ${JSON.stringify(h00R11Check.ext_mdir_doc)}`);
    assert.equal(h00R11Check.ext_dd_rc, 1, "destination path containing '..' must be rejected fail-closed");
    assert.match(String(h00R11Check.ext_dd_doc.error || ""), /must not contain '\.\.'/);
    assert.equal(h00R11Check.ext_sympar_rc, 1, "destination parent traversing caller-supplied symlink must be rejected fail-closed");
    assert.match(String(h00R11Check.ext_sympar_doc.error || ""), /traverses symlink/);
    assert.equal(h00R11Check.ext_aswap_rc, 1, "mid-extraction swap of ancestor directory to symlink must fail closed");
    assert.match(String(h00R11Check.ext_aswap_doc.error || ""), /destination ancestor directory binding changed/);
    assert.equal(h00R11Check.ext_aswap_doc.incomplete_cleanup, true, "ancestor-to-symlink swap must report incomplete_cleanup=true");
    assert.equal(h00R11Check.ext_aswap_other_ok, true, "unrelated symlink target must remain untouched");
    assert.equal(h00R11Check.ext_aswap_orig_cleaned, true, "original moved destination must still be cleaned via pinned dest_fd");
    if (process.platform === "darwin") {
      assert.equal(h00R11Check.ext_mac_alias_clean_rc, 0, "clean extraction under /tmp alias spelling on darwin must succeed");
      assert.equal(h00R11Check.ext_mac_alias_saw_flip, true, "macOS system alias readlink flip must actually be observed");
      assert.equal(h00R11Check.ext_mac_alias_rc, 1, "macOS system alias readlink change mid-extraction must fail closed");
      assert.match(String(h00R11Check.ext_mac_alias_doc.error || ""), /destination ancestor alias binding changed/);
    }
    assert.equal(h00R11Check.ext_alias_unit_pos_err, null, "cross-platform anc_symlinks positive control (matching owner & target) must return null");
    assert.match(String(h00R11Check.ext_alias_unit_err || ""), /destination ancestor alias binding changed/, "cross-platform anc_symlinks unit check must reject mismatched alias target with matching owner");
    assert.match(String(h00R11Check.ext_alias_unit_uid_err || ""), /destination ancestor alias binding changed|root-runner-skip/, "cross-platform anc_symlinks unit check must reject non-root owner when owner_uid defaults to 0");
    assert.equal(h00R11Check.ext_rb_bad_triggered, true, "retained-FD readback corruption injection must trigger");
    assert.equal(h00R11Check.ext_rb_bad_rc, 1, "retained-FD readback byte corruption must fail digest check even with identical inode/metadata");
    assert.match(String(h00R11Check.ext_rb_bad_doc.error || ""), /extracted file contents changed before completion/);
    assert.equal(h00R11Check.ext_cnorm_rc, 1, "normal-return child replacement must fail pre-return verification (exit 1)");
    assert.match(String(h00R11Check.ext_cnorm_doc.error || ""), /extracted file binding changed before completion/);
    assert.equal(h00R11Check.ext_cnorm_doc.incomplete_cleanup, true, "normal-return child replacement cleanup must report incomplete_cleanup=true");
    assert.ok((h00R11Check.ext_cnorm_doc.cleanup_skipped || []).includes(h00R11Check.ext_cnorm_first), "normal-return child replacement must name replaced child in cleanup_skipped");
    assert.equal(h00R11Check.ext_cnorm_survived, true, "normal-return replacement child must survive untouched");
    assert.equal(h00R11Check.ext_cnorm_second_removed, true, "normal-return child replacement cleanup must still unlink our unreplaced file");
    assert.equal(h00R11Check.ext_rogue_rc, 1, "normal-return extra rogue file inside dest must fail pre-return roster verification");
    assert.match(String(h00R11Check.ext_rogue_doc.error || ""), /extracted directory roster changed before completion/);
    assert.equal(h00R11Check.ext_rogue_doc.incomplete_cleanup, true, "rogue file must leave dest incomplete_cleanup=true");
    assert.equal(h00R11Check.ext_rogue_survived, true, "rogue extra file must survive untouched");
    assert.equal(h00R11Check.ext_zwrite_calls, 1, "zero-progress os.write during extraction must abort after exactly 1 write call (no spin loop)");
    assert.equal(h00R11Check.ext_zwrite_rc, 1, "zero-progress os.write during extraction must fail closed instead of looping");
    assert.match(String(h00R11Check.ext_zwrite_doc.error || ""), /short write/);
    assert.ok(!String(h00R11Check.ext_zwrite_doc.error || "").includes("TEST_BUG_SPIN_LOOP_DETECTED"));
    assert.equal(h00R11Check.rk_zwrite_calls, 1, "zero-progress os.write during refutation staging must abort after exactly 1 write call (no spin loop)");
    assert.match(String(h00R11Check.rk_zwrite_err || ""), /short write/, "zero-progress os.write during refutation archive staging must fail closed");
    assert.ok(!String(h00R11Check.rk_zwrite_err || "").includes("TEST_BUG_SPIN_LOOP_DETECTED"));
    assert.equal(h00R11Check.rk_pub_fresh_ok, true, "refutation publisher fresh run must prune only regular 8-hex old archives, preserve non-hex backups and symlinks, and pass --verify");
    assert.equal(h00R11Check.rk_eio_ver_rc, 1, "refutation --verify must fail closed (exit 1) on EIO while inspecting a second matching entry");
    assert.equal(h00R11Check.rk_eio_ver_doc?.verify, "MISMATCH", "refutation --verify EIO must report MISMATCH");
    assert.match(String(h00R11Check.rk_eio_ver_doc?.error || ""), /vericull-refutation-kit-20261123-11111111\.tar\.gz.*errno=5/, "refutation --verify EIO must name entry and errno");
    assert.equal(h00R11Check.rk_pub_idem_ok, true, "refutation publisher byte-identical run must reject duplicate 8-hex regular archive in --verify, prune it, preserve backups/symlinks, and pass --verify");
    assert.equal(h00R11Check.merkle_atomic_clean_ok, true, "clean verify_merkle_dossier(doc=, root=) on full checkout must return [] and populate all 42 blobs");
    assert.ok((h00R11Check.merkle_atomic_bad_errs || []).some((e) => String(e).includes("recomputed RFC 6962 root from leaf_sha256 list disagrees with merkle_root_sha256")), `root-mismatched merkle dossier must emit recomputed-root diagnostic, got: ${JSON.stringify(h00R11Check.merkle_atomic_bad_errs)}`);
    assert.ok(!(h00R11Check.merkle_atomic_bad_errs || []).some((e) => String(e).includes("must be a JSON object")), "verify_merkle_dossier atomicity control must not fail on swapped arguments");
    assert.equal(h00R11Check.merkle_atomic_prepop_unchanged, true, "failed verify_merkle_dossier must not mutate caller out_verified_blobs");
    assert.match(String(h00R11Check.p9_stage_merkle?.err || ""), /staged merkle dossier bytes disagreed/, "Phase 9 first-file (merkle) staged readback mismatch must abort before promotion");
    assert.equal(h00R11Check.p9_stage_merkle?.replace_calls, 0, "Phase 9 merkle staged readback mismatch must execute zero os.replace calls");
    assert.equal(h00R11Check.p9_stage_merkle?.both_preserved, true, "Phase 9 merkle staged readback mismatch must preserve both distinct prior destination files");
    assert.match(String(h00R11Check.p9_stage_report?.err || ""), /staged phase9 report bytes disagreed/, "Phase 9 second-file (report) staged readback mismatch must abort before promotion");
    assert.equal(h00R11Check.p9_stage_report?.replace_calls, 0, "Phase 9 report staged readback mismatch must execute zero os.replace calls");
    assert.equal(h00R11Check.p9_stage_report?.both_preserved, true, "Phase 9 report staged readback mismatch must preserve both distinct prior destination files");
    assert.notEqual(h00R11Check.p15_both_flags?.rc, 0, "Phase 15 --sign --verify combined must fail with argument error");
    assert.match(String(h00R11Check.p15_both_flags?.out || ""), /argument error|not allowed with argument/, "Phase 15 --sign --verify combined must emit argument error");
    assert.equal(h00R11Check.p15_both_flags?.chain_preserved, true, "Phase 15 --sign --verify rejection must not modify attestation-chain.json");
    assert.deepEqual(h00R11Check.env_resign_schema.valid, [], "validly re-signed unmodified payload must pass verify_manifest_envelope");
    assert.ok(h00R11Check.env_resign_schema.bad_generated_on.some((e) => String(e).includes("unexpected generated_on")) && !h00R11Check.env_resign_schema.bad_generated_on.some((e) => String(e).includes("Ed25519")), "re-signed bad generated_on must fail schema check without signature failure");
    assert.ok(h00R11Check.env_resign_schema.bad_formula.some((e) => String(e).includes("native_source_sha256_formula mismatch")) && !h00R11Check.env_resign_schema.bad_formula.some((e) => String(e).includes("Ed25519")), "re-signed bad formula must fail schema check");
    assert.ok(h00R11Check.env_resign_schema.extra_anchor_key.some((e) => String(e).includes("manifesto_anchor mismatch")) && !h00R11Check.env_resign_schema.extra_anchor_key.some((e) => String(e).includes("Ed25519")), "re-signed extra manifesto_anchor key must fail schema check");
    assert.ok(h00R11Check.env_resign_schema.bad_anchor_author.some((e) => String(e).includes("manifesto_anchor mismatch")) && !h00R11Check.env_resign_schema.bad_anchor_author.some((e) => String(e).includes("Ed25519")), "re-signed bad manifesto_anchor author must fail schema check");
    assert.ok(h00R11Check.env_resign_schema.neg_bytes.some((e) => String(e).includes("invalid field value")) && !h00R11Check.env_resign_schema.neg_bytes.some((e) => String(e).includes("Ed25519")), "re-signed negative artifact bytes must fail schema check");
    assert.ok(h00R11Check.env_resign_schema.upper_sha.some((e) => String(e).includes("invalid field value")) && !h00R11Check.env_resign_schema.upper_sha.some((e) => String(e).includes("Ed25519")), "re-signed uppercase artifact sha256 must fail schema check");
    assert.equal(h00R11Check.pyc_pos_hits["vericull.core"], true, "positive control: ordinary import must execute TIMESTAMP poisoned vericull/core.pyc");
    assert.equal(h00R11Check.pyc_pos_hits["tools.sign_assurance_manifest"], true, "positive control: ordinary import must execute TIMESTAMP poisoned tools/sign_assurance_manifest.pyc");
    assert.equal(h00R11Check.pyc_pos_hits["tools.run_phase9_cleanroom_merkle"], true, "positive control: ordinary import must execute TIMESTAMP poisoned tools/run_phase9_cleanroom_merkle.pyc");
    assert.equal(h00R11Check.pyc_positive_import_hit, true, "positive control: standard Python import must execute all three TIMESTAMP poisoned .pyc caches");
    assert.equal(h00R11Check.pyc_standalone_clean, true, "all standalone CLIs, --self-test child probes, and --sign Phase 9 loader must ignore TIMESTAMP poisoned .pyc caches");
    assert.equal(h00R11Check.hyg_lic_rc, 1, "same-length 1-byte mutation of public/LICENSE.txt must fail h00_audit hygiene");
    assert.equal(h00R11Check.hyg_lic_doc.executions_started, 0);
    assert.equal(h00R11Check.hyg_lic_doc.pillars?.P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST, "FAIL_HYGIENE");
    assert.ok((h00R11Check.hyg_lic_doc.signed_manifest_errors || []).some((e) => String(e).includes("public/LICENSE.txt") && String(e).includes("digest mismatch")));
    assert.equal(h00R11Check.hyg_tpn_rc, 1, "same-length 1-byte mutation of public/THIRD_PARTY_NOTICES.txt must fail h00_audit hygiene");
    assert.equal(h00R11Check.hyg_tpn_doc.executions_started, 0);
    assert.equal(h00R11Check.hyg_tpn_doc.pillars?.P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST, "FAIL_HYGIENE");
    assert.ok((h00R11Check.hyg_tpn_doc.signed_manifest_errors || []).some((e) => String(e).includes("public/THIRD_PARTY_NOTICES.txt") && String(e).includes("digest mismatch")));
    assert.equal(h00R11Check.kit_sym_bkb_rc, 1, "build_kit_bundles --verify must reject externalized valid-manifest symlink");
    assert.match(h00R11Check.kit_sym_bkb_out, /symlink/, "build_kit_bundles --verify must emit symlink confinement diagnostic");
    assert.equal(h00R11Check.kit_sym_bwk_rc, 1, "build_witness_kit --verify must reject externalized valid-manifest symlink");
    assert.match(h00R11Check.kit_sym_bwk_out, /symlink/, "build_witness_kit --verify must emit symlink confinement diagnostic");
    assert.equal(h00R11Check.sm_exp_ver_rc, 1, "sign_assurance_manifest --verify with explicit candidate --manifest must reject externalized valid-manifest symlink");
    assert.match(h00R11Check.sm_exp_ver_out, /symlink/, "sign_assurance_manifest --verify must emit symlink confinement diagnostic");
    assert.match(h00R11Check.sm_exp_sign_err, /refusing to replace symlink output destination/);
    assert.match(h00R11Check.sm_bound_overlap_err, /refusing to write manifest over bound artifact/);
    assert.equal(h00R11Check.bound_victim_preserved, true, "refused bound-artifact --manifest overlap must preserve victim bytes");
    assert.equal(h00R11Check.merkle_only_exclusions_ok, true, "tools/vericull_zero_cap_wasm.c must be strictly Merkle-only (absent from BOUND_ARTIFACTS, hardcoded inputs, and extra-pin sources)");
    assert.match(h00R11Check.sm_merkle_overlap_err, /refusing to write manifest over transitively bound release input/);
    assert.equal(h00R11Check.merkle_only_preserved, true, "refused strictly Merkle-only leaf --manifest overlap must preserve leaf bytes");
    assert.equal(h00R11Check.merkle_only_unblocked_without_merkle, true, "negative mutation: removing Merkle-derived protection must remove the sole block on tools/vericull_zero_cap_wasm.c");
    assert.match(h00R11Check.sm_extra_overlap_err, /refusing to write manifest over transitively bound release input/);
    assert.equal(h00R11Check.extra_only_preserved, true, "refused extra-pin-only --manifest overlap must preserve source bytes");
    assert.match(h00R11Check.sm_malformed_dossier_err, /malformed public\/audit\/merkle-dossier\.json|cannot establish protected release inventory/);
    assert.equal(h00R11Check.malformed_dst_preserved, true, "malformed merkle-dossier.json must refuse publication BEFORE staging and preserve destination bytes");
    assert.match(h00R11Check.sm_trunc_dossier_err, /merkle dossier leaves must be a list of length 42/);
    assert.equal(h00R11Check.trunc_dst_preserved, true, "canonical 42-leaf merkle-dossier.json truncated to 41 leaves must refuse publication BEFORE staging and preserve destination bytes");
    assert.match(h00R11Check.sm_lc_mismatch_err, /merkle dossier leaf_count must be 42/);
    assert.equal(h00R11Check.lc_mismatch_dst_preserved, true, "canonical merkle-dossier.json with leaf_count=41 must refuse publication BEFORE staging and preserve destination bytes");
    assert.match(h00R11Check.sm_missing_arts_err, /public\/releases\/manifest\.json: artifacts must be a non-empty object/);
    assert.equal(h00R11Check.missing_arts_dst_preserved, true, "valid-JSON manifest.json missing artifacts must refuse publication BEFORE staging and preserve destination bytes");
    assert.match(h00R11Check.sm_empty_rw_err, /public\/audit\/running-worker\.json: sources must be a non-empty object/);
    assert.equal(h00R11Check.empty_rw_dst_preserved, true, "valid-JSON running-worker.json with empty sources must refuse publication BEFORE staging and preserve destination bytes");
    assert.match(h00R11Check.sm_single_rw_del_err, /public\/audit\/running-worker\.json: sources roster mismatch/);
    assert.equal(h00R11Check.single_rw_del_dst_preserved, true, "single-entry deletion in running-worker.json sources must refuse publication BEFORE staging and preserve destination bytes");
    assert.match(h00R11Check.sm_sbom_no_sha_err, /missing required SHA-256 hash/);
    assert.equal(h00R11Check.sbom_no_sha_dst_preserved, true, "single CycloneDX component missing SHA-256 must refuse publication BEFORE staging and preserve destination bytes");
    assert.equal(h00R11Check.extra_pins_alone_ok, true, "extra-pin extraction alone must succeed without internal conflict on tools/cleanroom_spec_verifier.c");
    assert.match(h00R11Check.sm_conflict_pin_err, /conflicting SHA-256 pin.*tools\/cleanroom_spec_verifier\.c.*public\/audit\/merkle-dossier\.json/, "Merkle-vs-extra-pin conflict diagnostic must name both selected leaf and public/audit/merkle-dossier.json");
    assert.equal(h00R11Check.conflict_dst_preserved, true, "conflicting SHA-256 pin across inventory sources must refuse publication BEFORE staging and preserve destination bytes");
    assert.match(h00R11Check.sm_dd_cand_err, /must not contain '\.\.'/, "candidate-relative --manifest containing '..' must be rejected before normalization");
    assert.equal(h00R11Check.sm_dd_cand_clean, true, "candidate-relative --manifest '..' rejection must create zero directories");
    assert.match(h00R11Check.sm_dd_ext_err, /must not contain '\.\.'/, "external --manifest containing '..' must be rejected before normalization");
    assert.match(h00R11Check.sm_dd_ext_direct_err, /must not contain '\.\.'/, "direct write_manifest_atomic with '..' must be rejected before normalization");
    assert.equal(h00R11Check.sm_dd_ext_clean, true, "external --manifest '..' rejection must create zero directories and preserve existing files");
    assert.match(h00R11Check.sm_rel_disagree_err1, /disagrees with manifest_path classification/, "write_manifest_atomic must reject disagreeing candidate manifest_rel");
    assert.match(h00R11Check.sm_rel_disagree_err2, /disagrees with manifest_path classification/, "write_manifest_atomic must reject manifest_rel supplied for external key_file path");
    assert.equal(h00R11Check.sm_rel_disagree_ok, true, "disagreeing manifest_rel rejection must execute zero staging and preserve key/pin bytes");
    assert.equal(h00R11Check.inv_stage_calls, 0, "all protected-inventory rejections must abort BEFORE write_manifest_atomic staging is ever called");
    assert.match(h00R11Check.ext_mid_err, /manifest destination ancestor is a symlink/);
    assert.equal(h00R11Check.ext_mid_no_descendant, true, "external intermediate symlink ancestor must be rejected BEFORE creating descendant dirs");
    assert.equal(h00R11Check.ext_pub_rc, 0, "positive external manifest publication to real external dir must succeed (rc=0)");
    assert.equal(h00R11Check.ext_pub_ver_rc, 0, "externally published manifest must pass independent --verify");
    assert.deepEqual(h00R11Check.ext_pub_entries, ["external-signed-manifest.json"], "external publication must clean up staging directory completely");
    assert.equal(h00R11Check.sm_cust_rc, 0, "sign_assurance_manifest --sign with explicit custom candidate --manifest must succeed");
    assert.equal(h00R11Check.sm_cust_signed, "public/audit/custom-signed-manifest.json", "--sign output 'signed' field must name actual written destination");
    assert.equal(h00R11Check.sm_cust_ver_rc, 0, "custom-signed manifest must pass subsequent independent --verify");
    assert.match(h00R11Check.pub_leaf_err, /refusing to replace symlink output destination/);
    assert.match(h00R11Check.pub_parent_err, /output destination parent is a symlink/);
    assert.equal(h00R11Check.ext_sentinel_preserved, true, "external sentinels must remain untouched byte-for-byte across leaf & parent symlink write rejections");
    assert.match(h00R11Check.pair_first_err, /injected second-promotion failure/);
    assert.equal(h00R11Check.pair_first_clean, true, "first-publication bundle/sidecar rollback must leave neither file behind");
    assert.match(h00R11Check.pair_rep_err, /injected second-promotion failure/);
    assert.equal(h00R11Check.pair_rep_restored, true, "existing-pair bundle/sidecar rollback must restore both prior archive and checksum byte-for-byte");
    assert.match(h00R11Check.pair_rb_bad_err, /rollback also failed.*rollback staged byte mismatch before promotion/, "corrupt rollback readback must fail closed and report rollback failure");
    assert.equal(h00R11Check.pair_rb_bad_no_corrupt_promote, true, "corrupt rollback readback must not promote corrupted bytes over archive destination");
    assert.match(h00R11Check.pair_stage_io_err, /injected post-create stage write failure/);
    assert.equal(h00R11Check.pair_stage_io_clean, true, "post-create staging I/O failure must unlink staged file and rmdir stage dir leaving parent listing unchanged");
    assert.equal(h00R11Check.make_before_rc, 0, "native/Makefile check-no-rogue-header must succeed BEFORE inserting dangling symlink");
    assert.notEqual(h00R11Check.make_dangling_rc, 0, "native/Makefile check-no-rogue-header must reject dangling symlink");
    const makeFailClosedLines = String(h00R11Check.make_dangling_stderr || "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.includes("FAIL-CLOSED:"));
    assert.deepEqual(
      makeFailClosedLines,
      ["FAIL-CLOSED: rogue sibling header native/vericull_core.h must not exist (canonical header is ../include/vericull_core.h)"],
      `native/Makefile check-no-rogue-header must emit exact single FAIL-CLOSED stderr line, got: ${JSON.stringify(makeFailClosedLines)}`,
    );
    assert.equal(h00R11Check.make_after_rc, 0, "native/Makefile check-no-rogue-header must succeed again AFTER removing dangling symlink");
    assert.match(h00R11Check.sym_dest_err, /refusing to replace symlink output destination/);
    assert.equal(h00R11Check.seq_range.zero, true, "_validate_prior_seq_range(0, 16) must reject 0");
    assert.equal(h00R11Check.seq_range.one, true, "_validate_prior_seq_range(1, 16) must accept 1");
    assert.equal(h00R11Check.seq_range.sixteen, true, "_validate_prior_seq_range(16, 16) must accept 16");
    assert.equal(h00R11Check.seq_range.seventeen, true, "_validate_prior_seq_range(17, 16) must reject 17");
    assert.equal(h00R11Check.prior_req_miss.rc, 2, "--require-prior-checkpoint without --prior-head must fail closed");
    assert.match(h00R11Check.prior_req_miss.out, /requires --prior-head or --prior-chain/);
    assert.equal(h00R11Check.prior_req_bad.rc, 2, "mismatched --prior-head must fail closed");
    assert.match(h00R11Check.prior_req_bad.out, /prior continuity broken/);
    assert.equal(h00R11Check.prior_req_zero.rc, 2, "seq 0 --prior-head must fail closed");
    assert.match(h00R11Check.prior_req_zero.out, /invalid --prior-head format/);
    assert.equal(h00R11Check.prior_req_ok_rc, 0, "matching Epoch-15 --prior-head must pass");
    assert.equal(h00R11Check.pub_prior_ok.rc, 0, "publisher mode matching-checkpoint real build_report must exit 0");
    assert.equal(h00R11Check.pub_prior_ok.written, true, "publisher mode matching-checkpoint real build_report must write report");
    assert.equal(Object.keys(h00R11Check.pub_prior_ok.pillars || {}).length, 7, "real publisher build_report must produce all 7 pillars");
    assert.ok(Object.values(h00R11Check.pub_prior_ok.pillars || {}).every((st) => st === "PASS"), `real publisher build_report must pass all 7 pillars, got: ${JSON.stringify(h00R11Check.pub_prior_ok.pillars)}`);
    assert.equal(h00R11Check.pub_prior_ok.p6_mode, "SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED", "real publisher build_report must emit SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED");
    assert.match(h00R11Check.pub_prior_bad.err, /publisher prior-checkpoint continuity failed/);
    assert.equal(h00R11Check.pub_prior_bad.calls, 0, "publisher mode prior-checkpoint failure must make zero build_report calls");
    assert.equal(h00R11Check.pub_prior_bad.preserved, true, "publisher mode prior-checkpoint failure must NOT modify h00-audit-report.json");
    assert.ok(h00R11Check.neg_str_pass_errs.some((e) => String(e).includes("all_pass must be JSON true")));
    assert.ok(h00R11Check.neg_swap_mode_errs.some((e) => String(e).includes("mode/target mismatch")));
    assert.ok(h00R11Check.neg_bad_tgt_errs.some((e) => String(e).includes("mode/target mismatch")));
    assert.ok(h00R11Check.neg_bool_cnt_errs.some((e) => String(e).includes("strict int")), "JSON boolean True for single_runtime_controls_caught must be rejected");
    assert.ok(h00R11Check.neg_float_cnt_errs.some((e) => String(e).includes("strict int")), "JSON float 9.0 for controls_caught must be rejected");
    assert.equal(h00R11Check.hyg_base_rc, 0, "clean hygiene baseline must exit 0 before injecting nested cache/unreadable dir");
    assert.equal(h00R11Check.alias_sib_rc, 0, "in-root non-cyclic sibling alias must not be misclassified as a cycle");
    assert.ok(h00R11Check.race_linked_errs.some((e) => String(e).includes("directory replaced")), `linked-target replacement must be detected, got: ${JSON.stringify(h00R11Check.race_linked_errs)}`);
    assert.ok(h00R11Check.race_root_errs.some((e) => String(e).includes("directory replaced")), `subtree-root replacement must be detected, got: ${JSON.stringify(h00R11Check.race_root_errs)}`);
    assert.ok(h00R11Check.broken_dotdot_errs.some((e) => String(e).includes("unreadable")), `broken absolute symlink with '..' must NOT be normalized into valid directory, got: ${JSON.stringify(h00R11Check.broken_dotdot_errs)}`);
    assert.equal(h00R11Check.cand_root_swap.swapped, true, "candidate-root swap hook must execute");
    assert.equal(h00R11Check.cand_root_swap.rc, 0, `single cand_root_fd pinning must keep entire verification on original candidate inode even if root pathname is swapped, got: ${JSON.stringify(h00R11Check.cand_root_swap)}`);
    assert.equal(h00R11Check.cand_root_swap.doc.verify, "ok");
    assert.equal(h00R11Check.esc_dir.rc, 1, "escaping directory symlink must be rejected");
    assert.ok((h00R11Check.esc_dir.doc.signed_manifest_errors || []).some((e) => String(e).includes("escapes candidate root")));
    assert.equal(h00R11Check.esc_file.rc, 1, "escaping regular-file symlink must be rejected");
    assert.ok((h00R11Check.esc_file.doc.signed_manifest_errors || []).some((e) => String(e).includes("escapes candidate root")));
    assert.ok(h00R11Check.race_errs.some((e) => String(e).includes("directory replaced")), `mid-walk directory replacement must be detected, got: ${JSON.stringify(h00R11Check.race_errs)}`);
    assert.equal(h00R11Check.cyc_dir.rc, 1, "true ancestor cycle symlink must be rejected");
    assert.ok((h00R11Check.cyc_dir.doc.signed_manifest_errors || []).some((e) => String(e).includes("cyclic directory symlink")));
    assert.equal(h00R11Check.miss_root.rc, 1, "missing required subtree root must be rejected");
    assert.ok((h00R11Check.miss_root.doc.signed_manifest_errors || []).some((e) => String(e).includes("missing required subtree root")));
    assert.equal(h00R11Check.nested_pyc.rc, 1, "nested empty tools/nested/__pycache__ must be rejected");
    assert.equal(h00R11Check.nested_pyc.doc.executions_started, 0);
    assert.equal(h00R11Check.nested_pyc.doc.pillars.P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST, "FAIL_HYGIENE");
    assert.ok((h00R11Check.nested_pyc.doc.signed_manifest_errors || []).some((e) => String(e).includes("repo_root/tools/nested/__pycache__")));
    assert.equal(h00R11Check.unreadable_dir.skipped_root, false, "unreadable-directory hygiene negative control requires non-root execution (never silently skipped)");
    assert.equal(h00R11Check.unreadable_dir.rc, 1, "unreadable nested directory must fail closed");
    assert.equal(h00R11Check.unreadable_dir.doc.executions_started, 0);
    assert.equal(h00R11Check.unreadable_dir.doc.pillars.P7_EXTERNAL_ORACLES_FULL_RESEAL_AND_SIGNED_MANIFEST, "FAIL_HYGIENE");
    assert.ok((h00R11Check.unreadable_dir.doc.signed_manifest_errors || []).some((e) => String(e).includes("unreadable")));
    assert.equal(h00R11Check.sameroot_pyc.rc, 1, "same-root vericull/__pycache__ must be rejected under -I -B");
    assert.equal(h00R11Check.sameroot_pyc.doc.executions_started, 0);
    assert.equal(h00R11Check.sameroot_pyc.marker_created, false, "same-root vericull/__pycache__ must fail BEFORE vericull.core import");
    assert.equal(h00R11Check.partial_pillar.rc, 1, "partial-pillar status-branch unit test must exit 1");
    assert.equal(h00R11Check.partial_pillar.doc.verify, "PARTIAL", "partial-pillar status-branch unit test must emit verify='PARTIAL'");

    const badChain = JSON.parse(cleanBytes.toString("utf8"));
    badChain.entries[0].is_human_approval = true;
    writeFileSync(join(tmpDir, "public", "audit", "attestation-chain.json"), JSON.stringify(badChain));
    const h00Fail = spawnSync("python3", ["-I", "-B", "tools/h00_audit.py", "--verify", "--repo-root", tmpDir], { cwd: SITE, encoding: "utf8" });
    assert.equal(h00Fail.status, 1);
    const h00Body = JSON.parse(h00Fail.stdout);
    assert.equal(h00Body.signed_manifest_verified, false);
    assert.equal(h00Body.executions_started, 0);
    assert.ok((h00Body.signed_manifest_errors || []).some((e) => String(e).includes("attestation-chain.json")));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
