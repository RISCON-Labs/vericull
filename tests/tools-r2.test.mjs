// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Round-2 regression tests for the release and evidence tools (N11-N13, V2-9, P2-N7, V3-1, V3-2,
// V3-12, P3-N9..P3-N12). Python tools are imported under `python3 -I` and called on temporary
// inputs; nothing here writes the published bundle, the release folder or the pinned model.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { canonicalJsonValue } from "../public/scripts/verifier-core.js";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const read = (path) => readFileSync(join(SITE, path), "utf8");
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");

function py(code, args = [], { optimize = false, env = {} } = {}) {
  const prelude = "import os, sys\nsys.path.insert(0, os.getcwd())\n";
  const flags = optimize ? ["-I", "-B", "-O", "-c", prelude + code] : ["-I", "-B", "-c", prelude + code];
  const run = spawnSync("python3", [...flags, ...args], { cwd: SITE, encoding: "utf8", env: { ...process.env, ...env }, timeout: 180000 });
  assert.equal(run.status, 0, `python failed:\n${run.stdout}\n${run.stderr}`);
  return JSON.parse(run.stdout.trim().split("\n").pop());
}

function pureBlock(path, name) {
  const match = new RegExp(`// <review-pure name="${name}">\\n([\\s\\S]*?)\\n[ \\t]*// </review-pure>`).exec(readFileSync(path, "utf8"));
  assert.ok(match, `${path}: review-pure block ${name} is present`);
  return match[1];
}

function loadPure(path, names, exportsList = names) {
  const code = names.map((name) => pureBlock(path, name)).join("\n");
  // eslint-disable-next-line no-new-func
  return new Function("Buffer", `"use strict";\n${code}\nreturn { ${exportsList.join(", ")} };`)(Buffer);
}

const tmp = (t, prefix) => {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};

// ---------------------------------------------------------------------------------------------
test("R2 N11 packaging refuses fixture-key or foreign-key bundles and fixture output stays isolated", () => {
  const out = py(`
import json, sys, hashlib
sys.path.insert(0, 'tools')
import build_releases as b
from tools import make_dossiers as m
prod = json.load(open('public/data/forensic-dossiers.json'))['signing']
pin = json.load(open('tools/release-publisher-pin.json'))
manifest = json.load(open('public/releases/manifest.json'))
res = {'pin_matches_manifest': pin['ed25519_public_key_fingerprint_sha256'] == manifest['ed25519_public_key_fingerprint_sha256']}
def refused(fn):
    try:
        fn(); return None
    except b.ReleaseError as exc:
        return str(exc)
expected = b.expected_publisher_fingerprint({})
res['prod_ok'] = refused(lambda: b.require_production_signer(prod, expected)) is None
fixture = dict(prod, key_scope='public_rebuild_fixture')
res['fixture'] = refused(lambda: b.require_production_signer(fixture, expected))
seed = hashlib.sha256(m.FIXTURE_SEED_LABEL).digest()
fpub = m.ed25519_pubkey_from_seed(seed).hex()
foreign = dict(prod, public_key_hex=fpub, public_key_fingerprint_sha256=hashlib.sha256(bytes.fromhex(fpub)).hexdigest())
res['foreign'] = refused(lambda: b.require_production_signer(foreign, expected))
res['inconsistent'] = refused(lambda: b.require_production_signer(dict(prod, public_key_fingerprint_sha256='0'*64), expected))
res['env_conflict'] = refused(lambda: b.expected_publisher_fingerprint({'VERICULL_PUBLISHER_FPR': '1'*64}))
res['nothing'] = refused(lambda: b.expected_publisher_fingerprint({}, b.SITE / 'no-such-pin.json'))
d, pkg, sarif = m.resolve_output_paths(True, None)
res['fixture_default'] = [str(d.relative_to(m.ROOT)), pkg, str(sarif.relative_to(m.ROOT))]
for bad in ('public', 'public/data', 'vericull/data'):
    try:
        m.resolve_output_paths(True, m.ROOT / bad); res['ephemeral_' + bad] = 'accepted'
    except SystemExit as exc:
        res['ephemeral_' + bad] = 'refused'
res['production_default'] = [str(p.relative_to(m.ROOT)) for p in m.resolve_output_paths(False, None)]
try:
    m.require_publisher_pin(hashlib.sha256(bytes.fromhex(fpub)).hexdigest()); res['pin_fixture'] = 'accepted'
except SystemExit:
    res['pin_fixture'] = 'refused'
print(json.dumps(res))
`);
  assert.equal(out.pin_matches_manifest, true);
  assert.equal(out.prod_ok, true);
  assert.match(out.fixture, /public rebuild fixture/);
  assert.match(out.foreign, /differs from the configured publisher fingerprint/);
  assert.match(out.inconsistent, /not the SHA-256 of public_key_hex/);
  assert.match(out.env_conflict, /differs from the committed/);
  assert.match(out.nothing, /No publisher fingerprint configured/);
  assert.deepEqual(out.fixture_default, ["build/public-rebuild-fixture/forensic-dossiers.json", null, "build/public-rebuild-fixture/sample-pr-scan.sarif.json"]);
  assert.equal(out.ephemeral_public, "refused");
  assert.equal(out["ephemeral_public/data"], "refused");
  assert.equal(out["ephemeral_vericull/data"], "refused");
  assert.deepEqual(out.production_default, ["public/data/forensic-dossiers.json", "vericull/data/forensic-dossiers.json", "public/releases/sample-pr-scan.sarif.json"]);
  assert.equal(out.pin_fixture, "refused");
});

// ---------------------------------------------------------------------------------------------
test("R2 N12 signing-time native library is built clean from given bytes and raw fields compare exactly under -O", (t) => {
  const dir = tmp(t, "vc-r2-n12-");
  const out = py(
    `
import json, sys, ctypes
from tools import make_dossiers as m
d = sys.argv[1]
hdr = b'#define R2_VALUE 7\\n'
cpp = b'#include "vericull_core.h"\\nextern "C" int r2_value(void) { return R2_VALUE; }\\n'
mk = b'all:\\n\\t$(CXX) -std=c++17 -I../include -shared -fPIC vericull_core.cpp -o libr2.so\\n'
lib, name, lib_sha = m.build_native_library_clean(hdr, cpp, mk, 'libr2.so')
lib.r2_value.restype = ctypes.c_int
res = {'value': lib.r2_value(), 'name': name, 'sha_len': len(lib_sha)}
lib2, _, _ = m.build_native_library_clean(hdr.replace(b'7', b'9'), cpp, mk, 'libr2.so')
lib2.r2_value.restype = ctypes.c_int
res['rebuilt_value'] = lib2.r2_value()
try:
    m.build_native_library_clean(hdr, b'this is not C++', mk, 'libr2.so'); res['broken'] = 'built'
except m.NativeParityError as exc:
    res['broken'] = 'refused'
base = {'verdict_state': 2, 'router_action': 1, 'tp_probability_bits': 0x3f000000, 'wilson_lower_bits': 0x3e800000,
        'wilson_upper_bits': 0x3f800000, 'top_pattern_score': 1.2345, 'top_pattern_score_bits': 0x3f9e0419,
        'repro_quorum_met': False, 'matched_offsets': [3], 'provenance_seal_hash': '0x01'}
m.compare_native_report('OK', dict(base), dict(base))
res['mismatch'] = {}
for key, value in [('tp_probability_bits', 0x3f000001), ('wilson_lower_bits', 0x3e800001), ('wilson_upper_bits', 0x3f7fffff),
                   ('top_pattern_score', 1.2346), ('verdict_state', 3), ('repro_quorum_met', 0), ('matched_offsets', [4])]:
    try:
        m.compare_native_report('X', dict(base, **{key: value}), dict(base)); res['mismatch'][key] = 'accepted'
    except m.NativeParityError:
        res['mismatch'][key] = 'refused'
src = open('tools/make_dossiers.py').read()
res['asserts'] = sum(1 for line in src.splitlines() if line.strip().startswith('assert '))
res['no_exists_shortcut'] = 'if not lib_path.exists()' not in src
print(json.dumps(res))
`,
    [dir],
    { optimize: true }
  );
  assert.equal(out.value, 7);
  assert.equal(out.rebuilt_value, 9, "a second build compiles the new bytes, never reuses a built library");
  assert.equal(out.sha_len, 64);
  assert.equal(out.broken, "refused");
  for (const [key, verdict] of Object.entries(out.mismatch)) assert.equal(verdict, "refused", key);
  assert.equal(out.asserts, 0);
  assert.equal(out.no_exists_shortcut, true);
});

// ---------------------------------------------------------------------------------------------
test("R2 N13 lossless binary32 serializer round-trips tiny weights and the base logit; raw logits checked", () => {
  const out = py(`
import json, struct
from vericull.core import f32
from tools import train_vericull_gbdt as tr
bits = lambda v: struct.unpack('<I', struct.pack('<f', v))[0]
vals = [1e-9, -2.5e-8, 1.401298464324817e-45, 3.4028234663852886e38, 0.1, -0.08000001, 1.0000001, -0.0, 0.0]
res = {'roundtrip': all(bits(f32(json.loads(json.dumps(tr.serialize_leaf_weight(v, True))))) == bits(f32(v)) for v in vals)}
res['legacy_zeroes_tiny'] = tr.serialize_leaf_weight(f32(1e-9), False) == 0.0
X = [[float((r * 7 + c * 3) % 5) for c in range(36)] for r in range(12)]
y = [1 if r % 3 else 0 for r in range(12)]
rows = list(range(12))
base, trees = tr.fit_gbdt_ensemble(X, y, rows, lossless=True)
import math
p0 = sum(y) / len(y)
res['base_is_f32'] = bits(f32(json.loads(json.dumps(base)))) == bits(f32(math.log(p0 / (1.0 - p0))))
tr.check_raw_logit_equivalence(tr.model_raw_logits(base, trees, X, rows), base, trees, X, rows)
tiny_base = f32(1e-9)
tiny_trees = [{'num_nodes': 1, 'si': [0], 'sc': [0.0], 'lc': [-1], 'rc': [-1], 'bw': [f32(3e-9)]}]
fitted = tr.model_raw_logits(tiny_base, tiny_trees, X, rows)
res['tiny_logit_nonzero'] = all(v != 0.0 for v in fitted)
enc = lambda lossless: (tr.serialize_leaf_weight(tiny_base, lossless),
    [dict(t, bw=[tr.serialize_leaf_weight(w, lossless) for w in t['bw']]) for t in tiny_trees])
b1, t1 = enc(True)
tr.check_raw_logit_equivalence(fitted, b1, t1, X, rows)
res['lossless_ok'] = True
b0, t0 = enc(False)
try:
    tr.check_raw_logit_equivalence(fitted, b0, t0, X, rows)
    res['legacy_detected'] = False
except ValueError as exc:
    res['legacy_detected'] = 'raw logit drift' in str(exc)
print(json.dumps(res))
`);
  assert.equal(out.roundtrip, true);
  assert.equal(out.legacy_zeroes_tiny, true);
  assert.equal(out.base_is_f32, true);
  assert.equal(out.tiny_logit_nonzero, true);
  assert.equal(out.lossless_ok, true);
  assert.equal(out.legacy_detected, true, "legacy 7-decimal rounding of a tiny weight and base logit is caught");

  // A lossless model never goes over the pinned v4 model, and the new format has a new version.
  const refuse = spawnSync("python3", ["-I", "-B", "tools/train_vericull_gbdt.py", "--format", "lossless-v4.1", "--out", "native/vericull-gbdt-v4.json"], { cwd: SITE, encoding: "utf8" });
  assert.notEqual(refuse.status, 0);
  assert.match(refuse.stderr, /refusing to write a vericull-gbdt-v4\.1-64t model over the pinned legacy model/);
  const src = read("tools/train_vericull_gbdt.py");
  assert.match(src, /LOSSLESS_VERSION = "vericull-gbdt-v4\.1-64t"/);
  assert.doesNotMatch(src, /^\s*assert /m);
});

// ---------------------------------------------------------------------------------------------
test("R2 V2-9 worker record parses one archive snapshot and rejects noncanonical member paths", (t) => {
  const dir = tmp(t, "vc-r2-v29-");
  const out = py(
    `
import hashlib, io, json, sys, tarfile
sys.path.insert(0, 'tools')
import make_worker_record as m
d = sys.argv[1]
good = b'export const ok = 1;\\n'
sums = ('%s  src/w.js\\n' % hashlib.sha256(good).hexdigest()).encode()
def build(name, members):
    path = d + '/' + name
    with tarfile.open(path, 'w:gz') as tar:
        for mname, data in members:
            info = tarfile.TarInfo(mname); info.size = len(data); tar.addfile(info, io.BytesIO(data))
    return path
res = {}
calls = []
real_open = m.tarfile.open
def spy(*a, **k):
    calls.append(sorted(k)); return real_open(*a, **k)
ok_path = build('ok.tar.gz', [('sdk/SHA256SUMS.txt', sums), ('sdk/src/w.js', good)])
m.tarfile.open = spy
rows, digest = m.archive_source_digests(ok_path, ['src/w.js'])
m.tarfile.open = real_open
res['ok'] = rows['src/w.js']['status']
res['opened_from_bytes'] = calls == [['fileobj', 'mode']]
res['digest_is_file'] = digest == hashlib.sha256(open(d + '/ok.tar.gz', 'rb').read()).hexdigest()
for label, extra in {'dotdot': 'sdk/src/../src/w.js', 'absolute': '/sdk/src/w.js', 'dot': 'sdk/./src/w.js',
                     'double_slash': 'sdk//src/w.js', 'parent': '../sdk/src/w.js', 'backslash': 'sdk\\\\src\\\\w.js'}.items():
    path = build(label + '.tar.gz', [('sdk/SHA256SUMS.txt', sums), ('sdk/src/w.js', good), (extra, b'evil')])
    try:
        m.archive_source_digests(path, ['src/w.js']); res[label] = 'accepted'
    except ValueError as exc:
        res[label] = 'refused' if 'noncanonical' in str(exc) else str(exc)
print(json.dumps(res))
`,
    [dir]
  );
  assert.equal(out.ok, "ok");
  assert.equal(out.opened_from_bytes, true, "tarfile.open must parse io.BytesIO(archive_bytes)");
  assert.equal(out.digest_is_file, true);
  for (const label of ["dotdot", "absolute", "dot", "double_slash", "parent", "backslash"]) assert.equal(out[label], "refused", label);
});

// ---------------------------------------------------------------------------------------------
test("R2 P2-N7 version_exists is distinct from active_deployment_verified (traffic split compared)", (t) => {
  const dir = tmp(t, "vc-r2-p2n7-");
  const cfg = join(dir, "wrangler.json");
  writeFileSync(cfg, JSON.stringify({
    name: "vericull",
    durable_objects: { bindings: [{ name: "VERICULL_TOKENS", class_name: "VericullTokenStore", script_name: "vericull-token-store" }] },
  }));
  const out = py(
    `
import json, sys
sys.path.insert(0, 'tools')
import make_worker_record as m
cfg = sys.argv[1]
view = lambda s, v: {'metadata': {'created_on': '2026-11-20T00:00:00Z'}, 'annotations': {}, 'resources': {'script': {'etag': 'e' * 64}}}
ext = {'vericull-token-store': ['v-1']}
clock = lambda: '2026-11-20T01:02:03Z'
status = lambda split: (lambda script: {'id': 'dep-1', 'versions': split})
res = {
  'queried_only': m.durable_object_bindings(cfg, external_versions=ext, view=view)[0]['deployment'],
  'active': m.durable_object_bindings(cfg, external_versions=ext, view=view, clock=clock,
      deployment_status=status([{'version_id': 'v-1', 'percentage': 100}]))[0]['deployment'],
  'retired': m.durable_object_bindings(cfg, external_versions=ext, view=view, clock=clock,
      deployment_status=status([{'version_id': 'v-9', 'percentage': 100}, {'version_id': 'v-1', 'percentage': 0}]))[0]['deployment'],
  'split': m.durable_object_bindings(cfg, external_versions=ext, view=view, clock=clock,
      deployment_status=status([{'version_id': 'v-1', 'percentage': 60}, {'version_id': 'v-2', 'percentage': 40}]))[0]['deployment'],
  'bad_sum': m.durable_object_bindings(cfg, external_versions=ext, view=view, clock=clock,
      deployment_status=status([{'version_id': 'v-1', 'percentage': 90}]))[0]['deployment'],
}
print(json.dumps(res))
`,
    [cfg]
  );
  assert.equal(out.queried_only.status, "queried");
  assert.equal(out.queried_only.version_exists, true);
  assert.equal(out.queried_only.active_deployment_verified, false);
  assert.equal(out.active.status, "active_deployment_verified");
  assert.equal(out.active.active_deployment_verified, true);
  assert.equal(out.active.active_deployment.observed_at, "2026-11-20T01:02:03Z");
  assert.deepEqual(out.active.active_deployment.traffic, [{ version_id: "v-1", percentage: 100, queried: true }]);
  for (const key of ["retired", "split", "bad_sum"]) {
    assert.equal(out[key].active_deployment_verified, false, key);
    assert.equal(out[key].status, "queried", key);
    assert.ok(out[key].active_deployment.problems.length > 0, key);
  }
  // --require-active-deployment fails closed before any build or Cloudflare query.
  const strict = spawnSync("python3", ["-I", "-B", "tools/make_worker_record.py", "--config", cfg, "--date", "2026-11-20", "--versions", "x", "--require-active-deployment"], { cwd: SITE, encoding: "utf8" });
  assert.notEqual(strict.status, 0);
  assert.match(strict.stderr, /vericull-token-store/);
});

// ---------------------------------------------------------------------------------------------
test("R2 V3-1 generated PR workflow pins checkout by SHA and fails closed until scan provenance verifies", (t) => {
  const dir = tmp(t, "vc-r2-v31-");
  const yml = py(`
import json, sys
sys.path.insert(0, 'tools')
import build_releases as b
print(json.dumps(b.build_github_action_yaml('a' * 64, 'b' * 64, 'c' * 64).decode()))
`);
  assert.match(yml, /uses: actions\/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4\.2\.2/);
  assert.doesNotMatch(yml, /uses: [\w./-]+@v\d/);
  assert.doesNotMatch(yml, /VERICULL_SCANNER_CMD/);
  assert.match(yml, /TEMPLATE REQUIRING INTEGRATION/);
  assert.match(yml, /gh attestation verify "\$SCAN_SARIF" --repo "\$GITHUB_REPOSITORY"/);
  assert.match(yml, /--signer-workflow "\$SIGNER_WORKFLOW" --signer-digest "\$SIGNER_DIGEST"/);
  assert.match(yml, /--source-digest "\$TARGET_SHA"/);
  assert.match(yml, /\[ ! -f "\$SCAN_SARIF" \] \|\| \[ -L "\$SCAN_SARIF" \] \|\| \[ ! -s "\$SCAN_SARIF" \]/);
  assert.match(yml, /SIGNER_WORKFLOW: \$\{\{ vars\.VERICULL_SCANNER_SIGNER_WORKFLOW \}\}/);
  // Execute the scan step: unconfigured variables, then configured variables without a working gh.
  const step = /- name: Fetch scanner SARIF[\s\S]*?run: \|\n([\s\S]*?)\n\n/.exec(yml)[1].replace(/^ {10}/gm, "");
  const script = join(dir, "scan.sh");
  writeFileSync(script, step);
  const base = { PATH: "/usr/bin:/bin", RUNNER_TEMP: dir, SCAN_DIR: join(dir, "scan"), SCAN_SARIF: join(dir, "vericull-scan.sarif"), TARGET_SHA: "d".repeat(40), GITHUB_REPOSITORY: "o/r" };
  const unconfigured = spawnSync("bash", [script], { encoding: "utf8", env: { ...base, RUN_WORKFLOW: "", ARTIFACT: "", SIGNER_WORKFLOW: "", SIGNER_DIGEST: "" } });
  assert.equal(unconfigured.status, 1);
  assert.match(unconfigured.stderr, /template requires integration/);
  const badDigest = spawnSync("bash", [script], { encoding: "utf8", env: { ...base, RUN_WORKFLOW: "scan.yml", ARTIFACT: "a", SIGNER_WORKFLOW: "o/s/.github/workflows/s.yml", SIGNER_DIGEST: "main" } });
  assert.equal(badDigest.status, 1);
  const fakeBin = join(dir, "bin");
  spawnSync("mkdir", ["-p", fakeBin]);
  // A gh that "finds" a run and drops a SARIF but whose attestation check fails: the step must fail.
  writeFileSync(join(fakeBin, "gh"), `#!/bin/bash\ncase "$1 $2" in\n "run list") echo 42;;\n "run download") mkdir -p "$SCAN_DIR"; echo '{}' > "$SCAN_DIR/vericull-scan.sarif";;\n "attestation verify") exit 1;;\nesac\n`, { mode: 0o755 });
  const unattested = spawnSync("bash", [script], { encoding: "utf8", env: { ...base, PATH: `${fakeBin}:/usr/bin:/bin`, RUN_WORKFLOW: "scan.yml", ARTIFACT: "a", SIGNER_WORKFLOW: "o/s/.github/workflows/s.yml", SIGNER_DIGEST: "e".repeat(40) } });
  assert.notEqual(unattested.status, 0, "an unattested SARIF must not pass the scan step");
});

// ---------------------------------------------------------------------------------------------
test("R2 V3-12 CLI preset envelopes are hashed independently and CLI-emitted test-key signatures verify", (t) => {
  const dir = tmp(t, "vc-r2-v312-");
  const { suiteEnvelopeDigest, emittedSuiteSignatureProblems } = loadPure(
    join(SITE, "tools/check_site.mjs"),
    ["suiteEnvelopeDigest", "emittedSuiteSignatureProblems"],
    ["suiteEnvelopeDigest", "emittedSuiteSignatureProblems"]
  );
  const cli = (args) => {
    const run = spawnSync("python3", ["-I", "public/releases/vericull_cli.py", ...args], { cwd: SITE, encoding: "utf8" });
    assert.equal(run.status, 0, run.stderr);
    return run.stdout;
  };
  const unsigned = JSON.parse(cli(["audit", "--preset", "default"]));
  assert.equal(suiteEnvelopeDigest(unsigned, canonicalJsonValue, sha256), unsigned.receipt_sha256);
  assert.notEqual(suiteEnvelopeDigest({ ...unsigned, service: "arena" }, canonicalJsonValue, sha256), unsigned.receipt_sha256);

  const keyFile = join(dir, "test-scope-key.json");
  cli(["keygen", "--out", keyFile]);
  const seedHex = JSON.parse(readFileSync(keyFile, "utf8")).seed_hex;
  const nodeCrypto = { createPrivateKey, createPublicKey, verify: cryptoVerify };
  const signed = JSON.parse(cli(["audit", "--preset", "default", "--key-file", keyFile]));
  assert.deepEqual(emittedSuiteSignatureProblems(signed, seedHex, canonicalJsonValue, sha256, nodeCrypto), []);
  const tampered = { ...signed, result: { ...signed.result, total_events: signed.result.total_events + 1 } };
  assert.ok(emittedSuiteSignatureProblems(tampered, seedHex, canonicalJsonValue, sha256, nodeCrypto).some((p) => /signature does not verify/.test(p)));
  const flipped = { ...signed, ed25519_signature_hex: signed.ed25519_signature_hex.replace(/^./, (c) => (c === "0" ? "1" : "0")) };
  assert.ok(emittedSuiteSignatureProblems(flipped, seedHex, canonicalJsonValue, sha256, nodeCrypto).length > 0);
  const otherKey = { ...signed, signer_pubkey_hex: "0".repeat(64) };
  assert.ok(emittedSuiteSignatureProblems(otherKey, seedHex, canonicalJsonValue, sha256, nodeCrypto).some((p) => /derived from the test seed/.test(p)));
  const { ed25519_signature_hex, ...noSig } = signed;
  assert.ok(emittedSuiteSignatureProblems(noSig, seedHex, canonicalJsonValue, sha256, nodeCrypto).some((p) => /no 64-byte/.test(p)));
  const src = read("tools/check_site.mjs");
  assert.match(src, /"--key-file", keyFile/);
  assert.match(src, /emittedSuiteSignatureProblems\(signed, seedHex/);
});

// ---------------------------------------------------------------------------------------------
test("R2 V3-2 check_site requires the three disclosure strings in EN and KO vc-strings", () => {
  const { disclosureStringProblems } = loadPure(join(SITE, "tools/check_site.mjs"), ["disclosureStringProblems"]);
  const block = (html) => JSON.parse(/<script type="application\/json" id="vc-strings">([\s\S]*?)<\/script>/.exec(html)[1]);
  for (const page of ["public/index.html", "public/ko/index.html"]) {
    assert.deepEqual(disclosureStringProblems(block(read(page))), [], page);
  }
  assert.deepEqual(disclosureStringProblems({ editorialScope: "x", claimNoteLabel: "y", sealScope: "z" }), []);
  assert.equal(disclosureStringProblems({ editorialScope: "x", claimNoteLabel: " ", sealScope: "z" }).length, 1);
  assert.equal(disclosureStringProblems({ editorialScope: "undefined", claimNoteLabel: "y" }).length, 2);
  assert.deepEqual(disclosureStringProblems(null), ["vc-strings block missing"]);
});

// ---------------------------------------------------------------------------------------------
test("R2 P3-N9 counterexample gate mode fails without native code, on wrong outcomes and on count drift", () => {
  const out = py(`
import json, sys, io, contextlib
sys.path.insert(0, 'tests')
import run_counterexamples as r
res = {}
def boom():
    raise OSError('no compiler')
r._build_native_clean = boom
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    res['absent_rc'] = r.main(['--require-native', '--assert-expected'])
res['absent_report'] = json.loads(buf.getvalue())
with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
    res['half_flag_rc'] = r.main(['--require-native'])
    res['mixed_rc'] = r.main(['--collect', '--require-native', '--assert-expected'])
sweep = {'id': 'S', 'kind': 'sweep', 'expect': {'passed_count': 1}}
rej = {'id': 'E', 'kind': 'canon', 'expect': {'error': 'VC-R02 violation: x'}}
adj = {'id': 'A', 'kind': 'adjudicate', 'expect': {'verdict_code': 'V'}}
f, c = r.gate_failures([sweep, rej, adj], [{'passed_count': 1, 'native': {'passed_count': 1}}, {'error': 'VC-R02 violation: x'},
    {'verdict_code': 'V', 'native_adjudication': {'native': {'k': 1}, 'python_legacy_aggregate': {'k': 1}}}])
res['clean'] = [f, c['native_sweeps_matched'], c['expected_rejections'], c['native_adjudications_matched']]
res['missing_native'] = r.gate_failures([sweep], [{'passed_count': 1}])[0]
res['accepted_rejection'] = r.gate_failures([rej], [{'canon_sha256': '00'}])[0]
res['unexpected_error'] = r.gate_failures([sweep], [{'error': 'boom', 'native': {'passed_count': 1}}])[0]
res['count'] = r.gate_failures([sweep, sweep], [{'passed_count': 1, 'native': {'passed_count': 1}}])[0]
res['adj_mismatch'] = r.gate_failures([sweep, adj], [{'passed_count': 1, 'native': {'passed_count': 1}},
    {'verdict_code': 'V', 'native_adjudication': {'native': {'k': 1}, 'python_legacy_aggregate': {'k': 2}}}])[0]
print(json.dumps(res))
`);
  assert.equal(out.absent_rc, 1);
  assert.equal(out.absent_report.passed, false);
  assert.match(out.absent_report.failures[0], /native library unavailable/);
  assert.equal(out.half_flag_rc, 2);
  assert.equal(out.mixed_rc, 2);
  assert.deepEqual(out.clean, [[], 1, 1, 1]);
  assert.ok(out.missing_native.some((f) => /native sweep result missing/.test(f)));
  assert.ok(out.accepted_rejection.some((f) => /expected rejection/.test(f)));
  assert.ok(out.unexpected_error.some((f) => /unexpected error/.test(f)));
  assert.ok(out.count.some((f) => /result count 1 != case count 2/.test(f)));
  assert.ok(out.adj_mismatch.some((f) => /native adjudication differs/.test(f)));
  // Collection-only mode keeps its contract: a JSON list, exit 0.
  const collect = spawnSync("python3", ["-I", "tests/run_counterexamples.py", "--collect"], { cwd: SITE, encoding: "utf8" });
  assert.equal(collect.status, 0, collect.stderr);
  assert.ok(Array.isArray(JSON.parse(collect.stdout)));
});

// ---------------------------------------------------------------------------------------------
test("R2 P3-N10 release checks raise ReleaseError under python3 -O with bounded diagnostics", () => {
  const out = py(
    `
import json, sys
sys.path.insert(0, 'tools')
import build_releases as b
res = {}
def attempt(*args):
    try:
        b.check_sample_gate_result(*args); return 'accepted'
    except b.ReleaseError as exc:
        return str(exc)
res['ok'] = attempt(2, 'x\\n' + b.EXPECTED_SAMPLE_GATE_LINE + '\\n', '')
res['wrong_exit'] = attempt(0, b.EXPECTED_SAMPLE_GATE_LINE, '')
res['missing_line'] = attempt(2, 'GATE  total=3 culled=0', 'e' * 50000)
res['check_dir'] = str(b.RELEASE_CHECK_DIR.relative_to(b.SITE))
src = open('tools/build_releases.py').read()
res['asserts'] = sum(1 for line in src.splitlines() if line.strip().startswith('assert '))
res['tempdir_in_build'] = 'tempfile.TemporaryDirectory(dir=RELEASE_CHECK_DIR)' in src
print(json.dumps(res))
`,
    [],
    { optimize: true }
  );
  assert.equal(out.ok, "accepted");
  assert.match(out.wrong_exit, /exit code 0, expected 2/);
  assert.match(out.missing_line, /lacks 'GATE  total=3 culled=1 quarantined=0 blocking=2 status=BLOCKED'/);
  assert.ok(out.missing_line.length < 4500, `diagnostics are bounded (${out.missing_line.length})`);
  assert.equal(out.check_dir, "build/release-check");
  assert.ok(read(".gitignore").split("\n").includes("build/"), "build/ is git-ignored");
  assert.equal(out.asserts, 0);
  assert.equal(out.tempdir_in_build, true);
});

// ---------------------------------------------------------------------------------------------
test("R2 P3-N11 check_site reports the runner's own counts and fails on a skipped critical test", (t) => {
  const { parseNodeTestTap, testRunProblems } = loadPure(join(SITE, "tools/check_site.mjs"), ["parseNodeTestTap", "testRunProblems"]);
  const dir = tmp(t, "vc-r2-p3n11-");
  const file = join(dir, "sample.test.mjs");
  writeFileSync(file, `import { test } from "node:test";\ntest("a passes", () => {});\ntest("b skipped", { skip: true }, () => {});\ntest("c todo", { todo: true }, () => {});\ntest("d passes", () => {});\n`);
  const { NODE_TEST_CONTEXT, ...env } = process.env;
  const run = spawnSync(process.execPath, ["--test", "--test-reporter=tap", file], { encoding: "utf8", env });
  const summary = parseNodeTestTap(run.stdout);
  assert.equal(summary.tests, 4);
  assert.equal(summary.pass, 2);
  assert.equal(summary.skipped, 1);
  assert.equal(summary.todo, 1);
  assert.deepEqual(summary.skippedNames, ["b skipped"]);
  const problems = testRunProblems(summary, "darwin");
  assert.ok(problems.some((p) => /critical test\(s\) skipped: b skipped/.test(p)));
  assert.ok(problems.some((p) => /todo/.test(p)));
  assert.deepEqual(testRunProblems({ ...summary, skipped: 0, todo: 0, tests: 2, skippedNames: [], todoNames: [] }, "darwin"), []);
  assert.deepEqual(testRunProblems({ ...summary, todo: 0, tests: 3, todoNames: [] }, "win32", { win32: ["b skipped"] }), []);
  assert.ok(testRunProblems({ ...summary, todo: 0, tests: 3, todoNames: [] }, "darwin", { win32: ["b skipped"] }).length > 0);
  assert.deepEqual(testRunProblems(parseNodeTestTap("no summary"), "darwin"), ["the test runner printed no complete TAP summary"]);
  const src = read("tools/check_site.mjs");
  assert.doesNotMatch(src, /match\(\/\^test\\\(\/gm\)/, "no source-count estimate");
  assert.match(src, /--test-reporter=tap/);
});

// ---------------------------------------------------------------------------------------------
test("R2 P3-N12 review_security_evidence documents exit status and --enforce fails on review_required", (t) => {
  const dir = tmp(t, "vc-r2-p3n12-");
  const cli = (...args) => spawnSync(process.execPath, ["tools/review_security_evidence.mjs", ...args], { cwd: SITE, encoding: "utf8", timeout: 8000 });
  const help = cli("--help");
  assert.equal(help.status, 0);
  assert.match(help.stdout, /Exit status:/);
  assert.match(help.stdout, /--enforce/);
  assert.match(help.stdout, /security_case\.mjs gate/);
  assert.equal(cli("--enforce", "--help").status, 1);
  const sbom = join(dir, "sbom.json");
  const highScan = join(dir, "high.json");
  const cleanScan = join(dir, "clean.json");
  writeFileSync(sbom, JSON.stringify({ bomFormat: "CycloneDX", specVersion: "1.6", components: [{ type: "library", name: "x", version: "1.0.0", purl: "pkg:npm/x@1.0.0" }] }));
  const scan = (vulns) => JSON.stringify({ SchemaVersion: 2, ArtifactName: "img", Results: [{ Target: "t", Class: "lang-pkgs", Vulnerabilities: vulns }] });
  writeFileSync(highScan, scan([{ VulnerabilityID: "CVE-1", PkgName: "x", Severity: "HIGH" }]));
  writeFileSync(cleanScan, scan([]));
  const reviewOnly = cli("--sbom", sbom, "--scan", highScan);
  assert.equal(reviewOnly.status, 0, "without --enforce a completed review exits 0");
  assert.equal(JSON.parse(reviewOnly.stdout).status, "review_required");
  const enforced = cli("--sbom", sbom, "--scan", highScan, "--enforce");
  assert.equal(enforced.status, 2);
  assert.match(enforced.stderr, /high_or_critical_findings/);
  assert.equal(cli("--enforce", "--sbom", sbom).status, 2, "a missing artifact fails --enforce");
  const clean = cli("--sbom", sbom, "--scan", cleanScan, "--enforce");
  assert.equal(JSON.parse(clean.stdout).status, "evidence_recorded");
  assert.equal(clean.status, 0);
  assert.equal(cli("--sbom", sbom, "--enforce", "--enforce").status, 1);
});

// ---------------------------------------------------------------------------------------------
// review L5: the inline-script gate of tools/check_site.mjs reads tags with an HTML tokenizer.
const ORIGIN = "https://vericull.risconlabs.com";
const scriptGate = () => loadPure(join(SITE, "tools/check_site.mjs"), ["scanHtmlTags", "scriptGateProblems"]);
// The pattern check the gate used before: it took the first `type="..."` and `src="..."` it found in the tag text.
function previousPatternGate(html) {
  const dataTypes = new Set(["application/json", "application/ld+json"]);
  const refused = [];
  for (const [, attrs, body] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
    const type = (/\btype="([^"]*)"/i.exec(attrs) || [])[1];
    const src = (/\bsrc="([^"]*)"/i.exec(attrs) || [])[1];
    const dataBlock = dataTypes.has(type) && src === undefined;
    const external = src !== undefined && src.startsWith("/") && !src.startsWith("//") && body.trim() === "" && !dataTypes.has(type);
    if (!dataBlock && !external) refused.push(attrs);
  }
  return refused;
}

test("L5 a script whose only type is data-type is an executable inline script, and the tokenizer gate refuses it", () => {
  const { scanHtmlTags, scriptGateProblems } = scriptGate();
  const page = `${ORIGIN}/docs/`;
  const gate = (html) => scriptGateProblems(html, page, ORIGIN);

  // The regression: a browser runs this element, because data-type is not type.
  const disguised = '<!doctype html><html><head><script data-type="application/ld+json">alert(1)</script></head><body></body></html>';
  assert.deepEqual(previousPatternGate(disguised), [], "the pattern check let it through as a data block");
  const [tag] = scanHtmlTags(disguised).tags.filter((entry) => entry.name === "script");
  assert.deepEqual(tag.attrs, [["data-type", "application/ld+json"]]);
  assert.equal(tag.body, "alert(1)");
  const caught = gate(disguised);
  assert.equal(caught.scripts.length, 1);
  assert.match(caught.scripts[0], /inline script without a type attribute/);
  // The same disguise for src: data-src loads nothing, so the content runs.
  assert.deepEqual(previousPatternGate('<script data-src="/scripts/app.js"></script>'), []);
  assert.equal(gate('<script data-src="/scripts/app.js"></script>').scripts.length, 1);
  assert.equal(gate('<script x-type="application/json" data-src="/a.js">run()</script>').scripts.length, 1);

  // What passes: data blocks with a real type, in any quoting and letter case, and same-origin files.
  for (const allowed of [
    '<script type="application/ld+json">{"a":1}</script>',
    "<script type='application/json' id=\"data\">{}</script>",
    "<SCRIPT TYPE=application/json>[]</SCRIPT>",
    '<script type="application/json" data-type="text/javascript">{}</script>',
    '<script src="/scripts/app.js"></script>',
    '<script type="module" crossorigin src="/ntsb/assets/index.js"></script>',
    '<script src="/scripts/app.js">\n  </script >',
    '<script src="&#47;scripts&#x2f;app.js"></script>',
    // An "&" that starts no character reference is literal text in a query string.
    '<script src="/a.js?x=1&y=2"></script>',
    '<script src="/a.js?x=1&amp;y=2&z"></script>',
    // A <base> inside a <template> is inert and does not move the document base address.
    '<template><base href="https://docs.example/"></template><script src="/a.js"></script>',
    '<template><p>text</p><template><base href="https://cdn.example/"></template><base href="https://docs.example/"></template><script src="/a.js"></script>',
  ]) {
    assert.deepEqual(gate(allowed).scripts, [], allowed);
    assert.equal(gate(allowed).scriptCount, 1, allowed);
  }

  // What is refused, with the reason the gate gives.
  for (const [html, reason] of [
    ["<script>alert(1)</script>", /without a type attribute/],
    ['<script type="text/javascript">alert(1)</script>', /inline script of type "text\/javascript"/],
    ['<script type="module">import "/x.js"</script>', /inline script of type "module"/],
    ['<script type=" application/ld+json">alert(1)</script>', /inline script of type/],
    ['<script type="application/ld+json" src="/a.js"></script>', /may not have src/],
    ['<script src="/a.js">alert(1)</script>', /may not have content/],
    ['<script src="https://cdn.example/a.js"></script>', /not a path from the site root/],
    ['<script src="scripts/a.js"></script>', /not a path from the site root/],
    ['<script src="//cdn.example/a.js"></script>', /resolves to https:\/\/cdn\.example/],
    ['<script src="/\\cdn.example/a.js"></script>', /resolves to https:\/\/cdn\.example/],
    ['<script src="&#47;&#47;cdn.example/a.js"></script>', /resolves to https:\/\/cdn\.example/],
    ['<script src="/a.js?x=1&sol;y=2"></script>', /character reference/],
    ['<script src="/a.js?x=1&#0000047;"></script>', /character reference/],
    ['<script src="/&#47cdn.example/a.js"></script>', /resolves to https:\/\/cdn\.example/],
    ['<script src="/&#x2Fwww.example/a.js"></script>', /resolves to https:\/\/www\.example/],
    ['<base href="https://docs.example/"><script src="/a.js"></script>', /resolves to https:\/\/docs\.example/],
    ['<template></template><base href="https://docs.example/"><script src="/a.js"></script>', /resolves to https:\/\/docs\.example/],
    ['<svg><template></svg><base href="https://docs.example/"><script src="/a.js"></script>', /resolves to https:\/\/docs\.example/],
    ['</template><base href="https://docs.example/"><script src="/a.js"></script>', /resolves to https:\/\/docs\.example/],
    // Stricter than a browser on purpose: an end tag </template> inside svg closes the HTML template here.
    ['<template><svg><template></template></svg><base href="https://docs.example/"></template><script src="/a.js"></script>', /resolves to https:\/\/docs\.example/],
    ['<script type="application/json" type="text/javascript">alert(1)</script>', /given twice/],
    ['<base href="https://cdn.example/"><script src="/a.js"></script>', /resolves to https:\/\/cdn\.example/],
    ["<script>alert(1)", /not closed/],
    ['<svg><script href="/a.js"></script></svg>', /without a type attribute/],
    ["<svg><style><script>alert(1)</script></style></svg>", /without a type attribute/],
  ]) {
    const found = gate(html).scripts;
    assert.ok(found.length >= 1 && found.some((problem) => reason.test(problem)), `${html} -> ${JSON.stringify(found)}`);
  }

  // Text that only looks like a tag is not one: attribute values, comments, RCDATA and RAWTEXT content.
  for (const inert of [
    '<a title="a > b" data-note="<script>alert(1)</script>">link</a>',
    "<a title='<script>alert(1)</script>'>link</a>",
    "<!-- <script>alert(1)</script> -->",
    "<textarea><script>alert(1)</script></textarea>",
    "<title><script>alert(1)</script></title>",
    "<style>a::before { content: '<script>alert(1)</script>'; }</style>",
    "<p>1 < 2 and <3 are text</p>",
  ]) {
    const result = gate(inert);
    assert.deepEqual([result.scripts, result.scriptCount], [[], 0], inert);
  }
  // Script data: "<!--" then "<script" hides the first end tag, so one data block is followed by one inline script.
  const escaped = gate('<script type="application/json"><!--<script></script>--></script><script>alert(1)</script>');
  assert.equal(escaped.scriptCount, 2);
  assert.equal(escaped.scripts.length, 1);
  // A raw-text element ends at its own end tag; what follows is markup again.
  assert.equal(gate("<textarea>x</textarea><script>alert(1)</script>").scripts.length, 1);
  assert.equal(gate("<!----><script>alert(1)</script>").scripts.length, 1);
  assert.equal(gate("<!--><script>alert(1)</script>-->").scripts.length, 1);

  // Event handlers are found by attribute name, not by the letters "on" somewhere in a tag.
  assert.deepEqual(gate('<img src="/a.png" onerror="x()"><p ONCLICK=y()>text</p>').handlers, ["<img onerror>", "<p onclick>"]);
  assert.deepEqual(gate('<p data-onclick="x()" title="turn onload = 1">only on = sale</p><a href="/on=1">on</a>').handlers, []);
});

test("L5 the tokenizer gate uses no regular expression and passes every built page", () => {
  const source = read("tools/check_site.mjs");
  for (const name of ["scanHtmlTags", "scriptGateProblems"]) {
    const block = pureBlock(join(SITE, "tools/check_site.mjs"), name);
    const code = block.split("\n").filter((line) => !line.trim().startsWith("//")).join("\n");
    assert.equal(/RegExp|\.match\(|\.matchAll\(|\.test\(|\.exec\(|\.replace\(|\.search\(|\.split\(/.test(code), false, `${name} calls no pattern method`);
    assert.equal(/[\u2013\u2014]/.test(block), false, name);
  }
  assert.ok(source.includes("const gate = scriptGateProblems(html, served, ORIGIN);"), "check_site.mjs runs the tokenizer gate on each page");
  assert.equal(/const type = \(\/\\btype=/.test(source), false, "the pattern check on the type attribute is gone");
  const { scriptGateProblems } = scriptGate();
  let scripts = 0;
  for (const rel of ["index.html", "ko/index.html", "docs/index.html", "ntsb/index.html", "ko/ntsb/index.html", "404.html"]) {
    const result = scriptGateProblems(read(`public/${rel}`), `${ORIGIN}/${rel.replace(/index\.html$/, "")}`, ORIGIN);
    assert.deepEqual([result.scripts, result.handlers], [[], []], rel);
    scripts += result.scriptCount;
  }
  assert.ok(scripts >= 10, `${scripts} script elements were inspected`);
});
