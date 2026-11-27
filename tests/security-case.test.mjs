// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { canonicalJsonValue } from "../public/scripts/verifier-core.js";

const exec = promisify(execFile);
const cli = fileURLToPath(new URL("../tools/security_case.mjs", import.meta.url));
const subject = "a".repeat(64);
const purl = "pkg:npm/simul-fixture@1.0.0";
const hash = data => createHash("sha256").update(data).digest("hex");
const signedBytes = payload => Buffer.from(`VERICULL-SECURITY-CASE-V1\n${canonicalJsonValue(payload)}`);
const writeJson = (path, value) => writeFile(path, `${JSON.stringify(value, null, 2)}\n`);
const writeEnvelope = (path, value) => writeFile(path, `${canonicalJsonValue(value)}\n`);

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), "vericull-case-test-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const keys = generateKeyPairSync("ed25519");
  const paths = Object.fromEntries(["sbom", "scan", "private", "public", "envelope"].map(name => [name, join(dir, name)]));
  const sbom = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: { component: { type: "container", name: "example", hashes: [{ alg: "SHA-256", content: subject }] } },
    components: [{ type: "library", name: "simul-fixture", version: "1.0.0", purl }],
  };
  const scan = {
    SchemaVersion: 2,
    ArtifactName: "example",
    ArtifactType: "container_image",
    Metadata: { RepoDigests: [`example.invalid/simul@sha256:${subject}`] },
    Results: [{
      Target: "example",
      Class: "lang-pkgs",
      Packages: [{ Name: "simul-fixture", Version: "1.0.0", Identifier: { PURL: purl } }],
      Vulnerabilities: [],
    }],
  };
  await Promise.all([
    writeFile(paths.private, keys.privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 }),
    writeFile(paths.public, keys.publicKey.export({ type: "spki", format: "pem" })),
    writeJson(paths.sbom, sbom),
    writeJson(paths.scan, scan),
  ]);
  return { dir, paths, keys, sbom, scan };
}

async function run(command, options) {
  const args = [cli, command, ...Object.entries(options).flatMap(([key, value]) => [`--${key}`, value])];
  try {
    const { stdout, stderr } = await exec(process.execPath, args, { timeout: 5000 });
    assert.equal(stderr, "");
    return { code: 0, result: JSON.parse(stdout) };
  } catch (error) {
    if (error.code !== 1 || error.killed) throw error;
    assert.equal(error.stdout, "");
    return { code: 1, error: JSON.parse(error.stderr).error };
  }
}

const seal = ({ paths }, changes = {}) => run("seal", {
  sbom: paths.sbom,
  scan: paths.scan,
  "case-id": "SIMUL-001",
  organization: "SIMUL 검증",
  "subject-sha256": subject,
  "rules-version": "supply-chain/v1",
  "private-key": paths.private,
  output: paths.envelope,
  ...changes,
});

const replay = ({ paths }, changes = {}) => run("verify", {
  envelope: paths.envelope,
  sbom: paths.sbom,
  scan: paths.scan,
  "trusted-public-key": paths.public,
  ...changes,
});

test("signs canonical case, evidence, scope, and signer metadata and reproduces the original sources", async t => {
  const input = await fixture(t);
  const sealed = await seal(input);
  assert.equal(sealed.code, 0);
  assert.deepEqual(sealed.result.verification, { signature: "CREATED", evidence: "SEALED" });
  assert.equal(sealed.result.policy.decision, "PASS");
  assert.equal(sealed.result.policy.scope, "submitted_oci_package_findings");
  assert.deepEqual(sealed.result.case, { id: "SIMUL-001", organization: "SIMUL 검증", subjectSha256: subject });
  assert.equal(sealed.result.rulesVersion, "supply-chain/v1");
  assert.equal(sealed.result.signerPublicKeySha256, hash(input.keys.publicKey.export({ format: "der", type: "spki" })));

  const [stored, sbomRaw, scanRaw] = await Promise.all([
    readFile(input.paths.envelope, "utf8"), readFile(input.paths.sbom), readFile(input.paths.scan),
  ]);
  const { payload, signature } = JSON.parse(stored);
  assert.equal(stored, `${canonicalJsonValue({ payload, signature })}\n`);
  assert.equal(payload.evidence.artifacts.sbom.sha256, hash(sbomRaw));
  assert.equal(payload.evidence.artifacts.scan.sha256, hash(scanRaw));
  const signatureBytes = Buffer.from(signature.value, "base64url");
  assert.equal(verify(null, signedBytes(payload), input.keys.publicKey, signatureBytes), true);
  assert.equal(verify(null, Buffer.from(canonicalJsonValue(payload)), input.keys.publicKey, signatureBytes), false);

  const checked = await replay(input);
  assert.deepEqual(checked, { code: 0, result: { ...payload, verification: { signature: "VERIFIED", evidence: "REPRODUCED" } } });
  const again = await seal(input);
  assert.equal(again.error.code, "output_exists");
  assert.equal(await readFile(input.paths.envelope, "utf8"), stored);
});

test("rejects source mutation, another public key, and a forged signature", async t => {
  const input = await fixture(t);
  assert.equal((await seal(input)).code, 0);
  const raw = await readFile(input.paths.sbom);
  await writeFile(input.paths.sbom, Buffer.concat([raw, Buffer.from("\n")]));
  assert.equal((await replay(input)).error.code, "source_hash_mismatch");
  await writeFile(input.paths.sbom, raw);

  const otherKey = join(input.dir, "other-public");
  await writeFile(otherKey, generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }));
  assert.equal((await replay(input, { "trusted-public-key": otherKey })).error.code, "trusted_key_mismatch");
  assert.equal((await replay(input, { "trusted-public-key": input.paths.private })).error.code, "invalid_key");

  const envelope = JSON.parse(await readFile(input.paths.envelope, "utf8"));
  envelope.signature.value = `${envelope.signature.value[0] === "A" ? "B" : "A"}${envelope.signature.value.slice(1)}`;
  await writeEnvelope(input.paths.envelope, envelope);
  assert.equal((await replay(input)).error.code, "invalid_signature");
});

test("matches all three independently supplied case values before replaying the evidence", async t => {
  const input = await fixture(t);
  assert.equal((await seal(input)).code, 0);
  const expected = {
    "expected-case-id": "SIMUL-001",
    "expected-organization": "SIMUL 검증",
    "expected-subject-sha256": subject.toUpperCase(),
  };
  const replayed = await replay(input, expected);
  assert.equal(replayed.code, 0);
  assert.deepEqual(replayed.result.verification, {
    signature: "VERIFIED",
    evidence: "REPRODUCED",
    context: "MATCHED",
  });
  assert.equal(replayed.result.policy.decision, "PASS");
  for (const [field, wrongValue] of [
    ["expected-case-id", "SIMUL-002"],
    ["expected-organization", "SIMUL 다른 조직"],
    ["expected-subject-sha256", "b".repeat(64)],
  ]) {
    const mismatch = await replay(input, { ...expected, [field]: wrongValue, sbom: join(input.dir, "not-read") });
    assert.equal(mismatch.code, 1);
    assert.equal(mismatch.error.code, "case_context_mismatch", field);
  }
  const partial = await replay(input, { "expected-case-id": expected["expected-case-id"] });
  assert.equal(partial.error.code, "invalid_arguments");
});

test("rejects an inconsistent policy result even with a valid test signature", async t => {
  const input = await fixture(t);
  assert.equal((await seal(input)).code, 0);
  const envelope = JSON.parse(await readFile(input.paths.envelope, "utf8"));
  envelope.payload.policy.decision = "FAIL";
  envelope.signature.value = sign(null, signedBytes(envelope.payload), input.keys.privateKey).toString("base64url");
  await writeEnvelope(input.paths.envelope, envelope);
  assert.equal((await replay(input)).error.code, "evidence_replay_mismatch");
});

test("keeps verified evidence separate from a HIGH or CRITICAL policy failure", async t => {
  const input = await fixture(t);
  input.scan.Results[0].Vulnerabilities = ["HIGH", "CRITICAL"].map(Severity => ({
    VulnerabilityID: `SYNTHETIC-${Severity}`,
    PkgName: "simul-fixture",
    InstalledVersion: "1.0.0",
    PkgIdentifier: { PURL: purl },
    Severity,
  }));
  await writeJson(input.paths.scan, input.scan);

  const sealed = await seal(input);
  assert.equal(sealed.result.policy.decision, "FAIL");
  assert.equal(sealed.result.policy.subject.status, "CONFIRMED");
  assert.ok(sealed.result.policy.reasons.includes("high_or_critical_findings"));
  const checked = await replay(input);
  assert.equal(checked.code, 0);
  assert.equal(checked.result.verification.signature, "VERIFIED");
  assert.equal(checked.result.policy.decision, "FAIL");
});

test("requires the explicit subject digest on both reports and rejects conflicting declarations", async t => {
  const input = await fixture(t);
  const declared = input.scan.Metadata.RepoDigests;
  delete input.scan.Metadata.RepoDigests;
  input.scan.Metadata.ImageID = `sha256:${subject}`;
  input.scan.Results[0].Vulnerabilities.push({ VulnerabilityID: "SYNTHETIC-HIGH", PkgName: "simul-fixture", Severity: "HIGH" });
  await writeJson(input.paths.scan, input.scan);
  const missing = (await seal(input)).result.policy;
  assert.equal(missing.decision, "UNVERIFIABLE");
  assert.equal(missing.subject.report.status, "missing");
  assert.ok(missing.reasons.includes("high_or_critical_findings"));

  input.scan.Metadata.RepoDigests = [...declared, `example.invalid/simul@sha256:${"b".repeat(64)}`];
  await writeJson(input.paths.scan, input.scan);
  const conflict = (await seal(input, { output: join(input.dir, "conflict") })).result.policy;
  assert.equal(conflict.decision, "UNVERIFIABLE");
  assert.equal(conflict.subject.report.status, "conflicting");

  input.scan.Metadata.RepoDigests = declared;
  await writeJson(input.paths.scan, input.scan);
  const different = (await seal(input, { output: join(input.dir, "different"), "subject-sha256": "b".repeat(64) })).result.policy;
  assert.equal(different.decision, "UNVERIFIABLE");
  assert.equal(different.subject.inventory.sha256, subject);
  assert.equal(different.subject.report.sha256, subject);
});

test("requires the image scan scope and matching package and finding evidence", async t => {
  const input = await fixture(t);
  const target = input.scan.Results[0];
  const packageRows = target.Packages;
  delete target.Packages;
  await writeJson(input.paths.scan, input.scan);
  const missing = (await seal(input)).result.policy;
  assert.equal(missing.decision, "UNVERIFIABLE");
  assert.equal(missing.subject.status, "CONFIRMED");
  assert.ok(missing.reasons.includes("incomplete_package_scan_targets"));

  target.Packages = [{ ...packageRows[0], Version: "1.0.1" }];
  await writeJson(input.paths.scan, input.scan);
  const mismatch = (await seal(input, { output: join(input.dir, "mismatch") })).result.policy;
  assert.equal(mismatch.decision, "UNVERIFIABLE");
  assert.equal(mismatch.coverage.inventoryOnly, 1);
  assert.equal(mismatch.coverage.scanOnly, 1);

  target.Packages = packageRows;
  target.Vulnerabilities = [{ VulnerabilityID: "SYNTHETIC-LOW", PkgName: "simul-fixture", Severity: "LOW" }];
  input.scan.ArtifactType = "filesystem";
  await writeJson(input.paths.scan, input.scan);
  const scope = (await seal(input, { output: join(input.dir, "scope") })).result.policy;
  assert.equal(scope.decision, "UNVERIFIABLE");
  assert.ok(scope.reasons.includes("unsupported_subject_scope"));
  assert.equal(scope.coverage.findingsWithoutPackageEvidence, 1);
});

test("publishes a single envelope when seals target the same output concurrently", async t => {
  const input = await fixture(t);
  const results = await Promise.all([seal(input), seal(input)]);
  assert.deepEqual(results.map(result => result.code).sort(), [0, 1]);
  assert.equal(results.find(result => result.code === 1).error.code, "output_exists");
  assert.equal((await replay(input)).code, 0);
  assert.equal((await readdir(input.dir)).some(name => name.startsWith(".vericull-security-case-")), false);
});

test("rejects nonregular evidence and key files without waiting for a pipe writer", { skip: process.platform === "win32" }, async t => {
  const input = await fixture(t);
  const pipe = join(input.dir, "pipe");
  await exec("mkfifo", [pipe]);
  for (const options of [{ sbom: pipe }, { "private-key": pipe }]) {
    assert.equal((await seal(input, options)).error.code, "invalid_file_type");
  }
  assert.equal((await seal(input)).code, 0);
  assert.equal((await replay(input, { "trusted-public-key": pipe })).error.code, "invalid_file_type");
});

// The CI gate: exit 0 only for a verified envelope whose signed decision is PASS; a verified FAIL or
// UNVERIFIABLE exits 2 with the verified result on stdout and policy_not_passed on stderr.
async function runGate(command, options, switches = []) {
  const args = [cli, command, ...Object.entries(options).flatMap(([key, value]) => [`--${key}`, value]), ...switches];
  try {
    const { stdout, stderr } = await exec(process.execPath, args, { timeout: 5000 });
    return { code: 0, stdout, stderr };
  } catch (error) {
    if (error.killed || typeof error.code !== "number") throw error;
    return { code: error.code, stdout: error.stdout, stderr: error.stderr };
  }
}

const gateOptions = ({ paths }, changes = {}) => ({
  envelope: paths.envelope,
  sbom: paths.sbom,
  scan: paths.scan,
  "trusted-public-key": paths.public,
  "expected-case-id": "SIMUL-001",
  "expected-organization": "SIMUL 검증",
  "expected-subject-sha256": subject,
  ...changes,
});

async function assertGate(input, expectedDecision) {
  for (const [command, switches] of [["gate", []], ["verify", ["--require-policy-pass"]]]) {
    const out = await runGate(command, gateOptions(input), switches);
    const result = JSON.parse(out.stdout);
    assert.equal(result.verification.signature, "VERIFIED", command);
    assert.equal(result.verification.evidence, "REPRODUCED", command);
    assert.equal(result.verification.context, "MATCHED", command);
    assert.equal(result.policy.decision, expectedDecision, command);
    if (expectedDecision === "PASS") {
      assert.equal(out.code, 0, command);
      assert.equal(out.stderr, "", command);
      assert.equal(result.verification.policyGate, "PASSED", command);
    } else {
      assert.equal(out.code, 2, command);
      assert.equal(result.verification.policyGate, "NOT_PASSED", command);
      const { error } = JSON.parse(out.stderr);
      assert.equal(error.code, "policy_not_passed", command);
      assert.equal(error.decision, expectedDecision, command);
    }
  }
  // Plain verify keeps its documented meaning: exit 0 for an authentic replay whatever the decision.
  const plain = await replay(input);
  assert.equal(plain.code, 0);
  assert.equal(plain.result.policy.decision, expectedDecision);
  assert.equal(plain.result.verification.policyGate, undefined);
}

test("gate and verify --require-policy-pass exit 0 for an authentic PASS", async t => {
  const input = await fixture(t);
  assert.equal((await seal(input)).result.policy.decision, "PASS");
  await assertGate(input, "PASS");
});

test("R3-4 verify --require-policy-pass requires all three expected case values", async t => {
  const input = await fixture(t);
  assert.equal((await seal(input)).result.policy.decision, "PASS");
  const full = gateOptions(input);
  const expectedKeys = ["expected-case-id", "expected-organization", "expected-subject-sha256"];
  // Zero, one or two of the three expected values: a usage error (exit 1), never a policy PASS.
  const subsets = [[], ...expectedKeys.map(k => [k]), ...expectedKeys.map(k => expectedKeys.filter(x => x !== k))];
  for (const keep of subsets) {
    const options = Object.fromEntries(Object.entries(full).filter(([k]) => !expectedKeys.includes(k) || keep.includes(k)));
    for (const switches of [["--require-policy-pass"]]) {
      const out = await runGate("verify", options, switches);
      assert.equal(out.code, 1, `kept ${JSON.stringify(keep)}`);
      assert.equal(out.stdout, "", `kept ${JSON.stringify(keep)}`);
      assert.equal(JSON.parse(out.stderr).error.code, "invalid_arguments");
    }
    // The switch first does not change the rule.
    const args = [cli, "verify", "--require-policy-pass", ...Object.entries(options).flatMap(([k, v]) => [`--${k}`, v])];
    const first = await exec(process.execPath, args, { timeout: 5000 }).then(() => ({ code: 0 }), e => ({ code: e.code }));
    assert.equal(first.code, 1, `switch first, kept ${JSON.stringify(keep)}`);
  }
  // A genuine PASS for the same evidence under a different case identity does not satisfy the alias.
  const other = await runGate("verify", gateOptions(input, { "expected-case-id": "SIMUL-999" }), ["--require-policy-pass"]);
  assert.equal(other.code, 1);
  assert.equal(JSON.parse(other.stderr).error.code, "case_context_mismatch");
  // Plain verify (no policy enforcement) still accepts zero expected values.
  const plainOptions = Object.fromEntries(Object.entries(full).filter(([k]) => !expectedKeys.includes(k)));
  assert.equal((await runGate("verify", plainOptions)).code, 0);
});

test("gate and verify --require-policy-pass fail closed on an authentic FAIL", async t => {
  const input = await fixture(t);
  input.scan.Results[0].Vulnerabilities = [{
    VulnerabilityID: "SYNTHETIC-CRITICAL",
    PkgName: "simul-fixture",
    InstalledVersion: "1.0.0",
    PkgIdentifier: { PURL: purl },
    Severity: "CRITICAL",
  }];
  await writeJson(input.paths.scan, input.scan);
  assert.equal((await seal(input)).result.policy.decision, "FAIL");
  await assertGate(input, "FAIL");
});

test("gate and verify --require-policy-pass fail closed on an authentic UNVERIFIABLE", async t => {
  const input = await fixture(t);
  delete input.scan.Metadata.RepoDigests;
  await writeJson(input.paths.scan, input.scan);
  assert.equal((await seal(input)).result.policy.decision, "UNVERIFIABLE");
  await assertGate(input, "UNVERIFIABLE");
});

test("gate keeps verification failures at exit 1 and requires all three expected case values", async t => {
  const input = await fixture(t);
  assert.equal((await seal(input)).code, 0);
  const otherKey = join(input.dir, "other-public");
  await writeFile(otherKey, generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "pem" }));
  const wrongKey = await runGate("gate", gateOptions(input, { "trusted-public-key": otherKey }));
  assert.equal(wrongKey.code, 1);
  assert.equal(wrongKey.stdout, "");
  assert.equal(JSON.parse(wrongKey.stderr).error.code, "trusted_key_mismatch");

  const wrongCase = await runGate("gate", gateOptions(input, { "expected-case-id": "SIMUL-002" }));
  assert.equal(wrongCase.code, 1);
  assert.equal(JSON.parse(wrongCase.stderr).error.code, "case_context_mismatch");

  const options = gateOptions(input);
  delete options["expected-organization"];
  const partial = await runGate("gate", options);
  assert.equal(partial.code, 1);
  assert.equal(JSON.parse(partial.stderr).error.code, "invalid_arguments");

  for (const [command, switches] of [["gate", ["--require-policy-pass"]], ["verify", ["--require-policy-pass", "--require-policy-pass"]], ["seal", ["--require-policy-pass"]]]) {
    const repeated = await runGate(command, command === "seal" ? {} : gateOptions(input), switches);
    assert.equal(repeated.code, 1, command);
    assert.equal(JSON.parse(repeated.stderr).error.code, "invalid_arguments", command);
  }
});

test("R2 V3-10 gate --help and other usage-only gate paths exit nonzero; only informational help exits 0", async t => {
  const { paths } = await fixture(t);
  const status = async args => {
    try {
      const { stdout } = await exec(process.execPath, [cli, ...args], { timeout: 5000 });
      return { code: 0, stdout };
    } catch (error) {
      return { code: error.code, stdout: error.stdout, stderr: error.stderr };
    }
  };
  const gateArgs = ["--envelope", paths.envelope, "--trusted-public-key", paths.public, "--sbom", paths.sbom, "--scan", paths.scan,
    "--expected-case-id", "case-1", "--expected-organization", "Org", "--expected-subject-sha256", subject];
  for (const args of [["gate", "--help"], ["gate", "-h"], ["gate"], ["gate", ...gateArgs, "--help"], ["gate", "--help", ...gateArgs], ["verify", "--help"], ["seal", "--help"], ["--help", "gate"]]) {
    const result = await status(args);
    assert.notEqual(result.code, 0, `${args.join(" ")} must not exit 0`);
    assert.doesNotMatch(result.stdout || "", /policyGate/);
  }
  for (const args of [["help"], ["--help"], ["-h"]]) {
    const result = await status(args);
    assert.equal(result.code, 0, args.join(" "));
    assert.match(result.stdout, /^Usage:/);
  }
});
