// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  MAX_SECURITY_EVIDENCE_BYTES,
  SecurityEvidenceError,
  reviewSecurityEvidence,
  reviewSecurityInputs,
  serializeSecurityEvidence,
  summarizeSecurityEvidence,
} from "../public/scripts/security-evidence.js";

const jsonBytes = value => Buffer.from(JSON.stringify(value));
const hash = bytes => createHash("sha256").update(bytes).digest("hex");
const cliPath = fileURLToPath(new URL("../tools/review_security_evidence.mjs", import.meta.url));

function runCli(...args) {
  const result = spawnSync(process.execPath, [cliPath, ...args], { encoding: "utf8", timeout: 4000 });
  assert.equal(result.error, undefined);
  assert.equal(result.signal, null);
  assert.equal(result.stderr, "");
  return result;
}

async function fixtureDirectory(t) {
  const directory = await mkdtemp(join(tmpdir(), "vericull-security-evidence-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

function component(name = "demo") {
  return { type: "library", name, version: "1.0.0", purl: `pkg:npm/${name}@1.0.0` };
}

function sbom(components) {
  return { bomFormat: "CycloneDX", specVersion: "1.6", components };
}

function scan(Results) {
  return { SchemaVersion: 2, ArtifactName: "example", Results };
}

test("hashes the original UTF-8 CycloneDX file and counts nested component records", async () => {
  const nested = { ...component(), components: [component("dependency"), { type: "library", name: "unknown" }] };
  const raw = Buffer.from(`\ufeff${JSON.stringify(sbom([nested]), null, 2)}\r\n`);
  const report = await reviewSecurityEvidence("cyclonedx", raw);

  assert.deepEqual(report, {
    kind: "cyclonedx",
    bytes: raw.length,
    sha256: hash(raw),
    formatVersion: "1.6",
    components: 3,
    componentsWithoutVersion: 1,
    componentsWithoutPurl: 1,
    reasons: ["components_without_version", "components_without_purl"],
  });
});

test("keeps scan counts separate and flags severity and coverage gaps", async () => {
  const raw = jsonBytes(scan([
    {
      Target: "fixture-a",
      Class: "lang-pkgs",
      Vulnerabilities: [
        { VulnerabilityID: "SYNTHETIC-1", PkgName: "demo", Severity: "critical" },
        { VulnerabilityID: "SYNTHETIC-2", PkgName: "demo", Severity: "HIGH" },
        { PkgName: "demo" },
      ],
      Secrets: [{ Match: "synthetic-placeholder-not-retained" }],
    },
    { Target: "fixture-b", Class: "os-pkgs" },
  ]));
  const report = await reviewSecurityEvidence("trivy", raw);
  const summary = summarizeSecurityEvidence({ scan: report });

  assert.equal(report.sha256, hash(raw));
  assert.equal(report.targets, 2);
  assert.equal(report.targetsWithVulnerabilityRows, 1);
  assert.equal(report.vulnerabilityRecords, 3);
  assert.deepEqual(report.severityCounts, { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 1 });
  assert.equal(report.otherRecords, 1);
  assert.equal(report.findingsWithoutIdentity, 1);
  assert.equal(summary.status, "review_required");
  assert.deepEqual(summary.reasons, [
    "missing_sbom",
    "missing_vulnerability_rows",
    "high_or_critical_findings",
    "unknown_severity",
    "findings_without_identity",
    "other_trivy_results",
  ]);
  assert.equal(summary.artifacts.sbom, null);
  assert.equal(JSON.stringify(summary).includes("synthetic-placeholder-not-retained"), false);
});

test("distinguishes explicit empty rows from omitted vulnerability evidence", async () => {
  const inventory = await reviewSecurityEvidence("cyclonedx", jsonBytes(sbom([component()])));
  const reports = await Promise.all([
    reviewSecurityEvidence("trivy", jsonBytes(scan([{ Target: "fixture", Class: "os-pkgs", Vulnerabilities: [] }]))),
    reviewSecurityEvidence("trivy", jsonBytes(scan([{ Target: "fixture", Class: "os-pkgs" }]))),
  ]);

  assert.deepEqual(summarizeSecurityEvidence({ sbom: inventory, scan: reports[0] }), {
    schema: "vericull-simul-security-evidence/v1",
    scope: "per_artifact",
    status: "evidence_recorded",
    reasons: [],
    artifacts: { sbom: inventory, scan: reports[0] },
  });
  assert.equal(reports[1].vulnerabilityRecords, 0);
  assert.deepEqual(summarizeSecurityEvidence({ sbom: inventory, scan: reports[1] }).reasons, ["missing_vulnerability_rows"]);
});

test("requires explicit vulnerability arrays on real package targets", async () => {
  const outsideScope = [
    { Target: "configuration", Class: "config", Vulnerabilities: [] },
    { Target: "unknown", Class: "unknown", Vulnerabilities: [] },
    { Target: "unclassified", Vulnerabilities: [] },
  ];
  const packageTarget = { Target: "packages", Class: "lang-pkgs" };
  for (const targets of [outsideScope, [...outsideScope, packageTarget]]) {
    const report = await reviewSecurityEvidence("trivy", jsonBytes(scan(targets)));
    assert.equal(report.targetsWithVulnerabilityRows, outsideScope.length);
    assert.deepEqual(report.reasons, ["missing_vulnerability_rows"]);
  }
  const report = await reviewSecurityEvidence("trivy", jsonBytes(scan([
    ...outsideScope,
    { ...packageTarget, Vulnerabilities: [] },
    { Target: "image", Class: "os-pkgs", Vulnerabilities: [] },
  ])));
  assert.deepEqual(report.reasons, []);
});

test("reports gaps in a valid inventory or scan that omits optional lists", async () => {
  const inventory = await reviewSecurityEvidence("cyclonedx", jsonBytes(sbom(undefined)));
  const report = await reviewSecurityEvidence("trivy", jsonBytes(scan(undefined)));
  const summary = summarizeSecurityEvidence({ sbom: inventory, scan: report });

  assert.equal(summary.status, "review_required");
  assert.deepEqual(summary.reasons, ["empty_component_inventory", "missing_vulnerability_rows"]);
});

test("rejects incompatible markers, malformed rows, and invalid UTF-8", async () => {
  await assert.rejects(reviewSecurityEvidence("cyclonedx", jsonBytes({ ...sbom([]), specVersion: "2.0" })), { code: "unsupported_cyclonedx" });
  await assert.rejects(reviewSecurityEvidence("trivy", jsonBytes(sbom([]))), { code: "unsupported_trivy" });
  await assert.rejects(reviewSecurityEvidence("cyclonedx", jsonBytes(sbom([null]))), { code: "invalid_format" });
  await assert.rejects(reviewSecurityEvidence("trivy", jsonBytes(scan([{ Target: "fixture", Vulnerabilities: {} }]))), { code: "invalid_format" });
  await assert.rejects(reviewSecurityEvidence("trivy", Buffer.from([0xff])), { code: "invalid_json" });
});

test("rejects empty or oversized data before parsing and hashes typed array slices", async () => {
  const bytes = jsonBytes(sbom([]));
  const wrapped = Buffer.concat([Buffer.from("ignored"), bytes]);
  const report = await reviewSecurityEvidence("cyclonedx", wrapped.subarray(7));

  assert.equal(report.sha256, hash(bytes));
  assert.equal(report.bytes, bytes.length);
  await assert.rejects(reviewSecurityEvidence("cyclonedx", new ArrayBuffer(0)), { code: "empty_file" });
  await assert.rejects(reviewSecurityEvidence("cyclonedx", new Uint8Array(MAX_SECURITY_EVIDENCE_BYTES + 1)), { code: "file_too_large" });
});

test("records file rejection codes, read coverage and hashes without raw error text", async () => {
  const malformed = Buffer.from("{ broken JSON }");
  const partial = Buffer.from("{ incomplete read");
  const summary = await reviewSecurityInputs({
    sbom: async () => malformed,
    scan: async () => { throw new SecurityEvidenceError("file_changed", partial); },
  });

  assert.equal(summary.status, "review_required");
  assert.deepEqual(summary.reasons, ["rejected_sbom", "rejected_scan"]);
  assert.deepEqual(summary.artifacts, { sbom: null, scan: null });
  assert.deepEqual(summary.artifactStates, {
    sbom: { status: "rejected", errorCode: "invalid_json", bytes: malformed.length, complete: true, sha256: hash(malformed) },
    scan: { status: "rejected", errorCode: "file_changed", bytes: partial.length, complete: false, sha256: hash(partial) },
  });
  assert.doesNotMatch(serializeSecurityEvidence(summary), /broken JSON|incomplete read/);

  const empty = await reviewSecurityInputs({
    sbom: async () => new Uint8Array(),
    scan: async () => { throw new Error("synthetic private path"); },
  });
  assert.deepEqual(empty.artifactStates, {
    sbom: { status: "rejected", errorCode: "empty_file", bytes: 0, complete: true, sha256: hash(new Uint8Array()) },
    scan: { status: "rejected", errorCode: "read_failed" },
  });
  assert.doesNotMatch(serializeSecurityEvidence(empty), /synthetic private path/);
});

test("CLI JSON matches the browser's shared writer with a valid file and parse or read errors", async t => {
  const directory = await fixtureDirectory(t);
  const inventory = jsonBytes(sbom([component()]));
  const inventoryPath = join(directory, "inventory.json");
  const malformed = Buffer.from("{ invalid JSON }");
  const malformedPath = join(directory, "malformed.json");
  await Promise.all([writeFile(inventoryPath, inventory), writeFile(malformedPath, malformed)]);

  for (const [path, scanReader] of [
    [malformedPath, async () => malformed],
    [join(directory, "absent.json"), async () => { throw new Error("synthetic path"); }],
  ]) {
    const expected = await reviewSecurityInputs({ sbom: async () => inventory, scan: scanReader });
    const result = runCli("--sbom", inventoryPath, "--scan", path);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, serializeSecurityEvidence(expected));
    assert.equal(expected.artifacts.sbom.sha256, hash(inventory));
    assert.equal(expected.artifactStates.sbom.status, "reviewed");
  }

  const result = runCli("--sbom", inventoryPath);
  assert.equal(result.status, 0);
  assert.deepEqual(JSON.parse(result.stdout).artifactStates.scan, { status: "missing" });
});

test("CLI rejects special files promptly and still reviews a regular file", { skip: process.platform === "win32" }, async t => {
  const directory = await fixtureDirectory(t);
  const special = join(directory, "no-writer.fifo");
  const fifo = spawnSync("mkfifo", [special], { timeout: 4000 });
  assert.equal(fifo.error, undefined);
  assert.equal(fifo.status, 0);
  const inventory = jsonBytes(sbom([component()]));
  const inventoryPath = join(directory, "inventory.json");
  await writeFile(inventoryPath, inventory);

  const result = runCli("--scan", special, "--sbom", inventoryPath);
  assert.equal(result.status, 1);
  const summary = JSON.parse(result.stdout);
  assert.deepEqual(summary.artifactStates.scan, { status: "rejected", errorCode: "not_regular_file" });
  assert.equal(summary.artifacts.sbom.sha256, hash(inventory));
  assert.doesNotMatch(result.stdout, /no-writer\.fifo/);
});
