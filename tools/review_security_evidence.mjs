#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0

import { constants } from "node:fs";
import { open, stat } from "node:fs/promises";
import { MAX_SECURITY_EVIDENCE_BYTES, SecurityEvidenceError, reviewSecurityInputs, serializeSecurityEvidence } from "../public/scripts/security-evidence.js";

const inputs = new Map([["--sbom", "sbom"], ["--scan", "scan"]]);
const readFlags = constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOCTTY;
const ENFORCE = "--enforce";
const POLICY_NOT_MET_EXIT = 2;
// P3-N12: exit status is documented here and in --help. Without --enforce, exit 0 means only that
// the review completed; it is not a policy decision.
const usage = `Usage: node tools/review_security_evidence.mjs [--sbom file.json] [--scan file.json] [${ENFORCE}]
       node tools/review_security_evidence.mjs --help

Writes a JSON review of the given CycloneDX SBOM and Trivy scan to stdout.

Exit status:
  0  the review completed. Without ${ENFORCE} this includes status "review_required" (for example
     high or critical findings, or a missing artifact): read the JSON "status" and "reasons".
  1  usage error, an artifact was rejected (unreadable, too large, malformed), or the review failed.
  2  only with ${ENFORCE}: the review completed but status is not "evidence_recorded" (any
     review_required reason, including high/critical findings and a missing --sbom or --scan).

This command reviews evidence; it does not verify a signed decision. For a fail-closed CI step use
the signed security case gate, which checks the signature, replays the evidence and requires PASS:
  node tools/security_case.mjs gate --envelope case.json --trusted-public-key signer.pub.pem \\
    --sbom sbom.cdx.json --scan trivy.json --expected-case-id CASE \\
    --expected-organization ORG --expected-subject-sha256 HASH
`;

// <review-pure name="reviewExitCode">
// Exit status for a completed review summary (P3-N12). Rejected artifacts always give 1. With
// enforce, anything but "evidence_recorded" gives 2 (review_required, high/critical findings,
// a missing artifact).
function reviewExitCode(summary, enforce) {
  const states = summary && typeof summary === "object" && summary.artifactStates ? Object.values(summary.artifactStates) : [];
  if (states.some(state => state && state.status === "rejected")) return 1;
  if (!enforce) return 0;
  return summary && summary.status === "evidence_recorded" ? 0 : 2;
}
// </review-pure>

async function readArtifact(path) {
  if (!(await stat(path)).isFile()) throw new SecurityEvidenceError("not_regular_file");
  const file = await open(path, readFlags);
  let bytes;
  let offset = 0;
  try {
    try {
      const before = await file.stat();
      if (!before.isFile()) throw new SecurityEvidenceError("not_regular_file");
      if (before.size > MAX_SECURITY_EVIDENCE_BYTES) throw new SecurityEvidenceError("file_too_large");

      bytes = Buffer.alloc(before.size + 1);
      while (offset < bytes.length) {
        const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
        if (!bytesRead) break;
        offset += bytesRead;
      }
      const readBytes = bytes.subarray(0, offset);
      const after = await file.stat();
      if (offset !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) {
        throw new SecurityEvidenceError("file_changed", readBytes);
      }
      return readBytes;
    } finally {
      await file.close();
    }
  } catch (error) {
    if (error instanceof SecurityEvidenceError) throw error;
    throw new SecurityEvidenceError("read_failed", offset ? bytes.subarray(0, offset) : undefined);
  }
}

async function main(argv) {
  if (argv.length === 1 && argv[0] === "--help") {
    process.stdout.write(usage);
    return 0;
  }
  const enforce = argv.filter(arg => arg === ENFORCE).length;
  const args = argv.filter(arg => arg !== ENFORCE);
  if (enforce > 1 || args.length === 0 || args.length % 2 || args.includes("--help")) {
    console.error(usage.trimEnd());
    return 1;
  }
  const readers = {};
  for (let i = 0; i < args.length; i += 2) {
    const field = inputs.get(args[i]);
    if (!field || Object.hasOwn(readers, field)) {
      console.error("Use --sbom and --scan at most once each.");
      return 1;
    }
    const path = args[i + 1];
    readers[field] = () => readArtifact(path);
  }
  const summary = await reviewSecurityInputs(readers);
  process.stdout.write(serializeSecurityEvidence(summary));
  const code = reviewExitCode(summary, enforce === 1);
  if (code === POLICY_NOT_MET_EXIT) {
    console.error(`Policy not met (${ENFORCE}): status ${summary.status}; reasons: ${summary.reasons.join(", ")}`);
  }
  return code;
}

process.exitCode = await main(process.argv.slice(2)).catch(() => {
  console.error("Unable to complete the security evidence review.");
  return 1;
});
