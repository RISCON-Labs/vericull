#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0

import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { constants } from "node:fs";
import { link, mkdtemp, open, rmdir, stat, unlink } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import {
  MAX_SECURITY_EVIDENCE_BYTES,
  SecurityEvidenceError,
  parseSecurityEvidenceBytes,
  reviewSecurityEvidence,
  summarizeSecurityEvidence,
} from "../public/scripts/security-evidence.js";
import { canonicalJsonValue, parseJsonStrict } from "../public/scripts/verifier-core.js";

const DOMAIN = "VERICULL-SECURITY-CASE-V1\n";
const SCHEMA = "vericull-security-case/v1";
const RULES_VERSION = "supply-chain/v1";
const MAX_ENVELOPE_BYTES = 32 * 1024;
const MAX_KEY_BYTES = 8 * 1024;
const PACKAGE_CLASSES = new Set(["os-pkgs", "lang-pkgs"]);
const decoder = new TextDecoder("utf-8", { fatal: true });
const digestPattern = /^[a-f\d]{64}$/i;
const purlPattern = /^pkg:[a-z][a-z\d.+-]*\/\S+$/;
const expectedContextFlags = ["--expected-case-id", "--expected-organization", "--expected-subject-sha256"];
const REQUIRE_POLICY_PASS = "--require-policy-pass";
// Exit status of a verified envelope whose signed policy decision is not PASS while a pass was
// required (verify --require-policy-pass, or gate). Verification failures keep exit status 1.
const POLICY_NOT_PASSED_EXIT = 2;
const readFlags = constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOCTTY;
const usage = `Usage:
  node tools/security_case.mjs seal --case-id CASE --organization ORG --subject-sha256 HASH --rules-version ${RULES_VERSION} --sbom FILE --scan FILE --private-key PEM --output FILE
  node tools/security_case.mjs verify --envelope FILE --trusted-public-key PEM --sbom FILE --scan FILE [--expected-case-id CASE --expected-organization ORG --expected-subject-sha256 HASH]
  node tools/security_case.mjs verify --envelope FILE --trusted-public-key PEM --sbom FILE --scan FILE --expected-case-id CASE --expected-organization ORG --expected-subject-sha256 HASH ${REQUIRE_POLICY_PASS}
  node tools/security_case.mjs gate --envelope FILE --trusted-public-key PEM --sbom FILE --scan FILE --expected-case-id CASE --expected-organization ORG --expected-subject-sha256 HASH

Seal accepts an unencrypted Ed25519 PKCS#8 private PEM. Verify accepts a separately trusted Ed25519 SPKI public PEM and the two original JSON files.
Usage help: node tools/security_case.mjs help (or --help alone) exits 0. A command given with --help or with missing arguments is a usage error and exits 1.
Supply all three expected values from the case record to verify the signed case identity. Verify exit 0 confirms the signature, evidence replay, and any requested case identity check; without ${REQUIRE_POLICY_PASS} it does not depend on the policy result, so read policy.decision for the result of the supply-chain rule.
For a fail-closed CI step use gate (or verify ${REQUIRE_POLICY_PASS}): exit 0 only when the signature, evidence replay and case identity are verified AND policy.decision is PASS. A verified envelope whose decision is FAIL or UNVERIFIABLE exits ${POLICY_NOT_PASSED_EXIT} (the verified result is still written to stdout, the reason to stderr); any verification failure exits 1. Gate and verify ${REQUIRE_POLICY_PASS} both require all three expected case values.
`;

class CaseError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const normalizedDigest = value => typeof value === "string" && digestPattern.test(value) ? value.toLowerCase() : null;

function parseArguments(command, args) {
  const common = ["--sbom", "--scan"];
  const verifying = command === "verify" || command === "gate";
  const required = command === "seal"
    ? [...common, "--case-id", "--organization", "--subject-sha256", "--rules-version", "--private-key", "--output"]
    : [...common, "--envelope", "--trusted-public-key", ...(command === "gate" ? expectedContextFlags : [])];
  const optional = command === "verify" ? expectedContextFlags : [];
  const allowed = new Set([...required, ...optional]);
  const values = new Map();
  for (let i = 0; i < args.length; i += 2) {
    const [option, value] = [args[i], args[i + 1]];
    // A switch without a value: only verify takes it (gate always requires a policy PASS).
    if (option === REQUIRE_POLICY_PASS && command === "verify" && !values.has(option)) {
      values.set(option, true);
      i -= 1;
      continue;
    }
    if (!allowed.has(option) || values.has(option) || !value || value.startsWith("--")) {
      throw new CaseError("invalid_arguments", usage.trim());
    }
    values.set(option, value);
  }
  const contextCount = optional.filter(option => values.has(option)).length;
  if (required.some(option => !values.has(option)) || (contextCount > 0 && contextCount < optional.length)) {
    throw new CaseError("invalid_arguments", usage.trim());
  }
  // R3-4: policy-pass enforcement is the fail-closed CI alias of gate, so it verifies the signed
  // case identity too: all three expected values are required, exactly as for gate.
  if (command === "verify" && values.has(REQUIRE_POLICY_PASS) && contextCount !== optional.length) {
    throw new CaseError("invalid_arguments", usage.trim());
  }
  if (command === "gate") values.set(REQUIRE_POLICY_PASS, true);
  if (!verifying && values.has(REQUIRE_POLICY_PASS)) throw new CaseError("invalid_arguments", usage.trim());
  return values;
}

// <review-pure name="isInformationalHelp">
// The only invocations that print usage and exit 0: `help`, `--help` or `-h`, each alone.
function isInformationalHelp(args) {
  return args.length === 1 && (args[0] === "help" || args[0] === "--help" || args[0] === "-h");
}
// </review-pure>

// <review-pure name="policyGateOutcome">
// Whether a verified result passes a required policy gate. Only the exact signed decision "PASS"
// passes; FAIL, UNVERIFIABLE and anything else (missing, malformed) do not.
function policyGateOutcome(result) {
  const decision = result && result.policy && typeof result.policy === "object" ? result.policy.decision : undefined;
  return decision === "PASS"
    ? { passed: true, decision }
    : { passed: false, decision: typeof decision === "string" ? decision : null };
}
// </review-pure>

function caseContext(id, organization, subjectSha256, rulesVersion) {
  if (typeof id !== "string" || !/^[a-z\d][a-z\d._:-]{0,79}$/i.test(id)) {
    throw new CaseError("invalid_case_id", "Use a case ID of up to 80 ASCII letters, digits, or ._:- beginning with a letter or digit.");
  }
  if (typeof organization !== "string" || !organization || organization.trim() !== organization
    || Buffer.byteLength(organization) > 160 || /[\p{Cc}\p{Cf}\p{Cs}]/u.test(organization)) {
    throw new CaseError("invalid_organization", "Use an organization name of up to 160 UTF-8 bytes without control characters or surrounding spaces.");
  }
  const digest = normalizedDigest(subjectSha256);
  if (!digest) throw new CaseError("invalid_subject_digest", "Use a 64-character hexadecimal subject SHA-256.");
  if (rulesVersion !== RULES_VERSION) throw new CaseError("unsupported_rules", `Use rules version ${RULES_VERSION}.`);
  return { id, organization, subjectSha256: digest };
}

async function readBoundedFile(path, limit, label) {
  try {
    if (!(await stat(path)).isFile()) throw new CaseError("invalid_file_type", `${label} must be a regular file.`);
    const file = await open(path, readFlags);
    try {
      const before = await file.stat();
      if (!before.isFile()) throw new CaseError("invalid_file_type", `${label} must be a regular file.`);
      if (!before.size || before.size > limit) throw new CaseError("invalid_file_size", `${label} must contain between 1 and ${limit} bytes.`);

      const bytes = Buffer.alloc(before.size + 1);
      let offset = 0;
      while (offset < bytes.length) {
        const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
        if (!bytesRead) break;
        offset += bytesRead;
      }
      const after = await file.stat();
      if (offset !== before.size || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ctimeMs !== before.ctimeMs) {
        throw new CaseError("file_changed", `${label} changed while being read.`);
      }
      return bytes.subarray(0, offset);
    } finally {
      await file.close();
    }
  } catch (error) {
    if (error instanceof CaseError) throw error;
    throw new CaseError("file_read_failed", `${label} could not be read.`);
  }
}

async function readKey(path, kind) {
  const privateKey = kind === "private";
  const bytes = await readBoundedFile(path, MAX_KEY_BYTES, privateKey ? "Private key" : "Trusted public key");
  const boundary = privateKey ? "PRIVATE KEY" : "PUBLIC KEY";
  const pattern = new RegExp(`^-----BEGIN ${boundary}-----\\r?\\n(?:[A-Za-z\\d+/=]+\\r?\\n)+-----END ${boundary}-----(?:\\r?\\n)?$`);
  try {
    if (!pattern.test(decoder.decode(bytes))) throw new Error();
    const key = privateKey ? createPrivateKey(bytes) : createPublicKey(bytes);
    if (key.type !== kind || key.asymmetricKeyType !== "ed25519") throw new Error();
    return key;
  } catch {
    throw new CaseError("invalid_key", privateKey
      ? "Provide an unencrypted Ed25519 PKCS#8 private PEM."
      : "Provide a trusted Ed25519 SPKI public PEM.");
  } finally {
    bytes.fill(0);
  }
}

function publicKeyFingerprint(key) {
  return sha256(key.export({ format: "der", type: "spki" }));
}

function digestDeclaration(rows, parse) {
  if (rows === undefined) return { status: "missing" };
  if (!Array.isArray(rows)) return { status: "malformed" };
  const digests = new Set();
  for (const row of rows) {
    const digest = parse(row);
    if (digest === null) return { status: "malformed" };
    if (digest !== undefined) digests.add(digest);
  }
  if (digests.size === 0) return { status: "missing" };
  if (digests.size > 1) return { status: "conflicting" };
  return { status: "present", sha256: digests.values().next().value };
}

function subjectProof(sbom, scan, expected) {
  const inventory = digestDeclaration(sbom.metadata?.component?.hashes, hash => {
    if (!isRecord(hash) || typeof hash.alg !== "string") return null;
    return hash.alg === "SHA-256" ? normalizedDigest(hash.content) : undefined;
  });
  const report = digestDeclaration(scan.Metadata?.RepoDigests, ref => {
    if (typeof ref !== "string") return null;
    return normalizedDigest(/^[^@\s]+@sha256:([a-fA-F\d]{64})$/.exec(ref)?.[1]);
  });
  const confirmed = inventory.sha256 === expected && report.sha256 === expected;
  return { status: confirmed ? "CONFIRMED" : "UNVERIFIABLE", inventory, report };
}

function packageIdentity(purl, version) {
  if (typeof purl !== "string" || !purlPattern.test(purl) || typeof version !== "string" || !version.trim()) return null;
  return canonicalJsonValue([purl, version]);
}

function packageCoverage(sbom, scan) {
  const inventory = new Set();
  const reported = new Set();
  const lists = [sbom.components ?? []];
  while (lists.length) {
    for (const component of lists.pop()) {
      const key = packageIdentity(component.purl, component.version);
      if (key) inventory.add(key);
      if (component.components) lists.push(component.components);
    }
  }

  let incompleteTargets = 0;
  let packagesWithoutIdentity = 0;
  let findingsWithoutPackageEvidence = 0;
  for (const target of scan.Results ?? []) {
    if (!PACKAGE_CLASSES.has(target.Class) || !Array.isArray(target.Packages) || !Array.isArray(target.Vulnerabilities)) {
      incompleteTargets += 1;
      continue;
    }
    const targetPackages = new Map();
    for (const pkg of target.Packages) {
      const key = packageIdentity(pkg?.Identifier?.PURL, pkg?.Version);
      if (!key || typeof pkg.Name !== "string" || !pkg.Name.trim()) {
        packagesWithoutIdentity += 1;
        continue;
      }
      reported.add(key);
      if (!targetPackages.has(key)) targetPackages.set(key, new Set());
      targetPackages.get(key).add(pkg.Name);
    }
    for (const finding of target.Vulnerabilities) {
      const key = packageIdentity(finding.PkgIdentifier?.PURL, finding.InstalledVersion);
      if (!targetPackages.get(key)?.has(finding.PkgName)) findingsWithoutPackageEvidence += 1;
    }
  }

  return {
    inventoryPackageIdentities: inventory.size,
    scanPackageIdentities: reported.size,
    inventoryOnly: [...inventory].filter(key => !reported.has(key)).length,
    scanOnly: [...reported].filter(key => !inventory.has(key)).length,
    incompleteTargets,
    packagesWithoutIdentity,
    findingsWithoutPackageEvidence,
  };
}

function evaluatePolicy(sbom, scan, evidence, expected) {
  const subject = subjectProof(sbom, scan, expected);
  const coverage = packageCoverage(sbom, scan);
  const confirmed = subject.status === "CONFIRMED";
  const { HIGH, CRITICAL } = evidence.artifacts.scan.severityCounts;
  const inventoryScope = sbom.metadata?.component?.type === "container" && !Object.hasOwn(sbom.metadata.component, "components");
  const reasons = [
    ...evidence.reasons,
    !confirmed && "subject_digest_unverified",
    (!inventoryScope || scan.ArtifactType !== "container_image") && "unsupported_subject_scope",
    coverage.incompleteTargets > 0 && "incomplete_package_scan_targets",
    (!coverage.inventoryPackageIdentities || !coverage.scanPackageIdentities) && "missing_package_inventory",
    (coverage.inventoryOnly > 0 || coverage.scanOnly > 0) && "package_inventory_mismatch",
    coverage.packagesWithoutIdentity > 0 && "scan_packages_without_identity",
    coverage.findingsWithoutPackageEvidence > 0 && "findings_without_package_evidence",
  ].filter(Boolean);
  let decision = "UNVERIFIABLE";
  if (confirmed && (HIGH || CRITICAL)) decision = "FAIL";
  else if (confirmed && !reasons.length) decision = "PASS";
  return { decision, scope: "submitted_oci_package_findings", subject, coverage, reasons };
}

async function loadEvidence(options) {
  const [sbomBytes, scanBytes] = await Promise.all([
    readBoundedFile(options.get("--sbom"), MAX_SECURITY_EVIDENCE_BYTES, "CycloneDX SBOM"),
    readBoundedFile(options.get("--scan"), MAX_SECURITY_EVIDENCE_BYTES, "Trivy report"),
  ]);
  try {
    // N9: each original is strict-parsed exactly once (duplicate names are refused), and that
    // one parsed object feeds both the evidence review and the signed policy decision.
    const sbomDoc = parseSecurityEvidenceBytes(sbomBytes);
    const scanDoc = parseSecurityEvidenceBytes(scanBytes);
    const [sbom, scan] = await Promise.all([
      // R5-9: the review API takes bytes only and parses them itself (strictly), so the hash and
      // the summary always describe the same file.
      reviewSecurityEvidence("cyclonedx", sbomBytes),
      reviewSecurityEvidence("trivy", scanBytes),
    ]);
    return {
      evidence: summarizeSecurityEvidence({ sbom, scan }),
      sbom: sbomDoc,
      scan: scanDoc,
    };
  } catch (error) {
    if (error instanceof SecurityEvidenceError) throw new CaseError("invalid_evidence", `An evidence file was rejected (${error.code}).`);
    throw new CaseError("invalid_evidence", "The evidence files could not be evaluated.");
  }
}

function buildPayload(context, signerPublicKeySha256, { sbom, scan, evidence }) {
  return {
    schema: SCHEMA,
    case: context,
    rulesVersion: RULES_VERSION,
    signerPublicKeySha256,
    evidence,
    policy: evaluatePolicy(sbom, scan, evidence, context.subjectSha256),
  };
}

const signingBytes = payload => Buffer.from(DOMAIN + canonicalJsonValue(payload), "utf8");

async function writeNewEnvelope(path, envelope) {
  const output = resolve(path);
  let directory;
  let temporary;
  try {
    directory = await mkdtemp(join(dirname(output), ".vericull-security-case-"));
    temporary = join(directory, "envelope.json");
    const file = await open(temporary, "wx", 0o600);
    try {
      await file.writeFile(`${canonicalJsonValue(envelope)}\n`, "utf8");
      await file.sync();
    } finally {
      await file.close();
    }
    await link(temporary, output);
  } catch (error) {
    if (error.code === "EEXIST") throw new CaseError("output_exists", "Choose a new envelope output path.");
    throw new CaseError("output_write_failed", "The envelope could not be written as a new file.");
  } finally {
    if (temporary) await unlink(temporary).catch(() => {});
    if (directory) await rmdir(directory).catch(() => {});
  }
}

async function readEnvelope(path) {
  const bytes = await readBoundedFile(path, MAX_ENVELOPE_BYTES, "Envelope");
  try {
    const envelope = parseJsonStrict(decoder.decode(bytes)); // N9: strict at the first parse
    const { payload, signature } = envelope;
    if (!isRecord(envelope) || Object.keys(envelope).length !== 2 || !isRecord(payload)
      || payload.schema !== SCHEMA || !isRecord(payload.case) || !isRecord(signature)
      || Object.keys(signature).length !== 2 || signature.algorithm !== "Ed25519"
      || typeof signature.value !== "string" || !/^[A-Za-z\d_-]{86}$/.test(signature.value)) throw new Error();
    const value = Buffer.from(signature.value, "base64url");
    if (value.toString("base64url") !== signature.value
      || !bytes.equals(Buffer.from(`${canonicalJsonValue(envelope)}\n`))) throw new Error();
    return { payload, signature: value };
  } catch {
    throw new CaseError("invalid_envelope", "Provide the canonical Ed25519 envelope produced by seal.");
  }
}

async function sealCase(options) {
  const context = caseContext(options.get("--case-id"), options.get("--organization"), options.get("--subject-sha256"), options.get("--rules-version"));
  const inputs = await loadEvidence(options);
  const privateKey = await readKey(options.get("--private-key"), "private");
  const payload = buildPayload(context, publicKeyFingerprint(createPublicKey(privateKey)), inputs);
  const signature = { algorithm: "Ed25519", value: sign(null, signingBytes(payload), privateKey).toString("base64url") };
  await writeNewEnvelope(options.get("--output"), { payload, signature });
  return { ...payload, verification: { signature: "CREATED", evidence: "SEALED" } };
}

async function verifyCase(options) {
  const { payload, signature } = await readEnvelope(options.get("--envelope"));
  const key = await readKey(options.get("--trusted-public-key"), "public");
  const fingerprint = publicKeyFingerprint(key);
  if (fingerprint !== payload.signerPublicKeySha256) {
    throw new CaseError("trusted_key_mismatch", "The trusted public key fingerprint differs from the recorded signer fingerprint.");
  }
  if (!verify(null, signingBytes(payload), key, signature)) throw new CaseError("invalid_signature", "The Ed25519 signature could not be verified.");
  const context = caseContext(payload.case.id, payload.case.organization, payload.case.subjectSha256, payload.rulesVersion);
  const verification = { signature: "VERIFIED", evidence: "REPRODUCED" };
  // R3-4: a required policy gate never passes without the case identity check.
  if (options.has(REQUIRE_POLICY_PASS) && !expectedContextFlags.every(flag => options.has(flag))) {
    throw new CaseError("invalid_arguments", usage.trim());
  }
  if (options.has("--expected-case-id")) {
    const expected = caseContext(
      options.get("--expected-case-id"),
      options.get("--expected-organization"),
      options.get("--expected-subject-sha256"),
      RULES_VERSION,
    );
    if (expected.id !== context.id || expected.organization !== context.organization || expected.subjectSha256 !== context.subjectSha256) {
      throw new CaseError("case_context_mismatch", "The expected case ID, organization, or subject SHA-256 differs from the signed case.");
    }
    verification.context = "MATCHED";
  }
  const inputs = await loadEvidence(options);
  for (const kind of ["sbom", "scan"]) {
    if (payload.evidence?.artifacts?.[kind]?.sha256 !== inputs.evidence.artifacts[kind].sha256) {
      throw new CaseError("source_hash_mismatch", "An original file differs from the signed SHA-256.");
    }
  }
  const reproduced = buildPayload(context, fingerprint, inputs);
  if (canonicalJsonValue(payload) !== canonicalJsonValue(reproduced)) {
    throw new CaseError("evidence_replay_mismatch", "The signed evidence summary or policy decision differs from the local replay.");
  }
  return { ...reproduced, verification };
}

async function main(args) {
  const [command, ...flags] = args;
  // V3-10: help succeeds only as a distinct informational invocation (`help`, or `--help` / `-h`
  // with no command). Once a command is named, a help switch is a usage error with a nonzero exit,
  // so a CI step that passes only `gate --help` can never look like a verified PASS.
  if (isInformationalHelp(args)) {
    process.stdout.write(usage);
    return;
  }
  if (flags.some(flag => flag === "--help" || flag === "-h")) throw new CaseError("invalid_arguments", usage.trim());
  if (command !== "seal" && command !== "verify" && command !== "gate") throw new CaseError("invalid_arguments", usage.trim());
  const options = parseArguments(command, flags);
  const result = await (command === "seal" ? sealCase(options) : verifyCase(options));
  if (!options.has(REQUIRE_POLICY_PASS)) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return;
  }
  // Fail closed: the envelope is authentic and replays, but the gate also needs a signed PASS.
  const gate = policyGateOutcome(result);
  result.verification.policyGate = gate.passed ? "PASSED" : "NOT_PASSED";
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  if (!gate.passed) {
    const error = { code: "policy_not_passed", message: `The verified policy decision is ${gate.decision ?? "missing"}, not PASS.`, decision: gate.decision };
    process.stderr.write(`${JSON.stringify({ error })}\n`);
    process.exitCode = POLICY_NOT_PASSED_EXIT;
  }
}

main(process.argv.slice(2)).catch(error => {
  const result = error instanceof CaseError
    ? { code: error.code, message: error.message }
    : { code: "case_operation_failed", message: "The security case operation failed." };
  process.stderr.write(`${JSON.stringify({ error: result })}\n`);
  process.exitCode = 1;
});
