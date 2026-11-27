// SPDX-License-Identifier: MIT OR Apache-2.0

import { parseJsonStrict, sha256Hex } from "./verifier-core.js";

export const MAX_SECURITY_EVIDENCE_BYTES = 8 * 1024 * 1024;

const CYCLONEDX_VERSIONS = new Set(["1.4", "1.5", "1.6", "1.7"]);
const TRIVY_PACKAGE_CLASSES = new Set(["os-pkgs", "lang-pkgs"]);
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"];
const ERROR_CODES = new Set([
  "empty_file", "file_too_large", "invalid_json", "invalid_format", "unsupported_kind",
  "unsupported_cyclonedx", "unsupported_trivy", "not_regular_file", "file_changed", "read_failed", "review_failed",
]);
const decoder = new TextDecoder("utf-8", { fatal: true });

export class SecurityEvidenceError extends Error {
  constructor(code, partialBytes) {
    super(code);
    this.code = code;
    if (partialBytes !== undefined) this.partialBytes = partialBytes;
  }
}

const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);
const hasText = value => typeof value === "string" && value.trim().length > 0;

function optionalRows(record, field) {
  if (!Object.hasOwn(record, field)) return [];
  if (!Array.isArray(record[field])) throw new SecurityEvidenceError("invalid_format");
  return record[field];
}

function reviewCycloneDx(document) {
  if (document.bomFormat !== "CycloneDX" || !CYCLONEDX_VERSIONS.has(document.specVersion)) {
    throw new SecurityEvidenceError("unsupported_cyclonedx");
  }

  const lists = [optionalRows(document, "components")];
  let components = 0;
  let componentsWithoutVersion = 0;
  let componentsWithoutPurl = 0;
  while (lists.length) {
    for (const component of lists.pop()) {
      if (!isRecord(component) || !hasText(component.name) || !hasText(component.type)) {
        throw new SecurityEvidenceError("invalid_format");
      }
      components += 1;
      if (!hasText(component.version)) componentsWithoutVersion += 1;
      if (typeof component.purl !== "string" || !/^pkg:[a-z][a-z0-9.+-]*\/\S+$/.test(component.purl)) {
        componentsWithoutPurl += 1;
      }
      if (Object.hasOwn(component, "components")) lists.push(optionalRows(component, "components"));
    }
  }

  const reasons = [];
  if (!components) reasons.push("empty_component_inventory");
  if (componentsWithoutVersion) reasons.push("components_without_version");
  if (componentsWithoutPurl) reasons.push("components_without_purl");
  return {
    formatVersion: document.specVersion,
    components,
    componentsWithoutVersion,
    componentsWithoutPurl,
    reasons,
  };
}

function reviewTrivy(document) {
  if (document.SchemaVersion !== 2) throw new SecurityEvidenceError("unsupported_trivy");

  const targets = optionalRows(document, "Results");
  const severityCounts = Object.fromEntries(SEVERITIES.map(severity => [severity, 0]));
  let targetsWithVulnerabilityRows = 0;
  let packageTargets = 0;
  let packageTargetsWithoutVulnerabilityRows = 0;
  let vulnerabilityRecords = 0;
  let findingsWithoutIdentity = 0;
  let otherRecords = 0;
  for (const target of targets) {
    if (!isRecord(target) || !hasText(target.Target)) throw new SecurityEvidenceError("invalid_format");

    const findings = optionalRows(target, "Vulnerabilities");
    const hasVulnerabilityRows = Object.hasOwn(target, "Vulnerabilities");
    if (hasVulnerabilityRows) targetsWithVulnerabilityRows += 1;
    if (TRIVY_PACKAGE_CLASSES.has(target.Class)) {
      packageTargets += 1;
      if (!hasVulnerabilityRows) packageTargetsWithoutVulnerabilityRows += 1;
    }
    vulnerabilityRecords += findings.length;
    otherRecords += optionalRows(target, "Misconfigurations").length
      + optionalRows(target, "Secrets").length
      + optionalRows(target, "Licenses").length;

    for (const finding of findings) {
      if (!isRecord(finding)) throw new SecurityEvidenceError("invalid_format");
      if (!hasText(finding.VulnerabilityID) || !hasText(finding.PkgName)) findingsWithoutIdentity += 1;
      const severity = hasText(finding.Severity) ? finding.Severity.trim().toUpperCase() : "UNKNOWN";
      severityCounts[Object.hasOwn(severityCounts, severity) ? severity : "UNKNOWN"] += 1;
    }
  }

  const reasons = [];
  if (!hasText(document.ArtifactName)) reasons.push("missing_scan_artifact");
  if (!packageTargets || packageTargetsWithoutVulnerabilityRows) {
    reasons.push("missing_vulnerability_rows");
  }
  if (severityCounts.CRITICAL || severityCounts.HIGH) reasons.push("high_or_critical_findings");
  if (severityCounts.UNKNOWN) reasons.push("unknown_severity");
  if (findingsWithoutIdentity) reasons.push("findings_without_identity");
  if (otherRecords) reasons.push("other_trivy_results");

  return {
    formatVersion: document.SchemaVersion,
    targets: targets.length,
    targetsWithVulnerabilityRows,
    vulnerabilityRecords,
    severityCounts,
    findingsWithoutIdentity,
    otherRecords,
    reasons,
  };
}

function byteView(bytes) {
  const view = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
  return view instanceof Uint8Array ? view : null;
}

// N9: the one first parse of an original evidence file. It is strict: duplicate object names,
// lone surrogates, non-finite numbers and invalid UTF-8 are refused, so a report that carries two
// finding lists can never collapse to the last one. Callers that also need the document (the
// case sealer signs a policy over it) reuse this object instead of parsing the bytes again.
export function parseSecurityEvidenceBytes(bytes) {
  const view = byteView(bytes);
  if (!view?.byteLength) throw new SecurityEvidenceError("empty_file");
  if (view.byteLength > MAX_SECURITY_EVIDENCE_BYTES) throw new SecurityEvidenceError("file_too_large");
  let document;
  try {
    document = parseJsonStrict(decoder.decode(view));
  } catch {
    throw new SecurityEvidenceError("invalid_json");
  }
  if (!isRecord(document)) throw new SecurityEvidenceError("invalid_format");
  return document;
}

// R5-9: one bytes-only review. The document that is summarized is always the one parsed from
// the very bytes that are hashed; a separately supplied parsed document is refused, so a review
// can never carry the hash of one file and the counts of another. `reviewSecurityEvidenceBytes`
// also hands back that parsed document for callers that need it.
export async function reviewSecurityEvidence(kind, bytes, ...rest) {
  if (rest.length > 0 && rest.some((v) => v !== undefined)) {
    throw new SecurityEvidenceError("parsed_document_not_accepted");
  }
  return (await reviewSecurityEvidenceBytes(kind, bytes)).review;
}

export async function reviewSecurityEvidenceBytes(kind, bytes) {
  const view = byteView(bytes);
  if (!view?.byteLength) throw new SecurityEvidenceError("empty_file");
  if (view.byteLength > MAX_SECURITY_EVIDENCE_BYTES) throw new SecurityEvidenceError("file_too_large");

  const document = parseSecurityEvidenceBytes(view);
  if (!isRecord(document)) throw new SecurityEvidenceError("invalid_format");

  let review;
  if (kind === "cyclonedx") review = reviewCycloneDx(document);
  else if (kind === "trivy") review = reviewTrivy(document);
  else throw new SecurityEvidenceError("unsupported_kind");

  return { review: { kind, bytes: view.byteLength, sha256: await sha256Hex(view), ...review }, document };
}

export function summarizeSecurityEvidence({ sbom = null, scan = null }, artifactStates) {
  const artifacts = { sbom, scan };
  const reasons = Object.entries(artifacts).flatMap(([name, report]) => {
    const state = artifactStates?.[name]?.status === "rejected" ? "rejected" : "missing";
    return report?.reasons ?? [`${state}_${name}`];
  });
  return {
    schema: "vericull-simul-security-evidence/v1",
    scope: "per_artifact",
    status: reasons.length ? "review_required" : "evidence_recorded",
    reasons,
    artifacts,
    ...(artifactStates && { artifactStates }),
  };
}

async function fingerprintReadBytes(bytes, complete) {
  const view = byteView(bytes);
  if (!view) return {};

  // Allow one extra byte from a bounded reader's file-growth check.
  const captured = view.subarray(0, MAX_SECURITY_EVIDENCE_BYTES + 1);
  const evidence = { bytes: captured.byteLength, complete: complete && captured.byteLength === view.byteLength };
  try {
    return { ...evidence, sha256: await sha256Hex(captured) };
  } catch {
    return evidence;
  }
}

async function reviewInput(kind, read) {
  if (!read) return { status: "missing" };

  let bytes;
  let complete = false;
  try {
    bytes = await read();
    complete = true;
    const report = await reviewSecurityEvidence(kind, bytes);
    return { status: "reviewed", bytes: report.bytes, complete, sha256: report.sha256, report };
  } catch (error) {
    const known = error instanceof SecurityEvidenceError;
    const errorCode = known && ERROR_CODES.has(error.code) ? error.code : complete ? "review_failed" : "read_failed";
    const captured = complete ? bytes : known ? error.partialBytes : undefined;
    return { status: "rejected", errorCode, ...await fingerprintReadBytes(captured, complete) };
  }
}

export async function reviewSecurityInputs({ sbom, scan }) {
  const [{ report: sbomReport, ...sbomState }, { report: scanReport, ...scanState }] = await Promise.all([
    reviewInput("cyclonedx", sbom),
    reviewInput("trivy", scan),
  ]);
  return summarizeSecurityEvidence({ sbom: sbomReport, scan: scanReport }, { sbom: sbomState, scan: scanState });
}

export function serializeSecurityEvidence(summary) {
  return `${JSON.stringify(summary, null, 2)}\n`;
}
