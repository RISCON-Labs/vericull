// SPDX-License-Identifier: MIT OR Apache-2.0

import { MAX_SECURITY_EVIDENCE_BYTES, SecurityEvidenceError, reviewSecurityInputs, serializeSecurityEvidence } from "./security-evidence.js";

const COPY = {
  en: {
    choose: "Choose one or both files to start.",
    ready: "Review the selected files.",
    reading: "Checking report fields and computing SHA-256…",
    done: "Review complete. The JSON download contains the summary and source hashes.",
    partial: "Check the file errors in the summary.",
    initial: "File hashes and review reasons appear here.",
    review_required: "Review required",
    evidence_recorded: "Evidence summary ready",
    sha256: "Source SHA-256",
    bytes: "Source bytes",
    partialSha256: "SHA-256 of bytes read",
    partialBytes: "Bytes read before failure",
    fileStatus: { missing: "File missing", rejected: "File rejected", reviewed: "File reviewed" },
    version: "Report format version",
    components: "Component records",
    componentsWithoutVersion: "Components without a version",
    componentsWithoutPurl: "Components without a PURL",
    targets: "Reported targets",
    targetsWithVulnerabilityRows: "Targets with vulnerability rows",
    vulnerabilityRecords: "Reported vulnerability records",
    severityCounts: "Reported severity counts",
    otherRecords: "Other records for follow-up",
    errors: {
      empty_file: "Choose a file with JSON content.",
      file_too_large: "Choose a file no larger than 8 MiB.",
      invalid_json: "Choose a valid UTF-8 JSON file.",
      invalid_format: "Check the structure of the report fields used by this review.",
      unsupported_cyclonedx: "Choose CycloneDX JSON with specVersion 1.4, 1.5, 1.6 or 1.7.",
      unsupported_trivy: "Choose a Trivy JSON report with SchemaVersion 2.",
      unsupported_kind: "Choose one of the supported report types.",
      not_regular_file: "Choose a regular file.",
      file_changed: "The file changed while it was being read. Select it again and retry.",
      read_failed: "The file could not be read. Select it again and retry.",
      review_failed: "The file could not be reviewed. Select it again and retry.",
    },
    reasons: {
      missing_sbom: "Provide a readable CycloneDX inventory for the build.",
      missing_scan: "Provide a readable Trivy vulnerability report for the build.",
      rejected_sbom: "Check the CycloneDX file error in this summary.",
      rejected_scan: "Check the Trivy file error in this summary.",
      empty_component_inventory: "The CycloneDX report contains no component records.",
      components_without_version: "Some CycloneDX components lack a version.",
      components_without_purl: "Some CycloneDX components lack a package URL (PURL).",
      missing_scan_artifact: "The Trivy report lacks an artifact name.",
      missing_vulnerability_rows: "Include at least one OS or language package target and an explicit vulnerability array for each package target.",
      high_or_critical_findings: "The Trivy report contains HIGH or CRITICAL findings.",
      unknown_severity: "Some Trivy findings have unknown severity.",
      findings_without_identity: "Some Trivy findings lack a finding ID or package name.",
      other_trivy_results: "Review the report’s misconfiguration, secret, or license records separately.",
    },
  },
  ko: {
    choose: "검토할 파일을 한 개 이상 선택하세요.",
    ready: "선택한 파일을 검토하세요.",
    reading: "보고서 항목을 확인하고 SHA-256을 계산하고 있습니다.",
    done: "검토를 마쳤습니다. 요약과 원본 해시를 JSON으로 내려받을 수 있습니다.",
    partial: "요약에서 파일별 오류를 확인하세요.",
    initial: "원본 해시와 검토 사유가 여기에 표시됩니다.",
    review_required: "검토 필요",
    evidence_recorded: "근거 요약 준비 완료",
    sha256: "원본 SHA-256",
    bytes: "원본 바이트 수",
    partialSha256: "읽은 바이트의 SHA-256",
    partialBytes: "오류 전 읽은 바이트 수",
    fileStatus: { missing: "파일 미제출", rejected: "파일 처리 실패", reviewed: "파일 검토 완료" },
    version: "보고서 형식 버전",
    components: "구성요소 기록 수",
    componentsWithoutVersion: "버전이 없는 구성요소",
    componentsWithoutPurl: "패키지 URL이 없는 구성요소",
    targets: "보고된 대상 수",
    targetsWithVulnerabilityRows: "취약점 기록 항목이 있는 대상",
    vulnerabilityRecords: "보고된 취약점 기록 수",
    severityCounts: "심각도별 기록 수",
    otherRecords: "후속 검토가 필요한 기타 기록",
    errors: {
      empty_file: "JSON 내용이 있는 파일을 선택하세요.",
      file_too_large: "8 MiB 이하의 파일을 선택하세요.",
      invalid_json: "올바른 UTF-8 JSON 파일을 선택하세요.",
      invalid_format: "검토에 사용하는 보고서 항목의 구조를 확인하세요.",
      unsupported_cyclonedx: "specVersion이 1.4, 1.5, 1.6 또는 1.7인 CycloneDX JSON을 선택하세요.",
      unsupported_trivy: "SchemaVersion이 2인 Trivy JSON 보고서를 선택하세요.",
      unsupported_kind: "지원하는 보고서 형식을 선택하세요.",
      not_regular_file: "일반 파일을 선택하세요.",
      file_changed: "읽는 도중 파일이 바뀌었습니다. 다시 선택하고 검토하세요.",
      read_failed: "파일을 읽지 못했습니다. 다시 선택하고 검토하세요.",
      review_failed: "파일을 검토하지 못했습니다. 다시 선택하고 검토하세요.",
    },
    reasons: {
      missing_sbom: "이 빌드의 읽을 수 있는 CycloneDX 구성요소 목록이 필요합니다.",
      missing_scan: "이 빌드의 읽을 수 있는 Trivy 취약점 보고서가 필요합니다.",
      rejected_sbom: "요약에서 CycloneDX 파일 오류를 확인하세요.",
      rejected_scan: "요약에서 Trivy 파일 오류를 확인하세요.",
      empty_component_inventory: "CycloneDX 보고서에 구성요소 기록이 없습니다.",
      components_without_version: "CycloneDX 구성요소 일부에 버전이 없습니다.",
      components_without_purl: "CycloneDX 구성요소 일부에 패키지 URL(PURL)이 없습니다.",
      missing_scan_artifact: "Trivy 보고서에 검사 대상 이름이 없습니다.",
      missing_vulnerability_rows: "운영체제나 언어의 패키지 대상이 한 개 이상 필요합니다. 각 패키지 대상에 취약점 배열을 명시하세요.",
      high_or_critical_findings: "Trivy 보고서에 HIGH 또는 CRITICAL 결과가 있습니다.",
      unknown_severity: "Trivy 결과 일부의 심각도를 확인할 수 없습니다.",
      findings_without_identity: "Trivy 결과 일부에 발견 항목 ID 또는 패키지 이름이 없습니다.",
      other_trivy_results: "보고서의 설정 오류·비밀값·라이선스 기록은 별도로 검토하세요.",
    },
  },
};

const lang = document.documentElement.lang === "ko" ? "ko" : "en";
const t = COPY[lang];
const numbers = new Intl.NumberFormat(lang);
const el = name => document.getElementById(`security-${name}`);

const form = el("evidence-form");
const sbomFile = el("sbom-file");
const scanFile = el("scan-file");
const reviewButton = el("review-button");
const downloadButton = el("download-button");
const formStatus = el("form-status");
const reviewStatus = el("review-status");
const resultScope = el("result-scope");
const reasons = el("reasons");

let selection = 0;
let summary = null;

function browserReader(file) {
  if (!file) return undefined;
  return async () => {
    if (file.size > MAX_SECURITY_EVIDENCE_BYTES) throw new SecurityEvidenceError("file_too_large");
    return file.arrayBuffer();
  };
}

function showReport(name, state = null, report = null) {
  el(`${name}-output`).hidden = !state;
  const status = el(`${name}-status`);
  const code = state?.errorCode;
  status.textContent = code
    ? `${t.fileStatus.rejected} (${code}). ${t.errors[code] ?? t.errors.review_failed}`
    : t.fileStatus[state?.status] ?? "";
  status.hidden = !state;

  const details = el(`${name}-result`);
  details.replaceChildren();
  const rows = [];
  if (report) {
    const fields = report.kind === "cyclonedx"
      ? ["components", "componentsWithoutVersion", "componentsWithoutPurl"]
      : ["targets", "targetsWithVulnerabilityRows", "vulnerabilityRecords", "otherRecords"];
    rows.push([t.version, String(report.formatVersion)], ...fields.map(key => [t[key], numbers.format(report[key])]));
  }
  if (report?.severityCounts) {
    rows.push([t.severityCounts, Object.entries(report.severityCounts)
      .map(([name, count]) => `${name} ${numbers.format(count)}`).join(" · ")]);
  }
  if (state?.bytes !== undefined) rows.push([state.complete ? t.bytes : t.partialBytes, numbers.format(state.bytes)]);
  const digestLabel = state?.complete ? t.sha256 : t.partialSha256;
  if (state?.sha256) rows.push([digestLabel, state.sha256]);
  details.hidden = !rows.length;
  for (const [label, value] of rows) {
    const key = document.createElement("dt");
    const entry = document.createElement("dd");
    key.textContent = label;
    if (label === digestLabel) {
      const digest = document.createElement("code");
      digest.textContent = value;
      entry.append(digest);
    } else {
      entry.textContent = value;
    }
    details.append(key, entry);
  }
}

function resetReview() {
  selection += 1;
  summary = null;
  form.removeAttribute("aria-busy");
  reviewButton.disabled = !sbomFile.files.length && !scanFile.files.length;
  formStatus.textContent = reviewButton.disabled ? t.choose : t.ready;
  reviewStatus.textContent = t.initial;
  resultScope.hidden = true;
  reasons.replaceChildren();
  reasons.hidden = true;
  downloadButton.hidden = true;
  showReport("sbom");
  showReport("scan");
}

form.addEventListener("change", resetReview);
form.addEventListener("submit", async event => {
  event.preventDefault();
  if (reviewButton.disabled) return;

  const current = selection;
  form.setAttribute("aria-busy", "true");
  reviewButton.disabled = true;
  formStatus.textContent = t.reading;
  const reviewed = await reviewSecurityInputs({ sbom: browserReader(sbomFile.files[0]), scan: browserReader(scanFile.files[0]) });
  if (current !== selection) return;

  summary = reviewed;
  for (const name of ["sbom", "scan"]) showReport(name, summary.artifactStates[name], summary.artifacts[name]);
  reasons.replaceChildren(...summary.reasons.map(reason => {
    const row = document.createElement("li");
    row.textContent = t.reasons[reason] ?? reason;
    return row;
  }));
  reasons.hidden = !summary.reasons.length;
  reviewStatus.textContent = t[summary.status];
  resultScope.hidden = false;
  downloadButton.hidden = false;
  const rejected = Object.values(summary.artifactStates).some(state => state.status === "rejected");
  formStatus.textContent = rejected ? t.partial : t.done;
  form.removeAttribute("aria-busy");
  reviewButton.disabled = false;
});

downloadButton.addEventListener("click", () => {
  if (!summary || downloadButton.hidden) return;
  const blob = new Blob([serializeSecurityEvidence(summary)], { type: "application/json" });
  const href = URL.createObjectURL(blob);
  const download = document.createElement("a");
  download.href = href;
  download.download = "vericull-security-evidence.json";
  document.body.append(download);
  download.click();
  download.remove();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
});

resetReview();
