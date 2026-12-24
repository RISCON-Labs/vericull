# SPDX-License-Identifier: MIT OR Apache-2.0

import hashlib
from html import escape
from pathlib import Path

from build_security_package import package_release
from render_pages import find_pretendard_woff2, footer_block, head_block, nav_block, write_page, write_site_files
from site_policy import write_policy_pages


EN_PATH = "/security/"
KO_PATH = "/ko/security/"

COPY = {
    "en": {
        "title": "SIMUL Cybersecurity · Vericull",
        "heading": "SIMUL cybersecurity",
        "lead": "Review the evidence behind security decisions, from asset inventory and approvals to incident recovery.",
        "review_link": "Review supply-chain evidence",
        "coverage_link": "Security scope",
        "workbench": "Supply-chain evidence",
        "instructions": "Choose a CycloneDX inventory and a Trivy vulnerability report from the same build. The browser checks the report fields used below and computes the SHA-256 of each original file. Up to 8 MiB per file.",
        "sbom_label": "CycloneDX SBOM · JSON",
        "scan_label": "Trivy vulnerability report · JSON",
        "review_button": "Review files",
        "download_button": "Download review JSON",
        "form_status": "Choose one or both files to start.",
        "results": "Review summary",
        "result_status": "File hashes and review reasons appear here.",
        "result_scope": "The summary reports each file separately. Check build records to confirm both reports refer to the same artifact.",
        "scope": "SIMUL security scope",
        "framework": "NIST Cybersecurity Framework 2.0",
        "scope_lead": "Use the six functions of the {framework} to track controls, evidence, and gaps across SIMUL companies.",
        "reports": "Vulnerability reports",
        "policy_link": "Vulnerability disclosure policy",
        "policy_body": "How to report a vulnerability to RISCON Labs, and how we report to other projects.",
        "ledger_link": "Disclosure ledger",
        "ledger_body": "Every private report we have sent to another project, counted by outcome.",
        "integrations": "Open-source tools and review skill",
        "package": "Download the Vericull security package v{version}",
        "package_body": "Seal the case, source hashes, target digest, and policy result with an Ed25519 key you manage. Recheck the same originals with a trusted public key.",
        "skill": "Download the SIMUL security evidence review skill",
        "skill_body": "Reproduce the review from the original files and document the findings that need a decision.",
    },
    "ko": {
        "title": "SIMUL 사이버보안 · Vericull",
        "heading": "SIMUL 사이버보안",
        "lead": "자산 목록과 승인 기록부터 사고 대응과 복구까지, 보안 판정의 근거를 검토합니다.",
        "review_link": "공급망 근거 검토",
        "coverage_link": "보안 담당 범위",
        "workbench": "공급망 근거 검토",
        "instructions": "같은 빌드에서 생성한 CycloneDX 구성요소 목록과 Trivy 취약점 보고서를 선택하세요. 브라우저가 집계에 사용하는 필드를 확인하고 원본 파일마다 SHA-256 해시를 계산합니다. 파일 크기는 개당 최대 8 MiB입니다.",
        "sbom_label": "CycloneDX SBOM · JSON",
        "scan_label": "Trivy 취약점 보고서 · JSON",
        "review_button": "파일 검토",
        "download_button": "검토 JSON 내려받기",
        "form_status": "검토할 파일을 한 개 이상 선택하세요.",
        "results": "검토 요약",
        "result_status": "원본 해시와 검토 사유가 여기에 표시됩니다.",
        "result_scope": "각 파일은 따로 집계합니다. 두 보고서가 같은 산출물을 가리키는지는 빌드 기록에서 확인하세요.",
        "scope": "SIMUL 보안 담당 범위",
        "framework": "NIST 사이버보안 프레임워크 2.0",
        "scope_lead": "{framework}의 여섯 기능을 기준으로 SIMUL 회사 전반의 보안 통제, 근거, 보완 영역을 기록합니다.",
        "reports": "취약점 제보",
        "policy_link": "취약점 제보·공개 정책",
        "policy_body": "RISCON Labs에 취약점을 제보하는 방법과, 다른 프로젝트에 제보하는 절차입니다.",
        "ledger_link": "취약점 제보 현황",
        "ledger_body": "다른 프로젝트에 비공개로 보낸 제보를 모두 결과별로 집계합니다.",
        "integrations": "오픈소스와 검토 스킬",
        "package": "Vericull 보안 패키지 v{version} 내려받기",
        "package_body": "직접 관리하는 Ed25519 키로 사건 번호, 원본 해시, 산출물 해시, 규칙 판정을 봉인합니다. 신뢰하는 공개키로 같은 원본을 다시 검증하세요.",
        "skill": "SIMUL 보안 근거 검토 스킬 내려받기",
        "skill_body": "원본 파일로 검토를 재현하고 판정이 필요한 항목을 기록하는 절차입니다.",
    },
}

COVERAGE = {
    "en": (
        ("Govern", "Record policy owners and revisions, decision scope, and exceptions. The Audit Gate checks cited evidence and stated limits in submitted decisions.", (("Audit Gate", "/suite/#audit"),)),
        ("Identify", "Map asset owners, dependency versions, service criticality, and dataset and model lineage. For labeling, retain the source span, label rule and revision, sampling result, and held-out split.", (("Supply-chain evidence", "#evidence-audit"),)),
        ("Protect", "Review identity grants, workload permissions, and change approvals. The local SIMUL authority and obligation verifier checks submitted policy and authorization evidence. Vericull checks SARIF findings against submitted source and runs Corvel RTL checks against submitted design evidence.", (("SARIF CI gate", "/integrations/#int-github"), ("Corvel RTL checks", "/suite/#rtl-prove"))),
        ("Detect", "Track event-source coverage, dropped events, and detection rule results. Arena checks required approval markers in supplied traces. Shared telemetry and detection coverage need their own evidence.", (("Approval trace checks", "/suite/#arena"),)),
        ("Respond", "Record incident ownership, containment decisions, and evidence custody. Vericull NTSB preserves original logs and provides SHA-256 verification and analysis replay.", (("Vericull NTSB", "/ntsb/"),)),
        ("Recover", "Collect restore-test logs, recovered artifact hashes, and recovery time and data-loss measurements. The post-mortem tool groups supported incidents and hashes candidate rules for review.", (("Post-mortem review", "/suite/#memory-promote"),)),
    ),
    "ko": (
        ("거버넌스", "정책 책임자와 버전, 의사결정 범위, 예외를 기록합니다. 감사 게이트는 제출된 의사결정에서 인용 근거와 명시된 한도를 점검합니다.", (("감사 게이트", "/suite/#audit"),)),
        ("식별", "자산 소유자, 의존성 버전, 서비스 중요도, 데이터·모델 출처를 서로 연결합니다. 데이터 라벨에는 원시 구간, 라벨 규칙과 버전, 표본 검토 내역, 별도로 분리한 평가 분할을 기록합니다.", (("공급망 근거 검토", "#evidence-audit"),)),
        ("보호", "계정과 워크로드 권한, 변경 승인을 점검합니다. SIMUL 권한·의무 검증기는 제출된 정책과 권한 근거를 로컬에서 점검합니다. Vericull은 제출된 소스를 SARIF 결과와 대조하고, Corvel RTL 검사는 제출된 설계 근거를 검증합니다.", (("SARIF CI 게이트", "/integrations/#int-github"), ("Corvel RTL 검사", "/suite/#rtl-prove"))),
        ("탐지", "이벤트 수집 범위와 누락 구간, 탐지 규칙 실행 내역을 기록합니다. Arena는 제출된 로그에 필수 승인 표지가 있는지 검사합니다. 공동 수집과 탐지 범위에는 별도 검증 근거가 필요합니다.", (("승인 로그 검증", "/suite/#arena"),)),
        ("대응", "사고 책임자, 격리 승인, 증거 보관 이력을 기록합니다. Vericull NTSB는 로그 원본을 보존하고 SHA-256 해시를 확인하며 분석을 재현합니다.", (("Vericull NTSB", "/ntsb/"),)),
        ("복구", "복구 훈련 로그, 복구된 산출물의 해시, 측정한 복구 시간과 손실 범위를 보관합니다. 사후강평 도구는 근거가 있는 사고를 묶고, 검토할 후보 규칙의 해시를 계산합니다.", (("사후강평", "/suite/#memory-promote"),)),
    ),
}

TOOLS = {
    "en": (
        ("Syft", "https://oss.anchore.com/docs/guides/sbom/formats/", "Review its CycloneDX JSON output in the evidence workbench."),
        ("Trivy", "https://trivy.dev/docs/dev/guide/configuration/reporting/", "Review the vulnerability records in its JSON report. Misconfiguration, secret, and license records are counted for follow-up."),
        ("Open Policy Agent", "https://www.openpolicyagent.org/ecosystem/entry/conftest", "Integration candidate for comparing approved grants, policy revisions, and decision records."),
        ("Sigma", "https://sigmahq.io/sigma-specification/", "Integration candidate for versioning detection rules and testing them with approved event fixtures."),
        ("RISCON Aja", None, "Integration candidate for bringing review verdicts from frontier models into the same record, with the model version, input digest, and disposition."),
    ),
    "ko": (
        ("Syft", "https://oss.anchore.com/docs/guides/sbom/formats/", "생성한 CycloneDX JSON을 위 검토 패널에서 읽습니다."),
        ("Trivy", "https://trivy.dev/docs/dev/guide/configuration/reporting/", "JSON 보고서에 담긴 취약점 기록을 검토합니다. 설정 오류·비밀값·라이선스 기록은 후속 검토를 위해 건수를 셉니다."),
        ("Open Policy Agent", "https://www.openpolicyagent.org/ecosystem/entry/conftest", "승인된 권한, 정책 버전, 의사결정 기록을 대조할 연동 후보입니다."),
        ("Sigma", "https://sigmahq.io/sigma-specification/", "탐지 규칙의 버전을 관리하고 승인된 이벤트 픽스처로 점검할 연동 후보입니다."),
        ("RISCON Aja", None, "프론티어 모델 교차 검토의 버전, 입력 해시, 최종 처분을 동일한 기록에 통합하기 위한 연동 후보입니다."),
    ),
}


def external_link(url, label):
    return f'<a href="{escape(url)}" target="_blank" rel="noopener noreferrer">{escape(label)}</a>'


def package_sha256(package_name):
    """The SHA-256 printed on the page: read from the published .sha256 file and checked against the archive."""
    downloads = Path(__file__).resolve().parent.parent / "public" / "downloads"
    recorded, _, filename = (downloads / f"{package_name}.sha256").read_text(encoding="utf-8").strip().partition("  ")
    actual = hashlib.sha256((downloads / f"{package_name}.tar.gz").read_bytes()).hexdigest()
    if filename != f"{package_name}.tar.gz" or recorded != actual:
        raise ValueError(f"{package_name}.sha256 does not match the archive")
    return actual


def render_security(lang, pretendard_href):
    package_version, package_name = package_release()
    package_hash = package_sha256(package_name)
    t = COPY[lang]
    prefix = "/ko" if lang == "ko" else ""
    counterpart = EN_PATH if lang == "ko" else KO_PATH
    head = head_block(lang, t["title"], t["lead"], EN_PATH, KO_PATH, pretendard_href)
    head = head.removesuffix("</head>") + '  <link rel="stylesheet" href="/styles/security.css">\n</head>'
    coverage_rows = []
    for name, description, links in COVERAGE[lang]:
        anchors = "".join(
            f'<a href="{escape(prefix + href if href.startswith("/") else href)}">{escape(label)}</a>'
            for label, href in links
        )
        coverage_rows.append(f"""          <li class="security-coverage-row">
            <h3>{escape(name)}</h3>
            <div><p>{escape(description)}</p><div class="security-inline-links">{anchors}</div></div>
          </li>""")
    tool_rows = "\n".join(
        f"          <div><dt>{external_link(url, name) if url else escape(name)}</dt><dd>{escape(body)}</dd></div>"
        for name, url, body in TOOLS[lang]
    )
    framework = external_link("https://csrc.nist.gov/pubs/cswp/29/the-nist-cybersecurity-framework-csf-20/final", t["framework"])
    scope_lead = escape(t["scope_lead"]).format(framework=framework)

    return f"""{head}
{nav_block(lang, "security", counterpart)}
  <main id="main-content">
    <section class="subpage-hero security-hero" aria-labelledby="security-title">
      <div class="wrap">
        <h1 class="subpage-title" id="security-title">{t["heading"]}</h1>
        <p class="serif-lead">{t["lead"]}</p>
        <div class="cta-row">
          <a class="btn btn-primary" href="#evidence-audit">{t["review_link"]}</a>
          <a class="btn btn-secondary" href="#security-scope">{t["coverage_link"]}</a>
        </div>
      </div>
    </section>
    <section class="security-section" id="evidence-audit" aria-labelledby="evidence-heading">
      <div class="wrap">
        <div class="security-workbench">
          <header class="security-workbench-heading">
            <h2 class="heading-lg" id="evidence-heading">{t["workbench"]}</h2>
            <p id="security-file-instructions">{t["instructions"]}</p>
          </header>
          <div class="security-workbench-grid">
            <form class="security-inputs" id="security-evidence-form">
              <div class="security-field">
                <label for="security-sbom-file">{t["sbom_label"]}</label>
                <input id="security-sbom-file" type="file" accept=".json,application/json" aria-describedby="security-file-instructions">
              </div>
              <div class="security-field">
                <label for="security-scan-file">{t["scan_label"]}</label>
                <input id="security-scan-file" type="file" accept=".json,application/json" aria-describedby="security-file-instructions">
              </div>
              <div class="security-actions">
                <button class="btn btn-primary" id="security-review-button" type="submit" disabled>{t["review_button"]}</button>
                <button class="btn btn-secondary" id="security-download-button" type="button" hidden>{t["download_button"]}</button>
              </div>
              <p class="security-status" id="security-form-status" role="status">{t["form_status"]}</p>
            </form>
            <div class="security-results">
              <h3>{t["results"]}</h3>
              <p id="security-review-status" role="status">{t["result_status"]}</p>
              <p class="security-status" id="security-result-scope" hidden>{t["result_scope"]}</p>
              <ul id="security-reasons" hidden></ul>
              <div class="security-artifact" id="security-sbom-output" hidden>
                <h4>CycloneDX SBOM</h4>
                <p class="security-status" id="security-sbom-status" hidden></p>
                <dl id="security-sbom-result" hidden></dl>
              </div>
              <div class="security-artifact" id="security-scan-output" hidden>
                <h4>Trivy JSON</h4>
                <p class="security-status" id="security-scan-status" hidden></p>
                <dl id="security-scan-result" hidden></dl>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
    <section class="security-section" id="security-scope" aria-labelledby="security-scope-heading">
      <div class="wrap">
        <h2 class="heading-lg" id="security-scope-heading">{t["scope"]}</h2>
        <p class="security-section-lead">{scope_lead}</p>
        <ul class="security-coverage">
{chr(10).join(coverage_rows)}
        </ul>
      </div>
    </section>
    <section class="security-section" id="vulnerability-reports" aria-labelledby="security-reports-heading">
      <div class="wrap">
        <h2 class="heading-lg" id="security-reports-heading">{t["reports"]}</h2>
        <dl class="security-tools">
          <div><dt><a href="{prefix}/security/disclosure/">{t["policy_link"]}</a></dt><dd>{t["policy_body"]}</dd></div>
          <div><dt><a href="{prefix}/security/ledger/">{t["ledger_link"]}</a></dt><dd>{t["ledger_body"]}</dd></div>
        </dl>
      </div>
    </section>
    <section class="security-section security-integrations" aria-labelledby="security-integrations-heading">
      <div class="wrap">
        <h2 class="heading-lg" id="security-integrations-heading">{t["integrations"]}</h2>
        <dl class="security-tools">
          <div><dt><a href="/downloads/{package_name}.tar.gz" download>{t["package"].format(version=package_version)}</a> · <a href="/downloads/{package_name}.sha256">SHA-256</a></dt><dd>{t["package_body"]}<br>SHA-256 <code class="package-sha256">{package_hash}</code></dd></div>
{tool_rows}
          <div><dt><a href="/skills/simul-security-evidence/SKILL.md" download>{t["skill"]}</a></dt><dd>{t["skill_body"]}</dd></div>
        </dl>
      </div>
    </section>
  </main>
{footer_block(lang, EN_PATH, KO_PATH)}
  <script type="module" src="/scripts/security.js"></script>
</body>
</html>
"""


if __name__ == "__main__":
    font_href = find_pretendard_woff2()
    write_page("security/index.html", render_security("en", font_href))
    write_page("ko/security/index.html", render_security("ko", font_href))
    write_policy_pages(font_href)
    # The security pages are the last ones built, so the sitemap and llms.txt are written again here.
    write_site_files()
