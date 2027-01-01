# SPDX-License-Identifier: MIT OR Apache-2.0
"""Bilingual company profile using the existing document-page shell and styles."""
from __future__ import annotations

import html

# Set by render_pages.py from SUITE_SERVICE_LABELS / SUITE_SERVICE_SUMMARIES so /about/ names the five
# services exactly as the suite, the home page and the navigation do.
SERVICE_LABELS: dict = {}
SERVICE_SUMMARIES: dict = {}


def render_about(lang: str, head: str, nav: str, footer: str) -> str:
    """Render the profile; head opens the document and nav opens its body."""
    head = head.replace("</head>", '  <link rel="stylesheet" href="/styles/about-motion.css">\n</head>')
    is_ko = lang == "ko"
    p = "/ko" if is_ko else ""

    def L(en: str, ko: str) -> str:
        return ko if is_ko else en

    services = [
        (
            SERVICE_LABELS["audit"][lang],
            L("Checks source anchors and specified amount limits in submitted decision records.",
              "제출된 의사결정 기록에서 소스 인용 위치와 명시된 금액 한도를 검사합니다."),
        ),
        (
            SERVICE_LABELS["arena"][lang],
            SERVICE_SUMMARIES["arena"][lang],
        ),
        (
            SERVICE_LABELS["rtl-prove"][lang],
            L("Checks active Verilog/SystemVerilog source spans, selected structural hazards, and whether reported regression counts meet the quorum.",
              "Verilog/SystemVerilog의 활성 소스 구간과 지정된 구조적 위험을 검사하고, 보고된 회귀시험 횟수가 정족 기준을 충족하는지 평가합니다."),
        ),
        (
            SERVICE_LABELS["route-budget"][lang],
            L("Scores candidates and estimates panel review costs from supplied token budgets and model rates.",
              "후보에 점수를 매기고, 입력한 토큰 예산과 모델 단가로 패널 검토 비용을 추정합니다."),
        ),
        (
            SERVICE_LABELS["memory-promote"][lang],
            L("Groups supported incidents, excludes holdouts from promotion, and hashes the resulting rules.",
              "근거가 있는 사고 기록을 묶고, 별도로 남겨 둔 평가 자료는 승격에서 제외하며, 생성된 규칙의 해시를 계산합니다."),
        ),
    ]
    service_items = "\n".join(
        f"              <li><strong>{html.escape(name)}.</strong> {html.escape(what)}</li>"
        for name, what in services
    )

    return f"""{head}
{nav}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="about-title">
      <div class="wrap">
        <h1 class="subpage-title" id="about-title">{L("About Vericull", "Vericull 소개")}</h1>
        <p class="serif-lead">{L("Vericull is the cybersecurity product and research group of RISCON Co., Ltd. (operating as RISCON Labs). We build evidence-verification software, conduct authorized internal adversarial testing on RISCON-owned systems, and participate in coordinated vulnerability disclosure.", "Vericull은 주식회사 리스콘(연구명 RISCON Labs)의 사이버보안 제품·연구 조직입니다. 보안 근거 검증 소프트웨어를 개발하고, 리스콘 보유 시스템을 대상으로 권한 내 내부 적대 보안 검증과 조율된 취약점 공개를 수행합니다.")}</p>
        <div class="about-company">
          <p>{L("RISCON Co., Ltd. conducts research under the name RISCON Labs.", "주식회사 리스콘은 RISCON Labs라는 이름으로 연구합니다.")}</p>
          <ul>
            <li>{L("Busan, Republic of Korea", "대한민국 부산")}</li>
            <li>{L("Business registration no.", "사업자등록번호")} 578-88-03643</li>
            <li><a href="https://www.risconlabs.com{p}/company#registration" target="_blank" rel="noopener noreferrer">{L("Company registration and CEO", "대표이사 및 법인 정보")}</a></li>
          </ul>
        </div>
      </div>
    </section>

    <section class="docs-band" aria-label="{L("Company profile", "회사 소개")}">
      <div class="wrap docs-layout">
        <nav class="docs-toc about-toc" aria-label="{L("On this page", "이 페이지의 내용")}">
          <div class="about-toc-track">
          <a href="#sec-purpose">{L("What we build", "우리가 만드는 것")}</a>
          <a href="#sec-scope">{L("Implemented scope", "구현 범위")}</a>
          <a href="#sec-sota">{L("Verified SOTA benchmarks", "검증된 SOTA급 성과")}</a>
          <a href="#disclosures">{L("Published disclosures", "공개 취약점 제보")}</a>
          <a href="#sec-evidence">{L("Evidence and limits", "근거와 한계")}</a>
          <a href="#sec-sources">{L("Read the sources", "원문 보기")}</a>
          </div>
        </nav>

        <div class="docs-main">
          <article class="docs-section" id="sec-purpose" aria-labelledby="h-purpose">
            <h2 class="heading-lg" id="h-purpose">{L("What we build", "우리가 만드는 것")}</h2>
            <p class="serif-prose">{L("Vericull connects a security claim to the material used to judge it. The engine checks cited source locations and byte patterns, applies specified rules, calculates results from reported reproduction counts, and connects the decision to an Ed25519 signed receipt.", "Vericull은 보안 주장과 그 주장을 판정하는 데 쓴 자료를 연결합니다. 엔진은 인용된 소스 위치와 바이트 패턴을 검사하고 지정된 규칙을 적용한 뒤, 보고된 재현 횟수로 결과를 계산해 판정을 Ed25519 서명 영수증에 연결합니다.")}</p>
            <p class="serif-prose">{L("Our design starts from one person auditing the judgments of many AI systems. The goal is to keep inputs, decisions, and verification evidence traceable, so the reviewer can follow the basis of a result and rerun a counterexample from the recorded material.", "설계는 한 사람이 여러 AI 시스템의 판단을 감사하는 환경에서 출발합니다. 입력·판정·검증 근거를 추적할 수 있게 유지하는 것이 목표입니다. 그래야 감사자가 결과가 나온 근거를 따라가며 기록된 자료로 반례를 다시 실행할 수 있습니다.")}</p>
            <p class="serif-prose">{L("We develop C11/C++17, Python, and JavaScript engines alongside browser, CLI, and API products. The engines share claim, model, and verdict specifications; regression checks compare results for identical inputs and preserve counterexamples for rechecking.", "C11/C++17·Python·JavaScript 엔진을 브라우저·CLI·API 제품과 함께 개발합니다. 엔진들은 클레임·모델·판정 규격을 공유합니다. 회귀시험에서는 동일한 입력에 대한 결과를 서로 대조하고, 반례는 다시 확인할 수 있도록 보존합니다.")}</p>
          </article>

          <article class="docs-section" id="sec-scope" aria-labelledby="h-scope">
            <h2 class="heading-lg" id="h-scope">{L("Implemented scope", "구현 범위")}</h2>
            <p class="serif-prose">{L("The core classifies source bytes by lexical state, checks positive and absence claims, calculates features, applies verdict rules, and processes signed receipts. Five Suite services expose further checks through the browser, CLI, and API.", "핵심 엔진은 소스 바이트를 어휘 상태에 따라 분류하고 존재 클레임과 부재 클레임을 검사합니다. 또한 특징을 계산하고 판정 규칙을 적용하며 서명 영수증을 처리합니다. 다섯 가지 Suite 서비스는 브라우저·CLI·API에서 추가 검사를 제공합니다.")}</p>
            <ul class="dom-list">
{service_items}
            </ul>
            <p class="serif-prose">{L("These services evaluate submitted records, markers, source structures, and counts. The Arena does not conduct attacks against external ASI systems, and the RTL service does not perform general RTL formal verification.", "이 서비스들은 제출된 기록·표지·소스 구조·횟수를 평가합니다. 아레나는 외부 ASI 시스템을 공격하지 않으며, RTL 서비스는 일반적인 RTL 형식 검증을 수행하지 않습니다.")}</p>
            <p class="serif-prose">{L("Separate from the automated Suite verifiers above, the Vericull Adversarial Security function runs isolated internal red-team and exploit-reproduction harnesses against RISCON-owned software (including the Sillok Chrome MV3 wallet and internal web and API services) under written internal Rules of Engagement, and reproduces open-source dependency vulnerabilities strictly in local isolated environments for coordinated disclosure.", "위 자동 검증 Suite와 별도로, Vericull 적대 보안 기능은 서면 내부 점검 규칙(Rules of Engagement)에 따라 격리된 로컬 환경에서 리스콘 보유 소프트웨어(Sillok Chrome MV3 지갑 및 내부 웹·API 서비스 포함)에 대한 내부 적대 검증·재현 하네스를 실행하며, 사용하는 오픈소스 의존성 취약점은 로컬 격리 환경에서만 재현해 조율 공개를 진행합니다.")}</p>
          </article>

          <article class="docs-section" id="sec-sota" aria-labelledby="h-sota">
            <h2 class="heading-lg" id="h-sota">{L("Verified SOTA benchmarks", "검증된 SOTA급 성과")}</h2>
            <p class="serif-prose">{L("Across Vericull-developed security, cryptography, formal verification, and high-throughput kernel lines, six systems have passed pre-locked, one-shot blind holdout SOTA checks run by a non-author model family:", "Vericull이 개발한 보안·암호·형식 검증·고성능 커널 계열에서 6개 시스템이 사전 봉인 뒤 비제작 계열 모델의 단판 블라인드 SOTA 채점을 통과했습니다.")}</p>
            <ul class="dom-list">
              <li><strong>DomainRE v0.7.0.</strong> {L("Stripped AArch64 ELF function boundary recovery. v0.6.0 scored exact bound F1 0.9941 with .eh_frame and 0.9955 without on 112 unseen binaries, ahead of 5 open tools (Ghidra 12.2, FunProbe, angr 10.0.8, rizin 0.9.1, objdump). It was behind the .eh_frame table read as it stands (0.9988); v0.7.0 fixes that.", "스트립 AArch64 ELF 함수 경계 복원. v0.6.0은 미개봉 바이너리 112개에서 정확 경계 F1 0.9941(.eh_frame 있음)·0.9955(없음)로 공개 도구 5종(Ghidra 12.2·FunProbe·angr 10.0.8·rizin 0.9.1·objdump)보다 높았습니다. 다만 .eh_frame 표를 그대로 옮긴 결과(0.9988)보다는 낮았고, v0.7.0에서 이를 고쳤습니다.")}</li>
              <li><strong>PQC Inventory v0.6.0.</strong> {L("Post-quantum migration CBOM detection: Det F1 0.9319 and HN FPR 0.0000 (0/65) on a fresh 24-project holdout, winning 14/14 bootstrap comparisons against 7 open-source tools.", "신규 24개 프로젝트 홀드아웃에서 Det F1 0.9319·HN 오탐률 0.0000(0/65)을 기록해 공개 OSS 도구 7종 대비 14/14 전승했습니다.")}</li>
              <li><strong>{L("N2 Machine-Verified Formal Prover (Dafny).", "N2 기계 검증 형식 증명기 (Dafny).")}</strong> {L("Deterministic, LLM-free prover verifying 167/236 (70.76%) unseen DafnyBench tasks against 36.02%–37.29% baselines with 0 soundness violations.", "무-LLM 결정론 증명기로 DafnyBench 미개봉 236과제 중 167건(70.76%)을 통과해 비교 대상(36.02%~37.29%)을 크게 상회했으며 건전성 위반 0건을 유지했습니다.")}</li>
              <li><strong>{L("Sillok PQC &amp; Beyond-PQC Vault.", "Sillok 양자내성·탈양자내성 금고.")}</strong> {L("Pure-EVM ML-DSA-44 verification averaging 834,112 gas (-30.08% vs ZKNox, -31.98% vs Fireblocks), 40/40 blind holdout, Go WASM v2 8/8 win (3.21x–9.11x), Lean 4.36.0 0 sorry, plus Tier-2 hash-only SLH-DSA and Shamir GF(256) custody.", "Pure-EVM ML-DSA-44 834,112 gas(중위값 835,198 gas, ZKNox 대비 -30.08%, Fireblocks 대비 -31.98%), 블라인드 40/40, Go WASM v2 8/8 전승(3.21~9.11배), Lean 4.36.0 sorry 0건과 2계층 해시 기반 SLH-DSA·Shamir GF(256) 금고를 구현했습니다.")}</li>
              <li><strong>{L("Core 21 Rev 3 &amp; Core 22 AAD v3 (WSTiger).", "Core 21 Rev 3 · Core 22 AAD v3 (WSTiger).")}</strong> {L("Vericull-built C++20 kernels: Core 21 beat 4 public bit-packing codecs across M2 Max and Zen 4 (1.347x–3.840x lower bound), and Core 22 won 72/72 (1.08x–9.23x, 0-ULP) against 5 open C++ AD libraries.", "Vericull 개발 C++20 커널로, Core 21은 M2 Max·Zen 4 전 조합에서 공개 엔진 4종을 상회(95% 하한 1.347~3.840배)했고 Core 22는 공개 C++ AD 5종 대비 72/72 전승(1.08~9.23배, 0-ULP)했습니다.")}</li>
            </ul>
            <p class="serif-prose">{L("All SOTA verdicts follow RISCON's internal pre-locked evaluation standard; external third-party evaluation is the next stage. Full metrics, scope limits, prior misses, and public Sillok hashes are listed on ", "모든 SOTA 판정은 RISCON 자체 선봉인 평가 기준이며 외부 제3자 평가는 다음 단계입니다. 세부 수치, 범위 한계, 선행 미달 기록, 공개 실록 해시는 ")}<a href="{p}/cases/#vericull-sota-record">{L("Cases · SOTA &amp; CVE record", "사례 · SOTA 및 CVE 기록")}</a>{L(".", "에서 확인할 수 있습니다.")}</p>
          </article>

          <article class="docs-section" id="disclosures" aria-labelledby="h-disclosures">
            <h2 class="heading-lg" id="h-disclosures">{L("Published disclosures", "공개 취약점 제보")}</h2>
            <p class="serif-prose">{L("Coordinated vulnerability disclosures publicly credited to RISCON Labs (RISCON-Labs) after upstream fixes shipped:", "업스트림 패치 배포 후 RISCON Labs(RISCON-Labs) 발견자 표기로 공개된 조율 취약점 제보 이력입니다.")}</p>
            <ul class="dom-list">
              <li><strong><a href="https://www.cve.org/CVERecord?id=CVE-2026-151186" target="_blank" rel="noopener noreferrer">CVE-2026-151186</a> (VulnCheck CNA, 2026-12-14).</strong> {L("Store confinement bypass in doobidoo/mcp-memory-service (&gt;= 12.4.0, &lt; 12.11.0), coordinated via ", "doobidoo/mcp-memory-service(12.4.0 이상 12.11.0 미만) 저장소 격리 우회 결함. ")}<a href="https://github.com/doobidoo/mcp-memory-service/security/advisories/GHSA-989p-hfjf-q97q" target="_blank" rel="noopener noreferrer">GHSA-989p-hfjf-q97q</a>{L(" and patched in ", " 권고로 조율되었으며 ")}<a href="https://github.com/doobidoo/mcp-memory-service/releases/tag/v12.11.0" target="_blank" rel="noopener noreferrer">v12.11.0</a>{L(". Credited to RISCON Labs (RISCON-Labs).", "에서 패치되었습니다. 발견자는 RISCON Labs(RISCON-Labs)로 공식 기록되었습니다.")}</li>
            </ul>
            <p class="serif-prose">{L("Full advisory verification links and coordinated-disclosure records are maintained on ", "세부 권고문 대조 링크와 조율 공개 기록은 ")}<a href="{p}/cases/#cve-advisories">{L("Cases · Public vulnerability disclosures", "사례 · 공개 취약점 제보")}</a>{L(".", "에서 확인할 수 있습니다.")}</p>
          </article>

          <article class="docs-section" id="sec-evidence" aria-labelledby="h-evidence">
            <h2 class="heading-lg" id="h-evidence">{L("Evidence and limits", "근거와 한계")}</h2>
            <p class="serif-prose">{L("The VCSF-36 model has 36 features and 64 trees. The model file records 95% out-of-fold accuracy from fixture-grouped five-fold cross-validation on 480 synthetic records from 48 fixture families.", "VCSF-36 모델은 특징 36개와 트리 64개로 이루어져 있습니다. 48개 픽스처 계열에서 생성한 합성 레코드 480건을 픽스처 계열 단위로 묶어 5-폴드 교차검증한 결과, 모델 파일에는 out-of-fold 정확도 95%가 기록돼 있습니다.")}</p>
            <p class="serif-prose">{L("The simple rule", "단순 규칙")} <code>has_static_invariant == 1 or repro_passes == 1</code>{L(" also classifies 456 of those 480 records correctly (95%), matching the model's reported overall accuracy. These figures are regression evidence for generated data and rules, not field detection accuracy; they do not establish an added detection benefit from the trained model.", "을 적용해도 이 가운데 456/480(95%)을 올바르게 분류하며, 이는 모델에 기록된 전체 정확도와 같습니다. 이 수치는 생성 자료와 규칙을 회귀검사한 근거이지 현장 탐지 정확도가 아닙니다. 학습 모델을 쓰면 탐지 성능이 추가로 높아진다는 점을 입증하지 않습니다.")}</p>
            <p class="serif-prose"><code>VERIFIED</code>{L(" means the cited locations and submitter-reported evidence for that input satisfy the specified rules. Reproduction counts and sanitizer or witness text come from the submitter; the status does not mean Vericull executed the attack itself.", "는 해당 입력의 인용 위치와 제출자가 보고한 증거가 지정된 규칙을 충족한다는 의미입니다. 재현 횟수와 새니타이저·witness 문자열은 제출자가 제공한 값이며, 이 상태가 Vericull이 공격을 직접 실행했음을 의미하지는 않습니다.")}</p>
            <p class="serif-prose">{L("An Ed25519 receipt lets a reader authenticate its canonical payload against the pinned publisher key. For Suite receipts, that payload contains schema, service and result; the model, pattern catalog and additional metadata are outside this signature coverage. A valid signature does not guarantee the truth of submitted facts. We distinguish verification-engine implementation and product integration from field vulnerability detection performance.", "Ed25519 영수증을 받은 사람은 고정된 발행자 키로 정규 페이로드를 인증할 수 있습니다. Suite 영수증에서 이 페이로드는 schema·service·result로 구성되며, 모델·패턴 카탈로그와 추가 메타데이터는 서명 범위에 포함되지 않습니다. 서명이 유효하더라도 제출된 사실이 참이라고 보증하지 않습니다. 검증 엔진 구현과 제품 통합은 현장 취약점 탐지 성능과 구분합니다.")}</p>
          </article>

          <article class="docs-section" id="sec-sources" aria-labelledby="h-sources">
            <h2 class="heading-lg" id="h-sources">{L("Read the sources", "원문 보기")}</h2>
            <p class="serif-prose">{L("The specifications, released code, and signed reference records are available for inspection.", "사양과 배포된 코드, 서명된 기준 기록을 직접 확인할 수 있습니다.")}</p>
            <ul class="dom-list">
              <li><a href="{p}/docs/">{L("Technical specifications", "기술 사양")}</a> {L("—", "·")} {L("claim formats, model, rules, API, and C11 interface.", "클레임 형식, 모델, 규칙, API, C11 인터페이스.")}</li>
              <li><a href="{p}/downloads/">{L("Downloads", "다운로드")}</a> {L("—", "·")} {L("CLI, source SDK, and offline verifier.", "CLI, 소스 SDK, 오프라인 검증기.")}</li>
              <li><a href="{p}/downloads/#pkg-manifest">{L("Release manifest", "릴리스 목록")}</a> {L("—", "·")} {L("release hashes, the publisher key, and recorded model metrics.", "릴리스 해시, 발행자 키, 기록된 모델 지표.")}</li>
              <li><a href="{p}/downloads/#pkg-bundle">{L("Signed reference dossiers", "서명된 기준 사건 기록")}</a> {L("—", "·")} {L("example inputs and their signed verdicts.", "예제 입력과 해당 서명 판정.")}</li>
              <li><a href="{p}/cases/#cve-advisories">{L("Public vulnerability disclosures", "공개 취약점 제보 기록")}</a> {L("—", "·")} {L("coordinated disclosures credited to RISCON Labs, including CVE-2026-151186 (GHSA-989p-hfjf-q97q).", "CVE-2026-151186(GHSA-989p-hfjf-q97q) 등 RISCON Labs 명의 조율 공개 이력.")}</li>
              <li><a href="https://gidan.risconlabs.com{L('/', '/ko/')}" target="_blank" rel="noopener noreferrer">{L("GIDAN", "기단(GIDAN)")}</a> {L("—", "·")} {L("Shared language, compute and records house of RISCON Labs.", "RISCON Labs의 공통 언어, 연산, 기록 하우스.")}</li>
              <li><a href="https://github.com/RISCON-Labs" target="_blank" rel="noopener noreferrer">{L("GitHub (@RISCON-Labs)", "GitHub (@RISCON-Labs)")}</a> {L("—", "·")} {L("official reporting handle and public repositories; security contact: security@risconlabs.com.", "공식 제보 계정 및 공개 저장소, 보안 연락처 security@risconlabs.com.")}</li>
            </ul>
          </article>
        </div>
      </div>
    </section>
  </main>

{footer}
  <script type="module" src="/scripts/about-motion.js"></script>
</body>
</html>
"""
