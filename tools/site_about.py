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
        <p class="serif-lead">{L("Vericull is a cybersecurity research and development group within RISCON Labs. We build systems that make security claims and their supporting evidence available for rechecking.", "Vericull은 RISCON Labs 소속 사이버보안 연구개발 조직입니다. 보안 주장과 뒷받침 근거를 다시 확인할 수 있게 하는 시스템을 개발합니다.")}</p>
      </div>
    </section>

    <section class="docs-band" aria-label="{L("Company profile", "회사 소개")}">
      <div class="wrap docs-layout">
        <nav class="docs-toc about-toc" aria-label="{L("On this page", "이 페이지의 내용")}">
          <div class="about-toc-track">
          <a href="#sec-purpose">{L("What we build", "우리가 만드는 것")}</a>
          <a href="#sec-scope">{L("Implemented scope", "구현 범위")}</a>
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
              <li><a href="{p}/docs/">{L("Technical specifications", "기술 사양")}</a> — {L("claim formats, model, rules, API, and C11 interface.", "클레임 형식, 모델, 규칙, API, C11 인터페이스.")}</li>
              <li><a href="{p}/downloads/">{L("Downloads", "다운로드")}</a> — {L("CLI, source SDK, and offline verifier.", "CLI, 소스 SDK, 오프라인 검증기.")}</li>
              <li><a href="{p}/downloads/#pkg-manifest">{L("Release manifest", "릴리스 목록")}</a> — {L("release hashes, the publisher key, and recorded model metrics.", "릴리스 해시, 발행자 키, 기록된 모델 지표.")}</li>
              <li><a href="{p}/downloads/#pkg-bundle">{L("Signed reference dossiers", "서명된 기준 사건 기록")}</a> — {L("example inputs and their signed verdicts.", "예제 입력과 해당 서명 판정.")}</li>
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
