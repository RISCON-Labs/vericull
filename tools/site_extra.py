# SPDX-License-Identifier: MIT OR Apache-2.0
"""Parts of the site that are lists more than layouts: the full menu, the security-by-business
page, and the explanatory pages of Vericull Domain. tools/render_pages.py supplies the page shell.
Each text is written as (English, Korean); L picks one."""
from __future__ import annotations

import hashlib
import html
import json
import zipfile
from pathlib import Path

SITE = Path(__file__).resolve().parent.parent
PUB = SITE / "public"
DOMAIN_ENGINE = PUB / "domainre" / "engine" / "manifest.json"


def pick(lang):
    return (lambda en, ko: ko) if lang == "ko" else (lambda en, ko: en)


# ----------------------------------------------------------------------------------------- menu
def menu_sections(lang: str):
    """(kicker, title, [(key, href, label, what it is)]) for every part of the site, in menu order."""
    L, p = pick(lang), "/ko" if lang == "ko" else ""
    sections = [
        ("VERICULL", L("Evidence gate", "근거 게이트"), [
            ("home", f"{p}/", L("Workbench", "워크벤치"), L("Check claims against the cited source. Sign the verdict, including cull and hold.", "주장을 인용된 소스와 대조하고, 기각·보류까지 포함한 판정에 서명합니다.")),
            ("about", f"{p}/about/", L("About Vericull", "회사 소개"), L("Our research group, implemented tools and verification scope.", "연구 조직과 구현한 도구, 검증 범위를 소개합니다.")),
            ("suite", f"{p}/suite/", L("5-Service Suite", "5대 서비스"), L("Audit gate, red-team arena, RTL checks, triage router and post-mortem memory.", "감사 게이트, 레드팀 아레나, RTL 검사, 트리아지 라우터, 사후강평 기억.")),
            ("security", f"{p}/security/", L("Cybersecurity", "사이버 보안"), L("The evidence behind security decisions, from asset inventory to incident recovery.", "자산 목록부터 사고 복구까지, 보안 판정의 근거를 검토합니다.")),
            ("security-disclosure", f"{p}/security/disclosure/", L("Disclosure policy", "취약점 제보·공개 정책"), L("How to report a vulnerability to us, and how we report to other projects.", "취약점을 제보하는 방법과 다른 프로젝트에 제보하는 절차입니다.")),
            ("security-ledger", f"{p}/security/ledger/", L("Disclosure ledger", "취약점 제보 현황"), L("Every private report we have sent, counted by outcome.", "비공개로 보낸 제보를 결과별로 집계합니다.")),
            ("cases", f"{p}/cases/", L("Security by business", "사업별 보안"), L("Law, defence, finance, medicine, design: what each RISCON business has to be able to prove.", "법률·국방·금융·의료·설계 분야에서 리스콘 각 사업이 증명해야 하는 요건을 정리합니다.")),
        ]),
        ("VERICULL", L("Build it in", "연동 및 다운로드"), [
            ("docs", f"{p}/docs/", L("Docs", "기술 사양"), L("Record format, verdict rules, the Edge API and the C11 interface.", "기록 형식, 판정 규칙, Edge API, C11 인터페이스.")),
            ("integrations", f"{p}/integrations/", L("Integrations", "CI 연동"), L("Pull-request gates for GitHub Actions and GitLab CI.", "GitHub Actions와 GitLab CI용 풀 리퀘스트 게이트.")),
            ("downloads", f"{p}/downloads/", L("Downloads", "다운로드"), L("The CLI, the source SDK and the signed reference bundle.", "CLI, 소스 SDK, 서명된 기준 번들.")),
            ("pilot", f"{p}/pilot/", L("Keys & Registry", "키 발급·레지스트리"), L("Get a free CI key, or register your own verifier key.", "무료 CI 키를 받거나 자체 검증키를 등록합니다.")),
        ]),
        ("VERICULL NTSB", L("AI incident investigation", "AI 사고조사"), [
            ("ntsb", f"{p}/ntsb/", L("Investigation console", "조사 워크벤치"), L("Preserve incident logs, inspect the evidence and replay the analysis.", "사고 로그를 보존하고 근거를 확인해 분석을 재현합니다.")),
            ("ntsb-intake", f"{p}/ntsb/#intake", L("Report an incident", "사고 접수"), L("Hand in the logs of an incident for investigation.", "조사할 사고의 로그를 접수합니다.")),
        ]),
    ]
    if DOMAIN_ENGINE.is_file():
        sections.append(("VERICULL DOMAIN", L("Executable reverse engineering", "실행 파일 역설계"), [
            (key, f"{p}{path}", label, what) for key, path, label, what in domain_pages(lang)]))
    sections.append(("VERICULL PQC", L("Post-quantum cryptography", "양자내성암호 전환"), [
        ("pqc", f"{p}/pqc/", L("PQC hub", "양자내성암호 허브"), L("NIST FIPS 203, 204 and 205 open tools, evidence gates and preparedness guide.", "NIST FIPS 203, 204, 205 공개 도구와 증거 게이트, 대비 안내를 하나로 연결합니다.")),
        ("pqc-gate", f"{p}/pqc/#pqc-gate", L("CBOM, TLS and sidecar gate", "CBOM·TLS·사이드카 게이트"), L("Fail-closed Vericull gate for CBOM, TLS KEX and dual C11/Go hybrid signatures.", "CBOM, TLS 키 교환, 이중 C11/Go 하이브리드 서명을 Fail-Closed로 검증합니다.")),
    ]))
    sections.append((L("RECORDS", "기록"), L("What runs, what was built", "배포·빌드 검증 기록"), [
        ("", f"{p}/downloads/#pkg-running-worker", L("Running Worker", "운영 Worker 기록"), L("The JavaScript that runs in production and the source files it is built from.", "프로덕션 Worker 배포 기록과 빌드 원본 소스.")),
        ("", f"{p}/downloads/#pkg-binary-facts", L("Binary facts", "바이너리 분석 결과"), L("Facts read from the compiled native engines.", "컴파일된 네이티브 엔진의 분석 결과.")),
        ("", f"{p}/downloads/#pkg-manifest", L("Release manifest", "릴리스 목록"), L("The hash of every release file, and the publisher key.", "모든 릴리스 파일의 해시와 발행자 키.")),
        ("", f"{p}/downloads/#pkg-verifier", L("Offline verifier", "오프라인 검증기"), L("Check a receipt without this site.", "이 사이트에 접속하지 않고도 영수증을 검증할 수 있습니다.")),
    ]))
    return sections


def menu_panel(lang: str, active: str, en_href: str, ko_href: str) -> str:
    """The whole site in one panel. A <details> element, so it opens without any script."""
    L, p = pick(lang), "/ko" if lang == "ko" else ""
    blocks = []
    for kicker, title, items in menu_sections(lang):
        rows = "\n".join(
            f'              <li><a href="{href}"{" aria-current=\"page\"" if key and key == active else ""}><strong>{html.escape(label)}</strong><span>{html.escape(what)}</span></a></li>'
            for key, href, label, what in items)
        blocks.append(f"""          <section class="site-menu-section">
            <h2 class="site-menu-title"><span class="site-menu-kicker">{html.escape(kicker)}</span> {html.escape(title)}</h2>
            <ul class="site-menu-list">
{rows}
            </ul>
          </section>""")
    return f"""<details class="site-menu" id="site-menu">
          <summary class="site-menu-toggle">{L("Menu", "전체 메뉴")}</summary>
          <div class="site-menu-panel">
            <div class="wrap site-menu-inner">
              <div class="site-menu-grid">
{chr(10).join(blocks)}
              </div>
              <div class="site-menu-side">
                <p class="site-menu-kicker">{L("LANGUAGE", "언어")}</p>
                <p class="lang-toggle" role="group" aria-label="{L("Language", "언어")}">
                  <a href="{en_href}" hreflang="en" lang="en"{' aria-current="true"' if lang == "en" else ""}>EN</a>
                  <a href="{ko_href}" hreflang="ko" lang="ko"{' aria-current="true"' if lang == "ko" else ""}>KR</a>
                </p>
                <p class="site-menu-kicker">{L("START", "시작")}</p>
                <p><a class="btn btn-primary btn-compact" href="{p}/pilot/">{L("Free CI Key", "무료 CI 키")}</a></p>
                <p><a class="ghost-link" href="{p}/downloads/">OSS v5.0 · MIT OR Apache-2.0</a></p>
                <p class="site-menu-kicker">RISCON LABS</p>
                <p><a class="ghost-link" href="https://risconlabs.com/systems?lang={lang}" target="_blank" rel="noopener noreferrer">{L("All research sites", "전체 연구 사이트")}</a></p>
              </div>
            </div>
          </div>
        </details>"""


# ---------------------------------------------------------------------------- security by business
STATES = {
    "published": ("Record published", "기록 공개"),
    "suite": ("In the suite", "스위트 등록"),
    "defined": ("Defined, not built", "설계 완료(구축 전)"),
}
AREAS = {"software": ("Software", "소프트웨어"), "company": ("Company", "기업"), "data": ("Data", "데이터")}

# name, field, link, areas, the business, the promise it rests on, what has to be provable, what covers it, state
CASES = [
    ("Vericull NTSB", ("AI incidents", "AI 사고"), "/ntsb/", ("software", "company"),
     ("Investigates an AI incident for the organisation it happened to. Every business below feeds into it when something goes wrong.", "AI 사고가 발생한 조직을 위해 해당 사고를 조사합니다. 아래 모든 사업은 문제가 발생하면 이 조사로 연결됩니다."),
     ("An investigation can be replayed from the preserved logs and comes out the same.", "보존된 로그로 조사를 다시 실행하면 동일한 결과가 나옵니다."),
     [("The logs are as they were handed in.", "로그가 접수 시점 그대로 보존되어 있습니다."),
      ("A replay gives the recorded result.", "재현한 결과가 기록된 결과와 일치합니다."),
      ("The forensic core that ran is the one whose facts are published.", "실제 실행된 포렌식 코어와, 바이너리 분석 결과를 공개한 코어가 동일합니다.")],
     ("Sealed replay, binary facts of the forensic core.", "봉인된 재현, 포렌식 코어 바이너리 분석 결과."), "published"),
    ("Vericull", ("Security tooling", "보안 도구"), "/downloads/#pkg-running-worker", ("software",),
     ("Verdicts and signed receipts that other people's pipelines rely on.", "외부 파이프라인이 신뢰 기준으로 삼는 검증 판정과 서명 영수증을 제공합니다."),
     ("A receipt means the claim was checked by the engine that is published.", "영수증은 해당 주장을 공개된 엔진으로 검사했음을 의미합니다."),
     [("What runs in production is built from the published source files.", "프로덕션 환경에서 구동되는 코드가 공개된 소스 파일로 빌드되었음을 증명합니다."),
      ("The native engine is what that source builds, and asks the system for memory, runtime and math only.", "네이티브 엔진은 해당 소스로 빌드한 결과물이며, 시스템에서는 메모리·런타임·수학 라이브러리 함수만 호출합니다."),
      ("A receipt can be checked offline, without this site.", "영수증은 이 사이트에 접속하지 않고 오프라인에서 검증할 수 있습니다.")],
     ("Running-Worker record, binary facts, offline verifier.", "운영 Worker 기록, 바이너리 분석 결과, 오프라인 검증기."), "published"),
    ("PRO SE", ("Law", "법률"), "https://pro-se.risconlabs.com/", ("data", "software"),
     ("Legal research today. Ahead: adversarial trial simulation, with AI in the roles of judge, prosecutor and defence counsel.", "현재는 법률 리서치를 제공합니다. 앞으로는 AI가 판사·검사·변호인 역할을 맡아 대심 구조로 진행하는 재판 시뮬레이션으로 확장합니다."),
     ("Each role argued only from what its side was entitled to see, and the record of the hearing is exactly what was said.", "각 역할은 자기 측에 열람 권한이 있는 자료만 근거로 변론했고, 심리 기록은 실제 발언과 정확히 일치합니다."),
     [("Which model, in which version and under which instructions, played each role.", "각 역할을 수행한 모델, 버전, 지시문을 빠짐없이 기록합니다."),
      ("No role was handed the other side's confidential material.", "어느 역할에도 상대방의 비공개 자료가 전달되지 않았습니다."),
      ("The transcript and the outcome have not changed since the hearing.", "속기록과 결론이 심리 이후 변경되지 않았습니다."),
      ("A simulated ruling cannot be passed off as a real one, and real case papers stay with their owner.", "시뮬레이션 판결은 실제 판결로 가장할 수 없으며, 실제 사건 서류는 소유자의 관리 아래에만 머뭅니다."),
      ("Every judgment or statute cited exists and says what was claimed.", "인용한 판결과 법령은 모두 실재하며, 주장한 내용을 실제로 담고 있습니다.")],
     ("v5 Family Gate (`pro-se`), sealed hearing transcript hash chain, role-scope isolation check, verbatim citation lock, and NTSB escalation.", "v5 패밀리 게이트(`pro-se`): 심리 속기록 해시 체인, 역할별 열람 범위 격리 검사, 원문 인용 잠금, NTSB 조사 연계."), "suite"),
    ("AEGIS", ("Defence and strategy", "국방·전략"), "https://aegis.risconlabs.com/", ("software", "data", "company"),
     ("Support for protection and preparedness decisions today. Ahead: strategy simulation, with densely built wargame scenarios run on models whose guardrails are set lower than for public use.", "현재는 방호·대비 판단을 지원합니다. 앞으로는 전략 시뮬레이션으로 확장해, 공개용보다 가드레일을 낮춘 모델에서 정밀하게 설계한 워게임 시나리오를 실행합니다."),
     ("What a lowered guardrail produces stays inside the exercise, and every run can be accounted for.", "가드레일을 낮춘 모델의 산출물은 훈련 환경 안에만 머물며, 모든 실행 내역을 소명할 수 있습니다."),
     [("Who ran which scenario, with which model and which guardrail setting.", "시나리오마다 실행한 사람, 사용한 모델, 가드레일 설정을 기록합니다."),
      ("Scenario output did not leave the exercise environment.", "시나리오 산출물이 훈련 환경 밖으로 반출되지 않았습니다."),
      ("Synthetic material is marked and cannot be taken for observed.", "합성 자료에는 표지가 붙어 있어 관측 자료로 오인할 수 없습니다."),
      ("The scenario and rule ledger has not been rewritten.", "시나리오·규칙 원장이 재작성되지 않았습니다."),
      ("The program at a receiving station is the released one.", "수신 거점에서 구동되는 프로그램이 릴리스된 프로그램과 동일합니다.")],
     ("v5 Family Gate (`aegis`), guardrail-bound run receipts, deny-default zero-egress containment proof, rule ledger chain, station binary digest check, and NTSB link.", "v5 패밀리 게이트(`aegis`): 가드레일 설정 실행 영수증, 기본 거부(deny-default) 무유출 격리 증명, 규칙 원장 체인, 거점 바이너리 해시 대조, NTSB 연계."), "suite"),
    ("WSTiger", ("Finance · Engine Research", "금융 · 엔진 연구"), "https://wstiger.risconlabs.com/", ("data", "software", "company"),
     ("Financial research group designing and verifying core numerical and quantitative engines. Its asset line incorporates C++20 kernels developed and verified in Vericull (wstiger-cpp-kernels: Core 21 columnar bit-packing and its Rev 3 frozen sequential-delta header, Core 22 AAD tape differentiation, and Core 24 sparse LDLT proximal Mehrotra IPM QP) alongside portfolio Monte Carlo (RQMC and GPU), synthetic L2 order-book replay, and isolated financial-security research.", "금융·수치 연산 엔진을 직접 설계하고 검증하는 금융연구그룹입니다. Vericull에서 개발·검증해 WSTiger 자산으로 편입한 wstiger-cpp-kernels C++20 핵심 커널(Core 21 컬럼형 비트 패킹과 Rev 3 동결 순차 델타 헤더, Core 22 AAD 테이프 미분, Core 24 Sparse LDLT Proximal Mehrotra IPM QP)과 포트폴리오 Monte Carlo(RQMC·GPU), 합성 L2 호가장 재생, 격리 금융보안 연구를 수행합니다."),
     ("Every engine build, benchmark, and research judgment is hash-locked before scoring, reproduces bit-for-bit across runs, and keeps financial security experiments inside an isolated lab.", "엔진 빌드와 벤치마크, 연구 판단은 채점 전에 해시로 잠그고 재실행에서 비트 단위로 일치하며, 보안 실험은 격리된 실험실 밖으로 나가지 않습니다."),
     [("Core 21 (bit-packing) and Core 22 (AAD) sources live in RISCON-Labs/wstiger-cpp-kernels-public (alongside core24_sparse LDLT/ADMM); Core 24 v6.8 IPM QP, Portfolio Monte Carlo, Synthetic L2 Replay, and CBMC formal records remain unpublished.", "Core 21(비트 패킹)·Core 22(AAD)와 core24_sparse(LDLT·ADMM) 원본은 RISCON-Labs/wstiger-cpp-kernels-public에 공개되어 있으며, Core 24 v6.8 IPM QP·포트폴리오 Monte Carlo·합성 L2 호가장 재생과 CBMC 형식 검증 기록은 미공개로 내부 보관합니다."),
      ("Pre-locked benchmark manifests and research ledgers fix inputs, baselines, and scoring rules before execution and are not edited afterwards.", "벤치마크 매니페스트와 연구 원장은 실행 전에 입력·비교 대상·채점 규칙을 확정해 봉인하고 이후 수정하지 않습니다."),
      ("The engine build evaluated in benchmarks or deployed in production matches the tested artifact hash on file.", "벤치마크와 운영에 쓰는 엔진 빌드는 시험 기록이 남은 산출물 해시와 일치합니다."),
      ("Financial intrusion and cryptographic attack research runs only in an isolated lab on owned targets, with no live exchange orders, account keys, or trading credentials in code or logs.", "금융 침해와 암호 공격 연구는 소유 대상이 있는 격리 실험실에서만 수행하며, 계좌·거래소 키나 실주문 자격은 코드와 로그에 넣지 않습니다."),
      ("Signatures on long-kept engine benchmarks and records can be renewed when current cryptographic algorithms weaken.", "장기 보관하는 엔진 검증 기록의 서명은 현재 암호 알고리즘이 약화되면 갱신할 수 있습니다."),
      ("A8b real exchange replay: NASDAQ ITCH 5.0 messages run at 207.27M and 217.69M events/s (medians of two 25,000-message samples, 31 measured trials each), with the book checksum exact on 13,423/13,423 passes. One Apple Silicon host only; Linux x86_64 is not measured.", "A8b 실제 거래소 재생: NASDAQ ITCH 5.0 메시지를 초당 2억 727만·2억 1,769만 건(207.27M, 217.69M events/s)으로 처리했고(25,000건 표본 2개의 중간값, 표본마다 31회 측정) 호가장 checksum은 13,423/13,423회 모두 일치했습니다. Apple Silicon 장비 1대에서만 측정했고 Linux x86_64는 측정하지 않았습니다."),
      ("A9 limit kept on record: the 256-level price grid dropped 24.02% of the regular-hours sample (6,005 of 25,000 messages, 93.46% of them ordinary deep quotes). Against an unclipped book the best quote differed in 0.82% of steps and the top 10 levels in 67.42%. Measured only; the engine was not changed.", "A9 한계 기록: 256단계 가격 격자가 정규장 표본의 24.02%(25,000건 중 6,005건, 그중 93.46%는 일반 원거리 호가)를 버렸습니다. 자르지 않은 호가장과 비교하면 최우선 호가는 0.82%, 상위 10단계는 67.42%의 단계에서 차이가 났습니다. 측정만 했고 엔진은 고치지 않았습니다."),
      ("M1 formal proof of the C11 KKT verifier: 21 Lean 4 theorems in exact rational arithmetic (no sorry, no native_decide). The same proofs found two defects on near-equality rows, a non-optimal point that passes and a KKT point that fails, both reproduced on the unmodified C. IEEE-754 rounding is not part of the model.", "M1 C11 KKT 검증기 형식 증명: 정확한 유리수 연산으로 Lean 4 정리 21개를 닫았습니다(sorry·native_decide 없음). 같은 증명에서 등식에 가까운 행의 결함 2가지(최적이 아닌 점의 통과, KKT 점의 거부)를 찾았고 수정 전 C 코드에서 둘 다 재현했습니다. IEEE-754 반올림은 모델에 넣지 않았습니다.")],
     ("v5 Family Gate (`wstiger`) and Vericull engine verification: pre-outcome timestamp and benchmark-lock check, tested-build hash check, deterministic replay and negative fault-injection controls for wstiger-cpp-kernels (Core 21, Core 22, Core 24 QP; CBMC formal records held internally), isolated-lab target allowlist, secret scan, and renewal chain check.", "v5 패밀리 게이트(`wstiger`) 및 Vericull 엔진 검증: 실행 전 시각·벤치마크 잠금 검사, 시험 빌드 해시 대조, wstiger-cpp-kernels(Core 21·22·24 QP) 결정론적 재현 및 부정 대조 검증(CBMC 형식 검증 기록은 내부 보관), 격리 실험실 대상 허용 목록, 비밀값 검사, 서명 갱신 확인."), "suite"),
    ("Testied", ("Medical records", "의무기록"), "https://testied.risconlabs.com/", ("data", "software"),
     ("Seals medical records as they are made. The records have to stay provable for as long as they are kept, which is permanently.", "의무기록을 작성하는 즉시 봉인합니다. 의무기록은 영구 보관 대상이므로, 보관 기간 내내 증명 가능한 상태를 유지해야 합니다."),
     ("A record sealed today can still be proved unaltered decades from now, to someone who trusts neither the hospital nor the key holder.", "오늘 봉인한 기록이 수십 년 뒤에도 변조되지 않았음을, 병원과 키 보유자를 모두 신뢰하지 않는 사람에게도 증명할 수 있습니다."),
     [("The time on a seal comes from outside the ledger's owner.", "봉인 시각은 원장 소유자와 독립된 외부 신뢰 시각원에서 발급받습니다."),
      ("A history signed again from the start is detected.", "이력 전체를 처음부터 다시 서명한 경우 이를 탐지합니다."),
      ("Seals are renewed before their algorithms weaken, and the chain back to the first seal holds.", "알고리즘이 약화되기 전에 봉인을 갱신하며, 최초 봉인까지 이어지는 체인이 끊기지 않습니다."),
      ("Every copy of the archive still matches its hashes.", "보관본의 모든 사본이 지금도 기록된 해시와 일치합니다."),
      ("The verifier of the day a record was sealed can still be run.", "기록을 봉인한 당시의 검증기를 지금도 실행할 수 있습니다.")],
     ("v5 Family Gate (`testied`), external TSA independence check, prior-head rewrite detection, algorithm renewal chain, multi-copy archive hash check, and historical verifier binding.", "v5 패밀리 게이트(`testied`): 외부 독립 TSA 검사, 이전 헤드 기준 이력 재작성 탐지, 알고리즘 갱신 체인, 다중 보관본 해시 대조, 과거 검증기 기록."), "suite"),
    ("Corvel", ("Semiconductor design", "반도체·설계"), "https://corvel.risconlabs.com/", ("software", "data"),
     ("Licenses RTL designs for low-bit inference, and verifies a customer's workload on them.", "저비트 추론용 RTL 설계를 라이선스로 제공하고, 해당 설계 위에서 고객 워크로드를 검증합니다."),
     ("The design a licensee receives is the design that was verified, with nothing else riding in it.", "라이선스 사용자가 받는 설계는 검증을 마친 설계와 동일하며, 그 밖의 요소가 포함되어 있지 않습니다."),
     [("The delivered RTL has the hash of the verified RTL.", "전달된 RTL의 해시가 검증된 RTL의 해시와 일치합니다."),
      ("No logic is present that the specification does not account for.", "명세로 설명되지 않는 로직이 포함되어 있지 않습니다."),
      ("A customer's workload stays with the customer.", "고객의 워크로드는 외부로 반출되지 않고 고객 환경에만 머뭅니다.")],
     ("Dry-Lab RTL Checks plus v5 Family Gate (`corvel`) signed RTL delivery receipt verifying delivered-vs-verified hash, declared modules, and workload confinement.", "Dry-Lab RTL 검사와 v5 패밀리 게이트(`corvel`) 서명 전달 영수증: 전달·검증 RTL 해시 대조, 미명세 모듈 차단, 고객 워크로드 격리 확인."), "suite"),
    ("GALENOS", ("Medicine · clinical audit", "의료 · 임상 감사"), "https://galenos.risconlabs.com/", ("data", "software"),
     ("The medical research group whose calculation and audit assets Vericull develops and checks: 66 registered units (48 assessed), 28 of them at D5/L5, the galenos-c11-kernel reference kernel and 12 core clinical tracks. Vericull also holds the PhysioNet and data-API material on its behalf.", "Vericull이 계산·감사 자산을 개발하고 검증하는 의료 연구 그룹입니다. 등록 단위 66개(평가 48개) 가운데 28개가 D5/L5이며, C11 참조 커널(galenos-c11-kernel)과 핵심 임상 과제 12개가 들어 있습니다. PhysioNet과 자료 API로 받는 자료도 Vericull이 맡아 관리합니다."),
     ("Every clinical number replays from a public cohort pinned by SHA-256, through an audit that does not import the solver, and no result is presented as cleared for patient care.", "모든 임상 수치는 SHA-256으로 고정한 공개 코호트에서 풀이 코드를 쓰지 않는 감사로 다시 계산되며, 어떤 결과도 진료용으로 승인된 것처럼 제시하지 않습니다."),
     [("C11 reference kernel, release galenos-1.0.0+6dbdeaa5e3: 3-way bit-identical build, 518/518 ABI v2 vectors identical to 0 ULP across C11, Python, JavaScript and a clean-room build, CBMC 12/12 and Z3 13/13 source-pinned proofs, and an Azure SEV-SNP quote matched 764/764 with 5/5 negative controls rejected.", "C11 참조 커널(릴리스 galenos-1.0.0+6dbdeaa5e3): 3중 비트 동일 빌드, ABI v2 벡터 518/518개가 C11·Python·JavaScript·clean-room 구현에서 0 ULP로 일치, 소스에 고정한 CBMC 12/12·Z3 13/13 증명, Azure SEV-SNP 인용값 764/764 일치와 음성 대조 5/5 거부."),
      ("Data held under Vericull: PhysioNet credentialed access (applied 2026-11-23) was approved on 2026-12-13 with 129/129 Tier-1 files SHA-256 verified across 8 credentialed and 2 open releases. Models, features, thresholds and HOLD rules were locked by SHA-256 before any full MIMIC-IV access, with a 2,000-sample patient-clustered bootstrap planned. Raw data stays in a git-ignored folder (0 tracked files), follows the PhysioNet LLM Responsible Use Policy (0 patient rows to hosted LLMs), and is never copied into a site.", "Vericull이 맡은 자료: 2026-11-23 신청한 PhysioNet 자격은 2026-12-13 승인됐고 자격 8종과 개방 2종의 1계층 129/129개 파일 SHA-256을 대조했습니다. MIMIC-IV 전체 자료를 열기 전에 모델·특징·임계값·HOLD 규칙을 SHA-256으로 잠금 처리했고, 환자 단위 부트스트랩 2,000회를 미리 정했습니다. 원자료는 git에서 제외한 폴더(추적 파일 0개)에만 두고 PhysioNet LLM 책임 이용 지침(호스팅 LLM 입력 0바이트)을 지키며 사이트로 옮기지 않습니다."),
      ("Status NOT_CLEARED_DRY_LAB_ONLY: 0 prospective IRB trials, 0 external CRO runs, no physician sign-off, and no clinical or commercial clearance. D5 means independent blind checks of specification, replay and cohort, not clinical approval.", "상태는 NOT_CLEARED_DRY_LAB_ONLY입니다. 전향적 IRB 임상 0건, 외부 CRO 실행 0건, 의사 서명 없음이며 임상·상업 승인이 아닙니다. D5는 명세·재현·코호트를 독립적으로 블라인드 검사했다는 뜻이며 진료 허가가 아닙니다."),
      ("Unfavourable results kept: omics11_63 (IPF lung transcriptome) stays D4/L5 after 3 blind D5 misses; the C11 kernel keeps a 24-hour blind miss (1,413/1,419, pk 394/400) next to its D5 pass; ecg11_36 kept a first-attempt miss before its second cohort passed; 4 files drifted from the signed release and wait for re-signing.", "불리한 기록도 공개합니다: omics11_63(특발성 간질성 폐 질환 전사체)은 블라인드 D5 시험 3회를 모두 놓쳐 D4/L5에 머뭅니다. C11 커널은 D5 통과와 함께 24시간 블라인드 시험 미달(1,413/1,419, pk 394/400)을 함께 공개합니다. ecg11_36은 1차 시도 미달을 남긴 뒤 두 번째 코호트에서 통과했습니다. 서명 릴리스 이후 달라진 파일 4개는 다시 서명할 때까지 대기합니다."),
      ("Approved external cohort handling: six controlled cohorts are approved (OASIS-3 40/40, ADNI 75/75, PhysioNet Tier-1 129/129, TUH EEG rsync access verified, EPAD LCS v.IMI granted, NACC #20949 + ADSP-PHC 7/7) and CPAD V2, Vivli (#00018544/#00018551) and NSRR (#31728) remain under review. Machine-readable DUA tags, pre-read holdout locks, aggregate-only exports (0 raw IDs), and kept HOLD/MISS verdicts (OASIS-3 AUROC 0.7228, ECE 0.4678; ADNI Attempt #1 Harrell C 0.754174 vs Cox L2 0.761361) apply across cohorts; none is used in Sillok wallet bio_dna_vein or neural_bci gates.", "승인 외부 코호트 취급: 6개 외부 코호트(OASIS-3 40/40, ADNI 75/75, PhysioNet 1계층 129/129, TUH EEG 접속 확인, EPAD LCS v.IMI 승인, NACC #20949·ADSP-PHC 7/7)가 승인됐고 CPAD V2·Vivli(#00018544·#00018551)·NSRR(#31728)은 심사 중입니다. 기계 판독 약관 표시, 열람 전 피험자 단위 잠금, 집계 전용 반출(원시 ID 유출 0건), OASIS-3 보정 보류(AUROC 0.7228, ECE 0.4678)와 ADNI 1차 채점 미달(Harrell C 0.754174 대 Cox L2 0.761361) 보존을 적용하며 실록 지갑의 생체·신경 관문(bio_dna_vein, neural_bci)에는 쓰지 않습니다.")],
     ("Vericull audit gates M1-M5 and G1-G4 on the 14 live solvers (solver-free AST isolation, patient isolation, KR/EN MFDS DUR parity, oracle-copy and constant-collapse rejection, output_hash replay), a five-site federated Merkle root, and Sigstore Rekor, FreeTSA, DigiCert RFC 3161 and Sillok anchors.", "운영 중인 풀이 14개에 대한 Vericull 감사 관문 M1–M5·G1–G4(풀이 코드와 분리된 AST 검사, 환자 격리, 한·영 식약처 DUR 일치, 정답 복사·상수 출력 거부, output_hash 재현), 5개 사이트 연합 Merkle 루트, Sigstore Rekor·FreeTSA·DigiCert RFC 3161·실록 고정."), "published"),
    ("APOSTOLUS", ("Health research", "보건의료 연구"), "https://apostolus.risconlabs.com/analyses/", ("data", "software"),
     ("Twelve health research projects whose results have to survive a replay.", "분석 결과를 다시 실행해도 동일하게 재현되어야 하는 보건의료 연구 과제 열두 개를 다룹니다."),
     ("A test set was locked before anyone saw it, and an audit does not depend on the code it audits.", "시험 세트는 누구도 열람하기 전에 잠금 처리했고, 감사는 대상 코드에 의존하지 않습니다."),
     [("The time and hash of every data lock.", "모든 데이터 잠금의 시각과 해시를 기록합니다."),
      ("The audit program does not import the solver.", "감사 프로그램은 풀이 프로그램을 임포트하지 않습니다."),
      ("Outputs replay to the recorded hashes.", "출력을 재현하면 기록된 해시와 일치합니다."),
      ("Controlled data stayed with its provider.", "통제 데이터는 제공자 환경 밖으로 반출되지 않았습니다.")],
     ("v5 Family Gate (`apostolus`), pre-view data-lock check, static AST audit-vs-solver import separation check (7/7 modules verified on 2026-11-26), output replay hash check, and non-egress confirmation.", "v5 패밀리 게이트(`apostolus`): 열람 전 데이터 잠금 검사, 감사·풀이 코드 AST 분리 검사(2026-11-26 기준 7개 모듈 위반 0건), 출력 해시 재현 대조, 비반출 확인."), "suite"),
    ("RISCON account", ("Personal data", "개인정보"), "https://risconlabs.com/systems", ("company", "data"),
     ("One account signs a person in to every RISCON Labs site.", "계정 하나로 리스콘랩스의 모든 사이트에 로그인할 수 있습니다."),
     ("A session on one site cannot be taken through another, and what a person entered stays theirs.", "한 사이트의 세션은 다른 사이트를 경유해 탈취할 수 없으며, 사용자가 입력한 정보는 본인에게만 귀속됩니다."),
     [("The scope and flags of the session cookie.", "세션 쿠키의 적용 범위와 속성을 검증합니다."),
      ("Every site sends the same baseline protections.", "모든 사이트가 동일한 기본 보호 헤더를 전송합니다."),
      ("No site loads code it cannot pin.", "어느 사이트도 고정할 수 없는 코드는 불러오지 않습니다.")],
     ("v5 Family Gate (`riscon-account`): cookie flag/scope check, cross-site security header baseline audit, and external script SRI pinning. Live HEAD audit on 2026-11-26 found 4/8 origins compliant and 4/8 missing HSTS (tracked in Phase 20 report).", "v5 패밀리 게이트(`riscon-account`): 세션 쿠키 속성·범위 검사, 사이트 공통 보안 헤더 기준 감사, 외부 스크립트 SRI 고정 검사. 2026-11-26 실측에서 8개 도메인 중 4개가 기준을 충족했고 4개는 HSTS 헤더가 비어 있어 Phase 20 보고서에 기록했습니다."), "suite"),
    ("Sillok", ("Cryptographic seal ledger", "암호 봉인 원장"), "https://sillok.risconlabs.com/", ("data", "company"),
     ("RISCON's append-only commitment ledger. Directives, reports, predictions and their grading are hash-chained before the outcome is known, then anchored outside RISCON.", "리스콘의 추가 전용 약속 원장입니다. 지시·보고·예측과 그 채점을 결과가 나오기 전에 해시 체인으로 묶고, 리스콘 밖의 시각원과 블록체인에 고정합니다."),
     ("No row can be changed, removed or back-dated without the public chain, the timestamp tokens and the Bitcoin anchors disagreeing with it.", "어떤 행을 바꾸거나 지우거나 시각을 앞으로 옮기면 공개 체인, 시각 토큰, 비트코인 고정값과 맞지 않게 됩니다."),
     [("Verify run of 2026-12-06: 2,796/2,796 chain rows and vault records consistent; 4,866 RFC 3161 tokens from FreeTSA and DigiCert checked against roots pinned in code up to row 2,796, with 0 unanchored rows.", "2026-12-06 검증 실행: 체인 2,796/2,796행과 보관 기록이 일치했고, FreeTSA·DigiCert의 RFC 3161 토큰 4,866개를 코드에 고정한 루트로 2,796행까지 확인했으며 고정되지 않은 행은 0개입니다."),
      ("OpenTimestamps confirmed in Bitcoin block 978,945 up to row 2,786, and 13 SLH-DSA-SHAKE-192s post-quantum anchors since 2026-11-23. The Stage 2 crypto kernel checked the 13 signatures again on a 2,860-row replica (receipt of 2026-12-06 03:30 UTC).", "OpenTimestamps는 비트코인 블록 978,945에서 2,786행까지 확정됐고, 2026-11-23부터 SLH-DSA-SHAKE-192s 양자내성 고정값 13개를 남겼습니다. 2단계 암호 커널이 2,860행 복제본(2026-12-06 03:30 UTC 영수증)에서 서명 13개를 다시 확인했습니다."),
      ("Public check: sillok.risconlabs.com publishes only sequence, previous and line SHA-256, kind and time. Its Worker recomputes the chain link and line hash before it accepts a row and refuses a conflicting one. A line_sha256 printed on this page can be looked up in /api/chain.", "공개 확인: sillok.risconlabs.com은 순번, 이전 행·현재 행 SHA-256, 종류, 시각만 공개합니다. 공개 Worker는 행을 받기 전에 체인 연결과 행 해시를 다시 계산하고 맞지 않는 행은 거부합니다. 이 페이지의 line_sha256은 /api/chain에서 찾아 대조할 수 있습니다."),
      ("Limits: the same verify run reported 1 error, an indexed OpenTimestamps file for row 2,296 that is missing. Actor and author fields are self-reported, not signed by a model identity. A timestamp bounds when a line existed, not when a judgment was made; backfilled rows cannot prove they were sealed before the event.", "한계: 같은 검증 실행에서 오류 1건이 나왔습니다(2,296행의 OpenTimestamps 파일이 색인에는 있으나 없음). 판정자·기록자 필드는 자기 신고이며 모델 신원으로 서명하지 않습니다. 시각은 행이 존재한 상한을 보일 뿐 판단을 내린 순간을 증명하지 않고, 나중에 채운 행은 사건 전에 봉인됐다고 증명하지 못합니다.")],
     ("Vericull seal verification: chain recompute, RFC 3161 token check against pinned roots, OpenTimestamps and SLH-DSA anchor check, and the public SHA-256 portal at sillok.risconlabs.com.", "Vericull 봉인 검증: 체인 재계산, 고정 루트 대비 RFC 3161 토큰 검사, OpenTimestamps·SLH-DSA 고정값 검사, sillok.risconlabs.com 공개 SHA-256 창구."), "published"),
    ("SIMUL", ("Synthetic data", "합성 자료"), "https://simul.risconlabs.com/", ("data", "software", "company"),
     ("Builds synthetic datasets from protected production data. The raw data stays behind an operating-system wall that the coordinating session cannot open.", "보호된 운영 자료로 합성 자료를 만듭니다. 원자료는 조정 세션이 열 수 없는 운영체제 차단 장치 뒤에 보관합니다."),
     ("A dataset leaves only when it passes every pre-registered gate. When it does not, the factory blocks it and signs nothing.", "사전 등록한 관문을 모두 통과한 자료만 나갑니다. 통과하지 못하면 공정이 차단하고 아무것도 서명하지 않습니다."),
     [("Seatbelt guard: a macOS kernel profile (SHA-256 3eb63efb…) denies the coordinator every read of the raw volume. 10/10 bypass tests were refused (direct read, stat, open, relative path, symlink, nested process, nested sandbox, write), and live runs of the Claude CLI and of Python got EPERM (errno 1).", "Seatbelt 차단: macOS 커널 프로필(SHA-256 3eb63efb…)이 조정 세션의 원자료 저장소 읽기를 모두 차단합니다. 우회 시험 10/10개(직접 읽기, stat, 열기, 상대 경로, 심볼릭 링크, 하위 프로세스, 샌드박스 재진입, 쓰기)가 거부됐고, Claude CLI와 Python 실제 실행이 EPERM(errno 1)을 받았습니다."),
      ("Wide-20 under criteria v1.4 (SHA-256 8a61de35…, unchanged before and after the run): 12 of 13 database domains BLOCKED (9 with a minority attribute share under 0.20, 1 under 300 rows, 1 with exact row copies, 1 with re-identification margin and copies). 1 passed internally only, while the release bar needed 6 of 13, so 0 HSM signatures and 0 uploads were issued. 24/24 counterfactual checks passed and two runs gave the same 7 hashes.", "기준 v1.4(SHA-256 8a61de35…, 실행 전후 동일)로 돌린 Wide-20: 데이터베이스 영역 13개 중 12개를 BLOCK했습니다(소수 속성 비율 0.20 미만 9개, 300행 미만 1개, 행 그대로 복사 1개, 재식별 여유·복사 1개). 내부 통과는 1개뿐이고 출고 기준은 13개 중 6개라서 HSM 서명 0건, 업로드 0건입니다. 반사실 검사 24/24개를 통과했고 두 번 실행한 결과 해시 7개가 같았습니다."),
      ("Companion release prod-v3: Azure Key Vault RSA-HSM PS256 signature over a 32-byte digest only, verified with OpenSSL and stored in a private, versioned Blob container. Its review verdict is CONDITIONAL_ACCEPT, not ACCEPT.", "동반 출고 prod-v3: Azure Key Vault RSA-HSM PS256으로 32바이트 다이제스트만 서명했고 OpenSSL로 검증해 비공개 버전 관리 Blob 저장소에 보관했습니다. 검토 판정은 ACCEPT가 아니라 CONDITIONAL_ACCEPT입니다."),
      ("Limits: the factory missed its own release bar; the coordinator guard took effect from the audit addendum onward (the main run relied on instructions plus OS network and read denial for the workers); the Blob container separates versions by path and has no storage-level WORM policy yet.", "한계: 공정이 자체 출고 기준에 못 미쳤습니다. 조정 세션 차단은 감사 추가 실행부터 적용됐고, 본 실행은 지시와 작업자의 운영체제 네트워크·읽기 차단에 의존했습니다. Blob 저장소는 경로로 버전을 나눌 뿐 아직 저장소 수준 WORM 정책이 없습니다.")],
     ("Fail-closed factory gates (minority share, exact copies, nearest-record distance, membership inference, attribute margin), the Seatbelt OS profile, and the digest-only HSM signing receipt.", "Fail-Closed 공정 관문(소수 비율, 행 복사, 최근접 거리, 구성원 추론, 속성 여유), Seatbelt 운영체제 프로필, 다이제스트만 서명하는 HSM 영수증."), "published"),
]


def render_cases(lang: str, head: str, nav: str, footer: str) -> str:
    L = pick(lang)
    cards = []
    for name, field, link, areas, business, promise, provable, cover, state in CASES:
        chips = f'<span class="case-field">{L(*field)}</span>' + "".join(f'<span class="case-chip">{L(*AREAS[area])}</span>' for area in areas)
        points = "\n".join(f"              <li>{html.escape(L(*point))}</li>" for point in provable)
        external = ' target="_blank" rel="noopener noreferrer"' if link.startswith("http") else ""
        href = link if link.startswith("http") else ("/ko" if lang == "ko" and not link.startswith("/downloads/#") else "") + link
        if link.startswith("/downloads/#") and lang == "ko":
            href = "/ko" + link
        jump = ""
        if name == "WSTiger":
            jump = f'\n          <p class="case-lab-jump"><a href="#wstiger-kernel-lab">{L("Run Core 24 v6.8 · Core 21 SIMD128 · Core 21 Rev 3 · Core 22 AAD WebAssembly binaries in this browser →", "이 브라우저에서 Core 24 v6.8 · Core 21 SIMD128 · Core 21 Rev 3 · Core 22 AAD WebAssembly 바로 실행 →")}</a></p>'
        if name == "GALENOS":
            jump = f'\n          <p class="case-lab-jump"><a href="#cohort-governance">{L("Read the 6 approved cohort handling records (OASIS-3, ADNI, PhysioNet, TUH EEG, EPAD, NACC), pending reviews, and DUA attributions", "승인 외부 코호트 6개(OASIS-3·ADNI·PhysioNet·TUH EEG·EPAD·NACC) 취급 기록과 심사 현황 보기")}</a></p>'
        if name == "Sillok":
            jump = f'\n          <p class="case-lab-jump"><a href="#pqc-vaults">{L("Read the Tier 1 Post-Quantum Vault and Tier 2 Beyond-PQC Vault specifications and audit metrics", "양자내성암호화금고(1계층) · 탈양자내성암호화금고(2계층) 구조와 실측 보기")}</a></p>'
        if name in RECEIPT_BUSINESSES:
            jump += receipt_widget(lang, RECEIPT_BUSINESSES[name])
        display_name = {"Vericull NTSB": "Vericull NTSB(사고 조사)", "RISCON account": "RISCON 계정"}.get(name, name) if lang == "ko" else name
        cards.append(f"""        <article class="case-card" id="case-{name.lower().replace(' ', '-')}">
          <p class="case-chips">{chips}<span class="case-state case-state-{state}">{L(*STATES[state])}</span></p>
          <h2 class="heading"><a href="{href}"{external}>{html.escape(display_name)}</a></h2>
          <dl class="case-facts">
            <dt>{L("The business", "사업")}</dt><dd>{html.escape(L(*business))}</dd>
            <dt>{L("The promise it rests on", "핵심 신뢰 약속")}</dt><dd>{html.escape(L(*promise))}</dd>
            <dt>{L("What has to be provable", "증명 요건")}</dt>
            <dd><ul class="dom-list">
{points}
            </ul></dd>
            <dt>{L("To be covered by", "도입 예정 검사") if state == "defined" else L("Covered by", "담당 검사")}</dt><dd>{html.escape(L(*cover))}</dd>
          </dl>{jump}
        </article>""")
    counts = {state: sum(1 for case in CASES if case[-1] == state) for state in STATES}   # the state is each case's last field
    wstiger_lab = f"""    <section class="dom-band" id="wstiger-kernel-lab" aria-labelledby="klab-title">
      <div class="wrap">
        <p class="eyebrow">WSTIGER · {L("COMPILED C++20/C11 WEBASSEMBLY", "C++20/C11 WEBASSEMBLY 실구동")} · <span class="ember-inline">{L("DEVELOPED IN VERICULL", "VERICULL 개발")}</span></p>
        <h2 class="heading" id="klab-title">{L("Run WSTiger's compiled C++20/C11 kernels directly in this browser", "WSTiger C++20/C11 핵심 커널 WebAssembly 바로 검증")}</h2>
        <p class="body-sm mt-8">{L("The first three tabs run real .wasm binaries compiled with Emscripten 7.0.3 inside a Web Worker. Each binary is checked against its SHA-256 in SOURCE.json before it runs, and nothing is sent to a server. The fourth tab is not WebAssembly. It is an abbreviated JavaScript demo on synthetic data that ports only some of the leak gate's rules. The three engines are Core 24 v6.8 (Sparse LDLT + Proximal Mehrotra IPM QP + independent C11 KKT verifier), Core 21 (WASM SIMD128 columnar bit-packing + zone map) and Core 22 (reverse-mode AAD tape). The Core 21 tab also has a Rev 3 mode: core21_rev3.wasm, compiled from the frozen sequential-delta header whose source is not published.", "앞의 세 탭은 Emscripten 7.0.3으로 컴파일한 실제 .wasm 바이너리를 Web Worker에서 실행합니다. 실행 전에 SOURCE.json의 SHA-256과 대조하고, 서버로 보내는 것은 없습니다. 네 번째 탭은 WebAssembly가 아닙니다. 합성 데이터로 실행하는 간단한 JavaScript 예제입니다. 누설 관문 규칙 중 일부만 구현했습니다. 세 엔진은 Core 24 v6.8(Sparse LDLT + Proximal Mehrotra IPM QP 및 독립 C11 KKT 검증기), Core 21(WASM SIMD128 컬럼 비트 패킹·구역 지도), Core 22(역방향 AAD 테이프)입니다. Core 21 탭에는 Rev 3 모드도 있습니다. 이 모드는 소스를 공개하지 않은 순차 델타 헤더(동결본)로 컴파일한 core21_rev3.wasm을 실행합니다.")}</p>

        <div class="klab-shell">
          <div class="klab-tabs" role="tablist" aria-label="{L("WSTiger WebAssembly kernels and PIT demo", "WSTiger WebAssembly 커널 및 누설 관문 시연 선택")}">
            <button type="button" class="klab-tab is-active" role="tab" aria-selected="true" data-lab-tab="c24">{L("Core 24 v6.8 · Sparse IPM QP", "Core 24 v6.8 · Sparse IPM QP")}</button>
            <button type="button" class="klab-tab" role="tab" aria-selected="false" data-lab-tab="c21">{L("Core 21 · SIMD128 / Rev 3", "Core 21 · SIMD128 / Rev 3")}</button>
            <button type="button" class="klab-tab" role="tab" aria-selected="false" data-lab-tab="c22">{L("Core 22 · Reverse-Mode AAD", "Core 22 · 역방향 AAD")}</button>
            <button type="button" class="klab-tab" role="tab" aria-selected="false" data-lab-tab="pit">{L("PIT Leak Gate · JS Demo", "PIT 누설 관문 · JS 축약 시연")}</button>
          </div>

          <div data-lab-panel="c24">
            <div class="klab-panel-head">
              <h3 class="klab-panel-title">{L("Core 24 v6.8: Sparse LDLT + Proximal Mehrotra IPM QP and Independent C11 KKT Verifier", "Core 24 v6.8: Sparse LDLT + Proximal Mehrotra IPM QP 풀이와 독립 C11 KKT 검증")}</h3>
              <p class="klab-panel-desc">{L("Solves a factor-model portfolio QP (up to 1,020 variables), the public ECB FX 10-currency min-variance QP, or your own local portfolio CSV inside core24_qp.wasm, checks every KKT residual with the independent C11 Sterbenz-Neumaier verifier (QP_VFY_OK means a KKT point within the shown tolerances; optimum holds only when P is positive semidefinite), and lets you inject four faults (x tamper, dual sign flip, non-convex P, NaN input).", "core24_qp.wasm 안에서 팩터 포트폴리오 QP(최대 1,020변수), 공개 ECB 10통화 최소분산 QP 또는 사용자 로컬 CSV를 풀고 독립 C11 Sterbenz-Neumaier 검증기로 KKT 잔차를 검산합니다(QP_VFY_OK는 표시된 허용 오차 안의 KKT 점이며 최적은 P가 양의 준정부호일 때만 성립합니다). 해 변조, 듀얼(dual) 부호 반전, 비볼록 P, NaN 입력 4종의 결함 주입 거부도 바로 확인합니다.")}</p>
            </div>
            <div class="klab-controls">
              <label class="klab-field">{L("QP preset", "QP 문제 선택")}
                <select id="lab-c24-preset">
                  <option value="ecb_fx_10">{L("Real data: ECB Euro Reference FX 10-currency min-variance (n=10)", "실제 자료: ECB 유로 기준환율 10통화 최소분산 (n=10)")}</option>
                  <option value="200,10" selected>{L("200 assets + 10 factors (n=210)", "자산 200 + 팩터 10 (n=210)")}</option>
                  <option value="500,15">{L("500 assets + 15 factors (n=515)", "자산 500 + 팩터 15 (n=515)")}</option>
                  <option value="1000,20">{L("1,000 assets + 20 factors (n=1,020)", "자산 1,000 + 팩터 20 (n=1,020)")}</option>
                </select>
              </label>
              <label class="klab-field">{L("Risk aversion tau", "위험 회피 계수")}
                <select id="lab-c24-tau"><option value="0.2">0.2</option><option value="0.5" selected>0.5</option><option value="1.5">1.5</option><option value="5.0">5.0</option></select>
              </label>
              <label class="klab-field">{L("Or local CSV (asset,mu,vol,cap)", "로컬 CSV (asset,mu,vol,cap)")}
                <input id="lab-c24-csv" class="klab-file" type="file" accept=".csv,.txt,text/csv,text/plain">
              </label>
            </div>
            <div class="klab-actions">
              <button type="button" class="klab-btn klab-btn-primary" id="lab-c24-run">{L("Solve & verify KKT (.wasm)", "WASM 풀이 · KKT 검증")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-c24-f1">{L("Fault: x[0] + 1e-3", "결함: 해 +1e-3")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-c24-f2">{L("Fault: flip dual y", "결함: 듀얼 부호 반전")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-c24-f3">{L("Fault: non-convex P", "결함: 비볼록 P")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-c24-f4">{L("Fault: NaN in q", "결함: NaN 입력")}</button>
              <button type="button" class="klab-btn" id="lab-c24-sample">{L("Download 120-asset sample CSV", "120자산 샘플 CSV")}</button>
            </div>
            <pre class="klab-out" id="lab-c24-out" aria-live="polite"></pre>
          </div>

          <div data-lab-panel="c21" hidden>
            <div class="klab-controls">
              <label class="klab-field">{L("Core 21 engine", "Core 21 엔진")}
                <select id="lab-c21-mode">
                  <option value="simd" selected>{L("Core 21 · SIMD128 bit-pack + zone map (public source)", "Core 21 · SIMD128 비트 패킹 + 구역 지도 (소스 공개)")}</option>
                  <option value="rev3">{L("Core 21 Rev 3 (SOTA Frozen Header · Compiled WASM)", "Core 21 Rev 3 (SOTA 동결 헤더 · 컴파일 WASM)")}</option>
                </select>
              </label>
            </div>
            <div data-c21-mode="simd">
            <div class="klab-panel-head">
              <h3 class="klab-panel-title">{L("Core 21: WASM SIMD128 Columnar Bit-Packing, Zone Map, and Tamper Detection", "Core 21: WASM SIMD128 컬럼 비트 패킹, 구역 지도, 변조 탐지")}</h3>
              <p class="klab-panel-desc">{L("Compresses up to 1,048,576 uint32 market ticks (or your own local uint32 CSV) inside core21_codec.wasm (-msimd128), runs fused zone-map range filter and sum against an exact reference, and rejects zone-map tampering or 1-bit payload flips.", "core21_codec.wasm(-msimd128) 안에서 최대 1,048,576개 uint32 데이터(또는 사용자 로컬 uint32 CSV)를 압축·복원하고 구역 지도 범위 조회·합산을 참조값과 대조합니다. 구역 지도 변조 거부(from_raw 예외)와 압축 본문 1비트 반전 탐지도 확인합니다.")}</p>
            </div>
            <div class="klab-controls">
              <label class="klab-field">{L("Synthetic ticks", "합성 정수 수")}
                <select id="lab-c21-n">
                  <option value="131072">131,072 (512 KiB)</option>
                  <option value="524288">524,288 (2 MiB)</option>
                  <option value="1048576" selected>1,048,576 (4 MiB)</option>
                </select>
              </label>
              <label class="klab-field">{L("Range lo", "범위 하한")}<input id="lab-c21-lo" type="number" step="10" value="999900"></label>
              <label class="klab-field">{L("Range hi", "범위 상한")}<input id="lab-c21-hi" type="number" step="10" value="1000100"></label>
              <label class="klab-field">{L("Or local uint32 CSV", "로컬 uint32 CSV")}
                <input id="lab-c21-csv" class="klab-file" type="file" accept=".csv,.txt,text/csv,text/plain">
              </label>
            </div>
            <div class="klab-actions">
              <button type="button" class="klab-btn klab-btn-primary" id="lab-c21-run">{L("Pack, decode & sum (.wasm)", "WASM 압축·복원·합산")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-c21-f1">{L("Fault: tamper zone map", "결함: 구역 지도 변조")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-c21-f2">{L("Fault: flip 1 payload bit", "결함: 1비트 반전")}</button>
            </div>
            <pre class="klab-out" id="lab-c21-out" aria-live="polite"></pre>
            </div>
            <div data-c21-mode="rev3" hidden>
            <div class="klab-panel-head">
              <h3 class="klab-panel-title">{L("Core 21 Rev 3: Frozen A2 Sequential-Delta Header, Compiled WASM (Tier 2)", "Core 21 Rev 3: 동결 A2 순차 델타 헤더 컴파일 WASM (2계층)")}</h3>
              <p class="klab-panel-desc">{L("Runs core21_rev3.wasm (91,092 B, SHA-256 checked against SOURCE.json before it runs): packs a seeded u32 delta stream of 65,536 or 1,048,576 values at the chosen bit width, decodes it, and compares every value. The frame and decoded bytes are read back from WASM memory, hashed with SHA-256 and compared with the native Apple M2 Max row pinned in SOURCE.json. Two faults: a 1-bit payload flip (rejected by comparison with the input) and a block width set to 33 (rejected by the structural check). The frame carries no authenticated checksum.", "core21_rev3.wasm(91,092 B, 실행 전 SOURCE.json의 SHA-256과 대조)을 실행합니다. 정해진 시드의 u32 델타 열 65,536개 또는 1,048,576개를 고른 비트 너비로 압축·복원하고 모든 값을 비교합니다. 압축 프레임과 복원 바이트를 WASM 메모리에서 읽어 SHA-256을 계산하고 SOURCE.json에 고정한 Apple M2 Max 네이티브 값과 대조합니다. 결함은 2가지입니다: 압축 본문 1비트 반전(입력 대조로 거부)과 블록 너비 33 변조(구조 검사로 거부). 프레임에는 인증용 checksum이 없습니다.")}</p>
            </div>
            <div class="klab-controls">
              <label class="klab-field">{L("Values", "값 개수")}
                <select id="lab-c21r3-n">
                  <option value="65536" selected>65,536 (256 KiB)</option>
                  <option value="1048576">1,048,576 (4 MiB)</option>
                </select>
              </label>
              <label class="klab-field">{L("Delta bit width", "델타 비트 너비")}
                <select id="lab-c21r3-width">
                  <option value="4">4</option>
                  <option value="8" selected>8</option>
                  <option value="12">12</option>
                  <option value="16">16</option>
                  <option value="20">20</option>
                </select>
              </label>
              <label class="klab-field">{L("Or local uint32 CSV", "로컬 uint32 CSV")}
                <input id="lab-c21r3-csv" class="klab-file" type="file" accept=".csv,.txt,text/csv,text/plain">
              </label>
            </div>
            <div class="klab-actions">
              <button type="button" class="klab-btn klab-btn-primary" id="lab-c21r3-run">{L("Pack, decode & compare (Rev 3 .wasm)", "Rev 3 WASM 압축·복원·대조")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-c21r3-f1">{L("Fault: flip 1 payload bit", "결함: 1비트 반전")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-c21r3-f2">{L("Fault: block width 33", "결함: 블록 너비 33")}</button>
            </div>
            <pre class="klab-out" id="lab-c21r3-out" aria-live="polite"></pre>
            <p class="klab-note" id="lab-c21r3-scope">{L("Boundary: this browser run checks function and bit-exactness only (simd_mode wasm-autovec-scalar). The speed result is native and pre-locked: on A2 sequential Delta decode (16M u32, widths 1-20) the 95% lower bound of the speed ratio was above 1.00 in all 12 cells, from 1.347x (AMD Zen 4 AVX-512 vs TurboPFor) to 3.840x (Apple M2 Max vs FastLanes), 20/20 widths won in each. Unfavourable, also native: compression ratio 3.31x against 3.69-3.81x for TurboPFor, simdcomp and FastPFor; on two real constant columns Core 21 ran at 0.91-0.93x of TurboPFor and simdcomp on Zen 4. Native and WASM matched byte for byte in 42/42 cases.", "경계: 이 브라우저 실행은 기능과 비트 일치만 검증합니다(simd_mode wasm-autovec-scalar). 속도 결과는 사전 잠금한 네이티브 실측입니다: A2 순차 Delta 복원(16M u32, 너비 1–20)에서 속도 비의 95% 하한이 12개 조합 모두 1.00을 웃돌았고, 범위는 1.347배(AMD Zen 4 AVX-512 대 TurboPFor)부터 3.840배(Apple M2 Max 대 FastLanes)이며 조합마다 20/20 너비에서 이겼습니다. 불리한 수치도 네이티브 실측입니다: 압축률은 3.31배로 TurboPFor·simdcomp·FastPFor의 3.69–3.81배보다 낮고, 실제 상수 열 2개에서는 Zen 4 기준 TurboPFor·simdcomp의 0.91–0.93배였습니다. 네이티브와 WASM은 42/42건에서 바이트 단위로 일치했습니다.")}</p>
            </div>
          </div>

          <div data-lab-panel="c22" hidden>
            <div class="klab-panel-head">
              <h3 class="klab-panel-title">{L("Core 22: Reverse-Mode AAD Tape for Multi-Step Asian Option Greeks", "Core 22: 다단계 아시안 옵션 그릭스 역방향 AAD 테이프")}</h3>
              <p class="klab-panel-desc">{L("Computes 25 to 505 Greeks (spot delta plus full volatility and interest-rate term structures) in a single reverse-mode tape sweep inside core22_aad.wasm, cross-checks spot delta against central finite differences, and rejects mismatched curve lengths.", "core22_aad.wasm 안에서 단 1회 역방향 테이프 실행으로 25~505개 그릭스(기초 가격 델타 + 변동성·금리 전체 기간 구조)를 동시에 산출하고, 기초 델타를 중심 유한차분과 대조하며 입력 배열 크기 불일치 시 예외 거부를 확인합니다.")}</p>
            </div>
            <div class="klab-controls">
              <label class="klab-field">{L("Term structure", "기간 구조 규모")}
                <select id="lab-c22-preset">
                  <option value="12,5000">{L("12 steps × 5,000 paths (25 Greeks)", "12단계 × 5,000경로 (25 그릭스)")}</option>
                  <option value="52,5000" selected>{L("52 steps × 5,000 paths (105 Greeks)", "52단계 × 5,000경로 (105 그릭스)")}</option>
                  <option value="252,1000">{L("252 steps × 1,000 paths (505 Greeks)", "252단계 × 1,000경로 (505 그릭스)")}</option>
                </select>
              </label>
              <label class="klab-field">{L("Spot S0", "기초 가격")}<input id="lab-c22-spot" type="number" step="1" value="100"></label>
              <label class="klab-field">{L("Strike K", "행사가")}<input id="lab-c22-strike" type="number" step="1" value="100"></label>
              <label class="klab-field">{L("Vol start", "초기 변동성")}<input id="lab-c22-vol0" type="number" step="0.01" value="0.18"></label>
              <label class="klab-field">{L("Vol end", "만기 변동성")}<input id="lab-c22-vol1" type="number" step="0.01" value="0.22"></label>
            </div>
            <div class="klab-actions">
              <button type="button" class="klab-btn klab-btn-primary" id="lab-c22-run">{L("Run 1-sweep AAD (.wasm)", "WASM AAD 역전파 실행")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-c22-f1">{L("Fault: curve length mismatch", "결함: 입력 배열 크기 불일치")}</button>
            </div>
            <pre class="klab-out" id="lab-c22-out" aria-live="polite"></pre>
          </div>

          <div data-lab-panel="pit" hidden>
            <div class="klab-panel-head">
              <h3 class="klab-panel-title">{L("PIT & Leak Gatekeeper: Abbreviated JavaScript Demo on Synthetic Data (Not WASM)", "PIT 누설 관문: 합성 자료 JavaScript 축약 시연 (WebAssembly 제외)")}</h3>
              <p class="klab-panel-desc">{L("Abbreviated JavaScript demo on a synthetic 180-bar panel porting only a subset of WSTiger's unpublished leak gate (PIT1, PIT3, PIT4A, PIT4B, G1-G3; G4-G6, PIT2, and PIT5 are omitted). Verdicts cover leak and point-in-time integrity only (never strategy performance approval), with WebCrypto SHA-256 receipt tamper detection.", "합성 데이터(180봉×16자산)로 실행하는 간단한 JavaScript 예제이며, WSTiger의 미공개 누설 관문 규칙 가운데 일부(PIT1·PIT3·PIT4A·PIT4B·G1–G3)만 구현했습니다(G4–G6·PIT2·PIT5 미포함). 판정은 시점·누설 무결성 검사에 한정되며 전략 성과 승인이 아닙니다. WebCrypto SHA-256 영수증 1바이트 변조 검출도 확인합니다.")}</p>
            </div>
            <div class="klab-controls">
              <label class="klab-field">{L("Synthetic scenario", "합성 시나리오")}
                <select id="lab-pit-scenario">
                  <option value="clean_causal" selected>{L("clean_causal (expect LEAK_CHECKS_PASSED)", "정상 인과 (LEAK_CHECKS_PASSED)")}</option>
                  <option value="fault_trap1_stablecoin">{L("fault_trap1_stablecoin (PIT4A block)", "결함: 스테이블코인 포함 (PIT4A 차단)")}</option>
                  <option value="fault_trap4_lookahead">{L("fault_trap4_lookahead (G1/G2 block)", "결함: 미래 참조 (G1·G2 차단)")}</option>
                  <option value="fault_trap5_survival_peek">{L("fault_trap5_survival_peek (G2 block)", "결함: 생존 편향 참조 (G2 차단)")}</option>
                  <option value="fault_trap7_halt_exit">{L("fault_trap7_halt_exit (PIT3 block)", "결함: 거래 정지 중 매매 (PIT3 차단)")}</option>
                  <option value="fault_bitemporal_violation">{L("fault_bitemporal_violation (PIT1 block)", "결함: 시점 순서 위반 (PIT1 차단)")}</option>
                  <option value="caveat_survivorship_bias">{L("caveat_survivorship_bias (PASS WITH CAVEAT)", "생존 편향 주의 (CAVEAT 통과)")}</option>
                </select>
              </label>
            </div>
            <div class="klab-actions">
              <button type="button" class="klab-btn klab-btn-primary" id="lab-pit-run">{L("Run JS leak demo", "JS 축약 시연 실행")}</button>
              <button type="button" class="klab-btn klab-btn-fault" id="lab-pit-tamper">{L("Fault: tamper receipt 1B", "결함: 영수증 1B 변조")}</button>
            </div>
            <pre class="klab-out" id="lab-pit-out" aria-live="polite"></pre>
          </div>

          <div class="klab-receipt">
            <span id="lab-receipt-summary">{L("Waiting for WebAssembly binary SHA-256 verification...", "WebAssembly 바이너리 SHA-256 검증 대기 중...")}</span>
            <button type="button" class="klab-btn" id="lab-receipt-dl" disabled>{L("Download run receipt (.json)", "실행 영수증 내려받기 (.json)")}</button>
          </div>

          <p class="klab-note">{L("Provenance & boundary: these .wasm binaries are compiled from unmodified C++20/C11 engine sources with Emscripten 7.0.3 (manifest: ", "출처·경계 안내: 위 .wasm 바이너리는 Emscripten 7.0.3으로 C++20/C11 엔진 원본을 수정 없이 컴파일한 산출물이며 매니페스트는 ")}<a href="/cases/engines/SOURCE.json">/cases/engines/SOURCE.json</a>{L("). Core 24 v6.8 and Core 21 Rev 3 ship as compiled .wasm/.mjs only (source unpublished; Rev 3 pins its frozen header and wrapper by SHA-256); Portfolio Monte Carlo and Synthetic L2 Replay are also unpublished. Core 21 and Core 22 sources (plus core24_sparse LDLT/ADMM) live in ", "에 있습니다. Core 24 v6.8과 Core 21 Rev 3은 컴파일된 .wasm/.mjs만 포함하며 소스는 미공개이고(Rev 3은 동결 헤더와 래퍼를 SHA-256으로 고정), 포트폴리오 Monte Carlo와 합성 L2 호가장 재생도 미공개입니다. Core 21·22 원본(및 core24_sparse LDLT·ADMM)은 ")}<a href="https://github.com/RISCON-Labs/wstiger-cpp-kernels-public" target="_blank" rel="noopener noreferrer">RISCON-Labs/wstiger-cpp-kernels-public</a>{L(". Real-data preset source: ", "에서 공개 확인합니다. 실제 자료 프리셋 출처: ")}<a href="https://www.ecb.europa.eu/stats/policy_and_exchange_rates/euro_reference_exchange_rates/html/index.en.html" target="_blank" rel="noopener noreferrer">European Central Bank (ECB)</a>{L(" Euro foreign exchange reference rates (492 business days, 2025-01-03 to 2026-12-04; modified to daily log returns and ddof=1 sample covariance in ecb-fx-10-cov.json; no expected returns or signals). Timings reflect this browser device, not native server throughput. Native parity was measured on one Apple M2 Max arm64 build vs Node.js Emscripten 7.0.3: Core 24 and Core 21 matched bit-for-bit, while Core 22 matched price and spot delta bit-for-bit and differed elementwise on volatility/rate sensitivities (252 steps: 132/252 dvol up to 98 ULP / 1.5e-14 rel, 7/252 drate) due to Apple libm vs Emscripten musl sin/cos/exp. For Core 24, QP_VFY_OK certifies a KKT point within the shown tolerances (optimum only when P is PSD; near-equality rows with 0 < u - l <= 1e-12 * scale can shift gap by up to 1e-12 * scale * |y| / 2 per row). Uploaded CSV files stay in your browser memory. The fourth tab (PIT Leak Gate) is an abbreviated JavaScript demo on synthetic data, separate from the three compiled WebAssembly engines. The leak gate it ports from belongs to WSTiger, and the gate itself is unpublished.", " 유로 기준환율(492영업일, 2025-01-03~2026-12-04; 일간 로그수익률과 표본 공분산으로 변형해 ecb-fx-10-cov.json에 수록, 기대수익률과 신호는 넣지 않았습니다). 소요 시간은 현재 브라우저 기기 실측이며 네이티브 서버 처리량이 아닙니다. 네이티브 대조는 Apple M2 Max arm64 단일 장비와 Node.js Emscripten 7.0.3에서 측정했습니다. Core 24와 Core 21은 비트 단위 일치하며, Core 22는 가격과 델타가 비트 일치하고 변동성·금리 민감도는 Apple libm 대 Emscripten musl의 sin·cos·exp 차이로 252단계 기준 dvol 132개 항목(최대 98 ULP, 상대 1.5e-14)·drate 7개 항목에 차이가 발생합니다. Core 24 QP_VFY_OK는 표시된 허용 오차 내 KKT 점이며(최적은 P가 양의 준정부호일 때만 성립, 등식에 가까운 행 0 < u - l <= 1e-12 * scale에서는 행마다 1e-12 * scale * |y| / 2까지 gap 차이 가능), 올린 CSV 파일은 브라우저 밖으로 전송되지 않습니다. 4번째 탭(PIT 누설 관문)은 위 3종 컴파일 WebAssembly 엔진과 구분되는 합성 자료 JavaScript 축약 시연입니다. 이 시연이 규칙을 옮겨 온 WSTiger의 누설 관문 본체는 공개하지 않았습니다.")}</p>
        </div>
      </div>
    </section>"""
    return f"""{head}
{nav}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="cases-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL · {L("AI INCIDENT SECURITY", "AI 사고 보안")} · <span class="ember-inline">{L("SOFTWARE, COMPANY AND DATA", "소프트웨어·기업·데이터")}</span></p>
        <h1 class="subpage-title" id="cases-title">{L("Security by business:<br>what each RISCON line has to be able to prove.", "사업별 보안:<br>리스콘 각 사업이 증명해야 하는 요건")}</h1>
        <p class="serif-lead">{L("Vericull is security for AI incidents. RISCON Labs works where a wrong answer costs most: law, defence and national security, semiconductors and design, medicine, finance, personal data. Each business below rests on a promise that holds only if something can be proved. This page names the promise, what has to be provable, the check that covers it, and how far that check is built.", "Vericull은 AI 사고를 예방하고 사후 검증을 지원하는 보안 체계입니다. 리스콘랩스는 오판 한 번의 피해가 가장 큰 법률, 국방·안보, 반도체 설계, 의료, 금융, 개인정보 분야를 다룹니다. 각 사업은 검증 가능한 근거가 있어야 신뢰를 유지할 수 있으므로, 사업별 핵심 약속과 증명 요건, 담당 검사, 현재 구축 단계를 정리했습니다.")}</p>
        <p class="body-sm mt-8 case-toc" id="cases-toc">{L("On this page", "이 페이지")}: <a href="#case-tiers">{L("tiered openness", "3계층 공개 정책")}</a> · <a href="#wstiger-kernel-lab">{L("WebAssembly kernels", "WebAssembly 커널")}</a> · <a href="#case-receipts">{L("receipt re-verification", "영수증 재검증")}</a> · <a href="#case-galenos">GALENOS</a> · <a href="#cohort-governance">{L("approved cohort governance", "승인 코호트 취급 기록")}</a> · <a href="#pqc-vaults">{L("PQC & Beyond-PQC vaults", "양자·탈양자 암호화금고")}</a> · <a href="#vericull-sota-record">{L("Vericull SOTA record", "Vericull SOTA·근접 성과")}</a> · <a href="#cve-advisories">{L("published CVEs", "CVE 공식 발행 안내")}</a> · <a href="#external-triage">{L("external triage ledger", "외부 보안 채점 전적")}</a> · <a href="#deep-audit-tracks">{L("deep audit tracks", "심화 감사 영역")}</a></p>
        <p class="body-sm mt-8" id="cases-count">{L(f"{len(CASES)} businesses: {counts['published']} with a published record, {counts['suite']} with a check in the suite, {counts['defined']} defined and not yet built. For those {counts['defined']}, what is listed is what has to be built, not what exists.", f"사업 {len(CASES)}개 가운데 기록을 공개한 사업이 {counts['published']}개, 스위트에 검사가 구현된 사업이 {counts['suite']}개, 요건만 정의하고 아직 구축 전인 사업이 {counts['defined']}개입니다. 구축 전인 {counts['defined']}개 사업 항목은 현재 구현된 기능이 아니라 앞으로 구축해야 할 검증 요건입니다.")}</p>
      </div>
    </section>

{tiers_band(lang)}

{wstiger_lab}

{receipts_band(lang)}

    <section class="dom-band" aria-label="{L("Businesses and their security", "사업과 보안")}">
      <div class="wrap case-grid">
{chr(10).join(cards)}
      </div>
    </section>

{cohort_governance_band(lang)}

{pqc_vaults_band(lang)}

{sota_record_band(lang)}

{cve_advisories_band(lang)}

{triage_band(lang)}

{stage2_band(lang)}
  </main>

{footer}
  <script type="module" src="/scripts/wstiger-kernel-lab.js"></script>
  <script type="module" src="/scripts/cases-receipt-verifier.js"></script>
</body>
</html>
"""


# ------------------------------------------------------------- /cases/ assets: receipts and verifier
RECEIPT_BUSINESSES = {"PRO SE": "pro-se", "AEGIS": "aegis", "Testied": "testied", "Corvel": "corvel", "APOSTOLUS": "apostolus", "RISCON account": "riscon-account"}
RECEIPT_EXPECT = {
    "pass": ("receipt.pass.json", "payload.pass.json", "VERIFIED_VALID", "PASS"),
    "gate_fail": ("receipt.gate_fail.json", "payload.gate_fail.json", "VERIFIED_VALID", "FAIL"),
    "tampered": ("receipt.tampered.json", "payload.gate_fail.json", "SIGNATURE_INVALID", None),
    "tampered_sig": ("receipt.tampered_sig.json", "payload.pass.json", "SIGNATURE_INVALID", None),
}
FAMILY_GATES_MIRROR_HEADER = "// Written by tools/render_pages.py from src/family-gates.js; only the import paths differ. Do not edit.\n"


def family_gates_mirror() -> str:
    """public/scripts/family-gates.js: the Worker's src/family-gates.js with its imports pointed at /scripts/."""
    source = (SITE / "src" / "family-gates.js").read_text(encoding="utf-8")
    return FAMILY_GATES_MIRROR_HEADER + source.replace('"../public/scripts/', '"./')


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_cases_assets() -> None:
    """The browser verifier's module and the manifest that pins every receipt, payload and the key."""
    (PUB / "scripts" / "family-gates.js").write_text(family_gates_mirror(), encoding="utf-8")
    base = PUB / "cases" / "receipts"
    key_path = base / "demo_verifier_pubkey.json"
    key = json.loads(key_path.read_text(encoding="utf-8"))
    if key.get("is_production_publisher_key") is not False or key.get("private_key_retained") is not False:
        raise SystemExit("cases receipts: the verifier key must be the offline demo key (is_production_publisher_key false, no private key)")
    businesses = {}
    for business in RECEIPT_BUSINESSES.values():
        folder = base / business
        receipts = {kind: {"file": rec, "sha256": _sha(folder / rec), "bytes": (folder / rec).stat().st_size, "payload": pay,
                           "expect": {"verdict": verdict, "gate_status": gate}}
                    for kind, (rec, pay, verdict, gate) in RECEIPT_EXPECT.items()}
        payloads = {name: {"sha256": _sha(folder / name), "bytes": (folder / name).stat().st_size}
                    for name in sorted({pay for _, pay, _, _ in RECEIPT_EXPECT.values()})}
        businesses[business] = {"receipts": receipts, "payloads": payloads}
    manifest = {
        "schema": "vericull.cases-receipts-manifest.v1",
        "receipt_schema": "vericull.family-gate-receipt.v5",
        "verifier_module": "/scripts/family-gates.js (src/family-gates.js, imports pointed at /scripts/)",
        "verifier_key": {
            "file": "demo_verifier_pubkey.json", "sha256": _sha(key_path),
            "demo_public_key_hex": key["demo_public_key_hex"], "is_production_publisher_key": False,
            "production_publisher_public_key_hex": key["production_publisher_public_key_hex"],
            "scope": "Offline demonstration verifier key. Its private seed was deleted after signing; it is not the production publisher key.",
        },
        "fixtures": "Deterministic Phase 20 reference and negative-control payloads, not live production telemetry.",
        "businesses": businesses,
    }
    (base / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def receipts_manifest_sha() -> str:
    return _sha(PUB / "cases" / "receipts" / "manifest.json")


def receipt_widget(lang: str, business: str) -> str:
    L = pick(lang)
    buttons = [
        ("pass", L("Verify PASS receipt", "PASS 영수증 검증"), "klab-btn klab-btn-primary"),
        ("gate_fail", L("Verify GATE_FAIL receipt", "GATE_FAIL 영수증 검증"), "klab-btn"),
        ("tampered", L("Body tamper (FAIL→PASS)", "본문 변조(FAIL→PASS)"), "klab-btn klab-btn-fault"),
        ("tampered_sig", L("Signature tamper", "서명 변조"), "klab-btn klab-btn-fault"),
    ]
    row = "".join(f'<button type="button" class="{cls}" data-receipt-kind="{kind}" disabled>{label}</button>' for kind, label, cls in buttons)
    return f"""
          <div class="case-verify" data-receipt-business="{business}">
            <p class="case-verify-title">{L(f"Re-verify the signed <code>{business}</code> v5 receipt in this browser: WebCrypto Ed25519, JCS, payload hash and gate replay. Offline demo key, not the production publisher key.", f"서명된 <code>{business}</code> v5 영수증을 이 브라우저에서 다시 검증합니다: WebCrypto Ed25519, JCS, payload 해시, 관문 재실행. 운영 발행 키가 아닌 오프라인 시연 키입니다.")}</p>
            <div class="case-verify-actions">{row}</div>
            <pre class="klab-out case-verify-out" aria-live="polite"></pre>
          </div>"""


def receipts_band(lang: str) -> str:
    L = pick(lang)
    key = json.loads((PUB / "cases" / "receipts" / "demo_verifier_pubkey.json").read_text(encoding="utf-8"))
    demo, prod = key["demo_public_key_hex"], key["production_publisher_public_key_hex"]
    return f"""    <section class="dom-band" id="case-receipts" aria-labelledby="case-receipts-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL · {L("V5 FAMILY GATE RECEIPTS", "V5 패밀리 게이트 영수증")} · <span class="ember-inline">ED25519 · WEBCRYPTO</span></p>
        <h2 class="heading" id="case-receipts-title">{L("Six business cards carry a signed receipt you can check here", "사업 카드 6개의 서명 영수증을 여기서 직접 검증합니다")}</h2>
        <p class="body-sm mt-8">{L("PRO SE, AEGIS, Testied, Corvel, APOSTOLUS and RISCON account each carry four receipts from the real vericull family-gate: a PASS, a signed GATE_FAIL for a rule violation, a body forged from FAIL to PASS, and a signature with one changed nibble. The buttons fetch them from this site, check each file against the SHA-256 manifest, then run three steps in the browser: Ed25519 over the JCS form (the same src/family-gates.js the Worker runs), the payload hash against the signed input_sha256, and the gate run again on the payload. A forged body or signature is rejected as SIGNATURE_INVALID.", "PRO SE, AEGIS, Testied, Corvel, APOSTOLUS, RISCON account 카드마다 실제 vericull family-gate가 낸 영수증 4개가 있습니다: PASS, 규칙 위반을 서명한 GATE_FAIL, FAIL을 PASS로 고친 본문 변조, 서명 1니블 변조입니다. 검증 항목을 클릭하면 이 사이트에서 파일을 받아 SHA-256 매니페스트와 대조한 뒤 브라우저에서 세 단계를 실행합니다: JCS 형식에 대한 Ed25519 검증(Worker와 같은 src/family-gates.js), 서명된 input_sha256과 payload 해시 대조, payload로 관문 다시 실행. 본문이나 서명을 고친 영수증은 SIGNATURE_INVALID로 거부합니다.")}</p>
        <p class="body-sm mt-8 case-key-boundary" id="case-receipts-manifest" data-sha256="{receipts_manifest_sha()}">{L(f"Key boundary: these receipts are signed with an offline demonstration key, <code>{demo[:16]}…</code> (<code>is_production_publisher_key: false</code>, private seed deleted after signing). It is separate from the production publisher key <code>{prod[:8]}…</code>, which signs releases and never signed these. The payloads are deterministic Phase 20 reference and negative-control fixtures, not live customer data. Manifest: ", f"키 경계: 이 영수증은 오프라인 시연 검증키 <code>{demo[:16]}…</code>(<code>is_production_publisher_key: false</code>, 서명 후 비밀 시드 삭제)로 서명했습니다. 릴리스를 서명하는 운영 발행 키 <code>{prod[:8]}…</code>와 분리되어 있으며 운영 키는 이 영수증에 서명하지 않았습니다. payload는 Phase 20 기준·음성 대조용 결정론적 자료이고 실제 고객 자료가 아닙니다. 매니페스트: ")}<a href="/cases/receipts/manifest.json">/cases/receipts/manifest.json</a> (SHA-256 <code>{receipts_manifest_sha()[:16]}…</code>).</p>
      </div>
    </section>"""


def tiers_band(lang: str) -> str:
    L = pick(lang)
    tiers = [
        ("tier-1", L("Tier 1 · open source", "1계층 · 소스 공개"),
         L("Verifiers and sealers, 100% source: the Vericull verifier in three runtimes (C11, Python, JavaScript), the independent Core 24 C11 KKT verifier, the four PQC tools, and the Sillok verification rules. Anyone can rebuild them and check our receipts without us.", "검증기와 봉인기는 소스를 모두 공개합니다: 세 실행 환경(C11·Python·JavaScript)의 Vericull 검증기, 독립 Core 24 C11 KKT 검증기, PQC 도구 4종, 실록 검증 규약. 누구나 다시 빌드해 우리 없이 영수증을 확인할 수 있습니다.")),
        ("tier-2", L("Tier 2 · hash first, three forms", "2계층 · 해시 우선 공개, 세 가지 형태"),
         L("SHA-256 is published first, in three different forms. (a) Compiled binaries, frozen source closed: Core 24 v6.8 and Core 21 Rev 3 ship as .wasm, and this browser runs only the bytes whose hash it has just checked; their C++20 engine source is not published. (b) A browser-run bundle, source readable: DomainRE v0.10.0 ships its readable pure-Python engine in engine.zip alongside the separately loaded Capstone WASM disassembler, run here through Pyodide; the Python files inside engine.zip match the frozen hashes, so this source is not closed. (c) Records and external links only: the GALENOS C11 kernel is shown through its verification records and links; it does not run in this browser.",
           "SHA-256을 먼저 공개하며 형태는 세 가지입니다. (가) 컴파일본, 동결 소스 비공개: Core 24 v6.8과 Core 21 Rev 3은 .wasm으로 내보내고, 이 브라우저는 방금 해시를 확인한 바로 그 바이트만 실행합니다. C++20 엔진 소스는 공개하지 않습니다. (나) 브라우저 실행 묶음, 소스 공개: DomainRE v0.10.0은 순수 Python 엔진을 담은 engine.zip과 별도로 내려받는 Capstone WASM 명령어 디코더를 이 브라우저에서 Pyodide로 함께 실행합니다. 안의 Python 파일은 그대로 읽을 수 있고 동결 해시와 일치하므로 이 소스는 비공개가 아닙니다. (다) 기록과 외부 링크만: GALENOS C11 커널은 검증 기록과 링크로 보여 주며 이 브라우저에서 실행하지 않습니다.")),
        ("tier-3", L("Tier 3 · zero bytes out", "3계층 · 0바이트 비공개"),
         L("Private source data and strategy never leave: 0 bytes are published. What is shown instead is the wall itself: the OS Seatbelt denial, HSM signing receipts over digests only, and BLOCK records when a gate refuses.", "비공개 원료와 전략은 0바이트도 공개하지 않습니다. 대신 차단 장치 자체를 공개합니다: 운영체제 Seatbelt 차단, 다이제스트만 서명한 HSM 영수증, 관문이 거부한 BLOCK 기록.")),
    ]
    cells = "\n".join(f"""          <article class="case-tier" id="{tid}">
            <h3 class="heading-sm">{title}</h3>
            <p class="body-sm">{text}</p>
          </article>""" for tid, title, text in tiers)
    return f"""    <section class="dom-band" id="case-tiers" aria-labelledby="case-tiers-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL · {L("TIERED OPENNESS", "3계층 공개 정책")}</p>
        <h2 class="heading" id="case-tiers-title">{L("What is open, what ships compiled, and what never leaves", "공개하는 것, 컴파일본만 내는 것, 내보내지 않는 것")}</h2>
        <div class="case-tier-grid">
{cells}
        </div>
      </div>
    </section>"""


def cohort_governance_band(lang: str) -> str:
    L = pick(lang)
    doc = json.loads((PUB / "cases" / "cohort-governance.json").read_text(encoding="utf-8"))
    cohorts = {c["cohort_id"]: c for c in doc["cohorts"]}
    o3, ad, pn, tuh, epad, nacc = (
        cohorts["oasis3"],
        cohorts["adni"],
        cohorts["physionet"],
        cohorts["tuh_eeg"],
        cohorts["epad"],
        cohorts["nacc"],
    )
    gov = doc["governance_ledger"]
    head = "".join(
        f'<th scope="col">{c}</th>'
        for c in (
            L("Cohort & DUA", "코호트·약관"),
            L("Files & SHA-256", "파일·SHA-256"),
            L("Access & lock boundary", "접근·잠금 경계"),
            L("Aggregate output & verdict", "집계 결과와 판정"),
        )
    )
    o3_ev, ad_ev = o3["evaluation"], ad["evaluation"]
    rows = f"""            <tr>
              <td data-label="{L('Cohort & DUA', '코호트·약관')}"><strong>OASIS-3</strong><br>{L('Used under the OASIS Data Use Agreement Terms July 2025 (2026-12-08). Tabular-first policy: no bulk raw MRI/PET download.', 'OASIS-3 자료 이용 약관(2025년 7월판) 아래 확보(2026-12-08). 표 자료 우선 정책으로 원시 MRI·PET 일괄 수집 없음.')}</td>
              <td data-label="{L('Files & SHA-256', '파일·SHA-256')}">{L(f"{o3['files_verified']}/{o3['files_total']} tabular files ({o3['total_bytes']:,} B) SHA-256 matched; {o3['cataloged_subjects']:,} subjects cataloged.", f"표 자료 {o3['files_verified']}/{o3['files_total']}개 파일({o3['total_bytes']:,} B) SHA-256 {o3['files_verified']}/{o3['files_total']} 일치. 목록 정리 대상 {o3['cataloged_subjects']:,}명.")}</td>
              <td data-label="{L('Access & lock boundary', '접근·잠금 경계')}">{L(f"Locked unread (0 B read) in v1 (seq 3878), then v2 (seq 3881): {o3['holdout_v2_sealed_subjects']:,} sealed (20%) / {o3['holdout_v2_dev_subjects']:,} dev (80%).", f"열람 전(0바이트 미열람) 1판(seq 3878) 구조 잠금 뒤 2판(seq 3881)에서 {o3['holdout_v2_sealed_subjects']:,}명(20%) 봉인, {o3['holdout_v2_dev_subjects']:,}명(80%) 개발 구간 분리.")}</td>
              <td data-label="{L('Aggregate output & verdict', '집계 결과와 판정')}">{L(f"2026-12-08 external cross-sectional CDR check (n = {o3_ev['subjects_n']:,}, {o3_ev['visits_n']:,} visits, PET unused, frozen OASIS-2 model with zero retraining): AUROC {o3_ev['auroc']:.4f} (95% CI {o3_ev['auroc_ci95'][0]:.4f}–{o3_ev['auroc_ci95'][1]:.4f}), ECE {o3_ev['ece']:.4f}, Brier {o3_ev['brier']:.4f}, integrity gate {o3_ev['integrity_gate']}, raw ID leaks {o3_ev['raw_id_leaks']}. Verdict: <code>{o3_ev['verdict']}</code> (rank transfer observed; calibration degraded, clinical use held).", f"2026-12-08 외부 동시점 CDR 평가(n = {o3_ev['subjects_n']:,}명, {o3_ev['visits_n']:,}방문, PET 미사용, OASIS-2 동결 모델 재학습 없음): AUROC {o3_ev['auroc']:.4f}(95% CI {o3_ev['auroc_ci95'][0]:.4f}~{o3_ev['auroc_ci95'][1]:.4f}), ECE {o3_ev['ece']:.4f}, Brier {o3_ev['brier']:.4f}, 무결성 관문 {o3_ev['integrity_gate']}, 원시 ID 유출 {o3_ev['raw_id_leaks']}건. 판정: <code>{o3_ev['verdict']}</code>(순위 전이는 확인됐으나 보정이 무너져 임상 적용 보류).")}</td>
            </tr>
            <tr>
              <td data-label="{L('Cohort & DUA', '코호트·약관')}"><strong>ADNI</strong><br>{L(f"Access approved on {ad['approved_date_kst']} (USC LONI IDA; full unrestricted academic access confirmed 2026-12-10; download date: {ad['download_date_kst']}). No bulk raw MRI/PET download.", f"ADNI 자료 이용 승인({ad['approved_date_kst']}, USC LONI IDA, 2026-12-10 전면 학술 접근 확인, 내려받은 일자 {ad['download_date_kst']}). 원시 MRI·PET 일괄 수집 없음.")}</td>
              <td data-label="{L('Files & SHA-256', '파일·SHA-256')}">{L(f"{ad['files_verified']}/{ad['files_total']} official Study Files ({ad['total_bytes']:,} B / 679.73 MiB: {ad['file_breakdown']['tabular_csv']} tabular, {ad['file_breakdown']['data_dictionaries']} dictionaries, {ad['file_breakdown']['methods_pdfs']} methods PDFs) SHA-256 matched (manifest <code>{ad['sha256_manifest_digest'][:8]}…</code>).", f"공식 Study Files {ad['files_verified']}/{ad['files_total']}개 파일({ad['total_bytes']:,} B / 679.73 MiB: 표 {ad['file_breakdown']['tabular_csv']}개, 자료 사전 {ad['file_breakdown']['data_dictionaries']}개, 방법 문서 {ad['file_breakdown']['methods_pdfs']}개) SHA-256 {ad['files_verified']}/{ad['files_total']} 일치(매니페스트 SHA-256 <code>{ad['sha256_manifest_digest'][:8]}…</code>).")}</td>
              <td data-label="{L('Access & lock boundary', '접근·잠금 경계')}">{L(f"Locked unread in v1 (seq 3878, {ad['cataloged_subjects']:,} subjects), then v2 (seq 3881, v1 unmodified): {ad['holdout_v2_non_cdr_sealed_subjects']:,} non-CDR stratified sealed (30%) / {ad['holdout_v2_non_cdr_dev_subjects']:,} dev (70%).", f"열람 전 1판(seq 3878, {ad['cataloged_subjects']:,}명) 잠금 뒤 2판(seq 3881, 1판 불변 보존)에서 비-CDR 라벨 묶음 {ad['holdout_v2_non_cdr_sealed_subjects']:,}명(30%) 층화 봉인, {ad['holdout_v2_non_cdr_dev_subjects']:,}명(70%) 개발 구간 분리.")}</td>
              <td data-label="{L('Aggregate output & verdict', '집계 결과와 판정')}">{L(f"2026-12-09 Attempt #1 one-shot external conversion survival grade (n = {ad_ev['subjects_n']:,}, {ad_ev['events_n']:,} events, PET/CSF unused, raw IDs 0, seq 3697): exceeded 5/6 baselines (CatBoost, RSF, DeepSurv, XGBoost, LightGBM) and met calibration bars (IBS {ad_ev['ibs']:.6f} ≤ {ad_ev['ibs_threshold']:.6f}, 36m ECE {ad_ev['ece_36m']:.6f} ≤ {ad_ev['ece_36m_threshold']:.2f}), but missed primary C1 bar against Cox L2 ({ad_ev['baseline_cox_l2_c']:.6f}) at Harrell C {ad_ev['harrell_c']:.6f} (delta {ad_ev['delta_c']:+.6f}, 95% CI {ad_ev['delta_c_ci95'][0]:+.6f} to {ad_ev['delta_c_ci95'][1]:+.6f}). Verdict: <code>{ad_ev['verdict']}</code> (sample consumed; unaltered miss kept).", f"2026-12-09 1회차 단판 외부 전환 예측 채점(n = {ad_ev['subjects_n']:,}명, 사건 {ad_ev['events_n']:,}건, PET·CSF 미사용, 원시 ID 0건, seq 3697): 비교 모델 6개 중 5개(CatBoost·RSF·DeepSurv·XGBoost·LightGBM)를 앞서고 보정 기준(IBS {ad_ev['ibs']:.6f} ≤ {ad_ev['ibs_threshold']:.6f}, 36개월 ECE {ad_ev['ece_36m']:.6f} ≤ {ad_ev['ece_36m_threshold']:.2f})을 충족했으나 Cox L2({ad_ev['baseline_cox_l2_c']:.6f}) 대비 Harrell C {ad_ev['harrell_c']:.6f}(차 {ad_ev['delta_c']:+.6f}, 95% CI {ad_ev['delta_c_ci95'][0]:+.6f}~{ad_ev['delta_c_ci95'][1]:+.6f})로 주 기준 미달. 판정: <code>{ad_ev['verdict']}</code>(표본 소모 처리, 원형 보존).")}</td>
            </tr>
            <tr>
              <td data-label="{L('Cohort & DUA', '코호트·약관')}"><strong>PhysioNet (MIT LCP)</strong><br>{L(f"Credentialed access approved on {pn['approved_date_kst']} (DUA 1.5.0 signed on 8 credentialed releases: MIMIC-IV 3.1, MIMIC-IV-ED 2.2, MIMIC-IV-Note 2.2, eICU-CRD 2.0, MIMIC-III 1.4, BRSET 1.0.0, MIMIC-CXR-JPG 2.1.0, MIMIC-CXR 2.1.0; plus 2 open ODbL 1.0 waveform releases).", f"자격 접근 승인({pn['approved_date_kst']}, DUA 1.5.0 서명 8종: MIMIC-IV 3.1·MIMIC-IV-ED 2.2·MIMIC-IV-Note 2.2·eICU-CRD 2.0·MIMIC-III 1.4·BRSET 1.0.0·MIMIC-CXR-JPG 2.1.0·MIMIC-CXR 2.1.0 및 개방 ODbL 파형 2종).")}</td>
              <td data-label="{L('Files & SHA-256', '파일·SHA-256')}">{L(f"Tier-1 tabular/notes/reports/metadata {pn['tier1_files_verified']}/{pn['tier1_files_total']} SHA-256 matched (credentialed 121/121, open 8/8). Tier-2 verified as of {pn['tier2_verified_as_of_kst']}: MIMIC4WDB 14,613/14,613 (13.73 GB), BRSET 16,268/16,268 (16.71 GB), MIMIC-IV-ECG 1,601,076/1,601,076 (97.07 GB); MIMIC-CXR-JPG (612.39 GB) SHA-256 check in progress.", f"1계층 표·노트·판독문·메타 {pn['tier1_files_verified']}/{pn['tier1_files_total']}개 SHA-256 일치(자격 121/121, 개방 8/8). 2계층({pn['tier2_verified_as_of_kst']} 기준): MIMIC4WDB 14,613/14,613(13.73 GB), BRSET 16,268/16,268(16.71 GB), MIMIC-IV-ECG 1,601,076/1,601,076(97.07 GB) 검증 완료. MIMIC-CXR-JPG(612.39 GB) SHA-256 대조 진행 중.")}</td>
              <td data-label="{L('Access & lock boundary', '접근·잠금 경계')}">{L("Authorized applicant only; redistribution and re-identification prohibited; PhysioNet LLM Responsible Use Policy enforced (0 patient rows, notes, or images transmitted to hosted LLMs; domestic isolated processing). Recorded at seq 4494 and seq 4509.", "승인 본인 한정 접근, 재배포·재식별 금지, PhysioNet LLM 책임 이용 지침 준수(호스팅 LLM에 환자 행·노트·영상 0바이트 입력, 국내 격리 환경 처리). 실록 seq 4494·seq 4509 기록.")}</td>
              <td data-label="{L('Aggregate output & verdict', '집계 결과와 판정')}">{L("<code>LOCKED_PENDING_GRADE</code>: models, features, thresholds, and HOLD rules were SHA-256 locked before full MIMIC-IV access. No credentialed MIMIC/eICU evaluation metric published yet.", "<code>LOCKED_PENDING_GRADE</code>: MIMIC-IV 전체 열람 전 모델·특징·임계값·HOLD 규칙을 SHA-256 잠금 완료. 자격 MIMIC·eICU 외부 채점 수치는 아직 공개 전입니다.")}</td>
            </tr>
            <tr>
              <td data-label="{L('Cohort & DUA', '코호트·약관')}"><strong>TUH EEG Corpus</strong><br>{L(f"Approved by Temple University NEDC on {tuh['approved_date_kst']} (Access Form v6.0; non-commercial research and technology development only; delete on completion).", f"Temple University NEDC 접근 승인({tuh['approved_date_kst']}, Access Form v6.0, 비상업 연구·기술개발 한정, 종료 후 삭제 의무).")}</td>
              <td data-label="{L('Files & SHA-256', '파일·SHA-256')}">{L(f"ED25519 rsync connectivity check passed on {tuh['access_test_date_kst']} (<code>TEST</code> {tuh['test_file_bytes']} B, SHA-256 <code>{tuh['test_file_sha256'][:8]}…</code>). Bulk EEG corpus (TUEG/TUAB/TUSZ) not downloaded yet.", f"{tuh['access_test_date_kst']} ED25519 키 rsync 접속 시험 통과(<code>TEST</code> {tuh['test_file_bytes']} B, SHA-256 <code>{tuh['test_file_sha256'][:8]}…</code>). 본 EEG 자료집(TUEG·TUAB·TUSZ)은 일괄 수령 전입니다.")}</td>
              <td data-label="{L('Access & lock boundary', '접근·잠금 경계')}">{L("No third-party sharing, no credential sharing, no re-identification; older releases deleted on upgrade; controlled corpus excluded from Sillok wallet neural_bci test vectors. Recorded at seq 4375.", "제3자 제공·접속 정보 공유·재식별 금지, 이전 판 삭제 의무. 통제 자료집은 실록 지갑 neural_bci 시험 벡터에서 제외합니다. 실록 seq 4375 기록.")}</td>
              <td data-label="{L('Aggregate output & verdict', '집계 결과와 판정')}">{L("<code>ACCESS_VERIFIED</code>: selective benchmark subset (TUAB/TUSZ/TUEV) staging awaits pre-registered evaluation lock. No TUH EEG score published yet.", "<code>ACCESS_VERIFIED</code>: 선별 벤치마크 부분집합(TUAB·TUSZ·TUEV) 수령은 사전 잠금 규칙 확정 뒤 진행합니다. TUH EEG 점수는 아직 공개 전입니다.")}</td>
            </tr>
            <tr>
              <td data-label="{L('Cohort & DUA', '코호트·약관')}"><strong>EPAD LCS v.IMI</strong><br>{L(f"Data access request granted on {epad['approved_date_kst']} via AD Workbench / ADDI (tabular EPAD LCS V.IMI release; non-commercial).", f"AD Workbench / ADDI 요청 승인({epad['approved_date_kst']}, EPAD LCS V.IMI 표 자료, 비상업 연구 한정).")}</td>
              <td data-label="{L('Files & SHA-256', '파일·SHA-256')}">{L("Zero local download. Analysis runs inside an isolated 16-week AD Workbench remote Linux workspace once provisioned.", "로컬 내려받기 0바이트. 분석은 16주 AD Workbench 원격 Linux 격리 작업 공간 안에서만 실행합니다.")}</td>
              <td data-label="{L('Access & lock boundary', '접근·잠금 경계')}">{L("Workspace creation held until analysis code, splits, and scoring gates are sealed (seq 4066). No participant-level rows or trained weights leave the workspace; cells &lt; 10 suppressed; no pooling with other cohorts.", "분석 코드·분할·채점 규칙 고정 전까지 작업 공간 개설 보류(seq 4066). 참가자 행·학습 가중치 반출 0건, 10명 미만 항목 제외, 타 코호트 병합 금지.")}</td>
              <td data-label="{L('Aggregate output & verdict', '집계 결과와 판정')}">{L("<code>GRANTED_WORKSPACE_HELD</code>: awaiting pre-registered European preclinical/prodromal calibration analysis inside AD Workbench. No EPAD metric published yet.", "<code>GRANTED_WORKSPACE_HELD</code>: AD Workbench 내부 사전 등록 보정 분석 대기 중입니다. EPAD 수치는 아직 공개 전입니다.")}</td>
            </tr>
            <tr>
              <td data-label="{L('Cohort & DUA', '코호트·약관')}"><strong>NACC (#20949) &amp; ADSP-PHC</strong><br>{L(f"Approved and received on {nacc['approved_date_kst']} (NACC September 2026 freeze commercial-consent subset + ADSP-PHC February 2026 harmonized release ng00067.v20).", f"승인 및 수령 완료({nacc['approved_date_kst']}, NACC 2026년 9월 동결판 상업 공유 동의 묶음 및 ADSP-PHC 2026년 2월 통합판 ng00067.v20).")}</td>
              <td data-label="{L('Files & SHA-256', '파일·SHA-256')}">{L(f"{nacc['files_verified']}/{nacc['files_total']} files ({nacc['total_bytes']:,} B) verified against server sizes and SHA-256 locked: {nacc['qaf_files']} Quick-Access files ({nacc['qaf_bytes']:,} B, incl. UDS {nacc['uds_rows']:,} rows × {nacc['uds_columns']:,} cols) + {nacc['adsp_phc_files']} ADSP-PHC archive ({nacc['adsp_phc_bytes']:,} B).", f"{nacc['files_verified']}/{nacc['files_total']}개 파일({nacc['total_bytes']:,} B) 서버 크기 일치 및 SHA-256 고정: Quick-Access {nacc['qaf_files']}개({nacc['qaf_bytes']:,} B, UDS {nacc['uds_rows']:,}행 × {nacc['uds_columns']:,}열 포함) + ADSP-PHC {nacc['adsp_phc_files']}개({nacc['adsp_phc_bytes']:,} B).")}</td>
              <td data-label="{L('Access & lock boundary', '접근·잠금 경계')}">{L("Stored read-only with row values unread pending pre-read holdout sealing (seq 4261). Abstracts and manuscripts submit through Publish with NACC Data with required NACC and ADSP-PHC grant citations.", "읽기 전용 보관 중이며 행 값은 열람 전 잠금 분할 완료 전까지 미열람 상태입니다(seq 4261). 초록·학술 원고 제출 시 Publish with NACC Data 등록과 NACC·ADSP-PHC 과제 사사를 따릅니다.")}</td>
              <td data-label="{L('Aggregate output & verdict', '집계 결과와 판정')}">{L("<code>RECEIVED_UNREAD</code>: awaiting pre-read per-subject holdout seal before external evaluation. No NACC metric published yet.", "<code>RECEIVED_UNREAD</code>: 피험자 단위 열람 전 잠금 분할을 마친 뒤 외부 평가를 진행합니다. NACC 수치는 아직 공개 전입니다.")}</td>
            </tr>"""
    pending_items = "\n".join(
        f"""            <li><strong>{html.escape(p['name'])}</strong> ({html.escape(p['status'])}, {html.escape(p['submitted_date_kst'])}) · {html.escape(p['note'])}</li>"""
        for p in doc["pending_review_cohorts"]
    )
    anchors = "\n".join(
        f"""            <li><code>seq {a['seq']}</code> ({html.escape(a['kind'])}, {html.escape(a['ts_utc'])}) · <code>{html.escape(a['role'])}</code> · line_sha256 <code>{a['line_sha256']}</code> · {html.escape(a['artifact_name'])} ({a['artifact_bytes']:,} B, sha256 <code>{a['artifact_sha256']}</code>)</li>"""
        for a in doc["sillok_anchors"]
    )
    extra_anchors = "\n".join(
        f"""            <li><code>seq {a['seq']}</code> ({html.escape(a['kind'])}, {html.escape(a['ts_utc'])}) · <code>{html.escape(a['role'])}</code> · line_sha256 <code>{a['line_sha256']}</code></li>"""
        for a in doc["additional_cohort_anchors"]
    )
    return f"""    <section class="dom-band" id="cohort-governance" aria-labelledby="cohort-governance-title">
      <div class="wrap">
        <p class="eyebrow">GALENOS · VERICULL · {L("APPROVED EXTERNAL COHORT GOVERNANCE", "승인 외부 코호트 취급 기록")} · <span class="ember-inline">{L("6 APPROVED · 2 ACTIVE CLINICAL REVIEWS · PRE-READ LOCK", "6개 승인 · CPAD·Vivli 심사 중 · 사전 잠금")}</span></p>
        <h2 class="heading" id="cohort-governance-title">{L("Approved external cohort handling (OASIS-3, ADNI, PhysioNet, TUH EEG, EPAD, NACC) and pending reviews", "승인 외부 코호트 6개(OASIS-3 · ADNI · PhysioNet · TUH EEG · EPAD · NACC) 취급 기록과 심사 현황")}</h2>
        <p class="body-sm mt-8" id="cohort-governance-intro">{L(f"This record documents data-handling governance and audit provenance for six approved controlled cohorts under GALENOS (OASIS-3, ADNI, PhysioNet, TUH EEG, EPAD LCS v.IMI, and NACC #20949 + ADSP-PHC). Data access approval states permission to use data, not endorsement or evaluation of results. Zero participant-level rows, zero subject IDs, zero cells with n &lt; 10, zero raw clinical imagery, and zero model weights are published. Data Use Agreement constraints (<code>redistribution_prohibited</code>, <code>public_ai_input_prohibited</code>, <code>commercial_model_weights_allowed: false</code>, OASIS-3 re-identification and facial-reconstruction ban, 30-day prior Avid review if AV45/AV1451 PET is used, and PhysioNet LLM Responsible Use Policy) are pinned in <code>{gov['file_name']}</code> (SHA-256 <code>{gov['file_sha256'][:8]}…</code>). None of these controlled cohorts is used as input, demonstration data, or test vectors in Sillok wallet <code>bio_dna_vein</code> or <code>neural_bci</code> gates.", f"이 절은 GALENOS 연구에서 접근 승인을 받은 외부 통제 코호트 6개(OASIS-3·ADNI·PhysioNet·TUH EEG·EPAD LCS v.IMI·NACC #20949 및 ADSP-PHC)의 취급 관리와 감사 기록만 공개합니다. 자료 이용 승인은 접근 권한에 대한 사실이며 연구 결과에 대한 평가나 보증이 아닙니다. 참가자 단위 행, 피험자 ID, 10명 미만 항목, 원시 임상 영상, 모델 가중치는 0바이트로 포함하지 않습니다. 각 약관 조건(재배포 금지, 공개 AI 입력 금지, 상업용 모델 가중치 비허용, OASIS-3 재식별·안면 복원 금지, AV45·AV1451 PET 사용 시 30일 전 검토 조건, PhysioNet LLM 책임 이용 지침)을 거버넌스 원장(<code>{gov['file_name']}</code>, SHA-256 <code>{gov['file_sha256'][:8]}…</code>)에 고정했습니다. 이 통제 코호트들은 실록 지갑의 <code>bio_dna_vein</code>·<code>neural_bci</code> 관문 입력·시연·시험 벡터로 쓰지 않습니다.")}</p>
        <table class="dom-table" id="cohort-governance-table">
          <thead><tr>{head}</tr></thead>
          <tbody>
{rows}
          </tbody>
        </table>
        <div class="mt-8" id="cohort-pending-reviews">
          <p class="body-sm"><strong>{L("Applications currently under committee review (0 files acquired):", "현재 기관 심사 중인 추가 신청(수령 파일 0건):")}</strong> {L("CPAD V2 (C-Path CODR, submitted 2026-12-11, seq 4071), Vivli (#00018544 · #00018551, submitted 2026-12-12, supplement 2026-12-13, seq 4491), and NSRR (#31728, resubmitted 2026-12-08).", "CPAD V2(C-Path CODR, 2026-12-11 제출, seq 4071), Vivli(#00018544·#00018551, 2026-12-12 제출·2026-12-13 보충, seq 4491), NSRR(#31728, 2026-12-08 재제출)은 심사 결과를 기다리고 있습니다.")}</p>
          <details class="dom-files mt-8">
            <summary>{L("Pending review ledger details (CPAD · Vivli · NSRR)", "심사 중 코호트 상세 목록 (CPAD · Vivli · NSRR)")}</summary>
            <ul class="dom-list" lang="en">
{pending_items}
            </ul>
          </details>
        </div>
        <details class="dom-files mt-8" id="cohort-sillok-anchors">
          <summary>{L("Public Sillok anchors (seq · line_sha256) and 8-item pre-publication checklist", "공개 실록 고정값(seq · line_sha256)과 8항목 게재 전 점검표")}</summary>
          <ul class="dom-list">
{anchors}
{extra_anchors}
          </ul>
          <p class="body-sm mt-8">{L("An 8-item pre-publication checklist verified against Data Use Agreements (0 participant-level records, cells &lt; 10 suppressed, verbatim attribution/citation, download date recorded, 30-day AV45/AV1451 review check, separation from pricing/commercial solicitation, and weights withheld) is sealed at Sillok seq 3884. How to check: open https://sillok.risconlabs.com/api/chain and compare <code>lineSha256</code> at each seq with the hashes above. Governance ledger: ", "약관 원문을 대조한 8항목 게재 전 점검표(참가자 수준 자료 0건, 10명 미만 항목 제외, 출처·감사·인용 원문 표기, 내려받은 일자 기록, AV45·AV1451 30일 전 검토 조건, 가격·판매·문의 분리, 가중치 비공개)를 실록 seq 3884에 고정했습니다. 확인 방법: https://sillok.risconlabs.com/api/chain에서 각 seq의 API 필드 <code>lineSha256</code>과 대조합니다. 기록 파일: ")}<a href="/cases/cohort-governance.json">/cases/cohort-governance.json</a>.</p>
        </details>
        <div id="cohort-attributions">
          <p class="body-sm mt-8" id="cohort-attribution-oasis3"><strong>{L("OASIS-3 Acknowledgment &amp; Citation (DUA Terms July 2025, Clause 7; AV45/AV1451 PET unused in 2026-12-08 evaluation):", "OASIS-3 약관 7항 감사·인용 원문(2026-12-08 평가에 AV45·AV1451 PET 미사용):")}</strong> <span lang="en">{html.escape(o3['attribution']['acknowledgment_verbatim'])} Citation: <a href="{html.escape(o3['attribution']['citation_doi'])}" target="_blank" rel="noopener noreferrer">{html.escape(o3['attribution']['citation_doi'])}</a>.</span></p>
          <p class="body-sm mt-8" id="cohort-attribution-adni"><strong>{L("ADNI Acknowledgment &amp; Funding (DUA Short-Form; full manuscripts require prior ADNI DPC review and complete DUA funding text):", "ADNI 약관 출처·재원 원문(긴 학술 원고 제출 시 ADNI DPC 사전 검토 및 전체 재원 문구 적용):")}</strong> <span lang="en">{html.escape(ad['attribution']['acknowledgment_verbatim'])} {html.escape(ad['attribution']['funding_verbatim'])}</span></p>
          <p class="body-sm mt-8" id="cohort-attribution-nacc"><strong>{L("NACC &amp; ADSP-PHC Acknowledgment:", "NACC · ADSP-PHC 약관 출처·재원 원문:")}</strong> <span lang="en">{html.escape(nacc['attribution']['adsp_phc_verbatim'])} {html.escape(nacc['attribution']['nacc_note'])}</span></p>
          <p class="body-sm mt-8" id="cohort-attribution-epad-tuh"><strong>{L("EPAD LCS v.IMI &amp; TUH EEG Mandatory Citations:", "EPAD LCS v.IMI · TUH EEG 필수 인용 원문:")}</strong> <span lang="en">EPAD LCS ({html.escape(epad['attribution']['clinicaltrials_id'])}, <a href="{html.escape(epad['attribution']['dataset_doi'])}" target="_blank" rel="noopener noreferrer">{html.escape(epad['attribution']['dataset_doi'])}</a>; {html.escape(epad['attribution']['funding_note'])}) · TUH EEG: {html.escape(tuh['mandatory_citation'])}. PhysioNet LLM policy: <a href="{html.escape(pn['llm_policy_url'])}" target="_blank" rel="noopener noreferrer">{html.escape(pn['llm_policy_url'])}</a>.</span></p>
        </div>
      </div>
    </section>"""


def pqc_vaults_band(lang: str) -> str:
    L = pick(lang)
    doc = json.loads((PUB / "cases" / "vericull-sota-record.json").read_text(encoding="utf-8"))
    v1, v2 = doc["vaults"][0], doc["vaults"][1]
    head = "".join(
        f'<th scope="col">{c}</th>'
        for c in (
            L("Vault tier & spec", "금고 계층·규격"),
            L("Cryptographic architecture", "암호 구조"),
            L("Verified measurements & gates", "실측 근거·적용 관문"),
            L("Limits & boundaries", "한계와 경계"),
        )
    )
    rows = f"""            <tr>
              <td data-label="{L('Vault tier & spec', '금고 계층·규격')}"><strong>{html.escape(L(v1['name_en'], v1['name_ko']))}</strong><br><code>{html.escape(v1['tier'])} · {html.escape(v1['spec_id'])}</code><br><a href="https://wallet.risconlabs.com/" target="_blank" rel="noopener noreferrer">wallet.risconlabs.com</a> · <a href="https://sillok.risconlabs.com/" target="_blank" rel="noopener noreferrer">sillok.risconlabs.com</a></td>
              <td data-label="{L('Cryptographic architecture', '암호 구조')}">{L("ML-KEM-768 (NIST FIPS 203) + AES-256-GCM (deterministic AAD binding) + dual Ed25519 and selectable PQC signatures (ML-DSA-65 FIPS 204, SLH-DSA-SHAKE-128f/192s FIPS 205). On-chain Pure-EVM ML-DSA-44 verifier with a one-way Q-Day Kill-Switch.", "ML-KEM-768(NIST FIPS 203) + AES-256-GCM(결정론적 AAD 결합)과 Ed25519·PQC 이중 서명(ML-DSA-65 FIPS 204, SLH-DSA-SHAKE-128f·192s FIPS 205)을 결합합니다. 온체인 Pure-EVM ML-DSA-44 검증기와 단방향 Q-Day Kill-Switch를 포함합니다.")}</td>
              <td data-label="{L('Verified measurements & gates', '실측 근거·적용 관문')}">{L("Non-author Attempt #2 hostile audit PASS (seq 3830/3831; Attempt #1 miss kept at seq 3826): Pure-EVM ML-DSA-44 avg 834,112 gas (-30.08% vs ZKNox 1,192,929; -31.98% vs Fireblocks 1,226,311; 0 custom precompiles), 40/40 blind holdout, 45/45 on-chain NIST ACVP, Go WASM v2 8/8 win (3.21x–9.11x), Lean 4.36.0 MontgomerySWAR.lean 0 sorry. Active gates: <code>asset_peg</code>, <code>identity_sillok</code>, <code>testied_medical</code>, <code>prose_evidence</code>.", "비제작자 2회차 독립 적대 감사 PASS(seq 3830·3831, 1회차 미달 seq 3826 보존): Pure-EVM ML-DSA-44 834,112 gas(중위값 835,198 gas, ZKNox 1,192,929 대비 -30.08%, Fireblocks 1,226,311 대비 -31.98%, 커스텀 프리컴파일 0건), 블라인드 홀드아웃 40/40, 온체인 NIST ACVP 45/45, Go WASM v2 8/8 전승(3.21~9.11배), Lean 4.36.0 MontgomerySWAR.lean sorry 0건. 적용 관문: <code>asset_peg</code>, <code>identity_sillok</code>, <code>testied_medical</code>, <code>prose_evidence</code>.")}</td>
              <td data-label="{L('Limits & boundaries', '한계와 경계')}">{L("Gas measured on Anvil Cancun only; mainnet/L2 fee pricing, external third-party audit, Go WASM side-channel constant-time properties, and Chrome Web Store packaging are outside scope; source repository stays private.", "온체인 가스는 Anvil Cancun 실측 한정입니다. 메인넷·L2 수수료 단가, 외부 제3자 감사, Go WASM 부채널 상수시간성, Chrome Web Store 패키징은 미검증이며 소스 저장소는 비공개입니다.")}</td>
            </tr>
            <tr>
              <td data-label="{L('Vault tier & spec', '금고 계층·규격')}"><strong>{html.escape(L(v2['name_en'], v2['name_ko']))}</strong><br><code>{html.escape(v2['tier'])} · {html.escape(v2['spec_id'])}</code><br><a href="https://bio.sillok.risconlabs.com/" target="_blank" rel="noopener noreferrer">bio.sillok.risconlabs.com</a> · <a href="https://neural.sillok.risconlabs.com/" target="_blank" rel="noopener noreferrer">neural.sillok.risconlabs.com</a></td>
              <td data-label="{L('Cryptographic architecture', '암호 구조')}">{L("Designed for lifetime-irrevocable data even if lattice cryptography breaks later: mandatory hash-only SLH-DSA-SHAKE-192s (FIPS 205; lattice signatures fail-closed rejected), AES-256-GCM composed with XChaCha20-Poly1305 via HKDF-SHA-512 over ML-KEM-768 shared secret and a Tier-2 symmetric root key, constant-time GF(256) Shamir t-of-n recovery split (SILLOK-SHARD-V2), and cancelable salted HMAC-SHA-512 commitments.", "미래에 격자 암호가 약화되더라도 유전체·정맥·신경 같은 비가역 자료가 복호화되지 않도록 설계했습니다. 격자 비의존 해시 서명 SLH-DSA-SHAKE-192s(FIPS 205)를 강제하고, AES-256-GCM과 XChaCha20-Poly1305 이중 암호 캐스케이드를 HKDF-SHA-512(ML-KEM-768 공유비밀과 2계층 비밀 루트키 결합)로 구동하며, 상수시간 GF(256) Shamir t-of-n 분산 복구(SILLOK-SHARD-V2)와 취소 가능한 솔트 HMAC-SHA-512 약정을 적용합니다.")}</td>
              <td data-label="{L('Verified measurements & gates', '실측 근거·적용 관문')}">{L("Zero raw biometric, genomic, or neural bytes leave local custody. Active gates: <code>bio_dna_vein</code> and <code>neural_bci</code> (enforcing Write=0 stimulation-absent logs, firmware hash binding, and reproducible public test vectors from PhysioNet EEGMMIDB ODC-By v1.0). All 3 rounds of MV3 channel adversarial audits passed static and Chromium E2E checks.", "생체·유전체·신경 원본 파일은 0바이트도 외부로 전송하지 않습니다. 적용 관문: <code>bio_dna_vein</code>, <code>neural_bci</code>(출력 차단 Write=0 기록, 펌웨어 해시 결합, 공개 PhysioNet EEGMMIDB ODC-By v1.0 시험 벡터 검증). MV3 확장 통로 3차 적대 감사 보강 후 정적·Chromium E2E 검증을 통과했습니다.")}</td>
              <td data-label="{L('Limits & boundaries', '한계와 경계')}">{L("External revocation registry is not yet deployed. Performs cryptographic hash commitment and signature checks only (no biometric or neural identity matching). Controlled cohorts (ADNI, OASIS-3, PhysioNet credentialed, TUH EEG, EPAD, NACC) are never used.", "외부 폐기 등록부는 아직 구현 전입니다. 암호 해시 약정과 서명 검증만 수행하며 생체·신경 신원 판별 기능은 없습니다. ADNI·OASIS-3·PhysioNet 자격 자료·TUH EEG·EPAD·NACC 등 통제 코호트는 입력이나 시험 벡터로 쓰지 않습니다.")}</td>
            </tr>"""
    return f"""    <section class="dom-band" id="pqc-vaults" aria-labelledby="pqc-vaults-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL · SILLOK · {L("TWO-TIER CRYPTOGRAPHIC VAULTS", "2계층 암호화금고")} · <span class="ember-inline">{L("TIER 1 PQC · TIER 2 BEYOND-PQC", "1계층 양자내성 · 2계층 탈양자내성")}</span></p>
        <h2 class="heading" id="pqc-vaults-title">{L("Post-Quantum Cryptographic Vault and Beyond-PQC Irrevocable-Data Vault", "양자내성암호화금고와 탈양자내성암호화금고")}</h2>
        <p class="body-sm mt-8">{L("Sillok isolates six domain gates inside one local wallet and separates cryptographic custody into two tiers: Tier 1 combines NIST post-quantum lattice/hash standards with EVM verification, while Tier 2 protects lifetime-irrevocable records against future lattice breaks using hash-only signatures, dual-cipher cascades, and information-theoretic Shamir splitting. Machine-readable summary: ", "실록은 단일 로컬 지갑 안에서 6개 도메인 관문을 출처별로 격리하고 암호 금고를 두 계층으로 분리합니다. 1계층은 NIST 양자내성 표준과 온체인 검증을 결합하고, 2계층은 미래의 격자 암호 해독까지 대비해 해시 기반 서명·이중 암호 캐스케이드·정보이론적 Shamir 분할로 평생 비가역 자료를 보호합니다. 기록 파일: ")}<a href="/cases/vericull-sota-record.json">/cases/vericull-sota-record.json</a>.</p>
        <table class="dom-table" id="pqc-vaults-table">
          <thead><tr>{head}</tr></thead>
          <tbody>
{rows}
          </tbody>
        </table>
      </div>
    </section>"""


def sota_record_band(lang: str) -> str:
    L = pick(lang)
    doc = json.loads((PUB / "cases" / "vericull-sota-record.json").read_text(encoding="utf-8"))
    head_sota = "".join(
        f'<th scope="col">{c}</th>'
        for c in (
            L("Asset & scope", "자산·과제"),
            L("Pre-locked non-author result", "선봉인 비제작자 단판 실측"),
            L("Scope limits & prior misses", "범위 한계·선행 미달"),
            L("Public Sillok hash", "공개 실록 해시"),
        )
    )
    sota_rows = []
    for item in doc["sota_achieved"]:
        sota_rows.append(
            f"""            <tr>
              <td data-label="{L('Asset & scope', '자산·과제')}"><strong>{html.escape(L(item['name_en'], item['name_ko']))}</strong><br>{html.escape(L(item['scope_en'], item['scope_ko']))}<br><code>{html.escape(item['date'])} · {html.escape(item['visibility'])}</code></td>
              <td data-label="{L('Pre-locked non-author result', '선봉인 비제작자 단판 실측')}">{html.escape(L(item['result_en'], item['result_ko']))}</td>
              <td data-label="{L('Scope limits & prior misses', '범위 한계·선행 미달')}">{html.escape(L(item['limits_en'], item['limits_ko']))}</td>
              <td data-label="{L('Public Sillok hash', '공개 실록 해시')}"><code>seq {item['sillok_seq']}</code><br><code class="triage-hash" title="{item['line_sha256']}">{item['line_sha256'][:16]}…</code></td>
            </tr>"""
        )
    head_near = "".join(
        f'<th scope="col">{c}</th>'
        for c in (
            L("Asset", "자산"),
            L("Status", "상태"),
            L("Verified D5 / blind result", "검증된 D5·블라인드 실측"),
            L("Remaining gap to SOTA", "SOTA 미달·보류 사유"),
        )
    )
    near_rows = []
    for item in doc["near_sota"]:
        near_rows.append(
            f"""            <tr>
              <td data-label="{L('Asset', '자산')}"><strong>{html.escape(L(item['name_en'], item['name_ko']))}</strong><br><code>seq {item['sillok_seq']}</code></td>
              <td data-label="{L('Status', '상태')}"><code>{html.escape(item['status'])}</code></td>
              <td data-label="{L('Verified D5 / blind result', '검증된 D5·블라인드 실측')}">{html.escape(L(item['result_en'], item['result_ko']))}</td>
              <td data-label="{L('Remaining gap to SOTA', 'SOTA 미달·보류 사유')}">{html.escape(L(item['gap_en'], item['gap_ko']))}</td>
            </tr>"""
        )
    full_hashes = "\n".join(
        f"""            <li><code>{html.escape(item['id'])}</code> · <code>seq {item['sillok_seq']}</code> · line_sha256 <code>{item['line_sha256']}</code></li>"""
        for item in (*doc["sota_achieved"], *doc["near_sota"])
    )
    return f"""    <section class="dom-band" id="vericull-sota-record" aria-labelledby="vericull-sota-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL · {L("PUBLIC SOTA & NEAR-SOTA LEDGER", "VERICULL SOTA · 근접 공개 성과")} · <span class="ember-inline">{L("6 SOTA ACHIEVED · 4 D5 NEAR-SOTA / HOLD", "SOTA 달성 6건 · 근접·보류 4건")}</span></p>
        <h2 class="heading" id="vericull-sota-title">{L("Vericull SOTA achievements and near-SOTA D5 records (publicly disclosable scope)", "Vericull SOTA 달성 및 SOTA 근접(D5) 성과 목록 (공개 가능 범위)")}</h2>
        <p class="body-sm mt-8">{L("Every SOTA entry below passed a pre-locked, one-shot blind holdout run executed and audited by a non-author model family, with prior misses and scope limits preserved alongside the passing metrics. These verdicts follow RISCON's internal evaluation protocol; independent external third-party evaluation is the next stage.", "아래 SOTA 달성 6건은 엔진과 규칙을 사전 봉인한 뒤 비제작 계열 모델이 신규 미개봉 홀드아웃으로 단판 채점해 통과한 공개 가능 범위 기록입니다. 앞선 시도 미달과 범위 한계를 함께 남겼습니다. 이 판정은 RISCON 자체 시스템·엔진 평가 기준이며 외부 제3자 평가는 다음 단계입니다.")}</p>
        <h3 class="heading-sm mt-8">{L("SOTA Achieved (6 Vericull-developed / audited assets)", "SOTA 달성 (Vericull 개발·감사 6건)")}</h3>
        <table class="dom-table" id="vericull-sota-table">
          <thead><tr>{head_sota}</tr></thead>
          <tbody>
{chr(10).join(sota_rows)}
          </tbody>
        </table>
        <h3 class="heading-sm mt-8">{L("Near-SOTA / Independent D5 Blind Pass & Held Records (4 assets)", "SOTA 근접 · 독립 D5 단판 통과 및 절차 보류 (4건)")}</h3>
        <table class="dom-table" id="vericull-near-sota-table">
          <thead><tr>{head_near}</tr></thead>
          <tbody>
{chr(10).join(near_rows)}
          </tbody>
        </table>
        <details class="dom-files mt-8" id="vericull-sota-hashes">
          <summary>{L("Full public Sillok line_sha256 anchors for all 10 entries", "10건 전체 공개 실록 line_sha256 고정값")}</summary>
          <ul class="dom-list">
{full_hashes}
          </ul>
          <p class="body-sm mt-8">{L("Verify any line_sha256 at https://sillok.risconlabs.com/api/chain. Structured ledger: ", "각 line_sha256은 https://sillok.risconlabs.com/api/chain에서 대조할 수 있습니다. 기록 파일: ")}<a href="/cases/vericull-sota-record.json">/cases/vericull-sota-record.json</a>.</p>
        </details>
      </div>
    </section>"""


def cve_advisories_band(lang: str) -> str:
    L = pick(lang)
    doc = json.loads((PUB / "cases" / "vericull-sota-record.json").read_text(encoding="utf-8"))
    head = "".join(
        f'<th scope="col">{c}</th>'
        for c in (
            L("CVE & CNA", "CVE · CNA"),
            L("Affected package & patch", "대상 패키지 · 패치"),
            L("Summary & credit", "요약 · 발견자 표기"),
            L("Official links & coordination", "공식 링크 · 조율 현황"),
        )
    )
    rows = []
    for c in doc["cve_advisories"]:
        rows.append(
            f"""            <tr>
              <td data-label="{L('CVE & CNA', 'CVE · CNA')}"><strong><a href="{html.escape(c['cve_url'])}" target="_blank" rel="noopener noreferrer">{html.escape(c['cve_id'])}</a></strong><br><code>{html.escape(c['state'])} · {html.escape(c['cna'])} CNA</code><br>{html.escape(c['published_utc'])}<br><code>{html.escape(c['severity'])}</code></td>
              <td data-label="{L('Affected package & patch', '대상 패키지 · 패치')}"><code>{html.escape(c['package'])}</code><br>{L('Affected', '영향 범위')}: <code>{html.escape(c['affected'])}</code><br>{L('Patched', '패치 버전')}: <code>{html.escape(c['patched'])}</code></td>
              <td data-label="{L('Summary & credit', '요약 · 발견자 표기')}">{html.escape(L(c['summary_en'], c['summary_ko']))}<br>{L('Credit', '발견자 표기')}: <code>{html.escape(c['credit'])}</code></td>
              <td data-label="{L('Official links & coordination', '공식 링크 · 조율 현황')}"><a href="{html.escape(c['cve_url'])}" target="_blank" rel="noopener noreferrer">CVE.org</a> · <a href="{html.escape(c['ghsa_url'])}" target="_blank" rel="noopener noreferrer">{html.escape(c['ghsa_id'])}</a> · <a href="{html.escape(c['coordination_url'])}" target="_blank" rel="noopener noreferrer">Issue #2235</a><br>{html.escape(L(c['coordination_note_en'], c['coordination_note_ko']))}<br><code>seq {c['sillok_seq']} · {c['line_sha256'][:16]}…</code></td>
            </tr>"""
        )
    return f"""    <section class="dom-band" id="cve-advisories" aria-labelledby="cve-advisories-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL · {L("COORDINATED VULNERABILITY DISCLOSURE", "공식 취약점 제보 · CVE 발행")}</p>
        <h2 class="heading" id="cve-advisories-title">{L("Published CVE advisories (coordinated disclosure)", "공식 발행된 CVE 취약점 안내")}</h2>
        <p class="body-sm mt-8">{L("Vericull publishes vulnerability records only after maintainer notification, remediation release, and official CVE publication. Unpatched or embargoed reports are never listed here. Machine-readable record: ", "Vericull은 유지보수자 사전 통보, 패치 릴리스, 공식 CVE 발행이 끝난 취약점만 이 절에 공개합니다. 미패치·비공개 조율 중인 사안은 공개하지 않습니다. 기록 파일: ")}<a href="/cases/vericull-sota-record.json">/cases/vericull-sota-record.json</a>.</p>
        <table class="dom-table" id="cve-advisories-table">
          <thead><tr>{head}</tr></thead>
          <tbody>
{chr(10).join(rows)}
          </tbody>
        </table>
      </div>
    </section>"""


def triage_band(lang: str) -> str:
    L = pick(lang)
    ledger = json.loads((PUB / "cases" / "external-triage.json").read_text(encoding="utf-8"))
    today = ledger["updated_utc"][:10]
    rows = []
    for e in ledger["entries"]:
        due = e["resolve_by"] < today and e["resolution"] == "PENDING_UPSTREAM"
        state = e["resolution"] + (L(" · past grade-by date, upstream still open", " · 채점 기한 경과, 상류 미결") if due else "")
        rows.append(f"""            <tr><td data-label="{L('Case', '건')}"><code>{html.escape(e['case_id'])}</code></td><td data-label="{L('Target', '대상')}"><a href="{html.escape(e['issue_url'])}" target="_blank" rel="noopener noreferrer">{html.escape(e['target'])}</a></td><td data-label="{L('Language', '언어')}">{html.escape(e['language'])}</td><td data-label="{L('Pre-sealed verdict', '선봉인 판정')}"><code>{html.escape(e['presealed_verdict'])}</code></td><td data-label="{L('Sealed (UTC)', '봉인 시각(UTC)')}">{html.escape(e['made_at_utc'])}</td><td data-label="{L('Grade by', '채점 기한')}">{html.escape(e['resolve_by'])}</td><td data-label="line_sha256"><code class="triage-hash" title="{e['line_sha256']}">{e['line_sha256'][:16]}…</code></td><td data-label="{L('Status', '상태')}"><code>{html.escape(state)}</code></td></tr>""")
    full = "\n".join(f"""            <li><code>{html.escape(e['case_id'])}</code> line_sha256 <code>{e['line_sha256']}</code> · commit_sha256 <code>{e['commit_sha256']}</code></li>""" for e in ledger["entries"])
    head = "".join(f'<th scope="col">{c}</th>' for c in (L("Case", "건"), L("Target", "대상"), L("Language", "언어"), L("Pre-sealed verdict", "선봉인 판정"), L("Sealed (UTC)", "봉인 시각(UTC)"), L("Grade by", "채점 기한"), "line_sha256", L("Status", "상태")))
    return f"""    <section class="dom-band" id="external-triage" aria-labelledby="external-triage-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL · {L("PUBLIC EXTERNAL TRIAGE LEDGER", "외부 보안 채점 전적")}</p>
        <h2 class="heading" id="external-triage-title">{L("Open-source security triage, sealed before upstream answers", "상류가 답하기 전에 봉인한 오픈소스 보안 판정")}</h2>
        <p class="body-sm mt-8" id="external-triage-count">{L(f"RESOLVED: {ledger['resolved_count']} · PRE-SEALED OPEN: {ledger['open_presealed_count']}. Each verdict below was written into the Sillok ledger with RFC 3161 timestamps (FreeTSA and DigiCert) and an OpenTimestamps submission before the maintainers ruled. A verdict is graded once, when upstream decides, and a miss stays on this table.", f"RESOLVED: {ledger['resolved_count']} · PRE-SEALED OPEN: {ledger['open_presealed_count']}. 아래 판정은 관리자가 결론을 내기 전에 RFC 3161 시각 토큰(FreeTSA·DigiCert)과 OpenTimestamps 제출을 붙여 실록에 기록했습니다. 판정은 상류가 결정할 때 한 번만 채점하고, 틀린 판정도 이 표에 계속 공개합니다.")}</p>
        <table class="dom-table triage-table" id="external-triage-table">
          <thead><tr>{head}</tr></thead>
          <tbody>
{chr(10).join(rows)}
          </tbody>
        </table>
        <details class="dom-files mt-8">
          <summary>{L("Full line_sha256 and commit_sha256 of each entry", "건별 전체 line_sha256과 commit_sha256")}</summary>
          <ul class="dom-list">
{full}
          </ul>
        </details>
        <p class="body-sm mt-8">{L("How to check: open https://sillok.risconlabs.com/api/chain and find the line_sha256. The portal shows only the sequence, hashes, kind and time; the full verdict record stays private until it is graded, and the ledger file carries a one-line basis where one has been published. Ledger file: ", "확인 방법: https://sillok.risconlabs.com/api/chain에서 line_sha256을 찾습니다. 창구에는 순번·해시·종류·시각만 있고 판정 기록 전문은 채점 때까지 비공개입니다. 한 줄 근거를 공개한 건은 전적 파일에 있습니다. 전적 파일: ")}<a href="/cases/external-triage.json">/cases/external-triage.json</a>.</p>
      </div>
    </section>"""


STAGE2_TRACKS = [
    ("01", ("Cryptography: constant time and PQ seals", "암호: 상수 시간과 양자내성 봉인"),
     ("C11 timing audit with AppleClang 21, -O2, arm64: 24,000 samples per function, Welch t = 1.556 and -1.827 for the safe compare and select, 2,339.911 for the early-exit compare. Sillok replica (receipt of 2026-12-06 03:30 UTC, sha256 0e75fb74…20da): 2,860-row chain and 13 daily SLH-DSA-SHAKE-192s signatures for 2026-11-23 to 2026-12-05 checked; a 1-byte ledger change, a 1-byte signature change, a re-signed external hash and a dropped closed-day anchor were all rejected.", "AppleClang 21·-O2·arm64 C11 타이밍 감사: 함수마다 24,000표본, 안전한 비교·선택의 Welch t는 1.556·-1.827, 조기 종료 비교는 2,339.911입니다. 실록 복제본(2026-12-06 03:30 UTC 영수증, sha256 0e75fb74…20da) 체인 2,860행과 2026-11-23~2026-12-05 일별 SLH-DSA-SHAKE-192s 서명 13개를 확인했고, 원장 1바이트·서명 1바이트 변조, 외부 해시를 다시 계산한 서명 위조, 종료된 일자의 고정값 누락을 모두 거부했습니다."),
     ("A timing PASS holds for this compiler, machine and input distribution only. The signatures cover up to row 2,786; the next 74 rows are checked by chain only, and the trust point is a local public key.", "타이밍 PASS는 이번 컴파일러·장비·입력 분포에서만 성립합니다. 서명은 2,786행까지 덮고 이후 74행은 체인만 확인했으며, 신뢰점은 로컬 공개키입니다."),
     ("Xeon 8488C (x86_64) and Graviton3 (arm64), Ubuntu Clang 18.1.3, -O2. Failed before the patch (sha256 4bc114a2…): x86_64 failed 5/5 runs, t = -103.48 to -104.55, exit 1, because the compiler emitted a branch on the secret; arm64 passed 5/5, ct_scalar_select_safe max |t| 1.2222 (ct_memcmp_safe max |t| 0.7927 on x86_64 and 1.5026 on arm64). After the ct_value_barrier_u32 patch (sha256 0f11d3a4…), objdump of ct_scalar_select_safe shows 0 branches and 0 cmov on both; 10/10 runs pass with exit 0, ct_scalar_select_safe max |t| 1.3411 on x86_64 and 2.2073 on arm64 (ct_memcmp_safe max |t| 0.7105 on x86_64 and 2.5835 on arm64), CPU steal delta 0 ticks over the measurement window. Across all runs, before and after the patch, ct_memcmp_safe stays at max |t| ≤ 2.5835.",
      "Xeon 8488C(x86_64)·Graviton3(arm64), Ubuntu Clang 18.1.3, -O2. 패치 전(sha256 4bc114a2…)에는 실패했습니다: x86_64가 5/5회 실패(t = -103.48~-104.55, 종료 코드 1)했는데, 컴파일러가 비밀값에 따라 분기하는 코드를 만들었기 때문입니다. arm64는 5/5회 통과(ct_scalar_select_safe 최대 |t| 1.2222, ct_memcmp_safe 최대 |t| x86_64 0.7927·arm64 1.5026). ct_value_barrier_u32 패치 후(sha256 0f11d3a4…) objdump로 ct_scalar_select_safe 함수에서 두 아키텍처 모두 분기 0개·cmov 0개를 확인했고, 10/10회 통과했습니다(종료 코드 0, ct_scalar_select_safe 최대 |t| x86_64 1.3411·arm64 2.2073, ct_memcmp_safe 최대 |t| x86_64 0.7105·arm64 2.5835, 측정 구간 CPU steal 증가분 0 tick). 패치 전후 모든 실행에서 ct_memcmp_safe는 최대 |t| ≤ 2.5835입니다.")),
    ("02", ("Forensics: CVE pipeline", "포렌식: CVE 파이프라인"),
     ("Juliet test suite, 5 CWEs, 50 real files and 121 functions: TP 28, FP 3, FN 22, TN 68, precision 90.32%, recall 56.00%, F1 69.14%. All 1,814 CISA KEV entries joined to 419,565 EPSS rows.", "Juliet 시험 자료 CWE 5종, 실제 파일 50개·함수 121개: TP 28, FP 3, FN 22, TN 68, 정밀도 90.32%, 재현율 56.00%, F1 69.14%. CISA KEV 1,814건 전부를 EPSS 419,565행과 연결했습니다."),
     ("22 of 50 vulnerable functions were missed; CWE-121 and CWE-122 caught 1 of 10 each. Mutating 14 guards re-detected only 4 of 11. Running the target programs or checking installed patches is out of scope.", "취약 함수 50개 중 22개를 놓쳤고 CWE-121·122는 각각 10개 중 1개만 찾았습니다. 보호 조건 14개 변조에서 원래 통과한 11개 중 4개만 다시 찾았습니다. 대상 프로그램 실행과 설치 패치 확인은 범위 밖입니다."),
     ("NVIDIA L4 GPU: full CVEfixes v1.0.8 with OSV and NVD; input hashes 27/27 and SHA-256 of 10/10 model files (1 weight file) of Qwen2.5-Coder-1.5B matched. 51,342/51,342 rows in 2,820 s (file-reviews.jsonl sha256 74b0889d…): static hunk match 37,635 (73.3%), postimage mismatch 13,377 (26.1%), OSV 47,342, NVD 51,342. Failed: on a blind, stratified sample of 200 graded by Codex gpt-6.2-astra, TP 56, FP 44, FN 61, TN 39 (accuracy 47.50%, Cohen's κ -0.0500); population-weighted accuracy 43.95% (95% CI 36.57-51.33%), recall 27.38%, κ -0.0382. A zero-shot 1.5B base model reading one logit token without the file name does no better than chance, so it is disqualified as a standalone triage classifier. The Wave 3 re-run (v2a, v2b, v2c) is in the table below.",
      "NVIDIA L4 GPU에서 CVEfixes v1.0.8 전수와 OSV·NVD를 처리했습니다. 입력 해시 27/27, Qwen2.5-Coder-1.5B 모델 파일 10/10(가중치 파일 1개 포함) SHA-256 일치. 51,342/51,342행, 2,820초(file-reviews.jsonl sha256 74b0889d…): 정적 hunk 일치 37,635행(73.3%), postimage 불일치 13,377행(26.1%), OSV 47,342행, NVD 51,342행. 실패: Codex gpt-6.2-astra가 채점한 층화 블라인드 표본 200건에서 TP 56, FP 44, FN 61, TN 39(정확도 47.50%, Cohen's κ -0.0500), 모집단 가중 정확도 43.95%(95% CI 36.57~51.33%), 재현율 27.38%, κ -0.0382였습니다. 파일 이름 없이 logit 1토큰으로 판정하는 1.5B 기본 모델(zero-shot)은 우연 수준에 그쳐 단독 분류기로는 쓸 수 없다고 판정했습니다. 3차 실행의 재실행 결과(v2a·v2b·v2c)는 아래 표에 있습니다.")),
    ("03", ("Public sector: accounting and procurement", "공공: 회계와 조달"),
     ("20 years of balance and gross-margin identities with 0 won residual; bid rates of 2 real Seoul openings; 13/13 normal and rigged controls as expected, including the identity check on all 20 years. A 1-won asset change was rejected; injected fake sales moved the Sloan ratio from 0.1210 to 0.8417; split orders of 19.9M won × 3 and a 3-firm, 6-round rotation were caught. Z3 5.3.3 returned the expected SAT and UNSAT on tax and single-source contract rules.", "20년치 대차·매출총이익 항등식 잔차 0원, 실제 Seoul 시 개찰 2건의 투찰률, 20년 전체 항등식 검사를 포함한 정상·조작 대조 13/13개 기대 판정 일치. 자산 1원 변조를 거부했고, 가공 매출 주입으로 Sloan 비율이 0.1210에서 0.8417로 높아졌으며, 1,990만 원×3 분할 발주와 3개 업체 6회 순환 수주를 찾았습니다. Z3 5.3.3은 세금·수의계약 규칙에서 기대한 SAT·UNSAT를 냈습니다."),
     ("Cash roll-forward and receivable ratios are unverified (opening and closing balances missing). The rotation check ran on a controlled award record, not on real collusion: the real tenders had too little input to judge.", "시작·종료 잔액 자료가 없어 현금 이월과 채권 지표는 검증하지 못했습니다. 순환 수주 검사는 통제된 수주 기록으로 했고, 실제 입찰은 입력이 부족해 판정할 수 없었습니다."),
     ("c7i.4xlarge: all 33 CourtListener 2026-09-30 bulk CSV.bz2 files (65.09 GB, SHA-256 33/33 matched). Failed first: under the default RFC 4180 reader (strict=True) 14 of 33 files passed and 19 broke; courts-2026-09-30 failed after 90 rows (on data row 91), just past the 64-row cap of the local smoke test. The 19 failed files were re-verified with PostgreSQL COPY escaping (escapechar='\\', doublequote=False, strict=True) and all passed, courts-2026-09-30 with all 3,361 rows. Combined, 33/33 files (14 strict + 19 pg-copy): 229,511,178 rows, 0 width errors. cloud_courtlistener.py now defaults to pg-copy.",
      "c7i.4xlarge에서 CourtListener 2026-09-30 일괄 CSV.bz2 33개(65.09 GB, SHA-256 33/33 일치)를 전수 검사했습니다. 처음에는 실패했습니다: 기본 RFC 4180 설정(strict=True)에서 33개 중 14개만 통과하고 19개에서 멈췄으며, courts-2026-09-30은 로컬 스모크 시험의 64행 상한 바로 뒤인 90행까지 읽은 뒤 91번째 자료 행에서 실패했습니다. 실패한 19개는 PostgreSQL COPY 방식 이스케이프(escapechar='\\', doublequote=False, strict=True)로 다시 검증해 모두 통과했고, courts-2026-09-30은 3,361행 전체가 통과했습니다. 합치면 33/33개(엄격 14개 + pg-copy 19개), 229,511,178행, 열 개수 오류 0건입니다. cloud_courtlistener.py의 기본값을 pg-copy로 고쳤습니다.")),
    ("04", ("Disaster: catastrophe losses and policy wording", "재난: 대형 손실과 약관"),
     ("GPD fit to 109 of 2,167 Copenhagen Re fire losses (1980-1990) over threshold 10: shape 0.497, scale 6.975, gradients under 5e-11. 100-year VaR 427.61 and TVaR 855.52 (million 1985 DKK). A Student-t copula gave 2.01x the Gaussian joint exceedance. Z3 returned UNSAT for conflict and for gaps in a test policy, and a SAT counterexample for each of 3 injected wording faults.", "Copenhagen Re 화재 손실 2,167건(1980–1990) 중 임계값 10 초과 109건에 GPD 적합: 형상 0.497, scale 6.975, 미분값 5e-11 미만. 100년 VaR 427.61, TVaR 855.52(1985년 백만 DKK). Student-t copula의 동시 초과 확률이 가우시안의 2.01배였습니다. Z3는 시험 약관의 충돌·누락에 UNSAT를 냈고, 주입한 문구 결함 3종에는 각각 SAT 반례를 냈습니다."),
     ("The return levels extrapolate 11 years of data under a stationary Poisson model. The two regions and the capital are fault-injection settings; no real insolvency rate was measured.", "재현 수준은 11년 자료를 정상 포아송 모형으로 외삽한 값입니다. 두 지역과 자본은 결함 주입용 설정이며 실제 지급불능률은 측정하지 않았습니다."),
     ("c7i.4xlarge: 32 shards × 1,000,000 = 32,000,000 simulated years in 15 s. Joint exceedances: Gaussian 108,141 (z = -0.7673), Student-t(3) 216,923 (z = -1.6843), ratio 2.0059x. Both counts fall within 5 binomial standard errors of the local quadrature value. This checks the sampler against quadrature; the model inputs are the same settings as the local run.",
      "c7i.4xlarge에서 32개 분할 × 1,000,000 = 3,200만 모의 연도를 15초에 돌렸습니다. 동시 초과 건수: 가우시안 108,141(z = -0.7673), Student-t(3) 216,923(z = -1.6843), 비율 2.0059배. 두 값 모두 로컬 구적 계산값의 이항 표준오차 5배 안에 있습니다. 이 실행은 표본 생성기를 구적 계산과 대조한 것이며, 모형 입력은 로컬 실행과 같은 설정입니다.")),
    ("05", ("Infrastructure: power dispatch and steel roof", "인프라: 전력 급전과 강재 트러스"),
     ("Real Core 24 v6.8 C++20 solved IEEE 14-bus DC-OPF (MATPOWER 8.1 costs, PGLib lines): 259.000 MW at 7,642.59 USD/h with KKT gap 7.24e-13, line 1-2 outage at 8,151.87 USD/h; the separate C11 KKT verifier rejected a tampered flow and a dropped limit (code 6). A C11 direct-stiffness truss of 10 members: residuals under 1.5e-12, roller supports caught as a mechanism, a thin flat bar caught with buckling factor 0.115.", "실제 Core 24 v6.8 C++20으로 IEEE 14모선 DC-OPF(MATPOWER 8.1 비용, PGLib 선로)를 풀었습니다: 259.000 MW에서 7,642.59 USD/h, KKT 갭 7.24e-13, 선로 1–2 탈락 시 8,151.87 USD/h. 별도 C11 KKT 검증기가 흐름 변조와 한도 누락을 거부했습니다(코드 6). 부재 10개 C11 직접강성 트러스: 잔차 1.5e-12 미만, 두 지점을 이동 지점으로 교체한 불안정 구조 검출, 단면이 같은 평강으로 교체한 압축 부재의 buckling 안전율 0.115 검출."),
     ("Lossless DC model with MVA ratings used as MW limits; line limits are benchmark values. The EIA demand scaling uses two hours only and is not an annual peak. Pin-jointed elastic truss with effective length factor 1.", "손실 없는 DC 모형이며 MVA 정격을 MW 한도로 근사했고, 선로 한도는 벤치마크 값입니다. EIA 수요 보정은 두 시간 자료뿐이며 연간 최대 수요가 아닙니다. 트러스 모델은 축력만 전달하는 접합과 K=1을 가정합니다."),
     ("c7i.4xlarge and c7i.xlarge, sparse steel mesh FEM: the baseline and meshes of 1,001, 4,001 and 10,001 nodes (the Wave 1 c7i.4xlarge 10,001-node solve took 8.29 s) all pass the cloud_mesh.py tolerance: absolute residual ≤ 1e-10 × scale (relative residual ≤ 1e-10). Largest relative residuals: force 5.99e-13, moment 2.42e-13, nodal 6.34e-15, energy 1.86e-14. The buckling fault exits 1 with REJECT and the mechanism fault exits 1 with MECHANISM_OR_ILL_CONDITIONED. All 5 generated meshes are archived and their SHA-256 checked. Caveat: at 10,001 nodes the absolute moment residual is 2.692e-8 kNm; it passes as a fraction of the 111,100 kNm moment scale.",
      "c7i.4xlarge·c7i.xlarge에서 sparse 강재 메시 FEM을 돌렸습니다. 기본 모델과 1,001·4,001·10,001절점 메시(1차 실행 c7i.4xlarge의 10,001절점 풀이 8.29초)가 모두 cloud_mesh.py 허용 오차(절대 잔차 ≤ 1e-10 × 규모, 즉 상대 잔차 ≤ 1e-10) 안에서 통과했습니다. 최대 상대 잔차는 하중 5.99e-13, moment 2.42e-13, 절점 6.34e-15, 에너지 1.86e-14입니다. buckling 결함은 REJECT, 불안정 구조 결함은 MECHANISM_OR_ILL_CONDITIONED로 둘 다 종료 코드 1을 냈습니다. 생성한 메시 5개는 보관하고 SHA-256을 확인했습니다. 단서: 10,001절점의 절대 moment 잔차는 2.692e-8 kNm이며, moment 규모 111,100 kNm에 대한 비율로 통과한 것입니다.")),
    ("06", ("Space and robot safety", "우주와 이동체 안전"),
     ("C11 J2 orbit integration (RK4, 5 s steps, 3 h): relative energy error 1.95e-12 and 1.67e-12; a 300 s step was rejected at 1.55e-3. In a close approach, shrinking the covariance by 0.2 cut the collision probability from 1.827e-3 to 2.993e-5, a 61.05x understatement the audit flags. Real Core 24 v6.8 solved a mobile-robot control-barrier QP at every 0.05 s step; the C11 KKT verifier passed 100/100 steps, minimum barrier +0.043299 m², and rejected a forged command (primal residual 0.6615).", "C11 J2 위성 운동 적분(RK4, 5초 간격, 3시간): 상대 에너지 오차 1.95e-12·1.67e-12, 300초 간격은 1.55e-3으로 거부. 근접 조우에서 공분산을 0.2배로 줄이면 충돌 확률이 1.827e-3에서 2.993e-5로 줄어 61.05배 과소 평가됨을 검출했습니다. 실제 Core 24 v6.8로 이동체 제어 barrier QP를 0.05초마다 풀었고, C11 KKT 검증기가 100/100회를 통과로 판정했으며(최소 barrier 값 +0.043299 m²) 위조 명령은 원시 잔차 0.6615로 거부했습니다."),
     ("The encounter is a constructed pair, not catalogue data. Robot limits are a 2-D model; no cFS, F Prime or ROS 2 integration and no hardware test. KKT checks are within a floating-point tolerance of 1e-10.", "근접 조우는 직접 구성한 위성 2기 조합이며 실제 카탈로그 자료가 아닙니다. 이동체는 2차원 모델이며 cFS·F Prime·ROS 2 연동과 하드웨어 시험은 없습니다. KKT 검사는 부동소수점 허용 오차 1e-10 안의 검증입니다."),
     ("4 shards × 1,000 = 4,000 LEO conjunction pairs with 4,000 unique pair IDs (0 duplicate IDs across shards), covering all 6 verdicts: <code>SCREENED_SAFE</code> 2,023, <code>CONJUNCTION_ALERT</code> 600, <code>COVARIANCE_UNDERESTIMATION_REJECT</code> 400, <code>INVALID_INPUT</code> 400, <code>OUTSIDE_SCREENING_DOMAIN</code> 377, <code>SENSITIVITY_CHECK_INCOMPLETE_REJECT</code> 200. Caveat: the rejection controls repeat, so with IDs removed only 3,602 inputs differ. R2 audit finding: the generator comments label a 200-row control bucket <code>OUTSIDE_SCREENING_DOMAIN</code>, but it actually returned <code>INVALID_INPUT</code>, and the 377 <code>OUTSIDE_SCREENING_DOMAIN</code> rows came from the bucket commented <code>SCREENED_SAFE</code>. The receipt counts match what actually ran. Wave 3 re-ran the screening with corrected buckets and added a robot control-barrier QP batch; both are below.",
      "4개 분할 × 1,000 = LEO 위성 근접 조우 4,000건이며 조우 ID 4,000개가 모두 고유하고(분할 간 중복 ID 0건) 판정 6종이 모두 나왔습니다: <code>SCREENED_SAFE</code> 2,023, <code>CONJUNCTION_ALERT</code> 600, <code>COVARIANCE_UNDERESTIMATION_REJECT</code> 400, <code>INVALID_INPUT</code> 400, <code>OUTSIDE_SCREENING_DOMAIN</code> 377, <code>SENSITIVITY_CHECK_INCOMPLETE_REJECT</code> 200. 단서: 거부 대조가 반복되므로 ID를 제외하면 서로 다른 입력은 3,602개입니다. R2 감사 지적: 생성기 주석은 200행 대조 묶음을 <code>OUTSIDE_SCREENING_DOMAIN</code>으로 적었지만 실제로는 <code>INVALID_INPUT</code>이 나왔고, 실제 <code>OUTSIDE_SCREENING_DOMAIN</code> 377행은 주석에 <code>SCREENED_SAFE</code>로 적힌 묶음에서 나왔습니다. 영수증의 건수는 실제 실행 결과와 일치합니다. 3차 실행에서 묶음을 바로잡아 다시 돌렸고 이동체 제어 barrier QP 일괄 실행을 더했습니다. 둘 다 아래에 있습니다.")),
]


# Spend, teardown and audit trail for the AWS Seoul column; the receipts are in /cases/stage2-cloud-results.json.
STAGE2_CLOUD_NOTE = (
    'The AWS Seoul column shows the ap-northeast-2 run for each track. Waves 1 to 3 together cost an estimated $5.09 against a $124 cap (4.11%), rounded from an estimated $5.0921 (Wave 1 $2.7138, Wave 2 $0.1116, Wave 3 $2.2667) computed from AWS Seoul on-demand rates × billed seconds. The estimate includes EC2, EBS and public IPv4 charges (Wave 3: EC2 $2.2228 + EBS $0.0347 + public IPv4 $0.0092 = $2.2667); this is not the final invoice. All 9/9 ephemeral instances were terminated. After teardown 0 instances were running, with 0 orphaned (unattached) EBS volumes (the 2 volumes attached to existing stopped instances were kept), 0 Stage 2 security groups and 0 Stage 2 key pairs. Three results failed in Waves 1 and 2 and are shown as failures: x86_64 timing before the patch and strict RFC 4180 parsing of CourtListener (both fixed and re-run), and the 1.5B triage classifier (disqualified). In Wave 3 the 3B-Instruct model on its own still over-flags, and that is shown below as well. Codex gpt-6.2-astra audited the results. Waves 1 and 2: R1 NEEDS_FIX (<span class="ko-keep">Sillok seq 2888, line_sha256 <code>4748096daecc180c80349999e77ae9adb53fa727b7f42cde5aae93e8e728668a</code></span>), then R2 ACCEPT with 7/7 checks passed (<span class="ko-keep">Sillok seq 2900, line_sha256 <code>b614cd517d67d2baa58a7c65bd87f2f7186822fd32df9998dc0fbc5fa90dfbf7</code></span>). Wave 3: R1 NEEDS_FIX (<span class="ko-keep">Sillok seq 3033, line_sha256 <code>15552cb4aa75da1ea143b73dcd4c173e384a53a3f3fef69225e28252a2702cad</code></span>), then R2 ACCEPT with 4/4 checks passed (<span class="ko-keep">Sillok seq 3039, line_sha256 <code>e9a782e850c9427c704ac758795728137f721f4a940184ce790517f1e63ca042</code></span>). How to check: open https://sillok.risconlabs.com/api/chain and, at each seq, compare the API field <code>lineSha256</code> with the line_sha256 above. Receipts and hashes: ',
    '표의 AWS Seoul 열에는 영역별 ap-northeast-2 실행 결과를 적었습니다. 1~3차 실행 비용은 합계 추정 $5.09로 상한 $124의 4.11%입니다(AWS Seoul 온디맨드 단가 × 과금 초로 계산한 추정 $5.0921을 반올림한 값이며 EC2, EBS, 공인 IPv4 요금을 포함하고 최종 청구액이 아닙니다. 1차 $2.7138, 2차 $0.1116, 3차 $2.2667. 3차 내역은 EC2 $2.2228 + EBS $0.0347 + 공인 IPv4 $0.0092 = $2.2667입니다). 임시 인스턴스 9/9개를 모두 종료했습니다. 정리 후 실행 중인 인스턴스 0개, 미연결 EBS 디스크 0개(기존 중지 인스턴스 연결 2개 유지), 2단계 보안 그룹 0개, 2단계 key pair 0개를 확인했습니다. 1·2차 실행에서 실패한 결과 세 건도 그대로 적었습니다: 패치 전 x86_64 타이밍과 CourtListener의 엄격한 RFC 4180 읽기(둘 다 고친 뒤 다시 실행), 1.5B 분류 모델(단독 사용 불가 판정). 3차 실행에서도 3B-Instruct 모델 단독은 과다 검출이 남았고, 아래에 그대로 적었습니다. Codex gpt-6.2-astra가 결과를 감사했습니다. 1·2차 실행은 R1 NEEDS_FIX(<span class="ko-keep">실록 seq 2888, line_sha256 <code>4748096daecc180c80349999e77ae9adb53fa727b7f42cde5aae93e8e728668a</code></span>) 뒤 R2 ACCEPT, 검사 7/7 통과(<span class="ko-keep">실록 seq 2900, line_sha256 <code>b614cd517d67d2baa58a7c65bd87f2f7186822fd32df9998dc0fbc5fa90dfbf7</code></span>)였습니다. 3차 실행은 R1 NEEDS_FIX(<span class="ko-keep">실록 seq 3033, line_sha256 <code>15552cb4aa75da1ea143b73dcd4c173e384a53a3f3fef69225e28252a2702cad</code></span>) 뒤 R2 ACCEPT, 검사 4/4 통과(<span class="ko-keep">실록 seq 3039, line_sha256 <code>e9a782e850c9427c704ac758795728137f721f4a940184ce790517f1e63ca042</code></span>)였습니다. 확인 방법: https://sillok.risconlabs.com/api/chain에서 각 seq의 API 필드 <code>lineSha256</code>을 위의 line_sha256과 대조합니다. 영수증과 해시: ',
)


# Wave 3 follow-up for Tracks 02 and 06; every figure is in /cases/stage2-cloud-results.json (v2_wave3, v3_wave3_leo, wave3_robotics_cbf_qp).
WAVE3_T02_ROWS = [
    (("v1 · zero-shot 1.5B, no file name", "v1 · 1.5B zero-shot, 파일 이름 없음"), "43.95", ("36.57", "51.33"), "-0.0382",
     ("Disqualified as a standalone classifier (Wave 2 sample).", "단독 사용 불가 판정(2차 실행 표본).")),
    (("v2b · 3B-Instruct alone", "v2b · 3B-Instruct 단독"), "68.39", ("59.97", "76.82"), "0.2687",
     ("Over-flags: recall 99.65%, F1 78.68%. It is not used on its own.", "과다 검출: 재현율 99.65%, F1 78.68%. 단독으로 쓰지 않습니다.")),
    (("v2a · deterministic structural rules", "v2a · 결정적 구조 규칙"), "87.72", ("81.76", "93.68"), "0.7358",
     ("Passes. F1 90.49%.", "통과. F1 90.49%.")),
    (("v2c · Hybrid AND (v2a and v2b)", "v2c · Hybrid AND(v2a와 v2b)"), "88.13", ("82.19", "94.07"), "0.7452",
     ("Passes. Precision 83.33%, recall 99.65%, F1 90.76%.", "통과. 정밀도 83.33%, 재현율 99.65%, F1 90.76%.")),
]
WAVE3_LEO_VERDICTS = "<code>SCREENED_SAFE</code> 2,400, <code>CONJUNCTION_ALERT</code> 600, <code>COVARIANCE_UNDERESTIMATION_REJECT</code> 400, <code>SENSITIVITY_CHECK_INCOMPLETE_REJECT</code> 200, <code>INVALID_INPUT</code> 200, <code>OUTSIDE_SCREENING_DOMAIN</code> 200"


def stage2_wave3(lang: str) -> str:
    L = pick(lang)
    head = "".join(f'<th scope="col">{c}</th>' for c in (L("Variant", "방식"), L("Population-weighted accuracy (95% CI)", "모집단 가중 정확도(95% CI)"), "Cohen's κ", L("Result", "결과")))
    rows = "\n".join(
        f"""            <tr><td data-label="{L('Variant', '방식')}"><strong>{L(*name)}</strong></td><td data-label="{L('Population-weighted accuracy (95% CI)', '모집단 가중 정확도(95% CI)')}">{acc}% ({lo}{L('–', '~')}{hi}%)</td><td data-label="Cohen's κ">{kappa}</td><td data-label="{L('Result', '결과')}">{L(*note)}</td></tr>"""
        for name, acc, (lo, hi), kappa, note in WAVE3_T02_ROWS)
    return f"""        <h3 class="heading-sm dom-gap" id="stage2-wave3">{L("Wave 3 follow-up: Tracks 02 and 06", "3차 실행 후속: 영역 02와 06")}</h3>
        <p class="body-sm mt-8" id="stage2-wave3-track02">{L("<strong>Track 02, before and after.</strong> The v1 classifier above was disqualified. Wave 3 ran all 51,342/51,342 rows again on the NVIDIA L4 GPU with Qwen2.5-Coder-3B-Instruct (input hashes 27/27, model files 12/12 SHA-256 matched) in 5,741.83 s (file-reviews-v2.jsonl sha256 7d99b376…), labelling each file change <code>logic</code> or <code>other</code> in three ways: v2a uses deterministic structural rules and no model; v2b is 3B-Instruct given the file name and a chat template; v2c, Hybrid AND, says <code>logic</code> only when v2a and v2b both do. The accuracies below are population-weighted values from blind samples of 200 graded by Codex gpt-6.2-astra: v1 on the Wave 2 sample, v2 on a new holdout (seed 20261207, two isolated read-only grading sessions).", "<strong>영역 02 전후 비교.</strong> 위 표의 v1 분류기는 단독 사용 불가로 판정했습니다. 3차 실행에서는 NVIDIA L4 GPU에서 Qwen2.5-Coder-3B-Instruct(입력 해시 27/27, 모델 파일 12/12 SHA-256 일치)로 51,342/51,342행을 5,741.83초에 다시 처리했고(file-reviews-v2.jsonl sha256 7d99b376…), 파일 변경마다 <code>logic</code> 또는 <code>other</code>로 분류하는 세 방식을 비교했습니다. v2a는 모델 없이 구조 규칙만 쓰는 결정적 방식, v2b는 파일 이름과 chat template을 준 3B-Instruct, v2c는 v2a와 v2b가 모두 <code>logic</code>으로 볼 때만 <code>logic</code>으로 판정하는 Hybrid AND입니다. 아래 정확도는 Codex gpt-6.2-astra가 채점한 블라인드 표본 200건의 모집단 가중값입니다. v1은 2차 실행 표본, v2는 새로 추출한 홀드아웃 표본(seed 20261207, 서로 격리된 읽기 전용 채점 세션 2개)입니다.")}</p>
        <table class="dom-table" id="stage2-track02-table">
          <thead><tr>{head}</tr></thead>
          <tbody>
{rows}
          </tbody>
        </table>
        <p class="body-sm mt-8" id="stage2-wave3-track02-limits">{L("<strong>Limits.</strong> The holdout is disjoint from the Wave 2 sample by <code>file_change_id</code> (0 shared), and that is the unit of disjointness: 2 diffs (by SHA-256) and 22 commits appear in both samples, and 78 holdout rows belong to those commits. On the 122 rows whose commits are not in the Wave 2 sample, accuracy is v2a 90.16% (κ 0.8045), v2b 80.33% (κ 0.6152) and v2c 91.80% (F1 91.38%, κ 0.8361). On the holdout sample v2c scored TP 65, FP 13, FN 2, TN 120 (accuracy 92.50%, κ 0.8383). Paired with v1 (47.50%) on the Wave 2 blind 200: v2a 83.50%, v2b 67.50% with 63 false positives (precision about 65%, recall 98.29%), v2c 83.50% (precision 85.00%, recall 87.18%, F1 86.08%, κ 0.6584); the exact McNemar test of v2c against v1 gives b = 84, c = 12, p = 1.83e-14. The intervals of v2c (88.13%) and v2a (87.72%) overlap almost entirely, so this result does not show the model improving on the rules. Over all 51,342 rows v2a and v2b agree on 38,984 (75.93%: <code>logic</code> 34,218, <code>other</code> 4,766); the remaining 12,358 go to a review queue.", "<strong>한계와 단서.</strong> 홀드아웃은 2차 실행 표본과 <code>file_change_id</code> 기준으로 분리되어 있습니다(공유 0건). 분리 단위가 <code>file_change_id</code>이므로 diff 2개(SHA-256 기준)와 commit 22개는 두 표본에 함께 들어 있고, 홀드아웃 78행이 이 commit에 속합니다. 2차 실행 표본과 commit을 공유하지 않는 122행만 보면 정확도는 v2a 90.16%(κ 0.8045), v2b 80.33%(κ 0.6152), v2c 91.80%(F1 91.38%, κ 0.8361)입니다. 홀드아웃 표본에서 v2c는 TP 65, FP 13, FN 2, TN 120(정확도 92.50%, κ 0.8383)이었습니다. 2차 실행 블라인드 200건에서 v1(47.50%)과 같은 행을 대응시켜 비교하면 v2a 83.50%, v2b 67.50%(오탐 63건, 정밀도 약 65%, 재현율 98.29%), v2c 83.50%(정밀도 85.00%, 재현율 87.18%, F1 86.08%, κ 0.6584)이고, v2c와 v1의 정확 McNemar 검정은 b = 84, c = 12, p = 1.83e-14입니다. v2c(88.13%)와 v2a(87.72%)의 구간은 대부분 같은 범위이므로, 이 결과로 모델이 규칙보다 정확하다고 볼 수는 없습니다. 전체 51,342행에서 v2a와 v2b의 판정이 같은 행은 38,984행(75.93%: <code>logic</code> 34,218, <code>other</code> 4,766)이고 나머지 12,358행은 검토 대기열로 보냅니다.")}</p>
        <p class="body-sm mt-8" id="stage2-wave3-track06"><strong>{L("Track 06, re-run and extended.", "영역 06 재실행과 확장.")}</strong></p>
        <ul class="dom-list" id="stage2-wave3-track06-list">
          <li>{L(f"LEO screening v3: 4 shards × 1,000 = 4,000 pairs in 12.89 s, with 4,000 unique pair IDs and, with IDs removed, 4,000/4,000 distinct inputs (3,602 before). Every control bucket returned the verdict it was labelled with (0 bucket-to-verdict mismatches), which closes the R2 audit finding above: {WAVE3_LEO_VERDICTS}.", f"LEO 근접 조우 v3: 4개 분할 × 1,000 = 4,000건을 12.89초에 다시 돌렸습니다. 조우 ID 4,000개가 모두 고유하고, ID를 제외해도 입력 4,000/4,000개가 서로 다릅니다(이전 3,602개). 대조 묶음마다 주석에 적은 판정이 그대로 나와(묶음과 판정 불일치 0건) 위의 R2 감사 지적을 해소했습니다: {WAVE3_LEO_VERDICTS}.")}</li>
          <li>{L("Robot control-barrier QP batch: Core 24 v6.8 (wstiger-cpp-kernels) solved 1,000 trajectories × 100 steps = 100,000 QPs, and the separate C11 KKT verifier passed 100,000/100,000 in 2.26 s (slowest step 0.558 ms). 0 continuous barrier violations, smallest segment barrier value +0.004589 m²; largest primal residual 0, dual residual 9.998e-13 and duality gap 9.999e-13 (both ≤ 1e-12). 1,000/1,000 forged commands were rejected, and in 1,000/1,000 closing emergency-stop cases the solver returned <code>CORE24_PRIMAL_INFEASIBLE</code>. Limit: this verifies detection at the solver level only. Sending a stop command to an actuator and the braking kinematics are outside the solver's scope and were not tested; the model is still 2-D, with no hardware test.", "이동체 제어 barrier QP 일괄 실행: Core 24 v6.8(wstiger-cpp-kernels)로 주행 경로 1,000개 × 100단계 = QP 100,000개를 풀었고, 별도 C11 KKT 검증기가 100,000/100,000개를 통과로 판정했습니다(2.26초, 가장 느린 단계 0.558 ms). 연속 구간 barrier 위반 0건, 구간 최소 barrier 값 +0.004589 m², 최대 원시 잔차 0, dual 잔차 9.998e-13, duality gap 9.999e-13(둘 다 1e-12 이하)입니다. 위조 명령 1,000/1,000개를 거부했고, 접근 중 비상 정지 상황 1,000/1,000개에서 솔버가 <code>CORE24_PRIMAL_INFEASIBLE</code>을 냈습니다. 한계: 솔버 단계의 검출만 확인했습니다. 구동기에 정지 명령을 전달하는 과정과 제동 운동은 솔버 범위 밖이라 시험하지 않았습니다. 2차원 모델이며 하드웨어 시험은 없습니다.")}</li>
        </ul>"""


def stage2_band(lang: str) -> str:
    L = pick(lang)
    head = "".join(f'<th scope="col">{c}</th>' for c in (L("Track", "영역"), L("Measured locally", "로컬 실측"), L("Unfavourable and limits", "불리한 수치와 한계"), L("AWS Seoul run (ap-northeast-2)", "AWS Seoul 실측(ap-northeast-2)")))
    rows = "\n".join(
        f"""            <tr><td data-label="{L('Track', '영역')}"><strong>{num}</strong> {L(*name)}</td><td data-label="{L('Measured locally', '로컬 실측')}">{L(*good)}</td><td data-label="{L('Unfavourable and limits', '불리한 수치와 한계')}">{L(*bad)}</td><td data-label="{L('AWS Seoul run', 'AWS Seoul 실측')}">{L(*cloud)}</td></tr>"""
        for num, name, good, bad, cloud in STAGE2_TRACKS)
    return f"""    <section class="dom-band" id="deep-audit-tracks" aria-labelledby="deep-audit-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL · {L("DEEP ENGINEERING AUDIT TRACKS", "심화 엔지니어링 감사 영역")} · <span class="ember-inline">{L("STAGE 2 LOCAL VERIFICATION + AWS SEOUL RUN", "2단계 로컬 검증 + AWS Seoul 실행")}</span></p>
        <h2 class="heading" id="deep-audit-title">{L("Seven audit areas, six kernels: local runs and an AWS Seoul run", "7개 감사 영역, 6개 커널: 로컬 실측과 AWS Seoul 실행")}</h2>
        <p class="body-sm mt-8">{L("Cryptography, forensics, public sector, disaster, infrastructure, space and robot safety. Each kernel was built and run from source (C11, C++20, Python and Z3) on normal and fault-injected input with exit code 0; the numbers below are those runs, the favourable ones next to the unfavourable ones.", "암호, 포렌식, 공공, 재난, 인프라, 우주, 이동체 안전. 커널마다 소스(C11, C++20, Python과 Z3)에서 빌드·실행해 정상·결함 주입 입력으로 돌렸고 종료 코드는 0이었습니다. 아래 수치는 그 실행 결과이며 유리한 수치와 불리한 수치를 함께 적었습니다.")}</p>
        <p class="body-sm mt-8">{L(*STAGE2_CLOUD_NOTE)}<a href="/cases/stage2-cloud-results.json">/cases/stage2-cloud-results.json</a>.</p>
        <table class="dom-table deep-audit-table" id="deep-audit-table">
          <thead><tr>{head}</tr></thead>
          <tbody>
{rows}
          </tbody>
        </table>
{stage2_wave3(lang)}
      </div>
    </section>"""


# --------------------------------------------------------------------------- Vericull Domain pages
def domain_pages(lang: str):
    L = pick(lang)
    return [
        ("domainre", "/domainre/", L("Reader", "분석기"), L("Read a Mach-O arm64 or stripped ELF64 AArch64 program in this browser. The file does not leave it.", "Mach-O arm64·스트립된 ELF64 AArch64 프로그램을 브라우저 안에서 분석합니다. 파일은 브라우저 밖으로 전송되지 않습니다.")),
        ("domain-how", "/domainre/how/", L("How it reads", "분석 방법"), L("Four readers, the grades they give, the seal, and what runs in your browser.", "분석기 네 가지와 등급 체계, 봉인 방식, 브라우저 실행 환경을 설명합니다.")),
        ("domain-record", "/domainre/record/", L("Measured record", "실측 기록"), L("How often each grade was right on programs the engine had never seen, the ELF score against public tools, and a correction to it.", "엔진이 처음 접한 프로그램에서 등급별 판정이 얼마나 자주 맞았는지, ELF 점수를 공개 도구와 비교한 기록과 그 정정 내용입니다.")),
        ("domain-limits", "/domainre/limits/", L("Scope and limits", "범위와 한계"), L("What it reads, what it leaves open, and what it does not do.", "분석 범위, 판정 유보 항목, 미지원 범위를 안내합니다.")),
    ]


def domain_tabs(lang: str, active: str) -> str:
    p = "/ko" if lang == "ko" else ""
    links = "\n".join(
        f'          <a href="{p}{path}"{" aria-current=\"page\"" if key == active else ""}>{html.escape(label)}</a>'
        for key, path, label, _ in domain_pages(lang))
    return f"""<nav class="dom-tabs" aria-label="Vericull Domain">
{links}
        </nav>"""


def domain_bundle():
    manifest = json.loads(DOMAIN_ENGINE.read_text(encoding="utf-8"))
    with zipfile.ZipFile(DOMAIN_ENGINE.parent / "engine.zip") as archive:
        calibration = json.loads(archive.read("domainre/calibration.json"))
    return manifest, calibration


UNKNOWNS = [
    ("indirect-jump", ("A jump through a pointer. Where it goes is decided while the program runs.", "포인터를 거치는 점프입니다. 목적지는 프로그램 실행 중에 결정됩니다.")),
    ("unresolved-jump", ("A switch whose table could not be read.", "점프 테이블을 읽지 못한 switch 문입니다.")),
    ("possible-tail-jump", ("A jump that may be a call to another function made at the very end of this one.", "함수의 맨 끝에서 다른 함수를 호출하는 것일 수도 있는 점프입니다.")),
    ("runs-into", ("A function that runs straight into the next one without returning.", "반환하지 않고 곧바로 다음 함수로 이어지는 함수입니다.")),
    ("opaque-bytes", ("Bytes in the code section that are not instructions.", "코드 섹션 안에 있지만 명령어가 아닌 바이트입니다.")),
    ("traps-outside-functions", ("Trap instructions that belong to no function.", "어느 함수에도 속하지 않는 트랩 명령어입니다.")),
]
GRADES = [
    ("agreed", ("Two or more engines state it and none disagrees.", "둘 이상의 엔진이 같은 판별을 냈고 이견이 없습니다.")),
    ("single", ("One engine states it, on a reason that was measured strong.", "단일 엔진이 신뢰도가 입증된 근거로 판별했습니다.")),
    ("tentative", ("One engine states it, on a reason that was not measured strong. Treat it as a lead.", "단일 엔진이 신뢰도가 입증되지 않은 근거로 판별했습니다. 단서로만 참고하세요.")),
    ("contested", ("An engine places the address inside another function.", "한 엔진이 해당 주소를 다른 함수의 내부로 판정했습니다.")),
]


def _n(value):
    return f"{value:,}"


def _rate(counted):
    total = counted["right"] + counted["wrong"]
    return f"{counted['right'] / total:.4f}" if total else "—"


ELF_RECORD = PUB / "domainre" / "evidence" / "elf-v06-record.json"
ELF_RECORD_V07 = PUB / "domainre" / "evidence" / "elf-v07-record.json"


ELF_EXTERNAL = PUB / "domainre" / "evidence" / "external-funprobe-v070.json"


def elf_external_section(lang: str) -> str:
    """The first score of v0.7.0 on programs and answers published by the FunProbe authors. Every number comes from the evidence file."""
    L = pick(lang)
    rec = json.loads(ELF_EXTERNAL.read_text(encoding="utf-8"))
    bench, err, ci, paper = rec["benchmark"], rec["errors"], rec["start_f1_percent_ci95"], rec["published_by_the_benchmark_authors"]
    s, n = rec["scores"]["domainre_v07"]["start"], rec["scores"]["eh_frame_table"]["start"]
    old = json.loads(ELF_RECORD_V07.read_text(encoding="utf-8"))["scores"]["v06_comparison_programs"]["domainre_v07"]["no_eh_frame"]["start"]["f1"]
    heads = (L("Reader", "분석기"), L("Starts right / wrong / missed", "시작 정답 / 오탐 / 누락"), L("Start F1, percent", "시작 F1(%)"), L("95% interval", "95% 구간"), L("GCC programs", "GCC 프로그램"), L("Clang programs", "Clang 프로그램"))
    def cell(label, value, numeric=True):
        return f'<td data-label="{html.escape(label)}"{" class=\"num\"" if numeric else ""}>{value}</td>'
    def row(name, key):
        r = rec["scores"][key]
        c, by = r["start"], r["by_compiler"]
        return ("            <tr>" + cell(heads[0], name, False) + cell(heads[1], f"{c['tp']:,} / {c['fp']:,} / {c['fn']:,}") + cell(heads[2], f"{c['f1']:.3f}")
                + cell(heads[3], f"{ci[key][0]:.3f}–{ci[key][1]:.3f}") + cell(heads[4], f"{by['gcc']['f1']:.3f}") + cell(heads[5], f"{by['clang']['f1']:.3f}") + "</tr>")
    rows = [row("<strong>DomainRE v0.7.0</strong>", "domainre_v07"), row(L("The .eh_frame table, repeated as it stands", ".eh_frame 표를 그대로 옮긴 결과"), "eh_frame_table"),
            "            <tr>" + cell(heads[0], L("FunProbe, as reported in its paper", "FunProbe, 저자들이 발표한 값"), False) + "".join(cell(h, "—") for h in heads[1:4])
            + cell(heads[4], f"{paper['start_f1_percent']['gcc']:.2f}") + cell(heads[5], f"{paper['start_f1_percent']['clang']:.2f}") + "</tr>"]
    site = "https://vericull.risconlabs.com"
    commands = "\n".join([f"curl -O {site}{rec['reproduce']['engine']}", f"curl -O {site}{rec['reproduce']['run']}", f"curl -O {site}{rec['reproduce']['decoder']}", f"curl -O {site}{rec['reproduce']['score']}", "python3 run.py engine-v070.zip bench answers", "python3 score.py bench answers"])
    source = f'<a href="{bench["url"]}" target="_blank" rel="noopener noreferrer">bench.zip</a>'
    return f"""          <h2 class="heading dom-gap" id="vd-elf-external">{L("ELF64 AArch64, v0.7.0: first score on another group's benchmark", "ELF64 AArch64 v0.7.0: 외부 벤치마크 1차 점수")}</h2>
          <p class="body-sm mt-8">{L(f"The authors of FunProbe (ESEC/FSE 2023) published their {bench['programs']:,} stripped AArch64 programs together with the answers. We froze v0.7.0 and the scoring rule, then scored the benchmark once, on 25 December 2026. v0.7.0 found {s['tp']:,} of {bench['functions']:,} function starts and reported {s['fp']:,} wrong ones.",
             f"FunProbe(ESEC/FSE 2023) 저자들은 스트립된 AArch64 프로그램 {bench['programs']:,}개와 정답을 함께 공개했습니다. v0.7.0과 채점 규칙을 먼저 고정한 뒤 2026년 12월 25일에 한 번 채점했습니다. v0.7.0은 함수 시작 {bench['functions']:,}개 중 {s['tp']:,}개를 찾았고, 잘못 보고한 시작은 {s['fp']:,}개입니다.")}</p>
          <table class="dom-table" id="vd-elf-external-table"><thead><tr>{"".join(f'<th scope="col">{h}</th>' for h in heads)}</tr></thead><tbody>
{chr(10).join(rows)}
          </tbody></table>
          <p class="body-sm mt-8">{L(f"All {err['missed_linker_stubs']} missed starts are linker stubs, short pieces the linker adds to work around a processor erratum. No other function was missed. Of the {s['fp']:,} wrong starts, {err['wrong_within_4_bytes_of_a_linker_stub']} are 4 bytes away from such a stub.",
             f"놓친 시작 {err['missed_linker_stubs']}개는 모두 링커가 프로세서 결함을 피하려고 넣은 작은 코드 조각입니다. 그 밖의 함수는 하나도 놓치지 않았습니다. 잘못 보고한 {s['fp']:,}개 중 {err['wrong_within_4_bytes_of_a_linker_stub']}개는 이런 조각의 시작과 4바이트 차이입니다.")}</p>
          <p class="body-sm mt-8">{L(f"The lead over the table is {ci['difference'][0]:.2f} to {ci['difference'][1]:.2f} points (95 percent interval). FunProbe's numbers are copied from its paper, and we have not run it again on these files, so we give no interval for that difference. These programs keep their .eh_frame table. Without that table the task is harder: on our own 112 programs v0.7.0 scores {100 * old:.2f} percent.",
             f"표를 그대로 옮긴 결과와의 차이는 95% 구간으로 {ci['difference'][0]:.2f}~{ci['difference'][1]:.2f}점입니다. FunProbe의 값은 저자들이 발표한 수치를 옮긴 것이고 같은 파일에서 다시 실행하지 않았으므로 그 차이의 구간은 적지 않습니다. 이 프로그램들에는 .eh_frame 표가 남아 있습니다. 표가 없으면 점수가 내려갑니다. 표를 지운 자체 프로그램 112개에서 v0.7.0의 시작 F1은 {100 * old:.2f}%입니다.")}</p>
          <h3 class="heading-sm dom-gap">{L("Compute this score yourself", "이 점수 직접 계산하기")}</h3>
          <p class="body-sm mt-8">{L("Download ", "")}{source}{L(" (8.7 GB) and unpack its bench folder. The commands run the v0.7.0 engine, which this site keeps for this purpose, and need libLLVM. They take about 10 minutes on 8 cores. All counts are in ", "(8.7GB)을 받아 bench 폴더를 풀어 주세요. 아래 명령은 이 사이트에 따로 보관한 v0.7.0 엔진을 실행하며, libLLVM이 필요합니다. 8코어에서 약 10분 걸립니다. 모든 수치는 ")}<a href="/domainre/evidence/external-funprobe-v070.json">external-funprobe-v070.json</a>{L(".", "에 있습니다.")}</p>
          <pre class="pre-wrap-code mt-8">{html.escape(commands)}</pre>"""


ELF_ORACLEGT = PUB / "domainre" / "evidence" / "external-oraclegt-v070.json"


def elf_oraclegt_section(lang: str) -> str:
    """The first score of v0.7.0 on OracleGT, next to the answers the authors stored. Every number comes from the evidence file."""
    L = pick(lang)
    rec = json.loads(ELF_ORACLEGT.read_text(encoding="utf-8"))
    bench, scores, limit = rec["benchmark"], rec["scores"], rec["time_limit"]
    ours = scores["domainre_v07"]
    s, early = ours["start"], limit["correction"]["first_sum"]
    heads = (L("Reader", "분석기"), L("Starts right / wrong / missed", "시작 정답 / 오탐 / 누락"), L("Start F1, percent", "시작 F1(%)"), L("95% interval", "95% 구간"), L("GCC programs", "GCC 프로그램"), L("Clang programs", "Clang 프로그램"),
             L("v0.7.0 lead, 95% interval", "v0.7.0과의 차이, 95% 구간"))
    def cell(label, value, numeric=True):
        return f'<td data-label="{html.escape(label)}"{" class=\"num\"" if numeric else ""}>{value}</td>'
    def row(key):
        r = scores[key]
        c, by = r["start"], r["by_compiler"]
        name = "<strong>DomainRE v0.7.0</strong>" if key == "domainre_v07" else L("The .eh_frame table, repeated as it stands", ".eh_frame 표를 그대로 옮긴 결과") if key == "eh_frame_table" else r["name"]
        lead = "—" if key == "domainre_v07" else "{:+.1f} ~ {:+.1f}".format(*r["domainre_lead_ci95"]) if lang == "ko" else "{:+.1f} to {:+.1f}".format(*r["domainre_lead_ci95"])
        return ("            <tr>" + cell(heads[0], name, False) + cell(heads[1], f"{c['tp']:,} / {c['fp']:,} / {c['fn']:,}") + cell(heads[2], f"{c['f1']:.2f}") + cell(heads[3], f"{r['ci95'][0]:.1f}–{r['ci95'][1]:.1f}")
                + cell(heads[4], f"{by['gcc']['f1']:.2f}") + cell(heads[5], f"{by['clang']['f1']:.2f}") + cell(heads[6], lead) + "</tr>")
    rows = [row(k) for k in sorted(scores, key=lambda k: -scores[k]["start"]["f1"])]
    site = "https://vericull.risconlabs.com"
    raw = rec["reproduce"]["authors_script"].replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
    commands = "\n".join([f"curl -O {site}{rec['reproduce']['engine']}", f"curl -O {site}{rec['reproduce']['run']}", f"curl -O {site}{rec['reproduce']['decoder']}", f"curl -O {site}{rec['reproduce']['score']}", f"curl -O {raw}",
                          "python3 run.py engine-v070.zip aarch64_executables answers", "python3 score.py aarch64_executables answers compareFuncsArmMips.py"])
    source = f'<a href="{bench["url"]}" target="_blank" rel="noopener noreferrer">{bench["file"]}</a>'
    return f"""          <h2 class="heading dom-gap" id="vd-elf-oraclegt">{L("ELF64 AArch64, v0.7.0: first score on OracleGT, a second outside benchmark", "ELF64 AArch64 v0.7.0: 두 번째 외부 벤치마크 OracleGT 1차 점수")}</h2>
          <p class="body-sm mt-8">{L(f"OracleGT is a data set of real programs with answers recorded by the compiler, published in May 2022 together with the answers of other tools. We scored v0.7.0 on its {bench['programs']:,} AArch64 programs on 25 December 2026, with the engine and the authors' scoring rule fixed beforehand. v0.7.0 scored {s['f1']:.2f} percent. On these programs it cannot be told apart from Ghidra and Binary Ninja, and it is ahead of the other readers in the table.",
             f"OracleGT는 컴파일러가 기록한 정답이 붙은 실제 프로그램 자료이고, 다른 도구의 답과 함께 2022년 5월에 공개됐습니다. 엔진과 저자들의 채점 규칙을 먼저 고정한 뒤, 2026년 12월 25일에 AArch64 프로그램 {bench['programs']:,}개로 v0.7.0을 채점했습니다. 점수는 {s['f1']:.2f}%입니다. 이 자료에서 Ghidra, Binary Ninja와는 우열을 가릴 수 없고, 표에 있는 다른 분석기보다는 높습니다.")}</p>
          <table class="dom-table" id="vd-elf-oraclegt-table"><thead><tr>{"".join(f'<th scope="col">{h}</th>' for h in heads)}</tr></thead><tbody>
{chr(10).join(rows)}
          </tbody></table>
          <p class="body-sm mt-8">{L(f"The weak point is speed. {limit['programs_over_the_limit']} programs ran past the limit of {limit['seconds_per_program']} seconds, all of them built with Clang, among them builds of git, busybox and Xalan. All of their functions count as missed, which is more than 98,000 of the {s['fn']:,} missed starts. With GCC, where no program ran out of time, v0.7.0 scored {ours['by_compiler']['gcc']['f1']:.2f} percent.",
             f"약점은 속도입니다. 프로그램 {limit['programs_over_the_limit']}개가 제한 시간 {limit['seconds_per_program']}초 안에 끝나지 않았고, 모두 Clang으로 만든 것입니다(git, busybox, Xalan 등). 이 프로그램들의 함수는 전부 누락으로 계산했으며, 누락 {s['fn']:,}개 중 98,000개 이상이 여기서 나왔습니다. 시간 초과가 없는 GCC에서는 {ours['by_compiler']['gcc']['f1']:.2f}%입니다.")}</p>
          <p class="body-sm mt-8">{L(f"One correction: our runner stopped programs at 300 seconds instead of the {limit['seconds_per_program']} fixed in the rule. The first sum came to {early['f1']:.2f} percent because it counted three answers that arrived too late. The table uses the fixed rule.",
             f"정정이 하나 있습니다. 실행기가 규칙에 정한 {limit['seconds_per_program']}초가 아니라 300초에서 프로그램을 멈췄습니다. 그래서 처음 합산한 값은 제한 시간 뒤에 나온 답 3개까지 포함해 {early['f1']:.2f}%였습니다. 표의 값은 정한 규칙대로 다시 합산한 것입니다.")}</p>
          <p class="body-sm mt-8">{L("The answers of Ghidra, Binary Ninja, IDA Pro, radare2 and angr are the ones stored in the data set. We did not run these tools, and newer versions may score differently. Each of them is missing a few programs, so the last column compares v0.7.0 on the same programs only.",
             "Ghidra, Binary Ninja, IDA Pro, radare2, angr의 답은 자료에 저장된 것을 그대로 썼습니다. 직접 실행한 것이 아니므로 최신 버전의 점수는 다를 수 있습니다. 도구마다 답이 없는 프로그램이 일부 있어, 맨 오른쪽 열은 같은 프로그램에서만 비교한 값입니다.")}</p>
          <h3 class="heading-sm dom-gap">{L("Compute the OracleGT score yourself", "OracleGT 점수 직접 계산하기")}</h3>
          <p class="body-sm mt-8">{L("Download ", "")}{source}{L(" (10.3 GB, CC BY 4.0) and unpack testsuite/aarch64_executables. The commands strip the programs, run the v0.7.0 engine kept on this site and score the answers. They need libLLVM and take about 20 minutes on 8 cores. A slower computer can score lower because of the time limit. All counts are in ", "(10.3GB, CC BY 4.0)를 받아 testsuite/aarch64_executables를 풀어 주세요. 아래 명령은 심볼을 지우고, 이 사이트에 보관한 v0.7.0 엔진을 실행한 뒤 채점합니다. libLLVM이 필요하고 8코어에서 약 20분 걸립니다. 제한 시간이 있어 느린 컴퓨터에서는 점수가 낮게 나올 수 있습니다. 모든 수치는 ")}<a href="/domainre/evidence/external-oraclegt-v070.json">external-oraclegt-v070.json</a>{L(".", "에 있습니다.")}</p>
          <pre class="pre-wrap-code mt-8">{html.escape(commands)}</pre>"""


ELF_DEVELOPMENT = PUB / "domainre" / "evidence" / "development-v080.json"
ELF_NEW = PUB / "domainre" / "evidence" / "newprograms-v0100.json"


def elf_new_section(lang: str) -> str:
    """The programs drawn on 2026-12-25: v0.8.0 seeing them for the first time, v0.10.0 after improvement, and other readers."""
    L = pick(lang)
    rec = json.loads(ELF_NEW.read_text(encoding="utf-8"))
    deb, tal, small, hour = rec["debian"], rec["talos"], rec["debian_one_program_of_150_packages"], rec["debian_one_program_of_150_packages_one_hour"]
    shipped, bare = "as_shipped", "unwind_table_removed"
    def cell(label, value, numeric=True):
        return f'<td data-label="{html.escape(label)}"{" class=\"num\"" if numeric else ""}>{value}</td>'
    def table(name, heads, rows):
        body = "\n".join("            <tr>" + "".join(cell(h, v, i > 0) for i, (h, v) in enumerate(zip(heads, row))) + "</tr>" for row in rows)
        return f'''<table class="dom-table" id="{name}"><thead><tr>{"".join(f'<th scope="col">{h}</th>' for h in heads)}</tr></thead><tbody>
{body}
          </tbody></table>'''
    def two(x):
        """Two decimals, and more where two would turn a score with errors into 100.00."""
        return next(t for t in (f"{x:.{n}f}" for n in (2, 3, 4, 5, 6)) if x == 100 or float(t) < 100)
    score = lambda s, k: two(s[k]["f1"]) if k in s else "—"
    heads = (L("Data", "시험"), L("v0.8.0, first score: start F1", "v0.8.0 1차 점수: 시작 F1"), L("v0.8.0, first score: exact bound F1", "v0.8.0 1차 점수: 정확 경계 F1"),
             L("v0.10.0, after improvement: start F1", "v0.10.0 개선 뒤 점수: 시작 F1"), L("95% interval", "95% 구간"), L("v0.10.0, after improvement: exact bound F1", "v0.10.0 개선 뒤 점수: 정확 경계 F1"))
    rows = []
    for name, sheet in ((L("Debian, with .eh_frame", "Debian, .eh_frame 있음"), deb[shipped]), (L("Debian, .eh_frame removed", "Debian, .eh_frame 없음"), deb[bare]),
                        (L("Talos, with .eh_frame", "Talos, .eh_frame 있음"), tal[shipped]), (L("Talos, .eh_frame removed", "Talos, .eh_frame 없음"), tal[bare])):
        a, b = sheet["scores"]["v0.8.0"], sheet["scores"]["v0.10.0"]
        rows.append((name, score(a, "start"), score(a, "end"), score(b, "start"), "–".join(map(two, b["start"]["ci95"])), score(b, "end")))
    others = (L("Reader", "분석기"), L("With .eh_frame: start F1", ".eh_frame 있음: 시작 F1"), L("With .eh_frame: exact bound F1", ".eh_frame 있음: 정확 경계 F1"),
              L("Without: start F1", ".eh_frame 없음: 시작 F1"), L("Without: exact bound F1", ".eh_frame 없음: 정확 경계 F1"), L("No answer, with / without", "답 없음, 있음 / 없음"))
    lines = []
    for key, name in (("v0.10.0", "<strong>DomainRE v0.10.0</strong>"), ("eh_frame_table", L("The .eh_frame table, repeated as it stands", ".eh_frame 표를 그대로 옮긴 결과")), ("ghidra_12.0.4", "Ghidra 12.0.4"),
                      ("one_hour", L("Ghidra 12.0.4, one hour per program", "Ghidra 12.0.4, 제한 1시간")), ("ddisasm_1.9.5", "ddisasm 1.9.5"), ("funprobe", "FunProbe"), ("angr_10.0.10", "angr 10.0.10"), ("rizin_0.9.1", "rizin 0.9.1")):
        a, b = (hour[c]["scores"]["ghidra_12.0.4"] if key == "one_hour" else small[c]["scores"].get(key) for c in (shipped, bare))
        if a or b:
            lines.append((name, *(score(x or {}, k) for x in (a, b) for k in ("start", "end")), " / ".join(str(x["programs_without_an_answer"]) if x else "—" for x in (a, b))))
    old, new = deb[bare]["scores"]["v0.8.0"]["start"]["f1"], tal[bare]["scores"]["v0.8.0"]["start"]["f1"]
    web, fresh = rec["browser_vs_command_line"]["own_programs"], rec["browser_vs_command_line"]["new_programs"]
    late = rec["talos_programs_scored_before_the_search_settled"]
    return f"""          <h2 class="heading dom-gap" id="vd-elf-new">{L("ELF64 AArch64, programs new to DomainRE", "ELF64 AArch64, 처음 보는 프로그램")}</h2>
          <p class="body-sm mt-8">{L(f"On December 25, 2026 we drew new test programs: {deb[shipped]['programs']} C and C++ programs from {deb[shipped]['units']} Debian 13 source packages taken at random, and {tal[shipped]['programs']} builds of clamav, curl, nmap, unrar and z3 from a set published by Cisco Talos. We fixed the programs, the answers and the scoring rule, and recorded their hashes, before v0.8.0 ran on them.",
             f"2026년 12월 25일에 새 시험 프로그램을 모았습니다. Debian 13 소스 꾸러미 {deb[shipped]['units']}개에서 무작위로 고른 C·C++ 프로그램 {deb[shipped]['programs']}개와, Cisco Talos가 공개한 자료 가운데 clamav, curl, nmap, unrar, z3를 여러 방식으로 빌드한 {tal[shipped]['programs']}개입니다. v0.8.0을 실행하기 전에 프로그램과 정답, 채점 규칙을 정하고 해시를 기록했습니다.")}</p>
          <p class="body-sm mt-8">{L(f"With the .eh_frame table removed, v0.8.0 scored {old:.2f} percent on Debian and {new:.2f} percent on Talos. We read the errors and wrote v0.10.0, which is the engine on this site now. Because v0.10.0 was made with these answers known, its scores here are scores after improvement. They do not show how it does on programs it has not seen.",
             f".eh_frame 표를 지우면 v0.8.0의 점수는 Debian에서 {old:.2f}%, Talos에서 {new:.2f}%였습니다. 이 오답을 읽고 v0.10.0을 만들었고, 지금 이 사이트의 엔진은 v0.10.0입니다. v0.10.0은 정답을 아는 상태에서 만들었으므로 아래 점수는 개선 뒤 점수입니다. 이 점수로는 처음 보는 프로그램에서의 성능을 알 수 없습니다.")}</p>
          {table("vd-elf-new-table", heads, rows)}
          <p class="body-sm mt-8">{L(f"With .eh_frame removed, v0.10.0 did not settle on {late['v0.10.0'][bare]} of the {late['programs_of_z3']} builds of z3 within its limit of {late['limit_seconds']} seconds. We scored the answer it had at that point.",
             f".eh_frame을 지운 z3 빌드 {late['programs_of_z3']}개 가운데 {late['v0.10.0'][bare]}개는 v0.10.0이 계산 제한 {late['limit_seconds']}초 안에 분석을 끝내지 못했습니다. 이 프로그램은 그때까지 나온 답으로 채점했습니다.")}</p>
          <h3 class="heading dom-gap">{L("Next to other tools", "다른 분석기와 비교")}</h3>
          <p class="body-sm mt-8">{L(f"Slow tools ran on one program from each of {small[shipped]['programs']} Debian packages, chosen before any of them ran, with ten minutes per program. A program without an answer counts as all functions missed. With .eh_frame, Ghidra did not finish one large program, mednafen, and that alone takes its score from {hour[shipped]['scores']['ghidra_12.0.4']['start']['f1']:.2f} to {small[shipped]['scores']['ghidra_12.0.4']['start']['f1']:.2f}. The table also shows its result with one hour. FunProbe stopped with an error on every program that still had .eh_frame, and it reports only starts.",
             f"느린 도구는 Debian 꾸러미 {small[shipped]['programs']}개에서 프로그램을 하나만 정해 실행했습니다. 목록은 실행 전에 정했고, 제한 시간은 프로그램마다 10분입니다. 답을 내지 못한 프로그램은 함수를 모두 놓친 것으로 계산합니다. .eh_frame이 있을 때 Ghidra는 큰 프로그램 하나(mednafen)를 끝내지 못했고, 그 하나 때문에 점수가 {hour[shipped]['scores']['ghidra_12.0.4']['start']['f1']:.2f}에서 {small[shipped]['scores']['ghidra_12.0.4']['start']['f1']:.2f}로 낮아졌습니다. 그래서 제한을 1시간으로 늘린 결과도 함께 적었습니다. FunProbe는 .eh_frame이 있는 프로그램에서 모두 오류로 멈추었고, 시작 위치만 알려 줍니다.")}</p>
          {table("vd-elf-new-readers", others, lines)}
          <p class="body-sm mt-8">{L(f"We drew these programs ourselves. A first score for v0.10.0 needs programs drawn by someone else, and that is the next test. The engine on this page and the command line gave the same starts on all {web['same_starts'] + fresh['same_starts']} ELF programs we compared, and the same ends on {web['same_bounds'] + fresh['same_ranges']}. All counts are in ",
             f"이 프로그램은 우리가 직접 정했습니다. v0.10.0의 1차 점수는 다른 사람이 고른 프로그램으로 채점해야 하며, 이것이 다음 시험입니다. 이 페이지의 엔진과 명령줄 엔진은 비교한 ELF 프로그램 {web['same_starts'] + fresh['same_starts']}개 모두에서 시작을 똑같이 찾았고, 끝까지 모두 같은 프로그램은 {web['same_bounds'] + fresh['same_ranges']}개입니다. 모든 수치는 ")}<a href="/domainre/evidence/newprograms-v0100.json">newprograms-v0100.json</a>{L(". The scripts that draw, run and score are listed there under ", "에 있습니다. 자료를 고르고 실행하고 채점하는 스크립트는 그 파일의 ")}<code>reproduce</code>{L(".", " 항목에 적었습니다.")}</p>"""


def elf_v08_section(lang: str) -> str:
    """v0.8.0 on the benchmarks that are open now, kept apart from the first scores. Every number comes from the evidence file."""
    L = pick(lang)
    rec = json.loads(ELF_DEVELOPMENT.read_text(encoding="utf-8"))
    old, new = "v0.7.0_first_score", "v0.8.0_after_improvement"
    oracle, fun, own, web = rec["oraclegt"], rec["funprobe"], rec["own_programs_224"]["v06_comparison_programs"], rec["browser_vs_command_line"]
    heads = (L("Data", "시험"), L("v0.7.0 (first score on the outside benchmarks)", "v0.7.0(외부 벤치마크는 1차 점수)"), L("v0.8.0, after improvement", "v0.8.0 개선 뒤 점수"), L("95% interval, v0.8.0", "v0.8.0의 95% 구간"), L("Right / wrong / missed, v0.8.0", "v0.8.0 정답 / 오탐 / 누락"))
    def cell(label, value, numeric=True):
        return f'<td data-label="{html.escape(label)}"{" class=\"num\"" if numeric else ""}>{value}</td>'
    rows = []
    for name, r in ((L("OracleGT, start F1, percent", "OracleGT, 시작 F1(%)"), oracle), (L("FunProbe, start F1, percent", "FunProbe, 시작 F1(%)"), fun)):
        a, b = r["start"][old], r["start"][new]
        rows.append("            <tr>" + cell(heads[0], name, False) + cell(heads[1], f"{a['f1']:.3f}") + cell(heads[2], f"{b['f1']:.3f}") + cell(heads[3], f"{b['ci95'][0]:.3f}–{b['ci95'][1]:.3f}" if b["fp"] + b["fn"] else "—")
                    + cell(heads[4], f"{b['tp']:,} / {b['fp']:,} / {b['fn']:,}") + "</tr>")
    for name, cond in ((L("Our 112 programs, .eh_frame removed", "자체 프로그램 112개, .eh_frame 없음"), "no_eh_frame"), (L("Our 112 programs, with .eh_frame", "자체 프로그램 112개, .eh_frame 있음"), "with_eh_frame")):
        a, b = own["domainre_v07"][cond]["start"], own["domainre_v08"][cond]["start"]
        rows.append("            <tr>" + cell(heads[0], name, False) + cell(heads[1], f"{100 * a['f1']:.3f}") + cell(heads[2], f"{100 * b['f1']:.3f}") + cell(heads[3], "—") + cell(heads[4], f"{b['tp']:,} / {b['fp']:,} / {b['fn']:,}") + "</tr>")
    s, limit = oracle["start"][new], oracle["programs_over_the_limit_of_240_seconds"]
    faster = oracle["engine_seconds_in_total"][old] / oracle["engine_seconds_in_total"][new]
    site = "https://vericull.risconlabs.com"
    return f"""          <h2 class="heading dom-gap" id="vd-elf-v08">{L("ELF64 AArch64, v0.8.0: scores after improvement", "ELF64 AArch64 v0.8.0: 개선 뒤 점수")}</h2>
          <p class="body-sm mt-8">{L(f"We read the errors of v0.7.0 on both outside benchmarks and used them to write v0.8.0. On OracleGT it scores {s['f1']:.2f} percent, and all {oracle['programs']:,} programs finish within the time limit ({limit[old]} did not with v0.7.0). Added up over all programs, the analysis is {faster:.0f} times as fast.",
             f"두 외부 벤치마크에서 나온 v0.7.0의 오답을 읽고 v0.8.0을 만들었습니다. OracleGT 점수는 {s['f1']:.2f}%이고, 프로그램 {oracle['programs']:,}개를 모두 제한 시간 안에 분석했습니다(v0.7.0에서는 {limit[old]}개가 시간 초과였습니다). 모든 프로그램의 분석 시간을 더해 비교하면 {faster:.0f}배 빠릅니다.")}</p>
          <p class="body-sm mt-8">{L("v0.8.0 was made with the answers known, so these numbers do not show how it does on programs it has not seen. The score of 100 on FunProbe means that every error we knew of there is fixed, not that the engine makes no errors. The first scores above stay as they are. A new first score needs a benchmark that we have not opened.",
             "v0.8.0은 정답을 아는 상태에서 만들었으므로, 이 점수로는 처음 보는 프로그램에서의 성능을 알 수 없습니다. FunProbe의 100점은 이 자료에서 알려진 오답을 모두 고쳤다는 뜻이며, 엔진이 틀리지 않는다는 뜻은 아닙니다. 위의 1차 점수는 바꾸지 않습니다. 새 1차 점수는 아직 열어 보지 않은 벤치마크로 채점해야 합니다.")}</p>
          <table class="dom-table" id="vd-elf-v08-table"><thead><tr>{"".join(f'<th scope="col">{h}</th>' for h in heads)}</tr></thead><tbody>
{chr(10).join(rows)}
          </tbody></table>
          <p class="body-sm mt-8">{L("Most of the change comes from four places: jump tables whose address is computed far from the jump or kept on the stack, functions reached only through a table of addresses, functions that start right after a call that never returns, and the short pieces that a linker adds for the Cortex-A53 erratum 843419.",
             "달라진 결과는 대부분 네 가지에서 나왔습니다. 주소를 멀리서 계산하거나 스택에 보관하는 분기표, 주소 표에 적힌 주소로만 실행되는 함수, 돌아오지 않는 호출 바로 뒤에서 시작하는 함수, 링커가 Cortex-A53 오류(843419)를 피하려고 넣는 작은 코드 조각입니다.")}</p>
          <p class="body-sm mt-8">{L(f"The v0.8.0 engine built for the browser and the command line gave the same starts and the same ends on {web['same_starts']} of {web['programs']} ELF programs. To compute these scores, use the commands above with ",
             f"브라우저용 v0.8.0 엔진과 명령줄 엔진은 ELF 프로그램 {web['programs']}개 중 {web['same_starts']}개에서 시작과 끝을 똑같이 찾았습니다. 이 점수를 직접 계산하려면 위 명령에서 엔진만 ")}<a href="/domainre/evidence/engine-v080.zip">engine-v080.zip</a>{L(". All counts are in ", "으로 바꾸면 됩니다. 모든 수치는 ")}<a href="/domainre/evidence/development-v080.json">development-v080.json</a>{L(".", "에 있습니다.")}</p>"""


def elf_v07_section(lang: str) -> str:
    """v0.7.0 on programs that are open now, next to the reader the v0.6.0 comparison left out."""
    L = pick(lang)
    rec = json.loads(ELF_RECORD_V07.read_text(encoding="utf-8"))
    scores, web = rec["scores"]["v06_comparison_programs"], rec["browser_vs_command_line"]
    heads = (L("Reader", "분석기"), L("With .eh_frame: starts right / wrong / missed", ".eh_frame 있음: 시작 정답 / 오탐 / 누락"), L("With .eh_frame: start F1", ".eh_frame 있음: 시작 F1"),
             L("With .eh_frame: exact bound F1", ".eh_frame 있음: 정확 경계 F1"), L("Without: start F1", ".eh_frame 없음: 시작 F1"), L("Without: exact bound F1", ".eh_frame 없음: 정확 경계 F1"))
    names = (("domainre_v07", "<strong>DomainRE v0.7.0</strong>"), ("eh_frame_table", L("The .eh_frame table, repeated as it stands", ".eh_frame 표를 그대로 옮긴 결과")), ("domainre_v06", "DomainRE v0.6.0"))
    def cell(label, value, numeric=True):
        return f'<td data-label="{html.escape(label)}"{" class=\"num\"" if numeric else ""}>{value}</td>'
    rows = []
    for key, name in names:
        w, n = scores[key]["with_eh_frame"], scores[key].get("no_eh_frame")
        c = w["start"]
        rows.append("            <tr>" + cell(heads[0], name, False) + cell(heads[1], f"{c['tp']:,} / {c['fp']} / {c['fn']}") + cell(heads[2], f"{c['f1']:.4f}") + cell(heads[3], f"{w['bound']['f1']:.4f}")
                    + cell(heads[4], f"{n['start']['f1']:.4f}" if n else "—") + cell(heads[5], f"{n['bound']['f1']:.4f}" if n else "—") + "</tr>")
    v7, v6, table = (scores[k]["with_eh_frame"]["start"]["f1"] for k in ("domainre_v07", "domainre_v06", "eh_frame_table"))
    return f"""          <h2 class="heading dom-gap" id="vd-elf-v07">{L("ELF64 AArch64, v0.7.0: a correction", "ELF64 AArch64 v0.7.0: 정정 기록")}</h2>
          <p class="body-sm mt-8">{L(f"Our v0.6.0 comparison left out the simplest reader: one that repeats the function starts and ends already written in a program's .eh_frame table. We ran it on 25 December 2026. Where the table is present it scores {table:.4f} on starts, and v0.6.0 scored {v6:.4f}. v0.6.0 used the table last and let weaker evidence overrule it. v0.7.0 reads the table first, leaves out entries that are only split-off pieces of a function, and lets only direct evidence, such as a call, overrule it.",
             f"v0.6.0 비교에는 가장 단순한 분석기가 빠져 있었습니다. 프로그램의 .eh_frame 표에 적힌 함수 시작과 끝을 그대로 옮기는 방법입니다. 2026년 12월 25일에 실행해 보니, 표가 있는 프로그램에서 시작 F1은 {table:.4f}로 v0.6.0의 {v6:.4f}보다 높았습니다. v0.6.0은 다른 근거를 먼저 보고 이 표를 가장 나중에 참고했으며, 더 약한 근거가 표를 이기도록 두었습니다. v0.7.0은 표를 먼저 읽고, 함수에서 분리된 조각만 가리키는 항목은 제외하며, 호출처럼 직접적인 근거가 있을 때만 표와 다르게 판단합니다.")}</p>
          <table class="dom-table" id="vd-elf-v07-table"><thead><tr>{"".join(f'<th scope="col">{h}</th>' for h in heads)}</tr></thead><tbody>
{chr(10).join(rows)}
          </tbody></table>
          <p class="body-sm mt-8">{L("This is a regression check, not a held-out score. The 112 programs have been open since 4 December, and v0.7.0 was written after reading v0.6.0's errors on them. Without .eh_frame the two versions give the same score. The score on another group's benchmark is above.",
             "이 표는 수정 확인용이며 홀드아웃 점수가 아닙니다. 프로그램 112개는 12월 4일에 이미 열렸고, v0.7.0은 v0.6.0의 오답을 읽은 뒤에 만들었습니다. .eh_frame이 없는 조건에서는 두 버전의 점수가 같습니다. 외부 벤치마크 점수는 위에 있습니다.")}</p>
          <p class="body-sm mt-8">{L(f"The v0.7.0 browser engine and the command line gave the same starts and the same ends on {web['same_starts']} of {web['programs']} ELF programs, and the reports for {len(web['macho'])} Mach-O programs did not change. Evidence file: ",
             f"v0.7.0의 브라우저 엔진과 명령줄 엔진은 ELF 프로그램 {web['programs']}개 중 {web['same_starts']}개에서 시작과 끝을 똑같이 찾았고, Mach-O 프로그램 {len(web['macho'])}개의 보고서는 이전과 같습니다. 근거 파일: ")}<a href="/domainre/evidence/elf-v07-record.json">/domainre/evidence/elf-v07-record.json</a>.</p>
          <p class="body-sm mt-8">{L("Two notes on the v0.6.0 table below. Ghidra 12.2 has an open report that it no longer creates functions from .eh_frame entries (", "아래 v0.6.0 표를 읽을 때 참고할 점이 두 가지 있습니다. Ghidra 12.2에는 .eh_frame 항목으로 함수를 만들지 않게 됐다는 문제가 접수되어 있어(")}<a href="https://github.com/NationalSecurityAgency/ghidra/issues/9998" target="_blank" rel="noopener noreferrer">{L("issue 9998", "이슈 9998")}</a>{L("), so an earlier version should be compared as well. FunProbe's authors report a start F1 of 99.79 to 99.82 percent on their own AArch64 programs; the lower figure below is for ours.", ") 이전 버전과도 비교해야 합니다. FunProbe 저자들이 자신들의 AArch64 프로그램에서 보고한 시작 F1은 99.79~99.82%이며, 아래의 낮은 수치는 이 시험에 쓴 프로그램에서 나온 값입니다.")}</p>"""


def elf_record_sections(lang: str) -> str:
    """The ELF64 AArch64 (v0.6.0) held-out score against public tools, and the browser decoder against the command line."""
    L = pick(lang)
    rec = json.loads(ELF_RECORD.read_text(encoding="utf-8"))
    hold, bvc = rec["holdout"], rec["browser_vs_command_line"]
    th = lambda *cells: "".join(f'<th scope="col">{cell}</th>' for cell in cells)
    f4 = lambda x: "—" if x is None else f"{x:.4f}"
    ci = lambda b: "—" if b is None else f"+{b['diff']:.4f}<br>[{b['ci95_lo']:+.4f}, {b['ci95_hi']:+.4f}]"
    def cell(label, value, numeric=True):
        return f'<td data-label="{html.escape(label)}"{" class=\"num\"" if numeric else ""}>{value}</td>'
    heads = (L("Tool", "도구"), L("With .eh_frame: start F1", ".eh_frame 있음: 시작 F1"), L("With .eh_frame: exact bound F1", ".eh_frame 있음: 정확 경계 F1"),
             L("Without: start F1", ".eh_frame 없음: 시작 F1"), L("Without: exact bound F1", ".eh_frame 없음: 정확 경계 F1"), L("Mean seconds per program", "프로그램 1개당 소요 초(두 조건의 중간)"))
    rows = []
    for tool, data in hold["tools"].items():
        w, n = data["with_eh_frame"], data["no_eh_frame"]
        name = f"<strong>{html.escape(data['label'])}</strong>" if tool == "domainre_v06" else html.escape(data["label"])
        ok = lambda c: "" if c["ok_bins"] == c["n_bins"] else L(f" ({c['ok_bins']}/{c['n_bins']} ran)", f" ({c['n_bins']}개 중 {c['ok_bins']}개 실행)")
        rows.append("            <tr>" + cell(heads[0], name, False) + cell(heads[1], f4(w["start"]["f1"]) + ok(w)) + cell(heads[2], f4(w["bound"] and w["bound"]["f1"]))
                    + cell(heads[3], f4(n["start"]["f1"]) + ok(n)) + cell(heads[4], f4(n["bound"] and n["bound"]["f1"])) + cell(heads[5], f"{(w['mean_seconds'] + n['mean_seconds']) / 2:.2f}") + "</tr>")
    dheads = (L("Against", "비교 도구"), L("With .eh_frame: start", ".eh_frame 있음: 시작"), L("With .eh_frame: bound", ".eh_frame 있음: 경계"), L("Without: start", ".eh_frame 없음: 시작"), L("Without: bound", ".eh_frame 없음: 경계"))
    drows = []
    for tool, data in hold["tools"].items():
        if tool == "domainre_v06":
            continue
        w, n = hold["bootstrap"]["with_eh_frame"][tool], hold["bootstrap"]["no_eh_frame"][tool]
        drows.append("            <tr>" + cell(dheads[0], html.escape(data["label"]), False) + cell(dheads[1], ci(w["start"])) + cell(dheads[2], ci(w["bound"]))
                     + cell(dheads[3], ci(n["start"])) + cell(dheads[4], ci(n["bound"])) + "</tr>")
    lows = [b["ci95_lo"] for cond in hold["bootstrap"].values() for tool, m in cond.items() for b in m.values() if b is not None]
    mc, ll = bvc["micro"]["capstone"], bvc["micro"]["llvm"]
    dt, mo, smp = bvc["decoder_text"], bvc["macho_non_regression"], bvc["browser_sample"]
    vh = hold["tools"]["domainre_v06"]
    return f"""          <h2 class="heading dom-gap" id="vd-elf-holdout">{L("ELF64 AArch64, v0.6.0: held-out score against five public tools", "ELF64 AArch64 v0.6.0: 공개 도구 5종과 비교한 홀드아웃 점수")}</h2>
          <p class="body-sm mt-8">{L(f"{hold['binaries']} stripped programs: ", f"개발에 한 번도 쓰지 않은 스트립 프로그램 {hold['binaries']}개: ")}{html.escape(hold['design'])} {L(f"DomainRE v0.6.0 scored start F1 {vh['with_eh_frame']['start']['f1']:.4f} and exact bound F1 {vh['with_eh_frame']['bound']['f1']:.4f} with .eh_frame, and {vh['no_eh_frame']['start']['f1']:.4f} and {vh['no_eh_frame']['bound']['f1']:.4f} without. Measured with {hold['measured_with']}.", f"DomainRE v0.6.0의 시작 F1·정확 경계 F1은 .eh_frame이 있을 때 {vh['with_eh_frame']['start']['f1']:.4f}·{vh['with_eh_frame']['bound']['f1']:.4f}, 없을 때 {vh['no_eh_frame']['start']['f1']:.4f}·{vh['no_eh_frame']['bound']['f1']:.4f}입니다. 모든 도구를 같은 장비에서 다시 실행했고, 명령줄 엔진(LLVM 디코더)으로 측정했습니다.")}</p>
          <table class="dom-table" id="vd-elf-holdout-table"><thead><tr>{th(*heads)}</tr></thead><tbody>
{chr(10).join(rows)}
          </tbody></table>
          <h3 class="heading-sm dom-gap">{L("DomainRE F1 minus each tool's F1, with 95% interval", "DomainRE F1과 각 도구 F1의 차이, 95% 구간")}</h3>
          <table class="dom-table" id="vd-elf-holdout-ci"><thead><tr>{th(*dheads)}</tr></thead><tbody>
{chr(10).join(drows)}
          </tbody></table>
          <p class="body-sm mt-8">{L(f"Interval: {hold['interval']}. Every lower bound is above 0 (smallest {min(lows):+.4f}). ", f"구간: 프로젝트 7개를 묶음으로 한 대응 부트스트랩(B=10,000, 시드 20261204)의 95% 구간입니다. 모든 하한이 0을 웃돕니다(가장 작은 값 {min(lows):+.4f}). ")}{L(html.escape(hold['funprobe_note']), "FunProbe는 .eh_frame이 있는 56개 모두에서 멈췄습니다(AArch64 PAC CFI 명령 DW_CFA_AARCH64_negate_ra_state, 0x2d에서 B2R2 NotImplementedException). 그래서 이 조건의 F1은 0이고 그 구간은 정확도의 근거가 되지 않습니다. FunProbe는 시작 위치만 보고하므로 경계 점수가 없습니다.")} {L(html.escape(hold['not_compared']), "IDA Pro와는 비교하지 않았습니다: IDA Free는 AArch64를 지원하지 않고 상용 라이선스는 사거나 실행하지 않았습니다. 문헌에 보고된 값만 있으며 이 홀드아웃과 비교할 수 없습니다.")}</p>

          <h2 class="heading dom-gap" id="vd-elf-browser">{L("The v0.6.0 browser engine against the command line", "v0.6.0 브라우저 엔진과 명령줄 엔진 대조")}</h2>
          <table class="dom-table" id="vd-elf-browser-table"><thead><tr>{th(L("What was compared", "대조 항목"), L("This page (Capstone WebAssembly)", "이 페이지(Capstone WebAssembly)"), L("Command line (LLVM)", "명령줄(LLVM)"))}</tr></thead><tbody>
            <tr>{cell(L("What was compared", "대조 항목"), L(f"Function starts, {bvc['elf_binaries']} DEV ELF programs (TP / FP / FN, F1)", f"함수 시작, DEV ELF 프로그램 {bvc['elf_binaries']}개 (TP / FP / FN, F1)"), False)}{cell(L("This page (Capstone WebAssembly)", "이 페이지(Capstone WebAssembly)"), f"{mc['tp_s']:,} / {mc['fp_s']} / {mc['fn_s']} · {mc['start_f1']:.3f}")}{cell(L("Command line (LLVM)", "명령줄(LLVM)"), f"{ll['tp_s']:,} / {ll['fp_s']} / {ll['fn_s']} · {ll['start_f1']:.3f}")}</tr>
            <tr>{cell(L("What was compared", "대조 항목"), L("Exact start-and-end pairs, same programs", "정확한 시작·끝 주소 조합, 같은 프로그램"), False)}{cell(L("This page (Capstone WebAssembly)", "이 페이지(Capstone WebAssembly)"), f"{mc['tp_b']:,} / {mc['fp_b']} / {mc['fn_b']} · {mc['exact_bound_f1']:.3f}")}{cell(L("Command line (LLVM)", "명령줄(LLVM)"), f"{ll['tp_b']:,} / {ll['fp_b']} / {ll['fn_b']} · {ll['exact_bound_f1']:.3f}")}</tr>
            <tr>{cell(L("What was compared", "대조 항목"), L(f"Instruction text, {html.escape(dt['binary'])} ({dt['words']:,} words: mnemonic, operands, direct branch target)", f"명령어 표기, {html.escape(dt['binary'])} ({dt['words']:,}워드: 명령명, 피연산자, 직접 분기 주소)"), False)}{cell(L("This page (Capstone WebAssembly)", "이 페이지(Capstone WebAssembly)"), L(f"{dt['elf_adapter_differences']} differences (the earlier Mach-O adapter had {dt['previous_mach_o_adapter_differences']})", f"차이 {dt['elf_adapter_differences']}개 (이전 Mach-O 어댑터는 {dt['previous_mach_o_adapter_differences']}개)"))}{cell(L("Command line (LLVM)", "명령줄(LLVM)"), L("reference", "기준"))}</tr>
            <tr>{cell(L("What was compared", "대조 항목"), L(f"Mach-O non-regression, {mo['binaries']} stripped programs: whole report hash, old bundle against new", f"Mach-O 비회귀, 스트립 프로그램 {mo['binaries']}개: 이전·새 번들의 전체 보고서 해시"), False)}{cell(L("This page (Capstone WebAssembly)", "이 페이지(Capstone WebAssembly)"), f"{mo['full_report_hash_equal']}/{mo['binaries']}")}{cell(L("Command line (LLVM)", "명령줄(LLVM)"), "—")}</tr>
          </tbody></table>
          <p class="body-sm mt-8">{L(f"Selection: {html.escape(bvc['selection'])}; these DEV programs are not the held-out set. In a real browser the sample on the reader page ({smp['bytes']:,} bytes) matched its {smp['truth_starts']} true starts and {smp['truth_bounds']} exact bounds with 0 false positives; the previous bundle answered <code>{smp['previous_bundle_answer']}</code> for the same file. Evidence file: ", f"선정: bzip2·cJSON·cmark·zlib의 O2 DEV 전체(두 컴파일러, .eh_frame 유무). 이 DEV 프로그램은 홀드아웃이 아닙니다. 실제 브라우저에서 분석기 페이지의 예제({smp['bytes']:,}바이트)는 정답 시작 {smp['truth_starts']}개와 정확 경계 {smp['truth_bounds']}개를 오탐 0으로 모두 찾았고, 이전 번들은 같은 파일에 <code>{smp['previous_bundle_answer']}</code>를 반환했습니다. 근거 파일: ")}<a href="/domainre/evidence/elf-v06-record.json">/domainre/evidence/elf-v06-record.json</a>.</p>"""


def render_domain_doc(lang: str, page: str, head: str, nav: str, footer: str) -> str:
    L = pick(lang)
    manifest, calibration = domain_bundle()
    path = manifest["browser_path"]
    limit_mb = manifest["limits"]["max_bytes"] // 1048576   # the bundle's own limit, shown in MB
    th = lambda *cells: "".join(f'<th scope="col">{cell}</th>' for cell in cells)
    td = lambda *cells: "".join(f'<td data-label="{html.escape(label)}"{" class=\"num\"" if numeric else ""}>{value}</td>' for label, value, numeric in cells)

    if page == "how":
        title = L("How a compiled program is read here.", "컴파일된 프로그램을 분석하는 방법")
        lead = L("Four independent readers each say where functions start. A start is graded by how many of them agree, and the whole analysis is sealed so that two people can tell they hold the same one.",
                 "서로 독립된 분석기 네 가지가 각자 함수 시작 위치를 판별합니다. 시작 위치마다 판별이 일치한 분석기 수에 따라 등급을 매기고, 분석 전체를 봉인합니다. 봉인을 대조하면 두 사람이 동일한 분석 결과를 갖고 있는지 확인할 수 있습니다.")
        readers = [
            (L("Flow engine", "흐름 엔진"), L("Follows the code from what is certain: where execution starts, the targets of direct calls, addresses the loader fixes up in data. Switches are followed by reading their tables.", "확실한 지점에서 출발해 코드 흐름을 추적합니다. 출발점은 실행 시작 지점, 직접 호출 대상, 로더가 데이터 영역에서 재배치하는 주소입니다. switch 문은 점프 테이블을 읽어 분기를 추적합니다.")),
            (L("Unwind table", "언와인드 테이블"), L("The compiler's own record of where functions start, kept so that errors can be unwound.", "오류가 났을 때 스택을 되감을 수 있도록 컴파일러가 남긴 함수 시작 위치 기록입니다.")),
            (L("Symbol table", "심볼 테이블"), L("The names the linker left in the file, each with its address.", "링커가 파일에 남긴 이름과 각 이름의 주소입니다.")),
            (L("Stub table", "스텁 테이블"), L("The small entries through which the program calls functions that live in other libraries.", "다른 라이브러리에 있는 함수를 호출할 때 거치는 작은 진입점입니다.")),
        ]
        reader_rows = "\n".join(f"            <tr>{td((L('Reader', '분석기'), name, False), (L('What it reads', '분석 대상'), what, False))}</tr>" for name, what in readers)
        grade_rows = "\n".join(f"            <tr>{td((L('Grade', '등급'), f'<code>{name}</code>', False), (L('What it means', '뜻'), L(*what), False))}</tr>" for name, what in GRADES)
        body = f"""          <h2 class="heading">{L("Four readers, one file", "분석기 네 가지, 파일 하나")}</h2>
          <table class="dom-table"><thead><tr>{th(L("Reader", "분석기"), L("What it reads", "분석 대상"))}</tr></thead><tbody>
{reader_rows}
          </tbody></table>
          <p class="body-sm mt-8">{L("Ghidra, a fifth reader on the command line, is not part of the browser engine.", "명령줄에서 다섯 번째 분석기로 쓰는 Ghidra는 브라우저 엔진에 포함되지 않습니다.")}</p>
          <p class="body-sm mt-8">{L("In an ELF file the same four roles are read from .eh_frame (unwind), the symbol tables, and the PLT import stubs; a stripped file has no symbols, and the result says so.", "ELF 파일에서는 같은 네 역할을 .eh_frame(언와인드), 심볼 테이블, PLT 임포트 스텁에서 읽습니다. 스트립된 파일에는 심볼이 없으며 결과에 그 사실이 표시됩니다.")}</p>

          <h2 class="heading dom-gap">{L("A grade says how many agree", "등급은 일치한 분석기 수를 나타냅니다")}</h2>
          <table class="dom-table"><thead><tr>{th(L("Grade", "등급"), L("What it means", "뜻"))}</tr></thead><tbody>
{grade_rows}
          </tbody></table>
          <p class="body-sm mt-8">{L("Each grade carries its record, measured with the command-line engine. See", "등급마다 명령줄 엔진으로 측정한 실측 기록이 붙습니다.")} <a href="{'/ko' if lang == 'ko' else ''}/domainre/record/">{L("Measured record", "실측 기록")}</a>{L(".", "에서 자세한 수치를 확인할 수 있습니다.")}</p>

          <h2 class="heading dom-gap">{L("The seal", "봉인")}</h2>
          <p class="body-sm mt-8">{L("Everything a reader states in one run is hashed in a fixed order, and the seal chains those hashes. The same file read by the same engine files gives the same seal, on this page and on the command line. Two people who compare seals know they are looking at the same analysis of the same file.", "분석기가 한 번 실행하면서 산출한 모든 분석 결과를 정해진 순서로 해시하고, 봉인은 이 해시들을 체인으로 연결합니다. 같은 파일을 같은 엔진 파일로 분석하면 이 페이지에서든 명령줄에서든 봉인이 동일합니다. 따라서 두 사람이 봉인을 대조해 일치하면 같은 파일에 대한 같은 분석을 보고 있다고 확인할 수 있습니다.")}</p>

          <h2 class="heading dom-gap">{L("What runs in your browser", "브라우저 실행 환경")}</h2>
          <p class="body-sm mt-8">{L(f"The engine is Python running on WebAssembly (Pyodide {manifest['pyodide']['version']}) with the {manifest['decoder']['package']} instruction decoder. Engine files come from this site. The engine.zip archive and capstone.wasm binary are checked against their SHA-256 entries in the engine manifest before use. The file you choose is handed to that engine inside the page. It is not uploaded.", f"엔진은 WebAssembly에서 구동되는 Python(Pyodide {manifest['pyodide']['version']})이며, {manifest['decoder']['package']} 명령어 디코더를 함께 사용합니다. 엔진 파일은 이 사이트에서 내려받습니다. engine.zip 아카이브와 capstone.wasm 바이너리는 사용하기 전에 엔진 매니페스트에 기록된 SHA-256 값과 대조합니다. 선택한 파일은 페이지 안에서 엔진에 전달될 뿐, 업로드되지 않습니다.")}</p>"""
    elif page == "record":
        title = L("How often each grade was right.", "등급별 적중 기록")
        lead = L("The answers are known for programs that carry their compiler's own tables. The engine is frozen first; programs it has never seen are then scored once. The records on this page were measured with the command-line engine, not in a browser; the comparison further down is what ties this page's engine to them.",
                 "컴파일러 테이블이 남아 있는 프로그램에서는 정답을 확인할 수 있습니다. 엔진을 먼저 동결한 다음, 엔진이 처음 접하는 프로그램으로 한 번만 채점합니다. 이 페이지의 기록은 브라우저가 아니라 명령줄 엔진으로 잰 것이며, 아래 대조 결과가 이 페이지의 엔진과 해당 기록을 연결합니다.")
        held, dev = calibration["held_out"]["tiers"]["function-start"], calibration["tiers"]["function-start"]
        rows = "\n".join(
            f"            <tr>{td((L('Grade', '등급'), f'<code>{name}</code>', False), (L('Never seen: right', '처음 보는 프로그램: 맞음'), _n(held[name]['right']), True), (L('Never seen: wrong', '처음 보는 프로그램: 틀림'), _n(held[name]['wrong']), True), (L('Never seen: share right', '처음 보는 프로그램: 맞은 비율'), _rate(held[name]), True), (L('Development: right', '개발 자료: 맞음'), _n(dev[name]['right']), True), (L('Development: wrong', '개발 자료: 틀림'), _n(dev[name]['wrong']), True))}</tr>"
            for name, _ in GRADES if name in held and name in dev)
        alone = calibration["held_out"]["alone"]["flow"]
        analysis, real = path["analysis"], path["decoder_text"]["real_programs"]
        differ = "; ".join(f"{item['program']} ({', '.join(item['differs'])})" for item in analysis["programs_that_differ"])
        timing = "\n".join(
            f"            <tr>{td((L('Program', '프로그램'), html.escape(run['program']), False), (L('Size', '크기'), _n(run['bytes']) + L(' bytes', '바이트'), True), (L('Seconds', '초'), str(run['seconds']), True), (L('Same seal as the command line', '명령줄과 같은 봉인'), L('yes', '예') if run['same_seal_as_command_line'] else L('no', '아니오'), False))}</tr>"
            for run in sorted(path["in_webassembly"], key=lambda run: run["bytes"]))
        body = f"""          <h2 class="heading">{L("Function starts, by grade", "등급별 함수 시작")}</h2>
          <table class="dom-table" id="vd-record-table"><thead><tr>{th(L("Grade", "등급"), L("Never seen: right", "처음 보는 프로그램: 맞음"), L("Never seen: wrong", "처음 보는 프로그램: 틀림"), L("Never seen: share right", "처음 보는 프로그램: 맞은 비율"), L("Development: right", "개발 자료: 맞음"), L("Development: wrong", "개발 자료: 틀림"))}</tr></thead><tbody>
{rows}
          </tbody></table>
          <p class="body-sm mt-8">{L("Never seen", "처음 보는 프로그램")}: {html.escape(manifest['calibration']['held_out'])}.</p>
          <p class="body-sm mt-8">{L("Development", "개발 자료")}: {html.escape(manifest['calibration']['development'])}.</p>
          <p class="body-sm mt-8">{L(f"On the never-seen programs the flow engine alone reported {_n(alone['reported'])} starts: {_n(alone['right'])} right, {_n(alone['wrong'])} wrong, {_n(alone['missed'])} missed.", f"처음 보는 프로그램에서 흐름 엔진 단독으로는 시작 위치 {_n(alone['reported'])}개를 보고했습니다. 그중 {_n(alone['right'])}개가 맞고 {_n(alone['wrong'])}개가 틀렸으며, {_n(alone['missed'])}개를 놓쳤습니다.")}</p>
          <p class="body-sm mt-8">{L("These records were measured with the command-line engine. What shows that this page's engine makes the same statements is the comparison below.", "이 기록은 명령줄 엔진으로 잰 것입니다. 이 페이지의 엔진도 동일한 분석 결과를 산출한다는 근거는 아래 대조 결과에 있습니다.")}</p>

          <h2 class="heading dom-gap">{L("This page's engine against the command line", "이 페이지 엔진과 명령줄 엔진 대조")}</h2>
          <p class="body-sm mt-8" id="vd-record-path">{L(f"Measured {path['measured']} on development programs only. Of {_n(analysis['programs'])} programs with {_n(analysis['functions'])} functions, {_n(analysis['programs_with_every_statement_identical'])} gave statements identical down to the hash. The other: {html.escape(differ)}.", f"{path['measured']}에 개발용 프로그램만으로 측정했습니다. 함수 {_n(analysis['functions'])}개가 포함된 프로그램 {_n(analysis['programs'])}개 가운데 {_n(analysis['programs_with_every_statement_identical'])}개는 분석 결과가 해시까지 일치했습니다. 나머지: {html.escape(differ)}.")}</p>
          <p class="body-sm mt-8">{L(f"The decoder here is Capstone; the command line uses LLVM. On {len(real['programs'])} real programs, {_n(real['same_mnemonic_operands_and_branch_target'])} of {_n(real['words_read_by_either_decoder'])} instruction words read the same; {_n(real['read_only_by_llvm'])} was read by LLVM only.", f"이 페이지의 디코더는 Capstone이고 명령줄은 LLVM을 씁니다. 실제 프로그램 {len(real['programs'])}개에서 명령어 워드 {_n(real['words_read_by_either_decoder'])}개 중 {_n(real['same_mnemonic_operands_and_branch_target'])}개를 똑같이 읽었고, LLVM만 읽은 것은 {_n(real['read_only_by_llvm'])}개였습니다.")}</p>

{elf_external_section(lang)}
{elf_oraclegt_section(lang)}

{elf_new_section(lang)}
{elf_v08_section(lang)}

{elf_v07_section(lang)}

{elf_record_sections(lang)}

          <h2 class="heading dom-gap">{L("How long it takes", "걸리는 시간")}</h2>
          <table class="dom-table"><thead><tr>{th(L("Program", "프로그램"), L("Size", "크기"), L("Seconds", "초"), L("Same seal as the command line", "명령줄과 같은 봉인"))}</tr></thead><tbody>
{timing}
          </tbody></table>
          <p class="body-sm mt-8">{L("Timed in WebAssembly outside a browser. A browser under automation ran the same programs three to four times slower; a visitor's browser should lie between the two.", "브라우저 밖의 WebAssembly 환경에서 측정한 시간입니다. 자동화 도구로 구동한 브라우저에서는 같은 프로그램이 서너 배 느리게 실행됐으며, 방문자의 브라우저 속도는 두 값 사이일 것으로 예상합니다.")}</p>"""
    else:
        title = L("What it reads, what it leaves open, and what it does not do.", "분석 범위, 판정 유보 항목, 미지원 범위")
        lead = L("A reader that says where it stopped is more use than one that looks complete. Everything the engine could not explain is listed with the result.",
                 "분석 한계를 투명하게 밝히는 도구가 모든 코드를 해석한 것처럼 포장하는 도구보다 실용적입니다. 엔진이 설명하지 못한 항목은 빠짐없이 결과와 함께 표시합니다.")
        unknown_rows = "\n".join(f"            <tr>{td((L('Kind', '종류'), f'<code>{name}</code>', False), (L('What it is', '설명'), L(*what), False))}</tr>" for name, what in UNKNOWNS)
        does = [
            L(f"Reads Mach-O arm64 files, thin or universal, up to {limit_mb} MB. From a universal file it takes the arm64 part and says so.", f"단일 아키텍처·유니버설 Mach-O arm64 파일을 {limit_mb}MB까지 읽습니다. 유니버설 파일에서는 arm64 슬라이스를 추출해 읽고 그 사실을 표시합니다."),
            L(f"Reads stripped little-endian ELF64 AArch64 files with a .text section, up to {limit_mb} MB, with flow engine {manifest['engine']['flow_by_format']['elf']}.", f"스트립된 little-endian ELF64 AArch64 파일(.text 구역 필요)을 {limit_mb}MB까지 흐름 엔진 {manifest['engine']['flow_by_format']['elf']}로 읽습니다."),
            L("States function starts, calls between functions, jump tables, and what it could not explain.", "함수 시작 위치, 함수 간 호출, 점프 테이블, 그리고 설명하지 못한 항목을 보고합니다."),
            L(f"Stops after {manifest['limits']['budget_seconds']} seconds and shows what it had confirmed by then.", f"{manifest['limits']['budget_seconds']}초가 지나면 멈추고 그때까지 확인한 내용을 보여 줍니다."),
        ]
        does_not = [
            L("Does not decompile, and does not say what a function is for.", "디컴파일하지 않으며, 함수의 용도를 설명하지 않습니다."),
            L("Does not read PE files, 32-bit or big-endian ELF, or x86_64 code.", "PE 파일, 32비트·big-endian ELF, x86_64 코드는 읽지 않습니다."),
            L("Does not give ELF starts a measured grade record: the grade records come from Mach-O, so an ELF result shows “not measured” beside each grade.", "ELF 시작 위치에는 등급별 실측 기록을 붙이지 않습니다. 등급 기록은 Mach-O로 보정했으므로 ELF 결과에는 등급마다 ‘측정 없음’이 표시됩니다."),
            L("Cannot read an app whose code is stored encrypted, as downloaded from the App Store.", "App Store에서 내려받은 상태처럼 코드가 암호화되어 저장된 앱은 읽지 못합니다."),
            L("Does not upload the file, and keeps nothing after the page is closed.", "파일을 업로드하지 않으며, 페이지를 닫으면 아무것도 남기지 않습니다."),
        ]
        items = lambda rows: "\n".join(f"            <li>{row}</li>" for row in rows)
        tentative = calibration["held_out"]["tiers"]["function-start"]["tentative"]
        body = f"""          <h2 class="heading">{L("What it does", "지원 기능")}</h2>
          <ul class="dom-list">
{items(does)}
          </ul>
          <h2 class="heading dom-gap">{L("What it does not do", "미지원 범위")}</h2>
          <ul class="dom-list">
{items(does_not)}
          </ul>

          <h2 class="heading dom-gap">{L("What it leaves open", "판정 유보 항목")}</h2>
          <p class="body-sm mt-8">{L(f"These {len(UNKNOWNS)} kinds are the whole list. Each appears in a result with a count and the first addresses.", f"판정 유보 항목은 아래 {len(UNKNOWNS)}가지가 전부입니다. 분석 결과에는 종류별 개수와 처음 발견된 주소들이 표시됩니다.")}</p>
          <table class="dom-table" id="vd-unknown-kinds"><thead><tr>{th(L("Kind", "종류"), L("What it is", "설명"))}</tr></thead><tbody>
{unknown_rows}
          </tbody></table>

          <h2 class="heading dom-gap">{L("Where to be careful", "주의 사항")}</h2>
          <ul class="dom-list">
            <li>{L(f"A tentative start is a lead, not a finding: on never-seen programs {_n(tentative['right'])} of {_n(tentative['right'] + tentative['wrong'])} were right.", f"잠정 등급의 시작 위치는 단서이지 결론이 아닙니다. 처음 보는 프로그램에서 {_n(tentative['right'] + tentative['wrong'])}개 중 {_n(tentative['right'])}개만 맞았습니다.")}</li>
            <li>{L("Single-engine starts that rest on import stubs carry a reason no corpus has measured yet. The result says how many there are.", "임포트 스텁을 근거로 삼은 단일 엔진 등급 시작 위치는 아직 어떤 코퍼스에서도 측정하지 않은 근거에 의존합니다. 분석 결과에 해당 개수가 표시됩니다.")}</li>
            <li>{L("The decoder here differs from the command line's. The measured difference is on the Measured record page.", "이 페이지의 디코더는 명령줄 엔진의 디코더와 다릅니다. 실측한 차이는 실측 기록 페이지에서 확인할 수 있습니다.")}</li>
          </ul>"""
    return f"""{head}
{nav}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="domain-doc-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL DOMAIN · {L("EXECUTABLE REVERSE ENGINEERING", "실행 파일 역설계")}</p>
        <h1 class="subpage-title" id="domain-doc-title">{title}</h1>
        <p class="serif-lead">{lead}</p>
        {domain_tabs(lang, "domain-" + page)}
      </div>
    </section>

    <section class="dom-band" aria-label="{title}">
      <div class="wrap dom-doc">
{body}
      </div>
    </section>
  </main>

{footer}
</body>
</html>
"""


# --------------------------------------------------------------------------- Vericull PQC hub
PQC_SPOKES = [
    (
        "pq-verify",
        "pq-verify",
        ("Open verifier", "공개 검증기"),
        ("NIST FIPS 203, 204, 205", "NIST FIPS 203·204·205"),
        "https://github.com/RISCON-Labs/pq-verify",
        "published",
        (
            "Independent ISO C11 and pure Go verifier for NIST FIPS 203 (ML-KEM-512/768/1024), FIPS 204 (ML-DSA-44/65/87) and all 12 FIPS 205 (SLH-DSA) parameter sets, plus detached hybrid Ed25519 + PQC release verification.",
            "독립 ISO C11과 순수 Go로 구현한 NIST FIPS 203(ML-KEM-512/768/1024), FIPS 204(ML-DSA-44/65/87), FIPS 205(SLH-DSA 12종) 이중 검증기와 분리형 Ed25519 + PQC 릴리스 서명 검증 규격입니다.",
        ),
        (
            "2,103/2,103 NIST ACVP on C11 and 2,103/2,103 on Go; 4 CBMC proofs (4,190 properties, 0 failed) with 4 fault-injection negative controls; 1,000,000 random cross-engine inputs with 0 differences; liboqs 0.16.0 (ML-KEM 3/3, signatures 9/9) and OpenSSL 4.1.0 (4/4 verify, 4/4 tamper reject); timing audit |t| < 4.5 across ML-KEM.",
            "NIST ACVP 2,103건 전량 통과(C11 2,103/2,103, Go 2,103/2,103), CBMC 형식 증명 4건(속성 4,190개, 실패 0건) 및 결함 주입 음성 대조 4건, 무작위 교차 입력 1,000,000건 차이 0건, liboqs 0.16.0(ML-KEM 3/3, 서명 9/9)과 OpenSSL 4.1.0(검증 4/4, 변조 거부 4/4) 상호운용, ML-KEM 타이밍 감사 |t| < 4.5.",
        ),
        ("tools/vericull_pqc_gate.py verify-sidecar (Ed25519 + C11 + Go fail-closed)", "tools/vericull_pqc_gate.py verify-sidecar (Ed25519 + C11 + Go Fail-Closed)"),
    ),
    (
        "pqc-inventory",
        "pqc-inventory",
        ("CBOM scanner", "CBOM 스캐너"),
        ("CycloneDX v1.6", "CycloneDX v1.6"),
        "https://github.com/RISCON-Labs/pqc-inventory",
        "published",
        (
            "Static cryptographic asset scanner for repositories and certificates. Emits a CycloneDX v1.6 CBOM classifying every finding as broken, survives or unknown, and refuses secret-key files fail-closed.",
            "코드 저장소와 인증서에서 암호 자산을 추출해 CycloneDX v1.6 CBOM을 생성합니다. 각 항목을 취약(broken), 버팀(survives), 모름(unknown)으로 분류하며 비밀키 파일은 읽지 않고 거부합니다.",
        ),
        (
            "Secret-key refusal (.key, .p12, .env, PRIVATE KEY) enforced by default. Vericull re-derives counts from raw components and rejects tampered metadata summaries.",
            "비밀키(.key, .p12, .env, PRIVATE KEY) 차단 기본 적용. Vericull 게이트가 원시 구성 요소 목록을 다시 집계해 요약 수량 변조를 거부합니다.",
        ),
        ("tools/vericull_pqc_gate.py cbom <cbom.json>", "tools/vericull_pqc_gate.py cbom <cbom.json>"),
    ),
    (
        "tls-pq-probe",
        "tls-pq-probe",
        ("TLS probe", "TLS 프로브"),
        ("TLS 1.3 Hybrid KEX", "TLS 1.3 하이브리드 KEX"),
        "https://github.com/RISCON-Labs/tls-pq-probe",
        "published",
        (
            "Inspects live TLS 1.3 endpoints for hybrid post-quantum key exchange (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and certificate chain algorithms via CLI or an SSRF-safe local API.",
            "대상 서버의 TLS 1.3 하이브리드 양자내성 키 교환(X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)과 인증서 사슬 알고리즘을 CLI와 SSRF 방어 로컬 API로 점검합니다.",
        ),
        (
            "Vericull re-derives KEX and certificate verdicts directly from negotiated_group and chain fields, rejecting spoofed pass labels.",
            "실제 합의된 키 교환 그룹(negotiated_group)과 인증서 사슬 원시 필드를 Vericull 게이트가 다시 판정해 위조된 통과 표기를 차단합니다.",
        ),
        ("tools/vericull_pqc_gate.py tls <probe.json> [--policy strict|kex-only]", "tools/vericull_pqc_gate.py tls <probe.json> [--policy strict|kex-only]"),
    ),
    (
        "pq-firstaid",
        "PQ First-Aid",
        ("Preparedness guide", "대비 안내"),
        ("Public portal", "공개 안내 사이트"),
        "https://pq-firstaid.risconlabs.com",
        "published",
        (
            "Plain-language migration guide covering 8 practical steps for small and mid-size organizations and 7 steps for individuals. Written as advance preparedness, not an emergency alert.",
            "중소기업 8단계와 개인 7단계 전환 대비 절차를 일반 용어로 정리한 공개 안내 사이트입니다. 긴급 사고 경보가 아니라 사전 대비 안내입니다.",
        ),
        (
            "Live public preparedness portal at pq-firstaid.risconlabs.com, linked under the Vericull PQC Hub contract.",
            "실시간 공개 배포 운영 중(pq-firstaid.risconlabs.com), Vericull PQC 허브 계약에 등록되어 있습니다.",
        ),
        ("docs/audit/pqc-hub-spoke-contract.json (public_guidance_portal)", "docs/audit/pqc-hub-spoke-contract.json (public_guidance_portal)"),
    ),
]


PQC_EXTERNAL = Path(__file__).resolve().parent.parent / "public" / "pqc" / "evidence" / "external-v060.json"


def pqc_external_section(lang: str) -> str:
    """The first scores of pqc-inventory on benchmarks other groups published. Every number comes from external-v060.json."""
    L = pick(lang)
    rec = json.loads(PQC_EXTERNAL.read_text(encoding="utf-8"))
    gt, suite, micro = rec["groundtruth_pqc"], rec["scanoss_crypto_benchmark"], rec["bf_cbom_micro"]
    link = lambda url, name: f'<a href="{html.escape(url)}" target="_blank" rel="noopener noreferrer">{html.escape(name)}</a>'
    head = lambda cells: "<thead><tr>" + "".join(f'<th scope="col">{c}</th>' for c in cells) + "</tr></thead>"
    row = lambda labels, cells: "            <tr>" + "".join(f'<td{"" if i == 0 else " class=\"num\""} data-label="{html.escape(label)}">{cell}</td>' for i, (label, cell) in enumerate(zip(labels, cells))) + "</tr>"
    ours = "<strong>pqc-inventory 0.6.0</strong>"
    none = L("not supported", "지원 안 함")

    langs = (("python", "Python"), ("java", "Java"), ("go", "Go"), ("c", "C"))
    by_tool: dict = {}
    for r in gt["rows"]:
        by_tool.setdefault(r["tool"], {})[r["language"]] = r
    mean = lambda rows: sum(r["f1"] for r in rows.values()) / len(rows)
    order = sorted(by_tool, key=lambda t: (t != "pqc-inventory", -len(by_tool[t]), -mean(by_tool[t])))
    total = sum(r["tp"] + r["fn"] for r in by_tool["pqc-inventory"].values())
    leads = all(by_tool["pqc-inventory"][k]["f1"] > max(by_tool[t][k]["f1"] for t in order[1:] if k in by_tool[t]) for k, _ in langs)
    if not leads:
        raise ValueError("the sentence below says pqc-inventory has the highest F1 in every language")
    near = by_tool["cbomkit"]["java"]["our_lead_ci95"]
    kinds = gt["our_recall_by_case_type"]
    gt_labels = (L("Tool", "도구"), *(f"{name} F1" for _, name in langs))
    gt_rows = [row(gt_labels, [ours if t == "pqc-inventory" else html.escape(t), *(f"{by_tool[t][k]['f1']:.4f}" if k in by_tool[t] else none for k, _ in langs)]) for t in order]

    names = (("pqc-inventory", ours), ("crypto-finder-first", L("crypto-finder 0.53.1, first run", "crypto-finder 0.53.1, 1차 실행")),
             ("crypto-finder-include-tests", L("crypto-finder 0.53.1, test folders included", "crypto-finder 0.53.1, 테스트 폴더 포함")),
             ("sonar", L("sonar-cryptography 1.7.0, 6 repositories", "sonar-cryptography 1.7.0, 저장소 6개")), ("cdxgen", "cdxgen 13.6.0"))
    su_labels = (L("Tool", "도구"), L("Right", "정답"), L("Wrong", "오탐"), L("Missed", "누락"), L("Precision", "정밀도"), L("Recall", "재현율"), "F1")
    c = suite["suite_c_files"]
    su_rows = [row(su_labels, [name, c[k]["tp"], c[k]["fp"], c[k]["fn"], f"{c[k]['precision']:.4f}", f"{c[k]['recall']:.4f}", f"{c[k]['f1']:.4f}"]) for k, name in names]
    kind = c["pqc-inventory"]["by_asset_type"]
    cert, proto, material = (kind[k]["fn"] for k in ("certificate", "protocol", "related-crypto-material"))
    if any(kind[k]["tp"] for k in ("certificate", "protocol", "related-crypto-material")):
        raise ValueError("the sentence below says none of these were found")
    a_ours, a_first = suite["suite_a"]["pqc-inventory"]["f1"], suite["suite_a"]["published_by_the_benchmark"]["crypto-finder 0.54.0"]
    a_other = 2 * a_first["tp"] / (2 * a_first["tp"] + a_first["fp"] + a_first["fn"])
    m = micro["pqc-inventory"].values()
    calls, hit, decoys, false_hits = (sum(r[k] for r in m) for k in ("calls", "strict", "decoys", "decoys_hit"))
    py, bare = by_tool["pqc-inventory"]["python"], gt["our_output_format"]["without_the_family_field"]["python"]
    if bare["f1"] <= max(by_tool[t]["python"]["f1"] for t in order[1:] if "python" in by_tool[t]):
        raise ValueError("the sentence below says the order of the tools does not change")
    commands = (f"git clone {gt['repository']}\ngit -C groundtruth-pqc checkout {gt['commit']}\nfor f in score.py ours-python.cdx.json ours-java.cdx.json ours-go.cdx.json ours-c.cdx.json; do\n"
                "  curl -sO https://vericull.risconlabs.com/pqc/evidence/groundtruth/$f\ndone\npython3 score.py groundtruth-pqc")
    return f"""    <section class="dom-band" id="pqc-external" aria-label="{L("External benchmark scores", "외부 벤치마크 점수")}">
      <div class="wrap dom-doc">
        <h2 class="heading">{L("pqc-inventory on benchmarks published by others", "외부 공개 벤치마크로 잰 pqc-inventory 점수")}</h2>
        <p class="body-sm mt-8">{L("On 25 December 2026 we scored pqc-inventory v0.6.0 on three benchmarks that other groups published. We froze the scanner first, then scored each benchmark once with its own scorer. These are those first scores, including the ones where we did worse.",
            "2026년 12월 25일에 다른 연구자와 기업이 공개한 벤치마크 세 가지로 pqc-inventory v0.6.0을 채점했습니다. 스캐너를 먼저 고정한 뒤, 벤치마크마다 그쪽 채점기로 한 번만 채점했습니다. 성적이 낮은 항목까지 처음 나온 점수 그대로 공개합니다.")}</p>

        <h3 class="heading dom-gap" id="pqc-external-groundtruth">{L("", "코드 {total}건 시험: ")}{link(gt["repository"], "groundtruth-pqc " + gt["release"])}</h3>
        <p class="body-sm mt-8">{L(f"This benchmark labels {total} uses of cryptography in Python, Java, Go and C code. Of the {len(order)} tools in the table, pqc-inventory has the highest F1 in all four languages. In Java its lead over CBOMkit is not settled: the 95% interval for the difference runs from {near[0]:.3f} to +{near[1]:.3f}.",
            f"Python, Java, Go, C 코드의 암호 사용 {total}건에 정답을 붙인 벤치마크입니다. 표에 있는 도구 {len(order)}개 가운데 네 언어 모두에서 pqc-inventory의 F1이 가장 높았습니다. 다만 Java에서는 CBOMkit보다 앞선다고 단정할 수 없습니다. 차이의 95% 구간이 {near[0]:.3f}에서 +{near[1]:.3f}까지입니다.")}</p>
        <table class="dom-table" id="pqc-external-gt">{head(gt_labels)}<tbody>
{chr(10).join(gt_rows)}
        </tbody></table>
        <p class="body-sm mt-8">{L(f"Its weak spot is an algorithm chosen at run time: it found {kinds['runtime-config']['found']} of {kinds['runtime-config']['of']}. It found {kinds['wrapper']['found']} of {kinds['wrapper']['of']} uses behind a wrapper function and {kinds['direct']['found']} of {kinds['direct']['of']} direct calls. The other tools' findings are the ones stored in the benchmark repository, scored again here.",
            f"실행 중에 알고리즘이 정해지는 코드에 가장 약해 {kinds['runtime-config']['of']}건 중 {kinds['runtime-config']['found']}건만 찾았습니다. 다른 함수를 거친 호출은 {kinds['wrapper']['of']}건 중 {kinds['wrapper']['found']}건, 직접 호출은 {kinds['direct']['of']}건 중 {kinds['direct']['found']}건을 찾았습니다. 다른 도구의 결과는 벤치마크 저장소에 저장된 것을 다시 채점했습니다.")}</p>

        <h3 class="heading dom-gap" id="pqc-external-scanoss">{L("", "실제 저장소 10개 시험: ")}{link(suite["repository"], "SCANOSS crypto-benchmark, Suite C")}</h3>
        <p class="body-sm mt-8">{L("Ten real open-source repositories. crypto-finder is the scanner of SCANOSS, the company that built the benchmark.", "실제 오픈소스 저장소 10개로 만든 시험입니다. crypto-finder는 벤치마크를 만든 SCANOSS의 스캐너입니다.")}</p>
        <table class="dom-table" id="pqc-external-suite-c">{head(su_labels)}<tbody>
{chr(10).join(su_rows)}
        </tbody></table>
        <p class="body-sm mt-8">{L(f"The two first runs are level. SCANOSS then ran its scanner again with test folders included, after seeing its first score, and that run is well ahead of ours. pqc-inventory v0.6.0 found none of the {cert} certificate, {proto} protocol and {material} key-material entries. On Suite A, a larger set by the same company, pqc-inventory scores F1 {a_ours:.4f}. The published counts for crypto-finder 0.54.0 give {a_other:.4f}.",
            f"두 스캐너의 1차 실행 점수는 거의 같습니다. SCANOSS는 1차 점수를 본 뒤 테스트 폴더까지 넣어 다시 실행했고, 그 F1은 pqc-inventory보다 {c['crypto-finder-include-tests']['f1'] - c['pqc-inventory']['f1']:.2f} 높습니다. pqc-inventory v0.6.0은 인증서 {cert}건, 통신 규약 {proto}건, 키 관련 자료 {material}건을 하나도 찾지 못했습니다. 같은 회사가 만든 더 큰 시험인 Suite A에서는 F1 {a_ours:.4f}입니다. 공개된 건수로 계산한 crypto-finder 0.54.0의 F1은 {a_other:.4f}입니다.")}</p>

        <h3 class="heading dom-gap" id="pqc-external-micro">{L("", "작은 프로그램 시험: ")}{link(micro["repository"], "BF-CBOM micro")}</h3>
        <p class="body-sm mt-8">{L(f"Short programs in Python, Java and Go. pqc-inventory found all {hit} of {calls} calls and reported {false_hits} of the {decoys} decoys. Several other tools also reach the maximum in some languages, so this test does not separate the leaders.",
            f"Python, Java, Go로 쓴 작은 프로그램입니다. pqc-inventory는 호출 {calls}건 중 {hit}건을 찾았고 함정 {decoys}건 중 잘못 보고한 것은 {false_hits}건입니다. 일부 언어에서는 다른 도구 여러 개도 만점이어서 상위권의 순서를 가릴 수 없는 시험입니다.")}</p>

        <h3 class="heading dom-gap" id="pqc-external-recompute">{L("Compute the first table yourself", "맨 위 표 직접 계산하기")}</h3>
        <p class="body-sm mt-8">{L("These commands download our output files and score them with the benchmark's code. All scores, tool versions and intervals are in ", "아래 명령은 pqc-inventory의 출력 파일을 받아 벤치마크의 코드로 채점합니다. 모든 점수와 도구 버전, 구간은 ")}<a href="/pqc/evidence/external-v060.json">external-v060.json</a>{L(". The scanner itself is ", "에 있습니다. 채점한 스캐너는 ")}{link(rec["engine"]["repository"] + "/tree/" + rec["engine"]["commit"], "pqc-inventory " + rec["engine"]["commit"][:7])}{L(".", "입니다.")}</p>
        <pre class="pre-wrap-code mt-8">{html.escape(commands)}</pre>
        <p class="body-sm mt-8">{L(f"The output files hold what the scanner found, with two changes of form: the file and the line are in separate fields, and the algorithm family it had written elsewhere is in the field the benchmark reads. Without the second change Python drops from {py['tp']} to {bare['tp']} right answers, F1 {bare['f1']:.4f}. The other three languages and the order of the tools stay the same.",
            f"출력 파일에 담긴 결과는 스캐너가 찾은 그대로이고 형식만 두 가지 다릅니다. 파일과 줄 번호를 서로 다른 항목에 적었고, 스캐너가 따로 적은 알고리즘 계열을 벤치마크가 읽는 항목으로 옮겼습니다. 계열을 옮기지 않으면 Python은 정답이 {py['tp']}건에서 {bare['tp']}건으로 줄어 F1이 {bare['f1']:.4f}가 됩니다. 나머지 세 언어의 점수와 도구 순위는 그대로입니다.")}</p>
      </div>
    </section>

"""


PQC_DEVELOPMENT = PQC_EXTERNAL.with_name("development-v073.json")


def pqc_development_section(lang: str) -> str:
    """Scores of pqc-inventory v0.7.3 on benchmarks that were already open, kept apart from the first scores."""
    L = pick(lang)
    rec = json.loads(PQC_DEVELOPMENT.read_text(encoding="utf-8"))
    gt, retired = rec["groundtruth_pqc_v0_24"], rec["holdout_a3_retired"]
    old, new = "v0.6.0_first_score", "v0.7.3_after_improvement"
    labels = (L("Data", "시험"), L("v0.6.0, first score", "v0.6.0 1차 점수"), L("v0.7.3, after improvement", "v0.7.3 개선 뒤 점수"), L("Right / wrong / missed, v0.7.3", "v0.7.3 정답 / 오탐 / 누락"))
    data = [(f"groundtruth-pqc, {name}", gt[k]) for k, name in (("python", "Python"), ("java", "Java"), ("go", "Go"), ("c", "C"))]
    data += [("SCANOSS Suite C", rec["scanoss_suite_c_files"]), ("SCANOSS Suite A", rec["scanoss_suite_a"])]
    rows = []
    for name, r in data:
        cells = (name, f"{r[old]['f1']:.4f}", f"{r[new]['f1']:.4f}", f"{r[new]['tp']} / {r[new]['fp']} / {r[new]['fn']}")
        rows.append("            <tr>" + "".join(f'<td{"" if i == 0 else " class=\"num\""} data-label="{html.escape(label)}">{cell}</td>' for i, (label, cell) in enumerate(zip(labels, cells))) + "</tr>")
    schema = rec["cyclonedx_1_6_schema_errors_on_groundtruth_pqc"]
    if retired[new]["f1"] >= retired[old]["f1"] or schema["v0.7.3"]:
        raise ValueError("the sentences below say the retired test went down and the schema errors are gone")
    head = "<thead><tr>" + "".join(f'<th scope="col">{c}</th>' for c in labels) + "</tr></thead>"
    source = f'{rec["engine"]["repository"]}/tree/{rec["engine"]["commit"]}'
    return f"""    <section class="dom-band" id="pqc-development" aria-label="{L("Scores after improvement", "개선 뒤 점수")}">
      <div class="wrap dom-doc">
        <h2 class="heading">{L("pqc-inventory v0.7.3 after improvement", "개선한 pqc-inventory v0.7.3의 점수")}</h2>
        <p class="body-sm mt-8">{L("We used the misses above to improve the scanner, then measured it again on the same data. v0.7.3 was made with the answers known, so these numbers do not show how it does on code it has not seen, and we do not compare them with other tools.",
            "위 시험에서 놓친 것을 보고 스캐너를 고친 뒤 같은 자료로 다시 채점했습니다. 정답을 아는 상태에서 고친 버전이므로, 처음 보는 코드에서도 같은 점수가 나온다는 뜻은 아닙니다. 다른 도구와도 비교하지 않습니다.")}</p>
        <table class="dom-table" id="pqc-development-table">{head}<tbody>
{chr(10).join(rows)}
        </tbody></table>
        <p class="body-sm mt-8">{L(f"Part of the gain on the SCANOSS data is a change of definition: v0.7.3 also reports certificates, protocols, key material and random number generation, which v0.6.0 left out. On our own retired test of 24 projects F1 went down from {retired[old]['f1']:.3f} to {retired[new]['f1']:.3f}, because v0.7.3 also lists the parts of a hybrid algorithm and that test counts a hybrid as one item.",
            f"SCANOSS 자료에서 오른 점수의 일부는 보고 범위를 넓힌 결과입니다. v0.6.0이 보고하지 않은 인증서, 통신 규약, 키 관련 자료, 난수 생성을 v0.7.3은 함께 보고합니다. 사용을 마친 자체 시험(프로젝트 24개)에서는 F1이 {retired[old]['f1']:.3f}에서 {retired[new]['f1']:.3f}로 낮아졌습니다. v0.7.3은 하이브리드 알고리즘의 구성 요소도 따로 적는데, 이 시험은 하이브리드 알고리즘을 하나로 세기 때문입니다.")}</p>
        <p class="body-sm mt-8">{L(f"v0.7.3 also corrects the output format. The v0.6.0 files broke the CycloneDX 1.6 schema in {schema['v0.6.0']} places on the groundtruth-pqc code, and the v0.7.3 files break it in none. The counts are in ",
            f"출력 형식도 바로잡았습니다. groundtruth-pqc 코드를 검사한 v0.6.0의 출력에는 CycloneDX 1.6 표준에 맞지 않는 부분이 {schema['v0.6.0']}건 있었고, v0.7.3의 출력에는 없습니다. 건수는 ")}<a href="/pqc/evidence/development-v073.json">development-v073.json</a>{L(", and the code is ", "에, 코드는 ")}<a href="{html.escape(source)}" target="_blank" rel="noopener noreferrer">pqc-inventory {rec["engine"]["commit"][:7]}</a>{L(".", "에 있습니다.")}</p>
      </div>
    </section>

"""


def render_pqc(lang: str, head: str, nav: str, footer: str) -> str:
    L = pick(lang)
    th = lambda *cells: "".join(f'<th scope="col">{cell}</th>' for cell in cells)
    td = lambda *cells: "".join(f'<td data-label="{html.escape(label)}">{value}</td>' for label, value in cells)

    cards = []
    for sid, name, kind, std, url, state, role, evidence, gate_cmd in PQC_SPOKES:
        cards.append(f"""        <article class="case-card" id="pqc-spoke-{sid}">
          <p class="case-chips"><span class="case-field">{html.escape(L(*kind))}</span><span class="case-chip">{html.escape(L(*std))}</span><span class="case-state case-state-{state}">{html.escape(L(*STATES[state]))}</span></p>
          <h2 class="heading"><a href="{url}" target="_blank" rel="noopener noreferrer">{html.escape(name)}{L("", " 대비 안내") if sid == "pq-firstaid" else ""}</a></h2>
          <dl class="case-facts">
            <dt>{L("Role", "역할")}</dt><dd>{html.escape(L(*role))}</dd>
            <dt>{L("Measured evidence", "실측 근거")}</dt><dd>{html.escape(L(*evidence))}</dd>
            <dt>{L("Vericull gate", "연동 게이트")}</dt><dd><code>{html.escape(L(*gate_cmd))}</code></dd>
            <dt>{L("Repository / URL", "저장소·주소")}</dt><dd><a href="{url}" target="_blank" rel="noopener noreferrer">{html.escape(url)}</a></dd>
          </dl>
        </article>""")

    gate_rows = [
        (
            "<code>cbom &lt;cbom.json&gt;</code>",
            L("pqc-inventory CycloneDX v1.6 CBOM", "pqc-inventory CycloneDX v1.6 CBOM"),
            L(
                "Re-derives broken, survives and unknown counts directly from raw components. Returns BLOCK when broken > 0, HOLD when unknown > 0, PASS when all survive, and FAIL on tampered metadata counts, duplicate keys or empty input.",
                "원시 구성 요소 목록에서 취약(broken), 버팀(survives), 모름(unknown) 수량을 다시 집계합니다. 취약이 1건 이상이면 BLOCK, 모름이 있으면 HOLD, 모두 버팀이면 PASS, 요약 수량 변조·중복 키·빈 입력은 FAIL로 차단합니다.",
            ),
        ),
        (
            "<code>tls &lt;probe.json&gt;</code>",
            L("tls-pq-probe JSON output", "tls-pq-probe JSON 출력"),
            L(
                "Re-derives KEX and certificate verdicts from negotiated_group and chain fields. Classical-only KEX returns BLOCK; unreachable or unknown KEX returns HOLD; hybrid PQ KEX with classical transition certificates returns HOLD under strict and PASS under kex-only.",
                "negotiated_group과 chain 원시 필드에서 키 교환과 인증서 판정을 다시 계산합니다. 고전 키 교환만 지원하면 BLOCK, 미응답·미확인은 HOLD, 하이브리드 PQ KEX와 고전 인증서 전환기는 strict에서 HOLD, kex-only에서 PASS를 반환합니다.",
            ),
        ),
        (
            "<code>verify-sidecar</code>",
            L("Artifact + .sig + .pqsig.json + pinned bundle", "아티팩트 + .sig + .pqsig.json + 고정 키 번들"),
            L(
                "Requires strict RFC 8032 Ed25519 verification AND both independent pq-verify engines (C11 and Go) to return PASS. Missing engines, identical engine paths, algorithm downgrades, small-order keys or 1-bit tampers fail closed.",
                "엄격한 RFC 8032 Ed25519 검증과 독립 C11, Go pq-verify 엔진 이중 검증을 모두 통과해야 PASS입니다. 어느 한 엔진이 없거나 같은 바이너리를 중복 지정하거나 알고리즘 다운그레이드·1비트 변조가 있으면 즉시 FAIL로 차단합니다.",
            ),
        ),
        (
            "<code>check-contract</code>",
            L("docs/audit/pqc-hub-spoke-contract.json", "docs/audit/pqc-hub-spoke-contract.json"),
            L(
                "Checks public Hub-and-Spoke contract invariants: preparedness notice, verdict bounds, public spoke list, and zero private paths or internal repository names.",
                "공개 허브-스포크 계약의 대비 공지, 판정 불변식, 공개 스포크 목록, 비공개 경로·내부 저장소명 무유출을 검사합니다.",
            ),
        ),
    ]
    gate_table_rows = "\n".join(
        f"            <tr>{td((L('Subcommand', '명령'), cmd), (L('Input', '입력'), inp), (L('Verdict and fail-closed rule', '판정 기준과 차단 조건'), rule))}</tr>"
        for cmd, inp, rule in gate_rows
    )

    p = "/ko" if lang == "ko" else ""
    return f"""{head}
{nav}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="pqc-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL PQC · {L("POST-QUANTUM CRYPTOGRAPHY HUB", "양자내성암호 전환 허브")}</p>
        <h1 class="subpage-title" id="pqc-title">{L("Vericull PQC: open post-quantum tools wired into one fail-closed evidence gate.", "Vericull PQC: 양자내성암호 공개 도구와 증거 게이트 허브")}</h1>
        <p class="serif-lead" id="pqc-notice">{L("This page is a preparedness hub, not an incident alert. It does not claim that RSA-2048 or ECC has been broken. It connects RISCON Labs' open NIST FIPS 203, 204 and 205 tools to Vericull's deterministic PASS, HOLD, BLOCK and FAIL receipt contract.", "이 페이지는 RSA-2048이나 ECC가 해독되었다는 사고 공지가 아닙니다. NIST FIPS 203, 204, 205 양자내성암호로 미리 전환하고 검증할 수 있도록 리스콘랩스의 공개 도구와 Vericull 증거 게이트를 하나로 연결한 대비 허브입니다.")}</p>
        <div class="cta-row mt-8">
          <a class="btn btn-primary btn-compact" href="https://pq-firstaid.risconlabs.com" target="_blank" rel="noopener noreferrer">{L("Open PQ First-Aid Guide", "PQ First-Aid 대비 안내 열기")}</a>
          <a class="btn btn-secondary btn-compact" href="https://github.com/RISCON-Labs/pq-verify" target="_blank" rel="noopener noreferrer">pq-verify (GitHub)</a>
          <a class="btn btn-secondary btn-compact" href="{p}/downloads/">{L("Vericull v5.0 Downloads", "Vericull v5.0 다운로드")}</a>
        </div>
      </div>
    </section>

    <section class="dom-band" id="pqc-spokes" aria-label="{L("Public PQC spokes and preparedness portal", "공개 PQC 스포크와 대비 안내")}">
      <div class="wrap case-grid">
{chr(10).join(cards)}
      </div>
    </section>

{pqc_external_section(lang)}{pqc_development_section(lang)}    <section class="dom-band" id="pqc-gate" aria-label="{L("Vericull PQC evidence gate", "Vericull PQC 증거 게이트")}">
      <div class="wrap dom-doc">
        <h2 class="heading">{L("Vericull PQC evidence gate (pure standard library)", "Vericull PQC 증거 게이트 (표준 라이브러리 단독 실행)")}</h2>
        <p class="body-sm mt-8">{L("Run tools/vericull_pqc_gate.py under python3 -I with zero third-party packages. Every subcommand emits a canonical SHA-256 receipt (vericull.pqc-gate-receipt.v1) with composite_score set to none and is_human_approval set to false.", "외부 패키지 없이 python3 -I 환경에서 tools/vericull_pqc_gate.py를 실행합니다. 모든 하위 명령은 종합 점수를 쓰지 않고(composite_score: none) 인간 승인으로 표기하지 않는(is_human_approval: false) 정규 SHA-256 영수증(vericull.pqc-gate-receipt.v1)을 출력합니다.")}</p>
        <table class="dom-table" id="pqc-gate-table">
          <thead><tr>{th(L("Subcommand", "명령"), L("Input", "입력"), L("Verdict and fail-closed rule", "판정 기준과 차단 조건"))}</tr></thead>
          <tbody>
{gate_table_rows}
          </tbody>
        </table>
        <pre class="pre-wrap-code mt-8">python3 -I tools/vericull_pqc_gate.py check-contract
python3 -I tools/vericull_pqc_gate.py cbom path/to/cbom.json
python3 -I tools/vericull_pqc_gate.py tls path/to/tls-probe.json --policy strict
python3 -I tools/vericull_pqc_gate.py verify-sidecar --artifact release.tar.gz --classical-sig release.tar.gz.sig --pqsig release.tar.gz.pqsig.json --pinned-bundle bundle.pub.json</pre>

        <h2 class="heading dom-gap" id="pqc-boundary">{L("Scope, frozen SDK boundary and public-private separation", "범위, 동결된 SDK 경계, 공개·비공개 분리")}</h2>
        <ul class="dom-list">
          <li>{L("Frozen v5.0.1 SDK untouched: the PQC gate is strictly additive and modifies zero bytes of the sealed v5.0.1 SDK, Epoch 21 manifest or offline verifier.", "동결된 v5.0.1 SDK 무손상: PQC 게이트는 독립 추가 도구로 동작하며 기존 v5.0.1 SDK, Epoch 21 매니페스트, 오프라인 검증기를 변경하지 않습니다.")}</li>
          <li>{L("No single-engine pass and no HMAC stand-ins: hybrid sidecar verification fails closed unless Ed25519 AND both independent pq-verify binaries (C11 and Go) succeed.", "단일 엔진 통과 및 HMAC 대용 금지: 하이브리드 사이드카 검증은 Ed25519와 독립 C11, Go pq-verify 바이너리가 모두 통과하지 않으면 즉시 차단합니다.")}</li>
          <li>{L("Private defense tier stays private: operational incident response, harvest-now-decrypt-later triage, pre-shared-key fallback and long-term archive resealing remain in private repositories outside this public hub.", "비공개 운영 계층 분리: 비상 사고 대응, 장기 기밀 우선 분류, 사전공유키 폴백, 장기 보관 재봉인 등 내부 방어 운영 도구는 비공개 저장소에 유지하며 이 공개 허브에 노출하지 않습니다.")}</li>
        </ul>
      </div>
    </section>
  </main>

{footer}
</body>
</html>
"""

