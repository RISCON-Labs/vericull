# SPDX-License-Identifier: MIT OR Apache-2.0
"""Parts of the site that are lists more than layouts: the full menu, the security-by-business
page, and the explanatory pages of Vericull Domain. tools/render_pages.py supplies the page shell.
Each text is written as (English, Korean); L picks one."""
from __future__ import annotations

import html
import json
import zipfile
from pathlib import Path

PUB = Path(__file__).resolve().parent.parent / "public"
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
     ("Financial research group designing and verifying core numerical and quantitative engines. Its asset line incorporates three C++20 kernels developed and verified in Vericull (wstiger-cpp-kernels: Core 21 columnar bit-packing, Core 22 AAD tape differentiation, and Core 24 sparse LDLT proximal Mehrotra IPM QP) alongside portfolio Monte Carlo (RQMC and GPU), synthetic L2 order-book replay, and isolated financial-security research.", "금융·수치 연산 엔진을 직접 설계하고 검증하는 금융연구그룹입니다. Vericull에서 개발·검증해 WSTiger 자산으로 편입한 wstiger-cpp-kernels C++20 핵심 커널 3종(Core 21 컬럼형 비트 패킹, Core 22 AAD 테이프 미분, Core 24 Sparse LDLT Proximal Mehrotra IPM QP)과 포트폴리오 Monte Carlo(RQMC·GPU), 합성 L2 호가장 재생, 격리 금융보안 연구를 수행합니다."),
     ("Every engine build, benchmark, and research judgment is hash-locked before scoring, reproduces bit-for-bit across runs, and keeps financial security experiments inside an isolated lab.", "엔진 빌드와 벤치마크, 연구 판단은 채점 전에 해시로 잠그고 재실행에서 비트 단위로 일치하며, 보안 실험은 격리된 실험실 밖으로 나가지 않습니다."),
     [("Core 21 (bit-packing) and Core 22 (AAD) sources live in RISCON-Labs/wstiger-cpp-kernels-public (alongside core24_sparse LDLT/ADMM); Core 24 v6.8 IPM QP, Portfolio Monte Carlo, Synthetic L2 Replay, and CBMC formal records remain unpublished.", "Core 21(비트 패킹)·Core 22(AAD)와 core24_sparse(LDLT·ADMM) 원본은 RISCON-Labs/wstiger-cpp-kernels-public에 공개되어 있으며, Core 24 v6.8 IPM QP·포트폴리오 Monte Carlo·합성 L2 호가장 재생과 CBMC 형식 검증 기록은 미공개로 내부 보관합니다."),
      ("Pre-locked benchmark manifests and research ledgers fix inputs, baselines, and scoring rules before execution and are not edited afterwards.", "벤치마크 매니페스트와 연구 원장은 실행 전에 입력·비교 대상·채점 규칙을 확정해 봉인하고 이후 수정하지 않습니다."),
      ("The engine build evaluated in benchmarks or deployed in production matches the tested artifact hash on file.", "벤치마크와 운영에 쓰는 엔진 빌드는 시험 기록이 남은 산출물 해시와 일치합니다."),
      ("Financial intrusion and cryptographic attack research runs only in an isolated lab on owned targets, with no live exchange orders, account keys, or trading credentials in code or logs.", "금융 침해와 암호 공격 연구는 소유 대상이 있는 격리 실험실에서만 수행하며, 계좌·거래소 키나 실주문 자격은 코드와 로그에 넣지 않습니다."),
      ("Signatures on long-kept engine benchmarks and records can be renewed when current cryptographic algorithms weaken.", "장기 보관하는 엔진 검증 기록의 서명은 현재 암호 알고리즘이 약화되면 갱신할 수 있습니다.")],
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
     ("Dry-Lab RTL Prover plus v5 Family Gate (`corvel`) signed RTL delivery receipt verifying delivered-vs-verified hash, declared modules, and workload confinement.", "Dry-Lab RTL 검사와 v5 패밀리 게이트(`corvel`) 서명 전달 영수증: 전달·검증 RTL 해시 대조, 미명세 모듈 차단, 고객 워크로드 격리 확인."), "suite"),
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
            jump = f'\n          <p class="case-lab-jump"><a href="#wstiger-kernel-lab">{L("Run Core 24 v6.8 · Core 21 SIMD128 · Core 22 AAD WebAssembly binaries in this browser →", "이 브라우저에서 Core 24 v6.8 · Core 21 SIMD128 · Core 22 AAD WebAssembly 바로 실행 →")}</a></p>'
        cards.append(f"""        <article class="case-card" id="case-{name.lower().replace(' ', '-')}">
          <p class="case-chips">{chips}<span class="case-state case-state-{state}">{L(*STATES[state])}</span></p>
          <h2 class="heading"><a href="{href}"{external}>{html.escape(name)}</a></h2>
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
        <p class="body-sm mt-8">{L("The first three tabs run real .wasm binaries compiled with Emscripten 7.0.3 inside a Web Worker. Each binary is checked against its SHA-256 in SOURCE.json before it runs, and nothing is sent to a server. The fourth tab is not WebAssembly. It is an abbreviated JavaScript demo on synthetic data that ports only some of the leak gate's rules. The three engines are Core 24 v6.8 (Sparse LDLᵀ + Proximal Mehrotra IPM QP + independent C11 KKT verifier), Core 21 (WASM SIMD128 columnar bit-packing + zone map) and Core 22 (reverse-mode AAD tape).", "앞의 세 탭은 Emscripten 7.0.3으로 컴파일한 실제 .wasm 바이너리를 Web Worker에서 실행합니다. 실행 전에 SOURCE.json의 SHA-256과 대조하고, 서버로 보내는 것은 없습니다. 네 번째 탭은 WebAssembly가 아닙니다. 합성 자료로 도는 JavaScript 축약 시연이고, 누설 관문의 일부 규칙만 옮겼습니다. 세 엔진은 Core 24 v6.8(Sparse LDLᵀ + Proximal Mehrotra IPM QP 및 독립 C11 KKT 검증기), Core 21(WASM SIMD128 컬럼 비트 패킹·구역 지도), Core 22(역방향 AAD 테이프)입니다.")}</p>

        <div class="klab-shell">
          <div class="klab-tabs" role="tablist" aria-label="{L("WSTiger WebAssembly kernels and PIT demo", "WSTiger WebAssembly 커널 및 누설 관문 시연 선택")}">
            <button type="button" class="klab-tab is-active" role="tab" aria-selected="true" data-lab-tab="c24">{L("Core 24 v6.8 · Sparse IPM QP", "Core 24 v6.8 · Sparse IPM QP")}</button>
            <button type="button" class="klab-tab" role="tab" aria-selected="false" data-lab-tab="c21">{L("Core 21 · SIMD128 Bit-Pack", "Core 21 · SIMD128 압축")}</button>
            <button type="button" class="klab-tab" role="tab" aria-selected="false" data-lab-tab="c22">{L("Core 22 · Reverse-Mode AAD", "Core 22 · 역방향 AAD")}</button>
            <button type="button" class="klab-tab" role="tab" aria-selected="false" data-lab-tab="pit">{L("PIT Leak Gate · JS Demo", "PIT 누설 관문 · JS 축약 시연")}</button>
          </div>

          <div data-lab-panel="c24">
            <div class="klab-panel-head">
              <h3 class="klab-panel-title">{L("Core 24 v6.8: Sparse LDLᵀ + Proximal Mehrotra IPM QP and Independent C11 KKT Verifier", "Core 24 v6.8: Sparse LDLᵀ + Proximal Mehrotra IPM QP 풀이와 독립 C11 KKT 검증")}</h3>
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
              <p class="klab-panel-desc">{L("Abbreviated JavaScript demo on a synthetic 180-bar panel porting only a subset of WSTiger's unpublished leak gate (PIT1, PIT3, PIT4A, PIT4B, G1-G3; G4-G6, PIT2, and PIT5 are omitted). Verdicts cover leak and point-in-time integrity only (never strategy performance approval), with WebCrypto SHA-256 receipt tamper detection.", "합성 자료(180봉×16자산)로 도는 JavaScript 축약 시연이며 WSTiger의 미공개 누설 관문 가운데 일부(PIT1·PIT3·PIT4A·PIT4B·G1–G3)만 옮겼습니다(G4–G6·PIT2·PIT5 미포함). 판정은 시점·누설 무결성 검사에 한정되며 전략 성과 승인이 아닙니다. WebCrypto SHA-256 영수증 1바이트 변조 검출도 확인합니다.")}</p>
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

          <p class="klab-note">{L("Provenance & boundary: these three .wasm binaries are compiled from unmodified C++20/C11 engine sources with Emscripten 7.0.3 (manifest: ", "출처·경계 안내: 위 3종 .wasm 바이너리는 Emscripten 7.0.3으로 C++20/C11 엔진 원본을 수정 없이 컴파일한 산출물이며 매니페스트는 ")}<a href="/cases/engines/SOURCE.json">/cases/engines/SOURCE.json</a>{L("). Core 24 v6.8 ships as compiled .wasm/.mjs only (source unpublished); Portfolio Monte Carlo and Synthetic L2 Replay are also unpublished. Core 21 and Core 22 sources (plus core24_sparse LDLT/ADMM) live in ", "에 있습니다. Core 24 v6.8은 컴파일된 .wasm/.mjs만 포함하며 소스는 미공개이고, 포트폴리오 Monte Carlo와 합성 L2 호가장 재생도 미공개입니다. Core 21·22 원본(및 core24_sparse LDLT·ADMM)은 ")}<a href="https://github.com/RISCON-Labs/wstiger-cpp-kernels-public" target="_blank" rel="noopener noreferrer">RISCON-Labs/wstiger-cpp-kernels-public</a>{L(". Real-data preset source: ", "에서 공개 확인합니다. 실제 자료 프리셋 출처: ")}<a href="https://www.ecb.europa.eu/stats/policy_and_exchange_rates/euro_reference_exchange_rates/html/index.en.html" target="_blank" rel="noopener noreferrer">European Central Bank (ECB)</a>{L(" Euro foreign exchange reference rates (492 business days, 2025-01-03 to 2026-12-04; modified to daily log returns and ddof=1 sample covariance in ecb-fx-10-cov.json; no expected returns or signals). Timings reflect this browser device, not native server throughput. Native parity was measured on one Apple M2 Max arm64 build vs Node.js Emscripten 7.0.3: Core 24 and Core 21 matched bit-for-bit, while Core 22 matched price and spot delta bit-for-bit and differed elementwise on volatility/rate sensitivities (252 steps: 132/252 dvol up to 98 ULP / 1.5e-14 rel, 7/252 drate) due to Apple libm vs Emscripten musl sin/cos/exp. For Core 24, QP_VFY_OK certifies a KKT point within the shown tolerances (optimum only when P is PSD; near-equality rows with 0 < u - l <= 1e-12 * scale can shift gap by up to 1e-12 * scale * |y| / 2 per row). Uploaded CSV files stay in your browser memory. The fourth tab (PIT Leak Gate) is an abbreviated JavaScript demo on synthetic data, separate from the three compiled WebAssembly engines. The leak gate it ports from belongs to WSTiger, and the gate itself is unpublished.", " 유로 기준환율(492영업일, 2025-01-03~2026-12-04; 일간 로그수익률과 표본 공분산으로 변형해 ecb-fx-10-cov.json에 수록, 기대수익률과 신호는 넣지 않았습니다). 소요 시간은 현재 브라우저 기기 실측이며 네이티브 서버 처리량이 아닙니다. 네이티브 대조는 Apple M2 Max arm64 단일 장비와 Node.js Emscripten 7.0.3에서 측정했습니다. Core 24와 Core 21은 비트 단위 일치하며, Core 22는 가격과 델타가 비트 일치하고 변동성·금리 민감도는 Apple libm 대 Emscripten musl의 sin·cos·exp 차이로 252단계 기준 dvol 132개 항목(최대 98 ULP, 상대 1.5e-14)·drate 7개 항목에 차이가 발생합니다. Core 24 QP_VFY_OK는 표시된 허용 오차 내 KKT 점이며(최적은 P가 양의 준정부호일 때만 성립, 등식에 가까운 행 0 < u - l <= 1e-12 * scale에서는 행마다 1e-12 * scale * |y| / 2까지 gap 차이 가능), 올린 CSV 파일은 브라우저 밖으로 전송되지 않습니다. 4번째 탭(PIT 누설 관문)은 위 3종 컴파일 WebAssembly 엔진과 구분되는 합성 자료 JavaScript 축약 시연입니다. 이 시연이 규칙을 옮겨 온 WSTiger의 누설 관문 본체는 공개하지 않았습니다.")}</p>
        </div>
      </div>
    </section>"""
    return f"""{head}
{nav}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="cases-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL · {L("AI INCIDENT SECURITY", "AI 사고 보안")} · <span class="ember-inline">{L("SOFTWARE, COMPANY AND DATA", "소프트웨어·기업·데이터")}</span></p>
        <h1 class="subpage-title" id="cases-title">{L("Security by business: what each RISCON line has to be able to prove.", "사업별 보안: 리스콘 각 사업이 증명해야 하는 요건")}</h1>
        <p class="serif-lead">{L("Vericull is security for AI incidents. RISCON Labs works where a wrong answer costs most: law, defence and national security, semiconductors and design, medicine, finance, personal data. Each business below rests on a promise that holds only if something can be proved. This page names the promise, what has to be provable, the check that covers it, and how far that check is built.", "Vericull은 AI 사고를 예방하고 사후 검증을 지원하는 보안 체계입니다. 리스콘랩스는 오판 한 번의 피해가 가장 큰 법률, 국방·안보, 반도체 설계, 의료, 금융, 개인정보 분야를 다룹니다. 각 사업은 검증 가능한 근거가 있어야 신뢰를 유지할 수 있으므로, 사업별 핵심 약속과 증명 요건, 담당 검사, 현재 구축 단계를 정리했습니다.")}</p>
        <p class="body-sm mt-8" id="cases-count">{L(f"{len(CASES)} businesses: {counts['published']} with a published record, {counts['suite']} with a check in the suite, {counts['defined']} defined and not yet built. For those {counts['defined']}, what is listed is what has to be built, not what exists.", f"사업 {len(CASES)}개 가운데 기록을 공개한 사업이 {counts['published']}개, 스위트에 검사가 구현된 사업이 {counts['suite']}개, 요건만 정의하고 아직 구축 전인 사업이 {counts['defined']}개입니다. 구축 전인 {counts['defined']}개 사업 항목은 현재 구현된 기능이 아니라 앞으로 구축해야 할 검증 요건입니다.")}</p>
      </div>
    </section>

{wstiger_lab}

    <section class="dom-band" aria-label="{L("Businesses and their security", "사업과 보안")}">
      <div class="wrap case-grid">
{chr(10).join(cards)}
      </div>
    </section>
  </main>

{footer}
  <script type="module" src="/scripts/wstiger-kernel-lab.js"></script>
</body>
</html>
"""


# --------------------------------------------------------------------------- Vericull Domain pages
def domain_pages(lang: str):
    L = pick(lang)
    return [
        ("domainre", "/domainre/", L("Reader", "분석기"), L("Read a Mach-O arm64 program in this browser. The file does not leave it.", "Mach-O arm64 프로그램을 브라우저 안에서 분석합니다. 파일은 브라우저 밖으로 전송되지 않습니다.")),
        ("domain-how", "/domainre/how/", L("How it reads", "분석 방법"), L("Four readers, the grades they give, the seal, and what runs in your browser.", "분석기 네 가지와 등급 체계, 봉인 방식, 브라우저 실행 환경을 설명합니다.")),
        ("domain-record", "/domainre/record/", L("Measured record", "실측 기록"), L("How often each grade was right, on programs the engine had never seen.", "엔진이 처음 접한 프로그램에서 등급별 판정이 얼마나 자주 맞았는지 측정한 기록입니다.")),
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
            L("States function starts, calls between functions, jump tables, and what it could not explain.", "함수 시작 위치, 함수 간 호출, 점프 테이블, 그리고 설명하지 못한 항목을 보고합니다."),
            L(f"Stops after {manifest['limits']['budget_seconds']} seconds and shows what it had confirmed by then.", f"{manifest['limits']['budget_seconds']}초가 지나면 멈추고 그때까지 확인한 내용을 보여 줍니다."),
        ]
        does_not = [
            L("Does not decompile, and does not say what a function is for.", "디컴파일하지 않으며, 함수의 용도를 설명하지 않습니다."),
            L("Does not read ELF, PE or x86_64 code.", "ELF, PE, x86_64 코드는 읽지 않습니다."),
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


def render_pqc(lang: str, head: str, nav: str, footer: str) -> str:
    L = pick(lang)
    th = lambda *cells: "".join(f'<th scope="col">{cell}</th>' for cell in cells)
    td = lambda *cells: "".join(f'<td data-label="{html.escape(label)}">{value}</td>' for label, value in cells)

    cards = []
    for sid, name, kind, std, url, state, role, evidence, gate_cmd in PQC_SPOKES:
        cards.append(f"""        <article class="case-card" id="pqc-spoke-{sid}">
          <p class="case-chips"><span class="case-field">{html.escape(L(*kind))}</span><span class="case-chip">{html.escape(L(*std))}</span><span class="case-state case-state-{state}">{html.escape(L(*STATES[state]))}</span></p>
          <h2 class="heading"><a href="{url}" target="_blank" rel="noopener noreferrer">{html.escape(name)}</a></h2>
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

    <section class="dom-band" id="pqc-gate" aria-label="{L("Vericull PQC evidence gate", "Vericull PQC 증거 게이트")}">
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

