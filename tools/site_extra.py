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
    ("WSTiger", ("Finance", "금융"), "https://wstiger.risconlabs.com/", ("data", "software", "company"),
     ("Market judgment with its evidence today. Ahead: trading algorithms pushed as far as they go, and research into financial intrusion, attacks on blockchains and their cryptography in the quantum era, and cyber financial crime.", "현재는 근거를 갖춘 시장 판단을 제공합니다. 앞으로는 매매 알고리즘을 한계까지 고도화하는 한편, 금융 침해, 양자 시대에 블록체인과 그 암호를 겨냥하는 공격, 사이버 금융범죄를 연구합니다."),
     ("A judgment was fixed before the outcome, the algorithm that trades is the one that was tested, and attack research never touches a live target.", "판단은 결과가 나오기 전에 확정되고, 실제 매매에는 시험을 거친 알고리즘과 동일한 알고리즘을 쓰며, 공격 연구는 실제 운영 대상에 일절 접근하지 않습니다."),
     [("The time a judgment was fixed, and that its ledger was not edited afterwards.", "판단 확정 시각을 기록하고 이후 원장이 수정되지 않았음을 증명합니다."),
      ("The algorithm in production is the build whose test record is on file.", "프로덕션 환경의 알고리즘이 시험 기록이 보관된 빌드와 동일합니다."),
      ("Attack research ran in an isolated lab, on targets the lab owns, with the authorisation on record.", "공격 연구는 격리된 실험실에서 실험실 소유 대상에 한해 수행했으며, 승인 내역이 기록으로 남아 있습니다."),
      ("Keys for accounts and exchanges were never in code or logs.", "계좌·거래소 키가 코드나 로그에 포함된 적이 없습니다."),
      ("Signatures on long-kept records can be renewed when today's algorithms weaken.", "장기 보관 기록의 서명은 현재 알고리즘이 약화되면 갱신할 수 있습니다.")],
     ("v5 Family Gate (`wstiger`), pre-outcome timestamp check, production-vs-tested build hash check, isolated-lab target allowlist, secret scan, and renewal chain check.", "v5 패밀리 게이트(`wstiger`): 결과 이전 시각 봉인 검사, 운영·시험 빌드 해시 대조, 격리 실험실 대상 허용 목록, 비밀값 검사, 서명 갱신 확인."), "suite"),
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
          </dl>
        </article>""")
    counts = {state: sum(1 for case in CASES if case[-1] == state) for state in STATES}   # the state is each case's last field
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

    <section class="dom-band" aria-label="{L("Businesses and their security", "사업과 보안")}">
      <div class="wrap case-grid">
{chr(10).join(cards)}
      </div>
    </section>
  </main>

{footer}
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
