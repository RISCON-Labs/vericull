# SPDX-License-Identifier: MIT OR Apache-2.0
"""The vulnerability disclosure policy and the disclosure ledger, in English and Korean.

Every number on the ledger page comes from public/security/ledger.json, which is edited by hand when a
project decides on a report. load_ledger() refuses a file whose counts do not add up. Reports without a
public advisory appear there as counts only: never add a recipient, product, bug class or date for them."""
from __future__ import annotations

import html
import json
from pathlib import Path

from render_pages import footer_block, head_block, nav_block, write_page
from site_extra import pick

PUB = Path(__file__).resolve().parent.parent / "public"
POLICY_PATH, LEDGER_PATH = "/security/disclosure/", "/security/ledger/"
OUTCOMES = ("accepted", "bug_not_vulnerability", "duplicate", "rejected", "waiting")
REPO_FILE = "https://github.com/RISCON-Labs/vericull/blob/main/"


def load_ledger() -> dict:
    ledger = json.loads((PUB / "security" / "ledger.json").read_text(encoding="utf-8"))
    triage = json.loads((PUB / "cases" / "external-triage.json").read_text(encoding="utf-8"))
    counts, undisclosed, public = ledger["counts"], ledger["undisclosed"], ledger["advisories"]
    named = {key: sum(a["outcome"] == key for a in public) for key in OUTCOMES}
    if counts["sent"] != sum(counts[key] for key in OUTCOMES) or counts["sent"] != undisclosed["total"] + len(public):
        raise ValueError("ledger.json: the outcomes do not add up to the reports sent")
    if any(counts[key] != named[key] + undisclosed.get(key, 0) for key in OUTCOMES):
        raise ValueError("ledger.json: a count differs from the advisories plus the undisclosed reports")
    if ledger["cve_published"] != sum(bool(a.get("cve_id")) for a in public):
        raise ValueError("ledger.json: cve_published differs from the advisories listed")
    sealed = ledger["public_issue_triage"]
    if (sealed["graded"], sealed["sealed"]) != (triage["resolved_count"], len(triage["entries"])):
        raise ValueError("ledger.json: the public issue triage counts differ from external-triage.json")
    return ledger


def out_link(url: str, label: str) -> str:
    return f'<a href="{html.escape(url)}" target="_blank" rel="noopener noreferrer">{html.escape(label)}</a>'


def items(rows) -> str:
    return "\n".join(f"              <li>{row}</li>" for row in rows)


def render_policy(lang: str, font: str) -> str:
    L, p = pick(lang), "/ko" if lang == "ko" else ""
    title = L("Vulnerability Disclosure Policy · Vericull", "취약점 제보·공개 정책 · Vericull")
    lead = L("How to report a vulnerability to RISCON Labs, and how RISCON Labs reports the vulnerabilities it finds in other projects.",
             "RISCON Labs에 취약점을 제보하는 방법과, RISCON Labs가 다른 프로젝트에서 찾은 취약점을 제보하는 절차를 안내합니다.")
    mail = '<a href="mailto:security@risconlabs.com">security@risconlabs.com</a>'
    hello = '<a href="mailto:hello@risconlabs.com">hello@risconlabs.com</a>'
    limits = out_link(REPO_FILE + "KNOWN-LIMITATIONS.md", "KNOWN-LIMITATIONS.md")
    sections = [
        ("report", L("Report a vulnerability to us", "RISCON Labs에 제보하기"), [
            L(f"Email {mail}. If that address does not work, use {hello}. You can write in English or Korean.",
              f"{mail}으로 메일을 보내 주세요. 메일이 보내지지 않으면 {hello}을 이용해 주세요. 한국어와 영어로 받습니다."),
            L("Please do not open a public issue for an unfixed vulnerability.",
              "아직 고치지 않은 취약점은 공개 이슈 대신 메일로 알려 주세요."),
        ], [
            L("Name the affected file or command, and the version or commit.", "영향을 받는 파일이나 명령, 버전이나 Git 해시를 적어 주세요."),
            L("Attach the smallest input that shows the problem. A failing test case is the most useful form.", "문제를 보여 주는 가장 작은 입력을 붙여 주세요. 실패하는 테스트 케이스가 가장 도움이 됩니다."),
            L("A soundness or correctness error in a published result, such as a verdict, a count or a proof claim, is in scope. We treat it like a vulnerability.", "공개한 판정, 건수, 증명 주장에 건전성이나 정확성 오류가 있으면 이 정책의 대상입니다. 취약점과 똑같이 다룹니다."),
            L(f"Known limits are listed in {limits}. A report that one of them is worse than described is welcome.", f"알려진 한계는 {limits}에 적어 두었습니다. 실제 한계가 설명보다 심하다는 제보도 받습니다."),
            L("There is no bounty program.", "포상금 제도는 없습니다."),
        ]),
        ("process", L("What happens next", "제보 후 절차"), [
            L("We confirm that we received the report, investigate it, and tell you whether we can reproduce it. We agree a publication date with you and ask you not to publish details before that date. When the fix is released we credit you, unless you ask us not to.",
              "제보를 받으면 접수 사실을 알리고 조사한 뒤 재현 여부를 알려 드립니다. 공개일은 제보자와 합의해 정하며, 그때까지 세부 내용을 비공개로 유지해 주세요. 수정판을 배포할 때 제보자를 밝히고, 원하지 않으시면 밝히지 않습니다."),
            L("Our response targets are below. They are targets, not guarantees.", "응답 목표는 아래와 같습니다. 목표이며 보장은 아닙니다."),
        ], [
            L("Acknowledge the report within 5 business days.", "영업일 기준 5일 안에 접수 사실을 알립니다."),
            L("Send a first assessment within 15 business days.", "영업일 기준 15일 안에 1차 검토 결과를 보냅니다."),
        ]),
        ("safe-harbor", L("Safe harbor", "선의의 연구 보호"), [
            L("Research carried out in good faith under this policy is authorized. We will not start legal action against you for it, and we will not ask anyone else to. This applies when you:",
              "이 정책에 따라 선의로 진행한 연구는 허가된 연구입니다. RISCON Labs는 그 연구를 이유로 법적 조치를 하지 않으며, 제3자에게 조치를 요청하지도 않습니다. 다음 조건을 지키면 적용됩니다."),
        ], [
            L("test your own copy of the software, or only your own accounts and data on the hosted service;", "직접 설치한 소프트웨어나, 호스팅 서비스에서 본인의 계정과 데이터만 시험합니다."),
            L("do not degrade the hosted service for others, and test denial-of-service findings locally;", "다른 이용자의 호스팅 서비스 이용을 방해하지 않습니다. 서비스 거부 결함은 로컬에서 시험합니다."),
            L("do not read, change or delete data that is not yours, and stop and report if you reach any;", "본인 것이 아닌 데이터를 읽거나 바꾸거나 지우지 않습니다. 그런 데이터에 접근하게 되면 바로 멈추고 알려 주세요."),
            L("give us the agreed time to fix the problem before you publish.", "합의한 수정 기간이 지난 뒤에 공개합니다."),
        ]),
        ("outbound", L("How we report to other projects", "다른 프로젝트에 제보하는 방식"), [
            L("RISCON Labs tests software that it has installed itself. It does not test other people's live systems.",
              "RISCON Labs는 직접 설치한 소프트웨어만 시험합니다. 다른 사람이 운영하는 시스템은 시험하지 않습니다."),
        ], [
            L("We report privately first, through the project's own channel.", "먼저 해당 프로젝트가 정한 창구로 비공개 제보를 보냅니다."),
            L("If the project's policy is stricter than this one, we follow the project's policy.", "그 프로젝트의 정책이 이 정책보다 엄격하면 그 정책을 따릅니다."),
            L("The report names the exact version or commit we tested and includes a minimal working reproducer.", "시험한 버전이나 Git 해시를 정확히 적고, 실제로 동작하는 최소 재현 코드를 넣습니다."),
            L("When possible, we include a proposed fix and a test for it.", "가능하면 수정안과 테스트도 함께 보냅니다."),
            L("We do not inflate severity. The report states the conditions an attacker needs.", "심각도를 부풀리지 않습니다. 공격에 필요한 조건을 제보에 적습니다."),
            L("We use AI tools in this research and say so in the report. A person at RISCON Labs reads and sends every report.", "연구에 AI 도구를 사용하며 그 사실을 제보에 밝힙니다. 모든 제보는 RISCON Labs의 담당자가 직접 읽고 보냅니다."),
        ]),
        ("timing", L("When we publish", "공개 시점"), [
            L("By default we publish 90 days after the report, or when the fix ships if that is earlier. The project and RISCON Labs can agree to extend the date.",
              "기본 공개 시점은 제보일부터 90일 뒤이며, 그 전에 수정판이 나오면 그때 공개합니다. 프로젝트와 합의하면 기한을 늘릴 수 있습니다."),
            L("We never post the reproducer publicly before a fix is released. If there is no fix after 90 days, we publish without it.", "수정판이 나오기 전에는 재현 코드를 공개하지 않습니다. 90일이 지나도 수정판이 없으면 재현 코드 없이 공개합니다."),
            L("RISCON Labs does not assign CVE IDs. The project or a CVE Numbering Authority assigns them.", "RISCON Labs는 CVE 번호를 발급하지 않습니다. 번호는 해당 프로젝트나 CVE 번호 발급 기관이 부여합니다."),
        ], []),
        ("records", L("Records", "관련 기록"), [], [
            f'<a href="{p}{LEDGER_PATH}">{L("Disclosure ledger", "취약점 제보 현황")}</a>: {L("every private report we have sent, counted by outcome.", "보낸 비공개 제보를 결과별로 집계합니다.")}',
            f'{out_link(REPO_FILE + "SECURITY.md", "SECURITY.md")}: {L("supported versions, the release signing key and how to verify a checkout.", "지원 버전, 릴리스 서명 키, 저장소 검증 방법을 담았습니다.")}',
            f'<a href="/.well-known/csaf/provider-metadata.json">provider-metadata.json</a>: {L("where our CSAF 2.0 advisories are published.", "CSAF 2.0 권고문의 게시 위치입니다.")}',
            f'<a href="/.well-known/security.txt">security.txt</a>: {L("contact addresses in the RFC 9116 format.", "RFC 9116 형식의 연락처입니다.")}',
        ]),
    ]
    toc = "\n".join(f'          <a href="#{key}">{name}</a>' for key, name, _, _ in sections)
    articles = []
    for key, name, paragraphs, bullets in sections:
        body = "\n".join(f'            <p class="serif-prose">{text}</p>' for text in paragraphs)
        listing = f'\n            <ul class="dom-list">\n{items(bullets)}\n            </ul>' if bullets else ""
        articles.append(f"""          <article class="docs-section" id="{key}" aria-labelledby="h-{key}">
            <h2 class="heading-lg" id="h-{key}">{name}</h2>
{body}{listing}
          </article>""")
    return f"""{head_block(lang, title, lead, POLICY_PATH, "/ko" + POLICY_PATH, font)}
{nav_block(lang, "security-disclosure", POLICY_PATH if lang == "ko" else "/ko" + POLICY_PATH)}
  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="policy-title">
      <div class="wrap">
        <h1 class="subpage-title" id="policy-title">{L("Vulnerability disclosure policy", "취약점 제보·공개 정책")}</h1>
        <p class="serif-lead">{lead}</p>
        <p class="body-sm mt-12">{L("Version 1.0, in effect from 2026-12-25.", "1.0판, 2026-12-25부터 적용합니다.")}</p>
        <div class="cta-row">
          <a class="btn btn-primary" href="mailto:security@risconlabs.com">{L("Email a report", "메일로 제보하기")}</a>
          <a class="btn btn-secondary" href="{p}{LEDGER_PATH}">{L("Disclosure ledger", "취약점 제보 현황")}</a>
        </div>
      </div>
    </section>
    <section class="docs-band" aria-label="{L("Policy", "정책 본문")}">
      <div class="wrap docs-layout">
        <nav class="docs-toc" aria-label="{L("On this page", "이 페이지의 내용")}">
{toc}
        </nav>
        <div class="docs-main">
{chr(10).join(articles)}
        </div>
      </div>
    </section>
  </main>
{footer_block(lang, POLICY_PATH, "/ko" + POLICY_PATH)}
</body>
</html>
"""


def render_ledger(lang: str, font: str) -> str:
    L, p = pick(lang), "/ko" if lang == "ko" else ""
    ledger = load_ledger()
    counts, triage = ledger["counts"], ledger["public_issue_triage"]
    title = L("Disclosure Ledger · Vericull", "취약점 제보 현황 · Vericull")
    lead = L("Every private vulnerability report RISCON Labs has sent to another project, counted by outcome.",
             "RISCON Labs가 다른 프로젝트에 비공개로 보낸 취약점 제보를 모두 결과별로 집계합니다.")
    meanings = [
        ("sent", L("Reports sent", "보낸 제보"), L("Sent privately, through the project's or vendor's own channel.", "프로젝트나 공급사가 정한 창구로 비공개로 보냈습니다.")),
        ("accepted", L("Accepted", "인정"), L("The project confirmed the vulnerability.", "해당 프로젝트가 취약점으로 확인했습니다.")),
        ("bug_not_vulnerability", L("Bug, not a vulnerability", "취약점이 아닌 버그"), L("The project agreed that it is a bug and decided that it is not a vulnerability.", "해당 프로젝트가 버그로 인정했지만 취약점은 아니라고 결정했습니다.")),
        ("duplicate", L("Duplicate", "중복"), L("The same problem had already been reported.", "같은 문제가 먼저 접수되어 있었습니다.")),
        ("rejected", L("Rejected", "기각"), L("The project decided that the report does not describe a problem.", "해당 프로젝트가 문제가 아니라고 결정했습니다.")),
        ("waiting", L("Waiting for a decision", "결정 대기"), L("The project has not decided yet. This is not an accepted vulnerability.", "해당 프로젝트가 아직 결정하지 않았습니다. 인정된 취약점이 아닙니다.")),
    ]
    c_outcome, c_count, c_meaning = L("Outcome", "결과"), L("Reports", "건수"), L("What it means", "뜻")
    head_cells = lambda *cells: "".join(f'<th scope="col">{cell}</th>' for cell in cells)
    outcome_rows = "\n".join(
        f'            <tr data-outcome="{key}"><td data-label="{c_outcome}">{name}</td><td class="num" data-label="{c_count}">{counts[key]}</td><td data-label="{c_meaning}">{what}</td></tr>'
        for key, name, what in meanings)
    minute = lambda stamp: f"{stamp[:10]} {stamp[11:16]}"
    c_id, c_project, c_time, c_credit = L("Advisory", "권고문"), L("Project and versions", "프로젝트와 버전"), L("Timeline (UTC)", "진행 기록(UTC)"), L("Credit", "기여")
    advisory_rows = []
    for a in ledger["advisories"]:
        when, links = a["timeline_utc"], a["links"]
        timeline = "<br>".join((
            f'{L("Reported", "제보")}: {minute(when["reported"])}',
            f'{L("Fix released", "수정판 배포")}: {minute(when["fix_released"])}',
            f'{L("Advisory published", "권고문 공개")}: {minute(when["advisory_published"])}',
            f'{L("CVE published", "CVE 공개")}: {minute(when["cve_published"])}',
        ))
        advisory_rows.append(f"""            <tr>
              <td data-label="{c_id}">{out_link(links["cve"], a["cve_id"])}<br>{out_link(links["advisory"], a["ghsa_id"])}<br>CVSS 3.1: {a["cvss_v3_1"]["score"]} ({L("High", "높음")})</td>
              <td data-label="{c_project}"><code>{html.escape(a["project"])}</code><br>{L("Affected", "영향 범위")}: <code>{html.escape(a["affected"])}</code><br>{L("Fixed in", "수정 버전")}: {out_link(links["release"], a["fixed_in"])}</td>
              <td data-label="{c_time}">{timeline}</td>
              <td data-label="{c_credit}">{L("Reported by RISCON Labs. Fixed by the maintainer, Henry Krupp. CVE assigned by VulnCheck.", "RISCON Labs가 제보하고 유지보수자 Henry Krupp이 수정했습니다. CVE 번호는 VulnCheck가 부여했습니다.")}<br><a href="{html.escape(links["csaf"].removeprefix("https://vericull.risconlabs.com"))}">{L("CSAF 2.0 file", "CSAF 2.0 파일")}</a></td>
            </tr>""")
    return f"""{head_block(lang, title, lead, LEDGER_PATH, "/ko" + LEDGER_PATH, font)}
{nav_block(lang, "security-ledger", LEDGER_PATH if lang == "ko" else "/ko" + LEDGER_PATH)}
  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="ledger-title">
      <div class="wrap">
        <h1 class="subpage-title" id="ledger-title">{L("Disclosure ledger", "취약점 제보 현황")}</h1>
        <p class="serif-lead">{lead} {L("A report that is waiting for a decision is not an accepted vulnerability.", "결정을 기다리는 제보는 인정된 취약점이 아닙니다.")}</p>
        <div class="cta-row">
          <a class="btn btn-primary" href="{p}{POLICY_PATH}">{L("Read the policy", "정책 보기")}</a>
          <a class="btn btn-secondary" href="/security/ledger.json">{L("Ledger JSON", "JSON 파일")}</a>
        </div>
      </div>
    </section>
    <section class="dom-band" aria-label="{L("Ledger", "제보 현황")}">
      <div class="wrap dom-doc">
          <h2 class="heading" id="outcomes">{L("Reports by outcome", "결과별 건수")}</h2>
          <p class="body-sm mt-8">{L(f"As of {ledger['as_of']}. Each report is counted once, under its current outcome.", f"{ledger['as_of']} 기준입니다. 제보마다 현재 결과로 한 번만 셉니다.")}</p>
          <table class="dom-table" id="ledger-counts">
            <thead><tr>{head_cells(c_outcome, c_count, c_meaning)}</tr></thead>
            <tbody>
{outcome_rows}
            </tbody>
          </table>
          <p class="body-sm mt-8" id="ledger-cves">{L(f"Published CVE records: {ledger['cve_published']}, for the accepted report above.", f"공개된 CVE: {ledger['cve_published']}건. 위의 인정 건수에 들어 있습니다.")}</p>
          <p class="body-sm mt-8" id="ledger-undisclosed">{L(f"The other {ledger['undisclosed']['total']} reports appear only as counts: {ledger['undisclosed']['duplicate']} duplicate and {ledger['undisclosed']['waiting']} waiting. We leave out recipients, products and technical details until the project publishes or agrees.", f"나머지 {ledger['undisclosed']['total']}건은 건수만 밝힙니다. 중복 {ledger['undisclosed']['duplicate']}건, 결정 대기 {ledger['undisclosed']['waiting']}건입니다. 해당 프로젝트가 공개하거나 동의하기 전에는 수신처, 제품, 기술 내용을 적지 않습니다.")}</p>

          <h2 class="heading dom-gap" id="advisories">{L("Published advisories", "공개된 권고문")}</h2>
          <table class="dom-table" id="ledger-advisories">
            <thead><tr>{head_cells(c_id, c_project, c_time, c_credit)}</tr></thead>
            <tbody>
{chr(10).join(advisory_rows)}
            </tbody>
          </table>

          <h2 class="heading dom-gap" id="public-issues">{L("Judgements on public issues", "공개 이슈에 대한 판정")}</h2>
          <p class="body-sm mt-8">{L(f"RISCON Labs also seals its judgement on public security issues before the maintainers decide. {triage['sealed']} are sealed and {triage['graded']} have been graded so far. They are not reports we sent, so the counts above leave them out.", f"RISCON Labs는 공개된 보안 이슈에 대해서도 관리자가 결정하기 전에 판정을 봉인합니다. 지금까지 {triage['sealed']}건을 봉인했고 채점한 것은 {triage['graded']}건입니다. 직접 보낸 제보가 아니므로 위 건수에는 넣지 않았습니다.")} <a href="{p}/cases/#external-triage">{L("See the triage record", "판정 기록 보기")}</a></p>
      </div>
    </section>
  </main>
{footer_block(lang, LEDGER_PATH, "/ko" + LEDGER_PATH)}
</body>
</html>
"""


def write_policy_pages(font: str) -> None:
    for lang, prefix in (("en", ""), ("ko", "ko")):
        write_page(f"{prefix}{POLICY_PATH}index.html".lstrip("/"), render_policy(lang, font))
        write_page(f"{prefix}{LEDGER_PATH}index.html".lstrip("/"), render_ledger(lang, font))
    print("OK  Rendered /security/disclosure/ and /security/ledger/ in both languages")
