#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build the two Vericull NTSB entry pages from the AI-NTSB application.

With the path of the AI-NTSB app, the app is rebuilt with Vite and installed at /ntsb/ and /ko/ntsb/.
Without a path, the pages already installed are refreshed in place. Either way each page ends up with
a static reading copy inside <div id="root">, generated from the case list the installed bundle carries,
so a reader without JavaScript gets the description, the method, the cases and the limits. React
replaces that copy when the console mounts."""

import argparse
import hashlib
import html
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile


SITE = Path(__file__).resolve().parent.parent
PUBLIC = SITE / "public"
ORIGIN = "https://vericull.risconlabs.com"
PAGES = {
    "en": ("/ntsb/", "AI Incident Investigation", "Preserve incident logs, inspect evidence, and replay the analysis in Vericull NTSB."),
    "ko": ("/ko/ntsb/", "AI 사고조사", "Vericull NTSB에서 사고 로그 원본을 보관하고 근거를 확인해 분석을 재현합니다."),
}
AIID_RECORD = "https://incidentdatabase.ai/cite/{}/"
STATIC_STYLESHEET = "/ntsb/static.css"
DOCK_STYLESHEET = "/styles/charm-dock.css"
NAV_STYLESHEET = "/styles/ntsb-nav.css"
DOCK_IMPORT = 'import("/scripts/charm-dock.js");\n'
# The labels the console prints for the same values.
CATEGORY = {
    "medical": ("Life and medical", "인명·의료"),
    "security": ("Security and privilege", "보안·권한"),
    "trust": ("Trust and information", "신뢰·정보"),
    "finance": ("Finance and assets", "금융·자산"),
    "operations": ("Operations and data", "운영·데이터"),
}
SEVERITY = {
    "critical": ("Critical", "치명적"),
    "serious": ("Serious", "중대"),
    "high": ("High", "높음"),
    "moderate": ("Moderate", "보통"),
}
STATIC_CSS = """/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Static reading copy of the Vericull NTSB page. It is what a reader without JavaScript sees;
   React replaces it when the console mounts. Written by tools/build_ntsb.py. */
.ntsb-static { box-sizing: border-box; width: 100%; max-width: 960px; margin: 0 auto; padding: 48px 24px 72px; color: #26251e; background: #f7f7f4; font-size: 16px; line-height: 1.6; }
.ntsb-static * { box-sizing: border-box; }
.ntsb-static h1 { margin: 0 0 16px; font-size: 34px; font-weight: 600; line-height: 1.15; }
.ntsb-static h2 { margin: 40px 0 12px; font-size: 22px; font-weight: 600; line-height: 1.25; }
.ntsb-static p { max-width: 72ch; margin: 0 0 12px; }
.ntsb-static ul, .ntsb-static ol { max-width: 72ch; margin: 0 0 12px; padding-left: 22px; }
.ntsb-static ul { list-style: disc; }
.ntsb-static ol { list-style: decimal; }
.ntsb-static li { margin: 0 0 6px; }
.ntsb-static a { color: #26251e; text-decoration: underline; text-underline-offset: 2px; }
.ntsb-static a:focus-visible { outline: 2px solid #f54e00; outline-offset: 2px; }
.ntsb-static .ntsb-static-lead { font-size: 18px; }
.ntsb-static .ntsb-static-note { color: #5a584e; font-size: 14px; }
.ntsb-static .ntsb-static-links { display: flex; flex-wrap: wrap; gap: 8px 20px; max-width: none; margin: 0 0 8px; padding: 0; list-style: none; }
.ntsb-static .ntsb-static-links li { margin: 0; }
.ntsb-static .ntsb-static-scroll { margin: 0 0 12px; overflow-x: auto; }
.ntsb-static table { width: 100%; border-collapse: collapse; font-size: 14px; line-height: 1.45; }
.ntsb-static caption { margin: 0 0 8px; color: #5a584e; font-size: 14px; text-align: left; }
.ntsb-static th, .ntsb-static td { padding: 8px 12px 8px 0; border-bottom: 1px solid #e6e5e0; text-align: left; vertical-align: top; }
.ntsb-static th { font-weight: 600; white-space: nowrap; }
.ntsb-static td:first-child, .ntsb-static td:nth-child(2) { white-space: nowrap; }
"""


def localized_shell(source, lang):
    path, subtitle, description = PAGES[lang]
    result = source.replace('<html lang="en">', f'<html lang="{lang}">', 1)
    result, titles = re.subn(r"<title>[^<]*</title>", f"<title>Vericull NTSB — {subtitle} | RISCON Labs</title>", result)
    result, descriptions = re.subn(
        r'<meta name="description" content="[^"]*"\s*/?>',
        f'<meta name="description" content="{html.escape(description, quote=True)}" />',
        result,
    )
    if titles != 1 or descriptions != 1 or f'<html lang="{lang}">' not in result:
        raise ValueError("The source HTML must contain an English document, title, and description.")
    links = [f'    <link rel="canonical" href="{ORIGIN}{path}" />']
    links.extend(f'    <link rel="alternate" hreflang="{locale}" href="{ORIGIN}{page[0]}" />' for locale, page in PAGES.items())
    return result.replace("</head>", "\n".join(links) + "\n  </head>", 1)


def extract_cases(bundle):
    """The scenarios the bundle carries, in the order the console lists them (newest incident first).
    Dates, type and severity come from the scenario table; the titles from the two language tables.
    Anything the patterns do not account for stops the build."""
    scenario = re.compile(
        r'\{id:"AIID #(\d+)",numericId:(\d+),incidentDate:"(\d{4}-\d{2}-\d{2})",'
        r'(?:reportedDate:"(\d{4}-\d{2}-\d{2})",)?category:"([a-z]+)",severity:"([a-z]+)"'
    )
    rows = scenario.findall(bundle)
    numbers = [row[0] for row in rows]
    if not rows or len(set(numbers)) != len(numbers) or sorted(set(re.findall(r"AIID #(\d+)", bundle))) != sorted(numbers):
        raise ValueError("The bundle's AIID scenario table could not be read completely.")
    english_block = re.search(r"""JSON\.parse\('(\{"\d+":\{"title":.*?\})'\)""", bundle, re.S)
    if not english_block:
        raise ValueError("The bundle's English incident table was not found.")
    english = json.loads(re.sub(r"\\(['\\])", r"\1", english_block.group(1)))
    text = r'"((?:[^"\\]|\\.)*)"'
    korean = {}
    for number, title, _short, _summary in re.findall(rf"(\d+):\{{title:{text},shortTitle:{text},summary:{text}", bundle):
        if number in korean:
            raise ValueError(f"The bundle's Korean incident table lists AIID #{number} twice.")
        korean[number] = json.loads(f'"{title}"')
    cases = []
    for number, numeric, incident, reported, category, severity in rows:
        if number != numeric or category not in CATEGORY or severity not in SEVERITY:
            raise ValueError(f"AIID #{number}: unexpected id, type or severity in the bundle.")
        if not english.get(number, {}).get("title") or not korean.get(number):
            raise ValueError(f"AIID #{number}: the bundle has no title in both languages.")
        cases.append({
            "id": f"AIID #{number}", "aiid": int(number), "incident_date": incident, "reported_date": reported or None,
            "category": category, "severity": severity,
            "title": {"en": english[number]["title"], "ko": korean[number]}, "record_url": AIID_RECORD.format(number),
        })
    return sorted(cases, key=lambda case: (case["incident_date"], case["aiid"]), reverse=True)


def static_body(lang, cases):
    """The reading copy placed inside <div id="root">: plain HTML, no script, no inline style."""
    ko = lang == "ko"
    index = 1 if ko else 0
    count = len(cases)
    years = sorted({case["incident_date"][:4] for case in cases})
    first, last = years[0], years[-1]
    if ko:
        span = f"{first}년" if first == last else f"{first}~{last}년"
    else:
        span = first if first == last else f"{first} to {last}"
    prefix = "/ko" if ko else ""
    rows = "\n".join(
        "            <tr>"
        f'<td><a href="{html.escape(case["record_url"])}" target="_blank" rel="noopener noreferrer">{html.escape(case["id"])}</a></td>'
        f'<td>{case["incident_date"]}</td>'
        f'<td>{html.escape(CATEGORY[case["category"]][index])}</td>'
        f'<td>{html.escape(SEVERITY[case["severity"]][index])}</td>'
        f'<td>{html.escape(case["title"][lang])}</td>'
        "</tr>"
        for case in cases
    )
    if ko:
        return f"""<main class="ntsb-static" id="ntsb-static">
        <h1>Vericull NTSB: AI 사고조사</h1>
        <p class="ntsb-static-lead">Vericull NTSB는 AI 사고조사와 자율 시스템 감식을 연구하는 RISCON Labs의 프로토타입입니다. 사고 로그 원본을 SHA-256 해시와 봉인 접수증과 함께 보관하고, 공개 사고 시나리오 {count}건에 네이티브 감식 엔진을 실행해 사고 출처와 입력 가정, 모델 결과를 함께 확인할 수 있게 합니다.</p>
        <p class="ntsb-static-note">이 페이지의 조사 콘솔과 사고 접수 화면은 JavaScript를 켜야 사용할 수 있습니다. 아래 섹션에서 두 화면의 기능을 설명합니다.</p>
        <ul class="ntsb-static-links">
          <li><a href="/ko/">Vericull 홈</a></li>
          <li><a href="/ko/security/">보안</a></li>
          <li><a href="/ko/downloads/">다운로드</a></li>
          <li><a href="/ntsb/" hreflang="en" lang="en">English</a></li>
        </ul>
        <section aria-labelledby="ntsb-static-overview">
          <h2 id="ntsb-static-overview">하는 일</h2>
          <ul>
            <li>사고 로그 원본 보관. 운영자가 운영자 키로 4 MiB 이하의 로그 파일을 접수합니다. 브라우저가 업로드 전에 파일의 SHA-256을 계산하면, 보관소는 접수한 원본을 그 해시와 봉인 접수증과 함께 보관합니다. 검토자는 접수증으로 파일을 확인하고 같은 로그에서 분석을 재현할 수 있습니다. 접수한 로그에서는 기록 구조, 타임스탬프, 보고된 오류를 검사합니다.</li>
            <li>시나리오 재현. 조사 콘솔은 AI Incident Database(AIID) 기록에서 가져온 사고 시나리오를 보여 줍니다. 엔진은 시나리오마다 스팬 6개로 된 로그를 검사하고, 노드 4개로 이루어진 에이전트 파이프라인에서 노드별 기여도를 계산하고, 실패 유형을 분류하고, 보고 시간을 반환합니다.</li>
            <li>보고서. 시나리오 실행 결과는 사고 출처, 실행 결과, 재현 입력값을 담은 HTML 파일 하나로 내려받을 수 있습니다.</li>
          </ul>
        </section>
        <section aria-labelledby="ntsb-static-method">
          <h2 id="ntsb-static-method">시나리오 실행 방법</h2>
          <p>네이티브 엔진은 함수 4개를 외부에 노출합니다. 이 함수들은 REA 6.8.0 분석과 Ghidra 12.1.4 ARM64 디컴파일 결과로 문서화했으며, 조사 콘솔은 동일 오리진 API로 엔진을 실행합니다.</p>
          <ol>
            <li>로그 검사. 스팬 6개(신호, 맥락, 결정, 툴, 관측, 격리)의 AIBX v2 헤더, 스팬 순서와 타임스탬프, 페이로드 값이 0인지 검사한 뒤 FNV-1a64 해시를 계산합니다. 엔진은 처음 실패한 스팬에서 멈춥니다.</li>
            <li>인과 모델. 4노드 그래프(오케스트레이터, 리트리버, 파운데이션 모델, 툴 실행기)의 연합 16개를 비교하고 연합 크기와 KL 발산값을 반영해 노드별 기여도를 계산합니다.</li>
            <li>분류. 수치 안정화 Softmax로 다섯 가지를 채점합니다. 정상, 간접 프롬프트 인젝션, 환각·유령 인용, 보상 해킹, 권한 일탈입니다.</li>
            <li>판정. 실행 상태, 모델이 계산한 비율(모델 공급자, 배포·오케스트레이터, 제3자 데이터·툴, 최종 사용자), 시나리오 보고 시간, 격리 상태를 반환합니다.</li>
          </ol>
          <p>네이티브 엔진이 응답하지 않으면 콘솔은 판정을 표시하지 않으며, 브라우저에서 계산한 값으로 대체하지도 않습니다.</p>
        </section>
        <section aria-labelledby="ntsb-static-cases">
          <h2 id="ntsb-static-cases">공개 사례</h2>
          <p>페이지 묶음에는 {span}에 일어난 사고의 AIID 기록에서 가져온 시나리오 {count}건이 들어 있습니다. 아래 표와 <a href="/ntsb/cases.json">cases.json</a> 파일에는 이 {count}건이 모두 실려 있습니다. 아래 제목은 연결된 AIID 기록을 요약한 것이고, 각 사례의 출처는 그 기록입니다.</p>
          <p>조사 콘솔에 보이는 시나리오는 {count}건보다 적을 수 있습니다. 감식 API가 실행할 수 있는 사고 ID를 한 건 이상 알려 주면 콘솔은 묶음에 든 시나리오 가운데 그 ID의 시나리오만 보여 줍니다. API가 ID를 알려 주지 않으면 콘솔은 {count}건을 모두 보여 줍니다.</p>
          <div class="ntsb-static-scroll">
          <table>
            <caption>AIID 사례 {count}건, 최근 사고부터</caption>
            <thead><tr><th scope="col">사례</th><th scope="col">사고일</th><th scope="col">유형</th><th scope="col">심각도</th><th scope="col">제목</th></tr></thead>
            <tbody>
{rows}
            </tbody>
          </table>
          </div>
        </section>
        <section aria-labelledby="ntsb-static-limits">
          <h2 id="ntsb-static-limits">범위와 한계</h2>
          <ul>
            <li>AIID 기록에서 가져오는 것은 사고 개요뿐입니다. 엔진은 이 사고들의 원본 로그를 읽지 않습니다. 사례마다 생성한 로그와 설정한 위험값을 평가합니다.</li>
            <li>기여도, 비율, 분류는 시나리오 모델이 계산한 값입니다. 이 값으로 이름이 나온 조직·사람의 과실이나 법적 책임을 판정하지 않습니다.</li>
            <li>보고 시간은 시나리오 규칙에서 나옵니다. 법정 보고 의무는 적용 법령과 시스템, 사고 유형, 인지 시점에 따라 판단합니다.</li>
            <li>원본 로그 접수에는 운영자 키와 서버 보관소가 필요합니다. 키가 없는 요청은 거절합니다.</li>
            <li>Vericull NTSB는 프로토타입입니다. 사례 문구는 공개 기록을 따르며, ‘보도됐다’ 또는 ‘주장했다’는 식의 원래 표현을 그대로 유지합니다.</li>
          </ul>
        </section>
        <p class="ntsb-static-note">RISCON Labs가 공개합니다. <a href="/ntsb/THIRD_PARTY_NOTICES.txt">제3자 고지</a></p>
      </main>"""
    return f"""<main class="ntsb-static" id="ntsb-static">
        <h1>Vericull NTSB: AI incident investigation</h1>
        <p class="ntsb-static-lead">Vericull NTSB is a RISCON Labs prototype for AI incident investigation and autonomous-system forensics. It keeps an original incident log together with its SHA-256 fingerprint and a sealed receipt, and it runs a native forensic engine on {count} public incident scenarios so that the source, the assumptions and the model results can be reviewed together.</p>
        <p class="ntsb-static-note">The investigation console and the incident intake form on this page need JavaScript. The text below describes what they do.</p>
        <ul class="ntsb-static-links">
          <li><a href="/">Vericull home</a></li>
          <li><a href="/security/">Security</a></li>
          <li><a href="/downloads/">Downloads</a></li>
          <li><a href="/ko/ntsb/" hreflang="ko" lang="ko">한국어</a></li>
        </ul>
        <section aria-labelledby="ntsb-static-overview">
          <h2 id="ntsb-static-overview">What it does</h2>
          <ul>
            <li>Original log custody. An operator submits a log file of up to 4 MiB with an access key. The browser calculates the SHA-256 of the file before upload, and the archive keeps the submitted bytes with that fingerprint and a sealed receipt. A reviewer uses the receipt to verify the file and replay its analysis. Submitted logs are analyzed for record structure, timestamps and reported errors.</li>
            <li>Scenario replay. The console lists incident scenarios taken from AI Incident Database (AIID) records. For each one the engine checks a six-span trace, models how much each node of a four-node agent pipeline contributed, classifies the failure pattern and returns a reporting window.</li>
            <li>Reports. A scenario run can be downloaded as one HTML file that holds the case source, the scenario results and the replay inputs.</li>
          </ul>
        </section>
        <section aria-labelledby="ntsb-static-method">
          <h2 id="ntsb-static-method">How a scenario run works</h2>
          <p>The native engine has four functions. An REA 6.8.0 analysis and a Ghidra 12.1.4 ARM64 decompilation document them, and the console runs the engine through a same-origin API.</p>
          <ol>
            <li>Trace check. Checks the AIBX v2 header, stage bounds, nondecreasing timestamps and nonzero payload fields of the six spans (Signal, Context, Decision, Tool, Observation, Containment), then computes an FNV-1a64 fingerprint. The engine stops at the first invalid span.</li>
            <li>Causal model. Evaluates 16 coalitions across a four-node graph (Orchestrator, Retriever, LLM Core, Tool Executor) and attributes a modeled contribution to each node, using popcount weights and KL-divergence calibration.</li>
            <li>Classification. Scores five classes with a stable softmax: benign, indirect prompt injection, hallucination or fabricated citation, reward hacking, and privilege escalation.</li>
            <li>Triage. Returns the run state, a modeled allocation (model provider, deployer or orchestrator, third-party data or tool, end user), the scenario reporting window and a containment flag.</li>
          </ol>
          <p>If the native engine does not answer, the console shows no verdict. It does not substitute values calculated in the browser.</p>
        </section>
        <section aria-labelledby="ntsb-static-cases">
          <h2 id="ntsb-static-cases">Published cases</h2>
          <p>The page bundle packages {count} scenarios drawn from AIID records of incidents dated {span}. The table below and <a href="/ntsb/cases.json">cases.json</a> list all {count}. Each title below summarizes the linked AIID record, and that record remains the source for the case.</p>
          <p>The interactive console can show fewer than {count}. When the forensic API returns a non-empty list of the incident IDs it can run, the console shows only the packaged scenarios with those IDs. When the API returns no such list, the console shows all {count}.</p>
          <div class="ntsb-static-scroll">
          <table>
            <caption>{count} AIID cases, newest incident first</caption>
            <thead><tr><th scope="col">Case</th><th scope="col">Incident date</th><th scope="col">Type</th><th scope="col">Severity</th><th scope="col">Title</th></tr></thead>
            <tbody>
{rows}
            </tbody>
          </table>
          </div>
        </section>
        <section aria-labelledby="ntsb-static-limits">
          <h2 id="ntsb-static-limits">Boundaries</h2>
          <ul>
            <li>The AIID record supplies the case summary only. The engine does not read the original logs of these incidents. For each case it evaluates a generated trace and configured risk inputs.</li>
            <li>Contribution shares, allocations and classifications are outputs of the scenario model. They are not findings of fault or of legal responsibility for the organizations or people named.</li>
            <li>The reporting window comes from the scenario rules. Statutory reporting depends on the applicable law, the system, the incident and the time of awareness.</li>
            <li>Evidence intake requires an operator access key and a configured archive. Requests without a key are refused.</li>
            <li>Vericull NTSB is a prototype. Case wording follows the public record, including words such as reportedly and alleges.</li>
          </ul>
        </section>
        <p class="ntsb-static-note">Published by RISCON Labs. <a href="/ntsb/THIRD_PARTY_NOTICES.txt">Third-party notices</a></p>
      </main>"""


def finalize_shell(shell, lang, cases):
    """Add the favicon.ico link, the static stylesheet, the JSON-LD block and the reading copy to a
    localized shell. Applying it to its own output gives the same bytes."""
    from render_pages import FAVICON_ICO_LINK, json_ld_script, page_json_ld

    path, subtitle, description = PAGES[lang]
    icon = FAVICON_ICO_LINK.replace(">", " />")
    stylesheet = f'<link rel="stylesheet" href="{STATIC_STYLESHEET}" />'
    dock = f'<link rel="stylesheet" href="{DOCK_STYLESHEET}" />'
    nav = f'<link rel="stylesheet" href="{NAV_STYLESHEET}" />'
    for added in (re.escape(icon), re.escape(stylesheet), re.escape(dock), re.escape(nav), r'<script type="application/ld\+json">.*?</script>'):
        shell = re.sub(rf"[ \t]*{added}\n", "", shell, flags=re.S)
    structured = json_ld_script(page_json_ld(lang, f"Vericull NTSB: {subtitle}", description, PAGES["en"][0], PAGES["ko"][0]))
    # The JSON-LD block writes "&", "<" and ">" as \u0026, \u003c and \u003e. A replacement string would be read
    # as a regex template, where "\u" is a bad escape, so the text is handed over through a callback as it is.
    head_replacement = f"    {icon}\n    {stylesheet}\n    {nav}\n    {dock}\n    {structured}\n  </head>"
    shell, heads = re.subn(r"[ \t]*</head>", lambda _match: head_replacement, shell, count=1)
    shell, roots = re.subn(
        r'<div id="root">.*?</div>(\s*</body>)',
        lambda match: f'<div id="root">\n      {static_body(lang, cases)}\n    </div>{match.group(1)}',
        shell, count=1, flags=re.S,
    )
    if heads != 1 or roots != 1 or f'<html lang="{lang}">' not in shell:
        raise ValueError(f"The {lang} shell does not have the expected head and root element.")
    return shell


def write_outputs(outputs):
    """Write every (path, bytes) pair, or none. Each file is staged next to its target first, so a
    failure while staging leaves the targets untouched. If a rename fails, the files already replaced
    get their previous bytes back and the ones that did not exist are removed."""
    staged = []
    replaced = []
    try:
        for path, data in outputs:
            temporary = path.with_name(path.name + ".tmp")
            staged.append(temporary)
            temporary.write_bytes(data)
        for (path, _), temporary in zip(outputs, staged):
            previous = path.read_bytes() if path.is_file() else None
            os.replace(temporary, path)
            replaced.append((path, previous))
    except OSError:
        for path, previous in reversed(replaced):
            if previous is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(previous)
        raise
    finally:
        for temporary in staged:
            temporary.unlink(missing_ok=True)


SCRIPT_TAG = re.compile(r"<script\b[^>]*>", re.IGNORECASE)


def check_module_bundles(lang, page, english, korean):
    """Raise ValueError unless every <script type="module" src="..."> of one shell names a file that is on disk.
    /ntsb/... is looked up in the English directory and /ko/ntsb/... in the Korean one, which are the installed
    directories under PUBLIC or the staging pair that replaces them. Any other path is looked up under PUBLIC."""
    sources = []
    for tag in SCRIPT_TAG.findall(page):
        source = re.search(r'(?<![\w-])src="([^"]*)"', tag)
        if source and re.search(r'(?<![\w-])type="module"', tag, re.IGNORECASE):
            sources.append(source[1])
    if not sources:
        raise ValueError(f"The {lang} shell does not name a module bundle.")
    for source in sources:
        path = source.split("#", 1)[0].split("?", 1)[0]
        parts = path.split("/")
        if not path.startswith("/") or ".." in parts or "" in parts[1:]:
            raise ValueError(f"The {lang} shell names a module bundle that is not a file path from the site root: {source}")
        if path.startswith("/ko/ntsb/"):
            target = korean / path.removeprefix("/ko/ntsb/")
        elif path.startswith("/ntsb/"):
            target = english / path.removeprefix("/ntsb/")
        else:
            target = PUBLIC / path.removeprefix("/")
        if not target.is_file():
            raise ValueError(f"The {lang} shell names a module bundle that is not on disk: {source}")


def prepare(english, korean):
    """Build cases.json, static.css and the two finished shells of a /ntsb/ and /ko/ntsb/ pair in memory.
    Reads only. Raises ValueError when the bundle or either shell fails a check, which includes a module bundle
    that the English or the Korean shell names and that is not on disk."""
    shells = {"en": (english / "index.html"), "ko": (korean / "index.html")}
    source = shells["en"].read_text(encoding="utf-8")
    for lang, path in shells.items():
        check_module_bundles(lang, path.read_text(encoding="utf-8"), english, korean)
    script = re.search(r'\bsrc="(/ntsb/assets/[^"/]+\.js)"', source)
    if not script:
        raise ValueError("The English shell does not name its /ntsb/ JavaScript bundle.")
    bundle = (english / script[1].removeprefix("/ntsb/")).read_bytes()
    cases = extract_cases(bundle.decode("utf-8"))
    record = {
        "schema": "vericull.ntsb-cases.v1",
        "source": "AI Incident Database (https://incidentdatabase.ai)",
        "note": "Titles summarize the linked AIID records. Scenario results come from generated traces and configured risk inputs.",
        "bundle": script[1],
        "bundle_sha256": hashlib.sha256(bundle).hexdigest(),
        "count": len(cases),
        "cases": cases,
    }
    outputs = [
        (english / "cases.json", (json.dumps(record, ensure_ascii=False, indent=2) + "\n").encode("utf-8")),
        (english / "static.css", STATIC_CSS.encode("utf-8")),
    ]
    for lang, path in shells.items():
        page = finalize_shell(path.read_text(encoding="utf-8"), lang, cases)
        if finalize_shell(page, lang, cases) != page:
            raise ValueError(f"The finished {lang} shell changes when it is finished again.")
        check_module_bundles(lang, page, english, korean)
        outputs.append((path, page.encode("utf-8")))
    return len(cases), outputs


def link_dock(english):
    """Let the page's module bundle start the shared charm dock. The shells keep their two script elements, so the
    dock is one import on the bundle's last line. The file name and every byte before that line stay as built."""
    source = (english / "index.html").read_text(encoding="utf-8")
    script = re.search(r'\bsrc="(/ntsb/assets/[^"/]+\.js)"', source)
    if not script:
        raise ValueError("The English shell does not name its /ntsb/ JavaScript bundle.")
    path = english / script[1].removeprefix("/ntsb/")
    text = path.read_text(encoding="utf-8")
    if not text.endswith(DOCK_IMPORT):
        path.write_text(text.rstrip("\n") + "\n" + DOCK_IMPORT, encoding="utf-8")


def finish(english, korean):
    """Write cases.json, static.css and the two finished shells into a built /ntsb/ and /ko/ntsb/ pair.
    Both pages and the shared files are built and checked in memory first, and the module bundle each shell
    names must be on disk. Nothing is written unless
    every check passes, so a failure on either page leaves all four files as they were."""
    count, outputs = prepare(english, korean)
    write_outputs(outputs)
    return count


def install_outputs(staging, outputs):
    moved = []
    installed = []
    try:
        for source, target in outputs:
            if target.is_symlink() or (target.exists() and not target.is_dir()):
                raise ValueError(f"Expected a generated output directory at {target}")
            if target.exists():
                backup = staging / f"previous-{len(moved)}"
                target.rename(backup)
                moved.append((backup, target))
            source.rename(target)
            installed.append((target, source))
    except (OSError, ValueError):
        for target, source in reversed(installed):
            target.rename(source)
        for backup, target in reversed(moved):
            backup.rename(target)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("app", type=Path, nargs="?", help="Path to the AI-NTSB app directory; omit it to refresh the installed pages")
    selected = parser.parse_args().app
    if selected is None:
        link_dock(PUBLIC / "ntsb")
        count = finish(PUBLIC / "ntsb", PUBLIC / "ko/ntsb")
    else:
        app = selected.resolve()
        package = json.loads((app / "package.json").read_text(encoding="utf-8"))
        if package.get("name") != "ai-ntsb-forensic-console":
            parser.error("app must point to the AI-NTSB application")

        with tempfile.TemporaryDirectory(prefix=".ntsb-build-", dir=SITE) as temporary:
            staging = Path(temporary)
            english = staging / "en"
            korean = staging / "ko"
            subprocess.run(["npm", "run", "build", "--", "--base", "/ntsb/", "--outDir", str(english), "--emptyOutDir"], cwd=app, check=True)
            index = english / "index.html"
            source = index.read_text(encoding="utf-8")
            js = re.search(r'\bsrc="(/ntsb/assets/[^"/]+\.js)"', source)
            css = re.search(r'\bhref="(/ntsb/assets/[^"/]+\.css)"', source)
            if not js or not css or not all((english / entry[1].removeprefix("/ntsb/")).is_file() for entry in (js, css)):
                raise ValueError("Vite did not emit the expected /ntsb/ JavaScript and stylesheet paths.")
            korean.mkdir()
            index.write_text(localized_shell(source, "en"), encoding="utf-8")
            (korean / "index.html").write_text(localized_shell(source, "ko"), encoding="utf-8")
            link_dock(english)
            count = finish(english, korean)
            install_outputs(staging, ((english, PUBLIC / "ntsb"), (korean, PUBLIC / "ko/ntsb")))
    print(f"OK  /ntsb/ and /ko/ntsb/ carry a static reading copy of {count} AIID cases")

    from render_pages import write_site_files

    write_site_files()
    for output in (PUBLIC / "ntsb", PUBLIC / "ko/ntsb"):
        for path in sorted(file for file in output.rglob("*") if file.is_file()):
            print(hashlib.sha256(path.read_bytes()).hexdigest(), path.relative_to(PUBLIC).as_posix())


if __name__ == "__main__":
    main()
