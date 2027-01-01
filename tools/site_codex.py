# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""The hacker codex on the home pages, and the shared charm data every page's dock reads.

TOOLS is the one place where the twelve tools are named and described. write_charm_data() turns it into
public/scripts/charm-data.js, and codex_section() renders the section with the first tool open, so the
page reads in full before any script runs."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

SITE = Path(__file__).resolve().parent.parent
PUB = SITE / "public"
MAX_WORN = 5


def _c(x: float, y: float, r: float) -> str:
    return f"M{x - r:g} {y:g}a{r:g} {r:g} 0 1 0 {2 * r:g} 0a{r:g} {r:g} 0 1 0 {-2 * r:g} 0"


# Line drawings on a 48 by 48 grid. They stand in for the models before the first frame and without a GPU.
ICONS = {
    "key": "M12 15h18a5 5 0 0 1 5 5v8a5 5 0 0 1-5 5H12a7 7 0 0 1-7-7v-4a7 7 0 0 1 7-7zM35 18h9v12h-9M38 21h4M38 24h4M38 27h4" + _c(12, 24, 2.5) + _c(25, 24, 4.5),
    "probe": "M31 17l-4-4 3-3 4 4zM30 10l8-6 2 2-6 8M27 13L16 24l4 4 11-11M16 24l-3 6 1 1 6-3M12 32c-6 4-6 10 0 11s10-3 8-7M24 26c5 3 4 8 9 9l6 1",
    "lock": "M14 10h26v14H14zM14 24v12h26V24M18 14v12M23 14v14M28 14v11M33 14v13M37 14v11M3 31h22l1-3M9 36v7h6",
    "signet": "M24 4c5 0 7 4 6 8-1 5-3 6-3 11h-6c0-5-2-6-3-11-1-4 1-8 6-8zM18 23h12M14 27h20v5H14zM6 38h36v6H6z" ,
    "eprom": "M7 14h34v20H7v-7a3 3 0 0 0 0-6zM11 14V9M17 14V9M23 14V9M29 14V9M35 14V9M11 34v5M17 34v5M23 34v5M29 34v5M35 34v5M21 21h6v6h-6z" + _c(24, 24, 6),
    "blocker": "M5 18l8-6h30v18l-8 6H5zM5 18h30v18M35 18l8-6M9 24h9v6H9zM21 24h6v5h-6zM30 26v2M26 15l4-7",
    "caliper": "M4 14h40v7H16v5l-3 14-3-14V21H4zM4 14V8l4 6M20 11h13v13H20l-1 12-3 4M24 14v3M28 14v3M32 14v3M37 14v3M41 14v3",
    "pouch": "M8 14h32v26a3 3 0 0 1-3 3H11a3 3 0 0 1-3-3zM8 14v8c0 5 8 8 16 8s16-3 16-8v-8M13 14C13 7 18 4 24 4s11 3 11 10" + _c(24, 30, 2),
    "rotor": _c(24, 24, 19) + _c(24, 24, 14) + _c(24, 24, 4) + "M24 5v5M24 38v5M5 24h5M38 24h5M10.6 10.6l3.5 3.5M33.9 33.9l3.5 3.5M10.6 37.4l3.5-3.5M33.9 14.1l3.5-3.5",
    "dice": "M24 5L6 22l4 7 14 14 14-14 4-7zM24 5l-9 22 9 16 9-16zM6 22l9 5M42 22l-9 5M10 29l5-2M38 29l-5-2M15 27l9 3 9-3",
    "canary": "M9 40h30v4H9zM11 40V20c0-8 6-13 13-13s13 5 13 13v20M17 40V10M24 40V7M31 40V10M11 22h26M11 32h26" + _c(24, 4.5, 2.5),
    "core": "M6 6h36v36H6zM11 11h26v26H11zM17 11v26M24 11v26M31 11v26M11 17h26M11 24h26M11 31h26" + _c(17, 17, 2.6) + _c(31, 17, 2.6) + _c(24, 24, 2.6) + _c(17, 31, 2.6) + _c(31, 31, 2.6),
}

# id: (name, what it is, what it has to do with Vericull, what the button does, the line under it once worked)
TOOLS = {
    "key": {
        "en": ("Security key", "A USB token that signs only when a hand touches it. The private key never leaves the device.",
               "Vericull receipts are signed with Ed25519 too. Anyone with the public key can check them.", "Touch it", "Touched. One press allows one signature."),
        "ko": ("보안 키", "손으로 눌러야 서명하는 USB 토큰입니다. 개인키는 장치 밖으로 나가지 않습니다.",
               "Vericull 영수증도 Ed25519로 서명합니다. 공개키만 있으면 누구나 대조할 수 있습니다.", "눌러 보기", "확인했습니다. 한 번 누르면 한 번만 서명합니다."),
    },
    "probe": {
        "en": ("Oscilloscope probe", "Hooks onto one point of a circuit and reads the voltage there.",
               "A security finding has to name its point as well. Vericull takes it as a byte span.", "Work the sleeve", "The sleeve slides back and bares the hook."),
        "ko": ("오실로스코프 프로브", "회로의 한 지점에 걸어 그 자리의 전압을 읽습니다.",
               "보안 보고서도 한 지점을 가리켜야 합니다. Vericull은 그 지점을 바이트 구간으로 받습니다.", "고리 꺼내기", "덮개가 물러나고 고리가 드러났습니다."),
    },
    "lock": {
        "en": ("Cutaway cylinder and pick", "A pin tumbler lock with one side removed. The plug turns only when all five pins stand at the right height.",
               "The gate works the same way. One failed claim is enough to stop a finding.", "Set the pins", "Five of five pins set. The plug turns."),
        "ko": ("실린더 단면과 픽", "앞면을 잘라 속을 드러낸 실린더입니다. 안쪽 금속봉 다섯 개의 높이가 모두 맞아야 돌아갑니다.",
               "게이트도 같은 방식입니다. 클레임이 하나라도 실패하면 통과하지 못합니다.", "높이 맞추기", "금속봉 5개가 모두 맞아 실린더가 돌아갑니다."),
    },
    "signet": {
        "en": ("Signet", "A stamp that leaves a mark in wax. While the mark is whole, nobody has opened the letter.",
               "An Ed25519 signature stops matching when a single bit changes. Press the stamp and try it.", "Press the seal", "Sealed. The signed record is open below."),
        "ko": ("서명 인장", "눌러서 봉인을 남기는 도장입니다. 봉인이 온전하면 그 뒤로 열린 적이 없다는 뜻입니다.",
               "Ed25519 서명은 1비트만 바뀌어도 맞지 않습니다. 인장을 눌러 직접 확인해 보세요.", "봉인 누르기", "봉인했습니다. 서명된 기록을 아래에 열었습니다."),
    },
    "eprom": {
        "en": ("UV EPROM", "A memory chip that ultraviolet light erases through its window. A label keeps the window dark.",
               "This page is made of bytes as well. Lift the label to read them.", "Lift the label", "The window is open. The bytes of this page are below."),
        "ko": ("자외선 EPROM", "창으로 자외선을 받으면 지워지는 메모리입니다. 그래서 평소에는 창을 가려 놓습니다.",
               "이 페이지도 바이트로 되어 있습니다. 덮개를 열면 읽을 수 있습니다.", "덮개 열기", "창이 열렸습니다. 이 페이지의 바이트를 아래에 표시했습니다."),
    },
    "blocker": {
        "en": ("Write blocker", "Sits between a seized drive and the examiner's computer. Reads pass and writes are refused.",
               "Vericull NTSB takes the SHA-256 of an original log before it is uploaded.", "Flip the switch", "Write path blocked. The drive can only be read."),
        "ko": ("쓰기 방지기", "압수한 디스크와 조사용 컴퓨터 사이에 두는 장치입니다. 읽기는 통과시키고 쓰기는 차단합니다.",
               "Vericull NTSB도 로그 원본을 올리기 전에 SHA-256을 먼저 계산합니다.", "스위치 전환", "쓰기를 차단했습니다. 디스크는 읽기만 됩니다."),
    },
    "caliper": {
        "en": ("Byte-span caliper", "Closes on an object and reads its size from the scale. One small mark here is one byte.",
               "Every claim has a first byte and a last byte. The jaws are set to the length of this tool's own name.", "Measure the next tool", "{name}: bytes 0 to {n}, {n} bytes of UTF-8."),
        "ko": ("바이트 구간 측정자", "물건을 사이에 물려 크기를 재는 금속 자입니다. 여기서는 작은 눈금 하나가 1바이트입니다.",
               "클레임마다 시작 바이트와 끝 바이트가 있습니다. 지금은 도구 이름의 크기를 재고 있습니다.", "다음 도구 재기", "{name}: 바이트 0부터 {n}까지, UTF-8 {n}바이트입니다."),
    },
    "pouch": {
        "en": ("Faraday pouch", "A lined pouch that stops radio signals, so a seized phone cannot be wiped from a distance.",
               "The offline verifier runs without a network, so its answer never depends on one.", "Open the flap", "Open. The phone can hear the network again."),
        "ko": ("패러데이 파우치", "전파를 차단하는 주머니입니다. 압수한 전화를 원격으로 지우지 못하게 합니다.",
               "오프라인 검증기도 네트워크 없이 실행됩니다. 외부 응답에 따라 결과가 달라지지 않습니다.", "덮개 열기", "열었습니다. 전화가 다시 전파를 받습니다."),
    },
    "rotor": {
        "en": ("Cipher rotor", "Twenty-six contacts wired to twenty-six others in a fixed, scrambled order. Each step changes every substitution.",
               "The same setting always gives the same letters. This one carries the wiring of Enigma rotor I.", "Step it once", "Position {p}. The letter A now leaves as {c}."),
        "ko": ("암호 로터", "접점 26개를 서로 다른 자리로 연결한 원판입니다. 한 단계 돌면 문자 대응이 모두 달라집니다.",
               "설정이 같으면 언제나 같은 문자가 나옵니다. 배선은 에니그마 로터 I과 같습니다.", "한 단계 돌리기", "위치 {p}. 지금은 A가 {c}로 나갑니다."),
    },
    "dice": {
        "en": ("Hex dice", "Sixteen faces, 0 to F. One roll is four bits.",
               "SHA-256 decides these rolls. The same seed gives the same rolls in the same order.", "Roll", "Roll {n} is {v}, or {b} in binary."),
        "ko": ("16진 주사위", "면이 16개이고 0부터 F까지 표시되어 있습니다. 한 번에 4비트가 나옵니다.",
               "여기서는 SHA-256이 눈을 정합니다. 시드가 같으면 같은 눈이 같은 순서로 나옵니다.", "주사위 돌리기", "{n}회차 눈은 {v}, 2진수로 {b}입니다."),
    },
    "canary": {
        "en": ("Canary cage", "Mine crews carried a canary because it reacted to bad air before they did.",
               "The canary wall further down asks for at least four runs and a Wilson lower bound of 0.50.", "Tap the cage", "Still singing."),
        "ko": ("카나리 새장", "지하 작업장에서 해로운 공기를 먼저 알려 주는 카나리를 두는 새장입니다.",
               "아래 Wilson 게이트는 시행 4회 이상과 하한 0.50을 요구합니다.", "새장 건드리기", "카나리는 이상이 없습니다."),
    },
    "core": {
        "en": ("Core memory", "Each ferrite ring holds one bit. Reading a ring clears it, so the machine writes the bit back at once.",
               "The 64 rings hold the first eight bytes of your charm fingerprint.", "Write eight bytes", "Wrote {h}."),
        "ko": ("자기 코어 메모리", "고리 하나가 1비트를 기억합니다. 읽으면 지워지므로 바로 다시 기록해야 합니다.",
               "고리 64개에 부적 지문의 앞 8바이트를 담습니다.", "8바이트 쓰기", "{h}를 썼습니다."),
    },
}

UI = {
    "loading": ("Loading the 3D view", "3D 화면을 불러오는 중"),
    "still": ("This browser has neither WebGPU nor WebGL2, so drawings stand in for the models.", "이 브라우저는 WebGPU와 WebGL2를 지원하지 않아 도면으로 표시합니다."),
    "view": ("3D view. Drag to turn it, click to work it. Arrow keys turn, plus and minus zoom.", "3D 화면입니다. 끌면 돌아가고 누르면 작동합니다. 방향키로 돌리고 +와 - 키로 확대하고 축소합니다."),
    "hint": ("Drag to turn. Click to work it.", "끌어서 돌리고 눌러서 작동하세요."),
    "zoomIn": ("Zoom in", "확대"), "zoomOut": ("Zoom out", "축소"), "reset": ("Reset the view", "처음 위치로"),
    "wear": ("Wear as a charm", "부적으로 달기"), "unwear": ("Take the charm off", "부적 해제"), "full": ("Five charms are on. Take one off first.", "부적 다섯 개를 모두 달았습니다. 하나를 먼저 해제하세요."),
    "loadScans": ("Load real textures ({mb} MB)", "실물 질감 불러오기 ({mb} MB)"), "loadingScans": ("Loading real textures, {n} of {t}", "실물 질감 불러오는 중, {n}/{t}"),
    "scansOn": ("Surfaces: CC0 photo scans", "표면: CC0 실사 질감"), "scansOff": ("Surfaces: plain colours", "표면: 단색"), "scansBlocked": ("Real textures are switched off for this site.", "이 사이트에서는 실물 질감을 꺼 두었습니다."),
    "scansFail": ("The textures did not load. Check the connection and try again.", "질감을 불러오지 못했습니다. 연결을 확인하고 다시 시도하세요."), "retry": ("Try again ({mb} MB)", "다시 시도 ({mb} MB)"),
    "sources": ("Sources and licences", "출처와 라이선스"),
    "worn": ("Charms you wear", "달고 있는 부적"), "wornNone": ("None yet. Pick a tool and wear it, and it follows you to every page.", "아직 없습니다. 도구를 선택해 달면 모든 페이지에 따라다닙니다."),
    "finger": ("Charm fingerprint", "부적 지문"), "fingerNote": ("SHA-256 of the names in order. Run this in a terminal and compare:", "이름을 순서대로 이은 값의 SHA-256입니다. 터미널에서 실행해 비교해 보세요."),
    "earlier": ("Move {name} earlier", "{name} 앞으로 옮기기"), "off": ("Take {name} off", "{name} 해제"),
    "found": ("Hidden checks found: {n} of 5", "찾은 숨은 검사: {n}/5"), "close": ("Close", "닫기"), "run": ("Run it here", "여기서 실행"),
    "bitTitle": ("Change one bit of a signed record", "서명된 기록에서 1비트 바꾸기"),
    "bitNote": ("This is the signed text of CASE-01 and the release signature on it. Your browser does the checking.", "CASE-01의 서명 대상 원문과 릴리스 서명입니다. 검증은 이 브라우저가 직접 합니다."),
    "bitLabel": ("Bit to flip, 0 to {max}", "변경할 비트, 0부터 {max}까지"), "flip": ("Flip the bit", "비트 바꾸기"), "restore": ("Restore", "원본 복원"),
    "bitSame": ("untouched", "원본 그대로"), "bitByte": ("byte {i}: {a} became {b}", "바이트 {i}: {a}에서 {b}로"), "bitDiff": ("{n} of 256 digest bits changed", "다이제스트 256비트 중 {n}비트가 달라졌습니다"),
    "sigOk": ("VALID", "VALID · 유효"), "sigBad": ("INVALID", "INVALID · 무효"), "sigNone": ("This browser does not support Ed25519. SHA-256 still shows the change.", "이 브라우저는 Ed25519를 지원하지 않습니다. 변경 여부는 SHA-256으로 확인할 수 있습니다."),
    "rowText": ("Signed text", "서명 대상"), "rowChange": ("Change", "변경"),
    "pageTitle": ("Read this page as bytes", "이 페이지를 바이트로 읽기"), "pageNote": ("Your browser fetched this page twice and compared the two copies.", "브라우저가 이 페이지를 두 번 받아 서로 대조했습니다."),
    "pageSame": ("{n} bytes, both copies identical", "{n}바이트, 두 사본 일치"), "pageDiff": ("The copies differ at byte {i}", "바이트 {i}부터 두 사본이 다릅니다"), "pageOffset": ("Start at byte, 0 to {max}", "시작 바이트, 0부터 {max}까지"),
    "orderTitle": ("Same charms, new order, new fingerprint", "같은 부적, 다른 순서, 다른 지문"), "orderNote": ("You swapped two charms. The names are the same and the hash is not.", "부적 두 개의 순서를 바꾸었습니다. 이름은 같지만 해시는 다릅니다."),
    "before": ("Before", "이전"), "after": ("After", "이후"),
    "diceTitle": ("Rolls you can repeat", "다시 나오는 눈"), "diceNote": ("Roll n is the first hex digit of SHA-256(seed:n). The seed is your charm fingerprint.", "n번째 눈은 SHA-256(시드:n)의 맨 앞 16진 자리입니다. 시드는 부적 지문입니다."),
    "diceRolls": ("Rolled", "나온 눈"), "diceReplay": ("Replayed", "다시 계산"), "diceSame": ("{n} of {n} match", "{n}개 모두 일치"),
    "ritualTitle": ("Three rounds, one answer", "세 번 계산해도 같은 답"), "ritualNote": ("The five reference cases, judged again from their source text three times over. Each run checks the seal, the SHA-256 and the signature.", "참조 사건 5건을 원문에서 세 번 다시 판정합니다. 실행할 때마다 봉인, SHA-256, 서명을 모두 확인합니다."),
    "ritualRow": ("Round {r}", "{r}회차"), "ritualOk": ("{k} of 5 verified in {ms} ms, digest {d}", "5건 중 {k}건 확인, {ms} ms, 다이제스트 {d}"), "ritualSame": ("All three digests are equal.", "세 다이제스트가 모두 같습니다."), "ritualDiff": ("The rounds disagree or a check failed.", "결과가 서로 다르거나 실패한 검사가 있습니다."),
    "failed": ("Could not finish: {reason}", "완료하지 못했습니다: {reason}"),
    "dock": ("Charms", "부적"), "dockOpen": ("Show charms ({n})", "부적 보기 ({n})"), "dockClose": ("Hide charms", "부적 숨기기"), "dockGo": ("{name}. Open it in the codex.", "{name}. 도감에서 열기"),
}

CLUES = (
    ("bit", "Press the seal.", "봉인을 눌러 보세요."),
    ("page", "Lift the label from the memory chip.", "메모리의 덮개를 열어 보세요."),
    ("order", "Wear two charms, then swap them.", "부적 두 개를 달고 순서를 바꾸어 보세요."),
    ("dice", "Roll the hex dice three times.", "16진 주사위를 세 번 돌려 보세요."),
    ("ritual", "Type verify on the keyboard.", "키보드로 verify를 입력해 보세요."),
)


def scan_megabytes() -> str:
    size = re.search(r"PBR_BYTES = (\d+)", (PUB / "scripts/charm-assets.js").read_text(encoding="utf-8"))
    if not size:
        raise ValueError("charm-assets.js does not state PBR_BYTES. Run node tools/build_pbr.mjs.")
    return f"{int(size[1]) / 1024 / 1024:.1f}"


def ui(key: str, lang: str) -> str:
    return UI[key][1 if lang == "ko" else 0].replace("{mb}", scan_megabytes())


def icon(tool: str, cls: str = "codex-icon") -> str:
    return f'<svg class="{cls}" viewBox="0 0 48 48" aria-hidden="true" focusable="false"><path d="{ICONS[tool]}"/></svg>'


def write_charm_data() -> None:
    """Names, drawings and dock labels, shared by the codex and by the dock on every page."""
    data = {
        "ORDER": list(TOOLS),
        "NAMES": {lang: {k: v[lang][0] for k, v in TOOLS.items()} for lang in ("en", "ko")},
        "ICONS": ICONS,
        "DOCK": {lang: {k: ui(k, lang) for k in ("dock", "dockOpen", "dockClose", "dockGo")} for lang in ("en", "ko")},
        "MAX_WORN": MAX_WORN,
    }
    body = "".join(f"export const {k} = {json.dumps(v, ensure_ascii=False, separators=(',', ':'))};\n" for k, v in data.items())
    (PUB / "scripts/charm-data.js").write_text("// Written by tools/render_pages.py from tools/site_codex.py. Do not edit.\n" + body, encoding="utf-8")


def codex_section(lang: str) -> str:
    def t(key: str) -> str:
        return html.escape(ui(key, lang))

    ko = lang == "ko"
    first = "key"
    name, what, tie, act, _ = TOOLS[first][lang]
    cells = "\n".join(
        f'          <li><button type="button" class="codex-cell" data-tool="{k}" aria-pressed="{"true" if k == first else "false"}">'
        f'<span class="codex-thumb">{icon(k)}</span><span class="codex-cell-name">{html.escape(v[lang][0])}</span></button></li>'
        for k, v in TOOLS.items()
    )
    clues = "\n".join(
        f'            <li data-clue="{key}">{html.escape(kr if ko else en)}'
        + (f' <button type="button" class="codex-link codex-touch" id="codex-ritual-run">{t("run")}</button>' if key == "ritual" else "") + "</li>"
        for key, en, kr in CLUES
    )
    title = "주장을 확인하는 도구 12점" if ko else "Twelve tools for checking a claim"
    lead = (
        "하나하나 돌려 보고 직접 작동해 보세요. 마음에 드는 도구는 다섯 개까지 부적으로 달 수 있습니다. 달아 둔 부적은 모든 페이지에 따라다닙니다."
        if ko else
        "Turn each one over and work it. Wear up to five as charms, and they follow you to every page of this site."
    )
    data = json.dumps({"tools": {k: dict(zip(("name", "what", "tie", "act", "out"), v[lang])) for k, v in TOOLS.items()}, "ui": {k: ui(k, lang) for k in UI if not k.startswith("dock")}},
                      ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    return f"""    <section class="codex" id="codex" aria-labelledby="codex-title">
      <div class="wrap">
        <h2 class="heading-lg" id="codex-title">{title}</h2>
        <p class="serif-prose">{lead}</p>

        <div class="codex-bench">
          <div class="codex-stage" id="codex-stage" data-state="loading">
            <div class="codex-still" id="codex-still">{icon(first)}</div>
            <canvas class="codex-canvas" id="codex-canvas" tabindex="0" role="application" aria-label="{t("view")}"></canvas>
            <p class="codex-load" id="codex-load"><span id="codex-load-text">{t("loading")}</span><span class="codex-bar" aria-hidden="true"><span></span></span></p>
            <p class="codex-hint" id="codex-hint">{t("hint")}</p>
            <div class="codex-zoom" id="codex-zoom">
              <button type="button" id="codex-out" aria-label="{t("zoomOut")}"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8h10"/></svg></button>
              <button type="button" id="codex-in" aria-label="{t("zoomIn")}"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8h10M8 3v10"/></svg></button>
              <button type="button" id="codex-reset" aria-label="{t("reset")}"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 6A5 5 0 1 1 3 9M3 3v3.4h3.4"/></svg></button>
            </div>
          </div>

          <div class="codex-plate">
            <h3 class="heading" id="codex-name">{html.escape(name)}</h3>
            <p id="codex-what">{html.escape(what)}</p>
            <p class="codex-tie" id="codex-tie">{html.escape(tie)}</p>
            <div class="codex-actions">
              <button type="button" class="btn btn-primary btn-compact" id="codex-act">{html.escape(act)}</button>
              <button type="button" class="btn btn-secondary btn-compact" id="codex-wear" aria-pressed="false">{t("wear")}</button>
            </div>
            <p class="codex-said" id="codex-said" role="status"></p>
            <div class="codex-scans">
              <div class="codex-swatches" id="codex-swatches" aria-hidden="true"><canvas width="96" height="96" data-slot="steel"></canvas><canvas width="96" height="96" data-slot="brass"></canvas><canvas width="96" height="96" data-slot="enamel"></canvas><canvas width="96" height="96" data-slot="leather"></canvas></div>
              <p><span id="codex-scan-text" role="status">{t("scansOff")}</span> <a href="/pbr/manifest.json">{t("sources")}</a></p>
              <button type="button" class="btn btn-secondary btn-compact" id="codex-scan-btn" hidden>{t("loadScans")}</button>
            </div>
          </div>

          <ul class="codex-drawer" id="codex-drawer">
{cells}
          </ul>
        </div>

        <div class="codex-belt">
          <div class="codex-worn">
            <h3 class="codex-label" id="codex-worn-title">{t("worn")}</h3>
            <ul id="codex-worn" aria-labelledby="codex-worn-title"></ul>
            <p id="codex-worn-none">{t("wornNone")}</p>
          </div>
          <div class="codex-finger" id="codex-finger" hidden>
            <h3 class="codex-label">{t("finger")}</h3>
            <p class="mono codex-hash" id="codex-hash"></p>
            <p>{t("fingerNote")}</p>
            <code class="codex-cmd" id="codex-cmd"></code>
          </div>
          <details class="codex-clues" id="codex-clues">
            <summary id="codex-found" aria-live="polite">{html.escape(ui("found", lang).format(n=0))}</summary>
            <ul>
{clues}
            </ul>
          </details>
        </div>

        <div class="codex-proof" id="codex-proof" role="region" aria-labelledby="codex-proof-title" tabindex="-1" hidden>
          <div class="codex-proof-head"><h3 class="heading-sm" id="codex-proof-title"></h3><button type="button" class="btn btn-secondary btn-compact" id="codex-proof-close">{t("close")}</button></div>
          <p id="codex-proof-note"></p>
          <div class="codex-proof-form" id="codex-proof-form"></div>
          <dl class="codex-rows" id="codex-rows" aria-live="polite"></dl>
        </div>
      </div>
      <script type="application/json" id="codex-data">{data}</script>
    </section>
"""


def missing_hangul() -> str:
    subset = set((SITE / "tools/fonts/subset-chars.txt").read_text(encoding="utf-8"))
    text = codex_section("ko") + "".join(v[1] for v in UI.values())
    return "".join(sorted({ch for ch in text if "\uac00" <= ch <= "\ud7a3"} - subset))


if __name__ == "__main__":
    print("missing:", missing_hangul() or "none")
