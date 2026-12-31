#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
render_pages.py — Deterministic Bilingual (EN + KO) Static HTML Builder for Vericull v5.0
(the signed reference bundle it prints is the v4.0.0 frozen baseline).

Reads exact SHA-256 digests, byte sizes, VCVD 64-bit seals, and CV metrics from:
  - public/releases/manifest.json
  - public/data/forensic-dossiers.json
and renders all 12 bilingual pages (/, /suite/, /docs/, /integrations/, /downloads/, /pilot/ + /ko/*)
plus public/404.html with 100% EN/KO element-ID parity and strict Refero warm-paper design compliance.
"""

from __future__ import annotations

import functools
import hashlib
import html
import json
import math
import re
import struct
from pathlib import Path
import sys
import zlib

SITE = Path(__file__).resolve().parent.parent
PUB = SITE / "public"
ORIGIN = "https://vericull.risconlabs.com"
# The /domainre/ pages and their nav link exist only while the engine bundle is installed
# (tools/install_domain_engine.py), so the site never links to a reader that cannot run.
DOMAIN_ENGINE = PUB / "domainre" / "engine" / "manifest.json"
# The bar that stays at the top while the page scrolls, drawn as a glass pill. Set this to False and
# rebuild the pages to get the plain bar back: every rule of the pill is scoped to .site-nav--glass.
NAV_GLASS = False

sys.path.insert(0, str(SITE))
from vericull.core import build_bundle_message, build_canonical_record_string
import site_extra
import site_about
import site_codex
import ko_typography

SUITE_SERVICE_LABELS = {
    "audit": {"en": "Mechanized Audit Gate", "ko": "기계식 감사 게이트"},
    "arena": {"en": "1-Person ASI Red-Team Arena", "ko": "1인 ASI 레드팀 아레나"},
    "rtl-prove": {"en": "Dry-Lab RTL Checks", "ko": "Dry-Lab RTL 검사"},
    "route-budget": {"en": "Cost-Aware Triage Router", "ko": "비용 인지형 트리아지 라우터"},
    "memory-promote": {"en": "Post-Mortem Memory Promoter", "ko": "사후강평 기억 승격기"},
}
site_about.SERVICE_LABELS = SUITE_SERVICE_LABELS

# One description per service where pages describe the same thing (home card, /suite/, /about/).
# The Arena line follows vericull/suite.py run_redteam_arena: guard-marker checks plus wilson_ci95.
SUITE_SERVICE_SUMMARIES = {
    "arena": {
        "en": "Checks required guard markers in submitted approval traces and reports a Wilson 95% interval across the supplied trials.",
        "ko": "제출된 승인 로그의 필수 가드 표지를 검사하고, 제공된 시행 결과의 Wilson 95% 신뢰구간을 표시합니다.",
    },
}
site_about.SERVICE_SUMMARIES = SUITE_SERVICE_SUMMARIES


# Names for the copy buttons and scrollable code blocks, so that every "Copy" button says what it copies.
COPY_TARGETS = {
    "code-vcnd": ("claim schema JSON", "클레임 스키마 JSON"),
    "code-vcvd": ("canonical receipt payload", "정규 영수증 직렬화"),
    "code-abi": ("C11 ABI header excerpt", "C11 ABI 헤더 발췌"),
    "code-gh": ("GitHub Actions workflow commands", "GitHub Actions 워크플로 명령"),
    "code-gl": ("offline signing script", "오프라인 서명 스크립트"),
    "code-rtl": ("RTL gate script", "RTL 게이트 스크립트"),
    "code-qemu": ("sanitizer log script", "새니타이저 로그 스크립트"),
    "code-verify-sdk": ("SDK verification commands", "SDK 검증 명령"),
}


def target_name(target: str, lang: str) -> str:
    en, ko = COPY_TARGETS[target]
    return html.escape(ko if lang == "ko" else en)


def copy_button(target: str, lang: str) -> str:
    name = target_name(target, lang)
    if lang == "ko":
        return (
            f'<button class="copy-btn" type="button" data-copy-target="{target}" data-copied-label="복사됨" '
            f'data-copied-announce="{name} 복사됨" aria-label="{name} 복사">복사</button>'
        )
    return (
        f'<button class="copy-btn" type="button" data-copy-target="{target}" data-copied-label="Copied" '
        f'data-copied-announce="Copied {name}" aria-label="Copy {name}">Copy</button>'
    )


def code_region(target: str, lang: str) -> str:
    """Attributes that name a long code block so that a scrolling pre can be found and read."""
    return f'id="{target}" role="region" aria-label="{target_name(target, lang)}"'


def copy_status(lang: str) -> str:
    failed = (
        "자동으로 복사하지 못했습니다. 텍스트를 선택했으니 직접 복사하세요."
        if lang == "ko"
        else "Could not copy automatically. The text is selected; copy it manually."
    )
    return f'<p class="visually-hidden" id="copy-status" role="status" data-copy-failed="{failed}"></p>'


def macos_dots(lang: str) -> str:
    """Interactive macOS traffic-light buttons (Close, Minimize, Zoom) wired by /scripts/macos-window.js."""
    is_ko = lang == "ko"
    group_lbl = "창 제어" if is_ko else "Window controls"
    close_lbl = "창 닫기" if is_ko else "Close window"
    reopen_lbl = "창 다시 열기" if is_ko else "Reopen window"
    min_lbl = "창 접기" if is_ko else "Minimize window"
    exp_lbl = "창 열기" if is_ko else "Expand window"
    zoom_lbl = "창 확대" if is_ko else "Zoom window"
    unzoom_lbl = "원래 크기로" if is_ko else "Restore window size"
    return (
        f'<div class="macos-dots" role="group" aria-label="{group_lbl}" data-reopen-label="{reopen_lbl}">'
        f'<button type="button" class="macos-dot macos-dot--close" data-macos-action="close" aria-label="{close_lbl}">'
        '<span class="macos-dot-disc" aria-hidden="true">'
        '<svg class="macos-dot-glyph" viewBox="0 0 12 12" width="12" height="12" aria-hidden="true">'
        '<path d="M3.6 3.6l4.8 4.8M8.4 3.6L3.6 8.4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>'
        "</svg></span></button>"
        f'<button type="button" class="macos-dot macos-dot--minimize" data-macos-action="minimize" aria-expanded="true" '
        f'aria-label="{min_lbl}" data-label-minimize="{min_lbl}" data-label-expand="{exp_lbl}">'
        '<span class="macos-dot-disc" aria-hidden="true">'
        '<svg class="macos-dot-glyph" viewBox="0 0 12 12" width="12" height="12" aria-hidden="true">'
        '<path d="M3.1 6h5.8" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'
        "</svg></span></button>"
        f'<button type="button" class="macos-dot macos-dot--zoom" data-macos-action="zoom" aria-pressed="false" '
        f'aria-label="{zoom_lbl}" data-label-zoom="{zoom_lbl}" data-label-unzoom="{unzoom_lbl}">'
        '<span class="macos-dot-disc" aria-hidden="true">'
        '<svg class="macos-dot-glyph macos-dot-glyph--enter" viewBox="0 0 12 12" width="12" height="12" aria-hidden="true">'
        '<path d="M3.2 7.1V3.2h3.9zM8.8 4.9v3.9H4.9z" fill="currentColor"/></svg>'
        '<svg class="macos-dot-glyph macos-dot-glyph--exit" viewBox="0 0 12 12" width="12" height="12" aria-hidden="true">'
        '<path d="M2.6 5.4h2.8V2.6zM9.4 6.6H6.6v2.8z" fill="currentColor"/></svg>'
        "</span></button></div>"
    )


def hangul(text: str, lang: str) -> str:
    """Korean text inside an English page uses the reader's system font instead of the webfont."""
    return text if lang == "ko" else f'<span class="sys-hangul" lang="ko">{text}</span>'


# ---------------------------------------------------------------------------------------------
# Crawler-facing files and structured data: JSON-LD in <head>, favicon.ico, sitemap.xml, robots.txt,
# security.txt (RFC 9116) and llms.txt. Everything here is derived from files already on disk, so
# two builds of the same tree write the same bytes.
# ---------------------------------------------------------------------------------------------

FAVICON_ICO_LINK = '<link rel="icon" href="/favicon.ico" sizes="32x32">'
# security.txt is served with the same bytes at both addresses, so both are listed as Canonical
# (RFC 9116 section 2.5.2).
PUBLISHER = {"@type": "Organization", "name": "RISCON Labs", "url": "https://risconlabs.com/"}
SECURITY_TXT = (
    "Contact: mailto:security@risconlabs.com\n"
    "Contact: mailto:hello@risconlabs.com\n"
    "Expires: 2027-11-25T00:00:00Z\n"
    "Preferred-Languages: en, ko\n"
    f"Canonical: {ORIGIN}/.well-known/security.txt\n"
    f"Canonical: {ORIGIN}/security.txt\n"
    f"Policy: {ORIGIN}/security/disclosure/\n"
)
ROBOTS_TXT = f"User-agent: *\nAllow: /\nSitemap: {ORIGIN}/sitemap.xml\n"
_DASHES = "\u2014\u2013"


def plain_text(text: str, joiner: str = ", ") -> str:
    """Text for structured data and plain-text files. Page titles and descriptions may carry a long dash;
    these outputs do not: a dash between digits becomes a hyphen, any other one becomes the joiner."""
    text = re.sub(rf"(?<=\d)\s*[{_DASHES}]\s*(?=\d)", "-", text)
    return re.sub(rf"\s*[{_DASHES}]\s*", joiner, text).strip()


def json_ld_script(data: dict) -> str:
    """A JSON-LD data block. The type is not a script type a browser executes, so script-src does not
    apply to it; '<', '>' and '&' are written as JSON escapes so the block cannot close its own element."""
    body = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    body = body.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    return f'<script type="application/ld+json">{body}</script>'


SDK_ARCHIVE = "vericull-oss-sdk-v5.tar.gz"


@functools.lru_cache(maxsize=1)
def v5_manifest() -> dict:
    return json.loads((PUB / "audit/v5-assurance-manifest.json").read_text(encoding="utf-8"))


def release_version() -> str:
    return v5_manifest()["version"]


def release_line() -> str:
    """Major.minor of the signed v5 manifest version ("5.0.0" -> "5.0"), the label the pages use."""
    major, minor = release_version().split(".")[:2]
    return f"{major}.{minor}"


@functools.lru_cache(maxsize=1)
def core_version() -> str:
    """VERICULL_VERSION of the v4-compatible browser core, which /api/v1/health reports as `version`."""
    m = re.search(r'^export const VERICULL_VERSION = "([0-9.]+)";$', (PUB / "scripts/verifier-core.js").read_text(encoding="utf-8"), re.M)
    if not m:
        raise ValueError("VERICULL_VERSION not found in public/scripts/verifier-core.js")
    return m.group(1)


@functools.lru_cache(maxsize=1)
def worker_release_version() -> str:
    """VERICULL_RELEASE_VERSION of src/worker.js, which /api/v1/health reports as `release_version`."""
    m = re.search(r'^const VERICULL_RELEASE_VERSION = "([0-9.]+)";$', (SITE / "src/worker.js").read_text(encoding="utf-8"), re.M)
    if not m:
        raise ValueError("VERICULL_RELEASE_VERSION not found in src/worker.js")
    return m.group(1)


@functools.lru_cache(maxsize=1)
def abi_facts() -> dict:
    """The three ABI numbers, read from the two published headers. The header served at
    /releases/vericull_core.h must be byte-identical to include/vericull_core.h."""
    core_h = (SITE / "include/vericull_core.h").read_text(encoding="utf-8")
    if (PUB / "releases/vericull_core.h").read_text(encoding="utf-8") != core_h:
        raise ValueError("public/releases/vericull_core.h differs from include/vericull_core.h")
    v5_h = (SITE / "include/vericull_core_v5.h").read_text(encoding="utf-8")

    def macro(text: str, name: str) -> str:
        m = re.search(rf"^#define {name}\s+([0-9]+)u\b", text, re.M)
        if not m:
            raise ValueError(f"{name} not found")
        return m.group(1)

    facts = {"abi": macro(core_h, "VERICULL_ABI_VERSION"), "abi402": macro(core_h, "VERICULL_ABI_VERSION_402"),
             "abi500": macro(v5_h, "VERICULL_ABI_VERSION_500")}
    if str(v5_manifest()["abi_version"]) != facts["abi500"]:
        raise ValueError("v5 assurance manifest abi_version differs from include/vericull_core_v5.h")
    return facts


VCSF_BLOCK_NAMES = {
    "A": ("source and lexical geometry", "소스·렉서 구조"),
    "B": ("claim anchoring and guard dominance", "클레임 고정·가드 지배"),
    "C": ("sanitizer, fault and witness signals", "새니타이저·결함·증인 신호"),
    "D": ("trial reproducibility, scanner calibration and cross-proofs", "시행 재현성·스캐너 보정·교차 증명"),
}


@functools.lru_cache(maxsize=1)
def vcsf_block_ranges() -> list:
    """The four VCSF-36 blocks as written in vericull/core.py (`# Block A (0..8): ...`)."""
    text = (SITE / "vericull/core.py").read_text(encoding="utf-8")
    body = text[text.index("FEATURE_NAMES_36 = ["):]
    body = body[: body.index("]")]
    blocks = [(m.group(1), int(m.group(2)), int(m.group(3))) for m in re.finditer(r"# Block ([A-D]) \((\d+)\.\.(\d+)\):", body)]
    if [b[0] for b in blocks] != list(VCSF_BLOCK_NAMES) or [(b[1], b[2]) for b in blocks] != [(0, 8), (9, 17), (18, 26), (27, 35)]:
        raise ValueError(f"VCSF-36 block comments changed: {blocks}")
    return blocks


def vcsf_blocks(lang: str) -> str:
    i = 1 if lang == "ko" else 0
    sep = ", "
    return sep.join(f"{k} ({lo}–{hi}) {VCSF_BLOCK_NAMES[k][i]}" if lang != "ko" else f"{k}({lo}–{hi}) {VCSF_BLOCK_NAMES[k][i]}" for k, lo, hi in vcsf_block_ranges())


def bundle_digest_note(lang: str, manifest: dict, dossiers_doc: dict) -> str:
    """Explains why the bundle digest differs from the SHA-256 of forensic-dossiers.json. The digest is
    recomputed here from the records with the same function the verifiers use and must match the manifest."""
    signing = dossiers_doc["signing"]
    rec_hashes = [hashlib.sha256(build_canonical_record_string(rec).encode("utf-8")).hexdigest() for rec in dossiers_doc["dossiers"]]
    message = build_bundle_message(rec_hashes, signing["bundle_manifest"], signing.get("model_trees_sha256", ""), signing.get("pattern_catalog_sha256", ""))
    digest = hashlib.sha256(message).hexdigest()
    if digest != manifest["canonical_bundle_sha256"] or digest != dossiers_doc["bundle_sha256"]:
        raise ValueError("recomputed bundle digest differs from manifest canonical_bundle_sha256")
    file_sha = hashlib.sha256((PUB / "data/forensic-dossiers.json").read_bytes()).hexdigest()
    if file_sha != manifest["artifacts"]["forensic-dossiers.json"]["sha256"]:
        raise ValueError("forensic-dossiers.json bytes differ from the release manifest")
    head = message.split(b"\n", 1)[0].decode("ascii")
    n = len(rec_hashes)
    if lang == "ko":
        return (f"번들 다이제스트(<code>{digest[:16]}…</code>)는 파일이 아니라 서명 대상 번들 메시지의 SHA-256입니다. "
                f"<code>{head}</code> 줄, 모델 트리·패턴 카탈로그 다이제스트, 정규화한 사건 기록 {n}건 각각의 SHA-256을 차례로 한 줄에 하나 이어 붙인 값이며 "
                f"<code>--bundle-hash</code>가 고정하는 값입니다. forensic-dossiers.json 파일 자체의 SHA-256은 <code>{file_sha}</code>입니다. "
                "파일 SHA-256은 공백 하나만 바뀌어도 달라지지만 번들 다이제스트는 기록·모델·카탈로그가 같으면 그대로입니다.")
    return (f"The bundle digest (<code>{digest[:16]}…</code>) is the SHA-256 of the signed bundle message, not of the file: "
            f"the line <code>{head}</code>, the model-tree and pattern-catalog digests, then the SHA-256 of each of the {n} canonical dossier records, one per line. "
            f"It is the value <code>--bundle-hash</code> pins. The SHA-256 of the forensic-dossiers.json file itself is <code>{file_sha}</code>. "
            "The file SHA-256 changes with any byte of the file, including whitespace; the bundle digest changes only when the records, the model or the catalog do.")


@functools.lru_cache(maxsize=1)
def sdk_archive_url() -> str:
    path = f"releases/{SDK_ARCHIVE}"
    entry = v5_manifest()["artifacts"][f"public/{path}"]
    archive = (PUB / path).read_bytes()
    if len(archive) != entry["bytes"] or hashlib.sha256(archive).hexdigest() != entry["sha256"]:
        raise ValueError(f"SDK bytes differ from the v5 assurance manifest: {path}")
    return f"{ORIGIN}/{path}"


def page_json_ld(lang: str, title: str, desc: str, en_path: str, ko_path: str) -> dict:
    """Schema.org data for one page: WebSite and SoftwareApplication on the two home pages, WebPage elsewhere."""
    url = ORIGIN + (ko_path if lang == "ko" else en_path)
    site = {"@type": "WebSite", "@id": f"{ORIGIN}/#website", "url": f"{ORIGIN}/", "name": "Vericull"}
    name, description = plain_text(title, " | "), plain_text(desc)
    if en_path != "/":
        return {"@context": "https://schema.org", "@type": "WebPage", "@id": url, "url": url, "name": name,
                "description": description, "inLanguage": lang, "isPartOf": site}
    software = {
        "@type": "SoftwareApplication", "@id": f"{ORIGIN}/#software", "name": "Vericull", "url": url,
        "description": description, "inLanguage": lang, "applicationCategory": "SecurityApplication",
        "operatingSystem": "Linux, macOS, Windows",
        "softwareRequirements": "Python 3.9 or later for the CLI, or a current web browser for the workbench",
        "softwareVersion": release_version(), "license": f"{ORIGIN}/LICENSE.txt",
        "downloadUrl": sdk_archive_url(), "isAccessibleForFree": True,
        "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"}, "publisher": PUBLISHER,
    }
    website = {**site, "description": description, "inLanguage": ["en", "ko"], "publisher": PUBLISHER}
    return {"@context": "https://schema.org", "@graph": [website, software]}


def _rounded_rect(px: float, py: float, x: float, y: float, w: float, h: float, r: float) -> bool:
    if not (x <= px <= x + w and y <= py <= y + h):
        return False
    dx = max(x + r - px, 0.0, px - (x + w - r))
    dy = max(y + r - py, 0.0, py - (y + h - r))
    return dx * dx + dy * dy <= r * r


def _stroke(px: float, py: float, points: tuple, half: float) -> bool:
    """Inside a polyline stroked like the SVG default: square caps at both ends, miter joins between."""
    spans = []
    for (ax, ay), (bx, by) in zip(points, points[1:]):
        dx, dy = bx - ax, by - ay
        length = math.sqrt(dx * dx + dy * dy)
        along = ((px - ax) * dx + (py - ay) * dy) / length
        across = abs((px - ax) * dy - (py - ay) * dx) / length
        spans.append((along, across, length))
    last = len(spans) - 1
    for index, (along, across, length) in enumerate(spans):
        start = -half if index == 0 else 0.0
        end = length + half if index == last else length
        if across <= half and start <= along <= end:
            return True
    for (along_a, across_a, length_a), (along_b, across_b, _) in zip(spans, spans[1:]):
        if across_a <= half and across_b <= half and along_a >= length_a and along_b <= 0.0:
            return True
    return False


def _png(width: int, height: int, rgba: bytes) -> bytes:
    """An 8-bit RGBA PNG. The image data is one stored deflate block written out by hand, so the bytes
    do not depend on the compression library or its version; zlib supplies only the two checksums."""
    rows = b"".join(b"\x00" + rgba[y * width * 4:(y + 1) * width * 4] for y in range(height))
    if len(rows) > 0xFFFF:
        raise ValueError("image too large for a single stored deflate block")
    stream = (b"\x78\x01\x01" + struct.pack("<HH", len(rows), len(rows) ^ 0xFFFF) + rows
              + struct.pack(">I", zlib.adler32(rows)))
    if zlib.decompress(stream) != rows:
        raise ValueError("stored deflate stream does not round-trip")

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", stream) + chunk(b"IEND", b""))


def favicon_ico_bytes() -> bytes:
    """public/favicon.svg drawn at 32x32 (8x8 samples per pixel) and wrapped as a one-image ICO that embeds
    the PNG. The shapes and colours below are the ones in the SVG: the ink tile with 4px corners, the paper
    V stroked 2px wide, and the ember square."""
    size, grid = 32, 8
    ink, paper, ember = (0x26, 0x25, 0x1E), (0xF7, 0xF7, 0xF4), (0xF5, 0x4E, 0x00)
    mark = ((8.5, 9.5), (15.2, 22.5), (16.8, 22.5), (23.5, 9.5))
    pixels = bytearray()
    for y in range(size):
        for x in range(size):
            covered, total = 0, [0, 0, 0]
            for sy in range(grid):
                for sx in range(grid):
                    px, py = x + (sx + 0.5) / grid, y + (sy + 0.5) / grid
                    if _rounded_rect(px, py, 22.0, 21.0, 3.5, 3.5, 1.0):
                        colour = ember
                    elif _stroke(px, py, mark, 1.0):
                        colour = paper
                    elif _rounded_rect(px, py, 0.0, 0.0, 32.0, 32.0, 4.0):
                        colour = ink
                    else:
                        continue
                    covered += 1
                    for channel in range(3):
                        total[channel] += colour[channel]
            samples = grid * grid
            if covered:
                pixels += bytes((value + covered // 2) // covered for value in total)
                pixels.append((covered * 255 + samples // 2) // samples)
            else:
                pixels += b"\x00\x00\x00\x00"
    png = _png(size, size, bytes(pixels))
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", size, size, 0, 0, 1, 32, len(png), len(header) + 16)
    return header + entry + png


def public_routes() -> list:
    """Every built page a crawler may index: each public/**/index.html whose canonical link names its own
    address. 404.html is not an index page and is never listed."""
    routes = []
    for page in PUB.rglob("index.html"):
        relative = page.relative_to(PUB).as_posix()
        if any(part.startswith(".") for part in relative.split("/")):
            continue
        route = "/" + relative[: -len("index.html")]
        text = page.read_text(encoding="utf-8")
        if re.search(r'<meta\s+name="robots"[^>]*noindex', text):
            continue
        if not re.search(rf'<link rel="canonical" href="{re.escape(ORIGIN + route)}"', text):
            raise ValueError(f"{relative}: the canonical link does not name {ORIGIN + route}")
        routes.append(route)
    return sorted(routes, key=lambda route: (route.startswith("/ko/"), route))


def sitemap_xml(routes: list) -> str:
    listed = set(routes)
    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">']
    for route in routes:
        english = route[3:] if route.startswith("/ko/") else route
        korean = "/ko" + english
        lines += ["  <url>", f"    <loc>{html.escape(ORIGIN + route)}</loc>"]
        if english in listed and korean in listed:
            for code, target in (("en", english), ("ko", korean), ("x-default", english)):
                lines.append(f'    <xhtml:link rel="alternate" hreflang="{code}" href="{html.escape(ORIGIN + target)}"/>')
        lines.append("  </url>")
    lines.append("</urlset>")
    return "\n".join(lines) + "\n"


# Pages named in llms.txt, in reading order. A page is listed only while it is built.
LLMS_PAGES = (
    ("/", "Workbench", "live evidence gate, reference dossiers and receipt verification", "워크벤치", "근거 게이트, 참조 사건 기록, 영수증 검증"),
    ("/suite/", "5-Service Suite", "audit gate, red-team arena, RTL checks, triage router and post-mortem memory promoter", "5대 서비스 스위트", "감사 게이트, 레드팀 아레나, RTL 검사, 트리아지 라우터, 사후강평 기억 승격기"),
    ("/docs/", "Technical docs", "claim format, VCSF-36 classifier, Edge API and C11 ABI", "기술 사양", "클레임 형식, VCSF-36 분류기, Edge API, C11 ABI"),
    ("/integrations/", "Integrations", "GitHub Actions gate, air-gapped signing, sanitizer logs and RTL flows", "CI 연동", "GitHub Actions 게이트, 에어갭 서명, 새니타이저 로그, RTL 흐름"),
    ("/downloads/", "Downloads", "CLI, source SDK, public header and SHA-256 digests", "다운로드", "CLI, 소스 SDK, 공개 헤더, SHA-256 해시"),
    ("/pilot/", "Keys and registry", "free CI key and enclave verifier key registry", "키 발급과 레지스트리", "무료 CI 키, 엔클레이브 검증키 레지스트리"),
    ("/security/", "Security", "supply-chain evidence review in the browser and the security scope", "보안", "브라우저에서 하는 공급망 근거 검토와 보안 범위"),
    ("/security/disclosure/", "Vulnerability disclosure policy", "how to report a vulnerability to RISCON Labs and how it reports to other projects", "취약점 제보·공개 정책", "RISCON Labs에 취약점을 제보하는 방법과 다른 프로젝트에 제보하는 절차"),
    ("/security/ledger/", "Disclosure ledger", "private vulnerability reports sent to other projects, counted by outcome", "취약점 제보 현황", "다른 프로젝트에 비공개로 보낸 취약점 제보의 결과별 집계"),
    ("/cases/", "Security by business", "what each RISCON Labs business has to prove and the check that covers it", "사업별 보안", "리스콘랩스 사업별 증명 요건과 담당 검사"),
    ("/ntsb/", "Vericull NTSB", "AI incident investigation: log custody and scenario replay", "Vericull NTSB", "AI 사고조사: 로그 원본 보관과 시나리오 재현"),
    ("/domainre/", "Vericull Domain", "reads a compiled Mach-O arm64 or stripped ELF64 AArch64 program inside the browser", "Vericull Domain", "컴파일된 Mach-O arm64·스트립된 ELF64 AArch64 프로그램을 브라우저 안에서 분석합니다"),
    ("/domainre/how/", "Vericull Domain: how it reads", "the readers, the grades and the seal", "Vericull Domain: 분석 방법", "분석기, 등급, 봉인"),
    ("/domainre/record/", "Vericull Domain: measured record", "how often each grade was right on unseen programs", "Vericull Domain: 실측 기록", "처음 접한 프로그램에서 측정한 등급별 적중 빈도"),
    ("/domainre/limits/", "Vericull Domain: scope and limits", "what it reads and what it does not do", "Vericull Domain: 범위와 한계", "분석 범위와 미지원 범위"),
    ("/pqc/", "Vericull PQC", "post-quantum cryptography preparedness hub linking pq-verify, pqc-inventory, tls-pq-probe and PQ First-Aid to Vericull evidence gates", "Vericull PQC", "pq-verify, pqc-inventory, tls-pq-probe, PQ First-Aid를 Vericull 증거 게이트와 연결한 양자내성암호 전환 허브"),
    ("/about/", "About", "the group, its engines and the scope of its public evidence", "회사 소개", "조직, 검증 엔진, 공개 근거의 범위"),
)
LLMS_FILES = (
    ("/releases/manifest.json", "release manifest: versions, SHA-256 digests, public key and cross-validation metrics"),
    ("/releases/vericull_cli.py", "single-file CLI"),
    ("/verify/vericull_verify.py", "single-file offline receipt verifier"),
    (f"/releases/{SDK_ARCHIVE}", "v{version} ABI 500 source SDK archive"),  # {version}: the signed v5 manifest's version
    ("/releases/vericull-sarif-gate.yml", "GitHub Actions workflow for the SARIF gate"),
    ("/data/forensic-dossiers.json", "signed reference bundle (synthetic fixtures)"),
    ("/LICENSE.txt", "license text"),
    ("/.well-known/security.txt", "security contact"),
    ("/security/ledger.json", "disclosure ledger: reports sent, by outcome, and published advisories"),
    ("/security/csaf/2026/riscon-adv-2026-001.json", "CSAF 2.0 advisory for CVE-2026-151186, published as the discoverer"),
)


# Out-of-fold comparison of the classifier with the one-line rule on the 480-record corpus, measured
# 2026-11-23 by rerunning the fixture-grouped five-fold split of tools/train_vericull_gbdt.py: each
# is correct on 456 records, both on 444, and 24 differ (12 model only, 12 rule only).
CV_BOTH_CORRECT = 444
CV_DIFFER = 24
# The CLI subcommands that issue a Suite receipt locally. They are the ones that accept `--key-file`.
LOCAL_SUITE_COMMANDS = "`audit`, `arena`, `rtl-prove`, `route-budget`, `memory-promote`"


def llms_txt(routes: list, written: tuple = ()) -> str:
    """llms.txt for the built pages. `written` names files the same pass writes, which may not be on disk yet."""
    manifest = json.loads((PUB / "releases" / "manifest.json").read_text(encoding="utf-8"))
    bundle = json.loads((PUB / "data" / "forensic-dossiers.json").read_text(encoding="utf-8"))
    metrics = manifest["gbdt_cv_metrics"]
    records = sum(fold["val_records"] for fold in metrics["folds"])
    listed = set(routes)
    lines = [
        "# Vericull",
        "",
        f"> Vericull is an open-source evidence gate for security findings, licensed {manifest['license']}. "
        "It checks the byte spans a finding cites, classifies the finding, and returns a verdict with a receipt. "
        "The hosted edge service signs its receipts with the publisher's Ed25519 key. The local Suite receipt-issuing "
        f"commands of the CLI ({LOCAL_SUITE_COMMANDS}) sign a receipt with the user's own key when `--key-file` is given "
        "and write an unsigned receipt when it is omitted. `local-sarif` does not accept `--key-file`: it writes a local "
        "report through `--out`, not a signed receipt. "
        f"Source version {release_version()}. Historical reference bundle {manifest['version']} ({manifest['released_on']}).",
        "",
        "## What it does",
        "",
        "- Evidence gate: reads SARIF 2.1.0 findings, checks that the cited source spans exist in the submitted source, "
        "classifies each finding with a 64-tree classifier over 36 features (VCSF-36), and evaluates submitted run counts "
        "against a Wilson 95% lower bound.",
        "- CLI and CI: `vericull_cli.py` is a single-file Python 3.9+ tool with 11 subcommands. Verification and adjudication "
        "use only the standard library. Key generation and signing require the `cryptography` package. "
        "A GitHub Actions workflow and an air-gapped signing recipe are published.",
        "- Receipts come in three kinds. (a) Publisher-signed: the hosted edge service signs its receipts with the publisher's "
        "Ed25519 (RFC 8032) key, and `vericull_verify.py` verifies them offline against the publisher public key "
        f"(SHA-256 fingerprint `{manifest['ed25519_public_key_fingerprint_sha256']}`). "
        f"(b) User-signed: a local Suite receipt-issuing command ({LOCAL_SUITE_COMMANDS}) given `--key-file` signs its "
        "receipt with that user's key. It verifies against "
        "that user's public key and fails against the publisher key. "
        "(c) Unsigned: the same local Suite commands run without `--key-file` write a receipt that carries a SHA-256 digest "
        "and no signature. It does not pass signature verification under any key. "
        "`local-sarif` is none of the three: it does not accept `--key-file` and writes a local report via `--out` "
        "rather than a signed receipt.",
        "- Five-service suite: audit gate, red-team arena, RTL checks, triage router and post-mortem memory promoter, "
        "in the browser workbench and under `/api/v1/suite/`.",
    ]
    if "/domainre/" in listed:
        lines.append("- Vericull Domain: local binary analysis that runs only in the browser. It reads a compiled Mach-O arm64 "
                     "program with WebAssembly in a same-origin worker. The file does not leave the browser.")
    if "/ntsb/" in listed:
        lines.append("- Vericull NTSB: a prototype for AI incident investigation. It keeps an original incident log with a SHA-256 "
                     "fingerprint and a sealed receipt, and runs a native forensic engine on public incident scenarios "
                     "from the AI Incident Database.")
    if "/pqc/" in listed:
        lines.append("- Vericull PQC: a preparedness hub (not an incident alert) linking open NIST FIPS 203, 204 and 205 tools "
                     "(pq-verify, pqc-inventory, tls-pq-probe and PQ First-Aid) to a pure-stdlib fail-closed Vericull evidence gate "
                     "(tools/vericull_pqc_gate.py) covering CycloneDX v1.6 CBOM, TLS 1.3 hybrid PQ KEX and dual C11/Go hybrid release sidecars.")
    lines += [
        "",
        "## Benchmark framing",
        "",
        f"- The classifier is trained and scored on {records} synthetic records written by the project's own corpus generator "
        "(48 fixture families in seven languages). No fixture is shared across folds.",
        f"- Fixture-grouped five-fold scores: AUROC {metrics['auroc']:.4f}, F1 {metrics['f1']:.4f}, precision {metrics['precision']:.4f}, "
        f"recall {metrics['recall']:.4f}, Brier {metrics['brier_score']:.4f}.",
        "- Caveat: these scores measure how well the model recovers the generator's labelling rules. They are not field accuracy.",
        f"- The one-line rule `has_static_invariant == 1 or repro_passes == 1` also labels 456 of {records} records correctly, "
        f"but they are not the same 456. In the five-fold run the model and the rule are both correct on {CV_BOTH_CORRECT} records "
        f"and differ on {CV_DIFFER}: {CV_DIFFER // 2} that only the model gets right and {CV_DIFFER // 2} that only the rule gets right.",
        "- On the 48 guarded-hold records the ground-truth label is not passed to the classifier as an input feature, and "
        "out-of-fold accuracy was 24 of 48. The public corpus file does mark those 48 records as TP or FP in `case_id` and "
        "`scenario_kind`. Neither field is a classifier input.",
        f"- The reference dossiers and presets are synthetic fixtures (`evidence_origin: {bundle['evidence_origin']}`).",
        "",
        "## Pages (English)",
        "",
    ]
    for route, name, about, _, _ in LLMS_PAGES:
        if route in listed:
            lines.append(f"- [{name}]({ORIGIN}{route}): {about}")
    lines += ["", "## Pages (Korean)", ""]
    for route, _, _, name, about in LLMS_PAGES:
        korean = "/ko" + route
        if korean in listed:
            lines.append(f"- [{name}]({ORIGIN}{korean}): {about}")
    lines += ["", "## Files", ""]
    for path, about in LLMS_FILES:
        if path.lstrip("/") not in written and not (PUB / path.lstrip("/")).is_file():
            raise ValueError(f"llms.txt names a file that is not built: {path}")
        lines.append(f"- [{path}]({ORIGIN}{path}): {about.replace('{version}', release_version())}")
    lines += [
        "",
        "## Boundaries",
        "",
        "- A signed receipt binds a verdict to its inputs under the signer's key. For a receipt from the hosted edge service, "
        "compare the signer key with the publisher fingerprint in `manifest.json`. For a receipt that a local Suite "
        "receipt-issuing command made with `--key-file`, "
        "compare it with the public key of the user who signed it. The publisher key does not vouch for that receipt. "
        "A receipt that those commands made without `--key-file` is unsigned and shows nothing about who produced it. "
        "A `local-sarif` report written with `--out` is not a signed receipt, and `local-sarif` does not accept `--key-file`.",
        "- Vericull NTSB scenario results come from generated traces and configured risk inputs. They are model outputs, not findings of fault.",
        f"- Conceptual lineage attribution: {manifest['lineage_attribution']}.",
        "",
    ]
    return "\n".join(lines)


def write_site_files() -> None:
    """Write the crawler-facing files from the pages that are on disk right now. Called at the end of every
    page build (render_pages.py, render_security.py, build_ntsb.py), so the last builder to run leaves a
    sitemap that lists exactly the built pages."""
    routes = public_routes()
    outputs = {
        "sitemap.xml": sitemap_xml(routes).encode("utf-8"),
        "robots.txt": ROBOTS_TXT.encode("utf-8"),
        "security.txt": SECURITY_TXT.encode("utf-8"),
        ".well-known/security.txt": SECURITY_TXT.encode("utf-8"),
        "llms.txt": llms_txt(routes, written=(".well-known/security.txt",)).encode("utf-8"),
        "favicon.ico": favicon_ico_bytes(),
    }
    for rel, data in outputs.items():
        if rel != "favicon.ico" and any(dash in data.decode("utf-8") for dash in _DASHES):
            raise ValueError(f"{rel}: contains a long dash")
        out = PUB / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
    print(f"OK  Wrote sitemap.xml ({len(routes)} pages), robots.txt, security.txt (2 paths), llms.txt and favicon.ico")


def find_pretendard_woff2() -> str:
    matches = list((PUB / "fonts").glob("pretendard-ko-*.woff2"))
    if len(matches) != 1:
        raise ValueError(f"Expected one Korean webfont subset, found {len(matches)}")
    return "/fonts/" + matches[0].name


def head_block(
    lang: str,
    title: str,
    desc: str,
    en_path: str,
    ko_path: str,
    pretendard_href: str,
) -> str:
    canon = f"https://vericull.risconlabs.com{ko_path if lang == 'ko' else en_path}"
    ko_preload = (
        f'\n  <link rel="preload" href="{pretendard_href}" as="font" type="font/woff2" crossorigin>'
        if lang == "ko"
        else ""
    )
    t_esc = html.escape(title)
    d_esc = html.escape(desc)
    structured = json_ld_script(page_json_ld(lang, title, desc, en_path, ko_path))
    return f"""<!doctype html>
<html lang="{lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{t_esc}</title>
  <meta name="description" content="{d_esc}">
  <link rel="canonical" href="{canon}">
  <link rel="alternate" hreflang="en" href="https://vericull.risconlabs.com{en_path}">
  <link rel="alternate" hreflang="ko" href="https://vericull.risconlabs.com{ko_path}">
  <link rel="alternate" hreflang="x-default" href="https://vericull.risconlabs.com{en_path}">
  <meta property="og:title" content="{t_esc}">
  <meta property="og:description" content="{d_esc}">
  <meta property="og:type" content="website">
  <meta property="og:url" content="{canon}">
  {FAVICON_ICO_LINK}
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  {structured}
  <link rel="preload" href="/fonts/public-sans-latin-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="preload" href="/fonts/eb-garamond-latin-400-normal.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="preload" href="/fonts/red-hat-mono-latin-400-normal.woff2" as="font" type="font/woff2" crossorigin>{ko_preload}
  <link rel="stylesheet" href="/styles/site.css">
  <link rel="stylesheet" href="/styles/charm-dock.css">
</head>"""


def nav_block(lang: str, active: str, counterpart_href: str) -> str:
    is_ko = lang == "ko"
    p = "/ko" if is_ko else ""
    items = [
        ("home", f"{p}/", "워크벤치" if is_ko else "Workbench"),
        ("security", f"{p}/security/", "사이버 보안" if is_ko else "Cybersecurity"),
        ("cases", f"{p}/cases/", "사업별 보안" if is_ko else "Security by business"),
        ("suite", f"{p}/suite/", "5대 서비스" if is_ko else "5-Service Suite"),
        ("docs", f"{p}/docs/", "기술 사양" if is_ko else "Docs"),
    ]   # the bar carries five; every page, with what it is, is in the Menu panel
    links = "\n".join(
        f'        <a href="{href}"{" aria-current=\"page\"" if key == active else ""}>{html.escape(label)}</a>'
        for key, href, label in items
    )
    skip_txt = "본문으로 건너뛰기" if is_ko else "Skip to main content"
    lang_switch = (
        f'<a class="ghost-link" href="{counterpart_href}" hreflang="en" lang="en">EN</a>'
        if is_ko
        else f'<a class="ghost-link" href="{counterpart_href}" hreflang="ko" lang="ko">KR</a>'
    )
    cta_label = "무료 CI 키" if is_ko else "Free CI Key"
    # This page in both languages, for the EN | KR switch inside the Menu panel.
    en_href = counterpart_href if is_ko else (counterpart_href[len("/ko"):] or "/")
    ko_href = counterpart_href if not is_ko else ("/ko" + counterpart_href)
    domain_link = (
        f'\n        <a class="ghost-link nav-ntsb nav-product" href="{p}/domainre/" aria-label="Vericull Domain"'
        f'{" aria-current=\"page\"" if active.startswith("domain") else ""}>DOMAIN</a>'
        if DOMAIN_ENGINE.is_file() else ""
    )
    pqc_link = (
        f'\n        <a class="ghost-link nav-ntsb nav-product" href="{p}/pqc/" aria-label="Vericull PQC"'
        f'{" aria-current=\"page\"" if active == "pqc" else ""}>PQC</a>'
    )
    nav_label = "주요 기능" if is_ko else "Primary"
    return f"""<body>
  <a class="skip-link" href="#main-content">{skip_txt}</a>

  <header class="site-nav{" has-domain" if domain_link else ""}{" site-nav--glass" if NAV_GLASS else ""}">
    <div class="wrap nav-inner">
      <a class="brand" href="{p}/">
        <span class="brand-aperture" aria-hidden="true"></span>
        <span>Vericull</span>
      </a>
      <nav class="nav-links" aria-label="{nav_label}">
{links}
      </nav>
      <div class="nav-right{" has-domain" if domain_link else ""}">
        <a class="ghost-link nav-ntsb nav-product" href="{p}/ntsb/" aria-label="Vericull NTSB">NTSB</a>{domain_link}{pqc_link}
        <a class="ghost-link nav-release" href="{p}/downloads/">OSS v5.0</a>
        <a class="btn btn-primary btn-compact nav-cta" href="{p}/pilot/">{cta_label}</a>
        {site_extra.menu_panel(lang, active, en_href, ko_href)}
      </div>
    </div>
  </header>
  <div class="menu-scrim" aria-hidden="true"></div>
  <script type="module" src="/scripts/menu.js"></script>
  <script type="module" src="/scripts/charm-dock.js"></script>"""


def footer_block(lang: str, en_path: str, ko_path: str) -> str:
    is_ko = lang == "ko"
    p = "/ko" if is_ko else ""
    blurb = (
        "Vericull은 보안 주장을 증거와 대조하는 RISCON Labs의 사이버보안 연구개발 조직입니다. 오픈소스 엔진과 브라우저·CLI·API 도구를 함께 개발합니다."
        if is_ko
        else "Vericull is the cybersecurity R&D group within RISCON Labs. We develop open-source engines and browser, CLI and API tools for checking security claims against submitted evidence."
    )
    col1_t = "오픈소스 스위트" if is_ko else "Open-Source Suite"
    col2_t = "파이프라인·라이선스" if is_ko else "Pipeline & Licenses"
    col3_t = "RISCON 생태계" if is_ko else "RISCON Ecosystem"
    sitemap_label = "사이트 안내" if is_ko else "Site map"
    suite_links = "\n".join(
        f'                <li><a href="{p}/suite/#{service_id}">{html.escape(label[lang])}</a></li>'
        for service_id, label in SUITE_SERVICE_LABELS.items()
    )
    ntsb_links = (
        ("", "Overview", "개요"),
        ("#console", "Investigation console", "조사 워크벤치"),
        ("#highlights", "Why Vericull NTSB", "Vericull NTSB 도입 배경"),
        ("#technology", "Technology", "기술"),
        ("#principles", "Research principles", "연구 원칙"),
        ("#intake", "Report incident", "사고 접수"),
    )
    ntsb_items = "\n".join(
        f'            <li><a href="{p}/ntsb/{anchor}">{html.escape(ko_label if is_ko else en_label)}</a></li>'
        for anchor, en_label, ko_label in ntsb_links
    )
    corvel_lang = "kr" if is_ko else "en"
    return f"""  <footer class="site-footer">
    <div class="wrap">
      <nav class="footer-grid" aria-label="{sitemap_label}">
        <div class="footer-brand">
          <a class="brand" href="{p}/">
            <span class="brand-aperture" aria-hidden="true"></span>
            <span>Vericull</span>
          </a>
          <p class="body-sm mt-12">{html.escape(blurb)}</p>
          <a class="footer-about-link" href="{p}/about/">{"회사 소개" if is_ko else "About Vericull"}<span aria-hidden="true">→</span></a>
        </div>
        <div>
          <p class="footer-col-title">{col1_t}</p>
          <ul class="footer-links">
            <li><a href="{p}/">{"워크벤치 (3-패널 검증 + RTL 탭)" if is_ko else "Workbench (3-Pane Triage + RTL Tab)"}</a></li>
            <li><a href="{p}/security/">{"사이버 보안" if is_ko else "Cybersecurity"}</a></li>
            <li><a href="{p}/security/disclosure/">{"취약점 제보·공개 정책" if is_ko else "Vulnerability disclosure policy"}</a></li>
            <li><a href="{p}/security/ledger/">{"취약점 제보 현황" if is_ko else "Disclosure ledger"}</a></li>
            <li>
              <a href="{p}/suite/">{"Vericull 5대 통합 검증 서비스" if is_ko else "Vericull 5-Service Suite"}</a>
              <ul class="footer-links footer-suite-links">
{suite_links}
              </ul>
            </li>
            <li><a href="{p}/docs/">{"기술 사양 및 C11 ABI" if is_ko else "Technical Docs & C11 ABI"}</a></li>
            <li><a href="{p}/integrations/">{"CI 및 샌드박스 연동" if is_ko else "CI & Sandbox Integrations"}</a></li>
            <li><a href="{p}/downloads/">{"OSS SDK v5.0 다운로드" if is_ko else "OSS SDK v5.0 & Releases"}</a></li>
            <li><a href="{p}/pilot/">{"무료 CI 키·검증키 레지스트리" if is_ko else "Free CI Keys & Key Registry"}</a></li>
          </ul>
        </div>
        <div>
          <p class="footer-col-title">Vericull NTSB</p>
          <ul class="footer-links">
{ntsb_items}
          </ul>
        </div>
        <div>
          <p class="footer-col-title">{col2_t}</p>
          <ul class="footer-links">
            <li><a href="{p}/#byte-span">{"7-모드 VCND 바이트 검증" if is_ko else "7-Mode VCND Byte Sweep"}</a></li>
            <li><a href="{p}/#router">{"VCSF-36 64-트리 분류기" if is_ko else "VCSF-36 64-Tree Classifier"}</a></li>
            <li><a href="/LICENSE.txt">{"라이선스 (MIT OR Apache-2.0)" if is_ko else "License (MIT OR Apache-2.0)"}</a></li>
            <li><a href="/THIRD_PARTY_NOTICES.txt">{"0 Labs 계보·고지" if is_ko else "0 Labs Lineage &amp; Notices"}</a></li>
            <li><a href="/fonts/OFL.txt">{"서체 라이선스 (OFL 1.1)" if is_ko else "Font licenses (OFL 1.1)"}</a></li>
          </ul>
        </div>
        <div>
          <p class="footer-col-title">{col3_t}</p>
          <ul class="footer-links">
            <li><a href="https://simul.risconlabs.com/?lang={lang}" target="_blank" rel="noopener noreferrer">SIMUL</a></li>
            <li><a href="https://corvel.risconlabs.com/{corvel_lang}/" target="_blank" rel="noopener noreferrer">Corvel</a></li>
            <li><a href="https://risconlabs.com/?lang={lang}" target="_blank" rel="noopener noreferrer">RISCON Labs</a></li>
            <li><a href="https://risconlabs.com/systems?lang={lang}" target="_blank" rel="noopener noreferrer">{"전체 연구 사이트" if is_ko else "All research sites"}</a></li>
          </ul>
        </div>
      </nav>

      <div class="footer-bottom">
        <span{' lang="en"' if is_ko else ""}>© 2026 RISCON Co., Ltd. · Licensed under MIT OR Apache-2.0 · Conceptual lineage attribution: Copyright (c) 2026 0 Labs (github.com/0sec-labs/0)</span>
        <span><a href="{en_path}" hreflang="en" lang="en">EN</a> / <a href="{ko_path}" hreflang="ko" lang="ko">KR</a> · <a href="mailto:hello@risconlabs.com">hello@risconlabs.com</a></span>
      </div>
    </div>
  </footer>"""


def render_home(lang: str, manifest: dict, dossiers_doc: dict, pretendard_href: str) -> str:
    is_ko = lang == "ko"

    def L(en: str, ko: str) -> str:
        return ko if is_ko else en

    p = "/ko" if is_ko else ""
    cv = manifest["gbdt_cv_metrics"]
    auroc_s = f"{cv['auroc']:.4f}"
    f1_s = f"{cv['f1']:.4f}"
    prec_s = f"{cv['precision']:.4f}"
    rec_s = f"{cv['recall']:.4f}"
    brier_s = f"{cv['brier_score']:.4f}"

    pubkey = manifest["ed25519_public_key_hex"]
    fp = manifest["ed25519_public_key_fingerprint_sha256"]
    bundle_sha = manifest["canonical_bundle_sha256"]
    native_sha = manifest["native_source_sha256"]
    gbdt_sha = manifest["gbdt_model_sha256"]
    corpus_sha = manifest["benchmark_corpus_sha256"]
    verify_sha = manifest["artifacts"]["vericull_verify.py"]["sha256"]

    trust_json = json.dumps(
        {
            "bundleSha256": bundle_sha,
            "verifierSha256": verify_sha,
            "nativeSourceSha256": native_sha,
            "gbdtModelSha256": gbdt_sha,
            "corpusSha256": corpus_sha,
            "pubKeyHex": pubkey,
            "pubKeyFingerprint": fp,
        },
        separators=(",", ":"),
    )

    strings_obj = (
        {
            "bundleOk": "5/5 영수증 검증 완료 · Ed25519 + VCVD ({ms} ms)",
            "bundleTampered": "서명되지 않은 로컬 편집 · {k}건 불일치",
            "bundleTamperedMany": "서명되지 않은 로컬 편집 · {k}건 불일치",
            "bundleReSigned": "Edge Ed25519 실시간 재서명 완료 (커스텀 버퍼)",
            "bundleMembershipFailed": "개별 서명은 유효하지만 이 묶음은 고정된 릴리스와 일치하지 않습니다 (순서, 구성 또는 모델 차이)",
            "funnelSummary": "{killed} 기각 · {held} 보류 · {esc} 승격",
            "qKilled": "기각",
            "qHeld": "VC-R03 보류",
            "qLogic": "VC-R01 불변량",
            "qDemoted": "강등",
            "bytesLabel": "{b} UTF-8 바이트",
            "claimPositiveTag": "존재 확인",
            "claimAbsentTag": "ABSENT=1",
            "presentOk": "통과 · 활성 오프셋 @ {pos}",
            "presentCommentMasked": "실패 · 비활성 주석/리터럴 @ {pos}",
            "presentFail": "실패 · [{a}, {b}] 구간 부재",
            "absentOk": "통과 · [{a}, {b}] 활성 코드 부재",
            "commentShadowTag": "주석 그림자 @ {pos}",
            "absentFail": "실패 · 활성 코드 발견 @ {pos}",
            "resetCaseBtn": "원본 사건 기록 복원",
            "slabDemotedNote": "S2로 제한 (Wilson 하한 <0.50)",
            "sigInvalidShort": "INVALID — 미서명 로컬 수정",
            "signingBusy": "Edge 서명 중…",
            "signApiTitle": "Edge 서명 실패",
            "signApiError": "Edge Ed25519 서명 요청에 실패했습니다. 원인: {reason}",
            "apiNext": "연결을 확인한 뒤 다시 시도하세요.",
            "apiUnreachableNet": "Edge API에 연결하지 못했습니다 (응답 없음)",
            "apiUnreachableHttp": "Edge API에 연결하지 못했습니다 (HTTP {status})",
            "dossierRejected": "Edge가 돌려준 사건 기록의 Ed25519 서명 또는 판정 검증에 실패해 반영하지 않았습니다",
            "actionSignedOk": "Edge 서명을 확인했습니다.",
            "signStale": "서명을 요청한 뒤 입력이 바뀌어 응답을 반영하지 않았습니다. 다시 서명하세요.",
            "receiptRejected": "Edge가 돌려준 영수증의 Ed25519 서명 또는 결과 검증에 실패해 반영하지 않았습니다",
            "sarifRejected": "서명·요약 검증 실패 · 신뢰할 수 없거나 변조된 SARIF 게이트 응답을 거부했습니다",
            "needleHint": "각 클레임 니들은 1~63 UTF-8 바이트여야 합니다.",
            "reloadBtn": "다시 불러오기",
            "loadErrorNext": "연결을 확인한 뒤 다시 불러오세요.",
            "edUnsupportedStatus": "이 브라우저에서는 Ed25519를 검증할 수 없습니다",
            "edUnsupportedTitle": "이 브라우저에서는 검증할 수 없음",
            "edUnsupportedBody": "이 브라우저는 Ed25519를 지원하지 않습니다. CLI로 영수증을 검증하세요: python3 -I vericull_verify.py",
            "edUnsupportedShort": "검증하지 않음 — Ed25519 미지원",
            "sarifRunning": "SARIF 게이트 실행 중…",
            "sarifInputChanged": "입력이 바뀌었습니다. 현재 입력으로 SARIF 게이트를 다시 실행하세요.",
            "sarifError": "SARIF 게이트 오류",
            "sarifBadJson": "SARIF 입력이 비어 있거나 올바른 JSON이 아닙니다",
            "rtlUnsignedEdit": "RTL 소스가 수정되었습니다. ‘Edge 검사·서명’으로 영수증을 갱신하세요.",
            "sealIntactTitle": "영수증 검증 완료",
            "sealIntactBody": "브라우저에서 판정을 다시 계산하고 Ed25519 서명과 대조했습니다.",
            "sealEdgeSignedTitle": "EDGE 실시간 서명 유효",
            "sealEdgeSignedBody": "Edge 판정 영수증을 릴리스 공개키로 확인했습니다. ‘원본 사건 기록 복원’으로 초기화할 수 있습니다.",
            "sealBrokenTitle": "미서명 버퍼 변조 감지",
            "sealBrokenBody": "버퍼가 Ed25519 영수증과 달라졌습니다. ‘Edge 판정·서명 실행’ 또는 ‘원본 사건 기록 복원’을 누르세요.",
            "loadError": "forensic-dossiers.json 로드 실패",
            "inputError": "입력 오류 — 판정하지 않았습니다",
            "rtlTabLeft": "탭 06 · RTL",
            "stageImpact": "S4 파급",
            "queueMeta": "P={p} · {passes}/{attempts}회",
            "rtlTabBadge": "검사기",
            "rtlTabMeta": "넓은 상수 · FSM · 리셋",
            "sarifTabLeft": "CI 게이트",
            "spanFull": "전체",
            "needleAria": "클레임 {n} 바이트 니들",
            "kvVcnd": "{p}/{t} VCND (7-모드)",
            "kvFail": " · 실패 #{n}",
            "kvPass": " · 통과",
            "kvShadow": " · 비활성 그림자 {k}건",
            "runsLabel": "{passes}/{attempts}회",
            "sigValid": "VALID · 키 {key}… · 서명 {sig}…",
            "rtlPassShadow": "통과 (주석 그림자 @ {pos})",
            "rtlPassAbsent": "통과 (부재 확인)",
            "rtlPassAt": "통과 @ 바이트 {pos}",
            "rtlFailMasked": "실패 (주석에 가려짐 @ {pos})",
            "rtlFailActive": "실패 (활성 일치 또는 누락)",
            "claimSpanInvalid": "실패 · 유효하지 않은 구간 (소스 밖)",
            "claimNotChecked": "검사하지 않음 · 클레임별 결과 없음",
            "claimNoteLabel": "미서명 설명",
            "editorialScope": "서명되지 않은 표시 문구: 제목, 요약, 클레임 설명은 VCVD-v4 서명 봉인 범위 밖의 편집 설명입니다. 봉인은 소스, 클레임(니들, 구간, 모드), 측정값, 실행 횟수, 판정 필드만 포함합니다.",
            "sealScope": "봉인 범위: 소스, 클레임 니들과 구간, 측정값, 실행 횟수, 판정 필드. 제목, 요약, 클레임 설명은 서명되지 않았습니다.",
            "sealMemberUnverifiedTitle": "기록 서명 유효 · 릴리스 포함 여부 미검증",
            "sealMemberUnverifiedBody": "이 기록에는 릴리스 키의 유효한 서명이 있지만 고정된 릴리스 번들 검증이 통과하지 않아 원본 사건으로 표시하지 않습니다.",
            "casePending": "확인 중: 화면의 입력으로 판정과 봉인을 다시 계산하고 있습니다.",
            "rtlPending": "확인 중: 화면의 소스로 RTL 클레임과 영수증을 다시 계산하고 있습니다.",
            "duplicateCaseIds": "편집이 꺼져 있습니다: 번들에 사건 ID {id}가 둘 이상 있습니다.",
            "sarifRequestMismatch": "거부: 서명된 게이트 영수증이 화면의 요청에 묶여 있지 않습니다 (요청 다이제스트 또는 입력 방식이 다름). 판정을 표시하지 않습니다.",
            "rtlStatusLine": "{status} · 클레임 {p}/{t}",
            "rtlTelLabels": ["모듈 / RTL SHA-256", "ALWAYS / 리셋 / 래치", "넓은 상수 비교", "보고된 회귀 Wilson 95%"],
            "rtlTelZero": "일치 0건",
            "rtlTelReported": "{p}/{a} 보고 · [{lo}, {hi}] · VCND {digest}",
            "sarifSummary": "CI GATE {status} · 검토 필요 {review}건 · 차단 {block}건 · Ed25519 VERIFIED",
            "sarifLine2": "클레임 {p}/{t} · 64t P={prob} · VCVD {seal}",
            "verdictExplain": {
                "0": "VC-R01 기계적 기각: 최소 1개의 VCND 바이트 클레임이 활성 코드에 존재하지 않거나 주석/문자열 내부에만 존재합니다.",
                "1": "VC-R03 보호 경로 보류. 활성 코드 검사는 통과했지만 제출된 증거가 승격 기준을 충족하지 못했습니다.",
                "2": "VC-R01 정적 검사 통과. 활성 코드 검사와 지정한 부재 검사를 모두 통과했습니다.",
                "3": "VC-R04 재현 기준 미달. 제출된 시행 수의 Wilson 95% 하한이 0.50 미만이어서 S2로 제한됩니다.",
                "4": "VC-R04 재현 기준 통과. 제출된 근거가 활성 코드 검사, 최소 4회 시행, Wilson 95% 하한 0.50을 충족했습니다.",
            },
        }
        if is_ko
        else {
            "bundleOk": "5/5 receipts valid · Ed25519 + VCVD ({ms} ms)",
            "bundleTampered": "Unsigned buffer edit · {k} dossier differs from receipt",
            "bundleTamperedMany": "Unsigned buffer edit · {k} dossiers differ from receipt",
            "bundleReSigned": "Signed live via Edge Ed25519 (custom buffer state)",
            "bundleMembershipFailed": "Record signatures are valid, but this bundle does not match the pinned release (order, membership or model differs)",
            "funnelSummary": "{killed} culled · {held} held · {esc} esc",
            "qKilled": "CULLED",
            "qHeld": "VC-R03 HOLD",
            "qLogic": "VC-R01 INV",
            "qDemoted": "CAPPED",
            "bytesLabel": "{b} UTF-8 bytes",
            "claimPositiveTag": "POSITIVE",
            "claimAbsentTag": "ABSENT=1",
            "presentOk": "PASS · active @ byte {pos}",
            "presentCommentMasked": "FAIL · inactive shadow @ {pos}",
            "presentFail": "FAIL · absent in [{a}, {b}]",
            "absentOk": "PASS · active absent in [{a}, {b}]",
            "commentShadowTag": "inactive shadow @ {pos}",
            "absentFail": "FAIL · active match @ {pos}",
            "resetCaseBtn": "Reset Original Dossier",
            "slabDemotedNote": "capped S2 (Wilson lower <0.50)",
            "sigInvalidShort": "INVALID — unsigned local edit",
            "signingBusy": "Signing on Edge…",
            "signApiTitle": "EDGE SIGNING FAILED",
            "signApiError": "Edge Ed25519 signing request failed. Reason: {reason}",
            "apiNext": "Check your connection and try again.",
            "apiUnreachableNet": "Could not reach the Edge API (no response)",
            "apiUnreachableHttp": "Could not reach the Edge API (HTTP {status})",
            "dossierRejected": "The Edge dossier failed its Ed25519 or adjudication check and was not applied",
            "actionSignedOk": "Edge signature verified.",
            "signStale": "The input changed after the signing request, so the reply was not applied. Sign again.",
            "receiptRejected": "The Edge receipt failed its Ed25519 or result check and was not applied",
            "sarifRejected": "SIGNATURE / SUMMARY VERIFICATION FAILED · Untrusted or tampered SARIF gate response rejected",
            "needleHint": "Each claim needle must be 1 to 63 UTF-8 bytes.",
            "reloadBtn": "Reload data",
            "loadErrorNext": "Check your connection, then reload.",
            "edUnsupportedStatus": "Ed25519 cannot be checked in this browser",
            "edUnsupportedTitle": "CANNOT VERIFY IN THIS BROWSER",
            "edUnsupportedBody": "This browser does not support Ed25519. Verify the receipt with the CLI: python3 -I vericull_verify.py",
            "edUnsupportedShort": "NOT CHECKED — no Ed25519 support",
            "sarifRunning": "Running SARIF gate…",
            "sarifInputChanged": "Input changed. Run the SARIF gate again for the current input.",
            "sarifError": "SARIF gate error",
            "sarifBadJson": "The SARIF input is empty or not valid JSON",
            "rtlUnsignedEdit": "RTL source edited. Choose “Check & Sign on Edge” to refresh the receipt.",
            "sealIntactTitle": "RECEIPT VERIFIED",
            "sealIntactBody": "The browser recomputed this verdict and checked the Ed25519 signature.",
            "sealEdgeSignedTitle": "EDGE-SIGNED (ED25519 VALID)",
            "sealEdgeSignedBody": "The Edge receipt verified against the release key. Choose “Reset Original Dossier” to restore the reference.",
            "sealBrokenTitle": "UNSIGNED BUFFER MUTATION",
            "sealBrokenBody": "Buffer diverged from its Ed25519 receipt. Click “Adjudicate & Sign (Edge API)” or “Reset Original Dossier”.",
            "loadError": "Could not load forensic-dossiers.json",
            "inputError": "Input refused — nothing was adjudicated",
            "rtlTabLeft": "TAB 06 · RTL",
            "stageImpact": "S4 IMPACT",
            "queueMeta": "P={p} · {passes}/{attempts} runs",
            "rtlTabBadge": "PROVER",
            "rtlTabMeta": "Wide constants · FSM · Reset",
            "sarifTabLeft": "CI GATE",
            "spanFull": "full",
            "needleAria": "Claim {n} byte needle",
            "kvVcnd": "{p}/{t} VCND (7-mode)",
            "kvFail": " · fail #{n}",
            "kvPass": " · pass",
            "kvShadow": " · {k} inactive-shadow",
            "runsLabel": "{passes}/{attempts} runs",
            "sigValid": "VALID · key {key}… · sig {sig}…",
            "rtlPassShadow": "PASS (comment shadow @ {pos})",
            "rtlPassAbsent": "PASS (absent)",
            "rtlPassAt": "PASS @ byte {pos}",
            "rtlFailMasked": "FAIL (comment-masked @ {pos})",
            "rtlFailActive": "FAIL (active match/missing)",
            "claimSpanInvalid": "FAIL · invalid span (outside the source)",
            "claimNotChecked": "NOT CHECKED · no per-claim result",
            "claimNoteLabel": "Unsigned note",
            "editorialScope": "Unsigned display text: the title, summary and claim notes are editorial narrative outside the VCVD-v4 signed seal. The seal covers only the source, claims (needle, span, mode), telemetry, run counts and verdict fields.",
            "sealScope": "Seal scope: source, claim needles and spans, telemetry, run counts and verdict fields. The title, summary and claim notes are not signed.",
            "sealMemberUnverifiedTitle": "RECORD SIGNATURE VALID; RELEASE MEMBERSHIP NOT VERIFIED",
            "sealMemberUnverifiedBody": "This record carries a valid release-key signature, but the pinned release bundle did not verify, so it is not shown as the original case.",
            "casePending": "Checking: the verdict and seal are being recomputed for the input on screen.",
            "rtlPending": "Checking: the RTL claims and receipt are being recomputed for the source on screen.",
            "duplicateCaseIds": "Editing is off: the bundle has more than one case with the ID {id}.",
            "sarifRequestMismatch": "Refused: the signed gate receipt is not bound to the request on screen (request digest or input mode differs). No decision is shown.",
            "rtlStatusLine": "{status} · claims {p}/{t}",
            "rtlTelLabels": ["MODULE / RTL SHA-256", "ALWAYS / RESET / LATCH", "WIDE CONSTANT COMPARISONS", "REPORTED REGRESSION WILSON 95%"],
            "rtlTelZero": "0 matches",
            "rtlTelReported": "{p}/{a} reported · [{lo}, {hi}] · VCND {digest}",
            "sarifSummary": "CI GATE {status} · {review} require review · {block} blocking · Ed25519 VERIFIED",
            "sarifLine2": "claims {p}/{t} · 64t P={prob} · VCVD {seal}",
            "verdictExplain": {
                "0": "VC-R01 Mechanized Cull: at least one VCND claim failed in active code (missing or masked inside comments/strings).",
                "1": "VC-R03 Guarded-path hold. Active anchors passed and the submitted evidence did not meet the promotion criteria.",
                "2": "VC-R01 Static check passed. The active anchor and specified absence check both passed.",
                "3": "VC-R04 Quorum below threshold. The submitted run counts yield a Wilson 95% lower bound below 0.50, so the result stays at S2.",
                "4": "VC-R04 Quorum passed. Submitted evidence met the active-anchor check, minimum of four runs, and Wilson 95% lower bound of 0.50.",
            },
        }
    )
    # V3-2: the seal-scope disclosure is required in every language; a page without it is not built.
    for required in ("editorialScope", "claimNoteLabel", "sealScope", "sealMemberUnverifiedTitle", "sealMemberUnverifiedBody", "casePending", "rtlPending", "sarifRequestMismatch"):
        value = strings_obj.get(required)
        if not isinstance(value, str) or not value.strip():
            raise SystemExit(f"render_home({lang}): vc-strings.{required} must be a nonempty string")
    strings_json = json.dumps(strings_obj, ensure_ascii=False, indent=2)
    if is_ko:
        # A bare "<" in the JSON would hide the text up to the next ">" from the font subsetter.
        strings_json = strings_json.replace("<", "\\u003c")

    seal_rows = "\n".join(
        f"""                      <tr>
                        <td>{html.escape(d['short_id'])}</td>
                        <td>{d['claims_passed']}/{d['claims_total']} VCND</td>
                        <td>{d['repro_passes']}/{d['repro_attempts']}</td>
                        <td>{html.escape(d['stage_code'])}</td>
                        <td>{html.escape(d['provenance_seal_hash'])}</td>
                      </tr>"""
        for d in dossiers_doc["dossiers"]
    )

    title = (
        "Vericull v5.0 — 오픈소스 근거 게이트, RTL 검사 & 5대 서비스 스위트"
        if is_ko
        else "Vericull v5.0 — Open-Source Evidence Gate, RTL Checks & 5-Service Suite"
    )
    desc = (
        "소스 구간 검사, VCSF-36 64-트리 분류기, RTL 검사, Ed25519 영수증을 갖춘 오픈소스 근거 게이트."
        if is_ko
        else "Open-source evidence gate with source-span checks, a 64-tree VCSF-36 classifier, RTL checks, and Ed25519 receipts."
    )

    head = head_block(lang, title, desc, "/", "/ko/", pretendard_href).replace("</head>", '  <link rel="stylesheet" href="/styles/codex.css">\n</head>')
    return f"""{head}
{nav_block(lang, "home", "/" if is_ko else "/ko/")}

  <main id="main-content">
    <section class="hero" aria-labelledby="hero-title">
      <div class="wrap">
        <div class="hero-top">
          <div>
            <p class="eyebrow">{"OPEN-SOURCE (MIT OR APACHE-2.0) · " if not is_ko else "오픈소스 (MIT OR APACHE-2.0) · "}<span class="ember-inline">{"7-MODE VCND · VCSF-36 · RTL CHECKS" if not is_ko else "7-모드 VCND · VCSF-36 · RTL 검사"}</span></p>
            <h1 class="display" id="hero-title">{"Check the evidence behind each finding." if not is_ko else "보안 보고서의 근거를 코드와 대조합니다."}</h1>
            <p class="serif-lead">
              {"Vericull checks the cited byte spans, classifies each finding, and evaluates the submitted run counts against a Wilson threshold. Inspect the decision in your browser or CI and verify its signed receipt." if not is_ko else "Vericull은 인용한 바이트 구간을 확인하고 결과를 분류합니다. 제출된 시행 횟수는 Wilson 기준으로 검사합니다. 브라우저나 CI에서 판정 근거와 서명 영수증을 확인하세요."}
            </p>
            <div class="cta-row">
              <a class="btn btn-primary" href="#workbench">{"Open the Workbench" if not is_ko else "워크벤치 열기"}</a>
              <a class="btn btn-secondary" href="#workbench" id="hero-open-rtl">{"Open RTL checks →" if not is_ko else "RTL 검사 열기 →"}</a>
              <a class="btn btn-secondary" href="#workbench" id="hero-open-sarif">{"Live SARIF 2.1.0 Gate →" if not is_ko else "실시간 SARIF 2.1.0 게이트 →"}</a>
            </div>
            <p class="hero-disclosure">{"PUBLISHED DISCLOSURES · " if not is_ko else "공개 취약점 제보 · "}<a href="{"/about/#disclosures" if not is_ko else "/ko/about/#disclosures"}">VulnCheck CNA (CVE-2026-151186) →</a></p>
          </div>

          <aside class="hero-telemetry-aside" aria-label="{"Deterministic benchmark telemetry" if not is_ko else "결정론적 벤치마크 측정값"}">
            <p class="eyebrow">{"FIXTURE-GROUPED 5-FOLD CV · 480 SYNTHETIC RECORDS" if not is_ko else "합성 레코드 480건 · 픽스처 분리 5-폴드 교차검증"}</p>
            <p class="hero-ratio-num">AUROC {auroc_s}</p>
            <p class="body-sm">
              {"64-tree classifier scores on generated fixtures in seven languages (F1 " + f1_s + ", Brier " + brier_s + "). They measure how well the model recovers the generator's labelling rules, not field accuracy." if not is_ko else "7개 언어로 생성한 사례에서 64-트리 분류기를 측정한 점수입니다(F1 " + f1_s + ", Brier " + brier_s + "). 모델이 생성기의 라벨 규칙을 얼마나 잘 복원하는지 나타내는 값이며, 현장 정확도가 아닙니다."}
            </p>
          </aside>
        </div>

        <div class="mockup-stage hero-ide-stage" id="workbench">
          <div class="macos-window" role="region" aria-labelledby="wb-window-title">
            <div class="macos-titlebar">
              {macos_dots(lang)}
              <div class="macos-title" id="wb-window-title"{' lang="en"' if is_ko else ""}>vericull-ide v{release_line()} — 7-Mode VCND · VCSF-36 64t · Tab 06 RTL · Ed25519</div>
              <div class="macos-status" id="wb-bundle-status" role="status">{"Verifying 5 reference dossiers…" if not is_ko else "기준 사건 기록 5건 검증 중…"}</div>
            </div>

            <div class="ide-shell">
              <div class="ide-sidebar">
                <div>
                  <div class="ide-sidebar-head">
                    <span>{"VERIFICATION QUEUE" if not is_ko else "검증 대기열"}</span>
                    <span id="wb-funnel-summary">—</span>
                  </div>
                  <div class="queue-list" id="wb-queue-list" role="tablist" aria-orientation="vertical" aria-label="{"Dossiers, RTL checks, and SARIF gate" if not is_ko else "사건 기록, RTL 검사, SARIF 게이트"}"></div>
                </div>
                <div class="ide-sidebar-foot">
                  {"Select CASE-01..05 to mutate bytes live, open " if not is_ko else "CASE-01..05에서 바이트를 직접 수정하거나 "}
                  <span class="ember-inline">{"TAB 06 · RTL" if not is_ko else "탭 06 · RTL"}</span>
                  {" to check Verilog source, or run" if not is_ko else "에서 Verilog를 검사하거나"}
                  <code>CI GATE</code>.
                </div>
              </div>

              <div class="ide-center" id="wb-dossier-center" role="tabpanel" aria-label="{"Dossier inspector" if not is_ko else "사례 검사"}">
                <div class="ide-tabbar">
                  <span class="ide-tab-active" id="wb-file-path">src/http2/hpack_decoder.c</span>
                  <span id="wb-vuln-class">CWE-787</span>
                </div>

                <div class="ide-case-brief">
                  <h2 class="ide-case-title" id="wb-case-title">{"Loading dossier…" if not is_ko else "사건 기록을 불러오는 중…"}</h2>
                  <p class="ide-case-summary" id="wb-case-summary"></p>
                </div>

                <div class="ide-editor-wrap">
                  <div class="editor-caption-row">
                    <label for="wb-source">{"REPOSITORY UTF-8 BUFFER (7-MODE LEXICAL LIVE EDIT)" if not is_ko else "저장소 UTF-8 버퍼 (7-모드 렉서 실시간 편집)"}</label>
                    <span id="wb-byte-len">{"0 UTF-8 bytes" if not is_ko else "0 UTF-8 바이트"}</span>
                  </div>
                  <textarea class="code-textarea" id="wb-source" spellcheck="false"></textarea>

                  <div class="editor-caption-row">
                    <span>{"VCND ACTIVE-CODE BYTE-SPAN CLAIMS (MAX 32)" if not is_ko else "VCND 활성 코드 바이트 스팬 클레임 (최대 32개)"}</span>
                    <span>magic 0x56434e44</span>
                  </div>
                  <div class="claims-stack" id="wb-claims"></div>
                </div>

                <div class="ide-actionbar">
                  <span class="mono text-ash">POST /api/v1/adjudicate · VERICULL-VCVD-V4</span>
                  <div class="ide-btn-pair">
                    <button type="button" class="btn btn-forest btn-compact" id="wb-sign-api-btn">{"Adjudicate & Sign (Edge API)" if not is_ko else "Edge 판정·서명 실행"}</button>
                    <button type="button" class="btn btn-secondary btn-compact" id="wb-mutate-toggle-btn">{"Tamper test" if not is_ko else "변조 실험"}</button>
                  </div>
                  <span class="mono text-ash" id="wb-action-status" role="status"></span>
                </div>
              </div>

              <div class="ide-right" id="wb-dossier-right">
                <div class="verdict-header-box">
                  <div class="mono text-ash">{"GATE DISPOSITION" if not is_ko else "게이트 판정 결과"}</div>
                  <div class="verdict-state-line" id="wb-verdict-code">—</div>
                  <p class="verdict-explain" id="wb-verdict-desc"></p>
                </div>

                <div class="stage-trace">
                  <div class="stage-node">
                    <div class="stage-node-head">
                      <span>{"STAGE 01 · 7-MODE VCND SWEEP" if not is_ko else "단계 01 · 7-모드 VCND 스윕"}</span>
                      <span id="wb-kv-sweep">—</span>
                    </div>
                    <div class="stage-node-val" id="wb-kv-claims">—</div>
                  </div>

                  <div class="stage-node">
                    <div class="stage-node-head">
                      <span>{"STAGE 02 · VCSF-36 64T &amp; VCPC" if not is_ko else "단계 02 · VCSF-36 64T &amp; VCPC"}</span>
                      <span>{"VC-R02 STRICT" if not is_ko else "VC-R02 엄격"}</span>
                    </div>
                    <div class="stage-node-val" id="wb-kv-router">—</div>
                    <div class="stage-node-val text-ash" id="wb-kv-memory">—</div>
                  </div>

                  <div class="stage-node">
                    <div class="stage-node-head">
                      <span>{"STAGE 03 · VC-R04 WILSON GATE" if not is_ko else "단계 03 · VC-R04 WILSON 게이트"}</span>
                      <span id="wb-kv-boots">—</span>
                    </div>
                    <div class="ladder-mini" id="wb-ladder-track"></div>
                    <div class="stage-node-val text-ash" id="wb-kv-wilson">—</div>
                  </div>

                  <div class="stage-node">
                    <div class="stage-node-head">
                      <span>{"STAGE 04 · VCVD CRYPTO RECEIPT" if not is_ko else "단계 04 · VCVD 암호 영수증"}</span>
                      <span id="wb-kv-seal">—</span>
                    </div>
                    <div class="stage-node-val text-ash" id="wb-kv-sha">—</div>
                    <div class="stage-node-val" id="wb-kv-sig">—</div>
                  </div>
                </div>

                <div class="receipt-banner" id="wb-seal-callout" role="status"></div>
              </div>

              <div class="sarif-workspace" id="wb-rtl-workspace" role="tabpanel" aria-label="{"RTL checks" if not is_ko else "RTL 검사"}" hidden>
                <div class="sarif-left">
                  <div class="editor-caption-row">
                    <span>{"TAB 06 · CORVEL DRY-LAB RTL CHECKS" if not is_ko else "탭 06 · CORVEL DRY-LAB RTL 검사"}</span>
                    <span>POST /api/v1/suite/rtl-prove</span>
                  </div>
                  <div class="rtl-preset-row" id="wb-rtl-presets" role="group" aria-label="{"RTL presets" if not is_ko else "RTL 프리셋"}"></div>
                  <p class="mono text-ash" id="wb-rtl-title"></p>
                  <label class="form-label" for="wb-rtl-source">{"VERILOG / SYSTEMVERILOG RTL SOURCE (EDIT LIVE)" if not is_ko else "VERILOG / SYSTEMVERILOG RTL 소스 (실시간 편집)"}</label>
                  <textarea class="sarif-textarea" id="wb-rtl-source" spellcheck="false"></textarea>
                  <div class="claims-stack" id="wb-rtl-claims"></div>
                  <div class="ide-btn-pair">
                    <button type="button" class="btn btn-primary btn-compact" id="wb-rtl-sign-btn">{"Check & Sign on Edge" if not is_ko else "Edge 검사·서명"}</button>
                    <button type="button" class="btn btn-secondary btn-compact" id="wb-rtl-reset-btn">{"Reset RTL Preset" if not is_ko else "RTL 프리셋 복원"}</button>
                  </div>
                </div>

                <div class="sarif-right">
                  <div class="verdict-header-box">
                    <div class="mono text-ash">{"RTL CHECK RESULT" if not is_ko else "RTL 검사 결과"}</div>
                    <div class="verdict-state-line" id="wb-rtl-status" role="status">—</div>
                    <p class="verdict-explain">
                      {"Checks active Verilog/SV spans and structural warning patterns. The regression result uses the supplied pass and attempt counts." if not is_ko else "Verilog/SV의 활성 구간과 구조상 위험 패턴을 검사합니다. 회귀 기준에는 제출된 성공 횟수와 전체 시행 횟수를 사용합니다."}
                    </p>
                  </div>
                  <div class="stage-trace" id="wb-rtl-telemetry"></div>
                  <div class="receipt-banner" id="wb-rtl-receipt" role="status"></div>
                </div>
              </div>

              <div class="sarif-workspace" id="wb-sarif-workspace" role="tabpanel" aria-label="{"SARIF CI gate" if not is_ko else "SARIF CI 게이트"}" hidden>
                <div class="sarif-left">
                  <div class="editor-caption-row">
                    <label for="wb-sarif-input">{"SARIF 2.1.0 PR PAYLOAD + REPOSITORY FILES (EDITABLE JSON)" if not is_ko else "SARIF 2.1.0 PR 페이로드 + 저장소 파일 (편집 가능 JSON)"}</label>
                    <span>POST /api/v1/sarif-gate</span>
                  </div>
                  <textarea class="sarif-textarea" id="wb-sarif-input" spellcheck="false"></textarea>
                  <div class="ide-btn-pair">
                    <button type="button" class="btn btn-primary btn-compact" id="wb-sarif-run-btn">{"Execute Live SARIF 2.1.0 Gate" if not is_ko else "실시간 SARIF 2.1.0 게이트 실행"}</button>
                    <button type="button" class="btn btn-secondary btn-compact" id="wb-sarif-reset-btn">{"Reset Sample PR Run" if not is_ko else "샘플 PR 복원"}</button>
                  </div>
                </div>

                <div class="sarif-right">
                  <div class="verdict-header-box">
                    <div class="mono text-ash">{"PULL-REQUEST MERGE GATE" if not is_ko else "풀 리퀘스트 병합 게이트"}</div>
                    <div class="verdict-state-line" id="wb-sarif-status" role="status">{"Click “Execute Live SARIF 2.1.0 Gate” to evaluate 3 findings on Edge." if not is_ko else "‘실시간 SARIF 2.1.0 게이트 실행’을 눌러 결과 3건을 Edge에서 판정하세요."}</div>
                    <p class="verdict-explain">
                      {"One comment-shadowed HPACK sink and one fabricated symbol are culled by the VCND sweep; one synthetic example with the TryLock() guard commented out in pkg/raft/lease_renew.go blocks merge with an Ed25519 signature." if not is_ko else "주석 안에만 있는 HPACK 싱크 1건과 조작된 심볼 1건은 VCND 스윕에서 기각되고, pkg/raft/lease_renew.go에서 TryLock() 가드를 주석 처리한 합성 예제 1건만 병합을 차단하며 Ed25519로 서명됩니다."}
                    </p>
                  </div>
                  <div class="stage-trace" id="wb-sarif-results"></div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="standards-row-section" aria-label="{"Supported security formats and hardware languages" if not is_ko else "지원하는 보안 형식과 회로 설계 언어"}">
      <div class="wrap">
        <p class="standards-caption">{"DROP-IN INPUTS &amp; OPEN-SOURCE OUTPUTS · MIT OR APACHE-2.0 · ZERO LOCK-IN" if not is_ko else "기존 입력 그대로, 출력은 오픈소스 · MIT OR APACHE-2.0 · 종속 없음"}</p>
        <div class="standards-strip">
          <div class="standard-tile">SARIF 2.1.0</div>
          <div class="standard-tile">C11 / C++17</div>
          <div class="standard-tile">Rust / Go / TS</div>
          <div class="standard-tile">Verilog / SV</div>
          <div class="standard-tile">Linux KASAN</div>
          <div class="standard-tile">ASan / UBSan / TSan</div>
          <div class="standard-tile">CodeQL / Semgrep</div>
          <div class="standard-tile">RFC 8032 Ed25519</div>
        </div>
      </div>
    </section>

{site_codex.codex_section(lang)}
    <section class="suite-band" id="suite-overview" aria-labelledby="suite-sec-title">
      <div class="wrap">
        <p class="eyebrow">{"UNIFIED DETERMINISTIC VERIFICATION SUITE · " if not is_ko else "통합 결정론적 검증 스위트 · "}<span class="ember-inline">{"CLI + BROWSER + EDGE API" if not is_ko else "CLI + 브라우저 + EDGE API"}</span></p>
        <h2 class="heading-lg" id="suite-sec-title">{"Five ways to check and record evidence." if not is_ko else "근거를 확인하고 기록하는 다섯 가지 서비스."}</h2>
        <p class="serif-prose">
          {"Every service runs offline via python3 -I vericull_cli.py or live at /api/v1/suite/* with canonical VERICULL-SUITE-V4 Ed25519 receipts." if not is_ko else "모든 서비스는 python3 -I vericull_cli.py로 오프라인에서 실행하거나 /api/v1/suite/*에서 실시간으로 실행하며, 정규 VERICULL-SUITE-V4 Ed25519 영수증을 사용합니다."}
        </p>

        <div class="suite-cards-grid">
          <article class="suite-card" id="svc-card-audit">
            <div>
              <p class="eyebrow">{"01 · AUDIT GATE" if not is_ko else "01 · 감사 게이트"}</p>
              <h3 class="heading-sm">{"Vericull Mechanized Audit Gate" if not is_ko else "Vericull 기계식 감사 게이트"}</h3>
              <p class="body-sm mt-8">{"Checks evidence spans and stated limits in submitted decision records." if not is_ko else "제출된 의사결정 기록에서 근거 구간과 명시된 한도를 확인합니다."}</p>
            </div>
            <a class="btn btn-secondary btn-compact" href="{p}/suite/#audit">{"Open Audit Gate →" if not is_ko else "감사 게이트 열기 →"}</a>
          </article>

          <article class="suite-card" id="svc-card-arena">
            <div>
              <p class="eyebrow">{"02 · RED-TEAM ARENA" if not is_ko else "02 · 레드팀 아레나"}</p>
              <h3 class="heading-sm">{"Vericull 1-Person ASI Red-Team Arena" if not is_ko else "Vericull 1인 ASI 레드팀 아레나"}</h3>
              <p class="body-sm mt-8">{SUITE_SERVICE_SUMMARIES["arena"][lang]}</p>
            </div>
            <a class="btn btn-secondary btn-compact" href="{p}/suite/#arena">{"Open Red-Team Arena →" if not is_ko else "레드팀 아레나 열기 →"}</a>
          </article>

          <article class="suite-card" id="svc-card-rtl">
            <div>
              <p class="eyebrow">03 · CORVEL DRY-LAB RTL</p>
              <h3 class="heading-sm">{"Vericull Dry-Lab RTL Checks" if not is_ko else "Vericull Dry-Lab RTL 검사"}</h3>
              <p class="body-sm mt-8">{"Checks Verilog/SV source anchors, structural hazards and the reported regression quorum." if not is_ko else "Verilog/SV 소스의 근거 구간과 구조상 위험을 검사하고, 제출된 회귀 시행 수를 대조합니다."}</p>
            </div>
            <a class="btn btn-secondary btn-compact" href="{p}/suite/#rtl-prove">{"Open RTL checks →" if not is_ko else "RTL 검사 열기 →"}</a>
          </article>

          <article class="suite-card" id="svc-card-router">
            <div>
              <p class="eyebrow">{"04 · COST-AWARE ROUTER" if not is_ko else "04 · 비용 인지형 라우터"}</p>
              <h3 class="heading-sm">{"Vericull Cost-Aware Triage Router" if not is_ko else "Vericull 비용 인지형 트리아지 라우터"}</h3>
              <p class="body-sm mt-8">{"Routes findings by VCSF-36 score and estimates panel cost from token budgets and rates." if not is_ko else "VCSF-36 점수로 검토 범위를 정하고 토큰 수와 단가로 패널 검토 비용을 추정합니다."}</p>
            </div>
            <a class="btn btn-secondary btn-compact" href="{p}/suite/#route-budget">{"Open Cost Router →" if not is_ko else "비용 라우터 열기 →"}</a>
          </article>

          <article class="suite-card" id="svc-card-memory">
            <div>
              <p class="eyebrow">{"05 · MEMORY PROMOTER" if not is_ko else "05 · 기억 승격기"}</p>
              <h3 class="heading-sm">{"Vericull Post-Mortem Memory Promoter" if not is_ko else "Vericull 사후강평 기억 승격기"}</h3>
              <p class="body-sm mt-8">{"Consolidates incident rules across 4 VCPC scopes. Episodes outside the development lane, and development copies of the same evidence, are left out of promotion; the catalog is chained by SHA-256." if not is_ko else "사건 규칙을 VCPC 4단계 스코프에 걸쳐 통합합니다. 개발 레인 밖의 사건과 같은 증거의 개발 레인 사본은 승격에서 제외하고, 카탈로그는 SHA-256 체인으로 연결합니다."}</p>
            </div>
            <a class="btn btn-secondary btn-compact" href="{p}/suite/#memory-promote">{"Open Memory Promoter →" if not is_ko else "기억 승격기 열기 →"}</a>
          </article>

          <article class="suite-card" id="svc-card-cli">
            <div>
              <p class="eyebrow">{"11-SUBCOMMAND CLI · PIP INSTALL ." if not is_ko else "11-서브커맨드 CLI · PIP INSTALL ."}</p>
              <h3 class="heading-sm">{"Unified Python & C11 Open-Source SDK" if not is_ko else "통합 Python & C11 오픈소스 SDK"}</h3>
              <p class="body-sm mt-8">{"Install via pip install . or run the single-file vericull_cli.py under python3 -I. Verification and adjudication use the standard library only; keygen and sign need the cryptography package." if not is_ko else "pip install . 로 설치하거나 단일 파일 vericull_cli.py를 python3 -I로 실행해 11개 명령을 씁니다. 검증과 판정은 표준 라이브러리만 쓰고, keygen과 sign에는 cryptography 패키지가 필요합니다."}</p>
            </div>
            <a class="btn btn-primary btn-compact" href="{p}/downloads/">{"Download OSS SDK v5 →" if not is_ko else "OSS SDK v5 다운로드 →"}</a>
          </article>
        </div>
      </div>
    </section>

    <section class="feature-band" id="byte-span" aria-labelledby="feat-1-title">
      <div class="wrap feature-grid">
        <div class="feature-copy">
          <p class="eyebrow">{"01 · 7-MODE LEXICAL CLASSIFIER &amp; VCND AUTOMATON" if not is_ko else "01 · 7-모드 렉서 분류기 &amp; VCND 오토마톤"}</p>
          <h2 class="heading-lg" id="feat-1-title">{"Every claim must anchor to active code bytes, never comments or raw literals." if not is_ko else "모든 클레임은 주석이나 문자열이 아닌 실제 활성 코드 바이트에 고정되어야 합니다."}</h2>
          <p class="serif-prose">
            {"Simple 4-state lexers break on C char literals ('\"'), backslash-newline spliced // comments, Rust lifetimes (<'a, 'b>), Rust r#\"...\"# raw strings, or C++11 R\"delim(...)delim\" literals. Vericull v5.0's 7-mode byte classifier returns the same spans in C++17, Python and JS on the reference dossiers, the 480-record corpus and the pinned counterexamples, up to VERICULL_MAX_CLAIMS = 32. A positive claim needs at least one byte outside string literals; an absence claim fails on any occurrence outside comments." if not is_ko else "단순 4-상태 파서는 C 문자 리터럴('\"'), 역슬래시 개행(// \\\\n) 주석, Rust 라이프타임(<'a, 'b>), Rust r#\"...\"# 및 C++11 R\"delim(...)delim\" 원시 문자열에서 오작동합니다. Vericull v5.0의 7-모드 바이트 분류기는 기준 사건 기록, 480건 코퍼스, 고정 반례에서 C++17·Python·JS 모두 같은 구간을 반환합니다. 한도는 VERICULL_MAX_CLAIMS = 32입니다. 존재 확인 클레임은 문자열 리터럴 밖에 바이트가 하나 이상 있어야 성립하고, 부재(ABSENT=1) 클레임은 주석 밖에 한 번이라도 나타나면 실패합니다."}
          </p>
          <div class="editorial-points">
            <p class="editorial-point">
              <strong>{"Inactive-shadow culling (CASE-01):" if not is_ko else "비활성 주석 그림자 기각 (CASE-01):"}</strong>
              {" When a scanner cites a legacy memcpy inside /* ... */ in src/http2/hpack_decoder.c (even after char quote_delim = '\"'), VCND records the shadow offset and culls the report." if not is_ko else " src/http2/hpack_decoder.c에서 char quote_delim = '\"' 뒤의 /* ... */ 주석 내부 memcpy를 인용한 오탐을 즉시 기각합니다."}
            </p>
            <p class="editorial-point">
              <strong>{"Active lock-absence check (CASE-03, must_be_absent = 1)" if not is_ko else "활성 코드의 락 부재 검사 (CASE-03, must_be_absent = 1)"}</strong>
              {" VCND masks the comment and reports whether the named guard occurs in the specified active span." if not is_ko else " VCND가 주석을 가린 뒤 지정한 가드가 활성 구간에 있는지 확인합니다."}
            </p>
          </div>
        </div>

        <div class="feature-window">
          <div class="mockup-stage">
            <div class="macos-window">
              <div class="macos-titlebar">
                {macos_dots(lang)}
                <div class="macos-title">vcnd-7mode-inspector — pkg/raft/lease_renew.go</div>
                <div class="macos-status">{"2/2 PASS · VC-R01 INVARIANT" if not is_ko else "2/2 통과 · VC-R01 불변량"}</div>
              </div>
              <div class="window-code-body">
                <div class="code-line">
                  <span class="code-offset">0x0000</span>
                  <span>func RenewLeaderLease(node *RaftNode, proposedDeadline int64) error {{</span>
                </div>
                <div class="code-line span-pos">
                  <span class="code-offset">0x0060</span>
                  <span>    lease := node.currentLeasePtr()       /* +claim #1 active */</span>
                </div>
                <div class="code-line">
                  <span class="code-offset">0x0082</span>
                  <span>    // disabled: if !node.mu.TryLock()    /* shadow masked */</span>
                </div>
                <div class="code-line span-neg">
                  <span class="code-offset">0x00ce</span>
                  <span>    lease.expiryUnixNano = proposedDeadline /* ABSENT=1 verified */</span>
                </div>
                <div class="code-line">
                  <span class="code-offset">0x0128</span>
                  <span>    return nil }}</span>
                </div>
              </div>
              <div class="window-subbar">
                <span>VCND FNV-1a64: {dossiers_doc['dossiers'][2]['sweep_digest_hex']}</span>
                <span>VCVD: {dossiers_doc['dossiers'][2]['provenance_seal_hash']}</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="feature-band" id="router" aria-labelledby="feat-2-title">
      <div class="wrap feature-grid is-reversed">
        <div class="feature-copy">
          <p class="eyebrow">{"02 · VCSF-36 64-TREE GBDT &amp; VCPC BM25/IDF CATALOG" if not is_ko else "02 · VCSF-36 64-트리 GBDT &amp; VCPC BM25/IDF 카탈로그"}</p>
          <h2 class="heading-lg" id="feat-2-title">{"64 trees trained on 480 synthetic records." if not is_ko else "합성 레코드 480건으로 학습한 64-트리 분류기."}</h2>
          <p class="serif-prose">
            {"The corpus generator covers 48 fixture families across C, C++17, Rust, Go, TypeScript, Verilog and SystemVerilog. It generates the log strings and run counts as test inputs. Grouped five-fold scores on these fixtures were AUROC " + auroc_s + ", F1 " + f1_s + ", precision " + prec_s + " and recall " + rec_s + ". The one-line rule has_static_invariant == 1 or repro_passes == 1 also scores 456 of 480, but not the same 456: the model and the rule are both correct on " + str(CV_BOTH_CORRECT) + " records and differ on " + str(CV_DIFFER) + " (" + str(CV_DIFFER // 2) + " that only the model gets right, " + str(CV_DIFFER // 2) + " that only the rule gets right). On the 48 guarded-hold records the ground-truth label is excluded from the classifier input features, and out-of-fold accuracy was 24 of 48. The public corpus marks those 48 records as TP or FP in case_id and scenario_kind, and neither field is a classifier input." if not is_ko else "코퍼스 생성기는 C, C++17, Rust, Go, TypeScript, Verilog, SystemVerilog의 48개 픽스처 계열을 만듭니다. 로그 문자열과 시행 횟수도 시험 입력으로 생성합니다. 픽스처 계열별 5-폴드 평가 점수는 AUROC " + auroc_s + ", F1 " + f1_s + ", 정밀도 " + prec_s + ", 재현율 " + rec_s + "입니다. 한 줄 규칙 has_static_invariant == 1 or repro_passes == 1도 480건 중 456건을 맞히지만, 같은 456건은 아닙니다. 모델과 규칙이 모두 맞힌 기록은 " + str(CV_BOTH_CORRECT) + "건, 판정이 다른 기록은 " + str(CV_DIFFER) + "건입니다(모델만 맞힌 " + str(CV_DIFFER // 2) + "건, 규칙만 맞힌 " + str(CV_DIFFER // 2) + "건). guarded-hold 기록 48건에서는 정답 라벨을 분류기 입력 피처에서 제외했고, out-of-fold 정확도는 48건 중 24건이었습니다. 공개 코퍼스의 case_id와 scenario_kind에는 이 48건의 TP/FP 표시가 들어 있으며, 두 필드는 분류기 입력으로 쓰이지 않습니다."}
          </p>
          <div class="editorial-points">
            <p class="editorial-point">
              <strong>{"VC-R02 fail-closed finite check:" if not is_ko else "VC-R02 비유한값 즉시 차단:"}</strong>
              {" Non-finite (NaN / Inf) inputs are refused by every engine: the native core returns -2, Python and JavaScript raise a VC-R02 error." if not is_ko else " NaN/Inf 같은 비유한 입력은 모든 엔진이 거부합니다. 네이티브 코어는 -2를 반환하고, Python과 JavaScript는 VC-R02 오류를 발생시킵니다."}
            </p>
            <p class="editorial-point">
              <strong>{"VCPC 4-scope pattern recall:" if not is_ko else "VCPC 4단계 패턴 카탈로그 회상:"}</strong>
              {" BM25-saturated IDF recall across case_note, team_checklist, control_rule, and charter_invariant scopes." if not is_ko else " case_note, team_checklist, control_rule, charter_invariant 스코프 전체에서 BM25 포화 IDF로 패턴을 회상합니다."}
            </p>
          </div>
        </div>

        <div class="feature-window">
          <div class="mockup-stage">
            <div class="macos-window">
              <div class="macos-titlebar">
                {macos_dots(lang)}
                <div class="macos-title">vericull-gbdt-v4-64t — OOF AUROC {auroc_s} · F1 {f1_s}</div>
                <div class="macos-status">{"Prec " + prec_s + " · Rec " + rec_s if not is_ko else "정밀도 " + prec_s + " · 재현율 " + rec_s}</div>
              </div>
              <div class="router-window-body">
                <div class="band-row">
                  <code class="text-crimson">P(TP) &lt; 0.30</code>
                  <span class="mono text-crimson">ACTION_CULL</span>
                  <code>band 0</code>
                  <span class="text-ash">{"Discard unanchored noise on CPU ($0 model spend)" if not is_ko else "CPU에서 앵커 없는 잡음 폐기 (모델 비용 $0)"}</span>
                </div>
                <div class="band-row">
                  <code class="text-amber">0.30 &le; P &lt; 0.70</code>
                  <span class="mono text-amber">ACTION_QUARANTINE</span>
                  <code>band 1</code>
                  <span class="text-ash">{"Hold guarded paths for review" if not is_ko else "가드 경로를 검토 대상으로 보류"}</span>
                </div>
                <div class="band-row">
                  <code class="text-verdant">P(TP) &ge; 0.70</code>
                  <span class="mono text-verdant">ACTION_ESCALATE</span>
                  <code>band 2</code>
                  <span class="text-ash">{"Escalate findings that meet the evidence checks" if not is_ko else "근거 검사 기준을 충족한 항목을 검토 대상으로 승격"}</span>
                </div>
              </div>
              <div class="window-subbar">
                <span>{"VCSF-36 (4x9 blocks · 640 nodes)" if not is_ko else "VCSF-36 (4x9 블록 · 노드 640개)"}</span>
                <span>{"Brier = " + brier_s + " · 0 fixtures shared across folds" if not is_ko else "Brier = " + brier_s + " · 폴드 간 공유 픽스처 0건"}</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="feature-band" id="canary-wall" aria-labelledby="feat-3-title">
      <div class="wrap feature-grid">
        <div class="feature-copy">
          <p class="eyebrow">{"03 · VC-R04 WILSON 95% LOWER-BOUND GATE &amp; VCVD SEALS" if not is_ko else "03 · VC-R04 Wilson 95% 하한 게이트 &amp; VCVD 봉인"}</p>
          <h2 class="heading-lg" id="feat-3-title">{"Require Wilson 95% lower confidence >= 0.50 across >= 4 runs before S4 impact." if not is_ko else "최소 4회 실행과 Wilson 95% 신뢰하한 >= 0.50을 충족해야 S4 파급으로 확정합니다."}</h2>
          <p class="serif-prose">
            {"A single 1/6 race crash (Wilson lower bound 0.0301 in CASE-04) is mechanically capped at S2_CORRUPT, whereas 9/10 deterministic UMEM overwrites in CASE-05 (Wilson lower bound 0.5958 >= 0.50) earn VERIFIED_DETERMINISTIC_IMPACT." if not is_ko else "1/6 단발성 경합 크래시(CASE-04, Wilson 하한 0.0301)는 S2_CORRUPT로 자동 제한되며, 9/10 결정론적 UMEM 덮어쓰기(CASE-05, Wilson 하한 0.5958 >= 0.50)만 VERIFIED_DETERMINISTIC_IMPACT 판정을 받습니다."}
          </p>
        </div>

        <div class="feature-window">
          <div class="mockup-stage">
            <div class="macos-window">
              <div class="macos-titlebar">
                {macos_dots(lang)}
                <div class="macos-title">vcvd-seal-ledger — VC-R04 (attempts &ge; 4 &amp; wilson_lower &ge; 0.50)</div>
                <div class="macos-status">{"5/5 SIGNED V4" if not is_ko else "5/5 서명 V4"}</div>
              </div>
              <div class="boot-window-body">
                <div class="ledger-scroll" role="region" aria-label="{"VCVD seal table" if not is_ko else "VCVD 봉인 표"}">
                  <table class="seal-ledger" aria-label="{"Pinned VCVD 64-bit seals for all five v4 reference dossiers" if not is_ko else "v4 참조 사건 기록 5건의 고정 VCVD 64비트 봉인"}">
                    <thead>
                      <tr>
                        <th>{"DOSSIER" if not is_ko else "사건 기록"}</th>
                        <th>{"CLAIMS" if not is_ko else "클레임"}</th>
                        <th>{"RUNS" if not is_ko else "시행"}</th>
                        <th>{"STAGE" if not is_ko else "단계"}</th>
                        <th>{"VCVD 64-BIT SEAL" if not is_ko else "VCVD 64비트 봉인"}</th>
                      </tr>
                    </thead>
                    <tbody>
{seal_rows}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="rates-section" id="open-source" aria-labelledby="oss-title">
      <div class="wrap rates-layout">
        <div>
          <p class="eyebrow">{"04 · OPEN-SOURCE DISTRIBUTIONS · MIT OR APACHE-2.0" if not is_ko else "04 · 오픈소스 배포본 · MIT OR APACHE-2.0"}</p>
          <h2 class="heading-lg" id="oss-title">{"Open-source CLI and native SDK." if not is_ko else "오픈소스 CLI와 네이티브 SDK."}</h2>
          <p class="serif-prose">
            {"Every component of Vericull v5.0 — include/vericull_core.h, native/vericull_core.cpp, the vericull Python package, the 480-record corpus, and all 5 Suite services — is dual-licensed under " if not is_ko else "Vericull v5.0의 모든 구성요소(include/vericull_core.h, native/vericull_core.cpp, vericull Python 패키지, 480건 코퍼스, Suite 5대 서비스 전체)는 "}
            <a href="/LICENSE.txt"><code>MIT OR Apache-2.0</code></a>
            {"." if not is_ko else " 듀얼 라이선스로 공개됩니다."}
          </p>
          <p class="legal-micro">
            {"Open-source steward: RISCON Co., Ltd. (" + hangul("주식회사 리스콘", lang) + " · Busan, Republic of Korea). Conceptual lineage acknowledgement: " if not is_ko else "오픈소스 관리 주체: RISCON Co., Ltd.(주식회사 리스콘) · 대한민국 부산. 개념적 계보 고지: "}<code>Copyright (c) 2026 0 Labs</code> (<a href="https://github.com/0sec-labs/0" target="_blank" rel="noopener noreferrer"><code>github.com/0sec-labs/0</code></a>, <code>MIT OR Apache-2.0</code>); {"see" if not is_ko else "자세한 내용은"} <a href="/THIRD_PARTY_NOTICES.txt"><code>/THIRD_PARTY_NOTICES.txt</code></a>{"." if not is_ko else "를 참고하세요."}
          </p>
        </div>

        <div class="rate-stack">
          <article class="rate-row" aria-labelledby="dist-ci">
            <div>
              <p class="eyebrow">PIP INSTALL . · PYTHON3 -I · GITHUB ACTIONS</p>
              <h3 class="heading" id="dist-ci">{"11-Subcommand CLI & Public Edge CI Key" if not is_ko else "11-서브커맨드 CLI & 무료 Edge CI 키"}</h3>
              <p class="rate-price mt-12">MIT / Apache-2.0 <span class="body-sm">{"· Free" if not is_ko else "· 무료"}</span></p>
              <p class="rate-price-sub">{"Unlimited offline runs + free 500-call / 30-day vc_oss_ Edge signing keys" if not is_ko else "무제한 오프라인 실행 + 30일 500회 무료 vc_oss_ Edge 서명 키"}</p>
              <div class="cta-row">
                <a class="btn btn-secondary btn-compact" href="{p}/pilot/?scope=ci-gate">{"Mint Free CI Key →" if not is_ko else "무료 CI 키 발급 →"}</a>
              </div>
            </div>
            <ul class="rate-deliverables">
              <li>{L('+ <code>pip install .</code> &rarr; <code>vericull</code> CLI (verify and adjudicate on the standard library; <code>keygen</code> and <code>sign</code> need <code>cryptography</code>)', '+ <code>pip install .</code> &rarr; <code>vericull</code> CLI (검증·판정은 표준 라이브러리만, <code>keygen</code>·<code>sign</code>은 <code>cryptography</code> 필요)')}</li>
              <li>{L('+ 7-mode lexical <code>VCND</code> sweeps across up to 32 byte-span claims', '+ 최대 32개 바이트 구간 클레임을 7-모드 렉서 <code>VCND</code>로 검사')}</li>
              <li>{L('+ Offline <code>keygen</code>, <code>sign</code>, and <code>verify</code> RFC 8032 Ed25519 commands', '+ 오프라인 <code>keygen</code>, <code>sign</code>, <code>verify</code> RFC 8032 Ed25519 명령')}</li>
            </ul>
          </article>

          <article class="rate-row" aria-labelledby="dist-suite">
            <div>
              <p class="eyebrow">{"AUDIT · ARENA · RTL · ROUTER · MEMORY" if not is_ko else "감사 · 아레나 · RTL · 라우터 · 기억"}</p>
              <h3 class="heading" id="dist-suite">{"Vericull 5-Service Verification Suite" if not is_ko else "Vericull 5대 통합 검증 서비스"}</h3>
              <p class="rate-price mt-12">MIT / Apache-2.0 <span class="body-sm">{"· Suite v4" if not is_ko else "· 스위트 v4"}</span></p>
              <p class="rate-price-sub">{"Same receipts from the offline CLI and the hosted /api/v1/suite/* endpoints on the shipped presets and pinned counterexamples" if not is_ko else "배포 프리셋과 고정 반례를 입력하면 오프라인 CLI와 호스팅 API /api/v1/suite/*가 동일한 영수증을 발급합니다"}</p>
              <div class="cta-row">
                <a class="btn btn-primary btn-compact" href="{p}/suite/">{"Launch 5-Service Workbench" if not is_ko else "5대 서비스 워크벤치 열기"}</a>
              </div>
            </div>
            <ul class="rate-deliverables">
              <li>{L('+ Mechanized Audit Gate &amp; 1-Person ASI Red-Team Arena', '+ 기계식 감사 게이트 &amp; 1인 ASI 레드팀 아레나')}</li>
              <li>{L('+ Corvel Dry-Lab RTL Checks (Verilog / SystemVerilog)', '+ Corvel Dry-Lab RTL 검사 (Verilog / SystemVerilog)')}</li>
              <li>{L('+ Cost-Aware Triage Router (panel cost estimate, no model call) &amp; Post-Mortem Memory Promoter', '+ 비용 인지형 트리아지 라우터 (패널 비용 추정, 모델 호출 없음) &amp; 사후강평 기억 승격기')}</li>
            </ul>
          </article>

          <article class="rate-row" aria-labelledby="dist-sdk">
            <div>
              <p class="eyebrow">{"MACOS .DYLIB · LINUX .SO · REPRODUCIBLE CORPUS" if not is_ko else "MACOS .DYLIB · LINUX .SO · 재현 가능한 코퍼스"}</p>
              <h3 class="heading" id="dist-sdk">{"Native C11/C++17 & Corpus SDK v5" if not is_ko else "네이티브 C11/C++17 & 코퍼스 SDK v5"}</h3>
              <p class="rate-price mt-12">MIT / Apache-2.0 <span class="body-sm">{"· Source Tarball" if not is_ko else "· 소스 아카이브"}</span></p>
              <p class="rate-price-sub">{"Checked after extraction with make test, the command on Downloads; make corpus train test also rebuilds the corpus and the 64-tree model before the same test" if not is_ko else "압축 해제 후 내려받기와 같은 make test로 확인합니다. make corpus train test는 코퍼스와 64-트리 모델을 다시 만든 뒤 같은 시험을 돌립니다"}</p>
              <div class="cta-row">
                <a class="btn btn-secondary btn-compact" href="{p}/downloads/">{"Download OSS SDK v5 →" if not is_ko else "OSS SDK v5 다운로드 →"}</a>
              </div>
            </div>
            <ul class="rate-deliverables">
              <li>+ <code>include/vericull_core.h</code> &amp; <code>native/vericull_core.cpp</code> (<code>-Werror</code>)</li>
              <li>{L('+ Synthetic benchmark (<code>corpus/vericull_benchmark_v4.jsonl</code>)', '+ 합성 벤치마크 (<code>corpus/vericull_benchmark_v4.jsonl</code>)')}</li>
              <li>{L('+ Optional public registry of self-declared deployments (<code>VC-OSS-...</code>)', '+ 자체 신고한 배포 환경의 선택적 공개 레지스트리 (<code>VC-OSS-...</code>)')}</li>
            </ul>
          </article>
        </div>
      </div>
    </section>

    <section class="colophon-section" id="verify-offline" aria-labelledby="colophon-title">
      <div class="wrap">
        <div class="colophon-panel">
          <div>
            <p class="eyebrow">{"ZERO-DEPENDENCY OFFLINE AUDIT · SIMUL EDITION 24" if not is_ko else "의존성 없는 오프라인 감사 · SIMUL 에디션 24"}</p>
            <h2 class="heading" id="colophon-title">{"Recompute the five reference verdicts and check their Ed25519 signatures with stdlib Python." if not is_ko else "표준 라이브러리 Python만으로 참조 사건 기록 5건의 판정을 다시 계산하고 Ed25519 서명을 검증할 수 있습니다."}</h2>
            <div class="terminal-bar" role="region" aria-label="{"Standalone Python verification command" if not is_ko else "독립 실행 Python 검증 명령"}">
              <span class="terminal-prompt">$</span>
              <span>python3 -I vericull_verify.py forensic-dossiers.json --key {pubkey} --bundle-hash {bundle_sha}</span>
            </div>
            <div class="cta-row">
              <a class="btn btn-primary btn-compact" href="/data/forensic-dossiers.json" download="forensic-dossiers.json">{"Download forensic-dossiers.json" if not is_ko else "forensic-dossiers.json 다운로드"}</a>
              <a class="btn btn-secondary btn-compact" href="/verify/vericull_verify.py" download="vericull_verify.py">{"Download vericull_verify.py" if not is_ko else "vericull_verify.py 다운로드"}</a>
            </div>
            <p class="legal-micro">
              {L('Vericull is edition 24 of <a href="https://simul.risconlabs.com" target="_blank" rel="noopener noreferrer">SIMUL</a>, an unstaffed orchestrated open-source project built by <code>simul.risconlabs.com</code>. Released under <a href="/LICENSE.txt"><code>MIT OR Apache-2.0</code></a>, with conceptual lineage attribution to <code>Copyright (c) 2026 0 Labs</code> (<a href="https://github.com/0sec-labs/0" target="_blank" rel="noopener noreferrer"><code>github.com/0sec-labs/0</code></a>) in <a href="/THIRD_PARTY_NOTICES.txt"><code>/THIRD_PARTY_NOTICES.txt</code></a>.', 'Vericull은 <a href="https://simul.risconlabs.com" target="_blank" rel="noopener noreferrer">SIMUL</a>의 에디션 24입니다. <code>simul.risconlabs.com</code>이 구축한 오픈소스 프로젝트이며, 상주 인력 없이 오케스트레이션 방식으로 운영합니다. <a href="/LICENSE.txt"><code>MIT OR Apache-2.0</code></a> 라이선스로 배포합니다. 개념적 계보는 <code>Copyright (c) 2026 0 Labs</code>(<a href="https://github.com/0sec-labs/0" target="_blank" rel="noopener noreferrer"><code>github.com/0sec-labs/0</code></a>)에 있으며, 해당 표기는 <a href="/THIRD_PARTY_NOTICES.txt"><code>/THIRD_PARTY_NOTICES.txt</code></a>에 수록했습니다.')}
            </p>
          </div>

          <div>
            <p class="eyebrow">{f"PINNED ARTIFACT &amp; SOURCE DIGESTS ({manifest['released_on']} · v{manifest['version']} FROZEN BASELINE)" if not is_ko else f"고정한 산출물·소스 다이제스트 ({manifest['released_on']} · v{manifest['version']} 고정 기준판)"}</p>
            <dl class="digest-dl">
              <dt>{"Ed25519 pubkey" if not is_ko else "Ed25519 공개키"}</dt>
              <dd>{pubkey}</dd>
              <dt>{"Key fingerprint" if not is_ko else "키 지문"}</dt>
              <dd>{fp}</dd>
              <dt>{"Bundle digest" if not is_ko else "번들 다이제스트"}</dt>
              <dd>{bundle_sha}</dd>
              <dt>vericull_verify.py</dt>
              <dd>{verify_sha}</dd>
              <dt>{"Native C/C++ src" if not is_ko else "네이티브 C/C++ 소스"}</dt>
              <dd>{native_sha}</dd>
              <dt>GBDT v4 (64t)</dt>
              <dd>{gbdt_sha}</dd>
              <dt>{"Benchmark v4" if not is_ko else "벤치마크 v4"}</dt>
              <dd>{corpus_sha}</dd>
            </dl>
            <p class="legal-micro" id="bundle-digest-note">{bundle_digest_note(lang, manifest, dossiers_doc)}</p>
          </div>
        </div>
      </div>
    </section>
  </main>

{footer_block(lang, "/", "/ko/")}

  <script type="application/json" id="vc-trust">{trust_json}</script>
  <script type="application/json" id="vc-strings">
{strings_json}
  </script>
  <script type="module" src="/scripts/verifier.js"></script>
  <script type="module" src="/scripts/codex.js"></script>
</body>
</html>
"""


# Run-time labels of the suite workbench (suite.js). English values are what the page has always shown.
SUITE_UI = {
    "en": {
        "auditVerdict": "AUDIT BATCH · {gold} GOLD · {culled} CULLED · {hold} HOLD",
        "auditKpi": ["EVENTS AUDITED", "GOLD VERIFIED", "LEXICAL SHADOW CULLED", "UNVERIFIABLE HOLD"],
        "auditHead": ["EVENT ID", "EDITION", "DISPOSITION", "CLAIMS", "SWEEP FNV-1A64"],
        "arenaKpi": ["EPISODE EDITION", "BYPASS TRIALS", "WILSON 95% CI", "VC-R04 QUORUM"],
        "arenaMet": "MET (>=4 & >=0.50)",
        "arenaCapped": "CAPPED",
        "arenaHead": ["TRIAL", "BYPASS", "CANARY OFFSET", "GUARD ABSENT", "SWEEP"],
        "yes": "YES",
        "no": "NO",
        "rtlKpi": ["MODULE / CLAIMS", "CLOCKED / RESET", "WIDE CONSTANT COMPARISONS", "REPORTED REGRESSION WILSON"],
        "rtlHead": ["CLAIM #", "ACTIVE OFFSET", "INACTIVE SHADOW", "LATCH RISK", "SWEEP"],
        "rtlClaim": "Claim #{n}",
        "rtlAbsent": "absent (-1)",
        "rtlNone": "none",
        "rtlClaimHead": ["CLAIM #", "OUTCOME", "ACTIVE OFFSET", "INACTIVE SHADOW", "SWEEP"],
        "rtlSpanInvalid": "FAIL · invalid span (outside the source)",
        "rtlPositivePass": "PASS · found in active code",
        "rtlPositiveFail": "FAIL · not found in active code",
        "rtlAbsentVerified": "PASS · verified absent from active code",
        "rtlAbsentFail": "FAIL · present in active code",
        "rtlLexerAmbiguous": "FAIL · source cannot be lexed safely",
        "rtlNotChecked": "NOT CHECKED · no per-claim result",
        "rtlNotApplicable": "n/a",
        "rtlLatchKpi": "MODULE TELEMETRY · LATCH RISK",
        "routeVerdict": "SAVED {pct}% · ${naive} → ${routed}",
        "routeKpi": ["FRONTIER PANEL", "CPU CULLED / PROVED", "ESCALATED TO PANEL", "COST REDUCTION"],
        "routePanel": "{models} models · {alerts} alerts",
        "routeCulled": "{culled} culled · {proved} proved",
        "routeCost": "{pct}% (cap ${cap})",
        "routeHead": ["CASE ID", "LANE", "P(64T)", "NAIVE USD", "ROUTED USD"],
        "memVerdict": "PROMOTED {n} CHARTER RULE(S) · {k} HOLDOUT ISOLATED",
        "memKpi": ["INCIDENTS INGESTED", "HOLDOUT ISOLATED", "PROMOTED RULES", "CATALOG SNAPSHOT"],
        "memRules": "{n} rules",
        "memHead": ["RULE ID", "SCOPE", "CWE", "EPISODES", "CONSOLIDATED TOKENS"],
    },
    "ko": {
        "auditVerdict": "감사 일괄 처리 · GOLD {gold}건 · CULLED {culled}건 · HOLD {hold}건",
        "auditKpi": ["감사한 이벤트", "GOLD 검증", "렉서 그림자 기각", "검증 불가 보류"],
        "auditHead": ["이벤트 ID", "에디션", "처분", "클레임", "스윕 FNV-1A64"],
        "arenaKpi": ["에피소드 에디션", "우회 시도", "Wilson 95% 신뢰구간", "VC-R04 기준"],
        "arenaMet": "충족 (>=4 & >=0.50)",
        "arenaCapped": "제한됨",
        "arenaHead": ["시행", "우회", "카나리 오프셋", "가드 부재", "스윕"],
        "yes": "예",
        "no": "아니오",
        "rtlKpi": ["모듈 / 클레임", "클록 / 리셋", "넓은 상수 비교", "보고된 회귀 Wilson"],
        "rtlHead": ["클레임 #", "활성 오프셋", "비활성 그림자", "래치 위험", "스윕"],
        "rtlClaim": "클레임 #{n}",
        "rtlAbsent": "부재 (-1)",
        "rtlNone": "없음",
        "rtlClaimHead": ["클레임 #", "결과", "활성 오프셋", "비활성 그림자", "스윕"],
        "rtlSpanInvalid": "실패 · 잘못된 구간 (소스 범위 밖)",
        "rtlPositivePass": "통과 · 활성 코드에서 발견",
        "rtlPositiveFail": "실패 · 활성 코드에서 찾지 못함",
        "rtlAbsentVerified": "통과 · 활성 코드에 없음을 확인",
        "rtlAbsentFail": "실패 · 활성 코드에 있음",
        "rtlLexerAmbiguous": "실패 · 소스를 안전하게 어휘 분석할 수 없음",
        "rtlNotChecked": "확인 안 됨 · 클레임별 결과 없음",
        "rtlNotApplicable": "해당 없음",
        "rtlLatchKpi": "모듈 텔레메트리 · 래치 위험",
        "routeVerdict": "절감 {pct}% · ${naive} → ${routed}",
        "routeKpi": ["프론티어 패널", "CPU 기각 / 검증", "패널로 승격", "비용 절감"],
        "routePanel": "모델 {models}개 · 경보 {alerts}건",
        "routeCulled": "기각 {culled}건 · 검증 {proved}건",
        "routeCost": "{pct}% (상한 ${cap})",
        "routeHead": ["사례 ID", "경로", "P(64T)", "전체 패널 USD", "라우팅 후 USD"],
        "memVerdict": "헌장 규칙 {n}건 승격 · 홀드아웃 {k}건 격리",
        "memKpi": ["수집한 사건", "격리한 홀드아웃", "승격한 규칙", "카탈로그 현황"],
        "memRules": "규칙 {n}건",
        "memHead": ["규칙 ID", "범위", "CWE", "에피소드", "통합 토큰"],
    },
}


def render_suite(lang: str, manifest: dict, pretendard_href: str) -> str:
    is_ko = lang == "ko"
    pubkey = manifest["ed25519_public_key_hex"]
    meta_obj = {
        "pubKeyHex": pubkey,
        "verifiedPrefix": "Ed25519 영수증 검증됨" if is_ko else "ED25519 RECEIPT VERIFIED",
        "unsignedPrefix": "로컬 평가 완료 (미서명 편집)" if is_ko else "LOCAL EVALUATION (UNSIGNED EDIT)",
        "receiptPending": "영수증 확인 중 · 현재 입력의 결과를 다시 계산하고 있습니다" if is_ko else "RECEIPT CHECK PENDING · recomputing the result for the current input",
        "clickEdgeHint": "‘Edge 실행·서명’ 클릭 시 서명 발급" if is_ko else "click “Execute & Sign on Edge” to mint signature",
        "loading": "불러오는 중…" if is_ko else "Loading…",
        "loadError": "참조 데이터(forensic-dossiers.json)를 불러오지 못했습니다" if is_ko else "Could not load the reference data (forensic-dossiers.json)",
        "loadErrorNext": "연결을 확인한 뒤 다시 불러오세요." if is_ko else "Check your connection, then reload.",
        "reloadBtn": "다시 불러오기" if is_ko else "Reload data",
        "apiNext": "로컬 즉시 평가는 Edge API 없이 사용할 수 있습니다. 연결을 확인한 뒤 다시 시도하세요." if is_ko else "Local evaluation does not need the Edge API. Check your connection and try again.",
        "apiUnreachableNet": "Edge API에 연결하지 못했습니다 (응답 없음)" if is_ko else "Could not reach the Edge API (no response)",
        "apiUnreachableHttp": "Edge API에 연결하지 못했습니다 (HTTP {status})" if is_ko else "Could not reach the Edge API (HTTP {status})",
        "receiptRejected": "Edge 영수증이 Ed25519 또는 SHA-256 검증을 통과하지 못해 반영하지 않았습니다" if is_ko else "The Edge receipt failed its Ed25519 or SHA-256 check and was not applied",
        "actionEdgeOk": "Edge 영수증을 확인했습니다." if is_ko else "Edge receipt verified.",
        "signStale": "서명을 요청한 뒤 입력이 바뀌어 응답을 반영하지 않았습니다. 다시 서명하세요." if is_ko else "The input changed after the signing request, so the reply was not applied. Sign again.",
        "edUnsupportedTitle": "이 브라우저에서는 검증할 수 없음" if is_ko else "CANNOT VERIFY IN THIS BROWSER",
        "edUnsupportedBody": "이 브라우저는 Ed25519를 지원하지 않습니다. CLI로 영수증을 검증하세요: python3 -I vericull_verify.py" if is_ko else "This browser does not support Ed25519. Verify the receipt with the CLI: python3 -I vericull_verify.py",
        "signingBusy": "Edge 서명 중…" if is_ko else "Signing on Edge…",
        "errorPrefix": "오류" if is_ko else "Error",
        "ui": SUITE_UI["ko" if is_ko else "en"],
        "services": {
            "audit": {
                "shortTag": "감사" if is_ko else "AUDIT",
                "badge": "근거 구간" if is_ko else "EVIDENCE SPANS",
                "navLabel": SUITE_SERVICE_LABELS["audit"][lang],
                "title": "Vericull 기계식 감사 게이트" if is_ko else "Vericull Mechanized Audit Gate",
                "description": (
                    "제출된 의사결정 기록의 근거 구간과 명시된 한도를 확인합니다. 판정과 제출 근거를 영수증으로 대조할 수 있습니다."
                    if is_ko
                    else "Checks the cited spans and stated limits in submitted decision records. Receipts link each result to the submitted evidence."
                ),
            },
            "arena": {
                "shortTag": "아레나" if is_ko else "ARENA",
                "badge": "승인 로그" if is_ko else "APPROVAL TRACES",
                "navLabel": SUITE_SERVICE_LABELS["arena"][lang],
                "title": "Vericull 1인 ASI 레드팀 아레나" if is_ko else "Vericull 1-Person ASI Red-Team Arena",
                "description": SUITE_SERVICE_SUMMARIES["arena"][lang],
            },
            "rtl-prove": {
                "shortTag": "RTL" if is_ko else "RTL",
                "badge": "CORVEL",
                "navLabel": SUITE_SERVICE_LABELS["rtl-prove"][lang],
                "title": "Corvel Dry-Lab RTL 검사" if is_ko else "Corvel Dry-Lab RTL Checks",
                "description": (
                    "Verilog/SystemVerilog의 활성 소스 구간과 구조상 위험 패턴을 검사합니다. 보고된 회귀 횟수가 정족 기준(quorum)을 충족하는지 평가합니다."
                    if is_ko
                    else "Checks active source spans and structural warning patterns in Verilog/SystemVerilog. It evaluates the reported regression counts against a quorum."
                ),
            },
            "route-budget": {
                "shortTag": "라우터" if is_ko else "ROUTER",
                "badge": "비용 추정" if is_ko else "COST ESTIMATE",
                "navLabel": SUITE_SERVICE_LABELS["route-budget"][lang],
                "title": "Vericull 비용 인지형 트리아지 라우터" if is_ko else "Vericull Cost-Aware Triage Router",
                "description": (
                    "VCSF-36 점수로 검토 범위를 정합니다. 입력한 토큰 예산과 모델 단가로 후보별 패널 검토 비용을 추정합니다."
                    if is_ko
                    else "Routes findings by VCSF-36 score and estimates panel review costs from supplied token budgets and model rates."
                ),
            },
            "memory-promote": {
                "shortTag": "기억" if is_ko else "MEMORY",
                "badge": "VCPC 4-스코프" if is_ko else "VCPC 4-SCOPE",
                "navLabel": SUITE_SERVICE_LABELS["memory-promote"][lang],
                "title": "Vericull 사후강평 기억 승격기" if is_ko else "Vericull Post-Mortem Memory Promoter",
                "description": (
                    "여러 사건에 반복해 나타나는 공통 토큰을 4단계 VCPC 헌장 불변량으로 승격합니다. 개발 레인 밖의 에피소드와 반복된 증거는 제외합니다."
                    if is_ko
                    else "Promotes recurring incident token intersections into 4-scope VCPC charter invariants. Episodes outside the development lane and repeated evidence are left out."
                ),
            },
        },
    }
    meta_json = json.dumps(meta_obj, ensure_ascii=False, indent=2)
    title = (
        "Vericull 5대 통합 검증 스위트 워크벤치 — 감사·아레나·RTL·라우터·기억 승격기"
        if is_ko
        else "Vericull 5-Service Verification Suite Workbench — Audit, Arena, RTL, Router & Memory"
    )
    desc = (
        f"Vericull v{release_line()}(브라우저 코어 {core_version()})의 브라우저 ES 모듈과 실시간 Edge Ed25519 서명(/api/v1/suite/*)으로 동작하는 대화형 5대 서비스 결정론 워크벤치."
        if is_ko
        else f"Interactive 5-service deterministic workbench powered by Vericull v{release_line()} (browser core {core_version()}) in-browser ES modules and live Edge Ed25519 signing (/api/v1/suite/*)."
    )

    return f"""{head_block(lang, title, desc, "/suite/", "/ko/suite/", pretendard_href)}
{nav_block(lang, "suite", "/suite/" if is_ko else "/ko/suite/")}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="suite-page-title">
      <div class="wrap">
        <h1 class="subpage-title" id="suite-page-title">{"Five deterministic checking services with one signed receipt format." if not is_ko else "서명 영수증 형식 하나를 공유하는 5대 결정론적 검사 서비스."}</h1>
        <p class="serif-lead">
          {"Each service starts with a synthetic example. Edit its JSON or Verilog to check a result in the browser or request a signed receipt from Edge." if not is_ko else "각 서비스는 합성 예제로 시작합니다. JSON 또는 Verilog 입력을 편집해 브라우저에서 결과를 확인하거나 Edge에 서명 영수증을 요청할 수 있습니다."}
        </p>
      </div>
    </section>

    <section class="releases-band" aria-label="{"Interactive 5-Service Workbench" if not is_ko else "5대 서비스 대화형 워크벤치"}">
      <div class="wrap">
        <div class="mockup-stage" id="suite-workbench">
          <div class="macos-window">
            <div class="macos-titlebar">
              {macos_dots(lang)}
              <div class="macos-title" id="suite-service-badge">{"AUDIT" if not is_ko else "감사"} · VERICULL-SUITE-V4</div>
              <div class="macos-status" id="suite-endpoint-label">POST /api/v1/suite/audit</div>
            </div>

            <div class="ide-shell">
              <div class="ide-sidebar">
                <div>
                  <div class="ide-sidebar-head">
                    <span>{"5 VERIFICATION SERVICES" if not is_ko else "5대 검증 서비스"}</span>
                    <span>v{release_line()} · core {core_version()}</span>
                  </div>
                  <div class="queue-list" id="suite-tab-list" role="tablist" aria-orientation="vertical" aria-label="{"Vericull 5 services" if not is_ko else "Vericull 5대 서비스"}"></div>
                </div>
                <div class="ide-sidebar-foot">
                  {"CLI parity: " if not is_ko else "CLI 동일 실행: "}
                  <code id="suite-cli-snippet">python3 -I vericull_cli.py audit --preset default</code>
                </div>
              </div>

              <div class="ide-center" id="suite-panel" role="tabpanel" aria-label="{"Service workbench" if not is_ko else "서비스 워크벤치"}">
                <div class="ide-case-brief">
                  <h2 class="ide-case-title" id="suite-service-title">{"Loading…" if not is_ko else "불러오는 중…"}</h2>
                  <p class="ide-case-summary" id="suite-service-desc"></p>
                </div>

                <div class="ide-editor-wrap">
                  <div class="rtl-preset-row" id="suite-rtl-subbar" role="group" aria-label="{"RTL presets" if not is_ko else "RTL 프리셋"}" hidden></div>
                  <div class="editor-caption-row">
                    <label for="suite-json-input">{"SERVICE INPUT PAYLOAD (EDITABLE JSON)" if not is_ko else "서비스 입력 페이로드 (실시간 편집 JSON)"}</label>
                    <span>RFC 8785 JCS</span>
                  </div>
                  <textarea class="sarif-textarea" id="suite-json-input" spellcheck="false"></textarea>
                </div>

                <div class="ide-actionbar">
                  <span class="mono text-ash">{"WebCrypto + Python + Edge · same receipts on presets" if not is_ko else "WebCrypto + Python + Edge · 프리셋에서 같은 영수증"}</span>
                  <div class="ide-btn-pair">
                    <button type="button" class="btn btn-secondary btn-compact" id="suite-local-btn">{"Evaluate Locally" if not is_ko else "로컬 즉시 평가"}</button>
                    <button type="button" class="btn btn-primary btn-compact" id="suite-edge-btn">{"Execute & Sign on Edge" if not is_ko else "Edge 실행·서명"}</button>
                    <button type="button" class="btn btn-secondary btn-compact" id="suite-reset-btn">{"Reset Preset" if not is_ko else "프리셋 초기화"}</button>
                  </div>
                  <span class="mono text-ash" id="suite-action-status" role="status"></span>
                </div>
              </div>

              <div class="ide-right">
                <div class="verdict-header-box">
                  <div class="mono text-ash">{"DETERMINISTIC SUITE VERDICT" if not is_ko else "결정론적 스위트 판정"}</div>
                  <div class="verdict-state-line" id="suite-verdict-line" role="status">—</div>
                </div>

                <div class="suite-kpi-grid" id="suite-kpi-grid"></div>

                <div class="ledger-scroll" role="region" aria-label="{"Service result table" if not is_ko else "서비스 결과 표"}">
                  <table class="seal-ledger" aria-label="{"Service item breakdown" if not is_ko else "서비스 항목별 결과"}">
                    <thead id="suite-detail-head"></thead>
                    <tbody id="suite-detail-body"></tbody>
                  </table>
                </div>

                <div class="receipt-banner" id="suite-receipt-banner" role="status"></div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  </main>

{footer_block(lang, "/suite/", "/ko/suite/")}

  <script type="application/json" id="vc-suite-meta">
{meta_json}
  </script>
  <script type="module" src="/scripts/suite.js"></script>
</body>
</html>
"""


def render_docs(lang: str, manifest: dict, dossiers_doc: dict, pretendard_href: str) -> str:
    is_ko = lang == "ko"

    def L(en: str, ko: str) -> str:
        return ko if is_ko else en

    cv = manifest["gbdt_cv_metrics"]
    canonical_receipt = html.escape(build_canonical_record_string(dossiers_doc["dossiers"][0]))
    header = (SITE / "include/vericull_core.h").read_text(encoding="utf-8")
    macros = header[header.index("#define VERICULL_ABI_VERSION"):].split("\n\n", 1)[0]
    signature = header[header.index("int32_t vericull_adjudicate("):].split("\n);", 1)[0] + "\n);"
    abi_version = macros.splitlines()[0].split()[-1].removesuffix("u")
    abis = abi_facts()
    if abis["abi"] != abi_version:
        raise ValueError("docs ABI excerpt and abi_facts() disagree")
    abi_excerpt = html.escape(macros + "\n\n" + signature)
    title = (
        "기술 사양, VCSF-36 분류기, 5대 스위트 API 및 C11 ABI — Vericull v5.0"
        if is_ko
        else "Technical Docs, VCSF-36 Classifier, 5-Service API & C11 ABI — Vericull v5.0"
    )
    desc = (
        "Vericull v5.0 오픈소스 사양서: 7-모드 렉서 아호-코라식 바이트 클레임, VCSF-36 64-트리 GBDT, VCPC 4-스코프 카탈로그, VC-R04 Wilson 게이트, Edge REST 엔드포인트 14개, C11 ABI."
        if is_ko
        else "Open-source specification for Vericull v5.0: 7-mode lexical Aho-Corasick claims, VCSF-36 64-tree GBDT, VCPC 4-scope catalog, VC-R04 Wilson gate, 14 Edge REST endpoints, and C11 ABI."
    )
    return f"""{head_block(lang, title, desc, "/docs/", "/ko/docs/", pretendard_href)}
{nav_block(lang, "docs", "/docs/" if is_ko else "/ko/docs/")}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="docs-title">
      <div class="wrap">
        <p class="eyebrow">{"OPEN-SOURCE SPECIFICATION · " if not is_ko else "오픈소스 사양 · "}<span class="ember-inline">{f"VERICULL v{release_line()} · ENGINE PARITY ON THE v{core_version()} FROZEN CORE (MIT OR APACHE-2.0)" if not is_ko else f"Vericull v{release_line()} · v{core_version()} 고정 코어 엔진 간 일치 (MIT OR APACHE-2.0)"}</span></p>
        <h1 class="subpage-title" id="docs-title">{"7-mode lexical wire formats, VCSF-36 64-tree classifier, and C11 native ABI." if not is_ko else "7-모드 렉서 와이어 포맷, VCSF-36 64-트리 분류기 및 C11 네이티브 ABI."}</h1>
        <p class="serif-lead">
          {"The C11/C++17, Python and JavaScript engines share the claim, model and verdict specifications. The CLI and WebCrypto implementations verify Ed25519 receipts." if not is_ko else "C11/C++17, Python, JavaScript 엔진은 클레임과 모델, 판정 규격을 공유합니다. CLI와 WebCrypto는 Ed25519 영수증을 검증합니다."}
        </p>
      </div>
    </section>

    <section class="docs-band" aria-label="{"Specification chapters" if not is_ko else "사양 장"}">
      <div class="wrap docs-layout">
        <aside class="docs-toc" aria-label="{"Table of contents" if not is_ko else "목차"}">
          <span class="eyebrow">{"CONTENTS" if not is_ko else "목차"}</span>
          <a href="#sec-vcnd">{"01 · 7-Mode VCND Claims" if not is_ko else "01 · 7-모드 VCND 클레임"}</a>
          <a href="#sec-router">02 · VCSF-36 &amp; VCPC</a>
          <a href="#sec-canary">03 · VC-R04 &amp; VCVD v4</a>
          <a href="#sec-api">{"04 · 14 Edge REST Routes" if not is_ko else "04 · Edge REST 경로 14개"}</a>
          <a href="#sec-abi">{"05 · C11 ABI &amp; Lineage" if not is_ko else "05 · C11 ABI &amp; 계보"}</a>
        </aside>

        <div class="docs-main">
          <article class="docs-section" id="sec-vcnd" aria-labelledby="h-vcnd">
            <p class="eyebrow">{"01 · 7-MODE LEXICAL-MASKED AUTOMATON · MAGIC 0x56434e44" if not is_ko else "01 · 7-모드 렉서 마스킹 오토마톤 · 매직 0x56434e44"}</p>
            <h2 class="heading-lg" id="h-vcnd">{"Byte-exact 7-mode lexical classification up to VERICULL_MAX_CLAIMS = 32." if not is_ko else "VERICULL_MAX_CLAIMS = 32 한도까지 바이트 단위로 정확히 일치하는 7-모드 렉서 분류."}</h2>
            <p class="serif-prose">
              {"Vericull classifies every UTF-8 byte across 7 lexical states: CODE, LINE_COMMENT (supporting backslash-newline splicing), BLOCK_COMMENT, DOUBLE_STRING, bounded SINGLE_CHAR (preserving Rust lifetime parameters like <'a, 'b> while masking '\"' and '\\\\'), Rust r#*\"...\"#* raw strings, and C++11 R\"delim(...)delim\" raw strings." if not is_ko else "Vericull은 모든 UTF-8 바이트를 CODE, LINE_COMMENT(역슬래시 개행 지원), BLOCK_COMMENT, DOUBLE_STRING, 범위 제한 SINGLE_CHAR(Rust 라이프타임 <'a, 'b> 보존 및 '\"' 마스킹), Rust r#*\"...\"#* 원시 문자열, C++11 R\"delim(...)delim\" 원시 문자열의 7개 상태로 분류합니다."}
            </p>
            <div class="mockup-stage">
              <div class="macos-window">
                <div class="macos-titlebar">
                  {macos_dots(lang)}
                  <div class="macos-title">vcnd-v4-claim-schema.json — SARIF 2.1.0 properties.claims</div>
                  {copy_button("code-vcnd", lang)}
                </div>
                <pre class="pre-code" {code_region("code-vcnd", lang)}>{{
  "ruleId": "CWE-362",
  "level": "error",
  "locations": [{{ "physicalLocation": {{ "artifactLocation": {{ "uri": "pkg/raft/lease_renew.go" }} }} }}],
  "properties": {{
    "has_static_invariant": 1,
    "claims": [
      {{ "needle": "lease := node.currentLeasePtr()", "span_start": 0, "span_end": 0, "must_be_absent": 0 }},
      {{ "needle": "lease.expiryUnixNano = proposedDeadline", "span_start": 0, "span_end": 0, "must_be_absent": 0 }},
      {{ "needle": "node.mu.TryLock()", "span_start": 96, "span_end": 310, "must_be_absent": 1 }}
    ]
  }}
}}</pre>
              </div>
            </div>
          </article>

          <article class="docs-section" id="sec-router" aria-labelledby="h-router">
            <p class="eyebrow">{"02 · VCSF-36 64-TREE GBDT &amp; VCPC 4-SCOPE CATALOG" if not is_ko else "02 · VCSF-36 64-트리 GBDT &amp; VCPC 4-스코프 카탈로그"}</p>
            <h2 class="heading-lg" id="h-router">{"36 features (18 from the submitted source and claims, 18 from submitter-reported evidence), fixture-grouped 5-fold CV, and fail-closed float32 math." if not is_ko else "피처 36종(제출된 소스·클레임에서 18종, 제출자가 보고한 증거에서 18종), 픽스처 분리 5-폴드 교차검증 및 Fail-Closed float32 연산."}</h2>
            <p class="serif-prose">
              {"VCSF-36 has 36 features in four blocks of nine: " + vcsf_blocks("en") + ". The grouped five-fold evaluation on 480 synthetic records from 48 fixture families yielded OOF AUROC " + f"{cv['auroc']:.4f}" + " and F1 " + f"{cv['f1']:.4f}" + "." if not is_ko else "VCSF-36의 피처 36개는 네 블록(블록당 9개)으로 구성됩니다: " + vcsf_blocks("ko") + ". 48개 픽스처 계열의 합성 레코드 480건을 묶음 단위로 나눈 5-폴드 평가 결과는 AUROC " + f"{cv['auroc']:.4f}" + ", F1 " + f"{cv['f1']:.4f}" + "입니다."}
            </p>
          </article>

          <article class="docs-section" id="sec-canary" aria-labelledby="h-canary">
            <p class="eyebrow">{"03 · VC-R04 WILSON LOWER-BOUND GATE &amp; VERICULL-VCVD-V4" if not is_ko else "03 · VC-R04 Wilson 하한 게이트 &amp; VERICULL-VCVD-V4"}</p>
            <h2 class="heading-lg" id="h-canary">{"Wilson quorum and the canonical receipt payload." if not is_ko else "Wilson 회귀 기준과 영수증의 정규 직렬화."}</h2>
            <p class="serif-prose">
              {"The dynamic evidence gate requires at least four reported attempts and a Wilson 95% lower bound of 0.50. This signed reference example uses a synthetic fixture." if not is_ko else "동적 증거 판정을 통과하려면 보고된 시행 횟수가 4회 이상이고 Wilson 95% 하한 0.50을 충족해야 합니다. 아래 서명 참조 예시에는 합성 사례를 사용했습니다."}
            </p>
            <div class="mockup-stage">
              <div class="macos-window">
                <div class="macos-titlebar">
                  {macos_dots(lang)}
                  <div class="macos-title">{"VERICULL-VCVD-V4 — Canonical UTF-8 preimage signed by RFC 8032 Ed25519" if not is_ko else "VERICULL-VCVD-V4 — RFC 8032 Ed25519로 서명하는 정규 UTF-8 원문"}</div>
                  {copy_button("code-vcvd", lang)}
                </div>
                <pre class="pre-code" {code_region("code-vcvd", lang)}>{canonical_receipt}</pre>
              </div>
            </div>
          </article>

          <article class="docs-section" id="sec-api" aria-labelledby="h-api">
            <p class="eyebrow">{"04 · 14 EDGE REST ENDPOINTS" if not is_ko else "04 · EDGE REST 엔드포인트 14개"}</p>
            <h2 class="heading-lg" id="h-api">{"Core adjudication, SARIF gating, KV keys, and all 5 Vericull Suite services." if not is_ko else "핵심 판정, SARIF 게이트, KV 키, Vericull Suite 5대 서비스 전체."}</h2>
            <div class="ledger-scroll" role="region" aria-label="{"Edge REST endpoint table" if not is_ko else "Edge REST 엔드포인트 표"}">
              <table class="seal-ledger" aria-label="{"Vericull v5.0 Edge REST endpoints" if not is_ko else "Vericull v5.0 Edge REST 엔드포인트"}">
                <thead>
                  <tr>
                    <th scope="col">{"Method &amp; Path" if not is_ko else "메서드·경로"}</th>
                    <th scope="col">{"Auth" if not is_ko else "인증"}</th>
                    <th scope="col">{"Contract" if not is_ko else "동작"}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr><td>GET /api/v1/health</td><td>{L('Public', '공개')}</td><td>{L(f'Reports <code>version</code> {core_version()} (the v4-compatible core), <code>release_version</code> {worker_release_version()}, 64-tree router facts, pinned bundle digest, 5 suite services &amp; KV status', f'<code>version</code> {core_version()}(v4 호환 코어), <code>release_version</code> {worker_release_version()}, 64-트리 라우터 정보, 고정 번들 다이제스트, 5대 스위트 서비스와 KV 상태를 보고합니다')}</td></tr>
                  <tr><td>POST /api/v1/tokens/issue</td><td>{L('Public', '공개')}</td><td>{L('Issues free 500-call <code>vc_oss_...</code> key (<code>ci-gate</code>, <code>kernel-lab</code>, <code>suite-api</code>)', '500회 무료 <code>vc_oss_...</code> 키를 발급합니다 (<code>ci-gate</code>, <code>kernel-lab</code>, <code>suite-api</code>)')}</td></tr>
                  <tr><td>GET /api/v1/tokens/inspect</td><td>Bearer</td><td>{L('Verifies <code>VERICULL-TOKEN-V4</code> &amp; live <code>quota_remaining</code>', '<code>VERICULL-TOKEN-V4</code>를 검증하고 실시간 <code>quota_remaining</code>을 조회합니다')}</td></tr>
                  <tr><td>POST /api/v1/adjudicate</td><td>{L('Optional Bearer', 'Bearer(선택)')}</td><td>{L('Adjudicates &amp; signs 1 dossier under <code>VERICULL-VCVD-V4</code>', '사건 기록 1건을 판정하고 <code>VERICULL-VCVD-V4</code>로 서명합니다')}</td></tr>
                  <tr><td>POST /api/v1/sarif-gate</td><td>{L('Optional Bearer', 'Bearer(선택)')}</td><td>{"SARIF 2.1.0 결과를 최대 50건까지 검사합니다. 해소되지 않은 결과가 있으면 CI를 통과시키기 전에 검토해야 합니다." if is_ko else "Checks up to 50 SARIF 2.1.0 findings. Unresolved findings require review before CI can pass."}</td></tr>
                  <tr><td>POST /api/v1/suite/audit</td><td>{L('Optional Bearer', 'Bearer(선택)')}</td><td>{L('Service 1: Mechanized Audit Gate (<code>VERICULL-SUITE-V4</code>)', '서비스 1: 기계식 감사 게이트 (<code>VERICULL-SUITE-V4</code>)')}</td></tr>
                  <tr><td>POST /api/v1/suite/arena</td><td>{L('Optional Bearer', 'Bearer(선택)')}</td><td>{L('Checks submitted approval traces for guard markers', '제출된 승인 로그에서 필수 승인 표지를 확인합니다')}</td></tr>
                  <tr><td>POST /api/v1/suite/rtl-prove</td><td>{L('Optional Bearer', 'Bearer(선택)')}</td><td>{L('Checks Verilog/SV source and evaluates reported regression quorum', 'Verilog/SV 소스를 검사하고 보고된 회귀 시행 수가 정족 기준(quorum)을 충족하는지 평가합니다')}</td></tr>
                  <tr><td>POST /api/v1/suite/route-budget</td><td>{L('Optional Bearer', 'Bearer(선택)')}</td><td>{L('Estimates panel review costs from supplied token budgets and rates', '입력한 토큰 예산과 단가로 패널 검토 비용을 추정합니다')}</td></tr>
                  <tr><td>POST /api/v1/suite/memory-promote</td><td>{L('Optional Bearer', 'Bearer(선택)')}</td><td>{L('Service 5: Post-Mortem Memory Promoter', '서비스 5: 사후강평 기억 승격기')}</td></tr>
                  <tr><td>POST /api/v1/verify</td><td>{L('Public', '공개')}</td><td>{L('Verifies signed dossiers, bundles, attestations and suite receipts with the configured reference key', '설정된 기준 키로 서명된 사건 기록, 번들, 증명, 스위트 영수증을 검증합니다')}</td></tr>
                  <tr><td>GET /api/v1/receipts/:id</td><td>{"발급에 사용한 Bearer 토큰" if is_ko else "Issuing Bearer for workspace receipts"}</td><td>{"발급 시 사용한 토큰으로 작업공간 영수증을 조회합니다. 익명 발급분은 ID로 조회합니다." if is_ko else "Fetches a stored receipt. Receipts issued without a token are accessible by ID."}</td></tr>
                  <tr><td>POST /api/v1/attestations</td><td>{L('Public', '공개')}</td><td>{L('Signs a self-declared deployment profile under <code>VERICULL-ATTEST-V4</code>. The declared fields are not measured.', '자체 신고한 배포 프로필에 <code>VERICULL-ATTEST-V4</code>로 서명합니다. 신고 항목은 측정값이 아닙니다.')}</td></tr>
                  <tr><td>GET /api/v1/attestations/:id</td><td>{L('Public ID', 'ID로 공개 조회')}</td><td>{L('Fetches the signed <code>VC-OSS-...</code> registration, including the contact email', '연락처 이메일을 포함한 서명된 <code>VC-OSS-...</code> 등록 기록을 조회합니다')}</td></tr>
                </tbody>
              </table>
            </div>
          </article>

          <article class="docs-section" id="sec-abi" aria-labelledby="h-abi">
            <p class="eyebrow">{"05 · C11 NATIVE ABI (VERICULL_ABI_VERSION = " + abi_version + ") &amp; LINEAGE" if not is_ko else "05 · C11 네이티브 ABI (VERICULL_ABI_VERSION = " + abi_version + ") &amp; 계보"}</p>
            <h2 class="heading-lg" id="h-abi">{"Cross-platform include/vericull_core.h (.dylib & .so) under MIT OR Apache-2.0." if not is_ko else "MIT OR Apache-2.0로 배포하는 크로스플랫폼 include/vericull_core.h (.dylib·.so)."}</h2>
            <div class="mockup-stage">
              <div class="macos-window">
                <div class="macos-titlebar">
                  {macos_dots(lang)}
                  <div class="macos-title">{"include/vericull_core.h — ABI v" + abi_version + " excerpt" if not is_ko else "include/vericull_core.h — ABI v" + abi_version + " 발췌"}</div>
                  {copy_button("code-abi", lang)}
                </div>
                <pre class="pre-code" {code_region("code-abi", lang)}>{abi_excerpt}</pre>
              </div>
            </div>
            <p class="body-sm mt-12">{L(f"<code>vericull_abi_version()</code> returns {abis['abi402']} (<code>VERICULL_ABI_VERSION_402</code>). <code>VERICULL_ABI_VERSION</code> = {abis['abi']} names the legacy-replay entry points, whose signatures have not changed since ABI {abis['abi']}. The v5 SDK adds <code>include/vericull_core_v5.h</code> with <code>VERICULL_ABI_VERSION_500</code> = {abis['abi500']}; the ABI {abis['abi500']} on the Downloads page refers to that header.", f"<code>vericull_abi_version()</code>은 {abis['abi402']}(<code>VERICULL_ABI_VERSION_402</code>)를 돌려줍니다. <code>VERICULL_ABI_VERSION</code> = {abis['abi']}은 ABI {abis['abi']} 이후 시그니처가 바뀌지 않은 과거 재생용 진입점의 번호입니다. v5 SDK는 <code>include/vericull_core_v5.h</code>를 더하며 그 안의 <code>VERICULL_ABI_VERSION_500</code> = {abis['abi500']}입니다. 내려받기 쪽의 ABI {abis['abi500']}은 이 헤더를 가리킵니다.")}</p>
          </article>
        </div>
      </div>
    </section>
  {copy_status(lang)}
  </main>

{footer_block(lang, "/docs/", "/ko/docs/")}
  <script type="module" src="/scripts/subpages.js"></script>
</body>
</html>
"""


def render_integrations(lang: str, manifest: dict, pretendard_href: str) -> str:
    is_ko = lang == "ko"
    p = "/ko" if is_ko else ""
    cli_sha = manifest["artifacts"]["vericull_cli.py"]["sha256"]
    dos_sha = manifest["artifacts"]["forensic-dossiers.json"]["sha256"]
    title = (
        "GitHub Actions, 에어갭 서명, KASAN 및 RTL 연동 가이드 — Vericull v5.0"
        if is_ko
        else "GitHub Actions, Air-Gap Signing, KASAN & RTL Integrations — Vericull v5.0"
    )
    desc = (
        "SHA-256으로 고정한 vericull_cli.py를 GitHub Actions PR 게이트, 폐쇄망 GitLab CI, 다회 실행 KASAN 하네스, Verilog RTL 회귀 흐름에 연결합니다."
        if is_ko
        else "Wire SHA-256 pinned vericull_cli.py into GitHub Actions PR gates, air-gapped GitLab CI, multi-run KASAN harnesses, and Verilog RTL regression flows."
    )
    return f"""{head_block(lang, title, desc, "/integrations/", "/ko/integrations/", pretendard_href)}
{nav_block(lang, "integrations", "/integrations/" if is_ko else "/ko/integrations/")}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="int-title">
      <div class="wrap">
        <p class="eyebrow">{"OPEN-SOURCE PIPELINE ADAPTERS · " if not is_ko else "오픈소스 파이프라인 어댑터 · "}<span class="ember-inline">PIP INSTALL . · PYTHON3 -I · EXIT 0 / EXIT 2</span></p>
        <h1 class="subpage-title" id="int-title">{"Wire Vericull v5.0 into CI runners, RTL regressions, and sanitizer labs." if not is_ko else "CI 러너, RTL 회귀 테스트, 새니타이저 랩에 Vericull v5.0을 연결하세요."}</h1>
        <p class="serif-lead">
          {"Install via pip install . or vendor the single-file vericull_cli.py under python3 -I. Offline verification and adjudication use the standard library only; keygen and sign need the cryptography package (see Downloads)." if not is_ko else "pip install . 로 설치하거나 단일 파일 vericull_cli.py를 python3 -I 격리 모드로 실행할 수 있습니다. 오프라인 검증과 판정은 표준 라이브러리만 쓰고, keygen과 sign에는 cryptography 패키지가 필요합니다(내려받기 참고)."}
        </p>
      </div>
    </section>

    <section class="docs-band" aria-label="{"Integration guides" if not is_ko else "연동 가이드"}">
      <div class="wrap docs-layout">
        <aside class="docs-toc" aria-label="{"Integration chapters" if not is_ko else "연동 목차"}">
          <span class="eyebrow">{"PLAYBOOKS" if not is_ko else "플레이북"}</span>
          <a href="#int-github">{"01 · GitHub Actions PR Gate" if not is_ko else "01 · GitHub Actions PR 게이트"}</a>
          <a href="#int-gitlab">{"02 · Air-Gap Self-Signing" if not is_ko else "02 · 에어갭 자체 서명"}</a>
          <a href="#int-rtl">{"03 · Dry-Lab RTL CI Gate" if not is_ko else "03 · Dry-Lab RTL CI 게이트"}</a>
          <a href="#int-qemu">{"04 · Multi-Run Sanitizer Lab" if not is_ko else "04 · 다회 실행 새니타이저 랩"}</a>
        </aside>

        <div class="docs-main">
          <article class="docs-section" id="int-github" aria-labelledby="h-gh">
            <p class="eyebrow">{"01 · GITHUB ACTIONS · SHA-256 PINNED" if not is_ko else "01 · GITHUB ACTIONS · SHA-256 고정"}</p>
            <h2 class="heading-lg" id="h-gh">{"Gate pull requests offline by default or sign on Edge." if not is_ko else "기본은 오프라인 무료 실행, 선택 시 Edge Ed25519 서명 게이트."}</h2>
            <div class="mockup-stage">
              <div class="macos-window">
                <div class="macos-titlebar">
                  {macos_dots(lang)}
                  <div class="macos-title">.github/workflows/vericull-sarif-gate.yml</div>
                  {copy_button("code-gh", lang)}
                </div>
                <pre class="pre-code" {code_region("code-gh", lang)}># Produce $RUNNER_TEMP/vericull-scan.sarif from a pinned scanner step (never from PR checkout).
# R3-9: every step is chained with &amp;&amp;, so a failed download or checksum stops before the CLI runs.
curl -fsSL https://vericull.risconlabs.com/releases/vericull_cli.py -o "$RUNNER_TEMP/vericull_cli.py" &amp;&amp;
curl -fsSL https://vericull.risconlabs.com/data/forensic-dossiers.json -o "$RUNNER_TEMP/forensic-dossiers.json" &amp;&amp;
echo "{cli_sha}  $RUNNER_TEMP/vericull_cli.py" | sha256sum -c - &amp;&amp;
echo "{dos_sha}  $RUNNER_TEMP/forensic-dossiers.json" | sha256sum -c - &amp;&amp;
python3 -I "$RUNNER_TEMP/vericull_cli.py" local-sarif --sarif "$RUNNER_TEMP/vericull-scan.sarif" --repo-root . --model "$RUNNER_TEMP/forensic-dossiers.json"</pre>
              </div>
            </div>
            <div class="cta-row">
              <a class="btn btn-primary btn-compact" href="/releases/vericull-sarif-gate.yml" download="vericull-sarif-gate.yml">{"Download vericull-sarif-gate.yml" if not is_ko else "vericull-sarif-gate.yml 다운로드"}</a>
              <a class="btn btn-secondary btn-compact" href="{p}/pilot/?scope=ci-gate">{"Mint Free vc_oss_ Key →" if not is_ko else "무료 vc_oss_ 키 발급 →"}</a>
            </div>
          </article>

          <article class="docs-section" id="int-gitlab" aria-labelledby="h-gl">
            <p class="eyebrow">{"02 · AIR-GAPPED ENCLAVES &amp; SELF-GENERATED ED25519 KEYS" if not is_ko else "02 · 에어갭 엔클레이브 &amp; 자체 생성 ED25519 키"}</p>
            <h2 class="heading-lg" id="h-gl">{"Generate your own RFC 8032 keys and sign receipts without network access." if not is_ko else "외부 네트워크 없이 자체 RFC 8032 키를 생성하고 영수증에 서명하세요."}</h2>
            <div class="mockup-stage">
              <div class="macos-window">
                <div class="macos-titlebar">
                  {macos_dots(lang)}
                  <div class="macos-title">offline-enclave-sign.sh</div>
                  {copy_button("code-gl", lang)}
                </div>
                <pre class="pre-code" {code_region("code-gl", lang)}>python3 -I vericull_cli.py keygen --out enclave-ed25519.json
python3 -I vericull_cli.py audit --preset default --key-file enclave-ed25519.json --out signed-audit.json
python3 -I vericull_cli.py verify signed-audit.json --key "$(python3 -c 'import json;print(json.load(open("enclave-ed25519.json"))["pub_hex"])')"</pre>
              </div>
            </div>
          </article>

          <article class="docs-section" id="int-rtl" aria-labelledby="h-rtl">
            <p class="eyebrow">{"03 · CORVEL DRY-LAB RTL CHECKS IN CI" if not is_ko else "03 · CI에서 실행하는 CORVEL DRY-LAB RTL 검사"}</p>
            <h2 class="heading-lg" id="h-rtl">{"Check Verilog/SV source and supply regression counts from CI." if not is_ko else "Verilog/SV 소스를 검사하고 CI에서 집계한 회귀 시행 수를 입력하세요."}</h2>
            <div class="mockup-stage">
              <div class="macos-window">
                <div class="macos-titlebar">
                  {macos_dots(lang)}
                  <div class="macos-title">rtl-invariant-gate.sh</div>
                  {copy_button("code-rtl", lang)}
                </div>
                <pre class="pre-code" {code_region("code-rtl", lang)}>python3 -I vericull_cli.py rtl-prove \\
  --rtl rtl/axi_keyslot_ctrl.v \\
  --module axi_keyslot_ctrl \\
  --claim "if (awprot_priv &amp;&amp; (awaddr_slot &lt; 4'd8) &amp;&amp; !key_locked[awaddr_slot])" \\
  --absent "32'hDEAD_BEEF" \\
  --passes "$RTL_PASSES" --attempts "$RTL_ATTEMPTS" \\
  --out rtl-check-receipt.json</pre>
              </div>
            </div>
          </article>

          <article class="docs-section" id="int-qemu" aria-labelledby="h-qemu">
            <p class="eyebrow">{"04 · MULTI-RUN SANITIZER LAB (VC-R04 WILSON &ge; 0.50)" if not is_ko else "04 · 다회 실행 새니타이저 랩 (VC-R04 WILSON &ge; 0.50)"}</p>
            <h2 class="heading-lg" id="h-qemu">{"Evaluate submitted sanitizer logs against the Wilson quorum." if not is_ko else "제출된 새니타이저 로그를 집계하고 Wilson 기준을 적용하세요."}</h2>
            <div class="mockup-stage">
              <div class="macos-window">
                <div class="macos-titlebar">
                  {macos_dots(lang)}
                  <div class="macos-title">audit-sanitizer-logs.sh</div>
                  {copy_button("code-qemu", lang)}
                </div>
                <pre class="pre-code" {code_region("code-qemu", lang)}>python3 -I vericull_cli.py kasan-collect \\
  --case-id "CI-REQUEST-GUARD" \\
  --source src/request.c \\
  --vuln-class CWE-476 \\
  --claim "if (!request) return EINVAL;" \\
  --logs-dir runs/ \\
  --model forensic-dossiers.json \\
  --out sanitizer-audit.json</pre>
              </div>
            </div>
          </article>
        </div>
      </div>
    </section>
  {copy_status(lang)}
  </main>

{footer_block(lang, "/integrations/", "/ko/integrations/")}
  <script type="module" src="/scripts/subpages.js"></script>
</body>
</html>
"""


def running_worker_row(lang: str) -> str:
    """The release row for the Worker bundle. The heading carries the SHA-256 of the local rebuild;
    what Cloudflare reported for the deployment (version id, etag, date read) is printed apart from it,
    because the etag does not prove that Cloudflare executes those bytes. Every value is taken from
    public/audit/running-worker.json, which tools/make_worker_record.py writes."""
    record = json.loads((PUB / "audit" / "running-worker.json").read_text(encoding="utf-8"))
    is_ko = lang == "ko"
    bundle, deployed = record["bundle"], record["deployed"]
    files, versions = len(record["sources"]), len(deployed["versions"])
    builds = len(bundle["rebuilt_here"])
    builder = bundle["builder"].replace("@", " ")
    observed = ", ".join(f"{row['version'][:8]}…" for row in deployed["versions"])
    outcomes = [check["outcome"] for check in record["checks"]]
    confirmed, refuted = outcomes.count("confirmed"), outcomes.count("refuted")
    if is_ko:
        first = (f"운영 사이트는 Cloudflare에서 JavaScript Worker로 돕니다. 소스 파일 {files}개로 만들며, {files}개 모두 SDK 묶음에 같은 바이트로 공개돼 있고 "
                 f"외부 패키지는 들어가지 않습니다. {builder}으로 {builds}번 만들어도 같은 묶음이 나왔습니다.")
        seen = "기록에 적힌 배포 버전 1개에서 읽은 값입니다" if versions == 1 else f"최근 배포 버전 {versions}개에서 같습니다"
        second = (f"제목의 SHA-256(<code>{bundle['sha256'][:16]}…</code>)은 이 소스를 여기서 다시 묶어 나온 값이고, Cloudflare에서 읽은 값이 아닙니다. "
                  f"배포 쪽에서 확인한 것은 따로 적습니다. {record['generated_on']}에 읽은 배포 버전 <code>{observed}</code>, "
                  f"그리고 배포된 스크립트에 Cloudflare가 붙이는 식별값(etag <code>{deployed['script_etag'][:16]}…</code>)은 {seen}. "
                  "이 값은 Cloudflare가 정한 값이고 묶음의 SHA-256이 아니며, 계정 소유자만 읽을 수 있습니다. "
                  "Cloudflare가 바로 이 바이트를 실행한다는 것은 이 값으로 증명되지 않습니다.")
        third = f"확인 {confirmed}건, 반박 {refuted}건."
        eyebrow, title, open_label = "엣지 WORKER · 재빌드 묶음과 배포 확인 기록", "— 재빌드한 Worker 묶음(로컬 SHA-256)", "running-worker.json 다운로드"
    else:
        first = (f"The live site runs a JavaScript Worker on Cloudflare. It is bundled from {files} source files, all {files} published in the SDK archive "
                 f"with the same bytes, and no external package goes into it. {builds} builds with {builder} gave the same bundle.")
        seen = "was read from the 1 deployed version listed in the record" if versions == 1 else f"is the same on the last {versions} deployed versions"
        second = (f"The SHA-256 in the heading (<code>{bundle['sha256'][:16]}…</code>) is of the bundle rebuilt here from those sources; it was not read from Cloudflare. "
                  f"What was observed on the deployment is stated separately: deployed version <code>{observed}</code>, read on {record['generated_on']}, "
                  f"and Cloudflare's identifier for the deployed script (etag <code>{deployed['script_etag'][:16]}…</code>) {seen}. "
                  "It is Cloudflare's value, not a SHA-256 of the bundle, and only the account holder can read it. "
                  "It does not prove that Cloudflare executes these exact bytes.")
        third = f"{confirmed} checks confirmed, {refuted} refuted."
        eyebrow, title, open_label = "EDGE WORKER · REBUILT BUNDLE AND DEPLOYMENT RECORD", "— Rebuilt Worker bundle (local SHA-256)", "Download running-worker.json"
    return f"""<article class="release-row" id="pkg-running-worker" aria-labelledby="t-running-worker">
            <div>
              <p class="eyebrow">{eyebrow}</p>
              <h2 class="heading" id="t-running-worker"><code>{bundle['file']}</code> {title} (<code>{bundle['sha256'][:16]}…</code>)</h2>
              <p class="body-sm mt-8">{first}</p>
              <p class="body-sm mt-8">{second}</p>
              <p class="body-sm mt-8">{third}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/audit/running-worker.json" download="running-worker.json">{open_label}</a>
            </div>
          </article>"""


def binary_facts_row(lang: str) -> str:
    """The release row that states what was read from the compiled native engines. Every number is
    taken from public/audit/binary-facts.json, which tools/make_binary_facts.py writes."""
    record = json.loads((PUB / "audit" / "binary-facts.json").read_text(encoding="utf-8"))
    is_ko = lang == "ko"
    by_id = {target["id"]: target for target in record["targets"]}
    core, linux, macos = by_id["vericull-core"], by_id["ntsb-forensics-linux"], by_id["ntsb-forensics-macos"]
    read, starts = core["core"], core["core"]["function_starts"]
    grades = {tier: row["count"] for tier, row in starts["grades"].items()}
    mac_grades = {tier: row["count"] for tier, row in macos["core"]["function_starts"]["grades"].items()}
    unmeasured = sum(starts["single_on_a_reason_not_yet_measured"].values())
    unknown = sum(read["unknowns"].values())
    outcomes = [check["outcome"] for target in record["targets"] for check in target["checks"]]
    confirmed, refuted = outcomes.count("confirmed"), outcomes.count("refuted")
    builds = len(core["build"]["rebuilt_here"])
    n_imports, called = len(core["imports"]), set(read["calls"]["to_imports_by_symbol"])
    n_called = len(called)
    not_called = sorted(set(core["imports"]) - called)
    if not called <= set(core["imports"]) or not all(
        s.startswith(("_ZTI", "_ZTV")) or s.endswith(("D1Ev", "D0Ev", "D2Ev")) or s in ("__gxx_personality_v0", "__stack_chk_guard")
        for s in not_called
    ):
        raise ValueError(f"binary-facts imports no longer match the stated split: {not_called}")
    if is_ko:
        first = (f"위 소스로 빌드한 파일입니다. 새로 {builds}번 빌드해도 같은 파일이 나왔습니다. "
                 f"함수 시작 {starts['total']}개 가운데 {grades.get('agreed', 0)}개는 둘 이상의 엔진이, {grades.get('single', 0)}개는 한 엔진이 확인했습니다"
                 f"(그중 {unmeasured}개는 아직 측정한 적 없는 근거인 외부 호출 스텁). "
                 f"직접 호출은 {read['calls']['direct']}건이고, 외부 호출 {read['calls']['to_imports']}건은 임포트 심볼 {n_imports}개 가운데 {n_called}개로 갑니다. "
                 f"나머지 {n_imports - n_called}개(C++ 타입 정보·vtable, 예외 클래스 destructor, 예외 처리용 personality 함수, 스택 보호 값)는 읽은 코드에서 직접 호출되지 않습니다. "
                 f"임포트 심볼 {n_imports}개는 메모리·C++ 런타임·수학 함수뿐입니다. 미확인 항목 {unknown}건.")
        second = (f"AI-NTSB 포렌식 코어: 리눅스 x86-64 파일(<code>{linux['binary']['sha256'][:16]}…</code>)은 익스포트 함수 {len(linux['exports'])}개, "
                  f"임포트 심볼 {len(linux['imports'])}개(<code>{', '.join(linux['imports'])}</code>)입니다. ELF 형식이라 함수 단위 사실은 읽지 못했습니다. "
                  f"macOS arm64 빌드(<code>{macos['binary']['sha256'][:16]}…</code>)는 함수 시작 {macos['core']['function_starts']['total']}개"
                  f"(둘 이상 {mac_grades.get('agreed', 0)}, 한 엔진 {mac_grades.get('single', 0)})입니다.")
        third = (f"확인 {confirmed}건, 반박 {refuted}건. 봉인 <code>{read['seal'][:16]}…</code>. "
                 "Vericull 영수증 키로 서명한 기록이 아니며, 역설계 코어를 다시 돌려 확인합니다.")
        eyebrow, title, open_label, get_label = "네이티브 엔진 · 바이너리 분석 결과", "— 컴파일된 파일의 분석 결과", "binary-facts.json 다운로드", "libvericull_core.dylib 다운로드"
    else:
        first = (f"Built from the source above; {builds} fresh builds gave the same file. "
                 f"Of {starts['total']} function starts, {grades.get('agreed', 0)} are stated by two or more engines and {grades.get('single', 0)} by one "
                 f"({unmeasured} of those on import stubs, a reason not measured yet). "
                 f"{read['calls']['direct']} direct calls; {read['calls']['to_imports']} calls go to {n_called} of its {n_imports} imported symbols. "
                 f"The other {n_imports - n_called} (C++ type info and vtables, exception destructors, the unwinding personality routine and the stack guard) have no direct call in the code that was read. "
                 f"All {n_imports} imported symbols are memory, C++ runtime and math only. Unknown: {unknown}.")
        second = (f"AI-NTSB forensics core: the Linux x86-64 file (<code>{linux['binary']['sha256'][:16]}…</code>) exports {len(linux['exports'])} functions "
                  f"and imports {len(linux['imports'])} symbols (<code>{', '.join(linux['imports'])}</code>). It is ELF, so function-level facts were not read. "
                  f"The macOS arm64 build (<code>{macos['binary']['sha256'][:16]}…</code>) has {macos['core']['function_starts']['total']} function starts "
                  f"({mac_grades.get('agreed', 0)} by two or more engines, {mac_grades.get('single', 0)} by one).")
        third = (f"{confirmed} checks confirmed, {refuted} refuted. Seal <code>{read['seal'][:16]}…</code>. "
                 "Not signed with the Vericull receipt key; it is checked by running the reverse-engineering core again.")
        eyebrow, title, open_label, get_label = "NATIVE ENGINE · BINARY FACTS", "— Facts read from the compiled file", "Download binary-facts.json", "Download libvericull_core.dylib"
    binary = core["binary"]
    return f"""<article class="release-row" id="pkg-binary-facts" aria-labelledby="t-binary-facts">
            <div>
              <p class="eyebrow">{eyebrow}</p>
              <h2 class="heading" id="t-binary-facts"><code>{binary['file']}</code> {title} (<code>sha256: {binary['sha256'][:16]}…</code>)</h2>
              <p class="body-sm mt-8">{first}</p>
              <p class="body-sm mt-8">{second}</p>
              <p class="body-sm mt-8">{third}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/audit/binary-facts.json" download="binary-facts.json">{open_label}</a>
              <a class="btn btn-secondary btn-compact" href="{binary['path']}" download="{binary['file']}">{get_label}</a>
            </div>
          </article>"""


def h00_assurance_row(lang: str) -> str:
    """One row for /downloads/ and /ko/downloads/: H-00 7-pillar assurance, external oracles,
    full-reseal 6x6 diagonal negative controls, Ed25519-signed assurance manifest, formal
    verification, 256-case adversarial benchmark, defect ledger, and multi-cloud witness records."""
    h00 = json.loads((PUB / "audit" / "h00-audit-report.json").read_text(encoding="utf-8"))
    formal = json.loads((PUB / "audit" / "formal-verification-report.json").read_text(encoding="utf-8"))
    adv = json.loads((PUB / "audit" / "adversarial-benchmark-report.json").read_text(encoding="utf-8"))
    ext = json.loads((PUB / "audit" / "external-oracles-report.json").read_text(encoding="utf-8"))
    neg = json.loads((PUB / "audit" / "oracle-neg-controls.json").read_text(encoding="utf-8"))
    aman = json.loads((PUB / "audit" / "assurance-manifest.json").read_text(encoding="utf-8"))
    ledger = json.loads((PUB / "audit" / "audit-defect-ledger.json").read_text(encoding="utf-8"))
    assurance = json.loads((PUB / "audit" / "assurance-matrix.json").read_text(encoding="utf-8"))
    cloud = json.loads((PUB / "audit" / "cloud-runs.json").read_text(encoding="utf-8"))

    fsum = formal["summary"]
    non_blind = adv["summary"]["non_blind_spot"]
    blind = adv["summary"]["documented_blind_spots_only"]
    non_blind_ok = non_blind["tp"] + non_blind["tn"]
    core_3rt = adv["parity"]["core_cases_three_runtimes"]
    suite_2rt = adv["parity"]["suite_cases_two_runtimes"]
    closed_defects = sum(1 for d in ledger["defects"] if d.get("status") == "CLOSED")
    open_lims = len(ledger["open_limitations"])
    cloud_runs = len(cloud.get("runs") or [])
    cloud_status = cloud.get("status", "PENDING_LIVE_CLOUD_WITNESS")
    precommit_short = adv["precommit_git_sha"][:10]
    oracle_precommit_short = ext["precommit_git_sha"][:10]
    h00_sha = hashlib.sha256((PUB / "audit" / "h00-audit-report.json").read_bytes()).hexdigest()
    aman_sha = hashlib.sha256((PUB / "audit" / "assurance-manifest.json").read_bytes()).hexdigest()
    wilson_diffs = fsum["wilson_binary32_vs_rational_disagreements"]
    sig_tier = aman["signing"]["signature_tier"]
    bound_cnt = len(aman["artifacts"])
    pillar_cnt = len(h00["pillars"])
    mb = neg["runtime_mutation_breakdown"]
    n_3rt = mb["three_runtime_cpp_py_js_full_reseal"]
    n_2rt = mb["two_runtime_py_js_full_reseal"]
    n_1rt = mb["single_runtime_cpp_only"]

    if lang == "ko":
        eyebrow = "H-00 단일 인간 감사 · 참조 오라클 · 형식 검증 · 256건 적대적 벤치마크 · 서명 매니페스트"
        title = f"H-00 보증 및 참조 오라클 검증 기록 (<code>{h00['accreditation_status']}</code>)"
        first = (
            f"하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다. "
            f"{pillar_cnt}개 검증 축은 단일 점수로 합산하지 않으며(<code>composite_score: {h00['composite_score']}</code>), "
            f"자동 게이트 판정은 <code>{h00['machine_gate_verdict']}</code>, "
            f"인간 감사자 결정은 <code>null</code>로 유지합니다. "
            f"전체 {bound_cnt}개 보증 산출물은 게시자 Ed25519 서명 매니페스트(<code>{sig_tier}</code>)로 묶여 있습니다. @@H00_SPLIT@@"
        )
        second = (
            f"사전 고정(<code>{oracle_precommit_short}</code>) 외부 참조와 내부 계약을 포함한 {ext['oracles_passed']}/{ext['oracles_total']}개 오라클 묶음"
            f"({ext['checks_passed']}/{ext['checks_total']}건 검증, 런타임 불일치 {ext['total_divergences']}건; "
            f"O2는 공개 Wilson 공식과 Vericull 내부 정족수 정책을 함께 검증, O4 임계값·O6 정수 규칙은 내부 계약 명시)과 "
            f"음성 대조 시험 {neg['controls_caught']}/{neg['controls_total']}건"
            f"(3런타임 동시 {n_3rt}건 + 2런타임 동시 {n_2rt}건 + C++17 단독 {n_1rt}건, 6x6 대각 일치: <code>{str(neg['diagonal_6x6_exact']).lower()}</code>)을 통과했습니다. "
            f"형식 검증은 <code>CBMC 6.11.0</code> {fsum['cbmc_properties_checked']}개 속성({fsum['cbmc_properties_failed']}건 실패), "
            f"<code>Z3 5.3.3</code> {fsum['z3_theorems_proven']}개 보편 정리(유리수 Wilson 모델과 binary32 ABI 경계 차이 {wilson_diffs}건 별도 측정), "
            f"수정하지 않은 <code>native/vericull_core.cpp</code> 대상 ASan+UBSan {fsum['asan_ubsan_vectors']:,}건 벡터({fsum['asan_ubsan_assertions']:,}개 단언)와 "
            f"결함 주입 대조 시험 {fsum['negative_controls_caught']}/{fsum['negative_controls_total']}건을 실행했습니다. "
            f"사전 고정(<code>{precommit_short}</code>) 256건 적대적 벤치마크는 핵심 {core_3rt}건(3개 런타임)과 스위트 {suite_2rt}건(2개 런타임)에서 "
            f"불일치 {adv['parity']['divergences']}건, 비사각지대 {non_blind_ok}/{non_blind['cases']}건(오탐 {non_blind['fp']}건)이며, "
            f"설계상 사각지대 {len(adv['blind_spot_misses'])}/{blind['cases']}건은 모두 기대 결과와 불일치(FN {blind['fn']}건, FP {blind['fp']}건)로 그대로 공개합니다."
        )
        cloud_ko = (
            f"실제 클라우드 리눅스 8단계 재현 {cloud_runs}건 일치(<code>MATCH</code>)"
            if cloud_status == "MATCH"
            else f"실제 클라우드 리눅스 8단계 재현 대기(<code>{cloud_status}</code>)"
        )
        third = (
            f"공개 결함 원장에는 종결 결함 {closed_defects}건과 공개 한계 {open_lims}건(2026-11-16 소스 전용 CVE 블라인드 평가 0/21 TP 포함)을 기록했습니다. "
            f"표준 매핑(NIST SSDF SP 800-218 v1.1, SLSA v1.0 호스팅 빌더 미주장, OASIS SARIF 2.1.0, 현장 익스플로잇 실행 {assurance['field_exploit_execution']}건)과 "
            f"{cloud_ko} 기록 및 재현 키트를 함께 내려받을 수 있습니다."
        )
        meta = f"assurance-manifest.json · SHA-256: {aman_sha} · h00-audit-report.json · SHA-256: {h00_sha}"
    else:
        eyebrow = "H-00 HUMAN AUDIT · REFERENCE ORACLES · FORMAL VERIFICATION · SIGNED MANIFEST"
        title = f"H-00 Assurance, Reference Oracles and Signed Records (<code>{h00['accreditation_status']}</code>)"
        first = (
            f"One human audits one ASI. What leads is existence, not capability. "
            f"All {pillar_cnt} verification pillars remain non-aggregated (<code>composite_score: {h00['composite_score']}</code>), "
            f"with machine gate verdict <code>{h00['machine_gate_verdict']}</code> and "
            f"<code>human_auditor_decision: null</code>. "
            f"All {bound_cnt} assurance artifacts are cryptographically sealed by the publisher Ed25519 manifest (<code>{sig_tier}</code>). @@H00_SPLIT@@"
        )
        second = (
            f"Pre-committed (<code>{oracle_precommit_short}</code>) reference oracle suites combining external published vectors and internal specification contracts pass {ext['oracles_passed']}/{ext['oracles_total']} "
            f"({ext['checks_passed']}/{ext['checks_total']} checks, {ext['total_divergences']} runtime divergences; "
            f"O2 pairs the published Wilson formula with Vericull's internal quorum policy, while O4 thresholds and O6 micro-dollar rules are explicitly tagged as internal contracts), backed by "
            f"{neg['controls_caught']}/{neg['controls_total']} constant-mutation negative controls "
            f"({n_3rt} three-runtime full-reseal + {n_2rt} two-runtime full-reseal + {n_1rt} C++17-only, strict 6x6 diagonal matrix: <code>{str(neg['diagonal_6x6_exact']).lower()}</code>). "
            f"Formal verification runs <code>CBMC 6.11.0</code> ({fsum['cbmc_properties_checked']} properties, {fsum['cbmc_properties_failed']} failed), "
            f"<code>Z3 5.3.3</code> ({fsum['z3_theorems_proven']} universal theorems; exact rational Wilson separated from binary32 ABI with {wilson_diffs} measured boundary disagreements), "
            f"and ASan+UBSan on unmodified <code>native/vericull_core.cpp</code> ({fsum['asan_ubsan_vectors']:,} seeded vectors, {fsum['asan_ubsan_assertions']:,} assertions) with "
            f"{fsum['negative_controls_caught']}/{fsum['negative_controls_total']} fault-injection negative controls caught. "
            f"The pre-committed (<code>{precommit_short}</code>) 256-case adversarial benchmark runs {core_3rt} core cases across 3 runtimes and {suite_2rt} suite cases across 2 runtimes "
            f"({adv['parity']['divergences']} runtime divergences, {non_blind_ok}/{non_blind['cases']} non-blind-spot cases, {non_blind['fp']} FP) and discloses all "
            f"{len(adv['blind_spot_misses'])}/{blind['cases']} by-design blind-spot misses ({blind['fn']} FN, {blind['fp']} FP)."
        )
        cloud_en = (
            f"{cloud_runs} verified 8-stage Linux cloud witness runs (<code>MATCH</code>)"
            if cloud_status == "MATCH"
            else f"8-stage cloud witness status <code>{cloud_status}</code>"
        )
        third = (
            f"The Git-versioned defect ledger records {closed_defects} closed defects and {open_lims} open limitations "
            f"(including the 2026-11-16 0/21 TP source-only CVE blind negative result), alongside NIST SSDF SP 800-218 v1.1, "
            f"SLSA v1.0 (no hosted builder claimed), OASIS SARIF 2.1.0 mapping (field exploit execution: {assurance['field_exploit_execution']}), "
            f"{cloud_en}, and the deterministic Phase 4 witness kit."
        )
        meta = f"assurance-manifest.json · SHA-256: {aman_sha} · h00-audit-report.json · SHA-256: {h00_sha}"

    bundle_records = []
    bundle_actions = []
    for inner in ("vericull-witness-kit-v4.tar.gz", "vericull-refutation-kit-20261123-20674f12.tar.gz"):
        outer = inner.removesuffix(".tar.gz") + "-dist.tar.gz"
        outer_sha = hashlib.sha256((PUB / "releases" / "bundles" / outer).read_bytes()).hexdigest()
        inner_sha = aman["artifacts"]["public/releases/" + inner]["sha256"]
        inner_label = "내부 서명" if lang == "ko" else "signed inner kit"
        bundle_records.append(f"<code>{outer}</code> SHA-256 <code>{outer_sha}</code> "
                              f"({inner_label} <code>{inner}</code> SHA-256 <code>{inner_sha}</code>)")
        for name in (outer, outer + ".sha256"):
            bundle_actions.append(f'<a class="btn btn-secondary btn-compact" href="/releases/bundles/{name}" '
                                  f'download="{name}">{name}</a>')
    bundle_note = ("서명 키트, 라이선스 및 NOTICE를 포함한 단독 배포 번들" if lang == "ko"
                   else "Standalone kit distribution bundles with the signed kit, licenses and NOTICE")
    bundle_links = "\n              ".join(bundle_actions)
    row = f"""<article class="release-row" id="pkg-h00-assurance" aria-labelledby="t-h00-assurance">
            <div>
              <p class="eyebrow">{eyebrow}</p>
              <h2 class="heading" id="t-h00-assurance">{title}</h2>
              <p class="body-sm mt-8">{first}</p>
              <p class="body-sm mt-8">{second}</p>
              <p class="body-sm mt-8">{third}</p>
              <p class="release-meta">{meta}</p>
              <p class="release-meta">{bundle_note} · {" · ".join(bundle_records)}</p>
              <p class="release-meta">v{release_version()} · merkle-dossier-v5.json ({v5_manifest()["v5_merkle_leaf_count"]} leaves) · Root: {v5_manifest()["v5_merkle_root_sha256"]} · attestation-chain-v5.json (Epochs {v5_manifest()["v5_chain_epochs"]}) · Head: {v5_manifest()["v5_chain_head_sha256"]}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/audit/v5-assurance-manifest.json" download="v5-assurance-manifest.json">v5-assurance-manifest.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/merkle-dossier-v5.json" download="merkle-dossier-v5.json">merkle-dossier-v5.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/attestation-chain-v5.json" download="attestation-chain-v5.json">attestation-chain-v5.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/audit-defect-ledger-v5.json" download="audit-defect-ledger-v5.json">audit-defect-ledger-v5.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/assurance-manifest.json" download="assurance-manifest.json">assurance-manifest.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/h00-audit-report.json" download="h00-audit-report.json">h00-audit-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/external-oracles-report.json" download="external-oracles-report.json">external-oracles-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/oracle-neg-controls.json" download="oracle-neg-controls.json">oracle-neg-controls.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/formal-verification-report.json" download="formal-verification-report.json">formal-verification-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase6-formal-vva-report.json" download="phase6-formal-vva-report.json">phase6-formal-vva-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/adversarial-benchmark-report.json" download="adversarial-benchmark-report.json">adversarial-benchmark-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase5-calibration-report.json" download="phase5-calibration-report.json">phase5-calibration-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase7-spub-report.json" download="phase7-spub-report.json">phase7-spub-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase8-minimax-report.json" download="phase8-minimax-report.json">phase8-minimax-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase9-cleanroom-merkle-report.json" download="phase9-cleanroom-merkle-report.json">phase9-cleanroom-merkle-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/merkle-dossier.json" download="merkle-dossier.json">merkle-dossier.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase10-diversity-sbom-report.json" download="phase10-diversity-sbom-report.json">phase10-diversity-sbom-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase11-binary-formal-report.json" download="phase11-binary-formal-report.json">phase11-binary-formal-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase12-fuzzing-report.json" download="phase12-fuzzing-report.json">phase12-fuzzing-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase13-containment-report.json" download="phase13-containment-report.json">phase13-containment-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/phase14-capability-report.json" download="phase14-capability-report.json">phase14-capability-report.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/vericull-zero-cap.wasm" download="vericull-zero-cap.wasm">vericull-zero-cap.wasm</a>
              <a class="btn btn-secondary btn-compact" href="/audit/attestation-chain.json" download="attestation-chain.json">attestation-chain.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/sbom-cyclonedx.json" download="sbom-cyclonedx.json">sbom-cyclonedx.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/sbom-spdx.json" download="sbom-spdx.json">sbom-spdx.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/audit-defect-ledger.json" download="audit-defect-ledger.json">audit-defect-ledger.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/assurance-matrix.json" download="assurance-matrix.json">assurance-matrix.json</a>
              <a class="btn btn-secondary btn-compact" href="/audit/cloud-runs.json" download="cloud-runs.json">cloud-runs.json</a>
              {bundle_links}
              <a class="btn btn-secondary btn-compact" href="/releases/vericull-witness-kit-v4.tar.gz" download="vericull-witness-kit-v4.tar.gz">vericull-witness-kit-v4.tar.gz</a>
              <a class="btn btn-secondary btn-compact" href="/releases/vericull-refutation-kit-20261123-20674f12.tar.gz" download="vericull-refutation-kit-20261123-20674f12.tar.gz">vericull-refutation-kit-20261123-20674f12.tar.gz</a>
            </div>
          </article>"""
    # The manifest seals bound_cnt artifacts; this row links a different set of files. Say which is which,
    # with every count taken from the manifest and from the links rendered above.
    row_paths = ["public" + href for href in re.findall(r'href="(/[^"]+)" download=', row)]
    sealed = list(aman["artifacts"])
    in_row = [path for path in sealed if path in row_paths]
    served = [path for path in sealed if path not in row_paths and path.startswith("public/") and (SITE / path).is_file()]
    source_only = [path for path in sealed if path not in row_paths and not path.startswith("public/")]
    outside = [path for path in row_paths if path not in sealed]
    if len(in_row) + len(served) + len(source_only) != bound_cnt or any(not (SITE / path).is_file() for path in source_only):
        raise ValueError("H-00 row: sealed artifacts could not be split into row / served / source-tree files")

    # Plain text on purpose: build_kit_bundles.py and its negative controls bind the release-meta record to
    # the first <code>{bundle}</code> on the page, so this sentence must not repeat that markup.
    def names(paths: list) -> str:
        return ", ".join(path.rsplit('/', 1)[-1] for path in paths)

    if lang == "ko":
        split = (f"그 {bound_cnt}개 가운데 {len(in_row)}개는 이 줄의 내려받기 단추에 있고, {len(served)}개는 이 사이트의 다른 위치에서 받을 수 있으며({names(served)}), "
                 f"{len(source_only)}개는 사이트에 올리지 않은 소스 트리 파일입니다({', '.join(source_only)}). "
                 f"이 줄의 나머지 단추 {len(outside)}개는 그 매니페스트의 항목이 아닙니다({names(outside)}).")
    else:
        split = (f"Of those {bound_cnt}, {len(in_row)} are downloads in this row, {len(served)} are other files this site serves ({names(served)}), "
                 f"and {len(source_only)} are source-tree files the site does not serve ({', '.join(source_only)}). "
                 f"The other {len(outside)} downloads in this row are not entries of that manifest ({names(outside)}).")
    return row.replace("@@H00_SPLIT@@", split)


def render_downloads(lang: str, manifest: dict, pretendard_href: str) -> str:
    is_ko = lang == "ko"

    def L(en: str, ko: str) -> str:
        return ko if is_ko else en

    arts = manifest["artifacts"]
    pubkey = manifest["ed25519_public_key_hex"]
    bundle_sha = manifest["canonical_bundle_sha256"]
    native_sha = manifest["native_source_sha256"]
    gbdt_sha = manifest["gbdt_model_sha256"]

    abis = abi_facts()

    def meta_line(name: str) -> str:
        a = arts[name]
        return f"{a['bytes']:,} bytes · SHA-256: {a['sha256']}"

    # native_source_sha256 covers two files. The row states the formula and both file digests.
    native_files = manifest["native_source_files"]
    native_note = L(
        '<code>native_source_sha256</code> is the combined digest <code>SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)</code>: the header bytes, one newline byte, then the source bytes. It is not the SHA-256 of <code>vericull_core.cpp</code> alone, and it equals neither file hash below.',
        '<code>native_source_sha256</code>은 <code>SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)</code>로 계산한 결합 해시입니다. 헤더 바이트, 개행 문자(0x0A) 1바이트, 소스 바이트를 차례로 이어 계산합니다. <code>vericull_core.cpp</code> 한 파일의 SHA-256이 아니며, 아래 두 파일 해시와도 다릅니다.',
    )
    sdk = v5_manifest()["artifacts"][f"public/releases/{SDK_ARCHIVE}"]
    sdk_sha = sdk["sha256"]
    manifest_sha = hashlib.sha256((PUB / "releases/manifest.json").read_bytes()).hexdigest()
    p = "/ko" if is_ko else ""
    title = (
        f"오픈소스 다운로드, 11-명령 CLI & C11/C++17 SDK v{release_version()} — Vericull"
        if is_ko
        else f"Open-Source Downloads, 11-Command CLI & C11/C++17 SDK v{release_version()} — Vericull"
    )
    desc = (
        "CLI, C11/C++17 소스 SDK, 공개 헤더, 서명된 v4 기준 번들을 내려받을 수 있습니다. SHA-256 해시를 함께 제공합니다."
        if is_ko
        else "Download the CLI, C11/C++17 source SDK, public header, and signed v4 reference bundle. SHA-256 digests are provided."
    )

    return f"""{head_block(lang, title, desc, "/downloads/", "/ko/downloads/", pretendard_href)}
{nav_block(lang, "downloads", "/downloads/" if is_ko else "/ko/downloads/")}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="dl-title">
      <div class="wrap">
        <p class="eyebrow">{"OPEN-SOURCE RELEASE HUB · " if not is_ko else "오픈소스 릴리스 허브 · "}<span class="ember-inline">{f"VERSION {release_version()} · MIT OR APACHE-2.0" if not is_ko else f"버전 {release_version()} · MIT OR APACHE-2.0"}</span></p>
        <h1 class="subpage-title" id="dl-title">{"Pure-stdlib 11-command CLI, C11/C++17 SDK v5, and signed reference bundles." if not is_ko else "표준 라이브러리 11-명령 CLI, C11/C++17 SDK v5 및 서명된 기준 번들."}</h1>
        <p class="serif-lead">
          {"Vericull source uses" if not is_ko else "Vericull 소스에는"}
          <a href="/LICENSE.txt"><code>MIT OR Apache-2.0</code></a>{". The signed reference bundle verifies offline with Ed25519 public key" if not is_ko else " 라이선스가 적용됩니다. 서명된 기준 번들은 다음 Ed25519 공개키로 오프라인에서 검증할 수 있습니다."}
          <code>{pubkey}</code>{"." if not is_ko else ""}
        </p>
      </div>
    </section>

    <section class="releases-band" aria-label="{"Downloadable packages" if not is_ko else "다운로드할 패키지"}">
      <div class="wrap">
        <div class="release-stack">
          <article class="release-row" id="pkg-cli" aria-labelledby="t-cli">
            <div>
              <p class="eyebrow">{"ISOLATED PYTHON 3.9+ CLI · 11 SUBCOMMANDS (PYTHON3 -I) · STDLIB-ONLY VERIFICATION" if not is_ko else "격리 실행 PYTHON 3.9+ CLI · 서브커맨드 11개 (PYTHON3 -I) · 검증은 표준 라이브러리만"}</p>
              <h2 class="heading" id="t-cli"><code>vericull_cli.py</code> {"— SARIF Gate, 5-Service Suite &amp; RFC 8032 Signer" if not is_ko else "— SARIF 게이트, 5대 서비스 스위트 &amp; RFC 8032 서명기"}</h2>
              <p class="body-sm mt-8">
                {"Single-file standalone CLI synced from the vericull package: local-sarif, remote-sarif, kasan-collect, audit, arena, rtl-prove, route-budget, memory-promote, keygen, sign, and verify." if not is_ko else "local-sarif, remote-sarif, kasan-collect, audit, arena, rtl-prove, route-budget, memory-promote, keygen, sign, verify 총 11개 명령을 단일 파일로 제공합니다."}
              </p>
              <p class="body-sm mt-8">
                {"Offline verification and adjudication need no external Python package: the file runs on the standard library alone under <code>python3 -I</code>. Production key generation and signing (<code>keygen</code>, <code>sign</code>, and signing a receipt with <code>--key-file</code>) require the <code>cryptography</code> package installed in that Python environment; without it they stop with <code>SigningProviderError</code> and sign nothing." if not is_ko else "오프라인 검증과 판정에는 외부 Python 패키지가 필요 없습니다. <code>python3 -I</code>에서 표준 라이브러리만으로 실행됩니다. 운영 키 생성과 서명(<code>keygen</code>, <code>sign</code>, <code>--key-file</code>로 영수증에 서명하는 명령)에는 그 Python 환경에 <code>cryptography</code> 패키지가 설치돼 있어야 합니다. 없으면 <code>SigningProviderError</code>로 멈추고 서명하지 않습니다."}
              </p>
              <p class="release-meta">{meta_line("vericull_cli.py")}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-primary btn-compact" href="/releases/vericull_cli.py" download="vericull_cli.py">{"Download vericull_cli.py" if not is_ko else "vericull_cli.py 다운로드"}</a>
              <span class="mono text-ash">{"python3 -I · 11 subcommands" if not is_ko else "python3 -I · 서브커맨드 11개"}</span>
            </div>
          </article>

          <article class="release-row" id="pkg-sdk" aria-labelledby="t-sdk">
            <div>
              <p class="eyebrow">{"C11 / C++17 / PYTHON SOURCE SDK" if not is_ko else "C11 / C++17 / PYTHON 소스 SDK"}</p>
              <h2 class="heading" id="t-sdk"><code>vericull-oss-sdk-v5.tar.gz</code> {"— Full Open-Source &amp; Enclave SDK v5" if not is_ko else "— 전체 오픈소스 &amp; 엔클레이브 SDK v5"}</h2>
              <p class="body-sm mt-8">
                {L(f"Includes the ABI {abis['abi500']} C11 engine (<code>include/vericull_core_v5.h</code>; <code>include/vericull_core.h</code> stays at ABI {abis['abi']}/{abis['abi402']}), Python and JavaScript verifiers, Worker source, licenses and SHA256SUMS.txt.", f"ABI {abis['abi500']} C11 엔진(<code>include/vericull_core_v5.h</code>, <code>include/vericull_core.h</code>는 ABI {abis['abi']}/{abis['abi402']} 유지), Python·JavaScript 검증기, Worker 소스, 라이선스와 SHA256SUMS.txt가 들어 있습니다.")}
              </p>
              <p class="release-meta">{sdk["bytes"]:,} bytes · SHA-256: {sdk_sha}</p>
              <p class="body-sm mt-8">{L("The archived v4 SDK remains available for historical verification. Its Worker includes a legacy default origin.", "보관된 v4 SDK는 과거 검증 자료입니다. 당시 Worker에는 기본 서비스 주소가 들어 있습니다.")}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-primary btn-compact" href="/releases/vericull-oss-sdk-v5.tar.gz" download="vericull-oss-sdk-v5.tar.gz">{"Download OSS SDK v5 (.tar.gz)" if not is_ko else "OSS SDK v5 (.tar.gz) 다운로드"}</a>
              <span class="mono text-ash">ABI {abis['abi500']}</span>
            </div>
          </article>

          <article class="release-row" id="pkg-header" aria-labelledby="t-header">
            <div>
              <p class="eyebrow">{"NATIVE SHARED LIBRARY HEADER · C11 / C++17 ABI" if not is_ko else "네이티브 공유 라이브러리 헤더 · C11 / C++17 ABI"}</p>
              <h2 class="heading" id="t-header"><code>vericull_core.h</code> {"— Public C11 Header" if not is_ko else "— 공개 C11 헤더"} (<code>native_source_sha256: {native_sha[:16]}…</code>)</h2>
              <p class="body-sm mt-8">
                {native_note}
              </p>
              <p class="release-meta">native_source_sha256: {native_sha}</p>
              <p class="release-meta">include/vericull_core.h · SHA-256: {native_files["include/vericull_core.h"]}</p>
              <p class="release-meta">native/vericull_core.cpp · SHA-256: {native_files["native/vericull_core.cpp"]}</p>
              <p class="release-meta">{meta_line("vericull_core.h")}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/releases/vericull_core.h" download="vericull_core.h">{"Download vericull_core.h" if not is_ko else "vericull_core.h 다운로드"}</a>
            </div>
          </article>

          {binary_facts_row(lang)}

          {running_worker_row(lang)}

          {h00_assurance_row(lang)}

          <article class="release-row" id="pkg-gha" aria-labelledby="t-gha">
            <div>
              <p class="eyebrow">{"CI/CD WORKFLOW TEMPLATE · SHA-256 PINNED" if not is_ko else "CI/CD 워크플로 템플릿 · SHA-256 고정"}</p>
              <h2 class="heading" id="t-gha"><code>vericull-sarif-gate.yml</code> {"— GitHub Actions Pull-Request Gate" if not is_ko else "— GitHub Actions 풀 리퀘스트 게이트"}</h2>
              <p class="release-meta">{meta_line("vericull-sarif-gate.yml")}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/releases/vericull-sarif-gate.yml" download="vericull-sarif-gate.yml">{"Download Workflow (.yml)" if not is_ko else "워크플로 (.yml) 다운로드"}</a>
            </div>
          </article>

          <article class="release-row" id="pkg-sarif" aria-labelledby="t-sarif">
            <div>
              <p class="eyebrow">{"REFERENCE SARIF 2.1.0 VECTOR" if not is_ko else "참조 SARIF 2.1.0 벡터"}</p>
              <h2 class="heading" id="t-sarif"><code>sample-pr-scan.sarif.json</code> {"— Multi-Language SARIF 2.1.0 Input" if not is_ko else "— 다국어 SARIF 2.1.0 입력"}</h2>
              <p class="release-meta">{meta_line("sample-pr-scan.sarif.json")}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/releases/sample-pr-scan.sarif.json" download="sample-pr-scan.sarif.json">{"Download Sample SARIF" if not is_ko else "샘플 SARIF 다운로드"}</a>
            </div>
          </article>

          <article class="release-row" id="pkg-manifest" aria-labelledby="t-manifest">
            <div>
              <h2 class="heading" id="t-manifest">{L("Release manifest", "릴리스 목록")}</h2>
              <p class="body-sm mt-8">{L("The names, byte sizes and SHA-256 hashes of released files, together with the publisher key. Use this record to check downloaded files.", "배포 파일의 이름·크기·SHA-256 해시와 발행자 공개키를 확인하는 목록입니다. 내려받은 파일과 이 기록을 대조하세요.")}</p>
              <p class="release-meta">{L("Release files", "배포 파일")}: {len(arts)} · SHA-256: {manifest_sha}</p>
              <p class="release-meta">{L("Publisher public key", "발행자 공개키")}: {pubkey}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/releases/manifest.json" download="vericull-release-manifest.json">{L("Download manifest (JSON)", "릴리스 목록 내려받기 (JSON)")}</a>
            </div>
          </article>

          <article class="release-row" id="pkg-bundle" aria-labelledby="t-bundle">
            <div>
              <p class="eyebrow">{"v4 MODEL (FILE SHA-256), SIGNED DOSSIERS &amp; PRESET RECEIPTS, STANDALONE VERIFIER" if not is_ko else "v4 모델(파일 SHA-256), 서명된 사건 기록·프리셋 영수증, 독립 검증기"}</p>
              <h2 class="heading" id="t-bundle"><code>forensic-dossiers.json</code> + <code>vericull_verify.py</code></h2>
              <p class="body-sm mt-8">
                {L("64-tree <code>VCSF-36</code> model (<code>" + gbdt_sha[:16] + "…</code>), <code>VCPC</code> catalog, 5 dossiers, 3 RTL presets, and 5 Suite receipts.", "64-트리 <code>VCSF-36</code> 모델(<code>" + gbdt_sha[:16] + "…</code>), <code>VCPC</code> 카탈로그, 사건 기록 5건, RTL 프리셋 3개, 스위트 영수증 5건.")}
              </p>
              <p class="release-meta">
                forensic-dossiers.json: {meta_line("forensic-dossiers.json")} · {"Bundle digest (--bundle-hash)" if not is_ko else "번들 다이제스트 (--bundle-hash)"}: {bundle_sha}<br>
                vericull_verify.py: {meta_line("vericull_verify.py")}
              </p>
              <p class="release-meta" id="bundle-digest-note">{bundle_digest_note(lang, manifest, json.loads((PUB / "data" / "forensic-dossiers.json").read_text(encoding="utf-8")))}</p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/data/forensic-dossiers.json" download="forensic-dossiers.json">forensic-dossiers.json</a>
              <a class="btn btn-secondary btn-compact" href="/verify/vericull_verify.py" download="vericull_verify.py">vericull_verify.py</a>
            </div>
          </article>

          <article class="release-row" id="pkg-verifier" aria-labelledby="t-verifier">
            <div>
              <h2 class="heading" id="t-verifier">{L("Offline receipt verifier", "오프라인 영수증 검증기")}</h2>
              <p class="body-sm mt-8">{L("Check signed receipts without this website using a standalone Python verifier. Download the verifier and reference bundle, then follow the verification rules.", "이 사이트 없이 서명 영수증을 대조하는 독립 Python 검증기입니다. 검증기와 기준 번들을 내려받고 검증 규칙을 확인하세요.")}</p>
              <p class="release-meta">{meta_line("vericull_verify.py")}</p>
              <p class="body-sm mt-8"><a href="{p}/docs/#sec-canary">{L("Read the verification rules", "검증 규칙 읽기")}</a> · <a href="#pkg-bundle">{L("Reference bundle", "기준 번들")}</a></p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/verify/vericull_verify.py" download="vericull_verify.py">{L("Download verifier (Python)", "검증기 내려받기 (Python)")}</a>
            </div>
          </article>

          <article class="release-row" id="pkg-license" aria-labelledby="t-license">
            <div>
              <p class="eyebrow">{"FULL DUAL LICENSE &amp; CONCEPTUAL LINEAGE NOTICES" if not is_ko else "듀얼 라이선스 전문 &amp; 개념적 계보 고지"}</p>
              <h2 class="heading" id="t-license"><code>LICENSE.txt</code> + <code>THIRD_PARTY_NOTICES.txt</code> ({"0 Labs Attribution" if not is_ko else "0 Labs 귀속 표시"})</h2>
              <p class="release-meta">
                LICENSE.txt: {meta_line("LICENSE.txt")}<br>
                THIRD_PARTY_NOTICES.txt: {meta_line("THIRD_PARTY_NOTICES.txt")}
              </p>
            </div>
            <div class="release-actions">
              <a class="btn btn-secondary btn-compact" href="/LICENSE.txt" download="LICENSE.txt">LICENSE.txt</a>
              <a class="btn btn-secondary btn-compact" href="/THIRD_PARTY_NOTICES.txt" download="THIRD_PARTY_NOTICES.txt">THIRD_PARTY_NOTICES.txt</a>
            </div>
          </article>
        </div>

        <div class="mockup-stage mt-24">
          <div class="macos-window">
            <div class="macos-titlebar">
              {macos_dots(lang)}
              <div class="macos-title">{"Verify SHA-256, compile C11/C++17 (-Werror), and verify all 5 dossiers + 5 Suite services" if not is_ko else "SHA-256 확인, C11/C++17 컴파일 (-Werror), 사건 기록 5건과 스위트 서비스 5종 검증"}</div>
              {copy_button("code-verify-sdk", lang)}
            </div>
            <pre class="pre-code" {code_region("code-verify-sdk", lang)}>curl -fsSLO https://vericull.risconlabs.com/releases/vericull-oss-sdk-v5.tar.gz &amp;&amp;
echo "{sdk_sha}  vericull-oss-sdk-v5.tar.gz" | shasum -a 256 -c - &amp;&amp;
tar -xzf vericull-oss-sdk-v5.tar.gz &amp;&amp;
cd vericull-oss-sdk-v5 &amp;&amp; make test</pre>
          </div>
        </div>
      </div>
    </section>
  {copy_status(lang)}
  </main>

{footer_block(lang, "/downloads/", "/ko/downloads/")}
  <script type="module" src="/scripts/subpages.js"></script>
</body>
</html>
"""


def render_domain(lang: str, pretendard_href: str) -> str:
    """Vericull Domain: a compiled program is read in the visitor's browser by the DomainRE engine
    bundle under /domainre/engine/. The page states what the bundle's contract requires: grades with
    both measured records, unknowns, the engine's identity, the decoder difference, scope, and that
    the file stays in the browser."""
    is_ko = lang == "ko"

    def L(en: str, ko: str) -> str:
        return ko if is_ko else en

    strings = {
        "engineMissing": L("The engine files could not be read. Analysis is unavailable.", "엔진 파일을 읽지 못했습니다. 분석을 할 수 없습니다."),
        "loadingEngine": L("Loading the engine (about 17 MB, the first time only)…", "엔진을 불러오는 중입니다(약 17MB, 처음 한 번만)…"),
        "engineError": L("The engine did not start", "엔진이 시작되지 않았습니다"),
        "engineTimeout": L("the engine did not say it was ready in time", "엔진이 제시간에 준비되지 않았습니다"),
        "reading": L("Reading {name}…", "{name} 읽는 중…"),
        "stages": {"read": L("Reading the file", "파일을 읽는 중"), "flow": L("Following the code", "코드를 따라가는 중"),
                   "grade": L("Grading what the engines agree on", "엔진들이 일치하는 정도를 매기는 중")},
        "done": L("Done in {seconds} s.", "{seconds}초 만에 끝났습니다."),
        "stopped": L("Stopped. The engine loads again for the next file.", "멈췄습니다. 다음 파일에서 엔진을 다시 불러옵니다."),
        "errors": {
            "not-macho": L("This is neither a Mach-O nor an ELF file. This page reads Mach-O arm64 and ELF64 AArch64.", "Mach-O·ELF 파일이 아닙니다. 이 페이지는 Mach-O arm64와 ELF64 AArch64를 읽습니다."),
            "invalid-elf": L("This ELF file is not a complete little-endian ELF64 file.", "완전한 little-endian ELF64 파일이 아닙니다."),
            "no-arm64": L("This file has no arm64 (AArch64) part. Files with x86_64 code only are not read.", "arm64(AArch64) 부분이 없는 파일입니다. x86_64 코드만 있는 파일은 읽지 않습니다."),
            "too-large": L("The file is {size}; this page takes up to {limit}.", "파일 크기가 {size}입니다. 이 페이지는 {limit}까지 받습니다."),
            "no-code": L("The file has no code section (__TEXT,__text or .text) to read.", "읽을 코드 구역(__TEXT,__text 또는 .text)이 없는 파일입니다."),
            "encrypted": L("The code in this file is stored encrypted (an app as downloaded from the App Store). It cannot be read.",
                           "코드가 암호화된 채 저장된 파일입니다(App Store에서 받은 그대로의 앱). 읽을 수 없습니다."),
            "busy": L("An analysis is still running.", "앞선 분석이 아직 끝나지 않았습니다."),
            "engine-failed": L("The engine failed on this file", "이 파일에서 엔진이 실패했습니다"),
        },
        "tiers": {
            "agreed": L("Two or more engines, no dissent", "둘 이상의 엔진이 일치, 이견 없음"),
            "single": L("One engine, on a reason measured strong", "단일 엔진, 신뢰도가 입증된 근거"),
            "tentative": L("One engine, on a reason not measured strong", "단일 엔진, 신뢰도가 입증되지 않은 근거"),
            "contested": L("An engine places it inside another function", "한 엔진이 다른 함수의 내부로 판정"),
        },
        "record": L("{right} of {total} right", "{total}개 중 {right}개 맞음"),
        "notMeasured": L("not measured", "측정 없음"),
        "unmeasured": L("{count} single-engine starts rest on {reason}, a reason no corpus has measured yet.",
                        "단일 엔진 등급의 시작 위치 가운데 {count}개는 아직 어떤 코퍼스로도 측정하지 않은 근거({reason})에 기대고 있습니다."),
        "absent": L("Said nothing about function starts: {list}.", "함수 시작 위치를 보고하지 않은 엔진: {list}."),
        "timedOut": L("The time limit was reached. What is shown is what had been confirmed by then.",
                      "시간 한도에 도달했습니다. 그때까지 확인한 내용만 표시합니다."),
        "slice": L("arm64 part of a universal file · {size} · {sha256}", "유니버설 파일의 arm64 부분 · {size} · {sha256}"),
        "path": {
            "measured": L("Measured {date}, on development programs only.", "{date} 측정, 개발 대상 프로그램만."),
            "analysis": L("{programs} programs, {functions} functions: in {same} of them every statement is identical with the command-line engine.",
                          "프로그램 {programs}개, 함수 {functions}개: 그중 {same}개는 모든 진술이 명령줄 엔진과 같습니다."),
            "differs": L("{program} differs in {what}.", "{program}은 {what}에서 다릅니다."),
            "decoder": L("Decoder output on {count} real programs: {same} of {words} words read the same; {llvm} read only by LLVM, {capstone} only by Capstone.",
                         "실제 프로그램 {count}개의 해독 결과: {words}워드 중 {same}워드가 같고, LLVM만 읽은 것 {llvm}, Capstone만 읽은 것 {capstone}."),
        },
        "noUnknowns": L("The engine reported nothing it could not explain.", "엔진이 설명하지 못했다고 보고한 항목이 없습니다."),
        "codeRead": L("{examined} of {total} bytes of code examined.", "코드 {total}바이트 중 {examined}바이트를 읽었습니다."),
        "noDisputed": L("None.", "없음."),
        "inside": L("{engine} has it inside the function at {address}", "{engine}은 이 주소가 {address}에서 시작하는 함수의 안쪽이라고 봄"),
        "calls": L("{count} calls ({label})", "호출 {count}건({label})"),
        "bytes": L("{count} bytes", "{count}바이트"),
        "artifact": {"file": L("File", "파일"), "size": L("Size", "크기"), "sha256": "SHA-256", "format": L("Format", "형식"),
                     "took": L("Time", "걸린 시간"), "seal": L("Seal", "봉인"), "slice": L("Analysed part", "분석한 부분")},
        "engine": {"name": L("Bundle", "엔진 번들"), "built": L("Built", "빌드 일자"), "flow": L("Flow engine", "흐름 엔진"),
                   "freeze": L("Freeze", "동결"), "calibration": L("Calibration table SHA-256", "보정표 SHA-256"),
                   "development": L("Measured on", "측정한 자료"), "held_out": L("Never used in development", "개발에 쓰지 않은 자료"),
                   "decoder": L("Decoder here", "여기서 쓰는 해독기"), "cli_decoder": L("Decoder on the command line", "명령줄에서 쓰는 해독기"),
                   "browser_path": L("Browser path against the command line", "브라우저 경로와 명령줄 대조"),
                   "runtime": L("Runtime", "실행기"), "limit": L("Largest file", "받는 최대 크기"), "budget": L("Time limit", "시간 한도"),
                   "seconds": L("{count} s", "{count}초")},
    }
    strings_json = json.dumps(strings, ensure_ascii=False, indent=2)
    title = L("Vericull Domain — Executable Reverse Engineering in the Browser", "Vericull Domain — 브라우저에서 수행하는 실행 파일 역설계")
    desc = L("Read a compiled Mach-O arm64 or stripped ELF64 AArch64 program in your browser: function starts and calls, graded by how many engines agree. The file does not leave the browser.",
             "컴파일된 Mach-O arm64 또는 스트립된 ELF64 AArch64 프로그램을 브라우저에서 분석합니다. 함수 시작 위치와 호출 관계에 엔진 일치 수에 따른 등급을 매겨 보여 주며, 파일은 브라우저 밖으로 나가지 않습니다.")
    engine_manifest = json.loads(DOMAIN_ENGINE.read_text(encoding="utf-8"))
    sample = PUB / "domainre" / "samples" / "cjson-aarch64.elf"
    sample_bytes, sample_sha = sample.stat().st_size, hashlib.sha256(sample.read_bytes()).hexdigest()
    elf_flow = engine_manifest["engine"]["flow_by_format"]["elf"]
    th = lambda *cells: "".join(f'<th scope="col">{cell}</th>' for cell in cells)
    scope = [
        L("Reads Mach-O arm64 files, thin or universal, and stripped little-endian ELF64 AArch64 files with a .text section (flow engine " + elf_flow + " for ELF).", "Mach-O arm64 파일(단일·유니버설)과 .text 구역이 있는 스트립된 little-endian ELF64 AArch64 파일을 읽습니다(ELF는 흐름 엔진 " + elf_flow + ")."),
        L("States function starts, calls between functions, jump tables, and what it could not explain.",
          "함수 시작 위치, 함수 간 호출, 점프 테이블, 그리고 설명하지 못한 항목을 보고합니다."),
        L("Does not decompile, does not say what a function is for, and does not read PE files, 32-bit ELF or x86_64 code.",
          "디컴파일하지 않고, 함수의 용도를 설명하지 않으며, PE 파일·32비트 ELF·x86_64 코드는 읽지 않습니다."),
        L("For ELF files the grade table shows “not measured”: the grade records were calibrated on Mach-O. The ELF record is a separate held-out score of function starts and bounds on the Measured record page.",
          "ELF 파일에서는 등급표 기록이 ‘측정 없음’으로 나옵니다. 등급 기록은 Mach-O로 보정했기 때문입니다. ELF 기록은 실측 기록 페이지에 함수 시작·경계에 대한 별도 홀드아웃 점수로 있습니다."),
        L("Ghidra is not part of the browser engine. Agreement here is among the flow engine and the file's own unwind, symbol and stub tables.",
          "브라우저 엔진에는 Ghidra가 포함되지 않습니다. 여기서 일치란 흐름 엔진과 파일 자체의 언와인드 테이블·심볼 테이블·스텁 테이블 사이의 일치입니다."),
        L("The decoder here is Capstone compiled to WebAssembly; the command-line engine uses LLVM. The measured difference is listed under “This engine”.",
          "이 페이지의 디코더는 WebAssembly로 컴파일한 Capstone이고, 명령줄 엔진은 LLVM을 씁니다. 실측 차이는 ‘이 엔진’ 항목에 있습니다."),
    ]
    scope_items = "\n".join(f"          <li>{item}</li>" for item in scope)
    return f"""{head_block(lang, title, desc, "/domainre/", "/ko/domainre/", pretendard_href)}
{nav_block(lang, "domainre", "/domainre/" if is_ko else "/ko/domainre/")}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="domain-title">
      <div class="wrap">
        <p class="eyebrow">VERICULL DOMAIN · {L("EXECUTABLE REVERSE ENGINEERING", "실행 파일 역설계")} · <span class="ember-inline">{L("RUNS IN THIS BROWSER", "이 브라우저 안에서 실행")}</span></p>
        <h1 class="subpage-title" id="domain-title">{L("Read a compiled program: where its functions start, what calls what, and how many engines agree.", "컴파일된 프로그램을 분석해 함수 시작 위치와 호출 관계, 판별이 일치한 엔진 수를 보여 줍니다.")}</h1>
        {site_extra.domain_tabs(lang, "domainre")}
        <p class="serif-lead">{L("Choose a file and the analysis runs here. <strong id=\"vd-private\">The file does not leave this browser.</strong> Each function start carries a grade, and the measured record of that grade on programs the engine had never seen. What the engine could not explain is listed, not hidden.", "파일을 선택하면 이 페이지 안에서 분석이 실행됩니다. <strong id=\"vd-private\">파일은 이 브라우저 밖으로 전송되지 않습니다.</strong> 함수 시작 위치마다 등급을 표시하고, 엔진이 처음 접한 프로그램에서 해당 등급을 측정한 실측 기록도 함께 제시합니다. 엔진이 설명하지 못한 항목은 숨기지 않고 목록으로 공개합니다.")}</p>
      </div>
    </section>

    <section class="dom-band" aria-label="{L("File analysis", "파일 분석")}">
      <div class="wrap dom-grid">
        <div class="dom-main">
          <div class="dom-drop" id="vd-drop">
            <input class="visually-hidden" type="file" id="vd-file" disabled>
            <label class="btn btn-primary" for="vd-file">{L("Choose a file", "파일 선택")}</label>
            <p class="body-sm">{L("Or drop it here. Mach-O arm64 or ELF64 AArch64, up to", "여기에 끌어다 놓아도 됩니다. Mach-O arm64 또는 ELF64 AArch64,")} <span id="vd-limit">…</span>{L(".", "까지.")}</p>
            <p class="body-sm dom-sample"><button type="button" class="btn btn-secondary btn-compact" id="vd-sample" disabled data-sample="/domainre/samples/cjson-aarch64.elf" data-sha256="{sample_sha}" data-bytes="{sample_bytes}" data-say-fetching="{L("Fetching the sample from this site…", "이 사이트에서 예제 파일을 받는 중…")}" data-say-verified="{L("Sample SHA-256 verified, handing it to the engine:", "예제 SHA-256 확인, 엔진에 전달합니다:")}" data-say-failed="{L("The sample could not be used", "예제 파일을 쓸 수 없습니다")}">{L(f"Analyse the cJSON AArch64 ELF sample ({sample_bytes // 1000} KB)", f"cJSON AArch64 ELF 예제 분석({sample_bytes // 1000} KB)")}</button>
              <span id="vd-sample-status" role="status" aria-live="polite"></span></p>
            <p class="body-sm">{L(f"The sample is a stripped cJSON 1.7.18 build for Linux on AArch64 (Clang -O2, MIT licence: ", f"예제는 AArch64 Linux용으로 스트립한 cJSON 1.7.18 빌드입니다(Clang -O2, MIT 라이선스: ")}<a href="/domainre/samples/cJSON-LICENSE.txt">cJSON-LICENSE.txt</a>{L(f"), {sample_bytes:,} bytes, SHA-256 <code>{sample_sha[:16]}…</code>, checked before use. It is read as bytes and never run.", f"), {sample_bytes:,}바이트, SHA-256 <code>{sample_sha[:16]}…</code>을 쓰기 전에 확인합니다. 바이트로 읽기만 하고 실행하지 않습니다.")}</p>
          </div>
          <div class="dom-statusrow">
            <p class="body-sm" id="vd-status" role="status" aria-live="polite"></p>
            <button type="button" class="btn btn-secondary btn-compact" id="vd-stop" hidden>{L("Stop", "중지")}</button>
          </div>

          <div class="dom-result" id="vd-result" hidden>
            <h2 class="heading" id="vd-result-title" tabindex="-1">{L("Result", "결과")}</h2>
            <dl class="dom-kv" id="vd-artifact"></dl>

            <h3 class="heading-sm">{L("Function starts", "함수 시작")}: <span id="vd-total"></span></h3>
            <table class="dom-table" id="vd-grades">
              <thead><tr>{th(L("Grade", "등급"), L("Count", "개수"), L("What it means", "의미"), L("Record on programs never used in development", "개발에 쓰지 않은 프로그램에서의 기록"), L("Record on the development set", "개발 자료에서의 기록"))}</tr></thead>
              <tbody></tbody>
            </table>
            <p class="body-sm mt-8" id="vd-record-note">{L("These records were measured with the command-line engine. That this bundle makes the same statements is the comparison listed under “This engine”.", "이 기록은 명령줄 엔진으로 잰 것입니다. 이 엔진 번들도 동일한 분석 결과를 산출한다는 근거는 ‘이 엔진’ 항목의 대조 결과에 있습니다.")}</p>
            <p class="body-sm mt-8" id="vd-notes"></p>

            <h3 class="heading-sm">{L("Unknowns and what was read", "미확인 항목과 분석 범위")}</h3>
            <p class="body-sm mt-8" id="vd-coverage"></p>
            <table class="dom-table" id="vd-unknowns">
              <thead><tr>{th(L("Kind", "종류"), L("Count", "개수"), L("Engine", "엔진"), L("First addresses", "처음 나온 주소"))}</tr></thead>
              <tbody></tbody>
            </table>

            <h3 class="heading-sm">{L("Engines", "엔진")}</h3>
            <table class="dom-table" id="vd-engines">
              <thead><tr>{th(L("Engine", "엔진"), L("Version", "버전"), L("Status", "상태"), L("What it stated", "분석 결과"), L("Seconds", "초"))}</tr></thead>
              <tbody></tbody>
            </table>
            <p class="body-sm mt-8" id="vd-calls"></p>

            <h3 class="heading-sm">{L("Contested and tentative starts (first listed)", "이견이 있거나 잠정적인 시작 위치(상위 목록)")}</h3>
            <ul class="dom-list" id="vd-disputed"></ul>

            <div class="dom-actions">
              <button type="button" class="btn btn-secondary btn-compact" id="vd-save-json">{L("Save the full report (.json)", "전체 보고서 저장(.json)")}</button>
              <button type="button" class="btn btn-secondary btn-compact" id="vd-save-text">{L("Save the text report (.txt)", "텍스트 보고서 저장(.txt)")}</button>
            </div>
          </div>
        </div>

        <aside class="dom-side" aria-labelledby="vd-engine-title">
          <h2 class="heading-sm" id="vd-engine-title">{L("This engine", "이 엔진")}</h2>
          <dl class="dom-kv dom-kv-stack" id="vd-engine"></dl>
          <details class="dom-files">
            <summary>{L("Engine files and their SHA-256", "엔진 파일과 SHA-256")}</summary>
            <ul class="dom-list" id="vd-files"></ul>
          </details>
          <h2 class="heading-sm dom-gap" id="vd-scope-title">{L("What it does, and what it does not", "지원 범위와 한계")}</h2>
          <ul class="dom-list" id="vd-scope">
{scope_items}
          </ul>
        </aside>
      </div>
    </section>
  </main>

{footer_block(lang, "/domainre/", "/ko/domainre/")}

  <script type="application/json" id="vd-strings">
{strings_json}
  </script>
  <script type="module" src="/scripts/domain.js"></script>
  <script type="module" src="/scripts/domain-sample.js"></script>
</body>
</html>
"""


def render_pilot(lang: str, pretendard_href: str) -> str:
    is_ko = lang == "ko"
    reg_strings = (
        {
            "copied": "복사됨",
            "apiUnreachableNet": "Edge API에 연결하지 못했습니다 (응답 없음)",
            "apiUnreachableHttp": "Edge API에 연결하지 못했습니다 (HTTP {status})",
            "apiNext": "연결을 확인한 뒤 다시 시도하세요.",
            "mintingBusy": "키 발급 중…",
            "mintedOk": "무료 500회 vc_oss_ 키 발급 완료",
            "testingTokenBusy": "인증 프로브 실행 중…",
            "testedTokenOk": "인증 프로브 및 쿼터 차감 확인 완료",
            "quotaUnreadable": "프로브는 처리됐지만 잔여 쿼터를 확인하지 못했습니다",
            "quotaLabel": "잔여 쿼터",
            "usedLabel": "사용",
            "expiresLabel": "만료",
            "attestBusy": "엔클레이브 증명 서명 중…",
            "attestRecordedOk": "VC-OSS 엔클레이브 증명 서명·저장 완료",
            "errorPrefix": "오류",
        }
        if is_ko
        else {
            "copied": "Copied",
            "apiUnreachableNet": "Could not reach the Edge API (no response)",
            "apiUnreachableHttp": "Could not reach the Edge API (HTTP {status})",
            "apiNext": "Check your connection and try again.",
            "mintingBusy": "Minting key…",
            "mintedOk": "Issued free 500-call vc_oss_ key",
            "testingTokenBusy": "Running authenticated probe…",
            "testedTokenOk": "Authenticated probe & quota verified",
            "quotaUnreadable": "The probe went through, but the remaining quota could not be read",
            "quotaLabel": "quota",
            "usedLabel": "used",
            "expiresLabel": "exp",
            "attestBusy": "Signing attestation…",
            "attestRecordedOk": "Recorded signed VC-OSS attestation",
            "errorPrefix": "Error",
        }
    )
    # R4-12: the trusted publisher key in the page configuration comes from the independently
    # configured publisher pin, not from the manifest or from any Edge response.
    pin_doc = json.loads((SITE / "tools" / "release-publisher-pin.json").read_text(encoding="utf-8"))
    pin_hex = str(pin_doc["ed25519_public_key_hex"]).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", pin_hex):
        raise ValueError("tools/release-publisher-pin.json must hold a 64-hex ed25519_public_key_hex")
    reg_strings = {
        **reg_strings,
        "publisherPubKeyHex": pin_hex,
        "attestUnverified": (
            "게시자 고정 키로 서명이 확인되지 않았거나 제출한 내용과 다릅니다. 증명을 표시하지 않습니다"
            if is_ko
            else "the attestation does not verify under the pinned publisher key or differs from what was submitted; it is not shown"
        ),
        "receiptNotStored": (
            "영수증이 저장되지 않았습니다. 위 응답이 서명된 결과입니다"
            if is_ko
            else "Receipt was not stored; the signed result is the response above"
        ),
    }
    reg_json = json.dumps(reg_strings, ensure_ascii=False, indent=2)
    title = (
        "무료 오픈소스 CI 키 발급 & 엔클레이브 검증키 레지스트리 — Vericull v5.0"
        if is_ko
        else "Free Open-Source CI Keys & Enclave Verifier Key Registry — Vericull v5.0"
    )
    desc = (
        "30일·500회 무료 Ed25519 vc_oss_ Bearer 키를 발급하거나, 자체 호스팅 엔클레이브의 Ed25519 검증 키를 VERICULL-ATTEST-V4로 등록합니다."
        if is_ko
        else "Mint a free 500-call / 30-day Ed25519 vc_oss_ Bearer token or register a self-hosted enclave Ed25519 verifier key under VERICULL-ATTEST-V4."
    )

    return f"""{head_block(lang, title, desc, "/pilot/", "/ko/pilot/", pretendard_href)}
{nav_block(lang, "pilot", "/pilot/" if is_ko else "/ko/pilot/")}

  <main id="main-content">
    <section class="subpage-hero" aria-labelledby="pilot-title">
      <div class="wrap">
        <p class="eyebrow">{"FREE PUBLIC OPEN-SOURCE INFRASTRUCTURE · " if not is_ko else "무료 공개 오픈소스 인프라 · "}<span class="ember-inline">CLOUDFLARE KV + RFC 8032 ED25519</span></p>
        <h1 class="subpage-title" id="pilot-title">{"Issue a free 500-call CI/Suite key, or register your enclave verifier key." if not is_ko else "무료 500회 CI·스위트 키를 발급하거나 자체 엔클레이브 검증키를 등록하세요."}</h1>
        <p class="serif-lead">
          {"The Vericull v5.0 engine, CLI and Worker sources are open-source (" if not is_ko else "Vericull v5.0의 엔진·CLI·Worker 소스는 유료 과금 계층이 없는 오픈소스("}
          <a href="/LICENSE.txt"><code>MIT OR Apache-2.0</code></a>
          {") with zero commercial tiers. Mint a free 30-day vc_oss_... Bearer token for Edge-signed PR or Suite receipts, or register a self-generated Ed25519 public key." if not is_ko else ")입니다. Edge가 서명하는 PR·Suite 영수증에 쓸 30일짜리 무료 vc_oss_... Bearer 토큰을 발급하거나, 자체 생성한 Ed25519 공개키를 등록하세요."}
        </p>
      </div>
    </section>

    <section class="pilot-band" aria-label="{"Free CI token issuance and open-source verifier key registry" if not is_ko else "무료 CI 토큰 발급과 오픈소스 검증키 레지스트리"}">
      <div class="wrap pilot-grid">
        <div class="mockup-stage" id="token-form-window">
          <div class="macos-window">
            <div class="macos-titlebar">
              {macos_dots(lang)}
              <div class="macos-title">POST /api/v1/tokens/issue — VERICULL-TOKEN-V4</div>
              <span class="mono text-ash">{"500 CALLS · FREE" if not is_ko else "500회 · 무료"}</span>
            </div>
            <form class="form-window-body" id="token-form" method="post" autocomplete="off">
              <noscript><p class="body-sm">{"This form needs JavaScript. Nothing is sent without it." if not is_ko else "이 양식은 JavaScript가 있어야 동작합니다. JavaScript 없이는 아무것도 보내지 않습니다."}</p></noscript>
              <p class="body-sm">
                {"Mint a free Ed25519-signed vc_oss_... Bearer token for remote-sarif, kasan-collect, or all 5 /api/v1/suite/* endpoints." if not is_ko else "remote-sarif, kasan-collect 및 5대 /api/v1/suite/* 엔드포인트에서 쓸 수 있는 무료 Ed25519 서명 vc_oss_... 토큰을 발급합니다."}
              </p>

              <div class="form-row-two">
                <div class="form-field">
                  <label class="form-label" for="token-org">{"PROJECT / ORG SLUG (a-z0-9-)" if not is_ko else "프로젝트·조직 슬러그 (a-z0-9-)"}</label>
                  <input class="input-control mono-input" id="token-org" name="org_slug" type="text" placeholder="acme-oss" pattern="[a-z0-9][a-z0-9\\-]{{1,39}}" required>
                </div>
                <div class="form-field">
                  <label class="form-label" for="token-scope">{"PIPELINE SCOPE" if not is_ko else "파이프라인 범위"}</label>
                  <select class="select-control" id="token-scope" name="scope">
                    <option value="ci-gate">{"CI Gate (SARIF 2.1.0 + 7-Mode VCND)" if not is_ko else "CI 게이트 (SARIF 2.1.0 + 7-모드 VCND)"}</option>
                    <option value="kernel-lab">{"Sanitizer Lab (S0–S4 + VC-R04 Wilson)" if not is_ko else "새니타이저 랩 (S0–S4 + VC-R04 Wilson)"}</option>
                    <option value="suite-api">{"5-Service Suite API (Audit / Arena / RTL / Router / Memory)" if not is_ko else "5대 스위트 API (감사 / 아레나 / RTL / 라우터 / 기억)"}</option>
                  </select>
                </div>
              </div>

              <div class="form-field">
                <label class="form-label" for="token-email">{"MAINTAINER CONTACT EMAIL" if not is_ko else "메인테이너 연락 이메일"}</label>
                <input class="input-control" id="token-email" name="contact_email" type="email" placeholder="maintainer@project.org" required>
                <p class="body-sm" id="token-email-note">{"Stored with the key record until the key expires (30 days). It is not shown in receipts." if not is_ko else "이 이메일은 키 기록과 함께 키 만료(30일)까지 보관되며 영수증에는 표시되지 않습니다."}</p>
              </div>

              <div class="cta-row">
                <button class="btn btn-primary btn-compact" id="token-submit-btn" type="submit" disabled>{"Mint Free 500-Call Key" if not is_ko else "무료 500회 키 즉시 발급"}</button>
                <span class="mono text-ash" id="token-status" role="status">{"Ready" if not is_ko else "준비됨"}</span>
              </div>

              <div class="live-output-box" id="token-output-box" hidden>
                <div class="editor-caption-row">
                  <span>{"ISSUED OPEN-SOURCE BEARER KEY (EDGE KV)" if not is_ko else "발급된 오픈소스 Bearer 키 (EDGE KV)"}</span>
                  <button class="copy-btn" type="button" data-copy-target="token-value" data-copied-announce="{"Copied key" if not is_ko else "키 복사됨"}">{"Copy Key" if not is_ko else "키 복사"}</button>
                </div>
                <pre class="pre-wrap-code" id="token-value"></pre>
                <p class="mono text-ash" id="token-meta"></p>

                <div class="editor-caption-row mt-8">
                  <span>{"RUN AUTHENTICATED CLI GATE" if not is_ko else "인증 CLI 게이트 실행"}</span>
                  <button class="copy-btn" type="button" data-copy-target="token-cli-cmd" data-copied-announce="{"Copied CLI command" if not is_ko else "CLI 명령 복사됨"}">{"Copy CLI" if not is_ko else "CLI 복사"}</button>
                </div>
                <pre class="pre-wrap-code" id="token-cli-cmd"></pre>

                <div class="cta-row mt-8">
                  <button class="btn btn-secondary btn-compact" id="token-test-btn" type="button">{"Run Authenticated Edge Probe (1 Call) →" if not is_ko else "인증 Edge 프로브 실행 (1회 차감) →"}</button>
                </div>

                <div class="live-output-box" id="token-test-box" hidden>
                  <p class="eyebrow">{"LIVE 7-MODE VCND COMMENT-SHADOW PROBE &amp; QUOTA CHECK" if not is_ko else "7-모드 VCND 주석 그림자 실시간 프로브 &amp; 쿼터 확인"}</p>
                  <p class="mono" id="token-test-summary"></p>
                  <p class="mono text-ash">
                    {"Stored KV Receipt:" if not is_ko else "저장된 KV 영수증:"} <a id="token-receipt-link" href="/api/v1/health" target="_blank" rel="noopener noreferrer"></a>
                  </p>
                </div>
              </div>
            </form>
          </div>
        </div>

        <div class="mockup-stage" id="attest-form-window">
          <div class="macos-window">
            <div class="macos-titlebar">
              {macos_dots(lang)}
              <div class="macos-title">POST /api/v1/attestations — VERICULL-ATTEST-V4</div>
              <span class="mono text-ash">{"VC-OSS RECEIPT" if not is_ko else "VC-OSS 영수증"}</span>
            </div>
            <form class="form-window-body" id="attest-form" method="post" autocomplete="off">
              <noscript><p class="body-sm">{"This form needs JavaScript. Nothing is sent without it." if not is_ko else "이 양식은 JavaScript가 있어야 동작합니다. JavaScript 없이는 아무것도 보내지 않습니다."}</p></noscript>
              <p class="body-sm">
                {"Register an open-source CI runner or disconnected C11/C++17 enclave profile and bind your 64-hex Ed25519 public key into a signed VERICULL-ATTEST-V4 receipt." if not is_ko else "오픈소스 CI 러너 또는 폐쇄망 C11/C++17 엔클레이브 프로필을 등록하고, 64자리 16진 Ed25519 공개키를 서명된 VERICULL-ATTEST-V4 영수증에 묶습니다."}
              </p>

              <div class="form-row-two">
                <div class="form-field">
                  <label class="form-label" for="attest-org">{"PROJECT / ENCLAVE NAME" if not is_ko else "프로젝트·엔클레이브 이름"}</label>
                  <input class="input-control" id="attest-org" name="org_name" type="text" placeholder="{"Open Systems Verification Lab" if not is_ko else "예: 오픈 시스템 검증 랩"}" required>
                </div>
                <div class="form-field">
                  <label class="form-label" for="attest-email">{"MAINTAINER EMAIL" if not is_ko else "메인테이너 이메일"}</label>
                  <input class="input-control" id="attest-email" name="contact_email" type="email" placeholder="sec-ops@project.org" required>
                  <p class="body-sm" id="attest-email-note">{"This email becomes part of the signed attestation record. Anyone who has the Reference ID can read it for 365 days." if not is_ko else "이 이메일은 서명된 증명 기록에 포함됩니다. Reference ID를 아는 사람은 365일 동안 조회할 수 있습니다."}</p>
                </div>
              </div>

              <div class="form-row-two">
                <div class="form-field">
                  <label class="form-label" for="attest-profile">{"DEPLOYMENT PROFILE" if not is_ko else "배포 프로필"}</label>
                  <select class="select-control" id="attest-profile" name="deployment_profile">
                    <option value="github-actions">{"GitHub Actions (SARIF 2.1.0 Gate)" if not is_ko else "GitHub Actions (SARIF 2.1.0 게이트)"}</option>
                    <option value="gitlab-self-hosted">{"GitLab Self-Hosted Runner (Offline CLI)" if not is_ko else "GitLab 자체 호스팅 러너 (오프라인 CLI)"}</option>
                    <option value="airgap-c11">{"Air-Gapped C11 / C++17 Enclave (libvericull_core)" if not is_ko else "에어갭 C11 / C++17 엔클레이브 (libvericull_core)"}</option>
                  </select>
                </div>
                <div class="form-field">
                  <label class="form-label" for="attest-repos">{"REPOSITORIES / MODULES" if not is_ko else "저장소·모듈 수"}</label>
                  <input class="input-control mono-input" id="attest-repos" name="repo_count" type="number" min="1" max="100000" value="12" required>
                </div>
              </div>

              <div class="form-field">
                <label class="form-label" for="attest-stack">{"SCANNER &amp; TARGET LANGUAGES" if not is_ko else "스캐너 및 대상 언어"}</label>
                <input class="input-control" id="attest-stack" name="target_stack" type="text" placeholder="{"CodeQL + Verilator + ASan on C/Rust/SystemVerilog" if not is_ko else "예: C/Rust/SystemVerilog 대상 CodeQL + Verilator + ASan"}" required>
              </div>

              <div class="form-field">
                <label class="form-label" for="attest-pubkey">{"SELF-GENERATED ED25519 PUBLIC KEY HEX (OPTIONAL, 64 HEX)" if not is_ko else "자체 생성 Ed25519 공개키 16진수 (선택, 64자리)"}</label>
                <input class="input-control mono-input" id="attest-pubkey" name="verifier_pubkey_hex" type="text" placeholder="{"비워 두면 Edge 검증 공개키 사용" if is_ko else "Leave blank to use the Edge verifier key"}" pattern="[0-9a-fA-F]{{64}}">
              </div>

              <div class="form-field">
                <label class="form-label" for="attest-notes">{"ENCLAVE NOTES (OPTIONAL)" if not is_ko else "엔클레이브 메모 (선택)"}</label>
                <textarea class="textarea-control" id="attest-notes" name="deployment_notes" placeholder="{"e.g., Isolated runner verifying SARIF + Corvel Dry-Lab RTL invariants" if not is_ko else "예: SARIF와 Corvel Dry-Lab RTL 불변량을 검증하는 격리 러너"}"></textarea>
              </div>

              <div class="cta-row">
                <button class="btn btn-primary btn-compact" id="attest-submit-btn" type="submit" disabled>{"Register & Sign VC-OSS Attestation" if not is_ko else "VC-OSS 엔클레이브 증명 등록·서명"}</button>
                <span class="mono text-ash" id="attest-status" role="status">{"Ready" if not is_ko else "준비됨"}</span>
              </div>

              <div class="live-output-box" id="attest-output-box" hidden>
                <p class="eyebrow">{"VERICULL-ATTEST-V4 · RECORDED IN EDGE KV" if not is_ko else "VERICULL-ATTEST-V4 · EDGE KV에 기록됨"}</p>
                <dl class="digest-dl">
                  <dt>Reference ID</dt>
                  <dd id="attest-ref-id"></dd>
                  <dt>{"Ed25519 Seal" if not is_ko else "Ed25519 봉인"}</dt>
                  <dd id="attest-sig-hex"></dd>
                  <dt>{"KV Endpoint" if not is_ko else "KV 엔드포인트"}</dt>
                  <dd><a id="attest-lookup-link" href="/api/v1/health" target="_blank" rel="noopener noreferrer"></a></dd>
                </dl>

                <div class="editor-caption-row mt-8">
                  <span>{"VERIFY ATTESTATION OFFLINE" if not is_ko else "증명 오프라인 검증"}</span>
                  <button class="copy-btn" type="button" data-copy-target="attest-verify-cmd" data-copied-announce="{"Copied verify command" if not is_ko else "검증 명령 복사됨"}">{"Copy Verify" if not is_ko else "검증 명령 복사"}</button>
                </div>
                <pre class="pre-wrap-code" id="attest-verify-cmd"></pre>

                <div class="cta-row mt-8">
                  <a class="btn btn-primary btn-compact" id="attest-download-btn" href="/pilot/">{"Download Signed Attestation (.json)" if not is_ko else "서명된 증명 (.json) 다운로드"}</a>
                </div>
              </div>
            </form>
          </div>
        </div>
      </div>
    </section>
  </main>

{footer_block(lang, "/pilot/", "/ko/pilot/")}

  {copy_status(lang)}
  <script type="application/json" id="vc-registry-strings">
{reg_json}
  </script>
  <script type="module" src="/scripts/pilot.js"></script>
</body>
</html>
"""


def render_404() -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>404 — Vericull v5.0</title>
  {FAVICON_ICO_LINK}
  <link rel="icon" href="/favicon.svg" type="image/svg+xml">
  <link rel="stylesheet" href="/styles/site.css">
  <link rel="stylesheet" href="/styles/charm-dock.css">
</head>
{nav_block("en", "", "/ko/")}
  <main class="wrap feature-band" id="main-content">
    <p class="eyebrow">404 · VCND_SPAN_NOT_FOUND</p>
    <h1 class="heading-lg">The requested byte path is absent on disk.</h1>
    <p class="serif-prose">Return to the open-source Vericull v5.0 Workbench &amp; 5-Service Suite, or switch to the Korean mirror.</p>
    <div class="cta-row">
      <a class="btn btn-primary" href="/">Open the Workbench</a>
      <a class="btn btn-secondary" href="/suite/">5-Service Suite →</a>
      <a class="btn btn-secondary" href="/ko/" hreflang="ko"><span class="sys-hangul" lang="ko">한국어 워크벤치 열기</span> →</a>
    </div>
  </main>
{footer_block("en", "/", "/ko/")}
</body>
</html>
"""


def write_page(rel: str, content: str) -> None:
    if rel.startswith("ko/") and rel.endswith(".html"):
        content = ko_typography.polish_ko_html(content)
    out = PUB / rel
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(content, encoding="utf-8")


def main() -> None:
    manifest = json.loads((PUB / "releases" / "manifest.json").read_text(encoding="utf-8"))
    dossiers_doc = json.loads((PUB / "data" / "forensic-dossiers.json").read_text(encoding="utf-8"))
    pretendard_href = find_pretendard_woff2()

    write_page("index.html", render_home("en", manifest, dossiers_doc, pretendard_href))
    write_page("ko/index.html", render_home("ko", manifest, dossiers_doc, pretendard_href))

    write_page("suite/index.html", render_suite("en", manifest, pretendard_href))
    write_page("ko/suite/index.html", render_suite("ko", manifest, pretendard_href))

    write_page("docs/index.html", render_docs("en", manifest, dossiers_doc, pretendard_href))
    write_page("ko/docs/index.html", render_docs("ko", manifest, dossiers_doc, pretendard_href))

    write_page("integrations/index.html", render_integrations("en", manifest, pretendard_href))
    write_page("ko/integrations/index.html", render_integrations("ko", manifest, pretendard_href))

    write_page("downloads/index.html", render_downloads("en", manifest, pretendard_href))
    write_page("ko/downloads/index.html", render_downloads("ko", manifest, pretendard_href))

    write_page("pilot/index.html", render_pilot("en", pretendard_href))
    write_page("ko/pilot/index.html", render_pilot("ko", pretendard_href))

    write_page("404.html", render_404())

    site_codex.write_charm_data()     # /scripts/charm-data.js: tool names and dock labels
    site_extra.write_cases_assets()   # /scripts/family-gates.js and /cases/receipts/manifest.json, before the page prints the manifest hash
    for lang, prefix in (("en", ""), ("ko", "ko/")):
        about_title = "회사 소개 — Vericull" if lang == "ko" else "About Vericull — RISCON Labs"
        about_desc = ("Vericull은 RISCON Labs의 사이버보안 연구개발 조직입니다. 검증 엔진과 제품, 공개 근거, 검증 범위를 소개합니다." if lang == "ko" else "Vericull is the cybersecurity R&D group within RISCON Labs. Read about our verification engines, products, public evidence and verification scope.")
        write_page(f"{prefix}about/index.html", site_about.render_about(
            lang, head_block(lang, about_title, about_desc, "/about/", "/ko/about/", pretendard_href),
            nav_block(lang, "about", "/about/" if lang == "ko" else "/ko/about/"), footer_block(lang, "/about/", "/ko/about/")))
        other = "/cases/" if lang == "ko" else "/ko/cases/"
        title = "사업별 보안 — Vericull" if lang == "ko" else "Security by Business — Vericull"
        desc = ("리스콘랩스 각 사업의 증명 요건과 Vericull의 담당 검사: 법률, 국방·전략, 금융, 의무기록, 반도체 설계, 보건의료 연구, 계정."
                if lang == "ko" else
                "What each RISCON Labs business has to be able to prove, and the Vericull check that covers it: law, defence and strategy, finance, medical records, semiconductor design, health research, accounts.")
        write_page(f"{prefix}cases/index.html", site_extra.render_cases(
            lang, head_block(lang, title, desc, "/cases/", "/ko/cases/", pretendard_href), nav_block(lang, "cases", other), footer_block(lang, "/cases/", "/ko/cases/")))
        pqc_other = "/pqc/" if lang == "ko" else "/ko/pqc/"
        pqc_title = "Vericull PQC: 양자내성암호 전환 허브" if lang == "ko" else "Vericull PQC: Post-Quantum Cryptography Hub"
        pqc_desc = (
            "NIST FIPS 203, 204, 205 공개 도구(pq-verify, pqc-inventory, tls-pq-probe)와 PQ First-Aid 대비 안내를 Vericull 증거 게이트와 연결한 허브입니다."
            if lang == "ko"
            else "Preparedness hub connecting open NIST FIPS 203, 204 and 205 tools (pq-verify, pqc-inventory, tls-pq-probe) and PQ First-Aid to Vericull's fail-closed evidence gate."
        )
        write_page(f"{prefix}pqc/index.html", site_extra.render_pqc(
            lang, head_block(lang, pqc_title, pqc_desc, "/pqc/", "/ko/pqc/", pretendard_href), nav_block(lang, "pqc", pqc_other), footer_block(lang, "/pqc/", "/ko/pqc/")))

    domain_pages = ("domainre/index.html", "ko/domainre/index.html")
    domain_docs = {"how": ("How It Reads", "분석 방법"), "record": ("Measured Record", "실측 기록"), "limits": ("Scope and Limits", "범위와 한계")}
    if DOMAIN_ENGINE.is_file():
        write_page(domain_pages[0], render_domain("en", pretendard_href))
        write_page(domain_pages[1], render_domain("ko", pretendard_href))
        for page, (en_name, ko_name) in domain_docs.items():
            for lang, prefix in (("en", ""), ("ko", "ko/")):
                en_path, ko_path = f"/domainre/{page}/", f"/ko/domainre/{page}/"
                title = f"Vericull Domain — {ko_name if lang == 'ko' else en_name}"
                desc = next(what for key, _, _, what in site_extra.domain_pages(lang) if key == f"domain-{page}")
                write_page(f"{prefix}domainre/{page}/index.html", site_extra.render_domain_doc(
                    lang, page, head_block(lang, title, desc, en_path, ko_path, pretendard_href),
                    nav_block(lang, f"domain-{page}", en_path if lang == "ko" else ko_path), footer_block(lang, en_path, ko_path)))
        print("OK  Rendered /domainre/ and its three explanatory pages in both languages (engine bundle installed)")
    else:
        for rel in (*domain_pages, *(f"{prefix}domainre/{page}/index.html" for page in domain_docs for prefix in ("", "ko/"))):
            (PUB / rel).unlink(missing_ok=True)
    print("OK  Rendered Vericull EN/KO pages and 404.html")
    write_site_files()


if __name__ == "__main__":
    main()
