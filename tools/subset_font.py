#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Subset PretendardVariable.woff2 to the characters used across the Vericull v4.0.0 pages,
404.html, scripts, and forensic-dossiers.json, then write content-hashed woff2 and update
public/styles/site.css + all 6 /ko/**/index.html preload links.

Run with:
  uv run --with fonttools --with brotli python3 tools/subset_font.py
"""
import glob
import hashlib
import os
import re
import subprocess
import sys

from fontTools.ttLib import TTFont

SITE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PUB = os.path.join(SITE, "public")
FONTS = os.path.join(PUB, "fonts")
OUT = os.path.join(FONTS, "pretendard-ko-subset.tmp.woff2")

SRC_CANDIDATES = [
    os.environ.get("PRETENDARD_SRC", ""),
    os.path.join(SITE, "tools", "fonts", "PretendardVariable.woff2"),
]
SRC = next((p for p in SRC_CANDIDATES if p and os.path.isfile(p)), "")
if not SRC:
    raise SystemExit("PretendardVariable.woff2 source not found; set PRETENDARD_SRC")

KO_PAGES = (
    "ko/index.html",
    "ko/about/index.html",
    "ko/cases/index.html",
    "ko/suite/index.html",
    "ko/docs/index.html",
    "ko/integrations/index.html",
    "ko/downloads/index.html",
    "ko/pilot/index.html",
    "ko/security/index.html",
    "ko/ntsb/index.html",
)
EN_PAGES = (
    "index.html",
    "about/index.html",
    "cases/index.html",
    "suite/index.html",
    "docs/index.html",
    "integrations/index.html",
    "downloads/index.html",
    "pilot/index.html",
    "security/index.html",
    "ntsb/index.html",
    "404.html",
)

# /domainre/ exists only while its engine bundle is installed; its text is taken from the page
# generator's source as well, so the subset already covers it on the day the bundle arrives.
OPTIONAL_PAGES = tuple(
    rel
    for rel in (
        "ko/domainre/index.html",
        "ko/domainre/how/index.html",
        "ko/domainre/record/index.html",
        "ko/domainre/limits/index.html",
        "domainre/index.html",
        "domainre/how/index.html",
        "domainre/record/index.html",
        "domainre/limits/index.html",
    )
    if os.path.isfile(os.path.join(PUB, rel))
)
BUILDER_SOURCES = (
    "render_pages.py",
    "site_extra.py",
    "site_about.py",
    "render_security.py",
    "build_ntsb.py",
)
combined_html = " ".join(
    open(os.path.join(PUB, rel), encoding="utf-8").read() for rel in (*KO_PAGES, *EN_PAGES, *OPTIONAL_PAGES)
) + " " + " ".join(
    open(os.path.join(SITE, "tools", fn), encoding="utf-8").read() for fn in BUILDER_SOURCES
)
combined_js = " ".join(
    open(p, encoding="utf-8").read() for p in sorted(glob.glob(os.path.join(PUB, "scripts", "*.js")))
)
dossiers = open(os.path.join(PUB, "data", "forensic-dossiers.json"), encoding="utf-8").read()

# Tags are kept: placeholders and other attribute text are drawn with the page font too.
text = combined_html + " " + combined_js + " " + dossiers
chars = set(text)
chars.update(chr(c) for c in range(0x20, 0x7F))
chars.update("·…–—‘’“”→←↑↓±×÷°%≥≤Σ")
chars = "".join(sorted(c for c in chars if c.isprintable()))

tmp = os.path.join(SITE, "tools", "fonts", "subset-chars.txt")
open(tmp, "w", encoding="utf-8").write(chars)
subprocess.run(
    [
        sys.executable,
        "-m",
        "fontTools.subset",
        SRC,
        f"--text-file={tmp}",
        "--flavor=woff2",
        "--layout-features=*",
        f"--output-file={OUT}",
    ],
    check=True,
)

# OFL reserved names stay in attribution metadata and are removed from font identities.
with TTFont(OUT) as font:
    identity_names = {1, 3, 4, 6, 16, 18, 20, 21, 25}
    if "fvar" in font:
        identity_names.update(instance.postscriptNameID for instance in font["fvar"].instances)
    for record in font["name"].names:
        if record.nameID in identity_names:
            value = record.toUnicode()
            value = value.replace("Pretendard Variable", "Vericull Korean")
            record.string = value.replace("PretendardVariable", "VericullKorean")
    font.recalcTimestamp = False
    font.save(OUT)

data = open(OUT, "rb").read()
name = f"pretendard-ko-{hashlib.sha256(data).hexdigest()[:10]}.woff2"
for old in os.listdir(FONTS):
    if old.startswith("pretendard-ko-") and old != os.path.basename(OUT):
        os.remove(os.path.join(FONTS, old))
os.replace(OUT, os.path.join(FONTS, name))

for rel in ("styles/site.css", *KO_PAGES, *(p for p in OPTIONAL_PAGES if p.startswith("ko/"))):
    path = os.path.join(PUB, rel)
    src = open(path, encoding="utf-8").read()
    updated = re.sub(r"/fonts/pretendard-ko-[0-9a-zA-Z._-]+[.]woff2", f"/fonts/{name}", src)
    open(path, "w", encoding="utf-8").write(updated)

hangul = sum(1 for c in chars if "\uac00" <= c <= "\ud7a3")
print(f"{name}: {len(data)} bytes, {len(chars)} characters ({hangul} Hangul syllables)")
