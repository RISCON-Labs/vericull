# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Korean typographic line-breaking post-processor for rendered HTML.

Prevents Chromium/WebKit mid-phrase breaks in Korean prose:
  1. Wraps short middot groups (e.g. 입력·판정·검증, 브라우저·CLI·API) in
     <span class="ko-keep"> so UAX#14 break-after-middot never orphans "입력·".
  2. Wraps short inseparable Korean noun/quantifier/bound-noun phrases
     (e.g. 오판 한 번의, 뒷받침 근거를, 부재 클레임을, 서명 영수증을, 추가 검사를,
     할 수, 하는 것) so compound terms never split across lines.

Operates strictly on text nodes inside prose containers within <main>,
preserving all tags, attributes, entities, scripts, code blocks, and
ASCII spaces (no invisible Unicode control characters, no &nbsp; copy bugs).
"""
from __future__ import annotations

from html.parser import HTMLParser
import re

VOID_TAGS = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input",
    "link", "meta", "param", "source", "track", "wbr",
})

SKIP_TAGS = frozenset({
    "script", "style", "code", "pre", "textarea", "kbd", "samp",
    "svg", "math", "title", "option", "noscript", "button",
})

PROSE_TAGS = frozenset({
    "p", "li", "dd", "dt", "h1", "h2", "h3", "h4", "blockquote", "figcaption",
})

SKIP_CLASSES = frozenset({
    "mono", "eyebrow", "terminal-bar", "release-meta", "code-line",
    "ko-keep", "pre-code", "case-chips", "site-menu-kicker",
})

SKIP_IDS = frozenset({
    "cases-count", "pkg-running-worker",
})

# Short inseparable Korean phrases (compound nouns, quantifier phrases, bound nouns).
# Ordered longest-first inside alternation; every matched phrase is kept <= 13 chars.
JOSA = r"(?:[이가은는을를의로에와과도만]|에서|으로|까지|부터|처럼|보다)?"
PUNCT = r"[,.:;]?"

PHRASE_PATTERNS = [
    # 1. Short middot groups (2-4 items, no spaces, <= 16 chars)
    r"[0-9A-Za-z가-힣+-]+(?:·[0-9A-Za-z가-힣+-]+)+[가-힣]{0,2}" + PUNCT,
    # 2. High-impact 3-word / quantifier / demonstrative phrases
    r"오판 한 번의",
    r"(?:한|두|세|네|다섯|여섯|일곱|여덟|아홉|열|열두) (?:번|사람|가지|개|건|곳|줄)" + JOSA + PUNCT,
    r"(?:각|이|그) (?:사업|조사|주장|상태|수치|기록|결과|자료|파일|단계|요건|검사)" + JOSA + PUNCT,
    r"(?:검증|재현|추적|확인) 가능한",
    r"(?:현재|아직) 구축",
    # 3. Compound nouns / fixed technical pairs observed splitting mid-term
    r"(?:뒷받침|검증|판정|객관적) 근거" + JOSA + PUNCT,
    r"(?:존재|부재) 클레임" + JOSA + PUNCT,
    r"(?:서명|실행|판단|잠금|전달|갱신) 영수증" + JOSA + PUNCT,
    r"(?:추가|담당|형식|격리|기준|정기|사후) (?:검사|검증|검토|감사)" + JOSA + PUNCT,
    r"(?:핵심|네이티브|공개|포렌식) (?:엔진|코어|약속|신뢰)" + JOSA + PUNCT,
    r"(?:보안|신뢰|판정|라벨|지정된) (?:주장|체계|판정|도구|규칙|기준|약속)" + JOSA + PUNCT,
    r"(?:어휘|구축|검증|실행|훈련|프로덕션|격리된|고객) (?:상태|단계|범위|환경|내역)" + JOSA + PUNCT,
    r"(?:소스|바이트|근거|인용) (?:위치|바이트|파일|구간|패턴)" + JOSA + PUNCT,
    r"(?:재현|시행|회귀) (?:횟수|수|시행|시험)" + JOSA + PUNCT,
    r"(?:반도체|증명|정규|발행자|기준|분석|구조상|동일한|기록된|현장|외부|라이브러리|연구개발) "
    r"(?:설계|요건|페이로드|키|기록|결과|위험|자료|해시|정확도|탐지|ASI|파이프라인|함수|조직)" + JOSA + PUNCT,
    r"(?:AI|Suite|Ed25519|Wilson) (?:사고|시스템|서비스|영수증|서명|기준|구간)" + JOSA + PUNCT,
    r"사이버보안 연구개발",
    r"오프라인 검증기" + JOSA + PUNCT,
    r"64-트리 분류기" + JOSA + PUNCT,
    # 4. Korean bound nouns (수, 것, 데, 뒤, 때) attached to immediately preceding adnominal
    r"[가-힣]{1,4} 수(?:\s+(?:있|없)[가-힣]{1,4})?" + PUNCT,
    r"[가-힣]{1,4} (?:뒤|때)" + JOSA + PUNCT,
    r"(?:하는|되는|있는|없는|쓴|낸|둔) (?:것|데|점)" + JOSA + PUNCT,
]

COMBINED_RE = re.compile("|".join(f"(?:{p})" for p in PHRASE_PATTERNS))


def _wrap_text(text: str) -> str:
    if not text or not text.strip():
        return text
    # Quick bail-out if no Hangul and no middot
    if "·" not in text and not any("\uac00" <= ch <= "\ud7a3" for ch in text):
        return text

    def _repl(m: re.Match[str]) -> str:
        s = m.group(0)
        # Keep mobile (390px) completely overflow-safe: skip overly long matches
        max_len = 16 if "·" in s and " " not in s else 12
        if len(s) > max_len:
            return s
        # Keep trailing punctuation outside nowrap if it helps line fit, except keep as-is when short
        return f'<span class="ko-keep">{s}</span>'

    return COMBINED_RE.sub(_repl, text)


class _KoTypographyParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.out: list[str] = []
        self.in_main = 0
        self.skip_depth = 0
        self.prose_depth = 0
        self.stack: list[tuple[str, bool, bool]] = []  # (tag, added_skip, added_prose)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        raw = self.get_starttag_text() or f"<{tag}>"
        self.out.append(raw)
        t = tag.lower()
        if t in VOID_TAGS:
            return
        if t == "main":
            self.in_main += 1
        cls_val = ""
        id_val = ""
        for k, v in attrs:
            kl = k.lower()
            if kl == "class" and v:
                cls_val = v
            elif kl == "id" and v:
                id_val = v
        classes = set(cls_val.split())
        added_skip = (t in SKIP_TAGS) or bool(classes & SKIP_CLASSES) or (id_val in SKIP_IDS)
        added_prose = (t in PROSE_TAGS) and not added_skip
        if added_skip:
            self.skip_depth += 1
        if added_prose:
            self.prose_depth += 1
        self.stack.append((t, added_skip, added_prose))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        raw = self.get_starttag_text() or f"<{tag}/>"
        self.out.append(raw)

    def handle_endtag(self, tag: str) -> None:
        self.out.append(f"</{tag}>")
        t = tag.lower()
        if t == "main" and self.in_main > 0:
            self.in_main -= 1
        for idx in range(len(self.stack) - 1, -1, -1):
            st_tag, added_skip, added_prose = self.stack[idx]
            if st_tag == t:
                if added_skip and self.skip_depth > 0:
                    self.skip_depth -= 1
                if added_prose and self.prose_depth > 0:
                    self.prose_depth -= 1
                del self.stack[idx]
                break

    def handle_data(self, data: str) -> None:
        if self.in_main > 0 and self.prose_depth > 0 and self.skip_depth == 0:
            self.out.append(_wrap_text(data))
        else:
            self.out.append(data)

    def handle_entityref(self, name: str) -> None:
        self.out.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        self.out.append(f"&#{name};")

    def handle_comment(self, data: str) -> None:
        self.out.append(f"<!--{data}-->")

    def handle_decl(self, decl: str) -> None:
        self.out.append(f"<!{decl}>")

    def handle_pi(self, data: str) -> None:
        self.out.append(f"<?{data}>")


def polish_ko_html(html_doc: str) -> str:
    """Apply Korean typographic line-breaking wraps to prose inside <main>."""
    parser = _KoTypographyParser()
    parser.feed(html_doc)
    parser.close()
    return "".join(parser.out)
