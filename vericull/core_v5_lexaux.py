# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""ABI 500 lexer matchers and lookahead: the pure-Python port of native/vericull_v5_lexutil.inc
and native/vericull_v5_lexidx.inc (same decisions byte for byte). The nested-comment tables and
the failed-quote-search memo make the classifier O(N); the ABI 402 lexer in
vericull/core.py re-reads the buffer for the same answers and is neither imported nor modified."""

from __future__ import annotations

from array import array
from typing import Any

VERICULL_LANG_AUTO, VERICULL_LANG_C, VERICULL_LANG_CPP, VERICULL_LANG_RUST = 0, 1, 2, 3
VERICULL_LANG_GO, VERICULL_LANG_TS_JS, VERICULL_LANG_VERILOG, VERICULL_LANG_TEXT = 4, 5, 6, 7
VERICULL_LANG_PYTHON_HASH = 8
_U32 = "I" if array("I").itemsize >= 4 else "L"
_SINGLE_QUOTE_FOUND, _SINGLE_QUOTE_NONE = -1, -2
_CPP_RAW_PREFIXES = (b'R"', b'LR"', b'uR"', b'UR"', b'u8R"')


def _is_ident_byte(b: int) -> bool:
    return (97 <= b <= 122) or (65 <= b <= 90) or (48 <= b <= 57) or b == 95


def _is_alnum_byte(b: int) -> bool:
    return (97 <= b <= 122) or (65 <= b <= 90) or (48 <= b <= 57)


def _py_bom(buf: bytes, avail: int) -> bool:
    """`vc5_py_bom`: UTF-8 BOM EF BB BF in the first `avail` bytes: CPython's encoding mark, not identifier bytes."""
    return avail >= 3 and buf[0] == 0xEF and buf[1] == 0xBB and buf[2] == 0xBF


def _py_fstring_prefix(buf: bytes, kind: bytearray, i: int) -> int:
    """`vc5_py_fstring_prefix`: interpolated-string prefix of the quote at buf[i]: 0 = none, 1 = f or t (PEP 750),
    2 = fr, rf, tr or rt (a raw one). The bytes just before the quote are active code spelling it (any case) and are
    a whole name: no identifier byte and no byte >= 0x80 precedes them. A prefix at offset 0, or at offset 3 just
    after the UTF-8 BOM, has no preceding identifier. bf, fb, bt, tb, ft and tf give 0."""
    two = i >= 2 and not any(kind[i - 2 : i]) and buf[i - 2 : i].lower() in (b"fr", b"rf", b"tr", b"rt")
    n = 2 if two else 1 if i >= 1 and kind[i - 1] == 0 and buf[i - 1] | 0x20 in (0x66, 0x74) else 0
    if n == 0 or i == n or (i == n + 3 and _py_bom(buf, i)):  # none; file start; or just after the BOM
        return n
    return 0 if _is_ident_byte(buf[i - n - 1]) or buf[i - n - 1] >= 0x80 else n


def _fill(kind: bytearray, start: int, end: int, value: int) -> None:
    if not 0 <= start <= end <= len(kind):  # a lexer defect: refuse, never resize the buffer
        raise ValueError("VC-R02 violation: lexer fill outside the buffer")
    kind[start:end] = bytes((value,)) * (end - start)


def _skip_line_splices(buf: bytes, pos: int) -> int:
    """Index after every `\\` LF and `\\` CR LF line splice that starts at pos."""
    while buf.startswith((b"\\\n", b"\\\r\n"), pos):
        pos += 2 if buf[pos + 1] == 0x0A else 3
    return pos


def _js_line_terminator_len(buf: bytes, k: int, limit: int) -> int:
    """Byte length of the ECMAScript line terminator at buf[k] (LF, CR, U+2028, U+2029), or 0."""
    if buf[k] in (0x0A, 0x0D):
        return 1
    return 3 if buf[k] == 0xE2 and k + 2 < limit and buf[k + 1] == 0x80 and buf[k + 2] in (0xA8, 0xA9) else 0


class _LexLookahead:
    """Per-buffer state of _match_single_quote_end (quote_start, quote_stop) and of _nested_block_closes and
    _nested_block_closed (index, anc, ahead)."""

    __slots__ = ("quote_start", "quote_stop", "index", "anc", "ahead")

    def __init__(self) -> None:
        self.quote_start = 0  # the last closing-quote search that failed started behind this quote
        self.quote_stop = 0  # and stopped here; start == stop until a search fails
        self.index: tuple[Any, bytearray] | None = None  # built at the first `/*` inside a block comment
        self.anc = array(_U32)  # empty outside a block comment
        self.ahead = False


# AUTO grammar: does the block comment that would nest at a `/*` close again? The question is
# defined by a forward walk over (position, depth) that starts behind the `/*`:
#   depth >= 2: `/*` adds a level, `*/` removes one, any other byte is skipped;
#   depth == 1: a `//` line, a "..." string and a `...` literal are skipped whole, `/*` adds a
#               level, `*/` answers true; the end of the buffer answers false.
# Walking it again from every `/*` inside a comment is quadratic; one right-to-left pass gives,
# for every position p:
#   up[p]     where a walk that is at p with depth d >= 2 first has depth d - 1;
#   closes[p] 1 iff a walk that is at p with depth 1 answers true.
# Entry hlen is the end of the buffer and entry hlen + 1 the root, "the walk never gets there":
# up[root] == root and closes[root] == 0, so the root needs no special case. The answer for
# (start, depth) is closes[up applied depth - 1 times to start]. Identical in
# native/vericull_v5_lexidx.inc and public/scripts/verifier-core-v5-lexaux.js.
def _build_nested_close_index(buf: bytes, hlen: int) -> tuple[Any, bytearray]:
    root = hlen + 1
    up = array(_U32, [root]) * (hlen + 2)
    closes = bytearray(hlen + 2)
    str_end1 = str_end2 = hlen  # where the body of a "..." string that starts at p + 1 / p + 2 ends
    newline1 = newline2 = hlen  # first LF at or after p + 1 / p + 2 (hlen if none)
    backtick1 = hlen  # first backtick at or after p + 1 (hlen if none)
    for p in range(hlen - 1, -1, -1):
        b = buf[p]
        has2 = p + 1 < hlen
        c = buf[p + 1] if has2 else 0
        opens = b == 0x2F and has2 and c == 0x2A
        ends = b == 0x2A and has2 and c == 0x2F
        t = up[p + 2] if opens else root  # where the comment that opens at p closes
        up[p] = up[t] if opens else p + 2 if ends else up[p + 1]
        if b == 0x2F and has2 and c == 0x2F:
            w = closes[newline2]
        elif b == 0x22:
            w = closes[str_end1]
        elif b == 0x60:
            w = closes[backtick1 + 1]  # no backtick left: hlen + 1 is the root
        elif opens:
            w = closes[t]
        else:
            w = 1 if ends else closes[p + 1]
        closes[p] = w
        str_end1, str_end2 = (str_end2 if b == 0x5C and has2 else p + 1 if b in (0x22, 0x0A) else str_end1), str_end1
        newline1, newline2 = (p if b == 0x0A else newline1), newline1
        if b == 0x60:
            backtick1 = p
    return up, closes


# The lexer asks at a `/*` at i inside a block comment of depth e, that is for (i + 2, e + 1),
# and needs `up` applied e times to i + 2. Following `up` e times at every `/*` is quadratic in
# the nesting depth, so the lexer carries the chain along instead. Write A(c) for the list
# up[c], up[up[c]], ... . Three facts follow from the definition of `up`:
#   (a) c is neither a `/*` nor a `*/`:  A(c) = A(c + 1)
#   (b) `*/` at c:                        A(c) = [c + 2] + A(c + 2)
#   (c) `/*` at c:                        A(c + 2) = [up[c + 2]] + A(c)
# `lookahead.anc` is a stack that holds the first entries of A(c), nearest on top, for a cursor c
# that is the lexer position, or the lexer position + 1 while `lookahead.ahead` is set. The lexer
# keeps it current with at most one push or pop per `/*` and `*/` it passes, and the stack never
# holds fewer than e - 1 entries. So `up` applied e times to i + 2 is up[i + 2] for e == 1 and
# entry e - 1 from the top for e >= 2: by (c), A(i + 2) is up[i + 2] followed by A(i).
# `lookahead.ahead`: the lexer does not nest at a `/*` at i and goes on at i + 1, while the walk
# that defines `up` steps from i to i + 2. The stack then describes i + 2, one byte ahead of the
# lexer, until the lexer has read the `*` at i + 1 (_nested_block_closed, or the lexer itself
# when that `*` ends nothing).
def _nested_block_closes(buf: bytes, hlen: int, i: int, depth: int, lookahead: _LexLookahead) -> bool:
    """The lexer is at a `/*` at i inside a block comment of depth `depth` >= 1 (i + 2 <= hlen): the answer of the
    walk from (i + 2, depth + 1). Leaves the stack at i + 2; the lexer goes on there when the answer is true and
    at i + 1 when it is false."""
    if depth < 1 or i + 2 > hlen:
        return False
    if lookahead.index is None:
        lookahead.index = _build_nested_close_index(buf, hlen)
    up, closes = lookahead.index
    anc = lookahead.anc
    m = up[i + 2]
    v = m
    if depth >= 2:
        need = depth - 1
        if len(anc) >= need:
            v = anc[len(anc) - need]
        else:  # a caller that does not keep the stack: the same node, one `up` step at a time
            s = 0
            while s < need and v != hlen + 1:
                v = up[v]
                s += 1
    answer = closes[v] != 0
    if depth == 1:
        del anc[:]  # at depth 1 nothing below the new entry is needed again
    anc.append(m)
    lookahead.ahead = not answer
    return answer


def _nested_block_closed(buf: bytes, hlen: int, i: int, j: int, depth: int, lookahead: _LexLookahead) -> None:
    """The lexer consumed a comment end: the `*` at i and the `/` at j, with line splices in between when
    j > i + 1. `depth` is the block depth after it. The lexer goes on at j + 1."""
    anc = lookahead.anc
    if depth == 0:  # the comment is over
        del anc[:]
        lookahead.ahead = False
    elif j == i + 1 and not lookahead.ahead:  # `*/` at the cursor: (b)
        if anc:
            anc.pop()
    else:
        # The stack describes j: the cursor was one ahead of a `*/` at i, or i .. j - 1 is a `*` and
        # line splices, which the walk steps over byte by byte (a).
        lookahead.ahead = False  # (a)
        if lookahead.index is not None and j + 1 < hlen and buf[j + 1] == 0x2A:
            anc.append(lookahead.index[0][j + 2])  # a `/*` at j that the lexer does not see: (c)
            lookahead.ahead = True


def _match_rust_raw_open(buf: bytes, hlen: int, i: int, lang: int) -> tuple[int, bytes] | None:
    """`r"`, `r#"`, `br"`, `cr#"` ...: (length of the opener, the closing quote and hashes), or None."""
    if lang not in (VERICULL_LANG_AUTO, VERICULL_LANG_RUST) or (i > 0 and _is_ident_byte(buf[i - 1])):
        return None
    if buf[i] == 0x72:  # 'r'
        q = i + 1
    elif buf[i] in (0x62, 0x63) and i + 1 < hlen and buf[i + 1] == 0x72:  # 'br' / 'cr'
        q = i + 2
    else:
        return None
    hashes = 0
    while hashes < 256 and q + hashes < hlen and buf[q + hashes] == 0x23:
        hashes += 1
    if q + hashes < hlen and buf[q + hashes] == 0x22:
        return q + hashes + 1 - i, b'"' + b"#" * hashes
    return None


def _match_cpp_raw_open(buf: bytes, hlen: int, i: int, lang: int) -> tuple[int, bytes] | None:
    """`R"delim(` with an optional L, u, U or u8 prefix: (length of the opener, the closing `)delim"`), or None."""
    if lang not in (VERICULL_LANG_AUTO, VERICULL_LANG_CPP) or (i > 0 and _is_ident_byte(buf[i - 1])):
        return None
    for pre in _CPP_RAW_PREFIXES:  # no two prefixes match at the same position
        if buf.startswith(pre, i):
            d_pos = i + len(pre)
            for dlen in range(min(17, hlen - d_pos)):
                ch = buf[d_pos + dlen]
                if ch == 0x28:  # '('
                    return len(pre) + dlen + 1, b")" + buf[d_pos : d_pos + dlen] + b'"'
                if ch in (0x29, 0x5C, 0x22, 0x20, 0x09, 0x0D, 0x0A):
                    return None
            return None
    return None


def _rust_char_end(buf: bytes, hlen: int, i: int) -> int:
    """Rust character literal opening at buf[i] (i + 1 < hlen): index of its closing quote, or -1."""
    c1 = buf[i + 1]
    if c1 == 0x5C:
        limit = min(hlen - 1, i + 14)
        if i + 2 > limit or buf[i + 2] in (0x0A, 0x0D):
            return -1
        if buf[i + 2] in (0x27, 0x5C, 0x22):
            return (i + 3) if (i + 3 < hlen and buf[i + 3] == 0x27) else -1
        for k in range(i + 3, limit + 1):
            if buf[k] == 0x27:
                return k
            if buf[k] in (0x20, 0x09, 0x0A, 0x0D, 0x3B, 0x2C):
                return -1
        return -1
    if c1 in (0x27, 0x0A, 0x0D):
        return -1
    ulen = 1 if c1 < 0x80 else (2 if (c1 & 0xE0) == 0xC0 else (3 if (c1 & 0xF0) == 0xE0 else (4 if (c1 & 0xF8) == 0xF0 else 0)))
    if ulen > 0 and i + 1 + ulen < hlen and buf[i + 1 + ulen] == 0x27:
        return i + 1 + ulen
    return -1


def _single_quote_search_step(buf: bytes, hlen: int, k: int, lang: int) -> int:
    """One step of the closing-quote search at k (k < hlen, buf[k] is neither LF nor CR): the next position to
    go on, _SINGLE_QUOTE_FOUND when buf[k] is the closing quote, _SINGLE_QUOTE_NONE when the search ends without one."""
    if buf[k] == 0x5C:
        if k + 1 >= hlen:
            return _SINGLE_QUOTE_NONE
        if buf[k + 1] == 0x0D and k + 2 < hlen and buf[k + 2] == 0x0A:
            return _SINGLE_QUOTE_NONE if lang == VERICULL_LANG_GO else k + 3
        if buf[k + 1] == 0x0A:
            return _SINGLE_QUOTE_NONE if lang == VERICULL_LANG_GO else k + 2
        return k + 2
    if buf[k] == 0x27:
        if lang == VERICULL_LANG_AUTO and (k + 1 < hlen) and _is_alnum_byte(buf[k + 1]):
            return _SINGLE_QUOTE_NONE
        return _SINGLE_QUOTE_FOUND
    return k + 1


# `lookahead.quote_start` and `lookahead.quote_stop` describe the last closing-quote search that
# failed: it started behind the quote at quote_start and stopped at quote_stop (a line end, the
# end of the buffer, a `\` it could not step over, or a quote that closes nothing). A quote
# strictly between the two has no closing quote either: the failed search did not stop at it, so
# it stepped over it as the byte behind a `\` and went on at the next byte, which is where the
# search for that quote begins. Without this every unmatched quote on a long line reads the rest
# of the line again. quote_start == quote_stop until a search fails.
def _match_single_quote_end(buf: bytes, hlen: int, i: int, lang: int, lookahead: _LexLookahead) -> int:
    if buf[i] != 0x27 or i + 1 >= hlen or lang == VERICULL_LANG_VERILOG:
        return -1
    if i > 0 and _is_ident_byte(buf[i - 1]):
        prev = buf[i - 1]
        valid_1 = prev in (0x62, 0x4C, 0x75, 0x55) and (i == 1 or not _is_ident_byte(buf[i - 2]))
        valid_u8 = prev == 0x38 and i >= 2 and buf[i - 2] == 0x75 and (i == 2 or not _is_ident_byte(buf[i - 3]))
        if not valid_1 and not valid_u8:
            return -1
    if lang == VERICULL_LANG_RUST:
        return _rust_char_end(buf, hlen, i)
    if lang == VERICULL_LANG_AUTO and i > 0 and buf[i - 1] in (0x26, 0x3C):  # '&' or '<'
        c1 = buf[i + 1]
        is_one_char = c1 not in (0x27, 0x5C, 0x0A, 0x0D) and i + 2 < hlen and buf[i + 2] == 0x27
        if not is_one_char and ((97 <= c1 <= 122) or (65 <= c1 <= 90) or c1 == 95):
            return -1
    if lookahead.quote_start < i < lookahead.quote_stop:
        return -1
    k = i + 1
    while k < hlen and buf[k] not in (0x0A, 0x0D):
        nxt = _single_quote_search_step(buf, hlen, k, lang)
        if nxt == _SINGLE_QUOTE_FOUND:
            return k
        if nxt == _SINGLE_QUOTE_NONE:
            break
        k = nxt
    lookahead.quote_start, lookahead.quote_stop = i, k
    return -1
