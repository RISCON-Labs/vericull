# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""ABI 500 lexical byte classifier (grammars 0..8): the pure-Python port of
native/vericull_v5_lex.inc + vericull_v5_lexaux.inc. Grammars 0..7 classify every byte exactly
as ABI 402 does, in O(N) through core_v5_lexaux; grammar 8 is PYTHON_HASH."""

from __future__ import annotations

from .core_v5_lexaux import (
    VERICULL_LANG_AUTO as AUTO, VERICULL_LANG_C as C, VERICULL_LANG_CPP as CPP, VERICULL_LANG_GO as GO,
    VERICULL_LANG_PYTHON_HASH as PYTHON_HASH, VERICULL_LANG_RUST as RUST, VERICULL_LANG_TEXT as TEXT,
    VERICULL_LANG_TS_JS as TS_JS, VERICULL_LANG_VERILOG as VERILOG, _doubt_pass, _fill, _is_ident_byte,
    _js_line_terminator_len, _LexLookahead, _match_cpp_raw_open, _match_rust_raw_open, _match_single_quote_end,
    _nested_block_closed, _nested_block_closes, _py_bom, _py_fstring_prefix, _skip_line_splices,
)

VERICULL_V5_MAX_HAYSTACK_LEN = 67_108_864  # 64 MiB, include/vericull_core_v5.h
_VERILOG_DIRECTIVES = (b"define", b"ifdef", b"ifndef", b"elsif", b"else", b"endif", b"include", b"timescale", b"undef",
                       b"resetall", b"default_nettype")


def _escape_len(buf: bytes, k: int, limit: int, js_mode: bool) -> int:
    """Escape at buf[k] == `\\` (k + 1 < limit): `\\` CR LF is 3 bytes, `\\` U+2028 / U+2029 4 under ECMAScript rules, else 2."""
    if buf[k + 1] == 0x0D and k + 2 < limit and buf[k + 2] == 0x0A:
        return 3
    return 4 if js_mode and _js_line_terminator_len(buf, k + 1, limit) == 3 else 2


def _match_backtick_end(buf: bytes, hlen: int, i: int, lang: int) -> int:
    if buf[i] != 0x60 or lang in (C, CPP, RUST, VERILOG):
        return -1
    if lang == AUTO:  # a Verilog compiler directive is not a literal
        for kw in _VERILOG_DIRECTIVES:
            end = i + 1 + len(kw)
            if buf[i + 1 : end] == kw and (end == hlen or not _is_ident_byte(buf[end])):
                return -1
    k = i + 1
    while k < hlen and buf[k] != 0x60:
        k += 2 if lang == TS_JS and buf[k] == 0x5C and k + 1 < hlen else 1
    return k if k < hlen else (hlen - 1 if lang in (GO, TS_JS) and hlen > 0 else -1)


def _lex_js_template(buf: bytes, start: int, limit: int, kind: bytearray, ts_mode: bool, amb: list[bool]) -> int:
    """One JS/TS template literal opening at buf[start] == '`' over bytes start+1..limit-1: text is literal (2); each
    `${ ... }` is a JS expression (code 3, quoted strings 2, comments 1, nested templates in TS/JS mode) in which a `/`
    that opens no comment may be a regex and sets amb[0]. Returns the closing backtick, or limit - 1 if unterminated."""
    kind[start] = 2
    stack = [0]  # 0 = template text; n > 0 = substitution expression at brace depth n
    k = start + 1
    while k < limit:
        b = buf[k]
        top = stack[-1]
        if top == 0:
            if ts_mode and b == 0x5C:  # '\' escape inside template text
                _fill(kind, k, min(k + 2, limit), 2)
                k += 2
            elif b == 0x60:  # closing backtick
                kind[k] = 2
                stack.pop()
                if not stack:
                    return k
                k += 1
            elif b == 0x24 and k + 1 < limit and buf[k + 1] == 0x7B:  # "${"
                _fill(kind, k, k + 2, 3)
                stack.append(1)
                k += 2
            else:
                kind[k] = 2
                k += 1
        elif b in (0x22, 0x27):  # quoted string inside a substitution
            j = k + 1
            while j < limit and buf[j] not in (b, 0x0A, 0x0D):
                j += _escape_len(buf, j, limit, True) if buf[j] == 0x5C and j + 1 < limit else 1
            j += 1 if j < limit and buf[j] == b else 0  # an unterminated string ends before the line break
            _fill(kind, k, j, 2)
            k = j
        elif b == 0x2F and k + 1 < limit and buf[k + 1] == 0x2F:  # `//` ends before a line terminator
            while k < limit and _js_line_terminator_len(buf, k, limit) == 0:
                kind[k] = 1
                k += 1
        elif b == 0x2F and k + 1 < limit and buf[k + 1] == 0x2A:  # block comment, to its end or to limit
            close = buf.find(b"*/", k + 2, limit)
            close = limit if close < 0 else close + 2
            _fill(kind, k, close, 1)
            k = close
        elif b == 0x60 and ts_mode:  # nested template literal
            kind[k] = 2
            stack.append(0)
            k += 1
        else:
            if b == 0x2F:  # regex or division: not classifiable without a parser
                amb[0] = True
            kind[k] = 3
            if b == 0x7B:
                stack[-1] = top + 1
            elif b == 0x7D and top == 1:
                stack.pop()
            elif b == 0x7D:
                stack[-1] = top - 1
            k += 1
    return limit - 1


def _lex_py_string(buf: bytes, hlen: int, i: int, kind: bytearray, fmode: int, amb: list[bool]) -> int:
    """PYTHON_HASH string literal opening at buf[i] (a quote byte): marks it literal, returns the index after it. A
    backslash consumes the next byte (the next two for CR LF). A triple-quoted literal runs to its closing triple (or
    the end of the buffer); a single-quoted one ends at its quote or before an unescaped LF or CR, then lexed as code.
    `fmode` is _py_fstring_prefix(). In an f- or t-string (fmode != 0) a `{` that is not doubled opens a replacement
    field (unparsed code): the buffer is ambiguous. A backslash does not escape a brace there: before `{` it is
    consumed alone and the brace is examined. In a non-raw one (fmode == 1) `\\N{` opens a named character escape,
    as in CPython's tokenizer: its three bytes are consumed, so that brace opens no field; the name and its `}` are
    then ordinary literal bytes (a `{` or a backslash inside the name is examined)."""
    fstring = fmode != 0
    quote = buf[i : i + 3] if buf[i + 1 : i + 3] == buf[i : i + 1] * 2 else buf[i : i + 1]
    stops = (quote, b"\n", b"\r") if len(quote) == 1 else (quote,)
    k = i + len(quote)
    while k < hlen and not buf.startswith(stops, k):
        if buf[k] == 0x5C and k + 1 < hlen and not (fstring and buf[k + 1] == 0x7B):
            k += 3 if buf.startswith(b"\r\n", k + 1) or (fmode == 1 and buf.startswith(b"N{", k + 1)) else 2
        elif fstring and buf.startswith(b"{{", k):  # a literal brace
            k += 2
        else:
            amb[0] = amb[0] or (fstring and buf[k] == 0x7B)
            k += 1
    end = k + len(quote) if buf.startswith(quote, k) else k
    _fill(kind, i, end, 2)
    return end


def _lex_code(buf: bytes, hlen: int, i: int, lang: int, kind: bytearray, amb: list[bool],
              lookahead: _LexLookahead) -> tuple[int, int]:
    """One token of a source grammar (0..6) in code state at buf[i]: (index after it, next lexer state); the index is i
    for a plain code byte. A raw string is consumed whole: to its first closing sequence, or the end of the buffer."""
    b = buf[i]
    if lang == VERILOG and b == 0x5C:  # IEEE 1364 escaped identifier: to the next white space, code
        j = i + 1
        while j < hlen and buf[j] not in (0x20, 0x09, 0x0A, 0x0D, 0x0C, 0x0B):
            j += 1
        return j, 0
    if b == 0x2F:
        j = _skip_line_splices(buf, i + 1) if lang in (AUTO, C, CPP) else i + 1
        if j < hlen and buf[j] in (0x2F, 0x2A):
            _fill(kind, i, j + 1, 1)
            return j + 1, (1 if buf[j] == 0x2F else 2)
    raw = _match_rust_raw_open(buf, hlen, i, lang) or _match_cpp_raw_open(buf, hlen, i, lang)
    if raw is None and b == 0x22:
        kind[i] = 2
        return i + 1, 3
    if raw is None and b == 0x60 and lang == TS_JS:  # template literal with nested `${...}` lexing
        return _lex_js_template(buf, i, hlen, kind, True, amb) + 1, 0
    end = -1  # index of the last byte of a literal that opens at i
    if raw is not None:
        close = buf.find(raw[1], i + raw[0])
        end = (hlen if close < 0 else close + len(raw[1])) - 1
    elif b == 0x27:
        end = _match_single_quote_end(buf, hlen, i, lang, lookahead)
    elif b == 0x60:
        end = _match_backtick_end(buf, hlen, i, lang)
    if end < 0:
        return i, 0
    _fill(kind, i, end + 1, 2)
    if b == 0x60 and lang == AUTO:
        # Polyglot: the first backtick closes the literal (maybe a Go raw string); substitutions are lexed as JS.
        _lex_js_template(buf, i, end, kind, False, amb)
    return end + 1, 0


def classify_v5_bytes(buf: bytes, lang: int) -> tuple[list[int], dict[str, int], bytes, list[int], bool]:
    """`vc5_classify_lexical_bytes` without the doubt overlay: the first five results of `classify_v5_bytes_doubt`."""
    return classify_v5_bytes_doubt(buf, lang)[:5]


def classify_v5_bytes_doubt(buf: bytes, lang: int) -> tuple[list[int], dict[str, int], bytes, list[int], bool, list[int]]:
    """`vc5_classify_lexical_bytes`: (inactive_prefix, stats, active_bytes, literal_prefix, lexer_ambiguous,
    doubt_prefix) for a trusted grammar 0..8. Byte kinds: 0 = active code, 1 = comment (masked), 2 = string/char
    literal, 3 = `${...}` interpolation in a template literal (literal in the statistics, code when deciding whether a
    match is literal-only). doubt_prefix counts the bytes whose class is in doubt (`_doubt_pass`, v5.0.1)."""
    if not isinstance(buf, bytes) or isinstance(lang, bool) or not isinstance(lang, int) or not 0 <= lang <= PYTHON_HASH:
        raise ValueError("VC-R02 violation: classify_v5_bytes needs bytes and a grammar code 0..8")
    hlen = len(buf)
    if hlen > VERICULL_V5_MAX_HAYSTACK_LEN:  # before any allocation, as vc5_classify_lexical_bytes
        raise ValueError(f"VC-R02 / VERICULL_V5_E_LENGTH: source byte length is {hlen}, above the ABI 500 limit "
                         f"{VERICULL_V5_MAX_HAYSTACK_LEN}")
    kind = bytearray(hlen)
    lex_state = 0  # 0=CODE 1=LINE_COMMENT 2=BLOCK_COMMENT 3=DOUBLE_STR (raw strings: see _lex_code)
    block_depth = brace_depth = max_brace_depth = 0
    c_splice = lang in (AUTO, C, CPP)
    js_mode = lang == TS_JS  # ECMAScript line terminators
    text_no_close = False  # TEXT: no terminator exists after the last failed search
    amb = [False]
    lookahead = _LexLookahead()
    i = 0
    while i < hlen:
        b = buf[i]
        if lex_state == 0:
            j = i
            if lang == TEXT:  # records and logs: only a terminated block note is masked
                if b == 0x2F and i + 1 < hlen and buf[i + 1] == 0x2A and not text_no_close:
                    close = buf.find(b"*/", i + 2)
                    text_no_close = close < 0
                    j = i if close < 0 else close + 2
                    _fill(kind, i, j, 1)
            elif lang == PYTHON_HASH:
                if i == 0 and _py_bom(buf, hlen):
                    j = 3  # UTF-8 BOM: three kind-0 bytes that open no token; every offset is kept
                elif b == 0x23:  # `#` comment: up to, not including, the LF or CR
                    while j < hlen and buf[j] not in (0x0A, 0x0D):
                        j += 1
                    _fill(kind, i, j, 1)
                elif b in (0x22, 0x27):
                    j = _lex_py_string(buf, hlen, i, kind, _py_fstring_prefix(buf, kind, i), amb)
            else:
                j, lex_state = _lex_code(buf, hlen, i, lang, kind, amb, lookahead)
                block_depth = 1  # read in state 2 only, which a `/*` in code enters at depth 1
            if j == i:  # a plain code byte
                if b == 0x7B:
                    brace_depth += 1
                    max_brace_depth = max(max_brace_depth, brace_depth)
                elif b == 0x7D and brace_depth > 0:
                    brace_depth -= 1
                j = i + 1
            i = j
        elif lex_state == 1:
            j = _skip_line_splices(buf, i) if c_splice and b == 0x5C else i
            if j > i:  # a spliced line continues the comment
                _fill(kind, i, j, 1)
                i = j
            elif b == 0x0A:
                lex_state = 0
                i += 1
            elif js_mode and _js_line_terminator_len(buf, i, hlen) != 0:
                lex_state = 0  # CR, U+2028, U+2029 end a TS/JS line comment; relexed as code
            else:
                kind[i] = 1
                i += 1
        elif lex_state == 2:
            j = (_skip_line_splices(buf, i + 1) if c_splice else i + 1) if b == 0x2A else hlen
            if j < hlen and buf[j] == 0x2F:
                _fill(kind, i, j + 1, 1)
                block_depth -= 1 if block_depth > 0 else 0
                lex_state = 0 if block_depth == 0 else 2
                if lang == AUTO:
                    _nested_block_closed(buf, hlen, i, j, block_depth, lookahead)
                i = j + 1
            elif b == 0x2F and i + 1 < hlen and buf[i + 1] == 0x2A and (lang == RUST or (
                    lang == AUTO and _nested_block_closes(buf, hlen, i, block_depth, lookahead))):
                _fill(kind, i, i + 2, 1)
                block_depth += 1
                i += 2
            else:
                if b == 0x2A:
                    lookahead.ahead = False  # this `*` ends nothing: the stack describes i + 1, the next byte
                kind[i] = 1
                i += 1
        elif b == 0x5C and i + 1 < hlen:  # state 3: an escape inside a "..." string
            esc = _escape_len(buf, i, hlen, js_mode)
            _fill(kind, i, i + esc, 2)
            i += esc
        else:
            if b == 0x22 or (b == 0x0A and lang != RUST) or (b == 0x0D and js_mode):
                lex_state = 0
            kind[i] = 2
            i += 1

    marks, doubt_from = _doubt_pass(buf, kind, hlen, lang)
    inactive, literal, doubt, active = [0] * (hlen + 1), [0] * (hlen + 1), [0] * (hlen + 1), bytearray(buf)
    for p in range(hlen):
        k = kind[p]
        inactive[p + 1] = inactive[p] + (1 if k == 1 else 0)
        literal[p + 1] = literal[p] + (1 if k == 2 else 0)
        doubt[p + 1] = doubt[p] + (1 if p >= doubt_from or marks[p] else 0)
        if k:
            active[p] = 0x20
    code_bytes = kind.count(0)
    newlines = buf.count(b"\n")  # PYTHON_HASH: LF, CR LF and a CR that no LF follows each end one physical line
    if lang == PYTHON_HASH:
        newlines += buf.count(b"\r") - buf.count(b"\r\n")
    stats = {
        "total_bytes": hlen, "code_bytes": code_bytes, "comment_bytes": inactive[hlen],
        "literal_bytes": hlen - code_bytes - inactive[hlen], "line_count": 0 if hlen == 0 else 1 + newlines,
        "max_brace_depth": max_brace_depth,
    }
    return inactive, stats, bytes(active), literal, amb[0], doubt
