/*
 * vericull_v5_lexaux.inc - grammar selection, PYTHON_HASH strings and JS/TS template lexing
 * for ABI 500 (included by vericull_v5_lex.inc after vericull_v5_lexutil.inc).
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 */

/* A claim-supplied hint may select a source grammar (0..6), never TEXT or PYTHON_HASH. */
static inline uint32_t vc5_claim_hint_lang(uint32_t hint) {
#if defined(VERICULL_CBMC_FAULT_INJECTION) && defined(FAULT_INJECT_V5_CLAIM_HINT_TEXT)
    return (hint <= VERICULL_V5_LANG_TEXT) ? hint : VERICULL_V5_LANG_AUTO; /* injected fault */
#else
    return (hint <= VERICULL_V5_LANG_VERILOG) ? hint : VERICULL_V5_LANG_AUTO;
#endif
}

/* Trusted caller-selected mode (0..8, anything else AUTO). Only when it is AUTO may the claim
 * hint choose a source grammar. */
static inline uint32_t vc5_effective_lang(uint32_t trusted_mode, uint32_t claim_hint) {
    const uint32_t mode = (trusted_mode <= VERICULL_V5_LANG_PYTHON_HASH) ? trusted_mode : VERICULL_V5_LANG_AUTO;
    return (mode == VERICULL_V5_LANG_AUTO) ? vc5_claim_hint_lang(claim_hint) : mode;
}

static inline void vc5_brace(uint8_t b, uint32_t* depth, uint32_t* max_depth) {
    if (b == '{') {
        if (++*depth > *max_depth) *max_depth = *depth;
    } else if (b == '}' && *depth > 0u) {
        --*depth;
    }
}

static inline void vc5_fill(uint8_t* kind, uint32_t from, uint32_t to_excl, uint8_t v) {
    for (uint32_t k = from; k < to_excl; ++k) kind[k] = v;
}

static inline bool vc5_py_pfx(const uint8_t* h, const uint8_t* kind, uint32_t p, uint8_t lower) {
    return kind[p] == 0u && (uint8_t)(h[p] | 0x20u) == lower; /* active-code letter, either case */
}

static inline bool vc5_py_ft(const uint8_t* h, const uint8_t* kind, uint32_t p) {
    return vc5_py_pfx(h, kind, p, 'f') || vc5_py_pfx(h, kind, p, 't'); /* f-string or PEP 750 t-string */
}

/* PYTHON_HASH: the UTF-8 byte order mark EF BB BF at offset 0 is an encoding mark, as in CPython's
 * tokenizer, never identifier bytes. `avail` is the count of readable bytes from h[0]. */
static inline bool vc5_py_bom(const uint8_t* h, uint32_t avail) {
    return avail >= 3u && h[0] == 0xEFu && h[1] == 0xBBu && h[2] == 0xBFu;
}

/* Interpolated-string prefix of the quote at h[i]: 0 = none, 1 = f or t, 2 = fr, rf, tr or rt (a
 * raw one). The bytes just before the quote are active code spelling the prefix (any case) and
 * are a whole name, i.e. not preceded by an identifier byte (ASCII letter, digit, `_`, or any
 * byte >= 0x80). A prefix at offset 0, or at offset 3 just after the UTF-8 BOM, has no preceding
 * identifier. bf, fb, bt, tb, ft and tf are not Python prefixes and give 0. */
static uint32_t vc5_py_fstring_prefix(const uint8_t* h, const uint8_t* kind, uint32_t i) {
    uint32_t n = 0u;
    if (i >= 2u && ((vc5_py_ft(h, kind, i - 2u) && vc5_py_pfx(h, kind, i - 1u, 'r')) ||
                    (vc5_py_pfx(h, kind, i - 2u, 'r') && vc5_py_ft(h, kind, i - 1u)))) n = 2u;
    else if (i >= 1u && vc5_py_ft(h, kind, i - 1u)) n = 1u;
    if (n == 0u) return 0u;
    if (i == n || (i == n + 3u && vc5_py_bom(h, i))) return n; /* file start, or just after the BOM */
    return (vc5_is_ident(h[i - n - 1u]) || h[i - n - 1u] >= 0x80u) ? 0u : n;
}

/* PYTHON_HASH string literal opening at h[i] (a quote byte). Marks it literal and returns the
 * index after it. A backslash consumes the next byte, or the next two when they are CR LF. A
 * triple-quoted literal runs to its closing triple (or the end of the buffer); a single-quoted
 * one ends at its quote or before an unescaped LF or CR, which is then lexed as code.
 * `fmode` is vc5_py_fstring_prefix(). In an f- or t-string (fmode != 0) a `{` that is not
 * doubled (`{{`) opens a replacement field, which is code this lexer does not parse: *ambiguous
 * is set. A backslash does not escape a brace there: before `{` it is consumed alone and the
 * brace is examined. In a non-raw one (fmode == 1) `\N{` opens a named character escape, as in
 * CPython's tokenizer: its three bytes are consumed, so that brace opens no field; the name and
 * its `}` are then ordinary literal bytes (a `{` or a backslash inside the name is examined). */
static uint32_t vc5_lex_py_string(const uint8_t* h, uint32_t len, uint32_t i, uint8_t* kind,
                                  uint32_t fmode, bool* ambiguous) {
    const uint8_t q = h[i];
    const bool fstring = fmode != 0u;
    const bool triple = vc5_has_bytes(len, i, 3u) && h[i + 1u] == q && h[i + 2u] == q;
    uint32_t k = i + (triple ? 3u : 1u);
    vc5_fill(kind, i, k, 2u);
    while (k < len) {
        const uint8_t b = h[k];
        if (b == '\\' && vc5_has_bytes(len, k, 2u) && !(fstring && h[k + 1u] == '{')) {
            const bool crlf = h[k + 1u] == '\r' && vc5_has_bytes(len, k, 3u) && h[k + 2u] == '\n';
            const bool named = fmode == 1u && h[k + 1u] == 'N' && vc5_has_bytes(len, k, 3u) && h[k + 2u] == '{';
            const uint32_t esc = (crlf || named) ? 3u : 2u;
            vc5_fill(kind, k, k + esc, 2u);
            k += esc;
        } else if (triple && b == q && vc5_has_bytes(len, k, 3u) && h[k + 1u] == q && h[k + 2u] == q) {
            vc5_fill(kind, k, k + 3u, 2u);
            return k + 3u;
        } else if (!triple && b == q) {
            kind[k] = 2u;
            return k + 1u;
        } else if (!triple && (b == '\n' || b == '\r')) {
            return k;
        } else if (fstring && b == '{' && vc5_has_bytes(len, k, 2u) && h[k + 1u] == '{') {
            vc5_fill(kind, k, k + 2u, 2u); /* `{{` is a literal brace */
            k += 2u;
        } else {
            if (fstring && b == '{') *ambiguous = true;
            kind[k++] = 2u;
        }
    }
    return len;
}

/* Growable context stack for template lexing (0 = template text; n > 0 = expression at brace
 * depth n). Growth is a checked calloc + copy; on failure the stack is left intact. */
typedef struct Vc5Stack { uint32_t* data; uint32_t len; uint32_t cap; } Vc5Stack;

static bool vc5_stack_push(Vc5Stack* s, uint32_t v) {
    if (s->len == s->cap) {
        if (s->cap > 0x3FFFFFFFu) return false;
        const uint32_t ncap = (s->cap == 0u) ? 16u : s->cap * 2u;
        uint32_t* nd = (uint32_t*)vc5_calloc((size_t)ncap, sizeof(uint32_t));
        if (!nd) return false;
        if (s->len > 0u) memcpy(nd, s->data, (size_t)s->len * sizeof(uint32_t));
        free(s->data);
        s->data = nd;
        s->cap = ncap;
    }
    s->data[s->len++] = v;
    return true;
}

/* Lexes one JS/TS template literal opening at buf[start] == '`' over bytes start+1..limit-1 with
 * the ABI 402 rules: template text is literal (2); each `${ ... }` is lexed as a JS expression
 * (code 3, quoted strings 2, comments 1, nested templates in TS/JS mode); a `/` in expression
 * context that opens no comment may be a regular expression and sets *ambiguous. Returns the
 * index of the closing backtick, or limit - 1 when unterminated. *nomem is set (and the result
 * is meaningless) when the context stack cannot grow. */
static uint32_t vc5_lex_js_template(const uint8_t* buf, uint32_t start, uint32_t limit, uint8_t* kind,
                                    bool ts_mode, bool* ambiguous, bool* nomem) {
    Vc5Stack st = { NULL, 0u, 0u };
    uint32_t result = limit - 1u;
    kind[start] = 2u;
    if (!vc5_stack_push(&st, 0u)) { *nomem = true; return result; }
    uint32_t k = start + 1u;
    while (k < limit) {
        const uint8_t b = buf[k];
        const uint32_t top = st.data[st.len - 1u];
        if (top == 0u) {
            if (ts_mode && b == '\\') {
                kind[k] = 2u;
                if (vc5_has_bytes(limit, k, 2u)) kind[k + 1u] = 2u;
                k += 2u;
            } else if (b == '`') {
                kind[k] = 2u;
                if (--st.len == 0u) { result = k; break; }
                ++k;
            } else if (b == '$' && vc5_has_bytes(limit, k, 2u) && buf[k + 1u] == '{') {
                kind[k] = 3u;
                kind[k + 1u] = 3u;
                if (!vc5_stack_push(&st, 1u)) { *nomem = true; break; }
                k += 2u;
            } else {
                kind[k] = 2u;
                ++k;
            }
            continue;
        }
        if (b == '"' || b == '\'') {
            kind[k++] = 2u;
            while (k < limit) {
                const uint8_t c = buf[k];
                if (c == '\\' && vc5_has_bytes(limit, k, 2u)) {
                    uint32_t esc = 2u;
                    if (buf[k + 1u] == '\r' && vc5_has_bytes(limit, k, 3u) && buf[k + 2u] == '\n') esc = 3u;
                    else if (vc5_js_lt_len(buf, limit, k + 1u) == 3u) esc = 4u;
                    for (uint32_t e = 0u; e < esc; ++e) kind[k + e] = 2u;
                    k += esc;
                    continue;
                }
                if (c == '\n' || c == '\r') break; /* an unterminated string ends at the line break */
                kind[k++] = 2u;
                if (c == b) break;
            }
            continue;
        }
        if (b == '/' && vc5_has_bytes(limit, k, 2u) && buf[k + 1u] == '/') {
            while (k < limit && vc5_js_lt_len(buf, limit, k) == 0u) kind[k++] = 1u;
            continue;
        }
        if (b == '/' && vc5_has_bytes(limit, k, 2u) && buf[k + 1u] == '*') {
            kind[k] = 1u;
            kind[k + 1u] = 1u;
            k += 2u;
            while (k < limit) {
                if (buf[k] == '*' && vc5_has_bytes(limit, k, 2u) && buf[k + 1u] == '/') {
                    kind[k] = 1u;
                    kind[k + 1u] = 1u;
                    k += 2u;
                    break;
                }
                kind[k++] = 1u;
            }
            continue;
        }
        if (b == '/') *ambiguous = true; /* regex or division: not classifiable without a parser */
        if (b == '`' && ts_mode) {
            kind[k] = 2u;
            if (!vc5_stack_push(&st, 0u)) { *nomem = true; break; }
            ++k;
            continue;
        }
        kind[k] = 3u;
        if (b == '{') st.data[st.len - 1u] = top + 1u;
        else if (b == '}') { if (top == 1u) --st.len; else st.data[st.len - 1u] = top - 1u; }
        ++k;
    }
    free(st.data);
    return result;
}
