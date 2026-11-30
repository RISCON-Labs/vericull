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

/*
 * Doubt overlay (v5.0.1). The classifier is a lexer, not a parser. Where a source holds a
 * construct it cannot classify, the bytes whose class may be wrong are marked "in doubt", and
 * the sweep (vericull_v5_ac.inc) holds a claim whose needle touches them (lexer_ambiguous)
 * instead of deciding it: an absence claim is not satisfied and a positive finding is not culled.
 * The byte classes themselves are not changed. Constructs, by grammar:
 *   AUTO     no grammar was selected: every byte is in doubt.
 *   C, C++   a trigraph that spells a backslash or a caret (two question marks, then a slash or a
 *            single quote): from there to the end of the buffer.
 *   C, C++, Go, TS/JS   a single quote directly behind an identifier byte that the lexer left as
 *            code (`case'"':`, `return'x'`). C and C++ digit separators (the identifier run
 *            starts with a digit and an alphanumeric byte follows the quote) are not in doubt.
 *   TS/JS    a `/` in code where an expression may start is a regular expression or a division.
 *            When both readings lex the bytes after its closing slash alike, only the candidate
 *            is in doubt; otherwise the doubt runs on. A `<` where an expression may start,
 *            followed by a name or `>` (behind blanks too, except behind `)`, `+` or `-`), may
 *            open JSX text: from there to the end of the buffer.
 * In TS/JS a doubt that "runs on" ends at the line break when nothing on the rest of the line can
 * carry a token over the break under any reading (vc5_js_doubt_end); in every other case it runs
 * to the end of the buffer. Identical in vericull/core_v5_lexaux.py and
 * public/scripts/verifier-core-v5-lexaux.js.
 */
#define VC5_KIND_DOUBT 0x80u /* high bit of a kind byte: the byte is in doubt */

static inline bool vc5_js_identish(uint8_t b) { return vc5_is_ident(b) || b == '$' || b >= 0x80u; }

/* True when h[s..e) is an ECMAScript word behind which an expression may start. */
static bool vc5_js_expr_word(const uint8_t* h, uint32_t s, uint32_t e) {
    static const char* const KW[15] = {
        "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case",
        "do", "else", "yield", "await", "default"
    };
    for (uint32_t w = 0u; w < 15u; ++w) {
        const uint32_t klen = (uint32_t)strlen(KW[w]);
        if (e - s == klen && memcmp(h + s, KW[w], klen) == 0) return true;
    }
    return false;
}

/* Regular-expression candidate at the code slash h[i] (TS/JS). 0: none can open here (the line
 * ends before a closing slash). 1: one may, it closes at *out_end, and both readings lex what
 * follows alike. 2: one may, and its bytes hold a quote, a backtick or a comment opener, so the
 * readings differ. *steps counts the bytes read. */
static int vc5_js_regex_candidate(const uint8_t* h, uint32_t len, uint32_t i, uint32_t* out_end, uint64_t* steps) {
    bool in_class = false, risky = false, esc = false;
    for (uint32_t k = i + 1u; k < len; ++k) {
        const uint8_t b = h[k];
        ++*steps;
        if (vc5_js_lt_len(h, len, k) != 0u) return 0;
        if (b == '\'' || b == '"' || b == '`') risky = true;
        if (b == '/' && vc5_has_bytes(len, k, 2u) && (h[k + 1u] == '/' || h[k + 1u] == '*')) risky = true;
        if (esc) { esc = false; continue; }
        if (b == '\\') esc = true;
        else if (b == '[') in_class = true;
        else if (b == ']') in_class = false;
        else if (b == '/' && !in_class) { *out_end = k; return risky ? 2 : 1; }
    }
    return 0;
}

/* Where a TS/JS doubt that opens at i ends: at the LF or CR that ends the line when the rest of
 * the line holds no backtick, no block-comment opener, no `<`, no U+2028 / U+2029 and no
 * backslash directly before the break; otherwise at len. */
static uint32_t vc5_js_doubt_end(const uint8_t* h, uint32_t len, uint32_t i) {
    uint32_t k = i;
    while (k < len && h[k] != '\n' && h[k] != '\r') {
        if (h[k] == '`' || h[k] == '<' || vc5_js_lt_len(h, len, k) == 3u) return len;
        if (h[k] == '/' && vc5_has_bytes(len, k, 2u) && h[k + 1u] == '*') return len;
        ++k;
    }
    return (k > i && h[k - 1u] == '\\') ? len : k;
}

/* True when the `<` at h[i] may open a JSX element or fragment: a name start or `>` follows it,
 * directly when `tight`, else also behind blanks and line breaks. */
static bool vc5_js_jsx_opener(const uint8_t* h, uint32_t len, uint32_t i, bool tight) {
    uint32_t k = i + 1u;
    if (!tight) while (k < len && (h[k] == ' ' || h[k] == '\t' || h[k] == '\n' || h[k] == '\r')) ++k;
    return k < len && (h[k] == '>' || (vc5_js_identish(h[k]) && !(h[k] >= '0' && h[k] <= '9')));
}

/* Sets VC5_KIND_DOUBT on the kind bytes of bounded doubts and returns the offset from which every
 * byte is in doubt (len when there is none). Linear: a candidate scan reads at most to the end of
 * its line, and when the scans together have read more than 8 * len + 64 bytes the doubt runs to
 * the end of the buffer. */
static uint32_t vc5_doubt_pass(const uint8_t* h, uint8_t* kind, uint32_t len, uint32_t lang) {
    if (lang == VERICULL_V5_LANG_AUTO) return 0u;
    const bool c_like = (lang == VERICULL_V5_LANG_C || lang == VERICULL_V5_LANG_CPP);
    const bool js = (lang == VERICULL_V5_LANG_TS_JS);
    if (!c_like && !js && lang != VERICULL_V5_LANG_GO) return len;
    const uint64_t budget = 8u * (uint64_t)len + 64u;
    uint64_t steps = 0u;
    int last = 0; /* 0 = an expression may start, 1 = an operand ended, 2 = a word h[word_s..word_e) */
    uint8_t last_b = 0u; /* with last == 0: the punctuation byte in front (0 = none) */
    uint32_t word_s = 0u, word_e = 0u;
    for (uint32_t p = 0u; p < len; ++p) {
        const uint8_t b = h[p];
        const uint8_t k = kind[p] & 0x7Fu;
        if (c_like && b == '?' && vc5_has_bytes(len, p, 3u) && h[p + 1u] == '?' &&
            (h[p + 2u] == '/' || h[p + 2u] == '\'')) return p;
        if (k == 1u) continue;
        if (k != 0u) { last = 1; continue; }
        if (b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v') continue;
        const bool expr = (last == 0) || (last == 2 && vc5_js_expr_word(h, word_s, word_e));
        uint32_t stop = p; /* > p: a doubt opens at p and runs to stop */
        if (b == '\'' && p > 0u && vc5_is_ident(h[p - 1u])) {
            uint32_t s = p;
            while (s > 0u && vc5_is_ident(h[s - 1u])) --s;
            const bool separator = c_like && h[s] >= '0' && h[s] <= '9' &&
                                   vc5_has_bytes(len, p, 2u) && vc5_is_alnum(h[p + 1u]);
            if (!separator) stop = js ? vc5_js_doubt_end(h, len, p) : len;
        } else if (js && b == '/' && expr) {
            uint32_t e = 0u;
            if (steps > budget) return p;
            const int r = vc5_js_regex_candidate(h, len, p, &e, &steps);
            if (r == 1) for (uint32_t q = p; q <= e; ++q) kind[q] |= VC5_KIND_DOUBT;
            else if (r == 2) stop = vc5_js_doubt_end(h, len, p);
        } else if (js && b == '<' && expr && !(last == 0 && last_b == '<') &&
                   vc5_js_jsx_opener(h, len, p, last == 0 && (last_b == ')' || last_b == '+' || last_b == '-'))) {
            return p; /* behind `<` it is a shift; behind `)`, `+` or `-` a comparison may follow blanks */
        }
        if (stop > p) {
            if (stop == len) return p;
            for (uint32_t q = p; q < stop; ++q) kind[q] |= VC5_KIND_DOUBT;
            p = stop - 1u; /* the loop goes on at the line break */
            last = 0;
            last_b = 0u;
        } else if (vc5_js_identish(b)) {
            if (last != 2 || word_e != p) word_s = p;
            word_e = p + 1u;
            last = 2;
        } else {
            last = (b == ']') ? 1 : 0;
            last_b = b;
        }
    }
    return len;
}
