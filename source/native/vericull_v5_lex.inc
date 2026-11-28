/*
 * vericull_v5_lex.inc - lexical byte classifier for ABI 500 (grammars 0..8).
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Grammars 0..7 classify every byte exactly as ABI 402 does. Grammar 8 (PYTHON_HASH) is new.
 * line_count is 1 + the LF count; in grammar 8 a CR that no LF follows is a line break too.
 */

#include "vericull_v5_lexutil.inc"
#include "vericull_v5_lexaux.inc"

/*
 * Classifies every byte: 0 = active code, 1 = comment (masked), 2 = string/char literal,
 * 3 = `${...}` interpolation inside a template literal (literal in the statistics, code when
 * deciding whether a match is literal-only). `h` must be non-NULL (len may be 0).
 * On success, when the pointers are non-NULL, *out_inactive and *out_literal receive
 * calloc-owned prefix-count arrays of len + 1 entries which the caller frees; so does *out_doubt
 * (bytes whose class is in doubt, see vc5_doubt_pass in vericull_v5_lexaux.inc). On failure
 * (VERICULL_V5_E_LENGTH above VERICULL_V5_MAX_HAYSTACK_LEN, before any allocation, or
 * VERICULL_V5_E_NOMEM) nothing is left allocated and all three are NULL.
 */
static int32_t vc5_classify_lexical_bytes(const uint8_t* h, uint32_t len, uint32_t lang,
                                          VericullV5LexStats* out_stats, uint32_t** out_inactive,
                                          uint32_t** out_literal, uint32_t** out_doubt, bool* out_ambiguous) {
    if (out_inactive) *out_inactive = NULL;
    if (out_literal) *out_literal = NULL;
    if (out_doubt) *out_doubt = NULL;
    if (len > VERICULL_V5_MAX_HAYSTACK_LEN) return VERICULL_V5_E_LENGTH;
    uint8_t* kind = (uint8_t*)vc5_calloc((size_t)len, 1u);
    if (!kind) return VERICULL_V5_E_NOMEM;

    int lex_state = 0; /* 0=CODE 1=LINE_COMMENT 2=BLOCK_COMMENT 3=DOUBLE_STR 5=RUST_RAW 6=CPP_RAW */
    uint32_t block_depth = 0u, raw_hashes = 0u, cpp_dpos = 0u, cpp_dlen = 0u;
    uint32_t brace_depth = 0u, max_brace_depth = 0u;
    const bool c_splice = (lang == VERICULL_V5_LANG_AUTO || lang == VERICULL_V5_LANG_C || lang == VERICULL_V5_LANG_CPP);
    const bool js_mode = (lang == VERICULL_V5_LANG_TS_JS);
    bool text_no_close = false; /* TEXT: no terminator exists after the last failed search */
    bool ambiguous = false;
    bool nomem = false;
    Vc5NestedClose nested = { false, NULL, NULL, NULL, 0u, 0u, false }; /* allocated at the first question */
    Vc5QuoteSearchMemo quote_failed = { 0u, 0u }; /* vc5_single_quote_end */

    uint32_t i = 0u;
    while (i < len && !nomem) {
        const uint8_t b = h[i];
        if (lex_state == 0) {
            uint32_t open_len = 0u, hashes = 0u, dpos = 0u, dlen = 0u;
            int32_t q_end = -1;

            if (lang == VERICULL_V5_LANG_TEXT) {
                /* Records and logs: only a terminated block note is masked. */
                if (b == '/' && vc5_has_bytes(len, i, 2u) && h[i + 1u] == '*' && !text_no_close) {
                    uint32_t close = i + 2u;
                    bool found = false;
                    while (vc5_has_bytes(len, close, 2u)) {
                        if (h[close] == '*' && h[close + 1u] == '/') { found = true; break; }
                        ++close;
                    }
                    if (found) {
                        vc5_fill(kind, i, close + 2u, 1u);
                        i = close + 2u;
                        continue;
                    }
                    text_no_close = true;
                }
                vc5_brace(b, &brace_depth, &max_brace_depth);
                ++i;
                continue;
            }
            if (lang == VERICULL_V5_LANG_PYTHON_HASH) {
                if (i == 0u && vc5_py_bom(h, len)) {
                    i = 3u; /* UTF-8 BOM: three kind-0 bytes that open no token; every offset is kept */
                } else if (b == '#') {
                    while (i < len && h[i] != '\n' && h[i] != '\r') kind[i++] = 1u; /* ends before LF or CR */
                } else if (b == '"' || b == '\'') {
                    i = vc5_lex_py_string(h, len, i, kind, vc5_py_fstring_prefix(h, kind, i), &ambiguous);
                } else {
                    vc5_brace(b, &brace_depth, &max_brace_depth);
                    ++i;
                }
                continue;
            }
            if (lang == VERICULL_V5_LANG_VERILOG && b == '\\') {
                /* IEEE 1364 escaped identifier: runs to the next white space, stays code. */
                uint32_t j = i + 1u;
                while (j < len && h[j] != ' ' && h[j] != '\t' && h[j] != '\n' && h[j] != '\r' &&
                       h[j] != '\f' && h[j] != '\v') ++j;
                i = j;
                continue;
            }
            if (b == '/') {
                const uint32_t j = c_splice ? vc5_skip_splices(h, len, i + 1u) : (i + 1u);
                if (j < len && (h[j] == '/' || h[j] == '*')) {
                    vc5_fill(kind, i, j + 1u, 1u);
                    if (h[j] == '/') {
                        lex_state = 1;
                    } else {
                        lex_state = 2;
                        block_depth = 1u;
                    }
                    i = j + 1u;
                    continue;
                }
            }
            if (vc5_rust_raw_open(h, len, i, lang, &open_len, &hashes)) {
                raw_hashes = hashes;
                vc5_fill(kind, i, i + open_len, 2u);
                lex_state = 5;
                i += open_len;
            } else if (vc5_cpp_raw_open(h, len, i, lang, &open_len, &dpos, &dlen)) {
                cpp_dpos = dpos;
                cpp_dlen = dlen;
                vc5_fill(kind, i, i + open_len, 2u);
                lex_state = 6;
                i += open_len;
            } else if (b == '"') {
                kind[i] = 2u;
                lex_state = 3;
                ++i;
            } else if (b == '\'' && (q_end = vc5_single_quote_end(h, len, i, lang, &quote_failed)) >= 0) {
                vc5_fill(kind, i, (uint32_t)q_end + 1u, 2u);
                i = (uint32_t)q_end + 1u;
            } else if (b == '`' && js_mode) {
                /* TS/JS template literal with nested `${...}` expression lexing. */
                i = vc5_lex_js_template(h, i, len, kind, true, &ambiguous, &nomem) + 1u;
            } else if (b == '`' && (q_end = vc5_backtick_end(h, len, i, lang)) >= 0) {
                vc5_fill(kind, i, (uint32_t)q_end + 1u, 2u);
                if (lang == VERICULL_V5_LANG_AUTO) {
                    /* Polyglot: the first backtick closes the literal (it may be a Go raw
                     * string); substitutions inside it are still lexed as JS expressions. */
                    (void)vc5_lex_js_template(h, i, (uint32_t)q_end, kind, false, &ambiguous, &nomem);
                }
                i = (uint32_t)q_end + 1u;
            } else {
                vc5_brace(b, &brace_depth, &max_brace_depth);
                ++i;
            }
        } else if (lex_state == 1) {
            if (c_splice && b == '\\' && vc5_has_bytes(len, i, 2u) && h[i + 1u] == '\n') {
                vc5_fill(kind, i, i + 2u, 1u);
                i += 2u;
            } else if (c_splice && b == '\\' && vc5_has_bytes(len, i, 3u) && h[i + 1u] == '\r' && h[i + 2u] == '\n') {
                vc5_fill(kind, i, i + 3u, 1u);
                i += 3u;
            } else if (b == '\n') {
                lex_state = 0;
                ++i;
            } else if (js_mode && vc5_js_lt_len(h, len, i) != 0u) {
                lex_state = 0; /* CR, U+2028, U+2029 end a TS/JS line comment; relexed as code */
            } else {
                kind[i++] = 1u;
            }
        } else if (lex_state == 2) {
            if (b == '*') {
                const uint32_t j = c_splice ? vc5_skip_splices(h, len, i + 1u) : (i + 1u);
                if (j < len && h[j] == '/') {
                    vc5_fill(kind, i, j + 1u, 1u);
                    if (block_depth > 0u) --block_depth;
                    if (block_depth == 0u) lex_state = 0;
                    if (lang == VERICULL_V5_LANG_AUTO) vc5_nested_block_closed(h, len, i, j, block_depth, &nested, &nomem);
                    i = j + 1u;
                    continue;
                }
                nested.ahead = false; /* this star ends nothing: the stack describes i + 1, the next byte */
            }
            if (b == '/' && vc5_has_bytes(len, i, 2u) && h[i + 1u] == '*' &&
                (lang == VERICULL_V5_LANG_RUST ||
                 (lang == VERICULL_V5_LANG_AUTO &&
                  vc5_nested_block_closes(h, len, i, block_depth, &nested, &nomem)))) {
                vc5_fill(kind, i, i + 2u, 1u);
                ++block_depth;
                i += 2u;
                continue;
            }
            kind[i++] = 1u;
        } else if (lex_state == 3) {
            if (b == '\\' && vc5_has_bytes(len, i, 2u)) {
                uint32_t esc = 2u;
                if (h[i + 1u] == '\r' && vc5_has_bytes(len, i, 3u) && h[i + 2u] == '\n') esc = 3u;
                else if (js_mode && vc5_js_lt_len(h, len, i + 1u) == 3u) esc = 4u;
                vc5_fill(kind, i, i + esc, 2u);
                i += esc;
            } else {
                if (b == '"' || (b == '\n' && lang != VERICULL_V5_LANG_RUST) || (b == '\r' && js_mode)) lex_state = 0;
                kind[i++] = 2u;
            }
        } else if (lex_state == 5) {
            bool closes = (b == '"') && vc5_has_bytes(len, i, raw_hashes + 1u);
            for (uint32_t x = 1u; closes && x <= raw_hashes; ++x) {
                if (h[i + x] != '#') closes = false;
            }
            const uint32_t n = closes ? (1u + raw_hashes) : 1u;
            vc5_fill(kind, i, i + n, 2u);
            if (closes) lex_state = 0;
            i += n;
        } else {
            bool closes = (b == ')') && vc5_has_bytes(len, i, cpp_dlen + 2u) && (h[i + 1u + cpp_dlen] == '"');
            for (uint32_t d = 0u; closes && d < cpp_dlen; ++d) {
                if (h[i + 1u + d] != h[cpp_dpos + d]) closes = false;
            }
            const uint32_t n = closes ? (2u + cpp_dlen) : 1u;
            vc5_fill(kind, i, i + n, 2u);
            if (closes) lex_state = 0;
            i += n;
        }
    }
    vc5_nested_close_free(&nested); /* the lookahead tables and the stack are released on every exit path */

    uint32_t* inactive = NULL;
    uint32_t* literal = NULL;
    uint32_t* doubt = NULL;
    uint32_t doubt_from = len; /* every byte at or behind this offset is in doubt */
    if (!nomem && out_doubt) {
        doubt = (uint32_t*)vc5_calloc((size_t)len + 1u, sizeof(uint32_t));
        if (!doubt) nomem = true;
        else doubt_from = vc5_doubt_pass(h, kind, len, lang);
    }
    if (!nomem && out_inactive) {
        inactive = (uint32_t*)vc5_calloc((size_t)len + 1u, sizeof(uint32_t));
        if (!inactive) nomem = true;
    }
    if (!nomem && out_literal) {
        literal = (uint32_t*)vc5_calloc((size_t)len + 1u, sizeof(uint32_t));
        if (!literal) nomem = true;
    }
    if (nomem) {
        free(inactive);
        free(literal);
        free(doubt);
        free(kind);
        return VERICULL_V5_E_NOMEM;
    }

    uint32_t code_bytes = 0u, comment_bytes = 0u, literal_bytes = 0u, newlines = 0u;
    const bool cr_breaks = lang == VERICULL_V5_LANG_PYTHON_HASH; /* Python: LF, CR LF and a lone CR end a line */
    for (uint32_t p = 0u; p < len; ++p) {
        const uint8_t k = kind[p] & 0x7Fu;
        if (doubt) doubt[p + 1u] = doubt[p] + ((p >= doubt_from || (kind[p] & VC5_KIND_DOUBT) != 0u) ? 1u : 0u);
        if (h[p] == '\n' || (cr_breaks && h[p] == '\r' && (p + 1u >= len || h[p + 1u] != '\n'))) ++newlines;
        if (k == 1u) ++comment_bytes;
        else if (k == 2u || k == 3u) ++literal_bytes;
        else ++code_bytes;
        if (inactive) inactive[p + 1u] = inactive[p] + ((k == 1u) ? 1u : 0u);
        if (literal) literal[p + 1u] = literal[p] + ((k == 2u) ? 1u : 0u);
    }
    free(kind);

    if (out_stats) {
        out_stats->total_bytes = len;
        out_stats->code_bytes = code_bytes;
        out_stats->comment_bytes = comment_bytes;
        out_stats->literal_bytes = literal_bytes;
        out_stats->line_count = (len == 0u) ? 0u : (1u + newlines);
        out_stats->max_brace_depth = max_brace_depth;
    }
    if (out_inactive) *out_inactive = inactive;
    if (out_literal) *out_literal = literal;
    if (out_doubt) *out_doubt = doubt;
    if (out_ambiguous) *out_ambiguous = ambiguous;
    return VERICULL_V5_OK;
}

static const uint8_t vc5_empty_byte = 0u;

int32_t vericull_v5_lex_inspect_ex(const uint8_t* haystack, uint32_t haystack_len, uint32_t lang_mode,
                                   VericullV5LexStats* out_stats) {
    if ((!haystack && haystack_len > 0u) || !out_stats) return VERICULL_V5_E_NULL;
    if (haystack_len > VERICULL_V5_MAX_HAYSTACK_LEN) return VERICULL_V5_E_LENGTH;
    const uint32_t lang = (lang_mode <= VERICULL_V5_LANG_PYTHON_HASH) ? lang_mode : VERICULL_V5_LANG_AUTO;
    return vc5_classify_lexical_bytes(haystack ? haystack : &vc5_empty_byte, haystack_len, lang,
                                      out_stats, NULL, NULL, NULL, NULL);
}
