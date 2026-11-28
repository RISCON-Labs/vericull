/*
 * vericull_v5_lexutil.inc - lexer token matchers for ABI 500 (included by vericull_v5_lex.inc).
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Pure C11 ports of the ABI 402 matchers (same decisions byte for byte for grammars 0..7).
 */

/* Checked zero-initialised allocation: NULL when count * size would overflow or on OOM. A zero
 * count allocates one element so that a valid pointer is always distinguishable from failure. */
static void* vc5_calloc(size_t count, size_t size) {
    if (count == 0u) count = 1u;
    if (size == 0u || count > SIZE_MAX / size) return NULL;
    return calloc(count, size);
}

static inline bool vc5_is_ident(uint8_t b) {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
}
static inline bool vc5_is_alnum(uint8_t b) {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
}

/* ECMAScript line terminator at buf[k] (k < limit): LF, CR, U+2028, U+2029. Length 1, 3 or 0. */
static inline uint32_t vc5_js_lt_len(const uint8_t* buf, uint32_t limit, uint32_t k) {
    const uint8_t b = buf[k];
    if (b == '\n' || b == '\r') return 1u;
    if (b == 0xE2u && vc5_has_bytes(limit, k, 3u) && buf[k + 1u] == 0x80u &&
        (buf[k + 2u] == 0xA8u || buf[k + 2u] == 0xA9u)) return 3u;
    return 0u;
}

static uint32_t vc5_skip_splices(const uint8_t* buf, uint32_t hlen, uint32_t pos) {
    while (vc5_has_bytes(hlen, pos, 2u) && buf[pos] == '\\') {
        if (buf[pos + 1u] == '\n') pos += 2u;
        else if (vc5_has_bytes(hlen, pos, 3u) && buf[pos + 1u] == '\r' && buf[pos + 2u] == '\n') pos += 3u;
        else break;
    }
    return pos;
}

static bool vc5_rust_raw_open(const uint8_t* h, uint32_t hlen, uint32_t i, uint32_t lang,
                              uint32_t* out_open_len, uint32_t* out_hashes) {
    if (lang != VERICULL_V5_LANG_AUTO && lang != VERICULL_V5_LANG_RUST) return false;
    if (i > 0u && vc5_is_ident(h[i - 1u])) return false;
    uint32_t plen;
    if (h[i] == 'r') plen = 1u;
    else if ((h[i] == 'b' || h[i] == 'c') && vc5_has_bytes(hlen, i, 2u) && h[i + 1u] == 'r') plen = 2u;
    else return false;
    const uint32_t r_pos = i + plen - 1u;
    uint32_t hashes = 0u;
    while (hashes < 256u && vc5_has_bytes(hlen, r_pos, hashes + 2u) && h[r_pos + 1u + hashes] == '#') ++hashes;
    if (vc5_has_bytes(hlen, r_pos, hashes + 2u) && h[r_pos + 1u + hashes] == '"') {
        *out_hashes = hashes;
        *out_open_len = plen + 1u + hashes;
        return true;
    }
    return false;
}

static bool vc5_cpp_raw_open(const uint8_t* h, uint32_t hlen, uint32_t i, uint32_t lang,
                             uint32_t* out_open_len, uint32_t* out_dpos, uint32_t* out_dlen) {
    if (lang != VERICULL_V5_LANG_AUTO && lang != VERICULL_V5_LANG_CPP) return false;
    if (i > 0u && vc5_is_ident(h[i - 1u])) return false;
    uint32_t plen;
    if (h[i] == 'R') plen = 1u;
    else if ((h[i] == 'L' || h[i] == 'u' || h[i] == 'U') && vc5_has_bytes(hlen, i, 2u) && h[i + 1u] == 'R') plen = 2u;
    else if (h[i] == 'u' && vc5_has_bytes(hlen, i, 3u) && h[i + 1u] == '8' && h[i + 2u] == 'R') plen = 3u;
    else return false;
    const uint32_t q = i + plen; /* <= hlen: the prefix bytes were read in range */
    if (!vc5_has_bytes(hlen, q, 2u) || h[q] != '"') return false;
    uint32_t dlen = 0u;
    while (dlen <= 16u && vc5_has_bytes(hlen, q, dlen + 2u)) {
        const uint8_t ch = h[q + 1u + dlen];
        if (ch == '(') {
            *out_dpos = q + 1u;
            *out_dlen = dlen;
            *out_open_len = plen + 2u + dlen;
            return true;
        }
        if (ch == ')' || ch == '\\' || ch == '"' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') return false;
        ++dlen;
    }
    return false;
}

static bool vc5_verilog_directive(const uint8_t* buf, uint32_t hlen, uint32_t pos) {
    static const char* const KW[11] = {
        "define", "ifdef", "ifndef", "elsif", "else", "endif",
        "include", "timescale", "undef", "resetall", "default_nettype"
    };
    for (uint32_t w = 0u; w < 11u; ++w) {
        const uint32_t klen = (uint32_t)strlen(KW[w]);
        if (vc5_has_bytes(hlen, pos, klen) && memcmp(buf + pos, KW[w], klen) == 0) {
            if (hlen - pos == klen || !vc5_is_ident(buf[pos + klen])) return true;
        }
    }
    return false;
}

static int32_t vc5_backtick_end(const uint8_t* buf, uint32_t hlen, uint32_t i, uint32_t lang) {
    if (buf[i] != '`') return -1;
    if (lang == VERICULL_V5_LANG_C || lang == VERICULL_V5_LANG_CPP ||
        lang == VERICULL_V5_LANG_RUST || lang == VERICULL_V5_LANG_VERILOG) return -1;
    if (lang == VERICULL_V5_LANG_AUTO && vc5_verilog_directive(buf, hlen, i + 1u)) return -1;
    for (uint32_t k = i + 1u; k < hlen; ++k) {
        if (lang == VERICULL_V5_LANG_TS_JS && buf[k] == '\\' && vc5_has_bytes(hlen, k, 2u)) { ++k; continue; }
        if (buf[k] == '`') return (int32_t)k;
    }
    if ((lang == VERICULL_V5_LANG_GO || lang == VERICULL_V5_LANG_TS_JS) && hlen > 0u) return (int32_t)(hlen - 1u);
    return -1;
}

/* Rust character literal opening at h[i] (hlen - i >= 2): index of its closing quote, or -1. */
static int32_t vc5_rust_char_end(const uint8_t* h, uint32_t hlen, uint32_t i) {
    const uint8_t c1 = h[i + 1u];
    if (c1 == '\\') {
        const uint32_t limit = vc5_has_bytes(hlen, i, 15u) ? (i + 14u) : (hlen - 1u); /* >= i + 1 */
        if (limit - i < 2u) return -1;
        const uint8_t esc = h[i + 2u];
        if (esc == '\n' || esc == '\r') return -1;
        if (esc == '\'' || esc == '\\' || esc == '"') {
            return (vc5_has_bytes(hlen, i, 4u) && h[i + 3u] == '\'') ? (int32_t)(i + 3u) : -1;
        }
        for (uint32_t k = i + 3u; k <= limit; ++k) {
            const uint8_t ch = h[k];
            if (ch == '\'') return (int32_t)k;
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == ';' || ch == ',') return -1;
        }
        return -1;
    }
    if (c1 == '\'' || c1 == '\n' || c1 == '\r') return -1;
    const uint32_t ulen = (c1 < 0x80u) ? 1u : ((c1 & 0xE0u) == 0xC0u ? 2u :
                          ((c1 & 0xF0u) == 0xE0u ? 3u : ((c1 & 0xF8u) == 0xF0u ? 4u : 0u)));
    if (ulen > 0u && vc5_has_bytes(hlen, i, ulen + 2u) && h[i + 1u + ulen] == '\'') return (int32_t)(i + 1u + ulen);
    return -1;
}

/* The decisions about a single quote at h[i] that need no search of the line. True when it is
 * decided here (*out_end = index of the closing quote, or -1 when no literal opens at i); false
 * when the closing quote must be searched for (vc5_single_quote_end, vericull_v5_lexidx.inc). */
static bool vc5_single_quote_head(const uint8_t* h, uint32_t hlen, uint32_t i, uint32_t lang, int32_t* out_end) {
    *out_end = -1;
    if (h[i] != '\'' || !vc5_has_bytes(hlen, i, 2u)) return true;
    if (lang == VERICULL_V5_LANG_VERILOG) return true;
    if (i > 0u && vc5_is_ident(h[i - 1u])) {
        const uint8_t prev = h[i - 1u];
        const bool valid_1 = (prev == 'b' || prev == 'L' || prev == 'u' || prev == 'U') &&
                             (i == 1u || !vc5_is_ident(h[i - 2u]));
        const bool valid_u8 = (prev == '8' && i >= 2u && h[i - 2u] == 'u') &&
                              (i == 2u || !vc5_is_ident(h[i - 3u]));
        if (!valid_1 && !valid_u8) return true;
    }
    if (lang == VERICULL_V5_LANG_RUST) {
        *out_end = vc5_rust_char_end(h, hlen, i);
        return true;
    }
    if (lang == VERICULL_V5_LANG_AUTO && i > 0u && (h[i - 1u] == '&' || h[i - 1u] == '<')) {
        const uint8_t c1 = h[i + 1u];
        const bool one_char = (c1 != '\'' && c1 != '\\' && c1 != '\n' && c1 != '\r' &&
                               vc5_has_bytes(hlen, i, 3u) && h[i + 2u] == '\'');
        if (!one_char && ((c1 >= 'a' && c1 <= 'z') || (c1 >= 'A' && c1 <= 'Z') || c1 == '_')) return true;
    }
    return false;
}

#include "vericull_v5_lexidx.inc"
