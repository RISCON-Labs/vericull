// vericull_core.cpp - Open-Source C++17 Native Adjudication Engine for Vericull (v4.0.0, ABI 401 + 402)
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// Zero external dependencies, no stubs or mocks; invalid input is refused with an error code:
//   1. Language-aware byte-exact lexical classifier (C/C++ \\\n spliced // & /* */, Rust nested /* */,
//      "...", JS/C/Go '...' preserving Rust lifetimes, Go/TS `...`, Rust b?c?r#*"..."#* up to 256 #,
//      and C++ R/u8R/uR/UR/LR"d(...)d") + single-pass Aho-Corasick automaton (VCND 0x56434E44).
//   2. VCSF-36 feature, 64-tree IEEE-754 float32 GBDT classifier with strict VC-R02 DAG/finite guard.
//   3. VCPC Pattern Catalog BM25/IDF-weighted FNV-1a64 identifier recall + CWE structural boost.
//   4. VC-R04 Wilson 95% lower-confidence gate (>=4 runs & wilson_lower >= 0.50) & VCVD SplitMix64 seal.

#include "vericull_core.h"

#include <cmath>
#include <cstdint>
#include <cstring>
#include <exception>
#include <new>
#include <stdexcept>
#include <vector>

static_assert(VERICULL_MAX_HAYSTACK_LEN <= 0x7FFFFFFFu, "haystack cap must fit int32_t offsets");
static_assert(VERICULL_MAX_HAYSTACK_LEN < 0xFFFFFFFFu - 512u, "haystack cap leaves lookahead headroom");

namespace {

// N3: true iff at least `n` bytes are available at `pos`, i.e. pos + n <= len, computed from the
// remaining length so that no unsigned addition can wrap. Every lookahead below uses this form.
static inline bool has_bytes(uint32_t len, uint32_t pos, uint32_t n) {
    return pos <= len && (len - pos) >= n;
}

// N4: exception boundary for every exported function that may allocate. A C or Python host
// receives a documented status instead of std::terminate.
template <typename F>
static int32_t vc_guard(F&& fn) noexcept {
    try {
        return fn();
    } catch (const std::bad_alloc&) {
        return VERICULL_E_NOMEM;
    } catch (const std::length_error&) {
        return VERICULL_E_NOMEM;
    } catch (const std::exception&) {
        return VERICULL_E_INTERNAL;
    } catch (...) {
        return VERICULL_E_INTERNAL;
    }
}

// N5: a claim-supplied hint may select a source grammar (0..6) but never the record grammar.
static inline uint32_t claim_hint_lang(uint32_t hint) {
    return (hint <= VERICULL_LANG_VERILOG) ? hint : VERICULL_LANG_AUTO;
}

// Trusted caller-selected mode (0..7, anything else AUTO). Only when it is AUTO may the claim
// hint choose a source grammar. Mirrors vericull/core.py sweep_needles_aho_corasick and
// public/scripts/verifier-core.js sweepNeedlesAhoCorasick.
static inline uint32_t effective_lang(uint32_t trusted_mode, uint32_t claim_hint) {
    const uint32_t mode = (trusted_mode <= VERICULL_LANG_TEXT) ? trusted_mode : VERICULL_LANG_AUTO;
    return (mode == VERICULL_LANG_AUTO) ? claim_hint_lang(claim_hint) : mode;
}

// C2: ECMAScript line terminator at buf[k] (k < limit): LF, CR, U+2028 or U+2029. Returns its
// byte length (1 or 3), or 0.
static inline uint32_t js_line_terminator_len(const uint8_t* buf, uint32_t limit, uint32_t k) {
    const uint8_t b = buf[k];
    if (b == '\n' || b == '\r') return 1u;
    if (b == 0xE2u && has_bytes(limit, k, 3u) && buf[k + 1u] == 0x80u &&
        (buf[k + 2u] == 0xA8u || buf[k + 2u] == 0xA9u)) {
        return 3u;
    }
    return 0u;
}

struct ACNode {
    int32_t next[256];
    int32_t fail;
    int32_t dict_link;
    std::vector<uint32_t> claim_ids;

    ACNode() : fail(0), dict_link(0) {
        std::memset(next, -1, sizeof(next));
    }
};

static inline bool is_ident_byte(uint8_t b) {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_';
}

static inline bool is_alnum_byte(uint8_t b) {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
}

static inline uint64_t vc_mix64(uint64_t z) {
    z = z + 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static uint32_t skip_line_splices(const uint8_t* buf, uint32_t hlen, uint32_t pos) {
    while (has_bytes(hlen, pos, 2u) && buf[pos] == '\\') {
        if (buf[pos + 1u] == '\n') {
            pos += 2u;
        } else if (has_bytes(hlen, pos, 3u) && buf[pos + 1u] == '\r' && buf[pos + 2u] == '\n') {
            pos += 3u;
        } else {
            break;
        }
    }
    return pos;
}

static bool has_balanced_nested_block_close(
    const uint8_t* buf,
    uint32_t hlen,
    uint32_t start_pos,
    uint32_t depth_after_open
) {
    uint32_t d = depth_after_open;
    uint32_t p = start_pos;
    while (p < hlen) {
        if (d == 1u) {
            if (buf[p] == '/' && has_bytes(hlen, p, 2u) && buf[p + 1u] == '/') {
                p += 2u;
                while (p < hlen && buf[p] != '\n') ++p;
                continue;
            }
            if (buf[p] == '"') {
                ++p;
                while (p < hlen) {
                    if (buf[p] == '\\' && has_bytes(hlen, p, 2u)) {
                        p += 2u;
                        continue;
                    }
                    if (buf[p] == '"' || buf[p] == '\n') {
                        ++p;
                        break;
                    }
                    ++p;
                }
                continue;
            }
            if (buf[p] == '`') {
                ++p;
                while (p < hlen && buf[p] != '`') ++p;
                if (p < hlen) ++p;
                continue;
            }
        }
        if (buf[p] == '/' && has_bytes(hlen, p, 2u) && buf[p + 1u] == '*') {
            ++d;
            p += 2u;
            continue;
        }
        if (buf[p] == '*' && has_bytes(hlen, p, 2u) && buf[p + 1u] == '/') {
            --d;
            p += 2u;
            if (d == 0u) return true;
            continue;
        }
        ++p;
    }
    return false;
}

static bool match_rust_raw_open(
    const uint8_t* haystack,
    uint32_t hlen,
    uint32_t i,
    uint32_t lang,
    uint32_t* out_open_len,
    uint32_t* out_hashes
) {
    if (lang != VERICULL_LANG_AUTO && lang != VERICULL_LANG_RUST) return false;
    if (i > 0u && is_ident_byte(haystack[i - 1u])) return false;

    uint32_t plen = 0u;
    if (haystack[i] == 'r') {
        plen = 1u;
    } else if ((haystack[i] == 'b' || haystack[i] == 'c') && has_bytes(hlen, i, 2u) && haystack[i + 1u] == 'r') {
        plen = 2u;
    } else {
        return false;
    }

    uint32_t r_pos = i + plen - 1u;
    uint32_t hashes = 0u;
    while (hashes < 256u && has_bytes(hlen, r_pos, hashes + 2u) && haystack[r_pos + 1u + hashes] == '#') {
        ++hashes;
    }
    if (has_bytes(hlen, r_pos, hashes + 2u) && haystack[r_pos + 1u + hashes] == '"') {
        *out_hashes = hashes;
        *out_open_len = plen + 1u + hashes;
        return true;
    }
    return false;
}

static bool match_cpp_raw_open(
    const uint8_t* haystack,
    uint32_t hlen,
    uint32_t i,
    uint32_t lang,
    uint32_t* out_open_len,
    uint32_t* out_delim_pos,
    uint32_t* out_delim_len
) {
    if (lang != VERICULL_LANG_AUTO && lang != VERICULL_LANG_CPP) return false;
    if (i > 0u && is_ident_byte(haystack[i - 1u])) return false;

    uint32_t plen = 0u;
    if (haystack[i] == 'R') {
        plen = 1u;
    } else if ((haystack[i] == 'L' || haystack[i] == 'u' || haystack[i] == 'U') &&
               has_bytes(hlen, i, 2u) && haystack[i + 1u] == 'R') {
        plen = 2u;
    } else if (haystack[i] == 'u' && has_bytes(hlen, i, 3u) &&
               haystack[i + 1u] == '8' && haystack[i + 2u] == 'R') {
        plen = 3u;
    } else {
        return false;
    }

    uint32_t q_pos = i + plen; // <= hlen: the plen prefix bytes were read in range above
    if (!has_bytes(hlen, q_pos, 2u) || haystack[q_pos] != '"') return false;

    uint32_t dlen = 0u;
    while (dlen <= 16u && has_bytes(hlen, q_pos, dlen + 2u)) {
        uint8_t ch = haystack[q_pos + 1u + dlen];
        if (ch == '(') {
            *out_delim_pos = q_pos + 1u;
            *out_delim_len = dlen;
            *out_open_len = plen + 2u + dlen;
            return true;
        }
        if (ch == ')' || ch == '\\' || ch == '"' || ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
            return false;
        }
        ++dlen;
    }
    return false;
}

static bool starts_verilog_directive(const uint8_t* buf, uint32_t hlen, uint32_t pos) {
    static const char* const KW[] = {
        "define", "ifdef", "ifndef", "elsif", "else", "endif",
        "include", "timescale", "undef", "resetall", "default_nettype"
    };
    for (const char* kw : KW) {
        size_t klen = std::strlen(kw);
        if (has_bytes(hlen, pos, static_cast<uint32_t>(klen)) && std::memcmp(buf + pos, kw, klen) == 0) {
            if (hlen - pos == klen || !is_ident_byte(buf[pos + klen])) {
                return true;
            }
        }
    }
    return false;
}

static int32_t match_backtick_end(const uint8_t* buf, uint32_t hlen, uint32_t i, uint32_t lang) {
    if (buf[i] != '`') return -1;
    if (lang == VERICULL_LANG_C || lang == VERICULL_LANG_CPP ||
        lang == VERICULL_LANG_RUST || lang == VERICULL_LANG_VERILOG) {
        return -1;
    }
    if (lang == VERICULL_LANG_AUTO && starts_verilog_directive(buf, hlen, i + 1u)) {
        return -1;
    }
    for (uint32_t k = i + 1u; k < hlen; ++k) {
        if (lang == VERICULL_LANG_TS_JS && buf[k] == '\\' && has_bytes(hlen, k, 2u)) {
            ++k;
            continue;
        }
        if (buf[k] == '`') {
            return static_cast<int32_t>(k);
        }
    }
    if ((lang == VERICULL_LANG_GO || lang == VERICULL_LANG_TS_JS) && hlen > 0u) {
        return static_cast<int32_t>(hlen - 1u);
    }
    return -1;
}

// Lexes one JS/TS template literal opening at buf[start] == '`' over bytes start+1..limit-1.
// Template text is literal (2). Each `${ ... }` substitution is lexed as a JS expression: code
// bytes are kind 3, quoted strings inside it are literal (2), `//` and `/* */` comments inside it
// are comments (1), and nested templates (TS/JS grammar only) are lexed through an explicit
// context stack. Braces count toward the substitution depth only as code bytes. Returns the index
// of the closing backtick, or limit - 1 when unterminated. Identical in vericull/core.py and
// public/scripts/verifier-core.js.
// C2: a `//` comment ends before the first ECMAScript line terminator (LF, CR, U+2028, U+2029),
// which is then lexed as code; inside a quoted string a backslash consumes a whole line
// terminator (`\` CR LF = 3 bytes, `\` U+2028/U+2029 = 4 bytes) and an unescaped LF or CR ends
// the string. A `/` in code context that does not begin `//` or `/*` may start a regular
// expression whose body (for example a `}` in a class) cannot be classified safely, so it sets
// `*ambiguous`.
static uint32_t lex_js_template(const uint8_t* buf, uint32_t start, uint32_t limit,
                                std::vector<uint8_t>& kind, bool ts_mode, bool* ambiguous) {
    kind[start] = 2u;
    std::vector<uint32_t> stack(1, 0u); // 0 = template text; n > 0 = expression at brace depth n
    uint32_t k = start + 1u;
    while (k < limit) {
        const uint8_t b = buf[k];
        const uint32_t top = stack.back();
        if (top == 0u) {
            if (ts_mode && b == '\\') {
                kind[k] = 2u;
                if (has_bytes(limit, k, 2u)) kind[k + 1u] = 2u;
                k += 2u;
                continue;
            }
            if (b == '`') {
                kind[k] = 2u;
                stack.pop_back();
                if (stack.empty()) return k;
                ++k;
                continue;
            }
            if (b == '$' && has_bytes(limit, k, 2u) && buf[k + 1u] == '{') {
                kind[k] = 3u;
                kind[k + 1u] = 3u;
                stack.push_back(1u);
                k += 2u;
                continue;
            }
            kind[k] = 2u;
            ++k;
            continue;
        }
        if (b == '"' || b == '\'') {
            const uint8_t quote = b;
            kind[k] = 2u;
            ++k;
            while (k < limit) {
                const uint8_t c = buf[k];
                if (c == '\\' && has_bytes(limit, k, 2u)) {
                    uint32_t esc = 2u;
                    if (buf[k + 1u] == '\r' && has_bytes(limit, k, 3u) && buf[k + 2u] == '\n') {
                        esc = 3u;
                    } else if (js_line_terminator_len(buf, limit, k + 1u) == 3u) {
                        esc = 4u;
                    }
                    for (uint32_t e = 0u; e < esc; ++e) kind[k + e] = 2u;
                    k += esc;
                    continue;
                }
                if (c == '\n' || c == '\r') break; // an unterminated string ends at the line break
                kind[k] = 2u;
                ++k;
                if (c == quote) break;
            }
            continue;
        }
        if (b == '/' && has_bytes(limit, k, 2u) && buf[k + 1u] == '/') {
            while (k < limit && js_line_terminator_len(buf, limit, k) == 0u) {
                kind[k] = 1u;
                ++k;
            }
            continue;
        }
        if (b == '/' && has_bytes(limit, k, 2u) && buf[k + 1u] == '*') {
            kind[k] = 1u;
            kind[k + 1u] = 1u;
            k += 2u;
            while (k < limit) {
                if (buf[k] == '*' && has_bytes(limit, k, 2u) && buf[k + 1u] == '/') {
                    kind[k] = 1u;
                    kind[k + 1u] = 1u;
                    k += 2u;
                    break;
                }
                kind[k] = 1u;
                ++k;
            }
            continue;
        }
        if (b == '/') {
            *ambiguous = true; // regex or division: not classifiable without a JS parser
        }
        if (b == '`' && ts_mode) {
            kind[k] = 2u;
            stack.push_back(0u);
            ++k;
            continue;
        }
        kind[k] = 3u;
        if (b == '{') {
            stack.back() = top + 1u;
        } else if (b == '}') {
            if (top == 1u) stack.pop_back();
            else stack.back() = top - 1u;
        }
        ++k;
    }
    return limit - 1u;
}

static int32_t match_single_quote_end(const uint8_t* haystack, uint32_t hlen, uint32_t i, uint32_t lang) {
    if (haystack[i] != '\'' || !has_bytes(hlen, i, 2u)) return -1;
    if (lang == VERICULL_LANG_VERILOG) return -1;

    if (i > 0u && is_ident_byte(haystack[i - 1u])) {
        uint8_t prev = haystack[i - 1u];
        bool valid_1 = (prev == 'b' || prev == 'L' || prev == 'u' || prev == 'U') &&
                       (i == 1u || !is_ident_byte(haystack[i - 2u]));
        bool valid_u8 = (prev == '8' && i >= 2u && haystack[i - 2u] == 'u') &&
                        (i == 2u || !is_ident_byte(haystack[i - 3u]));
        if (!valid_1 && !valid_u8) return -1;
    }

    if (lang == VERICULL_LANG_RUST) {
        uint8_t c1 = haystack[i + 1u];
        if (c1 == '\\') {
            uint32_t limit = has_bytes(hlen, i, 15u) ? (i + 14u) : (hlen - 1u); // limit >= i + 1
            if (limit - i < 2u) return -1;
            uint8_t esc = haystack[i + 2u];
            if (esc == '\n' || esc == '\r') return -1;
            if (esc == '\'' || esc == '\\' || esc == '"') {
                return (has_bytes(hlen, i, 4u) && haystack[i + 3u] == '\'') ? static_cast<int32_t>(i + 3u) : -1;
            }
            for (uint32_t k = i + 3u; k <= limit; ++k) {
                uint8_t ch = haystack[k];
                if (ch == '\'') return static_cast<int32_t>(k);
                if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == ';' || ch == ',') return -1;
            }
            return -1;
        }
        if (c1 == '\'' || c1 == '\n' || c1 == '\r') return -1;
        uint32_t ulen = (c1 < 0x80u) ? 1u :
                        ((c1 & 0xE0u) == 0xC0u ? 2u :
                        ((c1 & 0xF0u) == 0xE0u ? 3u :
                        ((c1 & 0xF8u) == 0xF0u ? 4u : 0u)));
        if (ulen > 0u && has_bytes(hlen, i, ulen + 2u) && haystack[i + 1u + ulen] == '\'') {
            return static_cast<int32_t>(i + 1u + ulen);
        }
        return -1;
    }

    if (lang == VERICULL_LANG_AUTO && i > 0u && (haystack[i - 1u] == '&' || haystack[i - 1u] == '<')) {
        uint8_t c1 = haystack[i + 1u];
        bool is_one_char = (c1 != '\'' && c1 != '\\' && c1 != '\n' && c1 != '\r' &&
                            has_bytes(hlen, i, 3u) && haystack[i + 2u] == '\'');
        if (!is_one_char && ((c1 >= 'a' && c1 <= 'z') || (c1 >= 'A' && c1 <= 'Z') || c1 == '_')) {
            return -1;
        }
    }

    uint32_t k = i + 1u;
    while (k < hlen && haystack[k] != '\n' && haystack[k] != '\r') {
        if (haystack[k] == '\\') {
            if (!has_bytes(hlen, k, 2u)) return -1;
            if (haystack[k + 1u] == '\r' && has_bytes(hlen, k, 3u) && haystack[k + 2u] == '\n') {
                if (lang == VERICULL_LANG_GO) return -1;
                k += 3u;
                continue;
            }
            if (haystack[k + 1u] == '\n') {
                if (lang == VERICULL_LANG_GO) return -1;
                k += 2u;
                continue;
            }
            k += 2u;
            continue;
        }
        if (haystack[k] == '\'') {
            if (lang == VERICULL_LANG_AUTO && has_bytes(hlen, k, 2u) && is_alnum_byte(haystack[k + 1u])) {
                return -1;
            }
            return static_cast<int32_t>(k);
        }
        ++k;
    }
    return -1;
}

static std::vector<uint32_t> classify_lexical_bytes(
    const uint8_t* haystack,
    uint32_t haystack_len,
    uint32_t lang,
    VericullLexStats* out_stats,
    std::vector<uint32_t>* out_literal_prefix = nullptr,
    bool* out_ambiguous = nullptr
) {
    // Byte kind: 0 = active code, 1 = comment (masked out), 2 = string/char literal,
    // 3 = `${...}` interpolation inside a template literal (counted as literal in the
    // statistics, treated as code when deciding whether a match is literal-only)
    std::vector<uint8_t> kind(haystack_len, 0u);
    int lex_state = 0; // 0=CODE, 1=LINE_COMMENT, 2=BLOCK_COMMENT, 3=DOUBLE_STR, 5=RUST_RAW, 6=CPP_RAW
    uint32_t block_depth = 0u;
    uint32_t raw_hashes = 0u;
    uint32_t cpp_delim_pos = 0u;
    uint32_t cpp_delim_len = 0u;
    uint32_t brace_depth = 0u;
    uint32_t max_brace_depth = 0u;
    const bool allow_c_splice = (lang == VERICULL_LANG_AUTO || lang == VERICULL_LANG_C || lang == VERICULL_LANG_CPP);
    bool text_no_close = false; // record grammar: no `*/` exists after the last failed search
    const bool js_mode = (lang == VERICULL_LANG_TS_JS); // C2: ECMAScript line terminators
    bool ambiguous = false;

    uint32_t i = 0u;
    while (i < haystack_len) {
        uint8_t b = haystack[i];
        if (lex_state == 0) {
            uint32_t open_len = 0u;
            uint32_t hashes = 0u;
            uint32_t dpos = 0u;
            uint32_t dlen = 0u;
            int32_t sq_end = -1;
            int32_t bt_end = -1;

            if (lang == VERICULL_LANG_TEXT) {
                // Records and logs: only a terminated block note is masked. `//` (as in a URL)
                // and quotes never change the state.
                if (b == '/' && has_bytes(haystack_len, i, 2u) && haystack[i + 1u] == '*' && !text_no_close) {
                    uint32_t close = i + 2u;
                    bool found = false;
                    while (has_bytes(haystack_len, close, 2u)) {
                        if (haystack[close] == '*' && haystack[close + 1u] == '/') { found = true; break; }
                        ++close;
                    }
                    if (found) {
                        for (uint32_t k = i; k <= close + 1u; ++k) kind[k] = 1u;
                        i = close + 2u;
                        continue;
                    }
                    text_no_close = true;
                }
                kind[i] = 0u;
                if (b == '{') {
                    ++brace_depth;
                    if (brace_depth > max_brace_depth) max_brace_depth = brace_depth;
                } else if (b == '}' && brace_depth > 0u) {
                    --brace_depth;
                }
                i += 1u;
                continue;
            }

            if (lang == VERICULL_LANG_VERILOG && b == '\\') {
                // IEEE 1364 escaped identifier: runs to the next white space and may contain
                // `/*`, `//` or `"` without opening a comment or a string.
                uint32_t j = i + 1u;
                while (j < haystack_len && haystack[j] != ' ' && haystack[j] != '\t' &&
                       haystack[j] != '\n' && haystack[j] != '\r' && haystack[j] != '\f' &&
                       haystack[j] != '\v') {
                    ++j;
                }
                for (uint32_t k = i; k < j; ++k) kind[k] = 0u;
                i = j;
                continue;
            }

            if (b == '/') {
                uint32_t j = allow_c_splice ? skip_line_splices(haystack, haystack_len, i + 1u) : (i + 1u);
                if (j < haystack_len && haystack[j] == '/') {
                    for (uint32_t k = i; k <= j; ++k) kind[k] = 1u;
                    lex_state = 1;
                    i = j + 1u;
                    continue;
                }
                if (j < haystack_len && haystack[j] == '*') {
                    for (uint32_t k = i; k <= j; ++k) kind[k] = 1u;
                    lex_state = 2;
                    block_depth = 1u;
                    i = j + 1u;
                    continue;
                }
            }

            if (match_rust_raw_open(haystack, haystack_len, i, lang, &open_len, &hashes)) {
                raw_hashes = hashes;
                for (uint32_t k = 0u; k < open_len; ++k) kind[i + k] = 2u;
                lex_state = 5;
                i += open_len;
            } else if (match_cpp_raw_open(haystack, haystack_len, i, lang, &open_len, &dpos, &dlen)) {
                cpp_delim_pos = dpos;
                cpp_delim_len = dlen;
                for (uint32_t k = 0u; k < open_len; ++k) kind[i + k] = 2u;
                lex_state = 6;
                i += open_len;
            } else if (b == '"') {
                kind[i] = 2u;
                lex_state = 3;
                i += 1u;
            } else if (b == '\'' && (sq_end = match_single_quote_end(haystack, haystack_len, i, lang)) >= 0) {
                uint32_t end_u = static_cast<uint32_t>(sq_end);
                for (uint32_t k = i; k <= end_u; ++k) kind[k] = 2u;
                i = end_u + 1u;
            } else if (b == '`' && lang == VERICULL_LANG_TS_JS) {
                // TS/JS template literal: full nested `${...}` expression lexing (strings,
                // comments and nested templates); an unterminated template runs to the end.
                i = lex_js_template(haystack, i, haystack_len, kind, true, &ambiguous) + 1u;
            } else if (b == '`' && (bt_end = match_backtick_end(haystack, haystack_len, i, lang)) >= 0) {
                uint32_t end_u = static_cast<uint32_t>(bt_end);
                for (uint32_t k = i; k <= end_u; ++k) kind[k] = 2u;
                if (lang == VERICULL_LANG_AUTO) {
                    // Polyglot: the first backtick closes the literal (it may be a Go raw
                    // string); substitutions inside it are still lexed as JS expressions.
                    (void)lex_js_template(haystack, i, end_u, kind, false, &ambiguous);
                }
                i = end_u + 1u;
            } else {
                kind[i] = 0u;
                if (b == '{') {
                    ++brace_depth;
                    if (brace_depth > max_brace_depth) max_brace_depth = brace_depth;
                } else if (b == '}' && brace_depth > 0u) {
                    --brace_depth;
                }
                i += 1u;
            }
        } else if (lex_state == 1) {
            if (allow_c_splice && b == '\\' && has_bytes(haystack_len, i, 2u) && haystack[i + 1u] == '\n') {
                kind[i] = 1u;
                kind[i + 1u] = 1u;
                i += 2u;
            } else if (allow_c_splice && b == '\\' && has_bytes(haystack_len, i, 3u) &&
                       haystack[i + 1u] == '\r' && haystack[i + 2u] == '\n') {
                kind[i] = 1u;
                kind[i + 1u] = 1u;
                kind[i + 2u] = 1u;
                i += 3u;
            } else if (b == '\n') {
                kind[i] = 0u;
                lex_state = 0;
                i += 1u;
            } else if (js_mode && js_line_terminator_len(haystack, haystack_len, i) != 0u) {
                // C2: CR, U+2028 and U+2029 end a TS/JS line comment; the terminator is lexed
                // as code, exactly like LF.
                lex_state = 0;
            } else {
                kind[i] = 1u;
                i += 1u;
            }
        } else if (lex_state == 2) {
            if (b == '*') {
                uint32_t j = allow_c_splice ? skip_line_splices(haystack, haystack_len, i + 1u) : (i + 1u);
                if (j < haystack_len && haystack[j] == '/') {
                    for (uint32_t k = i; k <= j; ++k) kind[k] = 1u;
                    if (block_depth > 0u) --block_depth;
                    if (block_depth == 0u) lex_state = 0;
                    i = j + 1u;
                    continue;
                }
            }
            if (b == '/' && has_bytes(haystack_len, i, 2u) && haystack[i + 1u] == '*') {
                if (lang == VERICULL_LANG_RUST ||
                    (lang == VERICULL_LANG_AUTO &&
                     has_balanced_nested_block_close(haystack, haystack_len, i + 2u, block_depth + 1u))) {
                    kind[i] = 1u;
                    kind[i + 1u] = 1u;
                    ++block_depth;
                    i += 2u;
                    continue;
                }
            }
            kind[i] = 1u;
            i += 1u;
        } else if (lex_state == 3) {
            if (b == '\\' && has_bytes(haystack_len, i, 2u)) {
                if (haystack[i + 1u] == '\r' && has_bytes(haystack_len, i, 3u) && haystack[i + 2u] == '\n') {
                    kind[i] = 2u;
                    kind[i + 1u] = 2u;
                    kind[i + 2u] = 2u;
                    i += 3u;
                } else if (js_mode && js_line_terminator_len(haystack, haystack_len, i + 1u) == 3u) {
                    // C2: `\` U+2028 / U+2029 is one 4-byte line continuation
                    for (uint32_t e = 0u; e < 4u; ++e) kind[i + e] = 2u;
                    i += 4u;
                } else {
                    kind[i] = 2u;
                    kind[i + 1u] = 2u;
                    i += 2u;
                }
            } else if (b == '"' || (b == '\n' && lang != VERICULL_LANG_RUST) || (b == '\r' && js_mode)) {
                kind[i] = 2u;
                lex_state = 0;
                i += 1u;
            } else {
                kind[i] = 2u;
                i += 1u;
            }
        } else if (lex_state == 5) {
            bool closes = (b == '"') && has_bytes(haystack_len, i, raw_hashes + 1u);
            if (closes) {
                for (uint32_t h = 1u; h <= raw_hashes; ++h) {
                    if (haystack[i + h] != '#') {
                        closes = false;
                        break;
                    }
                }
            }
            if (closes) {
                for (uint32_t h = 0u; h <= raw_hashes; ++h) kind[i + h] = 2u;
                lex_state = 0;
                i += 1u + raw_hashes;
            } else {
                kind[i] = 2u;
                i += 1u;
            }
        } else {
            bool closes = (b == ')') && has_bytes(haystack_len, i, cpp_delim_len + 2u) &&
                          (haystack[i + 1u + cpp_delim_len] == '"');
            if (closes) {
                for (uint32_t d = 0u; d < cpp_delim_len; ++d) {
                    if (haystack[i + 1u + d] != haystack[cpp_delim_pos + d]) {
                        closes = false;
                        break;
                    }
                }
            }
            if (closes) {
                uint32_t close_len = 2u + cpp_delim_len;
                for (uint32_t d = 0u; d < close_len; ++d) kind[i + d] = 2u;
                lex_state = 0;
                i += close_len;
            } else {
                kind[i] = 2u;
                i += 1u;
            }
        }
    }

    uint32_t code_bytes = 0u;
    uint32_t comment_bytes = 0u;
    uint32_t literal_bytes = 0u;
    uint32_t newlines = 0u;
    std::vector<uint32_t> inactive_prefix(static_cast<size_t>(haystack_len) + 1u, 0u);
    if (out_literal_prefix) {
        out_literal_prefix->assign(static_cast<size_t>(haystack_len) + 1u, 0u);
    }

    for (uint32_t p = 0u; p < haystack_len; ++p) {
        if (haystack[p] == '\n') ++newlines;
        uint8_t k = kind[p];
        if (out_literal_prefix) {
            (*out_literal_prefix)[p + 1u] = (*out_literal_prefix)[p] + ((k == 2u) ? 1u : 0u);
        }
        if (k == 1u) {
            ++comment_bytes;
            inactive_prefix[p + 1u] = inactive_prefix[p] + 1u;
        } else {
            if (k == 2u || k == 3u) ++literal_bytes;
            else ++code_bytes;
            inactive_prefix[p + 1u] = inactive_prefix[p];
        }
    }

    if (out_stats) {
        out_stats->total_bytes = haystack_len;
        out_stats->code_bytes = code_bytes;
        out_stats->comment_bytes = comment_bytes;
        out_stats->literal_bytes = literal_bytes;
        out_stats->line_count = (haystack_len == 0u) ? 0u : (1u + newlines);
        out_stats->max_brace_depth = max_brace_depth;
    }
    if (out_ambiguous) *out_ambiguous = ambiguous;

    return inactive_prefix;
}

// VC-R01 VERICULL_VERDICT_STATIC_INVARIANT evidence rule (called only when every claim passed):
// at least one positive anchor (must_be_absent == 0) AND at least one absence claim whose
// effective scope is non-empty, i.e. wide enough to hold its needle
// (span_end - span_start >= needle_len). Identical in vericull/core.py and verifier-core.js.
static bool static_invariant_polarity_ok(const VericullClaim* claims, uint32_t num_claims, uint32_t hlen) {
    bool has_pos = false;
    bool has_neg = false;
    for (uint32_t c = 0u; c < num_claims; ++c) {
        const VericullClaim& cl = claims[c];
        const uint32_t s = cl.span_start;
        const uint32_t e = (cl.span_end == 0u || cl.span_end > hlen) ? hlen : cl.span_end;
        if (s > e) continue; // invalid span never satisfies a claim
        if (cl.must_be_absent == 0) {
            has_pos = true;
        } else if (e - s >= cl.needle_len) {
            has_neg = true;
        }
    }
    return has_pos && has_neg;
}

static std::vector<uint64_t> tokenize_ascii_identifiers(const uint8_t* buf, uint32_t len) {
    std::vector<uint64_t> out;
    uint32_t i = 0u;
    while (i < len) {
        if (!is_ident_byte(buf[i])) {
            ++i;
            continue;
        }
        uint32_t start = i;
        uint64_t h = 0xcbf29ce484222325ULL;
        while (i < len && is_ident_byte(buf[i])) {
            uint8_t ch = buf[i];
            uint8_t lower = (ch >= 'A' && ch <= 'Z') ? static_cast<uint8_t>(ch + 32u) : ch;
            h ^= static_cast<uint64_t>(lower);
            h *= 0x100000001b3ULL;
            ++i;
        }
        if (i - start >= 3u) {
            bool exists = false;
            for (uint64_t prev : out) {
                if (prev == h) {
                    exists = true;
                    break;
                }
            }
            if (!exists) out.push_back(h);
        }
    }
    return out;
}

// Sweep core shared by the ABI 401 and ABI 402 entries. `trusted_mode` is the caller-selected
// grammar (ABI 401 passes AUTO). Writes `*out_ambiguous`; when the buffer is ambiguous every
// claim is unsatisfied regardless of polarity (C2).
static int32_t sweep_impl(
    const uint8_t* haystack,
    uint32_t haystack_len,
    uint32_t trusted_mode,
    const VericullClaim* claims,
    uint32_t num_claims,
    int32_t* out_matched_offsets,
    int32_t* out_comment_shadow_offsets,
    int32_t* out_failed_index,
    uint64_t* out_sweep_digest,
    bool* out_ambiguous
) {
    *out_ambiguous = false;
    if ((!haystack && haystack_len > 0u) || !out_failed_index || !out_sweep_digest) {
        return VERICULL_E_NULL;
    }
    if (haystack_len > VERICULL_MAX_HAYSTACK_LEN) {
        *out_failed_index = 0;
        return VERICULL_E_LENGTH;
    }
    if (num_claims > VERICULL_MAX_CLAIMS) {
        *out_failed_index = 0;
        return VERICULL_E_INVALID;
    }

    constexpr uint64_t fnv_offset = 0xcbf29ce484222325ULL;
    constexpr uint64_t fnv_prime  = 0x100000001b3ULL;

    // Zero claims -> unanchored finding: fail closed (verdict 0) without touching 0-length output arrays
    if (num_claims == 0u) {
        *out_failed_index = 0;
        uint64_t h = fnv_offset;
        h ^= 0ULL;
        h *= fnv_prime;
        h ^= 0x5AULL;
        h *= fnv_prime;
        *out_sweep_digest = h;
        return 0;
    }

    if (!claims || !out_matched_offsets) {
        return VERICULL_E_NULL;
    }

    for (uint32_t c = 0u; c < num_claims; ++c) {
        out_matched_offsets[c] = -1;
        if (out_comment_shadow_offsets) {
            out_comment_shadow_offsets[c] = -1;
        }
    }

    static const uint8_t empty_byte = 0u;
    const uint8_t* buf = haystack ? haystack : &empty_byte;
    const uint32_t lang = effective_lang(trusted_mode, claims[0].lang_hint);

    *out_failed_index = -1;
    std::vector<int32_t> first_in_span(num_claims, -1);
    std::vector<int32_t> first_comment_span(num_claims, -1);
    std::vector<uint32_t> eff_start(num_claims, 0u);
    std::vector<uint32_t> eff_end(num_claims, haystack_len);
    std::vector<bool> span_invalid(num_claims, false);

    std::vector<ACNode> nodes(1);

    for (uint32_t c = 0u; c < num_claims; ++c) {
        const VericullClaim& cl = claims[c];
        if (cl.magic != VERICULL_NEEDLE_MAGIC || cl.needle_len == 0u || cl.needle_len > 63u) {
            *out_failed_index = static_cast<int32_t>(c);
            return VERICULL_E_INVALID;
        }
        uint32_t s = cl.span_start;
        uint32_t e = (cl.span_end == 0u || cl.span_end > haystack_len) ? haystack_len : cl.span_end;
        eff_start[c] = s;
        eff_end[c]   = e;
        if (s > e) {
            span_invalid[c] = true;
            continue;
        }
        int32_t cur = 0;
        for (uint32_t k = 0u; k < cl.needle_len; ++k) {
            uint8_t ch = static_cast<uint8_t>(cl.needle[k]);
            int32_t nxt = nodes[cur].next[ch];
            if (nxt == -1) {
                nxt = static_cast<int32_t>(nodes.size());
                nodes.emplace_back();
                nodes[cur].next[ch] = nxt;
            }
            cur = nxt;
        }
        nodes[cur].claim_ids.push_back(c);
    }

    std::vector<int32_t> queue;
    queue.reserve(nodes.size());
    for (int b = 0; b < 256; ++b) {
        int32_t nxt = nodes[0].next[b];
        if (nxt != -1) {
            nodes[nxt].fail = 0;
            nodes[nxt].dict_link = 0;
            queue.push_back(nxt);
        } else {
            nodes[0].next[b] = 0;
        }
    }

    size_t head = 0u;
    while (head < queue.size()) {
        int32_t u = queue[head++];
        for (int b = 0; b < 256; ++b) {
            int32_t v = nodes[u].next[b];
            if (v != -1) {
                int32_t f = nodes[u].fail;
                nodes[v].fail = nodes[f].next[b];
                int32_t dl = nodes[v].fail;
                nodes[v].dict_link = !nodes[dl].claim_ids.empty() ? dl : nodes[dl].dict_link;
                queue.push_back(v);
            } else {
                nodes[u].next[b] = nodes[nodes[u].fail].next[b];
            }
        }
    }

    std::vector<uint32_t> literal_prefix;
    bool ambiguous = false;
    std::vector<uint32_t> inactive_prefix =
        classify_lexical_bytes(buf, haystack_len, lang, nullptr, &literal_prefix, &ambiguous);

    // haystack_len <= VERICULL_MAX_HAYSTACK_LEN <= INT32_MAX, so every m_start fits int32_t.
    int32_t state = 0;
    for (uint32_t pos = 0u; pos < haystack_len; ++pos) {
        state = nodes[state].next[buf[pos]];
        for (int32_t hit = state; hit != 0; hit = nodes[hit].dict_link) {
            for (uint32_t cid : nodes[hit].claim_ids) {
                if (span_invalid[cid]) continue;
                uint32_t nlen = claims[cid].needle_len; // 1..63
                if (pos >= nlen - 1u) {
                    uint32_t m_start = pos - (nlen - 1u);
                    uint32_t m_end   = pos + 1u;
                    if (m_start >= eff_start[cid] && m_end <= eff_end[cid]) {
                        bool all_active = (inactive_prefix[m_end] - inactive_prefix[m_start]) == 0u;
                        // A positive claim does not anchor on a match that lies entirely inside
                        // string/char literal bytes. An absence claim still fails on it.
                        if (all_active && claims[cid].must_be_absent == 0 &&
                            (literal_prefix[m_end] - literal_prefix[m_start]) == nlen) {
                            all_active = false;
                        }
                        if (all_active) {
                            if (first_in_span[cid] == -1) {
                                first_in_span[cid] = static_cast<int32_t>(m_start);
                            }
                        } else {
                            if (first_comment_span[cid] == -1) {
                                first_comment_span[cid] = static_cast<int32_t>(m_start);
                            }
                        }
                    }
                }
            }
        }
    }

    uint64_t digest = fnv_offset;
    int32_t passed_count = 0;

    for (uint32_t c = 0u; c < num_claims; ++c) {
        const VericullClaim& cl = claims[c];
        bool found_active = !span_invalid[c] && (first_in_span[c] >= 0);
        int32_t first_offset = found_active ? first_in_span[c] : -1;
        int32_t shadow_offset = !span_invalid[c] ? first_comment_span[c] : -1;

        out_matched_offsets[c] = first_offset;
        if (out_comment_shadow_offsets) {
            out_comment_shadow_offsets[c] = shadow_offset;
        }

        bool claim_satisfied = false;
        if (!span_invalid[c] && !ambiguous) {
            bool want_absent = (cl.must_be_absent != 0);
            claim_satisfied = (found_active != want_absent);
        }

        digest ^= static_cast<uint64_t>(c);
        digest *= fnv_prime;
        digest ^= static_cast<uint64_t>(static_cast<uint32_t>(first_offset));
        digest *= fnv_prime;
        digest ^= static_cast<uint64_t>(static_cast<uint32_t>(shadow_offset));
        digest *= fnv_prime;
        digest ^= claim_satisfied ? 0xA5ULL : 0x5AULL;
        digest *= fnv_prime;

        if (claim_satisfied) {
            ++passed_count;
        } else if (*out_failed_index == -1) {
            *out_failed_index = static_cast<int32_t>(c);
        }
    }

    *out_sweep_digest = digest;
    *out_ambiguous = ambiguous;
    return passed_count;
}

// VCPC recall core. Validates the catalog (C3) before scoring.
static int32_t recall_impl(
    const uint8_t* query_bytes,
    uint32_t query_len,
    uint32_t query_cwe_id,
    const VericullPatternItem* patterns,
    uint32_t num_patterns,
    float* out_best_score,
    int32_t* out_best_index,
    int32_t* out_best_overlap
) {
    static const float SCOPE_PRIOR[4] = {0.00f, 0.08f, 0.16f, 0.24f};

    if (!out_best_score || !out_best_index || !out_best_overlap) {
        return VERICULL_E_NULL;
    }
    *out_best_score = 0.0f;
    *out_best_index = -1;
    *out_best_overlap = 0;

    if (query_len > VERICULL_MAX_HAYSTACK_LEN || num_patterns > VERICULL_MAX_PATTERNS) {
        return VERICULL_E_LENGTH;
    }
    if ((!query_bytes && query_len > 0u) || (!patterns && num_patterns > 0u)) {
        return VERICULL_E_NULL;
    }
    for (uint32_t i = 0u; i < num_patterns; ++i) {
        if (patterns[i].scope > VERICULL_MAX_PATTERN_SCOPE ||
            patterns[i].token_count > VERICULL_MAX_PATTERN_TOKEN_COUNT) {
            return VERICULL_E_INVALID;
        }
    }

    if (query_len == 0u || num_patterns == 0u) {
        return VERICULL_OK;
    }

    std::vector<uint64_t> q_tokens = tokenize_ascii_identifiers(query_bytes, query_len);
    if (q_tokens.empty()) {
        return VERICULL_OK;
    }

    float best_score = -1.0f;
    int32_t best_idx = -1;
    int32_t best_ov  = 0;
    const float m_plus_one = static_cast<float>(num_patterns + 1u);

    for (uint32_t i = 0u; i < num_patterns; ++i) {
        const VericullPatternItem& item = patterns[i];
        uint32_t n_tok = (item.num_tokens <= 32u) ? item.num_tokens : 32u;
        int32_t overlap = 0;
        float idf_sum = 0.0f;

        for (uint64_t qh : q_tokens) {
            bool matched_here = false;
            for (uint32_t k = 0u; k < n_tok; ++k) {
                if (item.tokens[k] == qh) {
                    matched_here = true;
                    break;
                }
            }
            if (matched_here) {
                ++overlap;
                uint32_t df = 0u;
                for (uint32_t j = 0u; j < num_patterns; ++j) {
                    const VericullPatternItem& other = patterns[j];
                    uint32_t on_tok = (other.num_tokens <= 32u) ? other.num_tokens : 32u;
                    for (uint32_t k = 0u; k < on_tok; ++k) {
                        if (other.tokens[k] == qh) {
                            ++df;
                            break;
                        }
                    }
                }
                float idf = 1.0f + std::log(m_plus_one / static_cast<float>(df + 1u));
                idf_sum += idf;
            }
        }

        if (overlap == 0) {
            continue;
        }

        // C3 rounding point: add 2 in integer arithmetic (token_count <= 16777213), then one
        // exact conversion to binary32, then a binary32 square root.
        float norm = std::sqrt(static_cast<float>(item.token_count + 2u));
        float lexical = idf_sum / norm;
        float prior = SCOPE_PRIOR[item.scope]; // validated 0..3 above
        float cwe_boost = (query_cwe_id != 0u && item.cwe_id == query_cwe_id) ? 0.15f : 0.0f;
        float score = lexical + prior + cwe_boost;

        if (score > best_score) {
            best_score = score;
            best_idx   = static_cast<int32_t>(i);
            best_ov    = overlap;
        }
    }

    if (best_idx >= 0) {
        *out_best_score   = best_score;
        *out_best_index   = best_idx;
        *out_best_overlap = best_ov;
    }
    return VERICULL_OK;
}

// Exact 95% Wilson score interval in binary32 (z = 1.959964f); identical arithmetic to ABI 401.
static void wilson_ci95_f32(uint32_t passes, uint32_t attempts, float* out_lo, float* out_hi) {
    float ci_low  = 0.0f;
    float ci_high = 1.0f;
    if (attempts > 0u) {
        const float z  = 1.959964f;
        const float z2 = z * z;
        const uint32_t k_clamped = (passes > attempts) ? attempts : passes;
        const float n = static_cast<float>(attempts);
        const float p = static_cast<float>(k_clamped) / n;
        const float denom  = 1.0f + (z2 / n);
        const float center = (p + (z2 / (2.0f * n))) / denom;
        const float rad    = (p * (1.0f - p) / n) + (z2 / (4.0f * n * n));
        const float margin = (z * std::sqrt(rad)) / denom;
        float raw_lo = center - margin;
        float raw_hi = center + margin;
        ci_low  = (k_clamped == 0u) ? 0.0f : (raw_lo < 0.0f ? 0.0f : raw_lo);
        ci_high = (k_clamped == attempts) ? 1.0f : (raw_hi > 1.0f ? 1.0f : raw_hi);
    }
    *out_lo = ci_low;
    *out_hi = ci_high;
}

static bool stage_quorum(uint32_t stage_passes, uint32_t attempts) {
    float lo = 0.0f;
    float hi = 1.0f;
    wilson_ci95_f32(stage_passes, attempts, &lo, &hi);
    return (attempts >= 4u) && (lo >= 0.50f);
}

struct StageInputs {
    uint32_t repro_passes;
    uint32_t repro_attempts;
    uint32_t s3_passes;
    uint32_t s4_passes;
    bool     has_s3;
    bool     has_s4;
    int32_t  has_static_invariant;
    int32_t  stage_mask;
    bool     legacy_aggregate; // ABI 401 / authenticated legacy replay only
};

struct AdjExtra {
    bool ambiguous;
    bool s3_quorum_met;
    bool s4_quorum_met;
};

// Unified gate. `fail_on_ambiguous` selects the ABI 401 contract (return VERICULL_E_AMBIGUOUS);
// otherwise an ambiguous buffer simply fails every claim (ABI 402, as in Python/JS).
static int32_t adjudicate_impl(
    const uint8_t* haystack,
    uint32_t haystack_len,
    uint32_t trusted_mode,
    const VericullClaim* claims,
    uint32_t num_claims,
    const VericullGBDTTree* trees,
    uint32_t num_trees,
    float base_score_logit,
    const float* features,
    uint32_t num_features,
    const uint8_t* query_bytes,
    uint32_t query_len,
    uint32_t query_cwe_id,
    const VericullPatternItem* patterns,
    uint32_t num_patterns,
    const StageInputs& ev,
    bool fail_on_ambiguous,
    VericullReport* out_report,
    AdjExtra* extra
) {
    std::memset(out_report, 0, sizeof(VericullReport));
    out_report->magic = VERICULL_VERDICT_MAGIC;
    out_report->failed_claim_index = -1;
    out_report->best_pattern_index = -1;
    for (int i = 0; i < VERICULL_MAX_CLAIMS; ++i) {
        out_report->matched_offsets[i] = -1;
        out_report->comment_shadow_offsets[i] = -1;
    }
    extra->ambiguous = false;
    extra->s3_quorum_met = false;
    extra->s4_quorum_met = false;

    uint64_t sweep_digest = 0ULL;
    int32_t failed_idx = -1;
    bool ambiguous = false;
    int32_t passed = sweep_impl(
        haystack,
        haystack_len,
        trusted_mode,
        claims,
        num_claims,
        out_report->matched_offsets,
        out_report->comment_shadow_offsets,
        &failed_idx,
        &sweep_digest,
        &ambiguous
    );
    if (passed < 0) {
        return passed;
    }
    if (ambiguous && fail_on_ambiguous) {
        return VERICULL_E_AMBIGUOUS;
    }
    extra->ambiguous = ambiguous;
    const uint32_t repro_passes = ev.repro_passes;
    const uint32_t repro_attempts = ev.repro_attempts;
    const int32_t stage_mask = ev.stage_mask;
    if (repro_passes > repro_attempts) {
        return VERICULL_E_INVALID; // VC-R02: more passes than attempts is not evidence; never clamp it to a full score
    }

    out_report->claims_total       = static_cast<int32_t>(num_claims);
    out_report->claims_passed      = passed;
    out_report->failed_claim_index = failed_idx;
    out_report->sweep_digest       = sweep_digest;

    float tp_prob = 0.0f;
    int32_t router_act = 0;
    int32_t r_rc = vericull_gbdt_eval(
        trees,
        num_trees,
        base_score_logit,
        features,
        num_features,
        &tp_prob,
        &router_act
    );
    if (r_rc < 0) {
        return r_rc;
    }
    out_report->router_action  = router_act;
    out_report->tp_probability = tp_prob;

    float pat_score = 0.0f;
    int32_t pat_idx = -1;
    int32_t pat_ov  = 0;
    int32_t p_rc = recall_impl(
        query_bytes,
        query_len,
        query_cwe_id,
        patterns,
        num_patterns,
        &pat_score,
        &pat_idx,
        &pat_ov
    );
    if (p_rc < 0) {
        return p_rc;
    }
    out_report->top_pattern_score    = pat_score;
    out_report->best_pattern_index   = pat_idx;
    out_report->best_pattern_overlap = pat_ov;

    float ci_low  = 0.0f;
    float ci_high = 1.0f;
    wilson_ci95_f32(repro_passes, repro_attempts, &ci_low, &ci_high);
    out_report->wilson_ci95_lower = ci_low;
    out_report->wilson_ci95_upper = ci_high;

    // VC-R04 Statistical Reproducibility Gate: requires >=4 independent runs AND Wilson 95% lower >= 0.50
    const bool quorum_met = (repro_attempts >= 4u) && (ci_low >= 0.50f);

    // C1 stage evidence: a present stage count is always used. An absent count falls back to
    // the aggregate quorum only in legacy replay; in issuance it demotes the stage exactly like
    // a failed quorum.
    const bool s4_quorum_met = ev.has_s4 ? stage_quorum(ev.s4_passes, repro_attempts)
                                         : (ev.legacy_aggregate ? quorum_met : false);
    const bool s3_quorum_met = ev.has_s3 ? stage_quorum(ev.s3_passes, repro_attempts)
                                         : (ev.legacy_aggregate ? quorum_met : false);
    extra->s3_quorum_met = s3_quorum_met;
    extra->s4_quorum_met = s4_quorum_met;

    // R3-1: dynamic promotion (S3_CONTROL / S4_IMPACT) needs at least one satisfied, nonempty
    // positive source anchor: a must_be_absent == 0 claim with needle_len > 0 matched in active
    // bytes. Absence-only claims (or an empty source) prove no observed byte and stay at most S2.
    // R4-4: the anchor rule is versioned with the stage semantics. Issuance (ABI 402) always
    // requires it; the legacy aggregate replay (ABI 401) keeps the rule an authenticated
    // historical record was issued under. Nothing is issued through the legacy entry.
    bool positive_anchor = ev.legacy_aggregate;
    for (uint32_t c = 0u; c < num_claims && !positive_anchor; ++c) {
        if (claims[c].must_be_absent == 0 && claims[c].needle_len > 0u &&
            out_report->matched_offsets[c] >= 0) {
            positive_anchor = true;
            break;
        }
    }

    int32_t highest_stage = -1;
    if ((stage_mask & (1 << 4)) && s4_quorum_met && positive_anchor) {
        highest_stage = 4; // S4_IMPACT
    } else if ((stage_mask & (1 << 3)) && s3_quorum_met && positive_anchor) {
        highest_stage = 3; // S3_CONTROL
    } else if ((stage_mask & (1 << 2)) || (((stage_mask & (1 << 3)) || (stage_mask & (1 << 4))) && repro_passes > 0u)) {
        highest_stage = 2; // S2_CORRUPT (caps flaky S3/S4 attempts when Wilson lower < 0.50)
    } else if (stage_mask & (1 << 1)) {
        highest_stage = 1; // S1_FAULT
    } else if (stage_mask & (1 << 0)) {
        highest_stage = 0; // S0_ANCHORED
    }

    // Effective quorum bound into the seal (vericull/core.py eff_quorum_met). Legacy replay
    // uses a stage quorum only when its count is present; issuance always uses the quorum of the
    // highest claimed stage (false when its count is absent).
    bool eff_quorum_met = quorum_met;
    if (ev.legacy_aggregate) {
        if ((stage_mask & (1 << 4)) && ev.has_s4) {
            eff_quorum_met = s4_quorum_met;
        } else if ((stage_mask & (1 << 3)) && ev.has_s3) {
            eff_quorum_met = s3_quorum_met;
        }
    } else if (stage_mask & (1 << 4)) {
        eff_quorum_met = s4_quorum_met;
    } else if (stage_mask & (1 << 3)) {
        eff_quorum_met = s3_quorum_met;
    }
    out_report->repro_quorum_met = eff_quorum_met ? 1 : 0;
    out_report->highest_stage = highest_stage;

    int32_t verdict = VERICULL_VERDICT_QUARANTINED_HOLD;
    if (num_claims == 0u) {
        verdict = VERICULL_VERDICT_CULLED_CLAIM;
        out_report->highest_stage = -1;
        highest_stage = -1;
    } else if (ambiguous && !ev.legacy_aggregate) {
        // V1-11: a buffer the lexer could not classify is unsupported input, not a refuted
        // claim. Issuance holds it for review (QUARANTINED, no stage) and never culls it.
        // Identical in vericull/core.py and public/scripts/verifier-core.js.
        verdict = VERICULL_VERDICT_QUARANTINED_HOLD;
        out_report->highest_stage = -1;
        highest_stage = -1;
    } else if (failed_idx != -1 || passed < static_cast<int32_t>(num_claims)) {
        verdict = VERICULL_VERDICT_CULLED_CLAIM;
        out_report->highest_stage = -1;
        highest_stage = -1;
    } else if (highest_stage == 4) {
        verdict = VERICULL_VERDICT_DETERMINISTIC_IMPACT;
    } else if (repro_passes > 0u && highest_stage >= 1) {
        verdict = VERICULL_VERDICT_FLAKY_FAULT;
    } else if (ev.has_static_invariant != 0 && static_invariant_polarity_ok(claims, num_claims, haystack_len)) {
        verdict = VERICULL_VERDICT_STATIC_INVARIANT;
    } else {
        verdict = VERICULL_VERDICT_QUARANTINED_HOLD;
    }
    out_report->verdict_state = verdict;

    uint32_t prob_bits = 0u;
    std::memcpy(&prob_bits, &tp_prob, sizeof(uint32_t));
    uint64_t seal = vc_mix64(sweep_digest ^ 0x5645524943554C34ULL);
    seal = vc_mix64(seal ^ (static_cast<uint64_t>(static_cast<uint32_t>(verdict)) |
                            (static_cast<uint64_t>(static_cast<uint32_t>(router_act)) << 32)));
    seal = vc_mix64(seal ^ (static_cast<uint64_t>(static_cast<uint32_t>(highest_stage)) |
                            (static_cast<uint64_t>(eff_quorum_met ? 1u : 0u) << 32)));
    seal = vc_mix64(seal ^ (static_cast<uint64_t>(repro_passes) |
                            (static_cast<uint64_t>(repro_attempts) << 32)));
    seal = vc_mix64(seal ^ (static_cast<uint64_t>(prob_bits) |
                            (static_cast<uint64_t>(static_cast<uint32_t>(pat_idx)) << 32)));
    out_report->provenance_seal_hash = seal;

    return verdict;
}

} // namespace

extern "C" {

uint32_t vericull_abi_version(void) {
    return VERICULL_ABI_VERSION_402;
}

int32_t vericull_lex_inspect_ex(
    const uint8_t* haystack,
    uint32_t haystack_len,
    uint32_t lang_hint,
    VericullLexStats* out_stats
) {
    return vc_guard([&]() -> int32_t {
        if ((!haystack && haystack_len > 0u) || !out_stats) {
            return VERICULL_E_NULL;
        }
        if (haystack_len > VERICULL_MAX_HAYSTACK_LEN) {
            return VERICULL_E_LENGTH;
        }
        static const uint8_t empty_byte = 0u;
        // Trusted caller selection: VERICULL_LANG_TEXT is allowed here.
        const uint32_t lang = (lang_hint <= VERICULL_LANG_TEXT) ? lang_hint : VERICULL_LANG_AUTO;
        classify_lexical_bytes(haystack ? haystack : &empty_byte, haystack_len, lang, out_stats);
        return VERICULL_OK;
    });
}

int32_t vericull_lex_inspect(
    const uint8_t* haystack,
    uint32_t haystack_len,
    VericullLexStats* out_stats
) {
    return vericull_lex_inspect_ex(haystack, haystack_len, VERICULL_LANG_AUTO, out_stats);
}

// 1. Lexical-Masked Single-Pass Aho-Corasick Multi-Pattern Byte-Span Sweep (VCND 0x56434E44)
int32_t vericull_aho_corasick_sweep(
    const uint8_t* haystack,
    uint32_t haystack_len,
    const VericullClaim* claims,
    uint32_t num_claims,
    int32_t* out_matched_offsets,
    int32_t* out_comment_shadow_offsets,
    int32_t* out_failed_index,
    uint64_t* out_sweep_digest
) {
    return vc_guard([&]() -> int32_t {
        bool ambiguous = false;
        int32_t rc = sweep_impl(haystack, haystack_len, VERICULL_LANG_AUTO, claims, num_claims,
                                out_matched_offsets, out_comment_shadow_offsets, out_failed_index,
                                out_sweep_digest, &ambiguous);
        if (rc >= 0 && ambiguous) return VERICULL_E_AMBIGUOUS;
        return rc;
    });
}

int32_t vericull_aho_corasick_sweep_ex(
    const uint8_t* haystack,
    uint32_t haystack_len,
    uint32_t lang_mode,
    const VericullClaim* claims,
    uint32_t num_claims,
    int32_t* out_matched_offsets,
    int32_t* out_comment_shadow_offsets,
    int32_t* out_failed_index,
    uint64_t* out_sweep_digest,
    uint32_t* out_flags
) {
    return vc_guard([&]() -> int32_t {
        if (!out_flags) {
            return VERICULL_E_NULL;
        }
        *out_flags = 0u;
        bool ambiguous = false;
        int32_t rc = sweep_impl(haystack, haystack_len, lang_mode, claims, num_claims,
                                out_matched_offsets, out_comment_shadow_offsets, out_failed_index,
                                out_sweep_digest, &ambiguous);
        if (rc >= 0 && ambiguous) *out_flags |= VERICULL_SWEEP_FLAG_LEXER_AMBIGUOUS;
        return rc;
    });
}

// 2. VCSF-36 64-Tree IEEE-754 float32 GBDT Classifier (Strict VC-R02 DAG & Finite Guard)
int32_t vericull_gbdt_eval(
    const VericullGBDTTree* trees,
    uint32_t num_trees,
    float base_score_logit,
    const float* features,
    uint32_t num_features,
    float* out_tp_probability,
    int32_t* out_router_action
) {
    if ((!trees && num_trees > 0u) || !features || !out_tp_probability || !out_router_action || num_features == 0u) {
        return -1;
    }

    if (!std::isfinite(base_score_logit)) {
        return -2;
    }
    for (uint32_t f = 0u; f < num_features; ++f) {
        if (!std::isfinite(features[f])) {
            return -2;
        }
    }

    float sum = base_score_logit;

    for (uint32_t t = 0u; t < num_trees; ++t) {
        const VericullGBDTTree& tree = trees[t];
        if (tree.num_nodes <= 0 || tree.num_nodes > VERICULL_MAX_NODES) {
            return -2;
        }
        // R3-15 model admission: every node of the tree is validated before the row is
        // evaluated, not only the nodes this input visits. Each node is a leaf (both children
        // -1) or an internal node with two in-range children and an in-range split feature;
        // every split condition and leaf weight is finite; and the nodes reachable from node 0
        // form a tree (no cycle, no node reached twice). Identical in vericull/core.py and
        // public/scripts/verifier-core.js.
        {
            bool seen[VERICULL_MAX_NODES] = {false};
            int32_t stack[2 * VERICULL_MAX_NODES + 2];
            int32_t sp = 0;
            for (int32_t n = 0; n < tree.num_nodes; ++n) {
                const int32_t nlc = tree.left_children[n];
                const int32_t nrc = tree.right_children[n];
                if (!std::isfinite(tree.split_conditions[n]) || !std::isfinite(tree.base_weights[n])) {
                    return -2;
                }
                if (nlc == -1 && nrc == -1) {
                    continue;
                }
                if (nlc < 0 || nlc >= tree.num_nodes || nrc < 0 || nrc >= tree.num_nodes) {
                    return -2;
                }
                const int32_t nsi = tree.split_indices[n];
                if (nsi < 0 || static_cast<uint32_t>(nsi) >= num_features) {
                    return -2;
                }
            }
            stack[sp++] = 0;
            int32_t visited = 0;
            while (sp > 0) {
                const int32_t n = stack[--sp];
                if (seen[n]) {
                    return -2; // cycle or shared node: not a tree
                }
                seen[n] = true;
                ++visited;
                if (tree.left_children[n] != -1) {
                    stack[sp++] = tree.left_children[n];
                    stack[sp++] = tree.right_children[n];
                }
            }
            // R3-15 (R5): every declared node must be reachable from the root. A valid root
            // with a disconnected (possibly cyclic) component is not a tree and is refused.
            if (visited != tree.num_nodes) {
                return -2;
            }
        }

        int32_t node_idx = 0;
        int32_t guard = 0;
        while (node_idx >= 0 && node_idx < tree.num_nodes && guard <= tree.num_nodes) {
            int32_t lc = tree.left_children[node_idx];
            int32_t rc = tree.right_children[node_idx];
            if (lc == -1 && rc == -1) {
                break;
            }
            if (lc < 0 || lc >= tree.num_nodes || rc < 0 || rc >= tree.num_nodes) {
                return -2;
            }
            ++guard;
            if (guard > tree.num_nodes) {
                return -2; // Cyclic graph rejected fail-closed
            }
            int32_t feat_idx = tree.split_indices[node_idx];
            if (feat_idx < 0 || static_cast<uint32_t>(feat_idx) >= num_features) {
                return -2;
            }
            float cond = tree.split_conditions[node_idx];
            if (!std::isfinite(cond)) {
                return -2;
            }
            node_idx = (features[feat_idx] < cond) ? lc : rc;
        }

        if (node_idx < 0 || node_idx >= tree.num_nodes) {
            return -2;
        }
        if (tree.left_children[node_idx] != -1 || tree.right_children[node_idx] != -1) {
            return -2; // Did not terminate on a valid leaf node
        }

        float leaf_w = tree.base_weights[node_idx];
        if (!std::isfinite(leaf_w)) {
            return -2;
        }
        sum += leaf_w;
        if (!std::isfinite(sum)) {
            return -2; // IEEE-754 float32 overflow/NaN rejected fail-closed
        }
    }

    float prob = 0.0f;
    if (sum <= -88.0f) {
        prob = 0.0f;
    } else if (sum >= 88.0f) {
        prob = 1.0f;
    } else {
        prob = 1.0f / (1.0f + std::exp(-sum));
    }
    if (!std::isfinite(prob)) {
        return -2;
    }
    *out_tp_probability = prob;

    if (prob >= 0.70f) {
        *out_router_action = VERICULL_ACTION_ESCALATE;
    } else if (prob >= 0.30f) {
        *out_router_action = VERICULL_ACTION_QUARANTINE;
    } else {
        *out_router_action = VERICULL_ACTION_CULL;
    }
    return *out_router_action;
}

// 3. VCPC Pattern Catalog BM25/IDF-Weighted Recall + CWE Structural Boost
int32_t vericull_pattern_recall_ex(
    const uint8_t* query_bytes,
    uint32_t query_len,
    uint32_t query_cwe_id,
    const VericullPatternItem* patterns,
    uint32_t num_patterns,
    float* out_best_score,
    int32_t* out_best_index,
    int32_t* out_best_overlap
) {
    return vc_guard([&]() -> int32_t {
        return recall_impl(query_bytes, query_len, query_cwe_id, patterns, num_patterns,
                           out_best_score, out_best_index, out_best_overlap);
    });
}

void vericull_pattern_recall(
    const uint8_t* query_bytes,
    uint32_t query_len,
    uint32_t query_cwe_id,
    const VericullPatternItem* patterns,
    uint32_t num_patterns,
    float* out_best_score,
    int32_t* out_best_index,
    int32_t* out_best_overlap
) {
    if (!out_best_score || !out_best_index || !out_best_overlap) {
        return;
    }
    int32_t rc = vericull_pattern_recall_ex(query_bytes, query_len, query_cwe_id, patterns, num_patterns,
                                            out_best_score, out_best_index, out_best_overlap);
    if (rc < 0) {
        // No status return in the ABI 401 signature: report the failure through the index.
        *out_best_score = 0.0f;
        *out_best_index = rc;
        *out_best_overlap = 0;
    }
}

// 4. Unified Mechanized Gate, Wilson 95% Lower-Bound Quorum & VCVD SplitMix64 Seal
// ABI 401: legacy replay only (aggregate S3/S4 semantics, no per-stage counts).
int32_t vericull_adjudicate(
    const uint8_t* haystack,
    uint32_t haystack_len,
    const VericullClaim* claims,
    uint32_t num_claims,
    const VericullGBDTTree* trees,
    uint32_t num_trees,
    float base_score_logit,
    const float* features,
    uint32_t num_features,
    const uint8_t* query_bytes,
    uint32_t query_len,
    uint32_t query_cwe_id,
    const VericullPatternItem* patterns,
    uint32_t num_patterns,
    uint32_t repro_passes,
    uint32_t repro_attempts,
    int32_t  has_static_invariant,
    int32_t  stage_mask,
    VericullReport* out_report
) {
    if (!out_report) {
        return VERICULL_E_NULL;
    }
    return vc_guard([&]() -> int32_t {
        StageInputs ev;
        ev.repro_passes = repro_passes;
        ev.repro_attempts = repro_attempts;
        ev.s3_passes = 0u;
        ev.s4_passes = 0u;
        ev.has_s3 = false;
        ev.has_s4 = false;
        ev.has_static_invariant = has_static_invariant;
        ev.stage_mask = stage_mask;
        ev.legacy_aggregate = true;
        AdjExtra extra;
        return adjudicate_impl(haystack, haystack_len, VERICULL_LANG_AUTO, claims, num_claims,
                               trees, num_trees, base_score_logit, features, num_features,
                               query_bytes, query_len, query_cwe_id, patterns, num_patterns,
                               ev, true, out_report, &extra);
    });
}

// ABI 402: issuance semantics ("vericull.stage-evidence.v2") with per-stage evidence.
int32_t vericull_adjudicate_402(
    const uint8_t* haystack,
    uint32_t haystack_len,
    uint32_t lang_mode,
    const VericullClaim* claims,
    uint32_t num_claims,
    const VericullGBDTTree* trees,
    uint32_t num_trees,
    float base_score_logit,
    const float* features,
    uint32_t num_features,
    const uint8_t* query_bytes,
    uint32_t query_len,
    uint32_t query_cwe_id,
    const VericullPatternItem* patterns,
    uint32_t num_patterns,
    const VericullStageEvidence* evidence,
    VericullReport402* out_report
) {
    if (!out_report) {
        return VERICULL_E_NULL;
    }
    std::memset(out_report, 0, sizeof(VericullReport402));
    out_report->base.magic = VERICULL_VERDICT_MAGIC;
    out_report->base.failed_claim_index = -1;
    out_report->base.best_pattern_index = -1;
    if (!evidence) {
        return VERICULL_E_NULL;
    }
    const VericullStageEvidence& in = *evidence;
    out_report->flags = in.flags;
    if ((in.flags & ~VERICULL_ADJ_FLAG_LEGACY_AGGREGATE_S4) != 0u ||
        in.repro_attempts > VERICULL_MAX_TRIAL_COUNT || in.repro_passes > in.repro_attempts ||
        (in.has_s3_passes != 0 && in.has_s3_passes != 1) ||
        (in.has_s4_passes != 0 && in.has_s4_passes != 1) ||
        (in.has_s3_passes == 0 && in.s3_passes != 0u) ||
        (in.has_s4_passes == 0 && in.s4_passes != 0u) ||
        (in.has_s3_passes == 1 && in.s3_passes > in.repro_passes) ||
        (in.has_s4_passes == 1 && in.s4_passes > in.repro_passes) ||
        (in.has_s3_passes == 1 && in.has_s4_passes == 1 && in.s4_passes > in.s3_passes) ||
        (in.has_static_invariant != 0 && in.has_static_invariant != 1) ||
        in.stage_mask < 0 || in.stage_mask > 0xFFFF) {
        return VERICULL_E_INVALID;
    }
    return vc_guard([&]() -> int32_t {
        StageInputs ev;
        ev.repro_passes = in.repro_passes;
        ev.repro_attempts = in.repro_attempts;
        ev.s3_passes = in.s3_passes;
        ev.s4_passes = in.s4_passes;
        ev.has_s3 = (in.has_s3_passes == 1);
        ev.has_s4 = (in.has_s4_passes == 1);
        ev.has_static_invariant = in.has_static_invariant;
        ev.stage_mask = in.stage_mask & 0x1F;
        ev.legacy_aggregate = (in.flags & VERICULL_ADJ_FLAG_LEGACY_AGGREGATE_S4) != 0u;
        AdjExtra extra;
        int32_t rc = adjudicate_impl(haystack, haystack_len, lang_mode, claims, num_claims,
                                     trees, num_trees, base_score_logit, features, num_features,
                                     query_bytes, query_len, query_cwe_id, patterns, num_patterns,
                                     ev, false, &out_report->base, &extra);
        out_report->lexer_ambiguous = extra.ambiguous ? 1 : 0;
        out_report->s3_quorum_met = extra.s3_quorum_met ? 1 : 0;
        out_report->s4_quorum_met = extra.s4_quorum_met ? 1 : 0;
        return rc;
    });
}

int32_t vericull_selftest_bounds(void) {
    int32_t check = 0;
    // N3: remaining-length lookahead at the unsigned upper boundary. The ABI 401 form
    // `q_pos + 1u >= hlen` wraps to 0 for q_pos == UINT32_MAX and would read past the buffer.
    ++check; if (has_bytes(0xFFFFFFFFu, 0xFFFFFFFFu, 2u)) return check;
    ++check; if (!has_bytes(0xFFFFFFFFu, 0xFFFFFFFFu, 0u)) return check;
    ++check; if (!has_bytes(0xFFFFFFFFu, 0xFFFFFFFEu, 1u)) return check;
    ++check; if (has_bytes(0xFFFFFFFFu, 0xFFFFFFFEu, 2u)) return check;
    ++check; if (!has_bytes(0xFFFFFFFFu, 0u, 0xFFFFFFFFu)) return check;
    ++check; if (has_bytes(5u, 6u, 0u)) return check;
    ++check; if (!has_bytes(5u, 5u, 0u)) return check;
    ++check; if (has_bytes(5u, 4u, 2u)) return check;
    // N5: a claim hint never selects the record grammar.
    ++check; if (effective_lang(VERICULL_LANG_AUTO, VERICULL_LANG_TEXT) != VERICULL_LANG_AUTO) return check;
    ++check; if (effective_lang(VERICULL_LANG_TEXT, VERICULL_LANG_C) != VERICULL_LANG_TEXT) return check;
    ++check; if (effective_lang(VERICULL_LANG_AUTO, VERICULL_LANG_VERILOG) != VERICULL_LANG_VERILOG) return check;
    ++check; if (effective_lang(99u, VERICULL_LANG_GO) != VERICULL_LANG_GO) return check;
    // N4: the export guard maps every exception class to a documented status.
    ++check; if (vc_guard([]() -> int32_t { throw std::bad_alloc(); }) != VERICULL_E_NOMEM) return check;
    ++check; if (vc_guard([]() -> int32_t { throw std::length_error("x"); }) != VERICULL_E_NOMEM) return check;
    ++check; if (vc_guard([]() -> int32_t { throw std::runtime_error("x"); }) != VERICULL_E_INTERNAL) return check;
    ++check; if (vc_guard([]() -> int32_t { throw 42; }) != VERICULL_E_INTERNAL) return check;
    ++check;
    if (vc_guard([]() -> int32_t {
            std::vector<uint8_t> v;
            v.reserve(v.max_size() + 1u); // throws std::length_error from the allocator path
            return VERICULL_OK;
        }) != VERICULL_E_NOMEM) {
        return check;
    }
    return 0;
}

} // extern "C"
