/*
 * harness_abi_and_bounds.c - CBMC 6.11.0 bounded model checking harness for Vericull ABI 401/402
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Compiles the unmodified include/vericull_core.h directly under C11 and proves ABI layout,
 * constant bounds, overflow-free lookahead (has_bytes), untrusted claim-hint isolation
 * (effective_lang), ECMAScript line terminator lookahead safety (js_line_terminator_len),
 * C phase-2 line-splice skipping (skip_line_splices), and static-invariant polarity bounds
 * over symbolic inputs.
 *
 * Targeted assertion-ID fault-injection macros (negative controls; CBMC --json-ui must exit 10,
 * fail ONLY the targeted assertion/bounds property IDs, and report 0 .unwind. failures):
 *   -DFAULT_INJECT_HAS_BYTES_WRAP       : replaces has_bytes with wrapping (pos + n <= len)
 *   -DFAULT_INJECT_CLAIM_HINT_TEXT      : allows claim_hint_lang to return VERICULL_LANG_TEXT
 *   -DFAULT_INJECT_POLARITY_DROP_WIDTH  : drops (e - s >= cl->needle_len) width check
 *   -DFAULT_INJECT_JS_LINETERM_OOB      : drops has_bytes(limit, k, 3u) guard before buf[k+1..2]
 */

#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vericull_core.h"

extern uint8_t nondet_uint8(void);
extern uint32_t nondet_uint32(void);
extern int32_t nondet_int32(void);

/* Exact C11 transcription of native/vericull_core.cpp:30-32 (verified by run_formal_verify.py). */
static bool vc_has_bytes(uint32_t len, uint32_t pos, uint32_t n) {
#ifdef FAULT_INJECT_HAS_BYTES_WRAP
    return (pos + n) <= len;
#else
    return pos <= len && (len - pos) >= n;
#endif
}

/* Exact C11 transcription of native/vericull_core.cpp:52-62 (verified by run_formal_verify.py). */
static uint32_t vc_claim_hint_lang(uint32_t hint) {
#ifdef FAULT_INJECT_CLAIM_HINT_TEXT
    return (hint <= VERICULL_LANG_TEXT) ? hint : VERICULL_LANG_AUTO;
#else
    return (hint <= VERICULL_LANG_VERILOG) ? hint : VERICULL_LANG_AUTO;
#endif
}

static uint32_t vc_effective_lang(uint32_t trusted_mode, uint32_t claim_hint) {
    const uint32_t mode = (trusted_mode <= VERICULL_LANG_TEXT) ? trusted_mode : VERICULL_LANG_AUTO;
    return (mode == VERICULL_LANG_AUTO) ? vc_claim_hint_lang(claim_hint) : mode;
}

/* Exact C11 transcription of native/vericull_core.cpp:66-74 (verified by run_formal_verify.py). */
static uint32_t vc_js_line_terminator_len(const uint8_t *buf, uint32_t limit, uint32_t k) {
    const uint8_t b = buf[k];
    if (b == '\n' || b == '\r') return 1u;
#ifdef FAULT_INJECT_JS_LINETERM_OOB
    if (b == 0xE2u && buf[k + 1u] == 0x80u &&
        (buf[k + 2u] == 0xA8u || buf[k + 2u] == 0xA9u)) {
        return 3u;
    }
#else
    if (b == 0xE2u && vc_has_bytes(limit, k, 3u) && buf[k + 1u] == 0x80u &&
        (buf[k + 2u] == 0xA8u || buf[k + 2u] == 0xA9u)) {
        return 3u;
    }
#endif
    return 0u;
}

/* Exact C11 transcription of native/vericull_core.cpp:102-113 (verified by run_formal_verify.py). */
static uint32_t vc_skip_line_splices(const uint8_t *buf, uint32_t hlen, uint32_t pos) {
    while (vc_has_bytes(hlen, pos, 2u) && buf[pos] == '\\') {
        if (buf[pos + 1u] == '\n') {
            pos += 2u;
        } else if (vc_has_bytes(hlen, pos, 3u) && buf[pos + 1u] == '\r' && buf[pos + 2u] == '\n') {
            pos += 3u;
        } else {
            break;
        }
    }
    return pos;
}

/* Exact C11 transcription of native/vericull_core.cpp:768-783 (verified by run_formal_verify.py). */
static bool vc_static_invariant_polarity_ok(const VericullClaim *claims, uint32_t num_claims, uint32_t hlen) {
    bool has_pos = false;
    bool has_neg = false;
    for (uint32_t c = 0u; c < num_claims; ++c) {
        const VericullClaim *cl = &claims[c];
        const uint32_t s = cl->span_start;
        const uint32_t e = (cl->span_end == 0u || cl->span_end > hlen) ? hlen : cl->span_end;
        if (s > e) {
            continue;
        }
        if (cl->must_be_absent == 0) {
            has_pos = true;
#ifdef FAULT_INJECT_POLARITY_DROP_WIDTH
        } else {
            has_neg = true;
        }
#else
        } else if (e - s >= cl->needle_len) {
            has_neg = true;
        }
#endif
    }
    return has_pos && has_neg;
}

static void check_abi_constants_and_layout(void) {
    assert(VERICULL_ABI_VERSION == 401u);
    assert(VERICULL_ABI_VERSION_402 == 402u);
    assert(VERICULL_NEEDLE_MAGIC == 0x56434E44u);
    assert(VERICULL_VERDICT_MAGIC == 0x56435644u);
    assert(VERICULL_MAX_CLAIMS == 32);
    assert(VERICULL_MAX_NODES == 32);
    assert(VERICULL_NUM_FEATURES == 36);
    assert(VERICULL_MAX_HAYSTACK_LEN <= (uint32_t)INT32_MAX);
    assert(VERICULL_MAX_HAYSTACK_LEN < UINT32_MAX - 512u);
    assert(VERICULL_MAX_PATTERN_SCOPE == 3u);
    assert((uint64_t)VERICULL_MAX_PATTERN_TOKEN_COUNT + 2ULL == 16777215ULL);
    assert(VERICULL_LANG_AUTO == 0u);
    assert(VERICULL_LANG_VERILOG == 6u);
    assert(VERICULL_LANG_TEXT == 7u);

    assert(sizeof(VericullLexStats) == 24u);
    assert(sizeof(VericullClaim) == 88u);
    assert(offsetof(VericullClaim, needle) == 0u);
    assert(offsetof(VericullClaim, needle_len) == 64u);
    assert(offsetof(VericullClaim, span_start) == 68u);
    assert(offsetof(VericullClaim, span_end) == 72u);
    assert(offsetof(VericullClaim, must_be_absent) == 76u);
    assert(offsetof(VericullClaim, lang_hint) == 80u);
    assert(offsetof(VericullClaim, magic) == 84u);
    assert(sizeof(VericullReport) == 328u);
    assert(offsetof(VericullReport, magic) == 0u);
    assert(offsetof(VericullReport, verdict_state) == 4u);
    assert(sizeof(VericullReport402) == 344u);
    assert(sizeof(VericullReport402) > sizeof(VericullReport));
    assert(offsetof(VericullReport402, base) == 0u);
    assert(offsetof(VericullReport402, lexer_ambiguous) == sizeof(VericullReport));
    assert(offsetof(VericullReport402, s3_quorum_met) == 332u);
    assert(offsetof(VericullReport402, s4_quorum_met) == 336u);
    assert(offsetof(VericullReport402, flags) == 340u);
}

static void check_has_bytes_all_uint32(void) {
    uint32_t len = nondet_uint32();
    uint32_t pos = nondet_uint32();
    uint32_t n = nondet_uint32();

    bool got = vc_has_bytes(len, pos, n);
    bool exact = ((uint64_t)pos <= (uint64_t)len) &&
                 (((uint64_t)pos + (uint64_t)n) <= (uint64_t)len);
    assert(got == exact);

    if (got) {
        assert(pos <= len);
        assert((uint64_t)pos + (uint64_t)n <= (uint64_t)len);
    }
}

static void check_effective_lang_isolation(void) {
    uint32_t trusted_mode = nondet_uint32();
    uint32_t claim_hint = nondet_uint32();

    uint32_t eff = vc_effective_lang(trusted_mode, claim_hint);
    assert(eff <= VERICULL_LANG_TEXT);
    assert((eff == VERICULL_LANG_TEXT) == (trusted_mode == VERICULL_LANG_TEXT));

    if (trusted_mode != VERICULL_LANG_TEXT) {
        assert(eff <= VERICULL_LANG_VERILOG);
    }
    if (trusted_mode <= VERICULL_LANG_TEXT && trusted_mode != VERICULL_LANG_AUTO) {
        assert(eff == trusted_mode);
    }
}

static void check_js_line_terminator_len(void) {
    uint8_t buf[8];
    for (uint32_t i = 0u; i < 8u; ++i) {
        buf[i] = nondet_uint8();
    }
    uint32_t limit = nondet_uint32();
    uint32_t k = nondet_uint32();
    __CPROVER_assume(limit >= 1u && limit <= 8u);
    __CPROVER_assume(k < limit);

    uint32_t tlen = vc_js_line_terminator_len(buf, limit, k);
    assert(tlen == 0u || tlen == 1u || tlen == 3u);
    assert((uint64_t)k + (uint64_t)tlen <= (uint64_t)limit);
    if (buf[k] == '\n' || buf[k] == '\r') {
        assert(tlen == 1u);
    } else if (k + 2u < limit && buf[k] == 0xE2u && buf[k + 1u] == 0x80u &&
               (buf[k + 2u] == 0xA8u || buf[k + 2u] == 0xA9u)) {
        assert(tlen == 3u);
    } else {
        assert(tlen == 0u);
    }
}

static void check_skip_line_splices(void) {
    uint8_t buf[8];
    for (uint32_t i = 0u; i < 8u; ++i) {
        buf[i] = nondet_uint8();
    }
    uint32_t hlen = nondet_uint32();
    uint32_t pos = nondet_uint32();
    __CPROVER_assume(hlen <= 8u);
    __CPROVER_assume(pos <= hlen);

    uint32_t end_pos = vc_skip_line_splices(buf, hlen, pos);
    assert(end_pos >= pos);
    assert(end_pos <= hlen);
    /* Postcondition: loop stops only when no further \\\n or \\\r\n splice starts at end_pos. */
    if (vc_has_bytes(hlen, end_pos, 2u) && buf[end_pos] == '\\') {
        assert(buf[end_pos + 1u] != '\n');
        if (vc_has_bytes(hlen, end_pos, 3u)) {
            assert(!(buf[end_pos + 1u] == '\r' && buf[end_pos + 2u] == '\n'));
        }
    }
}

static void check_static_invariant_polarity(void) {
    VericullClaim claims[2];
    uint32_t hlen = nondet_uint32();
    __CPROVER_assume(hlen <= VERICULL_MAX_HAYSTACK_LEN);

    for (uint32_t i = 0u; i < 2u; ++i) {
        claims[i].needle_len = nondet_uint32();
        __CPROVER_assume(claims[i].needle_len >= 1u && claims[i].needle_len <= 63u);
        claims[i].span_start = nondet_uint32();
        claims[i].span_end = nondet_uint32();
        claims[i].must_be_absent = nondet_int32();
        claims[i].lang_hint = nondet_uint32();
        claims[i].magic = VERICULL_NEEDLE_MAGIC;
    }

    bool ok = vc_static_invariant_polarity_ok(claims, 2u, hlen);

    if (claims[0].must_be_absent == 0 && claims[1].must_be_absent == 0) {
        assert(!ok);
    }
    if (claims[0].must_be_absent != 0 && claims[1].must_be_absent != 0) {
        assert(!ok);
    }
    if (hlen == 0u) {
        assert(!ok);
    }
    if (ok) {
        bool found_wide_neg = false;
        for (uint32_t i = 0u; i < 2u; ++i) {
            uint32_t s = claims[i].span_start;
            uint32_t e = (claims[i].span_end == 0u || claims[i].span_end > hlen) ? hlen : claims[i].span_end;
            if (claims[i].must_be_absent != 0 && s <= e && (uint64_t)(e - s) >= (uint64_t)claims[i].needle_len) {
                found_wide_neg = true;
            }
        }
        assert(found_wide_neg);
    }
}

int main(void) {
    check_abi_constants_and_layout();
    check_has_bytes_all_uint32();
    check_effective_lang_isolation();
    check_js_line_terminator_len();
    check_skip_line_splices();
    check_static_invariant_polarity();
    return 0;
}
