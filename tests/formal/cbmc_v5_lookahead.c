/*
 * cbmc_v5_lookahead.c - CBMC proof harness for the lookahead of the ABI 500 lexer
 * (native/vericull_v5_lexidx.inc and its call sites in native/vericull_v5_lex.inc), over the
 * UNMODIFIED production source.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * This file includes native/vericull_core_v5.c itself. Every function under analysis is the
 * production definition. What is written here is what they are compared with: the forward walk
 * of the header comment of vericull_v5_lexidx.inc (spec_nested_closes), the closing-quote search
 * that remembers nothing (spec_quote_end), and a driver that makes the calls of the
 * block-comment state of vc5_classify_lexical_bytes in the same order.
 *
 * One property and one buffer length per run; every buffer of that length over the bytes the
 * code under analysis tells apart:
 *
 *   cbmc --c11 -I include -I native tests/formal/cbmc_v5_lookahead.c -DLA_PROPERTY=<1..4> \
 *        -DLA_LEN=<n> --bounds-check --pointer-check --signed-overflow-check \
 *        --div-by-zero-check --memory-leak-check --unwinding-assertions --unwind <n + 4> \
 *        --object-bits 12
 *
 *   1  tables. closes[up applied depth - 1 times to start] is the answer of the forward walk for
 *      every start and depth; up points forward; the end of the buffer leads to the root and
 *      the root absorbs. When an allocation fails nothing is left allocated.
 *   2  stack. Driven the way the block-comment state of the lexer drives it, from a comment
 *      entered at any position: before every byte the stack is exactly the chain
 *      up[c], up[up[c]], ... of its cursor c (the lexer position, or the next byte while
 *      `ahead` is set); every answer of vc5_nested_block_closes is
 *      closes[up applied depth times to i + 2] read from the tables (which property 1 ties to
 *      the forward walk); the stack holds depth - 1 entries at every question; no push is
 *      refused.
 *   3  quote memo (also -DLA_LANG=<0..8>, not 3). Two searches in any order with one shared
 *      memo each return what the search that remembers nothing returns. A memo is always the
 *      trace of one failed search, so two calls reach every memo state. RUST is left out:
 *      vc5_single_quote_head decides its character literals before the memo is looked at.
 *   4  lexer. vc5_classify_lexical_bytes in the AUTO grammar, on buffers without a backtick
 *      (template literals are outside the lookahead), returns VERICULL_V5_OK or
 *      VERICULL_V5_E_NOMEM; on OK every byte is accounted for; on E_NOMEM both output pointers
 *      are NULL; nothing is left allocated either way. With --no-malloc-may-fail and
 *      -DLA_ALLOC_NEVER_FAILS it returns VERICULL_V5_OK only: no push is refused.
 *
 * CBMC 6 lets every allocation fail (--malloc-may-fail is the default), so properties 1 and 4
 * cover the allocation-failure paths as well, and --memory-leak-check covers "nothing left".
 *
 * Negative controls (each must end VERIFICATION FAILED, exit 10, with no unwinding failure).
 * The faults live in the production source behind VERICULL_CBMC_FAULT_INJECTION:
 *   -DLA_PROPERTY=1 -DLA_LEN=6u -DVERICULL_CBMC_FAULT_INJECTION -DFAULT_INJECT_V5_LOOKAHEAD_OPENER_UP
 *   -DLA_PROPERTY=2 -DLA_LEN=6u -DVERICULL_CBMC_FAULT_INJECTION -DFAULT_INJECT_V5_LOOKAHEAD_NO_POP
 *   -DLA_PROPERTY=3 -DLA_LEN=4u -DVERICULL_CBMC_FAULT_INJECTION -DFAULT_INJECT_V5_QUOTE_MEMO_NO_START
 * The first two need six bytes: the shortest buffer on which either fault changes anything is
 * an opener, its closer and one more closer. On shorter buffers they are (correctly) not seen.
 *
 * Scope: each run is exhaustive for its buffer length and bytes; no run speaks for longer
 * buffers. The lengths that were run are recorded where the results are reported.
 */

#include "../../native/vericull_core_v5.c"

uint8_t nondet_u8(void);
uint32_t nondet_u32(void);

#ifndef LA_PROPERTY
#define LA_PROPERTY 1
#endif
#ifndef LA_LEN
#define LA_LEN 4u
#endif

/* LA_LEN bytes, each one of `count` listed bytes. */
static void la_buffer(uint8_t* buf, const uint8_t* alphabet, uint8_t count) {
    for (uint32_t i = 0u; i < LA_LEN; ++i) {
        const uint8_t pick = nondet_u8();
        __CPROVER_assume(pick < count);
        buf[i] = alphabet[pick];
    }
}

/* Specification: the forward walk over (position, depth) that defines the question. */
static bool spec_nested_closes(const uint8_t* buf, uint32_t hlen, uint32_t start, uint32_t depth) {
    uint32_t d = depth, p = start;
    while (p < hlen) {
        if (d == 1u) {
            if (buf[p] == '/' && p + 1u < hlen && buf[p + 1u] == '/') { /* a line comment, to its LF */
                p += 2u;
                while (p < hlen && buf[p] != '\n') ++p;
                continue;
            }
            if (buf[p] == '"') { /* a string, to its quote or LF */
                ++p;
                while (p < hlen) {
                    if (buf[p] == '\\' && p + 1u < hlen) { p += 2u; continue; }
                    if (buf[p] == '"' || buf[p] == '\n') { ++p; break; }
                    ++p;
                }
                continue;
            }
            if (buf[p] == '`') { /* a backtick literal, to its backtick */
                ++p;
                while (p < hlen && buf[p] != '`') ++p;
                if (p < hlen) ++p;
                continue;
            }
        }
        if (buf[p] == '/' && p + 1u < hlen && buf[p + 1u] == '*') { ++d; p += 2u; continue; }
        if (buf[p] == '*' && p + 1u < hlen && buf[p + 1u] == '/') {
            --d;
            p += 2u;
            if (d == 0u) return true;
            continue;
        }
        ++p;
    }
    return false;
}

/* Specification: the closing-quote search with no memory of earlier searches. */
static int32_t spec_quote_end(const uint8_t* h, uint32_t hlen, uint32_t i, uint32_t lang) {
    int32_t decided = -1;
    if (vc5_single_quote_head(h, hlen, i, lang, &decided)) return decided;
    uint32_t k = i + 1u;
    while (k < hlen && h[k] != '\n' && h[k] != '\r') {
        uint32_t next = 0u;
        const int step = vc5_single_quote_step(h, hlen, k, lang, &next);
        if (step == 1) return (int32_t)k;
        if (step == 2) return -1;
        k = next;
    }
    return -1;
}

/* closes[up applied `steps` times to start], read from the tables */
static bool la_table_answer(const Vc5NestedClose* nc, uint32_t start, uint32_t steps) {
    uint32_t v = start;
    for (uint32_t k = 0u; k < steps; ++k) v = nc->up[v];
    return nc->closes[v] != 0u;
}

/* The invariant of the stack: entry k from the top is up applied k times to the cursor. */
static void la_assert_stack(const Vc5NestedClose* nc, uint32_t lexer_pos) {
    uint32_t v = lexer_pos + (nc->ahead ? 1u : 0u);
    for (uint32_t k = 1u; k <= nc->anc_len; ++k) {
        v = nc->up[v];
        __CPROVER_assert(nc->anc[nc->anc_len - k] == v, "L2 the stack is the chain of up from its cursor");
    }
}

static const uint8_t LA_COMMENT_BYTES[8] = { '/', '*', '"', '`', '\\', '\n', '\r', 'x' };
static const uint8_t LA_QUOTE_BYTES[7] = { '\'', '\\', '\n', '\r', 'a', '&', ' ' };
static const uint8_t LA_LEXER_BYTES[8] = { '/', '*', '"', '\'', '\\', '\n', '\r', 'x' };

/* ---- 1. the two tables against the forward walk ---- */
static void prove_tables(void) {
    uint8_t buf[LA_LEN + 1u];
    la_buffer(buf, LA_COMMENT_BYTES, 8u);
    const uint32_t n = LA_LEN, root = LA_LEN + 1u;
    Vc5NestedClose nc = { false, NULL, NULL, NULL, 0u, 0u, false };
    if (!vc5_nested_close_build(buf, n, &nc)) {
        __CPROVER_assert(!nc.built && nc.up == NULL && nc.closes == NULL && nc.anc == NULL, "L1 a failed build leaves nothing allocated");
        return;
    }
    __CPROVER_assert(nc.built && nc.anc_cap == n / 2u + 1u && nc.anc_len == 0u, "L1 the tables are built and the stack is empty");
    __CPROVER_assert(nc.up[n] == root && nc.up[root] == root, "L1 the end of the buffer leads to the root, which absorbs");
    __CPROVER_assert(nc.closes[n] == 0u && nc.closes[root] == 0u, "L1 neither the end nor the root closes");
    const uint32_t p = nondet_u32();
    __CPROVER_assume(p <= n);
    __CPROVER_assert(nc.up[p] > p && nc.up[p] <= root, "L1 up points forward and stays inside the table");
    const uint32_t start = nondet_u32(), depth = nondet_u32();
    __CPROVER_assume(start <= n && depth >= 1u && depth <= LA_LEN / 2u + 2u);
    __CPROVER_assert(la_table_answer(&nc, start, depth - 1u) == spec_nested_closes(buf, n, start, depth),
                     "L1 closes[up applied depth - 1 times] is the answer of the forward walk");
    vc5_nested_close_free(&nc);
    __CPROVER_assert(!nc.built && nc.up == NULL && nc.closes == NULL && nc.anc == NULL && nc.anc_cap == 0u, "L1 free leaves nothing");
}

/* ---- 2. the stack, kept the way the block-comment state of the lexer keeps it ---- */
static void prove_stack(void) {
    uint8_t buf[LA_LEN + 1u];
    la_buffer(buf, LA_COMMENT_BYTES, 8u);
    const uint32_t n = LA_LEN;
    Vc5NestedClose nc = { false, NULL, NULL, NULL, 0u, 0u, false };
    if (!vc5_nested_close_build(buf, n, &nc)) return; /* property 1 covers this path */
    bool nomem = false;
    uint32_t depth = 1u; /* a block comment was entered right in front of i */
    uint32_t i = nondet_u32();
    __CPROVER_assume(i <= n);
    while (i < n) {
        la_assert_stack(&nc, i);
        const uint8_t b = buf[i];
        if (b == '*') {
            const uint32_t j = vc5_skip_splices(buf, n, i + 1u);
            if (j < n && buf[j] == '/') {
                --depth;
                vc5_nested_block_closed(buf, n, i, j, depth, &nc, &nomem);
                if (depth == 0u) depth = 1u; /* the comment is over; another is entered here */
                i = j + 1u;
                continue;
            }
            nc.ahead = false;
        }
        if (b == '/' && vc5_has_bytes(n, i, 2u) && buf[i + 1u] == '*') {
            const bool by_tables = la_table_answer(&nc, i + 2u, depth);
            __CPROVER_assert(nc.anc_len + 1u >= depth, "L2 the stack holds depth - 1 entries at every question");
            const bool got = vc5_nested_block_closes(buf, n, i, depth, &nc, &nomem);
            __CPROVER_assert(got == by_tables, "L2 every answer is closes[up applied depth times to i + 2]");
            if (got) {
                ++depth;
                i += 2u;
                continue;
            }
        }
        ++i;
    }
    __CPROVER_assert(!nomem, "L2 no push is refused");
    __CPROVER_assert(nc.anc_len <= nc.anc_cap, "L2 the stack stays inside its capacity");
    __CPROVER_assert(!nc.ahead || i == n, "L2 the cursor is never beyond the buffer");
    vc5_nested_close_free(&nc);
}

/* ---- 3. the failed-search memo against the search that remembers nothing ---- */
static void prove_quote_memo(void) {
    uint8_t buf[LA_LEN + 1u];
    la_buffer(buf, LA_QUOTE_BYTES, 7u);
    const uint32_t n = LA_LEN;
#ifdef LA_LANG
    const uint32_t lang = LA_LANG;
#else
    const uint32_t lang = nondet_u32();
    __CPROVER_assume(lang <= VERICULL_V5_LANG_PYTHON_HASH && lang != VERICULL_V5_LANG_RUST);
#endif
    const uint32_t i1 = nondet_u32(), i2 = nondet_u32();
    __CPROVER_assume(i1 < n && i2 < n);
    Vc5QuoteSearchMemo memo = { 0u, 0u };
    const int32_t r1 = vc5_single_quote_end(buf, n, i1, lang, &memo);
    __CPROVER_assert(r1 == spec_quote_end(buf, n, i1, lang), "L3 the first search is the search without a memo");
    const int32_t r2 = vc5_single_quote_end(buf, n, i2, lang, &memo);
    __CPROVER_assert(r2 == spec_quote_end(buf, n, i2, lang), "L3 a search behind any earlier one is the search without a memo");
    __CPROVER_assert(memo.start <= memo.stop && memo.stop <= n, "L3 the memo is a span of the buffer");
}

/* ---- 4. the production lexer, AUTO grammar ---- */
static void prove_lexer(void) {
    uint8_t buf[LA_LEN + 1u];
    la_buffer(buf, LA_LEXER_BYTES, 8u);
    const uint32_t n = LA_LEN;
    VericullV5LexStats st = { 0u, 0u, 0u, 0u, 0u, 0u };
    uint32_t* inactive = NULL;
    uint32_t* literal = NULL;
    bool ambiguous = false;
    const int32_t rc = vc5_classify_lexical_bytes(buf, n, VERICULL_V5_LANG_AUTO, &st, &inactive, &literal, NULL, &ambiguous);
#ifdef LA_ALLOC_NEVER_FAILS
    __CPROVER_assert(rc == VERICULL_V5_OK, "L4 with every allocation granted the lexer succeeds: no push is refused");
#endif
    __CPROVER_assert(rc == VERICULL_V5_OK || rc == VERICULL_V5_E_NOMEM, "L4 the lexer returns OK or E_NOMEM");
    if (rc == VERICULL_V5_OK) {
        __CPROVER_assert(inactive != NULL && literal != NULL, "L4 both prefix arrays are returned");
        __CPROVER_assert(st.total_bytes == n && st.code_bytes + st.comment_bytes + st.literal_bytes == n, "L4 every byte is accounted for");
        __CPROVER_assert(inactive[n] == st.comment_bytes && literal[n] <= st.literal_bytes, "L4 the prefix sums end at the totals");
    } else {
        __CPROVER_assert(inactive == NULL && literal == NULL, "L4 on failure both output pointers are NULL");
    }
    free(inactive);
    free(literal);
}

int main(void) {
#if LA_PROPERTY == 1
    prove_tables();
#elif LA_PROPERTY == 2
    prove_stack();
#elif LA_PROPERTY == 3
    prove_quote_memo();
#else
    prove_lexer();
#endif
    return 0;
}
