/*
 * vericull_v5_lexidx.inc - linear-time lookahead for the ABI 500 lexer (included at the end of
 * vericull_v5_lexutil.inc). Same decisions as the forward walks it replaces, byte for byte.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * AUTO grammar: does the block comment that would nest at an opener (slash, star) close again?
 * The question is defined by a forward walk over (position, depth) that starts behind the opener:
 *   depth >= 2: an opener adds a level, a closer (star, slash) removes one, other bytes are skipped;
 *   depth == 1: a `//` line, a "..." string and a `...` literal are skipped whole, an opener adds
 *               a level, a closer answers true; the end of the buffer answers false.
 * Walking it again from every opener inside a comment is quadratic in the buffer length. One
 * right-to-left pass gives, for every position p:
 *   up[p]     where a walk that is at p with depth d >= 2 first has depth d - 1;
 *   closes[p] 1 iff a walk that is at p with depth 1 answers true.
 * Entry hlen is the end of the buffer and entry hlen + 1 the root, "the walk never gets there":
 * up[root] == root and closes[root] == 0, so the root needs no special case. The answer for
 * (start, depth) is closes[up applied depth - 1 times to start].
 *
 * The lexer asks at an opener at i inside a block comment of depth e, that is for (i + 2, e + 1),
 * and needs `up` applied e times to i + 2. Following `up` e times at every opener is quadratic in
 * the nesting depth, so the lexer carries the chain along instead. Write A(c) for the list
 * up[c], up[up[c]], ... . Three facts follow from the definition of `up`:
 *   (a) c is neither an opener nor a closer:  A(c) = A(c + 1)
 *   (b) closer at c:                           A(c) = [c + 2] + A(c + 2)
 *   (c) opener at c:                           A(c + 2) = [up[c + 2]] + A(c)
 * `anc` is a stack that holds the first entries of A(c), nearest on top, for a cursor c that is
 * the lexer position, or the lexer position + 1 while `ahead` is set. The lexer keeps it current
 * with at most one push or pop per opener and closer it passes, and the stack never holds fewer
 * than e - 1 entries. So `up` applied e times to i + 2 is up[i + 2] for e == 1 and entry e - 1
 * from the top for e >= 2: by (c), A(i + 2) is up[i + 2] followed by A(i).
 * `ahead`: the lexer does not nest at an opener at i and goes on at i + 1, while the walk that
 * defines `up` steps from i to i + 2. The stack then describes i + 2, one byte ahead of the
 * lexer, until the lexer has read the star at i + 1 (vc5_nested_block_closed, or the lexer itself
 * when that star ends nothing).
 *
 * Memory: the two tables and the stack are allocated together at the first question and never
 * grow, so no allocation can fail later: 5 bytes per input byte for the tables and 4 bytes per
 * two input bytes for the stack. Every push is for a different opener and openers do not
 * overlap, so hlen / 2 entries hold every stack. A push beyond the capacity is refused, never
 * written, and reported like a failed allocation.
 * Identical in vericull/core_v5_lexaux.py and public/scripts/verifier-core-v5-lexaux.js.
 */
typedef struct Vc5NestedClose {
    bool built;       /* the three arrays below are allocated and the tables are filled */
    uint32_t* up;     /* hlen + 2 entries */
    uint8_t* closes;  /* hlen + 2 entries */
    uint32_t* anc;    /* anc_cap entries, anc_len of them in use; empty outside a block comment */
    uint32_t anc_len;
    uint32_t anc_cap; /* hlen / 2 + 1 */
    bool ahead;
} Vc5NestedClose;

static void vc5_nested_close_free(Vc5NestedClose* nc) {
    free(nc->up);
    free(nc->closes);
    free(nc->anc);
    *nc = (Vc5NestedClose){ false, NULL, NULL, NULL, 0u, 0u, false };
}

/* Allocates and fills the tables. False (nothing left allocated) when a checked allocation fails,
 * or when hlen is above the ABI cap that every entry point enforces before lexing: with
 * hlen <= 2^26 every index below (at most hlen + 1) fits uint32_t without wrap. */
static bool vc5_nested_close_build(const uint8_t* buf, uint32_t hlen, Vc5NestedClose* nc) {
    if (hlen > VERICULL_V5_MAX_HAYSTACK_LEN) return false;
    const uint32_t root = hlen + 1u;
    const size_t n = (size_t)hlen + 2u;
    const uint32_t cap = hlen / 2u + 1u;
    nc->up = (uint32_t*)vc5_calloc(n, sizeof(uint32_t));
    nc->closes = (uint8_t*)vc5_calloc(n, 1u);
    nc->anc = (uint32_t*)vc5_calloc((size_t)cap, sizeof(uint32_t));
    if (!nc->up || !nc->closes || !nc->anc) { vc5_nested_close_free(nc); return false; }
    nc->anc_cap = cap;
    for (size_t x = 0u; x < n; ++x) nc->up[x] = root;

    uint32_t str_end1 = hlen;  /* where the body of a "..." string that starts at p + 1 ends */
    uint32_t str_end2 = hlen;  /* the same for p + 2 */
    uint32_t newline1 = hlen;  /* first LF at or after p + 1 (hlen if none) */
    uint32_t newline2 = hlen;  /* the same for p + 2 */
    uint32_t backtick1 = hlen; /* first backtick at or after p + 1 (hlen if none) */
    for (uint32_t p = hlen; p-- > 0u;) {
        const uint8_t b = buf[p];
        const bool has2 = (hlen - p) >= 2u;
        const uint8_t c = has2 ? buf[p + 1u] : (uint8_t)0u;
        const bool opens = (b == '/' && has2 && c == '*');
        const bool ends = (b == '*' && has2 && c == '/');
        const uint32_t t = opens ? nc->up[p + 2u] : root; /* where the comment opened at p closes */
#if defined(VERICULL_CBMC_FAULT_INJECTION) && defined(FAULT_INJECT_V5_LOOKAHEAD_OPENER_UP)
        nc->up[p] = opens ? t : (ends ? (p + 2u) : nc->up[p + 1u]); /* injected fault: one level short */
#else
        nc->up[p] = opens ? nc->up[t] : (ends ? (p + 2u) : nc->up[p + 1u]);
#endif
        uint8_t w;
        if (b == '/' && has2 && c == '/') w = nc->closes[newline2];
        else if (b == '"') w = nc->closes[str_end1];
        else if (b == '`') w = nc->closes[backtick1 + 1u]; /* no backtick left: hlen + 1 is the root */
        else if (opens) w = nc->closes[t];
        else w = ends ? (uint8_t)1u : nc->closes[p + 1u];
        nc->closes[p] = w;
        const uint32_t str_end0 = (b == '\\' && has2) ? str_end2 : ((b == '"' || b == '\n') ? (p + 1u) : str_end1);
        str_end2 = str_end1;
        str_end1 = str_end0;
        newline2 = newline1;
        if (b == '\n') newline1 = p;
        if (b == '`') backtick1 = p;
    }
    nc->built = true;
    return true;
}

/* Pushes v. False, with nothing written, when the stack is full (see "Memory" above). */
static bool vc5_nested_push(Vc5NestedClose* nc, uint32_t v) {
    if (nc->anc_len >= nc->anc_cap) return false;
    nc->anc[nc->anc_len++] = v;
    return true;
}

/* The lexer is at an opener at i inside a block comment of depth `depth` >= 1: the answer of the
 * walk from (i + 2, depth + 1). Leaves the stack at i + 2; the lexer goes on there when the
 * answer is true and at i + 1 when it is false. The tables are built on the first question; when
 * they cannot be built, or the stack is full, *nomem is set and the answer is meaningless (the
 * lexer stops and returns VERICULL_V5_E_NOMEM). */
static bool vc5_nested_block_closes(const uint8_t* buf, uint32_t hlen, uint32_t i, uint32_t depth,
                                    Vc5NestedClose* nc, bool* nomem) {
    if (depth == 0u || !vc5_has_bytes(hlen, i, 2u)) return false;
    if (!nc->built && !vc5_nested_close_build(buf, hlen, nc)) { *nomem = true; return false; }
    const uint32_t root = hlen + 1u;
    const uint32_t m = nc->up[i + 2u];
    uint32_t v = m;
    if (depth >= 2u) {
        const uint32_t need = depth - 1u;
        if (nc->anc_len >= need) {
            v = nc->anc[nc->anc_len - need];
        } else { /* a caller that does not keep the stack: the same node, one `up` step at a time */
            for (uint32_t s = 0u; s < need && v != root; ++s) v = nc->up[v];
        }
    }
    const bool closes = nc->closes[v] != 0u;
    if (depth == 1u) nc->anc_len = 0u; /* at depth 1 nothing below the new entry is needed again */
    if (!vc5_nested_push(nc, m)) { *nomem = true; return false; }
    nc->ahead = !closes;
    return closes;
}

/* The lexer consumed a comment end: the star at i and the slash at j, with line splices in
 * between when j > i + 1. `depth` is the block depth after it. The lexer goes on at j + 1.
 * *nomem is set when the stack is full. */
static void vc5_nested_block_closed(const uint8_t* buf, uint32_t hlen, uint32_t i, uint32_t j, uint32_t depth,
                                    Vc5NestedClose* nc, bool* nomem) {
    if (depth == 0u) { /* the comment is over */
        nc->anc_len = 0u;
        nc->ahead = false;
        return;
    }
    if (j == i + 1u && !nc->ahead) { /* a closer at the cursor: (b) */
#if defined(VERICULL_CBMC_FAULT_INJECTION) && defined(FAULT_INJECT_V5_LOOKAHEAD_NO_POP)
        (void)0; /* injected fault: the entry of the consumed closer stays on the stack */
#else
        if (nc->anc_len > 0u) --nc->anc_len;
#endif
        return;
    }
    /* The stack describes j: the cursor was one ahead of a closer at i, or i .. j - 1 is a star
     * and line splices, which the walk steps over byte by byte (a). */
    nc->ahead = false; /* (a) */
    if (nc->built && vc5_has_bytes(hlen, j, 2u) && buf[j + 1u] == '*') {
        /* an opener at j that the lexer does not see: (c) */
        if (!vc5_nested_push(nc, nc->up[j + 2u])) { *nomem = true; return; }
        nc->ahead = true;
    }
}

/* One step of the closing-quote search at k (k < hlen, h[k] is neither LF nor CR). Returns 0 and
 * sets *next to go on, 1 when h[k] is the closing quote, 2 when the search ends without one. */
static inline int vc5_single_quote_step(const uint8_t* h, uint32_t hlen, uint32_t k, uint32_t lang, uint32_t* next) {
    if (h[k] == '\\') {
        if (!vc5_has_bytes(hlen, k, 2u)) return 2;
        if (h[k + 1u] == '\r' && vc5_has_bytes(hlen, k, 3u) && h[k + 2u] == '\n') {
            if (lang == VERICULL_V5_LANG_GO) return 2;
            *next = k + 3u;
            return 0;
        }
        if (h[k + 1u] == '\n' && lang == VERICULL_V5_LANG_GO) return 2;
        *next = k + 2u;
        return 0;
    }
    if (h[k] == '\'') return (lang == VERICULL_V5_LANG_AUTO && vc5_has_bytes(hlen, k, 2u) && vc5_is_alnum(h[k + 1u])) ? 2 : 1;
    *next = k + 1u;
    return 0;
}

/* The last closing-quote search that failed: it started behind the quote at `start` and stopped
 * at `stop` (a line end, the end of the buffer, a backslash it could not step over, or a quote
 * that closes nothing). A quote strictly between the two has no closing quote either: the failed
 * search did not stop at it, so it stepped over it as the byte behind a backslash and went on at
 * the next byte, which is where the search for that quote begins. Without this every unmatched
 * quote on a long line reads the rest of the line again. One per buffer and grammar;
 * start == stop until a search fails. No allocation. */
typedef struct Vc5QuoteSearchMemo {
    uint32_t start;
    uint32_t stop;
} Vc5QuoteSearchMemo;

/* Index of the quote that closes the character or string literal opening at h[i], or -1. */
static int32_t vc5_single_quote_end(const uint8_t* h, uint32_t hlen, uint32_t i, uint32_t lang,
                                    Vc5QuoteSearchMemo* failed) {
    int32_t decided = -1;
    if (vc5_single_quote_head(h, hlen, i, lang, &decided)) return decided;
#if defined(VERICULL_CBMC_FAULT_INJECTION) && defined(FAULT_INJECT_V5_QUOTE_MEMO_NO_START)
    if (i < failed->stop) return -1; /* injected fault: also a quote in front of the failed search */
#else
    if (i > failed->start && i < failed->stop) return -1;
#endif
    uint32_t k = i + 1u;
    while (k < hlen && h[k] != '\n' && h[k] != '\r') {
        uint32_t next = 0u;
        const int step = vc5_single_quote_step(h, hlen, k, lang, &next);
        if (step == 1) return (int32_t)k;
        if (step == 2) break;
        k = next;
    }
    failed->start = i;
    failed->stop = k;
    return -1;
}
