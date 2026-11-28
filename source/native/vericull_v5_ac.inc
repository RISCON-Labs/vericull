/*
 * vericull_v5_ac.inc - lexically masked Aho-Corasick claim sweep for ABI 500.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Same rules as the ABI 402 sweep. The automaton lives in checked calloc arrays that are freed
 * on every path; there is no container and no exception.
 */

typedef struct Vc5AcNode {
    int32_t next[256];  /* goto function; -1 = absent until the BFS completes it */
    int32_t fail;
    int32_t dict_link;  /* nearest proper suffix state that ends a needle (0 = none) */
    int32_t claim_head; /* first claim ending here, chained through claim_next[] (-1 = none) */
} Vc5AcNode;

typedef struct Vc5Sweep {
    int32_t  first_in_span[VERICULL_V5_MAX_CLAIMS];
    int32_t  first_shadow[VERICULL_V5_MAX_CLAIMS];
    int32_t  claim_next[VERICULL_V5_MAX_CLAIMS];
    uint32_t eff_start[VERICULL_V5_MAX_CLAIMS];
    uint32_t eff_end[VERICULL_V5_MAX_CLAIMS];
    bool     span_invalid[VERICULL_V5_MAX_CLAIMS];
    bool     doubt_hit[VERICULL_V5_MAX_CLAIMS]; /* a match in the span touches bytes in doubt */
} Vc5Sweep;

/* Builds the trie and the failure / dictionary links. Returns the node array (caller frees) or
 * NULL on allocation failure. `sw` already holds the effective spans. */
static Vc5AcNode* vc5_ac_build(const VericullV5Claim* claims, uint32_t num_claims, Vc5Sweep* sw) {
    size_t cap = 1u; /* root + one node per needle byte: at most 1 + 32 * 63 = 2017 */
    for (uint32_t c = 0u; c < num_claims; ++c) {
        if (!sw->span_invalid[c]) cap += (size_t)claims[c].needle_len;
    }
    Vc5AcNode* nodes = (Vc5AcNode*)vc5_calloc(cap, sizeof(Vc5AcNode));
    int32_t* queue = (int32_t*)vc5_calloc(cap, sizeof(int32_t));
    if (!nodes || !queue) {
        free(nodes);
        free(queue);
        return NULL;
    }
    size_t count = 1u;
    memset(nodes[0].next, 0xFF, sizeof nodes[0].next); /* all -1 */
    nodes[0].claim_head = -1;

    for (uint32_t c = 0u; c < num_claims; ++c) {
        if (sw->span_invalid[c]) continue;
        int32_t cur = 0;
        for (uint32_t k = 0u; k < claims[c].needle_len; ++k) {
            const uint8_t ch = (uint8_t)claims[c].needle[k];
            int32_t nxt = nodes[cur].next[ch];
            if (nxt == -1) {
                nxt = (int32_t)count++; /* count <= cap by construction */
                memset(nodes[nxt].next, 0xFF, sizeof nodes[nxt].next);
                nodes[nxt].claim_head = -1;
                nodes[cur].next[ch] = nxt;
            }
            cur = nxt;
        }
        sw->claim_next[c] = nodes[cur].claim_head;
        nodes[cur].claim_head = (int32_t)c;
    }

    size_t head = 0u, tail = 0u;
    for (uint32_t b = 0u; b < 256u; ++b) {
        const int32_t nxt = nodes[0].next[b];
        if (nxt != -1) queue[tail++] = nxt; /* fail = dict_link = 0 from calloc */
        else nodes[0].next[b] = 0;
    }
    while (head < tail) {
        const int32_t u = queue[head++];
        for (uint32_t b = 0u; b < 256u; ++b) {
            const int32_t v = nodes[u].next[b];
            if (v != -1) {
                const int32_t dl = nodes[nodes[u].fail].next[b];
                nodes[v].fail = dl;
                nodes[v].dict_link = (nodes[dl].claim_head != -1) ? dl : nodes[dl].dict_link;
                queue[tail++] = v;
            } else {
                nodes[u].next[b] = nodes[nodes[u].fail].next[b];
            }
        }
    }
    free(queue);
    return nodes;
}

/* Sweep core. Writes *out_ambiguous; when the buffer is lexically ambiguous every claim is
 * unsatisfied regardless of polarity. */
static int32_t vc5_sweep_impl(const uint8_t* haystack, uint32_t haystack_len, uint32_t trusted_mode,
                              const VericullV5Claim* claims, uint32_t num_claims,
                              int32_t* out_matched_offsets, int32_t* out_comment_shadow_offsets,
                              int32_t* out_failed_index, uint64_t* out_sweep_digest, bool* out_ambiguous) {
    *out_ambiguous = false;
    if ((!haystack && haystack_len > 0u) || !out_failed_index || !out_sweep_digest) return VERICULL_V5_E_NULL;
    if (haystack_len > VERICULL_V5_MAX_HAYSTACK_LEN) {
        *out_failed_index = 0;
        return VERICULL_V5_E_LENGTH;
    }
    if (num_claims > VERICULL_V5_MAX_CLAIMS) {
        *out_failed_index = 0;
        return VERICULL_V5_E_INVALID;
    }
    /* Zero claims: an unanchored finding fails closed without touching 0-length output arrays.
     * The buffer is still classified, so its lexical ambiguity is reported as it is with claims. */
    if (num_claims == 0u) {
        *out_failed_index = 0;
        *out_sweep_digest = vc5_fnv_step(vc5_fnv_step(VC5_FNV_OFFSET, 0ULL), 0x5AULL);
        bool ambiguous = false;
        const int32_t zrc = vc5_classify_lexical_bytes(haystack ? haystack : &vc5_empty_byte, haystack_len,
            vc5_effective_lang(trusted_mode, VERICULL_V5_LANG_AUTO), NULL, NULL, NULL, NULL, &ambiguous);
        if (zrc < 0) return zrc; /* VERICULL_V5_E_NOMEM */
        *out_ambiguous = ambiguous;
        return 0;
    }
    if (!claims || !out_matched_offsets) return VERICULL_V5_E_NULL;

    for (uint32_t c = 0u; c < num_claims; ++c) {
        out_matched_offsets[c] = -1;
        if (out_comment_shadow_offsets) out_comment_shadow_offsets[c] = -1;
    }
    const uint8_t* buf = haystack ? haystack : &vc5_empty_byte;
    const uint32_t lang = vc5_effective_lang(trusted_mode, claims[0].lang_hint);
    *out_failed_index = -1;

    Vc5Sweep sw;
    for (uint32_t c = 0u; c < num_claims; ++c) {
        const VericullV5Claim* cl = &claims[c];
        if (cl->magic != VERICULL_V5_NEEDLE_MAGIC || cl->needle_len == 0u || cl->needle_len > 63u) {
            *out_failed_index = (int32_t)c;
            return VERICULL_V5_E_INVALID;
        }
        /* Span clamping: 0 or anything past the buffer means "end of buffer". */
        const uint32_t e = (cl->span_end == 0u || cl->span_end > haystack_len) ? haystack_len : cl->span_end;
        sw.first_in_span[c] = -1;
        sw.first_shadow[c] = -1;
        sw.claim_next[c] = -1;
        sw.eff_start[c] = cl->span_start;
        sw.eff_end[c] = e;
        sw.span_invalid[c] = (cl->span_start > e);
        sw.doubt_hit[c] = false;
    }

    Vc5AcNode* nodes = vc5_ac_build(claims, num_claims, &sw);
    if (!nodes) return VERICULL_V5_E_NOMEM;

    uint32_t* inactive = NULL;
    uint32_t* literal = NULL;
    uint32_t* doubt = NULL;
    bool ambiguous = false;
    const int32_t lrc = vc5_classify_lexical_bytes(buf, haystack_len, lang, NULL, &inactive, &literal, &doubt, &ambiguous);
    if (lrc < 0) {
        free(nodes);
        return lrc;
    }

    /* haystack_len <= VERICULL_V5_MAX_HAYSTACK_LEN <= INT32_MAX, so every offset fits int32_t. */
    int32_t state = 0;
    for (uint32_t pos = 0u; pos < haystack_len; ++pos) {
        state = nodes[state].next[buf[pos]];
        for (int32_t hit = state; hit != 0; hit = nodes[hit].dict_link) {
            for (int32_t cid = nodes[hit].claim_head; cid != -1; cid = sw.claim_next[cid]) {
                const uint32_t nlen = claims[cid].needle_len; /* 1..63 */
                if (pos < nlen - 1u) continue;
                const uint32_t m_start = pos - (nlen - 1u);
                const uint32_t m_end = pos + 1u;
                if (m_start < sw.eff_start[cid] || m_end > sw.eff_end[cid]) continue;
                bool all_active = (inactive[m_end] - inactive[m_start]) == 0u;
                /* A positive claim does not anchor on a match that lies entirely inside
                 * string/char literal bytes. An absence claim still fails on it. */
                if (all_active && claims[cid].must_be_absent == 0 &&
                    (literal[m_end] - literal[m_start]) == nlen) {
                    all_active = false;
                }
                /* A match that touches bytes in doubt decides nothing: it is no active match,
                 * and it is recorded so that the claim is held (see below). */
                const bool in_doubt = (doubt[m_end] - doubt[m_start]) != 0u;
                if (in_doubt) sw.doubt_hit[cid] = true;
                if (all_active && !in_doubt) {
                    if (sw.first_in_span[cid] == -1) sw.first_in_span[cid] = (int32_t)m_start;
                } else if (!all_active && sw.first_shadow[cid] == -1) {
                    sw.first_shadow[cid] = (int32_t)m_start;
                }
            }
        }
    }
    free(inactive);
    free(literal);
    free(doubt);
    free(nodes);

    /* A claim with no active match outside doubt and a match that touches doubt cannot be decided
     * in either polarity: the buffer is reported as lexically ambiguous and every claim is held. */
    for (uint32_t c = 0u; c < num_claims; ++c) {
        if (!sw.span_invalid[c] && sw.first_in_span[c] < 0 && sw.doubt_hit[c]) ambiguous = true;
    }

    uint64_t digest = VC5_FNV_OFFSET;
    int32_t passed_count = 0;
    for (uint32_t c = 0u; c < num_claims; ++c) {
        const bool found_active = !sw.span_invalid[c] && (sw.first_in_span[c] >= 0);
        const int32_t first_offset = found_active ? sw.first_in_span[c] : -1;
        const int32_t shadow_offset = !sw.span_invalid[c] ? sw.first_shadow[c] : -1;
        out_matched_offsets[c] = first_offset;
        if (out_comment_shadow_offsets) out_comment_shadow_offsets[c] = shadow_offset;

        /* Positive anchor: satisfied iff an active match exists in the span. Absence invariant:
         * satisfied iff none does. An invalid span or an ambiguous buffer satisfies neither. */
        bool satisfied = false;
        if (!sw.span_invalid[c] && !ambiguous) {
            satisfied = (found_active != (claims[c].must_be_absent != 0));
        }
        digest = vc5_fnv_step(digest, (uint64_t)c);
        digest = vc5_fnv_step(digest, (uint64_t)(uint32_t)first_offset);
        digest = vc5_fnv_step(digest, (uint64_t)(uint32_t)shadow_offset);
        digest = vc5_fnv_step(digest, satisfied ? 0xA5ULL : 0x5AULL);

        if (satisfied) ++passed_count;
        else if (*out_failed_index == -1) *out_failed_index = (int32_t)c;
    }
    *out_sweep_digest = digest;
    *out_ambiguous = ambiguous;
    return passed_count;
}

int32_t vericull_v5_aho_corasick_sweep_ex(
    const uint8_t* haystack,
    uint32_t haystack_len,
    uint32_t lang_mode,
    const VericullV5Claim* claims,
    uint32_t num_claims,
    int32_t* out_matched_offsets,
    int32_t* out_comment_shadow_offsets,
    int32_t* out_failed_index,
    uint64_t* out_sweep_digest,
    uint32_t* out_flags
) {
    if (!out_flags) return VERICULL_V5_E_NULL;
    *out_flags = 0u;
    bool ambiguous = false;
    const int32_t rc = vc5_sweep_impl(haystack, haystack_len, lang_mode, claims, num_claims,
                                      out_matched_offsets, out_comment_shadow_offsets,
                                      out_failed_index, out_sweep_digest, &ambiguous);
    if (rc >= 0 && ambiguous) *out_flags |= VERICULL_V5_SWEEP_FLAG_LEXER_AMBIGUOUS;
    return rc;
}
