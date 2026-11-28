/*
 * vericull_v5_gbdt_recall.inc - GBDT router and pattern recall for ABI 500.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 */

/* Model admission for one tree: 1..32 nodes; every split condition and weight finite; each node
 * a leaf (both children -1) or an internal node with two in-range children and an in-range
 * split feature; no node reached twice from node 0; every declared node reachable. */
static bool vc5_tree_valid(const VericullV5GBDTTree* tree, uint32_t num_features) {
    const int32_t nn = tree->num_nodes;
    if (nn <= 0 || nn > VERICULL_V5_MAX_NODES) return false;
    for (int32_t n = 0; n < nn; ++n) {
        const int32_t lc = tree->left_children[n];
        const int32_t rc = tree->right_children[n];
        if (!vc5_f32_isfinite(tree->split_conditions[n]) || !vc5_f32_isfinite(tree->base_weights[n])) return false;
        if (lc == -1 && rc == -1) continue;
        if (lc < 0 || lc >= nn || rc < 0 || rc >= nn) return false;
        const int32_t si = tree->split_indices[n];
        if (si < 0 || (uint32_t)si >= num_features) return false;
    }
    bool seen[VERICULL_V5_MAX_NODES] = { false };
    int32_t stack[2 * VERICULL_V5_MAX_NODES + 2];
    int32_t sp = 0;
    int32_t visited = 0;
    stack[sp++] = 0;
    while (sp > 0) {
        const int32_t n = stack[--sp];
        if (seen[n]) return false; /* cycle or shared node: not a tree */
        seen[n] = true;
        ++visited; /* <= 32, so the stack never holds more than 33 entries */
        if (tree->left_children[n] != -1) {
            stack[sp++] = tree->left_children[n];
            stack[sp++] = tree->right_children[n];
        }
    }
#if defined(VERICULL_CBMC_FAULT_INJECTION) && defined(FAULT_INJECT_V5_GBDT_DISCONNECTED)
    (void)visited;
    return true; /* injected fault: a disconnected component is admitted */
#else
    return visited == nn;
#endif
}

int32_t vericull_v5_gbdt_eval(
    const VericullV5GBDTTree* trees,
    uint32_t num_trees,
    float base_score_logit,
    const float* features,
    uint32_t num_features,
    float* out_tp_probability,
    int32_t* out_router_action
) {
    if ((!trees && num_trees > 0u) || !features || !out_tp_probability || !out_router_action || num_features == 0u) {
        return VERICULL_V5_E_NULL;
    }
    if (!vc5_f32_isfinite(base_score_logit)) return VERICULL_V5_E_INVALID;
    for (uint32_t f = 0u; f < num_features; ++f) {
        if (!vc5_f32_isfinite(features[f])) return VERICULL_V5_E_INVALID;
    }
    /* The whole model is admitted before any tree is evaluated. */
    for (uint32_t t = 0u; t < num_trees; ++t) {
        if (!vc5_tree_valid(&trees[t], num_features)) return VERICULL_V5_E_INVALID;
    }

    float sum = base_score_logit;
    for (uint32_t t = 0u; t < num_trees; ++t) {
        const VericullV5GBDTTree* tree = &trees[t];
        int32_t node = 0;
        int32_t guard = 0;
        /* A validated tree reaches a leaf in fewer than num_nodes steps; the guard keeps the
         * walk bounded and in range even if validation were ever weakened. */
        while (tree->left_children[node] != -1 || tree->right_children[node] != -1) {
            const int32_t lc = tree->left_children[node];
            const int32_t rc = tree->right_children[node];
            const int32_t fi = tree->split_indices[node];
            if (++guard > tree->num_nodes || lc < 0 || lc >= tree->num_nodes || rc < 0 ||
                rc >= tree->num_nodes || fi < 0 || (uint32_t)fi >= num_features) {
                return VERICULL_V5_E_INVALID;
            }
            node = (features[fi] < tree->split_conditions[node]) ? lc : rc;
        }
        sum += tree->base_weights[node];
        if (!vc5_f32_isfinite(sum)) return VERICULL_V5_E_PRECISION_LOSS;
    }

    uint32_t bits = 0u;
    const float prob = vericull_v5_sigmoid_det_f32(sum, &bits);
    if (!vc5_f32_isfinite(prob)) return VERICULL_V5_E_PRECISION_LOSS;
    *out_tp_probability = prob;
    if (prob >= 0.70f) *out_router_action = VERICULL_V5_ACTION_ESCALATE;
    else if (prob >= 0.30f) *out_router_action = VERICULL_V5_ACTION_QUARANTINE;
    else *out_router_action = VERICULL_V5_ACTION_CULL;
    return *out_router_action;
}

/* Slot of h in an open-addressed set of power-of-two capacity `cap` (linear probing): the slot
 * that holds h, or the first free slot of its probe sequence. Callers keep the load at or below
 * 1/2, so a free slot always exists and the probe terminates. */
static inline uint32_t vc5_set_slot(const uint64_t* keys, const uint8_t* used, uint32_t cap, uint64_t h) {
    uint32_t s = (uint32_t)(vc5_splitmix64(h) & (uint64_t)(cap - 1u));
    while (used[s] != 0u && keys[s] != h) s = (s + 1u) & (cap - 1u);
    return s;
}

/* Distinct FNV-1a64 hashes of the lowercased ASCII identifiers of length >= 3 in buf, in order
 * of first appearance. Membership is decided by an open-addressed hash set (expected O(1) per
 * token); the output array alone carries the order. Returns VERICULL_V5_OK with a calloc-owned
 * array (NULL when empty) or VERICULL_V5_E_NOMEM with nothing allocated. */
static int32_t vc5_tokenize(const uint8_t* buf, uint32_t len, uint64_t** out_tokens, uint32_t* out_count) {
    uint64_t* tok = NULL;  /* first-seen order; capacity cap / 2 */
    uint64_t* keys = NULL; /* hash set over tok[0..count-1]; capacity cap (0 or a power of two) */
    uint8_t* used = NULL;
    uint32_t count = 0u, cap = 0u;
    uint32_t i = 0u;
    *out_tokens = NULL;
    *out_count = 0u;
    while (i < len) {
        if (!vc5_is_ident(buf[i])) { ++i; continue; }
        const uint32_t start = i;
        uint64_t h = VC5_FNV_OFFSET;
        while (i < len && vc5_is_ident(buf[i])) {
            const uint8_t ch = buf[i];
            h = vc5_fnv_step(h, (uint64_t)((ch >= 'A' && ch <= 'Z') ? (uint8_t)(ch + 32u) : ch));
            ++i;
        }
        if (i - start < 3u) continue;
        if (cap != 0u && used[vc5_set_slot(keys, used, cap, h)] != 0u) continue; /* seen before */
        if (2u * count >= cap) { /* load has reached 1/2: double both arrays and rehash */
            /* count <= len / 4 + 1 < 2^25, so cap <= 2^26 and doubling cannot wrap uint32_t. */
            const uint32_t ncap = (cap == 0u) ? 64u : cap * 2u;
            uint64_t* nt = (uint64_t*)vc5_calloc((size_t)(ncap / 2u), sizeof(uint64_t));
            uint64_t* nk = (uint64_t*)vc5_calloc((size_t)ncap, sizeof(uint64_t));
            uint8_t* nu = (uint8_t*)vc5_calloc((size_t)ncap, sizeof(uint8_t));
            if (!nt || !nk || !nu) {
                free(nt); free(nk); free(nu);
                free(tok); free(keys); free(used);
                return VERICULL_V5_E_NOMEM;
            }
            for (uint32_t k = 0u; k < count; ++k) {
                const uint32_t ns = vc5_set_slot(nk, nu, ncap, tok[k]);
                nk[ns] = tok[k];
                nu[ns] = 1u;
                nt[k] = tok[k];
            }
            free(tok); free(keys); free(used);
            tok = nt; keys = nk; used = nu; cap = ncap;
        }
        const uint32_t slot = vc5_set_slot(keys, used, cap, h);
        keys[slot] = h;
        used[slot] = 1u;
        tok[count++] = h;
    }
    free(keys);
    free(used);
    *out_tokens = tok;
    *out_count = count;
    return VERICULL_V5_OK;
}

/* Slot of h in the query-token index (open addressing, linear probing, power-of-two capacity
 * q_cap): the slot that holds h, or the first empty slot (q_idx1 == 0) of its probe sequence.
 * The index holds at most q_cap / 2 keys, so an empty slot exists and the probe terminates. */
static inline uint32_t vc5_qidx_slot(const uint64_t* q_keys, const uint32_t* q_idx1, uint32_t q_cap, uint64_t h) {
    uint32_t s = (uint32_t)(vc5_splitmix64(h) & (uint64_t)(q_cap - 1u));
    while (q_idx1[s] != 0u && q_keys[s] != h) s = (s + 1u) & (q_cap - 1u);
    return s;
}

/* The query tokens held by `item`: writes to out_qi the distinct indices (into q_tokens) of the
 * query tokens found among the first min(num_tokens, 32) hashes of the item, in item order, and
 * returns their number (0..32). A hash the item repeats is reported once, so the count is the
 * number of query tokens the item contains. */
static uint32_t vc5_item_query_hits(const VericullV5PatternItem* item, const uint64_t* q_keys,
                                    const uint32_t* q_idx1, uint32_t q_cap, uint32_t out_qi[32]) {
    const uint32_t n = (item->num_tokens <= 32u) ? item->num_tokens : 32u;
    uint32_t nhits = 0u;
    for (uint32_t k = 0u; k < n; ++k) {
        const uint32_t s = vc5_qidx_slot(q_keys, q_idx1, q_cap, item->tokens[k]);
        if (q_idx1[s] == 0u) continue; /* not a query token */
        const uint32_t qi = q_idx1[s] - 1u;
        bool seen = false;
        for (uint32_t u = 0u; u < nhits; ++u) {
            if (out_qi[u] == qi) { seen = true; break; }
        }
        if (!seen) out_qi[nhits++] = qi; /* nhits <= k < 32 before the write */
    }
    return nhits;
}

int32_t vericull_v5_pattern_recall_ex(
    const uint8_t* query_bytes,
    uint32_t query_len,
    uint32_t query_cwe_id,
    const VericullV5PatternItem* patterns,
    uint32_t num_patterns,
    float* out_best_score,
    int32_t* out_best_index,
    int32_t* out_best_overlap
) {
    static const float SCOPE_PRIOR[4] = { 0.00f, 0.08f, 0.16f, 0.24f };

    if (!out_best_score || !out_best_index || !out_best_overlap) return VERICULL_V5_E_NULL;
    *out_best_score = 0.0f;
    *out_best_index = -1;
    *out_best_overlap = 0;
    /* Checked precondition: the scores below are defined for round-to-nearest-even only. */
    if (!vc5_fp_is_tonearest()) return VERICULL_V5_E_INVALID;
    if (query_len > VERICULL_V5_MAX_HAYSTACK_LEN || num_patterns > VERICULL_V5_MAX_PATTERNS) return VERICULL_V5_E_LENGTH;
    if ((!query_bytes && query_len > 0u) || (!patterns && num_patterns > 0u)) return VERICULL_V5_E_NULL;
    for (uint32_t i = 0u; i < num_patterns; ++i) {
        if (patterns[i].scope > VERICULL_V5_MAX_PATTERN_SCOPE ||
            patterns[i].token_count > VERICULL_V5_MAX_PATTERN_TOKEN_COUNT) return VERICULL_V5_E_INVALID;
    }
    if (query_len == 0u || num_patterns == 0u) return VERICULL_V5_OK;

    uint64_t* q_tokens = NULL;
    uint32_t q_count = 0u;
    const int32_t trc = vc5_tokenize(query_bytes, query_len, &q_tokens, &q_count);
    if (trc < 0) return trc;
    if (q_count == 0u) {
        free(q_tokens);
        return VERICULL_V5_OK;
    }

    /* Index of the query tokens: (q_keys, q_idx1) maps a token hash to its index in q_tokens
     * plus one; 0 marks an empty slot. q_count <= query_len / 4 + 1 <= 2^24 + 1, so
     * 2 * q_count and the doubling stay below 2^27 and cannot wrap uint32_t; the load is <= 1/2. */
    uint32_t q_cap = 64u;
    while (q_cap < 2u * q_count) q_cap *= 2u;
    uint64_t* q_keys = (uint64_t*)vc5_calloc((size_t)q_cap, sizeof(uint64_t));
    uint32_t* q_idx1 = (uint32_t*)vc5_calloc((size_t)q_cap, sizeof(uint32_t));
    uint32_t* q_df = (uint32_t*)vc5_calloc((size_t)q_count, sizeof(uint32_t)); /* patterns holding q_tokens[qi] */
    float* q_idf = (float*)vc5_calloc((size_t)q_count, sizeof(float));
    if (!q_keys || !q_idx1 || !q_df || !q_idf) {
        free(q_tokens); free(q_keys); free(q_idx1); free(q_df); free(q_idf);
        return VERICULL_V5_E_NOMEM;
    }
    for (uint32_t qi = 0u; qi < q_count; ++qi) {
        const uint32_t s = vc5_qidx_slot(q_keys, q_idx1, q_cap, q_tokens[qi]);
        q_keys[s] = q_tokens[qi]; /* q_tokens are distinct, so s is the empty slot of the probe */
        q_idx1[s] = qi + 1u;
    }

    uint32_t hits[32];
    /* Pass 1: document frequency of every query token, one visit per pattern token. */
    for (uint32_t j = 0u; j < num_patterns; ++j) {
        const uint32_t nh = vc5_item_query_hits(&patterns[j], q_keys, q_idx1, q_cap, hits);
        for (uint32_t u = 0u; u < nh; ++u) ++q_df[hits[u]]; /* <= num_patterns <= 65536 */
    }
    /* The ratio is a binary32 value in [1, 65537]; its logarithm is taken in binary64 and
     * rounded once to binary32. A token no pattern holds is never summed and keeps idf 0. */
    const float m_plus_one = (float)(num_patterns + 1u);
    for (uint32_t qi = 0u; qi < q_count; ++qi) {
        if (q_df[qi] == 0u) continue;
        const float ratio = m_plus_one / (float)(q_df[qi] + 1u);
        q_idf[qi] = 1.0f + (float)vc5_ln_f64_det((double)ratio);
    }

    float best_score = -1.0f;
    int32_t best_idx = -1;
    int32_t best_ov = 0;
    /* Pass 2: score each pattern. The binary32 sum is order-dependent, so the idf values are
     * added in ascending query-token index, the order of first appearance in the query. */
    for (uint32_t i = 0u; i < num_patterns; ++i) {
        const VericullV5PatternItem* item = &patterns[i];
        const uint32_t nh = vc5_item_query_hits(item, q_keys, q_idx1, q_cap, hits);
        if (nh == 0u) continue;
        for (uint32_t u = 1u; u < nh; ++u) { /* insertion sort of at most 32 distinct indices */
            const uint32_t v = hits[u];
            uint32_t w = u;
            while (w > 0u && hits[w - 1u] > v) {
                hits[w] = hits[w - 1u];
                --w;
            }
            hits[w] = v;
        }
        float idf_sum = 0.0f;
        for (uint32_t u = 0u; u < nh; ++u) idf_sum += q_idf[hits[u]];
        const int32_t overlap = (int32_t)nh;

        /* Rounding point: add 2 in integer arithmetic (token_count <= 16777213), one exact
         * conversion to binary32, then a correctly rounded binary32 square root. */
        const float norm = (float)vc5_sqrt_f64_det((double)(float)(item->token_count + 2u));
        const float lexical = idf_sum / norm;
        const float prior = SCOPE_PRIOR[item->scope]; /* validated 0..3 above */
        const float cwe_boost = (query_cwe_id != 0u && item->cwe_id == query_cwe_id) ? 0.15f : 0.0f;
        const float score = lexical + prior + cwe_boost;
        if (score > best_score) {
            best_score = score;
            best_idx = (int32_t)i;
            best_ov = overlap;
        }
    }
    free(q_tokens);
    free(q_keys);
    free(q_idx1);
    free(q_df);
    free(q_idf);

    if (best_idx >= 0) {
        *out_best_score = best_score;
        *out_best_index = best_idx;
        *out_best_overlap = best_ov;
    }
    return VERICULL_V5_OK;
}
