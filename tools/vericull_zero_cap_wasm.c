/*
 * vericull_zero_cap_wasm.c - Zero-Capability Freestanding WebAssembly Core (Phase 14)
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Strictly zero-header, zero-libc, zero-WASI freestanding C11 implementation of Vericull's
 * clean-room mathematical, tree-admission, verdict-state-machine, and 64-bit VCVD seal core.
 * Compiles to wasm32-freestanding with ZERO WebAssembly imports (import_count == 0):
 *   - No filesystem, no network, no clock, no environment variables, no WASI syscalls.
 *   - Instantiated with an empty JS import object: WebAssembly.instantiate(wasmBytes, {}).
 */

typedef unsigned char      u8;
typedef int                i32;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef float              f32;
typedef double             f64;

#define W_MAX_TREES    128u
#define W_MAX_NODES    32u
#define W_NUM_FEATURES 36u
#define W_MAX_TRIALS   100000u

#define W_FNV_OFFSET_64  0xCBF29CE484222325ULL
#define W_FNV_PRIME_64   0x100000001B3ULL
#define W_VCVD_SALT_64   0x5645524943554C34ULL

#define W_ACTION_CULL        0
#define W_ACTION_QUARANTINE  1
#define W_ACTION_ESCALATE    2

#define W_VERDICT_CULLED_CLAIM         0
#define W_VERDICT_QUARANTINED_HOLD     1
#define W_VERDICT_STATIC_INVARIANT     2
#define W_VERDICT_FLAKY_FAULT          3
#define W_VERDICT_DETERMINISTIC_IMPACT 4

typedef struct {
    i32 num_nodes;
    i32 si[W_MAX_NODES];
    f32 sc[W_MAX_NODES];
    i32 lc[W_MAX_NODES];
    i32 rc[W_MAX_NODES];
    f32 bw[W_MAX_NODES];
} WTree;

typedef struct {
    u32   num_trees;
    f32   base_score;
    WTree trees[W_MAX_TREES];
} WModel;

/* Exported static buffers (zero heap allocator, zero malloc/free imports). */
static WModel g_model;
static u8     g_io_buf[1024];
static f32    g_feats[W_NUM_FEATURES];
static u32    g_out[12];

static u32 f32_to_u32(f32 v) {
    union { f32 f; u32 u; } cvt;
    cvt.f = v;
    return cvt.u;
}

static f32 u32_to_f32(u32 u) {
    union { f32 f; u32 u; } cvt;
    cvt.u = u;
    return cvt.f;
}

static f64 u64_to_f64(u64 u) {
    union { f64 d; u64 u; } cvt;
    cvt.u = u;
    return cvt.d;
}

static int f32_isfinite(f32 v) {
    u32 u = f32_to_u32(v);
    return ((u & 0x7F800000u) != 0x7F800000u) ? 1 : 0;
}

static f32 w_sqrtf(f32 x) {
    return __builtin_sqrtf(x);
}

/*
 * IEEE-754 binary64 Cody-Waite range-reduced degree-11 minimax/Taylor exp(x),
 * rounded once to binary32. Accurate to < 1e-13 in binary64 across [-88, +88],
 * yielding 0 ULP vs IEEE-754 correctly rounded binary32 expf on standard inputs.
 */
static f32 w_expf(f32 xf) {
    f64 x = (f64)xf;
    if (x <= -104.0) return 0.0f;
    if (x >= 89.0) return u32_to_f32(0x7F800000u);

    const f64 inv_ln2 = 1.44269504088896340736;
    const f64 ln2_hi  = 6.93147180369123816490e-01;
    const f64 ln2_lo  = 1.90821492927058770002e-10;

    f64 kd = x * inv_ln2;
    i32 k = (kd >= 0.0) ? (i32)(kd + 0.5) : (i32)(kd - 0.5);
    f64 r = (x - (f64)k * ln2_hi) - (f64)k * ln2_lo;

    /* Horner evaluation of sum_{n=0}^{11} r^n / n! (max |r| <= ln(2)/2 < 0.347, error < 1e-14) */
    f64 p = 1.0 / 39916800.0;
    p = p * r + 1.0 / 3628800.0;
    p = p * r + 1.0 / 362880.0;
    p = p * r + 1.0 / 40320.0;
    p = p * r + 1.0 / 5040.0;
    p = p * r + 1.0 / 720.0;
    p = p * r + 1.0 / 120.0;
    p = p * r + 1.0 / 24.0;
    p = p * r + 1.0 / 6.0;
    p = p * r + 0.5;
    p = p * r + 1.0;
    p = p * r + 1.0;

    /* Scale by 2^k in binary64 via IEEE-754 exponent field (k in [-151, 129]). */
    i32 exp_bits = k + 1023;
    if (exp_bits <= 0) return 0.0f;
    if (exp_bits >= 2047) return u32_to_f32(0x7F800000u);
    f64 scale = u64_to_f64(((u64)(u32)exp_bits) << 52);
    return (f32)(p * scale);
}

static u64 w_splitmix64_impl(u64 z) {
    z += 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void w_wilson_impl(u32 k, u32 n, f32 *out_lo, f32 *out_hi) {
    if (n == 0u) {
        *out_lo = 0.0f;
        *out_hi = 1.0f;
        return;
    }
    if (k > n) k = n;
    const f32 z = 1.959964f;
    const f32 z2 = z * z;
    const f32 nf = (f32)n;
    const f32 pf = ((f32)k) / nf;
    const f32 denom = 1.0f + (z2 / nf);
    const f32 center = (pf + (z2 / (2.0f * nf))) / denom;
    const f32 rad = ((pf * (1.0f - pf)) / nf) + (z2 / ((4.0f * nf) * nf));
    const f32 margin = (z * w_sqrtf(rad)) / denom;
    const f32 raw_lo = center - margin;
    const f32 raw_hi = center + margin;
    *out_lo = (k == 0u || raw_lo < 0.0f) ? 0.0f : raw_lo;
    *out_hi = (k == n || raw_hi > 1.0f) ? 1.0f : raw_hi;
}

static int w_stage_quorum(u32 passes, u32 attempts) {
    if (attempts < 4u || passes > attempts) return 0;
    f32 lo = 0.0f, hi = 1.0f;
    w_wilson_impl(passes, attempts, &lo, &hi);
    return (lo >= 0.50f) ? 1 : 0;
}

static int w_gbdt_eval_impl(f32 *out_prob, i32 *out_action) {
    if (!f32_isfinite(g_model.base_score)) return -2;
    for (u32 f = 0u; f < W_NUM_FEATURES; ++f) {
        if (!f32_isfinite(g_feats[f])) return -2;
    }
    f32 sum = g_model.base_score;
    for (u32 t = 0u; t < g_model.num_trees; ++t) {
        const WTree *tr = &g_model.trees[t];
        if (tr->num_nodes <= 0 || (u32)tr->num_nodes > W_MAX_NODES) return -2;
        for (i32 n = 0; n < tr->num_nodes; ++n) {
            if (!f32_isfinite(tr->sc[n]) || !f32_isfinite(tr->bw[n])) return -2;
            i32 lc = tr->lc[n];
            i32 rc = tr->rc[n];
            if (lc == -1 && rc == -1) continue;
            if (lc < 0 || lc >= tr->num_nodes || rc < 0 || rc >= tr->num_nodes) return -2;
            if (tr->si[n] < 0 || (u32)tr->si[n] >= W_NUM_FEATURES) return -2;
        }
        u8 seen[W_MAX_NODES];
        for (u32 i = 0u; i < W_MAX_NODES; ++i) seen[i] = 0u;
        i32 stack[2 * W_MAX_NODES + 2];
        i32 sp = 0;
        i32 visited = 0;
        stack[sp++] = 0;
        while (sp > 0) {
            i32 cur = stack[--sp];
            if (cur < 0 || cur >= tr->num_nodes || seen[cur]) return -2;
            seen[cur] = 1u;
            visited += 1;
            if (tr->lc[cur] != -1) {
                stack[sp++] = tr->lc[cur];
                stack[sp++] = tr->rc[cur];
            }
        }
        if (visited != tr->num_nodes) return -2;

        i32 node = 0;
        i32 guard = 0;
        while (node >= 0 && node < tr->num_nodes && guard <= tr->num_nodes) {
            i32 lc = tr->lc[node];
            i32 rc = tr->rc[node];
            if (lc == -1 && rc == -1) break;
            guard += 1;
            if (guard > tr->num_nodes) return -2;
            node = (g_feats[tr->si[node]] < tr->sc[node]) ? lc : rc;
        }
        if (node < 0 || node >= tr->num_nodes || tr->lc[node] != -1 || tr->rc[node] != -1) return -2;
        sum += tr->bw[node];
        if (!f32_isfinite(sum)) return -2;
    }

    f32 prob = 0.0f;
    if (sum <= -88.0f) prob = 0.0f;
    else if (sum >= 88.0f) prob = 1.0f;
    else prob = 1.0f / (1.0f + w_expf(-sum));

    if (!f32_isfinite(prob)) return -2;
    *out_prob = prob;
    if (prob >= 0.70f) *out_action = W_ACTION_ESCALATE;
    else if (prob >= 0.30f) *out_action = W_ACTION_QUARANTINE;
    else *out_action = W_ACTION_CULL;
    return 0;
}

/* ---------------- Exported Zero-Capability WASM ABI ---------------- */

u8 *vc_wasm_io_buf_ptr(void) { return g_io_buf; }
u32 *vc_wasm_out_ptr(void) { return g_out; }

void vc_wasm_set_feature_bits(u32 idx, u32 f32_bits) {
    if (idx < W_NUM_FEATURES) g_feats[idx] = u32_to_f32(f32_bits);
}

i32 vc_wasm_model_begin(u32 num_trees, u32 base_score_bits) {
    if (num_trees == 0u || num_trees > W_MAX_TREES) return -2;
    g_model.num_trees = num_trees;
    g_model.base_score = u32_to_f32(base_score_bits);
    return 0;
}

i32 vc_wasm_tree_begin(u32 tree_idx, i32 num_nodes) {
    if (tree_idx >= W_MAX_TREES) return -2;
    g_model.trees[tree_idx].num_nodes = num_nodes;
    return 0;
}

i32 vc_wasm_tree_set_node(
    u32 tree_idx, u32 node_idx, i32 si, u32 sc_bits, i32 lc, i32 rc, u32 bw_bits
) {
    if (tree_idx >= W_MAX_TREES || node_idx >= W_MAX_NODES) return -2;
    WTree *tr = &g_model.trees[tree_idx];
    tr->si[node_idx] = si;
    tr->sc[node_idx] = u32_to_f32(sc_bits);
    tr->lc[node_idx] = lc;
    tr->rc[node_idx] = rc;
    tr->bw[node_idx] = u32_to_f32(bw_bits);
    return 0;
}

void vc_wasm_fnv1a64(u32 len) {
    if (len > sizeof(g_io_buf)) len = sizeof(g_io_buf);
    u64 h = W_FNV_OFFSET_64;
    for (u32 i = 0u; i < len; ++i) {
        h ^= (u64)g_io_buf[i];
        h *= W_FNV_PRIME_64;
    }
    g_out[0] = (u32)(h & 0xFFFFFFFFULL);
    g_out[1] = (u32)(h >> 32);
}

void vc_wasm_splitmix64(u32 lo, u32 hi) {
    u64 z = ((u64)hi << 32) | (u64)lo;
    u64 r = w_splitmix64_impl(z);
    g_out[0] = (u32)(r & 0xFFFFFFFFULL);
    g_out[1] = (u32)(r >> 32);
}

i32 vc_wasm_wilson(u32 k, u32 n) {
    if (n > W_MAX_TRIALS || k > n) return -2;
    f32 lo = 0.0f, hi = 1.0f;
    w_wilson_impl(k, n, &lo, &hi);
    u32 q = (n >= 4u && lo >= 0.50f) ? 1u : 0u;
    g_out[0] = f32_to_u32(lo);
    g_out[1] = f32_to_u32(hi);
    g_out[2] = q;
    return 0;
}

i32 vc_wasm_gbdt_eval(void) {
    f32 prob = 0.0f;
    i32 act = -1;
    i32 rc = w_gbdt_eval_impl(&prob, &act);
    if (rc != 0) return rc;
    g_out[0] = f32_to_u32(prob);
    g_out[1] = (u32)act;
    return 0;
}

i32 vc_wasm_adjudicate(
    u32 legacy_agg, u32 num_claims, i32 claims_passed, i32 failed_idx,
    u32 ambiguous, u32 pos_anchor, u32 static_pol, u32 has_static,
    u32 stage_mask, u32 repro_p, u32 repro_n,
    u32 has_s3, u32 s3_p, u32 has_s4, u32 s4_p,
    u32 sweep_lo, u32 sweep_hi, i32 pat_idx
) {
    if (repro_n > W_MAX_TRIALS || repro_p > repro_n ||
        legacy_agg > 1u || ambiguous > 1u || pos_anchor > 1u || static_pol > 1u ||
        has_static > 1u || has_s3 > 1u || has_s4 > 1u || stage_mask > 0xFFFFu ||
        num_claims > 32u || claims_passed < 0 || claims_passed > (i32)num_claims ||
        (num_claims == 0u ? (failed_idx != -1 && failed_idx != 0)
                          : (failed_idx < -1 || failed_idx >= (i32)num_claims))) {
        return -2;
    }
    stage_mask &= 0x1Fu;
    if ((!has_s3 && s3_p != 0u) || (!has_s4 && s4_p != 0u) ||
        (has_s3 && s3_p > repro_p) || (has_s4 && s4_p > repro_p) ||
        (has_s3 && has_s4 && s4_p > s3_p)) {
        return -2;
    }

    f32 tp_prob = 0.0f;
    i32 router_act = -1;
    if (w_gbdt_eval_impl(&tp_prob, &router_act) != 0) return -2;

    f32 ci_lo = 0.0f, ci_hi = 1.0f;
    w_wilson_impl(repro_p, repro_n, &ci_lo, &ci_hi);
    int quorum_met = (repro_n >= 4u && ci_lo >= 0.50f) ? 1 : 0;
    int s4_quorum = has_s4 ? w_stage_quorum(s4_p, repro_n) : (legacy_agg ? quorum_met : 0);
    int s3_quorum = has_s3 ? w_stage_quorum(s3_p, repro_n) : (legacy_agg ? quorum_met : 0);
    int eff_pos_anchor = legacy_agg ? 1 : (pos_anchor ? 1 : 0);

    i32 highest_stage = -1;
    if ((stage_mask & (1u << 4)) && s4_quorum && eff_pos_anchor) highest_stage = 4;
    else if ((stage_mask & (1u << 3)) && s3_quorum && eff_pos_anchor) highest_stage = 3;
    else if ((stage_mask & (1u << 2)) ||
             (((stage_mask & (1u << 3)) || (stage_mask & (1u << 4))) && repro_p > 0u)) highest_stage = 2;
    else if (stage_mask & (1u << 1)) highest_stage = 1;
    else if (stage_mask & (1u << 0)) highest_stage = 0;

    int eff_quorum = quorum_met;
    if (legacy_agg) {
        if ((stage_mask & (1u << 4)) && has_s4) eff_quorum = s4_quorum;
        else if ((stage_mask & (1u << 3)) && has_s3) eff_quorum = s3_quorum;
    } else if (stage_mask & (1u << 4)) eff_quorum = s4_quorum;
    else if (stage_mask & (1u << 3)) eff_quorum = s3_quorum;

    i32 verdict = W_VERDICT_QUARANTINED_HOLD;
    if (num_claims == 0u) {
        verdict = W_VERDICT_CULLED_CLAIM;
        highest_stage = -1;
    } else if (ambiguous && !legacy_agg) {
        verdict = W_VERDICT_QUARANTINED_HOLD;
        highest_stage = -1;
    } else if (failed_idx != -1 || claims_passed < (i32)num_claims) {
        verdict = W_VERDICT_CULLED_CLAIM;
        highest_stage = -1;
    } else if (highest_stage == 4) {
        verdict = W_VERDICT_DETERMINISTIC_IMPACT;
    } else if (repro_p > 0u && highest_stage >= 1) {
        verdict = W_VERDICT_FLAKY_FAULT;
    } else if (has_static != 0u && static_pol != 0u) {
        verdict = W_VERDICT_STATIC_INVARIANT;
    } else {
        verdict = W_VERDICT_QUARANTINED_HOLD;
    }

    u32 prob_bits = f32_to_u32(tp_prob);
    u64 sweep_digest = ((u64)sweep_hi << 32) | (u64)sweep_lo;
    u64 seal = w_splitmix64_impl(sweep_digest ^ W_VCVD_SALT_64);
    seal = w_splitmix64_impl(seal ^ ((u64)(u32)verdict | ((u64)(u32)router_act << 32)));
    seal = w_splitmix64_impl(seal ^ ((u64)(u32)highest_stage | ((u64)(eff_quorum ? 1u : 0u) << 32)));
    seal = w_splitmix64_impl(seal ^ ((u64)repro_p | ((u64)repro_n << 32)));
    seal = w_splitmix64_impl(seal ^ ((u64)prob_bits | ((u64)(u32)pat_idx << 32)));

    g_out[0]  = (u32)verdict;
    g_out[1]  = (u32)router_act;
    g_out[2]  = (u32)highest_stage;
    g_out[3]  = (u32)eff_quorum;
    g_out[4]  = (u32)s3_quorum;
    g_out[5]  = (u32)s4_quorum;
    g_out[6]  = prob_bits;
    g_out[7]  = f32_to_u32(ci_lo);
    g_out[8]  = f32_to_u32(ci_hi);
    g_out[9]  = (u32)(seal & 0xFFFFFFFFULL);
    g_out[10] = (u32)(seal >> 32);
    return 0;
}
