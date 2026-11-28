/*
 * cbmc_v5_unmodified.c - CBMC proof harness over the UNMODIFIED ABI 500 production source.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * This file includes native/vericull_core_v5.c itself (and through it the .inc parts). Nothing
 * is transcribed: every function analysed below is the production definition (closes LIM-05).
 *
 *   cbmc --c11 -I include -I native tests/formal/cbmc_v5_unmodified.c --bounds-check \
 *        --pointer-check --signed-overflow-check --div-by-zero-check --unwinding-assertions \
 *        --unwind 36 --object-bits 12
 * (CBMC 6.11.0 spells the standard switch --c11, not --std c11, and the default 8 object
 * bits are too few for the addressed temporaries of the production bit casts.)
 *
 * Negative controls (each must end VERIFICATION FAILED, exit 10, with no unwinding failure).
 * The faults live in the production source behind VERICULL_CBMC_FAULT_INJECTION:
 *   -DVERICULL_CBMC_FAULT_INJECTION -DFAULT_INJECT_V5_HAS_BYTES_WRAP
 *   -DVERICULL_CBMC_FAULT_INJECTION -DFAULT_INJECT_V5_CLAIM_HINT_TEXT
 *   -DVERICULL_CBMC_FAULT_INJECTION -DFAULT_INJECT_V5_WILSON_OFFBYONE
 *   -DVERICULL_CBMC_FAULT_INJECTION -DFAULT_INJECT_V5_SIGMOID_CLAMP
 *   -DVERICULL_CBMC_FAULT_INJECTION -DFAULT_INJECT_V5_GBDT_DISCONNECTED
 *
 * Scope: properties 2-4 hold for all symbolic inputs in the stated ranges. Property 5 is
 * symbolic for the refusal and clamp branches and concrete for the mid-range grid (the
 * binary64 Horner path is evaluated on fixed inputs). Property 6 is a concrete model.
 * __uint128_t appears only here, as a specification oracle; the production code has none.
 */

#include "../../native/vericull_core_v5.c"

uint32_t nondet_u32(void);
float nondet_f32(void);

/* ---- 1. ABI 500 constants and exact layout ---- */
_Static_assert(VERICULL_ABI_VERSION_500 == 500u, "abi");
_Static_assert(VERICULL_V5_NEEDLE_MAGIC == 0x56434E44u && VERICULL_V5_VERDICT_MAGIC == 0x56435635u, "magic");
_Static_assert(VERICULL_V5_MAX_CLAIMS == 32 && VERICULL_V5_MAX_NODES == 32, "caps");
_Static_assert(VERICULL_V5_NUM_FEATURES == 36 && VERICULL_V5_SHA256_LEN == 32, "caps");
_Static_assert(VERICULL_V5_MAX_TRIAL_COUNT == 100000u && VERICULL_V5_MAX_HAYSTACK_LEN == 67108864u, "caps");
_Static_assert(VERICULL_V5_E_NULL == -1 && VERICULL_V5_E_INVALID == -2 && VERICULL_V5_E_PRECISION_LOSS == -7, "errors");
_Static_assert(VERICULL_V5_LANG_AUTO == 0u && VERICULL_V5_LANG_VERILOG == 6u, "lang");
_Static_assert(VERICULL_V5_LANG_TEXT == 7u && VERICULL_V5_LANG_PYTHON_HASH == 8u, "lang");
_Static_assert(VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS == 0x2u, "flag");
_Static_assert(VERICULL_V5_VERDICT_CULLED_CLAIM == 0 && VERICULL_V5_VERDICT_DETERMINISTIC_IMPACT == 4, "verdict");

#define OFF(T, f, o) _Static_assert(offsetof(T, f) == (o), #T "." #f)
_Static_assert(sizeof(VericullV5LexStats) == 24, "LexStats size");
OFF(VericullV5LexStats, total_bytes, 0);    OFF(VericullV5LexStats, code_bytes, 4);
OFF(VericullV5LexStats, comment_bytes, 8);  OFF(VericullV5LexStats, literal_bytes, 12);
OFF(VericullV5LexStats, line_count, 16);    OFF(VericullV5LexStats, max_brace_depth, 20);

_Static_assert(sizeof(VericullV5Claim) == 88, "Claim size");
OFF(VericullV5Claim, needle, 0);            OFF(VericullV5Claim, needle_len, 64);
OFF(VericullV5Claim, span_start, 68);       OFF(VericullV5Claim, span_end, 72);
OFF(VericullV5Claim, must_be_absent, 76);   OFF(VericullV5Claim, lang_hint, 80);
OFF(VericullV5Claim, magic, 84);

_Static_assert(sizeof(VericullV5StageEvidence) == 136, "StageEvidence size");
OFF(VericullV5StageEvidence, repro_passes, 0);           OFF(VericullV5StageEvidence, repro_attempts, 4);
OFF(VericullV5StageEvidence, s3_passes, 8);              OFF(VericullV5StageEvidence, s4_passes, 12);
OFF(VericullV5StageEvidence, has_s3_passes, 16);         OFF(VericullV5StageEvidence, has_s4_passes, 20);
OFF(VericullV5StageEvidence, has_static_invariant, 24);  OFF(VericullV5StageEvidence, stage_mask, 28);
OFF(VericullV5StageEvidence, flags, 32);                 OFF(VericullV5StageEvidence, has_signed_exec_witness, 36);
OFF(VericullV5StageEvidence, model_sha256, 40);          OFF(VericullV5StageEvidence, catalog_sha256, 72);
OFF(VericullV5StageEvidence, witness_digest_sha256, 104);

_Static_assert(sizeof(VericullV5Report) == 448, "Report size");
OFF(VericullV5Report, magic, 0);                   OFF(VericullV5Report, abi_version, 4);
OFF(VericullV5Report, verdict_state, 8);           OFF(VericullV5Report, router_action, 12);
OFF(VericullV5Report, highest_stage, 16);          OFF(VericullV5Report, claims_total, 20);
OFF(VericullV5Report, claims_passed, 24);          OFF(VericullV5Report, failed_claim_index, 28);
OFF(VericullV5Report, repro_quorum_met, 32);       OFF(VericullV5Report, s3_quorum_met, 36);
OFF(VericullV5Report, s4_quorum_met, 40);          OFF(VericullV5Report, lexer_ambiguous, 44);
OFF(VericullV5Report, has_signed_exec_witness, 48); OFF(VericullV5Report, matched_offsets, 52);
OFF(VericullV5Report, comment_shadow_offsets, 180); OFF(VericullV5Report, best_pattern_index, 308);
OFF(VericullV5Report, best_pattern_overlap, 312);  OFF(VericullV5Report, tp_probability, 316);
OFF(VericullV5Report, tp_probability_bits, 320);   OFF(VericullV5Report, wilson_ci95_lower, 324);
OFF(VericullV5Report, wilson_ci95_upper, 328);     OFF(VericullV5Report, top_pattern_score, 332);
OFF(VericullV5Report, sweep_digest, 336);          OFF(VericullV5Report, model_sha256, 344);
OFF(VericullV5Report, catalog_sha256, 376);        OFF(VericullV5Report, witness_digest_sha256, 408);
OFF(VericullV5Report, provenance_seal_hash, 440);

static void prove_abi(void) {
    __CPROVER_assert(vericull_v5_abi_version() == 500u, "P1 abi_version() == 500");
}

/* ---- 2. vc5_has_bytes == (pos + n <= len) in 64-bit arithmetic, all uint32 triples ---- */
static void prove_has_bytes(void) {
    const uint32_t len = nondet_u32(), pos = nondet_u32(), n = nondet_u32();
    const bool spec = ((uint64_t)pos + (uint64_t)n) <= (uint64_t)len;
    __CPROVER_assert(vc5_has_bytes(len, pos, n) == spec, "P2 has_bytes equals 64-bit pos+n<=len");
}

/* ---- 3. an untrusted claim hint never selects TEXT or PYTHON_HASH ---- */
static void prove_effective_lang(void) {
    const uint32_t trusted = nondet_u32(), hint = nondet_u32();
    const uint32_t eff = vc5_effective_lang(trusted, hint);
    __CPROVER_assert(eff <= VERICULL_V5_LANG_PYTHON_HASH, "P3 effective lang in 0..8");
    if (eff == VERICULL_V5_LANG_TEXT || eff == VERICULL_V5_LANG_PYTHON_HASH) {
        __CPROVER_assert(trusted == eff, "P3 TEXT/PYTHON_HASH only from the trusted mode");
    }
    if (trusted == VERICULL_V5_LANG_AUTO || trusted > VERICULL_V5_LANG_PYTHON_HASH) {
        __CPROVER_assert(eff <= VERICULL_V5_LANG_VERILOG, "P3 hint path yields 0..6 only");
        __CPROVER_assert(eff == ((hint <= VERICULL_V5_LANG_VERILOG) ? hint : VERICULL_V5_LANG_AUTO),
                         "P3 hint path is the clamped hint");
    } else {
        __CPROVER_assert(eff == trusted, "P3 trusted mode overrides any hint");
    }
    __CPROVER_assert(vc5_claim_hint_lang(hint) <= VERICULL_V5_LANG_VERILOG, "P3 claim_hint_lang in 0..6");
}

/* ---- 4. exact Wilson quorum ---- */
static int32_t wilson_oracle(uint32_t k, uint32_t n) { /* specification, 128-bit, harness only */
    if (n > 100000u || k > n) return -2;
    if (n < 4u || 2ULL * k <= (uint64_t)n) return 0;
    const __uint128_t d = (__uint128_t)(2ULL * k - (uint64_t)n);
    const __uint128_t lhs = d * d * (__uint128_t)1000000000000ULL;
    const __uint128_t rhs = (__uint128_t)3841458881296ULL * (__uint128_t)n;
    return (lhs >= rhs) ? 1 : 0;
}

static void prove_wilson(void) {
    const uint32_t k = nondet_u32(), n = nondet_u32();
    const int32_t q = vericull_v5_wilson_quorum_exact(k, n); /* overflow checks cover all inputs */
    __CPROVER_assert(q == 1 || q == 0 || q == VERICULL_V5_E_INVALID, "P4 result in {1,0,-2}");
    __CPROVER_assert((q == VERICULL_V5_E_INVALID) == (n > 100000u || k > n), "P4 rejection iff out of range");
    __CPROVER_assert(q == wilson_oracle(k, n), "P4 equals (2k-n)^2*10^12 >= 3841458881296*n");
    if (q == 1) {
        __CPROVER_assert(n >= 4u && 2ULL * k > (uint64_t)n, "P4 quorum needs n>=4 and a strict majority");
    }
    /* Monotone in passes for a fixed attempt count. */
    const uint32_t k2 = nondet_u32();
    __CPROVER_assume(k <= k2 && k2 <= n && n <= 100000u);
    const int32_t q2 = vericull_v5_wilson_quorum_exact(k2, n);
    __CPROVER_assert(q >= 0 && q2 >= 0 && q <= q2, "P4 monotone in passes");
    /* Concrete boundary anchors. */
    __CPROVER_assert(vericull_v5_wilson_quorum_exact(4u, 4u) == 1, "P4 4/4");
    __CPROVER_assert(vericull_v5_wilson_quorum_exact(3u, 4u) == 0, "P4 3/4");
    __CPROVER_assert(vericull_v5_wilson_quorum_exact(50310u, 100000u) == 1, "P4 50310/100000");
    __CPROVER_assert(vericull_v5_wilson_quorum_exact(50309u, 100000u) == 0, "P4 50309/100000");
}

/* ---- 5. deterministic sigmoid ---- */
static void prove_sigmoid(void) {
    uint32_t bits = 0u;
    /* Refusal: every NaN and both infinities, symbolic. */
    const uint32_t raw = nondet_u32();
    __CPROVER_assume((raw & 0x7F800000u) == 0x7F800000u);
    (void)vericull_v5_sigmoid_det_f32(vc5_u32_to_f32(raw), &bits);
    __CPROVER_assert(bits == 0x7FC00000u, "P5 non-finite input refused as quiet NaN");
    /* Clamps: every finite input at or beyond +-88, symbolic. */
    const float lo = nondet_f32();
    __CPROVER_assume(vc5_f32_isfinite(lo) && lo <= -88.0f);
    const float rlo = vericull_v5_sigmoid_det_f32(lo, &bits);
    __CPROVER_assert(rlo == 0.0f && bits == 0u, "P5 sum <= -88 gives +0.0f");
    const float hi = nondet_f32();
    __CPROVER_assume(vc5_f32_isfinite(hi) && hi >= 88.0f);
    const float rhi = vericull_v5_sigmoid_det_f32(hi, &bits);
    __CPROVER_assert(rhi == 1.0f && bits == 0x3F800000u, "P5 sum >= 88 gives 1.0f");
    /* Mid-range grid through the binary64 Cody-Waite/Horner path: finite, in [0, 1], ordered. */
    static const float grid[9] = { -87.5f, -30.0f, -8.5f, -1.0f, 0.0f, 1.0f, 8.5f, 30.0f, 87.5f };
    float prev = 0.0f;
    for (int32_t i = 0; i < 9; ++i) {
        const float r = vericull_v5_sigmoid_det_f32(grid[i], &bits);
        __CPROVER_assert(vc5_f32_isfinite(r) && r >= 0.0f && r <= 1.0f, "P5 grid value finite in [0,1]");
        __CPROVER_assert(bits == vc5_f32_to_u32(r), "P5 out_bits is the bit pattern of the result");
        __CPROVER_assert(r >= prev, "P5 grid is non-decreasing");
        prev = r;
    }
    (void)vericull_v5_sigmoid_det_f32(0.0f, &bits);
    __CPROVER_assert(bits == 0x3F000000u, "P5 sigmoid(0) == 0.5f exactly");
    const float r85 = vericull_v5_sigmoid_det_f32(8.5f, &bits);
    __CPROVER_assert(r85 < 1.0f && bits != 0x3F800000u, "P5 8.5f is inside the clamp, not saturated");
    const float rm85 = vericull_v5_sigmoid_det_f32(-8.5f, &bits);
    __CPROVER_assert(rm85 > 0.0f && bits != 0u, "P5 -8.5f is inside the clamp, not zero");
    __CPROVER_assert(vericull_v5_sigmoid_det_f32(1.0f, NULL) > 0.5f, "P5 NULL out_bits accepted");
}

/* ---- 6. GBDT admission: every declared node must be reachable from node 0 ---- */
static void prove_gbdt(void) {
    static VericullV5GBDTTree tree; /* zero-initialised */
    float features[1] = { 0.25f };
    float prob = -1.0f;
    int32_t action = -1;
    /* Nodes 0 -> {1, 2} form a valid tree; node 3 is a leaf nobody points to. */
    tree.num_nodes = 4;
    tree.split_indices[0] = 0;
    tree.split_conditions[0] = 0.5f;
    tree.left_children[0] = 1;   tree.right_children[0] = 2;
    tree.left_children[1] = -1;  tree.right_children[1] = -1;  tree.base_weights[1] = 0.75f;
    tree.left_children[2] = -1;  tree.right_children[2] = -1;  tree.base_weights[2] = -0.75f;
    tree.left_children[3] = -1;  tree.right_children[3] = -1;  tree.base_weights[3] = 9.0f;
    const int32_t rc_bad = vericull_v5_gbdt_eval(&tree, 1u, 0.0f, features, 1u, &prob, &action);
    __CPROVER_assert(rc_bad == VERICULL_V5_E_INVALID, "P6 disconnected component rejected with -2");
    __CPROVER_assert(action == -1 && prob == -1.0f, "P6 rejected model writes no output");
    /* Positive control: the same tree without the stray node is admitted and evaluated. */
    tree.num_nodes = 3;
    const int32_t rc_ok = vericull_v5_gbdt_eval(&tree, 1u, 0.0f, features, 1u, &prob, &action);
    __CPROVER_assert(rc_ok == VERICULL_V5_ACTION_QUARANTINE && action == rc_ok, "P6 connected tree admitted");
    __CPROVER_assert(prob > 0.5f && prob < 0.70f, "P6 sigmoid(0.75) routed to quarantine");
    /* A cycle (node 1 pointing back to node 0) is rejected as well. */
    tree.left_children[1] = 0;   tree.right_children[1] = 2;
    const int32_t rc_cyc = vericull_v5_gbdt_eval(&tree, 1u, 0.0f, features, 1u, &prob, &action);
    __CPROVER_assert(rc_cyc == VERICULL_V5_E_INVALID, "P6 cycle rejected with -2");
}

int main(void) {
    prove_abi();
    prove_has_bytes();
    prove_effective_lang();
    prove_wilson();
    prove_sigmoid();
    prove_gbdt();
    return 0;
}
