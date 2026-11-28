/*
 * vericull_core_v5.c - libvericull_core_v5 (v5.0, ABI 500): one pure ISO C11 translation unit.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * No C++, no <math.h>, no libm. Compile with -std=c11 -ffp-contract=off. The four .inc files
 * are parts of this unit (not separate objects), so a formal harness that includes this file
 * analyses the production source itself. ABI 401/402 (native/vericull_core.cpp) is untouched.
 */

#include "vericull_core_v5.h"

#include "vericull_v5_math.inc"
#include "vericull_v5_lex.inc"
#include "vericull_v5_ac.inc"
#include "vericull_v5_gbdt_recall.inc"

uint32_t vericull_v5_abi_version(void) {
    return VERICULL_ABI_VERSION_500;
}

/* Static-invariant evidence rule (called only when every claim passed): at least one positive
 * anchor and at least one absence claim whose effective scope can hold its needle. */
static bool vc5_static_polarity_ok(const VericullV5Claim* claims, uint32_t num_claims, uint32_t hlen) {
    bool has_pos = false, has_neg = false;
    for (uint32_t c = 0u; c < num_claims; ++c) {
        const uint32_t s = claims[c].span_start;
        const uint32_t e = (claims[c].span_end == 0u || claims[c].span_end > hlen) ? hlen : claims[c].span_end;
        if (s > e) continue;
        if (claims[c].must_be_absent == 0) has_pos = true;
        else if (e - s >= claims[c].needle_len) has_neg = true;
    }
    return has_pos && has_neg;
}

static bool vc5_evidence_valid(const VericullV5StageEvidence* in) {
    if ((in->flags & ~VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS) != 0u) return false;
    if (in->repro_attempts > VERICULL_V5_MAX_TRIAL_COUNT || in->repro_passes > in->repro_attempts) return false;
    if ((in->has_s3_passes != 0 && in->has_s3_passes != 1) || (in->has_s4_passes != 0 && in->has_s4_passes != 1)) return false;
    if ((in->has_s3_passes == 0 && in->s3_passes != 0u) || (in->has_s4_passes == 0 && in->s4_passes != 0u)) return false;
    if ((in->has_s3_passes == 1 && in->s3_passes > in->repro_passes) ||
        (in->has_s4_passes == 1 && in->s4_passes > in->repro_passes)) return false;
    if (in->has_s3_passes == 1 && in->has_s4_passes == 1 && in->s4_passes > in->s3_passes) return false;
    if (in->has_static_invariant != 0 && in->has_static_invariant != 1) return false;
    if (in->stage_mask < 0 || in->stage_mask > 0xFFFF) return false;
    if (in->has_signed_exec_witness != 0 && in->has_signed_exec_witness != 1) return false;
    /* The witness digest is all zero exactly when no signed witness was verified. */
    const bool zero = vc5_all_zero(in->witness_digest_sha256, VERICULL_V5_SHA256_LEN);
    return zero == (in->has_signed_exec_witness == 0);
}

int32_t vericull_v5_adjudicate_500(
    const uint8_t* haystack, uint32_t haystack_len, uint32_t lang_mode,
    const VericullV5Claim* claims, uint32_t num_claims,
    const VericullV5GBDTTree* trees, uint32_t num_trees, float base_score_logit,
    const float* features, uint32_t num_features,
    const uint8_t* query_bytes, uint32_t query_len, uint32_t query_cwe_id,
    const VericullV5PatternItem* patterns, uint32_t num_patterns,
    const VericullV5StageEvidence* evidence,
    VericullV5Report* out_report
) {
    if (!out_report) return VERICULL_V5_E_NULL;
    VericullV5Report* r = out_report;
    memset(r, 0, sizeof *r);
    r->magic = VERICULL_V5_VERDICT_MAGIC;
    r->abi_version = VERICULL_ABI_VERSION_500;
    r->highest_stage = -1;
    r->failed_claim_index = -1;
    r->best_pattern_index = -1;
    for (int32_t i = 0; i < VERICULL_V5_MAX_CLAIMS; ++i) {
        r->matched_offsets[i] = -1;
        r->comment_shadow_offsets[i] = -1;
    }
    /* Checked precondition: every float result below is defined for round-to-nearest-even only. */
    if (!vc5_fp_is_tonearest()) return VERICULL_V5_E_INVALID;
    if (!evidence) return VERICULL_V5_E_NULL;
    const VericullV5StageEvidence ev = *evidence; /* snapshot: validated values are the used values */
    if (!vc5_evidence_valid(&ev)) return VERICULL_V5_E_INVALID;
    r->has_signed_exec_witness = ev.has_signed_exec_witness;
    memcpy(r->model_sha256, ev.model_sha256, VERICULL_V5_SHA256_LEN);
    memcpy(r->catalog_sha256, ev.catalog_sha256, VERICULL_V5_SHA256_LEN);
    memcpy(r->witness_digest_sha256, ev.witness_digest_sha256, VERICULL_V5_SHA256_LEN);

    uint64_t sweep_digest = 0ULL;
    int32_t failed_idx = -1;
    bool ambiguous = false;
    const int32_t passed = vc5_sweep_impl(haystack, haystack_len, lang_mode, claims, num_claims,
                                          r->matched_offsets, r->comment_shadow_offsets,
                                          &failed_idx, &sweep_digest, &ambiguous);
    if (passed < 0) return passed;
    r->lexer_ambiguous = ambiguous ? 1 : 0;
    r->claims_total = (int32_t)num_claims;
    r->claims_passed = passed;
    r->failed_claim_index = failed_idx;
    r->sweep_digest = sweep_digest;

    float tp_prob = 0.0f;
    int32_t router_act = 0;
    const int32_t g_rc = vericull_v5_gbdt_eval(trees, num_trees, base_score_logit, features, num_features,
                                               &tp_prob, &router_act);
    if (g_rc < 0) return g_rc;
    const uint32_t prob_bits = vc5_f32_to_u32(tp_prob);
    r->router_action = router_act;
    r->tp_probability = tp_prob;
    r->tp_probability_bits = prob_bits;

    float pat_score = 0.0f;
    int32_t pat_idx = -1, pat_ov = 0;
    const int32_t p_rc = vericull_v5_pattern_recall_ex(query_bytes, query_len, query_cwe_id, patterns,
                                                       num_patterns, &pat_score, &pat_idx, &pat_ov);
    if (p_rc < 0) return p_rc;
    r->top_pattern_score = pat_score;
    r->best_pattern_index = pat_idx;
    r->best_pattern_overlap = pat_ov;
    vc5_wilson_ci95_info(ev.repro_passes, ev.repro_attempts, &r->wilson_ci95_lower, &r->wilson_ci95_upper);

    /* Execution evidence counts only when it is authenticated or authentication is not required. */
    const bool witness_ok = (ev.flags & VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS) == 0u ||
                            ev.has_signed_exec_witness == 1;
    /* Only the five stage bits S0..S4 are defined; they are what is used and what is sealed. */
    const uint32_t eff_stage_mask = (uint32_t)ev.stage_mask & 0x1Fu;
    const int32_t mask = (int32_t)eff_stage_mask;
    const bool quorum = witness_ok && vericull_v5_wilson_quorum_exact(ev.repro_passes, ev.repro_attempts) == 1;
    const bool s3_q = witness_ok && ev.has_s3_passes == 1 &&
                      vericull_v5_wilson_quorum_exact(ev.s3_passes, ev.repro_attempts) == 1;
    const bool s4_q = witness_ok && ev.has_s4_passes == 1 &&
                      vericull_v5_wilson_quorum_exact(ev.s4_passes, ev.repro_attempts) == 1;
    r->s3_quorum_met = s3_q ? 1 : 0;
    r->s4_quorum_met = s4_q ? 1 : 0;

    /* Dynamic promotion needs a satisfied positive source anchor. */
    bool anchor = false;
    for (uint32_t c = 0u; c < num_claims && !anchor; ++c) {
        anchor = (claims[c].must_be_absent == 0 && claims[c].needle_len > 0u && r->matched_offsets[c] >= 0);
    }
    int32_t stage = -1;
    if (!witness_ok) stage = (mask & 1) ? 0 : -1; /* unauthenticated execution: at most S0 */
    else if ((mask & 16) && s4_q && anchor) stage = 4;
    else if ((mask & 8) && s3_q && anchor) stage = 3;
    else if ((mask & 4) || ((mask & 24) && ev.repro_passes > 0u)) stage = 2;
    else if (mask & 2) stage = 1;
    else if (mask & 1) stage = 0;
    const bool eff_q = (mask & 16) ? s4_q : ((mask & 8) ? s3_q : quorum);

    int32_t verdict = VERICULL_V5_VERDICT_QUARANTINED_HOLD;
    if (num_claims == 0u) {
        verdict = VERICULL_V5_VERDICT_CULLED_CLAIM;
        stage = -1;
    } else if (ambiguous) {
        stage = -1; /* unsupported input is held for review, never culled */
    } else if (failed_idx != -1 || passed < (int32_t)num_claims) {
        verdict = VERICULL_V5_VERDICT_CULLED_CLAIM;
        stage = -1;
    } else if (stage == 4) {
        verdict = VERICULL_V5_VERDICT_DETERMINISTIC_IMPACT;
    } else if (ev.repro_passes > 0u && stage >= 1) {
        verdict = VERICULL_V5_VERDICT_FLAKY_FAULT;
    } else if (ev.has_static_invariant != 0 && vc5_static_polarity_ok(claims, num_claims, haystack_len)) {
        verdict = VERICULL_V5_VERDICT_STATIC_INVARIANT;
    }
    r->verdict_state = verdict;
    r->highest_stage = stage;
    r->repro_quorum_met = eff_q ? 1 : 0;

    /* VCVD-500 seal: a SplitMix64 chain over the sweep digest, every decision field, the stage
     * evidence and the three host-supplied SHA-256 digests (four little-endian words each). */
    uint64_t seal = vc5_splitmix64(sweep_digest ^ VC5_SEAL_DOMAIN);
    seal = vc5_splitmix64(seal ^ vc5_pair(VERICULL_ABI_VERSION_500, ev.flags));
    seal = vc5_splitmix64(seal ^ vc5_pair((uint32_t)verdict, (uint32_t)router_act));
    seal = vc5_splitmix64(seal ^ vc5_pair((uint32_t)stage, eff_q ? 1u : 0u));
    seal = vc5_splitmix64(seal ^ vc5_pair(ev.repro_passes, ev.repro_attempts));
    seal = vc5_splitmix64(seal ^ vc5_pair(prob_bits, (uint32_t)pat_idx));
    seal = vc5_splitmix64(seal ^ vc5_pair(ev.s3_passes, ev.s4_passes));
    seal = vc5_splitmix64(seal ^ vc5_pair(eff_stage_mask,
        (uint32_t)ev.has_s3_passes | ((uint32_t)ev.has_s4_passes << 1) | ((uint32_t)ev.has_static_invariant << 2) |
        ((s3_q ? 1u : 0u) << 3) | ((s4_q ? 1u : 0u) << 4) | ((ambiguous ? 1u : 0u) << 5) |
        ((uint32_t)ev.has_signed_exec_witness << 6)));
    seal = vc5_splitmix64(seal ^ vc5_pair((uint32_t)passed, num_claims));
    for (uint32_t w = 0u; w < 4u; ++w) seal = vc5_splitmix64(seal ^ vc5_load_le64(r->model_sha256 + 8u * w));
    for (uint32_t w = 0u; w < 4u; ++w) seal = vc5_splitmix64(seal ^ vc5_load_le64(r->catalog_sha256 + 8u * w));
    for (uint32_t w = 0u; w < 4u; ++w) seal = vc5_splitmix64(seal ^ vc5_load_le64(r->witness_digest_sha256 + 8u * w));
    r->provenance_seal_hash = seal;
    return verdict;
}

#define VC5_CHECK(cond) do { ++check; if (!(cond)) return check; } while (0)

int32_t vericull_v5_selftest_bounds(void) {
    int32_t check = 0;
    static const uint8_t abc[3] = { 'a', 'b', 'c' };
    uint32_t bits = 0u;
    /* Remaining-length lookahead at the unsigned upper boundary. */
    VC5_CHECK(!vc5_has_bytes(0xFFFFFFFFu, 0xFFFFFFFFu, 2u));
    VC5_CHECK(vc5_has_bytes(0xFFFFFFFFu, 0xFFFFFFFFu, 0u));
    VC5_CHECK(vc5_has_bytes(0xFFFFFFFFu, 0xFFFFFFFEu, 1u));
    VC5_CHECK(!vc5_has_bytes(0xFFFFFFFFu, 0xFFFFFFFEu, 2u));
    VC5_CHECK(vc5_has_bytes(0xFFFFFFFFu, 0u, 0xFFFFFFFFu));
    VC5_CHECK(!vc5_has_bytes(5u, 6u, 0u) && vc5_has_bytes(5u, 5u, 0u) && !vc5_has_bytes(5u, 4u, 2u));
    /* A claim hint never selects TEXT or PYTHON_HASH; a trusted mode does. */
    VC5_CHECK(vc5_effective_lang(VERICULL_V5_LANG_AUTO, VERICULL_V5_LANG_TEXT) == VERICULL_V5_LANG_AUTO);
    VC5_CHECK(vc5_effective_lang(VERICULL_V5_LANG_AUTO, VERICULL_V5_LANG_PYTHON_HASH) == VERICULL_V5_LANG_AUTO);
    VC5_CHECK(vc5_effective_lang(VERICULL_V5_LANG_TEXT, VERICULL_V5_LANG_C) == VERICULL_V5_LANG_TEXT);
    VC5_CHECK(vc5_effective_lang(VERICULL_V5_LANG_PYTHON_HASH, VERICULL_V5_LANG_C) == VERICULL_V5_LANG_PYTHON_HASH);
    VC5_CHECK(vc5_effective_lang(VERICULL_V5_LANG_AUTO, VERICULL_V5_LANG_VERILOG) == VERICULL_V5_LANG_VERILOG);
    VC5_CHECK(vc5_effective_lang(99u, VERICULL_V5_LANG_GO) == VERICULL_V5_LANG_GO);
    /* Checked allocation refuses a size that would overflow. */
    VC5_CHECK(vc5_calloc(SIZE_MAX, 2u) == NULL);
    /* Exact Wilson quorum: 16 * 10^12 >= 3841458881296 * 4 holds, 4 * 10^12 does not. */
    VC5_CHECK(vericull_v5_wilson_quorum_exact(4u, 4u) == 1 && vericull_v5_wilson_quorum_exact(3u, 4u) == 0);
    VC5_CHECK(vericull_v5_wilson_quorum_exact(3u, 3u) == 0 && vericull_v5_wilson_quorum_exact(0u, 0u) == 0);
    VC5_CHECK(vericull_v5_wilson_quorum_exact(5u, 4u) == VERICULL_V5_E_INVALID);
    VC5_CHECK(vericull_v5_wilson_quorum_exact(1u, 100001u) == VERICULL_V5_E_INVALID);
    VC5_CHECK(vericull_v5_wilson_quorum_exact(50310u, 100000u) == 1 && vericull_v5_wilson_quorum_exact(50309u, 100000u) == 0);
    /* Deterministic arithmetic anchors. */
    VC5_CHECK(vc5_f64_to_u64(vericull_v5_exp_f64_det(0.0)) == 0x3FF0000000000000ULL);
    VC5_CHECK(vericull_v5_exp_f64_det(-745.0) == 0.0 && !vc5_f64_isfinite(vericull_v5_exp_f64_det(709.78)));
    VC5_CHECK(vericull_v5_sigmoid_det_f32(0.0f, &bits) == 0.5f && bits == 0x3F000000u);
    VC5_CHECK(vericull_v5_sigmoid_det_f32(-88.0f, &bits) == 0.0f && bits == 0u);
    VC5_CHECK(vericull_v5_sigmoid_det_f32(88.0f, &bits) == 1.0f && bits == 0x3F800000u);
    (void)vericull_v5_sigmoid_det_f32(vc5_u32_to_f32(0x7F800000u), &bits);
    VC5_CHECK(bits == 0x7FC00000u);
    (void)vericull_v5_sigmoid_det_f32(8.5f, &bits); /* inside the true clamp, outside an early one */
    VC5_CHECK(bits != 0x3F800000u);
    VC5_CHECK(vc5_sqrt_f64_det(4.0) == 2.0 && vc5_f32_to_u32((float)vc5_sqrt_f64_det(2.0)) == 0x3FB504F3u);
    VC5_CHECK(vc5_ln_f64_det(1.0) == 0.0 && vc5_f32_to_u32((float)vc5_ln_f64_det(2.0)) == 0x3F317218u);
    VC5_CHECK(vc5_fnv1a64(abc, 3u) == 0xe71fa2190541574bULL && vc5_fnv1a64(abc, 0u) == VC5_FNV_OFFSET);
    VC5_CHECK(vc5_splitmix64(0ULL) == 0xe220a8397b1dcdafULL);
    return 0;
}
