/*
 * asan_boundary_harness.c - Pure C11 ASan+UBSan boundary harness linked against unmodified vericull_core.cpp
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Exercises 2,048 deterministic seeded boundary & adversarial vectors directly against the
 * unmodified C++17 native engine (vericull_core.cpp) compiled with:
 *   -fsanitize=address,undefined -fno-sanitize-recover=undefined -O1 -g
 *
 * Every contract violation aborts non-zero; R3-15 disconnected-node refusal is explicitly asserted
 * so the fault-injection negative control in tools/run_formal_verify.py proves live sensitivity.
 */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vericull_core.h"

static uint64_t g_checks = 0ULL;
static uint64_t g_vectors = 0ULL;

static void vc_fail(const char *msg, int line) {
    fprintf(stderr, "ASAN_HARNESS_FAIL line=%d: %s\n", line, msg);
    exit(1);
}

#define CHECK(cond, msg) do { ++g_checks; if (!(cond)) vc_fail((msg), __LINE__); } while (0)

static uint64_t rng_state = 0x5645524943554C34ULL;

static uint64_t next_u64(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * 2685821657736338717ULL;
}

static uint32_t next_u32(void) {
    return (uint32_t)(next_u64() >> 32);
}

static VericullClaim make_claim(const char *needle, uint32_t start, uint32_t end,
                                int32_t absent, uint32_t hint) {
    VericullClaim cl;
    memset(&cl, 0, sizeof(cl));
    size_t nlen = strlen(needle);
    if (nlen > 63u) nlen = 63u;
    memcpy(cl.needle, needle, nlen);
    cl.needle_len = (uint32_t)nlen;
    cl.span_start = start;
    cl.span_end = end;
    cl.must_be_absent = absent;
    cl.lang_hint = hint;
    cl.magic = VERICULL_NEEDLE_MAGIC;
    return cl;
}

static VericullGBDTTree make_single_leaf_tree(float w) {
    VericullGBDTTree t;
    memset(&t, 0, sizeof(t));
    t.num_nodes = 1;
    t.left_children[0] = -1;
    t.right_children[0] = -1;
    t.base_weights[0] = w;
    return t;
}

static VericullGBDTTree make_valid_3node_tree(int32_t feat, float thr, float wl, float wr) {
    VericullGBDTTree t;
    memset(&t, 0, sizeof(t));
    t.num_nodes = 3;
    t.split_indices[0] = feat;
    t.split_conditions[0] = thr;
    t.left_children[0] = 1;
    t.right_children[0] = 2;
    t.left_children[1] = -1;
    t.right_children[1] = -1;
    t.base_weights[1] = wl;
    t.left_children[2] = -1;
    t.right_children[2] = -1;
    t.base_weights[2] = wr;
    return t;
}

static void run_api_and_selftest_guards(void) {
    CHECK(vericull_abi_version() == VERICULL_ABI_VERSION_402, "abi version must be 402");
    CHECK(vericull_selftest_bounds() == 0, "vericull_selftest_bounds must return 0");

    /* NULL & length-cap checks on lex_inspect_ex */
    VericullLexStats st;
    CHECK(vericull_lex_inspect_ex(NULL, 1u, 0u, &st) == VERICULL_E_NULL, "lex NULL haystack nonzero len");
    CHECK(vericull_lex_inspect_ex((const uint8_t *)"x", 1u, 0u, NULL) == VERICULL_E_NULL, "lex NULL stats");
    CHECK(vericull_lex_inspect_ex((const uint8_t *)"x", VERICULL_MAX_HAYSTACK_LEN + 1u, 0u, &st) == VERICULL_E_LENGTH,
          "lex over-cap length");
    CHECK(vericull_lex_inspect_ex(NULL, 0u, VERICULL_LANG_TEXT, &st) == VERICULL_OK, "lex empty buffer");
    CHECK(st.total_bytes == 0u && st.line_count == 0u, "lex empty stats");

    /* Sweep NULL / length / descriptor guards */
    VericullClaim cl = make_claim("sink", 0u, 0u, 0, VERICULL_LANG_AUTO);
    int32_t matched[2], shadow[2], failed = -9;
    uint64_t digest = 0ULL;
    uint32_t flags = 0u;
    CHECK(vericull_aho_corasick_sweep_ex((const uint8_t *)"sink", 4u, 0u, &cl, 1u,
                                         matched, shadow, &failed, &digest, NULL) == VERICULL_E_NULL,
          "sweep_ex NULL out_flags");
    CHECK(vericull_aho_corasick_sweep_ex((const uint8_t *)"sink", VERICULL_MAX_HAYSTACK_LEN + 1u, 0u, &cl, 1u,
                                         matched, shadow, &failed, &digest, &flags) == VERICULL_E_LENGTH,
          "sweep_ex over-cap haystack");
    CHECK(vericull_aho_corasick_sweep_ex((const uint8_t *)"sink", 4u, 0u, &cl, VERICULL_MAX_CLAIMS + 1u,
                                         matched, shadow, &failed, &digest, &flags) == VERICULL_E_INVALID,
          "sweep_ex over-cap claims");
    cl.magic = 0x12345678u;
    CHECK(vericull_aho_corasick_sweep_ex((const uint8_t *)"sink", 4u, 0u, &cl, 1u,
                                         matched, shadow, &failed, &digest, &flags) == VERICULL_E_INVALID,
          "sweep_ex bad magic");

    /* Untrusted claim_hint = TEXT (7) must NOT bypass line comments */
    const char *commented = "// sink\n";
    VericullClaim text_hint = make_claim("sink", 0u, 0u, 0, VERICULL_LANG_TEXT);
    int32_t p_untrusted = vericull_aho_corasick_sweep_ex(
        (const uint8_t *)commented, (uint32_t)strlen(commented), VERICULL_LANG_AUTO,
        &text_hint, 1u, matched, shadow, &failed, &digest, &flags);
    CHECK(p_untrusted == 0 && matched[0] == -1 && shadow[0] == 3,
          "untrusted claim lang_hint TEXT must not disable // comments");

    /* Trusted lang_mode = TEXT (7) treats // as active record text */
    int32_t p_trusted = vericull_aho_corasick_sweep_ex(
        (const uint8_t *)commented, (uint32_t)strlen(commented), VERICULL_LANG_TEXT,
        &text_hint, 1u, matched, shadow, &failed, &digest, &flags);
    CHECK(p_trusted == 1 && matched[0] == 3, "trusted TEXT mode matches after //");

    /* Ambiguous JS template regex '/' held in ABI 402, E_AMBIGUOUS in ABI 401 */
    const char *ambig = "`prefix ${a / b} sink`";
    VericullClaim pos = make_claim("sink", 0u, 0u, 0, VERICULL_LANG_TS_JS);
    int32_t rc401 = vericull_aho_corasick_sweep(
        (const uint8_t *)ambig, (uint32_t)strlen(ambig), &pos, 1u,
        matched, shadow, &failed, &digest);
    CHECK(rc401 == VERICULL_E_AMBIGUOUS, "ABI 401 sweep returns E_AMBIGUOUS on regex in template");
    int32_t rc402 = vericull_aho_corasick_sweep_ex(
        (const uint8_t *)ambig, (uint32_t)strlen(ambig), VERICULL_LANG_TS_JS, &pos, 1u,
        matched, shadow, &failed, &digest, &flags);
    CHECK(rc402 == 0 && (flags & VERICULL_SWEEP_FLAG_LEXER_AMBIGUOUS) != 0u,
          "ABI 402 sweep_ex sets LEXER_AMBIGUOUS flag and returns 0 passed");

    /* Pattern recall guards (C3) */
    float pscore = -1.0f;
    int32_t pidx = -9, pov = -9;
    VericullPatternItem bad_pat;
    memset(&bad_pat, 0, sizeof(bad_pat));
    bad_pat.scope = 4u;
    CHECK(vericull_pattern_recall_ex((const uint8_t *)"alpha", 5u, 787u, &bad_pat, 1u,
                                     &pscore, &pidx, &pov) == VERICULL_E_INVALID,
          "recall invalid scope > 3");
    bad_pat.scope = 2u;
    bad_pat.token_count = VERICULL_MAX_PATTERN_TOKEN_COUNT + 1u;
    CHECK(vericull_pattern_recall_ex((const uint8_t *)"alpha", 5u, 787u, &bad_pat, 1u,
                                     &pscore, &pidx, &pov) == VERICULL_E_INVALID,
          "recall invalid token_count");
    bad_pat.token_count = 10u;
    CHECK(vericull_pattern_recall_ex((const uint8_t *)"alpha", 5u, 787u, &bad_pat, VERICULL_MAX_PATTERNS + 1u,
                                     &pscore, &pidx, &pov) == VERICULL_E_LENGTH,
          "recall over-cap num_patterns");
    CHECK(vericull_pattern_recall_ex((const uint8_t *)"alpha", VERICULL_MAX_HAYSTACK_LEN + 1u, 787u, &bad_pat, 1u,
                                     &pscore, &pidx, &pov) == VERICULL_E_LENGTH,
          "recall over-cap query_len");
}

static void run_gbdt_r3_15_and_vc_r02_guards(void) {
    float feats[VERICULL_NUM_FEATURES];
    for (int i = 0; i < VERICULL_NUM_FEATURES; ++i) feats[i] = 0.25f;
    float prob = -1.0f;
    int32_t act = -1;

    /* R3-15 disconnected unreachable component (explicit negative control target!) */
    VericullGBDTTree disc;
    memset(&disc, 0, sizeof(disc));
    disc.num_nodes = 3;
    disc.left_children[0] = -1;
    disc.right_children[0] = -1;
    disc.base_weights[0] = 0.5f;
    /* Disconnected 2-node cycle at indices 1 and 2 */
    disc.split_indices[1] = 0;
    disc.split_conditions[1] = 0.5f;
    disc.left_children[1] = 2;
    disc.right_children[1] = 2;
    disc.split_indices[2] = 0;
    disc.split_conditions[2] = 0.5f;
    disc.left_children[2] = 1;
    disc.right_children[2] = 1;
    CHECK(vericull_gbdt_eval(&disc, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &prob, &act) == VERICULL_E_INVALID,
          "R3-15 disconnected unreachable component must return VERICULL_E_INVALID");

    /* Also disconnected acyclic leaves at indices 1 and 2 */
    VericullGBDTTree disc_leaf;
    memset(&disc_leaf, 0, sizeof(disc_leaf));
    disc_leaf.num_nodes = 2;
    disc_leaf.left_children[0] = -1;
    disc_leaf.right_children[0] = -1;
    disc_leaf.base_weights[0] = 0.1f;
    disc_leaf.left_children[1] = -1;
    disc_leaf.right_children[1] = -1;
    disc_leaf.base_weights[1] = 0.2f;
    CHECK(vericull_gbdt_eval(&disc_leaf, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &prob, &act) == VERICULL_E_INVALID,
          "R3-15 disconnected leaf must return VERICULL_E_INVALID");

    /* Shared-node DAG (diamond) */
    VericullGBDTTree dag = make_valid_3node_tree(0, 0.5f, -0.5f, 0.5f);
    dag.right_children[0] = 1; /* both children point to node 1 */
    CHECK(vericull_gbdt_eval(&dag, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &prob, &act) == VERICULL_E_INVALID,
          "shared-node DAG must return VERICULL_E_INVALID");

    /* Direct cycle */
    VericullGBDTTree cyc = make_valid_3node_tree(0, 0.5f, -0.5f, 0.5f);
    cyc.left_children[1] = 0;
    cyc.right_children[1] = 2;
    CHECK(vericull_gbdt_eval(&cyc, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &prob, &act) == VERICULL_E_INVALID,
          "cyclic GBDT must return VERICULL_E_INVALID");

    /* NaN / Inf base logit, feature, split condition, leaf weight */
    VericullGBDTTree valid = make_valid_3node_tree(0, 0.5f, -1.5f, 1.5f);
    CHECK(vericull_gbdt_eval(&valid, 1u, NAN, feats, VERICULL_NUM_FEATURES, &prob, &act) == VERICULL_E_INVALID,
          "NaN base_score_logit");
    CHECK(vericull_gbdt_eval(&valid, 1u, INFINITY, feats, VERICULL_NUM_FEATURES, &prob, &act) == VERICULL_E_INVALID,
          "+Inf base_score_logit");
    feats[7] = -INFINITY;
    CHECK(vericull_gbdt_eval(&valid, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &prob, &act) == VERICULL_E_INVALID,
          "-Inf feature");
    feats[7] = 0.25f;
    VericullGBDTTree nan_thr = valid;
    nan_thr.split_conditions[0] = NAN;
    CHECK(vericull_gbdt_eval(&nan_thr, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &prob, &act) == VERICULL_E_INVALID,
          "NaN split condition");
    VericullGBDTTree inf_w = valid;
    inf_w.base_weights[2] = INFINITY;
    CHECK(vericull_gbdt_eval(&inf_w, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &prob, &act) == VERICULL_E_INVALID,
          "Inf unvisited leaf weight must still be rejected");
}

static void run_adjudicate_402_boundary_guards(void) {
    const char *src = "int f(char *p) { memcpy(p, src, n); return 0; }\n";
    VericullClaim pos = make_claim("memcpy", 0u, 0u, 0, VERICULL_LANG_C);
    VericullClaim neg = make_claim("bounds_guard", 0u, 0u, 1, VERICULL_LANG_C);
    VericullClaim both[2] = {pos, neg};
    VericullGBDTTree tree = make_single_leaf_tree(1.2f);
    float feats[VERICULL_NUM_FEATURES];
    for (int i = 0; i < VERICULL_NUM_FEATURES; ++i) feats[i] = 0.0f;
    VericullReport402 rep;
    VericullStageEvidence ev;

    /* Valid S4 4/4 quorum -> DETERMINISTIC_IMPACT */
    memset(&ev, 0, sizeof(ev));
    ev.repro_passes = 4u;
    ev.repro_attempts = 4u;
    ev.s3_passes = 4u;
    ev.s4_passes = 4u;
    ev.has_s3_passes = 1;
    ev.has_s4_passes = 1;
    ev.stage_mask = 0x1F;
    int32_t rc = vericull_adjudicate_402((const uint8_t *)src, (uint32_t)strlen(src), VERICULL_LANG_C,
                                         both, 2u, &tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES,
                                         (const uint8_t *)"memcpy", 6u, 787u, NULL, 0u, &ev, &rep);
    CHECK(rc == VERICULL_VERDICT_DETERMINISTIC_IMPACT && rep.base.highest_stage == 4 && rep.s4_quorum_met == 1,
          "4/4 S4 with positive anchor must reach DETERMINISTIC_IMPACT");

    /* 3/4 Wilson cliff -> FLAKY_FAULT, capped at S2 */
    ev.repro_passes = 3u;
    ev.s3_passes = 3u;
    ev.s4_passes = 3u;
    rc = vericull_adjudicate_402((const uint8_t *)src, (uint32_t)strlen(src), VERICULL_LANG_C,
                                 both, 2u, &tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES,
                                 (const uint8_t *)"memcpy", 6u, 787u, NULL, 0u, &ev, &rep);
    CHECK(rc == VERICULL_VERDICT_FLAKY_FAULT && rep.base.highest_stage == 2 && rep.s4_quorum_met == 0,
          "3/4 must cap at S2 FLAKY_FAULT");

    /* Absence-only claims cannot promote to S3/S4 in ABI 402 issuance */
    ev.repro_passes = 4u;
    ev.s3_passes = 4u;
    ev.s4_passes = 4u;
    rc = vericull_adjudicate_402((const uint8_t *)src, (uint32_t)strlen(src), VERICULL_LANG_C,
                                 &neg, 1u, &tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES,
                                 (const uint8_t *)"memcpy", 6u, 787u, NULL, 0u, &ev, &rep);
    CHECK(rc == VERICULL_VERDICT_FLAKY_FAULT && rep.base.highest_stage == 2,
          "absence-only claims must stay capped at S2");

    /* Invalid stage evidence combinations */
    ev.repro_passes = 5u;
    ev.repro_attempts = 4u;
    CHECK(vericull_adjudicate_402((const uint8_t *)src, (uint32_t)strlen(src), VERICULL_LANG_C,
                                  both, 2u, &tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES,
                                  NULL, 0u, 0u, NULL, 0u, &ev, &rep) == VERICULL_E_INVALID,
          "passes > attempts must return E_INVALID");
    ev.repro_passes = 4u;
    ev.repro_attempts = VERICULL_MAX_TRIAL_COUNT + 1u;
    CHECK(vericull_adjudicate_402((const uint8_t *)src, (uint32_t)strlen(src), VERICULL_LANG_C,
                                  both, 2u, &tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES,
                                  NULL, 0u, 0u, NULL, 0u, &ev, &rep) == VERICULL_E_INVALID,
          "attempts > MAX_TRIAL_COUNT must return E_INVALID");
    ev.repro_attempts = 4u;
    ev.has_s4_passes = 0;
    ev.s4_passes = 1u;
    CHECK(vericull_adjudicate_402((const uint8_t *)src, (uint32_t)strlen(src), VERICULL_LANG_C,
                                  both, 2u, &tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES,
                                  NULL, 0u, 0u, NULL, 0u, &ev, &rep) == VERICULL_E_INVALID,
          "has_s4_passes==0 with nonzero s4_passes must return E_INVALID");
    ev.has_s4_passes = 1;
    ev.s3_passes = 2u;
    ev.s4_passes = 3u;
    CHECK(vericull_adjudicate_402((const uint8_t *)src, (uint32_t)strlen(src), VERICULL_LANG_C,
                                  both, 2u, &tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES,
                                  NULL, 0u, 0u, NULL, 0u, &ev, &rep) == VERICULL_E_INVALID,
          "s4_passes > s3_passes must return E_INVALID");
    ev.s3_passes = 4u;
    ev.s4_passes = 4u;
    ev.flags = 2u;
    CHECK(vericull_adjudicate_402((const uint8_t *)src, (uint32_t)strlen(src), VERICULL_LANG_C,
                                  both, 2u, &tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES,
                                  NULL, 0u, 0u, NULL, 0u, &ev, &rep) == VERICULL_E_INVALID,
          "unknown flags bit must return E_INVALID");
}

static void run_2048_seeded_vectors(void) {
    static const char *FRAGMENTS[] = {
        "//", "/*", "*/", "\\\n", "\\\r\n", "\"", "'", "`", "${", "}", "{",
        "r#\"", "\"#", "r###\"", "\"###", "R\"d(", ")d\"", "\\esc/*", " / ",
        "\xE2\x80\xA8", "\xE2\x80\xA9", "sink", "guard", "'a ", "`ifdef ", "\0", "a", "\n"
    };
    const uint32_t nfrags = (uint32_t)(sizeof(FRAGMENTS) / sizeof(FRAGMENTS[0]));
    uint8_t buf[512];
    float feats[VERICULL_NUM_FEATURES];

    for (uint32_t v = 0u; v < 2048u; ++v) {
        ++g_vectors;
        uint32_t len = 0u;
        uint32_t pieces = 1u + (next_u32() % 28u);
        for (uint32_t p = 0u; p < pieces && len + 16u < sizeof(buf); ++p) {
            uint32_t choice = next_u32() % (nfrags + 2u);
            if (choice < nfrags) {
                const char *f = FRAGMENTS[choice];
                size_t fl = (choice == 25u) ? 1u : strlen(f);
                memcpy(buf + len, f, fl);
                len += (uint32_t)fl;
            } else {
                buf[len++] = (uint8_t)(next_u32() & 0xFFu);
            }
        }
        uint32_t lang_mode = (v % 10u < 8u) ? (v % 8u) : (8u + (next_u32() % 100u));
        uint32_t claim_hint = next_u32() % 10u;

        VericullLexStats st;
        int32_t lrc = vericull_lex_inspect_ex(buf, len, lang_mode, &st);
        CHECK(lrc == VERICULL_OK, "seeded lex_inspect_ex must succeed");
        CHECK(st.total_bytes == len, "lex total_bytes invariant");
        CHECK((uint64_t)st.code_bytes + (uint64_t)st.comment_bytes + (uint64_t)st.literal_bytes == (uint64_t)len,
              "lex byte partition invariant");

        VericullClaim claims[2];
        claims[0] = make_claim("sink", 0u, (next_u32() & 1u) ? 0u : (next_u32() % (len + 8u)), 0, claim_hint);
        claims[1] = make_claim("guard", next_u32() % (len + 4u), (next_u32() & 1u) ? 0u : len, 1, claim_hint);

        int32_t matched[2], shadow[2], failed = -9;
        uint64_t digest = 0ULL;
        uint32_t flags = 0u;
        int32_t passed = vericull_aho_corasick_sweep_ex(buf, len, lang_mode, claims, 2u,
                                                        matched, shadow, &failed, &digest, &flags);
        CHECK(passed >= 0 && passed <= 2, "seeded sweep_ex passed range");
        if (flags & VERICULL_SWEEP_FLAG_LEXER_AMBIGUOUS) {
            CHECK(passed == 0, "ambiguous sweep must pass 0 claims");
        }
        if (passed == 2) {
            CHECK(failed == -1, "all passed => failed_index == -1");
        } else {
            CHECK(failed >= 0 && failed < 2, "not all passed => failed_index in [0,1]");
        }

        /* Seeded valid GBDT + adjudication 402 */
        for (int f = 0; f < VERICULL_NUM_FEATURES; ++f) {
            feats[f] = ((float)(int32_t)(next_u32() % 2001u) - 1000.0f) * 0.01f;
        }
        float wl = ((float)(int32_t)(next_u32() % 401u) - 200.0f) * 0.02f;
        float wr = ((float)(int32_t)(next_u32() % 401u) - 200.0f) * 0.02f;
        VericullGBDTTree tree = make_valid_3node_tree((int32_t)(v % VERICULL_NUM_FEATURES), 0.0f, wl, wr);
        float prob = -1.0f;
        int32_t act = -1;
        int32_t grc = vericull_gbdt_eval(&tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &prob, &act);
        CHECK(grc >= 0 && grc <= 2 && grc == act, "seeded gbdt return equals router_action");
        CHECK(isfinite(prob) && prob >= 0.0f && prob <= 1.0f, "seeded gbdt probability in [0,1]");
        if (prob >= 0.70f) CHECK(act == VERICULL_ACTION_ESCALATE, "action band >= 0.70");
        else if (prob >= 0.30f) CHECK(act == VERICULL_ACTION_QUARANTINE, "action band 0.30..0.70");
        else CHECK(act == VERICULL_ACTION_CULL, "action band < 0.30");

        VericullStageEvidence ev;
        memset(&ev, 0, sizeof(ev));
        ev.repro_attempts = next_u32() % 12u;
        ev.repro_passes = (ev.repro_attempts == 0u) ? 0u : (next_u32() % (ev.repro_attempts + 1u));
        ev.has_s3_passes = (int32_t)(next_u32() & 1u);
        ev.has_s4_passes = (int32_t)(next_u32() & 1u);
        ev.s3_passes = ev.has_s3_passes ? (ev.repro_passes ? (next_u32() % (ev.repro_passes + 1u)) : 0u) : 0u;
        uint32_t s4_cap = ev.has_s3_passes ? ev.s3_passes : ev.repro_passes;
        ev.s4_passes = ev.has_s4_passes ? (s4_cap ? (next_u32() % (s4_cap + 1u)) : 0u) : 0u;
        ev.has_static_invariant = (int32_t)(next_u32() & 1u);
        ev.stage_mask = (int32_t)(next_u32() & 0x1Fu);

        VericullReport402 rep;
        int32_t arc = vericull_adjudicate_402(buf, len, lang_mode, claims, 2u,
                                              &tree, 1u, 0.0f, feats, VERICULL_NUM_FEATURES,
                                              buf, len, 787u, NULL, 0u, &ev, &rep);
        CHECK(arc >= 0 && arc <= 4 && arc == rep.base.verdict_state, "seeded adjudicate_402 verdict range");
        CHECK(rep.base.magic == VERICULL_VERDICT_MAGIC, "report magic VCVD");
        if (rep.lexer_ambiguous) {
            CHECK(arc == VERICULL_VERDICT_QUARANTINED_HOLD && rep.base.highest_stage == -1,
                  "ambiguous ABI 402 verdict must be QUARANTINED_HOLD with stage -1");
        }
        if (ev.repro_attempts < 4u) {
            CHECK(rep.s3_quorum_met == 0 && rep.s4_quorum_met == 0 &&
                  arc != VERICULL_VERDICT_DETERMINISTIC_IMPACT,
                  "attempts < 4 can never certify S3/S4 or DETERMINISTIC_IMPACT");
        }
    }
}

int main(void) {
    run_api_and_selftest_guards();
    run_gbdt_r3_15_and_vc_r02_guards();
    run_adjudicate_402_boundary_guards();
    run_2048_seeded_vectors();
    printf("{\"status\":\"PASS\",\"vectors\":%llu,\"assertions\":%llu,\"abi_version\":%u}\n",
           (unsigned long long)g_vectors, (unsigned long long)g_checks, vericull_abi_version());
    return 0;
}
