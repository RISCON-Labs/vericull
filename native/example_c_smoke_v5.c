/*
 * example_c_smoke_v5.c - C11 smoke test for libvericull_core_v5 (ABI 500).
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 */

#include <fenv.h>
#include <stdio.h>
#include <string.h>
#include "vericull_core_v5.h"
#if defined(__clang__) /* the smoke test only (never the library) changes the rounding mode */
#pragma STDC FENV_ACCESS ON
#endif
static int g_fail = 0;
#define EXPECT(cond) do { if (!(cond)) { ++g_fail; printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static VericullV5Claim mk_claim(const char* needle, int32_t must_be_absent, uint32_t lang_hint) {
    VericullV5Claim c;
    memset(&c, 0, sizeof c);
    c.needle_len = (uint32_t)strlen(needle);
    memcpy(c.needle, needle, c.needle_len);
    c.must_be_absent = must_be_absent;
    c.lang_hint = lang_hint;
    c.magic = VERICULL_V5_NEEDLE_MAGIC;
    return c;
}

static void set_stump(VericullV5GBDTTree* t, int32_t feat, float cond, float wl, float wr) {
    memset(t, 0, sizeof *t);
    t->num_nodes = 3;
    t->split_indices[0] = feat;
    t->split_conditions[0] = cond;
    t->left_children[0] = 1; t->right_children[0] = 2;
    t->left_children[1] = t->right_children[1] = t->left_children[2] = t->right_children[2] = -1;
    t->base_weights[1] = wl; t->base_weights[2] = wr;
}

static void test_wilson(void) {
    /* LIM-07: pairs on which the ABI 402 binary32 gate and exact arithmetic disagree
     * (public/audit/formal-verification-report.json). ABI 500 returns the exact answer. */
    EXPECT(vericull_v5_wilson_quorum_exact(2925u, 5702u) == 1);
    EXPECT(vericull_v5_wilson_quorum_exact(4645u, 9103u) == 1);
    EXPECT(vericull_v5_wilson_quorum_exact(3802u, 7435u) == 0);
    EXPECT(vericull_v5_wilson_quorum_exact(50020u, 99422u) == 0);
    /* Small boundary: n = 19 needs (2k - 19)^2 >= ceil(72.99) = 73, i.e. k >= 14. */
    EXPECT(vericull_v5_wilson_quorum_exact(14u, 19u) == 1);
    EXPECT(vericull_v5_wilson_quorum_exact(13u, 19u) == 0);
    EXPECT(vericull_v5_wilson_quorum_exact(4u, 4u) == 1 && vericull_v5_wilson_quorum_exact(3u, 3u) == 0);
    EXPECT(vericull_v5_wilson_quorum_exact(100000u, 100000u) == 1);
    EXPECT(vericull_v5_wilson_quorum_exact(2u, 1u) == VERICULL_V5_E_INVALID);
    EXPECT(vericull_v5_wilson_quorum_exact(0u, 100001u) == VERICULL_V5_E_INVALID);
}

static void test_gbdt(VericullV5GBDTTree* trees, const float* feats) {
    float prob = -1.0f;
    int32_t action = -1;
    uint32_t bits = 0u;
    /* RT-05-15: logit -1.2196389f. Binary64 exp rounded once gives 1047099605 (Python/JS);
     * the ABI 402 host expf gave 1047099603 (LIM-08). */
    EXPECT(vericull_v5_gbdt_eval(trees, 2u, 0.0f, feats, 4u, &prob, &action) == VERICULL_V5_ACTION_CULL);
    memcpy(&bits, &prob, sizeof bits);
    EXPECT(bits == 1047099605u);
    (void)vericull_v5_sigmoid_det_f32(-0.7317799925804138f + -0.48785895109176636f, &bits);
    EXPECT(bits == 1047099605u);
    EXPECT(vericull_v5_sigmoid_det_f32(0.0f, &bits) == 0.5f && bits == 0x3F000000u);
    EXPECT(vericull_v5_sigmoid_det_f32(-88.0f, NULL) == 0.0f && vericull_v5_sigmoid_det_f32(88.0f, NULL) == 1.0f);
    const double e1 = vericull_v5_exp_f64_det(1.0);
    EXPECT(e1 > 2.718281828459 && e1 < 2.718281828460);

    /* Disconnected component: node 0 is a valid leaf, nodes 1 and 2 point at each other. */
    VericullV5GBDTTree bad;
    memset(&bad, 0, sizeof bad);
    bad.num_nodes = 3; bad.left_children[0] = bad.right_children[0] = -1;
    bad.left_children[1] = bad.right_children[1] = 2; bad.left_children[2] = bad.right_children[2] = 1;
    EXPECT(vericull_v5_gbdt_eval(&bad, 1u, 0.0f, feats, 4u, &prob, &action) == VERICULL_V5_E_INVALID);
    /* A later invalid tree rejects the model before any tree is evaluated. */
    VericullV5GBDTTree two[2] = { trees[0], bad };
    EXPECT(vericull_v5_gbdt_eval(two, 2u, 0.0f, feats, 4u, &prob, &action) == VERICULL_V5_E_INVALID);
    /* Binary32 logit overflow is a precision loss, not a saturated score. */
    set_stump(&two[0], 0, 0.9f, 3.0e38f, 3.0e38f);
    set_stump(&two[1], 0, 0.9f, 3.0e38f, 3.0e38f);
    EXPECT(vericull_v5_gbdt_eval(two, 2u, 0.0f, feats, 4u, &prob, &action) == VERICULL_V5_E_PRECISION_LOSS);
    EXPECT(vericull_v5_gbdt_eval(trees, 2u, 0.0f, NULL, 4u, &prob, &action) == VERICULL_V5_E_NULL);
}

static void test_lexer(void) {
    static const char py[] = "x = 1  # token_secret\ny = token_live\ns = 'token_str'  # '\nd = \"\"\"doc # token_doc\n\"\"\"\n";
    const uint32_t py_len = (uint32_t)(sizeof py - 1u);
    VericullV5LexStats st;
    int32_t off[4], shadow[4], failed = 0;
    uint64_t digest = 0u;
    uint32_t flags = 99u;
    EXPECT(vericull_v5_lex_inspect_ex((const uint8_t*)py, py_len, VERICULL_V5_LANG_PYTHON_HASH, &st) == VERICULL_V5_OK);
    EXPECT(st.total_bytes == py_len && st.comment_bytes == 14u + 3u && st.line_count == 6u);
    EXPECT(st.code_bytes + st.comment_bytes + st.literal_bytes == st.total_bytes);
    EXPECT(st.literal_bytes == 11u + 22u);

    VericullV5Claim cl[4];
    cl[0] = mk_claim("token_secret", 0, 0u); /* only inside a `#` comment */
    cl[1] = mk_claim("token_live", 0, 0u);   /* active code */
    cl[2] = mk_claim("token_str", 0, 0u);    /* only inside a literal */
    cl[3] = mk_claim("token_doc", 1, 0u);    /* absence claim: a literal match still fails it */
    int32_t rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)py, py_len, VERICULL_V5_LANG_PYTHON_HASH,
                                                   cl, 4u, off, shadow, &failed, &digest, &flags);
    EXPECT(rc == 1 && failed == 0 && flags == 0u);
    EXPECT(off[0] == -1 && shadow[0] == 9 && off[1] == 26 && off[2] == -1 && shadow[2] == 42 && off[3] >= 0);

    /* As C the `#` is not a comment, so the same claim anchors. */
    const uint64_t py_digest = digest;
    rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)py, py_len, VERICULL_V5_LANG_C,
                                           cl, 2u, off, shadow, &failed, &digest, &flags);
    EXPECT(rc == 2 && failed == -1 && off[0] == 9 && digest != py_digest);
    /* A claim hint cannot select PYTHON_HASH or TEXT: hint 8 under AUTO stays AUTO. Under AUTO no
     * grammar was selected, so a needle that occurs in the buffer is held, not decided (v5.0.1). */
    cl[0].lang_hint = VERICULL_V5_LANG_PYTHON_HASH;
    rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)py, py_len, VERICULL_V5_LANG_AUTO,
                                           cl, 1u, off, shadow, &failed, &digest, &flags);
    EXPECT(rc == 0 && failed == 0 && off[0] == -1 && flags == VERICULL_V5_SWEEP_FLAG_LEXER_AMBIGUOUS);
    /* A needle that occurs nowhere is still decided under AUTO: the positive claim fails, the absence claim holds. */
    cl[0] = mk_claim("no_such_bytes", 0, 0u); cl[1] = mk_claim("no_such_bytes", 1, 0u);
    rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)py, py_len, VERICULL_V5_LANG_AUTO,
                                           cl, 2u, off, shadow, &failed, &digest, &flags);
    EXPECT(rc == 1 && failed == 0 && flags == 0u);

    /* C comments, TEXT records and the JS regex/division ambiguity. */
    static const char c_src[] = "int a; // memcpy(\n/* memcpy( */ memcpy(d, s, n);\n";
    cl[0] = mk_claim("memcpy(", 0, VERICULL_V5_LANG_C);
    rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)c_src, (uint32_t)(sizeof c_src - 1u), VERICULL_V5_LANG_AUTO,
                                           cl, 1u, off, shadow, &failed, &digest, &flags);
    EXPECT(rc == 1 && off[0] == 32 && shadow[0] == 10);
    static const char rec[] = "url http://h/p // memcpy( kept /* memcpy( */ end";
    rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)rec, (uint32_t)(sizeof rec - 1u), VERICULL_V5_LANG_TEXT,
                                           cl, 1u, off, shadow, &failed, &digest, &flags);
    EXPECT(rc == 1 && off[0] == 18);
    static const char js[] = "const s = `${a / b}`; memcpy(x);";
    rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)js, (uint32_t)(sizeof js - 1u), VERICULL_V5_LANG_TS_JS,
                                           cl, 1u, off, shadow, &failed, &digest, &flags);
    EXPECT(rc == 0 && failed == 0 && flags == VERICULL_V5_SWEEP_FLAG_LEXER_AMBIGUOUS);
    rc = vericull_v5_aho_corasick_sweep_ex(NULL, 0u, 0u, NULL, 0u, NULL, NULL, &failed, &digest, &flags);
    EXPECT(rc == 0 && failed == 0);
    cl[0].magic = 0u;
    rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)js, 4u, 0u, cl, 1u, off, shadow, &failed, &digest, &flags);
    EXPECT(rc == VERICULL_V5_E_INVALID);
}

/* v5.0.1: bytes the lexer cannot classify are in doubt, and a claim whose needle touches them is
 * held (flag LEXER_AMBIGUOUS, no claim satisfied) in either polarity. v5.0.0 decided these. */
static void test_doubt(void) {
    static const struct { uint32_t lang; const char* src; const char* needle; } HOLD[9] = {
        { VERICULL_V5_LANG_TS_JS, "switch(k){case'//':eval(x);}", "eval(x);" },
        { VERICULL_V5_LANG_TS_JS, "if (y) return'https://x'; eval(x);", "eval(x);" },
        { VERICULL_V5_LANG_C, "case'\"': puts(\"//\"); memcpy(dst, src, n);", "memcpy(dst, src, n);" },
        { VERICULL_V5_LANG_TS_JS, "s.split(/\\//); eval(x);", "eval(x);" },
        { VERICULL_V5_LANG_TS_JS, "x.replace(/\"/g, ''); u = \"http://e\"; eval(x);", "eval(x);" },
        { VERICULL_V5_LANG_TS_JS, "return <a>http://x</a>;{eval(x)}", "eval(x)" },
        { VERICULL_V5_LANG_TS_JS, "const re = /[/*]/;\neval(x);", "eval(x);" },
        { VERICULL_V5_LANG_C, "char *s = \"a?" "?/\"; /*\"; memcpy(d,s,n); /**/", "memcpy(d,s,n);" },
        { VERICULL_V5_LANG_AUTO, "if n // 2 > k: os.system(cmd)", "os.system(cmd)" },
    };
    static const struct { uint32_t lang; const char* src; const char* needle; } DECIDED[6] = {
        { VERICULL_V5_LANG_C, "case 34: puts(\"x\"); memcpy(dst, src, n);", "memcpy(dst, src, n);" },
        { VERICULL_V5_LANG_C, "case '\"': puts(\"x\"); memcpy(dst, src, n);", "memcpy(dst, src, n);" },
        { VERICULL_V5_LANG_CPP, "unsigned n = 1'000'000; memcpy(d, s, n);", "memcpy(d, s, n);" },
        { VERICULL_V5_LANG_TS_JS, "const re = /ab/; eval(x);", "eval(x);" },
        { VERICULL_V5_LANG_TS_JS, "const h = total / 2; const m = (a + b) / 2; eval(x);", "eval(x);" },
        { VERICULL_V5_LANG_TS_JS, "x.replace(/\"/g, ''); // q\neval(x);", "eval(x);" },
    };
    int32_t off[1], shadow[1], failed = 0;
    uint64_t digest = 0ULL;
    uint32_t flags = 0u;
    for (uint32_t t = 0u; t < 9u; ++t) {
        for (int32_t absent = 0; absent <= 1; ++absent) {
            VericullV5Claim cl = mk_claim(HOLD[t].needle, absent, 0u);
            const int32_t rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)HOLD[t].src, (uint32_t)strlen(HOLD[t].src),
                                                                 HOLD[t].lang, &cl, 1u, off, shadow, &failed, &digest, &flags);
            EXPECT(rc == 0 && failed == 0 && off[0] == -1 && flags == VERICULL_V5_SWEEP_FLAG_LEXER_AMBIGUOUS);
        }
    }
    for (uint32_t t = 0u; t < 6u; ++t) {
        for (int32_t absent = 0; absent <= 1; ++absent) {
            VericullV5Claim cl = mk_claim(DECIDED[t].needle, absent, 0u);
            const int32_t rc = vericull_v5_aho_corasick_sweep_ex((const uint8_t*)DECIDED[t].src, (uint32_t)strlen(DECIDED[t].src),
                                                                 DECIDED[t].lang, &cl, 1u, off, shadow, &failed, &digest, &flags);
            EXPECT(rc == 1 - absent && off[0] >= 0 && flags == 0u);
        }
    }
}

static void test_adjudicate(const VericullV5GBDTTree* trees, const float* feats) {
    static const char src[] = "void f(char* d, const char* s, int n) { memcpy(d, s, n); }\n";
    const uint8_t* h = (const uint8_t*)src;
    const uint32_t hl = (uint32_t)(sizeof src - 1u);
    VericullV5Claim cl[2];
    cl[0] = mk_claim("memcpy(", 0, VERICULL_V5_LANG_C); cl[1] = mk_claim("bounds_check(", 1, 0u);
    VericullV5PatternItem pat;
    VericullV5StageEvidence ev;
    memset(&pat, 0, sizeof pat); memset(&ev, 0, sizeof ev);
    ev.repro_passes = ev.repro_attempts = ev.s3_passes = ev.s4_passes = 20u;
    ev.has_s3_passes = ev.has_s4_passes = ev.has_static_invariant = 1;
    ev.stage_mask = 0x1F;
    memset(ev.model_sha256, 0x11, sizeof ev.model_sha256);
    memset(ev.catalog_sha256, 0x22, sizeof ev.catalog_sha256);
    VericullV5Report r, r2;
#define ADJ(rep) vericull_v5_adjudicate_500(h, hl, 0u, cl, 2u, trees, 2u, 0.0f, feats, 4u, h, hl, 0u, &pat, 1u, &ev, (rep))

    EXPECT(ADJ(&r) == VERICULL_V5_VERDICT_DETERMINISTIC_IMPACT);
    EXPECT(r.magic == VERICULL_V5_VERDICT_MAGIC && r.abi_version == 500u && r.highest_stage == 4);
    EXPECT(r.s3_quorum_met == 1 && r.s4_quorum_met == 1 && r.repro_quorum_met == 1 && r.claims_passed == 2);
    EXPECT(r.tp_probability_bits == 1047099605u && r.router_action == VERICULL_V5_ACTION_CULL);
    EXPECT(memcmp(r.model_sha256, ev.model_sha256, 32) == 0 && memcmp(r.catalog_sha256, ev.catalog_sha256, 32) == 0);
    EXPECT(r.wilson_ci95_lower > 0.83f && r.wilson_ci95_lower < 0.85f && r.wilson_ci95_upper == 1.0f);
    EXPECT(ADJ(&r2) == 4 && r2.provenance_seal_hash == r.provenance_seal_hash && memcmp(&r, &r2, sizeof r) == 0);
    ev.stage_mask = 0xFF1F; /* only stage bits 0..4 are defined: bits 5..15 change neither report nor seal */
    EXPECT(ADJ(&r2) == 4 && memcmp(&r, &r2, sizeof r) == 0);
    ev.stage_mask = 0x1F;

    /* The seal is sensitive to every bound digest. */
    ev.model_sha256[31] ^= 0x01u;
    EXPECT(ADJ(&r2) == 4 && r2.provenance_seal_hash != r.provenance_seal_hash && r2.sweep_digest == r.sweep_digest);
    ev.model_sha256[31] ^= 0x01u; ev.catalog_sha256[0] ^= 0x80u;
    EXPECT(ADJ(&r2) == 4 && r2.provenance_seal_hash != r.provenance_seal_hash);
    ev.catalog_sha256[0] ^= 0x80u;

    /* Witness required but absent: execution evidence is demoted, the static rule still holds. */
    ev.flags = VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS;
    EXPECT(ADJ(&r2) == VERICULL_V5_VERDICT_STATIC_INVARIANT);
    EXPECT(r2.highest_stage == 0 && r2.s3_quorum_met == 0 && r2.s4_quorum_met == 0 && r2.repro_quorum_met == 0);
    EXPECT(r2.has_signed_exec_witness == 0 && r2.provenance_seal_hash != r.provenance_seal_hash);
    ev.has_static_invariant = 0;
    EXPECT(ADJ(&r2) == VERICULL_V5_VERDICT_QUARANTINED_HOLD);
    ev.has_static_invariant = 1;
    /* Witness present: promotion is restored and the witness digest is bound. */
    ev.has_signed_exec_witness = 1;
    EXPECT(ADJ(&r2) == VERICULL_V5_E_INVALID); /* flag 1 with an all-zero digest */
    ev.witness_digest_sha256[7] = 0x5Au;
    EXPECT(ADJ(&r2) == VERICULL_V5_VERDICT_DETERMINISTIC_IMPACT && r2.has_signed_exec_witness == 1);
    const uint64_t seal_w = r2.provenance_seal_hash;
    EXPECT(seal_w != r.provenance_seal_hash && r2.witness_digest_sha256[7] == 0x5Au);
    ev.witness_digest_sha256[8] = 0x01u;
    EXPECT(ADJ(&r2) == 4 && r2.provenance_seal_hash != seal_w);
    ev.has_signed_exec_witness = 0;
    EXPECT(ADJ(&r2) == VERICULL_V5_E_INVALID); /* flag 0 with a nonzero digest */
    memset(ev.witness_digest_sha256, 0, sizeof ev.witness_digest_sha256);

    /* Invalid evidence, flaky evidence, failed claim, NULL arguments. */
    ev.flags = 0x1u; /* the ABI 402 legacy-replay bit is not accepted */
    EXPECT(ADJ(&r2) == VERICULL_V5_E_INVALID);
    ev.flags = 0u; ev.repro_passes = ev.s3_passes = ev.s4_passes = 11u;
    EXPECT(ADJ(&r2) == VERICULL_V5_VERDICT_FLAKY_FAULT && r2.highest_stage == 2 && r2.s4_quorum_met == 0);
    cl[1] = mk_claim("memcpy(d", 1, 0u);
    EXPECT(ADJ(&r2) == VERICULL_V5_VERDICT_CULLED_CLAIM && r2.failed_claim_index == 1 && r2.highest_stage == -1);
    EXPECT(ADJ(NULL) == VERICULL_V5_E_NULL);
    EXPECT(vericull_v5_adjudicate_500(h, hl, 0u, cl, 2u, trees, 2u, 0.0f, feats, 4u, h, hl, 0u, &pat, 1u, NULL, &r2) == VERICULL_V5_E_NULL);
#undef ADJ
}

static void test_recall(void) {
    static const char q[] = "memcpy overflow in parse_header";
    VericullV5PatternItem p[2];
    float score = -1.0f;
    int32_t idx = 7, ov = 7;
    memset(p, 0, sizeof p);
    p[0].scope = 1u; p[0].cwe_id = 120u; p[0].token_count = 2u; p[0].num_tokens = 1u;
    p[0].tokens[0] = 0xa2c4b4c1ab0e9a19ULL; /* not a query token */
    p[1].scope = 2u; p[1].cwe_id = 787u; p[1].token_count = 14u; p[1].num_tokens = 1u;
    p[1].tokens[0] = 0xcbf29ce484222325ULL; /* FNV-1a64("memcpy") */
    for (const char* s = "memcpy"; *s; ++s) p[1].tokens[0] = (p[1].tokens[0] ^ (uint64_t)(uint8_t)*s) * 0x100000001b3ULL;
    EXPECT(vericull_v5_pattern_recall_ex((const uint8_t*)q, (uint32_t)(sizeof q - 1u), 787u, p, 2u, &score, &idx, &ov) == VERICULL_V5_OK);
    /* idf = 1 + ln(3/2); norm = sqrt(16) = 4; score = idf/4 + 0.16 + 0.15 = 0.661366... */
    EXPECT(idx == 1 && ov == 1 && score > 0.66136f && score < 0.66137f);
    p[0].scope = 4u;
    EXPECT(vericull_v5_pattern_recall_ex((const uint8_t*)q, 6u, 0u, p, 2u, &score, &idx, &ov) == VERICULL_V5_E_INVALID);
    EXPECT(idx == -1 && ov == 0 && score == 0.0f);
}

/* Every rounding mode but FE_TONEAREST is refused; the mode is restored before any EXPECT prints. */
static void test_rounding_mode(const VericullV5GBDTTree* trees, const float* feats) {
    static const char src[] = "memcpy(d, s, n);";
    static const int modes[4] = { FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO, FE_TONEAREST };
    const uint8_t* h = (const uint8_t*)src; const uint32_t hl = (uint32_t)(sizeof src - 1u);
    VericullV5Claim cl = mk_claim("memcpy(", 0, VERICULL_V5_LANG_C);
    VericullV5PatternItem pat = { 0 }; VericullV5StageEvidence ev = { 0 }; VericullV5Report r;
    for (int m = 0; m < 4; ++m) {
        uint32_t bits = 0u; float score = -1.0f; int32_t idx = 7, ov = 7;
        const int set_rc = fesetround(modes[m]);
        const float s = vericull_v5_sigmoid_det_f32(1.0f, &bits);
        const int32_t adj = vericull_v5_adjudicate_500(h, hl, 0u, &cl, 1u, trees, 2u, 0.0f, feats, 4u, h, hl, 0u, &pat, 1u, &ev, &r);
        const int32_t rec = vericull_v5_pattern_recall_ex(h, hl, 0u, &pat, 1u, &score, &idx, &ov);
        const int back_rc = fesetround(FE_TONEAREST);
        EXPECT(set_rc == 0 && back_rc == 0 && fegetround() == FE_TONEAREST);
        if (modes[m] == FE_TONEAREST) EXPECT(bits != 0x7FC00000u && s > 0.73f && adj >= 0 && rec == VERICULL_V5_OK);
        else EXPECT(bits == 0x7FC00000u && s != s && adj == VERICULL_V5_E_INVALID && rec == VERICULL_V5_E_INVALID);
    }
}

int main(void) {
    static const float feats[4] = { 0.800000011920929f, 0.28999999165534973f, 0.25f, 0.15000000596046448f };
    VericullV5GBDTTree trees[2];
    set_stump(&trees[0], 0, 0.8999999761581421f, -0.7317799925804138f, 0.7317799925804138f);
    set_stump(&trees[1], 1, 0.1899999976158142f, 0.48785895109176636f, -0.48785895109176636f);

    EXPECT(vericull_v5_abi_version() == 500u);
    EXPECT(vericull_v5_selftest_bounds() == 0);
    test_wilson(); test_rounding_mode(trees, feats); test_gbdt(trees, feats); test_lexer(); /* later tests also prove the restore */
    test_doubt(); test_adjudicate(trees, feats); test_recall();
    if (g_fail != 0) { printf("libvericull_core_v5 smoke: %d FAILED\n", g_fail); return 1; }
    printf("libvericull_core_v5 smoke: all ABI 500 checks passed\n");
    return 0;
}
