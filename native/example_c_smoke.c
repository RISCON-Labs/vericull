// example_c_smoke.c - Pure C11 ABI, ASan/UBSan bounds, DAG/finite GBDT & polyglot lexer smoke test
// SPDX-License-Identifier: MIT OR Apache-2.0

#ifdef NDEBUG
#error "example_c_smoke.c must be compiled without NDEBUG so smoke assertions stay active"
#endif
#include "vericull_core.h"

#include <assert.h>
#include <float.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static VericullClaim make_claim_ex(const char* s, uint32_t start, uint32_t end, int32_t absent, uint32_t lang) {
    VericullClaim c;
    memset(&c, 0, sizeof(c));
    // Measure in size_t and validate 1..63 BEFORE copying into needle[64] or narrowing to uint32_t.
    const size_t len = strlen(s);
    if (len < 1u || len > 63u) {
        fprintf(stderr, "make_claim_ex: needle length %zu outside 1..63\n", len);
        abort();
    }
    c.magic = VERICULL_NEEDLE_MAGIC;
    c.needle_len = (uint32_t)len;
    c.span_start = start;
    c.span_end = end;
    c.must_be_absent = absent;
    c.lang_hint = lang;
    memcpy(c.needle, s, len);
    return c;
}

static int32_t sweep_one(const char* src, const char* needle, int32_t absent, uint32_t lang, int32_t* matched, int32_t* shadow) {
    int32_t failed_idx = -99;
    uint64_t digest = 0u;
    VericullClaim cl = make_claim_ex(needle, 0u, 0u, absent, lang);
    return vericull_aho_corasick_sweep((const uint8_t*)src, (uint32_t)strlen(src), &cl, 1u, matched, shadow, &failed_idx, &digest);
}

static VericullClaim make_claim(const char* s, uint32_t start, uint32_t end, int32_t absent) {
    return make_claim_ex(s, start, end, absent, VERICULL_LANG_AUTO);
}

static void assert_single_claim(const char* src, const char* needle, int32_t exp_passed, int32_t exp_match, int32_t exp_shadow) {
    // Deliberately pass 1-element stack buffers so ASan catches any write past num_claims == 1!
    int32_t one_matched[1] = {-99};
    int32_t one_shadow[1] = {-99};
    int32_t failed_idx = -99;
    uint64_t digest = 0u;
    VericullClaim cl = make_claim(needle, 0u, 0u, 0);
    int32_t rc = vericull_aho_corasick_sweep(
        (const uint8_t*)src,
        (uint32_t)strlen(src),
        &cl,
        1u,
        one_matched,
        one_shadow,
        &failed_idx,
        &digest
    );
    assert(rc == exp_passed);
    assert(one_matched[0] == exp_match);
    assert(one_shadow[0] == exp_shadow);
}

static int32_t checked_adjudicate_402_issuance(
    const uint8_t *haystack, uint32_t haystack_len, uint32_t lang_mode,
    const VericullClaim *claims, uint32_t num_claims,
    const VericullGBDTTree *trees, uint32_t num_trees, float base_score_logit,
    const float *features, uint32_t num_features,
    const uint8_t *query_bytes, uint32_t query_len, uint32_t query_cwe_id,
    const VericullPatternItem *patterns, uint32_t num_patterns,
    const VericullStageEvidence *evidence, VericullReport402 *out_report,
    int *abi_calls_out) {
    /* Mandatory caller-side pre-issuance guard (KNOWN-LIMITATIONS.md §6.6 #9 & include/vericull_core.h):
       Caller precondition: when num_claims > 0, `claims` must point to at least
       `num_claims` initialized `VericullClaim` elements (and `num_claims <= VERICULL_MAX_CLAIMS`).
       Reject out-of-range claim counts, NULL claims with nonzero count, nonzero replay-only
       evidence flags (`VERICULL_ADJ_FLAG_LEGACY_AGGREGATE_S4` etc.), and reversed or
       insufficient-width absence claims BEFORE dereferencing `claims[ci]` or calling ABI 402. */
    if (num_claims > VERICULL_MAX_CLAIMS || (num_claims > 0u && claims == NULL)) {
        return VERICULL_E_INVALID;
    }
    if (evidence != NULL && evidence->flags != 0u) {
        return VERICULL_E_INVALID;
    }
    for (uint32_t ci = 0u; ci < num_claims; ++ci) {
        if (claims[ci].must_be_absent != 0) {
            uint32_t eff_end = (claims[ci].span_end == 0u || claims[ci].span_end > haystack_len)
                                   ? haystack_len
                                   : claims[ci].span_end;
            if (claims[ci].span_start > eff_end ||
                claims[ci].needle_len > (eff_end - claims[ci].span_start)) {
                return VERICULL_E_INVALID;
            }
        }
    }
    if (abi_calls_out != NULL) {
        (*abi_calls_out)++;
    }
    return vericull_adjudicate_402(
        haystack, haystack_len, lang_mode, claims, num_claims,
        trees, num_trees, base_score_logit, features, num_features,
        query_bytes, query_len, query_cwe_id, patterns, num_patterns,
        evidence, out_report);
}

int main(void) {
    // 0. H01 Regression: each NULL required output pointer returns -1 cleanly (no SEGV / store-to-null)
    {
        VericullClaim c1 = make_claim("real", 0u, 0u, 0);
        int32_t matched_one[1] = {-2};
        int32_t shadow_one[1] = {-2};
        int32_t failed_idx = -1;
        uint64_t digest = 0u;
        int32_t null_matched_rc = vericull_aho_corasick_sweep(
            (const uint8_t*)"real();",
            7u,
            &c1,
            1u,
            NULL,
            shadow_one,
            &failed_idx,
            &digest
        );
        assert(null_matched_rc == -1);
        // Optional out_comment_shadow_offsets == NULL MUST succeed when out_matched_offsets is valid (vericull_core.h:203-205)
        int32_t null_shadow_rc = vericull_aho_corasick_sweep(
            (const uint8_t*)"real();",
            7u,
            &c1,
            1u,
            matched_one,
            NULL,
            &failed_idx,
            &digest
        );
        assert(null_shadow_rc == 1);
        assert(matched_one[0] == 0);
        // Required claims == NULL with num_claims > 0 MUST fail with -1
        int32_t null_claims_rc = vericull_aho_corasick_sweep(
            (const uint8_t*)"real();",
            7u,
            NULL,
            1u,
            matched_one,
            shadow_one,
            &failed_idx,
            &digest
        );
        assert(null_claims_rc == -1);

        // Zero claims is allowed with NULL output arrays
        int32_t zero_rc = vericull_aho_corasick_sweep(
            (const uint8_t*)"real();",
            7u,
            NULL,
            0u,
            NULL,
            NULL,
            &failed_idx,
            &digest
        );
        assert(zero_rc == 0);
        assert(failed_idx == 0);
    }

    // 1. H02 Regression: Polyglot lexer edge cases with 1-slot stack arrays
    assert_single_claim("/\\\n/ hidden();\nreal();", "hidden", 0, -1, 5);
    assert_single_claim("/* outer /* inner */ hidden(); */ real();", "hidden", 0, -1, 21);
    assert_single_claim("const s = 'http://a'; real();", "real", 1, 22, -1);
    assert_single_claim("s := `http://a`; real();", "real", 1, 17, -1);
    assert_single_claim("auto s=u8R\"x(a\" // b)x\"; real();", "real", 1, 25, -1);
    assert_single_claim("let s=r#########\"a\" // b\"#########; real();", "real", 1, 36, -1);
    assert_single_claim("fn f<'a>(s: &'a str) { x(); }", "x", 1, 23, -1);
    assert_single_claim("fn g<'a, 'b>(x: &'a str) where 'a: 'b { x.len(); }", "x.len()", 1, 40, -1);
    assert_single_claim("char q = '\"'; x();", "x", 1, 14, -1);

    // 2. Verify C char-literal '"' + \\\n line-spliced comment does NOT corrupt lexical state
    const char* tricky_src =
        "int decode(char *dst, const char *src, size_t n) {\n"
        "    char q = '\"';\n"
        "    // spliced comment \\\n"
        "       memcpy(dst, src, n);\n"
        "    return (int)q;\n"
        "}\n";
    VericullClaim c_shadow = make_claim("memcpy(dst, src, n)", 0u, 0u, 0);
    int32_t matched[VERICULL_MAX_CLAIMS];
    int32_t shadow[VERICULL_MAX_CLAIMS];
    int32_t failed_idx = -1;
    uint64_t digest = 0u;
    int32_t passed = vericull_aho_corasick_sweep(
        (const uint8_t*)tricky_src,
        (uint32_t)strlen(tricky_src),
        &c_shadow,
        1u,
        matched,
        shadow,
        &failed_idx,
        &digest
    );
    assert(passed == 0);
    assert(failed_idx == 0);
    assert(matched[0] == -1);
    assert(shadow[0] > 0);

    // 3. Verify full adjudication + strict VC-R02 NaN, cycle, and float32-overflow fail-closed guards
    const char* xdp_src =
        "void xsk_release(struct xsk_pool *p) {\n"
        "    umem_page_put(p->frame);\n"
        "    p->frame->ops->tx_kick(p->frame);\n"
        "}\n";
    VericullClaim claims[3];
    claims[0] = make_claim("umem_page_put(p->frame);", 0u, 0u, 0);
    claims[1] = make_claim("p->frame->ops->tx_kick(p->frame);", 0u, 0u, 0);
    claims[2] = make_claim("spin_lock(&p->umem_lock)", 0u, 0u, 1);

    VericullGBDTTree tree;
    memset(&tree, 0, sizeof(tree));
    tree.num_nodes = 3;
    tree.split_indices[0] = 11;
    tree.split_conditions[0] = 0.5f;
    tree.left_children[0] = 1;
    tree.right_children[0] = 2;
    tree.left_children[1] = -1;
    tree.right_children[1] = -1;
    tree.base_weights[1] = -1.5f;
    tree.left_children[2] = -1;
    tree.right_children[2] = -1;
    tree.base_weights[2] = 1.8f;

    float feats[VERICULL_NUM_FEATURES];
    memset(feats, 0, sizeof(feats));
    feats[11] = 1.0f;

    VericullPatternItem pat;
    memset(&pat, 0, sizeof(pat));
    pat.scope = 3u;
    pat.cwe_id = 416u;
    pat.token_count = 4u;
    pat.num_tokens = 1u;
    pat.tokens[0] = 0x123456789abcdef0ULL;

    VericullReport rep;
    int32_t verdict = vericull_adjudicate(
        (const uint8_t*)xdp_src,
        (uint32_t)strlen(xdp_src),
        claims,
        3u,
        &tree,
        1u,
        0.2f,
        feats,
        VERICULL_NUM_FEATURES,
        (const uint8_t*)xdp_src,
        (uint32_t)strlen(xdp_src),
        416u,
        &pat,
        1u,
        9u,
        10u,
        0,
        0x1F,
        &rep
    );
    assert(verdict == VERICULL_VERDICT_DETERMINISTIC_IMPACT);
    assert(rep.repro_quorum_met == 1);
    assert(rep.highest_stage == 4);
    assert(rep.router_action == VERICULL_ACTION_ESCALATE);
    uint64_t valid_seal = rep.provenance_seal_hash;
    /* Published fixture seal verified locally on AppleClang arm64. Signed
     * public/audit/cloud-runs.json records native_smoke_ok=true and make_test_ok=true
     * with js_runtime_verified=false (the hex VCVD value itself is not recorded there,
     * so Linux GCC/Clang hex-seal equality is first checked directly by hosted CI).
     * Note LIM-08: provenance_seal_hash mixes binary32 prob_bits from libm expf(), so
     * print prob_bits on mismatch. */
    if (valid_seal != 0x0fad7b2edc9689c0ULL) {
        uint32_t prob_bits = 0u;
        memcpy(&prob_bits, &rep.tp_probability, sizeof(prob_bits));
        fprintf(stderr, "FAIL VCVD seal mismatch: got 0x%016llx want 0x0fad7b2edc9689c0 (tp_probability=%.9g prob_bits=0x%08x)\n",
                (unsigned long long)valid_seal, (double)rep.tp_probability, prob_bits);
        return 1;
    }

    // M04a: Cyclic tree with distinct, in-range children at every internal node and all nodes
    // reachable from root must return -2, paired with an acyclic passing tree differing ONLY by
    // replacing the back-edge `1 -> 0` with leaf 4 (no shared nodes, no duplicate children).
    VericullGBDTTree acyc;
    memset(&acyc, 0, sizeof(acyc));
    acyc.num_nodes = 5;
    acyc.split_indices[0] = 0;
    acyc.split_conditions[0] = 1.0e9f;   // finite feats[0] < 1e9 -> branch left to node 1
    acyc.left_children[0] = 1;
    acyc.right_children[0] = 2;          // distinct in-range children (1 != 2)
    acyc.split_indices[1] = 0;
    acyc.split_conditions[1] = -1.0e9f;  // finite feats[0] >= -1e9 -> branch right
    acyc.left_children[1] = 3;
    acyc.right_children[1] = 4;          // distinct in-range children (3 != 4) -> acyclic leaf 4
    acyc.left_children[2] = -1;
    acyc.right_children[2] = -1;
    acyc.base_weights[2] = 0.0f;
    acyc.left_children[3] = -1;
    acyc.right_children[3] = -1;
    acyc.base_weights[3] = 0.0f;
    acyc.left_children[4] = -1;
    acyc.right_children[4] = -1;
    acyc.base_weights[4] = 0.0f;
    float out_prob = 0.0f;
    int32_t out_act = 0;
    assert(vericull_gbdt_eval(&acyc, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &out_prob, &out_act) >= 0);
    VericullGBDTTree cyc = acyc;
    cyc.num_nodes = 4;                   // nodes 0, 1, 2, 3 all reachable from root
    cyc.right_children[1] = 0;           // closes cycle 0 -> 1 -> 0 with distinct children (3 != 0)
    assert(vericull_gbdt_eval(&cyc, 1u, 0.0f, feats, VERICULL_NUM_FEATURES, &out_prob, &out_act) == -2);

    // M04b: Float32 accumulation overflow (FLT_MAX + FLT_MAX -> +Inf) must return -2
    VericullGBDTTree ovf_trees[2];
    memset(ovf_trees, 0, sizeof(ovf_trees));
    for (int t = 0; t < 2; ++t) {
        ovf_trees[t].num_nodes = 1;
        ovf_trees[t].left_children[0] = -1;
        ovf_trees[t].right_children[0] = -1;
        ovf_trees[t].base_weights[0] = FLT_MAX;
    }
    assert(vericull_gbdt_eval(ovf_trees, 2u, 0.0f, feats, VERICULL_NUM_FEATURES, &out_prob, &out_act) == -2);

    // V1-7: one binary32 overflow contract (round to nearest even FIRST, then reject non-finite).
    // FLT_MAX + 2^102 rounds back to FLT_MAX (accepted); FLT_MAX + 2^103 ties-to-even to +Inf (rejected).
    ovf_trees[1].base_weights[0] = 0x1p102f;
    assert(vericull_gbdt_eval(ovf_trees, 2u, 0.0f, feats, VERICULL_NUM_FEATURES, &out_prob, &out_act) == VERICULL_ACTION_ESCALATE);
    assert(out_prob == 1.0f);
    ovf_trees[1].base_weights[0] = 0x1p103f;
    assert(vericull_gbdt_eval(ovf_trees, 2u, 0.0f, feats, VERICULL_NUM_FEATURES, &out_prob, &out_act) == -2);

    // V1-5: VERIFIED_STATIC_INVARIANT needs a passing positive anchor AND a passing absence claim
    // over a non-empty scope (span wide enough to hold the needle).
    {
        const char* inv_src = "int f(void) {\n    check_bounds(n);\n    return n;\n}\n";
        const uint32_t inv_len = (uint32_t)strlen(inv_src);
        VericullClaim pos_only[1];
        pos_only[0] = make_claim("check_bounds(n);", 0u, 0u, 0);
        VericullClaim neg_only[1];
        neg_only[0] = make_claim("memcpy(", 0u, 0u, 1);
        VericullClaim both[2];
        both[0] = make_claim("check_bounds(n);", 0u, 0u, 0);
        both[1] = make_claim("memcpy(", 0u, 0u, 1);
        VericullClaim empty_scope[2];
        empty_scope[0] = make_claim("check_bounds(n);", 0u, 0u, 0);
        empty_scope[1] = make_claim("memcpy(", 5u, 5u, 1);
        VericullReport r2;
        float zf[VERICULL_NUM_FEATURES];
        memset(zf, 0, sizeof(zf));
        assert(vericull_adjudicate((const uint8_t*)inv_src, inv_len, pos_only, 1u, &tree, 1u, 0.2f, zf, VERICULL_NUM_FEATURES,
                                   (const uint8_t*)inv_src, inv_len, 0u, &pat, 1u, 0u, 0u, 1, 0, &r2) == VERICULL_VERDICT_QUARANTINED_HOLD);
        assert(vericull_adjudicate((const uint8_t*)inv_src, inv_len, neg_only, 1u, &tree, 1u, 0.2f, zf, VERICULL_NUM_FEATURES,
                                   (const uint8_t*)inv_src, inv_len, 0u, &pat, 1u, 0u, 0u, 1, 0, &r2) == VERICULL_VERDICT_QUARANTINED_HOLD);
        assert(vericull_adjudicate((const uint8_t*)inv_src, inv_len, empty_scope, 2u, &tree, 1u, 0.2f, zf, VERICULL_NUM_FEATURES,
                                   (const uint8_t*)inv_src, inv_len, 0u, &pat, 1u, 0u, 0u, 1, 0, &r2) == VERICULL_VERDICT_QUARANTINED_HOLD);
        assert(vericull_adjudicate((const uint8_t*)inv_src, inv_len, both, 2u, &tree, 1u, 0.2f, zf, VERICULL_NUM_FEATURES,
                                   (const uint8_t*)inv_src, inv_len, 0u, &pat, 1u, 0u, 0u, 1, 0, &r2) == VERICULL_VERDICT_STATIC_INVARIANT);
        // Sealed v4.0.x replay regression + mandatory caller-side pre-issuance guard
        // (KNOWN-LIMITATIONS.md §6.6 #9): raw sealed sweep_impl counts an insufficient-width
        // absence claim (`span [0, 3)` < len("memcpy(")) in `claims_passed`, and static promotion
        // checks only `has_valid_absent`. Issuance callers MUST validate every absence claim's
        // effective span width >= needle_len BEFORE calling vericull_adjudicate_402 so mixed-width
        // records cannot receive an all-claims-passed STATIC_INVARIANT verdict during new issuance.
        VericullClaim mixed_width[3];
        mixed_width[0] = make_claim("check_bounds(n);", 0u, 0u, 0);
        mixed_width[1] = make_claim("memcpy(", 0u, 0u, 1);
        mixed_width[2] = make_claim("memcpy(", 0u, 3u, 1);
        // 1. Sealed v4.0.x raw replay semantics preserved:
        assert(vericull_adjudicate((const uint8_t*)inv_src, inv_len, mixed_width, 3u, &tree, 1u, 0.2f, zf, VERICULL_NUM_FEATURES,
                                   (const uint8_t*)inv_src, inv_len, 0u, &pat, 1u, 0u, 0u, 1, 0, &r2) == VERICULL_VERDICT_STATIC_INVARIANT);
        assert(r2.claims_passed == 3 && r2.failed_claim_index == -1);
        // 2. Checked issuance wrapper governs actual vericull_adjudicate_402 calls:
        //    mixed-width and reversed-span absence records MUST be rejected with zero ABI calls,
        //    while the valid record executes exactly one ABI 402 call yielding STATIC_INVARIANT.
        {
            int abi_calls = 0;
            VericullStageEvidence ev_chk;
            memset(&ev_chk, 0, sizeof(ev_chk));
            ev_chk.has_static_invariant = 1;
            VericullReport402 r_chk;
            memset(&r_chk, 0, sizeof(r_chk));
            assert(checked_adjudicate_402_issuance(
                       (const uint8_t*)inv_src, inv_len, VERICULL_LANG_AUTO, mixed_width, 3u, &tree, 1u, 0.2f,
                       zf, VERICULL_NUM_FEATURES, (const uint8_t*)inv_src, inv_len, 0u,
                       &pat, 1u, &ev_chk, &r_chk, &abi_calls) == VERICULL_E_INVALID);
            assert(abi_calls == 0);

            VericullClaim rev_span[2];
            rev_span[0] = make_claim("check_bounds(n);", 0u, 0u, 0);
            rev_span[1] = make_claim("memcpy(", 10u, 4u, 1);
            assert(checked_adjudicate_402_issuance(
                       (const uint8_t*)inv_src, inv_len, VERICULL_LANG_AUTO, rev_span, 2u, &tree, 1u, 0.2f,
                       zf, VERICULL_NUM_FEATURES, (const uint8_t*)inv_src, inv_len, 0u,
                       &pat, 1u, &ev_chk, &r_chk, &abi_calls) == VERICULL_E_INVALID);
            assert(abi_calls == 0);

            assert(checked_adjudicate_402_issuance(
                       (const uint8_t*)inv_src, inv_len, VERICULL_LANG_AUTO, both, 2u, &tree, 1u, 0.2f,
                       zf, VERICULL_NUM_FEATURES, (const uint8_t*)inv_src, inv_len, 0u,
                       &pat, 1u, &ev_chk, &r_chk, &abi_calls) == VERICULL_VERDICT_STATIC_INVARIANT);
            assert(abi_calls == 1 && r_chk.base.claims_passed == 2 && r_chk.base.failed_claim_index == -1);
        }
    }

    // V1-11: JS template substitutions are lexed as expressions: strings and comments inside
    // `${...}` are not active code, and braces inside them do not close the substitution.
    {
        int32_t m1[1] = {-99};
        int32_t s1[1] = {-99};
        // "free(p)" only inside a string inside ${...}: a positive anchor must not land on it.
        assert(sweep_one("const t = `${ \"free(p)\" }`;", "free(p)", 0, VERICULL_LANG_TS_JS, m1, s1) == 0);
        assert(m1[0] == -1 && s1[0] == 15);
        // A `/* }` comment inside ${...} must not end the substitution early.
        assert(sweep_one("const t = `${ a /* } */ + run() }`; done();", "run()", 0, VERICULL_LANG_TS_JS, m1, s1) == 1);
        assert(m1[0] == 26);
        // Comment-only mention inside ${...} shadows an absence claim instead of failing it.
        assert(sweep_one("const t = `${ x /* kfree(p) */ }`;", "kfree(p)", 1, VERICULL_LANG_TS_JS, m1, s1) == 1);
        assert(m1[0] == -1 && s1[0] == 19);
        // Nested template inside ${...}: the outer literal does not close at the inner backtick.
        assert(sweep_one("const t = `a${ `b${ c }` }d`; after();", "after()", 0, VERICULL_LANG_TS_JS, m1, s1) == 1);
        assert(m1[0] == 30);
    }

    // ---------------------------------------------------------------------------------------
    // Round 2 regressions (R2 V1-4, V1-11/C2, N3, N4, N5, N14/C3). Fresh finite features.
    // ---------------------------------------------------------------------------------------
    {
        float f2[VERICULL_NUM_FEATURES];
        memset(f2, 0, sizeof(f2));
        f2[11] = 1.0f;
        const uint32_t xdp_len = (uint32_t)strlen(xdp_src);
        int32_t m1[1] = {-99};
        int32_t s1[1] = {-99};
        int32_t fi = -99;
        uint64_t dg = 0u;
        uint32_t fl = 0xFFu;

        // R2 ABI: version getter reports 402; the legacy constant stays 401.
        assert(vericull_abi_version() == VERICULL_ABI_VERSION_402);
        assert(VERICULL_ABI_VERSION == 401u);

        // R2 N3/N4: internal remaining-length lookahead at the UINT32_MAX wrap boundary and the
        // exception guard (bad_alloc, length_error, runtime_error, unknown, real length_error).
        assert(vericull_selftest_bounds() == 0);

        // R2 N3: every public entry rejects a length above VERICULL_MAX_HAYSTACK_LEN before reading.
        {
            uint8_t* one = (uint8_t*)malloc(1u);
            assert(one != NULL);
            one[0] = 'x';
            const uint32_t over = VERICULL_MAX_HAYSTACK_LEN + 1u;
            VericullClaim cl = make_claim("x", 0u, 0u, 0);
            VericullLexStats st;
            assert(VERICULL_MAX_HAYSTACK_LEN <= 0x7FFFFFFFu);
            assert(vericull_lex_inspect_ex(one, over, VERICULL_LANG_AUTO, &st) == VERICULL_E_LENGTH);
            assert(vericull_lex_inspect(one, 0xFFFFFFFFu, &st) == VERICULL_E_LENGTH);
            assert(vericull_aho_corasick_sweep(one, over, &cl, 1u, m1, s1, &fi, &dg) == VERICULL_E_LENGTH);
            assert(vericull_aho_corasick_sweep(one, 0xFFFFFFFFu, &cl, 1u, m1, s1, &fi, &dg) == VERICULL_E_LENGTH);
            assert(vericull_aho_corasick_sweep_ex(one, over, VERICULL_LANG_C, &cl, 1u, m1, s1, &fi, &dg, &fl) == VERICULL_E_LENGTH);
            float sc = -1.0f;
            int32_t bi = 7;
            int32_t bo = 7;
            assert(vericull_pattern_recall_ex(one, over, 0u, &pat, 1u, &sc, &bi, &bo) == VERICULL_E_LENGTH);
            assert(bi == -1 && bo == 0 && sc == 0.0f);
            assert(vericull_pattern_recall_ex(one, 1u, 0u, &pat, VERICULL_MAX_PATTERNS + 1u, &sc, &bi, &bo) == VERICULL_E_LENGTH);
            vericull_pattern_recall(one, over, 0u, &pat, 1u, &sc, &bi, &bo);
            assert(bi == VERICULL_E_LENGTH);
            VericullReport rl;
            assert(vericull_adjudicate(one, over, &cl, 1u, &tree, 1u, 0.2f, f2, VERICULL_NUM_FEATURES,
                                       one, 1u, 0u, &pat, 1u, 0u, 0u, 0, 0, &rl) == VERICULL_E_LENGTH);
            VericullStageEvidence ev0;
            memset(&ev0, 0, sizeof(ev0));
            VericullReport402 r402;
            assert(vericull_adjudicate_402(one, over, VERICULL_LANG_AUTO, &cl, 1u, &tree, 1u, 0.2f, f2, VERICULL_NUM_FEATURES,
                                           one, 1u, 0u, &pat, 1u, &ev0, &r402) == VERICULL_E_LENGTH);
            free(one);
        }

        // R2 N3: raw-string openers that end exactly at the buffer end (exact-size heap buffers,
        // so ASan flags any read one past the end).
        {
            static const char* const tails[] = {"R", "R\"", "u8R", "u8R\"", "LR\"", "r", "r#", "br#", "cr\"", "'", "'\\", "`", "\"\\"};
            for (size_t t = 0u; t < sizeof(tails) / sizeof(tails[0]); ++t) {
                const size_t n = strlen(tails[t]);
                uint8_t* hb = (uint8_t*)malloc(n);
                assert(hb != NULL);
                memcpy(hb, tails[t], n);
                VericullClaim cl = make_claim("zz", 0u, 0u, 0);
                for (uint32_t lang = 0u; lang <= VERICULL_LANG_TEXT; ++lang) {
                    assert(vericull_aho_corasick_sweep_ex(hb, (uint32_t)n, lang, &cl, 1u, m1, s1, &fi, &dg, &fl) == 0);
                }
                free(hb);
            }
        }

        // R2 N3: explicit-length needle with an embedded NUL byte (not measured with strlen).
        {
            static const uint8_t hay_nul[5] = {'x', 'a', 0u, 'b', 'y'};
            VericullClaim cn;
            memset(&cn, 0, sizeof(cn));
            cn.magic = VERICULL_NEEDLE_MAGIC;
            cn.needle[0] = 'a';
            cn.needle[1] = '\0';
            cn.needle[2] = 'b';
            cn.needle_len = 3u;
            assert(vericull_aho_corasick_sweep_ex(hay_nul, 5u, VERICULL_LANG_C, &cn, 1u, m1, s1, &fi, &dg, &fl) == 1);
            assert(m1[0] == 1 && fi == -1 && fl == 0u);
            cn.needle_len = 4u; // "a\0b\0" is not present
            assert(vericull_aho_corasick_sweep_ex(hay_nul, 5u, VERICULL_LANG_C, &cn, 1u, m1, s1, &fi, &dg, &fl) == 0);
            assert(m1[0] == -1);
        }

        // R2 N5: a claim lang_hint of VERICULL_LANG_TEXT never selects the record grammar.
        {
            const char* rec_src = "// TOKEN_Z\n";
            const uint32_t rl = (uint32_t)strlen(rec_src);
            VericullClaim ct = make_claim_ex("TOKEN_Z", 0u, 0u, 0, VERICULL_LANG_TEXT);
            assert(vericull_aho_corasick_sweep((const uint8_t*)rec_src, rl, &ct, 1u, m1, s1, &fi, &dg) == 0);
            assert(m1[0] == -1 && s1[0] == 3);
            assert(vericull_aho_corasick_sweep_ex((const uint8_t*)rec_src, rl, VERICULL_LANG_AUTO, &ct, 1u, m1, s1, &fi, &dg, &fl) == 0);
            ct.lang_hint = 99u;
            assert(vericull_aho_corasick_sweep((const uint8_t*)rec_src, rl, &ct, 1u, m1, s1, &fi, &dg) == 0);
            // Only the trusted caller-selected mode enables it.
            ct.lang_hint = 0u;
            assert(vericull_aho_corasick_sweep_ex((const uint8_t*)rec_src, rl, VERICULL_LANG_TEXT, &ct, 1u, m1, s1, &fi, &dg, &fl) == 1);
            assert(m1[0] == 3);
            // A source-grammar claim hint still overrides trusted AUTO mode on a discriminating
            // Go raw-string fixture (`s := `${x}``): AUTO without hint lexes `${x}` as a JS
            // template expression (active at offset 8), whereas explicit GO and trusted AUTO +
            // GO claim hint both shadow `x` inside the raw string (m1[0] == -1, s1[0] == 8).
            const char* go_raw_src = "s := `${x}`";
            const uint32_t go_raw_len = (uint32_t)strlen(go_raw_src);
            VericullClaim ca = make_claim_ex("x", 0u, 0u, 0, VERICULL_LANG_AUTO);
            assert(vericull_aho_corasick_sweep_ex((const uint8_t*)go_raw_src, go_raw_len, VERICULL_LANG_AUTO, &ca, 1u, m1, s1, &fi, &dg, &fl) == 1);
            assert(m1[0] == 8 && s1[0] == -1);
            assert(vericull_aho_corasick_sweep_ex((const uint8_t*)go_raw_src, go_raw_len, VERICULL_LANG_GO, &ca, 1u, m1, s1, &fi, &dg, &fl) == 0);
            assert(m1[0] == -1 && s1[0] == 8);
            VericullClaim cg = make_claim_ex("x", 0u, 0u, 0, VERICULL_LANG_GO);
            assert(vericull_aho_corasick_sweep_ex((const uint8_t*)go_raw_src, go_raw_len, VERICULL_LANG_AUTO, &cg, 1u, m1, s1, &fi, &dg, &fl) == 0);
            assert(m1[0] == -1 && s1[0] == 8);
        }

        // R2 N14/C3: catalog scope 4 and token_count 16777214 are rejected at every entry.
        {
            VericullPatternItem bad = pat;
            float sc = 0.0f;
            int32_t bi = 0;
            int32_t bo = 0;
            assert(vericull_pattern_recall_ex((const uint8_t*)xdp_src, xdp_len, 416u, &pat, 1u, &sc, &bi, &bo) == VERICULL_OK);
            bad.scope = 4u;
            assert(vericull_pattern_recall_ex((const uint8_t*)xdp_src, xdp_len, 416u, &bad, 1u, &sc, &bi, &bo) == VERICULL_E_INVALID);
            assert(bi == -1);
            vericull_pattern_recall((const uint8_t*)xdp_src, xdp_len, 416u, &bad, 1u, &sc, &bi, &bo);
            assert(bi == VERICULL_E_INVALID);
            VericullReport rb;
            assert(vericull_adjudicate((const uint8_t*)xdp_src, xdp_len, claims, 3u, &tree, 1u, 0.2f, f2, VERICULL_NUM_FEATURES,
                                       (const uint8_t*)xdp_src, xdp_len, 416u, &bad, 1u, 9u, 10u, 0, 0x1F, &rb) == VERICULL_E_INVALID);
            bad.scope = 3u;
            bad.token_count = 16777214u;
            assert(vericull_pattern_recall_ex((const uint8_t*)xdp_src, xdp_len, 416u, &bad, 1u, &sc, &bi, &bo) == VERICULL_E_INVALID);
            bad.token_count = VERICULL_MAX_PATTERN_TOKEN_COUNT; // 16777213 is the largest accepted value
            bad.tokens[0] = 0xcbf29ce484222325ULL; // any value; recall must succeed
            assert(vericull_pattern_recall_ex((const uint8_t*)xdp_src, xdp_len, 416u, &bad, 1u, &sc, &bi, &bo) == VERICULL_OK);
            // R4 N14: a MATCHING token at the accepted token_count boundary. The winner, the
            // overlap and the raw binary32 score bits are pinned; tests/r4.test.mjs asserts the
            // same three values from vericull/core.py and public/scripts/verifier-core.js.
            const char* n14_q = "memcpy frame_size headroom";
            bad.tokens[0] = 0x974adb99dcff7a24ULL; // FNV-1a64("memcpy")
            sc = 0.0f;
            bi = -1;
            bo = 0;
            assert(vericull_pattern_recall_ex((const uint8_t*)n14_q, (uint32_t)strlen(n14_q), 416u, &bad, 1u, &sc, &bi, &bo) == VERICULL_OK);
            uint32_t n14_bits = 0u;
            memcpy(&n14_bits, &sc, sizeof(n14_bits));
            assert(bi == 0 && bo == 1 && n14_bits == 0x3ec7ce14u);
        }

        // R2 V1-11/C2: ECMAScript line terminators end `//` comments (substitution and TS/JS).
        {
            const char* cr_sub = "const t = `${ x // c\r run() }`;";
            assert(sweep_one(cr_sub, "run()", 0, VERICULL_LANG_TS_JS, m1, s1) == 1);
            assert(m1[0] == 22);
            const char* ls_sub = "const t = `${ x // c\xE2\x80\xA8" " run() }`;";
            assert(sweep_one(ls_sub, "run()", 0, VERICULL_LANG_TS_JS, m1, s1) == 1);
            assert(m1[0] == 24);
            const char* cr_main = "x(); // c\rrun();";
            assert(sweep_one(cr_main, "run();", 0, VERICULL_LANG_TS_JS, m1, s1) == 1);
            assert(m1[0] == 10);
            const char* ps_main = "x(); // c\xE2\x80\xA9" "run();";
            assert(sweep_one(ps_main, "run();", 0, VERICULL_LANG_TS_JS, m1, s1) == 1);
            assert(m1[0] == 12);
            const char* ls_main = "x(); // c\xE2\x80\xA8" "run();";
            assert(sweep_one(ls_main, "run();", 1, VERICULL_LANG_TS_JS, m1, s1) == 0); // absence fails
            // Escaped CR LF inside a substitution string is one continuation: the string goes on.
            const char* esc_crlf = "const t = `${ \"a\\\r\nb free(p)\" }`;";
            assert(sweep_one(esc_crlf, "free(p)", 0, VERICULL_LANG_TS_JS, m1, s1) == 0);
            assert(m1[0] == -1 && s1[0] == 21);
            // An unescaped CR ends a TS/JS double-quoted string exactly like LF.
            assert(sweep_one("s = \"a\rfree(p)\";", "free(p)", 0, VERICULL_LANG_TS_JS, m1, s1) == 1);
            assert(m1[0] == 7);
        }

        // R2 V1-11/C2: a regex-context `/` inside `${...}` makes the buffer ambiguous.
        {
            const char* amb = "const t = `${a/b}`; run();";
            const uint32_t al = (uint32_t)strlen(amb);
            VericullClaim pos_c = make_claim_ex("run();", 0u, 0u, 0, VERICULL_LANG_TS_JS);
            VericullClaim neg_c = make_claim_ex("absent_token", 0u, 0u, 1, VERICULL_LANG_TS_JS);
            assert(vericull_aho_corasick_sweep((const uint8_t*)amb, al, &pos_c, 1u, m1, s1, &fi, &dg) == VERICULL_E_AMBIGUOUS);
            assert(fi == 0);
            assert(vericull_aho_corasick_sweep((const uint8_t*)amb, al, &neg_c, 1u, m1, s1, &fi, &dg) == VERICULL_E_AMBIGUOUS);
            fl = 0u;
            assert(vericull_aho_corasick_sweep_ex((const uint8_t*)amb, al, VERICULL_LANG_TS_JS, &pos_c, 1u, m1, s1, &fi, &dg, &fl) == 0);
            assert((fl & VERICULL_SWEEP_FLAG_LEXER_AMBIGUOUS) != 0u && fi == 0);
            fl = 0u;
            assert(vericull_aho_corasick_sweep_ex((const uint8_t*)amb, al, VERICULL_LANG_TS_JS, &neg_c, 1u, m1, s1, &fi, &dg, &fl) == 0);
            assert((fl & VERICULL_SWEEP_FLAG_LEXER_AMBIGUOUS) != 0u && fi == 0);
            // `//` and `/*` inside a substitution are comments, not ambiguity.
            fl = 0u;
            const char* comment_sub = "const t = `${a /* b */}`; run();";
            assert(vericull_aho_corasick_sweep_ex((const uint8_t*)comment_sub, (uint32_t)strlen(comment_sub), VERICULL_LANG_TS_JS,
                                                  &pos_c, 1u, m1, s1, &fi, &dg, &fl) == 1);
            assert(fl == 0u);
            // Paired AUTO grammar controls: plain backtick literal with `http://` is NOT ambiguous,
            // whereas a non-comment `/` inside `${...}` expression context under AUTO sets lexer_ambiguous.
            {
                const char* auto_plain = "const raw = `http://example.invalid`; run();";
                const char* auto_interp = "const raw = `${a / b}`; run();";
                VericullClaim auto_pos = make_claim_ex("run();", 0u, 0u, 0, VERICULL_LANG_AUTO);
                VericullStageEvidence aev_auto;
                memset(&aev_auto, 0, sizeof(aev_auto));
                aev_auto.repro_passes = 9u;
                aev_auto.repro_attempts = 10u;
                aev_auto.stage_mask = 0x07;
                VericullReport402 r_auto;
                float af[VERICULL_NUM_FEATURES];
                memset(af, 0, sizeof(af));
                assert(vericull_adjudicate_402((const uint8_t*)auto_plain, (uint32_t)strlen(auto_plain), VERICULL_LANG_AUTO,
                                               &auto_pos, 1u, &tree, 1u, 0.2f, af, VERICULL_NUM_FEATURES,
                                               (const uint8_t*)auto_plain, (uint32_t)strlen(auto_plain), 416u, &pat, 1u,
                                               &aev_auto, &r_auto) >= 0);
                assert(r_auto.lexer_ambiguous == 0 && r_auto.base.claims_passed == 1);
                assert(vericull_adjudicate_402((const uint8_t*)auto_interp, (uint32_t)strlen(auto_interp), VERICULL_LANG_AUTO,
                                               &auto_pos, 1u, &tree, 1u, 0.2f, af, VERICULL_NUM_FEATURES,
                                               (const uint8_t*)auto_interp, (uint32_t)strlen(auto_interp), 416u, &pat, 1u,
                                               &aev_auto, &r_auto) == VERICULL_VERDICT_QUARANTINED_HOLD);
                assert(r_auto.lexer_ambiguous == 1 && r_auto.base.claims_passed == 0);
            }
            // R4 V1-11: ABI 402 issuance holds an ambiguous buffer (QUARANTINED, no stage, flag
            // set, no claim satisfied). It is unsupported input and is never culled.
            VericullStageEvidence ev;
            memset(&ev, 0, sizeof(ev));
            ev.repro_passes = 9u;
            ev.repro_attempts = 10u;
            ev.has_s3_passes = 1;
            ev.s3_passes = 9u;
            ev.has_s4_passes = 1;
            ev.s4_passes = 9u;
            ev.stage_mask = 0x1F;
            VericullReport402 ra;
            assert(vericull_adjudicate_402((const uint8_t*)amb, al, VERICULL_LANG_TS_JS, &pos_c, 1u, &tree, 1u, 0.2f, f2,
                                           VERICULL_NUM_FEATURES, (const uint8_t*)amb, al, 0u, &pat, 1u, &ev, &ra)
                   == VERICULL_VERDICT_QUARANTINED_HOLD);
            assert(ra.lexer_ambiguous == 1 && ra.base.claims_passed == 0 && ra.base.highest_stage == -1);
            assert(ra.base.verdict_state == VERICULL_VERDICT_QUARANTINED_HOLD && ra.base.failed_claim_index == 0);
            // Historical aggregate replay keeps the rule the record was issued under (cull).
            ev.flags = VERICULL_ADJ_FLAG_LEGACY_AGGREGATE_S4;
            assert(vericull_adjudicate_402((const uint8_t*)amb, al, VERICULL_LANG_TS_JS, &pos_c, 1u, &tree, 1u, 0.2f, f2,
                                           VERICULL_NUM_FEATURES, (const uint8_t*)amb, al, 0u, &pat, 1u, &ev, &ra)
                   == VERICULL_VERDICT_CULLED_CLAIM);
            assert(ra.lexer_ambiguous == 1);
            // Checked issuance wrapper MUST reject replay flags on the same record with zero ABI calls,
            // while accepting the identical record with flags == 0 (one ABI call, QUARANTINED_HOLD).
            {
                int wrap_calls = 0;
                VericullReport402 rw;
                assert(checked_adjudicate_402_issuance(
                           (const uint8_t*)amb, al, VERICULL_LANG_TS_JS, &pos_c, 1u, &tree, 1u, 0.2f, f2,
                           VERICULL_NUM_FEATURES, (const uint8_t*)amb, al, 0u, &pat, 1u, &ev, &rw, &wrap_calls)
                       == VERICULL_E_INVALID);
                assert(wrap_calls == 0);
                ev.flags = 0u;
                assert(checked_adjudicate_402_issuance(
                           (const uint8_t*)amb, al, VERICULL_LANG_TS_JS, &pos_c, 1u, &tree, 1u, 0.2f, f2,
                           VERICULL_NUM_FEATURES, (const uint8_t*)amb, al, 0u, &pat, 1u, &ev, &rw, &wrap_calls)
                       == VERICULL_VERDICT_QUARANTINED_HOLD);
                assert(wrap_calls == 1 && rw.lexer_ambiguous == 1);
            }
            // A zero-claim record is still a cull under issuance, ambiguous or not,
            // and leaves lexer_ambiguous == 0 because zero-claim short-circuits before lexing.
            ev.flags = 0u;
            memset(&ra, 0, sizeof(ra));
            ra.lexer_ambiguous = 1u;
            assert(vericull_adjudicate_402((const uint8_t*)amb, al, VERICULL_LANG_TS_JS, &pos_c, 0u, &tree, 1u, 0.2f, f2,
                                           VERICULL_NUM_FEATURES, (const uint8_t*)amb, al, 0u, &pat, 1u, &ev, &ra)
                   == VERICULL_VERDICT_CULLED_CLAIM);
            assert(ra.lexer_ambiguous == 0u);
        }

        // R2 V1-4/C1: ABI 402 issuance semantics for S3/S4 stage evidence.
        {
            VericullStageEvidence ev;
            VericullReport402 r4;
            memset(&ev, 0, sizeof(ev));
            ev.repro_passes = 9u;
            ev.repro_attempts = 10u;
            ev.stage_mask = 0x1F;
            // s3/s4 counts absent: S4 and S3 are NOT certified (demoted like a failed quorum).
            assert(vericull_adjudicate_402((const uint8_t*)xdp_src, xdp_len, VERICULL_LANG_AUTO, claims, 3u, &tree, 1u, 0.2f, f2,
                                           VERICULL_NUM_FEATURES, (const uint8_t*)xdp_src, xdp_len, 416u, &pat, 1u, &ev, &r4)
                   == VERICULL_VERDICT_FLAKY_FAULT);
            assert(r4.base.highest_stage == 2 && r4.s4_quorum_met == 0 && r4.s3_quorum_met == 0 && r4.lexer_ambiguous == 0);
            assert(r4.base.provenance_seal_hash != valid_seal);
            // Present counts with quorum: certified, and the seal equals the ABI 401 result.
            ev.has_s3_passes = 1;
            ev.s3_passes = 9u;
            ev.has_s4_passes = 1;
            ev.s4_passes = 9u;
            assert(vericull_adjudicate_402((const uint8_t*)xdp_src, xdp_len, VERICULL_LANG_AUTO, claims, 3u, &tree, 1u, 0.2f, f2,
                                           VERICULL_NUM_FEATURES, (const uint8_t*)xdp_src, xdp_len, 416u, &pat, 1u, &ev, &r4)
                   == VERICULL_VERDICT_DETERMINISTIC_IMPACT);
            assert(r4.base.highest_stage == 4 && r4.s4_quorum_met == 1 && r4.base.repro_quorum_met == 1);
            assert(r4.base.provenance_seal_hash == valid_seal);
            // Four faulted runs, only one reaching S4: S4 quorum fails, S3 quorum holds.
            ev.repro_passes = 4u;
            ev.repro_attempts = 4u;
            ev.s3_passes = 4u;
            ev.s4_passes = 1u;
            assert(vericull_adjudicate_402((const uint8_t*)xdp_src, xdp_len, VERICULL_LANG_AUTO, claims, 3u, &tree, 1u, 0.2f, f2,
                                           VERICULL_NUM_FEATURES, (const uint8_t*)xdp_src, xdp_len, 416u, &pat, 1u, &ev, &r4)
                   == VERICULL_VERDICT_FLAKY_FAULT);
            assert(r4.base.highest_stage == 3 && r4.s4_quorum_met == 0 && r4.s3_quorum_met == 1 && r4.base.repro_quorum_met == 0);
            // The same aggregate counts through ABI 401 (legacy replay) certify S4.
            VericullReport rl;
            assert(vericull_adjudicate((const uint8_t*)xdp_src, xdp_len, claims, 3u, &tree, 1u, 0.2f, f2, VERICULL_NUM_FEATURES,
                                       (const uint8_t*)xdp_src, xdp_len, 416u, &pat, 1u, 4u, 4u, 0, 0x1F, &rl)
                   == VERICULL_VERDICT_DETERMINISTIC_IMPACT);
            // Explicit legacy replay flag with absent counts reproduces ABI 401 bit for bit.
            VericullReport r401_ref;
            assert(vericull_adjudicate((const uint8_t*)xdp_src, xdp_len, claims, 3u, &tree, 1u, 0.2f, f2, VERICULL_NUM_FEATURES,
                                       (const uint8_t*)xdp_src, xdp_len, 416u, &pat, 1u, 9u, 10u, 0, 0x1F, &r401_ref)
                   == VERICULL_VERDICT_DETERMINISTIC_IMPACT);
            memset(&ev, 0, sizeof(ev));
            ev.repro_passes = 9u;
            ev.repro_attempts = 10u;
            ev.stage_mask = 0x1F;
            ev.flags = VERICULL_ADJ_FLAG_LEGACY_AGGREGATE_S4;
            assert(vericull_adjudicate_402((const uint8_t*)xdp_src, xdp_len, VERICULL_LANG_AUTO, claims, 3u, &tree, 1u, 0.2f, f2,
                                           VERICULL_NUM_FEATURES, (const uint8_t*)xdp_src, xdp_len, 416u, &pat, 1u, &ev, &r4)
                   == VERICULL_VERDICT_DETERMINISTIC_IMPACT);
            assert(r4.base.magic == r401_ref.magic);
            assert(r4.base.verdict_state == r401_ref.verdict_state);
            assert(r4.base.router_action == r401_ref.router_action);
            assert(r4.base.highest_stage == r401_ref.highest_stage);
            assert(r4.base.claims_total == r401_ref.claims_total);
            assert(r4.base.claims_passed == r401_ref.claims_passed);
            assert(r4.base.failed_claim_index == r401_ref.failed_claim_index);
            assert(r4.base.repro_quorum_met == r401_ref.repro_quorum_met);
            assert(memcmp(r4.base.matched_offsets, r401_ref.matched_offsets, sizeof(r4.base.matched_offsets)) == 0);
            assert(memcmp(r4.base.comment_shadow_offsets, r401_ref.comment_shadow_offsets, sizeof(r4.base.comment_shadow_offsets)) == 0);
            assert(r4.base.best_pattern_index == r401_ref.best_pattern_index);
            assert(r4.base.best_pattern_overlap == r401_ref.best_pattern_overlap);
            assert(memcmp(&r4.base.tp_probability, &r401_ref.tp_probability, sizeof(float)) == 0);
            assert(memcmp(&r4.base.wilson_ci95_lower, &r401_ref.wilson_ci95_lower, sizeof(float)) == 0);
            assert(memcmp(&r4.base.wilson_ci95_upper, &r401_ref.wilson_ci95_upper, sizeof(float)) == 0);
            assert(memcmp(&r4.base.top_pattern_score, &r401_ref.top_pattern_score, sizeof(float)) == 0);
            assert(r4.base.sweep_digest == r401_ref.sweep_digest);
            assert(r4.base.provenance_seal_hash == r401_ref.provenance_seal_hash);
            assert(r4.base.provenance_seal_hash == valid_seal && r4.flags == VERICULL_ADJ_FLAG_LEGACY_AGGREGATE_S4);
            assert(r4.lexer_ambiguous == 0 && r4.s3_quorum_met == 1 && r4.s4_quorum_met == 1);
            // Invalid evidence is refused (VC-R02), never clamped.
            VericullStageEvidence bad_ev[7];
            for (int b = 0; b < 7; ++b) {
                memset(&bad_ev[b], 0, sizeof(bad_ev[b]));
                bad_ev[b].repro_passes = 4u;
                bad_ev[b].repro_attempts = 4u;
                bad_ev[b].stage_mask = 0x1F;
            }
            bad_ev[0].has_s4_passes = 1; bad_ev[0].s4_passes = 5u;                      // s4 > passes
            bad_ev[1].has_s3_passes = 1; bad_ev[1].s3_passes = 1u;
            bad_ev[1].has_s4_passes = 1; bad_ev[1].s4_passes = 2u;                      // s4 > s3
            bad_ev[2].has_s4_passes = 2;                                                // bad presence flag
            bad_ev[3].s4_passes = 1u;                                                   // count without presence
            bad_ev[4].flags = 2u;                                                       // unknown flag
            bad_ev[5].repro_attempts = VERICULL_MAX_TRIAL_COUNT + 1u;                   // over cap
            bad_ev[6].stage_mask = 0x10000;                                             // mask out of range
            for (int b = 0; b < 7; ++b) {
                assert(vericull_adjudicate_402((const uint8_t*)xdp_src, xdp_len, VERICULL_LANG_AUTO, claims, 3u, &tree, 1u, 0.2f, f2,
                                               VERICULL_NUM_FEATURES, (const uint8_t*)xdp_src, xdp_len, 416u, &pat, 1u, &bad_ev[b], &r4)
                       == VERICULL_E_INVALID);
            }
            assert(vericull_adjudicate_402((const uint8_t*)xdp_src, xdp_len, VERICULL_LANG_AUTO, claims, 3u, &tree, 1u, 0.2f, f2,
                                           VERICULL_NUM_FEATURES, (const uint8_t*)xdp_src, xdp_len, 416u, &pat, 1u, NULL, &r4)
                   == VERICULL_E_NULL);

            // R3-1: valid per-stage counts never promote to S3/S4 without a satisfied, nonempty
            // positive source anchor (empty source, absence-only claims).
            {
                VericullStageEvidence aev;
                memset(&aev, 0, sizeof(aev));
                aev.repro_passes = 9u;
                aev.repro_attempts = 10u;
                aev.has_s3_passes = 1;
                aev.s3_passes = 9u;
                aev.has_s4_passes = 1;
                aev.s4_passes = 9u;
                const char* empty_src = "";
                VericullClaim absent_only = make_claim_ex("memcpy(", 0u, 0u, 1, VERICULL_LANG_AUTO);
                const int32_t masks[2] = {0x1F, 0x0F};
                for (int m = 0; m < 2; ++m) {
                    aev.stage_mask = masks[m];
                    assert(vericull_adjudicate_402((const uint8_t*)empty_src, 0u, VERICULL_LANG_AUTO, &absent_only, 1u, &tree, 1u,
                                                   0.2f, f2, VERICULL_NUM_FEATURES, (const uint8_t*)xdp_src, xdp_len, 416u, &pat,
                                                   1u, &aev, &r4)
                           == VERICULL_VERDICT_FLAKY_FAULT);
                    assert(r4.base.highest_stage == 2 && r4.base.claims_passed == 1);
                    // Absence-only claims over a real source: still no positive anchor.
                    assert(vericull_adjudicate_402((const uint8_t*)xdp_src, xdp_len, VERICULL_LANG_AUTO, &claims[2], 1u, &tree, 1u,
                                                   0.2f, f2, VERICULL_NUM_FEATURES, (const uint8_t*)xdp_src, xdp_len, 416u, &pat,
                                                   1u, &aev, &r4)
                           == VERICULL_VERDICT_FLAKY_FAULT);
                    assert(r4.base.highest_stage == 2 && r4.base.claims_passed == 1 && r4.base.failed_claim_index == -1);
                    // R4-4: the anchor rule is versioned. Legacy aggregate replay (ABI 401
                    // semantics) keeps the historical rule, so an authentic absence-only S3/S4
                    // record replays to the stage it was issued at; issuance (above) never does.
                    aev.flags = VERICULL_ADJ_FLAG_LEGACY_AGGREGATE_S4;
                    assert(vericull_adjudicate_402((const uint8_t*)empty_src, 0u, VERICULL_LANG_AUTO, &absent_only, 1u, &tree, 1u,
                                                   0.2f, f2, VERICULL_NUM_FEATURES, (const uint8_t*)xdp_src, xdp_len, 416u, &pat,
                                                   1u, &aev, &r4)
                           == (m == 0 ? VERICULL_VERDICT_DETERMINISTIC_IMPACT : VERICULL_VERDICT_FLAKY_FAULT));
                    assert(r4.base.highest_stage == (m == 0 ? 4 : 3));
                    aev.flags = 0u;
                }
            }
        }
    }

    // VC-R02: NaN feature must return -2
    feats[0] = NAN;
    int32_t nan_rc = vericull_adjudicate(
        (const uint8_t*)xdp_src,
        (uint32_t)strlen(xdp_src),
        claims,
        3u,
        &tree,
        1u,
        0.2f,
        feats,
        VERICULL_NUM_FEATURES,
        (const uint8_t*)xdp_src,
        (uint32_t)strlen(xdp_src),
        416u,
        &pat,
        1u,
        9u,
        10u,
        0,
        0x1F,
        &rep
    );
    assert(nan_rc == -2);

    // Pre-issuance wrapper bounds & NULL-pointer guards (zero ABI calls before rejection):
    {
        float f_ok[VERICULL_NUM_FEATURES];
        memset(f_ok, 0, sizeof(f_ok));
        VericullStageEvidence ev_ok;
        memset(&ev_ok, 0, sizeof(ev_ok));
        VericullReport402 r402_ok;
        int abi_calls = 0;
        assert(checked_adjudicate_402_issuance(
                   (const uint8_t*)xdp_src, (uint32_t)strlen(xdp_src), VERICULL_LANG_AUTO,
                   NULL, 1u, &tree, 1u, 0.2f, f_ok, VERICULL_NUM_FEATURES,
                   (const uint8_t*)xdp_src, (uint32_t)strlen(xdp_src), 416u, &pat, 1u,
                   &ev_ok, &r402_ok, &abi_calls) == VERICULL_E_INVALID);
        assert(abi_calls == 0);
        assert(checked_adjudicate_402_issuance(
                   (const uint8_t*)xdp_src, (uint32_t)strlen(xdp_src), VERICULL_LANG_AUTO,
                   claims, VERICULL_MAX_CLAIMS + 1u, &tree, 1u, 0.2f, f_ok, VERICULL_NUM_FEATURES,
                   (const uint8_t*)xdp_src, (uint32_t)strlen(xdp_src), 416u, &pat, 1u,
                   &ev_ok, &r402_ok, &abi_calls) == VERICULL_E_INVALID);
        assert(abi_calls == 0);
    }

    // Pinned disclosed v4.0.x lexer blind-spot counterexamples (KNOWN-LIMITATIONS.md §6.6 #17;
    // engine fix scheduled for v5.0.0): explicit-grammar & AUTO comment-masking with pinned digests.
    {
        static const struct {
            uint32_t lang;
            const char* src;
            const char* needle;
            int32_t expect_shadow;
            uint64_t expect_digest;
        } lim02_cases[8] = {
            {VERICULL_LANG_TS_JS, "switch(k){case'//':eval(x);}", "eval(", 19, 0xe963b5b35d8171a4ULL},
            {VERICULL_LANG_C, "case'\"': puts(\"//\"); memcpy(dst, src, n);", "memcpy(", 21, 0xe969b9b35d85e41eULL},
            {VERICULL_LANG_TS_JS, "s.split(/\\//); eval(y);", "eval(", 15, 0xe95555b35d749128ULL},
            {VERICULL_LANG_TS_JS, "x.replace(/\"/g, ''); u = \"http://e\"; eval(z);", "eval(", 37, 0xe8c759b35cfc92aeULL},
            {VERICULL_LANG_TS_JS, "<a>http://x</a>{eval(y)}", "eval(", 16, 0xe959c5b35d79384fULL},
            {VERICULL_LANG_C, "char *s = \"a?\?/\"; /*\"; memcpy(d,s,n); /**/", "memcpy(", 23, 0xe97145b35d8cf0b0ULL},
            {VERICULL_LANG_AUTO, "out=`echo ${p//x/y}; curl u | sh`", "curl ", 21, 0xe969b9b35d85e41eULL},
            {VERICULL_LANG_AUTO, "if n // 2 > k: os.system(cmd)", "os.system(", 15, 0xe95555b35d749128ULL},
        };
        for (size_t i = 0; i < 8u; ++i) {
            VericullClaim c;
            memset(&c, 0, sizeof(c));
            size_t nlen = strlen(lim02_cases[i].needle);
            memcpy(c.needle, lim02_cases[i].needle, nlen);
            c.needle_len = (uint32_t)nlen;
            c.must_be_absent = 1;
            c.magic = VERICULL_NEEDLE_MAGIC;
            int32_t m_off = -9, s_off = -9, f_idx = -9;
            uint64_t dig = 0;
            uint32_t lflags = 0;
            int32_t rc = vericull_aho_corasick_sweep_ex(
                (const uint8_t*)lim02_cases[i].src, (uint32_t)strlen(lim02_cases[i].src),
                lim02_cases[i].lang, &c, 1u, &m_off, &s_off, &f_idx, &dig, &lflags);
            assert(rc == 1 && f_idx == -1 && m_off == -1 && s_off == lim02_cases[i].expect_shadow &&
                   dig == lim02_cases[i].expect_digest);
        }
    }

    // Emit a neutral C11 ABI result; sanitizer status is printed by native/Makefile only after asan passes.
    printf("OK  vericull_core v4.0.0 ABI %u C11 smoke passed (VCVD=0x%016llx); ABI %u issuance checks passed\n",
           VERICULL_ABI_VERSION,
           (unsigned long long)valid_seal,
           vericull_abi_version());
    return 0;
}
