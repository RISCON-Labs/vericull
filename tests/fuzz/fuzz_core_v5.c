/*
 * fuzz_core_v5.c - coverage-guided fuzzing of the ABI 500 core, which reads untrusted text.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 *
 * libFuzzer:  clang -std=c11 -g -O1 -ffp-contract=off -fsanitize=fuzzer,address,undefined \
 *                   -fno-sanitize-recover=undefined -Iinclude -Inative \
 *                   tests/fuzz/fuzz_core_v5.c native/vericull_core_v5.c -o fuzz_core_v5
 * Replay:     the same line with -DVERICULL_FUZZ_REPLAY and without "fuzzer,", then give it input files.
 *
 * The sanitizers look for memory errors and undefined behaviour. The CHECK lines look for wrong
 * answers: they compare the results with what include/vericull_core_v5.h promises.
 */
#include "vericull_core_v5.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #cond); \
            abort();                                                         \
        }                                                                    \
    } while (0)

typedef struct {
    const uint8_t* p;
    size_t left;
} Reader;

static void take(Reader* r, void* out, size_t n) {
    const size_t k = n < r->left ? n : r->left;
    memset(out, 0, n);
    if (k) memcpy(out, r->p, k);
    r->p += k;
    r->left -= k;
}

static uint8_t take8(Reader* r) {
    uint8_t v;
    take(r, &v, 1u);
    return v;
}

static uint32_t take32(Reader* r) {
    uint32_t v;
    take(r, &v, 4u);
    return v;
}

/* A needle is usually cut out of the text, so that the search has something to find. */
static void read_claim(Reader* r, const uint8_t* text, uint32_t len, VericullV5Claim* c) {
    const uint8_t how = take8(r);
    const uint32_t at = take32(r), size = 1u + take8(r) % 63u;
    memset(c, 0, sizeof *c);
    c->magic = VERICULL_V5_NEEDLE_MAGIC;
    c->must_be_absent = (how & 1u) ? 1 : 0;
    c->needle_len = size;
    if ((how & 2u) || len < size) take(r, c->needle, size);
    else memcpy(c->needle, text + at % (len - size + 1u), size);
    if (how & 4u) c->span_start = len ? take32(r) % (len + 1u) : 0u;
    if (how & 8u) c->span_end = len ? take32(r) % (len + 1u) : 0u;
    c->lang_hint = (how >> 4) % 8u;
    if (how == 0xFFu) take(r, c, sizeof *c); /* sometimes an arbitrary descriptor */
}

/* Mostly a small valid tree, sometimes arbitrary bytes. */
static void read_tree(Reader* r, VericullV5GBDTTree* t) {
    const uint8_t how = take8(r);
    memset(t, 0, sizeof *t);
    if (how == 0xFFu) {
        take(r, t, sizeof *t);
        return;
    }
    t->num_nodes = 3;
    for (int i = 0; i < VERICULL_V5_MAX_NODES; ++i) t->left_children[i] = t->right_children[i] = -1;
    t->left_children[0] = 1;
    t->right_children[0] = 2;
    t->split_indices[0] = (int32_t)(how % VERICULL_V5_NUM_FEATURES);
    t->split_conditions[0] = (float)((int)take8(r) - 128) / 16.0f;
    t->base_weights[1] = (float)((int)take8(r) - 128) / 32.0f;
    t->base_weights[2] = (float)((int)take8(r) - 128) / 32.0f;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static VericullV5PatternItem patterns[4];
    VericullV5Claim claims[4];
    VericullV5GBDTTree trees[2];
    VericullV5StageEvidence ev;
    float features[VERICULL_V5_NUM_FEATURES];
    Reader r = { data, size };

    const uint32_t lang = take8(&r) % 11u;
    const uint32_t num_claims = take8(&r) % 5u, num_trees = take8(&r) % 3u, num_patterns = take8(&r) % 5u;
    const size_t want = take32(&r) % 4096u;
    const uint32_t len = (uint32_t)(want < r.left ? want : r.left);
    /* Exact-size heap copy: a read of one byte past either end is an ASan report. */
    uint8_t* text = (uint8_t*)malloc(len ? len : 1u);
    if (!text) return 0;
    take(&r, text, len);

    for (uint32_t i = 0; i < num_claims; ++i) read_claim(&r, text, len, &claims[i]);
    for (uint32_t i = 0; i < num_trees; ++i) read_tree(&r, &trees[i]);
    for (uint32_t i = 0; i < num_patterns; ++i) {
        memset(&patterns[i], 0, sizeof patterns[i]);
        patterns[i].scope = take8(&r) % 5u;
        patterns[i].cwe_id = take8(&r);
        patterns[i].token_count = take8(&r);
        patterns[i].num_tokens = take8(&r) % 40u;
        take(&r, patterns[i].tokens, sizeof patterns[i].tokens);
    }
    for (int i = 0; i < VERICULL_V5_NUM_FEATURES; ++i) features[i] = (float)((int)take8(&r) - 128) / 8.0f;
    if (take8(&r) == 0xFFu) take(&r, features, sizeof features);

    memset(&ev, 0, sizeof ev);
    ev.repro_attempts = take8(&r);
    ev.repro_passes = ev.repro_attempts ? take8(&r) % (ev.repro_attempts + 1u) : 0u;
    ev.has_s3_passes = take8(&r) & 1;
    ev.s3_passes = ev.has_s3_passes ? take8(&r) % (ev.repro_passes + 1u) : 0u;
    ev.has_s4_passes = take8(&r) & 1;
    ev.s4_passes = ev.has_s4_passes ? take8(&r) % ((ev.has_s3_passes ? ev.s3_passes : ev.repro_passes) + 1u) : 0u;
    ev.has_static_invariant = take8(&r) & 1;
    ev.stage_mask = (int32_t)(take32(&r) & 0xFFFFu);
    ev.flags = (take8(&r) & 1u) ? VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS : 0u;
    ev.has_signed_exec_witness = take8(&r) & 1;
    if (ev.has_signed_exec_witness) ev.witness_digest_sha256[0] = 1u;
    if (take8(&r) == 0xFFu) take(&r, &ev, sizeof ev);

    /* 1. Every byte of the text is counted exactly once. */
    VericullV5LexStats st;
    CHECK(vericull_v5_lex_inspect_ex(text, len, lang, &st) == VERICULL_V5_OK);
    CHECK(st.total_bytes == len);
    CHECK((uint64_t)st.code_bytes + st.comment_bytes + st.literal_bytes == len);
    CHECK(st.line_count <= len + 1u && (len == 0u || st.line_count >= 1u));

    /* 2. A match that is reported is really there, and an ambiguous text satisfies nothing. */
    int32_t found[4] = { -1, -1, -1, -1 }, shadow[4], failed = 0;
    uint64_t digest = 0u;
    uint32_t flags = 0u;
    const int32_t passed = vericull_v5_aho_corasick_sweep_ex(text, len, lang, claims, num_claims, found, shadow, &failed, &digest, &flags);
    CHECK(passed <= (int32_t)num_claims);
    if (passed >= 0) {
        if (flags & VERICULL_V5_SWEEP_FLAG_LEXER_AMBIGUOUS) CHECK(passed == 0);
        for (uint32_t i = 0; i < num_claims; ++i) {
            if (found[i] < 0) continue;
            CHECK((uint64_t)(uint32_t)found[i] + claims[i].needle_len <= len);
            CHECK(memcmp(text + found[i], claims[i].needle, claims[i].needle_len) == 0);
            CHECK((uint32_t)found[i] >= claims[i].span_start);
        }
    }

    /* 3. The model answers inside its documented range or refuses. */
    float base, prob = -1.0f, score = -1.0f;
    int32_t action = -1, best = -1, overlap = -1;
    base = (float)((int)take8(&r) - 128) / 16.0f;
    const int32_t routed = vericull_v5_gbdt_eval(trees, num_trees, base, features, VERICULL_V5_NUM_FEATURES, &prob, &action);
    if (routed >= 0) {
        CHECK(routed == action && action <= 2);
        CHECK(prob >= 0.0f && prob <= 1.0f);
        CHECK(action == (prob < 0.30f ? 0 : prob < 0.70f ? 1 : 2));
    }
    if (vericull_v5_pattern_recall_ex(text, len, take8(&r), patterns, num_patterns, &score, &best, &overlap) >= 0)
        CHECK(best >= -1 && best < (int32_t)num_patterns);

    /* 4. The verdict repeats, agrees with the sweep, and ignores stage bits 5..15. */
    VericullV5Report a, b;
    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    const int32_t v = vericull_v5_adjudicate_500(text, len, lang, claims, num_claims, trees, num_trees, base, features, VERICULL_V5_NUM_FEATURES,
                                                 text, len, 0u, patterns, num_patterns, &ev, &a);
    if (v >= 0) {
        CHECK(v <= 4 && v == a.verdict_state);
        CHECK(a.claims_passed == passed && a.sweep_digest == digest);
        if (v == VERICULL_V5_VERDICT_DETERMINISTIC_IMPACT) {
            CHECK(a.s4_quorum_met == 1 && a.lexer_ambiguous == 0);
            CHECK(!(ev.flags & VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS) || ev.has_signed_exec_witness == 1);
        }
        ev.stage_mask ^= 0xFFE0;
        CHECK(vericull_v5_adjudicate_500(text, len, lang, claims, num_claims, trees, num_trees, base, features, VERICULL_V5_NUM_FEATURES,
                                         text, len, 0u, patterns, num_patterns, &ev, &b) == v);
        CHECK(memcmp(&a, &b, sizeof a) == 0);
    }
    free(text);
    return 0;
}

#ifdef VERICULL_FUZZ_REPLAY
/* Without file names: a fixed pseudo-random run, for compilers that ship no libFuzzer. */
int main(int argc, char** argv) {
    static uint8_t buf[1u << 16];
    for (int i = 1; i < argc; ++i) {
        FILE* f = fopen(argv[i], "rb");
        if (!f) return 2;
        const size_t n = fread(buf, 1u, sizeof buf, f);
        fclose(f);
        LLVMFuzzerTestOneInput(buf, n);
    }
    if (argc == 1) {
        static const char alphabet[] = "/*\"'`#\\\n\r${}rRf(){}<>= abxyz01\xEF\xBB\xBF";
        uint64_t s = 20261225u;
        for (int run = 0; run < 200000; ++run) {
            size_t n = 0u;
            const size_t size = (size_t)(s % 1500u);
            while (n < size) {
                s ^= s << 13; s ^= s >> 7; s ^= s << 17;
                buf[n] = (n < 8u || (s >> 40) % 5u == 0u) ? (uint8_t)(s >> 24) : (uint8_t)alphabet[(s >> 24) % (sizeof alphabet - 1u)];
                ++n;
            }
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            LLVMFuzzerTestOneInput(buf, n);
        }
    }
    puts("replay finished: no check failed");
    return 0;
}
#endif
