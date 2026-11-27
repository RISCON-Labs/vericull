/*
 * cleanroom_spec_verifier.c - Spec-Only Clean-Room ISO C11 Independent Verifier (Phase 9)
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Strictly clean-room ISO C11 implementation derived from published specifications alone:
 *   - ZERO repository headers included (ISO C11 standard headers only).
 *   - Implements:
 *       1. IETF FNV-1a 64-bit hash (draft-eastlake-fnv)
 *       2. Steele-Lea-Flood SplitMix64 mixer (OOPSLA 2014)
 *       3. IEEE-754 binary32 Wilson 95% confidence interval & quorum gate (z = 1.959964f)
 *       4. 64-tree binary32 GBDT evaluator with strict VC-R02 / R3-15 DAG, reachability & finite
 *          admission guards and 0.30f / 0.70f 3-band router partition
 *       5. ABI 401/402 stage-evidence verdict state machine & 5-round SplitMix64 VCVD seal
 *   - Does NOT implement the 7-mode source lexer or VCSF-36 feature extractor; those inputs are
 *     supplied explicitly over the line-oriented stdin protocol for cross-family verification.
 */

#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CR_MAX_TREES      128u
#define CR_MAX_NODES      32u
#define CR_NUM_FEATURES   36u
#define CR_MAX_TRIALS     100000u
#define CR_LINE_BUF       16384u

#define CR_FNV_OFFSET_64  UINT64_C(0xCBF29CE484222325)
#define CR_FNV_PRIME_64   UINT64_C(0x100000001B3)
#define CR_VCVD_SALT_64   UINT64_C(0x5645524943554C34)

#define CR_ACTION_CULL        0
#define CR_ACTION_QUARANTINE  1
#define CR_ACTION_ESCALATE    2

#define CR_VERDICT_CULLED_CLAIM         0
#define CR_VERDICT_QUARANTINED_HOLD     1
#define CR_VERDICT_STATIC_INVARIANT     2
#define CR_VERDICT_FLAKY_FAULT          3
#define CR_VERDICT_DETERMINISTIC_IMPACT 4

typedef struct {
    int32_t num_nodes;
    int32_t si[CR_MAX_NODES];
    float   sc[CR_MAX_NODES];
    int32_t lc[CR_MAX_NODES];
    int32_t rc[CR_MAX_NODES];
    float   bw[CR_MAX_NODES];
} CrTree;

typedef struct {
    uint32_t num_trees;
    float    base_score;
    CrTree   trees[CR_MAX_TREES];
} CrModel;

static uint32_t f32_to_bits(float v) {
    uint32_t u = 0u;
    memcpy(&u, &v, sizeof(u));
    return u;
}

static float bits_to_f32(uint32_t u) {
    float v = 0.0f;
    memcpy(&v, &u, sizeof(v));
    return v;
}

static uint64_t cr_fnv1a64(const uint8_t *buf, size_t len) {
    uint64_t h = CR_FNV_OFFSET_64;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)buf[i];
        h *= CR_FNV_PRIME_64;
    }
    return h;
}

static uint64_t cr_splitmix64(uint64_t z) {
    z += UINT64_C(0x9E3779B97F4A7C15);
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static void cr_wilson_ci95_f32(uint32_t k, uint32_t n, float *out_lo, float *out_hi) {
    if (n == 0u) {
        *out_lo = 0.0f;
        *out_hi = 1.0f;
        return;
    }
    if (k > n) {
        k = n;
    }
    const float z = 1.959964f;
    const float z2 = z * z;
    const float nf = (float)n;
    const float pf = ((float)k) / nf;
    const float denom = 1.0f + (z2 / nf);
    const float center = (pf + (z2 / (2.0f * nf))) / denom;
    const float rad = ((pf * (1.0f - pf)) / nf) + (z2 / ((4.0f * nf) * nf));
    const float margin = (z * sqrtf(rad)) / denom;
    const float raw_lo = center - margin;
    const float raw_hi = center + margin;
    *out_lo = (k == 0u || raw_lo < 0.0f) ? 0.0f : raw_lo;
    *out_hi = (k == n || raw_hi > 1.0f) ? 1.0f : raw_hi;
}

static int cr_stage_quorum(uint32_t passes, uint32_t attempts) {
    if (attempts < 4u || passes > attempts) {
        return 0;
    }
    float lo = 0.0f, hi = 1.0f;
    cr_wilson_ci95_f32(passes, attempts, &lo, &hi);
    return (lo >= 0.50f) ? 1 : 0;
}

static int cr_gbdt_eval(
    const CrModel *model,
    const float features[CR_NUM_FEATURES],
    float *out_prob,
    int32_t *out_action
) {
    if (!isfinite(model->base_score)) {
        return -2;
    }
    for (uint32_t f = 0u; f < CR_NUM_FEATURES; ++f) {
        if (!isfinite(features[f])) {
            return -2;
        }
    }
    float sum = model->base_score;
    for (uint32_t t = 0u; t < model->num_trees; ++t) {
        const CrTree *tr = &model->trees[t];
        if (tr->num_nodes <= 0 || (uint32_t)tr->num_nodes > CR_MAX_NODES) {
            return -2;
        }
        /* Strict VC-R02 & R3-15 full-tree structural & reachability admission */
        for (int32_t n = 0; n < tr->num_nodes; ++n) {
            if (!isfinite(tr->sc[n]) || !isfinite(tr->bw[n])) {
                return -2;
            }
            const int32_t lc = tr->lc[n];
            const int32_t rc = tr->rc[n];
            if (lc == -1 && rc == -1) {
                continue;
            }
            if (lc < 0 || lc >= tr->num_nodes || rc < 0 || rc >= tr->num_nodes) {
                return -2;
            }
            if (tr->si[n] < 0 || (uint32_t)tr->si[n] >= CR_NUM_FEATURES) {
                return -2;
            }
        }
        uint8_t seen[CR_MAX_NODES];
        memset(seen, 0, sizeof(seen));
        int32_t stack[2 * CR_MAX_NODES + 2];
        int32_t sp = 0;
        int32_t visited = 0;
        stack[sp++] = 0;
        while (sp > 0) {
            const int32_t cur = stack[--sp];
            if (cur < 0 || cur >= tr->num_nodes || seen[cur]) {
                return -2;
            }
            seen[cur] = 1u;
            visited += 1;
            if (tr->lc[cur] != -1) {
                stack[sp++] = tr->lc[cur];
                stack[sp++] = tr->rc[cur];
            }
        }
        if (visited != tr->num_nodes) {
            return -2;
        }

        int32_t node = 0;
        int32_t guard = 0;
        while (node >= 0 && node < tr->num_nodes && guard <= tr->num_nodes) {
            const int32_t lc = tr->lc[node];
            const int32_t rc = tr->rc[node];
            if (lc == -1 && rc == -1) {
                break;
            }
            guard += 1;
            if (guard > tr->num_nodes) {
                return -2;
            }
            node = (features[tr->si[node]] < tr->sc[node]) ? lc : rc;
        }
        if (node < 0 || node >= tr->num_nodes || tr->lc[node] != -1 || tr->rc[node] != -1) {
            return -2;
        }
        sum += tr->bw[node];
        if (!isfinite(sum)) {
            return -2;
        }
    }

    float prob = 0.0f;
    if (sum <= -88.0f) {
        prob = 0.0f;
    } else if (sum >= 88.0f) {
        prob = 1.0f;
    } else {
        prob = 1.0f / (1.0f + expf(-sum));
    }
    if (!isfinite(prob)) {
        return -2;
    }
    *out_prob = prob;
    if (prob >= 0.70f) {
        *out_action = CR_ACTION_ESCALATE;
    } else if (prob >= 0.30f) {
        *out_action = CR_ACTION_QUARANTINE;
    } else {
        *out_action = CR_ACTION_CULL;
    }
    return 0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int parse_u32_tok(const char *tok, uint32_t *out, int base) {
    if (!tok || *tok == '\0') return -1;
    size_t len = 0u;
    for (const char *p = tok; *p != '\0'; ++p) {
        if (base == 10) {
            if (*p < '0' || *p > '9') return -1;
        } else if (base == 16) {
            if (hex_nibble(*p) < 0) return -1;
        } else {
            return -1;
        }
        ++len;
    }
    if (base == 16 && len > 8u) return -1;
    if (base == 10 && len > 10u) return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(tok, &end, base);
    if (errno != 0 || end == tok || *end != '\0' || v > UINT32_MAX) return -1;
    *out = (uint32_t)v;
    return 0;
}

static int parse_i32_tok(const char *tok, int32_t *out) {
    if (!tok || *tok == '\0') return -1;
    const char *p = tok;
    if (*p == '-') ++p;
    if (*p == '\0') return -1;
    size_t digits = 0u;
    for (; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') return -1;
        ++digits;
    }
    if (digits > 10u) return -1;
    errno = 0;
    char *end = NULL;
    long long v = strtoll(tok, &end, 10);
    if (errno != 0 || end == tok || *end != '\0' || v < INT32_MIN || v > INT32_MAX) return -1;
    *out = (int32_t)v;
    return 0;
}

static int parse_u64_hex_tok(const char *tok, uint64_t *out) {
    if (!tok || *tok == '\0') return -1;
    size_t len = 0u;
    for (const char *p = tok; *p != '\0'; ++p) {
        if (hex_nibble(*p) < 0) return -1;
        ++len;
    }
    if (len == 0u || len > 16u) return -1;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(tok, &end, 16);
    if (errno != 0 || end == tok || *end != '\0') return -1;
    *out = (uint64_t)v;
    return 0;
}

static char *next_tok(char **cursor) {
    char *p = *cursor;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
    if (*p == '\0') {
        *cursor = p;
        return NULL;
    }
    char *start = p;
    while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') ++p;
    if (*p != '\0') {
        *p = '\0';
        ++p;
    }
    *cursor = p;
    return start;
}

int main(void) {
    static char line[CR_LINE_BUF];
    static CrModel model;
    memset(&model, 0, sizeof(model));
    int model_loaded = 0;

    while (fgets(line, (int)sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        if (len > 0u && line[len - 1u] != '\n' && !feof(stdin)) {
            printf("ERR_INVALID line_too_long\n");
            return 2;
        }
        char *cur = line;
        char *cmd = next_tok(&cur);
        if (!cmd) {
            continue;
        }

        if (strcmp(cmd, "FNV1A64") == 0) {
            char *hex = next_tok(&cur);
            if (!hex || next_tok(&cur) != NULL) {
                printf("ERR_INVALID fnv_args\n");
                continue;
            }
            if (strcmp(hex, "-") == 0) {
                printf("OK 0x%016llx\n", (unsigned long long)cr_fnv1a64(NULL, 0u));
                continue;
            }
            size_t hlen = strlen(hex);
            if ((hlen & 1u) != 0u || hlen > 8192u) {
                printf("ERR_INVALID fnv_hex\n");
                continue;
            }
            uint8_t buf[4096];
            int bad = 0;
            for (size_t i = 0; i < hlen / 2u; ++i) {
                int hi = hex_nibble(hex[2u * i]);
                int lo = hex_nibble(hex[2u * i + 1u]);
                if (hi < 0 || lo < 0) {
                    bad = 1;
                    break;
                }
                buf[i] = (uint8_t)((hi << 4) | lo);
            }
            if (bad) {
                printf("ERR_INVALID fnv_hex\n");
                continue;
            }
            printf("OK 0x%016llx\n", (unsigned long long)cr_fnv1a64(buf, hlen / 2u));
        } else if (strcmp(cmd, "SPLITMIX64") == 0) {
            uint64_t x = 0u;
            if (parse_u64_hex_tok(next_tok(&cur), &x) != 0 || next_tok(&cur) != NULL) {
                printf("ERR_INVALID splitmix_args\n");
                continue;
            }
            printf("OK 0x%016llx\n", (unsigned long long)cr_splitmix64(x));
        } else if (strcmp(cmd, "WILSON") == 0) {
            uint32_t k = 0u, n = 0u;
            if (parse_u32_tok(next_tok(&cur), &k, 10) != 0 ||
                parse_u32_tok(next_tok(&cur), &n, 10) != 0 ||
                next_tok(&cur) != NULL || k > n || n > CR_MAX_TRIALS) {
                printf("ERR_INVALID wilson_args\n");
                continue;
            }
            float lo = 0.0f, hi = 1.0f;
            cr_wilson_ci95_f32(k, n, &lo, &hi);
            int q = (n >= 4u && lo >= 0.50f) ? 1 : 0;
            printf("OK 0x%08x 0x%08x %d\n", f32_to_bits(lo), f32_to_bits(hi), q);
        } else if (strcmp(cmd, "LOAD_MODEL") == 0) {
            uint32_t ntrees = 0u, base_bits = 0u;
            if (parse_u32_tok(next_tok(&cur), &ntrees, 10) != 0 ||
                parse_u32_tok(next_tok(&cur), &base_bits, 16) != 0 ||
                next_tok(&cur) != NULL || ntrees > CR_MAX_TREES) {
                printf("ERR_INVALID load_model_header\n");
                model_loaded = 0;
                continue;
            }
            memset(&model, 0, sizeof(model));
            model.num_trees = ntrees;
            model.base_score = bits_to_f32(base_bits);
            int ok = 1;
            for (uint32_t t = 0u; t < ntrees; ++t) {
                if (fgets(line, (int)sizeof(line), stdin) == NULL) {
                    ok = 0;
                    break;
                }
                size_t tlen = strlen(line);
                if (tlen > 0u && line[tlen - 1u] != '\n' && !feof(stdin)) {
                    printf("ERR_INVALID line_too_long\n");
                    return 2;
                }
                char *tc = line;
                char *tcmd = next_tok(&tc);
                int32_t nn = 0;
                if (!tcmd || strcmp(tcmd, "TREE") != 0 || parse_i32_tok(next_tok(&tc), &nn) != 0) {
                    ok = 0;
                    break;
                }
                model.trees[t].num_nodes = nn;
                int32_t store_n = (nn > 0 && (uint32_t)nn <= CR_MAX_NODES) ? nn : 0;
                for (int32_t i = 0; i < store_n; ++i) {
                    if (parse_i32_tok(next_tok(&tc), &model.trees[t].si[i]) != 0) { ok = 0; break; }
                }
                for (int32_t i = 0; ok && i < store_n; ++i) {
                    uint32_t b = 0u;
                    if (parse_u32_tok(next_tok(&tc), &b, 16) != 0) { ok = 0; break; }
                    model.trees[t].sc[i] = bits_to_f32(b);
                }
                for (int32_t i = 0; ok && i < store_n; ++i) {
                    if (parse_i32_tok(next_tok(&tc), &model.trees[t].lc[i]) != 0) { ok = 0; break; }
                }
                for (int32_t i = 0; ok && i < store_n; ++i) {
                    if (parse_i32_tok(next_tok(&tc), &model.trees[t].rc[i]) != 0) { ok = 0; break; }
                }
                for (int32_t i = 0; ok && i < store_n; ++i) {
                    uint32_t b = 0u;
                    if (parse_u32_tok(next_tok(&tc), &b, 16) != 0) { ok = 0; break; }
                    model.trees[t].bw[i] = bits_to_f32(b);
                }
                if (ok && next_tok(&tc) != NULL) { ok = 0; }
                if (!ok) break;
            }
            if (!ok) {
                model_loaded = 0;
                printf("ERR_INVALID load_model_tree\n");
            } else {
                model_loaded = 1;
                printf("OK LOADED %u\n", ntrees);
            }
        } else if (strcmp(cmd, "GBDT_EVAL") == 0) {
            if (!model_loaded) {
                printf("ERR_INVALID no_model\n");
                continue;
            }
            float feats[CR_NUM_FEATURES];
            int ok = 1;
            for (uint32_t f = 0u; f < CR_NUM_FEATURES; ++f) {
                uint32_t b = 0u;
                if (parse_u32_tok(next_tok(&cur), &b, 16) != 0) {
                    ok = 0;
                    break;
                }
                feats[f] = bits_to_f32(b);
            }
            if (!ok || next_tok(&cur) != NULL) {
                printf("ERR_INVALID gbdt_args\n");
                continue;
            }
            float prob = 0.0f;
            int32_t act = -1;
            if (cr_gbdt_eval(&model, feats, &prob, &act) != 0) {
                printf("ERR_INVALID vc_r02\n");
            } else {
                printf("OK %d 0x%08x\n", act, f32_to_bits(prob));
            }
        } else if (strcmp(cmd, "ADJUDICATE") == 0) {
            if (!model_loaded) {
                printf("ERR_INVALID no_model\n");
                continue;
            }
            uint32_t legacy_agg = 0u, num_claims = 0u, ambiguous = 0u, pos_anchor = 0u, static_pol = 0u;
            uint32_t has_static = 0u, stage_mask = 0u, repro_p = 0u, repro_n = 0u;
            uint32_t has_s3 = 0u, s3_p = 0u, has_s4 = 0u, s4_p = 0u;
            int32_t claims_passed = 0, failed_idx = -1, pat_idx = -1;
            uint64_t sweep_digest = 0u;
            int ok = 1;
            if (parse_u32_tok(next_tok(&cur), &legacy_agg, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &num_claims, 10) != 0) ok = 0;
            if (ok && parse_i32_tok(next_tok(&cur), &claims_passed) != 0) ok = 0;
            if (ok && parse_i32_tok(next_tok(&cur), &failed_idx) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &ambiguous, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &pos_anchor, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &static_pol, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &has_static, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &stage_mask, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &repro_p, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &repro_n, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &has_s3, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &s3_p, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &has_s4, 10) != 0) ok = 0;
            if (ok && parse_u32_tok(next_tok(&cur), &s4_p, 10) != 0) ok = 0;
            if (ok && parse_u64_hex_tok(next_tok(&cur), &sweep_digest) != 0) ok = 0;
            if (ok && parse_i32_tok(next_tok(&cur), &pat_idx) != 0) ok = 0;
            float feats[CR_NUM_FEATURES];
            for (uint32_t f = 0u; ok && f < CR_NUM_FEATURES; ++f) {
                uint32_t b = 0u;
                if (parse_u32_tok(next_tok(&cur), &b, 16) != 0) { ok = 0; break; }
                feats[f] = bits_to_f32(b);
            }
            if (!ok || next_tok(&cur) != NULL || repro_n > CR_MAX_TRIALS || repro_p > repro_n ||
                legacy_agg > 1u || ambiguous > 1u || pos_anchor > 1u || static_pol > 1u ||
                has_static > 1u || has_s3 > 1u || has_s4 > 1u || stage_mask > 0xFFFFu ||
                num_claims > 32u || claims_passed < 0 || claims_passed > (int32_t)num_claims ||
                (num_claims == 0u ? (failed_idx != -1 && failed_idx != 0)
                                  : (failed_idx < -1 || failed_idx >= (int32_t)num_claims))) {
                printf("ERR_INVALID adj_args\n");
                continue;
            }
            stage_mask &= 0x1Fu;
            if ((!has_s3 && s3_p != 0u) || (!has_s4 && s4_p != 0u) ||
                (has_s3 && s3_p > repro_p) || (has_s4 && s4_p > repro_p) ||
                (has_s3 && has_s4 && s4_p > s3_p)) {
                printf("ERR_INVALID adj_stage_evidence\n");
                continue;
            }

            float tp_prob = 0.0f;
            int32_t router_act = -1;
            if (cr_gbdt_eval(&model, feats, &tp_prob, &router_act) != 0) {
                printf("ERR_INVALID vc_r02\n");
                continue;
            }

            float ci_lo = 0.0f, ci_hi = 1.0f;
            cr_wilson_ci95_f32(repro_p, repro_n, &ci_lo, &ci_hi);
            const int quorum_met = (repro_n >= 4u && ci_lo >= 0.50f) ? 1 : 0;
            const int s4_quorum = has_s4 ? cr_stage_quorum(s4_p, repro_n)
                                         : (legacy_agg ? quorum_met : 0);
            const int s3_quorum = has_s3 ? cr_stage_quorum(s3_p, repro_n)
                                         : (legacy_agg ? quorum_met : 0);
            const int eff_pos_anchor = legacy_agg ? 1 : (pos_anchor ? 1 : 0);

            int32_t highest_stage = -1;
            if ((stage_mask & (1u << 4)) && s4_quorum && eff_pos_anchor) {
                highest_stage = 4;
            } else if ((stage_mask & (1u << 3)) && s3_quorum && eff_pos_anchor) {
                highest_stage = 3;
            } else if ((stage_mask & (1u << 2)) ||
                       (((stage_mask & (1u << 3)) || (stage_mask & (1u << 4))) && repro_p > 0u)) {
                highest_stage = 2;
            } else if (stage_mask & (1u << 1)) {
                highest_stage = 1;
            } else if (stage_mask & (1u << 0)) {
                highest_stage = 0;
            }

            int eff_quorum = quorum_met;
            if (legacy_agg) {
                if ((stage_mask & (1u << 4)) && has_s4) {
                    eff_quorum = s4_quorum;
                } else if ((stage_mask & (1u << 3)) && has_s3) {
                    eff_quorum = s3_quorum;
                }
            } else if (stage_mask & (1u << 4)) {
                eff_quorum = s4_quorum;
            } else if (stage_mask & (1u << 3)) {
                eff_quorum = s3_quorum;
            }

            int32_t verdict = CR_VERDICT_QUARANTINED_HOLD;
            if (num_claims == 0u) {
                verdict = CR_VERDICT_CULLED_CLAIM;
                highest_stage = -1;
            } else if (ambiguous && !legacy_agg) {
                verdict = CR_VERDICT_QUARANTINED_HOLD;
                highest_stage = -1;
            } else if (failed_idx != -1 || claims_passed < (int32_t)num_claims) {
                verdict = CR_VERDICT_CULLED_CLAIM;
                highest_stage = -1;
            } else if (highest_stage == 4) {
                verdict = CR_VERDICT_DETERMINISTIC_IMPACT;
            } else if (repro_p > 0u && highest_stage >= 1) {
                verdict = CR_VERDICT_FLAKY_FAULT;
            } else if (has_static != 0u && static_pol != 0u) {
                verdict = CR_VERDICT_STATIC_INVARIANT;
            } else {
                verdict = CR_VERDICT_QUARANTINED_HOLD;
            }

            const uint32_t prob_bits = f32_to_bits(tp_prob);
            uint64_t seal = cr_splitmix64(sweep_digest ^ CR_VCVD_SALT_64);
            seal = cr_splitmix64(seal ^ ((uint64_t)(uint32_t)verdict | ((uint64_t)(uint32_t)router_act << 32)));
            seal = cr_splitmix64(seal ^ ((uint64_t)(uint32_t)highest_stage | ((uint64_t)(eff_quorum ? 1u : 0u) << 32)));
            seal = cr_splitmix64(seal ^ ((uint64_t)repro_p | ((uint64_t)repro_n << 32)));
            seal = cr_splitmix64(seal ^ ((uint64_t)prob_bits | ((uint64_t)(uint32_t)pat_idx << 32)));

            printf("OK %d %d %d %d %d %d 0x%08x 0x%08x 0x%08x 0x%016llx\n",
                   verdict, router_act, highest_stage, eff_quorum, s3_quorum, s4_quorum,
                   prob_bits, f32_to_bits(ci_lo), f32_to_bits(ci_hi), (unsigned long long)seal);
        } else {
            printf("ERR_INVALID unknown_cmd\n");
        }
    }
    return 0;
}
