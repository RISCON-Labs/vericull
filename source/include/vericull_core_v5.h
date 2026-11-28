/*
 * vericull_core_v5.h - Pure ISO C11 Native ABI Header for libvericull_core_v5 (v5.0, ABI 500)
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * ABI 500 is a separate library next to v4.0.0 (include/vericull_core.h, ABI 401/402), which is
 * left untouched so that historical seals keep replaying. Differences from ABI 402:
 *   - the implementation is one ISO C11 translation unit (no C++, no <math.h>, no libm), so the
 *     formal harness includes the production source itself;
 *   - the reproducibility quorum is an exact integer predicate (no binary32, no square root);
 *   - the GBDT sigmoid is computed by a fixed binary64 algorithm instead of the host expf;
 *   - the report and the VCVD-500 seal bind the SHA-256 digests of the model, the pattern
 *     catalog and the execution witness supplied by the trusted host;
 *   - there is no legacy-replay mode: historical records are replayed through ABI 401/402.
 *
 * The core does not verify signatures and does not hash the model or the catalog itself. The
 * digests and `has_signed_exec_witness` are statements of the trusted host; the core binds them
 * into the report and the seal so that a verdict cannot be detached from them.
 */

#ifndef VERICULL_CORE_V5_H
#define VERICULL_CORE_V5_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VERICULL_ABI_VERSION_500   500u
#define VERICULL_V5_NEEDLE_MAGIC   0x56434E44u /* "VCND": claim needle descriptor (same as ABI 402) */
#define VERICULL_V5_VERDICT_MAGIC  0x56435635u /* "VCV5": ABI 500 verdict report */
#define VERICULL_V5_MAX_CLAIMS     32
#define VERICULL_V5_MAX_NODES      32
#define VERICULL_V5_NUM_FEATURES   36
#define VERICULL_V5_SHA256_LEN     32

/* Status codes. Every exported function returning int32_t returns a value >= 0 on success or
 * one of these negative codes. */
#define VERICULL_V5_OK                 0
#define VERICULL_V5_E_NULL           (-1) /* required pointer is NULL (or NULL buffer with nonzero length) */
#define VERICULL_V5_E_INVALID        (-2) /* invalid descriptor, count, model, catalog item or evidence */
#define VERICULL_V5_E_AMBIGUOUS      (-3) /* reserved: ABI 500 reports ambiguity through flags, never as a status */
#define VERICULL_V5_E_LENGTH         (-4) /* a buffer length or element count exceeds its documented cap */
#define VERICULL_V5_E_NOMEM          (-5) /* a checked allocation failed or its size would overflow */
#define VERICULL_V5_E_INTERNAL       (-6) /* an internal consistency check failed */
#define VERICULL_V5_E_PRECISION_LOSS (-7) /* the binary32 logit accumulation left the finite range,
                                             or the deterministic sigmoid refused its input */

#define VERICULL_V5_MAX_HAYSTACK_LEN 67108864u /* 64 MiB; must stay <= INT32_MAX */
#define VERICULL_V5_MAX_PATTERNS     65536u
#define VERICULL_V5_MAX_TRIAL_COUNT  100000u

#define VERICULL_V5_MAX_PATTERN_SCOPE       3u
#define VERICULL_V5_MAX_PATTERN_TOKEN_COUNT 16777213u

#define VERICULL_V5_SWEEP_FLAG_LEXER_AMBIGUOUS 0x1u

/* Adjudication flags (VericullV5StageEvidence.flags). Bit 0 (the ABI 402 legacy-replay flag) is
 * not accepted by ABI 500; any bit other than the ones below is VERICULL_V5_E_INVALID. */
#define VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS 0x2u
/* When set and has_signed_exec_witness == 0, execution evidence is unauthenticated: S3 and S4
 * are not certified, no quorum is met, highest_stage is at most 0, and the verdict is
 * STATIC_INVARIANT (when the static rule holds) or QUARANTINED_HOLD. It is never
 * DETERMINISTIC_IMPACT or FLAKY_FAULT. Claim failures still cull. */

/* Lexer grammars. 0..7 are identical to ABI 402. */
#define VERICULL_V5_LANG_AUTO        0u
#define VERICULL_V5_LANG_C           1u
#define VERICULL_V5_LANG_CPP         2u
#define VERICULL_V5_LANG_RUST        3u
#define VERICULL_V5_LANG_GO          4u
#define VERICULL_V5_LANG_TS_JS       5u
#define VERICULL_V5_LANG_VERILOG     6u
#define VERICULL_V5_LANG_TEXT        7u /* records and logs: only a terminated block note is masked */
#define VERICULL_V5_LANG_PYTHON_HASH 8u /* `#` starts a line comment; '...', "...", '''...''' and
                                           """...""" are literals */
/* A claim's lang_hint selects a grammar only when the trusted mode is AUTO and only from 0..6.
 * VERICULL_V5_LANG_TEXT and VERICULL_V5_LANG_PYTHON_HASH are selected only through the trusted
 * caller parameter `lang_mode`; a trusted mode above 8 means AUTO. */

#define VERICULL_V5_ACTION_CULL        0 /* score < 0.30 */
#define VERICULL_V5_ACTION_QUARANTINE  1 /* 0.30 <= score < 0.70 */
#define VERICULL_V5_ACTION_ESCALATE    2 /* score >= 0.70 */

#define VERICULL_V5_VERDICT_CULLED_CLAIM         0
#define VERICULL_V5_VERDICT_QUARANTINED_HOLD     1
#define VERICULL_V5_VERDICT_STATIC_INVARIANT     2
#define VERICULL_V5_VERDICT_FLAKY_FAULT          3
#define VERICULL_V5_VERDICT_DETERMINISTIC_IMPACT 4

typedef struct VericullV5LexStats {       /* 24 bytes */
    uint32_t total_bytes;
    uint32_t code_bytes;
    uint32_t comment_bytes;
    uint32_t literal_bytes;
    uint32_t line_count;
    uint32_t max_brace_depth;
} VericullV5LexStats;

typedef struct VericullV5Claim {          /* 88 bytes */
    char     needle[64];     /* offset  0: byte pattern (bytes 0..needle_len-1) */
    uint32_t needle_len;     /* offset 64: 1..63 */
    uint32_t span_start;     /* offset 68: inclusive start byte offset */
    uint32_t span_end;       /* offset 72: exclusive end byte offset (0 = end of buffer) */
    int32_t  must_be_absent; /* offset 76: 0 = positive active anchor, otherwise absence invariant */
    uint32_t lang_hint;      /* offset 80: claim[0] only; 0..6 used when the trusted mode is AUTO */
    uint32_t magic;          /* offset 84: VERICULL_V5_NEEDLE_MAGIC */
} VericullV5Claim;

typedef struct VericullV5GBDTTree {       /* 644 bytes */
    int32_t num_nodes;
    int32_t split_indices[VERICULL_V5_MAX_NODES];
    float   split_conditions[VERICULL_V5_MAX_NODES];
    int32_t left_children[VERICULL_V5_MAX_NODES];
    int32_t right_children[VERICULL_V5_MAX_NODES];
    float   base_weights[VERICULL_V5_MAX_NODES];
} VericullV5GBDTTree;

typedef struct VericullV5PatternItem {    /* 272 bytes */
    uint32_t scope;          /* 0..3 */
    uint32_t cwe_id;
    uint32_t token_count;    /* 0..16777213 */
    uint32_t num_tokens;     /* hashes stored in tokens[0..num_tokens-1] (values above 32 read as 32) */
    uint64_t tokens[32];     /* lowercased ASCII identifier FNV-1a64 hashes */
} VericullV5PatternItem;

/* Stage evidence (136 bytes). A stage count is used only when its presence flag is 1 and must be
 * 0 when its presence flag is 0. witness_digest_sha256 must be all zero when
 * has_signed_exec_witness == 0 and must not be all zero when it is 1. */
typedef struct VericullV5StageEvidence {
    uint32_t repro_passes;            /* offset  0: <= repro_attempts */
    uint32_t repro_attempts;          /* offset  4: 0..VERICULL_V5_MAX_TRIAL_COUNT */
    uint32_t s3_passes;               /* offset  8: <= repro_passes when present */
    uint32_t s4_passes;               /* offset 12: <= repro_passes, <= s3_passes when both present */
    int32_t  has_s3_passes;           /* offset 16: 0 or 1 */
    int32_t  has_s4_passes;           /* offset 20: 0 or 1 */
    int32_t  has_static_invariant;    /* offset 24: 0 or 1 */
    int32_t  stage_mask;              /* offset 28: 0..0xFFFF; only bits 0..4 (S0..S4) are used and sealed */
    uint32_t flags;                   /* offset 32: 0 or VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS */
    int32_t  has_signed_exec_witness; /* offset 36: 0 or 1; the host verified a signed execution witness */
    uint8_t  model_sha256[VERICULL_V5_SHA256_LEN];          /* offset  40 */
    uint8_t  catalog_sha256[VERICULL_V5_SHA256_LEN];        /* offset  72 */
    uint8_t  witness_digest_sha256[VERICULL_V5_SHA256_LEN]; /* offset 104 */
} VericullV5StageEvidence;

typedef struct VericullV5Report {         /* 448 bytes */
    uint32_t magic;                       /* offset   0: VERICULL_V5_VERDICT_MAGIC */
    uint32_t abi_version;                 /* offset   4: 500 */
    int32_t  verdict_state;               /* offset   8: 0..4 */
    int32_t  router_action;               /* offset  12: 0..2 */
    int32_t  highest_stage;               /* offset  16: -1 or 0..4 */
    int32_t  claims_total;                /* offset  20 */
    int32_t  claims_passed;               /* offset  24 */
    int32_t  failed_claim_index;          /* offset  28: -1 if all claims passed */
    int32_t  repro_quorum_met;            /* offset  32: effective quorum bound into the seal */
    int32_t  s3_quorum_met;               /* offset  36 */
    int32_t  s4_quorum_met;               /* offset  40 */
    int32_t  lexer_ambiguous;             /* offset  44: 1 iff the buffer is lexically ambiguous */
    int32_t  has_signed_exec_witness;     /* offset  48: echo of the evidence */
    int32_t  matched_offsets[VERICULL_V5_MAX_CLAIMS];        /* offset  52 */
    int32_t  comment_shadow_offsets[VERICULL_V5_MAX_CLAIMS]; /* offset 180 */
    int32_t  best_pattern_index;          /* offset 308: -1 if none */
    int32_t  best_pattern_overlap;        /* offset 312 */
    float    tp_probability;              /* offset 316: sigmoid score in [0, 1]; not a calibrated probability */
    uint32_t tp_probability_bits;         /* offset 320: IEEE-754 binary32 bit pattern of tp_probability */
    float    wilson_ci95_lower;           /* offset 324: informational; the gate is the integer quorum */
    float    wilson_ci95_upper;           /* offset 328: informational */
    float    top_pattern_score;           /* offset 332 */
    uint64_t sweep_digest;                /* offset 336: FNV-1a64 digest of the claim vector */
    uint8_t  model_sha256[VERICULL_V5_SHA256_LEN];          /* offset 344 */
    uint8_t  catalog_sha256[VERICULL_V5_SHA256_LEN];        /* offset 376 */
    uint8_t  witness_digest_sha256[VERICULL_V5_SHA256_LEN]; /* offset 408 */
    uint64_t provenance_seal_hash;        /* offset 440: VCVD-500 SplitMix64 seal */
} VericullV5Report;

/* Returns 500. */
uint32_t vericull_v5_abi_version(void);

/*
 * Checked floating-point precondition. Every binary32/binary64 result of ABI 500 is defined for
 * the IEEE-754 round-to-nearest-even direction (FE_TONEAREST) only. The library tests the dynamic
 * rounding mode itself at run time (four halfway additions; no <fenv.h>, no libm) and refuses
 * every other mode: vericull_v5_exp_f64_det and vericull_v5_sigmoid_det_f32 return a quiet NaN
 * (0x7FF8000000000000 / 0x7FC00000), an otherwise valid vericull_v5_gbdt_eval therefore returns
 * VERICULL_V5_E_PRECISION_LOSS, and vericull_v5_pattern_recall_ex and vericull_v5_adjudicate_500
 * return VERICULL_V5_E_INVALID. The library never changes the caller's rounding mode.
 */

/*
 * Exact 95% Wilson lower-bound quorum: 1 iff attempts >= 4 and the Wilson lower bound for
 * (passes, attempts) with z = 1.959964 is >= 1/2, decided in integers as
 *   2*passes > attempts  and  (2*passes - attempts)^2 * 10^12 >= 3841458881296 * attempts.
 * Returns 0 or 1, or VERICULL_V5_E_INVALID when attempts > 100000 or passes > attempts.
 * No floating point, no square root, no 128-bit arithmetic.
 */
int32_t vericull_v5_wilson_quorum_exact(uint32_t passes, uint32_t attempts);

/*
 * exp(x) in IEEE-754 binary64 by a fixed operation sequence: Cody-Waite reduction
 * x = k*ln2 + r, degree-11 Taylor polynomial in Horner form, scaling by 2^k through the exponent
 * field. No libm call. x <= -745.0 gives 0.0, x >= 709.78 gives +Inf, NaN gives NaN. The result
 * is the same bit pattern on every conforming binary64 host compiled without FP contraction; it
 * is close to exp(x) (relative error below 1e-13 on [-88, 88]) and is not claimed to be
 * correctly rounded.
 */
double vericull_v5_exp_f64_det(double x);

/*
 * 1 / (1 + exp(-sum)) rounded once to binary32. A non-finite `sum` is refused: the result is a
 * quiet NaN (0x7FC00000). sum <= -88 gives 0.0f and sum >= 88 gives 1.0f. When `out_bits` is not
 * NULL it receives the IEEE-754 bit pattern of the result.
 */
float vericull_v5_sigmoid_det_f32(float sum, uint32_t* out_bits);

/* Lexical statistics. `lang_mode` is a trusted caller selection (0..8; anything else AUTO).
 * Returns VERICULL_V5_OK, E_NULL, E_LENGTH or E_NOMEM. */
int32_t vericull_v5_lex_inspect_ex(
    const uint8_t* haystack,
    uint32_t haystack_len,
    uint32_t lang_mode,
    VericullV5LexStats* out_stats
);

/*
 * Sweeps claims[0..num_claims-1] (0 <= num_claims <= 32) over `haystack` with the same rules as
 * the ABI 402 sweep. `out_failed_index`, `out_sweep_digest` and `out_flags` are required; when
 * num_claims > 0, `claims` and `out_matched_offsets` are required and
 * `out_comment_shadow_offsets` is optional. Returns the passed count (0..num_claims) or a
 * negative status. A lexically ambiguous buffer sets VERICULL_V5_SWEEP_FLAG_LEXER_AMBIGUOUS and
 * satisfies no claim.
 */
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
);

/*
 * Evaluates the model. Every tree is validated in full before it is evaluated: 1..32 nodes,
 * finite split conditions and weights, each node a leaf or an internal node with two in-range
 * children and an in-range split feature, no node reached twice, and every declared node
 * reachable from node 0. Returns the router action (0..2), VERICULL_V5_E_NULL,
 * VERICULL_V5_E_INVALID, or VERICULL_V5_E_PRECISION_LOSS when the binary32 logit sum leaves the
 * finite range.
 */
int32_t vericull_v5_gbdt_eval(
    const VericullV5GBDTTree* trees,
    uint32_t num_trees,
    float base_score_logit,
    const float* features,
    uint32_t num_features,
    float* out_tp_probability,
    int32_t* out_router_action
);

/*
 * Pattern recall with the ABI 402 scoring rule. The binary32 square root is correctly rounded
 * (bit-identical to an IEEE-754 sqrtf); the natural logarithm is computed in binary64 by a fixed
 * operation sequence and rounded once to binary32, so scores can differ from ABI 402 in the last
 * place where the host logf did. Outputs are always written before scoring.
 */
int32_t vericull_v5_pattern_recall_ex(
    const uint8_t* query_bytes,
    uint32_t query_len,
    uint32_t query_cwe_id,
    const VericullV5PatternItem* patterns,
    uint32_t num_patterns,
    float* out_best_score,
    int32_t* out_best_index,
    int32_t* out_best_overlap
);

/*
 * ABI 500 adjudication (issuance only). Gate order: zero claims cull; a lexically ambiguous
 * buffer is held; a failed claim culls; S4 certified gives DETERMINISTIC_IMPACT; observed passes
 * at stage >= 1 give FLAKY_FAULT; the static rule gives STATIC_INVARIANT; otherwise
 * QUARANTINED_HOLD. S3/S4 need their stage bit, a present count, the exact Wilson quorum over
 * (count, repro_attempts), a satisfied positive anchor and, under
 * VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS, has_signed_exec_witness == 1.
 * Canonical stage mask: the gates use, and the VCVD-500 seal binds, `stage_mask & 0x1F`. Bits
 * 5..15 are accepted and ignored, so evidence that differs only there yields the same report
 * and the same seal.
 * Returns the verdict (0..4) or a negative status.
 */
int32_t vericull_v5_adjudicate_500(
    const uint8_t* haystack,
    uint32_t haystack_len,
    uint32_t lang_mode,
    const VericullV5Claim* claims,
    uint32_t num_claims,
    const VericullV5GBDTTree* trees,
    uint32_t num_trees,
    float base_score_logit,
    const float* features,
    uint32_t num_features,
    const uint8_t* query_bytes,
    uint32_t query_len,
    uint32_t query_cwe_id,
    const VericullV5PatternItem* patterns,
    uint32_t num_patterns,
    const VericullV5StageEvidence* evidence,
    VericullV5Report* out_report
);

/* Internal arithmetic self-test. Returns 0 when every check holds, otherwise the 1-based index
 * of the first failing check. */
int32_t vericull_v5_selftest_bounds(void);

#ifdef __cplusplus
}
#endif

#endif /* VERICULL_CORE_V5_H */
