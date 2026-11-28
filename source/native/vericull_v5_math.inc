/*
 * vericull_v5_math.inc - bounds, bit casts, hashes and deterministic arithmetic for ABI 500.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Part of the single translation unit native/vericull_core_v5.c. Pure ISO C11: no <math.h>, no
 * libm. Every floating-point routine is a fixed sequence of IEEE-754 binary64 operations; the
 * unit must be compiled without FP contraction (-ffp-contract=off).
 */

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif

_Static_assert(sizeof(float) == 4 && sizeof(double) == 8, "IEEE-754 binary32/binary64 required");
_Static_assert(CHAR_BIT == 8, "8-bit bytes required");
_Static_assert(VERICULL_V5_MAX_HAYSTACK_LEN <= 0x7FFFFFFFu, "haystack cap must fit int32_t offsets");

_Static_assert(sizeof(VericullV5LexStats) == 24, "VericullV5LexStats layout");
_Static_assert(sizeof(VericullV5Claim) == 88, "VericullV5Claim layout");
_Static_assert(sizeof(VericullV5GBDTTree) == 644, "VericullV5GBDTTree layout");
_Static_assert(sizeof(VericullV5PatternItem) == 272, "VericullV5PatternItem layout");
_Static_assert(sizeof(VericullV5StageEvidence) == 136, "VericullV5StageEvidence layout");
_Static_assert(sizeof(VericullV5Report) == 448, "VericullV5Report layout");
_Static_assert(offsetof(VericullV5StageEvidence, witness_digest_sha256) == 104, "evidence digest offset");
_Static_assert(offsetof(VericullV5Report, provenance_seal_hash) == 440, "report seal offset");
#define VC5_SEAL_DOMAIN 0x564356442D353030ULL /* "VCVD-500" */

#define VC5_FNV_OFFSET 0xcbf29ce484222325ULL
#define VC5_FNV_PRIME  0x100000001b3ULL
#define VC5_LN2_HI     6.93147180369123816490e-01
#define VC5_LN2_LO     1.90821492927058770002e-10
#define VC5_INV_LN2    1.44269504088896340736

/* True iff at least `n` bytes are available at `pos` (pos + n <= len), computed from the
 * remaining length so that no unsigned addition can wrap. Every lookahead uses this form. */
static inline bool vc5_has_bytes(uint32_t len, uint32_t pos, uint32_t n) {
#if defined(VERICULL_CBMC_FAULT_INJECTION) && defined(FAULT_INJECT_V5_HAS_BYTES_WRAP)
    return pos + n <= len; /* injected fault: wraps at the unsigned upper boundary */
#else
    return pos <= len && (len - pos) >= n;
#endif
}

static inline uint32_t vc5_f32_to_u32(float f) { uint32_t u; memcpy(&u, &f, sizeof u); return u; }
static inline float vc5_u32_to_f32(uint32_t u) { float f; memcpy(&f, &u, sizeof f); return f; }
static inline uint64_t vc5_f64_to_u64(double d) { uint64_t u; memcpy(&u, &d, sizeof u); return u; }
static inline double vc5_u64_to_f64(uint64_t u) { double d; memcpy(&d, &u, sizeof d); return d; }

static inline bool vc5_f32_isfinite(float f) {
    return (vc5_f32_to_u32(f) & 0x7F800000u) != 0x7F800000u;
}
static inline bool vc5_f64_isfinite(double d) {
    return (vc5_f64_to_u64(d) & 0x7FF0000000000000ULL) != 0x7FF0000000000000ULL;
}

static inline uint64_t vc5_fnv_step(uint64_t h, uint64_t v) { return (h ^ v) * VC5_FNV_PRIME; }

static uint64_t vc5_fnv1a64(const uint8_t* data, size_t len) {
    uint64_t h = VC5_FNV_OFFSET;
    for (size_t i = 0u; i < len; ++i) h = vc5_fnv_step(h, (uint64_t)data[i]);
    return h;
}

static inline uint64_t vc5_splitmix64(uint64_t z) {
    z = z + 0x9e3779b97f4a7c15ULL;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline bool vc5_all_zero(const uint8_t* p, size_t n) {
    uint8_t acc = 0u;
    for (size_t i = 0u; i < n; ++i) acc |= p[i];
    return acc == 0u;
}

static inline uint64_t vc5_load_le64(const uint8_t* p) {
    uint64_t v = 0u;
    for (uint32_t i = 0u; i < 8u; ++i) v |= (uint64_t)p[i] << (8u * i);
    return v;
}

static inline uint64_t vc5_pair(uint32_t lo, uint32_t hi) {
    return (uint64_t)lo | ((uint64_t)hi << 32);
}

/* 2^k as a binary64 for a normal exponent, -1022 <= k <= 1023. */
static inline double vc5_pow2(int32_t k) {
    return vc5_u64_to_f64((uint64_t)(uint32_t)(k + 1023) << 52);
}

/* Wilson lower bound >= 1/2 with z = 1.959964 is equivalent to 2k > n and (2k-n)^2 >= z^2 * n.
 * With z^2 = 3.841458881296 exactly, (2k-n)^2 * 10^12 >= 3841458881296 * n, and since the left
 * side is a multiple of 10^12 this is (2k-n)^2 >= ceil(3841458881296 * n / 10^12). All
 * intermediates fit uint64_t: 3841458881296 * 100000 + 10^12 < 2^59 and (2k-n)^2 <= 10^10. */
int32_t vericull_v5_wilson_quorum_exact(uint32_t passes, uint32_t attempts) {
    if (attempts > VERICULL_V5_MAX_TRIAL_COUNT || passes > attempts) return VERICULL_V5_E_INVALID;
    if (attempts < 4u) return 0;
    const uint64_t two_k = 2ULL * (uint64_t)passes;
    if (two_k <= (uint64_t)attempts) return 0;
    const uint64_t d = two_k - (uint64_t)attempts;
    const uint64_t rhs = 3841458881296ULL * (uint64_t)attempts;
    const uint64_t rhs_ceil = (rhs + 999999999999ULL) / 1000000000000ULL;
#if defined(VERICULL_CBMC_FAULT_INJECTION) && defined(FAULT_INJECT_V5_WILSON_OFFBYONE)
    return ((d * d + 1ULL) >= rhs_ceil) ? 1 : 0; /* injected fault: admits one short */
#else
    return ((d * d) >= rhs_ceil) ? 1 : 0;
#endif
}

/* Checked precondition of every ABI 500 float result: the dynamic rounding mode is
 * round-to-nearest-even (FE_TONEAREST). Pure ISO C11, no <fenv.h>: four halfway cases that every
 * other IEEE-754 rounding direction resolves differently; volatile defeats constant folding. */
static bool vc5_fp_is_tonearest(void) {
#ifdef __CPROVER__
    return true; /* CBMC models round-to-nearest-even only */
#else
    volatile double one = 1.0, half = 0x1p-53, three_q = 0x1.8p-52;
    volatile double a = one + half, b = -one - half, c = one + three_q, d = -one - three_q;
    return a == 1.0 && b == -1.0 && c == 0x1.0000000000002p+0 && d == -0x1.0000000000002p+0;
#endif
}

double vericull_v5_exp_f64_det(double x) {
    if (!vc5_fp_is_tonearest()) return vc5_u64_to_f64(0x7FF8000000000000ULL); /* refused: quiet NaN */
    if (x != x) return x;
    if (x <= -745.0) return 0.0;
    if (x >= 709.78) return vc5_u64_to_f64(0x7FF0000000000000ULL);
    /* Cody-Waite: k = round(x / ln2), r = x - k*ln2 with ln2 split so that k*ln2_hi is exact. */
    const double kd = x * VC5_INV_LN2;
    const int32_t k = (int32_t)(kd + ((kd >= 0.0) ? 0.5 : -0.5)); /* |kd| < 1076 */
    const double kf = (double)k;
    const double r = (x - kf * VC5_LN2_HI) - kf * VC5_LN2_LO;      /* |r| <= ~0.3466 */
    /* Degree-11 Taylor polynomial in Horner form: 1 + r(1 + r/2(1 + ... (1 + r/11))). */
    double p = 1.0;
    for (int32_t i = 11; i >= 1; --i) {
        p = 1.0 + (r / (double)i) * p;
    }
    /* Scale by 2^k in two exact-exponent steps (k in [-1075, 1024] exceeds one normal exponent). */
    const int32_t k1 = k / 2;
    const int32_t k2 = k - k1;
    return (p * vc5_pow2(k1)) * vc5_pow2(k2);
}

float vericull_v5_sigmoid_det_f32(float sum, uint32_t* out_bits) {
    if (!vc5_fp_is_tonearest()) { /* refused: quiet NaN */
        if (out_bits) *out_bits = 0x7FC00000u;
        return vc5_u32_to_f32(0x7FC00000u);
    }
#if defined(VERICULL_CBMC_FAULT_INJECTION) && defined(FAULT_INJECT_V5_SIGMOID_CLAMP)
    const float clamp = 8.0f; /* injected fault: saturates far too early */
#else
    const float clamp = 88.0f;
#endif
    float r;
    if (!vc5_f32_isfinite(sum)) {
        r = vc5_u32_to_f32(0x7FC00000u); /* refused: quiet NaN */
    } else if (sum <= -clamp) {
        r = 0.0f;
    } else if (sum >= clamp) {
        r = 1.0f;
    } else {
        r = (float)(1.0 / (1.0 + vericull_v5_exp_f64_det(-(double)sum)));
    }
    if (out_bits) *out_bits = vc5_f32_to_u32(r);
    return r;
}

/* Splits a positive finite binary64 into mantissa m in [1, 2) and unbiased exponent e. */
static double vc5_frexp1(double x, int32_t* out_e) {
    int32_t adj = 0;
    uint64_t u = vc5_f64_to_u64(x);
    if (((u >> 52) & 0x7FFu) == 0u) { /* subnormal: normalise by 2^54 (exact) */
        x = x * 18014398509481984.0;
        adj = -54;
        u = vc5_f64_to_u64(x);
    }
    *out_e = (int32_t)((u >> 52) & 0x7FFu) - 1023 + adj;
    return vc5_u64_to_f64((u & 0x000FFFFFFFFFFFFFULL) | 0x3FF0000000000000ULL);
}

/* sqrt(x) in binary64: even-exponent reduction to m in [1, 4), a fixed linear seed and seven
 * Newton-Raphson steps. The result is within 1 ulp of the true root, which is far inside the
 * 2^-49 relative gap that separates the root of any binary32 value from a binary32 rounding
 * midpoint, so (float)vc5_sqrt_f64_det((double)f) is the correctly rounded IEEE-754 sqrtf(f).
 * x <= 0 gives 0.0, NaN gives NaN, +Inf gives +Inf. */
static double vc5_sqrt_f64_det(double x) {
    if (x != x) return x;
    if (x <= 0.0) return 0.0;
    if (!vc5_f64_isfinite(x)) return x;
    int32_t e = 0;
    double m = vc5_frexp1(x, &e);
    if ((e & 1) != 0) { /* odd exponent (two's complement parity also holds for negatives) */
        m = m * 2.0;
        e = e - 1;
    }
    double s = 0.5 + 0.5 * m; /* relative error <= 25% on [1, 4) */
    for (int32_t i = 0; i < 7; ++i) {
        s = 0.5 * (s + m / s);
    }
    return s * vc5_pow2(e / 2);
}

/* ln(x) in binary64 for positive finite x: x = 2^e * m with m in [sqrt(1/2), sqrt(2)],
 * ln m = 2*artanh(t), t = (m-1)/(m+1), |t| <= 0.1716, odd series through t^19 (truncation
 * below 1e-17), absolute error below 1e-14 after the Cody-Waite style recombination.
 * x <= 0 gives 0.0 (callers never pass it), NaN gives NaN, +Inf gives +Inf. */
static double vc5_ln_f64_det(double x) {
    if (x != x) return x;
    if (x <= 0.0) return 0.0;
    if (!vc5_f64_isfinite(x)) return x;
    int32_t e = 0;
    double m = vc5_frexp1(x, &e);
    if (m > 1.41421356237309514547) {
        m = m * 0.5;
        e = e + 1;
    }
    const double t = (m - 1.0) / (m + 1.0);
    const double t2 = t * t;
    double s = 1.0 / 19.0;
    for (int32_t d = 17; d >= 1; d -= 2) {
        s = 1.0 / (double)d + t2 * s;
    }
    const double ef = (double)e;
    return ef * VC5_LN2_HI + (2.0 * t * s + ef * VC5_LN2_LO);
}

/* Informational 95% Wilson interval in binary32 (z = 1.959964f): the ABI 402 arithmetic with the
 * square root replaced by the correctly rounded deterministic one. The gate is the integer
 * quorum above; these two numbers are never compared against a threshold. */
static void vc5_wilson_ci95_info(uint32_t passes, uint32_t attempts, float* out_lo, float* out_hi) {
    float ci_low = 0.0f;
    float ci_high = 1.0f;
    if (attempts > 0u) {
        const float z = 1.959964f;
        const float z2 = z * z;
        const uint32_t k = (passes > attempts) ? attempts : passes;
        const float n = (float)attempts;
        const float p = (float)k / n;
        const float denom = 1.0f + (z2 / n);
        const float center = (p + (z2 / (2.0f * n))) / denom;
        const float rad = (p * (1.0f - p) / n) + (z2 / (4.0f * n * n));
        const float margin = (z * (float)vc5_sqrt_f64_det((double)rad)) / denom;
        const float raw_lo = center - margin;
        const float raw_hi = center + margin;
        ci_low = (k == 0u) ? 0.0f : (raw_lo < 0.0f ? 0.0f : raw_lo);
        ci_high = (k == attempts) ? 1.0f : (raw_hi > 1.0f ? 1.0f : raw_hi);
    }
    *out_lo = ci_low;
    *out_hi = ci_high;
}
