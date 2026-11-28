/*
 * vericull_v5_zero_cap_wasm.c - Zero-Capability Freestanding WebAssembly Core for ABI 500 (Phase 17)
 * SPDX-License-Identifier: MIT OR Apache-2.0
 * Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
 *
 * Zero-header, zero-libc, zero-WASI freestanding C11. It includes nothing, calls nothing and
 * touches no memory outside its own locals, so a wasm32 build has no function import:
 *   clang --target=wasm32 -O2 -fno-builtin -ffp-contract=off -nostdlib -Wl,--no-entry <this file>
 *
 * The two exports repeat, operation for operation, the LIM-07 and LIM-08 routines of
 * native/vericull_v5_math.inc (vericull_v5_wilson_quorum_exact, vericull_v5_exp_f64_det,
 * vericull_v5_sigmoid_det_f32). Floating-point values cross the boundary as bit patterns only.
 * Like that unit, this one must be compiled without FP contraction: the pragma below covers
 * clang; every other compiler must be given -ffp-contract=off.
 */

typedef int                i32;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef float              f32;
typedef double             f64;

#if defined(__clang__)
#pragma STDC FP_CONTRACT OFF
#endif

_Static_assert(sizeof(i32) == 4 && sizeof(u32) == 4 && sizeof(u64) == 8, "32/64-bit integers required");
_Static_assert(sizeof(f32) == 4 && sizeof(f64) == 8, "IEEE-754 binary32/binary64 required");

#if defined(__wasm__)
#define VC5_EXPORT(name) __attribute__((export_name(name), visibility("default")))
#else
#define VC5_EXPORT(name)
#endif

#define VC5_E_INVALID       (-2)      /* VERICULL_V5_E_INVALID */
#define VC5_MAX_TRIAL_COUNT 100000u   /* VERICULL_V5_MAX_TRIAL_COUNT */
#define VC5_LN2_HI          6.93147180369123816490e-01
#define VC5_LN2_LO          1.90821492927058770002e-10
#define VC5_INV_LN2         1.44269504088896340736

static u32 vc5_f32_to_u32(f32 f) { union { f32 f; u32 u; } c; c.f = f; return c.u; }
static f32 vc5_u32_to_f32(u32 u) { union { f32 f; u32 u; } c; c.u = u; return c.f; }
static f64 vc5_u64_to_f64(u64 u) { union { f64 d; u64 u; } c; c.u = u; return c.d; }

/* 2^k as a binary64 for a normal exponent, -1022 <= k <= 1023. */
static f64 vc5_pow2(i32 k) { return vc5_u64_to_f64((u64)(u32)(k + 1023) << 52); }

/* LIM-07. Wilson lower bound >= 1/2 with z = 1.959964 is equivalent to 2k > n and
 * (2k-n)^2 >= z^2 * n. With z^2 = 3841458881296 / 10^12 exactly this is
 * (2k-n)^2 >= ceil(3841458881296 * n / 10^12). All intermediates fit u64:
 * 3841458881296 * 100000 + 10^12 < 2^59 and (2k-n)^2 <= 10^10.
 * Returns 1 or 0, or VC5_E_INVALID when attempts > 100000 or passes > attempts. */
VC5_EXPORT("vc5_wilson_quorum_exact")
i32 vc5_wilson_quorum_exact(u32 passes, u32 attempts) {
    if (attempts > VC5_MAX_TRIAL_COUNT || passes > attempts) return VC5_E_INVALID;
    if (attempts < 4u) return 0;
    const u64 two_k = 2ULL * (u64)passes;
    if (two_k <= (u64)attempts) return 0;
    const u64 d = two_k - (u64)attempts;
    const u64 rhs = 3841458881296ULL * (u64)attempts;
    const u64 rhs_ceil = (rhs + 999999999999ULL) / 1000000000000ULL;
    return ((d * d) >= rhs_ceil) ? 1 : 0;
}

/* exp(x) as a fixed sequence of binary64 operations (vericull_v5_exp_f64_det). */
static f64 vc5_exp_f64_det(f64 x) {
    if (x != x) return x;
    if (x <= -745.0) return 0.0;
    if (x >= 709.78) return vc5_u64_to_f64(0x7FF0000000000000ULL);
    /* Cody-Waite: k = round(x / ln2), r = x - k*ln2 with ln2 split so that k*ln2_hi is exact. */
    const f64 kd = x * VC5_INV_LN2;
    const i32 k = (i32)(kd + ((kd >= 0.0) ? 0.5 : -0.5)); /* |kd| < 1076 */
    const f64 kf = (f64)k;
    const f64 r = (x - kf * VC5_LN2_HI) - kf * VC5_LN2_LO; /* |r| <= ~0.3466 */
    /* Degree-11 Taylor polynomial in Horner form: 1 + r(1 + r/2(1 + ... (1 + r/11))). */
    f64 p = 1.0;
    for (i32 i = 11; i >= 1; --i) {
        p = 1.0 + (r / (f64)i) * p;
    }
    /* Scale by 2^k in two exact-exponent steps (k in [-1075, 1024] exceeds one normal exponent). */
    const i32 k1 = k / 2;
    const i32 k2 = k - k1;
    return (p * vc5_pow2(k1)) * vc5_pow2(k2);
}

/* LIM-08. Bits of 1 / (1 + exp(-sum)) rounded once to binary32, for the binary32 logit whose
 * bits are `sum_f32_bits`. A non-finite logit (NaN, +Inf, -Inf) is refused: quiet NaN 0x7FC00000. */
VC5_EXPORT("vc5_sigmoid_det_bits")
u32 vc5_sigmoid_det_bits(u32 sum_f32_bits) {
    if ((sum_f32_bits & 0x7F800000u) == 0x7F800000u) return 0x7FC00000u;
    const f32 sum = vc5_u32_to_f32(sum_f32_bits);
    f32 r;
    if (sum <= -88.0f) r = 0.0f;
    else if (sum >= 88.0f) r = 1.0f;
    else r = (f32)(1.0 / (1.0 + vc5_exp_f64_det(-(f64)sum)));
    return vc5_f32_to_u32(r);
}
