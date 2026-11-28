# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Vericull ABI 500 (v5) in pure stdlib Python: exact Wilson quorum, deterministic exp/sigmoid
and the native source digest. Every routine mirrors native/vericull_v5_math.inc operation for
operation, so results are the same bit patterns. Adjudication lives in core_v5_adjudicate.py,
receipts in core_v5_receipt.py, the ctypes binding in core_v5_native.py and the source manifest
in core_v5_source.py; their public names resolve here lazily (PEP 562), so the modules import
in any order."""

from __future__ import annotations

import importlib
import math
from pathlib import Path
import struct
from typing import Any

VERICULL_ABI_VERSION_500 = 500
RECEIPT_V5_SCHEMA = "vericull.receipt.v5"
SUITE_RECEIPT_V5_SCHEMA = "vericull.suite-receipt.v5"
VERICULL_V5_LANG_PYTHON_HASH = 8
VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS = 0x2
VERICULL_V5_MAX_TRIAL_COUNT = 100000
VERICULL_V5_MAX_HAYSTACK_LEN = 64 * 1024 * 1024  # bytes; source buffer and recall query (header: 67108864u)
VERICULL_V5_MAX_CATALOG_ITEMS = 65536  # VERICULL_V5_MAX_PATTERNS in include/vericull_core_v5.h
VERICULL_V5_MAX_TREES = 256  # admission cap of the Python and JavaScript ports
VERICULL_V5_MAX_CWE_ID = 0xFFFFFFFF  # `uint32_t query_cwe_id` / `cwe_id`; nothing is reduced modulo 2^32
V5_NATIVE_SOURCE_DOMAIN = "VERICULL-V5-NATIVE-SOURCE-V1\n"
V5_NATIVE_SOURCE_FILES = (  # the mandatory ABI 500 native source set, ascending POSIX path order
    "include/vericull_core_v5.h", "native/vericull_core_v5.c", "native/vericull_v5_ac.inc",
    "native/vericull_v5_gbdt_recall.inc", "native/vericull_v5_lex.inc", "native/vericull_v5_lexaux.inc",
    "native/vericull_v5_lexidx.inc", "native/vericull_v5_lexutil.inc", "native/vericull_v5_math.inc",
)
V5_SOURCE_MANIFEST_SCHEMA = "vericull.v5-source-manifest.v1"
V5_SOURCE_MANIFEST_NAME = "v5_source_manifest.json"
V5_STATUS_NAMES = {
    -1: "VERICULL_V5_E_NULL", -2: "VERICULL_V5_E_INVALID", -3: "VERICULL_V5_E_AMBIGUOUS",
    -4: "VERICULL_V5_E_LENGTH", -5: "VERICULL_V5_E_NOMEM", -6: "VERICULL_V5_E_INTERNAL",
    -7: "VERICULL_V5_E_PRECISION_LOSS",
}

_LN2_HI = 6.93147180369123816490e-01
_LN2_LO = 1.90821492927058770002e-10
_INV_LN2 = 1.44269504088896340736
_M64 = 0xFFFFFFFFFFFFFFFF


def _f64_to_u64(d: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", d))[0]


def _u64_to_f64(u: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", u & _M64))[0]


def _to_f32(d: float) -> float:
    """One round-to-nearest-even binary64 -> binary32 conversion (the C `(float)` cast)."""
    try:
        return struct.unpack("<f", struct.pack("<f", d))[0]
    except OverflowError:  # the rounded value is not finite
        return math.copysign(math.inf, d)


def _f32_bits(f: float) -> int:
    return struct.unpack("<I", struct.pack("<f", f))[0]


def _pow2(k: int) -> float:
    """2^k for a normal exponent, through the exponent field (vc5_pow2)."""
    return _u64_to_f64((k + 1023) << 52)


def _trunc_div2(k: int) -> int:
    return k // 2 if k >= 0 else -((-k) // 2)  # C integer division truncates toward zero


def wilson_quorum_exact_500(passes: int, attempts: int) -> int:
    """LIM-07: 1 iff attempts >= 4 and the 95% Wilson lower bound (z = 1.959964) is >= 1/2,
    decided as 2k > n and (2k-n)^2 >= ceil(3841458881296 * n / 10^12). Integers only; identical
    to `vericull_v5_wilson_quorum_exact`. Invalid counts raise (the C status is E_INVALID)."""
    for name, val in (("passes", passes), ("attempts", attempts)):
        if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > 0xFFFFFFFF:
            raise ValueError(f"VC-R02 violation: {name} must be an integer in 0..4294967295")
    if attempts > VERICULL_V5_MAX_TRIAL_COUNT or passes > attempts:
        raise ValueError("VC-R02 / VERICULL_V5_E_INVALID: attempts > 100000 or passes > attempts")
    if attempts < 4:
        return 0
    two_k = 2 * passes
    if two_k <= attempts:
        return 0
    d = two_k - attempts
    rhs_ceil = (3841458881296 * attempts + 999999999999) // 1000000000000
    return 1 if d * d >= rhs_ceil else 0


# Probe operands live in a mutable module-level list so that no addition below is constant-folded: each one is
# executed by the host FPU at call time. Every entry is exact in binary64 under any rounding direction.
_FP_PROBE = [1.0, 2.0**-53, -1.0, -2.0**-53, 1.0 + 2.0**-52, 2.0**-53 + 2.0**-100]


def fp_is_tonearest_500() -> bool:
    """True iff the host FPU rounds binary64 additions to nearest-even (ABI 500 precondition), the verdict of
    `vc5_fp_is_tonearest`. The fixed operation sequences below are bit-exact only in that mode."""
    p = _FP_PROBE
    # Rejects FE_UPWARD (1.0 + 2^-53 > 1.0) and FE_DOWNWARD (-1.0 + -2^-53 < -1.0).
    if (p[0] + p[1]) != 1.0 or (p[2] + p[3]) != -1.0:
        return False
    # Rejects FE_TOWARDZERO: (1 + 2^-52) + (2^-53 + 2^-100) rounds up to 1 + 2^-51 only in FE_TONEAREST.
    if (p[4] + p[5]) != (1.0 + 2.0**-51) or (-p[4] - p[5]) != -(1.0 + 2.0**-51):
        return False
    return True


def exp_f64_det_500(x: float) -> float:
    """LIM-08: exp(x) by the fixed binary64 sequence of `vericull_v5_exp_f64_det`: Cody-Waite
    reduction, degree-11 Horner polynomial, two exact 2^k scalings. No libm call. Refused (quiet NaN)
    when the host FPU does not round to nearest-even, as the native function."""
    x = float(x)
    if not fp_is_tonearest_500():
        return math.nan
    if x != x:
        return x
    if x <= -745.0:
        return 0.0
    if x >= 709.78:
        return math.inf
    kd = x * _INV_LN2
    k = int(kd + (0.5 if kd >= 0.0 else -0.5))  # truncation toward zero, as the C int32_t cast
    kf = float(k)
    r = (x - kf * _LN2_HI) - kf * _LN2_LO
    p = 1.0
    for i in range(11, 0, -1):
        p = 1.0 + (r / float(i)) * p
    k1 = _trunc_div2(k)
    return (p * _pow2(k1)) * _pow2(k - k1)


def sigmoid_det_f32_500(sum_f32: float) -> tuple[float, int]:
    """LIM-08: 1 / (1 + exp(-sum)) rounded once to binary32, as `vericull_v5_sigmoid_det_f32`.
    Returns (prob_f32, prob_u32_bits). A non-finite sum is refused: (NaN, 0x7FC00000), and so is every
    sum when the host FPU does not round to nearest-even."""
    s = float(sum_f32)
    if not fp_is_tonearest_500():
        return math.nan, 0x7FC00000
    if not math.isfinite(s):
        return math.nan, 0x7FC00000
    s = _to_f32(s)  # the C parameter is a float
    if not math.isfinite(s):
        return math.nan, 0x7FC00000
    if s <= -88.0:
        r = 0.0
    elif s >= 88.0:
        r = 1.0
    else:
        r = _to_f32(1.0 / (1.0 + exp_f64_det_500(-s)))
    return r, _f32_bits(r)


def _frexp1(x: float) -> tuple[float, int]:
    adj = 0
    u = _f64_to_u64(x)
    if ((u >> 52) & 0x7FF) == 0:
        x = x * 18014398509481984.0
        adj = -54
        u = _f64_to_u64(x)
    e = ((u >> 52) & 0x7FF) - 1023 + adj
    return _u64_to_f64((u & 0x000FFFFFFFFFFFFF) | 0x3FF0000000000000), e


def sqrt_f64_det_500(x: float) -> float:
    """vc5_sqrt_f64_det: even-exponent reduction, linear seed, seven Newton-Raphson steps."""
    if x != x:
        return x
    if x <= 0.0:
        return 0.0
    if not math.isfinite(x):
        return x
    m, e = _frexp1(x)
    if e & 1:
        m = m * 2.0
        e -= 1
    s = 0.5 + 0.5 * m
    for _ in range(7):
        s = 0.5 * (s + m / s)
    return s * _pow2(_trunc_div2(e))


def ln_f64_det_500(x: float) -> float:
    """vc5_ln_f64_det: x = 2^e * m, ln m = 2*artanh((m-1)/(m+1)) by the odd series through t^19."""
    if x != x:
        return x
    if x <= 0.0:
        return 0.0
    if not math.isfinite(x):
        return x
    m, e = _frexp1(x)
    if m > 1.41421356237309514547:
        m = m * 0.5
        e += 1
    t = (m - 1.0) / (m + 1.0)
    t2 = t * t
    s = 1.0 / 19.0
    for d in range(17, 0, -2):
        s = 1.0 / float(d) + t2 * s
    ef = float(e)
    return ef * _LN2_HI + (2.0 * t * s + ef * _LN2_LO)


def splitmix64_500(z: int) -> int:
    z = (z + 0x9E3779B97F4A7C15) & _M64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _M64
    return (z ^ (z >> 31)) & _M64


def _repo_root(root: Path | None) -> Path:
    return Path(root) if root is not None else Path(__file__).resolve().parent.parent


def v5_native_source_sha256(root: Path | None = None) -> str:
    """Digest of the ABI 500 native source set. Formula: SHA-256 over the UTF-8 text
    "VERICULL-V5-NATIVE-SOURCE-V1\\n" followed, for each file of V5_NATIVE_SOURCE_FILES in order,
    by "<relative path>\\n<sha256 hex of the file bytes>\\n".
      - A source tree (an explicit `root`, or include/ or native/ beside this package) is hashed
        from disk and must be exactly the mandatory set (`build_v5_source_manifest`). Without an
        explicit `root` the result must also equal the packaged manifest.
      - A package-only install (no include/ and no native/ beside the package) returns the
        digest of the validated packaged manifest (`load_v5_source_manifest`).
    Every other case raises RuntimeError: a receipt never binds a guessed source digest."""
    from .core_v5_source import build_v5_source_manifest, load_v5_source_manifest

    base = _repo_root(root)
    if root is None and not (base / "include").is_dir() and not (base / "native").is_dir():
        return load_v5_source_manifest()["native_v5_source_sha256"]
    digest = build_v5_source_manifest(base)["native_v5_source_sha256"]
    if root is None and load_v5_source_manifest()["native_v5_source_sha256"] != digest:
        raise RuntimeError(f"ABI 500 native sources under {base} hash to {digest}, which is not the packaged "
                           f"vericull/{V5_SOURCE_MANIFEST_NAME} digest")
    return digest


_LAZY_EXPORTS = {
    **dict.fromkeys(("adjudicate_v5", "adjudicate_v5_native", "v5_lang_mode"), "core_v5_adjudicate"),
    **dict.fromkeys(("issue_v5_receipt", "issue_v5_suite_receipt", "v5_input_sha256", "v5_receipt_canonical_message",
                     "verify_v5_receipt", "verify_v5_suite_receipt"), "core_v5_receipt"),
    "load_native_v5": "core_v5_native", "build_v5_source_manifest": "core_v5_source",
    "load_v5_source_manifest": "core_v5_source",
}


def __getattr__(name: str) -> Any:
    """PEP 562: the adjudication, receipt and ctypes names are imported on first use, never at
    import time, so no import order of the core_v5* modules meets a half-initialised module."""
    owner = _LAZY_EXPORTS.get(name)
    if owner is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(f"{__package__}.{owner}"), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_EXPORTS))


__all__ = [
    "VERICULL_ABI_VERSION_500", "RECEIPT_V5_SCHEMA", "SUITE_RECEIPT_V5_SCHEMA",
    "VERICULL_V5_LANG_PYTHON_HASH", "VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS", "V5_NATIVE_SOURCE_FILES",
    "wilson_quorum_exact_500", "exp_f64_det_500", "sigmoid_det_f32_500", "sqrt_f64_det_500",
    "ln_f64_det_500", "splitmix64_500", "fp_is_tonearest_500", "v5_native_source_sha256", *_LAZY_EXPORTS,
]
