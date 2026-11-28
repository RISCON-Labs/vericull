# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""ctypes binding of libvericull_core_v5 (`load_native_v5`), the layouts of
include/vericull_core_v5.h and the marshalled call of `vericull_v5_adjudicate_500`. Struct sizes
are asserted against the header at import time."""

from __future__ import annotations

import ctypes as C
from pathlib import Path
import sys
from typing import Any

from . import core as K
from . import core_v5 as V

_N, _CL = 32, 32
u32, i32, f32c, u64, u8 = C.c_uint32, C.c_int32, C.c_float, C.c_uint64, C.c_uint8


class Claim(C.Structure):
    _fields_ = [("needle", C.c_char * 64), ("needle_len", u32), ("span_start", u32), ("span_end", u32),
                ("must_be_absent", i32), ("lang_hint", u32), ("magic", u32)]


class Tree(C.Structure):
    _fields_ = [("num_nodes", i32), ("split_indices", i32 * _N), ("split_conditions", f32c * _N),
                ("left_children", i32 * _N), ("right_children", i32 * _N), ("base_weights", f32c * _N)]


class PatternItem(C.Structure):
    _fields_ = [("scope", u32), ("cwe_id", u32), ("token_count", u32), ("num_tokens", u32), ("tokens", u64 * 32)]


class Evidence(C.Structure):
    _fields_ = [("repro_passes", u32), ("repro_attempts", u32), ("s3_passes", u32), ("s4_passes", u32),
                ("has_s3_passes", i32), ("has_s4_passes", i32), ("has_static_invariant", i32), ("stage_mask", i32),
                ("flags", u32), ("has_signed_exec_witness", i32), ("model_sha256", u8 * 32),
                ("catalog_sha256", u8 * 32), ("witness_digest_sha256", u8 * 32)]


class Report(C.Structure):
    _fields_ = [("magic", u32), ("abi_version", u32), ("verdict_state", i32), ("router_action", i32),
                ("highest_stage", i32), ("claims_total", i32), ("claims_passed", i32), ("failed_claim_index", i32),
                ("repro_quorum_met", i32), ("s3_quorum_met", i32), ("s4_quorum_met", i32), ("lexer_ambiguous", i32),
                ("has_signed_exec_witness", i32), ("matched_offsets", i32 * _CL),
                ("comment_shadow_offsets", i32 * _CL), ("best_pattern_index", i32), ("best_pattern_overlap", i32),
                ("tp_probability", f32c), ("tp_probability_bits", u32), ("wilson_ci95_lower", f32c),
                ("wilson_ci95_upper", f32c), ("top_pattern_score", f32c), ("sweep_digest", u64),
                ("model_sha256", u8 * 32), ("catalog_sha256", u8 * 32), ("witness_digest_sha256", u8 * 32),
                ("provenance_seal_hash", u64)]


for _cls, _size in ((Claim, 88), (Tree, 644), (PatternItem, 272), (Evidence, 136), (Report, 448)):
    if C.sizeof(_cls) != _size:
        raise RuntimeError(f"ctypes layout of {_cls.__name__} is {C.sizeof(_cls)} bytes, header says {_size}")


def load_native_v5(lib_path: str | Path | None = None) -> Any:
    """Bind native/libvericull_core_v5.{dylib,so} through ctypes. There is no fallback: a
    missing library, a missing symbol or an ABI other than 500 raises RuntimeError."""
    if lib_path is None:
        ext = "dylib" if sys.platform == "darwin" else "so"
        lib_path = V._repo_root(None) / "native" / f"libvericull_core_v5.{ext}"
    path = Path(lib_path)
    if not path.is_file():
        raise RuntimeError(f"libvericull_core_v5 not found at {path} (build it: make -C native all)")
    try:
        lib = C.CDLL(str(path))
        vp = C.c_void_p
        lib.vericull_v5_abi_version.argtypes = []
        lib.vericull_v5_abi_version.restype = u32
        lib.vericull_v5_wilson_quorum_exact.argtypes = [u32, u32]
        lib.vericull_v5_wilson_quorum_exact.restype = i32
        lib.vericull_v5_exp_f64_det.argtypes = [C.c_double]
        lib.vericull_v5_exp_f64_det.restype = C.c_double
        lib.vericull_v5_sigmoid_det_f32.argtypes = [f32c, C.POINTER(u32)]
        lib.vericull_v5_sigmoid_det_f32.restype = f32c
        lib.vericull_v5_adjudicate_500.argtypes = [vp, u32, u32, vp, u32, vp, u32, f32c, vp, u32, vp, u32, u32, vp, u32, vp, vp]
        lib.vericull_v5_adjudicate_500.restype = i32
    except (OSError, AttributeError) as exc:
        raise RuntimeError(f"libvericull_core_v5 at {path} is not a usable ABI 500 library: {exc}") from exc
    abi = lib.vericull_v5_abi_version()
    if abi != V.VERICULL_ABI_VERSION_500:
        raise RuntimeError(f"libvericull_core_v5 at {path} reports ABI {abi}, expected 500")
    return lib


def call_adjudicate_500(lib: Any, p: Any, model: Any = None) -> Report:
    """Marshal the prepared inputs `p` (core_v5_adjudicate._prepare) and run the native core.
    Every attribute of `p` is read exactly once, in the two binding lines below; `p` may be
    mutable (or answer differently on a second read), so nothing after them touches it. Only
    immutable tuples, exact `bytes`, exact `int` and exact `float` values pass: every count is
    bound once, and that one value sizes the array, bounds the copy and is the count C receives.
    `model` exists for older call sites and is never read. A negative status raises ValueError
    naming the VERICULL_V5_E_* code."""
    del model
    mclaims, mtrees, mpats, feats_in, src_in, query_in, digests_in = p.marshalled_claims, p.marshalled_trees, p.marshalled_patterns, p.feats, p.src, p.query, p.digests
    cwe, lang, base, passes, attempts, s3, s4, has_inv, mask, flags, has_w, claims_ref = p.cwe, p.lang, p.base, p.passes, p.attempts, p.s3, p.s4, p.has_inv, p.mask, p.flags, p.has_w, p.claims
    del p  # a later read of `p` is a NameError, not a second answer
    plain = lambda v: type(v) is int  # noqa: E731 (an exact int: never a bool, a float or a subclass)
    u32_ok = lambda v: type(v) is int and 0 <= v <= 0xFFFFFFFF  # noqa: E731 (what a c_uint32 holds unreduced)
    i32_ok = lambda v: type(v) is int and -0x80000000 <= v <= 0x7FFFFFFF  # noqa: E731 (what a c_int32 holds unreduced)
    if type(mclaims) is not tuple or type(mtrees) is not tuple or type(mpats) is not tuple or type(feats_in) is not tuple:
        raise ValueError("VC-R02 violation: marshalled claims, trees, patterns and features must be the immutable tuples built by _prepare")
    if type(src_in) is not bytes or type(query_in) is not bytes:
        raise ValueError("VC-R02 violation: marshalled source and query must be exact bytes objects")
    n, num_trees, num_pats, num_feats, src_len, query_len = len(mclaims), len(mtrees), len(mpats), len(feats_in), len(src_in), len(query_in)
    # Nothing is handed to a c_uint32 / c_int32 that ctypes would reduce modulo 2^32 or convert
    # through __int__ / __index__, and no array is built for a count above an ABI 500 limit.
    if not (plain(cwe) and 0 <= cwe <= V.VERICULL_V5_MAX_CWE_ID and plain(lang) and 0 <= lang <= V.VERICULL_V5_LANG_PYTHON_HASH):
        raise ValueError("VC-R02 violation: the query CWE id must lie in 0..4294967295 and the grammar in 0..8")
    if not (u32_ok(passes) and u32_ok(attempts) and u32_ok(flags) and (s3 is None or u32_ok(s3)) and (s4 is None or u32_ok(s4))):
        raise ValueError("VC-R02 violation: marshalled trial counts, stage passes and flags must be exact integers in 0..4294967295 (stage passes may be None)")
    if not (i32_ok(has_inv) and i32_ok(mask) and i32_ok(has_w)):
        raise ValueError("VC-R02 violation: marshalled has_static_invariant, stage_mask and has_signed_exec_witness must be exact 32-bit integers")
    if type(base) is not float:
        raise ValueError("VC-R02 violation: the marshalled base score must be an exact float")
    if type(digests_in) is not tuple or len(digests_in) != 3:
        raise ValueError("VC-R02 violation: marshalled digests must be three 32-byte values")
    d_model, d_cat, d_wit = digests_in
    if not all(type(d) is bytes and len(d) == 32 for d in (d_model, d_cat, d_wit)):
        raise ValueError("VC-R02 violation: marshalled digests must be three 32-byte values")
    if num_trees > V.VERICULL_V5_MAX_TREES or num_pats > V.VERICULL_V5_MAX_CATALOG_ITEMS or max(src_len, query_len) > V.VERICULL_V5_MAX_HAYSTACK_LEN:
        raise ValueError("VC-R02 / VERICULL_V5_E_LENGTH: trees, catalog, source or query exceed an ABI 500 limit")
    if num_feats != 36 or not all(type(f) is float for f in feats_in):
        raise ValueError("VC-R02 violation: marshalled features must be 36 floats")
    if type(claims_ref) not in (list, tuple) or n != len(claims_ref) or n > K.VERICULL_MAX_CLAIMS:
        raise ValueError("VC-R01 violation: marshalled claims must be the immutable tuple built by _prepare, at most 32 long")
    claims = (Claim * max(n, 1))()
    # Only the immutable tuples of _prepare are marshalled; the caller's claim objects are not
    # read here. Every bound is checked again immediately before the copy into the 64-byte field.
    for i, entry in enumerate(mclaims):
        if type(entry) is not tuple or len(entry) != 5:
            raise ValueError("VC-R01 violation: a marshalled claim must be a 5-tuple")
        nb, span_start, span_end, must_be_absent, lang_hint = entry
        if type(nb) is not bytes:  # an exact bytes object: its length cannot change between the check and the copy
            raise ValueError("VC-R01 violation: marshalled claim needle must be an exact bytes object")
        nb_len = len(nb)
        if not (1 <= nb_len <= 63):
            raise ValueError("VC-R01 violation: marshalled claim needle must be 1..63 UTF-8 bytes")
        if not (plain(span_start) and plain(span_end) and 0 <= span_start <= 0xFFFFFFFF and 0 <= span_end <= 0xFFFFFFFF):
            raise ValueError("VC-R01 violation: marshalled claim span must lie in 0..4294967295")
        if not (plain(must_be_absent) and must_be_absent in (0, 1) and plain(lang_hint) and 0 <= lang_hint <= 6):
            raise ValueError("VC-R01 violation: marshalled claim must_be_absent must be 0 or 1 and lang_hint 0..6")
        C.memmove(C.addressof(claims[i]), nb, nb_len)  # needle is at offset 0 of the zero-filled struct; nb_len <= 63 < 64
        claims[i].needle_len = nb_len
        claims[i].span_start = span_start
        claims[i].span_end = span_end
        claims[i].must_be_absent = must_be_absent
        claims[i].lang_hint = lang_hint
        claims[i].magic = 0x56434E44
    trees = (Tree * max(num_trees, 1))()
    for t, entry in enumerate(mtrees):
        if type(entry) is not tuple or len(entry) != 6:
            raise ValueError("VC-R02 violation: a marshalled tree must be a 6-tuple")
        nn, si, sc, lc, rc, bw = entry
        if not (plain(nn) and 1 <= nn <= _N) or any(type(col) is not tuple or len(col) != nn for col in (si, sc, lc, rc, bw)):
            raise ValueError(f"VC-R02 violation: marshalled tree {t} must have 1..{_N} nodes in five tuples of that length")
        if not all(plain(v) and -0x80000000 <= v <= 0x7FFFFFFF for v in (*si, *lc, *rc)) or not all(type(v) is float for v in (*sc, *bw)):
            raise ValueError(f"VC-R02 violation: marshalled tree {t} must hold 32-bit integers (si, lc, rc) and floats (sc, bw)")
        trees[t].num_nodes = nn
        for k in range(nn):
            trees[t].split_indices[k] = si[k]
            trees[t].split_conditions[k] = sc[k]
            trees[t].left_children[k] = lc[k]
            trees[t].right_children[k] = rc[k]
            trees[t].base_weights[k] = bw[k]
    pats = (PatternItem * max(num_pats, 1))()
    for i, entry in enumerate(mpats):
        if type(entry) is not tuple or len(entry) != 4 or type(entry[3]) is not tuple:
            raise ValueError("VC-R02 violation: a marshalled pattern must be (scope, cwe_id, token_count, token tuple)")
        scope, cwe_id, token_count, toks = entry
        num_tokens = len(toks)
        if not all(plain(v) and 0 <= v <= 0xFFFFFFFF for v in (scope, cwe_id, token_count)):
            raise ValueError(f"VC-R02 violation: pattern_catalog[{i}] scope, cwe_id and token_count must lie in 0..4294967295")
        if num_tokens > 32:
            raise ValueError(f"VC-R02 / VERICULL_V5_E_LENGTH: pattern_catalog[{i}] carries more than 32 token hashes")
        if not all(plain(h) and 0 <= h <= 0xFFFFFFFFFFFFFFFF for h in toks):  # c_uint64 would reduce it modulo 2^64
            raise ValueError(f"VC-R02 violation: pattern_catalog[{i}].token_hashes_hex must hold unsigned 64-bit integers")
        pats[i].scope, pats[i].cwe_id, pats[i].token_count, pats[i].num_tokens = scope, cwe_id, token_count, num_tokens
        for k in range(num_tokens):
            pats[i].tokens[k] = toks[k]
    ev = Evidence(
        repro_passes=passes, repro_attempts=attempts, s3_passes=0 if s3 is None else s3, s4_passes=0 if s4 is None else s4,
        has_s3_passes=int(s3 is not None), has_s4_passes=int(s4 is not None),
        has_static_invariant=has_inv, stage_mask=mask, flags=flags, has_signed_exec_witness=has_w,
    )
    # The three exact 32-byte objects checked above are the ones copied: no second read of anything.
    for name, digest in zip(("model_sha256", "catalog_sha256", "witness_digest_sha256"), (d_model, d_cat, d_wit)):
        C.memmove(getattr(ev, name), digest, 32)
    feats = (f32c * num_feats)(*feats_in)
    src = C.create_string_buffer(src_in, max(src_len, 1))
    query = C.create_string_buffer(query_in, max(query_len, 1))
    rep = Report()
    rc = lib.vericull_v5_adjudicate_500(
        C.addressof(src), src_len, lang, C.addressof(claims), n, C.addressof(trees), num_trees,
        C.c_float(base), C.addressof(feats), num_feats, C.addressof(query), query_len, cwe,
        C.addressof(pats), num_pats, C.addressof(ev), C.addressof(rep),
    )
    if rc < 0:
        raise ValueError(f"VC-R02 / {V.V5_STATUS_NAMES.get(rc, rc)}: native ABI 500 adjudication refused the input")
    if rep.abi_version != 500 or rep.magic != 0x56435635 or rc != rep.verdict_state:
        raise RuntimeError("libvericull_core_v5 returned an inconsistent ABI 500 report")
    return rep
