# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""ABI 500 feature extractor: the 36 binary32 features of one adjudication, computed without
calling the pinned ABI 402 `core.extract_features_36`. Every value is the one that extractor
produced over the ABI 500 canonical texts (binary32 rounding at the same steps), but each text
scan is linear: literal `in` / `find` / `rfind` tests, one pass over the maximal ASCII identifier
runs, and regular expressions that cannot backtrack beyond the run they read. Lower-casing is
ASCII only; severity is an own-key lookup. Identical to verifier-core-v5-features.js."""

from __future__ import annotations

import math
import re
from typing import Any

from . import core as K
from .core_v5_sweep import _ASCII_LOWER, v5_norm_feature_text, v5_trim_text

_SEV_MAP = {"info": 0.0, "low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
# White space of a canonical feature text (v5_norm_feature_text removed what only one runtime strips).
_WS = "\t\n\x0b\x0c\r \xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000"
_WS_RUN = re.compile(f"[{_WS}]*")
_DIGIT_RUN = re.compile("[0-9]*")
_WORD = re.compile("[A-Za-z0-9_]+")
_WORD_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
_FRAMES = re.compile(f"#[0-9]+[{_WS}]+0x[0-9a-f]+|(?<![A-Za-z0-9_])0x[0-9a-f]{{8,16}}(?![A-Za-z0-9_])")
_GUARDS = frozenset(("if", "switch", "assert", "require", "ensure", "sizeof"))
_GUARD_FAMILY = re.compile("(?:checked_|saturating_)[a-z0-9_]+")
_ABORTS = frozenset(("return", "goto", "EINVAL", "ENOMEM", "EACCES", "EPERM", "Err", "raise", "throw", "panic"))
_ALLOCS = frozenset(("kmalloc", "kzalloc", "malloc", "alloc", "umem_page_get"))
_FREES = frozenset(("kfree", "free", "umem_page_put", "drop_in_place", "release"))
_HEDGES = frozenset(("might", "possibly", "maybe", "unverified", "speculative", "assumed", "potential"))
_LEX_KEYS = ("total_bytes", "code_bytes", "comment_bytes", "literal_bytes", "line_count", "max_brace_depth")
_VIOL_UAF = ("use-after-free", "double-free", "cwe-416")
_VIOL_READ = ("out-of-bounds", "buffer-overflow", "race", "cwe-125", "cwe-362")
_WRITES = ("write of size", "overwrite", "store to", "arb_write", "corrupt_write")


def _text(val: Any, what: str) -> str:
    """An optional feature text in canonical form: absent or null is ""; otherwise exactly `str`."""
    if val is None:
        return ""
    if type(val) is not str:
        raise ValueError(f"VC-R02 violation: {what} must be a string")
    return v5_norm_feature_text(val)


def _token_counts(text: str, sets: tuple[frozenset[str], ...], family: re.Pattern[str] | None = None) -> list[int]:
    """How many maximal `[A-Za-z0-9_]+` runs of `text` are in each set (or, for the first set,
    match `family` entirely). A keyword between ASCII identifier boundaries is exactly such a run."""
    counts = [0] * len(sets)
    for m in _WORD.finditer(text):
        tok = m.group()
        for k, words in enumerate(sets):
            if tok in words or (k == 0 and family is not None and family.fullmatch(tok) is not None):
                counts[k] += 1
    return counts


def _has_bounded(text: str, lit: str) -> bool:
    """True iff `lit` occurs in `text` with no ASCII identifier character on either side."""
    i, n = text.find(lit), len(lit)
    while i >= 0:
        if (i == 0 or text[i - 1] not in _WORD_CHARS) and (i + n == len(text) or text[i + n] not in _WORD_CHARS):
            return True
        i = text.find(lit, i + 1)
    return False


def _has_oob_or_hbo_write(s: str) -> bool:
    """`out-of-bounds[\\s\\S]*write|heap-buffer-overflow[\\s\\S]*write` in three linear searches:
    some "write" starts at or after the end of some marker iff the last one does after the first."""
    lw = s.rfind("write")
    if lw < 0:
        return False
    oob = s.find("out-of-bounds")
    if oob >= 0 and lw >= oob + 13:
        return True
    hbo = s.find("heap-buffer-overflow")
    return hbo >= 0 and lw >= hbo + 20


def _first_size_arg(san_low: str) -> int | None:
    """The first `size<white space>+<1..5 ASCII digits>` not followed by an ASCII identifier
    character; None when there is none. Each "size" reads its white space and whole digit run once."""
    n, i = len(san_low), san_low.find("size")
    while i >= 0:
        j = _WS_RUN.match(san_low, i + 4).end()
        k = _DIGIT_RUN.match(san_low, j).end() if j > i + 4 else j
        if 1 <= k - j <= 5 and (k == n or san_low[k] not in _WORD_CHARS):
            return int(san_low[j:k])
        i = san_low.find("size", k)
    return None


def v5_extract_features_36(record: dict[str, Any], claims: list[Any], sw: dict[str, Any]) -> tuple[float, ...]:
    """The 36 binary32 features of ABI 500 as an immutable tuple. `record` must have passed
    `v5_admit_record`; `claims` are its snapshotted claims, `sw` the result of `sweep_needles_v5`."""
    f32 = K.f32
    if type(record) is not dict or type(claims) is not list or type(sw) is not dict:
        raise ValueError("VC-R02 violation: features need a record object, a claim list and a sweep result")
    tel = record.get("telemetry", {})
    if type(tel) is not dict:
        raise ValueError("VC-R02 violation: telemetry must be an object")
    if "severity" in tel and type(tel["severity"]) is not str:
        raise ValueError("VC-R02 violation: telemetry.severity must be a string")
    sev = f32(_SEV_MAP.get(_text(tel.get("severity", "medium"), "telemetry.severity").translate(_ASCII_LOWER), 2.0))
    san = v5_trim_text(_text(tel.get("sanitizer_log"), "telemetry.sanitizer_log"))
    raw_witness = tel.get("witness_log")
    witness = _text(tel.get("response") if raw_witness is None else raw_witness, "telemetry.witness_log")
    analysis_low = _text(tel.get("analysis_text"), "telemetry.analysis_text").translate(_ASCII_LOWER)
    vclass = _text(record.get("vuln_class"), "vuln_class").translate(_ASCII_LOWER)
    active_code = _text(sw["active_code_text"], "active_code_text")
    raw_conf = K.require_finite_number(tel["confidence"], "telemetry.confidence") if "confidence" in tel else 0.5
    conf = f32(max(0.0, min(1.0, raw_conf)))
    passes, attempts = K.require_trial_counts(record)
    has_inv, stage_mask = K.require_static_invariant_flag(record), K.require_stage_mask(record)
    total_b, code_b, comm_b, lit_b, lines, depth = (
        K.require_nonneg_int(sw["lex_stats"][k], f"lex_stats.{k}", 0xFFFFFFFF) for k in _LEX_KEYS)
    v = [0.0] * 36
    # Block A (0..8): source and lexical geometry
    v[0] = f32(math.log(1.0 + float(total_b)))
    v[1], v[2], v[3] = (f32(float(b) / float(max(1, total_b))) for b in (code_b, comm_b, lit_b))
    guard_hits, abort_hits = _token_counts(active_code, (_GUARDS, _ABORTS), _GUARD_FAMILY)
    deref_ops = active_code.count("->") + active_code.count("[") + active_code.count("(")
    v[4], v[5], v[6], v[7] = f32(float(lines)), f32(float(depth)), f32(float(guard_hits)), f32(float(abort_hits))
    v[8] = f32(float(deref_ops * 64) / float(max(1, code_b)))
    # Block B (9..17): claim anchoring and guard-dominance geometry
    n_claims = len(claims)
    passed_c = K.require_nonneg_int(sw["passed_count"], "passed_count", 0xFFFFFFFF)
    pass_ratio = f32(float(passed_c) / float(n_claims)) if n_claims > 0 else 0.0
    all_ok = 1.0 if (n_claims > 0 and passed_c == n_claims) else 0.0
    abs_cnt, win_cnt, shad_cnt, pos_trap, pos_offsets = 0, 0, 0, 0.0, []
    m_offs, s_offs = sw["matched_offsets"], sw["comment_shadow_offsets"]
    for idx, cl in enumerate(claims):
        if type(cl) is not dict:
            raise ValueError(f"VC-R01 violation: claim[{idx}] must be an object")
        is_abs = K.require_flag(cl.get("must_be_absent"), f"claim[{idx}].must_be_absent") == 1
        abs_cnt += int(is_abs)
        if (K.require_nonneg_int(cl.get("span_start", 0), f"claim[{idx}].span_start", 0xFFFFFFFF) > 0
                or K.require_nonneg_int(cl.get("span_end", 0), f"claim[{idx}].span_end", 0xFFFFFFFF) > 0):
            win_cnt += 1
        mo, so = (offs[idx] if idx < len(offs) else -1 for offs in (m_offs, s_offs))
        if so >= 0:
            shad_cnt += 1
            if (not is_abs) and mo == -1:
                pos_trap = 1.0
        if (not is_abs) and mo >= 0:
            pos_offsets.append(mo)
    ordered = len(pos_offsets) >= 2 and all(pos_offsets[k] < pos_offsets[k + 1] for k in range(len(pos_offsets) - 1))
    v[9], v[10], v[11], v[12] = f32(float(n_claims)), f32(float(passed_c)), pass_ratio, all_ok
    v[13], v[14], v[15] = f32(float(abs_cnt)), f32(float(win_cnt)), f32(float(shad_cnt))
    v[16], v[17] = pos_trap, 1.0 if ordered else 0.0
    # Block C (18..26): sanitizer, fault and witness physics
    san_low, code_low = san.translate(_ASCII_LOWER), active_code.translate(_ASCII_LOWER)
    combined_dyn = san_low + "\n" + witness.translate(_ASCII_LOWER)
    san_and_class = san_low + " " + vclass
    has_san = san != ""  # v5_trim_text: non-empty exactly when not blank in either runtime
    v[18] = 1.0 if has_san else 0.0
    v[19] = (3.0 if "kasan" in san_low or "kfence" in san_low
             else 2.0 if "addresssanitizer" in san_low or "asan" in san_low or "memorysanitizer" in san_low
             else 1.0 if "ubsan" in san_low or "tsan" in san_low or "data race" in san_low else 0.0)
    viol = 1.0 if has_san else 0.0
    if any(lit in san_and_class for lit in _VIOL_UAF):
        viol = 4.0
    elif _has_oob_or_hbo_write(san_and_class) or "stack-buffer-overflow" in san_and_class or "cwe-787" in san_and_class:
        viol = 3.0
    elif any(lit in san_and_class for lit in _VIOL_READ):
        viol = 2.0
    v[20] = viol if all_ok > 0.0 else 0.0
    v[21] = 1.0 if any(lit in combined_dyn for lit in _WRITES) else 0.0
    v[22] = f32(float(sum(1 for _ in _FRAMES.finditer(san_low))))
    alloc_free = [_token_counts(t, (_ALLOCS, _FREES)) for t in (code_low, san_low)]
    has_alloc = any(c[0] > 0 for c in alloc_free) or any(_has_bounded(t, "box::into_raw") for t in (code_low, san_low))
    v[23] = 1.0 if (has_alloc and any(c[1] > 0 for c in alloc_free)) else 0.0
    acc_sz = _first_size_arg(san_low)
    acc_sz = acc_sz if acc_sz is not None else (8 if v[21] > 0.0 else 0)
    v[24] = f32(math.log2(1.0 + float(acc_sz)))
    v[25] = f32(float(bin(stage_mask & 0x1F).count("1")))
    v[26] = 1.0 if 0 <= combined_dyn.find("uid_ctx:") < combined_dyn.find("impact_") else 0.0
    # Block D (27..35): trial reproducibility, scanner calibration and cross-proofs
    w_lo, _ = K.compute_wilson_ci95_raw(passes, attempts)
    dyn_or_static = max(float(w_lo), 0.85 if (has_inv == 1 and all_ok > 0.0) else 0.0)
    v[27], v[28], v[29] = f32(float(attempts)), f32(float(passes)), f32(float(passes) / float(attempts)) if attempts > 0 else 0.0
    v[30], v[31] = w_lo, 1.0 if (attempts >= 4 and w_lo >= f32(0.50)) else 0.0
    v[32] = sev if all_ok > 0.0 else min(sev, 1.0)
    v[33], v[34] = f32(conf * pass_ratio), f32(float(_token_counts(analysis_low, (_HEDGES,))[0]))
    v[35] = f32(pass_ratio * f32(f32(0.4 * conf) + f32(0.6 * f32(dyn_or_static))))
    return tuple(float(f32(x)) for x in v)
