#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull.core — Pure-Stdlib Deterministic Verification & Cryptographic Core (v4.0.0)

Zero third-party Python dependencies (`python3 -I` safe). Bit-identical to `native/vericull_core.cpp`
(ABI 401) and `public/scripts/verifier-core.js`:
  1. Language-aware byte-exact lexical classifier (`classify_lexical_bytes`)
  2. Lexical-masked Aho-Corasick multi-pattern sweep (`sweep_needles_aho_corasick`, magic `VCND`)
  3. `VCSF-36` (36-feature) extractor + 64-tree IEEE-754 float32 GBDT classifier (strict `VC-R02`)
  4. `VCPC` Pattern Catalog BM25/IDF + CWE recall (`eval_pattern_catalog`)
  5. `VC-R04` Wilson 95% lower-confidence gate (`>=4` runs & `wilson_lower >= 0.50`) + `VCVD` seal
  6. RFC 8785 (JCS) canonical JSON & strict RFC 8032 Ed25519 (rejecting 8-torsion small-order keys)
"""

from __future__ import annotations

import hashlib
import importlib
import json
import math
import os
import re
import struct
from typing import Any

VERICULL_VERSION = "4.0.0"
VERICULL_ABI_VERSION = 401
VERICULL_NEEDLE_MAGIC = 0x56434E44
VERICULL_VERDICT_MAGIC = 0x56435644
VERICULL_MAX_CLAIMS = 32
VERICULL_MAX_NODES = 32
FLT_MAX_F32 = 3.4028234663852886e38  # largest finite IEEE-754 binary32 value
VERICULL_NUM_FEATURES = 36

VERICULL_LANG_AUTO = 0
VERICULL_LANG_C = 1
VERICULL_LANG_CPP = 2
VERICULL_LANG_RUST = 3
VERICULL_LANG_GO = 4
VERICULL_LANG_TS_JS = 5
VERICULL_LANG_VERILOG = 6
VERICULL_LANG_TEXT = 7  # records and logs: only a terminated block note is masked

# R2 V1-4 (contract C1): issuance semantics marker carried inside the signed VCVD canonical core.
# A record that carries it replays with per-stage evidence (S3/S4 certified only from
# `s3_passes`/`s4_passes`); a record without it is a legacy record and replays with the
# aggregate S4 fallback, which is reachable only through an authenticated signature.
ADJUDICATION_SEMANTICS_V2 = "vericull.stage-evidence.v2"

# R2 V1-1 (contract C4): SARIF gate receipt schema and adjudication-input binding.
SARIF_GATE_RECEIPT_SCHEMA = "vericull.sarif-gate-receipt.v4.1"
LEGACY_SARIF_GATE_RECEIPT_SCHEMA = "vericull.forensic-dossiers.v4"
ADJUDICATION_INPUTS_DOMAIN = "VERICULL-ADJUDICATION-INPUTS-V4\n"
SARIF_REQUEST_DOMAIN = "VERICULL-SARIF-REQUEST-V4\n"

# R2 N14 (contract C3): catalog field ranges. float32(token_count + 2) is exact in this range.
PATTERN_SCOPE_MAX = 3
PATTERN_TOKEN_COUNT_MAX = 16777213

FNV_OFFSET_64 = 0xCBF29CE484222325
FNV_PRIME_64 = 0x100000001B3
MASK_64 = 0xFFFFFFFFFFFFFFFF
VCVD_SALT_64 = 0x5645524943554C34  # "VERICUL4"

VERDICT_CODES = {
    0: "CULLED_UNANCHORED_CLAIM",
    1: "QUARANTINED_GUARDED_PATH",
    2: "VERIFIED_STATIC_INVARIANT",
    3: "VERIFIED_FLAKY_FAULT",
    4: "VERIFIED_DETERMINISTIC_IMPACT",
}

ACTION_CODES = {
    0: "ACTION_CULL",
    1: "ACTION_QUARANTINE",
    2: "ACTION_ESCALATE",
}

STAGE_CODES = {
    -1: "NONE",
    0: "S0_ANCHORED",
    1: "S1_FAULT",
    2: "S2_CORRUPT",
    3: "S3_CONTROL",
    4: "S4_IMPACT",
}

SCOPE_NAMES = {
    0: "case_note",
    1: "team_checklist",
    2: "control_rule",
    3: "charter_invariant",
}

FEATURE_NAMES_36 = [
    # Block A (0..8): Source & lexical geometry
    "src_utf8_bytes_log",
    "src_active_code_ratio",
    "src_comment_byte_ratio",
    "src_literal_byte_ratio",
    "src_line_count",
    "src_max_brace_depth",
    "src_branch_guard_count",
    "src_early_abort_count",
    "src_deref_call_density",
    # Block B (9..17): VCND claim anchoring & guard-dominance geometry
    "claim_total_count",
    "claim_active_pass_count",
    "claim_active_pass_ratio",
    "claim_all_active_verified",
    "claim_absence_rule_count",
    "claim_scoped_window_count",
    "claim_shadow_hit_count",
    "claim_positive_shadow_trap",
    "claim_ordered_sink_progression",
    # Block C (18..26): Sanitizer, fault & witness physics
    "san_present",
    "san_engine_kind",
    "san_memory_violation_tier",
    "san_write_primitive",
    "san_stack_frame_count",
    "san_alloc_free_lifecycle",
    "san_access_width_log2",
    "witness_stage_popcount",
    "witness_uid_transition_verified",
    # Block D (27..35): Trial reproducibility, scanner calibration & cross-proofs
    "trial_attempts",
    "trial_passes",
    "trial_empirical_rate",
    "trial_wilson_lower_95",
    "trial_quorum_met",
    "scanner_reported_severity",
    "scanner_reported_confidence",
    "scanner_hedging_tokens",
    "calibrated_proof_score",
]

assert len(FEATURE_NAMES_36) == VERICULL_NUM_FEATURES


def f32(x: float) -> float:
    """IEEE-754 binary32 conversion under the single overflow contract shared by the C++, Python
    and JavaScript engines: round the binary64 value to binary32 (round-to-nearest-even) FIRST,
    then reject a non-finite result. `FLT_MAX + 2**102` therefore rounds back to `FLT_MAX` and is
    accepted (as C `float` and JS `Math.fround` do), while `FLT_MAX + 2**103` (the exact halfway
    point, ties-to-even) rounds to +Inf and is rejected in all three runtimes."""
    try:
        val = float(x)
    except OverflowError:
        raise ValueError("VC-R02 violation: float32 overflow") from None
    if not math.isfinite(val):
        raise ValueError("VC-R02 violation: non-finite float32 input")
    try:
        packed = struct.pack("<f", val)
    except OverflowError:
        # CPython's binary32 packer rounds first and raises only when the rounded value is Inf.
        raise ValueError("VC-R02 violation: float32 overflow") from None
    out = struct.unpack("<f", packed)[0]
    if not math.isfinite(out):
        raise ValueError("VC-R02 violation: float32 overflow")
    return out


def f32_bits_u32(x: float) -> int:
    return struct.unpack("<I", struct.pack("<f", f32(x)))[0]


def vc_mix64(z: int) -> int:
    z = (z + 0x9E3779B97F4A7C15) & MASK_64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK_64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK_64
    return (z ^ (z >> 31)) & MASK_64


_LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def utf8_bytes(text: str) -> bytes:
    """UTF-8 bytes with every lone surrogate replaced by U+FFFD, exactly as the JavaScript
    engine's `TextEncoder` does, so both engines hash and scan identical bytes."""
    return _LONE_SURROGATE_RE.sub("\ufffd", text).encode("utf-8")


def require_nonneg_int(val: Any, field_name: str, max_val: int = 0xFFFFFFFF) -> int:
    if val is None:
        return 0
    if isinstance(val, bool):
        raise ValueError(f"VC-R02 violation: {field_name} must be an integer, got boolean")
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"VC-R02 violation: {field_name} must be an exact integer")
        ival = int(val)
    elif isinstance(val, int):
        ival = val
    elif isinstance(val, str) and re.fullmatch(r"[ \t\n\r]*[0-9]+[ \t\n\r]*", val):
        ival = int(val.strip())
    else:
        raise ValueError(f"VC-R02 violation: {field_name} must be a non-negative integer")
    if ival < 0 or ival > max_val:
        raise ValueError(f"VC-R02 violation: {field_name}={ival} outside valid range 0..{max_val}")
    return ival


def opt_text(val: Any, field_name: str, default: str = "") -> str:
    """Optional text field. Absent or null gives `default`; a string is taken as is and an
    integer is written in decimal. Anything else is refused, because Python and JavaScript would
    render it differently and the two engines must sign the same bytes."""
    if val is None:
        return default
    if isinstance(val, str):
        return val
    if isinstance(val, int) and not isinstance(val, bool):
        return str(val)
    raise ValueError(f"VC-R02 violation: {field_name} must be a string")


def require_flag(val: Any, field_name: str) -> int:
    """Evidence flag. Absent means 0; otherwise only true/false or the integers 0/1 are accepted,
    so a stringified "false" or "0" cannot switch a flag on."""
    if val is None:
        return 0
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, (int, float)) and val in (0, 1):
        return int(val)
    raise ValueError(f"VC-R02 violation: {field_name} must be a boolean or 0/1")


def require_finite_number(val: Any, field_name: str) -> float:
    """A JSON number (not a boolean, string or null) with a finite value."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"VC-R02 violation: {field_name} must be a finite number")
    try:
        out = float(val)
    except OverflowError:
        out = math.inf
    if not math.isfinite(out):
        raise ValueError(f"VC-R02 violation: {field_name} must be a finite number")
    return out


def require_stage_mask(rec: dict[str, Any]) -> int:
    raw = rec.get("stage_mask")
    if raw is None:
        raw = rec.get("canary_mask")
    return require_nonneg_int(raw, "stage_mask", 0xFFFF) & 0x1F


def require_static_invariant_flag(rec: dict[str, Any]) -> int:
    raw = rec.get("has_static_invariant")
    if raw is None:
        raw = rec.get("has_bounded_check")
    return require_flag(raw, "has_static_invariant")


def require_trial_counts(rec: dict[str, Any]) -> tuple[int, int]:
    passes = require_nonneg_int(rec.get("repro_passes", 0), "repro_passes", 100000)
    attempts = require_nonneg_int(rec.get("repro_attempts", 0), "repro_attempts", 100000)
    if passes > attempts:
        raise ValueError("VC-R02 violation: repro_passes cannot exceed repro_attempts")
    return passes, attempts


def record_claims(rec: dict[str, Any]) -> list[Any]:
    """`claims` of a record: absent or null means no claims; anything else must be a list."""
    claims = rec.get("claims")
    if claims is None:
        return []
    if not isinstance(claims, list):
        raise ValueError("VC-R01 violation: claims must be a list")
    return claims


def require_telemetry(rec: dict[str, Any]) -> dict[str, Any]:
    tel = rec.get("telemetry")
    if tel is None:
        return {}
    if not isinstance(tel, dict):
        raise ValueError("VC-R02 violation: telemetry must be an object")
    return tel


def round_half_up(val: float, digits: int) -> float:
    """Decimal rounding with the same result as the JavaScript engine's
    `Math.round(val * 10**digits) / 10**digits`, so both write identical receipts."""
    factor = 10 ** digits
    scaled = float(val) * factor
    if not math.isfinite(scaled):
        raise ValueError("VC-R02 violation: value out of range")
    base = math.floor(scaled)
    if scaled - base >= 0.5:
        base += 1
    return base / factor


def popcount5(mask: int) -> int:
    m = int(mask) & 0x1F
    c = 0
    while m:
        c += m & 1
        m >>= 1
    return c


def extract_cwe_id(vuln_class: str) -> int:
    m = re.search(r"cwe-(\d+)", str(vuln_class), re.I)
    return int(m.group(1)) if m else 0


def _resolve_lexer_lang(lang: Any) -> int:
    """Grammar for one lexer run. Only the integer constant `VERICULL_LANG_TEXT`, passed by the
    services that read records and logs, selects the record grammar."""
    if isinstance(lang, int) and not isinstance(lang, bool) and lang == VERICULL_LANG_TEXT:
        return VERICULL_LANG_TEXT
    return infer_lang_code("", lang)


def infer_lang_code(file_path: str = "", explicit_lang: str | int | None = None) -> int:
    # `VERICULL_LANG_TEXT` is never returned here: a record or a claim must not be able to
    # switch a source file to the record grammar, where `//` and quotes mask nothing.
    if isinstance(explicit_lang, float) and explicit_lang.is_integer():
        explicit_lang = int(explicit_lang)
    if isinstance(explicit_lang, int) and not isinstance(explicit_lang, bool):
        return explicit_lang if 0 <= explicit_lang <= VERICULL_LANG_VERILOG else VERICULL_LANG_AUTO
    if isinstance(explicit_lang, str) and explicit_lang.strip():
        low = explicit_lang.strip().lower()
        if low == "c":
            return VERICULL_LANG_C
        if low in ("cpp", "c++", "cxx", "cc"):
            return VERICULL_LANG_CPP
        if low in ("rust", "rs"):
            return VERICULL_LANG_RUST
        if low in ("go", "golang"):
            return VERICULL_LANG_GO
        if low in ("ts", "tsx", "js", "jsx", "mjs", "cjs", "typescript", "javascript"):
            return VERICULL_LANG_TS_JS
        if low in ("verilog", "sv", "systemverilog"):
            return VERICULL_LANG_VERILOG
        if low == "auto":
            return VERICULL_LANG_AUTO

    fp = str(file_path or "").strip().lower()
    if fp.endswith((".c", ".h")):
        return VERICULL_LANG_C
    if fp.endswith((".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx")):
        return VERICULL_LANG_CPP
    if fp.endswith(".rs"):
        return VERICULL_LANG_RUST
    if fp.endswith(".go"):
        return VERICULL_LANG_GO
    if fp.endswith((".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx")):
        return VERICULL_LANG_TS_JS
    if fp.endswith((".v", ".vh", ".sv", ".svh")):
        return VERICULL_LANG_VERILOG
    return VERICULL_LANG_AUTO


# ---------------------------------------------------------------------------
# 1. Language-Aware Byte-Exact Lexical Classifier & VCND Aho-Corasick Automaton
# ---------------------------------------------------------------------------
def _is_ident_byte(b: int) -> bool:
    return (97 <= b <= 122) or (65 <= b <= 90) or (48 <= b <= 57) or b == 95


def _is_alnum_byte(b: int) -> bool:
    return (97 <= b <= 122) or (65 <= b <= 90) or (48 <= b <= 57)


def _skip_line_splices(buf: bytes, hlen: int, pos: int) -> int:
    while pos + 1 < hlen and buf[pos] == 0x5C:  # '\\'
        if buf[pos + 1] == 0x0A:
            pos += 2
        elif pos + 2 < hlen and buf[pos + 1] == 0x0D and buf[pos + 2] == 0x0A:
            pos += 3
        else:
            break
    return pos


def _has_balanced_nested_block_close(buf: bytes, hlen: int, start_pos: int, depth_after_open: int) -> bool:
    d = depth_after_open
    p = start_pos
    while p < hlen:
        if d == 1:
            if buf[p] == 0x2F and p + 1 < hlen and buf[p + 1] == 0x2F:
                p += 2
                while p < hlen and buf[p] != 0x0A:
                    p += 1
                continue
            if buf[p] == 0x22:  # '"'
                p += 1
                while p < hlen:
                    if buf[p] == 0x5C and p + 1 < hlen:
                        p += 2
                        continue
                    if buf[p] in (0x22, 0x0A):
                        p += 1
                        break
                    p += 1
                continue
            if buf[p] == 0x60:  # '`'
                p += 1
                while p < hlen and buf[p] != 0x60:
                    p += 1
                if p < hlen:
                    p += 1
                continue
        if buf[p] == 0x2F and p + 1 < hlen and buf[p + 1] == 0x2A:
            d += 1
            p += 2
            continue
        if buf[p] == 0x2A and p + 1 < hlen and buf[p + 1] == 0x2F:
            d -= 1
            p += 2
            if d == 0:
                return True
            continue
        p += 1
    return False


def _match_rust_raw_open(buf: bytes, hlen: int, i: int, lang: int) -> tuple[int, int] | None:
    if lang not in (VERICULL_LANG_AUTO, VERICULL_LANG_RUST):
        return None
    if i > 0 and _is_ident_byte(buf[i - 1]):
        return None
    if buf[i] == 0x72:  # 'r'
        plen = 1
    elif buf[i] in (0x62, 0x63) and i + 1 < hlen and buf[i + 1] == 0x72:  # 'br' / 'cr'
        plen = 2
    else:
        return None

    r_pos = i + plen - 1
    hashes = 0
    while hashes < 256 and (r_pos + 1 + hashes < hlen) and buf[r_pos + 1 + hashes] == 0x23:
        hashes += 1
    if (r_pos + 1 + hashes < hlen) and buf[r_pos + 1 + hashes] == 0x22:
        return plen + 1 + hashes, hashes
    return None


def _match_cpp_raw_open(buf: bytes, hlen: int, i: int, lang: int) -> tuple[int, int, int] | None:
    if lang not in (VERICULL_LANG_AUTO, VERICULL_LANG_CPP):
        return None
    if i > 0 and _is_ident_byte(buf[i - 1]):
        return None
    if buf[i] == 0x52:  # 'R'
        plen = 1
    elif buf[i] in (0x4C, 0x75, 0x55) and i + 1 < hlen and buf[i + 1] == 0x52:  # LR / uR / UR
        plen = 2
    elif buf[i] == 0x75 and i + 2 < hlen and buf[i + 1] == 0x38 and buf[i + 2] == 0x52:  # u8R
        plen = 3
    else:
        return None

    q_pos = i + plen
    if q_pos + 1 >= hlen or buf[q_pos] != 0x22:
        return None
    dlen = 0
    while dlen <= 16 and (q_pos + 1 + dlen < hlen):
        ch = buf[q_pos + 1 + dlen]
        if ch == 0x28:  # '('
            return plen + 2 + dlen, q_pos + 1, dlen
        if ch in (0x29, 0x5C, 0x22, 0x20, 0x09, 0x0D, 0x0A):
            return None
        dlen += 1
    return None


_VERILOG_DIRECTIVES = (
    b"define",
    b"ifdef",
    b"ifndef",
    b"elsif",
    b"else",
    b"endif",
    b"include",
    b"timescale",
    b"undef",
    b"resetall",
    b"default_nettype",
)


def _starts_verilog_directive(buf: bytes, hlen: int, pos: int) -> bool:
    for kw in _VERILOG_DIRECTIVES:
        klen = len(kw)
        if pos + klen <= hlen and buf[pos : pos + klen] == kw:
            if pos + klen == hlen or not _is_ident_byte(buf[pos + klen]):
                return True
    return False


def _match_backtick_end(buf: bytes, hlen: int, i: int, lang: int) -> int:
    if buf[i] != 0x60:
        return -1
    if lang in (VERICULL_LANG_C, VERICULL_LANG_CPP, VERICULL_LANG_RUST, VERICULL_LANG_VERILOG):
        return -1
    if lang == VERICULL_LANG_AUTO and _starts_verilog_directive(buf, hlen, i + 1):
        return -1
    k = i + 1
    while k < hlen:
        if lang == VERICULL_LANG_TS_JS and buf[k] == 0x5C and k + 1 < hlen:
            k += 2
            continue
        if buf[k] == 0x60:
            return k
        k += 1
    if lang in (VERICULL_LANG_GO, VERICULL_LANG_TS_JS) and hlen > 0:
        return hlen - 1
    return -1


def _js_line_terminator_len(buf: bytes, k: int, limit: int) -> int:
    """R2 V1-11 (contract C2): byte length of the ECMAScript line terminator starting at
    `buf[k]` (LF, CR, U+2028 = E2 80 A8, U+2029 = E2 80 A9), or 0 when there is none.
    Identical in native/vericull_core.cpp and public/scripts/verifier-core.js."""
    b = buf[k]
    if b == 0x0A or b == 0x0D:
        return 1
    if b == 0xE2 and k + 2 < limit and buf[k + 1] == 0x80 and buf[k + 2] in (0xA8, 0xA9):
        return 3
    return 0


def _lex_js_template(
    buf: bytes, start: int, limit: int, kind: bytearray, ts_mode: bool, amb: list[bool] | None = None
) -> int:
    """Lex one JS/TS template literal opening at `buf[start] == '`'` over bytes `start+1..limit-1`.

    Template text is literal (kind 2). Each `${ ... }` substitution is lexed as a JS expression:
    its code bytes are kind 3 (literal in the statistics, code for the literal-only test), quoted
    strings inside it are literal (2), `//` and `/* */` comments inside it are comments (1), and a
    nested template (TS/JS grammar only) is lexed recursively through an explicit context stack.
    Braces count toward the substitution depth only when they are code bytes. Returns the index
    of the closing backtick, or `limit - 1` when the template is unterminated. Identical in
    native/vericull_core.cpp and public/scripts/verifier-core.js."""
    kind[start] = 2
    stack = [0]  # 0 = template text; n > 0 = substitution expression at brace depth n
    k = start + 1
    while k < limit:
        b = buf[k]
        top = stack[-1]
        if top == 0:
            if ts_mode and b == 0x5C:  # '\' escape inside template text
                kind[k] = 2
                if k + 1 < limit:
                    kind[k + 1] = 2
                k += 2
                continue
            if b == 0x60:  # closing backtick
                kind[k] = 2
                stack.pop()
                if not stack:
                    return k
                k += 1
                continue
            if b == 0x24 and k + 1 < limit and buf[k + 1] == 0x7B:  # "${"
                kind[k] = 3
                kind[k + 1] = 3
                stack.append(1)
                k += 2
                continue
            kind[k] = 2
            k += 1
            continue
        if b == 0x22 or b == 0x27:  # quoted string inside a substitution
            quote = b
            kind[k] = 2
            k += 1
            while k < limit:
                c = buf[k]
                if c == 0x5C and k + 1 < limit:
                    # R2 V1-11: an escaped line terminator is one continuation: `\` CR LF is
                    # 3 bytes, `\` U+2028/U+2029 is 4 bytes, any other escape is 2 bytes.
                    step = 2
                    if buf[k + 1] == 0x0D and k + 2 < limit and buf[k + 2] == 0x0A:
                        step = 3
                    elif _js_line_terminator_len(buf, k + 1, limit) == 3:
                        step = 4
                    for q in range(k, k + step):
                        kind[q] = 2
                    k += step
                    continue
                if c == 0x0A or c == 0x0D:  # an unterminated string ends at the line break
                    break
                kind[k] = 2
                k += 1
                if c == quote:
                    break
            continue
        if b == 0x2F and k + 1 < limit and buf[k + 1] == 0x2F:  # `//` line comment
            # R2 V1-11: the comment ends before LF, CR, U+2028 or U+2029.
            while k < limit and _js_line_terminator_len(buf, k, limit) == 0:
                kind[k] = 1
                k += 1
            continue
        if b == 0x2F and k + 1 < limit and buf[k + 1] == 0x2A:  # `/* ... */` block comment
            kind[k] = 1
            kind[k + 1] = 1
            k += 2
            while k < limit:
                if buf[k] == 0x2A and k + 1 < limit and buf[k + 1] == 0x2F:
                    kind[k] = 1
                    kind[k + 1] = 1
                    k += 2
                    break
                kind[k] = 1
                k += 1
            continue
        if b == 0x60 and ts_mode:  # nested template literal
            kind[k] = 2
            stack.append(0)
            k += 1
            continue
        if b == 0x2F and amb is not None:
            # R2 V1-11: a `/` in substitution code that does not open a comment may start a
            # regular expression literal (whose `}` or quote must not count) or be a division.
            # The lexer cannot tell them apart here, so the whole buffer is flagged ambiguous.
            amb[0] = True
        kind[k] = 3
        if b == 0x7B:
            stack[-1] = top + 1
        elif b == 0x7D:
            if top == 1:
                stack.pop()
            else:
                stack[-1] = top - 1
        k += 1
    return limit - 1


def _match_single_quote_end(buf: bytes, hlen: int, i: int, lang: int) -> int:
    if buf[i] != 0x27 or i + 1 >= hlen:
        return -1
    if lang == VERICULL_LANG_VERILOG:
        return -1

    if i > 0 and _is_ident_byte(buf[i - 1]):
        prev = buf[i - 1]
        valid_1 = prev in (0x62, 0x4C, 0x75, 0x55) and (i == 1 or not _is_ident_byte(buf[i - 2]))
        valid_u8 = (
            prev == 0x38
            and i >= 2
            and buf[i - 2] == 0x75
            and (i == 2 or not _is_ident_byte(buf[i - 3]))
        )
        if not valid_1 and not valid_u8:
            return -1

    if lang == VERICULL_LANG_RUST:
        c1 = buf[i + 1]
        if c1 == 0x5C:
            limit = min(hlen - 1, i + 14)
            if i + 2 > limit:
                return -1
            esc = buf[i + 2]
            if esc in (0x0A, 0x0D):
                return -1
            if esc in (0x27, 0x5C, 0x22):
                return (i + 3) if (i + 3 < hlen and buf[i + 3] == 0x27) else -1
            for k in range(i + 3, limit + 1):
                ch = buf[k]
                if ch == 0x27:
                    return k
                if ch in (0x20, 0x09, 0x0A, 0x0D, 0x3B, 0x2C):
                    return -1
            return -1
        if c1 in (0x27, 0x0A, 0x0D):
            return -1
        ulen = (
            1
            if c1 < 0x80
            else (2 if (c1 & 0xE0) == 0xC0 else (3 if (c1 & 0xF0) == 0xE0 else (4 if (c1 & 0xF8) == 0xF0 else 0)))
        )
        if ulen > 0 and i + 1 + ulen < hlen and buf[i + 1 + ulen] == 0x27:
            return i + 1 + ulen
        return -1

    if lang == VERICULL_LANG_AUTO and i > 0 and buf[i - 1] in (0x26, 0x3C):  # '&' or '<'
        c1 = buf[i + 1]
        is_one_char = c1 not in (0x27, 0x5C, 0x0A, 0x0D) and i + 2 < hlen and buf[i + 2] == 0x27
        if not is_one_char and ((97 <= c1 <= 122) or (65 <= c1 <= 90) or c1 == 95):
            return -1

    k = i + 1
    while k < hlen and buf[k] not in (0x0A, 0x0D):
        if buf[k] == 0x5C:
            if k + 1 >= hlen:
                return -1
            if buf[k + 1] == 0x0D and k + 2 < hlen and buf[k + 2] == 0x0A:
                if lang == VERICULL_LANG_GO:
                    return -1
                k += 3
                continue
            if buf[k + 1] == 0x0A:
                if lang == VERICULL_LANG_GO:
                    return -1
                k += 2
                continue
            k += 2
            continue
        if buf[k] == 0x27:
            if lang == VERICULL_LANG_AUTO and (k + 1 < hlen) and _is_alnum_byte(buf[k + 1]):
                return -1
            return k
        k += 1
    return -1


def classify_lexical_bytes(
    source: str | bytes,
    lang: int | str | None = VERICULL_LANG_AUTO,
) -> tuple[list[int], dict[str, int], bytes]:
    inactive_prefix, stats, active_only_buf, _, _ = _classify_lexical_bytes_ex(source, lang)
    return inactive_prefix, stats, active_only_buf


def _classify_lexical_bytes_ex(
    source: str | bytes,
    lang: int | str | None = VERICULL_LANG_AUTO,
) -> tuple[list[int], dict[str, int], bytes, list[int], bool]:
    """Returns (inactive_prefix, stats, active_only_buf, literal_prefix, lexer_ambiguous).
    `lexer_ambiguous` (R2 V1-11) is set when a template substitution holds a `/` that may begin
    a regular expression literal; every claim against such a buffer is unsatisfied."""
    buf = utf8_bytes(source) if isinstance(source, str) else bytes(source)
    hlen = len(buf)
    lang_code = _resolve_lexer_lang(lang)
    # 0=code, 1=comment, 2=literal, 3=`${...}` interpolation inside a template literal
    # (literal in the statistics, code when deciding whether a match is literal-only)
    kind = bytearray(hlen)
    lex_state = 0
    block_depth = 0
    raw_hashes = 0
    cpp_delim_pos = 0
    cpp_delim_len = 0
    brace_depth = 0
    max_brace_depth = 0
    allow_c_splice = lang_code in (VERICULL_LANG_AUTO, VERICULL_LANG_C, VERICULL_LANG_CPP)
    text_no_close = False  # record grammar: no `*/` exists after the last failed search
    js_family = lang_code == VERICULL_LANG_TS_JS  # R2 V1-11: ECMAScript line terminators
    amb = [False]

    i = 0
    while i < hlen:
        b = buf[i]
        if lex_state == 0:
            if lang_code == VERICULL_LANG_TEXT:
                # Records and logs: only a terminated block note is masked. `//` (as in a URL)
                # and quotes never change the state.
                if b == 0x2F and i + 1 < hlen and buf[i + 1] == 0x2A and not text_no_close:
                    close = buf.find(b"*/", i + 2)
                    if close >= 0:
                        for k in range(i, close + 2):
                            kind[k] = 1
                        i = close + 2
                        continue
                    text_no_close = True
                kind[i] = 0
                if b == 0x7B:
                    brace_depth += 1
                    if brace_depth > max_brace_depth:
                        max_brace_depth = brace_depth
                elif b == 0x7D and brace_depth > 0:
                    brace_depth -= 1
                i += 1
                continue

            if lang_code == VERICULL_LANG_VERILOG and b == 0x5C:
                # IEEE 1364 escaped identifier: runs to the next white space and may contain
                # `/*`, `//` or `"` without opening a comment or a string.
                j = i + 1
                while j < hlen and buf[j] not in (0x20, 0x09, 0x0A, 0x0D, 0x0C, 0x0B):
                    j += 1
                for k in range(i, j):
                    kind[k] = 0
                i = j
                continue

            if b == 0x2F:  # '/'
                j = _skip_line_splices(buf, hlen, i + 1) if allow_c_splice else (i + 1)
                if j < hlen and buf[j] == 0x2F:
                    for k in range(i, j + 1):
                        kind[k] = 1
                    lex_state = 1
                    i = j + 1
                    continue
                if j < hlen and buf[j] == 0x2A:
                    for k in range(i, j + 1):
                        kind[k] = 1
                    lex_state = 2
                    block_depth = 1
                    i = j + 1
                    continue

            if (rust_raw := _match_rust_raw_open(buf, hlen, i, lang_code)) is not None:
                open_len, raw_hashes = rust_raw
                for k in range(open_len):
                    kind[i + k] = 2
                lex_state = 5
                i += open_len
            elif (cpp_raw := _match_cpp_raw_open(buf, hlen, i, lang_code)) is not None:
                open_len, cpp_delim_pos, cpp_delim_len = cpp_raw
                for k in range(open_len):
                    kind[i + k] = 2
                lex_state = 6
                i += open_len
            elif b == 0x22:  # '"'
                kind[i] = 2
                lex_state = 3
                i += 1
            elif b == 0x27 and (sq_end := _match_single_quote_end(buf, hlen, i, lang_code)) >= 0:
                for k in range(i, sq_end + 1):
                    kind[k] = 2
                i = sq_end + 1
            elif b == 0x60 and lang_code == VERICULL_LANG_TS_JS:
                # TS/JS template literal: full nested `${...}` expression lexing (strings,
                # comments and nested templates), unterminated runs to the end of the buffer.
                i = _lex_js_template(buf, i, hlen, kind, True, amb) + 1
            elif b == 0x60 and (bt_end := _match_backtick_end(buf, hlen, i, lang_code)) >= 0:
                for k in range(i, bt_end + 1):
                    kind[k] = 2
                if lang_code == VERICULL_LANG_AUTO:
                    # Polyglot: the first backtick closes the literal (it may be a Go raw string);
                    # substitutions inside it are still lexed as JS expressions.
                    _lex_js_template(buf, i, bt_end, kind, False, amb)
                i = bt_end + 1
            else:
                kind[i] = 0
                if b == 0x7B:
                    brace_depth += 1
                    if brace_depth > max_brace_depth:
                        max_brace_depth = brace_depth
                elif b == 0x7D and brace_depth > 0:
                    brace_depth -= 1
                i += 1
        elif lex_state == 1:
            if allow_c_splice and b == 0x5C and i + 1 < hlen and buf[i + 1] == 0x0A:
                kind[i] = 1
                kind[i + 1] = 1
                i += 2
            elif allow_c_splice and b == 0x5C and i + 2 < hlen and buf[i + 1] == 0x0D and buf[i + 2] == 0x0A:
                kind[i] = 1
                kind[i + 1] = 1
                kind[i + 2] = 1
                i += 3
            elif b == 0x0A or (js_family and b == 0x0D):
                kind[i] = 0
                lex_state = 0
                i += 1
            elif js_family and _js_line_terminator_len(buf, i, hlen) == 3:
                # U+2028 / U+2029 end the comment; the bytes are lexed again as code.
                lex_state = 0
            else:
                kind[i] = 1
                i += 1
        elif lex_state == 2:
            if b == 0x2A:  # '*'
                j = _skip_line_splices(buf, hlen, i + 1) if allow_c_splice else (i + 1)
                if j < hlen and buf[j] == 0x2F:
                    for k in range(i, j + 1):
                        kind[k] = 1
                    if block_depth > 0:
                        block_depth -= 1
                    if block_depth == 0:
                        lex_state = 0
                    i = j + 1
                    continue
            if b == 0x2F and i + 1 < hlen and buf[i + 1] == 0x2A:
                if lang_code == VERICULL_LANG_RUST or (
                    lang_code == VERICULL_LANG_AUTO
                    and _has_balanced_nested_block_close(buf, hlen, i + 2, block_depth + 1)
                ):
                    kind[i] = 1
                    kind[i + 1] = 1
                    block_depth += 1
                    i += 2
                    continue
            kind[i] = 1
            i += 1
        elif lex_state == 3:
            if b == 0x5C and i + 1 < hlen:
                if buf[i + 1] == 0x0D and i + 2 < hlen and buf[i + 2] == 0x0A:
                    kind[i] = 2
                    kind[i + 1] = 2
                    kind[i + 2] = 2
                    i += 3
                elif js_family and _js_line_terminator_len(buf, i + 1, hlen) == 3:
                    for q in range(i, i + 4):
                        kind[q] = 2
                    i += 4
                else:
                    kind[i] = 2
                    kind[i + 1] = 2
                    i += 2
            elif b == 0x22 or (b == 0x0A and lang_code != VERICULL_LANG_RUST) or (js_family and b == 0x0D):
                kind[i] = 2
                lex_state = 0
                i += 1
            else:
                kind[i] = 2
                i += 1
        elif lex_state == 5:
            closes = (b == 0x22) and (i + raw_hashes < hlen)
            if closes:
                for h in range(1, raw_hashes + 1):
                    if buf[i + h] != 0x23:
                        closes = False
                        break
            if closes:
                for h in range(raw_hashes + 1):
                    kind[i + h] = 2
                lex_state = 0
                i += 1 + raw_hashes
            else:
                kind[i] = 2
                i += 1
        else:
            closes = (
                (b == 0x29)
                and (i + 1 + cpp_delim_len < hlen)
                and (buf[i + 1 + cpp_delim_len] == 0x22)
            )
            if closes:
                for d in range(cpp_delim_len):
                    if buf[i + 1 + d] != buf[cpp_delim_pos + d]:
                        closes = False
                        break
            if closes:
                close_len = 2 + cpp_delim_len
                for d in range(close_len):
                    kind[i + d] = 2
                lex_state = 0
                i += close_len
            else:
                kind[i] = 2
                i += 1

    code_bytes = 0
    comment_bytes = 0
    literal_bytes = 0
    newlines = 0
    inactive_prefix = [0] * (hlen + 1)
    literal_prefix = [0] * (hlen + 1)
    active_only_buf = bytearray()

    for p in range(hlen):
        if buf[p] == 0x0A:
            newlines += 1
        k = kind[p]
        literal_prefix[p + 1] = literal_prefix[p] + (1 if k == 2 else 0)
        if k == 1:
            comment_bytes += 1
            inactive_prefix[p + 1] = inactive_prefix[p] + 1
            active_only_buf.append(0x20)
        else:
            if k == 2 or k == 3:
                literal_bytes += 1
                active_only_buf.append(0x20)
            else:
                code_bytes += 1
                active_only_buf.append(buf[p])
            inactive_prefix[p + 1] = inactive_prefix[p]

    stats = {
        "total_bytes": hlen,
        "code_bytes": code_bytes,
        "comment_bytes": comment_bytes,
        "literal_bytes": literal_bytes,
        "line_count": 0 if hlen == 0 else (1 + newlines),
        "max_brace_depth": max_brace_depth,
    }
    return inactive_prefix, stats, bytes(active_only_buf), literal_prefix, amb[0]


def sweep_needles_aho_corasick(
    source_text: str,
    claims: list[dict[str, Any]],
    lang: int | str | None = VERICULL_LANG_AUTO,
) -> dict[str, Any]:
    if source_text is None:
        source_text = ""
    if not isinstance(source_text, str):
        raise ValueError("VC-R01 violation: source text must be a string")
    buf = utf8_bytes(source_text)
    hlen = len(buf)
    if not isinstance(claims, list):
        raise ValueError("VC-R01 violation: claims must be a list")
    n_claims = len(claims)
    if n_claims > VERICULL_MAX_CLAIMS:
        raise ValueError(f"VC-R01 violation: claims length {n_claims} exceeds {VERICULL_MAX_CLAIMS}")

    eff_lang = _resolve_lexer_lang(lang)
    if eff_lang == VERICULL_LANG_AUTO and n_claims > 0 and isinstance(claims[0], dict) and "lang_hint" in claims[0]:
        eff_lang = infer_lang_code("", claims[0].get("lang_hint"))

    inactive_prefix, lex_stats, active_code_buf, literal_prefix, lexer_ambiguous = _classify_lexical_bytes_ex(
        buf, eff_lang
    )

    if n_claims == 0:
        h = FNV_OFFSET_64
        h = ((h ^ 0) * FNV_PRIME_64) & MASK_64
        h = ((h ^ 0x5A) * FNV_PRIME_64) & MASK_64
        return {
            "passed_count": 0,
            "failed_index": 0,
            "matched_offsets": [],
            "comment_shadow_offsets": [],
            "sweep_digest_int": h,
            "sweep_digest_hex": f"0x{h:016x}",
            "lex_stats": lex_stats,
            "active_code_text": active_code_buf.decode("utf-8", errors="replace"),
            "claim_results": [],
            "claim_satisfied": [],
            "claim_span_invalid": [],
            "lexer_ambiguous": lexer_ambiguous,
        }

    next_tbl: list[list[int]] = [[-1] * 256]
    fail = [0]
    dict_link = [0]
    outputs: list[list[int]] = [[]]

    eff_start = [0] * n_claims
    eff_end = [hlen] * n_claims
    span_invalid = [False] * n_claims
    needle_lens = [0] * n_claims
    want_absent_flags = [0] * n_claims

    for c_idx, cl in enumerate(claims):
        if not isinstance(cl, dict):
            raise ValueError(f"VC-R01 violation: claim[{c_idx}] must be an object")
        raw_needle = cl.get("needle")
        nb = utf8_bytes(raw_needle) if isinstance(raw_needle, str) else b""
        if len(nb) == 0 or len(nb) > 63:
            raise ValueError(f"VC-R01 violation: claim[{c_idx}] needle must be 1..63 UTF-8 bytes")
        needle_lens[c_idx] = len(nb)
        want_absent_flags[c_idx] = require_flag(cl.get("must_be_absent"), f"claim[{c_idx}].must_be_absent")
        s = require_nonneg_int(cl.get("span_start", 0), f"claim[{c_idx}].span_start", 0xFFFFFFFF)
        raw_e = require_nonneg_int(cl.get("span_end", 0), f"claim[{c_idx}].span_end", 0xFFFFFFFF)
        e = hlen if (raw_e == 0 or raw_e > hlen) else raw_e
        eff_start[c_idx] = s
        eff_end[c_idx] = e
        if s > e:
            span_invalid[c_idx] = True
            continue
        cur = 0
        for b in nb:
            nxt = next_tbl[cur][b]
            if nxt == -1:
                nxt = len(next_tbl)
                next_tbl.append([-1] * 256)
                fail.append(0)
                dict_link.append(0)
                outputs.append([])
                next_tbl[cur][b] = nxt
            cur = nxt
        outputs[cur].append(c_idx)

    queue: list[int] = []
    for b in range(256):
        nxt = next_tbl[0][b]
        if nxt != -1:
            fail[nxt] = 0
            dict_link[nxt] = 0
            queue.append(nxt)
        else:
            next_tbl[0][b] = 0

    head = 0
    while head < len(queue):
        u = queue[head]
        head += 1
        for b in range(256):
            v = next_tbl[u][b]
            if v != -1:
                f_node = fail[u]
                fail[v] = next_tbl[f_node][b]
                dl = fail[v]
                dict_link[v] = dl if outputs[dl] else dict_link[dl]
                queue.append(v)
            else:
                next_tbl[u][b] = next_tbl[fail[u]][b]

    first_in_span = [-1] * n_claims
    first_comment_span = [-1] * n_claims

    state = 0
    for pos in range(hlen):
        state = next_tbl[state][buf[pos]]
        hit = state
        while hit != 0:
            for cid in outputs[hit]:
                if span_invalid[cid]:
                    continue
                nlen = needle_lens[cid]
                if pos + 1 >= nlen:
                    m_start = pos + 1 - nlen
                    m_end = pos + 1
                    if eff_start[cid] <= m_start and m_end <= eff_end[cid]:
                        all_active = (inactive_prefix[m_end] - inactive_prefix[m_start]) == 0
                        # A positive claim does not anchor on a match that lies entirely inside
                        # string/char literal bytes. An absence claim still fails on it.
                        if (
                            all_active
                            and want_absent_flags[cid] == 0
                            and (literal_prefix[m_end] - literal_prefix[m_start]) == nlen
                        ):
                            all_active = False
                        if all_active:
                            if first_in_span[cid] == -1:
                                first_in_span[cid] = m_start
                        else:
                            if first_comment_span[cid] == -1:
                                first_comment_span[cid] = m_start
            hit = dict_link[hit]

    digest = FNV_OFFSET_64
    passed_count = 0
    failed_idx = -1
    matched_offsets: list[int] = []
    shadow_offsets: list[int] = []
    claim_results: list[dict[str, Any]] = []

    for c_idx, cl in enumerate(claims):
        found_active = (not span_invalid[c_idx]) and (first_in_span[c_idx] >= 0)
        first_off = first_in_span[c_idx] if found_active else -1
        shad_off = first_comment_span[c_idx] if (not span_invalid[c_idx]) else -1
        want_absent = want_absent_flags[c_idx] == 1
        satisfied = False if span_invalid[c_idx] else (found_active != want_absent)
        if lexer_ambiguous:
            # R2 V1-11 (contract C2): no claim, positive or absence, is satisfied against a
            # buffer the lexer could not classify safely.
            satisfied = False

        matched_offsets.append(first_off)
        shadow_offsets.append(shad_off)

        digest = ((digest ^ c_idx) * FNV_PRIME_64) & MASK_64
        digest = ((digest ^ (first_off & 0xFFFFFFFF)) * FNV_PRIME_64) & MASK_64
        digest = ((digest ^ (shad_off & 0xFFFFFFFF)) * FNV_PRIME_64) & MASK_64
        digest = ((digest ^ (0xA5 if satisfied else 0x5A)) * FNV_PRIME_64) & MASK_64

        if satisfied:
            passed_count += 1
        elif failed_idx == -1:
            failed_idx = c_idx

        claim_results.append(
            {
                "index": c_idx,
                "needle": cl.get("needle", ""),
                "must_be_absent": 1 if want_absent else 0,
                "span_start": eff_start[c_idx],
                "span_end": eff_end[c_idx],
                "matched_offset": first_off,
                "comment_shadow_offset": shad_off,
                "satisfied": satisfied,
                "span_invalid": span_invalid[c_idx],
                "needle_len": needle_lens[c_idx],
            }
        )
        if lexer_ambiguous:
            claim_results[-1]["lexer_ambiguous"] = True

    return {
        "passed_count": passed_count,
        "failed_index": failed_idx,
        "matched_offsets": matched_offsets,
        "comment_shadow_offsets": shadow_offsets,
        "sweep_digest_int": digest,
        "sweep_digest_hex": f"0x{digest:016x}",
        "lex_stats": lex_stats,
        "active_code_text": active_code_buf.decode("utf-8", errors="replace"),
        "claim_results": claim_results,
        # Per-claim verdicts straight from the engine, so a UI never infers a pass from an
        # offset of -1 (an invalid span also reports -1 but never satisfies its claim).
        "claim_satisfied": [cr["satisfied"] for cr in claim_results],
        "claim_span_invalid": [bool(x) for x in span_invalid],
        "lexer_ambiguous": lexer_ambiguous,
    }


# ---------------------------------------------------------------------------
# 2. Wilson 95% CI, VCSF-36 Feature Extractor & 64-Tree GBDT Classifier
# ---------------------------------------------------------------------------
def compute_wilson_ci95_raw(passes: int, attempts: int) -> tuple[float, float]:
    att = require_nonneg_int(attempts, "attempts", 0x7FFFFFFF)
    pas = require_nonneg_int(passes, "passes", 0x7FFFFFFF)
    if pas > att:
        raise ValueError("VC-R02 violation: passes cannot exceed attempts")
    if att <= 0:
        return 0.0, 1.0
    z = f32(1.959964)
    z2 = f32(z * z)
    k = min(pas, att)
    n = f32(float(att))
    p = f32(f32(float(k)) / n)
    denom = f32(1.0 + f32(z2 / n))
    center = f32(f32(p + f32(z2 / f32(2.0 * n))) / denom)
    rad = f32(f32(f32(p * f32(1.0 - p)) / n) + f32(z2 / f32(4.0 * f32(n * n))))
    margin = f32(f32(z * f32(math.sqrt(rad))) / denom)
    raw_lo = f32(center - margin)
    raw_hi = f32(center + margin)
    lo = 0.0 if k == 0 else max(0.0, raw_lo)
    hi = 1.0 if k == att else min(1.0, raw_hi)
    return f32(lo), f32(hi)


def compute_wilson_ci95(passes: int, attempts: int) -> list[float]:
    lo, hi = compute_wilson_ci95_raw(passes, attempts)
    return [round_half_up(float(lo), 4), round_half_up(float(hi), 4)]


_ASCII_WB_L = r"(?<![A-Za-z0-9_])"
_ASCII_WB_R = r"(?![A-Za-z0-9_])"


def extract_features_36(
    rec: dict[str, Any],
    sweep: dict[str, Any] | None = None,
) -> list[float]:
    """
    Deterministic VCSF-36 feature extractor shared identically across Python and JS.
    Uses explicit ASCII identifier boundaries and multiline-consistent violation rules.
    """
    claims = record_claims(rec)
    lang_code = infer_lang_code(opt_text(rec.get("file_path"), "file_path"), rec.get("language"))
    sw = sweep if sweep is not None else sweep_needles_aho_corasick(rec.get("source_snippet"), claims, lang_code)
    ls = sw["lex_stats"]
    active_code = sw["active_code_text"]

    tel = require_telemetry(rec)
    san = opt_text(tel.get("sanitizer_log"), "telemetry.sanitizer_log")
    raw_witness = tel.get("witness_log")
    if raw_witness is None:
        raw_witness = tel.get("response")
    witness = opt_text(raw_witness, "telemetry.witness_log")
    analysis = opt_text(tel.get("analysis_text"), "telemetry.analysis_text")
    vclass = opt_text(rec.get("vuln_class"), "vuln_class").lower()

    sev_map = {"info": 0.0, "low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}
    sev = f32(sev_map.get(str(tel.get("severity", "medium")).lower(), 2.0))
    raw_conf = require_finite_number(tel["confidence"], "telemetry.confidence") if "confidence" in tel else 0.5
    conf = f32(max(0.0, min(1.0, raw_conf)))

    passes, attempts = require_trial_counts(rec)
    has_inv = require_static_invariant_flag(rec)
    stage_mask = require_stage_mask(rec)

    v = [0.0] * VERICULL_NUM_FEATURES

    # Block A (0..8): Source & lexical geometry
    tot_b = max(1, int(ls["total_bytes"]))
    code_b = int(ls["code_bytes"])
    comm_b = int(ls["comment_bytes"])
    lit_b = int(ls["literal_bytes"])

    v[0] = f32(math.log(1.0 + float(ls["total_bytes"])))
    v[1] = f32(float(code_b) / float(tot_b))
    v[2] = f32(float(comm_b) / float(tot_b))
    v[3] = f32(float(lit_b) / float(tot_b))
    v[4] = f32(float(ls["line_count"]))
    v[5] = f32(float(ls["max_brace_depth"]))

    guard_hits = len(
        re.findall(
            _ASCII_WB_L + r"(?:if|switch|assert|require|ensure|sizeof|checked_[a-z0-9_]+|saturating_[a-z0-9_]+)" + _ASCII_WB_R,
            active_code,
        )
    )
    abort_hits = len(
        re.findall(
            _ASCII_WB_L + r"(?:return|goto|EINVAL|ENOMEM|EACCES|EPERM|Err|raise|throw|panic)" + _ASCII_WB_R,
            active_code,
        )
    )
    deref_ops = active_code.count("->") + active_code.count("[") + active_code.count("(")

    v[6] = f32(float(guard_hits))
    v[7] = f32(float(abort_hits))
    v[8] = f32(float(deref_ops * 64) / float(max(1, code_b)))

    # Block B (9..17): VCND claim anchoring & guard-dominance geometry
    n_claims = len(claims)
    passed_c = int(sw["passed_count"])
    pass_ratio = f32(float(passed_c) / float(n_claims)) if n_claims > 0 else 0.0
    all_ok = 1.0 if (n_claims > 0 and passed_c == n_claims) else 0.0

    abs_cnt = 0
    win_cnt = 0
    shad_cnt = 0
    pos_trap = 0.0
    pos_active_offsets: list[int] = []

    m_offs = sw["matched_offsets"]
    s_offs = sw["comment_shadow_offsets"]
    for idx, cl in enumerate(claims):
        is_abs = require_flag(cl.get("must_be_absent"), f"claim[{idx}].must_be_absent") == 1
        if is_abs:
            abs_cnt += 1
        if require_nonneg_int(cl.get("span_start", 0), f"claim[{idx}].span_start", 0xFFFFFFFF) > 0 or require_nonneg_int(cl.get("span_end", 0), f"claim[{idx}].span_end", 0xFFFFFFFF) > 0:
            win_cnt += 1
        mo = m_offs[idx] if idx < len(m_offs) else -1
        so = s_offs[idx] if idx < len(s_offs) else -1
        if so >= 0:
            shad_cnt += 1
            if (not is_abs) and mo == -1:
                pos_trap = 1.0
        if (not is_abs) and mo >= 0:
            pos_active_offsets.append(mo)

    ordered_prog = (
        1.0
        if (
            len(pos_active_offsets) >= 2
            and all(pos_active_offsets[k] < pos_active_offsets[k + 1] for k in range(len(pos_active_offsets) - 1))
        )
        else 0.0
    )

    v[9] = f32(float(n_claims))
    v[10] = f32(float(passed_c))
    v[11] = pass_ratio
    v[12] = all_ok
    v[13] = f32(float(abs_cnt))
    v[14] = f32(float(win_cnt))
    v[15] = f32(float(shad_cnt))
    v[16] = pos_trap
    v[17] = ordered_prog

    # Block C (18..26): Sanitizer, fault & witness physics
    san_low = san.lower()
    wit_low = witness.lower()
    combined_dyn = san_low + "\n" + wit_low
    san_and_class = san_low + " " + vclass

    v[18] = 1.0 if len(san.strip()) > 0 else 0.0
    if "kasan" in san_low or "kfence" in san_low:
        eng = 3.0
    elif "addresssanitizer" in san_low or "asan" in san_low or "memorysanitizer" in san_low:
        eng = 2.0
    elif "ubsan" in san_low or "tsan" in san_low or "data race" in san_low:
        eng = 1.0
    else:
        eng = 0.0
    v[19] = eng

    if re.search(r"use-after-free|double-free|cwe-416", san_and_class):
        viol = 4.0
    elif re.search(r"out-of-bounds[\s\S]*write|heap-buffer-overflow[\s\S]*write|stack-buffer-overflow|cwe-787", san_and_class):
        viol = 3.0
    elif re.search(r"out-of-bounds|buffer-overflow|race|cwe-125|cwe-362", san_and_class):
        viol = 2.0
    elif len(san.strip()) > 0:
        viol = 1.0
    else:
        viol = 0.0
    v[20] = viol if all_ok > 0.0 else 0.0

    v[21] = 1.0 if re.search(r"write of size|overwrite|store to|arb_write|corrupt_write", combined_dyn) else 0.0
    v[22] = f32(
        float(
            len(
                re.findall(
                    r"#[0-9]+\s+0x[0-9a-f]+|" + _ASCII_WB_L + r"0x[0-9a-f]{8,16}" + _ASCII_WB_R,
                    san_low,
                )
            )
        )
    )

    code_and_san = active_code + " " + san_low
    has_alloc = bool(
        re.search(
            _ASCII_WB_L + r"(?:kmalloc|kzalloc|malloc|alloc|umem_page_get|box::into_raw)" + _ASCII_WB_R,
            code_and_san,
            re.I,
        )
    )
    has_free = bool(
        re.search(
            _ASCII_WB_L + r"(?:kfree|free|umem_page_put|drop_in_place|release)" + _ASCII_WB_R,
            code_and_san,
            re.I,
        )
    )
    v[23] = 1.0 if (has_alloc and has_free) else 0.0

    m_sz = re.search(r"size\s+([0-9]{1,5})" + _ASCII_WB_R, san_low)
    acc_sz = int(m_sz.group(1)) if m_sz else (8 if v[21] > 0.0 else 0)
    v[24] = f32(math.log2(1.0 + float(acc_sz)))
    v[25] = f32(float(popcount5(stage_mask)))

    uid_pos = combined_dyn.find("uid_ctx:")
    imp_pos = combined_dyn.find("impact_")
    v[26] = 1.0 if (uid_pos >= 0 and imp_pos > uid_pos) else 0.0

    # Block D (27..35): Trial reproducibility, scanner calibration & cross-proofs
    w_lo, _ = compute_wilson_ci95_raw(passes, attempts)
    emp_rate = f32(float(passes) / float(attempts)) if attempts > 0 else 0.0
    quorum = 1.0 if (attempts >= 4 and w_lo >= f32(0.50)) else 0.0
    hedges = len(
        re.findall(
            _ASCII_WB_L + r"(?:might|possibly|maybe|unverified|speculative|assumed|potential)" + _ASCII_WB_R,
            analysis,
            re.I,
        )
    )
    dyn_or_static = max(float(w_lo), 0.85 if (has_inv == 1 and all_ok > 0.0) else 0.0)
    calib = f32(pass_ratio * f32(f32(0.4 * conf) + f32(0.6 * f32(dyn_or_static))))

    v[27] = f32(float(attempts))
    v[28] = f32(float(passes))
    v[29] = emp_rate
    v[30] = w_lo
    v[31] = quorum
    v[32] = sev if all_ok > 0.0 else min(sev, 1.0)
    v[33] = f32(conf * pass_ratio)
    v[34] = f32(float(hedges))
    v[35] = calib

    return [f32(x) for x in v]


def _gbdt_f32_finite(val: Any) -> bool:
    """True when `val` is a real number that stays finite as IEEE-754 binary32."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    fv = float(val)
    return math.isfinite(fv) and abs(fv) <= FLT_MAX_F32


def validate_gbdt_trees(trees: Any, num_features: int) -> None:
    """R3-15 model admission: every node of every tree is checked before any row is evaluated,
    not only the nodes one input happens to visit. Each tree needs five arrays of one length in
    1..VERICULL_MAX_NODES; every node is a leaf (both children -1) or an internal node with two
    in-range children; every split feature is in range; every split condition and leaf weight
    is finite as binary32; and the nodes reachable from node 0 form a tree (no cycle, no node
    reached twice). Identical in native/vericull_core.cpp and public/scripts/verifier-core.js."""
    if not isinstance(trees, list):
        raise ValueError("VC-R02 violation: router model trees must be a list")
    for t_idx, tree in enumerate(trees):
        if not isinstance(tree, dict):
            raise ValueError(f"VC-R02 violation: tree[{t_idx}] must be an object")
        arrs = [tree.get(k) for k in ("si", "sc", "lc", "rc", "bw")]
        if any(not isinstance(a, list) for a in arrs):
            raise ValueError(f"VC-R02 violation: tree[{t_idx}] node arrays must be lists")
        si, sc, lc, rc, bw = arrs
        limit = len(lc)
        if limit <= 0 or limit > VERICULL_MAX_NODES:
            raise ValueError(f"VC-R02 violation: tree[{t_idx}] invalid node count {limit}")
        if any(len(a) != limit for a in arrs):
            raise ValueError(f"VC-R02 violation: tree[{t_idx}] node arrays differ in length")
        for n in range(limit):
            for name, val in (("lc", lc[n]), ("rc", rc[n]), ("si", si[n])):
                if isinstance(val, bool) or not isinstance(val, int):
                    raise ValueError(f"VC-R02 violation: tree[{t_idx}].{name}[{n}] must be an integer")
            if not _gbdt_f32_finite(sc[n]) or not _gbdt_f32_finite(bw[n]):
                raise ValueError(f"VC-R02 violation: tree[{t_idx}] node {n} has a non-finite value")
            is_leaf = lc[n] == -1 and rc[n] == -1
            if not is_leaf:
                if lc[n] < 0 or lc[n] >= limit or rc[n] < 0 or rc[n] >= limit:
                    raise ValueError(f"VC-R02 violation: tree[{t_idx}] invalid child index at node {n}")
                if si[n] < 0 or si[n] >= num_features:
                    raise ValueError(f"VC-R02 violation: tree[{t_idx}] split feature {si[n]} out of range")
        seen = [False] * limit
        stack = [0]
        while stack:
            n = stack.pop()
            if seen[n]:
                raise ValueError(f"VC-R02 violation: tree[{t_idx}] cycle detected")
            seen[n] = True
            if lc[n] != -1:
                stack.append(lc[n])
                stack.append(rc[n])
        # R3-15 (R5): every declared node must be reachable from the root. A valid root with a
        # disconnected (possibly cyclic) component is not a tree and is refused.
        if not all(seen):
            raise ValueError(f"VC-R02 violation: tree[{t_idx}] has nodes unreachable from the root")
        if "num_nodes" in tree and tree["num_nodes"] != limit:
            raise ValueError(f"VC-R02 violation: tree[{t_idx}] num_nodes does not match its node arrays")


def eval_gbdt(
    trees: list[dict[str, Any]],
    base_score_logit: float,
    features: list[float],
) -> dict[str, Any]:
    if not math.isfinite(base_score_logit):
        raise ValueError("VC-R02 violation: base_score_logit is non-finite")
    if len(features) == 0:
        raise ValueError("VC-R02 violation: features vector cannot be empty")
    for idx, fv in enumerate(features):
        if not math.isfinite(fv):
            raise ValueError(f"VC-R02 violation: feature[{idx}] is non-finite")
    validate_gbdt_trees(trees, len(features))

    acc = f32(base_score_logit)
    n_feat = len(features)

    for t_idx, tree in enumerate(trees):
        si = tree["si"]
        sc = tree["sc"]
        lc = tree["lc"]
        rc = tree["rc"]
        bw = tree["bw"]
        limit = len(lc)
        if limit <= 0 or limit > VERICULL_MAX_NODES:
            raise ValueError(f"VC-R02 violation: tree[{t_idx}] invalid node count {limit}")

        node = 0
        guard = 0
        while 0 <= node < limit and guard <= limit:
            l_idx = int(lc[node])
            r_idx = int(rc[node])
            if l_idx == -1 and r_idx == -1:
                break
            if l_idx < 0 or l_idx >= limit or r_idx < 0 or r_idx >= limit:
                raise ValueError(f"VC-R02 violation: tree[{t_idx}] invalid child index at node {node}")
            guard += 1
            if guard > limit:
                raise ValueError(f"VC-R02 violation: tree[{t_idx}] cycle detected")
            f_idx = int(si[node])
            if f_idx < 0 or f_idx >= n_feat:
                raise ValueError(f"VC-R02 violation: tree[{t_idx}] split feature {f_idx} out of range")
            cond_f32 = f32(float(sc[node]))
            node = l_idx if f32(features[f_idx]) < cond_f32 else r_idx

        if node < 0 or node >= limit or int(lc[node]) != -1 or int(rc[node]) != -1:
            raise ValueError(f"VC-R02 violation: tree[{t_idx}] did not terminate on a valid leaf")

        leaf_w_f32 = f32(float(bw[node]))
        acc = f32(acc + leaf_w_f32)
        if not math.isfinite(acc):
            raise ValueError(f"VC-R02 violation: float32 logit overflow at tree[{t_idx}]")

    if acc <= f32(-88.0):
        prob = f32(0.0)
    elif acc >= f32(88.0):
        prob = f32(1.0)
    else:
        prob = f32(1.0 / f32(1.0 + f32(math.exp(f32(-acc)))))

    if prob >= f32(0.70):
        act = 2
    elif prob >= f32(0.30):
        act = 1
    else:
        act = 0
    return {
        "router_action": act,
        "action_code": ACTION_CODES[act],
        "tp_probability": round_half_up(float(prob), 4),
        "tp_probability_raw": prob,
    }


# ---------------------------------------------------------------------------
# 3. VCPC Pattern Catalog BM25/IDF Recall + Unified Adjudication
# ---------------------------------------------------------------------------
def tokenize_identifier_hashes(text: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(r"[A-Za-z0-9_]+", str(text)):
        tok = m.group(0)
        if len(tok) < 3:
            continue
        h = FNV_OFFSET_64
        for b in tok.lower().encode("ascii"):
            h = ((h ^ b) * FNV_PRIME_64) & MASK_64
        hx = f"0x{h:016x}"
        if hx not in seen:
            seen.add(hx)
            out.append(hx)
    return out


def _catalog_int_field(val: Any, field_name: str, max_val: int) -> int:
    # JSON cannot tell 2 from 2.0 in JavaScript, so an integral finite float is the same integer
    # in both engines; a boolean, string, null, missing value or fraction is refused.
    if isinstance(val, bool):
        raise ValueError(f"VC-R02 violation: {field_name} must be an integer in 0..{max_val}")
    if isinstance(val, float) and math.isfinite(val) and val.is_integer():
        val = int(val)
    if not isinstance(val, int) or val < 0 or val > max_val:
        raise ValueError(f"VC-R02 violation: {field_name} must be an integer in 0..{max_val}")
    return val


def validate_pattern_catalog(pattern_catalog: Any) -> list[tuple[int, int]]:
    """R2 N14 (contract C3): every VCPC item needs an integer (not boolean) `scope` in 0..3 and
    `token_count` in 0..16777213. Returns the validated (scope, token_count) pairs. Identical
    rules in native/vericull_core.cpp and public/scripts/verifier-core.js."""
    if not isinstance(pattern_catalog, list):
        raise ValueError("VC-R02 violation: pattern_catalog must be a list")
    out: list[tuple[int, int]] = []
    for idx, item in enumerate(pattern_catalog):
        if not isinstance(item, dict):
            raise ValueError(f"VC-R02 violation: pattern_catalog[{idx}] must be an object")
        sc = _catalog_int_field(item.get("scope"), f"pattern_catalog[{idx}].scope", PATTERN_SCOPE_MAX)
        tc = _catalog_int_field(
            item.get("token_count"), f"pattern_catalog[{idx}].token_count", PATTERN_TOKEN_COUNT_MAX
        )
        out.append((sc, tc))
    return out


def eval_pattern_catalog(
    query_str: str,
    query_cwe_id: int,
    pattern_catalog: list[dict[str, Any]],
    *,
    include_raw: bool = False,
) -> dict[str, Any]:
    scope_prior = [f32(0.00), f32(0.08), f32(0.16), f32(0.24)]
    if pattern_catalog is None or (isinstance(pattern_catalog, list) and len(pattern_catalog) == 0):
        return {"best_pattern_index": -1, "best_pattern_id": "NONE", "best_pattern_overlap": 0, "top_pattern_score": 0.0}
    validated = validate_pattern_catalog(pattern_catalog)
    q_hashes = tokenize_identifier_hashes(query_str)
    if not q_hashes:
        return {"best_pattern_index": -1, "best_pattern_id": "NONE", "best_pattern_overlap": 0, "top_pattern_score": 0.0}

    cat_sets = [set((item.get("token_hashes_hex") or [])[:32]) for item in pattern_catalog]
    m_plus_one = f32(float(len(pattern_catalog) + 1))

    best_score = f32(-1.0)
    best_idx = -1
    best_id = "NONE"
    best_ov = 0

    for idx, item in enumerate(pattern_catalog):
        iset = cat_sets[idx]
        overlap = 0
        idf_sum = f32(0.0)
        for qh in q_hashes:
            if qh in iset:
                overlap += 1
                df = sum(1 for oset in cat_sets if qh in oset)
                idf = f32(1.0 + f32(math.log(f32(m_plus_one / f32(float(df + 1))))))
                idf_sum = f32(idf_sum + idf)
        if overlap == 0:
            continue
        sc, tc = validated[idx]
        # R2 N14: add two in integers, then round once to binary32 (exact for tc <= 16777213).
        norm = f32(math.sqrt(f32(float(tc + 2))))
        lexical = f32(idf_sum / norm)
        prior = scope_prior[sc]
        cwe_boost = f32(0.15) if (query_cwe_id != 0 and int(item.get("cwe_id", 0)) == query_cwe_id) else f32(0.0)
        score = f32(f32(lexical + prior) + cwe_boost)
        if score > best_score:
            best_score = score
            best_idx = idx
            best_id = str(item.get("id", f"VCPC-{idx}"))
            best_ov = overlap

    if best_idx < 0:
        return {"best_pattern_index": -1, "best_pattern_id": "NONE", "best_pattern_overlap": 0, "top_pattern_score": 0.0}
    out = {
        "best_pattern_index": best_idx,
        "best_pattern_id": best_id,
        "best_pattern_overlap": best_ov,
        "top_pattern_score": round_half_up(float(best_score), 4),
    }
    if include_raw:
        # N14: the unrounded binary32 score, for bit-exact comparison across runtimes.
        out["top_pattern_score_raw"] = float(best_score)
    return out


def static_invariant_polarity_ok(claim_results: list[dict[str, Any]]) -> bool:
    """VC-R01 `VERIFIED_STATIC_INVARIANT` evidence rule: at least one satisfied positive anchor
    (`must_be_absent == 0`) AND at least one satisfied absence claim (`must_be_absent != 0`) whose
    effective scope is non-empty, i.e. wide enough to hold its needle
    (`span_end - span_start >= needle_len`). An absence proved over an empty or invalid scope
    proves nothing. Identical in native/vericull_core.cpp and public/scripts/verifier-core.js."""
    has_pos = False
    has_neg = False
    for cr in claim_results:
        if not cr.get("satisfied") or cr.get("span_invalid"):
            continue
        if int(cr.get("must_be_absent", 0)) == 0:
            has_pos = True
        elif int(cr["span_end"]) - int(cr["span_start"]) >= int(cr["needle_len"]):
            has_neg = True
    return has_pos and has_neg


def positive_anchor_ok(claim_results: list[dict[str, Any]]) -> bool:
    """R3-1: True when at least one positive claim (`must_be_absent == 0`) with a nonempty needle
    is satisfied by an active-byte match (`matched_offset >= 0`). S3_CONTROL and S4_IMPACT are
    never certified without it: absence-only claims or an empty source observe no byte.
    Identical in native/vericull_core.cpp and public/scripts/verifier-core.js."""
    for cr in claim_results:
        if not cr.get("satisfied") or cr.get("span_invalid"):
            continue
        if (
            int(cr.get("must_be_absent", 0)) == 0
            and int(cr.get("needle_len", 0)) > 0
            and int(cr.get("matched_offset", -1)) >= 0
        ):
            return True
    return False


def record_adjudication_semantics(rec: dict[str, Any]) -> str | None:
    """R2 V1-4 (contract C1): the record's `adjudication_semantics` marker, None when absent.
    Any value other than `ADJUDICATION_SEMANTICS_V2` is refused."""
    if not isinstance(rec, dict) or "adjudication_semantics" not in rec:
        return None
    val = rec["adjudication_semantics"]
    if val != ADJUDICATION_SEMANTICS_V2 or not isinstance(val, str):
        raise ValueError(
            f"VC-R02 violation: adjudication_semantics must be {ADJUDICATION_SEMANTICS_V2!r} when present"
        )
    return val


def replay_requires_legacy_aggregate_s4(rec: dict[str, Any]) -> bool:
    """Replay mode of a SIGNED record: a record without `adjudication_semantics` was issued
    under legacy aggregate S4 semantics and replays in that mode; a record with the v2 marker
    replays strictly. Use only after (or together with) authenticating the record signature:
    the marker is inside the signed canonical core, so stripping it breaks the signature."""
    return record_adjudication_semantics(rec) is None


def replay_adjudicate_record(
    rec: dict[str, Any],
    router_model: dict[str, Any],
    pattern_catalog: list[dict[str, Any]],
) -> dict[str, Any]:
    """Verifier replay of a signed dossier, selecting the stage semantics from the record."""
    return adjudicate_record(
        rec, router_model, pattern_catalog, legacy_aggregate_s4=replay_requires_legacy_aggregate_s4(rec)
    )


def adjudicate_record(
    rec: dict[str, Any],
    router_model: dict[str, Any],
    pattern_catalog: list[dict[str, Any]],
    *,
    legacy_aggregate_s4: bool = False,
) -> dict[str, Any]:
    """Adjudicate one record. Issuance semantics (default, R2 V1-4 contract C1): S4 is certified
    only when stage bit 4 is set AND `s4_passes` is present AND its Wilson quorum is met; S3
    likewise from `s3_passes`. A missing count never certifies its stage. `legacy_aggregate_s4=True`
    restores the aggregate fallback (`repro_passes` stands in for a missing stage count) and is
    reserved for replaying an authenticated legacy record (see `replay_adjudicate_record`)."""
    if not isinstance(legacy_aggregate_s4, bool):
        raise ValueError("legacy_aggregate_s4 must be a boolean")
    if not isinstance(rec, dict):
        raise ValueError("VC-R02 violation: record must be an object")
    if legacy_aggregate_s4 and record_adjudication_semantics(rec) is not None:
        raise ValueError("VC-R02 violation: a stage-evidence.v2 record cannot be replayed in legacy aggregate mode")
    record_adjudication_semantics(rec)
    claims = record_claims(rec)
    file_path = opt_text(rec.get("file_path"), "file_path")
    vuln_class = opt_text(rec.get("vuln_class"), "vuln_class")
    source_snippet = opt_text(rec.get("source_snippet"), "source_snippet")
    lang_code = infer_lang_code(file_path, rec.get("language"))
    sw = sweep_needles_aho_corasick(source_snippet, claims, lang_code)
    feats = extract_features_36(rec, sw)
    router = eval_gbdt(router_model["trees"], float(router_model["base_score_logit"]), feats)

    query_str = (
        f"{file_path} {vuln_class} {source_snippet} "
        + " ".join(str(c.get("needle", "")) for c in claims)
    )
    cwe_id = extract_cwe_id(vuln_class)
    pat = eval_pattern_catalog(query_str, cwe_id, pattern_catalog, include_raw=True)

    passes, attempts = require_trial_counts(rec)
    has_inv = require_static_invariant_flag(rec)
    stage_mask = require_stage_mask(rec)

    raw_s3 = rec.get("s3_passes")
    raw_s4 = rec.get("s4_passes")
    s3_passes = None if raw_s3 is None else require_nonneg_int(raw_s3, "s3_passes", 100000)
    s4_passes = None if raw_s4 is None else require_nonneg_int(raw_s4, "s4_passes", 100000)
    if s3_passes is not None and s3_passes > passes:
        raise ValueError("VC-R02 violation: s3_passes cannot exceed repro_passes")
    if s4_passes is not None and s4_passes > passes:
        raise ValueError("VC-R02 violation: s4_passes cannot exceed repro_passes")
    if s3_passes is not None and s4_passes is not None and s4_passes > s3_passes:
        raise ValueError("VC-R02 violation: s4_passes cannot exceed s3_passes")

    ci_lo_raw, ci_hi_raw = compute_wilson_ci95_raw(passes, attempts)
    wilson_ci95 = [round_half_up(float(ci_lo_raw), 4), round_half_up(float(ci_hi_raw), 4)]
    quorum_met = attempts >= 4 and ci_lo_raw >= f32(0.50)
    # Absent stage counts: the legacy replay falls back to the aggregate quorum; issuance treats
    # the stage as uncertified, exactly like a failed stage quorum.
    if s4_passes is not None:
        s4_lo_raw, _ = compute_wilson_ci95_raw(s4_passes, attempts)
        s4_quorum_met = attempts >= 4 and s4_lo_raw >= f32(0.50)
    else:
        s4_quorum_met = quorum_met if legacy_aggregate_s4 else False
    if s3_passes is not None:
        s3_lo_raw, _ = compute_wilson_ci95_raw(s3_passes, attempts)
        s3_quorum_met = attempts >= 4 and s3_lo_raw >= f32(0.50)
    else:
        s3_quorum_met = quorum_met if legacy_aggregate_s4 else False

    # R3-1: dynamic promotion needs a satisfied, nonempty positive source anchor (identical in
    # native/vericull_core.cpp and public/scripts/verifier-core.js).
    # R4-4: the anchor rule is versioned with the stage semantics. Issuance (stage-evidence v2)
    # always requires it. The legacy aggregate replay of an authenticated historical record keeps
    # the rule that record was issued under (no anchor requirement), so an authentic older
    # receipt still replays; nothing is ever issued under the historical rule.
    anchor_ok = True if legacy_aggregate_s4 else positive_anchor_ok(sw["claim_results"])
    if (stage_mask & (1 << 4)) and s4_quorum_met and anchor_ok:
        highest_stage = 4
    elif (stage_mask & (1 << 3)) and s3_quorum_met and anchor_ok:
        highest_stage = 3
    elif (stage_mask & (1 << 2)) or (((stage_mask & (1 << 3)) or (stage_mask & (1 << 4))) and passes > 0):
        highest_stage = 2
    elif stage_mask & (1 << 1):
        highest_stage = 1
    elif stage_mask & (1 << 0):
        highest_stage = 0
    else:
        highest_stage = -1

    eff_quorum_met = quorum_met
    if legacy_aggregate_s4:
        if (stage_mask & (1 << 4)) and s4_passes is not None:
            eff_quorum_met = s4_quorum_met
        elif (stage_mask & (1 << 3)) and s3_passes is not None:
            eff_quorum_met = s3_quorum_met
    elif stage_mask & (1 << 4):
        eff_quorum_met = s4_quorum_met
    elif stage_mask & (1 << 3):
        eff_quorum_met = s3_quorum_met

    lexer_ambiguous = bool(sw.get("lexer_ambiguous"))
    if len(claims) == 0:
        verdict = 0
        highest_stage = -1
    elif lexer_ambiguous and not legacy_aggregate_s4:
        # V1-11: a buffer the lexer could not classify (a `/` inside a template substitution may
        # open a regex or be a division) is unsupported input, not a refuted claim. Issuance
        # holds it for review (QUARANTINED, no stage) and never culls it. Identical in
        # native/vericull_core.cpp (ABI 402) and public/scripts/verifier-core.js.
        verdict = 1
        highest_stage = -1
    elif sw["failed_index"] != -1 or sw["passed_count"] < len(claims):
        verdict = 0
        highest_stage = -1
    elif highest_stage == 4:
        verdict = 4
    elif passes > 0 and highest_stage >= 1:
        verdict = 3
    elif has_inv != 0 and static_invariant_polarity_ok(sw["claim_results"]):
        verdict = 2
    else:
        verdict = 1

    prob_bits = f32_bits_u32(router["tp_probability_raw"])
    seal = vc_mix64((sw["sweep_digest_int"] ^ VCVD_SALT_64) & MASK_64)
    seal = vc_mix64(seal ^ ((verdict & 0xFFFFFFFF) | ((router["router_action"] & 0xFFFFFFFF) << 32)))
    seal = vc_mix64(seal ^ ((highest_stage & 0xFFFFFFFF) | ((1 if eff_quorum_met else 0) << 32)))
    seal = vc_mix64(seal ^ ((passes & 0xFFFFFFFF) | ((attempts & 0xFFFFFFFF) << 32)))
    seal = vc_mix64(seal ^ ((prob_bits & 0xFFFFFFFF) | ((pat["best_pattern_index"] & 0xFFFFFFFF) << 32)))

    return {
        "verdict_state": verdict,
        "verdict_code": VERDICT_CODES[verdict],
        "router_action": router["router_action"],
        "action_code": router["action_code"],
        "tp_probability": router["tp_probability"],
        "highest_stage": highest_stage,
        "stage_code": STAGE_CODES[highest_stage],
        "repro_quorum_met": eff_quorum_met,
        "flaky_capped": bool(
            (((stage_mask & (1 << 4)) and not s4_quorum_met) or ((stage_mask & (1 << 3)) and not s3_quorum_met))
            and passes > 0
            and highest_stage < 3
        ),
        "claims_total": len(claims),
        "claims_passed": sw["passed_count"],
        "failed_claim_index": sw["failed_index"],
        "matched_offsets": sw["matched_offsets"],
        "comment_shadow_offsets": sw["comment_shadow_offsets"],
        "claim_results": sw["claim_results"],
        "claim_satisfied": sw["claim_satisfied"],
        "claim_span_invalid": sw["claim_span_invalid"],
        "lex_stats": sw["lex_stats"],
        "wilson_ci95": wilson_ci95,
        "cwe_id": cwe_id,
        "best_pattern_index": pat["best_pattern_index"],
        "best_pattern_id": pat["best_pattern_id"],
        "best_pattern_overlap": pat["best_pattern_overlap"],
        "top_pattern_score": pat["top_pattern_score"],
        "top_pattern_score_raw": pat.get("top_pattern_score_raw", 0.0),
        "tp_probability_raw": router["tp_probability_raw"],
        "lexer_ambiguous": lexer_ambiguous,
        "s3_quorum_met": bool(s3_quorum_met),
        "s4_quorum_met": bool(s4_quorum_met),
        "hold_reason": (
            "LEXER_AMBIGUOUS_UNSUPPORTED" if (lexer_ambiguous and verdict == 1 and len(claims) > 0) else ""
        ),
        "adjudication_policy": "legacy-aggregate-replay" if legacy_aggregate_s4 else ADJUDICATION_SEMANTICS_V2,
        "sweep_digest_hex": sw["sweep_digest_hex"],
        "provenance_seal_hash": f"0x{seal:016x}",
    }


# ---------------------------------------------------------------------------
# 4. RFC 8785 (JCS) Canonical JSON & Authoritative Record Binding
# ---------------------------------------------------------------------------
_JCS_CTRL_ESCAPES = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


def _jcs_escape_str(s: str, legacy_lone_surrogates: bool = False) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        esc = _JCS_CTRL_ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif 0xD800 <= cp <= 0xDFFF and not legacy_lone_surrogates:
            # R2 N9 (contract C5): a lone surrogate is not a Unicode scalar value; RFC 8785
            # input must be valid I-JSON, so it is refused rather than escaped.
            raise ValueError("VC-R02 violation: lone surrogate in canonical JSON string")
        elif cp < 0x20 or 0xD800 <= cp <= 0xDFFF:
            # Legacy reader only: a lone surrogate is written as an escape, as `JSON.stringify` does.
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_float(v: float) -> str:
    if not math.isfinite(v):
        raise ValueError("VC-R02 violation: non-finite number in canonical JSON")
    if v == 0.0:
        return "0"
    sign = "-" if v < 0.0 else ""
    s = repr(abs(v))
    if "e" in s or "E" in s:
        mant, exp_part = s.lower().split("e", 1)
        exp10 = int(exp_part)
    else:
        mant = s
        exp10 = 0
    if "." in mant:
        int_p, frac_p = mant.split(".", 1)
        digits = (int_p + frac_p).lstrip("0")
        scale = exp10 - len(frac_p)
    else:
        digits = mant.lstrip("0")
        scale = exp10
    while len(digits) > 1 and digits.endswith("0"):
        digits = digits[:-1]
        scale += 1
    k = len(digits)
    n = scale + k
    if k <= n <= 21:
        body = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + ("0" * (-n)) + digits
    else:
        lead = digits[0] if k == 1 else (digits[0] + "." + digits[1:])
        exp_val = n - 1
        exp_str = f"+{exp_val}" if exp_val >= 0 else f"{exp_val}"
        body = f"{lead}e{exp_str}"
    return sign + body


def canonical_json(obj: Any, *, legacy_lone_surrogates: bool = False) -> str:
    """RFC 8785 canonical JSON. Refuses lone surrogates in names and values (R2 N9) and
    non-string object keys. `legacy_lone_surrogates=True` is an explicitly scoped reader that
    reproduces the pre-2026-11-20 escaping of lone surrogates for re-hashing old documents; it
    must not be used to sign new content."""
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, int):
        if -9007199254740991 <= obj <= 9007199254740991:
            return str(obj)
        # RFC 8785 serializes numbers as IEEE-754 binary64. Coercing a larger integer through
        # float() would let distinct values (2**53 and 2**53 + 1) sign identical bytes, so any
        # integer outside the safe range is refused on both the signing and the verifying side.
        # Carry such identifiers or quantities as decimal strings instead.
        raise ValueError("VC-R02 violation: integer exceeds IEEE-754 safe range")
    if isinstance(obj, float):
        # Integral binary64 values beyond the safe range (every double >= 2**53 is integral) are
        # refused exactly like large ints, matching the JavaScript engine, which cannot tell a
        # parsed `1e21` from an integer literal.
        if math.isfinite(obj) and obj.is_integer() and abs(obj) > 9007199254740991:
            raise ValueError("VC-R02 violation: integer exceeds IEEE-754 safe range")
        return _jcs_format_float(obj)
    lls = legacy_lone_surrogates
    if isinstance(obj, str):
        return _jcs_escape_str(obj, lls)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonical_json(x, legacy_lone_surrogates=lls) for x in obj) + "]"
    if isinstance(obj, dict):
        for k in obj:
            if not isinstance(k, str):
                # R2 N9: `str(k)` would let 1 and "1" (or True and "True") collapse into one name.
                raise TypeError(f"VC-R02 violation: canonical JSON object keys must be strings, got {type(k).__name__}")
        items = list(obj.items())
        # RFC 8785 Section 3.2.3: sort object member names lexicographically by UTF-16 code units
        items.sort(key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return (
            "{"
            + ",".join(_jcs_escape_str(k, lls) + ":" + canonical_json(v, legacy_lone_surrogates=lls) for k, v in items)
            + "}"
        )
    raise TypeError(f"Unsupported type in canonical_json: {type(obj).__name__}")


def _strict_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if _LONE_SURROGATE_RE.search(k):
            raise ValueError("VC-R02 violation: lone surrogate in JSON object name")
        if k in out:
            raise ValueError(f"VC-R02 violation: duplicate JSON object name {k!r}")
        out[k] = v
    return out


def _strict_json_constant(name: str) -> Any:
    raise ValueError(f"VC-R02 violation: non-finite JSON number {name}")


def _strict_json_float(text: str) -> float:
    val = float(text)
    if not math.isfinite(val):
        raise ValueError("VC-R02 violation: non-finite JSON number")
    return val


def _strict_json_int(text: str) -> int:
    val = int(text)
    try:
        float(val)
    except OverflowError:
        # JavaScript reads this literal as Infinity, so both readers refuse it.
        raise ValueError("VC-R02 violation: non-finite JSON number") from None
    return val


def _strict_json_check_strings(node: Any) -> None:
    stack = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _LONE_SURROGATE_RE.search(cur):
                raise ValueError("VC-R02 violation: lone surrogate in JSON string")
        elif isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)


def strict_json_loads(text: str) -> Any:
    """R2 N9 (contract C5): JSON reader for signing and verification boundaries. Refuses
    duplicate object names at any depth (an ordinary parser keeps one of them silently, so a
    signature would cover a value another consumer never sees), lone surrogates in names or
    values (escaped or raw), and NaN, Infinity or numbers that overflow binary64. Identical rules
    to `parseJsonStrict` in public/scripts/verifier-core.js."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8")
    if not isinstance(text, str):
        raise ValueError("VC-R02 violation: JSON text must be a string")
    if _LONE_SURROGATE_RE.search(text):
        raise ValueError("VC-R02 violation: lone surrogate in JSON text")
    try:
        doc = json.loads(
            text,
            object_pairs_hook=_strict_json_pairs,
            parse_constant=_strict_json_constant,
            parse_float=_strict_json_float,
            parse_int=_strict_json_int,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"VC-R02 violation: invalid JSON ({exc.msg} at offset {exc.pos})") from None
    _strict_json_check_strings(doc)
    return doc


# ---------------------------------------------------------------------------
# 4b. Model / catalog digests and versioned bundle manifests
# ---------------------------------------------------------------------------
# Canonical digests of the replay inputs a verifier actually executes. They are computed over the
# canonical JSON of the trees (plus base score) and of the VCPC catalog, so they do not depend on
# file formatting and are identical in Python, JavaScript and `tools/check_site.mjs`.
RELEASE_MODEL_TREES_SHA256 = "1d6e348a2f2887542361d0333167f109db32454a0a0f5e43b446183a019e987e"
RELEASE_PATTERN_CATALOG_SHA256 = "623afc8b47cca4176b453f39d269a96571bee3599bb914b28026fa0e1d79bf1f"
BUNDLE_MANIFEST_V4 = "vericull.bundle-manifest.v4"
BUNDLE_MANIFEST_V4_1 = "vericull.bundle-manifest.v4.1"


def model_trees_sha256(router_model: dict[str, Any]) -> str:
    if not isinstance(router_model, dict) or not isinstance(router_model.get("trees"), list):
        raise ValueError("router_model must be an object with a trees list")
    body = canonical_json({"base_score_logit": router_model.get("base_score_logit"), "trees": router_model["trees"]})
    return hashlib.sha256(("VERICULL-GBDT-TREES-V4\n" + body).encode("utf-8")).hexdigest()


def pattern_catalog_sha256(pattern_catalog: list[Any]) -> str:
    if not isinstance(pattern_catalog, list):
        raise ValueError("pattern_catalog must be a list")
    return hashlib.sha256(("VERICULL-VCPC-CATALOG-V4\n" + canonical_json(pattern_catalog)).encode("utf-8")).hexdigest()


def build_bundle_message(
    rec_hashes: list[str],
    manifest: str = BUNDLE_MANIFEST_V4,
    trees_sha256: str = "",
    catalog_sha256: str = "",
) -> bytes:
    """Bytes covered by `signing.bundle_signature_hex`.

    - `vericull.bundle-manifest.v4` (legacy, every bundle signed before 2026-11-20 including the
      published forensic-dossiers.json): only the record hashes. The embedded model is NOT
      covered by this signature, so verifiers pin it to the release digests above instead.
    - `vericull.bundle-manifest.v4.1` (newly sealed bundles): record hashes plus the canonical
      model-tree and VCPC catalog digests, so the signature authenticates the replay inputs."""
    if manifest == BUNDLE_MANIFEST_V4_1:
        head = (
            "VERICULL-BUNDLE-V4.1\n"
            f"model_trees_sha256={trees_sha256}\n"
            f"pattern_catalog_sha256={catalog_sha256}\n"
        )
        return (head + "\n".join(rec_hashes)).encode("utf-8")
    if manifest != BUNDLE_MANIFEST_V4:
        raise ValueError(f"unsupported bundle manifest {manifest!r}")
    return ("VERICULL-BUNDLE-V4\n" + "\n".join(rec_hashes)).encode("utf-8")


def build_canonical_record_string(rec: dict[str, Any], adj: dict[str, Any] | None = None) -> str:
    a = adj
    claims = record_claims(rec)
    verdict_state = int(a["verdict_state"] if a else rec["verdict_state"])
    router_action = int(a["router_action"] if a else rec["router_action"])
    highest_stage = int(a["highest_stage"] if a else rec["highest_stage"])
    core = {
        "action_code": str(a["action_code"] if a else rec.get("action_code", ACTION_CODES.get(router_action, "UNKNOWN"))),
        "best_pattern_id": str(a["best_pattern_id"] if a else rec.get("best_pattern_id", "NONE")),
        "best_pattern_overlap": int(a["best_pattern_overlap"] if a else rec.get("best_pattern_overlap", 0)),
        "case_id": opt_text(rec.get("case_id"), "case_id"),
        "claims": [
            {
                "must_be_absent": require_flag(c.get("must_be_absent"), "claim.must_be_absent"),
                "needle": str(c.get("needle", "")),
                "span_end": require_nonneg_int(c.get("span_end", 0), "claim.span_end", 0xFFFFFFFF),
                "span_start": require_nonneg_int(c.get("span_start", 0), "claim.span_start", 0xFFFFFFFF),
            }
            for c in claims
        ],
        "claims_passed": int(a["claims_passed"] if a else rec.get("claims_passed", 0)),
        "claims_total": int(a["claims_total"] if a else rec.get("claims_total", len(claims))),
        "comment_shadow_offsets": list(a["comment_shadow_offsets"] if a else rec["comment_shadow_offsets"]),
        "failed_claim_index": int(a["failed_claim_index"] if a else rec.get("failed_claim_index", -1)),
        "file_path": opt_text(rec.get("file_path"), "file_path"),
        "has_static_invariant": require_static_invariant_flag(rec),
        "highest_stage": highest_stage,
        "matched_offsets": list(a["matched_offsets"] if a else rec["matched_offsets"]),
        "provenance_seal_hash": str(a["provenance_seal_hash"] if a else rec["provenance_seal_hash"]),
        "repro_attempts": require_nonneg_int(rec.get("repro_attempts", 0), "repro_attempts", 100000),
        "repro_passes": require_nonneg_int(rec.get("repro_passes", 0), "repro_passes", 100000),
        "repro_quorum_met": bool(a["repro_quorum_met"] if a else rec.get("repro_quorum_met", False)),
        "router_action": router_action,
        "source_snippet": opt_text(rec.get("source_snippet"), "source_snippet"),
        "stage_code": str(a["stage_code"] if a else rec.get("stage_code", STAGE_CODES.get(highest_stage, "NONE"))),
        "stage_mask": require_stage_mask(rec),
        "sweep_digest_hex": str(a["sweep_digest_hex"] if a else rec["sweep_digest_hex"]),
        "telemetry": require_telemetry(rec),
        "top_pattern_score": float(a["top_pattern_score"] if a else rec.get("top_pattern_score", 0.0)),
        "tp_probability": float(a["tp_probability"] if a else rec["tp_probability"]),
        "verdict_code": str(a["verdict_code"] if a else rec.get("verdict_code", VERDICT_CODES.get(verdict_state, "UNKNOWN"))),
        "verdict_state": verdict_state,
        "vuln_class": opt_text(rec.get("vuln_class"), "vuln_class"),
        "wilson_ci95": list(a["wilson_ci95"] if a else rec.get("wilson_ci95", [0.0, 1.0])),
    }
    if rec.get("s3_passes") is not None:
        core["s3_passes"] = require_nonneg_int(rec.get("s3_passes"), "s3_passes", 100000)
    if rec.get("s4_passes") is not None:
        core["s4_passes"] = require_nonneg_int(rec.get("s4_passes"), "s4_passes", 100000)
    # R2 V1-4: the issuance-semantics marker is signed when present; legacy bytes are unchanged.
    semantics = record_adjudication_semantics(rec)
    if semantics is not None:
        core["adjudication_semantics"] = semantics
    return "VERICULL-VCVD-V4\n" + canonical_json(core)


# ---------------------------------------------------------------------------
# 4a. SARIF gate receipt v4.1: adjudication-input projection (R2 V1-1, contract C4)
# ---------------------------------------------------------------------------
def adjudication_input_projection(dossier: dict[str, Any]) -> dict[str, Any]:
    """Normalized adjudication inputs of one dossier, the per-dossier element of the signed
    `summary.adjudication_inputs_sha256`. Exactly the keys case_id, file_path, vuln_class,
    source_snippet, claims, telemetry, repro_passes, repro_attempts, has_static_invariant,
    stage_mask, plus s3_passes, s4_passes and adjudication_semantics only when present.
    Claims are normalized like the signed VCVD core, and keep `lang_hint` when it is present
    because a claim hint can change the lexer grammar. Identical to
    `adjudicationInputProjection` in public/scripts/verifier-core.js."""
    if not isinstance(dossier, dict):
        raise ValueError("VC-R02 violation: dossier must be an object")
    claims_out: list[dict[str, Any]] = []
    for c in record_claims(dossier):
        if not isinstance(c, dict):
            raise ValueError("VC-R01 violation: claim must be an object")
        nc: dict[str, Any] = {
            "must_be_absent": require_flag(c.get("must_be_absent"), "claim.must_be_absent"),
            "needle": str(c.get("needle", "")),
            "span_end": require_nonneg_int(c.get("span_end", 0), "claim.span_end", 0xFFFFFFFF),
            "span_start": require_nonneg_int(c.get("span_start", 0), "claim.span_start", 0xFFFFFFFF),
        }
        if c.get("lang_hint") is not None:
            nc["lang_hint"] = c["lang_hint"]
        claims_out.append(nc)
    proj: dict[str, Any] = {
        "case_id": opt_text(dossier.get("case_id"), "case_id"),
        "file_path": opt_text(dossier.get("file_path"), "file_path"),
        "vuln_class": opt_text(dossier.get("vuln_class"), "vuln_class"),
        "source_snippet": opt_text(dossier.get("source_snippet"), "source_snippet"),
        "claims": claims_out,
        "telemetry": require_telemetry(dossier),
        "repro_passes": require_nonneg_int(dossier.get("repro_passes", 0), "repro_passes", 100000),
        "repro_attempts": require_nonneg_int(dossier.get("repro_attempts", 0), "repro_attempts", 100000),
        "has_static_invariant": require_static_invariant_flag(dossier),
        "stage_mask": require_stage_mask(dossier),
    }
    if dossier.get("s3_passes") is not None:
        proj["s3_passes"] = require_nonneg_int(dossier.get("s3_passes"), "s3_passes", 100000)
    if dossier.get("s4_passes") is not None:
        proj["s4_passes"] = require_nonneg_int(dossier.get("s4_passes"), "s4_passes", 100000)
    semantics = record_adjudication_semantics(dossier)
    if semantics is not None:
        proj["adjudication_semantics"] = semantics
    return proj


def adjudication_inputs_sha256(dossiers: list[dict[str, Any]]) -> str:
    """SHA-256 hex of `"VERICULL-ADJUDICATION-INPUTS-V4\\n" + JCS([projection(d) for d in dossiers])`."""
    if not isinstance(dossiers, list):
        raise ValueError("VC-R02 violation: dossiers must be a list")
    body = canonical_json([adjudication_input_projection(d) for d in dossiers])
    return hashlib.sha256((ADJUDICATION_INPUTS_DOMAIN + body).encode("utf-8")).hexdigest()


def sarif_request_sha256(request_inputs: Any) -> str:
    """SHA-256 hex of `"VERICULL-SARIF-REQUEST-V4\\n" + JCS(request_inputs)`; the same bytes as
    `vericull/cli.py:sarif_request_sha256` and the Edge Worker's request digest."""
    return hashlib.sha256((SARIF_REQUEST_DOMAIN + canonical_json(request_inputs)).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 5. Pure-Stdlib RFC 8032 Ed25519 Implementation (Strict Small-Order Rejection)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)
_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BASE = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_NEUTRAL = (0, 1, 1, 0)
ED25519_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _ed_mul(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    """Variable-time double-and-add. Used ONLY with public scalars (signature verification:
    `8 * s`, `k`, cofactor checks). Never pass a private scalar or nonce here."""
    res = _NEUTRAL
    cur = pt
    while scalar > 0:
        if scalar & 1:
            res = _ed_add(res, cur)
        cur = _ed_add(cur, cur)
        scalar >>= 1
    return res


def _ed_cswap(
    swap: int, p0: tuple[int, int, int, int], p1: tuple[int, int, int, int]
) -> tuple[tuple[int, int, int, int], tuple[int, int, int, int]]:
    """Branch-free conditional swap: `swap` is 0 or 1 and selects through an arithmetic mask."""
    mask = -swap  # 0 or -1 (all bits set in two's complement)
    out0 = []
    out1 = []
    for a, b in zip(p0, p1):
        t = (a ^ b) & mask
        out0.append(a ^ t)
        out1.append(b ^ t)
    return (out0[0], out0[1], out0[2], out0[3]), (out1[0], out1[1], out1[2], out1[3])


def _ed_mul_secret(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    """Montgomery ladder for SECRET scalars (private key `a`, nonce `r`): a fixed 256 iterations,
    each doing exactly one point addition and one doubling, with the operand order chosen by an
    arithmetic-mask conditional swap. There is no branch, early exit or memory index that depends
    on a secret bit. CPython big-integer arithmetic is still not guaranteed constant-time at the
    machine level, so since R2 V1-10 this path runs ONLY in the explicit test-key mode; production
    key derivation and signing require the vetted provider (WebCrypto, an HSM or the
    `cryptography` package) and fail closed without it. The pure-Python module is verify-first."""
    k = scalar % (1 << 256)
    r0 = _NEUTRAL
    r1 = pt
    for i in range(255, -1, -1):
        bit = (k >> i) & 1
        r0, r1 = _ed_cswap(bit, r0, r1)
        r1 = _ed_add(r0, r1)
        r0 = _ed_add(r0, r0)
        r0, r1 = _ed_cswap(bit, r0, r1)
    return r0


TEST_KEY_PURE_PYTHON_ENV = "VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS"


class SigningProviderError(RuntimeError):
    """R2 V1-10: production key derivation or signing could not use the vetted provider."""


def _pure_python_secret_ops_allowed(explicit: bool) -> bool:
    """Explicit test-key mode: the caller passes `allow_pure_python_secret_ops=True`, or the
    process sets `VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS=1`. Nothing else enables Python
    big-integer arithmetic on a secret scalar."""
    if not isinstance(explicit, bool):
        raise ValueError("allow_pure_python_secret_ops must be a boolean")
    return explicit or os.environ.get(TEST_KEY_PURE_PYTHON_ENV) == "1"


def _vetted_ed25519_provider() -> Any:
    """Return a vetted constant-time OpenSSL Ed25519 private-key class when installed in the
    host Python environment, else None. Loaded dynamically so the pure-stdlib verifier keeps zero
    static third-party dependencies. Ed25519 (RFC 8032) is deterministic, so both paths emit the
    same signature bytes. `VERICULL_PURE_PYTHON_ED25519=1` disables the provider; since R2 V1-10
    that alone makes production signing fail closed, and the pure-Python ladder additionally
    needs the explicit test-key mode (`_pure_python_secret_ops_allowed`)."""
    if os.environ.get("VERICULL_PURE_PYTHON_ED25519") == "1":
        return None
    try:
        mod_name = ".".join(("cryptography", "hazmat", "primitives", "asymmetric", "ed25519"))
        mod = importlib.import_module(mod_name)
        return getattr(mod, "Ed25519PrivateKey", None)
    except Exception:
        return None


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    xp = (x * zi) % _P
    yp = (y * zi) % _P
    b = bytearray(yp.to_bytes(32, "little"))
    if xp & 1:
        b[31] |= 0x80
    return bytes(b)


def _ed_decode(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    if y >= _P:
        return None
    x_sign = (b[31] >> 7) & 1
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow(u * v7, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _P:
        x = (x * _I) % _P
    else:
        return None
    if x == 0 and x_sign == 1:
        return None
    if (x & 1) != x_sign:
        x = _P - x
    pt = (x, y, 1, (x * y) % _P)
    # Require non-canonical encoding check to match exact bytes
    if _ed_encode(pt) != b:
        return None
    return pt


def _ed_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _P == 0) and ((y1 * z2 - y2 * z1) % _P == 0)


def ed25519_pubkey_from_seed(seed32: bytes, *, allow_pure_python_secret_ops: bool = False) -> bytes:
    """Public key of a private seed. R2 V1-10: production derivation uses the vetted provider and
    fails closed (`SigningProviderError`) when it is missing or fails; the pure-Python ladder runs
    only in the explicit test-key mode."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    if not _pure_python_secret_ops_allowed(allow_pure_python_secret_ops):
        provider = _vetted_ed25519_provider()
        if provider is None:
            raise SigningProviderError(
                "VC-K01 refused: no vetted Ed25519 provider (install the `cryptography` package); "
                f"pure-Python secret arithmetic needs the explicit test-key mode {TEST_KEY_PURE_PYTHON_ENV}=1"
            )
        try:
            pub_obj = provider.from_private_bytes(bytes(seed32)).public_key()
            return bytes(pub_obj.public_bytes_raw())
        except Exception as exc:
            raise SigningProviderError(f"VC-K01 refused: vetted Ed25519 provider failed ({type(exc).__name__})") from exc
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    return _ed_encode(_ed_mul_secret(_BASE, a))


def ed25519_sign(seed32: bytes, msg: bytes, *, allow_pure_python_secret_ops: bool = False) -> bytes:
    """RFC 8032 signature. R2 V1-10: production signing uses the vetted provider and fails closed
    (`SigningProviderError`) when it is missing or fails, never silently downgrading to Python
    big-integer arithmetic on the seed. The pure-Python ladder runs only in the explicit test-key
    mode. Verification (`ed25519_verify`) needs no provider."""
    if len(seed32) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    if not _pure_python_secret_ops_allowed(allow_pure_python_secret_ops):
        provider = _vetted_ed25519_provider()
        if provider is None:
            raise SigningProviderError(
                "VC-K01 refused: no vetted Ed25519 provider (install the `cryptography` package); "
                f"pure-Python secret arithmetic needs the explicit test-key mode {TEST_KEY_PURE_PYTHON_ENV}=1"
            )
        try:
            return bytes(provider.from_private_bytes(bytes(seed32)).sign(bytes(msg)))
        except Exception as exc:
            raise SigningProviderError(f"VC-K01 refused: vetted Ed25519 provider failed ({type(exc).__name__})") from exc
    h = bytearray(hashlib.sha512(seed32).digest())
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:64])
    pub_bytes = _ed_encode(_ed_mul_secret(_BASE, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    r_bytes = _ed_encode(_ed_mul_secret(_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub_bytes + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(pub_bytes: bytes, msg: bytes, sig_bytes: bytes) -> bool:
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    a_pt = _ed_decode(pub_bytes)
    r_pt = _ed_decode(sig_bytes[:32])
    if a_pt is None or r_pt is None:
        return False
    # Reject identity and 8-torsion small-order public keys / R points (matches WebCrypto / FIPS 186-5)
    if _ed_eq(_ed_mul(a_pt, 8), _NEUTRAL) or _ed_eq(_ed_mul(r_pt, 8), _NEUTRAL):
        return False
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig_bytes[:32] + pub_bytes + msg).digest(), "little") % _L
    lhs = _ed_mul(_BASE, 8 * s)
    rhs = _ed_mul(_ed_add(r_pt, _ed_mul(a_pt, k)), 8)
    return _ed_eq(lhs, rhs)


def generate_ed25519_keypair(
    seed32: bytes | None = None, *, allow_pure_python_secret_ops: bool = False
) -> dict[str, str]:
    import base64

    seed = seed32 if seed32 is not None else os.urandom(32)
    pub = ed25519_pubkey_from_seed(seed, allow_pure_python_secret_ops=allow_pure_python_secret_ops)
    pkcs8_der = ED25519_PKCS8_PREFIX + seed
    return {
        "algorithm": "Ed25519 (RFC 8032)",
        "seed_hex": seed.hex(),
        "pub_hex": pub.hex(),
        "public_key_fingerprint_sha256": hashlib.sha256(pub).hexdigest(),
        "pkcs8_b64": base64.b64encode(pkcs8_der).decode("ascii"),
    }
