#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull.calc_gate — Deterministic Numeric & Scientific Calculation Gate (ABI 500 / v5).

Provides fail-closed numeric invariant verification across RISCON research domains:
  - finite_range: strict finite float64 bounds check (refuses NaN/Inf/bool)
  - exact_micro_int: exact 10^-6 integer decimal comparison (zero float rounding, LIM-12)
  - wilson_quorum: exact integer Wilson 95% lower-bound quorum (ABI 500, optional C11 parity)
  - sigmoid_ulp: deterministic binary32 sigmoid parity (ABI 500, exact IEEE-754 bits / ULP bound)
  - sum_conservation: exact 10^-6 micro-unit sum conservation check

Produces Ed25519-signed `vericull.calc-receipt.v5` receipts bound to input SHA-256 and
ABI 500 native parity status.
"""
from __future__ import annotations

import ctypes
import hashlib
import math
import re
import struct
from typing import Any

from . import core as K
from . import core_v5 as V5

CALC_RECEIPT_V5_SCHEMA = "vericull.calc-receipt.v5"
CALC_RECEIPT_V5_DOMAIN = "VERICULL-CALC-RECEIPT-V5\n"
CALC_INPUT_V5_DOMAIN = "VERICULL-CALC-INPUT-V5\n"

CALC_DOMAINS: tuple[str, ...] = (
    "galenos",
    "dioptra",
    "wstiger",
    "corvel",
    "dms",
    "prose",
    "aegis",
    "testied",
    "apostolus",
    "account",
)

MAX_CALC_CHECKS = 64
MAX_MICRO_ABS = 10**18  # +/- 10^12 whole units at 10^-6 precision
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_HEX8_RE = re.compile(r"\A(?:0x)?([0-9a-fA-F]{8})\Z", re.ASCII)
_MICRO_DEC_RE = re.compile(r"\A([+-]?)(\d{1,12})(?:\.(\d{1,6}))?\Z", re.ASCII)

_PAYLOAD_ALLOWED_KEYS = frozenset({"domain", "case_id", "checks"})
_CHECK_ALLOWED_KEYS_BY_KIND: dict[str, frozenset[str]] = {
    "finite_range": frozenset({"check_id", "kind", "value", "min_value", "max_value", "unit"}),
    "exact_micro_int": frozenset({"check_id", "kind", "lhs_str", "rhs_str", "op", "unit"}),
    "wilson_quorum": frozenset({"check_id", "kind", "passes", "attempts", "expected_quorum"}),
    "sigmoid_ulp": frozenset({"check_id", "kind", "logit", "expected_bits_hex", "expected_prob", "max_ulp"}),
    "sum_conservation": frozenset({"check_id", "kind", "terms_str", "expected_total_str", "tolerance_micro", "unit"}),
}
_RECEIPT_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "abi_version",
        "domain",
        "input_sha256",
        "result",
        "is_human_approval",
        "human_auditor_decision",
        "receipt_sha256",
        "signer_pubkey_hex",
        "ed25519_signature_hex",
    }
)


def parse_exact_micro_units(raw: Any, field: str) -> int:
    """Parse a signed base-10 decimal string with up to 6 fractional digits into exact 10^-6 integer micro-units."""
    if not isinstance(raw, str):
        raise ValueError(f"{field} must be a decimal string")
    m = _MICRO_DEC_RE.fullmatch(raw)
    if not m:
        raise ValueError(f"{field} must be a strict base-10 decimal string with <=12 integer and <=6 fractional digits")
    sign_s, int_s, frac_s = m.group(1), m.group(2), m.group(3) or ""
    frac_padded = frac_s.ljust(6, "0")
    mag = int(int_s) * 1_000_000 + int(frac_padded)
    val = -mag if sign_s == "-" else mag
    if abs(val) > MAX_MICRO_ABS:
        raise ValueError(f"{field} exceeds exact micro-unit range")
    return val


def _require_nonempty_str(val: Any, field: str, max_len: int = 128) -> str:
    if not isinstance(val, str) or not val.strip() or len(val) > max_len:
        raise ValueError(f"{field} must be a non-empty string (1..{max_len} chars)")
    return val


def _require_strict_int(val: Any, field: str, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{field} must be an integer in {lo}..{hi}")
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"{field} must be an integer in {lo}..{hi}")
        val = int(val)
    if abs(val) > _MAX_SAFE_INT or val < lo or val > hi:
        raise ValueError(f"{field} must be an integer in {lo}..{hi}")
    return val


_MAX_SAFE_INT = (1 << 53) - 1


def _require_finite_real(val: Any, field: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{field} must be a finite number")
    if isinstance(val, int) and abs(val) > _MAX_SAFE_INT:
        raise ValueError(f"{field} integer exceeds IEEE-754 binary64 exact range; use exact_micro_int string")
    fv = float(val)
    if not math.isfinite(fv):
        raise ValueError(f"{field} must be finite (NaN/Inf refused)")
    return fv


def _float32_ordered_int(u32: int) -> int:
    """Map IEEE-754 binary32 bit pattern (finite) into monotonic signed integer order for ULP distance."""
    if u32 & 0x80000000:
        return -(u32 & 0x7FFFFFFF)
    return u32


def _f32_ulp_distance(bits_a: int, bits_b: int) -> int:
    return abs(_float32_ordered_int(bits_a) - _float32_ordered_int(bits_b))


def _try_load_native_v5() -> tuple[Any | None, str | None]:
    try:
        lib = V5.load_native_v5()
        src_sha = V5.v5_native_source_sha256()
        return lib, src_sha
    except Exception:
        return None, None


def _native_wilson_quorum(lib: Any, passes: int, attempts: int) -> int:
    rc = int(lib.vericull_v5_wilson_quorum_exact(ctypes.c_uint32(passes), ctypes.c_uint32(attempts)))
    if rc < 0:
        raise ValueError(f"native vericull_v5_wilson_quorum_exact returned error status {rc}")
    return rc


def _native_sigmoid_f32_bits(lib: Any, logit: float) -> tuple[float, int]:
    out_bits = ctypes.c_uint32(0)
    val = float(lib.vericull_v5_sigmoid_det_f32(ctypes.c_float(logit), ctypes.byref(out_bits)))
    return val, int(out_bits.value)


def calc_input_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256((CALC_INPUT_V5_DOMAIN + K.canonical_json(payload)).encode("utf-8")).hexdigest()


def run_calc_gate(payload: Any, *, require_native: bool = False) -> dict[str, Any]:
    """Evaluate a deterministic numeric calculation gate payload (fail-closed)."""
    if not isinstance(payload, dict):
        raise ValueError("calc-gate payload must be a JSON object")
    extra_top = sorted(set(payload.keys()) - _PAYLOAD_ALLOWED_KEYS)
    if extra_top:
        raise ValueError(f"calc-gate payload has unexpected fields: {extra_top}")

    domain = payload.get("domain")
    if not isinstance(domain, str) or domain not in CALC_DOMAINS:
        raise ValueError(f"domain must be one of {list(CALC_DOMAINS)}")
    case_id = _require_nonempty_str(payload.get("case_id"), "case_id", 128)

    raw_checks = payload.get("checks")
    if not isinstance(raw_checks, list) or not raw_checks or len(raw_checks) > MAX_CALC_CHECKS:
        raise ValueError(f"checks must be a non-empty list of 1..{MAX_CALC_CHECKS} objects")

    fp_ok = V5.fp_is_tonearest_500()
    lib, native_src_sha = _try_load_native_v5()
    if require_native and lib is None:
        raise ValueError("require_native=True but libvericull_core_v5 is unavailable")

    native_mismatch = False
    native_eligible_checks = 0
    native_checks_run = 0
    seen_ids: set[str] = set()
    check_results: list[dict[str, Any]] = []
    passed = 0
    failed = 0

    for idx, chk in enumerate(raw_checks):
        if not isinstance(chk, dict):
            raise ValueError(f"checks[{idx}] must be an object")
        kind = chk.get("kind")
        if not isinstance(kind, str) or kind not in _CHECK_ALLOWED_KEYS_BY_KIND:
            raise ValueError(f"checks[{idx}].kind must be one of {sorted(_CHECK_ALLOWED_KEYS_BY_KIND)}")
        extra_chk = sorted(set(chk.keys()) - _CHECK_ALLOWED_KEYS_BY_KIND[kind])
        if extra_chk:
            raise ValueError(f"checks[{idx}] has unexpected fields for kind '{kind}': {extra_chk}")
        check_id = _require_nonempty_str(chk.get("check_id"), f"checks[{idx}].check_id", 64)
        if check_id in seen_ids:
            raise ValueError(f"duplicate check_id '{check_id}'")
        seen_ids.add(check_id)

        ok = False
        reason = ""
        computed: dict[str, Any] = {}

        if kind == "finite_range":
            val = _require_finite_real(chk.get("value"), f"checks[{idx}].value")
            lo = _require_finite_real(chk.get("min_value"), f"checks[{idx}].min_value")
            hi = _require_finite_real(chk.get("max_value"), f"checks[{idx}].max_value")
            if lo > hi:
                raise ValueError(f"checks[{idx}]: min_value ({lo}) > max_value ({hi})")
            unit = chk.get("unit", "")
            if not isinstance(unit, str) or len(unit) > 32:
                raise ValueError(f"checks[{idx}].unit must be a string (<=32 chars)")
            ok = lo <= val <= hi
            reason = "within_bounds" if ok else "out_of_bounds"
            computed = {"value": val, "min_value": lo, "max_value": hi, "unit": unit}

        elif kind == "exact_micro_int":
            lhs = parse_exact_micro_units(chk.get("lhs_str"), f"checks[{idx}].lhs_str")
            rhs = parse_exact_micro_units(chk.get("rhs_str"), f"checks[{idx}].rhs_str")
            op = chk.get("op")
            if op not in ("<=", ">=", "==", "<", ">"):
                raise ValueError(f"checks[{idx}].op must be one of '<=', '>=', '==', '<', '>'")
            unit = chk.get("unit", "")
            if not isinstance(unit, str) or len(unit) > 32:
                raise ValueError(f"checks[{idx}].unit must be a string (<=32 chars)")
            if op == "<=":
                ok = lhs <= rhs
            elif op == ">=":
                ok = lhs >= rhs
            elif op == "==":
                ok = lhs == rhs
            elif op == "<":
                ok = lhs < rhs
            else:
                ok = lhs > rhs
            reason = "exact_relation_holds" if ok else "exact_relation_failed"
            computed = {"lhs_micro_str": str(lhs), "rhs_micro_str": str(rhs), "op": op, "unit": unit}

        elif kind == "wilson_quorum":
            native_eligible_checks += 1
            p_cnt = _require_strict_int(chk.get("passes"), f"checks[{idx}].passes", 0, V5.VERICULL_V5_MAX_TRIAL_COUNT)
            a_cnt = _require_strict_int(chk.get("attempts"), f"checks[{idx}].attempts", 0, V5.VERICULL_V5_MAX_TRIAL_COUNT)
            if p_cnt > a_cnt:
                raise ValueError(f"checks[{idx}]: passes ({p_cnt}) cannot exceed attempts ({a_cnt})")
            exp_q = _require_strict_int(chk.get("expected_quorum"), f"checks[{idx}].expected_quorum", 0, 1)
            q_py = V5.wilson_quorum_exact_500(p_cnt, a_cnt)
            q_native: int | None = None
            if lib is not None:
                native_checks_run += 1
                q_native = _native_wilson_quorum(lib, p_cnt, a_cnt)
                if q_native != q_py:
                    native_mismatch = True
            ok = (q_py == exp_q) and (q_native is None or q_native == q_py)
            reason = "wilson_quorum_verified" if ok else "wilson_quorum_mismatch"
            computed = {"passes": p_cnt, "attempts": a_cnt, "quorum": q_py, "expected_quorum": exp_q}

        elif kind == "sigmoid_ulp":
            native_eligible_checks += 1
            logit = _require_finite_real(chk.get("logit"), f"checks[{idx}].logit")
            max_ulp = _require_strict_int(chk.get("max_ulp", 0), f"checks[{idx}].max_ulp", 0, 1)
            has_bits = "expected_bits_hex" in chk
            has_prob = "expected_prob" in chk
            if not has_bits and not has_prob:
                raise ValueError(f"checks[{idx}] sigmoid_ulp requires expected_bits_hex or expected_prob")
            exp_bits_hex_u32: int | None = None
            exp_prob_u32: int | None = None
            if has_bits:
                raw_hex = chk["expected_bits_hex"]
                if not isinstance(raw_hex, str):
                    raise ValueError(f"checks[{idx}].expected_bits_hex must be 8 hex chars")
                m_hex = _HEX8_RE.fullmatch(raw_hex)
                if not m_hex:
                    raise ValueError(f"checks[{idx}].expected_bits_hex must be 8 hex chars")
                exp_bits_hex_u32 = int(m_hex.group(1), 16)
            if has_prob:
                exp_p = _require_finite_real(chk["expected_prob"], f"checks[{idx}].expected_prob")
                try:
                    packed_p = struct.pack("<f", exp_p)
                except OverflowError:
                    raise ValueError(f"checks[{idx}].expected_prob overflows float32") from None
                exp_f32 = struct.unpack("<f", packed_p)[0]
                if not math.isfinite(exp_f32):
                    raise ValueError(f"checks[{idx}].expected_prob overflows float32")
                exp_prob_u32 = struct.unpack("<I", packed_p)[0]
            if not fp_ok:
                ok = False
                reason = "fpu_rounding_mode_not_tonearest"
                computed = {"logit": logit, "bits_hex": "7fc00000"}
            else:
                prob_py, bits_py = V5.sigmoid_det_f32_500(logit)
                bits_hex = f"{bits_py:08x}"
                native_ulp: int | None = None
                if lib is not None:
                    native_checks_run += 1
                    _, bits_nat = _native_sigmoid_f32_bits(lib, logit)
                    native_ulp = _f32_ulp_distance(bits_py, bits_nat)
                    if native_ulp != 0:
                        native_mismatch = True
                ulps: list[int] = []
                if exp_bits_hex_u32 is not None:
                    ulps.append(_f32_ulp_distance(bits_py, exp_bits_hex_u32))
                if exp_prob_u32 is not None:
                    ulps.append(_f32_ulp_distance(bits_py, exp_prob_u32))
                ulp_diff = max(ulps)
                ok = all(u <= max_ulp for u in ulps) and (native_ulp is None or native_ulp == 0)
                reason = "sigmoid_verified" if ok else "sigmoid_ulp_exceeded"
                computed = {"logit": logit, "prob_f32": prob_py, "bits_hex": bits_hex, "ulp_diff": ulp_diff}

        elif kind == "sum_conservation":
            terms = chk.get("terms_str")
            if not isinstance(terms, list) or not terms or len(terms) > 256:
                raise ValueError(f"checks[{idx}].terms_str must be a non-empty list of 1..256 decimal strings")
            total_micro = 0
            for t_idx, t_raw in enumerate(terms):
                total_micro += parse_exact_micro_units(t_raw, f"checks[{idx}].terms_str[{t_idx}]")
                if abs(total_micro) > MAX_MICRO_ABS:
                    raise ValueError(f"checks[{idx}] running sum exceeds exact micro-unit bound")
            exp_total = parse_exact_micro_units(chk.get("expected_total_str"), f"checks[{idx}].expected_total_str")
            tol = _require_strict_int(chk.get("tolerance_micro", 0), f"checks[{idx}].tolerance_micro", 0, 1_000_000)
            unit = chk.get("unit", "")
            if not isinstance(unit, str) or len(unit) > 32:
                raise ValueError(f"checks[{idx}].unit must be a string (<=32 chars)")
            diff = abs(total_micro - exp_total)
            ok = diff <= tol
            reason = "sum_conserved" if ok else "sum_conservation_failed"
            computed = {
                "sum_micro_str": str(total_micro),
                "expected_total_micro_str": str(exp_total),
                "abs_diff_micro_str": str(diff),
                "tolerance_micro": tol,
                "unit": unit,
            }

        if ok:
            passed += 1
        else:
            failed += 1
        check_results.append({"check_id": check_id, "kind": kind, "ok": ok, "reason": reason, "computed": computed})

    if native_mismatch:
        native_parity_state = "MISMATCH"
    elif native_eligible_checks == 0:
        native_parity_state = "NOT_APPLICABLE"
        native_src_sha = None
    elif lib is None:
        native_parity_state = "UNAVAILABLE"
        native_src_sha = None
    else:
        native_parity_state = "VERIFIED"
    gate_ok = (failed == 0) and fp_ok and (native_parity_state != "MISMATCH")
    return {
        "domain": domain,
        "case_id": case_id,
        "attestation_tier": "caller_supplied_claims_mechanically_checked",
        "gate_status": "PASS" if gate_ok else "FAIL",
        "passed_count": passed,
        "failed_count": failed,
        "total_checks": len(check_results),
        "fp_tonearest_ok": fp_ok,
        "native_c11_parity": native_parity_state,
        "native_v5_source_sha256": native_src_sha,
        "checks": check_results,
    }


def build_calc_receipt_message(core_obj: dict[str, Any]) -> str:
    return CALC_RECEIPT_V5_DOMAIN + K.canonical_json(core_obj)


def issue_calc_receipt(
    payload: dict[str, Any],
    seed_bytes: bytes,
    pubkey_hex: str,
    *,
    require_native: bool = False,
) -> dict[str, Any]:
    pub = pubkey_hex.lower()
    if not _HEX64_RE.fullmatch(pub):
        raise ValueError("pubkey_hex must be 64 lowercase hex characters")
    if K.ed25519_pubkey_from_seed(seed_bytes).hex() != pub:
        raise ValueError("signer seed does not match pubkey_hex")
    result = run_calc_gate(payload, require_native=require_native)
    in_sha = calc_input_sha256(payload)
    core = {
        "schema": CALC_RECEIPT_V5_SCHEMA,
        "abi_version": 500,
        "domain": result["domain"],
        "input_sha256": in_sha,
        "result": result,
        "is_human_approval": False,
        "human_auditor_decision": None,
    }
    msg = build_calc_receipt_message(core)
    msg_bytes = msg.encode("utf-8")
    return {
        **core,
        "receipt_sha256": hashlib.sha256(msg_bytes).hexdigest(),
        "signer_pubkey_hex": pub,
        "ed25519_signature_hex": K.ed25519_sign(seed_bytes, msg_bytes).hex(),
    }


def verify_calc_receipt(doc: Any, trusted_pubkey_hex: str) -> tuple[bool, str]:
    if not isinstance(doc, dict):
        return False, "calc receipt must be a JSON object"
    extra = sorted(set(doc.keys()) - _RECEIPT_ALLOWED_KEYS)
    if extra:
        return False, f"calc receipt has unexpected fields: {extra}"
    missing = sorted(_RECEIPT_ALLOWED_KEYS - set(doc.keys()))
    if missing:
        return False, f"calc receipt missing required fields: {missing}"
    if doc["schema"] != CALC_RECEIPT_V5_SCHEMA:
        return False, f"schema must be {CALC_RECEIPT_V5_SCHEMA}"
    if doc["abi_version"] != 500 or isinstance(doc["abi_version"], bool):
        return False, "abi_version must be 500"
    if doc["is_human_approval"] is not False or doc["human_auditor_decision"] is not None:
        return False, "policy violation: is_human_approval must be false and human_auditor_decision must be null"
    if doc.get("domain") not in CALC_DOMAINS:
        return False, "unknown calc-gate domain"
    if not isinstance(doc.get("input_sha256"), str) or not _HEX64_RE.fullmatch(doc["input_sha256"]):
        return False, "invalid input_sha256"
    if not isinstance(doc.get("result"), dict):
        return False, "missing result object"
    if doc["result"].get("domain") != doc["domain"]:
        return False, "result.domain disagrees with envelope domain"

    pub = trusted_pubkey_hex.lower()
    if not _HEX64_RE.fullmatch(pub):
        return False, "trusted_pubkey_hex must be 64 lowercase hex characters"
    if str(doc.get("signer_pubkey_hex") or "").lower() != pub:
        return False, "signer_pubkey_hex does not match trusted public key"

    core = {
        "schema": doc["schema"],
        "abi_version": doc["abi_version"],
        "domain": doc["domain"],
        "input_sha256": doc["input_sha256"],
        "result": doc["result"],
        "is_human_approval": doc["is_human_approval"],
        "human_auditor_decision": doc["human_auditor_decision"],
    }
    try:
        msg_bytes = build_calc_receipt_message(core).encode("utf-8")
    except (TypeError, ValueError) as exc:
        return False, f"cannot canonicalize calc receipt: {exc}"

    computed_sha = hashlib.sha256(msg_bytes).hexdigest()
    if doc.get("receipt_sha256") != computed_sha:
        return False, "receipt_sha256 mismatch"
    sig_hex = doc.get("ed25519_signature_hex")
    if not isinstance(sig_hex, str) or len(sig_hex) != 128:
        return False, "invalid ed25519_signature_hex length"
    try:
        sig_ok = K.ed25519_verify(bytes.fromhex(pub), msg_bytes, bytes.fromhex(sig_hex))
    except ValueError:
        return False, "malformed hex in key or signature"
    if not sig_ok:
        return False, "Ed25519 signature verification failed"
    return True, f"VERIFIED {CALC_RECEIPT_V5_SCHEMA} domain={doc['domain']} gate_status={doc['result'].get('gate_status')}"
