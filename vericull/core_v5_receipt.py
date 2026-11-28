# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""`vericull.receipt.v5` and `vericull.suite-receipt.v5` (LIM-04). The Ed25519 signature is
taken directly over the UTF-8 bytes of the RFC 8785 (JCS) canonical payload, which holds the
ABI version, the request digest and the model, catalog, native-source and witness digests next
to the verdict report. Identical to public/scripts/verifier-core-v5-receipt.js."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from . import core as K
from . import core_v5 as V
from . import core_v5_adjudicate as A

V5_INPUT_DOMAIN = "VERICULL-V5-INPUT\n"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")
_DIGESTS = ("input_sha256", "model_sha256", "catalog_sha256", "native_v5_source_sha256", "witness_digest_sha256")
_PAYLOAD = ("schema", "abi_version", *_DIGESTS, "has_signed_exec_witness", "verdict_report")
_SUITE_PAYLOAD = ("schema", "abi_version", "service", "input_sha256", "model_sha256", "catalog_sha256", "result")
_SIG = ("signer_pubkey_hex", "ed25519_signature_hex")


def v5_input_sha256(record: Any, require_signed_witness: bool, lang_mode: int) -> str:
    """SHA-256 over "VERICULL-V5-INPUT\\n" + JCS({lang_mode, record, require_signed_witness})."""
    msg = V5_INPUT_DOMAIN + K.canonical_json(
        {"lang_mode": lang_mode, "record": record, "require_signed_witness": require_signed_witness}
    )
    return hashlib.sha256(msg.encode("utf-8")).hexdigest()


def v5_receipt_canonical_message(doc: dict[str, Any], fields: tuple[str, ...] = _PAYLOAD) -> str:
    """The signed message: JCS of exactly the payload fields (no signature fields)."""
    return K.canonical_json({k: doc[k] for k in fields})


def _sign(doc: dict[str, Any], fields: tuple[str, ...], seed32: bytes, pub_hex: str) -> dict[str, Any]:
    if not isinstance(pub_hex, str) or not _HEX64.fullmatch(pub_hex.lower()):
        raise ValueError("signer public key must be 64 hex characters")
    if K.ed25519_pubkey_from_seed(seed32).hex() != pub_hex.lower():
        raise ValueError("signer public key does not belong to the signing seed")
    msg = v5_receipt_canonical_message(doc, fields).encode("utf-8")
    return {**doc, "signer_pubkey_hex": pub_hex.lower(), "ed25519_signature_hex": K.ed25519_sign(seed32, msg).hex()}


def _bound_digest(name: str, computed: Any, pin: Any) -> str:
    """The digest a receipt binds is always the one computed here from the object that was
    evaluated. A caller-supplied pin is only ever compared with it: a different pin is refused
    (VC-R02), so no receipt carries a digest this module did not compute."""
    if type(computed) is not str or not _HEX64.fullmatch(computed):
        raise ValueError(f"{name} must be 64 lowercase hex characters")
    if pin is not None:
        # An exact str before any comparison: `pin != computed` on another object would run that
        # object's own __eq__ / __ne__, which can claim to equal every digest.
        if type(pin) is not str or not _HEX64.fullmatch(pin):
            raise ValueError(f"VC-R02 violation: issuer pin {name} must be 64 lowercase hex characters")
        if pin != computed:
            raise ValueError(f"VC-R02 violation: issuer pin {name} ({pin!r}) does not equal the digest computed here ({computed})")
    return computed


_SUITE_NO_NATIVE = "VC-R02 violation: vericull.suite-receipt.v5 does not bind native_v5_source_sha256"
_OMITTED = object()  # "argument not passed": None is a value, so a native pin of None is still a native pin
# The single read of every caller-owned JSON value: fresh built-in dicts and lists, read through
# the built-in `dict.items` view / `list.copy` (no overridden method of a subclass runs), exact
# JSON leaf types; a
# tuple, set, bytes, datetime or any other object is refused (VC-R02). What is hashed is then
# what is evaluated, and what is checked is what is verified.
_snapshot = A.snapshot_json


def _unexpected(extra: dict[str, Any], kind: str) -> str:
    return f"VC-R02 violation: unexpected {kind} {sorted(extra)}"


def issue_v5_receipt(record, model, catalog, seed32: bytes, pub_hex: str, *, model_sha256: str | None = None,
                     catalog_sha256: str | None = None, witness_digest_sha256: str = "0" * 64,
                     has_signed_exec_witness: int = 0, require_signed_witness: bool = False,
                     lang_mode: int | None = None, native_v5_source_sha256: str | None = None,
                     **extra: Any) -> dict[str, Any]:
    """Adjudicate `record` under ABI 500 here and sign the result. The model, catalog and native
    source digests are always computed here (the objects evaluated; the source tree on disk or
    the packaged manifest, RuntimeError when neither is usable). `model_sha256`, `catalog_sha256`
    and `native_v5_source_sha256` are optional pins: each must equal the computed digest. The
    record, model and catalog are snapshotted first (the model and catalog through the bounded
    `snapshot_model` / `snapshot_catalog`); only the snapshots are hashed and evaluated.
    `has_signed_exec_witness` may be 0, 1 or the integral float 0.0 / 1.0 of a JSON wire; the
    receipt always carries the exact int. A keyword outside this signature is refused (VC-R02),
    never ignored."""
    if extra:
        raise ValueError(_unexpected(extra, "option"))
    hw = A._integral(has_signed_exec_witness)  # None for a bool, a fraction or a non-number
    if type(hw) is not int or hw not in (0, 1):
        raise ValueError("VC-R02 violation: has_signed_exec_witness must be 0 or 1")
    has_signed_exec_witness = hw  # an exact int from here on: the signed payload never holds 0.0 / 1.0
    record, model, catalog = A.v5_admit_record(record), A.snapshot_model(model), A.snapshot_catalog(catalog)
    m_sha = _bound_digest("model_sha256", K.model_trees_sha256(model), model_sha256)
    c_sha = _bound_digest("catalog_sha256", K.pattern_catalog_sha256(catalog), catalog_sha256)
    n_sha = _bound_digest("native_v5_source_sha256", V.v5_native_source_sha256(), native_v5_source_sha256)
    report = A.adjudicate_v5(
        record, model, catalog, model_sha256=m_sha, catalog_sha256=c_sha,
        witness_digest_sha256=witness_digest_sha256, has_signed_exec_witness=has_signed_exec_witness,
        require_signed_witness=require_signed_witness, lang_mode=lang_mode,
    )
    doc = {
        "schema": V.RECEIPT_V5_SCHEMA, "abi_version": 500,
        "input_sha256": v5_input_sha256(record, require_signed_witness, report["lang_mode"]),
        "model_sha256": m_sha, "catalog_sha256": c_sha, "native_v5_source_sha256": n_sha,
        "witness_digest_sha256": witness_digest_sha256, "has_signed_exec_witness": has_signed_exec_witness,
        "verdict_report": report,
    }
    return _sign(doc, _PAYLOAD, seed32, pub_hex)


def _check_envelope(doc: Any, schema: str, fields: tuple[str, ...], digests: tuple[str, ...]) -> str:
    if not isinstance(doc, dict) or doc.get("schema") != schema:
        return f"schema must be {schema}"
    if set(doc) != set(fields) | set(_SIG):
        extra, missing = sorted(set(doc) - set(fields) - set(_SIG)), sorted((set(fields) | set(_SIG)) - set(doc))
        return f"unexpected or missing fields (extra={extra}, missing={missing})"
    if A._integral(doc["abi_version"]) != 500:
        return "abi_version must be the integer 500"
    for key in digests:
        if not isinstance(doc[key], str) or not _HEX64.fullmatch(doc[key]):
            return f"{key} must be 64 lowercase hex characters"
    return ""


def _check_signature(doc: dict[str, Any], fields: tuple[str, ...], expected_pub_hex: str, what: str) -> tuple[bool, str]:
    if not isinstance(expected_pub_hex, str) or not _HEX64.fullmatch(expected_pub_hex.lower()):
        return False, "Missing or malformed expected Ed25519 public key"
    if doc["signer_pubkey_hex"] != expected_pub_hex.lower():
        return False, "Signer public key mismatch"
    if not isinstance(doc["ed25519_signature_hex"], str) or not _HEX128.fullmatch(doc["ed25519_signature_hex"]):
        return False, "ed25519_signature_hex must be 128 lowercase hex characters"
    try:
        msg = v5_receipt_canonical_message(doc, fields).encode("utf-8")
    except (ValueError, TypeError) as exc:
        return False, f"payload cannot be canonicalized: {exc}"
    if not K.ed25519_verify(bytes.fromhex(expected_pub_hex), msg, bytes.fromhex(doc["ed25519_signature_hex"])):
        return False, "Ed25519 signature invalid"
    return True, f"VERIFIED {what}"


def _expected_mismatch(doc: dict[str, Any], expected: dict[str, Any]) -> str:
    for key, want in expected.items():
        if want is None:
            continue
        if type(want) is not str or not _HEX64.fullmatch(want):
            return f"VC-R02 violation: the {key} pin must be 64 lowercase hex characters"
        if doc[key] != want:
            return f"{key} does not match the pinned value"
    return ""


def _frozen_receipt(receipt: Any, extra: dict[str, Any]) -> tuple[Any, str]:
    """`(snapshot, "")`, or `(None, reason)` for an unknown pin keyword or a receipt that is not
    plain JSON. Every later check and the signature run on the snapshot only, so the caller's
    object is read exactly once and cannot answer differently the second time."""
    if extra:
        return None, _unexpected(extra, "pin")
    try:
        return A.snapshot_json(receipt, max_nodes=65536, max_list_len=4096, max_dict_keys=1024,
                               max_text_bytes=A.MAX_JSON_TEXT_BYTES, what="receipt"), ""
    except ValueError as exc:
        return None, str(exc)


def verify_v5_receipt_snapshot(
    receipt: dict[str, Any],
    expected_pub_hex: str,
    *,
    expected_model_sha256: str | None = None,
    expected_catalog_sha256: str | None = None,
    expected_native_v5_source_sha256: str | None = None,
    **extra: Any,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Single-read strict verifier returning `(ok, reason, authenticated_snapshot)`.

    Consumers (such as `build_cve_disclosure_pack`) MUST use the returned snapshot exclusively so
    the caller's object is read once and never re-accessed after authentication.
    """
    snap, bad = _frozen_receipt(receipt, extra)
    if not bad:
        bad = _check_envelope(snap, V.RECEIPT_V5_SCHEMA, _PAYLOAD, _DIGESTS)
    if bad:
        return False, bad, None
    has_w, rep = A._integral(snap["has_signed_exec_witness"]), snap["verdict_report"]
    if has_w not in (0, 1):
        return False, "has_signed_exec_witness must be 0 or 1", None
    if (snap["witness_digest_sha256"] == "0" * 64) != (has_w == 0):
        return False, "witness digest must be all zero exactly when no signed witness was verified", None
    if not isinstance(rep, dict) or A._integral(rep.get("abi_version")) != 500:
        return False, "verdict_report must be an ABI 500 report", None
    for key in ("model_sha256", "catalog_sha256", "witness_digest_sha256"):
        if type(rep.get(key)) is not str or rep.get(key) != snap[key]:
            return False, f"verdict_report.{key} differs from the receipt", None
    if A._integral(rep.get("has_signed_exec_witness")) != has_w:
        return False, "verdict_report.has_signed_exec_witness differs from the receipt", None
    bad = _expected_mismatch(
        snap,
        {
            "model_sha256": expected_model_sha256,
            "catalog_sha256": expected_catalog_sha256,
            "native_v5_source_sha256": expected_native_v5_source_sha256,
        },
    )
    if bad:
        return False, bad, None
    ok, msg = _check_signature(snap, _PAYLOAD, expected_pub_hex, "vericull.receipt.v5 (ABI 500)")
    return (True, msg, snap) if ok else (False, msg, None)


def verify_v5_receipt(receipt: dict[str, Any], expected_pub_hex: str, *, expected_model_sha256: str | None = None,
                      expected_catalog_sha256: str | None = None,
                      expected_native_v5_source_sha256: str | None = None, **extra: Any) -> tuple[bool, str]:
    """Strict check of a `vericull.receipt.v5`: exact field set, 64-hex digests, ABI 500, witness
    consistency, a report bound to the same digests, the expected signer and a valid signature.
    The optional pins additionally require the model, catalog and native source digests. Any
    other keyword (a misspelt pin) fails the verification; it is never ignored."""
    ok, msg, _ = verify_v5_receipt_snapshot(
        receipt,
        expected_pub_hex,
        expected_model_sha256=expected_model_sha256,
        expected_catalog_sha256=expected_catalog_sha256,
        expected_native_v5_source_sha256=expected_native_v5_source_sha256,
        **extra,
    )
    return ok, msg


def issue_v5_suite_receipt(service_id: str, payload: Any, seed32: bytes, pub_hex: str, *,
                           router_model: dict[str, Any], pattern_catalog: list[Any],
                           model_sha256: str | None = None, catalog_sha256: str | None = None,
                           native_v5_source_sha256: Any = _OMITTED, **extra: Any) -> dict[str, Any]:
    """Run the Suite service on `payload` here and sign a `vericull.suite-receipt.v5` binding
    ABI 500, the request digest and the digests of the trusted model and catalog. Only the
    `audit` service is issued, and only through the strict ABI 500 gate `run_audit_gate_v5`
    (LIM-12: exact micro-dollars, a numeric amount above 2^33 raises VERICULL_E_PRECISION_LOSS);
    the v4 gate and the v4 issuer are never called. Any other service id is refused before
    anything is evaluated or signed. The schema has no native source digest (the gate runs no
    native code), so a `native_v5_source_sha256` argument is refused whenever it is passed, even
    as None; so is any keyword outside this signature. The payload, model and catalog are
    snapshotted first, and the model and catalog must pass `validate_v5_trust_artifacts` before
    they are hashed or anything is signed. Identical to `issueV5SuiteReceipt`."""
    from .suite import run_audit_gate_v5, suite_input_sha256

    if not isinstance(service_id, str) or service_id != "audit":
        raise ValueError(f"VC-R02 violation: vericull.suite-receipt.v5 issuance supports the audit service only, not {service_id!r}")
    if native_v5_source_sha256 is not _OMITTED:
        raise ValueError(_SUITE_NO_NATIVE)
    if extra:
        raise ValueError(_unexpected(extra, "option"))
    payload = A.snapshot_json(payload, max_nodes=65536, max_list_len=4096, max_dict_keys=1024,
                              max_text_bytes=A.MAX_JSON_TEXT_BYTES, what="suite payload")
    router_model, pattern_catalog = A.snapshot_model(router_model), A.snapshot_catalog(pattern_catalog)
    A.validate_v5_trust_artifacts(router_model, pattern_catalog)
    m_sha = _bound_digest("model_sha256", K.model_trees_sha256(router_model), model_sha256)
    c_sha = _bound_digest("catalog_sha256", K.pattern_catalog_sha256(pattern_catalog), catalog_sha256)
    result = run_audit_gate_v5(payload)
    doc = {
        "schema": V.SUITE_RECEIPT_V5_SCHEMA, "abi_version": 500, "service": service_id,
        "input_sha256": suite_input_sha256(service_id, payload), "model_sha256": m_sha,
        "catalog_sha256": c_sha, "result": result,
    }
    return _sign(doc, _SUITE_PAYLOAD, seed32, pub_hex)


def verify_v5_suite_receipt(receipt: dict[str, Any], expected_pub_hex: str, *, expected_model_sha256: str | None = None,
                            expected_catalog_sha256: str | None = None,
                            expected_native_v5_source_sha256: Any = _OMITTED, **extra: Any) -> tuple[bool, str]:
    """Strict check of a `vericull.suite-receipt.v5`. The schema carries no native source
    digest, so a native pin cannot be checked: passing one (even None) fails the verification,
    as does any keyword outside this signature. All checks run on one snapshot of the receipt."""
    from .suite import SUITE_SERVICES

    if expected_native_v5_source_sha256 is not _OMITTED:
        return False, _SUITE_NO_NATIVE
    receipt, bad = _frozen_receipt(receipt, extra)
    if not bad:
        bad = _check_envelope(receipt, V.SUITE_RECEIPT_V5_SCHEMA, _SUITE_PAYLOAD, ("input_sha256", "model_sha256", "catalog_sha256"))
    if bad:
        return False, bad
    if type(receipt["service"]) is not str or receipt["service"] not in SUITE_SERVICES:
        return False, "Unknown suite receipt service"
    bad = _expected_mismatch(receipt, {"model_sha256": expected_model_sha256, "catalog_sha256": expected_catalog_sha256})
    if bad:
        return False, bad
    return _check_signature(receipt, _SUITE_PAYLOAD, expected_pub_hex, f"vericull.suite-receipt.v5 [{receipt['service']}]")
