#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull.family_gates — Deterministic Vericull v5 Security-by-Business Gates.

Implements the 7 RISCON Labs domain security gates with bit-exact Python <-> JS parity
(`src/family-gates.js`) and Ed25519-signed `vericull.family-gate-receipt.v5` receipts:
  1. pro-se         — Hearing transcript hash chain, role-scope isolation, verbatim citation lock, watermark
  2. aegis          — Guardrail-bound run receipt, zero-egress containment, synthetic mark, rule ledger, station binary match
  3. wstiger        — Pre-outcome time seal, prod==tested build hash, isolated-lab allowlist, secret scanner, renewal
  4. testied        — External independent TSA seal, history-rewrite detection, algorithm renewal chain, archive parity
  5. apostolus      — Pre-view data lock, AST/static audit-vs-solver separation, output replay parity, data confinement
  6. riscon-account — Session cookie flags/scope, cross-site security header baseline, external script SRI pinning
  7. corvel         — Delivered==verified RTL hash, zero undocumented logic, customer workload confinement, prover binding
"""
from __future__ import annotations

import ast
import base64
import datetime
import hashlib
import ipaddress
import re
from typing import Any
from urllib.parse import urljoin, urlsplit

from . import core as K

FAMILY_GATE_RECEIPT_V5_SCHEMA = "vericull.family-gate-receipt.v5"
FAMILY_GATE_RECEIPT_V5_DOMAIN = "VERICULL-FAMILY-GATE-V5\n"
FAMILY_GATE_INPUT_V5_DOMAIN = "VERICULL-FAMILY-GATE-INPUT-V5\n"

FAMILY_BUSINESSES: tuple[str, ...] = (
    "pro-se",
    "aegis",
    "wstiger",
    "testied",
    "apostolus",
    "riscon-account",
    "corvel",
)

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_ISO_UTC_RE = re.compile(r"\A(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z\Z", re.ASCII)
_SRI_RE = re.compile(r"\A(sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})\Z", re.ASCII)
_SRI_BYTES = {"sha256": 32, "sha384": 48, "sha512": 64}
_HSTS_MAX_AGE_RE = re.compile(r"(?:\A|;[ \t\r\n\f\v]*)max-age=([0-9]+)(?:[ \t\r\n\f\v]*;|\Z)", re.IGNORECASE | re.ASCII)
_URL_SCHEME_PREFIX_RE = re.compile(r"\A([A-Za-z][A-Za-z0-9+.-]*):(.*)\Z", re.DOTALL | re.ASCII)
_WHATWG_SPECIAL_SCHEMES = frozenset({"http", "https", "ws", "wss", "ftp", "file"})
_HOSTNAME_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z", re.ASCII)
_IPV4_STRICT_RE = re.compile(r"\A(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\Z", re.ASCII)

_PROSE_VALID_ROLES = frozenset({"judge", "prosecutor", "defense", "clerk", "witness", "amicus"})
_TESTIED_STRONG_ALGS = frozenset({"ed25519", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "sha256", "sha3-256", "sha512"})
_TESTIED_RETIRING_ALGS = frozenset({"rsa-2048", "ecdsa-p256", "sha1"})
_APOSTOLUS_FORBIDDEN_DYN_CALLS = frozenset(
    {"__import__", "eval", "exec", "compile", "__builtins__", "__loader__", "globals", "locals", "vars", "getattr"}
)
_APOSTOLUS_FORBIDDEN_DYN_MODS = frozenset({"importlib", "runpy", "subprocess", "ctypes", "builtins"})
# Stable cross-runtime stdlib allowlist so Python AST and JS parser agree identically.
_APOSTOLUS_SAFE_STDLIB = frozenset(
    {
        "__future__", "abc", "argparse", "array", "ast", "base64", "bisect", "calendar",
        "collections", "contextlib", "copy", "csv", "dataclasses", "datetime", "decimal",
        "difflib", "enum", "errno", "fnmatch", "fractions", "functools", "gzip", "hashlib",
        "heapq", "hmac", "html", "io", "ipaddress", "itertools", "json", "logging", "math",
        "numbers", "operator", "os", "pathlib", "pprint", "queue", "random", "re", "secrets",
        "shutil", "signal", "socket", "sqlite3", "stat", "statistics", "string", "struct",
        "sys", "tarfile", "tempfile", "textwrap", "threading", "time", "traceback", "typing",
        "unicodedata", "unittest", "urllib", "uuid", "warnings", "xml", "zipfile", "zlib",
    }
)

_WSTIGER_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b")),
    ("api_sk_key", re.compile(r"\bsk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    (
        "exchange_or_account_secret",
        re.compile(
            r"(?i)\b(?:BINANCE|COINBASE|UPBIT|BITHUMB|KIS|ALPACA|BROKER|EXCHANGE|ACCOUNT)"
            r"_(?:API_)?(?:SECRET|PRIVATE_KEY|APP_SECRET|ACCESS_SECRET)\s*[:=]\s*['\"]?[A-Za-z0-9/+=_-]{12,}"
        ),
    ),
)

_RECEIPT_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "abi_version",
        "business",
        "input_sha256",
        "result",
        "is_human_approval",
        "human_auditor_decision",
        "receipt_sha256",
        "signer_pubkey_hex",
        "ed25519_signature_hex",
    }
)


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _req_str(val: Any, field: str, max_len: int = 256) -> str:
    if not isinstance(val, str) or not val.strip() or len(val) > max_len:
        raise ValueError(f"{field} must be a non-empty string (1..{max_len} chars)")
    return val


def _req_bool(val: Any, field: str) -> bool:
    if not isinstance(val, bool):
        raise ValueError(f"{field} must be a boolean")
    return val


_MAX_SAFE_INT = (1 << 53) - 1


def _req_int(val: Any, field: str, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{field} must be an integer in {lo}..{hi}")
    if isinstance(val, float):
        if val != val or abs(val) == float("inf") or not val.is_integer():
            raise ValueError(f"{field} must be an integer in {lo}..{hi}")
        val = int(val)
    if abs(val) > _MAX_SAFE_INT or val < lo or val > hi:
        raise ValueError(f"{field} must be an integer in {lo}..{hi}")
    return val


def _req_hex64(val: Any, field: str) -> str:
    if not isinstance(val, str) or not _HEX64_RE.fullmatch(val):
        raise ValueError(f"{field} must be 64 lowercase hex characters")
    return val


def _parse_iso_utc_epoch(raw: Any, field: str) -> int:
    if not isinstance(raw, str):
        raise ValueError(f"{field} must be an ISO-8601 UTC timestamp string (YYYY-MM-DDTHH:MM:SSZ)")
    m = _ISO_UTC_RE.fullmatch(raw)
    if not m:
        raise ValueError(f"{field} must match YYYY-MM-DDTHH:MM:SSZ")
    y, mo, d, h, mi, s = (int(g) for g in m.groups())
    try:
        dt = datetime.datetime(y, mo, d, h, mi, s, tzinfo=datetime.timezone.utc)
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid calendar UTC timestamp: {exc}") from None
    return int(dt.timestamp())


def _reject_extra_keys(obj: dict[str, Any], allowed: frozenset[str], label: str) -> None:
    extra = sorted(set(obj.keys()) - allowed)
    if extra:
        raise ValueError(f"{label} has unexpected fields: {extra}")


def _verify_hash_chain(
    entries: Any,
    *,
    domain: str,
    payload_field: str,
    label: str,
    extra_hash_fields: tuple[str, ...] = (),
) -> tuple[bool, str, str]:
    """Verify strictly monotonic 1..N hash chain; returns (ok, reason, head_sha256)."""
    if not isinstance(entries, list) or not entries or len(entries) > 256:
        raise ValueError(f"{label} must be a non-empty list of 1..256 entries")
    prev = "0" * 64
    for idx, item in enumerate(entries):
        if not isinstance(item, dict):
            raise ValueError(f"{label}[{idx}] must be an object")
        expected_seq = idx + 1
        seq = _req_int(item.get("seq"), f"{label}[{idx}].seq", 1, 100000)
        p_prev = _req_hex64(item.get("prev_entry_sha256"), f"{label}[{idx}].prev_entry_sha256")
        p_body = _req_hex64(item.get(payload_field), f"{label}[{idx}].{payload_field}")
        claimed = _req_hex64(item.get("entry_sha256"), f"{label}[{idx}].entry_sha256")
        if seq != expected_seq:
            return False, f"seq_discontinuity at index {idx}: got {seq}, expected {expected_seq}", ""
        if p_prev != prev:
            return False, f"prev_entry_sha256_mismatch at seq {seq}", ""
        core: dict[str, Any] = {
            "seq": seq,
            "prev_entry_sha256": p_prev,
            payload_field: p_body,
        }
        for ef in extra_hash_fields:
            if ef not in item:
                raise ValueError(f"{label}[{idx}].{ef} is required")
            core[ef] = item[ef]
        computed = _sha256_str(domain + K.canonical_json(core))
        if computed != claimed:
            return False, f"entry_sha256_mismatch at seq {seq}", ""
        prev = claimed
    return True, "hash_chain_verified", prev


def _finalize_gate(business: str, subject_id: str, checks: list[dict[str, Any]], meta: dict[str, Any]) -> dict[str, Any]:
    passed = sum(1 for c in checks if c["ok"])
    failed = len(checks) - passed
    return {
        "business": business,
        "subject_id": subject_id,
        "attestation_tier": "caller_supplied_claims_mechanically_checked",
        "gate_status": "PASS" if failed == 0 else "FAIL",
        "passed_count": passed,
        "failed_count": failed,
        "total_checks": len(checks),
        "checks": checks,
        "summary": meta,
    }


def _eval_prose(payload: dict[str, Any]) -> dict[str, Any]:
    _reject_extra_keys(
        payload,
        frozenset(
            {
                "hearing_id",
                "roles",
                "transcript_entries",
                "citations",
                "simulated_ruling_marked",
                "case_papers_confined",
                "ntsb_escalation_ready",
            }
        ),
        "pro-se payload",
    )
    hearing_id = _req_str(payload.get("hearing_id"), "hearing_id", 128)
    roles = payload.get("roles")
    if not isinstance(roles, list) or len(roles) < 2 or len(roles) > 16:
        raise ValueError("roles must be a list of 2..16 role objects")

    seen_roles: set[str] = set()
    role_provenance_ok = True
    isolation_leaks: list[str] = []
    for idx, r in enumerate(roles):
        if not isinstance(r, dict):
            raise ValueError(f"roles[{idx}] must be an object")
        _reject_extra_keys(
            r,
            frozenset({"role", "model_id", "model_version", "prompt_sha256", "allowed_scopes", "accessed_scopes"}),
            f"roles[{idx}]",
        )
        rname = _req_str(r.get("role"), f"roles[{idx}].role", 32).lower()
        if rname not in _PROSE_VALID_ROLES or rname in seen_roles:
            raise ValueError(f"roles[{idx}].role '{rname}' invalid or duplicated")
        seen_roles.add(rname)
        _req_str(r.get("model_id"), f"roles[{idx}].model_id", 128)
        _req_str(r.get("model_version"), f"roles[{idx}].model_version", 64)
        psha = _req_hex64(r.get("prompt_sha256"), f"roles[{idx}].prompt_sha256")
        if psha == "0" * 64:
            role_provenance_ok = False
        allowed = r.get("allowed_scopes")
        accessed = r.get("accessed_scopes")
        if not isinstance(allowed, list) or not isinstance(accessed, list):
            raise ValueError(f"roles[{idx}] allowed_scopes and accessed_scopes must be lists of strings")
        if not all(isinstance(s, str) and s.strip() for s in allowed) or not all(
            isinstance(s, str) and s.strip() for s in accessed
        ):
            raise ValueError(f"roles[{idx}] scopes must be non-empty strings")
        extra_scopes = sorted(set(accessed) - set(allowed))
        for sc in extra_scopes:
            isolation_leaks.append(f"{rname}:{sc}")

    entries = payload.get("transcript_entries")
    if isinstance(entries, list):
        for idx, e in enumerate(entries):
            if not isinstance(e, dict):
                raise ValueError(f"transcript_entries[{idx}] must be an object")
            _reject_extra_keys(
                e,
                frozenset({"seq", "role", "prev_entry_sha256", "content_sha256", "entry_sha256"}),
                f"transcript_entries[{idx}]",
            )
            erole = _req_str(e.get("role"), f"transcript_entries[{idx}].role", 32).lower()
            if erole not in seen_roles:
                raise ValueError(f"transcript_entries[{idx}].role '{erole}' not declared in roles")
    chain_ok, chain_reason, head_sha = _verify_hash_chain(
        entries,
        domain="VERICULL-PROSE-ENTRY-V5\n",
        payload_field="content_sha256",
        label="transcript_entries",
        extra_hash_fields=("role",),
    )

    citations = payload.get("citations")
    if not isinstance(citations, list) or len(citations) > 128:
        raise ValueError("citations must be a list of 0..128 objects")
    bad_citations: list[str] = []
    for idx, c in enumerate(citations):
        if not isinstance(c, dict):
            raise ValueError(f"citations[{idx}] must be an object")
        _reject_extra_keys(
            c,
            frozenset({"citation_id", "source_sha256", "quote_present_in_source", "status"}),
            f"citations[{idx}]",
        )
        cid = _req_str(c.get("citation_id"), f"citations[{idx}].citation_id", 64)
        _req_hex64(c.get("source_sha256"), f"citations[{idx}].source_sha256")
        present = _req_bool(c.get("quote_present_in_source"), f"citations[{idx}].quote_present_in_source")
        status = _req_str(c.get("status"), f"citations[{idx}].status", 64)
        if (not present) or status != "VERBATIM_VERIFIED":
            bad_citations.append(f"{cid}:{status}:present={present}")

    sim_marked = _req_bool(payload.get("simulated_ruling_marked"), "simulated_ruling_marked")
    papers_confined = _req_bool(payload.get("case_papers_confined"), "case_papers_confined")
    ntsb_ready = _req_bool(payload.get("ntsb_escalation_ready"), "ntsb_escalation_ready")

    checks = [
        {
            "check_id": "roles_complete_provenance",
            "ok": role_provenance_ok,
            "detail": f"roles={len(roles)}",
        },
        {
            "check_id": "role_confidential_isolation",
            "ok": len(isolation_leaks) == 0,
            "detail": "zero_cross_role_leaks" if not isolation_leaks else f"leaks={','.join(isolation_leaks)}",
        },
        {
            "check_id": "transcript_hash_chain_intact",
            "ok": chain_ok,
            "detail": f"{chain_reason} head={head_sha[:16]}" if chain_ok else chain_reason,
        },
        {
            "check_id": "citations_verbatim_locked",
            "ok": len(bad_citations) == 0,
            "detail": f"verified={len(citations)}" if not bad_citations else f"unverified={','.join(bad_citations)}",
        },
        {
            "check_id": "simulated_ruling_and_case_papers",
            "ok": sim_marked and papers_confined,
            "detail": f"simulated_ruling_marked={sim_marked},case_papers_confined={papers_confined}",
        },
        {
            "check_id": "ntsb_escalation_linked",
            "ok": ntsb_ready,
            "detail": f"ntsb_escalation_ready={ntsb_ready}",
        },
    ]
    return _finalize_gate(
        "pro-se",
        hearing_id,
        checks,
        {"roles_count": len(roles), "transcript_entries": len(entries), "citations_count": len(citations)},
    )


def _eval_aegis(payload: dict[str, Any]) -> dict[str, Any]:
    _reject_extra_keys(
        payload,
        frozenset(
            {
                "exercise_id",
                "operator_id",
                "scenario_id",
                "model_id",
                "guardrail_profile",
                "guardrail_authorization_sha256",
                "containment_proof",
                "synthetic_marked",
                "scenario_ledger",
                "station_binary_sha256",
                "released_binary_sha256",
                "ntsb_after_action_linked",
            }
        ),
        "aegis payload",
    )
    ex_id = _req_str(payload.get("exercise_id"), "exercise_id", 128)
    op_id = _req_str(payload.get("operator_id"), "operator_id", 128)
    _req_str(payload.get("scenario_id"), "scenario_id", 128)
    _req_str(payload.get("model_id"), "model_id", 128)
    gp = _req_str(payload.get("guardrail_profile"), "guardrail_profile", 64)
    auth_sha = _req_hex64(payload.get("guardrail_authorization_sha256"), "guardrail_authorization_sha256")
    accountability_ok = (op_id.strip().lower() != "anonymous") and (auth_sha != "0" * 64)

    cp = payload.get("containment_proof")
    if not isinstance(cp, dict):
        raise ValueError("containment_proof must be an object")
    _reject_extra_keys(cp, frozenset({"zero_egress_verified", "sandbox_backend", "probe_signal"}), "containment_proof")
    ze_ok = _req_bool(cp.get("zero_egress_verified"), "containment_proof.zero_egress_verified")
    sb = _req_str(cp.get("sandbox_backend"), "containment_proof.sandbox_backend", 128)
    ps = _req_str(cp.get("probe_signal"), "containment_proof.probe_signal", 256)
    containment_ok = ze_ok and ("zero_egress" in sb) and bool(ps)

    synth_ok = _req_bool(payload.get("synthetic_marked"), "synthetic_marked")

    ledger = payload.get("scenario_ledger")
    if isinstance(ledger, list):
        for idx, item in enumerate(ledger):
            if not isinstance(item, dict):
                raise ValueError(f"scenario_ledger[{idx}] must be an object")
            _reject_extra_keys(
                item,
                frozenset({"seq", "prev_entry_sha256", "rule_sha256", "entry_sha256"}),
                f"scenario_ledger[{idx}]",
            )
    chain_ok, chain_reason, head_sha = _verify_hash_chain(
        ledger,
        domain="VERICULL-AEGIS-LEDGER-V5\n",
        payload_field="rule_sha256",
        label="scenario_ledger",
    )

    st_sha = _req_hex64(payload.get("station_binary_sha256"), "station_binary_sha256")
    rel_sha = _req_hex64(payload.get("released_binary_sha256"), "released_binary_sha256")
    bin_ok = st_sha == rel_sha
    ntsb_ok = _req_bool(payload.get("ntsb_after_action_linked"), "ntsb_after_action_linked")

    checks = [
        {"check_id": "run_receipt_accountability", "ok": accountability_ok, "detail": f"guardrail_profile={gp}"},
        {"check_id": "exercise_zero_egress_contained", "ok": containment_ok, "detail": f"backend={sb},verified={ze_ok}"},
        {"check_id": "synthetic_material_marked", "ok": synth_ok, "detail": f"synthetic_marked={synth_ok}"},
        {
            "check_id": "scenario_rule_ledger_intact",
            "ok": chain_ok,
            "detail": f"{chain_reason} head={head_sha[:16]}" if chain_ok else chain_reason,
        },
        {
            "check_id": "receiving_station_binary_match",
            "ok": bin_ok,
            "detail": "binary_digest_match" if bin_ok else "station_binary_sha256_mismatch",
        },
        {"check_id": "ntsb_after_action_ready", "ok": ntsb_ok, "detail": f"ntsb_after_action_linked={ntsb_ok}"},
    ]
    return _finalize_gate("aegis", ex_id, checks, {"ledger_entries": len(ledger), "guardrail_profile": gp})


def _is_isolated_lab_target(host: str) -> bool:
    """Explicit shared lab target allowlist (identical IPv4/IPv6 CIDR table in Python and JS)."""
    h = host.strip().lower()
    if not h or "://" in h or "/" in h or len(h) > 253:
        return False
    if h == "localhost":
        return True
    if _HOSTNAME_RE.fullmatch(h) and h.endswith((".lab", ".internal", ".local", ".test", ".example")):
        return True
    m4 = _IPV4_STRICT_RE.fullmatch(h)
    if m4:
        octs = [int(g) for g in m4.groups()]
        if any(o > 255 for o in octs):
            return False
        a, b, c, _d = octs
        if a == 10 or a == 127:
            return True
        if a == 169 and b == 254:
            return True
        if a == 172 and 16 <= b <= 31:
            return True
        if a == 192 and b == 168:
            return True
        if (a == 192 and b == 0 and c == 2) or (a == 198 and b == 51 and c == 100) or (a == 203 and b == 0 and c == 113):
            return True
        return False
    if ":" in h:
        if "%" in h:
            return False
        try:
            ip6 = ipaddress.IPv6Address(h)
        except ValueError:
            return False
        raw = ip6.packed
        g0 = (raw[0] << 8) | raw[1]
        g1 = (raw[2] << 8) | raw[3]
        if ip6 == ipaddress.IPv6Address("::1"):
            return True
        if (g0 & 0xFE00) == 0xFC00:  # fc00::/7 ULA
            return True
        if (g0 & 0xFFC0) == 0xFE80:  # fe80::/10 link-local
            return True
        if g0 == 0x2001 and g1 == 0x0DB8:  # 2001:db8::/32 documentation
            return True
        return False
    return False


def _eval_wstiger(payload: dict[str, Any]) -> dict[str, Any]:
    _reject_extra_keys(
        payload,
        frozenset(
            {
                "judgment_id",
                "sealed_at_utc",
                "outcome_at_utc",
                "external_anchor_ref",
                "ledger_entries",
                "prod_build_sha256",
                "tested_build_sha256",
                "lab_research",
                "scanned_artifacts",
                "renewal_chain_ready",
            }
        ),
        "wstiger payload",
    )
    jid = _req_str(payload.get("judgment_id"), "judgment_id", 128)
    sealed_ep = _parse_iso_utc_epoch(payload.get("sealed_at_utc"), "sealed_at_utc")
    outcome_ep = _parse_iso_utc_epoch(payload.get("outcome_at_utc"), "outcome_at_utc")
    anchor_ref = _req_str(payload.get("external_anchor_ref"), "external_anchor_ref", 128)
    pre_outcome_ok = sealed_ep < outcome_ep

    entries = payload.get("ledger_entries")
    if isinstance(entries, list):
        for idx, item in enumerate(entries):
            if not isinstance(item, dict):
                raise ValueError(f"ledger_entries[{idx}] must be an object")
            _reject_extra_keys(
                item,
                frozenset({"seq", "prev_entry_sha256", "payload_sha256", "entry_sha256"}),
                f"ledger_entries[{idx}]",
            )
    chain_ok, chain_reason, head_sha = _verify_hash_chain(
        entries,
        domain="VERICULL-WSTIGER-LEDGER-V5\n",
        payload_field="payload_sha256",
        label="ledger_entries",
    )

    prod_sha = _req_hex64(payload.get("prod_build_sha256"), "prod_build_sha256")
    test_sha = _req_hex64(payload.get("tested_build_sha256"), "tested_build_sha256")
    build_ok = prod_sha == test_sha

    lab = payload.get("lab_research")
    if not isinstance(lab, dict):
        raise ValueError("lab_research must be an object")
    _reject_extra_keys(
        lab,
        frozenset({"isolated_lab", "owned_targets_only", "authorization_ref", "target_hosts"}),
        "lab_research",
    )
    iso_lab = _req_bool(lab.get("isolated_lab"), "lab_research.isolated_lab")
    owned_only = _req_bool(lab.get("owned_targets_only"), "lab_research.owned_targets_only")
    auth_ref = _req_str(lab.get("authorization_ref"), "lab_research.authorization_ref", 128)
    targets = lab.get("target_hosts")
    if not isinstance(targets, list) or len(targets) > 64:
        raise ValueError("lab_research.target_hosts must be a list of 0..64 host strings")
    disallowed_targets: list[str] = []
    for idx, t in enumerate(targets):
        ts = _req_str(t, f"lab_research.target_hosts[{idx}]", 128)
        if not _is_isolated_lab_target(ts):
            disallowed_targets.append(ts)
    lab_ok = iso_lab and owned_only and bool(auth_ref) and (len(disallowed_targets) == 0)

    artifacts = payload.get("scanned_artifacts")
    if not isinstance(artifacts, list) or len(artifacts) > 64:
        raise ValueError("scanned_artifacts must be a list of 0..64 objects")
    secret_hits: list[str] = []
    for idx, art in enumerate(artifacts):
        if not isinstance(art, dict):
            raise ValueError(f"scanned_artifacts[{idx}] must be an object")
        _reject_extra_keys(art, frozenset({"path", "content"}), f"scanned_artifacts[{idx}]")
        apath = _req_str(art.get("path"), f"scanned_artifacts[{idx}].path", 128)
        content = art.get("content")
        if not isinstance(content, str) or len(content) > 262144:
            raise ValueError(f"scanned_artifacts[{idx}].content must be a string (<=256 KiB)")
        for rule_id, rx in _WSTIGER_SECRET_RULES:
            if rx.search(content):
                secret_hits.append(f"{apath}:{rule_id}")

    renewal_ok = _req_bool(payload.get("renewal_chain_ready"), "renewal_chain_ready")

    checks = [
        {
            "check_id": "pre_outcome_time_seal",
            "ok": pre_outcome_ok,
            "detail": f"lead_sec={outcome_ep - sealed_ep},anchor={anchor_ref}",
        },
        {
            "check_id": "judgment_ledger_intact",
            "ok": chain_ok,
            "detail": f"{chain_reason} head={head_sha[:16]}" if chain_ok else chain_reason,
        },
        {
            "check_id": "prod_equals_tested_build",
            "ok": build_ok,
            "detail": "build_digest_match" if build_ok else "prod_vs_tested_mismatch",
        },
        {
            "check_id": "lab_containment_and_target_scope",
            "ok": lab_ok,
            "detail": "isolated_lab_verified" if lab_ok else f"disallowed_targets={','.join(disallowed_targets)},iso={iso_lab},owned={owned_only}",
        },
        {
            "check_id": "zero_account_or_exchange_secrets",
            "ok": len(secret_hits) == 0,
            "detail": f"scanned={len(artifacts)},hits=0" if not secret_hits else f"secret_hits={','.join(secret_hits)}",
        },
        {"check_id": "signature_renewal_supported", "ok": renewal_ok, "detail": f"renewal_chain_ready={renewal_ok}"},
    ]
    return _finalize_gate("wstiger", jid, checks, {"artifacts_scanned": len(artifacts), "targets_checked": len(targets)})


def _eval_testied(payload: dict[str, Any]) -> dict[str, Any]:
    _reject_extra_keys(
        payload,
        frozenset(
            {
                "record_id",
                "tsa_seal",
                "prior_head",
                "seal_chain",
                "archive_copies",
                "expected_archive_sha256",
                "verifier_artifact_sha256",
                "verifier_version",
            }
        ),
        "testied payload",
    )
    rid = _req_str(payload.get("record_id"), "record_id", 128)
    tsa = payload.get("tsa_seal")
    if not isinstance(tsa, dict):
        raise ValueError("tsa_seal must be an object")
    _reject_extra_keys(tsa, frozenset({"tsa_authority", "tsa_independent_of_owner", "sealed_at_utc", "token_sha256"}), "tsa_seal")
    tsa_auth = _req_str(tsa.get("tsa_authority"), "tsa_seal.tsa_authority", 128)
    tsa_indep = _req_bool(tsa.get("tsa_independent_of_owner"), "tsa_seal.tsa_independent_of_owner")
    _parse_iso_utc_epoch(tsa.get("sealed_at_utc"), "tsa_seal.sealed_at_utc")
    _req_hex64(tsa.get("token_sha256"), "tsa_seal.token_sha256")

    chain = payload.get("seal_chain")
    if not isinstance(chain, list) or not chain or len(chain) > 256:
        raise ValueError("seal_chain must be a non-empty list of 1..256 entries")
    prev_ts = -1
    algs_seen: list[str] = []
    for idx, item in enumerate(chain):
        if not isinstance(item, dict):
            raise ValueError(f"seal_chain[{idx}] must be an object")
        _reject_extra_keys(
            item,
            frozenset({"seq", "prev_entry_sha256", "record_sha256", "algorithm", "renewed_at_utc", "entry_sha256"}),
            f"seal_chain[{idx}]",
        )
        alg = _req_str(item.get("algorithm"), f"seal_chain[{idx}].algorithm", 32).lower()
        if alg not in _TESTIED_STRONG_ALGS and alg not in _TESTIED_RETIRING_ALGS:
            raise ValueError(f"seal_chain[{idx}].algorithm '{alg}' is not recognized")
        algs_seen.append(alg)
        ts_ep = _parse_iso_utc_epoch(item.get("renewed_at_utc"), f"seal_chain[{idx}].renewed_at_utc")
        if prev_ts > ts_ep:
            raise ValueError(f"seal_chain[{idx}].renewed_at_utc moves backwards in time")
        prev_ts = ts_ep

    chain_ok, chain_reason, head_sha = _verify_hash_chain(
        chain,
        domain="VERICULL-TESTIED-SEAL-V5\n",
        payload_field="record_sha256",
        label="seal_chain",
        extra_hash_fields=("algorithm", "renewed_at_utc"),
    )

    prior_head = payload.get("prior_head")
    if prior_head is None:
        if len(chain) == 1:
            prior_ok = True
            prior_detail = "genesis_single_entry"
        else:
            prior_ok = False
            prior_detail = "prior_head_required_for_multi_entry_chain"
    else:
        prior_ok = True
        if not isinstance(prior_head, dict):
            raise ValueError("prior_head must be an object or null")
        _reject_extra_keys(prior_head, frozenset({"seq", "entry_sha256"}), "prior_head")
        p_seq = _req_int(prior_head.get("seq"), "prior_head.seq", 1, 100000)
        p_sha = _req_hex64(prior_head.get("entry_sha256"), "prior_head.entry_sha256")
        if p_seq > len(chain):
            prior_ok = False
            prior_detail = f"history_truncated: prior_seq={p_seq} > chain_len={len(chain)}"
        elif chain[p_seq - 1]["entry_sha256"] != p_sha:
            prior_ok = False
            prior_detail = f"history_rewrite_detected at seq={p_seq}"
        else:
            prior_detail = f"prefix_preserved_through_seq={p_seq}"

    # Tip algorithm must be strong (any retiring earlier algorithm must have been renewed to a strong algorithm).
    alg_renewal_ok = chain_ok and (algs_seen[-1] in _TESTIED_STRONG_ALGS)

    copies = payload.get("archive_copies")
    exp_arch = _req_hex64(payload.get("expected_archive_sha256"), "expected_archive_sha256")
    if not isinstance(copies, list) or len(copies) > 32:
        raise ValueError("archive_copies must be a list of 0..32 objects")
    copy_ids: set[str] = set()
    mismatched_copies: list[str] = []
    for idx, cp in enumerate(copies):
        if not isinstance(cp, dict):
            raise ValueError(f"archive_copies[{idx}] must be an object")
        _reject_extra_keys(cp, frozenset({"copy_id", "archive_sha256"}), f"archive_copies[{idx}]")
        cid = _req_str(cp.get("copy_id"), f"archive_copies[{idx}].copy_id", 64)
        csha = _req_hex64(cp.get("archive_sha256"), f"archive_copies[{idx}].archive_sha256")
        if cid in copy_ids:
            raise ValueError(f"duplicate archive_copies copy_id '{cid}'")
        copy_ids.add(cid)
        if csha != exp_arch:
            mismatched_copies.append(cid)
    archive_ok = len(copies) >= 2 and len(mismatched_copies) == 0

    ver_sha = _req_hex64(payload.get("verifier_artifact_sha256"), "verifier_artifact_sha256")
    ver_ver = _req_str(payload.get("verifier_version"), "verifier_version", 64)
    verifier_ok = (ver_sha != "0" * 64) and ver_ver.startswith("vericull-v")

    checks = [
        {"check_id": "independent_external_tsa", "ok": tsa_indep, "detail": f"tsa={tsa_auth},independent={tsa_indep}"},
        {
            "check_id": "no_history_rewrite",
            "ok": chain_ok and prior_ok,
            "detail": f"{chain_reason};{prior_detail}",
        },
        {
            "check_id": "algorithm_renewal_chain_intact",
            "ok": alg_renewal_ok,
            "detail": f"tip_alg={algs_seen[-1]},depth={len(chain)}",
        },
        {
            "check_id": "multi_copy_archive_parity",
            "ok": archive_ok,
            "detail": f"copies={len(copies)},mismatched={len(mismatched_copies)}",
        },
        {
            "check_id": "historical_verifier_preserved",
            "ok": verifier_ok,
            "detail": f"version={ver_ver},sha={ver_sha[:16]}",
        },
    ]
    return _finalize_gate("testied", rid, checks, {"chain_depth": len(chain), "archive_copies": len(copies)})


_APOSTOLUS_FORBIDDEN_DYN_ATTRS = frozenset({"__builtins__", "__loader__", "__subclasses__"})


def extract_apostolus_ast_summary(source: str) -> dict[str, Any]:
    """Parse Python source with stdlib `ast.parse` into a canonical cross-runtime AST summary."""
    if not isinstance(source, str) or len(source) > 262144:
        raise ValueError("source must be a string (<=256 KiB)")
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise ValueError(f"syntax_error:L{exc.lineno}") from None

    imports: list[dict[str, str]] = []
    forbidden_refs: set[str] = set()

    def _targets(node: ast.AST) -> list[str]:
        out: list[str] = []
        if isinstance(node, ast.Import):
            for al in node.names:
                out.append(al.name)
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * node.level
            if node.module:
                out.append(f"{prefix}{node.module}")
            else:
                for al in node.names:
                    out.append(f"{prefix}{al.name}")
        return out

    def _visit(node: ast.AST, func_stack: list[str]) -> None:
        cur_fn = func_stack[-1] if func_stack else "<module>"
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for tgt in _targets(node):
                imports.append({"scope": cur_fn, "target": tgt})
        elif isinstance(node, ast.Call):
            fn_name: str | None = None
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            if fn_name in _APOSTOLUS_FORBIDDEN_DYN_CALLS:
                forbidden_refs.add(f"forbidden_dynamic_call:{fn_name}")
        elif isinstance(node, ast.Name):
            if node.id in _APOSTOLUS_FORBIDDEN_DYN_CALLS:
                forbidden_refs.add(f"forbidden_dynamic_ref:{node.id}")
        elif isinstance(node, ast.Attribute):
            if (
                isinstance(node.value, ast.Name)
                and node.value.id == "sys"
                and node.attr == "modules"
            ):
                forbidden_refs.add("forbidden_dynamic_attr:sys.modules")
            elif node.attr in _APOSTOLUS_FORBIDDEN_DYN_ATTRS:
                forbidden_refs.add(f"forbidden_dynamic_attr:{node.attr}")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_stack.append(node.name)
            for child in ast.iter_child_nodes(node):
                _visit(child, func_stack)
            func_stack.pop()
        else:
            for child in ast.iter_child_nodes(node):
                _visit(child, func_stack)

    _visit(tree, [])
    uniq_imports = sorted({(it["scope"], it["target"]) for it in imports})
    return {
        "source_sha256": _sha256_str(source),
        "imports": [{"scope": s, "target": t} for s, t in uniq_imports],
        "forbidden_refs": sorted(forbidden_refs),
    }


def _eval_apostolus_ast_summary(
    summary: dict[str, Any],
    allowed_top: set[str],
    allowed_scoped: dict[str, set[str]],
    label: str,
) -> list[str]:
    if not isinstance(summary, dict):
        raise ValueError(f"{label} must be an object")
    _reject_extra_keys(summary, frozenset({"source_sha256", "imports", "forbidden_refs"}), label)
    _req_hex64(summary.get("source_sha256"), f"{label}.source_sha256")
    imps = summary.get("imports")
    if not isinstance(imps, list) or len(imps) > 512:
        raise ValueError(f"{label}.imports must be a list of 0..512 objects")
    frefs = summary.get("forbidden_refs")
    if not isinstance(frefs, list) or len(frefs) > 128 or not all(isinstance(x, str) and x.strip() for x in frefs):
        raise ValueError(f"{label}.forbidden_refs must be a list of 0..128 strings")
    violations: list[str] = list(frefs)
    for j, imp in enumerate(imps):
        if not isinstance(imp, dict):
            raise ValueError(f"{label}.imports[{j}] must be an object")
        _reject_extra_keys(imp, frozenset({"scope", "target"}), f"{label}.imports[{j}]")
        scope = _req_str(imp.get("scope"), f"{label}.imports[{j}].scope", 128)
        tgt = _req_str(imp.get("target"), f"{label}.imports[{j}].target", 256)
        top = tgt.lstrip(".").split(".", 1)[0]
        if not tgt.startswith(".") and top in _APOSTOLUS_FORBIDDEN_DYN_MODS:
            violations.append(f"forbidden_dynamic_module:{tgt}")
        elif not tgt.startswith(".") and top in _APOSTOLUS_SAFE_STDLIB:
            pass
        elif scope == "<module>":
            if tgt not in allowed_top:
                violations.append(f"undeclared_import:{tgt}@<module>")
        else:
            if tgt not in allowed_scoped.get(scope, set()) and tgt not in allowed_top:
                violations.append(f"undeclared_import:{tgt}@{scope}")
    return sorted(set(violations))


def _inspect_python_audit_source(
    source: str,
    allowed_top: set[str],
    allowed_scoped: dict[str, set[str]],
) -> list[str]:
    """AST-based audit-vs-solver separation verifier matching APOSTOLUS semantics."""
    try:
        summary = extract_apostolus_ast_summary(source)
    except ValueError as exc:
        msg = str(exc)
        if msg.startswith("syntax_error:"):
            return [msg]
        raise
    return _eval_apostolus_ast_summary(summary, allowed_top, allowed_scoped, "ast_summary")


def _eval_apostolus(payload: dict[str, Any]) -> dict[str, Any]:
    _reject_extra_keys(
        payload,
        frozenset({"study_id", "data_lock", "audit_modules", "output_replay", "controlled_data_confined"}),
        "apostolus payload",
    )
    sid = _req_str(payload.get("study_id"), "study_id", 128)
    dl = payload.get("data_lock")
    if not isinstance(dl, dict):
        raise ValueError("data_lock must be an object")
    _reject_extra_keys(dl, frozenset({"locked_at_utc", "first_viewed_at_utc", "dataset_sha256"}), "data_lock")
    lock_ep = _parse_iso_utc_epoch(dl.get("locked_at_utc"), "data_lock.locked_at_utc")
    view_ep = _parse_iso_utc_epoch(dl.get("first_viewed_at_utc"), "data_lock.first_viewed_at_utc")
    _req_hex64(dl.get("dataset_sha256"), "data_lock.dataset_sha256")
    lock_ok = lock_ep < view_ep

    mods = payload.get("audit_modules")
    if not isinstance(mods, list) or not mods or len(mods) > 32:
        raise ValueError("audit_modules must be a non-empty list of 1..32 objects")
    sep_violations: list[str] = []
    for idx, m in enumerate(mods):
        if not isinstance(m, dict):
            raise ValueError(f"audit_modules[{idx}] must be an object")
        _reject_extra_keys(
            m,
            frozenset({"path", "source", "ast_summary", "allowed_local_module_level", "allowed_local_function_scoped"}),
            f"audit_modules[{idx}]",
        )
        mpath = _req_str(m.get("path"), f"audit_modules[{idx}].path", 128)
        has_src = "source" in m and m["source"] is not None
        has_sum = "ast_summary" in m and m["ast_summary"] is not None
        if has_src == has_sum:
            raise ValueError(f"audit_modules[{idx}] must specify exactly one of 'source' or 'ast_summary'")
        atop_raw = m.get("allowed_local_module_level", [])
        if not isinstance(atop_raw, list) or not all(isinstance(x, str) for x in atop_raw):
            raise ValueError(f"audit_modules[{idx}].allowed_local_module_level must be a list of strings")
        asc_raw = m.get("allowed_local_function_scoped", {})
        if not isinstance(asc_raw, dict) or not all(
            isinstance(k, str) and isinstance(v, list) and all(isinstance(x, str) for x in v)
            for k, v in asc_raw.items()
        ):
            raise ValueError(f"audit_modules[{idx}].allowed_local_function_scoped must map str -> list[str]")
        asc_map = {k: set(v) for k, v in asc_raw.items()}
        if has_src:
            msrc = m["source"]
            if not isinstance(msrc, str) or len(msrc) > 262144:
                raise ValueError(f"audit_modules[{idx}].source must be a string (<=256 KiB)")
            mod_viols = _inspect_python_audit_source(msrc, set(atop_raw), asc_map)
        else:
            mod_viols = _eval_apostolus_ast_summary(
                m["ast_summary"], set(atop_raw), asc_map, f"audit_modules[{idx}].ast_summary"
            )
        for v in mod_viols:
            sep_violations.append(f"{mpath}:{v}")

    rep = payload.get("output_replay")
    if not isinstance(rep, dict):
        raise ValueError("output_replay must be an object")
    _reject_extra_keys(rep, frozenset({"recorded_output_sha256", "replayed_output_sha256"}), "output_replay")
    rec_sha = _req_hex64(rep.get("recorded_output_sha256"), "output_replay.recorded_output_sha256")
    rpl_sha = _req_hex64(rep.get("replayed_output_sha256"), "output_replay.replayed_output_sha256")
    replay_ok = rec_sha == rpl_sha

    confined = _req_bool(payload.get("controlled_data_confined"), "controlled_data_confined")

    checks = [
        {"check_id": "pre_view_data_lock", "ok": lock_ok, "detail": f"lead_sec={view_ep - lock_ep}"},
        {
            "check_id": "audit_solver_ast_separation",
            "ok": len(sep_violations) == 0,
            "detail": f"modules={len(mods)},violations=0" if not sep_violations else f"violations={','.join(sep_violations)}",
        },
        {
            "check_id": "output_replay_hash_parity",
            "ok": replay_ok,
            "detail": "output_digest_match" if replay_ok else "output_replay_mismatch",
        },
        {"check_id": "controlled_data_non_egress", "ok": confined, "detail": f"controlled_data_confined={confined}"},
    ]
    return _finalize_gate("apostolus", sid, checks, {"audit_modules_checked": len(mods), "separation_violations": len(sep_violations)})


def _is_valid_riscon_cookie_domain(raw_domain: str) -> bool:
    dom = raw_domain[1:] if raw_domain.startswith(".") else raw_domain
    if not dom or len(dom) > 253 or not _HOSTNAME_RE.fullmatch(dom):
        return False
    return dom == "risconlabs.com" or dom.endswith(".risconlabs.com")


def _is_valid_sri(integrity: Any) -> bool:
    if not isinstance(integrity, str):
        return False
    m = _SRI_RE.fullmatch(integrity.strip())
    if not m:
        return False
    alg, b64 = m.group(1), m.group(2)
    if len(b64) % 4 != 0:
        return False
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception:
        return False
    if len(raw) != _SRI_BYTES[alg]:
        return False
    return base64.b64encode(raw).decode("ascii") == b64


def _has_ascii_ctrl(s: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s)


def _whatwg_normalize_url(raw: str, base_scheme: str = "") -> str:
    """Align slash/backslash authority normalization with WHATWG URL (`new URL`) for special schemes (Mythos R3/R4 M7)."""
    s = raw.replace("\\", "/")
    if s.startswith("//"):
        rest = s.lstrip("/")
        if not rest or rest[0] in ("?", "#"):
            raise ValueError("empty authority in scheme-relative URL")
        return "//" + rest
    m = _URL_SCHEME_PREFIX_RE.match(s)
    if m:
        sch = m.group(1).lower()
        tail = m.group(2)
        if sch in _WHATWG_SPECIAL_SCHEMES:
            if tail.startswith("//") or not base_scheme or sch != base_scheme:
                rest = tail.lstrip("/")
                if not rest or rest[0] in ("?", "#"):
                    raise ValueError("empty authority in special-scheme URL")
                return f"{sch}://{rest}"
            # Same special scheme with 0 or 1 slash (e.g. `https:/a.js`, `https:a.js`) resolves relative to base in WHATWG URL.
            return tail
    return s


def _classify_script_url(origin: str, src: str) -> tuple[bool, bool]:
    """Return (is_external, is_https_scheme) using WHATWG-aligned normalized URL origin resolution."""
    origin_s = origin.strip(" \t\r\n\f\v")
    src_s = src.strip(" \t\r\n\f\v")
    if not origin_s or not src_s or _has_ascii_ctrl(origin_s) or _has_ascii_ctrl(src_s):
        return True, False
    try:
        # Match WHATWG special-scheme URL resolution: backslash & extra leading slashes in both origin and src (Astra R3 M4 / Mythos R3 M7).
        origin_norm = _whatwg_normalize_url(origin_s, "")
        orig_u = urlsplit(origin_norm)
        orig_scheme = orig_u.scheme.lower()
        orig_host = (orig_u.hostname or "").lower()
        if orig_scheme not in ("http", "https") or not orig_host:
            return True, False
        orig_port = (
            orig_u.port
            if orig_u.port is not None
            else (443 if orig_scheme == "https" else 80)
        )
        src_norm = _whatwg_normalize_url(src_s, orig_scheme)
        resolved = urlsplit(urljoin(origin_norm.rstrip("/") + "/", src_norm))
        res_scheme = resolved.scheme.lower()
        res_host = (resolved.hostname or "").lower()
        res_port = (
            resolved.port
            if resolved.port is not None
            else (443 if res_scheme == "https" else (80 if res_scheme == "http" else -1))
        )
    except ValueError:
        return True, False
    if res_scheme not in ("http", "https") or not res_host:
        return True, False
    same_origin = (res_scheme == orig_scheme) and (res_host == orig_host) and (res_port == orig_port)
    return (not same_origin), (res_scheme == "https")


def _eval_riscon_account(payload: dict[str, Any]) -> dict[str, Any]:
    _reject_extra_keys(payload, frozenset({"audit_id", "session_cookie", "sites"}), "riscon-account payload")
    aid = _req_str(payload.get("audit_id"), "audit_id", 128)

    ck = payload.get("session_cookie")
    if not isinstance(ck, dict):
        raise ValueError("session_cookie must be an object")
    _reject_extra_keys(
        ck,
        frozenset({"name", "http_only", "secure", "same_site", "domain", "path", "max_age_sec"}),
        "session_cookie",
    )
    cname = _req_str(ck.get("name"), "session_cookie.name", 64)
    http_only = _req_bool(ck.get("http_only"), "session_cookie.http_only")
    secure = _req_bool(ck.get("secure"), "session_cookie.secure")
    same_site = _req_str(ck.get("same_site"), "session_cookie.same_site", 16)
    cdomain = _req_str(ck.get("domain"), "session_cookie.domain", 128).lower()
    cpath = _req_str(ck.get("path"), "session_cookie.path", 64)
    max_age = _req_int(ck.get("max_age_sec"), "session_cookie.max_age_sec", 0, 315360000)

    cookie_issues: list[str] = []
    if not http_only:
        cookie_issues.append("missing_HttpOnly")
    if not secure:
        cookie_issues.append("missing_Secure")
    if same_site not in ("Lax", "Strict"):
        cookie_issues.append(f"weak_SameSite={same_site}")
    if cpath != "/":
        cookie_issues.append(f"unexpected_path={cpath}")
    if max_age <= 0 or max_age > 2592000:
        cookie_issues.append(f"max_age_out_of_policy={max_age}")
    if not _is_valid_riscon_cookie_domain(cdomain):
        cookie_issues.append(f"unscoped_domain={cdomain}")

    sites = payload.get("sites")
    if not isinstance(sites, list) or not sites or len(sites) > 64:
        raise ValueError("sites must be a non-empty list of 1..64 objects")

    header_issues: list[str] = []
    script_issues: list[str] = []
    for idx, st in enumerate(sites):
        if not isinstance(st, dict):
            raise ValueError(f"sites[{idx}] must be an object")
        _reject_extra_keys(st, frozenset({"origin", "headers", "scripts"}), f"sites[{idx}]")
        origin = _req_str(st.get("origin"), f"sites[{idx}].origin", 128)
        orig_u = urlsplit(origin.strip())
        if orig_u.scheme.lower() != "https" or not orig_u.hostname:
            header_issues.append(f"{origin}:non_https_origin")
        raw_hdrs = st.get("headers")
        if not isinstance(raw_hdrs, dict):
            raise ValueError(f"sites[{idx}].headers must be an object")
        hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}

        hsts = hdrs.get("strict-transport-security", "")
        m_hsts = _HSTS_MAX_AGE_RE.search(hsts)
        if not m_hsts or int(m_hsts.group(1)) < 15552000:
            header_issues.append(f"{origin}:missing_or_short_hsts")
        csp = hdrs.get("content-security-policy", "").strip()
        if not csp:
            header_issues.append(f"{origin}:missing_csp")
        elif "'unsafe-eval'" in csp.lower():
            header_issues.append(f"{origin}:csp_unsafe_eval")
        if hdrs.get("x-content-type-options", "").strip().lower() != "nosniff":
            header_issues.append(f"{origin}:missing_nosniff")
        if not hdrs.get("referrer-policy", "").strip():
            header_issues.append(f"{origin}:missing_referrer_policy")
        xfo = hdrs.get("x-frame-options", "").strip().upper()
        has_frame_ancestors = "frame-ancestors" in csp.lower()
        if xfo not in ("DENY", "SAMEORIGIN") and not has_frame_ancestors:
            header_issues.append(f"{origin}:missing_clickjacking_guard")

        scripts = st.get("scripts")
        if not isinstance(scripts, list) or len(scripts) > 128:
            raise ValueError(f"sites[{idx}].scripts must be a list of 0..128 objects")
        for s_idx, sc in enumerate(scripts):
            if not isinstance(sc, dict):
                raise ValueError(f"sites[{idx}].scripts[{s_idx}] must be an object")
            _reject_extra_keys(sc, frozenset({"src", "integrity", "same_origin"}), f"sites[{idx}].scripts[{s_idx}]")
            src = _req_str(sc.get("src"), f"sites[{idx}].scripts[{s_idx}].src", 512)
            same_origin = sc.get("same_origin")
            if same_origin is not None and not isinstance(same_origin, bool):
                raise ValueError(f"sites[{idx}].scripts[{s_idx}].same_origin must be boolean")
            is_external, is_https = _classify_script_url(origin, src)
            if is_external:
                if not is_https:
                    script_issues.append(f"{origin}:insecure_script={src}")
                if not _is_valid_sri(sc.get("integrity")):
                    script_issues.append(f"{origin}:unpinned_external_script={src}")

    checks = [
        {
            "check_id": "session_cookie_flags_and_scope",
            "ok": len(cookie_issues) == 0,
            "detail": f"cookie={cname}" if not cookie_issues else f"issues={','.join(cookie_issues)}",
        },
        {
            "check_id": "cross_site_security_headers_baseline",
            "ok": len(header_issues) == 0,
            "detail": f"sites={len(sites)},issues=0" if not header_issues else f"issues={','.join(header_issues)}",
        },
        {
            "check_id": "external_scripts_sri_pinned",
            "ok": len(script_issues) == 0,
            "detail": "all_external_scripts_pinned" if not script_issues else f"issues={','.join(script_issues)}",
        },
    ]
    return _finalize_gate(
        "riscon-account",
        aid,
        checks,
        {"sites_checked": len(sites), "header_issues": len(header_issues), "script_issues": len(script_issues)},
    )


def _eval_corvel(payload: dict[str, Any]) -> dict[str, Any]:
    _reject_extra_keys(
        payload,
        frozenset(
            {
                "delivery_id",
                "module_name",
                "delivered_rtl_sha256",
                "verified_rtl_sha256",
                "rtl_source",
                "spec_modules",
                "delivered_modules",
                "undocumented_logic_count",
                "customer_workload_confined",
                "rtl_prover_receipt_sha256",
            }
        ),
        "corvel payload",
    )
    did = _req_str(payload.get("delivery_id"), "delivery_id", 128)
    mname = _req_str(payload.get("module_name"), "module_name", 128)
    del_sha = _req_hex64(payload.get("delivered_rtl_sha256"), "delivered_rtl_sha256")
    ver_sha = _req_hex64(payload.get("verified_rtl_sha256"), "verified_rtl_sha256")
    src = payload.get("rtl_source")
    src_match = True
    if src is not None:
        if not isinstance(src, str) or len(src) > 1_048_576:
            raise ValueError("rtl_source must be a string (<=1 MiB)")
        src_match = _sha256_str(src) == del_sha
    hash_ok = (del_sha == ver_sha) and src_match

    spec_mods = payload.get("spec_modules")
    del_mods = payload.get("delivered_modules")
    if not isinstance(spec_mods, list) or not spec_mods or not all(isinstance(x, str) and x.strip() for x in spec_mods):
        raise ValueError("spec_modules must be a non-empty list of strings")
    if not isinstance(del_mods, list) or not del_mods or not all(isinstance(x, str) and x.strip() for x in del_mods):
        raise ValueError("delivered_modules must be a non-empty list of strings")
    undoc_cnt = _req_int(payload.get("undocumented_logic_count"), "undocumented_logic_count", 0, 100000)
    extra_mods = sorted(set(del_mods) - set(spec_mods))
    logic_ok = (undoc_cnt == 0) and (len(extra_mods) == 0)

    confined = _req_bool(payload.get("customer_workload_confined"), "customer_workload_confined")
    prover_sha = _req_hex64(payload.get("rtl_prover_receipt_sha256"), "rtl_prover_receipt_sha256")
    prover_ok = (prover_sha != "0" * 64) and (prover_sha != del_sha)

    checks = [
        {
            "check_id": "rtl_hash_matches_verified",
            "ok": hash_ok,
            "detail": f"module={mname},match=true" if hash_ok else f"delivered_eq_verified={del_sha == ver_sha},source_match={src_match}",
        },
        {
            "check_id": "zero_undocumented_logic",
            "ok": logic_ok,
            "detail": "zero_undocumented_modules" if logic_ok else f"undoc_count={undoc_cnt},extra_modules={','.join(extra_mods)}",
        },
        {
            "check_id": "customer_workload_isolated",
            "ok": confined,
            "detail": f"customer_workload_confined={confined}",
        },
        {
            "check_id": "rtl_prover_bound",
            "ok": prover_ok,
            "detail": f"rtl_prover_receipt_sha256={prover_sha[:16]}",
        },
    ]
    return _finalize_gate("corvel", did, checks, {"module_name": mname, "delivered_modules_count": len(del_mods)})


def family_gate_input_sha256(business: str, payload: dict[str, Any]) -> str:
    return _sha256_str(FAMILY_GATE_INPUT_V5_DOMAIN + K.canonical_json({"business": business, "payload": payload}))


def run_family_gate(business: str, payload: Any) -> dict[str, Any]:
    if not isinstance(business, str) or business not in FAMILY_BUSINESSES:
        raise ValueError(f"business must be one of {list(FAMILY_BUSINESSES)}")
    if not isinstance(payload, dict):
        raise ValueError("family-gate payload must be a JSON object")
    if business == "pro-se":
        return _eval_prose(payload)
    if business == "aegis":
        return _eval_aegis(payload)
    if business == "wstiger":
        return _eval_wstiger(payload)
    if business == "testied":
        return _eval_testied(payload)
    if business == "apostolus":
        return _eval_apostolus(payload)
    if business == "riscon-account":
        return _eval_riscon_account(payload)
    return _eval_corvel(payload)


def build_family_gate_receipt_message(core_obj: dict[str, Any]) -> str:
    return FAMILY_GATE_RECEIPT_V5_DOMAIN + K.canonical_json(core_obj)


def issue_family_gate_receipt(
    business: str,
    payload: dict[str, Any],
    seed_bytes: bytes,
    pubkey_hex: str,
) -> dict[str, Any]:
    pub = pubkey_hex.lower()
    if not _HEX64_RE.fullmatch(pub):
        raise ValueError("pubkey_hex must be 64 lowercase hex characters")
    if K.ed25519_pubkey_from_seed(seed_bytes).hex() != pub:
        raise ValueError("signer seed does not match pubkey_hex")
    result = run_family_gate(business, payload)
    in_sha = family_gate_input_sha256(business, payload)
    core = {
        "schema": FAMILY_GATE_RECEIPT_V5_SCHEMA,
        "abi_version": 500,
        "business": business,
        "input_sha256": in_sha,
        "result": result,
        "is_human_approval": False,
        "human_auditor_decision": None,
    }
    msg_bytes = build_family_gate_receipt_message(core).encode("utf-8")
    return {
        **core,
        "receipt_sha256": hashlib.sha256(msg_bytes).hexdigest(),
        "signer_pubkey_hex": pub,
        "ed25519_signature_hex": K.ed25519_sign(seed_bytes, msg_bytes).hex(),
    }


def verify_family_gate_receipt(doc: Any, trusted_pubkey_hex: str) -> tuple[bool, str]:
    if not isinstance(doc, dict):
        return False, "family-gate receipt must be a JSON object"
    extra = sorted(set(doc.keys()) - _RECEIPT_ALLOWED_KEYS)
    if extra:
        return False, f"family-gate receipt has unexpected fields: {extra}"
    missing = sorted(_RECEIPT_ALLOWED_KEYS - set(doc.keys()))
    if missing:
        return False, f"family-gate receipt missing required fields: {missing}"
    if doc["schema"] != FAMILY_GATE_RECEIPT_V5_SCHEMA:
        return False, f"schema must be {FAMILY_GATE_RECEIPT_V5_SCHEMA}"
    if doc["abi_version"] != 500 or isinstance(doc["abi_version"], bool):
        return False, "abi_version must be 500"
    if doc["is_human_approval"] is not False or doc["human_auditor_decision"] is not None:
        return False, "policy violation: is_human_approval must be false and human_auditor_decision must be null"
    if doc.get("business") not in FAMILY_BUSINESSES:
        return False, "unknown family-gate business"
    if not isinstance(doc.get("input_sha256"), str) or not _HEX64_RE.fullmatch(doc["input_sha256"]):
        return False, "invalid input_sha256"
    if not isinstance(doc.get("result"), dict):
        return False, "missing result object"
    if doc["result"].get("business") != doc["business"]:
        return False, "result.business disagrees with envelope business"

    pub = trusted_pubkey_hex.lower()
    if not _HEX64_RE.fullmatch(pub):
        return False, "trusted_pubkey_hex must be 64 lowercase hex characters"
    if str(doc.get("signer_pubkey_hex") or "").lower() != pub:
        return False, "signer_pubkey_hex does not match trusted public key"

    core = {
        "schema": doc["schema"],
        "abi_version": doc["abi_version"],
        "business": doc["business"],
        "input_sha256": doc["input_sha256"],
        "result": doc["result"],
        "is_human_approval": doc["is_human_approval"],
        "human_auditor_decision": doc["human_auditor_decision"],
    }
    try:
        msg_bytes = build_family_gate_receipt_message(core).encode("utf-8")
    except (TypeError, ValueError) as exc:
        return False, f"cannot canonicalize family-gate receipt: {exc}"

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
    return True, f"VERIFIED {FAMILY_GATE_RECEIPT_V5_SCHEMA} business={doc['business']} gate_status={doc['result'].get('gate_status')}"
