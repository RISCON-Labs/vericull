#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull.cli — Unified Zero-Dependency Open-Source CLI for Vericull v4.0.0

Provides 11 deterministic subcommands (`python3 -I` safe, zero external dependencies):
  Core & Cryptographic Workflows:
    1. local-sarif    — Gate SARIF 2.1.0 locally against repository bytes (exit 0 pass / 2 block)
    2. remote-sarif   — Gate SARIF 2.1.0 via Vericull Edge API + local Ed25519 verification
    3. kasan-collect  — Grade multi-run KASAN/ASan/TSan transcripts (`VC-R04` Wilson >= 0.50 gate)
    4. keygen         — Generate self-hosted RFC 8032 Ed25519 keypair (atomic mode 0600)
    5. sign           — Sign dossier, bundle, attestation, or suite receipt offline
    6. verify         — Verify bundles, dossiers, attestations, and suite receipts offline
  The 5 Vericull Suite Services (offline OR `--api-url` Edge Worker + Ed25519 verification):
    7. audit          — Vericull Mechanized Audit Gate (decision-event gold labeling)
    8. arena          — Vericull 1-Person ASI Red-Team Arena (submitted approval trace audit)
    9. rtl-prove      — Vericull Dry-Lab RTL & Firmware Prover (Verilog/SV active-span and regression-count checks)
   10. route-budget   — Vericull Cost-Aware Triage Router (7-model frontier panel pre-filter)
   11. memory-promote — Vericull Post-Mortem Memory Promoter (4-scope rule consolidation)
  ABI 500 (installed package only; the single-file CLI refuses them):
       adjudicate-v5  — Adjudicate one record under ABI 500, optionally signing a vericull.receipt.v5
       verify-v5      — Verify a vericull.receipt.v5 or vericull.suite-receipt.v5 (exit 0 / 1)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from .core import (
    BUNDLE_MANIFEST_V4,
    BUNDLE_MANIFEST_V4_1,
    ED25519_PKCS8_PREFIX,
    RELEASE_MODEL_TREES_SHA256,
    RELEASE_PATTERN_CATALOG_SHA256,
    VERICULL_VERSION,
    ADJUDICATION_SEMANTICS_V2,
    LEGACY_SARIF_GATE_RECEIPT_SCHEMA,
    SARIF_GATE_RECEIPT_SCHEMA,
    adjudicate_record,
    adjudication_input_projection,
    adjudication_inputs_sha256,
    strict_json_loads,
    replay_adjudicate_record,
    build_bundle_message,
    build_canonical_record_string,
    canonical_json,
    compute_wilson_ci95_raw,
    f32,
    model_trees_sha256,
    pattern_catalog_sha256,
    ed25519_pubkey_from_seed,
    ed25519_sign,
    ed25519_verify,
    generate_ed25519_keypair,
    infer_lang_code,
    require_finite_number,
    require_flag,
    require_nonneg_int,
    sweep_needles_aho_corasick,
    utf8_bytes,
)
from .suite import (
    SUITE_RECEIPT_SCHEMA_V4,
    SUITE_RECEIPT_SCHEMA_V4_1,
    SUITE_RECEIPT_SCHEMAS,
    SUITE_SERVICES,
    suite_input_sha256,
    run_audit_gate,
    run_cost_router,
    run_memory_promoter,
    run_redteam_arena,
    run_rtl_prover,
    _seal_suite_envelope,
    authenticated_preset_input_sha256,
    seal_preset_index,
    verify_suite_receipt,
)


DEFAULT_PUBLIC_KEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
MAX_EDGE_SARIF_RESULTS = 50
IDENTITY_FIELD_LIMITS = {"case_id": 96, "file_path": 256, "vuln_class": 128}
COMMIT_SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

AUTHORITATIVE_DOSSIER_FIELDS = (
    "verdict_state",
    "verdict_code",
    "router_action",
    "action_code",
    "tp_probability",
    "highest_stage",
    "stage_code",
    "repro_quorum_met",
    "claims_total",
    "claims_passed",
    "failed_claim_index",
    "matched_offsets",
    "comment_shadow_offsets",
    "wilson_ci95",
    "best_pattern_id",
    "best_pattern_overlap",
    "top_pattern_score",
    "sweep_digest_hex",
    "provenance_seal_hash",
)


def _load_json_strict(path: str | Path) -> Any:
    """R2 N9: every document the CLI verifies, signs or adjudicates is parsed strictly (duplicate
    object names, lone surrogates and non-finite numbers are refused)."""
    return strict_json_loads(Path(path).read_bytes().decode("utf-8"))


def _packaged_bundle_path() -> Path | None:
    """R2 N10: the bundled model is located only next to the installed package or standalone
    script, never in the current working directory, so a planted forensic-dossiers.json cannot
    select the model that a signature or gate decision is computed with."""
    pkg_dir = Path(__file__).resolve().parent
    for c in (
        pkg_dir / "data" / "forensic-dossiers.json",
        pkg_dir.parent / "public" / "data" / "forensic-dossiers.json",
        pkg_dir.parent / "data" / "forensic-dossiers.json",
    ):
        if c.is_file():
            return c
    return None


def _resolve_bundle_path(explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit)
        return p if p.is_file() else None
    # R4-13: without an explicit path only the packaged bundle is used, never a file that
    # happens to sit in the working directory.
    return _packaged_bundle_path()


_RTL_PRESET_NAME_RE = re.compile(r"RTL-[0-9]{2}")
_PIN_HEX64_RE = re.compile(r"[0-9a-fA-F]{64}")


def pin_problem(value: Any, what: str) -> str:
    """N2: a supplied pin (trusted key or bundle hash) must be exactly 64 hex characters. An
    empty string, for example from an unset CI variable, is a malformed pin and is refused; it
    never means "no pin". Only None (the option was not given) is an omitted pin. Returns ""
    when the pin is well formed."""
    if isinstance(value, str) and _PIN_HEX64_RE.fullmatch(value):
        return ""
    shown = "an empty value" if value == "" else "a malformed value"
    return f"{what} must be exactly 64 hex characters, got {shown}; a supplied pin is never ignored"


def _local_suite_replay(service_id: str, payload: Any, model_doc: dict[str, Any] | None) -> Any:
    """The one local implementation of each supported Suite service. Unknown services raise."""
    if service_id == "audit":
        return run_audit_gate(payload)
    if service_id == "arena":
        return run_redteam_arena(payload)
    if service_id == "rtl-prove":
        return run_rtl_prover(payload)
    if service_id == "route-budget":
        if model_doc is None:
            raise ValueError("route-budget needs a trusted replay model")
        return run_cost_router(payload, model_doc["router_model"], model_doc.get("pattern_catalog", []))
    if service_id == "memory-promote":
        return run_memory_promoter(payload)
    raise ValueError(f"Unknown suite service {service_id!r}")


def _load_suite_preset(service_id: str, preset_name: str) -> dict[str, Any]:
    """R4-13: a built-in preset comes only from the packaged bundle next to this program, never
    from the working directory and never from `--model`. The name is validated exactly
    (`default`, or `RTL-NN` for rtl-prove). The preset is authenticated before use: its
    `expected_receipt` must verify under the pinned publisher key for this service, and the
    payload must reproduce that signed result (and its signed input digest for a v4.1 receipt)
    with the packaged model pinned to the release digests. An external payload needs `--in`."""
    if service_id not in SUITE_SERVICES:
        raise KeyError(f"Unknown suite service '{service_id}'")
    name = str(preset_name)
    rtl_named = service_id == "rtl-prove" and bool(_RTL_PRESET_NAME_RE.fullmatch(name))
    if name != "default" and not rtl_named:
        allowed = "default, RTL-01, RTL-02, RTL-03" if service_id == "rtl-prove" else "default"
        raise KeyError(f"Unknown preset '{name}' for service '{service_id}' (built-in names: {allowed})")
    bpath = _packaged_bundle_path()
    if bpath is None:
        raise FileNotFoundError(
            "built-in presets are unavailable: no packaged forensic-dossiers.json next to this program; "
            "pass --in <payload.json>"
        )
    bdoc = _load_json_strict(bpath)
    item: Any = None
    if isinstance(bdoc, dict):
        if rtl_named:
            for cand in bdoc.get("rtl_presets") or []:
                if isinstance(cand, dict) and cand.get("preset_id") == name:
                    item = cand
        else:
            item = (bdoc.get("suite_presets") or {}).get(service_id)
    if not isinstance(item, dict) or not isinstance(item.get("payload"), dict):
        raise KeyError(f"Preset '{name}' not found for service '{service_id}'")
    receipt = item.get("expected_receipt")
    ok, problem = (
        verify_suite_receipt(receipt, DEFAULT_PUBLIC_KEY_HEX) if isinstance(receipt, dict) else (False, "no receipt")
    )
    if not ok or receipt.get("service") != service_id or not receipt.get("ed25519_signature_hex"):
        raise KeyError(f"built-in preset '{name}' is not authenticated by the publisher key ({problem})")
    payload = item["payload"]
    model_doc = None
    if service_id == "route-budget":
        model_doc, m_problem = _auto_located_model()
        if model_doc is None:
            raise KeyError(f"built-in preset '{name}' cannot be replayed ({m_problem})")
    try:
        local = _local_suite_replay(service_id, payload, model_doc)
        same = canonical_json(local) == canonical_json(receipt.get("result"))
        if same and receipt.get("schema") == SUITE_RECEIPT_SCHEMA_V4_1:
            same = receipt.get("input_sha256") == suite_input_sha256(service_id, payload)
    except (TypeError, ValueError, KeyError) as exc:
        raise KeyError(f"built-in preset '{name}' cannot be replayed ({exc})") from None
    if not same:
        raise KeyError(f"built-in preset '{name}' payload does not reproduce its publisher-signed result")
    # R4-13 (R5): the preset NAME is authenticated too. The bundle carries a publisher-signed
    # index of (service, preset name, input digest); the selected payload must be the one that
    # index names, and its receipt must be an input-bound v4.1 receipt for the same digest. Two
    # authentic payload/receipt pairs can therefore not be exchanged under each other's names,
    # and a legacy result-equivalent payload is never issued as a built-in preset.
    try:
        indexed_sha = authenticated_preset_input_sha256(
            bdoc.get("preset_index"), DEFAULT_PUBLIC_KEY_HEX, service_id, name
        )
        actual_sha = suite_input_sha256(service_id, payload)
    except (TypeError, ValueError, KeyError) as exc:
        raise KeyError(f"built-in preset '{name}' name is not authenticated ({exc})") from None
    if (
        receipt.get("schema") != SUITE_RECEIPT_SCHEMA_V4_1
        or receipt.get("input_sha256") != indexed_sha
        or actual_sha != indexed_sha
    ):
        raise KeyError(
            f"built-in preset '{name}' is not the payload the publisher signed under that name for '{service_id}'"
        )
    return json.loads(json.dumps(payload))


def _load_seed_from_keyfile(key_path: str | Path) -> tuple[bytes, str, str]:
    obj = _load_json_strict(key_path)
    if "seed_hex" in obj:
        seed = bytes.fromhex(obj["seed_hex"])
    elif "pkcs8_b64" in obj:
        der = base64.b64decode(obj["pkcs8_b64"])
        if not der.startswith(ED25519_PKCS8_PREFIX) or len(der) != 48:
            raise ValueError("Invalid Ed25519 PKCS#8 key")
        seed = der[16:]
    else:
        raise ValueError("Key file must contain seed_hex or pkcs8_b64")
    pub = ed25519_pubkey_from_seed(seed)
    return seed, pub.hex(), hashlib.sha256(pub).hexdigest()


def _parse_claim_arg(spec: str, must_be_absent: int) -> dict[str, Any]:
    span_start = 0
    span_end = 0
    needle = spec
    if "@" in spec:
        head, tail = spec.rsplit("@", 1)
        m = re.fullmatch(r"(\d+):(\d+)", tail)
        if m:
            needle = head
            span_start = require_nonneg_int(int(m.group(1)), "claim.span_start", 0xFFFFFFFF)
            span_end = require_nonneg_int(int(m.group(2)), "claim.span_end", 0xFFFFFFFF)
    return {
        "needle": needle,
        "span_start": span_start,
        "span_end": span_end,
        "must_be_absent": must_be_absent,
    }


MAX_HTTP_RESPONSE_BYTES = 16 * 1024 * 1024
_LOCAL_TEST_HOSTS = ("127.0.0.1", "localhost", "::1")


class _RedirectRefused(RuntimeError):
    pass


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """R5-15: an API call never follows a redirect. urllib would copy the Authorization header
    to the redirected request, so a redirect could carry the bearer to another origin before any
    signature is checked."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401, ANN001
        raise _RedirectRefused(f"HTTP {code} redirect from {req.full_url} refused (the API origin is fixed)")


def _checked_api_url(url: str) -> str:
    """R5-15: the API origin must be HTTPS. Plain HTTP is accepted only for the loopback hosts
    used by local tests, where no credential leaves the machine."""
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme == "https" and host:
        return url
    if parts.scheme == "http" and host in _LOCAL_TEST_HOSTS:
        return url
    raise RuntimeError(f"refusing API URL {url!r}: HTTPS is required (plain HTTP only for loopback tests)")


def _http_post_json(url: str, payload: dict[str, Any], token: str | None = None) -> dict[str, Any]:
    url = _checked_api_url(url)
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": f"vericull-cli/{VERICULL_VERSION}",
    }
    tok = token or os.environ.get("VERICULL_TOKEN")
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        with opener.open(req, timeout=20) as resp:
            raw = resp.read(MAX_HTTP_RESPONSE_BYTES + 1)
            if len(raw) > MAX_HTTP_RESPONSE_BYTES:
                raise RuntimeError(f"response from {url} exceeds {MAX_HTTP_RESPONSE_BYTES} bytes; refused")
            return strict_json_loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read(65536).decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {detail}") from exc


def _resolve_contained_repo_file(repo_root: Path, raw_uri: str) -> Path:
    clean_uri = raw_uri.strip()
    if clean_uri.startswith("file://"):
        raise ValueError(f"VC-R01 security violation: file:// URI '{raw_uri}' is disallowed; use repo-relative paths")
    if "://" in clean_uri:
        raise ValueError(f"VC-R01 security violation: external URI scheme in '{raw_uri}' is disallowed")
    uri_path = Path(clean_uri)
    if uri_path.is_absolute():
        raise ValueError(f"VC-R01 security violation: absolute SARIF URI '{raw_uri}' escapes --repo-root")
    root_resolved = repo_root.resolve()
    cand_resolved = (root_resolved / uri_path).resolve()
    if not cand_resolved.is_relative_to(root_resolved):
        raise ValueError(f"VC-R01 security violation: SARIF artifact URI '{raw_uri}' escapes --repo-root")
    return cand_resolved


# The SARIF gates read repository files that a scan result names, and a pull request controls
# those files. A file above this size is refused, never truncated: a truncated file would be
# adjudicated as something the repository does not contain.
MAX_SARIF_SOURCE_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB


def _read_text_exact(path: Path, what: str = "file", max_bytes: int | None = None) -> str:
    """Read a file as raw bytes and decode strict UTF-8: no newline translation (CRLF stays CRLF,
    so SARIF `region.byteOffset` values keep pointing at the same bytes) and no replacement
    characters. Invalid UTF-8 fails closed instead of being silently repaired.

    With `max_bytes`, a file whose size exceeds it is refused before any byte is read, and the
    read itself stops one byte past the limit, so a file that grows after the size check is
    refused as well."""
    target = Path(path)
    if max_bytes is None:
        raw = target.read_bytes()
    else:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
            raise ValueError(f"VC-R01 security violation: max_bytes for {what} '{path}' must be a non-negative integer")
        size = target.stat().st_size
        if size > max_bytes:
            raise ValueError(
                f"VC-R01 security violation: {what} '{path}' is {size} bytes, above the {max_bytes}-byte limit; "
                "it was refused without being read"
            )
        with target.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError(
                f"VC-R01 security violation: {what} '{path}' grew above the {max_bytes}-byte limit while being read"
            )
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(
            f"VC-R01 violation: {what} '{path}' is not valid UTF-8 (byte offset {exc.start}); "
            "byte offsets cannot be applied to repaired text"
        ) from None


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Longest prefix of `text` that fits in `max_bytes` UTF-8 bytes without splitting a character."""
    out: list[str] = []
    used = 0
    for ch in text:
        n = len(utf8_bytes(ch))
        if used + n > max_bytes:
            break
        out.append(ch)
        used += n
    return "".join(out)


def _dict_or_empty(val: Any, what: str) -> dict[str, Any]:
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ValueError(f"SARIF {what} must be an object")
    return val


_SARIF_BLANK = " \t\n\r"


def _sarif_result_problem(res: Any) -> str:
    """Why one SARIF result is outside the supported contract, or "" when it is supported."""
    if not isinstance(res, dict):
        return "must be an object"
    msg = res.get("message")
    if not isinstance(msg, dict) or not isinstance(msg.get("text"), str) or not msg["text"].strip(_SARIF_BLANK):
        return "message.text must be a nonempty string"
    locs = res.get("locations")
    if not isinstance(locs, list) or not locs:
        return "locations must be a nonempty array"
    phys = locs[0].get("physicalLocation") if isinstance(locs[0], dict) else None
    art = phys.get("artifactLocation") if isinstance(phys, dict) else None
    uri = art.get("uri") if isinstance(art, dict) else None
    if not isinstance(uri, str) or not uri.strip(_SARIF_BLANK):
        return "locations[0].physicalLocation.artifactLocation.uri must be a nonempty string"
    if "region" in phys and not isinstance(phys["region"], dict):
        return "locations[0].physicalLocation.region must be an object"
    if "properties" in res and not isinstance(res["properties"], dict):
        return "properties must be an object"
    if "ruleId" in res and (not isinstance(res["ruleId"], str) or not res["ruleId"].strip(_SARIF_BLANK)):
        return "ruleId must be a nonempty string when present"
    return ""


def validate_supported_sarif_log(sarif_doc: Any) -> None:
    """R4-1 / P2-N1: the one supported-SARIF contract, enforced by `local-sarif`, `remote-sarif`
    and the Edge gate (`validateSupportedSarifLog` in src/sarif.js applies the same rules and
    error codes). A log must declare version 2.1.0 and a nonempty runs array; every run names
    its tool driver and carries a results array; every result is an object with a nonempty
    `message.text` and a nonempty source identity
    (`locations[0].physicalLocation.artifactLocation.uri`). A malformed log is refused; it is
    never mapped to an empty candidate list or to a placeholder file. A well-formed log with
    zero results stays valid (a scan that found nothing)."""
    if not isinstance(sarif_doc, dict):
        raise ValueError("invalid_sarif_payload: SARIF log must be an object")
    if sarif_doc.get("version") != "2.1.0":
        raise ValueError('unsupported_sarif_version: SARIF log must declare "version": "2.1.0"')
    runs = sarif_doc.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("invalid_sarif_runs: SARIF must contain at least one run (a nonempty runs array)")
    for r_idx, run in enumerate(runs):
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            raise ValueError(f"invalid_sarif_runs: runs[{r_idx}] must provide a results array")
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        name = driver.get("name") if isinstance(driver, dict) else None
        if not isinstance(name, str) or not name.strip(_SARIF_BLANK):
            raise ValueError(f"invalid_sarif_runs: runs[{r_idx}].tool.driver.name must be a nonempty string")
        for i, res in enumerate(run["results"]):
            problem = _sarif_result_problem(res)
            if problem:
                raise ValueError(f"invalid_sarif_result: runs[{r_idx}].results[{i}] {problem}")


def _sarif_region_span(region: dict[str, Any], source_text: str) -> tuple[int, int]:
    """R3-6: the exact byte range a region snippet may match in. `byteOffset` with `byteLength`
    is used as given; a line region (`startLine`, optional `endLine`) is resolved against the
    exact source bytes (lines end at LF); any other region is refused. A snippet is never
    widened to the whole file. Identical to `sarifRegionSpan` in src/sarif.js."""
    raw_off = region.get("byteOffset")
    raw_len = region.get("byteLength")
    if raw_off is not None or raw_len is not None:
        if raw_off is None or raw_len is None:
            raise ValueError("unsupported SARIF region: byteOffset and byteLength must be given together")
        span_start = require_nonneg_int(raw_off, "region.byteOffset", 0xFFFFFFFF)
        span_end = require_nonneg_int(
            span_start + require_nonneg_int(raw_len, "region.byteLength", 0xFFFFFFFF),
            "region.spanEnd",
            0xFFFFFFFF,
        )
        return span_start, span_end
    if region.get("startLine") is None:
        raise ValueError(
            "unsupported SARIF region: a snippet needs byteOffset with byteLength, or startLine, to be anchored"
        )
    start_line = require_nonneg_int(region.get("startLine"), "region.startLine", 0x7FFFFFFF)
    end_line = (
        start_line
        if region.get("endLine") is None
        else require_nonneg_int(region.get("endLine"), "region.endLine", 0x7FFFFFFF)
    )
    data = utf8_bytes(source_text)
    starts = [0]
    pos = data.find(b"\n")
    while pos >= 0:
        starts.append(pos + 1)
        pos = data.find(b"\n", pos + 1)
    if start_line < 1 or end_line < start_line or end_line > len(starts):
        raise ValueError("unsupported SARIF region: startLine/endLine do not address lines of the source")
    span_start = starts[start_line - 1]
    span_end = starts[end_line] - 1 if end_line < len(starts) else len(data)
    if span_end <= span_start:
        raise ValueError("unsupported SARIF region: the addressed lines are empty")
    return span_start, span_end


def _claims_from_sarif_result(
    res: dict[str, Any], props: dict[str, Any], phys: dict[str, Any], source_text: str = ""
) -> list[Any]:
    """Claims of one SARIF result, by the same rule as the Edge Worker: `properties.claims`
    (or `vcnd_claims`) when present; otherwise the cited region snippet and up to eight
    back-quoted symbols of the message become positive claims."""
    direct_claims = props.get("claims")
    prop_claims = direct_claims if (isinstance(direct_claims, list) and direct_claims) else props.get("vcnd_claims")
    if isinstance(prop_claims, list) and prop_claims:
        if len(prop_claims) > 32:
            raise ValueError("SARIF result exceeds 32 claims")
        return prop_claims

    claims: list[dict[str, Any]] = []
    region = _dict_or_empty(phys.get("region"), "region")
    snippet_text = _dict_or_empty(region.get("snippet"), "region.snippet").get("text")
    if isinstance(snippet_text, str) and snippet_text.strip():
        raw_off = region.get("byteOffset")
        raw_len = region.get("byteLength")
        # R2 P2-N2 (parity with src/sarif.js): an explicit empty region cannot anchor a nonempty
        # snippet; it is refused instead of becoming span_end 0 ("to the end of the file").
        if (raw_len is not None and raw_len == 0 and not isinstance(raw_len, bool)) or (
            region.get("charLength") is not None
            and region.get("charLength") == 0
            and not isinstance(region.get("charLength"), bool)
        ):
            raise ValueError("SARIF region with an explicit zero length cannot anchor a nonempty snippet")
        span_start, span_end = _sarif_region_span(region, source_text)
        claims.append(
            {
                "needle": _truncate_utf8(snippet_text.strip(), 63),
                "span_start": span_start,
                "span_end": span_end,
                "must_be_absent": 0,
            }
        )
    msg = str(_dict_or_empty(res.get("message"), "message").get("text") or "")
    for sym in re.findall(r"`([^`]{3,63})`", msg)[:8]:
        if len(utf8_bytes(sym)) <= 63 and not any(c["needle"] == sym for c in claims):
            claims.append({"needle": sym, "span_start": 0, "span_end": 0, "must_be_absent": 0})
    return claims


def _extract_sarif_candidates(sarif_doc: dict[str, Any], repo_root: Path | None) -> list[dict[str, Any]]:
    candidates: list[dict[str, Any]] = []
    # R4-1: the supported-log contract is enforced before any candidate is extracted, so a
    # malformed document can never become an empty (passing) candidate list.
    validate_supported_sarif_log(sarif_doc)
    runs = sarif_doc["runs"]
    # V2-2 parity with the Edge gate (`src/sarif.js` validateSarifInvocations): `invocations` may be
    # omitted, but when present it must be an array of objects, each with a boolean
    # `executionSuccessful`. Malformed invocations anywhere are reported before an unfinished run.
    incomplete_run = -1
    for run_idx, run in enumerate(runs):
        if not isinstance(run, dict) or "invocations" not in run:
            continue
        invocations = run["invocations"]
        if not isinstance(invocations, list):
            raise ValueError(f"invalid_sarif_invocations: runs[{run_idx}].invocations must be an array when present")
        for inv_idx, inv in enumerate(invocations):
            if not isinstance(inv, dict):
                raise ValueError(f"invalid_sarif_invocations: runs[{run_idx}].invocations[{inv_idx}] must be an object")
            if not isinstance(inv.get("executionSuccessful"), bool):
                raise ValueError(
                    f"invalid_sarif_invocations: runs[{run_idx}].invocations[{inv_idx}].executionSuccessful "
                    "must be a boolean"
                )
            if inv["executionSuccessful"] is False and incomplete_run < 0:
                incomplete_run = run_idx
    if incomplete_run >= 0:
        # An unfinished scan says nothing about the code; its (often empty) result list must
        # not pass the gate.
        raise ValueError(
            f"SARIF run {incomplete_run} reports invocations[].executionSuccessful=false; "
            "an unfinished scan cannot pass the gate, rerun the scanner"
        )
    idx_counter = 0
    for run_idx, run in enumerate(runs):
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            raise ValueError("Each SARIF run must contain a results array")
        for res in run["results"]:
            if not isinstance(res, dict):
                raise ValueError("Each SARIF result must be an object")
            idx_counter += 1
            props = _dict_or_empty(res.get("properties"), "result.properties")
            # validate_supported_sarif_log guarantees a real source identity; there is no
            # placeholder file name.
            phys = res["locations"][0]["physicalLocation"]
            uri = phys["artifactLocation"]["uri"]

            # The bytes of the repository file win over a snippet carried in the SARIF document,
            # as the Edge gate prefers `files[uri]` over `properties.source_snippet`.
            src_snippet = None
            if repo_root is not None:
                cand_file = _resolve_contained_repo_file(repo_root, uri)
                if cand_file.is_file():
                    src_snippet = _read_text_exact(cand_file, "repository file", max_bytes=MAX_SARIF_SOURCE_FILE_BYTES)
            if src_snippet is None:
                src_snippet = props.get("source_snippet")
                if src_snippet is None:
                    src_snippet = ""
                if not isinstance(src_snippet, str):
                    raise ValueError("SARIF properties.source_snippet must be a string")

            claims = _claims_from_sarif_result(res, props, phys, src_snippet)
            lvl = str(res.get("level") or "warning").lower()
            sev_default = "high" if lvl == "error" else ("medium" if lvl == "warning" else "low")
            tel = props.get("telemetry")
            if tel is None:
                tel = {
                    "severity": sev_default,
                    "confidence": (
                        require_finite_number(props["confidence"], "properties.confidence")
                        if "confidence" in props
                        else 0.75
                    ),
                    "sanitizer_log": str(props.get("sanitizer_log") or ""),
                    "witness_log": str(props.get("witness_log") or ""),
                    "analysis_text": str(_dict_or_empty(res.get("message"), "message").get("text") or ""),
                }
            passes = require_nonneg_int(props.get("repro_passes", 0), "repro_passes", 100000)
            attempts = require_nonneg_int(props.get("repro_attempts", 0), "repro_attempts", 100000)
            if passes > attempts:
                raise ValueError("VC-R02 violation: repro_passes cannot exceed repro_attempts")
            fingerprints = _dict_or_empty(res.get("fingerprints"), "fingerprints")
            case_id = str(
                props.get("case_id") or fingerprints.get("primaryLocationLineHash") or f"SARIF-{idx_counter:03d}"
            )
            vuln_class = str(props.get("vuln_class") or res.get("ruleId") or "SARIF-RULE")
            # R2 P2-N3 (parity with the Edge gate): identity fields are refused, never truncated.
            for fname, fval in (("case_id", case_id), ("file_path", uri), ("vuln_class", vuln_class)):
                if len(fval) > IDENTITY_FIELD_LIMITS[fname]:
                    raise ValueError(f"SARIF {fname} exceeds {IDENTITY_FIELD_LIMITS[fname]} characters")
            # R2 V1-4 (contract C1): per-stage S3/S4 evidence is kept from the same properties.
            stage_counts: dict[str, int] = {}
            for skey in ("s3_passes", "s4_passes"):
                if props.get(skey) is not None:
                    stage_counts[skey] = require_nonneg_int(props.get(skey), skey, 100000)

            candidates.append(
                {
                    "case_id": case_id,
                    "file_path": uri,
                    "vuln_class": vuln_class,
                    "source_snippet": src_snippet,
                    "claims": claims,
                    "repro_passes": passes,
                    "repro_attempts": attempts,
                    **stage_counts,
                    "has_static_invariant": require_flag(
                        props.get("has_static_invariant")
                        if props.get("has_static_invariant") is not None
                        else props.get("has_bounded_check"),
                        "has_static_invariant",
                    ),
                    "stage_mask": require_nonneg_int(
                        props.get("stage_mask") if props.get("stage_mask") is not None else props.get("canary_mask"),
                        "stage_mask",
                        0xFFFF,
                    )
                    & 0x1F,
                    "telemetry": tel,
                }
            )
    return candidates


def _build_sarif_gate_canonical_bytes(bundle_sha256: str, gate_passed: bool, summary_obj: dict[str, Any]) -> bytes:
    return (
        "VERICULL-SARIF-GATE-V4\n"
        + canonical_json(
            {
                "bundle_sha256": str(bundle_sha256),
                "gate_passed": bool(gate_passed),
                "summary": summary_obj,
            }
        )
    ).encode("utf-8")


SARIF_REQUEST_DOMAIN = "VERICULL-SARIF-REQUEST-V4\n"


def sarif_request_sha256(request_inputs: Any) -> str:
    """Digest binding a signed SARIF gate envelope to the exact scan that was submitted.

    The Edge Worker puts this value in the signed `summary.request_candidates_sha256` (with
    `summary.input_mode`): SHA-256 over `"VERICULL-SARIF-REQUEST-V4\n" + JCS(X)`, where X is the
    submitted `candidates` array (candidates mode) or `{"files": files, "sarif": sarif}` (sarif
    mode)."""
    return hashlib.sha256((SARIF_REQUEST_DOMAIN + canonical_json(request_inputs)).encode("utf-8")).hexdigest()


def verify_sarif_gate_receipt(
    doc: Any,
    trusted_pubkey_hex: str,
    candidates: list[dict[str, Any]],
    model_doc: dict[str, Any] | None = None,
    expected_scan_ref: dict[str, str] | None = None,
) -> tuple[bool, list[str], str, bool]:
    """Dedicated verifier for `/api/v1/sarif-gate` receipts (V1-1, R2 V1-1).

    Positive schema check: the response must be a `vericull.sarif-gate-receipt.v4.1` envelope
    (`status == "sarif_gated"`) whose signed `summary.receipt_schema` names the same schema. It must
    be bound to the submitted candidates through `summary.request_candidates_sha256`, its signed
    `summary.adjudication_inputs_sha256` must match the returned dossiers, and every dossier's full
    adjudication-input projection must equal the normalized submitted candidate. When a scan
    identity was sent, the signed `summary.scan_ref` must equal it. Returns
    (ok, errors, summary_line, gate_passed)."""
    if not isinstance(doc, dict):
        return False, ["SARIF gate response is not a JSON object"], "", False
    if doc.get("schema") != SARIF_GATE_RECEIPT_SCHEMA:
        return False, [
            f"response schema {doc.get('schema')!r} is not the SARIF gate receipt schema {SARIF_GATE_RECEIPT_SCHEMA!r}"
        ], "", False
    if document_kinds(doc) != ["bundle"]:
        return False, ["response is not a SARIF gate receipt (mixed or non-bundle envelope)"], "", False
    if doc.get("status") != "sarif_gated":
        return False, ["SARIF gate receipt must carry status == \"sarif_gated\""], "", False
    dossiers = doc.get("dossiers")
    s_obj = doc.get("summary")
    signing = doc.get("signing")
    if not isinstance(dossiers, list) or not isinstance(s_obj, dict) or not isinstance(signing, dict):
        return False, ["SARIF gate receipt must carry dossiers, summary and signing objects"], "", False
    if s_obj.get("receipt_schema") != SARIF_GATE_RECEIPT_SCHEMA:
        return False, ["signed summary.receipt_schema does not name the SARIF gate receipt schema"], "", False
    if not str(signing.get("gate_signature_hex") or ""):
        return False, ["SARIF gate receipt missing signing.gate_signature_hex"], "", False
    if not isinstance(doc.get("gate_passed"), bool):
        return False, ["SARIF gate receipt gate_passed must be a boolean"], "", False

    ok, errors, summary = verify_document(doc, trusted_pubkey_hex, None, model_doc)
    errors = list(errors)

    try:
        expected_digest = sarif_request_sha256(candidates)
    except (TypeError, ValueError) as exc:
        return False, errors + [f"cannot digest submitted candidates ({exc})"], "", False
    if s_obj.get("input_mode") != "candidates":
        errors.append("SARIF gate summary.input_mode is not the signed 'candidates' mode used by this client")
    if s_obj.get("request_candidates_sha256") != expected_digest:
        errors.append(
            "SARIF gate receipt is not bound to the submitted scan "
            "(signed summary.request_candidates_sha256 differs from the local digest)"
        )
    if expected_scan_ref is not None:
        if s_obj.get("scan_ref") != expected_scan_ref:
            errors.append("signed summary.scan_ref does not match the requested --repository/--commit-sha")
    elif "scan_ref" in s_obj:
        errors.append("receipt names a scan_ref that this client did not send")
    if len(dossiers) != len(candidates) or s_obj.get("total_sarif_results") != len(candidates):
        errors.append(
            f"SARIF gate receipt covers {len(dossiers)} dossiers / total_sarif_results="
            f"{s_obj.get('total_sarif_results')} but {len(candidates)} candidates were submitted"
        )
    else:
        for idx, (rec, cand) in enumerate(zip(dossiers, candidates)):
            if not isinstance(rec, dict):
                errors.append(f"dossier[{idx}] is not an object")
                continue
            try:
                got = canonical_json(adjudication_input_projection(rec))
                want = canonical_json(issued_input_projection(cand, f"SARIF-{idx + 1}"))
            except (TypeError, ValueError) as exc:
                errors.append(f"dossier[{idx}] adjudication inputs cannot be projected ({exc})")
                continue
            if got != want:
                errors.append(
                    f"dossier[{idx}] adjudication inputs differ from submitted candidate {cand.get('case_id')}"
                )

    gate_passed = bool(
        ok
        and not errors
        and doc.get("gate_passed") is True
        and s_obj.get("gate_status") == "PASSED"
    )
    if errors:
        return False, errors, "", False
    line = (
        f"VERIFIED SARIF gate · {s_obj.get('gate_status')} · {len(dossiers)} dossiers bound to request "
        f"{expected_digest[:16]}… · {summary}"
    )
    return True, [], line, gate_passed


def gate_bucket(verdict_state: int, router_action: int) -> str:
    """R4-5: the one SARIF gate classification, shared by local-sarif, the verifier replay and
    signing (`gateBucket` in public/scripts/verifier-core.js is identical). A confirmed
    deterministic verdict (2 static invariant, 4 deterministic impact) is decided first, so a low
    router score can never turn a confirmed finding into a cull. Returns "blocking", "culled",
    "quarantined", or "invalid"."""
    if verdict_state in (2, 4):
        return "blocking"
    if verdict_state == 0 or router_action == 0:
        return "culled"
    if router_action == 2:
        return "blocking"
    if verdict_state in (1, 3):
        return "quarantined"
    return "invalid"


GATE_POLICY_V2 = "vericull.gate-policy.v2"


def gate_bucket_v2(verdict_state: int, router_action: int) -> str:
    """R5-5: the gate classification new gates sign (`gate_policy` = GATE_POLICY_V2). It keeps
    the R4-5 order and splits what blocks into two separately counted classes: "confirmed" (a
    deterministic verdict, 2 or 4) and "escalated" (no confirmation, the router score alone
    sends the finding to blocking review). Returns "confirmed", "escalated", "culled",
    "quarantined" or "invalid". Identical to `gateBucketV2` in public/scripts/verifier-core.js."""
    bucket = gate_bucket(verdict_state, router_action)
    if bucket != "blocking":
        return bucket
    return "confirmed" if verdict_state in (2, 4) else "escalated"


def gate_bucket_router_first(verdict_state: int, router_action: int) -> str:
    """R5-4: the historical classification (before R4-5): the router score was read first, so a
    confirmed verdict with a cull score counted as culled. Used only to recognize an authentic
    gate issued under that rule; nothing is issued with it."""
    if verdict_state not in (0, 1, 2, 3, 4) or router_action not in (0, 1, 2):
        return "invalid"
    if verdict_state == 0 or router_action == 0:
        return "culled"
    if router_action == 2:
        return "blocking"
    return "quarantined"


def gate_policy_summary_fields(confirmed: int, escalated: int) -> dict[str, Any]:
    """The policy fields every newly signed gate summary carries (R5-5)."""
    return {
        "gate_policy": GATE_POLICY_V2,
        "blocking": confirmed + escalated,
        "confirmed_blocking_findings": confirmed,
        "escalated_blocking_findings": escalated,
    }


def replay_gate_summary(
    pairs: list[tuple[int, int]], gate_passed: Any, s_obj: Any
) -> tuple[list[str], str]:
    """R5-4 / R5-5: replays a gate decision and its summary from verified
    (verdict_state, router_action) pairs. Returns (errors, label).

    A summary that names `gate_policy` must be GATE_POLICY_V2 and must carry the separate
    confirmed and escalated counts. A summary without it is historical: it is accepted when it
    matches the R4-5 rule or the older router-first rule it was issued under, and the label then
    says so and reports the current classification beside it. Request-specific checks for new
    gates are made elsewhere and are not relaxed here."""
    confirmed = escalated = culled = quarantined = 0
    h_blocking = h_culled = h_quarantined = 0
    for vs, ra in pairs:
        b = gate_bucket_v2(vs, ra)
        if b == "confirmed":
            confirmed += 1
        elif b == "escalated":
            escalated += 1
        elif b == "culled":
            culled += 1
        elif b == "quarantined":
            quarantined += 1
        hb = gate_bucket_router_first(vs, ra)
        if hb == "blocking":
            h_blocking += 1
        elif hb == "culled":
            h_culled += 1
        elif hb == "quarantined":
            h_quarantined += 1
    blocking = confirmed + escalated

    def check(blk: int, cul: int, qua: int, v2: bool) -> list[str]:
        errs: list[str] = []
        review = cul + qua
        status = _sarif_gate_status(blk, review)
        if not isinstance(gate_passed, bool) or gate_passed != (status == "PASSED"):
            errs.append("SARIF gate_passed does not match verified dossiers")
        if not isinstance(s_obj, dict):
            errs.append("SARIF summary object missing")
            return errs
        tot_val = s_obj.get("total_sarif_results", s_obj.get("total"))
        cul_val = s_obj.get("culled_unanchored", s_obj.get("culled"))
        qua_val = s_obj.get("quarantined_holds", s_obj.get("quarantined_or_flaky", s_obj.get("quarantined")))
        if v2:
            blk_ok = (
                s_obj.get("blocking") == blk
                and s_obj.get("confirmed_blocking_findings") == confirmed
                and s_obj.get("escalated_blocking_findings") == escalated
            )
        else:
            blk_ok = s_obj.get("confirmed_blocking_findings", s_obj.get("blocking")) == blk and (
                "blocking" not in s_obj or s_obj.get("blocking") == blk
            )
        if (
            tot_val != len(pairs)
            or cul_val != cul
            or qua_val != qua
            or not blk_ok
            or s_obj.get("review_required") != review
            or s_obj.get("gate_status") != status
        ):
            errs.append("SARIF summary counts do not match verified dossiers")
        return errs

    policy = s_obj.get("gate_policy") if isinstance(s_obj, dict) else None
    if policy is not None:
        if policy != GATE_POLICY_V2:
            return [f"unsupported SARIF gate_policy {policy!r}"], ""
        return check(blocking, culled, quarantined, True), f" · gate policy {GATE_POLICY_V2}"
    if isinstance(s_obj, dict) and "escalated_blocking_findings" in s_obj:
        return ["SARIF summary carries escalated_blocking_findings without gate_policy"], ""
    current = check(blocking, culled, quarantined, False)
    if not current:
        return [], " · historical gate policy (no gate_policy field; counts match the R4-5 rule)"
    if not check(h_blocking, h_culled, h_quarantined, False):
        return [], (
            " · HISTORICAL gate policy (router-first, issued before R4-5): authentic as issued; "
            f"current classification confirmed={confirmed} escalated={escalated} culled={culled} "
            f"quarantined={quarantined}"
        )
    return current, ""


def _sarif_gate_status(blocking: int, review_required: int) -> str:
    if blocking:
        return "BLOCKED"
    return "REVIEW_REQUIRED" if review_required else "PASSED"


def _verify_single_record_against_model(
    rec: dict[str, Any],
    pub_bytes: bytes,
    trusted_pubkey_hex: str,
    eff_model: dict[str, Any] | None,
) -> tuple[list[str], str, dict[str, Any] | None]:
    errs: list[str] = []
    cid = str(rec.get("case_id", "SINGLE"))
    try:
        lang_code = infer_lang_code(str(rec.get("file_path", "")), rec.get("language"))
        sw = sweep_needles_aho_corasick(rec["source_snippet"], rec["claims"], lang_code)
    except Exception as exc:
        return [f"{cid}: invalid dossier input ({exc})"], "", None

    if (
        sw["passed_count"] != rec.get("claims_passed")
        or sw["failed_index"] != rec.get("failed_claim_index")
        or sw["matched_offsets"] != rec.get("matched_offsets")
        or sw["comment_shadow_offsets"] != rec.get("comment_shadow_offsets")
        or sw["sweep_digest_hex"] != rec.get("sweep_digest_hex")
    ):
        errs.append(f"{cid}: VCND polyglot lexical sweep mismatch")

    adj: dict[str, Any] | None = None
    if eff_model is not None and "router_model" in eff_model:
        try:
            adj = replay_adjudicate_record(rec, eff_model["router_model"], eff_model.get("pattern_catalog", []))
        except Exception as exc:
            errs.append(f"{cid}: adjudication failed ({exc})")
            adj = None
        if adj is not None:
            for k in AUTHORITATIVE_DOSSIER_FIELDS:
                if adj[k] != rec.get(k):
                    errs.append(f"{cid}: {k} mismatch ({adj[k]} != {rec.get(k)})")

    try:
        canon_submitted = build_canonical_record_string(rec, None)
        if adj is not None and canon_submitted != build_canonical_record_string(rec, adj):
            errs.append(f"{cid}: canonical record payload diverges from recomputed adjudication")
        canon_bytes = canon_submitted.encode("utf-8")
    except Exception as exc:
        return errs + [f"{cid}: canonicalization failed ({exc})"], "", adj

    r_sha = hashlib.sha256(canon_bytes).hexdigest()
    if r_sha != rec.get("record_sha256"):
        errs.append(f"{cid}: record_sha256 mismatch")
    if str(rec.get("signer_pubkey_hex", "")).lower() != trusted_pubkey_hex.lower():
        errs.append(f"{cid}: untrusted signer_pubkey_hex")
    try:
        sig_bytes = bytes.fromhex(str(rec.get("ed25519_signature_hex", "")))
    except ValueError:
        sig_bytes = b""
    if not ed25519_verify(pub_bytes, canon_bytes, sig_bytes):
        errs.append(f"{cid}: Ed25519 signature invalid")
    return errs, r_sha, adj


MODEL_REQUIRED_FOR_FULL_REPLAY = "MODEL_REQUIRED_FOR_FULL_REPLAY"


def _model_digests(model: dict[str, Any]) -> tuple[str, str]:
    return model_trees_sha256(model["router_model"]), pattern_catalog_sha256(model.get("pattern_catalog", []))


def _auto_located_model() -> tuple[dict[str, Any] | None, str]:
    """Locate the bundled forensic-dossiers.json for replay. Only the package-relative location is
    searched (R2 N10: never the working directory), and the model is accepted only when it equals
    the pinned release digests. Returns (model_doc or None, problem)."""
    auto_bpath = _packaged_bundle_path()
    if auto_bpath is None:
        return None, "no bundled forensic-dossiers.json found"
    try:
        cand = _load_json_strict(auto_bpath)
        trees_sha, cat_sha = _model_digests(cand)
    except Exception as exc:  # noqa: BLE001 - any unreadable model is simply unavailable
        return None, f"auto-located model {auto_bpath} unreadable ({exc})"
    if trees_sha != RELEASE_MODEL_TREES_SHA256 or cat_sha != RELEASE_PATTERN_CATALOG_SHA256:
        return None, f"auto-located model {auto_bpath} does not match the pinned release model digests"
    return cand, ""


def _trusted_model(explicit: str | None) -> tuple[dict[str, Any] | None, str]:
    """R2 N10: the model used to adjudicate, sign or gate. An expressly selected `--model` is the
    operator's trusted choice; otherwise only the packaged model pinned to the release digests is
    used. A working-directory file is never picked up automatically."""
    if explicit:
        try:
            m_doc = _load_json_strict(explicit)
        except (OSError, ValueError) as exc:
            return None, f"--model {explicit} unreadable ({exc})"
        if not isinstance(m_doc, dict) or not isinstance(m_doc.get("router_model"), dict) or not isinstance(
            m_doc.get("pattern_catalog"), list
        ):
            return None, f"--model {explicit} must carry both router_model and pattern_catalog"
        return m_doc, ""
    return _auto_located_model()


def _js_text(val: Any, default: str) -> str:
    """`String(val ?? default)` of the Edge Worker for the JSON types the CLI sends."""
    if val is None:
        return default
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val)


def issued_input_projection(cand: dict[str, Any], default_case_id: str) -> dict[str, Any]:
    """R2 V1-1 / N6: the adjudication-input projection that the Edge Worker signs for a submitted
    candidate, normalized exactly as `normalizeRecordInput` in src/worker.js (stage-evidence v2)."""
    if not isinstance(cand, dict):
        raise ValueError("candidate must be an object")
    # V1-1 (R5): a record-level `language` is not part of the signed projection; issuance refuses
    # it (as the Edge Worker does) instead of signing the record under another grammar.
    if cand.get("language") is not None:
        raise ValueError("language is not supported on issuance; select the grammar with file_path")
    tel_raw = cand.get("telemetry")
    if tel_raw is None:
        tel_raw = {}
    if not isinstance(tel_raw, dict):
        raise ValueError("telemetry must be an object")
    tel = {
        "analysis_text": _js_text(tel_raw.get("analysis_text"), ""),
        "confidence": require_finite_number(tel_raw["confidence"], "telemetry.confidence") if "confidence" in tel_raw else 0.5,
        "sanitizer_log": _js_text(tel_raw.get("sanitizer_log"), ""),
        "severity": _js_text(tel_raw.get("severity"), "medium"),
        "witness_log": _js_text(
            tel_raw.get("witness_log") if tel_raw.get("witness_log") is not None else tel_raw.get("response"), ""
        ),
    }
    claims = []
    for c in cand.get("claims") or []:
        if not isinstance(c, dict):
            raise ValueError("claim must be an object")
        if c.get("lang_hint") is not None:
            # V1-1: the Edge gate refuses a per-claim grammar selector on issuance.
            raise ValueError("claim.lang_hint is not supported on issuance; select the grammar with file_path")
        claims.append(
            {
                "needle": c.get("needle") if isinstance(c.get("needle"), str) else "",
                "span_start": 0 if c.get("span_start") is None else c.get("span_start"),
                "span_end": 0 if c.get("span_end") is None else c.get("span_end"),
                "must_be_absent": 1 if c.get("must_be_absent") else 0,
            }
        )
    inv = cand.get("has_static_invariant")
    if inv is None:
        inv = cand.get("has_bounded_check")
    mask = cand.get("stage_mask") if cand.get("stage_mask") is not None else cand.get("canary_mask")
    rec: dict[str, Any] = {
        "case_id": str(cand.get("case_id") or default_case_id),
        "file_path": str(cand.get("file_path") or "unknown.c"),
        "vuln_class": str(cand.get("vuln_class") or "UNSPECIFIED"),
        "source_snippet": cand.get("source_snippet"),
        "claims": claims,
        "telemetry": tel,
        "repro_passes": 0 if cand.get("repro_passes") is None else cand.get("repro_passes"),
        "repro_attempts": 0 if cand.get("repro_attempts") is None else cand.get("repro_attempts"),
        "has_static_invariant": 1 if inv is True or inv == 1 else 0,
        "stage_mask": require_nonneg_int(0 if mask is None else mask, "stage_mask", 0xFFFF) & 0x1F,
        "adjudication_semantics": ADJUDICATION_SEMANTICS_V2,
    }
    for skey in ("s3_passes", "s4_passes"):
        if cand.get(skey) is not None:
            rec[skey] = cand.get(skey)
    return adjudication_input_projection(rec)


_DOC_KINDS = ("suite receipt", "attestation", "bundle", "single dossier")


def document_kinds(doc: Any) -> list[str]:
    """R2 N2: the envelope types a document claims to be. Exactly one is allowed."""
    if not isinstance(doc, dict):
        return []
    kinds = []
    if doc.get("schema") in SUITE_RECEIPT_SCHEMAS:
        kinds.append("suite receipt")
    if doc.get("schema") == "vericull.attestation-receipt.v4" or "attestation" in doc:
        kinds.append("attestation")
    if "dossiers" in doc:
        kinds.append("bundle")
    if "dossier" in doc or ("source_snippet" in doc and "claims" in doc):
        kinds.append("single dossier")
    return kinds


def verify_document(
    doc: dict[str, Any],
    trusted_pubkey_hex: str,
    bundle_hash: str | None = None,
    model_doc: dict[str, Any] | None = None,
    signature_only: bool = False,
    rows: list[dict[str, Any]] | None = None,
) -> tuple[bool, list[str], str]:
    """Verify a bundle, dossier, attestation or suite receipt.

    Replay model selection (V1-2):
      - an explicit `model_doc` (`--model`) always replays the dossiers; an embedded
        `router_model`/`pattern_catalog` that differs from it is rejected;
      - otherwise an embedded model is used. A legacy `vericull.bundle-manifest.v4` signature
        covers only the record hashes, so the embedded model must equal the pinned release digests;
        a `vericull.bundle-manifest.v4.1` signature covers the model and catalog digests;
      - otherwise the bundled model is auto-located and must equal the pinned release digests.
    Dossier verification without a replay model fails closed with MODEL_REQUIRED_FOR_FULL_REPLAY
    unless `signature_only` is set, in which case the summary says SIGNATURE_ONLY_VERIFIED
    (MODEL_REPLAY_SKIPPED) and never VERIFIED (V1-9)."""
    errors: list[str] = []
    # N2: every supplied pin is validated before any dispatch. None means the pin was omitted;
    # an empty or malformed string is refused, never read as "no pin".
    key_problem = pin_problem(trusted_pubkey_hex, "trusted public key")
    if key_problem:
        return False, [key_problem], ""
    if bundle_hash is not None:
        hash_problem = pin_problem(bundle_hash, "--bundle-hash")
        if hash_problem:
            return False, [hash_problem], ""
    pub_bytes = bytes.fromhex(trusted_pubkey_hex)
    fp = hashlib.sha256(pub_bytes).hexdigest()

    # R2 N2: one envelope type per document; a pinned bundle hash requires a bundle.
    if not isinstance(doc, dict):
        return False, ["document is not a JSON object"], ""
    kinds = document_kinds(doc)
    if len(kinds) > 1:
        return False, [f"mixed envelope refused: document is at once a {' and a '.join(kinds)}"], ""
    if bundle_hash is not None and kinds != ["bundle"]:
        return False, [
            f"--bundle-hash pins a release bundle, but this document is a {kinds[0] if kinds else 'unrecognized document'}"
        ], ""

    # 1. Suite receipt (`vericull.suite-receipt.v4.1`, or the verify-only legacy `v4`)
    if doc.get("schema") in SUITE_RECEIPT_SCHEMAS:
        ok, msg = verify_suite_receipt(doc, trusted_pubkey_hex)
        if not ok:
            return False, [msg], ""
        signed_members = {"schema", "service", "result", "receipt_sha256", "signer_pubkey_hex", "ed25519_signature_hex"}
        if doc.get("schema") == SUITE_RECEIPT_SCHEMA_V4_1:
            signed_members.add("input_sha256")
            scope = f" · request {doc['input_sha256'][:16]}… signed"
        else:
            scope = " · LEGACY v4 receipt (verify-only; the request is not bound by the signature)"
        unsigned = sorted(str(k) for k in doc if k not in signed_members)
        note = f" · NOT covered by the signature: {', '.join(unsigned)}" if unsigned else ""
        return (
            True,
            [],
            f"VERIFIED suite receipt [{doc.get('service')}] · sha256={doc.get('receipt_sha256', '')[:16]}… · Ed25519=VALID · key fp {fp[:16]}…{scope}{note}",
        )

    # 2. Enclave / Deployment Attestation (`vericull.attestation-receipt.v4` or `"attestation"`)
    if doc.get("schema") == "vericull.attestation-receipt.v4" or "attestation" in doc:
        att = doc.get("attestation")
        if not isinstance(att, dict):
            return False, ["attestation object missing"], ""
        msg_bytes = ("VERICULL-ATTEST-V4\n" + canonical_json(att)).encode("utf-8")
        if hashlib.sha256(msg_bytes).hexdigest() != doc.get("receipt_sha256"):
            errors.append("attestation receipt_sha256 mismatch")
        # R3-3 / V2-8: every declared signer label must be the verification key itself.
        signing_decl = doc.get("signing") if isinstance(doc.get("signing"), dict) else {}
        for label, present, declared in (
            ("signer_pubkey_hex", "signer_pubkey_hex" in doc, doc.get("signer_pubkey_hex")),
            ("signing.public_key_hex", "public_key_hex" in signing_decl, signing_decl.get("public_key_hex")),
        ):
            if present and (not isinstance(declared, str) or declared.lower() != trusted_pubkey_hex.lower()):
                errors.append(f"attestation untrusted {label}")
        try:
            sig_bytes = bytes.fromhex(str(doc.get("ed25519_signature_hex", "")))
        except ValueError:
            sig_bytes = b""
        if not ed25519_verify(pub_bytes, msg_bytes, sig_bytes):
            errors.append("attestation Ed25519 signature invalid")
        summary = f"VERIFIED attestation {att.get('reference_id')} ({att.get('deployment_profile')}) · Ed25519=VALID · key fp {fp[:16]}…"
        return len(errors) == 0, errors, summary

    explicit_model = model_doc is not None
    # V1-2 (R5): an explicit replay model is a complete pair. A missing catalog is never read as
    # an empty one.
    if explicit_model and (
        not isinstance(model_doc, dict)
        or not isinstance(model_doc.get("router_model"), dict)
        or not isinstance(model_doc.get("pattern_catalog"), list)
    ):
        return False, ["--model document must hold both router_model (object) and pattern_catalog (list)"], ""

    def _replay_model_or_none() -> tuple[dict[str, Any] | None, str]:
        if explicit_model:
            return model_doc, ""
        return _auto_located_model()

    # 3. Single dossier receipt (`{"dossier": ...}` or standalone dossier dict)
    if "dossiers" not in doc:
        rec = doc.get("dossier", doc)
        if not isinstance(rec, dict) or "source_snippet" not in rec or "claims" not in rec:
            return False, ["Invalid dossier document: missing source_snippet or claims"], ""
        cid = str(rec.get("case_id", "SINGLE"))
        eff, problem = _replay_model_or_none()
        if eff is None and not signature_only:
            return False, [f"{MODEL_REQUIRED_FOR_FULL_REPLAY}: {problem}; pass --model <forensic-dossiers.json> or --signature-only"], ""
        rec_errs, _, _ = _verify_single_record_against_model(rec, pub_bytes, trusted_pubkey_hex, eff)
        errors.extend(rec_errs)
        if eff is None:
            summary = (
                f"SIGNATURE_ONLY_VERIFIED (MODEL_REPLAY_SKIPPED) receipt {cid} · lexical sweep + Ed25519 checked, "
                f"GBDT/catalog/verdict NOT replayed · key fp {fp[:16]}…"
            )
        else:
            summary = f"VERIFIED receipt {cid} ({rec.get('verdict_code')}) · VCVD={rec.get('provenance_seal_hash')} · Ed25519=VALID · key fp {fp[:16]}…"
        return len(errors) == 0, errors, summary

    # 4. Full bundle (`forensic-dossiers.json` or signed `sarif-gate` bundle)
    has_gate_envelope = ("gate_passed" in doc) or ("summary" in doc) or (doc.get("status") == "sarif_gated")
    dossiers = doc.get("dossiers")
    if not isinstance(dossiers, list) or (not dossiers and not has_gate_envelope):
        return False, ["Reference bundle dossiers must be a non-empty list"], ""

    signing_meta = doc.get("signing") if isinstance(doc.get("signing"), dict) else {}
    manifest = str(signing_meta.get("bundle_manifest") or BUNDLE_MANIFEST_V4)
    if manifest not in (BUNDLE_MANIFEST_V4, BUNDLE_MANIFEST_V4_1):
        return False, [f"unsupported bundle manifest {manifest!r}"], ""
    has_embedded = "router_model" in doc or "pattern_catalog" in doc
    # R2 V1-2: an embedded model is a pair. A lone router_model or pattern_catalog is refused, never
    # silently replaced by a different (auto-located) component.
    if has_embedded and not ("router_model" in doc and "pattern_catalog" in doc):
        return False, ["incomplete embedded model: router_model and pattern_catalog must be embedded together"], ""
    eff_model: dict[str, Any] | None = None
    trees_sha = ""
    cat_sha = ""
    model_scope = ""
    try:
        if explicit_model:
            eff_model = model_doc
            trees_sha, cat_sha = _model_digests(model_doc)
            if has_embedded:
                emb = (
                    model_trees_sha256(doc["router_model"]) if "router_model" in doc else "",
                    pattern_catalog_sha256(doc["pattern_catalog"]) if "pattern_catalog" in doc else "",
                )
                if emb != (trees_sha, cat_sha):
                    errors.append("embedded router_model/pattern_catalog differ from the explicit --model; refusing to replay")
            model_scope = "explicit --model"
        elif "router_model" in doc and "pattern_catalog" in doc:
            eff_model = doc
            trees_sha, cat_sha = _model_digests(doc)
            if manifest == BUNDLE_MANIFEST_V4 and (
                trees_sha != RELEASE_MODEL_TREES_SHA256 or cat_sha != RELEASE_PATTERN_CATALOG_SHA256
            ):
                errors.append(
                    "embedded router_model/pattern_catalog are not covered by the legacy v4 bundle signature "
                    "and do not match the pinned release model; pass --model or re-seal as bundle-manifest v4.1"
                )
            model_scope = (
                "embedded model signed via bundle-manifest v4.1"
                if manifest == BUNDLE_MANIFEST_V4_1
                else "legacy v4 pin covers record hashes only; embedded model matched pinned release digests"
            )
        else:
            eff_model, problem = _auto_located_model()
            if eff_model is not None:
                trees_sha, cat_sha = _model_digests(eff_model)
                model_scope = "auto-located bundled model matched pinned release digests"
            elif not signature_only:
                return False, [f"{MODEL_REQUIRED_FOR_FULL_REPLAY}: {problem}; pass --model <forensic-dossiers.json> or --signature-only"], ""
    except Exception as exc:  # noqa: BLE001 - malformed models fail closed
        return False, [f"replay model unusable ({exc})"], ""
    if manifest == BUNDLE_MANIFEST_V4_1:
        if eff_model is None:
            return False, [f"{MODEL_REQUIRED_FOR_FULL_REPLAY}: bundle-manifest v4.1 binds a model digest"], ""
        if signing_meta.get("model_trees_sha256") != trees_sha or signing_meta.get("pattern_catalog_sha256") != cat_sha:
            errors.append("bundle-manifest v4.1 model/catalog digests differ from the replay model")

    rec_hashes: list[str] = []
    gate_pairs: list[tuple[int, int]] = []
    culled_count = 0
    quarantined_count = 0
    blocking_count = 0
    legacy_policy_records = 0

    for rec in dossiers:
        rec_errs, r_sha, adj = _verify_single_record_against_model(rec, pub_bytes, trusted_pubkey_hex, eff_model)
        errors.extend(rec_errs)
        rec_hashes.append(r_sha)
        if rows is not None and isinstance(rec, dict):
            # R2 N2: rows are rendered only from what this branch verified for this entry.
            src = adj if adj is not None else rec
            rows.append(
                {
                    "label": rec.get("short_id") or rec.get("case_id"),
                    "verdict_code": src.get("verdict_code"),
                    "tp_probability": src.get("tp_probability", 0.0),
                    "best_pattern_id": src.get("best_pattern_id"),
                    "provenance_seal_hash": src.get("provenance_seal_hash"),
                    "record_ok": not rec_errs,
                    "replayed": adj is not None,
                }
            )
        vs = int(adj["verdict_state"] if adj is not None else rec.get("verdict_state", -1))
        ra = int(adj["router_action"] if adj is not None else rec.get("router_action", -1))
        bucket = gate_bucket(vs, ra)
        gate_pairs.append((vs, ra))
        if bucket == "culled":
            culled_count += 1
        elif bucket == "blocking":
            blocking_count += 1
        elif bucket == "quarantined":
            quarantined_count += 1
        else:
            errors.append(f"{rec.get('case_id', 'UNKNOWN') if isinstance(rec, dict) else 'UNKNOWN'}: invalid verdict_state/router_action")
        if adj is not None and adj.get("adjudication_policy") == "legacy-aggregate-replay":
            legacy_policy_records += 1

    bundle_msg = build_bundle_message(rec_hashes, manifest, trees_sha, cat_sha)
    calc_b_sha = hashlib.sha256(bundle_msg).hexdigest()
    expected_b_sha = doc.get("bundle_sha256") or signing_meta.get("bundle_sha256")
    if not expected_b_sha or calc_b_sha != expected_b_sha:
        errors.append("bundle_sha256 mismatch")
    if bundle_hash is not None and calc_b_sha != bundle_hash.lower():
        errors.append("pinned --bundle-hash mismatch")
    # R3-3 / V2-8: a declared bundle signer must be the verification key itself.
    if "public_key_hex" in signing_meta and str(signing_meta.get("public_key_hex")).lower() != trusted_pubkey_hex.lower():
        errors.append("bundle signing.public_key_hex is not the verification key")
    try:
        b_sig_bytes = bytes.fromhex(str(signing_meta.get("bundle_signature_hex", "")))
    except ValueError:
        b_sig_bytes = b""
    if not ed25519_verify(pub_bytes, bundle_msg, b_sig_bytes):
        errors.append("bundle Ed25519 signature invalid")

    gate_label = ""
    if has_gate_envelope:
        if eff_model is None:
            errors.append(f"{MODEL_REQUIRED_FOR_FULL_REPLAY}: a SARIF gate decision cannot be checked without replay")
        # R2 V1-1 (contract C4): a positive schema check. A v4.1 gate receipt signs its schema and
        # the adjudicated inputs; a legacy v4 receipt is verify-only and labeled; anything else fails.
        s_chk = doc.get("summary") if isinstance(doc.get("summary"), dict) else {}
        v41_fields = [k for k in ("receipt_schema", "adjudication_inputs_sha256", "scan_ref") if k in s_chk]
        if doc.get("status") == "sarif_gated":
            if doc.get("schema") == SARIF_GATE_RECEIPT_SCHEMA:
                if s_chk.get("receipt_schema") != SARIF_GATE_RECEIPT_SCHEMA:
                    errors.append("SARIF gate summary.receipt_schema does not match the receipt schema")
                for rec in dossiers:
                    if not isinstance(rec, dict) or rec.get("adjudication_semantics") != ADJUDICATION_SEMANTICS_V2:
                        errors.append("v4.1 SARIF gate dossier is not adjudicated under stage-evidence v2")
                        break
                try:
                    calc_inputs = adjudication_inputs_sha256(dossiers)
                except (TypeError, ValueError) as exc:
                    calc_inputs = ""
                    errors.append(f"cannot project adjudication inputs ({exc})")
                if not calc_inputs or s_chk.get("adjudication_inputs_sha256") != calc_inputs:
                    errors.append("SARIF gate summary.adjudication_inputs_sha256 does not match the returned dossiers")
                # R4-8 (R5): a v4.1 gate receipt without its request commitment is not a gate
                # receipt. Generic verification refuses it, as the remote verifier already does.
                if s_chk.get("input_mode") not in ("candidates", "sarif") or not re.fullmatch(
                    r"[0-9a-f]{64}", str(s_chk.get("request_candidates_sha256", ""))
                ):
                    errors.append(
                        "v4.1 SARIF gate summary carries no request commitment "
                        "(input_mode and request_candidates_sha256 are required)"
                    )
                if "scan_ref" in s_chk:
                    sr = s_chk.get("scan_ref")
                    if (
                        not isinstance(sr, dict)
                        or sorted(sr) != ["commit_sha", "repository"]
                        or not isinstance(sr.get("repository"), str)
                        or not isinstance(sr.get("commit_sha"), str)
                        or not COMMIT_SHA_RE.match(sr.get("commit_sha"))
                    ):
                        errors.append("SARIF gate summary.scan_ref is malformed")
                gate_label = f" · gate receipt {SARIF_GATE_RECEIPT_SCHEMA}"
            elif doc.get("schema") == LEGACY_SARIF_GATE_RECEIPT_SCHEMA:
                if v41_fields:
                    errors.append(f"legacy v4 SARIF gate receipt carries v4.1 fields {v41_fields}; mixed envelope refused")
                gate_label = " · LEGACY v4 SARIF gate receipt (verify-only; inputs not bound beyond the request digest)"
            else:
                errors.append(f"unsupported SARIF gate receipt schema {doc.get('schema')!r}")
        elif doc.get("schema") != "vericull.local-sarif-report.v4":
            errors.append(f"unsupported gate envelope schema {doc.get('schema')!r}")
        elif v41_fields:
            errors.append(f"local SARIF report carries Edge gate fields {v41_fields}")
        # R5-4 / R5-5: the decision and its counts are replayed under the policy the summary
        # names; a historical summary is recognized under the rule it was issued with.
        s_obj = doc.get("summary")
        gate_errs, policy_label = replay_gate_summary(gate_pairs, doc.get("gate_passed"), s_obj)
        errors.extend(gate_errs)
        gate_label += policy_label

        gate_sig_hex = str(signing_meta.get("gate_signature_hex", ""))
        if gate_sig_hex:
            gate_msg = _build_sarif_gate_canonical_bytes(
                calc_b_sha, bool(doc.get("gate_passed")), s_obj if isinstance(s_obj, dict) else {}
            )
            try:
                gate_sig_bytes = bytes.fromhex(gate_sig_hex)
            except ValueError:
                gate_sig_bytes = b""
            if not ed25519_verify(pub_bytes, gate_msg, gate_sig_bytes):
                errors.append("SARIF gate_signature_hex Ed25519 invalid")
        else:
            errors.append("SARIF gated receipt missing signing.gate_signature_hex")

    if eff_model is None:
        summary = (
            f"SIGNATURE_ONLY_VERIFIED (MODEL_REPLAY_SKIPPED) {len(dossiers)} dossiers · lexical sweep + Ed25519 checked, "
            f"GBDT/catalog/verdict NOT replayed · key fp {fp[:16]}… · bundle {calc_b_sha}"
        )
    else:
        summary = (
            f"VERIFIED {len(dossiers)} dossiers · Ed25519 key fp {fp[:16]}… · bundle {calc_b_sha} · "
            f"manifest {manifest} ({model_scope}){gate_label}"
        )
        if legacy_policy_records:
            # R4-4: authenticated historical results are reported apart from current-policy issuance.
            summary += (
                f" · {legacy_policy_records} of {len(dossiers)} replayed under the historical aggregate policy "
                "(authentic as issued; not eligible for issuance under stage-evidence v2)"
            )
    return len(errors) == 0, errors, summary


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------
def cmd_local_sarif(args: argparse.Namespace) -> int:
    try:
        sarif_doc = _load_json_strict(args.sarif)
    except ValueError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 3
    # R2 N10: an explicit --model, or the packaged model pinned to the release digests.
    model_doc, problem = _trusted_model(args.model)
    if model_doc is None:
        print(
            f"ERROR --model <forensic-dossiers.json> is required ({problem})",
            file=sys.stderr,
        )
        return 3
    repo_root = Path(args.repo_root) if args.repo_root else None
    try:
        candidates = _extract_sarif_candidates(sarif_doc, repo_root)
    except ValueError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 3

    adjudicated: list[dict[str, Any]] = []
    blocking = 0
    confirmed_blocking = 0
    culled = 0
    quarantined = 0

    for cand in candidates:
        # R2 V1-4: local issuance uses stage-evidence semantics and records that it did.
        cand["adjudication_semantics"] = ADJUDICATION_SEMANTICS_V2
        try:
            adj = adjudicate_record(cand, model_doc["router_model"], model_doc.get("pattern_catalog", []))
        except ValueError as exc:
            print(f"ERROR {cand.get('case_id')}: {exc}", file=sys.stderr)
            return 3
        merged = {
            **cand,
            "cwe_id": adj["cwe_id"],
            "verdict_state": adj["verdict_state"],
            "verdict_code": adj["verdict_code"],
            "router_action": adj["router_action"],
            "action_code": adj["action_code"],
            "tp_probability": adj["tp_probability"],
            "highest_stage": adj["highest_stage"],
            "stage_code": adj["stage_code"],
            "repro_quorum_met": adj["repro_quorum_met"],
            "claims_total": adj["claims_total"],
            "claims_passed": adj["claims_passed"],
            "failed_claim_index": adj["failed_claim_index"],
            "matched_offsets": adj["matched_offsets"],
            "comment_shadow_offsets": adj["comment_shadow_offsets"],
            "wilson_ci95": adj["wilson_ci95"],
            "best_pattern_id": adj["best_pattern_id"],
            "best_pattern_overlap": adj["best_pattern_overlap"],
            "top_pattern_score": adj["top_pattern_score"],
            "sweep_digest_hex": adj["sweep_digest_hex"],
            "provenance_seal_hash": adj["provenance_seal_hash"],
        }
        bucket = gate_bucket(adj["verdict_state"], adj["router_action"])
        if bucket == "blocking":
            blocking += 1
            if gate_bucket_v2(adj["verdict_state"], adj["router_action"]) == "confirmed":
                confirmed_blocking += 1
        elif bucket == "culled":
            culled += 1
        elif bucket == "quarantined":
            quarantined += 1
        else:
            print(f"ERROR {cand.get('case_id')}: invalid verdict_state/router_action", file=sys.stderr)
            return 3
        adjudicated.append(merged)
        print(
            f"SARIF {merged['case_id']} ({merged['file_path']}) -> {merged['verdict_code']} | "
            f"P={merged['tp_probability']:.4f} ({merged['action_code']}) | VCVD={merged['provenance_seal_hash']}"
        )

    review_required = culled + quarantined
    gate_status = _sarif_gate_status(blocking, review_required)
    out_report = {
        "schema": "vericull.local-sarif-report.v4",
        "gate_passed": gate_status == "PASSED",
        "summary": {
            "total": len(adjudicated),
            "culled": culled,
            "quarantined": quarantined,
            **gate_policy_summary_fields(confirmed_blocking, blocking - confirmed_blocking),
            "review_required": review_required,
            "gate_status": gate_status,
        },
        "dossiers": adjudicated,
    }
    if args.out:
        Path(args.out).write_text(json.dumps(out_report, indent=2) + "\n", encoding="utf-8")
    print(f"GATE  total={len(adjudicated)} culled={culled} quarantined={quarantined} blocking={blocking} status={gate_status}")
    return 0 if out_report["gate_passed"] else 2


def _resolve_verify_key(args: argparse.Namespace) -> tuple[str | None, str]:
    """N2: the trusted key for a remote result. Omitted (None) selects the pinned publisher key;
    any supplied value, including "", must be exactly 64 hex characters."""
    val = getattr(args, "verify_key", None)
    if val is None:
        return DEFAULT_PUBLIC_KEY_HEX, ""
    problem = pin_problem(val, "--verify-key")
    return (None, problem) if problem else (val.lower(), "")


def _unverified_exit(what: str) -> int:
    """R2 N6: an unauthenticated remote result is never reported as success."""
    print(f"UNVERIFIED {what}: --insecure-no-verify skipped publisher verification; not a result", file=sys.stderr)
    return 3


def cmd_remote_sarif(args: argparse.Namespace) -> int:
    try:
        sarif_doc = _load_json_strict(args.sarif)
    except ValueError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 3
    verify_key, key_problem = _resolve_verify_key(args)
    if verify_key is None:
        print(f"ERROR {key_problem}", file=sys.stderr)
        return 3
    scan_ref = None
    if args.repository is not None or args.commit_sha is not None:
        if not args.repository or not args.commit_sha or not COMMIT_SHA_RE.match(str(args.commit_sha)):
            print("ERROR --repository and --commit-sha (40 or 64 lowercase hex) are required together", file=sys.stderr)
            return 3
        if len(args.repository) > 256:
            print("ERROR --repository exceeds 256 characters", file=sys.stderr)
            return 3
        scan_ref = {"commit_sha": str(args.commit_sha), "repository": str(args.repository)}
    repo_root = Path(args.repo_root) if args.repo_root else None
    try:
        candidates = _extract_sarif_candidates(sarif_doc, repo_root)
    except ValueError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 3

    if len(candidates) > MAX_EDGE_SARIF_RESULTS:
        print(
            f"ERROR SARIF batch contains {len(candidates)} findings (Edge limit is {MAX_EDGE_SARIF_RESULTS}); "
            "split the batch or run offline `vericull local-sarif`.",
            file=sys.stderr,
        )
        return 3

    base_url = args.api_url.rstrip("/")
    try:
        # Exactly one input mode (`candidates`); the Edge gate refuses ambiguous dual-mode requests.
        sarif_request_sha256(candidates)  # fail before any network call if the scan cannot be digested
        body: dict[str, Any] = {"candidates": candidates}
        if scan_ref is not None:
            body["scan_ref"] = scan_ref
        resp = _http_post_json(f"{base_url}/api/v1/sarif-gate", body, args.token)
    except (RuntimeError, ValueError, TypeError) as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 3
    if args.insecure_no_verify:
        return _unverified_exit("SARIF gate response")

    model_doc = None
    if getattr(args, "model", None):
        model_doc, problem = _trusted_model(args.model)
        if model_doc is None:
            print(f"ERROR {problem}", file=sys.stderr)
            return 3
    ok, errs, summary, gate_passed = verify_sarif_gate_receipt(resp, verify_key, candidates, model_doc, scan_ref)
    if not ok:
        for e in errs:
            print(f"FAIL  {e}", file=sys.stderr)
        return 3
    print(summary)
    if args.out:
        Path(args.out).write_text(json.dumps(resp, indent=2) + "\n", encoding="utf-8")
    # Exit 0 only on the authenticated, request-bound decision derived from signed fields.
    return 0 if gate_passed else 2


# A sanitizer *report*, not a mention of the sanitizer. A clean KASAN-enabled boot prints
# "kasan: KernelAddressSanitizer initialized"; that line is not a fault.
_SANITIZER_REPORT_RE = re.compile(
    r"bug: (?:kasan|kfence|kcsan|kmsan):"            # kernel report headers
    r"|kasan: [a-z0-9-]+ in "                         # "KASAN: null-ptr-deref in range ..." (no BUG: prefix)
    r"|error: (?:hw)?addresssanitizer:"               # ASan / HWASan
    r"|warning: (?:memory|thread)sanitizer:"          # MSan / TSan
    r"|warning: data race"                            # Go race detector
    r"|ubsan: [a-z0-9][a-z0-9 -]* (?:in|by) "         # kernel UBSAN, old and new wording
    r"|ubsan: [a-z0-9][a-z0-9 -]*:"                   # "Internal error: UBSAN: array index out of bounds:"
    r"|:[0-9]+:[0-9]+: runtime error:"                # userland UBSan "file.c:3:5: runtime error: ..."
)


def kasan_stage_passes(boot_logs: list[str]) -> dict[str, Any]:
    """Per-stage run counts (V1-4): a run counts toward S2 when it carries a sanitizer report,
    toward S3 when that report also shows a write primitive or the impact witness, and toward S4
    only when it carries the impact witness itself."""
    s2 = s3 = s4 = 0
    first_fault_log = ""
    first_witness = ""
    for lg in boot_logs:
        low = lg.lower()
        if not _SANITIZER_REPORT_RE.search(low):
            continue
        s2 += 1
        if not first_fault_log:
            first_fault_log = lg
        witness = "uid_ctx:" in low and "impact_" in low and low.find("impact_") > low.find("uid_ctx:")
        if witness or re.search(r"write of size|overwrite|corrupt_write", low):
            s3 += 1
        if witness:
            s4 += 1
            if not first_witness:
                first_witness = lg
    return {
        "s2_passes": s2,
        "s3_passes": s3,
        "s4_passes": s4,
        "first_fault_log": first_fault_log,
        "first_witness": first_witness,
    }


def _stage_quorum(stage_passes: int, attempts: int) -> bool:
    """VC-R04 quorum for ONE stage, computed from the runs that reached that stage only."""
    if attempts < 4 or stage_passes <= 0:
        return False
    lo, _ = compute_wilson_ci95_raw(stage_passes, attempts)
    return lo >= f32(0.50)


def kasan_stage_mask_and_passes(stage_passes: dict[str, Any], attempts: int) -> tuple[int, int]:
    """Map per-stage counts onto the engine record so the engine can never certify a stage from
    another stage's runs. The engine certifies S4 (S3) when the S4 (S3) bit is set AND
    Wilson(repro_passes, attempts) meets quorum, so `repro_passes` is set to the count of runs
    that reached the highest bit kept, and a higher bit whose own runs miss quorum is cleared
    whenever the lower count would meet quorum. 1/4 S4 runs therefore never become
    VERIFIED_DETERMINISTIC_IMPACT. Returns (stage_mask, repro_passes)."""
    s2 = int(stage_passes["s2_passes"])
    s3 = int(stage_passes["s3_passes"])
    s4 = int(stage_passes["s4_passes"])
    mask = 0x01
    if s2 > 0:
        mask |= (1 << 1) | (1 << 2)
    if _stage_quorum(s4, attempts):
        return mask | (1 << 3) | (1 << 4), s4
    if _stage_quorum(s3, attempts):
        return mask | (1 << 3), s3
    if not _stage_quorum(s2, attempts):
        # No quorum at any stage: keep the reached S3/S4 bits so the engine flags the finding as
        # flaky and caps it at S2 (it cannot promote without quorum).
        if s3 > 0:
            mask |= 1 << 3
        if s4 > 0:
            mask |= 1 << 4
    return mask, s2


def cmd_kasan_collect(args: argparse.Namespace) -> int:
    logs_path = Path(args.logs_dir)
    if logs_path.is_dir():
        files = sorted(p for p in logs_path.iterdir() if p.suffix.lower() in (".log", ".txt"))
        boot_logs = [p.read_text(encoding="utf-8", errors="replace") for p in files]
    else:
        raw_doc = _load_json_strict(logs_path)
        boot_logs = [str(x) for x in (raw_doc["runs"] if isinstance(raw_doc, dict) else raw_doc)]

    if not boot_logs:
        print("ERROR no boot/run logs found", file=sys.stderr)
        return 3

    try:
        src_text = _read_text_exact(Path(args.source), "source file")
    except ValueError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 3
    claims = [_parse_claim_arg(c, 0) for c in args.claim] + [_parse_claim_arg(c, 1) for c in args.absent]
    if not claims:
        print("ERROR at least one --claim or --absent needle is required", file=sys.stderr)
        return 3

    attempts = len(boot_logs)
    stage_passes = kasan_stage_passes(boot_logs)
    # R2 V1-4 (contract C1): the record carries the real per-stage counts (S4 runs are a subset of
    # S3 runs, which are a subset of faulted S2 runs) and every reached stage bit. The engine then
    # certifies a stage only from that stage's own count, so the mapping no longer has to rewrite
    # repro_passes to protect callers that drop stage evidence.
    s2c, s3c, s4c = (int(stage_passes[k]) for k in ("s2_passes", "s3_passes", "s4_passes"))
    stage_mask = 0x01 | ((1 << 1) | (1 << 2) if s2c > 0 else 0) | ((1 << 3) if s3c > 0 else 0) | ((1 << 4) if s4c > 0 else 0)
    passes = s2c
    first_fault_log = stage_passes["first_fault_log"]
    first_witness = stage_passes["first_witness"]

    rec_in = {
        "case_id": args.case_id,
        "file_path": args.file_path or Path(args.source).name,
        "vuln_class": args.vuln_class,
        "source_snippet": src_text,
        "claims": claims,
        "repro_passes": passes,
        "repro_attempts": len(boot_logs),
        "s3_passes": s3c,
        "s4_passes": s4c,
        "has_static_invariant": 1 if (args.static_invariant or args.bounded_check) else 0,
        "stage_mask": stage_mask,
        "adjudication_semantics": ADJUDICATION_SEMANTICS_V2,
        "telemetry": {
            "severity": "critical" if (stage_mask & (1 << 4)) else ("high" if stage_passes["s2_passes"] > 0 else "medium"),
            "confidence": round(min(0.95, 0.45 + 0.50 * (stage_passes["s2_passes"] / max(1, attempts))), 2),
            "sanitizer_log": first_fault_log[:2000],
            "witness_log": first_witness[:1000],
            "analysis_text": (
                f"Collected {stage_passes['s2_passes']}/{attempts} faulted runs "
                f"(S3 {stage_passes['s3_passes']}/{attempts}, S4 {stage_passes['s4_passes']}/{attempts}) "
                f"via vericull kasan-collect; repro_passes={passes} counts faulted runs, s3/s4_passes the runs reaching each stage."
            ),
        },
    }

    if args.api_url:
        post_body = {k: v for k, v in rec_in.items() if k != "adjudication_semantics"}
        try:
            resp = _http_post_json(f"{args.api_url.rstrip('/')}/api/v1/adjudicate", post_body, args.token)
        except (RuntimeError, ValueError) as exc:
            print(f"ERROR {exc}", file=sys.stderr)
            return 3
        if args.insecure_no_verify:
            return _unverified_exit("KASAN adjudication response")
        # R2 N6: the trusted publisher key by default, the exact response type, a full signature and
        # replay check, and the signed adjudication inputs must equal what was sent.
        if not isinstance(resp, dict) or resp.get("status") != "adjudicated" or document_kinds(resp) != ["single dossier"]:
            print("FAIL  response is not a single adjudicated dossier receipt", file=sys.stderr)
            return 3
        verify_key, key_problem = _resolve_verify_key(args)
        if verify_key is None:
            print(f"FAIL  {key_problem}", file=sys.stderr)
            return 3
        ok, errs, _ = verify_document(resp, verify_key)
        if ok:
            try:
                if canonical_json(adjudication_input_projection(resp["dossier"])) != canonical_json(
                    issued_input_projection(post_body, "LIVE-API-0001")
                ):
                    ok, errs = False, ["signed dossier inputs differ from the submitted KASAN record"]
            except (TypeError, ValueError, KeyError) as exc:
                ok, errs = False, [f"signed dossier inputs cannot be projected ({exc})"]
        if not ok:
            for e in errs:
                print(f"FAIL  {e}", file=sys.stderr)
            return 3
        d = resp["dossier"]
        if args.out:
            Path(args.out).write_text(json.dumps(resp, indent=2) + "\n", encoding="utf-8")
        print(
            f"OK    {d['case_id']} | runs={passes}/{len(boot_logs)} | stage={d['stage_code']} | "
            f"Wilson95={d['wilson_ci95']} | verdict={d['verdict_code']}"
        )
        return 0

    m_doc, problem = _trusted_model(args.model)
    if m_doc is None:
        print(f"ERROR either --model (offline) or --api-url (remote signing) is required ({problem})", file=sys.stderr)
        return 3
    adj = adjudicate_record(rec_in, m_doc["router_model"], m_doc.get("pattern_catalog", []))
    out_doc = {
        "status": "local_adjudicated",
        "dossier": {**rec_in, **adj},
        "stage_passes": {k: stage_passes[k] for k in ("s2_passes", "s3_passes", "s4_passes")},
    }
    if args.out:
        Path(args.out).write_text(json.dumps(out_doc, indent=2) + "\n", encoding="utf-8")
    print(
        f"OK    {rec_in['case_id']} | runs={passes}/{len(boot_logs)} | stage={adj['stage_code']} | "
        f"Wilson95={adj['wilson_ci95']} | verdict={adj['verdict_code']}"
    )
    return 0


def _local_suite_result(service_id: str, payload: dict[str, Any], args: argparse.Namespace) -> tuple[Any, str]:
    if service_id not in SUITE_SERVICES:
        raise ValueError(f"Unknown service {service_id}")
    m_doc = None
    if service_id == "route-budget":
        m_doc, problem = _trusted_model(getattr(args, "model", None))
        if m_doc is None:
            return None, f"--model <forensic-dossiers.json> is required for route-budget ({problem})"
    return _local_suite_replay(service_id, payload, m_doc), ""


def _run_suite_cli(service_id: str, payload: dict[str, Any], args: argparse.Namespace) -> int:
    if getattr(args, "api_url", None):
        try:
            resp = _http_post_json(
                f"{args.api_url.rstrip('/')}/api/v1/suite/{service_id}",
                payload,
                getattr(args, "token", None),
            )
        except (RuntimeError, ValueError) as exc:
            print(f"ERROR {exc}", file=sys.stderr)
            return 3
        if getattr(args, "insecure_no_verify", False):
            return _unverified_exit(f"suite [{service_id}] response")
        # R2 N6 / R4 N6: trusted publisher key by default, the exact v4.1 schema and service, the
        # signed input digest must equal the digest of the request that was sent (request
        # identity), and the signed result must equal a local replay of it (result replay).
        if (
            not isinstance(resp, dict)
            or resp.get("schema") != SUITE_RECEIPT_SCHEMA_V4_1
            or resp.get("service") != service_id
        ):
            print(f"FAIL  response is not a {SUITE_RECEIPT_SCHEMA_V4_1} for service {service_id}", file=sys.stderr)
            return 3
        verify_key, key_problem = _resolve_verify_key(args)
        if verify_key is None:
            print(f"FAIL  {key_problem}", file=sys.stderr)
            return 3
        ok, errs, summary = verify_document(resp, verify_key)
        if ok:
            local_res, problem = _local_suite_result(service_id, payload, args)
            if local_res is None:
                ok, errs = False, [f"cannot replay the submitted request locally: {problem}"]
            elif canonical_json(local_res) != canonical_json(resp.get("result")):
                ok, errs = False, ["signed suite result differs from a local replay of the submitted request"]
            elif resp.get("input_sha256") != suite_input_sha256(service_id, payload):
                # Request identity, separate from result replay: two different requests can
                # share one result (offsets and flags), so the signed input digest must be ours.
                ok, errs = False, ["signed suite input_sha256 is not the digest of the submitted request"]
        if not ok:
            for e in errs:
                print(f"FAIL  {e}", file=sys.stderr)
            return 3
        print(summary)
        if getattr(args, "out", None):
            Path(args.out).write_text(json.dumps(resp, indent=2) + "\n", encoding="utf-8")
        else:
            print(json.dumps(resp, indent=2))
        return 0

    res, problem = _local_suite_result(service_id, payload, args)
    if res is None:
        print(f"ERROR {problem}", file=sys.stderr)
        return 3

    seed32 = None
    pub_hex = ""
    if getattr(args, "key_file", None):
        seed32, pub_hex, _ = _load_seed_from_keyfile(args.key_file)
    receipt = _seal_suite_envelope(
        service_id, res, seed32, pub_hex, input_sha256=suite_input_sha256(service_id, payload)
    )

    if getattr(args, "out", None):
        Path(args.out).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        print(f"OK    [{service_id}] receipt_sha256={receipt['receipt_sha256']} -> {args.out}")
    else:
        print(json.dumps(receipt, indent=2))
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    kp = generate_ed25519_keypair()
    key_obj = {
        "schema": "vericull.ed25519-keypair.v4",
        "algorithm": kp["algorithm"],
        "seed_hex": kp["seed_hex"],
        "pub_hex": kp["pub_hex"],
        "public_key_hex": kp["pub_hex"],
        "public_key_fingerprint_sha256": kp["public_key_fingerprint_sha256"],
        "pkcs8_b64": kp["pkcs8_b64"],
    }
    out_path = Path(args.out)
    rotate = bool(getattr(args, "rotate", False))
    if out_path.is_symlink():
        print(f"ERROR refusing to write keypair through symlink: {out_path}", file=sys.stderr)
        return 3
    out_path.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(key_obj, indent=2) + "\n"
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    def _write_exclusive(path: Path) -> None:
        # O_CREAT | O_EXCL: the file is created by this call or the call fails. An existing
        # file (or a link planted meanwhile) is never opened, truncated or replaced.
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(body)
        except Exception:
            Path(path).unlink(missing_ok=True)
            raise

    retired_path: Path | None = None
    if not rotate:
        # R4-19: a new key is installed exclusively. Rerunning keygen can never replace (and so
        # destroy the only copy of) an existing signing key.
        try:
            _write_exclusive(out_path)
        except FileExistsError:
            print(
                f"ERROR {out_path} already exists; refusing to replace an existing signing key. "
                "Choose a new --out path, or pass --rotate to retire the existing key explicitly.",
                file=sys.stderr,
            )
            return 3
    else:
        if not out_path.is_file():
            print(f"ERROR --rotate needs an existing regular key file at {out_path}", file=sys.stderr)
            return 3
        try:
            old_fp = _load_seed_from_keyfile(out_path)[2][:16]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            print(f"ERROR --rotate cannot read the existing key at {out_path} ({exc})", file=sys.stderr)
            return 3
        retired_path = out_path.parent / f"{out_path.name}.retired-{old_fp}"
        tmp_path = out_path.parent / f".{out_path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
        try:
            # The retired copy is hard-linked first (fails if that name exists), so the old key
            # is never without a file name; only then does the new key take the destination.
            os.link(out_path, retired_path)
        except OSError as exc:
            print(f"ERROR cannot retire the existing key to {retired_path} ({exc})", file=sys.stderr)
            return 3
        try:
            _write_exclusive(tmp_path)
            os.replace(tmp_path, out_path)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

    print(f"OK    Generated Ed25519 keypair -> {out_path}")
    if retired_path is not None:
        print(f"      retired key kept at: {retired_path}")
    print(f"      pub_hex:     {kp['pub_hex']}")
    print(f"      fingerprint: {kp['public_key_fingerprint_sha256']}")
    return 0


def _signing_model(doc: dict[str, Any], explicit: str | None) -> tuple[dict[str, Any] | None, str]:
    """R2 N10 / V1-2: the trusted model new signatures are computed with. An embedded model must be
    a complete pair equal to that trusted model; there is no signing without replay."""
    trusted, problem = _trusted_model(explicit)
    has_emb = "router_model" in doc or "pattern_catalog" in doc
    if has_emb and not ("router_model" in doc and "pattern_catalog" in doc):
        return None, "incomplete embedded model: router_model and pattern_catalog must be embedded together"
    if trusted is None:
        return None, f"refusing to sign without a trusted replay model ({problem}); pass --model"
    if has_emb:
        try:
            if _model_digests(doc) != _model_digests(trusted):
                return None, "embedded router_model/pattern_catalog differ from the trusted model; refusing to sign"
        except (TypeError, ValueError, KeyError) as exc:
            return None, f"embedded model unusable ({exc})"
    return trusted, ""


SUITE_REQUEST_SCHEMA = "vericull.suite-request.v4.1"


def _rebuilt_gate_summary(
    doc: dict[str, Any], gate_counts: dict[str, int], request_path: str | None
) -> dict[str, Any]:
    """R4-8: the gate summary a new signature covers, built only from recomputed dossiers and,
    for request commitments, from the original request (`--request`)."""
    dossiers = doc["dossiers"]
    blocking, culled, quarantined = gate_counts["blocking"], gate_counts["culled"], gate_counts["quarantined"]
    confirmed = gate_counts.get("confirmed", 0)
    review_required = culled + quarantined
    gate_status = _sarif_gate_status(blocking, review_required)
    old = doc.get("summary") if isinstance(doc.get("summary"), dict) else {}
    commitments = [k for k in ("input_mode", "request_candidates_sha256", "scan_ref") if k in old]
    if doc.get("status") != "sarif_gated":
        if commitments or request_path:
            raise ValueError("a local SARIF report carries no request commitments (found: " + ", ".join(commitments or ["--request"]) + ")")
        doc["schema"] = "vericull.local-sarif-report.v4"
        return {
            "total": len(dossiers),
            "culled": culled,
            "quarantined": quarantined,
            **gate_policy_summary_fields(confirmed, blocking - confirmed),
            "review_required": review_required,
            "gate_status": gate_status,
        }
    doc["schema"] = SARIF_GATE_RECEIPT_SCHEMA
    summary: dict[str, Any] = {
        "total_sarif_results": len(dossiers),
        "culled_unanchored": culled,
        "quarantined_holds": quarantined,
        **gate_policy_summary_fields(confirmed, blocking - confirmed),
        "review_required": review_required,
        "gate_status": gate_status,
        "receipt_schema": SARIF_GATE_RECEIPT_SCHEMA,
        "adjudication_inputs_sha256": adjudication_inputs_sha256(dossiers),
    }
    if request_path is None:
        # R4-8 (R5): the Edge gate schema always commits to the request it adjudicated. Without
        # the original request there is nothing to commit to, so no v4.1 gate receipt is issued:
        # an envelope with no scanner request is a local report and is signed as one.
        if commitments:
            raise ValueError(
                "summary carries request commitments (" + ", ".join(commitments) + "); pass --request "
                "<original request JSON> so they are recomputed from the original inputs"
            )
        raise ValueError(
            "a " + SARIF_GATE_RECEIPT_SCHEMA + " gate receipt is signed only together with its original "
            "request: pass --request <original request JSON>. Without a request, sign the envelope "
            "as a vericull.local-sarif-report.v4 report (status must not be 'sarif_gated')"
        )
    req = _read_input_json(request_path)
    if not isinstance(req, dict) or not isinstance(req.get("candidates"), list) or "sarif" in req or "files" in req:
        raise ValueError("--request must be the original candidates-mode request: {\"candidates\": [...], \"scan_ref\"?: {...}}")
    cands = req["candidates"]
    if len(cands) != len(dossiers):
        raise ValueError(f"--request holds {len(cands)} candidates but the envelope holds {len(dossiers)} dossiers")
    for idx, (rec, cand) in enumerate(zip(dossiers, cands)):
        if canonical_json(adjudication_input_projection(rec)) != canonical_json(
            issued_input_projection(cand, f"SARIF-{idx + 1}")
        ):
            raise ValueError(f"dossier[{idx}] adjudication inputs differ from --request candidate {idx}")
    summary["input_mode"] = "candidates"
    summary["request_candidates_sha256"] = sarif_request_sha256(cands)
    if "scan_ref" in req:
        sr = req["scan_ref"]
        if (
            not isinstance(sr, dict)
            or sorted(sr) != ["commit_sha", "repository"]
            or not isinstance(sr.get("repository"), str)
            or not isinstance(sr.get("commit_sha"), str)
            or not COMMIT_SHA_RE.match(sr["commit_sha"])
        ):
            raise ValueError("--request scan_ref is malformed")
        summary["scan_ref"] = {"commit_sha": sr["commit_sha"], "repository": sr["repository"]}
    return summary


def cmd_sign(args: argparse.Namespace) -> int:
    seed_bytes, pub_hex, fp = _load_seed_from_keyfile(args.key_file)
    doc = _load_json_strict(args.input_path)
    if not isinstance(doc, dict) or len(document_kinds(doc)) > 1:
        print(f"ERROR refusing to sign a mixed or non-object envelope ({document_kinds(doc)})", file=sys.stderr)
        return 3

    def _finish(final_doc: dict[str, Any], model_for_replay: dict[str, Any] | None, label: str) -> int:
        # R4-8: nothing is written and SIGNED is never printed until the finished envelope
        # verifies under the signing key, exactly as a relying party would check it.
        ok, errs, _ = verify_document(final_doc, pub_hex, None, model_for_replay)
        if not ok:
            for e in errs:
                print(f"ERROR finished envelope does not verify: {e}", file=sys.stderr)
            return 3
        Path(args.out).write_text(json.dumps(final_doc, indent=2) + "\n", encoding="utf-8")
        print(f"SIGNED {label} -> {args.out} · key fp {fp[:16]}…")
        return 0

    if doc.get("schema") in SUITE_RECEIPT_SCHEMAS or doc.get("schema") == SUITE_REQUEST_SCHEMA:
        # N10: a Suite signature is only ever placed on a result this program recomputed from
        # the original payload of a supported service. A supplied result is compared with that
        # replay; it is never signed as given.
        service = doc.get("service")
        if not isinstance(service, str) or service not in SUITE_SERVICES:
            print(f"ERROR refusing to sign: unknown suite service {service!r}", file=sys.stderr)
            return 3
        try:
            if doc.get("schema") == SUITE_REQUEST_SCHEMA:
                payload = doc.get("payload")
            elif getattr(args, "payload", None):
                payload = _read_input_json(args.payload)
            else:
                payload = None
            if not isinstance(payload, dict):
                print(
                    "ERROR refusing to sign a suite result without its original payload; pass "
                    f"--payload <payload.json> or a {SUITE_REQUEST_SCHEMA} document (the result is recomputed locally)",
                    file=sys.stderr,
                )
                return 3
            local_res, problem = _local_suite_result(service, payload, args)
            if local_res is None:
                print(f"ERROR {problem}", file=sys.stderr)
                return 3
            if doc.get("schema") in SUITE_RECEIPT_SCHEMAS and canonical_json(local_res) != canonical_json(
                doc.get("result")
            ):
                print("ERROR refusing to sign: the supplied result differs from a local replay of the payload", file=sys.stderr)
                return 3
            signed = _seal_suite_envelope(
                service, local_res, seed_bytes, pub_hex, input_sha256=suite_input_sha256(service, payload)
            )
        except (OSError, ValueError, TypeError, KeyError) as exc:
            print(f"ERROR refusing to sign: {exc}", file=sys.stderr)
            return 3
        return _finish(signed, None, f"suite receipt [{service}]")

    if doc.get("schema") == "vericull.attestation-receipt.v4" or "attestation" in doc:
        att = doc["attestation"]
        msg = ("VERICULL-ATTEST-V4\n" + canonical_json(att)).encode("utf-8")
        doc["schema"] = "vericull.attestation-receipt.v4"
        doc["receipt_sha256"] = hashlib.sha256(msg).hexdigest()
        doc["signer_pubkey_hex"] = pub_hex
        doc["ed25519_signature_hex"] = ed25519_sign(seed_bytes, msg).hex()
        doc["signing"] = {
            "algorithm": "Ed25519 (RFC 8032, pure-stdlib)",
            "public_key_hex": pub_hex,
            "public_key_fingerprint_sha256": fp,
        }
        return _finish(doc, None, f"attestation {att.get('reference_id')}")

    if "dossiers" in doc:
        eff_model, problem = _signing_model(doc, getattr(args, "model", None))
        if eff_model is None:
            print(f"ERROR {problem}", file=sys.stderr)
            return 3
        rec_hashes: list[str] = []
        gate_counts = {"blocking": 0, "culled": 0, "quarantined": 0, "confirmed": 0}
        for rec in doc["dossiers"]:
            # R2 V1-4: newly signed records are adjudicated under stage-evidence semantics.
            rec["adjudication_semantics"] = ADJUDICATION_SEMANTICS_V2
            adj = adjudicate_record(rec, eff_model["router_model"], eff_model.get("pattern_catalog", []))
            bucket = gate_bucket(adj["verdict_state"], adj["router_action"])
            if bucket not in gate_counts:
                print(f"ERROR {rec.get('case_id')}: invalid verdict_state/router_action", file=sys.stderr)
                return 3
            gate_counts[bucket] += 1
            if gate_bucket_v2(adj["verdict_state"], adj["router_action"]) == "confirmed":
                gate_counts["confirmed"] += 1
            for k in AUTHORITATIVE_DOSSIER_FIELDS:
                rec[k] = adj[k]
            rec["signer_pubkey_hex"] = pub_hex
            canon = build_canonical_record_string(rec, adj).encode("utf-8")
            r_sha = hashlib.sha256(canon).hexdigest()
            rec["record_sha256"] = r_sha
            rec["ed25519_signature_hex"] = ed25519_sign(seed_bytes, canon).hex()
            rec_hashes.append(r_sha)

        # V1-2 / R2 V1-2: every new bundle is sealed under bundle-manifest v4.1, whose signature covers
        # the canonical model-tree and VCPC catalog digests of the model that adjudicated it, whether
        # or not the bundle embeds that model. The legacy v4 manifest is verify-only.
        manifest = BUNDLE_MANIFEST_V4_1
        trees_sha = model_trees_sha256(eff_model["router_model"])
        cat_sha = pattern_catalog_sha256(eff_model.get("pattern_catalog", []))
        bundle_msg = build_bundle_message(rec_hashes, manifest, trees_sha, cat_sha)
        b_sha = hashlib.sha256(bundle_msg).hexdigest()
        b_sig = ed25519_sign(seed_bytes, bundle_msg).hex()
        doc["bundle_sha256"] = b_sha
        signing_obj: dict[str, Any] = {
            "algorithm": "Ed25519 (RFC 8032, pure-stdlib)",
            "public_key_hex": pub_hex,
            "public_key_fingerprint_sha256": fp,
            "bundle_manifest": manifest,
            "bundle_sha256": b_sha,
            "bundle_signature_hex": b_sig,
        }
        signing_obj["model_trees_sha256"] = trees_sha
        signing_obj["pattern_catalog_sha256"] = cat_sha
        if "gate_passed" in doc or "summary" in doc or doc.get("status") == "sarif_gated":
            # R4-8: the gate decision and every count are rebuilt from the dossiers recomputed
            # above. Nothing from the submitted `gate_passed` or `summary` is signed, and a
            # request commitment is recomputed from the original request or refused.
            try:
                new_summary = _rebuilt_gate_summary(doc, gate_counts, getattr(args, "request", None))
            except (OSError, ValueError, TypeError, KeyError) as exc:
                print(f"ERROR refusing to sign the gate envelope: {exc}", file=sys.stderr)
                return 3
            doc["summary"] = new_summary
            doc["gate_passed"] = new_summary["gate_status"] == "PASSED"
            gate_msg = _build_sarif_gate_canonical_bytes(b_sha, doc["gate_passed"], new_summary)
            signing_obj["gate_signature_hex"] = ed25519_sign(seed_bytes, gate_msg).hex()
        doc["signing"] = signing_obj

        # Also re-sign embedded RTL & Suite preset receipts (`M13` clean-key consistency)
        if isinstance(doc.get("rtl_presets"), list):
            for rtl_item in doc["rtl_presets"]:
                if isinstance(rtl_item, dict) and "payload" in rtl_item:
                    rtl_res = run_rtl_prover(rtl_item["payload"])
                    rtl_item["expected_receipt"] = _seal_suite_envelope(
                        "rtl-prove",
                        rtl_res,
                        seed_bytes,
                        pub_hex,
                        input_sha256=suite_input_sha256("rtl-prove", rtl_item["payload"]),
                    )

        if isinstance(doc.get("suite_presets"), dict):
            for svc_id, sp_item in doc["suite_presets"].items():
                if not isinstance(sp_item, dict) or "payload" not in sp_item:
                    continue
                pl = sp_item["payload"]
                # N10: only a supported service is re-signed, and only over a local replay of
                # its payload. An unknown service's supplied result is never signed.
                if svc_id not in SUITE_SERVICES:
                    print(f"ERROR refusing to sign: unknown suite preset service {svc_id!r}", file=sys.stderr)
                    return 3
                try:
                    s_res = _local_suite_replay(svc_id, pl, eff_model)
                    sp_item["expected_receipt"] = _seal_suite_envelope(
                        svc_id, s_res, seed_bytes, pub_hex, input_sha256=suite_input_sha256(svc_id, pl)
                    )
                except (ValueError, TypeError, KeyError) as exc:
                    print(f"ERROR refusing to sign suite preset {svc_id!r}: {exc}", file=sys.stderr)
                    return 3

        # R4-13 (R5): the preset name index is re-signed with the same key as the presets.
        if isinstance(doc.get("rtl_presets"), list) or isinstance(doc.get("suite_presets"), dict):
            try:
                doc["preset_index"] = seal_preset_index(doc, seed_bytes, pub_hex)
            except (ValueError, TypeError, KeyError) as exc:
                print(f"ERROR refusing to sign the preset index: {exc}", file=sys.stderr)
                return 3

        return _finish(doc, eff_model, f"{len(doc['dossiers'])} dossiers · bundle={b_sha}")

    target = doc.get("dossier", doc)
    # R2 N10: never a working-directory model, and never sign submitted verdict fields unreplayed.
    m_doc, problem = _trusted_model(getattr(args, "model", None))
    if m_doc is None:
        print(f"ERROR refusing to sign without a trusted replay model ({problem}); pass --model", file=sys.stderr)
        return 3
    target["adjudication_semantics"] = ADJUDICATION_SEMANTICS_V2  # R2 V1-4
    adj_single = adjudicate_record(target, m_doc["router_model"], m_doc.get("pattern_catalog", []))
    for k in AUTHORITATIVE_DOSSIER_FIELDS:
        target[k] = adj_single[k]
    target["signer_pubkey_hex"] = pub_hex
    canon = build_canonical_record_string(target, adj_single).encode("utf-8")
    target["record_sha256"] = hashlib.sha256(canon).hexdigest()
    target["ed25519_signature_hex"] = ed25519_sign(seed_bytes, canon).hex()
    return _finish(doc, m_doc, f"single dossier {target.get('case_id')}")


def cmd_verify(args: argparse.Namespace) -> int:
    try:
        if args.path == "-":
            doc = strict_json_loads(sys.stdin.read())
        else:
            target_p = _resolve_bundle_path(args.path)
            if target_p is None:
                raise FileNotFoundError(args.path or "Cannot locate the bundled forensic-dossiers.json")
            doc = _load_json_strict(target_p)
        m_doc = _load_json_strict(args.model) if args.model else None
    except ValueError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    # N2: pins are validated before dispatch; "" is a supplied (malformed) pin, not an omitted one.
    for what, val, optional in (("--key", args.key, False), ("--bundle-hash", args.bundle_hash, True)):
        if val is None and optional:
            continue
        problem = pin_problem(val, what)
        if problem:
            print(f"FAIL  {problem}", file=sys.stderr)
            return 1
    sig_only = bool(getattr(args, "signature_only", False))
    rows: list[dict[str, Any]] = []
    ok, errs, summary = verify_document(doc, args.key, args.bundle_hash, m_doc, signature_only=sig_only, rows=rows)
    if not ok:
        for e in errs:
            print(f"FAIL  {e}", file=sys.stderr)
        return 1
    replay_skipped = summary.startswith("SIGNATURE_ONLY_VERIFIED")
    # R2 N2: per-entry rows come only from the typed results of the bundle branch that verified them.
    for row in rows:
        if not row["record_ok"]:
            print(f"FAIL  {row['label']}: entry did not verify", file=sys.stderr)
            return 1
        status = "SIG-ONLY" if replay_skipped or not row["replayed"] else "OK   "
        print(
            f"{status} {row['label']} ({row['verdict_code']}) | P(64t)={float(row['tp_probability'] or 0.0):.4f} | "
            f"pattern={row['best_pattern_id']} | VCVD={row['provenance_seal_hash']} | Ed25519=VALID"
            + (" | MODEL_REPLAY_SKIPPED" if replay_skipped else "")
        )
    print(summary)
    return 0


def _v5_modules() -> tuple[Any, Any, Any]:
    """ABI 500 lives in the installed package only. The single-file CLI carries no core_v5
    module, so there the v5 commands refuse to run instead of answering with ABI 402."""
    try:
        from . import core_v5, core_v5_adjudicate, core_v5_receipt
    except ImportError as exc:
        raise RuntimeError(
            "ABI 500 commands need the installed vericull package (vericull.core_v5*); "
            f"the single-file CLI does not carry them ({exc})"
        ) from exc
    return core_v5, core_v5_adjudicate, core_v5_receipt


def _v5_ops_module() -> Any:
    """High-level Phase 18+ CLI commands live in the installed package only."""
    try:
        from . import cli_v5_ops
    except ImportError as exc:
        raise RuntimeError(
            "This v5 CLI command needs the installed vericull package (vericull.cli_v5_ops); "
            f"the single-file CLI does not carry it ({exc})"
        ) from exc
    return cli_v5_ops


def _v5_phase20_modules() -> tuple[Any, Any, Any]:
    """Phase 20 unified CLI commands (`calc-gate`, `family-gate`, `mcp`) live in the installed package."""
    try:
        from . import calc_gate, family_gates, mcp_server
    except ImportError as exc:
        raise RuntimeError(
            "This v5 CLI command needs the installed vericull package (vericull.calc_gate/family_gates/mcp_server); "
            f"the single-file CLI does not carry them ({exc})"
        ) from exc
    return calc_gate, family_gates, mcp_server


def cmd_calc_gate(args: argparse.Namespace) -> int:
    """Deterministic numeric & scientific calculation gate (ABI 500)."""
    try:
        calc_mod, _, _ = _v5_phase20_modules()
        payload = _read_input_json(args.input_path)
        if args.domain:
            if not isinstance(payload, dict):
                raise ValueError("calc-gate payload must be a JSON object")
            payload = dict(payload)
            payload["domain"] = args.domain
        if args.key_file:
            seed, pub_hex, _ = _load_seed_from_keyfile(args.key_file)
            out_doc = calc_mod.issue_calc_receipt(
                payload, seed, pub_hex, require_native=bool(args.require_native)
            )
            ok, why = calc_mod.verify_calc_receipt(out_doc, pub_hex)
            if not ok:
                raise RuntimeError(f"freshly signed calc receipt failed verification: {why}")
            gate_status = out_doc["result"]["gate_status"]
        else:
            out_doc = calc_mod.run_calc_gate(payload, require_native=bool(args.require_native))
            gate_status = out_doc["gate_status"]
        text = canonical_json(out_doc)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f"ERROR calc-gate: {exc}", file=sys.stderr)
        return 3
    print(text)
    return 0 if gate_status == "PASS" else 2


def cmd_family_gate(args: argparse.Namespace) -> int:
    """Evaluate one of the 7 RISCON security-by-business gates."""
    try:
        _, fam_mod, _ = _v5_phase20_modules()
        payload = _read_input_json(args.input_path)
        if args.key_file:
            seed, pub_hex, _ = _load_seed_from_keyfile(args.key_file)
            out_doc = fam_mod.issue_family_gate_receipt(args.business, payload, seed, pub_hex)
            ok, why = fam_mod.verify_family_gate_receipt(out_doc, pub_hex)
            if not ok:
                raise RuntimeError(f"freshly signed family-gate receipt failed verification: {why}")
            gate_status = out_doc["result"]["gate_status"]
        else:
            out_doc = fam_mod.run_family_gate(args.business, payload)
            gate_status = out_doc["gate_status"]
        text = canonical_json(out_doc)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f"ERROR family-gate: {exc}", file=sys.stderr)
        return 3
    print(text)
    return 0 if gate_status == "PASS" else 2


def cmd_mcp(args: argparse.Namespace) -> int:
    """Serve Vericull v5 deterministic tools over STDIO JSON-RPC 2.0 MCP."""
    try:
        _, _, mcp_mod = _v5_phase20_modules()
    except RuntimeError as exc:
        print(f"ERROR mcp: {exc}", file=sys.stderr)
        return 3
    return mcp_mod.serve_stdio(
        trusted_model_fn=_trusted_model,
        pin_problem_fn=pin_problem,
        load_seed_fn=_load_seed_from_keyfile,
    )


def cmd_adjudicate_v5(args: argparse.Namespace) -> int:
    """Adjudicate one record under ABI 500. With --key-file the result is a signed
    `vericull.receipt.v5`; without it the unsigned report. This command verifies no execution
    witness, so `has_signed_exec_witness` is always 0 and --require-signed-witness withholds
    every quorum stage. Exit 0 on success, 3 on any refusal."""
    try:
        v5, v5_adj, v5_rcpt = _v5_modules()
        record = _read_input_json(args.input_path)
        m_doc, problem = _trusted_model(args.model)
        if m_doc is None:
            raise ValueError(f"no trusted replay model: {problem}")
        model, catalog = m_doc["router_model"], m_doc["pattern_catalog"]
        m_sha, c_sha = _model_digests(m_doc)
        opts = {"model_sha256": m_sha, "catalog_sha256": c_sha, "require_signed_witness": bool(args.require_signed_witness)}
        native_report = v5_adj.adjudicate_v5_native(record, model, catalog, **opts) if args.require_native else None
        if args.key_file:
            seed, pub_hex, _ = _load_seed_from_keyfile(args.key_file)
            out_doc = v5_rcpt.issue_v5_receipt(record, model, catalog, seed, pub_hex, **opts)
            report = out_doc["verdict_report"]
            ok, why = v5_rcpt.verify_v5_receipt(
                out_doc, pub_hex, expected_model_sha256=m_sha, expected_catalog_sha256=c_sha,
                expected_native_v5_source_sha256=v5.v5_native_source_sha256(),
            )
            if not ok:
                raise RuntimeError(f"the freshly signed receipt does not verify: {why}")
        else:
            out_doc = report = v5_adj.adjudicate_v5(record, model, catalog, **opts)
        # --require-native: the C11 core must return the same report, field for field.
        if native_report is not None and canonical_json(native_report) != canonical_json(report):
            raise RuntimeError("libvericull_core_v5 and the Python ABI 500 port disagree on this record")
        text = canonical_json(out_doc)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f"ERROR adjudicate-v5: {exc}", file=sys.stderr)
        return 3
    print(text)
    return 0


def cmd_verify_v5(args: argparse.Namespace) -> int:
    """Verify a `vericull.receipt.v5` or `vericull.suite-receipt.v5` under the trusted key and
    every supplied digest pin. Exit 0 on VERIFIED, 1 on FAIL. A supplied pin is never ignored."""
    try:
        _, _, v5_rcpt = _v5_modules()
        doc = _read_input_json(args.path)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    pins = {"--model-sha256": args.model_sha256, "--catalog-sha256": args.catalog_sha256, "--native-v5-sha256": args.native_v5_sha256}
    for what, val in (("--key", args.key), *((k, v) for k, v in pins.items() if v is not None)):
        problem = pin_problem(val, what)
        if problem:
            print(f"FAIL  {problem}", file=sys.stderr)
            return 1
    model_pin, catalog_pin, native_pin = (None if v is None else v.lower() for v in pins.values())
    schema = doc.get("schema") if isinstance(doc, dict) else None
    if schema == "vericull.receipt.v5":
        ok, why = v5_rcpt.verify_v5_receipt(
            doc, args.key.lower(), expected_model_sha256=model_pin, expected_catalog_sha256=catalog_pin,
            expected_native_v5_source_sha256=native_pin,
        )
    elif schema == "vericull.suite-receipt.v5":
        if native_pin is not None:
            ok, why = False, "--native-v5-sha256 cannot be checked: a vericull.suite-receipt.v5 carries no native source digest"
        else:
            ok, why = v5_rcpt.verify_v5_suite_receipt(
                doc, args.key.lower(), expected_model_sha256=model_pin, expected_catalog_sha256=catalog_pin
            )
    elif schema == "vericull.calc-receipt.v5":
        if any(v is not None for v in (model_pin, catalog_pin, native_pin)):
            ok, why = False, "model/catalog/native pins do not apply to vericull.calc-receipt.v5"
        else:
            calc_mod, _, _ = _v5_phase20_modules()
            ok, why = calc_mod.verify_calc_receipt(doc, args.key.lower())
    elif schema == "vericull.family-gate-receipt.v5":
        if any(v is not None for v in (model_pin, catalog_pin, native_pin)):
            ok, why = False, "model/catalog/native pins do not apply to vericull.family-gate-receipt.v5"
        else:
            _, fam_mod, _ = _v5_phase20_modules()
            ok, why = fam_mod.verify_family_gate_receipt(doc, args.key.lower())
    else:
        ok, why = (
            False,
            "schema must be vericull.receipt.v5, vericull.suite-receipt.v5, "
            "vericull.calc-receipt.v5, or vericull.family-gate-receipt.v5",
        )
    if not ok:
        print(f"FAIL  {why}", file=sys.stderr)
        return 1
    if schema in ("vericull.calc-receipt.v5", "vericull.family-gate-receipt.v5"):
        gate_status = doc.get("result", {}).get("gate_status") if isinstance(doc.get("result"), dict) else None
        if gate_status != "PASS" and not getattr(args, "allow_fail_gate", False):
            print(f"VERIFIED_GATE_FAIL  {why} (gate_status={gate_status}; pass --allow-fail-gate for signature-only exit 0)")
            return 2
    print(why)
    return 0


def _add_suite_common_args(p: argparse.ArgumentParser, need_in: bool = True) -> None:
    if need_in:
        p.add_argument("--in", dest="input_path", default=None, help="Input JSON payload path (or '-' for stdin)")
    p.add_argument(
        "--preset",
        default=None,
        help="Built-in preset name from the packaged, publisher-signed bundle ('default', or 'RTL-01' for rtl-prove)",
    )
    p.add_argument("--api-url", default=None, help="Optional Vericull Edge base URL for remote execution & signing")
    p.add_argument("--token", default=None, help="Optional Bearer token when calling --api-url")
    p.add_argument(
        "--verify-key",
        default=DEFAULT_PUBLIC_KEY_HEX,
        help="Trusted Ed25519 public key (64 hex) when calling --api-url (default: pinned publisher key)",
    )
    p.add_argument(
        "--insecure-no-verify",
        action="store_true",
        help="Skip publisher verification of --api-url results (prints UNVERIFIED and exits 3)",
    )
    p.add_argument("--key-file", default=None, help="Optional local Ed25519 keypair JSON to sign offline receipt")
    p.add_argument("--out", default=None, help="Optional output receipt JSON path")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="vericull",
        description=f"Vericull v{VERICULL_VERSION} Open-Source Deterministic Verification & Suite CLI",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    p_loc = sub.add_parser("local-sarif", help="Gate a SARIF 2.1.0 scan locally against repository bytes")
    p_loc.add_argument("--sarif", required=True, help="Path to SARIF 2.1.0 JSON file")
    p_loc.add_argument("--repo-root", default=None, help="Repository root directory for resolving artifact URIs")
    p_loc.add_argument(
        "--model", default=None, help="Path to forensic-dossiers.json containing VCSF-36 64-tree model & VCPC"
    )
    p_loc.add_argument("--out", default=None, help="Optional output JSON report path")

    p_rem = sub.add_parser(
        "remote-sarif", help="Gate a SARIF 2.1.0 scan via Vericull Edge API and verify Ed25519 receipts"
    )
    p_rem.add_argument("--sarif", required=True, help="Path to SARIF 2.1.0 JSON file")
    p_rem.add_argument("--repo-root", default=None, help="Repository root directory for resolving artifact URIs")
    p_rem.add_argument("--api-url", default="https://vericull.risconlabs.com", help="Vericull Edge base URL")
    p_rem.add_argument("--token", default=None, help="Optional vc_oss_ Bearer token (or VERICULL_TOKEN)")
    p_rem.add_argument("--verify-key", default=DEFAULT_PUBLIC_KEY_HEX, help="Trusted Ed25519 public key (64 hex chars)")
    p_rem.add_argument(
        "--model", default=None, help="Optional forensic-dossiers.json used to replay the returned dossiers"
    )
    p_rem.add_argument("--out", default=None, help="Optional output signed receipt JSON path")
    p_rem.add_argument("--repository", default=None, help="Scan identity bound into the signed summary.scan_ref")
    p_rem.add_argument("--commit-sha", default=None, help="Commit SHA (40 or 64 hex) bound into summary.scan_ref")
    p_rem.add_argument(
        "--insecure-no-verify",
        action="store_true",
        help="Skip publisher verification (prints UNVERIFIED and exits 3; never reports a result)",
    )

    p_kas = sub.add_parser(
        "kasan-collect", help="Collect multi-run KASAN/ASan/TSan logs and enforce VC-R04 Wilson >= 0.50 gate"
    )
    p_kas.add_argument("--logs-dir", required=True, help="Directory of per-run .log/.txt files or JSON runs array")
    p_kas.add_argument("--source", required=True, help="Path to target source file")
    p_kas.add_argument("--file-path", default=None, help="Logical repository path")
    p_kas.add_argument("--case-id", default="KASAN-001", help="Case identifier")
    p_kas.add_argument("--vuln-class", default="CWE-416", help="Vulnerability class / CWE")
    p_kas.add_argument(
        "--claim", action="append", default=[], help="Positive active byte needle ('needle' or 'needle@start:end')"
    )
    p_kas.add_argument(
        "--absent", action="append", default=[], help="Negative absence byte needle ('needle' or 'needle@start:end')"
    )
    p_kas.add_argument("--static-invariant", action="store_true", help="Enable VC-R01 static absence invariant flag")
    p_kas.add_argument("--bounded-check", action="store_true", help=argparse.SUPPRESS)
    p_kas.add_argument("--model", default=None, help="Path to forensic-dossiers.json for offline adjudication")
    p_kas.add_argument("--api-url", default=None, help="Optional Edge API URL to sign adjudicated dossier")
    p_kas.add_argument("--token", default=None, help="Optional vc_oss_ Bearer token")
    p_kas.add_argument(
        "--verify-key",
        default=DEFAULT_PUBLIC_KEY_HEX,
        help="Trusted Ed25519 public key when using --api-url (default: pinned publisher key)",
    )
    p_kas.add_argument(
        "--insecure-no-verify",
        action="store_true",
        help="Skip publisher verification (prints UNVERIFIED and exits 3; never reports a result)",
    )
    p_kas.add_argument("--out", default=None, help="Optional output JSON path")

    p_aud = sub.add_parser("audit", help="Service 1: Vericull Mechanized Audit Gate (decision-event gold labeling)")
    _add_suite_common_args(p_aud)

    p_are = sub.add_parser("arena", help="Service 2: Vericull 1-Person ASI Red-Team Arena (approval-graph wargame prover)")
    _add_suite_common_args(p_are)

    p_rtl = sub.add_parser("rtl-prove", help="Service 3: Vericull Dry-Lab RTL & Firmware Prover (Verilog/SV invariants)")
    p_rtl.add_argument("--in", dest="input_path", default=None, help="Input JSON payload path (or use --rtl + --claim)")
    p_rtl.add_argument("--rtl", default=None, help="Path to Verilog/SystemVerilog source file")
    p_rtl.add_argument("--module", default="rtl_module", help="Module name when using --rtl")
    p_rtl.add_argument("--claim", action="append", default=[], help="Positive RTL invariant needle")
    p_rtl.add_argument("--absent", action="append", default=[], help="Negative RTL absence needle (e.g. magic trigger)")
    p_rtl.add_argument("--passes", type=int, default=0, help="Simulation regression passes")
    p_rtl.add_argument("--attempts", type=int, default=0, help="Simulation regression attempts")
    _add_suite_common_args(p_rtl, need_in=False)

    p_rtb = sub.add_parser("route-budget", help="Service 4: Vericull Cost-Aware Triage Router (7-model frontier cost optimizer)")
    _add_suite_common_args(p_rtb)
    p_rtb.add_argument("--model", default=None, help="Path to forensic-dossiers.json for offline routing")

    p_mem = sub.add_parser("memory-promote", help="Service 5: Vericull Post-Mortem Memory Promoter (4-scope rule consolidation)")
    _add_suite_common_args(p_mem)

    p_kg = sub.add_parser("keygen", help="Generate a self-hosted RFC 8032 Ed25519 signing keypair (pure stdlib)")
    p_kg.add_argument(
        "--out", required=True, help="Output JSON keypair file path (created exclusively, mode 0600; never overwritten)"
    )
    p_kg.add_argument(
        "--rotate",
        action="store_true",
        help="Explicitly replace the existing key at --out; the old key is kept as <out>.retired-<fingerprint>",
    )

    p_sg = sub.add_parser("sign", help="Sign a dossier, bundle, attestation, or suite receipt offline")
    p_sg.add_argument("--in", dest="input_path", required=True, help="Input JSON path")
    p_sg.add_argument("--key-file", required=True, help="Keypair JSON path")
    p_sg.add_argument("--out", required=True, help="Output signed JSON path")
    p_sg.add_argument(
        "--payload",
        default=None,
        help="Original Suite payload JSON; required to sign a suite receipt (the result is recomputed from it)",
    )
    p_sg.add_argument(
        "--request",
        default=None,
        help="Original candidates-mode SARIF gate request JSON; required when the gate summary commits to a request",
    )
    p_sg.add_argument(
        "--model",
        default=None,
        help="Trusted forensic-dossiers.json replay model (default: the packaged model pinned to the release)",
    )

    p_ver = sub.add_parser("verify", help="Verify signed dossiers, bundles, attestations, or suite receipts offline")
    p_ver.add_argument(
        "path", nargs="?", help="JSON file path or '-' for stdin (default: bundled forensic-dossiers.json)"
    )
    p_ver.add_argument("--key", default=DEFAULT_PUBLIC_KEY_HEX, help="Trusted Ed25519 public key (64 hex chars)")
    p_ver.add_argument("--bundle-hash", default=None, help="Optional pinned bundle SHA-256")
    p_ver.add_argument("--model", default=None, help="Optional forensic-dossiers.json path for full 64-tree re-evaluation")
    p_ver.add_argument(
        "--signature-only",
        action="store_true",
        help="Check signatures and lexical sweeps only when no replay model is available "
        "(prints SIGNATURE_ONLY_VERIFIED (MODEL_REPLAY_SKIPPED), never VERIFIED)",
    )

    p_a5 = sub.add_parser("adjudicate-v5", help="ABI 500: adjudicate one record; with --key-file sign a vericull.receipt.v5")
    p_a5.add_argument("--input", dest="input_path", required=True, help="Record JSON path (or '-' for stdin)")
    p_a5.add_argument(
        "--model", default=None, help="Trusted forensic-dossiers.json (default: the packaged model pinned to the release)"
    )
    p_a5.add_argument("--key-file", default=None, help="Keypair JSON (seed_hex or pkcs8_b64); omitted prints the unsigned report")
    p_a5.add_argument(
        "--require-signed-witness",
        action="store_true",
        help="Set VERICULL_V5_ADJ_FLAG_REQUIRE_SIGNED_WITNESS; this command verifies no witness, so quorum stages are withheld",
    )
    p_a5.add_argument(
        "--require-native",
        action="store_true",
        help="Also run libvericull_core_v5 and refuse unless it returns the same report (no fallback when the library is missing)",
    )
    p_a5.add_argument("--out", default=None, help="Optional output JSON path")

    p_v5 = sub.add_parser(
        "verify-v5",
        help="ABI 500: verify vericull.{receipt,suite-receipt,calc-receipt,family-gate-receipt}.v5 (exit 0 / 1 / 2)",
    )
    p_v5.add_argument("path", help="Receipt JSON path or '-' for stdin")
    p_v5.add_argument("--key", default=DEFAULT_PUBLIC_KEY_HEX, help="Trusted Ed25519 public key (64 hex chars)")
    p_v5.add_argument("--model-sha256", default=None, help="Optional pinned model trees SHA-256")
    p_v5.add_argument("--catalog-sha256", default=None, help="Optional pinned pattern catalog SHA-256")
    p_v5.add_argument("--native-v5-sha256", default=None, help="Optional pinned ABI 500 native source SHA-256 (vericull.receipt.v5 only)")
    p_v5.add_argument(
        "--allow-fail-gate",
        action="store_true",
        help="Exit 0 instead of 2 when a cryptographically authentic calc/family receipt has gate_status=FAIL",
    )

    p_doc = sub.add_parser("doctor", help="Check C11 ABI 500 library, zero-egress sandbox, compilers, solvers & models")
    p_doc.add_argument("--json", dest="json_out", action="store_true", help="Emit canonical JSON output")
    p_doc.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")

    p_scn = sub.add_parser("scan", help="Track 2 multi-language semantic AST/CFG + sink scan on a file or directory")
    p_scn.add_argument("target", help="Source file or directory path to scan")
    p_scn.add_argument(
        "--lang",
        default="auto",
        help="Language override (auto, c, cpp, python, js, ts, verilog, rust, go, shell, yaml)",
    )
    p_scn.add_argument("--max-files", type=int, default=200, help="Maximum files to scan (default: 200)")
    p_scn.add_argument("--sarif-out", default=None, help="Optional output path for SARIF 2.1.0 report")
    p_scn.add_argument("--out", default=None, help="Optional output path for JSON scan report")
    p_scn.add_argument("--json", dest="json_out", action="store_true", help="Emit JSON report to stdout")
    p_scn.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")

    p_wit = sub.add_parser("witness", help="Run or verify a zero-egress dynamic execution witness (vericull.exec-witness.v1)")
    p_wit.add_argument("--verify", dest="verify_path", default=None, help="Verify an existing exec-witness.v1 JSON path (or '-')")
    p_wit.add_argument("--key", default=DEFAULT_PUBLIC_KEY_HEX, help="Trusted Ed25519 public key for --verify")
    p_wit.add_argument("--target-sha256", default=None, help="Optional pinned target source SHA-256 for --verify")
    p_wit.add_argument("--c-vuln", default=None, help="C/C++ vulnerable harness source file to compile with ASan+UBSan")
    p_wit.add_argument("--c-patch", default=None, help="Optional C/C++ patched harness source file to verify 0 crashes")
    p_wit.add_argument("--cpp", action="store_true", help="Compile --c-vuln/--c-patch as C++17 instead of C11")
    p_wit.add_argument("--verilog-vuln", default=None, help="Verilog vulnerable testbench file for iverilog/vvp witness")
    p_wit.add_argument("--verilog-patch", default=None, help="Optional Verilog patched testbench file")
    p_wit.add_argument("--python-vuln", default=None, help="Python vulnerable harness staged in confined sandbox (source-bound)")
    p_wit.add_argument("--python-patch", default=None, help="Optional Python patched harness")
    p_wit.add_argument("--node-vuln", default=None, help="Node.js vulnerable harness staged in confined sandbox (source-bound)")
    p_wit.add_argument("--node-patch", default=None, help="Optional Node.js patched harness")
    p_wit.add_argument("--stdin-file", default=None, help="Optional stdin bytes file passed to each trial")
    p_wit.add_argument("--runs", type=int, default=5, help="Number of zero-egress execution trials (1..50, default: 5)")
    p_wit.add_argument("--timeout", type=float, default=10.0, help="Per-run timeout seconds (0.1..60, default: 10)")
    p_wit.add_argument("--key-file", default=None, help="Local Ed25519 keypair JSON to sign vericull.exec-witness.v1")
    p_wit.add_argument("--out", default=None, help="Optional output path for vericull.exec-witness.v1 JSON")
    p_wit.add_argument("--adjudicate-record", default=None, help="Optional ABI 500 record JSON to bind with this signed witness")
    p_wit.add_argument("--model", default=None, help="Optional forensic-dossiers.json for --adjudicate-record")
    p_wit.add_argument("--receipt-out", default=None, help="Optional output path for bound vericull.receipt.v5")
    p_wit.add_argument("--json", dest="json_out", action="store_true", help="Emit JSON output")
    p_wit.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")
    p_wit.add_argument("--exec", dest="exec_argv", nargs=argparse.REMAINDER, default=None, help="External command observation argv (unbound; cannot grant receipt privilege)")

    p_cve = sub.add_parser("cve-pack", help="Package a verified receipt.v5 + exec-witness.v1 into a CNA/vendor disclosure bundle")
    p_cve.add_argument("--receipt", required=True, help="Verified vericull.receipt.v5 JSON path")
    p_cve.add_argument("--verify-key", required=True, help="Trusted Ed25519 public key (64 hex) for --receipt")
    p_cve.add_argument("--out-dir", required=True, help="Output directory for disclosure bundle")
    p_cve.add_argument("--advisory-id", required=True, help="Advisory identifier (e.g. RISCON-2026-0001)")
    p_cve.add_argument("--title", default="Deterministic Vulnerability Disclosure", help="Advisory title")
    p_cve.add_argument("--reporter", default="RISCON Labs Single Human Auditor (H-00)", help="Reporter / auditor principal")
    p_cve.add_argument("--witness", default=None, help="Optional verified vericull.exec-witness.v1 JSON path")
    p_cve.add_argument("--witness-key", default=None, help="Optional Ed25519 public key for --witness (defaults to --verify-key)")
    p_cve.add_argument("--semantic", default=None, help="Optional vericull.semantic-evidence.v1 JSON path")
    p_cve.add_argument("--target-sha256", default=None, help="Optional pinned 64-hex disclosed target source SHA-256")
    p_cve.add_argument("--key-file", default=None, help="Optional Ed25519 keypair JSON to sign bundle-manifest.json")
    p_cve.add_argument("--json", dest="json_out", action="store_true", help="Emit manifest JSON")
    p_cve.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")

    p_vpk = sub.add_parser("verify-pack", help="Independently verify a Vericull CVE disclosure pack (trusted first step)")
    p_vpk.add_argument("pack_dir", help="Disclosure pack directory containing bundle-manifest.json")
    p_vpk.add_argument("--pack-sha256", default=None, help="Out-of-band pinned 64-hex pack_sha256 trust anchor")
    p_vpk.add_argument("--pubkey", default=None, help="Out-of-band pinned 64-hex Ed25519 signer public key")
    p_vpk.add_argument("--allow-unanchored-checksums", action="store_true", help="Check internal checksums only (NOT authenticity)")
    p_vpk.add_argument("--json", dest="json_out", action="store_true", help="Emit structured JSON verification output")
    p_vpk.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")

    p_calc = sub.add_parser("calc-gate", help="ABI 500 numeric & scientific calculation gate across RISCON domains")
    p_calc.add_argument("--in", dest="input_path", required=True, help="Input calc-gate JSON path (or '-' for stdin)")
    p_calc.add_argument(
        "--domain",
        default=None,
        help="Optional domain override (galenos, dioptra, wstiger, corvel, dms, prose, aegis, testied, apostolus, account)",
    )
    p_calc.add_argument(
        "--require-native",
        action="store_true",
        help="Require live libvericull_core_v5 C11 parity (fail closed if library is unavailable)",
    )
    p_calc.add_argument("--key-file", default=None, help="Optional Ed25519 keypair JSON to sign vericull.calc-receipt.v5")
    p_calc.add_argument("--out", default=None, help="Optional output JSON path")

    p_fam = sub.add_parser("family-gate", help="Evaluate one of the 7 RISCON security-by-business domain gates")
    p_fam.add_argument(
        "--business",
        required=True,
        choices=["pro-se", "aegis", "wstiger", "testied", "apostolus", "riscon-account", "corvel"],
        help="RISCON business security gate identifier",
    )
    p_fam.add_argument("--in", dest="input_path", required=True, help="Input business payload JSON path (or '-' for stdin)")
    p_fam.add_argument("--key-file", default=None, help="Optional Ed25519 keypair JSON to sign vericull.family-gate-receipt.v5")
    p_fam.add_argument("--out", default=None, help="Optional output JSON path")

    sub.add_parser("mcp", help="Run Vericull v5 pure-stdlib JSON-RPC 2.0 MCP server over STDIO")

    return ap


def _read_input_json(path_str: str) -> dict[str, Any]:
    if path_str == "-":
        return strict_json_loads(sys.stdin.read())
    return _load_json_strict(path_str)


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    cmd = args.command

    if cmd == "local-sarif":
        return cmd_local_sarif(args)
    if cmd == "remote-sarif":
        return cmd_remote_sarif(args)
    if cmd == "kasan-collect":
        return cmd_kasan_collect(args)
    if cmd in ("audit", "arena", "route-budget", "memory-promote"):
        if args.input_path:
            payload = _read_input_json(args.input_path)
        elif args.preset:
            try:
                payload = _load_suite_preset(cmd, args.preset)
            except (FileNotFoundError, KeyError, ValueError) as exc:
                print(f"ERROR {exc.args[0] if isinstance(exc, KeyError) and exc.args else exc}", file=sys.stderr)
                return 3
        else:
            print(f"ERROR {cmd} requires either --in <payload.json> or --preset <name>", file=sys.stderr)
            return 3
        try:
            return _run_suite_cli(cmd, payload, args)
        except ValueError as exc:
            print(f"ERROR {exc}", file=sys.stderr)
            return 3
    if cmd == "rtl-prove":
        if args.input_path:
            payload = _read_input_json(args.input_path)
        elif args.preset:
            try:
                payload = _load_suite_preset("rtl-prove", args.preset)
            except (FileNotFoundError, KeyError, ValueError) as exc:
                print(f"ERROR {exc.args[0] if isinstance(exc, KeyError) and exc.args else exc}", file=sys.stderr)
                return 3
        elif args.rtl:
            claims = [_parse_claim_arg(c, 0) for c in args.claim] + [_parse_claim_arg(c, 1) for c in args.absent]
            payload = {
                "module_name": args.module,
                "rtl_source": _read_text_exact(Path(args.rtl), "RTL source"),
                "invariant_claims": claims,
                "regression_passes": args.passes,
                "regression_attempts": args.attempts,
            }
        else:
            print(
                "ERROR rtl-prove requires --in <payload.json>, --preset <RTL-01|RTL-02|RTL-03>, or --rtl <module.v>",
                file=sys.stderr,
            )
            return 3
        try:
            return _run_suite_cli("rtl-prove", payload, args)
        except ValueError as exc:
            print(f"ERROR {exc}", file=sys.stderr)
            return 3
    if cmd == "keygen":
        return cmd_keygen(args)
    if cmd == "sign":
        return cmd_sign(args)
    if cmd == "verify":
        return cmd_verify(args)
    if cmd == "adjudicate-v5":
        return cmd_adjudicate_v5(args)
    if cmd == "verify-v5":
        return cmd_verify_v5(args)
    if cmd in ("doctor", "scan", "witness", "cve-pack", "verify-pack"):
        try:
            ops = _v5_ops_module()
        except RuntimeError as exc:
            print(f"ERROR {cmd}: {exc}", file=sys.stderr)
            return 3
        if cmd == "doctor":
            return ops.cmd_doctor(args, trusted_model_fn=_trusted_model)
        if cmd == "scan":
            return ops.cmd_scan(args)
        if cmd == "witness":
            return ops.cmd_witness(
                args,
                load_seed_fn=_load_seed_from_keyfile,
                pin_problem_fn=pin_problem,
                trusted_model_fn=_trusted_model,
            )
        if cmd == "cve-pack":
            return ops.cmd_cve_pack(args, load_seed_fn=_load_seed_from_keyfile, pin_problem_fn=pin_problem)
        if cmd == "verify-pack":
            return ops.cmd_verify_pack(args, pin_problem_fn=pin_problem)
    if cmd == "calc-gate":
        return cmd_calc_gate(args)
    if cmd == "family-gate":
        return cmd_family_gate(args)
    if cmd == "mcp":
        return cmd_mcp(args)
    return 1


def cli_entrypoint() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    cli_entrypoint()
