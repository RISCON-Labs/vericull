#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Strict frame parser for VERICULL-WITNESS-BEGIN ... VERICULL-WITNESS-END output (v2).

Shared by clouds/aws/witness_ec2.sh, clouds/azure/witness_vm.sh and tools/h00_audit.py.
Enforces bounded stdin reading, exactly one witness frame, strict Phase 4 v2 field validation:
  - Exact kit_sha256sums_verified derived from the witness kit index (default 12, L-01).
  - Direct raw SDK archive verification (observed_sdk_archive_sha256 == expected_sdk_sha256, M-05).
  - Separated build/baseline preconditions (asan_r315_build_ok, ed25519_clean_baseline_ok, M-02).
  - Current v2 profile requires js_runtime_verified is False and cbmc_executed_on_witness is False (L-01).
  - Provider/arch matching and decoded-value path/dash hygiene.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from typing import Any

EXPECTED_SCHEMA = "vericull.cloud-witness.v2"
DEFAULT_EXPECTED_KIT_FILES = 12
EXPECTED_NATIVE_SOURCE_SHA256 = "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
MAX_INPUT_BYTES = 1_048_576
MAX_FRAME_BYTES = 3500
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
# R7-M3: Only strip an optional Linux serial-console kernel timestamp prefix (`[   12.345678] `)
# and trailing CR from console lines; never allow arbitrary prefix/suffix text around markers or JSON.
CONSOLE_PREFIX_RE = re.compile(r"^(?:\[\s*\d+\.\d+\]\s+)?")
BEGIN_MARKER = "VERICULL-WITNESS-BEGIN"
END_MARKER = "VERICULL-WITNESS-END"


def check_decoded_clean(obj: Any, label: str = "frame") -> list[str]:
    """Recursively inspect decoded JSON strings (catching escaped \\u2013/\\u2014 too)."""
    errs: list[str] = []
    if isinstance(obj, str):
        for mark in FORBIDDEN_PATH_MARKS:
            if mark in obj:
                errs.append(f"{label} contains forbidden host path marker {mark!r}")
        if "\u2013" in obj or "\u2014" in obj:
            errs.append(f"{label} contains forbidden em/en dash")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            errs.extend(check_decoded_clean(item, f"{label}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            errs.extend(check_decoded_clean(k, f"{label}.key"))
            errs.extend(check_decoded_clean(v, f"{label}.{k}"))
    return errs


def _no_duplicate_keys_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """R5-L2: Reject any JSON object containing duplicate keys regardless of value order."""
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key in witness frame: {k!r}")
        obj[k] = v
    return obj


def _reject_nonfinite_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant in witness frame: {token!r}")


def _parse_finite_float(token: str) -> float:
    """R9-L2: Reject JSON numeric literals that overflow binary64 to +/-inf (e.g. 1e400)."""
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float in witness frame: {token!r}")
    return val


def _strip_allowed_console_prefix(line: str) -> str:
    line = line[:-1] if line.endswith("\r") else line
    return CONSOLE_PREFIX_RE.sub("", line, count=1)


def extract_frame_bytes(raw_bytes: bytes) -> dict[str, Any]:
    """R7-M3 / R10-L1: Reject raw NUL anywhere in the CLI output stream, locate exact standalone
    BEGIN/END marker lines, strictly decode frame UTF-8, and parse the ENTIRE inner payload as
    strict JSON (no substring markers, no `{...}` slicing)."""
    if b"\x00" in raw_bytes:
        raise ValueError("input stream contains forbidden NUL byte (0x00)")
    raw_lines = raw_bytes.splitlines()
    begins: list[int] = []
    ends: list[int] = []
    for i, bln in enumerate(raw_lines):
        try:
            ln = _strip_allowed_console_prefix(bln.decode("utf-8"))
        except UnicodeDecodeError:
            continue
        if ln == BEGIN_MARKER:
            begins.append(i)
        elif ln == END_MARKER:
            ends.append(i)
    if len(begins) != 1 or len(ends) != 1:
        raise ValueError(f"expected exactly 1 exact BEGIN and 1 exact END marker line, got {len(begins)} BEGIN and {len(ends)} END")
    start, end = begins[0], ends[0]
    if end <= start + 1:
        raise ValueError("VERICULL-WITNESS-END must follow VERICULL-WITNESS-BEGIN with a JSON payload")
    inner_lines: list[str] = []
    for bln in raw_lines[start + 1 : end]:
        if b"\x00" in bln:
            raise ValueError("witness frame contains forbidden NUL byte (0x00)")
        try:
            decoded = bln.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"witness frame contains invalid UTF-8 bytes: {exc}") from exc
        inner_lines.append(_strip_allowed_console_prefix(decoded))
    payload = "\n".join(inner_lines)
    if len(payload.encode("utf-8")) > MAX_FRAME_BYTES:
        raise ValueError(f"witness frame exceeds {MAX_FRAME_BYTES}-byte safety ceiling ({len(payload)} bytes)")
    obj = json.loads(
        payload,
        object_pairs_hook=_no_duplicate_keys_pairs_hook,
        parse_constant=_reject_nonfinite_constant,
        parse_float=_parse_finite_float,
    )
    if not isinstance(obj, dict):
        raise ValueError("witness frame payload must be a JSON object")
    return obj


def extract_frame(text: str) -> dict[str, Any]:
    return extract_frame_bytes(text.encode("utf-8"))


def _is_exact_int(val: Any, expected: int) -> bool:
    """R3-L1: Require exact Python int (reject bool such as False == 0 and float such as 0.0 == 0)."""
    return type(val) is int and val == expected


def validate_frame(
    frame: dict[str, Any],
    expected_sdk_sha256: str,
    expected_provider: str | None = None,
    expected_arch: str | None = None,
    expected_kit_sha256: str | None = None,
    expected_kit_files: int = DEFAULT_EXPECTED_KIT_FILES,
) -> list[str]:
    errs: list[str] = []
    if not isinstance(frame, dict):
        return ["frame must be a JSON object"]
    if type(expected_kit_files) is not int:
        return ["expected_kit_files must be an exact int"]
    if frame.get("schema") != EXPECTED_SCHEMA:
        errs.append(f"unexpected schema: {frame.get('schema')!r}")
    if frame.get("verdict") != "MATCH":
        errs.append(f"verdict is {frame.get('verdict')!r}, expected 'MATCH'")
    if expected_kit_sha256 is not None and frame.get("witness_kit_sha256") != expected_kit_sha256:
        errs.append(f"witness_kit_sha256 mismatch: {frame.get('witness_kit_sha256')!r}")
    kit_sha = frame.get("witness_kit_sha256")
    if not isinstance(kit_sha, str) or not HEX64_RE.fullmatch(kit_sha):
        errs.append("witness_kit_sha256 must be 64 lowercase hex characters")
    # M-05: Witness must directly hash the raw SDK archive inside the kit, not echo a CLI arg.
    if (
        frame.get("sdk_archive_verified_directly") is not True
        or frame.get("expected_sdk_archive_sha256") != expected_sdk_sha256
        or frame.get("observed_sdk_archive_sha256") != expected_sdk_sha256
        or frame.get("sdk_sha256") != expected_sdk_sha256
    ):
        errs.append("direct SDK archive SHA-256 verification missing or mismatched")
    if frame.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append(f"native_source_sha256 mismatch: {frame.get('native_source_sha256')!r}")
    lib_sha = frame.get("native_library_sha256")
    if not isinstance(lib_sha, str) or not HEX64_RE.fullmatch(lib_sha):
        errs.append("native_library_sha256 must be 64 lowercase hex characters")
    for req_str in ("provider", "label", "arch", "os", "python", "compiler"):
        val = frame.get(req_str)
        if not isinstance(val, str) or not val.strip():
            errs.append(f"missing or empty required field {req_str!r}")
    obs = frame.get("observed_utc")
    if not isinstance(obs, str) or not UTC_RE.fullmatch(obs):
        errs.append(f"observed_utc must be ISO-8601 UTC seconds, got {obs!r}")
    if expected_provider is not None and frame.get("provider") != expected_provider:
        errs.append(f"provider mismatch: expected {expected_provider!r}, got {frame.get('provider')!r}")
    if expected_arch is not None and frame.get("arch") != expected_arch:
        errs.append(f"arch mismatch: expected {expected_arch!r}, got {frame.get('arch')!r}")
    # L-01 / R3-L1: Require exact int kit file count (derived from kit index, rejecting bool/float).
    if not _is_exact_int(frame.get("kit_sha256sums_verified"), expected_kit_files):
        errs.append(f"kit_sha256sums_verified is {frame.get('kit_sha256sums_verified')!r}, expected exact int {expected_kit_files}")
    if not _is_exact_int(frame.get("sha256sums_verified"), 34):
        errs.append(f"sha256sums_verified is {frame.get('sha256sums_verified')!r}, expected exact int 34")
    if (
        frame.get("native_build_ok") is not True
        or frame.get("native_smoke_ok") is not True
        or frame.get("make_test_ok") is not True
    ):
        errs.append("native_build_ok, native_smoke_ok and make_test_ok must all be true")
    # M-02 / R3-L1: Require clean build of mutated R3-15 binary before counting fault detection.
    if (
        frame.get("asan_ubsan_ok") is not True
        or not _is_exact_int(frame.get("asan_ubsan_vectors"), 2048)
        or frame.get("asan_r315_build_ok") is not True
        or frame.get("asan_r315_control_caught") is not True
    ):
        errs.append("ASan+UBSan must pass 2048 vectors, build R3-15 mutant cleanly, and catch R3-15 control")
    if (
        not _is_exact_int(frame.get("adversarial_256_cases"), 256)
        or not _is_exact_int(frame.get("adversarial_256_non_blind_correct"), 224)
        or not _is_exact_int(frame.get("adversarial_256_divergences"), 0)
    ):
        errs.append("adversarial 256 benchmark must report exact int 256 cases, 224 non-blind correct, 0 divergences")
    if (
        not _is_exact_int(frame.get("external_oracles_passed"), 6)
        or not _is_exact_int(frame.get("external_oracles_total"), 6)
        or not _is_exact_int(frame.get("external_oracles_divergences"), 0)
    ):
        errs.append("external oracles must report exact int 6 of 6 passed and 0 divergences")
    if (
        not _is_exact_int(frame.get("oracle_neg_controls_caught"), 9)
        or not _is_exact_int(frame.get("oracle_neg_controls_total"), 9)
        or frame.get("diagonal_6x6_exact") is not True
    ):
        errs.append("oracle negative controls must report exact int 9 of 9 caught with diagonal_6x6_exact true")
    # M-02 / R3-L1: Require clean baseline verify pass before counting Ed25519 tamper controls.
    if (
        frame.get("ed25519_clean_baseline_ok") is not True
        or not _is_exact_int(frame.get("tamper_controls_caught"), 2)
        or not _is_exact_int(frame.get("tamper_controls_total"), 2)
    ):
        errs.append("ed25519_clean_baseline_ok must be true and tamper_controls_caught must equal exact int 2 of 2")
    # L-01: Current v2 cloud profile executes C++17+Python only (no JS runtime, no CBMC).
    if frame.get("js_runtime_verified") is not False or frame.get("cbmc_executed_on_witness") is not False:
        errs.append("v2 cloud witness profile requires js_runtime_verified=false and cbmc_executed_on_witness=false")
    errs.extend(check_decoded_clean(frame, "witness_frame"))
    return errs


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kit-sha256", required=True)
    ap.add_argument("--sdk-sha256", required=True)
    ap.add_argument("--expected-provider", default=None)
    ap.add_argument("--expected-arch", default=None)
    ap.add_argument("--expected-kit-files", type=int, default=DEFAULT_EXPECTED_KIT_FILES)
    args = ap.parse_args(argv)

    raw_bytes = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    if len(raw_bytes) > MAX_INPUT_BYTES:
        print(f"WITNESS_PARSE_ERROR: input stream exceeded {MAX_INPUT_BYTES} bytes", file=sys.stderr)
        return 1
    try:
        frame = extract_frame_bytes(raw_bytes)
    except Exception as exc:
        print(f"WITNESS_PARSE_ERROR: {exc}", file=sys.stderr)
        return 1

    errs = validate_frame(
        frame,
        args.sdk_sha256,
        expected_provider=args.expected_provider,
        expected_arch=args.expected_arch,
        expected_kit_sha256=args.kit_sha256,
        expected_kit_files=args.expected_kit_files,
    )
    print(json.dumps(frame, indent=2, sort_keys=True, ensure_ascii=True))
    if errs:
        print("WITNESS_VALIDATION_FAILED: " + "; ".join(errs), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
