#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Phase 15: Continuous Hash-Chained Ed25519 Attestation Transparency Ledger & Dual-ISA Witness Binding.

Builds and verifies `public/audit/attestation-chain.json` (`vericull.attestation-chain.v1`):
  - Aligns Vericull's epoch track record with the RISCON timestamped audit-ledger model
    (`riscon-audit-ledger/v1-compatible` hash-chained signed epoch snapshot with external prefix
    continuity checks):
      * Strictly monotonic `ledger_seq` (`1..13`) covering Phase 4 through Phase 16 epochs.
      * Genesis anchor `prev_entry_sha256 == "0"*64`, and for every `seq > 1`,
        `prev_entry_sha256 == entries[seq-2].entry_sha256`.
      * External append-only continuity: pass `--prior-head <seq:hex64>` or `--prior-chain <path>`
        to `--verify` (or `--sign`) to enforce that an updated chain preserves every prior entry
        unchanged and does not rewrite history under the publisher key.
      * Each entry binds exact SHA-256 digests and byte lengths of its epoch evidence artifacts,
        explicit `is_human_approval: false`, `human_auditor_decision: null`, `composite_score: "none"`,
        and `accreditation_status: "NOT_ACCREDITED_DRY_LAB_ONLY"`.
      * Chain tip (`chain_head_sha256`, `entry_count`) and full payload are signed with Ed25519
        (`SIGNED_RELEASE_KEY`) under Vericull's pinned publisher key via authenticated `vericull/core.py`
        with vetted provider enforcement (`TEST_KEY_PURE_PYTHON_ENV` refused in production `--sign`).
  - Verifies Dual-ISA Multi-Cloud Live Witness Mesh (`public/audit/cloud-runs.json`: AWS EC2 ARM64
    + Azure VM x86-64 `MATCH` runs with valid `observed_utc` UTC timestamps bound to the release date,
    deterministic witness kit, and immutable SDK archive).
  - Re-executes 4 live negative controls (`NC-P15-1..4`) through the shared production
    `verify_chain_doc` verifier during both `--sign` and `--verify`, asserting the SPECIFIC intended
    structural error for each control (not merely signature invalidation):
      1. `NC-P15-1-chain-entry-tamper-rejected`: asserts `entry[3] entry_sha256 mismatch`.
      2. `NC-P15-2-chain-fork-reorder-rejected`: asserts `prev_entry_sha256 chain link broken` and `ledger_seq`.
      3. `NC-P15-3-forged-human-approval-rejected`: asserts `violated is_human_approval=false / human_auditor_decision=null`.
      4. `NC-P15-4-ed25519-signature-tamper-rejected`: asserts exact 1-error `Ed25519 signature verification failed`.

Fail-closed pre-execution authentication (`--verify`):
  Single-read pure-stdlib VC-R02 safe-integer RFC 8785 JCS + RFC 8032 Ed25519 verification across
  all 37 bound artifacts in `assurance-manifest.json`, strict JSON parsing of every bound `.json`
  artifact, chain Ed25519 signature check against embedded publisher pin (or `--pin`), epoch disk
  parity, and Dual-ISA `cloud-runs.json` validation under `python3 -I -B` with zero third-party
  dependencies and zero execution of repository code.

Usage:
    python3 -B tools/run_phase15_attestation_chain.py --sign [--key-file PATH] [--prior-head SEQ:HEX64] [--prior-chain PATH] [--repo-root PATH]
    python3 -I -B tools/run_phase15_attestation_chain.py --verify [--prior-head SEQ:HEX64] [--prior-chain PATH] [--repo-root PATH] [--pin PATH] [--allow-unsigned-worktree]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import copy
import datetime
import hashlib
import json
import math
import os
import re
import stat
import tempfile
import types
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(__file__).resolve().parents[1]

SCHEMA = "vericull.attestation-chain.v1"
DOMAIN = "VERICULL-ATTESTATION-CHAIN-V1"
ASSURANCE_MANIFEST_SCHEMA = "vericull.assurance-manifest.v1"
ASSURANCE_MANIFEST_DOMAIN = "VERICULL-ASSURANCE-MANIFEST-V1"
GENERATED_ON = "2026-11-26"
CLOUD_RUNS_GENERATED_ON = "2026-11-23"

CHAIN_REL = "public/audit/attestation-chain.json"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
CLOUD_RUNS_REL = "public/audit/cloud-runs.json"
WITNESS_KIT_REL = "public/releases/vericull-witness-kit-v4.tar.gz"
SDK_REL = "public/releases/vericull-oss-sdk-v4.tar.gz"
PY_CORE_REL = "vericull/core.py"

EMBEDDED_PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
EMBEDDED_PUBLISHER_FPR_HEX = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"
EXPECTED_NATIVE_SOURCE_SHA256 = "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01"
EXPECTED_PY_CORE_SHA256 = "ac2b4d49cec10e8da6348e181e89a05582a31f39276f475a707ccc6fde9fe402"
NATIVE_SOURCE_FORMULA = 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)'

MANIFESTO_KO = "하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다."
MANIFESTO_EN = "One human audits one ASI. What leads is existence, not capability."
MANIFESTO_AUTHOR = "Byung Chul (Alex) Lee, Founder, RISCON Labs"
FORBIDDEN_PATH_MARKS = ("/Volumes/", "/Users/", "/private/", "/tmp/")
QUOTED_ABS_PATH_RE = re.compile(r"""(['"])/[^'"\r\n]+\1""")
SPACED_EXT_ABS_PATH_RE = re.compile(r"""(?:(?<=[\s=:(])|\A)/[^\r\n'"`,;)}\]:]+?\.[A-Za-z0-9]{1,10}(?=$|[\s'"`,;)}\]:])""")
SPACED_ABS_PATH_RE = re.compile(r"""(?:(?<=[\s=:(])|\A)/(?:[^\s'"`,;)}\]]+(?:\s+[^\s'"`,;)}\]]*/[^\s'"`,;)}\]]*)*)""")
HOST_PATH_RE = re.compile(r"""(?:(?<=[\s'"`=:(])|\A)/[^\s'"`,;)}\]]+""")
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
ISO_UTC_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z", re.ASCII)
PRIOR_HEAD_RE = re.compile(r"\A([1-9][0-9]{0,5}):([0-9a-f]{64})\Z", re.ASCII)

EXPECTED_MANIFEST_BOUND_ARTIFACTS: frozenset[str] = frozenset({
    "corpus/adversarial-redteam-512.v1.json",
    "corpus/spub-cwe-owasp-juliet-cve.v1.json",
    "data/standards/external-security-oracles.v1.json",
    "docs/audit/ASSURANCE-DOSSIER.md",
    "docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md",
    "docs/audit/VVA-REPORT.md",
    "docs/audit/integration-contract.json",
    "public/audit/adversarial-benchmark-report.json",
    "public/audit/assurance-matrix.json",
    "public/audit/attestation-chain.json",
    "public/audit/audit-defect-ledger.json",
    "public/audit/binary-facts.json",
    "public/audit/cloud-runs.json",
    "public/audit/external-oracles-report.json",
    "public/audit/formal-verification-report.json",
    "public/audit/h00-audit-report.json",
    "public/audit/merkle-dossier.json",
    "public/audit/oracle-neg-controls.json",
    "public/audit/phase5-calibration-report.json",
    "public/audit/phase6-formal-vva-report.json",
    "public/audit/phase7-spub-report.json",
    "public/audit/phase8-minimax-report.json",
    "public/audit/phase9-cleanroom-merkle-report.json",
    "public/audit/phase10-diversity-sbom-report.json",
    "public/audit/phase11-binary-formal-report.json",
    "public/audit/phase12-fuzzing-report.json",
    "public/audit/phase13-containment-report.json",
    "public/audit/phase14-capability-report.json",
    "public/audit/running-worker.json",
    "public/audit/sbom-cyclonedx.json",
    "public/audit/sbom-spdx.json",
    "public/audit/vericull-zero-cap.wasm",
    "public/data/forensic-dossiers.json",
    "public/releases/manifest.json",
    "public/releases/vericull-oss-sdk-v4.tar.gz",
    "public/releases/vericull-refutation-kit-20261123-20674f12.tar.gz",
    "public/releases/vericull-witness-kit-v4.tar.gz",
})

EPOCH_DEFINITIONS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("P4-BASELINE", "Phase 4 baseline: external reference oracles, 6x6 full-reseal controls, and dual-cloud witness", (
        "public/audit/external-oracles-report.json",
        "public/audit/oracle-neg-controls.json",
        "public/audit/binary-facts.json",
    )),
    ("P5-REDTEAM-CALIBRATION", "Phase 5: pre-committed 512-case red-team benchmark and synthetic 2-tree 4*SE calibration", (
        "corpus/adversarial-redteam-512.v1.json",
        "public/audit/phase5-calibration-report.json",
    )),
    ("P6-FORMAL-VVA", "Phase 6: live-kernel CBMC 6.11.0 (0 .unwind.), Z3 5.3.3, ASan+UBSan, and Formal VV&A Dossier", (
        "public/audit/formal-verification-report.json",
        "public/audit/phase6-formal-vva-report.json",
        "docs/audit/VVA-REPORT.md",
    )),
    ("P7-SPUB-REFUTATION", "Phase 7: pre-committed 72-case S-PUB empirical corpus and air-gapped Open Refutation Kit", (
        "corpus/spub-cwe-owasp-juliet-cve.v1.json",
        "public/audit/phase7-spub-report.json",
    )),
    ("P8-COUNTER-ASI-MINIMAX", "Phase 8: 5-surface Counter-ASI worst-case boundary scan and 16 proof-carrying counterexamples (incl. LIM-12)", (
        "public/audit/phase8-minimax-report.json",
    )),
    ("P9-CLEANROOM-MERKLE", "Phase 9: spec-only clean-room ISO C11 independent verifier and RFC 6962 binary SHA-256 Merkle dossier", (
        "tools/cleanroom_spec_verifier.c",
        "public/audit/merkle-dossier.json",
        "public/audit/phase9-cleanroom-merkle-report.json",
    )),
    ("P10-DIVERSITY-SBOM", "Phase 10: multi-compiler/cross-ISA trusting-trust diversity, CycloneDX 1.5 + SPDX 2.3 SBOMs, SLSA L1 boundary", (
        "public/audit/sbom-cyclonedx.json",
        "public/audit/sbom-spdx.json",
        "public/audit/phase10-diversity-sbom-report.json",
    )),
    ("P11-BINARY-FORMAL", "Phase 11: LLVM IR verification, angr x86-64 ELF symbolic proofs, live ABI/import audit, and Z3 QF_BV", (
        "public/audit/phase11-binary-formal-report.json",
    )),
    ("P12-ADVERSARIAL-FUZZING", "Phase 12: Clang libFuzzer (ASan+UBSan), AFL++, and 1,024-vector cross-runtime differential fuzzing", (
        "public/audit/phase12-fuzzing-report.json",
    )),
    ("P13-ZERO-EGRESS-DRILLS", "Phase 13: isolated zero-egress red/blue containment drills (Seatbelt deny-network* + Linux unshare --net)", (
        "public/audit/phase13-containment-report.json",
    )),
    ("P14-CAPABILITY-PINNING", "Phase 14: minimal TCB inventory, Linux seccomp-bpf SIGSYS controls, and 0-import freestanding WASM32", (
        "tools/vericull_zero_cap_wasm.c",
        "public/audit/vericull-zero-cap.wasm",
        "public/audit/phase14-capability-report.json",
    )),
    ("P15-DUAL-ISA-WITNESS", "Phase 15: continuous hash-chained Ed25519 attestation log and live AWS ARM64 + Azure x86-64 dual-ISA witness mesh", (
        "public/audit/cloud-runs.json",
        "public/audit/audit-defect-ledger.json",
        "public/releases/vericull-witness-kit-v4.tar.gz",
    )),
    ("P16-UNIFIED-PROTOCOL", "Phase 16: unified VERICULL-AUDIT-PROTOCOL v1, 42-leaf full-tree RFC 6962 Merkle refresh, and final dossier seal", (
        "docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md",
        "docs/audit/ASSURANCE-DOSSIER.md",
        "public/audit/merkle-dossier.json",
        "public/audit/phase9-cleanroom-merkle-report.json",
    )),
    ("P16-KO-PROSE-FONT-RESEAL", "Post-Phase 16 maintenance: Korean prose polish, regenerated Vericull Korean WOFF2 subset, refreshed CycloneDX/SPDX SBOMs, and 42-leaf Merkle reseal", (
        "public/audit/sbom-cyclonedx.json",
        "public/audit/sbom-spdx.json",
        "public/audit/phase10-diversity-sbom-report.json",
        "public/audit/merkle-dossier.json",
        "public/audit/phase9-cleanroom-merkle-report.json",
    )),
    ("P16-KO-PROSE-R2-RESEAL", "Post-Phase 16 maintenance R2: native Korean prose transcreation, regenerated Vericull Korean WOFF2 subset, refreshed CycloneDX/SPDX SBOMs, and 42-leaf Merkle reseal", (
        "public/audit/sbom-cyclonedx.json",
        "public/audit/sbom-spdx.json",
        "public/audit/phase10-diversity-sbom-report.json",
        "public/audit/merkle-dossier.json",
        "public/audit/phase9-cleanroom-merkle-report.json",
    )),
    ("P16-PUBLIC-REDACTION-RESEAL", "Post-Phase 16 public release reseal (v4.0.1): redacted unpublished internal routing and spend fields in docs/audit/integration-contract.json (5 of 37 signed artifacts resealed; 32 signed artifacts including engine, corpora, model, kits, and SBOMs remain byte-identical to v4.0.0 commit 7182e37; unsigned packaging and verifier hardening changes listed in CHANGELOG.md; supersedes v4.0.0 manifest ef92491e98021de996f77761545c5ddd4c02af2b8720cd71c84efc218919dc21) and refreshed 42-leaf Merkle dossier", (
        "docs/audit/integration-contract.json",
        "public/audit/merkle-dossier.json",
        "public/audit/phase9-cleanroom-merkle-report.json",
    )),
)

EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-P15-1-chain-entry-tamper-rejected",
    "NC-P15-2-chain-fork-reorder-rejected",
    "NC-P15-3-forged-human-approval-rejected",
    "NC-P15-4-ed25519-signature-tamper-rejected",
)

EXPECTED_SIGNING_KEYS: frozenset[str] = frozenset({
    "algorithm", "domain", "ed25519_signature_hex", "key_scope",
    "payload_sha256", "public_key_fingerprint_sha256", "public_key_hex", "signature_tier",
})

EXPECTED_ENTRY_KEYS: frozenset[str] = frozenset({
    "artifacts", "entry_sha256", "epoch_id", "human_auditor_decision",
    "is_human_approval", "ledger_seq", "prev_entry_sha256", "recorded_on", "summary",
})

EXPECTED_NC_KEYS: frozenset[str] = frozenset({
    "caught", "description", "error_count", "id",
})


def sanitize_error_text(text: Any) -> str:
    s = str(text)
    s = QUOTED_ABS_PATH_RE.sub("'<redacted-path>'", s)
    s = SPACED_EXT_ABS_PATH_RE.sub("<redacted-path>", s)
    s = SPACED_ABS_PATH_RE.sub("<redacted-path>", s)
    s = HOST_PATH_RE.sub("<redacted-path>", s)
    for prefix in (str(DEFAULT_ROOT), os.environ.get("VERICULL_REDACT_PREFIX", ""), str(Path.home())):
        if prefix and prefix in s:
            s = re.sub(re.escape(prefix) + r"(?:/[^\s'\"`,;)}\]]*)*", "<redacted-path>", s)
    s = s.replace("\u2013", "-").replace("\u2014", "-")
    return "".join(ch for ch in s if not (0xD800 <= ord(ch) <= 0xDFFF))


def sanitize_errors(errs: list[str]) -> list[str]:
    return [sanitize_error_text(e) for e in errs]


def _safe_read_file(path: Path, label: str, reject_symlink: bool = False) -> tuple[bytes | None, str | None]:
    try:
        if reject_symlink:
            if path.is_symlink():
                return None, f"symlink rejected for {label}"
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    return None, f"non-regular file rejected for {label}"
                with os.fdopen(fd, "rb") as fh:
                    fd = -1
                    return fh.read(), None
            finally:
                if fd >= 0:
                    os.close(fd)
        if not path.is_file():
            return None, f"missing required file {label}"
        return path.read_bytes(), None
    except OSError as exc:
        if reject_symlink and getattr(exc, "errno", None) == getattr(os, "ELOOP", 62):
            return None, f"symlink rejected for {label}"
        return None, f"unreadable file {label}: {exc.__class__.__name__}"


def _read_once(root: Path, rel: str, in_mem: dict[str, bytes]) -> tuple[bytes | None, str | None]:
    cached = in_mem.get(rel)
    if cached is not None:
        if type(cached) is not bytes:
            return None, f"in_memory_files[{rel!r}] must be immutable bytes"
        return cached, None
    raw, err = _safe_read_file(root / rel, rel)
    if err or raw is None:
        return None, err or f"missing required file {rel}"
    in_mem[rel] = raw
    return raw, None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_exact_int(v: Any) -> bool:
    return type(v) is int


def is_exact_bool(v: Any) -> bool:
    return type(v) is bool


def is_hex64(v: Any) -> bool:
    return isinstance(v, str) and bool(HEX64_RE.match(v))


def is_iso_date(v: Any) -> bool:
    if not isinstance(v, str) or not ISO_DATE_RE.match(v):
        return False
    try:
        datetime.date.fromisoformat(v)
        return True
    except ValueError:
        return False


def is_iso_utc(v: Any) -> bool:
    if not isinstance(v, str) or not ISO_UTC_RE.match(v):
        return False
    try:
        datetime.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ")
        return True
    except ValueError:
        return False


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate JSON key")
        out[k] = v
    return out


def _no_const(tok: str) -> Any:
    raise ValueError(f"non-standard JSON constant {tok!r}")


def _finite_float(tok: str) -> float:
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float {tok!r}")
    return val


def load_json_strict_bytes(raw: bytes) -> Any:
    if type(raw) is not bytes:
        raise TypeError("raw JSON input must be immutable bytes")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_pairs, parse_constant=_no_const, parse_float=_finite_float)


def check_decoded_clean(obj: Any, label: str = "document") -> list[str]:
    errs: list[str] = []
    if isinstance(obj, str):
        for mark in FORBIDDEN_PATH_MARKS:
            if mark in obj:
                errs.append(f"{label} contains forbidden host path marker {mark!r}")
        if "\u2013" in obj or "\u2014" in obj:
            errs.append(f"{label} contains forbidden em/en dash")
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj):
            errs.append(f"{label} contains unpaired UTF-16 surrogate")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            errs.extend(check_decoded_clean(item, f"{label}[{idx}]"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            errs.extend(check_decoded_clean(k, f"{label}.key"))
            errs.extend(check_decoded_clean(v, f"{label}.{k}"))
    return errs


def render_json(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


_JCS_CTRL_ESCAPES = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def _jcs_escape_str(s: str) -> str:
    out = ['"']
    for ch in s:
        cp = ord(ch)
        esc = _JCS_CTRL_ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif 0xD800 <= cp <= 0xDFFF:
            raise ValueError("lone surrogate")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jcs_format_float(v: float) -> str:
    if not math.isfinite(v):
        raise ValueError("non-finite float")
    if v == 0.0:
        return "0"
    sign = "-" if v < 0.0 else ""
    s = repr(abs(v))
    mant, exp10 = (s.lower().split("e", 1)[0], int(s.lower().split("e", 1)[1])) if ("e" in s or "E" in s) else (s, 0)
    if "." in mant:
        ip, fp = mant.split(".", 1)
        digits, scale = (ip + fp).lstrip("0"), exp10 - len(fp)
    else:
        digits, scale = mant.lstrip("0"), exp10
    while len(digits) > 1 and digits.endswith("0"):
        digits, scale = digits[:-1], scale + 1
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
        ev = n - 1
        body = f"{lead}e{'+' + str(ev) if ev >= 0 else str(ev)}"
    return sign + body


def _canonical_json(obj: Any) -> str:
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if type(obj) is int:
        if -9007199254740991 <= obj <= 9007199254740991:
            return str(obj)
        raise ValueError("integer exceeds safe range")
    if type(obj) is float:
        if math.isfinite(obj) and obj.is_integer() and abs(obj) > 9007199254740991:
            raise ValueError("float integer exceeds safe range")
        return _jcs_format_float(obj)
    if isinstance(obj, str):
        return _jcs_escape_str(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(_canonical_json(x) for x in obj) + "]"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_jcs_escape_str(k) + ":" + _canonical_json(v) for k, v in items) + "}"
    raise TypeError(f"unsupported type {type(obj).__name__}")


_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_BY = (4 * pow(5, _ED_P - 2, _ED_P)) % _ED_P
_ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED_BASE = (_ED_BX % _ED_P, _ED_BY % _ED_P, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_NEUTRAL = (0, 1, 1, 0)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a, b = ((y1 - x1) * (y2 - x2)) % _ED_P, ((y1 + x1) * (y2 + x2)) % _ED_P
    c, d = (t1 * 2 * _ED_D * t2) % _ED_P, (z1 * 2 * z2) % _ED_P
    e, f, g, h = (b - a) % _ED_P, (d - c) % _ED_P, (d + c) % _ED_P, (b + a) % _ED_P
    return (e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P


def _ed_mul(pt: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    res, cur = _ED_NEUTRAL, pt
    while scalar > 0:
        if scalar & 1:
            res = _ed_add(res, cur)
        cur = _ed_add(cur, cur)
        scalar >>= 1
    return res


def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
    zi = pow(pt[2], _ED_P - 2, _ED_P)
    xp, yp = (pt[0] * zi) % _ED_P, (pt[1] * zi) % _ED_P
    b = bytearray(yp.to_bytes(32, "little"))
    if xp & 1:
        b[31] |= 0x80
    return bytes(b)


def _ed_decode(b: bytes) -> tuple[int, int, int, int] | None:
    if len(b) != 32:
        return None
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    if y >= _ED_P:
        return None
    x_sign = (b[31] >> 7) & 1
    y2 = (y * y) % _ED_P
    u, v = (y2 - 1) % _ED_P, (_ED_D * y2 + 1) % _ED_P
    v3 = (v * v * v) % _ED_P
    v7 = (v3 * v3 * v) % _ED_P
    x = (u * v3 * pow(u * v7, (_ED_P - 5) // 8, _ED_P)) % _ED_P
    vx2 = (v * x * x) % _ED_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _ED_P:
        x = (x * _ED_I) % _ED_P
    else:
        return None
    if x == 0 and x_sign == 1:
        return None
    if (x & 1) != x_sign:
        x = _ED_P - x
    pt = (x, y, 1, (x * y) % _ED_P)
    return pt if _ed_encode(pt) == b else None


def _ed_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    return ((p1[0] * p2[2] - p2[0] * p1[2]) % _ED_P == 0) and ((p1[1] * p2[2] - p2[1] * p1[2]) % _ED_P == 0)


def _ed25519_verify(pub_bytes: bytes, msg: bytes, sig_bytes: bytes) -> bool:
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    a_pt, r_pt = _ed_decode(pub_bytes), _ed_decode(sig_bytes[:32])
    if a_pt is None or r_pt is None or _ed_eq(_ed_mul(a_pt, 8), _ED_NEUTRAL) or _ed_eq(_ed_mul(r_pt, 8), _ED_NEUTRAL):
        return False
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _ED_L:
        return False
    k = int.from_bytes(hashlib.sha512(sig_bytes[:32] + pub_bytes + msg).digest(), "little") % _ED_L
    return _ed_eq(_ed_mul(_ED_BASE, 8 * s), _ed_mul(_ed_add(r_pt, _ed_mul(a_pt, k)), 8))


def verify_signed_manifest_external(
    root: Path, pub_hex: str, fpr_hex: str, in_memory_files: dict[str, bytes], check_rels: tuple[str, ...],
) -> tuple[list[str], dict[str, Any] | None]:
    errs: list[str] = []
    pub32 = bytes.fromhex(pub_hex)
    mraw, merr = _read_once(root, ASSURANCE_MANIFEST_REL, in_memory_files)
    if merr or mraw is None:
        return [f"{ASSURANCE_MANIFEST_REL} {merr}"], None
    try:
        doc = load_json_strict_bytes(mraw)
    except Exception as exc:
        return [f"invalid {ASSURANCE_MANIFEST_REL}: {exc}"], None
    if not isinstance(doc, dict):
        return [f"{ASSURANCE_MANIFEST_REL} must be JSON object"], None

    payload_keys = (
        "accreditation_status", "artifacts", "composite_score", "field_exploit_execution",
        "generated_on", "human_auditor_decision", "machine_gate_verdict", "manifesto_anchor",
        "native_source_sha256", "native_source_sha256_formula", "schema",
    )
    if set(doc.keys()) != (set(payload_keys) | {"signing"}):
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected top-level keys")
    if doc.get("schema") != ASSURANCE_MANIFEST_SCHEMA or doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append(f"{ASSURANCE_MANIFEST_REL} schema or native_source_sha256 mismatch")
    if doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append(f"{ASSURANCE_MANIFEST_REL} native_source_sha256_formula mismatch")
    if not is_iso_date(doc.get("generated_on")):
        errs.append(f"{ASSURANCE_MANIFEST_REL} invalid generated_on date")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY" or doc.get("composite_score") != "none" or doc.get("human_auditor_decision") is not None:
        errs.append(f"{ASSURANCE_MANIFEST_REL} governance invariant mismatch")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append(f"{ASSURANCE_MANIFEST_REL} machine_gate_verdict mismatch")
    if not is_exact_int(doc.get("field_exploit_execution")) or doc.get("field_exploit_execution") != 0:
        errs.append(f"{ASSURANCE_MANIFEST_REL} field_exploit_execution must be 0")
    manc = doc.get("manifesto_anchor")
    if not isinstance(manc, dict) or set(manc.keys()) != {"author", "en", "ko"} or manc.get("ko") != MANIFESTO_KO or manc.get("en") != MANIFESTO_EN or manc.get("author") != MANIFESTO_AUTHOR:
        errs.append(f"{ASSURANCE_MANIFEST_REL} manifesto_anchor mismatch")

    signing = doc.get("signing")
    if not isinstance(signing, dict) or set(signing.keys()) != EXPECTED_SIGNING_KEYS:
        return errs + [f"{ASSURANCE_MANIFEST_REL} invalid signing block"], None
    if signing.get("signature_tier") != "SIGNED_RELEASE_KEY" or signing.get("key_scope") != "configured_signer":
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected signature_tier or key_scope")
    if signing.get("domain") != ASSURANCE_MANIFEST_DOMAIN or signing.get("algorithm") != "Ed25519 (RFC 8032)":
        errs.append(f"{ASSURANCE_MANIFEST_REL} unexpected domain or algorithm")
    if str(signing.get("public_key_hex", "")).lower() != pub_hex or str(signing.get("public_key_fingerprint_sha256", "")).lower() != fpr_hex:
        errs.append(f"{ASSURANCE_MANIFEST_REL} signer key mismatch")

    payload = {k: doc.get(k) for k in payload_keys}
    try:
        msg_bytes = (ASSURANCE_MANIFEST_DOMAIN + "\n" + _canonical_json(payload)).encode("utf-8")
        if signing.get("payload_sha256") != sha256_bytes(msg_bytes):
            errs.append(f"{ASSURANCE_MANIFEST_REL} payload_sha256 mismatch")
        sig_hex = str(signing.get("ed25519_signature_hex", "")).lower()
        sig64 = bytes.fromhex(sig_hex) if len(sig_hex) == 128 else b""
        if len(sig64) != 64 or not _ed25519_verify(pub32, msg_bytes, sig64):
            errs.append(f"{ASSURANCE_MANIFEST_REL} Ed25519 signature verification failed")
    except Exception as exc:
        errs.append(f"{ASSURANCE_MANIFEST_REL} signature error: {exc}")

    arts = doc.get("artifacts")
    if not isinstance(arts, dict):
        return errs + [f"{ASSURANCE_MANIFEST_REL} missing artifacts map"], None
    if set(arts.keys()) != EXPECTED_MANIFEST_BOUND_ARTIFACTS:
        errs.append(f"{ASSURANCE_MANIFEST_REL} artifacts key set differs from expected bound set")
    for rel, entry in arts.items():
        if not isinstance(entry, dict) or set(entry.keys()) != {"bytes", "sha256"} or not is_exact_int(entry["bytes"]) or entry["bytes"] < 0 or not is_hex64(entry["sha256"]):
            errs.append(f"{ASSURANCE_MANIFEST_REL} invalid entry for {rel}")
    for rel in check_rels:
        if rel not in EXPECTED_MANIFEST_BOUND_ARTIFACTS:
            errs.append(f"unlisted check_rel rejected: {rel}")
            continue
        entry = arts.get(rel)
        if not isinstance(entry, dict) or not is_exact_int(entry.get("bytes")) or not is_hex64(entry.get("sha256")):
            errs.append(f"manifest missing or invalid {rel}")
            continue
        raw, re_err = _read_once(root, rel, in_memory_files)
        if re_err or raw is None:
            errs.append(f"{ASSURANCE_MANIFEST_REL} {re_err}")
            continue
        if len(raw) != entry["bytes"] or sha256_bytes(raw) != entry["sha256"]:
            errs.append(f"{ASSURANCE_MANIFEST_REL} digest mismatch for {rel}")
    return errs, (doc if not errs else None)


def validate_dual_isa_cloud_witness(cloud_doc: Any, kit_sha: str, sdk_sha: str) -> tuple[list[str], list[str], list[str]]:
    """Enforces full MATCH parity with clouds/parse_witness_frame.py plus Dual-ISA coverage
    (AWS EC2 ARM64 + Azure VM x86-64) and strict UTC observation window validation."""
    errs: list[str] = []
    if not isinstance(cloud_doc, dict):
        return ["cloud-runs.json must be JSON object"], [], []
    errs.extend(check_decoded_clean(cloud_doc, CLOUD_RUNS_REL))
    if cloud_doc.get("schema") != "vericull.cloud-runs.v2":
        errs.append("cloud-runs.json schema must be vericull.cloud-runs.v2")
    if cloud_doc.get("status") != "MATCH":
        errs.append("cloud-runs.json status must be MATCH")
    gen_on = cloud_doc.get("generated_on")
    if not is_iso_date(gen_on) or gen_on != CLOUD_RUNS_GENERATED_ON:
        errs.append("cloud-runs.json generated_on must match cloud witness date")
    if cloud_doc.get("pinned_native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append("cloud-runs.json pinned_native_source_sha256 mismatch")
    if cloud_doc.get("pinned_witness_kit_sha256") != kit_sha:
        errs.append("cloud-runs.json pinned_witness_kit_sha256 disagrees with witness kit on disk")
    if cloud_doc.get("pinned_sdk_sha256") != sdk_sha:
        errs.append("cloud-runs.json pinned_sdk_sha256 disagrees with SDK archive on disk")
    runs = cloud_doc.get("runs")
    if not isinstance(runs, list) or len(runs) < 2:
        return errs + ["cloud-runs.json must contain >= 2 live dual-ISA runs"], [], []
    providers: set[str] = set()
    arches: set[str] = set()
    has_aws_arm64 = False
    has_azure_x86_64 = False
    for idx, r in enumerate(runs):
        if not isinstance(r, dict):
            errs.append(f"cloud-runs.json runs[{idx}] must be object")
            continue
        prov = r.get("provider")
        arch = r.get("arch")
        obs_utc = r.get("observed_utc")
        if isinstance(prov, str):
            providers.add(prov)
        if isinstance(arch, str):
            arches.add(arch)
        if prov == "aws-ec2" and arch in ("aarch64", "arm64"):
            has_aws_arm64 = True
        if prov == "azure-vm" and arch in ("x86_64", "amd64"):
            has_azure_x86_64 = True
        for req_str in ("provider", "label", "arch", "os", "python", "compiler"):
            val = r.get(req_str)
            if not isinstance(val, str) or not val.strip():
                errs.append(f"cloud-runs.json runs[{idx}] missing or empty required field {req_str}")
        if not is_iso_utc(obs_utc) or (isinstance(gen_on, str) and obs_utc[:10] != gen_on):
            errs.append(f"cloud-runs.json runs[{idx}] ({prov}/{arch}) missing or out-of-window observed_utc")
        if not is_hex64(r.get("native_library_sha256")):
            errs.append(f"cloud-runs.json runs[{idx}] ({prov}/{arch}) invalid native_library_sha256")
        if not is_hex64(r.get("witness_kit_sha256")) or r.get("witness_kit_sha256") != kit_sha:
            errs.append(f"cloud-runs.json runs[{idx}] ({prov}/{arch}) witness_kit_sha256 mismatch")
        if (
            not is_exact_bool(r.get("sdk_archive_verified_directly")) or r["sdk_archive_verified_directly"] is not True
            or r.get("expected_sdk_archive_sha256") != sdk_sha
            or r.get("observed_sdk_archive_sha256") != sdk_sha
            or r.get("sdk_sha256") != sdk_sha
        ):
            errs.append(f"cloud-runs.json runs[{idx}] ({prov}/{arch}) direct SDK archive SHA-256 verification missing or mismatched")
        if (
            r.get("schema") != "vericull.cloud-witness.v2"
            or r.get("verdict") != "MATCH"
            or r.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256
            or not is_exact_int(r.get("kit_sha256sums_verified")) or r["kit_sha256sums_verified"] != 12
            or not is_exact_int(r.get("sha256sums_verified")) or r["sha256sums_verified"] != 34
            or not is_exact_bool(r.get("native_build_ok")) or r["native_build_ok"] is not True
            or not is_exact_bool(r.get("native_smoke_ok")) or r["native_smoke_ok"] is not True
            or not is_exact_bool(r.get("make_test_ok")) or r["make_test_ok"] is not True
            or not is_exact_bool(r.get("asan_ubsan_ok")) or r["asan_ubsan_ok"] is not True
            or not is_exact_int(r.get("asan_ubsan_vectors")) or r["asan_ubsan_vectors"] != 2048
            or not is_exact_bool(r.get("asan_r315_build_ok")) or r["asan_r315_build_ok"] is not True
            or not is_exact_bool(r.get("asan_r315_control_caught")) or r["asan_r315_control_caught"] is not True
            or not is_exact_int(r.get("adversarial_256_cases")) or r["adversarial_256_cases"] != 256
            or not is_exact_int(r.get("adversarial_256_non_blind_correct")) or r["adversarial_256_non_blind_correct"] != 224
            or not is_exact_int(r.get("adversarial_256_divergences")) or r["adversarial_256_divergences"] != 0
            or not is_exact_int(r.get("external_oracles_passed")) or r["external_oracles_passed"] != 6
            or not is_exact_int(r.get("external_oracles_total")) or r["external_oracles_total"] != 6
            or not is_exact_int(r.get("external_oracles_divergences")) or r["external_oracles_divergences"] != 0
            or not is_exact_int(r.get("oracle_neg_controls_caught")) or r["oracle_neg_controls_caught"] != 9
            or not is_exact_int(r.get("oracle_neg_controls_total")) or r["oracle_neg_controls_total"] != 9
            or not is_exact_bool(r.get("diagonal_6x6_exact")) or r["diagonal_6x6_exact"] is not True
            or not is_exact_bool(r.get("ed25519_clean_baseline_ok")) or r["ed25519_clean_baseline_ok"] is not True
            or not is_exact_int(r.get("tamper_controls_caught")) or r["tamper_controls_caught"] != 2
            or not is_exact_int(r.get("tamper_controls_total")) or r["tamper_controls_total"] != 2
            or not is_exact_bool(r.get("js_runtime_verified")) or r["js_runtime_verified"] is not False
            or not is_exact_bool(r.get("cbmc_executed_on_witness")) or r["cbmc_executed_on_witness"] is not False
        ):
            errs.append(f"cloud-runs.json runs[{idx}] ({prov}/{arch}) failed dual-ISA witness parity checks")
    if not has_aws_arm64:
        errs.append("cloud-runs.json missing verified aws-ec2 ARM64 MATCH run")
    if not has_azure_x86_64:
        errs.append("cloud-runs.json missing verified azure-vm x86-64 MATCH run")
    return errs, sorted(providers), sorted(arches)


_UNPARSED = object()


def _load_and_verify_prior_chain(
    prior_chain_path: Path,
    pub_hex: str,
    fpr_hex: str,
) -> tuple[list[dict[str, Any]] | None, list[str]]:
    """Loads, strictly parses, and independently Ed25519-verifies a prior signed attestation chain.
    Fails closed on JSON null, non-object roots, invalid signatures, or empty entries."""
    praw, perr = _safe_read_file(prior_chain_path, "prior-chain", reject_symlink=True)
    if perr or praw is None:
        return None, [perr or "unreadable prior-chain"]
    pdoc: Any = _UNPARSED
    try:
        pdoc = load_json_strict_bytes(praw)
    except Exception as exc:
        return None, [f"invalid prior-chain JSON: {exc}"]
    if pdoc is _UNPARSED or not isinstance(pdoc, dict):
        return None, ["prior-chain root must be JSON object"]
    p_errs = verify_chain_doc(pdoc, None, pub_hex, fpr_hex, check_disk=False, allow_prefix=True)
    if p_errs:
        return None, ["prior-chain failed independent Ed25519/continuity verification"]
    p_entries = pdoc.get("entries")
    if not isinstance(p_entries, list) or not p_entries:
        return None, ["prior-chain entries missing or empty"]
    return p_entries, []


def _validate_prior_seq_range(pseq: int, entry_count: int) -> str | None:
    if type(pseq) is not int or pseq < 1 or pseq > entry_count:
        return f"prior head seq {pseq} out of range 1..{entry_count} (rollback/truncation or invalid seq)"
    return None


def verify_prior_continuity(
    entries: list[dict[str, Any]],
    prior_head: str | None = None,
    prior_chain_path: Path | None = None,
    pub_hex: str = EMBEDDED_PUBLISHER_PUBKEY_HEX,
    fpr_hex: str = EMBEDDED_PUBLISHER_FPR_HEX,
) -> list[str]:
    """External append-only continuity check: verifies the current chain extends a previously
    anchored (ledger_seq, entry_sha256) checkpoint or prior signed attestation chain verbatim."""
    errs: list[str] = []
    if prior_head is not None:
        m = PRIOR_HEAD_RE.match(prior_head.strip().lower())
        if not m:
            errs.append("invalid --prior-head format (expected <ledger_seq>:<64-hex>)")
        else:
            pseq = int(m.group(1))
            phash = m.group(2)
            range_err = _validate_prior_seq_range(pseq, len(entries))
            if range_err is not None:
                errs.append(range_err)
            elif entries[pseq - 1].get("entry_sha256") != phash:
                errs.append(f"prior continuity broken at ledger_seq {pseq}: history rewritten")
    if prior_chain_path is not None:
        p_entries, perrs = _load_and_verify_prior_chain(prior_chain_path, pub_hex, fpr_hex)
        if perrs or p_entries is None:
            errs.extend(perrs or ["prior-chain verification failed"])
        elif len(p_entries) > len(entries):
            errs.append(f"prior-chain has {len(p_entries)} entries > current {len(entries)} (rollback/truncation)")
        else:
            for i, pent in enumerate(p_entries):
                if entries[i] != pent:
                    errs.append(f"prior-chain continuity broken at ledger_seq {i + 1}: entry rewritten")
    return errs


def compute_entry_hash(entry_body: dict[str, Any]) -> str:
    return sha256_bytes(("VERICULL-ATTESTATION-ENTRY-V1\n" + _canonical_json(entry_body)).encode("utf-8"))


def verify_chain_doc(
    doc: Any,
    root: Path | None,
    pub_hex: str,
    fpr_hex: str,
    check_disk: bool = True,
    in_mem: dict[str, bytes] | None = None,
    allow_prefix: bool = False,
) -> list[str]:
    errs: list[str] = []
    if not isinstance(doc, dict):
        return ["attestation-chain root must be JSON object"]
    errs.extend(check_decoded_clean(doc, CHAIN_REL))
    payload_keys = (
        "accreditation_status", "chain_head_sha256", "composite_score", "domain_profile",
        "entries", "entry_count", "field_exploit_execution", "generated_on",
        "human_auditor_decision", "is_human_approval", "ledger_alignment",
        "machine_gate_verdict", "manifesto_anchor", "native_source_sha256",
        "native_source_sha256_formula", "negative_controls", "schema", "track_record_statement",
    )
    if set(doc.keys()) != (set(payload_keys) | {"signing"}):
        errs.append(f"{CHAIN_REL} unexpected top-level keys")
    if doc.get("schema") != SCHEMA or doc.get("native_source_sha256") != EXPECTED_NATIVE_SOURCE_SHA256:
        errs.append(f"{CHAIN_REL} schema or native_source_sha256 mismatch")
    if doc.get("native_source_sha256_formula") != NATIVE_SOURCE_FORMULA:
        errs.append(f"{CHAIN_REL} native_source_sha256_formula mismatch")
    if not is_iso_date(doc.get("generated_on")):
        errs.append(f"{CHAIN_REL} invalid generated_on date")
    if doc.get("ledger_alignment") != "riscon-audit-ledger/v1-compatible" or doc.get("domain_profile") != "security.vericull.native_kernel":
        errs.append(f"{CHAIN_REL} ledger_alignment or domain_profile mismatch")
    if doc.get("accreditation_status") != "NOT_ACCREDITED_DRY_LAB_ONLY" or doc.get("composite_score") != "none":
        errs.append(f"{CHAIN_REL} accreditation or composite_score mismatch")
    if doc.get("machine_gate_verdict") != "REQUIRES_HUMAN_AUDIT":
        errs.append(f"{CHAIN_REL} machine_gate_verdict mismatch")
    if not is_exact_bool(doc.get("is_human_approval")) or doc["is_human_approval"] is not False or doc.get("human_auditor_decision") is not None:
        errs.append(f"{CHAIN_REL} is_human_approval must be false and human_auditor_decision must be null")
    if not is_exact_int(doc.get("field_exploit_execution")) or doc["field_exploit_execution"] != 0:
        errs.append(f"{CHAIN_REL} field_exploit_execution must be 0")
    if not isinstance(doc.get("track_record_statement"), str) or not doc["track_record_statement"].strip():
        errs.append(f"{CHAIN_REL} missing track_record_statement")
    anc = doc.get("manifesto_anchor")
    if not isinstance(anc, dict) or set(anc.keys()) != {"author", "en", "ko"} or anc.get("ko") != MANIFESTO_KO or anc.get("en") != MANIFESTO_EN or anc.get("author") != MANIFESTO_AUTHOR:
        errs.append(f"{CHAIN_REL} manifesto_anchor mismatch")

    entries = doc.get("entries")
    if not isinstance(entries, list) or (
        not (1 <= len(entries) <= len(EPOCH_DEFINITIONS)) if allow_prefix else len(entries) != len(EPOCH_DEFINITIONS)
    ):
        errs.append(f"{CHAIN_REL} must contain {len(EPOCH_DEFINITIONS)} entries")
    else:
        latest_epoch_for_rel: dict[str, int] = {}
        for idx, ent in enumerate(entries, 1):
            if isinstance(ent, dict) and isinstance(ent.get("artifacts"), dict):
                for rel in ent["artifacts"]:
                    latest_epoch_for_rel[rel] = idx
        prev_hash = "0" * 64
        prev_recorded_on: str | None = None
        chain_gen_on = doc.get("generated_on") if is_iso_date(doc.get("generated_on")) else None
        cache = in_mem if in_mem is not None else {}
        for idx, ent in enumerate(entries, 1):
            if not isinstance(ent, dict):
                errs.append(f"entry[{idx}] must be object")
                continue
            if set(ent.keys()) != EXPECTED_ENTRY_KEYS:
                errs.append(f"entry[{idx}] unexpected keys")
            if not is_exact_int(ent.get("ledger_seq")) or ent["ledger_seq"] != idx:
                errs.append(f"entry[{idx}] ledger_seq must be {idx}")
            if ent.get("prev_entry_sha256") != prev_hash:
                errs.append(f"entry[{idx}] prev_entry_sha256 chain link broken")
            rec_on = ent.get("recorded_on")
            if not is_iso_date(rec_on):
                errs.append(f"entry[{idx}] invalid recorded_on date")
            else:
                if prev_recorded_on is not None and rec_on < prev_recorded_on:
                    errs.append(f"entry[{idx}] recorded_on regressed before prior entry")
                if chain_gen_on is not None and rec_on > chain_gen_on:
                    errs.append(f"entry[{idx}] recorded_on exceeds chain generated_on")
                prev_recorded_on = rec_on
            if not isinstance(ent.get("summary"), str) or not ent["summary"].strip():
                errs.append(f"entry[{idx}] summary must be non-empty string")
            if not is_exact_bool(ent.get("is_human_approval")) or ent["is_human_approval"] is not False or ent.get("human_auditor_decision") is not None:
                errs.append(f"entry[{idx}] violated is_human_approval=false / human_auditor_decision=null")
            if ent.get("epoch_id") != EPOCH_DEFINITIONS[idx - 1][0]:
                errs.append(f"entry[{idx}] epoch_id mismatch")
            body = {k: v for k, v in ent.items() if k != "entry_sha256"}
            try:
                expected_eh = compute_entry_hash(body)
            except Exception as exc:
                errs.append(f"entry[{idx}] hash error: {exc}")
                expected_eh = ""
            if not is_hex64(ent.get("entry_sha256")) or ent.get("entry_sha256") != expected_eh:
                errs.append(f"entry[{idx}] entry_sha256 mismatch")
            prev_hash = expected_eh

            arts = ent.get("artifacts")
            if not isinstance(arts, dict) or set(arts.keys()) != set(EPOCH_DEFINITIONS[idx - 1][2]):
                errs.append(f"entry[{idx}] artifacts key set mismatch")
            else:
                for rel, meta in arts.items():
                    if (
                        not isinstance(meta, dict)
                        or set(meta.keys()) != {"bytes", "sha256"}
                        or not is_exact_int(meta.get("bytes")) or meta["bytes"] < 0
                        or not is_hex64(meta.get("sha256"))
                    ):
                        errs.append(f"entry[{idx}] artifact {rel} invalid metadata")
                        continue
                    if check_disk and root is not None and latest_epoch_for_rel.get(rel) == idx:
                        raw, rerr = _read_once(root, rel, cache)
                        if rerr or raw is None or len(raw) != meta["bytes"] or sha256_bytes(raw) != meta["sha256"]:
                            errs.append(f"entry[{idx}] artifact {rel} disagrees with disk")
        if doc.get("chain_head_sha256") != prev_hash or not is_exact_int(doc.get("entry_count")) or doc["entry_count"] != len(entries):
            errs.append(f"{CHAIN_REL} chain_head_sha256 or entry_count mismatch")

    ncs = doc.get("negative_controls")
    if (
        not isinstance(ncs, list)
        or len(ncs) != len(EXPECTED_NC_IDS)
        or any(not isinstance(c, dict) for c in ncs)
        or [c.get("id") for c in ncs] != list(EXPECTED_NC_IDS)
        or not all(
            set(c.keys()) == EXPECTED_NC_KEYS
            and is_exact_bool(c.get("caught")) and c["caught"] is True
            and is_exact_int(c.get("error_count")) and c["error_count"] >= 1
            and isinstance(c.get("description"), str) and bool(c["description"].strip())
            for c in ncs
        )
    ):
        errs.append(f"{CHAIN_REL} negative_controls invalid")

    signing = doc.get("signing")
    if not isinstance(signing, dict) or set(signing.keys()) != EXPECTED_SIGNING_KEYS:
        return errs + [f"{CHAIN_REL} invalid signing block"]
    if signing.get("signature_tier") != "SIGNED_RELEASE_KEY" or signing.get("key_scope") != "configured_signer":
        errs.append(f"{CHAIN_REL} unexpected signature_tier or key_scope")
    if signing.get("domain") != DOMAIN or signing.get("algorithm") != "Ed25519 (RFC 8032)":
        errs.append(f"{CHAIN_REL} unexpected domain or algorithm")
    if str(signing.get("public_key_hex", "")).lower() != pub_hex or str(signing.get("public_key_fingerprint_sha256", "")).lower() != fpr_hex:
        errs.append(f"{CHAIN_REL} signer key mismatch")
    payload = {k: doc.get(k) for k in payload_keys}
    try:
        msg_bytes = (DOMAIN + "\n" + _canonical_json(payload)).encode("utf-8")
        if signing.get("payload_sha256") != sha256_bytes(msg_bytes):
            errs.append(f"{CHAIN_REL} payload_sha256 mismatch")
        sig_hex = str(signing.get("ed25519_signature_hex", "")).lower()
        sig64 = bytes.fromhex(sig_hex) if len(sig_hex) == 128 else b""
        if len(sig64) != 64 or not _ed25519_verify(bytes.fromhex(pub_hex), msg_bytes, sig64):
            errs.append(f"{CHAIN_REL} Ed25519 signature verification failed")
    except Exception as exc:
        errs.append(f"{CHAIN_REL} signature error: {exc}")
    return errs


def run_negative_controls(doc: dict[str, Any], pub_hex: str, fpr_hex: str) -> list[dict[str, Any]]:
    # NC-P15-1: mutate 1 byte in entry[3] summary -> MUST trigger specific entry_sha256 mismatch (not only signature failure)
    d1 = copy.deepcopy(doc)
    d1["entries"][2]["summary"] += " [tampered]"
    e1 = verify_chain_doc(d1, None, pub_hex, fpr_hex, check_disk=False)
    nc1_ok = any("entry[3] entry_sha256 mismatch" in e for e in e1)

    # NC-P15-2: swap entries 3 & 4 (fork / reorder) -> MUST trigger BOTH prev_entry_sha256 AND ledger_seq errors
    d2 = copy.deepcopy(doc)
    d2["entries"][2], d2["entries"][3] = d2["entries"][3], d2["entries"][2]
    e2 = verify_chain_doc(d2, None, pub_hex, fpr_hex, check_disk=False)
    nc2_ok = any("prev_entry_sha256 chain link broken" in e for e in e2) and any("ledger_seq must be" in e for e in e2)

    # NC-P15-3: forge is_human_approval = True on entry[0] -> MUST trigger specific human-slot invariant violation
    d3 = copy.deepcopy(doc)
    d3["entries"][0]["is_human_approval"] = True
    d3["entries"][0]["human_auditor_decision"] = "APPROVED"
    e3 = verify_chain_doc(d3, None, pub_hex, fpr_hex, check_disk=False)
    nc3_ok = any("entry[1] violated is_human_approval=false / human_auditor_decision=null" in e for e in e3)

    # NC-P15-4: flip 1 hex nibble in chain Ed25519 signature -> MUST trigger ONLY Ed25519 signature failure
    d4 = copy.deepcopy(doc)
    sh = d4["signing"]["ed25519_signature_hex"]
    d4["signing"]["ed25519_signature_hex"] = ("0" if sh[0] != "0" else "1") + sh[1:]
    e4 = verify_chain_doc(d4, None, pub_hex, fpr_hex, check_disk=False)
    nc4_ok = (len(e4) == 1 and "Ed25519 signature verification failed" in e4[0])

    return [
        {"id": EXPECTED_NC_IDS[0], "description": "Mutate 1 byte in an interior hash-chained epoch entry and verify entry_sha256 check fails closed", "error_count": len(e1), "caught": nc1_ok},
        {"id": EXPECTED_NC_IDS[1], "description": "Swap two adjacent entries (fork/reorder attack) and verify prev_entry_sha256 and ledger_seq checks fail closed", "error_count": len(e2), "caught": nc2_ok},
        {"id": EXPECTED_NC_IDS[2], "description": "Inject forged is_human_approval=true / human_auditor_decision='APPROVED' and verify human-slot invariant check fails closed", "error_count": len(e3), "caught": nc3_ok},
        {"id": EXPECTED_NC_IDS[3], "description": "Flip 1 hex nibble in chain Ed25519 signature and verify RFC 8032 signature check alone fails closed", "error_count": len(e4), "caught": nc4_ok},
    ]


def _load_trusted_core_for_signing(root: Path, exec_state: dict[str, int] | None = None) -> Any:
    """Authenticates vericull/core.py against EXPECTED_PY_CORE_SHA256 (and DEFAULT_ROOT
    when root != DEFAULT_ROOT) and enforces vetted production Ed25519 provider (refusing
    TEST_KEY_PURE_PYTHON_ENV) before executing signing helpers."""
    if os.environ.get("VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS"):
        raise RuntimeError("production signing refused while test-only override VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS is set")
    core_raw, core_err = _safe_read_file(root / PY_CORE_REL, PY_CORE_REL)
    if core_err or core_raw is None:
        raise RuntimeError(core_err or f"missing {PY_CORE_REL}")
    if sha256_bytes(core_raw) != EXPECTED_PY_CORE_SHA256:
        raise RuntimeError(f"{PY_CORE_REL} digest mismatch vs pinned immutable core")
    if root != DEFAULT_ROOT:
        t_raw, t_err = _safe_read_file(DEFAULT_ROOT / PY_CORE_REL, PY_CORE_REL)
        if t_err or t_raw is None or t_raw != core_raw:
            raise RuntimeError(f"{PY_CORE_REL} disagrees with trusted installation")
    mod = types.ModuleType("vc_p15_sign_core")
    mod.__file__ = PY_CORE_REL
    if exec_state is not None:
        exec_state["executions_started"] = 1
    exec(compile(core_raw.decode("utf-8"), PY_CORE_REL, "exec"), mod.__dict__)
    if os.environ.get(mod.TEST_KEY_PURE_PYTHON_ENV):
        raise RuntimeError(f"production signing refused while test-only override {mod.TEST_KEY_PURE_PYTHON_ENV} is set")
    if mod._vetted_ed25519_provider() is None:
        raise RuntimeError("production signing refused: vetted Ed25519 provider unavailable")
    return mod


def _load_seed(key_file: Path) -> bytes:
    raw_bytes, err = _safe_read_file(key_file, "signing-key", reject_symlink=True)
    if err or raw_bytes is None:
        raise RuntimeError(err or "unreadable signing-key")
    raw = load_json_strict_bytes(raw_bytes)
    if not isinstance(raw, dict):
        raise RuntimeError("signing-key must be JSON object")
    for k in ("seed_hex", "private_key_hex", "ed25519_seed_hex"):
        if isinstance(raw.get(k), str):
            hx = raw[k].strip()
            if len(hx) == 64 and re.fullmatch(r"[0-9a-fA-F]{64}", hx, re.ASCII):
                b = bytes.fromhex(hx)
                if len(b) == 32:
                    return b
    for k in ("seed_b64", "private_key_b64", "ed25519_seed_b64"):
        if isinstance(raw.get(k), str):
            b = base64.b64decode(raw[k].strip(), validate=True)
            if len(b) == 32:
                return b
    raise RuntimeError("unsupported signing-key format")


def _build_entries_preserving_prior(
    root: Path,
    in_mem: dict[str, bytes],
    generated_on: str,
    prior_entries: list[dict[str, Any]] | None = None,
    epoch_defs: tuple[tuple[str, str, tuple[str, ...]], ...] = EPOCH_DEFINITIONS,
) -> tuple[list[dict[str, Any]], str]:
    """Preserves verified historical entries verbatim (keeping original recorded_on dates,
    artifact digests, and entry_sha256 hashes) and appends only new epochs chained onto the tip."""
    if not is_iso_date(generated_on):
        raise RuntimeError("invalid generated_on date")
    entries: list[dict[str, Any]] = []
    prev_hash = "0" * 64
    if prior_entries is not None:
        if len(prior_entries) > len(epoch_defs):
            raise RuntimeError(f"prior-chain has {len(prior_entries)} entries > target {len(epoch_defs)} (rollback/truncation)")
        if prior_entries and str(prior_entries[-1].get("recorded_on", "")) > generated_on:
            raise RuntimeError("prior-chain recorded_on exceeds current generated_on")
        entries = copy.deepcopy(prior_entries)
        if entries:
            prev_hash = entries[-1]["entry_sha256"]
    for idx in range(len(entries) + 1, len(epoch_defs) + 1):
        eid, summary, rels = epoch_defs[idx - 1]
        arts = {}
        for rel in rels:
            raw, err = _read_once(root, rel, in_mem)
            if err or raw is None:
                raise RuntimeError(err or f"missing {rel}")
            arts[rel] = {"bytes": len(raw), "sha256": sha256_bytes(raw)}
        body = {
            "ledger_seq": idx,
            "epoch_id": eid,
            "recorded_on": generated_on,
            "prev_entry_sha256": prev_hash,
            "summary": summary,
            "is_human_approval": False,
            "human_auditor_decision": None,
            "artifacts": arts,
        }
        eh = compute_entry_hash(body)
        entries.append({**body, "entry_sha256": eh})
        prev_hash = eh
    return entries, prev_hash


def build_and_sign(
    root: Path,
    key_file: Path,
    prior_head: str | None = None,
    prior_chain_path: Path | None = None,
    generated_on: str = GENERATED_ON,
    exec_state: dict[str, int] | None = None,
) -> dict[str, Any]:
    state = exec_state if exec_state is not None else {"executions_started": 0}
    in_mem: dict[str, bytes] = {}
    prior_entries: list[dict[str, Any]] | None = None
    if prior_chain_path is not None:
        prior_entries, perrs = _load_and_verify_prior_chain(
            prior_chain_path, EMBEDDED_PUBLISHER_PUBKEY_HEX, EMBEDDED_PUBLISHER_FPR_HEX
        )
        if perrs or prior_entries is None:
            raise RuntimeError("prior-chain verification failed: " + "; ".join(perrs or ["invalid prior-chain"]))

    entries, prev_hash = _build_entries_preserving_prior(
        root, in_mem, generated_on=generated_on, prior_entries=prior_entries
    )

    cont_errs = verify_prior_continuity(entries, prior_head=prior_head, prior_chain_path=prior_chain_path)
    if cont_errs:
        raise RuntimeError("prior continuity check failed: " + "; ".join(cont_errs))

    kit_raw, kit_err = _read_once(root, WITNESS_KIT_REL, in_mem)
    sdk_raw, sdk_err = _read_once(root, SDK_REL, in_mem)
    cloud_raw, cloud_err = _read_once(root, CLOUD_RUNS_REL, in_mem)
    if kit_err or kit_raw is None or sdk_err or sdk_raw is None or cloud_err or cloud_raw is None:
        raise RuntimeError(kit_err or sdk_err or cloud_err or "missing witness kit, SDK archive, or cloud-runs.json")
    cloud_doc = load_json_strict_bytes(cloud_raw)
    c_errs, _provs, _arches = validate_dual_isa_cloud_witness(cloud_doc, sha256_bytes(kit_raw), sha256_bytes(sdk_raw))
    if c_errs:
        raise RuntimeError("Dual-ISA cloud witness invalid: " + "; ".join(c_errs))

    seed32 = _load_seed(key_file)
    vc = _load_trusted_core_for_signing(root, exec_state=state)
    placeholder_ncs = [{"id": nid, "description": "verified at sign and verify time", "error_count": 1, "caught": True} for nid in EXPECTED_NC_IDS]

    def make_doc(ncs: list[dict[str, Any]]) -> dict[str, Any]:
        payload = {
            "schema": SCHEMA,
            "generated_on": generated_on,
            "ledger_alignment": "riscon-audit-ledger/v1-compatible",
            "domain_profile": "security.vericull.native_kernel",
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "field_exploit_execution": 0,
            "composite_score": "none",
            "is_human_approval": False,
            "human_auditor_decision": None,
            "machine_gate_verdict": "REQUIRES_HUMAN_AUDIT",
            "native_source_sha256": EXPECTED_NATIVE_SOURCE_SHA256,
            "native_source_sha256_formula": NATIVE_SOURCE_FORMULA,
            "manifesto_anchor": {"ko": MANIFESTO_KO, "en": MANIFESTO_EN, "author": MANIFESTO_AUTHOR},
            "track_record_statement": (
                "This hash-chained Ed25519 attestation log records Vericull's dated empirical, formal, "
                "and dual-ISA multi-cloud verification track record across Phases 4 through 16. Auditors "
                "enforcing append-only history across releases verify an externally retained prior checkpoint "
                "via --prior-head or --prior-chain. Machine entries carry is_human_approval=false and "
                "human_auditor_decision=null; extending this track record never proves or disproves the "
                "RISCON Labs Manifesto thesis."
            ),
            "entry_count": len(entries),
            "chain_head_sha256": prev_hash,
            "entries": entries,
            "negative_controls": ncs,
        }
        msg_bytes = (DOMAIN + "\n" + _canonical_json(payload)).encode("utf-8")
        pub32 = vc.ed25519_pubkey_from_seed(seed32, allow_pure_python_secret_ops=False)
        sig64 = vc.ed25519_sign(seed32, msg_bytes, allow_pure_python_secret_ops=False)
        pub_hex, fpr_hex = pub32.hex(), sha256_bytes(pub32)
        if pub_hex != EMBEDDED_PUBLISHER_PUBKEY_HEX or fpr_hex != EMBEDDED_PUBLISHER_FPR_HEX:
            raise RuntimeError("signing key does not match pinned Vericull publisher key")
        return {
            **payload,
            "signing": {
                "algorithm": "Ed25519 (RFC 8032)",
                "domain": DOMAIN,
                "ed25519_signature_hex": sig64.hex(),
                "key_scope": "configured_signer",
                "payload_sha256": sha256_bytes(msg_bytes),
                "public_key_fingerprint_sha256": fpr_hex,
                "public_key_hex": pub_hex,
                "signature_tier": "SIGNED_RELEASE_KEY",
            },
        }

    draft = make_doc(placeholder_ncs)
    real_ncs = run_negative_controls(draft, EMBEDDED_PUBLISHER_PUBKEY_HEX, EMBEDDED_PUBLISHER_FPR_HEX)
    if not all(nc["caught"] for nc in real_ncs):
        raise RuntimeError(f"P15 negative control failed: {real_ncs}")
    final_doc = make_doc(real_ncs)
    v_errs = verify_chain_doc(final_doc, root, EMBEDDED_PUBLISHER_PUBKEY_HEX, EMBEDDED_PUBLISHER_FPR_HEX, check_disk=True, in_mem=in_mem)
    if v_errs:
        raise RuntimeError("self-verify failed: " + "; ".join(v_errs))
    return final_doc


def verify_all(
    root: Path,
    pin_path: Path | None,
    allow_unsigned: bool = False,
    prior_head: str | None = None,
    prior_chain_path: Path | None = None,
) -> dict[str, Any]:
    try:
        if pin_path is None:
            pub_hex, fpr_hex = EMBEDDED_PUBLISHER_PUBKEY_HEX, EMBEDDED_PUBLISHER_FPR_HEX
        else:
            pr, pe = _safe_read_file(pin_path, "publisher-pin", reject_symlink=True)
            if pe or pr is None:
                return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([f"pin load failed: {pe}"])}
            pdoc = load_json_strict_bytes(pr)
            if not isinstance(pdoc, dict):
                return {"verify": "FAIL", "executions_started": 0, "errors": ["publisher pin must be JSON object"]}
            pub_hex = str(pdoc.get("ed25519_public_key_hex", "")).strip().lower()
            fpr_hex = str(pdoc.get("ed25519_public_key_fingerprint_sha256", "")).strip().lower()
        if not is_hex64(pub_hex) or not is_hex64(fpr_hex) or sha256_bytes(bytes.fromhex(pub_hex)) != fpr_hex:
            return {"verify": "FAIL", "executions_started": 0, "errors": ["invalid publisher pin"]}
    except Exception as exc:
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([f"pin error: {exc}"])}

    in_mem: dict[str, bytes] = {}
    raw, err = _read_once(root, CHAIN_REL, in_mem)
    if err or raw is None:
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([err or f"missing {CHAIN_REL}"])}

    errs: list[str] = []
    if not allow_unsigned:
        m_errs, _ = verify_signed_manifest_external(
            root, pub_hex, fpr_hex, in_mem, tuple(sorted(EXPECTED_MANIFEST_BOUND_ARTIFACTS)),
        )
        errs.extend(m_errs)
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}
        for rel in sorted(EXPECTED_MANIFEST_BOUND_ARTIFACTS):
            if rel.endswith(".json"):
                try:
                    load_json_strict_bytes(in_mem[rel])
                except Exception as exc:
                    errs.append(f"invalid strict JSON in bound artifact {rel}: {exc}")
        if errs:
            return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}

    try:
        doc = load_json_strict_bytes(raw)
    except Exception as exc:
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors([f"invalid JSON: {exc}"])}

    errs.extend(verify_chain_doc(doc, root, pub_hex, fpr_hex, check_disk=True, in_mem=in_mem))
    if not errs and isinstance(doc, dict) and isinstance(doc.get("entries"), list):
        errs.extend(verify_prior_continuity(doc["entries"], prior_head=prior_head, prior_chain_path=prior_chain_path, pub_hex=pub_hex, fpr_hex=fpr_hex))

    kit_raw, kit_err = _read_once(root, WITNESS_KIT_REL, in_mem)
    sdk_raw, sdk_err = _read_once(root, SDK_REL, in_mem)
    cloud_raw, cloud_err = _read_once(root, CLOUD_RUNS_REL, in_mem)
    for ce in (kit_err, sdk_err, cloud_err):
        if ce:
            errs.append(ce)
    provs: list[str] = []
    arches: list[str] = []
    if not errs and kit_raw is not None and sdk_raw is not None and cloud_raw is not None:
        try:
            cloud_doc = load_json_strict_bytes(cloud_raw)
            c_errs, provs, arches = validate_dual_isa_cloud_witness(cloud_doc, sha256_bytes(kit_raw), sha256_bytes(sdk_raw))
            errs.extend(c_errs)
        except Exception as exc:
            errs.append(f"cloud-runs.json error: {exc}")

    if errs:
        return {"verify": "FAIL", "executions_started": 0, "errors": sanitize_errors(errs)}

    live_ncs = run_negative_controls(doc, pub_hex, fpr_hex)
    if not all(is_exact_bool(nc.get("caught")) and nc["caught"] is True for nc in live_ncs):
        return {"verify": "FAIL", "executions_started": 1, "errors": sanitize_errors([f"live negative control failed: {live_ncs}"])}

    return {
        "verify": "ok",
        "executions_started": 1,
        "manifest_authenticated": (not allow_unsigned),
        "prior_continuity_checked": (prior_head is not None or prior_chain_path is not None),
        "entry_count": doc["entry_count"],
        "chain_head_sha256": doc["chain_head_sha256"],
        "dual_isa_providers": provs,
        "dual_isa_arches": arches,
        "is_human_approval": doc["is_human_approval"],
        "human_auditor_decision": doc["human_auditor_decision"],
        "negative_controls_caught": sum(1 for nc in live_ncs if nc.get("caught") is True),
        "chain_sha256": sha256_bytes(raw),
    }


class _SanitizedArgumentParser(argparse.ArgumentParser):
    def error(self, _message: str) -> None:
        raise ValueError("invalid_cli_arguments")


def write_chain_atomic(
    root: Path,
    chain_path: Path,
    data: bytes,
    expected_pub: str = EMBEDDED_PUBLISHER_PUBKEY_HEX,
    expected_fpr: str = EMBEDDED_PUBLISHER_FPR_HEX,
    *,
    _replace_fn: Any = os.replace,
) -> None:
    """Write a newly signed attestation chain to a sibling temp file, verify the temp bytes
    before replacement, and atomically swap into place only on success (preserving any prior
    chain on failure)."""
    chain_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".attestation-chain-", suffix=".tmp", dir=str(chain_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        tmp_doc = load_json_strict_bytes(tmp_path.read_bytes())
        v_errs = verify_chain_doc(tmp_doc, root, expected_pub, expected_fpr, check_disk=True)
        if v_errs:
            raise RuntimeError("post-write chain verification failed: " + "; ".join(v_errs))
        _replace_fn(tmp_path, chain_path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def main(argv: list[str]) -> int:
    ap = _SanitizedArgumentParser(prog="run_phase15_attestation_chain.py")
    ap.add_argument("--repo-root", default=str(DEFAULT_ROOT))
    mode_grp = ap.add_mutually_exclusive_group()
    mode_grp.add_argument("--sign", action="store_true")
    mode_grp.add_argument("--verify", action="store_true")
    ap.add_argument("--key-file", default=None, help="Explicit path to Ed25519 publisher signing key JSON (required with --sign)")
    ap.add_argument("--pin", default=None)
    ap.add_argument("--prior-head", default=None, help="Optional <ledger_seq>:<64-hex> prior checkpoint to enforce append-only prefix continuity")
    ap.add_argument("--prior-chain", default=None, help="Optional path to a prior signed attestation-chain.json to enforce append-only prefix continuity")
    ap.add_argument("--allow-unsigned-worktree", action="store_true")
    try:
        args = ap.parse_args(argv)
    except ValueError as exc:
        err_msg = sanitize_error_text(str(exc))
        if "--verify" in argv:
            print(json.dumps({"verify": "FAIL", "executions_started": 0, "errors": [f"argument error: {err_msg}"]}, sort_keys=True))
            return 1
        print(json.dumps({"error": f"argument error: {err_msg}", "executions_started": 0}, sort_keys=True))
        return 2
    for flag_name, flag_val in (
        ("--repo-root", args.repo_root),
        ("--key-file", args.key_file),
        ("--pin", args.pin),
        ("--prior-head", args.prior_head),
        ("--prior-chain", args.prior_chain),
    ):
        if flag_val is not None and not flag_val.strip():
            err_msg = f"empty {flag_name} value"
            if args.verify:
                print(json.dumps({"verify": "FAIL", "executions_started": 0, "errors": [f"argument error: {err_msg}"]}, sort_keys=True))
                return 1
            print(json.dumps({"error": f"argument error: {err_msg}", "executions_started": 0}, sort_keys=True))
            return 2
    if args.verify:
        try:
            root = Path(args.repo_root).resolve()
            pin = Path(args.pin) if args.pin is not None else None
            prior_chain_path = Path(args.prior_chain) if args.prior_chain is not None else None
            out = verify_all(root, pin, args.allow_unsigned_worktree, prior_head=args.prior_head, prior_chain_path=prior_chain_path)
        except Exception as exc:
            out = {
                "verify": "FAIL",
                "executions_started": 0,
                "errors": sanitize_errors([f"unhandled verifier error: {exc.__class__.__name__}: {exc}"]),
            }
        print(json.dumps(out, sort_keys=True))
        return 0 if out.get("verify") == "ok" else 1
    if args.sign:
        if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
            print(
                json.dumps(
                    {
                        "error": "FAIL-CLOSED: --sign mutates public/audit/attestation-chain.json; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release",
                        "executions_started": 0,
                    },
                    sort_keys=True,
                )
            )
            return 2
        if not args.key_file:
            print(
                json.dumps(
                    {
                        "error": "FAIL-CLOSED: --sign requires an explicit --key-file PATH (no default signing-key location)",
                        "executions_started": 0,
                    },
                    sort_keys=True,
                )
            )
            return 2
        exec_state = {"executions_started": 0}
        try:
            root = Path(args.repo_root).resolve()
            prior_chain_path = Path(args.prior_chain) if args.prior_chain is not None else None
            key_path = Path(args.key_file).expanduser()
            doc = build_and_sign(
                root,
                key_path,
                prior_head=args.prior_head,
                prior_chain_path=prior_chain_path,
                exec_state=exec_state,
            )
            p = root / CHAIN_REL
            write_chain_atomic(root, p, render_json(doc))
            print(json.dumps({"signed": CHAIN_REL, "entry_count": doc["entry_count"], "chain_head_sha256": doc["chain_head_sha256"], "executions_started": exec_state["executions_started"]}, sort_keys=True))
            return 0
        except Exception as exc:
            print(json.dumps({"error": sanitize_error_text(f"{exc.__class__.__name__}: {exc}"), "executions_started": exec_state["executions_started"]}, sort_keys=True))
            return 1
    print(json.dumps({"error": "specify --sign or --verify", "executions_started": 0}, sort_keys=True))
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
