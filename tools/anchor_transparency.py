#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
anchor_transparency.py — Triple Public Transparency Anchor Issuer (Phase 19 · LIM-03 / LIM-06).

Anchors a strictly digest-only canonical JSON attestation root (ZERO secrets, ZERO PII) to:
  1. Sigstore Rekor public transparency log (`dsse` v0.0.1 signed with Vericull publisher Ed25519 key)
  2. Dual RFC 3161 Time-Stamping Authorities (FreeTSA + DigiCert)
  3. RISCON 실록 public chain reference (seq + line_sha256 [+ chain_url], bound to the exact payload SHA-256).
     Sealed v5.0.0 bundles keep their legacy receipt_id reference; new bundles never write receipt_id.

Immediately runs `verify_transparency_anchors.py` offline + tamper negative controls before exiting 0.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify_transparency_anchors as VTA  # noqa: E402

REKOR_URL = "https://rekor.sigstore.dev/api/v1/log/entries"
FREETSA_URL = "https://freetsa.org/tsr"
DIGICERT_URL = "http://timestamp.digicert.com"
DSSE_PAYLOAD_TYPE = "application/vnd.vericull.anchor-root.v1+json"
ANCHOR_PAYLOAD_SCHEMA = "vericull.phase19-anchor-root.v1"
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")

_HEX64_FIELDS: frozenset[str] = frozenset({
    "baseline_42_merkle_root_sha256",
    "kit_sha256",
    "local_darwin_dylib_sha256",
    "slsa_manifest_sha256",
    "tee_binding_digest_sha256",
    "tee_bundle_sha256",
    "two_builder_linux_so_sha256",
    "worker_bundle_manifest_sha256",
})
_EXPECTED_PAYLOAD_KEYS: frozenset[str] = _HEX64_FIELDS | frozenset({
    "schema",
    "phase",
    "abi_version",
    "source_date_epoch",
    "human_auditor_decision",
    "is_human_approval",
})


class AnchorSchemaError(ValueError):
    """Fail-closed rejection of non-digest-only or extra-field transparency anchor payloads."""


def validate_digest_only_payload(obj: object) -> dict[str, object]:
    """Enforce exact digest-only allowlist schema BEFORE reading any signing key or making ANY network call."""
    if not isinstance(obj, dict):
        raise AnchorSchemaError("anchor payload must be a JSON object")
    keys = set(obj.keys())
    extra = sorted(keys - _EXPECTED_PAYLOAD_KEYS)
    missing = sorted(_EXPECTED_PAYLOAD_KEYS - keys)
    if extra:
        raise AnchorSchemaError(f"forbidden unexpected fields in digest-only anchor payload: {extra!r}")
    if missing:
        raise AnchorSchemaError(f"missing required fields in digest-only anchor payload: {missing!r}")
    if obj["schema"] != ANCHOR_PAYLOAD_SCHEMA:
        raise AnchorSchemaError(f"unexpected anchor payload schema {obj['schema']!r}")
    if type(obj["phase"]) is not int or obj["phase"] != 19:
        raise AnchorSchemaError(f"unexpected anchor payload phase {obj['phase']!r}")
    if type(obj["abi_version"]) is not int or obj["abi_version"] != 500:
        raise AnchorSchemaError(f"unexpected anchor payload abi_version {obj['abi_version']!r}")
    if type(obj["source_date_epoch"]) is not int or obj["source_date_epoch"] <= 0:
        raise AnchorSchemaError(f"invalid source_date_epoch {obj['source_date_epoch']!r}")
    if obj["human_auditor_decision"] is not None:
        raise AnchorSchemaError("human_auditor_decision must be null")
    if obj["is_human_approval"] is not False:
        raise AnchorSchemaError("is_human_approval must be false")
    for k in sorted(_HEX64_FIELDS):
        v = obj[k]
        if not isinstance(v, str) or not VTA._HEX64.fullmatch(v):
            raise AnchorSchemaError(f"digest field {k!r} must be 64 lowercase hex chars, got {v!r}")
    return obj


def validate_silrok_args(seq_raw: object, line_sha256: object, chain_url: object) -> tuple[int, str, str]:
    """Validate the public 실록 reference BEFORE reading any payload, signing key or making ANY network call."""
    if not isinstance(seq_raw, str) or not re.fullmatch(r"[1-9][0-9]*", seq_raw):
        raise AnchorSchemaError(f"--silrok-seq must be a positive integer, got {seq_raw!r}")
    seq = int(seq_raw)
    if not isinstance(line_sha256, str) or not VTA._HEX64.fullmatch(line_sha256):
        raise AnchorSchemaError(f"--silrok-line-sha256 must be 64 lowercase hex chars, got {line_sha256!r}")
    url_problem = VTA.silrok_chain_url_problem(chain_url)
    if url_problem is not None:
        raise AnchorSchemaError(f"--silrok-chain-url {url_problem}, got {chain_url!r}")
    return seq, line_sha256, chain_url


def _load_signing_key(key_path: Path) -> tuple[bytes, bytes, str]:
    """Load Vericull publisher Ed25519 PKCS#8 PEM + SPKI PEM and verify against release-publisher-pin.json."""
    doc = json.loads(key_path.read_text(encoding="utf-8"))
    pkcs8_der = base64.b64decode(doc["pkcs8_b64"], validate=True)
    pub_raw = bytes.fromhex(doc["pub_hex"])
    if len(pub_raw) != 32:
        raise RuntimeError("Ed25519 pub_hex must be 32 bytes")
    fpr = hashlib.sha256(pub_raw).hexdigest()
    exp_fpr = VTA._load_publisher_fpr()
    if fpr != exp_fpr:
        raise RuntimeError(f"signing key fingerprint {fpr} != pinned {exp_fpr}")
    dash = "-" * 5
    pkcs8_pem = (
        f"{dash}BEGIN PRIVATE KEY{dash}\n"
        + base64.encodebytes(pkcs8_der).decode("ascii")
        + f"{dash}END PRIVATE KEY{dash}\n"
    ).encode("ascii")
    spki_der = _ED25519_SPKI_PREFIX + pub_raw
    spki_pem = (
        "-----BEGIN PUBLIC KEY-----\n"
        + base64.encodebytes(spki_der).decode("ascii")
        + "-----END PUBLIC KEY-----\n"
    ).encode("ascii")
    return pkcs8_pem, spki_pem, fpr


def _sign_ed25519(pkcs8_pem: bytes, message: bytes) -> bytes:
    with tempfile.TemporaryDirectory(prefix="vc_ed_sign_") as td:
        tdir = Path(td)
        key_p = tdir / "k.pem"
        msg_p = tdir / "m.bin"
        sig_p = tdir / "s.bin"
        os.chmod(td, 0o700)
        key_p.write_bytes(pkcs8_pem)
        os.chmod(key_p, 0o600)
        msg_p.write_bytes(message)
        p = subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(key_p), "-rawin", "-in", str(msg_p), "-out", str(sig_p)],
            capture_output=True, text=True, timeout=15,
        )
        if p.returncode != 0:
            raise RuntimeError(f"Ed25519 sign failed: {p.stderr.strip()}")
        sig = sig_p.read_bytes()
        if len(sig) != 64:
            raise RuntimeError(f"unexpected Ed25519 signature length {len(sig)}")
        return sig


def submit_rekor_dsse(payload_bytes: bytes, pkcs8_pem: bytes, spki_pem: bytes) -> dict[str, object]:
    pae = VTA._dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
    sig_raw = _sign_ed25519(pkcs8_pem, pae)
    dsse_env = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "signatures": [
            {"sig": base64.b64encode(sig_raw).decode("ascii")}
        ],
    }
    req_body = {
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "proposedContent": {
                "envelope": json.dumps(dsse_env, separators=(",", ":")),
                "verifiers": [base64.b64encode(spki_pem).decode("ascii")],
            }
        },
    }
    data = json.dumps(req_body, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        REKOR_URL,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            resp_obj = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        if exc.code == 409 and exc.headers.get("Location"):
            loc = exc.headers["Location"]
            get_url = loc if loc.startswith("http") else f"https://rekor.sigstore.dev{loc}"
            with urllib.request.urlopen(get_url, timeout=30) as r2:
                resp_obj = json.loads(r2.read().decode("utf-8"))
        else:
            raise RuntimeError(f"Rekor POST failed ({exc.code}): {err_body[:500]}") from exc
    if not isinstance(resp_obj, dict) or len(resp_obj) != 1:
        raise RuntimeError(f"unexpected Rekor response shape: {list(resp_obj) if isinstance(resp_obj, dict) else type(resp_obj)}")
    uuid, entry = next(iter(resp_obj.items()))
    entry = dict(entry)
    entry["uuid"] = uuid
    entry["dsse_payload_type"] = DSSE_PAYLOAD_TYPE
    return entry


def fetch_rfc3161_tsr(digest_hex: str, url: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix="vc_tsq_") as td:
        tsq_p = Path(td) / "req.tsq"
        p = subprocess.run(
            ["openssl", "ts", "-query", "-sha256", "-cert", "-digest", digest_hex, "-out", str(tsq_p)],
            capture_output=True, text=True, timeout=15,
        )
        if p.returncode != 0:
            raise RuntimeError(f"openssl ts -query failed: {p.stderr.strip()}")
        tsq = tsq_p.read_bytes()
    req = urllib.request.Request(
        url,
        data=tsq,
        headers={"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        tsr = resp.read()
    if len(tsr) < 128:
        raise RuntimeError(f"TSA {url} returned truncated TSR ({len(tsr)} bytes)")
    return tsr


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Anchor canonical digest-only payload to Rekor + FreeTSA + DigiCert + RISCON 실록.")
    ap.add_argument("--payload-json", required=True, help="Path to digest-only canonical JSON payload file")
    ap.add_argument("--out", required=True, help="Output path for transparency-anchors.json")
    ap.add_argument("--signing-key", default=os.path.expanduser("~/.riscon/vericull/signing_key.json"))
    ap.add_argument("--silrok-seq", required=True, help="RISCON 실록 public chain sequence number (positive integer) anchoring payload_sha256")
    ap.add_argument("--silrok-line-sha256", required=True, help="SHA-256 (64 lowercase hex) of that 실록 chain line")
    ap.add_argument("--silrok-chain-url", default=VTA.SILROK_DEFAULT_CHAIN_URL, help="Public 실록 chain URL (https://)")
    args = ap.parse_args(argv)

    try:
        silrok_seq, silrok_line_sha, silrok_chain_url = validate_silrok_args(args.silrok_seq, args.silrok_line_sha256, args.silrok_chain_url)
    except AnchorSchemaError as exc:
        sys.stderr.write(f"FAIL-CLOSED: ANCHOR_E_SILROK: {exc}\n")
        return 2

    payload_obj = validate_digest_only_payload(VTA._strict_json_loads(Path(args.payload_json).read_bytes()))
    payload_canon = json.dumps(payload_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    payload_bytes = payload_canon.encode("utf-8")
    payload_sha = hashlib.sha256(payload_bytes).hexdigest()

    pkcs8_pem, spki_pem, pub_fpr = _load_signing_key(Path(args.signing_key))
    rekor_entry = submit_rekor_dsse(payload_bytes, pkcs8_pem, spki_pem)
    freetsa_tsr = fetch_rfc3161_tsr(payload_sha, FREETSA_URL)
    digicert_tsr = fetch_rfc3161_tsr(payload_sha, DIGICERT_URL)

    bundle: dict[str, object] = {
        "schema": VTA.ANCHOR_SCHEMA,
        "payload_sha256": payload_sha,
        "payload_canonical_json": payload_canon,
        "publisher_fingerprint_sha256": pub_fpr,
        "rekor": rekor_entry,
        "rfc3161_tsa": {
            "freetsa": {
                "url": FREETSA_URL,
                "tsr_b64": base64.b64encode(freetsa_tsr).decode("ascii"),
            },
            "digicert": {
                "url": DIGICERT_URL,
                "tsr_b64": base64.b64encode(digicert_tsr).decode("ascii"),
            },
        },
        "riscon_silrok": {
            "seq": silrok_seq,
            "line_sha256": silrok_line_sha,
            "chain_url": silrok_chain_url,
            "anchored_payload_sha256": payload_sha,
        },
    }

    # Immediately verify offline + tamper negative controls BEFORE writing final output!
    v_res = VTA.verify_anchor_bundle(bundle)
    nc_res = VTA.run_negative_controls(bundle)

    out_p = Path(args.out).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "out": str(out_p), "verification": v_res, "negative_controls": nc_res}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
