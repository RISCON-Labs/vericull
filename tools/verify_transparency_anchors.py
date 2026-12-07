#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
verify_transparency_anchors.py — Offline Fail-Closed Verifier for Triple Transparency Anchors
(Sigstore Rekor Public Log + Dual RFC 3161 TSA [FreeTSA & DigiCert] + RISCON 실록)
(Phase 19 · LIM-03 / LIM-06).

Zero network calls, pure Python stdlib (`python3 -I`) + system `openssl`.
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.parse

HERE = Path(__file__).resolve().parent
TRUST_DIR = HERE / "trust"
PUBLISHER_PIN_PATH = HERE / "release-publisher-pin.json"
ANCHOR_SCHEMA = "vericull.transparency-anchors.v1"

# Pinned SHA-256 digests of every trust anchor certificate/key in tools/trust/
PINNED_TRUST_FILES: dict[str, str] = {
    "rekor_pub.pem": "dce5ef715502ec9f3cdfd11f8cc384b31a6141023d3e7595e9908a81cb6241bd",
    "fulcio_root.pem": "dcf166eebe7cbd9760947a88213d94e656349c647d439569dc76a275f05b7159",
    "fulcio_intermediate.pem": "ac5a60ca80f473f8b7742111f9eb49bf7dbd8f03f41a5b39d58b62b6f0de4d0f",
    "freetsa_cacert.pem": "2151b61137ffa86bf664691ba67e7da0b19f98c758e3d228d5d8ebf27e044438",
    "freetsa_tsa.crt": "8bfb0305bb64e2571ca507552ef3245cb1c2fee8728e0ff8689225081ea13467",
    "digicert_trusted_root_g4.pem": "ce7d6b44f5d510391be98c8d76b18709400a30cd87659bfebe1c6f97ff5181ee",
}
EXPECTED_DSSE_PAYLOAD_TYPE = "application/vnd.vericull.anchor-root.v1+json"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class AnchorVerifyError(RuntimeError):
    """Fail-closed transparency anchor verification failure."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _strict_json_loads(raw: bytes) -> object:
    if b"\x00" in raw:
        raise AnchorVerifyError("ANCHOR_E_JSON", "forbidden NUL byte in JSON")

    def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        o: dict[str, object] = {}
        for k, v in pairs:
            if k in o:
                raise ValueError(f"duplicate key {k!r}")
            o[k] = v
        return o

    def _no_nan(tok: str) -> None:
        raise ValueError(f"non-finite JSON constant {tok!r}")

    def _fin(tok: str) -> float:
        v = float(tok)
        if not math.isfinite(v):
            raise ValueError(f"non-finite float {tok!r}")
        return v

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_no_nan, parse_float=_fin)
    except Exception as exc:
        raise AnchorVerifyError("ANCHOR_E_JSON", f"strict JSON parse failed: {exc}") from exc


def _b64d(s: object, label: str) -> bytes:
    if not isinstance(s, str) or not s.strip():
        raise AnchorVerifyError("ANCHOR_E_B64", f"missing base64 field {label!r}")
    try:
        return base64.b64decode(s.encode("ascii"), validate=True)
    except Exception as exc:
        raise AnchorVerifyError("ANCHOR_E_B64", f"invalid base64 in {label!r}: {exc}") from exc


def _verify_trust_pins(trust_dir: Path) -> dict[str, Path]:
    paths: dict[str, Path] = {}
    for fname, exp_sha in PINNED_TRUST_FILES.items():
        p = trust_dir / fname
        if not p.is_file() or p.is_symlink():
            raise AnchorVerifyError("ANCHOR_E_TRUST_PIN", f"missing pinned trust file: {p}")
        got = hashlib.sha256(p.read_bytes()).hexdigest()
        if got != exp_sha:
            raise AnchorVerifyError("ANCHOR_E_TRUST_PIN", f"trust pin mismatch for {fname}: got {got}, expected {exp_sha}")
        paths[fname] = p
    return paths


def _load_publisher_fpr(pin_path: Path = PUBLISHER_PIN_PATH) -> str:
    if not pin_path.is_file() or pin_path.is_symlink():
        raise AnchorVerifyError("ANCHOR_E_PUBLISHER_PIN", f"missing publisher pin file: {pin_path}")
    doc = _strict_json_loads(pin_path.read_bytes())
    if not isinstance(doc, dict):
        raise AnchorVerifyError("ANCHOR_E_PUBLISHER_PIN", "publisher pin is not a JSON object")
    fpr = str(doc.get("ed25519_public_key_fingerprint_sha256") or "").strip().lower()
    if not _HEX64.fullmatch(fpr):
        raise AnchorVerifyError("ANCHOR_E_PUBLISHER_PIN", "invalid publisher fingerprint in release-publisher-pin.json")
    return fpr


def _spki_der_from_pem(pem_bytes: bytes) -> bytes:
    try:
        text = pem_bytes.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise AnchorVerifyError("ANCHOR_E_PEM", "non-ASCII SPKI PEM") from exc
    blocks = re.findall(r"-----BEGIN PUBLIC KEY-----(.*?)-----END PUBLIC KEY-----", text, re.S)
    if len(blocks) != 1 or not text.startswith("-----BEGIN PUBLIC KEY-----") or not text.endswith("-----END PUBLIC KEY-----"):
        raise AnchorVerifyError("ANCHOR_E_PEM", "SPKI PEM must contain exactly one PUBLIC KEY block")
    b64 = "".join(ln.strip() for ln in blocks[0].splitlines() if ln.strip())
    return base64.b64decode(b64, validate=True)


def _dsse_pae(payload_type: str, payload: bytes) -> bytes:
    pt_b = payload_type.encode("utf-8")
    return f"DSSEv1 {len(pt_b)} ".encode("ascii") + pt_b + f" {len(payload)} ".encode("ascii") + payload


def _verify_rfc6962_inclusion(leaf_bytes: bytes, log_index: int, tree_size: int, hashes_hex: list[str], root_hex: str) -> None:
    """Verify RFC 6962 Section 2.1.3 Merkle Audit Path inclusion proof."""
    if type(log_index) is not int or type(tree_size) is not int or log_index < 0 or tree_size <= log_index:
        raise AnchorVerifyError("ANCHOR_E_REKOR_INCLUSION", f"invalid logIndex={log_index} / treeSize={tree_size}")
    if not isinstance(hashes_hex, list) or not _HEX64.fullmatch(root_hex):
        raise AnchorVerifyError("ANCHOR_E_REKOR_INCLUSION", "malformed inclusionProof hashes or rootHash")
    cur = hashlib.sha256(b"\x00" + leaf_bytes).digest()
    fn = log_index
    sn = tree_size - 1
    for h_hex in hashes_hex:
        if not isinstance(h_hex, str) or not _HEX64.fullmatch(h_hex):
            raise AnchorVerifyError("ANCHOR_E_REKOR_INCLUSION", f"malformed audit hash {h_hex!r}")
        sib = bytes.fromhex(h_hex)
        if sn == 0:
            raise AnchorVerifyError("ANCHOR_E_REKOR_INCLUSION", "excess audit path hashes")
        if (fn & 1) == 1 or fn == sn:
            cur = hashlib.sha256(b"\x01" + sib + cur).digest()
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            cur = hashlib.sha256(b"\x01" + cur + sib).digest()
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise AnchorVerifyError("ANCHOR_E_REKOR_INCLUSION", f"incomplete audit path (remaining sn={sn})")
    if cur.hex() != root_hex:
        raise AnchorVerifyError("ANCHOR_E_REKOR_INCLUSION", f"computed Merkle root {cur.hex()} != expected {root_hex}")


def _verify_signed_note_checkpoint(checkpoint: str, rekor_pub_path: Path, expected_tree_size: int, expected_root_hex: str, expected_log_id_hex: str) -> None:
    if not isinstance(checkpoint, str) or "\n\n" not in checkpoint:
        raise AnchorVerifyError("ANCHOR_E_REKOR_CHECKPOINT", "missing Signed Note separator in checkpoint")
    note_body_raw, sig_block = checkpoint.split("\n\n", 1)
    note_body = (note_body_raw + "\n").encode("utf-8")
    body_lines = note_body_raw.splitlines()
    if len(body_lines) < 3:
        raise AnchorVerifyError("ANCHOR_E_REKOR_CHECKPOINT", "checkpoint body has fewer than 3 lines")
    if not body_lines[0].startswith("rekor.sigstore.dev - "):
        raise AnchorVerifyError("ANCHOR_E_REKOR_CHECKPOINT", f"unexpected checkpoint origin {body_lines[0]!r}")
    try:
        cp_size = int(body_lines[1].strip())
    except ValueError as exc:
        raise AnchorVerifyError("ANCHOR_E_REKOR_CHECKPOINT", "invalid checkpoint treeSize") from exc
    if cp_size != expected_tree_size:
        raise AnchorVerifyError("ANCHOR_E_REKOR_CHECKPOINT", f"checkpoint treeSize {cp_size} != {expected_tree_size}")
    cp_root = _b64d(body_lines[2].strip(), "checkpoint.rootHash")
    if cp_root.hex() != expected_root_hex:
        raise AnchorVerifyError("ANCHOR_E_REKOR_CHECKPOINT", "checkpoint rootHash != inclusionProof.rootHash")

    expected_key_hint = bytes.fromhex(expected_log_id_hex)[:4]
    verified_any = False
    with tempfile.TemporaryDirectory(prefix="vc_rekor_cp_") as td:
        tdir = Path(td)
        body_p = tdir / "note.body"
        body_p.write_bytes(note_body)
        for line in sig_block.splitlines():
            if not line.startswith("\u2014 "):
                continue
            parts = line[2:].split(" ", 1)
            if len(parts) != 2:
                continue
            sig_blob = _b64d(parts[1].strip(), "checkpoint.sig")
            if len(sig_blob) <= 4 or sig_blob[:4] != expected_key_hint:
                continue
            der_sig = sig_blob[4:]
            sig_p = tdir / "cp.sig"
            sig_p.write_bytes(der_sig)
            vp = subprocess.run(
                ["openssl", "dgst", "-sha256", "-verify", str(rekor_pub_path), "-signature", str(sig_p), str(body_p)],
                capture_output=True, text=True, timeout=15,
            )
            if vp.returncode == 0 and "Verified OK" in vp.stdout:
                verified_any = True
                break
    if not verified_any:
        raise AnchorVerifyError("ANCHOR_E_REKOR_CHECKPOINT", "no valid Rekor checkpoint signature matched pinned rekor_pub.pem")


def verify_rekor_anchor(
    rekor_doc: dict[str, object],
    payload_bytes: bytes,
    rekor_pub_path: Path,
    expected_publisher_fpr: str,
) -> dict[str, object]:
    if not isinstance(rekor_doc, dict):
        raise AnchorVerifyError("ANCHOR_E_REKOR", "rekor anchor must be an object")
    body_b64 = rekor_doc.get("body")
    body_bytes = _b64d(body_b64, "rekor.body")
    if body_b64 != base64.b64encode(body_bytes).decode("ascii"):
        raise AnchorVerifyError("ANCHOR_E_REKOR_BODY", "non-canonical base64 in rekor.body")
    body_obj = _strict_json_loads(body_bytes)
    if not isinstance(body_obj, dict) or body_obj.get("kind") != "dsse" or body_obj.get("apiVersion") != "0.0.1":
        raise AnchorVerifyError("ANCHOR_E_REKOR_KIND", f"unexpected Rekor entry kind/version: {body_obj.get('kind')!r}/{body_obj.get('apiVersion')!r}")

    # 1. Verify logID == SHA-256(DER SPKI of pinned rekor_pub.pem)
    rekor_spki_der = _spki_der_from_pem(rekor_pub_path.read_bytes())
    expected_log_id = hashlib.sha256(rekor_spki_der).hexdigest()
    log_id = str(rekor_doc.get("logID") or "")
    if log_id != expected_log_id:
        raise AnchorVerifyError("ANCHOR_E_REKOR_LOGID", f"rekor logID {log_id} != pinned {expected_log_id}")

    # 2. Verify DSSE payload hash & Ed25519 publisher signature inside Rekor entry
    spec = body_obj.get("spec") if isinstance(body_obj.get("spec"), dict) else {}
    ph = spec.get("payloadHash") if isinstance(spec.get("payloadHash"), dict) else {}
    expected_payload_sha = hashlib.sha256(payload_bytes).hexdigest()
    if ph.get("algorithm") != "sha256" or ph.get("value") != expected_payload_sha:
        raise AnchorVerifyError("ANCHOR_E_REKOR_PAYLOAD", "Rekor DSSE payloadHash does not match anchored payload SHA-256")
    sigs = spec.get("signatures")
    if not isinstance(sigs, list) or len(sigs) != 1 or not isinstance(sigs[0], dict):
        raise AnchorVerifyError("ANCHOR_E_REKOR_SIGS", "Rekor DSSE entry must carry exactly 1 publisher signature")
    sig0 = sigs[0]
    verifier_pem = _b64d(sig0.get("verifier"), "rekor.spec.signatures[0].verifier")
    pub_spki = _spki_der_from_pem(verifier_pem)
    if len(pub_spki) != len(_ED25519_SPKI_PREFIX) + 32 or not pub_spki.startswith(_ED25519_SPKI_PREFIX):
        raise AnchorVerifyError("ANCHOR_E_PUBLISHER_PIN", "Rekor DSSE verifier is not an Ed25519 SPKI public key")
    pub_raw = pub_spki[len(_ED25519_SPKI_PREFIX):]
    pub_fpr = hashlib.sha256(pub_raw).hexdigest()
    if pub_fpr != expected_publisher_fpr:
        raise AnchorVerifyError("ANCHOR_E_PUBLISHER_PIN", f"Rekor DSSE signer fingerprint {pub_fpr} != pinned {expected_publisher_fpr}")
    sig_raw = _b64d(sig0.get("signature"), "rekor.spec.signatures[0].signature")
    if len(sig_raw) != 64:
        raise AnchorVerifyError("ANCHOR_E_DSSE_SIG", f"Ed25519 signature must be 64 bytes, got {len(sig_raw)}")

    payload_type = rekor_doc.get("dsse_payload_type")
    if payload_type != EXPECTED_DSSE_PAYLOAD_TYPE:
        raise AnchorVerifyError("ANCHOR_E_DSSE_TYPE", f"unexpected dsse_payload_type {payload_type!r}")
    pae_bytes = _dsse_pae(payload_type, payload_bytes)
    with tempfile.TemporaryDirectory(prefix="vc_rekor_ed_") as td:
        tdir = Path(td)
        pub_p = tdir / "pub.pem"
        pae_p = tdir / "pae.bin"
        sig_p = tdir / "ed.sig"
        pub_p.write_bytes(verifier_pem)
        pae_p.write_bytes(pae_bytes)
        sig_p.write_bytes(sig_raw)
        ep = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub_p), "-rawin", "-in", str(pae_p), "-sigfile", str(sig_p)],
            capture_output=True, text=True, timeout=15,
        )
        if ep.returncode != 0 or "Signature Verified Successfully" not in (ep.stdout + ep.stderr):
            raise AnchorVerifyError("ANCHOR_E_DSSE_SIG", f"Ed25519 DSSE signature verification failed: {ep.stdout} {ep.stderr}")

    # 3. Verify Rekor Signed Entry Timestamp (SET) against pinned rekor_pub.pem
    ver = rekor_doc.get("verification") if isinstance(rekor_doc.get("verification"), dict) else {}
    set_sig = _b64d(ver.get("signedEntryTimestamp"), "rekor.verification.signedEntryTimestamp")
    log_index = rekor_doc.get("logIndex")
    integrated_time = rekor_doc.get("integratedTime")
    if type(log_index) is not int or type(integrated_time) is not int or log_index < 0 or integrated_time <= 0:
        raise AnchorVerifyError("ANCHOR_E_REKOR_SET", "missing non-negative integer logIndex or positive integratedTime")
    set_payload = json.dumps(
        {"body": body_b64, "integratedTime": integrated_time, "logID": log_id, "logIndex": log_index},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="vc_rekor_set_") as td:
        tdir = Path(td)
        sp_p = tdir / "set.json"
        ss_p = tdir / "set.sig"
        sp_p.write_bytes(set_payload)
        ss_p.write_bytes(set_sig)
        vp = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(rekor_pub_path), "-signature", str(ss_p), str(sp_p)],
            capture_output=True, text=True, timeout=15,
        )
        if vp.returncode != 0 or "Verified OK" not in vp.stdout:
            raise AnchorVerifyError("ANCHOR_E_REKOR_SET", f"Rekor SET signature verification failed: {vp.stdout.strip()} {vp.stderr.strip()}")

    # 4. Verify RFC 6962 Inclusion Proof + Signed Note Checkpoint
    # Note: Rekor uses sharded Merkle trees, so top-level `logIndex` is the global virtual index
    # (signed by SET) while `inclusionProof.logIndex` is the shard-local index inside the active
    # shard of size `treeSize` (always 0 <= inc_log_index < tree_size and inc_log_index <= log_index).
    inc = ver.get("inclusionProof")
    if not isinstance(inc, dict):
        raise AnchorVerifyError("ANCHOR_E_REKOR_INCLUSION", "missing verification.inclusionProof")
    tree_size = inc.get("treeSize")
    root_hash = str(inc.get("rootHash") or "")
    hashes = inc.get("hashes")
    inc_log_index = inc.get("logIndex")
    if type(inc_log_index) is not int or type(tree_size) is not int or inc_log_index < 0 or inc_log_index >= tree_size or inc_log_index > log_index:
        raise AnchorVerifyError("ANCHOR_E_REKOR_INCLUSION", f"invalid sharded inclusionProof.logIndex={inc_log_index} / treeSize={tree_size} / global={log_index}")
    _verify_rfc6962_inclusion(body_bytes, inc_log_index, tree_size, hashes, root_hash)
    _verify_signed_note_checkpoint(str(inc.get("checkpoint") or ""), rekor_pub_path, tree_size, root_hash, log_id)

    return {
        "verified": True,
        "uuid": str(rekor_doc.get("uuid") or ""),
        "log_index": log_index,
        "integrated_time": integrated_time,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "publisher_fingerprint_sha256": pub_fpr,
    }


def _cert_subject(cert_pem: str) -> str:
    p = subprocess.run(["openssl", "x509", "-noout", "-subject"], input=cert_pem.encode("ascii"), capture_output=True, timeout=15)
    if p.returncode != 0:
        raise AnchorVerifyError("ANCHOR_E_TSA_CERT", "failed to inspect TSA certificate")
    return p.stdout.decode("utf-8", errors="replace").strip()


def verify_tsa_anchor(
    tsa_name: str,
    tsr_b64: object,
    expected_digest_hex: str,
    ca_path: Path,
    extra_untrusted_path: Path | None = None,
) -> dict[str, object]:
    """Verify RFC 3161 `.tsr` offline, stripping any embedded root certificates whose subject matches
    the pinned CA root (defense against untrusted embedded roots in TSA tokens)."""
    tsr_bytes = _b64d(tsr_b64, f"tsa.{tsa_name}.tsr_b64")
    with tempfile.TemporaryDirectory(prefix=f"vc_tsa_{tsa_name}_") as td:
        tdir = Path(td)
        tsr_p = tdir / "reply.tsr"
        tok_p = tdir / "tok.p7"
        raw_certs_p = tdir / "raw.pem"
        certs_p = tdir / "certs.pem"
        tsr_p.write_bytes(tsr_bytes)

        insp = subprocess.run(["openssl", "ts", "-reply", "-in", str(tsr_p), "-text"], capture_output=True, text=True, timeout=15)
        insp_txt = insp.stdout + insp.stderr
        if insp.returncode != 0 or not re.search(r"Status:\s*Granted", insp_txt):
            raise AnchorVerifyError("ANCHOR_E_TSA_STATUS", f"{tsa_name} TSR status not Granted")
        if not re.search(r"Hash Algorithm:\s*sha256", insp_txt):
            raise AnchorVerifyError("ANCHOR_E_TSA_ALG", f"{tsa_name} TSR hash algorithm is not sha256")
        m_gt = re.search(r"Time stamp:\s*(\w{3})\s+(\d+)\s+(\d\d:\d\d:\d\d)(?:\.\d+)?\s+(\d{4})\s+GMT", insp_txt)
        if not m_gt:
            raise AnchorVerifyError("ANCHOR_E_TSA_TIME", f"{tsa_name} TSR missing parseable GMT Time stamp")
        dt = datetime.datetime.strptime("%s %s %s %s" % m_gt.groups(), "%b %d %H:%M:%S %Y")
        gen_time = dt.strftime("%Y-%m-%dT%H:%M:%SZ")

        p_tok = subprocess.run(["openssl", "ts", "-reply", "-in", str(tsr_p), "-token_out", "-out", str(tok_p)], capture_output=True, text=True, timeout=15)
        if p_tok.returncode != 0:
            raise AnchorVerifyError("ANCHOR_E_TSA_TOK", f"{tsa_name} failed to extract PKCS7 token")
        p_pc = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-in", str(tok_p), "-print_certs", "-out", str(raw_certs_p)], capture_output=True, text=True, timeout=15)
        if p_pc.returncode != 0:
            raise AnchorVerifyError("ANCHOR_E_TSA_CERTS", f"{tsa_name} failed to extract token certs")

        roots = _CERT_RE.findall(ca_path.read_text(encoding="ascii"))
        root_subjects = {_cert_subject(c) for c in roots}
        pool = _CERT_RE.findall(raw_certs_p.read_text(encoding="ascii", errors="replace"))
        if extra_untrusted_path is not None:
            pool += _CERT_RE.findall(extra_untrusted_path.read_text(encoding="ascii"))
        keep = [c for c in pool if _cert_subject(c) not in root_subjects]
        if not keep:
            raise AnchorVerifyError("ANCHOR_E_TSA_CERTS", f"{tsa_name} token contains no non-root signing certificates")
        certs_p.write_text("\n".join(keep) + "\n", encoding="ascii")

        vp = subprocess.run(
            ["openssl", "ts", "-verify", "-digest", expected_digest_hex, "-in", str(tsr_p), "-CAfile", str(ca_path), "-untrusted", str(certs_p)],
            capture_output=True, text=True, timeout=15,
        )
        if vp.returncode != 0 or "Verification: OK" not in (vp.stdout + vp.stderr):
            raise AnchorVerifyError("ANCHOR_E_TSA_VERIFY", f"{tsa_name} RFC 3161 verification failed: {(vp.stdout + vp.stderr).strip()[:200]}")

        return {
            "verified": True,
            "tsa": tsa_name,
            "gen_time_utc": gen_time,
            "tsr_sha256": hashlib.sha256(tsr_bytes).hexdigest(),
        }


SILROK_DEFAULT_CHAIN_URL = "https://sillok.risconlabs.com/api/chain"
_SILROK_LEGACY_RECEIPT = re.compile(r"^S-\d{8}-\d{4,}$")
_SILROK_PUBLIC_NOTE = (
    "Public Sillok chain reference (seq + line_sha256) only; no embedded cryptographic inclusion proof is present in the "
    "public bundle. Public offline cryptographic verification covers Rekor, FreeTSA, and DigiCert."
)
_SILROK_LEGACY_NOTE = (
    "Local operator seal log reference only; no embedded cryptographic inclusion proof is present in the public bundle. "
    "Public offline cryptographic verification covers Rekor, FreeTSA, and DigiCert."
)


_SILROK_PUBLIC_KEYS_REQUIRED = frozenset({"seq", "line_sha256", "anchored_payload_sha256"})
_SILROK_PUBLIC_KEYS_ALLOWED = _SILROK_PUBLIC_KEYS_REQUIRED | {"chain_url"}
_SILROK_LEGACY_KEYS = frozenset({"receipt_id", "anchored_payload_sha256"})


def silrok_chain_url_problem(chain_url: object) -> str | None:
    """Return why chain_url is not a strict https URL with a real host, or None if it is acceptable.

    Shared by verify_transparency_anchors.py and anchor_transparency.py so both refuse the same URLs
    (bare "https://", "https:///path", "http://...", whitespace / control characters, unparseable ports).
    """
    if not isinstance(chain_url, str) or not chain_url:
        return "must be a non-empty string"
    if any(c.isspace() or ord(c) < 0x20 or ord(c) == 0x7F for c in chain_url):
        return "must not contain whitespace or control characters"
    try:
        parts = urllib.parse.urlsplit(chain_url)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        return f"is not a parseable URL ({exc})"
    if parts.scheme != "https":
        return "scheme must be https"
    if not parts.netloc or not parts.hostname:
        return "must have a non-empty host"
    if parts.username is not None or parts.password is not None:
        return "must not carry userinfo"
    return None


def verify_silrok_reference(silrok: object, payload_sha: str) -> dict[str, object]:
    """Validate the RISCON 실록 reference in an anchor bundle.

    Two formats are accepted and they may not be mixed:
      * public (preferred for new bundles): exactly {seq, line_sha256, anchored_payload_sha256} plus optional chain_url;
      * legacy (grandfathered sealed v5.0.0 bundles): exactly {receipt_id, anchored_payload_sha256}.
    Any other key (including chain_url on the legacy format) is refused. Either way the reference stays an
    unverified external reference.
    """
    if not isinstance(silrok, dict):
        raise AnchorVerifyError("ANCHOR_E_SILROK", "missing RISCON 실록 reference object")
    has_public = "seq" in silrok or "line_sha256" in silrok
    has_legacy = "receipt_id" in silrok
    if has_public and has_legacy:
        raise AnchorVerifyError("ANCHOR_E_SILROK", "mixed RISCON 실록 formats: seq/line_sha256 together with receipt_id")
    if not has_public and not has_legacy:
        raise AnchorVerifyError("ANCHOR_E_SILROK", "RISCON 실록 reference has neither seq/line_sha256 nor receipt_id")
    keys = set(silrok.keys())
    if has_public:
        if not (_SILROK_PUBLIC_KEYS_REQUIRED <= keys <= _SILROK_PUBLIC_KEYS_ALLOWED):
            raise AnchorVerifyError(
                "ANCHOR_E_SILROK",
                f"RISCON 실록 public reference keys {sorted(map(str, keys))!r} must be {sorted(_SILROK_PUBLIC_KEYS_REQUIRED)!r} plus optional 'chain_url'",
            )
    elif keys != _SILROK_LEGACY_KEYS:
        raise AnchorVerifyError(
            "ANCHOR_E_SILROK",
            f"RISCON 실록 legacy reference keys {sorted(map(str, keys))!r} must be exactly {sorted(_SILROK_LEGACY_KEYS)!r}",
        )
    if silrok.get("anchored_payload_sha256") != payload_sha:
        raise AnchorVerifyError("ANCHOR_E_SILROK", "RISCON 실록 anchored_payload_sha256 mismatch")

    if has_public:
        seq = silrok.get("seq")
        if not (type(seq) is int and seq > 0):
            raise AnchorVerifyError("ANCHOR_E_SILROK", f"invalid RISCON 실록 seq {seq!r} (must be a positive integer)")
        line_sha = silrok.get("line_sha256")
        if not (isinstance(line_sha, str) and _HEX64.fullmatch(line_sha)):
            raise AnchorVerifyError("ANCHOR_E_SILROK", f"invalid RISCON 실록 line_sha256 {line_sha!r} (must be 64 lowercase hex)")
        chain_url = silrok.get("chain_url", SILROK_DEFAULT_CHAIN_URL)
        url_problem = silrok_chain_url_problem(chain_url)
        if url_problem is not None:
            raise AnchorVerifyError("ANCHOR_E_SILROK", f"invalid RISCON 실록 chain_url {chain_url!r} ({url_problem})")
        return {
            "verified": False,
            "status": "unverified_external_reference",
            "seq": seq,
            "line_sha256": line_sha,
            "chain_url": chain_url,
            "declared_payload_sha256": payload_sha,
            "note": _SILROK_PUBLIC_NOTE,
        }

    receipt_id = silrok.get("receipt_id")
    if not (isinstance(receipt_id, str) and _SILROK_LEGACY_RECEIPT.fullmatch(receipt_id)):
        raise AnchorVerifyError("ANCHOR_E_SILROK", f"invalid RISCON 실록 receipt_id {receipt_id!r}")
    return {
        "verified": False,
        "status": "unverified_external_reference",
        "receipt_id": receipt_id,
        "declared_payload_sha256": payload_sha,
        "note": _SILROK_LEGACY_NOTE,
    }


def verify_anchor_bundle(
    bundle: dict[str, object],
    *,
    trust_dir: Path = TRUST_DIR,
    publisher_pin_path: Path = PUBLISHER_PIN_PATH,
) -> dict[str, object]:
    if not isinstance(bundle, dict) or bundle.get("schema") != ANCHOR_SCHEMA:
        raise AnchorVerifyError("ANCHOR_E_SCHEMA", f"unexpected anchor bundle schema {bundle.get('schema')!r}")
    trust_paths = _verify_trust_pins(trust_dir)
    publisher_fpr = _load_publisher_fpr(publisher_pin_path)

    if bundle.get("publisher_fingerprint_sha256") != publisher_fpr:
        raise AnchorVerifyError("ANCHOR_E_PUBLISHER_PIN", "bundle publisher_fingerprint_sha256 does not match pinned key")
    payload_str = bundle.get("payload_canonical_json")
    if not isinstance(payload_str, str) or not payload_str:
        raise AnchorVerifyError("ANCHOR_E_PAYLOAD", "missing payload_canonical_json")
    payload_bytes = payload_str.encode("utf-8")
    payload_sha = hashlib.sha256(payload_bytes).hexdigest()
    if bundle.get("payload_sha256") != payload_sha:
        raise AnchorVerifyError("ANCHOR_E_PAYLOAD_HASH", "payload_sha256 mismatch")

    rekor_res = verify_rekor_anchor(
        bundle.get("rekor") if isinstance(bundle.get("rekor"), dict) else {},
        payload_bytes,
        trust_paths["rekor_pub.pem"],
        publisher_fpr,
    )
    tsa_map = bundle.get("rfc3161_tsa") if isinstance(bundle.get("rfc3161_tsa"), dict) else {}
    freetsa_res = verify_tsa_anchor(
        "freetsa",
        (tsa_map.get("freetsa") or {}).get("tsr_b64") if isinstance(tsa_map.get("freetsa"), dict) else None,
        payload_sha,
        trust_paths["freetsa_cacert.pem"],
        extra_untrusted_path=trust_paths["freetsa_tsa.crt"],
    )
    digicert_res = verify_tsa_anchor(
        "digicert",
        (tsa_map.get("digicert") or {}).get("tsr_b64") if isinstance(tsa_map.get("digicert"), dict) else None,
        payload_sha,
        trust_paths["digicert_trusted_root_g4.pem"],
    )

    silrok_res = verify_silrok_reference(bundle.get("riscon_silrok"), payload_sha)

    return {
        "verified": True,
        "public_anchors_verified": True,
        "verified_anchor_count": 3,
        "verified_anchors": ["rekor", "freetsa", "digicert"],
        "unverified_external_references": ["riscon_silrok"],
        "schema": ANCHOR_SCHEMA,
        "payload_sha256": payload_sha,
        "rekor": rekor_res,
        "rfc3161_tsa": {"freetsa": freetsa_res, "digicert": digicert_res},
        "riscon_silrok": silrok_res,
    }


def run_negative_controls(bundle: dict[str, object], trust_dir: Path = TRUST_DIR, publisher_pin_path: Path = PUBLISHER_PIN_PATH) -> dict[str, dict[str, object]]:
    verify_anchor_bundle(bundle, trust_dir=trust_dir, publisher_pin_path=publisher_pin_path)
    out: dict[str, dict[str, object]] = {}

    def _expect(nc_id: str, expected_codes: set[str], mut: dict[str, object], *, td: Path = trust_dir) -> None:
        try:
            verify_anchor_bundle(mut, trust_dir=td, publisher_pin_path=publisher_pin_path)
        except AnchorVerifyError as exc:
            ok = exc.code in expected_codes
            out[nc_id] = {"refused": True, "error_code": exc.code, "passed": ok}
            if not ok:
                raise AnchorVerifyError("ANCHOR_E_NC_CODE", f"{nc_id}: got {exc.code}, expected {sorted(expected_codes)}")
            return
        raise AnchorVerifyError("ANCHOR_E_NC_BYPASS", f"{nc_id} was NOT refused!")

    # NC-TR-01: Flip 1 bit in Rekor SET signature
    m1 = copy.deepcopy(bundle)
    s1 = bytearray(_b64d(m1["rekor"]["verification"]["signedEntryTimestamp"], "set"))
    s1[-1] ^= 0x01
    m1["rekor"]["verification"]["signedEntryTimestamp"] = base64.b64encode(bytes(s1)).decode("ascii")
    _expect("NC-TR-01_rekor_set", {"ANCHOR_E_REKOR_SET"}, m1)

    # NC-TR-02: Flip 1 hex char in RFC 6962 inclusion proof hash
    m2 = copy.deepcopy(bundle)
    h0 = str(m2["rekor"]["verification"]["inclusionProof"]["hashes"][0])
    m2["rekor"]["verification"]["inclusionProof"]["hashes"][0] = ("0" if h0[0] != "0" else "1") + h0[1:]
    _expect("NC-TR-02_rekor_inclusion", {"ANCHOR_E_REKOR_INCLUSION"}, m2)

    # NC-TR-03: Corrupt Rekor Signed Note checkpoint signature
    m3 = copy.deepcopy(bundle)
    cp = str(m3["rekor"]["verification"]["inclusionProof"]["checkpoint"])
    head, sigs = cp.split("\n\n", 1)
    m3["rekor"]["verification"]["inclusionProof"]["checkpoint"] = head + "\n\n\u2014 rekor.sigstore.dev AAAAAAAA\n"
    _expect("NC-TR-03_rekor_checkpoint", {"ANCHOR_E_REKOR_CHECKPOINT"}, m3)

    # NC-TR-04: Tamper payload_sha256 + payload_canonical_json so FreeTSA/DigiCert/Rekor fail
    m4 = copy.deepcopy(bundle)
    m4["payload_canonical_json"] = m4["payload_canonical_json"] + " "
    m4["payload_sha256"] = hashlib.sha256(m4["payload_canonical_json"].encode("utf-8")).hexdigest()
    _expect("NC-TR-04_payload_tamper", {"ANCHOR_E_REKOR_PAYLOAD"}, m4)

    # NC-TR-05: Direct TSA wrong-digest verification check on BOTH FreeTSA & DigiCert
    trust_paths = _verify_trust_pins(trust_dir)
    wrong_hex = ("0" if str(bundle["payload_sha256"])[0] != "0" else "1") + str(bundle["payload_sha256"])[1:]
    for tsa_k, ca_k, ext_k in [
        ("freetsa", "freetsa_cacert.pem", "freetsa_tsa.crt"),
        ("digicert", "digicert_trusted_root_g4.pem", None),
    ]:
        try:
            verify_tsa_anchor(
                tsa_k,
                bundle["rfc3161_tsa"][tsa_k]["tsr_b64"],
                wrong_hex,
                trust_paths[ca_k],
                extra_untrusted_path=trust_paths[ext_k] if ext_k else None,
            )
            raise AnchorVerifyError("ANCHOR_E_NC_BYPASS", f"TSA {tsa_k} accepted wrong digest!")
        except AnchorVerifyError as exc:
            if exc.code != "ANCHOR_E_TSA_VERIFY":
                raise
            out[f"NC-TR-05_{tsa_k}_wrong_digest"] = {"refused": True, "error_code": exc.code, "passed": True}

    # NC-TR-06: Swapped/tampered trust root directory MUST fail SHA-256 pin check
    with tempfile.TemporaryDirectory(prefix="vc_nc_trust_") as td:
        tdir = Path(td)
        for fn in PINNED_TRUST_FILES:
            (tdir / fn).write_bytes((trust_dir / fn).read_bytes())
        (tdir / "rekor_pub.pem").write_bytes((trust_dir / "rekor_pub.pem").read_bytes() + b"\n")
        _expect("NC-TR-06_trust_pin_tamper", {"ANCHOR_E_TRUST_PIN"}, copy.deepcopy(bundle), td=tdir)

    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline fail-closed verifier for Triple Transparency Anchors.")
    ap.add_argument("bundle", help="Path to transparency-anchors.json")
    ap.add_argument("--trust-dir", default=str(TRUST_DIR))
    ap.add_argument("--publisher-pin", default=str(PUBLISHER_PIN_PATH))
    ap.add_argument("--self-test-nc", action="store_true")
    args = ap.parse_args(argv)

    doc = _strict_json_loads(Path(args.bundle).read_bytes())
    if not isinstance(doc, dict):
        raise AnchorVerifyError("ANCHOR_E_JSON", "anchor bundle root must be a JSON object")
    res = verify_anchor_bundle(doc, trust_dir=Path(args.trust_dir).resolve(), publisher_pin_path=Path(args.publisher_pin).resolve())
    if args.self_test_nc:
        res["negative_controls"] = run_negative_controls(doc, trust_dir=Path(args.trust_dir).resolve(), publisher_pin_path=Path(args.publisher_pin).resolve())
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except AnchorVerifyError as exc:
        sys.stderr.write(f"FAIL-CLOSED: {exc}\n")
        raise SystemExit(1)
