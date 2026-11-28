#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
verify_tee_quote.py — Offline Cryptographic Verifier for Azure Confidential VM AMD SEV-SNP + vTPM
Remote Attestation Bundles (Phase 19 · LIM-03 / LIM-06).

Zero network calls, zero third-party Python packages (`python3 -I` stdlib + system `openssl`).
Verifies the complete unbroken hardware trust chain:
  1. Pinned AMD Milan / Genoa ARK->ASK CA chains (SHA-256 pinned in clouds/confidential/trust/).
  2. X.509 verification of the AMD VCEK leaf certificate against the pinned Milan or Genoa chain
     (`openssl verify -CAfile <pinned> -no-CApath -no-CAstore`, verifying VCEK subject/issuer).
  3. AMD SEV-SNP Attestation Report structural invariants:
       - HCL header magic == b"HCLA", status == 0, request_type == 2 (SNP)
       - SNP report version >= 2, signature_algo == 1 (ECDSA P-384 / SHA-384), vmpl == 0
       - SNP policy debug bit (bit 19, 0x80000) == 0 (fail closed on debuggable CVM!)
       - SNP report_data[0:32] == SHA-256(hcl_runtime_data)
       - ECDSA P-384 SHA-384 signature over SNP report[0x000:0x2A0] verified by VCEK public key.
  4. vTPM Attestation Key (AK) derived DIRECTLY from SNP-bound `hcl_runtime_data` JSON
     (`keys` entry with `kid == "HCLAkPub"`, RSA-2048 `n`/`e`, DER SubjectPublicKeyInfo).
  5. TPM 2.0 Quote (`TPMS_ATTEST` + `TPMT_SIGNATURE`):
       - magic == 0xff544347, type == 0x8018 (TPM_ST_ATTEST_QUOTE), exact byte consumption
       - RSASSA-PKCS1-v1_5 SHA-256 signature verified against the SNP-bound HCL AK public key
       - `extraData` == exact 32-byte `SHA-256("VERICULL-TEE-WITNESS-V5\\n" || binary_sha256 || "\\n" || receipt_sha256 || "\\n")`.
  6. Tamper Negative Controls `NC-36..NC-40` (`--self-test-nc <bundle.json>`).
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TRUST_DIR = HERE / "trust"
BUNDLE_SCHEMA = "vericull.tee-witness.v1"

# Pinned SHA-256 digests of official AMD KDS ARK+ASK certificate chains (Milan & Genoa).
PINNED_AMD_CHAINS: dict[str, tuple[str, str]] = {
    "Milan": (
        "amd_milan_chain.pem",
        "22e62f8d2c21a156470145fc75f7b5a377cb053ced3e97f0bd3f8d8ca5941ce6",
    ),
    "Genoa": (
        "amd_genoa_chain.pem",
        "e6ecc853fa56d3170a624d40851f98a1036f974b50204ea69e6aec91d777aca3",
    ),
}

SNP_REPORT_SIZE = 1184
SNP_SIGNED_BODY_LEN = 0x2A0  # 672 bytes
SNP_SIG_RS_LEN = 144  # 72B r + 72B s; remaining 368B [0x330:0x4A0] are reserved-zero
SNP_POLICY_DEBUG_BIT = 1 << 19
HCL_HEADER_SIZE = 32
HCL_VAR_HEADER_SIZE = 20
TPM_GENERATED_VALUE = 0xFF544347
TPM_ST_ATTEST_QUOTE = 0x8018
TPM_ALG_RSASSA = 0x0014
TPM_ALG_SHA256 = 0x000B
EXPECTED_PCR_MASK = b"\xff\x00\x00"  # SHA-256 PCRs 0..7 in 24-PCR bank

# Observed Azure Standard_DC2as_v5 Jammy CVM HCL paravisor SEV-SNP launch measurement(s) (384-bit).
# Enforced fail-closed so an arbitrary non-Azure VMPL0 SNP guest cannot forge an HCL runtime_data JSON.
PINNED_HCL_LAUNCH_MEASUREMENTS_SHA384: frozenset[str] = frozenset({
    "6587d41e46995d71808f7d92d859e0ed093bea3c55a342c866a20cd1a213ae4e20241bdbc44d5255222da65cce1c7f48",
})
# Minimum acceptable AMD SEV-SNP reported TCB tuples: (boot_loader, tee, snp, microcode).
# Only pinned generations with an observed Azure CVM baseline are admitted (fail-closed; SEC-P19-L4).
MIN_TCB_POLICY: dict[str, tuple[int, int, int, int]] = {
    "Milan": (4, 0, 24, 219),
}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


class TeeVerifyError(RuntimeError):
    """Fail-closed TEE hardware attestation verification error."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _strict_json_loads(raw: bytes) -> object:
    if b"\x00" in raw:
        raise TeeVerifyError("TEE_E_JSON", "forbidden NUL byte in JSON input")

    def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    def _no_nan(tok: str) -> None:
        raise ValueError(f"non-finite JSON constant {tok!r}")

    def _finite_float(tok: str) -> float:
        val = float(tok)
        if not math.isfinite(val):
            raise ValueError(f"non-finite float {tok!r}")
        return val

    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_dups,
            parse_constant=_no_nan,
            parse_float=_finite_float,
        )
    except Exception as exc:
        raise TeeVerifyError("TEE_E_JSON", f"strict JSON parse failed: {exc}") from exc


def _b64d(s: object, label: str) -> bytes:
    if not isinstance(s, str) or not s.strip():
        raise TeeVerifyError("TEE_E_B64", f"missing base64 field {label!r}")
    try:
        return base64.b64decode(s.encode("ascii"), validate=True)
    except Exception as exc:
        raise TeeVerifyError("TEE_E_B64", f"invalid base64 in {label!r}: {exc}") from exc


def _b64url_uint(s: object, label: str) -> int:
    if not isinstance(s, str) or not s:
        raise TeeVerifyError("TEE_E_JWK", f"missing JWK integer field {label!r}")
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    try:
        raw = base64.urlsafe_b64decode((s + pad).encode("ascii"))
    except Exception as exc:
        raise TeeVerifyError("TEE_E_JWK", f"invalid base64url in {label!r}: {exc}") from exc
    if not raw:
        raise TeeVerifyError("TEE_E_JWK", f"empty JWK integer field {label!r}")
    return int.from_bytes(raw, "big")


def compute_binding_digest(binary_sha256: str, receipt_sha256: str) -> bytes:
    if not _HEX64.fullmatch(binary_sha256) or not _HEX64.fullmatch(receipt_sha256):
        raise TeeVerifyError("TEE_E_DIGEST_FMT", "binary_sha256 and receipt_sha256 must be 64 lowercase hex chars")
    payload = f"VERICULL-TEE-WITNESS-V5\n{binary_sha256}\n{receipt_sha256}\n".encode("ascii")
    return hashlib.sha256(payload).digest()


# ---- Minimal deterministic ASN.1 DER encoders (pure stdlib) ----

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(val: int) -> bytes:
    if val < 0:
        raise TeeVerifyError("TEE_E_DER", "negative ASN.1 integer")
    if val == 0:
        b = b"\x00"
    else:
        b = val.to_bytes((val.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
    return _der_tlv(0x02, b)


def _der_seq(items: list[bytes]) -> bytes:
    return _der_tlv(0x30, b"".join(items))


def _der_bit_string(data: bytes) -> bytes:
    return _der_tlv(0x03, b"\x00" + data)


def _ecdsa_rs_to_der(r_int: int, s_int: int) -> bytes:
    if r_int <= 0 or s_int <= 0:
        raise TeeVerifyError("TEE_E_SNP_SIG", "ECDSA signature component (r or s) is zero")
    return _der_seq([_der_int(r_int), _der_int(s_int)])


def _rsa_jwk_to_spki(n_int: int, e_int: int) -> tuple[bytes, bytes]:
    """Return `(spki_pem_bytes, spki_der_bytes)` for an RSA >= 2048-bit JWK public key."""
    if n_int.bit_length() < 2048:
        raise TeeVerifyError("TEE_E_AK_WEAK", f"vTPM AK RSA modulus too small: {n_int.bit_length()} bits")
    if e_int < 3 or (e_int & 1) == 0:
        raise TeeVerifyError("TEE_E_AK_WEAK", f"invalid RSA exponent: {e_int}")
    # rsaEncryption OID 1.2.840.113549.1.1.1 + NULL
    alg_id = _der_seq([
        b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01",
        b"\x05\x00",
    ])
    rsa_pub = _der_seq([_der_int(n_int), _der_int(e_int)])
    spki_der = _der_seq([alg_id, _der_bit_string(rsa_pub)])
    b64 = base64.encodebytes(spki_der).decode("ascii")
    pem = f"-----BEGIN PUBLIC KEY-----\n{b64}-----END PUBLIC KEY-----\n".encode("ascii")
    return pem, spki_der


def _der_read_tlv_strict(buf: bytes, off: int) -> tuple[int, bytes, int]:
    if off >= len(buf):
        raise TeeVerifyError("TEE_E_VCEK_DER", "truncated ASN.1 DER tag")
    tag = buf[off]
    off += 1
    if off >= len(buf):
        raise TeeVerifyError("TEE_E_VCEK_DER", "truncated ASN.1 DER length")
    first = buf[off]
    off += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 4 or off + nbytes > len(buf):
            raise TeeVerifyError("TEE_E_VCEK_DER", "invalid ASN.1 DER length")
        if buf[off] == 0x00:
            raise TeeVerifyError("TEE_E_VCEK_DER", "non-minimal ASN.1 DER length")
        length = int.from_bytes(buf[off : off + nbytes], "big")
        if length < 0x80:
            raise TeeVerifyError("TEE_E_VCEK_DER", "non-canonical long-form DER length")
        off += nbytes
    end = off + length
    if end > len(buf):
        raise TeeVerifyError("TEE_E_VCEK_DER", "ASN.1 DER value exceeds buffer")
    return tag, buf[off:end], end


def _der_decode_oid_strict(raw: bytes) -> str:
    if not raw:
        raise TeeVerifyError("TEE_E_VCEK_DER", "empty ASN.1 OID")
    subs: list[int] = []
    i = 0
    while i < len(raw):
        if raw[i] == 0x80:
            raise TeeVerifyError("TEE_E_VCEK_DER", "non-minimal OID subidentifier")
        val = 0
        while True:
            if i >= len(raw):
                raise TeeVerifyError("TEE_E_VCEK_DER", "truncated OID subidentifier")
            b = raw[i]
            i += 1
            val = (val << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                break
        subs.append(val)
    first = subs[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    arcs.extend(subs[1:])
    return ".".join(str(a) for a in arcs)


def _extract_vcek_extensions(vcek_der: bytes) -> dict[str, bytes]:
    tag, cert_seq, end = _der_read_tlv_strict(vcek_der, 0)
    if tag != 0x30 or end != len(vcek_der):
        raise TeeVerifyError("TEE_E_VCEK_DER", "VCEK DER is not a single SEQUENCE")
    tbs_tag, tbs_seq, _ = _der_read_tlv_strict(cert_seq, 0)
    if tbs_tag != 0x30:
        raise TeeVerifyError("TEE_E_VCEK_DER", "VCEK TBSCertificate is not a SEQUENCE")
    off = 0
    exts_wrap = None
    while off < len(tbs_seq):
        ftag, fval, off = _der_read_tlv_strict(tbs_seq, off)
        if ftag == 0xA3:
            exts_wrap = fval
            break
    if exts_wrap is None:
        raise TeeVerifyError("TEE_E_VCEK_DER", "VCEK certificate missing [3] extensions")
    seq_tag, exts_seq, seq_end = _der_read_tlv_strict(exts_wrap, 0)
    if seq_tag != 0x30 or seq_end != len(exts_wrap):
        raise TeeVerifyError("TEE_E_VCEK_DER", "VCEK extensions wrapper is not a SEQUENCE")
    out: dict[str, bytes] = {}
    eoff = 0
    while eoff < len(exts_seq):
        etag, eval_b, eoff = _der_read_tlv_strict(exts_seq, eoff)
        if etag != 0x30:
            raise TeeVerifyError("TEE_E_VCEK_DER", "malformed VCEK Extension element")
        ioff = 0
        oid_tag, oid_raw, ioff = _der_read_tlv_strict(eval_b, ioff)
        if oid_tag != 0x06:
            raise TeeVerifyError("TEE_E_VCEK_DER", "VCEK Extension missing OID")
        oid = _der_decode_oid_strict(oid_raw)
        nt, nv, ioff = _der_read_tlv_strict(eval_b, ioff)
        if nt == 0x01:
            nt, nv, ioff = _der_read_tlv_strict(eval_b, ioff)
        if nt != 0x04 or ioff != len(eval_b):
            raise TeeVerifyError("TEE_E_VCEK_DER", f"VCEK Extension {oid} missing OCTET STRING value")
        if oid in out:
            raise TeeVerifyError("TEE_E_VCEK_DER", f"duplicate VCEK Extension OID {oid}")
        out[oid] = nv
    return out


def _der_uint_ext(exts: dict[str, bytes], oid: str) -> int:
    if oid not in exts:
        raise TeeVerifyError("TEE_E_VCEK_TCB", f"VCEK missing required TCB extension {oid}")
    raw = exts[oid]
    tag, val, end = _der_read_tlv_strict(raw, 0)
    if tag != 0x02 or end != len(raw) or not val or (val[0] & 0x80) != 0:
        raise TeeVerifyError("TEE_E_VCEK_TCB", f"VCEK extension {oid} is not a non-negative DER INTEGER")
    return int.from_bytes(val, "big")


def _unpack_tcb(tcb_u64: int) -> tuple[int, int, int, int]:
    """Unpack AMD SEV-SNP TCB_VERSION uint64 -> (boot_loader, tee, snp, microcode)."""
    bl, tee_s, r2, r3, r4, r5, snp_s, ucode = struct.unpack("<BBBBBBBB", struct.pack("<Q", tcb_u64))
    if (r2, r3, r4, r5) != (0, 0, 0, 0):
        raise TeeVerifyError("TEE_E_SNP_TCB", f"non-zero reserved TCB bytes: {(r2, r3, r4, r5)}")
    return (bl, tee_s, snp_s, ucode)


def _load_pinned_amd_chains(trust_dir: Path) -> dict[str, Path]:
    loaded: dict[str, Path] = {}
    for gen, (fname, exp_sha) in PINNED_AMD_CHAINS.items():
        p = trust_dir / fname
        if not p.is_file() or p.is_symlink():
            raise TeeVerifyError("TEE_E_TRUST_PIN", f"missing pinned AMD {gen} chain: {p}")
        got = hashlib.sha256(p.read_bytes()).hexdigest()
        if got != exp_sha:
            raise TeeVerifyError("TEE_E_TRUST_PIN", f"pinned AMD {gen} chain hash mismatch: got {got}, expected {exp_sha}")
        loaded[gen] = p
    return loaded


def parse_hcl_report(hcl_bytes: bytes) -> tuple[bytes, bytes, dict[str, object]]:
    """Parse Azure HCL SEV-SNP NV report into `(snp_report_bytes, runtime_data_bytes, hcl_meta)`."""
    if len(hcl_bytes) < HCL_HEADER_SIZE + SNP_REPORT_SIZE + HCL_VAR_HEADER_SIZE:
        raise TeeVerifyError("TEE_E_HCL_LEN", f"HCL report truncated ({len(hcl_bytes)} bytes)")
    magic = hcl_bytes[0:4]
    if magic != b"HCLA":
        raise TeeVerifyError("TEE_E_HCL_MAGIC", f"invalid HCL magic {magic!r}, expected b'HCLA'")
    hcl_ver, payload_size, req_type, status = struct.unpack_from("<IIII", hcl_bytes, 4)
    if req_type != 2:
        raise TeeVerifyError("TEE_E_HCL_TYPE", f"unexpected HCL request_type {req_type}, expected 2 (SEV-SNP)")
    if status != 0:
        raise TeeVerifyError("TEE_E_HCL_STATUS", f"non-zero HCL status {status}")
    if payload_size < HCL_HEADER_SIZE + SNP_REPORT_SIZE or payload_size > len(hcl_bytes):
        raise TeeVerifyError("TEE_E_HCL_LEN", f"invalid HCL payload_size {payload_size} vs buffer {len(hcl_bytes)}")

    snp_report = hcl_bytes[HCL_HEADER_SIZE : HCL_HEADER_SIZE + SNP_REPORT_SIZE]
    var_off = HCL_HEADER_SIZE + SNP_REPORT_SIZE
    data_size, var_ver, var_rep_type, hash_type, claim_size = struct.unpack_from("<IIIII", hcl_bytes, var_off)
    if var_rep_type != 2:
        raise TeeVerifyError("TEE_E_HCL_VARTYPE", f"unexpected HCL variable data report_type {var_rep_type}, expected 2")
    if hash_type != 1:
        raise TeeVerifyError("TEE_E_HCL_HASHTYPE", f"unexpected HCL runtime data hash_type {hash_type}, expected 1 (SHA-256)")
    rt_start = var_off + HCL_VAR_HEADER_SIZE
    rt_end = rt_start + claim_size
    if claim_size == 0 or rt_end > len(hcl_bytes) or rt_end > payload_size:
        raise TeeVerifyError("TEE_E_HCL_CLAIM_LEN", f"invalid HCL runtime_data claim_size {claim_size} (rt_end={rt_end} payload_size={payload_size})")
    if data_size < HCL_VAR_HEADER_SIZE + claim_size or var_off + data_size > payload_size:
        raise TeeVerifyError(
            "TEE_E_HCL_DATA_SIZE",
            f"HCL var data_size {data_size} out of bounds (min={HCL_VAR_HEADER_SIZE + claim_size}, max={payload_size - var_off})",
        )
    runtime_data = hcl_bytes[rt_start:rt_end]
    meta: dict[str, object] = {
        "hcl_version": hcl_ver,
        "payload_size": payload_size,
        "var_data_version": var_ver,
        "runtime_data_bytes": claim_size,
    }
    return snp_report, runtime_data, meta


def parse_and_check_snp_report(snp_report: bytes, runtime_data: bytes) -> tuple[bytes, bytes, dict[str, object]]:
    """Validate AMD SEV-SNP report header fields, policy, and runtime_data hash binding; return
    `(signed_body_672B, der_ecdsa_sig, snp_meta)`."""
    if len(snp_report) != SNP_REPORT_SIZE:
        raise TeeVerifyError("TEE_E_SNP_LEN", f"SNP report must be {SNP_REPORT_SIZE} bytes, got {len(snp_report)}")
    version, guest_svn = struct.unpack_from("<II", snp_report, 0x000)
    (policy,) = struct.unpack_from("<Q", snp_report, 0x008)
    vmpl, sig_algo = struct.unpack_from("<II", snp_report, 0x030)
    (current_tcb,) = struct.unpack_from("<Q", snp_report, 0x038)
    (platform_info,) = struct.unpack_from("<Q", snp_report, 0x040)
    (flags,) = struct.unpack_from("<I", snp_report, 0x048)
    report_data = snp_report[0x050 : 0x090]
    measurement = snp_report[0x090 : 0x0C0]
    (reported_tcb,) = struct.unpack_from("<Q", snp_report, 0x180)
    chip_id = snp_report[0x1A0 : 0x1E0]

    if version < 2:
        raise TeeVerifyError("TEE_E_SNP_VER", f"unsupported SEV-SNP report version {version}")
    if vmpl != 0:
        raise TeeVerifyError("TEE_E_SNP_VMPL", f"SEV-SNP report vmpl={vmpl}, expected 0 (HCL paravisor)")
    if (policy & SNP_POLICY_DEBUG_BIT) != 0:
        raise TeeVerifyError("TEE_E_SNP_DEBUG_POLICY", f"SEV-SNP policy has DEBUG bit set (policy=0x{policy:016x})")
    if sig_algo != 1:
        raise TeeVerifyError("TEE_E_SNP_SIGALG", f"unsupported SEV-SNP signature_algo {sig_algo}, expected 1 (ECDSA P-384)")
    signing_key_sel = (flags >> 2) & 0x7
    if signing_key_sel != 0:
        raise TeeVerifyError("TEE_E_SNP_SIGNKEY", f"SEV-SNP report not signed by VCEK (signing_key={signing_key_sel})")

    rt_sha256 = hashlib.sha256(runtime_data).digest()
    if report_data[:32] != rt_sha256:
        raise TeeVerifyError(
            "TEE_E_RTDATA_HASH",
            f"SNP report_data[:32] ({report_data[:32].hex()}) != SHA-256(hcl_runtime_data) ({rt_sha256.hex()})",
        )
    if report_data[32:] != b"\x00" * 32:
        raise TeeVerifyError("TEE_E_RTDATA_PAD", "SNP report_data[32:64] must be zero-padded")

    r_raw = snp_report[0x2A0 : 0x2A0 + 72]
    s_raw = snp_report[0x2A0 + 72 : 0x2A0 + SNP_SIG_RS_LEN]
    if r_raw[48:] != b"\x00" * 24 or s_raw[48:] != b"\x00" * 24:
        raise TeeVerifyError("TEE_E_SNP_SIG_PAD", "SEV-SNP ECDSA P-384 r/s high 24 padding bytes non-zero")
    sig_reserved = snp_report[0x2A0 + SNP_SIG_RS_LEN : SNP_REPORT_SIZE]
    if sig_reserved != b"\x00" * len(sig_reserved):
        raise TeeVerifyError("TEE_E_SNP_SIG_PAD", "SEV-SNP signature trailing 368 reserved bytes must be zero")
    r_int = int.from_bytes(r_raw[:48], "little")
    s_int = int.from_bytes(s_raw[:48], "little")
    der_sig = _ecdsa_rs_to_der(r_int, s_int)

    cur_tcb_tuple = _unpack_tcb(current_tcb)
    rep_tcb_tuple = _unpack_tcb(reported_tcb)
    if any(c < r for c, r in zip(cur_tcb_tuple, rep_tcb_tuple)):
        raise TeeVerifyError("TEE_E_SNP_TCB", f"current_tcb {cur_tcb_tuple} < reported_tcb {rep_tcb_tuple}")

    meta: dict[str, object] = {
        "version": version,
        "guest_svn": guest_svn,
        "policy_hex": f"0x{policy:016x}",
        "debug_disabled": True,
        "vmpl": vmpl,
        "signature_algo": "ecdsa-p384-sha384",
        "current_tcb_hex": f"0x{current_tcb:016x}",
        "reported_tcb_hex": f"0x{reported_tcb:016x}",
        "reported_tcb_fields": {
            "boot_loader": rep_tcb_tuple[0],
            "tee": rep_tcb_tuple[1],
            "snp": rep_tcb_tuple[2],
            "microcode": rep_tcb_tuple[3],
        },
        "platform_info_hex": f"0x{platform_info:016x}",
        "measurement_sha384": measurement.hex(),
        "chip_id_sha256": hashlib.sha256(chip_id).hexdigest(),
        "runtime_data_sha256": rt_sha256.hex(),
        "_chip_id_raw": chip_id,
        "_reported_tcb_tuple": rep_tcb_tuple,
    }
    return snp_report[:SNP_SIGNED_BODY_LEN], der_sig, meta


def _split_amd_ark_ask(chain_path: Path) -> tuple[bytes, bytes]:
    """Split pinned AMD KDS 2-cert chain into (ark_root_pem, ask_intermediate_pem)."""
    certs = _PEM_CERT_RE.findall(chain_path.read_text(encoding="ascii"))
    if len(certs) != 2:
        raise TeeVerifyError("TEE_E_TRUST_PIN", f"AMD chain {chain_path.name} must contain exactly 2 PEM certs (ASK+ARK)")
    ark: bytes | None = None
    ask: bytes | None = None
    for c_txt in certs:
        cb = (c_txt.strip() + "\n").encode("ascii")
        p = subprocess.run(["openssl", "x509", "-noout", "-subject", "-issuer"], input=cb, capture_output=True, timeout=15)
        if p.returncode != 0:
            raise TeeVerifyError("TEE_E_TRUST_PIN", f"failed to inspect AMD chain cert in {chain_path.name}")
        lines = [ln.strip() for ln in p.stdout.decode("utf-8", errors="replace").splitlines()]
        subj = next((ln.removeprefix("subject=").strip() for ln in lines if ln.startswith("subject=")), "")
        iss = next((ln.removeprefix("issuer=").strip() for ln in lines if ln.startswith("issuer=")), "")
        if subj and subj == iss:
            ark = cb
        else:
            ask = cb
    if ark is None or ask is None:
        raise TeeVerifyError("TEE_E_TRUST_PIN", f"AMD chain {chain_path.name} missing self-signed ARK or intermediate ASK")
    return ark, ask


def verify_vcek_and_snp_signature(
    vcek_pem: bytes,
    signed_body: bytes,
    der_sig: bytes,
    pinned_chains: dict[str, Path],
    *,
    expected_chip_id: bytes,
    expected_tcb_tuple: tuple[int, int, int, int],
) -> tuple[str, dict[str, object]]:
    """Verify VCEK X.509 chain against pinned AMD Milan/Genoa ARK->ASK roots and verify the
    SEV-SNP ECDSA P-384 SHA-384 signature using VCEK's extracted public key."""
    try:
        vcek_txt = vcek_pem.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise TeeVerifyError("TEE_E_VCEK_PEM", "VCEK leaf contains non-ASCII bytes") from exc
    vcek_blocks = _PEM_CERT_RE.findall(vcek_txt)
    if len(vcek_blocks) != 1 or not vcek_txt.startswith("-----BEGIN CERTIFICATE-----") or not vcek_txt.endswith("-----END CERTIFICATE-----"):
        raise TeeVerifyError("TEE_E_VCEK_PEM", "VCEK leaf must contain exactly one PEM X.509 certificate")
    with tempfile.TemporaryDirectory(prefix="vc_tee_vcek_") as td:
        tdir = Path(td)
        vcek_p = tdir / "vcek.pem"
        vcek_p.write_bytes((vcek_blocks[0] + "\n").encode("ascii"))

        matched_gen = ""
        for gen, chain_p in pinned_chains.items():
            ark_pem, ask_pem = _split_amd_ark_ask(chain_p)
            ark_p = tdir / f"{gen}_ark.pem"
            ask_p = tdir / f"{gen}_ask.pem"
            ark_p.write_bytes(ark_pem)
            ask_p.write_bytes(ask_pem)
            vp = subprocess.run(
                [
                    "openssl", "verify", "-no-CApath", "-no-CAstore",
                    "-CAfile", str(ark_p), "-untrusted", str(ask_p), str(vcek_p),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if vp.returncode == 0 and f"{vcek_p}: OK" in vp.stdout:
                matched_gen = gen
                break
        if not matched_gen:
            raise TeeVerifyError("TEE_E_VCEK_CHAIN", "VCEK certificate failed X.509 verification against pinned AMD Milan/Genoa ARK->ASK chains")

        subj_p = subprocess.run(
            ["openssl", "x509", "-in", str(vcek_p), "-noout", "-subject", "-issuer", "-fingerprint", "-sha256"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if subj_p.returncode != 0:
            raise TeeVerifyError("TEE_E_VCEK_X509", f"openssl x509 inspect failed: {subj_p.stderr.strip()}")
        info_lines = subj_p.stdout.strip().splitlines()
        subj_s = next((l for l in info_lines if l.startswith("subject=")), "")
        iss_s = next((l for l in info_lines if l.startswith("issuer=")), "")
        fpr_s = next((l for l in info_lines if "Fingerprint=" in l), "")
        if "CN=SEV-VCEK" not in subj_s and "CN = SEV-VCEK" not in subj_s:
            raise TeeVerifyError("TEE_E_VCEK_SUBJ", f"unexpected VCEK subject: {subj_s!r}")
        if "Advanced Micro Devices" not in iss_s or f"SEV-{matched_gen}" not in iss_s:
            raise TeeVerifyError("TEE_E_VCEK_SUBJ", f"unexpected VCEK issuer for {matched_gen}: {iss_s!r}")

        pub_p = tdir / "vcek_pub.pem"
        ep = subprocess.run(
            ["openssl", "x509", "-in", str(vcek_p), "-pubkey", "-noout"],
            capture_output=True,
            timeout=15,
        )
        if ep.returncode != 0 or b"-----BEGIN PUBLIC KEY-----" not in ep.stdout:
            raise TeeVerifyError("TEE_E_VCEK_PUB", "failed to extract public key from VCEK certificate")
        pub_p.write_bytes(ep.stdout)

        # Verify AMD VCEK DER extensions (product name, hwID == chip_id, TCB SPLs == reported_tcb >= min policy)
        vcek_der_p = subprocess.run(
            ["openssl", "x509", "-in", str(vcek_p), "-outform", "DER"],
            capture_output=True,
            timeout=15,
        )
        if vcek_der_p.returncode != 0:
            raise TeeVerifyError("TEE_E_VCEK_DER", "failed to convert VCEK PEM to DER")
        vcek_exts = _extract_vcek_extensions(vcek_der_p.stdout)
        if "1.3.6.1.4.1.3704.1.2" not in vcek_exts:
            raise TeeVerifyError("TEE_E_VCEK_TCB", "VCEK missing productName OID 1.3.6.1.4.1.3704.1.2")
        ptag, pval, pend = _der_read_tlv_strict(vcek_exts["1.3.6.1.4.1.3704.1.2"], 0)
        if ptag != 0x16 or pend != len(vcek_exts["1.3.6.1.4.1.3704.1.2"]):
            raise TeeVerifyError("TEE_E_VCEK_TCB", "VCEK productName is not IA5String")
        product_name = pval.decode("ascii")
        if not product_name.startswith(f"{matched_gen}-"):
            raise TeeVerifyError("TEE_E_VCEK_TCB", f"VCEK productName {product_name!r} mismatches AMD generation {matched_gen!r}")
        vcek_tcb = (
            _der_uint_ext(vcek_exts, "1.3.6.1.4.1.3704.1.3.1"),
            _der_uint_ext(vcek_exts, "1.3.6.1.4.1.3704.1.3.2"),
            _der_uint_ext(vcek_exts, "1.3.6.1.4.1.3704.1.3.3"),
            _der_uint_ext(vcek_exts, "1.3.6.1.4.1.3704.1.3.8"),
        )
        if matched_gen not in MIN_TCB_POLICY:
            raise TeeVerifyError("TEE_E_VCEK_TCB", f"no pinned minimum TCB policy for AMD generation {matched_gen!r}")
        min_tcb = MIN_TCB_POLICY[matched_gen]
        if any(v < m for v, m in zip(vcek_tcb, min_tcb)):
            raise TeeVerifyError("TEE_E_VCEK_TCB", f"VCEK TCB {vcek_tcb} below minimum policy {min_tcb} for {matched_gen}")
        if (
            not isinstance(expected_tcb_tuple, tuple)
            or len(expected_tcb_tuple) != 4
            or not all(type(x) is int and 0 <= x <= 255 for x in expected_tcb_tuple)
        ):
            raise TeeVerifyError("TEE_E_VCEK_TCB", "expected_tcb_tuple must be a 4-tuple of strict uint8 ints")
        if vcek_tcb != expected_tcb_tuple:
            raise TeeVerifyError("TEE_E_VCEK_TCB", f"VCEK TCB {vcek_tcb} != SNP reported_tcb {expected_tcb_tuple}")
        vcek_hwid = vcek_exts.get("1.3.6.1.4.1.3704.1.4")
        if not vcek_hwid or len(vcek_hwid) != 64:
            raise TeeVerifyError("TEE_E_VCEK_HWID", "VCEK missing 64-byte hwID OID 1.3.6.1.4.1.3704.1.4")
        if not isinstance(expected_chip_id, (bytes, bytearray)) or len(expected_chip_id) != 64:
            raise TeeVerifyError("TEE_E_VCEK_HWID", "expected_chip_id must be 64 bytes")
        if vcek_hwid != bytes(expected_chip_id):
            raise TeeVerifyError("TEE_E_VCEK_HWID", "VCEK hwID extension does not match SNP report chip_id")

        body_p = tdir / "snp_body.bin"
        sig_p = tdir / "snp_sig.der"
        body_p.write_bytes(signed_body)
        sig_p.write_bytes(der_sig)
        sp = subprocess.run(
            ["openssl", "dgst", "-sha384", "-verify", str(pub_p), "-signature", str(sig_p), str(body_p)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if sp.returncode != 0 or "Verified OK" not in sp.stdout:
            raise TeeVerifyError("TEE_E_SNP_SIG", f"SEV-SNP ECDSA P-384 signature verification failed: {sp.stdout.strip()} {sp.stderr.strip()}")

        return matched_gen, {
            "amd_generation": matched_gen,
            "vcek_product_name": product_name,
            "vcek_tcb_bound": True,
            "vcek_hwid_bound": True,
            "vcek_subject": subj_s.removeprefix("subject=").strip(),
            "vcek_issuer": iss_s.removeprefix("issuer=").strip(),
            "vcek_fingerprint_sha256": fpr_s.split("=", 1)[-1].replace(":", "").lower() if "=" in fpr_s else "",
        }


def extract_ak_pem_from_runtime_data(runtime_data: bytes) -> tuple[bytes, dict[str, object]]:
    """Derive the vTPM Attestation Key RSA-2048 public key directly from the SNP-bound HCL runtime data JSON."""
    rt_doc = _strict_json_loads(runtime_data)
    if not isinstance(rt_doc, dict):
        raise TeeVerifyError("TEE_E_RTDATA_JSON", "hcl_runtime_data is not a JSON object")
    keys = rt_doc.get("keys")
    if not isinstance(keys, list) or not keys:
        raise TeeVerifyError("TEE_E_RTDATA_KEYS", "hcl_runtime_data missing JWK keys list")
    ak_jwk = None
    for k in keys:
        if isinstance(k, dict) and k.get("kid") == "HCLAkPub":
            ak_jwk = k
            break
    if ak_jwk is None:
        raise TeeVerifyError("TEE_E_RTDATA_AK", "hcl_runtime_data missing HCLAkPub JWK entry")
    if ak_jwk.get("kty") != "RSA":
        raise TeeVerifyError("TEE_E_RTDATA_AK", f"unexpected HCLAkPub kty={ak_jwk.get('kty')!r}, expected 'RSA'")
    n_int = _b64url_uint(ak_jwk.get("n"), "HCLAkPub.n")
    e_int = _b64url_uint(ak_jwk.get("e"), "HCLAkPub.e")
    ak_pem, ak_spki_der = _rsa_jwk_to_spki(n_int, e_int)
    vm_cfg = rt_doc.get("vm-configuration") if isinstance(rt_doc.get("vm-configuration"), dict) else {}
    if vm_cfg.get("tpm-enabled") is not True or vm_cfg.get("secure-boot") is not True:
        raise TeeVerifyError(
            "TEE_E_VMCFG",
            f"HCL vm-configuration must enable both secure-boot and tpm-enabled (got {vm_cfg!r})",
        )
    return ak_pem, {
        "ak_rsa_bits": n_int.bit_length(),
        "ak_spki_sha256": hashlib.sha256(ak_spki_der).hexdigest(),
        "secure_boot": True,
        "tpm_enabled": True,
        "vm_unique_id_present": bool(vm_cfg.get("vmUniqueId")),
    }


def parse_and_verify_vtpm_quote(
    quote_msg: bytes,
    quote_sig: bytes,
    ak_pem: bytes,
    expected_binding_digest: bytes,
) -> dict[str, object]:
    """Parse TPM 2.0 `TPMS_ATTEST` + `TPMT_SIGNATURE`, enforce `extraData == expected_binding_digest`,
    and verify RSASSA-PKCS1-v1_5 SHA-256 signature with the SNP-bound HCL AK."""
    off = 0
    if len(quote_msg) < 6:
        raise TeeVerifyError("TEE_E_QUOTE_LEN", "TPMS_ATTEST message too short")
    magic, att_type = struct.unpack_from(">IH", quote_msg, off)
    off += 6
    if magic != TPM_GENERATED_VALUE:
        raise TeeVerifyError("TEE_E_QUOTE_MAGIC", f"invalid TPM magic 0x{magic:08x}")
    if att_type != TPM_ST_ATTEST_QUOTE:
        raise TeeVerifyError("TEE_E_QUOTE_TYPE", f"invalid TPM attest type 0x{att_type:04x}, expected 0x8018")

    # qualifiedSigner: TPM2B_NAME
    if off + 2 > len(quote_msg):
        raise TeeVerifyError("TEE_E_QUOTE_TRUNC", "truncated qualifiedSigner length")
    (qs_len,) = struct.unpack_from(">H", quote_msg, off)
    off += 2
    if off + qs_len > len(quote_msg):
        raise TeeVerifyError("TEE_E_QUOTE_TRUNC", "truncated qualifiedSigner")
    off += qs_len

    # extraData: TPM2B_DATA
    if off + 2 > len(quote_msg):
        raise TeeVerifyError("TEE_E_QUOTE_TRUNC", "truncated extraData length")
    (ed_len,) = struct.unpack_from(">H", quote_msg, off)
    off += 2
    if off + ed_len > len(quote_msg):
        raise TeeVerifyError("TEE_E_QUOTE_TRUNC", "truncated extraData")
    extra_data = quote_msg[off : off + ed_len]
    off += ed_len

    if extra_data != expected_binding_digest:
        raise TeeVerifyError(
            "TEE_E_BINDING_MISMATCH",
            f"vTPM quote extraData ({extra_data.hex()}) != expected binding_digest ({expected_binding_digest.hex()})",
        )

    # clockInfo (17B) + firmwareVersion (8B)
    if off + 25 > len(quote_msg):
        raise TeeVerifyError("TEE_E_QUOTE_TRUNC", "truncated clockInfo/firmwareVersion")
    off += 25

    # TPMS_QUOTE_INFO: TPML_PCR_SELECTION + TPM2B_DIGEST pcrDigest
    if off + 4 > len(quote_msg):
        raise TeeVerifyError("TEE_E_QUOTE_TRUNC", "truncated pcrSelect count")
    (pcr_cnt,) = struct.unpack_from(">I", quote_msg, off)
    off += 4
    if pcr_cnt == 0 or pcr_cnt > 16:
        raise TeeVerifyError("TEE_E_QUOTE_PCR", f"invalid pcrSelect count {pcr_cnt}")
    pcr_banks: list[dict[str, object]] = []
    for _ in range(pcr_cnt):
        if off + 3 > len(quote_msg):
            raise TeeVerifyError("TEE_E_QUOTE_TRUNC", "truncated TPMS_PCR_SELECTION")
        hash_alg, sz_sel = struct.unpack_from(">HB", quote_msg, off)
        off += 3
        if sz_sel == 0 or off + sz_sel > len(quote_msg):
            raise TeeVerifyError("TEE_E_QUOTE_TRUNC", "truncated pcrSelect mask")
        mask = quote_msg[off : off + sz_sel]
        off += sz_sel
        pcr_banks.append({"hash_alg_hex": f"0x{hash_alg:04x}", "pcr_mask_hex": mask.hex()})

    # Enforce exact witness profile PCR policy: single SHA-256 bank selecting PCRs 0..7 (ff0000).
    if len(pcr_banks) != 1 or pcr_banks[0]["hash_alg_hex"] != f"0x{TPM_ALG_SHA256:04x}" or pcr_banks[0]["pcr_mask_hex"] != EXPECTED_PCR_MASK.hex():
        raise TeeVerifyError(
            "TEE_E_QUOTE_PCR_POLICY",
            f"vTPM quote PCR selection {pcr_banks!r} does not match required SHA-256 PCR 0..7 policy (0x000b / ff0000)",
        )

    if off + 2 > len(quote_msg):
        raise TeeVerifyError("TEE_E_QUOTE_TRUNC", "truncated pcrDigest length")
    (pd_len,) = struct.unpack_from(">H", quote_msg, off)
    off += 2
    if pd_len != 32 or off + pd_len != len(quote_msg):
        raise TeeVerifyError("TEE_E_QUOTE_TAIL", f"invalid pcrDigest len ({pd_len}) or trailing bytes ({len(quote_msg) - off - pd_len})")
    pcr_digest = quote_msg[off : off + pd_len]

    # Parse TPMT_SIGNATURE
    if len(quote_sig) < 6:
        raise TeeVerifyError("TEE_E_QSIG_LEN", "TPMT_SIGNATURE too short")
    sig_alg, sig_hash, sig_len = struct.unpack_from(">HHH", quote_sig, 0)
    if sig_alg != TPM_ALG_RSASSA or sig_hash != TPM_ALG_SHA256:
        raise TeeVerifyError("TEE_E_QSIG_ALG", f"unsupported quote sigAlg=0x{sig_alg:04x} hashAlg=0x{sig_hash:04x}")
    if sig_len < 256 or 6 + sig_len != len(quote_sig):
        raise TeeVerifyError("TEE_E_QSIG_LEN", f"invalid RSA signature length {sig_len} vs {len(quote_sig) - 6}")
    raw_rsa_sig = quote_sig[6 : 6 + sig_len]

    with tempfile.TemporaryDirectory(prefix="vc_tee_quote_") as td:
        tdir = Path(td)
        ak_p = tdir / "ak.pem"
        msg_p = tdir / "quote.msg"
        sig_p = tdir / "quote.sig"
        ak_p.write_bytes(ak_pem)
        msg_p.write_bytes(quote_msg)
        sig_p.write_bytes(raw_rsa_sig)
        vp = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(ak_p), "-signature", str(sig_p), str(msg_p)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if vp.returncode != 0 or "Verified OK" not in vp.stdout:
            raise TeeVerifyError("TEE_E_QSIG_VERIFY", f"vTPM quote RSA-SHA256 verification failed: {vp.stdout.strip()} {vp.stderr.strip()}")

    return {
        "extra_data_sha256_hex": extra_data.hex(),
        "pcr_banks": pcr_banks,
        "pcr_policy_verified": True,
        "pcr_appraisal_scope": "pcr_bank_and_mask_verified_without_uefi_event_log",
        "pcr_digest_sha256": pcr_digest.hex(),
        "signature_alg": "rsassa-pkcs1v15-sha256",
        "signature_bytes": sig_len,
    }


def verify_tee_bundle(
    bundle: dict[str, object],
    *,
    trust_dir: Path = TRUST_DIR,
    expected_binary_sha256: str | None = None,
    expected_kit_sha256: str | None = None,
    allowed_measurements_sha384: frozenset[str] = PINNED_HCL_LAUNCH_MEASUREMENTS_SHA384,
) -> dict[str, object]:
    if not isinstance(bundle, dict) or bundle.get("schema") != BUNDLE_SCHEMA:
        raise TeeVerifyError("TEE_E_SCHEMA", f"unexpected bundle schema {bundle.get('schema')!r}")
    pinned_chains = _load_pinned_amd_chains(trust_dir)

    binary_sha256 = str(bundle.get("binary_sha256") or "")
    kit_sha256 = str(bundle.get("kit_sha256") or "")
    receipt_json_str = bundle.get("receipt_canonical_json")
    if not isinstance(receipt_json_str, str) or not receipt_json_str:
        raise TeeVerifyError("TEE_E_RECEIPT", "missing receipt_canonical_json")
    receipt_sha256 = hashlib.sha256(receipt_json_str.encode("utf-8")).hexdigest()
    if bundle.get("receipt_sha256") != receipt_sha256:
        raise TeeVerifyError("TEE_E_RECEIPT_HASH", "receipt_sha256 does not match SHA-256(receipt_canonical_json)")
    if expected_binary_sha256 is not None and binary_sha256 != expected_binary_sha256:
        raise TeeVerifyError("TEE_E_BIN_MISMATCH", f"binary_sha256 {binary_sha256} != expected {expected_binary_sha256}")
    if expected_kit_sha256 is not None and kit_sha256 != expected_kit_sha256:
        raise TeeVerifyError("TEE_E_KIT_MISMATCH", f"kit_sha256 {kit_sha256} != expected {expected_kit_sha256}")

    binding_digest = compute_binding_digest(binary_sha256, receipt_sha256)
    if bundle.get("binding_digest_sha256") != binding_digest.hex():
        raise TeeVerifyError("TEE_E_BINDING_FIELD", "binding_digest_sha256 mismatch")

    hcl_bytes = _b64d(bundle.get("hcl_report_b64"), "hcl_report_b64")
    vcek_pem = _b64d(bundle.get("vcek_cert_pem_b64"), "vcek_cert_pem_b64")
    quote_msg = _b64d(bundle.get("vtpm_quote_msg_b64"), "vtpm_quote_msg_b64")
    quote_sig = _b64d(bundle.get("vtpm_quote_sig_b64"), "vtpm_quote_sig_b64")

    snp_report, runtime_data, hcl_meta = parse_hcl_report(hcl_bytes)
    signed_body, der_sig, snp_meta = parse_and_check_snp_report(snp_report, runtime_data)
    chip_id_raw = snp_meta.pop("_chip_id_raw")
    rep_tcb_tuple = snp_meta.pop("_reported_tcb_tuple")
    amd_gen, vcek_meta = verify_vcek_and_snp_signature(
        vcek_pem,
        signed_body,
        der_sig,
        pinned_chains,
        expected_chip_id=chip_id_raw,
        expected_tcb_tuple=rep_tcb_tuple,
    )
    if str(snp_meta["measurement_sha384"]) not in allowed_measurements_sha384:
        raise TeeVerifyError(
            "TEE_E_SNP_MEASUREMENT",
            f"SEV-SNP launch measurement {snp_meta['measurement_sha384']} is not in pinned Azure HCL allowlist",
        )
    snp_meta["launch_measurement_pinned"] = True
    ak_pem, ak_meta = extract_ak_pem_from_runtime_data(runtime_data)
    quote_meta = parse_and_verify_vtpm_quote(quote_msg, quote_sig, ak_pem, binding_digest)

    # Also validate that receipt_canonical_json is valid strict JSON with abi_version == 500
    # and agrees with every top-level digest and human-auditor boundary invariant.
    rec_obj = _strict_json_loads(receipt_json_str.encode("utf-8"))
    if (
        not isinstance(rec_obj, dict)
        or type(rec_obj.get("abi_version")) is not int
        or rec_obj.get("abi_version") != 500
        or rec_obj.get("smoke_v5_passed") is not True
        or rec_obj.get("repro_two_dir_identical") is not True
        or rec_obj.get("binary_sha256") != binary_sha256
        or rec_obj.get("kit_sha256") != kit_sha256
        or rec_obj.get("human_auditor_decision") is not None
        or rec_obj.get("is_human_approval") is not False
    ):
        raise TeeVerifyError("TEE_E_RECEIPT_CONTENT", "TEE receipt failed ABI/digest/human-boundary content check")

    return {
        "verified": True,
        "schema": BUNDLE_SCHEMA,
        "amd_generation": amd_gen,
        "kit_sha256": kit_sha256,
        "binary_sha256": binary_sha256,
        "receipt_sha256": receipt_sha256,
        "binding_digest_sha256": binding_digest.hex(),
        "hcl": hcl_meta,
        "snp": snp_meta,
        "vcek": vcek_meta,
        "ak": ak_meta,
        "vtpm_quote": quote_meta,
    }


def _generate_self_signed_p384_pem() -> bytes:
    with tempfile.TemporaryDirectory(prefix="vc_nc38_") as td:
        tdir = Path(td)
        key_p = tdir / "k.pem"
        crt_p = tdir / "c.pem"
        subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(key_p)], check=True, capture_output=True)
        subprocess.run(
            ["openssl", "req", "-new", "-x509", "-key", str(key_p), "-out", str(crt_p), "-days", "1", "-subj", "/CN=SEV-VCEK/O=FakeAMD"],
            check=True, capture_output=True,
        )
        return crt_p.read_bytes()


def run_negative_controls(bundle: dict[str, object], trust_dir: Path = TRUST_DIR) -> dict[str, dict[str, object]]:
    """Run tamper negative controls NC-36..NC-40 against a real verified TEE bundle; ALL 5 MUST FAIL CLOSED."""
    # First confirm the unmutated bundle verifies cleanly!
    verify_tee_bundle(bundle, trust_dir=trust_dir)

    results: dict[str, dict[str, object]] = {}

    def _expect_fail(nc_id: str, expected_codes: set[str], mutated: dict[str, object]) -> None:
        try:
            verify_tee_bundle(mutated, trust_dir=trust_dir)
        except TeeVerifyError as exc:
            ok = exc.code in expected_codes
            results[nc_id] = {"refused": True, "error_code": exc.code, "expected_codes": sorted(expected_codes), "passed": ok}
            if not ok:
                raise TeeVerifyError("TEE_E_NC_WRONG_CODE", f"{nc_id} failed with {exc.code}, expected one of {sorted(expected_codes)}")
            return
        raise TeeVerifyError("TEE_E_NC_BYPASS", f"{nc_id} was NOT refused (fail-open bug!)")

    # NC-36: Flip 1 bit in SEV-SNP measurement inside report body (ECDSA P-384 signature MUST fail)
    b36 = copy.deepcopy(bundle)
    hcl36 = bytearray(_b64d(b36["hcl_report_b64"], "hcl"))
    hcl36[HCL_HEADER_SIZE + 0x090] ^= 0x01
    b36["hcl_report_b64"] = base64.b64encode(bytes(hcl36)).decode("ascii")
    _expect_fail("NC-36", {"TEE_E_SNP_SIG"}, b36)

    # NC-37: Flip 1 bit in HCL runtime_data JSON (SNP report_data[:32] hash binding MUST fail)
    b37 = copy.deepcopy(bundle)
    hcl37 = bytearray(_b64d(b37["hcl_report_b64"], "hcl"))
    hcl37[HCL_HEADER_SIZE + SNP_REPORT_SIZE + HCL_VAR_HEADER_SIZE + 2] ^= 0x20
    b37["hcl_report_b64"] = base64.b64encode(bytes(hcl37)).decode("ascii")
    _expect_fail("NC-37", {"TEE_E_RTDATA_HASH"}, b37)

    # NC-38: Replace VCEK with an untrusted self-signed P-384 cert (AMD ARK->ASK X.509 verify MUST fail)
    b38 = copy.deepcopy(bundle)
    b38["vcek_cert_pem_b64"] = base64.b64encode(_generate_self_signed_p384_pem()).decode("ascii")
    _expect_fail("NC-38", {"TEE_E_VCEK_CHAIN"}, b38)

    # NC-39: Swap binary_sha256 (with recomputed binding_digest field) so vTPM quote extraData mismatches
    b39 = copy.deepcopy(bundle)
    fake_bin = ("0" if b39["binary_sha256"][0] != "0" else "1") + str(b39["binary_sha256"])[1:]
    b39["binary_sha256"] = fake_bin
    b39["binding_digest_sha256"] = compute_binding_digest(fake_bin, str(b39["receipt_sha256"])).hex()
    _expect_fail("NC-39", {"TEE_E_BINDING_MISMATCH"}, b39)

    # NC-40: Set SEV-SNP policy DEBUG bit (bit 19) AND separately tamper 1 bit in vTPM quote signature
    b40a = copy.deepcopy(bundle)
    hcl40 = bytearray(_b64d(b40a["hcl_report_b64"], "hcl"))
    (pol,) = struct.unpack_from("<Q", hcl40, HCL_HEADER_SIZE + 0x008)
    struct.pack_into("<Q", hcl40, HCL_HEADER_SIZE + 0x008, pol | SNP_POLICY_DEBUG_BIT)
    b40a["hcl_report_b64"] = base64.b64encode(bytes(hcl40)).decode("ascii")
    _expect_fail("NC-40a_debug_policy", {"TEE_E_SNP_DEBUG_POLICY"}, b40a)

    b40b = copy.deepcopy(bundle)
    qsig40 = bytearray(_b64d(b40b["vtpm_quote_sig_b64"], "qsig"))
    qsig40[-1] ^= 0x01
    b40b["vtpm_quote_sig_b64"] = base64.b64encode(bytes(qsig40)).decode("ascii")
    _expect_fail("NC-40b_vtpm_sig", {"TEE_E_QSIG_VERIFY"}, b40b)

    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Offline cryptographic verifier for Azure SEV-SNP + vTPM TEE witness bundles.")
    ap.add_argument("bundle", help="Path to tee-witness-bundle.json")
    ap.add_argument("--trust-dir", default=str(TRUST_DIR), help="Directory containing pinned AMD Milan/Genoa chains")
    ap.add_argument("--expected-binary-sha256", help="Require exact libvericull_core_v5.so SHA-256")
    ap.add_argument("--expected-kit-sha256", help="Require exact vericull-v5-repro-kit.tar.gz SHA-256")
    ap.add_argument("--self-test-nc", action="store_true", help="Also execute tamper negative controls NC-36..NC-40")
    args = ap.parse_args(argv)

    raw = Path(args.bundle).read_bytes()
    doc = _strict_json_loads(raw)
    if not isinstance(doc, dict):
        raise TeeVerifyError("TEE_E_JSON", "bundle root must be a JSON object")
    res = verify_tee_bundle(
        doc,
        trust_dir=Path(args.trust_dir).resolve(),
        expected_binary_sha256=args.expected_binary_sha256,
        expected_kit_sha256=args.expected_kit_sha256,
    )
    if args.self_test_nc:
        res["negative_controls"] = run_negative_controls(doc, trust_dir=Path(args.trust_dir).resolve())
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except TeeVerifyError as exc:
        sys.stderr.write(f"FAIL-CLOSED: {exc}\n")
        raise SystemExit(1)
