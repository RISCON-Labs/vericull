#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
run_phase19_supply_chain_tee.py — Phase 19 Supply Chain (SLSA v1.0), 2-Builder Reproducibility,
AMD SEV-SNP CVM TEE Remote Attestation, and Triple Transparency Anchor Orchestrator & Offline Verifier
(LIM-03 & LIM-06).

Modes:
  --write           Stage verified Phase 19 evidence artifacts from build/phase19 into
                    public/audit/phase19/ and write public/audit/phase19-supply-chain-tee-report.json.
  --verify          Independently verify ALL committed Phase 19 cryptographic artifacts offline:
                      1. Deterministic v5 repro kit rebuild == SLSA-attested & TEE-attested kit_sha256
                      2. Offline Sigstore Fulcio OIDC + Rekor SLSA Provenance v1.0 bundle verification
                         (DSSE PAE sig, Fulcio OIDC SAN/Issuer/github-hosted extensions, Rekor SET,
                          RFC 6962 inclusion proof, Signed Note checkpoint) + tamper negative control
                      3. 2-Builder bit-identical ELF match: GitHub Actions ubuntu-22.04 == Azure CVM ubuntu-22.04
                      4. Deterministic Worker dry-run bundle parity (wrangler.example.json, zero private IDs)
                      5. Offline AMD SEV-SNP + HCL + vTPM Quote verification + NC-36..NC-40 tamper controls
                      6. Offline Triple Transparency Anchors (Rekor + FreeTSA + DigiCert + RISCON 실록) + NC-TR-01..06
                      7. All 42 baseline Merkle leaves vs 32a17f4 untouched (0-line diff)
  --cleanup-verify  Also query Azure Resource Manager and assert 0 leftover `rg-vericull*` groups.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

SITE = Path(__file__).resolve().parent.parent
TOOLS_DIR = SITE / "tools"
CONF_DIR = SITE / "clouds" / "confidential"
BUILD_P19 = SITE / "build" / "phase19"
AUDIT_P19 = SITE / "public" / "audit" / "phase19"
REPORT_PATH = SITE / "public" / "audit" / "phase19-supply-chain-tee-report.json"

sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(CONF_DIR))
import build_v5_release as B5  # noqa: E402
import verify_transparency_anchors as VTA  # noqa: E402
import verify_tee_quote as VTQ  # noqa: E402

REPORT_SCHEMA = "vericull.phase19-supply-chain-tee.v1"
EXPECTED_REPO_URL = "https://github.com/RISCON-Labs/vericull"
EXPECTED_WORKFLOW_PATH = ".github/workflows/slsa-release.yml"
EXPECTED_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
DEFAULT_RELEASE_REF = "refs/heads/main"
ALLOWED_RELEASE_REF_RE = re.compile(r"^refs/(?:heads/main|tags/v5\.[0-9A-Za-z._+-]+)$")
BASELINE_MERKLE_COMMIT = "32a17f4"
BASELINE_V400_MERKLE_ROOT = "bc6d65cfa98967d7d2add7af202083d4959c199dfebf4f8b74b58a525175e79c"
BASELINE_MERKLE_ROOT = "f661034f76964a17d534b67038d4b103a4f102aeff9009fb66a2c24b2de6bb62"
BASELINE_REDACTED_METADATA_LEAVES = frozenset({"docs/audit/integration-contract.json"})
DARWIN_REFERENCE = SITE / "release" / "phase19-darwin-toolchain.json"
# An unsigned checkout consistency pin. The dylib digest still comes from the signed anchor.
DARWIN_REFERENCE_SHA256 = "1bdf7bee5819bcc88919ec69d0d690dd76262048c1b7b12902d36a4152a09167"


class Phase19Error(RuntimeError):
    """Fail-closed Phase 19 verification error."""


def _darwin_reference() -> dict[str, str]:
    if not DARWIN_REFERENCE.is_file() or DARWIN_REFERENCE.is_symlink():
        raise Phase19Error("missing or nonregular Darwin reference toolchain file")
    raw = DARWIN_REFERENCE.read_bytes()
    if B5.sha256_bytes(raw) != DARWIN_REFERENCE_SHA256:
        raise Phase19Error("Darwin reference toolchain file SHA-256 mismatch")
    return json.loads(raw)


def _darwin_toolchain(reference_cc: str) -> dict[str, str]:
    env = B5._clean_build_env("cc")

    def probe(*args: str) -> str:
        try:
            p = subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               check=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Phase19Error(f"Darwin toolchain probe failed ({Path(args[0]).name})") from exc
        return p.stdout.strip()

    cc = probe("cc", "--version").splitlines()
    if not cc:
        raise Phase19Error("Darwin compiler returned no version")
    # A different compiler version establishes a mismatch by itself. An older
    # Apple driver need not understand the reference driver's diagnostic format.
    if cc[0] != reference_cc:
        if cc[0].startswith("Apple clang version "):
            valid = re.fullmatch(r"Apple clang version \d+(?:\.\d+)+ \(clang-[\w.-]+\)", cc[0])
        else:
            valid = re.search(r"\b(?:clang|gcc|cc|icx)\b.*\b\d+\.\d+", cc[0], re.IGNORECASE)
        if not valid:
            raise Phase19Error("unrecognized Darwin compiler version output")
        return {"cc": cc[0]}
    trace = probe("cc", "-###", "-dynamiclib", "-x", "c", "/dev/null", "-o", "/dev/null")
    try:
        # Read the actual driver's linker path, target and sysroot. A bare 'ld'
        # or 'xcrun --sdk macosx' could identify tools other than those used.
        link, = [shlex.split(line) for line in trace.splitlines() if '"-dylib"' in line]
        sdk = link[link.index("-syslibroot") + 1]
        target = link.index("-platform_version")
        if link[target + 1] != "macos":
            raise ValueError("expected a macOS linker target")
        arch = link[link.index("-arch") + 1]
        macos_min = link[target + 2]
    except (ValueError, IndexError) as exc:
        raise Phase19Error("cannot identify the Darwin compiler's linker command") from exc
    # Apple's ld/ld64 report a project identifier. LLVM LLD reports its
    # release on --version, even when -v by itself requires other arguments.
    for flag in ("-v", "--version"):
        try:
            banner = probe(link[0], flag)
        except Phase19Error:
            if flag == "--version":
                raise
            continue
        linker = re.search(r"^@\(#\)PROGRAM:(?:ld|ld64|ld_classic)\s+PROJECT:((?:ld|ld64|dyld)-\d[\w.-]*)\s*$",
                           banner, re.MULTILINE)
        if not linker:
            linker = re.search(r"^(?:[\w.-]+ )?(LLD \d+(?:\.\d+)+[\w.-]*)\b", banner, re.MULTILINE)
        if linker:
            break
    else:
        raise Phase19Error("cannot identify the Darwin linker version")
    version = probe("xcrun", "--sdk", sdk, "--show-sdk-version")
    build = probe("xcrun", "--sdk", sdk, "--show-sdk-build-version")
    if not re.fullmatch(r"\d+(?:\.\d+)+", version) or not re.fullmatch(r"\d+[A-Z]\w+", build):
        raise Phase19Error("cannot identify the Darwin SDK version/build")
    return {"cc": cc[0], "linker": linker[1], "arch": arch, "macos_min": macos_min,
            "sdk_version": version, "sdk_build": build}


def _darwin_repro(kit: bytes, anchor: str, status_file: Path | None) -> str:
    def emit(status: str, message: str, **details: object) -> str:
        print(f"Darwin byte reproduction: {message}", file=sys.stderr)
        print(json.dumps({"darwin-repro": status, **details}, sort_keys=True), file=sys.stderr)
        if status_file is not None:
            try:
                with status_file.open("x", encoding="ascii") as out:
                    out.write(status + "\n")
            except OSError as exc:
                raise Phase19Error("cannot create fresh Darwin status file") from exc
        return status

    ref = _darwin_reference()
    if platform.system() != "Darwin":
        return emit("not-applicable", "requires a Darwin host.")
    observed = _darwin_toolchain(ref["cc"])
    # The build checks both directories, smoke, symbols and linked libraries even
    # when the local toolchain differs. Only the final signed byte comparison varies.
    _, rebuilt, _ = B5.build_and_verify_native_v5(kit, "cc")
    digest = B5.sha256_bytes(rebuilt)
    differences = {k: {"expected": ref[k], "observed": v} for k, v in observed.items() if v != ref[k]}
    if differences:
        why = ", ".join(f"{k}={d['observed']} (reference {d['expected']})" for k, d in differences.items())
        return emit("not-compared", f"unverified; signed digest not compared: {why}.",
                    verified=False, differences=differences, rebuilt_sha256=digest)
    if digest != anchor:
        emit("failed", f"reference toolchain SHA-256 {digest} differs from signed {anchor}.",
             verified=False, rebuilt_sha256=digest, anchored_sha256=anchor)
        raise Phase19Error("local rebuilt Darwin dylib SHA-256 differs from the signed anchor")
    return emit("verified", f"reference toolchain SHA-256 matches {anchor}.",
                verified=True, rebuilt_sha256=digest)


def _validate_release_ref(expected_ref: str) -> str:
    if (
        not isinstance(expected_ref, str)
        or not ALLOWED_RELEASE_REF_RE.fullmatch(expected_ref)
        or ".." in expected_ref
        or expected_ref.endswith(".")
        or expected_ref.endswith(".lock")
    ):
        raise Phase19Error(
            f"unsupported SLSA release ref {expected_ref!r}; allowed refs/heads/main or valid refs/tags/v5.*"
        )
    return expected_ref


def _parse_nonneg_int_strict(val: object, label: str) -> int:
    if type(val) is int:
        if val < 0:
            raise Phase19Error(f"negative integer in {label}: {val}")
        return val
    if isinstance(val, str) and re.fullmatch(r"[0-9]+", val):
        return int(val)
    raise Phase19Error(f"invalid non-negative integer in {label}: {val!r}")


def _der_read_tlv(buf: bytes, off: int) -> tuple[int, bytes, int]:
    """Read one canonical ASN.1 DER TLV element, rejecting indefinite & non-minimal lengths."""
    if off >= len(buf):
        raise Phase19Error("truncated ASN.1 DER tag")
    tag = buf[off]
    off += 1
    if off >= len(buf):
        raise Phase19Error("truncated ASN.1 DER length")
    first = buf[off]
    off += 1
    if first < 0x80:
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 4 or off + nbytes > len(buf):
            raise Phase19Error("invalid ASN.1 DER long-form length")
        if buf[off] == 0x00:
            raise Phase19Error("non-minimal ASN.1 DER length (leading zero byte)")
        length = int.from_bytes(buf[off : off + nbytes], "big")
        if length < 0x80:
            raise Phase19Error(f"non-canonical long-form DER length for short value {length}")
        off += nbytes
    end = off + length
    if end > len(buf):
        raise Phase19Error("ASN.1 DER value exceeds buffer")
    return tag, buf[off:end], end


def _der_decode_oid(raw: bytes) -> str:
    """Decode an ASN.1 DER OBJECT IDENTIFIER per X.690 §8.19 (base-128 from first subidentifier,
    rejecting non-minimal leading 0x80 octets)."""
    if not raw:
        raise Phase19Error("empty ASN.1 OID")
    subs: list[int] = []
    i = 0
    while i < len(raw):
        if raw[i] == 0x80:
            raise Phase19Error("non-minimal ASN.1 OID subidentifier (leading 0x80)")
        val = 0
        while True:
            if i >= len(raw):
                raise Phase19Error("truncated ASN.1 OID subidentifier")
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


def _extract_x509_extensions(cert_der: bytes) -> dict[str, tuple[bool, bytes]]:
    """Parse X.509 v3 DER extensions strictly into {oid: (critical, extnValue_bytes)}."""
    tag, cert_seq, end = _der_read_tlv(cert_der, 0)
    if tag != 0x30 or end != len(cert_der):
        raise Phase19Error("X.509 cert is not a single DER SEQUENCE")
    tbs_tag, tbs_seq, _ = _der_read_tlv(cert_seq, 0)
    if tbs_tag != 0x30:
        raise Phase19Error("X.509 TBSCertificate is not a SEQUENCE")
    off = 0
    exts_wrap = None
    while off < len(tbs_seq):
        ftag, fval, off = _der_read_tlv(tbs_seq, off)
        if ftag == 0xA3:
            exts_wrap = fval
            break
    if exts_wrap is None:
        raise Phase19Error("X.509 cert missing [3] extensions")
    seq_tag, exts_seq, seq_end = _der_read_tlv(exts_wrap, 0)
    if seq_tag != 0x30 or seq_end != len(exts_wrap):
        raise Phase19Error("X.509 extensions wrapper is not a SEQUENCE")
    out: dict[str, tuple[bool, bytes]] = {}
    eoff = 0
    while eoff < len(exts_seq):
        etag, eval_b, eoff = _der_read_tlv(exts_seq, eoff)
        if etag != 0x30:
            raise Phase19Error("malformed X.509 Extension element")
        ioff = 0
        oid_tag, oid_raw, ioff = _der_read_tlv(eval_b, ioff)
        if oid_tag != 0x06:
            raise Phase19Error("X.509 Extension missing OID")
        oid = _der_decode_oid(oid_raw)
        critical = False
        nt, nv, ioff = _der_read_tlv(eval_b, ioff)
        if nt == 0x01:
            if len(nv) != 1:
                raise Phase19Error("malformed X.509 critical BOOLEAN")
            critical = nv[0] != 0
            nt, nv, ioff = _der_read_tlv(eval_b, ioff)
        if nt != 0x04 or ioff != len(eval_b):
            raise Phase19Error(f"X.509 Extension {oid} missing OCTET STRING extnValue")
        if oid in out:
            raise Phase19Error(f"duplicate X.509 Extension OID {oid}")
        out[oid] = (critical, nv)
    return out


def _der_utf8_ext(exts: dict[str, tuple[bool, bytes]], oid: str) -> str:
    if oid not in exts:
        raise Phase19Error(f"Fulcio cert missing required extension OID {oid}")
    _, raw = exts[oid]
    tag, val, end = _der_read_tlv(raw, 0)
    if tag != 0x0C or end != len(raw):
        raise Phase19Error(f"Fulcio extension OID {oid} is not a DER UTF8String")
    return val.decode("utf-8")


def _der_san_uris(exts: dict[str, tuple[bool, bytes]]) -> list[str]:
    if "2.5.29.17" not in exts:
        raise Phase19Error("Fulcio cert missing Subject Alternative Name extension (2.5.29.17)")
    _, raw = exts["2.5.29.17"]
    tag, seq, end = _der_read_tlv(raw, 0)
    if tag != 0x30 or end != len(raw):
        raise Phase19Error("SAN extension is not a DER SEQUENCE")
    uris: list[str] = []
    off = 0
    while off < len(seq):
        gtag, gval, off = _der_read_tlv(seq, off)
        if gtag == 0x86:
            uris.append(gval.decode("ascii"))
    return uris


def _der_eku_oids(exts: dict[str, tuple[bool, bytes]]) -> set[str]:
    if "2.5.29.37" not in exts:
        raise Phase19Error("Fulcio cert missing Extended Key Usage extension (2.5.29.37)")
    _, raw = exts["2.5.29.37"]
    tag, seq, end = _der_read_tlv(raw, 0)
    if tag != 0x30 or end != len(raw):
        raise Phase19Error("EKU extension is not a DER SEQUENCE")
    oids: set[str] = set()
    off = 0
    while off < len(seq):
        otag, oval, off = _der_read_tlv(seq, off)
        if otag != 0x06:
            raise Phase19Error("EKU element is not an OID")
        oids.add(_der_decode_oid(oval))
    return oids


def _verify_fulcio_chain_openssl(
    cert_der: bytes,
    integrated_time: int,
    fulcio_root_path: Path,
    fulcio_inter_path: Path,
) -> bytes:
    """Verify Fulcio leaf X.509 certificate chain against pinned Fulcio Root -> Intermediate CA
    at Rekor `integrated_time`. Returns leaf SPKI PEM bytes or raises `Phase19Error('FULCIO_CHAIN_ERROR: ...')`."""
    with tempfile.TemporaryDirectory(prefix="vc_fulcio_ch_") as td:
        tdir = Path(td)
        cert_der_p = tdir / "fulcio.der"
        cert_pem_p = tdir / "fulcio.pem"
        cert_der_p.write_bytes(cert_der)
        to_pem = subprocess.run(
            ["openssl", "x509", "-inform", "DER", "-in", str(cert_der_p), "-outform", "PEM", "-out", str(cert_pem_p)],
            capture_output=True, text=True, timeout=15,
        )
        if to_pem.returncode != 0:
            raise Phase19Error(f"FULCIO_CHAIN_ERROR: failed to parse leaf DER cert: {to_pem.stderr.strip()}")
        ch_v = subprocess.run(
            [
                "openssl", "verify", "-no-CApath", "-no-CAstore",
                "-purpose", "any", "-attime", str(integrated_time),
                "-CAfile", str(fulcio_root_path),
                "-untrusted", str(fulcio_inter_path),
                str(cert_pem_p),
            ],
            capture_output=True, text=True, timeout=15,
        )
        if ch_v.returncode != 0 or f"{cert_pem_p}: OK" not in ch_v.stdout:
            raise Phase19Error(f"FULCIO_CHAIN_ERROR: X.509 chain verification failed: {ch_v.stdout.strip()} {ch_v.stderr.strip()}")
        pub_out = subprocess.run(
            ["openssl", "x509", "-in", str(cert_pem_p), "-pubkey", "-noout"],
            capture_output=True, timeout=15,
        )
        if pub_out.returncode != 0 or b"-----BEGIN PUBLIC KEY-----" not in pub_out.stdout:
            raise Phase19Error("FULCIO_CHAIN_ERROR: failed to extract Fulcio leaf public key")
        return pub_out.stdout


def _verify_sigstore_slsa_bundle_offline(
    bundle_path: Path,
    *,
    expected_subject_name: str,
    expected_subject_sha256: str,
    rekor_pub_path: Path,
    fulcio_root_path: Path,
    fulcio_inter_path: Path,
    expected_ref: str = DEFAULT_RELEASE_REF,
) -> dict[str, object]:
    """Verify a Sigstore v0.3 bundle containing a keyless GitHub Actions OIDC SLSA Provenance v1.0
    DSSE attestation completely offline using only stdlib + openssl + pinned Fulcio Root/Intermediate
    CAs + pinned Rekor P-256 public key."""
    ref = _validate_release_ref(expected_ref)
    expected_san_uri = f"{EXPECTED_REPO_URL}/{EXPECTED_WORKFLOW_PATH}@{ref}"
    expected_dep_uri = f"git+{EXPECTED_REPO_URL}@{ref}"

    doc = VTA._strict_json_loads(bundle_path.read_bytes())
    if not isinstance(doc, dict):
        raise Phase19Error(f"SLSA bundle {bundle_path.name} is not a JSON object")
    if doc.get("mediaType") != "application/vnd.dev.sigstore.bundle.v0.3+json":
        raise Phase19Error(f"unexpected Sigstore bundle mediaType: {doc.get('mediaType')!r}")

    # 1. Inspect & verify DSSE envelope + in-toto SLSA v1.0 statement
    dsse = doc.get("dsseEnvelope")
    if not isinstance(dsse, dict) or dsse.get("payloadType") != "application/vnd.in-toto+json":
        raise Phase19Error(f"SLSA bundle {bundle_path.name} missing in-toto dsseEnvelope")
    payload_bytes = base64.b64decode(str(dsse.get("payload") or ""), validate=True)
    stmt = VTA._strict_json_loads(payload_bytes)
    if not isinstance(stmt, dict):
        raise Phase19Error("in-toto statement is not an object")
    if stmt.get("_type") not in ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1"):
        raise Phase19Error(f"unexpected in-toto _type {stmt.get('_type')!r}")
    if stmt.get("predicateType") != "https://slsa.dev/provenance/v1":
        raise Phase19Error(f"unexpected predicateType {stmt.get('predicateType')!r}")

    subjects = stmt.get("subject")
    if not isinstance(subjects, list) or not subjects:
        raise Phase19Error("in-toto statement missing subject")
    matched_subj = [
        s for s in subjects
        if isinstance(s, dict)
        and s.get("name") == expected_subject_name
        and isinstance(s.get("digest"), dict)
        and s["digest"].get("sha256") == expected_subject_sha256
    ]
    if len(matched_subj) != 1:
        raise Phase19Error(
            f"SLSA subject mismatch in {bundle_path.name}: expected {expected_subject_name}:{expected_subject_sha256}, got {subjects!r}"
        )

    pred = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
    bdef = pred.get("buildDefinition") if isinstance(pred.get("buildDefinition"), dict) else {}
    if bdef.get("buildType") != "https://actions.github.io/buildtypes/workflow/v1":
        raise Phase19Error(f"unexpected SLSA buildType {bdef.get('buildType')!r}")
    wf = ((bdef.get("externalParameters") or {}).get("workflow") or {}) if isinstance(bdef.get("externalParameters"), dict) else {}
    if wf.get("repository") != EXPECTED_REPO_URL or wf.get("path") != EXPECTED_WORKFLOW_PATH or wf.get("ref") != ref:
        raise Phase19Error(f"unexpected SLSA workflow {wf!r} (expected ref {ref!r})")
    deps = bdef.get("resolvedDependencies") or []
    git_commit = ""
    dep_uri = ""
    if isinstance(deps, list) and deps and isinstance(deps[0], dict):
        git_commit = str((deps[0].get("digest") or {}).get("gitCommit") or "")
        dep_uri = str(deps[0].get("uri") or "")
    if dep_uri != expected_dep_uri:
        raise Phase19Error(f"unexpected SLSA resolvedDependencies[0].uri {dep_uri!r} != {expected_dep_uri!r}")
    if not re.fullmatch(r"[0-9a-f]{40}", git_commit):
        raise Phase19Error(f"invalid SLSA gitCommit {git_commit!r}")
    invocation_id = str(((pred.get("runDetails") or {}).get("metadata") or {}).get("invocationId") or "")
    if not invocation_id.startswith(f"{EXPECTED_REPO_URL}/actions/runs/"):
        raise Phase19Error(f"invalid SLSA invocationId {invocation_id!r}")

    # 2. Extract Rekor log entry metadata (needed for Fulcio -attime integratedTime verification!)
    vm = doc.get("verificationMaterial") if isinstance(doc.get("verificationMaterial"), dict) else {}
    tlogs = vm.get("tlogEntries")
    if not isinstance(tlogs, list) or not tlogs or not isinstance(tlogs[0], dict):
        raise Phase19Error("SLSA Sigstore bundle missing tlogEntries")
    tle = tlogs[0]
    body_b64 = tle.get("canonicalizedBody")
    if not isinstance(body_b64, str) or not body_b64:
        raise Phase19Error("SLSA tlog entry missing canonicalizedBody")
    body_bytes = base64.b64decode(body_b64, validate=True)
    if body_b64 != base64.b64encode(body_bytes).decode("ascii"):
        raise Phase19Error("SLSA tlog canonicalizedBody is not canonical base64")
    log_index = _parse_nonneg_int_strict(tle.get("logIndex"), "tlog.logIndex")
    integrated_time = _parse_nonneg_int_strict(tle.get("integratedTime"), "tlog.integratedTime")
    if integrated_time <= 0:
        raise Phase19Error("SLSA tlog integratedTime must be positive")
    log_id_bytes = base64.b64decode(str((tle.get("logId") or {}).get("keyId") or ""), validate=True)
    log_id_hex = log_id_bytes.hex()
    rekor_spki_der = VTA._spki_der_from_pem(rekor_pub_path.read_bytes())
    expected_log_id = hashlib.sha256(rekor_spki_der).hexdigest()
    if log_id_hex != expected_log_id:
        raise Phase19Error(f"SLSA tlog logId {log_id_hex} != pinned Rekor {expected_log_id}")

    # 3. Verify embedded Public Rekor transparency log entry (SET + RFC 6962 inclusion + Signed Note checkpoint)
    set_sig = base64.b64decode(str((tle.get("inclusionPromise") or {}).get("signedEntryTimestamp") or ""), validate=True)
    set_payload = json.dumps(
        {"body": body_b64, "integratedTime": integrated_time, "logID": log_id_hex, "logIndex": log_index},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    with tempfile.TemporaryDirectory(prefix="vc_slsa_set_") as td:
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
            raise Phase19Error(f"SLSA Rekor SET failed: {vp.stdout} {vp.stderr}")

    inc = tle.get("inclusionProof")
    if not isinstance(inc, dict):
        raise Phase19Error("SLSA tlog entry missing inclusionProof")
    tree_size = _parse_nonneg_int_strict(inc.get("treeSize"), "inclusionProof.treeSize")
    inc_log_index = _parse_nonneg_int_strict(inc.get("logIndex"), "inclusionProof.logIndex")
    if inc_log_index >= tree_size or inc_log_index > log_index:
        raise Phase19Error(f"SLSA tlog invalid sharded logIndex={inc_log_index} / treeSize={tree_size} / global={log_index}")
    root_hex = base64.b64decode(str(inc.get("rootHash") or ""), validate=True).hex()
    hashes_hex = [base64.b64decode(str(h), validate=True).hex() for h in (inc.get("hashes") or [])]
    VTA._verify_rfc6962_inclusion(body_bytes, inc_log_index, tree_size, hashes_hex, root_hex)
    cp_env = (inc.get("checkpoint") or {}).get("envelope") if isinstance(inc.get("checkpoint"), dict) else ""
    VTA._verify_signed_note_checkpoint(str(cp_env or ""), rekor_pub_path, tree_size, root_hex, log_id_hex)

    # 4. Verify Fulcio OIDC leaf X.509 certificate chain FIRST (never trust extensions of an
    #    unauthenticated cert!), then validate exact ASN.1 DER Fulcio OIDs and DSSE PAE signature!
    cert_obj = vm.get("certificate") if isinstance(vm.get("certificate"), dict) else {}
    cert_der = base64.b64decode(str(cert_obj.get("rawBytes") or ""), validate=True)
    leaf_pub_pem = _verify_fulcio_chain_openssl(cert_der, integrated_time, fulcio_root_path, fulcio_inter_path)

    sigs = dsse.get("signatures")
    if not isinstance(sigs, list) or len(sigs) != 1 or not isinstance(sigs[0], dict):
        raise Phase19Error("DSSE envelope must contain exactly 1 signature")
    sig_bytes = base64.b64decode(str(sigs[0].get("sig") or ""), validate=True)
    pae = VTA._dsse_pae("application/vnd.in-toto+json", payload_bytes)

    exts = _extract_x509_extensions(cert_der)
    san_uris = _der_san_uris(exts)
    if san_uris != [expected_san_uri]:
        raise Phase19Error(f"Fulcio cert SAN URIs {san_uris!r} != [{expected_san_uri!r}]")
    if "1.3.6.1.5.5.7.3.3" not in _der_eku_oids(exts):
        raise Phase19Error("Fulcio cert missing Code Signing EKU (1.3.6.1.5.5.7.3.3)")
    if "2.5.29.15" not in exts:
        raise Phase19Error("Fulcio cert missing Key Usage extension (2.5.29.15)")
    ku_tag, ku_val, _ = _der_read_tlv(exts["2.5.29.15"][1], 0)
    if ku_tag != 0x03 or len(ku_val) < 2 or (ku_val[1] & 0x80) == 0:
        raise Phase19Error("Fulcio cert Key Usage lacks digitalSignature bit")

    if _der_utf8_ext(exts, "1.3.6.1.4.1.57264.1.8") != EXPECTED_OIDC_ISSUER:
        raise Phase19Error("Fulcio cert OID .1.8 OIDC issuer mismatch")
    if _der_utf8_ext(exts, "1.3.6.1.4.1.57264.1.11") != "github-hosted":
        raise Phase19Error("Fulcio cert OID .1.11 runner environment is not 'github-hosted'")
    if _der_utf8_ext(exts, "1.3.6.1.4.1.57264.1.12") != EXPECTED_REPO_URL:
        raise Phase19Error("Fulcio cert OID .1.12 source repository URI mismatch")
    if _der_utf8_ext(exts, "1.3.6.1.4.1.57264.1.13") != git_commit:
        raise Phase19Error("Fulcio cert OID .1.13 source repository digest != SLSA gitCommit")
    if _der_utf8_ext(exts, "1.3.6.1.4.1.57264.1.14") != ref:
        raise Phase19Error("Fulcio cert OID .1.14 source repository ref != expected release ref")
    if _der_utf8_ext(exts, "1.3.6.1.4.1.57264.1.18") != expected_san_uri:
        raise Phase19Error("Fulcio cert OID .1.18 build signer URI mismatch")
    if _der_utf8_ext(exts, "1.3.6.1.4.1.57264.1.21") != invocation_id:
        raise Phase19Error("Fulcio cert OID .1.21 run invocation URI != SLSA invocationId")

    with tempfile.TemporaryDirectory(prefix="vc_slsa_cert_") as td:
        tdir = Path(td)
        pub_p = tdir / "fulcio_pub.pem"
        pae_p = tdir / "pae.bin"
        sig_p = tdir / "dsse.sig"
        pub_p.write_bytes(leaf_pub_pem)
        pae_p.write_bytes(pae)
        sig_p.write_bytes(sig_bytes)

        vp = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", str(pub_p), "-signature", str(sig_p), str(pae_p)],
            capture_output=True, text=True, timeout=15,
        )
        if vp.returncode != 0 or "Verified OK" not in vp.stdout:
            raise Phase19Error(f"SLSA DSSE signature failed against Fulcio leaf pubkey: {vp.stdout} {vp.stderr}")

        # 5. Confirm Rekor canonicalizedBody cryptographically binds BOTH this exact DSSE payloadHash,
        #    this exact DSSE signature, AND this exact Fulcio leaf certificate DER!
        tlog_body_obj = VTA._strict_json_loads(body_bytes)
        if not isinstance(tlog_body_obj, dict) or tlog_body_obj.get("kind") != "dsse" or tlog_body_obj.get("apiVersion") != "0.0.1":
            raise Phase19Error(f"unexpected SLSA Rekor tlog kind/apiVersion: {tlog_body_obj!r}")
        tlog_spec = tlog_body_obj.get("spec") if isinstance(tlog_body_obj.get("spec"), dict) else {}
        tlog_ph = tlog_spec.get("payloadHash") if isinstance(tlog_spec.get("payloadHash"), dict) else {}
        if tlog_ph.get("algorithm") != "sha256" or tlog_ph.get("value") != hashlib.sha256(payload_bytes).hexdigest():
            raise Phase19Error("SLSA Rekor tlog payloadHash does not match DSSE envelope payload")
        tlog_sigs = tlog_spec.get("signatures")
        if not isinstance(tlog_sigs, list) or len(tlog_sigs) != 1 or not isinstance(tlog_sigs[0], dict):
            raise Phase19Error("SLSA Rekor tlog must carry exactly 1 DSSE signature")
        if base64.b64decode(str(tlog_sigs[0].get("signature") or ""), validate=True) != sig_bytes:
            raise Phase19Error("SLSA Rekor tlog signature does not match DSSE envelope signature")
        tlog_ver_pem = base64.b64decode(str(tlog_sigs[0].get("verifier") or ""), validate=True)
        ver_der_p = subprocess.run(
            ["openssl", "x509", "-inform", "PEM", "-outform", "DER"],
            input=tlog_ver_pem, capture_output=True, timeout=15,
        )
        if ver_der_p.returncode != 0 or ver_der_p.stdout != cert_der:
            raise Phase19Error("SLSA Rekor tlog verifier cert does not match Fulcio leaf cert DER")

    return {
        "verified": True,
        "bundle": bundle_path.name,
        "subject_name": expected_subject_name,
        "subject_sha256": expected_subject_sha256,
        "release_ref": ref,
        "git_commit": git_commit,
        "invocation_id": invocation_id,
        "rekor_log_index": log_index,
        "rekor_integrated_time": integrated_time,
        "rekor_tree_size": tree_size,
        "rekor_root_hash": root_hex,
        "fulcio_chain_verified": True,
        "fulcio_san_uri": expected_san_uri,
        "runner_environment": "github-hosted",
    }


def _rfc6962_mth(leaf_digests: list[bytes]) -> bytes:
    n = len(leaf_digests)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_digests[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return hashlib.sha256(b"\x01" + _rfc6962_mth(leaf_digests[:k]) + _rfc6962_mth(leaf_digests[k:])).digest()


def _check_42_baseline_leaves() -> dict[str, object]:
    merkle_path = SITE / "public/audit/merkle-dossier.json"
    if not merkle_path.is_file() or merkle_path.is_symlink():
        raise Phase19Error("missing public/audit/merkle-dossier.json")
    m = VTA._strict_json_loads(merkle_path.read_bytes())
    if not isinstance(m, dict) or not isinstance(m.get("leaves"), list):
        raise Phase19Error("malformed public/audit/merkle-dossier.json")
    leaves = m["leaves"]
    paths = sorted({str(e["path"]) for e in leaves})
    if len(leaves) != 42 or len(paths) != 42:
        raise Phase19Error(f"baseline Merkle freeze violated: leaves={len(leaves)} unique_paths={len(paths)}")

    # Cryptographically recompute every leaf & RFC 6962 binary SHA-256 root directly from disk bytes
    # (works identically in dev history AND single-commit public release archives/tarballs).
    leaf_digests: list[bytes] = []
    for e in leaves:
        rel = str(e["path"])
        fp = SITE / rel
        if not fp.is_file() or fp.is_symlink():
            raise Phase19Error(f"baseline Merkle leaf missing on disk: {rel}")
        raw = fp.read_bytes()
        fsha = hashlib.sha256(raw).hexdigest()
        lhash = hashlib.sha256(b"\x00" + rel.encode("utf-8") + b"\x00" + raw).digest()
        if len(raw) != e.get("bytes") or fsha != e.get("file_sha256") or lhash.hex() != e.get("leaf_sha256"):
            raise Phase19Error(f"baseline Merkle leaf disk mismatch on {rel}")
        leaf_digests.append(lhash)
    recomputed_root = _rfc6962_mth(leaf_digests).hex()
    if recomputed_root != m.get("merkle_root_sha256") or recomputed_root != BASELINE_MERKLE_ROOT:
        raise Phase19Error(
            f"baseline Merkle root mismatch: recomputed={recomputed_root} dossier={m.get('merkle_root_sha256')} expected={BASELINE_MERKLE_ROOT}"
        )

    immutable_paths = [p for p in paths if p not in BASELINE_REDACTED_METADATA_LEAVES]
    if len(immutable_paths) != 41:
        raise Phase19Error(f"expected 41 immutable v4.0.0 baseline leaves, got {len(immutable_paths)}")

    # When full git history containing BASELINE_MERKLE_COMMIT is available, ALSO enforce 0-line git diff on all 41 immutable leaves.
    has_commit = subprocess.run(
        ["git", "-C", str(SITE), "cat-file", "-e", f"{BASELINE_MERKLE_COMMIT}^{{commit}}"],
        capture_output=True,
    ).returncode == 0
    diff_lines = 0
    if has_commit:
        diff = subprocess.check_output(["git", "-C", str(SITE), "diff", BASELINE_MERKLE_COMMIT, "--", *immutable_paths]).decode()
        diff_lines = len(diff.splitlines())
        if diff_lines != 0:
            raise Phase19Error(f"baseline 41 immutable v4.0.0 leaves modified vs {BASELINE_MERKLE_COMMIT}: diff_lines={diff_lines}")

    return {
        "baseline_commit": BASELINE_MERKLE_COMMIT,
        "leaves_count": len(paths),
        "immutable_v4_leaves_count": len(immutable_paths),
        "redacted_metadata_leaves": sorted(BASELINE_REDACTED_METADATA_LEAVES),
        "diff_lines": diff_lines,
        "merkle_root_sha256": BASELINE_MERKLE_ROOT,
        "v4_0_0_merkle_root_sha256": BASELINE_V400_MERKLE_ROOT,
    }


def _verify_azure_zero_leftovers() -> dict[str, object]:
    out = subprocess.check_output(
        ["az", "group", "list", "--query", "[?starts_with(name, 'rg-vericull')].name", "-o", "json"],
        text=True, timeout=30,
    )
    groups = json.loads(out)
    if not isinstance(groups, list) or len(groups) != 0:
        raise Phase19Error(f"Azure cleanup check failed: leftover rg-vericull* groups found: {groups!r}")
    return {"checked": True, "leftover_groups": groups, "zero_leftovers": True}


def stage_from_build() -> None:
    """Copy verified Phase 19 artifacts from build/phase19 into public/audit/phase19/."""
    AUDIT_P19.mkdir(parents=True, exist_ok=True)
    copies = [
        (BUILD_P19 / "slsa" / "vericull-v5-repro-manifest.json", AUDIT_P19 / "slsa-v5-repro-manifest.json"),
        (BUILD_P19 / "slsa" / "vericull-v5-repro-kit.tar.gz.sigstore.json", AUDIT_P19 / "vericull-v5-repro-kit.tar.gz.sigstore.json"),
        (BUILD_P19 / "slsa" / "libvericull_core_v5.so.sigstore.json", AUDIT_P19 / "libvericull_core_v5.so.sigstore.json"),
        (BUILD_P19 / "slsa" / "vericull-v5-repro-manifest.json.sigstore.json", AUDIT_P19 / "vericull-v5-repro-manifest.json.sigstore.json"),
        (BUILD_P19 / "tee-witness-bundle.json", AUDIT_P19 / "tee-witness-bundle.json"),
        (BUILD_P19 / "transparency-anchors.json", AUDIT_P19 / "transparency-anchors.json"),
    ]
    for src, dst in copies:
        if not src.is_file() or src.is_symlink():
            raise Phase19Error(f"missing staged build artifact: {src}")
        shutil.copyfile(src, dst)


def verify_all(
    *,
    write_report: bool,
    cleanup_verify: bool,
    skip_worker: bool,
    expected_ref: str = DEFAULT_RELEASE_REF,
    report_path: Path = REPORT_PATH,
    audit_dir: Path = AUDIT_P19,
    darwin_status_file: Path | None = None,
) -> dict[str, object]:
    ref = _validate_release_ref(expected_ref)
    trust_paths = VTA._verify_trust_pins(TOOLS_DIR / "trust")

    # 1. Rebuild deterministic v5 repro kit locally from repo sources
    rebuilt_kit_bytes, _ = B5.build_repro_kit_bytes(SITE)
    local_kit_sha = B5.sha256_bytes(rebuilt_kit_bytes)

    # 2. Load GitHub Actions SLSA manifest & verify all 3 offline Sigstore Fulcio+Rekor SLSA v1.0 bundles
    slsa_manifest_path = audit_dir / "slsa-v5-repro-manifest.json"
    slsa_manifest_bytes = slsa_manifest_path.read_bytes()
    slsa_manifest_sha = B5.sha256_bytes(slsa_manifest_bytes)
    slsa_manifest = VTA._strict_json_loads(slsa_manifest_bytes)
    if not isinstance(slsa_manifest, dict):
        raise Phase19Error("slsa-v5-repro-manifest.json is not a JSON object")
    slsa_kit_sha = str(((slsa_manifest.get("artifacts") or {}).get("vericull-v5-repro-kit.tar.gz") or {}).get("sha256") or "")
    slsa_so_sha = str(((slsa_manifest.get("artifacts") or {}).get("libvericull_core_v5.so") or {}).get("sha256") or "")
    if local_kit_sha != slsa_kit_sha:
        raise Phase19Error(f"local rebuilt kit SHA-256 ({local_kit_sha}) != SLSA-attested kit SHA-256 ({slsa_kit_sha})")

    slsa_kit_v = _verify_sigstore_slsa_bundle_offline(
        audit_dir / "vericull-v5-repro-kit.tar.gz.sigstore.json",
        expected_subject_name="vericull-v5-repro-kit.tar.gz",
        expected_subject_sha256=slsa_kit_sha,
        rekor_pub_path=trust_paths["rekor_pub.pem"],
        fulcio_root_path=trust_paths["fulcio_root.pem"],
        fulcio_inter_path=trust_paths["fulcio_intermediate.pem"],
        expected_ref=ref,
    )
    slsa_so_v = _verify_sigstore_slsa_bundle_offline(
        audit_dir / "libvericull_core_v5.so.sigstore.json",
        expected_subject_name="libvericull_core_v5.so",
        expected_subject_sha256=slsa_so_sha,
        rekor_pub_path=trust_paths["rekor_pub.pem"],
        fulcio_root_path=trust_paths["fulcio_root.pem"],
        fulcio_inter_path=trust_paths["fulcio_intermediate.pem"],
        expected_ref=ref,
    )
    slsa_man_v = _verify_sigstore_slsa_bundle_offline(
        audit_dir / "vericull-v5-repro-manifest.json.sigstore.json",
        expected_subject_name="vericull-v5-repro-manifest.json",
        expected_subject_sha256=slsa_manifest_sha,
        rekor_pub_path=trust_paths["rekor_pub.pem"],
        fulcio_root_path=trust_paths["fulcio_root.pem"],
        fulcio_inter_path=trust_paths["fulcio_intermediate.pem"],
        expected_ref=ref,
    )

    # SLSA negative controls:
    #   (a) tampered subject digest MUST fail offline SLSA verification;
    #   (b) rogue self-signed leaf cert carrying the exact SAN URI MUST fail specifically at `FULCIO_CHAIN_ERROR`!
    slsa_nc_refused = False
    try:
        wrong_sha = ("0" if slsa_so_sha[0] != "0" else "1") + slsa_so_sha[1:]
        _verify_sigstore_slsa_bundle_offline(
            audit_dir / "libvericull_core_v5.so.sigstore.json",
            expected_subject_name="libvericull_core_v5.so",
            expected_subject_sha256=wrong_sha,
            rekor_pub_path=trust_paths["rekor_pub.pem"],
            fulcio_root_path=trust_paths["fulcio_root.pem"],
            fulcio_inter_path=trust_paths["fulcio_intermediate.pem"],
            expected_ref=ref,
        )
    except Phase19Error as exc:
        if "SLSA subject mismatch" in str(exc):
            slsa_nc_refused = True
    if not slsa_nc_refused:
        raise Phase19Error("SLSA negative control failed: wrong subject SHA-256 was not refused with subject mismatch")

    slsa_forged_cert_refused = False
    with tempfile.TemporaryDirectory(prefix="vc_slsa_nc_") as td:
        tdir = Path(td)
        rogue_key = tdir / "rogue.key"
        rogue_der = tdir / "rogue.der"
        san_uri = f"{EXPECTED_REPO_URL}/{EXPECTED_WORKFLOW_PATH}@{ref}"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(rogue_key)], check=True, capture_output=True)
        subprocess.run(
            [
                "openssl", "req", "-new", "-x509", "-key", str(rogue_key),
                "-outform", "DER", "-out", str(rogue_der), "-days", "3650",
                "-subj", "/O=sigstore.dev/CN=rogue-leaf",
                "-addext", f"subjectAltName=URI:{san_uri}",
                "-addext", "keyUsage=critical,digitalSignature",
                "-addext", "extendedKeyUsage=codeSigning",
            ],
            check=True, capture_output=True,
        )
        forged_bundle = copy.deepcopy(VTA._strict_json_loads((audit_dir / "libvericull_core_v5.so.sigstore.json").read_bytes()))
        forged_bundle["verificationMaterial"]["certificate"]["rawBytes"] = base64.b64encode(rogue_der.read_bytes()).decode("ascii")
        fp_nc = tdir / "forged.sigstore.json"
        fp_nc.write_text(json.dumps(forged_bundle), encoding="utf-8")
        try:
            _verify_sigstore_slsa_bundle_offline(
                fp_nc,
                expected_subject_name="libvericull_core_v5.so",
                expected_subject_sha256=slsa_so_sha,
                rekor_pub_path=trust_paths["rekor_pub.pem"],
                fulcio_root_path=trust_paths["fulcio_root.pem"],
                fulcio_inter_path=trust_paths["fulcio_intermediate.pem"],
                expected_ref=ref,
            )
        except Phase19Error as exc:
            if "FULCIO_CHAIN_ERROR" in str(exc):
                slsa_forged_cert_refused = True
    if not slsa_forged_cert_refused:
        raise Phase19Error("SLSA negative control failed: rogue-CA leaf cert was not refused with FULCIO_CHAIN_ERROR")

    # 3. Verify Azure SEV-SNP CVM TEE bundle + 2-Builder Bit-Identical ELF Match + NC-36..NC-40!
    tee_path = audit_dir / "tee-witness-bundle.json"
    tee_raw_bytes = tee_path.read_bytes()
    tee_bundle_sha = B5.sha256_bytes(tee_raw_bytes)
    tee_doc = VTA._strict_json_loads(tee_raw_bytes)
    if not isinstance(tee_doc, dict):
        raise Phase19Error("tee-witness-bundle.json is not a JSON object")
    tee_v = VTQ.verify_tee_bundle(
        tee_doc,
        expected_binary_sha256=slsa_so_sha,
        expected_kit_sha256=slsa_kit_sha,
    )
    tee_nc = VTQ.run_negative_controls(tee_doc)

    # 4. Verify deterministic Cloudflare Worker dry-run bundle (wrangler.example.json)
    worker_info = None if skip_worker else B5.build_and_verify_worker_bundle(SITE)

    # 5. Verify Public Transparency Anchors (Public Rekor + FreeTSA + DigiCert) + NC-TR-01..06
    anc_path = audit_dir / "transparency-anchors.json"
    anc_doc = VTA._strict_json_loads(anc_path.read_bytes())
    if not isinstance(anc_doc, dict):
        raise Phase19Error("transparency-anchors.json is not a JSON object")
    anc_v = VTA.verify_anchor_bundle(anc_doc)
    anc_nc = VTA.run_negative_controls(anc_doc)

    # Confirm anchored payload binds EVERY verified Phase 19 raw-byte file & digest!
    anc_payload = VTA._strict_json_loads(str(anc_doc["payload_canonical_json"]).encode("utf-8"))
    if not isinstance(anc_payload, dict):
        raise Phase19Error("anchored payload is not a JSON object")
    if (
        anc_payload.get("kit_sha256") != slsa_kit_sha
        or anc_payload.get("two_builder_linux_so_sha256") != slsa_so_sha
        or anc_payload.get("slsa_manifest_sha256") != slsa_manifest_sha
        or anc_payload.get("tee_bundle_sha256") != tee_bundle_sha
        or anc_payload.get("tee_binding_digest_sha256") != tee_v["binding_digest_sha256"]
        or anc_payload.get("baseline_42_merkle_root_sha256") != BASELINE_MERKLE_ROOT
    ):
        raise Phase19Error("anchored transparency payload digests do not match verified Phase 19 raw artifact bytes")
    if worker_info is not None and anc_payload.get("worker_bundle_manifest_sha256") != worker_info["worker_bundle_manifest_sha256"]:
        raise Phase19Error("anchored worker_bundle_manifest_sha256 differs from live deterministic wrangler dry-run")
    if not isinstance(anc_payload.get("local_darwin_dylib_sha256"), str) or not VTA._HEX64.fullmatch(anc_payload["local_darwin_dylib_sha256"]):
        raise Phase19Error("anchored payload missing valid local_darwin_dylib_sha256")
    darwin_status = _darwin_repro(rebuilt_kit_bytes, anc_payload["local_darwin_dylib_sha256"], darwin_status_file)

    # 6. Verify 42 baseline Merkle leaves untouched (0-line diff vs 32a17f4)
    baseline_v = _check_42_baseline_leaves()

    # 7. Optional Azure cleanup check
    cleanup_v = _verify_azure_zero_leftovers() if cleanup_verify else {"checked": False}

    report: dict[str, object] = {
        "schema": REPORT_SCHEMA,
        "phase": 19,
        "limitations_addressed": ["LIM-03", "LIM-06"],
        "status": "PASS",
        "human_auditor_decision": None,
        "is_human_approval": False,
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "composite_score": "none",
        "two_builder_reproducibility": {
            "kit_sha256_local_and_ci_and_cvm": slsa_kit_sha,
            "linux_x86_64_so_sha256_github_actions": slsa_so_sha,
            "linux_x86_64_so_sha256_azure_sev_snp_cvm": tee_v["binary_sha256"],
            "local_darwin_arm64_dylib_sha256_anchored": anc_payload["local_darwin_dylib_sha256"],
            "slsa_manifest_raw_sha256": slsa_manifest_sha,
            "tee_bundle_raw_sha256": tee_bundle_sha,
            "two_builder_bit_identical": (slsa_so_sha == tee_v["binary_sha256"]),
            "source_date_epoch": B5.DET_MTIME,
        },
        "slsa_provenance": {
            "level": "SLSA Build Provenance v1.0 (GitHub-hosted OIDC Fulcio + Public Rekor)",
            "repo_url": EXPECTED_REPO_URL,
            "workflow": EXPECTED_WORKFLOW_PATH,
            "release_ref": ref,
            "bundles": {
                "kit": slsa_kit_v,
                "linux_so": slsa_so_v,
                "manifest": slsa_man_v,
            },
            "negative_control_wrong_subject_refused": slsa_nc_refused,
            "negative_control_forged_fulcio_cert_refused": slsa_forged_cert_refused,
        },
        "worker_bundle_proof": worker_info or {"worker_bundle_manifest_sha256": anc_payload.get("worker_bundle_manifest_sha256"), "skipped_live_dry_run": True},
        "confidential_tee_witness": {
            "provider": tee_doc.get("provider"),
            "location": tee_doc.get("location"),
            "vm_size": tee_doc.get("vm_size"),
            "verification": tee_v,
            "negative_controls": tee_nc,
        },
        "transparency_anchors": {
            "verification": anc_v,
            "negative_controls": anc_nc,
        },
        "baseline_merkle_freeze": baseline_v,
        "azure_cleanup_check": cleanup_v,
    }

    if write_report:
        if darwin_status == "not-compared":
            raise Phase19Error("writing a Phase 19 report on Darwin requires the reference toolchain")
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    else:
        if not report_path.is_file() or report_path.is_symlink():
            raise Phase19Error(f"missing committed Phase 19 report: {report_path}")
        committed = VTA._strict_json_loads(report_path.read_bytes())
        if not isinstance(committed, dict):
            raise Phase19Error("committed phase19 report is not a JSON object")
        if set(committed.keys()) != set(report.keys()):
            raise Phase19Error(f"committed phase19 report key set mismatch: {sorted(committed.keys())} != {sorted(report.keys())}")
        ephemeral_keys = {"azure_cleanup_check"}
        if skip_worker:
            ephemeral_keys.add("worker_bundle_proof")
            c_wb = committed.get("worker_bundle_proof")
            if not isinstance(c_wb, dict) or c_wb.get("worker_bundle_manifest_sha256") != anc_payload.get("worker_bundle_manifest_sha256"):
                raise Phase19Error("committed phase19 report worker_bundle_proof digest mismatch")
        for key in sorted(report.keys()):
            if key in ephemeral_keys:
                continue
            # P19-R2-L1: Compare canonical JSON bytes so JSON type changes (e.g., 1 vs true) never slip past Python ==!
            if B5.canonical_json_bytes(committed.get(key)) != B5.canonical_json_bytes(report[key]):
                raise Phase19Error(f"committed phase19 report mismatch on {key!r}")

    # The signed report records the anchor, not the current host. Check all its
    # original fields above, then expose the runtime result only to the caller.
    return {**report, "darwin-repro": darwin_status}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Phase 19 SLSA + 2-Builder + SEV-SNP TEE + Triple Transparency orchestrator.")
    mode_grp = ap.add_mutually_exclusive_group()
    mode_grp.add_argument("--write", action="store_true", help="Stage from build/phase19 and write committed report")
    mode_grp.add_argument("--verify", action="store_true", help="Run full offline cryptographic verification against committed report")
    ap.add_argument("--cleanup-verify", action="store_true", help="Also verify 0 leftover Azure rg-vericull* groups")
    ap.add_argument("--skip-worker", action="store_true", help="Skip live wrangler dry-run check")
    ap.add_argument("--darwin-status-file", type=Path, help="Create a new file with the local Darwin comparison status")
    ap.add_argument("--expected-ref", default=DEFAULT_RELEASE_REF, help="Expected GitHub ref (refs/heads/main or refs/tags/v5.*)")
    args = ap.parse_args(argv)

    if not args.write and not args.verify:
        args.verify = True
    if args.write:
        # Refuse before staging any evidence. verify_all also enforces this at
        # its write boundary for direct Python callers.
        if platform.system() == "Darwin":
            reference = _darwin_reference()
            if _darwin_toolchain(reference["cc"]) != reference:
                raise Phase19Error("staging Phase 19 evidence on Darwin requires the reference toolchain")
        stage_from_build()
    res = verify_all(write_report=args.write, cleanup_verify=args.cleanup_verify, skip_worker=args.skip_worker,
                     expected_ref=args.expected_ref, darwin_status_file=args.darwin_status_file)
    print(json.dumps({
        "phase19": res["status"],
        "darwin-repro": res["darwin-repro"],
        "two_builder_bit_identical": res["two_builder_reproducibility"]["two_builder_bit_identical"],
        "kit_sha256": res["two_builder_reproducibility"]["kit_sha256_local_and_ci_and_cvm"],
        "linux_so_sha256": res["two_builder_reproducibility"]["linux_x86_64_so_sha256_github_actions"],
        "tee_amd_generation": res["confidential_tee_witness"]["verification"]["amd_generation"],
        "tee_nc_passed": len(res["confidential_tee_witness"]["negative_controls"]),
        "rekor_log_index": res["transparency_anchors"]["verification"]["rekor"]["log_index"],
        "anchor_nc_passed": len(res["transparency_anchors"]["negative_controls"]),
        "baseline_leaves": res["baseline_merkle_freeze"]["leaves_count"],
        "baseline_diff_lines": res["baseline_merkle_freeze"]["diff_lines"],
        "written": args.write,
        "verified": True,
        "report": str(REPORT_PATH.relative_to(SITE)),
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Phase19Error, B5.ReleaseV5Error, VTQ.TeeVerifyError, VTA.AnchorVerifyError) as exc:
        sys.stderr.write(f"FAIL-CLOSED: {exc}\n")
        raise SystemExit(1)
