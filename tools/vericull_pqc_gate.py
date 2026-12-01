#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull_pqc_gate.py - Standalone Post-Quantum Cryptography Evidence Gate & Hybrid Sidecar Verifier.

Pure Python 3 standard library (`python3 -I` safe). Leaves frozen v5.0.1 SDK files untouched and
bridges the public RISCON PQC spokes (`pqc-inventory`, `tls-pq-probe`, `pq-verify`) into Vericull's
fail-closed verdict and canonical SHA-256 receipt contract.

Subcommands:
  cbom <cbom.json>              Evaluate a pqc-inventory CycloneDX v1.6 CBOM from raw components.
  tls <probe.json>              Evaluate tls-pq-probe JSON output from raw KEX/certificate fields.
  verify-sidecar                Verify Ed25519 (strict RFC 8032) AND dual independent pq-verify
                                engines (C11 + Go) on a riscon-release-pqsig/v1 sidecar.
  check-contract                Validate docs/audit/pqc-hub-spoke-contract.json invariants.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from vericull.core import canonical_json, ed25519_verify, strict_json_loads  # noqa: E402

RECEIPT_SCHEMA = "vericull.pqc-gate-receipt.v1"
CONTRACT_SCHEMA = "vericull.pqc-hub-spoke-contract.v1"
DEFAULT_CONTRACT = REPO_ROOT / "docs" / "audit" / "pqc-hub-spoke-contract.json"

RELEASE_CTX_HEX = b"RISCON-RELEASE-HYBRID-V1".hex()
ED25519_P = (1 << 255) - 19
ED25519_L = (1 << 252) + 27742317777372353535851937790883648493

# RFC 8032 / libsodium canonical encodings of small-order Edwards25519 torsion points.
ED25519_SMALL_ORDER_HEX = frozenset({
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
})

SUPPORTED_PQC_ALGS = frozenset({
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
})

VERDICT_EXIT = {
    "PASS": 0,
    "FAIL": 1,
    "BLOCK": 2,
    "HOLD": 3,
}

KO_TO_EN_VERDICT = {
    "깨짐": "broken",
    "버팀": "survives",
    "모름": "unknown",
}
EN_TO_KO_VERDICT = {v: k for k, v in KO_TO_EN_VERDICT.items()}

PQ_KEX_RE = re.compile(r"(ml[\-_]?kem|kyber|x25519mlkem|secp\d+r1mlkem)", re.I)
CLASSICAL_KEX_RE = re.compile(
    r"^(x25519|x448|p-?(?:256|384|521)|secp(?:256|384|521)r1|prime256v1|ffdhe\d+|dh|rsa|ecdh)$",
    re.I,
)
PQ_CERT_RE = re.compile(r"(ml[\-_]?dsa|slh[\-_]?dsa|dilithium|sphincs|falcon|lms|xmss)", re.I)
CLASSICAL_CERT_RE = re.compile(
    r"(rsa|ecdsa|id-ecpublickey|ed25519|ed448|dsa|secp\d+|prime256|sha\d+withrsa|ecdsa-with-sha)",
    re.I,
)

# Strings that must never appear in the public Hub-and-Spoke contract.
FORBIDDEN_PUBLIC_CONTRACT_PATTERNS = (
    re.compile(r"/Users/", re.I),
    re.compile(r"/Volumes/", re.I),
    re.compile(r"~/riscon", re.I),
    re.compile(r"\bpq-incident-corpus\b", re.I),
    re.compile(r"\bpq-migration-harness\b", re.I),
    re.compile(r"\bhndl-triage\b", re.I),
    re.compile(r"\bpsk-fallback\b", re.I),
    re.compile(r"\barchive-reseal\b", re.I),
    re.compile(r"\bseal-pq\b", re.I),
    re.compile(r"\bstateful-sig-auditor\b", re.I),
    re.compile(r"[\u2013\u2014]"),
)


def make_receipt(
    gate: str,
    verdict: str,
    reason: str,
    evidence_sha256: str,
    metrics: dict[str, Any],
) -> dict[str, Any]:
    if verdict not in VERDICT_EXIT:
        raise ValueError(f"Unsupported verdict: {verdict}")
    body = {
        "schema": RECEIPT_SCHEMA,
        "gate": gate,
        "verdict": verdict,
        "reason": reason,
        "composite_score": "none",
        "human_auditor_decision": None,
        "is_human_approval": False,
        "evidence_sha256": evidence_sha256,
        "metrics": metrics,
    }
    canon = canonical_json(body).encode("utf-8")
    body["receipt_sha256"] = hashlib.sha256(canon).hexdigest()
    return body


def _props_map(props: Any) -> dict[str, str] | None:
    if not isinstance(props, list):
        return None
    out: dict[str, str] = {}
    for entry in props:
        if not isinstance(entry, dict):
            return None
        name = entry.get("name")
        value = entry.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            return None
        if name in out:
            return None  # Reject duplicate CycloneDX property names
        out[name] = value
    return out


def evaluate_cbom_bytes(raw_bytes: bytes) -> dict[str, Any]:
    ev_sha = hashlib.sha256(raw_bytes).hexdigest()
    try:
        doc = strict_json_loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        return make_receipt("cbom", "FAIL", f"malformed_strict_json:{type(exc).__name__}", ev_sha, {})

    if not isinstance(doc, dict):
        return make_receipt("cbom", "FAIL", "cbom_root_not_object", ev_sha, {})
    if doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") != "1.6":
        return make_receipt("cbom", "FAIL", "unsupported_cbom_format_or_version", ev_sha, {})

    components = doc.get("components")
    if not isinstance(components, list):
        return make_receipt("cbom", "FAIL", "cbom_components_not_list", ev_sha, {})

    counts = {"broken": 0, "survives": 0, "unknown": 0}
    surfaces: dict[str, int] = {}
    for idx, comp in enumerate(components):
        if not isinstance(comp, dict) or comp.get("type") != "cryptographic-asset":
            return make_receipt("cbom", "FAIL", f"invalid_component_entry:{idx}", ev_sha, {})
        pmap = _props_map(comp.get("properties"))
        if pmap is None:
            return make_receipt("cbom", "FAIL", f"invalid_component_properties:{idx}", ev_sha, {})

        v_ko = pmap.get("riscon:pqc:verdict")
        v_en = pmap.get("riscon:pqc:verdict_en")
        if v_ko is None and v_en is None:
            return make_receipt("cbom", "FAIL", f"missing_component_verdict:{idx}", ev_sha, {})
        if v_ko is not None and v_ko not in KO_TO_EN_VERDICT:
            return make_receipt("cbom", "FAIL", f"unknown_ko_verdict:{idx}", ev_sha, {})
        if v_en is not None and v_en not in EN_TO_KO_VERDICT:
            return make_receipt("cbom", "FAIL", f"unknown_en_verdict:{idx}", ev_sha, {})
        if v_ko is not None and v_en is not None and KO_TO_EN_VERDICT[v_ko] != v_en:
            return make_receipt("cbom", "FAIL", f"conflicting_component_verdict:{idx}", ev_sha, {})

        norm = v_en if v_en is not None else KO_TO_EN_VERDICT[v_ko]
        counts[norm] += 1
        surface = pmap.get("riscon:pqc:surface", "unspecified")
        surfaces[surface] = surfaces.get(surface, 0) + 1

    total = len(components)

    # Anti-spoofing: if metadata declares counts, they must match the raw components exactly.
    meta = doc.get("metadata")
    if meta is not None:
        if not isinstance(meta, dict):
            return make_receipt("cbom", "FAIL", "invalid_metadata_object", ev_sha, {})
        if "properties" in meta:
            mprops = _props_map(meta.get("properties"))
            if mprops is None:
                return make_receipt("cbom", "FAIL", "invalid_metadata_properties", ev_sha, {})
            expected_meta = {
                "riscon:pqc:count_깨짐": str(counts["broken"]),
                "riscon:pqc:count_버팀": str(counts["survives"]),
                "riscon:pqc:count_모름": str(counts["unknown"]),
                "riscon:pqc:total_findings": str(total),
            }
            for key, expected_val in expected_meta.items():
                if key in mprops and mprops[key] != expected_val:
                    return make_receipt(
                        "cbom",
                        "FAIL",
                        f"metadata_count_tampered:{key}",
                        ev_sha,
                        {
                            "derived_counts": counts,
                            "derived_total": total,
                            "declared_value": mprops[key],
                            "expected_value": expected_val,
                        },
                    )

    metrics = {
        "total_components": total,
        "broken": counts["broken"],
        "survives": counts["survives"],
        "unknown": counts["unknown"],
        "surfaces": dict(sorted(surfaces.items())),
    }
    if total == 0:
        return make_receipt("cbom", "FAIL", "empty_cbom_components", ev_sha, metrics)
    if counts["broken"] > 0:
        return make_receipt("cbom", "BLOCK", "quantum_vulnerable_assets_detected", ev_sha, metrics)
    if counts["unknown"] > 0:
        return make_receipt("cbom", "HOLD", "unclassified_crypto_assets_require_review", ev_sha, metrics)
    return make_receipt("cbom", "PASS", "all_assets_post_quantum_safe", ev_sha, metrics)


def _derive_kex_verdict(group: str) -> str:
    g = group.strip()
    if not g or g.upper() == "UNKNOWN":
        return "모름"
    if PQ_KEX_RE.search(g):
        return "버팀"
    if CLASSICAL_KEX_RE.match(g):
        return "깨짐"
    return "모름"


def _derive_cert_alg_verdict(alg: str) -> str:
    a = alg.strip()
    if not a or a.upper() == "UNKNOWN":
        return "모름"
    if PQ_CERT_RE.search(a):
        return "버팀"
    if CLASSICAL_CERT_RE.search(a):
        return "깨짐"
    return "모름"


def evaluate_tls_bytes(raw_bytes: bytes, policy: str = "strict") -> dict[str, Any]:
    ev_sha = hashlib.sha256(raw_bytes).hexdigest()
    if policy not in ("strict", "kex-only"):
        return make_receipt("tls", "FAIL", "unsupported_tls_policy", ev_sha, {"policy": policy})

    try:
        parsed = strict_json_loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        return make_receipt("tls", "FAIL", f"malformed_strict_json:{type(exc).__name__}", ev_sha, {})

    if isinstance(parsed, dict) and "results" in parsed and isinstance(parsed["results"], list):
        rows = parsed["results"]
    elif isinstance(parsed, dict):
        rows = [parsed]
    elif isinstance(parsed, list):
        rows = parsed
    else:
        return make_receipt("tls", "FAIL", "invalid_tls_probe_payload", ev_sha, {})

    if not rows:
        return make_receipt("tls", "FAIL", "empty_tls_probe_results", ev_sha, {})

    summary = {
        "policy": policy,
        "targets_total": len(rows),
        "reachable": 0,
        "unreachable": 0,
        "kex_survives": 0,
        "kex_broken": 0,
        "kex_unknown": 0,
        "cert_survives": 0,
        "cert_broken": 0,
        "cert_unknown": 0,
    }

    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            return make_receipt("tls", "FAIL", f"tls_row_not_object:{idx}", ev_sha, summary)
        host = row.get("host")
        reachable = row.get("reachable")
        if not isinstance(host, str) or not host.strip() or not isinstance(reachable, bool):
            return make_receipt("tls", "FAIL", f"tls_row_missing_host_or_reachable:{idx}", ev_sha, summary)

        if not reachable:
            summary["unreachable"] += 1
            summary["kex_unknown"] += 1
            summary["cert_unknown"] += 1
            continue

        summary["reachable"] += 1
        neg_group = row.get("negotiated_group")
        if not isinstance(neg_group, str):
            return make_receipt("tls", "FAIL", f"tls_row_missing_negotiated_group:{idx}", ev_sha, summary)
        derived_kex = _derive_kex_verdict(neg_group)
        declared_kex = row.get("kex_verdict")
        if declared_kex is not None and declared_kex != derived_kex:
            return make_receipt(
                "tls",
                "FAIL",
                f"tls_kex_verdict_spoofed:{host}",
                ev_sha,
                {**summary, "negotiated_group": neg_group, "declared": declared_kex, "derived": derived_kex},
            )
        declared_hybrid = row.get("hybrid_pq_kex")
        if declared_hybrid is not None:
            if not isinstance(declared_hybrid, bool) or declared_hybrid != (derived_kex == "버팀"):
                return make_receipt("tls", "FAIL", f"tls_hybrid_flag_spoofed:{host}", ev_sha, summary)

        if derived_kex == "버팀":
            summary["kex_survives"] += 1
        elif derived_kex == "깨짐":
            summary["kex_broken"] += 1
        else:
            summary["kex_unknown"] += 1

        chain = row.get("chain")
        if chain is not None and not isinstance(chain, list):
            return make_receipt("tls", "FAIL", f"tls_chain_not_list:{idx}", ev_sha, summary)
        if chain:
            cert_verdicts: list[str] = []
            for cidx, cert in enumerate(chain):
                if not isinstance(cert, dict):
                    return make_receipt("tls", "FAIL", f"tls_cert_entry_invalid:{idx}:{cidx}", ev_sha, summary)
                pk = cert.get("public_key", "")
                sa = cert.get("signature_algorithm", "")
                if not isinstance(pk, str) or not isinstance(sa, str):
                    return make_receipt("tls", "FAIL", f"tls_cert_alg_invalid:{idx}:{cidx}", ev_sha, summary)
                v_pk = _derive_cert_alg_verdict(pk)
                v_sa = _derive_cert_alg_verdict(sa)
                cv = "버팀" if (v_pk == "버팀" and v_sa == "버팀") else ("깨짐" if "깨짐" in (v_pk, v_sa) else "모름")
                if cert.get("verdict") is not None and cert.get("verdict") != cv:
                    return make_receipt("tls", "FAIL", f"tls_cert_verdict_spoofed:{host}:{cidx}", ev_sha, summary)
                cert_verdicts.append(cv)
            derived_chain = (
                "깨짐" if "깨짐" in cert_verdicts
                else ("버팀" if all(v == "버팀" for v in cert_verdicts) else "모름")
            )
        else:
            leaf_pk = row.get("leaf_pubkey", "")
            leaf_sa = row.get("leaf_sigalg", "")
            v_pk = _derive_cert_alg_verdict(leaf_pk if isinstance(leaf_pk, str) else "")
            v_sa = _derive_cert_alg_verdict(leaf_sa if isinstance(leaf_sa, str) else "")
            derived_chain = "버팀" if (v_pk == "버팀" and v_sa == "버팀") else ("깨짐" if "깨짐" in (v_pk, v_sa) else "모름")

        declared_chain = row.get("cert_chain_verdict")
        if declared_chain is not None and declared_chain != derived_chain:
            return make_receipt("tls", "FAIL", f"tls_chain_verdict_spoofed:{host}", ev_sha, summary)

        if derived_chain == "버팀":
            summary["cert_survives"] += 1
        elif derived_chain == "깨짐":
            summary["cert_broken"] += 1
        else:
            summary["cert_unknown"] += 1

    if summary["kex_broken"] > 0:
        return make_receipt("tls", "BLOCK", "classical_only_tls_kex_detected", ev_sha, summary)
    if summary["unreachable"] > 0 or summary["kex_unknown"] > 0:
        return make_receipt("tls", "HOLD", "unreachable_or_unknown_tls_kex", ev_sha, summary)
    if summary["cert_broken"] == 0 and summary["cert_unknown"] == 0:
        return make_receipt("tls", "PASS", "hybrid_pq_kex_and_pq_cert_verified", ev_sha, summary)
    if policy == "kex-only":
        return make_receipt("tls", "PASS", "hybrid_pq_kex_verified_kex_only_policy", ev_sha, summary)
    return make_receipt("tls", "HOLD", "hybrid_pq_kex_ok_cert_chain_classical_transition", ev_sha, summary)


def ed25519_strict_guard(pub_raw: bytes, sig_raw: bytes) -> tuple[bool, str]:
    """Fast RFC 8032 strict guard rejecting small-order torsion points, y >= p, and S >= L."""
    if len(pub_raw) != 32 or len(sig_raw) != 64:
        return False, "invalid_ed25519_length"
    if pub_raw.hex() in ED25519_SMALL_ORDER_HEX:
        return False, "small_order_pubkey"
    r_bytes = sig_raw[:32]
    s_bytes = sig_raw[32:]
    if r_bytes.hex() in ED25519_SMALL_ORDER_HEX:
        return False, "small_order_R"
    y_pub = int.from_bytes(pub_raw, "little") & ((1 << 255) - 1)
    y_r = int.from_bytes(r_bytes, "little") & ((1 << 255) - 1)
    if y_pub >= ED25519_P or y_r >= ED25519_P:
        return False, "non_canonical_point_y_ge_p"
    if int.from_bytes(s_bytes, "little") >= ED25519_L:
        return False, "non_canonical_scalar_S_ge_L"
    return True, "ok"


def build_pqsig_transcript(meta: dict[str, Any]) -> bytes:
    """Byte-identical canonical transcript signed by pq-verify tools/release_sign_pq.py."""
    fields = {
        "schema": meta["schema"],
        "artifact_size": meta["artifact_size"],
        "artifact_sha256": meta["artifact_sha256"],
        "artifact_sha3_256": meta["artifact_sha3_256"],
        "classical_alg": meta["classical_alg"],
        "classical_sig_sha256": meta["classical_sig_sha256"],
        "classical_sig_sha3_256": meta["classical_sig_sha3_256"],
        "classical_pubkey_sha3_256": meta["classical_pubkey_sha3_256"],
        "pqc_alg": meta["pqc_alg"],
        "pqc_pubkey_sha3_256": meta["pqc_pubkey_sha3_256"],
        "context_hex": meta["context_hex"],
    }
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _is_executable_file(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and os.access(path, os.X_OK)


def _run_pq_batch(bin_path: Path, cmd_line: str) -> str:
    proc = subprocess.run(
        [str(bin_path), "batch"],
        input=cmd_line + "\n",
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    lines = proc.stdout.splitlines()
    return lines[0].strip() if lines else "ERR"


def verify_hybrid_sidecar(
    artifact_path: Path,
    classical_sig_path: Path,
    pqsig_path: Path,
    pinned_bundle_path: Path,
    c11_bin: Path | None,
    go_bin: Path | None,
) -> dict[str, Any]:
    zero_sha = "0" * 64
    if not artifact_path.is_file():
        return make_receipt("hybrid-sidecar", "FAIL", "missing_artifact", zero_sha, {})
    art_bytes = artifact_path.read_bytes()
    ev_sha = hashlib.sha256(art_bytes).hexdigest()

    if not classical_sig_path.is_file():
        return make_receipt("hybrid-sidecar", "FAIL", "missing_classical_sig", ev_sha, {})
    if not pqsig_path.is_file():
        return make_receipt("hybrid-sidecar", "FAIL", "missing_pqsig_sidecar", ev_sha, {})
    if not pinned_bundle_path.is_file():
        return make_receipt("hybrid-sidecar", "FAIL", "missing_pinned_bundle", ev_sha, {})

    try:
        pinned = strict_json_loads(pinned_bundle_path.read_text(encoding="utf-8"))
        pqdoc = strict_json_loads(pqsig_path.read_text(encoding="utf-8"))
    except Exception:
        return make_receipt("hybrid-sidecar", "FAIL", "malformed_json_metadata", ev_sha, {})

    if not isinstance(pinned, dict) or not isinstance(pqdoc, dict):
        return make_receipt("hybrid-sidecar", "FAIL", "metadata_not_object", ev_sha, {})
    if pqdoc.get("schema") != "riscon-release-pqsig/v1":
        return make_receipt("hybrid-sidecar", "FAIL", "invalid_pqsig_schema", ev_sha, {})
    if pqdoc.get("context_hex") != RELEASE_CTX_HEX:
        return make_receipt("hybrid-sidecar", "FAIL", "invalid_domain_context", ev_sha, {})

    pinned_pqc_alg = pinned.get("pqc_alg")
    if pinned_pqc_alg not in SUPPORTED_PQC_ALGS:
        return make_receipt("hybrid-sidecar", "FAIL", "unsupported_pinned_pqc_alg", ev_sha, {})
    if pqdoc.get("pqc_alg") != pinned_pqc_alg:
        return make_receipt("hybrid-sidecar", "FAIL", "algorithm_downgrade_or_mismatch", ev_sha, {})
    if pqdoc.get("classical_alg") != "Ed25519" or pinned.get("classical_alg") != "Ed25519":
        return make_receipt("hybrid-sidecar", "FAIL", "classical_alg_mismatch", ev_sha, {})

    try:
        classical_pub_hex = pinned["classical_pub_hex"]
        pqc_pub_hex = pinned["pqc_pub_hex"]
        if not isinstance(classical_pub_hex, str) or not isinstance(pqc_pub_hex, str):
            raise ValueError("pubkey not str")
        pinned_ed_pub = bytes.fromhex(classical_pub_hex)
        pinned_pqc_pub = bytes.fromhex(pqc_pub_hex)
    except Exception:
        return make_receipt("hybrid-sidecar", "FAIL", "malformed_pinned_pubkey_hex", ev_sha, {})

    if pqdoc.get("classical_pubkey_sha3_256") != hashlib.sha3_256(pinned_ed_pub).hexdigest():
        return make_receipt("hybrid-sidecar", "FAIL", "classical_pubkey_fingerprint_mismatch", ev_sha, {})
    if pqdoc.get("pqc_pubkey_sha3_256") != hashlib.sha3_256(pinned_pqc_pub).hexdigest():
        return make_receipt("hybrid-sidecar", "FAIL", "pqc_pubkey_fingerprint_mismatch", ev_sha, {})

    csig_bytes = classical_sig_path.read_bytes()
    if pqdoc.get("artifact_size") != len(art_bytes):
        return make_receipt("hybrid-sidecar", "FAIL", "artifact_size_mismatch", ev_sha, {})
    if pqdoc.get("artifact_sha256") != ev_sha:
        return make_receipt("hybrid-sidecar", "FAIL", "artifact_sha256_mismatch", ev_sha, {})
    if pqdoc.get("artifact_sha3_256") != hashlib.sha3_256(art_bytes).hexdigest():
        return make_receipt("hybrid-sidecar", "FAIL", "artifact_sha3_256_mismatch", ev_sha, {})
    if pqdoc.get("classical_sig_sha256") != hashlib.sha256(csig_bytes).hexdigest():
        return make_receipt("hybrid-sidecar", "FAIL", "classical_sig_sha256_binding_mismatch", ev_sha, {})
    if pqdoc.get("classical_sig_sha3_256") != hashlib.sha3_256(csig_bytes).hexdigest():
        return make_receipt("hybrid-sidecar", "FAIL", "classical_sig_sha3_256_binding_mismatch", ev_sha, {})

    # Gate 1: Strict RFC 8032 Ed25519 verification via pure-stdlib vericull.core.
    ok_guard, guard_reason = ed25519_strict_guard(pinned_ed_pub, csig_bytes)
    if not ok_guard:
        return make_receipt("hybrid-sidecar", "FAIL", f"classical_verify_failed:{guard_reason}", ev_sha, {})
    if not ed25519_verify(pinned_ed_pub, art_bytes, csig_bytes):
        return make_receipt("hybrid-sidecar", "FAIL", "classical_verify_failed:ed25519_signature_mismatch", ev_sha, {})

    # Gate 2: Fail-closed dual independent PQC verification (C11 + Go).
    pqc_sig_hex = pqdoc.get("pqc_signature_hex")
    if not isinstance(pqc_sig_hex, str) or not pqc_sig_hex or (len(pqc_sig_hex) & 1) != 0:
        return make_receipt("hybrid-sidecar", "FAIL", "malformed_pqc_signature_hex", ev_sha, {})
    try:
        bytes.fromhex(pqc_sig_hex)
    except ValueError:
        return make_receipt("hybrid-sidecar", "FAIL", "non_hex_pqc_signature", ev_sha, {})

    if c11_bin is None or not _is_executable_file(c11_bin):
        return make_receipt("hybrid-sidecar", "FAIL", "pqc_c11_engine_missing", ev_sha, {})
    if go_bin is None or not _is_executable_file(go_bin):
        return make_receipt("hybrid-sidecar", "FAIL", "pqc_go_engine_missing", ev_sha, {})
    try:
        if os.path.samefile(c11_bin, go_bin):
            return make_receipt("hybrid-sidecar", "FAIL", "pqc_engines_not_independent", ev_sha, {})
    except OSError:
        return make_receipt("hybrid-sidecar", "FAIL", "pqc_engine_stat_error", ev_sha, {})

    tr_hex = build_pqsig_transcript(pqdoc).hex()
    vop = "DSA_VERIFY" if pinned_pqc_alg.startswith("ML-DSA") else "SLH_VERIFY"
    cmd = f"{vop} {pinned_pqc_alg} pure none {pqc_pub_hex} {tr_hex} {RELEASE_CTX_HEX} {pqc_sig_hex}"

    try:
        res_c11 = _run_pq_batch(c11_bin, cmd)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return make_receipt("hybrid-sidecar", "FAIL", "pqc_c11_engine_error", ev_sha, {})
    if res_c11 != "PASS":
        return make_receipt("hybrid-sidecar", "FAIL", "pqc_c11_verify_rejected", ev_sha, {})

    try:
        res_go = _run_pq_batch(go_bin, cmd)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return make_receipt("hybrid-sidecar", "FAIL", "pqc_go_engine_error", ev_sha, {})
    if res_go != "PASS":
        return make_receipt("hybrid-sidecar", "FAIL", "pqc_go_verify_rejected", ev_sha, {})

    return make_receipt(
        "hybrid-sidecar",
        "PASS",
        "HYBRID_DUAL_VERIFIED",
        ev_sha,
        {
            "classical_alg": "Ed25519",
            "pqc_alg": pinned_pqc_alg,
            "classical_verified": True,
            "pqc_c11_verified": True,
            "pqc_go_verified": True,
            "artifact_size": len(art_bytes),
        },
    )


def evaluate_contract_bytes(raw_bytes: bytes) -> dict[str, Any]:
    ev_sha = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8")
        doc = strict_json_loads(text)
    except Exception as exc:
        return make_receipt("contract", "FAIL", f"malformed_contract_json:{type(exc).__name__}", ev_sha, {})

    for pat in FORBIDDEN_PUBLIC_CONTRACT_PATTERNS:
        if pat.search(text):
            return make_receipt(
                "contract",
                "FAIL",
                f"public_contract_forbidden_pattern:{pat.pattern}",
                ev_sha,
                {},
            )

    if not isinstance(doc, dict) or doc.get("schema") != CONTRACT_SCHEMA:
        return make_receipt("contract", "FAIL", "invalid_contract_schema", ev_sha, {})

    notice = doc.get("preparedness_notice")
    if not isinstance(notice, dict) or notice.get("is_incident_alert") is not False:
        return make_receipt("contract", "FAIL", "missing_preparedness_notice_disclaimer", ev_sha, {})

    vc = doc.get("verdict_contract")
    if not isinstance(vc, dict):
        return make_receipt("contract", "FAIL", "missing_verdict_contract", ev_sha, {})
    if (
        vc.get("allowed_verdicts") != ["PASS", "HOLD", "BLOCK", "FAIL"]
        or vc.get("composite_score") != "none"
        or vc.get("human_auditor_decision") is not None
        or vc.get("is_human_approval") is not False
        or vc.get("fail_closed_dual_verifier") is not True
        or vc.get("no_hmac_standins") is not True
    ):
        return make_receipt("contract", "FAIL", "verdict_contract_invariants_violated", ev_sha, {})

    spokes = doc.get("public_spokes")
    if not isinstance(spokes, list):
        return make_receipt("contract", "FAIL", "public_spokes_not_list", ev_sha, {})
    spoke_ids = [s.get("id") for s in spokes if isinstance(s, dict)]
    if sorted(spoke_ids) != ["pq-verify", "pqc-inventory", "tls-pq-probe"]:
        return make_receipt("contract", "FAIL", "unexpected_public_spokes", ev_sha, {"spoke_ids": spoke_ids})

    portal = doc.get("public_guidance_portal")
    if (
        not isinstance(portal, dict)
        or portal.get("url") != "https://pq-firstaid.risconlabs.com"
        or portal.get("is_incident_alert") is not False
    ):
        return make_receipt("contract", "FAIL", "invalid_public_guidance_portal", ev_sha, {})

    priv = doc.get("internal_private_defense_tier")
    if not isinstance(priv, dict) or priv.get("public_exposure") != "none":
        return make_receipt("contract", "FAIL", "invalid_private_tier_boundary", ev_sha, {})

    return make_receipt(
        "contract",
        "PASS",
        "pqc_hub_spoke_contract_verified",
        ev_sha,
        {
            "public_spokes": spoke_ids,
            "guidance_portal": portal["url"],
            "private_exposure": priv["public_exposure"],
        },
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Vericull PQC Evidence Gate & Hybrid Sidecar Verifier")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_cbom = sub.add_parser("cbom", help="Evaluate a pqc-inventory CycloneDX v1.6 CBOM")
    p_cbom.add_argument("path", help="Path to CycloneDX v1.6 CBOM JSON")

    p_tls = sub.add_parser("tls", help="Evaluate tls-pq-probe JSON output")
    p_tls.add_argument("path", help="Path to tls-pq-probe JSON output")
    p_tls.add_argument("--policy", choices=("strict", "kex-only"), default="strict")

    p_side = sub.add_parser("verify-sidecar", help="Verify Ed25519 + dual C11/Go pq-verify hybrid sidecar")
    p_side.add_argument("--artifact", required=True)
    p_side.add_argument("--classical-sig", required=True)
    p_side.add_argument("--pqsig", required=True)
    p_side.add_argument("--pinned-bundle", required=True)
    p_side.add_argument("--c11-bin", default=os.environ.get("PQ_VERIFY_C11_BIN", ""))
    p_side.add_argument("--go-bin", default=os.environ.get("PQ_VERIFY_GO_BIN", ""))

    p_con = sub.add_parser("check-contract", help="Validate docs/audit/pqc-hub-spoke-contract.json")
    p_con.add_argument("--contract", default=str(DEFAULT_CONTRACT))

    args = ap.parse_args(argv)
    if args.cmd == "cbom":
        p = Path(args.path)
        receipt = (
            evaluate_cbom_bytes(p.read_bytes())
            if p.is_file()
            else make_receipt("cbom", "FAIL", "missing_cbom_file", "0" * 64, {})
        )
    elif args.cmd == "tls":
        p = Path(args.path)
        receipt = (
            evaluate_tls_bytes(p.read_bytes(), policy=args.policy)
            if p.is_file()
            else make_receipt("tls", "FAIL", "missing_tls_probe_file", "0" * 64, {})
        )
    elif args.cmd == "verify-sidecar":
        c11_p = Path(args.c11_bin) if args.c11_bin else None
        go_p = Path(args.go_bin) if args.go_bin else None
        receipt = verify_hybrid_sidecar(
            Path(args.artifact),
            Path(args.classical_sig),
            Path(args.pqsig),
            Path(args.pinned_bundle),
            c11_p,
            go_p,
        )
    elif args.cmd == "check-contract":
        p = Path(args.contract)
        receipt = (
            evaluate_contract_bytes(p.read_bytes())
            if p.is_file()
            else make_receipt("contract", "FAIL", "missing_contract_file", "0" * 64, {})
        )
    else:
        return 1

    print(json.dumps(receipt, ensure_ascii=False, indent=2))
    return VERDICT_EXIT[receipt["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
