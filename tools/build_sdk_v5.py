#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
Deterministic Builder & Verifier for `public/releases/vericull-oss-sdk-v5.tar.gz`.

Packages the Vericull v5.0.0 ABI 500 source SDK (C11 pure core, Python package with all
7 family gates + calc-gate + STDIO MCP server + Track 2 semantic analyzer + zero-egress
execution witness, JS verifier core, and fail-closed Worker/NTSB sources with ZERO
hardcoded `.vercel.app` origins or internal operational metadata).

Usage:
    python3 -B tools/build_sdk_v5.py --write
    python3 -I -B tools/build_sdk_v5.py --verify
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_PATH = ROOT / "public" / "releases" / "vericull-oss-sdk-v5.tar.gz"
SOURCE_DATE_EPOCH = 1794355200  # 2026-11-11T00:00:00Z (canonical v5 epoch)
ARCHIVE_PREFIX = "vericull-oss-sdk-v5"

SDK_V5_MAKEFILE = """# Vericull v5.0.0 Open-Source SDK Makefile (C11 ABI 500 + C++17 + Pure-Stdlib Python + Node)
# SPDX-License-Identifier: MIT OR Apache-2.0
PYTHON ?= python3
PYTHON_ISO ?= python3 -I

.PHONY: all native corpus train test clean

all: native

native:
\t$(MAKE) -C native all smoke

corpus: native
\t$(PYTHON_ISO) tools/build_corpus.py

train: corpus
\t$(PYTHON_ISO) tools/train_vericull_gbdt.py

test: native
\t$(PYTHON_ISO) public/verify/vericull_verify.py public/data/forensic-dossiers.json --key 418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e --bundle-hash 95794f66e1f469b48a4d5b981581f77369c9f58835c29e344743ab9bdf4b7b71
\t$(PYTHON_ISO) public/releases/vericull_cli.py verify public/data/forensic-dossiers.json --key 418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e --bundle-hash 95794f66e1f469b48a4d5b981581f77369c9f58835c29e344743ab9bdf4b7b71
\t$(PYTHON) -B -m vericull verify public/data/forensic-dossiers.json --key 418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e --bundle-hash 95794f66e1f469b48a4d5b981581f77369c9f58835c29e344743ab9bdf4b7b71
\t$(PYTHON_ISO) public/releases/vericull_cli.py audit --preset default >/dev/null
\t$(PYTHON_ISO) public/releases/vericull_cli.py arena --preset default >/dev/null
\t$(PYTHON_ISO) public/releases/vericull_cli.py rtl-prove --preset RTL-01 >/dev/null
\t$(PYTHON_ISO) public/releases/vericull_cli.py route-budget --preset default >/dev/null
\t$(PYTHON_ISO) public/releases/vericull_cli.py memory-promote --preset default >/dev/null
\t$(PYTHON) -B -m vericull doctor --json >/dev/null
\tnode --test tests/counterexamples.test.mjs
\t$(PYTHON_ISO) -c "import hashlib, sys; lines=[l.strip().split('  ',1) for l in open('SHA256SUMS.txt') if l.strip()]; bad=[n for h,n in lines if hashlib.sha256(open(n,'rb').read()).hexdigest()!=h]; sys.exit('FAIL  SHA256SUMS mismatch: ' + repr(bad)) if bad else print('OK    SHA256SUMS verified:', len(lines), 'files')"

clean:
\t$(MAKE) -C native clean
"""

SDK_V5_FILES: tuple[str, ...] = (
    "CONTRIBUTING.md",
    "LICENSE-APACHE",
    "LICENSE-MIT",
    "README.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.txt",
    "corpus/real-oss-cve-v2.json",
    "corpus/vericull_benchmark_v4.jsonl",
    "package.json",
    "pyproject.toml",
    "wrangler.example.json",
    "include/vericull_core.h",
    "include/vericull_core_v5.h",
    "native/Makefile",
    "native/example_c_smoke.c",
    "native/example_c_smoke_v5.c",
    "native/vericull-gbdt-v4.json",
    "native/vericull-gbdt-v5.json",
    "native/vericull_core.cpp",
    "native/vericull_core_v5.c",
    "native/vericull_v5_ac.inc",
    "native/vericull_v5_gbdt_recall.inc",
    "native/vericull_v5_lex.inc",
    "native/vericull_v5_lexaux.inc",
    "native/vericull_v5_lexidx.inc",
    "native/vericull_v5_lexutil.inc",
    "native/vericull_v5_math.inc",
    "public/data/forensic-dossiers.json",
    "public/fonts/OFL.txt",
    "public/releases/manifest.json",
    "public/releases/sample-pr-scan.sarif.json",
    "public/releases/vericull-sarif-gate.yml",
    "public/releases/vericull_cli.py",
    "public/scripts/verifier-core.js",
    "public/scripts/verifier-core-v5.js",
    "public/scripts/verifier-core-v5-audit.js",
    "public/scripts/verifier-core-v5-features.js",
    "public/scripts/verifier-core-v5-lex.js",
    "public/scripts/verifier-core-v5-lexaux.js",
    "public/scripts/verifier-core-v5-receipt.js",
    "public/verify/vericull_verify.py",
    "src/family-gates.js",
    "src/ntsb.js",
    "src/request-body.js",
    "src/sarif.js",
    "src/token-store.js",
    "src/worker.js",
    "tests/counterexamples.test.mjs",
    "tests/fixtures/counterexamples-20261113.json",
    "tests/reference-doc-test-signer.mjs",
    "tests/run_counterexamples.py",
    "tools/build_corpus.py",
    "tools/release-publisher-pin.json",
    "tools/sync_standalone_py.py",
    "tools/train_vericull_gbdt.py",
    "vericull/__init__.py",
    "vericull/__main__.py",
    "vericull/calc_gate.py",
    "vericull/cli.py",
    "vericull/cli_ux.py",
    "vericull/cli_v5_ops.py",
    "vericull/core.py",
    "vericull/core_v5.py",
    "vericull/core_v5_adjudicate.py",
    "vericull/core_v5_features.py",
    "vericull/core_v5_lex.py",
    "vericull/core_v5_lexaux.py",
    "vericull/core_v5_native.py",
    "vericull/core_v5_receipt.py",
    "vericull/core_v5_source.py",
    "vericull/core_v5_sweep.py",
    "vericull/cve_pack.py",
    "vericull/data/forensic-dossiers.json",
    "vericull/exec_witness.py",
    "vericull/family_gates.py",
    "vericull/mcp_server.py",
    "vericull/semantic.py",
    "vericull/suite.py",
    "vericull/v5_source_manifest.json",
)

FORBIDDEN_ARCHIVE_TOKENS: tuple[bytes, ...] = (
    b".vercel.app",
)
REAL_PEM_KEY_RE = re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{20,}")


def build_sdk_v5_bytes() -> tuple[bytes, str, int]:
    generated_files: dict[str, bytes] = {
        "Makefile": SDK_V5_MAKEFILE.encode("utf-8"),
    }
    unique_files = sorted(set(SDK_V5_FILES) | set(generated_files.keys()))
    file_entries: list[tuple[str, bytes]] = []
    sum_lines: list[str] = []
    for rel in unique_files:
        if rel in generated_files:
            data = generated_files[rel]
        else:
            p = ROOT / rel
            if not p.is_file():
                raise RuntimeError(f"missing SDK v5 input file: {rel}")
            data = p.read_bytes()
        for tok in FORBIDDEN_ARCHIVE_TOKENS:
            if tok in data:
                raise RuntimeError(f"OPSEC refusal: forbidden token {tok!r} in SDK v5 member {rel}")
        if REAL_PEM_KEY_RE.search(data):
            raise RuntimeError(f"OPSEC refusal: embedded private key material found in SDK v5 member {rel}")
        sha = hashlib.sha256(data).hexdigest()
        file_entries.append((f"{ARCHIVE_PREFIX}/{rel}", data))
        sum_lines.append(f"{sha}  {rel}")

    sums_bytes = ("\n".join(sum_lines) + "\n").encode("utf-8")
    file_entries.append((f"{ARCHIVE_PREFIX}/SHA256SUMS.txt", sums_bytes))
    file_entries.sort(key=lambda x: x[0])

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for arcname, data in file_entries:
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mtime = SOURCE_DATE_EPOCH
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(data))

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=SOURCE_DATE_EPOCH) as gz:
        gz.write(tar_buf.getvalue())
    out_bytes = gz_buf.getvalue()
    return out_bytes, hashlib.sha256(out_bytes).hexdigest(), len(file_entries)


def main() -> int:
    ap = argparse.ArgumentParser(description="Build or verify deterministic Vericull v5.0.0 OSS SDK archive")
    ap.add_argument("--write", action="store_true", help="Write public/releases/vericull-oss-sdk-v5.tar.gz")
    ap.add_argument("--verify", action="store_true", help="Verify on-disk archive matches deterministic rebuild")
    args = ap.parse_args()
    if not args.write and not args.verify:
        ap.error("Specify --write and/or --verify")

    raw, sha, count = build_sdk_v5_bytes()
    if args.write:
        OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        OUT_PATH.write_bytes(raw)
    if args.verify or args.write:
        disk = OUT_PATH.read_bytes()
        if disk != raw:
            raise RuntimeError(
                f"vericull-oss-sdk-v5.tar.gz disagrees with deterministic rebuild "
                f"(disk={hashlib.sha256(disk).hexdigest()}, built={sha})"
            )
    print(json.dumps({"archive": str(OUT_PATH.relative_to(ROOT)), "bytes": len(raw), "members": count, "sha256": sha, "verified": True}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
