#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Fail-closed helper for verifying immutable archived v5.0.0 baseline artifacts in a v5.0.1 repo.

Phase 20 (v5.0.0) keeps its signed 62-leaf Merkle dossier, SLSA v1.0 attestation,
and Epoch 17..20 chain. Phase 21 (v5.0.1) additively signs the live v5.0.1 tree
and chains directly off Epoch 20 while pinning the immutable v5.0.0 artifacts.
To audit the archived v5.0.0 proofs without weakening a single check, this helper
verifies the live v5.0.1 seal first, then materializes the pinned v5.0.0 source
files from the signed `vericull-oss-sdk-v5.tar.gz` archive inside an isolated
temporary directory and runs the requested v5.0.0 verification command there.

    python3 -I -B tools/v5_baseline_archive.py -- make verify-v5-baseline
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

V5_MANIFEST_REL = "public/audit/v5-assurance-manifest.json"
V5_MANIFEST_SHA256 = "aa5fd38a320dcd314dbfd133c4c15d3b772b155a06d33ad2d37b0a4814068717"
V5_SDK_REL = "public/releases/vericull-oss-sdk-v5.tar.gz"
V5_SDK_SHA256 = "a026d9e6e300b53c5ce0c97690df386e8e51cb5b6440af38e145fdbb5a5abd55"
V4_EPOCH15_PRIOR_HEAD = "15:8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041"

# Exact set of v5.0.0 runtime/native/JS/Python files evolved in v5.0.1.
# Every byte is restored from the pinned v5.0.0 SDK archive; nothing is synthesized.
V5_EVOLVED_FILES: tuple[str, ...] = (
    "native/example_c_smoke_v5.c",
    "native/vericull_v5_ac.inc",
    "native/vericull_v5_lex.inc",
    "native/vericull_v5_lexaux.inc",
    "public/scripts/verifier-core-v5-lex.js",
    "public/scripts/verifier-core-v5-lexaux.js",
    "public/scripts/verifier-core-v5-receipt.js",
    "public/scripts/verifier-core-v5.js",
    "src/worker.js",
    "vericull/cli_v5_ops.py",
    "vericull/core_v5_lex.py",
    "vericull/core_v5_lexaux.py",
    "vericull/core_v5_sweep.py",
    "vericull/exec_witness.py",
    "vericull/mcp_server.py",
    "vericull/semantic.py",
    "vericull/v5_source_manifest.json",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _retain_git_evidence(source: Path, view: Path) -> None:
    if not os.path.lexists(source / ".git"):
        return

    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()

    head = git("rev-parse", "--verify", "HEAD")
    objects = git("rev-parse", "--path-format=absolute", "--git-path", "objects")
    gitdir = view / ".git"
    (gitdir / "objects" / "info").mkdir(parents=True)
    (gitdir / "refs").mkdir()
    (gitdir / "HEAD").write_text(head + "\n", encoding="utf-8")
    (gitdir / "objects" / "info" / "alternates").write_text(objects + "\n", encoding="utf-8")
    for rel in ("packed-refs", "shallow"):
        src = Path(git("rev-parse", "--path-format=absolute", "--git-path", rel))
        if src.is_file():
            shutil.copyfile(src, gitdir / rel)
    refs_dir = Path(git("rev-parse", "--path-format=absolute", "--git-path", "refs"))
    if refs_dir.is_dir():
        shutil.copytree(refs_dir, gitdir / "refs", dirs_exist_ok=True)


def _resolve_prior_head(root: Path, spec: str) -> str:
    """Validate an external PRIOR_HEAD (<seq>:<64-hex>) across v4 (1..16), v5 (17..20), or v5.0.1 (21).

    Returns the v4-scoped PRIOR_HEAD to forward into `make verify-v4`:
      - For seq 1..16: forwards `<spec>` unchanged so verify-v4 checks it directly.
      - For seq 17..20: verifies `<hex>` against `attestation-chain-v5.json` (and for seq 20,
        also against `attestation-chain-v5.0.1.json` parent_chain_head_sha256) fail-closed,
        then returns the pinned v4 Epoch 15 checkpoint for v4 continuity.
      - For seq 21: verifies `<hex>` against `attestation-chain-v5.0.1.json` chain_head_sha256,
        then returns the pinned v4 Epoch 15 checkpoint for v4 continuity.
    """
    parts = spec.strip().split(":", 1)
    if len(parts) != 2 or not parts[0].isdigit():
        raise ValueError(f"malformed PRIOR_HEAD: {spec!r}")
    seq = int(parts[0])
    digest = parts[1].lower()
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError(f"malformed PRIOR_HEAD digest: {spec!r}")
    if 1 <= seq <= 16:
        return f"{seq}:{digest}"
    c5 = json.loads((root / "public/audit/attestation-chain-v5.json").read_text(encoding="utf-8"))
    c501 = json.loads((root / "public/audit/attestation-chain-v5.0.1.json").read_text(encoding="utf-8"))
    if 17 <= seq <= 20:
        entry = c5["entries"][seq - 17]
        if entry.get("entry_sha256") != digest:
            raise ValueError(f"PRIOR_HEAD Epoch {seq} digest mismatch against attestation-chain-v5.json")
        if seq == 20:
            if c5.get("chain_head_sha256") != digest:
                raise ValueError("PRIOR_HEAD Epoch 20 disagrees with v5 chain_head_sha256")
            if c501.get("parent_chain_head_sha256") != digest or c501["entries"][0].get("prev_entry_sha256") != digest:
                raise ValueError("PRIOR_HEAD Epoch 20 disagrees with v5.0.1 parent_chain_head_sha256")
        return V4_EPOCH15_PRIOR_HEAD
    if seq == 21:
        if c501.get("chain_head_sha256") != digest:
            raise ValueError("PRIOR_HEAD Epoch 21 disagrees with v5.0.1 chain_head_sha256")
        return V4_EPOCH15_PRIOR_HEAD
    raise ValueError(f"PRIOR_HEAD seq {seq} out of supported range 1..21")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    root = Path(__file__).resolve().parents[1]
    if len(args) == 2 and args[0] == "--resolve-prior-head":
        print(_resolve_prior_head(root, args[1]))
        return 0
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        raise ValueError("usage: v5_baseline_archive.py -- <command> [args..]")
    # 1. Always verify the live v5.0.1 publisher-signed seal first.
    subprocess.run(
        [sys.executable, "-I", "-B", "tools/run_phase20_v501_reseal.py", "--verify"],
        cwd=root,
        check=True,
    )

    # 2. Verify pinned v5.0.0 manifest and SDK archive digests before extraction.
    m5_path = root / V5_MANIFEST_REL
    if m5_path.is_symlink() or _sha256_bytes(m5_path.read_bytes()) != V5_MANIFEST_SHA256:
        raise ValueError(f"v5.0.0 manifest digest mismatch: {V5_MANIFEST_REL}")
    m5 = json.loads(m5_path.read_text(encoding="utf-8"))
    if m5["artifacts"][V5_SDK_REL]["sha256"] != V5_SDK_SHA256:
        raise ValueError("v5.0.0 manifest SDK pin disagrees with hardcoded pin")

    sdk_path = root / V5_SDK_REL
    if sdk_path.is_symlink() or not sdk_path.is_file():
        raise ValueError(f"missing or symlinked v5.0.0 archive: {V5_SDK_REL}")
    sdk_raw = sdk_path.read_bytes()
    if _sha256_bytes(sdk_raw) != V5_SDK_SHA256:
        raise ValueError(f"v5.0.0 archive digest mismatch: {V5_SDK_REL}")

    members: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(sdk_raw), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split("/", 1)
            rel = parts[1] if len(parts) == 2 else m.name
            if rel in V5_EVOLVED_FILES:
                fh = tf.extractfile(m)
                if fh is not None:
                    members[rel] = fh.read()

    missing = [rel for rel in V5_EVOLVED_FILES if rel not in members]
    if missing:
        raise ValueError(f"missing pinned v5.0.0 files in archive: {', '.join(missing)}")

    with tempfile.TemporaryDirectory(prefix="vericull-v5-audit-") as tmp:
        view = Path(tmp).resolve() / "view"
        omit = shutil.ignore_patterns(
            ".git", ".aws", ".ssh", ".gnupg", ".env", ".env.*", ".dev.vars*",
            "*.key", "node_modules", "build", "dist", "*.egg-info",
        )
        shutil.copytree(root, view, symlinks=True, ignore=omit)
        for rel in V5_EVOLVED_FILES:
            dest = view / rel
            if dest.resolve() != dest or not dest.is_file():
                raise ValueError(f"missing or symlinked destination: {rel}")
            dest.write_bytes(members[rel])
        _retain_git_evidence(root, view)
        return subprocess.run(args, cwd=view, check=False).returncode


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, tarfile.TarError) as exc:
        print(f"v5 baseline verification failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
