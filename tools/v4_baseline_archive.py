#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Fail-closed helper for verifying immutable archived v4.0.0/v4.0.1 baseline artifacts in a v5.0.0 repo.

Phase 9 keeps its signed v4 Merkle dossier. Phase 20 separately signs the live
v5 source tree and pins that historical dossier. A legacy verification run
needs the v4 bytes at the original paths so its negative controls can mutate
those bytes and check rejection. Build that view in a private temporary
directory after verifying the live v5 seal.

    python3 -I -B tools/v4_baseline_archive.py -- make verify-v4
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tarfile
from pathlib import Path

V5_MANIFEST_REL = "public/audit/v5-assurance-manifest.json"
V501_MANIFEST_REL = "public/audit/v5.0.1-assurance-manifest.json"
V4_RELEASE_MANIFEST_REL = "public/releases/manifest.json"
V4_ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
V4_SDK_REL = "public/releases/vericull-oss-sdk-v4.tar.gz"
V4_WITNESS_KIT_REL = "public/releases/vericull-witness-kit-v4.tar.gz"
V4_REFUTATION_KIT_REL = "public/releases/vericull-refutation-kit-20261123-20674f12.tar.gz"

SDK_V4_EVOLVED_FILES: frozenset[str] = frozenset({
    "src/worker.js",
    "src/ntsb.js",
    "src/token-store.js",
    "vericull/cli.py",
    "vericull/suite.py",
    "pyproject.toml",
})


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_v5_repo(root: Path) -> bool:
    return (root / V5_MANIFEST_REL).is_file()


def _extract_member_from_pinned_tar(
    archive_path: Path,
    expected_sha256: str,
    member_suffixes: tuple[str, ...],
) -> bytes | None:
    if archive_path.is_symlink() or not archive_path.is_file() or not expected_sha256:
        return None
    raw = archive_path.read_bytes()
    if _sha256_bytes(raw) != expected_sha256:
        return None
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split("/", 1)
            rel = parts[1] if len(parts) == 2 else m.name
            if rel in member_suffixes:
                fh = tf.extractfile(m)
                return fh.read() if fh is not None else None
    return None


def _assurance_artifact_sha256(root: Path, rel_path: str) -> str:
    am_path = root / V4_ASSURANCE_MANIFEST_REL
    if not am_path.is_file():
        return ""
    doc = json.loads(am_path.read_bytes().decode("utf-8"))
    arts = doc.get("artifacts")
    if isinstance(arts, dict):
        entry = arts.get(rel_path)
        if isinstance(entry, dict) and isinstance(entry.get("sha256"), str):
            return entry["sha256"]
    elif isinstance(arts, list):
        for entry in arts:
            if isinstance(entry, dict) and entry.get("path") == rel_path and isinstance(entry.get("sha256"), str):
                return entry["sha256"]
    return ""


def read_v4_archived_source(
    root: Path,
    rel: str,
    *,
    exclude_archive: str | None = None,
) -> bytes | None:
    """Return pinned v4.0.0 source bytes for an evolved v5 file, or None if unavailable/unpinned."""
    if not is_v5_repo(root):
        return None

    if rel in SDK_V4_EVOLVED_FILES:
        if exclude_archive == "sdk-v4":
            return None
        rm_path = root / V4_RELEASE_MANIFEST_REL
        if not rm_path.is_file():
            return None
        rm = json.loads(rm_path.read_bytes().decode("utf-8"))
        exp_sha = ((rm.get("artifacts") or {}).get("vericull-oss-sdk-v4.tar.gz") or {}).get("sha256") or ""
        if exp_sha != ARCHIVE_PINS[V4_SDK_REL]:
            return None
        return _extract_member_from_pinned_tar(root / V4_SDK_REL, exp_sha, (rel,))

    if rel == "package.json":
        # Non-circular cross-archive resolution: NEVER read an archive to verify itself.
        candidates: list[tuple[str, str, tuple[str, ...]]] = []
        if exclude_archive != "witness-kit":
            candidates.append((V4_WITNESS_KIT_REL, V4_WITNESS_KIT_REL, ("phase4/package.json",)))
        if exclude_archive != "refutation-kit":
            candidates.append((V4_REFUTATION_KIT_REL, V4_REFUTATION_KIT_REL, ("package.json",)))
        for art_key, tar_rel, suffixes in candidates:
            exp_sha = _assurance_artifact_sha256(root, art_key)
            if exp_sha != ARCHIVE_PINS[tar_rel]:
                continue
            data = _extract_member_from_pinned_tar(root / tar_rel, exp_sha, suffixes)
            if data is not None:
                return data
    return None

# Independent pins for the published v4 SDK and the two signed, deterministic kits.
ARCHIVE_PINS = {
    V4_SDK_REL: "16783e2847568e20ace5d1498e212cf146b6cbf469dadf65e29052cc300712f0",
    V4_WITNESS_KIT_REL: "b32fb4d782a80098cc6d83e9e6df3042368ce436c85227e21f953e6358f084a9",
    V4_REFUTATION_KIT_REL: "15670d6aecf109f131136c4b51db3f6953a157eea0ea6ec2e0620d8eda7c5c8c",
}


def _retain_git_evidence(source: Path, view: Path) -> None:
    """Reuse source Git objects and HEAD for historical probes, with a private writable index."""
    if not os.path.lexists(source / ".git"):
        return
    def git(*args: str) -> str:
        return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()
    head = git("rev-parse", "--verify", "HEAD")
    objects = git("rev-parse", "--path-format=absolute", "--git-path", "objects")
    subprocess.run(["git", "init", "--quiet", str(view)], check=True)
    (view / ".git/objects/info/alternates").write_text(objects + "\n")
    (view / ".git/HEAD").write_text(head + "\n")


def main(args: list[str]) -> int:
    if len(args) < 2 or args[0] != "--":
        raise ValueError("usage: v4_baseline_archive.py -- COMMAND [ARG ...]")
    root = Path(__file__).resolve().parents[1]
    seal_verifier = (
        "tools/run_phase20_v501_reseal.py"
        if (root / V501_MANIFEST_REL).is_file()
        else "tools/run_phase20_v5_reseal.py"
    )
    subprocess.run(
        [sys.executable, "-I", "-B", seal_verifier, "--verify"],
        cwd=root, check=True,
    )
    for rel, pinned in ARCHIVE_PINS.items():
        if (root / rel).is_symlink() or _sha256_bytes((root / rel).read_bytes()) != pinned:
            raise ValueError(f"v4 archive digest mismatch: {rel}")
    with tempfile.TemporaryDirectory(prefix="vericull-v4-audit-") as tmp:
        view = Path(tmp).resolve() / "view"
        # Keep caches and unexpected files visible to H-00's hygiene checks. Never
        # dereference source symlinks while copying or overwrite one with a legacy file.
        omit = shutil.ignore_patterns(".git", ".aws", ".ssh", ".gnupg", ".env", ".env.*", ".dev.vars*", "*.key",
                                      "*.pem", "node_modules", "build", "dist", "*.egg-info")
        shutil.copytree(root, view, symlinks=True, ignore=omit)
        for rel in sorted(SDK_V4_EVOLVED_FILES | {"package.json", "vericull/__init__.py"}):
            dest = view / rel
            if dest.resolve() != dest or not dest.is_file():
                raise ValueError(f"missing or symlinked source: {rel}")
            if rel == "vericull/__init__.py":
                data = _extract_member_from_pinned_tar(view / V4_SDK_REL, ARCHIVE_PINS[V4_SDK_REL], (rel,))
            else:
                data = read_v4_archived_source(view, rel)
            if data is None:
                raise ValueError(f"missing pinned v4 source: {rel}")
            if rel == "package.json" and data != read_v4_archived_source(view, rel, exclude_archive="witness-kit"):
                raise ValueError("v4 package metadata differs between the two historical kits")
            dest.write_bytes(data)
        # The public v4 build hardened its own compiler and header checks. The v5
        # SLSA recipe has a separate digest and stays in the live checkout.
        recipe = view / "tools/historical/native-v401.mk"
        target = view / "native/Makefile"
        if recipe.resolve() != recipe or target.resolve() != target:
            raise ValueError("unexpected symlink in historical native recipe")
        raw = recipe.read_bytes()
        if _sha256_bytes(raw) != "787d759ae16096d0bfc0751149fda90f3eb94a1c8a2d7f6d278062c1dd17bab7":
            raise ValueError("v4 public native Makefile digest mismatch")
        target.write_bytes(raw)
        _retain_git_evidence(root, view)
        print("Running v4 assurance on archived sources in a temporary checkout", flush=True)
        return subprocess.run(args[1:], cwd=view).returncode


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"v4 baseline verification failed: {exc}")
