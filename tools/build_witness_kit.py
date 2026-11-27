#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Deterministic builder and verifier for public/releases/vericull-witness-kit-v4.tar.gz.

Packages the exact unmodified public/releases/vericull-oss-sdk-v4.tar.gz archive (under
sdk-archive/vericull-oss-sdk-v4.tar.gz so cloud witnesses hash and unpack the real SDK archive
bytes directly, M-05) together with the 11 Phase 4 verification files (under phase4/) — 12
checksummed payload files — plus the sorted KIT_SHA256SUMS.txt index (13 regular files total).

Produces a deterministic gzip-compressed USTAR tar archive (mtime=0, uid=0, gid=0, root/root,
sorted entries). `python3 -I -B tools/build_witness_kit.py --verify` authenticates
assurance-manifest.json under Ed25519 against tools/release-publisher-pin.json and accepts
either exact compressed gzip bytes (`exact_gzip_bytes`) or, on hosts with a different zlib
implementation such as zlib-ng, an authenticated on-disk SHA-256 with byte-identical decompressed
USTAR tar bytes (`authenticated_sha_and_exact_tar_bytes`).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import gzip
import hashlib
import io
import json
import os
import tarfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SDK_TAR_REL = "public/releases/vericull-oss-sdk-v4.tar.gz"
SDK_KIT_REL = "sdk-archive/vericull-oss-sdk-v4.tar.gz"
OUT_TAR_REL = "public/releases/vericull-witness-kit-v4.tar.gz"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"
PUBLISHER_PIN_REL = "tools/release-publisher-pin.json"
TOP_DIR = "vericull-witness-kit-v4"

PHASE4_FILES: tuple[str, ...] = (
    "clouds/vericull_cloud_witness.py",
    "corpus/adversarial-evasion-256.v1.json",
    "data/standards/external-security-oracles.v1.json",
    "package.json",
    "public/audit/binary-facts.json",
    "tests/formal/asan_boundary_harness.c",
    "tests/oracle_negative_controls.py",
    "tools/eval_external_oracles_js.mjs",
    "tools/release-publisher-pin.json",
    "tools/run_adversarial_benchmark.py",
    "tools/run_external_oracles.py",
)

EXPECTED_KIT_FILES: int = 1 + len(PHASE4_FILES)  # 1 SDK archive + 11 Phase 4 files = 12


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _exec_module_from_source(name: str, path: Path):
    """Compile and execute a trusted local Python module directly from UTF-8 source bytes
    on disk without reading any `__pycache__/*.pyc` bytecode cache."""
    raw = path.read_bytes()
    mod = types.ModuleType(name)
    mod.__file__ = str(path)
    mod.__package__ = ""
    code = compile(raw.decode("utf-8"), str(path), "exec")
    exec(code, mod.__dict__)
    return mod


def _load_sign_manifest_mod():
    sm_path = Path(__file__).resolve().parent / "sign_assurance_manifest.py"
    if not sm_path.is_file():
        return None
    return _exec_module_from_source("vc_sign_manifest_wk", sm_path)


def _read_candidate_capped(root: Path, rel: str, sm_mod, *, root_fd: int | None = None) -> bytes:
    try:
        raw, err = sm_mod._read_capped_regular_file_under_root(
            root, rel, sm_mod.MAX_BOUND_EXTRA_BYTES, root_fd=root_fd
        )
    except OSError as exc:
        raise RuntimeError(f"witness kit source file read failed ({exc}): {rel}") from exc
    if err == "missing":
        raise FileNotFoundError(f"missing witness kit source file: {rel}")
    if err is not None or raw is None:
        raise RuntimeError(f"witness kit source file invalid ({err}): {rel}")
    return raw


def collect_entries(root: Path, sm_mod=None, *, root_fd: int | None = None) -> list[tuple[str, bytes, int]]:
    if sm_mod is None:
        sm_mod = _load_sign_manifest_mod()
    if sm_mod is None:
        raise RuntimeError("sign_assurance_manifest helper unavailable for confined witness-kit reads")
    entries: dict[str, tuple[bytes, int]] = {}
    owned_fd: int | None = None
    if root_fd is None:
        owned_fd = sm_mod.open_candidate_root_fd(root)
        cur_root_fd: int | None = owned_fd
    else:
        cur_root_fd = root_fd
    try:
        sdk_raw = _read_candidate_capped(root, SDK_TAR_REL, sm_mod, root_fd=cur_root_fd)
        entries[SDK_KIT_REL] = (sdk_raw, 0o644)

        for rel in PHASE4_FILES:
            data = _read_candidate_capped(root, rel, sm_mod, root_fd=cur_root_fd)
            mode = 0o755 if rel.endswith((".py", ".sh")) else 0o644
            entries["phase4/" + rel] = (data, mode)
    finally:
        if owned_fd is not None:
            os.close(owned_fd)

    if len(entries) != EXPECTED_KIT_FILES:
        raise RuntimeError(f"expected {EXPECTED_KIT_FILES} kit entries, got {len(entries)}")

    sums_lines = [f"{sha256_bytes(entries[k][0])}  {k}" for k in sorted(entries)]
    entries["KIT_SHA256SUMS.txt"] = (("\n".join(sums_lines) + "\n").encode("utf-8"), 0o644)

    return [(k, entries[k][0], entries[k][1]) for k in sorted(entries)]


def build_tar_gz_bytes(root: Path, *, sm_mod=None, root_fd: int | None = None) -> tuple[bytes, int]:
    entries = collect_entries(root, sm_mod=sm_mod, root_fd=root_fd)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            seen_dirs: set[str] = set()
            for rel, data, mode in entries:
                full = f"{TOP_DIR}/{rel}"
                parts = full.split("/")[:-1]
                cur = ""
                for part in parts:
                    cur = f"{cur}/{part}" if cur else part
                    if cur not in seen_dirs:
                        seen_dirs.add(cur)
                        dti = tarfile.TarInfo(name=cur)
                        dti.type = tarfile.DIRTYPE
                        dti.mode = 0o755
                        dti.uid = 0
                        dti.gid = 0
                        dti.uname = "root"
                        dti.gname = "root"
                        dti.mtime = 0
                        tf.addfile(dti)
                ti = tarfile.TarInfo(name=full)
                ti.size = len(data)
                ti.mode = mode
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                ti.mtime = 0
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue(), len(entries) - 1  # count excluding KIT_SHA256SUMS.txt


def authenticated_manifest_entry(root: Path, rel: str, *, root_fd: int | None = None):
    """Authenticate assurance-manifest.json via confined root_fd + O_NOFOLLOW read and the shared
    strict schema + Ed25519 envelope verifier against the trusted publisher pin BEFORE reading
    candidate archive or inputs."""
    try:
        sm = _load_sign_manifest_mod()
        if sm is None:
            return None, None, None, "unable to load sign_assurance_manifest module"
        pin_path = Path(__file__).resolve().parent / "release-publisher-pin.json"
        manifest_p = root / ASSURANCE_MANIFEST_REL
        try:
            man_raw, man_err = sm._read_capped_regular_file_under_root(
                root, ASSURANCE_MANIFEST_REL, sm.MAX_MANIFEST_BYTES, root_fd=root_fd
            )
        except OSError as exc:
            man_raw, man_err = None, f"read_error:{exc.errno}"
        if man_err is not None or man_raw is None:
            return None, None, sm, f"{ASSURANCE_MANIFEST_REL}: {man_err or 'manifest unreadable'}"
        errs, doc = sm.verify_manifest_envelope(manifest_p, pin_path, manifest_bytes=man_raw)
        if errs or doc is None:
            return None, None, sm, "; ".join(errs) if errs else "manifest envelope invalid"
        entry = (doc.get("artifacts") or {}).get(rel)
        if not isinstance(entry, dict) or type(entry.get("sha256")) is not str or type(entry.get("bytes")) is not int:
            return None, None, sm, f"manifest missing valid artifact entry for {rel}"
        return entry["sha256"], entry["bytes"], sm, None
    except Exception as exc:
        return None, None, None, str(exc)


def authenticated_manifest_sha256(root: Path, rel: str) -> str | None:
    sha, _, _, _ = authenticated_manifest_entry(root, rel)
    return sha


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Build or verify deterministic Vericull Phase 4 witness kit archive")
    ap.add_argument(
        "--verify",
        action="store_true",
        help="Verify existing archive against Ed25519-signed manifest and deterministic rebuild (exact gzip or exact decompressed tar)",
    )
    ap.add_argument("--repo-root", type=Path, default=ROOT)
    args = ap.parse_args(argv)

    root = args.repo_root.resolve()
    out = root / OUT_TAR_REL

    if args.verify:
        sm_pre = _load_sign_manifest_mod()
        if sm_pre is None:
            print(json.dumps({"verify": "MISMATCH", "archive": OUT_TAR_REL, "bytes": 0, "file_count": 0, "sha256": "", "manifest_signature_verified": False, "verify_mode": "mismatch", "error": "unable to load sign_assurance_manifest module"}, sort_keys=True))
            return 1
        try:
            cand_root_fd = sm_pre.open_candidate_root_fd(root)
        except OSError as exc:
            print(json.dumps({"verify": "MISMATCH", "archive": OUT_TAR_REL, "bytes": 0, "file_count": 0, "sha256": "", "manifest_signature_verified": False, "verify_mode": "mismatch", "error": str(exc)}, sort_keys=True))
            return 1
        try:
            # Authenticate Ed25519 manifest envelope FIRST to obtain signed archive byte length and SHA-256
            # BEFORE reading the candidate archive or rebuilding from candidate files (all under one root_fd).
            auth_sha, auth_bytes, sm, auth_err = authenticated_manifest_entry(root, OUT_TAR_REL, root_fd=cand_root_fd)
            if not auth_sha or auth_bytes is None or sm is None:
                print(
                    json.dumps(
                        {
                            "verify": "MISMATCH",
                            "archive": OUT_TAR_REL,
                            "bytes": 0,
                            "file_count": 0,
                            "sha256": "",
                            "manifest_signature_verified": False,
                            "verify_mode": "mismatch",
                            "error": auth_err or "manifest authentication failed",
                        },
                        sort_keys=True,
                    )
                )
                return 1
            try:
                disk_bytes, disk_err = sm._read_bounded_regular_file_under_root(
                    root, OUT_TAR_REL, auth_bytes, root_fd=cand_root_fd
                )
            except OSError as exc:
                disk_bytes, disk_err = None, f"read_error:{exc.errno} ({OUT_TAR_REL}: {exc})"
            if disk_err is not None or disk_bytes is None:
                err_msg = disk_err or "archive unreadable"
                if OUT_TAR_REL not in err_msg:
                    err_msg = f"{OUT_TAR_REL}: {err_msg}"
                print(
                    json.dumps(
                        {
                            "verify": "MISMATCH",
                            "archive": OUT_TAR_REL,
                            "bytes": 0,
                            "file_count": 0,
                            "sha256": "",
                            "manifest_signature_verified": True,
                            "verify_mode": "mismatch",
                            "error": err_msg,
                        },
                        sort_keys=True,
                    )
                )
                return 1
            disk_sha = sha256_bytes(disk_bytes)
            manifest_sha_ok = disk_sha == auth_sha
            if not manifest_sha_ok:
                print(
                    json.dumps(
                        {
                            "verify": "MISMATCH",
                            "archive": OUT_TAR_REL,
                            "bytes": len(disk_bytes),
                            "file_count": 0,
                            "sha256": disk_sha,
                            "manifest_signature_verified": True,
                            "verify_mode": "mismatch",
                        },
                        sort_keys=True,
                    )
                )
                return 1
            try:
                raw, file_count = build_tar_gz_bytes(root, sm_mod=sm, root_fd=cand_root_fd)
            except (FileNotFoundError, RuntimeError, OSError) as exc:
                print(
                    json.dumps(
                        {
                            "verify": "MISMATCH",
                            "archive": OUT_TAR_REL,
                            "bytes": len(disk_bytes),
                            "file_count": 0,
                            "sha256": disk_sha,
                            "manifest_signature_verified": True,
                            "verify_mode": "mismatch",
                            "error": str(exc),
                        },
                        sort_keys=True,
                    )
                )
                return 1
            exact_bytes_ok = disk_bytes == raw
            # Fallback for hosts whose zlib deflate (e.g. zlib-ng) differs from the reference zlib:
            # require Ed25519-authenticated manifest SHA-256 match AND byte-identical decompressed USTAR tar bytes.
            tar_equiv_ok = False
            if not exact_bytes_ok:
                try:
                    tar_equiv_ok = gzip.decompress(disk_bytes) == gzip.decompress(raw)
                except Exception:
                    tar_equiv_ok = False
            ok = (exact_bytes_ok or tar_equiv_ok) and file_count == EXPECTED_KIT_FILES
            print(
                json.dumps(
                    {
                        "verify": "ok" if ok else "MISMATCH",
                        "archive": OUT_TAR_REL,
                        "bytes": len(disk_bytes),
                        "file_count": file_count,
                        "sha256": disk_sha,
                        "manifest_signature_verified": True,
                        "verify_mode": (
                            "exact_gzip_bytes"
                            if exact_bytes_ok
                            else ("authenticated_sha_and_exact_tar_bytes" if tar_equiv_ok else "mismatch")
                        ),
                    },
                    sort_keys=True,
                )
            )
            return 0 if ok else 1
        finally:
            os.close(cand_root_fd)

    if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise RuntimeError(
            "FAIL-CLOSED: writing public/releases/vericull-witness-kit-v4.tar.gz mutates a signed v4.0.x artifact; "
            "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
        )
    sm = _load_sign_manifest_mod()
    if sm is None:
        raise RuntimeError("FAIL-CLOSED: trusted sign_assurance_manifest.py helper required for confined publisher write")
    pub_root_fd = sm.open_candidate_root_fd(root)
    try:
        raw, file_count = build_tar_gz_bytes(root, sm_mod=sm, root_fd=pub_root_fd)
        digest = sha256_bytes(raw)
        sm.write_bytes_atomic_under_root(
            root, OUT_TAR_REL, raw, root_fd=pub_root_fd, mode=0o644, tmp_prefix=".witness-kit-"
        )
    finally:
        os.close(pub_root_fd)
    print(
        json.dumps(
            {
                "written": OUT_TAR_REL,
                "bytes": len(raw),
                "file_count": file_count,
                "sha256": digest,
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        sys.exit(2)
