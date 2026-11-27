#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Deterministic builder and verifier for standalone redistribution kit bundles.

Wraps each unchanged Ed25519-signed v4.0.x kit tarball (`vericull-witness-kit-v4.tar.gz` and
`vericull-refutation-kit-20261123-20674f12.tar.gz`) together with its required redistribution
sidecars (`LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, and `README-VERIFY.txt`) into an unsigned
distribution wrapper archive under `public/releases/bundles/`:

  - public/releases/bundles/vericull-witness-kit-v4-dist.tar.gz
  - public/releases/bundles/vericull-refutation-kit-20261123-20674f12-dist.tar.gz

The signed Ed25519 digest in `public/audit/assurance-manifest.json` applies to the **inner**
signed `.tar.gz` file inside each distribution bundle (never the outer wrapper). `README-VERIFY.txt`
records the inner tarball's exact signed SHA-256, the trusted-verifier external-pin command
(`SECURITY.md`), and (for the frozen refutation kit) the required external diagnostic check (`NC-21a`).

Usage:
    VERICULL_PUBLISHER_BUILD=1 python3 -I -B tools/build_kit_bundles.py [--repo-root PATH]
    python3 -I -B tools/build_kit_bundles.py --verify [--repo-root PATH]
    python3 -I -B tools/build_kit_bundles.py --extract-kit ARCHIVE --kit witness|refutation \\
      --dest FRESH_DIR --repo-root CANDIDATE_REPO [--pin TRUSTED_PIN_JSON]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import errno
import gzip
import hashlib
from html.parser import HTMLParser
import io
import json
import os
import re
import stat
import tarfile
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PUBLISHER_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
PUBLISHER_FPR_SHA256 = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"

SIDECAR_FILES: tuple[str, ...] = (
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "NOTICE",
)

BUNDLES: tuple[dict[str, str], ...] = (
    {
        "name": "vericull-witness-kit-v4-dist",
        "inner_rel": "public/releases/vericull-witness-kit-v4.tar.gz",
        "out_rel": "public/releases/bundles/vericull-witness-kit-v4-dist.tar.gz",
        "kind": "witness",
    },
    {
        "name": "vericull-refutation-kit-20261123-20674f12-dist",
        "inner_rel": "public/releases/vericull-refutation-kit-20261123-20674f12.tar.gz",
        "out_rel": "public/releases/bundles/vericull-refutation-kit-20261123-20674f12-dist.tar.gz",
        "kind": "refutation",
    },
)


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
        raise RuntimeError("unable to load sign_assurance_manifest.py")
    return _exec_module_from_source("vc_sign_manifest_kb", sm_path)


def _make_readme(bundle: dict[str, str], inner_sha: str, inner_bytes: int) -> bytes:
    inner_name = Path(bundle["inner_rel"]).name
    extracted_root = inner_name[:-len(".tar.gz")] if inner_name.endswith(".tar.gz") else inner_name
    lines = [
        f"# Standalone Distribution Bundle: {bundle['name']}",
        "",
        "IMPORTANT: This outer `.tar.gz` wrapper and this `README-VERIFY.txt` are **unsigned",
        "informational packaging** (NOT a trust source). The outer wrapper simply delivers the",
        "unchanged Ed25519-signed inner kit tarball alongside its required MIT / Apache-2.0",
        "redistribution sidecars (`LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`).",
        "",
        "## Signed Inner Tarball Identity (Cross-Check Against Authenticated Checkout)",
        "",
        f"- Inner signed archive: `{inner_name}`",
        f"- Extracted root directory: `{extracted_root}/`",
        f"- Exact signed byte size: `{inner_bytes}`",
        f"- Expected signed SHA-256 (informational copy; confirm via trusted verifier below): `{inner_sha}`",
        f"- Pinned publisher Ed25519 public key: `{PUBLISHER_PUBKEY_HEX}`",
        f"- Publisher key SHA-256 fingerprint: `{PUBLISHER_FPR_SHA256}`",
        "",
        "## Mandatory Authentication and Extraction (Trusted Verifier Single-Read Extract)",
        "",
        "Do NOT rely on this unsigned README or on verifier scripts inside an untrusted candidate",
        "checkout as your trust source. See the authoritative procedure in trusted `SECURITY.md`.",
        "Authenticate `/path/to/candidate` using a separately trusted Vericull installation",
        "`/path/to/trusted` with an explicit external pin, then authenticate and extract the inner",
        "tarball in ONE single-read step from the exact retained authenticated bytes (bounded",
        "regular-file read, zero TOCTOU reopen):",
        "",
        "```bash",
        "python3 -I -B /path/to/trusted/tools/sign_assurance_manifest.py --verify \\",
        "  --repo-root /path/to/candidate \\",
        "  --pin /path/to/trusted/tools/release-publisher-pin.json && \\",
        "python3 -I -B /path/to/trusted/tools/h00_audit.py --verify \\",
        "  --repo-root /path/to/candidate && \\",
        "python3 -I -B /path/to/trusted/tools/build_kit_bundles.py \\",
        f"  --extract-kit {inner_name} \\",
        f"  --kit {bundle['kind']} \\",
        "  --dest /path/to/private-parent/fresh-dir \\",
        "  --repo-root /path/to/candidate \\",
        "  --pin /path/to/trusted/tools/release-publisher-pin.json",
        "```",
        "",
        "Trust precondition: `/path/to/private-parent` MUST be a verifier-controlled private",
        "directory owned by the invoking user and not group/world-writable (e.g. `0700`),",
        "under trusted non-writable or root-sticky ancestor directories up to `/` with no `..`",
        "or caller-supplied symlinks (only root-owned macOS `/var`/`/tmp`/`/etc -> private/*`",
        "system aliases are explicitly validated), and MUST remain under exclusive verifier",
        "writer control through both handoff AND destructive error cleanup (`--extract-kit` pins",
        "open descriptors across the full ancestor chain and extracted entries and verifies",
        "ancestors, destination, member roster, inode bindings, and file contents through retained",
        "descriptors before exiting `0`; POSIX `lstat` + `unlink`/`rmdir` cleanup is non-atomic",
        "under a concurrent same-UID writer and a pre-return check cannot prevent subsequent",
        "concurrent writes after exit). Only treat the unpacked",
        f"`/path/to/private-parent/fresh-dir/{extracted_root}` tree as authenticated after",
        "the chained command exits `0` with `\"status\": \"INNER_TARBALL_AUTHENTICATED_AND_EXTRACTED\"`.",
        "",
    ]
    if bundle["kind"] == "refutation":
        lines.extend([
            "## Required External Diagnostic Check for the Frozen v4.0.0 Refutation Kit",
            "",
            "Inside the immutable sealed tarball, `refute.py --self-test` control `NC-KIT-2` checks",
            "only that the bundled evaluator exits non-zero with the wrapper message; do NOT cite",
            "standalone `3/3` alone as proof that a summary tamper is distinguished from a crash.",
            f"After authenticating and unpacking the verified inner tarball into `<kit_dir>` (i.e. `/path/to/private-parent/fresh-dir/{extracted_root}`),",
            "run the summary-tamper diagnostic on a **disposable copy** `<tmp_copy>` so the",
            "authenticated `<kit_dir>` remains unmodified (matching `NC-21a` in `tests/negative-controls.test.mjs`):",
            "",
            "1. Copy `<kit_dir>` to a disposable directory: `cp -R <kit_dir> <tmp_copy>`.",
            "2. Mutate `summary.disclosed_blind_spot_misses` to `0` in `<tmp_copy>/public/audit/phase7-spub-report.json`.",
            "3. Run `python3 -I -B <tmp_copy>/tools/run_phase7_spub_eval.py --verify --repo-root <tmp_copy>`.",
            "4. Require exit code `1` (not crash exit `2`), structured JSON `\"verify\": \"FAIL\"` on stderr,",
            "   and the exact diagnostic `\"recomputed summary disagrees with report on disk\"`.",
            "",
            "Note also that the frozen `README.md` inside the signed inner tarball shows the short",
            "in-repo verification command; use the trusted-verifier + explicit `--pin` command above",
            "when authenticating an untrusted checkout (scheduled for update in the signed v5.0.0 kit).",
            "",
        ])
    return ("\n".join(lines)).encode("utf-8")


def _gzip_stream_equals_bytes(gz_bytes: bytes, expected_tar: bytes, chunk_size: int = 65536) -> bool:
    """Incrementally read `gz_bytes` via `GzipFile.read()` with each application-visible read
    capped at `min(chunk_size, expected_len - offset + 1)`, stopping on the first differing chunk
    or the first decompressed byte past `len(expected_tar)`."""
    expected_len = len(expected_tar)
    offset = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(gz_bytes), mode="rb") as gz:
            while True:
                to_read = min(chunk_size, (expected_len - offset) + 1)
                chunk = gz.read(to_read)
                if not chunk:
                    return offset == expected_len
                next_offset = offset + len(chunk)
                if next_offset > expected_len:
                    return False
                if chunk != expected_tar[offset:next_offset]:
                    return False
                offset = next_offset
    except Exception:
        return False


DirIdentity = tuple[int, int]
FileIdentity = tuple[int, int, int, int, int]


def _check_ancestor_alias_entries(
    anc_fds: list[int],
    anc_symlinks: list[tuple[int, str, str, DirIdentity]],
    *,
    owner_uid: int = 0,
) -> str | None:
    """Re-verify every validated OS root-alias symlink against its pinned parent FD,
    expected owner UID (default 0 / root), `(st_dev, st_ino)` identity, and exact `readlink` target."""
    for p_idx, sym_seg, want_target, want_sym_id in anc_symlinks:
        try:
            slst = os.lstat(sym_seg, dir_fd=anc_fds[p_idx])
            cur_target = os.readlink(sym_seg, dir_fd=anc_fds[p_idx])
        except OSError:
            return f"destination ancestor alias binding changed before extraction completed ({sym_seg!r})"
        if (
            not stat.S_ISLNK(slst.st_mode)
            or slst.st_uid != owner_uid
            or (slst.st_dev, slst.st_ino) != want_sym_id
            or cur_target != want_target
        ):
            return f"destination ancestor alias binding changed before extraction completed ({sym_seg!r})"
    return None


def _cleanup_created_entries_under_fd(
    dest_fd: int,
    created_files: list[tuple[tuple[str, ...], FileIdentity, int]],
    created_dirs: list[tuple[tuple[str, ...], DirIdentity, int]],
    created_dir_ids: dict[tuple[str, ...], DirIdentity],
) -> list[str]:
    """Identity-verified descriptor-anchored cleanup of created files and directories inside
    our exclusively opened `dest_fd`. Exclusive writer/namespace control over `dest_dir.parent`
    and `dest_dir` is an explicit prerequisite for destructive cleanup (POSIX `lstat` followed
    by `unlink`/`rmdir` is non-atomic under a concurrent same-UID adversary). Keeps each created
    file's and directory's live open descriptor pinned across `lstat` + `unlink`/`rmdir` so the
    kernel cannot reuse an inode number before cleanup completes; skips any entry whose identity
    or directory chain no longer matches and returns skipped relative paths so callers report
    `incomplete_cleanup: true`."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    odir = getattr(os, "O_DIRECTORY", 0)
    skipped: list[str] = []

    def _open_verified_rel_dir(parts: tuple[str, ...]) -> tuple[int, list[int]] | None:
        cur = dest_fd
        opened: list[int] = []
        prefix: list[str] = []
        try:
            for seg in parts:
                prefix.append(seg)
                expected_did = created_dir_ids.get(tuple(prefix))
                if expected_did is None:
                    raise OSError("untracked directory segment")
                nxt = os.open(seg, os.O_RDONLY | odir | nofollow, dir_fd=cur)
                opened.append(nxt)
                st_d = os.fstat(nxt)
                if not stat.S_ISDIR(st_d.st_mode) or (st_d.st_dev, st_d.st_ino) != expected_did:
                    raise OSError("directory identity mismatch")
                cur = nxt
            return cur, opened
        except OSError:
            for fd in reversed(opened):
                os.close(fd)
            return None

    for fparts, expected_fid, kept_fd in reversed(created_files):
        rel_str = "/".join(fparts)
        try:
            res = _open_verified_rel_dir(fparts[:-1])
            if res is None:
                skipped.append(rel_str)
                continue
            pfd, opened = res
            try:
                lst = os.lstat(fparts[-1], dir_fd=pfd)
                cur_fid = (lst.st_dev, lst.st_ino, lst.st_size, lst.st_mtime_ns, lst.st_ctime_ns)
                if stat.S_ISREG(lst.st_mode) and cur_fid == expected_fid:
                    os.unlink(fparts[-1], dir_fd=pfd)
                else:
                    skipped.append(rel_str)
            except OSError:
                skipped.append(rel_str)
            finally:
                for fd in reversed(opened):
                    os.close(fd)
        finally:
            try:
                os.close(kept_fd)
            except OSError:
                pass

    for dparts, expected_did, kept_dfd in reversed(created_dirs):
        rel_str = "/".join(dparts)
        try:
            res = _open_verified_rel_dir(dparts[:-1])
            if res is None:
                skipped.append(rel_str)
                continue
            pfd, opened = res
            try:
                lst = os.lstat(dparts[-1], dir_fd=pfd)
                if stat.S_ISDIR(lst.st_mode) and (lst.st_dev, lst.st_ino) == expected_did:
                    os.rmdir(dparts[-1], dir_fd=pfd)
                else:
                    skipped.append(rel_str)
            except OSError:
                skipped.append(rel_str)
            finally:
                for fd in reversed(opened):
                    os.close(fd)
        finally:
            try:
                os.close(kept_dfd)
            except OSError:
                pass

    return skipped


def extract_authenticated_kit(
    archive_path: Path,
    kit_kind: str,
    dest_dir: Path,
    candidate_root: Path,
    pin_path: Path,
    sm_mod,
    *,
    _after_member_hook=None,
) -> tuple[int, dict[str, object]]:
    """Single-read bounded authentication and safe extraction of a signed inner kit tarball.

    Trust precondition: `dest_dir.parent` MUST be an existing verifier-controlled private directory
    owned by the invoking user and not group/world-writable (`(mode & 0o022) == 0`, e.g. `0700`)
    under trusted stable ancestors up to filesystem root `/` (every strict ancestor owned by root
    or invoking user and either non-group/world-writable or a root-owned sticky directory whose
    child is owned by root or invoking user) AND MUST remain under exclusive writer/namespace
    control through handoff (a pre-return check cannot prevent writes after exit, and POSIX
    `lstat` + `unlink`/`rmdir` cleanup is non-atomic under a concurrent same-UID adversary).
    Walks the caller-supplied absolute path component by component from `/` with `O_NOFOLLOW`
    (rejecting `..` and all non-system symlinks fail-closed; on macOS, top-level root-owned
    `/var`, `/tmp`, `/etc -> private/*` system aliases are validated explicitly and re-checked).
    While all ancestor, destination, and created-entry descriptors remain open, re-verifies every
    ancestor and validated alias binding, `dest_dir.name -> dest_id`, exact directory member
    rosters, subdirectory `(st_dev, st_ino)` bindings, file 5-tuple identities, and file contents
    against the retained authenticated archive before reporting success. On any failure, cleans up
    only identity-verified entries while keeping `dest_fd` open through the final `rmdir` decision
    and reports `"incomplete_cleanup": true` with `cleanup_skipped` for any entry that could not
    be safely identified and removed. Zero TOCTOU reopen of the inner archive.
    """
    bundle = next((b for b in BUNDLES if b["kind"] == kit_kind), None)
    if bundle is None:
        return 1, {"error": f"unknown kit kind {kit_kind!r} (expected 'witness' or 'refutation')"}
    manifest_rel = "public/audit/assurance-manifest.json"
    manifest_p = candidate_root / manifest_rel
    try:
        cand_root_fd = sm_mod.open_candidate_root_fd(candidate_root)
    except OSError as exc:
        return 1, {"error": f"cannot open candidate root: {exc}"}
    try:
        try:
            man_raw, merr = sm_mod._read_capped_regular_file_under_root(
                candidate_root, manifest_rel, sm_mod.MAX_MANIFEST_BYTES, root_fd=cand_root_fd
            )
        except OSError as exc:
            man_raw, merr = None, f"read_error:{exc.errno}"
    finally:
        os.close(cand_root_fd)
    if merr is not None or man_raw is None:
        return 1, {"error": "manifest authentication failed", "errors": [f"manifest read failed ({merr}): {manifest_rel}"]}
    errs, doc = sm_mod.verify_manifest_envelope(manifest_p, pin_path, manifest_bytes=man_raw)
    if errs or doc is None:
        return 1, {"error": "manifest authentication failed", "errors": errs}
    artifacts = doc.get("artifacts")
    entry = artifacts.get(bundle["inner_rel"]) if isinstance(artifacts, dict) else None
    if not isinstance(entry, dict) or type(entry.get("sha256")) is not str or type(entry.get("bytes")) is not int:
        return 1, {"error": f"authenticated manifest missing valid entry for {bundle['inner_rel']}"}
    expected_sha = entry["sha256"]
    expected_bytes = entry["bytes"]
    if expected_bytes <= 0:
        return 1, {"error": f"invalid signed byte length for {bundle['inner_rel']}"}

    try:
        raw, rerr = sm_mod._read_bounded_regular_file(archive_path, expected_bytes)
    except OSError as exc:
        raw, rerr = None, f"read_error:{exc.errno}"
    if rerr is not None or raw is None:
        return 1, {"error": f"inner archive read failed ({rerr}): {archive_path.name}"}
    if len(raw) != expected_bytes or sha256_bytes(raw) != expected_sha:
        return 1, {"error": f"inner archive digest/length mismatch against Ed25519-authenticated manifest: {archive_path.name}"}

    dest_str = str(dest_dir)
    if "\x00" in dest_str or ".." in dest_dir.parts:
        return 1, {"error": f"destination path must not contain '..' or NUL: {dest_dir}"}
    raw_dest_parts = dest_dir.parts
    if not raw_dest_parts or raw_dest_parts[-1] in ("", ".", "..", dest_dir.anchor):
        return 1, {"error": f"invalid destination directory name: {dest_dir}"}
    if dest_dir.is_absolute():
        raw_dest = dest_dir
    else:
        cwd_p = Path(os.getcwd())
        if ".." in cwd_p.parts:
            return 1, {"error": f"current working directory contains '..': {cwd_p}"}
        raw_dest = cwd_p / dest_dir
    dest_name = raw_dest.name
    if not dest_name or dest_name in (".", "..") or "/" in dest_name or "\x00" in dest_name:
        return 1, {"error": f"invalid destination directory name: {dest_dir}"}

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    odir = getattr(os, "O_DIRECTORY", 0)
    my_uid = os.geteuid() if hasattr(os, "geteuid") else None
    parent_raw = raw_dest.parent
    parent_parts = [seg for seg in parent_raw.parts if seg not in ("", ".", "/", parent_raw.anchor)]
    anc_fds: list[int] = []
    anc_segs: list[tuple[int, str, DirIdentity]] = []
    anc_symlinks: list[tuple[int, str, str, DirIdentity]] = []
    anc_ids: list[DirIdentity] = []
    anc_stats: list[os.stat_result] = []
    try:
        root_anc_fd = os.open(parent_raw.anchor or "/", os.O_RDONLY | odir)
    except OSError as exc:
        return 1, {"error": f"unable to open destination parent root: {exc}"}
    anc_fds.append(root_anc_fd)

    dest_fd: int | None = None
    dest_id: DirIdentity | None = None
    dest_created = False
    created_dir_ids: dict[tuple[str, ...], DirIdentity] = {}
    created_dirs_order: list[tuple[tuple[str, ...], DirIdentity, int]] = []
    created_files_order: list[tuple[tuple[str, ...], FileIdentity, int]] = []
    expected_children: dict[tuple[str, ...], set[str]] = {(): set()}
    expected_file_digests: dict[tuple[str, ...], tuple[str, int]] = {}
    unidentified_skipped: list[str] = []
    extracted_files = 0

    def _close_tracked_fds() -> None:
        for _, _, ffd in reversed(created_files_order):
            try:
                os.close(ffd)
            except OSError:
                pass
        created_files_order.clear()
        for _, _, dfd in reversed(created_dirs_order):
            try:
                os.close(dfd)
            except OSError:
                pass
        created_dirs_order.clear()

    def _check_ancestor_bindings() -> str | None:
        try:
            cur_stats = [os.fstat(fd_a) for fd_a in anc_fds]
        except OSError as exc:
            return f"unable to re-stat destination ancestor chain: {exc}"
        for idx, st_a in enumerate(cur_stats):
            if not stat.S_ISDIR(st_a.st_mode) or (st_a.st_dev, st_a.st_ino) != anc_ids[idx]:
                return "destination ancestor identity changed before extraction completed"
            is_final = idx == len(cur_stats) - 1
            if is_final:
                if my_uid is not None and st_a.st_uid != my_uid:
                    return "destination parent ownership changed before extraction completed"
                if (st_a.st_mode & 0o022) != 0:
                    return "destination parent permissions changed before extraction completed"
            else:
                if my_uid is not None and st_a.st_uid not in (0, my_uid):
                    return "destination ancestor ownership changed before extraction completed"
                if (st_a.st_mode & 0o022) != 0:
                    child_st = cur_stats[idx + 1]
                    sticky_ok = (
                        st_a.st_uid == 0
                        and bool(st_a.st_mode & stat.S_ISVTX)
                        and (my_uid is None or child_st.st_uid in (0, my_uid))
                    )
                    if not sticky_ok:
                        return "destination ancestor permissions changed before extraction completed"
        alias_err = _check_ancestor_alias_entries(anc_fds, anc_symlinks)
        if alias_err is not None:
            return alias_err
        for p_idx, seg, want_child_id in anc_segs:
            try:
                lst = os.lstat(seg, dir_fd=anc_fds[p_idx])
            except OSError:
                return f"destination ancestor directory binding changed before extraction completed ({seg!r})"
            if not stat.S_ISDIR(lst.st_mode) or (lst.st_dev, lst.st_ino) != want_child_id:
                return f"destination ancestor directory binding changed before extraction completed ({seg!r})"
        return None

    try:
        try:
            rst = os.fstat(root_anc_fd)
        except OSError as exc:
            return 1, {"error": f"unable to stat destination parent root: {exc}"}
        anc_ids.append((rst.st_dev, rst.st_ino))
        anc_stats.append(rst)
        cur_anc_idx = 0

        def _step_ancestor_dir(seg_name: str) -> str | None:
            nonlocal cur_anc_idx
            parent_i = cur_anc_idx
            try:
                nxt_anc = os.open(seg_name, os.O_RDONLY | odir | nofollow, dir_fd=anc_fds[parent_i])
            except OSError as exc:
                return f"unable to open destination parent directory ({seg_name!r}): {exc}"
            anc_fds.append(nxt_anc)
            try:
                st_a = os.fstat(nxt_anc)
            except OSError as exc:
                return f"unable to stat destination parent ancestor {seg_name!r}: {exc}"
            if not stat.S_ISDIR(st_a.st_mode):
                return f"destination parent ancestor is not a directory: {seg_name!r}"
            child_id = (st_a.st_dev, st_a.st_ino)
            anc_ids.append(child_id)
            anc_stats.append(st_a)
            anc_segs.append((parent_i, seg_name, child_id))
            cur_anc_idx = len(anc_fds) - 1
            return None

        for seg in parent_parts:
            try:
                lst_seg = os.lstat(seg, dir_fd=anc_fds[cur_anc_idx])
            except OSError as exc:
                return 1, {"error": f"unable to stat destination parent ancestor {seg!r}: {exc}"}
            if stat.S_ISLNK(lst_seg.st_mode):
                if (
                    cur_anc_idx == 0
                    and sys.platform == "darwin"
                    and seg in ("var", "tmp", "etc")
                    and lst_seg.st_uid == 0
                ):
                    try:
                        sym_target = os.readlink(seg, dir_fd=anc_fds[0])
                    except OSError as exc:
                        return 1, {"error": f"unable to read system alias {seg!r}: {exc}"}
                    expected_sys_target = f"private/{seg}"
                    if sym_target != expected_sys_target:
                        return 1, {"error": f"destination parent traverses unexpected symlink: {seg!r} -> {sym_target!r}"}
                    anc_symlinks.append((0, seg, expected_sys_target, (lst_seg.st_dev, lst_seg.st_ino)))
                    for sys_seg in ("private", seg):
                        step_err = _step_ancestor_dir(sys_seg)
                        if step_err is not None:
                            return 1, {"error": step_err}
                    continue
                return 1, {"error": f"destination parent traverses symlink: {seg!r}"}
            step_err = _step_ancestor_dir(seg)
            if step_err is not None:
                return 1, {"error": step_err}

        for idx, st_a in enumerate(anc_stats):
            is_final = idx == len(anc_stats) - 1
            if is_final:
                if my_uid is not None and st_a.st_uid != my_uid:
                    return 1, {"error": f"destination parent must be owned by invoking user: {parent_raw}"}
                if (st_a.st_mode & 0o022) != 0:
                    return 1, {
                        "error": (
                            f"destination parent must not be group/world-writable "
                            f"(create a verifier-controlled 0700 parent first): "
                            f"{parent_raw} (mode={oct(stat.S_IMODE(st_a.st_mode))})"
                        )
                    }
            else:
                if my_uid is not None and st_a.st_uid not in (0, my_uid):
                    return 1, {"error": f"destination parent ancestor has untrusted owner: {parent_raw}"}
                if (st_a.st_mode & 0o022) != 0:
                    child_st = anc_stats[idx + 1]
                    sticky_ok = (
                        st_a.st_uid == 0
                        and bool(st_a.st_mode & stat.S_ISVTX)
                        and (my_uid is None or child_st.st_uid in (0, my_uid))
                    )
                    if not sticky_ok:
                        return 1, {
                            "error": (
                                f"destination parent ancestor must not be group/world-writable without root sticky protection: "
                                f"{parent_raw} (mode={oct(stat.S_IMODE(st_a.st_mode))})"
                            )
                        }

        parent_fd = anc_fds[-1]
        try:
            os.lstat(dest_name, dir_fd=parent_fd)
            return 1, {"error": f"destination must not already exist: {dest_dir}"}
        except FileNotFoundError:
            pass
        try:
            os.mkdir(dest_name, 0o700, dir_fd=parent_fd)
            dest_created = True
        except FileExistsError:
            return 1, {"error": f"destination already exists: {dest_dir}"}
        except OSError as exc:
            return 1, {"error": f"unable to create destination exclusively: {exc}"}

        try:
            dest_fd = os.open(dest_name, os.O_RDONLY | odir | nofollow, dir_fd=parent_fd)
            st = os.fstat(dest_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise RuntimeError("destination is not a directory")
            if my_uid is not None and st.st_uid != my_uid:
                raise RuntimeError("destination ownership mismatch after creation")
            dest_id = (st.st_dev, st.st_ino)
            if os.listdir(dest_fd):
                raise RuntimeError("destination was populated concurrently after creation")
            os.fchmod(dest_fd, 0o700)
            dest_resolved = parent_raw / dest_name
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
                members = tf.getmembers()
                for m in members:
                    if m.issym() or m.islnk() or not (m.isdir() or m.isreg()):
                        raise RuntimeError(f"unsupported tar member type: {m.name!r}")
                    if not m.name or "\x00" in m.name or m.name.startswith("/"):
                        raise RuntimeError(f"unsafe tar member path: {m.name!r}")
                    mp = Path(m.name)
                    if mp.is_absolute() or ".." in mp.parts:
                        raise RuntimeError(f"unsafe tar member path: {m.name!r}")
                    parts = [seg for seg in mp.parts if seg not in ("", ".")]
                    if not parts:
                        if m.isdir():
                            continue
                        raise RuntimeError(f"unsafe tar member path: {m.name!r}")
                    dir_parts = parts if m.isdir() else parts[:-1]
                    cur_fd = dest_fd
                    opened_fds: list[int] = []
                    try:
                        prefix: list[str] = []
                        for seg in dir_parts:
                            if seg in (".", "..") or "/" in seg or "\x00" in seg:
                                raise RuntimeError(f"unsafe tar path component: {m.name!r}")
                            prefix.append(seg)
                            key = tuple(prefix)
                            newly_created = key not in created_dir_ids
                            pending_dir_rel: str | None = None
                            if newly_created:
                                os.mkdir(seg, 0o700, dir_fd=cur_fd)
                                pending_dir_rel = "/".join(key)
                                unidentified_skipped.append(pending_dir_rel)
                            nxt = os.open(seg, os.O_RDONLY | odir | nofollow, dir_fd=cur_fd)
                            retained = False
                            try:
                                st_d = os.fstat(nxt)
                                if not stat.S_ISDIR(st_d.st_mode):
                                    raise RuntimeError(f"destination subdirectory is not a directory: {'/'.join(key)}")
                                if my_uid is not None and st_d.st_uid != my_uid:
                                    raise RuntimeError(f"destination subdirectory ownership mismatch: {'/'.join(key)}")
                                did = (st_d.st_dev, st_d.st_ino)
                                if newly_created:
                                    os.fchmod(nxt, 0o700)
                                    created_dir_ids[key] = did
                                    created_dirs_order.append((key, did, nxt))
                                    expected_children.setdefault(key[:-1], set()).add(seg)
                                    expected_children.setdefault(key, set())
                                    if pending_dir_rel is not None:
                                        unidentified_skipped.remove(pending_dir_rel)
                                    retained = True
                                elif did != created_dir_ids[key]:
                                    raise RuntimeError(
                                        f"destination subdirectory replaced concurrently during extraction: {'/'.join(key)}"
                                    )
                            except Exception:
                                if not retained:
                                    os.close(nxt)
                                raise
                            if not retained:
                                opened_fds.append(nxt)
                            cur_fd = nxt
                        if m.isreg():
                            leaf = parts[-1]
                            if leaf in (".", "..") or "/" in leaf or "\x00" in leaf:
                                raise RuntimeError(f"unsafe tar file component: {m.name!r}")
                            src_f = tf.extractfile(m)
                            if src_f is None:
                                raise RuntimeError(f"unable to extract regular tar member: {m.name!r}")
                            data = src_f.read()
                            out_fd = os.open(
                                leaf, os.O_RDWR | os.O_CREAT | os.O_EXCL | nofollow, 0o600, dir_fd=cur_fd
                            )
                            registered = False
                            reg_idx = -1
                            fkey = tuple(parts)
                            try:
                                st_f = os.fstat(out_fd)
                                fid = (st_f.st_dev, st_f.st_ino, st_f.st_size, st_f.st_mtime_ns, st_f.st_ctime_ns)
                                reg_idx = len(created_files_order)
                                created_files_order.append((fkey, fid, out_fd))
                                registered = True
                                view = memoryview(data)
                                while view:
                                    written = os.write(out_fd, view)
                                    if written <= 0:
                                        raise RuntimeError(f"short write while extracting {'/'.join(parts)}")
                                    view = view[written:]
                                st_f2 = os.fstat(out_fd)
                                created_files_order[reg_idx] = (
                                    fkey,
                                    (st_f2.st_dev, st_f2.st_ino, st_f2.st_size, st_f2.st_mtime_ns, st_f2.st_ctime_ns),
                                    out_fd,
                                )
                                expected_children.setdefault(fkey[:-1], set()).add(leaf)
                                expected_file_digests[fkey] = (sha256_bytes(data), len(data))
                            except Exception:
                                if not registered:
                                    unidentified_skipped.append("/".join(parts))
                                    os.close(out_fd)
                                else:
                                    try:
                                        st_fe = os.fstat(out_fd)
                                        created_files_order[reg_idx] = (
                                            fkey,
                                            (st_fe.st_dev, st_fe.st_ino, st_fe.st_size, st_fe.st_mtime_ns, st_fe.st_ctime_ns),
                                            out_fd,
                                        )
                                    except OSError:
                                        pass
                                raise
                            extracted_files += 1
                    finally:
                        for ofd in reversed(opened_fds):
                            os.close(ofd)
                    if _after_member_hook is not None:
                        _after_member_hook(m.name, extracted_files)

            # While ALL ancestor, destination, and created-entry descriptors remain open,
            # re-verify the full ancestor & alias chain from '/' through `dest_dir.parent`,
            # `dest_name -> dest_id`, exact directory member rosters, subdirectory bindings,
            # file 5-tuple identities, and file contents against the retained authenticated archive
            # BEFORE reporting success on `dest_resolved`.
            anc_err = _check_ancestor_bindings()
            if anc_err is not None:
                raise RuntimeError(anc_err)
            try:
                end_st = os.lstat(dest_name, dir_fd=parent_fd)
            except FileNotFoundError as exc:
                raise RuntimeError("destination directory binding changed before extraction completed (missing)") from exc
            if not stat.S_ISDIR(end_st.st_mode) or (end_st.st_dev, end_st.st_ino) != dest_id:
                raise RuntimeError("destination directory binding changed before extraction completed")
            dir_fd_by_key: dict[tuple[str, ...], int] = {(): dest_fd}
            for dparts, _, kept_dfd in created_dirs_order:
                dir_fd_by_key[dparts] = kept_dfd
            for dkey, want_children in expected_children.items():
                dfd = dir_fd_by_key.get(dkey)
                if dfd is None:
                    raise RuntimeError(f"missing pinned descriptor for extracted directory: {'/'.join(dkey) or '.'}")
                actual_children = set(os.listdir(dfd))
                if actual_children != want_children:
                    raise RuntimeError(
                        f"extracted directory roster changed before completion at {'/'.join(dkey) or '.'}"
                    )
            for dparts, expected_did, _ in created_dirs_order:
                pfd = dir_fd_by_key[dparts[:-1]]
                try:
                    dlst = os.lstat(dparts[-1], dir_fd=pfd)
                except OSError as exc:
                    raise RuntimeError(f"extracted subdirectory missing before completion: {'/'.join(dparts)}") from exc
                if not stat.S_ISDIR(dlst.st_mode) or (dlst.st_dev, dlst.st_ino) != expected_did:
                    raise RuntimeError(f"extracted subdirectory binding changed before completion: {'/'.join(dparts)}")
            for fparts, expected_fid, kept_ffd in created_files_order:
                pfd = dir_fd_by_key[fparts[:-1]]
                try:
                    flst = os.lstat(fparts[-1], dir_fd=pfd)
                except OSError as exc:
                    raise RuntimeError(f"extracted file missing before completion: {'/'.join(fparts)}") from exc
                cur_fid = (flst.st_dev, flst.st_ino, flst.st_size, flst.st_mtime_ns, flst.st_ctime_ns)
                if not stat.S_ISREG(flst.st_mode) or cur_fid != expected_fid:
                    raise RuntimeError(f"extracted file binding changed before completion: {'/'.join(fparts)}")
                want_sha, want_len = expected_file_digests[fparts]
                vst = os.fstat(kept_ffd)
                vfid = (vst.st_dev, vst.st_ino, vst.st_size, vst.st_mtime_ns, vst.st_ctime_ns)
                if not stat.S_ISREG(vst.st_mode) or vfid != expected_fid:
                    raise RuntimeError(f"extracted file identity changed during final read: {'/'.join(fparts)}")
                vbytes = sm_mod._read_all_fd(kept_ffd, want_len)
                if len(vbytes) != want_len or sha256_bytes(vbytes) != want_sha:
                    raise RuntimeError(f"extracted file contents changed before completion: {'/'.join(fparts)}")
        except Exception as exc:
            cleanup_skipped: list[str] = list(unidentified_skipped)
            incomplete_cleanup = bool(cleanup_skipped)
            if dest_fd is not None and dest_id is not None:
                try:
                    cleanup_skipped.extend(
                        _cleanup_created_entries_under_fd(
                            dest_fd, created_files_order, created_dirs_order, created_dir_ids
                        )
                    )
                    created_files_order.clear()
                    created_dirs_order.clear()
                    if cleanup_skipped:
                        incomplete_cleanup = True
                    else:
                        try:
                            anc_err_c = _check_ancestor_bindings()
                            if anc_err_c is not None:
                                incomplete_cleanup = True
                                cleanup_skipped.append(dest_name)
                            else:
                                cur_st = os.lstat(dest_name, dir_fd=parent_fd)
                                if stat.S_ISDIR(cur_st.st_mode) and (cur_st.st_dev, cur_st.st_ino) == dest_id:
                                    os.rmdir(dest_name, dir_fd=parent_fd)
                                else:
                                    incomplete_cleanup = True
                                    cleanup_skipped.append(dest_name)
                        except OSError:
                            incomplete_cleanup = True
                            cleanup_skipped.append(dest_name)
                finally:
                    os.close(dest_fd)
                    dest_fd = None
            else:
                _close_tracked_fds()
                if dest_fd is not None:
                    os.close(dest_fd)
                    dest_fd = None
                if dest_created:
                    incomplete_cleanup = True
                    if dest_name not in cleanup_skipped:
                        cleanup_skipped.append(dest_name)
            err_doc: dict[str, object] = {
                "error": f"safe extraction failed: {exc}",
                "incomplete_cleanup": incomplete_cleanup,
            }
            if cleanup_skipped:
                err_doc["cleanup_skipped"] = cleanup_skipped
            return 1, err_doc
        finally:
            _close_tracked_fds()
            if dest_fd is not None:
                os.close(dest_fd)
    finally:
        for fd_a in reversed(anc_fds):
            try:
                os.close(fd_a)
            except OSError:
                pass

    return 0, {
        "dest": str(dest_resolved),
        "extracted_files": extracted_files,
        "inner_signed_archive": bundle["inner_rel"],
        "inner_signed_sha256": expected_sha,
        "status": "INNER_TARBALL_AUTHENTICATED_AND_EXTRACTED",
    }


class CandidateArchiveError(RuntimeError):
    """Raised when a candidate repo's inner signed archive fails authentication or confined read."""


def build_bundle_pair(
    root: Path,
    bundle: dict[str, str],
    sm_mod,
    inner_sha: str,
    inner_bytes: int,
    *,
    trusted_sidecar_root: Path = ROOT,
    root_fd: int | None = None,
) -> tuple[bytes, bytes, dict[str, bytes]]:
    """Build deterministic `(gz_bytes, tar_bytes, expected_sidecars)` using the authenticated inner
    tarball from `root` (confined via `root_fd` + `O_NOFOLLOW`) and canonical redistribution sidecars
    from `trusted_sidecar_root` (ROOT)."""
    try:
        inner_raw, err = sm_mod._read_bounded_regular_file_under_root(
            root, bundle["inner_rel"], inner_bytes, root_fd=root_fd
        )
    except OSError as exc:
        raise CandidateArchiveError(
            f"inner signed archive read failed ({exc}): {bundle['inner_rel']}"
        ) from exc
    if err is not None or inner_raw is None or sha256_bytes(inner_raw) != inner_sha:
        raise CandidateArchiveError(
            f"inner signed archive failed authentication: {bundle['inner_rel']} ({err or 'sha_mismatch'})"
        )

    top = bundle["name"]
    inner_name = Path(bundle["inner_rel"]).name
    members: list[tuple[str, bytes]] = [(inner_name, inner_raw)]
    expected_sidecars: dict[str, bytes] = {}
    for sc in SIDECAR_FILES:
        raw, serr = sm_mod._read_capped_regular_file(trusted_sidecar_root / sc, sm_mod.MAX_MANIFEST_BYTES)
        if serr is not None or raw is None or not raw:
            raise RuntimeError(f"trusted installation missing or invalid sidecar {sc}: {serr or 'empty'}")
        expected_sidecars[sc] = raw
        members.append((sc, raw))
    members.append(("README-VERIFY.txt", _make_readme(bundle, inner_sha, inner_bytes)))
    members.sort(key=lambda item: item[0])

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        dti = tarfile.TarInfo(name=top)
        dti.type = tarfile.DIRTYPE
        dti.mode = 0o755
        dti.uid = 0
        dti.gid = 0
        dti.uname = "root"
        dti.gname = "root"
        dti.mtime = 0
        tf.addfile(dti)
        for name, data in members:
            ti = tarfile.TarInfo(name=f"{top}/{name}")
            ti.size = len(data)
            ti.mode = 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mtime = 0
            tf.addfile(ti, io.BytesIO(data))
    tar_bytes = tar_buf.getvalue()

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0, compresslevel=9) as gz:
        gz.write(tar_bytes)
    return gz_buf.getvalue(), tar_bytes, expected_sidecars


def build_bundle_bytes(root: Path, bundle: dict[str, str], sm_mod, inner_sha: str, inner_bytes: int) -> bytes:
    gz_bytes, _, _ = build_bundle_pair(root, bundle, sm_mod, inner_sha, inner_bytes)
    return gz_bytes


class _DownloadsPageParser(HTMLParser):
    """Static HTML parser for `#pkg-h00-assurance` release-meta digest records and release-actions
    anchors. Excludes HTML comments, raw-text/RCDATA subtrees (`<noscript>`, `<script>`, `<style>`,
    `<textarea>`, `<title>`, `<iframe>`, `<xmp>` — both outside and inside `<template>` subtrees,
    so literal `</template>` inside `<template><textarea>...</textarea></template>` never exits
    template mode prematurely), `<template>` subtrees, and elements inside any open ancestor (or
    anchor) carrying the HTML `inert` or `hidden` attribute (including foreign ancestors). Tracks
    open elements, suppression, exact per-frame namespace (`"html"`, `"svg"`, `"math"`), namespace-
    specific HTML integration points (SVG `<foreignObject>`/`<desc>`/`<title>`; MathML text
    integration points and `<annotation-xml>` only with `encoding="text/html"` or
    `"application/xhtml+xml"`), HTML5 foreign-content breakout tags, and container roles on a
    single stack. Permits only plain inline SVG icon primitives (`_ALLOWED_SVG_ICON_TAGS`) as
    foreign content and rejects unsupported foreign markup (`<math>`, `<foreignObject>`,
    `<annotation-xml>`, SVG `<desc>`/`<title>`, HTML breakout inside foreign content, or other
    unrecognized foreign elements) fail-closed. Rejects misnested end tags that close across a
    suppressed element, inline `style` attributes on `#pkg-h00-assurance` or ANY of its direct or
    nested descendants (including `<svg>`, `<template>`, and raw-text starts), duplicate
    security-relevant attributes, non-inert HTML `<base>` elements, and non-void self-closing HTML
    elements. Other HTML hiding mechanisms (e.g. closed `<dialog>`, `<select>`/`<datalist>`, media
    fallback, or external stylesheet/runtime JS hiding) are out of scope of this static parser."""

    _RAW_TEXT_TAGS = frozenset({"noframes", "noscript", "script", "style", "textarea", "title", "iframe", "xmp"})
    _VOID_TAGS = frozenset(
        {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
    )
    _FOREIGN_ROOT_TAGS = frozenset({"svg", "math"})
    _ALLOWED_SVG_ICON_TAGS = frozenset(
        {
            "svg", "g", "defs", "path", "rect", "circle", "ellipse", "line",
            "polyline", "polygon", "use", "symbol", "clippath",
            "lineargradient", "radialgradient", "stop",
        }
    )
    _SVG_HTML_INTEGRATION_TAGS = frozenset({"foreignobject", "desc", "title"})
    _MATH_TEXT_INTEGRATION_TAGS = frozenset({"mi", "mo", "mn", "ms", "mtext"})
    _MATH_ANNOTATION_HTML_ENCODINGS = frozenset({"text/html", "application/xhtml+xml"})
    _FOREIGN_BREAKOUT_TAGS = frozenset(
        {
            "b", "big", "blockquote", "body", "br", "center", "code", "dd", "div", "dl", "dt",
            "em", "embed", "h1", "h2", "h3", "h4", "h5", "h6", "head", "hr", "i", "img", "li",
            "listing", "menu", "meta", "nobr", "ol", "p", "pre", "ruby", "s", "small", "span",
            "strong", "strike", "sub", "sup", "table", "tt", "u", "ul", "var",
        }
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._raw_text_tag: str | None = None
        self._in_plaintext: bool = False
        self._template_depth: int = 0
        # Each frame: (tag, is_suppressed_attr, ns, role)
        # where ns in {"html", "svg", "math"} and role in {None, "h00_article", "release_actions", "release_meta", "meta_code"}
        self._open_stack: list[tuple[str, bool, str, str | None]] = []
        self._cur_code_buf: list[str] = []
        self._cur_meta_tokens: list[tuple[str, str]] = []
        self.h00_action_links: list[tuple[str | None, str | None]] = []
        self.all_links: list[tuple[str | None, str | None]] = []
        self.h00_meta_token_blocks: list[list[tuple[str, str]]] = []
        self.duplicate_attr_errors: list[str] = []
        self.base_tag_errors: list[str] = []
        self.self_closing_non_void_errors: list[str] = []
        self.misnested_suppressed_errors: list[str] = []
        self.inline_style_errors: list[str] = []
        self.foreign_content_errors: list[str] = []
        self.unsupported_raw_text_errors: list[str] = []

    def _current_ns(self) -> str:
        return self._open_stack[-1][2] if self._open_stack else "html"

    def _in_foreign(self) -> bool:
        return self._current_ns() in ("svg", "math")

    def _is_suppressed(self) -> bool:
        return any(frame[1] for frame in self._open_stack)

    def _has_role(self, role: str) -> bool:
        return any(frame[3] == role for frame in self._open_stack)

    def _parse_attrs(self, tag: str, attrs: list[tuple[str, str | None]]) -> dict[str, str | None]:
        amap: dict[str, str | None] = {}
        seen_attrs: set[str] = set()
        for k, v in attrs:
            kl = k.lower()
            if kl in seen_attrs:
                if kl in ("href", "download", "id", "class", "inert", "hidden", "style", "encoding"):
                    self.duplicate_attr_errors.append(f"duplicate {kl!r} attribute on <{tag}>")
                continue
            seen_attrs.add(kl)
            amap[kl] = v
        return amap

    def _check_inline_style(self, tag: str, amap: dict[str, str | None], *, is_h00_root: bool = False) -> None:
        if "style" in amap and (is_h00_root or self._has_role("h00_article")):
            self.inline_style_errors.append(
                f"forbidden inline style attribute on <{tag}> inside #pkg-h00-assurance"
            )

    @classmethod
    def _is_foreign_breakout(cls, tag: str, amap: dict[str, str | None]) -> bool:
        return tag in cls._FOREIGN_BREAKOUT_TAGS or (
            tag == "font" and any(k in amap for k in ("color", "face", "size"))
        )

    def _pop_foreign_for_breakout(self) -> None:
        while self._open_stack and self._open_stack[-1][2] in ("svg", "math"):
            self._open_stack.pop()

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._in_plaintext or self._raw_text_tag is not None:
            return
        if self._template_depth > 0:
            amap = self._parse_attrs(tag, attrs)
            self._check_inline_style(tag, amap)
            if tag not in self._VOID_TAGS and tag not in self._FOREIGN_ROOT_TAGS:
                self.self_closing_non_void_errors.append(f"forbidden self-closing non-void HTML element <{tag}/>")
            if tag == "template":
                self._template_depth += 1
            elif tag == "plaintext":
                self.unsupported_raw_text_errors.append("forbidden <plaintext> element on downloads page")
                self._in_plaintext = True
            elif tag in self._RAW_TEXT_TAGS:
                if tag == "noframes":
                    self.unsupported_raw_text_errors.append("unsupported <noframes> element on downloads page")
                self._raw_text_tag = tag
            return
        cur_ns = self._current_ns()
        if cur_ns in ("svg", "math") or tag in self._FOREIGN_ROOT_TAGS:
            amap = self._parse_attrs(tag, attrs)
            self._check_inline_style(tag, amap)
            if cur_ns in ("svg", "math") and self._is_foreign_breakout(tag, amap):
                self.foreign_content_errors.append(f"unsupported foreign HTML breakout <{tag}/> inside {cur_ns}")
                self._pop_foreign_for_breakout()
                if tag not in self._VOID_TAGS:
                    self.self_closing_non_void_errors.append(f"forbidden self-closing non-void HTML element <{tag}/>")
                self.handle_starttag(tag, attrs)
                return
            if tag == "math" or cur_ns == "math" or (cur_ns == "svg" and tag not in self._ALLOWED_SVG_ICON_TAGS):
                self.foreign_content_errors.append(f"unsupported foreign element <{tag}/> (namespace={cur_ns})")
            return
        # Outside foreign content, HTML5 ignores trailing `/` on non-void HTML elements (they stay
        # open until an explicit end tag or closing ancestor). Record an explicit error AND keep
        # open via handle_starttag so `<div hidden/>` can neither close early nor pass verification.
        if tag not in self._VOID_TAGS:
            self.self_closing_non_void_errors.append(f"forbidden self-closing non-void HTML element <{tag}/>")
        self.handle_starttag(tag, attrs)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._in_plaintext or self._raw_text_tag is not None:
            return
        if self._template_depth > 0:
            amap = self._parse_attrs(tag, attrs)
            self._check_inline_style(tag, amap)
            if tag == "template":
                self._template_depth += 1
            elif tag == "plaintext":
                self.unsupported_raw_text_errors.append("forbidden <plaintext> element on downloads page")
                self._in_plaintext = True
            elif tag in self._RAW_TEXT_TAGS:
                if tag == "noframes":
                    self.unsupported_raw_text_errors.append("unsupported <noframes> element on downloads page")
                self._raw_text_tag = tag
            return
        # HTML5 retains the FIRST occurrence of duplicate attributes; parse attributes and enforce
        # inline-style prohibition BEFORE raw-text/template/foreign early returns so EVERY element
        # inside `#pkg-h00-assurance` is covered by the stated policy.
        amap = self._parse_attrs(tag, attrs)
        self._check_inline_style(
            tag, amap, is_h00_root=(tag == "article" and amap.get("id") == "pkg-h00-assurance")
        )

        cur_ns = self._current_ns()
        if cur_ns in ("svg", "math"):
            if self._is_foreign_breakout(tag, amap):
                self.foreign_content_errors.append(f"unsupported foreign HTML breakout <{tag}> inside {cur_ns}")
                self._pop_foreign_for_breakout()
            else:
                is_suppressed_attr = ("inert" in amap) or ("hidden" in amap)
                if cur_ns == "svg":
                    if tag in self._SVG_HTML_INTEGRATION_TAGS:
                        frame_ns = "html"
                        self.foreign_content_errors.append(f"unsupported SVG HTML integration element <{tag}>")
                    else:
                        frame_ns = "svg"
                        if tag not in self._ALLOWED_SVG_ICON_TAGS:
                            self.foreign_content_errors.append(f"unsupported SVG element <{tag}>")
                else:
                    self.foreign_content_errors.append(f"unsupported MathML element <{tag}>")
                    enc = (amap.get("encoding") or "").strip().lower()
                    if tag == "annotation-xml" and enc in self._MATH_ANNOTATION_HTML_ENCODINGS:
                        frame_ns = "html"
                    elif tag in self._MATH_TEXT_INTEGRATION_TAGS:
                        frame_ns = "html"
                    else:
                        frame_ns = "math"
                self._open_stack.append((tag, is_suppressed_attr, frame_ns, None))
                return

        if tag == "plaintext":
            self.unsupported_raw_text_errors.append("forbidden <plaintext> element on downloads page")
            self._in_plaintext = True
            return
        if tag in self._RAW_TEXT_TAGS:
            if tag == "noframes":
                self.unsupported_raw_text_errors.append("unsupported <noframes> element on downloads page")
            self._raw_text_tag = tag
            return
        if tag == "template":
            self._template_depth = 1
            return

        is_foreign_root = tag in self._FOREIGN_ROOT_TAGS
        if tag == "math":
            self.foreign_content_errors.append("unsupported <math> foreign content element")
        is_suppressed_attr = ("inert" in amap) or ("hidden" in amap)
        suppressed_now = self._is_suppressed() or is_suppressed_attr

        role: str | None = None
        if not suppressed_now and not is_foreign_root:
            cls_tokens = set((amap.get("class") or "").split())
            if tag == "article" and not self._has_role("h00_article") and amap.get("id") == "pkg-h00-assurance":
                role = "h00_article"
            elif self._has_role("h00_article"):
                if tag == "div" and not self._has_role("release_actions") and "release-actions" in cls_tokens:
                    role = "release_actions"
                elif tag == "p" and not self._has_role("release_meta") and "release-meta" in cls_tokens:
                    role = "release_meta"
                    self._cur_code_buf = []
                    self._cur_meta_tokens = []
                elif tag == "code" and self._has_role("release_meta") and not self._has_role("meta_code"):
                    role = "meta_code"
                    self._cur_code_buf = []

        if is_foreign_root or tag not in self._VOID_TAGS:
            self._open_stack.append((tag, is_suppressed_attr, tag if is_foreign_root else "html", role))

        if tag == "base" and not is_foreign_root:
            self.base_tag_errors.append("forbidden <base> element on downloads page")
            return
        if suppressed_now or is_foreign_root:
            return
        if tag == "a":
            pair = (amap.get("href"), amap.get("download"))
            self.all_links.append(pair)
            if self._has_role("h00_article") and self._has_role("release_actions"):
                self.h00_action_links.append(pair)

    def handle_endtag(self, tag: str) -> None:
        if self._in_plaintext:
            return
        if self._raw_text_tag is not None:
            if tag == self._raw_text_tag:
                self._raw_text_tag = None
            return
        if self._template_depth > 0:
            if tag == "template":
                self._template_depth -= 1
            return
        if not self._in_foreign() and tag in self._VOID_TAGS:
            return
        for idx in range(len(self._open_stack) - 1, -1, -1):
            if self._open_stack[idx][0] == tag:
                if idx < len(self._open_stack) - 1 and any(frame[1] for frame in self._open_stack[idx:]):
                    self.misnested_suppressed_errors.append(
                        f"misnested end tag </{tag}> closing across suppressed element"
                    )
                for _, _, _, popped_role in reversed(self._open_stack[idx:]):
                    if popped_role == "meta_code":
                        self._cur_meta_tokens.append(("code", "".join(self._cur_code_buf)))
                        self._cur_code_buf = []
                    elif popped_role == "release_meta":
                        self.h00_meta_token_blocks.append(self._cur_meta_tokens)
                        self._cur_meta_tokens = []
                del self._open_stack[idx:]
                break

    def handle_data(self, data: str) -> None:
        if self._in_plaintext or self._raw_text_tag is not None or self._template_depth > 0 or self._is_suppressed() or self._in_foreign():
            return
        if self._has_role("h00_article") and self._has_role("release_meta"):
            if self._has_role("meta_code"):
                self._cur_code_buf.append(data)
            elif self._cur_meta_tokens and self._cur_meta_tokens[-1][0] == "text":
                self._cur_meta_tokens[-1] = ("text", self._cur_meta_tokens[-1][1] + data)
            else:
                self._cur_meta_tokens.append(("text", data))


def verify_downloads_page_html(
    html_text: str,
    drel: str,
    out_name: str,
    inner_name: str,
    href_rel: str,
    disk_sha: str,
    inner_sha: str,
) -> list[str]:
    """Verify via static HTML parsing (handling HTML comments, raw-text/RCDATA including
    `<noframes>` and consume-to-EOF `<plaintext>` rejection both outside and inside `<template>`
    subtrees, nested self-closing `<template/>` depth tracking, `inert`/`hidden` attributes
    including foreign ancestors, misnested suppressed end tags, inline `style` rejection on
    `#pkg-h00-assurance` and all its descendants including inside `<template>`, attribute ordering,
    duplicate security-relevant attributes, `<base>` rejection, non-void self-closing HTML
    rejection, plain inline SVG icon allowance with fail-closed rejection of unsupported foreign
    markup, namespace-specific integration points, and HTML breakouts, and escaped `&lt;code&gt;`
    rejection; closed `<dialog>`, media fallback, and external stylesheet/runtime JS hiding are
    out of scope) that `drel` contains exactly one release-actions `<a>` for both the outer bundle
    and its .sha256 sidecar, no duplicate `href` or `download` attributes for either of those two
    active download targets anywhere among collected visible links on the page, and exactly one
    structured release-meta digest record matching both outer and inner SHA-256 digests."""
    errs: list[str] = []
    parser = _DownloadsPageParser()
    parser.feed(html_text)
    parser.close()

    for dup_err in parser.duplicate_attr_errors:
        errs.append(f"{dup_err} in {drel}")
    for base_err in parser.base_tag_errors:
        errs.append(f"{base_err} in {drel}")
    for sc_err in parser.self_closing_non_void_errors:
        errs.append(f"{sc_err} in {drel}")
    for mn_err in parser.misnested_suppressed_errors:
        errs.append(f"{mn_err} in {drel}")
    for st_err in parser.inline_style_errors:
        errs.append(f"{st_err} in {drel}")
    for fc_err in parser.foreign_content_errors:
        errs.append(f"{fc_err} in {drel}")
    for rt_err in parser.unsupported_raw_text_errors:
        errs.append(f"{rt_err} in {drel}")

    sha_re = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
    mid_sha_re = re.compile(r"\A\s+SHA-256\s+\Z")
    paren_re = re.compile(r"\A\s*\([^)]*\Z")
    matches: list[tuple[str, str]] = []
    for tokens in parser.h00_meta_token_blocks:
        for i in range(0, max(0, len(tokens) - 7)):
            if (
                tokens[i] == ("code", out_name)
                and tokens[i + 1][0] == "text"
                and mid_sha_re.match(tokens[i + 1][1])
                and tokens[i + 2][0] == "code"
                and sha_re.match(tokens[i + 2][1])
                and tokens[i + 3][0] == "text"
                and paren_re.match(tokens[i + 3][1])
                and tokens[i + 4] == ("code", inner_name)
                and tokens[i + 5][0] == "text"
                and mid_sha_re.match(tokens[i + 5][1])
                and tokens[i + 6][0] == "code"
                and sha_re.match(tokens[i + 6][1])
                and tokens[i + 7][0] == "text"
                and tokens[i + 7][1].startswith(")")
            ):
                matches.append((tokens[i + 2][1], tokens[i + 6][1]))
    if len(matches) != 1:
        errs.append(
            f"expected exactly 1 parsed release-meta digest record for {out_name} in {drel} (found {len(matches)})"
        )
    else:
        adv_outer, adv_inner = matches[0]
        if not disk_sha or adv_outer != disk_sha:
            errs.append(f"advertised outer bundle sha256 mismatch for {out_name} in {drel}: {adv_outer}")
        if adv_inner != inner_sha:
            errs.append(f"advertised inner archive sha256 mismatch for {inner_name} in {drel}: {adv_inner}")

    bundle_pair = (href_rel, out_name)
    sha_pair = (f"{href_rel}.sha256", f"{out_name}.sha256")
    in_actions_bundle = sum(1 for p in parser.h00_action_links if p == bundle_pair)
    in_actions_sha = sum(1 for p in parser.h00_action_links if p == sha_pair)
    total_href_bundle = sum(1 for h, _ in parser.all_links if h == href_rel)
    total_href_sha = sum(1 for h, _ in parser.all_links if h == f"{href_rel}.sha256")
    total_dl_bundle = sum(1 for _, d in parser.all_links if d == out_name)
    total_dl_sha = sum(1 for _, d in parser.all_links if d == f"{out_name}.sha256")
    if in_actions_bundle != 1 or total_href_bundle != 1 or total_dl_bundle != 1:
        errs.append(
            f"expected exactly 1 release-actions <a> for {out_name} in {drel} "
            f"(actions={in_actions_bundle}, page_hrefs={total_href_bundle}, page_downloads={total_dl_bundle})"
        )
    if in_actions_sha != 1 or total_href_sha != 1 or total_dl_sha != 1:
        errs.append(
            f"expected exactly 1 release-actions <a> for {out_name}.sha256 in {drel} "
            f"(actions={in_actions_sha}, page_hrefs={total_href_sha}, page_downloads={total_dl_sha})"
        )
    return errs


def _write_bundle_pair_atomic(
    root: Path,
    out_rel: str,
    arc_bytes: bytes,
    sha_rel: str,
    sha_bytes: bytes,
    *,
    root_fd: int,
    sm_mod,
    _after_first_promote_hook=None,
    _stage_write_hook=None,
) -> None:
    """Stage and validate BOTH the bundle archive and its `.sha256` sidecar inside a single
    publisher-exclusive `0o700` staging directory under `root_fd`/`O_NOFOLLOW` BEFORE promoting
    either file. Publication is atomic per file (not pair-atomic across crashes between the two
    `os.replace` calls) with best-effort rollback on second-promotion failure; callers MUST run
    `build_kit_bundles.py --verify` after publication (including after any interrupted run) before
    exposing the directory."""
    import errno as _errno
    import secrets as _secrets

    out_parts = [p for p in Path(out_rel).parts if p not in ("", ".")]
    sha_parts = [p for p in Path(sha_rel).parts if p not in ("", ".")]
    if not out_parts or not sha_parts or out_parts[:-1] != sha_parts[:-1]:
        raise RuntimeError(f"bundle and checksum sidecar must share parent directory: {out_rel}, {sha_rel}")
    if Path(out_rel).is_absolute() or ".." in out_parts or ".." in sha_parts:
        raise RuntimeError(f"invalid candidate-relative bundle path: {out_rel}, {sha_rel}")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = root_fd
    owns_cur = False
    created_stage_dir: str | None = None
    stage_fd: int | None = None
    owned_stage_files: list[str] = []
    arc_promoted = False
    prior_arc_bytes: bytes | None = None
    try:
        for seg in out_parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                os.mkdir(seg, 0o755, dir_fd=cur_fd)
                next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == _errno.ELOOP or sm_mod._is_symlink_at(seg, cur_fd):
                    raise RuntimeError(f"output destination parent is a symlink: {out_rel}") from exc
                raise
            if owns_cur:
                os.close(cur_fd)
            cur_fd = next_fd
            owns_cur = True
        arc_name, sha_name = out_parts[-1], sha_parts[-1]
        for nm, rel in ((arc_name, out_rel), (sha_name, sha_rel)):
            try:
                lst = os.lstat(nm, dir_fd=cur_fd)
                if stat.S_ISLNK(lst.st_mode):
                    raise RuntimeError(f"refusing to replace symlink output destination: {rel}")
                if stat.S_ISDIR(lst.st_mode):
                    raise RuntimeError(f"refusing to replace directory output destination: {rel}")
            except FileNotFoundError:
                pass
        # Snapshot prior archive bytes (if replacing an existing pair) for best-effort rollback.
        prior_arc_bytes, perr = sm_mod._read_capped_regular_file_under_root(
            root, out_rel, sm_mod.MAX_BOUND_EXTRA_BYTES, root_fd=root_fd
        )
        if perr == "missing":
            prior_arc_bytes = None
        elif perr is not None:
            raise RuntimeError(f"unable to snapshot prior bundle for rollback: {out_rel} ({perr})")

        stage_dir = f".kit-pair-stage-{_secrets.token_hex(8)}"
        os.mkdir(stage_dir, 0o700, dir_fd=cur_fd)
        created_stage_dir = stage_dir
        stage_fd = os.open(stage_dir, dir_flags, dir_fd=cur_fd)
        tflags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

        def _stage_one(fname: str, payload: bytes) -> None:
            tfd = os.open(fname, tflags, 0o644, dir_fd=stage_fd)
            owned_stage_files.append(fname)
            try:
                if _stage_write_hook is not None:
                    _stage_write_hook(fname, tfd)
                view = memoryview(payload)
                while view:
                    written = os.write(tfd, view)
                    if written <= 0:
                        raise RuntimeError(f"short write while staging {fname}")
                    view = view[written:]
                os.fsync(tfd)
                readback = sm_mod._read_all_fd(tfd, max(len(payload) + 1024, sm_mod.MAX_MANIFEST_BYTES))
                if readback != payload:
                    raise RuntimeError(f"staged byte mismatch before promotion: {fname}")
            finally:
                os.close(tfd)

        arc_tmp = f".kit-bundle-{_secrets.token_hex(8)}.tmp"
        _stage_one(arc_tmp, arc_bytes)
        sha_tmp = f".kit-bundle-sha-{_secrets.token_hex(8)}.tmp"
        _stage_one(sha_tmp, sha_bytes)

        os.replace(arc_tmp, arc_name, src_dir_fd=stage_fd, dst_dir_fd=cur_fd)
        owned_stage_files.remove(arc_tmp)
        arc_promoted = True
        if _after_first_promote_hook is not None:
            _after_first_promote_hook()
        os.replace(sha_tmp, sha_name, src_dir_fd=stage_fd, dst_dir_fd=cur_fd)
        owned_stage_files.remove(sha_tmp)
        arc_promoted = False
    except Exception as orig_exc:
        if arc_promoted:
            try:
                if prior_arc_bytes is None:
                    os.unlink(out_parts[-1], dir_fd=cur_fd)
                elif stage_fd is not None:
                    rb_tmp = f".kit-bundle-rollback-{_secrets.token_hex(8)}.tmp"
                    tflags_rb = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                    rfd = os.open(rb_tmp, tflags_rb, 0o644, dir_fd=stage_fd)
                    owned_stage_files.append(rb_tmp)
                    try:
                        view = memoryview(prior_arc_bytes)
                        while view:
                            w = os.write(rfd, view)
                            if w <= 0:
                                raise RuntimeError("short write during rollback")
                            view = view[w:]
                        os.fsync(rfd)
                        rb_readback = sm_mod._read_all_fd(
                            rfd, max(len(prior_arc_bytes) + 1024, sm_mod.MAX_MANIFEST_BYTES)
                        )
                        if rb_readback != prior_arc_bytes:
                            raise RuntimeError(f"rollback staged byte mismatch before promotion: {rb_tmp}")
                    finally:
                        os.close(rfd)
                    os.replace(rb_tmp, out_parts[-1], src_dir_fd=stage_fd, dst_dir_fd=cur_fd)
                    owned_stage_files.remove(rb_tmp)
            except Exception as rb_exc:
                raise RuntimeError(
                    f"bundle/checksum pair inconsistent after sidecar failure ({orig_exc}); rollback also failed: {rb_exc}"
                ) from orig_exc
        raise
    finally:
        if stage_fd is not None:
            for leftover in list(owned_stage_files):
                try:
                    os.unlink(leftover, dir_fd=stage_fd)
                except OSError:
                    pass
            os.close(stage_fd)
        if created_stage_dir is not None:
            try:
                os.rmdir(created_stage_dir, dir_fd=cur_fd)
            except OSError:
                pass
        if owns_cur:
            os.close(cur_fd)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Build, verify, or safely extract standalone Vericull kit bundles")
    ap.add_argument("--verify", action="store_true", help="Verify standalone bundles match Ed25519-authenticated inner kits + trusted sidecars + download page hashes")
    ap.add_argument("--extract-kit", type=Path, default=None, help="Authenticate and safely extract a signed inner kit tarball from a single bounded read")
    ap.add_argument("--kit", choices=["witness", "refutation"], default=None, help="Kit kind for --extract-kit")
    ap.add_argument("--dest", type=Path, default=None, help="Fresh private destination directory for --extract-kit")
    ap.add_argument("--pin", type=Path, default=None, help="Trusted publisher pin JSON (defaults to verifier installation pin)")
    ap.add_argument("--repo-root", type=Path, default=ROOT)
    args = ap.parse_args(argv)

    sm = _load_sign_manifest_mod()
    pin_path = args.pin.resolve() if args.pin else (Path(__file__).resolve().parent / "release-publisher-pin.json")

    if args.extract_kit is not None:
        if args.verify:
            print(json.dumps({"error": "--extract-kit cannot be combined with --verify"}, sort_keys=True), file=sys.stderr)
            return 2
        if not args.kit or args.dest is None:
            print(json.dumps({"error": "--extract-kit requires --kit and --dest"}, sort_keys=True), file=sys.stderr)
            return 2
        rc, doc = extract_authenticated_kit(
            args.extract_kit, args.kit, args.dest, args.repo_root.resolve(), pin_path, sm
        )
        stream = sys.stdout if rc == 0 else sys.stderr
        print(json.dumps(doc, sort_keys=True), file=stream)
        return rc

    if not args.verify and os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise RuntimeError(
            "FAIL-CLOSED: rebuilding public/releases/bundles/*-dist.tar.gz mutates shipped distribution archives; "
            "set VERICULL_PUBLISHER_BUILD=1 only during a publisher release build"
        )

    root = args.repo_root.resolve()
    manifest_rel = "public/audit/assurance-manifest.json"
    manifest_p = root / manifest_rel
    try:
        cand_root_fd = sm.open_candidate_root_fd(root)
    except OSError as exc:
        print(json.dumps({"verify": "MISMATCH", "errors": [f"cannot open candidate root: {exc}"]}, sort_keys=True))
        return 1
    try:
        try:
            man_raw, man_err = sm._read_capped_regular_file_under_root(
                root, manifest_rel, sm.MAX_MANIFEST_BYTES, root_fd=cand_root_fd
            )
        except OSError as exc:
            man_raw, man_err = None, f"read_error:{exc.errno}"
        if man_err is not None or man_raw is None:
            print(json.dumps({"verify": "MISMATCH", "errors": [f"manifest read failed ({man_err}): {manifest_rel}"]}, sort_keys=True))
            return 1
        errs, doc = sm.verify_manifest_envelope(manifest_p, pin_path, manifest_bytes=man_raw)
        if errs or doc is None:
            print(json.dumps({"verify": "MISMATCH", "errors": errs}, sort_keys=True))
            return 1

        REQUIRED_DOWNLOAD_PAGES = ("public/downloads/index.html", "public/ko/downloads/index.html")
        download_pages: dict[str, str | None] = {}
        download_page_errs: dict[str, str] = {}
        if args.verify:
            for drel in REQUIRED_DOWNLOAD_PAGES:
                try:
                    draw, derr = sm._read_capped_regular_file_under_root(
                        root, drel, sm.MAX_MANIFEST_BYTES, root_fd=cand_root_fd
                    )
                except OSError as exc:
                    draw, derr = None, f"read_error:{exc.errno}"
                if derr is not None or draw is None:
                    download_pages[drel] = None
                    download_page_errs[drel] = f"required downloads page missing or unreadable ({derr}): {drel}"
                else:
                    try:
                        download_pages[drel] = draw.decode("utf-8")
                    except UnicodeDecodeError as exc:
                        download_pages[drel] = None
                        download_page_errs[drel] = f"required downloads page is not valid UTF-8 ({exc}): {drel}"

        artifacts = doc.get("artifacts") or {}
        results: list[dict[str, object]] = []
        all_ok = True
        for bundle in BUNDLES:
            entry = artifacts.get(bundle["inner_rel"])
            if not isinstance(entry, dict) or type(entry.get("sha256")) is not str or type(entry.get("bytes")) is not int:
                print(json.dumps({"verify": "MISMATCH", "errors": [f"missing manifest entry for {bundle['inner_rel']}"]}, sort_keys=True))
                return 1
            inner_sha = entry["sha256"]
            inner_bytes = entry["bytes"]
            out_rel = bundle["out_rel"]
            out_p = root / out_rel
            sha_rel = f"{out_rel}.sha256"
            sha_p = out_p.with_name(out_p.name + ".sha256")
            try:
                raw, expected_tar, expected_sidecars = build_bundle_pair(
                    root, bundle, sm, inner_sha, inner_bytes, trusted_sidecar_root=ROOT, root_fd=cand_root_fd
                )
            except CandidateArchiveError as exc:
                if args.verify:
                    all_ok = False
                    results.append({
                        "bundle": out_rel,
                        "inner_signed_archive": bundle["inner_rel"],
                        "inner_signed_sha256": inner_sha,
                        "ok": False,
                        "error": str(exc),
                    })
                    continue
                raise
            if args.verify:
                sidecar_errs: list[str] = []
                for sc, trusted_raw in expected_sidecars.items():
                    try:
                        cand_raw, cerr = sm._read_capped_regular_file_under_root(
                            root, sc, sm.MAX_MANIFEST_BYTES, root_fd=cand_root_fd
                        )
                    except OSError as exc:
                        cand_raw, cerr = None, f"read_error:{exc.errno}"
                    if cerr is not None or cand_raw != trusted_raw:
                        sidecar_errs.append(f"candidate sidecar mismatch vs trusted installation ({cerr or 'mismatch'}): {sc}")
                try:
                    disk_raw, derr = sm._read_capped_regular_file_under_root(
                        root, out_rel, sm.MAX_BOUND_EXTRA_BYTES, root_fd=cand_root_fd
                    )
                except OSError as exc:
                    disk_raw, derr = None, f"read_error:{exc.errno}"
                exact_gz = derr is None and disk_raw == raw
                tar_eq = False
                if not exact_gz and derr is None and disk_raw is not None:
                    tar_eq = _gzip_stream_equals_bytes(disk_raw, expected_tar)
                disk_sha = sha256_bytes(disk_raw) if disk_raw is not None else ""
                try:
                    sha_disk, sha_err = sm._read_capped_regular_file_under_root(
                        root, sha_rel, 4096, root_fd=cand_root_fd
                    )
                except OSError as exc:
                    sha_disk, sha_err = None, f"read_error:{exc.errno}"
                expected_sha_line = (
                    f"{disk_sha}  {out_p.name}\n".encode("utf-8") if disk_raw is not None else b""
                )
                sha_sidecar_ok = sha_err is None and sha_disk == expected_sha_line and bool(expected_sha_line)
                html_errs: list[str] = []
                inner_name = Path(bundle["inner_rel"]).name
                href_rel = "/" + out_rel[len("public/") :]
                for drel in REQUIRED_DOWNLOAD_PAGES:
                    dtxt = download_pages.get(drel)
                    if dtxt is None:
                        html_errs.append(download_page_errs.get(drel, f"missing downloads page: {drel}"))
                        continue
                    html_errs.extend(
                        verify_downloads_page_html(dtxt, drel, out_p.name, inner_name, href_rel, disk_sha, inner_sha)
                    )
                html_digest_ok = not html_errs
                ok = (not sidecar_errs) and (exact_gz or tar_eq) and sha_sidecar_ok and html_digest_ok
                if not ok:
                    all_ok = False
                rec: dict[str, object] = {
                    "bundle": out_rel,
                    "inner_signed_archive": bundle["inner_rel"],
                    "inner_signed_sha256": inner_sha,
                    "bundle_bytes": len(disk_raw) if disk_raw is not None else 0,
                    "bundle_sha256": disk_sha,
                    "sha256_sidecar_ok": sha_sidecar_ok,
                    "html_digest_ok": html_digest_ok,
                    "ok": ok,
                }
                if derr is not None:
                    rec["bundle_read_error"] = f"{out_rel}: {derr}"
                if sha_err is not None:
                    rec["sha256_sidecar_error"] = f"{sha_rel}: {sha_err}"
                if sidecar_errs:
                    rec["sidecar_errors"] = sidecar_errs
                if html_errs:
                    rec["html_errors"] = html_errs
                results.append(rec)
            else:
                b_sha = sha256_bytes(raw)
                _write_bundle_pair_atomic(
                    root,
                    out_rel,
                    raw,
                    sha_rel,
                    f"{b_sha}  {out_p.name}\n".encode("utf-8"),
                    root_fd=cand_root_fd,
                    sm_mod=sm,
                )
                results.append({
                    "written": out_rel,
                    "sha256_file": sha_rel,
                    "inner_signed_archive": bundle["inner_rel"],
                    "inner_signed_sha256": inner_sha,
                    "bundle_bytes": len(raw),
                    "bundle_sha256": b_sha,
                })

        if args.verify:
            print(json.dumps({"verify": "ok" if all_ok else "MISMATCH", "bundles": results}, sort_keys=True))
            return 0 if all_ok else 1
        print(json.dumps({"built": len(results), "bundles": results}, sort_keys=True))
        return 0
    finally:
        os.close(cand_root_fd)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        sys.exit(2)
