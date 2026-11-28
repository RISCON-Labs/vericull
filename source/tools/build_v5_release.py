#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
build_v5_release.py — Deterministic Bit-Identical v5.0 Reproducible Builder (Phase 19 · LIM-03 / LIM-06).

Zero external dependencies (`python3 -I` pure stdlib).
Builds and independently cross-checks (across TWO separate clean-room build directories):
  1. `vericull-v5-repro-kit.tar.gz` — deterministic PAX tar.gz (uid=0, gid=0, root:root,
     mtime=SOURCE_DATE_EPOCH, gzip mtime=0) containing the pure-ISO-C11 v5 core + SHA256SUMS.txt.
  2. `libvericull_core_v5.{so|dylib}` — compiled from TWO distinct unpacked temp directories
     with `-ffile-prefix-map`, `-fno-ident`, `-Wl,--build-id=none` (Linux) / `-Wl,-reproducible`
     (Darwin), verified bit-identical (`bytes_a == bytes_b`), verified by `smoke-v5`, and verified
     to import ZERO C++ or libm symbols.
  3. Deterministic Cloudflare Worker dry-run bundle manifest (`wrangler deploy --dry-run` using
     public `wrangler.example.json` only, zero private account/zone IDs), verified bit-identical
     across TWO independent dry-runs.
  4. `vericull-v5-repro-manifest.json` — canonical signed-ready manifest with full SHA-256 table.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

SITE = Path(__file__).resolve().parent.parent
DET_MTIME = 1794355200  # 2026-11-11T00:00:00Z
KIT_PREFIX = "vericull-v5-repro-kit"
MANIFEST_SCHEMA = "vericull.v5-repro-manifest.v1"

# Explicit deterministic source allowlist for the v5 pure-C11 reproducible kit.
V5_KIT_FILES: tuple[str, ...] = (
    "include/vericull_core_v5.h",
    "native/Makefile",
    "native/example_c_smoke_v5.c",
    "native/vericull-gbdt-v5.json",
    "native/vericull_core_v5.c",
    "native/vericull_v5_ac.inc",
    "native/vericull_v5_gbdt_recall.inc",
    "native/vericull_v5_lex.inc",
    "native/vericull_v5_lexaux.inc",
    "native/vericull_v5_lexidx.inc",
    "native/vericull_v5_lexutil.inc",
    "native/vericull_v5_math.inc",
)

# Default-deny platform-specific allowlists of permitted undefined external symbols in
# libvericull_core_v5.{dylib,so}. Pure C11 memory/string/stack-canary/CRT symbols ONLY:
# ANY libm function (exp, atan2, hypot, sqrt, ...), C++ runtime symbol, or I/O/network syscall
# is rejected by default.
ALLOWED_DARWIN_UNDEF_SYMS: frozenset[str] = frozenset({
    "__stack_chk_fail",
    "__stack_chk_guard",
    "calloc",
    "free",
    "malloc",
    "memcmp",
    "memcpy",
    "memmove",
    "memset",
    "realloc",
    "strlen",
})
ALLOWED_LINUX_UNDEF_SYMS: frozenset[str] = ALLOWED_DARWIN_UNDEF_SYMS | frozenset({
    "_ITM_deregisterTMCloneTable",
    "_ITM_registerTMCloneTable",
    "__cxa_finalize",
    "__gmon_start__",
})
ALLOWED_DARWIN_DYLIBS: frozenset[str] = frozenset({
    "/usr/lib/libSystem.B.dylib",
})
ALLOWED_LINUX_DT_NEEDED: frozenset[str] = frozenset({
    "libc.so.6",
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
})
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ReleaseV5Error(RuntimeError):
    """Fail-closed reproducible build or verification failure."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def canonical_json_bytes(obj: object) -> bytes:
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def deterministic_tar_gz_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
    """Build a strictly deterministic PAX tar.gz archive in memory."""
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for arcname, content, mode in sorted(entries, key=lambda x: x[0]):
            if arcname.startswith("/") or ".." in Path(arcname).parts:
                raise ReleaseV5Error(f"unsafe archive member path: {arcname!r}")
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(content)
            ti.mtime = DET_MTIME
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.pax_headers = {}
            tf.addfile(ti, io.BytesIO(content))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(raw_tar.getvalue())
    return gz_buf.getvalue()


def build_repro_kit_bytes(repo_root: Path) -> tuple[bytes, dict[str, dict[str, object]]]:
    entries: list[tuple[str, bytes, int]] = []
    file_records: dict[str, dict[str, object]] = {}
    sum_lines: list[str] = []
    for rel in sorted(V5_KIT_FILES):
        src = repo_root / rel
        if not src.is_file() or src.is_symlink():
            raise ReleaseV5Error(f"missing or symlinked v5 kit source: {rel}")
        data = src.read_bytes()
        digest = sha256_bytes(data)
        entries.append((f"{KIT_PREFIX}/{rel}", data, 0o644))
        file_records[rel] = {"sha256": digest, "bytes": len(data)}
        sum_lines.append(f"{digest}  {rel}\n")
    sums_bytes = "".join(sum_lines).encode("utf-8")
    entries.append((f"{KIT_PREFIX}/SHA256SUMS.txt", sums_bytes, 0o644))
    kit_a = deterministic_tar_gz_bytes(entries)
    kit_b = deterministic_tar_gz_bytes(entries)
    if kit_a != kit_b:
        raise ReleaseV5Error("repro kit tarball self-check failed: two builds differed")
    return kit_a, file_records


def _safe_extract_kit(kit_bytes: bytes, dest_dir: Path) -> Path:
    """Safely extract `vericull-v5-repro-kit.tar.gz` into `dest_dir` and verify SHA256SUMS.txt."""
    base = dest_dir.resolve()
    expected_members = set(V5_KIT_FILES) | {"SHA256SUMS.txt"}
    seen_members: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(kit_bytes), mode="r:gz") as tf:
        members = tf.getmembers()
        if not members:
            raise ReleaseV5Error("empty repro kit archive")
        for m in members:
            if not m.isfile() or m.issym() or m.islnk():
                raise ReleaseV5Error(f"non-regular member in repro kit: {m.name!r}")
            if m.uid != 0 or m.gid != 0 or m.uname != "root" or m.gname != "root" or m.mtime != DET_MTIME or m.mode != 0o644:
                raise ReleaseV5Error(
                    f"non-canonical archive metadata in {m.name!r}: "
                    f"uid={m.uid} gid={m.gid} uname={m.uname!r} gname={m.gname!r} mtime={m.mtime} mode={oct(m.mode)}"
                )
            rel_p = Path(m.name)
            if rel_p.is_absolute() or ".." in rel_p.parts or len(rel_p.parts) < 2 or rel_p.parts[0] != KIT_PREFIX:
                raise ReleaseV5Error(f"unexpected archive member path: {m.name!r}")
            inner_rel = Path(*rel_p.parts[1:]).as_posix()
            if inner_rel in seen_members:
                raise ReleaseV5Error(f"duplicate archive member: {m.name!r}")
            if inner_rel not in expected_members:
                raise ReleaseV5Error(f"unexpected archive member outside allowlist: {inner_rel!r}")
            seen_members.add(inner_rel)
            target = (base / rel_p).resolve()
            if base not in target.parents:
                raise ReleaseV5Error(f"path traversal in archive member: {m.name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            fobj = tf.extractfile(m)
            if fobj is None:
                raise ReleaseV5Error(f"unreadable archive member: {m.name!r}")
            target.write_bytes(fobj.read())
    if seen_members != expected_members:
        missing = sorted(expected_members - seen_members)
        raise ReleaseV5Error(f"repro kit missing expected allowlist files: {missing!r}")
    kit_dir = base / KIT_PREFIX
    sums_path = kit_dir / "SHA256SUMS.txt"
    if not sums_path.is_file():
        raise ReleaseV5Error("repro kit missing SHA256SUMS.txt")
    seen_sums: set[str] = set()
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or not _HEX64.fullmatch(parts[0]):
            raise ReleaseV5Error(f"malformed SHA256SUMS line: {line!r}")
        exp_h, rel = parts
        if rel in seen_sums:
            raise ReleaseV5Error(f"duplicate SHA256SUMS entry: {rel!r}")
        seen_sums.add(rel)
        fp = (kit_dir / rel).resolve()
        if kit_dir not in fp.parents or not fp.is_file():
            raise ReleaseV5Error(f"SHA256SUMS entry missing: {rel!r}")
        got_h = sha256_file(fp)
        if got_h != exp_h:
            raise ReleaseV5Error(f"SHA256SUMS mismatch for {rel}: got {got_h}, expected {exp_h}")
    if seen_sums != set(V5_KIT_FILES):
        raise ReleaseV5Error(f"SHA256SUMS file set mismatch: got {sorted(seen_sums)}, expected {sorted(V5_KIT_FILES)}")
    return kit_dir


def _clean_build_env(cc: str) -> dict[str, str]:
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "SOURCE_DATE_EPOCH": str(DET_MTIME),
        "TZ": "UTC",
        "LC_ALL": "C",
        "LANG": "C",
        "ZERO_AR_DATE": "1",
        "CC": cc,
    }
    for k in ("HOME", "TMPDIR", "SDKROOT", "DEVELOPER_DIR"):
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def classify_undefined_symbols(nm_stdout: str, *, system: str) -> tuple[list[str], list[str]]:
    """Parse `nm` undefined-symbol output against a strict default-deny allowlist.
    Returns `(all_normalized_syms, disallowed_syms)`."""
    is_darwin = system == "Darwin"
    allowed = ALLOWED_DARWIN_UNDEF_SYMS if is_darwin else ALLOWED_LINUX_UNDEF_SYMS
    undef: list[str] = []
    disallowed: list[str] = []
    for raw_ln in nm_stdout.splitlines():
        toks = raw_ln.strip().split()
        if not toks:
            continue
        sym = toks[-1]
        norm = sym[1:] if (is_darwin and sym.startswith("_")) else sym
        norm_base = norm.split("@", 1)[0]
        undef.append(norm_base)
        if norm_base not in allowed:
            disallowed.append(norm_base)
    return sorted(set(undef)), sorted(set(disallowed))


def _verify_zero_cpp_libm(lib_path: Path) -> list[str]:
    """Verify the built v5 shared library imports ONLY allowlisted pure-C11 libc symbols and
    links ONLY the system C library (ZERO C++ runtime, ZERO libm, ZERO extra dylibs)."""
    sys_name = platform.system()
    is_darwin = sys_name == "Darwin"
    cmd = ["nm", "-u", str(lib_path)] if is_darwin else ["nm", "-D", "-u", str(lib_path)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        raise ReleaseV5Error(f"nm failed on {lib_path.name}: {proc.stderr.strip()}")
    undef, bad = classify_undefined_symbols(proc.stdout, system=sys_name)
    if bad:
        raise ReleaseV5Error(f"disallowed external undefined symbols in {lib_path.name}: {bad}")
    if is_darwin:
        ot = subprocess.run(["otool", "-L", str(lib_path)], capture_output=True, text=True, timeout=15)
        if ot.returncode != 0:
            raise ReleaseV5Error(f"otool -L failed on {lib_path.name}: {ot.stderr.strip()}")
        deps: list[str] = []
        for ln in ot.stdout.splitlines()[1:]:
            s = ln.strip()
            if not s:
                continue
            dep_path = s.split(" (", 1)[0].strip()
            if dep_path == f"@rpath/{lib_path.name}" or dep_path == str(lib_path):
                continue
            deps.append(dep_path)
            if dep_path not in ALLOWED_DARWIN_DYLIBS:
                raise ReleaseV5Error(f"disallowed Darwin linked library in {lib_path.name}: {dep_path!r}")
        if not deps:
            raise ReleaseV5Error(f"otool -L returned no system dylib dependency for {lib_path.name}")
    else:
        rd = subprocess.run(["readelf", "-d", str(lib_path)], capture_output=True, text=True, timeout=15)
        if rd.returncode != 0:
            raise ReleaseV5Error(f"readelf -d failed on {lib_path.name}: {rd.stderr.strip()}")
        needed: list[str] = []
        for ln in rd.stdout.splitlines():
            if "(NEEDED)" not in ln:
                continue
            m = re.search(r"\[([^\]]+)\]", ln)
            if not m:
                raise ReleaseV5Error(f"unparseable DT_NEEDED line: {ln.strip()!r}")
            lib = m.group(1)
            needed.append(lib)
            if lib not in ALLOWED_LINUX_DT_NEEDED:
                raise ReleaseV5Error(f"disallowed DT_NEEDED library in {lib_path.name}: {lib!r}")
        if "libc.so.6" not in needed:
            raise ReleaseV5Error(f"readelf -d missing expected libc.so.6 in {lib_path.name}: {needed!r}")
    return undef


def _compiler_version_line(cc: str) -> str:
    proc = subprocess.run([cc, "--version"], capture_output=True, text=True, timeout=15)
    if proc.returncode != 0:
        raise ReleaseV5Error(f"compiler {cc!r} unavailable: {proc.stderr.strip()}")
    for ln in proc.stdout.splitlines():
        if ln.strip():
            return ln.strip()
    return cc


def build_and_verify_native_v5(kit_bytes: bytes, cc: str) -> tuple[str, bytes, list[str]]:
    """Build `libvericull_core_v5.{so|dylib}` from TWO distinct clean-room directories and require
    bit-for-bit equality (`bytes_a == bytes_b`), passing `smoke-v5`, and zero C++/libm imports."""
    ext = "dylib" if platform.system() == "Darwin" else "so"
    lib_name = f"libvericull_core_v5.{ext}"
    env = _clean_build_env(cc)

    def _one_build(tag: str) -> bytes:
        with tempfile.TemporaryDirectory(prefix=f"vc_repro_{tag}_") as td:
            kit_dir = _safe_extract_kit(kit_bytes, Path(td))
            native_dir = kit_dir / "native"
            p_lib = subprocess.run(
                ["make", "-C", str(native_dir), f"CC={cc}", f"SOURCE_DATE_EPOCH={DET_MTIME}", lib_name, "smoke-v5"],
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            if p_lib.returncode != 0:
                raise ReleaseV5Error(
                    f"v5 native build ({tag}) failed (rc={p_lib.returncode}):\n"
                    f"stdout: {p_lib.stdout[-1500:]}\nstderr: {p_lib.stderr[-1500:]}"
                )
            lib_path = native_dir / lib_name
            if not lib_path.is_file() or lib_path.is_symlink():
                raise ReleaseV5Error(f"expected output library missing: {lib_path}")
            _verify_zero_cpp_libm(lib_path)
            return lib_path.read_bytes()

    bytes_a = _one_build("alpha_dir_one")
    bytes_b = _one_build("beta_longer_dir_two")
    if bytes_a != bytes_b:
        raise ReleaseV5Error(
            f"reproducibility failure for {lib_name}: "
            f"build A sha256={sha256_bytes(bytes_a)} != build B sha256={sha256_bytes(bytes_b)}"
        )
    # Re-run symbol list once on a temp copy to record undefined symbols deterministically
    with tempfile.TemporaryDirectory(prefix="vc_repro_sym_") as td:
        lp = Path(td) / lib_name
        lp.write_bytes(bytes_a)
        undef_syms = _verify_zero_cpp_libm(lp)
    return lib_name, bytes_a, undef_syms


def build_and_verify_worker_bundle(repo_root: Path) -> dict[str, object]:
    """LIM-06 Layer 1: Deterministically dry-run bundle the Cloudflare Worker using ONLY public
    `wrangler.example.json` (zero private account/zone IDs) twice and require bit-identical output."""
    cfg = repo_root / "wrangler.example.json"
    if not cfg.is_file() or cfg.is_symlink():
        raise ReleaseV5Error("missing public wrangler.example.json")

    wrangler = shutil.which("wrangler")
    if not wrangler:
        local = repo_root / "node_modules" / ".bin" / "wrangler"
        if not os.access(local, os.X_OK):
            raise ReleaseV5Error("install Wrangler 4.168.0 before offline Worker verification")
        wrangler = str(local)

    def _one_dry_run(tag: str) -> dict[str, dict[str, object]]:
        with tempfile.TemporaryDirectory(prefix=f"vc_wrangler_{tag}_") as td:
            out_dir = Path(td) / "bundle"
            env = dict(os.environ)
            env.update({"TZ": "UTC", "LC_ALL": "C", "WRANGLER_SEND_METRICS": "false"})
            cmd = [
                wrangler, "deploy",
                "--dry-run", "--outdir", str(out_dir), "--config", str(cfg),
            ]
            proc = subprocess.run(cmd, cwd=str(repo_root), env=env, capture_output=True, text=True, timeout=120)
            if proc.returncode != 0:
                raise ReleaseV5Error(
                    f"wrangler dry-run ({tag}) failed (rc={proc.returncode}):\n"
                    f"stdout: {proc.stdout[-1500:]}\nstderr: {proc.stderr[-1500:]}"
                )
            if not out_dir.is_dir():
                raise ReleaseV5Error(f"wrangler dry-run produced no outdir: {out_dir}")
            files_map: dict[str, dict[str, object]] = {}
            for fp in sorted(out_dir.rglob("*")):
                if fp.is_symlink():
                    raise ReleaseV5Error(f"unexpected symlink in wrangler outdir: {fp}")
                if not fp.is_file():
                    continue
                rel = fp.relative_to(out_dir).as_posix()
                # Wrangler writes a non-deployed timestamp README.md and temp-path *.map sourcemaps
                # into --outdir; hash strictly the deployed Worker runtime bundle artifacts.
                if rel == "README.md" or rel.endswith(".map"):
                    continue
                data = fp.read_bytes()
                if b"/Users/" in data or b"/Volumes/" in data:
                    raise ReleaseV5Error(f"host path leaked into worker bundle {rel!r}")
                files_map[rel] = {"sha256": sha256_bytes(data), "bytes": len(data)}
            if "worker.js" not in files_map:
                raise ReleaseV5Error("wrangler dry-run produced no worker.js runtime bundle")
            return files_map

    ver_p = subprocess.run(
        [wrangler, "--version"],
        cwd=str(repo_root), capture_output=True, text=True, timeout=30,
    )
    wrangler_ver = ver_p.stdout.strip().splitlines()[0] if (ver_p.returncode == 0 and ver_p.stdout.strip()) else "unknown"
    bundle_a = _one_dry_run("a")
    bundle_b = _one_dry_run("b")
    if bundle_a != bundle_b:
        raise ReleaseV5Error("wrangler dry-run worker bundle is NOT reproducible across two runs")
    src_inputs: dict[str, dict[str, object]] = {}
    for pat in ("src/*.js", "public/scripts/verifier-core*.js", "wrangler.example.json"):
        for sp in sorted(repo_root.glob(pat)):
            if sp.is_file() and not sp.is_symlink():
                rel_s = sp.relative_to(repo_root).as_posix()
                b_s = sp.read_bytes()
                src_inputs[rel_s] = {"sha256": sha256_bytes(b_s), "bytes": len(b_s)}
    manifest_sha = sha256_bytes(canonical_json_bytes({"files": bundle_a, "source_inputs": src_inputs}))
    return {
        "config": "wrangler.example.json",
        "wrangler_version": wrangler_ver,
        "repro_self_check_identical": True,
        "excluded_non_deployed_files": ["README.md", "*.map"],
        "file_count": len(bundle_a),
        "files": bundle_a,
        "source_inputs": src_inputs,
        "worker_bundle_manifest_sha256": manifest_sha,
    }


def _git_commit_info(repo_root: Path) -> tuple[str, bool]:
    try:
        sha = subprocess.check_output(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        dirty = bool(
            subprocess.check_output(
                ["git", "-C", str(repo_root), "status", "--porcelain"], text=True, stderr=subprocess.DEVNULL
            ).strip()
        )
        return sha, dirty
    except Exception:
        return "unknown", True


def _strict_json_loads(raw: bytes) -> object:
    if b"\x00" in raw:
        raise ReleaseV5Error("forbidden NUL byte in manifest JSON")

    def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        o: dict[str, object] = {}
        for k, v in pairs:
            if k in o:
                raise ValueError(f"duplicate key {k!r}")
            o[k] = v
        return o

    def _no_nan(tok: str) -> None:
        raise ValueError(f"non-finite JSON constant {tok!r}")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dups, parse_constant=_no_nan)
    except Exception as exc:
        raise ReleaseV5Error(f"strict JSON parse failed: {exc}") from exc


def verify_existing_manifest(manifest_path: Path, repo_root: Path, *, cc: str, skip_worker: bool) -> dict[str, object]:
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ReleaseV5Error(f"missing or symlinked manifest: {manifest_path}")
    raw = manifest_path.read_bytes()
    doc = _strict_json_loads(raw)
    if not isinstance(doc, dict) or doc.get("schema") != MANIFEST_SCHEMA:
        raise ReleaseV5Error(f"unexpected manifest schema: {doc.get('schema') if isinstance(doc, dict) else type(doc)!r}")
    out_dir = manifest_path.parent
    kit_name = "vericull-v5-repro-kit.tar.gz"
    kit_path = out_dir / kit_name
    if not kit_path.is_file() or kit_path.is_symlink():
        raise ReleaseV5Error(f"missing or symlinked {kit_name} next to manifest")
    kit_rec = (doc.get("artifacts") or {}).get(kit_name) or {}
    got_kit_sha = sha256_file(kit_path)
    if got_kit_sha != kit_rec.get("sha256"):
        raise ReleaseV5Error(f"{kit_name} sha256 mismatch: got {got_kit_sha}, manifest {kit_rec.get('sha256')}")
    # Rebuild kit from repo_root and verify byte equality!
    rebuilt_kit, _ = build_repro_kit_bytes(repo_root)
    if sha256_bytes(rebuilt_kit) != got_kit_sha:
        raise ReleaseV5Error(f"rebuilt {kit_name} differs from committed artifact")
    # Require the native library artifact matching the manifest's declared platform (fail closed if missing!)
    plat_doc = doc.get("platform")
    decl_sys = plat_doc.get("system") if isinstance(plat_doc, dict) else None
    if decl_sys not in ("Darwin", "Linux"):
        raise ReleaseV5Error(f"manifest missing supported platform.system ('Darwin'|'Linux'), got {decl_sys!r}")
    decl_lib_name = "libvericull_core_v5.dylib" if decl_sys == "Darwin" else "libvericull_core_v5.so"
    artifacts = doc.get("artifacts")
    if not isinstance(artifacts, dict):
        raise ReleaseV5Error("manifest missing artifacts object")
    lib_rec = artifacts.get(decl_lib_name)
    if not isinstance(lib_rec, dict) or not isinstance(lib_rec.get("sha256"), str) or not _HEX64.fullmatch(lib_rec["sha256"]):
        raise ReleaseV5Error(f"manifest missing required native library artifact record {decl_lib_name!r}")
    lib_path = out_dir / decl_lib_name
    if not lib_path.is_file() or lib_path.is_symlink():
        raise ReleaseV5Error(f"missing or symlinked {decl_lib_name} next to manifest")
    if sha256_file(lib_path) != lib_rec["sha256"]:
        raise ReleaseV5Error(f"{decl_lib_name} sha256 mismatch against manifest")
    host_sys = platform.system()
    native_rebuilt_verified = False
    native_rebuild_skipped_reason: str | None = None
    if decl_sys == host_sys:
        _, rebuilt_lib, _ = build_and_verify_native_v5(rebuilt_kit, cc)
        if sha256_bytes(rebuilt_lib) != lib_rec["sha256"]:
            raise ReleaseV5Error(f"rebuilt {decl_lib_name} differs from manifest")
        native_rebuilt_verified = True
    else:
        native_rebuild_skipped_reason = f"cross_platform:{decl_sys}_on_{host_sys}"
    if (not skip_worker) and doc.get("worker_bundle"):
        rebuilt_wb = build_and_verify_worker_bundle(repo_root)
        if rebuilt_wb["worker_bundle_manifest_sha256"] != doc["worker_bundle"].get("worker_bundle_manifest_sha256"):
            raise ReleaseV5Error("rebuilt worker bundle manifest sha256 differs from manifest")
    return {
        "verified": True,
        "manifest": str(manifest_path),
        "kit_sha256": got_kit_sha,
        "native_artifact": decl_lib_name,
        "native_artifact_sha256": lib_rec["sha256"],
        "native_rebuilt_verified": native_rebuilt_verified,
        "native_rebuild_skipped_reason": native_rebuild_skipped_reason,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build & verify bit-identical Vericull v5.0 reproducible release artifacts.")
    ap.add_argument("--repo-root", default=str(SITE), help="Repository root (default: project root)")
    ap.add_argument("--out-dir", default=str(SITE / "build" / "phase19"), help="Output directory for artifacts")
    ap.add_argument("--cc", default=os.environ.get("CC", "cc"), help="C11 compiler binary (default: cc)")
    ap.add_argument("--skip-worker", action="store_true", help="Skip wrangler dry-run worker bundle proof")
    ap.add_argument("--require-clean", action="store_true", help="Fail closed if git worktree is dirty")
    ap.add_argument("--verify", metavar="MANIFEST_JSON", help="Verify an existing manifest and artifacts against repo")
    args = ap.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    if args.verify:
        res = verify_existing_manifest(Path(args.verify).resolve(), repo_root, cc=args.cc, skip_worker=args.skip_worker)
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0

    git_sha, dirty = _git_commit_info(repo_root)
    if args.require_clean and dirty:
        raise ReleaseV5Error("refusing --require-clean build on dirty git worktree")

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    kit_bytes, kit_sources = build_repro_kit_bytes(repo_root)
    kit_name = "vericull-v5-repro-kit.tar.gz"
    (out_dir / kit_name).write_bytes(kit_bytes)

    lib_name, lib_bytes, undef_syms = build_and_verify_native_v5(kit_bytes, args.cc)
    (out_dir / lib_name).write_bytes(lib_bytes)

    worker_info = None if args.skip_worker else build_and_verify_worker_bundle(repo_root)

    manifest: dict[str, object] = {
        "schema": MANIFEST_SCHEMA,
        "abi_version": 500,
        "source_date_epoch": DET_MTIME,
        "git_commit": git_sha,
        "git_dirty": dirty,
        "platform": {
            "system": platform.system(),
            "machine": platform.machine(),
        },
        "compiler": {
            "cc": args.cc,
            "version_line": _compiler_version_line(args.cc),
        },
        "repro_self_check_identical": True,
        "zero_cpp_libm_verified": True,
        "undefined_symbols_count": len(undef_syms),
        "kit_sources": kit_sources,
        "artifacts": {
            kit_name: {
                "sha256": sha256_bytes(kit_bytes),
                "bytes": len(kit_bytes),
            },
            lib_name: {
                "sha256": sha256_bytes(lib_bytes),
                "bytes": len(lib_bytes),
            },
        },
        "worker_bundle": worker_info,
    }
    manifest_bytes = canonical_json_bytes(manifest)
    manifest_path = out_dir / "vericull-v5-repro-manifest.json"
    manifest_path.write_bytes(manifest_bytes)

    sums_lines = [
        f"{sha256_bytes(kit_bytes)}  {kit_name}\n",
        f"{sha256_bytes(lib_bytes)}  {lib_name}\n",
        f"{sha256_bytes(manifest_bytes)}  vericull-v5-repro-manifest.json\n",
    ]
    (out_dir / "SHA256SUMS.txt").write_text("".join(sums_lines), encoding="utf-8")

    summary = {
        "ok": True,
        "out_dir": str(out_dir),
        "kit_sha256": sha256_bytes(kit_bytes),
        "lib_name": lib_name,
        "lib_sha256": sha256_bytes(lib_bytes),
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "worker_bundle_manifest_sha256": worker_info["worker_bundle_manifest_sha256"] if worker_info else None,
        "repro_self_check_identical": True,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ReleaseV5Error as exc:
        sys.stderr.write(f"FAIL-CLOSED: {exc}\n")
        raise SystemExit(1)
