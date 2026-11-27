#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Deterministic builder and byte-identity verifier for the Phase 7 Air-Gapped Open Refutation Kit.

Packages an offline, pure-stdlib self-verifying tarball under a short-slugged filename:
    public/releases/vericull-refutation-kit-20261123-<8hex>.tar.gz

where <8hex> is a short 32-bit content identifier (first 8 hex characters of
SHA-256(KIT_SHA256SUMS.txt)) — not collision-free on its own; full 256-bit tarball integrity
is cryptographically bound in public/audit/assurance-manifest.json, the builder refuses to
overwrite different bytes at an existing slug path, and future v5 content-addressed archive
names will use full SHA-256 digests. Output stays 100% deterministic (USTAR format, gzip
mtime=0, compresslevel=9, uid=0, gid=0, root/root, sorted entries).

External trust anchor first:
  - The entire tarball SHA-256 is cryptographically bound under the RFC 8032 Ed25519 publisher
    signature in public/audit/assurance-manifest.json (pinned key fingerprint 01805aa7...).
    Auditors MUST verify the tarball against the independently obtained publisher key BEFORE
    unpacking or executing refute.py.
  - Inside the unpacked kit, refute.py verifies KIT_SHA256SUMS.txt using regular-file-only
    lstat walking (rejecting symlinks, __pycache__, extra/missing/mutated files) and FAILS CLOSED
    WITH ZERO SUBPROCESSES EXECUTED on any inventory or hash error before running bundled code.

Usage:
    VERICULL_PUBLISHER_BUILD=1 python3 -I -B tools/build_open_refutation_kit.py [--repo-root PATH]
    python3 -I -B tools/build_open_refutation_kit.py --verify [--repo-root PATH]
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
import re
import tarfile
from pathlib import Path

DEFAULT_ROOT = Path(__file__).resolve().parents[1]
PREFIX = "vericull-refutation-kit-20261123-"
SUFFIX = ".tar.gz"
SLUG_ARCHIVE_RE = re.compile(rf"\A{re.escape(PREFIX)}[0-9a-f]{{8}}{re.escape(SUFFIX)}\Z", re.ASCII)
RELEASES_REL = "public/releases"
ASSURANCE_MANIFEST_REL = "public/audit/assurance-manifest.json"

# All 19 checksummed payload files (plus KIT_SHA256SUMS.txt = 20 regular files total) are
# first-party RISCON Co., Ltd. works under this repository's MIT OR Apache-2.0 dual license
# (zero third-party code or fonts inside the kit; first-party source scripts carry
# SPDX-License-Identifier: MIT OR Apache-2.0 headers while package.json carries
# "license": "MIT OR Apache-2.0"). Because the sealed tarball is bound byte-identical under
# the v4.0.0 and v4.0.1 assurance manifests, its member list is frozen here; full license texts
# (LICENSE-MIT, LICENSE-APACHE) and NOTICE sit alongside the tarball at repository root and are
# packaged around the unchanged signed tarball in public/releases/bundles/*-dist.tar.gz.
# Downstream standalone redistributors must include the notice required by their chosen license
# (MIT: LICENSE-MIT; Apache-2.0: LICENSE-APACHE and NOTICE), or as a convenience carry all three
# sidecar files together with the unchanged signed tarball. Embedding full license texts directly
# inside the archive is scheduled for the signed v5.0.0 kit release (see KNOWN-LIMITATIONS.md §6.3).
KIT_REPO_FILES: tuple[str, ...] = (
    "corpus/spub-cwe-owasp-juliet-cve.v1.json",
    "include/vericull_core.h",
    "native/vericull-gbdt-v4.json",
    "native/vericull_core.cpp",
    "package.json",
    "public/audit/audit-defect-ledger.json",
    "public/audit/phase7-spub-report.json",
    "public/data/forensic-dossiers.json",
    "public/scripts/verifier-core.js",
    "public/verify/vericull_verify.py",
    "tools/build_spub_empirical_corpus.py",
    "tools/eval_spub_js.mjs",
    "tools/release-publisher-pin.json",
    "tools/run_phase7_spub_eval.py",
    "vericull/__init__.py",
    "vericull/core.py",
    "vericull/suite.py",
)

EXPECTED_KIT_FILES: int = len(KIT_REPO_FILES) + 2  # + README.md + refute.py (excluding KIT_SHA256SUMS.txt)

# v4.0.x public clean-room export (unsigned post-seal delta, see CHANGELOG.md): the working
# evaluator tools/run_phase7_spub_eval.py gained the honest 3-state clean-room pre-commit check
# after the kit was sealed and Ed25519-signed. The signed kit archive must stay byte-identical,
# so the kit member tools/run_phase7_spub_eval.py is sourced from the frozen sealed copy below,
# which is pinned by SHA-256 and checked fail-closed on every build and --verify.
KIT_SEALED_SOURCES: dict[str, tuple[str, str]] = {
    "tools/run_phase7_spub_eval.py": (
        "tools/sealed/run_phase7_spub_eval.v4.0.0-sealed.py",
        "79c2f9f17b96520aaa59abd5117db46ab9c314a6569431f334b6d15076c8d677",
    ),
}

README_MD = """# Vericull v4.0.0 Air-Gapped Open Refutation Kit (Phase 7 S-PUB)

This deterministic, zero-network archive allows any independent skeptical auditor to
re-compile the unmodified C++17 Vericull engine from source and verify or attempt to refute
the Phase 7 S-PUB benchmark and publisher-pinned forensic dossier offline.

## Step 1 (Mandatory Before Unpacking or Running Any Kit Code): Authenticate the Tarball Externally

Do NOT execute `refute.py` from an unauthenticated archive. First verify the tarball SHA-256
against the RFC 8032 Ed25519 publisher-signed `public/audit/assurance-manifest.json` using an
independently obtained Vericull publisher public key (`418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e`,
SHA-256 fingerprint `01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09`):

```bash
python3 -I -B tools/sign_assurance_manifest.py --verify
```

Note: `refute.py`'s internal Ed25519 step authenticates `public/data/forensic-dossiers.json`
against the pinned publisher key; `refute.py`, `native/vericull_core.cpp`, and the evaluator
scripts themselves are authenticated externally by the Ed25519 signature over the tarball in
`assurance-manifest.json`.

## Step 2: Offline Air-Gapped Replay (Zero Network Required)

After authenticating the tarball and unpacking into a clean directory:

```bash
python3 -I -B refute.py --offline
python3 -I -B refute.py --self-test
```

Pass `--no-js` only on air-gapped hosts where Node.js is absent (reports `ok_partial_no_js`
and `partial_replay: true`, verifying fresh C++17 + Python only).

## What `refute.py --offline` Verifies

1. **Fail-Closed Regular-File Inventory (`KIT_SHA256SUMS.txt`)**: Walks the unpacked tree with
   `followlinks=False` and `lstat`, rejecting symlinks, non-regular files, `__pycache__`/`.pyc`
   artifacts, and any missing, extra, or mutated file BEFORE launching any child process
   (`subprocesses_executed: 0` on any inventory or digest error).
2. **Offline RFC 8032 Ed25519 Forensic Dossier Check**: Validates `tools/release-publisher-pin.json`
   fingerprint consistency and verifies `public/data/forensic-dossiers.json` against the pinned
   publisher public key and canonical bundle SHA-256 using pure-stdlib Python (`-I -B`).
3. **S-PUB 72-Case Corpus Determinism**: Runs `tools/build_spub_empirical_corpus.py --verify`
   (`-I -B`) to confirm zero Vericull imports and byte-identical corpus regeneration.
4. **Fresh Native C++17 Rebuild + 3-Runtime S-PUB Replay + 4 Live Controls**: Compiles
   `native/vericull_core.cpp` fresh into an isolated temp directory, executes all 72 cases across
   fresh C++17, Python, and Node.js (reporting `published_runtimes` separately from
   `replayed_runtimes` and re-executing all 4 live controls including a same-input C++17 mutant).
5. **Fail-Closed Tamper Controls (`--self-test`)**: Confirms 3 controls: (1) 1-byte corpus
   tampering aborts with `subprocesses_executed == 0`, (2) forged report with rewritten
   `KIT_SHA256SUMS.txt` is rejected by live replay, and (3) injected symlink or `__pycache__`
   file aborts with `subprocesses_executed == 0`.

## Scope & Governance Disclosure

- `accreditation_status`: `NOT_ACCREDITED_DRY_LAB_ONLY`
- `composite_score`: `"none"`
- `human_auditor_decision`: `null`
- `field_exploit_execution`: `0`
- Manifesto: One human audits one ASI. What leads is existence, not capability.
- Honest boundaries: `LIM-01-REAL-CVE-SOURCE-ONLY` (2026-11-16 0/21 TP blind source-only CVE
  negative result), `LIM-10-SPUB-REFACTORED-PATCH-SEMANTIC-EQUIVALENCE` (8/8 disagreements against
  assumed helper-refactored patch labels without inline helper proofs, excluded from pass totals),
  and `LIM-11-P7-SPUB-FIXTURE-SEMANTIC-ERRATA` (WebP/zlib/Rust compact snippet errata).
"""

REFUTE_PY = r'''#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Air-gapped pure-stdlib offline verifier for the Vericull Phase 7 Open Refutation Kit.

IMPORTANT: Verify the tarball SHA-256 externally against public/audit/assurance-manifest.json
(RFC 8032 Ed25519 signed under pinned publisher fingerprint 01805aa7...) BEFORE unpacking or
executing this script.

Usage:
    python3 -I -B refute.py --offline [--no-js]
    python3 -I -B refute.py --self-test [--no-js]
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any

KIT_ROOT = Path(__file__).resolve().parent
PINNED_BUNDLE_SHA256 = "95794f66e1f469b48a4d5b981581f77369c9f58835c29e344743ab9bdf4b7b71"
PINNED_PUBKEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
PINNED_PUBKEY_FPR = "01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def verify_sha256sums(root: Path) -> list[str]:
    """Fail-closed regular-file-only inventory verification.
    Rejects symlinks, special files, __pycache__/.pyc/.pyo files, missing, extra, or mutated files."""
    errs: list[str] = []
    sums_path = root / "KIT_SHA256SUMS.txt"
    try:
        st_sums = os.lstat(sums_path)
    except OSError:
        return ["missing KIT_SHA256SUMS.txt"]
    if not stat.S_ISREG(st_sums.st_mode):
        return ["KIT_SHA256SUMS.txt is not a regular file"]

    expected: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            errs.append(f"malformed KIT_SHA256SUMS.txt line: {line!r}")
            continue
        digest, rel = parts
        segs = rel.split("/")
        if (
            rel.startswith("/")
            or "\\" in rel
            or rel == "KIT_SHA256SUMS.txt"
            or any(s in ("", ".", "..") for s in segs)
        ):
            errs.append(f"invalid non-canonical relative path in KIT_SHA256SUMS.txt: {rel!r}")
            continue
        if rel in expected:
            errs.append(f"duplicate entry in KIT_SHA256SUMS.txt: {rel}")
        expected[rel] = digest

    expected_dirs: set[str] = {""}
    for rel in expected:
        parts = rel.split("/")[:-1]
        for depth in range(1, len(parts) + 1):
            expected_dirs.add("/".join(parts[:depth]))

    actual_files: set[str] = set()
    walk_errors: list[str] = []

    def _on_walk_error(exc: OSError) -> None:
        walk_errors.append(f"directory walk error: {exc}")

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_on_walk_error):
        dir_p = Path(dirpath)
        rel_cur_d = "" if dir_p == root else dir_p.relative_to(root).as_posix()
        if rel_cur_d not in expected_dirs:
            errs.append(f"unexpected extra directory in kit: {rel_cur_d}")
        for dname in list(dirnames):
            dp = dir_p / dname
            rel_d = dp.relative_to(root).as_posix()
            if os.path.islink(dp):
                errs.append(f"forbidden symlink directory in kit: {rel_d}")
                dirnames.remove(dname)
            elif dname == "__pycache__":
                errs.append(f"forbidden bytecode cache directory in kit: {rel_d}")
                dirnames.remove(dname)
            elif rel_d not in expected_dirs:
                errs.append(f"unexpected extra directory in kit: {rel_d}")
        for fname in filenames:
            fp = dir_p / fname
            rel = fp.relative_to(root).as_posix()
            try:
                st = os.lstat(fp)
            except OSError as exc:
                errs.append(f"lstat failed for {rel}: {exc}")
                continue
            if stat.S_ISLNK(st.st_mode):
                errs.append(f"forbidden symlink file in kit: {rel}")
                continue
            if not stat.S_ISREG(st.st_mode):
                errs.append(f"forbidden non-regular file in kit: {rel}")
                continue
            if fname.endswith((".pyc", ".pyo")):
                errs.append(f"forbidden bytecode file in kit: {rel}")
                continue
            if rel == "KIT_SHA256SUMS.txt":
                continue
            actual_files.add(rel)

    errs.extend(walk_errors)

    missing = sorted(set(expected) - actual_files)
    extra = sorted(actual_files - set(expected))
    if missing:
        errs.append(f"missing kit files: {missing}")
    if extra:
        errs.append(f"unexpected extra kit files: {extra}")
    for rel in sorted(set(expected) & actual_files):
        got = sha256_bytes((root / rel).read_bytes())
        if got != expected[rel]:
            errs.append(f"sha256 mismatch for {rel}: got {got}, expected {expected[rel]}")
    return errs


def verify_ed25519_pin_and_dossiers(root: Path) -> tuple[list[str], int]:
    errs: list[str] = []
    pin = json.loads((root / "tools" / "release-publisher-pin.json").read_text(encoding="utf-8"))
    pub_hex = str(pin.get("ed25519_public_key_hex", "")).lower()
    fpr_hex = str(pin.get("ed25519_public_key_fingerprint_sha256", "")).lower()
    if pub_hex != PINNED_PUBKEY_HEX or fpr_hex != PINNED_PUBKEY_FPR:
        errs.append("publisher pin disagrees with embedded trust anchor")
    try:
        if sha256_bytes(bytes.fromhex(pub_hex)) != fpr_hex:
            errs.append("publisher pin fingerprint mismatch")
    except ValueError:
        errs.append("publisher pin invalid hex")
    if errs:
        return errs, 0
    proc = subprocess.run(
        [
            sys.executable, "-I", "-B", str(root / "public" / "verify" / "vericull_verify.py"),
            str(root / "public" / "data" / "forensic-dossiers.json"),
            "--key", PINNED_PUBKEY_HEX,
            "--bundle-hash", PINNED_BUNDLE_SHA256,
        ],
        cwd=root, env=_clean_env(), capture_output=True, text=True,
    )
    if proc.returncode != 0:
        errs.append(f"offline Ed25519 dossier verification failed: {proc.stdout}{proc.stderr}")
    return errs, 1


def verify_kit(root: Path, *, no_js: bool = False) -> tuple[bool, dict[str, Any]]:
    subprocesses_executed = 0

    # Stage 1: Fail closed BEFORE executing ANY bundled script or compiling ANY native source.
    sum_errs = verify_sha256sums(root)
    if sum_errs:
        return False, {
            "offline_verify": "FAIL",
            "failed_stage": "kit_sha256sums_inventory",
            "subprocesses_executed": subprocesses_executed,
            "errors": sum_errs,
            "spub_replay": {},
            "partial_replay": no_js,
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "composite_score": "none",
            "human_auditor_decision": None,
        }

    # Stage 2: Verify publisher pin and bundled forensic-dossiers.json under RFC 8032 Ed25519.
    ed_errs, ran = verify_ed25519_pin_and_dossiers(root)
    subprocesses_executed += ran
    if ed_errs:
        return False, {
            "offline_verify": "FAIL",
            "failed_stage": "ed25519_dossiers",
            "subprocesses_executed": subprocesses_executed,
            "errors": ed_errs,
            "spub_replay": {},
            "partial_replay": no_js,
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "composite_score": "none",
            "human_auditor_decision": None,
        }

    # Stage 3: Verify corpus generator determinism and replay all 72 S-PUB cases + 4 live controls.
    errs: list[str] = []
    corp_proc = subprocess.run(
        [sys.executable, "-I", "-B", str(root / "tools" / "build_spub_empirical_corpus.py"), "--verify"],
        cwd=root, env=_clean_env(), capture_output=True, text=True,
    )
    subprocesses_executed += 1
    if corp_proc.returncode != 0:
        errs.append(f"S-PUB corpus determinism verify failed: {corp_proc.stderr.strip()}")

    eval_cmd = [
        sys.executable, "-I", "-B", str(root / "tools" / "run_phase7_spub_eval.py"),
        "--verify", "--repo-root", str(root),
    ]
    if no_js:
        eval_cmd.append("--no-js")
    eval_proc = subprocess.run(eval_cmd, cwd=root, env=_clean_env(), capture_output=True, text=True)
    subprocesses_executed += 1
    eval_summary: dict[str, Any] = {}
    if eval_proc.returncode != 0:
        errs.append(f"Phase 7 S-PUB 72-case replay failed: {eval_proc.stdout.strip()} {eval_proc.stderr.strip()}")
    else:
        eval_summary = json.loads(eval_proc.stdout)
        want_status = "ok_partial_no_js" if no_js else "ok"
        if eval_summary.get("verify") != want_status:
            errs.append(f"unexpected replay verify status {eval_summary.get('verify')!r}, want {want_status!r}")

    status_str = "FAIL" if errs else ("ok_partial_no_js" if no_js else "ok")
    return len(errs) == 0, {
        "offline_verify": status_str,
        "subprocesses_executed": subprocesses_executed,
        "errors": errs,
        "spub_replay": eval_summary,
        "partial_replay": no_js,
        "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
        "composite_score": "none",
        "human_auditor_decision": None,
    }


def run_self_test(*, no_js: bool = False) -> dict[str, Any]:
    # Verify original unpacked kit inventory FIRST (zero filtering, zero symlink dereferencing)
    # before copying to an isolated temp directory for tamper tests.
    orig_inv_errs = verify_sha256sums(KIT_ROOT)
    if orig_inv_errs:
        raise RuntimeError(f"original kit inventory failed before self-test copy: {orig_inv_errs}")

    with tempfile.TemporaryDirectory(prefix="vericull-refute-selftest-") as td:
        tmp = Path(td) / "kit"
        shutil.copytree(KIT_ROOT, tmp, symlinks=True)

        # Baseline must pass cleanly in isolated copy
        base_ok, base_res = verify_kit(tmp, no_js=no_js)
        if not base_ok:
            raise RuntimeError(f"baseline kit self-test failed: {base_res}")

        # Control 1: 1-byte corpus mutation without updating KIT_SHA256SUMS.txt MUST fail with 0 subprocesses
        corp = tmp / "corpus" / "spub-cwe-owasp-juliet-cve.v1.json"
        orig_corp = corp.read_bytes()
        corp.write_bytes(orig_corp + b" ")
        ok1, res1 = verify_kit(tmp, no_js=no_js)
        c1_caught = (
            (not ok1)
            and res1.get("subprocesses_executed") == 0
            and any("sha256 mismatch" in e for e in res1["errors"])
        )
        corp.write_bytes(orig_corp)

        # Control 2: Attacker tampers phase7-spub-report.json AND rewrites KIT_SHA256SUMS.txt -> live replay catches it
        rep_path = tmp / "public" / "audit" / "phase7-spub-report.json"
        orig_rep = rep_path.read_bytes()
        sums_path = tmp / "KIT_SHA256SUMS.txt"
        orig_sums = sums_path.read_bytes()
        rep_doc = json.loads(orig_rep.decode("utf-8"))
        rep_doc["summary"]["disclosed_blind_spot_misses"] = 0
        new_rep_bytes = (json.dumps(rep_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        rep_path.write_bytes(new_rep_bytes)
        old_lines = orig_sums.decode("utf-8").splitlines()
        new_lines = [
            f"{sha256_bytes(new_rep_bytes)}  public/audit/phase7-spub-report.json"
            if ln.endswith("  public/audit/phase7-spub-report.json")
            else ln
            for ln in old_lines
        ]
        sums_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        ok2, res2 = verify_kit(tmp, no_js=no_js)
        c2_caught = (not ok2) and any("Phase 7 S-PUB 72-case replay failed" in e for e in res2["errors"])
        rep_path.write_bytes(orig_rep)
        sums_path.write_bytes(orig_sums)

        # Control 3: Symlink, __pycache__, and unreadable extra directory rejected with 0 subprocesses executed
        sym_path = tmp / "injected_link.py"
        os.symlink(tmp / "README.md", sym_path)
        ok3a, res3a = verify_kit(tmp, no_js=no_js)
        sym_path.unlink()
        pc_dir = tmp / "vericull" / "__pycache__"
        pc_dir.mkdir(parents=True, exist_ok=True)
        (pc_dir / "injected.pyc").write_bytes(b"FAKEPYC")
        ok3b, res3b = verify_kit(tmp, no_js=no_js)
        shutil.rmtree(pc_dir)
        unreadable_dir = tmp / "unreadable_extra_dir"
        unreadable_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(unreadable_dir, 0o000)
        try:
            ok3c, res3c = verify_kit(tmp, no_js=no_js)
        finally:
            os.chmod(unreadable_dir, 0o755)
            shutil.rmtree(unreadable_dir)
        # Test each non-canonical path independently so neither regression can mask the other.
        bad_path_results: list[bool] = []
        for bad_rel in ("/etc/passwd", "../escape.txt"):
            sums_path.write_text(
                orig_sums.decode("utf-8") + ("0" * 64) + f"  {bad_rel}\n",
                encoding="utf-8",
            )
            ok_bp, res_bp = verify_kit(tmp, no_js=no_js)
            sums_path.write_bytes(orig_sums)
            bad_path_results.append(
                (not ok_bp)
                and res_bp.get("failed_stage") == "kit_sha256sums_inventory"
                and res_bp.get("subprocesses_executed") == 0
                and any("invalid non-canonical relative path" in e and bad_rel in e for e in res_bp["errors"])
            )
        c3_walk_ok = (
            any("directory walk error" in e for e in res3c["errors"])
            if os.geteuid() != 0
            else any("unexpected extra directory" in e for e in res3c["errors"])
        )
        c3_caught = (
            (not ok3a)
            and res3a.get("failed_stage") == "kit_sha256sums_inventory"
            and res3a.get("subprocesses_executed") == 0
            and any("forbidden symlink" in e for e in res3a["errors"])
            and (not ok3b)
            and res3b.get("failed_stage") == "kit_sha256sums_inventory"
            and res3b.get("subprocesses_executed") == 0
            and any("forbidden bytecode cache directory" in e for e in res3b["errors"])
            and (not ok3c)
            and res3c.get("failed_stage") == "kit_sha256sums_inventory"
            and res3c.get("subprocesses_executed") == 0
            and c3_walk_ok
            and len(bad_path_results) == 2
            and all(bad_path_results)
        )

        controls = [
            {"id": "NC-KIT-1-corpus-byte-tamper-zero-exec", "caught": c1_caught},
            {"id": "NC-KIT-2-forged-report-with-rewritten-sha256sums", "caught": c2_caught},
            {"id": "NC-KIT-3-symlink-and-pycache-rejected-zero-exec", "caught": c3_caught},
        ]
        if not all(c["caught"] for c in controls):
            raise RuntimeError(f"kit self-test controls failed: {controls}")
        return {"self_test": "ok", "controls_caught": len(controls), "controls_total": len(controls), "controls": controls}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Air-gapped Open Refutation Kit verifier")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--offline", action="store_true", help="Run full air-gapped offline verification")
    mode.add_argument("--self-test", action="store_true", help="Run 3 isolated fail-closed tamper controls")
    ap.add_argument("--no-js", action="store_true", help="Partial replay skipping Node.js runtime")
    args = ap.parse_args(argv)

    if args.self_test:
        res = run_self_test(no_js=args.no_js)
        print(json.dumps(res, sort_keys=True))
        return 0

    ok, res = verify_kit(KIT_ROOT, no_js=args.no_js)
    print(json.dumps(res, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        sys.exit(2)
'''


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_sign_manifest_mod():
    import types as _types

    sm_path = Path(__file__).resolve().parent / "sign_assurance_manifest.py"
    if not sm_path.is_file():
        return None
    raw = sm_path.read_bytes()
    sm = _types.ModuleType("vc_sign_manifest_rk")
    sm.__file__ = str(sm_path)
    sm.__package__ = ""
    exec(compile(raw.decode("utf-8"), str(sm_path), "exec"), sm.__dict__)
    return sm


def collect_entries(
    root: Path,
    sm_mod=None,
    *,
    root_fd: int | None = None,
) -> tuple[list[tuple[str, bytes, int]], str]:
    if sm_mod is None:
        sm_mod = _load_sign_manifest_mod()
    if sm_mod is None:
        raise RuntimeError("unable to load sign_assurance_manifest module")
    owns_fd = root_fd is None
    use_fd = sm_mod.open_candidate_root_fd(root) if owns_fd else root_fd
    entries: dict[str, tuple[bytes, int]] = {}
    try:
        for rel in KIT_REPO_FILES:
            sealed = KIT_SEALED_SOURCES.get(rel)
            src_rel = sealed[0] if sealed else rel
            try:
                data, rerr = sm_mod._read_capped_regular_file_under_root(
                    root, src_rel, sm_mod.MAX_BOUND_EXTRA_BYTES, root_fd=use_fd
                )
            except OSError as exc:
                raise RuntimeError(
                    f"Open Refutation Kit source file read_error:{exc.errno} ({src_rel}: {exc})"
                ) from exc
            if rerr == "missing":
                raise FileNotFoundError(f"missing Open Refutation Kit source file: {src_rel}")
            if rerr is not None or data is None:
                raise RuntimeError(f"Open Refutation Kit source file invalid ({rerr}): {src_rel}")
            if sealed and sha256_bytes(data) != sealed[1]:
                raise RuntimeError(
                    f"FAIL-CLOSED: sealed kit source {sealed[0]} sha256 disagrees with pinned {sealed[1]}"
                )
            mode = 0o755 if rel.endswith((".py", ".sh")) else 0o644
            entries[rel] = (data, mode)
    finally:
        if owns_fd and use_fd is not None:
            os.close(use_fd)

    entries["README.md"] = (README_MD.encode("utf-8"), 0o644)
    entries["refute.py"] = (REFUTE_PY.encode("utf-8"), 0o755)

    if len(entries) != EXPECTED_KIT_FILES:
        raise RuntimeError(f"expected {EXPECTED_KIT_FILES} kit entries, got {len(entries)}")

    sums_bytes = ("\n".join(f"{sha256_bytes(entries[k][0])}  {k}" for k in sorted(entries)) + "\n").encode("utf-8")
    slug = sha256_bytes(sums_bytes)[:8]
    entries["KIT_SHA256SUMS.txt"] = (sums_bytes, 0o644)
    return [(k, entries[k][0], entries[k][1]) for k in sorted(entries)], slug


def build_tar_gz_bytes(
    root: Path,
    *,
    sm_mod=None,
    root_fd: int | None = None,
) -> tuple[str, bytes, int]:
    """Returns (archive_rel_path, tar_gz_bytes, file_count_excluding_sums)."""
    entries, slug = collect_entries(root, sm_mod=sm_mod, root_fd=root_fd)
    top_dir = f"{PREFIX}{slug}"
    archive_rel = f"{RELEASES_REL}/{top_dir}{SUFFIX}"
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            seen_dirs: set[str] = set()
            for rel, data, mode in entries:
                full = f"{top_dir}/{rel}"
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
    return archive_rel, buf.getvalue(), len(entries) - 1


def _authenticated_manifest_refutation_entry(
    root: Path,
    *,
    root_fd: int | None = None,
    pin_path: Path | None = None,
):
    """Authenticate assurance-manifest.json via confined root_fd + O_NOFOLLOW read and the shared
    strict schema + Ed25519 envelope verifier against the trusted publisher pin BEFORE reading
    candidate archive or inputs."""
    try:
        sm = _load_sign_manifest_mod()
        if sm is None:
            return None, None, None, None, "unable to load sign_assurance_manifest module"
        use_pin = pin_path if pin_path is not None else (Path(__file__).resolve().parent / "release-publisher-pin.json")
        manifest_p = root / ASSURANCE_MANIFEST_REL
        try:
            man_raw, man_err = sm._read_capped_regular_file_under_root(
                root, ASSURANCE_MANIFEST_REL, sm.MAX_MANIFEST_BYTES, root_fd=root_fd
            )
        except OSError as exc:
            man_raw, man_err = None, f"read_error:{exc.errno}"
        if man_err is not None or man_raw is None:
            return None, None, None, sm, f"{ASSURANCE_MANIFEST_REL}: {man_err or 'manifest unreadable'}"
        errs, doc = sm.verify_manifest_envelope(manifest_p, use_pin, manifest_bytes=man_raw)
        if errs or doc is None:
            return None, None, None, sm, "; ".join(errs) if errs else "manifest envelope invalid"
        arts = doc.get("artifacts") or {}
        matches = [
            k for k in arts
            if isinstance(k, str) and k.startswith(f"{RELEASES_REL}/{PREFIX}") and k.endswith(SUFFIX)
        ]
        if len(matches) != 1:
            return None, None, None, sm, "manifest missing unique refutation kit artifact entry"
        rel = matches[0]
        entry = arts[rel]
        if not isinstance(entry, dict) or type(entry.get("sha256")) is not str or type(entry.get("bytes")) is not int:
            return None, None, None, sm, f"manifest missing valid artifact entry for {rel}"
        return rel, entry["sha256"], entry["bytes"], sm, None
    except Exception as exc:
        return None, None, None, None, str(exc)


def _authenticated_manifest_sha256(root: Path, rel: str) -> str | None:
    auth_rel, sha, _, _, _ = _authenticated_manifest_refutation_entry(root)
    return sha if auth_rel == rel else None


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Build or verify deterministic Phase 7 Open Refutation Kit (19 payloads + KIT_SHA256SUMS.txt)")
    ap.add_argument(
        "--verify",
        action="store_true",
        help="Verify existing slugged archive against Ed25519-signed manifest and deterministic rebuild (exact gzip or exact decompressed tar)",
    )
    ap.add_argument("--repo-root", type=Path, default=DEFAULT_ROOT)
    ap.add_argument("--pin", type=Path, default=None, help="Explicit trusted publisher pin JSON (defaults to verifier installation pin)")
    args = ap.parse_args(argv)

    root = args.repo_root.resolve()
    if args.verify:
        sm_pre = _load_sign_manifest_mod()
        if sm_pre is None:
            print(json.dumps({
                "verify": "MISMATCH",
                "archive": "",
                "bytes": 0,
                "file_count": 0,
                "sha256": "",
                "manifest_signature_verified": False,
                "verify_mode": "mismatch",
                "error": "unable to load sign_assurance_manifest module",
            }, sort_keys=True))
            return 1
        try:
            cand_root_fd = sm_pre.open_candidate_root_fd(root)
        except OSError as exc:
            print(json.dumps({
                "verify": "MISMATCH",
                "archive": "",
                "bytes": 0,
                "file_count": 0,
                "sha256": "",
                "manifest_signature_verified": False,
                "verify_mode": "mismatch",
                "error": str(exc),
            }, sort_keys=True))
            return 1
        try:
            # Authenticate Ed25519 manifest envelope FIRST to obtain signed archive path, byte length,
            # and SHA-256 BEFORE reading the candidate archive or rebuilding from candidate inputs
            # (all confined under one retained root_fd).
            auth_rel, auth_sha, auth_bytes, sm, auth_err = _authenticated_manifest_refutation_entry(
                root, root_fd=cand_root_fd, pin_path=args.pin
            )
            if not auth_rel or not auth_sha or auth_bytes is None or sm is None:
                print(json.dumps({
                    "verify": "MISMATCH",
                    "archive": "",
                    "bytes": 0,
                    "file_count": 0,
                    "sha256": "",
                    "manifest_signature_verified": False,
                    "verify_mode": "mismatch",
                    "error": auth_err or "manifest authentication failed",
                }, sort_keys=True))
                return 1
            try:
                disk_bytes, disk_err = sm._read_bounded_regular_file_under_root(
                    root, auth_rel, auth_bytes, root_fd=cand_root_fd
                )
            except OSError as exc:
                disk_bytes, disk_err = None, f"read_error:{exc.errno} ({auth_rel}: {exc})"
            if disk_err is not None or disk_bytes is None:
                print(json.dumps({
                    "verify": "MISMATCH",
                    "archive": auth_rel,
                    "bytes": 0,
                    "file_count": 0,
                    "sha256": "",
                    "manifest_signature_verified": True,
                    "verify_mode": "mismatch",
                    "error": f"{auth_rel}: {disk_err or 'archive unreadable'}",
                }, sort_keys=True))
                return 1
            disk_sha = sha256_bytes(disk_bytes)
            if disk_sha != auth_sha:
                print(json.dumps({
                    "verify": "MISMATCH",
                    "archive": auth_rel,
                    "bytes": len(disk_bytes),
                    "file_count": 0,
                    "sha256": disk_sha,
                    "manifest_signature_verified": True,
                    "verify_mode": "mismatch",
                    "error": f"{auth_rel}: sha256 mismatch against authenticated manifest",
                }, sort_keys=True))
                return 1
            try:
                archive_rel, raw, file_count = build_tar_gz_bytes(root, sm_mod=sm, root_fd=cand_root_fd)
            except (FileNotFoundError, RuntimeError, OSError) as exc:
                print(json.dumps({
                    "verify": "MISMATCH",
                    "archive": auth_rel,
                    "bytes": len(disk_bytes),
                    "file_count": 0,
                    "sha256": disk_sha,
                    "manifest_signature_verified": True,
                    "verify_mode": "mismatch",
                    "error": str(exc),
                }, sort_keys=True))
                return 1
            import stat as _vstat
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            target_is_regular = False
            try:
                pub_fd = os.open("public", dir_flags, dir_fd=cand_root_fd)
                try:
                    rel_fd = os.open("releases", dir_flags, dir_fd=pub_fd)
                    try:
                        # Unified directory policy matching publisher pruning: count only exact
                        # 8-lowercase-hex-slug regular files (so unrelated backups or symlinks are
                        # neither silently unlinked nor counted as duplicate published slugs), while
                        # independently verifying that the authenticated target itself is regular.
                        existing_names = []
                        for n in sorted(os.listdir(rel_fd)):
                            if not SLUG_ARCHIVE_RE.match(n):
                                continue
                            try:
                                nst = os.lstat(n, dir_fd=rel_fd)
                            except FileNotFoundError:
                                continue
                            except OSError as exc:
                                print(json.dumps({
                                    "verify": "MISMATCH",
                                    "archive": archive_rel,
                                    "bytes": len(disk_bytes),
                                    "file_count": file_count,
                                    "sha256": disk_sha,
                                    "manifest_signature_verified": True,
                                    "verify_mode": "mismatch",
                                    "error": f"confined releases entry inspection failed ({n}): errno={exc.errno} ({exc})",
                                }, sort_keys=True))
                                return 1
                            if _vstat.S_ISREG(nst.st_mode):
                                existing_names.append(n)
                        try:
                            tst = os.lstat(Path(archive_rel).name, dir_fd=rel_fd)
                            target_is_regular = _vstat.S_ISREG(tst.st_mode)
                        except FileNotFoundError:
                            target_is_regular = False
                        except OSError as exc:
                            print(json.dumps({
                                "verify": "MISMATCH",
                                "archive": archive_rel,
                                "bytes": len(disk_bytes),
                                "file_count": file_count,
                                "sha256": disk_sha,
                                "manifest_signature_verified": True,
                                "verify_mode": "mismatch",
                                "error": f"confined releases target inspection failed ({Path(archive_rel).name}): errno={exc.errno} ({exc})",
                            }, sort_keys=True))
                            return 1
                    finally:
                        os.close(rel_fd)
                finally:
                    os.close(pub_fd)
            except OSError as exc:
                print(json.dumps({
                    "verify": "MISMATCH",
                    "archive": archive_rel,
                    "bytes": len(disk_bytes),
                    "file_count": file_count,
                    "sha256": disk_sha,
                    "manifest_signature_verified": True,
                    "verify_mode": "mismatch",
                    "error": f"confined releases directory inspection failed: {exc}",
                }, sort_keys=True))
                return 1
            exact_bytes_ok = archive_rel == auth_rel and disk_bytes == raw
            # Fallback for hosts whose zlib deflate (e.g. zlib-ng) differs from the reference zlib:
            # require Ed25519-authenticated manifest SHA-256 match AND byte-identical decompressed USTAR tar bytes.
            tar_equiv_ok = False
            if not exact_bytes_ok and archive_rel == auth_rel:
                try:
                    tar_equiv_ok = gzip.decompress(disk_bytes) == gzip.decompress(raw)
                except Exception:
                    tar_equiv_ok = False
            ok = (
                archive_rel == auth_rel
                and target_is_regular
                and existing_names == [Path(archive_rel).name]
                and (exact_bytes_ok or tar_equiv_ok)
                and file_count == EXPECTED_KIT_FILES
            )
            print(json.dumps({
                "verify": "ok" if ok else "MISMATCH",
                "archive": archive_rel,
                "bytes": len(disk_bytes),
                "file_count": file_count,
                "sha256": disk_sha,
                "manifest_signature_verified": True,
                "verify_mode": (
                    "exact_gzip_bytes"
                    if exact_bytes_ok
                    else ("authenticated_sha_and_exact_tar_bytes" if tar_equiv_ok else "mismatch")
                ),
            }, sort_keys=True))
            return 0 if ok else 1
        finally:
            os.close(cand_root_fd)

    if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise RuntimeError(
            "FAIL-CLOSED: rebuilding or pruning Phase 7 refutation kit archives mutates signed v4.0.x artifacts; "
            "set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
        )
    import secrets as _secrets
    import stat as _stat

    sm_pub = _load_sign_manifest_mod()
    if sm_pub is None:
        raise RuntimeError("unable to load sign_assurance_manifest module")
    pub_root_fd = sm_pub.open_candidate_root_fd(root)
    try:
        archive_rel, raw, file_count = build_tar_gz_bytes(root, sm_mod=sm_pub, root_fd=pub_root_fd)
        digest = sha256_bytes(raw)
        out_name = Path(archive_rel).name
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        cur_fd = pub_root_fd
        opened_anc: list[int] = []
        try:
            for seg in ("public", "releases"):
                try:
                    nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
                except FileNotFoundError:
                    os.mkdir(seg, 0o755, dir_fd=cur_fd)
                    nxt = os.open(seg, dir_flags, dir_fd=cur_fd)
                opened_anc.append(nxt)
                cur_fd = nxt
            rel_fd = cur_fd
            existing_names = sorted(
                n for n in os.listdir(rel_fd)
                if SLUG_ARCHIVE_RE.match(n)
            )
            already_identical = False
            try:
                lst = os.lstat(out_name, dir_fd=rel_fd)
                if not _stat.S_ISREG(lst.st_mode):
                    raise RuntimeError(f"FAIL-CLOSED: existing slug path is not a regular file: {archive_rel}")
                existing_bytes, ex_err = sm_pub._read_capped_regular_file_under_root(
                    root, archive_rel, sm_pub.MAX_BOUND_EXTRA_BYTES, root_fd=pub_root_fd
                )
                if ex_err is not None or existing_bytes is None:
                    raise RuntimeError(f"FAIL-CLOSED: unable to read existing slug path ({ex_err}): {archive_rel}")
                if existing_bytes != raw:
                    raise RuntimeError(
                        f"FAIL-CLOSED: refusing to overwrite different bytes at existing slug path: {archive_rel}"
                    )
                already_identical = True
            except FileNotFoundError:
                already_identical = False

            if not already_identical:
                stage_name = f".refutation-stage-{_secrets.token_hex(8)}"
                os.mkdir(stage_name, 0o700, dir_fd=rel_fd)
                stage_fd: int | None = None
                staged_file = f"{out_name}.tmp"
                staged_created = False
                try:
                    stage_fd = os.open(stage_name, dir_flags, dir_fd=rel_fd)
                    wfd = os.open(
                        staged_file,
                        os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                        0o644,
                        dir_fd=stage_fd,
                    )
                    staged_created = True
                    try:
                        view = memoryview(raw)
                        while view:
                            written = os.write(wfd, view)
                            if written <= 0:
                                raise RuntimeError(f"short write while staging refutation archive: {archive_rel}")
                            view = view[written:]
                        os.fsync(wfd)
                        os.lseek(wfd, 0, os.SEEK_SET)
                        chunks: list[bytes] = []
                        while True:
                            chunk = os.read(wfd, 65536)
                            if not chunk:
                                break
                            chunks.append(chunk)
                        if sha256_bytes(b"".join(chunks)) != digest:
                            raise RuntimeError(f"staged refutation archive digest verification failed: {archive_rel}")
                    finally:
                        os.close(wfd)
                    os.replace(staged_file, out_name, src_dir_fd=stage_fd, dst_dir_fd=rel_fd)
                    staged_created = False
                finally:
                    if stage_fd is not None:
                        if staged_created:
                            try:
                                os.unlink(staged_file, dir_fd=stage_fd)
                            except OSError:
                                pass
                        os.close(stage_fd)
                    try:
                        os.rmdir(stage_name, dir_fd=rel_fd)
                    except OSError:
                        pass

            # Prune older generated 8-hex-slug regular refutation archives ONLY AFTER new archive is verified & published.
            for old_name in existing_names:
                if old_name == out_name or not SLUG_ARCHIVE_RE.match(old_name):
                    continue
                try:
                    old_lst = os.lstat(old_name, dir_fd=rel_fd)
                except FileNotFoundError:
                    continue
                if _stat.S_ISREG(old_lst.st_mode):
                    os.unlink(old_name, dir_fd=rel_fd)
        finally:
            for fd_a in reversed(opened_anc):
                os.close(fd_a)
    finally:
        os.close(pub_root_fd)
    print(json.dumps({
        "written": archive_rel,
        "bytes": len(raw),
        "file_count": file_count,
        "sha256": digest,
        "unchanged": already_identical,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        sys.exit(2)
