#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
build_releases.py — Deterministic Open-Source Release Artifact Builder (Vericull v4.0.0).

Zero external dependencies (`python3 -I` pure stdlib).
Builds and verifies every open-source release artifact in public/releases/:
  - vericull_cli.py (synced from vericull/ package)
  - vericull_core.h (synced from include/vericull_core.h)
  - vericull-sarif-gate.yml (with pinned SHA-256 of vericull_cli.py & forensic-dossiers.json)
  - sample-pr-scan.sarif.json
  - vericull-oss-sdk-v4.tar.gz (MIT OR Apache-2.0 source SDK, verified via unpacked `make corpus train test`)
  - manifest.json
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

SITE = Path(__file__).resolve().parent.parent
INC = SITE / "include"
PUB = SITE / "public"
REL = PUB / "releases"
NATIVE = SITE / "native"
VERICULL_PKG = SITE / "vericull"
CORPUS = SITE / "corpus"
TOOLS = SITE / "tools"
SRC = SITE / "src"

DET_MTIME = 1794355200  # 2026-11-11T00:00:00Z

# N11: the publisher key is configured independently of the bundle being packaged. The committed pin
# holds the production fingerprint; VERICULL_PUBLISHER_FPR may name it instead (both must agree when
# both are present). A bundle signed by any other key, or by the public rebuild fixture, is refused.
PUBLISHER_PIN = TOOLS / "release-publisher-pin.json"
PUBLISHER_FPR_ENV = "VERICULL_PUBLISHER_FPR"
FIXTURE_KEY_SCOPE = "public_rebuild_fixture"
PRODUCTION_KEY_SCOPE = "configured_signer"
# P3-N10: the SDK self-check unpacks into a git-ignored scratch folder (build/ is ignored), never
# into public/releases.
RELEASE_CHECK_DIR = SITE / "build" / "release-check"
DIAG_LIMIT = 2000
EXPECTED_SAMPLE_GATE_EXIT = 2
# R3-16: the whole summary line, including the status field. It is compared for equality with the
# one GATE line of the output, never searched as a substring ("blocking=2" is a prefix of
# "blocking=20").
EXPECTED_SAMPLE_GATE_LINE = "GATE  total=3 culled=1 quarantined=0 blocking=2 status=BLOCKED"
# V3-1: actions/checkout v4.2.2, pinned by full commit SHA instead of the mutable v4 tag.
CHECKOUT_ACTION = "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"
_HEX64 = re.compile(r"[0-9a-f]{64}")


class ReleaseError(RuntimeError):
    """A release qualification check failed. Never raised through `assert` (P3-N10)."""


def _bounded(text: object, limit: int = DIAG_LIMIT) -> str:
    out = "" if text is None else str(text)
    return out if len(out) <= limit else f"...[{len(out) - limit} chars elided]...{out[-limit:]}"


def expected_publisher_fingerprint(env: dict[str, str] | None = None, pin_path: Path = PUBLISHER_PIN) -> str:
    """The independently configured publisher fingerprint (N11). Raises ReleaseError when neither the
    environment nor the pin file supplies a well-formed value, or when the two disagree."""
    env = os.environ if env is None else env
    from_env = (env.get(PUBLISHER_FPR_ENV) or "").strip().lower()
    from_pin = ""
    if pin_path.exists():
        pin = json.loads(pin_path.read_text(encoding="utf-8"))
        from_pin = str(pin.get("ed25519_public_key_fingerprint_sha256", "")).strip().lower()
        if not _HEX64.fullmatch(from_pin):
            raise ReleaseError(f"{pin_path.name} does not hold a 64-hex ed25519_public_key_fingerprint_sha256")
    if from_env and not _HEX64.fullmatch(from_env):
        raise ReleaseError(f"{PUBLISHER_FPR_ENV} must be 64 lowercase hex characters")
    if from_env and from_pin and from_env != from_pin:
        raise ReleaseError(f"{PUBLISHER_FPR_ENV} differs from the committed {pin_path.name}; refusing to choose one")
    expected = from_env or from_pin
    if not expected:
        raise ReleaseError(f"No publisher fingerprint configured: set {PUBLISHER_FPR_ENV} or commit {pin_path.name}")
    return expected


def require_production_signer(signing: object, expected_fpr: str) -> None:
    """Refuse to package a bundle that is not signed by the configured publisher key (N11)."""
    if not isinstance(signing, dict):
        raise ReleaseError("forensic-dossiers.json has no signing block")
    scope = signing.get("key_scope")
    if scope == FIXTURE_KEY_SCOPE:
        raise ReleaseError("forensic-dossiers.json is signed by the public rebuild fixture key; it cannot be packaged")
    if scope != PRODUCTION_KEY_SCOPE:
        raise ReleaseError(f"forensic-dossiers.json key_scope {scope!r} is not {PRODUCTION_KEY_SCOPE!r}")
    pub_hex = str(signing.get("public_key_hex", ""))
    if not _HEX64.fullmatch(pub_hex):
        raise ReleaseError("forensic-dossiers.json public_key_hex is not 64 lowercase hex characters")
    derived = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()
    if signing.get("public_key_fingerprint_sha256") != derived:
        raise ReleaseError("forensic-dossiers.json public_key_fingerprint_sha256 is not the SHA-256 of public_key_hex")
    if derived != expected_fpr:
        raise ReleaseError(
            f"bundle signer fingerprint {derived} differs from the configured publisher fingerprint {expected_fpr}"
        )


SAMPLE_S4_CASE_ID = "VC-2026-405"


def check_sample_s4_case(report: object) -> None:
    """R5-17: the SDK sample exists to exercise an S4 finding. Its structured report must hold
    that case with a deterministic-impact verdict (4) at highest stage 4, and the summary must
    count it as confirmed, not merely as blocking."""
    dossiers = report.get("dossiers") if isinstance(report, dict) else None
    hits = [d for d in dossiers or [] if isinstance(d, dict) and d.get("case_id") == SAMPLE_S4_CASE_ID]
    if len(hits) != 1:
        raise ReleaseError(f"SDK sample report holds {len(hits)} records for {SAMPLE_S4_CASE_ID}, expected 1")
    rec = hits[0]
    if rec.get("verdict_state") != 4 or rec.get("highest_stage") != 4:
        raise ReleaseError(
            f"SDK sample {SAMPLE_S4_CASE_ID} is not an S4 confirmation: verdict_state={rec.get('verdict_state')} "
            f"highest_stage={rec.get('highest_stage')}"
        )
    summary = report.get("summary") if isinstance(report, dict) else None
    if not isinstance(summary, dict) or not isinstance(summary.get("confirmed_blocking_findings"), int) or (
        summary["confirmed_blocking_findings"] < 1
    ):
        raise ReleaseError("SDK sample summary does not count the S4 sample as a confirmed blocking finding")


def check_sample_gate_result(returncode: int, stdout: str, stderr: str = "") -> None:
    """The SDK SARIF sample must block with the exact expected summary (P3-N10)."""
    if returncode != EXPECTED_SAMPLE_GATE_EXIT:
        raise ReleaseError(
            f"SDK sample local-sarif exit code {returncode}, expected {EXPECTED_SAMPLE_GATE_EXIT} (blocking findings)\n"
            f"stdout: {_bounded(stdout)}\nstderr: {_bounded(stderr)}"
        )
    gate_lines = [ln for ln in (stdout or "").splitlines() if ln.startswith("GATE ")]
    if gate_lines != [EXPECTED_SAMPLE_GATE_LINE]:
        raise ReleaseError(
            f"SDK sample local-sarif output lacks {EXPECTED_SAMPLE_GATE_LINE!r}\n"
            f"stdout: {_bounded(stdout)}\nstderr: {_bounded(stderr)}"
        )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def build_sdk_makefile(pubkey_hex: str, bundle_sha: str) -> bytes:
    return (
        "# Vericull v4.0.0 Open-Source SDK Makefile (C11/C++17 + Pure-Stdlib Python)\n"
        "# SPDX-License-Identifier: MIT OR Apache-2.0\n"
        "PYTHON ?= python3\n"
        "PYTHON_ISO ?= python3 -I\n\n"
        ".PHONY: all native corpus train test clean\n\n"
        "all: native\n\n"
        "native:\n"
        "\t$(MAKE) -C native all smoke\n\n"
        "corpus: native\n"
        "\t$(PYTHON_ISO) tools/build_corpus.py\n\n"
        "train: corpus\n"
        "\t$(PYTHON_ISO) tools/train_vericull_gbdt.py\n\n"
        "test: native\n"
        f"\t$(PYTHON_ISO) public/verify/vericull_verify.py public/data/forensic-dossiers.json --key {pubkey_hex} --bundle-hash {bundle_sha}\n"
        f"\t$(PYTHON_ISO) public/releases/vericull_cli.py verify public/data/forensic-dossiers.json --key {pubkey_hex} --bundle-hash {bundle_sha}\n"
        f"\t$(PYTHON) -m vericull verify public/data/forensic-dossiers.json --key {pubkey_hex} --bundle-hash {bundle_sha}\n"
        "\t$(PYTHON_ISO) public/releases/vericull_cli.py audit --preset default >/dev/null\n"
        "\t$(PYTHON_ISO) public/releases/vericull_cli.py arena --preset default >/dev/null\n"
        "\t$(PYTHON_ISO) public/releases/vericull_cli.py rtl-prove --preset RTL-01 >/dev/null\n"
        "\t$(PYTHON_ISO) public/releases/vericull_cli.py route-budget --preset default >/dev/null\n"
        "\t$(PYTHON_ISO) public/releases/vericull_cli.py memory-promote --preset default >/dev/null\n"
        "\t$(PYTHON_ISO) -c \"import hashlib, sys; lines=[l.strip().split('  ',1) for l in open('SHA256SUMS.txt') if l.strip()]; bad=[n for h,n in lines if hashlib.sha256(open(n,'rb').read()).hexdigest()!=h]; sys.exit('FAIL  SHA256SUMS mismatch: ' + repr(bad)) if bad else print('OK    SHA256SUMS verified:', len(lines), 'files')\"\n\n"
        "clean:\n"
        "\t$(MAKE) -C native clean\n"
    ).encode("utf-8")


def build_github_action_yaml(cli_sha: str, dossiers_sha: str, pubkey_hex: str) -> bytes:
    return (
        "# Vericull v4.0.0 Open-Source SARIF 2.1.0 Pull-Request Gate\n"
        "# SPDX-License-Identifier: MIT OR Apache-2.0\n"
        "#\n"
        "# TEMPLATE REQUIRING INTEGRATION (V3-1). This file does not install or pin a scanner. It fails\n"
        "# closed until a scan provenance check passes: the SARIF must be an artifact of a successful\n"
        "# run of your scanner workflow for this exact commit, and it must carry a GitHub artifact\n"
        "# attestation whose signer workflow, signer digest and source digest match values configured\n"
        "# as repository variables (Settings > Variables), which a pull request cannot change:\n"
        "#   VERICULL_SCANNER_RUN_WORKFLOW   workflow file name whose run uploads the SARIF artifact\n"
        "#   VERICULL_SCANNER_ARTIFACT       artifact name holding vericull-scan.sarif\n"
        "#   VERICULL_SCANNER_SIGNER_WORKFLOW  OWNER/REPO/.github/workflows/FILE.yml that signs the\n"
        "#                                   attestation (keep it in a repository the PR cannot edit)\n"
        "#   VERICULL_SCANNER_SIGNER_DIGEST  full commit SHA of that signer workflow\n"
        "# Security invariant: NEVER read a PR-committed SARIF file from the untrusted checkout. The\n"
        "# verified SARIF lives in $RUNNER_TEMP outside $GITHUB_WORKSPACE.\n"
        "name: Vericull SARIF 2.1.0 Pull-Request Gate\n\n"
        "on:\n"
        "  pull_request:\n"
        "    branches: [main]\n\n"
        "permissions:\n"
        "  contents: read\n"
        "  actions: read\n"
        "  attestations: read\n"
        "  security-events: read\n\n"
        "jobs:\n"
        "  vericull-gate:\n"
        "    name: Mechanized 7-Mode VCND + VCSF-36 64-Tree + Ed25519 Gate\n"
        "    runs-on: ubuntu-latest\n"
        "    timeout-minutes: 15\n"
        "    steps:\n"
        "      - name: Checkout repository bytes at exact PR commit\n"
        f"        uses: {CHECKOUT_ACTION} # v4.2.2\n"
        "        with:\n"
        "          ref: ${{ github.sha }}\n"
        "          persist-credentials: false\n\n"
        "      - name: Fetch & verify pinned open-source CLI and router bundle outside workspace\n"
        "        run: |\n"
        '          set -euo pipefail\n'
        '          curl -fsSL https://vericull.risconlabs.com/releases/vericull_cli.py -o "$RUNNER_TEMP/vericull_cli.py"\n'
        '          curl -fsSL https://vericull.risconlabs.com/data/forensic-dossiers.json -o "$RUNNER_TEMP/forensic-dossiers.json"\n'
        f'          echo "{cli_sha}  $RUNNER_TEMP/vericull_cli.py" | sha256sum -c -\n'
        f'          echo "{dossiers_sha}  $RUNNER_TEMP/forensic-dossiers.json" | sha256sum -c -\n\n'
        "      - name: Fetch scanner SARIF and verify its provenance (fails closed until integrated)\n"
        "        id: scan\n"
        "        env:\n"
        "          GH_TOKEN: ${{ github.token }}\n"
        "          TARGET_SHA: ${{ github.sha }}\n"
        "          SCAN_DIR: ${{ runner.temp }}/vericull-scan\n"
        "          SCAN_SARIF: ${{ runner.temp }}/vericull-scan.sarif\n"
        "          RUN_WORKFLOW: ${{ vars.VERICULL_SCANNER_RUN_WORKFLOW }}\n"
        "          ARTIFACT: ${{ vars.VERICULL_SCANNER_ARTIFACT }}\n"
        "          SIGNER_WORKFLOW: ${{ vars.VERICULL_SCANNER_SIGNER_WORKFLOW }}\n"
        "          SIGNER_DIGEST: ${{ vars.VERICULL_SCANNER_SIGNER_DIGEST }}\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        '          rm -rf "$SCAN_DIR" "$SCAN_SARIF"\n'
        '          if [ -z "$RUN_WORKFLOW" ] || [ -z "$ARTIFACT" ] || [ -z "$SIGNER_WORKFLOW" ] || [ -z "$SIGNER_DIGEST" ]; then\n'
        '            echo "ERROR: template requires integration: set the VERICULL_SCANNER_* repository variables (fail closed)." >&2\n'
        "            exit 1\n"
        "          fi\n"
        '          if ! printf %s "$SIGNER_DIGEST" | grep -Eq \'^[0-9a-f]{40}$\'; then\n'
        '            echo "ERROR: VERICULL_SCANNER_SIGNER_DIGEST must be a full 40-hex commit SHA (fail closed)." >&2\n'
        "            exit 1\n"
        "          fi\n"
        '          RUN_ID="$(gh run list --repo "$GITHUB_REPOSITORY" --workflow "$RUN_WORKFLOW" --commit "$TARGET_SHA" \\\n'
        "            --status success --limit 1 --json databaseId --jq '.[0].databaseId // empty')\"\n"
        '          if [ -z "$RUN_ID" ]; then\n'
        '            echo "ERROR: no successful $RUN_WORKFLOW run for commit $TARGET_SHA (fail closed)." >&2\n'
        "            exit 1\n"
        "          fi\n"
        '          gh run download "$RUN_ID" --repo "$GITHUB_REPOSITORY" --name "$ARTIFACT" --dir "$SCAN_DIR"\n'
        '          if [ ! -f "$SCAN_DIR/vericull-scan.sarif" ] || [ -L "$SCAN_DIR/vericull-scan.sarif" ]; then\n'
        '            echo "ERROR: artifact $ARTIFACT lacks a regular vericull-scan.sarif (fail closed)." >&2\n'
        "            exit 1\n"
        "          fi\n"
        '          cp "$SCAN_DIR/vericull-scan.sarif" "$SCAN_SARIF"\n'
        '          gh attestation verify "$SCAN_SARIF" --repo "$GITHUB_REPOSITORY" \\\n'
        '            --signer-workflow "$SIGNER_WORKFLOW" --signer-digest "$SIGNER_DIGEST" \\\n'
        '            --source-digest "$TARGET_SHA" --deny-self-hosted-runners\n'
        '          if [ ! -f "$SCAN_SARIF" ] || [ -L "$SCAN_SARIF" ] || [ ! -s "$SCAN_SARIF" ]; then\n'
        '            echo "ERROR: trusted scan output $SCAN_SARIF is missing, empty, or a symlink (fail closed)." >&2\n'
        "            exit 1\n"
        "          fi\n\n"
        "      - name: Offline zero-network VCND + 64-tree SARIF gate (default, free)\n"
        "        if: ${{ env.VERICULL_TOKEN == '' }}\n"
        "        env:\n"
        "          VERICULL_TOKEN: ${{ secrets.VERICULL_TOKEN }}\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        '          python3 -I "$RUNNER_TEMP/vericull_cli.py" local-sarif \\\n'
        '            --sarif "$RUNNER_TEMP/vericull-scan.sarif" \\\n'
        "            --repo-root . \\\n"
        '            --model "$RUNNER_TEMP/forensic-dossiers.json" \\\n'
        '            --out "$RUNNER_TEMP/vericull-local-report.json"\n\n'
        "      - name: Optional Edge Ed25519 receipt signing (when free vc_oss_ key is set)\n"
        "        if: ${{ env.VERICULL_TOKEN != '' }}\n"
        "        env:\n"
        "          VERICULL_TOKEN: ${{ secrets.VERICULL_TOKEN }}\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        '          python3 -I "$RUNNER_TEMP/vericull_cli.py" remote-sarif \\\n'
        '            --sarif "$RUNNER_TEMP/vericull-scan.sarif" \\\n'
        "            --repo-root . \\\n"
        '            --model "$RUNNER_TEMP/forensic-dossiers.json" \\\n'
        "            --api-url https://vericull.risconlabs.com \\\n"
        f"            --verify-key {pubkey_hex} \\\n"
        '            --out "$RUNNER_TEMP/vericull-signed-receipt.json"\n'
    ).encode("utf-8")


def make_deterministic_tar_gz(entries: list[tuple[str, bytes, int]], out_path: Path) -> None:
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for arcname, content, mode in sorted(entries, key=lambda x: x[0]):
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(content)
            ti.mtime = DET_MTIME
            ti.mode = mode
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(content))

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(raw_tar.getvalue())
    out_path.write_bytes(gz_buf.getvalue())


# R3-10: every generated release file is built and qualified in a private staging directory and
# promoted to public/ only after the whole release passed. A failure anywhere leaves the previous
# release (files and manifest) untouched.
RELEASE_STAGE_DIR = SITE / "build" / "release-stage"


PROMOTION_JOURNAL = RELEASE_STAGE_DIR / "PROMOTION-IN-PROGRESS.json"
RELEASE_LOCK = RELEASE_STAGE_DIR / "release.lock"


def _fsync_write(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def recover_interrupted_promotion(journal: Path = PROMOTION_JOURNAL) -> bool:
    """R3-10: a promotion that was stopped hard (no rollback ran) leaves its journal behind. The
    journal lists every public target with the backup of the previous generation, so the public
    tree is put back to that complete generation before anything else happens. Returns True when
    a recovery was performed."""
    if not journal.exists():
        return False
    doc = json.loads(journal.read_text(encoding="utf-8"))
    for entry in reversed(doc["entries"]):
        dst = Path(entry["dst"])
        backup = entry["backup"]
        if backup is not None:
            if os.path.lexists(backup):
                os.replace(backup, dst)
            elif not os.path.lexists(dst):
                raise ReleaseError(f"cannot recover {dst}: neither the target nor its backup exists")
        elif os.path.lexists(dst):
            os.unlink(dst)
    journal.unlink()
    return True


def promote_release(staged: list[tuple[Path, Path]], stage_root: Path, journal: Path = PROMOTION_JOURNAL) -> None:
    """R3-10: publish one qualified generation.

    1. Every existing target is first backed up by a hard link (a copy where links are not
       supported). The target itself is not moved, so no public path is ever missing.
    2. A journal naming every target and its backup is written and synced. From here until the
       journal is removed the public tree is marked as mid-promotion: tools/check_site.mjs
       refuses to qualify it for deployment, and the next build first restores the previous
       generation from the journal (`recover_interrupted_promotion`), also after a hard stop.
    3. Each staged file replaces its target with one atomic os.replace (which replaces a link
       itself, never the file it points to); the manifest comes last.
    4. On any failure every target is restored from its backup. The journal is removed only
       after the tree is whole again, in either direction."""
    backup_root = stage_root / "rollback"
    backup_root.mkdir(mode=0o700)
    entries: list[dict[str, str | None]] = []
    for i, (src, dst) in enumerate(staged):
        dst.parent.mkdir(parents=True, exist_ok=True)
        backup: Path | None = None
        if os.path.lexists(dst):
            backup = backup_root / f"{i}-{dst.name}"
            try:
                os.link(dst, backup, follow_symlinks=False)
            except (OSError, NotImplementedError):
                shutil.copy2(dst, backup, follow_symlinks=False)
        entries.append({"dst": str(dst), "backup": None if backup is None else str(backup)})
    journal.parent.mkdir(parents=True, exist_ok=True)
    _fsync_write(journal, (json.dumps({"schema": "vericull.release-promotion.v1", "entries": entries}, indent=2) + "\n").encode("utf-8"))
    try:
        for src, dst in staged:
            os.replace(src, dst)
    except BaseException:
        recover_interrupted_promotion(journal)
        raise
    journal.unlink()


def acquire_release_lock(lock: Path = RELEASE_LOCK) -> None:
    """R3-10: one release build at a time. A lock left by a process that no longer exists is
    taken over; a live holder stops this build."""
    lock.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(2):
        try:
            fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            try:
                holder = int(lock.read_text(encoding="utf-8").strip() or "0")
            except (OSError, ValueError):
                holder = 0
            alive = False
            if holder > 0:
                try:
                    os.kill(holder, 0)
                    alive = True
                except ProcessLookupError:
                    alive = False
                except PermissionError:
                    alive = True
            if alive:
                raise ReleaseError(f"another release build (pid {holder}) holds {lock.name}") from None
            lock.unlink(missing_ok=True)
            continue
        os.write(fd, str(os.getpid()).encode("ascii"))
        os.close(fd)
        return
    raise ReleaseError(f"could not acquire {lock.name}")


def strict_json_loads(text: str) -> object:
    """R5-10: release inputs are parsed strictly: a repeated member name is an error, never a
    silent last-one-wins."""

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in items:
            if k in out:
                raise ReleaseError(f"duplicate JSON member name {k!r} in a release input")
            out[k] = v
        return out

    return json.loads(text, object_pairs_hook=pairs)


def pinned_publisher_key_hex(expected_fpr: str, pin_path: Path = PUBLISHER_PIN) -> str:
    """The independently pinned publisher public key (64 hex) whose SHA-256 is `expected_fpr`."""
    if not pin_path.exists():
        raise ReleaseError(f"{pin_path.name} is required to verify the bundle before packaging")
    key_hex = str(strict_json_loads(pin_path.read_text(encoding="utf-8")).get("ed25519_public_key_hex", "")).strip()
    if not _HEX64.fullmatch(key_hex) or hashlib.sha256(bytes.fromhex(key_hex)).hexdigest() != expected_fpr:
        raise ReleaseError(f"{pin_path.name} ed25519_public_key_hex does not match the configured fingerprint")
    return key_hex


def validated_bundle_identity(dossiers_doc: object, pinned_key_hex: str) -> tuple[str, str]:
    """R5-10: the two bundle values that are written into Makefile recipes and CI commands. Both
    must be exactly 64 lowercase hex characters, and the signer key must be the pinned key, before
    any recipe text is generated from them. Returns (pubkey_hex, bundle_sha256)."""
    if not isinstance(dossiers_doc, dict) or not isinstance(dossiers_doc.get("signing"), dict):
        raise ReleaseError("forensic-dossiers.json has no signing block")
    pubkey_hex = dossiers_doc["signing"].get("public_key_hex")
    bundle_sha = dossiers_doc.get("bundle_sha256")
    if not isinstance(pubkey_hex, str) or not _HEX64.fullmatch(pubkey_hex):
        raise ReleaseError("bundle signing.public_key_hex is not 64 lowercase hex characters")
    if not isinstance(bundle_sha, str) or not _HEX64.fullmatch(bundle_sha):
        raise ReleaseError("bundle_sha256 is not 64 lowercase hex characters; refusing to generate recipes from it")
    if pubkey_hex != pinned_key_hex:
        raise ReleaseError("bundle signing.public_key_hex is not the pinned publisher key")
    return pubkey_hex, bundle_sha


def verify_bundle_before_recipes(verifier: Path, bundle_file: Path, pubkey_hex: str, bundle_sha: str) -> None:
    """R5-10: the bundle is verified under the pinned publisher key, with the staged standalone
    verifier and plain process arguments (no shell), before its values reach any recipe."""
    res = subprocess.run(
        [sys.executable, "-I", str(verifier), str(bundle_file), "--key", pubkey_hex, "--bundle-hash", bundle_sha],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise ReleaseError(
            "the dossier bundle does not verify under the pinned publisher key; nothing was generated from it: "
            + _bounded(res.stdout + res.stderr)
        )


def main() -> None:
    if os.environ.get("VERICULL_PUBLISHER_BUILD") != "1":
        raise ReleaseError(
            "FAIL-CLOSED: build_releases.py overwrites signed v4.0.0 release artifacts "
            "(see KNOWN-LIMITATIONS.md section 6.4); set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release"
        )
    # 0. N11: refuse a fixture-signed or foreign-key bundle before writing anything.
    dossiers_path = PUB / "data" / "forensic-dossiers.json"
    package_dossiers = VERICULL_PKG / "data" / "forensic-dossiers.json"
    if package_dossiers.read_bytes() != dossiers_path.read_bytes():
        raise ReleaseError("Package data differs from the public dossier bundle. Rebuild the dossiers.")
    require_production_signer(
        json.loads(dossiers_path.read_text(encoding="utf-8")).get("signing"),
        expected_publisher_fingerprint(),
    )

    RELEASE_STAGE_DIR.mkdir(parents=True, exist_ok=True)
    acquire_release_lock()
    try:
        # R3-10: finish undoing a promotion that a hard stop interrupted before building again.
        if recover_interrupted_promotion():
            print("RECOVERED the previous release generation from an interrupted promotion")
        for stale in RELEASE_STAGE_DIR.glob("stage-*"):
            shutil.rmtree(stale, ignore_errors=True)
        stage_root = Path(tempfile.mkdtemp(prefix="stage-", dir=RELEASE_STAGE_DIR))
        os.chmod(stage_root, 0o700)
        try:
            _build_and_promote(stage_root, dossiers_path, package_dossiers)
        finally:
            if not PROMOTION_JOURNAL.exists():
                shutil.rmtree(stage_root, ignore_errors=True)
    finally:
        RELEASE_LOCK.unlink(missing_ok=True)


def _build_and_promote(stage_root: Path, dossiers_path: Path, package_dossiers: Path) -> None:
    s_rel = stage_root / "releases"
    s_ver = stage_root / "verify"
    s_rel.mkdir(mode=0o700)
    s_ver.mkdir(mode=0o700)

    # 1. Sync standalone Python scripts & C11 header (into the staging directory)
    subprocess.run(
        [sys.executable, "-I", str(TOOLS / "sync_standalone_py.py"), "--out-dir", str(stage_root)], check=True
    )
    # R4-14: every input that is both packaged and described by the manifest is read exactly
    # once, here. The SDK, the manifest digests, sizes and metrics all come from this snapshot,
    # and the live files are compared with it again just before promotion.
    snap = {
        "header": (INC / "vericull_core.h").read_bytes(),
        "cpp": (NATIVE / "vericull_core.cpp").read_bytes(),
        "gbdt": (NATIVE / "vericull-gbdt-v4.json").read_bytes(),
        "corpus": (CORPUS / "vericull_benchmark_v4.jsonl").read_bytes(),
        "dossiers": dossiers_path.read_bytes(),
        "sample": (REL / "sample-pr-scan.sarif.json").read_bytes(),
        "license": (PUB / "LICENSE.txt").read_bytes(),
        "notices": (PUB / "THIRD_PARTY_NOTICES.txt").read_bytes(),
    }
    snap_live = {
        "header": INC / "vericull_core.h",
        "cpp": NATIVE / "vericull_core.cpp",
        "gbdt": NATIVE / "vericull-gbdt-v4.json",
        "corpus": CORPUS / "vericull_benchmark_v4.jsonl",
        "dossiers": dossiers_path,
        "sample": REL / "sample-pr-scan.sarif.json",
        "license": PUB / "LICENSE.txt",
        "notices": PUB / "THIRD_PARTY_NOTICES.txt",
    }
    (s_rel / "vericull_core.h").write_bytes(snap["header"])
    (s_rel / "vericull_core.h").chmod(0o644)
    (s_rel / "vericull_cli.py").chmod(0o755)
    (s_ver / "vericull_verify.py").chmod(0o755)

    # 2. Verify native C11/C++17 library & smoke test
    subprocess.run(["make", "-C", str(NATIVE), "all", "smoke"], check=True)

    if package_dossiers.read_bytes() != snap["dossiers"]:
        raise ReleaseError("Package data differs from the public dossier bundle. Rebuild the dossiers.")
    # R5-10: strict parse, shape checks and a real signature verification under the pinned
    # publisher key come BEFORE any Makefile recipe or CI command is generated from the bundle.
    dossiers_doc = strict_json_loads(snap["dossiers"].decode("utf-8"))
    expected_fpr = expected_publisher_fingerprint()
    require_production_signer(dossiers_doc.get("signing"), expected_fpr)
    pubkey_hex, bundle_sha = validated_bundle_identity(dossiers_doc, pinned_publisher_key_hex(expected_fpr))
    snap_bundle = stage_root / "snapshot-forensic-dossiers.json"
    snap_bundle.write_bytes(snap["dossiers"])
    verify_bundle_before_recipes(s_ver / "vericull_verify.py", snap_bundle, pubkey_hex, bundle_sha)
    gbdt_doc = json.loads(snap["gbdt"].decode("utf-8"))

    cli_sha = sha256_file(s_rel / "vericull_cli.py")
    dossiers_sha = sha256_bytes(snap["dossiers"])
    (s_rel / "vericull-sarif-gate.yml").write_bytes(build_github_action_yaml(cli_sha, dossiers_sha, pubkey_hex))
    (s_rel / "vericull-sarif-gate.yml").chmod(0o644)

    # 3. Build deterministic Open-Source SDK v4 tarball (from the staged bytes)
    sdk_files = [
        ("LICENSE-MIT", (SITE / "LICENSE-MIT").read_bytes(), 0o644),
        ("LICENSE-APACHE", (SITE / "LICENSE-APACHE").read_bytes(), 0o644),
        ("THIRD_PARTY_NOTICES.txt", (SITE / "THIRD_PARTY_NOTICES.txt").read_bytes(), 0o644),
        ("README.md", (SITE / "README.md").read_bytes(), 0o644),
        ("CONTRIBUTING.md", (SITE / "CONTRIBUTING.md").read_bytes(), 0o644),
        ("pyproject.toml", (SITE / "pyproject.toml").read_bytes(), 0o644),
        ("Makefile", build_sdk_makefile(pubkey_hex, bundle_sha), 0o644),
        ("include/vericull_core.h", snap["header"], 0o644),
        ("native/Makefile", (NATIVE / "Makefile").read_bytes(), 0o644),
        ("native/vericull_core.cpp", snap["cpp"], 0o644),
        ("native/example_c_smoke.c", (NATIVE / "example_c_smoke.c").read_bytes(), 0o644),
        ("native/vericull-gbdt-v4.json", snap["gbdt"], 0o644),
        ("vericull/__init__.py", (VERICULL_PKG / "__init__.py").read_bytes(), 0o644),
        ("vericull/__main__.py", (VERICULL_PKG / "__main__.py").read_bytes(), 0o644),
        ("vericull/core.py", (VERICULL_PKG / "core.py").read_bytes(), 0o644),
        ("vericull/suite.py", (VERICULL_PKG / "suite.py").read_bytes(), 0o644),
        ("vericull/cli.py", (VERICULL_PKG / "cli.py").read_bytes(), 0o644),
        ("vericull/data/forensic-dossiers.json", snap["dossiers"], 0o644),
        ("corpus/vericull_benchmark_v4.jsonl", snap["corpus"], 0o644),
        ("tools/build_corpus.py", (TOOLS / "build_corpus.py").read_bytes(), 0o755),
        ("tools/train_vericull_gbdt.py", (TOOLS / "train_vericull_gbdt.py").read_bytes(), 0o755),
        ("tools/sync_standalone_py.py", (TOOLS / "sync_standalone_py.py").read_bytes(), 0o755),
        ("public/releases/vericull_cli.py", (s_rel / "vericull_cli.py").read_bytes(), 0o755),
        ("public/releases/sample-pr-scan.sarif.json", snap["sample"], 0o644),
        ("public/releases/vericull-sarif-gate.yml", (s_rel / "vericull-sarif-gate.yml").read_bytes(), 0o644),
        ("public/verify/vericull_verify.py", (s_ver / "vericull_verify.py").read_bytes(), 0o755),
        ("public/scripts/verifier-core.js", (PUB / "scripts" / "verifier-core.js").read_bytes(), 0o644),
        ("public/data/forensic-dossiers.json", snap["dossiers"], 0o644),
        ("public/fonts/OFL.txt", (PUB / "fonts" / "OFL.txt").read_bytes(), 0o644),
        ("src/worker.js", (SRC / "worker.js").read_bytes(), 0o644),
        ("src/sarif.js", (SRC / "sarif.js").read_bytes(), 0o644),
        ("src/ntsb.js", (SRC / "ntsb.js").read_bytes(), 0o644),
        ("src/request-body.js", (SRC / "request-body.js").read_bytes(), 0o644),
        ("src/token-store.js", (SRC / "token-store.js").read_bytes(), 0o644),
    ]
    sums_lines = [f"{sha256_bytes(b)}  {name}" for name, b, _ in sorted(sdk_files, key=lambda x: x[0])]
    sdk_entries = [(f"vericull-oss-sdk-v4/{name}", b, mode) for name, b, mode in sdk_files]
    sdk_entries.append(("vericull-oss-sdk-v4/SHA256SUMS.txt", ("\n".join(sums_lines) + "\n").encode("utf-8"), 0o644))

    tar_path = s_rel / "vericull-oss-sdk-v4.tar.gz"
    make_deterministic_tar_gz(sdk_entries, tar_path)
    tar_path.chmod(0o644)

    # 4. Check the README build steps and the SARIF sample from the exact staged tarball.
    RELEASE_CHECK_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=RELEASE_CHECK_DIR) as tmp_extract:
        with tarfile.open(tar_path, "r:gz") as tf:
            tf.extractall(tmp_extract)
        unpacked = Path(tmp_extract) / "vericull-oss-sdk-v4"
        subprocess.run(["make", "corpus", "train", "test"], cwd=unpacked, check=True)
        res_cli = subprocess.run(
            [
                sys.executable,
                "-I",
                "public/releases/vericull_cli.py",
                "local-sarif",
                "--sarif",
                "public/releases/sample-pr-scan.sarif.json",
                "--model",
                "public/data/forensic-dossiers.json",
                "--out",
                "sample-gate-report.json",
            ],
            cwd=unpacked,
            capture_output=True,
            text=True,
        )
        check_sample_gate_result(res_cli.returncode, res_cli.stdout, res_cli.stderr)
        # R5-17: the aggregate line alone cannot tell an S4 confirmation from a score-driven
        # escalation. The structured report must show the S4 sample confirmed at stage 4.
        check_sample_s4_case(json.loads((unpacked / "sample-gate-report.json").read_text(encoding="utf-8")))

    # 5. Release manifest.json over the exact staged (qualified) bytes. The digests of the staged
    # files are what will be served after promotion.
    artifact_bytes = [
        ("vericull_cli.py", (s_rel / "vericull_cli.py").read_bytes(), "/releases/vericull_cli.py"),
        ("vericull-oss-sdk-v4.tar.gz", tar_path.read_bytes(), "/releases/vericull-oss-sdk-v4.tar.gz"),
        ("vericull_core.h", snap["header"], "/releases/vericull_core.h"),
        ("vericull-sarif-gate.yml", (s_rel / "vericull-sarif-gate.yml").read_bytes(), "/releases/vericull-sarif-gate.yml"),
        ("sample-pr-scan.sarif.json", snap["sample"], "/releases/sample-pr-scan.sarif.json"),
        ("vericull_verify.py", (s_ver / "vericull_verify.py").read_bytes(), "/verify/vericull_verify.py"),
        ("forensic-dossiers.json", snap["dossiers"], "/data/forensic-dossiers.json"),
        ("LICENSE.txt", snap["license"], "/LICENSE.txt"),
        ("THIRD_PARTY_NOTICES.txt", snap["notices"], "/THIRD_PARTY_NOTICES.txt"),
    ]
    manifest = {
        "version": "4.0.0",
        "license": "MIT OR Apache-2.0",
        "released_on": "2026-11-11",
        "lineage_attribution": "Copyright (c) 2026 0 Labs (https://github.com/0sec-labs/0, MIT OR Apache-2.0)",
        "ed25519_public_key_hex": pubkey_hex,
        "ed25519_public_key_fingerprint_sha256": dossiers_doc["signing"]["public_key_fingerprint_sha256"],
        "canonical_bundle_sha256": bundle_sha,
        "native_source_sha256": sha256_bytes(snap["header"] + b"\n" + snap["cpp"]),
        # The combined digest is not the digest of either file. The formula and the two per-file
        # digests are stated so a reader never takes it for native/vericull_core.cpp alone.
        "native_source_sha256_formula": 'SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp)',
        "native_source_files": {
            "include/vericull_core.h": sha256_bytes(snap["header"]),
            "native/vericull_core.cpp": sha256_bytes(snap["cpp"]),
        },
        "gbdt_model_sha256": sha256_bytes(snap["gbdt"]),
        "benchmark_corpus_sha256": sha256_bytes(snap["corpus"]),
        "gbdt_cv_metrics": gbdt_doc["cv_metrics_5fold_oof"],
        "artifacts": {
            name: {"path": web_path, "bytes": len(data), "sha256": sha256_bytes(data)}
            for name, data, web_path in artifact_bytes
        },
    }
    # R4-14: a live input that changed since the snapshot would leave the public tree describing
    # bytes that were never qualified. The build stops before anything is promoted.
    changed = [name for name, live in snap_live.items() if live.read_bytes() != snap[name]]
    if changed:
        raise ReleaseError("release inputs changed during the build: " + ", ".join(sorted(changed)))
    staged_manifest = s_rel / "manifest.json"
    staged_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    staged_manifest.chmod(0o644)

    # 6. Promote the qualified release as a unit (manifest last), then retire pre-v4 tarballs.
    promote_release(
        [
            (s_rel / "vericull_core.h", REL / "vericull_core.h"),
            (s_rel / "vericull_cli.py", REL / "vericull_cli.py"),
            (s_ver / "vericull_verify.py", PUB / "verify" / "vericull_verify.py"),
            (s_rel / "vericull-sarif-gate.yml", REL / "vericull-sarif-gate.yml"),
            (tar_path, REL / "vericull-oss-sdk-v4.tar.gz"),
            (staged_manifest, REL / "manifest.json"),
        ],
        stage_root,
    )
    for stale_p in REL.glob("vericull-*sdk-v[0-3].tar.gz"):
        stale_p.unlink()
    for name, meta in manifest["artifacts"].items():
        print(f"BUILT {name:<32} {meta['bytes']:>8} B  sha256={meta['sha256']}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, sort_keys=True), file=sys.stderr)
        sys.exit(2)
