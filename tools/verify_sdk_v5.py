#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Replay the sealed v5.0.0 SDK builder and account for post-release checkout drift.

When a publisher-signed v5.0.1 manifest (`public/audit/v5.0.1-assurance-manifest.json`)
is present, this gate verifies BOTH:
  1. The immutable v5.0.0 SDK archive (`public/releases/vericull-oss-sdk-v5.tar.gz`)
     against its pinned SHA-256 and deterministic rebuild from `tools/build_sdk_v5.py`,
  2. The publisher-signed v5.0.1 SDK archive (`public/releases/vericull-oss-sdk-v5.0.1.tar.gz`)
     against its pinned SHA-256, internal `SHA256SUMS.txt` integrity, and live checkout
     drift recorded in `release/sdk-v501-drift.json` (allowing only `Makefile`, zero
     runtime/native/JS/Python drift).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import runpy
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "public/audit/v5-assurance-manifest.json"
# Exact publisher-signed v5.0.0 document. verify-v5 also verifies its Ed25519 signature.
MANIFEST_SHA256 = "aa5fd38a320dcd314dbfd133c4c15d3b772b155a06d33ad2d37b0a4814068717"
DOSSIER = "public/audit/merkle-dossier-v5.json"
ARCHIVE = "public/releases/vericull-oss-sdk-v5.tar.gz"
BUILDER = "tools/build_sdk_v5.py"
LEDGER = "release/sdk-v5-drift.json"
SCHEMA = "vericull.sdk-drift.v1"

V501_MANIFEST = "public/audit/v5.0.1-assurance-manifest.json"
V501_MANIFEST_SHA256 = "f5de69cd48b215069075dc1be3a98d6f6e96d0b6ef2a9655490a5f611e525eaf"
V501_ARCHIVE = "public/releases/vericull-oss-sdk-v5.0.1.tar.gz"
V501_LEDGER = "release/sdk-v501-drift.json"

# Exhaustive v5.0.0 exceptions. No directory wildcard covers runtime or native code.
REASONS = {
    "CONTRIBUTING.md": "Document the publisher build guard and the public verification procedure.",
    "README.md": "Describe the v5 distribution, archived v4 checks and current checkout commands.",
    "SECURITY.md": "Update the supported release and coordinated disclosure instructions.",
    "native/example_c_smoke.c": "Restore the v4 compatibility smoke assertions and guard against disabled assertions.",
    "package.json": "Declare version 5.0.0, the Node 24 minimum and the public test scripts.",
    "pyproject.toml": "Declare version 5.0.0 for the Python distribution.",
    "tests/counterexamples.test.mjs": "Restore the public counterexample assertions and disable Python bytecode writes.",
    "tests/run_counterexamples.py": "Restore the public counterexample runner and its native verification checks.",
    "vericull/__init__.py": "Set the Python package version and module description to 5.0.0.",
}

# Exhaustive v5.0.1 post-seal checkout exception: CI Makefile alignment only.
# Zero runtime, native C/C++, JS, or Python source files may drift from the signed v5.0.1 SDK.
V501_REASONS = {
    "Makefile": "Run live v5.0.1 verification alongside authenticated archived v5.0.0 and v4.0.1 baselines.",
}


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def read_file(rel: str) -> bytes:
    path = ROOT / rel
    if path.resolve() != path or not path.is_file():
        raise ValueError(f"missing or symlinked input: {rel}")
    return path.read_bytes()


def pinned_file(rel: str, digest: str) -> bytes:
    raw = read_file(rel)
    if sha256(raw) != digest:
        raise ValueError(f"SHA-256 mismatch: {rel}")
    return raw


def unique_keys(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def has_v501_manifest() -> bool:
    return (ROOT / V501_MANIFEST).is_file()


def audit_v500_archive_and_builder() -> tuple[dict, dict, bytes]:
    manifest = json.loads(pinned_file(MANIFEST, MANIFEST_SHA256))
    artifacts = manifest["artifacts"]
    archive = pinned_file(ARCHIVE, artifacts[ARCHIVE]["sha256"])
    dossier = json.loads(pinned_file(DOSSIER, artifacts[DOSSIER]["sha256"]))
    leaves = {leaf["path"]: leaf["sha256"] for leaf in dossier["leaves"]}
    builder_source = pinned_file(BUILDER, leaves[BUILDER])

    with tempfile.TemporaryDirectory(prefix="vericull-sdk-v5-") as tmp:
        view = Path(tmp)
        builder_path = view / BUILDER
        builder_path.parent.mkdir()
        builder_path.write_bytes(builder_source)
        builder = runpy.run_path(str(builder_path))
        paths = sorted(builder["SDK_V5_FILES"])
        prefix = builder["ARCHIVE_PREFIX"]
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
            for rel in paths:
                member = tar.getmember(f"{prefix}/{rel}")
                if not member.isreg():
                    raise ValueError(f"non-regular SDK member: {rel}")
                signed = tar.extractfile(member).read()
                target = view / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(signed)
        rebuilt, digest, count = builder["build_sdk_v5_bytes"]()
        if rebuilt != archive:
            raise ValueError(f"sealed SDK disagrees with deterministic rebuild: {digest}")
    meta = {"archive": ARCHIVE, "sha256": digest, "bytes": len(archive), "members": count}
    return meta, builder, archive


def audit_inputs() -> tuple[dict, list, str, dict]:
    v500_meta, builder, v500_archive = audit_v500_archive_and_builder()

    if has_v501_manifest():
        m501 = json.loads(pinned_file(V501_MANIFEST, V501_MANIFEST_SHA256))
        v501_arc_bytes = pinned_file(V501_ARCHIVE, m501["artifacts"][V501_ARCHIVE]["sha256"])
        entries = []
        member_digests: dict[str, str] = {}
        sums_raw: bytes | None = None
        member_count = 0
        with tarfile.open(fileobj=io.BytesIO(v501_arc_bytes), mode="r:gz") as tar:
            for member in tar.getmembers():
                if not member.isreg():
                    raise ValueError(f"non-regular v5.0.1 SDK member: {member.name}")
                parts = member.name.split("/", 1)
                rel = parts[1] if len(parts) == 2 else member.name
                signed = tar.extractfile(member).read()
                member_count += 1
                if rel == "SHA256SUMS.txt":
                    sums_raw = signed
                    continue
                member_digests[rel] = sha256(signed)
                current = read_file(rel)
                if current == signed:
                    continue
                if rel not in V501_REASONS:
                    raise ValueError(f"drift outside the allowed paths: {rel}")
                forbidden_token = any(token in current for token in builder["FORBIDDEN_ARCHIVE_TOKENS"])
                if forbidden_token or builder["REAL_PEM_KEY_RE"].search(current):
                    raise ValueError(f"forbidden content in checkout SDK input: {rel}")
                entries.append({
                    "path": rel,
                    "signed_sha256": sha256(signed),
                    "current_sha256": sha256(current),
                    "reason": V501_REASONS[rel],
                })
        if sums_raw is None:
            raise ValueError("missing SHA256SUMS.txt in v5.0.1 SDK archive")
        recorded: dict[str, str] = {}
        for line in sums_raw.decode("utf-8").splitlines():
            if not line.strip():
                continue
            digest_hex, rel_path = line.split("  ", 1)
            recorded[rel_path] = digest_hex
        if recorded != member_digests:
            raise ValueError("v5.0.1 SDK SHA256SUMS.txt disagrees with archive members")
        entries.sort(key=lambda row: row["path"])
        meta = {
            "archive": V501_ARCHIVE,
            "sha256": m501["artifacts"][V501_ARCHIVE]["sha256"],
            "bytes": len(v501_arc_bytes),
            "members": member_count,
            "v500_archive_rebuilt": v500_meta,
        }
        return meta, entries, V501_LEDGER, V501_REASONS

    paths = sorted(builder["SDK_V5_FILES"])
    prefix = builder["ARCHIVE_PREFIX"]
    entries = []
    with tarfile.open(fileobj=io.BytesIO(v500_archive), mode="r:gz") as tar:
        for rel in paths:
            member = tar.getmember(f"{prefix}/{rel}")
            signed = tar.extractfile(member).read()
            current = read_file(rel)
            if current == signed:
                continue
            if rel not in REASONS:
                raise ValueError(f"drift outside the allowed paths: {rel}")
            if rel == "vericull/__init__.py":
                metadata_update = signed.replace(b"Vericull v4.0.0", b"Vericull v5.0.0").replace(
                    b"__version__ = VERICULL_VERSION", b'__version__ = "5.0.0"'
                )
                if current != metadata_update:
                    raise ValueError(f"non-metadata change: {rel}")
            forbidden_token = any(token in current for token in builder["FORBIDDEN_ARCHIVE_TOKENS"])
            if forbidden_token or builder["REAL_PEM_KEY_RE"].search(current):
                raise ValueError(f"forbidden content in checkout SDK input: {rel}")
            entries.append({
                "path": rel,
                "signed_sha256": sha256(signed),
                "current_sha256": sha256(current),
                "reason": REASONS[rel],
            })
    return v500_meta, entries, LEDGER, REASONS


def verify_ledger(entries: list, ledger_rel: str, allowed_reasons: dict) -> None:
    stored = json.loads(read_file(ledger_rel), object_pairs_hook=unique_keys)
    expected = {entry["path"]: entry for entry in entries}
    if (not isinstance(stored, dict) or set(stored) != {"schema", "entries"}
            or stored["schema"] != SCHEMA or not isinstance(stored["entries"], list)):
        raise ValueError("invalid SDK drift ledger schema")
    seen = set()
    for entry in stored["entries"]:
        path = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(path, str) or path not in allowed_reasons:
            raise ValueError(f"disallowed ledger path: {path}")
        if path in seen:
            raise ValueError(f"duplicate ledger path: {path}")
        if path not in expected:
            raise ValueError(f"stale ledger entry: {path}")
        if entry != expected[path]:
            raise ValueError(f"ledger entry mismatch: {path}")
        seen.add(path)
    missing = sorted(expected.keys() - seen)
    if missing:
        raise ValueError("undeclared SDK drift: " + ", ".join(missing))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--write-drift-ledger", action="store_true")
    args = parser.parse_args()
    meta, entries, ledger_rel, allowed_reasons = audit_inputs()
    if args.write_drift_ledger:
        path = ROOT / ledger_rel
        if path.resolve() != path:
            raise ValueError(f"symlinked ledger destination: {ledger_rel}")
        path.parent.mkdir(exist_ok=True)
        data = json.dumps({"schema": SCHEMA, "entries": entries}, indent=2) + "\n"
        tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
        tmp_path = Path(tmp.name)
        try:
            with tmp:
                tmp.write(data.encode("utf-8"))
            tmp_path.chmod(0o644)
            tmp_path.replace(path)
        finally:
            tmp_path.unlink(missing_ok=True)
    else:
        verify_ledger(entries, ledger_rel, allowed_reasons)
    print(json.dumps({**meta, "drift_entries": len(entries), "verified": args.verify}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, tarfile.TarError) as exc:
        sys.exit(f"SDK verification failed: {exc}")
