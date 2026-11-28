#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Replay the sealed SDK builder and account for post-release checkout drift."""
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


def audit_inputs() -> tuple[dict, list]:
    manifest = json.loads(pinned_file(MANIFEST, MANIFEST_SHA256))
    artifacts = manifest["artifacts"]
    archive = pinned_file(ARCHIVE, artifacts[ARCHIVE]["sha256"])
    dossier = json.loads(pinned_file(DOSSIER, artifacts[DOSSIER]["sha256"]))
    leaves = {leaf["path"]: leaf["sha256"] for leaf in dossier["leaves"]}
    builder_source = pinned_file(BUILDER, leaves[BUILDER])

    entries = []
    with tempfile.TemporaryDirectory(prefix="vericull-sdk-v5-") as tmp:
        view = Path(tmp)
        builder_path = view / BUILDER
        builder_path.parent.mkdir()
        builder_path.write_bytes(builder_source)
        # The original builder derives its input root from its own location.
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
        rebuilt, digest, count = builder["build_sdk_v5_bytes"]()
        if rebuilt != archive:
            raise ValueError(f"sealed SDK disagrees with deterministic rebuild: {digest}")
    return {"archive": ARCHIVE, "sha256": digest, "bytes": len(archive), "members": count}, entries


def verify_ledger(entries: list) -> None:
    stored = json.loads(read_file(LEDGER), object_pairs_hook=unique_keys)
    expected = {entry["path"]: entry for entry in entries}
    if (not isinstance(stored, dict) or set(stored) != {"schema", "entries"}
            or stored["schema"] != SCHEMA or not isinstance(stored["entries"], list)):
        raise ValueError("invalid SDK drift ledger schema")
    seen = set()
    for entry in stored["entries"]:
        path = entry.get("path") if isinstance(entry, dict) else None
        if not isinstance(path, str) or path not in REASONS:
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
    meta, entries = audit_inputs()
    if args.write_drift_ledger:
        path = ROOT / LEDGER
        if path.resolve() != path:
            raise ValueError(f"symlinked ledger destination: {LEDGER}")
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
        verify_ledger(entries)
    print(json.dumps({**meta, "drift_entries": len(entries), "verified": args.verify}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, tarfile.TarError) as exc:
        sys.exit(f"SDK verification failed: {exc}")
