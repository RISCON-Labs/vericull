# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""The ABI 500 native source manifest (`vericull.v5-source-manifest.v1`): built from a source
tree, or loaded from the packaged vericull/v5_source_manifest.json of a package-only install.
Both paths are strict; `core_v5.v5_native_source_sha256` decides which one applies."""

from __future__ import annotations

import hashlib
import importlib.resources
import json
from pathlib import Path
import re
from typing import Any

from . import core_v5 as V


def _combined_source_sha256(files: dict[str, str]) -> str:
    h = hashlib.sha256(V.V5_NATIVE_SOURCE_DOMAIN.encode("utf-8"))
    for rel in V.V5_NATIVE_SOURCE_FILES:
        h.update(f"{rel}\n{files[rel]}\n".encode("utf-8"))
    return h.hexdigest()


def build_v5_source_manifest(root: Path) -> dict[str, Any]:
    """The `vericull.v5-source-manifest.v1` document of the source tree under `root`. Every file
    of V5_NATIVE_SOURCE_FILES must exist and no other native/vericull_v5_*.inc may: a missing or
    an unexpected source raises RuntimeError, so a partial tree never yields a digest."""
    base = Path(root)
    missing = [rel for rel in V.V5_NATIVE_SOURCE_FILES if not (base / rel).is_file()]
    found = {p.relative_to(base).as_posix() for p in (base / "native").glob("vericull_v5_*.inc")}
    extra = sorted(found - set(V.V5_NATIVE_SOURCE_FILES))
    if missing or extra:
        raise RuntimeError(f"ABI 500 native source set under {base} is not the mandatory set (missing={missing}, unexpected={extra})")
    files = {rel: hashlib.sha256((base / rel).read_bytes()).hexdigest() for rel in V.V5_NATIVE_SOURCE_FILES}
    return {"schema": V.V5_SOURCE_MANIFEST_SCHEMA, "domain": V.V5_NATIVE_SOURCE_DOMAIN, "files": files,
            "native_v5_source_sha256": _combined_source_sha256(files)}


def load_v5_source_manifest() -> dict[str, Any]:
    """The packaged vericull/v5_source_manifest.json, strictly validated: exact schema, domain and
    field set, exactly the mandatory files with 64-hex digests, and a `native_v5_source_sha256`
    equal to the combined digest recomputed from `files`. Anything else raises RuntimeError."""
    try:
        text = importlib.resources.files("vericull").joinpath(V.V5_SOURCE_MANIFEST_NAME).read_text(encoding="utf-8")
        doc = json.loads(text)
    except (OSError, ValueError, ImportError) as exc:
        raise RuntimeError(f"ABI 500 source manifest vericull/{V.V5_SOURCE_MANIFEST_NAME} is missing or unreadable: {exc}") from exc
    files = doc.get("files") if isinstance(doc, dict) else None
    ok = (isinstance(files, dict) and set(doc) == {"schema", "domain", "files", "native_v5_source_sha256"}
          and doc["schema"] == V.V5_SOURCE_MANIFEST_SCHEMA and doc["domain"] == V.V5_NATIVE_SOURCE_DOMAIN
          and set(files) == set(V.V5_NATIVE_SOURCE_FILES)
          and all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for v in files.values()))
    if not ok or doc["native_v5_source_sha256"] != _combined_source_sha256(files):
        raise RuntimeError(f"ABI 500 source manifest vericull/{V.V5_SOURCE_MANIFEST_NAME} is malformed or inconsistent")
    return doc
