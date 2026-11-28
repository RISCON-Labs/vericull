#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build the portable Vericull security evidence package from explicit source files."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tarfile
import tempfile


SITE = Path(__file__).resolve().parent.parent
OUT = SITE / "public/downloads"
SOURCES = {
    "README.md": "tools/security-package/README.md",
    "package.json": "tools/security-package/package.json",
    "LICENSE-MIT": "LICENSE-MIT",
    "LICENSE-APACHE": "LICENSE-APACHE",
    "THIRD_PARTY_NOTICES.txt": "THIRD_PARTY_NOTICES.txt",
    "tools/review_security_evidence.mjs": "tools/review_security_evidence.mjs",
    "tools/security_case.mjs": "tools/security_case.mjs",
    "public/scripts/security-evidence.js": "public/scripts/security-evidence.js",
    "public/scripts/verifier-core.js": "public/scripts/verifier-core.js",
    "skills/simul-security-evidence/SKILL.md": "public/skills/simul-security-evidence/SKILL.md",
    "tests/security-evidence.test.mjs": "tests/security-evidence.test.mjs",
    "tests/security-case.test.mjs": "tests/security-case.test.mjs",
}

# v1.1.8 predates a rename of three test-extraction comments in the checkout.
# Keep the released archive immutable. Scope the conversion to those blocks.
FROZEN_NAME = "vericull-security-v1.1.8"
FROZEN_SHA256 = "2194ab2f570f0a3bf123e28dc9d3771536f023ed75f79c50ba8bd8ac3d05a4f8"
COMMENT_SOURCE = "vericull-security-v1.1.7"
COMMENT_SOURCE_SHA256 = "e957690399ca02e71d128cb8f9e31da6c435caf9ca47542927a11490ecc72db0"
RENAMED_BLOCKS = {
    "tools/review_security_evidence.mjs": 1,
    "tools/security_case.mjs": 2,
}


def package_release(manifest=None):
    if manifest is None:
        manifest = (SITE / SOURCES["package.json"]).read_bytes()
    metadata = json.loads(manifest)
    version = metadata.get("version") if isinstance(metadata, dict) else None
    if not isinstance(version, str) or not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
        raise ValueError("The security package must declare a numeric major.minor.patch version.")
    return version, f"vericull-security-v{version}"


def tar_payload(name, files):
    checksum = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(files.items()))
    entries = {**files, "SHA256SUMS": checksum.encode("utf-8")}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as bundle:
        for path, data in sorted(entries.items()):
            item = tarfile.TarInfo(f"{name}/{path}")
            item.size = len(data)
            item.mode = 0o644
            bundle.addfile(item, io.BytesIO(data))
    return buffer.getvalue()


def checksum_line(archive, payload):
    raw = archive.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if archive.name == FROZEN_NAME + ".tar.gz" and digest != FROZEN_SHA256:
        raise ValueError(f"{archive.name} differs from its frozen archive SHA-256.")
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as compressed:
        if compressed.read(len(payload) + 1) != payload:
            raise ValueError(f"{archive.name} differs from the current package sources. Bump the version to package changed sources.")
    return f"{digest}  {archive.name}\n".encode("utf-8")


def check_checksum(checksum, expected):
    if checksum.read_bytes() != expected:
        raise ValueError(f"{checksum.name} must match the archive SHA-256 and filename.")


def frozen_sources(files):
    # The previous version contains the same two CLI files. Rebuild independently
    # of the target archive, including when the target has not been created yet.
    raw = (OUT / (COMMENT_SOURCE + ".tar.gz")).read_bytes()
    if hashlib.sha256(raw).hexdigest() != COMMENT_SOURCE_SHA256:
        raise ValueError("Historical CLI source archive SHA-256 mismatch.")
    release_files = dict(files)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as bundle:
        for path, blocks in RENAMED_BLOCKS.items():
            original = bundle.extractfile(f"{COMMENT_SOURCE}/{path}").read()
            # Transform only the trusted original. Compare the entire live file verbatim.
            current, count = re.subn(rb'^(// </?)[a-z]+(-pure(?: name="[A-Za-z]+")?>)$',
                                     rb'\g<1>review\2', original, flags=re.MULTILINE)
            if count != blocks * 2 or files[path] != current:
                raise ValueError(f"{path} differs from the current package sources. Bump the version to package changed sources.")
            release_files[path] = original
    return release_files


def install_once(staged, destination):
    try:
        os.link(staged, destination)
    except FileExistsError:
        # A concurrent build may have installed this file. The caller checks its bytes.
        pass


def build_release(archive, checksum, payload):
    with tempfile.TemporaryDirectory(prefix=".vericull-security-", dir=SITE) as temporary:
        staging = Path(temporary)
        if not archive.exists():
            staged = staging / archive.name
            with staged.open("wb") as destination:
                with gzip.GzipFile(filename="", fileobj=destination, mode="wb", mtime=0, compresslevel=9) as compressed:
                    compressed.write(payload)
            staged_checksum = checksum_line(staged, payload)
            if checksum.exists() and not archive.exists():
                check_checksum(checksum, staged_checksum)
            install_once(staged, archive)
        expected = checksum_line(archive, payload)
        if not checksum.exists():
            staged = staging / checksum.name
            staged.write_bytes(expected)
            install_once(staged, checksum)
        return expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Compare the published archive with the current package sources.")
    options = parser.parse_args()
    try:
        files = {name: (SITE / source).read_bytes() for name, source in SOURCES.items()}
        _, name = package_release(files["package.json"])
        archive = OUT / f"{name}.tar.gz"
        checksum = OUT / f"{name}.sha256"
        if name == FROZEN_NAME:
            files = frozen_sources(files)
        payload = tar_payload(name, files)
        expected = checksum_line(archive, payload) if options.check else build_release(archive, checksum, payload)
        check_checksum(checksum, expected)
    except (OSError, EOFError, ValueError) as error:
        parser.exit(1, f"Security package: {error}\n")
    print(expected.decode("utf-8"), end="")


if __name__ == "__main__":
    main()
