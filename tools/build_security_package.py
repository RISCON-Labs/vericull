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
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as compressed:
        if compressed.read(len(payload) + 1) != payload:
            raise ValueError(f"{archive.name} differs from the current package sources. Bump the version to package changed sources.")
    return f"{hashlib.sha256(raw).hexdigest()}  {archive.name}\n".encode("utf-8")


def check_checksum(checksum, expected):
    if checksum.read_bytes() != expected:
        raise ValueError(f"{checksum.name} must match the archive SHA-256 and filename.")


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
            if checksum.exists() and not archive.exists():
                check_checksum(checksum, checksum_line(staged, payload))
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
        payload = tar_payload(name, files)
        expected = checksum_line(archive, payload) if options.check else build_release(archive, checksum, payload)
        check_checksum(checksum, expected)
    except (OSError, EOFError, ValueError) as error:
        parser.exit(1, f"Security package: {error}\n")
    print(expected.decode("utf-8"), end="")


if __name__ == "__main__":
    main()
