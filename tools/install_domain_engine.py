#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Install or remove the Vericull Domain engine bundle under public/domainre/engine/.

The bundle is built by the DomainRE project and copied here unchanged. It is installed only when
every file its manifest lists is present with the listed size and SHA-256, nothing else is in the
folder, no file exceeds the asset limit, and the manifest carries the measured browser-path figures.
While the bundle is installed, tools/render_pages.py writes /domainre/ and its nav link.

    python3 tools/install_domain_engine.py --from /path/to/dist [--allow-unmeasured]
    python3 tools/install_domain_engine.py --remove
"""
import argparse
import hashlib
import json
import shutil
from pathlib import Path

SITE = Path(__file__).resolve().parents[1]
TARGET = SITE / "public" / "domainre" / "engine"
LIMIT = 25 * 1024 * 1024   # one static asset on Cloudflare


def problems(folder, allow_unmeasured=False):
    """Every way `folder` differs from what its own manifest states; empty when it can be installed."""
    listing = folder / "manifest.json"
    if not listing.is_file():
        return ["manifest.json is missing"]
    manifest = json.loads(listing.read_text(encoding="utf-8"))
    found = []
    listed = manifest.get("files") or {}
    present = {path.relative_to(folder).as_posix() for path in folder.rglob("*") if path.is_file() and path.name != ".DS_Store"} - {"manifest.json"}
    found += [f"{name}: listed in the manifest but not in the folder" for name in sorted(set(listed) - present)]
    found += [f"{name}: in the folder but not listed in the manifest" for name in sorted(present - set(listed))]
    for name in sorted(set(listed) & present):
        data = (folder / name).read_bytes()
        if len(data) != listed[name].get("bytes") or hashlib.sha256(data).hexdigest() != listed[name].get("sha256"):
            found.append(f"{name}: size or SHA-256 is not what the manifest lists")
        if len(data) > LIMIT:
            found.append(f"{name}: {len(data)} bytes is over the {LIMIT}-byte asset limit")
    if "engine-worker.mjs" not in listed:
        found.append("engine-worker.mjs is not listed in the manifest")
    if not manifest.get("browser_path") and not allow_unmeasured:
        found.append("manifest.browser_path is empty: the browser path has not been measured against the command line")
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--from", dest="source", help="the bundle folder to install")
    group.add_argument("--remove", action="store_true", help="take the installed bundle out")
    parser.add_argument("--allow-unmeasured", action="store_true", help="local trials only: accept a manifest without browser-path figures")
    args = parser.parse_args()
    if args.remove:
        shutil.rmtree(TARGET, ignore_errors=True)
        print("removed", TARGET.relative_to(SITE))
        return
    source = Path(args.source).resolve()
    found = problems(source, args.allow_unmeasured)
    if found:
        raise SystemExit("not installed:\n  " + "\n  ".join(found))
    # R3-14: the working installation is never destroyed before its replacement is proven. The
    # source may not be, contain or sit inside the installed directory; the copy is made and
    # validated in a sibling staging directory; only then is it switched in, and the previous
    # installation is restored if the switch fails.
    target = TARGET.resolve()
    if source == target or target in source.parents or source in target.parents:
        raise SystemExit(f"not installed: the source overlaps the installed bundle ({source})")
    staging = TARGET.with_name(TARGET.name + ".staging")
    previous = TARGET.with_name(TARGET.name + ".previous")
    for leftover in (staging, previous):
        if leftover.exists():
            raise SystemExit(f"not installed: remove the leftover {leftover.name} directory of an earlier run first")
    try:
        shutil.copytree(source, staging, ignore=shutil.ignore_patterns(".DS_Store"))
        again = problems(staging, args.allow_unmeasured)
        if again:
            raise SystemExit(
                "the copy does not match its manifest; the installed bundle is unchanged:\n  " + "\n  ".join(again)
            )
        had_previous = TARGET.exists()
        if had_previous:
            TARGET.rename(previous)
        try:
            staging.rename(TARGET)
        except BaseException:
            if had_previous:
                previous.rename(TARGET)
            raise
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    shutil.rmtree(previous, ignore_errors=True)
    total = sum(path.stat().st_size for path in TARGET.rglob("*") if path.is_file())
    print(f"installed {len(list(TARGET.rglob('*')))} entries, {total} bytes, into {TARGET.relative_to(SITE)}; now run npm run build:pages")


if __name__ == "__main__":
    main()
