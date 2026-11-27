#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Write public/audit/running-worker.json: what the live site actually runs.

Production is a JavaScript Worker on Cloudflare, not the native library. This record names the
source files the Worker is bundled from, shows that each is published in the SDK archive with the
same bytes (hashing the archive members themselves, not only the archive's own SHA256SUMS.txt),
that no external package goes into the bundle, that the bundle rebuilds byte for byte, and which
script identifier Cloudflare reports for the deployed versions given on the command line.

It also records every Durable Object binding in wrangler.json. A binding whose `script_name`
names another Worker (the token store, `vericull-token-store`) runs code that is deployed
separately: the record names that script, its class, the local source file and its digest, and
either the versions Cloudflare reports for it (`--external-versions`) or the explicit status
`unverified_external_script`. It is never folded into the main Worker's attestation.

    python3 tools/make_worker_record.py --date YYYY-MM-DD --versions ID[,ID...] \\
        [--external-versions vericull-token-store=ID[,ID...]] [--require-external-versions] \\
        [--require-active-deployment]

Querying a version only shows that the version exists (`version_exists`). Whether it is the one
receiving traffic is a separate claim (`active_deployment_verified`): it needs
`--require-active-deployment`, which reads `wrangler deployments status --json` for the script, records
the observation time and the traffic split, and requires every version with traffic to be one of the
queried versions. `--require-external-versions` alone never claims the active deployment (P2-N7).

Reading the deployed versions needs the publisher's Cloudflare login (wrangler's own); nothing
secret is written to the record.
"""
import argparse
import datetime
import hashlib
import io
import json
import posixpath
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path

SITE = Path(__file__).resolve().parents[1]
OUT = SITE / "public" / "audit" / "running-worker.json"
WRANGLER = "wrangler@4.162.0"
ARCHIVE = SITE / "public" / "releases" / "vericull-oss-sdk-v4.tar.gz"
WRANGLER_CONFIG = SITE / "wrangler.json"
SUMS_NAME = "SHA256SUMS.txt"
UNVERIFIED_EXTERNAL = "unverified_external_script"
ACTIVE_VERIFIED = "active_deployment_verified"


def canonical_member_name(name):
    """Reject tar member names that are not already canonical relative POSIX paths (V2-9).

    Absolute paths, `..`, `.` or empty components and backslashes are refused, so no two distinct
    member names can resolve to the same unpacked destination."""
    if not isinstance(name, str) or not name or "\\" in name or "\x00" in name:
        raise ValueError(f"noncanonical archive member name {name!r}")
    if name.startswith("/") or posixpath.normpath(name) != name:
        raise ValueError(f"noncanonical archive member name {name!r}")
    if any(part in ("", ".", "..") for part in name.split("/")):
        raise ValueError(f"noncanonical archive member name {name!r}")
    return name


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(argv):
    done = subprocess.run(argv, cwd=SITE, capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"{' '.join(argv)} failed:\n{done.stdout}{done.stderr}")
    return done.stdout


def check(key, claim, outcome, basis, **detail):
    return {"id": key, "claim": claim, "outcome": "confirmed" if outcome else "refuted", "basis": basis, "detail": detail}


def deployed_claim(listed):
    """The sentence for the deployed-script-unchanged check. One listed version shows what Cloudflare
    reports for that version and nothing about other versions, so the claim must not read as invariance."""
    if listed == 1:
        return ("Cloudflare reports the recorded script identifier for the 1 deployed version listed. "
                "One version cannot show that the identifier is unchanged across versions; that needs 2 or more listed versions.")
    return "Cloudflare reports one and the same script identifier for every deployed version listed."


def bundle(config_path=WRANGLER_CONFIG):
    """Bundle the Worker twice the way a deploy does, without uploading. Returns (inputs, [bytes, bytes])."""
    built, inputs = [], None
    cfg_args = ["--config", str(config_path)] if Path(config_path).resolve() != WRANGLER_CONFIG.resolve() else []
    with tempfile.TemporaryDirectory() as work:
        for index in ("1", "2"):
            meta = Path(work) / f"{index}.json"
            run(["npx", WRANGLER, "deploy", "--dry-run", *cfg_args, "--outdir", str(Path(work) / index), "--metafile", str(meta)])
            found = sorted(json.loads(meta.read_text(encoding="utf-8"))["inputs"])
            if inputs not in (None, found):
                raise SystemExit("the two builds did not read the same files")
            inputs = found
            built.append((Path(work) / index / "worker.js").read_bytes())
    return inputs, built


def parse_sha256sums(text):
    """Parse `<64 hex>  <name>` (or `<hex> *<name>`) lines. Duplicate or malformed lines are errors."""
    published = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not match:
            raise ValueError(f"{SUMS_NAME} line {number} is malformed")
        name = match.group(2)
        if name.startswith("./"):
            name = name[2:]
        if name in published:
            raise ValueError(f"{SUMS_NAME} lists {name} twice")
        published[name] = match.group(1)
    return published


def archive_source_digests(archive_path, names):
    """Hash the archive members that should carry `names` (V2-9).

    The SDK root is the directory holding the single regular SHA256SUMS.txt member. Each expected
    source is looked up by its exact relative path under that root; it must occur exactly once and
    be a regular file, and its SHA-256 is computed over the member bytes themselves. Returns
    (rows, archive_sha256) where rows[name] carries the member digest, the digest that
    SHA256SUMS.txt declares, and a status ("ok", "missing", "duplicate" or "not_regular_file").
    """
    # One read: the digest and every member assertion come from this single snapshot (V2-9).
    archive_bytes = Path(archive_path).read_bytes()
    rows = {}
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:*") as archive:
        members = archive.getmembers()
        for member in members:
            canonical_member_name(member.name)
        sums = [m for m in members if m.name == SUMS_NAME or m.name.endswith("/" + SUMS_NAME)]
        if len(sums) != 1 or not sums[0].isreg():
            raise ValueError(f"the archive must hold exactly one regular {SUMS_NAME}")
        root = sums[0].name[: -len(SUMS_NAME)]
        published = parse_sha256sums(archive.extractfile(sums[0]).read().decode("utf-8"))
        by_name = {}
        for member in members:
            by_name.setdefault(member.name, []).append(member)
        for name in names:
            found = by_name.get(root + name, [])
            row = {"member": root + name, "declared_sha256": published.get(name)}
            if not found:
                row["status"] = "missing"
            elif len(found) > 1:
                row["status"] = "duplicate"
            elif not found[0].isreg():
                row["status"] = "not_regular_file"
            else:
                data = archive.extractfile(found[0]).read()
                row.update(status="ok", sha256=sha(data), bytes=len(data))
            rows[name] = row
    return rows, sha(archive_bytes)


def sources_match_archive(sources, rows):
    """Every local source equals its archive member byte for byte AND its SHA256SUMS.txt line."""
    return all(
        rows.get(name, {}).get("status") == "ok"
        and rows[name]["sha256"] == entry["sha256"]
        and rows[name]["bytes"] == entry["bytes"]
        and rows[name]["declared_sha256"] == entry["sha256"]
        for name, entry in sources.items()
    )


def class_source(class_name, site=SITE):
    """The local file under src/ that exports `class_name`, or None."""
    pattern = re.compile(r"^export\s+class\s+" + re.escape(class_name) + r"\b", re.M)
    hits = sorted(p for p in (site / "src").glob("*.js") if pattern.search(p.read_text(encoding="utf-8")))
    return hits[0].relative_to(site).as_posix() if len(hits) == 1 else None


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def active_deployment(script, queried_versions, status, observed_at):
    """Compare the active deployment's traffic split with the queried versions (P2-N7).

    `status` is the parsed `wrangler deployments status --name SCRIPT --json` output: an object with a
    `versions` list of `{version_id, percentage}`. Verified only when the split is well formed, sums to
    100, and every version with traffic is one of the queried versions."""
    queried = set(queried_versions)
    rows, problems = [], []
    entries = status.get("versions") if isinstance(status, dict) else None
    if not isinstance(entries, list) or not entries:
        problems.append("the active deployment lists no versions")
        entries = []
    total = 0.0
    for entry in entries:
        vid = entry.get("version_id") if isinstance(entry, dict) else None
        pct = entry.get("percentage") if isinstance(entry, dict) else None
        if not isinstance(vid, str) or not vid or isinstance(pct, bool) or not isinstance(pct, (int, float)) or not 0 <= pct <= 100:
            problems.append(f"malformed traffic entry {entry!r}")
            continue
        total += float(pct)
        rows.append({"version_id": vid, "percentage": pct, "queried": vid in queried})
        if pct > 0 and vid not in queried:
            problems.append(f"version {vid} receives {pct}% of traffic but was not queried")
    if entries and abs(total - 100.0) > 1e-9:
        problems.append(f"traffic percentages sum to {total}, not 100")
    return {
        "verified": not problems,
        "observed_at": observed_at,
        "deployment_id": status.get("id") if isinstance(status, dict) else None,
        "traffic": rows,
        "problems": problems,
        "how_to_read": f"npx {WRANGLER} deployments status --name {script} --json",
    }


def durable_object_bindings(config_path=WRANGLER_CONFIG, site=SITE, external_versions=None, view=None,
                            deployment_status=None, clock=utc_now):
    """Describe each Durable Object binding (V2-3).

    `external_versions` maps a script name to deployed version ids; `view(script, version)` returns
    the parsed `wrangler versions view VERSION --name SCRIPT --json` output. A binding to another
    script without queried versions is recorded as `unverified_external_script`. A queried version is
    only `version_exists`; `deployment_status(script)` (the parsed `wrangler deployments status` output)
    must also be given, and must route all traffic to queried versions, before the row says
    `active_deployment_verified` (P2-N7).
    """
    config = json.loads(Path(config_path).read_text(encoding="utf-8"))
    external_versions = external_versions or {}
    main_name = config.get("name")
    rows = []
    for binding in (config.get("durable_objects") or {}).get("bindings", []):
        script = binding.get("script_name") or main_name
        external = script != main_name
        local = class_source(binding["class_name"], site)
        row = {
            "binding": binding["name"],
            "class_name": binding["class_name"],
            "script_name": script,
            "external_script": external,
            "local_source": local,
            "local_source_sha256": sha((site / local).read_bytes()) if local else None,
        }
        if not external:
            row["deployment"] = {"status": "same_script_as_main_worker"}
        elif external_versions.get(script):
            versions = []
            for version in external_versions[script]:
                seen = view(script, version)
                versions.append({"version": version, "created_on": seen["metadata"]["created_on"],
                                 "tag": seen.get("annotations", {}).get("workers/tag", ""),
                                 "script_etag": seen["resources"]["script"]["etag"]})
            etags = sorted({v["script_etag"] for v in versions})
            active = None
            if deployment_status is not None:
                active = active_deployment(script, external_versions[script], deployment_status(script), clock())
            verified = bool(active and active["verified"])
            row["deployment"] = {
                "status": ACTIVE_VERIFIED if verified else "queried",
                "version_exists": True,
                "active_deployment_verified": verified,
                "script_etag": etags[0] if len(etags) == 1 else None,
                "versions": versions,
                "how_to_read": f"npx {WRANGLER} versions view VERSION --name {script} --json, then resources.script.etag",
                "note": "The etag identifies the separately deployed script; it is not a SHA-256 of local_source. "
                        "A queried version exists; it is the running one only when active_deployment_verified is true.",
            }
            if active is not None:
                row["deployment"]["active_deployment"] = active
        else:
            row["deployment"] = {
                "status": UNVERIFIED_EXTERNAL,
                "detail": f"No deployed version of {script} was queried; its running code is not attested by this record.",
            }
        rows.append(row)
    return rows


def parse_external_versions(values):
    out = {}
    for value in values or []:
        script, sep, ids = value.partition("=")
        if not sep or not script.strip():
            raise SystemExit(f"--external-versions expects SCRIPT=ID[,ID...], got {value!r}")
        out[script.strip()] = [item.strip() for item in ids.split(",") if item.strip()]
    return out


def wrangler_view(script, version, config_path=WRANGLER_CONFIG):
    argv = ["npx", WRANGLER, "versions", "view", version, "--json"]
    if script:
        argv[4:4] = ["--name", script]
    elif Path(config_path).resolve() != WRANGLER_CONFIG.resolve():
        argv[4:4] = ["--config", str(config_path)]
    return json.loads(run(argv))


def wrangler_deployment_status(script, config_path=WRANGLER_CONFIG):
    argv = ["npx", WRANGLER, "deployments", "status", "--json"]
    if script:
        argv[4:4] = ["--name", script]
    elif Path(config_path).resolve() != WRANGLER_CONFIG.resolve():
        argv[4:4] = ["--config", str(config_path)]
    return json.loads(run(argv))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--date", required=True)
    parser.add_argument("--versions", required=True, help="deployed version ids, newest first, comma separated")
    parser.add_argument("--external-versions", action="append", default=[],
                        help="SCRIPT=ID[,ID...] deployed versions of an external Durable Object script")
    parser.add_argument("--require-external-versions", action="store_true",
                        help="fail instead of recording unverified_external_script (shows the versions exist only)")
    parser.add_argument("--require-active-deployment", action="store_true",
                        help="read each external script's active deployment and fail unless all its traffic goes to queried versions")
    parser.add_argument("--config", default=str(WRANGLER_CONFIG),
                        help="path to wrangler.json (defaults to site wrangler.json)")
    args = parser.parse_args()
    config_path = Path(args.config).resolve()
    custom_cfg = config_path != WRANGLER_CONFIG.resolve()

    durable_objects = durable_object_bindings(
        config_path=config_path,
        external_versions=parse_external_versions(args.external_versions),
        view=lambda s, v: wrangler_view(s, v, config_path),
        deployment_status=(lambda s: wrangler_deployment_status(s, config_path)) if args.require_active_deployment else None,
    )
    unverified = [row["script_name"] for row in durable_objects if row["deployment"]["status"] == UNVERIFIED_EXTERNAL]
    if unverified and (args.require_external_versions or args.require_active_deployment):
        raise SystemExit(f"external Durable Object scripts without queried versions: {', '.join(unverified)}")
    inactive = [row["script_name"] for row in durable_objects
                if row["external_script"] and not row["deployment"].get("active_deployment_verified")]
    if inactive and args.require_active_deployment:
        raise SystemExit(f"external Durable Object scripts whose active deployment was not verified: {', '.join(inactive)}")

    inputs, built = bundle(config_path)
    sources = {name: {"sha256": sha((SITE / name).read_bytes()), "bytes": (SITE / name).stat().st_size} for name in inputs}
    archived, archive_sha256 = archive_source_digests(ARCHIVE, list(sources))
    outside = [name for name in inputs if "node_modules" in name or not (SITE / name).is_file()]

    deployed = []
    for version in [item.strip() for item in args.versions.split(",") if item.strip()]:
        seen = wrangler_view(None, version, config_path)
        deployed.append({"version": version, "created_on": seen["metadata"]["created_on"],
                         "tag": seen.get("annotations", {}).get("workers/tag", ""), "script_etag": seen["resources"]["script"]["etag"]})
    etags = sorted({row["script_etag"] for row in deployed})

    not_covered = [
        "That Cloudflare executes this very bundle. The etag is Cloudflare's identifier for the uploaded script, not a SHA-256 of it; "
        "what ties the two is that the listed versions were deployed from these sources with the same builder.",
        "Reading the etag needs the account holder's login, so an outside reader cannot repeat that one check.",
        "Cloudflare's runtime, the Worker's secrets and bindings, and the static files (each static file can be compared by its own hash).",
    ]
    for row in durable_objects:
        if row["external_script"] and row["deployment"]["status"] == "queried":
            not_covered.append(f"The separately deployed Durable Object script {row['script_name']}: the listed versions exist, "
                               "but this record does not show that they receive its traffic (active_deployment_verified is false).")
    for script in unverified:
        not_covered.append(f"The separately deployed Durable Object script {script} ({UNVERIFIED_EXTERNAL}): "
                           "token quota state runs in that script, and no deployed version of it was queried for this record.")

    cfg_flag = f" --config {config_path.name}" if custom_cfg else ""
    record = {
        "schema": "vericull.running-worker.v1", "generated_on": args.date,
        "what_this_is": "What the live Vericull site runs: a JavaScript Worker on Cloudflare, bundled from the source files listed here. "
                        "The native library described in binary-facts.json is a reference build and does not run in production.",
        "entry": "src/worker.js", "sources": sources,
        "bundle": {"builder": WRANGLER, "command": f"npx {WRANGLER} deploy --dry-run{cfg_flag} --outdir DIR", "file": "worker.js",
                   "sha256": sha(built[0]), "bytes": len(built[0]), "rebuilt_here": [sha(data) for data in built]},
        "deployed": {"script_etag": etags[0] if len(etags) == 1 else None, "versions": deployed,
                     "how_to_read": f"npx {WRANGLER} versions view VERSION{cfg_flag} --json, then resources.script.etag"},
        "durable_objects": durable_objects,
        "checks": [
            check("no-external-packages", "Nothing but this project's own files goes into the bundle.",
                  not outside, "the bundler's own list of the files it read (esbuild metafile)", files=inputs, from_outside=outside),
            check("sources-are-in-the-sdk", "Every source file of the Worker is published in the SDK archive with the same bytes.",
                  sources_match_archive(sources, archived),
                  "SHA-256 of each source member extracted from releases/vericull-oss-sdk-v4.tar.gz (unique regular file at its exact path), "
                  "compared with the local file and with the archive's SHA256SUMS.txt",
                  archive_sha256=archive_sha256, members=archived),
            check("bundle-rebuilds", "Bundling those files again gives the same bundle, byte for byte.",
                  len({sha(data) for data in built}) == 1, "two dry-run builds"),
            check("deployed-script-unchanged", deployed_claim(len(deployed)),
                  len(etags) == 1 and len(deployed) > 0, "wrangler versions view, resources.script.etag", versions=len(deployed)),
        ],
        "not_covered": not_covered,
    }
    if custom_cfg:
        record["config"] = {"file": config_path.name, "sha256": sha(config_path.read_bytes())}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(*(f"{row['id']}={row['outcome']}" for row in record["checks"]), sep="\n")
    for row in durable_objects:
        print(f"durable-object {row['binding']} ({row['script_name']})={row['deployment']['status']}")


if __name__ == "__main__":
    main()
