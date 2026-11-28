"""Verify inclusion of every hosted source file in the frozen Git tree."""
import argparse
import base64
import hashlib
import json
from pathlib import Path, PurePosixPath


ROOT_TREE = "20529e596404e690d3ded7482ef926e59936e842"


def git_id(kind, raw):
    header = f"{kind} {len(raw)}".encode() + b"\0"
    return hashlib.sha1(header + raw).hexdigest()


def tree_entries(raw):
    end = 0
    entries = {}
    while end < len(raw):
        split = raw.index(b" ", end)
        stop = raw.index(b"\0", split)
        name = raw[split + 1:stop].decode("utf-8")
        if name in entries or not name or "/" in name or name in (".", "..") or stop + 21 > len(raw):
            raise ValueError("Invalid Git tree entry")
        entries[name] = (raw[end:split].decode("ascii"), raw[stop + 1:stop + 21].hex())
        end = stop + 21
    return entries


def verify(source, proof):
    if proof["root"] != ROOT_TREE:
        raise ValueError("Unexpected candidate tree")
    objects = {}
    for oid, encoded in proof["directories"].items():
        raw = base64.b64decode(encoded, validate=True)
        if git_id("tree", raw) != oid:
            raise ValueError("Directory object hash mismatch")
        objects[oid] = tree_entries(raw)
    present = set()
    for path in source.rglob("*"):
        if path.is_symlink():
            raise ValueError("Symbolic link in source input")
        if path.is_file():
            present.add(path.relative_to(source).as_posix())
    if present != set(proof["files"]):
        raise ValueError("Hosted file inventory differs from proof")
    for name, fingerprint in proof["files"].items():
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or path.as_posix() != name:
            raise ValueError("Invalid source path")
        oid = ROOT_TREE
        for part in path.parts[:-1]:
            mode, oid = objects[oid][part]
            if mode != "40000":
                raise ValueError("File in directory path")
        mode, expected = objects[oid][path.name]
        raw = (source / name).read_bytes()
        if mode not in ("100644", "100755") or git_id("blob", raw) != expected:
            raise ValueError(f"Git blob mismatch: {name}")
        if hashlib.sha256(raw).hexdigest() != fingerprint:
            raise ValueError(f"SHA-256 mismatch: {name}")
    return {"candidate_tree": ROOT_TREE, "verified_files": len(present), "sha256": proof["files"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--proof", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.source, json.loads(args.proof.read_bytes()))
    args.output.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print("Verified", result["verified_files"], "files against", ROOT_TREE)
