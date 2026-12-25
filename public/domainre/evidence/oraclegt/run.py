#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Strip the AArch64 programs of the OracleGT data set and run the DomainRE ELF engine on them. No answer key is read here.

usage: python3 run.py <engine.zip> <aarch64_executables> <new answers folder> [workers]

engine.zip           https://vericull.risconlabs.com/domainre/engine/engine.zip (now),
                     https://vericull.risconlabs.com/domainre/evidence/engine-v070.zip (v0.7.0, whose first score is published)
aarch64_executables  testsuite/aarch64_executables from arm_mips_dataset.tar.gz, https://zenodo.org/records/6566082 (10.3 GB)

The data set has no stripped programs, so this file removes every section that is not loaded: symbols, debug data and kept
relocations. Loaded bytes and addresses must stay the same or it stops. llvm_decoder.py must sit next to this file, and
libLLVM must be installed (Ubuntu: apt install libllvm18). A program gets 240 seconds, so a slower computer can score lower.
1,269 programs take about 20 minutes on 8 cores.
"""
import json
import os
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

SECONDS = 240
HEAD = "<IIQQQQIIQQ"
ONE = """
import importlib, importlib.util, json, re, sys, zipfile
engine, decoder, program, seconds = sys.argv[1:]
sys.path.insert(0, engine)
reader = next(m[0] for m in map(re.compile(r"domainre/elf_v\\d+").match, zipfile.ZipFile(engine).namelist()) if m).replace("/", ".")
importlib.import_module(reader + ".engines")
name = reader + ".engines.llvm"
spec = importlib.util.spec_from_file_location(name, decoder)
llvm = sys.modules[name] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(llvm)
if not llvm.available("arm64"): sys.exit("libLLVM not found")
flow = importlib.import_module(reader + ".engines.flow")
r = flow.analyze_file(program, budget=float(seconds))
print(json.dumps({"version": flow.VERSION, "decoder": llvm._load()._name, "starts": sorted(r["functions"])}))
"""


def strip(b):
    offset = struct.unpack_from("<Q", b, 40)[0]
    size, count, names_at = struct.unpack_from("<HHH", b, 58)
    heads = [list(struct.unpack_from(HEAD, b, offset + i * size)) for i in range(count)]
    keep = [i for i in range(1, count) if heads[i][2] & 2]
    moved = {old: new + 1 for new, old in enumerate(keep)}
    segments_at = struct.unpack_from("<Q", b, 32)[0]
    segment_size, segment_count = struct.unpack_from("<HH", b, 54)
    segments = [struct.unpack_from("<IIQQQQQQ", b, segments_at + i * segment_size) for i in range(segment_count)]
    end = max([heads[i][4] + (0 if heads[i][1] == 8 else heads[i][5]) for i in keep] + [s[2] + s[5] for s in segments]
              + [segments_at + segment_size * segment_count])
    names, rows = bytearray(b"\0"), [[0] * 10]
    for i in keep:
        h, start = list(heads[i]), heads[names_at][4] + heads[i][0]
        h[0] = len(names)
        names += b[start:b.index(b"\0", start)] + b"\0"
        h[6] = moved.get(h[6], 0)
        if h[1] in (4, 9) and h[2] & 0x40:
            h[7] = moved.get(h[7], 0)
        rows.append(h)
    own_name = len(names)
    names += b".shstrtab\0"
    out = bytearray(b[:end])
    names_offset = len(out)
    out += names + b"\0" * (-(len(out) + len(names)) % 8)
    rows.append([own_name, 3, 0, 0, names_offset, len(names), 0, 0, 1, 0])
    table = len(out)
    for row in rows:
        out += struct.pack(HEAD, *row)
    struct.pack_into("<Q", out, 40, table)
    struct.pack_into("<HHH", out, 58, 64, len(rows), len(rows) - 1)
    same = all(row[1:6] == heads[i][1:6] for row, i in zip(rows[1:], keep))
    if not same or out[:32] != b[:32] or out[64:end] != b[64:end]:
        raise ValueError("a loaded byte or address changed")
    return bytes(out)


def answer(job):
    engine, decoder, program, out = job
    with open(program, "rb") as f:
        data = strip(f.read())
    with tempfile.NamedTemporaryFile() as small:
        small.write(data)
        small.flush()
        try:
            p = subprocess.run([sys.executable, "-I", "-B", "-c", ONE, engine, decoder, small.name, str(SECONDS)], capture_output=True, text=True, timeout=SECONDS)
            result = json.loads(p.stdout) if p.returncode == 0 else {"error": p.stderr[-400:], "starts": []}
        except subprocess.TimeoutExpired:
            result = {"error": "timeout", "starts": []}
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(result, f)
    return result.get("error")


def main():
    engine, root, answers = (os.path.abspath(p) for p in sys.argv[1:4])
    decoder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "llvm_decoder.py")
    jobs = []
    for folder, _, names in os.walk(root):
        for n in names:
            path = os.path.join(folder, n)
            with open(path, "rb") as f:
                program = f.read(4) == b"\x7fELF"
            if program:
                jobs.append((engine, decoder, path, os.path.join(answers, os.path.relpath(path, root) + ".json")))
    jobs.sort(key=lambda j: os.path.getsize(j[2]))
    os.makedirs(answers)
    problem = answer(jobs[0])
    if problem:
        sys.exit("stopped at the first program: " + problem)
    with ThreadPoolExecutor(int(sys.argv[4]) if len(sys.argv) > 4 else os.cpu_count()) as pool:
        errors = [e for e in pool.map(answer, reversed(jobs[1:])) if e]
    print(f"{len(jobs)} programs, {len(errors)} failed", *errors[:3], sep="\n")


if __name__ == "__main__":
    main()
