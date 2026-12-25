#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Run the DomainRE ELF engine on a folder of stripped AArch64 programs. No answer key is read here.

usage: python3 run.py <engine.zip> <folder of stripped programs> <new answers folder> [workers]

engine.zip is https://vericull.risconlabs.com/domainre/engine/engine.zip (now) or a kept version from
https://vericull.risconlabs.com/domainre/evidence/. llvm_decoder.py (evidence/funprobe/) must sit next to this file, and
libLLVM must be installed (Ubuntu: apt install libllvm18). The engine stops itself after 240 seconds of processor time, and a
program gets 600 seconds in all, so a slower computer can score lower. Each answer holds the starts ("s") and the address
ranges of every function ("r"), which is what nt_score.py reads.
"""
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

ONE = """
import importlib, importlib.util, json, re, sys, zipfile
engine, decoder, program = sys.argv[1:]
sys.path.insert(0, engine)
reader = next(m[0] for m in map(re.compile(r"domainre/elf_v\\d+").match, zipfile.ZipFile(engine).namelist()) if m).replace("/", ".")
importlib.import_module(reader + ".engines")
name = reader + ".engines.llvm"
spec = importlib.util.spec_from_file_location(name, decoder)
llvm = sys.modules[name] = importlib.util.module_from_spec(spec)
spec.loader.exec_module(llvm)
if not llvm.available("arm64"): sys.exit("libLLVM not found")
flow = importlib.import_module(reader + ".engines.flow")
r = flow.analyze_file(program, budget=240)
print(json.dumps({"v": flow.VERSION, "s": sorted(r["functions"]), "r": {str(k): v for k, v in r["ranges"].items()}}))
"""


def answer(job):
    engine, decoder, program, out = job
    begun = time.monotonic()
    try:
        p = subprocess.run([sys.executable, "-I", "-B", "-c", ONE, engine, decoder, program], capture_output=True, text=True, timeout=600)
        result = json.loads(p.stdout) if p.returncode == 0 else {"error": p.stderr[-400:]}
    except subprocess.TimeoutExpired:
        result = {"error": "timeout"}
    result["wall"] = round(time.monotonic() - begun, 2)
    with open(out, "w") as f:
        json.dump(result, f)
    return result.get("error")


def main():
    engine, root, answers = (os.path.abspath(p) for p in sys.argv[1:4])
    decoder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "llvm_decoder.py")
    os.makedirs(answers)
    names = sorted(os.listdir(root), key=lambda n: os.path.getsize(os.path.join(root, n)))
    jobs = [(engine, decoder, os.path.join(root, n), os.path.join(answers, n + ".json")) for n in names]
    problem = answer(jobs[0])
    if problem:
        sys.exit("stopped at the first program: " + problem)
    with ThreadPoolExecutor(int(sys.argv[4]) if len(sys.argv) > 4 else os.cpu_count()) as pool:
        errors = [e for e in pool.map(answer, reversed(jobs[1:])) if e]
    print(f"{len(jobs)} programs, {len(errors)} failed", *errors[:3], sep="\n")


if __name__ == "__main__":
    main()
