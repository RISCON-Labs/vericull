#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Run the DomainRE ELF engine over the stripped AArch64 programs of the FunProbe benchmark. No answer key is read here.

usage: python3 run.py <engine.zip> <bench folder> <new answers folder> [workers]

engine.zip   https://vericull.risconlabs.com/domainre/engine/engine.zip (now),
             https://vericull.risconlabs.com/domainre/evidence/engine-v070.zip (v0.7.0, whose first score is published)
bench folder "bench" from bench.zip, https://zenodo.org/records/10205548 (8.7 GB)

engine.zip is the browser engine. On the command line it needs an instruction decoder: llvm_decoder.py, which must sit next to
this file, and libLLVM (Ubuntu: apt install libllvm18). 2,928 programs take about 10 minutes on 8 cores.
"""
import json
import os
import subprocess
import sys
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
print(json.dumps({"version": flow.VERSION, "decoder": llvm._load()._name, "starts": sorted(r["functions"])}))
"""


def answer(job):
    engine, decoder, program, out = job
    try:
        p = subprocess.run([sys.executable, "-I", "-B", "-c", ONE, engine, decoder, program], capture_output=True, text=True, timeout=300)
        result = json.loads(p.stdout) if p.returncode == 0 else {"error": p.stderr[-400:], "starts": []}
    except subprocess.TimeoutExpired:
        result = {"error": "timeout", "starts": []}
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as f:
        json.dump(result, f)
    return result.get("error")


def main():
    engine, bench, answers = (os.path.abspath(p) for p in sys.argv[1:4])
    decoder = os.path.join(os.path.dirname(os.path.abspath(__file__)), "llvm_decoder.py")
    root, jobs = os.path.join(bench, "stripbin"), []
    for folder, _, names in os.walk(root):
        relative = os.path.relpath(folder, root)
        if "aarch64" in relative.split(os.sep):
            jobs += [(engine, decoder, os.path.join(folder, n), os.path.join(answers, relative, n + ".json")) for n in names]
    jobs.sort()
    os.makedirs(answers)
    problem = answer(jobs[0])
    if problem:
        sys.exit("stopped at the first program: " + problem)
    with ThreadPoolExecutor(int(sys.argv[4]) if len(sys.argv) > 4 else os.cpu_count()) as pool:
        errors = [e for e in pool.map(answer, jobs[1:]) if e]
    print(f"{len(jobs)} programs, {len(errors)} failed", *errors[:3], sep="\n")


if __name__ == "__main__":
    main()
