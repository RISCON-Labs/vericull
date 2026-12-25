#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Score function starts on the AArch64 programs of OracleGT by the rule of its authors, next to the answers of other tools
that the authors stored in the same data set.

usage: python3 score.py <aarch64_executables> <answers folder> <compareFuncsArmMips.py>

compareFuncsArmMips.py is the authors' own script, https://github.com/junxzm1990/x86-sok (compare/). Only its list of linker
function names is read; it is not run.

The right starts are: the functions in gtBlock_*.pb inside .text, function symbols whose address is in no listed instruction,
and the listed linker functions. Answers outside .text are not counted, for any tool. A program that failed counts as missed.
"""
import ast
import json
import os
import struct
import sys

TOOLS = ("Ida", "Ghidra", "Ninja", "Angr", "Radare")
BASE = {"Angr": 0x400000, "Ghidra": 0x100000}


def fields(b, at=0, end=None):
    """One protobuf message as (field number, value); a value is a number or a (start, end) pair."""
    end = len(b) if end is None else end

    def number(i):
        value = shift = 0
        while True:
            c = b[i]
            value |= (c & 127) << shift
            i, shift = i + 1, shift + 7
            if c < 128:
                return value, i
    while at < end:
        tag, at = number(at)
        kind = tag & 7
        if kind == 0:
            value, at = number(at)
        elif kind == 2:
            size, at = number(at)
            value = (at, at + size)
            at += size
        else:
            size = {1: 8, 5: 4}[kind]
            value = int.from_bytes(b[at:at + size], "little")
            at += size
        yield tag >> 3, value


def functions(path, instructions=False):
    with open(path, "rb") as f:
        b = f.read()
    starts, seen = [], set()
    for n, function in fields(b):
        if n != 1:
            continue
        for m, value in fields(b, *function):
            if m == 1:
                starts.append(value)
            elif m == 2 and instructions:
                for k, line in fields(b, *value):
                    if k == 4:
                        seen.add(next(v for j, v in fields(b, *line) if j == 1))
    return starts, seen


def read_elf(path):
    with open(path, "rb") as f:
        b = f.read()
    offset = struct.unpack_from("<Q", b, 40)[0]
    size, count, names_at = struct.unpack_from("<HHH", b, 58)
    heads = [struct.unpack_from("<IIQQQQIIQQ", b, offset + i * size) for i in range(count)]

    def name(table, i):
        start = heads[table][4] + i
        return b[start:b.index(b"\0", start)].decode()
    text = next(h for h in heads if name(names_at, h[0]) == ".text")
    symbols = []
    for h in heads:
        if h[1] == 2:
            for at in range(h[4], h[4] + h[5], 24):
                n, info, _, _, value, length = struct.unpack_from("<IBBHQQ", b, at)
                if info & 15 == 2:
                    symbols.append((name(h[6], n), value, length))
    return struct.unpack_from("<H", b, 16)[0] == 3, range(text[3], text[3] + text[5]), symbols


def main():
    root, answers, script = sys.argv[1:4]
    with open(script, encoding="utf-8") as f:
        body = ast.parse(f.read()).body
    linker = set(next(ast.literal_eval(s.value) for s in body if isinstance(s, ast.Assign) and getattr(s.targets[0], "id", "") == "linker_libc_func"))
    total = {}
    for folder, _, names in os.walk(root):
        for n in names:
            key = os.path.join(folder, f"gtBlock_{n}.pb")
            if not os.path.exists(key):
                continue
            relative = os.path.relpath(os.path.join(folder, n), root)
            shared, text, symbols = read_elf(os.path.join(folder, n))
            starts, listed = functions(key, True)
            truth = {v for v in starts if v and v in text} | {v for _, v, size in symbols if v and size and v not in listed} | {v for s, v, _ in symbols if s in linker}
            with open(os.path.join(answers, relative + ".json")) as f:
                found = {"DomainRE": set(json.load(f)["starts"])}
            for tool in TOOLS:
                stored = os.path.join(folder + "_strip", f"Block{tool}_{n}.strip.pb")
                if not os.path.exists(stored):
                    continue
                raw = [v for v in functions(stored)[0] if v]
                base = BASE.get(tool, 0) if shared else 0
                if tool == "Ghidra" and shared and raw and sum(v - base not in text for v in raw) > 0.8 * len(raw):
                    base = 0x10000
                found[tool] = {(v - base) - (v - base) % (2 if tool == "Angr" else 1) for v in raw}
            ours = {v for v in found["DomainRE"] if v in text}
            for tool, got in found.items():
                got = {v for v in got if v in text}
                row = total.setdefault(tool, [0] * 7)
                for i, v in enumerate((1, len(got & truth), len(got - truth), len(truth - got), len(ours & truth), len(ours - truth), len(truth - ours))):
                    row[i] += v
    print("tool      programs    right    wrong   missed       F1   DomainRE on the same programs")
    for tool, (programs, t, f, m, a, b, c) in total.items():
        print(f"{tool:9} {programs:8} {t:8} {f:8} {m:8} {200 * t / (2 * t + f + m):8.3f}   {200 * a / (2 * a + b + c):.3f}")


if __name__ == "__main__":
    main()
