#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Score function starts against the answer files that come with the FunProbe benchmark, by its own rule.

usage: python3 score.py <bench folder> <answers folder>

The rule is the one in the benchmark's tools/scripts_wo_spec/show_res.py: an answer inside .plt, .plt.sec, .init or .fini
is not counted. One difference: a program that failed counts as all of its functions missed; the benchmark leaves it out.
"""
import json
import os
import struct
import sys

SKIP = (".plt", ".plt.sec", ".init", ".fini")


def sections(path):
    with open(path, "rb") as f:
        b = f.read()
    offset = struct.unpack_from("<Q", b, 40)[0]
    size, count, names = struct.unpack_from("<HHH", b, 58)
    heads = [struct.unpack_from("<IIQQQQ", b, offset + i * size) for i in range(count)]
    text = heads[names][4]
    return {b[text + h[0]:b.index(b"\0", text + h[0])].decode(): (h[3], h[3] + h[5]) for h in heads}


def main():
    bench, answers = sys.argv[1:3]
    root, total = os.path.join(bench, "gt"), {}
    for folder, _, names in os.walk(root):
        relative = os.path.relpath(folder, root)
        parts = relative.split(os.sep)
        if "aarch64" not in parts:
            continue
        for name in names:
            with open(os.path.join(folder, name)) as f:
                truth = {int(x, 16) for x in f.read().split()}
            with open(os.path.join(answers, relative, name + ".json")) as f:
                found = set(json.load(f)["starts"])
            where = sections(os.path.join(bench, "stripbin", relative, name))
            skip = [where[s] for s in SKIP if s in where]
            found = {s for s in found if not any(low <= s < high for low, high in skip)}
            for key in ("all", parts[2], parts[0], parts[4]):
                c = total.setdefault(key, [0, 0, 0, 0])
                for i, n in enumerate((1, len(found & truth), len(found - truth), len(truth - found))):
                    c[i] += n
    for key, (programs, right, wrong, missed) in total.items():
        print(f"{key:10}{programs:6} programs  right {right:9,}  wrong {wrong:5}  missed {missed:5}  F1 {200 * right / (2 * right + wrong + missed):.4f}")


if __name__ == "__main__":
    main()
