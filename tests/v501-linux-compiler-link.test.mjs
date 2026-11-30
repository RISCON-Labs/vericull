// tests/v501-linux-compiler-link.test.mjs - v5.0.1: a compiler link that leaves the Linux sandbox roots is resolved first
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
// On Debian and Ubuntu /usr/bin/clang links through /etc/alternatives, which the bubblewrap sandbox does not bind
// (docs/audit/phase18-linux-witness-appendix.md). vericull.semantic.resolve_sandbox_executable is exercised here on a
// link chain built in a temporary directory with the platform patched to "linux", so the test runs on every host.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

const SITE = fileURLToPath(new URL("..", import.meta.url));

test("v5.0.1 resolve_sandbox_executable: resolves a link that leaves the bound roots, and nothing else", () => {
  const code = `
import json, os, sys, tempfile
sys.path.insert(0, ${JSON.stringify(SITE)})
from unittest import mock
from vericull import semantic as SEM
res = {}
with tempfile.TemporaryDirectory() as td:
    td = os.path.realpath(td)
    usr, etc = os.path.join(td, "usr"), os.path.join(td, "etc")
    os.makedirs(os.path.join(usr, "bin")); os.makedirs(os.path.join(usr, "lib", "llvm", "bin")); os.makedirs(os.path.join(etc, "alternatives"))
    real = os.path.join(usr, "lib", "llvm", "bin", "clang")
    with open(real, "w") as fh: fh.write("#!/bin/sh\\n")
    os.chmod(real, 0o755)
    os.symlink("../lib/llvm/bin/clang", os.path.join(usr, "bin", "clang-18"))                    # stays inside the roots
    os.symlink(os.path.join(usr, "bin", "clang-18"), os.path.join(etc, "alternatives", "clang"))
    os.symlink(os.path.join(etc, "alternatives", "clang"), os.path.join(usr, "bin", "clang"))      # leaves the roots
    outside = os.path.join(etc, "tool")
    with open(outside, "w") as fh: fh.write("#!/bin/sh\\n")
    os.chmod(outside, 0o755)
    os.symlink(outside, os.path.join(usr, "bin", "tool"))                                          # real file outside the roots
    os.symlink(os.path.join(etc, "missing"), os.path.join(usr, "bin", "gone"))                      # dangling
    roots = (usr,)
    R = SEM.resolve_sandbox_executable
    with mock.patch.object(SEM.sys, "platform", "linux"):
        res["leaving_link_resolved"] = R(os.path.join(usr, "bin", "clang"), roots) == real
        res["inside_link_kept"] = R(os.path.join(usr, "bin", "clang-18"), roots) == os.path.join(usr, "bin", "clang-18")
        res["plain_file_kept"] = R(real, roots) == real
        res["outside_target_kept"] = R(os.path.join(usr, "bin", "tool"), roots) == os.path.join(usr, "bin", "tool")
        res["dangling_kept"] = R(os.path.join(usr, "bin", "gone"), roots) == os.path.join(usr, "bin", "gone")
        res["relative_kept"] = R("clang", roots) == "clang"
    with mock.patch.object(SEM.sys, "platform", "darwin"):
        res["darwin_kept"] = R(os.path.join(usr, "bin", "clang"), roots) == os.path.join(usr, "bin", "clang")
print(json.dumps(res))
`;
  const done = spawnSync("python3", ["-I", "-B", "-c", code], { cwd: SITE, encoding: "utf8" });
  assert.equal(done.status, 0, done.stderr);
  const res = JSON.parse(done.stdout);
  assert.deepEqual(res, { leaving_link_resolved: true, inside_link_kept: true, plain_file_kept: true, outside_target_kept: true,
    dangling_kept: true, relative_kept: true, darwin_kept: true });
});
