// SPDX-License-Identifier: MIT OR Apache-2.0
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, rmSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const extended = new Set([
  "p18-semantic-witness.test.mjs",
  "p19-supply-chain-tee.test.mjs",
  "p20-family-gates.test.mjs",
]);

export function liveTestPaths(includeExtended = false) {
  const paths = readdirSync(new URL("../tests/", import.meta.url))
    .filter((name) => name.endsWith(".test.mjs") && name !== "negative-controls.test.mjs")
    .filter((name) => includeExtended || !extended.has(name))
    .sort()
    .map((name) => "tests/" + name);
  const baselineFiles = includeExtended ? 26 : 23;
  if (paths.length < baselineFiles) throw new Error(`Incomplete test suite: found ${paths.length} files, expected at least ${baselineFiles}`);
  return paths;
}

function run(command, args, env = process.env) {
  const result = spawnSync(command, args, { cwd: root, stdio: "inherit", env });
  if (result.error) console.error(result.error.message);
  return result.status ?? 1;
}

function main() {
  const includeExtended = process.argv[2] === "--v5";
  if (process.argv.length > (includeExtended ? 3 : 2)) throw new Error("Expected no arguments or --v5");
  const buildDir = new URL("../build/", import.meta.url);
  const hadBuildDir = existsSync(buildDir);
  const build = run("make", ["native"]);
  // Execute independent tests even when a prerequisite fails, retaining its exit status.
  const live = run(process.execPath, ["--test", "--test-concurrency=1", ...liveTestPaths(includeExtended)], {
    ...process.env, VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS: "1",
  });
  const clean = run("make", ["clean-test-output"]);
  if (!hadBuildDir) rmSync(buildDir, { recursive: true, force: true });
  if (includeExtended) return build || live || clean;
  const historical = run("python3", ["-I", "-B", "tools/v4_baseline_archive.py", "--",
    "python3", "-I", "-B", "tools/check_nc_tap.py", "--expect-state", "auto"]);
  console.log(`Public tests: native=${build} live=${live} clean=${clean} historical=${historical}`);
  return build || live || clean || historical;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  process.exitCode = main();
}
