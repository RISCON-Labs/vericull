# Phase 18 execution witness on hosted Linux

The published Phase 18 witness run used macOS Seatbelt. On Linux the witness launcher uses bubblewrap. The CI job "Linux exec-witness probe" runs the Phase 18 regression suite (`tests/p18-semantic-witness.test.mjs`) on a GitHub-hosted `ubuntu-24.04` runner and uploads what it observed. The job is not a gate. Its result does not change whether the workflow passes.

This appendix reproduces the uploaded observations without editing. A failing observation stays in this file. Every run uploads its own observations as the `phase18-linux-witness` artifact.

Summary of the first hosted runs (2026-11-28): the Phase 18 suite does not pass on hosted Linux. The published witness evidence is a macOS result.

| Observation | Runner state | Isolation probe | Suite result |
| --- | --- | --- | --- |
| 1 | as provided | refused, no bubblewrap | 1 of 44 passed |
| 2 | bubblewrap installed, user namespaces allowed | verified | 1 of 44 passed |
| 3 | observation 2 plus `/usr/bin/clang` linked to its real file | verified | 32 of 44 passed |

## Observation 1: runner as provided

bubblewrap is not installed on the image, and the image blocks unprivileged user namespaces. The launcher refused to run without confinement.

```json
{
  "bubblewrap": {
    "exit_code": null,
    "installed": false,
    "output": null
  },
  "isolation": {
    "error": "WITNESS_E_SANDBOX: SEMANTIC_E_SANDBOX: Linux requires bwrap (bubblewrap) for read/write/network confinement",
    "sandbox_backend": null,
    "selected_backend": null,
    "verified": false
  },
  "native_build_exit_code": 0,
  "suite": {
    "exit_code": 1,
    "path": "tests/p18-semantic-witness.test.mjs",
    "summary": [
      "# tests 44",
      "# suites 0",
      "# pass 1",
      "# fail 43",
      "# cancelled 0",
      "# skipped 0",
      "# todo 0",
      "# duration_ms 5996.484686"
    ],
    "timed_out": false
  },
  "user_namespace": {
    "available": false,
    "exit_code": 1,
    "installed": true,
    "output": "unshare: write failed /proc/self/uid_map: Operation not permitted"
  }
}
```

What this shows: on a stock hosted Ubuntu 24.04 runner the witness launcher fails closed. It does not fall back to an unconfined run.

## Observation 2: bubblewrap installed, user namespaces allowed

The job installs bubblewrap and sets `kernel.apparmor_restrict_unprivileged_userns=0`. The isolation probe then verifies: network, read, write, signal, host path and DNS access are all denied inside the sandbox. The suite result does not change.

```json
{
  "bubblewrap": {
    "exit_code": 0,
    "installed": true,
    "output": "bubblewrap 0.9.0"
  },
  "isolation": {
    "probe_signal": "NET_LINUX_DENIED:111|READ_DENIED:2|WRITE_DENIED:2|SIG_DENIED:3|HOST_PATH_DENIED:2|DNS_DENIED:-3",
    "sandbox_backend": "linux_bwrap_zero_egress_confined",
    "selected_backend": "linux_bwrap_zero_egress_confined",
    "verified": true
  },
  "native_build_exit_code": 0,
  "suite": {
    "exit_code": 1,
    "path": "tests/p18-semantic-witness.test.mjs",
    "summary": [
      "# tests 44",
      "# suites 0",
      "# pass 1",
      "# fail 43",
      "# cancelled 0",
      "# skipped 0",
      "# todo 0",
      "# duration_ms 4410.280614"
    ],
    "timed_out": false
  },
  "user_namespace": {
    "available": true,
    "exit_code": 0,
    "installed": true,
    "output": ""
  }
}
```

The cause was read from the test output of a diagnostic run. The sandbox mounts `/usr`, `/lib`, `/lib64`, `/bin` and `/sbin` read-only. On this image `/usr/bin/clang` is a link to `/etc/alternatives/clang`, and `/etc` is not mounted. The analyzer starts `/usr/bin/clang` inside the sandbox and the launch fails with `execvp /usr/bin/clang: No such file or directory`.

## Observation 3: compiler link resolved

The job replaces `/usr/bin/clang` with a link to the real compiler under `/usr` and runs the suite a third time. In the first diagnostic run 32 of 44 tests passed and 12 failed. One failure is a compiler launch that exceeded the analyzer's 5-second subprocess budget on the hosted runner. The other eleven are assertion failures that have not been classified yet. The uploaded observation for this step is `phase18-linux-witness-clang.json` in the run artifact.

## What remains

- The analyzer resolves the compiler path in `vericull/semantic.py`, which is bound by the signed v5 Merkle dossier. Changing it requires a new signed release. The next signed release will resolve the link before entering the sandbox.
- The twelve remaining failures in observation 3 are open. They will be classified and fixed or documented in the next signed release.
