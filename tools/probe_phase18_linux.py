# SPDX-License-Identifier: MIT OR Apache-2.0
"""Record the existing Phase 18 regression suite and the live Linux confinement probe."""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUITE = "tests/p18-semantic-witness.test.mjs"
sys.path.insert(0, str(ROOT))

from vericull.exec_witness import WitnessError, verify_sandbox_zero_egress
from vericull.semantic import SemanticError, build_confined_sandbox_prefix


def tool_probe(command):
    if shutil.which(command[0]) is None:
        return {"installed": False, "exit_code": None, "output": None}
    result = subprocess.run(command, capture_output=True, text=True)
    return {"installed": True, "exit_code": result.returncode,
            "output": (result.stdout + result.stderr).strip()}


def check_isolation():
    try:
        observed = verify_sandbox_zero_egress()
    except (WitnessError, OSError) as exc:
        # A refused launcher cannot attest to an operational backend.
        try:
            _, selected = build_confined_sandbox_prefix(str(ROOT))
        except (SemanticError, OSError):
            selected = None
        error = exc.strerror if isinstance(exc, OSError) else str(exc)
        return {"verified": False, "selected_backend": selected, "sandbox_backend": None, "error": error}
    # Mach broker checks run only on macOS. Publish the actual Linux probe signals.
    return {"verified": True, "selected_backend": observed["sandbox_backend"], "sandbox_backend": observed["sandbox_backend"],
            "probe_signal": observed["probe_signal"]}


def main(output):
    if sys.platform != "linux":
        raise SystemExit("The Linux witness probe requires Linux.")
    report = {"bubblewrap": tool_probe(["bwrap", "--version"]),
              "user_namespace": tool_probe(["unshare", "--user", "--map-root-user", "true"]),
              "isolation": check_isolation()}
    namespace = report["user_namespace"]
    namespace["available"] = namespace["exit_code"] == 0 if namespace["installed"] else None
    print(json.dumps(report, sort_keys=True), flush=True)
    # Preserve the observation if a hosted job is interrupted before Node returns.
    report["suite"] = {"path": SUITE, "exit_code": None, "summary": None}
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report["native_build_exit_code"] = subprocess.run(["make", "native"], cwd=ROOT).returncode

    # TAP diagnostics can contain paths and fixture source. Retain Node's summary only.
    command = ["timeout", "--kill-after=30s", "45m", "node", "--test", "--test-reporter=tap", SUITE]
    with subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, errors="replace") as process:
        summary = [line.strip() for line in process.stdout if re.fullmatch(
            r"# (?:tests|suites|pass|fail|cancelled|skipped|todo|duration_ms) [\d.]+\s*", line)]
        code = process.wait()
    report["suite"] = {"path": SUITE, "exit_code": code, "summary": summary,
                       "timed_out": code == 124}
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{SUITE} exit={code}", *summary, sep="\n")
    return code or report["native_build_exit_code"] or int(not report["isolation"]["verified"])


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1])))
