# SPDX-License-Identifier: MIT OR Apache-2.0
"""Read Node TAP results without retaining assertions, test bodies or host paths."""

import json
import re
import sys
from pathlib import Path


COUNTER = re.compile(r"# (tests|suites|pass|fail|cancelled|skipped|todo) ([0-9]{1,9})")
DURATION = re.compile(r"# duration_ms [0-9]{1,12}(?:\.[0-9]{1,9})?")
POINT = re.compile(r"(ok|not ok) ([1-9][0-9]{0,8})(?= - | #|$)")
NESTED_POINT = re.compile(r"(?: {4})+(?:ok|not ok) [1-9][0-9]{0,8}(?= - | #|$)")
PLAN = re.compile(r"1\.\.([0-9]{1,9})(?: #.*)?")
NODE_FAILURE = re.compile(r"  failureType: ['\"]?(testCodeFailure|hookFailed|cancelledByParent|"
                          r"testTimeoutFailure|subtestsFailed|testAborted|uncaughtException|"
                          r"unhandledRejection)['\"]?")
SKIP_OR_TODO = re.compile(r" # (?:SKIP|TODO)\b", re.IGNORECASE)
OUTCOMES = ("pass", "fail", "cancelled", "skipped", "todo")


def counters(summary):
    values = {}
    if not isinstance(summary, list):
        return None
    for line in summary:
        match = COUNTER.fullmatch(line) if isinstance(line, str) else None
        if match:
            name, value = match.groups()
            if name in values:
                return None
            values[name] = int(value)
    if not {"tests", *OUTCOMES}.issubset(values):
        return None
    if values["tests"] != sum(values[name] for name in OUTCOMES):
        return None
    return values


def collect_tap(lines):
    summary = []
    failures = []
    seen_plan = None
    points = 0
    nested_points = 0
    valid = True
    pending = None
    diagnostics = False
    for line in lines:
        line = line.rstrip("\r\n")
        if COUNTER.fullmatch(line) or DURATION.fullmatch(line):
            # Eight summary rows are emitted by Node. Never grow on repeated input.
            if len(summary) < 8:
                summary.append(line)
            else:
                valid = False
            continue
        match = POINT.match(line)
        if match:
            points += 1
            number = int(match[2])
            valid = valid and number == points
            pending = None
            diagnostics = False
            if match[1] == "not ok" and not SKIP_OR_TODO.search(line[match.end():]):
                if len(failures) < 1024:
                    pending = {"number": number, "failure_type": None}
                    failures.append(pending)
                else:
                    valid = False
            continue
        if NESTED_POINT.match(line):
            nested_points += 1
            continue
        plan = PLAN.fullmatch(line)
        if plan:
            valid = valid and seen_plan is None
            seen_plan = int(plan[1])
            pending = None
        if line.startswith("Bail out!"):
            valid = False
        if pending is not None:
            if line == "  ...":
                pending = None
            elif line == "  ---":
                diagnostics = True
            elif diagnostics:
                kind = NODE_FAILURE.fullmatch(line)
                if kind:
                    pending["failure_type"] = kind[1]
    counts = counters(summary)
    complete = bool(valid and points > 0 and points == seen_plan and counts and
                    counts["tests"] + counts.get("suites", 0) == points + nested_points)
    return {"summary": summary, "tap_complete": complete, "failed_top_level": failures}


def observation_status(report):
    """Read both archived summary-only and new receipts. Missing evidence fails closed."""
    if not isinstance(report, dict):
        return "INCOMPLETE"
    suite = report.get("suite")
    isolation = report.get("isolation")
    if not isinstance(suite, dict) or not isinstance(isolation, dict):
        return "INCOMPLETE"
    build, code = report.get("native_build_exit_code"), suite.get("exit_code")
    isolated, timeout = isolation.get("verified"), suite.get("timed_out")
    counts = counters(suite.get("summary"))
    if (type(build) is not int or type(code) is not int or type(isolated) is not bool
            or type(timeout) is not bool or counts is None):
        return "INCOMPLETE"
    if build or code or not isolated or timeout or counts["fail"] or counts["cancelled"]:
        return "FAIL"
    if (suite.get("tap_complete") is not True or not counts["tests"]
            or counts["tests"] != counts["pass"] or suite.get("failed_top_level") != []):
        return "INCOMPLETE"
    return "PASS"


if __name__ == "__main__":
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    status = observation_status(report)
    print(status)
    raise SystemExit({"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[status])
