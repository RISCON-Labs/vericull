#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Shared negative-control TAP runner and clean-room skip-contract enforcer.

Used by both `Makefile` (`make verify-all`) and `.github/workflows/ci.yml` so the local
release gate and hosted CI enforce the identical TAP count and skip-identity contract:
  - Public clean-room checkout (private pre-commit object absent): exactly 31 total,
    30 pass, 0 fail, 1 skip, and the sole skip MUST be NC-21b (`commit_object_absent_cleanroom`).
  - Private checkout with full git history (pre-commit object present): exactly 31 total,
    31 pass, 0 fail, 0 skip.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
P7_PRECOMMIT_SHA = "3b93bd779413b7c90e57c0d6df4218455128545a"
EXPECTED_NC_IDS: tuple[str, ...] = (
    "NC-1", "NC-2", "NC-3", "NC-4", "NC-5", "NC-6", "NC-7", "NC-8", "NC-9", "NC-10",
    "NC-11", "NC-12", "NC-13", "NC-14", "NC-15", "NC-16", "NC-17", "NC-18", "NC-19", "NC-20",
    "NC-21a", "NC-21b", "NC-22", "NC-23", "NC-24", "NC-25", "NC-26", "NC-27", "NC-28", "NC-29",
    "NC-29b",
)
PLAN_RE = re.compile(r"^1\.\.(\d+)\s*$")
TOP_RESULT_RE = re.compile(
    r"^(?P<status>ok|not ok)\s+(?P<num>\d+)\s+-\s+(?P<name>[^#]+?)(?:\s+#\s*(?P<dir>SKIP|TODO)(?:\s+(?P<reason>.*))?)?\s*$"
)
COUNTER_RE = re.compile(r"^#\s+(tests|pass|fail|skipped|cancelled|todo)\s+(\d+)\s*$")


def validate_tap_output(txt: str, commit_state: str) -> tuple[bool, str, dict[str, int]]:
    """Parse TAP output and enforce plan 1..31, exact 31-control roster, zero bailouts,
    terminal summary counters (strictly after all 31 results), and strict NC-21b skip-reason binding."""
    lines = txt.splitlines()
    plans: list[int] = []
    results: list[tuple[str, int, str, str | None, str]] = []
    counter_seen: dict[str, list[int]] = {"tests": [], "pass": [], "fail": [], "skipped": [], "cancelled": [], "todo": []}
    counter_lines: list[tuple[int, str]] = []
    last_result_idx = -1

    for idx, ln in enumerate(lines):
        if ln.strip().startswith("Bail out!"):
            return False, f"TAP bailout detected: {ln!r}", {"total": -1, "pass": -1, "fail": -1, "skipped": -1}
        mp = PLAN_RE.match(ln)
        if mp:
            plans.append(int(mp.group(1)))
            continue
        mc = COUNTER_RE.match(ln)
        if mc:
            counter_seen[mc.group(1)].append(int(mc.group(2)))
            counter_lines.append((idx, mc.group(1)))
            continue
        if ln.startswith("ok ") or ln.startswith("not ok "):
            mr = TOP_RESULT_RE.match(ln)
            if not mr:
                return False, f"malformed top-level TAP result line: {ln!r}", {"total": -1, "pass": -1, "fail": -1, "skipped": -1}
            last_result_idx = idx
            results.append((
                mr.group("status"),
                int(mr.group("num")),
                mr.group("name").strip(),
                mr.group("dir"),
                (mr.group("reason") or "").strip(),
            ))
        elif "# SKIP" in ln:
            return False, f"non-top-level or malformed SKIP line: {ln!r}", {"total": -1, "pass": -1, "fail": -1, "skipped": -1}

    def single_count(key: str) -> int:
        vals = counter_seen[key]
        return vals[0] if len(vals) == 1 else -1

    total = single_count("tests")
    passed = single_count("pass")
    failed = single_count("fail")
    skipped = single_count("skipped")
    counts = {"total": total, "pass": passed, "fail": failed, "skipped": skipped}

    for k in ("tests", "pass", "fail", "skipped"):
        if len(counter_seen[k]) != 1:
            return False, f"expected exactly 1 '# {k}' counter line, got {len(counter_seen[k])}", counts
    for k in ("cancelled", "todo"):
        if len(counter_seen[k]) > 1 or any(v != 0 for v in counter_seen[k]):
            return False, f"unexpected '# {k}' counter values: {counter_seen[k]}", counts

    if plans != [len(EXPECTED_NC_IDS)]:
        return False, f"expected single TAP plan '1..{len(EXPECTED_NC_IDS)}', got {plans}", counts
    if len(results) != len(EXPECTED_NC_IDS):
        return False, f"expected {len(EXPECTED_NC_IDS)} top-level TAP result lines, got {len(results)}", counts
    for c_idx, c_key in counter_lines:
        if c_idx <= last_result_idx:
            return False, f"non-terminal summary counter '# {c_key}' appeared before final TAP result line", counts

    seen_nums: set[int] = set()
    seen_ids: set[str] = set()
    parsed_skips: list[tuple[str, str]] = []
    parsed_pass = 0
    for status, num, name, directive, reason in results:
        if status != "ok":
            return False, f"non-ok top-level result #{num}: {name!r}", counts
        if num in seen_nums or num < 1 or num > len(EXPECTED_NC_IDS):
            return False, f"invalid or duplicate TAP test number {num}", counts
        seen_nums.add(num)
        cid = name.split()[0] if name else ""
        if cid not in EXPECTED_NC_IDS:
            return False, f"unexpected control ID {cid!r} in result #{num}: {name!r}", counts
        if cid in seen_ids:
            return False, f"duplicate control ID {cid!r} in TAP output", counts
        seen_ids.add(cid)
        if directive == "TODO":
            return False, f"unexpected TODO directive on {cid}", counts
        if directive == "SKIP":
            parsed_skips.append((cid, reason))
        else:
            parsed_pass += 1

    if seen_ids != set(EXPECTED_NC_IDS):
        missing = sorted(set(EXPECTED_NC_IDS) - seen_ids)
        return False, f"missing expected controls in TAP output: {missing}", counts
    if total != len(EXPECTED_NC_IDS) or failed != 0 or passed != parsed_pass or skipped != len(parsed_skips):
        return False, (
            f"TAP summary counters ({total}/{passed}/{failed}/{skipped}) disagree with parsed results "
            f"({len(results)}/{parsed_pass}/0/{len(parsed_skips)})"
        ), counts

    if commit_state == "present":
        if passed != len(EXPECTED_NC_IDS) or skipped != 0 or parsed_skips:
            return False, f"expected 31/31/0/0 (private history), got {total}/{passed}/{failed}/{skipped}", counts
        return True, "ok", counts

    if passed != len(EXPECTED_NC_IDS) - 1 or skipped != 1 or len(parsed_skips) != 1:
        return False, f"expected 31/30/0/1 (clean-room), got {total}/{passed}/{failed}/{skipped}", counts
    skip_id, reason = parsed_skips[0]
    if skip_id != "NC-21b":
        return False, f"wrong skipped test identity: got {skip_id!r}, expected 'NC-21b'", counts
    reason_code = reason.split(":", 1)[0].strip()
    if reason_code != "commit_object_absent_cleanroom":
        return False, f"unexpected NC-21b SKIP reason code: {reason!r}", counts
    return True, "ok", counts


def _make_full_tap(*, skip_id: str | None = None, skip_reason: str = "", replace_id: tuple[str, str] | None = None) -> str:
    lines = ["TAP version 13"]
    for idx, cid in enumerate(EXPECTED_NC_IDS, start=1):
        use_id = replace_id[1] if (replace_id and cid == replace_id[0]) else cid
        suffix = f" # SKIP {skip_reason}" if (skip_id is not None and cid == skip_id) else ""
        lines.append(f"ok {idx} - {use_id} [fixture]{suffix}")
    skipped = 1 if skip_id is not None else 0
    passed = len(EXPECTED_NC_IDS) - skipped
    lines.extend([
        f"1..{len(EXPECTED_NC_IDS)}",
        f"# tests {len(EXPECTED_NC_IDS)}",
        f"# pass {passed}",
        "# fail 0",
        f"# skipped {skipped}",
    ])
    return "\n".join(lines) + "\n"


def run_self_test() -> int:
    valid_absent = _make_full_tap(skip_id="NC-21b", skip_reason="commit_object_absent_cleanroom: absent")
    ok_a, msg_a, _ = validate_tap_output(valid_absent, "absent")

    valid_present = _make_full_tap()
    ok_p, msg_p, _ = validate_tap_output(valid_present, "present")

    abbrev_absent = (
        "ok 22 - NC-21b [PHASE 7 GIT-PRECOMMIT] desc # SKIP commit_object_absent_cleanroom: absent\n"
        "# tests 31\n# pass 30\n# fail 0\n# skipped 1\n"
    )
    ok_ab1, msg_ab1, _ = validate_tap_output(abbrev_absent, "absent")

    abbrev_present = "# tests 31\n# pass 31\n# fail 0\n# skipped 0\n"
    ok_ab2, msg_ab2, _ = validate_tap_output(abbrev_present, "present")

    dup_roster = _make_full_tap(replace_id=("NC-2", "NC-1"))
    ok_dup, msg_dup, _ = validate_tap_output(dup_roster, "present")

    spoof_wrong_test = _make_full_tap(skip_id="NC-1", skip_reason="NC-21b commit_object_absent_cleanroom")
    ok_s1, msg_s1, _ = validate_tap_output(spoof_wrong_test, "absent")

    spoof_wrong_reason = _make_full_tap(skip_id="NC-21b", skip_reason="other_prefix commit_object_absent_cleanroom")
    ok_s2, msg_s2, _ = validate_tap_output(spoof_wrong_reason, "absent")

    spoof_suffix_reason = _make_full_tap(skip_id="NC-21b", skip_reason="commit_object_absent_cleanroom_spoof: detail")
    ok_s3, msg_s3, _ = validate_tap_output(spoof_suffix_reason, "absent")

    not_ok_tap = valid_present.replace("ok 1 - NC-1", "not ok 1 - NC-1", 1)
    ok_nok, msg_nok, _ = validate_tap_output(not_ok_tap, "present")

    todo_tap = valid_present.replace("ok 1 - NC-1 [fixture]", "ok 1 - NC-1 [fixture] # TODO later", 1)
    ok_todo, msg_todo, _ = validate_tap_output(todo_tap, "present")

    wrong_plan = valid_present.replace(f"1..{len(EXPECTED_NC_IDS)}", "1..30", 1)
    ok_plan, msg_plan, _ = validate_tap_output(wrong_plan, "present")

    bailout_tap = valid_present + "Bail out! fatal test harness abort\n"
    ok_bail, msg_bail, _ = validate_tap_output(bailout_tap, "present")

    leading_counter_tap = (
        "TAP version 13\n# tests 31\n# pass 31\n# fail 0\n# skipped 0\n"
        + "\n".join(ln for ln in valid_present.splitlines() if not ln.startswith("# ") and ln != "TAP version 13")
        + "\n"
    )
    ok_lead, msg_lead, _ = validate_tap_output(leading_counter_tap, "present")

    import io as _io_tap
    from contextlib import redirect_stderr as _redir_err

    cur_euid = getattr(os, "geteuid", None)
    default_ok, default_msg = _check_non_root_for_suite()
    default_matches = (
        (default_ok == (cur_euid() != 0))
        if callable(cur_euid)
        else (not default_ok and "os.geteuid unavailable" in default_msg)
    )

    # Verify fail-closed behavior when os.geteuid is unavailable:
    orig_geteuid = getattr(os, "geteuid", None)
    had_geteuid = hasattr(os, "geteuid")
    try:
        os.geteuid = None  # type: ignore[assignment]
        miss_ok, miss_msg = _check_non_root_for_suite()
    finally:
        if had_geteuid:
            os.geteuid = orig_geteuid  # type: ignore[assignment]
        elif hasattr(os, "geteuid"):
            delattr(os, "geteuid")

    # Verify real main([]) entry point fails closed when effective UID == 0 BEFORE probing git or running node:
    probe_calls = 0
    subproc_calls = 0
    orig_probe = globals()["_probe_p7_commit"]
    orig_run = subprocess.run

    def _spy_probe(*_a, **_kw):
        nonlocal probe_calls
        probe_calls += 1
        return "absent"

    def _spy_run(*_a, **_kw):
        nonlocal subproc_calls
        subproc_calls += 1
        raise AssertionError("subprocess.run must not be called for UID 0")

    uid0_stderr_buf = _io_tap.StringIO()
    try:
        os.geteuid = lambda: 0  # type: ignore[assignment]
        globals()["_probe_p7_commit"] = _spy_probe
        subprocess.run = _spy_run  # type: ignore[assignment]
        with _redir_err(uid0_stderr_buf):
            main_uid0_rc = main([])
    finally:
        if had_geteuid:
            os.geteuid = orig_geteuid  # type: ignore[assignment]
        elif hasattr(os, "geteuid"):
            delattr(os, "geteuid")
        globals()["_probe_p7_commit"] = orig_probe
        subprocess.run = orig_run  # type: ignore[assignment]
    main_uid0_err = uid0_stderr_buf.getvalue().strip()

    self_test_checks = [
        (ok_a, "valid_absent", msg_a),
        (ok_p, "valid_present", msg_p),
        (not ok_ab1, "abbrev_absent", msg_ab1),
        (not ok_ab2, "abbrev_present", msg_ab2),
        (not ok_dup and "duplicate control ID" in msg_dup, "dup_roster", msg_dup),
        (not ok_s1 and "wrong skipped test identity" in msg_s1, "spoof_wrong_test", msg_s1),
        (not ok_s2 and "unexpected NC-21b SKIP reason code" in msg_s2, "spoof_wrong_reason", msg_s2),
        (not ok_s3 and "unexpected NC-21b SKIP reason code" in msg_s3, "spoof_suffix_reason", msg_s3),
        (not ok_nok and "non-ok top-level result" in msg_nok, "not_ok_tap", msg_nok),
        (not ok_todo and "unexpected TODO directive" in msg_todo, "todo_tap", msg_todo),
        (not ok_plan and "expected single TAP plan" in msg_plan, "wrong_plan", msg_plan),
        (not ok_bail and "TAP bailout detected" in msg_bail, "bailout_tap", msg_bail),
        (not ok_lead and "non-terminal summary counter" in msg_lead, "leading_counter_tap", msg_lead),
        (not _check_non_root_for_suite(0)[0] and "UID 0" in _check_non_root_for_suite(0)[1], "uid0_rejected", _check_non_root_for_suite(0)[1]),
        (_check_non_root_for_suite(501)[0], "non_root_accepted", _check_non_root_for_suite(501)[1]),
        (default_matches, "default_euid_matches_os", default_msg),
        (not miss_ok and "os.geteuid unavailable" in miss_msg, "missing_geteuid_fails_closed", miss_msg),
        (
            main_uid0_rc == 1 and "UID 0" in main_uid0_err and probe_calls == 0 and subproc_calls == 0,
            "main_uid0_blocks_before_subprocess",
            f"rc={main_uid0_rc} probe_calls={probe_calls} subproc_calls={subproc_calls} stderr={main_uid0_err!r}",
        ),
    ]
    passed_checks = sum(1 for passed, _, _ in self_test_checks if passed)
    if passed_checks != len(self_test_checks):
        for passed, name, detail in self_test_checks:
            if not passed:
                print(f"FAIL self-test {name}: {detail}", file=sys.stderr)
        print(f"CHECK_NC_TAP_SELF_TEST FAIL ({passed_checks}/{len(self_test_checks)})", file=sys.stderr)
        return 1
    print(f"CHECK_NC_TAP_SELF_TEST ok ({passed_checks}/{len(self_test_checks)})")
    return 0


def _probe_p7_commit(root: Path) -> str:
    if not (root / ".git").exists():
        return "absent"
    res = subprocess.run(
        ["git", "cat-file", "--batch-check=%(objecttype)"],
        input=f"{P7_PRECOMMIT_SHA}\n",
        cwd=root,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git cat-file failed (rc={res.returncode}): {res.stderr.strip()}")
    line = res.stdout.strip()
    if line == "commit":
        return "present"
    if line == f"{P7_PRECOMMIT_SHA} missing":
        return "absent"
    raise RuntimeError(f"unexpected git cat-file response: {line!r}")


def _check_non_root_for_suite(euid: int | None = None) -> tuple[bool, str]:
    """Fail closed when running the negative-control suite as UID 0 (or when effective UID
    cannot be determined) so the unreadable-directory hygiene control inside NC-29b can never
    be bypassed."""
    if euid is None:
        geteuid_fn = getattr(os, "geteuid", None)
        if not callable(geteuid_fn):
            return (
                False,
                "cannot determine effective UID (os.geteuid unavailable; refusing fail-closed)",
            )
        euid = geteuid_fn()
    if euid == 0:
        return (
            False,
            "refusing to run release negative-control suite as UID 0 "
            "(unreadable-directory hygiene control requires non-root execution)",
        )
    return True, "ok"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run negative-control TAP suite and enforce skip contract")
    ap.add_argument(
        "--expect-state",
        choices=("auto", "absent", "present"),
        default="auto",
        help="Require pre-commit object state ('absent' for public release CI, 'present' for private CI, 'auto' for local runs)",
    )
    ap.add_argument("--self-test", action="store_true", help="Run TAP parser negative-control self-test")
    args = ap.parse_args(argv)
    if args.self_test:
        return run_self_test()
    nr_ok, nr_msg = _check_non_root_for_suite()
    if not nr_ok:
        print(f"FAIL: {nr_msg}", file=sys.stderr)
        return 1
    commit_state = _probe_p7_commit(ROOT)
    if args.expect_state != "auto" and commit_state != args.expect_state:
        print(
            f"FAIL: pre-commit object state is {commit_state!r}, expected {args.expect_state!r} (refusing to launch suite)",
            file=sys.stderr,
        )
        return 1
    proc = subprocess.run(
        ["node", "--test", "--test-reporter=tap", "tests/negative-controls.test.mjs"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    sys.stdout.write(proc.stdout)
    if proc.stderr:
        sys.stderr.write(proc.stderr)
    if proc.returncode != 0:
        print(f"FAIL: node --test exited {proc.returncode}", file=sys.stderr)
        return proc.returncode

    ok, msg, counts = validate_tap_output(proc.stdout, commit_state)
    print(
        f"NC_SUMMARY state={commit_state} total={counts['total']} pass={counts['pass']} "
        f"fail={counts['fail']} skipped={counts['skipped']}"
    )
    if not ok:
        print(f"FAIL: {msg}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
