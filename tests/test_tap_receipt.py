# SPDX-License-Identifier: MIT OR Apache-2.0
"""Regression cases for the passive Node TAP evidence reader."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from tap_receipt import collect_tap, observation_status


def footer(passed=1, failed=0, skipped=0, todo=0, cancelled=0):
    total = passed + failed + skipped + todo + cancelled
    return [f"1..{total}", f"# tests {total}", "# suites 0", f"# pass {passed}",
            f"# fail {failed}", f"# cancelled {cancelled}", f"# skipped {skipped}",
            f"# todo {todo}", "# duration_ms 0.25"]


def report(lines, code=0, build=0, isolated=True, timeout=False):
    return {"native_build_exit_code": build, "isolation": {"verified": isolated},
            "suite": {**collect_tap(lines), "exit_code": code, "timed_out": timeout}}


class TapReceiptTests(unittest.TestCase):
    def test_clean_run_and_crlf(self):
        lines = ["TAP version 13", "ok 1 - addition", *footer()]
        data = report([line + "\r\n" for line in lines])
        self.assertEqual(observation_status(data), "PASS")
        self.assertEqual(data["suite"]["summary"], footer()[1:])

    def test_failed_number_and_node_class_without_raw_output(self):
        lines = ["ok 1 - arithmetic", "not ok 2 - private example", "  ---",
                 "  failureType: 'testCodeFailure'", "  error: private value",
                 "  stack: /private/path", "  ...", *footer(1, 1)]
        data = report(lines, code=1)
        self.assertEqual(data["suite"]["failed_top_level"], [{"number": 2, "failure_type": "testCodeFailure"}])
        self.assertNotIn("private", json.dumps(data))
        self.assertEqual(observation_status(data), "FAIL")

    def test_unrecognised_class_is_never_echoed(self):
        data = report(["not ok 1 - case", "  ---", "  failureType: /untrusted/path",
                       "  ...", *footer(0, 1)], code=1)
        self.assertIsNone(data["suite"]["failed_top_level"][0]["failure_type"])
        self.assertNotIn("untrusted", json.dumps(data))

    def test_number_without_diagnostics_survives_interruption(self):
        data = report(["not ok 1 - arithmetic"])
        self.assertEqual(data["suite"]["failed_top_level"], [{"number": 1, "failure_type": None}])
        self.assertEqual(observation_status(data), "INCOMPLETE")

    def test_nested_comment_cannot_claim_runner_failure_class(self):
        data = report(["not ok 1 - case", "#   failureType: 'testCodeFailure'",
                       "  ---", "    failureType: 'hookFailed'", "  ...", *footer(0, 1)], 1)
        self.assertIsNone(data["suite"]["failed_top_level"][0]["failure_type"])

    def test_diagnostic_timeout_does_not_claim_process_timeout(self):
        data = report(["not ok 1 - clock", "  ---", "  failureType: 'testTimeoutFailure'",
                       "  ...", *footer(0, 1)], 1)
        self.assertEqual(data["suite"]["failed_top_level"][0]["failure_type"], "testTimeoutFailure")
        self.assertIs(data["suite"]["timed_out"], False)

    def test_duplicates_truncation_and_bailout_cannot_pass(self):
        for lines in (["ok 1", *footer(), "# pass 1"], ["ok 1", *footer()[1:]],
                      ["ok 2", *footer()], ["ok 1", *footer(), "Bail out!"],
                      ["ok 1", "ok 1", *footer(2)], ["ok 1", *footer()][:-2]):
            with self.subTest(lines=lines):
                self.assertEqual(observation_status(report(lines)), "INCOMPLETE")

    def test_no_cases_skipped_and_todo_cannot_pass(self):
        for lines in (footer(0), ["ok 1 - arithmetic # SKIP", *footer(0, skipped=1)],
                      ["not ok 1 - pending # TODO", *footer(0, todo=1)]):
            with self.subTest(lines=lines):
                data = report(lines)
                self.assertEqual(data["suite"]["failed_top_level"], [])
                self.assertEqual(observation_status(data), "INCOMPLETE")

    def test_reported_failure_wins_over_zero_process_exit(self):
        self.assertEqual(observation_status(report(["not ok 1", *footer(0, 1)])), "FAIL")

    def test_denominator_must_match_observed_results(self):
        data = report(["ok 1", "1..1", *footer(2)[1:]])
        self.assertEqual(observation_status(data), "INCOMPLETE")

    def test_nested_node_suite(self):
        lines = ["    ok 1 - one", "    ok 2 - two", "    1..2", "ok 1 - suite",
                 "1..1", "# tests 2", "# suites 1", *footer(2)[3:]]
        self.assertEqual(observation_status(report(lines)), "PASS")

    def test_infrastructure_failure_cannot_turn_green(self):
        for options in ({"isolated": False}, {"build": 2}, {"code": -15}, {"timeout": True, "code": 124}):
            with self.subTest(options=options):
                self.assertEqual(observation_status(report(["ok 1", *footer()], **options)), "FAIL")

    def test_historical_failure_without_invented_case_records(self):
        data = report(["ok 1", "not ok 2", *footer(1, 1)], code=1)
        del data["suite"]["tap_complete"], data["suite"]["failed_top_level"]
        self.assertEqual(observation_status(data), "FAIL")
        self.assertNotIn("failed_top_level", data["suite"])

    def test_partial_or_conflicting_evidence_does_not_pass(self):
        self.assertEqual(observation_status({"suite": {"exit_code": None}}), "INCOMPLETE")
        data = report(["ok 1", *footer()])
        data["suite"]["summary"][2] = "# pass 33"
        self.assertEqual(observation_status(data), "INCOMPLETE")


if __name__ == "__main__":
    unittest.main()
