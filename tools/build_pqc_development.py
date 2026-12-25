#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Write public/pqc/evidence/development-v073.json: scores of the improved scanner on benchmarks that were already open.
usage: build_pqc_development.py <summary.json with gt and bf> <summary.json with scanoss a and c>"""
import json, sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "public" / "pqc" / "evidence"
COMMIT = "3605f56558ee3f1b33d9ee1eab3af3c0147f13c6"


def main() -> None:
    small, large = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:3])
    first = json.loads((OUT / "external-v060.json").read_text(encoding="utf-8"))
    ours = {r["language"]: r for r in first["groundtruth_pqc"]["rows"] if r["tool"] == "pqc-inventory"}
    suite = first["scanoss_crypto_benchmark"]

    def row(old: dict, new: dict) -> dict:
        if old["tp"] + old["fn"] != new["tp"] + new["fn"]:
            raise SystemExit("the two scores count different answers")
        f1 = lambda r: 2 * r["tp"] / (2 * r["tp"] + r["fp"] + r["fn"])
        return {k: dict({n: r[n] for n in ("tp", "fp", "fn")}, f1=f1(r)) for k, r in (("v0.6.0_first_score", old), ("v0.7.3_after_improvement", new))}

    record = {
        "schema": "vericull.development-scores.v1",
        "engine": {"name": "pqc-inventory", "version": "0.7.3", "repository": "https://github.com/RISCON-Labs/pqc-inventory", "commit": COMMIT},
        "rule": "v0.7.3 was improved after the answer keys of these benchmarks had been opened. These are not first scores, do not show how it does on code it has not seen, and are not compared with other tools.",
        "definition": "v0.6.0 did not report certificates, protocols, key material or random draws. The new rules follow the annotation guide of SCANOSS, so part of the gain on its suites is a change of definition.",
        "cyclonedx_1_6_schema_errors_on_groundtruth_pqc": {"v0.6.0": 375, "v0.7.3": 0, "checker": "jsonschema 4.26.0"},
        "groundtruth_pqc_v0_24": {lang: row(ours[lang], small[f"gt {lang}"]) for lang in ("python", "java", "go", "c")},
        "scanoss_suite_c_files": row(suite["suite_c_files"]["pqc-inventory"], large["scanoss c all"]),
        "scanoss_suite_a": row(suite["suite_a"]["pqc-inventory"], large["scanoss a all"]),
        "holdout_a3_retired": dict(row({"tp": 472, "fp": 6, "fn": 63}, {"tp": 474, "fp": 19, "fn": 61}), note="Measured with v0.7.2, which detects the same. The added false reports are the parts of hybrid algorithms, which this ground truth counts as one item."),
    }
    text = json.dumps(record, indent=1, ensure_ascii=False) + "\n"
    if any(token in text for token in ("/Users/", "/Volumes/", "S-2026")):
        raise SystemExit("private path or receipt number in the public record")
    (OUT / "development-v073.json").write_text(text, encoding="utf-8")
    print("OK ", OUT / "development-v073.json", len(text), "bytes")


if __name__ == "__main__":
    main()
