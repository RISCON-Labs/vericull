#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Copy the first external scores of pqc-inventory v0.6.0 into public/pqc/evidence/.
usage: build_pqc_external.py <first_scores.json> <folder with ours-<language>.cdx.json>"""
import json, shutil, sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "public" / "pqc" / "evidence"
ENGINE = "bc8fbdeed24155782faa9803c94d9a92f1d1e40d"
KEEP = ("tp", "fp", "fn", "precision", "recall", "f1")


def main() -> None:
    d, raw = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")), Path(sys.argv[2])
    gt, suite, micro = d["groundtruth_pqc_v0_24"], d["scanoss_suite_c_files"], d["bfcbom_micro"]
    slim = lambda r: {k: r[k] for k in KEEP}
    a = d["scanoss_suite_a"]
    ours = [r for r in gt["rows"] if r["tool"] == "pqc-inventory"]
    record = {
        "schema": "vericull.external-scores.v1",
        "engine": {"name": "pqc-inventory", "version": "0.6.0", "repository": "https://github.com/RISCON-Labs/pqc-inventory", "commit": ENGINE},
        "rule": "The engine was frozen before its output was compared with any of these answer keys. Each benchmark was scored once, with its own scorer, and that score is the one shown.",
        "groundtruth_pqc": {
            "repository": "https://github.com/staraysiv/groundtruth-pqc", "release": "v0.24", "commit": gt["commit"], "scored_at": gt["first_score_at"],
            "scorer": "scoring.ingest and scoring.score, unchanged, 1 line of tolerance", "bootstrap": gt["bootstrap"],
            "other_tools": "Findings stored in the benchmark repository, scored again here. Every count equals the stored one.",
            "our_output": {lang: f"/pqc/evidence/groundtruth/ours-{lang}.cdx.json" for lang in ("python", "java", "go", "c")},
            "our_output_format": {
                "from": "The scanner writes the file and the line as one text and the algorithm family as a property. The files published here hold the same findings with the file and the line in separate fields and the family in algorithmFamily, the field the benchmark reads.",
                "without_the_family_field": {"python": {"tp": 51, "fp": 0, "fn": 17, "f1": 0.8571428571428571}, "java, go, c": "no change"},
            },
            "our_recall_by_case_type": {k: {"found": sum(r["categories"][k][0] for r in ours), "of": sum(r["categories"][k][0] + r["categories"][k][2] for r in ours)} for k in ("direct", "alias", "wrapper", "runtime-config")},
            "rows": [dict(tool=r["tool"], version=r["version"] or "0.6.0", language=r["language"], **slim(r), f1_ci95=r["f1_ci95"], our_lead_ci95=r["ours_minus_tool_ci95"]) for r in gt["rows"]],
        },
        "scanoss_crypto_benchmark": {
            "repository": "https://github.com/scanoss/crypto-benchmark", "commit": suite["commit"], "scored_at": suite["first_score_at"],
            "scorer": "cbench adapt and cbench score, unchanged, 0 lines of tolerance", "bootstrap": suite["bootstrap"], "tool_versions": suite["tool_versions"],
            "suite_c_files": {tool: dict(slim(r), repositories=r["entries"], f1_ci95=r["f1_ci95_by_entry"], our_lead_ci95=r["ref_minus_this_ci95"], by_asset_type={k: slim(v) for k, v in r["by_asset_type"].items()}) for tool, r in suite["results"].items()},
            "suite_a": {"pqc-inventory": slim(a["results"]["pqc-inventory"]), "published_by_the_benchmark": a["published_others"]},
        },
        "bf_cbom_micro": {
            "repository": "https://github.com/SEG-UNIBE/BF-CBOM", "commit": micro["commit"], "scored_at": micro["first_score_at"], "scorer": "analysis.normalize and analysis.groundtruth.score_records, unchanged",
            "pqc-inventory": {lang: {k: r[k] for k in ("calls", "strict", "decoys_hit", "decoys", "f1")} for lang, r in micro["ours"]["pqc-inventory"].items()},
            "other_tools_f1": {tool: {lang: r["f1"] for lang, r in rows.items()} for tool, rows in micro["tools"].items()},
        },
    }
    text = json.dumps(record, indent=1, ensure_ascii=False) + "\n"
    if any(token in text for token in ("/Users/", "/Volumes/", "S-2026")):
        raise SystemExit("private path or receipt number in the public record")
    (OUT / "groundtruth").mkdir(parents=True, exist_ok=True)
    (OUT / "external-v060.json").write_text(text, encoding="utf-8")
    for lang in ("python", "java", "go", "c"):
        shutil.copyfile(raw / f"ours-{lang}.cdx.json", OUT / "groundtruth" / f"ours-{lang}.cdx.json")
    print("OK ", OUT / "external-v060.json", len(text), "bytes")


if __name__ == "__main__":
    main()
