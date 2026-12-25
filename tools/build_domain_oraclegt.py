#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Copy the first OracleGT score of DomainRE v0.7.0 into public/domainre/evidence/.
usage: build_domain_oraclegt.py <first_score_oraclegt.json> <first_score_oraclegt_300s.json>"""
import hashlib, json, sys
from pathlib import Path

PUB = Path(__file__).resolve().parent.parent / "public" / "domainre"
NAMES = {"domainre_v07": "DomainRE v0.7.0", "eh_frame_table": "The .eh_frame table, repeated as it stands", "Ghidra": "Ghidra", "Ninja": "Binary Ninja", "Ida": "IDA Pro", "Radare": "radare2", "Angr": "angr"}


def add(rows):
    t, f, n = (sum(r[k] for r in rows) for k in ("tp", "fp", "fn"))
    return {"tp": t, "fp": f, "fn": n, "f1": round(200 * t / (2 * t + f + n), 4)}


def main() -> None:
    d, early = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:3])
    scores = {}
    for key, name in NAMES.items():
        s = d["scores"][key]
        by = s["by"]["config"]
        scores[key] = {"name": name, "programs": s["programs"], "start": s["start"], "ci95": s["ci95"], "by_compiler": {c: add([v for k, v in by.items() if k.startswith(c + "_")]) for c in ("gcc", "clang")},
                       "symbol_table_rule": s["symbol_rule"]}
        if key != "domainre_v07":
            scores[key] |= {"domainre_v07_on_the_same_programs": s["ours_on_the_same_programs"], "domainre_lead_ci95": s["our_lead_ci95"]}
    ours = d["scores"]["domainre_v07"]
    record = {
        "schema": "vericull.domainre-external.v1",
        "engine": {"name": "DomainRE", "version": "0.7.0", "bundle_zip_sha256": hashlib.sha256((PUB / "evidence" / "engine-v070.zip").read_bytes()).hexdigest()},
        "scored_at": "2026-12-25T11:48:00+09:00",
        "rule": "The engine and the scoring rule were frozen before any of its output was compared with this answer key. The engine ran once, and the score is the first one.",
        "benchmark": {"name": "OracleGT", "url": "https://zenodo.org/records/6566082", "file": "arm_mips_dataset.tar.gz", "md5": "710d765d716336753ab7d94d31caf488", "license": "CC BY 4.0",
                      "authors": "Chengbin Pang, Ruotong Yu, Tiantai Zhang, Jun Xu, Bing Mao", "part": "every AArch64 program that has an answer file", "programs": d["programs"], "programs_without_an_answer_file": len(d["no_answer_file"]),
                      "functions": d["functions"], "input": "stripped here: every section that is not loaded was removed, and all loaded sections were compared with the original (1,269 of 1,269 the same)",
                      "scoring_rule": "the authors' compare/compareFuncsArmMips.py at commit 23679a5e4fa1; answers outside .text are not counted for any tool"},
        "scores": scores,
        "domainre_v07_by_program_group": {k: v for k, v in ours["by"]["group"].items()},
        "bootstrap": f"{d['units']} source programs drawn again 10,000 times, seed 20261225",
        "time_limit": {"seconds_per_program": 240, "programs_over_the_limit": ours["failed"], "all_built_with": "clang",
                       "how_counted": "every function of these programs counts as missed",
                       "correction": {"what": "The runner stopped programs at 300 seconds, not at the 240 seconds fixed in the rule. The first sum therefore counted three answers that came after 256 to 297 seconds. The sum above leaves them out.",
                                      "first_sum": early["scores"]["domainre_v07"]["start"], "programs_over_300_seconds": early["scores"]["domainre_v07"]["failed"]}},
        "stored_answers": "The answers of Ghidra, Binary Ninja, IDA Pro, radare2 and angr are the ones the authors stored in the data set, published in May 2022. We did not run these tools. Newer versions may score differently.",
        "reproduce": {"engine": "/domainre/evidence/engine-v070.zip", "run": "/domainre/evidence/oraclegt/run.py", "decoder": "/domainre/evidence/funprobe/llvm_decoder.py", "score": "/domainre/evidence/oraclegt/score.py", "authors_script": "https://github.com/junxzm1990/x86-sok/blob/23679a5e4fa1/compare/compareFuncsArmMips.py"},
    }
    s = ours["start"]
    if s["tp"] + s["fn"] != d["functions"] or any(sum(c[k] for c in scores["domainre_v07"]["by_compiler"].values()) != s[k] for k in ("tp", "fp", "fn")):
        raise SystemExit("the counts do not add up")
    text = json.dumps(record, indent=1, ensure_ascii=False) + "\n"
    if any(token in text for token in ("/Users/", "/Volumes/", "S-2026")):
        raise SystemExit("private path or receipt number in the public record")
    (PUB / "evidence" / "external-oraclegt-v070.json").write_text(text, encoding="utf-8")
    print("OK ", len(text), "bytes")
    for k, v in scores.items(): print(k, v["programs"], v["start"]["f1"], v["ci95"], "gcc", v["by_compiler"]["gcc"]["f1"], "clang", v["by_compiler"]["clang"]["f1"], v.get("domainre_lead_ci95"))


if __name__ == "__main__":
    main()
