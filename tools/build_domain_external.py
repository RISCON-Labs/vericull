#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Copy the first external score of DomainRE v0.7.0 into public/domainre/evidence/.
usage: build_domain_external.py <first_score_funprobe.json>"""
import hashlib, json, sys
from pathlib import Path

PUB = Path(__file__).resolve().parent.parent / "public" / "domainre"


def main() -> None:
    d = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    ours, table = d["scores"]["domainre"], d["scores"]["table"]
    pick = lambda s: {"start": s["start"], "by_compiler": s["by"]["compiler"], "by_optimization": s["by"]["opt"], "by_package": s["by"]["package"]}
    record = {
        "schema": "vericull.domainre-external.v1",
        "engine": {"name": "DomainRE", "version": "0.7.0", "bundle_zip_sha256": hashlib.sha256((PUB / "evidence" / "engine-v070.zip").read_bytes()).hexdigest()},
        "scored_at": "2026-12-25T05:56:55+09:00",
        "rule": "The engine and the scoring rule were frozen before any of its output was compared with this answer key. The benchmark was scored once, and that score is the one shown.",
        "benchmark": {"name": "FunProbe artifact (ESEC/FSE 2023)", "url": "https://zenodo.org/records/10205548", "file": "bench.zip", "md5": "f9fd382ccdc40c087bd45ca9b6268d47",
                      "part": "every AArch64 program", "programs": d["notes"]["programs"], "distinct_programs": d["notes"]["distinct"], "functions": d["notes"]["truth"],
                      "input": "the benchmark's own stripped files, .eh_frame left in place", "answers": "the benchmark's own answer files"},
        "scores": {"domainre_v07": pick(ours), "eh_frame_table": pick(table)},
        "start_f1_percent_ci95": {"domainre_v07": d["ci95"]["domainre"], "eh_frame_table": d["ci95"]["table"], "difference": d["ci95_lead"]["domainre minus table"]},
        "bootstrap": f"{d['clusters']} source programs drawn again 10,000 times, seed 20261225",
        "exact_bounds_reference": {"domainre_v07": ours["bound_reference"], "eh_frame_table": table["bound_reference"], "note": "Ends are the sizes in the symbol table of the unstripped file. The benchmark does not score ends."},
        "errors": {"missed_real_functions": 0, "missed_linker_stubs": 210, "wrong_within_4_bytes_of_a_linker_stub": 172, "wrong_elsewhere": 5, "linker_stubs_in_the_answers": 216,
                   "note": "A linker stub here is an e843419@ symbol: a short piece the linker adds to work around Cortex-A53 erratum 843419."},
        "decoder": "LLVM 18.1.3 (libLLVM C API)",
        "published_by_the_benchmark_authors": {"tool": "FunProbe", "start_f1_percent": {"gcc": 99.79, "clang": 99.82}, "source": "FunProbe paper, table 3, AArch64", "note": "Copied from the paper. FunProbe has not been run again here, so no interval is given for the difference."},
        "reproduce": {"engine": "/domainre/evidence/engine-v070.zip", "run": "/domainre/evidence/funprobe/run.py", "decoder": "/domainre/evidence/funprobe/llvm_decoder.py", "score": "/domainre/evidence/funprobe/score.py"},
    }
    e, s = record["errors"], ours["start"]
    if e["missed_real_functions"] + e["missed_linker_stubs"] != s["fn"] or e["wrong_within_4_bytes_of_a_linker_stub"] + e["wrong_elsewhere"] != s["fp"]:
        raise SystemExit("the error breakdown does not add up to the score")
    text = json.dumps(record, indent=1, ensure_ascii=False) + "\n"
    if any(token in text for token in ("/Users/", "/Volumes/", "S-2026")):
        raise SystemExit("private path or receipt number in the public record")
    (PUB / "evidence" / "external-funprobe-v070.json").write_text(text, encoding="utf-8")
    print("OK ", len(text), "bytes")


if __name__ == "__main__":
    main()
