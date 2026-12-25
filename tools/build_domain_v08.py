#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Write the scores of DomainRE v0.8.0 on programs that were already open, kept apart from the first scores of v0.7.0.
usage: build_domain_v08.py <oraclegt.json> <funprobe.json> <own_programs.json> <browser_parity.json>"""
import hashlib, json, sys
from pathlib import Path

from build_domain_oraclegt import NAMES, PUB, add

OLD, NEW = "v0.7.0_first_score", "v0.8.0_after_improvement"


def main() -> None:
    oracle, fun, own, parity = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:5])
    first = {k: json.loads((PUB / "evidence" / f"external-{k}-v070.json").read_text(encoding="utf-8")) for k in ("oraclegt", "funprobe")}
    zip_hash = hashlib.sha256((PUB / "engine" / "engine.zip").read_bytes()).hexdigest()
    if parity["engine_zip_sha256"] != zip_hash:
        raise SystemExit("the browser comparison was made with another engine.zip")
    compilers = lambda by: {c: add([v for k, v in by.items() if k.startswith(c)]) for c in ("gcc", "clang")}
    o8, f8 = oracle["scores"]["domainre_v08"], fun["scores"]["domainre"]
    if o8["failed"] or o8["not_converged"] or oracle["scores"]["domainre_v07"]["start"] != first["oraclegt"]["scores"]["domainre_v07"]["start"]:
        raise SystemExit("OracleGT: a program without an answer, or the v0.7.0 column differs from its published first score")
    if fun["scores"]["domainre_v07"]["start"] != first["funprobe"]["scores"]["domainre_v07"]["start"]:
        raise SystemExit("FunProbe: the v0.7.0 column differs from its published first score")
    row = lambda old, new, ci: {OLD: old, NEW: new | {"ci95": ci}}
    record = {
        "schema": "vericull.domainre-development.v1",
        "engine": {"name": "DomainRE", "version": "0.8.0", "format": "ELF64 little-endian AArch64", "bundle_zip_sha256": zip_hash, "files_sha256_list_sha256": own["engine_files_sha256_list_sha256"]},
        "date": "2026-12-25",
        "status": "Scores after improvement. v0.8.0 was written after the errors of v0.7.0 on these same programs were read, so these numbers do not show how it does on programs it has not seen. The first scores are those of v0.7.0.",
        "oraclegt": {"programs": oracle["programs"], "functions": oracle["functions"], "start": row(first["oraclegt"]["scores"]["domainre_v07"]["start"], o8["start"], o8["ci95"]),
                     "by_compiler": {OLD: first["oraclegt"]["scores"]["domainre_v07"]["by_compiler"], NEW: compilers(o8["by"]["config"])}, "symbol_table_rule": o8["symbol_rule"],
                     "programs_over_the_limit_of_240_seconds": {OLD: first["oraclegt"]["time_limit"]["programs_over_the_limit"], NEW: 0},
                     "engine_seconds_in_total": {OLD: oracle["scores"]["domainre_v07"]["seconds"], NEW: o8["seconds"]},
                     "stored_answers_of_other_readers": {NAMES[k]: {"start_f1": s["start"]["f1"], "programs": s["programs"], "v0.8.0_lead_ci95": s["our_lead_ci95"]} for k, s in oracle["scores"].items() if k in NAMES and k != "domainre_v07"}},
        "funprobe": {"programs": fun["notes"]["programs"], "functions": fun["notes"]["truth"], "start": row(first["funprobe"]["scores"]["domainre_v07"]["start"], f8["start"], fun["ci95"]["domainre"]),
                     "by_compiler": {OLD: first["funprobe"]["scores"]["domainre_v07"]["by_compiler"], NEW: f8["by"]["compiler"]},
                     "engine_seconds_in_total": {OLD: fun["scores"]["domainre_v07"]["seconds"], NEW: f8["seconds"]}},
        "own_programs_224": own["scores"],
        "browser_vs_command_line": parity,
        "reproduce": {"engine": "/domainre/engine/engine.zip", "oraclegt": first["oraclegt"]["reproduce"] | {"engine": "/domainre/engine/engine.zip"}, "funprobe": first["funprobe"]["reproduce"] | {"engine": "/domainre/engine/engine.zip"}},
    }
    for name in ("oraclegt", "funprobe"):
        s = record[name]["start"][NEW]
        if s["tp"] + s["fn"] != record[name]["functions"] or any(sum(c[k] for c in record[name]["by_compiler"][NEW].values()) != s[k] for k in ("tp", "fp", "fn")):
            raise SystemExit(f"{name}: the counts do not add up")
    text = json.dumps(record, indent=1, ensure_ascii=False) + "\n"
    if any(token in text for token in ("/Users/", "/Volumes/", "S-2026")):
        raise SystemExit("private path or receipt number in the public record")
    (PUB / "evidence" / "development-v080.json").write_text(text, encoding="utf-8")
    print("OK ", len(text), "bytes", {n: record[n]["start"] for n in ("oraclegt", "funprobe")})


if __name__ == "__main__":
    main()
