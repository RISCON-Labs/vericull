#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Write the scores of DomainRE on programs drawn from Debian 13 and from the Talos set: the first score of v0.8.0, and v0.10.0.
usage: build_domain_new.py <folder of score files> <own_programs.json> <browser_parity.json> <browser_parity_new.json> <packages.json>"""
import hashlib, json, sys
from pathlib import Path

PUB = Path(__file__).resolve().parent.parent / "public" / "domainre"
CONDITIONS = {"table": "as_shipped", "notable": "unwind_table_removed"}
READERS = {"domainre08": "v0.8.0", "domainre09": "v0.9.0_candidate", "domainre10": "v0.10.0", "table": "eh_frame_table", "ghidra1204": "ghidra_12.0.4", "rizin": "rizin_0.9.1", "ddisasm": "ddisasm_1.9.5", "angr": "angr_10.0.10", "funprobe": "funprobe"}
COUNTS = ("tp", "fp", "fn")


def f1(c):
    return 200 * c["tp"] / (2 * c["tp"] + c["fp"] + c["fn"])


def sheet(path):
    """One score file, with the readers under their public names. The counts are added up again here."""
    d = json.loads(path.read_text(encoding="utf-8"))
    out = {"programs": d["programs"], "units": d["units"], "functions": d["functions"], "functions_with_a_stated_size": d["ends"], "scores": {}}
    for who, s in d["scores"].items():
        row = {"programs_without_an_answer": s["failed"], "names": [name for name, _ in s["failures"]]}
        for k in ("start", "end"):
            if k not in s:
                continue
            c = s[k]
            total = d["functions"] if k == "start" else d["ends"]
            if c["tp"] + c["fn"] != total or abs(f1(c) - c["f1"]) > 1e-3:
                raise SystemExit(f"{path.name} {who} {k}: the counts do not add up")
            row[k] = {n: c[n] for n in (*COUNTS, "f1", "ci95")} | ({"v0.10.0_lead_ci95": c["our_lead_ci95"]} if "our_lead_ci95" in c else {})
        out["scores"][READERS[who]] = row
    if d["ready"]["gates"]:
        out["share_of_redrawn_tests_in_which_v0.10.0_leads_every_reader"] = {"share": d["ready"]["joint_pass_rate"], "tests": d["ready"]["draws"], "source_packages_per_test": d["holdout_units"]}
    return out


def main() -> None:
    folder = Path(sys.argv[1])
    own, parity, parity_new, packages = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[2:6])
    zips = {v: hashlib.sha256((PUB / p).read_bytes()).hexdigest() for v, p in (("0.8.0", "evidence/engine-v080.zip"), ("0.10.0", "engine/engine.zip"))}
    if parity["engine_zip_sha256"] != zips["0.10.0"] or parity_new["engine_zip_sha256"] != zips["0.10.0"]:
        raise SystemExit("the browser comparison was made with another engine.zip")
    if parity_new["same_starts"] != parity_new["programs"] or parity["same_starts"] != parity["programs"]:
        raise SystemExit("the browser engine and the command line disagree")
    both = lambda name: {CONDITIONS[c]: sheet(folder / f"{name}_{c}.json") for c in CONDITIONS if (folder / f"{name}_{c}.json").exists()}
    record = {
        "schema": "vericull.domainre-new-programs.v1",
        "date": "2026-12-25",
        "engines": {v: {"bundle_zip_sha256": h} for v, h in zips.items()},
        "status": {
            "debian_v0.8.0": "First score. The programs, the answer key and the scoring rule were fixed, with their hashes recorded, before v0.8.0 ran on them.",
            "talos_v0.8.0": "First score.",
            "talos_v0.9.0_candidate": "First score of a version written after the errors on the Debian programs were read, and fixed, with its hash recorded, before any score on the Talos programs was seen. It was not published as an engine.",
            "debian_and_talos_v0.10.0": "Scores after improvement. v0.10.0 was written after the errors of both earlier versions on these programs were read.",
            "not_yet": "We drew these programs ourselves. A first score of v0.10.0 needs programs drawn by someone else.",
        },
        "material": {
            "debian": {"what": "Debian 13 arm64. 300 source packages drawn at random with the seed 20261225, one binary package of each, at most two programs of each package.", "list": "/domainre/evidence/newprograms/packages.json",
                       "packages": len(packages), "counted": "C and C++ programs. The Go programs among them were set aside by the rule before any score was seen and are listed in debian_go_programs.", "answer_key": "function symbols in .text of the debug packages that Debian builds for the same files, without .cold parts"},
            "talos": {"what": "Cisco Talos Dataset-1, arm64: clamav, curl, nmap, unrar and z3, built with several GCC and Clang versions at several optimization levels.", "url": "https://github.com/Cisco-Talos/binary_function_similarity",
                      "sha256": "f45edac9", "answer_key": "function symbols in .text of the same files, without .cold parts", "left_out": "openssl and zlib, because DomainRE has been measured on them before"},
            "conditions": {"as_shipped": "symbols and debug data removed", "unwind_table_removed": "symbols, debug data, .eh_frame and .eh_frame_hdr removed"},
        },
        "rule": {"end": "the last byte before the next start, the same for every reader, compared with start plus symbol size", "limit_seconds_per_program": 600, "no_answer": "counted as all functions missed",
                 "ci95": "source packages (Debian) or programs (Talos) drawn again 10,000 times"},
        "debian": both("deb"), "talos": both("tal"),
        "debian_one_program_of_150_packages": both("deb150"), "debian_go_programs": both("debgo"),
        "own_programs_224": own["scores"],
        "browser_vs_command_line": {"own_programs": parity, "new_programs": parity_new},
        "reproduce": {k: f"/domainre/evidence/newprograms/{n}" for k, n in (("debian", "deb_get.py"), ("talos", "talos_prep.py"), ("draw", "deb_pick.py"), ("library", "ntlib.py"), ("run", "run.py"), ("score", "nt_score.py"))}
                     | {"decoder": "/domainre/evidence/funprobe/llvm_decoder.py"},
    }
    record["debian_one_program_of_150_packages_one_hour"] = both("deb150h")
    record["rule"]["one_hour"] = "The rule fixed before the test gives every reader ten minutes per program. In the sheet named one_hour, the programs that Ghidra did not finish in ten minutes ran again with one hour."
    medians = json.loads((folder / "medians.json").read_text(encoding="utf-8"))
    for c, name in CONDITIONS.items():
        for who, m in medians[c].items():
            record["debian_one_program_of_150_packages"][name]["scores"][READERS[who]]["start"]["median_f1_of_a_program"] = m
    record["talos_programs_scored_before_the_search_settled"] = {"what": "All are builds of z3. DomainRE stops after 240 seconds of computing time and gives the answer it has at that point; these answers were scored as they stood.", "limit_seconds": 240, "programs_of_z3": 35, **json.loads((folder / "unsettled.json").read_text())}
    if (folder / "talos_sha256.txt").exists():
        record["material"]["talos"]["sha256"] = (folder / "talos_sha256.txt").read_text().split()[0]
    text = json.dumps(record, indent=1, ensure_ascii=False) + "\n"
    if any(token in text for token in ("/Users/", "/Volumes/", "S-2026", "/home/")):
        raise SystemExit("private path or receipt number in the public record")
    (PUB / "evidence" / "newprograms-v0100.json").write_text(text, encoding="utf-8")
    print("OK ", len(text), "bytes")


if __name__ == "__main__":
    main()
