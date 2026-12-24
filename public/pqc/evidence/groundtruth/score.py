#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Score the pqc-inventory v0.6.0 output files in this folder with the benchmark's own reader and scorer.

usage: python3 score.py <folder of github.com/staraysiv/groundtruth-pqc at ad9c7564673276945a72ecea478c7badec0b659a>
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
from scoring import ingest
from scoring.score import load_cases, score

LANGUAGES = ("python", "java", "go", "c")
cases = {lang: load_cases(lang) for lang in LANGUAGES}
for lang in LANGUAGES:
    data = (Path(__file__).resolve().parent / f"ours-{lang}.cdx.json").read_bytes()
    placed, _ = ingest.place(ingest.read(data)[2], lang, cases)
    total = score(placed.get(lang, []), cases[lang])["overall"]
    print(f"{lang:7} right {total['tp']:3}  wrong {total['fp']:2}  missed {total['fn']:3}  F1 {total['f1']:.4f}")
