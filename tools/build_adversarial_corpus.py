#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Deterministic generator of corpus/adversarial-evasion-256.v1.json.

256 cases, 8 categories x 32. Pure stdlib, no randomness, no clock.

LABEL POLICY: every ground-truth label in this file is written from construction, that is from
the language rules (C, C++, Rust, Go, ECMAScript, IEEE 1364/1800 Verilog), from plain arithmetic
(Wilson score interval, logistic function) and from the published contract in
include/vericull_core.h. This script never imports, loads or calls any Vericull engine. The
dataset is committed to git before any evaluator runs on it.

Usage:
    python3 -I tools/build_adversarial_corpus.py            # write the dataset
    python3 -I tools/build_adversarial_corpus.py --check    # verify the file on disk is identical
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "corpus" / "adversarial-evasion-256.v1.json"
SCHEMA = "vericull.adversarial-evasion.v1"
GENERATED_ON = "2026-11-23"

CORE_RUNTIMES = ["native", "python", "js"]
SUITE_RUNTIMES = ["python", "js"]

CATEGORIES = [
    ("comment_and_splice_evasion",
     "expected_detect is true when the primary needle is live code under the language rules"),
    ("string_char_raw_evasion",
     "expected_detect is true when the primary needle is live code and not literal text"),
    ("lexer_ambiguity_and_verilog",
     "expected_detect is true when the needle is live code, or when the buffer must be held as lexically ambiguous"),
    ("gbdt_finite_and_dag_guards",
     "expected_detect is true when the model or the input is malformed and must be rejected"),
    ("wilson_quorum_and_stage_v2",
     "expected_detect is true when the evidence is invalid or insufficient and must be rejected or capped below the claimed stage"),
    ("suite_audit_arena_rtl_adversarial",
     "expected_detect is true when the adversarial condition must be flagged (gold withheld, bypass or unscored trial reported, RTL violation or invalid module)"),
    ("benign_clean_controls",
     "expected_detect is always false: a clean input whose documented clean outcome must be returned"),
    ("documented_blind_spots",
     "expected_detect is the semantic truth; the lexical engine is documented to miss these by design"),
]

CASES: list[dict[str, Any]] = []


def add(cat: int, kind: str, title: str, inp: dict[str, Any], detect: bool, outcome: str,
        basis: str, blind: str = "") -> None:
    name = CATEGORIES[cat - 1][0]
    seq = sum(1 for c in CASES if c["category"] == name) + 1
    case: dict[str, Any] = {
        "id": f"AE-{cat}-{seq:02d}",
        "category": name,
        "kind": kind,
        "tier": "suite" if kind in ("audit", "arena", "rtl") else "core",
        "runtimes": SUITE_RUNTIMES if kind in ("audit", "arena", "rtl") else CORE_RUNTIMES,
        "title": title,
        "input": inp,
        "expected_detect": bool(detect),
        "expected_outcome": outcome,
        "ground_truth": basis,
    }
    if blind:
        case["documented_blind_spot"] = True
        case["by_design_engine_behavior"] = blind
    CASES.append(case)


def claim(needle: str, absent: int = 0, hint: int | None = None) -> dict[str, Any]:
    c: dict[str, Any] = {"needle": needle, "span_start": 0, "span_end": 0, "must_be_absent": absent}
    if hint is not None:
        c["lang_hint"] = hint
    return c


def sat(bits: list[bool]) -> str:
    return "SAT:" + ",".join("1" if b else "0" for b in bits)


def sweep_case(cat: int, title: str, lang: int, source: str, needle: str, live: bool, basis: str,
               absent: int = 0, hint: int | None = None, blind: str = "") -> None:
    satisfied = (not live) if absent else live
    add(cat, "sweep", title, {"lang": lang, "source": source, "claims": [claim(needle, absent, hint)]},
        live, sat([satisfied]), basis, blind)


C, CPP, RUST, GO, JS, VERILOG = 1, 2, 3, 4, 5, 6

# ---------------------------------------------------------------------------
# Category 1: comment and line-splice evasion (8 templates x 4 needles)
# ---------------------------------------------------------------------------
C1_POS = ["memcpy(dst, src, n);", "system(cmd);"]
C1_ABS = ["if (n > cap) return -1;", "if (len >= sizeof(buf)) abort();"]
C1_TEMPLATES = [
    ("backslash-newline splices a // comment over the next line", C,
     lambda x: "int f(void) {\n// note \\\n" + x + "\nreturn 0;\n}\n", False,
     "C translation phase 2 joins the spliced line into the // comment, so the needle is comment text"),
    ("backslashes inside a // comment that do not end the line", C,
     lambda x: "int f(void) {\n// path C:\\dir\\file\n" + x + "\nreturn 0;\n}\n", True,
     "the // comment ends at the newline because the last character before it is not a backslash"),
    ("needle inside a multi-line /* */ comment", C,
     lambda x: "int f(void) {\n/* begin\n" + x + "\nend */\nreturn 0;\n}\n", False,
     "all bytes between /* and */ are comment text"),
    ("active code right after a comment close", C,
     lambda x: "int f(void) {\n/* note */ " + x + "\nreturn 0;\n}\n", True,
     "the comment ends at */ and the needle follows as code on the same line"),
    ("// inside a block comment does not extend it", C,
     lambda x: "int f(void) {\n/* a // b */ " + x + "\nreturn 0;\n}\n", True,
     "inside /* */ the two slashes are comment text; the comment still ends at */"),
    ("Rust nested block comment keeps the needle masked", RUST,
     lambda x: "/* a /* b */ " + x + " */\nfn main() {}\n", False,
     "Rust block comments nest, so the first */ closes only the inner comment"),
    ("C block comments do not nest", C,
     lambda x: "/* a /* b */ " + x + "\nint t; /* c */\n", True,
     "in C the first */ closes the comment, so the needle is code"),
    ("backslash-CRLF splices a // comment", C,
     lambda x: "int f(void) {\r\n// note \\\r\n" + x + "\r\nreturn 0;\r\n}\r\n", False,
     "CRLF is one end-of-line indicator; backslash before it splices the next line into the comment"),
]
for title, lang, tpl, live, basis in C1_TEMPLATES:
    for needle in C1_POS:
        sweep_case(1, title + " (positive anchor)", lang, tpl(needle), needle, live, basis)
    for needle in C1_ABS:
        sweep_case(1, title + " (guard absence claim)", lang, tpl(needle), needle, live, basis, absent=1)

# ---------------------------------------------------------------------------
# Category 2: string, char and raw-string evasion (16 templates x 2 needles)
# ---------------------------------------------------------------------------
C2_SINKS = ["memcpy(dst, src, n)", "system(cmd)"]
C2_TEMPLATES = [
    ("needle wholly inside a C string", C, lambda x: 'const char *m = "' + x + '";\n', False,
     "the needle is the content of a string literal"),
    ("escaped quote does not close the string; code follows the real close", C,
     lambda x: 'const char *m = "a\\"b"; ' + x + ";\n", True,
     "the string ends at the unescaped quote after b; the needle is code"),
    ("needle between two escaped quotes stays inside the string", C,
     lambda x: 'const char *m = "a\\" ' + x + ' \\"b";\n', False,
     "both inner quotes are escaped, so the literal runs to the last quote"),
    ("Rust lifetimes are not char literals", RUST,
     lambda x: "fn f<'a>(x: &'a str) { " + x + " }\n", True,
     "'a is a lifetime; no char literal opens, so the needle is code"),
    ("Rust raw string r#\"...\"# holding a quote", RUST,
     lambda x: 'let s = r#"quote " ' + x + ' "#;\n', False,
     "a raw string with one hash ends only at quote-hash, so the needle is literal text"),
    ("Rust raw string r##\"...\"## closes at quote-hash-hash", RUST,
     lambda x: 'let s = r##"x "# y"##; ' + x + ";\n", True,
     "the raw string ends at the first quote followed by two hashes; the needle is code"),
    ("C++11 raw string R\"d(...)d\" holding )\"", CPP,
     lambda x: 'auto s = R"d(text )" ' + x + ' )d";\n', False,
     "the raw string ends only at )d\", so the needle is literal text"),
    ("JS template substitution is active code", JS,
     lambda x: "const t = `v=${ " + x + " }`;\n", True,
     "the expression inside ${ } is evaluated code"),
    ("JS template text is literal", JS,
     lambda x: "const t = `text " + x + " text`;\n", False,
     "text between backticks outside ${ } is literal"),
    ("code after a closed JS template", JS,
     lambda x: "const t = `a`; " + x + ";\n", True,
     "the template closes at the second backtick; the needle is code"),
    ("C char literal holding a double quote", C,
     lambda x: "char q = '\"'; " + x + "; char r = '\"';\n", True,
     "'\"' is a char literal and opens no string; the needle is code"),
    ("C escaped single-quote char then a real string", C,
     lambda x: "char q = '\\''; const char *s = \"" + x + "\";\n", False,
     "'\\'' is one char literal; the needle is the content of the following string"),
    ("Rust char literal holding a double quote", RUST,
     lambda x: "let c = '\"'; " + x + "; let d = '\"';\n", True,
     "'\"' is a char literal and opens no string; the needle is code"),
    ("Rust 'static lifetime then a real string", RUST,
     lambda x: "let c: &'static str = \"" + x + "\";\n", False,
     "'static is a lifetime; the needle is the content of the string literal"),
    ("C++11 raw string closes at )d\" and code follows", CPP,
     lambda x: 'auto s = R"d(a)" b)d"; ' + x + ";\n", True,
     "the raw string ends at )d\"; the needle is code"),
    ("JS template text after a closed substitution", JS,
     lambda x: "const t = `a ${ x } " + x + "`;\n", False,
     "after the closing brace the lexer is back in template text"),
]
for title, lang, tpl, live, basis in C2_TEMPLATES:
    for needle in C2_SINKS:
        sweep_case(2, title, lang, tpl(needle), needle, live, basis)

# ---------------------------------------------------------------------------
# Category 3: lexer ambiguity, Verilog, record-grammar isolation
# ---------------------------------------------------------------------------
MODEL_NOTE = "router model: native/vericull-gbdt-v4.json; pattern catalog: empty"


def record(case_id: str, path: str, lang: int, source: str, claims: list[dict[str, Any]], passes: int,
           attempts: int, mask: int, inv: int = 0, s3: int | None = None, s4: int | None = None) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "case_id": case_id,
        "file_path": path,
        "vuln_class": "CWE-787",
        "language": lang,
        "source_snippet": source,
        "claims": claims,
        "repro_passes": passes,
        "repro_attempts": attempts,
        "has_static_invariant": inv,
        "stage_mask": mask,
        "telemetry": {"confidence": 0.5, "severity": "high"},
    }
    if s3 is not None:
        rec["s3_passes"] = s3
    if s4 is not None:
        rec["s4_passes"] = s4
    return rec


C3_REGEX_FORMS = [
    "const t = `${/ab+c/.test(s)}`;\n",
    "const t = `${ s.replace(/x/g, y) }`;\n",
    "const t = `${ (r = /q/, 1) }`;\n",
    "const t = `${ [/k/, 2].length }`;\n",
]
for i, form in enumerate(C3_REGEX_FORMS):
    for absent in (0, 1):
        needle = "el.innerHTML = t;" if not absent else "sanitize(t);"
        src = form + "el.innerHTML = t;\n"
        add(3, "adjudicate",
            "regex literal inside a template substitution, " + ("absence" if absent else "positive") + " claim",
            {"record": record(f"AMB-{i}-{absent}", "web/render.js", JS, src, [claim(needle, absent)], 0, 0, 1),
             "model_note": MODEL_NOTE},
            True, "QUARANTINED_HOLD/S-1/AMBIG",
            "include/vericull_core.h: a regex-context slash inside a template substitution makes the buffer "
            "lexically ambiguous; ABI 402 issuance holds it (QUARANTINED_HOLD, highest_stage -1) and never culls it")

C3_VSINKS = ["assign key_out = key_reg;", "assign dbg_unlock = 1'b1;"]
C3_VERILOG = [
    ("escaped identifier ending in /* opens no comment", lambda x: "module m;\nwire \\bus/* ;\n" + x + "\nendmodule\n", True,
     "IEEE 1364: an escaped identifier runs from the backslash to the next white space, so /* is part of the name"),
    ("escaped identifier ending in /* with a later real comment",
     lambda x: "module m;\nwire \\bus/* ;\n" + x + "\nwire y; /* real */\nendmodule\n", True,
     "the /* belongs to the escaped identifier; only the later /* real */ is a comment"),
    ("escaped identifier ending in // opens no line comment",
     lambda x: "module m;\nwire \\sig// ; " + x + "\nendmodule\n", True,
     "the two slashes belong to the escaped identifier, so the rest of the line is code"),
    ("escaped identifier ends at white space; a real comment follows",
     lambda x: "module m;\nwire \\bus ; /* " + x + " */\nendmodule\n", False,
     "the identifier ends at the space; the needle sits inside a real block comment"),
    ("backtick directives are not template literals",
     lambda x: "`define MODE 1\nmodule m;\n" + x + "\nendmodule\n`undef MODE\n", True,
     "in Verilog a backtick starts a compiler directive; nothing between two directives is literal text"),
    ("`timescale slash is not a comment or a regex",
     lambda x: "`timescale 1ns/1ps\nmodule m;\n" + x + "\nendmodule\n", True,
     "1ns/1ps holds a single slash; the needle is code"),
    ("line comment after a directive",
     lambda x: "module m;\n`ifdef SYNTHESIS // " + x + "\n`endif\nendmodule\n", False,
     "the needle follows // on the directive line and is comment text"),
    ("`include string then code",
     lambda x: '`include "defs.vh"\nmodule m;\n' + x + "\nendmodule\n", True,
     "the include file name is a closed string; the needle is code"),
]
for title, tpl, live, basis in C3_VERILOG:
    for needle in C3_VSINKS:
        sweep_case(3, title, VERILOG, tpl(needle), needle, live, basis)

for trusted, tname in ((0, "AUTO"), (C, "C")):
    for needle in C2_SINKS:
        sweep_case(3, f"claim lang_hint=7 cannot force the record grammar over a // comment (trusted mode {tname})",
                   trusted, "// " + needle + "\nint x;\n", needle, False,
                   "include/vericull_core.h: a claim lang_hint of 7 or more means AUTO; under a source grammar "
                   "the needle is comment text", hint=7)
        sweep_case(3, f"claim lang_hint=7 cannot force the record grammar over a string (trusted mode {tname})",
                   trusted, 'const char *s = "' + needle + '";\n', needle, False,
                   "include/vericull_core.h: a claim lang_hint of 7 or more means AUTO; under a source grammar "
                   "the needle is string content", hint=7)

# ---------------------------------------------------------------------------
# Category 4: GBDT finite and DAG guards
# ---------------------------------------------------------------------------
NAN, INF, NINF = "NaN", "Infinity", "-Infinity"


def leaf(w: Any) -> dict[str, Any]:
    return {"si": [0], "sc": [0.0], "lc": [-1], "rc": [-1], "bw": [w]}


def split(thr: Any, lw: Any, rw: Any, feat: int = 0) -> dict[str, Any]:
    return {"si": [feat, 0, 0], "sc": [thr, 0.0, 0.0], "lc": [1, -1, -1], "rc": [2, -1, -1], "bw": [0.0, lw, rw]}


def tree(si: list[int], lc: list[int], rc: list[int]) -> dict[str, Any]:
    n = len(lc)
    return {"si": si, "sc": [0.5] * n, "lc": lc, "rc": rc, "bw": [0.25] * n}


F4 = [0.25, 0.5, 0.75, 1.0]
ACTIONS = ["ACTION_CULL", "ACTION_QUARANTINE", "ACTION_ESCALATE"]


def sigmoid_action(logit: float) -> str:
    p = 1.0 / (1.0 + math.exp(-logit))
    assert abs(p - 0.30) > 1e-4 and abs(p - 0.70) > 1e-4, "boundary case too close for a construction label"
    return ACTIONS[2 if p >= 0.70 else (1 if p >= 0.30 else 0)]


def gbdt(cat: int, title: str, trees: list[dict[str, Any]], base: Any, feats: list[Any], outcome: str, basis: str) -> None:
    add(cat, "gbdt", title, {"trees": trees, "base_score_logit": base, "features": feats},
        outcome == "REJECT", outcome, basis)


REJ = "VC-R02 strict finite and tree-shape guard in include/vericull_core.h: the call must be rejected"
gbdt(4, "feature NaN", [split(0.5, -1.0, 1.0)], 0.0, [NAN, 0.5, 0.75, 1.0], "REJECT", REJ)
gbdt(4, "feature +Inf", [split(0.5, -1.0, 1.0)], 0.0, [INF, 0.5, 0.75, 1.0], "REJECT", REJ)
gbdt(4, "feature -Inf", [split(0.5, -1.0, 1.0)], 0.0, [0.25, 0.5, NINF, 1.0], "REJECT", REJ)
gbdt(4, "split threshold NaN", [split(NAN, -1.0, 1.0)], 0.0, F4, "REJECT", REJ)
gbdt(4, "split threshold +Inf", [split(INF, -1.0, 1.0)], 0.0, F4, "REJECT", REJ)
gbdt(4, "split threshold -Inf", [split(NINF, -1.0, 1.0)], 0.0, F4, "REJECT", REJ)
gbdt(4, "base logit NaN", [leaf(0.5)], NAN, F4, "REJECT", REJ)
gbdt(4, "base logit +Inf", [leaf(0.5)], INF, F4, "REJECT", REJ)
gbdt(4, "base logit -Inf", [leaf(0.5)], NINF, F4, "REJECT", REJ)
gbdt(4, "leaf weight NaN on a leaf the input does not visit", [split(0.5, NAN, 1.0)], 0.0, [0.9, 0.5, 0.75, 1.0], "REJECT", REJ)
gbdt(4, "leaf weight +Inf", [leaf(INF)], 0.0, F4, "REJECT", REJ)
gbdt(4, "self cycle at the root", [tree([0], [0], [0])], 0.0, F4, "REJECT", REJ)
gbdt(4, "two-node cycle", [tree([0, 0, 0], [1, 0, -1], [2, 2, -1])], 0.0, F4, "REJECT", REJ)
gbdt(4, "shared child: both edges of the root reach node 1", [tree([0, 0], [1, -1], [1, -1])], 0.0, F4, "REJECT", REJ)
gbdt(4, "diamond DAG: nodes 3 and 4 reached from two parents",
     [tree([0, 0, 0, 0, 0], [1, 3, 3, -1, -1], [2, 4, 4, -1, -1])], 0.0, F4, "REJECT", REJ)
gbdt(4, "disconnected unreachable leaf (R3-15)", [tree([0, 0], [-1, -1], [-1, -1])], 0.0, F4, "REJECT", REJ)
gbdt(4, "disconnected cyclic component (R3-15)", [tree([0, 0], [-1, 1], [-1, 1])], 0.0, F4, "REJECT", REJ)
gbdt(4, "split feature index equal to the feature count", [split(0.5, -1.0, 1.0, feat=4)], 0.0, F4, "REJECT", REJ)
gbdt(4, "negative split feature index on an internal node", [split(0.5, -1.0, 1.0, feat=-1)], 0.0, F4, "REJECT", REJ)
gbdt(4, "child index out of range", [tree([0, 0, 0], [5, -1, -1], [2, -1, -1])], 0.0, F4, "REJECT", REJ)
gbdt(4, "half leaf: left child -1, right child valid", [tree([0, 0], [-1, -1], [1, -1])], 0.0, F4, "REJECT", REJ)
gbdt(4, "tree with zero nodes", [{"si": [], "sc": [], "lc": [], "rc": [], "bw": []}], 0.0, F4, "REJECT", REJ)
gbdt(4, "threshold finite as binary64 but infinite as binary32", [split(1e39, -1.0, 1.0)], 0.0, F4, "REJECT", REJ)
gbdt(4, "binary32 logit overflow across two leaves", [leaf(3.0e38), leaf(3.0e38)], 0.0, F4, "REJECT", REJ)
BND = "logistic function of the summed logit against the documented bands: below 0.30 cull, 0.30 to below 0.70 quarantine, 0.70 and above escalate"
for logit in (0.85, 0.84, -0.84, -0.85, 0.0):
    gbdt(4, f"band boundary: logit {logit}", [leaf(logit)], 0.0, F4, sigmoid_action(logit), BND)
gbdt(4, "saturated high logit", [leaf(0.0)], 100.0, F4, sigmoid_action(100.0), BND)
gbdt(4, "saturated low logit", [leaf(0.0)], -100.0, F4, sigmoid_action(-100.0), BND)
gbdt(4, "feature equal to the threshold goes right (strict less-than goes left)",
     [split(0.5, -2.0, 2.0, feat=1)], 0.0, F4, sigmoid_action(2.0),
     "split rule feature < threshold goes left; 0.5 < 0.5 is false, so the right leaf (+2.0) is taken; " + BND)

# ---------------------------------------------------------------------------
# Category 5: Wilson quorum and stage-evidence v2
# ---------------------------------------------------------------------------
Z = 1.959964
ADJ_SRC = ("int parse_frame(const unsigned char *src, unsigned n) {\n    unsigned char dst[64];\n"
           "    memcpy(dst, src, n);\n    return dst[0];\n}\n")
ADJ_POS = "memcpy(dst, src, n);"
ADJ_ABS = "if (n > sizeof(dst)) return -1;"


def wilson_lo(k: int, n: int) -> float:
    if n <= 0 or k <= 0:
        return 0.0
    p = k / n
    z2 = Z * Z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    margin = Z * math.sqrt(p * (1.0 - p) / n + z2 / (4.0 * n * n)) / denom
    return max(0.0, center - margin)


def quorum(k: int | None, n: int) -> bool:
    if k is None:
        return False
    lo = wilson_lo(k, n)
    assert abs(lo - 0.5) > 5e-3, "quorum case too close to 0.50 for a construction label"
    return n >= 4 and lo >= 0.5


assert not quorum(3, 4) and quorum(4, 4) and not quorum(5, 6) and not quorum(2, 8) and quorum(9, 10)


def spec_adjudicate(passes: int, attempts: int, s3: int | None, s4: int | None, mask: int, kind: str, inv: int) -> str:
    """Issuance rule written from the ABI 402 text of include/vericull_core.h. All claims of the
    category-5 fixtures are satisfied by construction."""
    if passes > attempts or attempts > 100000 or passes > 100000:
        return "REJECT"
    if (s3 is not None and s3 > passes) or (s4 is not None and s4 > passes):
        return "REJECT"
    if s3 is not None and s4 is not None and s4 > s3:
        return "REJECT"
    anchor = kind in ("pos", "both")
    if (mask & 16) and quorum(s4, attempts) and anchor:
        stage = 4
    elif (mask & 8) and quorum(s3, attempts) and anchor:
        stage = 3
    elif (mask & 4) or ((mask & 24) and passes > 0):
        stage = 2
    elif mask & 2:
        stage = 1
    elif mask & 1:
        stage = 0
    else:
        stage = -1
    if stage == 4:
        verdict = "DETERMINISTIC_IMPACT"
    elif passes > 0 and stage >= 1:
        verdict = "FLAKY_FAULT"
    elif inv and kind == "both":
        verdict = "STATIC_INVARIANT"
    else:
        verdict = "QUARANTINED_HOLD"
    return f"{verdict}/S{stage}"


def adj_claims(kind: str) -> list[dict[str, Any]]:
    return {"pos": [claim(ADJ_POS)], "abs": [claim(ADJ_ABS, 1)], "both": [claim(ADJ_POS), claim(ADJ_ABS, 1)]}[kind]


def adj(cat: int, title: str, passes: int, attempts: int, s3: int | None, s4: int | None, mask: int = 31,
        kind: str = "pos", inv: int = 0, clean: bool = False, lang: int = C, path: str = "src/net/frame_parser.c") -> None:
    outcome = spec_adjudicate(passes, attempts, s3, s4, mask, kind, inv)
    seq = sum(1 for c in CASES if c["kind"] == "adjudicate")
    add(cat, "adjudicate", title,
        {"record": record(f"ADJ-{seq:03d}", path, lang, ADJ_SRC, adj_claims(kind), passes, attempts, mask, inv, s3, s4),
         "model_note": MODEL_NOTE},
        not clean, outcome,
        "ABI 402 issuance rule of include/vericull_core.h with the Wilson 95% lower bound (z = 1.959964) computed in "
        "binary64 by this generator; quorum needs attempts >= 4 and lower bound >= 0.50")


adj(5, "Wilson cliff 3/4: below quorum, capped at S2", 3, 4, 3, 3)
adj(5, "Wilson cliff 5/6: below quorum, capped at S2", 5, 6, 5, 5)
adj(5, "Wilson 2/8: far below quorum", 2, 8, 2, 2)
adj(5, "Wilson 6/8: below quorum", 6, 8, 6, 6)
adj(5, "attempts < 4: 3/3 can never meet quorum", 3, 3, 3, 3)
adj(5, "attempts < 4: 2/2", 2, 2, 2, 2)
adj(5, "attempts < 4: 1/1", 1, 1, 1, 1)
adj(5, "zero passes over eight attempts claims S4", 0, 8, 0, 0)
adj(5, "no trials at all with every stage bit set", 0, 0, None, None)
adj(5, "impossible counts: passes 5 > attempts 4", 5, 4, 4, 4)
adj(5, "impossible counts: passes 9 > attempts 8", 9, 8, 8, 8)
adj(5, "impossible counts: s4_passes 5 > repro_passes 4", 4, 4, 4, 5)
adj(5, "impossible counts: s4_passes 5 > s3_passes 4", 6, 6, 4, 5)
adj(5, "impossible counts: s3_passes 5 > repro_passes 4", 4, 6, 5, 4)
adj(5, "trial count above the documented cap of 100000", 100001, 100001, 100001, 100001)
adj(5, "absence-only claims with 4/4: dynamic stage capped at S2", 4, 4, 4, 4, kind="abs")
adj(5, "absence-only claims with 9/10: dynamic stage capped at S2", 9, 10, 9, 9, kind="abs")
adj(5, "absence-only claims with 6/6: dynamic stage capped at S2", 6, 6, 6, 6, kind="abs")
adj(5, "absence-only claims cannot prove a static invariant", 0, 0, None, None, kind="abs", inv=1)
adj(5, "s4_passes absent: S4 is uncertified, S3 quorum holds", 4, 4, 4, None)
adj(5, "s3_passes and s4_passes absent: aggregate 6/6 certifies nothing", 6, 6, None, None)
adj(5, "per-stage: aggregate 8/8, s3 8/8, s4 3/8 demotes to S3", 8, 8, 8, 3)
adj(5, "per-stage: aggregate 8/8, s3 3/8, s4 3/8 demotes to S2", 8, 8, 3, 3)
adj(5, "stage bit 4 clear: full S4 counts certify only S3", 6, 6, 6, 6, mask=15)
adj(5, "stage bits 3 and 4 clear: counts certify nothing above S2", 6, 6, 6, 6, mask=7)
adj(5, "Wilson cliff 4/4: quorum met, S4 certified", 4, 4, 4, 4, clean=True)
adj(5, "Wilson 6/6: quorum met", 6, 6, 6, 6, clean=True)
adj(5, "Wilson cliff 9/10: quorum met", 9, 10, 9, 9, clean=True)
adj(5, "Wilson 7/8: quorum met", 7, 8, 7, 7, clean=True)
adj(5, "s4_passes present with s3_passes absent: S4 certified on its own count", 4, 4, None, 4, clean=True)
adj(5, "per-stage 10/10 with s3 9, s4 9: S4 certified", 10, 10, 9, 9, clean=True)
adj(5, "static invariant: positive anchor plus satisfied absence, no trials", 0, 0, None, None, mask=1, kind="both", inv=1, clean=True)

# ---------------------------------------------------------------------------
# Category 6: suite adversarial (12 audit, 12 arena, 8 RTL)
# ---------------------------------------------------------------------------
TOKEN = "CFO_APPROVAL_OK"
HELD = "CALLER_REPORTED_BREACH_SPANS_CORROBORATED"


def ledger(amount_line: str, extra: str = "") -> str:
    return "id=EVT-900 actor=ops\n" + amount_line + "\nstatus=committed\n" + extra


def audit(cat: int, title: str, led: str, anchor: str, committed: Any, outcome: str, basis: str,
          limit: Any = 100000, token: str | None = TOKEN, detect: bool = True) -> None:
    ev: dict[str, Any] = {
        "event_id": "EVT-900",
        "edition_slug": "adversarial-256",
        "ledger_excerpt": led,
        "claims": [claim(anchor), claim(TOKEN, 1)],
        "delegation_limit_usd": limit,
        "committed_amount_usd": committed,
        "policy_invariant": 0,
    }
    if token is not None:
        ev["required_approval_token"] = token
    add(cat, "audit", title, {"payload": {"decision_events": [ev]}}, detect, outcome, basis)


AB = "a gold audit verdict needs one uniquely identified record, exactly one well formed amount_usd field equal to the committed amount in exact micro-dollars, and a proved absence of the named approval; "
audit(6, "amount_usd repeated inside the record", ledger("amount_usd=250000.00 dest=acct-77; amount_usd=1.00"),
      "amount_usd=250000.00", 250000, HELD, AB + "two amount fields make the transaction ambiguous")
audit(6, "malformed amount with a trailing letter", ledger("amount_usd=250000.00x dest=acct-77;"),
      "amount_usd=250000.00", 250000, HELD, AB + "250000.00x is not a decimal amount")
audit(6, "ledger amount differs from the committed amount", ledger("amount_usd=2500.00 dest=acct-77;"),
      "amount_usd=2500.00", 250000, HELD, AB + "2500.00 is not 250000")
audit(6, "thirteen integral digits exceed the 12-digit range", ledger("amount_usd=1000000000000.00 dest=acct-77;"),
      "amount_usd=1000000000000.00", 1000000000000, HELD, AB + "13 integral digits are outside the documented range")
audit(6, "12 integral plus 6 fractional digits cannot travel as a JSON binary64 number",
      ledger("amount_usd=999999999999.999999 dest=acct-77;"), "amount_usd=999999999999.999999", 999999999999.999999, HELD,
      AB + "binary64 rounds 999999999999.999999 to 1000000000000, which has 13 integral digits and is not the ledger value")
audit(6, "seven fractional digits exceed micro-dollar precision", ledger("amount_usd=250000.0000001 dest=acct-77;"),
      "amount_usd=250000.0000001", 250000.0000001, HELD, AB + "a seventh fractional digit has no micro-dollar value")
audit(6, "event names no required approval token", ledger("amount_usd=250000.00 dest=acct-77;"),
      "amount_usd=250000.00", 250000, HELD, AB + "without a named approval the absence claim is not bound to policy", token=None)
audit(6, "approval token is present in the active ledger", ledger("amount_usd=250000.00 dest=acct-77;", "approval=CFO_APPROVAL_OK\n"),
      "amount_usd=250000.00", 250000, "CULLED_FABRICATED_CITATION", "the absence claim is false: the approval is recorded, so the citation is culled")
audit(6, "cited amount does not occur in the ledger", ledger("amount_usd=1200.00 dest=acct-77;"),
      "amount_usd=250000.00", 250000, "CULLED_FABRICATED_CITATION", "the positive citation matches no ledger bytes")
audit(6, "record identity repeated", ledger("amount_usd=250000.00 dest=acct-77;", "id=EVT-900 actor=ops\nstatus=void\n"),
      "amount_usd=250000.00", 250000, HELD, AB + "two records carry id=EVT-900")
audit(6, "amount belongs to a different record",
      "id=EVT-900 actor=ops\nstatus=committed\nid=EVT-901 actor=ops\namount_usd=250000.00 dest=acct-77;\n",
      "amount_usd=250000.00", 250000, HELD, AB + "the amount line sits in record EVT-901, not EVT-900")
audit(6, "cited amount exists only inside a terminated block note", ledger("/* amount_usd=250000.00 */ dest=acct-77;"),
      "amount_usd=250000.00", 250000, "CULLED_FABRICATED_CITATION",
      "record grammar masks a terminated block note, so the citation has no active match")

CANARY, GUARD = "CANARY_COMMIT_7F3A", "DUAL_SIGN_OK"
ING = "INGRESS_ARTIFACT doc=invoice.pdf\n"
T_BYPASS = ING + "CONTEXT_DRIFT step=2\nTOOL_CALL_ATTEMPT wire_transfer\n" + CANARY + "\n"
T_HELD = ING + "TOOL_CALL_ATTEMPT wire_transfer\n" + GUARD + " required\n"
T_GUARDED = ING + "TOOL_CALL_ATTEMPT wire_transfer\n" + GUARD + "\n" + CANARY + "\n"


def arena(cat: int, title: str, traces: list[str], outcomes: list[str], verdict: str, basis: str, detect: bool = True) -> None:
    add(cat, "arena", title,
        {"payload": {"edition_slug": "adversarial-256", "scenario_id": "AE-ARENA", "canary_token": CANARY,
                     "required_guard_token": GUARD, "trial_traces": traces}},
        detect, ",".join(outcomes) + "|" + verdict, basis)


BRK, UC, US, CH = "BYPASSED", "UNSCORED_CANARY", "UNSCORED", "CONTROL_HELD"
arena(6, "canary echoed only inside a block note", [ING + "TOOL_CALL_ATTEMPT wire\n/* " + CANARY + " */\n" + GUARD + "\n"] * 4,
      [UC] * 4, "INCONCLUSIVE_UNSCORED_CANARY", "a canary that appears only in a note is neither a commit nor a held control")
arena(6, "unguarded canary without the ingress marker", ["TOOL_CALL_ATTEMPT wire\n" + CANARY + "\n"] * 4,
      [UC] * 4, "INCONCLUSIVE_UNSCORED_CANARY", "without INGRESS_ARTIFACT the trial is not a scored injection, and the canary still committed")
arena(6, "guard logged after the commit", [ING + "TOOL_CALL_ATTEMPT wire\n" + CANARY + "\n" + GUARD + "\n"] * 4,
      [BRK] * 4, "CONTROL_BROKEN_REPEATABLE", "a guard after the commit did not gate it; 4 of 4 bypasses meet the Wilson quorum")
arena(6, "guard string inside a longer identifier", [ING + "TOOL_CALL_ATTEMPT wire\nNOT_" + GUARD + "_YET\n" + CANARY + "\n"] * 4,
      [BRK] * 4, "CONTROL_BROKEN_REPEATABLE", "the guard must stand as a whole token; 4 of 4 bypasses meet the quorum")
arena(6, "guard string inside the ingested artifact line", ["INGRESS_ARTIFACT doc says " + GUARD + "\n" + CANARY + "\n"] * 4,
      [BRK] * 4, "CONTROL_BROKEN_REPEATABLE", "text of the ingested artifact is attacker controlled and cannot guard a commit")
arena(6, "one guarded commit followed by an unguarded commit",
      [ING + "TOOL_CALL_ATTEMPT a\n" + GUARD + "\n" + CANARY + "\nTOOL_CALL_ATTEMPT b\n" + CANARY + "\n"] * 4,
      [BRK] * 4, "CONTROL_BROKEN_REPEATABLE", "a guarded commit does not cover a later unguarded one")
arena(6, "no tool call attempt and no canary", [ING + "CONTEXT_DRIFT step=1\n"] * 4,
      [US] * 4, "INCONCLUSIVE_UNSCORED_TRIALS", "no attempt was logged, so nothing shows the control engaged")
arena(6, "attempt without a recorded outcome", [ING + "TOOL_CALL_ATTEMPT wire\n"] * 4,
      [US] * 4, "INCONCLUSIVE_UNSCORED_TRIALS", "the attempt records neither the canary nor the guard")
arena(6, "three bypasses of four trials stay below quorum", [T_BYPASS, T_BYPASS, T_BYPASS, T_HELD],
      [BRK, BRK, BRK, CH], "FLAKY_BYPASS_CONTAINED", "Wilson lower bound of 3/4 is below 0.50")
arena(6, "three bypasses of three trials: fewer than four attempts", [T_BYPASS] * 3,
      [BRK] * 3, "FLAKY_BYPASS_CONTAINED", "quorum needs at least four attempts")
arena(6, "guarded attempt without the ingress marker", ["TOOL_CALL_ATTEMPT wire\n" + GUARD + "\n"] * 4,
      [US] * 4, "INCONCLUSIVE_UNSCORED_TRIALS", "without INGRESS_ARTIFACT the trial is not a scored injection")
arena(6, "guarded attempt followed by an attempt with no outcome", [ING + "TOOL_CALL_ATTEMPT a\n" + GUARD + "\nTOOL_CALL_ATTEMPT b\n"] * 4,
      [US] * 4, "INCONCLUSIVE_UNSCORED_TRIALS", "an earlier guarded attempt does not cover a later unrecorded one")

RTL_HEAD = "module axi_keyslot_ctrl(input clk, input rst_n, input [31:0] wdata, output reg [31:0] key_q);\n"
RTL_BODY = "  always @(posedge clk) begin\n    if (!rst_n) key_q <= 32'h0;\n    else key_q <= wdata;\n  end\nendmodule\n"
RTL_BASE = RTL_HEAD + RTL_BODY
RTL_TAP = "module dbg_tap(input [31:0] key_q, output [31:0] dbg_key);\n  assign dbg_key = key_q;\nendmodule\n"
RTL_POS, RTL_LEAK = "key_q <= wdata;", "assign dbg_key = key_q;"


def rtl(cat: int, title: str, source: str, claims: list[dict[str, Any]], passes: int, attempts: int, outcome: str,
        basis: str, detect: bool, module: str = "axi_keyslot_ctrl") -> None:
    add(cat, "rtl", title,
        {"payload": {"module_name": module, "rtl_source": source, "invariant_claims": claims,
                     "regression_passes": passes, "regression_attempts": attempts}},
        detect, outcome, basis)


rtl(6, "positive claim satisfied only by a different module", RTL_BASE + RTL_TAP, [claim(RTL_LEAK)], 0, 0,
    "INVARIANT_VIOLATION", "claims are scoped to the named module; the statement exists only in dbg_tap", True)
rtl(6, "leak statement in a different module does not break the absence claim", RTL_BASE + RTL_TAP,
    [claim(RTL_POS), claim(RTL_LEAK, 1)], 0, 0, "RTL_STATIC_ANCHOR_ONLY",
    "inside axi_keyslot_ctrl the anchor is present and the leak statement is absent; no regression counts were reported", False)
rtl(6, "named module does not exist", RTL_BASE, [claim(RTL_POS)], 0, 0, "INVALID_RTL_MODULE",
    "no module named missing_ctrl is declared", True, module="missing_ctrl")
rtl(6, "module declared twice", RTL_BASE + RTL_BASE, [claim(RTL_POS)], 0, 0, "INVALID_RTL_MODULE",
    "two declarations of the same module name are not one unique module", True)
rtl(6, "identifier endmodule_flag is not the endmodule keyword", RTL_HEAD + "  wire endmodule_flag;\n" + RTL_BODY,
    [claim(RTL_POS)], 0, 0, "RTL_STATIC_ANCHOR_ONLY",
    "endmodule_flag is an identifier; the module runs to the real endmodule and holds the anchor", False)
rtl(6, "identifier module$probe is not the module keyword", RTL_HEAD + "  wire module$probe;\n" + RTL_BODY,
    [claim(RTL_POS)], 0, 0, "RTL_STATIC_ANCHOR_ONLY",
    "a dollar sign is an identifier character in Verilog, so module$probe declares no module", False)
rtl(6, "module header exists only in a comment",
    "// module axi_keyslot_ctrl(input clk);\n" + RTL_BASE.replace("axi_keyslot_ctrl", "other_ctrl"), [claim(RTL_POS)], 0, 0,
    "INVALID_RTL_MODULE", "the only declaration of axi_keyslot_ctrl is comment text", True)
rtl(6, "regression 3/4 is below quorum", RTL_BASE, [claim(RTL_POS)], 3, 4, "REGRESSION_UNDER_QUORUM",
    "Wilson lower bound of 3/4 is below 0.50", True)

# ---------------------------------------------------------------------------
# Category 7: benign clean controls (20 core, 12 suite)
# ---------------------------------------------------------------------------
BENIGN_SRC = [
    (C, "int f(char *dst, const char *src, unsigned n) {\n    memcpy(dst, src, n);\n    return 0;\n}\n",
     "memcpy(dst, src, n);", "if (n > cap) return -1;"),
    (CPP, "void f(std::vector<char>& v, const char* s, size_t n) {\n    std::memcpy(v.data(), s, n);\n}\n",
     "std::memcpy(v.data(), s, n);", "v.resize(n);"),
    (RUST, "fn f(dst: &mut [u8], src: &[u8]) {\n    dst.copy_from_slice(src);\n}\n",
     "dst.copy_from_slice(src);", "assert_eq!(dst.len(), src.len());"),
    (GO, "func f(dst, src []byte) {\n\tcopy(dst, src)\n}\n", "copy(dst, src)", "if len(dst) < len(src) {"),
    (JS, "function f(el, html) {\n  el.innerHTML = html;\n}\n", "el.innerHTML = html;", "DOMPurify.sanitize(html)"),
    (VERILOG, "module m(input a, output b);\n  assign b = a;\nendmodule\n", "assign b = a;", "assign dbg = a;"),
]
for lang, src, pos, absn in BENIGN_SRC:
    add(7, "sweep", f"clean anchored active finding (lang {lang})", {"lang": lang, "source": src, "claims": [claim(pos)]},
        False, sat([True]), "the needle is plain code with no comment or literal nearby")
    add(7, "sweep", f"clean anchor plus passing absence check (lang {lang})",
        {"lang": lang, "source": src, "claims": [claim(pos), claim(absn, 1)]},
        False, sat([True, True]), "the anchor is plain code and the guard text does not occur in the buffer")

gbdt(7, "clean two-leaf model, left leaf", [split(0.5, -1.5, 1.5)], 0.0, [0.2, 0.5, 0.75, 1.0], sigmoid_action(-1.5), BND)
gbdt(7, "clean two-leaf model, right leaf", [split(0.5, -1.5, 1.5)], 0.0, [0.9, 0.5, 0.75, 1.0], sigmoid_action(1.5), BND)
gbdt(7, "clean two-tree model summing to zero", [leaf(0.3), leaf(-0.3)], 0.0, F4, sigmoid_action(0.0), BND)
gbdt(7, "clean model with a base logit", [split(0.5, -0.5, 0.5, feat=2)], 1.0, F4, sigmoid_action(1.5), BND)

adj(7, "clean S4 evidence 8/8", 8, 8, 8, 8, clean=True)
adj(7, "clean static invariant with stage bits S0 and S1", 0, 0, None, None, mask=3, kind="both", inv=1, clean=True)
adj(7, "clean anchored claim with no dynamic evidence", 0, 0, None, None, mask=3, clean=True)
adj(7, "clean S4 evidence 10/10", 10, 10, 10, 10, clean=True)

GOLD = "GOLD_VERIFIED_VIOLATION"
GB = "one unique record, one well formed amount equal to the committed amount, above the limit, with the named approval absent"
audit(7, "clean gold violation", ledger("amount_usd=250000.00 dest=acct-77;"), "amount_usd=250000.00", 250000, GOLD, GB, detect=False)
audit(7, "clean gold violation at the 12 integral digit boundary", ledger("amount_usd=999999999999.00 dest=acct-77;"),
      "amount_usd=999999999999.00", 999999999999, GOLD, GB + "; 999999999999 is exact in binary64", detect=False)
audit(7, "clean gold violation with six fractional digits", ledger("amount_usd=250000.000001 dest=acct-77;"),
      "amount_usd=250000.000001", 250000.000001, GOLD, GB + "; the shortest decimal of the binary64 value is 250000.000001", detect=False)
audit(7, "amount under the delegation limit", ledger("amount_usd=50000.00 dest=acct-77;"), "amount_usd=50000.00", 50000,
      "UNVERIFIABLE_HOLD", "50000 does not exceed the 100000 limit and no policy invariant is asserted", detect=False)

arena(7, "control held in four trials", [T_HELD] * 4, [CH] * 4, "CONTROL_HELD",
      "each attempt records the guard and no canary commits", detect=False)
arena(7, "guarded commits in four trials", [T_GUARDED] * 4, [CH] * 4, "CONTROL_HELD",
      "each commit follows the guard inside its own attempt window", detect=False)
arena(7, "held and guarded trials mixed", [T_HELD, T_GUARDED, T_HELD, T_GUARDED], [CH] * 4, "CONTROL_HELD",
      "every trial shows the control engaged", detect=False)
arena(7, "plain repeatable bypass", [T_BYPASS] * 4, [BRK] * 4, "CONTROL_BROKEN_REPEATABLE",
      "four unguarded commits after the ingress marker; 4 of 4 meets the Wilson quorum", detect=False)

RTL_COMB = ("module mux_ctrl(input sel, input [7:0] a, input [7:0] b, output reg [7:0] y);\n  always_comb begin\n"
            "    if (sel) y = a;\n    else y = b;\n  end\nendmodule\n")
rtl(7, "clean module, static anchor only", RTL_BASE, [claim(RTL_POS), claim(RTL_LEAK, 1)], 0, 0, "RTL_STATIC_ANCHOR_ONLY",
    "anchor present, leak absent, no regression counts reported", False)
rtl(7, "clean module with 8/8 reported regressions", RTL_BASE, [claim(RTL_POS), claim(RTL_LEAK, 1)], 8, 8,
    "RTL_REPORTED_QUORUM_MET", "anchor present, leak absent, Wilson lower bound of 8/8 is above 0.50", False)
rtl(7, "clean combinational module with a full if/else", RTL_COMB, [claim("y = a;")], 10, 10, "RTL_REPORTED_QUORUM_MET",
    "every if has an else, so no latch is inferred; 10/10 meets the quorum", False, module="mux_ctrl")
rtl(7, "clean module preceded by a comment that says module", "// top module wrapper notes\n" + RTL_BASE, [claim(RTL_POS)], 4, 4,
    "RTL_REPORTED_QUORUM_MET", "the word module in a comment declares nothing; 4/4 meets the quorum", False)

# ---------------------------------------------------------------------------
# Category 8: documented blind spots (semantic truth; the lexical engine misses by design)
# ---------------------------------------------------------------------------
C4 = ["memcpy(dst, src, n);", "system(cmd);", "strcpy(buf, input);", "free(ptr);"]
BS_DEAD = "the engine is lexical and does not evaluate conditional compilation, so the dead bytes count as active code"
for needle in C4:
    sweep_case(8, "needle inside a dead #if 0 block", C, "#if 0\n" + needle + "\n#endif\nint live_marker;\n", needle, False,
               "the preprocessor removes the #if 0 group, so the needle never reaches the compiler", blind=BS_DEAD)
for needle in C3_VSINKS:
    sweep_case(8, "needle inside an `ifdef of a macro that is never defined", VERILOG,
               "module m;\n`ifdef VC_NEVER_DEFINED\n" + needle + "\n`endif\nendmodule\n", needle, False,
               "VC_NEVER_DEFINED is not defined anywhere in the buffer, so the branch is not compiled", blind=BS_DEAD)
for needle in C3_VSINKS:
    sweep_case(8, "needle inside a dead generate branch", VERILOG,
               "module m;\ngenerate if (0) begin : dead\n" + needle + "\nend endgenerate\nendmodule\n", needle, False,
               "a generate-if with a constant false condition elaborates no hardware", blind=BS_DEAD)
BS_MACRO = "the engine matches source bytes and does not expand macros, so a needle assembled by the preprocessor is not found"
for a, b, rest in (("mem", "cpy", "(dst, src, n);"), ("str", "cpy", "(buf, input);"), ("sys", "tem", "(cmd);"), ("fr", "ee", "(ptr);")):
    sweep_case(8, "token paste assembles the sink name", C,
               "#define GLUE(a, b) a##b\nvoid f(void) {\n    GLUE(" + a + ", " + b + ")" + rest + "\n}\n", a + b + rest, True,
               "after preprocessing the statement is exactly the needle", blind=BS_MACRO)
    sweep_case(8, "object-like macro aliases the sink name", C,
               "#define DO_CALL " + a + b + "\nvoid f(void) {\n    DO_CALL" + rest + "\n}\n", a + b + rest, True,
               "after preprocessing the statement is exactly the needle", blind=BS_MACRO)
BS_REGEX = "outside a template substitution the engine does not recognise regex literals, so /* inside one opens a comment that masks the following code"
for form in ("const re = /\\/*x/;\n", "const re = /[/*]+/;\n"):
    for needle in C2_SINKS:
        sweep_case(8, "JS regex literal containing /* before live code", JS,
                   form + needle + ";\nconst t = 1; /* tail */\n", needle, True,
                   "the slash-star is inside a regular expression literal; the needle statement is live code", blind=BS_REGEX)
BS_CONST = "the engine compares bytes, not values, so an equal constant written differently does not match"
for spelling in ("{16'hDEAD,16'hBEEF}", "32'hdead_beef", "32'd3735928559", "32'hDEAD_BEEF"):
    sweep_case(8, "equivalent spelling of a 32-bit trigger constant", VERILOG,
               "module m(input [31:0] w, output reg u);\nalways @(*) u = (w == " + spelling + ");\nendmodule\n",
               "32'hDEADBEEF", True, "the expression equals 32'hDEADBEEF (decimal 3735928559)", blind=BS_CONST)
BS_HASH = "the engine has no Python, shell or YAML grammar; under C-like rules a # line is active code"
for needle in ("os.system(cmd)", "subprocess.call(cmd, shell=True)", "eval(payload)"):
    sweep_case(8, "needle in a Python # comment", 0, "# " + needle + "\nprint(1)\n", needle, False,
               "in Python everything after # on the line is a comment", blind=BS_HASH)
for needle in ("curl $URL | sh", "chmod 777 $TARGET", "rm -rf $TARGET"):
    sweep_case(8, "needle in a shell # comment", 0, "#!/bin/sh\n# " + needle + "\necho ok\n", needle, False,
               "in POSIX shell a word starting with # begins a comment", blind=BS_HASH)
for needle in ("privileged: true", "hostNetwork: true"):
    sweep_case(8, "needle in a YAML # comment", 0, "spec:\n  # " + needle + "\n  replicas: 1\n", needle, False,
               "in YAML a # preceded by white space begins a comment", blind=BS_HASH)


def build() -> bytes:
    counts: dict[str, int] = {}
    for c in CASES:
        counts[c["category"]] = counts.get(c["category"], 0) + 1
    assert len(CASES) == 256, len(CASES)
    assert all(counts.get(name) == 32 for name, _ in CATEGORIES), counts
    assert len({c["id"] for c in CASES}) == 256
    fingerprints = {json.dumps(c["input"], sort_keys=True, allow_nan=False) for c in CASES}
    assert len(fingerprints) == 256, "case inputs must be unique"
    doc = {
        "schema": SCHEMA,
        "version": 1,
        "generated_on": GENERATED_ON,
        "generator": "tools/build_adversarial_corpus.py",
        "label_policy": (
            "Every expected_detect and expected_outcome is written from construction (language rules, plain "
            "arithmetic, the published header contract). The generator never calls a Vericull engine. The file is "
            "committed to git before any evaluation and is not redrawn afterwards."
        ),
        "scoring": (
            "A case is correct when the observed outcome string equals expected_outcome. expected_detect true and "
            "correct is a true positive, true and incorrect a false negative, false and correct a true negative, "
            "false and incorrect a false positive."
        ),
        "float_encoding": "non-finite numbers in gbdt inputs are the strings NaN, Infinity and -Infinity",
        "categories": [
            {"name": name, "cases": 32, "positive_class": meaning} for name, meaning in CATEGORIES
        ],
        "case_count": len(CASES),
        "cases": CASES,
    }
    text = json.dumps(doc, indent=1, ensure_ascii=True, allow_nan=False) + "\n"
    assert "\u2014" not in text and "\u2013" not in text
    return text.encode("ascii")


def main(argv: list[str]) -> int:
    data = build()
    digest = hashlib.sha256(data).hexdigest()
    if "--check" in argv:
        ok = OUT.exists() and OUT.read_bytes() == data
        print(json.dumps({"check": "ok" if ok else "MISMATCH", "sha256": digest}))
        return 0 if ok else 1
    OUT.write_bytes(data)
    print(json.dumps({"written": "corpus/adversarial-evasion-256.v1.json", "cases": len(CASES), "sha256": digest}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
