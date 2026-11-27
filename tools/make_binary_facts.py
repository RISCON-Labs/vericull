#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Write public/audit/binary-facts.json: what can be stated about the compiled native engines
themselves, beside the source hash the site already publishes.

Two kinds of statement are kept apart. Function starts, calls and unknowns come from the DomainRE
native core (several engines, graded by how many agree; the run is sealed and repeated here).
Exports, imports and system-call instructions come from the toolchain's own nm and objdump, one
source each. The core stays in its own project: this tool only reads its report and asks it to
repeat the run. Nothing here is signed with the Vericull publisher key.

    python3.13 tools/make_binary_facts.py --evidence DIR --core DOMAIN_RE --ntsb AI_NTSB \
        --ntsb-release-run DIR --date YYYY-MM-DD

DIR holds targets/<group>/<file> and core/<group>/{report.json,facts.sqlite} as written by
`domainre native <file> --out core/<group> --no-ghidra`.
"""
import argparse
import ctypes
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

SITE = Path(__file__).resolve().parents[1]
OUT = SITE / "public" / "audit"
SCHEMA = "vericull.binary-facts.v1"
CORE_FILES = ("native.py", "facts.py", "adjudicate.py", "calibration.json", "engines/flow.py", "engines/macho.py",
              "engines/llvm.py", "engines/objdump.py", "engines/tables.py", "engines/words.py", "engines/ghidra.py")
# What an import is for. A symbol in none of these families is listed as "other" and fails the check.
FAMILIES = (
    ("memory", re.compile(r"^(mem(cpy|set|move|cmp)|bzero|malloc|calloc|realloc|free|_Zn[wa]m\w*|_Zd[la]Pv\w*)$")),
    # The last three names are exact Itanium C++ ABI symbols the ABI-402 export guard (vc_guard in
    # native/vericull_core.cpp) needs; none is a pattern:
    #   _ZSt9terminatev   std::terminate(), called if an exception leaves the noexcept guard
    #   _ZTISt9exception  typeinfo for std::exception, matched by `catch (const std::exception&)`
    #   _ZTIi             typeinfo for int, thrown by the self-test `throw 42` that exercises `catch (...)`
    ("c++ runtime", re.compile(r"^(_Unwind_\w+|__cxa_\w+|__gxx_personality_v0|__stack_chk_(fail|guard)|dyld_stub_binder|"
                               r"__gmon_start__|_ITM_\w+|(_ZT[IVS]|_ZN)St\d+(logic_error|length_error|out_of_range|"
                               r"invalid_argument|runtime_error|bad_alloc|bad_array_new_length)\w*|"
                               r"_ZSt9terminatev|_ZTISt9exception|_ZTIi)$")),
    ("math", re.compile(r"^(exp|log|log2|log10|sqrt|pow|floor|ceil|fabs|tanh|round)[fl]?$")),
)
SYSCALL = {"arm64": re.compile(r"\bsvc\b"), "x86_64": re.compile(r"\b(syscall|sysenter|int\s+\$0x80)\b")}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(argv, cwd=None):
    done = subprocess.run(argv, cwd=cwd, capture_output=True, text=True)
    if done.returncode:
        raise SystemExit(f"{' '.join(map(str, argv))} failed:\n{done.stdout}{done.stderr}")
    return done.stdout + done.stderr


def plain(name, elf):
    """A symbol as the linker names it on every platform: no Mach-O underscore, no glibc version."""
    return name.split("@")[0] if elf else name[1:] if name.startswith("_") else name


def symbols(binary, elf):
    dynamic = ["-D"] if elf else []
    exported = [line.split()[-1] for line in run(["nm", *dynamic, "-g", "--defined-only", binary]).splitlines() if " T " in line]
    imported = [line.split()[-1] for line in run(["nm", *dynamic, "-u", binary]).splitlines() if line.strip()]
    return sorted(plain(name, elf) for name in exported), sorted(plain(name, elf) for name in imported)


def family(name):
    return next((label for label, pattern in FAMILIES if pattern.match(name)), "other")


def check(key, claim, outcome, basis, **detail):
    return {"id": key, "claim": claim, "outcome": "confirmed" if outcome else "refuted", "basis": basis, "detail": detail}


def imports_check(imported, basis):
    grouped = {}
    for name in imported:
        grouped.setdefault(family(name), []).append(name)
    return check("imports-are-memory-runtime-math",
                 "Every symbol the library asks the system for is memory handling, the C++ runtime or math: "
                 "none opens a file, a socket, a process, a clock, the environment or a random source.",
                 "other" not in grouped, basis, by_family=grouped, count=len(imported))


def syscall_check(binary, arch):
    listing = run(["objdump", "-d", "--no-show-raw-insn", binary])
    count = sum(1 for line in listing.splitlines() if SYSCALL[arch].search(line.split("\t", 1)[-1]))
    return check("no-system-call-instructions", "A linear disassembly of the executable sections shows no instruction that enters the kernel directly.",
                 count == 0, "objdump -d", found=count)


def core_reading(folder, core, python):
    """The core's graded report, cut to what is published, after asking the core to repeat the run."""
    found = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    again = run([python, "-B", "-m", "domainre", "recheck", str(folder), "--expect", found["seal"]], cwd=core)
    repeated = dict(part.split(": ") for part in again.splitlines()[0].split(" ", 1)[1].split("  "))   # "<hash> flow: same  stubs: same"
    if set(repeated) != {row["engine"] for row in found["engines"]}:
        raise SystemExit(f"the core's answer names other engines than the report for {folder}:\n{again}")
    if "intact" not in again.split() or any(value == "different" for value in repeated.values()):
        raise SystemExit(f"the core does not say the same again for {folder}:\n{again}")
    store = sqlite3.connect(folder / "facts.sqlite")
    try:
        text = store.execute("select text_start, text_stop from artifact").fetchone()
        examined = store.execute("select coalesce(sum(c.stop - c.start), 0) from coverage c join run r on r.id = c.run "
                                 "where r.engine = 'flow' and c.state = 'examined'").fetchone()[0]
        calls = dict(store.execute("select reason, count(*) from observation where kind = 'import-call' group by reason order by reason"))
        said = dict(store.execute("select kind, count(*) from observation o join run r on r.id = o.run where r.engine = 'flow' group by kind"))
    finally:
        store.close()
    starts = found["function_starts"]
    return {
        "read": True, "seal": found["seal"],
        "repeat": {"store_intact": True, "engines_said_the_same": repeated},
        "engines": [{key: row[key] for key in ("engine", "version", "status", "digest", "note", "said")} for row in found["engines"]],
        "code": {"text_bytes": text[1] - text[0], "examined_bytes": examined},
        "function_starts": {"total": starts["total"],
                            "grades": {tier: {"count": row["count"], "measured": row["measured"], "held_out": row["held_out"]}
                                       for tier, row in starts["tiers"].items()},
                            "single_on_a_reason_not_yet_measured": starts["on_an_unmeasured_reason"]},
        "calls": {"direct": said.get("call", 0), "to_imports": sum(calls.values()), "to_imports_by_symbol": {plain(k, False): v for k, v in calls.items()},
                  "functions_that_never_return": said.get("no-return", 0), "seen_by": "flow only"},
        "unknowns": {kind: row["count"] for kind, row in found["unknowns"].items()},
        "measured_on": found["calibration"], "held_out_on": found["held_out"],
    }


def reader(core, python):
    tree = hashlib.sha256()
    for name in CORE_FILES:
        tree.update(f"{name}\0{sha(core / 'domainre' / name)}\n".encode())
    version = run([python, "-B", "-c", "import domainre, domainre.engines.flow as f; print(domainre.__version__, f.VERSION)"], cwd=core).split()
    library = ctypes.CDLL("/Library/Developer/CommandLineTools/usr/lib/libLTO.dylib")
    library.lto_get_version.restype = ctypes.c_char_p
    return {"name": "DomainRE native core", "package_version": version[0], "flow_engine_version": version[1],
            "files_sha256": tree.hexdigest(), "files": list(CORE_FILES), "calibration_sha256": sha(core / "domainre" / "calibration.json"),
            "decoder": {"library": "libLTO.dylib (Apple Command Line Tools)", "version": library.lto_get_version().decode()},
            "ghidra": "left out", "python": run([python, "-V"]).strip()}


def toolchain():
    return {"compiler": run(["c++", "--version"]).splitlines()[0], "linker": run(["ld", "-v"]).splitlines()[0].replace("@(#)PROGRAM:", "").strip(),
            "system": f"macOS {run(['sw_vers', '-productVersion']).strip()} {run(['uname', '-m']).strip()}",
            "nm_objdump": run(["objdump", "--version"]).splitlines()[0]}


def vericull(evidence, core, python):
    binary = evidence / "targets" / "vericull" / "libvericull_core.dylib"
    header, source = SITE / "include" / "vericull_core.h", SITE / "native" / "vericull_core.cpp"
    manifest = json.loads((SITE / "public" / "releases" / "manifest.json").read_text(encoding="utf-8"))
    source_hash = hashlib.sha256(header.read_bytes() + b"\n" + source.read_bytes()).hexdigest()   # as tools/make_dossiers.py computes it
    built, ran = [], set()
    with tempfile.TemporaryDirectory() as work:
        for index in (1, 2):   # the SDK's own Makefile, writing somewhere else; make prints the compiler line it ran
            target = Path(work) / str(index) / binary.name
            target.parent.mkdir()
            said = run(["make", "-C", str(SITE / "native"), f"LIB_TARGET={target}", "all"])
            ran.add(next(line for line in said.splitlines() if "vericull_core.cpp" in line).replace(str(target), binary.name))
            built.append(sha(target))
    if len(ran) != 1:
        raise SystemExit(f"make ran different compiler lines: {sorted(ran)}")
    declared = sorted(set(re.findall(r"\b(vericull_\w+)\s*\(", re.sub(r"/\*.*?\*/", "", header.read_text(encoding="utf-8"), flags=re.S))))
    exported, imported = symbols(binary, False)
    shutil.copyfile(binary, OUT / binary.name)
    return {
        "id": "vericull-core", "title": "Vericull native core",
        "role": "Reference build of the native source published in the SDK. The live site runs the JavaScript engine on "
                "Cloudflare Workers; this library is what the SDK's native Makefile produces on macOS arm64.",
        "source": {"native_source_sha256": source_hash, "files": {"include/vericull_core.h": sha(header), "native/vericull_core.cpp": sha(source)}},
        "build": {"command": "make -C native", "compiler_line": ran.pop(), "rebuilt_here": built},
        "binary": {"file": binary.name, "path": f"/audit/{binary.name}", "sha256": sha(binary), "bytes": binary.stat().st_size,
                   "format": "mach-o", "arch": "arm64"},
        "exports": exported, "imports": imported,
        "core": core_reading(evidence / "core" / "vericull", core, python),
        "checks": [
            check("source-is-the-published-source", "The library was built from the source whose hash the release manifest publishes.",
                  source_hash == manifest["native_source_sha256"], "SHA-256 of header, a newline and the source, against releases/manifest.json",
                  manifest=manifest["native_source_sha256"]),
            check("rebuild-gives-the-same-file", "Building that source again with the stated command gives this file, byte for byte.",
                  set(built) == {sha(binary)}, "two fresh builds through native/Makefile on the stated toolchain", builds=built),
            check("exports-equal-header", "The library exports exactly the functions the public header declares.",
                  exported == declared, "nm -g --defined-only against include/vericull_core.h",
                  only_in_header=sorted(set(declared) - set(exported)), only_in_library=sorted(set(exported) - set(declared))),
            imports_check(imported, "nm -u"),
            syscall_check(binary, "arm64"),
        ],
    }


def ntsb(evidence, core, python, project, release_run):
    native = project / "app" / "engine" / "native_core"
    source = native / "ai_incident_forensics.cpp"
    loader = (project / "app" / "engine" / "prod_engine" / "ai_incident_re_engine.py").read_text(encoding="utf-8")
    bound = sorted(set(re.findall(r"\blib\.(aif_\w+)\.", loader)))
    recorded = json.loads(next(line for line in (release_run / "linux-native.txt").read_text(encoding="utf-8").splitlines()
                               if line.startswith('{"engine"')))
    listed = dict(reversed(line.split("  ", 1)) for line in (release_run / "release-source.sha256").read_text(encoding="utf-8").splitlines() if "  " in line)
    out = []
    for name, elf, arch, role in (
            ("libai_incident_forensics.so", True, "x86_64",
             "The file the AI-NTSB deployment loads on Linux x86_64."),
            ("libai_incident_forensics.dylib", False, "arm64",
             "The macOS arm64 build of the same source, used for local runs. Not the deployed file.")):
        binary = evidence / "targets" / "ntsb" / name
        if sha(binary) != sha(native / name):
            raise SystemExit(f"{name}: the copy in the evidence folder is not the file in the project")
        exported, imported = symbols(binary, elf)
        checks = [
            check("is-the-file-in-the-release", "This is the library file in the source snapshot of the release run named in the basis.",
                  listed.get(f"engine/native_core/{name}") == sha(binary), f"release run {release_run.name}, release-source.sha256"),
            check("loader-binds-only-exports", "Every function the production loader binds is exported by the library.",
                  set(bound) <= set(exported), "nm -g --defined-only against prod_engine/ai_incident_re_engine.py",
                  bound=bound, exported_not_bound=sorted(set(exported) - set(bound))),
            imports_check(imported, "nm -D -u" if elf else "nm -u"),
            syscall_check(binary, arch),
        ]
        if elf:
            checks.insert(1, check("is-the-file-verified-on-linux", "This is the library the release run loaded and verified on Linux x86_64, 25 cases.",
                                   recorded["librarySha256"] == sha(binary) and len(recorded["cases"]) == 25,
                                   f"release run {release_run.name}, linux-native.txt", cases=len(recorded["cases"])))
            reading = {"read": False, "why": "The core reads thin Mach-O files only. No function-start, call or unknown facts exist for this file."}
        else:
            reading = core_reading(evidence / "core" / "ntsb", core, python)
        out.append({
            "id": f"ntsb-forensics-{'linux' if elf else 'macos'}", "title": f"AI-NTSB forensics core ({'Linux x86_64' if elf else 'macOS arm64'})",
            "role": role, "source": {"files": {"engine/native_core/ai_incident_forensics.cpp": sha(source)}},
            "binary": {"file": name, "path": None, "sha256": sha(binary), "bytes": binary.stat().st_size,
                       "format": "elf" if elf else "mach-o", "arch": arch},
            "exports": exported, "imports": imported, "core": reading, "checks": checks})
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    for name in ("evidence", "core", "ntsb", "ntsb-release-run", "date"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    evidence, core = Path(args.evidence).resolve(), Path(args.core).resolve()
    OUT.mkdir(parents=True, exist_ok=True)
    targets = [vericull(evidence, core, sys.executable), *ntsb(evidence, core, sys.executable, Path(args.ntsb).resolve(), Path(args.ntsb_release_run).resolve())]
    record = {
        "schema": SCHEMA, "generated_on": args.date,
        "what_this_is": "Facts about the compiled native engines, read from the binaries. Function starts, calls and unknowns come "
                        "from a reverse-engineering core that grades each fact by how many independent engines state it; exports, "
                        "imports and system-call instructions come from nm and objdump.",
        "signature": {"vericull_publisher_key": False,
                      "why": "The core's seal chains the digest of every engine run. It is checked by running the core again, "
                             "not with the Vericull receipt key, which signs adjudication receipts only."},
        "reader": reader(core, sys.executable), "toolchain": toolchain(), "targets": targets,
        "not_covered": [
            "What the functions compute. These facts are boundaries, calls and imports.",
            "The JavaScript engine the live Vericull site runs, and the Python engine.",
            "Function-level facts for the AI-NTSB Linux library: the core does not read ELF.",
            "Ghidra was left out, so 'agreed' is agreement among the flow engine, the unwind table, the symbol table and the stub table.",
            "Builds on other compilers or systems. The byte-for-byte rebuild holds for the toolchain stated here.",
            "Whether the running AI-NTSB deployment still holds that Linux file: the record ties it to the release run, not to a read of the live service.",
        ],
    }
    (OUT / "binary-facts.json").write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for target in targets:
        print(target["id"], *(f"{row['id']}={row['outcome']}" for row in target["checks"]), sep="\n  ")


if __name__ == "__main__":
    main()
