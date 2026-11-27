#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Clean-room Phase 4 witness runner executed inside an unpacked vericull-witness-kit-v4 directory.

Runs 8 independent verification stages from source inside a freshly unpacked kit (used on both
AWS EC2 Amazon Linux 2023 arm64 and Azure VM Ubuntu 22.04 x86-64):
  1. Verifies KIT_SHA256SUMS.txt (exact 12 files), hashes sdk-archive/vericull-oss-sdk-v4.tar.gz
     directly against --sdk-sha256 (M-05), unpacks the SDK archive safely, and verifies all 34
     files in SHA256SUMS.txt.
  2. Verifies combined native_source_sha256 == SHA-256(include/vericull_core.h + "\\n" + native/vericull_core.cpp).
  3. Clean compiles libvericull_core.{so,dylib} and runs the native C smoke test.
  4. Compiles unmodified native/vericull_core.cpp + tests/formal/asan_boundary_harness.c under
     ASan+UBSan, executes all 2,048 seeded boundary vectors, AND builds + runs the R3-15
     reachability fault control requiring clean build success followed by expected failure (M-02).
  5. Runs full SDK make test (34 files, 3 Python verifiers, 5 Suite presets).
  6. Executes 6/6 Reference Oracles (C++17 native + Python, 0 divergences on multi-runtime checks).
  7. Executes 9/9 Constant-Mutation Negative Controls (strict 6x6 diagonal matrix).
  8. Executes all 256 pre-committed adversarial benchmark cases (212 C++17+Python + 44 Python,
     0 divergences, 224/224 non-blind-spot, 32/32 disclosed blind-spot misses) PLUS a clean
     baseline pass and 2 Ed25519 tamper negative controls requiring expected rejection output
     with no Python traceback (M-02).

Emits one compact VERICULL-WITNESS-BEGIN ... VERICULL-WITNESS-END JSON frame (< 3500 bytes,
schema vericull.cloud-witness.v2) for strict validation by clouds/parse_witness_frame.py.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "vericull.cloud-witness.v2"
EXPECTED_KIT_FILES = 12
EXPECTED_NATIVE_SOURCE_SHA256 = "62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01"
EXPECTED_KEY_HEX = "418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e"
# RFC 8032 Section 7.1 Test Vector 1 valid-curve Ed25519 public key (not the publisher key).
WRONG_KEY_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
EXPECTED_BUNDLE_HASH = "95794f66e1f469b48a4d5b981581f77369c9f58835c29e344743ab9bdf4b7b71"
SDK_TOP_PREFIX = "vericull-oss-sdk-v4/"
R3_15_GUARD_SNIPPET = """            if (visited != tree.num_nodes) {
                return -2;
            }"""

VERIFY_FAIL_LINE_RE = re.compile(r"^FAIL  (?:(VC-\d{4}-\d{3}): )?(.+)$")
TP_PROB_MISMATCH_RE = re.compile(r"^tp_probability mismatch \([0-9]+(?:\.[0-9]+)? != 0\.0001\)$")

# R6-L1: Separate parameterized diagnostics from whitelisted literal verifier messages using
# explicit (record_id, kind_tag, literal_msg) 3-tuples so raw verifier text can never collide
# with an internal classifier label.
ALLOWED_LITERAL_DIAGS = frozenset({
    "canonical record payload diverges from recomputed adjudication",
    "record_sha256 mismatch",
    "Ed25519 signature invalid",
    "bundle_sha256 mismatch",
    "pinned --bundle-hash mismatch",
    "bundle Ed25519 signature invalid",
    "untrusted signer_pubkey_hex",
    "bundle signing.public_key_hex is not the verification key",
})

EXPECTED_TAMPER_DOSSIER_DIAGS = frozenset({
    ("VC-2026-401", "PARAM_TP_PROB_MISMATCH", None),
    ("VC-2026-401", "LITERAL", "canonical record payload diverges from recomputed adjudication"),
    ("VC-2026-401", "LITERAL", "record_sha256 mismatch"),
    ("VC-2026-401", "LITERAL", "Ed25519 signature invalid"),
    ("BUNDLE", "LITERAL", "bundle_sha256 mismatch"),
    ("BUNDLE", "LITERAL", "pinned --bundle-hash mismatch"),
    ("BUNDLE", "LITERAL", "bundle Ed25519 signature invalid"),
})

EXPECTED_WRONG_KEY_DIAGS = frozenset({
    *(
        item
        for cid in ("VC-2026-401", "VC-2026-402", "VC-2026-403", "VC-2026-404", "VC-2026-405")
        for item in (
            (cid, "LITERAL", "untrusted signer_pubkey_hex"),
            (cid, "LITERAL", "Ed25519 signature invalid"),
        )
    ),
    ("BUNDLE", "LITERAL", "bundle signing.public_key_hex is not the verification key"),
    ("BUNDLE", "LITERAL", "bundle Ed25519 signature invalid"),
})


def parse_verify_diagnostics(stderr_text: str) -> list[tuple[str, str, str | None]] | None:
    """R4-L1 / R5-L1 / R6-L1: Parse vericull_verify.py stderr strictly into typed
    (record_id, kind_tag, literal_msg) 3-tuples.

    Rejects any stderr lacking a trailing newline, containing blank lines or leading/trailing
    whitespace, or containing any message outside the explicit regex/literal whitelist.
    """
    if not stderr_text or not stderr_text.endswith("\n"):
        return None
    lines = stderr_text.splitlines()
    if not lines:
        return None
    parsed: list[tuple[str, str, str | None]] = []
    for line in lines:
        if not line:
            return None
        m = VERIFY_FAIL_LINE_RE.fullmatch(line)
        if not m:
            return None
        rec_id = m.group(1) or "BUNDLE"
        msg = m.group(2)
        if TP_PROB_MISMATCH_RE.fullmatch(msg):
            parsed.append((rec_id, "PARAM_TP_PROB_MISMATCH", None))
        elif msg in ALLOWED_LITERAL_DIAGS:
            parsed.append((rec_id, "LITERAL", msg))
        else:
            return None
    return parsed


def verify_tamper_control_output(control: str, rc: int, stdout_text: str, stderr_text: str) -> bool:
    """R4-L1 / R5-L1 / R6-L1: Verify rc == 1, strict 0-byte stdout, and exact typed diagnostic set."""
    if rc != 1 or stdout_text != "":
        return False
    parsed = parse_verify_diagnostics(stderr_text)
    if parsed is None:
        return False
    expected = EXPECTED_TAMPER_DOSSIER_DIAGS if control == "tampered_dossier" else EXPECTED_WRONG_KEY_DIAGS
    return len(parsed) == len(expected) and frozenset(parsed) == expected


def sha256_path(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run_step(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> tuple[bool, int, str, str, str]:
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)
    tail = (proc.stdout + "\n" + proc.stderr).strip().splitlines()[-4:]
    return proc.returncode == 0, proc.returncode, " | ".join(tail)[:260], proc.stdout, proc.stderr


def verify_sums_file(base_dir: Path, sums_file: Path) -> tuple[bool, int, list[str]]:
    if not sums_file.is_file():
        return False, 0, [f"missing {sums_file.name}"]
    lines = [
        ln.strip().split("  ", 1)
        for ln in sums_file.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    bad = []
    for digest, rel in lines:
        target = base_dir / rel
        if not target.is_file() or sha256_path(target) != digest:
            bad.append(rel)
    return (len(lines) > 0 and not bad), len(lines), bad


def safe_unpack_sdk(sdk_tar: Path, dst_sdk_dir: Path) -> None:
    """Safely extract vericull-oss-sdk-v4.tar.gz into dst_sdk_dir (refusing traversal or links)."""
    dst_sdk_dir.mkdir(parents=True, exist_ok=True)
    resolved_dst = dst_sdk_dir.resolve()
    with tarfile.open(sdk_tar, mode="r:gz") as tf:
        for member in tf.getmembers():
            if member.issym() or member.islnk():
                raise ValueError(f"refusing symlink/hardlink in SDK archive: {member.name}")
            if not member.isfile():
                continue
            name = member.name.lstrip("./")
            if not name.startswith(SDK_TOP_PREFIX):
                raise ValueError(f"unexpected SDK archive member outside {SDK_TOP_PREFIX}: {name}")
            rel = name[len(SDK_TOP_PREFIX) :]
            out_path = (dst_sdk_dir / rel).resolve()
            if resolved_dst not in out_path.parents:
                raise ValueError(f"path traversal refused in SDK archive: {name}")
            out_path.parent.mkdir(parents=True, exist_ok=True)
            fobj = tf.extractfile(member)
            if fobj is None:
                raise ValueError(f"unable to extract {name}")
            out_path.write_bytes(fobj.read())
            if (member.mode & 0o111) or rel.endswith((".py", ".sh")):
                out_path.chmod(0o755)


def run_asan_and_r315(staged: Path, work: Path) -> tuple[bool, int, bool, bool, str]:
    """M-02: Separate build success from execution result so build failures never count as caught."""
    work.mkdir(parents=True, exist_ok=True)
    san_flags = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-O1", "-g"]
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

    def build_binary(cpp_src: Path, tag: str) -> tuple[bool, Path | None, str]:
        core_obj = work / f"core_{tag}.o"
        harn_obj = work / f"harn_{tag}.o"
        exe = work / f"asan_{tag}"
        ok1, _, t1, _, _ = run_step(
            ["c++", "-std=c++17", "-ffp-contract=off", "-Wall", "-Wextra", "-Werror",
             *san_flags, "-I", str(staged / "include"), "-c", str(cpp_src), "-o", str(core_obj)],
            work,
        )
        if not ok1:
            return False, None, f"cxx:{t1}"
        ok2, _, t2, _, _ = run_step(
            ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror",
             *san_flags, "-I", str(staged / "include"),
             "-c", str(staged / "tests/formal/asan_boundary_harness.c"), "-o", str(harn_obj)],
            work,
        )
        if not ok2:
            return False, None, f"cc:{t2}"
        ok3, _, t3, _, _ = run_step(["c++", *san_flags, str(core_obj), str(harn_obj), "-o", str(exe)], work)
        if not ok3:
            return False, None, f"link:{t3}"
        return True, exe, ""

    orig_cpp = staged / "native/vericull_core.cpp"
    clean_built, clean_exe, clean_btail = build_binary(orig_cpp, "clean")
    ok = False
    vectors = 0
    tail = clean_btail
    if clean_built and clean_exe is not None:
        run_ok, _, tail, out, _ = run_step([str(clean_exe)], work, env=env)
        if run_ok:
            try:
                parsed = json.loads(out.strip().splitlines()[-1])
                ok = (
                    parsed.get("status") == "PASS"
                    and int(parsed.get("vectors", 0)) == 2048
                    and int(parsed.get("abi_version", 0)) == 402
                )
                vectors = int(parsed.get("vectors", 0))
            except Exception as exc:
                ok = False
                tail = f"parse:{exc}"

    # R3-15 reachability fault-injection negative control: MUST compile+link cleanly first,
    # then fail at runtime with the expected harness assertion diagnostic (M-02).
    r315_build_ok = False
    r315_caught = False
    cpp_txt = orig_cpp.read_text(encoding="utf-8")
    if cpp_txt.count(R3_15_GUARD_SNIPPET) == 1:
        mut_cpp = work / "vericull_core_r315_mut.cpp"
        mut_cpp.write_text(
            cpp_txt.replace(R3_15_GUARD_SNIPPET, "            (void)visited; /* FAULT_INJECT_R3_15_REMOVED */", 1),
            encoding="utf-8",
        )
        r315_build_ok, mut_exe, mut_btail = build_binary(mut_cpp, "r315mut")
        if r315_build_ok and mut_exe is not None:
            mut_ok, mut_rc, mut_tail, mut_out, mut_err = run_step([str(mut_exe)], work, env=env)
            combined = mut_out + "\n" + mut_err
            # R2-M1: Accept ONLY the R3-15-specific harness assertions (lines 196 / 209), never generic "fail".
            expected_diag = (
                "R3-15 disconnected unreachable component must return VERICULL_E_INVALID" in combined
                or "R3-15 disconnected leaf must return VERICULL_E_INVALID" in combined
            )
            r315_caught = (not mut_ok) and (mut_rc != 0) and expected_diag
            if not r315_caught:
                tail = f"r315_unexpected:{mut_rc}:{mut_tail}"
        else:
            tail = f"r315_build_error:{mut_btail}"
    else:
        tail = "r315_snippet_missing"

    return ok, vectors, r315_build_ok, r315_caught, tail


def run_adversarial_256_cpp_py(staged: Path, lib_path: Path) -> tuple[bool, int, int, int, str]:
    """Run all 256 pre-committed adversarial cases across compiled C++17 native + Python lanes."""
    try:
        sys.path.insert(0, str(staged))
        spec = importlib.util.spec_from_file_location("vc_adv_bench", staged / "tools/run_adversarial_benchmark.py")
        if spec is None or spec.loader is None:
            return False, 0, 0, -1, "cannot load run_adversarial_benchmark.py"
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        dataset = json.loads((staged / "corpus/adversarial-evasion-256.v1.json").read_text(encoding="utf-8"))
        model = json.loads((staged / "native/vericull-gbdt-v4.json").read_text(encoding="utf-8"))
        lib = mod.load_native(lib_path)
        trees_c = mod.c_trees(model["trees"])

        cases = dataset["cases"]
        divs = 0
        non_blind_correct = 0
        non_blind_total = 0
        blind_misses = 0
        for c in cases:
            py_res = mod.python_case(c, model)
            res_map: dict[str, Any] = {"python": py_res}
            if c["tier"] == "core":
                res_map["native"] = mod.native_case(lib, c, model, trees_c)
            if mod.parity_divergences(res_map):
                divs += 1
            obs = py_res["outcome"]
            ok = obs == c["expected_outcome"]
            if c["category"] == mod.BLIND:
                if not ok:
                    blind_misses += 1
            else:
                non_blind_total += 1
                if ok:
                    non_blind_correct += 1
        all_ok = (
            len(cases) == 256
            and divs == 0
            and non_blind_total == 224
            and non_blind_correct == 224
            and blind_misses == 32
        )
        return all_ok, len(cases), non_blind_correct, divs, f"nb={non_blind_correct}/{non_blind_total} blind_miss={blind_misses} divs={divs}"
    except Exception as exc:
        return False, 0, 0, -1, f"exc:{type(exc).__name__}:{str(exc)[:180]}"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kit-dir", default=".")
    ap.add_argument("--kit-sha256", required=True)
    ap.add_argument("--sdk-sha256", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--provider", required=True)
    ap.add_argument("--python-bin", default=sys.executable)
    args = ap.parse_args(argv)

    kit_dir = Path(args.kit_dir).resolve()
    p4_dir = kit_dir / "phase4"
    sdk_archive_path = kit_dir / "sdk-archive" / "vericull-oss-sdk-v4.tar.gz"
    py = args.python_bin

    # 1a. Verify KIT_SHA256SUMS.txt (exact 12 files) and hash sdk-archive/vericull-oss-sdk-v4.tar.gz directly (M-05)
    kit_sums_ok, kit_sums_count, bad_kit_sums = verify_sums_file(kit_dir, kit_dir / "KIT_SHA256SUMS.txt")
    kit_sums_ok = kit_sums_ok and (kit_sums_count == EXPECTED_KIT_FILES)
    observed_sdk_archive_sha = sha256_path(sdk_archive_path) if sdk_archive_path.is_file() else ""
    sdk_archive_verified_directly = bool(observed_sdk_archive_sha) and (observed_sdk_archive_sha == args.sdk_sha256)

    sdk_sums_ok = False
    sdk_sums_count = 0
    bad_sdk_sums: list[str] = []
    native_src_sha = ""
    native_src_ok = False
    build_ok = False
    build_rc = -1
    build_tail = ""
    lib_sha = ""
    test_ok = False
    test_rc = -1
    test_tail = ""
    asan_ok = False
    asan_vectors = 0
    asan_r315_build_ok = False
    asan_r315_ok = False
    asan_tail = ""
    oracles_passed = 0
    oracles_total = 0
    oracles_divs = -1
    oracles_tail = ""
    neg_caught = 0
    neg_total = 0
    diag_exact = False
    neg_tail = ""
    adv_ok = False
    adv_cases = 0
    adv_nb_ok = 0
    adv_divs = -1
    adv_tail = ""
    ed25519_clean_ok = False
    nc1_caught = False
    nc2_caught = False
    tamper_tail = ""

    with tempfile.TemporaryDirectory(prefix="vericull-witness-stage-") as td:
        work = Path(td)
        sdk_dir = work / "sdk"
        if sdk_archive_verified_directly:
            safe_unpack_sdk(sdk_archive_path, sdk_dir)
            # 1b. Verify all 34 unpacked SDK SHA256SUMS.txt files
            sdk_sums_ok, sdk_sums_count, bad_sdk_sums = verify_sums_file(sdk_dir, sdk_dir / "SHA256SUMS.txt")
            sdk_sums_ok = sdk_sums_ok and (sdk_sums_count == 34)

            # 2. Verify combined native_source_sha256
            hdr_bytes = (sdk_dir / "include" / "vericull_core.h").read_bytes()
            cpp_bytes = (sdk_dir / "native" / "vericull_core.cpp").read_bytes()
            native_src_sha = hashlib.sha256(hdr_bytes + b"\n" + cpp_bytes).hexdigest()
            native_src_ok = native_src_sha == EXPECTED_NATIVE_SOURCE_SHA256

            # 3. Clean build + native smoke test
            run_step(["make", "-C", "native", "clean"], sdk_dir)
            build_ok, build_rc, build_tail, _, _ = run_step(["make", "-C", "native", "all", "smoke"], sdk_dir)
            ext = "dylib" if platform.system() == "Darwin" else "so"
            lib_path = sdk_dir / "native" / f"libvericull_core.{ext}"
            lib_sha = sha256_path(lib_path) if lib_path.is_file() else ""

            # 5. Full SDK make test
            test_ok, test_rc, test_tail, _, _ = run_step(
                ["make", f"PYTHON={py}", f"PYTHON_ISO={py} -I", "test"],
                sdk_dir,
            )

            # Stage combined repo view for stages 4, 6, 7, 8
            staged = work / "repo"
            shutil.copytree(sdk_dir, staged)
            for src_p in p4_dir.rglob("*"):
                if src_p.is_file():
                    rel = src_p.relative_to(p4_dir)
                    dst = staged / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src_p, dst)

            # 4. ASan+UBSan boundary harness (2,048 vectors + R3-15 fault control, M-02)
            asan_ok, asan_vectors, asan_r315_build_ok, asan_r315_ok, asan_tail = run_asan_and_r315(staged, work / "asan")

            # 6. 6/6 Reference Oracles (C++17 + Python)
            oracle_out = work / "oracles.json"
            o_ok, _, oracles_tail, _, _ = run_step(
                [py, "-I", str(staged / "tools/run_external_oracles.py"),
                 "--repo-root", str(staged), "--native-lib", str(lib_path),
                 "--skip-js", "--out", str(oracle_out), "--quiet"],
                staged,
            )
            if o_ok and oracle_out.is_file():
                odoc = json.loads(oracle_out.read_text(encoding="utf-8"))
                oracles_passed = int(odoc.get("oracles_passed", 0))
                oracles_total = int(odoc.get("oracles_total", 0))
                oracles_divs = int(odoc.get("total_divergences", -1))

            # 7. 9/9 Constant-Mutation Negative Controls (strict 6x6 diagonal)
            neg_out = work / "neg.json"
            n_ok, _, neg_tail, _, _ = run_step(
                [py, "-I", str(staged / "tests/oracle_negative_controls.py"),
                 "--repo-root", str(staged), "--skip-js", "--out", str(neg_out), "--quiet"],
                staged,
            )
            if n_ok and neg_out.is_file():
                ndoc = json.loads(neg_out.read_text(encoding="utf-8"))
                neg_caught = int(ndoc.get("controls_caught", 0))
                neg_total = int(ndoc.get("controls_total", 0))
                diag_exact = bool(ndoc.get("diagonal_6x6_exact", False))

            # 8a. 256-case adversarial benchmark (C++17 + Python)
            if lib_path.is_file():
                adv_ok, adv_cases, adv_nb_ok, adv_divs, adv_tail = run_adversarial_256_cpp_py(staged, lib_path)

            # 8b. Ed25519 baseline pass + 2 tamper controls requiring expected verification refusal (M-02)
            verify_script = sdk_dir / "public" / "verify" / "vericull_verify.py"
            dossiers_path = sdk_dir / "public" / "data" / "forensic-dossiers.json"
            base_ok, base_rc, base_tail, _, _ = run_step(
                [py, "-I", str(verify_script), str(dossiers_path), "--key", EXPECTED_KEY_HEX, "--bundle-hash", EXPECTED_BUNDLE_HASH],
                sdk_dir,
            )
            ed25519_clean_ok = base_ok and (base_rc == 0)
            if ed25519_clean_ok:
                tampered = json.loads(dossiers_path.read_text(encoding="utf-8"))
                tampered["dossiers"][0]["tp_probability"] = 0.0001
                bad_file = work / "tampered-dossiers.json"
                bad_file.write_text(json.dumps(tampered), encoding="utf-8")
                # R3-M2 / R4-L1: Require exact exit status, empty stdout, and exact structured
                # (record_id, diag_kind) diagnostic set equality with zero unexpected lines.
                p1_ok, p1_rc, p1_tail, p1_out, p1_err = run_step(
                    [py, "-I", str(verify_script), str(bad_file), "--key", EXPECTED_KEY_HEX, "--bundle-hash", EXPECTED_BUNDLE_HASH],
                    sdk_dir,
                )
                nc1_caught = (not p1_ok) and verify_tamper_control_output("tampered_dossier", p1_rc, p1_out, p1_err)
                p2_ok, p2_rc, p2_tail, p2_out, p2_err = run_step(
                    [py, "-I", str(verify_script), str(dossiers_path), "--key", WRONG_KEY_HEX, "--bundle-hash", EXPECTED_BUNDLE_HASH],
                    sdk_dir,
                )
                nc2_caught = (not p2_ok) and verify_tamper_control_output("wrong_key", p2_rc, p2_out, p2_err)
                if not (nc1_caught and nc2_caught):
                    tamper_tail = f"p1({p1_rc}):{p1_tail[:80]} | p2({p2_rc}):{p2_tail[:80]}"
            else:
                tamper_tail = f"baseline_fail({base_rc}):{base_tail[:120]}"

    tamper_caught = int(nc1_caught) + int(nc2_caught)
    all_ok = (
        kit_sums_ok
        and sdk_archive_verified_directly
        and sdk_sums_ok
        and native_src_ok
        and build_ok
        and bool(lib_sha)
        and asan_ok
        and asan_vectors == 2048
        and asan_r315_build_ok
        and asan_r315_ok
        and test_ok
        and oracles_passed == 6
        and oracles_total == 6
        and oracles_divs == 0
        and neg_caught == 9
        and neg_total == 9
        and diag_exact
        and adv_ok
        and adv_cases == 256
        and adv_nb_ok == 224
        and adv_divs == 0
        and ed25519_clean_ok
        and tamper_caught == 2
    )

    cxx_ver_proc = subprocess.run(["c++", "--version"], capture_output=True, text=True)
    cxx_ver = (cxx_ver_proc.stdout.splitlines() or ["unknown"])[0].strip()

    frame: dict[str, Any] = {
        "schema": SCHEMA,
        "observed_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "provider": args.provider,
        "label": args.label,
        "arch": platform.machine(),
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "compiler": cxx_ver,
        "witness_kit_sha256": args.kit_sha256,
        "expected_sdk_archive_sha256": args.sdk_sha256,
        "observed_sdk_archive_sha256": observed_sdk_archive_sha,
        "sdk_archive_verified_directly": sdk_archive_verified_directly,
        "sdk_sha256": observed_sdk_archive_sha,
        "native_source_sha256": native_src_sha,
        "native_library_sha256": lib_sha,
        "kit_sha256sums_verified": kit_sums_count if kit_sums_ok else -1,
        "sha256sums_verified": sdk_sums_count if sdk_sums_ok else -1,
        "native_build_ok": build_ok,
        "native_smoke_ok": build_ok,
        "asan_ubsan_ok": asan_ok,
        "asan_ubsan_vectors": asan_vectors,
        "asan_r315_build_ok": asan_r315_build_ok,
        "asan_r315_control_caught": asan_r315_ok,
        "make_test_ok": test_ok,
        "adversarial_256_cases": adv_cases,
        "adversarial_256_non_blind_correct": adv_nb_ok,
        "adversarial_256_divergences": adv_divs,
        "external_oracles_passed": oracles_passed,
        "external_oracles_total": oracles_total,
        "external_oracles_divergences": oracles_divs,
        "oracle_neg_controls_caught": neg_caught,
        "oracle_neg_controls_total": neg_total,
        "diagonal_6x6_exact": diag_exact,
        "ed25519_clean_baseline_ok": ed25519_clean_ok,
        "tamper_controls_caught": tamper_caught,
        "tamper_controls_total": 2,
        "js_runtime_verified": False,
        "cbmc_executed_on_witness": False,
        "verdict": "MATCH" if all_ok else "MISMATCH",
    }
    if not all_ok:
        frame["debug"] = {
            "bad_kit_sums": bad_kit_sums[:4],
            "bad_sdk_sums": bad_sdk_sums[:4],
            "sdk_arch_ok": sdk_archive_verified_directly,
            "build_rc": build_rc,
            "build_tail": build_tail[:100],
            "asan_tail": asan_tail[:100],
            "test_rc": test_rc,
            "test_tail": test_tail[:100],
            "oracles_tail": oracles_tail[:100],
            "neg_tail": neg_tail[:100],
            "adv_tail": adv_tail[:100],
            "tamper_tail": tamper_tail[:100],
        }

    # R6-M1: Emit indented multi-line JSON directly (< 140 bytes/line) so AWS EC2 /dev/console
    # relays raw witness lines verbatim without re-serializing JSON (preserving any duplicate keys).
    print("VERICULL-WITNESS-BEGIN")
    print(json.dumps(frame, indent=2, sort_keys=True, ensure_ascii=True))
    print("VERICULL-WITNESS-END")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
