# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull.cli_v5_ops — Production High-Level Vericull v5 Terminal CLI Subcommands

Hardened during Phase 18 R1 (H3, M7, M8, M9):
  - M9: `vericull doctor` cryptographically verifies the packaged bundle against pinned release
    digests & publisher key, and verifies `vericull-gbdt-v5.json` tree + corpus digests rather than
    marking arbitrary files `ok: True`.
  - M7: `vericull scan` tracks skipped/oversized/unstatable files and returns EXIT_ERROR (3) +
    `[INCOMPLETE]` whenever any file errors, is skipped, or 0 files were scanned.
  - H3: `vericull witness` supports staged source-bound adapters (`--c-vuln`, `--verilog-vuln`,
    `--python-vuln`, `--node-vuln`) separately from unbound `--exec` observations (which never accept
    a disconnected `--source-file` and cannot grant receipt privilege).
  - M8: `vericull cve-pack` branches on `is not None` for `--witness-key` and `--target-sha256`,
    rejecting empty pins `""` before artifact processing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import cli_ux as UX
from . import core as K
from . import core_v5 as V5
from . import cve_pack as PACK
from . import exec_witness as EW
from . import semantic as SEM

_SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
        ".mypy_cache", ".pytest_cache", ".wrangler", "dist", "build", "target",
    }
)
_SUPPORTED_EXTS = frozenset(
    {
        ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh",
        ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
        ".v", ".sv", ".vh", ".svh", ".rs", ".go", ".sh", ".bash", ".yml", ".yaml",
    }
)


def _probe_cmd_version(cmd: list[str]) -> tuple[bool, str]:
    exe = shutil.which(cmd[0])
    if not exe:
        return False, "not found"
    try:
        p = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=5.0)
        line = (p.stdout or p.stderr or "").strip().splitlines()
        return p.returncode == 0, (line[0][:96] if line else f"rc={p.returncode}")
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)[:96]


def cmd_doctor(args: argparse.Namespace, *, trusted_model_fn: Any) -> int:
    color = UX.use_color(bool(getattr(args, "no_color", False)))
    checks: list[dict[str, Any]] = []

    # 1. Native C11 ABI 500 shared library + source SHA-256
    try:
        src_sha = V5.v5_native_source_sha256()
        lib = V5.load_native_v5()
        abi = int(lib.vericull_v5_abi_version())
        checks.append(
            {
                "name": "native_c11_abi500",
                "required": True,
                "ok": abi == 500,
                "detail": f"ABI {abi} | source_sha256={src_sha[:16]}..",
            }
        )
    except Exception as exc:
        checks.append({"name": "native_c11_abi500", "required": True, "ok": False, "detail": str(exc)[:120]})

    # 2. Zero-egress + read/write confinement live probe
    try:
        eg = EW.verify_sandbox_zero_egress()
        checks.append(
            {
                "name": "confined_sandbox",
                "required": True,
                "ok": bool(eg["zero_egress_verified"] and eg["fs_read_confined_verified"] and eg["fs_write_confined_verified"]),
                "detail": f"{eg['sandbox_backend']} ({eg['probe_signal']})",
            }
        )
    except Exception as exc:
        checks.append({"name": "confined_sandbox", "required": True, "ok": False, "detail": str(exc)[:120]})

    # 3. Compilers & Formal tools
    for name, cmd, required in (
        ("clang", [SEM._resolve_host_clang(), "--version"], True),
        ("python3", [sys.executable, "--version"], True),
        ("node", ["node", "--version"], False),
        ("z3", ["z3", "--version"], False),
        ("cbmc", ["cbmc", "--version"], False),
        ("iverilog", ["iverilog", "-V"], False),
    ):
        ok, detail = _probe_cmd_version(cmd)
        checks.append({"name": name, "required": required, "ok": ok, "detail": detail})

    # 4. Packaged bundle verified through adjudicator's trusted pinned loader (M9)
    m_doc, m_prob = trusted_model_fn(None)
    if m_doc is not None:
        t_sha = K.model_trees_sha256(m_doc["router_model"])
        c_sha = K.pattern_catalog_sha256(m_doc.get("pattern_catalog", []))
        pinned_ok = (t_sha == K.RELEASE_MODEL_TREES_SHA256) and (c_sha == K.RELEASE_PATTERN_CATALOG_SHA256)
        checks.append(
            {
                "name": "packaged_bundle",
                "required": True,
                "ok": pinned_ok,
                "detail": (
                    f"VERIFIED pinned release trees={t_sha[:12]}.. catalog={c_sha[:12]}.."
                    if pinned_ok
                    else f"DIGEST_MISMATCH trees={t_sha[:12]}.. catalog={c_sha[:12]}.."
                ),
            }
        )
    else:
        checks.append({"name": "packaged_bundle", "required": True, "ok": False, "detail": f"UNVERIFIED: {m_prob}"})

    # 5. Optional GBDT v5 router integrity check against INDEPENDENTLY PINNED model trees & precommitted corpus digests (M9)
    PINNED_PRECOMMITTED_CVE_V2_CORPUS_SHA256 = "09ddbbf8519dd95728b29e1325198cdfbc8145b8430ebdcdb04578c6a1875afb"
    PINNED_GBDT_V5_MODEL_TREES_SHA256 = "e3fc133f9942eea3d9ab37962c706bb04f1b68f67b84a568f1dba2a2a3608784"
    repo_root = Path(__file__).resolve().parent.parent
    v5_model_p = repo_root / "native" / "vericull-gbdt-v5.json"
    v5_corpus_p = repo_root / "corpus" / "real-oss-cve-v2.json"
    if v5_model_p.is_file():
        try:
            v5_doc = K.strict_json_loads(v5_model_p.read_bytes().decode("utf-8"))
            calc_t = K.model_trees_sha256(v5_doc)
            trees_pin_match = (
                calc_t == PINNED_GBDT_V5_MODEL_TREES_SHA256
                and v5_doc.get("model_trees_sha256") == PINNED_GBDT_V5_MODEL_TREES_SHA256
            )
            corpus_pin_match = False
            if v5_corpus_p.is_file():
                c_doc = K.strict_json_loads(v5_corpus_p.read_bytes().decode("utf-8"))
                c_core = {k: v for k, v in c_doc.items() if k != "corpus_sha256"}
                calc_c = hashlib.sha256(K.canonical_json(c_core).encode("utf-8")).hexdigest()
                corpus_pin_match = (
                    calc_c == PINNED_PRECOMMITTED_CVE_V2_CORPUS_SHA256
                    and c_doc.get("corpus_sha256") == PINNED_PRECOMMITTED_CVE_V2_CORPUS_SHA256
                    and v5_doc.get("precommitted_corpus_sha256") == PINNED_PRECOMMITTED_CVE_V2_CORPUS_SHA256
                )
            if trees_pin_match and corpus_pin_match:
                checks.append(
                    {
                        "name": "gbdt_v5_router",
                        "required": False,
                        "ok": True,
                        "detail": f"VERIFIED pinned trees={calc_t[:12]}.. bound to pinned corpus {PINNED_PRECOMMITTED_CVE_V2_CORPUS_SHA256[:12]}..",
                    }
                )
            else:
                checks.append(
                    {
                        "name": "gbdt_v5_router",
                        "required": False,
                        "ok": False,
                        "detail": f"present (unverified against independent pins: trees_pin_match={trees_pin_match}, corpus_pin_match={corpus_pin_match})",
                    }
                )
        except (OSError, ValueError) as exc:
            checks.append({"name": "gbdt_v5_router", "required": False, "ok": False, "detail": f"corrupt: {exc}"})
    else:
        checks.append({"name": "gbdt_v5_router", "required": False, "ok": False, "detail": "not built yet"})

    all_required_ok = all(c["ok"] for c in checks if c["required"])
    report = {
        "schema": "vericull.doctor.v1",
        "version": K.VERICULL_VERSION,
        "abi_version": 500,
        "all_required_ok": all_required_ok,
        "checks": checks,
    }
    if getattr(args, "json_out", False):
        UX.print_json(report)
    else:
        status_str = UX.badge("HEALTHY" if all_required_ok else "DEGRADED", "ok" if all_required_ok else "fail", color=color)
        print(f"Vericull Doctor {status_str} (v{K.VERICULL_VERSION}, ABI 500)")
        rows = [
            [
                c["name"],
                "PASS" if c["ok"] else ("FAIL" if c["required"] else "OPT"),
                "required" if c["required"] else "optional",
                c["detail"],
            ]
            for c in checks
        ]
        print(UX.render_table(["CHECK", "STATUS", "TIER", "DETAIL"], rows, max_col=72))
    return UX.EXIT_OK if all_required_ok else UX.EXIT_ERROR




def _collect_scan_targets(target: Path, max_files: int) -> tuple[list[Path], list[dict[str, str]], list[dict[str, str]], bool]:
    """Collect scannable files, reporting traversal errors, directory symlinks, and skipped/oversized inputs (M7)."""
    skipped: list[dict[str, str]] = []
    walk_errors: list[dict[str, str]] = []
    truncated = False
    if target.exists() and not target.is_dir():
        try:
            st = os.stat(target)
            if not stat.S_ISREG(st.st_mode):
                skipped.append({"file": str(target), "reason": "non-regular special file skipped (FIFO/socket/device) (R4-M6)"})
                return [], skipped, walk_errors, False
            if st.st_size > SEM.MAX_SEMANTIC_SOURCE_BYTES:
                skipped.append({"file": str(target), "reason": f"exceeds {SEM.MAX_SEMANTIC_SOURCE_BYTES} bytes ({st.st_size})"})
                return [], skipped, walk_errors, False
        except OSError as exc:
            walk_errors.append({"file": str(target), "error": f"unstatable: {exc}"})
            return [], skipped, walk_errors, False
        return [target], skipped, walk_errors, False

    if not target.is_dir():
        raise FileNotFoundError(f"scan target does not exist: {target}")

    found: list[Path] = []
    root_real = target.resolve()

    def _on_walk_err(exc: OSError) -> None:
        walk_errors.append({"file": str(getattr(exc, "filename", target)), "error": str(exc)})

    for root, dirs, files in os.walk(target, followlinks=False, onerror=_on_walk_err):
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            if d in _SKIP_DIRS or d.startswith("."):
                continue
            dp = Path(root) / d
            if dp.is_symlink():
                skipped.append({"file": str(dp), "reason": "directory symlink skipped (M7)"})
                continue
            try:
                if not dp.resolve().is_relative_to(root_real):
                    skipped.append({"file": str(dp), "reason": "directory escapes scan root"})
                    continue
            except OSError as exc:
                walk_errors.append({"file": str(dp), "error": f"unstatable directory: {exc}"})
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fname in sorted(files):
            p = Path(root) / fname
            if p.suffix.lower() not in _SUPPORTED_EXTS:
                continue
            try:
                p_real = p.resolve()
                if not p_real.is_relative_to(root_real):
                    skipped.append({"file": str(p), "reason": "symlink escapes scan root"})
                    continue
                st = os.stat(p)
                if not stat.S_ISREG(st.st_mode):
                    skipped.append({"file": str(p), "reason": "non-regular special file skipped (FIFO/socket/device) (R4-M6)"})
                    continue
                if st.st_size > SEM.MAX_SEMANTIC_SOURCE_BYTES:
                    skipped.append({"file": str(p), "reason": f"exceeds {SEM.MAX_SEMANTIC_SOURCE_BYTES} bytes ({st.st_size})"})
                    continue
            except OSError as exc:
                walk_errors.append({"file": str(p), "error": f"unstatable: {exc}"})
                continue
            if len(found) >= max_files:
                truncated = True
                skipped.append({"file": str(p), "reason": f"exceeded --max-files limit ({max_files})"})
                continue
            found.append(p)
    return found, skipped, walk_errors, truncated


def _scan_to_sarif(file_reports: list[dict[str, Any]], base_dir: Path, *, execution_successful: bool) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for rep in file_reports:
        fpath = Path(rep["file"])
        try:
            rel = fpath.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            rel = fpath.name
        for fnd in rep["findings"]:
            lvl = "error" if fnd["severity"] == "high" else "warning"
            results.append(
                {
                    "ruleId": fnd["rule_id"],
                    "level": lvl,
                    "message": {"text": f"{fnd['description']} ({fnd['cwe']}): `{fnd['match']}`"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": rel},
                                "region": {"startLine": int(fnd["line"])},
                            }
                        }
                    ],
                    "properties": {
                        "vuln_class": fnd["cwe"],
                        "semantic_evidence_sha256": rep["semantic_evidence_sha256"],
                        "language": rep["language"],
                    },
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Vericull Track 2 Semantic Scanner",
                        "version": K.VERICULL_VERSION,
                    }
                },
                "invocations": [{"executionSuccessful": execution_successful}],
                "results": results,
            }
        ],
    }


def cmd_scan(args: argparse.Namespace) -> int:
    color = UX.use_color(bool(getattr(args, "no_color", False)))
    try:
        target = Path(args.target)
        max_files = K.require_nonneg_int(args.max_files, "--max-files", 5000)
        if max_files < 1:
            raise ValueError("--max-files must be >= 1")
        files, skipped, walk_errors, truncated = _collect_scan_targets(target, max_files)
        explicit_lang = None if args.lang == "auto" else args.lang
        file_reports: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = list(walk_errors)
        for fpath in files:
            try:
                file_reports.append(SEM.scan_file_semantic(fpath, explicit_lang=explicit_lang))
            except (SEM.SemanticError, UnicodeDecodeError, OSError) as exc:
                errors.append({"file": str(fpath), "error": str(exc)})
    except (OSError, ValueError) as exc:
        print(f"ERROR scan: {exc}", file=sys.stderr)
        return UX.EXIT_ERROR

    all_findings = [
        {"file": rep["file"], "language": rep["language"], **f}
        for rep in file_reports
        for f in rep["findings"]
    ]
    # M7 / SEC-P18-M3: Never report CLEAN / exit 0 when any file errored, was skipped, had incomplete preprocessing, or 0 files were scanned!
    incomplete_files = [rep["file"] for rep in file_reports if rep.get("incomplete_preprocessing")]
    incomplete = bool(errors or skipped or truncated or incomplete_files or len(file_reports) == 0)
    summary = {
        "schema": "vericull.scan-report.v1",
        "target": str(target),
        "scan_complete": not incomplete,
        "files_scanned": len(file_reports),
        "files_errored": len(errors),
        "files_skipped": len(skipped),
        "files_incomplete": len(incomplete_files),
        "total_findings": len(all_findings),
        "high_findings": sum(1 for f in all_findings if f["severity"] == "high"),
        "medium_findings": sum(1 for f in all_findings if f["severity"] == "medium"),
        "findings": all_findings,
        "errors": errors,
        "skipped": skipped,
        "incomplete_files": incomplete_files,
        "file_reports": file_reports,
    }

    if args.sarif_out:
        base_dir = target if target.is_dir() else target.parent
        sarif_doc = _scan_to_sarif(file_reports, base_dir, execution_successful=not incomplete)
        Path(args.sarif_out).write_text(json.dumps(sarif_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.out:
        Path(args.out).write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if getattr(args, "json_out", False):
        UX.print_json(summary)
    else:
        if incomplete:
            b = UX.badge("INCOMPLETE", "fail", color=color)
        elif all_findings:
            b = UX.badge(f"{len(all_findings)} FINDINGS", "warn", color=color)
        else:
            b = UX.badge("CLEAN", "ok", color=color)
        print(
            f"Vericull Track 2 Scan {b} | files={len(file_reports)} errors={len(errors)} skipped={len(skipped)}"
        )
        if all_findings:
            rows = [
                [
                    os.path.relpath(f["file"], start=str(target if target.is_dir() else target.parent)),
                    str(f["line"]),
                    f["rule_id"],
                    f["cwe"],
                    f["severity"].upper(),
                    f["match"],
                ]
                for f in all_findings[:100]
            ]
            print(UX.render_table(["FILE", "LINE", "RULE", "CWE", "SEV", "MATCH"], rows, max_col=44))
        for e in errors[:20]:
            print(f"ERROR   {UX.sanitize_terminal_text(e['file'])}: {UX.sanitize_terminal_text(e['error'])}", file=sys.stderr)
        for s in skipped[:20]:
            print(f"SKIPPED {UX.sanitize_terminal_text(s['file'])}: {UX.sanitize_terminal_text(s['reason'])}", file=sys.stderr)
        for inc_f in incomplete_files[:20]:
            print(f"INCOMPLETE {UX.sanitize_terminal_text(inc_f)}: incomplete preprocessing or uncertain macro branch", file=sys.stderr)

    if incomplete:
        return UX.EXIT_ERROR
    return UX.EXIT_BLOCKED_OR_FINDING if all_findings else UX.EXIT_OK


def cmd_witness(args: argparse.Namespace, *, load_seed_fn: Any, pin_problem_fn: Any, trusted_model_fn: Any) -> int:
    color = UX.use_color(bool(getattr(args, "no_color", False)))

    if args.verify_path is not None:
        prob = pin_problem_fn(args.key, "--key")
        if prob:
            print(f"FAIL  {prob}", file=sys.stderr)
            return UX.EXIT_VERIFY_FAIL
        if args.target_sha256 is not None:
            tprob = pin_problem_fn(args.target_sha256, "--target-sha256")
            if tprob:
                print(f"FAIL  {tprob}", file=sys.stderr)
                return UX.EXIT_VERIFY_FAIL
        try:
            raw = sys.stdin.read() if args.verify_path == "-" else Path(args.verify_path).read_bytes().decode("utf-8")
            doc = K.strict_json_loads(raw)
        except (OSError, ValueError) as exc:
            print(f"FAIL  {exc}", file=sys.stderr)
            return UX.EXIT_VERIFY_FAIL
        ok, msg = EW.verify_exec_witness(
            doc,
            args.key.lower(),
            expected_target_sha256=args.target_sha256.lower() if args.target_sha256 is not None else None,
        )
        if getattr(args, "json_out", False):
            UX.print_json({"ok": ok, "message": msg})
        else:
            print(msg if ok else f"FAIL  {msg}", file=sys.stdout if ok else sys.stderr)
        return UX.EXIT_OK if ok else UX.EXIT_VERIFY_FAIL



    try:
        seed: bytes | None = None
        pub_hex: str | None = None
        if args.key_file is not None:
            seed, pub_hex, _ = load_seed_fn(args.key_file)

        stdin_b = Path(args.stdin_file).read_bytes() if args.stdin_file is not None else b""
        modes = sum(
            bool(x)
            for x in (args.c_vuln, args.verilog_vuln, args.python_vuln, args.node_vuln, args.exec_argv)
        )
        if modes != 1:
            raise ValueError(
                "specify exactly one of --c-vuln, --verilog-vuln, --python-vuln, --node-vuln, or --exec <argv...>"
            )

        if args.c_vuln:
            v_src = Path(args.c_vuln).read_bytes().decode("utf-8")
            p_src = Path(args.c_patch).read_bytes().decode("utf-8") if args.c_patch is not None else None
            wit = EW.run_c_witness(
                v_src, patch_source=p_src, is_cpp=bool(args.cpp),
                runs=int(args.runs), timeout_s=float(args.timeout), stdin_bytes=stdin_b,
                seed32=seed, pub_hex=pub_hex,
            )
        elif args.verilog_vuln:
            v_src = Path(args.verilog_vuln).read_bytes().decode("utf-8")
            p_src = Path(args.verilog_patch).read_bytes().decode("utf-8") if args.verilog_patch is not None else None
            wit = EW.run_verilog_witness(
                v_src, patch_verilog=p_src,
                runs=int(args.runs), timeout_s=float(args.timeout),
                seed32=seed, pub_hex=pub_hex,
            )
        elif args.python_vuln:
            v_src = Path(args.python_vuln).read_bytes().decode("utf-8")
            p_src = Path(args.python_patch).read_bytes().decode("utf-8") if args.python_patch is not None else None
            wit = EW.run_python_witness(
                v_src, patch_source=p_src,
                runs=int(args.runs), timeout_s=float(args.timeout), stdin_bytes=stdin_b,
                seed32=seed, pub_hex=pub_hex,
            )
        elif args.node_vuln:
            v_src = Path(args.node_vuln).read_bytes().decode("utf-8")
            p_src = Path(args.node_patch).read_bytes().decode("utf-8") if args.node_patch is not None else None
            wit = EW.run_node_witness(
                v_src, patch_source=p_src,
                runs=int(args.runs), timeout_s=float(args.timeout), stdin_bytes=stdin_b,
                seed32=seed, pub_hex=pub_hex,
            )
        else:
            argv = list(args.exec_argv)
            if argv and argv[0] == "--":
                argv = argv[1:]
            if not argv:
                raise ValueError("--exec requires at least one executable argument")
            wit = EW.run_command_witness(
                argv, runs=int(args.runs), timeout_s=float(args.timeout), stdin_bytes=stdin_b,
                seed32=seed, pub_hex=pub_hex,
            )

        if args.out is not None:
            Path(args.out).write_text(K.canonical_json(wit) + "\n", encoding="utf-8")

        receipt_doc = None
        if args.adjudicate_record is not None:
            if seed is None or pub_hex is None:
                raise ValueError("--adjudicate-record requires --key-file to sign both witness and receipt.v5")
            rec = K.strict_json_loads(Path(args.adjudicate_record).read_bytes().decode("utf-8"))
            m_doc, problem = trusted_model_fn(args.model)
            if m_doc is None:
                raise ValueError(f"no trusted replay model: {problem}")
            receipt_doc = EW.issue_v5_receipt_with_witness(
                rec,
                m_doc["router_model"],
                m_doc["pattern_catalog"],
                wit,
                witness_pubkey_hex=pub_hex,
                receipt_seed32=seed,
                receipt_pub_hex=pub_hex,
            )
            if args.receipt_out is not None:
                Path(args.receipt_out).write_text(K.canonical_json(receipt_doc) + "\n", encoding="utf-8")

    except (OSError, ValueError, EW.WitnessError) as exc:
        print(f"ERROR witness: {exc}", file=sys.stderr)
        return UX.EXIT_ERROR

    if getattr(args, "json_out", False):
        UX.print_json({"witness": wit, "receipt": receipt_doc} if receipt_doc else wit)
    else:
        q_tone = "ok" if wit["wilson_quorum_met"] else "warn"
        b = UX.badge("QUORUM MET" if wit["wilson_quorum_met"] else "NO QUORUM", q_tone, color=color)
        print(
            f"Vericull Execution Witness {b} | mode={wit['witness_mode']} (source_bound={wit['source_bound']}) "
            f"| sandbox={wit['sandbox_backend']} | faults={wit['fault_passes']}/{wit['runs_executed']} "
            f"(S3={wit['s3_passes']}, S4={wit['s4_passes']}) | patch_verified={wit['patch_verified']} "
            f"| digest={wit['witness_digest_sha256'][:16]}.."
        )
        if receipt_doc is not None:
            vr = receipt_doc["verdict_report"]
            print(
                f"  -> Bound ABI 500 Receipt: verdict={vr['verdict_code']} stage=S{vr['highest_stage']} "
                f"has_signed_exec_witness={receipt_doc['has_signed_exec_witness']}"
            )
    return UX.EXIT_OK




def cmd_cve_pack(args: argparse.Namespace, *, load_seed_fn: Any, pin_problem_fn: Any) -> int:
    color = UX.use_color(bool(getattr(args, "no_color", False)))
    try:
        # M8: Validate EVERY explicitly supplied pin (including empty "") BEFORE artifact processing!
        prob = pin_problem_fn(args.verify_key, "--verify-key")
        if prob:
            raise ValueError(prob)
        if args.witness_key is not None:
            wprob = pin_problem_fn(args.witness_key, "--witness-key")
            if wprob:
                raise ValueError(wprob)
            w_key = args.witness_key.lower()
        else:
            w_key = args.verify_key.lower()
        target_pin: str | None = None
        if args.target_sha256 is not None:
            tprob = pin_problem_fn(args.target_sha256, "--target-sha256")
            if tprob:
                raise ValueError(tprob)
            target_pin = args.target_sha256.lower()

        rcpt = K.strict_json_loads(Path(args.receipt).read_bytes().decode("utf-8"))
        wit = K.strict_json_loads(Path(args.witness).read_bytes().decode("utf-8")) if args.witness is not None else None
        sem = K.strict_json_loads(Path(args.semantic).read_bytes().decode("utf-8")) if args.semantic is not None else None
        seed = pub = None
        if args.key_file is not None:
            seed, pub, _ = load_seed_fn(args.key_file)
        manifest = PACK.build_cve_disclosure_pack(
            rcpt,
            receipt_pubkey_hex=args.verify_key.lower(),
            out_dir=Path(args.out_dir),
            advisory_id=args.advisory_id,
            title=args.title,
            reporter=args.reporter,
            witness=wit,
            witness_pubkey_hex=w_key,
            semantic_doc=sem,
            expected_target_sha256=target_pin,
            pack_seed32=seed,
            pack_pub_hex=pub,
        )
    except (OSError, ValueError, PACK.CvePackError) as exc:
        print(f"ERROR cve-pack: {exc}", file=sys.stderr)
        return UX.EXIT_ERROR

    if getattr(args, "json_out", False):
        UX.print_json(manifest)
    else:
        b = UX.badge("PACKAGED", "ok", color=color)
        print(
            f"Vericull CVE Disclosure Pack {b} | advisory={manifest['advisory_id']} "
            f"| verdict={manifest['verdict_code']} | files={len(manifest['files_sha256'])} "
            f"| out={args.out_dir} | pack_sha256={manifest['pack_sha256'][:16]}.."
        )
    return UX.EXIT_OK


def cmd_verify_pack(args: argparse.Namespace, *, pin_problem_fn: Any) -> int:
    """Trusted independent disclosure pack verifier (`vericull verify-pack`, R2-H4 / M10)."""
    color = UX.use_color(bool(getattr(args, "no_color", False)))
    try:
        pack_pin: str | None = None
        if args.pack_sha256 is not None:
            prob = pin_problem_fn(args.pack_sha256, "--pack-sha256")
            if prob:
                raise ValueError(prob)
            pack_pin = args.pack_sha256.lower()
        pub_pin: str | None = None
        if args.pubkey is not None:
            prob = pin_problem_fn(args.pubkey, "--pubkey")
            if prob:
                raise ValueError(prob)
            pub_pin = args.pubkey.lower()
    except ValueError as exc:
        print(f"ERROR verify-pack: {exc}", file=sys.stderr)
        return UX.EXIT_ERROR

    ok, rc, msg, manifest = PACK.verify_cve_disclosure_pack(
        Path(args.pack_dir),
        expected_pack_sha256=pack_pin,
        expected_pubkey_hex=pub_pin,
        allow_unanchored_checksums=bool(getattr(args, "allow_unanchored_checksums", False)),
    )
    if getattr(args, "json_out", False):
        UX.print_json({"ok": ok, "exit_code": rc, "status": msg, "manifest": manifest if ok else None})
    else:
        if ok:
            print(msg)
        else:
            print(msg, file=sys.stderr)
    return rc
