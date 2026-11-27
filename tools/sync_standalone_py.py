#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
tools/sync_standalone_py.py — Deterministic Single-File Bundler for Downloadable CLI & Verifier

Assembles self-contained single-file pure-stdlib scripts from `vericull/{core,suite,cli}.py`:
  - `public/releases/vericull_cli.py` (all 11 subcommands, `python3 -I` standalone)
  - `public/verify/vericull_verify.py` (dedicated offline verifier `vericull_verify.py <path> --key <HEX>`)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _strip_header_and_rel_imports(src: str) -> str:
    # Remove leading comments, module docstring, __future__, and relative `from .xxx import (...)` blocks
    lines = src.splitlines()
    idx = 0
    while idx < len(lines) and (lines[idx].startswith("#") or not lines[idx].strip()):
        idx += 1
    if idx < len(lines) and lines[idx].startswith('"""'):
        idx += 1
        while idx < len(lines) and '"""' not in lines[idx]:
            idx += 1
        idx += 1
    body = "\n".join(lines[idx:])
    body = re.sub(r"^from __future__ import annotations\s*\n", "", body, flags=re.M)
    body = re.sub(r"^from \.[a-z_]+ import \([^)]*\)\s*\n", "", body, flags=re.M)
    body = re.sub(r"^from \.[a-z_]+ import [^\n]+\n", "", body, flags=re.M)
    return body.strip()


def main(argv: list[str] | None = None) -> int:
    # R3-10: `--out-dir DIR` writes DIR/releases/vericull_cli.py and DIR/verify/vericull_verify.py
    # (a private release staging directory) instead of the public tree.
    args = list(sys.argv[1:] if argv is None else argv)
    out_root = ROOT / "public"
    if args:
        if len(args) != 2 or args[0] != "--out-dir":
            print("usage: sync_standalone_py.py [--out-dir DIR]", file=sys.stderr)
            return 2
        out_root = Path(args[1]).resolve()
        (out_root / "releases").mkdir(parents=True, exist_ok=True)
        (out_root / "verify").mkdir(parents=True, exist_ok=True)
    core_body = _strip_header_and_rel_imports((ROOT / "vericull" / "core.py").read_text(encoding="utf-8"))
    suite_body = _strip_header_and_rel_imports((ROOT / "vericull" / "suite.py").read_text(encoding="utf-8"))
    cli_body = _strip_header_and_rel_imports((ROOT / "vericull" / "cli.py").read_text(encoding="utf-8"))

    cli_out = (
        "#!/usr/bin/env python3\n"
        "# SPDX-License-Identifier: MIT OR Apache-2.0\n"
        "# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors\n"
        '"""\n'
        "vericull_cli.py — Standalone Single-File Pure-Stdlib CLI for Vericull v4.0.0\n"
        "Generated deterministically from vericull/{core,suite,cli}.py (`python3 -I` safe).\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        f"{core_body}\n\n"
        f"{suite_body}\n\n"
        f"{cli_body}\n"
    )
    out_cli_path = out_root / "releases" / "vericull_cli.py"
    out_cli_path.write_text(cli_out, encoding="utf-8")

    # For vericull_verify.py, strip the `if __name__ == "__main__":` tail from cli_body and attach direct verify entrypoint
    cli_no_main = re.sub(r"\nif __name__ == \"__main__\":[\s\S]*$", "", cli_body).strip()
    verify_main = '''

def verify_entrypoint() -> None:
    ap = argparse.ArgumentParser(
        prog="vericull_verify.py",
        description="Zero-dependency offline RFC 8032 Ed25519 + VCSF-36 + VCND verifier for Vericull v4.0.0.",
    )
    ap.add_argument("path", help="Path to forensic-dossiers.json, API receipt, attestation, or suite receipt ('-' for stdin)")
    ap.add_argument("--key", required=True, help="Trusted Ed25519 public key (64 hex chars)")
    ap.add_argument("--bundle-hash", default=None, help="Optional pinned bundle SHA-256")
    ap.add_argument("--model", default=None, help="Optional forensic-dossiers.json path for 64-tree re-evaluation")
    ap.add_argument(
        "--signature-only",
        action="store_true",
        help="Without a replay model, check signatures only and print SIGNATURE_ONLY_VERIFIED (MODEL_REPLAY_SKIPPED); "
        "by default a missing model fails closed with MODEL_REQUIRED_FOR_FULL_REPLAY",
    )
    args = ap.parse_args()
    raise SystemExit(cmd_verify(args))


if __name__ == "__main__":
    verify_entrypoint()
'''
    verify_out = (
        "#!/usr/bin/env python3\n"
        "# SPDX-License-Identifier: MIT OR Apache-2.0\n"
        "# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors\n"
        '"""\n'
        "vericull_verify.py — Zero-Dependency Offline Verifier for Vericull v4.0.0\n"
        "Independently re-executes the 7-mode lexer, VCND Aho-Corasick sweep, VCSF-36 64-tree GBDT,\n"
        "VCPC BM25/IDF recall, VC-R04 Wilson 95% gate, VCVD 64-bit seal, and RFC 8032 Ed25519.\n"
        '"""\n\n'
        "from __future__ import annotations\n\n"
        f"{core_body}\n\n"
        f"{suite_body}\n\n"
        f"{cli_no_main}\n"
        f"{verify_main}"
    )
    out_ver_path = out_root / "verify" / "vericull_verify.py"
    out_ver_path.write_text(verify_out, encoding="utf-8")

    def shown(path: Path) -> str:
        try:
            return str(path.relative_to(ROOT))
        except ValueError:
            return str(path)

    print(f"OK  Synced standalone scripts: {shown(out_cli_path)} & {shown(out_ver_path)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
