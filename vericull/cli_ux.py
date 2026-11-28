# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull.cli_ux — Production Terminal Formatting, Strict Exit Codes & JSON Output Helpers

Provides consistent human-readable TTY summaries (with automatic NO_COLOR / pipe awareness)
and deterministic canonical JSON output (`--json`) across all Vericull CLI subcommands.
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any

_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

EXIT_OK = 0
EXIT_VERIFY_FAIL = 1
EXIT_BLOCKED_OR_FINDING = 2
EXIT_ERROR = 3


def sanitize_terminal_text(text: Any) -> str:
    """Strip C0/C1 terminal control characters (CR, ESC, CSI, NUL, etc.) before printing untrusted text."""
    return _CTRL_CHAR_RE.sub(" ", str(text))


def use_color(no_color_flag: bool = False) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR") is not None:
        return False
    return bool(hasattr(sys.stdout, "isatty") and sys.stdout.isatty())


def badge(text: str, tone: str, *, color: bool) -> str:
    if not color:
        return f"[{text}]"
    codes = {
        "ok": "\033[1;32m",
        "warn": "\033[1;33m",
        "fail": "\033[1;31m",
        "info": "\033[1;36m",
        "dim": "\033[2m",
    }
    prefix = codes.get(tone, "")
    return f"{prefix}[{text}]\033[0m" if prefix else f"[{text}]"


def print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False))


def render_table(headers: list[str], rows: list[list[str]], *, max_col: int = 64) -> str:
    """Render an aligned ASCII/UTF-8 terminal table with deterministic column widths."""
    def _clip(s: str) -> str:
        s = sanitize_terminal_text(s)
        return s if len(s) <= max_col else s[: max_col - 1] + "…"

    clipped = [[_clip(c) for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in clipped:
        for i, cell in enumerate(r):
            if i < len(widths):
                widths[i] = max(widths[i], len(cell))
    sep = "  "
    lines = [
        sep.join(h.ljust(widths[i]) for i, h in enumerate(headers)),
        sep.join("-" * widths[i] for i in range(len(headers))),
    ]
    for r in clipped:
        lines.append(sep.join(r[i].ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)
