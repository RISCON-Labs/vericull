r"""
vericull.semantic — Track 2 Deterministic Multi-Language Preprocessor, AST & CFG Analyzer (Phase 18)

Closes the documented lexical-only boundaries (LIM-02, LIM-09, LIM-10) without modifying
the frozen v4 ABI or weakening ABI 500 fail-closed guarantees:
  1. C / C++: Strict read/write/network-confined `clang -std=<c11|c++17> -E -Wundef -fno-trigraphs`
     (after single-pass ISO C11 Phase 1 trigraph decoding in C mode and comment/splice-aware stripping of
     all non-allowlisted `#include`, quoted `#include "..."`, `#include_next`, `#import`, `#embed`, `#line`,
     and host-path macros; allowlisted ISO C11/C++17 standard headers resolve via real host headers with
     `# 1 "<sys>" 1 3` path sanitization, streaming byte-capped pipe reads, and original line-number tracking)
     plus Clang AST (`-Xclang -ast-dump=json -fsyntax-only`) interprocedural helper inlining and two-stage
     whole-claim Clang AST + LLVM `-O1 -fno-inline` sink-point evaluation (fail-closed on undefined,
     overloaded, wide-int >64b, precedence-altered, or incomplete-probe claims).
  2. Verilog / SystemVerilog: Budget-bounded nested preprocessor (`` `define ``/`` `ifdef ``/`` `ifndef ``),
     non-halting constant-folded dead `generate if (0)` pruning with incomplete-prune diagnostics,
     IEEE-1364 operator-precedence AST parser with exact line numbers & byte spans (detecting `==`
     vs `|` precedence hazards such as LIM-09 RT-12-64), and span-constrained constant equivalence.
  3. JavaScript / TypeScript: Context-sensitive ECMAScript lexer handling RegExp literals
     (including character classes `[/*]` and escapes `\/`), nested template expressions `${...}`,
     and comments without misclassifying regex interiors as block comments.
  4. Python: Stdlib `tokenize` + `ast` comment masking and AST call extraction.
  5. POSIX Shell & YAML 1.2: Quote/block-scalar-aware `#` comment masking preserving interior plain-scalar `#`.

Every analysis emits a deterministic canonical JSON report with `semantic_evidence_sha256`.
"""

from __future__ import annotations

import ast
import bisect
import difflib
from fractions import Fraction
import functools
import hashlib
import io
import json
import math
import os
import re
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import tokenize
from pathlib import Path
from typing import Any

from . import core as K

SEMANTIC_SCHEMA = "vericull.semantic-evidence.v1"
SEMANTIC_DOMAIN = "VERICULL-SEMANTIC-V5\n"

MAX_SEMANTIC_SOURCE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_PREPROC_OUTPUT_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_AST_OUTPUT_BYTES = 16 * 1024 * 1024  # 16 MiB
MAX_VERILOG_EXPANDED_BYTES = 2 * 1024 * 1024  # 2 MiB (M2)
MAX_VERILOG_LITERAL_WIDTH = 4096  # bits (M2)
MAX_VERILOG_LITERAL_DIGITS = 1024  # chars (M2)
MAX_GENERATE_PRUNE_ITERS = 256  # M14
PREPROC_TIMEOUT_S = 5.0
MAX_INLINE_DEPTH = 4
MAX_CLAIMS = 32

# Preprocessor directives forbidden from reaching host clang (including %: digraph, GNU line markers,
# and diagnostic-suppression pragmas; SEC-P18-H2 / SEC-P18-M1 / SEC-P18-L1)
_FORBIDDEN_C_DIRECTIVE_RE = re.compile(
    r"^[ \t\f\v]*(?:#|%:)[ \t\f\v]*(include|include_next|import|embed|line|[0-9]+|pragma[ \t\f\v]+(?:clang|GCC)[ \t\f\v]+diagnostic)\b",
    re.MULTILINE,
)
_FORBIDDEN_C_POST_PREPROC_DIRECTIVE_RE = re.compile(
    r"^[ \t\f\v]*(?:#|%:)[ \t\f\v]*(?:include|include_next|import|embed|define|undef|if|ifdef|ifndef|elif|else|endif|pragma[ \t\f\v]+(?:clang|GCC)[ \t\f\v]+diagnostic|line|[0-9]+)\b"
)
_LINE_SPLICE_TAIL_RE = re.compile(r"\\[ \t\f\v]*(?:\r\n|\n|\r)$")
_FORBIDDEN_C_BUILTIN_RE = re.compile(
    r"\b(__has_include|__has_include_next|__has_embed|__FILE__|__BASE_FILE__)\b"
)
_C_PRAGMA_OP_RE = re.compile(r"\b_Pragma\b")
MAX_VERILOG_EXPR_DEPTH = 128


def _split_lines_lf(text: str) -> list[str]:
    """Split strictly on LF (`\\n`) preserving trailing `\\n`, NEVER splitting on `\\f`/`\\v`/`\\r`/U+2028 (SEC-P18-H2)."""
    if not text:
        return []
    parts = text.split("\n")
    if text.endswith("\n"):
        return [p + "\n" for p in parts[:-1]]
    return [p + "\n" for p in parts[:-1]] + [parts[-1]]


def _split_c_physical_lines(text: str) -> list[str]:
    """Split C/C++ physical lines on CRLF, LF, or lone CR only (NEVER on FF/VT/U+2028; SEC-P18-M1)."""
    if not text:
        return []
    out: list[str] = []
    start = 0
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                i += 2
            else:
                i += 1
            out.append(text[start:i])
            start = i
        elif ch == "\n":
            i += 1
            out.append(text[start:i])
            start = i
        else:
            i += 1
    if start < n:
        out.append(text[start:])
    return out
_C_PREPROC_HINT_RE = re.compile(
    r"^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|else|endif|define|undef|include|pragma|error|warning)\b",
    re.MULTILINE,
)
_VERILOG_HINT_RE = re.compile(
    r"(?:^\s*module\s+[A-Za-z_]|^\s*`(?:ifdef|ifndef|define|undef|elsif|else|endif)\b|\bendmodule\b|\balways\s*@|\bendgenerate\b)",
    re.MULTILINE,
)
_JS_HINT_RE = re.compile(
    r"(?:\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=|\bfunction\s+[A-Za-z_$][\w$]*\s*\(|=>)",
    re.MULTILINE,
)
_YAML_KEY_RE = re.compile(r"^[ \t]*[A-Za-z_][A-Za-z0-9_.-]*[ \t]*:(?:[ \t]+.*|[ \t]*)$", re.MULTILINE)
_SHELL_SHEBANG_RE = re.compile(r"^#![ \t]*/[^\n]*(?:sh|bash|zsh|dash|ksh)\b")
_PYTHON_SHEBANG_RE = re.compile(r"^#![ \t]*/[^\n]*python[0-9.]*\b")

_VERILOG_LITERAL_RE = re.compile(
    r"^(?P<width>[0-9]+)?'(?P<signed>[sS])?(?P<base>[bBoOdDhH])(?P<digits>[0-9a-fA-FxXzZ_?]+)$"
)

_LANG_NAME_MAP = {
    "0": "auto", "auto": "auto",
    "1": "c", "c": "c",
    "2": "cpp", "cpp": "cpp", "c++": "cpp", "cxx": "cpp", "cc": "cpp",
    "3": "rust", "rust": "rust", "rs": "rust",
    "4": "go", "go": "go", "golang": "go",
    "5": "js", "js": "js", "jsx": "js", "mjs": "js", "cjs": "js", "javascript": "js",
    "ts": "ts", "tsx": "ts", "mts": "ts", "cts": "ts", "typescript": "ts",
    "6": "verilog", "verilog": "verilog", "sv": "verilog", "systemverilog": "verilog", "v": "verilog",
    "8": "python", "python": "python", "py": "python", "python_hash": "python",
    "shell": "shell", "sh": "shell", "bash": "shell", "zsh": "shell",
    "yaml": "yaml", "yml": "yaml",
}


class SemanticError(ValueError):
    """Fail-closed semantic analysis refusal."""


def _validate_source(source: Any) -> str:
    if type(source) is not str:
        raise SemanticError("VC-R02 violation: source must be a string")
    if "\x00" in source:
        raise SemanticError("VC-R02 violation: source contains embedded NUL byte")
    try:
        raw = source.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SemanticError(f"VC-R02 violation: source is not valid UTF-8 ({exc})") from None
    if len(raw) > MAX_SEMANTIC_SOURCE_BYTES:
        raise SemanticError(
            f"SEMANTIC_E_BUDGET: source is {len(raw)} bytes, above {MAX_SEMANTIC_SOURCE_BYTES}"
        )
    return source


def _validate_claims(claims: Any) -> list[dict[str, Any]]:
    if claims is None:
        return []
    if type(claims) is not list:
        raise SemanticError("VC-R01 violation: claims must be a list")
    if len(claims) > MAX_CLAIMS:
        raise SemanticError(f"VC-R01 violation: claims length {len(claims)} exceeds {MAX_CLAIMS}")
    out: list[dict[str, Any]] = []
    for i, cl in enumerate(claims):
        if type(cl) is not dict:
            raise SemanticError(f"VC-R01 violation: claim[{i}] must be an object")
        needle = cl.get("needle")
        if type(needle) is not str or not needle or "\x00" in needle:
            raise SemanticError(f"VC-R01 violation: claim[{i}].needle must be a nonempty string without NUL")
        nb = needle.encode("utf-8")
        if len(nb) > 63:
            raise SemanticError(f"VC-R01 violation: claim[{i}].needle exceeds 63 UTF-8 bytes")
        span_start = K.require_nonneg_int(cl.get("span_start", 0), f"claim[{i}].span_start", 0xFFFFFFFF)
        span_end = K.require_nonneg_int(cl.get("span_end", 0), f"claim[{i}].span_end", 0xFFFFFFFF)
        must_be_absent = K.require_flag(cl.get("must_be_absent", 0), f"claim[{i}].must_be_absent")
        out.append(
            {
                "needle": needle,
                "span_start": span_start,
                "span_end": span_end,
                "must_be_absent": must_be_absent,
            }
        )
    return out


def resolve_semantic_language(
    source: str,
    lang: int | str | None = None,
    file_path: str | None = None,
) -> str:
    """Resolve the semantic grammar deterministically from explicit hint, file_path, or syntax."""
    if lang is not None and str(lang).strip() != "":
        key = str(lang).strip().lower()
        if key not in _LANG_NAME_MAP:
            raise SemanticError(f"VC-R02 violation: unsupported semantic language {lang!r}")
        resolved = _LANG_NAME_MAP[key]
        if resolved != "auto":
            return resolved

    if file_path:
        ext = Path(str(file_path).strip().lower()).suffix
        ext_map = {
            ".c": "c", ".h": "c",
            ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
            ".rs": "rust", ".go": "go",
            ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js",
            ".ts": "ts", ".tsx": "ts", ".mts": "ts", ".cts": "ts",
            ".v": "verilog", ".sv": "verilog", ".vh": "verilog", ".svh": "verilog",
            ".py": "python", ".pyi": "python",
            ".sh": "shell", ".bash": "shell", ".zsh": "shell",
            ".yml": "yaml", ".yaml": "yaml",
        }
        if ext in ext_map:
            return ext_map[ext]

    if _SHELL_SHEBANG_RE.search(source):
        return "shell"
    if _PYTHON_SHEBANG_RE.search(source):
        return "python"
    if _VERILOG_HINT_RE.search(source):
        return "verilog"
    if _C_PREPROC_HINT_RE.search(source):
        return "c"
    if _JS_HINT_RE.search(source):
        return "js"

    lines = [ln for ln in source.splitlines() if ln.strip()]
    has_hash_comment = any(ln.lstrip().startswith("#") for ln in lines)
    if has_hash_comment:
        non_comment = [ln for ln in lines if not ln.lstrip().startswith("#")]
        if non_comment and all(_YAML_KEY_RE.match(ln) for ln in non_comment):
            return "yaml"
        try:
            ast.parse(source)
            return "python"
        except SyntaxError:
            return "shell"

    try:
        ast.parse(source)
        if any(kw in source for kw in ("def ", "import ", "from ", "print(", "class ")):
            return "python"
    except SyntaxError:
        pass
    return "c"


# Directories the Linux bubblewrap sandbox binds read-only (build_confined_sandbox_prefix).
_LINUX_SANDBOX_RO_ROOTS = ("/usr", "/lib", "/lib64", "/bin", "/sbin")


def resolve_sandbox_executable(path: str, ro_roots: tuple[str, ...] = _LINUX_SANDBOX_RO_ROOTS) -> str:
    """Linux: the executable to start inside the sandbox for `path`, decided before the sandbox is entered.

    The sandbox binds only `ro_roots`. On Debian and Ubuntu `/usr/bin/clang` is a link through
    `/etc/alternatives`, which is not bound, so starting it inside the sandbox fails with ENOENT. When a link in
    the chain of `path` leaves the bound roots and the real file lies under one of them and is executable, the
    real file is returned. In every other case (not Linux, no link, a chain that stays inside the roots, or a
    real file outside them) `path` is returned unchanged; a file outside the roots is never made reachable, so
    the launch still fails closed inside the sandbox."""
    if not sys.platform.startswith("linux") or not os.path.isabs(path):
        return path

    def bound(p: str) -> bool:
        return any(p == r or p.startswith(r + "/") for r in ro_roots)

    cur, leaves = path, False
    for _ in range(40):  # the kernel's own link-chain limit
        if not os.path.islink(cur):
            break
        cur = os.path.normpath(os.path.join(os.path.dirname(cur), os.readlink(cur)))
        leaves = leaves or not bound(cur)
    if not leaves:
        return path
    real = os.path.realpath(path)
    return real if bound(real) and os.path.isfile(real) and os.access(real, os.X_OK) else path


def _resolve_host_clang() -> str:
    """Prefer direct CommandLineTools clang on macOS to avoid xcrun cache-file writes under deny-default Seatbelt.
    On Linux prefer Clang >=19 (CWG 253 / __is_layout_compatible / CXXDefaultArgExpr inner AST) and resolve any
    link leaving the sandbox roots (v5.0.1)."""
    if sys.platform == "darwin":
        clt = "/Library/Developer/CommandLineTools/usr/bin/clang"
        if os.path.isfile(clt) and os.access(clt, os.X_OK):
            return clt
    if sys.platform.startswith("linux"):
        for cand in ("/usr/bin/clang-21", "/usr/bin/clang-20", "/usr/bin/clang-19", "/usr/bin/clang"):
            if os.path.exists(cand) and os.access(cand, os.X_OK):
                return resolve_sandbox_executable(cand)
    return resolve_sandbox_executable("/usr/bin/clang")


@functools.lru_cache(maxsize=1)
def _darwin_seatbelt_toolchain_paths() -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Discover minimal macOS toolchain read/exec paths once per process (SEC-P18-H1).

    Strictly excludes `/Users`, `/Volumes`, `/Applications`, `/private/tmp`, and wholesale `/opt/homebrew`
    or `/Library` reads. Grants zero `mach-lookup` and zero `network*` permissions.
    """
    tool_dirs: set[str] = {
        "/usr/lib",
        "/usr/include",
        "/usr/share",
        "/System/Library",
        "/System/Cryptexes",
        "/System/Volumes/Preboot",
        "/Library/Developer/CommandLineTools",
        "/private/var/db/dyld",
        "/private/var/select",
    }
    read_literals: set[str] = {
        "/",
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/dtracehelper",
        "/private/etc/localtime",
        "/etc/localtime",
        "/var/select/developer_dir",
        "/private/var/select/developer_dir",
        "/var/db/xcode_select_link",
        "/private/var/db/xcode_select_link",
    }
    exec_dirs: set[str] = {
        "/Library/Developer/CommandLineTools",
    }
    exec_literals: set[str] = {
        "/bin/sh",
        "/bin/bash",
        "/bin/dash",
        "/usr/bin/clang",
        "/usr/bin/clang++",
        "/usr/bin/nm",
        "/usr/bin/python3",
    }
    read_literals.update({"/bin/sh", "/bin/bash", "/bin/dash"})

    _SHARED_BIN_DIRS = frozenset({"/usr/bin", "/bin", "/usr/sbin", "/sbin", "/opt/homebrew/bin", "/usr/local/bin"})

    def _add_exe_and_symlinks(path_str: str) -> None:
        cur = path_str
        seen: set[str] = set()
        while cur and cur not in seen and os.path.lexists(cur):
            seen.add(cur)
            if cur.startswith(("/Users/", "/Volumes/", "/Applications/")):
                break
            exec_literals.add(cur)
            read_literals.add(cur)
            if os.path.islink(cur):
                link_t = os.readlink(cur)
                cur = os.path.normpath(link_t if os.path.isabs(link_t) else os.path.join(os.path.dirname(cur), link_t))
            else:
                break
        rp = os.path.realpath(path_str)
        if not rp.startswith(("/Users/", "/Volumes/", "/Applications/")):
            exec_literals.add(rp)
            read_literals.add(rp)
            p = Path(rp)
            parent_s = str(p.parent)
            if parent_s not in _SHARED_BIN_DIRS:
                exec_dirs.add(parent_s)
                tool_dirs.add(parent_s)
            if p.parent.name == "bin" and parent_s not in _SHARED_BIN_DIRS:
                tool_dirs.add(str(p.parent.parent))
                if (p.parent.parent / "lib").is_dir():
                    exec_dirs.add(str(p.parent.parent / "lib"))
            if "Python.framework" in rp:
                idx = rp.index("Python.framework") + len("Python.framework")
                tool_dirs.add(rp[:idx])
                exec_dirs.add(rp[:idx])
            if "/Cellar/" in rp:
                parts = rp.split("/Cellar/", 1)
                c_segs = parts[1].split("/")
                if len(c_segs) >= 2:
                    c_root = f"{parts[0]}/Cellar/{c_segs[0]}/{c_segs[1]}"
                    tool_dirs.add(c_root)
                    exec_dirs.add(c_root)

    exe_cands = [
        sys.executable,
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/Library/Developer/CommandLineTools/usr/bin/python3",
        "/usr/bin/python3",
        shutil.which("node"),
        shutil.which("iverilog"),
        shutil.which("vvp"),
    ]
    for exe_cand in exe_cands:
        if not exe_cand or not os.path.exists(exe_cand):
            continue
        rp = os.path.realpath(exe_cand)
        if rp.startswith(("/Users/", "/Volumes/", "/Applications/")):
            continue
        _add_exe_and_symlinks(exe_cand)

    for pref in (sys.prefix, sys.base_prefix):
        if pref and os.path.exists(pref):
            rp = os.path.realpath(pref)
            if not rp.startswith(("/Users/", "/Volumes/", "/Applications/")):
                tool_dirs.add(rp)
                exec_dirs.add(rp)

    for exe_cand in exe_cands:
        if not exe_cand or not os.path.exists(exe_cand):
            continue
        rp = os.path.realpath(exe_cand)
        if rp.startswith(("/Users/", "/Volumes/", "/Applications/")):
            continue
        try:
            r = subprocess.run(["/usr/bin/otool", "-L", rp], capture_output=True, text=True, timeout=5.0)
            for line in r.stdout.splitlines()[1:]:
                lib = line.strip().split(" ", 1)[0]
                if lib.startswith("/") and os.path.exists(lib):
                    rlib = os.path.realpath(lib)
                    if not rlib.startswith(("/Users/", "/Volumes/", "/Applications/")):
                        read_literals.add(lib)
                        tool_dirs.add(str(Path(lib).parent))
                        tool_dirs.add(str(Path(rlib).parent))
        except (OSError, subprocess.SubprocessError):
            pass

    return (
        tuple(sorted(tool_dirs)),
        tuple(sorted(read_literals)),
        tuple(sorted(exec_dirs)),
        tuple(sorted(exec_literals)),
    )


def build_confined_sandbox_prefix(
    workdir: str,
    *,
    ro_dirs: tuple[str, ...] = (),
    extra_exec_paths: tuple[str, ...] = (),
) -> tuple[list[str], str]:
    """Build mandatory zero-egress, read-and-write-confined sandbox prefix (H1/H3/H5/SEC-P18-H1).

    macOS uses a strict `(deny default)` Seatbelt profile with minimal explicit toolchain allows,
    `(allow signal (target self))`, zero `network*`, zero `mach-lookup`, and no read/metadata access
    under `/Users`, `/Volumes`, `/Applications`, or sibling temp directories.
    `workdir` is writable; any paths in `ro_dirs` are strictly read-only. Fails closed if unavailable.
    """
    real_wd = os.path.realpath(workdir)
    real_ros = tuple(os.path.realpath(d) for d in ro_dirs if d)
    if sys.platform == "darwin":
        sb = Path("/usr/bin/sandbox-exec")
        if not sb.is_file():
            raise SemanticError("SEMANTIC_E_SANDBOX: /usr/bin/sandbox-exec missing (fail-closed)")

        def _esc(p: str) -> str:
            return p.replace("\\", "\\\\").replace('"', '\\"')

        base_tool_dirs, base_read_lits, base_exec_dirs, base_exec_lits = _darwin_seatbelt_toolchain_paths()
        tool_dirs = set(base_tool_dirs) | {real_wd, *real_ros}
        read_lits = set(base_read_lits)
        exec_dirs = set(base_exec_dirs) | {real_wd, *real_ros}
        exec_lits = set(base_exec_lits)

        for ep in extra_exec_paths:
            if not ep:
                continue
            exec_lits.add(ep)
            read_lits.add(ep)
            rep = os.path.realpath(ep)
            exec_lits.add(rep)
            read_lits.add(rep)

        meta_lits: set[str] = {
            "/", "/var", "/private", "/private/var", "/private/var/db", "/private/var/select",
            "/Library", "/Library/Developer", "/System", "/usr",
            "/opt", "/opt/homebrew", "/opt/homebrew/bin", "/opt/homebrew/lib", "/opt/homebrew/opt", "/opt/homebrew/Cellar",
            "/tmp", "/private/tmp", "/etc", "/private/etc",
        }
        for sp in list(tool_dirs | exec_dirs | read_lits):
            cur = Path(sp)
            for anc in [cur, *cur.parents]:
                s = str(anc)
                if not (
                    s == "/Users" or s.startswith("/Users/")
                    or s == "/Volumes" or s.startswith("/Volumes/")
                    or s == "/Applications" or s.startswith("/Applications/")
                ):
                    meta_lits.add(s)

        sp_clauses = " ".join(f'(subpath "{_esc(p)}")' for p in sorted(tool_dirs))
        rl_clauses = " ".join(f'(literal "{_esc(p)}")' for p in sorted(read_lits))
        meta_clauses = " ".join(f'(literal "{_esc(p)}")' for p in sorted(meta_lits))
        exec_clauses = " ".join(f'(subpath "{_esc(p)}")' for p in sorted(exec_dirs))
        if exec_lits:
            exec_clauses += " " + " ".join(f'(literal "{_esc(p)}")' for p in sorted(exec_lits))

        profile = (
            "(version 1)"
            "(deny default)"
            "(allow process-fork)"
            "(allow process-info* (target self))"
            "(allow signal (target self))"
            "(allow sysctl-read)"
            f"(allow process-exec {exec_clauses})"
            f"(allow file-read* {rl_clauses} {sp_clauses})"
            f"(allow file-map-executable {sp_clauses})"
            f"(allow file-read-metadata {meta_clauses})"
            f'(allow file-write* (subpath "{_esc(real_wd)}") (literal "/dev/null"))'
            '(allow file-ioctl (literal "/dev/null") (literal "/dev/dtracehelper"))'
        )
        return [str(sb), "-p", profile], "macos_seatbelt_deny_default_zero_egress_confined"

    if sys.platform.startswith("linux"):
        bwrap = shutil.which("bwrap")
        if not bwrap:
            raise SemanticError(
                "SEMANTIC_E_SANDBOX: Linux requires bwrap (bubblewrap) for read/write/network confinement"
            )
        # H5: Full namespace isolation (`--unshare-all`) + read-only staged inputs + writable workdir only
        cmd = [
            bwrap,
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--dev", "/dev",
            "--proc", "/proc",
            "--tmpfs", "/tmp",
            "--bind", real_wd, real_wd,
        ]
        for rd in real_ros:
            cmd += ["--ro-bind", rd, rd]
        for sys_ro in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
            if Path(sys_ro).exists():
                cmd += ["--ro-bind", sys_ro, sys_ro]
        cmd.append("--")
        return cmd, "linux_bwrap_zero_egress_confined"

    raise SemanticError(f"SEMANTIC_E_SANDBOX: unsupported platform {sys.platform!r}")


def _run_bounded_subprocess(
    cmd: list[str],
    *,
    input_bytes: bytes,
    cwd: str,
    timeout_s: float,
    max_stdout: int,
    max_stderr: int = 256 * 1024,
) -> tuple[int, bytes, bytes]:
    """Run a confined subprocess with streaming byte-capped reads (M1) and guaranteed pgid cleanup (M6)."""
    eff_cmd = list(cmd)
    if eff_cmd and eff_cmd[0] == "/usr/bin/clang":
        eff_cmd[0] = _resolve_host_clang()
    prefix, _ = build_confined_sandbox_prefix(cwd)
    full_cmd = [*prefix, *eff_cmd]
    real_cwd = os.path.realpath(cwd)
    env = {
        "PATH": "/Library/Developer/CommandLineTools/usr/bin:/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": real_cwd,
        "TMPDIR": real_cwd,
        "TEMP": real_cwd,
        "TMP": real_cwd,
    }
    if sys.platform == "darwin" and os.path.isdir("/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"):
        env["SDKROOT"] = "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
    proc = subprocess.Popen(
        full_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=real_cwd,
        env=env,
        start_new_session=True,
    )
    sel = selectors.DefaultSelector()
    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    out_len = 0
    err_len = 0
    deadline = time.monotonic() + timeout_s
    budget_error: str | None = None

    aborted = False
    abort_kill_sent = False
    abort_kill_err: OSError | None = None

    def _signal_pg_abort() -> None:
        nonlocal aborted, abort_kill_sent, abort_kill_err
        aborted = True
        if proc.poll() is not None:
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass
        try:
            os.killpg(proc.pid, signal.SIGKILL)
            abort_kill_sent = True
        except ProcessLookupError:
            abort_kill_sent = True
        except OSError as exc:
            # R5-L3: Never lose a PermissionError raised during abort signaling!
            if abort_kill_err is None:
                abort_kill_err = exc
            try:
                proc.kill()
            except OSError:
                pass

    def _kill_pg_confirmed() -> bool:
        """Terminate process group and confirm no live member remains; never swallow PermissionError (R4-L3/R5-L3)."""
        if aborted or proc.poll() is not None:
            # Reap leader BEFORE sending group SIGKILL so macOS never yields false zombie EPERM
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                return False
        kill_err: OSError | None = None
        if not abort_kill_sent:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError as exc:
                kill_err = exc
                try:
                    proc.kill()
                except OSError:
                    pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            return False
        if kill_err is not None or abort_kill_err is not None:
            return False
        end_wait = time.monotonic() + 1.0
        while True:
            try:
                os.killpg(proc.pid, 0)
            except ProcessLookupError:
                return True
            except PermissionError:
                # On macOS XNU, a reparented child in SZOMB/P_WEXIT briefly returns EPERM to killpg(0)
                # after SIGKILL succeeded until launchd reaps it (~1-5 ms). Wait until ESRCH or deadline.
                if sys.platform != "darwin" or time.monotonic() >= end_wait:
                    return False
                time.sleep(0.02)
                continue
            except OSError:
                return False
            if time.monotonic() >= end_wait:
                return False
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                return True
            except OSError:
                return False
            time.sleep(0.02)

    cleanup_ok = True
    try:
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        os.set_blocking(proc.stdin.fileno(), False)
        os.set_blocking(proc.stdout.fileno(), False)
        os.set_blocking(proc.stderr.fileno(), False)

        in_view = memoryview(input_bytes)
        in_off = 0
        if input_bytes:
            sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
        else:
            proc.stdin.close()
        sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, "stderr")

        while sel.get_map():
            rem = deadline - time.monotonic()
            if rem <= 0:
                budget_error = f"SEMANTIC_E_BUDGET: subprocess timed out after {timeout_s}s"
                _signal_pg_abort()
                break
            events = sel.select(timeout=min(rem, 0.25))
            for key, _ in events:
                tag = key.data
                if tag == "stdin":
                    try:
                        written = os.write(proc.stdin.fileno(), in_view[in_off : in_off + 16384])
                        in_off += written
                        if in_off >= len(in_view):
                            sel.unregister(proc.stdin)
                            proc.stdin.close()
                    except (BrokenPipeError, OSError):
                        sel.unregister(proc.stdin)
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                elif tag == "stdout":
                    try:
                        chunk = os.read(proc.stdout.fileno(), 8192)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(proc.stdout)
                        proc.stdout.close()
                    else:
                        out_len += len(chunk)
                        if out_len > max_stdout:
                            budget_error = f"SEMANTIC_E_BUDGET: subprocess stdout exceeded {max_stdout} bytes"
                            _signal_pg_abort()
                            break
                        out_chunks.append(chunk)
                elif tag == "stderr":
                    try:
                        chunk = os.read(proc.stderr.fileno(), 8192)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(proc.stderr)
                        proc.stderr.close()
                    else:
                        if err_len < max_stderr:
                            take = chunk[: max_stderr - err_len]
                            err_chunks.append(take)
                            err_len += len(take)
            if budget_error:
                break

        if not budget_error:
            rem = max(0.1, deadline - time.monotonic())
            try:
                rc = proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                budget_error = f"SEMANTIC_E_BUDGET: subprocess timed out waiting for exit ({timeout_s}s)"
                _signal_pg_abort()
                rc = -9
        else:
            rc = -9
    finally:
        sel.close()
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        cleanup_ok = _kill_pg_confirmed()

    # R5-L3: Cleanup failure MUST surface even if the trial aborted on timeout/budget!
    if not cleanup_ok:
        raise SemanticError("SEMANTIC_E_CLEANUP: subprocess process-group cleanup could not be confirmed (M6/R5-L3)")
    if budget_error:
        raise SemanticError(budget_error)
    return rc, b"".join(out_chunks), b"".join(err_chunks)


# ---------------------------------------------------------------------------
# Engine A: C / C++ Preprocessor + Clang AST + Interprocedural Guard Dominance
# ---------------------------------------------------------------------------

def _mask_verilog_comments_only(code: str) -> str:
    """Mask Verilog `//` and `/* ... */` comments (preserving newlines, double-quoted strings,
    and IEEE-1364 §3.7.1 whitespace-terminated escaped identifiers like `\\a//b `, NEVER treating
    apostrophe `'` in based literals like `1'b0` as a C char literal — R5-M4/R6-M3)."""
    n = len(code)
    out = list(code)
    i = 0
    while i < n:
        c = code[i]
        if c == "\\":
            # IEEE-1364 §3.7.1: escaped identifier runs until next whitespace
            i += 1
            while i < n and code[i] not in (" ", "\t", "\r", "\n"):
                i += 1
            continue
        if c == '"':
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if code[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if c == "/" and i + 1 < n and code[i + 1] == "/":
            while i < n and code[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if c == "/" and i + 1 < n and code[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if code[i] == "*" and i + 1 < n and code[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if code[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


def _mask_verilog_structural_view(code: str) -> str:
    """1:1 length-preserving structural view for Verilog control-syntax scanning (R6-M4):
    blanks comments, double-quoted string literals, AND escaped identifiers so `$display("generate if (0) begin")`
    or `\\generate ` can NEVER be misinterpreted as generate-block syntax."""
    n = len(code)
    out = list(code)
    i = 0
    while i < n:
        c = code[i]
        if c == "\\":
            out[i] = " "
            i += 1
            while i < n and code[i] not in (" ", "\t", "\r", "\n"):
                out[i] = " "
                i += 1
            continue
        if c == '"':
            out[i] = " "
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    if code[i] != "\n":
                        out[i] = " "
                    if code[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                ch_s = code[i]
                if ch_s != "\n":
                    out[i] = " "
                i += 1
                if ch_s == '"':
                    break
            continue
        if c == "/" and i + 1 < n and code[i + 1] == "/":
            while i < n and code[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if c == "/" and i + 1 < n and code[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if code[i] == "*" and i + 1 < n and code[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if code[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


_CPP_RAW_PREFIX_RE = re.compile(r'(?:u8|u|U|L)?R"([^()\\\s]{0,16})\(')


def _match_cpp_raw_string_open(text: str, i: int) -> tuple[int, str] | None:
    """If `text[i:]` starts a C++ raw string literal (`R"delim(...)delim"`), return `(content_start, closing_sentinel)` (R11-L1)."""
    if i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_"):
        return None
    m = _CPP_RAW_PREFIX_RE.match(text, i)
    if not m:
        return None
    return m.end(), f"){m.group(1)}\""


def _mask_c_comments_only(code: str, *, is_cpp: bool = False) -> str:
    """Mask C/C++ `//` and `/* ... */` comments (preserving newlines, string/char literals, and C++ raw strings — R11-L1)."""
    n = len(code)
    out = list(code)
    i = 0
    while i < n:
        c = code[i]
        if is_cpp and c in ("R", "u", "U", "L"):
            raw_m = _match_cpp_raw_string_open(code, i)
            if raw_m is not None:
                c_start, sentinel = raw_m
                end_pos = code.find(sentinel, c_start)
                i = (end_pos + len(sentinel)) if end_pos >= 0 else n
                continue
        # R25-M5: Skip C++17 pp-numbers with `'` digit separators (`1'000`, `0xDEAD'BEEF`) before char quotes!
        if is_cpp and (c.isdigit() or (c == "." and i + 1 < n and code[i + 1].isdigit())):
            prev_pp = c
            i += 1
            while i < n:
                ch_pp = code[i]
                if ch_pp == "'" and i + 1 < n and (code[i + 1].isalnum() or code[i + 1] == "_"):
                    prev_pp = code[i + 1]
                    i += 2
                    continue
                if ch_pp.isalnum() or ch_pp in ("_", ".") or (ch_pp in ("+", "-") and prev_pp in ("e", "E", "p", "P")):
                    prev_pp = ch_pp
                    i += 1
                else:
                    break
            continue
        if c in ('"', "'"):
            q = c
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if code[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if c == "/" and i + 1 < n and code[i + 1] == "/":
            while i < n and code[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if c == "/" and i + 1 < n and code[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if code[i] == "*" and i + 1 < n and code[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if code[i] != "\n":
                    out[i] = " "
                i += 1
            continue
        i += 1
    return "".join(out)


_FORBIDDEN_C_BUILTINS = frozenset(
    {"__has_include", "__has_include_next", "__has_embed", "__FILE__", "__BASE_FILE__"}
)


def _strip_c_host_builtins_outside_quotes(
    text: str,
    *,
    is_cpp: bool = False,
    raw_sentinel: str | None = None,
    in_spans: list[tuple[int, int]] | None = None,
) -> tuple[str, bool, str | None, list[tuple[int, int]]]:
    """Replace forbidden host-path C/C++ builtins with `0` ONLY outside normal and C++ multiline raw strings,
    carrying exact character-to-original-UTF8-byte spans through every substitution (R10-L2/R11-L1/R14-M18)."""
    n = len(text)
    spans = in_spans if (in_spans is not None and len(in_spans) == n) else [(-1, -1)] * n
    out: list[str] = []
    out_spans: list[tuple[int, int]] = []
    i = 0
    replaced = False

    def _emit_slice(a: int, b: int) -> None:
        out.append(text[a:b])
        out_spans.extend(spans[a:b])

    while i < n:
        if raw_sentinel is not None:
            end_pos = text.find(raw_sentinel, i)
            if end_pos < 0:
                _emit_slice(i, n)
                return "".join(out), replaced, raw_sentinel, out_spans
            _emit_slice(i, end_pos + len(raw_sentinel))
            i = end_pos + len(raw_sentinel)
            raw_sentinel = None
            continue
        ch = text[i]
        if is_cpp and ch in ("R", "u", "U", "L"):
            raw_m = _match_cpp_raw_string_open(text, i)
            if raw_m is not None:
                c_start, sentinel = raw_m
                end_pos = text.find(sentinel, c_start)
                if end_pos < 0:
                    _emit_slice(i, n)
                    return "".join(out), replaced, sentinel, out_spans
                _emit_slice(i, end_pos + len(sentinel))
                i = end_pos + len(sentinel)
                continue
        if ch in ('"', "'"):
            q = ch
            start = i
            i += 1
            while i < n:
                # R24-M3: ISO C11 Phase 2 `\\\r?\n` splices vanish BEFORE Phase 3 quote-escape lexing,
                # so `"a\\\\\n\"__FILE__"` has its second `\\\n` removed and its first `\` escape `"`!
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n":
                        i += 3
                        continue
                    if text[i + 1] == "\n":
                        i += 2
                        continue
                    # Real backslash escape: advance past `\` and any intervening Phase-2 splices, then escaped char
                    i += 1
                    while i < n and text[i] == "\\" and i + 1 < n:
                        if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n":
                            i += 3
                            continue
                        if text[i + 1] == "\n":
                            i += 2
                            continue
                        break
                    if i < n:
                        i += 1
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            _emit_slice(start, i)
            continue
        # R24-M2: ISO C11 §6.4.8 preprocessing numbers (`1__FILE__`, `1\\\n__FILE__`, `.5__FILE__`) are single
        # pp-tokens and MUST NOT have embedded `__FILE__` suffixes rewritten as standalone host builtins!
        is_pp_num = ch.isdigit()
        if not is_pp_num and ch == ".":
            pk = i + 1
            while pk < n and text[pk] == "\\" and pk + 1 < n:
                if text[pk + 1] == "\r" and pk + 2 < n and text[pk + 2] == "\n":
                    pk += 3
                elif text[pk + 1] == "\n":
                    pk += 2
                else:
                    break
            if pk < n and text[pk].isdigit():
                is_pp_num = True
        if is_pp_num:
            start = i
            prev_pp_ch = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n":
                        i += 3
                        continue
                    if text[i + 1] == "\n":
                        i += 2
                        continue
                c_pp = text[i]
                if is_cpp and c_pp == "'":
                    pk2 = i + 1
                    while pk2 < n and text[pk2] == "\\" and pk2 + 1 < n:
                        if text[pk2 + 1] == "\r" and pk2 + 2 < n and text[pk2 + 2] == "\n":
                            pk2 += 3
                        elif text[pk2 + 1] == "\n":
                            pk2 += 2
                        else:
                            break
                    if pk2 < n and (text[pk2].isalnum() or text[pk2] == "_"):
                        prev_pp_ch = text[pk2]
                        i = pk2 + 1
                        continue
                if c_pp.isalnum() or c_pp in ("_", ".") or (c_pp in ("+", "-") and prev_pp_ch in ("e", "E", "p", "P")):
                    prev_pp_ch = c_pp
                    i += 1
                else:
                    break
            _emit_slice(start, i)
            continue
        if ch.isalpha() or ch == "_":
            # R23-M6: Scan identifier across C Phase-2 `\\\r?\n` splices WITHOUT flattening splices,
            # so `my\\\n__FILE__(b)` stays untouched (`"my__FILE__(b)"`), while standalone spliced
            # `__FI\\\nLE__` outside quotes is replaced in-place by `0` + original `\\\n` tails!
            start = i
            ident_chars = [ch]
            splices_inside: list[tuple[str, list[tuple[int, int]]]] = []
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n":
                        splices_inside.append((text[i : i + 3], spans[i : i + 3]))
                        i += 3
                        continue
                    if text[i + 1] == "\n":
                        splices_inside.append((text[i : i + 2], spans[i : i + 2]))
                        i += 2
                        continue
                if text[i].isalnum() or text[i] == "_":
                    ident_chars.append(text[i])
                    i += 1
                else:
                    break
            ident = "".join(ident_chars)
            if ident in _FORBIDDEN_C_BUILTINS:
                out.append("0")
                out_spans.append((spans[start][0], spans[i - 1][1]))
                for sp_txt, sp_spans in splices_inside:
                    out.append(sp_txt)
                    out_spans.extend(sp_spans)
                replaced = True
            else:
                _emit_slice(start, i)
            continue
        out.append(ch)
        out_spans.append(spans[i])
        i += 1
    return "".join(out), replaced, raw_sentinel, out_spans


def _advance_cpp_raw_state_line(line: str, raw_sentinel: str | None) -> str | None:
    """Advance C++ raw-string delimiter state across one physical line (ignoring comments/quotes outside raw strings)."""
    n = len(line)
    i = 0
    while i < n:
        if raw_sentinel is not None:
            end_pos = line.find(raw_sentinel, i)
            if end_pos < 0:
                return raw_sentinel
            i = end_pos + len(raw_sentinel)
            raw_sentinel = None
            continue
        c = line[i]
        if c == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if c == "/" and i + 1 < n and line[i + 1] == "*":
            end_c = line.find("*/", i + 2)
            if end_c < 0:
                break
            i = end_c + 2
            continue
        if c in ("R", "u", "U", "L"):
            raw_m = _match_cpp_raw_string_open(line, i)
            if raw_m is not None:
                c_start, sentinel = raw_m
                end_pos = line.find(sentinel, c_start)
                if end_pos < 0:
                    return sentinel
                i = end_pos + len(sentinel)
                continue
        # R25-M5: Skip C++17 pp-numbers with `'` digit separators (`1'000`, `0xDEAD'BEEF`) before char quotes!
        if c.isdigit() or (c == "." and i + 1 < n and line[i + 1].isdigit()):
            prev_pp = c
            i += 1
            while i < n:
                ch_pp = line[i]
                if ch_pp == "'" and i + 1 < n and (line[i + 1].isalnum() or line[i + 1] == "_"):
                    prev_pp = line[i + 1]
                    i += 2
                    continue
                if ch_pp.isalnum() or ch_pp in ("_", ".") or (ch_pp in ("+", "-") and prev_pp in ("e", "E", "p", "P")):
                    prev_pp = ch_pp
                    i += 1
                else:
                    break
            continue
        if c in ('"', "'"):
            q = c
            i += 1
            while i < n:
                if line[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if line[i] == q:
                    i += 1
                    break
                i += 1
            continue
        i += 1
    return raw_sentinel


_C11_TRIGRAPHS = {
    "=": "#", "/": "\\", "'": "^", "(": "[", ")": "]",
    "!": "|", "<": "{", ">": "}", "-": "~",
}


def _decode_c11_trigraphs_with_spans(source: str) -> tuple[str, list[tuple[int, int]]]:
    """Apply exact ISO C11 §5.1.1.2 Translation Phase 1 trigraph substitution carrying
    exact original UTF-8 byte spans for every decoded character (R19-M6)."""
    out_chars: list[str] = []
    out_spans: list[tuple[int, int]] = []
    i = 0
    n = len(source)
    b_cur = 0
    while i < n:
        if i + 2 < n and source[i] == "?" and source[i + 1] == "?" and source[i + 2] in _C11_TRIGRAPHS:
            out_chars.append(_C11_TRIGRAPHS[source[i + 2]])
            out_spans.append((b_cur, b_cur + 3))
            b_cur += 3
            i += 3
            continue
        ch = source[i]
        blen = len(ch.encode("utf-8"))
        out_chars.append(ch)
        out_spans.append((b_cur, b_cur + blen))
        b_cur += blen
        i += 1
    return "".join(out_chars), out_spans


def _sanitize_c_directives_with_spans(source: str, *, is_cpp: bool = False) -> tuple[str, list[str], list[tuple[int, int]]]:
    """Strip disallowed `#include`/`#include_next`/`#import`/`#embed`/`#line` and host-path macros AFTER
    C11 Phase 1 trigraphs (C only, R19-M6) and Phase 2 line splicing while preserving exact physical line
    numbers AND carrying exact per-character original UTF-8 byte spans (R14-M18)."""
    if not is_cpp and "??" in source:
        p1_src, p1_spans = _decode_c11_trigraphs_with_spans(source)
    else:
        p1_src = source
        p1_spans = []
        b_cur = 0
        for ch in source:
            blen = len(ch.encode("utf-8"))
            p1_spans.append((b_cur, b_cur + blen))
            b_cur += blen

    phys = _split_c_physical_lines(p1_src)
    phys_spans: list[list[tuple[int, int]]] = []
    c_pos = 0
    for ln in phys:
        phys_spans.append(p1_spans[c_pos : c_pos + len(ln)])
        c_pos += len(ln)

    # Group physical lines joined by `\\[ \t\f\v]*(?:\r\n|\n|\r)` (NEVER splicing inside C++ raw strings! SEC-P18-M1)
    groups: list[tuple[list[str], list[list[tuple[int, int]]], bool]] = []
    cur: list[str] = []
    cur_sp: list[list[tuple[int, int]]] = []
    grp_raw_state: str | None = None
    for ln, lsp in zip(phys, phys_spans):
        started_in_raw = grp_raw_state is not None
        if is_cpp:
            grp_raw_state = _advance_cpp_raw_state_line(ln, grp_raw_state)
        cur.append(ln)
        cur_sp.append(lsp)
        if started_in_raw or grp_raw_state is not None or not _LINE_SPLICE_TAIL_RE.search(ln):
            groups.append((cur, cur_sp, started_in_raw))
            cur = []
            cur_sp = []
    if cur:
        groups.append((cur, cur_sp, False))

    joined_groups: list[str] = []
    joined_group_spans: list[list[tuple[int, int]]] = []
    for grp, gsp, started_in_raw in groups:
        if len(grp) == 1 or started_in_raw:
            joined_groups.append("".join(grp))
            flat: list[tuple[int, int]] = []
            for lsp in gsp:
                flat.extend(lsp)
            joined_group_spans.append(flat)
        else:
            parts: list[str] = []
            flat_sp: list[tuple[int, int]] = []
            for g, lsp in zip(grp, gsp):
                m_sp = _LINE_SPLICE_TAIL_RE.search(g)
                cut = (len(g) - m_sp.start()) if m_sp else 0
                parts.append(g[:-cut] if cut else g)
                flat_sp.extend(lsp[:-cut] if cut else lsp)
            joined_groups.append("".join(parts))
            joined_group_spans.append(flat_sp)

    masked_all = _mask_c_comments_only("".join(joined_groups), is_cpp=is_cpp)
    stripped: list[str] = []
    out_chunks: list[str] = []
    out_spans: list[tuple[int, int]] = []
    offset = 0
    phys_lineno = 1
    raw_sentinel: str | None = None
    for (grp, gsp, started_in_raw), j_txt, j_sp in zip(groups, joined_groups, joined_group_spans):
        m_txt = masked_all[offset : offset + len(j_txt)]
        offset += len(j_txt)
        # Never treat lines starting inside an open C++ raw string as preprocessor directives!
        if raw_sentinel is None:
            m = _FORBIDDEN_C_DIRECTIVE_RE.match(m_txt)
            if m:
                m_vinc = _ALLOWED_VIRTUAL_INCLUDE_RE.match(m_txt)
                if not (m_vinc and m_vinc.group(1) in _ALLOWED_VIRTUAL_STD_HEADERS):
                    stripped.append(f"L{phys_lineno}:{m.group(1)}")
                    for g, lsp in zip(grp, gsp):
                        if g.endswith("\n") or g.endswith("\r"):
                            out_chunks.append("\n")
                            out_spans.append(lsp[-1] if lsp else (-1, -1))
                    phys_lineno += len(grp)
                    continue
        if len(grp) == 1 or started_in_raw:
            line, hit, raw_sentinel, l_sp = _strip_c_host_builtins_outside_quotes(
                m_txt, is_cpp=is_cpp, raw_sentinel=raw_sentinel, in_spans=j_sp
            )
            if hit:
                stripped.append(f"L{phys_lineno}:host_builtin")
            out_chunks.append(line)
            out_spans.extend(l_sp)
        else:
            # R22-M5 / R22-M6 / R23-M6 / SEC-P18-M1: Rebuild physical spliced text preserving splice tails
            phys_parts: list[str] = []
            phys_sp: list[tuple[int, int]] = []
            pos_m = 0
            for g, lsp in zip(grp, gsp):
                m_sp = _LINE_SPLICE_TAIL_RE.search(g)
                cut = (len(g) - m_sp.start()) if m_sp else 0
                seg_len = len(g) - cut
                seg = m_txt[pos_m : pos_m + seg_len]
                seg_sp = j_sp[pos_m : pos_m + seg_len]
                pos_m += seg_len
                tail = g[len(g) - cut :] if cut else ""
                tail_sp = lsp[len(g) - cut :] if cut else []
                phys_parts.append(seg + tail)
                phys_sp.extend(seg_sp)
                phys_sp.extend(tail_sp)
            phys_rebuilt = "".join(phys_parts)
            phys_rebuilt, hit, raw_sentinel, r_sp = _strip_c_host_builtins_outside_quotes(
                phys_rebuilt, is_cpp=is_cpp, raw_sentinel=raw_sentinel, in_spans=phys_sp
            )
            if hit:
                stripped.append(f"L{phys_lineno}:host_builtin")
            out_chunks.append(phys_rebuilt)
            out_spans.extend(r_sp)
        phys_lineno += len(grp)
    return "".join(out_chunks), stripped, out_spans


_LINE_MARKER_RE = re.compile(r'^#\s+([0-9]+)\s+"([^"]*)"(?:\s+[0-9]+)*\s*$')

# R16-M2 / R19-M3..M5: Strictly allowlisted ISO C11 / C++17 / POSIX standard angle-bracket headers.
# Non-allowlisted `#include`, ALL quoted `#include "..."`, `#include_next`, `#import`, and `#embed`
# are stripped BEFORE Clang runs; allowlisted standard headers resolve via the host Clang's real
# standard headers (zero synthetic typedef/macro forgery, zero host-path leakage in output).
_ALLOWED_VIRTUAL_INCLUDE_RE = re.compile(r"^[ \t\f\v]*(?:#|%:)[ \t\f\v]*include[ \t\f\v]*<([A-Za-z0-9_./+-]+)>[ \t\f\v]*(?:\r\n|\n|\r)?$")
_ALLOWED_VIRTUAL_STD_HEADERS = frozenset(
    {
        "assert.h", "cassert",
        "ctype.h", "cctype",
        "errno.h", "cerrno",
        "float.h", "cfloat",
        "inttypes.h", "cinttypes",
        "iso646.h",
        "limits.h", "climits",
        "math.h", "cmath",
        "stdalign.h",
        "stdarg.h", "cstdarg",
        "stdbool.h", "cstdbool",
        "stddef.h", "cstddef",
        "stdint.h", "cstdint",
        "stdio.h", "cstdio",
        "stdlib.h", "cstdlib",
        "string.h", "cstring",
        "time.h", "ctime",
        "wchar.h", "cwchar",
        "wctype.h", "cwctype",
        "unistd.h",
        "fcntl.h",
        "sys/types.h",
        "sys/stat.h",
    }
)

_C_DIALECT_FLAGS = {"c": "-std=c11", "cpp": "-std=c++17"}
_DARWIN_NO_FORTIFY_FLAGS = ["-D_SECURE__STRING_H_", "-D_SECURE__STDIO_H_"] if sys.platform == "darwin" else []

_DUMP_TOK_RE = re.compile(
    r"^(?P<kind>[A-Za-z0-9_]+)\s+'(?P<text>.*)'\t.*Loc=<<stdin>:(?P<el>[0-9]+):(?P<ec>[0-9]+)"
    r"(?:\s+<Spelling=(?P<ss><stdin>|<scratch space>|[^>]+):(?P<sl>[0-9]+):(?P<sc>[0-9]+)>)?"
)


def _dump_clang_tokens(sanitized: str, lang: str) -> list[tuple[str, int, int, str | None, int, int]] | None:
    """Run confined `clang -std=<c11|c++17> -fno-trigraphs -E -Xclang -dump-tokens` on Phase-1-decoded source (R19-M3/R20-M1)."""
    is_cpp = lang == "cpp"
    clang_lang = "c++" if is_cpp else "c"
    std_flag = _C_DIALECT_FLAGS["cpp" if is_cpp else "c"]
    with tempfile.TemporaryDirectory(prefix="vc_tok_c_") as td:
        cmd = [
            "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
            "-E", "-Xclang", "-dump-tokens", "-x", clang_lang, "-",
        ]
        rc, _, err_b = _run_bounded_subprocess(
            cmd,
            input_bytes=sanitized.encode("utf-8"),
            cwd=td,
            timeout_s=PREPROC_TIMEOUT_S,
            max_stdout=MAX_PREPROC_OUTPUT_BYTES,
            max_stderr=MAX_AST_OUTPUT_BYTES,
        )
        if rc != 0:
            return None
        err_txt = err_b.decode("utf-8", errors="replace")
    # Clang prints `[UnClean='\\\n...']` with embedded physical newlines for spliced tokens — strip with linear regex (SEC-P18-L3)!
    err_txt = re.sub(r" \[UnClean='[^']*'\]", "", err_txt)
    toks: list[tuple[str, int, int, str | None, int, int]] = []
    for ln in err_txt.splitlines():
        m = _DUMP_TOK_RE.match(ln)
        if not m:
            continue
        if m.group("kind") == "eof":
            continue
        toks.append(
            (
                m.group("text"),
                int(m.group("el")),
                int(m.group("ec")),
                m.group("ss"),
                int(m.group("sl")) if m.group("sl") else 0,
                int(m.group("sc")) if m.group("sc") else 0,
            )
        )
    return toks


def _sanitize_c_directives(source: str, *, is_cpp: bool = False) -> tuple[str, list[str]]:
    """Backward-compatible 2-tuple wrapper returning `(sanitized_text, stripped_directives)`."""
    san, stripped, _ = _sanitize_c_directives_with_spans(source, is_cpp=is_cpp)
    return san, stripped


def _preprocess_c_cpp(source: str, lang: str) -> tuple[str, list[int], list[str], str, str, list[tuple[int, int]], str, str, bool]:
    """Run confined `clang -std=<c11|c++17> -E -Wundef` with real allowlisted ISO standard headers (R19-M3..M6),
    preserving `# <line> "<stdin>"` markers, exact sanitizer spans, sanitized `<sys>` header preamble (zero
    host-path leakage), order-exact merged TU text, and `-Wundef` completeness signal (R17-M2/R18-M4)."""
    is_cpp = lang == "cpp"
    sanitized, stripped, san_orig_spans = _sanitize_c_directives_with_spans(source, is_cpp=is_cpp)
    clang_lang = "c++" if is_cpp else "c"
    std_flag = _C_DIALECT_FLAGS["cpp" if is_cpp else "c"]
    masked_san = _mask_c_comments_only(sanitized, is_cpp=is_cpp)
    undef_pp_eval = bool(_C_PRAGMA_OP_RE.search(masked_san))
    san_phys_lines = _split_c_physical_lines(sanitized)
    num_san_lines = len(san_phys_lines)
    allowed_inc_lines: set[int] = set()
    allowed_inc_directives: list[str] = []
    for lno_1b, ln in enumerate(san_phys_lines, start=1):
        m_vi = _ALLOWED_VIRTUAL_INCLUDE_RE.match(ln)
        if m_vi and m_vi.group(1) in _ALLOWED_VIRTUAL_STD_HEADERS:
            allowed_inc_lines.add(lno_1b)
            allowed_inc_directives.append(ln.rstrip("\r\n"))
    has_allowed_std_include = bool(allowed_inc_lines)
    has_stripped_include = any(
        tag.endswith((":include", ":include_next", ":import", ":embed")) for tag in stripped
    )

    # Detect `#ifdef` / `#ifndef` / `#elifdef` / `#elifndef` / `defined(...)` referencing macros not defined locally or by allowlisted headers.
    # Normalize backslash-newline splices first so `#ifdef \\\nHAVE_X` cannot evade detection (Mythos N-M1).
    masked_logical = re.sub(r"\\\r?\n", "", masked_san)
    _KNOWN_BUILTIN_PREPROC_MACROS = frozenset({
        "__cplusplus", "__STDC__", "__STDC_VERSION__", "__STDC_HOSTED__",
        "__GNUC__", "__GNUC_MINOR__", "__GNUC_PATCHLEVEL__",
        "__clang__", "__clang_major__", "__clang_minor__", "__clang_patchlevel__",
        "__OPTIMIZE__", "__OPTIMIZE_SIZE__", "__NO_INLINE__", "__FINITE_MATH_ONLY__",
        "__PIC__", "__PIE__", "__VERSION__", "__CHAR_BIT__", "__INT_MAX__", "__LONG_MAX__",
        "__SIZE_TYPE__", "__PTRDIFF_TYPE__",
        "__APPLE__", "__MACH__", "__linux__", "__unix__", "__POSIX__",
        "__x86_64__", "__aarch64__", "__arm64__", "__ARM_NEON", "__ARM_NEON__",
        "__SSE__", "__SSE2__", "_WIN32", "_MSC_VER",
        "__LP64__", "_LP64", "__SIZEOF_POINTER__", "__BYTE_ORDER__",
        "__ORDER_LITTLE_ENDIAN__", "__ORDER_BIG_ENDIAN__",
        "__FILE__", "__LINE__", "__DATE__", "__TIME__",
    })
    local_defs: set[str] = set(
        re.findall(r"^[ \t\f\v]*(?:#|%:)[ \t\f\v]*define[ \t\f\v]+([A-Za-z_][A-Za-z0-9_]*)", masked_logical, re.MULTILINE)
    )
    cond_tested: set[str] = set(
        re.findall(r"^[ \t\f\v]*(?:#|%:)[ \t\f\v]*(?:ifn?def|elifn?def)[ \t\f\v]+([A-Za-z_][A-Za-z0-9_]*)", masked_logical, re.MULTILINE)
    )
    cond_tested.update(
        (a or b)
        for a, b in re.findall(
            r"\bdefined[ \t\f\v]*(?:\([ \t\f\v]*([A-Za-z_][A-Za-z0-9_]*)[ \t\f\v]*\)|([A-Za-z_][A-Za-z0-9_]*))",
            masked_logical,
        )
        if (a or b)
    )
    has_any_cond = bool(
        re.search(r"^[ \t\f\v]*(?:#|%:)[ \t\f\v]*(?:if|ifdef|ifndef|elif|elifdef|elifndef)\b", masked_logical, re.MULTILINE)
    )
    if has_stripped_include and has_any_cond:
        undef_pp_eval = True
    unknown_cond = {
        m for m in cond_tested
        if m not in local_defs and m not in _KNOWN_BUILTIN_PREPROC_MACROS
    }
    if unknown_cond and not undef_pp_eval:
        if not has_allowed_std_include:
            undef_pp_eval = True
        else:
            with tempfile.TemporaryDirectory(prefix="vc_sem_dm_") as td_dm:
                dm_cmd = [
                    "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
                    "-E", "-dM", "-x", clang_lang, "-",
                ]
                rc_dm, out_dm, _ = _run_bounded_subprocess(
                    dm_cmd,
                    input_bytes=("\n".join(allowed_inc_directives) + "\n").encode("utf-8"),
                    cwd=td_dm,
                    timeout_s=PREPROC_TIMEOUT_S,
                    max_stdout=MAX_PREPROC_OUTPUT_BYTES,
                )
                if rc_dm != 0:
                    undef_pp_eval = True
                else:
                    std_defs = set(
                        re.findall(r"^#define\s+([A-Za-z_][A-Za-z0-9_]*)", out_dm.decode("utf-8", errors="replace"), re.MULTILINE)
                    )
                    if any(m not in std_defs for m in unknown_cond):
                        undef_pp_eval = True

    with tempfile.TemporaryDirectory(prefix="vc_sem_c_") as td:
        cmd = [
            "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
            "-E", "-Wundef", "-x", clang_lang, "-",
        ]
        rc, out_b, err_b = _run_bounded_subprocess(
            cmd,
            input_bytes=sanitized.encode("utf-8"),
            cwd=td,
            timeout_s=PREPROC_TIMEOUT_S,
            max_stdout=MAX_PREPROC_OUTPUT_BYTES,
        )
        if rc != 0:
            err_msg = err_b.decode("utf-8", errors="replace").strip().splitlines()[:3]
            raise SemanticError(f"SEMANTIC_E_PREPROC: clang -E failed (rc={rc}): {' | '.join(err_msg)}")
        if b"[-Wundef]" in err_b:
            undef_pp_eval = True
        raw_out = out_b.decode("utf-8", errors="strict")

    code_lines: list[str] = []
    sys_decl_lines: list[str] = []
    ordered_tu_lines: list[str] = []
    orig_line_map: list[int] = []
    cur_line = 1
    in_stdin = True
    seen_builtin_preamble = False
    preamble_done = False
    seen_stdin_code = False
    sys_after_stdin = False
    has_sys_decls = False
    raw_sentinel: str | None = None
    for raw_ln in _split_lines_lf(raw_out):
        # R12-M9 / SEC-P18-H2: Real Clang line markers ALWAYS start at column 0 (`# `), never indented
        # (macro-expanded `#define H #` produces leading whitespace or invalid transitions and is rejected below).
        if raw_sentinel is None and raw_ln.startswith("# "):
            m = _LINE_MARKER_RE.match(raw_ln.rstrip("\r\n"))
            if m:
                m_line = int(m.group(1))
                mfile = m.group(2)
                if mfile in ("<built-in>", "<command line>"):
                    if preamble_done or seen_stdin_code:
                        raise SemanticError("SEMANTIC_E_PREPROC: unexpected <built-in>/<command line> marker inside stdin")
                    seen_builtin_preamble = True
                    in_stdin = False
                    cur_line = m_line
                elif mfile in ("<stdin>", ""):
                    if m_line < 1 or m_line > max(1, num_san_lines) + 1:
                        raise SemanticError("SEMANTIC_E_PREPROC: out-of-range <stdin> line marker")
                    if seen_builtin_preamble:
                        preamble_done = True
                    in_stdin = True
                    cur_line = m_line
                    ordered_tu_lines.append(f'# {cur_line} "<stdin>"\n')
                elif has_allowed_std_include and (
                    (not in_stdin) or (cur_line in allowed_inc_lines) or ((cur_line - 1) in allowed_inc_lines)
                ):
                    in_stdin = False
                    cur_line = m_line
                    if not has_sys_decls:
                        sys_decl_lines.append('# 1 "<sys>" 1 3\n')
                        has_sys_decls = True
                    else:
                        sys_decl_lines.append('# 1 "<sys>" 3\n')
                    ordered_tu_lines.append('# 1 "<sys>" 3\n')
                else:
                    raise SemanticError("SEMANTIC_E_PREPROC: unexpected non-stdin line marker (not at allowlisted header)")
                continue
        if in_stdin:
            # SEC-P18-M1: Rescan clang -E output for any macro-generated preprocessor directives (`#define H #` + `H ...`)!
            if raw_sentinel is None and _FORBIDDEN_C_POST_PREPROC_DIRECTIVE_RE.match(raw_ln):
                raise SemanticError("SEMANTIC_E_PREPROC: macro-generated preprocessor directive in preprocessed output (SEC-P18-M1)")
            code_lines.append(raw_ln)
            ordered_tu_lines.append(raw_ln)
            orig_line_map.append(cur_line)
            if raw_ln.strip():
                seen_stdin_code = True
            cur_line += 1
            if is_cpp:
                raw_sentinel = _advance_cpp_raw_state_line(raw_ln, raw_sentinel)
        elif has_sys_decls:
            sys_decl_lines.append(raw_ln)
            ordered_tu_lines.append(raw_ln)
            if seen_stdin_code and raw_ln.strip():
                sys_after_stdin = True
    if has_sys_decls:
        sys_decl_lines.append('# 1 "<stdin>"\n')
    ordered_check_tu = "".join(ordered_tu_lines) if sys_after_stdin else ""
    return (
        "".join(code_lines),
        orig_line_map,
        stripped,
        "clang_preprocessor_confined",
        sanitized,
        san_orig_spans,
        "".join(sys_decl_lines),
        ordered_check_tu,
        undef_pp_eval,
    )


def _build_c_orig_spans(
    src: str,
    active: str,
    orig_line_map: list[int],
    *,
    sanitized: str = "",
    san_orig_spans: list[tuple[int, int]] | None = None,
    lang: str = "c",
) -> list[tuple[int, int]]:
    """Map every character of preprocessed C/C++ `active` back to its compiler-exact original UTF-8 byte span
    in `src`, carrying byte provenance through sanitization (R14-M18), preserving multiline macro-argument
    spelling locations (R14-M19), and mapping multi-token macro bodies to the FULL macro invocation span (R14-M21)."""
    src_lines = _split_c_physical_lines(src)
    src_line_c2b: list[list[int]] = []
    b_cur = 0
    for sln in src_lines:
        c2b = [0] * (len(sln) + 1)
        acc = b_cur
        for idx, ch in enumerate(sln):
            c2b[idx] = acc
            acc += len(ch.encode("utf-8"))
        c2b[len(sln)] = acc
        src_line_c2b.append(c2b)
        b_cur = acc

    active_lines = _split_c_physical_lines(active)
    has_macro_line_diff = False
    for li, a_ln in enumerate(active_lines):
        orig_lno = orig_line_map[li] if li < len(orig_line_map) else -1
        if not (1 <= orig_lno <= len(src_lines)) or a_ln != src_lines[orig_lno - 1]:
            has_macro_line_diff = True
            break

    # Fast 1:1 exact path when every active line matches its physical source line verbatim
    if not has_macro_line_diff:
        spans: list[tuple[int, int]] = []
        for li, a_ln in enumerate(active_lines):
            c2b = src_line_c2b[orig_line_map[li] - 1]
            spans.extend((c2b[k], c2b[k + 1]) for k in range(len(a_ln)))
        return spans

    san_src = sanitized if sanitized else src
    if san_orig_spans is None or len(san_orig_spans) != len(san_src):
        san_orig_spans = []
        b_s = 0
        for ch in san_src:
            bl = len(ch.encode("utf-8"))
            san_orig_spans.append((b_s, b_s + bl))
            b_s += bl

    # Build sanitized (1-based line, 1-based UTF-8 byte col) -> char index in `san_src` (R14-M18)
    san_lines = _split_c_physical_lines(san_src)
    san_line_char_starts: list[int] = []
    san_line_b2c: list[dict[int, int]] = []
    define_lines: set[int] = set()
    func_like_macros: set[str] = set()
    c_pos = 0
    in_define_cont = False
    for l_idx, sln in enumerate(san_lines, start=1):
        san_line_char_starts.append(c_pos)
        b2c: dict[int, int] = {}
        boff = 0
        for ci_rel, ch in enumerate(sln):
            b2c[boff] = c_pos + ci_rel
            boff += len(ch.encode("utf-8"))
        b2c[boff] = c_pos + len(sln)
        san_line_b2c.append(b2c)
        c_pos += len(sln)
        # Track `#define` definition lines (R14-M19) and function-like macro names (R14-M21)
        m_def = re.match(r"^\s*(?:#|%:)\s*define\s+([A-Za-z_][A-Za-z0-9_]*)(\()?", sln)
        if m_def or in_define_cont:
            define_lines.add(l_idx)
            if m_def and m_def.group(2) == "(":
                func_like_macros.add(m_def.group(1))
            in_define_cont = sln.endswith("\\\r\n") or sln.endswith("\\\n")

    def _san_lc_to_ci(lno_1b: int, col_1b: int) -> int | None:
        if not (1 <= lno_1b <= len(san_lines)):
            return None
        b2c = san_line_b2c[lno_1b - 1]
        boff = max(0, col_1b - 1)
        if boff in b2c:
            return b2c[boff]
        # Fallback to nearest preceding valid byte offset on that line
        prev_b = [b for b in b2c if b <= boff]
        return b2c[max(prev_b)] if prev_b else san_line_char_starts[lno_1b - 1]

    def _macro_invocation_span(exp_l: int, exp_c: int) -> tuple[int, int]:
        """Compute the FULL original byte span of the macro invocation starting at `(exp_l, exp_c)`
        using token-aware quote/comment skipping so `FOO(\")\")` never truncates early (R14-M21/R15-M12)."""
        inv_ci = _san_lc_to_ci(exp_l, exp_c)
        if inv_ci is None or inv_ci >= len(san_src):
            return (-1, -1)
        m_id = re.match(r"[A-Za-z_][A-Za-z0-9_]*", san_src[inv_ci:])
        if not m_id:
            return san_orig_spans[inv_ci]
        mname = m_id.group(0)
        inv_end_ci = inv_ci + m_id.end()
        if mname in func_like_macros:
            p = inv_end_ci
            while p < len(san_src) and san_src[p].isspace():
                p += 1
            if p < len(san_src) and san_src[p] == "(":
                c_end = _find_matching_paren_c(san_src, p, is_cpp=(lang == "cpp"))
                if c_end >= 0:
                    inv_end_ci = c_end + 1
        seg = san_orig_spans[inv_ci:inv_end_ci]
        valid = [(s, e) for s, e in seg if s >= 0 and e >= 0]
        if not valid:
            return (-1, -1)
        return (min(s for s, _ in valid), max(e for _, e in valid))

    toks = _dump_clang_tokens(san_src, lang)
    if toks is not None:
        spans_arr: list[tuple[int, int]] = [(-1, -1)] * len(active)
        c_acc = 0
        for li, a_ln in enumerate(active_lines):
            orig_lno = orig_line_map[li] if li < len(orig_line_map) else -1
            if 1 <= orig_lno <= len(src_lines) and a_ln == src_lines[orig_lno - 1]:
                c2b = src_line_c2b[orig_lno - 1]
                for k in range(len(a_ln)):
                    spans_arr[c_acc + k] = (c2b[k], c2b[k + 1])
            c_acc += len(a_ln)

        cursor = 0
        prev_span: tuple[int, int] = (-1, -1)
        for tok_txt, exp_l, exp_c, spell_src, spell_l, spell_c in toks:
            if not tok_txt:
                continue
            pos = active.find(tok_txt, cursor)
            if pos < 0:
                continue
            tok_span: tuple[int, int] = (-1, -1)
            if spell_src is None:
                # Direct non-macro source token: exact sanitized -> original UTF-8 byte spans (R14-M18)
                ci = _san_lc_to_ci(exp_l, exp_c)
                while ci is not None and ci < len(san_src):
                    if san_src.startswith("\\\r\n", ci):
                        ci += 3
                    elif san_src.startswith("\\\n", ci):
                        ci += 2
                    elif san_src[ci] in (" ", "\t") and tok_txt and tok_txt[0] not in (" ", "\t"):
                        ci += 1
                    else:
                        break
                if ci is not None and ci + len(tok_txt) <= len(san_orig_spans) and san_src[ci : ci + len(tok_txt)] == tok_txt:
                    for k in range(len(tok_txt)):
                        spans_arr[pos + k] = san_orig_spans[ci + k]
                    tok_span = (san_orig_spans[ci][0], san_orig_spans[ci + len(tok_txt) - 1][1])
                elif ci is not None and ci < len(san_orig_spans):
                    sp_end_ci = min(len(san_orig_spans), ci + max(1, len(tok_txt)))
                    seg = [(s, e) for s, e in san_orig_spans[ci:sp_end_ci] if s >= 0 and e >= 0]
                    tok_span = (min(s for s, _ in seg), max(e for _, e in seg)) if seg else (-1, -1)
                    for k in range(len(tok_txt)):
                        spans_arr[pos + k] = tok_span
            elif spell_src == "<stdin>" and spell_l not in define_lines:
                # R14-M19: Macro-argument token spelled at ANY non-#define line (handles BOTH single-line
                # `SECOND(7,7)` AND multiline `ID(\n  123)` accurately!)
                ci = _san_lc_to_ci(spell_l, spell_c)
                if ci is not None and ci + len(tok_txt) <= len(san_orig_spans) and san_src[ci : ci + len(tok_txt)] == tok_txt:
                    for k in range(len(tok_txt)):
                        spans_arr[pos + k] = san_orig_spans[ci + k]
                    tok_span = (san_orig_spans[ci][0], san_orig_spans[ci + len(tok_txt) - 1][1])
                else:
                    tok_span = _macro_invocation_span(exp_l, exp_c)
                    for k in range(len(tok_txt)):
                        spans_arr[pos + k] = tok_span
            else:
                # R14-M21: Macro-body or `##`-pasted token -> FULL macro invocation span (`NUMBER` -> `[28, 34)`!)
                tok_span = _macro_invocation_span(exp_l, exp_c)
                for k in range(len(tok_txt)):
                    spans_arr[pos + k] = tok_span

            # Gap characters (spaces/tabs) between tokens keep adjacent provenance only when both are valid
            for w_idx in range(cursor, pos):
                if spans_arr[w_idx] == (-1, -1):
                    if prev_span[0] >= 0 and tok_span[0] >= 0:
                        lo_b = min(prev_span[1], tok_span[0])
                        hi_b = max(prev_span[1], tok_span[0])
                        spans_arr[w_idx] = (lo_b, hi_b)
                    elif tok_span[0] >= 0:
                        spans_arr[w_idx] = tok_span
            cursor = pos + len(tok_txt)
            prev_span = tok_span
        return spans_arr

    # Fallback if token dump unavailable: map ONLY verbatim matching lines; mark macro-modified chars (-1, -1)
    spans_fb: list[tuple[int, int]] = []
    for li, a_ln in enumerate(active_lines):
        orig_lno = orig_line_map[li] if li < len(orig_line_map) else -1
        if 1 <= orig_lno <= len(src_lines) and a_ln == src_lines[orig_lno - 1]:
            c2b = src_line_c2b[orig_lno - 1]
            spans_fb.extend((c2b[k], c2b[k + 1]) for k in range(len(a_ln)))
        else:
            spans_fb.extend([(-1, -1)] * len(a_ln))
    return spans_fb


def _strip_c_comments_and_strings(code: str, *, is_cpp: bool = False) -> str:
    """Mask C/C++ comments, normal string/char literals, AND C++ raw strings with spaces while keeping structure & offsets (R13-M10)."""
    n = len(code)
    out = list(code)
    i = 0
    while i < n:
        c = code[i]
        if is_cpp and c in ("R", "u", "U", "L"):
            raw_m = _match_cpp_raw_string_open(code, i)
            if raw_m is not None:
                c_start, sentinel = raw_m
                end_pos = code.find(sentinel, c_start)
                stop = (end_pos + len(sentinel)) if end_pos >= 0 else n
                for k in range(i, stop):
                    if out[k] != "\n":
                        out[k] = " "
                i = stop
                continue
        if c == "/" and i + 1 < n and code[i + 1] == "/":
            while i < n and code[i] != "\n":
                out[i] = " "
                i += 1
        elif c == "/" and i + 1 < n and code[i + 1] == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if code[i] == "*" and i + 1 < n and code[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if code[i] != "\n":
                    out[i] = " "
                i += 1
        elif is_cpp and (c.isdigit() or (c == "." and i + 1 < n and code[i + 1].isdigit())):
            # R25-M5: Preserve C++17 numeric literals with `'` digit separators (`1'000`, `0xDEAD'BEEF`)!
            prev_pp = c
            i += 1
            while i < n:
                ch_pp = code[i]
                if ch_pp == "'" and i + 1 < n and (code[i + 1].isalnum() or code[i + 1] == "_"):
                    prev_pp = code[i + 1]
                    i += 2
                    continue
                if ch_pp.isalnum() or ch_pp in ("_", ".") or (ch_pp in ("+", "-") and prev_pp in ("e", "E", "p", "P")):
                    prev_pp = ch_pp
                    i += 1
                else:
                    break
        elif c in ('"', "'"):
            q = c
            out[i] = " "
            i += 1
            while i < n:
                if code[i] == "\\" and i + 1 < n:
                    if out[i] != "\n":
                        out[i] = " "
                    if out[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                ch_q = code[i]
                if out[i] != "\n":
                    out[i] = " "
                i += 1
                if ch_q == q:
                    break
        else:
            i += 1
    return "".join(out)


def _ast_node_has_cpp_ref_decl(node: dict[str, Any]) -> bool:
    """Walk Clang JSON AST subtree and return True if ANY VarDecl/ParmVarDecl has a resolved C++ reference type (R12-M4)."""
    kind = node.get("kind")
    if kind in ("VarDecl", "ParmVarDecl"):
        t = node.get("type") or {}
        for k in ("qualType", "desugaredQualType"):
            val = t.get(k)
            if isinstance(val, str) and "&" in val:
                return True
    for ch in node.get("inner") or ():
        if isinstance(ch, dict) and _ast_node_has_cpp_ref_decl(ch):
            return True
    return False


_C_EXACT_INT_TYPES = frozenset(
    {
        "int", "signed", "signed int", "unsigned", "unsigned int",
        "long", "signed long", "long int", "signed long int",
        "unsigned long", "unsigned long int",
        "long long", "signed long long", "long long int",
        "unsigned long long", "unsigned long long int",
        "short", "signed short", "short int", "unsigned short", "unsigned short int",
        "char", "signed char", "unsigned char",
        "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t",
        "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t",
    }
)
_C_UNSIGNED_INT_TYPES = frozenset(
    {
        "unsigned", "unsigned int", "unsigned long", "unsigned long int",
        "unsigned long long", "unsigned long long int",
        "unsigned short", "unsigned short int", "unsigned char",
        "size_t", "uintptr_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    }
)
_C_FLOAT_TYPES = frozenset({"float", "double", "long double"})
_C_INT_BOUNDS: dict[str, tuple[int, int]] = {
    "signed char": (-128, 127),
    "char": (-128, 127),
    "unsigned char": (0, 255),
    "short": (-32768, 32767),
    "unsigned short": (0, 65535),
    "int": (-2147483648, 2147483647),
    "unsigned int": (0, 4294967295),
    "long": (-(1 << 63), (1 << 63) - 1),
    "unsigned long": (0, (1 << 64) - 1),
    "long long": (-(1 << 63), (1 << 63) - 1),
    "unsigned long long": (0, (1 << 64) - 1),
    "size_t": (0, (1 << 64) - 1),
    "ssize_t": (-(1 << 63), (1 << 63) - 1),
    "ptrdiff_t": (-(1 << 63), (1 << 63) - 1),
    "intptr_t": (-(1 << 63), (1 << 63) - 1),
    "uintptr_t": (0, (1 << 64) - 1),
    "int8_t": (-128, 127),
    "uint8_t": (0, 255),
    "int16_t": (-32768, 32767),
    "uint16_t": (0, 65535),
    "int32_t": (-2147483648, 2147483647),
    "uint32_t": (0, 4294967295),
    "int64_t": (-(1 << 63), (1 << 63) - 1),
    "uint64_t": (0, (1 << 64) - 1),
}
_C_NAMED_CONSTS: dict[str, tuple[int, bool, int]] = {
    "INT_MAX": (2147483647, False, 32),
    "INT_MIN": (-2147483648, False, 32),
    "UINT_MAX": (4294967295, True, 32),
    "SIZE_MAX": ((1 << 64) - 1, True, 64),
}


_C_INT_SUFFIX_RE = re.compile(r"^(?:(?P<u1>[uU])(?P<l1>ll|LL|l|L)?|(?P<l2>ll|LL|l|L)(?P<u2>[uU])?)$")
_C_TYPE_BITWIDTH: dict[str, tuple[int, bool]] = {
    "signed char": (8, False), "char": (8, False), "unsigned char": (8, True),
    "short": (16, False), "unsigned short": (16, True),
    "int": (32, False), "unsigned int": (32, True),
    "long": (64, False), "unsigned long": (64, True),
    "long long": (64, False), "unsigned long long": (64, True),
    "size_t": (64, True), "ssize_t": (64, False), "ptrdiff_t": (64, False),
    "intptr_t": (64, False), "uintptr_t": (64, True),
    "int8_t": (8, False), "uint8_t": (8, True),
    "int16_t": (16, False), "uint16_t": (16, True),
    "int32_t": (32, False), "uint32_t": (32, True),
    "int64_t": (64, False), "uint64_t": (64, True),
}


def _c_trunc_div(a: int, b: int) -> int | None:
    """Exact C99 integer division truncating toward zero WITHOUT floating-point rounding (R15-M8)."""
    if b == 0:
        return None
    q = abs(a) // abs(b)
    return -q if ((a < 0) ^ (b < 0)) else q


def _c_wrap_or_check_int(val: int, norm_type: str) -> int | None:
    """Apply exact C fixed-width unsigned modular wrapping (R15-M9) or reject signed UB overflow."""
    info = _C_TYPE_BITWIDTH.get(norm_type)
    if info is None:
        return None
    bits, is_u = info
    if is_u:
        return val & ((1 << bits) - 1)
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    return val if lo <= val <= hi else None


def _parse_c_int_literal_typed(tok: str) -> tuple[int, bool, int] | None:
    """Parse a C/C++ integer literal applying exact C99/C11 §6.4.4.1 LP64 base-specific candidate types
    (unsuffixed hex/octal/binary `0xffffffff` -> `unsigned int` 32-bit; decimal -> `int`/`long`),
    strict suffix validation (refusing `10UU`), and exact modular unary negation (R15-M10/R16-M3)."""
    s = tok.strip()
    if not s:
        return None
    sign = 1
    if s[0] in ("+", "-"):
        sign = -1 if s[0] == "-" else 1
        s = s[1:].strip()
    m_lit = re.fullmatch(r"(0[xX][0-9a-fA-F]+|0[bB][01]+|0[0-7]+|0|[1-9][0-9]*)([A-Za-z]*)", s)
    if not m_lit:
        return None
    digits, suf = m_lit.group(1), m_lit.group(2)
    has_u = False
    has_l = False
    if suf:
        ms = _C_INT_SUFFIX_RE.fullmatch(suf)
        if not ms:
            return None
        has_u = bool(ms.group("u1") or ms.group("u2"))
        lpart = (ms.group("l1") or ms.group("l2") or "").lower()
        has_l = lpart in ("l", "ll")
    is_decimal = True
    try:
        if digits.startswith(("0x", "0X")):
            mag = int(digits, 16)
            is_decimal = False
        elif digits.startswith(("0b", "0B")):
            mag = int(digits, 2)
            is_decimal = False
        elif len(digits) > 1 and digits.startswith("0"):
            mag = int(digits, 8)
            is_decimal = False
        else:
            mag = int(digits, 10)
    except ValueError:
        return None

    # Exact C99/C11 §6.4.4.1 LP64 candidate type table
    i32_max = (1 << 31) - 1
    u32_max = (1 << 32) - 1
    i64_max = (1 << 63) - 1
    u64_max = (1 << 64) - 1
    if has_u and has_l:
        if mag > u64_max:
            return None
        is_unsigned, bits = True, 64
    elif has_u:
        if mag <= u32_max:
            is_unsigned, bits = True, 32
        elif mag <= u64_max:
            is_unsigned, bits = True, 64
        else:
            return None
    elif has_l:
        if mag <= i64_max:
            is_unsigned, bits = False, 64
        elif (not is_decimal) and mag <= u64_max:
            is_unsigned, bits = True, 64
        else:
            return None
    else:
        if is_decimal:
            if mag <= i32_max:
                is_unsigned, bits = False, 32
            elif mag <= i64_max:
                is_unsigned, bits = False, 64
            else:
                return None
        else:
            if mag <= i32_max:
                is_unsigned, bits = False, 32
            elif mag <= u32_max:
                is_unsigned, bits = True, 32
            elif mag <= i64_max:
                is_unsigned, bits = False, 64
            elif mag <= u64_max:
                is_unsigned, bits = True, 64
            else:
                return None

    val = sign * mag
    if is_unsigned:
        if sign < 0:
            val = val & ((1 << bits) - 1)
    else:
        lo = -(1 << (bits - 1))
        hi = (1 << (bits - 1)) - 1
        if not (lo <= val <= hi):
            return None
    return val, is_unsigned, bits


def _parse_c_int_literal(tok: str) -> int | None:
    parsed = _parse_c_int_literal_typed(tok)
    return parsed[0] if parsed is not None else None


_C_CONST_TOK_RE = re.compile(
    r"\s*(?:(<<|>>|[+\-*/%&^|~!\(\)])|([0-9][A-Za-z0-9_]*)|([A-Za-z_][A-Za-z0-9_]*))"
)


def _c_promote_int(opnd: tuple[int, bool, int]) -> tuple[int, bool, int]:
    """Apply ISO C11 §6.3.1.1 integer promotions (types narrower than `int` promote to signed `int`, R19-M12)."""
    v, u, b = opnd
    if b < 32:
        return v, False, 32
    return v, u, b


def _c_apply_binop_typed(
    op: str,
    ls: tuple[int, bool, int],
    rs: tuple[int, bool, int],
) -> tuple[int, bool, int] | None:
    """Apply exact LP64 C11 §6.3.1.1 integer promotions & §6.3.1.8 usual arithmetic conversions (R19-M12)."""
    lv, lu, lb = _c_promote_int(ls)
    rv, ru, rb = _c_promote_int(rs)
    if op in ("<<", ">>"):
        # Shift result has promoted left-operand type; refuse negative or >= width shifts (UB)
        if rv < 0 or rv >= lb:
            return None
        if lu:
            mask = (1 << lb) - 1
            raw = ((lv & mask) << rv) & mask if op == "<<" else ((lv & mask) >> rv)
            return raw, True, lb
        if lv < 0:
            return None
        raw = (lv << rv) if op == "<<" else (lv >> rv)
        hi = (1 << (lb - 1)) - 1
        return (raw, False, lb) if 0 <= raw <= hi else None
    bits = max(lb, rb)
    if lu == ru:
        res_u = lu
    elif (lu and lb >= rb) or (ru and rb >= lb):
        res_u = True
    else:
        res_u = False
    mask = (1 << bits) - 1
    if res_u:
        lv = lv & mask
        rv = rv & mask
    if op == "/":
        if not res_u and lv == -(1 << (bits - 1)) and rv == -1:
            return None
        raw = _c_trunc_div(lv, rv)
    elif op == "%":
        if rv == 0 or (not res_u and lv == -(1 << (bits - 1)) and rv == -1):
            return None
        q = _c_trunc_div(lv, rv)
        raw = None if q is None else (lv - q * rv)
    elif op == "*":
        raw = lv * rv
    elif op == "+":
        raw = lv + rv
    elif op == "-":
        raw = lv - rv
    elif op == "&":
        raw = (lv & mask) & (rv & mask) if res_u else (lv & rv)
    elif op == "^":
        raw = (lv & mask) ^ (rv & mask) if res_u else (lv ^ rv)
    elif op == "|":
        raw = (lv & mask) | (rv & mask) if res_u else (lv | rv)
    else:
        return None
    if raw is None:
        return None
    if res_u:
        return raw & mask, True, bits
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    return (raw, False, bits) if lo <= raw <= hi else None


_MAX_CONST_EXPR_DEPTH = 64


def _eval_c_const_expr_full(
    expr: str,
    *,
    named_consts: dict[str, tuple[int, bool, int]] | None = None,
) -> tuple[int, bool, int] | None:
    """Left-associative recursive-descent C99/C11 compile-time constant integer evaluator with exact
    operator precedence, LP64 §6.4.4.1 literal typing, §6.3.1.1 integer promotions, §6.3.1.8 usual
    arithmetic conversions, and bounded recursion depth (R15-M8/R18-M5/R19-M12/R19-L1)."""
    s = expr.strip()
    if not s:
        return None
    toks: list[tuple[str, str]] = []
    pos = 0
    n = len(s)
    while pos < n:
        if s[pos].isspace():
            pos += 1
            continue
        m = _C_CONST_TOK_RE.match(s, pos)
        if not m or m.end() == pos:
            return None
        if m.group(1) is not None:
            toks.append(("OP", m.group(1)))
        elif m.group(2) is not None:
            toks.append(("NUM", m.group(2)))
        else:
            toks.append(("ID", m.group(3)))
        pos = m.end()
    if not toks:
        return None

    idx = [0]
    depth = [0]

    def _peek() -> tuple[str, str] | None:
        return toks[idx[0]] if idx[0] < len(toks) else None

    def _consume() -> tuple[str, str]:
        t = toks[idx[0]]
        idx[0] += 1
        return t

    def _parse_primary() -> tuple[int, bool, int] | None:
        t = _peek()
        if t is None:
            return None
        tk, tv = t
        if tk == "OP" and tv == "(":
            depth[0] += 1
            if depth[0] > _MAX_CONST_EXPR_DEPTH:
                return None
            _consume()
            val = _parse_bitor()
            depth[0] -= 1
            if val is None or _peek() != ("OP", ")"):
                return None
            _consume()
            return val
        if tk == "NUM":
            _consume()
            return _parse_c_int_literal_typed(tv)
        if tk == "ID":
            _consume()
            if named_consts and tv in named_consts:
                return named_consts[tv]
            return None
        return None

    def _parse_unary() -> tuple[int, bool, int] | None:
        t = _peek()
        if t is not None and t[0] == "OP" and t[1] in ("+", "-", "~", "!"):
            depth[0] += 1
            if depth[0] > _MAX_CONST_EXPR_DEPTH:
                return None
            op = _consume()[1]
            sub = _parse_unary()
            depth[0] -= 1
            if sub is None:
                return None
            sv, su, sb = _c_promote_int(sub)
            if op == "+":
                return sv, su, sb
            if op == "-":
                if su:
                    return (-sv) & ((1 << sb) - 1), True, sb
                lo = -(1 << (sb - 1))
                hi = (1 << (sb - 1)) - 1
                return (-sv, False, sb) if lo <= -sv <= hi else None
            if op == "~":
                if su:
                    return (~sv) & ((1 << sb) - 1), True, sb
                return (~sv), False, sb
            return (1 if sv == 0 else 0), False, 32
        return _parse_primary()

    def _parse_mul() -> tuple[int, bool, int] | None:
        left = _parse_unary()
        while left is not None:
            t = _peek()
            if t is not None and t[0] == "OP" and t[1] in ("*", "/", "%"):
                op = _consume()[1]
                right = _parse_unary()
                if right is None:
                    return None
                left = _c_apply_binop_typed(op, left, right)
            else:
                break
        return left

    def _parse_add() -> tuple[int, bool, int] | None:
        left = _parse_mul()
        while left is not None:
            t = _peek()
            if t is not None and t[0] == "OP" and t[1] in ("+", "-"):
                op = _consume()[1]
                right = _parse_mul()
                if right is None:
                    return None
                left = _c_apply_binop_typed(op, left, right)
            else:
                break
        return left

    def _parse_shift() -> tuple[int, bool, int] | None:
        left = _parse_add()
        while left is not None:
            t = _peek()
            if t is not None and t[0] == "OP" and t[1] in ("<<", ">>"):
                op = _consume()[1]
                right = _parse_add()
                if right is None:
                    return None
                left = _c_apply_binop_typed(op, left, right)
            else:
                break
        return left

    def _parse_bitand() -> tuple[int, bool, int] | None:
        left = _parse_shift()
        while left is not None and _peek() == ("OP", "&"):
            _consume()
            right = _parse_shift()
            if right is None:
                return None
            left = _c_apply_binop_typed("&", left, right)
        return left

    def _parse_bitxor() -> tuple[int, bool, int] | None:
        left = _parse_bitand()
        while left is not None and _peek() == ("OP", "^"):
            _consume()
            right = _parse_bitand()
            if right is None:
                return None
            left = _c_apply_binop_typed("^", left, right)
        return left

    def _parse_bitor() -> tuple[int, bool, int] | None:
        left = _parse_bitxor()
        while left is not None and _peek() == ("OP", "|"):
            _consume()
            right = _parse_bitxor()
            if right is None:
                return None
            left = _c_apply_binop_typed("|", left, right)
        return left

    try:
        res = _parse_bitor()
    except RecursionError:
        return None
    return res if (res is not None and idx[0] == len(toks)) else None


def _eval_c_const_expr_typed(
    expr: str,
    *,
    named_consts: dict[str, tuple[int, bool, int]] | None = None,
) -> tuple[int, bool] | None:
    res = _eval_c_const_expr_full(expr, named_consts=named_consts)
    return (res[0], res[1]) if res is not None else None


def _eval_c_const_expr_str(expr: str) -> int | None:
    res = _eval_c_const_expr_typed(expr)
    return res[0] if res is not None else None


def _normalize_c_type_str(t: str) -> str:
    s = re.sub(r"\s+", " ", t.strip())
    s = re.sub(r"\b(?:const|volatile|restrict|register|static|extern)\b", "", s)
    s = re.sub(r"\s*\*\s*", " *", s)
    s = re.sub(r"\s+", " ", s).strip()
    aliases = {
        "signed": "int", "signed int": "int", "unsigned": "unsigned int",
        "long int": "long", "signed long": "long", "signed long int": "long",
        "unsigned long int": "unsigned long", "short int": "short",
        "signed short": "short", "signed short int": "short", "unsigned short int": "unsigned short",
        "long long int": "long long", "signed long long": "long long",
        "unsigned long long int": "unsigned long long",
    }
    return aliases.get(s, s)


def _c_types_compatible_without_narrowing(caller_t: str | None, formal_t: str | None) -> bool:
    """Return True iff passing `caller_t` to `formal_t` incurs NO narrowing, sign-change, or float/int conversion (R13-M3)."""
    if not caller_t or not formal_t:
        return True
    ct = _normalize_c_type_str(caller_t)
    ft = _normalize_c_type_str(formal_t)
    if ct == ft:
        return True
    if {ct, ft} <= {"size_t", "unsigned long"}:
        return True
    if {ct, ft} <= {"ssize_t", "ptrdiff_t", "long"}:
        return True
    if ct.endswith("*") and ft.endswith("*"):
        return ct == ft
    return False


def _ast_node_type_norm(node: dict[str, Any]) -> str:
    t = node.get("type") or {}
    return _normalize_c_type_str(t.get("desugaredQualType") or t.get("qualType") or "")


def _ast_extract_fn_return_type(node: dict[str, Any]) -> str:
    t = node.get("type") or {}
    qt = t.get("desugaredQualType") or t.get("qualType") or ""
    if "(" in qt:
        return _normalize_c_type_str(qt.split("(", 1)[0])
    return _normalize_c_type_str(qt)


def _ast_eval_const_int(node: dict[str, Any]) -> int | None:
    """Evaluate a pure Clang AST compile-time integer expression with EXACT C truncation-toward-zero
    integer division (R15-M8) and exact C fixed-width unsigned modular / signed overflow semantics (R15-M9)."""
    k = node.get("kind")
    if k in ("ParenExpr", "ConstantExpr"):
        inner = node.get("inner") or []
        return _ast_eval_const_int(inner[0]) if len(inner) == 1 else None
    if k == "IntegerLiteral":
        val_s = node.get("value")
        return int(val_s, 10) if isinstance(val_s, str) and re.fullmatch(r"[0-9]+", val_s) else None
    if k == "UnaryOperator":
        op = node.get("opcode")
        inner = node.get("inner") or []
        if op in ("-", "+") and len(inner) == 1:
            sub = _ast_eval_const_int(inner[0])
            if sub is None:
                return None
            raw = -sub if op == "-" else sub
            return _c_wrap_or_check_int(raw, _ast_node_type_norm(node))
        return None
    if k == "BinaryOperator":
        op = node.get("opcode")
        inner = node.get("inner") or []
        if op in ("/", "*", "+", "-") and len(inner) == 2:
            lv = _ast_eval_const_int(inner[0])
            rv = _ast_eval_const_int(inner[1])
            if lv is None or rv is None:
                return None
            if op == "/":
                raw = _c_trunc_div(lv, rv)
            elif op == "*":
                raw = lv * rv
            elif op == "+":
                raw = lv + rv
            else:
                raw = lv - rv
            if raw is None:
                return None
            return _c_wrap_or_check_int(raw, _ast_node_type_norm(node))
        return None
    if k == "ImplicitCastExpr":
        ck = node.get("castKind") or ""
        inner = node.get("inner") or []
        if ck in ("NoOp", "IntegralCast") and len(inner) == 1:
            v = _ast_eval_const_int(inner[0])
            if v is None:
                return None
            bounds = _C_INT_BOUNDS.get(_ast_node_type_norm(node))
            if bounds is not None and bounds[0] <= v <= bounds[1]:
                return v
    return None


def _ast_is_null_literal(node: dict[str, Any]) -> bool:
    k = node.get("kind")
    if k in ("GNUNullExpr", "CXXNullPtrLiteralExpr"):
        return True
    if k == "ParenExpr":
        inner = node.get("inner") or []
        return len(inner) == 1 and _ast_is_null_literal(inner[0])
    if k == "CStyleCastExpr":
        ck = node.get("castKind") or ""
        inner = node.get("inner") or []
        if ck == "NullToPointer" and len(inner) == 1:
            return _ast_eval_const_int(inner[0]) == 0
    if k == "ImplicitCastExpr":
        ck = node.get("castKind") or ""
        inner = node.get("inner") or []
        if ck in ("NullToPointer", "BitCast", "NoOp") and len(inner) == 1:
            return _ast_is_null_literal(inner[0]) or _ast_eval_const_int(inner[0]) == 0
    return False


_SAFE_AST_CASTS = frozenset({"LValueToRValue", "NoOp", "ArrayToPointerDecay", "FunctionToPointerDecay"})


def _ast_expr_has_lossy_cast(node: dict[str, Any]) -> bool:
    """Return True if the top-level cast chain on `node` performs ANY value-changing, narrowing,
    sign-changing, or float/int conversion. Allows ONLY lossless compile-time integer literals
    fitting strictly inside target integer bounds and NULL pointer casts (R14-M2/M10/M11/M15)."""
    cur: dict[str, Any] | None = node
    while isinstance(cur, dict) and cur.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
        if cur.get("kind") == "ParenExpr":
            ch = cur.get("inner") or []
            cur = ch[0] if len(ch) == 1 else None
            continue
        ck = cur.get("castKind") or ""
        ch = cur.get("inner") or []
        inner0 = ch[0] if len(ch) == 1 and isinstance(ch[0], dict) else None
        if ck in _SAFE_AST_CASTS:
            cur = inner0
            continue
        if ck == "NullToPointer" and inner0 is not None and (_ast_is_null_literal(inner0) or _ast_eval_const_int(inner0) == 0):
            return False
        if ck == "IntegralCast" and inner0 is not None:
            cval = _ast_eval_const_int(inner0)
            bounds = _C_INT_BOUNDS.get(_ast_node_type_norm(cur))
            if cval is not None and bounds is not None and bounds[0] <= cval <= bounds[1]:
                return False
            # R29-M3: Lossless integer widening/promotion (e.g. `short -> int -> double`,
            # `unsigned short -> int`, `int -> long long`) preserves every mathematical value.
            src_bounds = _C_INT_BOUNDS.get(_ast_node_type_norm(inner0))
            if src_bounds is not None and bounds is not None and bounds[0] <= src_bounds[0] and src_bounds[1] <= bounds[1]:
                cur = inner0
                continue
            return True
        if ck == "IntegralToFloating" and inner0 is not None:
            cval = _ast_eval_const_int(inner0)
            target_f = _ast_node_type_norm(cur)
            if cval is not None:
                # R27-M5: Constant integer -> float/double converts deterministically to a single
                # exact IEEE-754 value canonicalized by `_canon_c_float_atom` (covers 16777218 & 16777217!).
                if target_f in ("float", "double"):
                    return False
                if target_f == "long double" and abs(cval) <= (1 << 53):
                    return False
                return True
            # R27-M6 / R30-M3: Unwrap lossless integer promotions (`short -> int -> float`) before
            # checking the integer source bitwidth against binary32 (24) / binary64 (53)!
            orig_i_nd: dict[str, Any] | None = inner0
            while isinstance(orig_i_nd, dict) and orig_i_nd.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                if orig_i_nd.get("kind") == "ParenExpr":
                    o_ch = orig_i_nd.get("inner") or []
                    orig_i_nd = o_ch[0] if len(o_ch) == 1 and isinstance(o_ch[0], dict) else None
                    continue
                o_ck = orig_i_nd.get("castKind") or ""
                o_ch = orig_i_nd.get("inner") or []
                o_in = o_ch[0] if len(o_ch) == 1 and isinstance(o_ch[0], dict) else None
                if o_ck in _SAFE_AST_CASTS:
                    orig_i_nd = o_in
                    continue
                if o_ck == "IntegralCast" and o_in is not None:
                    dst_b = _C_INT_BOUNDS.get(_ast_node_type_norm(orig_i_nd))
                    src_b = _C_INT_BOUNDS.get(_ast_node_type_norm(o_in))
                    if dst_b is not None and src_b is not None and dst_b[0] <= src_b[0] and src_b[1] <= dst_b[1]:
                        orig_i_nd = o_in
                        continue
                break
            src_i = _ast_node_type_norm(orig_i_nd) if isinstance(orig_i_nd, dict) else _ast_node_type_norm(inner0)
            sbw = _C_TYPE_BITWIDTH.get(src_i)
            if sbw is not None and (
                (target_f == "double" and sbw[0] <= 53) or (target_f == "float" and sbw[0] <= 24)
            ):
                cur = inner0
                continue
            return True
        if ck == "FloatingCast" and inner0 is not None:
            # R27-M5: IEEE-754 widening (`float -> double`, `float/double -> long double`) is 100% lossless!
            src_f = _ast_node_type_norm(inner0)
            dst_f = _ast_node_type_norm(cur)
            if (src_f == "float" and dst_f in ("double", "long double")) or (
                src_f == "double" and dst_f == "long double"
            ):
                cur = inner0
                continue
            return True
        if ck == "BitCast" and inner0 is not None and _ast_is_null_literal(inner0):
            return False
        return True
    return False


def _ast_resolve_direct_callee(call_node: dict[str, Any]) -> tuple[bool, str | None, str | None]:
    """Return `(is_direct_fn_call, callee_name, callee_decl_id)` for a Clang AST `CallExpr`.
    Strictly returns `False` for function pointers, local/param callbacks, and indirect calls (R14-M9/M14)."""
    inner = call_node.get("inner") or []
    if not inner or not isinstance(inner[0], dict):
        return False, None, None
    cur: dict[str, Any] | None = inner[0]
    while isinstance(cur, dict):
        k = cur.get("kind")
        if k == "ParenExpr":
            ch = cur.get("inner") or []
            cur = ch[0] if len(ch) == 1 and isinstance(ch[0], dict) else None
            continue
        if k == "ImplicitCastExpr" and (cur.get("castKind") or "") in ("FunctionToPointerDecay", "NoOp"):
            ch = cur.get("inner") or []
            cur = ch[0] if len(ch) == 1 and isinstance(ch[0], dict) else None
            continue
        if k == "DeclRefExpr":
            ref = cur.get("referencedDecl") or {}
            if ref.get("kind") == "FunctionDecl" and ref.get("name"):
                return True, str(ref["name"]), str(ref.get("id") or "")
            return False, str(ref.get("name") or "") or None, str(ref.get("id") or "") or None
        return False, None, None
    return False, None, None


def _ast_node_byte_span(node: dict[str, Any], preamble_bytes: int) -> tuple[int, int] | None:
    rng = node.get("range") or {}
    b = rng.get("begin") or {}
    e = rng.get("end") or {}
    bo = b.get("offset")
    eo = e.get("offset")
    tlen = e.get("tokLen")
    if isinstance(bo, int) and isinstance(eo, int):
        end_b = eo + (int(tlen) if isinstance(tlen, int) and tlen > 0 else 1)
        return (bo - preamble_bytes, end_b - preamble_bytes)
    return None


def _ast_has_errors(node: Any) -> bool:
    """Return True if Clang AST contains ANY `RecoveryExpr` or `containsErrors` error marker (R15-M1)."""
    if isinstance(node, dict):
        if node.get("kind") == "RecoveryExpr" or node.get("containsErrors") is True:
            return True
        for ch in node.get("inner") or ():
            if _ast_has_errors(ch):
                return True
    elif isinstance(node, list):
        for item in node:
            if _ast_has_errors(item):
                return True
    return False


def _ast_is_vla_type_str(qt: str) -> bool:
    """Return True iff `qt` describes a non-constant-bound VLA type (e.g. `int[note(d)]`, R15-M11)."""
    if "[" not in qt:
        return False
    # Constant-size array brackets look like `[10]`; any bracket containing non-digits or `*` is VLA
    for m in re.finditer(r"\[([^\]]*)\]", qt):
        inner = m.group(1).strip()
        if not inner or not re.fullmatch(r"[0-9]+", inner):
            return True
    return False


def _ast_type_is_volatile(node: dict[str, Any]) -> bool:
    """Return True iff Clang AST `node` (or its referenced declaration) carries `volatile` qualification (R16-M5)."""
    for container in (node, node.get("referencedDecl") or {}):
        if not isinstance(container, dict):
            continue
        t = container.get("type") or {}
        if isinstance(t, dict):
            for k in ("qualType", "desugaredQualType"):
                val = t.get(k)
                if isinstance(val, str) and re.search(r"\bvolatile\b", val):
                    return True
    return False


def _ast_collect_volatile_var_names(node: dict[str, Any], out: set[str]) -> None:
    """Collect variable/parameter names with `volatile`-qualified declared types inside an AST subtree (R16-M5)."""
    k = node.get("kind")
    if k in ("VarDecl", "ParmVarDecl"):
        nm = node.get("name")
        if nm and _ast_type_is_volatile(node):
            out.add(str(nm))
    for ch in node.get("inner") or ():
        if isinstance(ch, dict):
            _ast_collect_volatile_var_names(ch, out)


def _ast_collect_expr_var_paths_and_effects(node: dict[str, Any]) -> tuple[set[str], bool, bool]:
    """Recursively collect ALL variable / member-access paths referenced anywhere inside a call-argument AST
    (including compound arguments like `lim + 1` -> `{'lim'}`, R15-M5), detect any side effects
    (`CallExpr`, assignment, `++`/`--`, address-of `&`), AND detect `volatile` reads (R16-M5)."""
    paths: set[str] = set()
    has_effect = False
    has_volatile = False

    def _walk(n: dict[str, Any]) -> None:
        nonlocal has_effect, has_volatile
        k = n.get("kind")
        if _ast_type_is_volatile(n):
            has_volatile = True
        if k == "CallExpr":
            has_effect = True
            return
        if k == "BinaryOperator":
            op = n.get("opcode") or ""
            if op in ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", ","):
                has_effect = True
        elif k == "UnaryOperator":
            op = n.get("opcode") or ""
            if op in ("++", "--", "&"):
                has_effect = True
        elif k == "MemberExpr":
            # Reconstruct full `a->b.c` path when rooted at DeclRefExpr
            segs: list[str] = []
            cur: dict[str, Any] | None = n
            ok_chain = True
            while isinstance(cur, dict):
                if _ast_type_is_volatile(cur):
                    has_volatile = True
                ck = cur.get("kind")
                if ck == "MemberExpr":
                    segs.append(("->" if cur.get("isArrow") else ".") + str(cur.get("name") or ""))
                    ch = cur.get("inner") or []
                    cur = ch[0] if len(ch) == 1 and isinstance(ch[0], dict) else None
                elif ck in ("ImplicitCastExpr", "ParenExpr"):
                    ch = cur.get("inner") or []
                    cur = ch[0] if len(ch) == 1 and isinstance(ch[0], dict) else None
                elif ck == "DeclRefExpr":
                    ref = cur.get("referencedDecl") or {}
                    if ref.get("kind") in ("VarDecl", "ParmVarDecl") and ref.get("name"):
                        segs.append(str(ref["name"]))
                    else:
                        ok_chain = False
                    break
                else:
                    ok_chain = False
                    break
            if ok_chain and segs:
                paths.add("".join(reversed(segs)))
                return
        elif k == "DeclRefExpr":
            ref = n.get("referencedDecl") or {}
            if ref.get("kind") in ("VarDecl", "ParmVarDecl") and ref.get("name"):
                paths.add(str(ref["name"]))
            return
        for ch in n.get("inner") or ():
            if isinstance(ch, dict):
                _walk(ch)

    _walk(node)
    return paths, has_effect, has_volatile


def _ast_stmt_always_terminates(stmt: dict[str, Any], noreturn_fn_ids: set[str]) -> bool:
    """Return True iff Clang AST `stmt` unconditionally terminates execution via `ReturnStmt`,
    `CXXThrowExpr`, or a direct `CallExpr` to a verified `noreturn` `FunctionDecl` (NEVER a
    same-named returning function-pointer parameter `void (*exit)(int)` — R15-M4)."""
    k = stmt.get("kind")
    if k in ("ReturnStmt", "CXXThrowExpr"):
        return True
    if k == "ExprWithCleanups":
        ch = stmt.get("inner") or []
        return len(ch) == 1 and isinstance(ch[0], dict) and _ast_stmt_always_terminates(ch[0], noreturn_fn_ids)
    if k == "CallExpr":
        is_dir, _, cid = _ast_resolve_direct_callee(stmt)
        return bool(is_dir and cid and cid in noreturn_fn_ids)
    if k == "CompoundStmt":
        inner = [c for c in (stmt.get("inner") or []) if isinstance(c, dict)]
        if not inner:
            return False
        for s in inner[:-1]:
            if s.get("kind") in ("IfStmt", "ForStmt", "WhileStmt", "DoStmt", "SwitchStmt", "GotoStmt", "LabelStmt", "BreakStmt", "ContinueStmt"):
                return False
        return _ast_stmt_always_terminates(inner[-1], noreturn_fn_ids)
    return False


def _ast_extract_base_path_from_expr(expr: dict[str, Any]) -> str | None:
    """Reconstruct `a`, `a->b`, `a.b` from a Clang AST base expression, unwrapping arbitrary `ParenExpr`s (R17-M5)."""
    segs: list[str] = []
    cur: dict[str, Any] | None = expr
    while isinstance(cur, dict):
        ck = cur.get("kind")
        if ck in ("ImplicitCastExpr", "ParenExpr"):
            ch = cur.get("inner") or []
            cur = ch[0] if len(ch) == 1 and isinstance(ch[0], dict) else None
        elif ck == "MemberExpr":
            segs.append(("->" if cur.get("isArrow") else ".") + str(cur.get("name") or ""))
            ch = cur.get("inner") or []
            cur = ch[0] if len(ch) == 1 and isinstance(ch[0], dict) else None
        elif ck == "DeclRefExpr":
            ref = cur.get("referencedDecl") or {}
            if ref.get("kind") in ("VarDecl", "ParmVarDecl") and ref.get("name"):
                segs.append(str(ref["name"]))
                return "".join(reversed(segs))
            return None
        else:
            return None
    return None


def _ast_collect_field_overlap_map(node: dict[str, Any], out: dict[str, set[str]]) -> None:
    """Walk EVERY `RecordDecl`/`CXXRecordDecl` (named, anonymous, typedef'd, or nested) and map each
    `FieldDecl` AST ID -> the exact set of field names that share overlapping storage with it (R18-M9/M10).

    - Inside a `union`, every member (recursing into nested anonymous structs/unions) overlaps ALL
      member names of that union.
    - Inside a `struct`/`class`, ordinary direct fields overlap ONLY themselves; members of a nested
      anonymous `union` inside the struct overlap ONLY each other, never unrelated sibling fields."""
    k = node.get("kind")
    if k in ("RecordDecl", "CXXRecordDecl") and node.get("completeDefinition"):
        if node.get("tagUsed") == "union":
            all_ids: list[str] = []
            all_names: set[str] = set()

            def _gather_union_members(rec: dict[str, Any]) -> None:
                for ch in rec.get("inner") or ():
                    if not isinstance(ch, dict):
                        continue
                    ck = ch.get("kind")
                    if ck == "FieldDecl":
                        fid = str(ch.get("id") or "")
                        fnm = str(ch.get("name") or "")
                        if fid:
                            all_ids.append(fid)
                        if fnm:
                            all_names.add(fnm)
                    elif ck in ("RecordDecl", "CXXRecordDecl"):
                        # Anonymous nested struct/union shares storage with outer union
                        if not ch.get("name"):
                            _gather_union_members(ch)
                        else:
                            _ast_collect_field_overlap_map(ch, out)

            _gather_union_members(node)
            for fid in all_ids:
                out.setdefault(fid, set()).update(all_names)
            return
        # struct / class: direct fields are disjoint from each other; recurse into nested records!
        for ch in node.get("inner") or ():
            if not isinstance(ch, dict):
                continue
            ck = ch.get("kind")
            if ck == "FieldDecl":
                fid = str(ch.get("id") or "")
                fnm = str(ch.get("name") or "")
                if fid and fnm:
                    out.setdefault(fid, set()).add(fnm)
            else:
                _ast_collect_field_overlap_map(ch, out)
        return
    for ch in node.get("inner") or ():
        if isinstance(ch, dict):
            _ast_collect_field_overlap_map(ch, out)


def _probe_llvm_noreturn_syms(full_input: bytes, lang: str, cwd: str) -> tuple[set[str], bool]:
    """Query Clang's own LLVM IR codegen (`-S -emit-llvm -O0`) to obtain the exact 1-to-1 target-normalized
    set of mangled symbols carrying the `noreturn` function attribute — zero spelling collision (R18-M11/R19-M15)."""
    is_cpp = lang == "cpp"
    clang_lang = "c++-cpp-output" if is_cpp else "cpp-output"
    std_flag = _C_DIALECT_FLAGS["cpp" if is_cpp else "c"]
    cmd = [
        "/usr/bin/clang", std_flag, "-nostdinc", "-nostdinc++", "-S", "-emit-llvm", "-O0",
        "-x", clang_lang, "-", "-o", "-",
    ]
    rc, out_b, _ = _run_bounded_subprocess(
        cmd,
        input_bytes=full_input,
        cwd=cwd,
        timeout_s=PREPROC_TIMEOUT_S,
        max_stdout=MAX_AST_OUTPUT_BYTES,
    )
    if rc != 0 or not out_b:
        return set(), False
    ir_txt = out_b.decode("utf-8", errors="ignore")
    m_tri = re.search(r'^target\s+triple\s*=\s*"([^"]+)"', ir_txt, re.MULTILINE)
    triple = (m_tri.group(1) if m_tri else "").lower()
    is_macho = any(tok in triple for tok in ("apple", "darwin", "macos", "ios"))
    nr_groups: set[str] = set()
    for m_ag in re.finditer(r"^attributes\s+(#[0-9]+)\s*=\s*\{([^}]*)\}", ir_txt, re.MULTILINE):
        if re.search(r"\bnoreturn\b", m_ag.group(2)):
            nr_groups.add(m_ag.group(1))
    if not nr_groups:
        return set(), is_macho
    nr_syms: set[str] = set()
    for ln in ir_txt.splitlines():
        if not (ln.startswith("declare ") or ln.startswith("define ")):
            continue
        m_sym = re.search(r'@(?:"([^"]+)"|([A-Za-z0-9_.$]+))\s*\(', ln)
        m_attr = re.search(r"(#[0-9]+)\s*(?:\{|$)", ln)
        if m_sym and m_attr and m_attr.group(1) in nr_groups:
            sym = m_sym.group(1) or m_sym.group(2)
            # Exact 1-to-1 target linkage identity: Mach-O prefixes one `_` unless LLVM literal `\01` prefix!
            if sym.startswith("\\01"):
                nr_syms.add(sym[3:])
            elif sym.startswith("\x01"):
                nr_syms.add(sym[1:])
            elif is_macho:
                nr_syms.add("_" + sym)
            else:
                nr_syms.add(sym)
    return nr_syms, is_macho


def _build_var_canon_map(root: dict[str, Any]) -> dict[str, str]:
    """Map every `VarDecl` AST ID in `root` to its canonical (first) declaration ID via `previousDecl`
    chains so block-scope `extern int d;` and file-scope `extern int d;` share ONE exact ID (R31-M1)."""
    prev_map: dict[str, str] = {}

    def _walk(nd: dict[str, Any]) -> None:
        if nd.get("kind") == "VarDecl":
            nid = str(nd.get("id") or "")
            pid = str(nd.get("previousDecl") or "")
            if nid and pid:
                prev_map[nid] = pid
        for ch in nd.get("inner") or ():
            if isinstance(ch, dict):
                _walk(ch)

    _walk(root)
    canon: dict[str, str] = {}
    for nid in prev_map:
        cur = nid
        seen: set[str] = set()
        while cur in prev_map and cur not in seen:
            seen.add(cur)
            cur = prev_map[cur]
        canon[nid] = cur
    return canon


def _ast_collect_expr_decl_ids(node: dict[str, Any], var_canon_map: dict[str, str]) -> set[str]:
    """Collect all canonical `VarDecl`/`ParmVarDecl` IDs (plus implicit/explicit `CXXThisExpr`) referenced inside an AST expression."""
    out: set[str] = set()

    def _walk(nd: dict[str, Any]) -> None:
        nk = nd.get("kind")
        if nk == "DeclRefExpr":
            ref = nd.get("referencedDecl") or {}
            if ref.get("kind") in ("VarDecl", "ParmVarDecl"):
                rid = str(ref.get("id") or "")
                if rid:
                    out.add(var_canon_map.get(rid, rid))
        elif nk == "CXXThisExpr":
            out.add("__cxx_this__")
        for ch in nd.get("inner") or ():
            if isinstance(ch, dict):
                _walk(ch)

    _walk(node)
    return out


def _ast_extract_root_decl_id(expr: dict[str, Any] | None, var_canon_map: dict[str, str]) -> str | None:
    """Extract canonical root `VarDecl`/`ParmVarDecl` ID (or `__cxx_this__`) from an lvalue / member / subscript expression."""
    cur = expr
    while isinstance(cur, dict):
        ck = cur.get("kind")
        if ck in ("ImplicitCastExpr", "ParenExpr", "MemberExpr", "ArraySubscriptExpr"):
            ch = cur.get("inner") or []
            cur = ch[0] if ch and isinstance(ch[0], dict) else None
            continue
        if ck == "DeclRefExpr":
            ref = cur.get("referencedDecl") or {}
            if ref.get("kind") in ("VarDecl", "ParmVarDecl"):
                rid = str(ref.get("id") or "")
                return var_canon_map.get(rid, rid) if rid else None
        if ck == "CXXThisExpr":
            return "__cxx_this__"
        return None
    return None


def _ast_strip_template_args(qt: str) -> str:
    """Remove balanced `<...>` template argument lists from a C++ type string (R35-M6/M7/M10 / R36-M4),
    skipping char/string literals (`'<'`, `'>'`, `'\\''`), numeric digit separators (`1'000`), and
    parenthesized non-type expressions (`(1 < 2)`, `(1 > 2)`) inside `<...>`!"""
    out: list[str] = []
    depth = 0
    pdepth = 0
    i = 0
    n = len(qt)
    while i < n:
        ch = qt[i]
        # Skip numeric literals (including C++14 `'` digit separators like `1'000`) cleanly
        if ch.isdigit() and (i == 0 or not (qt[i - 1].isalnum() or qt[i - 1] == "_")):
            j = i
            while j < n and (qt[j].isalnum() or qt[j] in ("_", "'", ".")):
                if qt[j] in ("e", "E", "p", "P") and j + 1 < n and qt[j + 1] in ("+", "-"):
                    j += 2
                    continue
                j += 1
            if depth == 0:
                out.append(qt[i:j])
            i = j
            continue
        # Skip character / string literals (`'<'`, `'>'`, `"<"`, `'\\''`)
        if ch in ("'", '"'):
            q = ch
            j = i + 1
            while j < n:
                if qt[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if qt[j] == q:
                    j += 1
                    break
                j += 1
            if depth == 0:
                out.append(qt[i:j])
            i = j
            continue
        if depth > 0:
            if ch == "(":
                pdepth += 1
            elif ch == ")":
                pdepth = max(0, pdepth - 1)
            elif ch == "<" and pdepth == 0:
                depth += 1
            elif ch == ">" and pdepth == 0:
                depth -= 1
            i += 1
            continue
        if ch == "<":
            depth = 1
            pdepth = 0
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _ast_type_is_reference(qt: str) -> bool:
    """R35-M10: Return True iff `qt` is a C++ reference type at TOP LEVEL (outside `<...>` template
    arguments and function parameter lists, e.g. `int &`, `const int *&`, `int (&)[2]`, NOT `C<int&>`)."""
    no_tmpl = _ast_strip_template_args(qt).strip()
    if not no_tmpl:
        return False
    # Check for trailing `&` / `&&` at paren depth 0, OR pointer/ref declarator `(&)` / `(&&)` before `(` or `[`
    if no_tmpl.endswith("&"):
        return True
    return bool(re.search(r"\(\s*&&?\s*\)\s*(?:\[|\()", no_tmpl))


def _ast_type_is_top_level_const(qt: str) -> bool:
    """R35-M7: Return True iff the TOP-LEVEL object/pointer itself is `const`-qualified (NOT merely
    a pointee like `const int *`, and NOT a template argument like `C<const int>`)!"""
    no_tmpl = _ast_strip_template_args(qt).strip()
    # Strip trailing top-level reference `&` / `&&`
    while no_tmpl.endswith("&"):
        no_tmpl = no_tmpl[:-1].strip()
    # Strip trailing array bounds `[...]`
    no_tmpl = re.sub(r"(?:\s*\[[^\]]*\])+\s*$", "", no_tmpl).strip()
    # Find rightmost top-level `*` (outside parens): for pointers (`const int *` vs `int * const`),
    # only CV qualifiers AFTER the rightmost top-level `*` qualify the pointer variable itself!
    pdepth = 0
    last_star = -1
    for idx_c, ch in enumerate(no_tmpl):
        if ch == "(":
            pdepth += 1
        elif ch == ")":
            pdepth = max(0, pdepth - 1)
        elif ch == "*" and pdepth == 0:
            last_star = idx_c
    if last_star >= 0:
        tail = no_tmpl[last_star + 1 :]
        return bool(re.search(r"\bconst\b", tail))
    return bool(re.search(r"\bconst\b", no_tmpl))


def _ast_strip_top_level_cv_record(qt: str) -> str:
    """R35-M6 / R36-M4: Strip ONLY top-level leading/trailing `const`/`volatile`/`restrict`/`struct`/`class`/`union`
    and trailing array bounds `[...]` OUTSIDE `<...>`, preserving CV qualifiers and char literals inside
    template arguments (`const C<int *const>` -> `C<int *const>`, `const C<'<'>` -> `C<'<'>`)!"""
    s = qt.strip()
    # Strip trailing array bounds `[...]` at depth 0
    s = re.sub(r"(?:\s*\[[^\]]*\])+\s*$", "", s).strip()
    # Strip leading top-level keywords before any `<`
    lead_re = re.compile(r"^(?:(?:const|volatile|restrict|struct|class|union)\b\s*)+")
    s = lead_re.sub("", s).strip()
    # Find rightmost top-level closing `>` (skipping char/string literals, digit separators, parens)
    depth = 0
    pdepth = 0
    last_gt = -1
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch.isdigit() and (i == 0 or not (s[i - 1].isalnum() or s[i - 1] == "_")):
            j = i
            while j < n and (s[j].isalnum() or s[j] in ("_", "'", ".")):
                if s[j] in ("e", "E", "p", "P") and j + 1 < n and s[j + 1] in ("+", "-"):
                    j += 2
                    continue
                j += 1
            i = j
            continue
        if ch in ("'", '"'):
            q = ch
            j = i + 1
            while j < n:
                if s[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if s[j] == q:
                    j += 1
                    break
                j += 1
            i = j
            continue
        if depth > 0:
            if ch == "(":
                pdepth += 1
            elif ch == ")":
                pdepth = max(0, pdepth - 1)
            elif ch == "<" and pdepth == 0:
                depth += 1
            elif ch == ">" and pdepth == 0:
                depth -= 1
                if depth == 0:
                    last_gt = i
        elif ch == "<":
            depth = 1
            pdepth = 0
        i += 1
    if last_gt >= 0:
        head = s[: last_gt + 1]
        tail = re.sub(r"\b(?:const|volatile|restrict)\b", "", s[last_gt + 1 :]).strip()
        s = f"{head} {tail}".strip() if tail else head
    else:
        s = re.sub(r"\b(?:const|volatile|restrict|struct|class|union)\b", "", s).strip()
    return s


def _ast_is_scalar_or_ptr_type_str(qt: str) -> bool:
    no_tmpl = _ast_strip_template_args(qt).strip()
    no_tmpl = re.sub(r"(?:\s*\[[^\]]*\])+\s*$", "", no_tmpl).strip()
    s = re.sub(r"\b(?:const|volatile|restrict)\b", "", no_tmpl).strip()
    if not s:
        return False
    if s.endswith("*") or s.endswith("&") or s.startswith("enum "):
        return True
    return s in _C_TYPE_BITWIDTH or s in (
        "float", "double", "long double", "bool", "_Bool",
        "char", "wchar_t", "char16_t", "char32_t", "char8_t",
    )


def _ast_decode_cpp_char_literal(lit: str) -> int | None:
    """Decode a C++ character literal (`'<'`, `'\\n'`, `'\\''`, `'\\x2a'`, `'\\0'`, `u'a'`) to its
    integer code value, or None if not a simple single-character literal."""
    s = lit.strip()
    if s.startswith("u8'"):
        s = s[2:]
    elif len(s) >= 3 and s[0] in ("u", "U", "L") and s[1] == "'":
        s = s[1:]
    if len(s) < 3 or s[0] != "'" or s[-1] != "'":
        return None
    body = s[1:-1]
    if not body:
        return None
    if body[0] != "\\":
        return ord(body) if len(body) == 1 else None
    esc = body[1:]
    _SIMPLE = {"0": 0, "a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, "'": 39, '"': 34, "?": 63, "\\": 92}
    if esc in _SIMPLE:
        return _SIMPLE[esc]
    if esc.startswith("x") and len(esc) >= 2 and all(c in "0123456789abcdefABCDEF" for c in esc[1:]):
        return int(esc[1:], 16)
    if all(c in "01234567" for c in esc) and 1 <= len(esc) <= 3:
        return int(esc, 8)
    return None


def _ast_parse_cpp_int_literal(lit: str) -> int | None:
    """Parse a C++ integer literal with optional sign, base (`0x`, `0b`, `0`), digit separators (`'`),
    and suffixes (`u`, `U`, `l`, `L`, `ul`, `ull`, `ll`, `z`, `uz`) -> exact `int`, or None."""
    s = lit.strip()
    if not s:
        return None
    sign = 1
    if s[0] in ("+", "-"):
        sign = -1 if s[0] == "-" else 1
        s = s[1:].strip()
    if not s or not s[0].isdigit():
        return None
    # Strip trailing integer suffixes (`u`/`U`/`l`/`L`/`z`/`Z`)
    m_suf = re.match(r"^(0[xX][0-9a-fA-F']+|0[bB][01']+|0[0-7']*|[1-9][0-9']*)(?:[uUlLzZ]{0,3})$", s)
    if not m_suf:
        return None
    core = m_suf.group(1).replace("'", "")
    if not core:
        return None
    try:
        if core.startswith(("0x", "0X")):
            return sign * int(core, 16)
        if core.startswith(("0b", "0B")):
            return sign * int(core, 2)
        if len(core) > 1 and core.startswith("0"):
            return sign * int(core, 8)
        return sign * int(core, 10)
    except ValueError:
        return None


def _ast_norm_type_targ(t_s: str) -> str:
    s = re.sub(r"\s+", " ", t_s.strip())
    s = re.sub(r"\s*([*&])\s*", r" \1 ", s)
    return re.sub(r"\s+", " ", s).strip()


def _ast_parse_template_query(rec_name: str) -> tuple[str, list[tuple[str, Any]]] | None:
    """R38-M6 / R38-L1: Parse a C++ template-id `Base<arg0, arg1, ...>` into `(base, typed_args)`
    in O(len) with ZERO combinatorial expansion, preserving char literals, bools, suffixed integers
    (`1U`, `1L`, `1ULL`), and nested templates."""
    s = rec_name.strip()
    lt = -1
    depth = 0
    pdepth = 0
    i = 0
    n = len(s)
    args_raw: list[str] = []
    arg_start = -1
    gt = -1
    while i < n:
        ch = s[i]
        if ch.isdigit() and (i == 0 or not (s[i - 1].isalnum() or s[i - 1] == "_")):
            j = i
            while j < n and (s[j].isalnum() or s[j] in ("_", "'", ".")):
                if s[j] in ("e", "E", "p", "P") and j + 1 < n and s[j + 1] in ("+", "-"):
                    j += 2
                    continue
                j += 1
            i = j
            continue
        if ch in ("'", '"'):
            q = ch
            j = i + 1
            while j < n:
                if s[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if s[j] == q:
                    j += 1
                    break
                j += 1
            i = j
            continue
        if depth == 0:
            if ch == "<":
                lt = i
                depth = 1
                pdepth = 0
                arg_start = i + 1
        else:
            if ch == "(":
                pdepth += 1
            elif ch == ")":
                pdepth = max(0, pdepth - 1)
            elif ch == "<" and pdepth == 0:
                depth += 1
            elif ch == ">" and pdepth == 0:
                depth -= 1
                if depth == 0:
                    args_raw.append(s[arg_start:i].strip())
                    gt = i
                    break
            elif ch == "," and depth == 1 and pdepth == 0:
                args_raw.append(s[arg_start:i].strip())
                arg_start = i + 1
        i += 1
    if lt < 0 or gt < 0 or s[gt + 1 :].strip():
        return None
    base = s[:lt].strip()
    if not base:
        return None
    parsed_args: list[tuple[str, Any]] = []
    for a in args_raw:
        if not a:
            return None
        if a == "true":
            parsed_args.append(("bool", True))
        elif a == "false":
            parsed_args.append(("bool", False))
        else:
            ch_v = _ast_decode_cpp_char_literal(a)
            if ch_v is not None:
                parsed_args.append(("char", ch_v))
            else:
                iv = _ast_parse_cpp_int_literal(a)
                if iv is not None:
                    parsed_args.append(("int", iv))
                else:
                    parsed_args.append(("type", _ast_norm_type_targ(a)))
    return base, parsed_args


def _ast_extract_spec_args(nd: dict[str, Any]) -> list[tuple[str, Any]] | None:
    """Extract canonical `(kind, val)` template arguments directly from a Clang
    `ClassTemplateSpecializationDecl` (works identically for implicit instantiations AND
    top-level explicit specializations `template<> struct C<false>`, R38-M6)!"""
    s_args: list[tuple[str, Any]] = []
    for ch in nd.get("inner") or ():
        if not isinstance(ch, dict) or ch.get("kind") != "TemplateArgument":
            continue
        t_d = ch.get("type")
        if isinstance(t_d, dict) and t_d.get("qualType"):
            s_args.append(("type", _ast_norm_type_targ(str(t_d.get("qualType")))))
        elif ch.get("value") is not None:
            raw_v = ch.get("value")
            if isinstance(raw_v, bool):
                s_args.append(("val", -1 if raw_v else 0))
            elif isinstance(raw_v, int):
                s_args.append(("val", raw_v))
            else:
                s_args.append(("other", str(raw_v)))
        else:
            return None
    return s_args if s_args else None


def _ast_targ_matches(q_arg: tuple[str, Any], s_arg: tuple[str, Any], depth: int = 0) -> bool:
    if depth > 8:
        return False
    qk, qv = q_arg
    sk, sv = s_arg
    if sk == "type":
        if qk != "type":
            return False
        if qv == sv:
            return True
        if "<" in str(qv) and "<" in str(sv):
            pq = _ast_parse_template_query(str(qv))
            ps = _ast_parse_template_query(str(sv))
            if pq is not None and ps is not None and pq[0] == ps[0] and len(pq[1]) == len(ps[1]):
                return all(
                    (a == b) or (
                        a[0] in ("bool", "char", "int") and b[0] in ("bool", "char", "int")
                        and _ast_targ_matches(a, ("val", (-1 if b[1] else 0) if b[0] == "bool" else b[1]), depth + 1)
                    )
                    for a, b in zip(pq[1], ps[1])
                )
        return False
    if sk == "val" and isinstance(sv, int):
        if qk == "bool":
            return (sv in (-1, 1)) if qv else (sv == 0)
        if qk == "char" and isinstance(qv, int):
            return sv == qv or (qv >= 128 and sv == qv - 256)
        if qk == "int" and isinstance(qv, int):
            return sv == qv
        return False
    return qk == sk and qv == sv


class _AstRecordIndex:
    """R38-M6 / R38-L1: Element-by-element C++ record & template specialization index.
    Indexes BOTH plain records AND all complete `ClassTemplateSpecializationDecl` nodes
    (implicit instantiations under `ClassTemplateDecl` AND top-level explicit specializations),
    matching arbitrary `auto` / `bool` / `char` / suffixed integer / multi-param templates in O(k)
    without combinatorial expansion!"""

    def __init__(self) -> None:
        self.plain_by_name: dict[str, list[dict[str, Any]]] = {}
        self.specs_by_base: dict[str, list[tuple[list[tuple[str, Any]], dict[str, Any]]]] = {}
        self._seen_spec_ids: dict[str, set[str]] = {}

    def add_plain(self, name: str, nd: dict[str, Any]) -> None:
        if not name:
            return
        lst = self.plain_by_name.setdefault(name, [])
        nid = str(nd.get("id") or "")
        if nid and any(str(x.get("id") or "") == nid for x in lst):
            return
        lst.append(nd)

    def add_spec(self, base_name: str, nd: dict[str, Any]) -> None:
        if not base_name:
            return
        s_args = _ast_extract_spec_args(nd)
        if not s_args:
            return
        nid = str(nd.get("id") or "")
        seen = self._seen_spec_ids.setdefault(base_name, set())
        if nid and nid in seen:
            return
        if nid:
            seen.add(nid)
        self.specs_by_base.setdefault(base_name, []).append((s_args, nd))

    def lookup(self, rec_name: str) -> list[dict[str, Any]]:
        name = rec_name.strip()
        if not name:
            return []
        if "<" not in name:
            return list(self.plain_by_name.get(name, ()))
        parsed = _ast_parse_template_query(name)
        if parsed is None:
            return []
        base, q_args = parsed
        out: list[dict[str, Any]] = []
        seen_ids: set[int] = set()
        for s_args, nd in self.specs_by_base.get(base, ()):
            if len(s_args) == len(q_args) and all(_ast_targ_matches(qa, sa) for qa, sa in zip(q_args, s_args)):
                if id(nd) not in seen_ids:
                    seen_ids.add(id(nd))
                    out.append(nd)
        return out


def _ast_collect_mutable_fields_by_record(
    root: dict[str, Any],
    field_overlap_map: dict[str, set[str]] | None = None,
) -> Any:
    """Return a lazy lookup callable `get_mutable_paths(rec_name) -> tuple[bool, list | None]`
    mapping any complete C++ record / template specialization name to `(found, mutable_leaf_paths)`
    (failing closed with `None` if ambiguous, has bases, has ref fields, or contains an unindexed
    non-scalar member, R33-M4 / R34-M4 / R34-M9 / R36-M2 / R38-M6/L1)."""
    fom = field_overlap_map or {}
    rec_idx = _AstRecordIndex()

    def _gather(nd: dict[str, Any], qual_ns: str = "") -> None:
        k = nd.get("kind")
        if k == "NamespaceDecl":
            ns_nm = str(nd.get("name") or "")
            nxt = f"{qual_ns}{ns_nm}::" if ns_nm else qual_ns
            for ch in nd.get("inner") or ():
                if isinstance(ch, dict):
                    _gather(ch, nxt)
            return
        if k == "ClassTemplateDecl":
            for ch in nd.get("inner") or ():
                if isinstance(ch, dict) and ch.get("kind") == "ClassTemplateSpecializationDecl":
                    _gather(ch, qual_ns)
            return
        if k in ("RecordDecl", "CXXRecordDecl", "ClassTemplateSpecializationDecl") and nd.get("completeDefinition"):
            rnm = str(nd.get("name") or "")
            if k == "ClassTemplateSpecializationDecl":
                rec_idx.add_spec(rnm, nd)
                if qual_ns:
                    rec_idx.add_spec(f"{qual_ns}{rnm}", nd)
            elif rnm:
                rec_idx.add_plain(rnm, nd)
                if qual_ns:
                    rec_idx.add_plain(f"{qual_ns}{rnm}", nd)
            nxt = f"{qual_ns}{rnm}::" if rnm else qual_ns
            for ch in nd.get("inner") or ():
                if isinstance(ch, dict):
                    _gather(ch, nxt)
            return
        for ch in nd.get("inner") or ():
            if isinstance(ch, dict):
                _gather(ch, qual_ns)

    _gather(root, "")
    memo: dict[str, tuple[bool, list[tuple[tuple[str, list[str] | None], ...]] | None]] = {}

    def _clean_rec(qt: str) -> str:
        return _ast_strip_top_level_cv_record(qt)

    def _resolve_rec_node(
        rec: dict[str, Any],
        active_set: set[str],
    ) -> list[tuple[tuple[str, list[str] | None], ...]] | None:
        if rec.get("bases"):
            return None
        mut_paths: list[tuple[tuple[str, list[str] | None], ...]] = []
        anon_nested: list[dict[str, Any]] = []
        for ch in rec.get("inner") or ():
            if (
                isinstance(ch, dict)
                and ch.get("kind") in ("RecordDecl", "CXXRecordDecl")
                and not ch.get("isImplicit")
                and not str(ch.get("name") or "")
            ):
                anon_nested.append(ch)
        for an_rec in anon_nested:
            sub_an = _resolve_rec_node(an_rec, active_set)
            if sub_an is None:
                return None
            mut_paths.extend(sub_an)
        for ch in rec.get("inner") or ():
            if not isinstance(ch, dict) or ch.get("kind") != "FieldDecl":
                continue
            fnm = str(ch.get("name") or "")
            if ch.get("isImplicit") and not fnm:
                continue
            fid = str(ch.get("id") or "")
            ov_s = fom.get(fid)
            ov_list = sorted(ov_s) if ov_s is not None else None
            if ch.get("mutable") is True:
                if not fnm:
                    return None
                mut_paths.append(((fnm, ov_list),))
                continue
            fty_d = ch.get("type") or {}
            fty_raw = str(fty_d.get("desugaredQualType") or fty_d.get("qualType") or "")
            if _ast_type_is_reference(fty_raw):
                return None
            if _ast_is_scalar_or_ptr_type_str(fty_raw):
                continue
            fty = _clean_rec(fty_raw)
            if not fty:
                return None
            sub_found, sub_m = _resolve_name(fty, active_set)
            if not sub_found or sub_m is None:
                return None
            if sub_m:
                if not fnm:
                    return None
                for sp_sub in sub_m:
                    mut_paths.append(((fnm, ov_list),) + sp_sub)
        return mut_paths

    def _resolve_name(
        name: str,
        active_set: set[str],
    ) -> tuple[bool, list[tuple[tuple[str, list[str] | None], ...]] | None]:
        if name in memo:
            return memo[name]
        if name in active_set:
            return (True, None)
        cands = rec_idx.lookup(name)
        if not cands:
            return (False, None)
        if len(cands) != 1:
            memo[name] = (True, None)
            return (True, None)
        active_set.add(name)
        try:
            res = _resolve_rec_node(cands[0], active_set)
            memo[name] = (True, res)
            return (True, res)
        finally:
            active_set.discard(name)

    def _lookup_mutable(rec_name: str) -> tuple[bool, list[tuple[tuple[str, list[str] | None], ...]] | None]:
        return _resolve_name(rec_name, set())

    return _lookup_mutable


def _ast_collect_const_honest_fn_ids(
    root: dict[str, Any],
    ref_field_ids: set[str] | None = None,
) -> tuple[set[str], dict[str, str]]:
    """Return `(const_honest_canon_ids, fn_canon_map)` for C++ (R34-M5 / R35-M5 / R36-M2): a function/method
    whose complete definition is in the TU is `const_honest` iff its body contains ZERO explicit casts
    (`const_cast`, C-style cast, `reinterpret_cast`, `static_cast`, `dynamic_cast`, functional cast —
    except `ToVoid`), ZERO sub-calls / ctors / asm / atomics, ZERO address-of (`&`), ZERO pointer
    dereference (`*`, `[]`, `p->`), ZERO reference-field accesses (`this->r`), ZERO non-const ref bindings,
    and ZERO escaping `CXXThisExpr` outside direct `MemberExpr` field accesses!"""
    rfids = ref_field_ids if ref_field_ids is not None else set()
    fn_prev: dict[str, str] = {}
    fn_defs: list[tuple[str, dict[str, Any]]] = []
    _FORBID_KINDS = frozenset({
        "CXXConstCastExpr", "CStyleCastExpr", "CXXReinterpretCastExpr", "CXXFunctionalCastExpr",
        "CXXStaticCastExpr", "CXXDynamicCastExpr",
        "CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr", "CXXConstructExpr",
        "CXXTemporaryObjectExpr", "CXXNewExpr", "CXXDeleteExpr", "UserDefinedLiteral",
        "GCCAsmStmt", "MSAsmStmt", "AtomicExpr", "LambdaExpr",
    })

    def _walk(nd: dict[str, Any]) -> None:
        k = nd.get("kind")
        if k in ("FunctionDecl", "CXXMethodDecl"):
            nid = str(nd.get("id") or "")
            p = nd.get("previousDecl")
            if nid and isinstance(p, str) and p:
                fn_prev[nid] = p
            bodies = [c for c in (nd.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "CompoundStmt"]
            if nid and len(bodies) == 1:
                fn_defs.append((nid, bodies[0]))
        for ch in nd.get("inner") or ():
            if isinstance(ch, dict):
                _walk(ch)

    _walk(root)
    fn_canon: dict[str, str] = {}
    for fid in list(fn_prev.keys()):
        cur = fid
        seen: set[str] = set()
        while cur in fn_prev and cur not in seen:
            seen.add(cur)
            cur = fn_prev[cur]
        fn_canon[fid] = cur

    def _body_is_const_honest(nd: dict[str, Any], parent_kind: str = "") -> bool:
        k = nd.get("kind")
        if k in _FORBID_KINDS:
            if not (k in ("CStyleCastExpr", "CXXStaticCastExpr") and nd.get("castKind") == "ToVoid"):
                return False
        if k == "UnaryOperator" and (nd.get("opcode") or "") in ("&", "*"):
            # R35-M5: Reject BOTH address-taking `&` AND pointer dereference `*p = 9` (self-alias write)!
            return False
        if k == "ArraySubscriptExpr":
            return False
        if k == "MemberExpr":
            # R36-M2: Reject ANY access to a reference-typed field (`this->r = 9` mutates referent cleanly!)
            if str(nd.get("referencedMemberDecl") or "") in rfids:
                return False
            if nd.get("isArrow") is True:
                # Allow `this->field` (`MemberExpr(isArrow=True)` whose sole child is `CXXThisExpr`), reject `p->field`!
                m_in = [c for c in (nd.get("inner") or ()) if isinstance(c, dict)]
                if not (len(m_in) == 1 and m_in[0].get("kind") == "CXXThisExpr"):
                    return False
        if k == "CXXThisExpr" and parent_kind != "MemberExpr":
            return False
        if k == "VarDecl":
            vty = nd.get("type") or {}
            vqt = str(vty.get("desugaredQualType") or vty.get("qualType") or "")
            if _ast_type_is_reference(vqt) or "*" in _ast_strip_template_args(vqt):
                return False
        for ch in list(nd.get("inner") or ()) + list(nd.get("array_filler") or ()):
            if isinstance(ch, dict):
                if not _body_is_const_honest(ch, str(k or "")):
                    return False
        return True

    honest_ids: set[str] = set()
    for nid, comp in fn_defs:
        if _body_is_const_honest(comp):
            honest_ids.add(fn_canon.get(nid, nid))
    return honest_ids, fn_canon


def _ast_collect_self_escaping_records(root: dict[str, Any]) -> Any:
    """R36-M3 / R37-M1/M2 / R38-M6/L1: Return a lazy predicate `record_may_self_escape(rec_name) -> bool`
    backed by `_AstRecordIndex` (covering BOTH implicit instantiations AND top-level explicit
    specializations of `template<auto>` / suffixed integers / arbitrary arity). Fails closed (`True`)
    if ANY matching candidate specialization may self-escape OR if no matching complete record exists!"""
    rec_idx = _AstRecordIndex()
    ctor_defs_by_canon: dict[str, dict[str, Any]] = {}
    ctor_prev: dict[str, str] = {}

    def _gather(nd: dict[str, Any], qual_ns: str = "") -> None:
        k = nd.get("kind")
        if k == "CXXConstructorDecl":
            cid = str(nd.get("id") or "")
            pid = str(nd.get("previousDecl") or "")
            if cid and pid:
                ctor_prev[cid] = pid
            has_body = any(isinstance(c, dict) and c.get("kind") == "CompoundStmt" for c in (nd.get("inner") or ()))
            if cid and has_body:
                ctor_defs_by_canon[cid] = nd
        if k == "NamespaceDecl":
            ns_nm = str(nd.get("name") or "")
            nxt = f"{qual_ns}{ns_nm}::" if ns_nm else qual_ns
            for ch in nd.get("inner") or ():
                if isinstance(ch, dict):
                    _gather(ch, nxt)
            return
        if k == "ClassTemplateDecl":
            for ch in nd.get("inner") or ():
                if isinstance(ch, dict) and ch.get("kind") == "ClassTemplateSpecializationDecl":
                    _gather(ch, qual_ns)
            return
        if k in ("RecordDecl", "CXXRecordDecl", "ClassTemplateSpecializationDecl") and nd.get("completeDefinition"):
            rnm = str(nd.get("name") or "")
            if k == "ClassTemplateSpecializationDecl":
                rec_idx.add_spec(rnm, nd)
                if qual_ns:
                    rec_idx.add_spec(f"{qual_ns}{rnm}", nd)
            elif rnm:
                rec_idx.add_plain(rnm, nd)
                if qual_ns:
                    rec_idx.add_plain(f"{qual_ns}{rnm}", nd)
            nxt = f"{qual_ns}{rnm}::" if rnm else qual_ns
            for ch in nd.get("inner") or ():
                if isinstance(ch, dict):
                    _gather(ch, nxt)
            return
        for ch in nd.get("inner") or ():
            if isinstance(ch, dict):
                _gather(ch, qual_ns)

    _gather(root, "")

    def _canon_ctor(cid: str) -> str:
        cur = cid
        seen: set[str] = set()
        while cur in ctor_prev and cur not in seen:
            seen.add(cur)
            cur = ctor_prev[cur]
        return cur

    ctor_def_by_root: dict[str, dict[str, Any]] = {}
    for cid, cnd in ctor_defs_by_canon.items():
        ctor_def_by_root[_canon_ctor(cid)] = cnd

    _ESCAPE_FORBID_KINDS = frozenset({
        "CXXConstCastExpr", "CStyleCastExpr", "CXXReinterpretCastExpr", "CXXFunctionalCastExpr",
        "CXXStaticCastExpr", "CXXDynamicCastExpr",
        "CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr",
        "CXXTemporaryObjectExpr", "CXXInheritedCtorInitExpr", "CXXBindTemporaryExpr",
        "CXXNewExpr", "CXXDeleteExpr", "UserDefinedLiteral",
        "GCCAsmStmt", "MSAsmStmt", "AtomicExpr", "LambdaExpr",
    })

    def _subtree_may_self_escape(nd: dict[str, Any], parent_kind: str = "") -> bool:
        k = nd.get("kind")
        if k in _ESCAPE_FORBID_KINDS:
            if not (k in ("CStyleCastExpr", "CXXStaticCastExpr") and nd.get("castKind") == "ToVoid"):
                return True
        if k == "CXXConstructExpr":
            # R37-M2: Only a zero-arg member default-construction directly inside `CXXCtorInitializer`
            # (already verified via `FieldDecl` recursion) or `zeroInit` is safe; constructing a local
            # object `X x(a);` or passing any args to a constructor can publish a member reference!
            c_args = [c for c in (nd.get("inner") or ()) if isinstance(c, dict)]
            if not (nd.get("zeroInit") is True or (parent_kind == "CXXCtorInitializer" and not c_args)):
                return True
        if k == "InitListExpr":
            # Aggregate init `W w{a};` with lvalue/xvalue child can bind a reference field to `a`!
            for il_c in list(nd.get("inner") or ()) + list(nd.get("array_filler") or ()):
                if isinstance(il_c, dict) and il_c.get("valueCategory") in ("lvalue", "xvalue"):
                    return True
        if k == "UnaryOperator" and (nd.get("opcode") or "") == "&":
            return True
        if k == "CXXThisExpr" and parent_kind != "MemberExpr":
            return True
        if k == "VarDecl":
            vty = nd.get("type") or {}
            vqt = str(vty.get("desugaredQualType") or vty.get("qualType") or "")
            if _ast_type_is_reference(vqt):
                return True
        for ch in list(nd.get("inner") or ()) + list(nd.get("array_filler") or ()):
            if isinstance(ch, dict) and _subtree_may_self_escape(ch, str(k or "")):
                return True
        return False

    memo: dict[str, bool] = {}
    visiting: set[str] = set()

    def _ctor_decl_may_escape(ctor_nd: dict[str, Any]) -> bool:
        if ctor_nd.get("isImplicit") or ctor_nd.get("isDeleted") or ctor_nd.get("defaulted"):
            return False
        cid = str(ctor_nd.get("id") or "")
        has_inline_body = any(
            isinstance(c, dict) and c.get("kind") == "CompoundStmt"
            for c in (ctor_nd.get("inner") or ())
        )
        defn = ctor_nd if has_inline_body else (ctor_def_by_root.get(_canon_ctor(cid)) if cid else None)
        if defn is None:
            # Out-of-TU or uninstantiated user constructor -> fail closed!
            return True
        for cch in defn.get("inner") or ():
            if isinstance(cch, dict) and cch.get("kind") in ("CXXCtorInitializer", "CompoundStmt"):
                if _subtree_may_self_escape(cch):
                    return True
        return False

    def _rec_may_escape(rec: dict[str, Any], active: set[str]) -> bool:
        if rec.get("bases"):
            return True
        for ch in rec.get("inner") or ():
            if not isinstance(ch, dict):
                continue
            ck = ch.get("kind")
            if ck in ("RecordDecl", "CXXRecordDecl") and not ch.get("isImplicit") and not str(ch.get("name") or ""):
                if _rec_may_escape(ch, active):
                    return True
            elif ck == "FieldDecl":
                if ch.get("isImplicit") and not str(ch.get("name") or ""):
                    continue
                fty_d = ch.get("type") or {}
                fty_raw = str(fty_d.get("desugaredQualType") or fty_d.get("qualType") or "")
                if _ast_type_is_reference(fty_raw):
                    return True
                for ich in ch.get("inner") or ():
                    if isinstance(ich, dict) and not str(ich.get("kind") or "").endswith("Attr"):
                        if _subtree_may_self_escape(ich):
                            return True
                if not _ast_is_scalar_or_ptr_type_str(fty_raw):
                    sub_nm = _ast_strip_top_level_cv_record(fty_raw)
                    if not sub_nm or _name_may_escape(sub_nm, active):
                        return True
            elif ck == "CXXConstructorDecl":
                if _ctor_decl_may_escape(ch):
                    return True
            elif ck == "FunctionTemplateDecl":
                # R37-M1: Audit constructor templates (primary template AND every specialization)!
                for tch in ch.get("inner") or ():
                    if isinstance(tch, dict) and tch.get("kind") == "CXXConstructorDecl":
                        if _ctor_decl_may_escape(tch):
                            return True
        return False

    def _name_may_escape(name: str, active: set[str]) -> bool:
        if name in memo:
            return memo[name]
        if name in active:
            return True
        cands = rec_idx.lookup(name)
        if not cands:
            return True
        active.add(name)
        try:
            # Fail-closed across multiple candidate specializations (e.g. explicit `C<false>` + implicit `C<0>`):
            # safe ONLY if EVERY matching candidate specialization is provably non-self-escaping!
            res = any(_rec_may_escape(cnd, active) for cnd in cands)
            memo[name] = res
            return res
        finally:
            active.discard(name)

    def _may_self_escape(rec_name: str) -> bool:
        return _name_may_escape(rec_name, set())

    return _may_self_escape


def _ast_expr_is_indirected(
    expr: dict[str, Any] | None,
    ref_field_ids: set[str],
    depth: int = 0,
) -> bool:
    """R36-M3 / R36-M7: Return True iff `expr` accesses storage indirectly through a pointer
    dereference (`*p`, `p->a`, `p[i]`), a reference variable/parameter (`int &r`), or a reference
    struct/class member (`s.r`), as opposed to direct access to an automatic local (`d`, `s.a`)!"""
    if not isinstance(expr, dict) or depth > 48:
        return False
    k = expr.get("kind")
    if k == "UnaryExprOrTypeTraitExpr":
        return False
    if k == "UnaryOperator" and (expr.get("opcode") or "") == "*":
        return True
    if k == "MemberExpr":
        if expr.get("isArrow") is True:
            return True
        if str(expr.get("referencedMemberDecl") or "") in ref_field_ids:
            return True
    if k == "DeclRefExpr":
        ref = expr.get("referencedDecl") or {}
        if ref.get("kind") in ("VarDecl", "ParmVarDecl"):
            rty = ref.get("type") or {}
            rqt = str(rty.get("desugaredQualType") or rty.get("qualType") or "")
            if _ast_type_is_reference(rqt):
                return True
    if k == "ArraySubscriptExpr":
        for ach in expr.get("inner") or ():
            if not isinstance(ach, dict):
                continue
            cur = ach
            while isinstance(cur, dict) and cur.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                ci = cur.get("inner") or []
                if cur.get("kind") == "ImplicitCastExpr" and cur.get("castKind") == "ArrayToPointerDecay":
                    cur = ci[0] if len(ci) == 1 and isinstance(ci[0], dict) else None
                    break
                cur = ci[0] if len(ci) == 1 and isinstance(ci[0], dict) else None
            if isinstance(cur, dict):
                cty = cur.get("type") or {}
                cqt = _ast_strip_template_args(str(cty.get("desugaredQualType") or cty.get("qualType") or "")).strip()
                cqt_nc = re.sub(r"\b(?:const|volatile|restrict)\b", "", cqt).strip()
                if cqt_nc.endswith("*"):
                    return True
    for ch in expr.get("inner") or ():
        if isinstance(ch, dict) and _ast_expr_is_indirected(ch, ref_field_ids, depth + 1):
            return True
    return False


def _ast_collect_expr_root_field_pairs(
    expr: dict[str, Any] | None,
    var_canon_map: dict[str, str],
) -> list[tuple[str, list[str]]]:
    """R34-M10: Extract root-bound `(canonical_root_decl_id, member_field_suffix)` pairs directly
    from a Clang AST argument expression (`s.a` -> `(id(s), ['a'])`, `t.b` -> `(id(t), ['b'])`,
    `u.x.a` -> `(id(u), ['x', 'a'])`, `d` -> `(id(d), [])`), preventing cross-root suffix mixing!"""
    pairs: list[tuple[str, list[str]]] = []

    def _walk(nd: dict[str, Any] | None, depth: int = 0) -> None:
        if not isinstance(nd, dict) or depth > 64:
            return
        k = nd.get("kind")
        if k == "MemberExpr":
            fields: list[str] = []
            cur: dict[str, Any] | None = nd
            steps_guard = 0
            while isinstance(cur, dict) and steps_guard < 32:
                steps_guard += 1
                ck = cur.get("kind")
                if ck == "MemberExpr":
                    fnm = str(cur.get("name") or "")
                    if fnm:
                        fields.append(fnm)
                    inn = cur.get("inner") or []
                    cur = inn[0] if len(inn) == 1 and isinstance(inn[0], dict) else None
                elif ck in ("ParenExpr", "ImplicitCastExpr"):
                    inn = cur.get("inner") or []
                    cur = inn[0] if len(inn) == 1 and isinstance(inn[0], dict) else None
                else:
                    break
            fields.reverse()
            if isinstance(cur, dict) and cur.get("kind") == "DeclRefExpr":
                ref = cur.get("referencedDecl") or {}
                did = str(ref.get("id") or "")
                if ref.get("kind") in ("VarDecl", "ParmVarDecl") and did:
                    pairs.append((var_canon_map.get(did, did), fields))
                    return
            # Complex base (e.g. `(b ? s : t).a`, `arr[i].a`): recurse on base so every root is bound!
            _walk(cur, depth + 1)
            return
        if k == "DeclRefExpr":
            ref = nd.get("referencedDecl") or {}
            did = str(ref.get("id") or "")
            if ref.get("kind") in ("VarDecl", "ParmVarDecl") and did:
                pairs.append((var_canon_map.get(did, did), []))
            return
        for ch in nd.get("inner") or ():
            if isinstance(ch, dict):
                _walk(ch, depth + 1)

    _walk(expr)
    return pairs


def _gcc_asm_output_span_in_preproc(pre_b: bytes, sp_asm: tuple[int, int], *, is_cpp: bool) -> tuple[int, int] | None:
    """Return exact `(out_start_b, out_end_b)` byte range of the output-operand section (between 1st and 2nd
    top-level `:` inside `asm(...)`), or `(-1, -1)` if the asm statement has NO output section, or `None` if
    the asm syntax cannot be parsed cleanly (fail-closed, R33-M9).
    Note: Inside `asm(...)` at paren depth == 1, C++ expressions are always parenthesized (`depth >= 2`),
    so `::` at `depth == 1` (e.g. `asm("" :: "m"(d))`) is TWO adjacent asm section colons (empty output section)!"""
    s_b, e_b = sp_asm
    if not pre_b or s_b < 0 or e_b > len(pre_b) or e_b <= s_b:
        return None
    raw = pre_b[s_b:e_b].decode("utf-8", errors="ignore")
    lp = raw.find("(")
    if lp < 0:
        return None
    colons_c: list[int] = []
    depth = 0
    i = lp
    n = len(raw)
    while i < n:
        ch = raw[i]
        if is_cpp and ch in ("R", "u", "U", "L"):
            raw_m = _match_cpp_raw_string_open(raw, i)
            if raw_m is not None:
                ep = raw.find(raw_m[1], raw_m[0])
                if ep < 0:
                    return None
                i = ep + len(raw_m[1])
                continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "/":
            nl = raw.find("\n", i + 2)
            i = (nl + 1) if nl >= 0 else n
            continue
        if ch == "/" and i + 1 < n and raw[i + 1] == "*":
            ep = raw.find("*/", i + 2)
            if ep < 0:
                return None
            i = ep + 2
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                if raw[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if raw[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                close_p = i
                break
        elif ch == ":" and depth == 1:
            colons_c.append(i)
        i += 1
    else:
        return None
    if not colons_c:
        return (-1, -1)
    out_s_c = colons_c[0] + 1
    out_e_c = colons_c[1] if len(colons_c) >= 2 else close_p
    out_s_b = s_b + len(raw[:out_s_c].encode("utf-8"))
    out_e_b = s_b + len(raw[:out_e_c].encode("utf-8"))
    return (out_s_b, out_e_b)


def _ast_collect_caller_info(
    node: dict[str, Any],
    preamble_bytes: int,
    noreturn_fn_ids: set[str],
    calls_out: list[dict[str, Any]],
    assign_convs_out: list[tuple[int, int, bool, bool]],
    uneval_out: list[tuple[int, int]],
    if_exits_out: dict[int, tuple[bool, int]],
    writes_out: list[dict[str, Any]],
    field_overlap_map: dict[str, set[str]],
    effect_calls_out: list[tuple[int, int]],
    used_default_arg_exprs_out: list[dict[str, Any]],
    var_canon_map: dict[str, str] | None = None,
    addr_escaped_targets_out: list[dict[str, Any]] | None = None,
    local_var_decls_out: list[tuple[int, str, str]] | None = None,
    decl_refs_out: list[tuple[int, int, str, str]] | None = None,
    mutable_fields_lookup: Any = None,
    preproc_bytes: bytes = b"",
    is_cpp_lang: bool = False,
    const_honest_fn_ids: set[str] | None = None,
    fn_canon_map: dict[str, str] | None = None,
    ref_field_ids: set[str] | None = None,
    record_may_self_escape_fn: Any = None,
    cur_stmt_span: tuple[int, int] | None = None,
    cur_seq_path: tuple[tuple[str, int], ...] = (),
) -> None:
    """Walk Clang AST function body recording:
      1. `uneval_out`: unevaluated operands (`sizeof` non-VLA, `alignof`, `noexcept`, `decltype`, `_Generic`
         controlling/unselected, discarded `if constexpr` branches — R17-M11).
      2. `calls_out`: direct/indirect calls, arg conversions, compound-arg var deps, declaration-scoped `volatile`.
      3. `assign_convs_out`: `(start_b, end_b, lossy_conv, lhs_is_volatile)` per `lhs = call(...)`.
      4. `if_exits_out`: `IfStmt` start byte -> `(then_always_terminates, then_end_byte)`.
      5. `writes_out`: AST lvalue writes keyed by `referencedMemberDecl` ID -> exact overlapping field names (R18-M9/M10).
      6. `effect_calls_out`: ALL AST call/operator/ctor/temp/new/delete/asm spans (R18-M8/R19-M14).
      7. `used_default_arg_exprs_out`: EXACT evaluated `CXXDefaultArgExpr` sub-expressions across calls & ctors (R19-M1)."""
    k = node.get("kind")
    if k == "CXXDefaultArgExpr":
        # R19-M1: Capture ONLY this exact evaluated default argument expression (functions, ctors, methods, operators)
        # and do NOT attribute it to the caller's guarded scope!
        for ch_d in node.get("inner") or ():
            if isinstance(ch_d, dict):
                used_default_arg_exprs_out.append(ch_d)
        return
    if k in ("CXXNoexceptExpr", "DecltypeType"):
        sp = _ast_node_byte_span(node, preamble_bytes)
        if sp is not None and sp[1] >= 0:
            uneval_out.append(sp)
        return
    if k == "UnaryExprOrTypeTraitExpr":
        is_vla = False
        if node.get("name") == "sizeof":
            arg_t = node.get("argType") or {}
            arg_qt = str(arg_t.get("desugaredQualType") or arg_t.get("qualType") or "")
            if _ast_is_vla_type_str(arg_qt):
                is_vla = True
            else:
                for ch_u in node.get("inner") or ():
                    if isinstance(ch_u, dict):
                        ct = ch_u.get("type") or {}
                        cqt = str(ct.get("desugaredQualType") or ct.get("qualType") or "")
                        if _ast_is_vla_type_str(cqt):
                            is_vla = True
                            break
        if not is_vla:
            sp = _ast_node_byte_span(node, preamble_bytes)
            if sp is not None and sp[1] >= 0:
                uneval_out.append(sp)
            return
    vcm = var_canon_map if var_canon_map is not None else {}
    ch_fns = const_honest_fn_ids if const_honest_fn_ids is not None else set()
    fcm = fn_canon_map if fn_canon_map is not None else {}
    rfids = ref_field_ids if ref_field_ids is not None else set()

    def _rec_call(
        sub_nd: dict[str, Any],
        *,
        stmt_sp: tuple[int, int] | None = None,
        seq_p: tuple[tuple[str, int], ...] | None = None,
    ) -> None:
        _ast_collect_caller_info(
            sub_nd, preamble_bytes, noreturn_fn_ids, calls_out, assign_convs_out, uneval_out,
            if_exits_out, writes_out, field_overlap_map, effect_calls_out, used_default_arg_exprs_out,
            var_canon_map, addr_escaped_targets_out, local_var_decls_out, decl_refs_out,
            mutable_fields_lookup, preproc_bytes, is_cpp_lang, const_honest_fn_ids, fn_canon_map, ref_field_ids,
            record_may_self_escape_fn,
            cur_stmt_span if stmt_sp is None else stmt_sp,
            cur_seq_path if seq_p is None else seq_p,
        )

    _EXPLICIT_LVALUE_CASTS = frozenset({
        "CXXStaticCastExpr", "CXXConstCastExpr", "CXXReinterpretCastExpr",
        "CStyleCastExpr", "CXXFunctionalCastExpr", "CXXDynamicCastExpr",
    })
    _SAFE_IMPLICIT_LVALUE_CASTS = frozenset({
        "NoOp", "DerivedToBase", "UncheckedDerivedToBase", "BaseToDerived",
        "BitCast", "LValueBitCast",
    })

    def _underlying_object_is_const(expr_nd: dict[str, Any] | None, depth: int = 0) -> bool:
        """Check whether the actual underlying declared object (unwrapping `NoOp` const-adding casts!)
        was declared `const` (so `const_cast` mutation is UB vs defined on non-const objects, R34-M5)."""
        if not isinstance(expr_nd, dict) or depth > 32:
            return False
        ek = expr_nd.get("kind")
        if ek == "ParenExpr":
            ch = expr_nd.get("inner") or []
            return len(ch) == 1 and _underlying_object_is_const(ch[0], depth + 1)
        if ek == "ImplicitCastExpr" and str(expr_nd.get("castKind") or "") == "NoOp":
            ch = expr_nd.get("inner") or []
            return len(ch) == 1 and _underlying_object_is_const(ch[0], depth + 1)
        if ek == "DeclRefExpr":
            rty = (expr_nd.get("referencedDecl") or {}).get("type") or expr_nd.get("type") or {}
            rqt = str(rty.get("desugaredQualType") or rty.get("qualType") or "")
            return _ast_type_is_top_level_const(rqt)
        if ek == "MemberExpr":
            if expr_nd.get("isArrow") is True:
                return False
            ch = expr_nd.get("inner") or []
            return len(ch) == 1 and _underlying_object_is_const(ch[0], depth + 1)
        return False

    def _extract_callee_canon_id(call_nd: dict[str, Any]) -> str:
        ck = call_nd.get("kind")
        inn = [c for c in (call_nd.get("inner") or ()) if isinstance(c, dict)]
        raw_cid = ""
        if ck == "CXXMemberCallExpr" and inn and inn[0].get("kind") == "MemberExpr":
            rm = inn[0].get("referencedMemberDecl")
            if isinstance(rm, str) and rm:
                raw_cid = rm
            else:
                raw_cid = str((inn[0].get("referencedDecl") or {}).get("id") or "")
        elif ck in ("CallExpr", "CXXOperatorCallExpr") and inn:
            _, _, cid = _ast_resolve_direct_callee(call_nd)
            raw_cid = cid or ""
        return fcm.get(raw_cid, raw_cid) if raw_cid else ""

    def _emit_lvalue_targets(
        expr_nd: dict[str, Any] | None,
        sp_w: tuple[int, int] | None,
        suffix_steps: tuple[tuple[str, list[str] | None], ...] = (),
        depth: int = 0,
        *,
        for_escape: bool = False,
        esc_pos: int | None = None,
    ) -> None:
        """Inductive C/C++ lvalue target resolver (R33-M1..M8 / R34-M1..M9 / R35-M2/M4/M9): resolves BOTH
        write targets (`for_escape=False`) AND position-tagged escape targets (`for_escape=True`).
        Distinguishes genuine pointer dereferences (`indirect`), exact storage writes/escapes
        (`decl`/`member` with per-level overlap steps), reference-typed `DeclRefExpr` writes,
        explicit casts (promoting non-`NoOp` / `reinterpret_cast` to whole-root writes so
        `reinterpret_cast<S&>(s.a).b = 9` never synthesizes bogus `s.a.b`!), GNU `BinaryConditionalOperator`,
        and FAILS CLOSED (`unknown_lvalue` carrying all mentioned `decl_ids`) on unsupported lvalues!"""
        def _emit_unknown() -> None:
            dids = _ast_collect_expr_decl_ids(expr_nd, vcm) if isinstance(expr_nd, dict) else set()
            if for_escape:
                if addr_escaped_targets_out is not None:
                    addr_escaped_targets_out.append({
                        "kind": "unknown", "decl_ids": dids, "pos_b": esc_pos,
                        "stmt_span": cur_stmt_span, "seq_path": cur_seq_path,
                    })
            elif sp_w is not None:
                writes_out.append({
                    "start_b": sp_w[0], "end_b": sp_w[1], "kind": "unknown_lvalue", "decl_ids": dids,
                    "stmt_span": cur_stmt_span, "seq_path": cur_seq_path,
                })

        if not isinstance(expr_nd, dict) or depth > 32:
            _emit_unknown()
            return
        ek = expr_nd.get("kind")
        if ek == "ParenExpr":
            ch_e = expr_nd.get("inner") or []
            _emit_lvalue_targets(ch_e[0] if len(ch_e) == 1 else None, sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
            return
        if ek == "ImplicitCastExpr":
            ck_e = str(expr_nd.get("castKind") or "")
            ch_e = expr_nd.get("inner") or []
            if ck_e in _SAFE_IMPLICIT_LVALUE_CASTS and len(ch_e) == 1:
                if ck_e == "NoOp":
                    _emit_lvalue_targets(ch_e[0], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                else:
                    # Type-changing cast (`BitCast`, `DerivedToBase`, etc.): drop member suffix -> whole object!
                    _emit_unknown()
                return
            _emit_unknown()
            return
        if ek in _EXPLICIT_LVALUE_CASTS:
            # R34-M1 / R35-M4: Only `NoOp` casts (`static_cast<int&>(d)`, `const_cast<int&>(d)`) preserve
            # member paths! `CXXReinterpretCastExpr` or any non-`NoOp` cast (e.g. `reinterpret_cast<S&>(s.a).b = 9`)
            # can alias the entire enclosing object -> fail closed on ALL decls in the cast subtree!
            ch_e = expr_nd.get("inner") or []
            ck_e = str(expr_nd.get("castKind") or "")
            if ek != "CXXReinterpretCastExpr" and ck_e == "NoOp" and len(ch_e) == 1 and isinstance(ch_e[0], dict):
                _emit_lvalue_targets(ch_e[0], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                return
            _emit_unknown()
            return
        if ek == "BinaryOperator" and expr_nd.get("opcode") == ",":
            # R33-M7: Built-in comma lvalue `((void)d, e) = 9` targets ONLY RHS (`ch[1]`), NEVER `ch[0]`!
            ch_e = expr_nd.get("inner") or []
            if len(ch_e) == 2:
                _emit_lvalue_targets(ch_e[1], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                return
            _emit_unknown()
            return
        if ek in ("BinaryOperator", "CompoundAssignOperator") and (expr_nd.get("opcode") or "") in (
            "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=",
        ):
            # R36-M1: In C++, assignment `(d = 9)` returns LHS `ch[0]` as an lvalue (e.g. `[&z = (d = 9)]`)!
            ch_e = expr_nd.get("inner") or []
            if len(ch_e) == 2:
                _emit_lvalue_targets(ch_e[0], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                return
            _emit_unknown()
            return
        if ek == "UnaryOperator" and (expr_nd.get("opcode") or "") in ("++", "--") and not expr_nd.get("isPostfix"):
            ch_e = expr_nd.get("inner") or []
            if len(ch_e) == 1:
                _emit_lvalue_targets(ch_e[0], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                return
            _emit_unknown()
            return
        if ek == "ConditionalOperator":
            # R33-M1 / R33-M2 / R34-M2: `(b ? a : c)` targets BOTH arms `ch[1]` & `ch[2]` (NOT condition `ch[0]`)!
            ch_e = expr_nd.get("inner") or []
            if len(ch_e) == 3:
                _emit_lvalue_targets(ch_e[1], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                _emit_lvalue_targets(ch_e[2], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                return
            _emit_unknown()
            return
        if ek == "BinaryConditionalOperator":
            # R34-M1: GNU `(d ?: e) = 9` has `[common_expr, cond_cast, OpaqueValueExpr, false_expr]`!
            ch_e = expr_nd.get("inner") or []
            if len(ch_e) >= 2:
                _emit_lvalue_targets(ch_e[0], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                _emit_lvalue_targets(ch_e[-1], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                return
            _emit_unknown()
            return
        if ek == "OpaqueValueExpr":
            ch_e = expr_nd.get("inner") or []
            if len(ch_e) == 1:
                _emit_lvalue_targets(ch_e[0], sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                return
            _emit_unknown()
            return
        if ek == "DeclRefExpr":
            ref_e = expr_nd.get("referencedDecl") or {}
            edid = str(ref_e.get("id") or "")
            if ref_e.get("kind") in ("VarDecl", "ParmVarDecl") and edid:
                cdid = vcm.get(edid, edid)
                ref_ty = ref_e.get("type") or {}
                ref_qt = str(ref_ty.get("desugaredQualType") or ref_ty.get("qualType") or "")
                is_ref_var = _ast_type_is_reference(ref_qt)
                if for_escape:
                    if addr_escaped_targets_out is not None:
                        addr_escaped_targets_out.append({
                            "kind": "member" if suffix_steps else "decl",
                            "root_decl_id": cdid,
                            "steps": list(suffix_steps),
                            "pos_b": esc_pos,
                            "stmt_span": cur_stmt_span,
                            "seq_path": cur_seq_path,
                        })
                    return
                if sp_w is not None:
                    if is_ref_var:
                        # R34-M8: Assigning to a reference variable (`r = 9` or `r.a = 9`) writes its referent indirectly!
                        writes_out.append({
                            "start_b": sp_w[0], "end_b": sp_w[1], "kind": "indirect", "is_arrow": True,
                            "stmt_span": cur_stmt_span, "seq_path": cur_seq_path,
                        })
                    if not suffix_steps:
                        writes_out.append({
                            "start_b": sp_w[0], "end_b": sp_w[1], "kind": "decl", "decl_id": cdid,
                            "stmt_span": cur_stmt_span, "seq_path": cur_seq_path,
                        })
                    else:
                        root_nm = str(ref_e.get("name") or "")
                        leaf_f, leaf_ov = suffix_steps[-1]
                        parent_s = root_nm + "".join("." + st[0] for st in suffix_steps[:-1])
                        writes_out.append({
                            "start_b": sp_w[0],
                            "end_b": sp_w[1],
                            "kind": "member",
                            "is_arrow": False,
                            "root_decl_id": cdid,
                            "steps": list(suffix_steps),
                            "base_path": parent_s,
                            "field": leaf_f,
                            "overlap_fields": leaf_ov,
                            "stmt_span": cur_stmt_span,
                            "seq_path": cur_seq_path,
                        })
                return
            _emit_unknown()
            return
        if ek == "MemberExpr":
            fld_e = str(expr_nd.get("name") or "")
            fid_e = str(expr_nd.get("referencedMemberDecl") or "")
            if (not for_escape) and sp_w is not None and fid_e and fid_e in rfids:
                # Writing through a reference member (`w.r = 9`) modifies its referent indirectly!
                writes_out.append({
                    "start_b": sp_w[0], "end_b": sp_w[1], "kind": "indirect", "is_arrow": True,
                    "stmt_span": cur_stmt_span, "seq_path": cur_seq_path,
                })
            mch_e = expr_nd.get("inner") or []
            base_e = mch_e[0] if len(mch_e) == 1 and isinstance(mch_e[0], dict) else None
            is_arr_e = expr_nd.get("isArrow") is True
            if not fld_e and base_e is not None:
                if is_arr_e:
                    if for_escape:
                        return
                    if sp_w is not None:
                        bp_e = _ast_extract_base_path_from_expr(base_e)
                        leaf_f, leaf_ov = suffix_steps[-1] if suffix_steps else ("", None)
                        writes_out.append({
                            "start_b": sp_w[0],
                            "end_b": sp_w[1],
                            "kind": "member" if (bp_e and leaf_f) else "indirect",
                            "is_arrow": True,
                            "root_decl_id": _ast_extract_root_decl_id(base_e, vcm),
                            "steps": list(suffix_steps),
                            "base_path": bp_e or "",
                            "field": leaf_f,
                            "overlap_fields": leaf_ov,
                            "stmt_span": cur_stmt_span,
                            "seq_path": cur_seq_path,
                        })
                else:
                    _emit_lvalue_targets(base_e, sp_w, suffix_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
                return
            ov_e = field_overlap_map.get(fid_e)
            step_e = (fld_e, sorted(ov_e) if ov_e is not None else None)
            new_steps = (step_e,) + suffix_steps
            if is_arr_e:
                if for_escape:
                    return
                if sp_w is not None:
                    bp_e = _ast_extract_base_path_from_expr(base_e) if base_e is not None else None
                    leaf_f, leaf_ov = new_steps[-1]
                    writes_out.append({
                        "start_b": sp_w[0],
                        "end_b": sp_w[1],
                        "kind": "member" if (bp_e and len(new_steps) == 1) else "indirect",
                        "is_arrow": True,
                        "root_decl_id": _ast_extract_root_decl_id(base_e, vcm) if base_e is not None else None,
                        "steps": list(new_steps),
                        "base_path": bp_e or "",
                        "field": leaf_f,
                        "overlap_fields": leaf_ov,
                        "stmt_span": cur_stmt_span,
                        "seq_path": cur_seq_path,
                    })
                return
            _emit_lvalue_targets(base_e, sp_w, new_steps, depth + 1, for_escape=for_escape, esc_pos=esc_pos)
            return
        if ek == "UnaryOperator" and (expr_nd.get("opcode") or "") == "*":
            # Genuine pointer dereference `*q` — only aliases escaped/global/pointer targets!
            if not for_escape and sp_w is not None:
                writes_out.append({
                    "start_b": sp_w[0], "end_b": sp_w[1], "kind": "indirect", "is_arrow": True,
                    "stmt_span": cur_stmt_span, "seq_path": cur_seq_path,
                })
            return
        if ek == "ArraySubscriptExpr":
            ach_e = expr_nd.get("inner") or []
            rdid_a = _ast_extract_root_decl_id(expr_nd, vcm)
            if for_escape:
                if rdid_a and addr_escaped_targets_out is not None:
                    addr_escaped_targets_out.append({
                        "kind": "decl", "root_decl_id": rdid_a, "steps": [], "pos_b": esc_pos,
                        "stmt_span": cur_stmt_span, "seq_path": cur_seq_path,
                    })
                elif len(ach_e) >= 1:
                    _emit_unknown()
                return
            if sp_w is not None:
                if rdid_a:
                    writes_out.append({
                        "start_b": sp_w[0],
                        "end_b": sp_w[1],
                        "kind": "indirect",
                        "is_arrow": True,
                        "root_decl_id": rdid_a,
                        "stmt_span": cur_stmt_span,
                        "seq_path": cur_seq_path,
                    })
                else:
                    _emit_unknown()
            return
        # R34-M1: Any unsupported lvalue (e.g. ref-returning call `ref(d) = 9`, unknown AST extension) FAILS CLOSED!
        _emit_unknown()

    def _emit_lvalue_write_targets(
        expr_nd: dict[str, Any] | None,
        sp_w: tuple[int, int],
        suffix_steps: tuple[tuple[str, list[str] | None], ...] = (),
    ) -> None:
        _emit_lvalue_targets(expr_nd, sp_w, suffix_steps, 0, for_escape=False)

    def _collect_lvalue_escape_targets(
        expr_nd: dict[str, Any] | None,
        suffix_steps: tuple[tuple[str, list[str] | None], ...] = (),
        esc_pos: int | None = None,
    ) -> None:
        _emit_lvalue_targets(expr_nd, None, suffix_steps, 0, for_escape=True, esc_pos=esc_pos)

    if k == "LambdaExpr":
        # R35-M2 / R36-M1: Bind by-reference lambda captures (`[&d]`, `[&]`, `[&z = (d = 9)]`) as
        # position-tagged escapes at lambda creation, ALWAYS walk every capture initializer expression
        # for its executed evaluation side effects (e.g. `d = 9`), and do NOT walk the closure's
        # uninvoked `CXXRecordDecl` / `CompoundStmt` as if executed inline!
        sp_lam = _ast_node_byte_span(node, preamble_bytes)
        lam_pos = sp_lam[0] if sp_lam is not None else None
        for l_ch in node.get("inner") or ():
            if not isinstance(l_ch, dict):
                continue
            lk = l_ch.get("kind")
            if lk in ("CXXRecordDecl", "CompoundStmt"):
                continue
            if l_ch.get("valueCategory") in ("lvalue", "xvalue"):
                _collect_lvalue_escape_targets(l_ch, esc_pos=lam_pos)
            _rec_call(l_ch)
        return

    if k == "DeclRefExpr" and decl_refs_out is not None:
        ref_dr = node.get("referencedDecl") or {}
        if ref_dr.get("kind") in ("VarDecl", "ParmVarDecl"):
            dr_id = str(ref_dr.get("id") or "")
            dr_nm = str(ref_dr.get("name") or "")
            sp_dr = _ast_node_byte_span(node, preamble_bytes)
            if sp_dr is not None and dr_id and dr_nm:
                decl_refs_out.append((sp_dr[0], sp_dr[1], dr_nm, vcm.get(dr_id, dr_id)))
    if k == "UnaryOperator" and (node.get("opcode") or "") == "&" and addr_escaped_targets_out is not None:
        # R34-M2 / R35-M9: Position-tagged multi-root inductive escape (`&(b ? d : e)`, `&d`, `&s.b`)!
        ch_a = node.get("inner") or []
        sp_amp = _ast_node_byte_span(node, preamble_bytes)
        if len(ch_a) == 1 and isinstance(ch_a[0], dict):
            _collect_lvalue_escape_targets(ch_a[0], esc_pos=(sp_amp[0] if sp_amp is not None else None))
    if k in ("VarDecl", "DecompositionDecl"):
        sp_vd = _ast_node_byte_span(node, preamble_bytes)
        if k == "VarDecl" and local_var_decls_out is not None:
            vnm = str(node.get("name") or "")
            vid = str(node.get("id") or "")
            if sp_vd is not None and vnm and vid:
                local_var_decls_out.append((sp_vd[0], vnm, vcm.get(vid, vid)))
        if addr_escaped_targets_out is not None:
            vty = node.get("type") or {}
            vqt = str(vty.get("desugaredQualType") or vty.get("qualType") or "")
            if _ast_type_is_reference(vqt):
                v_inits = [
                    c for c in (node.get("inner") or ())
                    if isinstance(c, dict) and not str(c.get("kind") or "").endswith("Attr")
                ]
                if v_inits:
                    _collect_lvalue_escape_targets(v_inits[0], esc_pos=(sp_vd[0] if sp_vd is not None else None))
            elif is_cpp_lang and k == "VarDecl" and not _ast_is_scalar_or_ptr_type_str(vqt):
                # R36-M3 / R38-M6/L1: A local C++ record whose constructor / in-class initializer / ref field
                # may self-escape is aliasable from construction!
                vid_se = str(node.get("id") or "")
                rec_se = _ast_strip_top_level_cv_record(vqt)
                if vid_se and rec_se and (record_may_self_escape_fn is None or record_may_self_escape_fn(rec_se)):
                    addr_escaped_targets_out.append({
                        "kind": "decl",
                        "root_decl_id": vcm.get(vid_se, vid_se),
                        "steps": [],
                        "pos_b": sp_vd[0] if sp_vd is not None else None,
                        "stmt_span": cur_stmt_span,
                        "seq_path": cur_seq_path,
                    })
    if k == "InitListExpr" and addr_escaped_targets_out is not None:
        # Aggregate reference-member init (`struct W { int &r; }; W w{d};`): direct lvalue/xvalue element binds a ref!
        sp_il = _ast_node_byte_span(node, preamble_bytes)
        il_pos = sp_il[0] if sp_il is not None else None
        for il_ch in list(node.get("inner") or ()) + list(node.get("array_filler") or ()):
            if isinstance(il_ch, dict) and il_ch.get("valueCategory") in ("lvalue", "xvalue"):
                _collect_lvalue_escape_targets(il_ch, esc_pos=il_pos)
    if k == "GenericSelectionExpr":
        g_in = [c for c in (node.get("inner") or []) if isinstance(c, dict)]
        if g_in:
            sp0 = _ast_node_byte_span(g_in[0], preamble_bytes)
            if sp0 is not None and sp0[1] >= 0:
                uneval_out.append(sp0)
            has_assoc_wrappers = any("associationKind" in gch or gch.get("kind") == "GenericAssociationExpr" for gch in g_in[1:])
            for idx_g, gch in enumerate(g_in[1:]):
                if "associationKind" in gch or gch.get("kind") == "GenericAssociationExpr":
                    if gch.get("selected") is True or gch.get("isSelected") is True:
                        _rec_call(gch)
                    else:
                        spg = _ast_node_byte_span(gch, preamble_bytes)
                        if spg is not None and spg[1] >= 0:
                            uneval_out.append(spg)
                        else:
                            for ach in gch.get("inner") or ():
                                if isinstance(ach, dict):
                                    spa = _ast_node_byte_span(ach, preamble_bytes)
                                    if spa is not None and spa[1] >= 0:
                                        uneval_out.append(spa)
                elif not has_assoc_wrappers:
                    if idx_g == 0:
                        _rec_call(gch)
                    else:
                        spg = _ast_node_byte_span(gch, preamble_bytes)
                        if spg is not None and spg[1] >= 0:
                            uneval_out.append(spg)
        return

    if k == "IfStmt":
        sp_if = _ast_node_byte_span(node, preamble_bytes)
        if_in = [c for c in (node.get("inner") or []) if isinstance(c, dict)]
        if node.get("isConstexpr") is True and if_in:
            idx_c = 1 if (node.get("hasInit") or node.get("hasVar")) else 0
            if idx_c + 1 < len(if_in):
                cond_node = if_in[idx_c]
                then_node = if_in[idx_c + 1]
                else_node = if_in[idx_c + 2] if (node.get("hasElse") and idx_c + 2 < len(if_in)) else None
                cval = cond_node.get("value") if cond_node.get("kind") == "ConstantExpr" else None
                if cval in ("false", "0"):
                    if idx_c == 1:
                        _rec_call(if_in[0])
                    sp_disc = _ast_node_byte_span(then_node, preamble_bytes)
                    if sp_disc is not None and sp_disc[1] >= 0:
                        uneval_out.append(sp_disc)
                    if else_node is not None:
                        _rec_call(else_node)
                    return
                if cval in ("true", "1"):
                    if idx_c == 1:
                        _rec_call(if_in[0])
                    _rec_call(then_node)
                    if else_node is not None:
                        sp_disc = _ast_node_byte_span(else_node, preamble_bytes)
                        if sp_disc is not None and sp_disc[1] >= 0:
                            uneval_out.append(sp_disc)
                    return
        if sp_if is not None and len(if_in) >= 2 and not node.get("hasInit") and not node.get("hasVar"):
            then_node = if_in[1]
            sp_then = _ast_node_byte_span(then_node, preamble_bytes)
            if_exits_out[sp_if[0]] = (
                _ast_stmt_always_terminates(then_node, noreturn_fn_ids),
                sp_then[1] if sp_then is not None else -1,
            )

    # R18-M8 / R19-M14 / R38-M7: Record EVERY potentially-effectful AST call/operator/ctor/temp-obj/new/delete/asm
    # together with its enclosing full-expression span & sequencing path!
    if k in (
        "CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr", "CXXNewExpr", "CXXDeleteExpr",
        "UserDefinedLiteral", "CXXBindTemporaryExpr", "CXXInheritedCtorInitExpr",
        "CXXThrowExpr", "AtomicExpr", "GCCAsmStmt", "MSAsmStmt",
    ):
        sp_ec = _ast_node_byte_span(node, preamble_bytes)
        if sp_ec is not None:
            effect_calls_out.append((sp_ec[0], sp_ec[1], cur_stmt_span, cur_seq_path))
    elif k in ("CXXConstructExpr", "CXXTemporaryObjectExpr"):
        # Non-trivial user constructors & temporaries (`S{}`) can mutate globals / aliased objects (R19-M14)
        if not node.get("elidable") and not node.get("zeroInit"):
            sp_ec = _ast_node_byte_span(node, preamble_bytes)
            if sp_ec is not None:
                effect_calls_out.append((sp_ec[0], sp_ec[1], cur_stmt_span, cur_seq_path))

    # R32-M3/M4 & R33-M3/M4/M8/M9 & R34-M3/M4/M5/M9: Emit exact target-preserving writes AND
    # retained-alias escapes for reference arguments & receivers across all C++ call/ctor forms!
    if k in ("CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr", "CXXConstructExpr", "CXXTemporaryObjectExpr"):
        sp_call_w = _ast_node_byte_span(node, preamble_bytes)
        if sp_call_w is not None:
            c_in_w = [c for c in (node.get("inner") or []) if isinstance(c, dict)]
            arg_nodes_w = c_in_w if k in ("CXXConstructExpr", "CXXTemporaryObjectExpr") else c_in_w[1:]
            if k == "CXXMemberCallExpr" and c_in_w and c_in_w[0].get("kind") == "MemberExpr":
                m_in = c_in_w[0].get("inner") or []
                if len(m_in) == 1 and isinstance(m_in[0], dict):
                    arg_nodes_w = [m_in[0]] + arg_nodes_w
            callee_cid_w = _extract_callee_canon_id(node)
            callee_is_const_honest = bool(callee_cid_w and callee_cid_w in ch_fns)
            for an_w in arg_nodes_w:
                if an_w.get("valueCategory") in ("lvalue", "xvalue"):
                    aty = an_w.get("type") or {}
                    aqt_raw = str(aty.get("desugaredQualType") or aty.get("qualType") or "")
                    # R35-M7: Check TOP-LEVEL constness only (`const int *` is a MUTABLE pointer to const int!)
                    if not _ast_type_is_top_level_const(aqt_raw):
                        # Non-const lvalue/xvalue arg: may BOTH mutate now AND retain alias (R34-M3)!
                        _emit_lvalue_write_targets(an_w, sp_call_w)
                        _collect_lvalue_escape_targets(an_w, esc_pos=sp_call_w[0])
                    else:
                        # R34-M5 / R35-M5: On a NON-CONST underlying object, a `const` method / `const T&` param
                        # CAN legally `const_cast` or dereference a self-alias pointer unless callee is `const_honest`!
                        under_const = _underlying_object_is_const(an_w)
                        if (not under_const) and (not callee_is_const_honest):
                            _emit_lvalue_write_targets(an_w, sp_call_w)
                            _collect_lvalue_escape_targets(an_w, esc_pos=sp_call_w[0])
                            continue
                        if not callee_is_const_honest:
                            _collect_lvalue_escape_targets(an_w, esc_pos=sp_call_w[0])
                        if _ast_is_scalar_or_ptr_type_str(aqt_raw):
                            continue
                        # R35-M6 / R38-M6/L1: Strip ONLY top-level CV/tag outside `<...>` and query `_AstRecordIndex`!
                        rec_clean = _ast_strip_top_level_cv_record(aqt_raw)
                        rec_found, m_paths = (
                            mutable_fields_lookup(rec_clean) if mutable_fields_lookup is not None else (False, None)
                        )
                        if rec_found:
                            if m_paths is None:
                                _emit_lvalue_write_targets(an_w, sp_call_w)
                            else:
                                for mp in m_paths:
                                    _emit_lvalue_write_targets(an_w, sp_call_w, suffix_steps=mp)
                        else:
                            # Unknown / unindexed C++ record type passed by `const&` -> fail closed on whole object
                            _emit_lvalue_write_targets(an_w, sp_call_w)
    elif k == "GCCAsmStmt":
        sp_asm = _ast_node_byte_span(node, preamble_bytes)
        if sp_asm is not None:
            # R33-M9: Distinguish output section (section 1) from input-only section (section 2, e.g. `"m"(d)`)!
            out_span = _gcc_asm_output_span_in_preproc(preproc_bytes, sp_asm, is_cpp=is_cpp_lang)
            for a_ch in node.get("inner") or ():
                if not isinstance(a_ch, dict) or a_ch.get("valueCategory") not in ("lvalue", "xvalue"):
                    continue
                if out_span is None:
                    # Unparseable/macro-expanded asm -> fail closed on all lvalue operands
                    _emit_lvalue_write_targets(a_ch, sp_asm)
                elif out_span[0] >= 0:
                    sp_op = _ast_node_byte_span(a_ch, preamble_bytes)
                    if (
                        sp_op is None
                        or sp_op[0] < sp_asm[0]
                        or sp_op[1] > sp_asm[1]
                        or (sp_op[0] >= out_span[0] and sp_op[1] <= out_span[1])
                    ):
                        _emit_lvalue_write_targets(a_ch, sp_asm)
    elif k == "MSAsmStmt":
        sp_asm = _ast_node_byte_span(node, preamble_bytes)
        if sp_asm is not None:
            writes_out.append({
                "start_b": sp_asm[0],
                "end_b": sp_asm[1],
                "kind": "complex_lvalue",
                "decl_ids": _ast_collect_expr_decl_ids(node, vcm),
            })

    # R17-M5 / R18-M9 / R18-M10 / R32-M1..M2 / R33-M1..M2/M5/M7: Record EVERY AST lvalue write inductively!
    write_lhs: dict[str, Any] | None = None
    if k in ("BinaryOperator", "CompoundAssignOperator") and (node.get("opcode") or "") in (
        "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="
    ):
        wch = node.get("inner") or []
        if len(wch) == 2 and isinstance(wch[0], dict):
            write_lhs = wch[0]
    elif k == "UnaryOperator" and (node.get("opcode") or "") in ("++", "--"):
        wch = node.get("inner") or []
        if len(wch) == 1 and isinstance(wch[0], dict):
            write_lhs = wch[0]
    if write_lhs is not None:
        sp_w = _ast_node_byte_span(node, preamble_bytes)
        if sp_w is not None:
            _emit_lvalue_write_targets(write_lhs, sp_w)

    if k == "BinaryOperator" and node.get("opcode") == "=":
        ch = node.get("inner") or []
        if len(ch) == 2 and isinstance(ch[0], dict) and isinstance(ch[1], dict):
            rhs = ch[1]
            has_conv = _ast_expr_has_lossy_cast(rhs)
            lhs_vol = _ast_type_is_volatile(ch[0])
            cur_r: dict[str, Any] | None = rhs
            while isinstance(cur_r, dict) and cur_r.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                ci = cur_r.get("inner") or []
                cur_r = ci[0] if len(ci) == 1 and isinstance(ci[0], dict) else None
            if isinstance(cur_r, dict) and cur_r.get("kind") == "CallExpr":
                sp_c = _ast_node_byte_span(cur_r, preamble_bytes)
                if sp_c is not None:
                    lhs_dids = _ast_collect_expr_decl_ids(ch[0], vcm)
                    assign_convs_out.append((sp_c[0], sp_c[1], has_conv, lhs_vol, lhs_dids))
    elif k == "VarDecl":
        ch = node.get("inner") or []
        if len(ch) == 1 and isinstance(ch[0], dict):
            rhs = ch[0]
            has_conv = _ast_expr_has_lossy_cast(rhs)
            lhs_vol = _ast_type_is_volatile(node)
            cur_r = rhs
            while isinstance(cur_r, dict) and cur_r.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                ci = cur_r.get("inner") or []
                cur_r = ci[0] if len(ci) == 1 and isinstance(ci[0], dict) else None
            if isinstance(cur_r, dict) and cur_r.get("kind") == "CallExpr":
                sp_c = _ast_node_byte_span(cur_r, preamble_bytes)
                if sp_c is not None:
                    vd_id = str(node.get("id") or "")
                    lhs_dids = {vcm.get(vd_id, vd_id)} if vd_id else set()
                    assign_convs_out.append((sp_c[0], sp_c[1], has_conv, lhs_vol, lhs_dids))

    if k == "CallExpr":
        sp = _ast_node_byte_span(node, preamble_bytes)
        is_dir, cname, cid = _ast_resolve_direct_callee(node)
        args = (node.get("inner") or [])[1:]
        bad_arg_indices: list[int] = []
        all_arg_var_paths: set[str] = set()
        all_arg_decl_ids: set[str] = set()
        arg_var_paths_by_pos: list[set[str]] = []
        arg_decl_ids_by_pos: list[set[str]] = []
        arg_root_field_pairs_by_pos: list[list[tuple[str, list[str]]]] = []
        arg_is_indirected_by_pos: list[bool] = []
        has_arg_side_effect = False
        has_volatile_arg = False
        arg_const_rendered: list[str | None] = []
        for a_idx, a_node in enumerate(args):
            if not isinstance(a_node, dict):
                arg_const_rendered.append(None)
                arg_var_paths_by_pos.append(set())
                arg_decl_ids_by_pos.append(set())
                arg_root_field_pairs_by_pos.append([])
                arg_is_indirected_by_pos.append(False)
                continue
            if _ast_expr_has_lossy_cast(a_node):
                bad_arg_indices.append(a_idx)
            vpaths, eff, vol = _ast_collect_expr_var_paths_and_effects(a_node)
            dids_pos = _ast_collect_expr_decl_ids(a_node, vcm)
            rfp_pos = _ast_collect_expr_root_field_pairs(a_node, vcm)
            ind_pos = _ast_expr_is_indirected(a_node, rfids)
            all_arg_var_paths |= vpaths
            all_arg_decl_ids |= dids_pos
            arg_var_paths_by_pos.append(vpaths)
            arg_decl_ids_by_pos.append(dids_pos)
            arg_root_field_pairs_by_pos.append(rfp_pos)
            arg_is_indirected_by_pos.append(ind_pos)
            if eff:
                has_arg_side_effect = True
            if vol:
                has_volatile_arg = True
            cv = _ast_eval_const_int(a_node)
            if cv is None:
                u_a, l_a = _ast_unwrap_safe(a_node)
                if not l_a and u_a is not None:
                    cv = _ast_eval_const_int(u_a)
            if cv is not None:
                arg_const_rendered.append(str(cv))
            elif _ast_is_null_literal(a_node):
                arg_const_rendered.append("NULL")
            else:
                arg_const_rendered.append(None)
        if sp is not None:
            calls_out.append(
                {
                    "start_b": sp[0],
                    "end_b": sp[1],
                    "is_direct_fn_call": is_dir,
                    "callee_name": cname,
                    "callee_decl_id": cid,
                    "arity": len(args),
                    "bad_arg_indices": bad_arg_indices,
                    "any_arg_conversion": bool(bad_arg_indices),
                    "all_arg_var_paths": all_arg_var_paths,
                    "all_arg_decl_ids": all_arg_decl_ids,
                    "arg_var_paths_by_pos": arg_var_paths_by_pos,
                    "arg_decl_ids_by_pos": arg_decl_ids_by_pos,
                    "arg_root_field_pairs_by_pos": arg_root_field_pairs_by_pos,
                    "arg_is_indirected_by_pos": arg_is_indirected_by_pos,
                    "has_arg_side_effect": has_arg_side_effect,
                    "has_volatile_arg": has_volatile_arg,
                    "arg_const_rendered": arg_const_rendered,
                }
            )
    # R38-M7: Propagate exact full-expression statement spans (`CompoundStmt`/control-stmt children)
    # and strict left-to-right C/C++ sequencing paths (`,`, `&&`, `||`, `?:`)!
    all_children = [ch for ch in list(node.get("inner") or ()) + list(node.get("array_filler") or ()) if isinstance(ch, dict)]
    if k in ("CompoundStmt", "IfStmt", "WhileStmt", "ForStmt", "DoStmt", "SwitchStmt", "CXXForRangeStmt"):
        for ch in all_children:
            sp_ch = _ast_node_byte_span(ch, preamble_bytes)
            _rec_call(ch, stmt_sp=(sp_ch if sp_ch is not None else cur_stmt_span), seq_p=())
    elif k == "BinaryOperator" and (node.get("opcode") or "") in (",", "&&", "||") and len(all_children) == 2:
        seq_id = str(node.get("id") or id(node))
        _rec_call(all_children[0], seq_p=cur_seq_path + ((seq_id, 0),))
        _rec_call(all_children[1], seq_p=cur_seq_path + ((seq_id, 1),))
    elif k == "ConditionalOperator" and len(all_children) == 3:
        seq_id = str(node.get("id") or id(node))
        _rec_call(all_children[0], seq_p=cur_seq_path + ((seq_id, 0),))
        _rec_call(all_children[1], seq_p=cur_seq_path + ((seq_id, 1),))
        _rec_call(all_children[2], seq_p=cur_seq_path + ((seq_id, 1),))
    else:
        for ch in all_children:
            _rec_call(ch)


def _ast_fn_has_noreturn(
    fn_node: dict[str, Any],
    llvm_noreturn_syms: set[str] | None = None,
    *,
    is_macho: bool = False,
) -> bool:
    """Return True iff `fn_node` ITSELF carries `noreturn`, verified via explicit Clang AST attr nodes OR
    exact 1-to-1 target-normalized LLVM IR linkage symbol (zero spelling collision — R18-M11/R19-M15)."""
    for ch in fn_node.get("inner") or ():
        if isinstance(ch, dict) and ch.get("kind") in ("NoReturnAttr", "C11NoReturnAttr", "CXX11NoReturnAttr"):
            return True
    if llvm_noreturn_syms:
        mangled = str(fn_node.get("mangledName") or "")
        if mangled:
            return mangled in llvm_noreturn_syms
        fname = str(fn_node.get("name") or "")
        if fname:
            return (("_" + fname) if is_macho else fname) in llvm_noreturn_syms
    return False


def _dump_clang_ast_functions(
    preproc: str,
    lang: str,
    *,
    virtual_preamble: str = "",
    ordered_check_tu: str = "",
    undef_pp_eval: bool = False,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], set[str], str, set[str], bool]:
    """Run confined `clang -std=<c11|c++17> -Xclang -ast-dump=json -fsyntax-only` on the real allowlisted
    header declarations + preprocessed `<stdin>` (R19-M3..M6), requiring `rc == 0`, zero AST errors, and
    zero `-Wundef`, walking ONLY actually-evaluated C/C++ regions including instantiated `VarTemplateSpecializationDecl`
    and evaluated `CXXDefaultArgExpr` sub-expressions (R19-M1/M2), mapping `FieldDecl` IDs to exact overlapping
    storage sets (R18-M9/M10), and verifying `noreturn` via 1-to-1 LLVM IR linkage identity (R19-M15)."""
    is_cpp = lang == "cpp"
    clang_lang = "c++" if is_cpp else "c"
    std_flag = _C_DIALECT_FLAGS["cpp" if is_cpp else "c"]
    clang_funcs: dict[str, dict[str, Any]] = {}
    all_bodies: list[dict[str, Any]] = []
    ambiguous_names: set[str] = set()
    std_memset_ids: set[str] = set()
    noreturn_fn_ids: set[str] = set()
    ast_compile_ok = False
    backend = "clang_ast_json"
    preamble = virtual_preamble or ""
    preamble_bytes = len(preamble.encode("utf-8"))
    pre_b = preproc.encode("utf-8")
    pre_b2c: dict[int, int] = {}
    _ba = 0
    for _ci, _ch in enumerate(preproc):
        pre_b2c[_ba] = _ci
        _ba += len(_ch.encode("utf-8"))
    pre_b2c[_ba] = len(preproc)

    full_input = (preamble + preproc).encode("utf-8")
    pp_clang_lang = "c++-cpp-output" if is_cpp else "cpp-output"
    cmd = [
        "/usr/bin/clang", std_flag, "-nostdinc", "-nostdinc++", "-Xclang", "-ast-dump=json", "-fsyntax-only",
        "-x", pp_clang_lang, "-",
    ]
    with tempfile.TemporaryDirectory(prefix="vc_ast_c_") as td:
        rc, out_b, _ = _run_bounded_subprocess(
            cmd,
            input_bytes=full_input,
            cwd=td,
            timeout_s=PREPROC_TIMEOUT_S,
            max_stdout=MAX_AST_OUTPUT_BYTES,
        )
        if out_b:
            try:
                root = json.loads(out_b.decode("utf-8"))
                ast_compile_ok = (rc == 0) and (not _ast_has_errors(root)) and (not undef_pp_eval)
                if ast_compile_ok and ordered_check_tu:
                    chk_cmd = [
                        "/usr/bin/clang", std_flag, "-nostdinc", "-nostdinc++", "-fsyntax-only",
                        "-x", pp_clang_lang, "-",
                    ]
                    chk_rc, _, _ = _run_bounded_subprocess(
                        chk_cmd,
                        input_bytes=ordered_check_tu.encode("utf-8"),
                        cwd=td,
                        timeout_s=PREPROC_TIMEOUT_S,
                        max_stdout=MAX_PREPROC_OUTPUT_BYTES,
                    )
                    if chk_rc != 0:
                        ast_compile_ok = False
                # R18-M11 / R19-M15: Query Clang LLVM IR for exact 1-to-1 `noreturn` linkage identity!
                llvm_noreturn_syms: set[str] = set()
                llvm_is_macho = False
                if ast_compile_ok and (b"noreturn" in full_input or b"_Noreturn" in full_input):
                    llvm_noreturn_syms, llvm_is_macho = _probe_llvm_noreturn_syms(full_input, lang, td)

                seen_def_counts: dict[str, int] = {}
                seen_sig_types: dict[str, set[str]] = {}
                all_decl_ids_by_name: dict[str, set[str]] = {}
                field_overlap_map: dict[str, set[str]] = {}
                _ast_collect_field_overlap_map(root, field_overlap_map)
                var_canon_map = _build_var_canon_map(root)
                mutable_fields_lookup = _ast_collect_mutable_fields_by_record(root, field_overlap_map) if is_cpp else None
                ref_field_ids_all: set[str] = set()
                if is_cpp:
                    def _gather_ref_fields(nd_rf: dict[str, Any]) -> None:
                        if nd_rf.get("kind") == "FieldDecl":
                            fty_rf = nd_rf.get("type") or {}
                            fqt_rf = str(fty_rf.get("desugaredQualType") or fty_rf.get("qualType") or "")
                            rfid = str(nd_rf.get("id") or "")
                            if rfid and _ast_type_is_reference(fqt_rf):
                                ref_field_ids_all.add(rfid)
                        for ch_rf in nd_rf.get("inner") or ():
                            if isinstance(ch_rf, dict):
                                _gather_ref_fields(ch_rf)
                    _gather_ref_fields(root)
                const_honest_fn_ids, fn_canon_map_all = (
                    _ast_collect_const_honest_fn_ids(root, ref_field_ids_all) if is_cpp else (set(), {})
                )
                record_may_self_escape_fn = (
                    _ast_collect_self_escaping_records(root) if is_cpp else None
                )

                _STD_MEMSET_SIGS = frozenset({
                    "void *(void *, int, unsigned long)",
                    "void *(void *, int, unsigned long long)",
                    "void *(void *, int, size_t)",
                    "void *(void *, int, unsigned long) noexcept",
                    "void *(void *, int, unsigned long long) noexcept",
                    "void *(void *, int, size_t) noexcept",
                    "void *(void *, int, unsigned long) noexcept(true)",
                    "void *(void *, int, unsigned long long) noexcept(true)",
                    "void *(void *, int, size_t) noexcept(true)",
                    "void *(void *, int, unsigned long) throw()",
                    "void *(void *, int, unsigned long long) throw()",
                    "void *(void *, int, size_t) throw()",
                })
                _CALLABLE_KINDS = ("FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl", "CXXConversionDecl")
                _MEMSET_FORBIDDEN_ATTRS = frozenset({"AsmLabelAttr", "AliasAttr", "WeakAttr", "IFuncAttr", "SectionAttr"})
                _INTERPOSABLE_HELPER_ATTRS = frozenset(
                    {"WeakAttr", "WeakImportAttr", "AliasAttr", "IFuncAttr", "SelectAnyAttr", "GNUInlineAttr"}
                )
                memset_prev_map: dict[str, str] = {}
                memset_cand_ids: set[str] = set()
                memset_poisoned_ids: set[str] = set()
                fn_prev_map: dict[str, str] = {}
                interposable_fn_ids: set[str] = set()

                def _walk_decls_pass1(container: dict[str, Any], in_extern_c: bool, in_top_ns: bool) -> None:
                    ck = container.get("kind")
                    if ck == "LinkageSpecDecl":
                        is_c_lnk = container.get("language") == "C"
                        for ch in container.get("inner") or ():
                            if isinstance(ch, dict):
                                _walk_decls_pass1(ch, in_extern_c or is_c_lnk, in_top_ns)
                        return
                    if ck in (
                        "TranslationUnitDecl", "NamespaceDecl", "RecordDecl", "CXXRecordDecl",
                        "ClassTemplateDecl", "ClassTemplateSpecializationDecl",
                        "ClassTemplatePartialSpecializationDecl", "FunctionTemplateDecl",
                        "VarTemplateDecl", "FriendDecl", "ExternCContextDecl",
                    ):
                        next_top = in_top_ns and (ck == "TranslationUnitDecl")
                        for ch in container.get("inner") or ():
                            if isinstance(ch, dict):
                                _walk_decls_pass1(ch, in_extern_c, next_top)
                        return
                    if ck in _CALLABLE_KINDS:
                        fname = str(container.get("name") or "")
                        rng = container.get("range") or {}
                        b_off = (rng.get("begin") or {}).get("offset")
                        nid = str(container.get("id") or "")
                        prev_id = str(container.get("previousDecl") or "")
                        is_in_preamble = isinstance(b_off, int) and b_off < preamble_bytes
                        if nid and prev_id:
                            fn_prev_map[nid] = prev_id
                        if _ast_fn_has_noreturn(container, llvm_noreturn_syms, is_macho=llvm_is_macho) and nid:
                            noreturn_fn_ids.add(nid)
                        if nid:
                            has_interp_attr = any(
                                isinstance(c, dict) and c.get("kind") in _INTERPOSABLE_HELPER_ATTRS
                                for c in (container.get("inner") or ())
                            )
                            is_c_ext_inline = (
                                (lang == "c")
                                and bool(container.get("inline"))
                                and container.get("storageClass") != "static"
                            )
                            if has_interp_attr or is_c_ext_inline:
                                interposable_fn_ids.add(nid)
                        if fname == "memset":
                            if is_in_preamble and not in_top_ns:
                                return
                            if nid and prev_id:
                                memset_prev_map[nid] = prev_id
                            ft = container.get("type") or {}
                            ds_qt = _normalize_c_type_str(ft.get("desugaredQualType") or ft.get("qualType") or "")
                            is_static = container.get("storageClass") == "static"
                            has_custom_body = any(
                                isinstance(c, dict) and c.get("kind") in ("CompoundStmt", "CXXTryStmt")
                                for c in (container.get("inner") or ())
                            )
                            has_forbidden_attr = any(
                                isinstance(c, dict) and c.get("kind") in _MEMSET_FORBIDDEN_ATTRS
                                for c in (container.get("inner") or ())
                            )
                            is_c_std_linkage = (not is_static) and ((lang == "c") or in_extern_c or is_in_preamble)
                            if (
                                has_custom_body
                                or has_forbidden_attr
                                or is_static
                                or (not is_c_std_linkage)
                                or (not in_top_ns)
                                or (ds_qt not in _STD_MEMSET_SIGS)
                            ):
                                if nid:
                                    memset_poisoned_ids.add(nid)
                                if prev_id:
                                    memset_poisoned_ids.add(prev_id)
                            elif nid:
                                memset_cand_ids.add(nid)

                _walk_decls_pass1(root, lang == "c", True)

                m_adj: dict[str, set[str]] = {}
                for cid_m, pid_m in memset_prev_map.items():
                    m_adj.setdefault(cid_m, set()).add(pid_m)
                    m_adj.setdefault(pid_m, set()).add(cid_m)
                q_m = list(memset_poisoned_ids)
                while q_m:
                    cur_m = q_m.pop()
                    for nxt_m in m_adj.get(cur_m, ()):
                        if nxt_m not in memset_poisoned_ids:
                            memset_poisoned_ids.add(nxt_m)
                            q_m.append(nxt_m)
                std_memset_ids = memset_cand_ids - memset_poisoned_ids

                n_adj: dict[str, set[str]] = {}
                for cid_n, pid_n in fn_prev_map.items():
                    n_adj.setdefault(cid_n, set()).add(pid_n)
                    n_adj.setdefault(pid_n, set()).add(cid_n)
                q_n = list(noreturn_fn_ids)
                while q_n:
                    cur_n = q_n.pop()
                    for nxt_n in n_adj.get(cur_n, ()):
                        if nxt_n not in noreturn_fn_ids:
                            noreturn_fn_ids.add(nxt_n)
                            q_n.append(nxt_n)

                q_i = list(interposable_fn_ids)
                while q_i:
                    cur_i = q_i.pop()
                    for nxt_i in n_adj.get(cur_i, ()):
                        if nxt_i not in interposable_fn_ids:
                            interposable_fn_ids.add(nxt_i)
                            q_i.append(nxt_i)

                seen_body_spans: set[tuple[int, int]] = set()
                pending_default_arg_exprs: list[dict[str, Any]] = []

                def _extract_body_entry(
                    fn_node: dict[str, Any],
                    comp_node: dict[str, Any],
                    fname: str,
                    qual_prefix: str,
                    is_top_free_fn: bool,
                ) -> None:
                    nid = str(fn_node.get("id") or "")
                    rng = fn_node.get("range") or {}
                    b_off = (rng.get("begin") or {}).get("offset")
                    e_off = (rng.get("end") or {}).get("offset")
                    crng = comp_node.get("range") or {}
                    cb_off = (crng.get("begin") or {}).get("offset")
                    ce_off = (crng.get("end") or {}).get("offset")
                    ce_len = (crng.get("end") or {}).get("tokLen") or 1
                    body_txt = ""
                    body_start_c = -1
                    if isinstance(cb_off, int) and isinstance(ce_off, int):
                        ub = cb_off - preamble_bytes
                        ue = ce_off + int(ce_len) - preamble_bytes
                        if 0 <= ub <= ue <= len(pre_b) and ub in pre_b2c and ue in pre_b2c:
                            body_start_c = pre_b2c[ub]
                            body_txt = preproc[body_start_c : pre_b2c[ue]]
                    if body_start_c >= 0 and body_txt:
                        span_key = (body_start_c, len(body_txt))
                        if span_key in seen_body_spans:
                            return
                        seen_body_spans.add(span_key)
                    src_slice = ""
                    fn_decl_start_c = -1
                    if isinstance(b_off, int) and isinstance(e_off, int):
                        u_b = b_off - preamble_bytes
                        u_e = e_off - preamble_bytes
                        if 0 <= u_b <= u_e < len(pre_b):
                            src_slice = pre_b[u_b : u_e + 1].decode("utf-8", errors="replace")
                            if u_b in pre_b2c:
                                fn_decl_start_c = pre_b2c[u_b]
                    params: list[str] = []
                    param_ids: list[str] = []
                    param_types: list[str] = []
                    for ch in fn_node.get("inner") or ():
                        if isinstance(ch, dict) and ch.get("kind") == "ParmVarDecl":
                            pnm = ch.get("name", "")
                            params.append(pnm)
                            param_ids.append(str(ch.get("id") or ""))
                            pt = ch.get("type") or {}
                            param_types.append(pt.get("desugaredQualType") or pt.get("qualType") or "")
                    ast_calls: list[dict[str, Any]] = []
                    ast_assign_convs: list[tuple[int, int, bool, bool]] = []
                    uneval_ranges: list[tuple[int, int]] = []
                    if_exits: dict[int, tuple[bool, int]] = {}
                    ast_writes: list[dict[str, Any]] = []
                    effect_calls: list[tuple[int, int]] = []
                    local_def_exprs: list[dict[str, Any]] = []
                    addr_escaped_targets: list[dict[str, Any]] = []
                    local_var_decls: list[tuple[int, str, str]] = []
                    decl_refs: list[tuple[int, int, str, str]] = []
                    _ast_collect_caller_info(
                        comp_node, preamble_bytes, noreturn_fn_ids,
                        ast_calls, ast_assign_convs, uneval_ranges, if_exits, ast_writes,
                        field_overlap_map, effect_calls, local_def_exprs,
                        var_canon_map, addr_escaped_targets, local_var_decls, decl_refs,
                        mutable_fields_lookup, pre_b, is_cpp, const_honest_fn_ids, fn_canon_map_all, ref_field_ids_all,
                        record_may_self_escape_fn,
                    )
                    if is_cpp:
                        for pid_se, pty_se in zip(param_ids, param_types):
                            pqt_se = str(pty_se or "")
                            if pid_se and not _ast_type_is_reference(pqt_se) and not _ast_is_scalar_or_ptr_type_str(pqt_se):
                                prec_se = _ast_strip_top_level_cv_record(pqt_se)
                                if prec_se and (record_may_self_escape_fn is None or record_may_self_escape_fn(prec_se)):
                                    addr_escaped_targets.append({
                                        "kind": "decl",
                                        "root_decl_id": var_canon_map.get(pid_se, pid_se),
                                        "steps": [],
                                        "pos_b": 0,
                                        "stmt_span": None,
                                        "seq_path": (),
                                    })
                    # R35-M10: Exclude ONLY top-level reference params/locals (`int &`, NOT `C<int&>`!)
                    local_auto_ids: set[str] = {
                        var_canon_map.get(pid, pid)
                        for pid, pty in zip(param_ids, param_types)
                        if pid and not _ast_type_is_reference(str(pty or ""))
                    }

                    def _gather_auto_locals(nd_l: dict[str, Any]) -> None:
                        if nd_l.get("kind") == "VarDecl":
                            sc_l = str(nd_l.get("storageClass") or "")
                            vid_l = str(nd_l.get("id") or "")
                            vty_l = nd_l.get("type") or {}
                            vqt_l = str(vty_l.get("desugaredQualType") or vty_l.get("qualType") or "")
                            if vid_l and sc_l not in ("extern", "static") and not _ast_type_is_reference(vqt_l) and not nd_l.get("previousDecl"):
                                local_auto_ids.add(var_canon_map.get(vid_l, vid_l))
                        for ch_l in list(nd_l.get("inner") or ()) + list(nd_l.get("array_filler") or ()):
                            if isinstance(ch_l, dict):
                                _gather_auto_locals(ch_l)

                    _gather_auto_locals(comp_node)
                    if local_def_exprs:
                        pending_default_arg_exprs.extend(local_def_exprs)
                    qual_name = f"{qual_prefix}{fname}" if qual_prefix else fname
                    entry = {
                        "name": fname,
                        "qual_name": qual_name,
                        "ast_id": nid,
                        "ast_decl_ids": set(all_decl_ids_by_name.get(fname, set())) if is_top_free_fn else ({nid} if nid else set()),
                        "return_type": _ast_extract_fn_return_type(fn_node),
                        "params": params,
                        "param_ids": param_ids,
                        "param_types": param_types,
                        "compound_ast": comp_node,
                        "body": body_txt,
                        "body_start": body_start_c,
                        "fn_decl_start": fn_decl_start_c,
                        "is_static_fn": fn_node.get("storageClass") == "static",
                        "interposable_linkage": bool(nid and nid in interposable_fn_ids),
                        "source": src_slice,
                        "from_clang_ast": True,
                        "is_top_free_fn": is_top_free_fn,
                        "has_ast_ref_decl": _ast_node_has_cpp_ref_decl(fn_node) if lang == "cpp" else False,
                        "ast_calls": ast_calls,
                        "ast_assign_convs": ast_assign_convs,
                        "ast_writes": ast_writes,
                        "ast_effect_calls": effect_calls,
                        "ast_local_auto_ids": local_auto_ids,
                        "ast_addr_escaped_targets": addr_escaped_targets,
                        "ast_local_var_decls": local_var_decls,
                        "ast_decl_refs": decl_refs,
                        "unevaluated_byte_ranges": uneval_ranges,
                        "ast_if_exits": if_exits,
                        "preamble_bytes": preamble_bytes,
                    }
                    all_bodies.append(entry)
                    if is_top_free_fn and fname:
                        clang_funcs[fname] = entry

                def _walk_lambdas(node: dict[str, Any], qual_prefix: str) -> None:
                    if node.get("kind") == "LambdaExpr":
                        for ch in node.get("inner") or ():
                            if isinstance(ch, dict) and ch.get("kind") == "CXXRecordDecl":
                                for mch in ch.get("inner") or ():
                                    if isinstance(mch, dict) and mch.get("kind") == "CXXMethodDecl":
                                        bodies_l = [c for c in (mch.get("inner") or ()) if isinstance(c, dict) and c.get("kind") in ("CompoundStmt", "CXXTryStmt")]
                                        if bodies_l:
                                            _extract_body_entry(mch, bodies_l[0], f"lambda@{mch.get('id','')}", qual_prefix, False)
                    for ch in node.get("inner") or ():
                        if isinstance(ch, dict):
                            _walk_lambdas(ch, qual_prefix)

                def _walk_tu(container: dict[str, Any], qual_prefix: str, is_top_level: bool) -> None:
                    ck = container.get("kind")
                    if ck in ("TranslationUnitDecl", "LinkageSpecDecl", "ExternCContextDecl"):
                        for ch in container.get("inner") or ():
                            if isinstance(ch, dict):
                                _walk_tu(ch, qual_prefix, is_top_level)
                        return
                    if ck in (
                        "NamespaceDecl", "CXXRecordDecl", "RecordDecl",
                        "ClassTemplateDecl", "ClassTemplateSpecializationDecl",
                        "ClassTemplatePartialSpecializationDecl", "FunctionTemplateDecl",
                        "VarTemplateDecl", "FriendDecl",
                    ):
                        nm = str(container.get("name") or "")
                        nxt_pref = f"{qual_prefix}{nm}::" if nm else qual_prefix
                        for ch in container.get("inner") or ():
                            if isinstance(ch, dict):
                                # Skip uninstantiated primary VarDecl & VarTemplatePartialSpecializationDecl patterns (R18-M1/R19-M2)
                                if ck == "VarTemplateDecl" and ch.get("kind") in ("VarDecl", "VarTemplatePartialSpecializationDecl"):
                                    continue
                                _walk_tu(ch, nxt_pref, False)
                        return
                    if ck == "VarTemplatePartialSpecializationDecl":
                        # Uninstantiated partial specialization pattern — concrete instantiations emit VarTemplateSpecializationDecl (R19-M2)
                        return
                    # R17-M1 / R18-M1 / R19-M2: Inventory evaluated TU/namespace/static var, instantiated var-template-spec, & default field inits!
                    if ck in ("VarDecl", "VarTemplateSpecializationDecl", "FieldDecl"):
                        rng = container.get("range") or {}
                        b_off = (rng.get("begin") or {}).get("offset")
                        if (isinstance(b_off, int) and b_off < preamble_bytes) or container.get("isImplicit"):
                            return
                        vnm = str(container.get("name") or "") or f"var@{container.get('id','')}"
                        for init_ch in container.get("inner") or ():
                            if isinstance(init_ch, dict) and _ast_node_byte_span(init_ch, preamble_bytes) is not None:
                                if init_ch.get("kind") not in ("TemplateArgument", "AlignedAttr", "VisibilityAttr", "SectionAttr", "UnusedAttr"):
                                    _extract_body_entry(container, init_ch, f"{ck.lower()}@{vnm}", qual_prefix, False)
                                    _walk_lambdas(init_ch, f"{qual_prefix}{vnm}::")
                        return
                    if ck in _CALLABLE_KINDS:
                        rng = container.get("range") or {}
                        b_off = (rng.get("begin") or {}).get("offset")
                        if (isinstance(b_off, int) and b_off < preamble_bytes) or container.get("isImplicit"):
                            return
                        fname = str(container.get("name") or "")
                        nid = str(container.get("id") or "")
                        prev_id = str(container.get("previousDecl") or "")
                        if is_top_level and fname:
                            if nid:
                                all_decl_ids_by_name.setdefault(fname, set()).add(nid)
                            if prev_id:
                                all_decl_ids_by_name.setdefault(fname, set()).add(prev_id)
                            fqtype = (container.get("type") or {}).get("qualType") or ""
                            if fqtype:
                                sigs = seen_sig_types.setdefault(fname, set())
                                sigs.add(fqtype)
                                if len(sigs) > 1:
                                    ambiguous_names.add(fname)
                        inner = container.get("inner") or []
                        body_nodes = [ch for ch in inner if isinstance(ch, dict) and ch.get("kind") in ("CompoundStmt", "CXXTryStmt")]
                        if not body_nodes:
                            return
                        if is_top_level and fname:
                            seen_def_counts[fname] = seen_def_counts.get(fname, 0) + 1
                            if seen_def_counts[fname] > 1:
                                ambiguous_names.add(fname)
                        _extract_body_entry(container, body_nodes[0], fname or f"fn@{nid}", qual_prefix, is_top_level)
                        _walk_lambdas(body_nodes[0], f"{qual_prefix}{fname}::")
                        if ck == "CXXConstructorDecl":
                            for ci_idx, ch_i in enumerate(inner):
                                if isinstance(ch_i, dict) and ch_i.get("kind") == "CXXCtorInitializer" and not ch_i.get("isImplicit"):
                                    for ie in ch_i.get("inner") or ():
                                        if isinstance(ie, dict) and _ast_node_byte_span(ie, preamble_bytes) is not None:
                                            _extract_body_entry(container, ie, f"{fname}@ctor_init_{ci_idx}", qual_prefix, False)
                                            _walk_lambdas(ie, f"{qual_prefix}{fname}::")

                _walk_tu(root, "", True)
                # R19-M1: Fixpoint-extract ONLY actually-evaluated `CXXDefaultArgExpr` sub-expressions (calls + ctors)!
                seen_def_ids: set[str] = set()
                while pending_default_arg_exprs:
                    de_expr = pending_default_arg_exprs.pop(0)
                    de_id = str(de_expr.get("id") or id(de_expr))
                    if de_id in seen_def_ids:
                        continue
                    seen_def_ids.add(de_id)
                    if _ast_node_byte_span(de_expr, preamble_bytes) is not None:
                        _extract_body_entry({"id": de_id, "inner": []}, de_expr, f"default_arg@{de_id}", "", False)
                        _walk_lambdas(de_expr, f"default_arg@{de_id}::")
                for fname, finfo in clang_funcs.items():
                    finfo["ast_decl_ids"] = set(all_decl_ids_by_name.get(fname, set()))
            except (UnicodeDecodeError, json.JSONDecodeError):
                backend = "clang_preprocessed_cfg"
                ast_compile_ok = False
        if rc != 0 and not clang_funcs:
            backend = "clang_preprocessed_cfg"

    struct_funcs, struct_ambig = _extract_c_functions_structural(preproc, is_cpp=(lang == "cpp"))
    ambiguous_names |= struct_ambig
    for fname, info in struct_funcs.items():
        if fname not in clang_funcs:
            clang_funcs[fname] = info
            all_bodies.append({**info, "qual_name": fname, "is_top_free_fn": True})
        else:
            if not clang_funcs[fname].get("body"):
                clang_funcs[fname]["body"] = info["body"]
                clang_funcs[fname]["body_start"] = info["body_start"]
            if not clang_funcs[fname].get("source"):
                clang_funcs[fname]["source"] = info["source"]
            if not clang_funcs[fname].get("param_types"):
                clang_funcs[fname]["param_types"] = info.get("param_types", [])
    return clang_funcs, all_bodies, ambiguous_names, backend, std_memset_ids, ast_compile_ok


_C_KEYWORDS = frozenset(
    {
        "if", "else", "for", "while", "do", "switch", "case", "return", "sizeof",
        "typeof", "struct", "union", "enum", "typedef", "goto", "break", "continue",
    }
)


def _parse_c_param_list(param_str: str) -> tuple[list[str], list[str]]:
    params: list[str] = []
    ptypes: list[str] = []
    for part in param_str.split(","):
        part = part.strip()
        if not part or part == "void":
            continue
        m_last = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*$", part)
        if m_last:
            pname = m_last.group(1)
            ptype = part[: m_last.start(1)].strip()
            params.append(pname)
            ptypes.append(ptype)
    return params, ptypes


def _extract_c_functions_structural(preproc: str, *, is_cpp: bool = False) -> tuple[dict[str, dict[str, Any]], set[str]]:
    masked = _strip_c_comments_and_strings(preproc, is_cpp=is_cpp)
    funcs: dict[str, dict[str, Any]] = {}
    ambiguous: set[str] = set()
    proto_sigs: dict[str, set[str]] = {}
    i = 0
    n = len(masked)
    depth = 0
    while i < n:
        ch = masked[i]
        if ch == "{":
            if depth == 0:
                j = i - 1
                while j >= 0 and masked[j].isspace():
                    j -= 1
                if j >= 0 and masked[j] == ")":
                    pdepth = 1
                    k = j - 1
                    while k >= 0 and pdepth > 0:
                        if masked[k] == ")":
                            pdepth += 1
                        elif masked[k] == "(":
                            pdepth -= 1
                        k -= 1
                    if pdepth == 0:
                        param_str = preproc[k + 2 : j]
                        m_name = re.search(r"([A-Za-z_][A-Za-z0-9_]*)[ \t\r\n]*$", masked[: k + 1])
                        if m_name and m_name.group(1) not in _C_KEYWORDS:
                            fname = m_name.group(1)
                            bdepth = 1
                            end = i + 1
                            while end < n and bdepth > 0:
                                if masked[end] == "{":
                                    bdepth += 1
                                elif masked[end] == "}":
                                    bdepth -= 1
                                end += 1
                            if bdepth == 0:
                                params, ptypes = _parse_c_param_list(param_str)
                                norm_sig = ",".join(_normalize_c_type_str(t) for t in ptypes)
                                sigs = proto_sigs.setdefault(fname, set())
                                sigs.add(norm_sig)
                                if fname in funcs or len(sigs) > 1:
                                    ambiguous.add(fname)
                                funcs[fname] = {
                                    "name": fname,
                                    "params": params,
                                    "param_types": ptypes,
                                    "body": preproc[i : end],
                                    "body_start": i,
                                    "source": preproc[max(0, m_name.start() - 32) : end],
                                    "from_clang_ast": False,
                                    "has_ast_ref_decl": False,
                                    "ast_call_conversions": {},
                                }
                                i = end
                                continue
            depth += 1
        elif ch == ";" and depth == 0:
            # R13-M1: Also record top-level bodyless function prototype signatures for overload detection!
            j = i - 1
            while j >= 0 and masked[j].isspace():
                j -= 1
            if j >= 0 and masked[j] == ")":
                pdepth = 1
                k = j - 1
                while k >= 0 and pdepth > 0:
                    if masked[k] == ")":
                        pdepth += 1
                    elif masked[k] == "(":
                        pdepth -= 1
                    k -= 1
                if pdepth == 0:
                    m_name = re.search(r"([A-Za-z_][A-Za-z0-9_]*)[ \t\r\n]*$", masked[: k + 1])
                    if m_name and m_name.group(1) not in _C_KEYWORDS:
                        fname = m_name.group(1)
                        pstr = preproc[k + 2 : j]
                        # Handle unnamed prototype params like `int ok(int);`
                        raw_parts = [p.strip() for p in pstr.split(",") if p.strip() and p.strip() != "void"]
                        norm_parts = []
                        for rp in raw_parts:
                            # Strip optional trailing param name if preceded by a type token
                            m_p = re.match(r"^(.*\b(?:int|char|short|long|float|double|void|size_t|ssize_t|bool|_Bool|unsigned|signed|\*)\s*)[A-Za-z_][A-Za-z0-9_]*$", rp)
                            norm_parts.append(_normalize_c_type_str(m_p.group(1) if m_p else rp))
                        sigs = proto_sigs.setdefault(fname, set())
                        sigs.add(",".join(norm_parts))
                        if len(sigs) > 1:
                            ambiguous.add(fname)
        elif ch == "}":
            depth = max(0, depth - 1)
        i += 1
    return funcs, ambiguous


_PRED_FLIP = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}
_PRED_COMPLEMENT = {"<": ">=", ">=": "<", "<=": ">", ">": "<=", "==": "!=", "!=": "=="}


def _norm_pred_atom_side(tok: str) -> str:
    s = _strip_outer_parens(tok.strip())
    return re.sub(r"\s+", "", s)


def _expand_int_step_atoms(
    atoms: set[tuple[str, str, str]],
    *,
    int_lhs_set: set[str] | None = None,
    unsigned_lhs_set: set[str] | None = None,
) -> set[tuple[str, str, str]]:
    """Add exact integer-bound equivalences (`x <= 9` <-> `x < 10`) ONLY for verified exact integer LHS types,
    decoding C octal/hex constants (R14-M4) and NEVER emitting negative comparisons on unsigned operands (R14-M5)."""
    out = set(atoms)
    if int_lhs_set is not None and not int_lhs_set:
        return out
    u_set = unsigned_lhs_set or set()
    for lhs, op, rhs in list(atoms):
        if int_lhs_set is not None and lhs not in int_lhs_set:
            continue
        v = _parse_c_int_literal(rhs)
        if v is None:
            continue
        is_unsigned = lhs in u_set
        if op == "<=":
            out.add((lhs, "<", str(v + 1)))
        elif op == "<":
            if not (is_unsigned and v - 1 < 0):
                out.add((lhs, "<=", str(v - 1)))
        elif op == ">=":
            if not (is_unsigned and v - 1 < 0):
                out.add((lhs, ">", str(v - 1)))
        elif op == ">":
            out.add((lhs, ">=", str(v + 1)))
    return out


def _split_top_level_c_cmp(sub: str) -> tuple[str, str, str] | None:
    """Split a C/C++ comparison clause on its UNIQUE top-level relational/equality operator
    (`<=`, `>=`, `==`, `!=`, `<`, `>`), properly preserving nested parentheses, character/string
    literals (R24-M1), AND shift operators (`<<`, `>>`, `<<=`, `>>=`) inside either operand (R19-M13)."""
    depth = 0
    found: list[tuple[int, int, str]] = []
    i = 0
    n = len(sub)
    while i < n:
        ch = sub[i]
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                if sub[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sub[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return None
        elif depth == 0:
            two = sub[i : i + 2]
            if two in ("<<", ">>"):
                i += 2
                continue
            if two in ("<=", ">=", "==", "!="):
                found.append((i, i + 2, two))
                i += 2
                continue
            if ch in ("<", ">"):
                # Skip arrow `->`
                if ch == ">" and i > 0 and sub[i - 1] == "-":
                    i += 1
                    continue
                found.append((i, i + 1, ch))
                i += 1
                continue
            if ch == "=":
                # Plain assignment `=` outside comparison is forbidden
                return None
        i += 1
    if depth != 0 or len(found) != 1:
        return None
    s_idx, e_idx, op = found[0]
    lhs = sub[:s_idx].strip()
    rhs = sub[e_idx:].strip()
    if not lhs or not rhs:
        return None
    return lhs, op, rhs


def _split_c_logical_clauses(s: str) -> tuple[str, list[str]] | None:
    """Split a C/C++ boolean claim on top-level `&&`/`||` while skipping character and string literals (R24-M1)."""
    parts: list[str] = []
    ops_seen: set[str] = set()
    depth = 0
    start = 0
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                if s[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if s[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return None
        elif depth == 0 and i + 1 < n and s[i : i + 2] in ("&&", "||"):
            ops_seen.add(s[i : i + 2])
            parts.append(s[start:i])
            start = i + 2
            i += 2
            continue
        i += 1
    if depth != 0 or len(ops_seen) > 1:
        return None
    parts.append(s[start:])
    conn = "ATOM" if not ops_seen else ("AND" if "&&" in ops_seen else "OR")
    return conn, parts


def _parse_pred_formula(
    expr: str,
    *,
    named_consts: dict[str, tuple[int, bool, int]] | None = None,
    clang_const_probe: dict[tuple[Any, ...], tuple[int, bool, int, bool]] | None = None,
) -> tuple[str, list[tuple[str, str, str]], set[str]] | None:
    """Parse a boolean claim predicate preserving exact top-level connective structure (`ATOM`, `AND`, `OR`),
    splitting shift-safe comparisons (`d < (1 << 3)` — R19-M13), consulting Clang's exact sink-point single-pass
    probe (`clang_const_probe`: `(val, rhs_unsigned, rhs_bits, cmp_unsigned)` — R19..R24), rejecting
    invalid integer suffixes (`10UU`), and enforcing exact C11/C++17 §6.3.1.8 comparison signedness."""
    s = _strip_outer_parens(expr.strip())
    if not s:
        return None
    split_log = _split_c_logical_clauses(s)
    if split_log is None:
        return None
    conn_out, parts = split_log
    atoms: list[tuple[str, str, str]] = []
    claim_unsigned_lhs: set[str] = set()
    for cl_idx, p in enumerate(parts):
        sub = _strip_outer_parens(p.strip())
        sub_no_lit = _strip_c_comments_and_strings(sub)
        if not sub or "&&" in sub_no_lit or "||" in sub_no_lit:
            return None
        split_c = _split_top_level_c_cmp(sub)
        if split_c is None:
            return None
        raw_l, op, raw_r = split_c
        # Reject malformed numeric literals like `10UU` immediately (R15-M10)
        for side_raw in (raw_l, raw_r):
            if re.fullmatch(r"[+-]?[0-9][A-Za-z0-9_]*", side_raw) and _parse_c_int_literal_typed(side_raw) is None:
                return None
        # Resolve exact constant value & comparison signedness via claim- and clause-indexed Clang probe (R19/R23-M4),
        # falling back to pure-literal evaluator ONLY when no Clang probe entry exists for that clause & side.
        lv_probe = (
            clang_const_probe.get((cl_idx, raw_l, raw_r)) or clang_const_probe.get((raw_l, raw_r))
            if clang_const_probe
            else None
        )
        rv_probe = (
            clang_const_probe.get((cl_idx, raw_r, raw_l)) or clang_const_probe.get((raw_r, raw_l))
            if clang_const_probe
            else None
        )
        lv_t: tuple[int, bool] | None = (lv_probe[0], lv_probe[3]) if lv_probe is not None else _eval_c_const_expr_typed(raw_l, named_consts=named_consts)
        rv_t: tuple[int, bool] | None = (rv_probe[0], rv_probe[3]) if rv_probe is not None else _eval_c_const_expr_typed(raw_r, named_consts=named_consts)
        lhs_norm = str(lv_t[0]) if lv_t is not None else _norm_pred_atom_side(raw_l)
        rhs_norm = str(rv_t[0]) if rv_t is not None else _norm_pred_atom_side(raw_r)
        if lhs_norm in ("NULL", "nullptr"):
            lhs_norm = "NULL"
        if rhs_norm in ("NULL", "nullptr"):
            rhs_norm = "NULL"
        if not lhs_norm or not rhs_norm:
            return None
        lhs_is_const = (lv_t is not None) or (lhs_norm == "NULL")
        rhs_is_const = (rv_t is not None) or (rhs_norm == "NULL")
        const_is_unsigned = (lv_t[1] if lv_t is not None else False) or (rv_t[1] if rv_t is not None else False)
        if lhs_is_const and not rhs_is_const:
            lhs_norm, op, rhs_norm = rhs_norm, _PRED_FLIP[op], lhs_norm
        if const_is_unsigned:
            claim_unsigned_lhs.add(lhs_norm)
        atoms.append((lhs_norm, op, rhs_norm))
    if not atoms:
        return None
    return (conn_out, atoms, claim_unsigned_lhs)


def _negate_pred_formula(form: tuple[str, list[tuple[str, str, str]]]) -> tuple[str, list[tuple[str, str, str]]]:
    """Exact De Morgan complement: `neg(AND(A)) = OR(comp(A))`, `neg(OR(A)) = AND(comp(A))` (R13-M5)."""
    kind, atoms = form
    comp = [(l, _PRED_COMPLEMENT[o], r) for l, o, r in atoms]
    if kind == "ATOM":
        return ("ATOM", comp)
    return ("OR" if kind == "AND" else "AND", comp)


def _ast_unwrap_safe(node: dict[str, Any]) -> tuple[dict[str, Any] | None, bool]:
    """Unwrap `ParenExpr` and lossless `ImplicitCastExpr`; returns `(inner_node, had_lossy_cast)`."""
    cur: dict[str, Any] | None = node
    while isinstance(cur, dict) and cur.get("kind") in ("ParenExpr", "ImplicitCastExpr"):
        if cur.get("kind") == "ParenExpr":
            ch = cur.get("inner") or []
            cur = ch[0] if len(ch) == 1 and isinstance(ch[0], dict) else None
            continue
        if _ast_expr_has_lossy_cast(cur):
            return cur, True
        ch = cur.get("inner") or []
        cur = ch[0] if len(ch) == 1 and isinstance(ch[0], dict) else None
    return cur, False


def _ast_extract_param_ref(
    node: dict[str, Any],
    param_id_to_idx: dict[str, int],
) -> tuple[int, str, str] | None:
    """If `node` is a pure reference to a helper `ParmVarDecl` (or `MemberExpr` chain rooted at one)
    with NO lossy casts or side effects, return `(param_idx, member_suffix, resolved_norm_type)`.
    Refuses ANY global/external `VarDecl` to eliminate free-identifier scope capture (R14-M13)."""
    inner, lossy = _ast_unwrap_safe(node)
    if lossy or inner is None:
        return None
    k = inner.get("kind")
    if k == "DeclRefExpr":
        ref = inner.get("referencedDecl") or {}
        rid = str(ref.get("id") or "")
        if rid in param_id_to_idx:
            return param_id_to_idx[rid], "", _ast_node_type_norm(inner)
        return None
    if k == "MemberExpr":
        ch = inner.get("inner") or []
        if len(ch) != 1 or not isinstance(ch[0], dict):
            return None
        base = _ast_extract_param_ref(ch[0], param_id_to_idx)
        if base is None:
            return None
        pidx, pref, _ = base
        op = "->" if inner.get("isArrow") else "."
        fld = str(inner.get("name") or "")
        if not fld:
            return None
        return pidx, pref + op + fld, _ast_node_type_norm(inner)
    return None


def _ast_parse_clamp_expr(
    ret_node: dict[str, Any],
    *,
    return_type: str,
    param_id_to_idx: dict[str, int],
    param_types: list[str],
    assigned_lhs: str,
) -> tuple[tuple[str, list[tuple[str, str, str]]] | None, list[int], set[str], set[str]]:
    """Strictly verify a pure Clang AST ternary clamp expression `x < lo ? ret_lo : (x > hi ? ret_hi : x)`
    or one-sided `x < lo ? ret_lo : x` / `x > hi ? ret_hi : x`:
      - Refuses non-ConditionalOperator expressions (e.g. `return x < -5;`, R14-M3)
      - Refuses ANY return-type or branch-arm narrowing conversion (R14-M2)
      - Uses Clang-evaluated exact integer constants (`010` == 8, R14-M4)
      - Verifies BOTH arms lie within each published bound (`x < 0 ? 99 : (x > 10 ? 10 : x)`
        NEVER publishes `<= 10`, R14-M1)."""
    if _ast_expr_has_lossy_cast(ret_node):
        return None, [], set(), set()
    expr, lossy = _ast_unwrap_safe(ret_node)
    if lossy or expr is None or expr.get("kind") != "ConditionalOperator":
        return None, [], set(), set()
    ch = expr.get("inner") or []
    if len(ch) != 3 or not all(isinstance(c, dict) for c in ch):
        return None, [], set(), set()

    def _parse_cmp_p_const(cnode: dict[str, Any]) -> tuple[int, str, int, str] | None:
        u, ls = _ast_unwrap_safe(cnode)
        if ls or u is None or u.get("kind") != "BinaryOperator":
            return None
        op = u.get("opcode")
        if op not in ("<", "<=", ">", ">="):
            return None
        bc = u.get("inner") or []
        if len(bc) != 2:
            return None
        # Check LHS=param, RHS=const (or flipped)
        pl = _ast_extract_param_ref(bc[0], param_id_to_idx)
        cr = _ast_eval_const_int(bc[1])
        if pl is not None and pl[1] == "" and cr is not None and not _ast_expr_has_lossy_cast(bc[0]) and not _ast_expr_has_lossy_cast(bc[1]):
            return pl[0], op, cr, pl[2]
        pr = _ast_extract_param_ref(bc[1], param_id_to_idx)
        cl = _ast_eval_const_int(bc[0])
        if pr is not None and pr[1] == "" and cl is not None and not _ast_expr_has_lossy_cast(bc[0]) and not _ast_expr_has_lossy_cast(bc[1]):
            return pr[0], _PRED_FLIP[op], cl, pr[2]
        return None

    c1 = _parse_cmp_p_const(ch[0])
    if c1 is None:
        return None, [], set(), set()
    pidx, op1, b1, ptype = c1
    # R14-M2: Return type MUST match the clamped parameter's exact integer type (no narrowing!)
    if ptype not in _C_EXACT_INT_TYPES or return_type != ptype:
        return None, [], set(), set()
    bounds = _C_INT_BOUNDS.get(return_type)
    if bounds is None:
        return None, [], set(), set()

    ret1 = _ast_eval_const_int(ch[1])
    if ret1 is None or _ast_expr_has_lossy_cast(ch[1]) or not (bounds[0] <= ret1 <= bounds[1]):
        return None, [], set(), set()

    int_lhs = {assigned_lhs}
    unsigned_lhs = {assigned_lhs} if return_type in _C_UNSIGNED_INT_TYPES else set()

    # Check if false branch is identical parameter `x` (one-sided clamp)
    fb_param = _ast_extract_param_ref(ch[2], param_id_to_idx)
    if fb_param is not None and fb_param[0] == pidx and fb_param[1] == "" and not _ast_expr_has_lossy_cast(ch[2]):
        atoms: list[tuple[str, str, str]] = []
        if op1 == "<" and ret1 >= b1:
            atoms.append((assigned_lhs, ">=", str(b1)))
        elif op1 == "<=" and ret1 >= b1:
            atoms.append((assigned_lhs, ">=", str(b1)))
        elif op1 == ">" and ret1 <= b1:
            atoms.append((assigned_lhs, "<=", str(b1)))
        elif op1 == ">=" and ret1 <= b1:
            atoms.append((assigned_lhs, "<=", str(b1)))
        if not atoms:
            return None, [], set(), set()
        return ("ATOM", atoms), [pidx], int_lhs, unsigned_lhs

    # Check if false branch is nested ConditionalOperator (two-sided clamp)
    fb_u, fb_lossy = _ast_unwrap_safe(ch[2])
    if fb_lossy or fb_u is None or fb_u.get("kind") != "ConditionalOperator":
        return None, [], set(), set()
    fch = fb_u.get("inner") or []
    if len(fch) != 3:
        return None, [], set(), set()
    c2 = _parse_cmp_p_const(fch[0])
    ret2 = _ast_eval_const_int(fch[1])
    fb2 = _ast_extract_param_ref(fch[2], param_id_to_idx)
    if (
        c2 is None
        or c2[0] != pidx
        or ret2 is None
        or _ast_expr_has_lossy_cast(fch[1])
        or not (bounds[0] <= ret2 <= bounds[1])
        or fb2 is None
        or fb2[0] != pidx
        or fb2[1] != ""
        or _ast_expr_has_lossy_cast(fch[2])
    ):
        return None, [], set(), set()
    _, op2, b2, _ = c2
    atoms = []
    if op1 in ("<", "<=") and op2 in (">", ">=") and b1 <= b2:
        # R14-M1: Lower bound >= b1 holds iff BOTH ret1 >= b1 AND ret2 >= b1;
        #         Upper bound <= b2 holds iff BOTH ret1 <= b2 AND ret2 <= b2!
        if ret1 >= b1 and ret2 >= b1:
            atoms.append((assigned_lhs, ">=", str(b1)))
        if ret1 <= b2 and ret2 <= b2:
            atoms.append((assigned_lhs, "<=", str(b2)))
    elif op1 in (">", ">=") and op2 in ("<", "<=") and b2 <= b1:
        if ret1 >= b2 and ret2 >= b2:
            atoms.append((assigned_lhs, ">=", str(b2)))
        if ret1 <= b1 and ret2 <= b1:
            atoms.append((assigned_lhs, "<=", str(b1)))
    if not atoms:
        return None, [], set(), set()
    kind = "ATOM" if len(atoms) == 1 else "AND"
    return (kind, atoms), [pidx], int_lhs, unsigned_lhs


def _fraction_to_exact_ieee(q: Fraction, prec_bits: int, emax: int) -> float:
    """Exact IEEE-754 round-to-nearest-even from an arbitrary-precision `Fraction` to binary32
    `(24, 127)` or binary64 `(53, 1023)` with ZERO intermediate binary64 double-rounding (R28-M2)."""
    if q == 0:
        return 0.0
    neg = q < 0
    if neg:
        q = -q
    num, den = q.numerator, q.denominator
    emin = 1 - emax
    k = num.bit_length() - den.bit_length()
    if (num << max(0, -k)) < (den << max(0, k)):
        k -= 1
    elif (num << max(0, -(k + 1))) >= (den << max(0, k + 1)):
        k += 1
    e_q = max(k, emin) - (prec_bits - 1)
    if e_q >= 0:
        scaled_num = num
        scaled_den = den << e_q
    else:
        scaled_num = num << (-e_q)
        scaled_den = den
    mant, rem = divmod(scaled_num, scaled_den)
    twice_rem = rem << 1
    if twice_rem > scaled_den or (twice_rem == scaled_den and (mant & 1)):
        mant += 1
    if mant == (1 << prec_bits):
        mant >>= 1
        e_q += 1
    val = math.inf if (e_q + (prec_bits - 1) > emax) else math.ldexp(float(mant), e_q)
    return -val if neg else val


def _parse_c_exact_rational(s: str) -> Fraction | None:
    """Parse a C/C++ decimal, octal, binary, hexadecimal integer, or decimal/hexadecimal
    floating-point literal into an exact `Fraction` without intermediate binary64 rounding
    (R28-M2/R29-L3/R30-L2). Enforces strict C++14/C23 digit-separator placement BEFORE stripping `'`."""
    raw = s.strip()
    if not raw:
        return None
    sgn = 1
    if raw[0] in ("+", "-"):
        if raw[0] == "-":
            sgn = -1
        raw = raw[1:].strip()
    if not raw:
        return None
    _D = r"[0-9](?:'?[0-9])*"
    _H = r"[0-9a-fA-F](?:'?[0-9a-fA-F])*"
    _ISUF = r"(?:[uU](?:ll|LL|[lL])?|(?:ll|LL|[lL])[uU]?)?"
    # 1. Hexadecimal floating-point literal: 0x[hex][.[hex]]p[+-]dec [fFlL]
    m_hex_f = re.fullmatch(
        rf"0[xX](?:({_H})(?:\.({_H})?)?|\.({_H}))[pP]([+-]?{_D})[fFlL]?", raw
    )
    if m_hex_f:
        int_p = (m_hex_f.group(1) or "").replace("'", "")
        frac_p = (m_hex_f.group(2) or m_hex_f.group(3) or "").replace("'", "")
        exp_s = m_hex_f.group(4).replace("'", "")
        val_i = int(int_p + frac_p, 16)
        exp2 = int(exp_s, 10) - 4 * len(frac_p)
        q = Fraction(val_i) * (Fraction(1 << exp2, 1) if exp2 >= 0 else Fraction(1, 1 << (-exp2)))
        return -q if sgn < 0 else q
    # 2. Hexadecimal integer literal: 0x[hex] [uUlL]* (never strip hex digit 'f'/'F'!)
    m_hex_i = re.fullmatch(rf"0[xX]({_H}){_ISUF}", raw)
    if m_hex_i:
        return Fraction(sgn * int(m_hex_i.group(1).replace("'", ""), 16))
    # 3. Binary integer literal: 0b[01]+ [uUlL]*
    m_bin_i = re.fullmatch(rf"0[bB]([01](?:'?[01])*){_ISUF}", raw)
    if m_bin_i:
        return Fraction(sgn * int(m_bin_i.group(1).replace("'", ""), 2))
    # 4. Decimal floating-point literal (requires '.' or 'e'/'E', valid digit-separator placement)
    m_dec_f = re.fullmatch(
        rf"(?:(?:{_D}\.(?:{_D})?|\.{_D})(?:[eE][+-]?{_D})?|{_D}[eE][+-]?{_D})[fFlL]?", raw
    )
    if m_dec_f:
        body = (raw[:-1] if raw[-1] in "fFlL" else raw).replace("'", "")
        try:
            q = Fraction(body)
            return -q if sgn < 0 else q
        except (ValueError, ZeroDivisionError):
            return None
    # 5. Octal integer literal: 0['][0-7]+ [uUlL]*
    m_oct_i = re.fullmatch(rf"0((?:'?[0-7])+){_ISUF}", raw)
    if m_oct_i:
        return Fraction(sgn * int(m_oct_i.group(1).replace("'", ""), 8))
    # 6. Decimal integer literal: 0 or [1-9]['0-9]* [uUlL]*
    m_dec_i = re.fullmatch(rf"(0|[1-9](?:'?[0-9])*){_ISUF}", raw)
    if m_dec_i:
        return Fraction(sgn * int(m_dec_i.group(1).replace("'", ""), 10))
    return None


def _canon_c_float_atom(val: str | float | int, c_type: str) -> str | None:
    """Canonicalize a C/C++ `float` or `double` comparison constant into exact target-rounded
    IEEE-754 binary64 hex (`__f64_<16hex>`) with ZERO double-rounding (R26-M7 / R28-M2)."""
    if c_type not in ("float", "double"):
        return None
    if isinstance(val, int) and not isinstance(val, bool):
        f = _fraction_to_exact_ieee(Fraction(val), 24, 127) if c_type == "float" else _fraction_to_exact_ieee(Fraction(val), 53, 1023)
    elif isinstance(val, str):
        q = _parse_c_exact_rational(val)
        if q is None:
            return None
        f = _fraction_to_exact_ieee(q, 24, 127) if c_type == "float" else _fraction_to_exact_ieee(q, 53, 1023)
    else:
        f = float(val)
        if math.isnan(f):
            return None
        if c_type == "float":
            try:
                f = struct.unpack("<f", struct.pack("<f", f))[0]
            except OverflowError:
                f = math.copysign(math.inf, f)
    if math.isnan(f):
        return None
    if f == 0.0:
        f = 0.0  # IEEE-754: -0.0 == +0.0
    bits = struct.unpack("<Q", struct.pack("<d", f))[0]
    return f"__f64_{bits:016x}"


def _ast_parse_pred_formula(
    expr_node: dict[str, Any],
    *,
    param_id_to_idx: dict[str, int],
    call_args_raw: list[str] | None,
    params: list[str],
) -> tuple[tuple[str, list[tuple[str, str, str]]] | None, list[int | None], set[int], set[str], set[str], set[str], bool, bool]:
    """Strictly parse a PURE Clang AST predicate expression into `(formula, proven_param_indices,
    int_lhs, unsigned_lhs, float_lhs, has_null_check, has_overflow_check)`.
    Whitelist-only AST traversal refuses:
      - ANY `CallExpr` (`touch(&x)`, R14-M8), comma operator `,`, assignment `=`, `++`/`--`, `&`
      - ANY free/global identifier (`referencedDecl.id not in param_id_to_idx`, R14-M13)
      - ANY lossy operand conversion inside a comparison (R14-M4/M5/M11)."""
    proven_pidxs: set[int] = set()
    int_lhs: set[str] = set()
    unsigned_lhs: set[str] = set()
    float_lhs: set[str] = set()
    has_null = False
    has_ovf = False

    def _inst_param(pidx: int, suffix: str) -> str:
        base = _norm_pred_atom_side(call_args_raw[pidx]) if (call_args_raw and pidx < len(call_args_raw)) else params[pidx]
        return base + suffix

    def _parse_side(snode: dict[str, Any]) -> tuple[str, bool, str | None, int | None] | None:
        """Returns `(rendered_text, is_const, resolved_type, param_idx_or_None)`."""
        nonlocal has_null, has_ovf
        if _ast_expr_has_lossy_cast(snode):
            return None
        if _ast_is_null_literal(snode):
            has_null = True
            return ("NULL", True, None, None)
        cval = _ast_eval_const_int(snode)
        if cval is None:
            u_c, lossy_c = _ast_unwrap_safe(snode)
            if not lossy_c and u_c is not None:
                cval = _ast_eval_const_int(u_c)
        if cval is not None:
            if abs(cval) >= 100_000_000:
                has_ovf = True
            return (str(cval), True, None, None)
        u, lossy = _ast_unwrap_safe(snode)
        if lossy or u is None:
            return None
        if u.get("kind") == "FloatingLiteral":
            val_s = str(u.get("value") or "")
            return (val_s, True, _ast_node_type_norm(u), None) if val_s else None
        if u.get("kind") == "UnaryOperator" and u.get("opcode") in ("-", "+"):
            ch = u.get("inner") or []
            if len(ch) == 1 and isinstance(ch[0], dict):
                iu, il = _ast_unwrap_safe(ch[0])
                if not il and iu and iu.get("kind") == "FloatingLiteral":
                    val_s = str(iu.get("value") or "")
                    if val_s:
                        return (("-" + val_s if u.get("opcode") == "-" else val_s), True, _ast_node_type_norm(iu), None)
        pref = _ast_extract_param_ref(snode, param_id_to_idx)
        if pref is not None:
            pidx, suffix, ptype = pref
            return (_inst_param(pidx, suffix), False, ptype, pidx)
        return None

    def _parse_atom(anode: dict[str, Any]) -> tuple[tuple[str, str, str], int | None] | None:
        u, lossy = _ast_unwrap_safe(anode)
        if lossy or u is None or u.get("kind") != "BinaryOperator":
            return None
        op = u.get("opcode")
        if op not in ("<", "<=", ">", ">=", "==", "!="):
            return None
        ch = u.get("inner") or []
        if len(ch) != 2 or not isinstance(ch[0], dict) or not isinstance(ch[1], dict):
            return None
        ls = _parse_side(ch[0])
        rs = _parse_side(ch[1])
        if ls is None or rs is None:
            return None
        l_txt, l_const, l_ty, l_pidx = ls
        r_txt, r_const, r_ty, r_pidx = rs
        # Anti-tautology: refuse `x == x` or `const op const`
        if l_txt == r_txt or (l_const and r_const):
            return None
        if l_pidx is not None:
            proven_pidxs.add(l_pidx)
        if r_pidx is not None:
            proven_pidxs.add(r_pidx)
        lhs_pidx = l_pidx
        if l_const and not r_const:
            l_txt, op, r_txt = r_txt, _PRED_FLIP[op], l_txt
            l_ty, r_ty = r_ty, l_ty
            lhs_pidx = r_pidx
        if l_ty in _C_EXACT_INT_TYPES and r_ty in ("float", "double") and (r_const or l_const):
            # R27-M6 / R28-M3: Exact integer parameter widened to float/double compared against float literal
            # (`int x; x == 1.0`, `x < 1.5` -> `x <= 1`, `x > 1.5` -> `x >= 2`, symmetric with Stage B!)
            q_r = _parse_c_exact_rational(r_txt)
            if q_r is None:
                return None
            rv_f = _fraction_to_exact_ieee(q_r, 24, 127) if r_ty == "float" else _fraction_to_exact_ieee(q_r, 53, 1023)
            if not math.isfinite(rv_f):
                return None
            int_lhs.add(l_txt)
            if l_ty in _C_UNSIGNED_INT_TYPES:
                unsigned_lhs.add(l_txt)
            if rv_f.is_integer():
                return ((l_txt, op, str(int(rv_f))), lhs_pidx)
            if op in ("<", "<="):
                return ((l_txt, "<=", str(math.floor(rv_f))), lhs_pidx)
            if op in (">", ">="):
                return ((l_txt, ">=", str(math.ceil(rv_f))), lhs_pidx)
            return None  # Integer x == 1.5 (unsat) or x != 1.5 (tautology)
        if l_ty in _C_EXACT_INT_TYPES:
            int_lhs.add(l_txt)
        if l_ty in _C_UNSIGNED_INT_TYPES:
            unsigned_lhs.add(l_txt)
        if l_ty in _C_FLOAT_TYPES or r_ty in _C_FLOAT_TYPES:
            float_lhs.add(l_txt)
            cmp_qt = _ast_node_type_norm(ch[0])
            # R27-M5 / R28-M2: Zero-double-rounding canonical float constant at literal precision or comparison type
            canon_ty = r_ty if r_ty in ("float", "double") else cmp_qt
            if canon_ty in ("float", "double") and (r_const or l_const):
                cf = _canon_c_float_atom(r_txt, canon_ty)
                if cf is not None:
                    r_txt = cf
        return ((l_txt, op, r_txt), lhs_pidx)

    def _collect_conn(n: dict[str, Any], target_op: str | None) -> tuple[str | None, list[tuple[str, str, str]], list[int | None]] | None:
        u, lossy = _ast_unwrap_safe(n)
        if lossy or u is None:
            return None
        if u.get("kind") == "BinaryOperator" and u.get("opcode") in ("&&", "||"):
            op = u["opcode"]
            if target_op is not None and op != target_op:
                return None  # Refuse mixed ungrouped && and ||
            ch = u.get("inner") or []
            if len(ch) != 2 or not isinstance(ch[0], dict) or not isinstance(ch[1], dict):
                return None
            left = _collect_conn(ch[0], op)
            right = _collect_conn(ch[1], op)
            if left is None or right is None:
                return None
            return (op, left[1] + right[1], left[2] + right[2])
        atom_res = _parse_atom(u)
        if atom_res is None:
            return None
        return (target_op, [atom_res[0]], [atom_res[1]])

    # Unwrap top-level boolean conversion ONLY if expr returns int/bool comparison
    # R15-L2: In C++, comparison operators have type `bool` and `int`-returning helpers wrap them
    # in a value-preserving `ImplicitCastExpr(IntegralCast)` from `bool`/`_Bool` -> exact integer!
    top_u = expr_node
    while isinstance(top_u, dict) and top_u.get("kind") in ("ParenExpr", "ImplicitCastExpr"):
        if top_u.get("kind") == "ParenExpr":
            ci = top_u.get("inner") or []
            top_u = ci[0] if len(ci) == 1 else None
            continue
        ck = top_u.get("castKind") or ""
        ci = top_u.get("inner") or []
        inner0 = ci[0] if len(ci) == 1 and isinstance(ci[0], dict) else None
        if ck in ("NoOp", "LValueToRValue", "IntegralToBoolean"):
            top_u = inner0
            continue
        if (
            ck == "IntegralCast"
            and inner0 is not None
            and _ast_node_type_norm(inner0) in ("bool", "_Bool")
            and _ast_node_type_norm(top_u) in _C_EXACT_INT_TYPES
        ):
            top_u = inner0
            continue
        return None, [], set(), set(), set(), set(), False, False

    if not isinstance(top_u, dict):
        return None, [], set(), set(), set(), set(), False, False
    res = _collect_conn(top_u, None)
    if res is None or not res[1]:
        return None, [], set(), set(), set(), set(), False, False
    op_used, atoms, atom_pidxs = res
    kind = "ATOM" if (op_used is None and len(atoms) == 1) else ("AND" if op_used == "&&" else "OR")
    return (kind, atoms), atom_pidxs, proven_pidxs, int_lhs, unsigned_lhs, float_lhs, has_null, has_ovf


def _split_raw_call_args(arg_str: str) -> list[str]:
    if not arg_str.strip():
        return []
    p_depth = b_depth = c_depth = 0
    start = 0
    parts: list[str] = []
    for idx, ch in enumerate(arg_str):
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
        elif ch == "[":
            b_depth += 1
        elif ch == "]":
            b_depth = max(0, b_depth - 1)
        elif ch == "{":
            c_depth += 1
        elif ch == "}":
            c_depth = max(0, c_depth - 1)
        elif ch == "," and p_depth == 0 and b_depth == 0 and c_depth == 0:
            parts.append(arg_str[start:idx].strip())
            start = idx + 1
    parts.append(arg_str[start:].strip())
    return parts


def _classify_helper_body(
    helper_name: str,
    funcs: dict[str, dict[str, Any]],
    *,
    ambiguous_names: set[str] | None = None,
    std_memset_ids: set[str] | None = None,
    required_role: str,
    expected_polarity: str | None = None,
    required_param_indices: frozenset[int] | None = None,
    call_arity: int | None = None,
    call_args_raw: list[str] | None = None,
    assigned_lhs: str | None = None,
    depth: int = 0,
    visiting: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Verify helper body semantics STRICTLY from resolved Clang AST JSON nodes (R14-M1..M14).
    Where resolved AST information is unavailable or outside the verified pure subset, report NO PROOF."""
    if ambiguous_names and helper_name in ambiguous_names:
        return {
            "helper": helper_name,
            "status": "AMBIGUOUS_OVERLOADED_HELPER",
            "guard_proven": False,
            "reason": "multiple definitions/overloads exist for helper name; declining proof (R12-M3/R13-M1)",
        }
    if helper_name not in funcs:
        return {
            "helper": helper_name,
            "status": "UNRESOLVED_HELPER_GUARD",
            "guard_proven": False,
            "reason": "helper function body is not defined in this translation unit (fail-closed: never trust name)",
        }
    if helper_name in visiting:
        return {
            "helper": helper_name,
            "status": "RECURSIVE_HELPER_UNPROVEN",
            "guard_proven": False,
            "reason": "cyclic helper recursion cannot be boundedly inlined",
        }
    if depth >= MAX_INLINE_DEPTH:
        return {
            "helper": helper_name,
            "status": "INLINE_DEPTH_EXCEEDED",
            "guard_proven": False,
            "reason": f"helper call chain exceeds max inline depth {MAX_INLINE_DEPTH}",
        }

    fn = funcs[helper_name]
    if fn.get("interposable_linkage"):
        return {
            "helper": helper_name,
            "status": "INTERPOSABLE_HELPER_LINKAGE",
            "guard_proven": False,
            "reason": "helper has weak/alias/ifunc or external-inline linkage replaceable at link time (SEC-P18-M4)",
        }
    params = fn.get("params") or []
    param_ids = fn.get("param_ids") or []
    param_types = fn.get("param_types") or []
    comp_ast = fn.get("compound_ast")
    if call_arity is not None and len(params) != call_arity:
        return {
            "helper": helper_name,
            "status": "GUARD_BYPASSED_NOOP_HELPER",
            "guard_proven": False,
            "reason": f"helper arity mismatch: defined with {len(params)} params, called with {call_arity} (R11-M1)",
        }
    req_idx_list: list[int] | None = None
    if required_param_indices is not None:
        req_idx_list = [i for i in sorted(required_param_indices) if 0 <= i < len(params)]
        if not req_idx_list:
            return {
                "helper": helper_name,
                "status": "GUARD_BYPASSED_NOOP_HELPER",
                "guard_proven": False,
                "reason": "call argument matching sink does not bind to a defined formal parameter (R11-M1)",
            }

    if required_role == "conditional_guard_step":
        return {
            "helper": helper_name,
            "status": "GUARD_BYPASSED_NOOP_HELPER",
            "guard_proven": False,
            "reason": "non-dominating conditional step does not prevent sink execution on false branch (R4-M2)",
        }

    # R14: Require resolved Clang AST `CompoundStmt` + `ParmVarDecl` IDs — NEVER guess from regex!
    if not isinstance(comp_ast, dict) or len(param_ids) != len(params):
        return {
            "helper": helper_name,
            "status": "GUARD_BYPASSED_NOOP_HELPER",
            "guard_proven": False,
            "reason": "resolved Clang AST for helper body unavailable; declining proof (fail-closed)",
        }
    param_id_to_idx = {pid: idx for idx, pid in enumerate(param_ids) if pid}
    stmts_ast = [s for s in (comp_ast.get("inner") or []) if isinstance(s, dict)]
    if len(stmts_ast) != 1:
        return {
            "helper": helper_name,
            "status": "GUARD_BYPASSED_NOOP_HELPER",
            "guard_proven": False,
            "reason": "helper body must be a single resolved AST statement (no multi-statement mutations/overwrites)",
        }
    st0 = stmts_ast[0]

    # 1) Pre-sink state reset (`p->field = 0;` or standard `memset(p, 0, sizeof(*p));`) — R13-M7..M9 / R14-M14
    if required_role == "pre_sink_state_call":
        proven_idx: list[int] = []
        param_field_resets: list[list[Any]] = []
        param_memset_whole: list[int] = []
        if st0.get("kind") == "BinaryOperator" and st0.get("opcode") == "=":
            ch = st0.get("inner") or []
            if len(ch) == 2 and isinstance(ch[0], dict) and isinstance(ch[1], dict):
                lhs_m, rhs_e = ch[0], ch[1]
                if (
                    lhs_m.get("kind") == "MemberExpr"
                    and lhs_m.get("isArrow") is True
                    and not _ast_type_is_volatile(lhs_m)
                    and _ast_eval_const_int(rhs_e) == 0
                    and not _ast_expr_has_lossy_cast(rhs_e)
                ):
                    mch = lhs_m.get("inner") or []
                    base_ref = _ast_extract_param_ref(mch[0], param_id_to_idx) if len(mch) == 1 else None
                    fld = str(lhs_m.get("name") or "")
                    if base_ref is not None and base_ref[1] == "" and fld:
                        pidx = base_ref[0]
                        if req_idx_list is None or pidx in req_idx_list:
                            proven_idx.append(pidx)
                            param_field_resets.append([pidx, fld])
        elif st0.get("kind") == "CallExpr":
            # R14-M14 / R19-M3: `memset` MUST resolve directly to standard `FunctionDecl` in `std_memset_ids`
            # OR to the compiler's own fortified `__builtin___memset_chk` emitted by real `<string.h>` (with
            # unpoisoned `std_memset_ids`) — NEVER a user stub or function-pointer parameter!
            is_dir, cname, cid = _ast_resolve_direct_callee(st0)
            st0_in = st0.get("inner") or []
            args_ast = st0_in[1:]
            is_std_memset_call = (
                is_dir
                and cname == "memset"
                and bool(cid)
                and std_memset_ids is not None
                and cid in std_memset_ids
                and len(args_ast) == 3
            )
            is_fortified_memset_call = False
            if (not is_std_memset_call) and len(args_ast) == 4 and std_memset_ids:
                c0 = st0_in[0] if st0_in and isinstance(st0_in[0], dict) else None
                while isinstance(c0, dict) and c0.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                    ci0 = c0.get("inner") or []
                    c0 = ci0[0] if len(ci0) == 1 and isinstance(ci0[0], dict) else None
                if isinstance(c0, dict) and c0.get("kind") == "DeclRefExpr":
                    rdec = c0.get("referencedDecl") or {}
                    if rdec.get("name") == "__builtin___memset_chk":
                        is_fortified_memset_call = True
            if (is_std_memset_call or is_fortified_memset_call) and all(isinstance(a, dict) for a in args_ast):
                # arg0: param pointer (implicit `T* -> void*` BitCast allowed ONLY on direct param pointer)
                a0_u = args_ast[0]
                while isinstance(a0_u, dict) and a0_u.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                    if a0_u.get("kind") == "ImplicitCastExpr" and (a0_u.get("castKind") or "") not in (
                        "BitCast", "LValueToRValue", "NoOp"
                    ):
                        a0_u = None
                        break
                    ci = a0_u.get("inner") or []
                    a0_u = ci[0] if len(ci) == 1 else None
                a0_ref = _ast_extract_param_ref(a0_u, param_id_to_idx) if isinstance(a0_u, dict) else None
                a1_val = _ast_eval_const_int(args_ast[1])
                a2_u, _ = _ast_unwrap_safe(args_ast[2])
                a2_ok = False
                if (
                    a0_ref is not None
                    and a0_ref[1] == ""
                    and a1_val == 0
                    and isinstance(a2_u, dict)
                    and a2_u.get("kind") == "UnaryExprOrTypeTraitExpr"
                    and a2_u.get("name") == "sizeof"
                ):
                    sz_in = a2_u.get("inner") or []
                    if len(sz_in) == 1 and isinstance(sz_in[0], dict):
                        deref_u, _ = _ast_unwrap_safe(sz_in[0])
                        if isinstance(deref_u, dict) and deref_u.get("kind") == "UnaryOperator" and deref_u.get("opcode") == "*":
                            dch = deref_u.get("inner") or []
                            dref = _ast_extract_param_ref(dch[0], param_id_to_idx) if len(dch) == 1 else None
                            if dref is not None and dref[0] == a0_ref[0] and dref[1] == "":
                                a2_ok = True
                if a2_ok and a0_ref is not None:
                    pidx = a0_ref[0]
                    if req_idx_list is None or pidx in req_idx_list:
                        proven_idx.append(pidx)
                        param_memset_whole.append(pidx)
        if proven_idx:
            return {
                "helper": helper_name,
                "status": "GUARD_PROVEN_BY_INLINED_HELPER",
                "guard_proven": True,
                "guard_kind": "state_reset_invariant",
                "proven_param_indices": sorted(set(proven_idx)),
                "used_param_indices": sorted(set(proven_idx)),
                "helper_traits": {
                    "has_comparison": False,
                    "has_null_check": False,
                    "has_overflow_check": False,
                    "param_field_resets": param_field_resets,
                    "param_memset_whole": sorted(set(param_memset_whole)),
                    "safe_formula": None,
                    "int_lhs_paths": [],
                    "unsigned_lhs_paths": [],
                    "float_lhs_paths": [],
                },
                "from_clang_ast": True,
            }
        return {
            "helper": helper_name,
            "status": "GUARD_BYPASSED_NOOP_HELPER",
            "guard_proven": False,
            "reason": "standalone pre-sink helper is not a verified single-statement AST state reset on bound param (R13-M7..M9/R14-M14)",
        }

    # 2) All guard / clamp helpers MUST be a single `ReturnStmt`!
    if st0.get("kind") != "ReturnStmt" or len(st0.get("inner") or []) != 1 or not isinstance(st0["inner"][0], dict):
        return {
            "helper": helper_name,
            "status": "GUARD_BYPASSED_NOOP_HELPER",
            "guard_proven": False,
            "reason": "helper body is not a single pure ReturnStmt (R13-M2/R14-M8)",
        }
    ret_expr = st0["inner"][0]

    # 3) Assigned clamp helper (`d = clamp(d);`) — ONLY verified AST ConditionalOperator clamp or delegated clamp (R14-M1..M4)
    if required_role == "assigned_clamp_or_check_call":
        if assigned_lhs:
            clamp_form, clamp_pidxs, int_lhs, unsigned_lhs = _ast_parse_clamp_expr(
                ret_expr,
                return_type=str(fn.get("return_type") or ""),
                param_id_to_idx=param_id_to_idx,
                param_types=param_types,
                assigned_lhs=assigned_lhs,
            )
            if clamp_form is not None:
                return {
                    "helper": helper_name,
                    "status": "GUARD_PROVEN_BY_INLINED_HELPER",
                    "guard_proven": True,
                    "guard_kind": "bounds_or_predicate_guard",
                    "proven_param_indices": clamp_pidxs,
                    "helper_traits": {
                        "has_comparison": True,
                        "has_null_check": False,
                        "has_overflow_check": False,
                        "param_field_resets": [],
                        "param_memset_whole": [],
                        "safe_formula": [clamp_form[0], [list(a) for a in clamp_form[1]]],
                        "int_lhs_paths": sorted(int_lhs),
                        "unsigned_lhs_paths": sorted(unsigned_lhs),
                        "float_lhs_paths": [],
                    },
                    "from_clang_ast": True,
                }
        # Allow direct lossless delegation to another verified clamp helper
        u_ret, lossy_ret = _ast_unwrap_safe(ret_expr)
        if not lossy_ret and isinstance(u_ret, dict) and u_ret.get("kind") == "CallExpr":
            is_dir, callee, cid = _ast_resolve_direct_callee(u_ret)
            sub_args_ast = (u_ret.get("inner") or [])[1:]
            if (
                is_dir
                and callee
                and callee != helper_name
                and callee in funcs
                and cid in (funcs[callee].get("ast_decl_ids") or set())
                and all(isinstance(a, dict) and not _ast_expr_has_lossy_cast(a) for a in sub_args_ast)
                and str(fn.get("return_type") or "") == str(funcs[callee].get("return_type") or "")
            ):
                sub = _classify_helper_body(
                    callee,
                    funcs,
                    ambiguous_names=ambiguous_names,
                    std_memset_ids=std_memset_ids,
                    required_role=required_role,
                    expected_polarity=expected_polarity,
                    required_param_indices=None,
                    call_arity=len(sub_args_ast),
                    call_args_raw=None,
                    assigned_lhs=assigned_lhs,
                    depth=depth + 1,
                    visiting=visiting | {helper_name},
                )
                if sub.get("guard_proven"):
                    return {
                        "helper": helper_name,
                        "status": "GUARD_PROVEN_BY_INLINED_HELPER",
                        "guard_proven": True,
                        "guard_kind": f"delegated:{sub.get('guard_kind')}",
                        "delegated_to": callee,
                        "proven_param_indices": list(range(len(params))),
                        "helper_traits": sub["helper_traits"],
                        "from_clang_ast": True,
                    }
        return {
            "helper": helper_name,
            "status": "GUARD_BYPASSED_NOOP_HELPER",
            "guard_proven": False,
            "reason": "assigned helper is not a verified lossless ternary clamp (predicates cannot be assumed via assignment — R14-M1..M4)",
        }

    # 4) Pure AST predicate guard (`early_exit_guard_call` / `enclosing_if_guard_call`) — R14-M4..M13
    parsed_form, atom_pidxs, proven_pidxs, int_lhs, unsigned_lhs, float_lhs, has_null, has_ovf = _ast_parse_pred_formula(
        ret_expr,
        param_id_to_idx=param_id_to_idx,
        call_args_raw=call_args_raw,
        params=params,
    )
    if parsed_form is not None:
        # Must actually test at least one sink-bound parameter!
        eff_proven = sorted(proven_pidxs & set(req_idx_list)) if req_idx_list is not None else sorted(proven_pidxs)
        if not eff_proven:
            return {
                "helper": helper_name,
                "status": "GUARD_BYPASSED_NOOP_HELPER",
                "guard_proven": False,
                "reason": "helper predicate does not constrain the sink-bound formal parameter (R11-M1/R12-M1)",
            }
        # R14-M6: Refusing floating-point relational negation (`if (ok(d)) return;` where `ok` compares float/double -> NaN reaches sink!)
        if expected_polarity == "reject_true" and float_lhs:
            return {
                "helper": helper_name,
                "status": "GUARD_BYPASSED_NOOP_HELPER",
                "guard_proven": False,
                "reason": "floating-point relational negation admits NaN (non-total IEEE-754 order — R14-M6)",
            }
        # R2-M3 / R12-M2: Reject inverted guard polarity (`if (!is_bad(d)) return;` or `if (ok_range(d)) return;`!)
        p_kind, p_atoms = parsed_form
        if expected_polarity == "accept_true":
            has_eq_null = any(op == "==" and rhs == "NULL" for _, op, rhs in p_atoms)
            has_oob_or = (
                p_kind == "OR"
                and any(op in ("<", "<=") and rhs == "0" for _, op, rhs in p_atoms)
                and any(op in (">", ">=") for _, op, _ in p_atoms)
            )
            only_gt_const = (
                p_kind == "ATOM"
                and p_atoms[0][1] in (">", ">=")
                and p_atoms[0][2] not in ("0", "NULL")
                and _parse_c_int_literal(p_atoms[0][2]) is not None
                and (_parse_c_int_literal(p_atoms[0][2]) or 0) > 0
            )
            if has_eq_null or has_oob_or or only_gt_const:
                return {
                    "helper": helper_name,
                    "status": "GUARD_BYPASSED_NOOP_HELPER",
                    "guard_proven": False,
                    "reason": f"helper polarity ({parsed_form!r}) conflicts with caller's accept-on-true branch (M3/R12-M2)",
                }
        elif expected_polarity == "reject_true":
            has_ne_null = any(op == "!=" and rhs == "NULL" for _, op, rhs in p_atoms)
            has_inb_and = (
                p_kind == "AND"
                and any(op in (">=", ">") and rhs == "0" for _, op, rhs in p_atoms)
                and any(op in ("<", "<=") for _, op, _ in p_atoms)
            )
            only_lt_pos = (
                p_kind == "ATOM"
                and p_atoms[0][1] in ("<", "<=")
                and (_parse_c_int_literal(p_atoms[0][2]) or 0) > 0
            )
            if has_ne_null or has_inb_and or only_lt_pos:
                return {
                    "helper": helper_name,
                    "status": "GUARD_BYPASSED_NOOP_HELPER",
                    "guard_proven": False,
                    "reason": f"helper polarity ({parsed_form!r}) conflicts with caller's reject-on-true branch (M3/R12-M2)",
                }
        safe_form = _negate_pred_formula(parsed_form) if expected_polarity == "reject_true" else parsed_form
        return {
            "helper": helper_name,
            "status": "GUARD_PROVEN_BY_INLINED_HELPER",
            "guard_proven": True,
            "guard_kind": "overflow_and_bounds_check" if has_ovf else "bounds_or_predicate_guard",
            "proven_param_indices": eff_proven,
            "used_param_indices": sorted(proven_pidxs),
            "helper_traits": {
                "has_comparison": True,
                "has_null_check": has_null,
                "has_overflow_check": has_ovf,
                "param_field_resets": [],
                "param_memset_whole": [],
                "safe_formula": [safe_form[0], [list(a) for a in safe_form[1]]],
                "safe_formula_pidxs": list(atom_pidxs),
                "int_lhs_paths": sorted(int_lhs),
                "unsigned_lhs_paths": sorted(unsigned_lhs),
                "float_lhs_paths": sorted(float_lhs),
            },
            "from_clang_ast": True,
        }

    # 5) Pure AST single-call delegation (`return [!]callee(args);`) with full inner conversion & scope check (R12-M2/R14-M10/M13)
    deleg_node = ret_expr
    is_neg_wrap = False
    while isinstance(deleg_node, dict):
        k = deleg_node.get("kind")
        if k == "ParenExpr":
            ci = deleg_node.get("inner") or []
            deleg_node = ci[0] if len(ci) == 1 else None
            continue
        if k == "ImplicitCastExpr" and (deleg_node.get("castKind") or "") in ("NoOp", "LValueToRValue", "IntegralToBoolean"):
            ci = deleg_node.get("inner") or []
            deleg_node = ci[0] if len(ci) == 1 else None
            continue
        if k == "UnaryOperator" and deleg_node.get("opcode") == "!":
            is_neg_wrap = not is_neg_wrap
            ci = deleg_node.get("inner") or []
            deleg_node = ci[0] if len(ci) == 1 else None
            continue
        break

    if isinstance(deleg_node, dict) and deleg_node.get("kind") == "CallExpr":
        is_dir, callee, cid = _ast_resolve_direct_callee(deleg_node)
        sub_args_ast = (deleg_node.get("inner") or [])[1:]
        if (
            is_dir
            and callee
            and callee != helper_name
            and callee in funcs
            and cid in (funcs[callee].get("ast_decl_ids") or set())
        ):
            # R14-M10: Refuse delegation if ANY inner argument undergoes a lossy implicit conversion!
            if any(not isinstance(a, dict) or _ast_expr_has_lossy_cast(a) for a in sub_args_ast):
                return {
                    "helper": helper_name,
                    "status": "GUARD_BYPASSED_NOOP_HELPER",
                    "guard_proven": False,
                    "reason": "delegated call applies lossy implicit argument conversion (R14-M10)",
                }
            sub_inst_args: list[str] = []
            param_to_outer_idx: dict[int, int] = {}
            all_param_to_outer_idx: dict[int, int] = {}
            matched_sub: list[int] = []
            all_args_resolved = True
            for si, a_node in enumerate(sub_args_ast):
                pref = _ast_extract_param_ref(a_node, param_id_to_idx)
                if pref is not None:
                    outer_pidx, suffix, _ = pref
                    base_arg = (
                        _norm_pred_atom_side(call_args_raw[outer_pidx])
                        if (call_args_raw and outer_pidx < len(call_args_raw))
                        else params[outer_pidx]
                    )
                    sub_inst_args.append(base_arg + suffix)
                    # R29-M1: Always track EVERY inner-to-outer parameter mapping (even for swapped/secondary args!)
                    all_param_to_outer_idx[si] = outer_pidx
                    if req_idx_list is not None and outer_pidx in req_idx_list and suffix == "":
                        matched_sub.append(si)
                        param_to_outer_idx[si] = outer_pidx
                else:
                    cval = _ast_eval_const_int(a_node)
                    if cval is not None:
                        sub_inst_args.append(str(cval))
                    elif _ast_is_null_literal(a_node):
                        sub_inst_args.append("NULL")
                    else:
                        all_args_resolved = False
                        break
            if all_args_resolved and (req_idx_list is None or matched_sub):
                sub_pol = expected_polarity
                if is_neg_wrap and expected_polarity in ("accept_true", "reject_true"):
                    sub_pol = "reject_true" if expected_polarity == "accept_true" else "accept_true"
                sub = _classify_helper_body(
                    callee,
                    funcs,
                    ambiguous_names=ambiguous_names,
                    std_memset_ids=std_memset_ids,
                    required_role=required_role,
                    expected_polarity=sub_pol,
                    required_param_indices=frozenset(matched_sub) if req_idx_list is not None else None,
                    call_arity=len(sub_args_ast),
                    call_args_raw=sub_inst_args,
                    assigned_lhs=assigned_lhs,
                    depth=depth + 1,
                    visiting=visiting | {helper_name},
                )
                if sub.get("guard_proven"):
                    outer_proven = (
                        sorted({param_to_outer_idx[si] for si in (sub.get("proven_param_indices") or []) if si in param_to_outer_idx})
                        if req_idx_list is not None
                        else list(range(len(params)))
                    )
                    if req_idx_list is None or outer_proven:
                        # R29-M1: Remap delegated `safe_formula_pidxs` from inner callee parameter indices
                        # to outer wrapper parameter indices so swapped-arg wrappers bind exact decl IDs!
                        remapped_traits = dict(sub["helper_traits"])
                        sub_pidxs = remapped_traits.get("safe_formula_pidxs")
                        if isinstance(sub_pidxs, list):
                            remapped_traits["safe_formula_pidxs"] = [
                                all_param_to_outer_idx.get(pi) if isinstance(pi, int) else None
                                for pi in sub_pidxs
                            ]
                        sub_used = sub.get("used_param_indices")
                        outer_used = (
                            sorted({all_param_to_outer_idx[si] for si in sub_used if si in all_param_to_outer_idx})
                            if isinstance(sub_used, list)
                            else outer_proven
                        )
                        return {
                            "helper": helper_name,
                            "status": "GUARD_PROVEN_BY_INLINED_HELPER",
                            "guard_proven": True,
                            "guard_kind": f"delegated:{sub.get('guard_kind')}",
                            "delegated_to": callee,
                            "proven_param_indices": outer_proven,
                            "used_param_indices": outer_used,
                            "helper_traits": remapped_traits,
                            "from_clang_ast": True,
                        }

    return {
        "helper": helper_name,
        "status": "GUARD_BYPASSED_NOOP_HELPER",
        "guard_proven": False,
        "reason": "helper body lacks verifiable pure AST bounds predicate, lossless clamp, or unconditional state reset",
    }


def _find_matching_paren_c(text: str, open_idx: int, *, is_cpp: bool = False) -> int:
    """Find closing `)` matching `text[open_idx] == '('` while skipping C/C++ strings, char literals,
    C++ raw strings, and comments so quoted parentheses like `FOO(\")\")` never truncate spans (R15-M12)."""
    n = len(text)
    if open_idx < 0 or open_idx >= n or text[open_idx] != "(":
        return -1
    depth = 0
    i = open_idx
    while i < n:
        ch = text[i]
        if is_cpp and ch in ("R", "u", "U", "L"):
            raw_m = _match_cpp_raw_string_open(text, i)
            if raw_m is not None:
                c_start, sentinel = raw_m
                ep = text.find(sentinel, c_start)
                i = (ep + len(sentinel)) if ep >= 0 else n
                continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i + 2)
            i = (nl + 1) if nl >= 0 else n
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            ep = text.find("*/", i + 2)
            i = (ep + 2) if ep >= 0 else n
            continue
        if ch in ('"', "'"):
            q = ch
            i += 1
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _find_matching_paren(text: str, open_idx: int) -> int:
    """Return index of `)` matching `text[open_idx] == '('`, or -1 if unbalanced."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "(":
        return -1
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _strip_outer_parens(expr: str) -> str:
    a = expr.strip()
    while a.startswith("(") and a.endswith(")"):
        if _find_matching_paren(a, 0) == len(a) - 1:
            a = a[1:-1].strip()
        else:
            break
    return a


def _normalize_c_access_path(expr: str) -> str | None:
    """Parse an atomic C variable or member-access path (e.g. `d`, `(d)`, `a.x`, `(a)->x.y`),
    rejecting compound expressions (`d - d`, `a.x + 1`, `arr[i]`, `*p`) (R9-M1/R10-M1)."""
    s = _strip_outer_parens(expr)
    if not s:
        return None
    # Allow balanced parens around a prefix base, e.g. `(a).x` -> `a.x`
    parts: list[str] = []
    i = 0
    n = len(s)
    # Parse base identifier (optionally parenthesized)
    if s[i] == "(":
        end_p = _find_matching_paren(s, i)
        if end_p < 0:
            return None
        base_norm = _normalize_c_access_path(s[i + 1 : end_p])
        if base_norm is None:
            return None
        parts.append(base_norm)
        i = end_p + 1
    else:
        m_id = re.match(r"(?:(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)+|::)?[A-Za-z_][A-Za-z0-9_]*", s[i:])
        if not m_id:
            return None
        ident = m_id.group(0)
        bare_ident = ident.rsplit("::", 1)[-1]
        if bare_ident in _C_KEYWORDS:
            return None
        parts.append(ident)
        i += m_id.end()
    while i < n:
        while i < n and s[i].isspace():
            i += 1
        if i >= n:
            break
        if s.startswith("->", i):
            op = "->"
            i += 2
        elif s[i] == ".":
            op = "."
            i += 1
        else:
            return None
        while i < n and s[i].isspace():
            i += 1
        m_fld = re.match(r"[A-Za-z_][A-Za-z0-9_]*", s[i:])
        if not m_fld:
            return None
        fld = m_fld.group(0)
        if fld in _C_KEYWORDS:
            return None
        parts.append(op + fld)
        i += m_fld.end()
    return "".join(parts)


def _extract_positional_arg_paths(arg_str: str) -> list[str | None]:
    """Return positional list of normalized atomic variable/member paths (or None for non-plain args) (R11-M1)."""
    if not arg_str.strip():
        return []
    p_depth = b_depth = c_depth = 0
    start = 0
    parts: list[str] = []
    for idx, ch in enumerate(arg_str):
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
        elif ch == "[":
            b_depth += 1
        elif ch == "]":
            b_depth = max(0, b_depth - 1)
        elif ch == "{":
            c_depth += 1
        elif ch == "}":
            c_depth = max(0, c_depth - 1)
        elif ch == "," and p_depth == 0 and b_depth == 0 and c_depth == 0:
            parts.append(arg_str[start:idx])
            start = idx + 1
    parts.append(arg_str[start:])
    return [_normalize_c_access_path(raw_arg) for raw_arg in parts]


def _extract_plain_arg_paths(arg_str: str) -> set[str]:
    """Extract ONLY atomic unmodified variable / full member-access paths from a balanced call argument list (R9-M1/R10-M1)."""
    return {p for p in _extract_positional_arg_paths(arg_str) if p is not None}


def _extract_sink_access_paths(sink_stmt: str) -> set[str]:
    """Extract maximal atomic C variable & member-access paths referenced by `sink_stmt` (R10-M1).
    Does NOT split `a.y` into bare `a` and `y`, so guarding `a.x` never falsely matches `a.y`."""
    clean = _strip_c_comments_and_strings(sink_stmt)
    out: set[str] = set()
    # Match optional outer parens around (optionally C++ scope-qualified) base followed by `.field` / `->field`
    chain_re = re.compile(
        r"(?:\(\s*)*((?:(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)+|::)?[A-Za-z_][A-Za-z0-9_]*)(?:\s*\))*((?:\s*(?:->|\.)\s*[A-Za-z_][A-Za-z0-9_]*)*)"
    )
    for m in chain_re.finditer(clean):
        base = m.group(1)
        if base.rsplit("::", 1)[-1] in _C_KEYWORDS:
            continue
        tail = m.group(2)
        # Skip bare callee identifiers like `note(...)` (member calls still keep path if any)
        after = clean[m.end() :].lstrip()
        if not tail and after.startswith("("):
            continue
        path = base + re.sub(r"\s+", "", tail)
        out.add(path)
    return out


def _guarded_paths_matching_sink(call_paths: set[str], sink_paths: set[str]) -> set[str]:
    """Return guarded paths `g` from `call_paths` that soundly cover at least one path `s` in `sink_paths` (R10-M1):
    exact path match (`a.x` == `a.x`, `d` == `d`) OR guarding whole object/pointer covering its field (`c` -> `c->state`, `b` -> `b->ops`).
    Sibling fields (`a.x` vs `a.y`) and child->parent (`a.x` vs `a`) NEVER match."""
    matched: set[str] = set()
    for g in call_paths:
        for s in sink_paths:
            if s == g or s.startswith(g + ".") or s.startswith(g + "->"):
                matched.add(g)
                break
    return matched


def _path_root(path: str) -> str:
    return re.split(r"(?:->|\.)", path, maxsplit=1)[0]


def _path_prefixes(path: str) -> list[str]:
    segs = re.split(r"(->|\.)", path)
    out = [segs[0]]
    cur = segs[0]
    for i in range(1, len(segs) - 1, 2):
        cur = cur + segs[i] + segs[i + 1]
        out.append(cur)
    return out


def _path_lvalue_regex(path: str, *, exclude_scoped: bool = False) -> str:
    """Build a regex matching `path` with optional parens around base/full path and whitespace around `.` / `->`.
    When `exclude_scoped=True` (R30-M2: local variable shadowed by a global), `::d` / `ns::d` NEVER matches local `d`."""
    segs = re.split(r"(->|\.)", path)
    base_seg = segs[0]
    if base_seg.startswith("::"):
        base_re = rf"(?<![A-Za-z0-9_]){re.escape(base_seg)}\b"
    elif exclude_scoped and "::" not in base_seg:
        base_re = rf"(?<!::)\b{re.escape(base_seg)}\b"
    else:
        base_re = rf"\b{re.escape(base_seg)}\b"
    expr = rf"(?:\(\s*)*{base_re}(?:\s*\))*"
    for i in range(1, len(segs) - 1, 2):
        expr += rf"\s*{re.escape(segs[i])}\s*{re.escape(segs[i + 1])}(?:\s*\))*"
    return expr


_C_DECL_TYPE_PREFIX_RE = (
    r"(?:const|volatile|register|static|auto|unsigned|signed|short|long|"
    r"int|char|size_t|ssize_t|ptrdiff_t|intptr_t|uintptr_t|uint\d+_t|int\d+_t|"
    r"float|double|bool|_Bool|void|struct\s+[A-Za-z_][A-Za-z0-9_]*|"
    r"union\s+[A-Za-z_][A-Za-z0-9_]*|enum\s+[A-Za-z_][A-Za-z0-9_]*|"
    r"[A-Za-z_][A-Za-z0-9_]*_t)"
)


def _is_locally_declared_or_param(root: str, fn_params: list[str], body_clean: str) -> bool:
    if root in fn_params:
        return True
    return bool(re.search(rf"\b{_C_DECL_TYPE_PREFIX_RE}(?:\s*\*+|\s+)(?:\(\s*)*\b{re.escape(root)}\b", body_clean))


def _has_indirect_write_or_opaque_call(region: str) -> bool:
    """Detect any pointer/array write or ANY direct/indirect function call (including `(*fp)()`, no spelling exemptions — R17-M4/R18-M8)."""
    if re.search(r"(?:\*[^;{}()]*|->\s*[A-Za-z_][A-Za-z0-9_]*|\[[^\]]*\])\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)", region):
        return True
    if re.search(r"(?:\+\+|--)\s*(?:\*|[A-Za-z_][A-Za-z0-9_]*\s*(?:->|\[))|(?:->\s*[A-Za-z_][A-Za-z0-9_]*|\])\s*(?:\+\+|--)", region):
        return True
    # Indirect call via parenthesized callable expression (`(*fp)()`, `(get_fn())()`)
    if re.search(r"\)\s*\(", region):
        return True
    for cm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", region):
        callee = cm.group(1)
        if callee not in _C_KEYWORDS and callee not in ("sizeof", "typeof"):
            return True
    return False


def _has_var_mutation(
    segment: str,
    guarded_paths: set[str],
    *,
    full_body_clean: str = "",
    fn_params: list[str] | None = None,
    fn_source_clean: str = "",
    lang: str = "c",
    has_union_in_tu: bool = False,
    call_role: str = "",
) -> bool:
    """Return True if any guarded path may be invalidated via direct write, parenthesized lvalue write,
    whole-function address-of escape (`&d`), C++ reference binding/aliasing (`int &r = d;`, ref params,
    non-const call-by-ref), pointer/global alias write, or block shadowing (R8-M3..R11-M3)."""
    params = fn_params or []
    scan_escape = full_body_clean if full_body_clean else segment
    is_cpp = lang == "cpp"
    for g in guarded_paths:
        root = _path_root(g)
        # R30-M2: When `root` is an unqualified local/param, `::d` / `ns::d` refers to a DIFFERENT
        # declaration and MUST NOT invalidate the local guard; when `root` is global, `::d` IS `d`!
        is_local_unqual = ("::" not in root) and bool(full_body_clean) and _is_locally_declared_or_param(root, params, full_body_clean)
        if root.startswith("::"):
            root_re = rf"(?<![A-Za-z0-9_]){re.escape(root)}\b"
        elif is_local_unqual:
            root_re = rf"(?<!::)\b{re.escape(root)}\b"
        else:
            root_re = rf"\b{re.escape(root)}\b"
        prefixes = _path_prefixes(g)
        # 1. R10-M2: Whole-function address-escape check (`&d`, `&(d)`, `(int *)&d`, `&::d`, `&a.x` anywhere in function!)
        if re.search(rf"(?<!&)&(?!&)\s*(?:\(\s*)*{root_re}", scan_escape):
            return True
        # 1b. R11-M3: C++ local reference binding escape (`int &r = d;`, `auto& r(d);`, `int &r{d};`, `int &r = a.x;`)
        if re.search(
            rf"(?<!&)&(?!&)\s*[A-Za-z_][A-Za-z0-9_]*\s*(?:=\s*(?:\(\s*)*{root_re}|\(\s*(?:\(\s*)*{root_re}(?:\s*(?:->|\.)\s*[A-Za-z_][A-Za-z0-9_]*)*\s*\)|\{{\s*(?:\(\s*)*{root_re}(?:\s*(?:->|\.)\s*[A-Za-z_][A-Za-z0-9_]*)*\s*\}})",
            scan_escape,
        ):
            return True
        # 2. Direct write / compound assign / inc / dec on `g` or ANY prefix of `g` (e.g. `a = ...` invalidates `a.x`)
        for pref in prefixes:
            lv = _path_lvalue_regex(pref, exclude_scoped=is_local_unqual)
            if pref == g or has_union_in_tu:
                ext = r"(?:\s*(?:->|\.)\s*[A-Za-z_][A-Za-z0-9_]*|\s*\[[^\]]*\])*"
            else:
                ext = ""
            if re.search(rf"{lv}{ext}\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)", segment):
                return True
            if re.search(rf"(?:\+\+|--)\s*{lv}{ext}|{lv}{ext}\s*(?:\+\+|--)", segment):
                return True
        # 3. Block-shadowing redeclaration of `root` between guard and sink (`{ int d = 20; note(d); }`)
        if not root.startswith("::") and re.search(rf"\b{_C_DECL_TYPE_PREFIX_RE}(?:\s*[*&]+|\s+)(?:\(\s*)*{root_re}", segment):
            return True
        # 3b. R11-M3: In C++, passing `root` to an opaque function call between guard and sink may mutate via `T&`!
        #     Also if `root` is a C++ reference parameter (`T &d`), any write or opaque call in `segment` may alias!
        if is_cpp:
            for cm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", segment):
                callee = cm.group(1)
                if callee in _C_KEYWORDS or callee in ("sizeof", "typeof"):
                    continue
                c_end = _find_matching_paren(segment, cm.end() - 1)
                if c_end >= 0 and re.search(root_re, segment[cm.end() : c_end]):
                    return True
            fn_head = fn_source_clean.split("{", 1)[0] if fn_source_clean else ""
            if not root.startswith("::") and re.search(rf"(?<!&)&(?!&)\s*{re.escape(root)}\b", fn_head):
                if re.search(r"(?:[+\-*/%&|^]|<<|>>)?=(?!=)|\+\+|--", segment) or _has_indirect_write_or_opaque_call(segment):
                    return True
        # 4. R10-M2: Pointer dereference path (`a->x`), global/file-scope variable (`::d` or non-local), or pointee state reset:
        #    any indirect write or opaque call between guard and sink may alias and invalidate the guard!
        is_global = ("::" in root) or (bool(full_body_clean) and not _is_locally_declared_or_param(root, params, full_body_clean))
        if ("->" in g or is_global or call_role == "pre_sink_state_call") and _has_indirect_write_or_opaque_call(segment):
            return True
    return False


def _parse_if_guard_call(cond: str) -> tuple[bool, str, str, int, int] | None:
    """Parse `if ([!]helper(balanced_args))` allowing arbitrary redundant balanced parens like `if (!ok((d)))`
    AND returning exact `(rel_call_start, rel_call_end)` of `helper(args)` inside `cond` (R10-M3/R13-M12)."""
    s = cond
    lo = 0
    hi = len(s)

    def _trim(a: int, b: int) -> tuple[int, int]:
        while a < b and s[a].isspace():
            a += 1
        while b > a and s[b - 1].isspace():
            b -= 1
        while b - a >= 2 and s[a] == "(" and s[b - 1] == ")":
            if _find_matching_paren(s, a) == b - 1:
                a += 1
                b -= 1
                while a < b and s[a].isspace():
                    a += 1
                while b > a and s[b - 1].isspace():
                    b -= 1
            else:
                break
        return a, b

    lo, hi = _trim(lo, hi)
    neg = False
    while lo < hi and s[lo] == "!":
        neg = not neg
        lo, hi = _trim(lo + 1, hi)
    sub = s[lo:hi]
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(", sub)
    if not m:
        return None
    hname = m.group(1)
    if hname in _C_KEYWORDS:
        return None
    open_idx = m.end() - 1
    close_idx = _find_matching_paren(sub, open_idx)
    if close_idx != len(sub) - 1:
        return None
    return neg, hname, sub[open_idx + 1 : close_idx], lo, hi


def _guard_dominates_sink_scope(prefix: str, guard_start: int) -> bool:
    """Verify via block-tree scope dominance that a pre-sink guard at `guard_start` executes
    unconditionally on every control-flow path reaching the end of `prefix` (R6-M1/SEC-P18-H3).

    Normalizes C/C++ digraph braces (`<%` -> ` {`, `%>` -> ` }`) preserving exact character offsets.
    Rejects:
      - Guards enclosed in a branch block that closes before the sink (`if (en) { if (!ok(d)) return; } sink(d);`)
      - Guards enclosed in digraph brace blocks (`if (en) <% ; if (!ok(d)) return; %> sink(d);`)
      - Guards directly preceded by an unbraced conditional/loop header (`if (en) if (!ok(d)) return; sink(d);`)
      - Any intervening `goto` label between the guard and the sink that could bypass the guard.
    """
    norm_prefix = prefix.replace("<%", " {").replace("%>", " }")
    before = norm_prefix[:guard_start]
    after = norm_prefix[guard_start:]
    # 1. Check brace depth at guard_start and ensure NO enclosing block of guard_start closes before sink
    depth = 0
    for ch in before:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
    cur_depth = depth
    for ch in after:
        if ch == "{":
            cur_depth += 1
        elif ch == "}":
            cur_depth -= 1
            if cur_depth < depth:
                return False
    # 2. Before guard_start must end at a statement boundary (`{`, `}`, `;`, or start of body),
    #    NEVER directly after an unbraced `if (...)`, `else`, `while (...)`, `for (...)`, or `case ...:`!
    before_s = before.rstrip()
    if before_s and before_s[-1] not in ("{", "}", ";"):
        return False
    # 3. R7-M1: Refuse if ANY goto label OR switch dispatch (`case ...:` / `default:`) sits between
    #    guard_start and sink (control flow could jump directly into the path after the guard!)
    if re.search(
        r"\b(?:case\b[^:]*:|default\s*:)|(?:^|[;{}])\s*[A-Za-z_][A-Za-z0-9_]*\s*:(?!:)",
        after,
    ):
        return False
    return True


def _collect_caller_var_types(fn_params: list[str], fn_param_types: list[str], body_clean: str) -> dict[str, str]:
    """Collect declared C/C++ types for caller parameters & local variables for narrowing-conversion checks (R13-M3)."""
    vtypes: dict[str, str] = {}
    for p, pt in zip(fn_params, fn_param_types or []):
        if p and pt:
            vtypes[p] = pt
    # Also scan simple local variable declarations inside `body_clean`
    for m_decl in re.finditer(
        rf"(?:^|[;{{}}])\s*({_C_DECL_TYPE_PREFIX_RE}(?:\s+{_C_DECL_TYPE_PREFIX_RE}|\s*\*)*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|;|,)",
        body_clean,
    ):
        vtypes.setdefault(m_decl.group(2), m_decl.group(1).strip())
    return vtypes


_LLVM_SINK_PROBE_RE = re.compile(
    r"call\s+void\s+@__vc_sink_u64\("
    r"i32(?:(?:\s+(?:noundef|signext|zeroext))+)?\s+(?P<pid>-?[0-9]+),\s*"
    r"i64(?:(?:\s+(?:noundef|signext|zeroext))+)?\s+(?P<val>-?[0-9]+)\)"
)

MAX_SINK_PROBES_PER_CLAIM = 256


def _ast_extract_claim_var_path_with_id(node: dict[str, Any] | None) -> tuple[str, str | None, str | None] | None:
    """Extract `(normalized_var_path, root_decl_id, declared_norm_type)` from a pure comparison operand AST node
    (unwrapping ONLY `ImplicitCastExpr` and `ParenExpr` — NEVER `BinaryOperator`, calls, or
    user-defined conversions, preventing operand-boundary capture like `(d == 2) == 1`, R21-M3,
    preserving exact Clang `referencedDecl.id` declaration identity, R26-M6, and exposing the
    variable's pre-cast declared type for exact int<->float reconciliation, R27-M6)."""
    cur = node
    while isinstance(cur, dict) and cur.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
        if cur.get("kind") == "ImplicitCastExpr" and (cur.get("castKind") or "") == "UserDefinedConversion":
            return None
        inn = cur.get("inner") or []
        cur = inn[0] if len(inn) == 1 and isinstance(inn[0], dict) else None
    if not isinstance(cur, dict):
        return None
    k = cur.get("kind")
    if k == "DeclRefExpr":
        ref = cur.get("referencedDecl") or {}
        if ref.get("kind") in ("VarDecl", "ParmVarDecl"):
            nm = str(ref.get("name") or "")
            did = str(ref.get("id") or "") or None
            dty = _ast_node_type_norm(cur) or None
            return (nm, did, dty) if nm else None
        return None
    if k == "MemberExpr":
        fld = str(cur.get("name") or "")
        mch = cur.get("inner") or []
        if not fld or len(mch) != 1 or not isinstance(mch[0], dict):
            return None
        base_nd = mch[0]
        is_arr = cur.get("isArrow") is True
        if (not is_arr) and base_nd.get("kind") == "MemberExpr" and not base_nd.get("name"):
            is_arr = base_nd.get("isArrow") is True
            ach = base_nd.get("inner") or []
            base_nd = ach[0] if len(ach) == 1 and isinstance(ach[0], dict) else None
        mty = _ast_node_type_norm(cur) or None
        if isinstance(base_nd, dict) and base_nd.get("kind") == "CXXThisExpr":
            fid = str(cur.get("referencedMemberDecl") or "")
            path_s = fld if (base_nd.get("implicit") or base_nd.get("isImplicit")) else f"this->{fld}"
            return (path_s, f"this:{fid}" if fid else None, mty)
        bp_res = _ast_extract_claim_var_path_with_id(base_nd)
        if bp_res is None:
            return None
        bp, b_id, _ = bp_res
        return (f"{bp}{'->' if is_arr else '.'}{fld}", b_id, mty)
    return None


def _ast_extract_claim_var_path(node: dict[str, Any] | None) -> str | None:
    res = _ast_extract_claim_var_path_with_id(node)
    return res[0] if res is not None else None


_C_CMP_OPCODES = frozenset({"<", "<=", ">", ">=", "==", "!="})


def _ast_extract_claim_tree(arg_node: dict[str, Any] | None) -> tuple[str, list[dict[str, Any]]] | None:
    """Extract `(connective, leaf_cmp_nodes)` DIRECTLY from Clang's parsed AST without Python pre-splitting
    (R20-M4/M6 / R25-M4/M5/M6): accepts built-in comparison `BinaryOperator` leaves and pure `&&`/`||`
    trees, natively handling redundant outer parens, C++17 digit separators (`1'000`), character literals
    (`'('`), and C++17 raw strings (`R"x(...)x"`), while rejecting macro-precedence capture (`&`) and
    C++ overloaded `CXXOperatorCallExpr`."""
    def _unwrap(nd: dict[str, Any] | None) -> dict[str, Any] | None:
        cur = nd
        while isinstance(cur, dict) and cur.get("kind") in (
            "CStyleCastExpr", "ImplicitCastExpr", "ParenExpr", "ExprWithCleanups",
        ):
            inn = cur.get("inner") or []
            cur = inn[0] if len(inn) == 1 and isinstance(inn[0], dict) else None
        return cur

    root = _unwrap(arg_node)
    if not isinstance(root, dict) or root.get("kind") != "BinaryOperator":
        return None
    rop = root.get("opcode")
    if rop in _C_CMP_OPCODES:
        return ("ATOM", [root])
    if rop not in ("&&", "||"):
        return None
    conn = "AND" if rop == "&&" else "OR"
    leaves: list[dict[str, Any]] = []

    def _flatten(nd: dict[str, Any] | None) -> bool:
        u = _unwrap(nd)
        if not isinstance(u, dict) or u.get("kind") != "BinaryOperator":
            return False
        op = u.get("opcode")
        if op == rop:
            inn = u.get("inner") or []
            return len(inn) == 2 and _flatten(inn[0]) and _flatten(inn[1])
        if op in _C_CMP_OPCODES:
            leaves.append(u)
            return True
        return False

    if not _flatten(root) or not leaves:
        return None
    return (conn, leaves)


def _ast_node_expansion_offset(nd: dict[str, Any]) -> int | None:
    rng = nd.get("range") or {}
    b = rng.get("begin") or {}
    if "offset" not in b and isinstance(b.get("expansionLoc"), dict):
        off = b["expansionLoc"].get("offset")
        return off if isinstance(off, int) else None
    return None


def _scan_c_balanced_paren_end_bytes(src_bytes: bytes, open_pos: int, *, is_cpp: bool = False) -> int | None:
    """Scan from `(` at `open_pos` in `src_bytes` to the byte index immediately AFTER its matching `)`,
    respecting C/C++ comments, string/char literals, C++17 raw strings, and C++17 digit separators."""
    n = len(src_bytes)
    if open_pos >= n or src_bytes[open_pos] != 40:
        return None
    depth = 1
    i = open_pos + 1
    while i < n and depth > 0:
        b = src_bytes[i]
        # Line comment
        if b == 47 and i + 1 < n and src_bytes[i + 1] == 47:
            i += 2
            while i < n and src_bytes[i] != 10:
                if src_bytes[i] == 92 and i + 1 < n:
                    if src_bytes[i + 1] == 10:
                        i += 2
                        continue
                    if src_bytes[i + 1] == 13 and i + 2 < n and src_bytes[i + 2] == 10:
                        i += 3
                        continue
                i += 1
            continue
        # Block comment
        if b == 47 and i + 1 < n and src_bytes[i + 1] == 42:
            i += 2
            while i + 1 < n and not (src_bytes[i] == 42 and src_bytes[i + 1] == 47):
                i += 1
            i = min(n, i + 2)
            continue
        # C++17 raw string literal `R"delim(...)delim"`
        if is_cpp and b == 82 and i + 1 < n and src_bytes[i + 1] == 34:
            p_open = src_bytes.find(b"(", i + 2, min(n, i + 20))
            if p_open >= 0:
                delim = src_bytes[i + 2 : p_open]
                if not any(ch in b" ()\\\t\r\n\v\f" for ch in delim):
                    close_seq = b")" + delim + b'"'
                    end_r = src_bytes.find(close_seq, p_open + 1)
                    if end_r >= 0:
                        i = end_r + len(close_seq)
                        continue
        # C++17 numeric literal with `'` digit separators (`1'000`)
        if is_cpp and 48 <= b <= 57:
            i += 1
            while i < n:
                c = src_bytes[i]
                if c == 39 and i + 1 < n and (48 <= src_bytes[i + 1] <= 57 or 65 <= src_bytes[i + 1] <= 90 or 97 <= src_bytes[i + 1] <= 122 or src_bytes[i + 1] == 95):
                    i += 2
                    continue
                if 48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122 or c in (95, 46):
                    i += 1
                    continue
                break
            continue
        # String or character literal
        if b in (34, 39):
            q = b
            i += 1
            while i < n:
                c = src_bytes[i]
                if c == 92 and i + 1 < n:
                    i += 2
                    continue
                if c == q:
                    i += 1
                    break
                i += 1
            continue
        if b == 40:
            depth += 1
        elif b == 41:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return None


def _ast_node_source_slice(nd: dict[str, Any], src_bytes: bytes, *, is_cpp: bool = False) -> str | None:
    """Extract the exact source slice of a Clang AST node from `src_bytes`, extending past
    function-like macro argument lists `VAL(...)` when `range.end.expansionLoc` stops at the
    macro-name identifier (R26-M4)."""
    rng = nd.get("range") or {}
    b = rng.get("begin") or {}
    e = rng.get("end") or {}
    bo = b.get("offset") if "offset" in b else (b.get("expansionLoc") or {}).get("offset")
    end_is_macro = ("offset" not in e) and isinstance(e.get("expansionLoc"), dict)
    eo = e.get("offset") if "offset" in e else (e.get("expansionLoc") or {}).get("offset")
    el = e.get("tokLen") if "tokLen" in e else (e.get("expansionLoc") or {}).get("tokLen", 1)
    if not (isinstance(bo, int) and isinstance(eo, int)):
        return None
    end_off = eo + int(el or 1)
    if not (0 <= bo <= end_off <= len(src_bytes)):
        return None
    if end_is_macro:
        # Check if the macro end token is an identifier followed by `(...)`
        tok_b = src_bytes[eo:end_off]
        if re.fullmatch(rb"[A-Za-z_][A-Za-z0-9_]*", tok_b):
            k = end_off
            n_b = len(src_bytes)
            while k < n_b:
                if src_bytes[k] in (32, 9, 10, 13, 12, 11):
                    k += 1
                elif src_bytes[k] == 92 and k + 1 < n_b and src_bytes[k + 1] == 10:
                    k += 2
                elif src_bytes[k] == 92 and k + 2 < n_b and src_bytes[k + 1] == 13 and src_bytes[k + 2] == 10:
                    k += 3
                elif src_bytes[k] == 47 and k + 1 < n_b and src_bytes[k + 1] == 42:
                    ce = src_bytes.find(b"*/", k + 2)
                    if ce < 0:
                        break
                    k = ce + 2
                elif src_bytes[k] == 47 and k + 1 < n_b and src_bytes[k + 1] == 47:
                    nl = src_bytes.find(b"\n", k + 2)
                    if nl < 0:
                        k = n_b
                        break
                    k = nl + 1
                else:
                    break
            if k < n_b and src_bytes[k] == 40:
                p_end = _scan_c_balanced_paren_end_bytes(src_bytes, k, is_cpp=is_cpp)
                if p_end is not None:
                    end_off = p_end
    return src_bytes[bo:end_off].decode("utf-8", errors="ignore")


def _probe_clang_sink_claim_consts(
    sanitized: str,
    san_orig_spans: list[tuple[int, int]] | None,
    orig_spans: list[tuple[int, int]] | None,
    lang: str,
    sink_meta: dict[str, tuple[int, int, int, bool]],
    guarded_paths_by_sink: dict[str, set[str]],
    helper_calls_by_sink: dict[str, list[tuple[int, str, int | None, int | None]]],
    neg_needles: list[str],
) -> tuple[
    dict[tuple[str, str], tuple[str, list[tuple[str, str, str]], set[str], list[str | None], dict[int, dict[int, str]]]],
    set[tuple[str, str]],
    set[str],
]:
    """Direct single-pass Clang AST + `-O0`->IR constant oracle (R20..R25):
      - R25-M1: Stage B runs WITHOUT `-fsanitize` first (exact same frontend environment as Stage A /
        ordinary compilation, preventing `__has_feature(undefined_behavior_sanitizer)` drift), running
        UBSan trap verification ONLY when the non-sanitizer IR contains arithmetic/shift/div ops!
      - R25-M2: Lowers BOTH `@llvm.is.constant.*` AND `@llvm.(dynamic.)?objectsize.*` to their exact
        `-O0` LowerConstantIntrinsics values (`false`, `-1`/`0`) before LLVM `-O1` IR folding.
      - R25-M3: Preserves exact physical line AND column on `static`/member function opening lines via
        `__attribute__((used))` + `#line <L> "<stdin>"` + exact column spaces.
      - R25-M4..M6: Lets Clang's own C11/C++17 parser parse the claim directly (`_ast_extract_claim_tree`),
        producing `verified_claim_formulas[(sk, clean_n)]` directly without brittle Python splitting!"""
    formulas_out: dict[tuple[str, str], tuple[str, list[tuple[str, str, str]], set[str], list[str | None], dict[int, dict[int, str]]]] = {}
    verified_claim_asts: set[tuple[str, str]] = set()
    incomplete_probe_claims: set[str] = set()
    if not sanitized or not sink_meta or not neg_needles or orig_spans is None or san_orig_spans is None:
        return formulas_out, verified_claim_asts, incomplete_probe_claims
    if len(san_orig_spans) != len(sanitized):
        return formulas_out, verified_claim_asts, incomplete_probe_claims

    def _orig_span_to_san(orig_s_b: int, orig_e_b: int) -> tuple[int, int] | None:
        if orig_s_b < 0 or orig_e_b <= orig_s_b:
            return None
        s_idx: int | None = None
        e_idx: int | None = None
        for ci, (ss, se) in enumerate(san_orig_spans):
            if ss < 0 or se < 0:
                continue
            if s_idx is None and se > orig_s_b:
                s_idx = ci
            if ss < orig_e_b:
                e_idx = ci + 1
            elif s_idx is not None and ss >= orig_e_b:
                break
        if s_idx is None or e_idx is None or e_idx <= s_idx:
            return None
        return s_idx, e_idx

    mapped_sinks: list[tuple[str, int, int, int, bool]] = []
    for sk, (p_s, p_e, fn_s, is_static_fn) in sink_meta.items():
        if not (0 <= p_s < p_e <= len(orig_spans)):
            continue
        seg = orig_spans[p_s:p_e]
        valid = [(a, b) for a, b in seg if a >= 0 and b >= 0]
        if not valid:
            continue
        san_se = _orig_span_to_san(min(a for a, _ in valid), max(b for _, b in valid))
        if san_se is None:
            continue
        san_fn_s = -1
        if 0 <= fn_s < len(orig_spans) and orig_spans[fn_s][0] >= 0:
            fn_mapped = _orig_span_to_san(orig_spans[fn_s][0], max(orig_spans[fn_s][1], orig_spans[fn_s][0] + 1))
            if fn_mapped is not None:
                san_fn_s = fn_mapped[0]
        mapped_sinks.append((sk, san_se[0], san_se[1], san_fn_s, is_static_fn))
    if not mapped_sinks:
        return formulas_out, verified_claim_asts, incomplete_probe_claims

    is_cpp = lang == "cpp"
    clang_lang = "c++" if is_cpp else "c"
    clang_pp_lang = "c++-cpp-output" if is_cpp else "cpp-output"
    std_flag = _C_DIALECT_FLAGS["cpp" if is_cpp else "c"]
    # R24-L1: Source-bound deterministic nonce makes collision with any user string literal impossible!
    probe_nonce = hashlib.sha256(sanitized.encode("utf-8")).hexdigest()[:12]
    probe_fn = f"__vc_claim_ast_{probe_nonce}"
    sink_fn = f"__vc_sink_u64_{probe_nonce}"
    sel_sym = f"__vc_sel_{probe_nonce}"
    sink_ir_re = re.compile(
        rf"call\s+void\s+@{re.escape(sink_fn)}\("
        r"i32(?:(?:\s+(?:noundef|signext|zeroext))+)?\s+(?P<pid>-?[0-9]+),\s*"
        r"i64(?:(?:\s+(?:noundef|signext|zeroext))+)?\s+(?P<val>-?[0-9]+)\)"
    )
    proto = (
        f'extern "C" void {probe_fn}(int, int); extern "C" void {sink_fn}(int, unsigned long long); extern "C" int {sel_sym};\n#line 1 "<stdin>"\n'
        if is_cpp
        else f'extern void {probe_fn}(int, int); extern void {sink_fn}(int, unsigned long long); extern int {sel_sym};\n#line 1 "<stdin>"\n'
    )

    _TAGGED_DIAG_ERR_RE = re.compile(r"^([^:\n]+):[0-9]+:[0-9]+:\s*(?:fatal\s+)?error:\s*(.*)$", re.MULTILINE)
    _CLAIM_ONLY_MSG_RE = re.compile(
        r"(?:use of undeclared identifier|no member named|invalid operands to binary expression|"
        r"member reference base type|called object type|cannot convert|no viable conversion|"
        r"used type .* where arithmetic or pointer type is required|subscripted value is not|"
        r"indirection requires pointer operand|expected expression|expected '\)'|invalid suffix|"
        r"does not name a type|cannot initialize|reference to overloaded function)",
        re.IGNORECASE,
    )

    def _find_probe_call_span_outside_strings(e_bytes: bytes) -> tuple[int, int] | None:
        """Locate the exact byte span `(start, end)` of the single injected `<probe_fn>(0, ...)` call
        strictly OUTSIDE string/char literals after `# 1 "<stdin>"` (R24-L1)."""
        needle_b = f"{probe_fn}(0,".encode("utf-8")
        search_from = e_bytes.find(b'# 1 "<stdin>"')
        if search_from < 0:
            search_from = 0
        n_b = len(e_bytes)
        i = search_from
        in_q: int | None = None
        pos = -1
        while i < n_b:
            b = e_bytes[i]
            if in_q is not None:
                if b == 92 and i + 1 < n_b:
                    i += 2
                    continue
                if b == in_q:
                    in_q = None
                i += 1
                continue
            if b in (34, 39):
                in_q = b
                i += 1
                continue
            if b == needle_b[0] and e_bytes[i : i + len(needle_b)] == needle_b:
                pos = i
                break
            i += 1
        if pos < 0:
            return None
        p_open = pos + len(probe_fn)
        i = p_open
        depth = 0
        in_q = None
        while i < n_b:
            b = e_bytes[i]
            if in_q is not None:
                if b == 92 and i + 1 < n_b:
                    i += 2
                    continue
                if b == in_q:
                    in_q = None
                i += 1
                continue
            if b in (34, 39):
                in_q = b
            elif b == 40:
                depth += 1
            elif b == 41:
                depth -= 1
                if depth == 0:
                    return pos, i + 1
            i += 1
        return None

    def _is_claim_only_diag_tagged(full_src_str: str, td: str) -> bool:
        """R23-M2 / R24-L1: On a failed single-pass AST compile, preprocess once to isolate ONLY the
        nonce-named `<probe_fn>(0, ...)` call outside strings between `# 1 "<vc_probe>"` and
        `# 1 "<vc_after_probe>"` and verify EVERY Clang error originates strictly from `<vc_probe>`!"""
        e_cmd = [
            "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
            "-E", "-x", clang_lang, "-",
        ]
        e_rc, e_bytes, _ = _run_bounded_subprocess(
            e_cmd,
            input_bytes=full_src_str.encode("utf-8"),
            cwd=td,
            timeout_s=PREPROC_TIMEOUT_S,
            max_stdout=MAX_PREPROC_OUTPUT_BYTES,
        )
        if e_rc != 0 or not e_bytes:
            return False
        sp = _find_probe_call_span_outside_strings(e_bytes)
        if sp is None:
            return False
        bs, be = sp
        e_tagged = (
            e_bytes[:bs]
            + b'\n# 1 "<vc_probe>"\n'
            + e_bytes[bs:be]
            + b'\n# 1 "<vc_after_probe>"\n'
            + e_bytes[be:]
        )
        chk_cmd = [
            "/usr/bin/clang", std_flag, "-fno-trigraphs", "-fsyntax-only",
            "-x", clang_pp_lang, "-",
        ]
        _, _, chk_err = _run_bounded_subprocess(
            chk_cmd,
            input_bytes=e_tagged,
            cwd=td,
            timeout_s=PREPROC_TIMEOUT_S,
            max_stdout=MAX_PREPROC_OUTPUT_BYTES,
            max_stderr=MAX_AST_OUTPUT_BYTES,
        )
        err_txt = chk_err.decode("utf-8", errors="ignore")
        if "static assertion failed" in err_txt.lower():
            return False
        errs = _TAGGED_DIAG_ERR_RE.findall(err_txt)
        if not errs:
            return False
        for fname, msg in errs:
            if fname.strip() != "<vc_probe>":
                return False
            if not _CLAIM_ONLY_MSG_RE.search(msg):
                return False
        return True

    def _truncate_after_enclosing_decl(src_txt: str, pos_in_fn: int) -> str | None:
        """For `__COUNTER__` probes where post-function `_Static_assert(__COUNTER__ == ...)` breaks
        full-TU compilation (R22-M3), return a clean prefix ending at the closing brace of the top-level
        declaration enclosing `pos_in_fn` ONLY when `#if` nesting is 0 at that boundary."""
        n_s = len(src_txt)
        i = 0
        brace_depth = 0
        pp_depth = 0
        in_str: str | None = None
        seen_pos = False
        saw_brace_for_enclosing = False
        while i < n_s:
            if not seen_pos and i >= pos_in_fn:
                seen_pos = True
                if brace_depth > 0:
                    saw_brace_for_enclosing = True
            ch = src_txt[i]
            # Track preprocessor conditional depth at start of logical line
            if in_str is None and (i == 0 or src_txt[i - 1] == "\n"):
                j = i
                while j < n_s and src_txt[j] in (" ", "\t"):
                    j += 1
                if j < n_s and src_txt[j] == "#":
                    m_pp = re.match(r"#\s*(if|ifdef|ifndef|endif)\b", src_txt[j:])
                    if m_pp:
                        if m_pp.group(1) == "endif":
                            pp_depth = max(0, pp_depth - 1)
                        else:
                            pp_depth += 1
            if in_str is not None:
                if ch == "\\" and i + 1 < n_s:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
                i += 1
                continue
            if ch in ('"', "'"):
                in_str = ch
                i += 1
                continue
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                if brace_depth > 0:
                    brace_depth -= 1
                if seen_pos and saw_brace_for_enclosing and brace_depth == 0:
                    if pp_depth != 0:
                        return None
                    end_idx = i + 1
                    # Include trailing `;` for C++ class/struct enclosing definitions
                    k = end_idx
                    while k < n_s and src_txt[k] in (" ", "\t", "\r", "\n"):
                        k += 1
                    if k < n_s and src_txt[k] == ";":
                        end_idx = k + 1
                    if end_idx < n_s:
                        return src_txt[:end_idx] + "\n"
                    return None
            i += 1
        return None

    def _ast_has_stateful_mutation(nd: dict[str, Any] | None) -> bool:
        if not isinstance(nd, dict):
            return False
        k = nd.get("kind")
        if k == "CompoundAssignOperator":
            return True
        if k == "UnaryOperator" and nd.get("opcode") in ("++", "--"):
            return True
        if k == "BinaryOperator" and nd.get("opcode") == "=":
            return True
        for ch in nd.get("inner") or ():
            if _ast_has_stateful_mutation(ch):
                return True
        return False

    def _splice_sink_expr_with_map(
        src_view: str, san_s: int, san_e: int, san_fn_s: int, is_static_fn: bool, expr_str: str
    ) -> tuple[str, list[tuple[int, int, str]]]:
        edits: list[tuple[int, int, str]] = []
        if san_fn_s >= 0 and san_fn_s < len(src_view) and (is_static_fn or is_cpp) and not (san_s <= san_fn_s < san_e):
            fn_line = src_view.count("\n", 0, san_fn_s) + 1
            line_start = src_view.rfind("\n", 0, san_fn_s) + 1
            col0 = len(src_view[line_start:san_fn_s].encode("utf-8"))
            prefix_nl = "" if (san_fn_s == 0 or src_view[san_fn_s - 1] == "\n") else "\n"
            edits.append(
                (san_fn_s, san_fn_s, f'{prefix_nl}__attribute__((used))\n#line {fn_line} "<stdin>"\n' + (" " * col0))
            )
        j = san_s - 1
        while j >= 0 and src_view[j].isspace():
            j -= 1
        if j >= 0 and src_view[j] in (";", "{", "}"):
            edits.append((san_s, san_s, f"{expr_str}; "))
        else:
            orig_slice = src_view[san_s:san_e]
            has_semi = orig_slice.rstrip().endswith(";")
            expr_body = orig_slice.rstrip()[:-1] if has_semi else orig_slice
            wrapped = f"({expr_str}, ({expr_body}))" + (";" if has_semi else "")
            edits.append((san_s, san_e, wrapped))
        edits_asc = sorted(edits, key=lambda e: (e[0], e[1]))
        out_s = src_view
        for s_pos, e_pos, repl in reversed(edits_asc):
            out_s = out_s[:s_pos] + repl + out_s[e_pos:]
        return proto + out_s, edits_asc

    def _map_san_char_to_full_byte(full_src: str, edits_asc: list[tuple[int, int, str]], char_idx: int) -> int:
        shift = len(proto)
        for s_pos, e_pos, repl in edits_asc:
            if char_idx < s_pos:
                break
            if char_idx >= e_pos:
                shift += len(repl) - (e_pos - s_pos)
            else:
                char_idx = s_pos
                break
        mapped_c = max(0, min(len(full_src), char_idx + shift))
        return len(full_src[:mapped_c].encode("utf-8"))

    _DYN_OBJSIZE_RE = re.compile(
        r"@llvm\.dynamic\.objectsize\.|@llvm\.objectsize\.[^(\n]+\([^)\n]*,\s*i1\s+(?:true|false),\s*i1\s+(?:true|false),\s*i1\s+true\s*\)"
    )

    def _lower_o0_constant_intrinsics(ir_s: str) -> str:
        """Exact `-O0` LowerConstantIntrinsics rewrite BEFORE LLVM `-O1` IR folding (R24-M5 / R25-M2 / R26-M3):
        lowers surviving `@llvm.is.constant.*` -> `false` and static `@llvm.objectsize.*(..., i1 false)` -> `-1`/`0`
        while leaving dynamic `@llvm.objectsize.*(..., i1 true)` untouched so reachability-scoped checks refuse ONLY
        when the probe itself can reach a dynamic object-size call (R27-L1)!"""
        if "@llvm.is.constant." in ir_s:
            ir_s = re.sub(r"call\s+i1\s+@llvm\.is\.constant\.[^\n]+", "or i1 false, false", ir_s)
        if "objectsize." in ir_s:
            ir_s = re.sub(
                r"call\s+(i[0-9]+)\s+@llvm\.objectsize\.[^(\n]+\([^)\n]*?,\s*i1\s+(true|false),\s*i1\s+(?:true|false),\s*i1\s+false\s*\)",
                lambda m: f"add {m.group(1)} {'0' if m.group(2) == 'true' else '-1'}, 0",
                ir_s,
            )
        return ir_s

    _UB_RISK_IR_RE = re.compile(r"\b(?:sdiv|udiv|srem|urem|shl|ashr|lshr|add\s+nsw|sub\s+nsw|mul\s+nsw)\b")
    _UNINSTR_SIGNED_ARITH_RE = re.compile(r"\b(?:add|sub|mul)\s+nsw\b")
    _INDIRECT_CALL_IR_RE = re.compile(r"\b(?:call|invoke)\b[^\n]*?\s%[A-Za-z0-9_.$]+\(")
    _UB_WARN_RE = (
        re.compile(
            r"^<stdin>:([0-9]+):[0-9]+:\s*warning:.*(?:-W(?:integer-overflow|shift-overflow|"
            r"shift-count-overflow|shift-count-negative|shift-negative-value|division-by-zero|array-bounds)|"
            r"overflow in expression|division by zero|remainder by zero|shift count)",
            re.MULTILINE | re.IGNORECASE,
        )
        if is_cpp
        else re.compile(
            r"^<stdin>:([0-9]+):[0-9]+:\s*warning:.*(?:-W(?:integer-overflow|shift-overflow|shift-sign-overflow|"
            r"shift-count-overflow|shift-count-negative|shift-negative-value|division-by-zero|array-bounds)|"
            r"overflow in expression|division by zero|remainder by zero|shift count|shifts a signed value)",
            re.MULTILINE | re.IGNORECASE,
        )
    )
    _AST_UB_BINOPS = frozenset({"+", "-", "*", "/", "%", "<<", ">>", "+=", "-=", "*=", "/=", "%=", "<<=", ">>="})
    _AST_UB_UNOPS = frozenset({"-", "++", "--"})
    MAX_PROBE_CALLGRAPH_FNS = 256

    def _extract_probe_reachable_ir(ir_s: str, *, allow_indirect: bool = False) -> tuple[str, bool, bool]:
        """Extract the LLVM IR body of the function containing `@{sink_fn}` plus all defined user functions
        it transitively calls (up to `MAX_PROBE_CALLGRAPH_FNS`), returning `(reachable_ir, complete, has_indirect)`.
        R27-M3 / R28-M6: Reports BOTH call-graph budget exhaustion AND unresolved indirect calls (`call ... %reg(`)!"""
        fn_bodies: dict[str, str] = {}
        for m_fn in re.finditer(r"(?ms)^define\b[^\n]*?@([A-Za-z0-9_.$]+)\([^\n]*?\{.*?\n\}", ir_s):
            fn_bodies[m_fn.group(1)] = m_fn.group(0)
        roots = [nm for nm, body in fn_bodies.items() if f"@{sink_fn}(" in body]
        if not roots:
            return ir_s, False, False
        seen_f: set[str] = set()
        queue = list(roots)
        chunks: list[str] = []
        has_indirect = False
        while queue and len(seen_f) < MAX_PROBE_CALLGRAPH_FNS:
            cur = queue.pop(0)
            if cur in seen_f or cur not in fn_bodies:
                continue
            seen_f.add(cur)
            body = fn_bodies[cur]
            chunks.append(body)
            if _INDIRECT_CALL_IR_RE.search(body):
                has_indirect = True
            for m_call in re.finditer(r"call\b[^\n]*?@([A-Za-z0-9_.$]+)\(", body):
                cal = m_call.group(1)
                if cal in fn_bodies and cal not in seen_f:
                    queue.append(cal)
        remaining = [q for q in queue if q not in seen_f and q in fn_bodies]
        complete = (len(remaining) == 0) and (allow_indirect or not has_indirect)
        return "\n".join(chunks), complete, has_indirect

    def _ast_node_byte_range_in_full(nd: dict[str, Any]) -> tuple[int, int] | None:
        rng = nd.get("range") or {}
        b = rng.get("begin") or {}
        e = rng.get("end") or {}
        bo = b.get("offset") if "offset" in b else (b.get("expansionLoc") or {}).get("offset")
        eo = e.get("offset") if "offset" in e else (e.get("expansionLoc") or {}).get("offset")
        el = e.get("tokLen") if "tokLen" in e else (e.get("expansionLoc") or {}).get("tokLen", 1)
        if isinstance(bo, int) and isinstance(eo, int):
            return bo, eo + int(el or 1)
        return None

    _LP64_SCALAR_SIZEOF: dict[str, int] = {
        "bool": 1, "_Bool": 1, "char": 1, "signed char": 1, "unsigned char": 1,
        "short": 2, "unsigned short": 2, "int": 4, "unsigned int": 4,
        "long": 8, "unsigned long": 8, "long long": 8, "unsigned long long": 8,
        "float": 4, "double": 8, "__int128": 16, "unsigned __int128": 16,
    }
    _NON_UBSAN_SANITIZERS = frozenset({
        "address", "hwaddress", "kernel-address", "kernel-hwaddress",
        "memory", "kernel-memory", "thread", "leak", "safe-stack",
        "shadow-call-stack", "coverage", "fuzzer", "fuzzer-no-link",
        "scudo", "memtag", "kcfi", "cfi", "cfi-icall", "cfi-vcall",
        "cfi-nvcall", "cfi-derived-cast", "cfi-unrelated-cast", "cfi-mfcall",
        "realtime", "alloc-token",
    })

    def _ast_probe_reachable_ub_scan(
        root_ast: dict[str, Any],
        encl_fn_nd: dict[str, Any] | None,
        src_a_bytes: bytes = b"",
        oracle_cwd: str | None = None,
    ) -> tuple[bool, bool, bool, bool]:
        """Walk Stage A's Clang AST starting at `encl_fn_nd` through all transitively reachable direct
        callees (up to `MAX_PROBE_CALLGRAPH_FNS`) and referenced global/static/enum initializers.
        Returns `(has_ub_capable_op, const_init_ub_detected, nosan_ub_excluded, graph_complete)`:
          - R29-M4/M5/M6/L1: Explicit 4-state (`ok`, `ub`, `incomplete`, `runtime`) evaluator that
            iteratively unwraps parens, evaluates LP64 `sizeof`/`alignof` (failing closed on unknown
            types/selectors/depth exhaustion), follows implicit enumerator predecessors, and NEVER
            substitutes mutable automatic local initializers!
          - R28-M6: Detects named function-pointer calls (`referencedDecl.kind != FunctionDecl`)!
          - R28-M7/R29-L2: Per-function sanitizer exclusion check inspecting `NoSanitizeAttr` target
            sanitizer names so `no_sanitize("address")` on an arithmetic-free leaf never false-refuses."""
        if not isinstance(encl_fn_nd, dict):
            return True, False, False, True
        fn_by_id: dict[str, dict[str, Any]] = {}
        fn_by_name: dict[str, list[dict[str, Any]]] = {}
        enum_by_id: dict[str, dict[str, Any]] = {}
        enum_prev_id: dict[str, str | None] = {}
        var_by_id: dict[str, dict[str, Any]] = {}
        var_is_file_or_static: set[str] = set()
        var_is_file_scope: set[str] = set()
        var_is_const_nonvol: set[str] = set()
        records_idx = _AstRecordIndex()
        # R40-M1 / R41-M1: Track exact lexical scope chains (including inline/unnamed namespaces,
        # out-of-line nested class definitions via first-decl parent scope, base-class lookup chains,
        # child namespace tables, and injected-class-names), canonical decl IDs via `previousDecl`,
        # and `using` directives so CIS lookup NEVER falls through to a wrong global declaration!
        decl_prev_map: dict[str, str] = {}
        complete_rec_by_raw_id: dict[str, dict[str, Any]] = {}
        typedef_by_id: dict[str, dict[str, Any]] = {}
        node_scope_by_obj: dict[int, tuple[tuple[str, ...], int]] = {}
        rec_scope_chain_by_raw_id: dict[str, tuple[str, ...]] = {}
        rec_sc_by_canon_id: dict[str, str] = {}
        first_decl_parent_scope: dict[str, tuple[str, ...]] = {}
        first_decl_qual_ns: dict[str, str] = {}
        rec_bases_by_rec_sc: dict[str, tuple[list[dict[str, Any]], tuple[str, ...], int]] = {}
        scope_type_decls: dict[str, dict[str, list[tuple[int, dict[str, Any]]]]] = {}
        scope_child_ns: dict[str, dict[str, str]] = {}
        inline_ns_parent_by_sc: dict[str, str] = {}
        scope_using_offsets: dict[str, list[int]] = {}
        scope_key_by_qual: dict[str, list[str]] = {"": ["TU"]}

        def _canon_decl_id_early(did: str) -> str:
            cur = did
            seen_d: set[str] = set()
            while cur in decl_prev_map and cur not in seen_d:
                seen_d.add(cur)
                cur = decl_prev_map[cur]
            return cur

        def _node_src_offset(nd_o: dict[str, Any]) -> int:
            loc = nd_o.get("loc") or {}
            for cand in (
                loc.get("offset"),
                (loc.get("expansionLoc") or {}).get("offset"),
                ((nd_o.get("range") or {}).get("begin") or {}).get("offset"),
                (((nd_o.get("range") or {}).get("begin") or {}).get("expansionLoc") or {}).get("offset"),
            ):
                if isinstance(cand, int):
                    return cand
            return -1

        def _register_scope_type(
            sc_key: str,
            nm: str,
            nd_t: dict[str, Any],
            extra_scs: tuple[str, ...] = (),
            *,
            override_off: int | None = None,
        ) -> None:
            if not nm:
                return
            off_v = _node_src_offset(nd_t) if override_off is None else override_off
            for tgt_sc in (sc_key,) + extra_scs:
                scope_type_decls.setdefault(tgt_sc, {}).setdefault(nm, []).append((off_v, nd_t))

        def _index(
            nd: dict[str, Any],
            in_fn: bool = False,
            qual_ns: str = "",
            scope_chain: tuple[str, ...] = ("TU",),
            inline_ancestors: tuple[str, ...] = (),
        ) -> None:
            k = nd.get("kind")
            nid = str(nd.get("id") or "")
            cur_sc = scope_chain[0]
            if k == "FriendDecl":
                return
            if k in ("CXXRecordDecl", "RecordDecl", "ClassTemplateSpecializationDecl", "EnumDecl"):
                prev_d = str(nd.get("previousDecl") or "")
                if nid and prev_d:
                    decl_prev_map[nid] = prev_d
            if k in ("UsingDirectiveDecl", "UsingDecl", "NamespaceAliasDecl"):
                u_off = _node_src_offset(nd)
                for tgt_sc in (cur_sc,) + inline_ancestors:
                    scope_using_offsets.setdefault(tgt_sc, []).append(u_off)
                return
            if k in ("TypeAliasDecl", "TypedefDecl", "FieldDecl", "VarDecl", "ImplicitValueInitExpr", "InitListExpr"):
                node_scope_by_obj[id(nd)] = (scope_chain, _node_src_offset(nd))
            if k in ("TypeAliasDecl", "TypedefDecl"):
                tnm = str(nd.get("name") or "")
                if nid:
                    typedef_by_id[nid] = nd
                if tnm and not nd.get("isImplicit"):
                    _register_scope_type(cur_sc, tnm, nd, inline_ancestors)
                return
            if k == "NamespaceDecl":
                ns_nm = str(nd.get("name") or "")
                nxt_ns = f"{qual_ns}{ns_nm}::" if ns_nm else qual_ns
                ns_sc = f"NS:{nxt_ns}" if ns_nm else f"ANON_NS:{nid}"
                is_inl = (nd.get("isInline") is True) or (not ns_nm) or (ns_sc in inline_ns_parent_by_sc)
                if is_inl:
                    inline_ns_parent_by_sc[ns_sc] = cur_sc
                if ns_nm:
                    for tgt_sc in (cur_sc,) + inline_ancestors:
                        scope_child_ns.setdefault(tgt_sc, {})[ns_nm] = ns_sc
                if nxt_ns:
                    sks = scope_key_by_qual.setdefault(nxt_ns, [])
                    if ns_sc not in sks:
                        sks.append(ns_sc)
                nxt_chain = (ns_sc,) + scope_chain
                nxt_inl = ((cur_sc,) + inline_ancestors) if is_inl else ()
                for ch in nd.get("inner") or ():
                    if isinstance(ch, dict):
                        _index(ch, in_fn, nxt_ns, nxt_chain, nxt_inl)
                return
            if k == "ClassTemplateDecl":
                for ch in nd.get("inner") or ():
                    if isinstance(ch, dict) and ch.get("kind") == "ClassTemplateSpecializationDecl":
                        _index(ch, in_fn, qual_ns, scope_chain, inline_ancestors)
                return
            if k in ("CXXRecordDecl", "RecordDecl", "ClassTemplateSpecializationDecl"):
                rnm = str(nd.get("name") or "")
                cid_cur = _canon_decl_id_early(nid) if nid else ""
                is_out_of_line = False
                if cid_cur and cid_cur in first_decl_parent_scope:
                    eff_parent_chain = first_decl_parent_scope[cid_cur]
                    eff_qual_ns = first_decl_qual_ns.get(cid_cur, qual_ns)
                    is_out_of_line = (eff_parent_chain != scope_chain)
                else:
                    eff_parent_chain = scope_chain
                    eff_qual_ns = qual_ns
                    if cid_cur:
                        first_decl_parent_scope[cid_cur] = scope_chain
                        first_decl_qual_ns[cid_cur] = qual_ns
                if not nd.get("isImplicit") and rnm and k != "ClassTemplateSpecializationDecl":
                    if not is_out_of_line:
                        _register_scope_type(cur_sc, rnm, nd, inline_ancestors)
                if nd.get("completeDefinition"):
                    if k == "ClassTemplateSpecializationDecl":
                        records_idx.add_spec(rnm, nd)
                        if eff_qual_ns:
                            records_idx.add_spec(f"{eff_qual_ns}{rnm}", nd)
                    elif rnm:
                        records_idx.add_plain(rnm, nd)
                        if eff_qual_ns:
                            records_idx.add_plain(f"{eff_qual_ns}{rnm}", nd)
                    rec_sc = f"REC:{nid}" if nid else f"REC:{id(nd)}"
                    nxt_chain = (rec_sc,) + eff_parent_chain
                    if nid:
                        complete_rec_by_raw_id[nid] = nd
                        rec_scope_chain_by_raw_id[nid] = nxt_chain
                    if cid_cur:
                        rec_sc_by_canon_id[cid_cur] = rec_sc
                    if rnm and k != "ClassTemplateSpecializationDecl":
                        # Injected-class-name visible inside the class and its derived classes
                        _register_scope_type(rec_sc, rnm, nd, override_off=-1)
                    bases_l = [b for b in (nd.get("bases") or ()) if isinstance(b, dict)]
                    rec_bases_by_rec_sc[rec_sc] = (bases_l, eff_parent_chain, _node_src_offset(nd))
                    nxt_ns = f"{eff_qual_ns}{rnm}::" if rnm else eff_qual_ns
                    if rnm and k != "ClassTemplateSpecializationDecl":
                        sks = scope_key_by_qual.setdefault(nxt_ns, [])
                        if rec_sc not in sks:
                            sks.append(rec_sc)
                    for ch in nd.get("inner") or ():
                        if isinstance(ch, dict):
                            _index(ch, in_fn, nxt_ns, nxt_chain, ())
                return
            if k in ("FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl", "CXXConversionDecl"):
                has_body = any(isinstance(c, dict) and c.get("kind") in ("CompoundStmt", "CXXTryStmt") for c in (nd.get("inner") or ()))
                if has_body:
                    if nid:
                        fn_by_id[nid] = nd
                    nm = str(nd.get("name") or "")
                    if nm:
                        fn_by_name.setdefault(nm, []).append(nd)
                fn_sc = f"FN:{nid}" if nid else f"FN:{id(nd)}"
                nxt_chain = (fn_sc,) + scope_chain
                for ch in nd.get("inner") or ():
                    if isinstance(ch, dict):
                        _index(ch, True, qual_ns, nxt_chain, ())
                return
            if k == "CompoundStmt":
                blk_sc = f"BLK:{nid}" if nid else f"BLK:{id(nd)}"
                nxt_chain = (blk_sc,) + scope_chain
                for ch in nd.get("inner") or ():
                    if isinstance(ch, dict):
                        _index(ch, in_fn, qual_ns, nxt_chain, ())
                return
            if k == "EnumDecl":
                enm = str(nd.get("name") or "")
                if enm and not nd.get("isImplicit"):
                    _register_scope_type(cur_sc, enm, nd, inline_ancestors)
                prev_eid: str | None = None
                for ch in nd.get("inner") or ():
                    if isinstance(ch, dict):
                        if ch.get("kind") == "EnumConstantDecl":
                            eid = str(ch.get("id") or "")
                            if eid:
                                enum_by_id[eid] = ch
                                enum_prev_id[eid] = prev_eid
                                prev_eid = eid
                        _index(ch, in_fn, qual_ns, scope_chain, inline_ancestors)
                return
            if k == "EnumConstantDecl" and nid:
                enum_by_id.setdefault(nid, nd)
            elif k == "VarDecl" and nid:
                var_by_id[nid] = nd
                sc = str(nd.get("storageClass") or "")
                if not in_fn:
                    var_is_file_scope.add(nid)
                if (not in_fn) or sc == "static":
                    var_is_file_or_static.add(nid)
                # R31-M4: Check BOTH `qualType` and `desugaredQualType` so `typedef const int CI; CI C = ...`
                # is recognized as `const`!
                ty_d = nd.get("type") or {}
                qt_all = f"{ty_d.get('qualType') or ''} {ty_d.get('desugaredQualType') or ''}"
                if (re.search(r"\bconst\b", qt_all) or nd.get("constexpr") is True) and not re.search(r"\bvolatile\b", qt_all):
                    var_is_const_nonvol.add(nid)
            for ch in nd.get("inner") or ():
                if isinstance(ch, dict):
                    _index(ch, in_fn, qual_ns, scope_chain, inline_ancestors)

        _index(root_ast, False, "", ("TU",), ())

        def _canon_decl_id(did: str) -> str:
            cur = did
            seen_d: set[str] = set()
            while cur in decl_prev_map and cur not in seen_d:
                seen_d.add(cur)
                cur = decl_prev_map[cur]
            return cur

        rec_by_canon_id: dict[str, dict[str, Any]] = {}
        rec_scope_chain_by_canon_id: dict[str, tuple[str, ...]] = {}
        for raw_rid, r_nd in complete_rec_by_raw_id.items():
            cid_r = _canon_decl_id(raw_rid)
            rec_by_canon_id[cid_r] = r_nd
            if raw_rid in rec_scope_chain_by_raw_id:
                rec_scope_chain_by_canon_id[cid_r] = rec_scope_chain_by_raw_id[raw_rid]

        def _decl_init_expr(decl_nd: dict[str, Any] | None) -> dict[str, Any] | None:
            """Return the non-attribute initializer expression child of an EnumConstantDecl / VarDecl (R30-M6)."""
            if not isinstance(decl_nd, dict):
                return None
            for ch in decl_nd.get("inner") or ():
                if isinstance(ch, dict) and not str(ch.get("kind") or "").endswith("Attr"):
                    return ch
            return None

        enum_cache: dict[str, tuple[int | None, str]] = {}
        eval_active_ids: set[str] = set()

        def _eval_enum(eid: str, depth: int = 0) -> tuple[int | None, str]:
            if eid in enum_cache:
                return enum_cache[eid]
            if eid in eval_active_ids or depth > 64:
                return None, "incomplete"
            nd_e = enum_by_id.get(eid)
            if nd_e is None:
                return None, "incomplete"
            eval_active_ids.add(eid)
            try:
                init_e = _decl_init_expr(nd_e)
                if init_e is not None:
                    res = _eval_const_checked(init_e, depth + 1)
                else:
                    # R29-M6 / R30-M6: Implicit enumerator (even with attributes!) depends on predecessor!
                    prev_id = enum_prev_id.get(eid)
                    if prev_id is None:
                        res = (0, "ok")
                    else:
                        pv, pst = _eval_enum(prev_id, depth + 1)
                        if pst != "ok" or pv is None:
                            res = (None, "ub" if pst == "ub" else "incomplete")
                        else:
                            nv = pv + 1
                            eb = _C_INT_BOUNDS.get(_ast_node_type_norm(nd_e))
                            if eb is not None and not (eb[0] <= nv <= eb[1]):
                                res = (None, "ub")
                            else:
                                res = (nv, "ok")
                enum_cache[eid] = res
                return res
            finally:
                eval_active_ids.discard(eid)

        def _eval_sizeof_type(qt_raw: str) -> int | None:
            qt = _normalize_c_type_str(qt_raw)
            if qt in _LP64_SCALAR_SIZEOF:
                return _LP64_SCALAR_SIZEOF[qt]
            if qt.endswith("*"):
                return 8
            return None

        def _eval_const_checked(nd: dict[str, Any] | None, depth: int = 0) -> tuple[int | None, str]:
            """Short-circuit-aware, dialect-aware 4-state (`ok`, `ub`, `incomplete`, `runtime`) evaluator."""
            # R29-M5: Iteratively unwrap paren/transparent wrappers so 70+ parens consume ZERO recursion depth!
            cur = nd
            while isinstance(cur, dict) and cur.get("kind") in (
                "ParenExpr", "ConstantExpr", "ExprWithCleanups", "MaterializeTemporaryExpr",
            ):
                ch_w = cur.get("inner") or []
                cur = ch_w[0] if len(ch_w) == 1 and isinstance(ch_w[0], dict) else None
            if not isinstance(cur, dict):
                return None, "incomplete"
            if depth > 64:
                return None, "incomplete"
            k = cur.get("kind")
            if k == "UnaryExprOrTypeTraitExpr":
                # R29-M4 / R30-M4: Evaluate ONLY `sizeof` for known scalar/pointer types (NEVER conflate
                # `_Alignof`/`alignof` with `sizeof` — typedefs with `__attribute__((aligned(N)))` keep
                # desugared size != alignment, so `alignof`/`_Alignof` always returns `"incomplete"`!).
                tname = str(cur.get("name") or "")
                if tname != "sizeof":
                    return None, "incomplete"
                at = cur.get("argType") or {}
                qt_s = str(at.get("desugaredQualType") or at.get("qualType") or "")
                if not qt_s:
                    ch_t = cur.get("inner") or []
                    if len(ch_t) == 1 and isinstance(ch_t[0], dict):
                        ct = ch_t[0].get("type") or {}
                        qt_s = str(ct.get("desugaredQualType") or ct.get("qualType") or "")
                sz = _eval_sizeof_type(qt_s)
                if sz is not None:
                    return sz, "ok"
                return None, "incomplete"
            if k == "SourceLocExpr":
                # `__builtin_COLUMN()` / `__builtin_LINE()` — pure compile-time metadata (zero UB!)
                return None, "incomplete"
            if k == "IntegerLiteral":
                try:
                    return int(str(cur.get("value")), 0), "ok"
                except (ValueError, TypeError):
                    return None, "incomplete"
            if k == "CharacterLiteral":
                v = cur.get("value")
                return (int(v), "ok") if isinstance(v, int) else (None, "incomplete")
            if k == "CXXBoolLiteralExpr":
                return (1 if cur.get("value") else 0), "ok"
            if k in ("ImplicitCastExpr", "CStyleCastExpr", "CXXStaticCastExpr", "CXXFunctionalCastExpr"):
                ch = cur.get("inner") or []
                if len(ch) != 1:
                    return None, "incomplete"
                ck_c = str(cur.get("castKind") or "")
                qt = _ast_node_type_norm(cur)
                bw = _C_TYPE_BITWIDTH.get(qt)
                # R31-M5 / R32-M5: Check `FloatingToIntegral` cast bounds using the EXACT IEEE-754
                # binary32/binary64 value (recovering `2^63` from Clang's `9.2233720368547758E+18` display)!
                if ck_c == "FloatingToIntegral" and bw is not None:
                    f_nd: dict[str, Any] | None = ch[0]
                    f_sgn = 1
                    cast_chain: list[str] = []
                    while isinstance(f_nd, dict) and f_nd.get("kind") in ("ParenExpr", "ImplicitCastExpr", "CStyleCastExpr", "UnaryOperator"):
                        fk = f_nd.get("kind")
                        if fk == "UnaryOperator":
                            uop = f_nd.get("opcode")
                            if uop == "-":
                                f_sgn = -f_sgn
                            elif uop != "+":
                                f_nd = None
                                break
                        elif fk in ("ImplicitCastExpr", "CStyleCastExpr"):
                            fck = f_nd.get("castKind") or ""
                            if fck == "FloatingCast":
                                cast_chain.append(_ast_node_type_norm(f_nd))
                            elif fck != "NoOp":
                                f_nd = None
                                break
                        fi = f_nd.get("inner") or []
                        f_nd = fi[0] if len(fi) == 1 and isinstance(fi[0], dict) else None
                    if isinstance(f_nd, dict) and f_nd.get("kind") == "FloatingLiteral":
                        f_lit_ty = _ast_node_type_norm(f_nd)
                        if f_lit_ty in ("float", "double"):
                            q_fl = _parse_c_exact_rational(str(f_nd.get("value") or ""))
                            if q_fl is not None:
                                q_fl = -q_fl if f_sgn < 0 else q_fl
                                fv = _fraction_to_exact_ieee(q_fl, 24, 127) if f_lit_ty == "float" else _fraction_to_exact_ieee(q_fl, 53, 1023)
                                cast_ok = True
                                for dst_ft in reversed(cast_chain):
                                    if dst_ft == "float":
                                        try:
                                            fv = struct.unpack("<f", struct.pack("<f", fv))[0]
                                        except OverflowError:
                                            fv = math.copysign(math.inf, fv)
                                    elif dst_ft == "double":
                                        fv = float(fv)
                                    else:
                                        cast_ok = False
                                        break
                                if cast_ok:
                                    if not math.isfinite(fv):
                                        return None, "ub"
                                    trunc_v = math.trunc(fv)
                                    bits, uns = bw
                                    lo = 0 if uns else -(1 << (bits - 1))
                                    hi = ((1 << bits) - 1) if uns else ((1 << (bits - 1)) - 1)
                                    if lo <= trunc_v <= hi:
                                        return trunc_v, "ok"
                                    return None, "ub"
                    return None, "incomplete"
                v, st = _eval_const_checked(ch[0], depth + 1)
                if st != "ok" or v is None:
                    return None, st
                if bw is not None:
                    bits, uns = bw
                    mask = (1 << bits) - 1
                    v &= mask
                    if not uns and v >= (1 << (bits - 1)):
                        v -= (1 << bits)
                    return v, "ok"
                if qt in ("bool", "_Bool"):
                    return (1 if v != 0 else 0), "ok"
                # R30-M5: Unhandled cast target (e.g. `(float)16777217`, double, pointer) MUST return
                # `"incomplete"`, NEVER the unrounded integer with status `"ok"`!
                return None, "incomplete"
            if k == "DeclRefExpr":
                ref = cur.get("referencedDecl") or {}
                rid = str(ref.get("id") or "")
                rk = ref.get("kind")
                if rk == "EnumConstantDecl" and rid in enum_by_id:
                    return _eval_enum(rid, depth + 1)
                if rk == "VarDecl" and rid in var_by_id:
                    # R29-L1: ONLY substitute compile-time constant (`const` non-volatile) declarations,
                    # NEVER mutable automatic locals like `int a = INT_MAX; a = 0;`!
                    if rid in var_is_const_nonvol and rid not in eval_active_ids:
                        init_v = _decl_init_expr(var_by_id[rid])
                        if init_v is not None:
                            eval_active_ids.add(rid)
                            try:
                                return _eval_const_checked(init_v, depth + 1)
                            finally:
                                eval_active_ids.discard(rid)
                    return None, "runtime"
                if rk == "ParmVarDecl":
                    return None, "runtime"
                return None, "incomplete"
            if k in ("CallExpr", "CXXMemberCallExpr", "CXXOperatorCallExpr"):
                return None, "runtime"
            if k == "ConditionalOperator":
                ch = cur.get("inner") or []
                if len(ch) != 3:
                    return None, "incomplete"
                cv, cst = _eval_const_checked(ch[0], depth + 1)
                if cst != "ok" or cv is None:
                    return None, cst
                return _eval_const_checked(ch[1] if cv != 0 else ch[2], depth + 1)
            if k == "UnaryOperator":
                op = cur.get("opcode")
                ch = cur.get("inner") or []
                if len(ch) != 1:
                    return None, "incomplete"
                v, st = _eval_const_checked(ch[0], depth + 1)
                if st != "ok" or v is None:
                    return None, st
                qt = _ast_node_type_norm(cur)
                bw = _C_TYPE_BITWIDTH.get(qt)
                if op == "!":
                    return (1 if v == 0 else 0), "ok"
                if bw is None:
                    return None, "incomplete"
                bits, uns = bw
                if op == "+":
                    return v, "ok"
                if op == "~":
                    res_v = (~v) & ((1 << bits) - 1)
                    if not uns and res_v >= (1 << (bits - 1)):
                        res_v -= (1 << bits)
                    return res_v, "ok"
                if op == "-":
                    if uns:
                        return (-v) & ((1 << bits) - 1), "ok"
                    lo = -(1 << (bits - 1))
                    if v == lo:
                        return None, "ub"
                    return -v, "ok"
                return None, "incomplete"
            if k == "BinaryOperator":
                op = cur.get("opcode")
                ch = cur.get("inner") or []
                if len(ch) != 2:
                    return None, "incomplete"
                if op == "||":
                    lv, lst = _eval_const_checked(ch[0], depth + 1)
                    if lst != "ok" or lv is None:
                        return None, lst
                    if lv != 0:
                        return 1, "ok"
                    rv, rst = _eval_const_checked(ch[1], depth + 1)
                    if rst != "ok" or rv is None:
                        return None, rst
                    return (1 if rv != 0 else 0), "ok"
                if op == "&&":
                    lv, lst = _eval_const_checked(ch[0], depth + 1)
                    if lst != "ok" or lv is None:
                        return None, lst
                    if lv == 0:
                        return 0, "ok"
                    rv, rst = _eval_const_checked(ch[1], depth + 1)
                    if rst != "ok" or rv is None:
                        return None, rst
                    return (1 if rv != 0 else 0), "ok"
                lv, lst = _eval_const_checked(ch[0], depth + 1)
                rv, rst = _eval_const_checked(ch[1], depth + 1)
                if lst == "ub" or rst == "ub":
                    return None, "ub"
                if lst == "incomplete" or rst == "incomplete":
                    return None, "incomplete"
                if lst != "ok" or rst != "ok" or lv is None or rv is None:
                    return None, "runtime"
                if op == ",":
                    return rv, "ok"
                if op == "==":
                    return (1 if lv == rv else 0), "ok"
                if op == "!=":
                    return (1 if lv != rv else 0), "ok"
                if op == "<":
                    return (1 if lv < rv else 0), "ok"
                if op == "<=":
                    return (1 if lv <= rv else 0), "ok"
                if op == ">":
                    return (1 if lv > rv else 0), "ok"
                if op == ">=":
                    return (1 if lv >= rv else 0), "ok"
                if op == "&":
                    return lv & rv, "ok"
                if op == "|":
                    return lv | rv, "ok"
                if op == "^":
                    return lv ^ rv, "ok"
                qt = _ast_node_type_norm(cur)
                bw = _C_TYPE_BITWIDTH.get(qt)
                if bw is not None:
                    bits, uns = bw
                    mask = (1 << bits) - 1
                    if uns:
                        if op == "+":
                            return (lv + rv) & mask, "ok"
                        if op == "-":
                            return (lv - rv) & mask, "ok"
                        if op == "*":
                            return (lv * rv) & mask, "ok"
                        if op in ("/", "%"):
                            if rv == 0:
                                return None, "ub"
                            return (lv // rv if op == "/" else lv % rv), "ok"
                        if op == "<<":
                            if rv < 0 or rv >= bits:
                                return None, "ub"
                            return (lv << rv) & mask, "ok"
                        if op == ">>":
                            if rv < 0 or rv >= bits:
                                return None, "ub"
                            return (lv & mask) >> rv, "ok"
                    else:
                        lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
                        if op == "+":
                            r = lv + rv
                            return (r, "ok") if (lo <= r <= hi) else (None, "ub")
                        if op == "-":
                            r = lv - rv
                            return (r, "ok") if (lo <= r <= hi) else (None, "ub")
                        if op == "*":
                            r = lv * rv
                            return (r, "ok") if (lo <= r <= hi) else (None, "ub")
                        if op in ("/", "%"):
                            if rv == 0 or (lv == lo and rv == -1):
                                return None, "ub"
                            q = _c_trunc_div(lv, rv)
                            return (q, "ok") if op == "/" else (lv - q * rv, "ok")
                        if op == "<<":
                            if rv < 0 or rv >= bits or lv < 0:
                                return None, "ub"
                            shifted = lv << rv
                            if is_cpp:
                                if shifted > mask:
                                    return None, "ub"
                                res_s = shifted - (1 << bits) if shifted > hi else shifted
                                return res_s, "ok"
                            if shifted > hi:
                                return None, "ub"
                            return shifted, "ok"
                        if op == ">>":
                            if rv < 0 or rv >= bits:
                                return None, "ub"
                            return lv >> rv, "ok"
            return None, "incomplete"

        has_ub_op = False
        const_init_ub = False
        nosan_ub_excluded = False
        seen_fn_ids: set[str] = set()
        seen_var_ids: set[str] = set()
        seen_enum_ids: set[str] = set()
        queue: list[dict[str, Any]] = [encl_fn_nd]

        _UB_FREE_IMPLICIT_CASTS = frozenset({
            "ArrayToPointerDecay", "LValueToRValue", "NoOp", "FunctionToPointerDecay",
            "NullToPointer", "BitCast", "IntegralCast", "AtomicToNonAtomic", "NonAtomicToAtomic",
        })

        def _is_zero_arg_ctor_sig(sig: str) -> bool:
            s_sig = sig.strip()
            return (
                s_sig == "void ()"
                or s_sig.startswith("void () noexcept")
                or s_sig.startswith("void () throw(")
            )

        def _clean_record_type_name(qt: str) -> str:
            return _ast_strip_top_level_cv_record(qt)

        _CV_QUALS = frozenset({
            "const", "volatile", "restrict", "__restrict", "__restrict__",
            "__unaligned", "_Nonnull", "_Nullable", "_Null_unspecified",
        })
        _CV_QUAL_RE = re.compile(
            r"\b(?:const|volatile|restrict|__restrict|__restrict__|__unaligned|_Nonnull|_Nullable|_Null_unspecified)\b"
        )
        _LEADING_CV_RE = re.compile(
            r"^(?:(?:const|volatile|restrict|__restrict|__restrict__|__unaligned)\b\s*)+"
        )
        _UNNAMED_ENUM_RE = re.compile(
            r"\((?:unnamed|anonymous)\s+enum\s+at\s+.*?:\d+:\d+\)"
        )
        _OWNER_FORBIDDEN_CHARS = frozenset("()[]{}<>*&,;:=+-/%!~^|?.'\"\\#@`")

        def _unwrap_atomic_type(no_tmpl: str) -> tuple[str, str] | None:
            """R51-L1 / R54-L1: If `no_tmpl` (after optional leading CV qualifiers) starts with `_Atomic(...)`,
            return `(inner_type, trailing_declarator)` skipping character/string literals (with backslash
            escapes) so template char args like `_Atomic(Box<'('>) *[2]` never break paren matching."""
            s0 = _LEADING_CV_RE.sub("", no_tmpl).strip()
            if not s0.startswith("_Atomic("):
                return None
            lp = s0.find("(")
            depth_a = 0
            rp = -1
            in_q = ""
            esc = False
            for i_a in range(lp, len(s0)):
                ch_a = s0[i_a]
                if in_q:
                    if esc:
                        esc = False
                    elif ch_a == "\\":
                        esc = True
                    elif ch_a == in_q:
                        in_q = ""
                    continue
                if ch_a in ("'", '"'):
                    in_q = ch_a
                elif ch_a == "(":
                    depth_a += 1
                elif ch_a == ")":
                    depth_a -= 1
                    if depth_a == 0:
                        rp = i_a
                        break
            if rp <= lp:
                return None
            return (s0[lp + 1 : rp].strip(), s0[rp + 1 :].strip())

        def _is_valid_cpp_qualified_owner(owner: str) -> bool:
            """R49-L1 / R50-L1: Validate a Clang-compiled C++ nested-name-specifier (`Owner::`,
            `::공간::किरण::`, `공간::Own²er::`, `Own$er::`). Because Clang already compiled the
            translation unit, accept any non-empty `::`-separated identifier segments containing
            no whitespace, no C/C++ punctuators/operators, and no leading ASCII digit."""
            s_own = owner.strip()
            if not s_own or not s_own.endswith("::"):
                return False
            if s_own.startswith("::"):
                s_own = s_own[2:]
            body = s_own[:-2]
            if not body:
                return False
            for seg in body.split("::"):
                if not seg:
                    return False
                if seg[0].isascii() and seg[0].isdigit():
                    return False
                if any(ch.isspace() or ch in _OWNER_FORBIDDEN_CHARS for ch in seg):
                    return False
            return True

        def _parse_paren_ptr_core(no_tmpl: str) -> tuple[bool, int | None]:
            """R46-L3 / R49-L1: Single shared parser for parenthesized pointer / member-pointer declarator
            cores (after `_ast_strip_template_args`), used by BOTH `_type_is_ub_free_scalar` and
            `_extract_outermost_array_bound`. Returns `(is_ptr_declarator, outermost_array_bound)`."""
            if "(" not in no_tmpl:
                return (False, None)
            lp = no_tmpl.find("(")
            depth_p = 0
            rp = -1
            for i_p in range(lp, len(no_tmpl)):
                ch_p = no_tmpl[i_p]
                if ch_p == "(":
                    depth_p += 1
                elif ch_p == ")":
                    depth_p -= 1
                    if depth_p == 0:
                        rp = i_p
                        break
            if rp <= lp:
                return (False, None)
            core = no_tmpl[lp + 1 : rp].strip()
            while "(" in core:
                ilp = core.find("(")
                d2 = 0
                irp = -1
                for i_p in range(ilp, len(core)):
                    ch_p = core[i_p]
                    if ch_p == "(":
                        d2 += 1
                    elif ch_p == ")":
                        d2 -= 1
                        if d2 == 0:
                            irp = i_p
                            break
                if irp <= ilp:
                    return (False, None)
                core = core[ilp + 1 : irp].strip()
            m_dims = re.search(r"((?:\[\d+\])+)\s*$", core)
            outer_dim: int | None = None
            prefix = core
            if m_dims:
                m_dim0 = re.search(r"\[(\d+)\]", m_dims.group(1))
                outer_dim = int(m_dim0.group(1)) if m_dim0 else None
                prefix = core[: m_dims.start()].strip()
            elif "[" in core:
                # Incomplete array `[]` or non-integer bound inside declarator core: fail closed
                return (False, None)
            if "*" not in prefix:
                return (False, None)
            segs = prefix.split("*")
            tail_toks = segs[-1].split()
            if any(t not in _CV_QUALS for t in tail_toks):
                return (False, None)
            for idx_s, seg in enumerate(segs[:-1]):
                rem = seg.strip()
                if idx_s > 0:
                    toks = rem.split()
                    while toks and toks[0] in _CV_QUALS:
                        toks.pop(0)
                    rem = " ".join(toks)
                if rem and not _is_valid_cpp_qualified_owner(rem):
                    return (False, None)
            return (True, outer_dim)

        def _type_is_ub_free_scalar(
            qt: str,
            ctx_nd: dict[str, Any] | None = None,
            _scope: tuple[str, ...] | None = None,
            _off: int = -1,
            _depth: int = 0,
        ) -> bool:
            # R47-M1 / R48-L1 / R49-L1 / R51-L1 / R52-L1 / R53-M1: Unwrap `_Atomic(...)` on the raw
            # type string BEFORE stripping `<...>` so `_Atomic(Box<int>)[2]` preserves its template
            # marker; strip `<...>` before pointer/member-pointer matching so `Item<void (*)(int)>`
            # is never misclassified as a pointer; and NEVER run lexical-scope alias lookup on a
            # type string whose `<...>` template arguments were stripped (preventing `N::Box<int>[2]`
            # from colliding with an unrelated outer `using Box = int;`)!
            if _depth > 16:
                return False
            raw_qt = qt.strip()
            if not raw_qt:
                return False
            sc_chain = _scope
            sc_off = _off
            if sc_chain is None and ctx_nd is not None:
                sc_entry = node_scope_by_obj.get(id(ctx_nd))
                if sc_entry is not None:
                    sc_chain, sc_off = sc_entry
            at = _unwrap_atomic_type(raw_qt)
            if at is not None:
                inner_t, tail = at
                tail_no_tmpl = _ast_strip_template_args(tail).strip()
                if "(" in tail_no_tmpl:
                    return _parse_paren_ptr_core(tail_no_tmpl)[0]
                tail_clean = re.sub(r"\[[^\]]*\]", "", _CV_QUAL_RE.sub("", tail_no_tmpl)).strip()
                if tail_clean.endswith("*"):
                    return True
                if not tail_clean:
                    return _type_is_ub_free_scalar(inner_t, _scope=sc_chain, _off=sc_off, _depth=_depth + 1)
                return False
            has_tmpl = "<" in raw_qt
            no_tmpl = _ast_strip_template_args(raw_qt).strip()
            if not no_tmpl:
                return False
            no_tmpl_ue = _UNNAMED_ENUM_RE.sub("UNNAMED_ENUM", no_tmpl)
            is_pptr, _ = _parse_paren_ptr_core(no_tmpl_ue)
            if is_pptr:
                return True
            s = _CV_QUAL_RE.sub("", no_tmpl_ue).strip()
            s = re.sub(r"\[[^\]]*\]", "", s).strip()
            if not s:
                return False
            if s.endswith("*"):
                return True
            # R55-L1 / R56-L1: Explicit Clang `enum ` prefix (with `(unnamed enum at ...:L:C)`
            # normalized so location parens are never mistaken for function declarators, while still
            # excluding references `&` and function types `(`) is ALWAYS an enum scalar!
            if s.startswith("enum ") and "&" not in s and "(" not in s:
                return True
            # R54-M1: Any other type containing `<...>` template arguments can NEVER match built-in
            # scalar tables (`_C_TYPE_BITWIDTH`, e.g. `N::size_t<int>[2]`) or lexical-scope aliases!
            if has_tmpl:
                return False
            if s in _C_TYPE_BITWIDTH or s in (
                "float", "double", "long double", "bool", "_Bool",
                "char", "wchar_t", "char16_t", "char32_t", "char8_t",
            ):
                return True
            # R52-L1 / R53-M1: Resolve lexical-scope type aliases / typedefs / unqualified C++ enums
            # when the raw type had no `<...>` template arguments.
            if sc_chain is not None and not any(ch.isspace() or ch in "()*&[]<>" for ch in s):
                td_nd = _lookup_type_decl_in_scope(s, sc_chain, sc_off, tag_only=False)
                if td_nd is not None:
                    td_k = td_nd.get("kind")
                    if td_k == "EnumDecl":
                        return True
                    if td_k in ("TypeAliasDecl", "TypedefDecl"):
                        aty = td_nd.get("type") or {}
                        aqt = str(aty.get("desugaredQualType") or aty.get("qualType") or "").strip()
                        if aqt and aqt != raw_qt:
                            td_sc, td_off = node_scope_by_obj.get(id(td_nd), (sc_chain, -1))
                            return _type_is_ub_free_scalar(aqt, _scope=td_sc, _off=td_off, _depth=_depth + 1)
            return False

        def _record_has_anon_record_member(rec_nd: dict[str, Any]) -> bool:
            """R48-M1: Detect anonymous union/struct members (unnamed non-bitfield FieldDecl or
            IndirectFieldDecl) whose nested default member initializers live inside an anonymous
            inner CXXRecordDecl rather than on a direct FieldDecl."""
            for ch in rec_nd.get("inner") or ():
                if not isinstance(ch, dict):
                    continue
                ck = ch.get("kind")
                if ck == "IndirectFieldDecl":
                    return True
                if ck == "FieldDecl" and not ch.get("isBitfield") and not str(ch.get("name") or ""):
                    return True
            return False

        def _field_default_init_is_ub_free(
            fld_nd: dict[str, Any],
            depth: int,
            active_recs: set[str],
            require_init: bool = False,
        ) -> bool:
            """R33-M6 / R34-M7 / R45-M1: Verify a single `FieldDecl`'s default initialization is UB-free —
            for bit-fields (`isBitfield`), inspect BOTH the width expression AND the in-class default
            initializer (never returning early on width alone!); when `require_init=True` (automatic-storage
            member read), scalar/array fields without an in-class initializer are rejected as indeterminate!"""
            expr_chs = [
                c for c in (fld_nd.get("inner") or ())
                if isinstance(c, dict) and not str(c.get("kind") or "").endswith("Attr")
            ]
            if fld_nd.get("isBitfield"):
                if fld_nd.get("hasInClassInitializer") and len(expr_chs) < 2:
                    return False
                for ech in expr_chs:
                    _, est = _eval_const_checked(ech, depth + 1)
                    if est != "ok" and not _init_is_provably_ub_free(ech, depth + 1, active_recs, require_init=require_init):
                        return False
                # R46-L2: Unnamed bit-field padding (`unsigned : 0;`, `int : 3;`) cannot be read or
                # initialized; once its width expression is verified UB-free, never require initialization!
                if not str(fld_nd.get("name") or ""):
                    return True
                if len(expr_chs) >= 2:
                    return True
            elif expr_chs:
                for ech in expr_chs:
                    _, est = _eval_const_checked(ech, depth + 1)
                    if est != "ok" and not _init_is_provably_ub_free(ech, depth + 1, active_recs, require_init=require_init):
                        return False
                return True
            fty = fld_nd.get("type") or {}
            fqt = str(fty.get("desugaredQualType") or fty.get("qualType") or "")
            if _type_is_ub_free_scalar(fqt, fld_nd):
                return not require_init
            frec = _clean_record_type_name(fqt)
            if frec:
                return _record_default_init_is_ub_free(frec, depth + 1, active_recs, require_init=require_init)
            return False

        def _record_value_init_is_def_init(
            rec_clean: str,
            depth: int,
            active_recs: set[str],
        ) -> bool:
            """R45-M1: Check whether value-initializing `rec_clean` (e.g. `{}` on automatic storage)
            definitely initializes EVERY non-static data member (zero-init for aggregates/implicit ctors,
            or explicit definite initialization by a user-provided 0-arg ctor)."""
            if depth > 48 or not rec_clean or rec_clean in active_recs:
                return False
            cands = records_idx.lookup(rec_clean)
            if len(cands) != 1:
                return False
            rec_nd = cands[0]
            if rec_nd.get("bases"):
                return False
            all_ctors = [
                c for c in (rec_nd.get("inner") or ())
                if isinstance(c, dict) and c.get("kind") == "CXXConstructorDecl"
            ]
            zero_ctors = [
                c for c in all_ctors
                if _is_zero_arg_ctor_sig(str((c.get("type") or {}).get("qualType") or ""))
            ]
            has_user_zero = any(
                (c.get("isImplicit") is not True)
                and not (c.get("explicitlyDefaulted") == "default" and not c.get("previousDecl"))
                for c in zero_ctors
            )
            if has_user_zero:
                return _record_default_init_is_ub_free(rec_clean, depth + 1, active_recs, require_init=True)
            if all_ctors and (len(zero_ctors) != 1 or zero_ctors[0].get("isDeleted") is True):
                return False
            active_recs.add(rec_clean)
            try:
                fields = [
                    c for c in (rec_nd.get("inner") or ())
                    if isinstance(c, dict) and c.get("kind") == "FieldDecl"
                ]
                if rec_nd.get("tagUsed") == "union":
                    # R47-M2 / R48-M1: Fail closed on unions with anonymous union/struct members (whose
                    # nested default member initializers live inside an anonymous inner CXXRecordDecl),
                    # verify all unnamed bit-field widths, and select the active default-member-initializer
                    # field (if present) rather than stopping at `fields[:1]`!
                    if _record_has_anon_record_member(rec_nd):
                        return False
                    for ubf in fields:
                        if ubf.get("isBitfield") and not str(ubf.get("name") or ""):
                            if not _field_default_init_is_ub_free(ubf, depth + 1, active_recs, require_init=True):
                                return False
                    init_flds = [f for f in fields if f.get("hasInClassInitializer")]
                    if len(init_flds) > 1:
                        return False
                    non_ubf_flds = [f for f in fields if not (f.get("isBitfield") and not str(f.get("name") or ""))]
                    target_flds = init_flds if init_flds else non_ubf_flds[:1]
                else:
                    target_flds = fields
                for fld in target_flds:
                    if fld.get("isBitfield") and not str(fld.get("name") or ""):
                        if not _field_default_init_is_ub_free(fld, depth + 1, active_recs, require_init=True):
                            return False
                        continue
                    if fld.get("hasInClassInitializer"):
                        if not _field_default_init_is_ub_free(fld, depth + 1, active_recs, require_init=True):
                            return False
                        continue
                    fty = fld.get("type") or {}
                    fqt = str(fty.get("desugaredQualType") or fty.get("qualType") or "")
                    if _type_is_ub_free_scalar(fqt, fld):
                        continue
                    frec = _clean_record_type_name(fqt)
                    if not frec or not _record_value_init_is_def_init(frec, depth + 1, active_recs):
                        return False
                return True
            finally:
                active_recs.discard(rec_clean)

        def _record_default_init_is_ub_free(
            rec_clean: str,
            depth: int,
            active_recs: set[str],
            require_init: bool = False,
        ) -> bool:
            """R32-M6 / R33-M6 / R33-L1 / R34-L1 / R34-L2 / R45-M1: Recursively verify 0-arg default
            construction of `rec_clean` (implicit, aggregate, or user-defined 0-arg including
            `noexcept`/`throw()`): ZERO base classes, EMPTY ctor body, every explicit `CXXCtorInitializer`
            (including `CXXDefaultInitExpr`) UB-free, AND every implicitly constructed active member field
            recursively UB-free (and definitely initialized when `require_init=True`!)."""
            if depth > 48 or not rec_clean or rec_clean in active_recs:
                return False
            cands = records_idx.lookup(rec_clean)
            if len(cands) != 1:
                return False
            rec_nd = cands[0]
            if rec_nd.get("bases"):
                return False
            is_union = rec_nd.get("tagUsed") == "union"
            active_recs.add(rec_clean)
            try:
                all_ctors = [
                    c for c in (rec_nd.get("inner") or ())
                    if isinstance(c, dict) and c.get("kind") == "CXXConstructorDecl"
                ]
                zero_ctors = [
                    c for c in all_ctors
                    if _is_zero_arg_ctor_sig(str((c.get("type") or {}).get("qualType") or ""))
                ]
                fields = [
                    c for c in (rec_nd.get("inner") or ())
                    if isinstance(c, dict) and c.get("kind") == "FieldDecl"
                ]
                fields_by_name = {str(f.get("name") or ""): f for f in fields if f.get("name")}
                if not all_ctors:
                    if is_union:
                        if _record_has_anon_record_member(rec_nd):
                            return False
                        for ubf in fields:
                            if ubf.get("isBitfield") and not str(ubf.get("name") or ""):
                                if not _field_default_init_is_ub_free(ubf, depth + 1, active_recs, require_init=require_init):
                                    return False
                        init_flds = [f for f in fields if f.get("hasInClassInitializer")]
                        if len(init_flds) > 1:
                            return False
                        non_ubf_flds = [f for f in fields if not (f.get("isBitfield") and not str(f.get("name") or ""))]
                        target_flds = init_flds if init_flds else non_ubf_flds[:1]
                        return all(_field_default_init_is_ub_free(f, depth + 1, active_recs, require_init=require_init) for f in target_flds)
                    return all(_field_default_init_is_ub_free(f, depth + 1, active_recs, require_init=require_init) for f in fields)
                if len(zero_ctors) != 1:
                    return False
                ctor_nd = zero_ctors[0]
                if ctor_nd.get("isDeleted") is True:
                    return False
                if ctor_nd.get("isImplicit") is True or (
                    ctor_nd.get("explicitlyDefaulted") == "default" and not ctor_nd.get("previousDecl")
                ):
                    if is_union:
                        if _record_has_anon_record_member(rec_nd):
                            return False
                        for ubf in fields:
                            if ubf.get("isBitfield") and not str(ubf.get("name") or ""):
                                if not _field_default_init_is_ub_free(ubf, depth + 1, active_recs, require_init=require_init):
                                    return False
                        init_flds = [f for f in fields if f.get("hasInClassInitializer")]
                        if len(init_flds) > 1 or (require_init and not init_flds):
                            return False
                        return all(_field_default_init_is_ub_free(f, depth + 1, active_recs, require_init=require_init) for f in init_flds)
                    return all(_field_default_init_is_ub_free(f, depth + 1, active_recs, require_init=require_init) for f in fields)
                # User-defined 0-arg constructor (with or without `noexcept`/`throw()`):
                has_empty_body = False
                inited_field_names: set[str] = set()
                for cch in ctor_nd.get("inner") or ():
                    if not isinstance(cch, dict):
                        continue
                    ck = cch.get("kind")
                    if ck == "CompoundStmt":
                        if cch.get("inner"):
                            return False
                        has_empty_body = True
                    elif ck == "CXXCtorInitializer":
                        init_meta = cch.get("anyInit") or cch.get("field") or {}
                        init_fnm = str(init_meta.get("name") or "") if isinstance(init_meta, dict) else ""
                        if init_fnm:
                            inited_field_names.add(init_fnm)
                        ci_exprs = [x for x in (cch.get("inner") or ()) if isinstance(x, dict)]
                        if len(ci_exprs) != 1:
                            return False
                        ci0 = ci_exprs[0]
                        if ci0.get("kind") == "CXXDefaultInitExpr":
                            # R34-L1: Resolve in-class default initializer via child or FieldDecl!
                            di_chs = [x for x in (ci0.get("inner") or ()) if isinstance(x, dict)]
                            if di_chs:
                                for dc in di_chs:
                                    _, dst = _eval_const_checked(dc, depth + 1)
                                    if dst != "ok" and not _init_is_provably_ub_free(dc, depth + 1, active_recs, require_init=require_init):
                                        return False
                            elif init_fnm in fields_by_name:
                                if not _field_default_init_is_ub_free(fields_by_name[init_fnm], depth + 1, active_recs, require_init=require_init):
                                    return False
                            else:
                                return False
                        else:
                            _, cst = _eval_const_checked(ci0, depth + 1)
                            if cst != "ok" and not _init_is_provably_ub_free(ci0, depth + 1, active_recs, require_init=require_init):
                                return False
                    elif not str(ck or "").endswith("Attr"):
                        return False
                if not has_empty_body:
                    return False
                if is_union:
                    if require_init and len(inited_field_names) != 1:
                        return False
                else:
                    for fld in fields:
                        fnm = str(fld.get("name") or "")
                        if fnm and fnm in inited_field_names:
                            continue
                        if not _field_default_init_is_ub_free(fld, depth + 1, active_recs, require_init=require_init):
                            return False
                return True
            finally:
                active_recs.discard(rec_clean)

        def _init_is_provably_ub_free(
            nd: dict[str, Any] | None,
            depth: int = 0,
            active_recs: set[str] | None = None,
            in_fn_body: bool = False,
            require_init: bool = False,
        ) -> bool:
            """R31-M5 / R32-M6 / R33-M6 / R33-L1 / R34-M6 / R34-M7 / R34-L1 / R34-L2 / R43-M1 / R43-M2 /
            R44-M1 / R44-M2 / R45-M1 / R45-L1: Strict ALLOWLIST of provably UB-free non-integer constant
            initializers. When `require_init=True` (reading a member/element of an automatic-storage `const`
            object), ALSO requires definite initialization of every reachable field/element!"""
            if not isinstance(nd, dict) or depth > 64:
                return False
            act = active_recs if active_recs is not None else set()
            k = nd.get("kind")
            if k in (
                "SourceLocExpr", "StringLiteral", "CharacterLiteral", "IntegerLiteral",
                "CXXBoolLiteralExpr", "UnaryExprOrTypeTraitExpr", "CXXNoexceptExpr",
            ):
                return True
            if k == "FloatingLiteral":
                try:
                    fv = float(nd.get("value"))
                    return math.isfinite(fv)
                except (TypeError, ValueError):
                    return False
            if k == "CXXDefaultInitExpr":
                di_chs = [c for c in (nd.get("inner") or ()) if isinstance(c, dict)]
                if not di_chs:
                    return False
                for dc in di_chs:
                    _, dst = _eval_const_checked(dc, depth + 1)
                    if dst != "ok" and not _init_is_provably_ub_free(dc, depth + 1, act, in_fn_body, require_init=require_init):
                        return False
                return True
            if k == "ImplicitValueInitExpr":
                vty = nd.get("type") or {}
                vqt = str(vty.get("desugaredQualType") or vty.get("qualType") or "")
                if _type_is_ub_free_scalar(vqt, nd):
                    return True
                vrec = _clean_record_type_name(vqt)
                if not vrec:
                    return False
                return (
                    _record_value_init_is_def_init(vrec, depth + 1, act)
                    if require_init
                    else _record_default_init_is_ub_free(vrec, depth + 1, act)
                )
            if k in ("ParenExpr", "ConstantExpr", "ExprWithCleanups", "MaterializeTemporaryExpr"):
                ch = nd.get("inner") or []
                return len(ch) == 1 and _init_is_provably_ub_free(ch[0], depth + 1, act, in_fn_body, require_init=require_init)
            if k == "ImplicitCastExpr":
                if (nd.get("castKind") or "") not in _UB_FREE_IMPLICIT_CASTS:
                    return False
                ch = nd.get("inner") or []
                return len(ch) == 1 and _init_is_provably_ub_free(ch[0], depth + 1, act, in_fn_body, require_init=require_init)
            if k in ("MemberExpr", "ArraySubscriptExpr"):
                # R43-M2 / R44-M1 / R45-M1 / R45-L1: Allow pure in-bounds member/subscript chain (including
                # pointer-element fixed arrays `int *[2]` while rejecting pointer-to-array `int (*)[2]`)
                # rooted at a non-extern `const` variable whose own initializer is UB-free AND definitely
                # initialized (for automatic storage) AND whose union reads are active or proven CIS!
                cur_me: dict[str, Any] | None = nd
                steps_me = 0
                ok_chain = True
                while isinstance(cur_me, dict) and steps_me < 48:
                    steps_me += 1
                    mk_i = cur_me.get("kind")
                    if mk_i == "MemberExpr":
                        mc_i = cur_me.get("inner") or []
                        base_i = mc_i[0] if len(mc_i) == 1 and isinstance(mc_i[0], dict) else None
                        if cur_me.get("isArrow") is True:
                            ub_i = base_i
                            while isinstance(ub_i, dict) and ub_i.get("kind") in ("ParenExpr", "ImplicitCastExpr"):
                                if ub_i.get("kind") == "ImplicitCastExpr" and (ub_i.get("castKind") or "") not in _UB_FREE_IMPLICIT_CASTS:
                                    ub_i = None
                                    break
                                uii = ub_i.get("inner") or []
                                ub_i = uii[0] if len(uii) == 1 and isinstance(uii[0], dict) else None
                            if isinstance(ub_i, dict) and ub_i.get("kind") == "UnaryOperator" and ub_i.get("opcode") == "&":
                                aii = ub_i.get("inner") or []
                                cur_me = aii[0] if len(aii) == 1 and isinstance(aii[0], dict) else None
                                continue
                            ok_chain = False
                            break
                        cur_me = base_i
                    elif mk_i == "ArraySubscriptExpr":
                        ac_i = [c for c in (cur_me.get("inner") or ()) if isinstance(c, dict)]
                        if len(ac_i) != 2:
                            ok_chain = False
                            break
                        t0_i = str((ac_i[0].get("type") or {}).get("desugaredQualType") or (ac_i[0].get("type") or {}).get("qualType") or "")
                        if "*" in _ast_strip_template_args(t0_i) or "[" in _ast_strip_template_args(t0_i):
                            arr_ci, idx_ci = ac_i[0], ac_i[1]
                        else:
                            arr_ci, idx_ci = ac_i[1], ac_i[0]
                        iv_i, ist_i = _eval_const_checked(idx_ci, depth + 1)
                        if ist_i != "ok" or not isinstance(iv_i, int) or iv_i < 0:
                            ok_chain = False
                            break
                        # R45-L1 / R46-L3: Unwrap ArrayToPointerDecay and require the OUTERMOST declarator to be
                        # an explicit fixed-size array (allowing `int *[2]`, `int (*const[2])[3]`, `void (*[2])(int)`,
                        # while strictly rejecting `int *`, `int (*)[3]`, `int (*(*)[2])[3]`, `int (&)[2]`, `int[]`)!
                        arr_orig = arr_ci
                        while isinstance(arr_orig, dict) and arr_orig.get("kind") in ("ParenExpr", "ImplicitCastExpr"):
                            if arr_orig.get("kind") == "ImplicitCastExpr" and (arr_orig.get("castKind") or "") not in _UB_FREE_IMPLICIT_CASTS:
                                arr_orig = None
                                break
                            aqi = arr_orig.get("inner") or []
                            arr_orig = aqi[0] if len(aqi) == 1 and isinstance(aqi[0], dict) else None
                        if not isinstance(arr_orig, dict):
                            ok_chain = False
                            break
                        a_ty = arr_orig.get("type") or {}
                        a_qt = str(a_ty.get("desugaredQualType") or a_ty.get("qualType") or "").strip()
                        outer_dim = _extract_outermost_array_bound(a_qt)
                        if outer_dim is None or iv_i >= outer_dim:
                            ok_chain = False
                            break
                        cur_me = arr_orig
                    elif mk_i == "UnaryOperator" and cur_me.get("opcode") == "*":
                        ui_i = cur_me.get("inner") or []
                        ub_i = ui_i[0] if len(ui_i) == 1 and isinstance(ui_i[0], dict) else None
                        while isinstance(ub_i, dict) and ub_i.get("kind") in ("ParenExpr", "ImplicitCastExpr"):
                            if ub_i.get("kind") == "ImplicitCastExpr" and (ub_i.get("castKind") or "") not in _UB_FREE_IMPLICIT_CASTS:
                                ub_i = None
                                break
                            ui2 = ub_i.get("inner") or []
                            ub_i = ui2[0] if len(ui2) == 1 and isinstance(ui2[0], dict) else None
                        if isinstance(ub_i, dict) and ub_i.get("kind") == "UnaryOperator" and ub_i.get("opcode") == "&":
                            aii = ub_i.get("inner") or []
                            cur_me = aii[0] if len(aii) == 1 and isinstance(aii[0], dict) else None
                            continue
                        ok_chain = False
                        break
                    elif mk_i in ("ParenExpr", "ImplicitCastExpr"):
                        if mk_i == "ImplicitCastExpr" and (cur_me.get("castKind") or "") not in _UB_FREE_IMPLICIT_CASTS:
                            ok_chain = False
                            break
                        mc_i = cur_me.get("inner") or []
                        cur_me = mc_i[0] if len(mc_i) == 1 and isinstance(mc_i[0], dict) else None
                    elif mk_i == "DeclRefExpr":
                        break
                    else:
                        ok_chain = False
                        break
                if not ok_chain or not isinstance(cur_me, dict) or cur_me.get("kind") != "DeclRefExpr":
                    return False
                ref_r = cur_me.get("referencedDecl") or {}
                if ref_r.get("kind") != "VarDecl":
                    return False
                rid_r = str(ref_r.get("id") or "")
                vd_r = var_by_id.get(rid_r)
                var_tok = f"VAR:{rid_r}"
                if (
                    vd_r is None
                    or not rid_r
                    or var_tok in act
                    or rid_r not in var_is_const_nonvol
                    or ((not in_fn_body) and rid_r not in var_is_file_or_static)
                    or str(vd_r.get("storageClass") or "") == "extern"
                ):
                    return False
                # R45-M1: Static-storage objects are zero-initialized before construction; automatic-storage
                # `const` locals MUST prove definite initialization of their fields/elements!
                need_root_init = (rid_r not in var_is_file_or_static)
                act.add(var_tok)
                try:
                    init_r = _decl_init_expr(vd_r)
                    if init_r is not None:
                        _, rst = _eval_const_checked(init_r, depth + 1)
                        if rst != "ok" and not _init_is_provably_ub_free(
                            init_r, depth + 1, act,
                            in_fn_body=(rid_r not in var_is_file_scope),
                            require_init=need_root_init,
                        ):
                            return False
                    else:
                        if rid_r not in var_is_file_or_static:
                            return False
                        rty_d = vd_r.get("type") or {}
                        rqt_d = str(rty_d.get("desugaredQualType") or rty_d.get("qualType") or "")
                        if not _type_is_ub_free_scalar(rqt_d, vd_r):
                            rrec_d = _clean_record_type_name(rqt_d)
                            if not rrec_d or not _record_default_init_is_ub_free(rrec_d, depth + 1, act):
                                return False
                    if is_cpp and _member_expr_reads_inactive_union(nd, in_fn_body):
                        return False
                    return True
                finally:
                    act.discard(var_tok)
            if k == "CXXConstructExpr":
                rec_ty = nd.get("type") or {}
                rec_raw = str(rec_ty.get("desugaredQualType") or rec_ty.get("qualType") or "")
                rec_clean = _clean_record_type_name(rec_raw)
                ctor_sig = str((nd.get("ctorType") or {}).get("qualType") or "")
                ctor_args = [c for c in (nd.get("inner") or ()) if isinstance(c, dict)]
                if not ctor_args and _is_zero_arg_ctor_sig(ctor_sig):
                    if require_init and (nd.get("zeroing") is True or nd.get("requiresZeroInitialization") is True):
                        return _record_value_init_is_def_init(rec_clean, depth + 1, act)
                    return _record_default_init_is_ub_free(rec_clean, depth + 1, act, require_init=require_init)
                cands = records_idx.lookup(rec_clean)
                if len(cands) != 1:
                    return False
                rec_nd = cands[0]
                if rec_nd.get("bases"):
                    return False
                matching_ctors = [
                    c for c in (rec_nd.get("inner") or ())
                    if isinstance(c, dict)
                    and c.get("kind") == "CXXConstructorDecl"
                    and str((c.get("type") or {}).get("qualType") or "") == ctor_sig
                ]
                if len(matching_ctors) != 1 or matching_ctors[0].get("isImplicit") is not True:
                    return False
                for rch in rec_nd.get("inner") or ():
                    if isinstance(rch, dict) and rch.get("kind") == "FieldDecl":
                        if not _field_default_init_is_ub_free(rch, depth + 1, act):
                            return False
                return all(_init_is_provably_ub_free(a, depth + 1, act, in_fn_body, require_init=require_init) for a in ctor_args)
            if k == "InitListExpr":
                # R34-M6: Clang puts elements of partially initialized arrays into `array_filler`!
                inits = [
                    c for c in (list(nd.get("inner") or ()) + list(nd.get("array_filler") or ()))
                    if isinstance(c, dict)
                ]
                il_ty = nd.get("type") or {}
                il_qt = str(il_ty.get("desugaredQualType") or il_ty.get("qualType") or "")
                is_arr = "[" in il_qt
                if not is_arr and not _type_is_ub_free_scalar(il_qt, nd):
                    rec_clean = _clean_record_type_name(il_qt)
                    cands = records_idx.lookup(rec_clean)
                    if len(cands) != 1:
                        return False
                    rec_nd = cands[0]
                    bases_il = [b for b in (rec_nd.get("bases") or ()) if isinstance(b, dict)]
                    if any(b.get("isVirtual") for b in bases_il):
                        return False
                    n_bases_il = len(bases_il)
                    flds = [
                        c for c in (rec_nd.get("inner") or ())
                        if isinstance(c, dict) and c.get("kind") == "FieldDecl"
                    ]
                    if rec_nd.get("tagUsed") == "union":
                        if n_bases_il > 0:
                            return False
                        # R34-L2: A union aggregate initializer initializes ONLY its selected active member!
                        sel_meta = nd.get("field") if isinstance(nd.get("field"), dict) else {}
                        sel_id = str(sel_meta.get("id") or "")
                        sel_nm = str(sel_meta.get("name") or "")
                        sel_fld = next(
                            (f for f in flds if (sel_id and str(f.get("id") or "") == sel_id) or (sel_nm and str(f.get("name") or "") == sel_nm)),
                            flds[0] if flds else None,
                        )
                        if inits:
                            if len(inits) != 1:
                                return False
                            ch0 = inits[0]
                            if ch0.get("kind") == "CXXDefaultInitExpr":
                                if ch0.get("inner"):
                                    return _init_is_provably_ub_free(ch0, depth + 1, act, in_fn_body, require_init=require_init)
                                return sel_fld is not None and _field_default_init_is_ub_free(sel_fld, depth + 1, act, require_init=require_init)
                            _, cst0 = _eval_const_checked(ch0, depth + 1)
                            return cst0 == "ok" or _init_is_provably_ub_free(ch0, depth + 1, act, in_fn_body, require_init=require_init)
                        if sel_fld is None:
                            return False
                        if require_init and not sel_fld.get("hasInClassInitializer"):
                            s_qt = str((sel_fld.get("type") or {}).get("desugaredQualType") or (sel_fld.get("type") or {}).get("qualType") or "")
                            if _type_is_ub_free_scalar(s_qt, sel_fld):
                                return True
                            s_rec = _clean_record_type_name(s_qt)
                            return bool(s_rec) and _record_value_init_is_def_init(s_rec, depth + 1, act)
                        return _field_default_init_is_ub_free(sel_fld, depth + 1, act, require_init=require_init)
                    # R39-M1: Verify leading direct base-class initializer slots before member slots,
                    # and exclude unnamed bit-fields (`int : 0;`) from aggregate field slots!
                    for idx_b, base_d in enumerate(bases_il):
                        if idx_b < len(inits):
                            ch_b = inits[idx_b]
                            _, cst_b = _eval_const_checked(ch_b, depth + 1)
                            if cst_b != "ok" and not _init_is_provably_ub_free(ch_b, depth + 1, act, in_fn_body, require_init=require_init):
                                return False
                        else:
                            bty = base_d.get("type") or {}
                            bqt = str(bty.get("desugaredQualType") or bty.get("qualType") or "")
                            brec = _clean_record_type_name(bqt)
                            ok_b = (
                                _record_value_init_is_def_init(brec, depth + 1, act)
                                if require_init
                                else _record_default_init_is_ub_free(brec, depth + 1, act)
                            )
                            if not ok_b:
                                return False
                    aggr_flds_il = [f for f in flds if not (f.get("isBitfield") and not str(f.get("name") or ""))]
                    fld_inits = inits[n_bases_il:]
                    for idx_i, ch_i in enumerate(fld_inits):
                        if ch_i.get("kind") == "CXXDefaultInitExpr":
                            if ch_i.get("inner"):
                                if not _init_is_provably_ub_free(ch_i, depth + 1, act, in_fn_body, require_init=require_init):
                                    return False
                            elif idx_i >= len(aggr_flds_il) or not _field_default_init_is_ub_free(aggr_flds_il[idx_i], depth + 1, act, require_init=require_init):
                                return False
                        else:
                            _, cst_i = _eval_const_checked(ch_i, depth + 1)
                            if cst_i != "ok" and not _init_is_provably_ub_free(ch_i, depth + 1, act, in_fn_body, require_init=require_init):
                                return False
                    # Check any trailing uninitialized fields of non-union record (value-initialized in `{}`!)
                    for fld_rem in aggr_flds_il[len(fld_inits):]:
                        if require_init and not fld_rem.get("hasInClassInitializer"):
                            fr_qt = str((fld_rem.get("type") or {}).get("desugaredQualType") or (fld_rem.get("type") or {}).get("qualType") or "")
                            if _type_is_ub_free_scalar(fr_qt, fld_rem):
                                continue
                            fr_rec = _clean_record_type_name(fr_qt)
                            if not fr_rec or not _record_value_init_is_def_init(fr_rec, depth + 1, act):
                                return False
                        elif not _field_default_init_is_ub_free(fld_rem, depth + 1, act, require_init=require_init):
                            return False
                    return True
                if is_arr and not _type_is_ub_free_scalar(il_qt, nd):
                    # R35-L1 / R36-L2: Match the OUTERMOST array dimension (handling BOTH 1D `B[N]` AND
                    # multi-D `B[M][N]` because each inner `InitListExpr` recursively validates its own bound)!
                    raw_inners = [c for c in (nd.get("inner") or ()) if isinstance(c, dict)]
                    has_filler = bool(nd.get("array_filler"))
                    m_arr_n = re.search(r"\[(\d+)\]", _ast_strip_template_args(il_qt))
                    fully_explicit_dim = (
                        (not has_filler)
                        and m_arr_n is not None
                        and len(raw_inners) == int(m_arr_n.group(1))
                    )
                    if not fully_explicit_dim and not has_filler:
                        elem_rec = _clean_record_type_name(il_qt)
                        ok_er = (
                            _record_value_init_is_def_init(elem_rec, depth + 1, act)
                            if require_init
                            else _record_default_init_is_ub_free(elem_rec, depth + 1, act)
                        )
                        if not ok_er:
                            return False
                for ch_i in inits:
                    _, cst_i = _eval_const_checked(ch_i, depth + 1)
                    if cst_i != "ok" and not _init_is_provably_ub_free(ch_i, depth + 1, act, in_fn_body, require_init=require_init):
                        return False
                return True
            return False

        # R35-M8 / R36-M5 / R36-L1 / R37-M4..M8/L1/L3 / R38-M1..M5/M8/L2/L3:
        # LAZY, strictly-budgeted, memoized C++ union active-member & CIS verifier!
        union_resolve_budget = [256]
        layout_compat_memo: dict[tuple[str, str], bool] = {}
        _LAYOUT_ATTRS = frozenset({"AlignedAttr", "PackedAttr", "MaxFieldAlignmentAttr", "NoUniqueAddressAttr"})

        def _node_has_layout_attr(nd: dict[str, Any]) -> bool:
            """R38-M5: Detect any alignment/packing/layout attribute on a field OR enclosing record!"""
            return any(
                isinstance(c, dict) and c.get("kind") in _LAYOUT_ATTRS
                for c in (nd.get("inner") or ())
            )

        def _is_standard_layout_rec(rec_nd: dict[str, Any]) -> bool:
            dd = rec_nd.get("definitionData")
            return isinstance(dd, dict) and dd.get("isStandardLayout") is True

        def _strip_only_top_level_cv(qt: str) -> str:
            """R37-M7: Strip ONLY top-level `const`/`volatile`/`restrict` qualifiers, preserving ALL
            pointee CV qualifiers (`const int *` stays `const int *`, while `int * const` -> `int *`
            and `const int` -> `int`)!"""
            s = qt.strip()
            if not s:
                return ""
            no_tmpl = _ast_strip_template_args(s)
            pdepth = 0
            bdepth = 0
            last_star = -1
            for idx_c, ch in enumerate(no_tmpl):
                if ch == "(":
                    pdepth += 1
                elif ch == ")":
                    pdepth = max(0, pdepth - 1)
                elif ch == "[":
                    bdepth += 1
                elif ch == "]":
                    bdepth = max(0, bdepth - 1)
                elif ch == "*" and pdepth == 0 and bdepth == 0:
                    last_star = idx_c
            if last_star >= 0:
                star_pos = s.rfind("*")
                if star_pos >= 0:
                    head = s[: star_pos + 1]
                    tail = re.sub(r"\b(?:const|volatile|restrict)\b", "", s[star_pos + 1 :]).strip()
                    return f"{head} {tail}".strip() if tail else head
                return s
            s = re.sub(r"^(?:(?:const|volatile|restrict)\b\s*)+", "", s).strip()
            s = re.sub(r"(?:\s*\b(?:const|volatile|restrict)\b)+(?=\s*(?:\[|$))", "", s).strip()
            return s

        def _extract_bitfield_width(fld_nd: dict[str, Any]) -> int | None:
            """R38-L2: Use Clang's own compiler-evaluated `ConstantExpr.value` for a successfully compiled
            bit-field width (handling `alignof(int)`, `sizeof(...)`, arithmetic exprs), falling back to
            `_eval_const_checked` when no `ConstantExpr` wrapper is present."""
            w_chs = [c for c in (fld_nd.get("inner") or ()) if isinstance(c, dict) and not str(c.get("kind") or "").endswith("Attr")]
            if not w_chs:
                return None
            w0 = w_chs[0]
            if w0.get("kind") == "ConstantExpr" and w0.get("value") is not None:
                try:
                    return int(str(w0["value"]))
                except ValueError:
                    pass
            wv, wst = _eval_const_checked(w0, 0)
            return wv if (wst == "ok" and isinstance(wv, int)) else None

        def _extract_outermost_array_bound(qt: str) -> int | None:
            """R46-L3 / R49-L1 / R51-L1: Extract the outermost fixed-size array bound from a C/C++ Clang
            `qualType`, unwrapping `_Atomic(...)` wrappers first so outer dimensions (`_Atomic(int (O::*)[3])[2]`
            -> 2, `_Atomic(int) (*const[2])[3]` -> 2) are never confused with inner pointee dimensions (`[3]`),
            and sharing `_parse_paren_ptr_core` with `_type_is_ub_free_scalar`."""
            no_tmpl = _UNNAMED_ENUM_RE.sub("UNNAMED_ENUM", _ast_strip_template_args(qt).strip())
            if not no_tmpl or "[" not in no_tmpl:
                return None
            at = _unwrap_atomic_type(no_tmpl)
            if at is not None:
                _, tail = at
                if not tail or "[" not in tail:
                    return None
                if "(" in tail:
                    is_pptr, outer_dim = _parse_paren_ptr_core(tail)
                    return outer_dim if is_pptr else None
                if re.search(r"\[\s*\]", tail) or not re.search(r"\[\d+\]\s*$", tail):
                    return None
                m_af = re.search(r"\[(\d+)\]", tail)
                return int(m_af.group(1)) if m_af else None
            if "(" not in no_tmpl:
                if re.search(r"\[\s*\]", no_tmpl) or not re.search(r"\[\d+\]\s*$", no_tmpl):
                    return None
                m_f = re.search(r"\[(\d+)\]", no_tmpl)
                return int(m_f.group(1)) if m_f else None
            is_pptr, outer_dim = _parse_paren_ptr_core(no_tmpl)
            return outer_dim if is_pptr else None

        def _extract_array_dims_and_elem(qt: str) -> tuple[list[int] | None, str]:
            """R38-M4: Extract explicit array dimension bounds `[M][N]` OUTSIDE `<...>` (returning
            `(None, qt)` on flexible/incomplete `[]`), leaving pointers intact so `I[2]` NEVER collapses
            to `I[1]` or `I`!"""
            no_tmpl = _ast_strip_template_args(qt)
            if "[" not in no_tmpl:
                return ([], qt)
            # Reject pointer-to-array `I (*)[2]` or incomplete `I[]`
            if re.search(r"\[\s*\]", no_tmpl) or "(" in no_tmpl:
                return (None, qt)
            dims = [int(m) for m in re.findall(r"\[(\d+)\]", no_tmpl)]
            if not dims:
                return (None, qt)
            elem = re.sub(r"(?:\s*\[\d+\])+\s*$", "", qt).strip()
            return (dims, elem)

        _BUILTIN_CANON_MAP: dict[str, str] = {
            "void": "void",
            "bool": "bool",
            "_Bool": "bool",
            "char": "char",
            "signed char": "signed char",
            "unsigned char": "unsigned char",
            "wchar_t": "wchar_t",
            "char8_t": "char8_t",
            "char16_t": "char16_t",
            "char32_t": "char32_t",
            "short": "short",
            "short int": "short",
            "signed short": "short",
            "signed short int": "short",
            "unsigned short": "unsigned short",
            "unsigned short int": "unsigned short",
            "int": "int",
            "signed": "int",
            "signed int": "int",
            "unsigned": "unsigned int",
            "unsigned int": "unsigned int",
            "long": "long",
            "long int": "long",
            "signed long": "long",
            "signed long int": "long",
            "unsigned long": "unsigned long",
            "unsigned long int": "unsigned long",
            "long long": "long long",
            "long long int": "long long",
            "signed long long": "long long",
            "signed long long int": "long long",
            "unsigned long long": "unsigned long long",
            "unsigned long long int": "unsigned long long",
            "__int128": "__int128",
            "unsigned __int128": "unsigned __int128",
            "float": "float",
            "double": "double",
            "long double": "long double",
            "decltype(nullptr)": "nullptr_t",
        }

        def _apply_cv_to_canon(c_ty: tuple[Any, ...], cv_set: set[str], *, top_level: bool) -> tuple[Any, ...]:
            if top_level:
                while c_ty[0] == "qual":
                    c_ty = c_ty[2]
                return c_ty
            if not cv_set:
                return c_ty
            if c_ty[0] == "arr":
                # C++ [dcl.array]: cv-qualifiers on an array apply to its element type!
                return ("arr", c_ty[1], _apply_cv_to_canon(c_ty[2], cv_set, top_level=False))
            if c_ty[0] == "qual":
                merged = tuple(sorted(set(c_ty[1]) | cv_set))
                return ("qual", merged, c_ty[2])
            return ("qual", tuple(sorted(cv_set)), c_ty)

        def _canon_from_clang_type_node(
            t_nd: dict[str, Any] | None,
            *,
            top_level: bool,
            depth: int = 0,
        ) -> tuple[Any, ...] | None:
            """R40-M1: Extract exact compiler-resolved canonical type from Clang's Type AST
            (attached to every `TypeAliasDecl`/`TypedefDecl`), resolving typedefs, arrays, pointers,
            qualifiers, and canonical `RecordDecl`/`EnumDecl` IDs without string-spelling guesswork!"""
            if not isinstance(t_nd, dict) or depth > 32:
                return None
            tk = t_nd.get("kind")
            inn = [c for c in (t_nd.get("inner") or ()) if isinstance(c, dict)]
            if tk in ("ElaboratedType", "TypedefType", "ParenType", "DecayedType", "AdjustedType", "AttributedType"):
                if tk == "AttributedType":
                    return None  # Fail closed on attributed type aliases
                return _canon_from_clang_type_node(inn[0], top_level=top_level, depth=depth + 1) if inn else None
            if tk == "QualType":
                if not inn:
                    return None
                if top_level:
                    return _canon_from_clang_type_node(inn[0], top_level=True, depth=depth + 1)
                q_str = str(t_nd.get("qualifiers") or "")
                q_set = {w for w in q_str.split() if w in ("const", "volatile", "restrict")}
                if not q_set:
                    qt_s = str((t_nd.get("type") or {}).get("qualType") or "")
                    for w in ("const", "volatile", "restrict"):
                        if re.search(rf"\b{w}\b", qt_s):
                            q_set.add(w)
                sub = _canon_from_clang_type_node(inn[0], top_level=False, depth=depth + 1)
                return _apply_cv_to_canon(sub, q_set, top_level=False) if sub is not None else None
            if tk == "ConstantArrayType":
                sz = t_nd.get("size")
                if not isinstance(sz, int) or sz < 0 or not inn:
                    return None
                sub = _canon_from_clang_type_node(inn[0], top_level=top_level, depth=depth + 1)
                return ("arr", sz, sub) if sub is not None else None
            if tk == "PointerType":
                if not inn:
                    return None
                sub = _canon_from_clang_type_node(inn[0], top_level=False, depth=depth + 1)
                return ("ptr", sub) if sub is not None else None
            if tk == "RecordType":
                decl_m = t_nd.get("decl") or {}
                did = str(decl_m.get("id") or "")
                return ("rec", _canon_decl_id(did)) if did else None
            if tk == "EnumType":
                decl_m = t_nd.get("decl") or {}
                did = str(decl_m.get("id") or "")
                return ("enum", _canon_decl_id(did)) if did else None
            if tk == "BuiltinType":
                bqt = re.sub(r"\s+", " ", str((t_nd.get("type") or {}).get("qualType") or "")).strip()
                cb = _BUILTIN_CANON_MAP.get(bqt)
                return ("builtin", cb) if cb else None
            return None

        def _split_qual_segments(name_s: str) -> tuple[bool, list[str]]:
            s_q = name_s.strip()
            leading_root = s_q.startswith("::")
            if leading_root:
                s_q = s_q[2:].strip()
            segs: list[str] = []
            cur_chars: list[str] = []
            adepth = 0
            i_q = 0
            n_q = len(s_q)
            while i_q < n_q:
                ch_q = s_q[i_q]
                if ch_q == "<":
                    adepth += 1
                    cur_chars.append(ch_q)
                    i_q += 1
                elif ch_q == ">":
                    adepth = max(0, adepth - 1)
                    cur_chars.append(ch_q)
                    i_q += 1
                elif adepth == 0 and ch_q == ":" and i_q + 1 < n_q and s_q[i_q + 1] == ":":
                    segs.append("".join(cur_chars).strip())
                    cur_chars = []
                    i_q += 2
                else:
                    cur_chars.append(ch_q)
                    i_q += 1
            segs.append("".join(cur_chars).strip())
            return leading_root, segs

        def _decl_or_ns_to_scope_key(item: Any) -> str | None:
            if isinstance(item, str):
                return item
            if not isinstance(item, dict):
                return None
            dk = item.get("kind")
            if dk in ("CXXRecordDecl", "RecordDecl", "ClassTemplateSpecializationDecl"):
                cid = _canon_decl_id(str(item.get("id") or ""))
                return rec_sc_by_canon_id.get(cid)
            if dk in ("TypeAliasDecl", "TypedefDecl"):
                t_chs = [c for c in (item.get("inner") or ()) if isinstance(c, dict)]
                if not t_chs:
                    return None
                ac = _canon_from_clang_type_node(t_chs[0], top_level=True, depth=0)
                if ac is not None and ac[0] == "rec":
                    return rec_sc_by_canon_id.get(ac[1])
                return None
            return None

        def _resolve_base_rec_sc(
            base_d: dict[str, Any],
            owner_parent_chain: tuple[str, ...],
            owner_off: int,
            depth: int,
        ) -> str | None:
            if depth > 16:
                return None
            bty = base_d.get("type") or {}
            bqt = str(bty.get("qualType") or bty.get("desugaredQualType") or "").strip()
            if not bqt:
                return None
            bqt = re.sub(r"^(?:struct|class|union)\b\s*", "", bqt).strip()
            if "<" in bqt:
                cands = records_idx.lookup(bqt)
                if len(cands) != 1:
                    return None
                cid = _canon_decl_id(str(cands[0].get("id") or ""))
                return rec_sc_by_canon_id.get(cid)
            st_b, b_item = _lookup_in_chain(
                bqt, owner_parent_chain, owner_off, tag_only=False, want_scope=True, depth=depth + 1
            )
            if st_b != "ok":
                return None
            return _decl_or_ns_to_scope_key(b_item)

        def _lookup_in_single_scope(
            leaf: str,
            sc_k: str,
            use_offset: int,
            *,
            tag_only: bool,
            want_scope: bool,
            depth: int,
            visited_rec_scs: frozenset[str] = frozenset(),
        ) -> tuple[str, Any]:
            """3-state scoped lookup (`"ok"`, `"not_found"`, `"fail_closed"`).
            R41-M1: NEVER skips over an unresolvable base class or `using` directive to pick a wrong
            enclosing/global declaration!"""
            if depth > 24:
                return ("fail_closed", None)
            if any(u_off < 0 or use_offset < 0 or u_off < use_offset for u_off in (scope_using_offsets.get(sc_k) or ())):
                return ("fail_closed", None)
            entries = (scope_type_decls.get(sc_k) or {}).get(leaf) or []
            valid = [
                (off, nd_d) for off, nd_d in entries
                if (not tag_only or nd_d.get("kind") not in ("TypeAliasDecl", "TypedefDecl"))
                and (use_offset < 0 or off < 0 or off < use_offset)
            ]
            if valid:
                valid.sort(key=lambda x: x[0])
                return ("ok", valid[-1][1])
            if want_scope and (not tag_only):
                ns_hit = (scope_child_ns.get(sc_k) or {}).get(leaf)
                if ns_hit:
                    return ("ok", ns_hit)
            # Check direct & transitive base classes for record scopes BEFORE walking outward!
            if sc_k in rec_bases_by_rec_sc and sc_k not in visited_rec_scs:
                bases_l, owner_pchain, owner_off = rec_bases_by_rec_sc[sc_k]
                if bases_l:
                    nxt_vis = visited_rec_scs | {sc_k}
                    base_hits: list[Any] = []
                    for bd in bases_l:
                        b_sc = _resolve_base_rec_sc(bd, owner_pchain, owner_off, depth + 1)
                        if not b_sc:
                            return ("fail_closed", None)
                        bst, bval = _lookup_in_single_scope(
                            leaf, b_sc, -1, tag_only=tag_only, want_scope=want_scope, depth=depth + 1, visited_rec_scs=nxt_vis,
                        )
                        if bst == "fail_closed":
                            return ("fail_closed", None)
                        if bst == "ok":
                            base_hits.append(bval)
                    if base_hits:
                        # Ambiguous lookup across multiple bases -> fail closed!
                        hit_ids = {
                            (
                                _canon_decl_id(str(h.get("id") or "")) if isinstance(h, dict) else str(h)
                            )
                            for h in base_hits
                        }
                        if len(hit_ids) != 1:
                            return ("fail_closed", None)
                        return ("ok", base_hits[0])
            return ("not_found", None)

        def _lookup_in_chain(
            name_raw: str,
            scope_chain: tuple[str, ...],
            use_offset: int,
            *,
            tag_only: bool,
            want_scope: bool,
            depth: int = 0,
        ) -> tuple[str, Any]:
            if depth > 24:
                return ("fail_closed", None)
            s_nm = name_raw.strip()
            if not s_nm:
                return ("not_found", None)
            leading_root, segs = _split_qual_segments(s_nm)
            if not segs or any(not sg for sg in segs):
                return ("fail_closed", None)
            if (not leading_root) and len(segs) == 1:
                leaf = segs[0]
                for sc_k in scope_chain:
                    st, val = _lookup_in_single_scope(
                        leaf, sc_k, use_offset, tag_only=tag_only, want_scope=want_scope, depth=depth + 1,
                    )
                    if st != "not_found":
                        return (st, val)
                return ("not_found", None)
            # Qualified lookup: either root-anchored (`::...`) or relative (`Q::V`) walked strictly
            # from innermost enclosing scope -> outermost!
            if leading_root:
                cur_target: str | None = "TU"
                rem_segs = segs
            else:
                first_seg = segs[0]
                if "<" in first_seg:
                    cands_f = records_idx.lookup(first_seg)
                    if len(cands_f) != 1:
                        return ("fail_closed", None)
                    cur_target = rec_sc_by_canon_id.get(_canon_decl_id(str(cands_f[0].get("id") or "")))
                    if not cur_target:
                        return ("fail_closed", None)
                else:
                    found_first = None
                    for sc_k in scope_chain:
                        st_f, val_f = _lookup_in_single_scope(
                            first_seg, sc_k, use_offset, tag_only=False, want_scope=True, depth=depth + 1,
                        )
                        if st_f == "fail_closed":
                            return ("fail_closed", None)
                        if st_f == "ok":
                            found_first = val_f
                            break
                    if found_first is None:
                        return ("not_found", None)
                    cur_target = _decl_or_ns_to_scope_key(found_first)
                    if not cur_target:
                        return ("fail_closed", None)
                rem_segs = segs[1:]
            for mid_seg in rem_segs[:-1]:
                if "<" in mid_seg:
                    return ("fail_closed", None)
                st_m, val_m = _lookup_in_single_scope(
                    mid_seg, cur_target, -1, tag_only=False, want_scope=True, depth=depth + 1,
                )
                if st_m != "ok":
                    return ("fail_closed", None)
                cur_target = _decl_or_ns_to_scope_key(val_m)
                if not cur_target:
                    return ("fail_closed", None)
            last_seg = rem_segs[-1]
            if "<" in last_seg:
                return ("fail_closed", None)
            return _lookup_in_single_scope(
                last_seg, cur_target, -1, tag_only=tag_only, want_scope=want_scope, depth=depth + 1,
            )

        def _lookup_type_decl_in_scope(
            name_raw: str,
            scope_chain: tuple[str, ...],
            use_offset: int,
            *,
            tag_only: bool,
        ) -> dict[str, Any] | None:
            st, val = _lookup_in_chain(
                name_raw, scope_chain, use_offset, tag_only=tag_only, want_scope=False, depth=0,
            )
            return val if (st == "ok" and isinstance(val, dict)) else None

        def _resolve_type_str_in_scope(
            qt_str: str,
            scope_chain: tuple[str, ...],
            use_offset: int,
            *,
            top_level: bool,
            depth: int = 0,
        ) -> tuple[Any, ...] | None:
            if depth > 24:
                return None
            s = qt_str.strip()
            if not s:
                return None
            dims, elem = _extract_array_dims_and_elem(s)
            if dims is None:
                return None
            # Check rightmost top-level `*` (outside `<...>`, `(...)`, `[...]`)
            no_tmpl = _ast_strip_template_args(elem)
            pdepth = 0
            bdepth = 0
            last_star = -1
            for idx_c, ch in enumerate(no_tmpl):
                if ch == "(":
                    pdepth += 1
                elif ch == ")":
                    pdepth = max(0, pdepth - 1)
                elif ch == "[":
                    bdepth += 1
                elif ch == "]":
                    bdepth = max(0, bdepth - 1)
                elif ch == "*" and pdepth == 0 and bdepth == 0:
                    last_star = idx_c
            if last_star >= 0:
                star_pos = elem.rfind("*")
                if star_pos < 0:
                    return None
                pointee_s = elem[:star_pos].strip()
                tail_s = elem[star_pos + 1 :].strip()
                ptr_cv = {w for w in re.findall(r"\b(?:const|volatile|restrict)\b", tail_s)}
                rem_tail = re.sub(r"\b(?:const|volatile|restrict)\b", "", tail_s).strip()
                if rem_tail:
                    return None
                p_canon = _resolve_type_str_in_scope(pointee_s, scope_chain, use_offset, top_level=False, depth=depth + 1)
                if p_canon is None:
                    return None
                res: tuple[Any, ...] = _apply_cv_to_canon(("ptr", p_canon), ptr_cv, top_level=top_level)
            else:
                # Extract top-level CV qualifiers outside `<...>`
                cv_set: set[str] = set()
                lead_m = re.match(r"^(?:(?:const|volatile|restrict)\b\s*)+", elem)
                if lead_m:
                    cv_set |= set(re.findall(r"\b(?:const|volatile|restrict)\b", lead_m.group(0)))
                    elem_core = elem[lead_m.end():].strip()
                else:
                    elem_core = elem
                # Strip trailing CV after rightmost top-level `>` or end of non-template token
                no_t_tail = _ast_strip_template_args(elem_core)
                if re.search(r"\b(?:const|volatile|restrict)\b\s*$", no_t_tail):
                    tail_m = re.search(r"(?:\s*\b(?:const|volatile|restrict)\b)+\s*$", elem_core)
                    if tail_m:
                        cv_set |= set(re.findall(r"\b(?:const|volatile|restrict)\b", tail_m.group(0)))
                        elem_core = elem_core[:tail_m.start()].strip()
                tag_m = re.match(r"^(struct|class|union|enum)\b\s*", elem_core)
                tag_only = tag_m is not None
                if tag_m:
                    elem_core = elem_core[tag_m.end():].strip()
                norm_b = re.sub(r"\s+", " ", elem_core).strip()
                if (not tag_only) and norm_b in _BUILTIN_CANON_MAP:
                    res = _apply_cv_to_canon(("builtin", _BUILTIN_CANON_MAP[norm_b]), cv_set, top_level=top_level)
                elif "<" in elem_core:
                    cands = records_idx.lookup(elem_core)
                    if len(cands) != 1:
                        return None
                    cid = _canon_decl_id(str(cands[0].get("id") or ""))
                    if not cid:
                        return None
                    res = _apply_cv_to_canon(("rec", cid), cv_set, top_level=top_level)
                else:
                    decl_nd = _lookup_type_decl_in_scope(elem_core, scope_chain, use_offset, tag_only=tag_only)
                    if decl_nd is None:
                        return None
                    dk = decl_nd.get("kind")
                    if dk in ("TypeAliasDecl", "TypedefDecl"):
                        t_chs = [c for c in (decl_nd.get("inner") or ()) if isinstance(c, dict)]
                        if not t_chs:
                            return None
                        alias_canon = _canon_from_clang_type_node(t_chs[0], top_level=top_level, depth=depth + 1)
                        if alias_canon is None:
                            return None
                        res = _apply_cv_to_canon(alias_canon, cv_set, top_level=top_level)
                    elif dk in ("CXXRecordDecl", "RecordDecl", "ClassTemplateSpecializationDecl"):
                        cid = _canon_decl_id(str(decl_nd.get("id") or ""))
                        if not cid:
                            return None
                        res = _apply_cv_to_canon(("rec", cid), cv_set, top_level=top_level)
                    elif dk == "EnumDecl":
                        cid = _canon_decl_id(str(decl_nd.get("id") or ""))
                        if not cid:
                            return None
                        res = _apply_cv_to_canon(("enum", cid), cv_set, top_level=top_level)
                    else:
                        return None
            for d in reversed(dims):
                res = ("arr", d, res)
            return res

        def _resolve_field_canon_type(
            fld_nd: dict[str, Any],
            owner_rec_nd: dict[str, Any],
        ) -> tuple[Any, ...] | None:
            owner_cid = _canon_decl_id(str(owner_rec_nd.get("id") or ""))
            scope_chain = rec_scope_chain_by_canon_id.get(owner_cid) or rec_scope_chain_by_raw_id.get(str(owner_rec_nd.get("id") or ""))
            if not scope_chain:
                return None
            t_d = fld_nd.get("type") or {}
            ta_id = str(t_d.get("typeAliasDeclId") or "")
            if ta_id and ta_id in typedef_by_id:
                ta_nd = typedef_by_id[ta_id]
                t_chs = [c for c in (ta_nd.get("inner") or ()) if isinstance(c, dict)]
                if t_chs:
                    direct_c = _canon_from_clang_type_node(t_chs[0], top_level=True, depth=0)
                    if direct_c is not None:
                        return direct_c
            # Prefer `qualType` resolved in the field's exact lexical scope (handling Clang's omitted
            # `desugaredQualType` on array-of-typedef fields like `T[2][3]` AND scoped nested structs)!
            f_off = _node_src_offset(fld_nd)
            qt_raw = str(t_d.get("qualType") or "")
            c_res = _resolve_type_str_in_scope(qt_raw, scope_chain, f_off, top_level=True, depth=0)
            if c_res is not None:
                return c_res
            ds_raw = str(t_d.get("desugaredQualType") or "")
            if ds_raw and ds_raw != qt_raw:
                return _resolve_type_str_in_scope(ds_raw, scope_chain, f_off, top_level=True, depth=0)
            return None

        def _fields_layout_compatible(
            f1: dict[str, Any],
            f2: dict[str, Any],
            owner1: dict[str, Any],
            owner2: dict[str, Any],
            depth: int = 0,
        ) -> bool:
            if depth > 16:
                return False
            fk = ("F", str(f1.get("id") or id(f1)), str(f2.get("id") or id(f2)))
            cache_k = (f"{fk[0]}:{fk[1]}", fk[2])
            if cache_k in layout_compat_memo:
                return layout_compat_memo[cache_k]
            # R38-M8: Charge EVERY uncached layout-compatibility comparison to the shared budget!
            union_resolve_budget[0] -= 1
            if union_resolve_budget[0] < 0:
                return False
            bf1 = bool(f1.get("isBitfield"))
            bf2 = bool(f2.get("isBitfield"))
            if bf1 != bf2:
                layout_compat_memo[cache_k] = False
                return False
            # R38-M1 / R38-M5: Reject layout-altering attributes on either field!
            if _node_has_layout_attr(f1) or _node_has_layout_attr(f2):
                layout_compat_memo[cache_k] = False
                return False
            # R40-M1: Resolve canonical field types in EACH field's exact lexical scope!
            c1 = _resolve_field_canon_type(f1, owner1)
            c2 = _resolve_field_canon_type(f2, owner2)
            if c1 is None or c2 is None:
                layout_compat_memo[cache_k] = False
                return False
            if bf1:
                # R37-L3 / R38-L2: Equal-width bit-fields with identical underlying type belong to CIS!
                if c1 != c2:
                    layout_compat_memo[cache_k] = False
                    return False
                w1_v = _extract_bitfield_width(f1)
                w2_v = _extract_bitfield_width(f2)
                ok_bf = (w1_v is not None and w2_v is not None and w1_v == w2_v)
                layout_compat_memo[cache_k] = ok_bf
                return ok_bf
            if c1 == c2:
                # Unwrap any outer array dimensions to inspect leaf element type (same canonical type!)
                leaf = c1
                while leaf[0] == "arr":
                    leaf = leaf[2]
                while leaf[0] == "qual":
                    leaf = leaf[2]
                if leaf[0] in ("builtin", "ptr", "enum"):
                    layout_compat_memo[cache_k] = True
                    return True
                if leaf[0] == "rec":
                    r_same = rec_by_canon_id.get(leaf[1])
                    ok_same = (
                        r_same is not None
                        and _is_standard_layout_rec(r_same)
                        and r_same.get("tagUsed") != "union"
                        and not _node_has_layout_attr(r_same)
                    )
                    layout_compat_memo[cache_k] = ok_same
                    return ok_same
                layout_compat_memo[cache_k] = False
                return False
            # R39-M2 / R40-M1: Distinct canonical types are layout-compatible ONLY when BOTH are
            # non-array standard-layout struct records (`c1[0] == "rec" and c2[0] == "rec"`).
            # Array types with different canonical element types (`I[2][3]` vs `J[2][3]`) NEVER match!
            if c1[0] == "rec" and c2[0] == "rec":
                r1 = rec_by_canon_id.get(c1[1])
                r2 = rec_by_canon_id.get(c2[1])
                if r1 is not None and r2 is not None:
                    rk = (f"R:{r1.get('id') or id(r1)}", str(r2.get("id") or id(r2)))
                    if rk in layout_compat_memo:
                        res_r = layout_compat_memo[rk]
                        layout_compat_memo[cache_k] = res_r
                        return res_r
                    if (
                        _is_standard_layout_rec(r1)
                        and _is_standard_layout_rec(r2)
                        and r1.get("tagUsed") != "union"
                        and r2.get("tagUsed") != "union"
                        and not _node_has_layout_attr(r1)
                        and not _node_has_layout_attr(r2)
                    ):
                        sf1 = [c for c in (r1.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "FieldDecl"]
                        sf2 = [c for c in (r2.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "FieldDecl"]
                        if len(sf1) == len(sf2):
                            ok_r = all(_fields_layout_compatible(a, b, r1, r2, depth + 1) for a, b in zip(sf1, sf2))
                            layout_compat_memo[rk] = ok_r
                            layout_compat_memo[cache_k] = ok_r
                            return ok_r
                    layout_compat_memo[rk] = False
            layout_compat_memo[cache_k] = False
            return False

        def _canon_type_has_non_union_tail(c_ty: tuple[Any, ...] | None, steps: list[str], depth: int = 0) -> bool:
            if depth > 16 or c_ty is None:
                return False
            while c_ty[0] == "qual":
                c_ty = c_ty[2]
            if not steps:
                if c_ty[0] == "rec":
                    r_leaf = rec_by_canon_id.get(c_ty[1])
                    return (
                        r_leaf is not None
                        and r_leaf.get("tagUsed") != "union"
                        and _is_standard_layout_rec(r_leaf)
                        and not _node_has_layout_attr(r_leaf)
                    )
                return c_ty[0] in ("builtin", "ptr", "enum", "arr")
            st0 = steps[0]
            if st0.startswith("[") and st0.endswith("]"):
                if c_ty[0] != "arr":
                    return False
                try:
                    idx_s = int(st0[1:-1])
                except ValueError:
                    return False
                if idx_s < 0 or idx_s >= int(c_ty[1]):
                    return False
                return _canon_type_has_non_union_tail(c_ty[2], steps[1:], depth + 1)
            if c_ty[0] != "rec":
                return False
            rec_nd = rec_by_canon_id.get(c_ty[1])
            if rec_nd is None or rec_nd.get("tagUsed") == "union" or not _is_standard_layout_rec(rec_nd) or _node_has_layout_attr(rec_nd):
                return False
            flds = [c for c in (rec_nd.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "FieldDecl"]
            f_hit = next((f for f in flds if str(f.get("name") or "") == st0), None)
            if f_hit is None or _node_has_layout_attr(f_hit):
                return False
            if len(steps) == 1:
                return True
            fc = _resolve_field_canon_type(f_hit, rec_nd)
            return _canon_type_has_non_union_tail(fc, steps[1:], depth + 1)

        def _structs_common_initial_seq(
            r1: dict[str, Any],
            r2: dict[str, Any],
            tail_steps: list[str],
            depth: int = 0,
        ) -> bool:
            """C++ [class.mem.general]/23-25 (R36-L1 / R37-M6/M7/L3 / R38-M4/M5/M8 / R40-M1 / R44-M1): Check
            that `tail_steps` reads a member (or in-bounds array element) inside the common initial sequence
            of two standard-layout structs `r1` and `r2`, using exact lexical-scope canonical field types!"""
            if depth > 16 or not tail_steps:
                return False
            if not (_is_standard_layout_rec(r1) and _is_standard_layout_rec(r2)):
                return False
            if r1.get("tagUsed") == "union" or r2.get("tagUsed") == "union":
                return False
            if _node_has_layout_attr(r1) or _node_has_layout_attr(r2):
                return False
            f1s = [c for c in (r1.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "FieldDecl"]
            f2s = [c for c in (r2.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "FieldDecl"]
            target_nm = tail_steps[0]
            target_idx = next((idx for idx, f in enumerate(f2s) if str(f.get("name") or "") == target_nm), -1)
            if target_idx < 0 or target_idx >= len(f1s):
                return False
            for j in range(target_idx + 1):
                if not _fields_layout_compatible(f1s[j], f2s[j], r1, r2, depth + 1):
                    return False
            if len(tail_steps) == 1:
                return True
            fc2 = _resolve_field_canon_type(f2s[target_idx], r2)
            return _canon_type_has_non_union_tail(fc2, tail_steps[1:], depth + 1)

        cis_clang_oracle_memo: dict[tuple[str, str, str, str, tuple[str, ...], str, tuple[int, int]], bool] = {}

        def _verify_cis_with_clang_oracle(
            r1: dict[str, Any],
            r2: dict[str, Any],
            act_f: str,
            read_f: str,
            tail_steps: list[str],
            u_site: tuple[int, int, str, bool] | None,
            root_decl_id: str,
            in_fn_body: bool,
        ) -> bool:
            """R41-M1 / R42-M1 Defense-in-Depth Layer 2: Prove EVERY C++17 CIS type/layout/offset
            invariant directly with Apple Clang 21's own Sema (`__is_union`, `__is_class`,
            `__is_standard_layout`, `__is_layout_compatible`, `sizeof`, `alignof`, `__builtin_offsetof`)
            by splicing an immediately-invoked C++17 `-> decltype(auto)` lambda IN-PLACE at the EXACT
            union base-expression byte span `[bo, eo]` (0 bytes away from the access site, immune to
            subsequent same-block shadowing!), keyed by `(r1, r2, act_f, read_f, tail_steps, root_decl_id, (bo, eo))`!"""
            if not src_a_bytes or u_site is None:
                return False
            bo_u, eo_u, raw_u, is_arr_u = u_site
            if not raw_u or bo_u < 0 or eo_u <= bo_u or eo_u > len(src_a_bytes):
                return False
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", act_f) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", read_f):
                return False
            if not tail_steps or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", tail_steps[0]):
                return False
            f1s = [c for c in (r1.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "FieldDecl"]
            f2s = [c for c in (r2.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "FieldDecl"]
            target_idx = next((idx for idx, f in enumerate(f2s) if str(f.get("name") or "") == tail_steps[0]), -1)
            if target_idx < 0 or target_idx >= len(f1s):
                return False
            memo_k = (
                str(r1.get("id") or id(r1)),
                str(r2.get("id") or id(r2)),
                act_f,
                read_f,
                tuple(tail_steps),
                root_decl_id,
                (bo_u, eo_u),
            )
            if memo_k in cis_clang_oracle_memo:
                return cis_clang_oracle_memo[memo_k]
            union_resolve_budget[0] -= 1
            if union_resolve_budget[0] < 0:
                return False
            u_expr = f"(*({raw_u}))" if is_arr_u else f"({raw_u})"
            cap_str = "[&]" if in_fn_body else "[]"
            nonce = hashlib.sha256(repr(memo_k).encode("utf-8")).hexdigest()[:10]
            rm_t = f"__vc_cis_rm_{nonce}"
            dv_f = f"__vc_cis_dv_{nonce}"
            u_t = f"__vc_cis_u_{nonce}"
            s1_t = f"__vc_cis_s1_{nonce}"
            s2_t = f"__vc_cis_s2_{nonce}"
            helper_hdr = (
                f"template<class _T> struct {rm_t} {{ using __t = _T; }};\n"
                f"template<class _T> struct {rm_t}<const _T> : {rm_t}<_T> {{}};\n"
                f"template<class _T> struct {rm_t}<volatile _T> : {rm_t}<_T> {{}};\n"
                f"template<class _T> struct {rm_t}<_T&> : {rm_t}<_T> {{}};\n"
                f"template<class _T> struct {rm_t}<_T&&> : {rm_t}<_T> {{}};\n"
                f"template<class _T> _T& {dv_f}();\n"
            ).encode("utf-8")
            checks: list[str] = [
                f"using {u_t} = typename {rm_t}<decltype({u_expr})>::__t;",
                f"using {s1_t} = typename {rm_t}<decltype({dv_f}<{u_t}>().{act_f})>::__t;",
                f"using {s2_t} = typename {rm_t}<decltype({dv_f}<{u_t}>().{read_f})>::__t;",
                f"static_assert(__is_union({u_t}) && __is_standard_layout({u_t}));",
                f"static_assert(__is_class({s1_t}) && !__is_union({s1_t}) && __is_standard_layout({s1_t}));",
                f"static_assert(__is_class({s2_t}) && !__is_union({s2_t}) && __is_standard_layout({s2_t}));",
            ]
            for j in range(target_idx + 1):
                f1_j, f2_j = f1s[j], f2s[j]
                bf1 = bool(f1_j.get("isBitfield"))
                bf2 = bool(f2_j.get("isBitfield"))
                if bf1 != bf2 or _node_has_layout_attr(f1_j) or _node_has_layout_attr(f2_j):
                    cis_clang_oracle_memo[memo_k] = False
                    return False
                fn1 = str(f1_j.get("name") or "")
                fn2 = str(f2_j.get("name") or "")
                if bf1:
                    w1 = _extract_bitfield_width(f1_j)
                    w2 = _extract_bitfield_width(f2_j)
                    if w1 is None or w2 is None or w1 != w2:
                        cis_clang_oracle_memo[memo_k] = False
                        return False
                    if fn1 and fn2:
                        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", fn1) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", fn2):
                            cis_clang_oracle_memo[memo_k] = False
                            return False
                        checks.append(
                            f"static_assert(__is_layout_compatible(decltype({dv_f}<{s1_t}>().{fn1}), decltype({dv_f}<{s2_t}>().{fn2})));"
                        )
                    elif bool(fn1) != bool(fn2):
                        cis_clang_oracle_memo[memo_k] = False
                        return False
                else:
                    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", fn1) or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", fn2):
                        cis_clang_oracle_memo[memo_k] = False
                        return False
                    checks.append(
                        f"static_assert(__is_layout_compatible(decltype({dv_f}<{s1_t}>().{fn1}), decltype({dv_f}<{s2_t}>().{fn2})));"
                    )
                    checks.append(
                        f"static_assert(sizeof({dv_f}<{s1_t}>().{fn1}) == sizeof({dv_f}<{s2_t}>().{fn2}));"
                    )
                    checks.append(
                        f"static_assert(alignof(decltype({dv_f}<{s1_t}>().{fn1})) == alignof(decltype({dv_f}<{s2_t}>().{fn2})));"
                    )
                    checks.append(
                        f"static_assert(__builtin_offsetof({s1_t}, {fn1}) == __builtin_offsetof({s2_t}, {fn2}));"
                    )
                    if j == 0:
                        checks.append(
                            f"static_assert(__builtin_offsetof({s1_t}, {fn1}) == 0 && __builtin_offsetof({s2_t}, {fn2}) == 0);"
                        )
            # Verify any nested tail steps remain strictly inside non-union standard-layout structs
            cur_tail_expr = f"{dv_f}<{s2_t}>().{tail_steps[0]}"
            for t_step in tail_steps[1:]:
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", t_step):
                    checks.append(
                        f"static_assert(__is_class(typename {rm_t}<decltype({cur_tail_expr})>::__t)"
                        f" && !__is_union(typename {rm_t}<decltype({cur_tail_expr})>::__t)"
                        f" && __is_standard_layout(typename {rm_t}<decltype({cur_tail_expr})>::__t));"
                    )
                    cur_tail_expr = f"({cur_tail_expr}).{t_step}"
                elif re.match(r"^\[\d+\]$", t_step):
                    cur_tail_expr = f"({cur_tail_expr}){t_step}"
                else:
                    cis_clang_oracle_memo[memo_k] = False
                    return False
            if len(tail_steps) > 1:
                checks.append(f"static_assert(sizeof({cur_tail_expr}) > 0);")
            repl_expr = (f"({cap_str}() -> decltype(auto) {{ " + " ".join(checks) + f" return ({raw_u}); }}())").encode("utf-8")
            oracle_src = helper_hdr + src_a_bytes[:bo_u] + repl_expr + src_a_bytes[eo_u:]
            o_cmd = [
                "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
                "-fsyntax-only", "-x", "c++", "-",
            ]
            if oracle_cwd:
                o_rc, _, _ = _run_bounded_subprocess(
                    o_cmd,
                    input_bytes=oracle_src,
                    cwd=oracle_cwd,
                    timeout_s=PREPROC_TIMEOUT_S,
                    max_stdout=65536,
                    max_stderr=65536,
                )
            else:
                # SEC-P18-L2: Never fall back to shared host tempfile.gettempdir(); always isolate in private TemporaryDirectory!
                with tempfile.TemporaryDirectory(prefix="vc_cis_oracle_") as _otd:
                    o_rc, _, _ = _run_bounded_subprocess(
                        o_cmd,
                        input_bytes=oracle_src,
                        cwd=_otd,
                        timeout_s=PREPROC_TIMEOUT_S,
                        max_stdout=65536,
                        max_stderr=65536,
                    )
            ok_o = (o_rc == 0)
            cis_clang_oracle_memo[memo_k] = ok_o
            return ok_o

        def _is_cpp_common_initial_seq(
            union_rec_nd: dict[str, Any],
            act_f: str,
            read_f: str,
            tail_steps: list[str],
            *,
            u_site: tuple[int, int, str, bool] | None = None,
            root_decl_id: str = "",
            in_fn_body: bool = True,
        ) -> bool:
            if not tail_steps or not _is_standard_layout_rec(union_rec_nd) or _node_has_layout_attr(union_rec_nd):
                return False
            uflds = [c for c in (union_rec_nd.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "FieldDecl"]
            f_act = next((f for f in uflds if str(f.get("name") or "") == act_f), None)
            f_rd = next((f for f in uflds if str(f.get("name") or "") == read_f), None)
            if f_act is None or f_rd is None or _node_has_layout_attr(f_act) or _node_has_layout_attr(f_rd):
                return False
            c1 = _resolve_field_canon_type(f_act, union_rec_nd)
            c2 = _resolve_field_canon_type(f_rd, union_rec_nd)
            if c1 is None or c2 is None or c1[0] != "rec" or c2[0] != "rec":
                return False
            r1 = rec_by_canon_id.get(c1[1])
            r2 = rec_by_canon_id.get(c2[1])
            if r1 is None or r2 is None:
                return False
            if not _structs_common_initial_seq(r1, r2, tail_steps, 0):
                return False
            if src_a_bytes:
                return _verify_cis_with_clang_oracle(r1, r2, act_f, read_f, tail_steps, u_site, root_decl_id, in_fn_body)
            return True

        def _base_expr_is_cpp_union(base_nd: dict[str, Any] | None, *, is_arrow: bool) -> bool:
            if not isinstance(base_nd, dict):
                return False
            bty = base_nd.get("type") or {}
            bqt = str(bty.get("desugaredQualType") or bty.get("qualType") or "").strip()
            if not bqt:
                return False
            if is_arrow:
                bqt = re.sub(r"\b(?:const|volatile|restrict)\b", "", bqt).strip()
                if bqt.endswith("*"):
                    bqt = bqt[:-1].strip()
                else:
                    return False
            if re.search(r"\bunion\b", _ast_strip_template_args(bqt)):
                return True
            cands_u = records_idx.lookup(_clean_record_type_name(bqt))
            return any(c.get("tagUsed") == "union" for c in cands_u)

        def _norm_ctor_sig(sig: str) -> str:
            s_c = re.sub(r"\s+(?:noexcept(?:\([^)]*\))?|throw\([^)]*\))\s*$", "", sig.strip())
            return re.sub(r"\s+", " ", s_c).strip()

        def _resolve_union_ctor_active_member(
            rec_nd: dict[str, Any],
            flds: list[dict[str, Any]],
            ctor_expr: dict[str, Any] | None,
            *,
            is_static_zero_init: bool = False,
        ) -> tuple[str | None, dict[str, Any] | None, dict[str, Any] | None]:
            """R37-M5 / R38-M2: Resolve the active union member initialized by `CXXConstructExpr` or
            implicit member default-construction by inspecting the selected `CXXConstructorDecl`'s
            `CXXCtorInitializer`s and in-class default member initializers!"""
            want_sig = _norm_ctor_sig(str((ctor_expr.get("ctorType") or {}).get("qualType") or "")) if isinstance(ctor_expr, dict) else ""
            c_args = [c for c in (ctor_expr.get("inner") or ()) if isinstance(c, dict)] if isinstance(ctor_expr, dict) else []
            zero_flag = bool(ctor_expr.get("zeroInit")) if isinstance(ctor_expr, dict) else is_static_zero_init
            all_ctors = [
                c for c in (rec_nd.get("inner") or ())
                if isinstance(c, dict) and c.get("kind") == "CXXConstructorDecl"
            ]
            if want_sig:
                matched = [
                    c for c in all_ctors
                    if _norm_ctor_sig(str((c.get("type") or {}).get("qualType") or "")) == want_sig
                ]
            elif not c_args:
                matched = [
                    c for c in all_ctors
                    if _is_zero_arg_ctor_sig(str((c.get("type") or {}).get("qualType") or ""))
                ]
            else:
                matched = []
            if len(matched) != 1:
                if not all_ctors and not c_args:
                    init_flds = [f for f in flds if f.get("hasInClassInitializer")]
                    if len(init_flds) == 1 and init_flds[0].get("name"):
                        return str(init_flds[0]["name"]), init_flds[0], _decl_init_expr(init_flds[0])
                    if len(init_flds) == 0 and zero_flag and flds and flds[0].get("name"):
                        return str(flds[0]["name"]), flds[0], None
                return None, None, None
            uc = matched[0]
            if uc.get("isDeleted") is True:
                return None, None, None
            if uc.get("isImplicit") is True or uc.get("defaulted") is True:
                init_flds = [f for f in flds if f.get("hasInClassInitializer")]
                if len(init_flds) == 1 and init_flds[0].get("name"):
                    return str(init_flds[0]["name"]), init_flds[0], _decl_init_expr(init_flds[0])
                if len(init_flds) == 0 and zero_flag and flds and flds[0].get("name"):
                    return str(flds[0]["name"]), flds[0], None
                return None, None, None
            comps = [c for c in (uc.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "CompoundStmt"]
            if len(comps) != 1 or comps[0].get("inner"):
                return None, None, None
            ctor_inits = [c for c in (uc.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "CXXCtorInitializer"]
            if len(ctor_inits) == 1:
                im = ctor_inits[0].get("anyInit") or ctor_inits[0].get("field") or {}
                inm = str(im.get("name") or "") if isinstance(im, dict) else ""
                sel_fld = next((f for f in flds if inm and str(f.get("name") or "") == inm), None)
                if sel_fld is None:
                    return None, None, None
                ci_c = [c for c in (ctor_inits[0].get("inner") or ()) if isinstance(c, dict)]
                sel_init = ci_c[0] if len(ci_c) == 1 else None
                if isinstance(sel_init, dict) and sel_init.get("kind") == "CXXDefaultInitExpr":
                    di_c = [c for c in (sel_init.get("inner") or ()) if isinstance(c, dict)]
                    sel_init = di_c[0] if len(di_c) == 1 else _decl_init_expr(sel_fld)
                return inm, sel_fld, sel_init
            if len(ctor_inits) == 0:
                init_flds = [f for f in flds if f.get("hasInClassInitializer")]
                if len(init_flds) == 1 and init_flds[0].get("name"):
                    return str(init_flds[0]["name"]), init_flds[0], _decl_init_expr(init_flds[0])
            return None, None, None

        def _lazy_verify_union_chain(
            rid_m: str,
            chain: list[str],
            step_is_union: list[bool],
            step_u_site: list[tuple[int, int, str, bool] | None] | None = None,
            in_fn_body: bool = True,
        ) -> bool:
            """Lazy O(len(chain)) verifier for a queried static/const C++ union access chain.
            Returns True (refuse!) iff ANY union step is inactive, out-of-bounds, unresolved, or
            exceeds the shared `union_resolve_budget`."""
            vd_u = var_by_id.get(rid_m)
            if vd_u is None:
                return True
            vty_u = vd_u.get("type") or {}
            cur_qt = str(vty_u.get("desugaredQualType") or vty_u.get("qualType") or "")
            cur_init = _decl_init_expr(vd_u)
            is_static_storage = (rid_m in var_is_file_or_static)
            for k_i, step in enumerate(chain):
                union_resolve_budget[0] -= 1
                if union_resolve_budget[0] < 0:
                    return True
                while isinstance(cur_init, dict) and cur_init.get("kind") in (
                    "ParenExpr", "ConstantExpr", "ExprWithCleanups", "MaterializeTemporaryExpr",
                ):
                    uc = cur_init.get("inner") or []
                    cur_init = uc[0] if len(uc) == 1 and isinstance(uc[0], dict) else None
                if step.startswith("[") and step.endswith("]"):
                    try:
                        idx_a = int(step[1:-1])
                    except ValueError:
                        return True
                    no_tmpl_qt = _ast_strip_template_args(cur_qt)
                    if "[" not in no_tmpl_qt or "*" in no_tmpl_qt:
                        return True
                    m_dim = re.search(r"\[(\d+)\]", no_tmpl_qt)
                    if m_dim is None or idx_a < 0 or idx_a >= int(m_dim.group(1)):
                        return True
                    elem_qt = re.sub(r"\s*\[\d+\]", "", cur_qt, count=1).strip()
                    if isinstance(cur_init, dict) and cur_init.get("kind") == "InitListExpr":
                        el_inners = [c for c in (cur_init.get("inner") or ()) if isinstance(c, dict)]
                        el_fillers = [c for c in (cur_init.get("array_filler") or ()) if isinstance(c, dict)]
                        if el_fillers:
                            filler_expr = el_fillers[0]
                            explicit_elems = el_inners if el_inners else el_fillers[1:]
                            cur_init = explicit_elems[idx_a] if idx_a < len(explicit_elems) else filler_expr
                        else:
                            cur_init = el_inners[idx_a] if idx_a < len(el_inners) else None
                    elif cur_init is None:
                        cur_init = None
                    else:
                        return True
                    cur_qt = elem_qt
                    continue
                rec_nm = _clean_record_type_name(cur_qt)
                cands = records_idx.lookup(rec_nm)
                if len(cands) != 1:
                    return True
                rec_nd = cands[0]
                flds = [c for c in (rec_nd.get("inner") or ()) if isinstance(c, dict) and c.get("kind") == "FieldDecl"]
                if rec_nd.get("tagUsed") == "union":
                    active_nm: str | None = None
                    sel_fld: dict[str, Any] | None = None
                    sel_init: dict[str, Any] | None = None
                    if isinstance(cur_init, dict) and cur_init.get("kind") == "InitListExpr":
                        sel_meta = cur_init.get("field") if isinstance(cur_init.get("field"), dict) else {}
                        sel_nm = str(sel_meta.get("name") or "")
                        sel_id = str(sel_meta.get("id") or "")
                        sel_fld = next(
                            (f for f in flds if (sel_id and str(f.get("id") or "") == sel_id) or (sel_nm and str(f.get("name") or "") == sel_nm)),
                            flds[0] if flds else None,
                        )
                        if sel_fld is not None and sel_fld.get("name"):
                            active_nm = str(sel_fld["name"])
                        il_c = [c for c in (cur_init.get("inner") or ()) if isinstance(c, dict)]
                        sel_init = il_c[0] if len(il_c) == 1 else None
                        if isinstance(sel_init, dict) and sel_init.get("kind") == "CXXDefaultInitExpr":
                            di_c = [c for c in (sel_init.get("inner") or ()) if isinstance(c, dict)]
                            sel_init = di_c[0] if len(di_c) == 1 else (_decl_init_expr(sel_fld) if sel_fld is not None else None)
                    elif isinstance(cur_init, dict) and cur_init.get("kind") == "CXXConstructExpr":
                        active_nm, sel_fld, sel_init = _resolve_union_ctor_active_member(
                            rec_nd, flds, cur_init, is_static_zero_init=is_static_storage,
                        )
                    elif cur_init is None:
                        # R38-M2: Implicitly default-constructed / zero-initialized union member!
                        # ALWAYS respect a user default ctor or single `hasInClassInitializer` field
                        # BEFORE falling back to static zero-init `flds[0]`!
                        active_nm, sel_fld, sel_init = _resolve_union_ctor_active_member(
                            rec_nd, flds, None, is_static_zero_init=is_static_storage,
                        )
                    if active_nm is None:
                        return True
                    if step != active_nm:
                        u_site_here = step_u_site[k_i] if (step_u_site and k_i < len(step_u_site)) else None
                        if _is_cpp_common_initial_seq(
                            rec_nd, active_nm, step, chain[k_i + 1 :],
                            u_site=u_site_here, root_decl_id=rid_m, in_fn_body=in_fn_body,
                        ):
                            return False
                        return True
                    if sel_fld is None:
                        return True
                    fty_s = sel_fld.get("type") or {}
                    cur_qt = str(fty_s.get("desugaredQualType") or fty_s.get("qualType") or "")
                    cur_init = sel_init
                else:
                    # R38-M3 / R39-M1: Exclude unnamed bit-fields (`int : 0;`) AND account for leading
                    # direct base-class initializer slots (`n_bases`) in C++17 aggregate `InitListExpr`s!
                    bases = [b for b in (rec_nd.get("bases") or ()) if isinstance(b, dict)]
                    if any(b.get("isVirtual") for b in bases):
                        return True
                    n_bases = len(bases)
                    aggr_flds = [f for f in flds if not (f.get("isBitfield") and not str(f.get("name") or ""))]
                    idx_f = next((ix for ix, f in enumerate(aggr_flds) if str(f.get("name") or "") == step), -1)
                    if idx_f < 0:
                        return True
                    fld = aggr_flds[idx_f]
                    fty_f = fld.get("type") or {}
                    cur_qt = str(fty_f.get("desugaredQualType") or fty_f.get("qualType") or "")
                    if isinstance(cur_init, dict) and cur_init.get("kind") == "InitListExpr":
                        il_c = [c for c in (cur_init.get("inner") or ()) if isinstance(c, dict)]
                        slot_idx = n_bases + idx_f
                        if slot_idx < len(il_c):
                            cand_init = il_c[slot_idx]
                            if n_bases > 0:
                                # Cross-check slot type against field type when base classes are present -> fail closed on mismatch!
                                ct = cand_init.get("type") or {}
                                cqt = _strip_only_top_level_cv(str(ct.get("desugaredQualType") or ct.get("qualType") or ""))
                                fqt_chk = _strip_only_top_level_cv(cur_qt)
                                if not cqt or _clean_record_type_name(cqt) != _clean_record_type_name(fqt_chk):
                                    return True
                            cur_init = cand_init
                        else:
                            cur_init = _decl_init_expr(fld)
                        # R38-L3: Unwrap `CXXDefaultInitExpr` in struct path just like union path!
                        if isinstance(cur_init, dict) and cur_init.get("kind") == "CXXDefaultInitExpr":
                            di_c = [c for c in (cur_init.get("inner") or ()) if isinstance(c, dict)]
                            cur_init = di_c[0] if len(di_c) == 1 else _decl_init_expr(fld)
                    elif cur_init is None:
                        if n_bases > 0:
                            return True
                        cur_init = _decl_init_expr(fld)
                    elif isinstance(cur_init, dict) and cur_init.get("kind") == "CXXConstructExpr":
                        if n_bases == 0 and not any(
                            isinstance(c, dict) and c.get("kind") == "CXXConstructorDecl" and not c.get("isImplicit")
                            for c in (rec_nd.get("inner") or ())
                        ):
                            cur_init = _decl_init_expr(fld)
                        else:
                            return True
                    else:
                        return True
            return False

        def _member_expr_reads_inactive_union(
            m_nd: dict[str, Any],
            in_fn_body: bool = True,
        ) -> bool:
            """R35-M8 / R36-M5 / R36-L1 / R37-M4..M8/L1/L3 / R41-M1 / R42-M1: In C++ ONLY, lazily verify
            every union member read along `m_nd`'s access chain, FAILING CLOSED whenever a static/const or
            unresolved C++ union read cannot be proven active or valid CIS!"""
            if not is_cpp:
                return False
            chain: list[str] = []
            step_is_union: list[bool] = []
            step_u_site: list[tuple[int, int, str, bool] | None] = []
            cur_m: dict[str, Any] | None = m_nd
            steps_g = 0
            unresolved = False
            while isinstance(cur_m, dict) and steps_g < 48:
                steps_g += 1
                mk = cur_m.get("kind")
                if mk == "MemberExpr":
                    fnm = str(cur_m.get("name") or "")
                    mc = cur_m.get("inner") or []
                    base_c = mc[0] if len(mc) == 1 and isinstance(mc[0], dict) else None
                    is_arr_m = cur_m.get("isArrow") is True
                    u_here = _base_expr_is_cpp_union(base_c, is_arrow=is_arr_m)
                    u_site_s: tuple[int, int, str, bool] | None = None
                    if u_here and isinstance(base_c, dict) and src_a_bytes:
                        br_u = _ast_node_byte_range_in_full(base_c)
                        if br_u is not None and 0 <= br_u[0] < br_u[1] <= len(src_a_bytes):
                            raw_u = src_a_bytes[br_u[0] : br_u[1]].decode("utf-8", errors="ignore").strip()
                            if raw_u:
                                u_site_s = (br_u[0], br_u[1], raw_u, is_arr_m)
                    if fnm:
                        chain.append(fnm)
                        step_is_union.append(u_here)
                        step_u_site.append(u_site_s)
                    if is_arr_m:
                        u_b = base_c
                        while isinstance(u_b, dict) and u_b.get("kind") in ("ParenExpr", "ImplicitCastExpr"):
                            ui = u_b.get("inner") or []
                            u_b = ui[0] if len(ui) == 1 and isinstance(ui[0], dict) else None
                        if isinstance(u_b, dict) and u_b.get("kind") == "UnaryOperator" and u_b.get("opcode") == "&":
                            ai = u_b.get("inner") or []
                            cur_m = ai[0] if len(ai) == 1 and isinstance(ai[0], dict) else None
                            continue
                        if isinstance(u_b, dict) and u_b.get("kind") == "DeclRefExpr":
                            ref_p = u_b.get("referencedDecl") or {}
                            if ref_p.get("kind") == "ParmVarDecl":
                                cur_m = u_b
                                break
                        unresolved = True
                        break
                    cur_m = base_c
                elif mk == "ArraySubscriptExpr":
                    ac = [c for c in (cur_m.get("inner") or ()) if isinstance(c, dict)]
                    if len(ac) != 2:
                        unresolved = True
                        break
                    t0 = str((ac[0].get("type") or {}).get("desugaredQualType") or (ac[0].get("type") or {}).get("qualType") or "")
                    if "*" in _ast_strip_template_args(t0) or "[" in _ast_strip_template_args(t0):
                        arr_c, idx_c = ac[0], ac[1]
                    else:
                        arr_c, idx_c = ac[1], ac[0]
                    iv, ist = _eval_const_checked(idx_c, 0)
                    if ist != "ok" or not isinstance(iv, int) or iv < 0:
                        unresolved = True
                        break
                    chain.append(f"[{iv}]")
                    step_is_union.append(False)
                    step_u_site.append(None)
                    cur_m = arr_c
                elif mk == "UnaryOperator" and cur_m.get("opcode") == "*":
                    ui = cur_m.get("inner") or []
                    u_b = ui[0] if len(ui) == 1 and isinstance(ui[0], dict) else None
                    while isinstance(u_b, dict) and u_b.get("kind") in ("ParenExpr", "ImplicitCastExpr"):
                        ui2 = u_b.get("inner") or []
                        u_b = ui2[0] if len(ui2) == 1 and isinstance(ui2[0], dict) else None
                    if isinstance(u_b, dict) and u_b.get("kind") == "UnaryOperator" and u_b.get("opcode") == "&":
                        ai = u_b.get("inner") or []
                        cur_m = ai[0] if len(ai) == 1 and isinstance(ai[0], dict) else None
                        continue
                    unresolved = True
                    break
                elif mk in ("ParenExpr", "ImplicitCastExpr"):
                    mc = cur_m.get("inner") or []
                    cur_m = mc[0] if len(mc) == 1 and isinstance(mc[0], dict) else None
                elif mk == "DeclRefExpr":
                    break
                else:
                    unresolved = True
                    break
            if not any(step_is_union):
                return False
            if unresolved or not chain or not isinstance(cur_m, dict) or cur_m.get("kind") != "DeclRefExpr":
                return True
            ref_m = cur_m.get("referencedDecl") or {}
            rk_m = str(ref_m.get("kind") or "")
            rid_m = str(ref_m.get("id") or "")
            if rk_m == "ParmVarDecl":
                return False
            if not rid_m:
                return True
            if rid_m not in var_is_file_or_static and rid_m not in var_is_const_nonvol:
                return False
            chain.reverse()
            step_is_union.reverse()
            step_u_site.reverse()
            return _lazy_verify_union_chain(rid_m, chain, step_is_union, step_u_site, in_fn_body)

        def _enum_is_provably_ub_free(eid: str) -> bool:
            seen_e: set[str] = set()
            cur_e: str | None = eid
            steps = 0
            while cur_e and cur_e not in seen_e:
                if steps > 1024:
                    return False
                steps += 1
                seen_e.add(cur_e)
                nd_e = enum_by_id.get(cur_e)
                if nd_e is None:
                    return False
                init_e = _decl_init_expr(nd_e)
                if init_e is not None:
                    return _init_is_provably_ub_free(init_e)
                cur_e = enum_prev_id.get(cur_e)
            return False

        def _attr_disables_ubsan(attr_nd: dict[str, Any]) -> bool:
            if attr_nd.get("kind") == "DisableSanitizerInstrumentationAttr":
                return True
            br = _ast_node_byte_range_in_full(attr_nd)
            if br is None or not src_a_bytes or br[0] < 0 or br[1] > len(src_a_bytes):
                return True  # Fail-closed if attribute source text cannot be inspected
            txt = src_a_bytes[br[0] : br[1]].decode("utf-8", errors="ignore")
            lp = txt.find("(")
            rp = txt.rfind(")")
            if lp < 0 or rp <= lp:
                return True
            arg_body = _mask_c_comments_only(txt[lp + 1 : rp], is_cpp=is_cpp)
            # R30-L1 / R31-L1: Parse comma-separated sanitizer arguments with C adjacent string-literal
            # concatenation AND C++17 raw string literals (`R"(address)"`), failing closed on any non-string token!
            parsed_names: set[str] = set()
            i_p = 0
            n_p = len(arg_body)
            while i_p < n_p:
                while i_p < n_p and arg_body[i_p].isspace():
                    i_p += 1
                if i_p >= n_p:
                    break
                pieces: list[str] = []
                while i_p < n_p:
                    while i_p < n_p and arg_body[i_p].isspace():
                        i_p += 1
                    if i_p >= n_p or arg_body[i_p] == ",":
                        break
                    if is_cpp and arg_body[i_p] in ("R", "u", "U", "L"):
                        raw_m = _match_cpp_raw_string_open(arg_body, i_p)
                        if raw_m is not None:
                            c_start, sentinel = raw_m
                            ep = arg_body.find(sentinel, c_start)
                            if ep < 0:
                                return True
                            pieces.append(arg_body[c_start:ep])
                            i_p = ep + len(sentinel)
                            continue
                    # Skip optional standard string-literal encoding prefix (`u8`, `u`, `U`, `L`) directly before `"`
                    if arg_body.startswith('u8"', i_p):
                        i_p += 2
                    elif arg_body[i_p] in ("u", "U", "L") and i_p + 1 < n_p and arg_body[i_p + 1] == '"':
                        i_p += 1
                    if arg_body[i_p] != '"':
                        return True  # Non-literal token (e.g. macro) -> fail closed
                    i_p += 1
                    seg_chars: list[str] = []
                    closed_q = False
                    while i_p < n_p:
                        c_q = arg_body[i_p]
                        if c_q == "\\" and i_p + 1 < n_p:
                            seg_chars.append(arg_body[i_p + 1])
                            i_p += 2
                            continue
                        if c_q == '"':
                            closed_q = True
                            i_p += 1
                            break
                        seg_chars.append(c_q)
                        i_p += 1
                    if not closed_q:
                        return True
                    pieces.append("".join(seg_chars))
                if not pieces:
                    return True
                parsed_names.add("".join(pieces).lower())
                if i_p < n_p and arg_body[i_p] == ",":
                    i_p += 1
            if not parsed_names:
                return True
            return not (parsed_names <= _NON_UBSAN_SANITIZERS)

        while queue and len(seen_fn_ids) < MAX_PROBE_CALLGRAPH_FNS:
            cur_f = queue.pop(0)
            fid = str(cur_f.get("id") or f"anon_{id(cur_f)}")
            if fid in seen_fn_ids:
                continue
            seen_fn_ids.add(fid)
            fn_has_ub_op = False
            fn_nosan_ub = False

            def _scan_sub(
                nd: dict[str, Any],
                *,
                is_member_base: bool = False,
                in_fn_body: bool = False,
            ) -> None:
                nonlocal fn_has_ub_op, fn_nosan_ub, const_init_ub
                k = nd.get("kind")
                nxt_in_fn = True if k == "CompoundStmt" else in_fn_body
                if k in ("UnaryExprOrTypeTraitExpr", "CXXNoexceptExpr"):
                    return
                if k in ("NoSanitizeAttr", "DisableSanitizerInstrumentationAttr"):
                    if _attr_disables_ubsan(nd):
                        fn_nosan_ub = True
                if k == "BinaryOperator" and nd.get("opcode") in _AST_UB_BINOPS:
                    fn_has_ub_op = True
                elif k == "CompoundAssignOperator":
                    fn_has_ub_op = True
                elif k == "UnaryOperator" and nd.get("opcode") in _AST_UB_UNOPS:
                    fn_has_ub_op = True
                elif k == "CallExpr":
                    inn = nd.get("inner") or []
                    if inn and isinstance(inn[0], dict):
                        c0 = inn[0]
                        while isinstance(c0, dict) and c0.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                            ci0 = c0.get("inner") or []
                            c0 = ci0[0] if len(ci0) == 1 and isinstance(ci0[0], dict) else None
                        ref = (c0.get("referencedDecl") or {}) if isinstance(c0, dict) else {}
                        cid = str(ref.get("id") or "")
                        cname = str(ref.get("name") or "")
                        rk = str(ref.get("kind") or "")
                        if cname == probe_fn:
                            pass
                        elif rk in ("FunctionDecl", "CXXMethodDecl") and cname:
                            if cid in fn_by_id:
                                queue.append(fn_by_id[cid])
                            elif cname in fn_by_name:
                                for cand in fn_by_name[cname]:
                                    queue.append(cand)
                        else:
                            fn_has_ub_op = True
                elif k == "MemberExpr":
                    if not is_member_base and _member_expr_reads_inactive_union(nd, nxt_in_fn):
                        const_init_ub = True
                elif k == "DeclRefExpr":
                    ref = nd.get("referencedDecl") or {}
                    rid = str(ref.get("id") or "")
                    rk = ref.get("kind")
                    if rk == "EnumConstantDecl" and rid in enum_by_id and rid not in seen_enum_ids:
                        seen_enum_ids.add(rid)
                        # R29-M4/M5/M6 / R31-M5: Check EVERY referenced enumerator (explicit OR implicit successor!);
                        # refuse on `ub`, or on `incomplete` unless provably UB-free (allowlist)!
                        _, est = _eval_enum(rid)
                        if est == "ub" or (est != "ok" and not _enum_is_provably_ub_free(rid)):
                            const_init_ub = True
                    elif rk == "VarDecl" and rid in var_by_id and rid not in seen_var_ids:
                        seen_var_ids.add(rid)
                        vd = var_by_id[rid]
                        # R28-M4 / R29-L1 / R30-M6 / R31-M4/M5: Evaluate ONLY static/file-scope or `const`-qualified
                        # initializers (skipping `*Attr` children, NEVER evaluating mutable automatic locals!).
                        init_v = _decl_init_expr(vd)
                        vd_in_fn = (rid not in var_is_file_scope)
                        if init_v is not None and (rid in var_is_file_or_static or rid in var_is_const_nonvol):
                            _, vst = _eval_const_checked(init_v)
                            if vst == "ub" or (
                                vst in ("incomplete", "runtime")
                                and (rid in var_is_file_or_static or vst == "incomplete")
                                and not _init_is_provably_ub_free(init_v, 0, None, in_fn_body=vd_in_fn)
                            ):
                                const_init_ub = True
                        if rid in var_is_file_or_static:
                            _scan_sub(vd, in_fn_body=vd_in_fn)
                child_is_mb = (
                    (k == "MemberExpr")
                    or (is_member_base and k in ("ParenExpr", "ImplicitCastExpr"))
                    or (is_member_base and k == "UnaryOperator" and nd.get("opcode") == "&")
                )
                for ch in list(nd.get("inner") or ()) + list(nd.get("array_filler") or ()):
                    if isinstance(ch, dict):
                        _scan_sub(ch, is_member_base=child_is_mb, in_fn_body=nxt_in_fn)

            _scan_sub(cur_f)
            if fn_has_ub_op:
                has_ub_op = True
            # R29-L2: Refuse ONLY when the SAME function BOTH excludes UBSan AND contains UB-capable ops!
            if fn_nosan_ub and fn_has_ub_op:
                nosan_ub_excluded = True

        remaining_f = [
            f for f in queue
            if str(f.get("id") or f"anon_{id(f)}") not in seen_fn_ids
        ]
        return has_ub_op, const_init_ub, nosan_ub_excluded, (len(remaining_f) == 0)

    def _collect_guarded_decl_ids_by_param(
        fn_nd: dict[str, Any] | None,
        dom_calls_a: list[tuple[int, str, int | None, int | None]],
        probe_a_byte_start: int,
    ) -> dict[int, dict[int, str]]:
        """Bind EACH proven dominating helper call `h_idx` and EACH argument position `param_idx` to its
        EXACT Clang `referencedDecl.id` (R27-M4 / R28-M1), so neither post-sink calls nor unused arguments
        like `ok(d, ::d)` can ever grant declaration identity to a different variable!"""
        out_by_hidx: dict[int, dict[int, str]] = {}
        if not isinstance(fn_nd, dict) or not dom_calls_a:
            return out_by_hidx

        def _arg_decl_id(arg_nd: dict[str, Any] | None) -> str | None:
            cur = arg_nd
            while isinstance(cur, dict) and cur.get("kind") in ("ImplicitCastExpr", "ParenExpr", "UnaryOperator"):
                if cur.get("kind") == "UnaryOperator" and cur.get("opcode") != "&":
                    break
                inn = cur.get("inner") or []
                cur = inn[0] if len(inn) == 1 and isinstance(inn[0], dict) else None
            vp = _ast_extract_claim_var_path_with_id(cur)
            return vp[1] if (vp is not None and vp[1]) else None

        def _matching_hidxs(cname: str, call_nd: dict[str, Any]) -> list[int]:
            br = _ast_node_byte_range_in_full(call_nd)
            hits: list[int] = []
            for h_idx, hname, ds, de in dom_calls_a:
                if cname != hname:
                    continue
                if ds is not None and de is not None:
                    if br is not None and not (br[1] <= ds or br[0] >= de):
                        hits.append(h_idx)
                else:
                    if br is not None and br[1] <= probe_a_byte_start:
                        hits.append(h_idx)
            return hits

        def _walk_fn(nd: dict[str, Any]) -> None:
            k = nd.get("kind")
            if k == "CallExpr":
                inn = nd.get("inner") or []
                if inn and isinstance(inn[0], dict):
                    c0 = inn[0]
                    while isinstance(c0, dict) and c0.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                        ci0 = c0.get("inner") or []
                        c0 = ci0[0] if len(ci0) == 1 and isinstance(ci0[0], dict) else None
                    cname = str(((c0.get("referencedDecl") or {}).get("name") or "")) if isinstance(c0, dict) else ""
                    if cname == probe_fn:
                        return
                    for h_idx in _matching_hidxs(cname, nd):
                        pmap = out_by_hidx.setdefault(h_idx, {})
                        for arg_i, arg in enumerate(inn[1:]):
                            if isinstance(arg, dict):
                                aid = _arg_decl_id(arg)
                                if aid:
                                    pmap[arg_i] = aid
            elif k == "BinaryOperator" and nd.get("opcode") == "=":
                inn = nd.get("inner") or []
                if len(inn) == 2 and isinstance(inn[0], dict) and isinstance(inn[1], dict):
                    rhs_u = inn[1]
                    while isinstance(rhs_u, dict) and rhs_u.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                        ri = rhs_u.get("inner") or []
                        rhs_u = ri[0] if len(ri) == 1 and isinstance(ri[0], dict) else None
                    if isinstance(rhs_u, dict) and rhs_u.get("kind") == "CallExpr":
                        rinn = rhs_u.get("inner") or []
                        if rinn and isinstance(rinn[0], dict):
                            rc0 = rinn[0]
                            while isinstance(rc0, dict) and rc0.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                                rci = rc0.get("inner") or []
                                rc0 = rci[0] if len(rci) == 1 and isinstance(rci[0], dict) else None
                            rcname = str(((rc0.get("referencedDecl") or {}).get("name") or "")) if isinstance(rc0, dict) else ""
                            for h_idx in _matching_hidxs(rcname, rhs_u):
                                aid = _arg_decl_id(inn[0])
                                if aid:
                                    out_by_hidx.setdefault(h_idx, {})[-1] = aid
            for ch in nd.get("inner") or ():
                if isinstance(ch, dict):
                    _walk_fn(ch)

        _walk_fn(fn_nd)
        return out_by_hidx

    def _run_claim_probe(
        clean_n: str,
        sinks_batch: list[tuple[str, int, int, int, bool]],
        td: str,
        *,
        base_src: str | None = None,
    ) -> tuple[bool, bool, set[str], dict[tuple[str, str], tuple[str, list[tuple[str, str, str]], set[str], list[str | None], dict[int, dict[int, str]]]]]:
        """Direct single-pass Clang AST + `-O0`->IR oracle (R24..R28): binds each proved helper atom to its
        EXACT formal-parameter argument `referencedDecl.id` (R28-M1), reconciles exact zero-double-rounding
        float/int comparisons (R28-M2/M3), checks short-circuit & dialect-aware static/enum initializers
        (R28-M4/M5/L1/L2), tracks named function pointers & indirect calls (R28-M6), and refuses
        sanitizer-excluded callees (`no_sanitize` / uninstrumented `add nsw`, R28-M7)."""
        src_view = sanitized if base_src is None else base_src
        if len(sinks_batch) != 1:
            return False, True, set(), {}
        sk, san_s, san_e, san_fn_s, is_static_fn = sinks_batch[0]
        if san_e > len(src_view):
            return False, True, set(), {}

        full_src_a, edits_a = _splice_sink_expr_with_map(
            src_view, san_s, san_e, san_fn_s, is_static_fn, f"{probe_fn}(0, (int)({clean_n}))"
        )
        full_src_a_bytes = full_src_a.encode("utf-8")
        probe_a_byte_start = _map_san_char_to_full_byte(full_src_a, edits_a, san_s)
        dom_calls_a: list[tuple[int, str, int | None, int | None]] = []
        for h_idx_c, hname_c, os_c, oe_c in helper_calls_by_sink.get(sk) or []:
            if os_c is not None and oe_c is not None:
                c_san = _orig_span_to_san(os_c, oe_c)
                if c_san is not None and c_san[1] <= len(src_view):
                    dom_calls_a.append((
                        h_idx_c,
                        hname_c,
                        _map_san_char_to_full_byte(full_src_a, edits_a, c_san[0]),
                        _map_san_char_to_full_byte(full_src_a, edits_a, c_san[1]),
                    ))
                    continue
            dom_calls_a.append((h_idx_c, hname_c, None, None))

        ast_cmd = [
            "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
            "-Xclang", "-ast-dump=json", "-fsyntax-only", "-x", clang_lang, "-",
        ]
        ast_rc, ast_out, _ = _run_bounded_subprocess(
            ast_cmd,
            input_bytes=full_src_a_bytes,
            cwd=td,
            timeout_s=PREPROC_TIMEOUT_S,
            max_stdout=MAX_AST_OUTPUT_BYTES,
        )
        if ast_rc != 0 or not ast_out:
            return False, (not _is_claim_only_diag_tagged(full_src_a, td)), set(), {}
        try:
            ast_root = json.loads(ast_out.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False, True, set(), {}
        if _ast_has_errors(ast_root):
            return False, (not _is_claim_only_diag_tagged(full_src_a, td)), set(), {}

        ok_sinks: set[str] = set()
        extracted_conn: str | None = None
        encl_fn_matched: dict[str, Any] | None = None
        decl_ids_by_hidx_matched: dict[int, dict[int, str]] = {}
        # Per-leaf metadata: (lf_idx, var_path, op_norm, kind, slice_or_null, common_qt, cmp_bits, cmp_unsigned, var_orig_qt, var_decl_id)
        leaf_specs: list[tuple[int, str, str, str, str, str, int, bool, str, str | None]] = []
        # Stage B probe items: (pid, lf_idx, kind, const_slice_str, common_qt, cmp_bits, cmp_unsigned, var_orig_qt, op_norm)
        ll_probes: list[tuple[int, int, str, str, str, int, bool, str, str]] = []
        multi_clause_stateful = False
        unresolvable_leaf_refuse = False
        pid_c = 0

        def _walk_claim_calls(nd: dict[str, Any], encl_fn: dict[str, Any] | None = None) -> None:
            nonlocal pid_c, multi_clause_stateful, unresolvable_leaf_refuse, extracted_conn, encl_fn_matched, decl_ids_by_hidx_matched
            cur_fn = nd if nd.get("kind") in (
                "FunctionDecl", "CXXMethodDecl", "CXXConstructorDecl", "CXXDestructorDecl", "CXXConversionDecl",
            ) else encl_fn
            if nd.get("kind") == "CallExpr":
                inn = nd.get("inner") or []
                if len(inn) >= 3 and isinstance(inn[0], dict):
                    c0 = inn[0]
                    while isinstance(c0, dict) and c0.get("kind") in ("ImplicitCastExpr", "ParenExpr"):
                        ci0 = c0.get("inner") or []
                        c0 = ci0[0] if len(ci0) == 1 and isinstance(ci0[0], dict) else None
                    if isinstance(c0, dict) and (c0.get("referencedDecl") or {}).get("name") == probe_fn:
                        cid_v = _ast_eval_const_int(inn[1]) if isinstance(inn[1], dict) else None
                        if cid_v == 0:
                            tree = _ast_extract_claim_tree(inn[2] if isinstance(inn[2], dict) else None)
                            if tree is not None:
                                conn_t, leaves = tree
                                gpaths = guarded_paths_by_sink.get(sk) or set()
                                # R30-M1: Include scope-stripped bare names (`::d` / `ns::d` -> `d`) when matching
                                # Clang's bare `referencedDecl.name` (exact decl identity enforced via `@<decl_id>`!).
                                gpaths_bare = gpaths | {
                                    re.sub(r"^(?:(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)+|::)", "", gp)
                                    for gp in gpaths
                                    if "::" in gp
                                }
                                probe_vcm = _build_var_canon_map(ast_root)
                                raw_decl_map = _collect_guarded_decl_ids_by_param(cur_fn, dom_calls_a, probe_a_byte_start)
                                cur_decl_map = {
                                    hi: {pi: probe_vcm.get(did, did) for pi, did in pm.items()}
                                    for hi, pm in raw_decl_map.items()
                                }
                                guarded_dids = {did for pm in cur_decl_map.values() for did in pm.values()}
                                all_leaves_ok = True
                                pending_specs: list[tuple[int, str, str, str, str, str, int, bool, str, str | None]] = []
                                pending_ll: list[tuple[int, str, str, str, int, bool, str, str]] = []
                                has_stateful_leaf = False
                                for lf_idx, cmp_nd in enumerate(leaves):
                                    c_in = cmp_nd.get("inner") or []
                                    op_raw = str(cmp_nd.get("opcode") or "")
                                    if len(c_in) != 2 or not isinstance(c_in[0], dict) or not isinstance(c_in[1], dict) or op_raw not in _C_CMP_OPCODES:
                                        all_leaves_ok = False
                                        break
                                    lv_res = _ast_extract_claim_var_path_with_id(c_in[0])
                                    rv_res = _ast_extract_claim_var_path_with_id(c_in[1])
                                    ast_lv, ast_lid, ast_lty = lv_res if lv_res is not None else (None, None, None)
                                    ast_rv, ast_rid, ast_rty = rv_res if rv_res is not None else (None, None, None)
                                    if ast_lid:
                                        ast_lid = probe_vcm.get(ast_lid, ast_lid)
                                    if ast_rid:
                                        ast_rid = probe_vcm.get(ast_rid, ast_rid)
                                    const_child: dict[str, Any] | None = None
                                    var_child: dict[str, Any] | None = None
                                    var_path = ""
                                    var_decl_id: str | None = None
                                    var_orig_qt = ""
                                    op_norm = op_raw
                                    # R31-M3: Compare BOTH path AND canonical declaration ID so distinct declarations
                                    # sharing the same bare name (`d == ::d`) are NOT falsely rejected as `d == d`!
                                    same_decl = (
                                        ast_lv is not None
                                        and ast_lv == ast_rv
                                        and (ast_lid is None or ast_rid is None or ast_lid == ast_rid)
                                    )
                                    if same_decl:
                                        all_leaves_ok = False
                                        break
                                    l_in_g = ast_lv in gpaths_bare
                                    r_in_g = ast_rv in gpaths_bare
                                    if l_in_g and r_in_g:
                                        if ast_lid in guarded_dids and ast_rid not in guarded_dids:
                                            r_in_g = False
                                        elif ast_rid in guarded_dids and ast_lid not in guarded_dids:
                                            l_in_g = False
                                        else:
                                            all_leaves_ok = False
                                            break
                                    if l_in_g:
                                        var_path = ast_lv
                                        var_decl_id = ast_lid
                                        var_orig_qt = ast_lty or ""
                                        var_child = c_in[0]
                                        const_child = c_in[1]
                                        op_norm = op_raw
                                    elif r_in_g:
                                        var_path = ast_rv
                                        var_decl_id = ast_rid
                                        var_orig_qt = ast_rty or ""
                                        var_child = c_in[1]
                                        const_child = c_in[0]
                                        op_norm = _PRED_FLIP[op_raw]
                                    else:
                                        all_leaves_ok = False
                                        break
                                    if _ast_has_stateful_mutation(const_child):
                                        has_stateful_leaf = True
                                    if _ast_is_null_literal(const_child):
                                        pending_specs.append((lf_idx, var_path, op_norm, "null", "NULL", "", 0, False, var_orig_qt, var_decl_id))
                                        continue
                                    v_exp_off = _ast_node_expansion_offset(var_child)
                                    c_exp_off = _ast_node_expansion_offset(const_child)
                                    if v_exp_off is not None and c_exp_off == v_exp_off:
                                        c_direct = _ast_eval_const_int(const_child)
                                        if c_direct is not None:
                                            slice_s = str(c_direct)
                                        else:
                                            unresolvable_leaf_refuse = True
                                            all_leaves_ok = False
                                            break
                                    else:
                                        slice_s = _ast_node_source_slice(const_child, full_src_a_bytes, is_cpp=is_cpp)
                                    if not slice_s or not slice_s.strip():
                                        all_leaves_ok = False
                                        break
                                    t_nd = c_in[0].get("type") or {}
                                    raw_qt = str(t_nd.get("desugaredQualType") or t_nd.get("qualType") or "")
                                    norm_qt = _normalize_c_type_str(raw_qt)
                                    if "__int128" in norm_qt or "int128" in norm_qt:
                                        all_leaves_ok = False
                                        break
                                    if norm_qt in ("float", "double"):
                                        fbits = 32 if norm_qt == "float" else 64
                                        pending_specs.append((lf_idx, var_path, op_norm, norm_qt, slice_s.strip(), norm_qt, fbits, False, var_orig_qt, var_decl_id))
                                        pending_ll.append((lf_idx, norm_qt, slice_s.strip(), norm_qt, fbits, False, var_orig_qt, op_norm))
                                        continue
                                    if norm_qt == "long double":
                                        unresolvable_leaf_refuse = True
                                        all_leaves_ok = False
                                        break
                                    bw = _C_TYPE_BITWIDTH.get(norm_qt)
                                    if bw is None:
                                        pending_specs.append((lf_idx, var_path, op_norm, "sym", slice_s.strip(), norm_qt, 0, False, var_orig_qt, var_decl_id))
                                        continue
                                    cmp_bits, cmp_unsigned = bw[0], bw[1]
                                    if cmp_bits > 64:
                                        unresolvable_leaf_refuse = True
                                        all_leaves_ok = False
                                        break
                                    pending_specs.append((lf_idx, var_path, op_norm, "int", slice_s.strip(), norm_qt, cmp_bits, cmp_unsigned, var_orig_qt, var_decl_id))
                                    pending_ll.append((lf_idx, "int", slice_s.strip(), norm_qt, cmp_bits, cmp_unsigned, var_orig_qt, op_norm))
                                if all_leaves_ok:
                                    if len(leaves) > 1 and has_stateful_leaf:
                                        multi_clause_stateful = True
                                    else:
                                        ok_sinks.add(sk)
                                        extracted_conn = conn_t
                                        encl_fn_matched = cur_fn
                                        decl_ids_by_hidx_matched = cur_decl_map
                                        leaf_specs.extend(pending_specs)
                                        for lfi, pkind, sl_s, nqt_i, cbits_i, cuns_i, voqt_i, opn_i in pending_ll:
                                            ll_probes.append((pid_c, lfi, pkind, sl_s, nqt_i, cbits_i, cuns_i, voqt_i, opn_i))
                                            pid_c += 1
            for ch in nd.get("inner") or ():
                if isinstance(ch, dict):
                    _walk_claim_calls(ch, cur_fn)

        _walk_claim_calls(ast_root, None)
        if multi_clause_stateful or unresolvable_leaf_refuse:
            return True, True, set(), {}
        if not ok_sinks or extracted_conn is None:
            return True, False, set(), {}

        decoded_by_lf: dict[int, tuple[str, str, bool]] = {}
        incomplete_probe = False
        hard_refuse_probe = False
        if ll_probes:
            ast_has_ub_op, ast_const_ub, ast_nosan_excl, ast_cg_complete = _ast_probe_reachable_ub_scan(
                ast_root, encl_fn_matched, full_src_a_bytes, td
            )
            if ast_const_ub or not ast_cg_complete or ast_nosan_excl:
                hard_refuse_probe = True
                incomplete_probe = True

            pid_meta: dict[int, tuple[int, str, int, bool, str, str]] = {}
            stmts_s: list[str] = []
            for pid_i, lfi_i, pkind_i, sl_s, nqt_i, cbits_i, cuns_i, voqt_i, opn_i in ll_probes:
                pid_meta[pid_i] = (lfi_i, pkind_i, cbits_i, cuns_i, voqt_i, opn_i)
                if pkind_i == "float":
                    stmts_s.append(
                        f"float __vc_fv_{pid_i} = (float)({sl_s}); unsigned int __vc_fb_{pid_i} = 0; "
                        f"__builtin_memcpy(&__vc_fb_{pid_i}, &__vc_fv_{pid_i}, 4); "
                        f"{sink_fn}({pid_i}, (unsigned long long)__vc_fb_{pid_i}); "
                    )
                elif pkind_i == "double":
                    stmts_s.append(
                        f"double __vc_dv_{pid_i} = (double)({sl_s}); unsigned long long __vc_db_{pid_i} = 0; "
                        f"__builtin_memcpy(&__vc_db_{pid_i}, &__vc_dv_{pid_i}, 8); "
                        f"{sink_fn}({pid_i}, __vc_db_{pid_i}); "
                    )
                else:
                    stmts_s.append(
                        f"{nqt_i} __vc_v_{pid_i} = ({sl_s}); {sink_fn}({pid_i}, (unsigned long long)__vc_v_{pid_i}); "
                    )
            capture_expr = f"__extension__ ({{ if ({sel_sym}) {{ " + "".join(stmts_s) + "} 0; })"
            full_src_b, _ = _splice_sink_expr_with_map(src_view, san_s, san_e, san_fn_s, is_static_fn, capture_expr)
            full_src_b_bytes = full_src_b.encode("utf-8")

            if not hard_refuse_probe:
                ir0_warn_flags = [
                    "-Winteger-overflow", "-Wshift-overflow", "-Wshift-count-overflow",
                    "-Wshift-count-negative", "-Wshift-negative-value", "-Wdivision-by-zero", "-Warray-bounds",
                ]
                if not is_cpp:
                    ir0_warn_flags.append("-Wshift-sign-overflow")
                ir0_nosan_cmd = [
                    "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
                    *ir0_warn_flags,
                    "-O0", "-Xclang", "-disable-O0-optnone", "-fno-inline",
                    "-S", "-emit-llvm", "-x", clang_lang, "-", "-o", "-",
                ]
                ir0_rc, ir0_out, ir0_err = _run_bounded_subprocess(
                    ir0_nosan_cmd,
                    input_bytes=full_src_b_bytes,
                    cwd=td,
                    timeout_s=PREPROC_TIMEOUT_S,
                    max_stdout=MAX_AST_OUTPUT_BYTES,
                    max_stderr=MAX_AST_OUTPUT_BYTES,
                )
                if ir0_rc != 0 or not ir0_out:
                    return True, True, ok_sinks, {}

                probe_line_s = src_view.count("\n", 0, san_fn_s) + 1 if san_fn_s >= 0 else 1
                probe_line_e = src_view.count("\n", 0, san_e) + 1 + capture_expr.count("\n")
                ir0_err_txt = ir0_err.decode("utf-8", errors="ignore")
                for wm in _UB_WARN_RE.finditer(ir0_err_txt):
                    wline = int(wm.group(1))
                    if probe_line_s <= wline <= probe_line_e:
                        hard_refuse_probe = True
                        incomplete_probe = True
                        break

                ir0_raw_txt = ir0_out.decode("utf-8", errors="ignore")
                reach_ir0_raw, ir0_cg_complete, ir0_has_ind = _extract_probe_reachable_ir(ir0_raw_txt, allow_indirect=True)
                if _DYN_OBJSIZE_RE.search(reach_ir0_raw):
                    hard_refuse_probe = True
                    incomplete_probe = True
                ir0_txt = _lower_o0_constant_intrinsics(ir0_raw_txt)

                nosan_raw_vals: dict[int, int] = {}
                if not hard_refuse_probe:
                    ir1_cmd = ["/usr/bin/clang", "-O1", "-S", "-emit-llvm", "-x", "ir", "-", "-o", "-"]
                    ll_rc, ll_out, _ = _run_bounded_subprocess(
                        ir1_cmd,
                        input_bytes=ir0_txt.encode("utf-8"),
                        cwd=td,
                        timeout_s=PREPROC_TIMEOUT_S,
                        max_stdout=MAX_AST_OUTPUT_BYTES,
                    )
                    if ll_rc != 0 or not ll_out:
                        return True, True, ok_sinks, {}
                    ir_txt = ll_out.decode("utf-8", errors="ignore")
                    for m in sink_ir_re.finditer(ir_txt):
                        pid_i = int(m.group("pid"))
                        if pid_i not in pid_meta:
                            continue
                        raw_val = int(m.group("val"))
                        nosan_raw_vals[pid_i] = raw_val
                        lfi_m, pkind_m, cbits_m, cuns_m, voqt_m, opn_m = pid_meta[pid_i]
                        if pkind_m in ("float", "double"):
                            fv = (
                                struct.unpack("<f", struct.pack("<I", raw_val & 0xFFFFFFFF))[0]
                                if pkind_m == "float"
                                else struct.unpack("<d", struct.pack("<Q", raw_val & 0xFFFFFFFFFFFFFFFF))[0]
                            )
                            vbw = _C_TYPE_BITWIDTH.get(voqt_m)
                            if vbw is not None:
                                vbits_m, vuns_m = vbw
                                exact_lim = (1 << 53) if pkind_m == "double" else (1 << 24)
                                exact_all = (pkind_m == "double" and vbits_m <= 53) or (pkind_m == "float" and vbits_m <= 24)
                                if math.isnan(fv):
                                    decoded_by_lf[lfi_m] = (opn_m, "__f64_nan_claim", vuns_m)
                                elif not math.isfinite(fv):
                                    if opn_m == "==":
                                        decoded_by_lf[lfi_m] = (opn_m, "__int_inf_eq_never", vuns_m)
                                    else:
                                        hard_refuse_probe = True
                                        incomplete_probe = True
                                elif fv.is_integer():
                                    iv = int(fv)
                                    if exact_all or abs(iv) < exact_lim:
                                        decoded_by_lf[lfi_m] = (opn_m, str(iv), vuns_m)
                                    else:
                                        hard_refuse_probe = True
                                        incomplete_probe = True
                                else:
                                    if opn_m == "==":
                                        decoded_by_lf[lfi_m] = (opn_m, "__int_nonint_eq_never", vuns_m)
                                    elif exact_all:
                                        if opn_m in ("<", "<="):
                                            decoded_by_lf[lfi_m] = ("<=", str(math.floor(fv)), vuns_m)
                                        elif opn_m in (">", ">="):
                                            decoded_by_lf[lfi_m] = (">=", str(math.ceil(fv)), vuns_m)
                                        else:
                                            hard_refuse_probe = True
                                            incomplete_probe = True
                                    else:
                                        hard_refuse_probe = True
                                        incomplete_probe = True
                            else:
                                cf = _canon_c_float_atom(fv, pkind_m)
                                decoded_by_lf[lfi_m] = (opn_m, cf if cf is not None else "__f64_nan_claim", False)
                        else:
                            val_int = (raw_val & ((1 << cbits_m) - 1)) if cuns_m else raw_val
                            decoded_by_lf[lfi_m] = (opn_m, str(val_int), cuns_m)

                    if set(pid_meta.keys()) - set(nosan_raw_vals.keys()):
                        incomplete_probe = True
                    elif not hard_refuse_probe:
                        reach_ir0, reach_ir0_complete, reach_ir0_ind = _extract_probe_reachable_ir(ir0_txt, allow_indirect=True)
                        if not reach_ir0_complete or not ir0_cg_complete:
                            hard_refuse_probe = True
                            incomplete_probe = True
                            decoded_by_lf.clear()
                        elif ast_has_ub_op or ir0_has_ind or reach_ir0_ind or _UB_RISK_IR_RE.search(reach_ir0):
                            e_nosan_cmd = [
                                "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
                                "-E", "-x", clang_lang, "-",
                            ]
                            e_san_cmd = [
                                "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
                                "-fsanitize=signed-integer-overflow,shift,integer-divide-by-zero",
                                "-E", "-x", clang_lang, "-",
                            ]
                            en_rc, en_out, _ = _run_bounded_subprocess(
                                e_nosan_cmd, input_bytes=full_src_b_bytes, cwd=td,
                                timeout_s=PREPROC_TIMEOUT_S, max_stdout=MAX_PREPROC_OUTPUT_BYTES,
                            )
                            es_rc, es_out, _ = _run_bounded_subprocess(
                                e_san_cmd, input_bytes=full_src_b_bytes, cwd=td,
                                timeout_s=PREPROC_TIMEOUT_S, max_stdout=MAX_PREPROC_OUTPUT_BYTES,
                            )
                            if en_rc != 0 or es_rc != 0 or en_out != es_out:
                                hard_refuse_probe = True
                                incomplete_probe = True
                                decoded_by_lf.clear()
                            else:
                                ir0_san_cmd = [
                                    "/usr/bin/clang", std_flag, *_DARWIN_NO_FORTIFY_FLAGS, "-fno-trigraphs",
                                    "-O0", "-Xclang", "-disable-O0-optnone", "-fno-inline",
                                    "-fsanitize=signed-integer-overflow,shift,integer-divide-by-zero",
                                    "-fno-sanitize-recover=all",
                                    "-S", "-emit-llvm", "-x", clang_lang, "-", "-o", "-",
                                ]
                                s0_rc, s0_out, _ = _run_bounded_subprocess(
                                    ir0_san_cmd,
                                    input_bytes=full_src_b_bytes,
                                    cwd=td,
                                    timeout_s=PREPROC_TIMEOUT_S,
                                    max_stdout=MAX_AST_OUTPUT_BYTES,
                                )
                                if s0_rc != 0 or not s0_out:
                                    hard_refuse_probe = True
                                    incomplete_probe = True
                                    decoded_by_lf.clear()
                                else:
                                    s0_raw = s0_out.decode("utf-8", errors="ignore")
                                    s0_reach, s0_cg_ok, _ = _extract_probe_reachable_ir(s0_raw, allow_indirect=True)
                                    s0_dyn = bool(_DYN_OBJSIZE_RE.search(s0_reach))
                                    # R28-M7: Refuse if ANY reachable function in pre-O1 sanitized IR still has
                                    # uninstrumented `add/sub/mul nsw` (proving `no_sanitize` disabled UBSan)!
                                    s0_uninstr = bool(_UNINSTR_SIGNED_ARITH_RE.search(s0_reach))
                                    s0_txt = _lower_o0_constant_intrinsics(s0_raw)
                                    s1_rc, s1_out, _ = _run_bounded_subprocess(
                                        ir1_cmd,
                                        input_bytes=s0_txt.encode("utf-8"),
                                        cwd=td,
                                        timeout_s=PREPROC_TIMEOUT_S,
                                        max_stdout=MAX_AST_OUTPUT_BYTES,
                                    )
                                    if s0_dyn or s0_uninstr or not s0_cg_ok or s1_rc != 0 or not s1_out:
                                        hard_refuse_probe = True
                                        incomplete_probe = True
                                        decoded_by_lf.clear()
                                    else:
                                        s1_txt = s1_out.decode("utf-8", errors="ignore")
                                        # R28-M6: Post-O1 `s1_reach` MUST have NO unresolved indirect calls (`allow_indirect=False`)!
                                        s1_reach, s1_cg_ok, _ = _extract_probe_reachable_ir(s1_txt, allow_indirect=False)
                                        san_vals = {
                                            int(m.group("pid")): int(m.group("val"))
                                            for m in sink_ir_re.finditer(s1_txt)
                                            if int(m.group("pid")) in pid_meta
                                        }
                                        if (
                                            not s1_cg_ok
                                            or "@__ubsan_handle_" in s1_reach
                                            or set(pid_meta.keys()) - set(san_vals.keys())
                                            or any(san_vals[p] != nosan_raw_vals[p] for p in pid_meta)
                                        ):
                                            hard_refuse_probe = True
                                            incomplete_probe = True
                                            decoded_by_lf.clear()

        if hard_refuse_probe:
            return True, True, ok_sinks, {}

        # Assemble exact Clang-verified formula + per-leaf decl IDs + per-(helper, param) decl IDs (R28-M1)!
        atoms_out: list[tuple[str, str, str]] = []
        leaf_decl_ids_out: list[str | None] = []
        u_lhs_out: set[str] = set()
        for lfi, vpath, op_n, kind_l, sl_s, _, _, _, _, vdid in leaf_specs:
            leaf_decl_ids_out.append(vdid)
            if kind_l == "null":
                atoms_out.append((vpath, op_n, "NULL"))
            elif lfi in decoded_by_lf:
                op_eff, val_str, is_u = decoded_by_lf[lfi]
                atoms_out.append((vpath, op_eff, val_str))
                if is_u:
                    u_lhs_out.add(vpath)
            else:
                atoms_out.append((vpath, op_n, _norm_pred_atom_side(sl_s)))
        formulas_batch: dict[tuple[str, str], tuple[str, list[tuple[str, str, str]], set[str], list[str | None], dict[int, dict[int, str]]]] = {}
        if atoms_out:
            formulas_batch[(sk, clean_n)] = (extracted_conn, atoms_out, u_lhs_out, leaf_decl_ids_out, decl_ids_by_hidx_matched)
        return True, incomplete_probe, ok_sinks, formulas_batch

    defined_macro_names_c = set(re.findall(r"(?m)^\s*(?:#|%:)\s*define\s+([A-Za-z_][A-Za-z0-9_]*)", sanitized))

    with tempfile.TemporaryDirectory(prefix="vc_probe_c_") as td:
        seen_clean_claims: set[str] = set()
        for needle in neg_needles:
            # R24-M1 / R25-M6: Strip ONLY comments in exact C/C++ mode (preserving raw strings & char literals!)
            clean_n = _mask_c_comments_only(needle, is_cpp=is_cpp).strip()
            if not clean_n or clean_n in seen_clean_claims:
                continue
            seen_clean_claims.add(clean_n)
            clean_no_lit = _strip_c_comments_and_strings(clean_n, is_cpp=is_cpp)
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*\s*->\s*[A-Za-z_][A-Za-z0-9_]*\s*=\s*0\s*;?", clean_no_lit.strip()):
                continue
            if re.fullmatch(r"memset\s*\([^;]*\)\s*;?", clean_no_lit.strip()):
                continue
            if ";" in clean_no_lit:
                continue
            if re.search(r"(?<![=!<>+\-*/%&|^])=(?!=)", clean_no_lit):
                continue
            # R26-M5: Never skip macro-aliased guarded variables (e.g. `#define D d`, claim `D == 1`)!
            # Probe all sinks whenever the claim contains a comparison operator, a defined macro name,
            # or a guarded root identifier.
            claim_words = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", clean_no_lit))
            has_cmp_op = any(op in clean_no_lit for op in ("==", "!=", "<", ">"))
            hits_macro = bool(defined_macro_names_c & claim_words)
            relevant_sinks = []
            for t in mapped_sinks:
                gpaths_t = guarded_paths_by_sink.get(t[0]) or set()
                roots_t = {gp.split("->")[0].split(".")[0] for gp in gpaths_t}
                if has_cmp_op or hits_macro or (roots_t & claim_words):
                    relevant_sinks.append(t)
            if not relevant_sinks:
                continue
            if len(relevant_sinks) > 64:
                incomplete_probe_claims.add(clean_n)
                continue

            def _probe_one_sink_isolated(
                one_sk: tuple[str, int, int, int, bool],
            ) -> tuple[bool, bool, set[str], dict[tuple[str, str], tuple[str, list[tuple[str, str, str]], set[str]]]]:
                o_ok, o_fail, o_ast, o_forms = _run_claim_probe(clean_n, [one_sk], td)
                if (not o_ok) and o_fail:
                    trunc_src = _truncate_after_enclosing_decl(sanitized, one_sk[1])
                    if trunc_src is not None:
                        return _run_claim_probe(clean_n, [one_sk], td, base_src=trunc_src)
                return o_ok, o_fail, o_ast, o_forms

            try:
                ok_sinks: set[str] = set()
                forms_batch: dict[tuple[str, str], tuple[str, list[tuple[str, str, str]], set[str]]] = {}
                any_probe_fail = False
                for one_sk in relevant_sinks:
                    one_ok, one_fail, one_ast, one_forms = _probe_one_sink_isolated(one_sk)
                    if one_ast:
                        ok_sinks |= one_ast
                    if one_forms:
                        forms_batch.update(one_forms)
                    if one_fail:
                        any_probe_fail = True
                for sk_ok in ok_sinks:
                    verified_claim_asts.add((sk_ok, clean_n))
                formulas_out.update(forms_batch)
                if any_probe_fail:
                    incomplete_probe_claims.add(clean_n)
            except SemanticError:
                incomplete_probe_claims.add(clean_n)

    return formulas_out, verified_claim_asts, incomplete_probe_claims


def _analyze_c_interprocedural_guards(
    preproc: str,
    claims: list[dict[str, Any]],
    lang: str,
    *,
    orig_spans: list[tuple[int, int]] | None = None,
    orig_line_map: list[int] | None = None,
    virtual_preamble: str = "",
    ordered_check_tu: str = "",
    undef_pp_eval: bool = False,
    sanitized: str = "",
    san_orig_spans: list[tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Per-sink interprocedural dominance with real allowlisted ISO headers & pinned C11/C++17 dialects
    (R19-M3..M6), exact evaluated `CXXDefaultArgExpr` & instantiated `VarTemplateSpecializationDecl` inventory
    (R19-M1/M2), Clang LLVM `-O1 -fno-inline` sink-point claim constant oracle (R19-M7..M13/L1), AST effect-call
    invalidation covering `(*fp)()`, `CXXOperatorCallExpr`, & `CXXTemporaryObjectExpr` (R18-M8/R19-M14),
    `referencedMemberDecl`-keyed storage overlap invalidation (R18-M9/M10), and 1-to-1 LLVM `noreturn` (R19-M15)."""
    is_cpp = lang == "cpp"
    funcs, all_bodies, ambiguous_names, ast_backend, std_memset_ids, ast_compile_ok = _dump_clang_ast_functions(
        preproc,
        lang,
        virtual_preamble=virtual_preamble,
        ordered_check_tu=ordered_check_tu,
        undef_pp_eval=undef_pp_eval,
    )
    pos_needles = [c["needle"] for c in claims if c["must_be_absent"] == 0]
    neg_needles = [c["needle"] for c in claims if c["must_be_absent"] == 1]
    preproc_clean = _strip_c_comments_and_strings(preproc, is_cpp=is_cpp)
    has_union_in_tu = bool(re.search(r"\bunion\b", preproc_clean))
    has_cpp_ref_typedef = is_cpp and bool(
        re.search(r"\b(?:using\b[^;]*=|typedef\b)[^;]*&[^;]*;", preproc_clean)
    )
    preproc_c2b = [0] * (len(preproc) + 1)
    preproc_b2c: dict[int, int] = {}
    _b_acc = 0
    for _ci, _ch in enumerate(preproc):
        preproc_c2b[_ci] = _b_acc
        preproc_b2c[_b_acc] = _ci
        _b_acc += len(_ch.encode("utf-8"))
    preproc_c2b[len(preproc)] = _b_acc
    preproc_b2c[_b_acc] = len(preproc)

    dominating_helpers: list[dict[str, Any]] = []
    sinks_found: set[str] = set()
    sinks_guarded: set[str] = set()
    sink_meta: dict[str, tuple[int, int, int, bool]] = {}

    def _map_call_orig_span(body_start: int, rel_start: int, rel_end: int) -> list[int] | None:
        if orig_spans is None or body_start < 0:
            return None
        abs_s = body_start + rel_start
        abs_e = body_start + max(rel_start, rel_end - 1)
        if 0 <= abs_s < len(orig_spans) and 0 <= abs_e < len(orig_spans):
            seg = orig_spans[abs_s : abs_e + 1]
            if any(s < 0 or e < 0 for s, e in seg):
                return None
            return [min(s for s, _ in seg), max(e for _, e in seg)]
        return None

    def _match_ast_call(
        ast_calls: list[dict[str, Any]],
        body_start: int,
        rel_call_start: int,
        rel_call_end: int,
        expected_name: str,
        expected_arity: int,
    ) -> dict[str, Any] | None:
        # R15-L4: Require EXACT half-open byte-span equality against Clang AST `CallExpr`!
        if body_start < 0:
            return None
        abs_s_b = preproc_c2b[min(len(preproc), body_start + rel_call_start)]
        abs_e_b = preproc_c2b[min(len(preproc), body_start + rel_call_end)]
        for c in ast_calls:
            if (
                c["start_b"] == abs_s_b
                and c["end_b"] == abs_e_b
                and c["arity"] == expected_arity
                and (c["callee_name"] == expected_name or not c["is_direct_fn_call"])
            ):
                return c
        return None

    def _match_ast_assign_conv(
        assign_convs: list[tuple[int, int, bool, bool, set[str]]],
        body_start: int,
        rel_call_start: int,
        rel_call_end: int,
    ) -> tuple[bool, bool, set[str]] | None:
        # R15-L4 / R17-M12 / SEC-P18-M4: Exact half-open byte-span equality returning `(has_lossy_conv, lhs_is_volatile, lhs_decl_ids)`!
        if body_start < 0:
            return None
        abs_s_b = preproc_c2b[min(len(preproc), body_start + rel_call_start)]
        abs_e_b = preproc_c2b[min(len(preproc), body_start + rel_call_end)]
        for item in assign_convs:
            cs, ce, has_c, lhs_v = item[0], item[1], item[2], item[3]
            lhs_dids = item[4] if len(item) >= 5 else set()
            if cs == abs_s_b and ce == abs_e_b:
                return has_c, lhs_v, set(lhs_dids)
        return None

    def _sink_mutates_paths(
        sink_stmt: str,
        paths: set[str],
        *,
        call_role: str,
        full_body_clean: str = "",
        fn_params: list[str] | None = None,
        sink_s_b: int = -1,
        sink_stmt_e_b: int = -1,
        caller_effect_calls: list[tuple[int, int]] | None = None,
    ) -> bool:
        """R15-M6 / R16-M4 / R17-M4 / R18-M8: Detect direct writes/inc/dec AND ANY nested AST call/operator
        (`CallExpr`, `(*fp)()`, `CXXOperatorCallExpr` like `+s`, `CXXMemberCallExpr`) or indirect write INSIDE
        the sink expression itself (ZERO callee-name exemptions)."""
        params = fn_params or []
        m_outer_call = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(", sink_stmt)
        outer_call_e_b = -1
        if m_outer_call and m_outer_call.group(1) not in _C_KEYWORDS:
            c_open = m_outer_call.end() - 1
            c_close = _find_matching_paren(sink_stmt, c_open)
            if c_close >= 0:
                sink_inner = sink_stmt[c_open + 1 : c_close] + " " + sink_stmt[c_close + 1 :]
                if sink_s_b >= 0:
                    outer_call_e_b = sink_s_b + len(sink_stmt[: c_close + 1].encode("utf-8"))
            else:
                sink_inner = sink_stmt
        else:
            sink_inner = sink_stmt
        has_nested_ast_call = False
        if caller_effect_calls and sink_s_b >= 0 and sink_stmt_e_b > sink_s_b:
            for ec_it in caller_effect_calls:
                ecs, ece = ec_it[0], ec_it[1]
                if ecs >= sink_s_b and ece <= sink_stmt_e_b:
                    # Exclude ONLY the outermost sink call itself (if exact match)
                    if not (ecs == sink_s_b and outer_call_e_b > 0 and ece == outer_call_e_b):
                        has_nested_ast_call = True
                        break
        for g in paths:
            root = _path_root(g)
            is_global = bool(full_body_clean) and not _is_locally_declared_or_param(root, params, full_body_clean)
            for pref in _path_prefixes(g):
                lv = _path_lvalue_regex(pref)
                if call_role == "pre_sink_state_call":
                    if re.search(rf"{lv}\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)", sink_stmt):
                        return True
                    if re.search(rf"(?:\+\+|--)\s*{lv}|{lv}\s*(?:\+\+|--)", sink_stmt):
                        return True
                else:
                    ext = r"(?:\s*(?:->|\.)\s*[A-Za-z_][A-Za-z0-9_]*|\s*\[[^\]]*\])*" if pref == g else ""
                    if re.search(rf"{lv}{ext}\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)", sink_stmt):
                        return True
                    if re.search(rf"(?:\+\+|--)\s*{lv}{ext}|{lv}{ext}\s*(?:\+\+|--)", sink_stmt):
                        return True
            if call_role == "pre_sink_state_call":
                if has_nested_ast_call or re.search(r"\*[^;{}()]*\s*(?:[+\-*/%&|^]|<<|>>)?=(?!=)", sink_inner):
                    return True
                for cm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", sink_inner):
                    if cm.group(1) not in _C_KEYWORDS and cm.group(1) not in ("sizeof", "typeof"):
                        return True
            else:
                if ("->" in g or is_global) and (has_nested_ast_call or _has_indirect_write_or_opaque_call(sink_inner)):
                    return True
                if is_cpp:
                    if has_nested_ast_call and is_global:
                        return True
                    for cm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", sink_inner):
                        callee_n = cm.group(1)
                        if callee_n in _C_KEYWORDS or callee_n in ("sizeof", "typeof"):
                            continue
                        ce_n = _find_matching_paren(sink_inner, cm.end() - 1)
                        if ce_n >= 0 and re.search(rf"\b{re.escape(root)}\b", sink_inner[cm.end() : ce_n]):
                            return True
        return False

    if pos_needles and neg_needles:
        for b_idx, finfo in enumerate(all_bodies):
            fname = str(finfo.get("name") or f"fn_{b_idx}")
            qname = str(finfo.get("qual_name") or fname)
            body = finfo.get("body") or ""
            body_start = int(finfo.get("body_start", -1))
            fn_params = finfo.get("params") or []
            fn_source_clean = _strip_c_comments_and_strings(finfo.get("source") or "", is_cpp=is_cpp)
            body_clean = _strip_c_comments_and_strings(body, is_cpp=is_cpp)
            caller_ast_calls: list[dict[str, Any]] = finfo.get("ast_calls") or []
            caller_assign_convs: list[tuple[int, int, bool, bool]] = finfo.get("ast_assign_convs") or []
            caller_ast_writes: list[dict[str, Any]] = finfo.get("ast_writes") or []
            caller_effect_calls: list[tuple[int, int]] = finfo.get("ast_effect_calls") or []
            caller_local_auto_ids: set[str] = finfo.get("ast_local_auto_ids") or set()
            caller_addr_escaped_targets: list[dict[str, Any]] = finfo.get("ast_addr_escaped_targets") or []
            caller_local_var_decls: list[tuple[int, str, str]] = finfo.get("ast_local_var_decls") or []
            caller_decl_refs: list[tuple[int, int, str, str]] = finfo.get("ast_decl_refs") or []
            caller_uneval_ranges: list[tuple[int, int]] = finfo.get("unevaluated_byte_ranges") or []
            caller_if_exits: dict[int, tuple[bool, int]] = finfo.get("ast_if_exits") or {}
            fn_decl_start_c = int(finfo.get("fn_decl_start", -1))
            is_static_fn = bool(finfo.get("is_static_fn"))
            body_end_b = preproc_c2b[min(len(preproc), body_start + len(body))] if body_start >= 0 else -1
            has_unstructured_cf = bool(re.search(r"\b(?:goto|switch)\b", body_clean))
            has_cpp_ref_in_caller = is_cpp and (not ast_compile_ok) and (
                has_cpp_ref_typedef or bool(finfo.get("has_ast_ref_decl"))
            )
            has_loop = bool(re.search(r"\b(?:for|while|do)\b", body_clean))
            for pn in pos_needles:
                search_start = 0
                while True:
                    sink_pos = body_clean.find(pn, search_start)
                    if sink_pos < 0:
                        break
                    search_start = sink_pos + 1
                    # R14-M17 / R15-M11 / R16-M8: Skip unevaluated operands (non-VLA sizeof, _Generic controlling/unselected)
                    sink_s_b = preproc_c2b[min(len(preproc), body_start + sink_pos)] if body_start >= 0 else -1
                    sink_e_b = preproc_c2b[min(len(preproc), body_start + sink_pos + len(pn))] if body_start >= 0 else -1
                    if body_start >= 0 and caller_uneval_ranges:
                        if any(us <= sink_s_b and sink_e_b <= ue for us, ue in caller_uneval_ranges):
                            continue
                    sink_key = f"{qname}@{b_idx}:{sink_pos}:{pn}"
                    sinks_found.add(sink_key)
                    if body_start >= 0:
                        sink_meta[sink_key] = (body_start + sink_pos, body_start + sink_pos + len(pn), fn_decl_start_c, is_static_fn)
                    if has_unstructured_cf or has_cpp_ref_in_caller or (finfo.get("is_top_free_fn") and fname in ambiguous_names):
                        continue
                    sink_end = body_clean.find(";", sink_pos)
                    sink_stmt = body_clean[sink_pos : (sink_end + 1 if sink_end >= 0 else len(body_clean))]
                    sink_stmt_e_b = preproc_c2b[min(len(preproc), body_start + sink_pos + len(sink_stmt))] if body_start >= 0 else -1
                    sink_paths = _extract_sink_access_paths(sink_stmt)
                    prefix = body_clean[:sink_pos]
                    after_sink_clean = body_clean[sink_pos:]

                    # Each entry: (hname, role, pol, pos_to_path, req_indices, arity, raw_args, assigned_lhs, call_span, rel_cs, rel_ce, check_region, base_paths)
                    cand_calls: list[
                        tuple[str, str, str | None, dict[int, str], frozenset[int] | None, int, list[str], str | None, list[int] | None, int, int, str, set[str]]
                    ] = []

                    # 1) Conditional guards: `if ([!]helper((args))) ...`
                    for m_if in re.finditer(r"\bif\s*\(", prefix):
                        open_idx = m_if.end() - 1
                        close_idx = _find_matching_paren(prefix, open_idx)
                        if close_idx < 0:
                            continue
                        parsed_if = _parse_if_guard_call(prefix[open_idx + 1 : close_idx])
                        if parsed_if is None:
                            continue
                        is_neg, hname, arg_s, rel_cs, rel_ce = parsed_if
                        pos_args = _extract_positional_arg_paths(arg_s)
                        raw_args = _split_raw_call_args(arg_s)
                        matched_by_pos: list[tuple[int, str]] = [
                            (idx_a, ap)
                            for idx_a, ap in enumerate(pos_args)
                            if ap is not None and _guarded_paths_matching_sink({ap}, sink_paths)
                        ]
                        if not matched_by_pos:
                            continue
                        pos_to_path = {idx_a: ap for idx_a, ap in matched_by_pos}
                        all_arg_paths = {ap for ap in pos_args if ap is not None}
                        req_indices = frozenset(pos_to_path.keys())
                        abs_rel_cs = open_idx + 1 + rel_cs
                        abs_rel_ce = open_idx + 1 + rel_ce
                        call_span = _map_call_orig_span(body_start, abs_rel_cs, abs_rel_ce)
                        after_raw = prefix[close_idx + 1 :]
                        after_stripped = after_raw.lstrip()
                        if_start_b = preproc_c2b[min(len(preproc), body_start + m_if.start())] if body_start >= 0 else -1

                        # R16-L1: Consult Clang AST `caller_if_exits` FIRST when helper is in TU so `throw`
                        # and ANY verified `noreturn` function work regardless of callee spelling!
                        if hname in funcs and if_start_b in caller_if_exits:
                            ast_terminates, then_end_b = caller_if_exits[if_start_b]
                            if ast_terminates and body_start >= 0 and then_end_b in preproc_b2c:
                                then_end_rel = preproc_b2c[then_end_b] - body_start
                                # Advance past trailing whitespace and optional `;` for non-block statements (`throw 1;`, `die();`)
                                p_after = then_end_rel
                                if p_after > 0 and p_after <= len(body_clean) and body_clean[p_after - 1] != "}":
                                    while p_after < len(body_clean) and body_clean[p_after].isspace():
                                        p_after += 1
                                    if p_after < len(body_clean) and body_clean[p_after] == ";":
                                        p_after += 1
                                if close_idx + 1 <= p_after <= sink_pos:
                                    between_guard_and_sink = body_clean[p_after:sink_pos]
                                    check_region = (
                                        (between_guard_and_sink + "\n" + after_sink_clean)
                                        if has_loop
                                        else between_guard_and_sink
                                    )
                                    if _guard_dominates_sink_scope(prefix, m_if.start()):
                                        pol = "accept_true" if is_neg else "reject_true"
                                        cand_calls.append(
                                            (hname, "early_exit_guard_call", pol, pos_to_path, req_indices, len(pos_args), raw_args, None, call_span, abs_rel_cs, abs_rel_ce, check_region, all_arg_paths)
                                        )
                                    continue
                        else:
                            # Bodyless external helper (`UNRESOLVED_HELPER_GUARD` detection only)
                            m_dir = re.match(r"(?:return\b[^;{}]*;|throw\b[^;{}]*;|(?:exit|_exit|abort)\s*\([^;{}]*\)\s*;)", after_stripped)
                            is_direct_exit = bool(m_dir)
                            is_straight_block_exit = False
                            m_blk = re.match(r"\{([^{}]*)\}", after_stripped)
                            if m_blk:
                                blk_inner = m_blk.group(1)
                                if (
                                    not re.search(r"\b(?:if|else|while|for|do|switch|goto|break|continue)\b", blk_inner)
                                    and re.search(
                                        r"(?:^|;)\s*(?:return\b[^;]*|throw\b[^;]*|(?:exit|_exit|abort)\s*\([^;]*\))\s*;\s*$",
                                        blk_inner,
                                    )
                                ):
                                    is_straight_block_exit = True
                            if is_direct_exit or is_straight_block_exit:
                                if hname in funcs:
                                    continue
                                exit_end = m_dir.end() if m_dir else (m_blk.end() if m_blk else 0)
                                between_guard_and_sink = after_stripped[exit_end:]
                                check_region = (
                                    (between_guard_and_sink + "\n" + after_sink_clean)
                                    if has_loop
                                    else between_guard_and_sink
                                )
                                if _guard_dominates_sink_scope(prefix, m_if.start()):
                                    pol = "accept_true" if is_neg else "reject_true"
                                    cand_calls.append(
                                        (hname, "early_exit_guard_call", pol, pos_to_path, req_indices, len(pos_args), raw_args, None, call_span, abs_rel_cs, abs_rel_ce, check_region, all_arg_paths)
                                    )
                                continue
                        if after_stripped.startswith("{"):
                            open_depth = 0
                            closed_before_sink = False
                            for ch in after_stripped:
                                if ch == "{":
                                    open_depth += 1
                                elif ch == "}":
                                    open_depth -= 1
                                    if open_depth == 0:
                                        closed_before_sink = True
                                        break
                            check_region = (
                                (after_stripped[1:] + "\n" + after_sink_clean)
                                if has_loop
                                else after_stripped[1:]
                            )
                            if not closed_before_sink and open_depth > 0:
                                pol = "reject_true" if is_neg else "accept_true"
                                cand_calls.append(
                                    (hname, "enclosing_if_guard_call", pol, pos_to_path, req_indices, len(pos_args), raw_args, None, call_span, abs_rel_cs, abs_rel_ce, check_region, all_arg_paths)
                                )
                            continue
                        if re.match(r"[A-Za-z_][A-Za-z0-9_]*\s*(?:\+\+|--|\+=|-=|=)[^;]*;", after_stripped):
                            pol = "reject_true" if is_neg else "accept_true"
                            cand_calls.append(
                                (hname, "conditional_guard_step", pol, pos_to_path, req_indices, len(pos_args), raw_args, None, call_span, abs_rel_cs, abs_rel_ce, "", all_arg_paths)
                            )

                    # 2) Clamped/checked assignment flowing into sink (`copy = clamp(head, len, copy);`)
                    for m_as in re.finditer(
                        r"(?<![+\-*/%&|^!<>=])([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(",
                        prefix,
                    ):
                        lhs_var, hname = m_as.group(1), m_as.group(2)
                        if hname in _C_KEYWORDS or lhs_var in _C_KEYWORDS:
                            continue
                        open_idx = m_as.end() - 1
                        close_idx = _find_matching_paren(prefix, open_idx)
                        if close_idx < 0:
                            continue
                        m_semi_as = re.match(r"\s*;", prefix[close_idx + 1 :])
                        if not m_semi_as:
                            continue
                        stmt_start = m_as.start()
                        line_head = prefix[:stmt_start]
                        m_prev = re.search(r"[;{}]\s*([^;{}]*)$", line_head)
                        if m_prev is not None:
                            decl_prefix = m_prev.group(1).strip()
                            if decl_prefix and re.fullmatch(
                                rf"{_C_DECL_TYPE_PREFIX_RE}(?:\s+{_C_DECL_TYPE_PREFIX_RE}|\s*\*)*", decl_prefix
                            ):
                                stmt_start = m_prev.start(1)
                        shared_lhs = _guarded_paths_matching_sink({lhs_var}, sink_paths)
                        if not shared_lhs:
                            continue
                        stmt_end_as = close_idx + 1 + m_semi_as.end()
                        abs_rel_cs = m_as.start(2)
                        abs_rel_ce = close_idx + 1
                        call_span = _map_call_orig_span(body_start, abs_rel_cs, abs_rel_ce)
                        check_region = (prefix[stmt_end_as:] + "\n" + after_sink_clean) if has_loop else prefix[stmt_end_as:]
                        if _guard_dominates_sink_scope(prefix, stmt_start):
                            arg_s = prefix[open_idx + 1 : close_idx]
                            pos_args = _extract_positional_arg_paths(arg_s)
                            raw_args = _split_raw_call_args(arg_s)
                            cand_calls.append(
                                (hname, "assigned_clamp_or_check_call", None, {-1: lhs_var}, None, len(pos_args), raw_args, lhs_var, call_span, abs_rel_cs, abs_rel_ce, check_region, shared_lhs)
                            )

                    # 3) Pre-sink state mutation call on an object referenced by the sink (`pipe_buf_reset_flags(b);`)
                    for m_st in re.finditer(r"(?:^|[;{}])\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(", prefix, re.MULTILINE):
                        hname = m_st.group(1)
                        if hname in _C_KEYWORDS:
                            continue
                        open_idx = m_st.end() - 1
                        close_idx = _find_matching_paren(prefix, open_idx)
                        if close_idx < 0:
                            continue
                        after_call = prefix[close_idx + 1 :]
                        m_semi = re.match(r"\s*;", after_call)
                        if not m_semi:
                            continue
                        arg_s = prefix[open_idx + 1 : close_idx]
                        pos_args = _extract_positional_arg_paths(arg_s)
                        raw_args = _split_raw_call_args(arg_s)
                        matched_by_pos = [
                            (idx_a, ap)
                            for idx_a, ap in enumerate(pos_args)
                            if ap is not None and _guarded_paths_matching_sink({ap}, sink_paths)
                        ]
                        if not matched_by_pos:
                            continue
                        pos_to_path = {idx_a: ap for idx_a, ap in matched_by_pos}
                        all_arg_paths = {ap for ap in pos_args if ap is not None}
                        req_indices = frozenset(pos_to_path.keys())
                        stmt_end_idx = close_idx + 1 + m_semi.end()
                        abs_rel_cs = m_st.start(1)
                        abs_rel_ce = close_idx + 1
                        call_span = _map_call_orig_span(body_start, abs_rel_cs, abs_rel_ce)
                        check_region = (prefix[stmt_end_idx:] + "\n" + after_sink_clean) if has_loop else prefix[stmt_end_idx:]
                        if _guard_dominates_sink_scope(prefix, m_st.start(1)):
                            cand_calls.append(
                                (hname, "pre_sink_state_call", None, pos_to_path, req_indices, len(pos_args), raw_args, None, call_span, abs_rel_cs, abs_rel_ce, check_region, all_arg_paths)
                            )

                    seen_keys: set[tuple[str, str, tuple[str, ...], int]] = set()
                    for cname, call_role, pol, pos_to_path, req_indices, call_arity, raw_args, assigned_lhs, call_span, rel_cs, rel_ce, check_region, base_paths in cand_calls:
                        dedup_key = (cname, call_role, tuple(raw_args), rel_cs)
                        if dedup_key in seen_keys or cname == fname:
                            continue
                        seen_keys.add(dedup_key)

                        eff_raw_args = list(raw_args)
                        eff_mut_paths = set(base_paths)
                        matched_ast_call: dict[str, Any] | None = None

                        if cname in funcs:
                            # R15-M1: NEVER issue proof from a failed/recovery Clang compilation!
                            if not ast_compile_ok:
                                dominating_helpers.append(
                                    {
                                        "helper": cname,
                                        "caller": qname,
                                        "sink": sink_key,
                                        "call_role": call_role,
                                        "call_orig_span": call_span,
                                        "status": "GUARD_BYPASSED_NOOP_HELPER",
                                        "guard_proven": False,
                                        "guarded_paths": [],
                                        "reason": "Clang semantic analysis reported errors or recovery AST; refusing proof (R15-M1)",
                                    }
                                )
                                continue
                            ast_call = _match_ast_call(caller_ast_calls, body_start, rel_cs, rel_ce, cname, call_arity)
                            callee_ids = funcs[cname].get("ast_decl_ids") or set()
                            if (
                                ast_call is None
                                or not ast_call["is_direct_fn_call"]
                                or ast_call["callee_decl_id"] not in callee_ids
                            ):
                                dominating_helpers.append(
                                    {
                                        "helper": cname,
                                        "caller": qname,
                                        "sink": sink_key,
                                        "call_role": call_role,
                                        "call_orig_span": call_span,
                                        "status": "GUARD_BYPASSED_NOOP_HELPER",
                                        "guard_proven": False,
                                        "guarded_paths": [],
                                        "reason": "call expression does not resolve directly to the defined helper FunctionDecl (R14-M9/R15-L4)",
                                    }
                                )
                                continue
                            if ast_call["any_arg_conversion"] or ast_call["has_arg_side_effect"]:
                                dominating_helpers.append(
                                    {
                                        "helper": cname,
                                        "caller": qname,
                                        "sink": sink_key,
                                        "call_role": call_role,
                                        "call_orig_span": call_span,
                                        "status": "GUARD_BYPASSED_NOOP_HELPER",
                                        "guard_proven": False,
                                        "guarded_paths": [],
                                        "reason": f"call-site applies lossy conversion or arg side effect (R14-M11/M15/R15-M5)",
                                    }
                                )
                                continue
                            # R15-M5: Include ALL variable/member paths inside compound arguments (`lim + 1` -> `lim`)!
                            matched_ast_call = ast_call
                            if call_role != "assigned_clamp_or_check_call":
                                eff_mut_paths |= ast_call["all_arg_var_paths"]
                            # R16-M5 / R17-M12: Check declaration-scoped volatility via AST `DeclRefExpr` ONLY
                            # (NEVER name-based TU scope leakage!)
                            if call_role != "assigned_clamp_or_check_call" and ast_call.get("has_volatile_arg"):
                                dominating_helpers.append(
                                    {
                                        "helper": cname,
                                        "caller": qname,
                                        "sink": sink_key,
                                        "call_role": call_role,
                                        "call_orig_span": call_span,
                                        "status": "GUARD_BYPASSED_NOOP_HELPER",
                                        "guard_proven": False,
                                        "guarded_paths": [],
                                        "reason": "volatile-qualified variable/member read is not guaranteed stable across guard and sink (R16-M5/R17-M12)",
                                    }
                                )
                                continue
                            # R15-L5: Normalize compile-time constant caller args (`010` -> `"8"`) from Clang AST!
                            for ai, crend in enumerate(ast_call["arg_const_rendered"]):
                                if crend is not None and ai < len(eff_raw_args):
                                    eff_raw_args[ai] = crend
                            asg_lhs_dids: set[str] = set()
                            if call_role == "assigned_clamp_or_check_call":
                                asg_info = _match_ast_assign_conv(caller_assign_convs, body_start, rel_cs, rel_ce)
                                if asg_info is None or asg_info[0] or asg_info[1]:
                                    dominating_helpers.append(
                                        {
                                            "helper": cname,
                                            "caller": qname,
                                            "sink": sink_key,
                                            "call_role": call_role,
                                            "call_orig_span": call_span,
                                            "status": "GUARD_BYPASSED_NOOP_HELPER",
                                            "guard_proven": False,
                                            "guarded_paths": [],
                                            "reason": "assigned clamp return value undergoes lossy conversion, writes a volatile target, or lacks exact AST assignment (R14-M2/R17-M12)",
                                        }
                                    )
                                    continue
                                asg_lhs_dids = asg_info[2]

                        # R32-M8: Classify helper BEFORE mutation check so we scope mutation/aliasing strictly to
                        # `used_param_indices` (NEVER invalidating on writes to unused helper arguments like `e` in `ok(d, e)`!)
                        verdict = _classify_helper_body(
                            cname,
                            funcs,
                            ambiguous_names=ambiguous_names,
                            std_memset_ids=std_memset_ids,
                            required_role=call_role,
                            expected_polarity=pol,
                            required_param_indices=req_indices,
                            call_arity=call_arity,
                            call_args_raw=eff_raw_args,
                            assigned_lhs=assigned_lhs,
                        )
                        used_pidxs: set[int] = set(
                            verdict.get("used_param_indices")
                            or verdict.get("proven_param_indices")
                            or []
                        )
                        # R18-M8 / R31-M1..M2 / R32-M1..M4 / R32-M7..M9 / SEC-P18-M4: Exact Clang AST declaration-ID mutation,
                        # locality, aliasing, effect-call, scope-shadow, and member-path prefix verification!
                        # Always run AST mutation analysis including `assigned_clamp_or_check_call`, and fail closed
                        # whenever an AST-matched call has no trackable declaration IDs (e.g. implicit `this->member`)!
                        ast_mutated = False
                        ast_tracked_dids = (
                            asg_lhs_dids
                            if (matched_ast_call is not None and call_role == "assigned_clamp_or_check_call")
                            else (set(matched_ast_call.get("all_arg_decl_ids") or ()) if matched_ast_call is not None else set())
                        )
                        if (
                            call_role != "conditional_guard_step"
                            and ast_compile_ok
                            and matched_ast_call is not None
                            and body_start >= 0
                            and sink_s_b >= 0
                            and not ast_tracked_dids
                        ):
                            # SEC-P18-M4: Refuse fallback to lenient regex when AST cannot bind guarded target to VarDecl/ParmVarDecl (e.g. implicit `this->len`)!
                            continue
                        use_ast_mut = (
                            ast_compile_ok
                            and matched_ast_call is not None
                            and body_start >= 0
                            and sink_s_b >= 0
                            and bool(ast_tracked_dids)
                        )
                        if call_role != "conditional_guard_step" and use_ast_mut:
                            guard_end_b = preproc_c2b[min(len(preproc), body_start + rel_ce)]
                            if call_role in ("early_exit_guard_call", "enclosing_if_guard_call"):
                                cr_start_c = sink_pos - len(check_region.split("\n", 1)[0] if has_loop else check_region)
                                region_s_b = preproc_c2b[min(len(preproc), body_start + max(rel_ce, cr_start_c))]
                            else:
                                region_s_b = guard_end_b
                            arg_dids_by_pos = matched_ast_call.get("arg_decl_ids_by_pos") or []
                            arg_vpaths_by_pos = matched_ast_call.get("arg_var_paths_by_pos") or []
                            arg_rfp_by_pos = matched_ast_call.get("arg_root_field_pairs_by_pos") or []
                            arg_ind_by_pos = matched_ast_call.get("arg_is_indirected_by_pos") or []
                            if call_role == "assigned_clamp_or_check_call":
                                guarded_canon_ids = set(asg_lhs_dids)
                                used_mut_paths = {assigned_lhs} if assigned_lhs else set(eff_mut_paths)
                                guarded_field_lists_by_root = {}
                                guarded_is_indirected = bool(assigned_lhs and "->" in assigned_lhs)
                            elif verdict.get("guard_proven") and used_pidxs and arg_dids_by_pos:
                                guarded_canon_ids = set().union(
                                    *(arg_dids_by_pos[pi] for pi in used_pidxs if pi < len(arg_dids_by_pos))
                                )
                                used_mut_paths = set()
                                guarded_field_lists_by_root = {}
                                guarded_is_indirected = False
                                for pi in used_pidxs:
                                    if pi in pos_to_path:
                                        used_mut_paths.add(pos_to_path[pi])
                                    if pi < len(arg_vpaths_by_pos):
                                        used_mut_paths |= arg_vpaths_by_pos[pi]
                                    if pi < len(arg_rfp_by_pos):
                                        for r_id, r_flds in arg_rfp_by_pos[pi]:
                                            guarded_field_lists_by_root.setdefault(r_id, []).append(r_flds)
                                    if pi < len(arg_ind_by_pos) and arg_ind_by_pos[pi]:
                                        guarded_is_indirected = True
                                if not used_mut_paths:
                                    used_mut_paths = set(eff_mut_paths)
                            else:
                                guarded_canon_ids = set(ast_tracked_dids)
                                used_mut_paths = set(eff_mut_paths)
                                guarded_field_lists_by_root = {}
                                guarded_is_indirected = any(arg_ind_by_pos)
                                for rfp_list in arg_rfp_by_pos:
                                    for r_id, r_flds in rfp_list:
                                        guarded_field_lists_by_root.setdefault(r_id, []).append(r_flds)
                            if any("->" in gp for gp in used_mut_paths):
                                guarded_is_indirected = True
                            # Fail closed for any guarded decl ID that lacked a structured root-field pair:
                            for g_did in guarded_canon_ids:
                                if g_did not in guarded_field_lists_by_root:
                                    guarded_field_lists_by_root[g_did] = [[]]

                            def _in_checked_span(s_b: int, e_b: int, include_sink: bool) -> bool:
                                if s_b >= region_s_b and e_b <= sink_s_b:
                                    return True
                                if include_sink and sink_stmt_e_b > sink_s_b and not (e_b <= sink_s_b or s_b >= sink_stmt_e_b):
                                    return True
                                if has_loop and body_end_b > sink_stmt_e_b and s_b >= sink_stmt_e_b and e_b <= body_end_b:
                                    return True
                                return False

                            def _steps_overlap_guarded_path(
                                w_steps: list[tuple[str, list[str] | None]],
                                gp_fields: list[str],
                            ) -> bool:
                                """R33-M5/M8 / R34-M9/M10: Compare per-level member steps `(field_name, overlap_fields)`
                                against guarded path suffix `gp_fields` of the SAME root declaration. Catches union
                                ancestor overlap (`u.y.b` vs `u.x.a`), whole-object guards (`gp_fields == []`), and
                                parent writes (`s.inner` vs `s.inner.a`), while keeping disjoint struct siblings
                                (`s.b` vs `s.a`, `s.inner.b` vs `s.inner.a`, `u.x.c` vs `u.x.a`) cleanly separated!"""
                                if not gp_fields or not w_steps:
                                    return True
                                for idx_s in range(min(len(w_steps), len(gp_fields))):
                                    wf, wov = w_steps[idx_s]
                                    gf = gp_fields[idx_s]
                                    if wov is None:
                                        return True
                                    if gf != wf:
                                        return gf in wov
                                return True

                            # 1. R34-M2/M3/M8 / R35-M2/M3/M9 / R36-M3/M6/M7 / R37-M3 / R38-M7: C/C++ AST
                            #    sequencing-aware escape ordering! Two expressions in the SAME full-expression
                            #    (e.g. `ext() + (p = &d, 0)`) are unsequenced unless ordered left-to-right by a
                            #    strict sequencing operator (`,`, `&&`, `||`, `?:`); distinct full-expression
                            #    statements (`ext(); int &r = d;`) are strictly ordered by statement span!
                            def _esc_may_precede_event(
                                ev_end_b: int,
                                ev_stmt: tuple[int, int] | None,
                                ev_seq: tuple[tuple[str, int], ...],
                                esc_item: dict[str, Any],
                            ) -> bool:
                                if has_loop:
                                    return True
                                pb = esc_item.get("pos_b")
                                if pb is None or ev_end_b < 0:
                                    return True
                                esc_stmt = esc_item.get("stmt_span")
                                esc_seq = esc_item.get("seq_path") or ()
                                if esc_stmt is not None and ev_stmt is not None:
                                    if esc_stmt[1] <= ev_stmt[0]:
                                        return True
                                    if esc_stmt[0] >= ev_stmt[1]:
                                        return False
                                    # Same (or overlapping) full-expression: fail closed (`True`) UNLESS a
                                    # shared strict sequencing ancestor (`,`, `&&`, `||`, `?:`) puts the
                                    # event strictly in branch 0 (left/cond) and the escape in branch 1 (right/arm)!
                                    esc_seq_map = {aid: br for aid, br in esc_seq}
                                    for aid, ev_br in ev_seq:
                                        if aid in esc_seq_map and esc_seq_map[aid] != ev_br:
                                            return esc_seq_map[aid] < ev_br
                                    return True
                                return pb < ev_end_b

                            def _guarded_escaped_before(
                                ev_end_b: int,
                                ev_stmt: tuple[int, int] | None = None,
                                ev_seq: tuple[tuple[str, int], ...] = (),
                            ) -> bool:
                                for esc in caller_addr_escaped_targets:
                                    if not _esc_may_precede_event(ev_end_b, ev_stmt, ev_seq, esc):
                                        continue
                                    ek_esc = esc.get("kind")
                                    if ek_esc == "unknown":
                                        if (esc.get("decl_ids") or set()) & guarded_canon_ids:
                                            return True
                                    else:
                                        erid = esc.get("root_decl_id")
                                        if erid in guarded_field_lists_by_root:
                                            esteps = esc.get("steps") or []
                                            if not esteps or any(
                                                _steps_overlap_guarded_path(esteps, gp_flds)
                                                for gp_flds in guarded_field_lists_by_root[erid]
                                            ):
                                                return True
                                return False

                            has_ast_global_arg = any(did not in caller_local_auto_ids for did in guarded_canon_ids)
                            base_needs_alias = (
                                has_ast_global_arg
                                or guarded_is_indirected
                                or (call_role == "pre_sink_state_call")
                            )

                            def _target_is_escaped_before(
                                w_did: str | None,
                                w_steps_opt: list[tuple[str, list[str] | None]] | None,
                                w_end_b: int,
                                w_stmt: tuple[int, int] | None = None,
                                w_seq: tuple[tuple[str, int], ...] = (),
                            ) -> bool:
                                """R35-M3 / R36-M3 / R36-M7 / R38-M7: Bidirectional alias symmetry! Invoked ONLY
                                when the guarded expression itself is INDIRECTED (`guarded_is_indirected`), using
                                full-expression AST sequencing (`_esc_may_precede_event`)!"""
                                if not w_did:
                                    return False
                                if w_did not in caller_local_auto_ids:
                                    return True  # Writing a global/static/ref can alias any ref/pointer
                                for esc in caller_addr_escaped_targets:
                                    if not _esc_may_precede_event(w_end_b, w_stmt, w_seq, esc):
                                        continue
                                    ek_e = esc.get("kind")
                                    if ek_e == "unknown":
                                        if w_did in (esc.get("decl_ids") or set()):
                                            return True
                                    elif esc.get("root_decl_id") == w_did:
                                        esteps = esc.get("steps") or []
                                        if not esteps or not w_steps_opt:
                                            return True
                                        e_flds = [st[0] for st in esteps]
                                        if _steps_overlap_guarded_path(w_steps_opt, e_flds):
                                            return True
                                return False
                            # 2. R32-M7: Scope-shadow check via EXACT Clang `DeclRefExpr` IDs at the sink!
                            if not ast_mutated and verdict.get("guard_proven") and sink_stmt_e_b > sink_s_b and caller_decl_refs:
                                sink_decl_ids = {
                                    dr_id
                                    for dr_s, dr_e, _, dr_id in caller_decl_refs
                                    if not (dr_e <= sink_s_b or dr_s >= sink_stmt_e_b)
                                }
                                proven_p_only = set(verdict.get("proven_param_indices") or [])
                                sink_bound_dids = set().union(
                                    *(arg_dids_by_pos[pi] for pi in proven_p_only if pi in pos_to_path and pi < len(arg_dids_by_pos))
                                ) if arg_dids_by_pos else set()
                                sink_bound_dids.discard("__cxx_this__")
                                if sink_bound_dids and not (sink_bound_dids & sink_decl_ids):
                                    ast_mutated = True
                            # 3. Direct, member (root-bound per-level overlap steps!), unknown/complex_lvalue, and indirect writes
                            if not ast_mutated:
                                inc_sink_writes = (call_role != "pre_sink_state_call")
                                for aw in caller_ast_writes:
                                    if not _in_checked_span(aw["start_b"], aw["end_b"], inc_sink_writes):
                                        continue
                                    awk = aw["kind"]
                                    aw_stmt = aw.get("stmt_span")
                                    aw_seq = aw.get("seq_path") or ()
                                    alias_at_write = base_needs_alias or _guarded_escaped_before(aw["end_b"], aw_stmt, aw_seq)
                                    if awk == "decl":
                                        w_did = aw.get("decl_id")
                                        if w_did in guarded_canon_ids or (
                                            guarded_is_indirected and _target_is_escaped_before(w_did, None, aw["end_b"], aw_stmt, aw_seq)
                                        ):
                                            ast_mutated = True
                                            break
                                    elif awk in ("complex_lvalue", "unknown_lvalue"):
                                        w_dids = aw.get("decl_ids") or set()
                                        if (w_dids & guarded_canon_ids) or alias_at_write:
                                            ast_mutated = True
                                            break
                                    elif awk == "member":
                                        if aw.get("is_arrow") and alias_at_write:
                                            ast_mutated = True
                                            break
                                        w_rid = aw.get("root_decl_id")
                                        w_steps = aw.get("steps") or []
                                        if w_rid in guarded_field_lists_by_root:
                                            if any(
                                                _steps_overlap_guarded_path(w_steps, gp_flds)
                                                for gp_flds in guarded_field_lists_by_root[w_rid]
                                            ):
                                                ast_mutated = True
                                                break
                                        if guarded_is_indirected and _target_is_escaped_before(w_rid, w_steps, aw["end_b"], aw_stmt, aw_seq):
                                            ast_mutated = True
                                            break
                                    else:  # genuine pointer deref / ref-field / array subscript indirect write
                                        if aw.get("root_decl_id") in guarded_canon_ids or alias_at_write:
                                            ast_mutated = True
                                            break
                            # 4. Effect calls checked via C/C++ AST sequencing (`_guarded_escaped_before`, R38-M7)!
                            if not ast_mutated:
                                for ec_it in caller_effect_calls:
                                    ecs, ece = ec_it[0], ec_it[1]
                                    ec_stmt = ec_it[2] if len(ec_it) >= 3 else None
                                    ec_seq = ec_it[3] if len(ec_it) >= 4 else ()
                                    in_between = (ecs >= region_s_b and ece <= sink_s_b)
                                    in_loop_tail = (has_loop and body_end_b > sink_stmt_e_b and ecs >= sink_stmt_e_b and ece <= body_end_b)
                                    in_nested_sink = (sink_stmt_e_b > sink_s_b and ecs > sink_s_b and ece < sink_stmt_e_b)
                                    if in_between or in_loop_tail or in_nested_sink:
                                        if base_needs_alias or _guarded_escaped_before(ece, ec_stmt, ec_seq):
                                            ast_mutated = True
                                            break
                            if ast_mutated:
                                continue
                        elif call_role != "conditional_guard_step":
                            ast_interval_effect = False
                            if caller_effect_calls and body_start >= 0 and sink_s_b >= 0:
                                guard_end_b = preproc_c2b[min(len(preproc), body_start + rel_ce)]
                                needs_alias_check = any(
                                    ("->" in gp)
                                    or (call_role == "pre_sink_state_call")
                                    or (not _is_locally_declared_or_param(_path_root(gp), fn_params, body_clean))
                                    for gp in eff_mut_paths
                                )
                                if needs_alias_check:
                                    for ec_it in caller_effect_calls:
                                        ecs, ece = ec_it[0], ec_it[1]
                                        if call_role == "early_exit_guard_call":
                                            cr_start_c = sink_pos - len(check_region.split("\n", 1)[0] if has_loop else check_region)
                                            region_s_b = preproc_c2b[min(len(preproc), body_start + max(rel_ce, cr_start_c))]
                                        else:
                                            region_s_b = guard_end_b
                                        if ecs >= region_s_b and ece <= sink_s_b:
                                            ast_interval_effect = True
                                            break
                                        if has_loop and body_end_b > sink_stmt_e_b and ecs >= sink_stmt_e_b and ece <= body_end_b:
                                            ast_interval_effect = True
                                            break
                            if (
                                ast_interval_effect
                                or _has_var_mutation(
                                    check_region,
                                    eff_mut_paths,
                                    full_body_clean=body_clean,
                                    fn_params=fn_params,
                                    fn_source_clean=fn_source_clean,
                                    lang=lang,
                                    has_union_in_tu=has_union_in_tu,
                                    call_role=call_role,
                                )
                                or _sink_mutates_paths(
                                    sink_stmt,
                                    eff_mut_paths,
                                    call_role=call_role,
                                    full_body_clean=body_clean,
                                    fn_params=fn_params,
                                    sink_s_b=sink_s_b,
                                    sink_stmt_e_b=sink_stmt_e_b,
                                    caller_effect_calls=caller_effect_calls,
                                )
                            ):
                                continue

                        verdict["caller"] = qname
                        verdict["sink"] = sink_key
                        verdict["call_role"] = call_role
                        verdict["call_orig_span"] = call_span
                        if verdict.get("guard_proven"):
                            if assigned_lhs is not None:
                                verdict["guarded_paths"] = [assigned_lhs]
                            else:
                                proven_p_idx = set(verdict.get("proven_param_indices") or [])
                                verdict["guarded_paths"] = sorted(
                                    {ap for idx_a, ap in pos_to_path.items() if idx_a in proven_p_idx}
                                )
                                traits = verdict.get("helper_traits") or {}
                                owner_resets = []
                                for pidx, fld in traits.get("param_field_resets") or []:
                                    if pidx in pos_to_path:
                                        owner_resets.append([pos_to_path[pidx], fld])
                                owner_memset = [
                                    pos_to_path[pidx]
                                    for pidx in (traits.get("param_memset_whole") or [])
                                    if pidx in pos_to_path
                                ]
                                # R16-M6 / R17-M5 / R18-M9 / R18-M10: Use `referencedMemberDecl`-keyed AST storage
                                # overlap map so typedef/using unions invalidate overlapping fields accurately
                                # while unrelated anonymous unions NEVER invalidate disjoint struct siblings!
                                invalidated_fields: list[list[str]] = []
                                invalidated_all_owners: set[str] = set()
                                reset_overwritten = False
                                owner_ms_set = set(owner_memset)
                                owner_rst_set = {(bp, rfld) for bp, rfld in owner_resets}
                                if caller_ast_writes and sink_s_b >= 0 and sink_stmt_e_b > sink_s_b:
                                    for aw in caller_ast_writes:
                                        if aw["end_b"] <= sink_s_b or aw["start_b"] >= sink_stmt_e_b:
                                            continue
                                        if aw["kind"] == "member":
                                            wbp = aw["base_path"]
                                            wfld = aw["field"]
                                            ov_flds = aw.get("overlap_fields")
                                            if ov_flds is None:
                                                # Unknown FieldDecl ID: fail closed on whole owner
                                                if wbp in owner_ms_set:
                                                    invalidated_all_owners.add(wbp)
                                                if any(bp == wbp for bp, _ in owner_rst_set):
                                                    reset_overwritten = True
                                            else:
                                                for ovf in ov_flds:
                                                    if wbp in owner_ms_set:
                                                        pair = [wbp, ovf]
                                                        if pair not in invalidated_fields:
                                                            invalidated_fields.append(pair)
                                                    if (wbp, ovf) in owner_rst_set:
                                                        reset_overwritten = True
                                        else:
                                            invalidated_all_owners |= owner_ms_set
                                            if owner_resets:
                                                reset_overwritten = True
                                # Belt-and-suspenders parenthesized text fallback alongside AST writes
                                for bp in sorted(owner_ms_set):
                                    bp_lv = _path_lvalue_regex(bp)
                                    for m_ow in re.finditer(
                                        rf"{bp_lv}\s*->\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\))*\s*(?:(?:[+\-*/%&|^]|<<|>>)?=(?!=)|(?:\+\+|--))",
                                        sink_stmt,
                                    ):
                                        pair = [bp, m_ow.group(1)]
                                        if pair not in invalidated_fields:
                                            invalidated_fields.append(pair)
                                    for m_ow2 in re.finditer(
                                        rf"(?:\+\+|--)\s*(?:\(\s*)*{bp_lv}\s*->\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\))*\b",
                                        sink_stmt,
                                    ):
                                        pair = [bp, m_ow2.group(1)]
                                        if pair not in invalidated_fields:
                                            invalidated_fields.append(pair)
                                traits["proven_field_resets"] = owner_resets
                                traits["proven_memset_whole_paths"] = sorted(owner_ms_set)
                                traits["invalidated_fields"] = invalidated_fields
                                traits["invalidated_all_owners"] = sorted(invalidated_all_owners)
                                if reset_overwritten or any(
                                    re.search(
                                        rf"{_path_lvalue_regex(bp)}\s*->\s*{re.escape(rfld)}(?:\s*\))*\s*(?:(?:[+\-*/%&|^]|<<|>>)?=(?!=)|(?:\+\+|--))"
                                        rf"|(?:\+\+|--)\s*(?:\(\s*)*{_path_lvalue_regex(bp)}\s*->\s*{re.escape(rfld)}(?:\s*\))*\b",
                                        sink_stmt,
                                    )
                                    for bp, rfld in owner_resets
                                ):
                                    verdict["guard_proven"] = False
                                    verdict["status"] = "GUARD_BYPASSED_NOOP_HELPER"
                                    verdict["guarded_paths"] = []
                            if verdict.get("guard_proven") and verdict["guarded_paths"]:
                                sinks_guarded.add(sink_key)
                            else:
                                verdict["guard_proven"] = False
                                verdict["status"] = "GUARD_BYPASSED_NOOP_HELPER"
                        else:
                            verdict["guarded_paths"] = []
                        dominating_helpers.append(verdict)

    all_sinks_proven = bool(sinks_found) and (sinks_found == sinks_guarded)
    verified_claim_formulas: dict[tuple[str, str], tuple[str, list[tuple[str, str, str]], set[str]]] = {}
    verified_claim_asts: set[tuple[str, str]] = set()
    incomplete_probe_claims: set[str] = set()
    if all_sinks_proven and ast_compile_ok and sanitized and neg_needles:
        guarded_paths_by_sink: dict[str, set[str]] = {}
        helper_calls_by_sink: dict[str, list[tuple[int, str, int | None, int | None]]] = {}
        for h_idx_d, h in enumerate(dominating_helpers):
            h["_dom_idx"] = h_idx_d
            if h.get("guard_proven") and h.get("sink"):
                sk_h = str(h["sink"])
                guarded_paths_by_sink.setdefault(sk_h, set()).update(
                    _norm_pred_atom_side(gp) for gp in (h.get("guarded_paths") or [])
                )
                if h.get("helper"):
                    cspan = h.get("call_orig_span")
                    cs_b = int(cspan[0]) if (isinstance(cspan, list) and len(cspan) == 2) else None
                    ce_b = int(cspan[1]) if (isinstance(cspan, list) and len(cspan) == 2) else None
                    helper_calls_by_sink.setdefault(sk_h, []).append((h_idx_d, str(h["helper"]), cs_b, ce_b))
        verified_claim_formulas, verified_claim_asts, incomplete_probe_claims = _probe_clang_sink_claim_consts(
            sanitized,
            san_orig_spans,
            orig_spans,
            lang,
            sink_meta,
            guarded_paths_by_sink,
            helper_calls_by_sink,
            neg_needles,
        )
    unresolved = [h for h in dominating_helpers if h.get("status") == "UNRESOLVED_HELPER_GUARD"]
    bypassed = [h for h in dominating_helpers if h.get("status") == "GUARD_BYPASSED_NOOP_HELPER"]

    if all_sinks_proven:
        summary_status = "GUARD_PROVEN_BY_INLINED_HELPER"
    elif bypassed:
        summary_status = "GUARD_BYPASSED_NOOP_HELPER"
    elif unresolved:
        summary_status = "UNRESOLVED_HELPER_GUARD"
    else:
        summary_status = "NO_DOMINATING_HELPER"

    return {
        "ast_backend": ast_backend,
        "defined_functions": sorted(funcs.keys()),
        "interprocedural_status": summary_status,
        "guard_proven": all_sinks_proven,
        "sinks_found": sorted(sinks_found),
        "sinks_guarded": sorted(sinks_guarded),
        "dominating_helpers": dominating_helpers,
        "verified_claim_formulas": verified_claim_formulas,
        "verified_claim_asts": verified_claim_asts,
        "incomplete_probe_claims": incomplete_probe_claims,
        "ast_compile_ok": ast_compile_ok,
        "has_macro_defs": bool(sanitized and re.search(r"^\s*(?:#|%:)\s*define\b", sanitized, re.MULTILINE)),
        "lang": lang,
    }


# ---------------------------------------------------------------------------
# Engine B: Verilog / SystemVerilog Preprocessor, Constant Fold & Precedence
# ---------------------------------------------------------------------------

MAX_VERILOG_MACRO_VISITS = 4096


def _iter_verilog_macro_refs_outside_strings(
    text: str,
    mask_text: str | None = None,
    *,
    in_str: bool = False,
) -> tuple[list[tuple[int, int, str]], bool]:
    """Find `` `NAME `` macro invocations strictly outside Verilog string literals and comments,
    carrying quote state across backslash-continued multiline strings (`\\\n` / `\\\r\n`) (R16-M9/R17-M9)."""
    refs: list[tuple[int, int, str]] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if not in_str and mask_text is not None and i < len(mask_text) and mask_text[i] == " " and ch != " ":
            i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n":
                    i += 3
                    continue
                i += 2
                continue
            if ch == "\n":
                # Unescaped newline terminates a Verilog string literal
                in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "\\":
            # R24-M9: IEEE 1800 §5.6.1 whitespace-terminated escaped identifier (`\foo`Z `) — never expand macros inside!
            i += 1
            while i < n and text[i] not in (" ", "\t", "\r", "\n"):
                i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if mask_text is None and ch == "/" and i + 1 < n:
            if text[i + 1] == "/":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if text[i + 1] == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i = min(n, i + 2)
                continue
        if ch == "`" and i + 1 < n and (text[i + 1].isalpha() or text[i + 1] == "_"):
            j = i + 2
            while j < n and (text[j].isalnum() or text[j] in ("_", "$")):
                j += 1
            refs.append((i, j, text[i + 1 : j]))
            i = j
            continue
        i += 1
    return refs, in_str


def _verilog_has_token_paste_outside_strings(text: str, mask_text: str | None = None, *, in_str: bool = False) -> bool:
    """Return True iff double-backtick token concatenation `` `` `` appears outside strings, escaped identifiers, and comments (R18-M13/R24-M9)."""
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if not in_str and mask_text is not None and i < len(mask_text) and mask_text[i] == " " and ch != " ":
            i += 1
            continue
        if in_str:
            if ch == "\\" and i + 1 < n:
                if text[i + 1] == "\r" and i + 2 < n and text[i + 2] == "\n":
                    i += 3
                    continue
                i += 2
                continue
            if ch == "\n" or ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "\\":
            i += 1
            while i < n and text[i] not in (" ", "\t", "\r", "\n"):
                i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if mask_text is None and ch == "/" and i + 1 < n:
            if text[i + 1] == "/":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if text[i + 1] == "*":
                i += 2
                while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                    i += 1
                i = min(n, i + 2)
                continue
        if ch == "`" and i + 1 < n and text[i + 1] == "`":
            return True
        i += 1
    return False


_VERILOG_PREDEFINED_DEFINED = frozenset({"__FILE__", "__LINE__"})
_VERILOG_UNKNOWN_TOOLCHAIN_LOWER = frozenset(
    {
        "verilator", "synthesis", "simulation", "icarus", "iverilog",
        "vcs", "xcelium", "questa", "modelsim", "model_tech",
        "xilinx", "altera", "quartus", "vivado", "yosys",
        "formal", "lint_off", "sv_cov_start", "assert_on", "coverage_on",
        "vams_enable", "synopsys", "cadence", "mentor", "aldec", "riviera",
    }
)
_VERILOG_DIR_KW_RE = re.compile(
    r"`(?:include(?=[ \t\"<])|(?:ifdef|ifndef|elsif|else|endif|define|undef|undefineall|"
    r"resetall|timescale|default_nettype|celldefine|endcelldefine|unconnected_drive|"
    r"nounconnected_drive|pragma|line|begin_keywords|end_keywords|"
    r"default_decay_time|default_trireg_strength|delay_mode_distributed|"
    r"delay_mode_path|delay_mode_unit|delay_mode_zero|protect|endprotect)(?![A-Za-z0-9_$]))"
)
_VERILOG_NOARG_DIRS = frozenset(
    {
        "resetall", "celldefine", "endcelldefine", "nounconnected_drive",
        "end_keywords", "delay_mode_distributed", "delay_mode_path",
        "delay_mode_unit", "delay_mode_zero", "endprotect",
    }
)
_VERILOG_ARG_DIR_PATTERNS: dict[str, re.Pattern[str]] = {
    "default_nettype": re.compile(r"[ \t]+[A-Za-z_][A-Za-z0-9_]*"),
    "unconnected_drive": re.compile(r"[ \t]+(?:pull0|pull1|[A-Za-z_][A-Za-z0-9_]*)"),
    "begin_keywords": re.compile(r'[ \t]+"[^"\r\n]*"'),
    "timescale": re.compile(r"[ \t]+[0-9]+[ \t]*[A-Za-z]+[ \t]*/[ \t]*[0-9]+[ \t]*[A-Za-z]+"),
    "line": re.compile(r'[ \t]+[0-9]+[ \t]+"[^"\r\n]*"[ \t]+[0-9]+'),
    "default_decay_time": re.compile(r"[ \t]+(?:infinite|[0-9]+(?:\.[0-9]+)?)"),
    "default_trireg_strength": re.compile(r"[ \t]+[0-9]+"),
}
_VERILOG_IGNORED_LINE_DIRS = _VERILOG_NOARG_DIRS | frozenset(_VERILOG_ARG_DIR_PATTERNS.keys()) | frozenset({"pragma", "protect"})


def _split_verilog_line_segments(
    raw_line: str,
    mask_line: str,
    line_byte_start: int,
    in_str_start: bool,
) -> list[tuple[bool, str, str, int]]:
    """Split a physical Verilog line into alternating `(is_directive, raw_seg, mask_seg, seg_byte_start)`
    pieces so compiler directives appearing AFTER source tokens on the same line (e.g.
    `module m; `define X MARKER` or `module m; `ifdef A wire x; `endif`) are recognized at their exact
    byte offset without treating directive text as active source (R20-M9)."""
    out: list[tuple[bool, str, str, int]] = []
    n = len(raw_line)
    c2b = [0] * (n + 1)
    acc = line_byte_start
    for idx_c, ch in enumerate(raw_line):
        c2b[idx_c] = acc
        acc += len(ch.encode("utf-8"))
    c2b[n] = acc

    pos = 0
    in_s = in_str_start
    while pos < n:
        # Find next directive outside strings and comments
        i = pos
        dir_at = -1
        dir_m = None
        while i < n:
            ch = raw_line[i]
            if not in_s and i < len(mask_line) and mask_line[i] == " " and ch != " ":
                i += 1
                continue
            if in_s:
                if ch == "\\" and i + 1 < n:
                    if raw_line[i + 1] == "\r" and i + 2 < n and raw_line[i + 2] == "\n":
                        i += 3
                        continue
                    i += 2
                    continue
                if ch == "\n" or ch == '"':
                    in_s = False
                i += 1
                continue
            if ch == "\\":
                # R24-M9: Skip whitespace-terminated escaped identifier (`\foo`ifdef `) outside strings!
                i += 1
                while i < n and raw_line[i] not in (" ", "\t", "\r", "\n"):
                    i += 1
                continue
            if ch == '"':
                in_s = True
                i += 1
                continue
            if ch == "`":
                m = _VERILOG_DIR_KW_RE.match(mask_line, i)
                if m is not None:
                    dir_at = i
                    dir_m = m
                    break
            i += 1
        if dir_at < 0 or dir_m is None:
            out.append((False, raw_line[pos:], mask_line[pos:], c2b[pos]))
            break
        if dir_at > pos:
            if mask_line[pos:dir_at].strip():
                out.append((False, raw_line[pos:dir_at], mask_line[pos:dir_at], c2b[pos]))
            else:
                # Leading whitespace before directive stays attached to directive
                dir_at = pos
        kw = dir_m.group(0)[1:]  # strip leading backtick
        if kw == "define":
            # `define consumes the remainder of the physical line (including trailing newline)
            out.append((True, raw_line[dir_at:], mask_line[dir_at:], c2b[dir_at]))
            break
        if kw in ("else", "endif", "undefineall") or kw in _VERILOG_NOARG_DIRS:
            # R22-M9: No-argument directives consume ONLY the directive keyword, preserving same-line source!
            end_d = dir_m.end()
            if not mask_line[end_d:].strip():
                end_d = n
            out.append((True, raw_line[dir_at:end_d], mask_line[dir_at:end_d], c2b[dir_at]))
            pos = end_d
            continue
        if kw in _VERILOG_ARG_DIR_PATTERNS:
            # R22-M9 / R24-M7: Literal operands consume ONLY their IEEE 1800 operands; macro-valued
            # operands (starting with `` ` ``) pass the remainder of the line to `_preprocess_verilog_with_meta`
            # so object-like macro bodies (`wire module kept; endmodule`) expand BEFORE operand splitting
            # and function-like macro operands (`NET(DISCARD)`) blank their argument list!
            rest_after = mask_line[dir_m.end() :]
            m_op = _VERILOG_ARG_DIR_PATTERNS[kw].match(rest_after)
            if m_op is not None and "`" not in rest_after[: m_op.end()]:
                end_d = dir_m.end() + m_op.end()
                if not mask_line[end_d:].strip():
                    end_d = n
                out.append((True, raw_line[dir_at:end_d], mask_line[dir_at:end_d], c2b[dir_at]))
                pos = end_d
                continue
            out.append((True, raw_line[dir_at:], mask_line[dir_at:], c2b[dir_at]))
            break
        if kw in _VERILOG_IGNORED_LINE_DIRS:
            # Line-rest directives (`pragma, `protect)
            out.append((True, raw_line[dir_at:], mask_line[dir_at:], c2b[dir_at]))
            break
        if kw in ("ifdef", "ifndef", "elsif", "undef"):
            # R24-M11: Match ONLY a clean bare identifier; unsupported SystemVerilog conditional expressions
            # like `` `ifdef (A || ON) `` consume the rest of the line so the condition is refused as uncertain!
            m_arg = re.match(r"[ \t]+[A-Za-z_][A-Za-z0-9_$]*(?=$|[ \t\r\n])", mask_line[dir_m.end() :])
            if m_arg is not None:
                end_d = dir_m.end() + m_arg.end()
                if not mask_line[end_d:].strip():
                    end_d = n
                out.append((True, raw_line[dir_at:end_d], mask_line[dir_at:end_d], c2b[dir_at]))
                pos = end_d
                continue
            out.append((True, raw_line[dir_at:], mask_line[dir_at:], c2b[dir_at]))
            break
        if kw == "include":
            m_inc = re.match(r'[ \t]*(?:"[^"\r\n]*"|<[^>\r\n]*>)', mask_line[dir_m.end() :])
            end_d = dir_m.end() + (m_inc.end() if m_inc else len(mask_line) - dir_m.end())
            if not mask_line[end_d:].strip():
                end_d = n
            out.append((True, raw_line[dir_at:end_d], mask_line[dir_at:end_d], c2b[dir_at]))
            pos = end_d
            continue
        out.append((True, raw_line[dir_at:], mask_line[dir_at:], c2b[dir_at]))
        break
    return out


def _preprocess_verilog_with_meta(source: str) -> tuple[str, list[tuple[int, int]], list[str], list[tuple[int, int]]]:
    """UTF-8 byte- and work-budgeted Verilog/SystemVerilog preprocessor preserving exact original-source
    byte spans, mid-line directives & `undefineall` (R20-M9/R21-M9), IEEE 1800-2012 predefined macros &
    case-insensitive toolchain-macro uncertainty (R20-M10/R21-M10), macro taint persistence past `endif`
    (R21-M8), comment/newline-separated function-like macro argument blanking (R20-M8/R21-M7), multiline
    strings (R17-M9), multiline macro continuations (R19-M18), and range-scoped uncertainty (R19-M17/L2)."""
    masked = _mask_verilog_comments_only(source)
    macros: dict[str, str] = {}
    defined_macros: set[str] = set(_VERILOG_PREDEFINED_DEFINED)
    user_touched_macros: set[str] = set()
    func_like_macros: set[str] = set()
    maybe_func_like_macros: set[str] = set()
    directive_capable_macros: set[str] = set()
    poisoned_macros: set[str] = set()
    uncertain_defined_macros: set[str] = set()
    # stack entry: (parent_on, branch_on, taken, branch_uncertain, branch_start_byte, definitely_dead, def_taken)
    stack: list[tuple[bool, bool, bool, bool, int, bool, bool]] = []
    out_parts: list[str] = []
    orig_spans: list[tuple[int, int]] = []
    total_bytes = 0
    work_visits = 0
    incomplete_reasons: set[str] = set()
    first_active_include_byte: int | None = None
    first_state_unknown_byte: int | None = None
    uncertain_positive_ranges: list[tuple[int, int]] = []
    in_str_state = False
    unc_in_str_by_depth: dict[int, bool] = {}
    in_multiline_define = False
    skip_func_paren_depth = 0
    skip_func_in_str = False
    skip_func_start_byte = -1
    pending_func_macro_open: int | None = None
    orig_byte_cursor = 0
    src_total_bytes = len(source.encode("utf-8"))

    def is_active() -> bool:
        return all(item[1] for item in stack)

    def in_uncertain_branch() -> bool:
        return any(item[3] for item in stack)

    def in_definitely_dead_branch() -> bool:
        return any(item[5] for item in stack)

    def _note_state_unknown(byte_pos: int) -> None:
        nonlocal first_state_unknown_byte
        if first_state_unknown_byte is None or byte_pos < first_state_unknown_byte:
            first_state_unknown_byte = byte_pos

    def _is_unknown_predefined_macro(name: str) -> bool:
        # R22-M11: Fail closed on ANY macro never explicitly `define'd or `undef'd in this file
        # (other than IEEE 1800 `__FILE__`/`__LINE__`), since simulators/compilers predefine
        # tool-specific macros (`verilator3`, `SV_COV_*`, `__ICARUS__`, etc.) or `-D` flags!
        if not name:
            return True
        if name in uncertain_defined_macros:
            return True
        if name in user_touched_macros or name in _VERILOG_PREDEFINED_DEFINED:
            return False
        return True

    def _expand_verilog_val(val_txt: str, depth: int, seen: frozenset[str]) -> tuple[str, bool, bool, bool]:
        """Expand object-like Verilog macro body returning
        `(expanded_text, had_unexpandable_or_poisoned, tail_is_func_like, may_mutate_state)`
        so wrapper/alias macros, depth-limited chains (R23-M7/R24-M6), multiline aliases (R24-M8),
        and external/directive-capable macros (R24-M10) are all handled uniformly."""
        nonlocal work_visits
        work_visits += 1
        if work_visits > MAX_VERILOG_MACRO_VISITS:
            raise SemanticError(
                f"SEMANTIC_E_BUDGET: Verilog macro expansion work budget exceeded ({MAX_VERILOG_MACRO_VISITS} visits)"
            )
        if "`" not in val_txt:
            return val_txt, False, False, False
        refs, _ = _iter_verilog_macro_refs_outside_strings(val_txt)
        if not refs:
            return val_txt, False, False, False
        if depth >= 32:
            # R24-M6: ALWAYS record incompleteness at the depth boundary (even when leaf is external!)
            incomplete_reasons.add("verilog_macro_depth_limit")
            return val_txt, True, True, True
        out_s: list[str] = []
        cur_p = 0
        acc_b = 0
        poisoned_hit = False
        tail_func = False
        state_mut = False
        last_r_idx = len(refs) - 1
        val_masked = _mask_verilog_comments_only(val_txt)
        for r_idx, (r_start, r_end, rn) in enumerate(refs):
            is_tail = (r_idx == last_r_idx) and (not val_masked[r_end:].strip())
            if rn not in macros:
                is_ext = (rn not in user_touched_macros) and (rn not in _VERILOG_PREDEFINED_DEFINED)
                if rn in defined_macros or rn in poisoned_macros:
                    incomplete_reasons.add("verilog_unexpandable_defined_macro")
                else:
                    incomplete_reasons.add("verilog_undefined_or_external_macro_ref")
                poisoned_hit = True
                if is_ext or rn in directive_capable_macros or rn in uncertain_defined_macros:
                    state_mut = True
                if is_tail and (
                    rn in func_like_macros
                    or rn in maybe_func_like_macros
                    or rn in uncertain_defined_macros
                    or is_ext
                ):
                    tail_func = True
                continue
            if rn in seen:
                incomplete_reasons.add("verilog_macro_cycle")
                poisoned_hit = True
                state_mut = True
                if is_tail:
                    tail_func = True
                continue
            if r_start > cur_p:
                chunk = val_txt[cur_p:r_start]
                acc_b += len(chunk.encode("utf-8"))
                out_s.append(chunk)
            sub, sub_pois, sub_tail_func, sub_state_mut = _expand_verilog_val(macros[rn], depth + 1, seen | {rn})
            if sub_pois:
                poisoned_hit = True
            if sub_state_mut:
                state_mut = True
            if is_tail and sub_tail_func:
                tail_func = True
            acc_b += len(sub.encode("utf-8"))
            if acc_b > MAX_PREPROC_OUTPUT_BYTES:
                raise SemanticError(
                    f"SEMANTIC_E_BUDGET: Verilog nested macro expansion exceeds {MAX_PREPROC_OUTPUT_BYTES} bytes"
                )
            out_s.append(sub)
            cur_p = r_end
        if poisoned_hit:
            return "", True, tail_func, state_mut
        if cur_p == 0:
            return val_txt, False, False, state_mut
        if cur_p < len(val_txt):
            out_s.append(val_txt[cur_p:])
        return "".join(out_s), False, tail_func, state_mut

    _VERILOG_STATE_DIR_KWS = frozenset({
        "define", "undef", "undefineall", "ifdef", "ifndef", "elsif", "else", "endif", "include", "resetall",
    })

    def _verilog_text_may_change_state(txt_raw: str, txt_mask: str, *, in_str: bool = False) -> bool:
        """Return True ONLY when `txt_raw` (outside strings/comments/escaped-idents, respecting
        entry `in_str` state across continued strings, R26-M8) invokes a Verilog state-changing
        directive OR a macro that is external, poisoned, uncertain, directive-capable, func-like,
        or expands to a state-mutating body — while treating known-harmless local constant macros
        like `` `SAFE `` (`1`) as non-state-changing (R26-L1)!"""
        if "`" not in txt_raw:
            return False
        refs_s, _ = _iter_verilog_macro_refs_outside_strings(txt_raw, txt_mask, in_str=in_str)
        for _, _, rn in refs_s:
            if rn in _VERILOG_STATE_DIR_KWS:
                return True
            if rn in macros:
                _, r_pois, _, r_smut = _expand_verilog_val(macros[rn], 1, frozenset({rn}))
                if r_pois or r_smut:
                    return True
                continue
            is_ext_r = (rn not in user_touched_macros) and (rn not in _VERILOG_PREDEFINED_DEFINED)
            if (
                is_ext_r
                or rn in directive_capable_macros
                or rn in uncertain_defined_macros
                or rn in poisoned_macros
                or rn in func_like_macros
                or rn in maybe_func_like_macros
            ):
                return True
        return False

    def _emit_segment(text: str, spans: list[tuple[int, int]]) -> None:
        nonlocal total_bytes
        seg_bytes = len(text.encode("utf-8"))
        if total_bytes + seg_bytes > MAX_VERILOG_EXPANDED_BYTES:
            raise SemanticError(
                f"SEMANTIC_E_BUDGET: Verilog preprocessed output exceeded {MAX_VERILOG_EXPANDED_BYTES} bytes"
            )
        total_bytes += seg_bytes
        out_parts.append(text)
        orig_spans.extend(spans)

    def _emit_blank_span(raw_seg: str, seg_byte_start: int) -> None:
        has_nl = raw_seg.endswith("\n")
        body = raw_seg[:-1] if has_nl else raw_seg
        body_bytes = len(body.encode("utf-8"))
        blank = (" " * body_bytes) + ("\n" if has_nl else "")
        spans = [(seg_byte_start + k, seg_byte_start + k + 1) for k in range(body_bytes)]
        if has_nl:
            spans.append((seg_byte_start + body_bytes, seg_byte_start + body_bytes + 1))
        _emit_segment(blank, spans)

    raw_lines = _split_lines_lf(source)
    mask_lines = _split_lines_lf(masked)
    if len(raw_lines) != len(mask_lines) or len(source) != len(masked):
        raise SemanticError("SEMANTIC_E_VERILOG: comment masker line/length desync (SEC-P18-H2)")
    for raw_line, mask_line in zip(raw_lines, mask_lines):
        line_byte_start = orig_byte_cursor
        line_byte_len = len(raw_line.encode("utf-8"))
        orig_byte_cursor += line_byte_len

        # R19-M18: Consume & blank ALL physical continuation lines of a multiline `` `define ``!
        if in_multiline_define:
            in_multiline_define = raw_line.rstrip("\r\n").endswith("\\")
            _emit_blank_span(raw_line, line_byte_start)
            continue

        # R21-M7: Handle newline / comment between poisoned function-like macro name and its `(` argument list!
        if pending_func_macro_open is not None:
            cp = 0
            while cp < len(mask_line) and mask_line[cp].isspace():
                cp += 1
            if cp == len(mask_line):
                _emit_blank_span(raw_line, line_byte_start)
                continue
            if raw_line[cp] == "(":
                skip_func_start_byte = pending_func_macro_open
                pending_func_macro_open = None
                skip_func_paren_depth = 1
                if cp > 0:
                    pre_b = len(raw_line[:cp].encode("utf-8"))
                    _emit_blank_span(raw_line[:cp], line_byte_start)
                    raw_line = raw_line[cp:]
                    mask_line = mask_line[cp:]
                    line_byte_start += pre_b
                # Advance past opening `(` itself
                _emit_blank_span(raw_line[:1], line_byte_start)
                raw_line = raw_line[1:]
                mask_line = mask_line[1:]
                line_byte_start += 1
                if not raw_line:
                    continue
            else:
                pending_func_macro_open = None

        # R20-M8 / R21-M7 / R22-M8 / R26-M8: Consume & blank remaining chars/lines of a poisoned function-like
        # macro call `(...)`, persisting quote state (`skip_func_in_str`) across backslash-continued strings!
        if skip_func_paren_depth > 0:
            prev_skip_in_str = skip_func_in_str
            c_idx = 0
            while c_idx < len(raw_line) and skip_func_paren_depth > 0:
                ch_s = raw_line[c_idx]
                if not skip_func_in_str and c_idx < len(mask_line) and mask_line[c_idx] == " " and ch_s != " ":
                    c_idx += 1
                    continue
                if skip_func_in_str:
                    if ch_s == "\\" and c_idx + 1 < len(raw_line):
                        if raw_line[c_idx + 1] == "\r" and c_idx + 2 < len(raw_line) and raw_line[c_idx + 2] == "\n":
                            c_idx += 3
                            continue
                        c_idx += 2
                        continue
                    if ch_s in ('"', "\n"):
                        skip_func_in_str = False
                elif ch_s == "\\":
                    c_idx += 1
                    while c_idx < len(raw_line) and raw_line[c_idx] not in (" ", "\t", "\r", "\n"):
                        c_idx += 1
                    continue
                elif ch_s == '"':
                    skip_func_in_str = True
                elif ch_s == "(":
                    skip_func_paren_depth += 1
                elif ch_s == ")":
                    skip_func_paren_depth -= 1
                c_idx += 1
            blank_end_b = line_byte_start + len(raw_line[:c_idx].encode("utf-8"))
            # R25-M10 / R26-M8 / R26-L1: Preserve entry `prev_skip_in_str` when scanning continued-string args,
            # and taint subsequent state ONLY for potentially state-changing macro/directive refs (not `SAFE=1`)!
            if _verilog_text_may_change_state(raw_line[:c_idx], mask_line[:c_idx], in_str=prev_skip_in_str):
                _note_state_unknown(skip_func_start_byte if skip_func_start_byte >= 0 else line_byte_start)
            _emit_blank_span(raw_line[:c_idx], line_byte_start)
            if skip_func_paren_depth == 0:
                skip_func_in_str = False
                # R23-M8: We just closed a balanced `)` outside quotes; clear stale `in_str_state` from prior line!
                in_str_state = False
                uncertain_positive_ranges.append((skip_func_start_byte, blank_end_b))
                skip_func_start_byte = -1
                if c_idx >= len(raw_line):
                    continue
                raw_line = raw_line[c_idx:]
                mask_line = mask_line[c_idx:]
                line_byte_start = blank_end_b
            else:
                continue

        # Queue of `(is_dir_seg, seg_raw, seg_mask, seg_byte_start, override_span)` so macro-expanded
        # directive remainders re-enter full preprocessing while literal suffixes preserve exact spans (R25-M7/M8)!
        # R27-M7: In unselected possibly-active uncertain arms, preserve continued-string state per depth!
        eff_line_in_str = (
            unc_in_str_by_depth.get(len(stack), False)
            if (not is_active() and in_uncertain_branch() and not in_definitely_dead_branch())
            else in_str_state
        )
        seg_queue: list[tuple[bool, str, str, int, tuple[int, int] | None]] = [
            (is_d, sr, sm, sb, None)
            for is_d, sr, sm, sb in _split_verilog_line_segments(raw_line, mask_line, line_byte_start, eff_line_in_str)
        ]
        q_idx = 0
        while q_idx < len(seg_queue):
            is_dir_seg, seg_raw, seg_mask, seg_byte_start, seg_override_span = seg_queue[q_idx]
            q_idx += 1
            seg_byte_end = seg_override_span[1] if seg_override_span is not None else (seg_byte_start + len(seg_raw.encode("utf-8")))
            if is_dir_seg:
                s = seg_mask.strip()
                m_inc_nowsp = re.match(r'^`include(?=["<])(.*)$', s)
                # R25-M11: Use `\s*(.*)` (not `\s+`) so whitespace-free conditionals like `` `elsif(B || A) `` are parsed!
                m_dir = None if m_inc_nowsp is not None else re.match(
                    r"^`(ifdef|ifndef|elsif|else|endif|define|undef|undefineall|include|"
                    r"resetall|timescale|default_nettype|celldefine|endcelldefine|unconnected_drive|"
                    r"nounconnected_drive|pragma|line|begin_keywords|end_keywords|"
                    r"default_decay_time|default_trireg_strength|delay_mode_distributed|"
                    r"delay_mode_path|delay_mode_unit|delay_mode_zero|protect|endprotect)"
                    r"(?![A-Za-z0-9_$])(?:\s*(.*))?$",
                    s,
                )
                if m_inc_nowsp is not None:
                    if not in_definitely_dead_branch() and (is_active() or in_uncertain_branch()):
                        incomplete_reasons.add("verilog_include_directive")
                        if first_active_include_byte is None:
                            first_active_include_byte = seg_byte_start
                    _emit_blank_span(seg_raw, seg_byte_start)
                    continue
                if m_dir:
                    dkw = m_dir.group(1)
                    drest = (m_dir.group(2) or "").strip()
                    if dkw in _VERILOG_IGNORED_LINE_DIRS:
                        # R23-M9 / R24-M7 / R25-M7..M8 / R26-M9..M11: Handle macro-valued operands cleanly,
                        # preserving exact macro invocation span for expanded remainders (R26-M11), tracking
                        # state-changing operands in uncertain arms (R26-M9), and propagating suffixes after
                        # unexpanded function-like directive operands (R26-M10)!
                        kw_m_pos = seg_mask.find("`" + dkw)
                        after_dkw_pos = (kw_m_pos + 1 + len(dkw)) if kw_m_pos >= 0 else 0
                        if dkw in _VERILOG_ARG_DIR_PATTERNS and not in_definitely_dead_branch() and (is_active() or in_uncertain_branch()):
                            m_chk = _VERILOG_ARG_DIR_PATTERNS[dkw].fullmatch(" " + drest) if (drest and "`" not in drest) else None
                            if m_chk is None:
                                m_mac = re.match(r"^`([A-Za-z_][A-Za-z0-9_$]*)", drest)
                                handled_clean_macro_dir = False
                                if is_active() and not in_uncertain_branch() and m_mac is not None:
                                    m_nm_d = m_mac.group(1)
                                    tail_after_m = drest[m_mac.end() :]
                                    mac_pos_in_seg = seg_mask.find("`" + m_nm_d, after_dkw_pos)
                                    raw_tail_char_off = (mac_pos_in_seg + 1 + len(m_nm_d)) if mac_pos_in_seg >= 0 else len(seg_raw)
                                    mac_b_start = seg_byte_start + len(seg_raw[:mac_pos_in_seg].encode("utf-8")) if mac_pos_in_seg >= 0 else seg_byte_start
                                    mac_b_end = seg_byte_start + len(seg_raw[:raw_tail_char_off].encode("utf-8")) if mac_pos_in_seg >= 0 else seg_byte_end
                                    inv_ov_span = seg_override_span if seg_override_span is not None else (mac_b_start, mac_b_end)
                                    if m_nm_d in macros:
                                        exp_v, h_pois, t_func, s_mut = _expand_verilog_val(macros[m_nm_d], 1, frozenset({m_nm_d}))
                                        if not h_pois:
                                            raw_tail = seg_raw[raw_tail_char_off:]
                                            mask_tail = seg_mask[raw_tail_char_off:]
                                            tail_b_start = mac_b_end
                                            combined_rest = exp_v + mask_tail
                                            m_exp = _VERILOG_ARG_DIR_PATTERNS[dkw].match(" " + combined_rest)
                                            if m_exp is not None:
                                                consumed_chars = m_exp.end() - 1
                                                injected_segs: list[tuple[bool, str, str, int, tuple[int, int] | None]] = []
                                                if consumed_chars < len(exp_v):
                                                    # R26-M11: Synthesized remainder from `exp_v` maps to the EXACT
                                                    # invocation span of `` `NET `` (`inv_ov_span`), NOT the whole directive!
                                                    exp_rem = exp_v[consumed_chars:]
                                                    exp_rem_mask = _mask_verilog_comments_only(exp_rem)
                                                    for d2, r2, m2, _ in _split_verilog_line_segments(exp_rem, exp_rem_mask, inv_ov_span[0], False):
                                                        injected_segs.append((d2, r2, m2, inv_ov_span[0], inv_ov_span))
                                                    if raw_tail.strip():
                                                        for d2, r2, m2, b2 in _split_verilog_line_segments(raw_tail, mask_tail, tail_b_start, False):
                                                            injected_segs.append((d2, r2, m2, b2, seg_override_span))
                                                    elif raw_tail.endswith("\n"):
                                                        injected_segs.append((False, "\n", "\n", tail_b_start + len(raw_tail[:-1].encode("utf-8")), seg_override_span))
                                                else:
                                                    cut_tail = consumed_chars - len(exp_v)
                                                    lit_rem_raw = raw_tail[cut_tail:]
                                                    lit_rem_mask = mask_tail[cut_tail:]
                                                    lit_b_start = tail_b_start + len(raw_tail[:cut_tail].encode("utf-8"))
                                                    if lit_rem_raw:
                                                        for d2, r2, m2, b2 in _split_verilog_line_segments(lit_rem_raw, lit_rem_mask, lit_b_start, False):
                                                            injected_segs.append((d2, r2, m2, b2, seg_override_span))
                                                if injected_segs:
                                                    seg_queue[q_idx:q_idx] = injected_segs
                                                else:
                                                    _emit_blank_span(seg_raw, seg_byte_start)
                                                handled_clean_macro_dir = True
                                        elif t_func:
                                            p_op = tail_after_m.lstrip(" \t")
                                            if p_op.startswith("("):
                                                idx_op = seg_raw.find("(", raw_tail_char_off)
                                                if idx_op >= 0:
                                                    dep = 1
                                                    pi = idx_op + 1
                                                    inq = False
                                                    while pi < len(seg_raw) and dep > 0:
                                                        cc = seg_raw[pi]
                                                        if not inq and pi < len(seg_mask) and seg_mask[pi] == " " and cc != " ":
                                                            pi += 1
                                                            continue
                                                        if inq:
                                                            if cc == "\\" and pi + 1 < len(seg_raw):
                                                                pi += 3 if (seg_raw[pi + 1] == "\r" and pi + 2 < len(seg_raw) and seg_raw[pi + 2] == "\n") else 2
                                                                continue
                                                            if cc in ('"', "\n"):
                                                                inq = False
                                                        elif cc == "\\":
                                                            pi += 1
                                                            while pi < len(seg_raw) and seg_raw[pi] not in (" ", "\t", "\r", "\n"):
                                                                pi += 1
                                                            continue
                                                        elif cc == '"':
                                                            inq = True
                                                        elif cc == "(":
                                                            dep += 1
                                                        elif cc == ")":
                                                            dep -= 1
                                                        pi += 1
                                                    if _verilog_text_may_change_state(seg_raw[idx_op:pi], seg_mask[idx_op:pi]):
                                                        _note_state_unknown(seg_byte_start)
                                                    if dep > 0:
                                                        skip_func_paren_depth = dep
                                                        skip_func_in_str = inq
                                                        skip_func_start_byte = seg_byte_start
                                                        in_str_state = False
                                                    elif pi < len(seg_raw) and _verilog_text_may_change_state(seg_raw[pi:], seg_mask[pi:]):
                                                        _note_state_unknown(seg_byte_start)
                                            if s_mut:
                                                _note_state_unknown(seg_byte_start)
                                    else:
                                        is_ext_d = (m_nm_d not in user_touched_macros) and (m_nm_d not in _VERILOG_PREDEFINED_DEFINED)
                                        if is_ext_d or m_nm_d in directive_capable_macros or m_nm_d in uncertain_defined_macros:
                                            _note_state_unknown(seg_byte_start)
                                        if m_nm_d in func_like_macros or m_nm_d in maybe_func_like_macros or is_ext_d:
                                            idx_op = seg_raw.find("(", raw_tail_char_off)
                                            if idx_op >= 0:
                                                dep = 1
                                                pi = idx_op + 1
                                                inq = False
                                                while pi < len(seg_raw) and dep > 0:
                                                    cc = seg_raw[pi]
                                                    if not inq and pi < len(seg_mask) and seg_mask[pi] == " " and cc != " ":
                                                        pi += 1
                                                        continue
                                                    if inq:
                                                        if cc == "\\" and pi + 1 < len(seg_raw):
                                                            pi += 3 if (seg_raw[pi + 1] == "\r" and pi + 2 < len(seg_raw) and seg_raw[pi + 2] == "\n") else 2
                                                            continue
                                                        if cc in ('"', "\n"):
                                                            inq = False
                                                    elif cc == "\\":
                                                        pi += 1
                                                        while pi < len(seg_raw) and seg_raw[pi] not in (" ", "\t", "\r", "\n"):
                                                            pi += 1
                                                        continue
                                                    elif cc == '"':
                                                        inq = True
                                                    elif cc == "(":
                                                        dep += 1
                                                    elif cc == ")":
                                                        dep -= 1
                                                    pi += 1
                                                if _verilog_text_may_change_state(seg_raw[idx_op:pi], seg_mask[idx_op:pi]):
                                                    _note_state_unknown(seg_byte_start)
                                                if dep > 0:
                                                    skip_func_paren_depth = dep
                                                    skip_func_in_str = inq
                                                    skip_func_start_byte = seg_byte_start
                                                    in_str_state = False
                                                elif pi < len(seg_raw) and _verilog_text_may_change_state(seg_raw[pi:], seg_mask[pi:]):
                                                    # R26-M10: Suffix after function-like directive operand (e.g. `` `KILL_ON ``)
                                                    # may mutate preprocessor state (`undef ON`) -> propagate uncertainty!
                                                    _note_state_unknown(seg_byte_start)
                                if handled_clean_macro_dir:
                                    continue
                                # R26-M9 / R26-M10: Scan any unhandled directive operand/suffix in active OR
                                # possibly-active uncertain arms for external or state-changing macro invocations!
                                if _verilog_text_may_change_state(seg_raw[after_dkw_pos:], seg_mask[after_dkw_pos:]):
                                    _note_state_unknown(seg_byte_start)
                                incomplete_reasons.add("verilog_unparsed_directive_operand")
                                uncertain_positive_ranges.append((seg_byte_start, seg_byte_end))
                        elif not in_definitely_dead_branch() and (is_active() or in_uncertain_branch()):
                            if _verilog_text_may_change_state(seg_raw[after_dkw_pos:], seg_mask[after_dkw_pos:]):
                                _note_state_unknown(seg_byte_start)
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if dkw in ("ifdef", "ifndef"):
                        neg = dkw == "ifndef"
                        parent_on = is_active()
                        if in_definitely_dead_branch() or (not parent_on and not in_uncertain_branch()):
                            stack.append((False, False, False, False, seg_byte_start, True, False))
                            unc_in_str_by_depth.pop(len(stack), None)
                            _emit_blank_span(seg_raw, seg_byte_start)
                            continue
                        valid_ident = bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$]*", drest))
                        if not valid_ident:
                            incomplete_reasons.add("verilog_unsupported_conditional_expr")
                            stack.append((parent_on, False, False, True, seg_byte_start, False, False))
                        elif _is_unknown_predefined_macro(drest):
                            incomplete_reasons.add("verilog_predefined_macro_uncertain")
                            cond = (drest not in defined_macros) if neg else (drest in defined_macros)
                            branch_on = parent_on and cond
                            stack.append((parent_on, branch_on, branch_on, True, seg_byte_start, False, False))
                        else:
                            cond = (drest not in defined_macros) if neg else (drest in defined_macros)
                            branch_on = parent_on and cond
                            stack.append((parent_on, branch_on, cond, False, seg_byte_start, not cond, cond))
                        unc_in_str_by_depth.pop(len(stack), None)
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if dkw == "elsif":
                        if not stack:
                            raise SemanticError("SEMANTIC_E_VERILOG: unmatched `elsif")
                        unc_in_str_by_depth.pop(len(stack), None)
                        parent_on, _, taken, prev_unc, br_start, _, def_taken = stack.pop()
                        if in_definitely_dead_branch() or (not parent_on and not in_uncertain_branch()):
                            stack.append((False, False, taken, False, br_start, True, def_taken))
                            _emit_blank_span(seg_raw, seg_byte_start)
                            continue
                        if def_taken:
                            # R23-L1 / R24-L2 / R25-L1: An earlier arm is GUARANTEED taken in all worlds ->
                            # this `elsif` is definitely dead (even if earlier uncertainty existed)!
                            stack.append((parent_on, False, True, prev_unc, br_start, True, True))
                            _emit_blank_span(seg_raw, seg_byte_start)
                            continue
                        valid_ident = bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$]*", drest))
                        if not valid_ident:
                            incomplete_reasons.add("verilog_unsupported_conditional_expr")
                            new_br_start = br_start if prev_unc else seg_byte_start
                            stack.append((parent_on, False, taken, True, new_br_start, False, False))
                        elif _is_unknown_predefined_macro(drest):
                            incomplete_reasons.add("verilog_predefined_macro_uncertain")
                            new_br_start = br_start if prev_unc else seg_byte_start
                            cond = (drest in defined_macros) and not taken
                            branch_on = parent_on and cond
                            stack.append((parent_on, branch_on, taken or branch_on, True, new_br_start, False, False))
                        else:
                            arm_true = drest in defined_macros
                            cond = arm_true and not taken
                            branch_on = parent_on and cond
                            arm_dead = not arm_true
                            # R25-L1: If `arm_true` is deterministically TRUE, then EITHER an earlier uncertain
                            # arm won OR this arm wins -> `new_def_taken = True` so any following `elsif`/`else` is dead!
                            stack.append((parent_on, branch_on, taken or arm_true, prev_unc, br_start, arm_dead, arm_true))
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if dkw == "else":
                        if not stack:
                            raise SemanticError("SEMANTIC_E_VERILOG: unmatched `else")
                        unc_in_str_by_depth.pop(len(stack), None)
                        parent_on, _, taken, prev_unc, br_start, _, def_taken = stack.pop()
                        if in_definitely_dead_branch() or (not parent_on and not in_uncertain_branch()):
                            stack.append((False, False, True, False, br_start, True, True))
                            _emit_blank_span(seg_raw, seg_byte_start)
                            continue
                        if def_taken:
                            # R25-L1: Earlier arm(s) tautologically cover all cases -> final `else` is definitely dead!
                            stack.append((parent_on, False, True, prev_unc, br_start, True, True))
                        else:
                            branch_on = parent_on and not taken
                            stack.append((parent_on, branch_on, True, prev_unc, br_start, False, True))
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if dkw == "endif":
                        if not stack:
                            raise SemanticError("SEMANTIC_E_VERILOG: unmatched `endif")
                        unc_in_str_by_depth.pop(len(stack), None)
                        _, _, _, prev_unc, br_start, _, _ = stack.pop()
                        if prev_unc:
                            uncertain_positive_ranges.append((br_start, seg_byte_end))
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    # R21-M8 / R24-L2: Poison macro mutations inside possibly-active uncertain branches ONLY —
                    # NEVER inside a deterministically dead descendant branch (e.g. `ifdef EXT -> `ifdef NEVER)!
                    if in_definitely_dead_branch():
                        if dkw == "define" and seg_raw.rstrip("\r\n").endswith("\\"):
                            in_multiline_define = True
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if in_uncertain_branch():
                        if dkw == "include":
                            incomplete_reasons.add("verilog_include_directive")
                            if first_active_include_byte is None:
                                first_active_include_byte = seg_byte_start
                        elif dkw == "define":
                            m_nm = re.match(r"^([A-Za-z_][A-Za-z0-9_$]*)", drest)
                            def_name = m_nm.group(1) if m_nm else ""
                            if seg_raw.rstrip("\r\n").endswith("\\"):
                                in_multiline_define = True
                            if def_name:
                                macros.pop(def_name, None)
                                poisoned_macros.add(def_name)
                                defined_macros.add(def_name)
                                uncertain_defined_macros.add(def_name)
                                user_touched_macros.add(def_name)
                                directive_capable_macros.add(def_name)
                                maybe_func_like_macros.add(def_name)
                                if re.match(r"^[A-Za-z_][A-Za-z0-9_$]*\(", drest):
                                    func_like_macros.add(def_name)
                        elif dkw == "undef":
                            parts = drest.split()
                            if parts:
                                un = parts[0]
                                macros.pop(un, None)
                                poisoned_macros.add(un)
                                defined_macros.add(un)
                                uncertain_defined_macros.add(un)
                                user_touched_macros.add(un)
                                directive_capable_macros.add(un)
                        elif dkw == "undefineall":
                            for mn in list(macros.keys()) + list(defined_macros - _VERILOG_PREDEFINED_DEFINED):
                                macros.pop(mn, None)
                                poisoned_macros.add(mn)
                                uncertain_defined_macros.add(mn)
                                directive_capable_macros.add(mn)
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if not is_active():
                        if dkw == "define" and seg_raw.rstrip("\r\n").endswith("\\"):
                            in_multiline_define = True
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if dkw == "include":
                        incomplete_reasons.add("verilog_include_directive")
                        if first_active_include_byte is None:
                            first_active_include_byte = seg_byte_start
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if dkw == "undefineall":
                        # R21-M9: Exact IEEE 1800-2012 §22.5.3 `undefineall` semantics — clears all user macros!
                        macros.clear()
                        defined_macros = set(_VERILOG_PREDEFINED_DEFINED)
                        poisoned_macros.clear()
                        func_like_macros.clear()
                        maybe_func_like_macros.clear()
                        directive_capable_macros.clear()
                        uncertain_defined_macros.clear()
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if dkw == "define":
                        m_nm = re.match(r"^([A-Za-z_][A-Za-z0-9_$]*)", drest)
                        def_name = m_nm.group(1) if m_nm else ""
                        if def_name:
                            defined_macros.add(def_name)
                            user_touched_macros.add(def_name)
                            uncertain_defined_macros.discard(def_name)
                        is_multiline_def = seg_raw.rstrip("\r\n").endswith("\\")
                        if is_multiline_def:
                            in_multiline_define = True
                        is_func_like_def = bool(re.match(r"^[A-Za-z_][A-Za-z0-9_$]*\(", drest))
                        if is_func_like_def and def_name:
                            func_like_macros.add(def_name)
                        elif def_name:
                            func_like_macros.discard(def_name)
                        m = None if (is_func_like_def or is_multiline_def) else re.match(r"^([A-Za-z_][A-Za-z0-9_$]*)(?:\s+(.*))?$", drest)
                        if m:
                            mval = (m.group(2) or "").strip()
                            if len(mval.encode("utf-8")) > 65536:
                                raise SemanticError("SEMANTIC_E_BUDGET: Verilog macro body exceeds 64 KiB")
                            if _verilog_has_token_paste_outside_strings(mval):
                                incomplete_reasons.add("verilog_token_paste_unsupported")
                                macros.pop(def_name, None)
                                poisoned_macros.add(def_name)
                                maybe_func_like_macros.add(def_name)
                                directive_capable_macros.add(def_name)
                            else:
                                macros[m.group(1)] = mval
                                poisoned_macros.discard(m.group(1))
                                maybe_func_like_macros.discard(m.group(1))
                                directive_capable_macros.discard(m.group(1))
                        else:
                            if def_name:
                                macros.pop(def_name, None)
                                poisoned_macros.add(def_name)
                                # R24-M8: Multiline / malformed macro bodies may expand to a function-like alias
                                # or emit preprocessor directives -> blank call-site `(...)` & mark directive-capable!
                                if is_multiline_def or not is_func_like_def:
                                    maybe_func_like_macros.add(def_name)
                                    directive_capable_macros.add(def_name)
                                elif "`" in drest:
                                    directive_capable_macros.add(def_name)
                                else:
                                    maybe_func_like_macros.discard(def_name)
                                    directive_capable_macros.discard(def_name)
                            if is_func_like_def:
                                incomplete_reasons.add("verilog_function_like_macro")
                            if is_multiline_def:
                                incomplete_reasons.add("verilog_multiline_macro")
                            if not (is_func_like_def or is_multiline_def):
                                incomplete_reasons.add("verilog_malformed_macro")
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue
                    if dkw == "undef":
                        parts = drest.split()
                        if parts:
                            macros.pop(parts[0], None)
                            defined_macros.discard(parts[0])
                            poisoned_macros.discard(parts[0])
                            func_like_macros.discard(parts[0])
                            maybe_func_like_macros.discard(parts[0])
                            directive_capable_macros.discard(parts[0])
                            uncertain_defined_macros.discard(parts[0])
                            user_touched_macros.add(parts[0])
                        _emit_blank_span(seg_raw, seg_byte_start)
                        continue

            if not is_active():
                # R25-M9 / R27-M7: Even inside an unselected arm of an uncertain conditional (as long as not
                # definitely dead!), persist continued-string state per stack depth and detect external or
                # directive-capable macro invocations after closing quotes -> propagate state uncertainty!
                if in_uncertain_branch() and not in_definitely_dead_branch():
                    d_key = len(stack)
                    unc_refs, new_unc_str = _iter_verilog_macro_refs_outside_strings(
                        seg_raw, seg_mask, in_str=unc_in_str_by_depth.get(d_key, False)
                    )
                    unc_in_str_by_depth[d_key] = new_unc_str
                    for _, _, urn in unc_refs:
                        is_ext_u = (urn not in user_touched_macros) and (urn not in _VERILOG_PREDEFINED_DEFINED)
                        if (
                            is_ext_u
                            or urn in directive_capable_macros
                            or urn in uncertain_defined_macros
                            or urn in poisoned_macros
                            or urn in func_like_macros
                            or urn in maybe_func_like_macros
                        ):
                            _note_state_unknown(seg_byte_start)
                            incomplete_reasons.add("verilog_uncertain_branch_macro_ref")
                            break
                        if urn in macros:
                            _, u_pois, _, u_smut = _expand_verilog_val(macros[urn], 1, frozenset({urn}))
                            if u_pois or u_smut:
                                _note_state_unknown(seg_byte_start)
                                incomplete_reasons.add("verilog_uncertain_branch_macro_ref")
                                break
                _emit_blank_span(seg_raw, seg_byte_start)
                continue

            if in_uncertain_branch():
                uncertain_positive_ranges.append((seg_byte_start, seg_byte_end))

            if _verilog_has_token_paste_outside_strings(seg_raw, seg_mask, in_str=in_str_state):
                incomplete_reasons.add("verilog_token_paste_unsupported")

            c2b = [0] * (len(seg_raw) + 1)
            acc = seg_byte_start
            for idx, ch in enumerate(seg_raw):
                c2b[idx] = acc
                acc += len(ch.encode("utf-8"))
            c2b[len(seg_raw)] = acc

            def _spans_for_slice(a_i: int, b_i: int) -> list[tuple[int, int]]:
                if seg_override_span is not None:
                    return [seg_override_span] * (b_i - a_i)
                return [(c2b[k], c2b[k + 1]) for k in range(a_i, b_i)]

            def _consume_func_macro_call_span(m_start_i: int, m_end_i: int) -> int:
                """Blank comment/newline-separated balanced `(...)` argument list for a poisoned
                function-like macro or function-like macro alias, preserving continued-string and escaped-ident state
                AND detecting macro/directive forwarding inside actual arguments (R22-M7/M8/R24-M9/R25-M10)."""
                nonlocal skip_func_paren_depth, skip_func_in_str, skip_func_start_byte, pending_func_macro_open
                full_e = m_end_i
                p_arg = m_end_i
                while p_arg < len(seg_mask) and seg_mask[p_arg].isspace():
                    p_arg += 1
                if p_arg < len(seg_raw) and seg_raw[p_arg] == "(":
                    arg_open = p_arg
                    p_dep = 1
                    p_arg += 1
                    in_qa = False
                    while p_arg < len(seg_raw) and p_dep > 0:
                        ca = seg_raw[p_arg]
                        if not in_qa and p_arg < len(seg_mask) and seg_mask[p_arg] == " " and ca != " ":
                            p_arg += 1
                            continue
                        if in_qa:
                            if ca == "\\" and p_arg + 1 < len(seg_raw):
                                if seg_raw[p_arg + 1] == "\r" and p_arg + 2 < len(seg_raw) and seg_raw[p_arg + 2] == "\n":
                                    p_arg += 3
                                    continue
                                p_arg += 2
                                continue
                            if ca in ('"', "\n"):
                                in_qa = False
                        elif ca == "\\":
                            p_arg += 1
                            while p_arg < len(seg_raw) and seg_raw[p_arg] not in (" ", "\t", "\r", "\n"):
                                p_arg += 1
                            continue
                        elif ca == '"':
                            in_qa = True
                        elif ca == "(":
                            p_dep += 1
                        elif ca == ")":
                            p_dep -= 1
                        p_arg += 1
                    full_e = p_arg
                    # R25-M10 / R26-L1: An identity/forwarding macro `ID(x) x` can forward `` `EXT `` or a directive
                    # passed in its actual argument! Propagate state uncertainty ONLY when consumed args contain
                    # a potentially state-changing macro/directive ref (never for known-harmless local constants like `SAFE=1`)!
                    arg_slice = seg_raw[arg_open:full_e]
                    arg_mask = seg_mask[arg_open:full_e]
                    if _verilog_text_may_change_state(arg_slice, arg_mask):
                        _note_state_unknown(c2b[m_start_i])
                    if p_dep > 0:
                        skip_func_paren_depth = p_dep
                        skip_func_in_str = in_qa
                        skip_func_start_byte = c2b[m_start_i]
                elif p_arg >= len(seg_mask):
                    # Reached end of line/segment with only whitespace/comments -> await `(` on next line!
                    full_e = len(seg_raw)
                    pending_func_macro_open = c2b[m_start_i]
                return full_e

            line_refs, in_str_state = _iter_verilog_macro_refs_outside_strings(seg_raw, seg_mask, in_str=in_str_state)
            if line_refs:
                pos = 0
                for m_start, m_end, name in line_refs:
                    if m_start < pos:
                        continue
                    if name not in macros:
                        is_ext_ref = (name not in user_touched_macros) and (name not in _VERILOG_PREDEFINED_DEFINED)
                        if name in defined_macros or name in poisoned_macros:
                            incomplete_reasons.add("verilog_unexpandable_defined_macro")
                        else:
                            incomplete_reasons.add("verilog_undefined_or_external_macro_ref")
                        if is_ext_ref or name in directive_capable_macros or name in uncertain_defined_macros:
                            _note_state_unknown(c2b[m_start])
                        if m_start > pos:
                            _emit_segment(seg_raw[pos:m_start], _spans_for_slice(pos, m_start))
                        might_be_func = (
                            name in func_like_macros
                            or name in maybe_func_like_macros
                            or name in uncertain_defined_macros
                            or is_ext_ref
                        )
                        full_end = _consume_func_macro_call_span(m_start, m_end) if might_be_func else m_end
                        if skip_func_paren_depth > 0:
                            in_str_state = False
                        _emit_blank_span(seg_raw[m_start:full_end], c2b[m_start])
                        uncertain_positive_ranges.append((c2b[m_start], c2b[full_end]))
                        pos = full_end
                        continue
                    if m_start > pos:
                        _emit_segment(seg_raw[pos:m_start], _spans_for_slice(pos, m_start))
                    val, had_pois, tail_func, state_mut = _expand_verilog_val(macros[name], 1, frozenset({name}))
                    if state_mut:
                        _note_state_unknown(c2b[m_start])
                    if had_pois:
                        full_end = _consume_func_macro_call_span(m_start, m_end) if tail_func else m_end
                        if skip_func_paren_depth > 0:
                            in_str_state = False
                        _emit_blank_span(seg_raw[m_start:full_end], c2b[m_start])
                        uncertain_positive_ranges.append((c2b[m_start], c2b[full_end]))
                        pos = full_end
                    else:
                        inv_span = seg_override_span if seg_override_span is not None else (c2b[m_start], c2b[m_end])
                        _emit_segment(val, [inv_span] * len(val))
                        pos = m_end
                if pos < len(seg_raw):
                    _emit_segment(seg_raw[pos:], _spans_for_slice(pos, len(seg_raw)))
            else:
                _emit_segment(seg_raw, _spans_for_slice(0, len(seg_raw)))

    if skip_func_paren_depth > 0 and skip_func_start_byte >= 0:
        uncertain_positive_ranges.append((skip_func_start_byte, src_total_bytes))
    for _, _, _, prev_unc, br_start, _, _ in stack:
        if prev_unc:
            uncertain_positive_ranges.append((br_start, src_total_bytes))
    if first_active_include_byte is not None:
        uncertain_positive_ranges.append((first_active_include_byte, src_total_bytes))
    if first_state_unknown_byte is not None:
        uncertain_positive_ranges.append((first_state_unknown_byte, src_total_bytes))

    return "".join(out_parts), orig_spans, sorted(incomplete_reasons), uncertain_positive_ranges


def _preprocess_verilog(source: str) -> tuple[str, list[tuple[int, int]]]:
    """Backward-compatible 2-tuple wrapper returning `(preprocessed_text, orig_spans)`."""
    text, spans, _, _ = _preprocess_verilog_with_meta(source)
    return text, spans


def _parse_verilog_literal(tok: str) -> tuple[int | None, int] | None:
    """Parse a Verilog numeric literal with strict width & digit caps BEFORE allocation (M2)."""
    t = tok.strip()
    m = _VERILOG_LITERAL_RE.fullmatch(t)
    if m:
        w_str = m.group("width")
        width: int | None = None
        if w_str is not None:
            if len(w_str) > 6 or int(w_str) > MAX_VERILOG_LITERAL_WIDTH:
                raise SemanticError(
                    f"SEMANTIC_E_BUDGET: Verilog literal width {w_str!r} exceeds {MAX_VERILOG_LITERAL_WIDTH} bits"
                )
            width = int(w_str)
            if width <= 0:
                # R14-M24: IEEE-1364 §3.5.1 forbids explicit zero-width based literals (`0'b1`)!
                raise SemanticError(f"SEMANTIC_E_VERILOG: zero-width based literal {t!r} is illegal (R14-M24)")
        digits = m.group("digits").replace("_", "")
        if len(digits) > MAX_VERILOG_LITERAL_DIGITS:
            raise SemanticError(
                f"SEMANTIC_E_BUDGET: Verilog literal digit length {len(digits)} exceeds {MAX_VERILOG_LITERAL_DIGITS}"
            )
        if any(ch in "xXzZ?" for ch in digits):
            return None
        # R7-M2: Decline signed based literals (`'s`/`'S`) so signed operands are never zero-extended
        if "'s" in t.lower():
            return None
        base_ch = m.group("base").lower()
        base = {"b": 2, "o": 8, "d": 10, "h": 16}[base_ch]
        valid_digits = {"b": "01", "o": "01234567", "d": "0123456789", "h": "0123456789abcdefABCDEF"}[base_ch]
        if not digits or any(ch not in valid_digits for ch in digits):
            # R13-L1: Refuse malformed based digits via SemanticError (never uncaught ValueError!)
            raise SemanticError(f"SEMANTIC_E_VERILOG: invalid base-{base} digit in literal {t!r} (R13-L1)")
        val = int(digits, base)
        if width is not None and width > 0:
            val &= (1 << width) - 1
        return (width, val)
    if re.fullmatch(r"[0-9][0-9_]*", t):
        clean = t.replace("_", "")
        if len(clean) > MAX_VERILOG_LITERAL_DIGITS:
            raise SemanticError("SEMANTIC_E_BUDGET: Verilog decimal literal exceeds digit cap")
        return (None, int(clean, 10))
    return None


def _prune_verilog_dead_generate(
    src: str,
    orig_spans: list[tuple[int, int]],
) -> tuple[str, list[tuple[int, int]], int, bool]:
    """Prune `generate if (<const>) begin ... end [else begin ... end] endgenerate` blocks.

    Replaces pruned regions with same-length ASCII spaces (preserving newlines) so every surviving
    character keeps its exact original-source byte offset in `orig_spans` (M13/L2). Tracks
    unresolved parameter-dependent generates separately from iteration-cap exhaustion (M14).
    """
    chars = list(src)
    # R7-M5: IEEE-1364 §3.7 Verilog identifier boundaries include `$` (never match `end` inside `mark$end`!)
    gen_if_re = re.compile(r"(?<![A-Za-z0-9_$])generate\s+if\s*\(")
    word_re = re.compile(r"(?<![A-Za-z0-9_$])(?:begin|end|else|endgenerate)(?![A-Za-z0-9_$])")
    search_pos = 0
    iters = 0
    unresolved_count = 0

    def _blank_range(a: int, b: int) -> None:
        for k in range(a, b):
            if chars[k] != "\n":
                chars[k] = " "
                struct_chars[k] = " "

    # R6-M4: Scan generate-block keywords on a 1:1 string/comment/escaped-identifier-masked structural view
    # so `$display("generate if (0) begin")` can NEVER prune live code, while keeping real strings intact!
    struct_chars = list(_mask_verilog_structural_view("".join(chars)))

    while iters < MAX_GENERATE_PRUNE_ITERS:
        cur = "".join(struct_chars)
        m = gen_if_re.search(cur, search_pos)
        if not m:
            return "".join(chars), orig_spans, unresolved_count, False
        iters += 1
        # Balanced parenthesis scan so nested `generate if ((PARAM))` / `generate if ((0))` are never skipped
        p_depth = 1
        c_idx = m.end()
        while c_idx < len(cur) and p_depth > 0:
            if cur[c_idx] == "(":
                p_depth += 1
            elif cur[c_idx] == ")":
                p_depth -= 1
            c_idx += 1
        if p_depth != 0:
            unresolved_count += 1
            search_pos = m.end()
            continue
        cond_raw = cur[m.end() : c_idx - 1].strip()
        while cond_raw.startswith("(") and cond_raw.endswith(")"):
            # Strip outer balanced parens only if they match each other
            d = 0
            balanced_outer = True
            for ci, ch in enumerate(cond_raw):
                if ch == "(":
                    d += 1
                elif ch == ")":
                    d -= 1
                    if d == 0 and ci < len(cond_raw) - 1:
                        balanced_outer = False
                        break
            if not balanced_outer or d != 0:
                break
            cond_raw = cond_raw[1:-1].strip()
        bm = re.match(r"\s*begin(?![A-Za-z0-9_$])", cur[c_idx:])
        if not bm:
            unresolved_count += 1
            search_pos = c_idx
            continue
        pos = c_idx + bm.end()
        lit = _parse_verilog_literal(cond_raw)
        if lit is None:
            unresolved_count += 1
            search_pos = pos
            continue
        lbl = re.match(r"\s*:\s*[A-Za-z_][A-Za-z0-9_$]*", cur[pos:])
        if lbl:
            pos += lbl.end()
        if_body_start = pos
        depth = 1
        if_body_end = -1
        for wm in word_re.finditer(cur, pos):
            tok = wm.group(0)
            if tok == "begin":
                depth += 1
            elif tok == "end":
                depth -= 1
                if depth == 0:
                    if_body_end = wm.start()
                    pos = wm.end()
                    break
        if if_body_end < 0:
            unresolved_count += 1
            search_pos = m.end()
            continue
        else_start = else_end = -1
        em = re.match(r"\s*else\s+begin(?![A-Za-z0-9_$])", cur[pos:])
        if em:
            epos = pos + em.end()
            elbl = re.match(r"\s*:\s*[A-Za-z_][A-Za-z0-9_$]*", cur[epos:])
            if elbl:
                epos += elbl.end()
            else_start = epos
            depth = 1
            for wm in word_re.finditer(cur, epos):
                tok = wm.group(0)
                if tok == "begin":
                    depth += 1
                elif tok == "end":
                    depth -= 1
                    if depth == 0:
                        else_end = wm.start()
                        pos = wm.end()
                        break
            if else_end < 0:
                unresolved_count += 1
                search_pos = m.end()
                continue
        eg = re.match(r"\s*endgenerate(?![A-Za-z0-9_$])", cur[pos:])
        if not eg:
            unresolved_count += 1
            search_pos = m.end()
            continue
        end_total = pos + eg.end()
        if lit[1] == 0:
            if else_start >= 0:
                _blank_range(m.start(), else_start)
                _blank_range(else_end, end_total)
            else:
                _blank_range(m.start(), end_total)
        else:
            _blank_range(m.start(), if_body_start)
            _blank_range(if_body_end, end_total)
        search_pos = end_total

    final_s = "".join(chars)
    final_struct = "".join(struct_chars)
    return final_s, orig_spans, unresolved_count, bool(gen_if_re.search(final_struct, search_pos))


_VLOG_TOK_RE = re.compile(
    r"""
    (?P<lit>[0-9]*'[sS]?[bBoOdDhH][0-9a-fA-FxXzZ_?]+|[0-9][0-9_]*)
    |(?P<op>===|!==|==|!=|<=|>=|<<|>>|&&|\|\||[{}(),;:=|&^~+\-*/<>!])
    |(?P<id>[A-Za-z_][A-Za-z0-9_$]*)
    |(?P<unknown>\S)
    """,
    re.VERBOSE,
)


class _VerilogExprParser:
    """IEEE-1364 operator-precedence parser preserving original-source byte spans (M13) and exact operator lines (L2)."""

    def __init__(self, tokens: list[tuple[str, str, int, int, int]]):
        # each token: (kind, text, orig_start_byte, orig_end_byte, line_no)
        self.tokens = tokens
        self.pos = 0
        self.parse_failed = False
        self._depth = 0
        self.constants: list[tuple[int, int, int | None, int]] = []  # (orig_start_b, orig_end_b, width, val)
        self.hazards: list[dict[str, Any]] = []

    def peek(self) -> tuple[str, str, int, int, int] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> tuple[str, str, int, int, int]:
        t = self.tokens[self.pos]
        self.pos += 1
        return t

    def parse_expr(self) -> dict[str, Any]:
        self._depth += 1
        if self._depth > MAX_VERILOG_EXPR_DEPTH:
            raise SemanticError(f"SEMANTIC_E_BUDGET: Verilog expression nesting exceeds {MAX_VERILOG_EXPR_DEPTH} (SEC-P18-L3)")
        try:
            return self._parse_lor()
        finally:
            self._depth -= 1

    def _parse_lor(self) -> dict[str, Any]:
        node = self._parse_land()
        while self.peek() is not None and self.peek()[:2] == ("op", "||"):
            self.take()
            rhs = self._parse_land()
            node = self._binop("||", node, rhs)
        return node

    def _parse_land(self) -> dict[str, Any]:
        node = self._parse_bor()
        while self.peek() is not None and self.peek()[:2] == ("op", "&&"):
            self.take()
            rhs = self._parse_bor()
            node = self._binop("&&", node, rhs)
        return node

    def _node_self_const(self, node: dict[str, Any]) -> tuple[int | None, int] | None:
        c = node.get("const")
        if c is not None:
            return c
        cw = self._ctx_width(node)
        if cw is not None:
            ev = self._eval_in_width(node, cw)
            if ev is not None:
                return (cw, ev)
        return None

    def _parse_bor(self) -> dict[str, Any]:
        node = self._parse_bxor()
        while self.peek() is not None and self.peek()[:2] == ("op", "|"):
            op_tok = self.take()
            rhs = self._parse_bxor()
            rc = self._node_self_const(rhs)
            if node.get("op") in ("==", "!=", "===", "!==") and rc is not None:
                c_w, c_v = rc
                self.hazards.append(
                    {
                        "code": "VERILOG_PRECEDENCE_HAZARD",
                        "line": op_tok[4],
                        "operator_tight": node["op"],
                        "operator_loose": "|",
                        "rhs_width": c_w,
                        "rhs_value_hex": hex(c_v),
                        "detail": (
                            f"Verilog '{node['op']}' binds tighter than bitwise '|'; "
                            f"expression parses as (({node['op']}) | {hex(c_v)})"
                            + (
                                " -> bit 0 of OR constant is 1, forcing LSB (and any 1-bit result) to 1"
                                if (c_v & 1) == 1
                                else (
                                    " -> non-zero OR constant has bit 0 == 0 (full expression is non-zero, while a 1-bit truncated target still follows the equality bit)"
                                    if c_v != 0
                                    else ""
                                )
                            )
                        ),
                    }
                )
            node = self._binop("|", node, rhs)
        return node

    def _parse_bxor(self) -> dict[str, Any]:
        node = self._parse_band()
        while self.peek() is not None and self.peek()[:2] == ("op", "^"):
            op_tok = self.take()
            rhs = self._parse_band()
            rc = self._node_self_const(rhs)
            if node.get("op") in ("==", "!=", "===", "!==") and rc is not None:
                self.hazards.append(
                    {
                        "code": "VERILOG_PRECEDENCE_HAZARD",
                        "line": op_tok[4],
                        "operator_tight": node["op"],
                        "operator_loose": "^",
                        "rhs_value_hex": hex(rc[1]),
                        "detail": f"Verilog '{node['op']}' binds tighter than bitwise '^'",
                    }
                )
            node = self._binop("^", node, rhs)
        return node

    def _parse_band(self) -> dict[str, Any]:
        node = self._parse_eq()
        while self.peek() is not None and self.peek()[:2] == ("op", "&"):
            op_tok = self.take()
            rhs = self._parse_eq()
            rc = self._node_self_const(rhs)
            if node.get("op") in ("==", "!=", "===", "!==") and rc is not None:
                self.hazards.append(
                    {
                        "code": "VERILOG_PRECEDENCE_HAZARD",
                        "line": op_tok[4],
                        "operator_tight": node["op"],
                        "operator_loose": "&",
                        "rhs_value_hex": hex(rc[1]),
                        "detail": f"Verilog '{node['op']}' binds tighter than bitwise '&'",
                    }
                )
            node = self._binop("&", node, rhs)
        return node

    def _parse_eq(self) -> dict[str, Any]:
        node = self._parse_rel()
        while self.peek() is not None and self.peek()[0] == "op" and self.peek()[1] in ("==", "!=", "===", "!=="):
            op = self.take()[1]
            rhs = self._parse_rel()
            node = self._binop(op, node, rhs)
        return node

    def _parse_rel(self) -> dict[str, Any]:
        node = self._parse_shift()
        while self.peek() is not None and self.peek()[0] == "op" and self.peek()[1] in ("<", "<=", ">", ">="):
            op = self.take()[1]
            rhs = self._parse_shift()
            node = self._binop(op, node, rhs)
        return node

    def _parse_shift(self) -> dict[str, Any]:
        node = self._parse_add()
        while self.peek() is not None and self.peek()[0] == "op" and self.peek()[1] in ("<<", ">>"):
            op = self.take()[1]
            rhs = self._parse_add()
            node = self._binop(op, node, rhs)
        return node

    def _parse_add(self) -> dict[str, Any]:
        node = self._parse_unary()
        while self.peek() is not None and self.peek()[0] == "op" and self.peek()[1] in ("+", "-"):
            op = self.take()[1]
            rhs = self._parse_unary()
            node = self._binop(op, node, rhs)
        return node

    def _parse_unary(self) -> dict[str, Any]:
        if self.peek() is not None and self.peek()[0] == "op" and self.peek()[1] in ("~", "!", "+", "-"):
            self._depth += 1
            if self._depth > MAX_VERILOG_EXPR_DEPTH:
                raise SemanticError(f"SEMANTIC_E_BUDGET: Verilog unary nesting exceeds {MAX_VERILOG_EXPR_DEPTH} (SEC-P18-L3)")
            try:
                _, op, sb, _, _ = self.take()
                sub = self._parse_unary()
                eb = sub.get("end_b", sb)
                # R12-M11: NEVER eagerly fold `~` at operand width! Preserve pure AST so enclosing
                # operators & assignment LHS determine the exact IEEE-1364 context width top-down.
                return {"op": "u" + op, "sub": sub, "const": None, "start_b": sb, "end_b": eb}
            finally:
                self._depth -= 1
        return self._parse_primary()

    def _ctx_width(self, node: dict[str, Any]) -> int | None:
        """IEEE-1364 §5.4.1 / Table 5-22 exact expression context-width calculation (R6-M2)."""
        op = node.get("op")
        if op in ("lit", "concat"):
            c = node.get("const")
            return c[0] if (c is not None and c[0] is not None) else None
        if op == "u~":
            return self._ctx_width(node["sub"])
        if op in ("u!", "==", "===", "!=", "!=="):
            return 1
        if op in ("<<", ">>"):
            # Shift width depends ONLY on LHS (RHS is self-determined)
            return self._ctx_width(node["lhs"])
        if op in ("|", "&", "^", "+", "-"):
            lw = self._ctx_width(node["lhs"])
            rw = self._ctx_width(node["rhs"])
            if lw is None or rw is None:
                return None
            return max(lw, rw)
        return None

    def _eval_in_width(self, node: dict[str, Any], ctx_w: int) -> int | None:
        """Evaluate an IEEE-1364 self-determined expression tree with top-down context width `ctx_w` (R6-M2)."""
        if ctx_w <= 0 or ctx_w > MAX_VERILOG_LITERAL_WIDTH:
            return None
        mask = (1 << ctx_w) - 1
        op = node.get("op")
        if op in ("lit", "concat"):
            c = node.get("const")
            return (c[1] & mask) if c is not None else None
        if op == "u~":
            sv = self._eval_in_width(node["sub"], ctx_w)
            return (mask ^ sv) if sv is not None else None
        if op == "u!":
            sw = self._ctx_width(node["sub"])
            if sw is None:
                return None
            sv = self._eval_in_width(node["sub"], sw)
            return int(sv == 0) if sv is not None else None
        if op in ("|", "&", "^", "+", "-"):
            lv = self._eval_in_width(node["lhs"], ctx_w)
            rv = self._eval_in_width(node["rhs"], ctx_w)
            if lv is None or rv is None:
                return None
            if op == "|":
                return (lv | rv) & mask
            if op == "&":
                return (lv & rv) & mask
            if op == "^":
                return (lv ^ rv) & mask
            if op == "+":
                return (lv + rv) & mask
            return (lv - rv) & mask
        if op in ("<<", ">>"):
            lv = self._eval_in_width(node["lhs"], ctx_w)
            rw = self._ctx_width(node["rhs"])
            if rw is not None:
                rv = self._eval_in_width(node["rhs"], rw)
            else:
                rc = node["rhs"].get("const")
                rv = rc[1] if rc is not None else None
            if lv is None or rv is None or not (0 <= rv <= 128):
                return None
            return ((lv << rv) if op == "<<" else (lv >> rv)) & mask
        if op in ("==", "===", "!=", "!=="):
            lw = self._ctx_width(node["lhs"])
            rw = self._ctx_width(node["rhs"])
            if lw is None or rw is None:
                return None
            cw = max(lw, rw)
            lv = self._eval_in_width(node["lhs"], cw)
            rv = self._eval_in_width(node["rhs"], cw)
            if lv is None or rv is None:
                return None
            eq = int(lv == rv)
            return eq if op in ("==", "===") else (1 - eq)
        return None

    def _parse_primary(self) -> dict[str, Any]:
        tok = self.peek()
        if tok is None:
            # R9-M4: Missing operand at EOF (e.g. `(4'd2 | 4'd1) +`) MUST mark parse_failed!
            self.parse_failed = True
            return {"op": "eof", "const": None, "start_b": 0, "end_b": 0}
        kind, val, sb, eb, _ = tok
        if kind == "lit":
            self.take()
            parsed = _parse_verilog_literal(val)
            return {"op": "lit", "const": parsed, "start_b": sb, "end_b": eb}
        if kind == "id":
            self.take()
            return {"op": "id", "name": val, "const": None, "start_b": sb, "end_b": eb}
        if kind == "op" and val == "(":
            self.take()
            inner = self.parse_expr()
            end_b = inner.get("end_b", eb)
            if self.peek() is not None and self.peek()[:2] == ("op", ")"):
                end_b = self.take()[3]
                return {**inner, "start_b": sb, "end_b": end_b}
            # R8-M6: Missing closing `)` MUST mark parse_failed and never return a valid constant!
            self.parse_failed = True
            return {"op": "err", "const": None, "start_b": sb, "end_b": end_b}
        if kind == "op" and val == "{":
            self.take()
            items: list[dict[str, Any]] = []
            parse_ok = True
            closed_ok = False
            while self.peek() is not None and self.peek()[:2] != ("op", "}"):
                items.append(self.parse_expr())
                nxt = self.peek()
                if nxt is not None and nxt[:2] == ("op", ","):
                    self.take()
                    if self.peek() is None or self.peek()[:2] == ("op", "}"):
                        parse_ok = False
                        break
                elif nxt is not None and nxt[:2] == ("op", "}"):
                    break
                else:
                    # R7-M4: Unconsumed operator/token inside concat operand (e.g. `4'd3 * 4'd2`) ->
                    # NEVER publish a partial prefix constant! Skip safely to matching `}`.
                    parse_ok = False
                    b_depth = 1
                    while self.peek() is not None and b_depth > 0:
                        t_skip = self.take()
                        if t_skip[:2] == ("op", "{"):
                            b_depth += 1
                        elif t_skip[:2] == ("op", "}"):
                            b_depth -= 1
                            if b_depth == 0:
                                end_b = t_skip[3]
                                closed_ok = True
                    break
            if not closed_ok:
                end_b = eb
                if self.peek() is not None and self.peek()[:2] == ("op", "}"):
                    end_b = self.take()[3]
                    closed_ok = True
            # IEEE-1364 §5.4.1 / R6-M2 / R7-M4 / R8-M6 / R10-M4: Propagate ANY concat syntax error
            # (trailing comma, unclosed `{`, empty `{}`, unconsumed token) to `self.parse_failed = True`
            # so inner subexpression constants are NEVER exported from a malformed concatenation!
            if (not parse_ok) or (not closed_ok) or (not items):
                self.parse_failed = True
            eval_items: list[tuple[int, int]] = []
            all_ok = parse_ok and closed_ok and (not self.parse_failed) and bool(items)
            if all_ok:
                for it in items:
                    cw = self._ctx_width(it)
                    if cw is None:
                        all_ok = False
                        break
                    ev = self._eval_in_width(it, cw)
                    if ev is None:
                        all_ok = False
                        break
                    eval_items.append((cw, ev))
            if all_ok:
                total_w = sum(w for w, _ in eval_items)
                if total_w > MAX_VERILOG_LITERAL_WIDTH:
                    raise SemanticError("SEMANTIC_E_BUDGET: Verilog concatenation width exceeds 4096 bits")
                acc = 0
                for w, v in eval_items:
                    acc = (acc << w) | (v & ((1 << w) - 1))
                self.constants.append((sb, end_b, total_w, acc))
                return {"op": "concat", "const": (total_w, acc), "start_b": sb, "end_b": end_b}
            return {"op": "concat", "const": None, "start_b": sb, "end_b": end_b}
        self.take()
        self.parse_failed = True
        return {"op": "other", "const": None, "start_b": sb, "end_b": eb}

    def _binop(self, op: str, lhs: dict[str, Any], rhs: dict[str, Any]) -> dict[str, Any]:
        # R12-M11: Pure AST construction only; top-down IEEE-1364 context-width evaluation runs in `collect_constants`.
        sb, eb = lhs.get("start_b", 0), rhs.get("end_b", 0)
        return {"op": op, "lhs": lhs, "rhs": rhs, "const": None, "start_b": sb, "end_b": eb}

    def _has_width_sensitive_op(self, node: dict[str, Any]) -> bool:
        """Return True if `node` contains a context-width-sensitive op (`~`, `+`, `-`, `<<`) outside self-determined boundaries."""
        op = node.get("op")
        if op in ("lit", "id", "concat", "u!", "==", "===", "!=", "!=="):
            return False
        if op in ("u~", "+", "-", "<<"):
            return True
        if op in ("u+", "u-"):
            return True
        if "sub" in node:
            return self._has_width_sensitive_op(node["sub"])
        if "lhs" in node and "rhs" in node:
            return self._has_width_sensitive_op(node["lhs"]) or self._has_width_sensitive_op(node["rhs"])
        return False

    def collect_constants(self, root: dict[str, Any], *, lhs_width: int | None) -> list[tuple[int, int, int | None, int]]:
        """Collect ONLY IEEE-1364 exact constant evaluations for a completely parsed assignment RHS (R12-M11)."""
        out: list[tuple[int, int, int | None, int]] = []
        seen: set[tuple[int, int, int | None, int]] = set()

        def _add(sb: int, eb: int, w: int | None, v: int) -> None:
            item = (sb, eb, w, v)
            if item not in seen:
                seen.add(item)
                out.append(item)

        # 1. Evaluate root expression with exact top-down context width (including LHS assignment width!)
        # R13-M17: Enforce MAX_VERILOG_LITERAL_WIDTH (4096) on ALL paths including literal roots!
        if lhs_width is not None and (lhs_width <= 0 or lhs_width > MAX_VERILOG_LITERAL_WIDTH):
            raise SemanticError(
                f"SEMANTIC_E_BUDGET: Verilog destination width {lhs_width} exceeds {MAX_VERILOG_LITERAL_WIDTH} bits (R13-M17)"
            )
        expr_w = self._ctx_width(root)
        root_const_evaluated = False
        if root.get("op") == "lit" and root.get("const") is not None:
            lw, lv = root["const"]
            if lhs_width is not None and (lw is None or lhs_width != lw):
                out_w = lhs_width
                out_v = lv & ((1 << lhs_width) - 1)
                _add(root["start_b"], root["end_b"], out_w, out_v)
            _add(root["start_b"], root["end_b"], lw, lv)
            root_const_evaluated = True
        elif expr_w is not None:
            if expr_w <= 0 or expr_w > MAX_VERILOG_LITERAL_WIDTH:
                raise SemanticError(
                    f"SEMANTIC_E_BUDGET: Verilog expression width {expr_w} exceeds {MAX_VERILOG_LITERAL_WIDTH} bits"
                )
            if self._has_width_sensitive_op(root):
                if lhs_width is not None:
                    ctx_w = max(lhs_width, expr_w)
                    ev = self._eval_in_width(root, ctx_w)
                    if ev is not None:
                        out_w = lhs_width
                        out_v = ev & ((1 << lhs_width) - 1)
                        _add(root["start_b"], root["end_b"], out_w, out_v)
                        root_const_evaluated = True
            else:
                ctx_w = max(lhs_width, expr_w) if lhs_width is not None else expr_w
                ev = self._eval_in_width(root, ctx_w)
                if ev is not None:
                    out_w = lhs_width if lhs_width is not None else expr_w
                    out_v = ev & ((1 << out_w) - 1)
                    _add(root["start_b"], root["end_b"], out_w, out_v)
                    root_const_evaluated = True

        # 2. If root is NOT purely constant (e.g. `w == {16'hDEAD, 16'hBEEF}` or `w == 32'hdead_beef`),
        #    publish self-determined constant operands (`concat` and standalone `lit` inside non-const ops).
        def _walk_nonconst_children(nd: dict[str, Any]) -> None:
            op = nd.get("op")
            if op == "concat" and nd.get("const") is not None:
                cw, cv = nd["const"]
                _add(nd["start_b"], nd["end_b"], cw, cv)
                return
            if op == "lit" and nd.get("const") is not None:
                lw, lv = nd["const"]
                _add(nd["start_b"], nd["end_b"], lw, lv)
                return
            if op in ("==", "===", "!=", "!=="):
                _walk_nonconst_children(nd["lhs"])
                _walk_nonconst_children(nd["rhs"])
                return
            if "lhs" in nd and "rhs" in nd:
                _walk_nonconst_children(nd["lhs"])
                _walk_nonconst_children(nd["rhs"])
            elif "sub" in nd:
                if op != "u~":
                    _walk_nonconst_children(nd["sub"])

        if not root_const_evaluated:
            _walk_nonconst_children(root)
        return out


def _split_verilog_top_level_stmts(struct_src: str) -> list[tuple[int, str]]:
    """Split Verilog text on `;` ONLY at parenthesis depth 0 so `for (i = 0; i <= ...; i = i + 1)`
    headers are never sliced into bogus standalone statements (R9-M5)."""
    stmts: list[tuple[int, str]] = []
    p_depth = 0
    start = 0
    for idx, ch in enumerate(struct_src):
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
        elif ch == ";" and p_depth == 0:
            stmts.append((start, struct_src[start:idx]))
            start = idx + 1
    if start < len(struct_src):
        stmts.append((start, struct_src[start:]))
    return stmts


_VERILOG_KEYWORDS = frozenset(
    {
        "module", "endmodule", "wire", "reg", "logic", "bit", "byte", "shortint", "int",
        "longint", "integer", "real", "realtime", "time", "signed", "unsigned", "input",
        "output", "inout", "ref", "parameter", "localparam", "genvar", "assign", "always",
        "always_comb", "always_ff", "always_latch", "initial", "final", "begin", "end",
        "if", "else", "for", "while", "do", "repeat", "forever", "case", "casex", "casez",
        "default", "endcase", "generate", "endgenerate", "function", "endfunction", "task",
        "endtask", "posedge", "negedge", "edge", "or", "and", "not", "wait", "disable",
        "fork", "join", "join_any", "join_none", "return", "typedef", "struct", "enum",
        "union", "package", "endpackage", "interface", "endinterface", "supply0", "supply1",
        "tri", "tri0", "tri1", "wand", "wor", "nettype", "const", "var", "static", "automatic",
    }
)
_VERILOG_DECL_ONLY_KEYWORDS = frozenset(
    {"wire", "reg", "logic", "parameter", "localparam", "input", "output", "inout", "assign", "integer", "int"}
)
_VERILOG_BAD_PREV_OPS = frozenset("+-*/%&|^~!<>=?'")


def _is_valid_verilog_subexpr(expr_txt: str) -> bool:
    """Parse a Verilog index/bound expression completely via `_VerilogExprParser` (rejects `[+]` / `[3:]` — R11-M6)."""
    toks = [
        (tm.lastgroup or "", tm.group(0), 0, 0, 1)
        for tm in _VLOG_TOK_RE.finditer(expr_txt)
    ]
    if not toks:
        return False
    p = _VerilogExprParser(toks)
    p.parse_expr()
    return (not p.parse_failed) and p.pos == len(toks)


def _is_valid_verilog_select_body(inner: str) -> bool:
    """Validate IEEE-1364 `[expr]`, `[msb:lsb]`, `[base+:width]`, `[base-:width]` select body (R11-M6)."""
    s = inner.strip()
    if not s:
        return False
    # Split on top-level `+:`, `-:`, or `:` (at most one slice separator!)
    p_depth = b_depth = c_depth = 0
    sep_idx = -1
    sep_len = 0
    i = 0
    while i < len(s):
        ch = s[i]
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth -= 1
            if p_depth < 0:
                return False
        elif ch == "[":
            b_depth += 1
        elif ch == "]":
            b_depth -= 1
            if b_depth < 0:
                return False
        elif ch == "{":
            c_depth += 1
        elif ch == "}":
            c_depth -= 1
            if c_depth < 0:
                return False
        elif p_depth == 0 and b_depth == 0 and c_depth == 0:
            if ch in ("+", "-") and i + 1 < len(s) and s[i + 1] == ":":
                if sep_idx >= 0:
                    return False
                sep_idx, sep_len = i, 2
                i += 2
                continue
            if ch == ":":
                if sep_idx >= 0:
                    return False
                sep_idx, sep_len = i, 1
        i += 1
    if p_depth != 0 or b_depth != 0 or c_depth != 0:
        return False
    if sep_idx < 0:
        return _is_valid_verilog_subexpr(s)
    return _is_valid_verilog_subexpr(s[:sep_idx]) and _is_valid_verilog_subexpr(s[sep_idx + sep_len :])


def _parse_verilog_select_chain(s: str, pos: int) -> tuple[bool, int]:
    """Consume zero or more validated `[select]` suffixes starting at `pos` (R11-M6)."""
    n = len(s)
    while pos < n:
        while pos < n and s[pos].isspace():
            pos += 1
        if pos >= n or s[pos] != "[":
            break
        depth = 0
        end_b = -1
        for k in range(pos, n):
            if s[k] == "[":
                depth += 1
            elif s[k] == "]":
                depth -= 1
                if depth == 0:
                    end_b = k
                    break
        if end_b < 0 or not _is_valid_verilog_select_body(s[pos + 1 : end_b]):
            return False, pos
        pos = end_b + 1
    return True, pos


def _is_valid_verilog_lvalue(s: str) -> bool:
    """Strictly parse a complete IEEE-1364 lvalue (`id(.id)*([sel])*` or `{lv, ...}`) (R11-M6)."""
    t = s.strip()
    if not t:
        return False
    if t.startswith("{") and t.endswith("}"):
        inner = t[1:-1].strip()
        if not inner:
            return False
        c_depth = b_depth = p_depth = 0
        start = 0
        parts: list[str] = []
        for idx, ch in enumerate(inner):
            if ch == "{":
                c_depth += 1
            elif ch == "}":
                c_depth -= 1
                if c_depth < 0:
                    return False
            elif ch == "[":
                b_depth += 1
            elif ch == "]":
                b_depth -= 1
                if b_depth < 0:
                    return False
            elif ch == "(":
                p_depth += 1
            elif ch == ")":
                p_depth -= 1
                if p_depth < 0:
                    return False
            elif ch == "," and c_depth == 0 and b_depth == 0 and p_depth == 0:
                parts.append(inner[start:idx])
                start = idx + 1
        if c_depth != 0 or b_depth != 0 or p_depth != 0:
            return False
        parts.append(inner[start:])
        return all(_is_valid_verilog_lvalue(p) for p in parts)

    m_id = re.match(r"^([A-Za-z_][A-Za-z0-9_$]*(?:\.[A-Za-z_][A-Za-z0-9_$]*)*)", t)
    if not m_id:
        return False
    if any(seg in _VERILOG_KEYWORDS for seg in m_id.group(1).split(".")):
        return False
    ok_sel, end_pos = _parse_verilog_select_chain(t, m_id.end())
    return ok_sel and (end_pos == len(t) or t[end_pos:].strip() == "")


def _strip_verilog_stmt_prefixes(s: str) -> str:
    """Strip valid leading Verilog procedural/control statement prefixes (`always @(...)`, `initial`,
    `begin [: lbl]`, `else`, `if (...)`, `for (...)`, `while (...)`, `repeat (...)`, `wait (...)`, `default:`) (R11-M6)."""
    cur = s.strip()
    while cur:
        # `always @(...)` / `always @*` / `always_ff @(...)`
        m_al = re.match(r"^(?:always|always_ff)\s*@\s*(?:\*|\()", cur)
        if m_al:
            if cur[m_al.end() - 1] == "(":
                c_end = _find_matching_paren(cur, m_al.end() - 1)
                if c_end < 0:
                    return ""
                cur = cur[c_end + 1 :].strip()
            else:
                cur = cur[m_al.end() :].strip()
            continue
        m_kw_p = re.match(r"^(?:if|for|while|repeat|wait)\s*\(", cur)
        if m_kw_p:
            c_end = _find_matching_paren(cur, m_kw_p.end() - 1)
            if c_end < 0:
                return ""
            cur = cur[c_end + 1 :].strip()
            continue
        m_blk = re.match(
            r"^(?:always_comb|always_latch|initial|final|else|begin(?:\s*:\s*[A-Za-z_][A-Za-z0-9_$]*)?|end|default\s*:)(?![A-Za-z0-9_$])",
            cur,
        )
        if m_blk:
            cur = cur[m_blk.end() :].strip()
            continue
        break
    return cur


_VERILOG_PORT_DIRS = frozenset({"input", "output", "inout"})
_VERILOG_PARAM_KWS = frozenset({"parameter", "localparam"})
_VERILOG_NET_TYPES = frozenset({"wire", "tri", "wand", "wor", "supply0", "supply1"})
_VERILOG_VAR_TYPES = frozenset({"reg", "logic", "bit", "byte", "shortint", "int", "longint", "integer", "real", "realtime", "time"})
_VERILOG_SIGN_KWS = frozenset({"signed", "unsigned"})
_VERILOG_DECL_TYPE_KWS = _VERILOG_PORT_DIRS | _VERILOG_PARAM_KWS | _VERILOG_NET_TYPES | _VERILOG_VAR_TYPES | _VERILOG_SIGN_KWS | frozenset({"const", "var"})


_VERILOG_ATOM_INT_TYPES = frozenset({"byte", "shortint", "int", "longint", "integer", "real", "realtime", "time"})


def _parse_verilog_decl_header_and_names(s: str) -> tuple[bool, int | None, list[tuple[str, bool]]]:
    """Strictly parse an IEEE-1364 / SV declaration header (`wire [3:0] y`, `output reg [7:0] u`, `parameter [3:0] P`),
    rejecting illegal combinations (`wire reg a`, `integer [3:0] y`) and enforcing width <= 4096 (R12-M10/R13-M16/R13-M17)."""
    pos = 0
    n = len(s)

    def _peek_kw() -> tuple[str | None, int]:
        p = pos
        while p < n and s[p].isspace():
            p += 1
        m = re.match(r"[A-Za-z_][A-Za-z0-9_$]*", s[p:])
        return (m.group(0), p + m.end()) if m else (None, p)

    kw, nxt = _peek_kw()
    has_qual = False
    if kw in ("const", "var"):
        pos = nxt
        has_qual = True
        kw, nxt = _peek_kw()

    has_dir = False
    if kw in _VERILOG_PORT_DIRS:
        pos = nxt
        has_dir = True
        kw, nxt = _peek_kw()

    has_param = False
    has_net = False
    has_var = False
    base_type: str | None = None
    if kw in _VERILOG_PARAM_KWS:
        if has_dir or has_qual:
            return False, None, []
        pos = nxt
        has_param = True
        kw, nxt = _peek_kw()
        if kw in _VERILOG_VAR_TYPES:
            base_type = kw
            pos = nxt
            has_var = True
            kw, nxt = _peek_kw()
    elif kw in _VERILOG_NET_TYPES:
        base_type = kw
        pos = nxt
        has_net = True
        kw, nxt = _peek_kw()
        if kw == "logic":
            pos = nxt
            kw, nxt = _peek_kw()
    elif kw in _VERILOG_VAR_TYPES:
        base_type = kw
        pos = nxt
        has_var = True
        kw, nxt = _peek_kw()

    if not (has_dir or has_param or has_net or has_var):
        return False, None, []

    if kw in _VERILOG_SIGN_KWS:
        pos = nxt
        kw, nxt = _peek_kw()

    if kw in _VERILOG_DECL_TYPE_KWS:
        return False, None, []

    # Optional packed range `[msb:lsb]` — FORBIDDEN on integer atom types (`integer [3:0] y`, R13-M16)
    # and FORBIDDEN to use expression indexed part-select (`+:` / `-:`, R14-M23)!
    rng_start = pos
    ok_rng, pos = _parse_verilog_select_chain(s, pos)
    if not ok_rng:
        return False, None, []
    rng_txt = s[rng_start:pos].strip()
    if rng_txt:
        if base_type in _VERILOG_ATOM_INT_TYPES:
            return False, None, []
        if "+:" in rng_txt or "-:" in rng_txt:
            return False, None, []
        # Every bracket group in a packed declaration range MUST be `[expr : expr]`
        if not re.fullmatch(r"(?:\[\s*[^\[\]:]+\s*:\s*[^\[\]:]+\s*\]\s*)+", rng_txt):
            return False, None, []
    packed_w: int | None = None
    if rng_txt:
        m_w = re.fullmatch(r"\[\s*([0-9]+)\s*:\s*([0-9]+)\s*\]", rng_txt)
        if m_w:
            w_calc = abs(int(m_w.group(1)) - int(m_w.group(2))) + 1
            if w_calc > MAX_VERILOG_LITERAL_WIDTH:
                raise SemanticError(
                    f"SEMANTIC_E_BUDGET: Verilog declaration width {w_calc} exceeds {MAX_VERILOG_LITERAL_WIDTH} bits (R13-M17)"
                )
            packed_w = w_calc
    else:
        if base_type in ("integer", "int"):
            packed_w = 32
        elif base_type in ("byte",):
            packed_w = 8
        elif base_type in ("shortint",):
            packed_w = 16
        elif base_type in ("longint", "time"):
            packed_w = 64
        elif not has_param and (has_net or has_dir or base_type in ("reg", "logic", "bit")):
            packed_w = 1

    rest = s[pos:].strip()
    if not rest:
        return False, None, []
    decl_items = [d.strip() for d in rest.split(",")]
    names: list[tuple[str, bool]] = []
    for item in decl_items:
        if not item:
            return False, None, []
        m_id = re.match(r"^([A-Za-z_][A-Za-z0-9_$]*)", item)
        if not m_id or m_id.group(1) in _VERILOG_KEYWORDS:
            return False, None, []
        ok_u, u_end = _parse_verilog_select_chain(item, m_id.end())
        if not ok_u or item[u_end:].strip() != "":
            return False, None, []
        unpacked_txt = item[m_id.end() : u_end].strip()
        if "+:" in unpacked_txt or "-:" in unpacked_txt:
            return False, None, []
        has_unpacked = bool(unpacked_txt)
        names.append((m_id.group(1), has_unpacked))
    return True, packed_w, names


def _is_valid_verilog_decl_lhs(s: str) -> bool:
    ok, _, _ = _parse_verilog_decl_header_and_names(s)
    return ok


_VERILOG_SCOPE_KW_RE = re.compile(
    r"(?<![A-Za-z0-9_$])(begin|end|function|endfunction|task|endtask)(?![A-Za-z0-9_$])"
)
_VERILOG_LEAD_END_RE = re.compile(r"^(?:\s*(?:end|endfunction|endtask)(?![A-Za-z0-9_$]))+")


def _iter_verilog_stmts_with_depth(scope_src: str) -> list[tuple[int, str, int]]:
    """Single-pass O(N) Verilog statement & block-depth tokenizer (R15-M17 / R15-L3 / R14-M22).
    For every semicolon-separated segment, advances past leading `end`/`endfunction`/`endtask`
    tokens BEFORE recording `eff_depth`, then updates running `depth` across the remainder of
    the segment — eliminating quadratic prefix re-scans and preserving declarations right after `end`."""
    out: list[tuple[int, str, int]] = []
    depth = 0
    for seg_off, seg in _split_verilog_top_level_stmts(scope_src):
        m_lead = _VERILOG_LEAD_END_RE.match(seg)
        lead_end = m_lead.end() if m_lead else 0
        if lead_end > 0:
            for km in _VERILOG_SCOPE_KW_RE.finditer(seg[:lead_end]):
                if km.group(1) in ("end", "endfunction", "endtask"):
                    depth = max(0, depth - 1)
        rest = seg[lead_end:]
        opens_in_lhs = bool(
            re.search(r"(?<![A-Za-z0-9_$])(?:begin|function|task)(?![A-Za-z0-9_$])", rest.split("=", 1)[0])
        )
        eff_depth = depth + (1 if opens_in_lhs else 0)
        out.append((seg_off, seg, eff_depth))
        for km in _VERILOG_SCOPE_KW_RE.finditer(rest):
            if km.group(1) in ("begin", "function", "task"):
                depth += 1
            else:
                depth = max(0, depth - 1)
    return out


def _collect_verilog_decl_widths(
    scope_src: str,
    stmts_with_depth: list[tuple[int, str, int]] | None = None,
) -> dict[str, tuple[int, bool]]:
    """Collect module-level `(packed_width, has_unpacked_dims)` in O(N), inheriting ANSI port
    widths (`output [7:0] a, b`, R14-L1), keeping module declarations immediately following `end`
    (R15-L3), and isolating nested `begin..end` declarations (R14-M22/R15-M17)."""
    widths: dict[str, tuple[int, bool]] = {}
    for m_mod in re.finditer(r"(?<![A-Za-z0-9_$])module\s+[A-Za-z_][A-Za-z0-9_$]*\s*(?:#\s*\([^)]*\)\s*)?\(", scope_src):
        open_p = m_mod.end() - 1
        close_p = _find_matching_paren(scope_src, open_p)
        if close_p < 0:
            continue
        port_list = scope_src[open_p + 1 : close_p]
        last_ansi_pw: int | None = None
        for p_item in port_list.split(","):
            item_s = p_item.strip()
            if not item_s:
                continue
            ok, pw, names = _parse_verilog_decl_header_and_names(item_s)
            if ok:
                last_ansi_pw = pw
                if pw is not None:
                    for nm, has_u in names:
                        widths[nm] = (pw, has_u)
            elif last_ansi_pw is not None:
                m_id = re.match(r"^([A-Za-z_][A-Za-z0-9_$]*)", item_s)
                if m_id and m_id.group(1) not in _VERILOG_KEYWORDS:
                    ok_u, u_end = _parse_verilog_select_chain(item_s, m_id.end())
                    if ok_u and item_s[u_end:].strip() == "":
                        u_txt = item_s[m_id.end() : u_end].strip()
                        if "+:" not in u_txt and "-:" not in u_txt:
                            widths[m_id.group(1)] = (last_ansi_pw, bool(u_txt))
            else:
                last_ansi_pw = None
    items = stmts_with_depth if stmts_with_depth is not None else _iter_verilog_stmts_with_depth(scope_src)
    for _, seg, eff_depth in items:
        if eff_depth > 0:
            continue
        lhs_raw = seg.split("=", 1)[0]
        body = _strip_verilog_stmt_prefixes(lhs_raw)
        if not body:
            continue
        ok, pw, names = _parse_verilog_decl_header_and_names(body)
        if ok and pw is not None:
            for nm, has_u in names:
                widths[nm] = (pw, has_u)
    return widths


def _infer_verilog_lhs_width(lhs: str, decl_widths: dict[str, tuple[int, bool]]) -> int | None:
    body = _strip_verilog_stmt_prefixes(lhs)
    if not body:
        return None
    m_asg = re.match(r"^assign(?![A-Za-z0-9_$])\s+(.*)$", body, re.DOTALL)
    if m_asg:
        target = m_asg.group(1).strip()
    else:
        first_w = re.match(r"^([A-Za-z_][A-Za-z0-9_$]*)", body)
        if first_w and first_w.group(1) in _VERILOG_DECL_TYPE_KWS:
            ok, pw, _ = _parse_verilog_decl_header_and_names(body)
            return pw if ok else None
        target = body
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$]*", target):
        info = decl_widths.get(target)
        return info[0] if info is not None else None
    m_slice = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_$]*)\s*\[\s*([0-9]+)\s*:\s*([0-9]+)\s*\]", target)
    if m_slice:
        w_calc = abs(int(m_slice.group(2)) - int(m_slice.group(3))) + 1
        if w_calc > MAX_VERILOG_LITERAL_WIDTH:
            raise SemanticError(
                f"SEMANTIC_E_BUDGET: Verilog slice width {w_calc} exceeds {MAX_VERILOG_LITERAL_WIDTH} bits (R13-M17)"
            )
        return w_calc
    m_idx = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_$]*)\s*\[\s*([^\[\]:]+)\s*\]", target)
    if m_idx:
        # R13-M15 / R14-L2: Packed bit-select `y[1]` or dynamic `y[i]` on a packed vector (`has_unpacked=False`)
        # ALWAYS has static width 1! Unpacked array element-select `arr[i]` (`has_unpacked=True`) has element width `packed_w`.
        info = decl_widths.get(m_idx.group(1))
        if info is None:
            return None
        packed_w, has_unpacked = info
        return packed_w if has_unpacked else 1
    return None


def _split_verilog_module_scopes(struct_src: str) -> list[tuple[int, str]]:
    """Split Verilog source into per-module scopes so declarations never leak between modules (R13-M14)."""
    scopes: list[tuple[int, str]] = []
    mod_re = re.compile(r"(?<![A-Za-z0-9_$])module(?![A-Za-z0-9_$])")
    end_re = re.compile(r"(?<![A-Za-z0-9_$])endmodule(?![A-Za-z0-9_$])")
    pos = 0
    while True:
        m_start = mod_re.search(struct_src, pos)
        if not m_start:
            if pos < len(struct_src) and struct_src[pos:].strip():
                scopes.append((pos, struct_src[pos:]))
            break
        if m_start.start() > pos and struct_src[pos : m_start.start()].strip():
            scopes.append((pos, struct_src[pos : m_start.start()]))
        m_end = end_re.search(struct_src, m_start.end())
        if not m_end:
            scopes.append((m_start.start(), struct_src[m_start.start() :]))
            break
        scopes.append((m_start.start(), struct_src[m_start.start() : m_end.end()]))
        pos = m_end.end()
    return scopes


def _is_valid_verilog_assign_lhs(lhs: str, *, is_nonblocking: bool) -> bool:
    """Strictly parse the COMPLETE supported Verilog LHS before exporting RHS constants (R10-M5/R11-M6/R12-M10/R13-M16)."""
    body = _strip_verilog_stmt_prefixes(lhs)
    if not body:
        return False
    m_asg = re.match(r"^assign(?![A-Za-z0-9_$])\s+(.*)$", body, re.DOTALL)
    if m_asg:
        if is_nonblocking:
            return False
        return _is_valid_verilog_lvalue(m_asg.group(1))
    first_w = re.match(r"^([A-Za-z_][A-Za-z0-9_$]*)", body)
    if first_w and first_w.group(1) in _VERILOG_DECL_TYPE_KWS:
        if is_nonblocking:
            return False
        return _is_valid_verilog_decl_lhs(body)
    return _is_valid_verilog_lvalue(body)


def _find_verilog_top_level_assign_rhs(seg: str) -> tuple[int, str, str] | None:
    """Locate a genuine Verilog assignment (`=` or non-blocking `<=`) at depth 0 (outside `(...)`/`[...]`/`{...}`)
    with a validated assignable LHS target, returning `(rhs_off, rhs_txt, lhs_txt)` (R9-M5..R12-M11)."""
    p_depth = 0
    b_depth = 0
    c_depth = 0
    n = len(seg)
    i = 0
    while i < n:
        ch = seg[i]
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            p_depth = max(0, p_depth - 1)
        elif ch == "[":
            b_depth += 1
        elif ch == "]":
            b_depth = max(0, b_depth - 1)
        elif ch == "{":
            c_depth += 1
        elif ch == "}":
            c_depth = max(0, c_depth - 1)
        elif p_depth == 0 and b_depth == 0 and c_depth == 0:
            if ch == "<" and i + 1 < n and seg[i + 1] == "=" and not (i + 2 < n and seg[i + 2] == "="):
                lhs = seg[:i].strip()
                if _is_valid_verilog_assign_lhs(lhs, is_nonblocking=True):
                    rhs_start = i + 2
                    while rhs_start < n and seg[rhs_start] in " \t\r\n":
                        rhs_start += 1
                    return rhs_start, seg[rhs_start:], lhs
                i += 2
                continue
            if (
                ch == "="
                and (i == 0 or seg[i - 1] not in ("=", "!", "<", ">"))
                and (i + 1 == n or seg[i + 1] != "=")
            ):
                lhs = seg[:i].strip()
                if _is_valid_verilog_assign_lhs(lhs, is_nonblocking=False):
                    rhs_start = i + 1
                    while rhs_start < n and seg[rhs_start] in " \t\r\n":
                        rhs_start += 1
                    return rhs_start, seg[rhs_start:], lhs
        i += 1
    return None


def _analyze_verilog_ast(
    active_src: str,
    orig_spans: list[tuple[int, int]],
) -> tuple[list[tuple[int, int, int | None, int]], list[dict[str, Any]]]:
    """Scan active Verilog statements per module scope on string/comment/escaped-ident masked structural view,
    publishing ONLY IEEE-1364 context-width-exact constant evaluations on complete parses (R8-M5..R13-M17)."""
    constants: list[tuple[int, int, int | None, int]] = []
    hazards: list[dict[str, Any]] = []
    struct_src = _mask_verilog_structural_view(active_src)
    line_starts = [0]
    nl_pos = struct_src.find("\n")
    while nl_pos >= 0:
        line_starts.append(nl_pos + 1)
        nl_pos = struct_src.find("\n", nl_pos + 1)

    for scope_base, scope_txt in _split_verilog_module_scopes(struct_src):
        stmts_with_depth = _iter_verilog_stmts_with_depth(scope_txt)
        decl_widths = _collect_verilog_decl_widths(scope_txt, stmts_with_depth)
        for seg_off, seg, eff_depth in stmts_with_depth:
            seg_base = scope_base + seg_off
            found = _find_verilog_top_level_assign_rhs(seg)
            is_assign_rhs = found is not None
            lhs_w: int | None = None
            if found is not None:
                rhs_off, expr_txt, lhs_txt = found
                expr_base = seg_base + rhs_off
                lhs_w = _infer_verilog_lhs_width(lhs_txt, {} if eff_depth > 0 else decl_widths)
            else:
                expr_txt = seg
                expr_base = seg_base
            toks: list[tuple[str, str, int, int, int]] = []
            for tm in _VLOG_TOK_RE.finditer(expr_txt):
                cs = expr_base + tm.start()
                ce = expr_base + tm.end()
                orig_sb = orig_spans[cs][0] if cs < len(orig_spans) else 0
                orig_eb = orig_spans[ce - 1][1] if (ce > cs and ce - 1 < len(orig_spans)) else orig_sb
                tok_line = bisect.bisect_right(line_starts, cs)
                toks.append((tm.lastgroup or "", tm.group(0), orig_sb, orig_eb, tok_line))
            if not toks:
                continue
            parser = _VerilogExprParser(toks)
            try:
                root = parser.parse_expr()
                if is_assign_rhs and (not parser.parse_failed) and parser.pos == len(toks):
                    constants.extend(parser.collect_constants(root, lhs_width=lhs_w))
            except RecursionError:
                raise SemanticError("SEMANTIC_E_BUDGET: Verilog expression recursion limit exceeded (SEC-P18-L3)") from None
            hazards.extend(parser.hazards)
    return constants, hazards


# ---------------------------------------------------------------------------
# Engine C: JavaScript / TypeScript Fail-Closed Conservative Comment Masker
# ---------------------------------------------------------------------------

_JS_LINE_TERMS = frozenset({"\n", "\r", "\u2028", "\u2029"})
# Punctuators (plus BOF "") after which `/` can ONLY start a RegExp literal in ALL of
# ECMAScript 2024, TypeScript, JSX, and TSX (division `/` is a syntax error). Notably excludes
# `!` (TypeScript postfix non-null assertion `x! / 2`), `)`, `]`, `}`, `+`, `-`, `<`, `>`, `.`.
_JS_REGEX_ONLY_PREV = frozenset({"", "=", "(", "[", "{", ",", ";", ":", "?", "~", "&", "|", "^"})


def _mask_js_ts_semantic(
    source: str,
    *,
    allow_jsx: bool = True,
    is_tsx: bool = False,
    is_esm: bool = False,
) -> tuple[str, list[tuple[int, int]]]:
    """
    Fail-closed comment-only masker for JS/TS/JSX/TSX (SEC-P18-H2 / Mythos R8 H1+M1).

    Returns `(masked_source, char_uncertain_ranges)` where `masked_source` is 1:1 in code points
    with `source` and `char_uncertain_ranges` lists every half-open character interval `[s, e)`
    where comment masking was suppressed or aborted fail-closed (so positive `must_be_absent=0`
    claims inside those ranges are refused with `incomplete_preprocessing_refused`).

    Soundness invariants:
      - NEVER blanks string literals, template literals, regex literals, or code — ONLY proven
        `#!` hashbangs (offset 0 or after a leading UTF-8 BOM U+FEFF), `//`, and `/* ... */`.
      - Only scans a regex literal when `not line_has_slash` AND the prior non-whitespace,
        non-comment character is in `_JS_REGEX_ONLY_PREV` (mathematically impossible to precede
        division in JS/TS/JSX/TSX); an unclosed regex breaks fail-closed immediately.
      - Whenever `tpl_brace_stack` is non-empty (inside `${...}`), `line_has_slash` is ALWAYS
        False; any ambiguous `/`, JSX `<`, `<!--`, or `-->` breaks fail-closed immediately.
      - Once ANY multiline-ambiguous construct is seen (JSX `<`, `<!--`, `-->`, unmasked `/*`
        after `/`, backtick after `/`, `\\`+LineTerm or U+2028/U+2029 after `/`, or unterminated
        single/double-quoted string), the masker records `[break_pos, len(source))` as an
        uncertain positive range and breaks immediately, leaving all remaining bytes unmasked.
    """
    del is_tsx, is_esm  # Soundness holds identically across all JS/MJS/CJS/JSX/TS/MTS/CTS/TSX dialects.
    n = len(source)
    out = list(source)
    char_uncertain_ranges: list[tuple[int, int]] = []
    i = 0
    # Strip a single leading UTF-8 BOM U+FEFF before ECMA-262 §12.5 HashbangComment check
    # (browsers, Node CJS, and tsc strip leading U+FEFF before lexing `#!`), and blank the
    # hashbang line to spaces so neither backticks nor positive claims can abuse `#!...`.
    if i < n and source[i] == "\ufeff":
        i += 1
    if source.startswith("#!", i):
        while i < n and source[i] not in _JS_LINE_TERMS:
            out[i] = " "
            i += 1

    # Template expression brace depth stack: non-empty iff currently inside `${ ... }` of a template literal.
    tpl_brace_stack: list[int] = []
    line_has_slash = False
    prev_sig = ""
    break_pos: int | None = None

    def _scan_template_tail(pos: int) -> tuple[int, str]:
        """Scan template literal text starting at `pos` until unescaped `${` or closing backtick (never masks)."""
        j = pos
        while j < n:
            ch = source[j]
            if ch == "\\" and j + 1 < n:
                if source[j + 1] == "\r" and j + 2 < n and source[j + 2] == "\n":
                    j += 3
                else:
                    j += 2
                continue
            if ch == "$" and j + 1 < n and source[j + 1] == "{":
                tpl_brace_stack.append(0)
                return j + 2, "{"
            if ch == "`":
                return j + 1, ")"
            j += 1
        return j, ")"

    while i < n:
        c = source[i]
        if c in _JS_LINE_TERMS:
            # On a tainted line (after ambiguous `/`), U+2028/U+2029 could lie inside an ES2019 string
            # continuing onto the next line — fail closed immediately.
            if line_has_slash and c in ("\u2028", "\u2029"):
                break_pos = i
                break
            if line_has_slash:
                # Mythos R9 H1/M1: tainted-line text (e.g. suppressed `// note,`) MUST NOT pollute
                # `prev_sig` across a newline; reset to sentinel outside `_JS_REGEX_ONLY_PREV`.
                prev_sig = "\x00"
            line_has_slash = False
            i += 1
            continue
        # On a tainted line, `\` immediately before a line terminator could continue a real string
        # across the newline — fail closed immediately.
        if line_has_slash and c == "\\" and i + 1 < n and source[i + 1] in _JS_LINE_TERMS:
            break_pos = i
            break
        # Annex B SingleLineHTMLOpenComment (`<!--`) is ambiguous between Script comment and ESM expr.
        if c == "<" and source[i : i + 4] == "<!--":
            break_pos = i
            break
        # In JSX-capable files, `<` may open multiline JSX child text (`<div>\n/* {eval(p)} */\n</div>`).
        if c == "<" and allow_jsx:
            break_pos = i
            break
        # Annex B SingleLineHTMLCloseComment (`-->`) may comment out the rest of a line after `/*\n*/` or BOL.
        if c == "-" and source[i : i + 3] == "-->":
            break_pos = i
            break
        # Single-line comment `// ...` (masked ONLY when proven unambiguous; on a tainted line record
        # `[i, line_end)` as uncertain for positive claims while still scanning the line for breaks).
        if c == "/" and i + 1 < n and source[i + 1] == "/":
            if not line_has_slash:
                while i < n and source[i] not in _JS_LINE_TERMS:
                    out[i] = " "
                    i += 1
                continue
            le = i + 2
            while le < n and source[le] not in _JS_LINE_TERMS:
                le += 1
            if not char_uncertain_ranges or char_uncertain_ranges[-1][1] < le:
                char_uncertain_ranges.append((i, le))
            # Mythos R10 H1/M1: advance by 1 (never 2!) on a tainted line so `//*` (closing `/`
            # of an unrecognized regex immediately followed by `/*`) still hits the `/*` break!
            i += 1
            continue
        # Block comment `/* ... */` (masked ONLY when proven unambiguous; after ambiguous `/` could
        # start a real multiline block comment containing quotes/backticks, so fail closed immediately).
        if c == "/" and i + 1 < n and source[i + 1] == "*":
            if line_has_slash:
                break_pos = i
                break
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if source[i] not in _JS_LINE_TERMS:
                    out[i] = " "
                i += 1
            continue
        # Non-comment `/`: if untainted and preceded by a strictly regex-forcing punctuator, scan the
        # single-line regex literal (without masking); otherwise taint line (or break inside `${...}`).
        if c == "/":
            if not line_has_slash and prev_sig in _JS_REGEX_ONLY_PREV:
                j = i + 1
                in_class = False
                closed = False
                while j < n:
                    ch = source[j]
                    if ch in _JS_LINE_TERMS:
                        break
                    if ch == "\\":
                        if j + 1 < n and source[j + 1] not in _JS_LINE_TERMS:
                            j += 2
                            continue
                        break
                    if in_class:
                        if ch == "]":
                            in_class = False
                        j += 1
                        continue
                    if ch == "[":
                        in_class = True
                        j += 1
                        continue
                    if ch == "/":
                        j += 1
                        closed = True
                        break
                    j += 1
                if not closed:
                    break_pos = i
                    break
                i = j
                prev_sig = ")"
                continue
            if tpl_brace_stack:
                break_pos = i
                break
            line_has_slash = True
            prev_sig = "\x00"
            i += 1
            continue
        # Backtick template literal: on a tainted line (e.g. `` /`/ `` or `/"/.test(s); const t = \``),
        # fail closed immediately so a real or fake template cannot desync later lines.
        if c == "`":
            if line_has_slash:
                break_pos = i
                break
            i, prev_sig = _scan_template_tail(i + 1)
            continue
        # Single- and double-quoted strings: tracked ONLY on untainted lines (never masked).
        if c in ("'", '"'):
            if line_has_slash:
                i += 1
                continue
            q = c
            q_start = i
            i += 1
            unterminated = False
            while i < n:
                ch = source[i]
                if ch == "\\" and i + 1 < n:
                    if source[i + 1] == "\r" and i + 2 < n and source[i + 2] == "\n":
                        i += 3
                    else:
                        i += 2
                    continue
                if ch == q:
                    i += 1
                    break
                if ch in ("\n", "\r"):
                    unterminated = True
                    break
                i += 1
            if unterminated:
                break_pos = q_start
                break
            prev_sig = ")"
            continue
        if c == "{" and tpl_brace_stack:
            tpl_brace_stack[-1] += 1
            prev_sig = "{"
            i += 1
            continue
        if c == "}" and tpl_brace_stack:
            if tpl_brace_stack[-1] == 0:
                tpl_brace_stack.pop()
                i, prev_sig = _scan_template_tail(i + 1)
                continue
            tpl_brace_stack[-1] -= 1
            prev_sig = "}"
            i += 1
            continue
        if not line_has_slash and not c.isspace() and c != "\ufeff":
            prev_sig = c
        i += 1

    if break_pos is not None and break_pos < n:
        char_uncertain_ranges.append((break_pos, n))
    return "".join(out), char_uncertain_ranges


# ---------------------------------------------------------------------------
# Engine D & E: Python (stdlib tokenize + ast), POSIX Shell, YAML 1.2
# ---------------------------------------------------------------------------

def _mask_python_semantic(source: str) -> tuple[str, list[str]]:
    # SEC-P18-H2: Compute row offsets using exact `io.StringIO(source).readline` boundaries matching `tokenize.generate_tokens`!
    buf = io.StringIO(source)
    lines: list[str] = []
    offsets = [0]
    while True:
        ln = buf.readline()
        if not ln:
            break
        lines.append(ln)
        offsets.append(offsets[-1] + len(ln))
    out = list(source)
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.COMMENT:
                sr, sc = tok.start
                er, ec = tok.end
                if 1 <= sr <= len(lines) and 1 <= er <= len(lines):
                    s_idx = offsets[sr - 1] + sc
                    e_idx = offsets[er - 1] + ec
                    for k in range(s_idx, min(e_idx, len(out))):
                        if out[k] != "\n":
                            out[k] = " "
    except (tokenize.TokenError, IndentationError, SyntaxError, RecursionError) as exc:
        raise SemanticError(f"SEMANTIC_E_PY_TOKENIZE: Python lexical/indentation error ({exc})") from None

    calls: list[str] = []
    try:
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name):
                    calls.append(fn.id)
                elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                    calls.append(f"{fn.value.id}.{fn.attr}")
    except (SyntaxError, RecursionError):
        pass
    return "".join(out), sorted(set(calls))


def _mask_shell_comments(source: str) -> str:
    """Mask POSIX/bash `#` comments respecting quotes, `$'...'`, nested `$(...)`/`${...}` inside quotes, and heredocs."""
    n = len(source)
    out = list(source)
    i = 0
    # Context stack entries: "sq", "ansic_sq", "dq", ("cmdsub", paren_depth), ("param", brace_depth)
    ctx_stack: list[Any] = []
    at_boundary = True
    pending_heredocs: list[tuple[str, bool]] = []

    def _consume_heredocs(pos: int) -> int:
        p = pos
        for delim, strip_tabs in pending_heredocs:
            while p < n:
                nl = source.find("\n", p)
                line_end = n if nl < 0 else nl
                raw_ln = source[p:line_end]
                cmp_ln = raw_ln.rstrip("\r")
                if strip_tabs:
                    cmp_ln = cmp_ln.lstrip("\t")
                p = n if nl < 0 else nl + 1
                if cmp_ln == delim:
                    break
        pending_heredocs.clear()
        return p

    def _note_cmdsub_word_consumed() -> None:
        if ctx_stack and isinstance(ctx_stack[-1], list) and ctx_stack[-1][0] == "cmdsub":
            top_cs = ctx_stack[-1]
            if top_cs[2] and top_cs[2][-1][0] == "in_wait_word" and top_cs[1] == top_cs[2][-1][1]:
                top_cs[2][-1][0] = "in_wait_in"
            top_cs[3] = False
            top_cs[4] = 0

    while i < n:
        c = source[i]
        top = ctx_stack[-1] if ctx_stack else None

        if top == "ansic_sq":
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == "'":
                ctx_stack.pop()
                _note_cmdsub_word_consumed()
            at_boundary = False
            i += 1
            continue

        if top == "sq":
            if c == "'":
                ctx_stack.pop()
                _note_cmdsub_word_consumed()
            at_boundary = False
            i += 1
            continue

        if top == "dq":
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == "`":
                ctx_stack.append("bq")
                at_boundary = True
                i += 1
                continue
            if c == "$" and i + 1 < n and source[i + 1] == "(":
                ctx_stack.append(["cmdsub", 0, [], True, 0])
                at_boundary = True
                i += 2
                continue
            if c == "$" and i + 1 < n and source[i + 1] == "{":
                ctx_stack.append(["param", 0])
                at_boundary = False
                i += 2
                continue
            if c == '"':
                ctx_stack.pop()
                _note_cmdsub_word_consumed()
            at_boundary = False
            i += 1
            continue

        # Top-level, inside `...` backtick substitution, $(...) cmdsub, or ${...} parameter expansion
        if c == "\\" and i + 1 < n:
            at_boundary = False
            i += 2
            continue
        if top == "bq" and c == "`":
            ctx_stack.pop()
            _note_cmdsub_word_consumed()
            at_boundary = False
            i += 1
            continue
        if c == "`":
            ctx_stack.append("bq")
            at_boundary = True
            i += 1
            continue
        if c == "$" and i + 1 < n and source[i + 1] == "'":
            ctx_stack.append("ansic_sq")
            at_boundary = False
            i += 2
            continue
        if c == "$" and i + 1 < n and source[i + 1] == "(":
            ctx_stack.append(["cmdsub", 0, [], True, 0])
            at_boundary = True
            i += 2
            continue
        if c == "$" and i + 1 < n and source[i + 1] == "{":
            ctx_stack.append(["param", 0])
            at_boundary = False
            i += 2
            continue
        if isinstance(top, list) and top[0] == "cmdsub":
            case_st: list[list[Any]] = top[2]
            in_case_pat = bool(case_st and case_st[-1][0] == "pat" and top[1] == case_st[-1][1])
            if c == ";" and i + 1 < n and source[i + 1] == ";":
                if case_st and case_st[-1][0] == "body" and top[1] == case_st[-1][1]:
                    case_st[-1][0] = "pat"
                    case_st[-1][2] = False
                    top[3] = False
                else:
                    top[3] = True
                top[4] = 0
                at_boundary = True
                i += 3 if (i + 2 < n and source[i + 2] == "&") else 2
                continue
            if c == ";" and i + 1 < n and source[i + 1] == "&":
                if case_st and case_st[-1][0] == "body" and top[1] == case_st[-1][1]:
                    case_st[-1][0] = "pat"
                    case_st[-1][2] = False
                    top[3] = False
                else:
                    top[3] = True
                top[4] = 0
                at_boundary = True
                i += 2
                continue
            if c == "|" and in_case_pat:
                # Pattern alternator `a|case)` / `a|esac)` stays inside pattern list, NOT command position.
                case_st[-1][2] = True
                top[3] = False
                top[4] = 0
            elif c in (";", "|", "&", "\n"):
                if not in_case_pat:
                    top[3] = True
                top[4] = 0
            if c == "(":
                if in_case_pat:
                    case_st[-1][2] = True
                    top[3] = False
                    top[4] = 0
                else:
                    was_func_cand = top[4] == 1
                    top[1] += 1
                    top[3] = True
                    top[4] = 2 if was_func_cand else 0
                at_boundary = True
                i += 1
                continue
            if c == ")":
                if in_case_pat:
                    case_st[-1][0] = "body"
                    case_st[-1][2] = False
                    top[3] = True
                    top[4] = 0
                    at_boundary = True
                elif top[1] > 0:
                    top[1] -= 1
                    if top[4] == 2:
                        # Function definition `f() { ... }` / `f() case ...`: body starts in command position (Mythos R3 H2).
                        top[3] = True
                        top[4] = 0
                        at_boundary = True
                    else:
                        top[3] = False
                        top[4] = 0
                        at_boundary = False
                else:
                    ctx_stack.pop()
                    _note_cmdsub_word_consumed()
                    at_boundary = False
                i += 1
                continue
            if at_boundary and c not in " \t\r\n;|&()#'\"`":
                j = i
                while j < n and source[j] not in " \t\r\n;|&()#'\"`":
                    if source[j] == "\\" and j + 1 < n:
                        j += 2
                        continue
                    j += 1
                kw_tok = source[i:j]
                if case_st and case_st[-1][0] == "in_wait_word" and top[1] == case_st[-1][1]:
                    case_st[-1][0] = "in_wait_in"
                    top[3] = False
                    top[4] = 0
                    at_boundary = False
                    i = j
                    continue
                if case_st and case_st[-1][0] == "in_wait_in" and top[1] == case_st[-1][1] and kw_tok == "in":
                    case_st[-1][0] = "pat"
                    case_st[-1][2] = False
                    top[3] = False
                    top[4] = 0
                    at_boundary = True
                    i = j
                    continue
                if case_st and top[1] == case_st[-1][1] and kw_tok == "esac" and (
                    (case_st[-1][0] == "pat" and not case_st[-1][2])
                    or (case_st[-1][0] == "body" and top[3])
                ):
                    case_st.pop()
                    top[3] = False
                    top[4] = 0
                    at_boundary = False
                    i = j
                    continue
                if in_case_pat:
                    case_st[-1][2] = True
                    top[3] = False
                    top[4] = 0
                    at_boundary = False
                    i = j
                    continue
                if top[4] == 3:
                    # Function name after `function` keyword (`function f { ... }` or `function f() { ... }`)
                    top[3] = True
                    top[4] = 1
                    at_boundary = False
                    i = j
                    continue
                if top[4] == 5 and kw_tok == "{":
                    # `coproc NAME { ... }` enters compound command body in command position (Mythos R4 H2).
                    top[3] = True
                    top[4] = 0
                    at_boundary = False
                    i = j
                    continue
                if top[4] == 6:
                    # Loop variable name after `for` / `select` (`for y do ...` / `for y in ...`)
                    top[3] = False
                    top[4] = 7
                    at_boundary = False
                    i = j
                    continue
                if top[4] == 7 and kw_tok == "do":
                    # POSIX `for y do ... done` without `;` or `in` enters command position after `do` (Mythos R4 H2).
                    top[3] = True
                    top[4] = 0
                    at_boundary = False
                    i = j
                    continue
                if top[3]:
                    if kw_tok == "case":
                        case_st.append(["in_wait_word", top[1], False])
                        top[3] = False
                        top[4] = 0
                    elif kw_tok == "function":
                        top[3] = False
                        top[4] = 3
                    elif kw_tok == "coproc":
                        top[3] = True
                        top[4] = 4
                    elif kw_tok in ("for", "select"):
                        top[3] = False
                        top[4] = 6
                    elif kw_tok in ("if", "then", "elif", "else", "do", "while", "until", "!", "{", "time"):
                        top[3] = True
                        top[4] = 0
                    elif top[4] == 4:
                        # Word immediately after `coproc` (may be `coproc NAME { ... }` or simple command `coproc cmd ...`)
                        top[3] = False
                        top[4] = 5
                    else:
                        top[3] = False
                        top[4] = 1
                else:
                    top[4] = 0
                at_boundary = False
                i = j
                continue
        if isinstance(top, list) and top[0] == "param":
            if c == "{":
                top[1] += 1
                at_boundary = False
                i += 1
                continue
            if c == "}":
                if top[1] > 0:
                    top[1] -= 1
                else:
                    ctx_stack.pop()
                    _note_cmdsub_word_consumed()
                at_boundary = False
                i += 1
                continue
        if c == "'":
            ctx_stack.append("sq")
            at_boundary = False
            i += 1
            continue
        if c == '"':
            ctx_stack.append("dq")
            at_boundary = False
            i += 1
            continue
        in_param = isinstance(top, list) and top[0] == "param"
        if c == "<" and i + 1 < n and source[i + 1] == "<" and not (i + 2 < n and source[i + 2] == "<") and not in_param:
            j = i + 2
            strip_tabs = False
            if j < n and source[j] == "-":
                strip_tabs = True
                j += 1
            while j < n and source[j] in (" ", "\t"):
                j += 1
            delim_chars: list[str] = []
            while j < n and source[j] not in (" ", "\t", "\r", "\n", ";", "|", "&", ")", "("):
                if source[j] in ("'", '"'):
                    q_h = source[j]
                    j += 1
                    while j < n and source[j] != q_h and source[j] != "\n":
                        if q_h == '"' and source[j] == "\\" and j + 1 < n:
                            delim_chars.append(source[j + 1])
                            j += 2
                            continue
                        delim_chars.append(source[j])
                        j += 1
                    if j < n and source[j] == q_h:
                        j += 1
                elif source[j] == "\\" and j + 1 < n:
                    delim_chars.append(source[j + 1])
                    j += 2
                else:
                    delim_chars.append(source[j])
                    j += 1
            if delim_chars:
                pending_heredocs.append(("".join(delim_chars), strip_tabs))
                at_boundary = False
                i = j
                continue
        if c == "#" and at_boundary and not in_param:
            while i < n and source[i] != "\n" and not (top == "bq" and source[i] == "`"):
                out[i] = " "
                i += 1
            at_boundary = True
            continue
        if c == "\n":
            i += 1
            if pending_heredocs:
                i = _consume_heredocs(i)
            at_boundary = True
            continue
        at_boundary = c in " \t;|&()"
        i += 1
    return "".join(out)


def _strip_yaml_node_props(s: str) -> str:
    """Strip leading YAML 1.2 §6.9 node properties (`&anchor`, `!tag`, `!<verbatim>`) before a block-scalar header."""
    cur = s.lstrip(" \t")
    while cur:
        if cur.startswith("&"):
            m = re.match(r"^&[^\s,\[\]{}]+", cur)
            if not m:
                break
            cur = cur[m.end() :].lstrip(" \t")
        elif cur.startswith("!<"):
            end_v = cur.find(">")
            if end_v < 0:
                break
            cur = cur[end_v + 1 :].lstrip(" \t")
        elif cur.startswith("!"):
            m = re.match(r"^![^\s,\[\]{}]*", cur)
            if not m:
                break
            cur = cur[m.end() :].lstrip(" \t")
        else:
            break
    return cur


def _mask_yaml_comments(source: str) -> str:
    """YAML 1.2 (§6.8 / §6.9 / §7.3 / §8.1.1.1 / §8.2.1) stateful comment masker (L1/R4-L2..R10-L1):
    - Tracks flow nesting (`flow_depth`) so `,` opens a new scalar slot ONLY inside `[...]`/`{...}` (R10-L1).
    - Tracks node properties (`&anchor`, `!tag`, `!<verbatim>`) keeping scalar-start active for following
      quoted or block scalars (R10-L1).
    - Tracks multiline plain-scalar continuations and multiline single/double-quoted scalars.
    - Parses block-scalar headers (`|`, `>`, `|2-`, `- >2-`, `- "a:b": |2-`, `key: &lbl |`) and terminates
      them on dedent or column-0 `---`/`...` document markers."""
    out_lines: list[str] = []
    block_parent_indent: int | None = None
    block_min_indent: int | None = None
    in_sq = False
    in_dq = False
    flow_depth = 0
    flow_expect_scalar = True
    plain_scalar_indent: int | None = None
    _BLK_HDR_RE = re.compile(r"^[|>](?:[+-]([1-9])?|([1-9])[+-]?)?\s*$")

    for raw_ln in _split_c_physical_lines(source):
        if raw_ln.endswith("\r\n"):
            nl, line = "\r\n", raw_ln[:-2]
        elif raw_ln.endswith("\n"):
            nl, line = "\n", raw_ln[:-1]
        elif raw_ln.endswith("\r"):
            nl, line = "\r", raw_ln[:-1]
        else:
            nl, line = "", raw_ln
        stripped = line.lstrip(" ")
        indent = len(line) - len(stripped)

        is_doc_marker = indent == 0 and bool(re.match(r"^(?:---|\.\.\.)(?:\s|$)", line))
        if block_parent_indent is not None:
            # R9-L2: YAML 1.2 §9.1.2 column-0 document markers (`---` / `...`) ALWAYS end a block scalar!
            if is_doc_marker:
                block_parent_indent = None
                block_min_indent = None
                plain_scalar_indent = None
            elif stripped == "":
                out_lines.append(raw_ln)
                continue
            elif block_min_indent is None:
                if indent > block_parent_indent:
                    block_min_indent = indent
                    out_lines.append(raw_ln)
                    continue
                block_parent_indent = None
            elif indent >= block_min_indent:
                out_lines.append(raw_ln)
                continue
            else:
                block_parent_indent = None
                block_min_indent = None

        if is_doc_marker and not in_sq and not in_dq:
            flow_depth = 0
            flow_expect_scalar = True
            plain_scalar_indent = None

        # Mask YAML comments while persisting quote, flow, and plain-scalar-continuation state across lines
        chars = list(line)
        unquoted_mask = [False] * len(line)
        if in_sq or in_dq:
            at_scalar_start = False
        elif flow_depth > 0:
            at_scalar_start = flow_expect_scalar
        elif stripped == "" or stripped.startswith("#"):
            at_scalar_start = True
        elif (
            plain_scalar_indent is not None
            and indent > plain_scalar_indent
            and not is_doc_marker
            and not re.match(r"^(?:[-?](?:\s|$))", stripped)
        ):
            at_scalar_start = False
        else:
            plain_scalar_indent = None
            at_scalar_start = True

        ended_in_plain_scalar = False
        last_was_json_key = False
        i = 0
        while i < len(line):
            c = line[i]
            if in_sq:
                if c == "'":
                    if i + 1 < len(line) and line[i + 1] == "'":
                        i += 2
                        continue
                    in_sq = False
                    last_was_json_key = flow_depth > 0
                i += 1
                continue
            if in_dq:
                if c == "\\" and i + 1 < len(line):
                    i += 2
                    continue
                if c == '"':
                    in_dq = False
                    last_was_json_key = flow_depth > 0
                i += 1
                continue
            if c in (" ", "\t"):
                unquoted_mask[i] = True
                i += 1
                continue
            if c == "'" and at_scalar_start:
                in_sq = True
                at_scalar_start = False
                ended_in_plain_scalar = False
                last_was_json_key = False
                i += 1
                continue
            if c == '"' and at_scalar_start:
                in_dq = True
                at_scalar_start = False
                ended_in_plain_scalar = False
                last_was_json_key = False
                i += 1
                continue
            if c == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                for k in range(i, len(line)):
                    chars[k] = " "
                break
            # R10-L1: YAML 1.2 §6.9 node properties (`&anchor`, `!tag`, `!<verbatim>`) keep `at_scalar_start = True`!
            if at_scalar_start and c == "&":
                j = i + 1
                while j < len(line) and line[j] not in (" ", "\t", ",", "[", "]", "{", "}"):
                    j += 1
                for k in range(i, j):
                    unquoted_mask[k] = True
                i = j
                continue
            if at_scalar_start and c == "!":
                if i + 1 < len(line) and line[i + 1] == "<":
                    end_v = line.find(">", i + 2)
                    j = (end_v + 1) if end_v >= 0 else len(line)
                else:
                    j = i + 1
                    while j < len(line) and line[j] not in (" ", "\t", ",", "[", "]", "{", "}"):
                        j += 1
                for k in range(i, j):
                    unquoted_mask[k] = True
                i = j
                continue
            # Column-0 document marker `---` preserves `at_scalar_start = True` for inline root nodes (`--- "a # b"`)
            if i == 0 and flow_depth == 0 and is_doc_marker:
                for k in range(0, 3):
                    unquoted_mask[k] = True
                i = 3
                at_scalar_start = True
                ended_in_plain_scalar = False
                last_was_json_key = False
                continue

            unquoted_mask[i] = True
            if c in ("[", "{"):
                flow_depth += 1
                at_scalar_start = True
                ended_in_plain_scalar = False
                last_was_json_key = False
            elif c in ("]", "}"):
                flow_depth = max(0, flow_depth - 1)
                at_scalar_start = False
                ended_in_plain_scalar = False
                last_was_json_key = flow_depth > 0
            elif c == "," and flow_depth > 0:
                at_scalar_start = True
                ended_in_plain_scalar = False
                last_was_json_key = False
            elif c == ":" and (
                i + 1 == len(line)
                or line[i + 1] in (" ", "\t")
                or (flow_depth > 0 and (last_was_json_key or line[i + 1] in (",", "]", "}")))
            ):
                at_scalar_start = True
                ended_in_plain_scalar = False
                last_was_json_key = False
            elif c in ("-", "?") and flow_depth == 0 and at_scalar_start and (
                i + 1 == len(line) or line[i + 1] in (" ", "\t")
            ):
                at_scalar_start = True
                ended_in_plain_scalar = False
                last_was_json_key = False
            else:
                at_scalar_start = False
                ended_in_plain_scalar = True
                last_was_json_key = False
            i += 1
        masked_line = "".join(chars)

        if not in_sq and not in_dq:
            if flow_depth > 0:
                flow_expect_scalar = at_scalar_start
                plain_scalar_indent = None
            else:
                flow_expect_scalar = True
                pos = indent
                last_dash_col: int | None = None
                while pos < len(masked_line) and masked_line[pos] == "-" and (
                    pos + 1 == len(masked_line) or masked_line[pos + 1] in (" ", "\t")
                ):
                    last_dash_col = pos
                    pos += 1
                    while pos < len(masked_line) and masked_line[pos] in (" ", "\t"):
                        pos += 1
                content_col = pos
                rem = masked_line[content_col:]
                root_rem = (
                    rem[3:].lstrip(" \t")
                    if (last_dash_col is None and rem.startswith("---") and (len(rem) == 3 or rem[3] in (" ", "\t")))
                    else rem
                )
                m_direct = _BLK_HDR_RE.match(_strip_yaml_node_props(root_rem))
                entered_block = False
                if m_direct:
                    dig = m_direct.group(1) or m_direct.group(2)
                    if last_dash_col is not None:
                        block_parent_indent = last_dash_col
                        block_min_indent = (last_dash_col + int(dig)) if dig else None
                    else:
                        block_parent_indent = -1
                        block_min_indent = int(dig) if dig else None
                    entered_block = True
                else:
                    colon_idx = -1
                    for j in range(content_col, len(masked_line)):
                        if unquoted_mask[j] and masked_line[j] == ":" and (
                            j + 1 == len(masked_line) or masked_line[j + 1] in (" ", "\t")
                        ):
                            colon_idx = j
                            break
                    if colon_idx >= 0:
                        after_colon = _strip_yaml_node_props(masked_line[colon_idx + 1 :])
                        m_map = _BLK_HDR_RE.match(after_colon)
                        if m_map:
                            dig = m_map.group(1) or m_map.group(2)
                            block_parent_indent = content_col
                            block_min_indent = (content_col + int(dig)) if dig else None
                            entered_block = True
                if entered_block:
                    plain_scalar_indent = None
                elif stripped != "" and not stripped.startswith("#"):
                    if ended_in_plain_scalar:
                        if plain_scalar_indent is None:
                            plain_scalar_indent = content_col
                    else:
                        plain_scalar_indent = None
        out_lines.append(masked_line + nl)
    return "".join(out_lines)


# ---------------------------------------------------------------------------
# Unified Track 2 Semantic Evaluation Entrypoint
# ---------------------------------------------------------------------------

def _formula_implies_claim(
    safe_form: tuple[str, list[tuple[str, str, str]]],
    claim_form: tuple[str, list[tuple[str, str, str]]],
    *,
    int_lhs_set: set[str],
    unsigned_lhs_set: set[str] | None = None,
    float_lhs_set: set[str] | None = None,
) -> bool:
    """Exact propositional matching preserving AND/OR connective structure, unsigned step safety (R14-M5),
    IEEE-754 NaN non-complement on floats (R14-M6), and sound disjunction implication direction (R14-M7)."""
    s_kind, s_atoms_raw = safe_form
    u_set = unsigned_lhs_set or set()
    f_set = float_lhs_set or set()
    # R14-M6: Never form a relational complement over floating-point operands (`!(x >= 10)` admits NaN!)
    can_negate = not any(lhs in f_set for lhs, _, _ in s_atoms_raw)
    s_eq = _expand_int_step_atoms(set(s_atoms_raw), int_lhs_set=int_lhs_set, unsigned_lhs_set=u_set)
    r_kind: str | None = None
    r_eq: set[tuple[str, str, str]] = set()
    if can_negate:
        r_kind, r_atoms_raw = _negate_pred_formula(safe_form)
        r_eq = _expand_int_step_atoms(set(r_atoms_raw), int_lhs_set=int_lhs_set, unsigned_lhs_set=u_set)

    c_kind, c_atoms_raw = claim_form
    c_set = set(c_atoms_raw)
    c_eq = _expand_int_step_atoms(c_set, int_lhs_set=int_lhs_set, unsigned_lhs_set=u_set)
    if c_kind == "ATOM":
        atom = c_atoms_raw[0]
        if s_kind in ("ATOM", "AND") and atom in s_eq:
            return True
        if can_negate and r_kind in ("ATOM", "OR") and atom in r_eq:
            return True
        return False
    if c_kind == "AND":
        # Conjunction claim (`d >= 0 && d < 10`) matches ONLY a conjunctive SAFE formula (A && B && C ==> A && B)
        return s_kind == "AND" and c_set <= s_eq
    if c_kind == "OR":
        # R14-M7:
        # - For REJECTED bad-set `r_kind == "OR"` (`neg(safe_AND)`, e.g. `idx < 0 || idx >= 16`):
        #   every disjunct in claim is rejected iff `c_set <= r_eq`.
        # - For SAFE disjunction `s_kind == "OR"` (e.g. `x < 10 || x == 12 || x == 14`):
        #   `S ==> C` holds ONLY IF every allowed disjunct of S satisfies C (`set(s_atoms_raw) <= c_eq`),
        #   NEVER backwards (`c_set <= s_eq` would falsely let `14` reach the sink)!
        if can_negate and r_kind == "OR" and c_set <= r_eq:
            return True
        if s_kind in ("ATOM", "OR") and set(s_atoms_raw) <= c_eq:
            return True
        return False
    return False


def _helper_satisfies_absence_claim(
    needle: str,
    interproc: dict[str, Any] | None,
    *,
    has_span: bool = False,
    span_start: int = 0,
    eff_end: int = 0,
) -> int | None:
    """Bind proven interprocedural helper evidence strictly with PER-SINK UNIVERSAL QUANTIFICATION:
    for EVERY sink in `sinks_found`, AT LEAST ONE proven dominating helper guarding THAT SPECIFIC sink
    must directly imply the requested claim AND satisfy any span restriction (R15-M2/R15-M10)."""
    if not interproc or not interproc.get("guard_proven"):
        return None
    sinks_found = list(interproc.get("sinks_found") or [])
    if not sinks_found:
        return None
    proven_by_sink: dict[str, list[dict[str, Any]]] = {}
    for h in interproc.get("dominating_helpers", []):
        if h.get("guard_proven") and h.get("sink"):
            proven_by_sink.setdefault(str(h["sink"]), []).append(h)
    if any(sk not in proven_by_sink for sk in sinks_found):
        return None

    # R24-M1 / R25-M6: Strip ONLY comments in exact C/C++ mode (preserving C++17 raw strings & char literals!)
    is_cpp_h = (interproc.get("lang") == "cpp")
    clean_n = _mask_c_comments_only(needle, is_cpp=is_cpp_h).strip()
    if not clean_n:
        return None
    clean_no_lit = _strip_c_comments_and_strings(clean_n, is_cpp=is_cpp_h)

    def _span_ok(h: dict[str, Any]) -> int | None:
        cspan = h.get("call_orig_span")
        if has_span:
            if not (isinstance(cspan, list) and len(cspan) == 2):
                return None
            if not (cspan[0] >= span_start and cspan[1] <= eff_end):
                return None
            return int(cspan[0])
        return int(cspan[0]) if (isinstance(cspan, list) and len(cspan) == 2) else 0

    # 1. Owner-bound state-reset absence claim (`b->flags = 0;` or `memset(b, 0, sizeof(*b))`)
    m_rst = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*->\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*0\s*;?", clean_n)
    m_ms = re.fullmatch(
        r"memset\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*0\s*,\s*sizeof\s*\(\s*\*\s*\1\s*\)\s*\)\s*;?",
        clean_n,
    )
    if m_rst or m_ms:
        sink_offs: list[int] = []
        for sk in sinks_found:
            sk_off: int | None = None
            for h in proven_by_sink[sk]:
                off = _span_ok(h)
                if off is None:
                    continue
                traits = h.get("helper_traits") or {}
                gkind = str(h.get("guard_kind") or "")
                if not (gkind == "state_reset_invariant" or gkind.endswith(":state_reset_invariant")):
                    continue
                owner_resets = traits.get("proven_field_resets") or []
                owner_ms = traits.get("proven_memset_whole_paths") or []
                inv_fields = traits.get("invalidated_fields") or []
                inv_all = set(traits.get("invalidated_all_owners") or [])
                if m_rst:
                    base, fld = m_rst.group(1), m_rst.group(2)
                    if base not in inv_all and ([base, fld] in owner_resets or (base in owner_ms and [base, fld] not in inv_fields)):
                        sk_off = off
                        break
                if m_ms and m_ms.group(1) in owner_ms and m_ms.group(1) not in inv_all and not any(bp == m_ms.group(1) for bp, _ in inv_fields):
                    sk_off = off
                    break
            if sk_off is None:
                return None
            sink_offs.append(sk_off)
        return min(sink_offs) if sink_offs else None

    # Reject plain assignments or statements with `;` (outside literals, R24-M1/R25-M4..M6)
    if ";" in clean_no_lit or re.search(r"(?<![=!<>+\-*/%&|^])=(?!=)", clean_no_lit):
        return None

    # 2. Exact connective-preserving formula match PER SINK via direct Clang AST + `-O0`->IR oracle (R20..R25)!
    verified_claim_formulas = interproc.get("verified_claim_formulas") or {}
    verified_claim_asts = interproc.get("verified_claim_asts") or set()
    require_ast_verify = bool(interproc.get("ast_compile_ok"))
    has_macro_defs = bool(interproc.get("has_macro_defs"))
    parsed_sym_fallback = _parse_pred_formula(clean_n, clang_const_probe=None) if (not has_macro_defs and not require_ast_verify) else None

    sink_offs = []
    for sk in sinks_found:
        if require_ast_verify:
            if (sk, clean_n) not in verified_claim_asts or (sk, clean_n) not in verified_claim_formulas:
                return None
            parsed_claim = verified_claim_formulas[(sk, clean_n)]
        else:
            # Non-Clang fallback still rejects arbitrary function calls
            for cm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", clean_no_lit):
                if cm.group(1) not in _C_KEYWORDS and cm.group(1) not in ("__builtin_mul_overflow", "__builtin_add_overflow"):
                    return None
            parsed_claim = _parse_pred_formula(clean_n, clang_const_probe=None)
            if parsed_claim is None:
                return None
        claim_form = (parsed_claim[0], parsed_claim[1])
        claim_unsigned_lhs = parsed_claim[2]
        claim_leaf_dids: list[str | None] = parsed_claim[3] if len(parsed_claim) >= 5 else []
        decl_ids_by_hidx: dict[int, dict[int, str]] = parsed_claim[4] if len(parsed_claim) >= 5 else {}
        # Preserve symbolic fallback when `safe_formula` has a symbolic non-numeric RHS (e.g. `d < lim+1`, R15-M5)
        sym_fallback_here = (
            _parse_pred_formula(clean_n, clang_const_probe=None)
            if (not has_macro_defs and parsed_sym_fallback is None)
            else parsed_sym_fallback
        )
        sk_off = None
        for h in proven_by_sink[sk]:
            off = _span_ok(h)
            if off is None:
                continue
            gpaths = set(h.get("guarded_paths") or [])
            traits = h.get("helper_traits") or {}
            sf_raw = traits.get("safe_formula")
            if not traits.get("has_comparison") or not sf_raw:
                continue
            int_lhs_set = set(traits.get("int_lhs_paths") or [])
            unsigned_lhs_set = set(traits.get("unsigned_lhs_paths") or [])
            float_lhs_set = set(traits.get("float_lhs_paths") or [])
            safe_form = (sf_raw[0], [tuple(a) for a in sf_raw[1]])
            # R28-M1: Bind EACH proved atom of `safe_form` to its SPECIFIC formal-parameter argument's
            # Clang `referencedDecl.id` (never unioning unused arguments like `ok(d, ::d)`!)
            h_idx_m = h.get("_dom_idx")
            h_pdecl = decl_ids_by_hidx.get(h_idx_m) if isinstance(h_idx_m, int) else None
            sf_pidxs = traits.get("safe_formula_pidxs")
            eff_safe_form = safe_form
            eff_claim_form = claim_form
            eff_int_lhs = int_lhs_set
            eff_unsigned_lhs = unsigned_lhs_set
            eff_float_lhs = float_lhs_set
            eff_claim_unsigned = claim_unsigned_lhs
            if (
                h_pdecl
                and claim_leaf_dids
                and len(claim_leaf_dids) == len(claim_form[1])
                and any(d is not None for d in claim_leaf_dids)
            ):
                q_safe_atoms: list[tuple[str, str, str]] = []
                q_int: set[str] = set()
                q_uns: set[str] = set()
                q_flt: set[str] = set()
                for a_i, (a_lhs, a_op, a_rhs) in enumerate(safe_form[1]):
                    pidx_a = sf_pidxs[a_i] if (isinstance(sf_pidxs, list) and a_i < len(sf_pidxs)) else None
                    if pidx_a is not None:
                        did_a = h_pdecl.get(pidx_a) or f"__unbound_p{pidx_a}"
                    elif -1 in h_pdecl:
                        did_a = h_pdecl[-1]
                    elif len(h_pdecl) == 1:
                        did_a = next(iter(h_pdecl.values()))
                    else:
                        did_a = "__unbound_h"
                    # R29-M2: Once bound to an exact Clang `referencedDecl.id`, strip leading C++ scope
                    # qualification (`::d` / `ns::d` -> `d`) to match Clang's bare `referencedDecl.name`
                    # while preserving strict declaration identity via `@<decl_id>`!
                    base_a_lhs = (
                        re.sub(r"^(?:(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)+|::)", "", a_lhs)
                        if ("::" in a_lhs and not did_a.startswith("__unbound"))
                        else a_lhs
                    )
                    ql = f"{base_a_lhs}@{did_a}"
                    q_safe_atoms.append((ql, a_op, a_rhs))
                    if a_lhs in int_lhs_set:
                        q_int.add(ql)
                    if a_lhs in unsigned_lhs_set:
                        q_uns.add(ql)
                    if a_lhs in float_lhs_set:
                        q_flt.add(ql)
                q_claim_atoms: list[tuple[str, str, str]] = []
                q_claim_uns: set[str] = set()
                for c_i, (c_lhs, c_op, c_rhs) in enumerate(claim_form[1]):
                    cdid = claim_leaf_dids[c_i] or "__unknown_c"
                    qcl = f"{c_lhs}@{cdid}"
                    q_claim_atoms.append((qcl, c_op, c_rhs))
                    if c_lhs in claim_unsigned_lhs:
                        q_claim_uns.add(qcl)
                eff_safe_form = (safe_form[0], q_safe_atoms)
                eff_claim_form = (claim_form[0], q_claim_atoms)
                eff_int_lhs = q_int
                eff_unsigned_lhs = q_uns
                eff_float_lhs = q_flt
                eff_claim_unsigned = q_claim_uns
            gpaths_match_set = gpaths | {
                re.sub(r"^(?:(?:::)?(?:[A-Za-z_][A-Za-z0-9_]*::)+|::)", "", gp)
                for gp in gpaths
                if "::" in gp
            }
            matched_here = False
            if (
                all(_guarded_paths_matching_sink(gpaths_match_set, {lhs}) for lhs, _, _ in claim_form[1])
                and (not eff_claim_unsigned or (eff_claim_unsigned <= eff_unsigned_lhs))
                and _formula_implies_claim(
                    eff_safe_form,
                    eff_claim_form,
                    int_lhs_set=eff_int_lhs,
                    unsigned_lhs_set=eff_unsigned_lhs,
                    float_lhs_set=eff_float_lhs,
                )
            ):
                matched_here = True
            elif (
                sym_fallback_here is not None
                and any(_parse_c_int_literal(r) is None and r != "NULL" for _, _, r in safe_form[1])
            ):
                sym_form = (sym_fallback_here[0], sym_fallback_here[1])
                sym_u_lhs = sym_fallback_here[2]
                sym_ok_for_decl = True
                eff_sym_form = sym_form
                eff_sym_u = sym_u_lhs
                if h_pdecl:
                    if (
                        claim_leaf_dids
                        and len(claim_leaf_dids) == len(sym_form[1])
                        and any(d is not None for d in claim_leaf_dids)
                    ):
                        q_sym_atoms: list[tuple[str, str, str]] = []
                        q_sym_u: set[str] = set()
                        for s_i, (s_lhs, s_op, s_rhs) in enumerate(sym_form[1]):
                            sdid = claim_leaf_dids[s_i] or "__unknown_c"
                            qsl = f"{s_lhs}@{sdid}"
                            q_sym_atoms.append((qsl, s_op, s_rhs))
                            if s_lhs in sym_u_lhs:
                                q_sym_u.add(qsl)
                        eff_sym_form = (sym_form[0], q_sym_atoms)
                        eff_sym_u = q_sym_u
                    else:
                        sym_ok_for_decl = False
                if (
                    sym_ok_for_decl
                    and all(_guarded_paths_matching_sink(gpaths, {lhs}) for lhs, _, _ in sym_form[1])
                    and (not eff_sym_u or (eff_sym_u <= eff_unsigned_lhs))
                    and _formula_implies_claim(
                        eff_safe_form,
                        eff_sym_form,
                        int_lhs_set=eff_int_lhs,
                        unsigned_lhs_set=eff_unsigned_lhs,
                        float_lhs_set=eff_float_lhs,
                    )
                ):
                    matched_here = True
            if matched_here:
                sk_off = off
                break
        if sk_off is None:
            return None
        sink_offs.append(sk_off)
    return min(sink_offs) if sink_offs else None


def _match_claims_on_active(
    active_src: str,
    claims: list[dict[str, Any]],
    *,
    verilog_constants: list[tuple[int, int, int | None, int]] | None = None,
    orig_spans: list[tuple[int, int]] | None = None,
    interprocedural_info: dict[str, Any] | None = None,
    incomplete_macro_expansion: bool = False,
    uncertain_positive_ranges: list[tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Evaluate positive and negative claims over semantically active code with compiler-exact original-source span enforcement."""
    active_bytes = active_src.encode("utf-8")
    total = len(claims)
    passed = 0
    failed_index = -1
    results: list[dict[str, Any]] = []
    unc_ranges = uncertain_positive_ranges or []

    def _span_overlaps_uncertain(o_min: int, o_max: int) -> bool:
        return any(not (o_max <= us or o_min >= ue) for us, ue in unc_ranges)

    for idx, cl in enumerate(claims):
        needle = cl["needle"]
        must_be_absent = cl["must_be_absent"]
        span_start = cl["span_start"]
        span_end = cl["span_end"]
        has_span = (span_start > 0) or (span_end > 0)
        valid_orig_end = max((e for _, e in orig_spans if e >= 0), default=0) if orig_spans else len(active_bytes)
        eff_end = span_end if span_end > 0 else valid_orig_end

        matched_off = -1
        matched_by = "none"
        matched_in_uncertain = False
        if orig_spans is not None and len(orig_spans) == len(active_src):
            search_from = 0
            uncertain_fallback_off = -1
            while True:
                cpos = active_src.find(needle, search_from)
                if cpos < 0:
                    break
                search_from = cpos + 1
                if not needle:
                    continue
                # R14-M20: Whole-match provenance containment! Check EVERY character in the matched slice
                # (never just first/last endpoints, which fails on reversed macro expansions like `SW(2,3) -> 3+2`).
                seg_spans = orig_spans[cpos : cpos + len(needle)]
                has_unmapped = any(s < 0 or e < 0 for s, e in seg_spans)
                if not has_span:
                    valid_segs = [(s, e) for s, e in seg_spans if s >= 0 and e >= 0]
                    o_min_s = min((s for s, _ in valid_segs), default=0)
                    o_max_e = max((e for _, e in valid_segs), default=0)
                    if must_be_absent == 0 and unc_ranges and valid_segs and _span_overlaps_uncertain(o_min_s, o_max_e):
                        if uncertain_fallback_off < 0:
                            uncertain_fallback_off = o_min_s
                        continue
                    matched_off = o_min_s
                    matched_by = "literal_active"
                    break
                if not has_unmapped:
                    o_min_s = min(s for s, _ in seg_spans)
                    o_max_e = max(e for _, e in seg_spans)
                    if o_min_s >= span_start and o_max_e <= eff_end:
                        if must_be_absent == 0 and unc_ranges and _span_overlaps_uncertain(o_min_s, o_max_e):
                            if uncertain_fallback_off < 0:
                                uncertain_fallback_off = o_min_s
                            continue
                        matched_off = o_min_s
                        matched_by = "literal_active"
                        break
            if matched_off < 0 and uncertain_fallback_off >= 0:
                matched_off = uncertain_fallback_off
                matched_in_uncertain = True
        else:
            hay = active_bytes[span_start:eff_end] if has_span else active_bytes
            base_off = span_start if has_span else 0
            nb = needle.encode("utf-8")
            pos = hay.find(nb)
            if pos >= 0:
                matched_off = base_off + pos
                matched_by = "literal_active"
                if must_be_absent == 0 and unc_ranges and _span_overlaps_uncertain(matched_off, matched_off + len(nb)):
                    matched_in_uncertain = True

        # Span-constrained Verilog semantic constant equivalence (M13 / R15-M14: sized claim requires proven width!)
        if matched_off < 0 and verilog_constants is not None:
            nl = _parse_verilog_literal(needle)
            if nl is not None:
                nw, nv = nl
                for c_start, c_end, cw, cv in verilog_constants:
                    if cv == nv and (nw is None or (cw is not None and nw == cw)):
                        if (not has_span) or (c_start >= span_start and c_end <= eff_end):
                            if must_be_absent == 0 and unc_ranges and _span_overlaps_uncertain(c_start, c_end):
                                matched_off = c_start
                                matched_in_uncertain = True
                                continue
                            matched_off = c_start
                            matched_by = "verilog_constant_eval"
                            matched_in_uncertain = False
                            break

        guard_satisfied_by_helper = False
        if must_be_absent == 1 and matched_off < 0:
            helper_off = _helper_satisfies_absence_claim(
                needle,
                interprocedural_info,
                has_span=has_span,
                span_start=span_start,
                eff_end=eff_end,
            )
            if helper_off is not None:
                guard_satisfied_by_helper = True
                matched_off = helper_off
                matched_by = "interprocedural_inlined_helper_guard"

        if must_be_absent == 0:
            if matched_in_uncertain and matched_off >= 0:
                # R18-M14 / R19-M17 / R19-L2: Match falls inside range-scoped post-include/poisoned uncertainty!
                ok = False
                matched_by = "incomplete_preprocessing_refused"
            else:
                ok = matched_off >= 0
        else:
            incomplete_probe_claims = (interprocedural_info or {}).get("incomplete_probe_claims") or set()
            is_cpp_m = ((interprocedural_info or {}).get("lang") == "cpp")
            clean_needle_key = _mask_c_comments_only(needle, is_cpp=is_cpp_m).strip()
            if incomplete_macro_expansion and matched_off < 0 and not guard_satisfied_by_helper:
                # R16-M10 / R18-M4: Incomplete C or Verilog preprocessing CANNOT certify an absence claim!
                ok = False
                matched_by = "incomplete_macro_expansion_refused"
            elif (
                (needle in incomplete_probe_claims or clean_needle_key in incomplete_probe_claims)
                and matched_off < 0
                and not guard_satisfied_by_helper
            ):
                # R20-M7 / R23-M5: Omitted/capped/failed/undecoded guard probe CANNOT certify absence
                # across ALL whitespace/comment-equivalent spellings of the claim!
                ok = False
                matched_by = "incomplete_guard_probe_refused"
            else:
                ok = (matched_off < 0) and (not guard_satisfied_by_helper)

        if ok:
            passed += 1
        elif failed_index < 0:
            failed_index = idx

        results.append(
            {
                "index": idx,
                "needle": needle,
                "must_be_absent": must_be_absent,
                "matched": matched_off >= 0 or guard_satisfied_by_helper,
                "offset": matched_off,
                "matched_by": matched_by,
                "passed": ok,
            }
        )

    sat = (total > 0) and (passed == total)
    return {
        "claims_total": total,
        "claims_passed": passed,
        "failed_claim_index": failed_index,
        "all_claims_satisfied": sat,
        "claim_results": results,
    }


def _prepare_semantic_active(
    src: str,
    resolved_lang: str,
    cl_list: list[dict[str, Any]],
    *,
    file_path: str | None = None,
) -> tuple[str, list[int] | None, list[tuple[int, int]] | None, str, list[str], list[dict[str, Any]], list[tuple[int, int, int | None, int]] | None, dict[str, Any] | None, list[str], bool, list[tuple[int, int]]]:
    diagnostics: list[dict[str, Any]] = []
    verilog_consts: list[tuple[int, int, int | None, int]] | None = None
    orig_spans: list[tuple[int, int]] | None = None
    interproc: dict[str, Any] | None = None
    py_calls: list[str] = []
    stripped_directives: list[str] = []
    orig_line_map: list[int] | None = None
    incomplete_preprocessing = False
    uncertain_positive_ranges: list[tuple[int, int]] = []

    if resolved_lang in ("c", "cpp"):
        preproc, orig_line_map, stripped_directives, engine_name, sanitized, san_orig_spans, virt_decl_preamble, ordered_check_tu, undef_pp_eval = _preprocess_c_cpp(src, resolved_lang)
        if undef_pp_eval:
            incomplete_preprocessing = True
            diagnostics.append(
                {
                    "code": "C_PREPROC_UNDEF_CONDITIONAL",
                    "severity": "warning",
                    "detail": "Preprocessor `#if`/`#elif` evaluated an undefined macro as 0 (`-Wundef`); refusing both interprocedural guard proof and absence certification (R17-M2/R18-M4).",
                }
            )
        active_for_match = _mask_c_comments_only(preproc, is_cpp=(resolved_lang == "cpp"))
        orig_spans = _build_c_orig_spans(
            src, active_for_match, orig_line_map, sanitized=sanitized, san_orig_spans=san_orig_spans, lang=resolved_lang
        )
        interproc = _analyze_c_interprocedural_guards(
            preproc,
            cl_list,
            resolved_lang,
            orig_spans=orig_spans,
            orig_line_map=orig_line_map,
            virtual_preamble=virt_decl_preamble,
            ordered_check_tu=ordered_check_tu,
            undef_pp_eval=undef_pp_eval,
            sanitized=sanitized,
            san_orig_spans=san_orig_spans,
        )
        if interproc["interprocedural_status"] == "UNRESOLVED_HELPER_GUARD":
            diagnostics.append(
                {
                    "code": "UNRESOLVED_HELPER_GUARD",
                    "severity": "warning",
                    "detail": "Dominating helper call has no definition in this translation unit; refusing to assume patched without helper body or signed execution witness.",
                }
            )
        elif interproc["interprocedural_status"] == "GUARD_BYPASSED_NOOP_HELPER":
            diagnostics.append(
                {
                    "code": "GUARD_BYPASSED_NOOP_HELPER",
                    "severity": "high",
                    "detail": "Dominating helper function body does not enforce a verifiable bounds/overflow/state guard.",
                }
            )
    elif resolved_lang == "verilog":
        engine_name = "verilog_preproc_ieee1364_ast"
        preproc_v, v_orig_spans, v_incomplete_reasons, uncertain_positive_ranges = _preprocess_verilog_with_meta(src)
        if v_incomplete_reasons:
            incomplete_preprocessing = True
            diagnostics.append(
                {
                    "code": "VERILOG_INCOMPLETE_MACRO_EXPANSION",
                    "severity": "warning",
                    "reasons": v_incomplete_reasons,
                    "detail": (
                        f"Verilog preprocessing incomplete ({', '.join(v_incomplete_reasons)}); "
                        "absence claims cannot be certified on incomplete preprocessing (R16-M10/R18-L2)."
                    ),
                }
            )
        # R4-M3 / R5-M4: Mask Verilog comments (without treating `'` in `1'b0` as C char quotes!) BEFORE generate pruning
        comment_free_v = _mask_verilog_comments_only(preproc_v)
        pruned_v, v_orig_spans, unres_gen, cap_gen = _prune_verilog_dead_generate(comment_free_v, v_orig_spans)
        if unres_gen > 0 or cap_gen:
            diagnostics.append(
                {
                    "code": "VERILOG_INCOMPLETE_GENERATE_PRUNE",
                    "severity": "warning",
                    "unresolved_generates": unres_gen,
                    "cap_exhausted": cap_gen,
                    "detail": (
                        f"Verilog generate pruning left {unres_gen} unresolved non-constant generate block(s)"
                        + (f" and hit iteration cap ({MAX_GENERATE_PRUNE_ITERS})" if cap_gen else "")
                        + "."
                    ),
                }
            )
        active_for_match = pruned_v
        orig_spans = v_orig_spans
        verilog_consts, v_hazards = _analyze_verilog_ast(active_for_match, v_orig_spans)
        diagnostics.extend(v_hazards)
    elif resolved_lang in ("js", "ts"):
        engine_name = "ecmascript_fail_closed_comment_masker"
        suffix = Path(file_path).suffix.lower() if file_path else ""
        # Mythos R8 M2: disable JSX only when the file extension is positively non-JSX TypeScript.
        allow_jsx = suffix not in (".ts", ".mts", ".cts")
        is_tsx = suffix == ".tsx"
        is_esm = suffix in (".mjs", ".mts")
        active_for_match, js_char_uncertain = _mask_js_ts_semantic(
            src, allow_jsx=allow_jsx, is_tsx=is_tsx, is_esm=is_esm
        )
    elif resolved_lang == "python":
        engine_name = "python_tokenize_ast"
        active_for_match, py_calls = _mask_python_semantic(src)
    elif resolved_lang == "shell":
        engine_name = "posix_shell_lexer"
        active_for_match = _mask_shell_comments(src)
    elif resolved_lang == "yaml":
        engine_name = "yaml_1_2_comment_lexer"
        active_for_match = _mask_yaml_comments(src)
    else:
        engine_name = f"abi500_{resolved_lang}_lexer"
        active_for_match = _mask_c_comments_only(src)

    # R15-M13: Carry exact original UTF-8 byte spans for ALL 1:1 non-C maskers (Python/JS/TS/Shell/YAML)
    # so multibyte comments like `# é` NEVER shift reported byte offsets or span limits!
    if orig_spans is None and len(active_for_match) == len(src):
        non_c_spans: list[tuple[int, int]] = []
        _b_off = 0
        for _ch in src:
            _bl = len(_ch.encode("utf-8"))
            non_c_spans.append((_b_off, _b_off + _bl))
            _b_off += _bl
        orig_spans = non_c_spans

    # Mythos R8 M1: Convert JS/TS conservative unmasked character ranges to exact UTF-8 byte ranges
    # so positive `must_be_absent=0` claims inside unmasked regions fail closed with a diagnostic.
    if resolved_lang in ("js", "ts") and js_char_uncertain and orig_spans is not None:
        js_byte_uncertain: list[tuple[int, int]] = []
        for cs, ce in js_char_uncertain:
            if 0 <= cs < ce <= len(orig_spans):
                js_byte_uncertain.append((orig_spans[cs][0], orig_spans[ce - 1][1]))
        if js_byte_uncertain:
            uncertain_positive_ranges.extend(js_byte_uncertain)
            diagnostics.append(
                {
                    "code": "JS_TS_CONSERVATIVE_UNMASKED_RANGE",
                    "severity": "warning",
                    "uncertain_positive_byte_ranges": [[s, e] for s, e in js_byte_uncertain],
                    "detail": (
                        "JS/TS fail-closed comment masker encountered ambiguous syntax and left "
                        "comment masking conservative over the listed byte range(s); positive "
                        "must_be_absent=0 claims inside these ranges are refused fail-closed."
                    ),
                }
            )

    return (
        active_for_match,
        orig_line_map,
        orig_spans,
        engine_name,
        stripped_directives,
        diagnostics,
        verilog_consts,
        interproc,
        py_calls,
        incomplete_preprocessing,
        uncertain_positive_ranges,
    )


def analyze_semantic(
    source: str,
    claims: list[dict[str, Any]] | None = None,
    *,
    lang: int | str | None = None,
    file_path: str | None = None,
) -> dict[str, Any]:
    """Run Track 2 multi-language semantic analysis and return a deterministic evidence record."""
    src = _validate_source(source)
    cl_list = _validate_claims(claims)
    resolved_lang = resolve_semantic_language(src, lang=lang, file_path=file_path)

    (
        active_for_match,
        _,
        orig_spans,
        engine_name,
        stripped_directives,
        diagnostics,
        verilog_consts,
        interproc,
        py_calls,
        incomplete_preprocessing,
        uncertain_positive_ranges,
    ) = _prepare_semantic_active(src, resolved_lang, cl_list, file_path=file_path)

    claim_eval = _match_claims_on_active(
        active_for_match,
        cl_list,
        verilog_constants=verilog_consts,
        orig_spans=orig_spans,
        interprocedural_info=interproc,
        incomplete_macro_expansion=incomplete_preprocessing,
        uncertain_positive_ranges=uncertain_positive_ranges,
    )

    core_payload: dict[str, Any] = {
        "schema": SEMANTIC_SCHEMA,
        "resolved_language": resolved_lang,
        "engine": engine_name,
        "source_sha256": hashlib.sha256(src.encode("utf-8")).hexdigest(),
        "active_code_sha256": hashlib.sha256(active_for_match.encode("utf-8")).hexdigest(),
        "stripped_host_directives": stripped_directives,
        "claims_total": claim_eval["claims_total"],
        "claims_passed": claim_eval["claims_passed"],
        "failed_claim_index": claim_eval["failed_claim_index"],
        "all_claims_satisfied": claim_eval["all_claims_satisfied"],
        "claim_results": claim_eval["claim_results"],
        "diagnostics": diagnostics,
    }
    if interproc is not None:
        core_payload["interprocedural"] = {
            k: v
            for k, v in interproc.items()
            if k not in ("verified_claim_formulas", "sink_probe_consts", "verified_claim_asts", "incomplete_probe_claims", "ast_compile_ok", "has_macro_defs", "lang")
        }
    if verilog_consts is not None:
        core_payload["verilog_evaluated_constants"] = [
            {"start_byte": sb, "end_byte": eb, "width": w, "value_hex": hex(v)}
            for sb, eb, w, v in verilog_consts[:64]
        ]
    if py_calls:
        core_payload["python_ast_calls"] = py_calls[:64]

    digest = hashlib.sha256((SEMANTIC_DOMAIN + K.canonical_json(core_payload)).encode("utf-8")).hexdigest()
    return {**core_payload, "semantic_evidence_sha256": digest}


# ---------------------------------------------------------------------------
# Repository Multi-Language Vulnerability Pattern & Guard Scanner (`vericull scan`)
# ---------------------------------------------------------------------------

_SCAN_RULES: tuple[dict[str, Any], ...] = (
    {"id": "VC-C-001", "cwe": "CWE-120", "langs": ("c", "cpp"), "severity": "high", "pattern": r"\b(strcpy|strcat|gets|sprintf|vsprintf)\s*\(", "desc": "Unbounded C buffer copy/format sink"},
    {"id": "VC-C-002", "cwe": "CWE-78", "langs": ("c", "cpp"), "severity": "high", "pattern": r"\b(system|popen)\s*\(", "desc": "OS command execution sink"},
    {"id": "VC-C-003", "cwe": "CWE-134", "langs": ("c", "cpp"), "severity": "medium", "pattern": r"\b(printf|fprintf|syslog)\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)", "desc": "Non-literal format string argument"},
    {"id": "VC-C-004", "cwe": "CWE-119", "langs": ("c", "cpp"), "severity": "medium", "pattern": r"\bmemcpy\s*\(", "desc": "Raw memory copy requiring caller-proven bounds guard"},
    {"id": "VC-PY-001", "cwe": "CWE-78", "langs": ("python",), "severity": "high", "pattern": r"\b(os\.system|os\.popen)\s*\(|subprocess\.[A-Za-z_]+\([^()\n]{0,256}shell\s*=\s*True", "desc": "Shell command execution sink"},
    {"id": "VC-PY-002", "cwe": "CWE-502", "langs": ("python",), "severity": "high", "pattern": r"\b(pickle\.loads|pickle\.load|marshal\.loads|yaml\.unsafe_load)\s*\(", "desc": "Unsafe deserialization sink"},
    {"id": "VC-PY-003", "cwe": "CWE-94", "langs": ("python",), "severity": "high", "pattern": r"\b(eval|exec)\s*\(", "desc": "Dynamic Python code evaluation sink"},
    {"id": "VC-PY-004", "cwe": "CWE-89", "langs": ("python",), "severity": "medium", "pattern": r"\.execute\s*\(\s*f[\"']|\.execute\s*\([^()\n]{0,256}%\s*", "desc": "String-interpolated SQL query execution"},
    {"id": "VC-JS-001", "cwe": "CWE-94", "langs": ("js", "ts"), "severity": "high", "pattern": r"\b(eval|Function)\s*\(", "desc": "Dynamic JS code evaluation sink"},
    {"id": "VC-JS-002", "cwe": "CWE-78", "langs": ("js", "ts"), "severity": "high", "pattern": r"\b(execSync|exec)\s*\(", "desc": "Child process shell execution sink"},
    {"id": "VC-JS-003", "cwe": "CWE-79", "langs": ("js", "ts"), "severity": "medium", "pattern": r"\.(innerHTML|outerHTML)\s*=|\bdangerouslySetInnerHTML\b", "desc": "Unescaped DOM HTML sink"},
    {"id": "VC-SH-001", "cwe": "CWE-78", "langs": ("shell",), "severity": "high", "pattern": r"\bcurl\b[^|\n]{0,512}\|\s*(?:sh|bash)\b|\beval\s+", "desc": "Pipe-to-shell or dynamic eval execution"},
    {"id": "VC-VL-001", "cwe": "CWE-1245", "langs": ("verilog",), "severity": "medium", "pattern": r"\bassign\s+dbg_unlock\b|\b32'h(?:dead_?beef|DEAD_?BEEF)\b", "desc": "Sensitive debug unlock or magic constant trigger"},
)


def _read_regular_file_bounded(path: Path, max_bytes: int) -> bytes:
    """Non-blocking regular-file-only bounded read refusing FIFOs, sockets, and devices (R4-M6)."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise SemanticError(f"SEMANTIC_E_FILE: refusing non-regular special file {path} (R4-M6)")
        if st.st_size > max_bytes:
            raise SemanticError(f"SEMANTIC_E_BUDGET: {path} exceeds {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SemanticError(f"SEMANTIC_E_BUDGET: {path} exceeded {max_bytes} bytes during bounded read")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def scan_file_semantic(path: Path, *, explicit_lang: str | None = None) -> dict[str, Any]:
    """Scan a single regular source file using Track 2 semantic preprocessing with exact original line mapping (L2/R4-M6)."""
    raw = _read_regular_file_bounded(path, MAX_SEMANTIC_SOURCE_BYTES)
    src = raw.decode("utf-8")
    lang = resolve_semantic_language(src, lang=explicit_lang, file_path=str(path))
    (
        active,
        orig_line_map,
        orig_spans,
        engine_name,
        stripped_directives,
        diagnostics,
        verilog_consts,
        interproc,
        py_calls,
        inc_pp,
        unc_ranges,
    ) = _prepare_semantic_active(src, lang, [], file_path=str(path))
    incomplete_preprocessing = bool(inc_pp or (unc_ranges and lang not in ("js", "ts")))

    core_payload: dict[str, Any] = {
        "schema": SEMANTIC_SCHEMA,
        "resolved_language": lang,
        "engine": engine_name,
        "source_sha256": hashlib.sha256(src.encode("utf-8")).hexdigest(),
        "active_code_sha256": hashlib.sha256(active.encode("utf-8")).hexdigest(),
        "stripped_host_directives": stripped_directives,
        "claims_total": 0,
        "claims_passed": 0,
        "failed_claim_index": -1,
        "all_claims_satisfied": False,
        "claim_results": [],
        "diagnostics": diagnostics,
    }
    if interproc is not None:
        core_payload["interprocedural"] = {
            k: v
            for k, v in interproc.items()
            if k not in ("verified_claim_formulas", "sink_probe_consts", "verified_claim_asts", "incomplete_probe_claims", "ast_compile_ok", "has_macro_defs", "lang")
        }
    if verilog_consts is not None:
        core_payload["verilog_evaluated_constants"] = [
            {"start_byte": sb, "end_byte": eb, "width": w, "value_hex": hex(v)}
            for sb, eb, w, v in verilog_consts[:64]
        ]
    if py_calls:
        core_payload["python_ast_calls"] = py_calls[:64]
    sem_sha = hashlib.sha256((SEMANTIC_DOMAIN + K.canonical_json(core_payload)).encode("utf-8")).hexdigest()

    findings: list[dict[str, Any]] = []
    for diag in diagnostics:
        if diag.get("code") == "VERILOG_PRECEDENCE_HAZARD":
            findings.append(
                {
                    "rule_id": "VC-VL-PREC",
                    "cwe": "CWE-783",
                    "severity": "high",
                    "line": int(diag.get("line", 1)),
                    "match": diag.get("operator_tight", "=="),
                    "description": diag.get("detail", "Verilog operator precedence hazard"),
                }
            )

    for rule in _SCAN_RULES:
        if lang not in rule["langs"]:
            continue
        for m in re.finditer(rule["pattern"], active):
            active_line_idx = active.count("\n", 0, m.start())
            if orig_spans is not None and 0 <= m.start() < len(orig_spans) and orig_spans[m.start()][0] >= 0:
                lineno = raw[: orig_spans[m.start()][0]].count(b"\n") + 1
            elif orig_line_map is not None and 0 <= active_line_idx < len(orig_line_map):
                lineno = orig_line_map[active_line_idx]
            else:
                lineno = active_line_idx + 1
            findings.append(
                {
                    "rule_id": rule["id"],
                    "cwe": rule["cwe"],
                    "severity": rule["severity"],
                    "line": lineno,
                    "match": m.group(0)[:80],
                    "description": rule["desc"],
                }
            )

    return {
        "file": str(path),
        "language": lang,
        "engine": engine_name,
        "source_sha256": core_payload["source_sha256"],
        "semantic_evidence_sha256": sem_sha,
        "incomplete_preprocessing": incomplete_preprocessing,
        "findings": findings,
        "diagnostics": diagnostics,
    }
