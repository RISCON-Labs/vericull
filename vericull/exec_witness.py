# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull.exec_witness — Zero-Egress, Immutable-Input Dynamic Execution Witness (`vericull.exec-witness.v1`)

Hardened security invariants (SEC-P18):
  - R2-H1 (H3): Every individual trial runs in a brand-new empty writable scratch directory (`<tmp>/run`)
    while all measured source/binary inputs sit in a separate read-only directory (`vc_ro_*`, UNIX
    0o500/0o400 + Seatbelt/bwrap read-only) whose SHA-256 is re-verified BEFORE and AFTER every trial.
  - R5-H1 (R4-H1): Kernel-synchronous `os.posix_spawn` + `os.waitpid` supervisor running inside the
    confined sandbox. The parent receives `EXEC_OK:<pid>` ONLY AFTER `posix_spawn` succeeds in the
    kernel, and `TARGET_EXIT:<rc>` ONLY AFTER `waitpid` reaps the spawned target. Helper death at
    any point before `posix_spawn` or before `waitpid` yields `target_started=False, infra_error=True,
    stage_level=0` (never S3).
  - R5-H2 / R5-M1 / R5-M2: Honest in-process S4 attribution boundary (`s4_attribution_model =
    "in_process_sanitizer_callback_differential"`):
      1. Transport-separated in-process sanitizer callbacks (`__asan_on_error` / `__ubsan_on_report`)
         linked into the sanitized C/C++ binary writing structured markers to pipe FD 19 (prevents
         `stdout`/`stderr` misclassification; explicitly documented as co-resident in the target
         address space, NOT a separate OS/hardware principal against self-inspecting binaries).
      2. Uninstrumented `plain.o` symbol audit (`nm -g`) + normalized target-visible inputs across
         plain, measured, and patch builds (`argv[0]="vc_target"`, `-ffile-prefix-map=...=/vc_build`,
         `-fmacro-prefix-map=...=/vc_build`, identical `cwd` basename `"run"`, identical `ro_dir`
         prefix `"vc_ro_"`, identical FD 19 open status, identical `env`).
  - R5-L1 (R4-M1): Bidirectional infrastructure invariant (`infra_error == ((not target_started) or
    out_trunc or err_trunc or timed_out)`), enforced by one shared `validate_witness_payload()`.
  - R5-L3 (R4-L3): Preserves any `PermissionError` from `os.killpg` during both abort and final
    cleanup and fails closed with `WITNESS_E_CLEANUP`.
"""

from __future__ import annotations

import errno
import hashlib
import os
import re
import resource
import secrets
import selectors
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from . import core as K
from . import core_v5 as V5
from . import core_v5_adjudicate as V5A
from . import core_v5_receipt as V5R
from .semantic import build_confined_sandbox_prefix, resolve_sandbox_executable

EXEC_WITNESS_SCHEMA = "vericull.exec-witness.v1"
EXEC_WITNESS_DOMAIN = "VERICULL-EXEC-WITNESS-V1\n"
MIN_RUNS = 1
MAX_RUNS = 32
DEFAULT_RUNS = 5
MAX_TIMEOUT_S = 30.0
MAX_STREAM_BYTES = 1024 * 1024  # 1 MiB strict streaming cap per stream (M1)
PREVIEW_CAPTURE_BYTES = 16384
_OOB_SAN_FD = 19
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")

SOURCE_BOUND_MODES = frozenset(
    {
        "c_asan_ubsan",
        "cpp_asan_ubsan",
        "python_isolated_source",
        "node_isolated_source",
        "verilog_iverilog_vvp",
    }
)
S4_ELIGIBLE_MODES = frozenset({"c_asan_ubsan", "cpp_asan_ubsan"})
ALL_WITNESS_MODES = SOURCE_BOUND_MODES | {"sandbox_command_observation"}

_WITNESS_PAYLOAD_FIELDS: tuple[str, ...] = (
    "schema",
    "abi_version",
    "witness_mode",
    "source_bound",
    "sandbox_backend",
    "sandbox_zero_egress",
    "sandbox_fs_confined",
    "platform",
    "compiler_version",
    "target_sha256",
    "patch_sha256",
    "command_argv",
    "runs_executed",
    "fault_passes",
    "s3_passes",
    "s4_passes",
    "s4_attribution_model",
    "wilson_quorum_met",
    "patch_runs_executed",
    "patch_faults",
    "patch_verified",
    "run_transcripts",
    "patch_transcripts",
)
_WITNESS_ALL_FIELDS = frozenset(
    (*_WITNESS_PAYLOAD_FIELDS, "witness_digest_sha256", "signer_pubkey_hex", "ed25519_signature_hex")
)
_TRANSCRIPT_FIELDS = frozenset(
    {
        "run_index",
        "target_started",
        "infra_error",
        "exit_code",
        "timed_out",
        "reproduced_fault",
        "sanitizer_attributed",
        "sanitizer_kind",
        "fault_class",
        "stage_level",
        "stdout_bytes",
        "stderr_bytes",
        "stdout_truncated",
        "stderr_truncated",
        "stdout_sha256",
        "stderr_sha256",
    }
)

_C_ASAN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("heap-buffer-overflow", re.compile(r"ERROR:\s*AddressSanitizer:\s*heap-buffer-overflow", re.I)),
    ("stack-buffer-overflow", re.compile(r"ERROR:\s*AddressSanitizer:\s*stack-buffer-overflow", re.I)),
    ("heap-use-after-free", re.compile(r"ERROR:\s*AddressSanitizer:\s*heap-use-after-free", re.I)),
    ("double-free", re.compile(r"ERROR:\s*AddressSanitizer:\s*attempting double-free", re.I)),
    ("global-buffer-overflow", re.compile(r"ERROR:\s*AddressSanitizer:\s*global-buffer-overflow", re.I)),
    ("SEGV", re.compile(r"ERROR:\s*AddressSanitizer:\s*SEGV", re.I)),
    ("address-sanitizer-fault", re.compile(r"AddressSanitizer:", re.I)),
)
_C_UBSAN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("signed-integer-overflow", re.compile(r"runtime error:\s*signed integer overflow", re.I)),
    ("buffer-index-oob", re.compile(r"runtime error:\s*(?:index .* out of bounds|store to address .* insufficient space|load of address .* insufficient space)", re.I)),
    ("null-pointer-deref", re.compile(r"runtime error:\s*(?:load|store|member access) .* null pointer", re.I)),
    ("shift-or-div-zero", re.compile(r"runtime error:\s*(?:division by zero|shift exponent)", re.I)),
    ("undefined-behavior", re.compile(r"SUMMARY:\s*UndefinedBehaviorSanitizer:", re.I)),
)
_HARNESS_FAULT_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("HARNESS_ASSERT", "exploit-invariant-violated", re.compile(r"VERICULL_EXPLOIT_TRIGGERED:[A-Za-z0-9_.:-]+")),
    ("RTL_ASSERT", "rtl-invariant-violated", re.compile(r"RTL_ASSERT_FAIL:[A-Za-z0-9_.:-]+")),
    ("ASSERT", "assertion-failed", re.compile(r"Assertion .* failed|AssertionError", re.I)),
)
_VALID_ASAN_FAULT_CLASSES = frozenset({fc for fc, _ in _C_ASAN_PATTERNS} | {"address-sanitizer-fault"})
_VALID_UBSAN_FAULT_CLASSES = frozenset({fc for fc, _ in _C_UBSAN_PATTERNS} | {"undefined-behavior"})
_VALID_HARNESS_S3_TUPLES = frozenset({(kind, fclass) for kind, fclass, _ in _HARNESS_FAULT_PATTERNS})
_SANITIZER_PROBE_RE = re.compile(
    r"\b(?:__SANITIZE_ADDRESS__|__SANITIZE_UNDEFINED__|__has_feature|__asan_[A-Za-z0-9_]*|__ubsan_[A-Za-z0-9_]*|__sanitizer_[A-Za-z0-9_]*|ASAN_OPTIONS|UBSAN_OPTIONS|dlsym|dlopen|_NSGetExecutablePath)\b"
)
_FORBIDDEN_OBJ_SYM_RE = re.compile(
    r"(?:^|_)(?:__asan|__ubsan|__sanitizer|dlopen|dlsym|_NSGetExecutablePath|proc_pid)"
)

# R5-H1: Kernel-synchronous `os.posix_spawn` + `os.waitpid` supervisor running INSIDE the sandbox.
# - `st_w` is marked non-inheritable (`O_CLOEXEC`) BEFORE `posix_spawn` so the target never sees it.
# - `os.posix_spawn` returns a child PID ONLY when the kernel actually loads and starts `exe`;
#   missing file, bad shebang, invalid binary format (`ENOEXEC`), or `EACCES` raise `OSError` before
#   any `EXEC_OK` marker is emitted.
# - After `waitpid(pid, 0)`, the helper writes `TARGET_EXIT:<rc>\n` and exits 0. If the helper dies
#   before `posix_spawn` OR before `waitpid` completes, `EXEC_OK` / `TARGET_EXIT` is absent and the
#   parent marks `target_started=False, infra_error=True, stage_level=0` (never S3!).
# - `sw` (when >= 0) is mapped to FD 19 in the spawned target only, then closed in the helper.
_EXEC_HELPER_PY = (
    "import os, sys\n"
    "st_w, sw, a0, exe = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4]\n"
    "args = sys.argv[5:]\n"
    "os.set_inheritable(st_w, False)\n"
    "fa = []\n"
    "if sw >= 0:\n"
    "    if sw == 19:\n"
    "        os.set_inheritable(19, True)\n"
    "    else:\n"
    "        fa.append((os.POSIX_SPAWN_DUP2, sw, 19))\n"
    "        fa.append((os.POSIX_SPAWN_CLOSE, sw))\n"
    "try:\n"
    "    pid = os.posix_spawn(exe, [a0, *args], os.environ, file_actions=fa or None)\n"
    "except OSError as e:\n"
    "    try:\n"
    "        os.write(st_w, f'EXEC_ERR:{e.errno}\\n'.encode())\n"
    "    except OSError:\n"
    "        pass\n"
    "    os.close(st_w)\n"
    "    os._exit(126)\n"
    "if sw >= 0:\n"
    "    try:\n"
    "        os.close(sw)\n"
    "    except OSError:\n"
    "        pass\n"
    "for _fd in (0, 1, 2):\n"
    "    try:\n"
    "        os.close(_fd)\n"
    "    except OSError:\n"
    "        pass\n"
    "os.write(st_w, f'EXEC_OK:{pid}\\n'.encode())\n"
    "_, ws = os.waitpid(pid, 0)\n"
    "rc = os.waitstatus_to_exitcode(ws)\n"
    "os.write(st_w, f'TARGET_EXIT:{rc}\\n'.encode())\n"
    "os.close(st_w)\n"
    "os._exit(0)\n"
)


class WitnessError(ValueError):
    """Fail-closed execution witness refusal."""


def _sandbox_prefix(
    workdir: str,
    *,
    ro_dirs: tuple[str, ...] = (),
    extra_exec_paths: tuple[str, ...] = (),
) -> tuple[list[str], str]:
    try:
        return build_confined_sandbox_prefix(workdir, ro_dirs=ro_dirs, extra_exec_paths=extra_exec_paths)
    except ValueError as exc:
        raise WitnessError(f"WITNESS_E_SANDBOX: {exc}") from None


def _system_python_executable() -> str:
    """Return a clean system Python outside user home/venv paths so confined sandboxes never need home read access."""
    for cand in (
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/Library/Developer/CommandLineTools/usr/bin/python3",
        "/usr/bin/python3",
    ):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    real_self = os.path.realpath(sys.executable)
    if not real_self.startswith(("/Users/", "/Volumes/", "/home/")):
        return sys.executable
    raise WitnessError("WITNESS_E_TOOL: no system python3 outside user home directory for confined sandbox")


def _host_clang_executable(*, is_cpp: bool = False) -> str:
    """Prefer direct CommandLineTools clang/clang++ on macOS; on Linux prefer Clang >=19 under sandbox roots (v5.0.1)."""
    name = "clang++" if is_cpp else "clang"
    if sys.platform == "darwin":
        clt = f"/Library/Developer/CommandLineTools/usr/bin/{name}"
        if os.path.isfile(clt) and os.access(clt, os.X_OK):
            return clt
    if sys.platform.startswith("linux"):
        for cand in (
            f"/usr/bin/{name}-21",
            f"/usr/bin/{name}-20",
            f"/usr/bin/{name}-19",
            f"/usr/bin/{name}",
        ):
            if os.path.exists(cand) and os.access(cand, os.X_OK):
                resolved = resolve_sandbox_executable(cand)
                if is_cpp and os.path.basename(resolved) == "clang":
                    sibling = os.path.join(os.path.dirname(resolved), "clang++")
                    if os.path.exists(sibling) and os.access(sibling, os.X_OK):
                        return sibling
                return resolved
    return resolve_sandbox_executable(f"/usr/bin/{name}")


def _host_nm_executable() -> str:
    if sys.platform == "darwin":
        clt = "/Library/Developer/CommandLineTools/usr/bin/nm"
        if os.path.isfile(clt) and os.access(clt, os.X_OK):
            return clt
    return shutil.which("nm") or "/usr/bin/nm"


def _preexec_setup(cpu_s: int) -> Any:
    def _set() -> None:
        os.setsid()
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s + 1))
        except (ValueError, OSError):
            pass
        try:
            resource.setrlimit(resource.RLIMIT_FSIZE, (16 * 1024 * 1024, 16 * 1024 * 1024))
        except (ValueError, OSError):
            pass

    return _set


def _resolve_exec_argv(argv: list[str]) -> list[str]:
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a and "\x00" not in a for a in argv):
        raise WitnessError("WITNESS_E_ARG: command argv must be a nonempty list of non-NUL strings")
    exe = argv[0]
    if "/" not in exe:
        found = shutil.which(exe, path="/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin")
        if found:
            # Linux: a link that leaves the sandbox roots (/etc/alternatives) is resolved before the sandbox is entered.
            return [resolve_sandbox_executable(found), *argv[1:]]
    return list(argv)


def _exec_sandboxed_once(
    argv: list[str],
    *,
    workdir: str,
    timeout_s: float,
    stdin_bytes: bytes = b"",
    extra_env: dict[str, str] | None = None,
    ro_dirs: tuple[str, ...] = (),
    argv0_override: str | None = None,
    oob_sanitizer_tokens: tuple[bytes, bytes] | None = None,
) -> dict[str, Any]:
    """Run one argv trial inside confined sandbox with kernel FD_CLOEXEC start proof (R4-H1),
    out-of-band sanitizer callback pipe (R4-H2), streaming byte cap (M1), and strict pgid cleanup (R4-L3)."""
    resolved_argv = _resolve_exec_argv(argv)
    extra_exec: tuple[str, ...] = (resolved_argv[0],) if (resolved_argv and os.path.exists(resolved_argv[0])) else ()
    prefix, backend = _sandbox_prefix(workdir, ro_dirs=ro_dirs, extra_exec_paths=extra_exec)
    real_wd = os.path.realpath(workdir)
    py_helper = _system_python_executable()
    env = {
        "PATH": "/Library/Developer/CommandLineTools/usr/bin:/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin",
        "LC_ALL": "C",
        "LANG": "C",
        "HOME": real_wd,
        "TMPDIR": real_wd,
        "TEMP": real_wd,
        "TMP": real_wd,
        "OPENSSL_CONF": "/dev/null",
        "ASAN_OPTIONS": "detect_leaks=0:symbolize=0:abort_on_error=0:exitcode=77",
        "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1:exitcode=77",
    }
    if sys.platform == "darwin" and os.path.isdir("/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"):
        env["SDKROOT"] = "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk"
    if extra_env:
        for k, v in extra_env.items():
            if isinstance(k, str) and isinstance(v, str):
                env[k] = v

    st_r, st_w = os.pipe()
    os.set_inheritable(st_w, True)
    san_r = san_w = -1
    pass_fds: list[int] = [st_w]
    if oob_sanitizer_tokens is not None:
        san_r, san_w = os.pipe()
        os.set_inheritable(san_w, True)
        pass_fds.append(san_w)

    disp_a0 = argv0_override if argv0_override is not None else resolved_argv[0]
    cpu_limit = max(2, int(timeout_s) + 2)
    helper_cmd = [
        *prefix,
        py_helper,
        "-I",
        "-c",
        _EXEC_HELPER_PY,
        str(st_w),
        str(san_w),
        disp_a0,
        resolved_argv[0],
        *resolved_argv[1:],
    ]
    try:
        proc = subprocess.Popen(
            helper_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=real_wd,
            env=env,
            pass_fds=tuple(pass_fds),
            preexec_fn=_preexec_setup(cpu_limit),
        )
    except Exception:
        for fd in (st_r, st_w, san_r, san_w):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        raise
    os.close(st_w)
    if san_w >= 0:
        os.close(san_w)

    sel = selectors.DefaultSelector()
    out_h = hashlib.sha256()
    err_h = hashlib.sha256()
    out_prev = bytearray()
    err_prev = bytearray()
    st_buf = bytearray()
    san_buf = bytearray()
    out_bytes = 0
    err_bytes = 0
    out_trunc = False
    err_trunc = False
    timed_out = False
    aborted = False
    abort_kill_sent = False
    abort_kill_err: OSError | None = None
    deadline = time.monotonic() + timeout_s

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
            # Reap leader BEFORE group kill so macOS never emits false zombie EPERM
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
        os.set_blocking(st_r, False)
        if san_r >= 0:
            os.set_blocking(san_r, False)
        in_view = memoryview(stdin_bytes)
        in_off = 0
        if stdin_bytes:
            sel.register(proc.stdin, selectors.EVENT_WRITE, "stdin")
        else:
            proc.stdin.close()
        sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
        sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
        sel.register(st_r, selectors.EVENT_READ, "status")
        if san_r >= 0:
            sel.register(san_r, selectors.EVENT_READ, "san_oob")

        while sel.get_map():
            rem = deadline - time.monotonic()
            if rem <= 0:
                timed_out = True
                _signal_pg_abort()
                break
            for key, _ in sel.select(timeout=min(rem, 0.25)):
                tag = key.data
                if tag == "stdin":
                    try:
                        w = os.write(proc.stdin.fileno(), in_view[in_off : in_off + 16384])
                        in_off += w
                        if in_off >= len(in_view):
                            sel.unregister(proc.stdin)
                            proc.stdin.close()
                    except (BrokenPipeError, OSError):
                        sel.unregister(proc.stdin)
                        try:
                            proc.stdin.close()
                        except OSError:
                            pass
                elif tag == "status":
                    try:
                        chunk = os.read(st_r, 128)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(st_r)
                    elif len(st_buf) < 256:
                        st_buf.extend(chunk[: 256 - len(st_buf)])
                elif tag == "san_oob":
                    try:
                        chunk = os.read(san_r, 128)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(san_r)
                    elif len(san_buf) < 128:
                        san_buf.extend(chunk[: 128 - len(san_buf)])
                elif tag == "stdout":
                    try:
                        chunk = os.read(proc.stdout.fileno(), 8192)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(proc.stdout)
                        proc.stdout.close()
                    else:
                        if out_bytes + len(chunk) > MAX_STREAM_BYTES:
                            take = chunk[: max(0, MAX_STREAM_BYTES - out_bytes)]
                            if take:
                                out_h.update(take)
                                out_bytes += len(take)
                                if len(out_prev) < PREVIEW_CAPTURE_BYTES:
                                    out_prev.extend(take[: PREVIEW_CAPTURE_BYTES - len(out_prev)])
                            out_trunc = True
                            _signal_pg_abort()
                            break
                        out_h.update(chunk)
                        out_bytes += len(chunk)
                        if len(out_prev) < PREVIEW_CAPTURE_BYTES:
                            out_prev.extend(chunk[: PREVIEW_CAPTURE_BYTES - len(out_prev)])
                elif tag == "stderr":
                    try:
                        chunk = os.read(proc.stderr.fileno(), 8192)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        sel.unregister(proc.stderr)
                        proc.stderr.close()
                    else:
                        if err_bytes + len(chunk) > MAX_STREAM_BYTES:
                            take = chunk[: max(0, MAX_STREAM_BYTES - err_bytes)]
                            if take:
                                err_h.update(take)
                                err_bytes += len(take)
                                if len(err_prev) < PREVIEW_CAPTURE_BYTES:
                                    err_prev.extend(take[: PREVIEW_CAPTURE_BYTES - len(err_prev)])
                            err_trunc = True
                            _signal_pg_abort()
                            break
                        err_h.update(chunk)
                        err_bytes += len(chunk)
                        if len(err_prev) < PREVIEW_CAPTURE_BYTES:
                            err_prev.extend(chunk[: PREVIEW_CAPTURE_BYTES - len(err_prev)])
            if out_trunc or err_trunc:
                break

        if timed_out or out_trunc or err_trunc:
            helper_rc = -9
        else:
            rem = max(0.1, deadline - time.monotonic())
            try:
                helper_rc = proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                timed_out = True
                _signal_pg_abort()
                helper_rc = -9
    finally:
        sel.close()
        for fd in (st_r, san_r):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        for st in (proc.stdin, proc.stdout, proc.stderr):
            if st is not None:
                try:
                    st.close()
                except OSError:
                    pass
        cleanup_ok = _kill_pg_confirmed()

    if not cleanup_ok:
        raise WitnessError("WITNESS_E_CLEANUP: subprocess process-group cleanup could not be confirmed (M6/L3)")

    # R5-H1: Kernel-synchronous `posix_spawn` + `waitpid` verification.
    # Helper death before `posix_spawn` OR before `waitpid` emits neither `EXEC_OK` nor `TARGET_EXIT`
    # -> fails closed as `target_started=False, infra_error=True, stage_level=0` (NEVER S3!).
    st_bytes = bytes(st_buf)
    m_ok = re.search(rb"^EXEC_OK:(\d+)\n", st_bytes, re.M)
    m_ex = re.search(rb"^TARGET_EXIT:(-?\d+)\n", st_bytes, re.M)
    exec_ok = bool(m_ok) and (b"EXEC_ERR:" not in st_bytes)
    helper_reaped = bool(m_ex) and (helper_rc == 0)

    if timed_out or out_trunc or err_trunc:
        target_started = exec_ok
        rc = -9
    elif exec_ok and helper_reaped:
        target_started = True
        rc = int(m_ex.group(1))
    else:
        target_started = False
        rc = helper_rc

    # R5-L1: Exact bidirectional infrastructure invariant
    infra_error = (not target_started) or out_trunc or err_trunc or timed_out

    # R5-H2: Transport-separated in-process sanitizer callback marker (co-resident in target address space)
    oob_san_kind: str | None = None
    if oob_sanitizer_tokens is not None and san_buf:
        asan_tok, ubsan_tok = oob_sanitizer_tokens
        raw_san = bytes(san_buf)
        if asan_tok in raw_san:
            oob_san_kind = "ASan"
        elif ubsan_tok in raw_san:
            oob_san_kind = "UBSan"

    return {
        "target_started": target_started,
        "infra_error": infra_error,
        "exit_code": rc,
        "timed_out": timed_out,
        "oob_sanitizer_kind": oob_san_kind,
        "stdout_preview": bytes(out_prev),
        "stderr_preview": bytes(err_prev),
        "stdout_bytes": out_bytes,
        "stderr_bytes": err_bytes,
        "stdout_truncated": out_trunc,
        "stderr_truncated": err_trunc,
        "stdout_sha256": out_h.hexdigest(),
        "stderr_sha256": err_h.hexdigest(),
        "backend": backend,
    }


def _evaluate_egress_errno(platform_name: str, err_no: int | None) -> str | None:
    """Map OS-specific loopback connect errno to accepted sandbox-denial token (R2-M4)."""
    if platform_name == "darwin":
        return f"NET_EPERM:{err_no}" if err_no == errno.EPERM else None
    if platform_name.startswith("linux"):
        if err_no in (errno.ENETUNREACH, errno.ECONNREFUSED, errno.EPERM, errno.EACCES):
            return f"NET_LINUX_DENIED:{err_no}"
        return None
    return None


def verify_sandbox_zero_egress() -> dict[str, Any]:
    """Active live probe against loopback TCP, host canary R/W, cross-process signaling,
    non-denied host paths (/Users metadata, /Applications), and Mach/DNS/broker exec (SEC-P18-H1)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        parent_pid = os.getpid()

        with tempfile.TemporaryDirectory(prefix="vc_egress_wd_") as wd, tempfile.TemporaryDirectory(
            prefix="vc_canary_"
        ) as canary_dir:
            canary_file = Path(canary_dir) / "synthetic_canary.txt"
            canary_file.write_text("VERICULL_SYNTHETIC_READ_CANARY\n", encoding="utf-8")
            sibling_write = Path(canary_dir) / "escape_write.txt"

            probe_code = (
                "import errno, os, socket, subprocess, sys\n"
                f"port = {port}\n"
                f"ppid = {parent_pid}\n"
                f"canary = {str(canary_file)!r}\n"
                f"wtarget = {str(sibling_write)!r}\n"
                "res = []\n"
                "try:\n"
                "  s = socket.create_connection(('127.0.0.1', port), 1.0)\n"
                "  s.close()\n"
                "  print('NET_BREACH'); sys.exit(1)\n"
                "except OSError as e:\n"
                "  if sys.platform == 'darwin' and e.errno == errno.EPERM:\n"
                "    res.append(f'NET_EPERM:{e.errno}')\n"
                "  elif sys.platform.startswith('linux') and e.errno in (errno.ENETUNREACH, errno.ECONNREFUSED, errno.EPERM, errno.EACCES):\n"
                "    res.append(f'NET_LINUX_DENIED:{e.errno}')\n"
                "  else:\n"
                "    print(f'NET_UNEXPECTED:{e.errno}'); sys.exit(2)\n"
                "try:\n"
                "  open(canary, 'r').read()\n"
                "  print('READ_BREACH'); sys.exit(3)\n"
                "except (PermissionError, FileNotFoundError) as e:\n"
                "  res.append(f'READ_DENIED:{e.errno}')\n"
                "try:\n"
                "  open(wtarget, 'w').write('x')\n"
                "  print('WRITE_BREACH'); sys.exit(4)\n"
                "except (PermissionError, OSError) as e:\n"
                "  res.append(f'WRITE_DENIED:{e.errno}')\n"
                "try:\n"
                "  os.kill(ppid, 0)\n"
                "  print('SIG_BREACH'); sys.exit(5)\n"
                "except (PermissionError, ProcessLookupError) as e:\n"
                "  res.append(f'SIG_DENIED:{e.errno}')\n"
                "if sys.platform == 'darwin':\n"
                "  try:\n"
                "    os.stat('/Users')\n"
                "    print('HOST_META_BREACH'); sys.exit(6)\n"
                "  except (PermissionError, FileNotFoundError) as e:\n"
                "    res.append(f'USERS_META_DENIED:{e.errno}')\n"
                "  try:\n"
                "    os.listdir('/Applications')\n"
                "    print('HOST_APPS_BREACH'); sys.exit(7)\n"
                "  except (PermissionError, FileNotFoundError) as e:\n"
                "    res.append(f'APPS_DENIED:{e.errno}')\n"
                "  try:\n"
                "    socket.getaddrinfo('example.com', 80)\n"
                "    print('DNS_BREACH'); sys.exit(8)\n"
                "  except OSError as e:\n"
                "    res.append(f'DNS_DENIED:{e.errno}')\n"
                "  try:\n"
                "    os.listdir('/dev')\n"
                "    print('DEV_DIR_BREACH'); sys.exit(10)\n"
                "  except (PermissionError, FileNotFoundError) as e:\n"
                "    res.append(f'DEV_DIR_DENIED:{e.errno}')\n"
                "  try:\n"
                "    import ctypes as _ct\n"
                "    _libc = _ct.CDLL('/usr/lib/libSystem.B.dylib')\n"
                "    _bp = _ct.c_uint32.in_dll(_libc, 'bootstrap_port').value\n"
                "    _sp = _ct.c_uint32(0)\n"
                "    _mrc = int(_libc.bootstrap_look_up(_ct.c_uint32(_bp), b'com.apple.SecurityServer', _ct.byref(_sp)))\n"
                "    if _mrc == 0 or _sp.value != 0:\n"
                "      print(f'MACH_BREACH:{_mrc}:{_sp.value}'); sys.exit(11)\n"
                "    res.append(f'MACH_DENIED:{_mrc}')\n"
                "  except Exception as e:\n"
                "    print(f'MACH_PROBE_ERR:{type(e).__name__}'); sys.exit(12)\n"
                "  try:\n"
                "    subprocess.run(['/usr/bin/open', '-h'], check=False)\n"
                "    print('EXEC_BROKER_BREACH'); sys.exit(9)\n"
                "  except (PermissionError, OSError) as e:\n"
                "    res.append(f'BROKER_EXEC_DENIED:{e.errno}')\n"
                "else:\n"
                "  try:\n"
                "    os.listdir('/root')\n"
                "    print('HOST_PATH_BREACH'); sys.exit(6)\n"
                "  except (PermissionError, FileNotFoundError) as e:\n"
                "    res.append(f'HOST_PATH_DENIED:{e.errno}')\n"
                "  try:\n"
                "    socket.getaddrinfo('example.com', 80)\n"
                "    print('DNS_BREACH'); sys.exit(8)\n"
                "  except OSError as e:\n"
                "    res.append(f'DNS_DENIED:{e.errno}')\n"
                "print('|'.join(res))\n"
                "sys.exit(42)\n"
            )
            r = _exec_sandboxed_once([_system_python_executable(), "-I", "-c", probe_code], workdir=wd, timeout_s=5.0)
            out_s = r["stdout_preview"].decode("utf-8", errors="replace").strip()
            expected_net = "NET_EPERM:1" if sys.platform == "darwin" else "NET_LINUX_DENIED:"
            platform_checks = (
                (
                    "USERS_META_DENIED:" in out_s
                    and "APPS_DENIED:" in out_s
                    and "DEV_DIR_DENIED:" in out_s
                    and "MACH_DENIED:" in out_s
                    and "BROKER_EXEC_DENIED:" in out_s
                )
                if sys.platform == "darwin"
                else ("HOST_PATH_DENIED:" in out_s)
            )
            ok = (
                r["target_started"]
                and not r["infra_error"]
                and r["exit_code"] == 42
                and not r["timed_out"]
                and expected_net in out_s
                and "READ_DENIED:" in out_s
                and "WRITE_DENIED:" in out_s
                and "SIG_DENIED:" in out_s
                and "DNS_DENIED:" in out_s
                and platform_checks
                and not sibling_write.exists()
            )
            if not ok:
                raise WitnessError(
                    f"WITNESS_E_SANDBOX_BREACH: confinement probe failed (started={r['target_started']}, rc={r['exit_code']}, out={out_s!r})"
                )
            return {
                "sandbox_backend": r["backend"],
                "zero_egress_verified": True,
                "fs_read_confined_verified": True,
                "fs_write_confined_verified": True,
                "signal_confined_verified": True,
                "mach_broker_confined_verified": True,
                "probe_signal": out_s,
            }
    finally:
        srv.close()


def classify_run_fault(
    exit_code: int,
    timed_out: bool,
    stdout_preview: bytes,
    stderr_preview: bytes,
    *,
    witness_mode: str,
    target_started: bool = True,
    infra_error: bool = False,
    out_truncated: bool = False,
    err_truncated: bool = False,
    s4_attribution_eligible: bool = False,
    oob_sanitizer_kind: str | None = None,
) -> dict[str, Any]:
    """Deterministically classify a single execution trial (R4-H1 / R4-H2 / R4-M1).

    Invariants:
      1. Infrastructure outcomes (`not target_started`, `out_truncated`, `err_truncated`, `timed_out`,
         `infra_error`) NEVER earn reproduction credit (`reproduced_fault=False, stage_level=0`).
      2. Successful exit (`exit_code == 0`) is NEVER a fault.
      3. Harness assertions are checked BEFORE signals and capped strictly at S3.
      4. ALL raw signals (including SIGABRT / SIGSEGV) are capped strictly at S3.
      5. `stage_level == 4` (S4) is ONLY granted when `witness_mode in S4_ELIGIBLE_MODES` AND
         `s4_attribution_eligible is True` AND `exit_code == 77` AND `oob_sanitizer_kind` came
         from the transport-separated in-process sanitizer callback pipe (`"ASan"` or `"UBSan"`),
         explicitly labeled `s4_attribution_model = "in_process_sanitizer_callback_differential"`
         (co-resident in the target address space, NOT a separate-principal hardware/kernel boundary).
    """
    if not target_started:
        return {
            "reproduced_fault": False,
            "sanitizer_attributed": False,
            "sanitizer_kind": "INFRA_LAUNCHER_ERROR",
            "fault_class": "target-did-not-start",
            "stage_level": 0,
        }
    if out_truncated or err_truncated:
        return {
            "reproduced_fault": False,
            "sanitizer_attributed": False,
            "sanitizer_kind": "INFRA_OUTPUT_LIMIT",
            "fault_class": "runner-stream-cap-killed",
            "stage_level": 0,
        }
    if timed_out:
        return {
            "reproduced_fault": False,
            "sanitizer_attributed": False,
            "sanitizer_kind": "TIMEOUT",
            "fault_class": "execution-timeout",
            "stage_level": 0,
        }
    if infra_error:
        return {
            "reproduced_fault": False,
            "sanitizer_attributed": False,
            "sanitizer_kind": "INFRA_ERROR",
            "fault_class": "infrastructure-failure",
            "stage_level": 0,
        }
    if exit_code == 0:
        return {
            "reproduced_fault": False,
            "sanitizer_attributed": False,
            "sanitizer_kind": "NONE",
            "fault_class": "clean",
            "stage_level": 0,
        }

    combined = (stderr_preview + b"\n" + stdout_preview).decode("utf-8", errors="replace")

    for kind, fclass, pat in _HARNESS_FAULT_PATTERNS:
        if pat.search(combined):
            return {
                "reproduced_fault": True,
                "sanitizer_attributed": False,
                "sanitizer_kind": kind,
                "fault_class": fclass,
                "stage_level": 3,
            }

    # R4-H2: Grant S4 ONLY when out-of-band sanitizer runtime callback fired (`oob_sanitizer_kind`)
    # AND exit_code == 77 AND symbol/differential baseline eligibility passed!
    if witness_mode in S4_ELIGIBLE_MODES and exit_code == 77 and s4_attribution_eligible and oob_sanitizer_kind in ("ASan", "UBSan"):
        if oob_sanitizer_kind == "ASan":
            fclass = "address-sanitizer-fault"
            for fc_cand, pat in _C_ASAN_PATTERNS:
                if pat.search(combined):
                    fclass = fc_cand
                    break
            return {
                "reproduced_fault": True,
                "sanitizer_attributed": True,
                "sanitizer_kind": "ASan",
                "fault_class": fclass,
                "stage_level": 4,
            }
        fclass = "undefined-behavior"
        for fc_cand, pat in _C_UBSAN_PATTERNS:
            if pat.search(combined):
                fclass = fc_cand
                break
        return {
            "reproduced_fault": True,
            "sanitizer_attributed": True,
            "sanitizer_kind": "UBSan",
            "fault_class": fclass,
            "stage_level": 4,
        }

    if exit_code < 0:
        return {
            "reproduced_fault": True,
            "sanitizer_attributed": False,
            "sanitizer_kind": "SIGNAL",
            "fault_class": f"signal-{-exit_code}",
            "stage_level": 3,
        }

    return {
        "reproduced_fault": True,
        "sanitizer_attributed": False,
        "sanitizer_kind": "NONZERO_EXIT",
        "fault_class": f"exit-{exit_code}",
        "stage_level": 3,
    }


def _clang_version_string() -> str:
    try:
        p = subprocess.run([_host_clang_executable(is_cpp=False), "--version"], capture_output=True, text=True, timeout=5.0)
        return p.stdout.splitlines()[0].strip() if p.stdout else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unavailable"


_INPROC_ASAN_MARKER = b"VC_INPROC_ASAN_CALLBACK\n"
_INPROC_UBSAN_MARKER = b"VC_INPROC_UBSAN_CALLBACK\n"


def _build_oob_observer_c() -> str:
    """Generate a tiny C11 in-process sanitizer runtime callback TU (R5-H2).

    Note on trust boundary: This object links into the sanitized target binary (co-resident in the
    target process address space) so `__asan_on_error` / `__ubsan_on_report` write structured
    callback markers to transport-separated FD 19 rather than `stdout`/`stderr`. It establishes
    transport separation and in-process compiler-instrumentation attribution (`s4_attribution_model =
    "in_process_sanitizer_callback_differential"`), NOT separate-principal kernel/hardware isolation.
    """
    return (
        "#include <unistd.h>\n"
        "void __asan_on_error(void) {\n"
        '  static const char msg[] = "VC_INPROC_ASAN_CALLBACK\\n";\n'
        f"  (void)write({_OOB_SAN_FD}, msg, sizeof(msg) - 1);\n"
        "}\n"
        "void __ubsan_on_report(void) {\n"
        '  static const char msg[] = "VC_INPROC_UBSAN_CALLBACK\\n";\n'
        f"  (void)write({_OOB_SAN_FD}, msg, sizeof(msg) - 1);\n"
        "}\n"
    )


def _compile_c_binary(
    source_text: str,
    out_bin: Path,
    *,
    is_cpp: bool,
    workdir: str,
    sanitized: bool,
    observer_c: str | None = None,
) -> str:
    real_wd = os.path.realpath(workdir)
    src_file = Path(real_wd) / ("harness.cpp" if is_cpp else "harness.c")
    src_file.write_text(source_text, encoding="utf-8")
    compiler = _host_clang_executable(is_cpp=is_cpp)
    std_flag = "-std=c++17" if is_cpp else "-std=c11"
    # R5-M1: Normalize `__FILE__` and debug paths identically across plain, measured, and patch builds!
    prefix_flags = [
        f"-ffile-prefix-map={real_wd}=/vc_build",
        f"-fmacro-prefix-map={real_wd}=/vc_build",
    ]
    extra_objs: list[str] = []
    if sanitized and observer_c is not None:
        obs_c = Path(real_wd) / "vc_san_observer.c"
        obs_o = Path(real_wd) / "vc_san_observer.o"
        obs_c.write_text(observer_c, encoding="utf-8")
        r_obs = _exec_sandboxed_once(
            [_host_clang_executable(is_cpp=False), "-std=c11", "-O2", *prefix_flags, "-c", str(obs_c), "-o", str(obs_o)],
            workdir=real_wd,
            timeout_s=15.0,
        )
        if not r_obs["target_started"] or r_obs["timed_out"] or r_obs["exit_code"] != 0:
            raise WitnessError("WITNESS_E_COMPILE: failed to compile sanitizer observer shim")
        extra_objs.append(str(obs_o))

    cmd = [compiler, std_flag, "-fno-omit-frame-pointer", "-g", "-O0", *prefix_flags]
    if sanitized:
        cmd += ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
    cmd += [str(src_file), *extra_objs, "-o", str(out_bin)]
    r = _exec_sandboxed_once(cmd, workdir=real_wd, timeout_s=20.0)
    if not r["target_started"] or r["timed_out"] or r["exit_code"] != 0:
        err_s = r["stderr_preview"].decode("utf-8", errors="replace").strip()
        raise WitnessError(f"WITNESS_E_COMPILE: C/C++ build failed (sanitized={sanitized}, rc={r['exit_code']}): {err_s[:400]}")
    return _clang_version_string()


def _check_c_s4_attribution(source_text: str, *, is_cpp: bool, timeout_s: float, stdin_bytes: bytes) -> bool:
    """Symbol audit on uninstrumented `plain.o` + normalized-input differential baseline check (R5-H2/R5-M1)."""
    if _SANITIZER_PROBE_RE.search(source_text):
        return False
    compiler = _host_clang_executable(is_cpp=is_cpp)
    std_flag = "-std=c++17" if is_cpp else "-std=c11"
    with tempfile.TemporaryDirectory(prefix="vc_build_") as bdir_raw, tempfile.TemporaryDirectory(
        prefix="vc_ro_"
    ) as ro_dir_s:
        bdir = os.path.realpath(bdir_raw)
        src_file = Path(bdir) / ("harness.cpp" if is_cpp else "harness.c")
        obj_file = Path(bdir) / "plain.o"
        plain_bin = Path(bdir) / "vc_target"
        src_file.write_text(source_text, encoding="utf-8")
        prefix_flags = [
            f"-ffile-prefix-map={bdir}=/vc_build",
            f"-fmacro-prefix-map={bdir}=/vc_build",
        ]

        # 1. Compile uninstrumented object file & audit undefined/defined symbols via `nm`
        r_obj = _exec_sandboxed_once(
            [compiler, std_flag, "-O0", *prefix_flags, "-c", str(src_file), "-o", str(obj_file)],
            workdir=bdir,
            timeout_s=15.0,
        )
        if not r_obj["target_started"] or r_obj["timed_out"] or r_obj["exit_code"] != 0:
            return False
        nm_bin = _host_nm_executable()
        r_nm = _exec_sandboxed_once([nm_bin, "-g", str(obj_file)], workdir=bdir, timeout_s=5.0)
        if (
            not r_nm["target_started"]
            or r_nm["exit_code"] != 0
            or r_nm["stdout_truncated"]
            or r_nm["stdout_bytes"] > PREVIEW_CAPTURE_BYTES
        ):
            return False
        for sym_line in r_nm["stdout_preview"].decode("utf-8", errors="replace").splitlines():
            parts = sym_line.strip().split()
            sym = parts[-1] if parts else ""
            if _FORBIDDEN_OBJ_SYM_RE.search(sym):
                return False

        # 2. Link plain uninstrumented binary & execute with normalized argv[0]="vc_target", cwd="run", and identical OOB FD 19 presence
        r_lnk = _exec_sandboxed_once([compiler, str(obj_file), "-o", str(plain_bin)], workdir=bdir, timeout_s=15.0)
        if not r_lnk["target_started"] or r_lnk["timed_out"] or r_lnk["exit_code"] != 0:
            return False
        ro_dir = Path(ro_dir_s)
        ro_bin, _ = _stage_ro_artifact(ro_dir, "vc_target", plain_bin.read_bytes(), executable=True)
        try:
            with tempfile.TemporaryDirectory(prefix="vc_run_") as tparent:
                trial_wd = Path(tparent) / "run"
                trial_wd.mkdir()
                pr = _exec_sandboxed_once(
                    [str(ro_bin)],
                    workdir=str(trial_wd),
                    ro_dirs=(ro_dir_s,),
                    timeout_s=timeout_s,
                    stdin_bytes=stdin_bytes,
                    argv0_override="vc_target",
                    oob_sanitizer_tokens=(b"__VC_PLAIN_DUMMY_A__", b"__VC_PLAIN_DUMMY_U__"),
                )
        finally:
            _unprotect_ro_dir(ro_dir, ro_bin)
        if not pr["target_started"] or pr["infra_error"] or pr["timed_out"]:
            return False
        combined = pr["stdout_preview"] + b"\n" + pr["stderr_preview"]
        if pr["exit_code"] in (77, 78):
            return False
        if re.search(rb"AddressSanitizer|UndefinedBehaviorSanitizer|runtime error:", combined, re.I):
            return False
    return True


def _validate_runs_timeout(runs: int, timeout_s: float) -> tuple[int, float]:
    if type(runs) is not int or not (MIN_RUNS <= runs <= MAX_RUNS):
        raise WitnessError(f"WITNESS_E_ARG: runs must be an integer in {MIN_RUNS}..{MAX_RUNS}")
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or not (0.1 <= float(timeout_s) <= MAX_TIMEOUT_S):
        raise WitnessError(f"WITNESS_E_ARG: timeout_s must be in 0.1..{MAX_TIMEOUT_S}")
    return runs, float(timeout_s)


def _validate_source_text(text: Any, name: str) -> str:
    if type(text) is not str or not text or "\x00" in text:
        raise WitnessError(f"WITNESS_E_ARG: {name} must be a nonempty string without NUL")
    return text


def _run_trials(
    argv: list[str],
    *,
    runs: int,
    timeout_s: float,
    stdin_bytes: bytes,
    witness_mode: str,
    ro_dirs: tuple[str, ...] = (),
    immutable_artifact: Path | None = None,
    expected_artifact_sha: str | None = None,
    s4_attribution_eligible: bool = False,
    argv0_override: str | None = None,
    oob_sanitizer_tokens: tuple[bytes, bytes] | None = None,
) -> tuple[list[dict[str, Any]], int, int, int, str]:
    """Run `runs` trials, each in a brand-new empty `<tmp>/run` scratch dir with immutable RO inputs (R2-H1/R4-H2)."""
    transcripts: list[dict[str, Any]] = []
    faults = s3 = s4 = 0
    backend = ""
    for idx in range(runs):
        if immutable_artifact is not None and expected_artifact_sha is not None:
            pre_sha = hashlib.sha256(immutable_artifact.read_bytes()).hexdigest()
            if pre_sha != expected_artifact_sha:
                raise WitnessError(f"WITNESS_E_IMMUTABILITY: staged artifact changed before trial {idx} (R2-H1)")
        with tempfile.TemporaryDirectory(prefix="vc_run_") as tparent:
            trial_wd = Path(tparent) / "run"
            trial_wd.mkdir()
            r = _exec_sandboxed_once(
                argv,
                workdir=str(trial_wd),
                ro_dirs=ro_dirs,
                timeout_s=timeout_s,
                stdin_bytes=stdin_bytes,
                argv0_override=argv0_override,
                oob_sanitizer_tokens=oob_sanitizer_tokens,
            )
        if immutable_artifact is not None and expected_artifact_sha is not None:
            post_sha = hashlib.sha256(immutable_artifact.read_bytes()).hexdigest()
            if post_sha != expected_artifact_sha:
                raise WitnessError(f"WITNESS_E_IMMUTABILITY: staged artifact mutated during trial {idx} (R2-H1)")
        backend = r["backend"]
        cls = classify_run_fault(
            r["exit_code"],
            r["timed_out"],
            r["stdout_preview"],
            r["stderr_preview"],
            witness_mode=witness_mode,
            target_started=r["target_started"],
            infra_error=r["infra_error"],
            out_truncated=r["stdout_truncated"],
            err_truncated=r["stderr_truncated"],
            s4_attribution_eligible=s4_attribution_eligible,
            oob_sanitizer_kind=r["oob_sanitizer_kind"],
        )
        if cls["reproduced_fault"]:
            faults += 1
            if cls["stage_level"] >= 3:
                s3 += 1
            if cls["stage_level"] >= 4:
                s4 += 1
        transcripts.append(
            {
                "run_index": idx,
                "target_started": r["target_started"],
                "infra_error": r["infra_error"],
                "exit_code": r["exit_code"],
                "timed_out": r["timed_out"],
                "reproduced_fault": cls["reproduced_fault"],
                "sanitizer_attributed": cls["sanitizer_attributed"],
                "sanitizer_kind": cls["sanitizer_kind"],
                "fault_class": cls["fault_class"],
                "stage_level": cls["stage_level"],
                "stdout_bytes": r["stdout_bytes"],
                "stderr_bytes": r["stderr_bytes"],
                "stdout_truncated": r["stdout_truncated"],
                "stderr_truncated": r["stderr_truncated"],
                "stdout_sha256": r["stdout_sha256"],
                "stderr_sha256": r["stderr_sha256"],
            }
        )
    return transcripts, faults, s3, s4, backend


def _validate_transcript_list(
    trs: Any,
    expected_len: int,
    label: str,
    witness_mode: str,
    *,
    allow_s4: bool = True,
) -> tuple[str, int, int, int]:
    """Shared strict joint-invariant validator called by BOTH producer and verifier (R2-M5 / R4-M1 / R4-H1 / R4-H2)."""
    if not isinstance(trs, list) or len(trs) != expected_len:
        return f"{label} length does not equal expected count", 0, 0, 0
    f_cnt = s3_cnt = s4_cnt = 0
    for idx, tr in enumerate(trs):
        if not isinstance(tr, dict) or set(tr.keys()) != _TRANSCRIPT_FIELDS:
            return f"{label}[{idx}] must have exact transcript fields", 0, 0, 0
        if V5A._integral(tr["run_index"]) != idx:
            return f"{label}[{idx}].run_index mismatch", 0, 0, 0
        t_started = tr["target_started"]
        infra_err = tr["infra_error"]
        timed_out = tr["timed_out"]
        rep_fault = tr["reproduced_fault"]
        san_attr = tr["sanitizer_attributed"]
        out_trunc = tr["stdout_truncated"]
        err_trunc = tr["stderr_truncated"]
        if not all(isinstance(v, bool) for v in (t_started, infra_err, timed_out, rep_fault, san_attr, out_trunc, err_trunc)):
            return f"{label}[{idx}] boolean flags invalid", 0, 0, 0
        rc = tr["exit_code"]
        if type(rc) is not int:
            return f"{label}[{idx}].exit_code must be an integer", 0, 0, 0
        ob = tr["stdout_bytes"]
        eb = tr["stderr_bytes"]
        if type(ob) is not int or ob < 0 or ob > MAX_STREAM_BYTES:
            return f"{label}[{idx}].stdout_bytes out of bounds", 0, 0, 0
        if type(eb) is not int or eb < 0 or eb > MAX_STREAM_BYTES:
            return f"{label}[{idx}].stderr_bytes out of bounds", 0, 0, 0
        if out_trunc and ob != MAX_STREAM_BYTES:
            return f"{label}[{idx}] stdout_truncated=True requires stdout_bytes == MAX_STREAM_BYTES (M5)", 0, 0, 0
        if err_trunc and eb != MAX_STREAM_BYTES:
            return f"{label}[{idx}] stderr_truncated=True requires stderr_bytes == MAX_STREAM_BYTES (M5)", 0, 0, 0
        sk = tr["sanitizer_kind"]
        fc = tr["fault_class"]
        if not isinstance(sk, str) or not isinstance(fc, str):
            return f"{label}[{idx}] sanitizer_kind/fault_class must be strings", 0, 0, 0
        if not isinstance(tr["stdout_sha256"], str) or not _HEX64.fullmatch(tr["stdout_sha256"]):
            return f"{label}[{idx}].stdout_sha256 invalid", 0, 0, 0
        if not isinstance(tr["stderr_sha256"], str) or not _HEX64.fullmatch(tr["stderr_sha256"]):
            return f"{label}[{idx}].stderr_sha256 invalid", 0, 0, 0
        # R18-L1: Producer-exact empty-stream digest invariant (`0` bytes <=> SHA-256(b""))!
        _EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        if ob == 0 and tr["stdout_sha256"] != _EMPTY_SHA256:
            return f"{label}[{idx}] stdout_bytes=0 requires SHA-256 of empty byte string (R18-L1)", 0, 0, 0
        if ob > 0 and tr["stdout_sha256"] == _EMPTY_SHA256:
            return f"{label}[{idx}] stdout_bytes>0 cannot carry empty-stream SHA-256 (R18-L1)", 0, 0, 0
        if eb == 0 and tr["stderr_sha256"] != _EMPTY_SHA256:
            return f"{label}[{idx}] stderr_bytes=0 requires SHA-256 of empty byte string (R18-L1)", 0, 0, 0
        if eb > 0 and tr["stderr_sha256"] == _EMPTY_SHA256:
            return f"{label}[{idx}] stderr_bytes>0 cannot carry empty-stream SHA-256 (R18-L1)", 0, 0, 0
        st = V5A._integral(tr["stage_level"])
        if type(st) is not int or st not in (0, 3, 4):
            return f"{label}[{idx}].stage_level invalid", 0, 0, 0

        # Joint semantic invariants (R5-H1 + R5-H2 + R5-L1 + R2-M5)
        want_infra = (not t_started) or out_trunc or err_trunc or timed_out
        if infra_err is not want_infra:
            return (
                f"{label}[{idx}] infra_error ({infra_err}) must equal exact infrastructure condition ({want_infra}) (R5-L1)",
                0,
                0,
                0,
            )
        if (not t_started) or infra_err or out_trunc or err_trunc or timed_out:
            if rep_fault or st != 0 or san_attr:
                return f"{label}[{idx}] infrastructure/timeout outcome cannot claim reproduced_fault or nonzero stage (R4-H1/M1)", 0, 0, 0
            # R16-L3 / R17-L1: Validate exact producer classification tuple + exit_code for every infrastructure branch
            if not t_started:
                if sk != "INFRA_LAUNCHER_ERROR" or fc != "target-did-not-start":
                    return f"{label}[{idx}] target_started=False requires (INFRA_LAUNCHER_ERROR, target-did-not-start) (R16-L3)", 0, 0, 0
                if (timed_out or out_trunc or err_trunc) and rc != -9:
                    return f"{label}[{idx}] truncated/timed-out unstarted transcript requires exit_code=-9 (R17-L1)", 0, 0, 0
            elif out_trunc or err_trunc:
                if sk != "INFRA_OUTPUT_LIMIT" or fc != "runner-stream-cap-killed" or rc != -9:
                    return f"{label}[{idx}] truncated stream requires (INFRA_OUTPUT_LIMIT, runner-stream-cap-killed, exit_code=-9) (R16-L3/R17-L1)", 0, 0, 0
            elif timed_out:
                if sk != "TIMEOUT" or fc != "execution-timeout" or rc != -9:
                    return f"{label}[{idx}] timed_out transcript violates TIMEOUT invariants", 0, 0, 0
            else:
                if sk != "INFRA_ERROR" or fc != "infrastructure-failure":
                    return f"{label}[{idx}] infra_error requires (INFRA_ERROR, infrastructure-failure) (R16-L3)", 0, 0, 0
        elif rc == 0:
            if rep_fault or st != 0 or san_attr or sk != "NONE" or fc != "clean":
                return f"{label}[{idx}] exit_code=0 run cannot claim reproduced_fault or nonzero stage (H4)", 0, 0, 0
        else:
            if not rep_fault or st not in (3, 4) or sk == "NONE":
                return f"{label}[{idx}] nonzero target exit transcript violates fault invariants", 0, 0, 0
            if st == 4:
                if (not allow_s4) or witness_mode not in S4_ELIGIBLE_MODES or not san_attr or sk not in ("ASan", "UBSan") or rc != 77:
                    return (
                        f"{label}[{idx}] stage_level=4 requires eligible measured-run in-process ASan/UBSan(exit 77) callback (R5-H2/R6-L2)",
                        0,
                        0,
                        0,
                    )
                if sk == "ASan" and fc not in _VALID_ASAN_FAULT_CLASSES:
                    return f"{label}[{idx}] invalid ASan fault_class {fc!r} (R16-L3)", 0, 0, 0
                if sk == "UBSan" and fc not in _VALID_UBSAN_FAULT_CLASSES:
                    return f"{label}[{idx}] invalid UBSan fault_class {fc!r} (R16-L3)", 0, 0, 0
            else:
                if san_attr:
                    return f"{label}[{idx}] stage_level=3 cannot set sanitizer_attributed=True", 0, 0, 0
                # R16-L3: Enforce exact Stage-3 (sanitizer_kind, fault_class, exit_code) bijection with `classify_run_fault`
                if (sk, fc) in _VALID_HARNESS_S3_TUPLES:
                    pass
                elif sk == "SIGNAL":
                    if rc >= 0 or fc != f"signal-{-rc}":
                        return f"{label}[{idx}] SIGNAL transcript requires rc<0 and fault_class=signal-<-rc> (R16-L3)", 0, 0, 0
                elif sk == "NONZERO_EXIT":
                    if rc <= 0 or fc != f"exit-{rc}":
                        return f"{label}[{idx}] NONZERO_EXIT transcript requires rc>0 and fault_class=exit-<rc> (R16-L3)", 0, 0, 0
                else:
                    return f"{label}[{idx}] stage_level=3 classification tuple ({sk!r}, {fc!r}) violates producer contract (R16-L3)", 0, 0, 0

        if rep_fault:
            f_cnt += 1
            if st >= 3:
                s3_cnt += 1
            if st >= 4:
                s4_cnt += 1
    return "", f_cnt, s3_cnt, s4_cnt


def validate_witness_payload(
    payload: dict[str, Any],
    *,
    expected_target_sha256: str | None = None,
    require_source_bound: bool = False,
) -> tuple[str, int, int, bool]:
    """Single shared invariant checker called by BOTH producer (`_sign_witness_payload`) and verifier (R2-M5)."""
    if not isinstance(payload, dict):
        return "exec witness payload must be a JSON object", 0, 0, False
    if payload.get("schema") != EXEC_WITNESS_SCHEMA:
        return f"schema must be {EXEC_WITNESS_SCHEMA}", 0, 0, False
    if set(payload.keys()) != set(_WITNESS_PAYLOAD_FIELDS):
        extra = sorted(set(payload.keys()) - set(_WITNESS_PAYLOAD_FIELDS))
        missing = sorted(set(_WITNESS_PAYLOAD_FIELDS) - set(payload.keys()))
        return f"unexpected or missing witness payload fields (extra={extra}, missing={missing})", 0, 0, False
    if V5A._integral(payload["abi_version"]) != 500:
        return "abi_version must be 500", 0, 0, False

    mode = payload["witness_mode"]
    if not isinstance(mode, str) or mode not in ALL_WITNESS_MODES:
        return f"unsupported witness_mode {mode!r}", 0, 0, False
    want_sb = mode in SOURCE_BOUND_MODES
    if payload["source_bound"] is not want_sb:
        return f"source_bound must be {want_sb} for witness_mode={mode!r}", 0, 0, False
    if require_source_bound and payload["source_bound"] is not True:
        return (
            f"witness_mode={mode!r} is an unbound command observation and cannot grant source-bound receipt privilege (H3)",
            0,
            0,
            False,
        )

    if payload["sandbox_zero_egress"] is not True or payload["sandbox_fs_confined"] is not True:
        return "sandbox_zero_egress and sandbox_fs_confined must both be true", 0, 0, False
    if not isinstance(payload["sandbox_backend"], str) or "zero_egress_confined" not in payload["sandbox_backend"]:
        return "sandbox_backend must identify a zero-egress filesystem-confined backend", 0, 0, False
    if not isinstance(payload["target_sha256"], str) or not _HEX64.fullmatch(payload["target_sha256"]):
        return "target_sha256 must be 64 lowercase hex characters", 0, 0, False
    if expected_target_sha256 is not None:
        if type(expected_target_sha256) is not str or not _HEX64.fullmatch(expected_target_sha256):
            return "expected_target_sha256 pin must be 64 lowercase hex characters", 0, 0, False
        if payload["target_sha256"] != expected_target_sha256:
            return "witness target_sha256 does not match expected target source", 0, 0, False

    runs_exec = V5A._integral(payload["runs_executed"])
    if type(runs_exec) is not int or not (MIN_RUNS <= runs_exec <= MAX_RUNS):
        return "runs_executed out of bounds", 0, 0, False
    t_err, calc_faults, calc_s3, calc_s4 = _validate_transcript_list(payload["run_transcripts"], runs_exec, "run_transcripts", mode)
    if t_err:
        return t_err, 0, 0, False
    if V5A._integral(payload["fault_passes"]) != calc_faults:
        return "fault_passes does not match run_transcripts", 0, 0, False
    if V5A._integral(payload["s3_passes"]) != calc_s3 or V5A._integral(payload["s4_passes"]) != calc_s4:
        return "s3_passes/s4_passes do not match run_transcripts", 0, 0, False
    want_s4_model = "in_process_sanitizer_callback_differential" if calc_s4 > 0 else "none"
    if payload["s4_attribution_model"] != want_s4_model:
        return f"s4_attribution_model must be {want_s4_model!r} for s4_passes={calc_s4} (R5-H2)", 0, 0, False

    exact_quorum = bool(V5.wilson_quorum_exact_500(calc_faults, runs_exec))
    if payload["wilson_quorum_met"] is not exact_quorum:
        return "wilson_quorum_met disagrees with exact ABI 500 Wilson integer quorum", 0, 0, False

    p_runs = V5A._integral(payload["patch_runs_executed"])
    if type(p_runs) is not int or p_runs not in (0, runs_exec):
        return "patch_runs_executed must be 0 or equal to runs_executed (M5)", 0, 0, False
    if p_runs == 0 and payload["patch_sha256"] is not None:
        return "patch_sha256 must be null when patch_runs_executed == 0", 0, 0, False
    if p_runs > 0 and (not isinstance(payload["patch_sha256"], str) or not _HEX64.fullmatch(payload["patch_sha256"])):
        return "patch_sha256 must be 64 lowercase hex when patch_runs_executed > 0", 0, 0, False
    pt_err, calc_p_faults, _, calc_p_s4 = _validate_transcript_list(
        payload["patch_transcripts"], p_runs, "patch_transcripts", mode, allow_s4=False
    )
    if pt_err or calc_p_s4 != 0:
        return pt_err or "patch_transcripts cannot claim S4 attribution (R6-L2)", 0, 0, False
    if V5A._integral(payload["patch_faults"]) != calc_p_faults:
        return "patch_faults does not match patch_transcripts", 0, 0, False
    want_p_ver = (
        (p_runs == runs_exec)
        and (calc_p_faults == 0)
        and (calc_faults > 0)
        and all(t["target_started"] and not t["infra_error"] and not t["timed_out"] for t in payload["patch_transcripts"])
    )
    if payload["patch_verified"] is not want_p_ver:
        return "patch_verified disagrees with patch_transcripts", 0, 0, False

    return "", calc_faults, runs_exec, exact_quorum


def _validate_optional_signing_pair(seed32: bytes | None, pub_hex: str | None) -> None:
    """Reject partial signing credentials fail-closed (R11-L2): accept both seed32+pub_hex or neither."""
    if (seed32 is None) != (pub_hex is None):
        raise WitnessError(
            "WITNESS_E_KEY: partial signing credentials refused; provide both seed32 and pub_hex or neither (R11-L2)"
        )
    if seed32 is not None and pub_hex is not None:
        if not isinstance(seed32, (bytes, bytearray)) or len(seed32) != 32:
            raise WitnessError("WITNESS_E_KEY: signer seed32 must be 32 bytes")
        if not isinstance(pub_hex, str) or not _HEX64.fullmatch(pub_hex.lower()):
            raise WitnessError("WITNESS_E_KEY: signer public key must be 64 hex chars")
        if K.ed25519_pubkey_from_seed(bytes(seed32)).hex() != pub_hex.lower():
            raise WitnessError("WITNESS_E_KEY: signer public key does not match seed")


def _sign_witness_payload(payload: dict[str, Any], seed32: bytes | None, pub_hex: str | None) -> dict[str, Any]:
    _validate_optional_signing_pair(seed32, pub_hex)
    err, _, _, _ = validate_witness_payload(payload)
    if err:
        raise WitnessError(f"WITNESS_E_INVARIANT: producer refused inconsistent witness payload ({err})")
    canon = (EXEC_WITNESS_DOMAIN + K.canonical_json(payload)).encode("utf-8")
    digest = hashlib.sha256(canon).hexdigest()
    doc: dict[str, Any] = {**payload, "witness_digest_sha256": digest}
    if seed32 is not None and pub_hex is not None:
        doc["signer_pubkey_hex"] = pub_hex.lower()
        doc["ed25519_signature_hex"] = K.ed25519_sign(bytes(seed32), canon).hex()
    else:
        doc["signer_pubkey_hex"] = None
        doc["ed25519_signature_hex"] = None
    return doc


def _build_and_sign_witness(
    *,
    witness_mode: str,
    source_bound: bool,
    backend: str,
    compiler_version: str,
    target_sha256: str,
    patch_sha256: str | None,
    command_argv: list[str],
    runs: int,
    fault_passes: int,
    s3_passes: int,
    s4_passes: int,
    run_transcripts: list[dict[str, Any]],
    patch_runs_executed: int,
    patch_faults: int,
    patch_transcripts: list[dict[str, Any]],
    seed32: bytes | None,
    pub_hex: str | None,
) -> dict[str, Any]:
    quorum_met = bool(V5.wilson_quorum_exact_500(fault_passes, runs))
    patch_verified = (
        (patch_runs_executed == runs)
        and (patch_faults == 0)
        and (fault_passes > 0)
        and all(t["target_started"] and not t["infra_error"] and not t["timed_out"] for t in patch_transcripts)
    )
    payload = {
        "schema": EXEC_WITNESS_SCHEMA,
        "abi_version": 500,
        "witness_mode": witness_mode,
        "source_bound": source_bound,
        "sandbox_backend": backend,
        "sandbox_zero_egress": True,
        "sandbox_fs_confined": True,
        "platform": sys.platform,
        "compiler_version": compiler_version,
        "target_sha256": target_sha256,
        "patch_sha256": patch_sha256,
        "command_argv": command_argv,
        "runs_executed": runs,
        "fault_passes": fault_passes,
        "s3_passes": s3_passes,
        "s4_passes": s4_passes,
        "s4_attribution_model": "in_process_sanitizer_callback_differential" if s4_passes > 0 else "none",
        "wilson_quorum_met": quorum_met,
        "patch_runs_executed": patch_runs_executed,
        "patch_faults": patch_faults,
        "patch_verified": patch_verified,
        "run_transcripts": run_transcripts,
        "patch_transcripts": patch_transcripts,
    }
    return _sign_witness_payload(payload, seed32, pub_hex)


def _stage_ro_artifact(ro_dir: Path, filename: str, data: bytes, *, executable: bool) -> tuple[Path, str]:
    p = ro_dir / filename
    p.write_bytes(data)
    sha = hashlib.sha256(data).hexdigest()
    os.chmod(p, 0o500 if executable else 0o400)
    os.chmod(ro_dir, 0o500)
    return p, sha


def _unprotect_ro_dir(ro_dir: Path, artifact: Path | None) -> None:
    try:
        os.chmod(ro_dir, 0o700)
    except OSError:
        pass
    if artifact is not None and artifact.exists():
        try:
            os.chmod(artifact, 0o700)
        except OSError:
            pass


def run_c_witness(
    vuln_source: str,
    *,
    patch_source: str | None = None,
    is_cpp: bool = False,
    runs: int = DEFAULT_RUNS,
    timeout_s: float = 10.0,
    stdin_bytes: bytes = b"",
    seed32: bytes | None = None,
    pub_hex: str | None = None,
) -> dict[str, Any]:
    """Source-bound C/C++ ASan+UBSan witness with immutable RO per-trial staging (R2-H1) & OOB callback S4 attribution (R4-H2)."""
    _validate_optional_signing_pair(seed32, pub_hex)
    runs, timeout_s = _validate_runs_timeout(runs, timeout_s)
    vuln_source = _validate_source_text(vuln_source, "vuln_source")
    if patch_source is not None:
        patch_source = _validate_source_text(patch_source, "patch_source")
    mode = "cpp_asan_ubsan" if is_cpp else "c_asan_ubsan"
    target_sha = hashlib.sha256(vuln_source.encode("utf-8")).hexdigest()
    patch_sha = hashlib.sha256(patch_source.encode("utf-8")).hexdigest() if patch_source is not None else None

    # SEC-P18-H1: Live-verify OS sandbox confinement BEFORE executing untrusted witness code or asserting sandbox flags!
    verify_sandbox_zero_egress()
    s4_eligible = _check_c_s4_attribution(vuln_source, is_cpp=is_cpp, timeout_s=timeout_s, stdin_bytes=stdin_bytes)
    obs_c = _build_oob_observer_c() if s4_eligible else None
    cb_tokens = (_INPROC_ASAN_MARKER, _INPROC_UBSAN_MARKER) if s4_eligible else None
    patch_fd_tokens = (b"__VC_PATCH_DUMMY_A__", b"__VC_PATCH_DUMMY_U__") if s4_eligible else None

    with tempfile.TemporaryDirectory(prefix="vc_build_") as bdir, tempfile.TemporaryDirectory(
        prefix="vc_ro_"
    ) as ro_dir_s:
        ro_dir = Path(ro_dir_s)
        built_bin = Path(bdir) / "vc_target"
        comp_ver = _compile_c_binary(
            vuln_source, built_bin, is_cpp=is_cpp, workdir=bdir, sanitized=True, observer_c=obs_c
        )
        ro_bin, ro_sha = _stage_ro_artifact(ro_dir, "vc_target", built_bin.read_bytes(), executable=True)
        try:
            run_trs, faults, s3, s4, backend = _run_trials(
                [str(ro_bin)],
                runs=runs,
                timeout_s=timeout_s,
                stdin_bytes=stdin_bytes,
                witness_mode=mode,
                ro_dirs=(ro_dir_s,),
                immutable_artifact=ro_bin,
                expected_artifact_sha=ro_sha,
                s4_attribution_eligible=s4_eligible,
                argv0_override="vc_target",
                oob_sanitizer_tokens=cb_tokens,
            )
        finally:
            _unprotect_ro_dir(ro_dir, ro_bin)

        p_trs: list[dict[str, Any]] = []
        p_faults = 0
        p_runs = 0
        if patch_source is not None:
            with tempfile.TemporaryDirectory(prefix="vc_build_") as pbdir, tempfile.TemporaryDirectory(
                prefix="vc_ro_"
            ) as pro_dir_s:
                pro_dir = Path(pro_dir_s)
                p_built = Path(pbdir) / "vc_target"
                _compile_c_binary(patch_source, p_built, is_cpp=is_cpp, workdir=pbdir, sanitized=True)
                p_ro_bin, p_ro_sha = _stage_ro_artifact(pro_dir, "vc_target", p_built.read_bytes(), executable=True)
                try:
                    p_runs = runs
                    p_trs, p_faults, _, _, _ = _run_trials(
                        [str(p_ro_bin)],
                        runs=runs,
                        timeout_s=timeout_s,
                        stdin_bytes=stdin_bytes,
                        witness_mode=mode,
                        ro_dirs=(pro_dir_s,),
                        immutable_artifact=p_ro_bin,
                        expected_artifact_sha=p_ro_sha,
                        s4_attribution_eligible=False,
                        argv0_override="vc_target",
                        oob_sanitizer_tokens=patch_fd_tokens,
                    )
                finally:
                    _unprotect_ro_dir(pro_dir, p_ro_bin)

    return _build_and_sign_witness(
        witness_mode=mode,
        source_bound=True,
        backend=backend,
        compiler_version=comp_ver,
        target_sha256=target_sha,
        patch_sha256=patch_sha,
        command_argv=["<staged_ro_sanitizer_binary>"],
        runs=runs,
        fault_passes=faults,
        s3_passes=s3,
        s4_passes=s4,
        run_transcripts=run_trs,
        patch_runs_executed=p_runs,
        patch_faults=p_faults,
        patch_transcripts=p_trs,
        seed32=seed32,
        pub_hex=pub_hex,
    )


def run_python_witness(
    vuln_source: str,
    *,
    patch_source: str | None = None,
    runs: int = DEFAULT_RUNS,
    timeout_s: float = 10.0,
    stdin_bytes: bytes = b"",
    seed32: bytes | None = None,
    pub_hex: str | None = None,
) -> dict[str, Any]:
    """Source-bound isolated Python witness with immutable RO source staging and fresh per-trial dirs (R2-H1)."""
    _validate_optional_signing_pair(seed32, pub_hex)
    runs, timeout_s = _validate_runs_timeout(runs, timeout_s)
    vuln_source = _validate_source_text(vuln_source, "vuln_source")
    if patch_source is not None:
        patch_source = _validate_source_text(patch_source, "patch_source")
    mode = "python_isolated_source"
    v_bytes = vuln_source.encode("utf-8")
    target_sha = hashlib.sha256(v_bytes).hexdigest()
    patch_sha = hashlib.sha256(patch_source.encode("utf-8")).hexdigest() if patch_source is not None else None
    # SEC-P18-H1: Live-verify OS sandbox confinement BEFORE executing untrusted Python witness code!
    verify_sandbox_zero_egress()
    py_exe = _system_python_executable()

    with tempfile.TemporaryDirectory(prefix="vc_wit_py_ro_") as ro_dir_s:
        ro_dir = Path(ro_dir_s)
        vf, v_sha = _stage_ro_artifact(ro_dir, "vuln.py", v_bytes, executable=False)
        try:
            run_trs, faults, s3, s4, backend = _run_trials(
                [py_exe, "-I", str(vf)],
                runs=runs,
                timeout_s=timeout_s,
                stdin_bytes=stdin_bytes,
                witness_mode=mode,
                ro_dirs=(ro_dir_s,),
                immutable_artifact=vf,
                expected_artifact_sha=v_sha,
            )
        finally:
            _unprotect_ro_dir(ro_dir, vf)

    p_trs: list[dict[str, Any]] = []
    p_faults = 0
    p_runs = 0
    if patch_source is not None:
        p_bytes = patch_source.encode("utf-8")
        with tempfile.TemporaryDirectory(prefix="vc_wit_pyp_ro_") as pro_dir_s:
            pro_dir = Path(pro_dir_s)
            pf, p_sha = _stage_ro_artifact(pro_dir, "patch.py", p_bytes, executable=False)
            try:
                p_runs = runs
                p_trs, p_faults, _, _, _ = _run_trials(
                    [py_exe, "-I", str(pf)],
                    runs=runs,
                    timeout_s=timeout_s,
                    stdin_bytes=stdin_bytes,
                    witness_mode=mode,
                    ro_dirs=(pro_dir_s,),
                    immutable_artifact=pf,
                    expected_artifact_sha=p_sha,
                )
            finally:
                _unprotect_ro_dir(pro_dir, pf)

    return _build_and_sign_witness(
        witness_mode=mode,
        source_bound=True,
        backend=backend,
        compiler_version=f"python {sys.version.split()[0]}",
        target_sha256=target_sha,
        patch_sha256=patch_sha,
        command_argv=["python3", "-I", "<staged_ro_vuln.py>"],
        runs=runs,
        fault_passes=faults,
        s3_passes=s3,
        s4_passes=s4,
        run_transcripts=run_trs,
        patch_runs_executed=p_runs,
        patch_faults=p_faults,
        patch_transcripts=p_trs,
        seed32=seed32,
        pub_hex=pub_hex,
    )


def run_node_witness(
    vuln_source: str,
    *,
    patch_source: str | None = None,
    runs: int = DEFAULT_RUNS,
    timeout_s: float = 10.0,
    stdin_bytes: bytes = b"",
    seed32: bytes | None = None,
    pub_hex: str | None = None,
) -> dict[str, Any]:
    """Source-bound isolated Node.js witness with immutable RO source staging and fresh per-trial dirs (R2-H1)."""
    _validate_optional_signing_pair(seed32, pub_hex)
    runs, timeout_s = _validate_runs_timeout(runs, timeout_s)
    vuln_source = _validate_source_text(vuln_source, "vuln_source")
    if patch_source is not None:
        patch_source = _validate_source_text(patch_source, "patch_source")
    node_exe = shutil.which("node") or "/opt/homebrew/bin/node"
    if not Path(node_exe).is_file():
        raise WitnessError("WITNESS_E_TOOL: node executable not found")
    mode = "node_isolated_source"
    v_bytes = vuln_source.encode("utf-8")
    target_sha = hashlib.sha256(v_bytes).hexdigest()
    patch_sha = hashlib.sha256(patch_source.encode("utf-8")).hexdigest() if patch_source is not None else None

    # SEC-P18-H1: Live-verify OS sandbox confinement BEFORE executing untrusted Node witness code!
    verify_sandbox_zero_egress()
    with tempfile.TemporaryDirectory(prefix="vc_wit_js_ro_") as ro_dir_s:
        ro_dir = Path(ro_dir_s)
        vf, v_sha = _stage_ro_artifact(ro_dir, "vuln.mjs", v_bytes, executable=False)
        try:
            run_trs, faults, s3, s4, backend = _run_trials(
                [node_exe, str(vf)],
                runs=runs,
                timeout_s=timeout_s,
                stdin_bytes=stdin_bytes,
                witness_mode=mode,
                ro_dirs=(ro_dir_s,),
                immutable_artifact=vf,
                expected_artifact_sha=v_sha,
            )
        finally:
            _unprotect_ro_dir(ro_dir, vf)

    p_trs: list[dict[str, Any]] = []
    p_faults = 0
    p_runs = 0
    if patch_source is not None:
        p_bytes = patch_source.encode("utf-8")
        with tempfile.TemporaryDirectory(prefix="vc_wit_jsp_ro_") as pro_dir_s:
            pro_dir = Path(pro_dir_s)
            pf, p_sha = _stage_ro_artifact(pro_dir, "patch.mjs", p_bytes, executable=False)
            try:
                p_runs = runs
                p_trs, p_faults, _, _, _ = _run_trials(
                    [node_exe, str(pf)],
                    runs=runs,
                    timeout_s=timeout_s,
                    stdin_bytes=stdin_bytes,
                    witness_mode=mode,
                    ro_dirs=(pro_dir_s,),
                    immutable_artifact=pf,
                    expected_artifact_sha=p_sha,
                )
            finally:
                _unprotect_ro_dir(pro_dir, pf)

    return _build_and_sign_witness(
        witness_mode=mode,
        source_bound=True,
        backend=backend,
        compiler_version="node",
        target_sha256=target_sha,
        patch_sha256=patch_sha,
        command_argv=["node", "<staged_ro_vuln.mjs>"],
        runs=runs,
        fault_passes=faults,
        s3_passes=s3,
        s4_passes=s4,
        run_transcripts=run_trs,
        patch_runs_executed=p_runs,
        patch_faults=p_faults,
        patch_transcripts=p_trs,
        seed32=seed32,
        pub_hex=pub_hex,
    )


def run_verilog_witness(
    vuln_verilog: str,
    *,
    patch_verilog: str | None = None,
    runs: int = DEFAULT_RUNS,
    timeout_s: float = 10.0,
    seed32: bytes | None = None,
    pub_hex: str | None = None,
) -> dict[str, Any]:
    """Source-bound Verilog `iverilog`+`vvp` witness with immutable RO simulation staging (R2-H1)."""
    _validate_optional_signing_pair(seed32, pub_hex)
    runs, timeout_s = _validate_runs_timeout(runs, timeout_s)
    vuln_verilog = _validate_source_text(vuln_verilog, "vuln_verilog")
    if patch_verilog is not None:
        patch_verilog = _validate_source_text(patch_verilog, "patch_verilog")
    iverilog = shutil.which("iverilog") or "/opt/homebrew/bin/iverilog"
    vvp = shutil.which("vvp") or "/opt/homebrew/bin/vvp"
    if not Path(iverilog).is_file() or not Path(vvp).is_file():
        raise WitnessError("WITNESS_E_TOOL: iverilog and vvp are required for Verilog dynamic witness")
    mode = "verilog_iverilog_vvp"
    target_sha = hashlib.sha256(vuln_verilog.encode("utf-8")).hexdigest()
    patch_sha = hashlib.sha256(patch_verilog.encode("utf-8")).hexdigest() if patch_verilog is not None else None

    # SEC-P18-H1: Live-verify OS sandbox confinement BEFORE executing untrusted Verilog witness code!
    verify_sandbox_zero_egress()
    with tempfile.TemporaryDirectory(prefix="vc_wit_vl_b_") as bdir, tempfile.TemporaryDirectory(
        prefix="vc_wit_vl_ro_"
    ) as ro_dir_s:
        ro_dir = Path(ro_dir_s)
        v_src = Path(bdir) / "vuln.v"
        v_sim = Path(bdir) / "vuln.vvp"
        v_src.write_text(vuln_verilog, encoding="utf-8")
        c1 = _exec_sandboxed_once([iverilog, "-g2012", "-o", str(v_sim), str(v_src)], workdir=bdir, timeout_s=10.0)
        if not c1["target_started"] or c1["timed_out"] or c1["exit_code"] != 0:
            raise WitnessError(f"WITNESS_E_COMPILE: iverilog failed: {c1['stderr_preview'].decode('utf-8', errors='replace')[:300]}")
        ro_sim, ro_sha = _stage_ro_artifact(ro_dir, "vuln.vvp", v_sim.read_bytes(), executable=False)
        try:
            run_trs, faults, s3, s4, backend = _run_trials(
                [vvp, str(ro_sim)],
                runs=runs,
                timeout_s=timeout_s,
                stdin_bytes=b"",
                witness_mode=mode,
                ro_dirs=(ro_dir_s,),
                immutable_artifact=ro_sim,
                expected_artifact_sha=ro_sha,
            )
        finally:
            _unprotect_ro_dir(ro_dir, ro_sim)

    p_trs: list[dict[str, Any]] = []
    p_faults = 0
    p_runs = 0
    if patch_verilog is not None:
        with tempfile.TemporaryDirectory(prefix="vc_wit_vlp_b_") as pbdir, tempfile.TemporaryDirectory(
            prefix="vc_wit_vlp_ro_"
        ) as pro_dir_s:
            pro_dir = Path(pro_dir_s)
            p_src = Path(pbdir) / "patch.v"
            p_sim = Path(pbdir) / "patch.vvp"
            p_src.write_text(patch_verilog, encoding="utf-8")
            c2 = _exec_sandboxed_once([iverilog, "-g2012", "-o", str(p_sim), str(p_src)], workdir=pbdir, timeout_s=10.0)
            if not c2["target_started"] or c2["timed_out"] or c2["exit_code"] != 0:
                raise WitnessError(f"WITNESS_E_COMPILE: iverilog patch failed: {c2['stderr_preview'].decode('utf-8', errors='replace')[:300]}")
            p_ro_sim, p_ro_sha = _stage_ro_artifact(pro_dir, "patch.vvp", p_sim.read_bytes(), executable=False)
            try:
                p_runs = runs
                p_trs, p_faults, _, _, _ = _run_trials(
                    [vvp, str(p_ro_sim)],
                    runs=runs,
                    timeout_s=timeout_s,
                    stdin_bytes=b"",
                    witness_mode=mode,
                    ro_dirs=(pro_dir_s,),
                    immutable_artifact=p_ro_sim,
                    expected_artifact_sha=p_ro_sha,
                )
            finally:
                _unprotect_ro_dir(pro_dir, p_ro_sim)

    return _build_and_sign_witness(
        witness_mode=mode,
        source_bound=True,
        backend=backend,
        compiler_version="iverilog",
        target_sha256=target_sha,
        patch_sha256=patch_sha,
        command_argv=["vvp", "<staged_ro_vuln.vvp>"],
        runs=runs,
        fault_passes=faults,
        s3_passes=s3,
        s4_passes=s4,
        run_transcripts=run_trs,
        patch_runs_executed=p_runs,
        patch_faults=p_faults,
        patch_transcripts=p_trs,
        seed32=seed32,
        pub_hex=pub_hex,
    )


def run_command_witness(
    argv: list[str],
    *,
    runs: int = DEFAULT_RUNS,
    timeout_s: float = 10.0,
    stdin_bytes: bytes = b"",
    seed32: bytes | None = None,
    pub_hex: str | None = None,
) -> dict[str, Any]:
    """External command observation witness (H3): binds ONLY `SHA-256(JCS(argv))`, sets `source_bound=False`,
    and can NEVER be used to claim source-bound `has_signed_exec_witness=1` receipt privilege."""
    _validate_optional_signing_pair(seed32, pub_hex)
    runs, timeout_s = _validate_runs_timeout(runs, timeout_s)
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a and "\x00" not in a for a in argv):
        raise WitnessError("WITNESS_E_ARG: argv must be a nonempty list of non-NUL strings")
    mode = "sandbox_command_observation"
    target_sha = hashlib.sha256(K.canonical_json(argv).encode("utf-8")).hexdigest()

    # SEC-P18-H1: Live-verify OS sandbox confinement BEFORE executing untrusted command witness!
    verify_sandbox_zero_egress()
    run_trs, faults, s3, s4, backend = _run_trials(
        argv, runs=runs, timeout_s=timeout_s, stdin_bytes=stdin_bytes, witness_mode=mode
    )

    return _build_and_sign_witness(
        witness_mode=mode,
        source_bound=False,
        backend=backend,
        compiler_version="n/a",
        target_sha256=target_sha,
        patch_sha256=None,
        command_argv=[os.path.basename(argv[0]), *argv[1:4]],
        runs=runs,
        fault_passes=faults,
        s3_passes=s3,
        s4_passes=s4,
        run_transcripts=run_trs,
        patch_runs_executed=0,
        patch_faults=0,
        patch_transcripts=[],
        seed32=seed32,
        pub_hex=pub_hex,
    )


def _verify_exec_witness_snapshot(
    witness: Any,
    expected_pub_hex: str,
    *,
    expected_target_sha256: str | None = None,
    require_source_bound: bool = False,
) -> tuple[bool, str, dict[str, Any] | None]:
    """Single-read fail-closed verifier returning the authenticated frozen snapshot (H2/H3/H4/M5)."""
    try:
        doc = V5A.snapshot_json(
            witness,
            max_nodes=65536,
            max_list_len=1024,
            max_dict_keys=64,
            max_text_bytes=4 * 1024 * 1024,
            what="exec_witness",
        )
    except ValueError as exc:
        return False, str(exc), None

    if not isinstance(doc, dict):
        return False, "exec witness must be a JSON object", None
    if set(doc.keys()) != _WITNESS_ALL_FIELDS:
        extra = sorted(set(doc.keys()) - _WITNESS_ALL_FIELDS)
        missing = sorted(_WITNESS_ALL_FIELDS - set(doc.keys()))
        return False, f"unexpected or missing witness fields (extra={extra}, missing={missing})", None

    payload = {k: doc[k] for k in _WITNESS_PAYLOAD_FIELDS}
    err, calc_faults, runs_exec, exact_quorum = validate_witness_payload(
        payload,
        expected_target_sha256=expected_target_sha256,
        require_source_bound=require_source_bound,
    )
    if err:
        return False, err, None

    try:
        canon = (EXEC_WITNESS_DOMAIN + K.canonical_json(payload)).encode("utf-8")
    except (ValueError, TypeError) as exc:
        return False, f"witness payload cannot be canonicalized: {exc}", None
    expected_digest = hashlib.sha256(canon).hexdigest()
    if doc["witness_digest_sha256"] != expected_digest:
        return False, "witness_digest_sha256 mismatch", None

    if not isinstance(expected_pub_hex, str) or not _HEX64.fullmatch(expected_pub_hex.lower()):
        return False, "Missing or malformed expected Ed25519 public key", None
    if not isinstance(doc["signer_pubkey_hex"], str) or doc["signer_pubkey_hex"] != expected_pub_hex.lower():
        return False, "Signer public key mismatch (or unsigned witness)", None
    if not isinstance(doc["ed25519_signature_hex"], str) or not _HEX128.fullmatch(doc["ed25519_signature_hex"]):
        return False, "ed25519_signature_hex missing or malformed", None
    if not K.ed25519_verify(bytes.fromhex(expected_pub_hex), canon, bytes.fromhex(doc["ed25519_signature_hex"])):
        return False, "Ed25519 signature invalid", None

    return (
        True,
        f"VERIFIED {EXEC_WITNESS_SCHEMA} digest={expected_digest[:16]}.. faults={calc_faults}/{runs_exec} quorum={exact_quorum}",
        doc,
    )


def verify_exec_witness(
    witness: Any,
    expected_pub_hex: str,
    *,
    expected_target_sha256: str | None = None,
) -> tuple[bool, str]:
    ok, msg, _ = _verify_exec_witness_snapshot(
        witness, expected_pub_hex, expected_target_sha256=expected_target_sha256
    )
    return ok, msg


def issue_v5_receipt_with_witness(
    record: dict[str, Any],
    model: dict[str, Any],
    catalog: list[dict[str, Any]],
    witness: Any,
    *,
    witness_pubkey_hex: str,
    receipt_seed32: bytes,
    receipt_pub_hex: str,
) -> dict[str, Any]:
    """Authenticate a source-bound `vericull.exec-witness.v1` snapshot ONCE (H2/H3), derive EVERY
    receipt field exclusively from that frozen authenticated snapshot, and issue `vericull.receipt.v5`."""
    rec_snap = V5A.v5_admit_record(record)
    src = rec_snap.get("source_snippet")
    if type(src) is not str or not src:
        raise WitnessError("WITNESS_E_SOURCE: record.source_snippet must be a nonempty string to bind a source witness (H3)")
    expected_src_sha = hashlib.sha256(src.encode("utf-8")).hexdigest()

    ok, why, auth_wit = _verify_exec_witness_snapshot(
        witness,
        witness_pubkey_hex,
        expected_target_sha256=expected_src_sha,
        require_source_bound=True,
    )
    if not ok or auth_wit is None:
        raise WitnessError(f"WITNESS_E_VERIFY: refusing to grant signed witness privilege ({why})")

    bound_record = dict(rec_snap)
    bound_record["repro_attempts"] = int(auth_wit["runs_executed"])
    bound_record["repro_passes"] = int(auth_wit["fault_passes"])
    bound_record["s3_passes"] = int(auth_wit["s3_passes"])
    bound_record["s4_passes"] = int(auth_wit["s4_passes"])
    stage_mask = int(bound_record.get("stage_mask", 0)) & ~((1 << 3) | (1 << 4))
    if auth_wit["s3_passes"] > 0:
        stage_mask |= 1 << 3
    if auth_wit["s4_passes"] > 0:
        stage_mask |= 1 << 4
    bound_record["stage_mask"] = stage_mask & 0x1F

    return V5R.issue_v5_receipt(
        bound_record,
        model,
        catalog,
        receipt_seed32,
        receipt_pub_hex,
        witness_digest_sha256=auth_wit["witness_digest_sha256"],
        has_signed_exec_witness=1,
    )
