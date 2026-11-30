#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""
vericull.mcp_server — Pure-Stdlib JSON-RPC 2.0 MCP Server over STDIO (`vericull mcp`).

Exposes Vericull v5 deterministic verification tools to MCP clients (Claude, Codex, AGY, etc.)
with zero external dependencies:
  1. vericull_doctor         — Environment, C11 ABI 500, zero-egress sandbox, and model pin check
  2. vericull_scan           — Track 2 multi-language semantic AST/CFG scan
  3. vericull_witness        — Verify or run a zero-egress execution witness
  4. vericull_adjudicate_v5  — ABI 500 single-record deterministic adjudication
  5. vericull_verify_v5      — Verify vericull.receipt.v5 / suite-receipt.v5 / calc-receipt.v5 / family-gate-receipt.v5
  6. vericull_calc_gate      — Numeric & scientific calculation invariant gate (ABI 500)
  7. vericull_family_gate    — 7 RISCON security-by-business domain gates
  8. vericull_cve_pack       — Package verified receipt + witness into a disclosure bundle
  9. vericull_verify_pack    — Independently verify a Vericull disclosure bundle

Supports both Content-Length framed messages (`Content-Length: N\\r\\n\\r\\n<body>`) and
newline-delimited JSON-RPC framing, enforces strict JSON parsing and bounded payload size.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, BinaryIO

from . import calc_gate as CALC
from . import cli_v5_ops as OPS
from . import core as K
from . import core_v5 as V5
from . import cve_pack as PACK
from . import exec_witness as EW
from . import family_gates as FAM
from . import semantic as SEM

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "vericull"
SERVER_VERSION = "5.0.1"
MAX_MCP_MESSAGE_BYTES = 2 * 1024 * 1024  # 2 MiB hard ceiling per JSON-RPC message
MAX_HEADER_BYTES = 8192
MAX_MCP_JSON_DEPTH = 128


def _check_json_nesting_depth(text: str, max_depth: int = MAX_MCP_JSON_DEPTH) -> None:
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum ({max_depth})")
        elif ch in "}]":
            if depth > 0:
                depth -= 1

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "vericull_doctor",
        "description": "Check C11 ABI 500 library, zero-egress sandbox, compilers, solvers, and pinned model digests.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "vericull_scan",
        "description": "Run Track 2 multi-language semantic AST/CFG + sink scan on a file or directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "File or directory path to scan"},
                "lang": {"type": "string", "default": "auto"},
                "max_files": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericull_witness",
        "description": "Verify an existing vericull.exec-witness.v1 document or run a confined source-bound witness.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["verify", "probe_sandbox"]},
                "witness": {"type": "object", "description": "vericull.exec-witness.v1 object (for mode='verify')"},
                "key": {"type": "string", "description": "Trusted 64-hex Ed25519 public key (for mode='verify')"},
                "target_sha256": {"type": "string", "description": "Optional pinned 64-hex target SHA-256"},
            },
            "required": ["mode"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericull_adjudicate_v5",
        "description": "Adjudicate one candidate record deterministically under Vericull ABI 500.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "record": {"type": "object", "description": "Candidate record JSON object"},
                "require_signed_witness": {"type": "boolean", "default": False},
                "require_native": {"type": "boolean", "default": False},
            },
            "required": ["record"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericull_verify_v5",
        "description": "Verify a signed v5 receipt (vericull.receipt.v5, suite-receipt.v5, calc-receipt.v5, or family-gate-receipt.v5).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt": {"type": "object", "description": "Signed v5 receipt JSON object"},
                "key": {"type": "string", "description": "Trusted 64-hex Ed25519 public key"},
                "model_sha256": {"type": "string"},
                "catalog_sha256": {"type": "string"},
                "native_v5_sha256": {"type": "string"},
            },
            "required": ["receipt", "key"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericull_calc_gate",
        "description": "Run the deterministic numeric & scientific calculation gate across RISCON domains.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "payload": {"type": "object", "description": "calc-gate payload {domain, case_id, checks}"},
                "require_native": {"type": "boolean", "default": False},
            },
            "required": ["payload"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericull_family_gate",
        "description": "Evaluate one of the 7 RISCON security-by-business gates (pro-se, aegis, wstiger, testied, apostolus, riscon-account, corvel).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "business": {"type": "string", "enum": list(FAM.FAMILY_BUSINESSES)},
                "payload": {"type": "object", "description": "Business-specific verification payload"},
            },
            "required": ["business", "payload"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericull_cve_pack",
        "description": "Build a verified CNA/vendor CVE disclosure pack directory from a signed v5 receipt.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "receipt_path": {"type": "string"},
                "verify_key": {"type": "string"},
                "out_dir": {"type": "string"},
                "advisory_id": {"type": "string"},
                "title": {"type": "string", "default": "Deterministic Vulnerability Disclosure"},
                "reporter": {"type": "string", "default": "RISCON Labs Single Human Auditor (H-00)"},
                "witness_path": {"type": "string"},
                "witness_key": {"type": "string"},
                "target_sha256": {"type": "string"},
                "key_file": {"type": "string"},
            },
            "required": ["receipt_path", "verify_key", "out_dir", "advisory_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vericull_verify_pack",
        "description": "Independently verify a Vericull CVE disclosure pack directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack_dir": {"type": "string"},
                "pack_sha256": {"type": "string"},
                "pubkey": {"type": "string"},
                "allow_unanchored_checksums": {"type": "boolean", "default": False},
            },
            "required": ["pack_dir"],
            "additionalProperties": False,
        },
    },
]

_VALID_TOOL_NAMES = frozenset(t["name"] for t in TOOL_DEFINITIONS)
_CL_DIGITS_RE = re.compile(r"^[0-9]{1,8}$")


def _mcp_workspace_root() -> Path:
    raw = os.environ.get("VERICULL_MCP_ROOT", "").strip()
    return Path(raw).resolve() if raw else Path.cwd().resolve()


def _resolve_mcp_path(raw: Any, label: str) -> str:
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise ValueError(f"{label} must be a non-empty path string")
    root = _mcp_workspace_root()
    p = Path(raw)
    resolved = p.resolve() if p.is_absolute() else (root / p).resolve()
    if os.environ.get("VERICULL_MCP_ALLOW_EXTERNAL_PATHS", "").strip() != "1":
        if not resolved.is_relative_to(root):
            raise ValueError(
                f"{label} escapes MCP workspace root; set VERICULL_MCP_ROOT or VERICULL_MCP_ALLOW_EXTERNAL_PATHS=1"
            )
    return str(resolved)


def _jsonrpc_ok(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_err(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_result(obj: Any, *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(obj, ensure_ascii=False, sort_keys=True)}],
        "isError": bool(is_error),
    }


def _execute_tool(name: str, arguments: dict[str, Any], *, trusted_model_fn: Any, pin_problem_fn: Any, load_seed_fn: Any) -> dict[str, Any]:
    if name == "vericull_doctor":
        if arguments:
            raise ValueError("vericull_doctor accepts no arguments")
        ns = argparse.Namespace(json_out=True, no_color=True)
        buf = io.StringIO()
        old_stdout = sys.stdout
        try:
            sys.stdout = buf
            rc = OPS.cmd_doctor(ns, trusted_model_fn=trusted_model_fn)
        finally:
            sys.stdout = old_stdout
        data = K.strict_json_loads(buf.getvalue())
        return _tool_result(data, is_error=(rc != 0))

    if name == "vericull_scan":
        extra = sorted(set(arguments.keys()) - {"target", "lang", "max_files"})
        if extra:
            raise ValueError(f"unexpected arguments: {extra}")
        target = _resolve_mcp_path(arguments.get("target"), "target")
        lang = arguments.get("lang", "auto")
        max_files = arguments.get("max_files", 200)
        if not isinstance(lang, str):
            raise ValueError("lang must be a string")
        if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1 or max_files > 1000:
            raise ValueError("max_files must be an integer in 1..1000")
        ns = argparse.Namespace(
            target=target,
            lang=lang,
            max_files=max_files,
            sarif_out=None,
            out=None,
            json_out=True,
            no_color=True,
        )
        buf = io.StringIO()
        old_stdout = sys.stdout
        try:
            sys.stdout = buf
            rc = OPS.cmd_scan(ns)
        finally:
            sys.stdout = old_stdout
        text = buf.getvalue().strip()
        data = K.strict_json_loads(text) if text else {"error": "scan failed", "exit_code": rc}
        return _tool_result(data, is_error=(rc == 3))

    if name == "vericull_witness":
        extra = sorted(set(arguments.keys()) - {"mode", "witness", "key", "target_sha256"})
        if extra:
            raise ValueError(f"unexpected arguments: {extra}")
        mode = arguments.get("mode")
        if mode == "probe_sandbox":
            return _tool_result(EW.verify_sandbox_zero_egress(), is_error=False)
        if mode == "verify":
            wdoc = arguments.get("witness")
            key = arguments.get("key")
            tsha = arguments.get("target_sha256")
            if not isinstance(wdoc, dict):
                raise ValueError("witness must be an object")
            prob = pin_problem_fn(key, "key")
            if prob:
                raise ValueError(prob)
            if tsha is not None:
                prob_t = pin_problem_fn(tsha, "target_sha256")
                if prob_t:
                    raise ValueError(prob_t)
            ok, why = EW.verify_exec_witness(wdoc, key.lower(), expected_target_sha256=(tsha.lower() if tsha else None))
            return _tool_result({"verified": ok, "detail": why}, is_error=(not ok))
        raise ValueError("mode must be 'verify' or 'probe_sandbox'")

    if name == "vericull_adjudicate_v5":
        extra = sorted(set(arguments.keys()) - {"record", "require_signed_witness", "require_native"})
        if extra:
            raise ValueError(f"unexpected arguments: {extra}")
        rec = arguments.get("record")
        if not isinstance(rec, dict):
            raise ValueError("record must be an object")
        req_wit = arguments.get("require_signed_witness", False)
        req_nat = arguments.get("require_native", False)
        if not isinstance(req_wit, bool) or not isinstance(req_nat, bool):
            raise ValueError("require_signed_witness and require_native must be booleans")
        m_doc, problem = trusted_model_fn(None)
        if m_doc is None:
            raise ValueError(f"no trusted replay model: {problem}")
        model, catalog = m_doc["router_model"], m_doc["pattern_catalog"]
        m_sha = K.model_trees_sha256(model)
        c_sha = K.pattern_catalog_sha256(catalog)
        opts = {"model_sha256": m_sha, "catalog_sha256": c_sha, "require_signed_witness": req_wit}
        report = V5.adjudicate_v5(rec, model, catalog, **opts)
        if req_nat:
            nat = V5.adjudicate_v5_native(rec, model, catalog, **opts)
            if K.canonical_json(nat) != K.canonical_json(report):
                raise ValueError("native ABI 500 report disagreed with Python ABI 500 report")
        return _tool_result(report, is_error=False)

    if name == "vericull_verify_v5":
        extra = sorted(set(arguments.keys()) - {"receipt", "key", "model_sha256", "catalog_sha256", "native_v5_sha256"})
        if extra:
            raise ValueError(f"unexpected arguments: {extra}")
        rcpt = arguments.get("receipt")
        key = arguments.get("key")
        if not isinstance(rcpt, dict):
            raise ValueError("receipt must be an object")
        prob = pin_problem_fn(key, "key")
        if prob:
            raise ValueError(prob)
        pins = {}
        for pname in ("model_sha256", "catalog_sha256", "native_v5_sha256"):
            val = arguments.get(pname)
            if val is not None:
                p_err = pin_problem_fn(val, pname)
                if p_err:
                    raise ValueError(p_err)
                pins[pname] = val.lower()
        schema = rcpt.get("schema")
        if schema == V5.RECEIPT_V5_SCHEMA:
            ok, why = V5.verify_v5_receipt(
                rcpt,
                key.lower(),
                expected_model_sha256=pins.get("model_sha256"),
                expected_catalog_sha256=pins.get("catalog_sha256"),
                expected_native_v5_source_sha256=pins.get("native_v5_sha256"),
            )
        elif schema == V5.SUITE_RECEIPT_V5_SCHEMA:
            if "native_v5_sha256" in pins:
                ok, why = False, "native_v5_sha256 cannot be checked on vericull.suite-receipt.v5"
            else:
                ok, why = V5.verify_v5_suite_receipt(
                    rcpt,
                    key.lower(),
                    expected_model_sha256=pins.get("model_sha256"),
                    expected_catalog_sha256=pins.get("catalog_sha256"),
                )
        elif schema == CALC.CALC_RECEIPT_V5_SCHEMA:
            if pins:
                ok, why = False, "model/catalog/native pins cannot be checked on vericull.calc-receipt.v5"
            else:
                ok, why = CALC.verify_calc_receipt(rcpt, key.lower())
        elif schema == FAM.FAMILY_GATE_RECEIPT_V5_SCHEMA:
            if pins:
                ok, why = False, "model/catalog/native pins cannot be checked on vericull.family-gate-receipt.v5"
            else:
                ok, why = FAM.verify_family_gate_receipt(rcpt, key.lower())
        else:
            ok, why = False, f"unsupported receipt schema {schema!r}"
        return _tool_result({"verified": ok, "schema": schema, "detail": why}, is_error=(not ok))

    if name == "vericull_calc_gate":
        extra = sorted(set(arguments.keys()) - {"payload", "require_native"})
        if extra:
            raise ValueError(f"unexpected arguments: {extra}")
        req_nat = arguments.get("require_native", False)
        if not isinstance(req_nat, bool):
            raise ValueError("require_native must be a boolean")
        res = CALC.run_calc_gate(arguments.get("payload"), require_native=req_nat)
        return _tool_result(res, is_error=(res["gate_status"] != "PASS"))

    if name == "vericull_family_gate":
        extra = sorted(set(arguments.keys()) - {"business", "payload"})
        if extra:
            raise ValueError(f"unexpected arguments: {extra}")
        res = FAM.run_family_gate(arguments.get("business"), arguments.get("payload"))
        return _tool_result(res, is_error=(res["gate_status"] != "PASS"))

    if name == "vericull_cve_pack":
        allowed = {
            "receipt_path", "verify_key", "out_dir", "advisory_id", "title", "reporter",
            "witness_path", "witness_key", "target_sha256", "key_file",
        }
        extra = sorted(set(arguments.keys()) - allowed)
        if extra:
            raise ValueError(f"unexpected arguments: {extra}")
        for req_k in ("receipt_path", "verify_key", "out_dir", "advisory_id"):
            if not isinstance(arguments.get(req_k), str) or not arguments[req_k].strip():
                raise ValueError(f"{req_k} must be a non-empty string")
        if "title" in arguments:
            title_val = arguments["title"]
            if not isinstance(title_val, str) or not title_val.strip():
                raise ValueError("title must be a non-empty string")
        else:
            title_val = "Deterministic Vulnerability Disclosure"
        if "reporter" in arguments:
            reporter_val = arguments["reporter"]
            if not isinstance(reporter_val, str) or not reporter_val.strip():
                raise ValueError("reporter must be a non-empty string")
        else:
            reporter_val = "RISCON Labs Single Human Auditor (H-00)"
        receipt_path = _resolve_mcp_path(arguments["receipt_path"], "receipt_path")
        out_dir = _resolve_mcp_path(arguments["out_dir"], "out_dir")
        witness_path = (
            _resolve_mcp_path(arguments["witness_path"], "witness_path")
            if arguments.get("witness_path") is not None
            else None
        )
        key_file = (
            _resolve_mcp_path(arguments["key_file"], "key_file")
            if arguments.get("key_file") is not None
            else None
        )
        for opt_s in ("witness_key", "target_sha256"):
            if arguments.get(opt_s) is not None and not isinstance(arguments[opt_s], str):
                raise ValueError(f"{opt_s} must be a string")
        ns = argparse.Namespace(
            receipt=receipt_path,
            verify_key=arguments["verify_key"],
            out_dir=out_dir,
            advisory_id=arguments["advisory_id"],
            title=title_val,
            reporter=reporter_val,
            witness=witness_path,
            witness_key=arguments.get("witness_key"),
            semantic=None,
            target_sha256=arguments.get("target_sha256"),
            key_file=key_file,
            json_out=True,
            no_color=True,
        )
        buf = io.StringIO()
        old_stdout = sys.stdout
        try:
            sys.stdout = buf
            rc = OPS.cmd_cve_pack(ns, load_seed_fn=load_seed_fn, pin_problem_fn=pin_problem_fn)
        finally:
            sys.stdout = old_stdout
        text = buf.getvalue().strip()
        data = K.strict_json_loads(text) if text else {"error": "cve-pack failed", "exit_code": rc}
        return _tool_result(data, is_error=(rc != 0))

    if name == "vericull_verify_pack":
        extra = sorted(set(arguments.keys()) - {"pack_dir", "pack_sha256", "pubkey", "allow_unanchored_checksums"})
        if extra:
            raise ValueError(f"unexpected arguments: {extra}")
        pack_dir = _resolve_mcp_path(arguments.get("pack_dir"), "pack_dir")
        allow_un = arguments.get("allow_unanchored_checksums", False)
        if not isinstance(allow_un, bool):
            raise ValueError("allow_unanchored_checksums must be boolean")
        for pname in ("pack_sha256", "pubkey"):
            if arguments.get(pname) is not None:
                p_err = pin_problem_fn(arguments[pname], pname)
                if p_err:
                    raise ValueError(p_err)
        ok, summary, details = PACK.verify_cve_disclosure_pack(
            Path(pack_dir),
            expected_pack_sha256=(arguments["pack_sha256"].lower() if arguments.get("pack_sha256") else None),
            expected_pubkey_hex=(arguments["pubkey"].lower() if arguments.get("pubkey") else None),
            allow_unanchored_checksums=allow_un,
        )
        return _tool_result({"verified": ok, "summary": summary, **details}, is_error=(not ok))

    raise KeyError(f"unknown tool: {name}")


def handle_rpc_message(
    msg: Any,
    *,
    trusted_model_fn: Any,
    pin_problem_fn: Any,
    load_seed_fn: Any,
) -> dict[str, Any] | None:
    """Process one parsed JSON-RPC 2.0 request object. Returns None for valid notifications."""
    if not isinstance(msg, dict):
        return _jsonrpc_err(None, -32600, "Invalid Request: JSON-RPC message must be an object")
    has_id = "id" in msg
    req_id = msg.get("id")
    if has_id and not (
        req_id is None or (not isinstance(req_id, bool) and isinstance(req_id, (str, int, float)))
    ):
        return _jsonrpc_err(None, -32600, "Invalid Request: id must be a string, number, or null")
    err_id = req_id if has_id else None
    if msg.get("jsonrpc") != "2.0":
        return _jsonrpc_err(err_id, -32600, "Invalid Request: jsonrpc must be '2.0'")
    method = msg.get("method")
    if not isinstance(method, str) or not method:
        return _jsonrpc_err(err_id, -32600, "Invalid Request: method must be a non-empty string")
    params = msg.get("params")
    if params is not None and not isinstance(params, (dict, list)):
        return _jsonrpc_err(err_id, -32600, "Invalid Request: params must be an object or array")

    # Valid JSON-RPC 2.0 notification (no "id" member): server MUST NOT send any response.
    if not has_id:
        return None

    if params is not None and not isinstance(params, dict):
        return _jsonrpc_err(req_id, -32602, "Invalid params: expected object")
    params = params or {}

    if method == "notifications/initialized":
        return _jsonrpc_ok(req_id, {})
    if method == "initialize":
        return _jsonrpc_ok(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            },
        )
    if method == "ping":
        return _jsonrpc_ok(req_id, {})
    if method == "tools/list":
        return _jsonrpc_ok(req_id, {"tools": TOOL_DEFINITIONS})
    if method == "tools/call":
        tname = params.get("name")
        targs = params.get("arguments", {})
        if not isinstance(tname, str) or tname not in _VALID_TOOL_NAMES:
            return _jsonrpc_err(req_id, -32602, f"Unknown tool: {tname!r}")
        if not isinstance(targs, dict):
            return _jsonrpc_err(req_id, -32602, "tools/call arguments must be an object")
        try:
            res = _execute_tool(
                tname,
                targs,
                trusted_model_fn=trusted_model_fn,
                pin_problem_fn=pin_problem_fn,
                load_seed_fn=load_seed_fn,
            )
            return _jsonrpc_ok(req_id, res)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, OverflowError, RecursionError, SEM.SemanticError) as exc:
            return _jsonrpc_ok(req_id, _tool_result({"error": str(exc)}, is_error=True))

    return _jsonrpc_err(req_id, -32601, f"Method not found: {method}")


def _read_mcp_message(stream: BinaryIO) -> tuple[str | None, bytes | None, str | None]:
    """Read one framed message from stdin. Returns (framing, raw_body, error_reason).
    framing is 'lsp' (Content-Length) or 'jsonl' (newline-delimited), or None on EOF."""
    while True:
        first = stream.readline(MAX_HEADER_BYTES + 1)
        if not first:
            return None, None, None
        if len(first) > MAX_HEADER_BYTES and not first.startswith(b"{") and not first.startswith(b"["):
            return "lsp", None, "header line exceeds maximum length"
        stripped = first.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{") or stripped.startswith(b"["):
            # Newline-delimited JSON-RPC framing (read until newline within MAX_MCP_MESSAGE_BYTES)
            buf = bytearray(first)
            while not buf.endswith(b"\n") and len(buf) <= MAX_MCP_MESSAGE_BYTES:
                chunk = stream.readline(MAX_MCP_MESSAGE_BYTES + 1 - len(buf))
                if not chunk:
                    break
                buf.extend(chunk)
            if len(buf) > MAX_MCP_MESSAGE_BYTES:
                # Drain rest of oversized line so framing does not desynchronize
                while not buf.endswith(b"\n"):
                    drain = stream.readline(65536)
                    if not drain or drain.endswith(b"\n"):
                        break
                return "jsonl", None, f"message exceeds {MAX_MCP_MESSAGE_BYTES} bytes"
            return "jsonl", bytes(buf).strip(), None

        # Content-Length header framing
        headers: dict[str, str] = {}
        line = first
        header_bytes = len(line)
        while True:
            if line in (b"\r\n", b"\n"):
                break
            if b":" not in line:
                return "lsp", None, "malformed MCP header line"
            k_raw, v_raw = line.split(b":", 1)
            k_name = k_raw.decode("ascii", errors="replace").strip().lower()
            v_str = v_raw.decode("ascii", errors="replace").strip()
            if k_name == "content-length" and "content-length" in headers:
                return "lsp", None, "duplicate Content-Length header"
            headers[k_name] = v_str
            line = stream.readline(MAX_HEADER_BYTES + 1)
            if not line:
                return None, None, None
            header_bytes += len(line)
            if header_bytes > MAX_HEADER_BYTES:
                return "lsp", None, "MCP headers exceed maximum length"
        cl_raw = headers.get("content-length")
        if cl_raw is None or not _CL_DIGITS_RE.fullmatch(cl_raw):
            return "lsp", None, "missing or invalid Content-Length header"
        length = int(cl_raw)
        if length < 0 or length > MAX_MCP_MESSAGE_BYTES:
            return "lsp", None, f"Content-Length {length} exceeds {MAX_MCP_MESSAGE_BYTES} bytes"
        body = stream.read(length)
        if len(body) != length:
            return "lsp", None, "truncated Content-Length body"
        return "lsp", body, None


def _write_mcp_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(
    *,
    trusted_model_fn: Any,
    pin_problem_fn: Any,
    load_seed_fn: Any,
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> int:
    inp = in_stream if in_stream is not None else sys.stdin.buffer
    out = out_stream if out_stream is not None else sys.stdout.buffer
    while True:
        framing, raw_body, err = _read_mcp_message(inp)
        if framing is None:
            return 0
        if err is not None:
            _write_mcp_message(out, _jsonrpc_err(None, -32600, err), framing)
            if framing == "lsp":
                return 0
            continue
        assert raw_body is not None
        try:
            text = raw_body.decode("utf-8")
            _check_json_nesting_depth(text)
            msg = K.strict_json_loads(text)
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            _write_mcp_message(out, _jsonrpc_err(None, -32700, f"Parse error: {exc}"), framing)
            continue
        resp = handle_rpc_message(
            msg,
            trusted_model_fn=trusted_model_fn,
            pin_problem_fn=pin_problem_fn,
            load_seed_fn=load_seed_fn,
        )
        if resp is not None:
            _write_mcp_message(out, resp, framing)
