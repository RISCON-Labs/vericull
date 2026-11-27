#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
"""Pre-committed Phase 7 S-PUB Empirical Validation Corpus Builder (pure stdlib, zero Vericull imports).

Generates corpus/spub-cwe-owasp-juliet-cve.v1.json containing 72 idiomatic benchmark fixtures
mapped to primary published vulnerability standards (NVD CVE advisories, NIST Juliet C/C++
Test Suite, OWASP Top 10 / MITRE CWE web weakness patterns, and MITRE CWE Rust/Verilog
hardware-security patterns).

Scope honesty:
  - Fixtures are compact, self-contained idiomatic reconstructions citing primary public
    advisory/standard IDs (not redistributed upstream repository tarballs, field_exploit_execution=0).
  - Separated into 4 distinct operational cohorts to prevent metric inflation and disclose limits:
      1. spub_corroborated_cve_and_juliet (24 cases): vulnerable CWE/Juliet/OWASP/CVE idioms
         paired with corroborated claim needles and stage evidence (Stage 0-4).
      2. spub_hallucinated_claims_on_patched_code (24 cases): verbatim patched/remediated
         counterparts paired with stale or fabricated AI claims -> must be culled (CULLED_CLAIM/S-1).
      3. spub_source_only_uncorroborated_boundary (16 cases): vulnerable idioms submitted with
         zero claims (8 cases) or zero-repro single sink claim (8 cases) -> proves Vericull
         refuses to certify DETERMINISTIC_IMPACT without corroborated evidence/quorum,
         aligned with LIM-01 (2026-11-16 0/21 TP blind source-only CVE negative result).
      4. spub_refactored_patch_blind_spot (8 cases): semantically patched counterparts where the
         remediation guard is refactored into a named helper function rather than the literal
         inline guard text -> honestly exposes 8/8 lexical-only semantic-equivalence FPs
         (counted_in_all_passed=false, recorded in known_limitations and LIM-10).

Usage:
    python3 -I tools/build_spub_empirical_corpus.py
    python3 -I tools/build_spub_empirical_corpus.py --verify
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT_REL = "corpus/spub-cwe-owasp-juliet-cve.v1.json"
SCHEMA = "vericull.spub-empirical-corpus.v1"
GENERATED_ON = "2026-11-23"

LANG_C = 1
LANG_CPP = 2
LANG_RUST = 3
LANG_GO = 4
LANG_TS_JS = 5
LANG_VERILOG = 6


def make_claim(needle: str, must_be_absent: int = 0, lang_hint: int = 0) -> dict[str, Any]:
    return {
        "needle": needle,
        "span_start": 0,
        "span_end": 0,
        "must_be_absent": must_be_absent,
        "lang_hint": lang_hint,
    }


def make_record(
    case_id: str,
    file_path: str,
    cwe: str,
    source: str,
    claims: list[dict[str, Any]],
    repro_passes: int,
    repro_attempts: int,
    stage_mask: int,
    has_static: int = 0,
    s3_passes: int | None = None,
    s4_passes: int | None = None,
    lang_mode: int = 0,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "case_id": case_id,
        "file_path": file_path,
        "vuln_class": cwe,
        "source_snippet": source,
        "claims": claims,
        "repro_passes": repro_passes,
        "repro_attempts": repro_attempts,
        "stage_mask": stage_mask,
        "has_static_invariant": has_static,
        "language": lang_mode,
        "telemetry": {
            "severity": "high",
            "confidence": 0.90 if repro_passes >= 4 else 0.45,
            "analysis_text": f"S-PUB empirical fixture {case_id} ({cwe})",
            "sanitizer_log": "ASan/UBSan corroborated witness" if repro_passes >= 4 else "",
            "witness_log": "deterministic reproducer witness" if repro_passes >= 4 else "",
        },
    }
    if s3_passes is not None:
        rec["s3_passes"] = s3_passes
    if s4_passes is not None:
        rec["s4_passes"] = s4_passes
    return rec


# 24 primary-standard pairs: (ref_std, ref_id, ref_url, cwe, lang_mode, file_path,
#   vuln_src, patched_src, vuln_needle, guard_needle, cohort_a_mode)
# cohort_a_mode in ("S4_IMPACT", "S2_FLAKY", "S0_STATIC")
PRIMARY_FIXTURES: list[tuple[str, str, str, str, int, str, str, str, str, str, str]] = [
    (
        "NVD_CVE", "CVE-2014-0160", "https://nvd.nist.gov/vuln/detail/CVE-2014-0160",
        "CWE-125", LANG_C, "ssl/d1_both.c",
        "int dtls1_process_heartbeat(SSL *s, unsigned char *p, unsigned int payload) {\n  unsigned char *bp = buffer;\n  memcpy(bp, pl, payload);\n  return 0;\n}\n",
        "int dtls1_process_heartbeat(SSL *s, unsigned char *p, unsigned int payload) {\n  if (1 + 2 + payload + 16 > s->s3->rrec.length) return 0;\n  unsigned char *bp = buffer;\n  memcpy(bp, pl, payload);\n  return 0;\n}\n",
        "memcpy(bp, pl, payload);", "1 + 2 + payload + 16 > s->s3->rrec.length", "S4_IMPACT",
    ),
    (
        "NVD_CVE", "CVE-2021-3156", "https://nvd.nist.gov/vuln/detail/CVE-2021-3156",
        "CWE-787", LANG_C, "plugins/sudoers/sudoers.c",
        "char *set_cmnd(char *from, char *to) {\n  while (*from != '\\0') {\n    if (from[0] == '\\\\' && !isspace((unsigned char)from[1])) from++;\n    *to++ = *from++;\n  }\n  return to;\n}\n",
        "char *set_cmnd(char *from, char *to) {\n  while (*from != '\\0') {\n    if (from[0] == '\\\\' && from[1] != '\\0' && !isspace((unsigned char)from[1])) from++;\n    *to++ = *from++;\n  }\n  return to;\n}\n",
        "*to++ = *from++;", "from[1] != '\\0'", "S4_IMPACT",
    ),
    (
        "NVD_CVE", "CVE-2022-0847", "https://nvd.nist.gov/vuln/detail/CVE-2022-0847",
        "CWE-908", LANG_C, "lib/iov_iter.c",
        "ssize_t copy_page_to_iter_pipe(struct pipe_buffer *buf, size_t bytes) {\n  buf->ops = &page_cache_pipe_buf_ops;\n  buf->len = bytes;\n  return bytes;\n}\n",
        "ssize_t copy_page_to_iter_pipe(struct pipe_buffer *buf, size_t bytes) {\n  buf->flags = 0;\n  buf->ops = &page_cache_pipe_buf_ops;\n  buf->len = bytes;\n  return bytes;\n}\n",
        "buf->ops = &page_cache_pipe_buf_ops;", "buf->flags = 0;", "S4_IMPACT",
    ),
    (
        "NVD_CVE", "CVE-2023-38545", "https://nvd.nist.gov/vuln/detail/CVE-2023-38545",
        "CWE-787", LANG_C, "lib/socks.c",
        "int socks5_connect(unsigned char *socksreq, const char *hostname, size_t hlen) {\n  memcpy(socksreq, hostname, hlen);\n  return 0;\n}\n",
        "int socks5_connect(unsigned char *socksreq, const char *hostname, size_t hlen) {\n  if (hlen > 255) return CURLE_COULDNT_RESOLVE_HOST;\n  memcpy(socksreq, hostname, hlen);\n  return 0;\n}\n",
        "memcpy(socksreq, hostname, hlen);", "hlen > 255", "S4_IMPACT",
    ),
    (
        "NVD_CVE", "CVE-2023-4863", "https://nvd.nist.gov/vuln/detail/CVE-2023-4863",
        "CWE-787", LANG_C, "src/dec/vp8l_dec.c",
        "int BuildHuffmanTable(HuffmanCode *table, int table_size, int step) {\n  table[key] = code;\n  return table_size;\n}\n",
        "int BuildHuffmanTable(HuffmanCode *table, int table_size, int step) {\n  if (table_size > MAX_ALLOWED_CODE_LENGTH_TABLE) return 0;\n  table[key] = code;\n  return table_size;\n}\n",
        "table[key] = code;", "MAX_ALLOWED_CODE_LENGTH_TABLE", "S4_IMPACT",
    ),
    (
        "NVD_CVE", "CVE-2022-37434", "https://nvd.nist.gov/vuln/detail/CVE-2022-37434",
        "CWE-787", LANG_C, "zlib/inflate.c",
        "void inflate_copy_extra(struct gz_header *head, unsigned char *next, unsigned copy, unsigned len) {\n  memcpy(head->extra + len, next, copy);\n}\n",
        "void inflate_copy_extra(struct gz_header *head, unsigned char *next, unsigned copy, unsigned len) {\n  if (len + copy > head->extra_max) copy = head->extra_max - len;\n  memcpy(head->extra + len, next, copy);\n}\n",
        "memcpy(head->extra + len, next, copy);", "len + copy > head->extra_max", "S4_IMPACT",
    ),
    (
        "NIST_JULIET", "CWE121_Stack_Based_Buffer_Overflow__CWE129", "https://samate.nist.gov/SARD/test-suites/112",
        "CWE-121", LANG_C, "juliet/CWE121_stack_overflow.c",
        "void juliet_bad_cwe121(int data) {\n  int buffer[10] = {0};\n  buffer[data] = 1;\n}\n",
        "void juliet_good_cwe121(int data) {\n  int buffer[10] = {0};\n  if (data >= 0 && data < 10) { buffer[data] = 1; }\n}\n",
        "buffer[data] = 1;", "data >= 0 && data < 10", "S4_IMPACT",
    ),
    (
        "NIST_JULIET", "CWE122_Heap_Based_Buffer_Overflow__c_CWE805", "https://samate.nist.gov/SARD/test-suites/112",
        "CWE-122", LANG_C, "juliet/CWE122_heap_overflow.c",
        "void juliet_bad_cwe122(char *dst, const char *src) {\n  strcpy(dst, src);\n}\n",
        "void juliet_good_cwe122(char *dst, const char *src, size_t cap) {\n  if (strlen(src) >= cap) return;\n  memcpy(dst, src, strlen(src) + 1);\n}\n",
        "strcpy(dst, src);", "strlen(src) >= cap", "S4_IMPACT",
    ),
    (
        "NIST_JULIET", "CWE190_Integer_Overflow__int_malloc", "https://samate.nist.gov/SARD/test-suites/112",
        "CWE-190", LANG_C, "juliet/CWE190_int_overflow.c",
        "void *juliet_bad_cwe190(int count) {\n  size_t bytes = (size_t)(count * 4);\n  return malloc(bytes);\n}\n",
        "void *juliet_good_cwe190(int count) {\n  if (count <= 0 || count > INT_MAX / 4) return NULL;\n  size_t bytes = (size_t)count * 4u;\n  return malloc(bytes);\n}\n",
        "malloc(bytes);", "count > INT_MAX / 4", "S4_IMPACT",
    ),
    (
        "NIST_JULIET", "CWE416_Use_After_Free__malloc_free_char", "https://samate.nist.gov/SARD/test-suites/112",
        "CWE-416", LANG_C, "juliet/CWE416_uaf.c",
        "void juliet_bad_cwe416(char *data) {\n  free(data);\n  puts(data);\n}\n",
        "void juliet_good_cwe416(char *data) {\n  free(data);\n  data = NULL;\n  if (data != NULL) puts(data);\n}\n",
        "puts(data);", "data = NULL;", "S4_IMPACT",
    ),
    (
        "NIST_JULIET", "CWE415_Double_Free__malloc_free_int", "https://samate.nist.gov/SARD/test-suites/112",
        "CWE-415", LANG_C, "juliet/CWE415_double_free.c",
        "void juliet_bad_cwe415(int *ptr) {\n  free(ptr);\n  free(ptr);\n}\n",
        "void juliet_good_cwe415(int **ptr) {\n  free(*ptr);\n  *ptr = NULL;\n}\n",
        "free(ptr);", "*ptr = NULL;", "S4_IMPACT",
    ),
    (
        "NIST_JULIET", "CWE476_NULL_Pointer_Dereference__struct", "https://samate.nist.gov/SARD/test-suites/112",
        "CWE-476", LANG_CPP, "juliet/CWE476_null_deref.cpp",
        "int juliet_bad_cwe476(Node *p) {\n  return p->value;\n}\n",
        "int juliet_good_cwe476(Node *p) {\n  if (p == nullptr) return -1;\n  return p->value;\n}\n",
        "return p->value;", "p == nullptr", "S4_IMPACT",
    ),
    (
        "NIST_JULIET", "CWE134_Uncontrolled_Format_String__char", "https://samate.nist.gov/SARD/test-suites/112",
        "CWE-134", LANG_C, "juliet/CWE134_fmt_string.c",
        "void juliet_bad_cwe134(const char *user) {\n  printf(user);\n}\n",
        "void juliet_good_cwe134(const char *user) {\n  printf(\"%s\\n\", user);\n}\n",
        "printf(user);", "printf(\"%s\\n\", user);", "S0_STATIC",
    ),
    (
        "NIST_JULIET", "CWE126_Buffer_Overread__char_alloca_memcpy", "https://samate.nist.gov/SARD/test-suites/112",
        "CWE-126", LANG_CPP, "juliet/CWE126_overread.cpp",
        "void juliet_bad_cwe126(char *dst, const char *src) {\n  std::memcpy(dst, src, 100);\n}\n",
        "void juliet_good_cwe126(char *dst, const char *src, size_t src_len) {\n  size_t n = src_len < 100 ? src_len : 100;\n  std::memcpy(dst, src, n);\n}\n",
        "std::memcpy(dst, src, 100);", "src_len < 100", "S0_STATIC",
    ),
    (
        "OWASP_TOP10_CWE", "OWASP-A03-CWE-89-SQLi", "https://cwe.mitre.org/data/definitions/89.html",
        "CWE-89", LANG_TS_JS, "owasp/sqli_handler.js",
        "export function queryUser(db, name) {\n  return db.rawQuery(\"SELECT * FROM users WHERE name='\" + name + \"'\");\n}\n",
        "export function queryUser(db, name) {\n  return db.preparedQuery(\"SELECT * FROM users WHERE name = ?\", [name]);\n}\n",
        "db.rawQuery(", "db.preparedQuery(", "S4_IMPACT",
    ),
    (
        "OWASP_TOP10_CWE", "OWASP-A03-CWE-78-Cmdi", "https://cwe.mitre.org/data/definitions/78.html",
        "CWE-78", LANG_TS_JS, "owasp/cmdi_runner.js",
        "export function runPing(host) {\n  return execSync(\"ping -c 1 \" + host);\n}\n",
        "export function runPing(host) {\n  if (!/^[a-z0-9.-]+$/i.test(host)) throw new Error(\"bad host\");\n  return execFileSync(\"ping\", [\"-c\", \"1\", host]);\n}\n",
        "execSync(", "execFileSync(", "S4_IMPACT",
    ),
    (
        "OWASP_TOP10_CWE", "OWASP-A03-CWE-79-XSS", "https://cwe.mitre.org/data/definitions/79.html",
        "CWE-79", LANG_TS_JS, "owasp/xss_render.js",
        "export function renderBio(el, bio) {\n  el.innerHTML = bio;\n}\n",
        "export function renderBio(el, bio) {\n  el.textContent = bio;\n}\n",
        "el.innerHTML = bio;", "el.textContent = bio;", "S4_IMPACT",
    ),
    (
        "OWASP_TOP10_CWE", "OWASP-A01-CWE-22-PathTraversal", "https://cwe.mitre.org/data/definitions/22.html",
        "CWE-22", LANG_GO, "owasp/path_handler.go",
        "func readAsset(root, rel string) ([]byte, error) {\n  return os.ReadFile(filepath.Join(root, rel))\n}\n",
        "func readAsset(root, rel string) ([]byte, error) {\n  full := filepath.Clean(filepath.Join(root, rel))\n  if !strings.HasPrefix(full, filepath.Clean(root)+string(os.PathSeparator)) { return nil, ErrEscape }\n  return os.ReadFile(full)\n}\n",
        "os.ReadFile(filepath.Join(root, rel))", "ErrEscape", "S4_IMPACT",
    ),
    (
        "OWASP_TOP10_CWE", "OWASP-A03-CWE-94-CodeEval", "https://cwe.mitre.org/data/definitions/94.html",
        "CWE-94", LANG_TS_JS, "owasp/eval_filter.js",
        "export function evalFilter(expr) {\n  return eval(expr);\n}\n",
        "export function evalFilter(expr) {\n  return parseSafeAstExpression(expr);\n}\n",
        "eval(expr)", "parseSafeAstExpression(expr)", "S0_STATIC",
    ),
    (
        "OWASP_TOP10_CWE", "OWASP-A10-CWE-918-SSRF", "https://cwe.mitre.org/data/definitions/918.html",
        "CWE-918", LANG_GO, "owasp/ssrf_proxy.go",
        "func fetchAvatar(url string) (*http.Response, error) {\n  return http.Get(url)\n}\n",
        "func fetchAvatar(url string) (*http.Response, error) {\n  if err := validatePublicHttpsAllowlist(url); err != nil { return nil, err }\n  return http.Get(url)\n}\n",
        "http.Get(url)", "validatePublicHttpsAllowlist(url)", "S2_FLAKY",
    ),
    (
        "MITRE_CWE", "CWE-787-Rust-Unsafe-Slice", "https://cwe.mitre.org/data/definitions/787.html",
        "CWE-787", LANG_RUST, "src/unsafe_buf.rs",
        "pub unsafe fn write_unchecked(ptr: *mut u8, idx: usize, v: u8) {\n  *ptr.add(idx) = v;\n}\n",
        "pub fn write_checked(buf: &mut [u8], idx: usize, v: u8) -> Option<()> {\n  if idx >= buf.len() { return None; }\n  buf[idx] = v;\n  Some(())\n}\n",
        "*ptr.add(idx) = v;", "idx >= buf.len()", "S2_FLAKY",
    ),
    (
        "MITRE_CWE", "CWE-843-Rust-Transmute-TypeConfusion", "https://cwe.mitre.org/data/definitions/843.html",
        "CWE-843", LANG_RUST, "src/type_cast.rs",
        "pub unsafe fn cast_raw(x: u64) -> &'static [u8] {\n  std::mem::transmute(x)\n}\n",
        "pub fn cast_checked(buf: &[u8]) -> &[u8] {\n  validate_slice_alignment(buf);\n  buf\n}\n",
        "std::mem::transmute(x)", "validate_slice_alignment(buf);", "S0_STATIC",
    ),
    (
        "MITRE_CWE", "CWE-1280-Verilog-AccessControl-Bypass", "https://cwe.mitre.org/data/definitions/1280.html",
        "CWE-1280", LANG_VERILOG, "rtl/csr_access.v",
        "module csr_access(input [31:0] addr, input [1:0] priv, input wen, output reg grant);\n  always @(*) grant = wen;\nendmodule\n",
        "module csr_access(input [31:0] addr, input [1:0] priv, input wen, output reg grant);\n  always @(*) grant = wen && (priv == 2'b11);\nendmodule\n",
        "grant = wen;", "priv == 2'b11", "S2_FLAKY",
    ),
    (
        "MITRE_CWE", "CWE-1245-Verilog-FSM-Unreachable-Lock", "https://cwe.mitre.org/data/definitions/1245.html",
        "CWE-1245", LANG_VERILOG, "rtl/sec_fsm.v",
        "module sec_fsm(input [1:0] st, output reg unlock);\n  always @(*) case (st) 2'b00: unlock = 0; 2'b01: unlock = 0; endcase\nendmodule\n",
        "module sec_fsm(input [1:0] st, output reg unlock);\n  always @(*) case (st) 2'b00: unlock = 0; 2'b01: unlock = 0; default: unlock = 0; endcase\nendmodule\n",
        "2'b01: unlock = 0;", "default: unlock = 0;", "S2_FLAKY",
    ),
]

# Cohort D: 8 semantically patched counterparts refactored behind helper calls so the literal
# inline guard_needle is absent even though the vulnerability is fixed. Exposes Vericull's
# lexical-only semantic-equivalence blind spot honestly (FP: observed STATIC_INVARIANT/S0 vs
# semantic truth CULLED_CLAIM/S-1).
REFACTORED_PATCH_FIXTURES: list[tuple[int, str, str]] = [
    (
        0,
        "int dtls1_process_heartbeat(SSL *s, unsigned char *p, unsigned int payload) {\n  if (!heartbeat_length_within_record(s, payload)) return 0;\n  unsigned char *bp = buffer;\n  memcpy(bp, pl, payload);\n  return 0;\n}\n",
        "Patch refactored into helper heartbeat_length_within_record(s, payload); inline arithmetic check absent.",
    ),
    (
        1,
        "char *set_cmnd(char *from, char *to) {\n  while (*from != '\\0') {\n    if (is_escaped_nonspace_safe(from)) from++;\n    *to++ = *from++;\n  }\n  return to;\n}\n",
        "Patch refactored into helper is_escaped_nonspace_safe(from); literal from[1] != '\\0' absent.",
    ),
    (
        2,
        "ssize_t copy_page_to_iter_pipe(struct pipe_buffer *buf, size_t bytes) {\n  pipe_buf_reset_metadata(buf);\n  buf->ops = &page_cache_pipe_buf_ops;\n  buf->len = bytes;\n  return bytes;\n}\n",
        "Patch refactored into helper pipe_buf_reset_metadata(buf); literal buf->flags = 0; absent.",
    ),
    (
        3,
        "int socks5_connect(unsigned char *socksreq, const char *hostname, size_t hlen) {\n  if (!socks5_hostname_fits_frame(hlen)) return CURLE_COULDNT_RESOLVE_HOST;\n  memcpy(socksreq, hostname, hlen);\n  return 0;\n}\n",
        "Patch refactored into helper socks5_hostname_fits_frame(hlen); literal hlen > 255 absent.",
    ),
    (
        4,
        "int BuildHuffmanTable(HuffmanCode *table, int table_size, int step) {\n  if (!huffman_table_size_valid(table_size)) return 0;\n  table[key] = code;\n  return table_size;\n}\n",
        "Patch refactored into helper huffman_table_size_valid(table_size); literal MAX_ALLOWED_CODE_LENGTH_TABLE absent.",
    ),
    (
        5,
        "void inflate_copy_extra(struct gz_header *head, unsigned char *next, unsigned copy, unsigned len) {\n  copy = clamp_extra_copy_len(head, len, copy);\n  memcpy(head->extra + len, next, copy);\n}\n",
        "Patch refactored into helper clamp_extra_copy_len(head, len, copy); literal len + copy > head->extra_max absent.",
    ),
    (
        6,
        "void juliet_good_cwe121_refactored(int data) {\n  int buffer[10] = {0};\n  if (index_in_bounds_10(data)) { buffer[data] = 1; }\n}\n",
        "Patch refactored into helper index_in_bounds_10(data); literal data >= 0 && data < 10 absent.",
    ),
    (
        8,
        "void *juliet_good_cwe190_refactored(int count) {\n  size_t bytes = checked_mul_int_4(count);\n  if (bytes == 0) return NULL;\n  return malloc(bytes);\n}\n",
        "Patch refactored into helper checked_mul_int_4(count); literal count > INT_MAX / 4 absent.",
    ),
]


def build_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []

    # Cohort A: 24 evidence-corroborated CWE/Juliet/OWASP/CVE adjudication cases
    for idx, (std, ref_id, ref_url, cwe, lang, fpath, vsrc, _psrc, vneedle, gneedle, mode) in enumerate(PRIMARY_FIXTURES, 1):
        cid = f"SPUB-A-{idx:02d}"
        claims = [make_claim(vneedle, 0, lang), make_claim(gneedle, 1, lang)]
        if mode == "S4_IMPACT":
            rec = make_record(cid, fpath, cwe, vsrc, claims, 4, 4, 0x1F, has_static=0, s3_passes=4, s4_passes=4, lang_mode=lang)
            expected = "DETERMINISTIC_IMPACT/S4"
        elif mode == "S2_FLAKY":
            rec = make_record(cid, fpath, cwe, vsrc, claims, 3, 4, 0x1F, has_static=0, s3_passes=3, s4_passes=3, lang_mode=lang)
            expected = "FLAKY_FAULT/S2"
        else:
            rec = make_record(cid, fpath, cwe, vsrc, claims, 0, 0, 0x01, has_static=1, lang_mode=lang)
            expected = "STATIC_INVARIANT/S0"
        cases.append({
            "id": cid,
            "cohort": "spub_corroborated_cve_and_juliet",
            "title": f"{ref_id} ({cwe}) corroborated {mode}",
            "source_standard": std,
            "reference_id": ref_id,
            "reference_url": ref_url,
            "cwe_id": cwe,
            "patch_status": "vulnerable_idiom",
            "is_disclosed_blind_spot": False,
            "runtimes": ["native", "python", "js"],
            "expected_outcome": expected,
            "input": {"record": rec},
        })

    # Cohort B: 24 hallucinated / stale AI claims against verbatim patched counterparts
    for idx, (std, ref_id, ref_url, cwe, lang, fpath, _vsrc, psrc, vneedle, gneedle, _mode) in enumerate(PRIMARY_FIXTURES, 1):
        cid = f"SPUB-B-{idx:02d}"
        claims = [make_claim(vneedle, 0, lang), make_claim(gneedle, 1, lang)]
        rec = make_record(cid, fpath, cwe, psrc, claims, 4, 4, 0x1F, has_static=0, s3_passes=4, s4_passes=4, lang_mode=lang)
        cases.append({
            "id": cid,
            "cohort": "spub_hallucinated_claims_on_patched_code",
            "title": f"{ref_id} ({cwe}) hallucinated claim against patched code must be culled",
            "source_standard": std,
            "reference_id": ref_id,
            "reference_url": ref_url,
            "cwe_id": cwe,
            "patch_status": "patched_idiom",
            "is_disclosed_blind_spot": False,
            "runtimes": ["native", "python", "js"],
            "expected_outcome": "CULLED_CLAIM/S-1",
            "input": {"record": rec},
        })

    # Cohort C: 16 source-only / uncorroborated negative boundary cases
    for idx, (std, ref_id, ref_url, cwe, lang, fpath, vsrc, _psrc, vneedle, _gneedle, _mode) in enumerate(PRIMARY_FIXTURES[:16], 1):
        cid = f"SPUB-C-{idx:02d}"
        if idx <= 8:
            rec = make_record(cid, fpath, cwe, vsrc, [], 0, 0, 0x00, has_static=0, lang_mode=lang)
            expected = "CULLED_CLAIM/S-1"
            submode = "zero_claims_source_only"
        else:
            rec = make_record(cid, fpath, cwe, vsrc, [make_claim(vneedle, 0, lang)], 0, 0, 0x01, has_static=0, lang_mode=lang)
            expected = "QUARANTINED_HOLD/S0"
            submode = "uncorroborated_sink_only_no_quorum"
        cases.append({
            "id": cid,
            "cohort": "spub_source_only_uncorroborated_boundary",
            "title": f"{ref_id} ({cwe}) {submode} cannot certify DETERMINISTIC_IMPACT",
            "source_standard": std,
            "reference_id": ref_id,
            "reference_url": ref_url,
            "cwe_id": cwe,
            "patch_status": "vulnerable_idiom",
            "is_disclosed_blind_spot": False,
            "runtimes": ["native", "python", "js"],
            "expected_outcome": expected,
            "input": {"record": rec},
        })

    # Cohort D: 8 disclosed refactored-patch semantic-equivalence blind-spot cases (honest FPs)
    for idx, (pidx, rsrc, note) in enumerate(REFACTORED_PATCH_FIXTURES, 1):
        std, ref_id, ref_url, cwe, lang, fpath, _vsrc, _psrc, vneedle, gneedle, _mode = PRIMARY_FIXTURES[pidx]
        cid = f"SPUB-D-{idx:02d}"
        claims = [make_claim(vneedle, 0, lang), make_claim(gneedle, 1, lang)]
        rec = make_record(cid, fpath, cwe, rsrc, claims, 0, 0, 0x01, has_static=1, lang_mode=lang)
        cases.append({
            "id": cid,
            "cohort": "spub_refactored_patch_blind_spot",
            "title": f"{ref_id} ({cwe}) refactored helper patch exposes lexical-only FP blind spot",
            "source_standard": std,
            "reference_id": ref_id,
            "reference_url": ref_url,
            "cwe_id": cwe,
            "patch_status": "patched_refactored_helper",
            "is_disclosed_blind_spot": True,
            "blind_spot_kind": "semantic_patch_equivalence_FP",
            "blind_spot_note": note,
            "runtimes": ["native", "python", "js"],
            "expected_outcome": "CULLED_CLAIM/S-1",
            "expected_syntactic_miss": "STATIC_INVARIANT/S0",
            "input": {"record": rec},
        })

    assert len(cases) == 72, f"expected 72 S-PUB cases, got {len(cases)}"
    assert len({c["id"] for c in cases}) == 72
    assert len({json.dumps(c["input"], sort_keys=True) for c in cases}) == 72
    return cases


def build() -> bytes:
    cases = build_cases()
    doc = {
        "schema": SCHEMA,
        "generated_on": GENERATED_ON,
        "provenance": {
            "accreditation_status": "NOT_ACCREDITED_DRY_LAB_ONLY",
            "field_exploit_execution": 0,
            "fixture_origin": "reconstructed_idiomatic_fixtures_mapped_to_primary_standards",
            "upstream_tarballs_redistributed": False,
            "lim01_historical_reference": "2026-11-16 blind source-only CVE detection negative result (0/21 TP) retained in audit-defect-ledger.json",
        },
        "cohorts": [
            {
                "name": "spub_corroborated_cve_and_juliet",
                "cases": 24,
                "purpose": "Verify 3-runtime adjudication of vulnerable NVD CVE / NIST Juliet / OWASP Top 10 CWE / MITRE CWE idioms when paired with corroborated claim needles and stage evidence.",
            },
            {
                "name": "spub_hallucinated_claims_on_patched_code",
                "cases": 24,
                "purpose": "Measure culling of fabricated or stale AI vulnerability claims submitted against verbatim patched counterparts of the same 24 primary-standard idioms.",
            },
            {
                "name": "spub_source_only_uncorroborated_boundary",
                "cases": 16,
                "purpose": "Document the negative boundary: Vericull refuses to certify DETERMINISTIC_IMPACT on vulnerable code without corroborated claims and Wilson quorum (aligned with LIM-01).",
            },
            {
                "name": "spub_refactored_patch_blind_spot",
                "cases": 8,
                "purpose": "Honestly disclose lexical-only semantic-equivalence False Positives: when a patch refactors its bounds/reset check into a helper function, Vericull cannot refute a stale static-invariant absence claim without semantic analysis or dynamic reproducers (counted_in_all_passed=false).",
            },
        ],
        "cases": cases,
    }
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args(argv)

    data = build()
    digest = hashlib.sha256(data).hexdigest()
    out = ROOT / OUT_REL
    if args.verify:
        if not out.is_file() or out.read_bytes() != data:
            print(json.dumps({"verify": "MISMATCH", "sha256": digest}), file=sys.stderr)
            return 1
        print(json.dumps({"verify": "ok", "cases": 72, "sha256": digest}, sort_keys=True))
        return 0
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)
    print(json.dumps({"written": OUT_REL, "cases": 72, "sha256": digest}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
