// Phase 19 Supply Chain (SLSA v1.0), 2-Builder Reproducibility, AMD SEV-SNP CVM TEE,
// and Triple Transparency Anchoring test suite (LIM-03 & LIM-06).
// SPDX-License-Identifier: MIT OR Apache-2.0

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PY = "python3";

function runPy(args, opts = {}) {
  return execFileSync(PY, ["-I", "-B", ...args], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    ...opts,
  });
}

test("P19-1: Deterministic v5 repro builder produces bit-identical kit, native lib, and Worker bundle", () => {
  const tmpOut = fs.mkdtempSync(path.join("/tmp", "vc-p19-test-"));
  try {
    const out = JSON.parse(runPy(["tools/build_v5_release.py", "--out-dir", tmpOut]));
    assert.equal(out.ok, true);
    assert.equal(out.repro_self_check_identical, true);
    assert.match(out.kit_sha256, /^[0-9a-f]{64}$/);
    assert.match(out.lib_sha256, /^[0-9a-f]{64}$/);
    assert.match(out.worker_bundle_manifest_sha256, /^[0-9a-f]{64}$/);
    const vOut = JSON.parse(
      runPy(["tools/build_v5_release.py", "--verify", path.join(tmpOut, "vericull-v5-repro-manifest.json")]),
    );
    assert.equal(vOut.verified, true);
    assert.equal(vOut.kit_sha256, out.kit_sha256);
  } finally {
    fs.rmSync(tmpOut, { recursive: true, force: true });
  }
});

test("P19-2: Offline AMD SEV-SNP + HCL + vTPM Quote verification & tamper controls NC-36..NC-40", () => {
  const bundlePath = path.join(ROOT, "public/audit/phase19/tee-witness-bundle.json");
  const out = JSON.parse(runPy(["clouds/confidential/verify_tee_quote.py", bundlePath, "--self-test-nc"]));
  assert.equal(out.verified, true);
  assert.ok(["Milan", "Genoa"].includes(out.amd_generation));
  assert.equal(out.snp.debug_disabled, true);
  assert.equal(out.snp.vmpl, 0);
  assert.ok(out.ak.ak_rsa_bits >= 2048);
  for (const nc of ["NC-36", "NC-37", "NC-38", "NC-39", "NC-40a_debug_policy", "NC-40b_vtpm_sig"]) {
    assert.equal(out.negative_controls[nc].refused, true, `${nc} must be refused`);
    assert.equal(out.negative_controls[nc].passed, true, `${nc} must fail with exact error code`);
  }
});

test("P19-3: Offline Triple Transparency Anchors (Rekor + FreeTSA + DigiCert + RISCON 실록) & NC-TR-01..06", () => {
  const ancPath = path.join(ROOT, "public/audit/phase19/transparency-anchors.json");
  const out = JSON.parse(runPy(["tools/verify_transparency_anchors.py", ancPath, "--self-test-nc"]));
  assert.equal(out.verified, true);
  assert.equal(out.rekor.verified, true);
  assert.equal(out.rfc3161_tsa.freetsa.verified, true);
  assert.equal(out.rfc3161_tsa.digicert.verified, true);
  assert.equal(out.public_anchors_verified, true);
  assert.equal(out.verified_anchor_count, 3);
  assert.equal(out.riscon_silrok.verified, false);
  assert.equal(out.riscon_silrok.status, "unverified_external_reference");
  assert.match(out.riscon_silrok.receipt_id, /^S-\d{8}-\d{4,}$/);
  for (const nc of [
    "NC-TR-01_rekor_set",
    "NC-TR-02_rekor_inclusion",
    "NC-TR-03_rekor_checkpoint",
    "NC-TR-04_payload_tamper",
    "NC-TR-05_freetsa_wrong_digest",
    "NC-TR-05_digicert_wrong_digest",
    "NC-TR-06_trust_pin_tamper",
  ]) {
    assert.equal(out.negative_controls[nc].refused, true, `${nc} must be refused`);
    assert.equal(out.negative_controls[nc].passed, true, `${nc} must pass`);
  }
});

test("P19-4: End-to-end Phase 19 SLSA v1.0 + 2-Builder bit-identical ELF match + 42 baseline Merkle leaves", () => {
  const out = JSON.parse(runPy(["tools/run_phase19_supply_chain_tee.py", "--verify"]));
  assert.equal(out.phase19, "PASS");
  assert.equal(out.two_builder_bit_identical, true);
  assert.equal(out.verified, true);
  assert.equal(out.baseline_leaves, 42);
  assert.equal(out.baseline_diff_lines, 0);
  const report = JSON.parse(fs.readFileSync(path.join(ROOT, "public/audit/phase19-supply-chain-tee-report.json"), "utf8"));
  assert.equal(report.human_auditor_decision, null);
  assert.equal(report.is_human_approval, false);
  assert.equal(report.accreditation_status, "NOT_ACCREDITED_DRY_LAB_ONLY");
  assert.equal(report.composite_score, "none");
  assert.equal(report.slsa_provenance.negative_control_wrong_subject_refused, true);
  assert.equal(report.slsa_provenance.negative_control_forged_fulcio_cert_refused, true);
  assert.equal(report.confidential_tee_witness.verification.ak.ak_spki_sha256, "64d4d9c585304f24367800d02196c2001ea2ca3b70ca045d585f4b0586f8f4f6");
  assert.equal(report.confidential_tee_witness.verification.vcek.vcek_tcb_bound, true);
  assert.equal(report.confidential_tee_witness.verification.vcek.vcek_hwid_bound, true);
  assert.equal(report.confidential_tee_witness.verification.snp.launch_measurement_pinned, true);
  assert.equal(report.confidential_tee_witness.verification.vtpm_quote.pcr_policy_verified, true);
  assert.equal(report.transparency_anchors.verification.riscon_silrok.verified, false);
  assert.equal(report.transparency_anchors.verification.riscon_silrok.status, "unverified_external_reference");
});

test("P19-5: slsa-release.yml pins every GitHub Action by full 40-hex commit SHA and sets timeout-minutes", () => {
  const yml = fs.readFileSync(path.join(ROOT, ".github/workflows/slsa-release.yml"), "utf8");
  assert.match(yml, /timeout-minutes:\s*20/);
  const usesLines = [...yml.matchAll(/^\s*uses:\s*([^\s#]+)/gm)].map((m) => m[1]);
  assert.ok(usesLines.length >= 4, "expected at least 4 pinned actions");
  for (const u of usesLines) {
    assert.match(u, /@[0-9a-f]{40}$/, `mutable action reference forbidden: ${u}`);
  }
});

test("P19-6: Review R1 & independent review M2/L6/L7 regression suite (H1, H2, M1..M8, L1..L5, M2)", () => {
  const pyCode = `
import base64, copy, hashlib, io, json, pathlib, shutil, struct, subprocess, sys, tarfile, tempfile
root = pathlib.Path(${JSON.stringify(ROOT)})
sys.path.insert(0, str(root / "tools"))
sys.path.insert(0, str(root / "clouds" / "confidential"))
import anchor_transparency as AT
import build_v5_release as B5
import verify_transparency_anchors as VTA
import verify_tee_quote as VTQ
import run_phase19_supply_chain_tee as P19

# H1: changing silrok receipt_id NEVER marks riscon_silrok verified
anc = json.loads((root / "public/audit/phase19/transparency-anchors.json").read_text())
anc_alt = copy.deepcopy(anc)
anc_alt["riscon_silrok"]["receipt_id"] = "S-20261126-9999"
r1 = VTA.verify_anchor_bundle(anc)
r2 = VTA.verify_anchor_bundle(anc_alt)
assert r1["riscon_silrok"]["verified"] is False and r1["riscon_silrok"]["status"] == "unverified_external_reference"
assert r2["riscon_silrok"]["verified"] is False and r2["riscon_silrok"]["status"] == "unverified_external_reference"

# H2: anchor_transparency rejects extra fields BEFORE reading key or making network requests
good_payload = json.loads(anc["payload_canonical_json"])
AT.validate_digest_only_payload(good_payload)
bad_payload = dict(good_payload, test_note="unplanned-note")
try:
    AT.validate_digest_only_payload(bad_payload)
    raise AssertionError("H2 failed: extra field accepted")
except AT.AnchorSchemaError:
    pass

# M1 & M2: raw file hash mismatch (re-indented TEE bundle) AND missing/mutated committed report MUST fail
with tempfile.TemporaryDirectory(prefix="vc_p19_m1m2_") as td:
    tdir = pathlib.Path(td)
    aud = tdir / "audit"
    shutil.copytree(root / "public/audit/phase19", aud)
    rep = tdir / "report.json"
    shutil.copyfile(root / "public/audit/phase19-supply-chain-tee-report.json", rep)

    # M2a: missing report
    rep.unlink()
    try:
        P19.verify_all(write_report=False, cleanup_verify=False, skip_worker=True, report_path=rep, audit_dir=aud)
        raise AssertionError("M2a failed: missing report accepted")
    except P19.Phase19Error as exc:
        assert "missing committed Phase 19 report" in str(exc)

    # M2b: mutated status in report
    rep_doc = json.loads((root / "public/audit/phase19-supply-chain-tee-report.json").read_text())
    rep_doc["status"] = "FAIL"
    rep.write_text(json.dumps(rep_doc))
    try:
        P19.verify_all(write_report=False, cleanup_verify=False, skip_worker=True, report_path=rep, audit_dir=aud)
        raise AssertionError("M2b failed: mutated status accepted")
    except P19.Phase19Error as exc:
        assert "mismatch on 'status'" in str(exc)

    # M1: re-indented TEE bundle changes raw SHA-256 without changing JSON content
    shutil.copyfile(root / "public/audit/phase19-supply-chain-tee-report.json", rep)
    tee_doc = json.loads((aud / "tee-witness-bundle.json").read_text())
    (aud / "tee-witness-bundle.json").write_text(json.dumps(tee_doc, indent=4, sort_keys=True) + "\\n")
    try:
        P19.verify_all(write_report=False, cleanup_verify=False, skip_worker=True, report_path=rep, audit_dir=aud)
        raise AssertionError("M1 failed: re-indented tee-witness-bundle accepted")
    except P19.Phase19Error as exc:
        assert "raw artifact bytes" in str(exc)

# M3: release ref validation supports both refs/heads/main and refs/tags/v5.* and rejects others
assert P19._validate_release_ref("refs/heads/main") == "refs/heads/main"
assert P19._validate_release_ref("refs/tags/v5.0.0") == "refs/tags/v5.0.0"
for bad_ref in ("refs/heads/evil", "refs/tags/v4.0.0", ""):
    try:
        P19._validate_release_ref(bad_ref)
        raise AssertionError(f"M3 failed: accepted {bad_ref!r}")
    except P19.Phase19Error:
        pass
# Passing refs/tags/v5.0.0 against a main-signed bundle must fail ref mismatch
trust_paths = VTA._verify_trust_pins(root / "tools/trust")
slsa_man = json.loads((root / "public/audit/phase19/slsa-v5-repro-manifest.json").read_text())
try:
    P19._verify_sigstore_slsa_bundle_offline(
        root / "public/audit/phase19/libvericull_core_v5.so.sigstore.json",
        expected_subject_name="libvericull_core_v5.so",
        expected_subject_sha256=slsa_man["artifacts"]["libvericull_core_v5.so"]["sha256"],
        rekor_pub_path=trust_paths["rekor_pub.pem"],
        fulcio_root_path=trust_paths["fulcio_root.pem"],
        fulcio_inter_path=trust_paths["fulcio_intermediate.pem"],
        expected_ref="refs/tags/v5.0.0",
    )
    raise AssertionError("M3 failed: main bundle accepted under refs/tags/v5.0.0")
except P19.Phase19Error as exc:
    assert "expected ref 'refs/tags/v5.0.0'" in str(exc)

# M4: manifest missing native library artifact record MUST be refused
with tempfile.TemporaryDirectory(prefix="vc_p19_m4_") as td:
    tdir = pathlib.Path(td)
    kit_b, _ = B5.build_repro_kit_bytes(root)
    (tdir / "vericull-v5-repro-kit.tar.gz").write_bytes(kit_b)
    bad_man = {
        "schema": B5.MANIFEST_SCHEMA,
        "platform": {"system": "Darwin", "machine": "arm64"},
        "artifacts": {"vericull-v5-repro-kit.tar.gz": {"sha256": B5.sha256_bytes(kit_b), "bytes": len(kit_b)}},
    }
    mp = tdir / "vericull-v5-repro-manifest.json"
    mp.write_text(json.dumps(bad_man))
    try:
        B5.verify_existing_manifest(mp, root, cc="cc", skip_worker=True)
        raise AssertionError("M4 failed: manifest without native library accepted")
    except B5.ReleaseV5Error as exc:
        assert "missing required native library" in str(exc)

# M6: kit with EXTRA.txt MUST be refused by _safe_extract_kit
kit_b, _ = B5.build_repro_kit_bytes(root)
with tempfile.TemporaryDirectory(prefix="vc_p19_m6_") as td:
    tdir = pathlib.Path(td)
    kdir = B5._safe_extract_kit(kit_b, tdir / "ok")
    entries = []
    for p in sorted(kdir.rglob("*")):
        if p.is_file():
            entries.append((f"{B5.KIT_PREFIX}/{p.relative_to(kdir).as_posix()}", p.read_bytes(), 0o644))
    entries.append((f"{B5.KIT_PREFIX}/EXTRA.txt", b"extra", 0o644))
    bad_kit = B5.deterministic_tar_gz_bytes(entries)
    try:
        B5._safe_extract_kit(bad_kit, tdir / "bad")
        raise AssertionError("M6 failed: EXTRA.txt accepted")
    except B5.ReleaseV5Error as exc:
        assert "outside allowlist" in str(exc)

# M8: default-deny symbol allowlist rejects _atan2 and _hypot
_, bad_darwin = B5.classify_undefined_symbols("_calloc\\n_atan2\\n_hypot\\n", system="Darwin")
assert bad_darwin == ["atan2", "hypot"], bad_darwin
_, ok_darwin = B5.classify_undefined_symbols("_calloc\\n_free\\n_memcpy\\n_memset\\n___stack_chk_fail\\n___stack_chk_guard\\n", system="Darwin")
assert ok_darwin == [], ok_darwin

# L1: canonical DER length & X.690 OID base-128 first subidentifier
assert P19._der_decode_oid(bytes.fromhex("883703")) == "2.999.3"
for bad_tlv in (bytes([0x04, 0x81, 0x01, 0x41]), bytes([0x04, 0x82, 0x00, 0x80]) + b"A" * 128, bytes([0x04, 0x80])):
    try:
        P19._der_read_tlv(bad_tlv, 0)
        raise AssertionError(f"L1 failed: accepted non-canonical TLV {bad_tlv[:6].hex()}")
    except P19.Phase19Error:
        pass
try:
    P19._der_decode_oid(bytes.fromhex("8001"))
    raise AssertionError("L1 failed: accepted non-minimal OID")
except P19.Phase19Error:
    pass

# L3, L4, L5, M7, independent review M2: HCL data_size upper bound, SNP reserved padding, AK DER SPKI hash, PCR policy, launch measurement pinning
tee = json.loads((root / "public/audit/phase19/tee-witness-bundle.json").read_text())
hcl = bytearray(base64.b64decode(tee["hcl_report_b64"]))
# L3: data_size exceeding payload_size - var_off
hcl_l3 = bytearray(hcl)
struct.pack_into("<I", hcl_l3, 32 + 1184, 5000)
try:
    VTQ.parse_hcl_report(bytes(hcl_l3))
    raise AssertionError("L3 failed: oversized data_size accepted")
except VTQ.TeeVerifyError as exc:
    assert exc.code == "TEE_E_HCL_DATA_SIZE", exc.code

# L4: non-zero byte in SNP trailing reserved signature area [0x330:0x4A0]
snp_orig, rt_orig, _ = VTQ.parse_hcl_report(bytes(hcl))
snp_l4 = bytearray(snp_orig)
snp_l4[0x2A0 + 144 + 10] = 0x42
try:
    VTQ.parse_and_check_snp_report(bytes(snp_l4), rt_orig)
    raise AssertionError("L4 failed: non-zero SNP reserved signature byte accepted")
except VTQ.TeeVerifyError as exc:
    assert exc.code == "TEE_E_SNP_SIG_PAD", exc.code

# L5: ak_spki_sha256 is exact DER SPKI hash
_, ak_meta = VTQ.extract_ak_pem_from_runtime_data(rt_orig)
assert ak_meta["ak_spki_sha256"] == "64d4d9c585304f24367800d02196c2001ea2ca3b70ca045d585f4b0586f8f4f6"

# M7: PCR mask != ff0000 rejected with TEE_E_QUOTE_PCR_POLICY
qmsg = bytearray(base64.b64decode(tee["vtpm_quote_msg_b64"]))
idx_mask = qmsg.index(b"\\x00\\x0b\\x03\\xff\\x00\\x00")
qmsg[idx_mask + 3] = 0x01  # only PCR 0
ak_pem, _ = VTQ.extract_ak_pem_from_runtime_data(rt_orig)
try:
    VTQ.parse_and_verify_vtpm_quote(bytes(qmsg), base64.b64decode(tee["vtpm_quote_sig_b64"]), ak_pem, bytes.fromhex(tee["binding_digest_sha256"]))
    raise AssertionError("M7 failed: non-0..7 PCR mask accepted")
except VTQ.TeeVerifyError as exc:
    assert exc.code == "TEE_E_QUOTE_PCR_POLICY", exc.code

# independent review M2: unpinned launch measurement MUST be refused with TEE_E_SNP_MEASUREMENT
try:
    VTQ.verify_tee_bundle(tee, allowed_measurements_sha384=frozenset({"00" * 48}))
    raise AssertionError("M2 failed: unpinned launch measurement accepted")
except VTQ.TeeVerifyError as exc:
    assert exc.code == "TEE_E_SNP_MEASUREMENT", exc.code

print("P19_REGRESSION_ALL_OK")
`;
  const out = runPy(["-c", pyCode]);
  assert.match(out, /P19_REGRESSION_ALL_OK/);
});

test("P19-7: tee_witness_azure.sh partial-tag failure still deletes verified owned resources and reports untagged disk (M5)", () => {
  const tmp = fs.mkdtempSync(path.join("/tmp", "vc-p19-m5-"));
  try {
    const mockBin = path.join(tmp, "bin");
    fs.mkdirSync(mockBin);
    const logPath = path.join(tmp, "az.log");
    const statePath = path.join(tmp, "state.json");
    // Build canonical kit first so pre-VM strict kit check passes
    const kitDir = path.join(tmp, "kit_out");
    runPy(["tools/build_v5_release.py", "--out-dir", kitDir, "--skip-worker"]);
    const kitPath = path.join(kitDir, "vericull-v5-repro-kit.tar.gz");
    // Mock `az`: fails on `disk update` right after `vm create` so OS disk lacks `run_id` tag!
    const azScript = `#!/usr/bin/env python3
import json, os, pathlib, sys
args = sys.argv[1:]
log_p = pathlib.Path(${JSON.stringify(logPath)})
state_p = pathlib.Path(${JSON.stringify(statePath)})
st = json.loads(state_p.read_text()) if state_p.exists() else {"rg": None, "run_id": None, "vm": None, "deleted": [], "rg_created": False}
with log_p.open("a") as fh:
    fh.write(" ".join(args) + "\\n")
sub = "11111111-2222-3333-4444-555555555555"
if args[:2] == ["account", "show"]:
    print(sub); sys.exit(0)
if args[:2] == ["group", "exists"]:
    print("true" if st["rg_created"] else "false"); sys.exit(0)
if args[:2] == ["group", "create"]:
    st["rg_created"] = True
    st["rg"] = args[args.index("-n") + 1]
    for a in args:
        if a.startswith("run_id="): st["run_id"] = a.split("=", 1)[1]
    state_p.write_text(json.dumps(st)); sys.exit(0)
if args[:2] == ["group", "show"]:
    rg_id = f"/subscriptions/{sub}/resourceGroups/{st['rg']}"
    print(json.dumps([rg_id, st["run_id"]])); sys.exit(0)
if args[:2] == ["vm", "create"]:
    name = args[args.index("-n") + 1]
    st["vm"] = name
    state_p.write_text(json.dumps(st))
    print(f"/subscriptions/{sub}/resourceGroups/{st['rg']}/providers/Microsoft.Compute/virtualMachines/{name}")
    sys.exit(0)
if args[:2] == ["disk", "update"]:
    # Simulate mid-create failure BEFORE OS disk gets tagged!
    sys.stderr.write("simulated disk tag failure\\n"); sys.exit(1)
if args[:2] == ["resource", "list"]:
    rg_id = f"/subscriptions/{sub}/resourceGroups/{st['rg']}"
    n, rid = st["vm"], st["run_id"]
    items = [
        {"id": f"{rg_id}/providers/Microsoft.Compute/virtualMachines/{n}", "tags": {"run_id": rid}},
        {"id": f"{rg_id}/providers/Microsoft.Compute/disks/{n}-osdisk", "tags": {}},
        {"id": f"{rg_id}/providers/Microsoft.Network/networkInterfaces/{n}-nic", "tags": {"run_id": rid}},
        {"id": f"{rg_id}/providers/Microsoft.Network/publicIPAddresses/{n}-ip", "tags": {"run_id": rid}},
        {"id": f"{rg_id}/providers/Microsoft.Network/networkSecurityGroups/{n}-nsg", "tags": {"run_id": rid}},
        {"id": f"{rg_id}/providers/Microsoft.Network/virtualNetworks/{n}-vnet", "tags": {"run_id": rid}},
    ]
    items = [it for it in items if it["id"] not in st["deleted"]]
    print(json.dumps(items)); sys.exit(0)
if args[:2] == ["vm", "show"]:
    rg_id = f"/subscriptions/{sub}/resourceGroups/{st['rg']}"
    n, rid = st["vm"], st["run_id"]
    print(json.dumps({
        "id": f"{rg_id}/providers/Microsoft.Compute/virtualMachines/{n}",
        "runId": rid,
        "osDiskId": f"{rg_id}/providers/Microsoft.Compute/disks/{n}-osdisk",
        "osDiskDel": "Detach",
        "dataDisks": [],
        "nics": [{"id": f"{rg_id}/providers/Microsoft.Network/networkInterfaces/{n}-nic", "deleteOption": "Detach"}],
    })); sys.exit(0)
if args[:2] == ["vm", "delete"] or args[:2] == ["resource", "delete"]:
    tid = args[args.index("--ids") + 1]
    st["deleted"].append(tid)
    state_p.write_text(json.dumps(st)); sys.exit(0)
if args[:2] == ["resource", "show"]:
    sys.exit(0)
if args[:2] == ["group", "delete"]:
    sys.stderr.write("MUST NOT DELETE NON-EMPTY RG\\n"); sys.exit(99)
sys.exit(0)
`;
    const azPath = path.join(mockBin, "az");
    fs.writeFileSync(azPath, azScript, { mode: 0o755 });
    let failed = false;
    let stderr = "";
    try {
      execFileSync("bash", ["clouds/confidential/tee_witness_azure.sh", kitPath, path.join(tmp, "out.json"), "eastus", "--delete-empty-rg"], {
        cwd: ROOT,
        encoding: "utf8",
        env: { ...process.env, PATH: `${mockBin}:${process.env.PATH}` },
      });
    } catch (err) {
      failed = true;
      stderr = String(err.stderr || "");
    }
    assert.equal(failed, true, "script must exit non-zero when untagged disk remains");
    assert.match(stderr, /unverified\/untagged resources left untouched/);
    const st = JSON.parse(fs.readFileSync(statePath, "utf8"));
    // All 5 verified owned resources (VM, NIC, IP, NSG, VNet) MUST be deleted, untagged OS disk untouched!
    assert.equal(st.deleted.length, 5, `expected 5 verified resources deleted, got ${st.deleted.length}`);
    assert.ok(st.deleted.some((id) => id.includes("/virtualMachines/")));
    assert.ok(!st.deleted.some((id) => id.includes("/disks/")), "untagged OS disk must not be deleted");
    const azLog = fs.readFileSync(logPath, "utf8");
    assert.ok(!azLog.includes("group delete"), "must NOT delete RG while untagged resource remains");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("P19-8: Review R2 regression suite (M1 untagged VM, M3 DT_NEEDED, L1 JSON bool/int, L2 CLI mutual exclusion, L3 +tag, L4 mode 0644, L5 required VCEK bindings)", () => {
  // L2: --write and --verify MUST be mutually exclusive
  let mutExFailed = false;
  try {
    runPy(["tools/run_phase19_supply_chain_tee.py", "--write", "--verify", "--skip-worker"]);
  } catch {
    mutExFailed = true;
  }
  assert.equal(mutExFailed, true, "--write --verify must be refused by argparse");

  const pyCode = `
import base64, copy, json, pathlib, shutil, sys, tempfile
root = pathlib.Path(${JSON.stringify(ROOT)})
sys.path.insert(0, str(root / "tools"))
sys.path.insert(0, str(root / "clouds" / "confidential"))
import build_v5_release as B5
import verify_tee_quote as VTQ
import run_phase19_supply_chain_tee as P19

# M3: exact Linux DT_NEEDED allowlist rejects ld-linux-example.so
assert "ld-linux-example.so" not in B5.ALLOWED_LINUX_DT_NEEDED
assert "libc.so.6" in B5.ALLOWED_LINUX_DT_NEEDED

# L1: JSON type change (true -> 1) in committed report MUST be caught
with tempfile.TemporaryDirectory(prefix="vc_p19_r2_l1_") as td:
    tdir = pathlib.Path(td)
    aud = tdir / "audit"
    shutil.copytree(root / "public/audit/phase19", aud)
    rep = tdir / "report.json"
    rep_doc = json.loads((root / "public/audit/phase19-supply-chain-tee-report.json").read_text())
    rep_doc["two_builder_reproducibility"]["two_builder_bit_identical"] = 1
    rep.write_text(json.dumps(rep_doc))
    try:
        P19.verify_all(write_report=False, cleanup_verify=False, skip_worker=True, report_path=rep, audit_dir=aud)
        raise AssertionError("L1 failed: int 1 matched bool true in committed report")
    except P19.Phase19Error as exc:
        assert "mismatch on 'two_builder_reproducibility'" in str(exc)

# L3: SemVer build-metadata '+' tag allowed, while '..' / '.lock' rejected
assert P19._validate_release_ref("refs/tags/v5.0.0+build.1") == "refs/tags/v5.0.0+build.1"
for bad in ("refs/tags/v5.0..1", "refs/tags/v5.0.", "refs/tags/v5.0.lock"):
    try:
        P19._validate_release_ref(bad)
        raise AssertionError(f"L3 failed: accepted {bad!r}")
    except P19.Phase19Error:
        pass

# L4: non-0644 mode in repro kit MUST be refused
kit_b, _ = B5.build_repro_kit_bytes(root)
with tempfile.TemporaryDirectory(prefix="vc_p19_r2_l4_") as td:
    tdir = pathlib.Path(td)
    kdir = B5._safe_extract_kit(kit_b, tdir / "ok")
    entries = []
    for p in sorted(kdir.rglob("*")):
        if p.is_file():
            rel = p.relative_to(kdir).as_posix()
            mode = 0o755 if rel == "native/Makefile" else 0o644
            entries.append((f"{B5.KIT_PREFIX}/{rel}", p.read_bytes(), mode))
    bad_mode_kit = B5.deterministic_tar_gz_bytes(entries)
    try:
        B5._safe_extract_kit(bad_mode_kit, tdir / "bad")
        raise AssertionError("L4 failed: mode 0755 member accepted")
    except B5.ReleaseV5Error as exc:
        assert "non-canonical archive metadata" in str(exc)

# L5: verify_vcek_and_snp_signature requires expected_chip_id and expected_tcb_tuple (strict uint8 ints, rejecting bool!)
try:
    VTQ.verify_vcek_and_snp_signature(b"", b"", b"", {})
    raise AssertionError("L5 failed: omitted expected_chip_id/expected_tcb_tuple accepted")
except TypeError:
    pass

tee_doc = json.loads((root / "public/audit/phase19/tee-witness-bundle.json").read_text())
hcl_b = base64.b64decode(tee_doc["hcl_report_b64"])
snp_r, rt_r, _ = VTQ.parse_hcl_report(hcl_b)
sbody, dsig, smeta = VTQ.parse_and_check_snp_report(snp_r, rt_r)
chains = VTQ._load_pinned_amd_chains(root / "clouds/confidential/trust")
try:
    VTQ.verify_vcek_and_snp_signature(
        base64.b64decode(tee_doc["vcek_cert_pem_b64"]),
        sbody, dsig, chains,
        expected_chip_id=smeta["_chip_id_raw"],
        expected_tcb_tuple=(4, False, 24, 219),
    )
    raise AssertionError("R3-L2 failed: bool False accepted in expected_tcb_tuple")
except VTQ.TeeVerifyError as exc:
    assert exc.code == "TEE_E_VCEK_TCB", exc.code

print("P19_R2_REGRESSION_ALL_OK")
`;
  const out = runPy(["-c", pyCode]);
  assert.match(out, /P19_R2_REGRESSION_ALL_OK/);
});

test("P19-9: tee_witness_azure.sh refuses az group delete when captured VM is missing from inventory even if post-list is [] (R4-M1)", () => {
  const tmp = fs.mkdtempSync(path.join("/tmp", "vc-p19-r4m1-"));
  try {
    const mockBin = path.join(tmp, "bin");
    fs.mkdirSync(mockBin);
    const logPath = path.join(tmp, "az.log");
    const statePath = path.join(tmp, "state.json");
    const kitDir = path.join(tmp, "kit_out");
    runPy(["tools/build_v5_release.py", "--out-dir", kitDir, "--skip-worker"]);
    const kitPath = path.join(kitDir, "vericull-v5-repro-kit.tar.gz");
    const azScript = `#!/usr/bin/env python3
import json, pathlib, sys
args = sys.argv[1:]
log_p = pathlib.Path(${JSON.stringify(logPath)})
state_p = pathlib.Path(${JSON.stringify(statePath)})
st = json.loads(state_p.read_text()) if state_p.exists() else {"rg": None, "run_id": None, "vm": None, "deleted": [], "rg_created": False, "list_calls": 0}
with log_p.open("a") as fh:
    fh.write(" ".join(args) + "\\n")
sub = "11111111-2222-3333-4444-555555555555"
if args[:2] == ["account", "show"]:
    print(sub); sys.exit(0)
if args[:2] == ["group", "exists"]:
    print("true" if st["rg_created"] else "false"); sys.exit(0)
if args[:2] == ["group", "create"]:
    st["rg_created"] = True
    st["rg"] = args[args.index("-n") + 1]
    for a in args:
        if a.startswith("run_id="): st["run_id"] = a.split("=", 1)[1]
    state_p.write_text(json.dumps(st)); sys.exit(0)
if args[:2] == ["group", "show"]:
    print(json.dumps([f"/subscriptions/{sub}/resourceGroups/{st['rg']}", st["run_id"]])); sys.exit(0)
if args[:2] == ["vm", "create"]:
    st["vm"] = args[args.index("-n") + 1]
    state_p.write_text(json.dumps(st))
    print(f"/subscriptions/{sub}/resourceGroups/{st['rg']}/providers/Microsoft.Compute/virtualMachines/{st['vm']}")
    sys.exit(0)
if args[:2] == ["disk", "update"]:
    sys.exit(1)
if args[:2] == ["resource", "list"]:
    st["list_calls"] += 1
    state_p.write_text(json.dumps(st))
    rg_id = f"/subscriptions/{sub}/resourceGroups/{st['rg']}"
    n, rid = st["vm"], st["run_id"]
    if st["list_calls"] == 1:
        # First list omits captured VM and returns only owned IP (plus disk/nic that must be skipped)
        items = [
            {"id": f"{rg_id}/providers/Microsoft.Network/publicIPAddresses/{n}-ip", "tags": {"run_id": rid}},
            {"id": f"{rg_id}/providers/Microsoft.Compute/disks/{n}-osdisk", "tags": {"run_id": rid}},
            {"id": f"{rg_id}/providers/Microsoft.Network/networkInterfaces/{n}-nic", "tags": {"run_id": rid}},
        ]
    else:
        # Post-list returns [] even though captured VM was missing!
        items = []
    print(json.dumps(items)); sys.exit(0)
if args[:2] == ["resource", "show"]:
    sys.exit(0)
if args[:2] == ["resource", "delete"]:
    st["deleted"].append(args[args.index("--ids") + 1])
    state_p.write_text(json.dumps(st)); sys.exit(0)
if args[:2] == ["group", "delete"]:
    sys.stderr.write("BUG_DELETED_RG_WITH_MISSING_VM\\n"); sys.exit(99)
sys.exit(0)
`;
    fs.writeFileSync(path.join(mockBin, "az"), azScript, { mode: 0o755 });
    let failed = false;
    try {
      execFileSync("bash", ["clouds/confidential/tee_witness_azure.sh", kitPath, path.join(tmp, "out.json"), "eastus", "--delete-empty-rg"], {
        cwd: ROOT,
        encoding: "utf8",
        env: { ...process.env, PATH: `${mockBin}:${process.env.PATH}` },
      });
    } catch {
      failed = true;
    }
    assert.equal(failed, true);
    const st = JSON.parse(fs.readFileSync(statePath, "utf8"));
    assert.equal(st.deleted.length, 1, "only independent IP should be deleted, disk/nic skipped");
    assert.ok(st.deleted[0].includes("/publicIPAddresses/"));
    const azLog = fs.readFileSync(logPath, "utf8");
    assert.ok(!azLog.includes("group delete"), "must NOT invoke az group delete when MISSING_CAPTURED_VM was recorded");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("P19-10: S1-7 public 실록 reference {seq, line_sha256, chain_url} accepted, legacy v5.0.0 receipt_id grandfathered, malformed/mixed refused before key/network", () => {
  const pyCode = `
import copy, io, json, pathlib, sys, contextlib
root = pathlib.Path(${JSON.stringify(ROOT)})
sys.path.insert(0, str(root / "tools"))
import anchor_transparency as AT
import verify_transparency_anchors as VTA

anc = json.loads((root / "public/audit/phase19/transparency-anchors.json").read_text())
sha = anc["payload_sha256"]
line = "ab" * 32

# Public format accepted, still an unverified external reference
pub = copy.deepcopy(anc)
pub["riscon_silrok"] = {"seq": 3123, "line_sha256": line, "chain_url": "https://sillok.risconlabs.com/api/chain", "anchored_payload_sha256": sha}
r = VTA.verify_anchor_bundle(pub)["riscon_silrok"]
assert r["verified"] is False and r["status"] == "unverified_external_reference", r
assert r["seq"] == 3123 and r["line_sha256"] == line and r["chain_url"].startswith("https://") and r["declared_payload_sha256"] == sha
assert "receipt_id" not in r
nourl = copy.deepcopy(pub); del nourl["riscon_silrok"]["chain_url"]
assert VTA.verify_anchor_bundle(nourl)["riscon_silrok"]["chain_url"] == "https://sillok.risconlabs.com/api/chain"

# Legacy sealed v5.0.0 receipt_id format unchanged
leg = VTA.verify_anchor_bundle(anc)["riscon_silrok"]
assert leg["receipt_id"] == anc["riscon_silrok"]["receipt_id"] and "seq" not in leg and leg["verified"] is False

# Refusals: invalid seq, invalid line_sha256, bad chain_url, mixed formats, payload mismatch
bad = []
for s in (0, -1, "1", True, False, 1.0, None):
    bad.append(("seq=" + repr(s), {"seq": s, "line_sha256": line, "anchored_payload_sha256": sha}))
for l in ("AB" * 32, "ab" * 31, "ab" * 32 + "\\n", 123, None):
    bad.append(("line=" + repr(l), {"seq": 1, "line_sha256": l, "anchored_payload_sha256": sha}))
BAD_URLS = ("https://", "https:///api/chain", "http://sillok.risconlabs.com/api/chain", "https://sillok.risconlabs.com/api/chain ",
            " https://sillok.risconlabs.com/api/chain", "https://sillok.risconlabs.com/api /chain", "https://sillok.risconlabs.com/api/chain\\n",
            "https://sillok.risconlabs.com\\t/api/chain", "https://:443/api/chain", "https://sillok.risconlabs.com:99999/api/chain", "", 7, None)
for u in BAD_URLS:
    bad.append(("chain_url=" + repr(u), {"seq": 1, "line_sha256": line, "chain_url": u, "anchored_payload_sha256": sha}))
bad.append(("public extra key", {"seq": 1, "line_sha256": line, "anchored_payload_sha256": sha, "extra": "x"}))
bad.append(("public extra key + url", {"seq": 1, "line_sha256": line, "chain_url": "https://sillok.risconlabs.com/api/chain", "anchored_payload_sha256": sha, "note": "x"}))
bad.append(("legacy chain_url", {"receipt_id": "S-20261126-0567", "chain_url": "https://sillok.risconlabs.com/api/chain", "anchored_payload_sha256": sha}))
bad.append(("legacy extra key", {"receipt_id": "S-20261126-0567", "extra": "x", "anchored_payload_sha256": sha}))
bad.append(("legacy missing payload sha", {"receipt_id": "S-20261126-0567"}))
bad.append(("mixed", {"seq": 1, "line_sha256": line, "receipt_id": "S-20261126-0567", "anchored_payload_sha256": sha}))
bad.append(("mixed line only", {"line_sha256": line, "receipt_id": "S-20261126-0567", "anchored_payload_sha256": sha}))
bad.append(("seq only", {"seq": 1, "anchored_payload_sha256": sha}))
bad.append(("empty", {"anchored_payload_sha256": sha}))
bad.append(("payload mismatch", {"seq": 1, "line_sha256": line, "anchored_payload_sha256": "0" * 64}))
for label, ref in bad:
    # helper AND the full bundle verifier (Rekor + both TSAs verify, so the refusal must come from the 실록 reference)
    try:
        VTA.verify_silrok_reference(copy.deepcopy(ref), sha)
        raise AssertionError("helper accepted " + label)
    except VTA.AnchorVerifyError as exc:
        assert exc.code == "ANCHOR_E_SILROK", (label, exc.code)
    m = copy.deepcopy(anc); m["riscon_silrok"] = copy.deepcopy(ref)
    try:
        VTA.verify_anchor_bundle(m)
        raise AssertionError("verify_anchor_bundle accepted " + label)
    except VTA.AnchorVerifyError as exc:
        assert exc.code == "ANCHOR_E_SILROK", (label, exc.code, str(exc))
assert len(bad) >= 35, len(bad)

# anchor_transparency.py refuses bad --silrok-seq / --silrok-line-sha256 before payload, key or network access
def _boom(*a, **k):
    raise AssertionError("key/network touched before silrok validation")
AT._load_signing_key = AT.submit_rekor_dsse = AT.fetch_rfc3161_tsr = _boom
AT.VTA._strict_json_loads = _boom
for seq_arg, line_arg in (("0", line), ("-1", line), ("abc", line), ("01", line), ("1", "AB" * 32), ("1", "ab" * 31)):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = AT.main(["--payload-json", "/nonexistent/payload.json", "--out", "/nonexistent/out.json", "--signing-key", "/nonexistent/key.json",
                      "--silrok-seq", seq_arg, "--silrok-line-sha256", line_arg])
    assert rc == 2 and "ANCHOR_E_SILROK" in err.getvalue(), (seq_arg, line_arg, rc, err.getvalue())
for url_arg in ("https://", "https:///api/chain", "http://sillok.risconlabs.com/api/chain", "https://sillok.risconlabs.com/api/chain ",
                " https://sillok.risconlabs.com/api/chain", "https://sillok.risconlabs.com/api /chain", ""):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = AT.main(["--payload-json", "/nonexistent/payload.json", "--out", "/nonexistent/out.json", "--signing-key", "/nonexistent/key.json",
                      "--silrok-seq", "1", "--silrok-line-sha256", line, "--silrok-chain-url", url_arg])
    assert rc == 2 and "ANCHOR_E_SILROK" in err.getvalue(), (url_arg, rc, err.getvalue())
assert AT.validate_silrok_args("3123", line, "https://sillok.risconlabs.com/api/chain") == (3123, line, "https://sillok.risconlabs.com/api/chain")
print("P19-10 OK")
`;
  const out = runPy(["-c", pyCode]);
  assert.match(out, /P19-10 OK/);
});
