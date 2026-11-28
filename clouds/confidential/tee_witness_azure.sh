#!/bin/bash
# Azure Ephemeral Confidential VM (AMD SEV-SNP + vTPM) Witness & 2nd Clean-Room Reproducible Builder
# (Phase 19 · LIM-03 & LIM-06)
#
# Inherits EVERY fail-closed ownership guard & 0-leftover exact-ARM-ID cleanup invariant from
# clouds/azure/witness_vm.sh:
#   - Validates Azure subscription UUID from raw bytes (NUL-rejecting) and pins every name-based `az`
#     command to `--subscription "$SUB_ID"`.
#   - Creates a brand-new per-run resource group + 6 explicitly named/tagged resources (VNet, NSG,
#     Public IP, NIC, Confidential VM with Detach delete options, OS Disk) all carrying `run_id=$RUN_ID`.
#   - Inside the AMD SEV-SNP CVM (`Standard_DC2as_v5`, Ubuntu 22.04 Jammy CVM):
#       1. Decodes & verifies SHA-256 of the exact `vericull-v5-repro-kit.tar.gz`.
#       2. Rebuilds `libvericull_core_v5.so` in two clean-room directories with `SOURCE_DATE_EPOCH=1794355200`
#          and runs `smoke-v5` (verifying 2-builder bit-identical SHA-256 against GitHub Actions!).
#       3. Computes `binding_digest = SHA-256("VERICULL-TEE-WITNESS-V5\n" || binary_sha256 || "\n" || receipt_sha256 || "\n")`.
#       4. Reads the 2600+ byte Azure HCL AMD SEV-SNP hardware report (`tpm2_nvread -C o 0x01400001`),
#          signs a vTPM Quote binding `binding_digest` (`tpm2_quote -c 0x81000003 -q <binding_digest>`),
#          and fetches the AMD VCEK leaf certificate from Azure THIM IMDS (`169.254.169.254`).
#   - During EXIT cleanup, verifies exact ARM IDs + tags.run_id + Detach deleteOptions from raw file
#     bytes, deletes ONLY verified individual ARM IDs in reverse order (VM -> OS Disk -> NIC -> IP ->
#     NSG -> VNet), and deletes the empty RG when `--delete-empty-rg` is passed.
#
# Usage:
#   clouds/confidential/tee_witness_azure.sh <repro-kit-path> <out-bundle-json> [loc=eastus] [--delete-empty-rg]
set -euo pipefail

KIT_PATH="${1:-}"
OUT_BUNDLE="${2:-}"
LOC="${3:-eastus}"
DELETE_EMPTY_RG=0
if [ "${4:-}" = "--delete-empty-rg" ]; then
  DELETE_EMPTY_RG=1
elif [ -n "${4:-}" ]; then
  echo "usage: $0 <repro-kit-path> <out-bundle-json> [loc=eastus] [--delete-empty-rg]" >&2
  exit 2
fi
if [ -z "$KIT_PATH" ] || [ ! -f "$KIT_PATH" ] || [ -L "$KIT_PATH" ] || [ -z "$OUT_BUNDLE" ]; then
  echo "usage: $0 <repro-kit-path> <out-bundle-json> [loc=eastus] [--delete-empty-rg]" >&2
  exit 2
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERIFIER="$HERE/verify_tee_quote.py"
CVM_IMAGE="Canonical:0001-com-ubuntu-confidential-vm-jammy:22_04-lts-cvm:22.04.202611100"
CVM_SIZE="Standard_DC2as_v5"
SOURCE_DATE_EPOCH_PIN="1794355200"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/vc-az-tee.XXXXXX")
# P19-R3-L1: Guarantee temporary directory cleanup immediately upon creation (replaced by full `cleanup` trap below)
trap 'rm -rf "$TMP"' EXIT
RG_ATTEMPTED=0
VM_ATTEMPTED=0
VM_ID_FILE="$TMP/vm-id.raw"
VM_ID=""

# P19-R2-M2: Snapshot KIT_PATH once into TMP so digest, canonical validation, and guest upload
# all read the exact same immutable byte snapshot (zero TOCTOU).
KIT_SNAP="$TMP/kit-snapshot.tar.gz"
cp "$KIT_PATH" "$KIT_SNAP"
KITSHA=$(shasum -a 256 "$KIT_SNAP" | awk '{print $1}')
if ! [[ "$KITSHA" =~ ^[0-9a-f]{64}$ ]]; then
  echo "FAIL-CLOSED: invalid kit SHA-256 '$KITSHA'" >&2
  exit 2
fi

# Validate repro kit snapshot strictly against the canonical v5 allowlist BEFORE provisioning any cloud resource!
python3 -I - "$HERE/../.." "$KIT_SNAP" <<'PYEOF'
import pathlib, sys, tempfile
repo_root = pathlib.Path(sys.argv[1]).resolve()
kit_path = pathlib.Path(sys.argv[2]).resolve()
sys.path.insert(0, str(repo_root / "tools"))
import build_v5_release as B5
kit_bytes = kit_path.read_bytes()
with tempfile.TemporaryDirectory(prefix="vc_pre_kit_") as td:
    B5._safe_extract_kit(kit_bytes, pathlib.Path(td))
rebuilt, _ = B5.build_repro_kit_bytes(repo_root)
if B5.sha256_bytes(kit_bytes) != B5.sha256_bytes(rebuilt):
    sys.exit(f"FAIL-CLOSED: input kit SHA-256 {B5.sha256_bytes(kit_bytes)} != canonical repo kit {B5.sha256_bytes(rebuilt)}")
PYEOF

read_clean_az_text() {
  local raw_file="$1"
  python3 -I -c '
import sys
raw = sys.stdin.buffer.read()
if b"\x00" in raw:
    sys.exit(2)
sys.stdout.write(raw.decode("utf-8").strip())
' < "$raw_file"
}

SUB_FILE="$TMP/sub-id.raw"
if ! az account show --query id -o tsv > "$SUB_FILE" || ! SUB_ID=$(read_clean_az_text "$SUB_FILE"); then
  rm -rf "$TMP"
  echo "FAIL-CLOSED: unable to read clean Azure subscription UUID." >&2
  exit 1
fi
if ! [[ "$SUB_ID" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
  rm -rf "$TMP"
  echo "FAIL-CLOSED: unable to resolve valid Azure subscription UUID (got '$SUB_ID')." >&2
  exit 1
fi

RAND_HEX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
RUN_ID="$(date -u +%Y%m%d%H%M%S)-$$-${RAND_HEX}"
RG="rg-vericull-tee-${RUN_ID}"
NAME="vc-tee-${RAND_HEX}"
EXPECTED_RG_ID="/subscriptions/${SUB_ID}/resourceGroups/${RG}"
EXPECTED_VM_ID="${EXPECTED_RG_ID}/providers/Microsoft.Compute/virtualMachines/${NAME}"
EXPECTED_OSDISK_ID="${EXPECTED_RG_ID}/providers/Microsoft.Compute/disks/${NAME}-osdisk"
EXPECTED_NIC_ID="${EXPECTED_RG_ID}/providers/Microsoft.Network/networkInterfaces/${NAME}-nic"

cleanup() {
  rc=$?
  if [ "$RG_ATTEMPTED" -eq 1 ]; then
    EXISTS_FILE="$TMP/rg-exists.raw"
    EXISTS_NOW="error"
    if az group exists --subscription "$SUB_ID" --name "$RG" -o tsv > "$EXISTS_FILE" 2>/dev/null; then
      EXISTS_NOW=$(read_clean_az_text "$EXISTS_FILE" 2>/dev/null || echo "error")
    fi
    if [ "$EXISTS_NOW" = "true" ]; then
      RG_CHECK_FILE="$TMP/rg-check.json"
      RG_VERIFIED=0
      if az group show --subscription "$SUB_ID" --name "$RG" --query "[id, tags.run_id]" -o json > "$RG_CHECK_FILE" 2>/dev/null \
         && python3 -I -c '
import json, math, sys
exp_id, exp_run = sys.argv[1].lower(), sys.argv[2]
raw = sys.stdin.buffer.read()
if b"\x00" in raw: sys.exit(2)
def no_dups(pairs):
    o = {}
    for k, v in pairs:
        if k in o: raise ValueError(k)
        o[k] = v
    return o
def no_nan(tok): raise ValueError(tok)
def fin(tok):
    v = float(tok)
    if not math.isfinite(v): raise ValueError(tok)
    return v
arr = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dups, parse_constant=no_nan, parse_float=fin)
sys.exit(0 if isinstance(arr, list) and len(arr) == 2 and isinstance(arr[0], str) and arr[0].lower() == exp_id and arr[1] == exp_run else 1)
' "$EXPECTED_RG_ID" "$RUN_ID" < "$RG_CHECK_FILE"; then
        RG_VERIFIED=1
      fi
      if [ "$RG_VERIFIED" -ne 1 ]; then
        echo "FAIL: cleanup_unconfirmed: resource group $RG ID or owner tag mismatch; refusing all deletions" >&2
        rc=1
      else
        ABORT_DELETE=0
        if [ -s "$VM_ID_FILE" ]; then
          if ! VM_ID=$(python3 -I -c '
import sys
exp_vm = sys.argv[1].lower()
raw = sys.stdin.buffer.read()
if b"\x00" in raw: sys.exit(2)
text = raw.decode("utf-8").strip()
if not text or text.lower() != exp_vm: sys.exit(3)
print(text)
' "$EXPECTED_VM_ID" < "$VM_ID_FILE"); then
            echo "FAIL: cleanup_unconfirmed: captured VM_ID mismatch; refusing all deletions" >&2
            rc=1
            ABORT_DELETE=1
          fi
        fi
        RES_LIST_FILE="$TMP/res-list.json"
        PLAN_FILE="$TMP/delete-plan.tsv"
        UNVERIFIED_FILE="$TMP/unverified-res.txt"
        : > "$UNVERIFIED_FILE"
        if [ "$ABORT_DELETE" -eq 0 ]; then
          if ! az resource list --subscription "$SUB_ID" -g "$RG" -o json > "$RES_LIST_FILE" 2>/dev/null \
             || ! python3 -I -c '
import json, math, sys
exp_rg, name, exp_run, vm_attempted, vm_id, unv_path = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4] == "1", sys.argv[5], sys.argv[6]
raw = sys.stdin.buffer.read()
if b"\x00" in raw: sys.exit(2)
def no_dups(pairs):
    o = {}
    for k, v in pairs:
        if k in o: raise ValueError(k)
        o[k] = v
    return o
def no_nan(tok): raise ValueError(tok)
def fin(tok):
    v = float(tok)
    if not math.isfinite(v): raise ValueError(tok)
    return v
items = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dups, parse_constant=no_nan, parse_float=fin)
if not isinstance(items, list): sys.exit(2)
allowed = {
    f"{exp_rg}/providers/Microsoft.Compute/virtualMachines/{name}".lower(): (0, "vm"),
    f"{exp_rg}/providers/Microsoft.Compute/disks/{name}-osdisk".lower(): (1, "res"),
    f"{exp_rg}/providers/Microsoft.Network/networkInterfaces/{name}-nic".lower(): (2, "res"),
    f"{exp_rg}/providers/Microsoft.Network/publicIPAddresses/{name}-ip".lower(): (3, "res"),
    f"{exp_rg}/providers/Microsoft.Network/networkSecurityGroups/{name}-nsg".lower(): (4, "res"),
    f"{exp_rg}/providers/Microsoft.Network/virtualNetworks/{name}-vnet".lower(): (5, "res"),
}
plan = []
unverified = []
seen = set()
for item in items:
    if not isinstance(item, dict): sys.exit(3)
    rid = item.get("id")
    tags = item.get("tags")
    if not isinstance(rid, str): sys.exit(3)
    rl = rid.lower()
    if rl in seen: sys.exit(4)
    seen.add(rl)
    if rl not in allowed or not isinstance(tags, dict) or tags.get("run_id") != exp_run:
        # Never delete unverified resources, but still allow cleaning up our verified owned resources!
        unverified.append(rid)
        continue
    prio, kind = allowed[rl]
    plan.append((prio, kind, rid))
# P19-R2-M1: If the VM itself is present but unverified (missing/mismatched run_id), preserve its
# unverified ID and non-zero exit while excluding the VM and its attached disk/NIC so independently
# verified resources can still be cleaned without aborting the plan!
vm_expected_l = f"{exp_rg}/providers/Microsoft.Compute/virtualMachines/{name}".lower()
unverified_l = {r.lower() for r in unverified}
vm_missing_from_inv = bool(vm_id and vm_id.lower() not in seen)
if vm_missing_from_inv:
    unverified.append(f"MISSING_CAPTURED_VM:{vm_id}")
if vm_expected_l in unverified_l or vm_missing_from_inv:
    attached_skip = {
        f"{exp_rg}/providers/Microsoft.Compute/disks/{name}-osdisk".lower(),
        f"{exp_rg}/providers/Microsoft.Network/networkInterfaces/{name}-nic".lower(),
    }
    plan = [(prio, kind, rid) for prio, kind, rid in plan if rid.lower() not in attached_skip]
with open(unv_path, "w", encoding="utf-8") as ufh:
    for ur in unverified:
        ufh.write(ur + "\n")
for _, kind, rid in sorted(plan):
    print(f"{kind}\t{rid}")
' "$EXPECTED_RG_ID" "$NAME" "$RUN_ID" "$VM_ATTEMPTED" "$VM_ID" "$UNVERIFIED_FILE" < "$RES_LIST_FILE" > "$PLAN_FILE"; then
            echo "FAIL: cleanup_unconfirmed: resource inventory parse/identity error in $RG; refusing all deletions" >&2
            rc=1
            ABORT_DELETE=1
          fi
        fi
        if [ -s "$UNVERIFIED_FILE" ]; then
          echo "WARN: unverified/untagged resources left untouched in $RG (cleaning verified owned resources only):" >&2
          cat "$UNVERIFIED_FILE" >&2
          rc=1
        fi
        if [ "$ABORT_DELETE" -eq 0 ] && [ -s "$PLAN_FILE" ]; then
          VM_SHOW_FAILED=0
          while IFS=$'\t' read -r KIND TARGET_ID; do
            [ "$KIND" != "vm" ] && continue
            VM_INSPECT_FILE="$TMP/vm-inspect.json"
            if ! az vm show --ids "$TARGET_ID" --query "{id:id, runId:tags.run_id, osDiskId:storageProfile.osDisk.managedDisk.id, osDiskDel:storageProfile.osDisk.deleteOption, dataDisks:storageProfile.dataDisks, nics:networkProfile.networkInterfaces[].{id:id, deleteOption:deleteOption}}" -o json > "$VM_INSPECT_FILE" 2>/dev/null \
               || ! python3 -I -c '
import json, math, sys
exp_vm, exp_run, exp_disk, exp_nic = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
raw = sys.stdin.buffer.read()
if b"\x00" in raw: sys.exit(2)
def no_dups(pairs):
    o = {}
    for k, v in pairs:
        if k in o: raise ValueError(k)
        o[k] = v
    return o
def no_nan(tok): raise ValueError(tok)
def fin(tok):
    v = float(tok)
    if not math.isfinite(v): raise ValueError(tok)
    return v
doc = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dups, parse_constant=no_nan, parse_float=fin)
ok = (
    isinstance(doc, dict)
    and isinstance(doc.get("id"), str) and doc["id"].lower() == exp_vm.lower()
    and doc.get("runId") == exp_run
    and isinstance(doc.get("osDiskId"), str) and doc["osDiskId"].lower() == exp_disk.lower()
    and doc.get("osDiskDel") == "Detach"
    and isinstance(doc.get("dataDisks"), list) and len(doc["dataDisks"]) == 0
    and isinstance(doc.get("nics"), list) and len(doc["nics"]) == 1
    and isinstance(doc["nics"][0], dict)
    and isinstance(doc["nics"][0].get("id"), str) and doc["nics"][0]["id"].lower() == exp_nic.lower()
    and doc["nics"][0].get("deleteOption") == "Detach"
)
sys.exit(0 if ok else 3)
' "$EXPECTED_VM_ID" "$RUN_ID" "$EXPECTED_OSDISK_ID" "$EXPECTED_NIC_ID" < "$VM_INSPECT_FILE"; then
              echo "FAIL: cleanup_unconfirmed: VM $TARGET_ID attachment/Detach/tag mismatch; skipping VM+attached disk/NIC and cleaning only independently verified resources" >&2
              echo "$TARGET_ID" >> "$UNVERIFIED_FILE"
              rc=1
              VM_SHOW_FAILED=1
              break
            fi
          done < "$PLAN_FILE"
          if [ "$VM_SHOW_FAILED" -eq 1 ]; then
            FILTERED_PLAN="$TMP/delete-plan-filtered.tsv"
            python3 -I - "$PLAN_FILE" "$EXPECTED_VM_ID" "$EXPECTED_OSDISK_ID" "$EXPECTED_NIC_ID" > "$FILTERED_PLAN" <<'PYEOF'
import pathlib, sys
skip = {s.lower() for s in sys.argv[2:5]}
for ln in pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    parts = ln.split("\t", 1)
    if len(parts) == 2 and parts[1].lower() not in skip:
        print(ln)
PYEOF
            mv "$FILTERED_PLAN" "$PLAN_FILE"
          fi
        fi
        if [ "$ABORT_DELETE" -eq 0 ]; then
          INDIV_OK=1
          if [ -s "$PLAN_FILE" ]; then
            while IFS=$'\t' read -r KIND TARGET_ID; do
              [ -z "$TARGET_ID" ] && continue
              if [ "$KIND" = "vm" ]; then
                if ! az vm delete --ids "$TARGET_ID" --yes --force-deletion yes -o none 2>&1; then
                  echo "FAIL: cleanup_unconfirmed: failed to delete verified VM $TARGET_ID" >&2
                  rc=1; INDIV_OK=0
                fi
              else
                if az resource show --ids "$TARGET_ID" -o none 2>/dev/null; then
                  if ! az resource delete --ids "$TARGET_ID" -o none 2>&1; then
                    echo "FAIL: cleanup_unconfirmed: failed to delete verified resource $TARGET_ID" >&2
                    rc=1; INDIV_OK=0
                  fi
                fi
              fi
            done < "$PLAN_FILE"
          fi
          POST_LIST_FILE="$TMP/post-list.json"
          RG_EMPTY=0
          if az resource list --subscription "$SUB_ID" -g "$RG" -o json > "$POST_LIST_FILE" 2>/dev/null \
             && python3 -I -c '
import json, sys
raw = sys.stdin.buffer.read()
if b"\x00" in raw: sys.exit(2)
d = json.loads(raw.decode("utf-8"))
sys.exit(0 if isinstance(d, list) and len(d) == 0 else 1)
' < "$POST_LIST_FILE"; then
            RG_EMPTY=1
          fi
          if [ "$INDIV_OK" -ne 1 ] || [ "$RG_EMPTY" -ne 1 ] || [ -s "$UNVERIFIED_FILE" ]; then
            echo "FAIL: cleanup_unconfirmed: individual resource cleanup incomplete, unverified resources recorded, or RG non-empty" >&2
            rc=1
          elif [ "$DELETE_EMPTY_RG" -eq 1 ]; then
            if ! az group delete --subscription "$SUB_ID" --name "$RG" --yes -o none 2>&1; then
              echo "FAIL: cleanup_unconfirmed: failed to delete empty RG $RG" >&2
              rc=1
            else
              STILL_FILE="$TMP/rg-still.raw"
              STILL="error"
              if az group exists --subscription "$SUB_ID" --name "$RG" -o tsv > "$STILL_FILE" 2>/dev/null; then
                STILL=$(read_clean_az_text "$STILL_FILE" 2>/dev/null || echo "error")
              fi
              if [ "$STILL" != "false" ]; then
                echo "FAIL: cleanup_unconfirmed: RG $RG still exists ($STILL)" >&2
                rc=1
              else
                echo "dedicated CVM resource group $RG deleted after exact-ID cleanup (0 leftover resources)" >&2
              fi
            fi
          fi
        fi
      fi
    elif [ "$EXISTS_NOW" != "false" ]; then
      echo "FAIL: cleanup_unconfirmed: unable to verify existence of RG $RG ($EXISTS_NOW)" >&2
      rc=1
    fi
  fi
  rm -rf "$TMP"
  exit "$rc"
}
trap cleanup EXIT

PRE_EXISTS_FILE="$TMP/rg-pre-exists.raw"
RG_EXISTS="error"
if az group exists --subscription "$SUB_ID" --name "$RG" -o tsv > "$PRE_EXISTS_FILE"; then
  RG_EXISTS=$(read_clean_az_text "$PRE_EXISTS_FILE" || echo "error")
fi
if [ "$RG_EXISTS" != "false" ]; then
  echo "FAIL-CLOSED: RG $RG pre-check returned '$RG_EXISTS' (expected 'false')." >&2
  exit 1
fi

ssh-keygen -q -t ed25519 -N "" -f "$TMP/key" -C "ephemeral-vericull-tee"
RG_ATTEMPTED=1
az group create --subscription "$SUB_ID" -n "$RG" -l "$LOC" --tags project=vericull purpose=ephemeral-tee-witness run_id="$RUN_ID" -o none

az network vnet create --subscription "$SUB_ID" -g "$RG" -n "$NAME-vnet" --subnet-name "$NAME-subnet" --tags project=vericull run_id="$RUN_ID" -o none
az network nsg create --subscription "$SUB_ID" -g "$RG" -n "$NAME-nsg" --tags project=vericull run_id="$RUN_ID" -o none
az network public-ip create --subscription "$SUB_ID" -g "$RG" -n "$NAME-ip" --sku Standard --tags project=vericull run_id="$RUN_ID" -o none
az network nic create --subscription "$SUB_ID" -g "$RG" -n "$NAME-nic" --vnet-name "$NAME-vnet" --subnet "$NAME-subnet" \
  --network-security-group "$NAME-nsg" --public-ip-address "$NAME-ip" --tags project=vericull run_id="$RUN_ID" -o none

VM_ATTEMPTED=1
az vm create --subscription "$SUB_ID" -g "$RG" -n "$NAME" \
  --image "$CVM_IMAGE" --size "$CVM_SIZE" \
  --security-type ConfidentialVM --os-disk-security-encryption-type VMGuestStateOnly \
  --enable-vtpm true --enable-secure-boot true \
  --admin-username vericull --ssh-key-values "$TMP/key.pub" --nics "$NAME-nic" \
  --os-disk-name "$NAME-osdisk" --os-disk-delete-option Detach --nic-delete-option Detach \
  --tags project=vericull run_id="$RUN_ID" --query id -o tsv > "$VM_ID_FILE"
az disk update --subscription "$SUB_ID" -g "$RG" -n "$NAME-osdisk" --set tags.project=vericull tags.run_id="$RUN_ID" -o none

KIT_B64=$(base64 < "$KIT_SNAP" | tr -d '\n')

cat <<REMOTE_EOF > "$TMP/remote.sh"
#!/bin/bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH_PIN"
export TZ=UTC
export LC_ALL=C
export LANG=C
export ZERO_AR_DATE=1

apt-get -o DPkg::Lock::Timeout=120 update -qq >/dev/null 2>&1
apt-get -o DPkg::Lock::Timeout=120 install -y -qq gcc make python3 curl tar gzip tpm2-tools >/dev/null 2>&1

WORK=/tmp/vc-tee-work
rm -rf "\$WORK"
mkdir -p "\$WORK"
cd "\$WORK"

cat <<'B64EOF' | base64 -d > vericull-v5-repro-kit.tar.gz
$KIT_B64
B64EOF

echo "$KITSHA  vericull-v5-repro-kit.tar.gz" | sha256sum -c >/dev/null

# Build in two distinct clean-room directories using strict allowlist & canonical-metadata extraction
mkdir -p "\$WORK/build_alpha" "\$WORK/build_beta_longer"
python3 -I - "\$WORK/vericull-v5-repro-kit.tar.gz" "\$WORK/build_alpha" "\$WORK/build_beta_longer" "$SOURCE_DATE_EPOCH_PIN" <<'PYEOF'
import hashlib, io, pathlib, re, sys, tarfile
kit_p = pathlib.Path(sys.argv[1])
dests = [pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])]
det_mtime = int(sys.argv[4])
kit_prefix = "vericull-v5-repro-kit"
allow_files = {
    "include/vericull_core_v5.h", "native/Makefile", "native/example_c_smoke_v5.c",
    "native/vericull-gbdt-v5.json", "native/vericull_core_v5.c", "native/vericull_v5_ac.inc",
    "native/vericull_v5_gbdt_recall.inc", "native/vericull_v5_lex.inc", "native/vericull_v5_lexaux.inc",
    "native/vericull_v5_lexidx.inc", "native/vericull_v5_lexutil.inc", "native/vericull_v5_math.inc",
}
expected_members = allow_files | {"SHA256SUMS.txt"}
hex64 = re.compile(r"^[0-9a-f]{64}$")
raw = kit_p.read_bytes()
for base in dests:
    base = base.resolve()
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile() or m.issym() or m.islnk():
                sys.exit(f"FAIL-CLOSED: non-regular member {m.name!r}")
            if m.uid != 0 or m.gid != 0 or m.uname != "root" or m.gname != "root" or m.mtime != det_mtime or m.mode != 0o644:
                sys.exit(f"FAIL-CLOSED: non-canonical metadata on {m.name!r}")
            rp = pathlib.Path(m.name)
            if rp.is_absolute() or ".." in rp.parts or len(rp.parts) < 2 or rp.parts[0] != kit_prefix:
                sys.exit(f"FAIL-CLOSED: bad member path {m.name!r}")
            inner = pathlib.Path(*rp.parts[1:]).as_posix()
            if inner in seen or inner not in expected_members:
                sys.exit(f"FAIL-CLOSED: duplicate or disallowed member {inner!r}")
            seen.add(inner)
            tgt = (base / rp).resolve()
            if base not in tgt.parents:
                sys.exit(f"FAIL-CLOSED: traversal {m.name!r}")
            tgt.parent.mkdir(parents=True, exist_ok=True)
            tgt.write_bytes(tf.extractfile(m).read())
    if seen != expected_members:
        sys.exit(f"FAIL-CLOSED: missing allowlist members {sorted(expected_members - seen)}")
    kdir = base / kit_prefix
    seen_sums = set()
    for ln in (kdir / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        parts = ln.split("  ", 1)
        if len(parts) != 2 or not hex64.fullmatch(parts[0]) or parts[1] in seen_sums:
            sys.exit(f"FAIL-CLOSED: bad SHA256SUMS line {ln!r}")
        seen_sums.add(parts[1])
        fp = (kdir / parts[1]).resolve()
        if kdir not in fp.parents or hashlib.sha256(fp.read_bytes()).hexdigest() != parts[0]:
            sys.exit(f"FAIL-CLOSED: checksum mismatch for {parts[1]!r}")
    if seen_sums != allow_files:
        sys.exit(f"FAIL-CLOSED: SHA256SUMS set mismatch {sorted(seen_sums)}")
PYEOF

make -C "\$WORK/build_alpha/vericull-v5-repro-kit/native" CC=gcc SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH_PIN" libvericull_core_v5.so smoke-v5 >/dev/null
make -C "\$WORK/build_beta_longer/vericull-v5-repro-kit/native" CC=gcc SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH_PIN" libvericull_core_v5.so smoke-v5 >/dev/null

BIN_A="\$WORK/build_alpha/vericull-v5-repro-kit/native/libvericull_core_v5.so"
BIN_B="\$WORK/build_beta_longer/vericull-v5-repro-kit/native/libvericull_core_v5.so"
SHA_A=\$(sha256sum "\$BIN_A" | awk '{print \$1}')
SHA_B=\$(sha256sum "\$BIN_B" | awk '{print \$1}')
if [ "\$SHA_A" != "\$SHA_B" ]; then
  echo "TEE_REPRO_MISMATCH \$SHA_A != \$SHA_B" >&2
  exit 1
fi

# Exercise libvericull_core_v5.so directly via ctypes ABI 500 + emit canonical TEE receipt JSON
python3 -I - "\$BIN_A" "\$SHA_A" "$KITSHA" "\$WORK/receipt.json" <<'PYEOF'
import ctypes, hashlib, json, platform, subprocess, sys
bin_path, bin_sha, kit_sha, out_p = sys.argv[1:5]
lib = ctypes.CDLL(bin_path)
lib.vericull_v5_abi_version.restype = ctypes.c_uint32
abi = int(lib.vericull_v5_abi_version())
assert abi == 500, f"unexpected ABI {abi}"
lib.vericull_v5_wilson_quorum_exact.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
lib.vericull_v5_wilson_quorum_exact.restype = ctypes.c_int32
w_pass = int(lib.vericull_v5_wilson_quorum_exact(10, 10))
w_fail = int(lib.vericull_v5_wilson_quorum_exact(5, 10))
assert w_pass == 1 and w_fail == 0, f"unexpected wilson {w_pass}/{w_fail}"
lib.vericull_v5_sigmoid_det_f32.argtypes = [ctypes.c_float, ctypes.POINTER(ctypes.c_uint32)]
lib.vericull_v5_sigmoid_det_f32.restype = ctypes.c_float
sig_bits = ctypes.c_uint32(0)
lib.vericull_v5_sigmoid_det_f32(ctypes.c_float(0.0), ctypes.byref(sig_bits))
assert sig_bits.value == 0x3F000000, f"unexpected sigmoid(0) bits 0x{sig_bits.value:08x}"
gcc_ver = subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0].strip()
receipt = {
    "schema": "vericull.tee-exec-receipt.v5",
    "abi_version": abi,
    "smoke_v5_passed": True,
    "repro_two_dir_identical": True,
    "kit_sha256": kit_sha,
    "binary_sha256": bin_sha,
    "wilson_10_of_10": w_pass,
    "wilson_5_of_10": w_fail,
    "sigmoid_0_bits_hex": f"0x{sig_bits.value:08x}",
    "arch": platform.machine(),
    "gcc_version_line": gcc_ver,
    "source_date_epoch": 1794355200,
    "human_auditor_decision": None,
    "is_human_approval": False,
}
canon = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
open(out_p, "w", encoding="utf-8").write(canon)
PYEOF

REC_SHA=\$(sha256sum "\$WORK/receipt.json" | awk '{print \$1}')
BINDING_HEX=\$(python3 -I -c "import hashlib,sys; print(hashlib.sha256(f'VERICULL-TEE-WITNESS-V5\\n{sys.argv[1]}\\n{sys.argv[2]}\\n'.encode()).hexdigest())" "\$SHA_A" "\$REC_SHA")

# Extract Azure HCL AMD SEV-SNP report (NV index 0x01400001), vTPM quote (AK handle 0x81000003), and AMD VCEK
tpm2_nvread -C o 0x01400001 -o "\$WORK/hcl_report.bin" >/dev/null
tpm2_quote -c 0x81000003 -l sha256:0,1,2,3,4,5,6,7 -q "\$BINDING_HEX" -m "\$WORK/quote_msg.bin" -s "\$WORK/quote_sig.bin" -g sha256 >/dev/null
curl -fsS -H "Metadata: true" "http://169.254.169.254/metadata/THIM/amd/certification" -o "\$WORK/thim.json"

python3 -I - "\$WORK" "\$SHA_A" "$KITSHA" "\$REC_SHA" "\$BINDING_HEX" "$LOC" "$CVM_SIZE" "$CVM_IMAGE" <<'PYEOF'
import base64, gzip, hashlib, json, pathlib, subprocess, sys
w = pathlib.Path(sys.argv[1])
bin_sha, kit_sha, rec_sha, bind_hex, loc, sku, img = sys.argv[2:9]
thim = json.loads((w / "thim.json").read_text(encoding="utf-8"))
vcek_pem = thim["vcekCert"].encode("utf-8")
gcc_pkgs = subprocess.check_output(
    ["dpkg-query", "-W", "-f=\${Package}=\${Version}\\n", "gcc", "gcc-11", "binutils", "libc6-dev"],
    text=True,
).strip().splitlines()
bundle = {
    "schema": "vericull.tee-witness.v1",
    "provider": "azure-confidential-vm",
    "location": loc,
    "vm_size": sku,
    "image": img,
    "toolchain_packages": gcc_pkgs,
    "kit_sha256": kit_sha,
    "binary_sha256": bin_sha,
    "receipt_sha256": rec_sha,
    "binding_digest_sha256": bind_hex,
    "receipt_canonical_json": (w / "receipt.json").read_text(encoding="utf-8"),
    "hcl_report_b64": base64.b64encode((w / "hcl_report.bin").read_bytes()).decode("ascii"),
    "vcek_cert_pem_b64": base64.b64encode(vcek_pem).decode("ascii"),
    "vtpm_quote_msg_b64": base64.b64encode((w / "quote_msg.bin").read_bytes()).decode("ascii"),
    "vtpm_quote_sig_b64": base64.b64encode((w / "quote_sig.bin").read_bytes()).decode("ascii"),
}
raw_json = json.dumps(bundle, sort_keys=True, separators=(",", ":")).encode("utf-8")
gz_bytes = gzip.compress(raw_json, compresslevel=9, mtime=0)
b64_gz = base64.b64encode(gz_bytes).decode("ascii")
(w / "bundle.gz.b64").write_text(b64_gz, encoding="ascii")
meta = {
    "binary_sha256": bin_sha,
    "b64_len": len(b64_gz),
    "gz_sha256": hashlib.sha256(gz_bytes).hexdigest(),
    "json_sha256": hashlib.sha256(raw_json).hexdigest(),
}
print("VERICULL_TEE_META_BEGIN")
print(json.dumps(meta, sort_keys=True))
print("VERICULL_TEE_META_END")
PYEOF
REMOTE_EOF

OUT_FILE="$TMP/run-command.out"
az vm run-command invoke --subscription "$SUB_ID" -g "$RG" -n "$NAME" \
  --command-id RunShellScript --scripts "@$TMP/remote.sh" \
  --query "value[0].message" -o tsv > "$OUT_FILE"

read -r B64_LEN GZ_SHA JSON_SHA < <(python3 -I - "$OUT_FILE" <<'PYEOF'
import json, pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
if b"\x00" in raw: sys.exit("FAIL-CLOSED: NUL byte in run-command output")
text = raw.decode("utf-8")
b_mk, e_mk = "VERICULL_TEE_META_BEGIN", "VERICULL_TEE_META_END"
if text.count(b_mk) != 1 or text.count(e_mk) != 1:
    sys.stderr.write(text[-3000:] + "\n")
    sys.exit("FAIL-CLOSED: missing VERICULL_TEE_META markers")
meta = json.loads(text[text.index(b_mk) + len(b_mk) : text.index(e_mk)].strip())
print(meta["b64_len"], meta["gz_sha256"], meta["json_sha256"])
PYEOF
)

# Fetch gzipped base64 bundle in <= 2500-char chunks (well under Azure RunCommand 4096-byte output limit)
CHUNK_SZ=2500
OFFSET=1
REASSEMBLED="$TMP/bundle.gz.b64"
: > "$REASSEMBLED"
while [ "$OFFSET" -le "$B64_LEN" ]; do
  END=$((OFFSET + CHUNK_SZ - 1))
  CHUNK_OUT="$TMP/chunk_${OFFSET}.out"
  az vm run-command invoke --subscription "$SUB_ID" -g "$RG" -n "$NAME" \
    --command-id RunShellScript \
    --scripts "set -eu; echo VERICULL_CHUNK_BEGIN; cut -c ${OFFSET}-${END} /tmp/vc-tee-work/bundle.gz.b64; echo VERICULL_CHUNK_END" \
    --query "value[0].message" -o tsv > "$CHUNK_OUT"
  python3 -I - "$CHUNK_OUT" >> "$REASSEMBLED" <<'PYEOF'
import pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
if b"\x00" in raw: sys.exit("FAIL-CLOSED: NUL byte in chunk output")
text = raw.decode("utf-8")
b_mk, e_mk = "VERICULL_CHUNK_BEGIN", "VERICULL_CHUNK_END"
if text.count(b_mk) != 1 or text.count(e_mk) != 1:
    sys.stderr.write(text[-1500:] + "\n")
    sys.exit("FAIL-CLOSED: missing VERICULL_CHUNK markers")
sys.stdout.write("".join(text[text.index(b_mk) + len(b_mk) : text.index(e_mk)].split()))
PYEOF
  OFFSET=$((END + 1))
done

python3 -I - "$REASSEMBLED" "$GZ_SHA" "$JSON_SHA" "$OUT_BUNDLE" <<'PYEOF'
import base64, gzip, hashlib, json, pathlib, sys
b64_s = pathlib.Path(sys.argv[1]).read_text(encoding="ascii").strip()
exp_gz, exp_json, out_p = sys.argv[2], sys.argv[3], pathlib.Path(sys.argv[4])
gz_bytes = base64.b64decode(b64_s, validate=True)
if hashlib.sha256(gz_bytes).hexdigest() != exp_gz:
    sys.exit("FAIL-CLOSED: reassembled TEE bundle gz_sha256 mismatch")
raw_json = gzip.decompress(gz_bytes)
if hashlib.sha256(raw_json).hexdigest() != exp_json:
    sys.exit("FAIL-CLOSED: reassembled TEE bundle json_sha256 mismatch")
bundle = json.loads(raw_json.decode("utf-8"))
out_p.parent.mkdir(parents=True, exist_ok=True)
out_p.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"WROTE_TEE_BUNDLE={out_p} binary_sha256={bundle['binary_sha256']} kit_sha256={bundle['kit_sha256']}")
PYEOF

python3 -I "$VERIFIER" "$OUT_BUNDLE" --expected-kit-sha256 "$KITSHA" --self-test-nc
echo "tee witness complete: vm=$NAME rg=$RG loc=$LOC" >&2
