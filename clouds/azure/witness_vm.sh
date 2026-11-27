#!/bin/bash
# Azure ephemeral batch witness (Phase 4 v2, exact ARM ID + Detach + subscription-pinned + file-streamed ownership guard R7-M1..R9-M1):
# Creates a brand-new per-run resource group and 6 explicitly named/tagged resources (VNet, NSG,
# Public IP, NIC, VM with Detach delete options, OS Disk) all pinned to the validated subscription
# UUID and carrying run_id=$RUN_ID. During EXIT cleanup:
#   1. Pins every name-based `az` call to `--subscription "$SUB_ID"` and writes EVERY control-plane
#      JSON response directly to a temp file read as raw bytes by Python (never via bash `$(...)`
#      substitution, so raw NUL `0x00` bytes are never silently stripped before validation).
#   2. Verifies RG ARM ID + tags.run_id, known VM_ID exact ARM ID, and EVERY resource in
#      `az resource list --subscription "$SUB_ID" -g "$RG"` against exact 6 expected ARM IDs +
#      tags.run_id == $RUN_ID (rejecting duplicate keys, non-finite constants/floats, and raw NUL).
#   3. Before any deletion, inspects live VM attachments via `az vm show --ids` (streamed to file)
#      and requires exact VM ID, tags.run_id == $RUN_ID, exact OS disk ID with deleteOption == "Detach",
#      empty dataDisks == [], and single expected NIC ID with deleteOption == "Detach".
#   4. Deletes ONLY verified individual ARM IDs in reverse dependency order (VM -> OS Disk -> NIC ->
#      Public IP -> NSG -> VNet); aborts ALL deletions with `cleanup_unconfirmed` on any mismatch.
#   5. Withholds bulk `az group delete` by default; pass `--delete-empty-rg` ONLY on a dedicated
#      single-writer subscription after re-verifying empty RG JSON from raw file bytes.
#
# Usage: clouds/azure/witness_vm.sh <kit-sha256> <sdk-sha256> [loc=koreacentral] [--delete-empty-rg]
set -euo pipefail
KITSHA="${1:-}"
SDKSHA="${2:-}"
LOC="${3:-koreacentral}"
DELETE_EMPTY_RG=0
if [ "${4:-}" = "--delete-empty-rg" ]; then
  DELETE_EMPTY_RG=1
elif [ -n "${4:-}" ]; then
  echo "usage: $0 <kit-sha256 (64 hex)> <sdk-sha256 (64 hex)> [loc=koreacentral] [--delete-empty-rg]" >&2
  exit 2
fi
if ! [[ "$KITSHA" =~ ^[0-9a-f]{64}$ ]] || ! [[ "$SDKSHA" =~ ^[0-9a-f]{64}$ ]]; then
  echo "usage: $0 <kit-sha256 (64 hex)> <sdk-sha256 (64 hex)> [loc=koreacentral] [--delete-empty-rg]" >&2
  exit 2
fi
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PARSER="$HERE/../parse_witness_frame.py"
KIT_URL="https://vericull.risconlabs.com/releases/vericull-witness-kit-v4.tar.gz"

TMP=$(mktemp -d "${TMPDIR:-/tmp}/vc-az.XXXXXX")
RG_ATTEMPTED=0
VM_ATTEMPTED=0
VM_ID_FILE="$TMP/vm-id.raw"
VM_ID=""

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
RG="rg-vericull-w-${RUN_ID}"
NAME="vc-w-${RAND_HEX}"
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
      # R7-M1 / R8-M2 / R9-M1: Stream RG metadata directly to a file so raw NUL bytes are never stripped.
      RG_CHECK_FILE="$TMP/rg-check.json"
      RG_VERIFIED=0
      if az group show --subscription "$SUB_ID" --name "$RG" --query "[id, tags.run_id]" -o json > "$RG_CHECK_FILE" 2>/dev/null \
         && python3 -I -c '
import json, math, sys
exp_id, exp_run = sys.argv[1].lower(), sys.argv[2]
raw = sys.stdin.buffer.read()
if b"\x00" in raw:
    sys.stderr.write("az group show output contains forbidden NUL byte\n")
    sys.exit(2)
def no_dups(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate key {k!r}")
        obj[k] = v
    return obj
def no_nan(tok):
    raise ValueError(f"non-finite JSON constant {tok!r}")
def finite_float(tok):
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float {tok!r}")
    return val
try:
    arr = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dups, parse_constant=no_nan, parse_float=finite_float)
except Exception as exc:
    sys.stderr.write(f"invalid az group show JSON: {exc}\n")
    sys.exit(2)
sys.exit(0 if isinstance(arr, list) and len(arr) == 2 and isinstance(arr[0], str) and arr[0].lower() == exp_id and arr[1] == exp_run else 1)
' "$EXPECTED_RG_ID" "$RUN_ID" < "$RG_CHECK_FILE"; then
        RG_VERIFIED=1
      fi
      if [ "$RG_VERIFIED" -ne 1 ]; then
        echo "FAIL: cleanup_unconfirmed: resource group $RG ID or owner tag mismatch (expected $EXPECTED_RG_ID / $RUN_ID); refusing all deletions" >&2
        rc=1
      else
        ABORT_DELETE=0
        if [ -s "$VM_ID_FILE" ]; then
          if ! VM_ID=$(python3 -I -c '
import sys
exp_vm = sys.argv[1].lower()
raw = sys.stdin.buffer.read()
if b"\x00" in raw:
    sys.stderr.write("az vm create output contains forbidden NUL byte\n")
    sys.exit(2)
text = raw.decode("utf-8").strip()
if not text or text.lower() != exp_vm:
    sys.stderr.write(f"captured VM_ID {text!r} != expected {exp_vm!r}\n")
    sys.exit(3)
print(text)
' "$EXPECTED_VM_ID" < "$VM_ID_FILE"); then
            echo "FAIL: cleanup_unconfirmed: captured VM_ID mismatch or corrupted output; refusing all deletions" >&2
            rc=1
            ABORT_DELETE=1
          fi
        fi
        RES_LIST_FILE="$TMP/res-list.json"
        PLAN_FILE="$TMP/delete-plan.tsv"
        : > "$PLAN_FILE"
        if [ "$ABORT_DELETE" -eq 0 ]; then
          if ! az resource list --subscription "$SUB_ID" -g "$RG" -o json > "$RES_LIST_FILE" 2>/dev/null; then
            echo "FAIL: cleanup_unconfirmed: az resource list --subscription $SUB_ID -g $RG failed; refusing all deletions" >&2
            rc=1
            ABORT_DELETE=1
          else
            if ! python3 -I -c '
import json, math, sys
sub_id, rg_name, expected_run_id, run_name, known_vm_id = sys.argv[1:6]
raw = sys.stdin.buffer.read()
if b"\x00" in raw:
    sys.stderr.write("az resource list output contains forbidden NUL byte\n")
    sys.exit(2)
prefix = f"/subscriptions/{sub_id}/resourceGroups/{rg_name}/providers/"
# Exact expected ARM IDs in reverse dependency deletion order (VM -> disk -> NIC -> IP -> NSG -> VNet).
ordered_specs = [
    ("vm", "microsoft.compute/virtualmachines", run_name, f"{prefix}Microsoft.Compute/virtualMachines/{run_name}"),
    ("res", "microsoft.compute/disks", f"{run_name}-osdisk", f"{prefix}Microsoft.Compute/disks/{run_name}-osdisk"),
    ("res", "microsoft.network/networkinterfaces", f"{run_name}-nic", f"{prefix}Microsoft.Network/networkInterfaces/{run_name}-nic"),
    ("res", "microsoft.network/publicipaddresses", f"{run_name}-ip", f"{prefix}Microsoft.Network/publicIPAddresses/{run_name}-ip"),
    ("res", "microsoft.network/networksecuritygroups", f"{run_name}-nsg", f"{prefix}Microsoft.Network/networkSecurityGroups/{run_name}-nsg"),
    ("res", "microsoft.network/virtualnetworks", f"{run_name}-vnet", f"{prefix}Microsoft.Network/virtualNetworks/{run_name}-vnet"),
]
expected_by_key = {(t, n): (kind, eid.lower()) for kind, t, n, eid in ordered_specs}
rank_by_key = {(t, n): idx for idx, (_, t, n, _) in enumerate(ordered_specs)}
def no_dups(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate key {k!r}")
        obj[k] = v
    return obj
def no_nan(tok):
    raise ValueError(f"non-finite JSON constant {tok!r}")
def finite_float(tok):
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float {tok!r}")
    return val
try:
    resources = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dups, parse_constant=no_nan, parse_float=finite_float)
except Exception as exc:
    sys.stderr.write(f"invalid az resource list JSON: {exc}\n")
    sys.exit(2)
if not isinstance(resources, list):
    sys.stderr.write("az resource list JSON is not a list\n")
    sys.exit(2)
verified = []
seen_vm_ids_lower = set()
for res in resources:
    if not isinstance(res, dict):
        sys.stderr.write("malformed resource object in az resource list\n")
        sys.exit(2)
    rid_str = res.get("id")
    rtype = res.get("type")
    rname = res.get("name")
    tags = res.get("tags") if isinstance(res.get("tags"), dict) else {}
    run_tag = tags.get("run_id")
    key = (rtype.lower(), rname) if isinstance(rtype, str) and isinstance(rname, str) else None
    spec = expected_by_key.get(key) if key is not None else None
    if (
        not isinstance(rid_str, str) or not rid_str
        or spec is None
        or rid_str.lower() != spec[1]
        or run_tag != expected_run_id
    ):
        sys.stderr.write(f"unattributed or mismatched ARM ID in RG: id={rid_str!r} type={rtype!r} name={rname!r} run_id={run_tag!r}\n")
        sys.exit(3)
    kind = spec[0]
    verified.append((rank_by_key[key], kind, rid_str))
    if kind == "vm":
        seen_vm_ids_lower.add(rid_str.lower())
if known_vm_id and known_vm_id.lower() not in seen_vm_ids_lower:
    sys.stderr.write(f"known VM_ID {known_vm_id!r} not present in verified RG resources\n")
    sys.exit(3)
verified.sort(key=lambda x: x[0])
for _, kind, rid_str in verified:
    print(f"{kind}\t{rid_str}")
' "$SUB_ID" "$RG" "$RUN_ID" "$NAME" "$VM_ID" < "$RES_LIST_FILE" > "$PLAN_FILE"; then
              echo "FAIL: cleanup_unconfirmed: resource ARM ID/ownership across $RG could not be confirmed; refusing all deletions" >&2
              rc=1
              ABORT_DELETE=1
            fi
          fi
        fi
        # R8-M1 / R9-M1: Stream `az vm show --ids` directly to a file and verify live VM attachments and
        # Detach DeleteOptions from raw bytes before executing ANY deletion.
        if [ "$ABORT_DELETE" -eq 0 ] && [ -s "$PLAN_FILE" ]; then
          VM_INSPECT_FILE="$TMP/vm-inspect.json"
          while IFS=$'\t' read -r KIND TARGET_ID; do
            [ "$KIND" != "vm" ] && continue
            if ! az vm show --ids "$TARGET_ID" \
              --query "{id:id, runId:tags.run_id, osDiskId:storageProfile.osDisk.managedDisk.id, osDiskDel:storageProfile.osDisk.deleteOption, dataDisks:storageProfile.dataDisks, nics:networkProfile.networkInterfaces}" \
              -o json > "$VM_INSPECT_FILE" 2>/dev/null \
              || ! python3 -I -c '
import json, math, sys
exp_vm, exp_run, exp_disk, exp_nic = sys.argv[1:5]
raw = sys.stdin.buffer.read()
if b"\x00" in raw:
    sys.stderr.write("az vm show output contains forbidden NUL byte\n")
    sys.exit(2)
def no_dups(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate key {k!r}")
        obj[k] = v
    return obj
def no_nan(tok):
    raise ValueError(f"non-finite JSON constant {tok!r}")
def finite_float(tok):
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float {tok!r}")
    return val
try:
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dups, parse_constant=no_nan, parse_float=finite_float)
except Exception as exc:
    sys.stderr.write(f"invalid az vm show JSON: {exc}\n")
    sys.exit(2)
if not isinstance(doc, dict):
    sys.exit(2)
vid = doc.get("id")
run_id = doc.get("runId")
os_disk_id = doc.get("osDiskId")
os_disk_del = doc.get("osDiskDel")
data_disks = doc.get("dataDisks")
nics = doc.get("nics")
ok = (
    isinstance(vid, str) and vid.lower() == exp_vm.lower()
    and run_id == exp_run
    and isinstance(os_disk_id, str) and os_disk_id.lower() == exp_disk.lower()
    and os_disk_del == "Detach"
    and isinstance(data_disks, list) and len(data_disks) == 0
    and isinstance(nics, list) and len(nics) == 1
    and isinstance(nics[0], dict)
    and isinstance(nics[0].get("id"), str) and nics[0]["id"].lower() == exp_nic.lower()
    and nics[0].get("deleteOption") == "Detach"
)
if not ok:
    sys.stderr.write(f"VM attachment/deleteOption mismatch: {json.dumps(doc, sort_keys=True)}\n")
    sys.exit(3)
' "$EXPECTED_VM_ID" "$RUN_ID" "$EXPECTED_OSDISK_ID" "$EXPECTED_NIC_ID" < "$VM_INSPECT_FILE"; then
              echo "FAIL: cleanup_unconfirmed: VM $TARGET_ID owner tag, attached disks/NICs, or Detach deleteOption mismatch; refusing all deletions" >&2
              rc=1
              ABORT_DELETE=1
              break
            fi
          done < "$PLAN_FILE"
        fi
        if [ "$ABORT_DELETE" -eq 0 ]; then
          INDIV_OK=1
          if [ -s "$PLAN_FILE" ]; then
            while IFS=$'\t' read -r KIND TARGET_ID; do
              [ -z "$TARGET_ID" ] && continue
              if [ "$KIND" = "vm" ]; then
                if ! az vm delete --ids "$TARGET_ID" --yes --force-deletion yes -o none 2>&1; then
                  echo "FAIL: cleanup_unconfirmed: failed to delete verified VM $TARGET_ID" >&2
                  rc=1
                  INDIV_OK=0
                fi
              else
                if az resource show --ids "$TARGET_ID" -o none 2>/dev/null; then
                  if ! az resource delete --ids "$TARGET_ID" -o none 2>&1; then
                    echo "FAIL: cleanup_unconfirmed: failed to delete verified resource $TARGET_ID" >&2
                    rc=1
                    INDIV_OK=0
                  fi
                fi
              fi
            done < "$PLAN_FILE"
          fi
          # R9-M1: Verify 0 remaining resources inside $RG from raw file bytes (pinned to $SUB_ID).
          POST_LIST_FILE="$TMP/post-list.json"
          RG_EMPTY=0
          if az resource list --subscription "$SUB_ID" -g "$RG" -o json > "$POST_LIST_FILE" 2>/dev/null \
             && python3 -I -c '
import json, math, sys
raw = sys.stdin.buffer.read()
if b"\x00" in raw:
    sys.stderr.write("post-delete az resource list output contains forbidden NUL byte\n")
    sys.exit(2)
def no_dups(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate key {k!r}")
        obj[k] = v
    return obj
def no_nan(tok):
    raise ValueError(f"non-finite JSON constant {tok!r}")
def finite_float(tok):
    val = float(tok)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float {tok!r}")
    return val
d = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dups, parse_constant=no_nan, parse_float=finite_float)
sys.exit(0 if isinstance(d, list) and len(d) == 0 else 1)
' < "$POST_LIST_FILE"; then
            RG_EMPTY=1
          fi
          if [ "$INDIV_OK" -ne 1 ] || [ "$RG_EMPTY" -ne 1 ]; then
            echo "FAIL: cleanup_unconfirmed: verified individual resource cleanup incomplete or RG $RG non-empty; withholding RG delete" >&2
            rc=1
          elif [ "$DELETE_EMPTY_RG" -eq 1 ]; then
            if ! az group delete --subscription "$SUB_ID" --name "$RG" --yes -o none 2>&1; then
              echo "FAIL: cleanup_unconfirmed: failed to delete empty dedicated resource group $RG" >&2
              rc=1
            else
              STILL_FILE="$TMP/rg-still-exists.raw"
              STILL_EXISTS="error"
              if az group exists --subscription "$SUB_ID" --name "$RG" -o tsv > "$STILL_FILE" 2>/dev/null; then
                STILL_EXISTS=$(read_clean_az_text "$STILL_FILE" 2>/dev/null || echo "error")
              fi
              if [ "$STILL_EXISTS" != "false" ]; then
                echo "FAIL: cleanup_unconfirmed: dedicated resource group $RG still exists (status=$STILL_EXISTS)" >&2
                rc=1
              else
                echo "dedicated resource group $RG deleted after exact-ID cleanup (0 leftover resources)" >&2
              fi
            fi
          else
            echo "all verified run resources deleted by exact ARM ID (empty RG $RG preserved because --delete-empty-rg was not set)" >&2
          fi
        fi
      fi
    elif [ "$EXISTS_NOW" != "false" ]; then
      echo "FAIL: cleanup_unconfirmed: unable to verify existence of dedicated resource group $RG (status=$EXISTS_NOW)" >&2
      rc=1
    fi
  fi
  rm -rf "$TMP"
  exit "$rc"
}
trap cleanup EXIT

# Refuse to reuse any pre-existing resource group or proceed on query failure (fail-closed ownership invariant).
PRE_EXISTS_FILE="$TMP/rg-pre-exists.raw"
RG_EXISTS="error"
if az group exists --subscription "$SUB_ID" --name "$RG" -o tsv > "$PRE_EXISTS_FILE"; then
  RG_EXISTS=$(read_clean_az_text "$PRE_EXISTS_FILE" || echo "error")
fi
if [ "$RG_EXISTS" != "false" ]; then
  echo "FAIL-CLOSED: dedicated resource group $RG pre-check returned '$RG_EXISTS' (expected 'false'); refusing to proceed." >&2
  exit 1
fi

ssh-keygen -q -t ed25519 -N "" -f "$TMP/key" -C "ephemeral-vericull-witness"
RG_ATTEMPTED=1
az group create --subscription "$SUB_ID" -n "$RG" -l "$LOC" --tags project=vericull purpose=ephemeral-witness run_id="$RUN_ID" -o none

# R6-M2 / R8-M2: Explicitly create and tag every network/compute resource with run_id=$RUN_ID under pinned --subscription "$SUB_ID".
az network vnet create --subscription "$SUB_ID" -g "$RG" -n "$NAME-vnet" --subnet-name "$NAME-subnet" --tags project=vericull run_id="$RUN_ID" -o none
az network nsg create --subscription "$SUB_ID" -g "$RG" -n "$NAME-nsg" --tags project=vericull run_id="$RUN_ID" -o none
az network public-ip create --subscription "$SUB_ID" -g "$RG" -n "$NAME-ip" --sku Standard --tags project=vericull run_id="$RUN_ID" -o none
az network nic create --subscription "$SUB_ID" -g "$RG" -n "$NAME-nic" --vnet-name "$NAME-vnet" --subnet "$NAME-subnet" \
  --network-security-group "$NAME-nsg" --public-ip-address "$NAME-ip" --tags project=vericull run_id="$RUN_ID" -o none

# R8-M1 / R9-M1: Create VM with Detach delete options and stream captured VM ID to raw file.
VM_ATTEMPTED=1
az vm create --subscription "$SUB_ID" -g "$RG" -n "$NAME" --image Ubuntu2204 --size Standard_B2s_v2 --admin-username vericull \
  --ssh-key-values "$TMP/key.pub" --nics "$NAME-nic" \
  --os-disk-name "$NAME-osdisk" --os-disk-delete-option Detach --nic-delete-option Detach \
  --tags project=vericull run_id="$RUN_ID" --query id -o tsv > "$VM_ID_FILE"
az disk update --subscription "$SUB_ID" -g "$RG" -n "$NAME-osdisk" --set tags.project=vericull tags.run_id="$RUN_ID" -o none

SCRIPT="set -eu; export DEBIAN_FRONTEND=noninteractive; apt-get -o DPkg::Lock::Timeout=120 update -qq >/dev/null 2>&1; apt-get -o DPkg::Lock::Timeout=120 install -y -qq g++ gcc make python3.11 curl tar gzip >/dev/null 2>&1; cd /tmp; if ! curl -fsSLO '$KIT_URL'; then echo VERICULL-KIT-FETCH-FAIL; exit 1; fi; if ! echo '$KITSHA  vericull-witness-kit-v4.tar.gz' | sha256sum -c >/dev/null; then echo VERICULL-KIT-HASH-FAIL; exit 1; fi; tar -xzf vericull-witness-kit-v4.tar.gz; python3.11 -I /tmp/vericull-witness-kit-v4/phase4/clouds/vericull_cloud_witness.py --kit-dir /tmp/vericull-witness-kit-v4 --kit-sha256 '$KITSHA' --sdk-sha256 '$SDKSHA' --provider azure-vm --label 'Azure VM Standard_B2s_v2, Ubuntu 22.04, x86-64, g++, python3.11, Phase 4 8-stage witness' --python-bin /usr/bin/python3.11"

# R8-M3: Stream CLI output directly to a file and redirect into parser stdin so bash never strips raw NUL bytes.
OUT_FILE="$TMP/run-command.out"
az vm run-command invoke --subscription "$SUB_ID" -g "$RG" -n "$NAME" --command-id RunShellScript --scripts "$SCRIPT" --query "value[0].message" -o tsv > "$OUT_FILE"
echo "vm $NAME rg $RG loc $LOC" >&2
python3 -I "$PARSER" --kit-sha256 "$KITSHA" --sdk-sha256 "$SDKSHA" --expected-provider azure-vm --expected-arch x86_64 < "$OUT_FILE"
