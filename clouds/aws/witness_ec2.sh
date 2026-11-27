#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
# AWS ephemeral batch witness (Phase 4 v2, zero-cliff rule, positive least-privilege IAM allowlist, M-06):
# Launches one t4g.small Amazon Linux 2023 arm64 EC2 instance under profile `vericull-witness`,
# verifies positive IAM ARN allowlist (refuses root, empty, or unexpected identities), assigns a
# unique per-run RunId tag + idempotent ClientToken before run-instances so EXIT cleanup can
# rediscover and terminate owned instances even if run-instances timed out after server creation
# (failing non-zero with `cleanup_unconfirmed` if ownership or termination cannot be verified).
#
# Usage: clouds/aws/witness_ec2.sh <kit-sha256> <sdk-sha256> [profile=vericull-witness] [region=ap-northeast-2]
set -euo pipefail
KITSHA="${1:-}"
SDKSHA="${2:-}"
PROFILE="${3:-vericull-witness}"
REGION="${4:-ap-northeast-2}"
if ! [[ "$KITSHA" =~ ^[0-9a-f]{64}$ ]] || ! [[ "$SDKSHA" =~ ^[0-9a-f]{64}$ ]]; then
  echo "usage: $0 <kit-sha256 (64 hex)> <sdk-sha256 (64 hex)> [profile=vericull-witness] [region=ap-northeast-2]" >&2
  exit 2
fi
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PARSER="$HERE/../parse_witness_frame.py"
KIT_URL="https://vericull.risconlabs.com/releases/vericull-witness-kit-v4.tar.gz"
ALLOWED_ARN_REGEX="${VERICULL_WITNESS_ALLOWED_ARN_REGEX:-}"
if [ -z "$ALLOWED_ARN_REGEX" ]; then
  echo "FAIL-CLOSED: set VERICULL_WITNESS_ALLOWED_ARN_REGEX to your least-privilege IAM runner ARN regex." >&2
  exit 2
fi
# Fullmatch enforcement: evaluate the operator regex with Python re.fullmatch (never substring
# matching and immune to unbalanced-parenthesis breakout such as `a)|(b`). Invalid regex syntax
# also fails closed.
AWS=(aws --profile "$PROFILE" --region "$REGION")

# Positive allowlist least-privilege identity guard (M-07): refuse root, missing, or unexpected ARN.
CALLER_ARN=$("${AWS[@]}" sts get-caller-identity --query Arn --output text)
if [ -z "$CALLER_ARN" ] || [[ "$CALLER_ARN" == *":root" ]] || [[ "$CALLER_ARN" == *$'\n'* ]] || \
   ! python3 -I -B -c 'import re, sys
try:
    m = re.fullmatch(sys.argv[1], sys.argv[2])
except re.error:
    sys.exit(2)
sys.exit(0 if m is not None else 1)' "$ALLOWED_ARN_REGEX" "$CALLER_ARN"; then
  echo "FAIL-CLOSED: AWS caller identity rejected by least-privilege allowlist guard (profile=$PROFILE, region=$REGION)." >&2
  exit 1
fi

RAND_HEX=$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
RUN_ID="vc-aws-$(date -u +%Y%m%d%H%M%S)-$$-${RAND_HEX}"
LAUNCH_ATTEMPTED=0
ID=""
USERDATA=""
CONSOLE_OUT=""

cleanup() {
  rc=$?
  if [ "$LAUNCH_ATTEMPTED" -eq 1 ]; then
    TARGET_IDS=""
    if [ -n "$ID" ]; then
      TARGET_IDS="$ID"
    else
      # Bounded retry rediscovery by unique RunId + Project tags when run-instances reply was lost.
      DISCOVERY_OK=0
      for attempt in 1 2 3; do
        if DISCOVERED=$("${AWS[@]}" ec2 describe-instances \
            --filters "Name=tag:RunId,Values=$RUN_ID" "Name=tag:Project,Values=VERICULL-Witness" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
            --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null); then
          DISCOVERY_OK=1
          if [ -n "$DISCOVERED" ] && [ "$DISCOVERED" != "None" ]; then
            TARGET_IDS="$DISCOVERED"
            break
          fi
        fi
        sleep 5
      done
      if [ -z "$TARGET_IDS" ]; then
        echo "FAIL: cleanup_unconfirmed: launch attempted without instance ID and no owned instance confirmed terminated (RunId=$RUN_ID, discovery_ok=$DISCOVERY_OK)" >&2
        rc=1
      fi
    fi
    if [ -n "$TARGET_IDS" ]; then
      for tid in $TARGET_IDS; do
        if ! [[ "$tid" =~ ^i-[0-9a-f]{8,17}$ ]]; then
          echo "FAIL: cleanup_unconfirmed: unexpected instance token '$tid' (RunId=$RUN_ID)" >&2
          rc=1
          continue
        fi
        if "${AWS[@]}" ec2 terminate-instances --instance-ids "$tid" --query 'TerminatingInstances[0].CurrentState.Name' --output text >/dev/null \
           && "${AWS[@]}" ec2 wait instance-terminated --instance-ids "$tid"; then
          echo "instance-id $tid terminated (RunId=$RUN_ID)" >&2
        else
          echo "FAIL: cleanup_unconfirmed: instance-id $tid termination or wait failed (RunId=$RUN_ID)" >&2
          rc=1
        fi
      done
    fi
  fi
  [ -n "$USERDATA" ] && rm -f "$USERDATA"
  [ -n "$CONSOLE_OUT" ] && rm -f "$CONSOLE_OUT"
  exit "$rc"
}
trap cleanup EXIT

AMI=$("${AWS[@]}" ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text)
USERDATA=$(mktemp "${TMPDIR:-/tmp}/vc-aws-ud.XXXXXX")
cat > "$USERDATA" <<UD
#!/bin/bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
set -euo pipefail
shutdown -P +25
WORK_DIR=\$(mktemp -d /tmp/vericull-witness.XXXXXX)
chmod 700 "\$WORK_DIR"
trap 'rm -rf "\$WORK_DIR"; shutdown -P now' EXIT
dnf install -y gcc-c++ gcc libasan libubsan make python3.11 tar gzip > /dev/null 2>&1
(
  umask 077
  cat > "\$WORK_DIR/recv_kit.py" <<'PY_BOUNDED_RECV'
import os, sys
MAX_BYTES = 16 * 1024 * 1024
out_path = sys.argv[1]
fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
total = 0
ok = False
try:
    src = sys.stdin.buffer
    while True:
        chunk = src.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_BYTES:
            sys.exit(2)
        view = memoryview(chunk)
        while view:
            n = os.write(fd, view)
            view = view[n:]
    ok = total > 0
finally:
    os.close(fd)
    if not ok:
        try:
            os.unlink(out_path)
        except OSError:
            pass
if not ok:
    sys.exit(1)
PY_BOUNDED_RECV
)
if ! curl -fsSL --max-filesize 16777216 "$KIT_URL" | python3.11 -I "\$WORK_DIR/recv_kit.py" "\$WORK_DIR/vericull-witness-kit-v4.tar.gz"; then
  rm -f "\$WORK_DIR/recv_kit.py"
  echo VERICULL-KIT-FETCH-FAIL > /dev/console
  exit 1
fi
rm -f "\$WORK_DIR/recv_kit.py"
EXTRACT_RC=0
python3.11 -I - "\$WORK_DIR/vericull-witness-kit-v4.tar.gz" "$KITSHA" "\$WORK_DIR/kit" <<'PY_AUTH_EXTRACT' || EXTRACT_RC=\$?
import gzip, hashlib, io, os, stat, sys, tarfile
from pathlib import Path
MAX_COMPRESSED_BYTES = 16 * 1024 * 1024
MAX_TOTAL_STREAM_BYTES = 34 * 1024 * 1024
MAX_MEMBERS = 256
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_EXPANDED = 32 * 1024 * 1024
MAX_PATH_BYTES = 256
MAX_COMPONENT_BYTES = 128
MAX_PATH_DEPTH = 16
def _fail(code, reason):
    sys.stderr.write(f"WITNESS_EXTRACT_REJECT:{reason}\n")
    sys.exit(code)
arc_path, exp_sha, dest_str = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(str(arc_path), flags)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > MAX_COMPRESSED_BYTES:
        sys.exit(1)
    chunks = []
    remaining = st.st_size + 1
    while remaining > 0:
        b = os.read(fd, min(65536, remaining))
        if not b:
            break
        chunks.append(b)
        remaining -= len(b)
    raw = b"".join(chunks)
finally:
    os.close(fd)
if len(raw) != st.st_size or len(raw) > MAX_COMPRESSED_BYTES or hashlib.sha256(raw).hexdigest() != exp_sha:
    sys.exit(2)
# Bound the ENTIRE decompressed tar stream (including PAX/GNU extension metadata and padding)
# BEFORE handing any byte to tarfile.open, and BEFORE creating dest_str on disk.
try:
    stream_chunks = []
    stream_len = 0
    with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gz:
        while True:
            room = min(65536, (MAX_TOTAL_STREAM_BYTES - stream_len) + 1)
            if room <= 0:
                _fail(3, "STREAM_LIMIT")
            chunk = gz.read(room)
            if not chunk:
                break
            stream_len += len(chunk)
            if stream_len > MAX_TOTAL_STREAM_BYTES:
                _fail(3, "STREAM_LIMIT")
            stream_chunks.append(chunk)
    tar_bytes = b"".join(stream_chunks)
except SystemExit:
    raise
except Exception:
    _fail(3, "STREAM_DECODE")
validated_members = []
seen_explicit_dirs = set()
inferred_dirs = set()
seen_files = set()
member_count = 0
total_expanded = 0
try:
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        while True:
            m = tf.next()
            if m is None:
                break
            member_count += 1
            if member_count > MAX_MEMBERS:
                _fail(3, "MEMBER_LIMIT")
            if m.issym() or m.islnk() or not (m.isdir() or m.isreg()):
                _fail(3, "MEMBER_TYPE")
            if len(m.name.encode("utf-8", errors="surrogateescape")) > MAX_PATH_BYTES:
                _fail(3, "PATH_LIMIT")
            parts = [p for p in Path(m.name).parts if p not in ("", ".")]
            if (
                not parts
                or Path(m.name).is_absolute()
                or ".." in parts
                or len(parts) > MAX_PATH_DEPTH
                or any(len(p.encode("utf-8", errors="surrogateescape")) > MAX_COMPONENT_BYTES for p in parts)
            ):
                _fail(3, "PATH_LIMIT")
            rel = tuple(parts)
            # Enforce parent-path vs regular-file invariants BEFORE creating kit/ on disk.
            for k in range(1, len(rel)):
                anc = rel[:k]
                if anc in seen_files:
                    _fail(3, "PATH_CONFLICT")
                inferred_dirs.add(anc)
            data = None
            if m.isdir():
                if rel in seen_files or rel in seen_explicit_dirs:
                    _fail(3, "DUP_DIR")
                seen_explicit_dirs.add(rel)
            else:
                if rel in seen_files or rel in seen_explicit_dirs or rel in inferred_dirs:
                    _fail(3, "DUP_FILE")
                if m.size < 0 or m.size > MAX_FILE_BYTES:
                    _fail(3, "FILE_SIZE_LIMIT")
                if total_expanded + m.size > MAX_TOTAL_EXPANDED:
                    _fail(3, "AGGREGATE_LIMIT")
                src_f = tf.extractfile(m)
                if src_f is None:
                    _fail(3, "EXTRACT_FAIL")
                fchunks = []
                file_read = 0
                while True:
                    room = min(65536, (MAX_FILE_BYTES - file_read) + 1, (MAX_TOTAL_EXPANDED - total_expanded) + 1)
                    if room <= 0:
                        _fail(3, "AGGREGATE_LIMIT")
                    chunk = src_f.read(room)
                    if not chunk:
                        break
                    file_read += len(chunk)
                    total_expanded += len(chunk)
                    if file_read > MAX_FILE_BYTES:
                        _fail(3, "FILE_SIZE_LIMIT")
                    if total_expanded > MAX_TOTAL_EXPANDED:
                        _fail(3, "AGGREGATE_LIMIT")
                    fchunks.append(chunk)
                if file_read != m.size:
                    _fail(3, "SIZE_MISMATCH")
                data = b"".join(fchunks)
                seen_files.add(rel)
            validated_members.append((m.isdir(), parts, data))
except SystemExit:
    raise
except Exception:
    _fail(3, "TAR_PARSE")
dest = Path(dest_str)
os.mkdir(dest, 0o700)
dest_fd = os.open(str(dest), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
try:
    for is_dir, parts, data in validated_members:
        cur_fd = dest_fd
        opened_fds = []
        try:
            dir_parts = parts if is_dir else parts[:-1]
            for seg in dir_parts:
                try:
                    os.mkdir(seg, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                nxt = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0), dir_fd=cur_fd)
                opened_fds.append(nxt)
                cur_fd = nxt
            if not is_dir:
                out_fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=cur_fd)
                try:
                    view = memoryview(data)
                    while view:
                        n = os.write(out_fd, view)
                        view = view[n:]
                finally:
                    os.close(out_fd)
        finally:
            for ofd in reversed(opened_fds):
                os.close(ofd)
finally:
    os.close(dest_fd)
PY_AUTH_EXTRACT
if [ "\$EXTRACT_RC" -eq 3 ]; then
  echo VERICULL-KIT-MEMBER-FAIL > /dev/console
  exit 1
elif [ "\$EXTRACT_RC" -eq 1 ]; then
  echo VERICULL-KIT-FETCH-FAIL > /dev/console
  exit 1
elif [ "\$EXTRACT_RC" -ne 0 ]; then
  echo VERICULL-KIT-HASH-FAIL > /dev/console
  exit 1
fi
WITNESS_OUT="\$WORK_DIR/witness.out"
export VERICULL_RELAY_SRC="\${VERICULL_RELAY_SRC:-\$WITNESS_OUT}"
PRODUCER_RC=0
python3.11 -I "\${WORK_DIR:-}/kit/vericull-witness-kit-v4/phase4/clouds/vericull_cloud_witness.py" \
  --kit-dir "\${WORK_DIR:-}/kit/vericull-witness-kit-v4" \
  --kit-sha256 "$KITSHA" \
  --sdk-sha256 "$SDKSHA" \
  --provider aws-ec2 \
  --label "AWS EC2 t4g.small, Amazon Linux 2023, arm64, g++, python3.11, Phase 4 8-stage witness" \
  --python-bin /usr/bin/python3.11 > "\${VERICULL_RELAY_SRC}" 2>&1 || PRODUCER_RC=\$?
UD
cat >> "$USERDATA" <<'UD_RELAY'
# VERICULL-AWS-CONSOLE-RELAY-SHELL-BEGIN
RELAY_PY="${VERICULL_RELAY_PYTHON:-python3.11}"
RELAY_DST="${VERICULL_RELAY_DST:-/dev/console}"
RELAY_RC=0
if [ "${PRODUCER_RC:-0}" -ne 0 ]; then
  printf 'VERICULL-WITNESS-PRODUCER-ERROR rc=%s\n' "${PRODUCER_RC}" > "$RELAY_DST"
  sleep "${VERICULL_RELAY_SLEEP:-45}"
  exit 1
fi
"$RELAY_PY" -I -c '
import json, math, os, pathlib, sys, time
src_env = os.environ.get("VERICULL_RELAY_SRC", "")
dst = os.environ.get("VERICULL_RELAY_DST", "/dev/console")
delay = float(os.environ.get("VERICULL_RELAY_DELAY", "0.02"))
def fail():
    with open(dst, "wb") as con:
        con.write(b"VERICULL-WITNESS-FRAME-ERROR\n")
        con.flush()
    sys.exit(1)
if not src_env:
    fail()
src = pathlib.Path(src_env)
raw = src.read_bytes()
raw_lines = raw.splitlines(keepends=True)
b = [i for i, l in enumerate(raw_lines) if l in (b"VERICULL-WITNESS-BEGIN\n", b"VERICULL-WITNESS-BEGIN\r\n", b"VERICULL-WITNESS-BEGIN")]
e = [i for i, l in enumerate(raw_lines) if l in (b"VERICULL-WITNESS-END\n", b"VERICULL-WITNESS-END\r\n", b"VERICULL-WITNESS-END")]
if len(b) != 1 or len(e) != 1 or e[0] <= b[0] + 1:
    fail()
frame_lines = raw_lines[b[0] : e[0] + 1]
inner_bytes = b"".join(raw_lines[b[0] + 1 : e[0]])
if b"\x00" in inner_bytes:
    fail()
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
    b"".join(frame_lines).decode("utf-8")
    body_text = inner_bytes.decode("utf-8")
    parsed = json.loads(body_text, object_pairs_hook=no_dups, parse_constant=no_nan, parse_float=finite_float)
    if not isinstance(parsed, dict):
        raise ValueError("witness frame body must be a JSON object")
except Exception:
    fail()
# Validate entire JSON object (including finite floats) without
# re-serializing; forward exact original frame bytes line-by-line with zero byte modification.
with open(dst, "wb") as con:
    for bln in frame_lines:
        con.write(bln)
        con.flush()
        if delay > 0:
            time.sleep(delay)
' || RELAY_RC=$?
sleep "${VERICULL_RELAY_SLEEP:-45}"
exit "$RELAY_RC"
# VERICULL-AWS-CONSOLE-RELAY-SHELL-END
UD_RELAY

LAUNCH_ATTEMPTED=1
ID=$("${AWS[@]}" ec2 run-instances --client-token "$RUN_ID" --image-id "$AMI" --instance-type t4g.small --count 1 \
  --instance-initiated-shutdown-behavior terminate --metadata-options HttpTokens=required \
  --user-data "file://$USERDATA" \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=vericull-witness},{Key=Project,Value=VERICULL-Witness},{Key=Workload,Value=vericull-witness},{Key=RunId,Value=$RUN_ID}]" \
  --query 'Instances[0].InstanceId' --output text)
echo "instance $ID run_id $RUN_ID ami $AMI region $REGION" >&2

# Stream CLI output directly to a temp file and redirect into parser stdin so bash never strips raw NUL bytes.
CONSOLE_OUT=$(mktemp "${TMPDIR:-/tmp}/vc-aws-con.XXXXXX")
for i in $(seq 1 45); do
  sleep 20
  if ! "${AWS[@]}" ec2 get-console-output --instance-id "$ID" --latest --query Output --output text > "$CONSOLE_OUT" 2>/dev/null; then
    : > "$CONSOLE_OUT"
  fi
  if LC_ALL=C grep -aq "VERICULL-WITNESS-END" "$CONSOLE_OUT"; then break; fi
  if LC_ALL=C grep -aqE "VERICULL-KIT-(FETCH|HASH|MEMBER)-FAIL|VERICULL-WITNESS-(FRAME|PRODUCER)-ERROR" "$CONSOLE_OUT"; then break; fi
  STATE=$("${AWS[@]}" ec2 describe-instances --instance-ids "$ID" --query 'Reservations[0].Instances[0].State.Name' --output text)
  [ "$STATE" = "terminated" ] && break
done

python3 -I -B "$PARSER" --kit-sha256 "$KITSHA" --sdk-sha256 "$SDKSHA" --expected-provider aws-ec2 --expected-arch aarch64 < "$CONSOLE_OUT"
