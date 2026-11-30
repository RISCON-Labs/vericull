# Security Policy

Vericull is maintained by [RISCON Labs](https://github.com/RISCON-Labs).

## Supported versions

| Version | Status |
|---|---|
| 4.0.x | Supported. Sealed release candidate (until tag `v4.0.1` is pushed after hosted CI passes): Phase 1 to 16, attestation epochs 1 to 16 (v4.0.0: epochs 1 to 15; v4.0.1: epochs 1 to 16), C++17 engine, ABI 401/402. |
| 5.0.1 | Source candidate, not signed yet. ABI 500 holds the documented lexer blind spots instead of deciding them. |
| 5.0.0 | Published. Phases 17–20, attestation epochs 17–20 and ISO C11 ABI 500. Its ABI 500 receipts fall under the relying-party rule in `KNOWN-LIMITATIONS.md` (`LIM-02`). |
| earlier | Not supported. |

## Reporting a vulnerability

- Email `security@risconlabs.com` or `hello@risconlabs.com` (also listed in `public/security.txt`). English or Korean.
- Please do not open a public issue for an unfixed vulnerability.
- Include the affected file or command, the version or commit, and the smallest input that shows
  the problem. A failing case for `tests/` is the most useful form.
- Reports about a soundness or correctness error in a published result (a verdict, a count, a
  proof claim) are in scope and are treated like vulnerabilities.
- Known limits are listed in [`KNOWN-LIMITATIONS.md`](./KNOWN-LIMITATIONS.md). A report that shows
  one of them is worse than described is welcome.

No response time is guaranteed and there is no bounty program.

## What happens next

We confirm that we received the report, investigate it, and tell you whether we can reproduce
it. We agree a publication date with you, and we ask you not to publish details before that
date. When the fix is released we credit you, unless you ask us not to.

## Safe harbor

Research carried out in good faith under this policy is authorized. We will not start legal
action against you for it, and we will not ask anyone else to. This applies when you:

- test your own copy of the software, or only your own accounts and data on the hosted service;
- do not degrade the hosted service for others. Test denial-of-service findings locally;
- do not read, change or delete data that is not yours, and stop and report if you reach any;
- give us the agreed time to fix the problem before you publish.

If a third party takes action against you over research that followed this policy, we will state
that the research was authorized.

## Availability advisory for the v4 lexer

The v4.0.0 lexer takes quadratic time on some inputs. The v4.0.1 export retains that engine. Set `timeout-minutes: 15` on CI jobs that scan untrusted source. The v5.0 ABI 500 lexer has bounded-time regression coverage in `tests/p17-v5-core.test.mjs`.

## Release signing key

Release artifacts are signed with one Ed25519 key (RFC 8032), signature tier
`SIGNED_RELEASE_KEY`.

```text
Ed25519 public key (hex):      418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e
SHA-256 fingerprint of key:    01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09
```

The fingerprint is the SHA-256 of the 32 raw public key bytes:

```bash
python3 -I -B -c 'import hashlib; print(hashlib.sha256(bytes.fromhex("418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e")).hexdigest())'
```

The key is self-signed and the in-repository pin (`tools/release-publisher-pin.json`) is trust on
first use. Compare the fingerprint with a copy obtained outside this repository (the project site
`https://vericull.risconlabs.com` and the release announcement) before you rely on a signature.

**Online Edge signing custody disclosure (`v4.0.x`):** In `v4.0.x`, this same Ed25519 release key
(`PUBLISHER_PUBLIC_KEY_HEX` in `src/worker.js`, matching `tools/release-publisher-pin.json`) is
also provisioned online as the exportable base64 PKCS#8 secret `VERICULL_ED25519_PKCS8_B64` in the
Cloudflare Edge Worker (`src/worker.js`), where it signs anonymous caller submissions (tokens,
adjudicated records, suite receipts, and `POST /api/v1/attestations` records over caller-chosen
`org_name` with a 365-day KV write and no authentication). Domain-separation prefixes prevent
cross-protocol signature forgery through the Worker API (`VERICULL-ATTEST-V4\n`,
`VERICULL-SUITE-V4\n`, etc. do not collide with `VERICULL-ATTESTATION-CHAIN-V1` or manifest
signing), so this is a key-custody exposure rather than an API forgery path; however, compromise
of the Cloudflare account or Worker secret would expose the release signing key and allow an
attacker to forge both `assurance-manifest.json` and `attestation-chain.json` (passing
`sign_assurance_manifest.py --verify`, `h00_audit.py --verify`, and `--prior-head` checks).
Separating custody into an **offline root release key** that certifies a distinct online Edge
service key remains a custody requirement.

The same key signs v4.0.0 and v4.0.1. If the key rotates (including the proposed offline-root
split), the new key will be introduced by a rotation record signed with the key above and appended
to `public/audit/attestation-chain.json`. A new key that appears without such a record must not be
trusted.

## Verifying a checkout

### Self-contained verification (clean local checkout)

Run the complete end-to-end verification suite (builds native from source, runs all checks, and
cleans up build outputs on exit):

```bash
make verify-all
```

Or run individual checks separately (build the native library first because `make verify-all`
cleans native build artifacts on exit):

```bash
make native
python3 -I -B tools/h00_audit.py --verify                    # 7 pillars + Ed25519-signed 37-artifact manifest
python3 -I -B tools/sign_assurance_manifest.py --verify
python3 -I -B tools/check_nc_tap.py --expect-state absent    # release negative-control gate (30 pass + 1 documented skip)
```

*(Raw `node --test tests/negative-controls.test.mjs` is diagnostic only and does not enforce the
31-control roster, terminal counters, or sole `NC-21b` skip-reason contract checked by
`tools/check_nc_tap.py --expect-state absent`.)*

### Authenticating pinned subsets of an untrusted or partially modified checkout

Running `tools/sign_assurance_manifest.py` or `tools/h00_audit.py` from *inside* a candidate
checkout imports `vericull.core` from that checkout and is therefore **not** independent
authentication against a partially modified tree (comparing the key fingerprint alone authenticates
the key, not the verifier code). To authenticate the signed and hash-pinned artifacts inside an
untrusted candidate directory `/path/to/candidate`, run the verifiers from a separately trusted
Vericull installation `/path/to/trusted` with an external pin, supplying the candidate directory
exclusively as `--repo-root`:

```bash
python3 -I -B /path/to/trusted/tools/sign_assurance_manifest.py --verify \
  --repo-root /path/to/candidate \
  --pin /path/to/trusted/tools/release-publisher-pin.json
python3 -I -B /path/to/trusted/tools/h00_audit.py --verify \
  --repo-root /path/to/candidate
```

**Exact authentication scope (do NOT treat success as whole-checkout clearance):** The commands
above authenticate ONLY four explicitly bounded subsets inside `/path/to/candidate`: (1) the 37
Ed25519-signed manifest artifacts, (2) the 42 RFC 6962 Merkle leaves, (3) additional files pinned by
SHA-256 inside signed artifacts (such as `package.json`, `pyproject.toml`, `THIRD_PARTY_NOTICES.txt`,
`public/LICENSE.txt`, `public/THIRD_PARTY_NOTICES.txt`, engine sources, and GBDT weights), and
(4) the five candidate helper scripts explicitly byte-compared against `/path/to/trusted`
(`tools/eval_spub_js.mjs`, `tools/eval_phase8_minimax_js.mjs`, `tools/eval_phase9_js.mjs`,
`tools/eval_phase14_wasm.mjs`, `vericull/__init__.py`). During isolated replay, `h00_audit.py`
copies helper code from `/path/to/trusted`, NOT from `/path/to/candidate`. Passing these commands
does **NOT** authenticate or clear unauthenticated candidate files outside those subsets (such as
`Makefile`, `.github/workflows/ci.yml`, `tests/`, or arbitrary scripts in `/path/to/candidate`) —
do not execute unauthenticated files from an untrusted checkout without inspecting them or verifying
an independently pinned commit/archive tree.

### Authenticating and extracting a standalone kit archive

Do NOT trust `README-VERIFY.txt` inside an unsigned outer distribution wrapper (`*-dist.tar.gz`)
as your trust source, and do NOT verify a downloaded inner archive pathname and then re-open that
pathname in a separate `tar` command. Use the separately trusted installation `/path/to/trusted`
to authenticate `/path/to/candidate` and perform a **single-read bounded regular-file
authentication and extraction from the exact retained authenticated bytes** into a **nonexistent**
destination path under a **trusted private parent directory** (`--extract-kit` walks the
caller-supplied absolute path component by component from filesystem root `/` through
`dest_dir.parent` with `O_NOFOLLOW` — rejecting `..` and all caller-supplied symlinks fail-closed,
with explicit validation and re-verification only for root-owned macOS `/var`/`/tmp`/`/etc ->
private/*` system aliases — enforcing fail-closed that `dest_dir.parent` is owned by the invoking
user and not group/world-writable and every strict ancestor above it is owned by root or the
invoking user and either non-group/world-writable or a root-owned sticky directory whose child is
owned by root or the invoking user; creates `--dest` exclusively with mode `0700`; anchors every
member creation to `dir_fd` with `O_RDWR | O_NOFOLLOW | O_CREAT | O_EXCL` while retaining live open
descriptors for created entries and recording post-write `(st_dev, st_ino, st_size, st_mtime_ns,
st_ctime_ns)` file identities; and while all descriptors remain open, re-verifies every ancestor
and validated alias binding, `dest_dir.name -> dest_id`, exact directory member rosters,
subdirectory bindings, file 5-tuple identities, and file contents read back through the retained
open descriptors (no blocking pathname reopen) against the retained authenticated archive before
reporting success; exclusive writer/namespace control over `dest_dir.parent` and `dest_dir` is an
explicit prerequisite for both handoff and destructive cleanup because POSIX `lstat` +
`unlink`/`rmdir` is non-atomic under a concurrent same-UID adversary and a pre-return check cannot
prevent subsequent writes after exit — on any failure, member cleanup verifies per-entry identities
inside the pinned `dest_fd` (emptying created entries under the original destination even if an
external ancestor changed), destination removal additionally re-verifies the external ancestor and
validated alias chain and `dest_dir.name -> dest_id` while keeping `dest_fd` open through the
`rmdir` decision, and if opening `--dest` fails right after `mkdir(dest)` (leaving no `dest_fd`) or
any created member directory/entry fails identity or ancestor checks, cleanup skips that entry and
reports `"incomplete_cleanup": true` with `cleanup_skipped`):

```bash
python3 -I -B /path/to/trusted/tools/sign_assurance_manifest.py --verify \
  --repo-root /path/to/candidate \
  --pin /path/to/trusted/tools/release-publisher-pin.json && \
python3 -I -B /path/to/trusted/tools/h00_audit.py --verify \
  --repo-root /path/to/candidate && \
python3 -I -B /path/to/trusted/tools/build_kit_bundles.py \
  --extract-kit /path/to/vericull-witness-kit-v4.tar.gz \
  --kit witness \
  --dest /path/to/private-parent/fresh-dir \
  --repo-root /path/to/candidate \
  --pin /path/to/trusted/tools/release-publisher-pin.json
```

(Replace `--kit witness` and the archive filename with `--kit refutation` and
`vericull-refutation-kit-20261123-20674f12.tar.gz` for the refutation kit.) Only treat the
extracted directory as authenticated when the chained command exits `0` with
`"status": "INNER_TARBALL_AUTHENTICATED_AND_EXTRACTED"` and the destination directory remains
under exclusive verifier writer control through handoff (the pre-return roster, identity, and
content check cannot prevent subsequent concurrent writes after the process exits).

Requirements: configured for Python 3.12 and Node.js 24 in `.github/workflows/ci.yml` (Ubuntu 24.04 GCC/Clang and macOS 15 AppleClang; hosted CI executes on repository push before public release; minimum target: Python 3.11+ standard library only, Node.js 24+ for `make verify-all` (on Node.js 20/22 the O1 small-order negative vector is accepted by the runtime WebCrypto and the gate fails closed; see `KNOWN-LIMITATIONS.md` §6.6 #19; `package.json` keeps `engines.node >=20.0.0` because it is hash-pinned); `pyproject.toml` retains `>=3.9` to preserve the signed Phase 10 SBOM hash), a C11/C++17 compiler, `make`, `git`, `bash`, `tar`, `nm`, `z3` (used by Phase 11 live `QF_BV` theorem verification inside `negative-controls.test.mjs`), and `sandbox-exec` (macOS) or `unshare` with unprivileged user namespaces (Linux, used by Phase 13 containment drills). No network access and no third-party Python package is needed for verification. Always pass `-B` to Python commands in a checkout (`h00_audit.py --verify` runs an error-reporting, cycle-safe `os.scandir` walk rejecting `__pycache__`, `*.pyc`, broken or cyclic directory symlinks, and unreadable subdirectories under `vericull/`, `tools/`, `clouds/`, and `tests/`, and loads helper modules by compiling source bytes directly from disk).

Expected results in a public checkout:

- `h00_audit.py --verify` prints `"verify": "ok"`, `"signed_manifest_verified": true`,
  `"publisher_trust_pin_verified": true` and 7 pillars `PASS`.
- `negative-controls.test.mjs` reports 30 pass, 0 fail, 1 skip. The skip is `NC-21b`
  (`commit_object_absent_cleanroom`): the private pre-commit git object is not part of the public
  repository. See `KNOWN-LIMITATIONS.md`, section 5.

## Fail-closed guarantees

These are enforced by the verifiers and exercised by `tests/negative-controls.test.mjs`.

- A signed artifact whose bytes, size or SHA-256 differ from the signed manifest fails
  verification (all candidate manifest, pin, bound-artifact, Merkle-leaf, extra-pin, and kit reads
  open nonblocking and verify regular-file type and bounded/capped byte size via `fstat` before
  calling `os.read`; `sign_assurance_manifest.py --verify` always defaults `--pin` to the trusted
  verifier installation's `ROOT/tools/release-publisher-pin.json`, never the candidate
  `--repo-root`). So does a manifest signed by any key other than the pinned one, or one with
  `key_scope: public_rebuild_fixture`. In `h00_audit.py --verify`, absence of bytecode caches under
  `vericull/`, `tools/`, `clouds/`, and `tests/` and exact canonical SHA-256 digests and
  trusted-installation byte equality of `public/LICENSE.txt` and `public/THIRD_PARTY_NOTICES.txt`
  are enforced unconditionally in the pre-execution hygiene check (and helper modules loaded via
  `load_module` compile directly from source bytes; the verifier's own installed `vericull.core`
  package uses standard Python imports), while overlapping signed SHA-256 pins against signed
  `manifest.json` are additionally enforced in every authenticated signed `--verify` invocation
  (local and external `--repo-root` alike; deleting or mutating either file rejects the candidate
  with `executions_started: 0`).
- `--skip-signed-manifest` is rejected unless paired with `--verify` (exits `2` before any report
  generation or file write), and is rejected unconditionally for any external `--repo-root`
  candidate BEFORE calling `build_report()` (exits `1`, `executions_started: 0`, starting zero
  compilers, loaders, or subprocesses). On a local checkout (`repo_root == ROOT`), `--verify
  --skip-signed-manifest` never yields `"verify": "ok"`, never claims
  `SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED`, marks both P6 and P7 `PARTIAL_SIGNATURE_SKIPPED` (with P6
  `verification_mode: "UNSIGNED_CLOUD_WITNESS_RECORDS_ONLY"`), and exits `3` (`ok_unsigned_skipped`)
  when the replayed report matches disk or `1` (`MISMATCH`) on mismatch. The internal child entry
  point `--internal-snapshot-report` carries an accidental-invocation guard (matching snapshot root
  plus a same-user `0600` per-run token file; this enforces same-user parent/child invocation
  consistency rather than cross-process cryptographic authentication, and parent verification
  output remains distinct from child report output).
- On native Apple Silicon (`arm64`) macOS, Phases 5, 7, 8, and 9 all read
  `public/audit/libvericull_core.dylib` once, verify those exact bytes against the hardcoded pinned
  SHA-256 (`681e20a4…0182`), write the verified bytes into a private temporary directory, and call
  `ctypes.CDLL` exclusively on that copy (zero-TOCTOU). On Linux and Intel (`x86_64`) macOS, the
  checked-in `arm64` dylib is never loaded.
- **Publisher staging precondition:** Publisher-mode write commands (`sign_assurance_manifest.py --sign`,
  `build_kit_bundles.py`, `build_witness_kit.py`, `build_open_refutation_kit.py`, `h00_audit.py`
  without `--verify`) require exclusive publisher control of the destination repository tree for
  the duration of publication. Each output is staged inside a publisher-exclusive `0o700` staging
  directory on the destination filesystem (addressed via retained `root_fd`/`O_NOFOLLOW` — or a
  descriptor-anchored root walk with `O_NOFOLLOW` for external manifest destinations — and
  `stage_fd`), fsynced and re-read verified before `os.replace(..., src_dir_fd=stage_fd, dst_dir_fd=parent_fd)`
  (`build_open_refutation_kit.py` leaves a byte-identical archive untouched and prunes older
  slugged archives only after atomic publication succeeds). Bundle/sidecar publication in
  `build_kit_bundles.py` is atomic per file (not pair-atomic across crashes between the two
  replacements) with staged-byte-verified rollback on second-promotion failure; always run
  `tools/build_kit_bundles.py --verify` after publication (including after any interrupted run)
  before exposing a rebuilt directory. (`tools/run_phase9_cleanroom_merkle.py`'s publisher-mode
  `write_pair_atomic` uses pathname `mkstemp` with staged-byte readback verification before
  `os.replace` and staged-byte-verified rollback rather than `root_fd`/`0o700` staging.)
- **Verification scope notes:** `tests/run_counterexamples.py` (Python/native 92-case runner covering 34/34 native sweeps, 9/9 ABI-402 issuance adjudications, 7/9 also ABI-401 legacy replay adjudications, and 7 Python-only expected rejections) and `tests/counterexamples.test.mjs` + `tests/verifier.test.mjs` (Node.js runner referenced in signed P1 evidence) both run under `make verify-all` and `.github/workflows/ci.yml` (`tests/counterexamples.test.mjs` and `tests/verifier.test.mjs` also run under `make test`); neither is invoked or hashed inside `h00_audit.py` (which derives P1 from the signed adversarial benchmark report). The pre-export OPSEC scanner is a publisher-side check outside the public CI workflow; public users can inspect all exported files and archive members directly.
- Corpus and generator SHA-256 pins are checked in every mode. A corpus or generator that differs
  from its pin fails, with or without git history.
- The git pre-commit check never reports success when it could not run. Both Phase 5 and Phase 7
  runners report `null` with a reason, and `--require-git-precommit` turns that into a non-zero exit.
- `verify_report()` never rewrites a report. It rejects `precommit_git_verified: false` (and Phase 5
  `git_blob_verified: false`) always, and rejects `null` when the local git check passed or when git
  proof is required.
- The refutation kit is rebuilt from a SHA-256-pinned sealed evaluator copy; a changed copy fails.
- The attestation chain enforces two distinct checks: (1) tampering with, removing, or reordering
  any epoch inside a single signed `attestation-chain.json` breaks its hash chain or Ed25519
  signatures and fails `tools/run_phase15_attestation_chain.py --verify`; (2) verifying append-only
  continuity between two separately signed releases requires an externally retained checkpoint
  passed via `--prior-head <seq>:<sha256>` and/or `--prior-chain <prior.json>` to BOTH
  `tools/h00_audit.py --verify --require-prior-checkpoint` and
  `tools/run_phase15_attestation_chain.py --verify`. `make verify-all` wires both checks against
  `PRIOR_HEAD` (defaulting to Epoch 15 `15:8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041`;
  independent verifiers should override `PRIOR_HEAD` or pass `--prior-chain` from outside the
  candidate tree), and `.github/workflows/ci.yml`'s `release-checkpoint-gate` job on `v*` tags
  strictly requires external repository variable `vars.VERICULL_PRIOR_ATTESTATION_HEAD` with zero
  in-repo fallback.
- Non-finite numbers, duplicate JSON keys and invalid UTF-8 are refused, not repaired.
- `clouds/aws/witness_ec2.sh` refuses to run without an explicit IAM ARN allowlist, matches it as
  a whole string via Python `re.fullmatch` (immune to substring and unbalanced-parenthesis bypasses),
  and refuses the account root identity.

## What a signature does not mean

A valid signature shows that an artifact is the one the publisher sealed. It is not an approval by
a human auditor (`human_auditor_decision` is `null`), not an accreditation
(`NOT_ACCREDITED_DRY_LAB_ONLY`), and not evidence of field exploitation
(`field_exploit_execution` is `0`).
