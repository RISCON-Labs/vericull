# Changelog

## 5.0.1 — Changes since 5.0.0 (source prepared, not signed yet)

- **ABI 500 no longer decides what its lexer cannot classify.** v5.0.0 certified a false absence claim (`VERIFIED_STATIC_INVARIANT`) and culled true findings on the lexer blind spots documented under `LIM-02` and section 6.6 item 17 of [known limitations](./KNOWN-LIMITATIONS.md). The lexer now marks those bytes as in doubt (a file resolved to `VERICULL_LANG_AUTO`; a `??/` or `??'` trigraph in C and C++; a single quote directly behind an identifier in C, C++, Go and TS/JS; a regular-expression candidate and a JSX opener in TS/JS), and the sweep holds a claim whose needle touches them: `QUARANTINED_GUARDED_PATH`, `lexer_ambiguous = 1`, no claim passed. Byte classes, the report layout and the seal formula are unchanged; no parser was added. The C11 library, the Python port and the JavaScript port return the same report (`native/vericull_v5_lex.inc`, `native/vericull_v5_lexaux.inc`, `native/vericull_v5_ac.inc`, `vericull/core_v5_lex.py`, `vericull/core_v5_lexaux.py`, `vericull/core_v5_sweep.py`, `public/scripts/verifier-core-v5*.js`).
- New tests: `tests/v501-lexer-hold.test.mjs` with `tests/fixtures/v501-lexer-hold.json` (20 records that v5.0.0 decided wrongly, 11 controls whose result is unchanged) and new cases in `native/example_c_smoke_v5.c`. On the v5.0.0 tree three of the four tests in that file fail.
- Behaviour change for callers: a record whose grammar resolves to `VERICULL_LANG_AUTO` (unknown extension and no `language`) is held whenever a claim needle occurs in the source. Pass `language` or a known extension to have it decided.
- The ABI 401/402 engine is not changed; the signed v4 evidence replays it. Its receipts keep the documented blind spots.
- Phase 18 on Linux: a compiler link that leaves the directories bound by the bubblewrap sandbox (`/usr/bin/clang` through `/etc/alternatives` on Debian and Ubuntu) is resolved before the sandbox is entered (`resolve_sandbox_executable` in `vericull/semantic.py`, used by `vericull/exec_witness.py`). `tools/probe_phase18_linux.py` now records the titles of the failed tests. The hosted Linux result of this change has not been observed yet.
- `/api/v1/health` reports `release_version` next to `version` (the v4-compatible core string, still `4.0.0`). Page titles, `llms.txt` and `tools/check_site.mjs` take the release number from the signed v5 manifest instead of a literal.
- `native_v5_source_sha256` changes with the engine sources. `vericull/v5_source_manifest.json` and the pin in `public/scripts/verifier-core-v5-receipt.js` carry the new value; v5.0.0 receipts carry `814a869b…5ebd61`.
- Signing: every file under `public/audit/` and `public/releases/` is byte-identical to v5.0.0. The checks that compare the checkout with that evidence fail until the publisher regenerates and signs it for v5.0.1.

## 5.0.0 — Changes since 4.0.1

- Phase 17 adds the ISO C11 engine (ABI 500), corresponding Python and JavaScript implementations, integer quorum checks and v5 receipts. The ABI 401/402 implementation remains available for historical replay.
- Phase 18 adds semantic evidence checks, an evaluation corpus and a separate template-disjoint holdout. The recorded 48-case project holdout has 31 normalized templates in common with training. Source alone found 0/24 positive cases. With supplied evidence the evaluator found 23/24 and reported zero false positives. See [Phase 18](./public/audit/phase18-semantic-cve-report.json).
- Phase 19 adds recorded build provenance, two Linux x86-64 build witnesses, a confidential-compute attestation and transparency records. The records identify the original builds. See [Phase 19](./public/audit/phase19-supply-chain-tee-report.json).
- Phase 20 adds seven business-specific gates, a numeric evidence gate and an MCP server. The Worker adds token revocation and rate limiting. The [v5 assurance manifest](./public/audit/v5-assurance-manifest.json) binds 18 artifacts, references a 62-leaf Merkle dossier and records epochs 17 through 20 extending the v4.0.1 epoch 16 head.
- This checkout brings the v4.0.1 public verification targets, distribution notices, build constraints and CI portability changes forward. Historical SDK archives retain their original signed bytes. See [known limitations](./KNOWN-LIMITATIONS.md).

## [4.0.1 — Public Clean-Room Release & Contract Redaction Reseal] (2026-11-26)

Append-only public release candidate reseal of the private sealed `v4.0.0` commit `7182e37` for `RISCON-Labs/vericull` (GitHub tag `v4.0.1` is created only after all three hosted CI jobs pass; `v4.0.0` is intentionally not tagged). Supersedes `v4.0.0` `public/audit/assurance-manifest.json` (file SHA-256 `ef92491e98021de996f77761545c5ddd4c02af2b8720cd71c84efc218919dc21`; the superseded file itself is excluded from this export, and neither Epochs 1–15 of `attestation-chain.json` nor the 3 sealed tarballs record an `integration-contract.json` entry, though any copy of `v4.0.0` `assurance-manifest.json` or `merkle-dossier.json` downloaded from the live site prior to the `v4.0.1` cutover would have carried the pre-redaction digest).

**Signed-artifact delta vs `v4.0.0` (`7182e37`):** Among the 37 direct Ed25519-signed assurance-manifest entries, 5 changed for this redaction reseal — `docs/audit/integration-contract.json` (lines 60–66: unpublished internal gateway routing identifiers and internal USD spend figures replaced with explicit non-fabricated `[REDACTED: internal routing]` and `[REDACTED: internal spend]` markers plus a `redaction_note` citing the superseded `v4.0.0` manifest SHA-256), `public/audit/merkle-dossier.json` (42-leaf RFC 6962 Merkle root `f661034f76964a17d534b67038d4b103a4f102aeff9009fb66a2c24b2de6bb62`, file SHA-256 `4253bd6aa065b8633759256923496284653eaae805a84778d8fd30f2aec833cd`), `public/audit/phase9-cleanroom-merkle-report.json`, append-only 16-epoch `public/audit/attestation-chain.json` (preserving Epochs 1–15 verbatim via `--prior-chain` and `--prior-head 15:8a54520e…1041`, appending Epoch 16 `P16-PUBLIC-REDACTION-RESEAL` with chain head `854ca9224d20f5345deacec184cf38933b4cabd02b151c5936f23915c2ddf6d4`, file SHA-256 `5f0d280658c73da2836842176d5ca39184c0999b287508a80d0c2f239355adf1`), and `public/audit/h00-audit-report.json` (file SHA-256 `a2a7b26d3a2defecb1714d34a6a22d44c65b6f757a377038080d3f8c88996913`, updating P6 `verification_mode` to `SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED`) — bound under the resealed 37-artifact Ed25519 `public/audit/assurance-manifest.json` (file SHA-256 `2f62e080924dfdf7276fe5bb4392a9e4cff39a4b3e90fd982b54b66614359ded`) with the same pinned publisher key (key fingerprint `01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09`). All 32 other direct manifest entries (pre-committed S-PUB and 512-case corpora, oracles, formal verification reports, benchmarks, defect ledger, SBOMs, WASM, cloud witness runs, dossiers, `public/releases/manifest.json`, SDK, witness kit, and refutation kit) remain byte-identical to `7182e37`; engine sources, GBDT model, remaining corpora, `THIRD_PARTY_NOTICES.txt`, and `public/audit/libvericull_core.dylib` (SHA-256 `681e20a4…0182`) are bound transitively via Merkle leaves / SHA-256 pins inside signed artifacts and likewise remain byte-identical to `7182e37` (see `KNOWN-LIMITATIONS.md` §6.6 for the signed-wording errata tracked for `v5.0.0`).

**Unsigned public-export packaging, verifier hardening, and test changes relative to `7182e37`:**

### Removed

- `public/domainre/` English pages and the proprietary binary-reader engine bundle (including a third-party Pyodide and Capstone WebAssembly distribution, about 17 MB). Pages that link to `/domainre/` resolve on the live site only; `npm run check` and the domain-engine and release-builder tests in `npm test` are not green in this export. `make verify-all` does not depend on the bundle. See `KNOWN-LIMITATIONS.md`, section 7.
- Local build output, caches and deployment configuration (virtual environment, `build/`, `__pycache__/`, Wrangler state and `wrangler.json`, `native/*.dylib`) are not part of the export and are now listed in `.gitignore`.

### Sanitized (publisher-environment values, no behaviour change beyond what is stated)

- `clouds/aws/witness_ec2.sh`: removed the default IAM allowlist that named the publisher's AWS account ID and renamed default profile/tags from an internal codename to `vericull-witness` / `VERICULL-Witness`. The script now fails closed unless `VERICULL_WITNESS_ALLOWED_ARN_REGEX` is set.
- `tests/negative-controls.test.mjs`: the witness-runner fixture ARN now uses the documentation account `123456789012`, and all verifier/parser Python subprocesses use `-I -B` isolation (only the two explicit bytecode-hygiene negative controls in `NC-23` and `NC-29b` compile temporary `.pyc` fixtures into isolated temp directories).
- `tools/run_phase13_zero_egress_drills.py`, `tools/run_phase14_capability_pinning.py`, `tools/run_phase15_attestation_chain.py`: the error-text redaction helper no longer hard-codes the publisher's local volume path; an extra prefix can be supplied with `VERICULL_REDACT_PREFIX`.
- `CHANGELOG.md`: replaced internal tool/project codenames and publisher-environment references in historical entries, and clarified LLM-assisted review labels.

### Changed

- **Three defects that only hosted CI could show are fixed in unsigned verifier and test code.** Until this tree ran on GitHub-hosted Ubuntu and macOS runners, the full verification pipeline (`make verify-all`) had run only on one Apple Silicon macOS host; the Linux x86-64 witness runs recorded in the assurance reports covered engine builds, not this pipeline.
  - `tools/run_phase10_diversity_sbom.py` (`--verify`): the cross-ISA step required the verifying host to differ from the recorded Linux x86-64 witness, so every x86-64 host failed H-00 with `live cross-ISA verification requires distinct architectures`. On a host that has the witness ISA the verifier now pairs the live build with the recorded local build of the other ISA (live x86-64 against recorded ARM64) and also requires bit-exact equality with the recorded witness digests. The ARM64 path is unchanged, and a host whose ISA matches both recorded sides still fails closed. The result reports the pair it used in `cross_isa_live_pair`.
  - `tests/negative-controls.test.mjs` (`runPy`): inline Python now goes in on stdin. One `NC-29b` program is about 145 KB, which exceeds the Linux limit of 128 KiB for a single argument (`MAX_ARG_STRLEN`), so `python3 -c` failed with `E2BIG` on Linux and the control never ran there.
  - `.github/workflows/ci.yml` and `Makefile`: the verifier unit suite generates throwaway keys with `vericull keygen`, which refuses to run without the optional `cryptography` package unless the explicit test-key mode is set. The suite step in CI and the `node --test` line of `verify-all`, `verify-all-auto` and `test` now set `VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS=1`, so the documented standard-library-only verification path holds on a Python without `cryptography`. Production signing still refuses that mode.
- **Hosted CI and `make verify-all` now require Node.js 24 or newer.** The first hosted run of this tree on Node.js 22.23.5 failed the external-oracle step on all three legs: the runtime's WebCrypto accepted the O1 negative vector `RFC8032-NEG-SMALL-ORDER-IDENTITY`, while Node.js 24/26 and the sealed Python verifier reject it. `.github/workflows/ci.yml` moves from Node.js 22 to 24, `README.md` and `SECURITY.md` state the new minimum, and `KNOWN-LIMITATIONS.md` §6.6 #19 discloses that the hash-pinned `public/scripts/verifier-core.js` has no small-order check of its own (fix scheduled for the next reseal).
- **`make verify-all` no longer needs a YAML parser.** The workflow-syntax check that ran `ruby -ryaml` or `import yaml` inside `verify-all` / `verify-all-auto` moved to a separate publisher-only target, `make lint-workflow`, which fails closed with a clear message when neither Ruby nor PyYAML is present. The offline verification path is again Python standard library only, as `README.md` states. Documentation-only corrections in the same pass: `KNOWN-LIMITATIONS.md` `LIM-02` keeps only the signed-ledger examples inside the 32-case parenthetical, §6.5 now discloses that the hash-pinned engine sources report `4.0.0` at runtime, the reversed-span wording in `README.md` and §6.6 #9 matches `vericull/core.py` and `src/worker.js`, and `README.md` states that `input_sha256` is signed in `vericull.suite-receipt.v4.1` receipts.
- **`NC-21` split into `NC-21a` / `NC-21b` with a 3-state pre-commit check.** The pre-commit git commits (`3b93bd779413b7c90e57c0d6df4218455128545a` for the S-PUB corpus, `15c89a78b369c98b649dcb0ba574ef74424d73bb` for the 512-case corpus, `accf01c85cd344bad3cced665f700e45ca66b5af` for the oracle dataset) exist only in the private repository. Both `tools/run_phase7_spub_eval.py` and `tools/run_phase5_calibration_redteam.py` now read the corpus and generator bytes once (running generators and Node.js replay against private copies of those exact bytes), probe the commit object via `git cat-file --batch-check=%(objecttype)` (distinguishing `present`, explicit `absent` / `missing`, and failing closed on launch/odb `error`), expose `--require-git-precommit` (exiting `2` with structured JSON in clean-room), enforce `live_git_verified` strictly in callable `verify_report()`, normalize `"native"` to `"native_checked_in"` in Phase 5 `--verify` runtime rosters after independently validating the sealed `executed_cases` roster, validate `libm_expf_ulp_discrepancies` bit-for-bit and `exact_bit_parity_ok` types in Phase 5 and exact `parity` / `negative_controls` schemas in Phase 7, and emit `precommit_git_verified` (`true` or `null`, never `true` when absent), `precommit_git_reason: "commit_object_absent_cleanroom"`, and `precommit_status` in `--verify` output (Phase 5 runs in `cross_platform_or_archive_semantic` mode in a public checkout). Phase 7 `NC-P7-1` invokes the production `_verify_git_precommit_blobs` verifier directly on a synthetic git repo (clean pass + mutated blob rejection), and `verify_report()` strictly validates the sealed `runtimes_executed` roster and all 72 case row shapes/IDs/ULP fields before applying the unified `<= 2 ULP` (`LIM-08`) rule and reporting separate `published_max_ulp` and `replayed_max_ulp` fields. Corpus and generator SHA-256 pins stay fail-closed in every mode (`NC-21a`). `NC-21b` is an explicit skip, not a pass, in a public checkout.
- **Zero-TOCTOU Darwin dylib pre-load authentication, isolated fresh builds & CI workflow (`.github/workflows/ci.yml`, `.gitignore`, `tools/run_phase7_spub_eval.py`, `tools/run_phase5_calibration_redteam.py`, `tools/run_phase8_minimax_counterexamples.py`, `tools/run_phase9_cleanroom_merkle.py`, `native/Makefile`).** On macOS, Phases 5, 7, 8, and 9 all read `public/audit/libvericull_core.dylib` once, verify those bytes against the hardcoded pinned SHA-256 (`681e20a4…0182`), record the single-read digest without reopening the path, write those exact bytes into a private temporary directory, and call `ctypes.CDLL` exclusively on that copy. Phase 8 also reads its report once so `report_sha256` hashes the exact verified bytes. Fresh native compilation in Phases 5, 7, and 8 honours `$CXX` and enforces `-ffp-contract=off` (leaving the sealed witness-kit member `tools/run_adversarial_benchmark.py` byte-identical to `7182e37`); Phase 7 compiles in an isolated temporary directory and refuses rogue sibling `native/vericull_core.h`. Phase 8 reports `skipped_runtimes`, `partial_replay`, and `ok_partial_platform` consistently with Phases 5, 7, and 9 on non-Darwin hosts. `native/Makefile` sets `.DEFAULT_GOAL := all`, enforces mandatory `-Wall -Wextra $(WERROR) -std=c++17`/`-std=c11`/`-ffp-contract=off` via `override`, omits `-Werror` by default (`WERROR ?=`; CI sets `WERROR=-Werror`), and fails closed if `native/vericull_core.h` exists. `.github/workflows/ci.yml` updates the Ubuntu 24.04 GCC/Clang + macOS 15 AppleClang matrix (pinned full commit SHAs, Z3 installation, unprivileged userns sysctl, `WERROR=-Werror`, `tools/check_nc_tap.py --expect-state absent`, 60-minute timeout); `.gitignore` updates ignore rules for build outputs and removes internal workflow directory entries.
- **`tools/h00_audit.py`, `tools/sign_assurance_manifest.py`, `tools/build_witness_kit.py`, `tools/build_open_refutation_kit.py`, `tools/build_kit_bundles.py` & `tools/build_releases.py` hardening.** `h00_audit.py` sets `sys.dont_write_bytecode = True`, compiles helper modules loaded via `load_module` directly from source bytes read from disk (never executing `.pyc` caches from the candidate tree or `load_module` helper loads), rejects `--skip-signed-manifest` without `--verify` (exit `2`) and rejects `--verify --skip-signed-manifest` on any external `--repo-root` candidate BEFORE calling `build_report()` (exit `1`, `executions_started: 0`), guards `--internal-snapshot-report` with matching snapshot root + same-user `0600` per-run token file (accidental-invocation guard), runs unconditional stdlib-only error-reporting, cycle-safe `os.scandir` tree hygiene strictly BEFORE loading `sign_assurance_manifest.py` or importing `vericull.core` (recursively rejecting any `__pycache__` directory, `*.pyc` file, broken or cyclic directory symlink, or unreadable subdirectory under `vericull/`, `tools/`, `clouds/`, and `tests/`, plus verifying the exact canonical SHA-256 digests and trusted-installation bytes of `public/LICENSE.txt` and `public/THIRD_PARTY_NOTICES.txt` with confined-reader `read_error:<errno>` handling), uses nonblocking fstat-capped regular-file reads for the manifest envelope, Merkle leaves, extra pinned files, and candidate helper comparisons, checks overlapping signed extra pins against already-retained verified/Merkle bytes, validates every check row of the exact 6-oracle / 57-check external-oracle roster (`O1`..`O6`, unique IDs, exact per-check expected runtime sets including all 24 three-runtime `native` checks, per-runtime `pass: true` and empty `mismatched_fields`, `parity_ok: true`, recomputed 57/57 totals), enforces `clean_copy_baseline.all_pass is True` and exact per-ID mode/target/status-vector contracts across all 9 controls `NC-OR-01..09`, constructs its private snapshot from an empty directory using ONLY authenticated signed/Merkle bytes plus an explicit per-file allowlist (`TRUSTED_HELPER_FILES`, zero `os.walk` or recursive directory copy even when `repo_root == ROOT`), executes `build_report()` inside a fresh isolated child interpreter rooted at `snap_root` emitting canonical JSON strictly on stdout, separates P6 record coverage from signature verification (emitting `SIGNED_CLOUD_WITNESS_RECORDS_VERIFIED` only after Ed25519 authentication and downgrading both P6 and P7 to `PARTIAL_SIGNATURE_SKIPPED` with P6 `UNSIGNED_CLOUD_WITNESS_RECORDS_ONLY` on local `--verify --skip-signed-manifest`), requires all 7 pillars to equal `PASS` before emitting `verify: "ok"` / exit `0` on signed `--verify` (returning `verify: "PARTIAL"` and exit `1` otherwise), exits `3` on matching local unsigned replay (`1` on mismatch), parses all JSON inputs with strict duplicate-key/non-finite rejection, requires all four publisher trust-pin keys, and catches unexpected exceptions as structured JSON errors. `sign_assurance_manifest.py` compiles `vericull/core.py` and `tools/run_phase9_cleanroom_merkle.py` directly from UTF-8 source bytes (never reading `.pyc` bytecode caches, matched by source-only helpers in `build_witness_kit.py`, `build_kit_bundles.py`, `build_open_refutation_kit.py`, and both `--self-test` child probes), defaults `--pin` strictly to the trusted verifier installation (`ROOT/tools/release-publisher-pin.json`, never `--repo-root`), opens candidate files (including the publisher pin) nonblocking with fstat type/size checks, descriptor `OSError` translation (`read_error:<errno>`), and manifest envelope caps, removes any default local key path (requiring explicit `--key-file` with `--sign`), enforces exact canonical v4.0.x path rosters across all 6 extra-pin inventory sources and per-component SHA-256 coverage in `sbom-cyclonedx.json`, exports shared strict `verify_manifest_envelope()` used by both kit builders (which retain one `cand_root_fd` in `--verify` and authenticate the signed manifest BEFORE reading candidate archives or rebuilding from confined `O_NOFOLLOW` size-limited inputs, with `build_witness_kit.py` removing any unconfined fallback and `build_open_refutation_kit.py` also confining publisher writes under `pub_root_fd` via atomic `0o700` staging/publish-before-prune, translating candidate descriptor I/O errors into structured exit-1 `MISMATCH` JSON naming the failing relative path), signs atomically via a publisher-exclusive `0o700` staging directory under `root_fd`/`O_NOFOLLOW` (and descriptor-anchored root walk for external outputs) verified from the staged descriptor before `os.replace` (rejecting destinations overlapping direct bound artifacts, transitively bound Merkle/release inputs, pin, or signing key, rejecting raw `..` components on `--manifest` before lexical normalization, and classifying explicit `--manifest` paths lexically before symlink resolution), and enforces its full `--self-test` suite (including same-length 1-byte digest tamper in `NC-SM-1`, parent-directory snapshot cleanup checks in `NC-SM-9`, CLI `main()` single-read `manifest_sha256` verification in `NC-SM-10`, independent 37-path verification in `NC-SM-11`, and same-descriptor positive + zero-`os.read` verification for both oversized artifact and oversized manifest plus timeout-bounded child FIFO positive-read + zero-read checks in `NC-SM-12`). `tools/build_kit_bundles.py` builds (staging both archive and `.sha256` sidecar with per-file atomic promotion, immediate ownership cleanup, and best-effort rollback on second-promotion failure; callers must run `--verify` before exposing a rebuilt directory), verifies, and safely extracts standalone redistribution bundles (`public/releases/bundles/*-dist.tar.gz` and `.sha256` sidecars), binding each shipped outer digest against both `public/downloads/index.html` and `public/ko/downloads/index.html` while handling raw-text/RCDATA elements (including rejecting `<noframes>` and consume-to-EOF `<plaintext>`) both outside and inside `<template>`, tracking exact `"html"`/`"svg"`/`"math"` namespaces, namespace-specific HTML integration points (`encoding`-checked MathML `<annotation-xml>`), HTML5 foreign-content breakouts, and foreign-ancestor `inert`/`hidden` suppression, permitting only plain inline SVG icon primitives while rejecting unsupported foreign markup fail-closed, rejecting misnested suppressed end tags, inline `style` attributes on `#pkg-h00-assurance` and all descendants (including `<svg>`, `<template>` and its descendants, and raw-text starts), self-closing non-void HTML tags both outside and inside `<template>`, `<base>` elements, and decoy `download=` attributes, capping incremental `GzipFile.read()` calls to `min(chunk_size, remaining + 1)`, rejecting candidate sidecar mutations, and providing `--extract-kit` (documented in trusted `SECURITY.md` and `README-VERIFY.txt`) to walk the caller-supplied absolute path component by component from `/` with `O_NOFOLLOW` (rejecting `..` and all caller-supplied symlinks fail-closed; explicitly validating and re-verifying only root-owned macOS `/var`/`/tmp`/`/etc -> private/*` system aliases) through a verifier-owned non-group/world-writable parent directory (allowing only root/owner non-writable or root-owned sticky strict ancestors), perform single-read bounded regular-file authentication and safe in-memory extraction directly from retained bytes into a fresh `0700` directory created via `parent_fd` while keeping live open descriptors and recording post-write `(st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)` file identities, re-verify every ancestor and validated alias binding, `dest_dir.name -> dest_id`, exact directory member rosters, subdirectory bindings, file 5-tuple identities, and file contents read back through the retained `O_RDWR` descriptors (no blocking pathname reopen) against the retained authenticated archive while all descriptors remain open before exit `0`, and on any failure (including right after `mkdir(dest)` or member-directory `mkdir`) keep `dest_fd` open through the final `rmdir` decision and perform identity-verified cleanup (distinguishing member cleanup inside pinned `dest_fd` from destination-name removal with external ancestor checks, and explicitly requiring exclusive writer/namespace control) reporting `"incomplete_cleanup": true` if any entry was replaced or could not be safely identified and removed (zero pathname-based `shutil.rmtree`). `tools/run_phase15_attestation_chain.py` removes any default local signing-key path, writes signed chains atomically (sibling temp file + post-write `verify_chain_doc` + `os.replace`), and requires both `VERICULL_PUBLISHER_BUILD=1` and explicit `--key-file` with `--sign`. `tools/run_phase9_cleanroom_merkle.py` calls `os.fsync` and verifies exact staged-file readback bytes on both temporary files before the first `os.replace`, raises an explicit inconsistent-pair `Phase9Error` if rollback replacement fails, and closes open descriptors and unlinks sibling temp files unconditionally in an outer `finally` block across both `mkstemp` calls and rollback paths. The 18 listed mutating release/audit CLIs (`build_releases.py`, `build_witness_kit.py`, `build_open_refutation_kit.py`, `build_kit_bundles.py`, `h00_audit.py`, `sign_assurance_manifest.py --sign`, `run_formal_verify.py`, `run_phase5_calibration_redteam.py`, `run_phase6_vva.py`, `run_phase7_spub_eval.py`, `run_phase8_minimax_counterexamples.py`, `run_phase9_cleanroom_merkle.py`, `run_phase10_diversity_sbom.py`, `run_phase11_binary_formal.py`, `run_phase12_diff_fuzzing.py`, `run_phase13_zero_egress_drills.py`, `run_phase14_capability_pinning.py`, `run_phase15_attestation_chain.py --sign`) fail closed (exit `2` JSON) unless `VERICULL_PUBLISHER_BUILD=1` is set in non-`--verify` write paths; the six sealed SDK/witness-kit scripts and unsealed auxiliary/corpus generators remain unchanged (see `KNOWN-LIMITATIONS.md` §6.5).
- `Makefile` sets `.DEFAULT_GOAL := verify-all` (with `trap` cleanup so failed runs never leave native build outputs behind), uses token-exact `$(filter ...)` to enforce `-I` / `-B` via `override`, guards mutating targets (`corpus`, `train`, `sync`, `dossiers`, `releases`) behind `VERICULL_PUBLISHER_BUILD=1`, verifies standalone redistribution bundles (`tools/build_kit_bundles.py --verify`) and passes `--expect-state absent` to `tools/check_nc_tap.py` in `verify-all` (the offline assurance subset; `.github/workflows/ci.yml` executes the same verification steps independently with matrix compiler settings and `fetch-depth: 0` plus an isolated `pip install --no-deps .` smoke test; `verify-all-auto` is provided for private full-history checkouts), and enforces exact skip-reason-code tokens, bailout rejection, and terminal summary counters (`--self-test` dynamic check tally).
- `tools/build_open_refutation_kit.py` builds the kit member from the frozen copy `tools/sealed/run_phase7_spub_eval.v4.0.0-sealed.py` (SHA-256 `79c2f9f17b96520aaa59abd5117db46ab9c314a6569431f334b6d15076c8d677`, checked fail-closed), so the signed refutation kit still reproduces byte for byte after the evaluator change.
- **`VERICULL_WITNESS_ALLOWED_ARN_REGEX` fullmatch, guest authenticated extraction, producer exit propagation, and log hygiene (`clouds/aws/witness_ec2.sh`).** Evaluates the allowlist via `python3 -I -B` `re.fullmatch` (immune to substring and unbalanced-parenthesis bypasses; invalid regex fails closed), authenticates the fetched witness kit archive inside the guest with bounded compressed-size (`16 MiB`), full decompressed tar-stream (`34 MiB`), aggregate expanded payload (`32 MiB`), member-count (`256`), per-file (`16 MiB`), path-length (`256 B`), component-length (`128 B`), path-depth (`16`), symlink/hardlink, duplicate-file/duplicate-explicit-directory, and file-as-directory preflight checks BEFORE creating `kit/` (emitting `VERICULL-KIT-MEMBER-FAIL`, which breaks the host polling loop immediately), captures the witness producer exit code instead of discarding it with `|| true` (emitting `VERICULL-WITNESS-PRODUCER-ERROR` without relaying a frame on nonzero producer exit), and omits caller ARN and allowlist regex from default diagnostics. The signed `cloud-runs.json` was produced with the sealed script.
- `tools/run_external_oracles.py` and `tests/oracle_negative_controls.py` were checked and not changed: they record the pre-commit SHA as a constant and make no git call, so they behave the same with or without `.git`.
- **`native/example_c_smoke.c` expanded C11 ABI 402 & sealed-replay smoke suite.** Added post-seal C11 regression controls covering ABI 402 ambiguous-buffer hold vs. zero-claim `CULLED_CLAIM` precedence, the test-local `checked_adjudicate_402_issuance` absence-span width precondition reference wrapper, and field-for-field `VericullReport` legacy replay verification against a fresh `vericull_adjudicate` call (`public/releases/vericull-oss-sdk-v4.tar.gz` retains the sealed copy; see `KNOWN-LIMITATIONS.md` §6.4).
- `README.md` and `CONTRIBUTING.md` gained public-repository sections (badges, offline verification with measured results, Phase/Epoch/Version mapping, delta summary, key fingerprint and v4/v5 compatibility), aligned the title wording with the evidence-adjudication gate contract, updated the installation quickstart to an isolated `.venv` with `pip==26.2.2` and `--build-constraint build-constraints.txt`, added explicit 0 Labs source-attribution and signature-scope clarifications, separated internal site-maintenance notes from the offline Quickstart, updated `CONTRIBUTING.md` with the `-B` / `VERICULL_PUBLISHER_BUILD=1` contributor instructions and `v4.0.x` integer-string erratum reference (`§6.6 #14`), and documented the ABI 402 absence-claim span precondition (`checked_adjudicate_402_issuance`), zero-claim precedence, ambiguous-buffer hold scope, `LIM-02` blind-spot relying-party review rules, and `VCVD` non-cryptographic comment erratum. The signed SDK archive keeps the sealed `CONTRIBUTING.md`, `Makefile`, `README.md`, `native/Makefile`, and `native/example_c_smoke.c` (`KNOWN-LIMITATIONS.md` §6.4).

### Added

- `KNOWN-LIMITATIONS.md`, `NOTICE` (Apache-2.0 NOTICE with `public/fonts/*` SIL OFL 1.1 attribution, S-PUB corpus provenance, and wheel-distribution boundary), `SECURITY.md`, `build-constraints.txt` (`setuptools>=61.0,<81` compatibility range for isolated `pip install --no-deps --build-constraint build-constraints.txt .`), `tools/check_nc_tap.py` (shared TAP/skip-contract verifier with `--expect-state {auto,absent,present}`), `tools/build_kit_bundles.py` and `public/releases/bundles/*-dist.tar.gz{,.sha256}` (standalone redistribution bundles wrapping each unchanged signed inner tarball with `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, and `README-VERIFY.txt`), and `tools/sealed/run_phase7_spub_eval.v4.0.0-sealed.py` (frozen sealed evaluator copy used exclusively by `build_open_refutation_kit.py`).

### Verification of this export (macOS arm64, 2026-11-26)

- `make verify-all`: exit 0. Counterexample fixture 92/92 (34/34 native sweeps, 9/9 native ABI-402 issuance adjudications, 7/9 also native ABI-401 legacy adjudications, 7 Python-only expected rejections); oracle negative controls 9/9 caught; H-00 audit `verify: ok`, 7/7 pillars `PASS`, signed 37-artifact manifest verified; `verifier.test.mjs` + `counterexamples.test.mjs` 35/35 pass.
- `node --test tests/negative-controls.test.mjs`: 31 tests, **30 pass, 0 fail, 1 skip**. The skip is `NC-21b` (`commit_object_absent_cleanroom`).
- The same results hold in a fresh `git init` clone of this tree: `run_phase7_spub_eval.py --verify` and `run_phase5_calibration_redteam.py --verify` print `precommit_git_verified: null`, and `--require-git-precommit` exits non-zero.

## Phase 16 reseals: Korean prose & font alignment (epochs 14–15, 2026-11-24)

No engine, model, corpus, or signed core code changed. Two append-only reseal epochs (`P16-KO-PROSE-FONT-RESEAL`, epoch 14; `P16-KO-PROSE-R2-RESEAL`, epoch 15) extended `public/audit/attestation-chain.json` from 13 to 15 epochs (head `8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041`) and refreshed the Ed25519 signature over the 37 bound artifacts in `public/audit/assurance-manifest.json`.

## Phase 16: unified VERICULL-AUDIT-PROTOCOL v1, 42-leaf full-tree RFC 6962 Merkle refresh, and 13-epoch append-only release seal (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Published unified `docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md` specifying the complete Phase 1 through Phase 16 offline air-gapped verification standard, RISCON Labs Manifesto anchor (verbatim KO/EN), `NOT_ACCREDITED_DRY_LAB_ONLY` / `composite_score: "none"` / `is_human_approval: false` / `human_auditor_decision: null` / `field_exploit_execution: 0` governance invariants, and disclosed limitations (`LIM-01` through `LIM-12`).
- Expanded the strictly acyclic RFC 6962 Section 2.1 binary SHA-256 Merkle transparency dossier (`public/audit/merkle-dossier.json` and `public/audit/phase9-cleanroom-merkle-report.json`) from `31` to `42` leaves by adding all non-circular Phase 10 through Phase 16 artifacts (`docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md`, `public/audit/phase10..14` reports, `public/audit/sbom-cyclonedx.json`, `public/audit/sbom-spdx.json`, `public/audit/vericull-zero-cap.wasm`, `tools/vericull_zero_cap_wasm.c`, and `tools/eval_phase14_wasm.mjs`; excluding `merkle-dossier.json`, `phase9-cleanroom-merkle-report.json`, `attestation-chain.json`, `h00-audit-report.json`, and `assurance-manifest.json` for strict acyclicity).
- Extended `public/audit/attestation-chain.json` append-only via `--prior-chain` from `12` to `13` epochs (`P16-UNIFIED-PROTOCOL`), preserving the signed Phase 15 12-epoch checkpoint (`12:97bdaf3d7d7c3368c0b87b4ec7b93e24da88f4758997c58530a22af56c0ea065`) verbatim and verifying cross-release prefix continuity live in `NC-29`.
- Bound `docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md` into `tools/h00_audit.py` (`P7`), `tools/sign_assurance_manifest.py` (`37` bound artifacts under `SIGNED_RELEASE_KEY`), all Phase 9-15 fail-closed pre-execution manifest authenticators, `docs/audit/ASSURANCE-DOSSIER.md`, and `tools/check_site.mjs`.

## Phase 15: continuous hash-chained Ed25519 attestation ledger & live dual-ISA cloud witness mesh (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Added Phase 15 hash-chained attestation orchestrator/verifier (`tools/run_phase15_attestation_chain.py` -> `public/audit/attestation-chain.json`):
  - **12-Epoch Hash-Chained Ed25519 Transparency Log (`riscon-audit-ledger/v1-compatible`):** Links Phases 4 through 15 with strictly monotonic `ledger_seq`, genesis `0*64`, per-entry `entry_sha256`, exact disk artifact byte/SHA-256 bindings, `is_human_approval: false`, `human_auditor_decision: null`, `composite_score: "none"`, and `SIGNED_RELEASE_KEY` Ed25519 signature signed via authenticated `vericull/core.py` (zero third-party imports in `--verify`, single-read auth across all `36` bound artifacts, strict JSON parsing of all bound `.json` files, sanitized errors, `0` stderr bytes).
  - **Live Dual-ISA Cloud Witness Mesh (`public/audit/cloud-runs.json`):** Refreshed live ephemeral AWS EC2 ARM64 (`ap-northeast-2`) and Azure VM x86-64 (`koreacentral`, `--delete-empty-rg`) `MATCH` witness runs (`0` leftover cloud resources verified) and wired `4/4` live negative controls (`NC-P15-1..4`) into `NC-29`, `tools/h00_audit.py`, `tools/sign_assurance_manifest.py` (`36` bound artifacts), bilingual `/downloads/`, and `tools/check_site.mjs`.

## Phase 14: zero-day attack surface minimization & capability pinning (seccomp-bpf + 0-import WASM32) (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Added Phase 14 capability-pinning artifacts (`tools/vericull_zero_cap_wasm.c`, `tools/eval_phase14_wasm.mjs`, `tools/seccomp_vericull_probe.cpp`, `public/audit/vericull-zero-cap.wasm`) and orchestrator/verifier (`tools/run_phase14_capability_pinning.py` -> `public/audit/phase14-capability-report.json`):
  - **Minimal TCB Inventory:** Computes live single-read SHA-256, byte count, and LOC across all 6 core deterministic source files (`0` external runtime dependencies).
  - **Recorded Linux x86-64 `seccomp-bpf` Witness:** Binds Azure Ubuntu 24.04 x86-64 `SCMP_ACT_KILL_PROCESS` execution of unmodified `vericull_adjudicate_402` (`rc=0`, exact `OK verdict=4 action=2 stage=4 quorum=1 seal=0x7dca938191dab2cd`) under an explicit 17-syscall allowlist (`0` network/exec/open syscalls) with `3/3` kernel `SIGSYS` (`-31`) negative controls (`socket`, `execve`, `openat`).
  - **Live 0-Import Freestanding WASM32 Replay:** Pure-stdlib WASM binary parser proves `import_count == 0` and absence of any Import section (`section id == 2`) on `public/audit/vericull-zero-cap.wasm` (`5,017` B), and Node.js instantiates it live with an empty import object `{}` across 6 FNV-1a64/SplitMix64 vectors, 124 binary32 Wilson pairs, 6 malformed VC-R02 trees, and all 77 adjudications via shared `compare_wasm_adjudications` (`0` divergences, `<= 1` ULP) after single-read authentication of all `35` manifest-bound artifacts, strict JSON parsing of all bound `.json` files, Merkle core leaf checks, and runner/source SHA-256 verification (`executions_started: 0` on any pre-exec failure, sanitized error output across all CLI/build/verify paths, `4/4` live negative controls `NC-P14-1..4` wired into `NC-28`, `tools/h00_audit.py`, `tools/sign_assurance_manifest.py` `35` bound artifacts, bilingual `/downloads/`, and `tools/check_site.mjs`).

## Phase 13: isolated zero-egress red/blue containment drills (Seatbelt + Linux unshare --net) (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Added Phase 13 zero-egress containment drill orchestrator/verifier (`tools/run_phase13_zero_egress_drills.py` -> `public/audit/phase13-containment-report.json`):
  - **Live Local Zero-Egress Kernel Sandbox Drills:** Directly enforces macOS Seatbelt `(version 1)(allow default)(deny network*)(deny file-write*)` (or Linux `unshare -rn`, zero fallback to unverified outer sandboxes) from single-read authenticated in-memory `vericull/core.py` (all `33` manifest-bound artifacts authenticated and every bound `.json` strict-parsed pre-exec, zero double-opens), aborting before drills if outbound TCP `1.1.1.1:443` or UDP `1.1.1.1:53` is not kernel-denied, and verifying `7/7` contained adversarial drills (`D1` JSON recursion bomb, `D1b` duplicate key, `D1c` non-finite `NaN`, `D2` `10,752,000`-byte `> 10 MiB` buffer sweep, `D3` cyclic GBDT, `D4` spoofed Ed25519 signature, `D5` live `vc.adjudicate_record` -> destructive-action circuit breaker observing `callback_invocations: 0`, `auto_executed: 0`, `human_auditor_decision: null`).
  - **Recorded Linux x86-64 Network Namespace Witness:** Binds Azure Ubuntu 24.04 x86-64 `unshare --net` witness (`egress_blocked: true`, exact `egress_errno: 101` `ENETUNREACH`, `7/7` drills contained including `10,035,200`-byte `10.04 MB` recorded D2 sweep) and `4/4` live negative controls (`NC-P13-1..4`, wired into `NC-27`, `tools/h00_audit.py`, `tools/sign_assurance_manifest.py` `33` bound artifacts, bilingual `/downloads/`, and `tools/check_site.mjs`).

## Phase 12: adversarial protocol & parser differential fuzzing (libFuzzer, AFL++, live ASan+UBSan replay) (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Added Phase 12 fuzzing & differential-fuzz orchestrator/verifier (`tools/run_phase12_diff_fuzzing.py` -> `public/audit/phase12-fuzzing-report.json`):
  - **Recorded Linux x86-64 `libFuzzer` + `AFL++` Witness:** Binds Azure Ubuntu 24.04 x86-64 Clang `libFuzzer` (`-fsanitize=fuzzer,address,undefined`) across 3 targets (`20,897,933` total executions: `10,097,745` + `10,424,191` + `375,997`; `0` crashes, `0` ASan/UBSan findings, live heap-OOB control caught), `AFL++ 4.09c` (`104,961` execs, `42.78%` bitmap coverage, `624` corpus, `0` saved crashes/hangs, live crash control `crashes: 1` caught), and Linux 1,024-input differential replay across GCC/Clang/Python (`0` divergences).
  - **Live Local ASan+UBSan Differential Fuzz Replay:** Compiles unmodified `native/vericull_core.cpp` and `tools/cleanroom_spec_verifier.c` fresh under `-fsanitize=address,undefined -fno-sanitize-recover=all` from single-read authenticated in-memory bytes (all `32` manifest-bound artifacts authenticated pre-exec, zero double-opens), replaying 1,024 multi-language adversarial inputs (C++17 vs Python, `0` divergences), 256 malformed VC-R02/R3-15 GBDT trees (`256/256` rejected), 256 Clean-Room C11 parser fuzz inputs (`0` sanitizer findings), and `4/4` live negative controls (`NC-P12-1..4`, wired into `NC-26`, `tools/h00_audit.py`, `tools/sign_assurance_manifest.py` `32` bound artifacts, bilingual `/downloads/`, and `tools/check_site.mjs`).

## Phase 11: binary-level formal & symbolic verification (LLVM IR, angr x86-64 ELF, ABI/import audit, Z3 QF_BV) (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Added Phase 11 binary-level formal & symbolic verification orchestrator/verifier (`tools/run_phase11_binary_formal.py` -> `public/audit/phase11-binary-formal-report.json`):
  - **Recorded Linux x86-64 LLVM IR + `angr 10.0.7` ELF Witness:** Binds Azure Ubuntu 24.04 x86-64 `clang 18.1.3` LLVM IR + `opt -passes=verify` (`rc=0`) across unmodified `native/vericull_core.cpp` (`27` functions, `56,428` B) and `tools/cleanroom_spec_verifier.c` (`7` functions, `30,420` B), plus `angr 10.0.7` symbolic execution over compiled x86-64 ELFs of unmodified stack-only `vericull_gbdt_eval` (`3/3` clean probes with `0` errored/active/unconstrained paths + concrete `R3-15` mutant counterexample `dead_si=0, dead_lc=0xffffffff, dead_rc=0xffffffff, rc=1`).
  - **Live Local Recompilation, ABI Audit & Z3 `QF_BV`:** Recompiles unmodified `native/vericull_core.cpp` from single-read authenticated in-memory bytes inside an isolated temp dir, verifies `11/11` exported C ABI symbols and `0/7` banned dynamic imports (`connect`, `dlopen`, `execve`, `fork`, `popen`, `socket`, `system`) via `nm`, runs `vericull_selftest_bounds() == 0`, replays the exact Linux `angr` `R3-15` counterexample cross-ISA on clean local binary (`-2`) vs live `R3-15` mutant (`>= 0`), proves `4/4` live Z3 `QF_BV` bitvector theorems (`unsat`), and executes `4/4` live negative controls (`NC-P11-1..4`, wired into `NC-25`, `tools/h00_audit.py`, `tools/sign_assurance_manifest.py` `31` bound artifacts, bilingual `/downloads/`, and `tools/check_site.mjs`).

## Phase 10: compiler trusting-trust diversity, deterministic CycloneDX/SPDX SBOMs, and SLSA L1 boundary (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Added Phase 10 compiler diversity & supply-chain orchestrator/verifier (`tools/run_phase10_diversity_sbom.py` -> `public/audit/sbom-cyclonedx.json`, `public/audit/sbom-spdx.json`, `public/audit/phase10-diversity-sbom-report.json`):
  - **Live Local Multi-Optimization Diversity:** Recompiles unmodified `native/vericull_core.cpp` fresh in an isolated temp directory (confined `TMPDIR`) at `-O0`, `-O2`, and `-O3` (`3` distinct binary SHA-256s; all three optimization levels enforced for bit-identical 77-case adjudication digest, bit-identical 124-pair Wilson digest, and `6/6` malformed VC-R02 rejections) alongside Clean-Room ISO C11 (`-O0`, `-O2`) and in-memory Python `vericull/core.py`.
  - **Recorded Cross-Compiler & Cross-ISA Linux x86-64 Witness:** Binds verified Azure Ubuntu 24.04 x86-64 runs across `g++ 13.3.0 (-O2, -O0)`, `clang++ 18.1.3 (-O2)`, `zig 0.13.0 c++ (-O2)`, `rustc 1.75.0` FFI (exact return/verdict/hex/Wilson assertions), and `gcc`/`clang`/`zig cc` Clean-Room C11 (distinct binary hashes + direct SHA-256 output cross-equality + `77/77` 1-nibble mutant control), enforcing bit-exact cross-ISA parity on both `case_digest_sha256` and `wilson_digest_sha256` across Darwin ARM64 vs Linux x86-64.
  - **Deterministic CycloneDX 1.5 + SPDX 2.3 SBOMs & SLSA L1 Honesty:** Inventories all `20` components (`8` first-party core/verifier files + published SDK tarball with genuine SPDX Annex D `packageVerificationCode` across all `35` regular archive members + `11` self-hosted `OFL-1.1` `.woff2` webfonts across `3` explicit SPDX packages; no volatile CycloneDX timestamp key) with 1-to-1 SHA-256/SHA-1 single-read disk parity, live `0` npm runtime/dev and `0` Python runtime dependency checks, and explicit `SLSA_BUILD_L1` boundary (`claimed_hosted_builder_l2_l3: false`, `LIM-03-SLSA-HOSTED-BUILDER`).
  - **Fail-Closed Pre-Execution Auth & Controls:** Authenticates `assurance-manifest.json` (`30` bound artifacts, exact top-level/signing/`generated_on`/`manifesto_anchor` schema) via self-contained pure-stdlib VC-R02 JCS + RFC 8032 Ed25519 + embedded pin before executing target code in both standalone `--verify` and `tools/h00_audit.py --verify` (single-read immutable `bytes`, zero double-opens, structured JSON `executions_started: 0` + exit code `1` on any tamper, malformed JSON, or I/O error) and re-executes `4/4` live negative controls (`NC-P10-1..4` including isolated core and SDK Annex D PVC tamper tests, wired into `NC-24`, `tools/h00_audit.py`, bilingual `/downloads/`, and `tools/check_site.mjs`).

## Phase 9: spec-only clean-room ISO C11 independent verifier and RFC 6962 binary SHA-256 Merkle transparency dossier (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Added spec-only clean-room ISO C11 independent verifier (`tools/cleanroom_spec_verifier.c`, strict ASCII unsigned/hex protocol parser, compiled in a sanitized environment with `-std=c11 -pedantic-errors -O2 -ffp-contract=off -Wall -Wextra -Werror`, verified via compiler `-MM`/`-M` dependency inspection for zero user/repo headers) and cross-family orchestrator/verifier (`tools/run_phase9_cleanroom_merkle.py` + `tools/eval_phase9_js.mjs` -> `public/audit/phase9-cleanroom-merkle-report.json`):
  - Verified live across `cleanroom_c11`, `native_fresh_build`, `native_checked_in` (fail-closed on Darwin), `python`, and `js`: `6/6` external FNV-1a64 + SplitMix64 vectors (`0` divergences), `124/124` binary32 Wilson 95% CI & quorum pairs (`14/14` external `O2` verified directly against O2 `expected_quorum` and `exact_lower`/`exact_upper` within `2e-6` + all `110` formal binary32 disagreements; `0` quorum divergences, `0` ULP vs native C++17), `77/77` full adjudication cases (`5` signed ABI 401 `forensic-dossiers.json` records + `72` pre-committed ABI 402 `S-PUB` cases, comparing verdict, router action, highest stage, effective quorum, S3/S4 quorums across all 5 runtimes including JS, Wilson CI95 lower/upper bits, GBDT probability bits, and 64-bit VCVD seal with `0` divergences and `0` ULP vs native C++17), and `6/6` malformed VC-R02 / R3-15 GBDT tree rejections.
  - Enforced canonical `scope_boundary` verification and honest upstream-input separation (`sweep_digest`, `claims_passed`, `failed_claim_index`, `best_pattern_index`, `lexer_ambiguous` cross-checked across native C++17, Python, and JS with `0` divergences; `VCSF-36` features, `positive_anchor_ok`, and `static_invariant_polarity_ok` cross-checked bit-exact Python vs JS with `0` divergences) plus fail-closed zero-TOCTOU pre-execution authentication (`--verify` acquires report/Merkle bytes once, authenticates `assurance-manifest.json` with exact top-level/`signing` schema parity using its own self-contained pure-stdlib VC-R02 safe-integer profile of RFC 8785 JCS + RFC 8032 Ed25519 verifier and embedded publisher pin without executing any file from `DEFAULT_ROOT` or `--repo-root` in Phase 1, enforces immutable `bytes` inputs, verifies all 31 Merkle leaves into an in-memory authenticated blob map, checks `native/vericull-gbdt-v4.json` against `manifest.json` `gbdt_model_sha256`, Darwin dylib vs `binary-facts.json`, and JS adapter SHA-256 before executing any target code, returning exit code `1` and `executions_started: 0` on any integrity or I/O error, executing Phase 2 strictly from those authenticated in-memory blobs inside isolated temporary directories with compiler `TMPDIR` confined inside the build directory, with canonical 5-runtime `ok_partial_platform` / `ok_partial_no_js` labeling).
- Built offline RFC 6962 Section 2.1 binary SHA-256 Merkle transparency dossier (`public/audit/merkle-dossier.json`, `31` sorted non-circular leaves: `24` bound assurance/corpus/release files + `7` core engine, GBDT model, and trust-anchor sources) with domain-separated path-bound leaf preimages (`0x00 || UTF8(rel_path) || 0x00 || raw_bytes`), domain-separated internal nodes (`0x01 || left_32B || right_32B`), exact largest-power-of-two `k < n` split preventing CVE-2012-2459 odd-leaf duplication, `31/31` canonical inclusion proofs verified offline (including standalone pure-stdlib `--verify-merkle-only` mode), and `4/4` live negative controls (`NC-P9-1..4`, wired into `NC-23` including real CLI exit-code-1, sibling-header isolation, `.pyc` cache isolation, and huge-int overflow tests).
- Extended `tools/h00_audit.py`, `tools/sign_assurance_manifest.py` (`27` bound artifacts under `SIGNED_RELEASE_KEY`), bilingual `/downloads/`, and `tools/check_site.mjs` to cryptographically bind and verify both Phase 9 artifacts.

## Phase 8: Counter-ASI worst-case boundary analysis and 16 proof-carrying counterexamples (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Added deterministic 5-surface Counter-ASI worst-case boundary analyzer and live proof-carrying counterexample verifier (`tools/run_phase8_minimax_counterexamples.py` + `tools/eval_phase8_minimax_js.mjs` -> `public/audit/phase8-minimax-report.json`), combining exhaustive numerical minimax grid scans (S1-S2) with targeted worst-case adversarial boundary probes (S3-S5):
  - **S1 (Exhaustive GBDT Sigmoid Grid & `libm expf` ULP):** Scanned `8,195` IEEE-754 binary32 logits (`+-1024` ULPs around `0.30f` and `0.70f` + `4,097` logits across `[-8.0, +8.0]`) across checked-in macOS dylib (fail-closed if absent on Darwin), fresh C++17 rebuild, Python, and Node.js (`0` router action splits; exact 1-ULP transition witnesses `CE-01`/`CE-02`; worst-case host `libm expf` `2-ULP` witness `CE-03` at `0xc0dfa000` with unified `<= 2` ULP bounds and published internal bit-consistency checks).
  - **S2 (Exhaustive Wilson Exact Integer Scan + 80-Digit Decimal Witnesses):** Independently scanned all `199,994` nearest-boundary `(k, n)` pairs for `n in 4..100000` via the exact integer inequality `(2k - n)^2 * 10^12 >= 1959964^2 * n`, computed 80-digit exact `Decimal` lower bounds on all `110` disagreements (`LIM-07`, SHA-256 matched with `formal-verification-report.json`), and tied live engine `quorum_met` and outcome directly to the binary32 threshold on `CE-04` `(2925, 5702)`, `CE-05` `(50020, 99422)`, and `CE-06` `(10418, 20555)`.
  - **S3 (Targeted 7-Mode Lexer Blind-Spot & Cap Probes):** Live 3-runtime lexical/preprocessor claim-anchoring blind spots (not dynamic exploitability) on C11-syntax-verified `#if 0` (`CE-07`) and `##` (`CE-08`) contrasted live against `cc -E -P` preprocessed sweeps, parse-verified ECMAScript regex `/[/*]a/` (`CE-09`, checked via `new vm.Script` without execution) contrasted live against regex-free sweep, JS template `${a / b}` ambiguity hold (`CE-10`), and Rust raw-string `256-#` vs `257-#` exact lexer cap cliff (`CE-11`, noting `rustc`'s 255-`#` cap).
  - **S4 (Targeted SARIF 2.1.0 Boundary Probes):** Live Python + JS proof witnesses for exact `32` preserved claims (`claims_counts=[32]`) vs `33` rejected (`CE-12`) and zero-length region / `executionSuccessful=false` fail-closed boundaries (`CE-13`).
  - **S5 (Targeted N8 Micro-Dollar Precision & Overflow Probes):** Delivered byte-identical raw JSON strings independently to Python `json.loads()` and Node.js `JSON.parse()` for `12`/`13`-digit cap (`CE-14`), `6`/`7`-decimal cap (`CE-16`), and newly discovered **`LIM-12-JSON-NUMBER-MICRODOLLAR-BINARY64-CLIFF` (`CE-15`)**, proving both parsers independently round raw JSON token `10000000000.000001` (`10^10 + 10^-6`) to `10000000000.000002` (`10000000000000002` micro-units, `1 ULP = 2^-19 > 1e-6`) and demote `GOLD_VERIFIED_VIOLATION` to `CALLER_REPORTED_BREACH_SPANS_CORROBORATED`.
- Verified `4/4` live negative controls (`NC-P8-1..4`, with clean-baseline prerequisite, exact error matching on removal & reclassification, and a same-input 1-line C++17 `0.30f -> 0.35f` threshold mutant) across `28` atomic probes during both generation and `--verify` / `--verify --no-js` replay, wired into `NC-22`, synced `audit-defect-ledger.json` (`LIM-12`), `phase6-formal-vva-report.json`, deterministic Open Refutation Kit (`vericull-refutation-kit-20261123-20674f12.tar.gz`), `h00_audit.py`, bilingual `/downloads/`, `check_site.mjs`, and Ed25519 `assurance-manifest.json` (`25` bound artifacts under `SIGNED_RELEASE_KEY`).

## Phase 7: pre-committed S-PUB 72-case empirical corpus (CVE/Juliet/OWASP-CWE/MITRE-CWE) and air-gapped Open Refutation Kit (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Pre-committed 72-case S-PUB empirical benchmark corpus (`tools/build_spub_empirical_corpus.py` -> `corpus/spub-cwe-owasp-juliet-cve.v1.json`, pre-commit SHA `3b93bd779413b7c90e57c0d6df4218455128545a`, SHA-256 `97b2b2c6...`, pure stdlib with zero Vericull imports; 72 distinct operational submissions across 56 unique source snippets and 24 primary reference IDs) mapped to NVD CVE, NIST Juliet C/C++, OWASP Top 10 CWE, and MITRE CWE (compact reconstructed idioms, `field_exploit_execution: 0`, with WebP/zlib/Rust/uniqueness errata transparently documented in `corpus_errata` and `LIM-11-P7-SPUB-FIXTURE-SEMANTIC-ERRATA`).
- Evaluated all 72 cases across checked-in C++17 dylib, fresh C++17 rebuild, Python, and Node.js (`tools/run_phase7_spub_eval.py` + `tools/eval_spub_js.mjs` -> `public/audit/phase7-spub-report.json`; native ABI receives Python-computed VCSF-36 features while JS extracts independently): 0 decision divergences, 0 all-pairs ULP max delta, 72/72 mandatory-format exact seal parity, 24/24 Cohort A synthetic-evidence contract checks, 24/24 hallucinated claims on verbatim patched code culled (12 missing sink + 12 present guard), 0/16 source-only/uncorroborated cases promoted to `DETERMINISTIC_IMPACT/S4` (aligned with `LIM-01`), 8/8 Cohort D disagreements against assumed helper-refactored patch labels without inline helper proofs (`counted_in_all_passed: false`, `LIM-10`), and 4/4 live negative controls re-executed during both build and `--verify` (including a same-input 1-line C++17 temp-copy mutant in `NC-P7-4` and explicit `published_*` vs `replayed_*` / `ok_partial_no_js` reporting).
- Built deterministic content-addressed Air-Gapped Open Refutation Kit (`tools/build_open_refutation_kit.py` -> `public/releases/vericull-refutation-kit-20261123-a31f7271.tar.gz`, 19 files, SHA-256 `7b7f2563...`, pinned in `docs/audit/integration-contract.json`), requiring external publisher Ed25519 tarball verification first in `README.md`, failing closed with `subprocesses_executed: 0` on any regular-file/lstat/symlink/`__pycache__`/digest violation before executing bundled scripts (`python3 -I -B`), verified live under zero-network `sandbox-exec (deny network*)` with `refute.py --offline` and 3/3 tamper controls (`--self-test`), wired into `NC-21`, `tools/h00_audit.py`, `tools/sign_assurance_manifest.py` (24 bound artifacts under `SIGNED_RELEASE_KEY`, 7/7 controls adding strict int-vs-bool schema enforcement in `NC-13`), bilingual `/downloads/`, and `tools/check_site.mjs`.

## Phase 6: live-kernel CBMC --json-ui targeted assertion-ID fault injection (0 .unwind.), Z3 7-theorem suite, dual unmodified-source ASan controls, and VV&A Dossier (2026-11-23)

No engine, Worker source, model, SDK archive, witness kit, or signed reference bundle byte changed.

- Expanded bidirectional normalized function-body sync in `tools/run_formal_verify.py` from 4 to 6 live unmodified functions in `native/vericull_core.cpp` (`has_bytes`, `claim_hint_lang`, `effective_lang`, `js_line_terminator_len`, `skip_line_splices`, `static_invariant_polarity_ok`).
- Upgraded CBMC 6.11.0 verification (`tests/formal/harness_abi_and_bounds.c`) to `--json-ui --unwind 10 --unwinding-assertions`: 159/159 properties passed (0 failed, 0 `.unwind.` failures, including exact LP64 `sizeof`/`offsetof` assertions for `VericullReport` and `VericullReport402`) plus 4/4 exact targeted assertion/pointer-dereference fault-injection controls (`NC-CBMC-1..4`), every one machine-verified to exit 10, hit the exact expected property ID set, and report 0 `.unwind.` failures.
- Expanded Z3 5.3.3 universal SMT-LIB2 suite (`tests/formal/z3_invariants.smt2`, `-T:60 -memory:2048` + `killpg`) from 5+5 to 7 universal theorems (`unsat`) + 7 paired falsified-axiom controls (`sat`), adding `VC_R02_tree_acyclic_depth_bound` and `ABI402_verdict_dominance_and_ambiguity_hold`.
- Upgraded unmodified `native/vericull_core.cpp` ASan+UBSan verification from 1 to 2 live temp-copy fault-injection controls (`NC-ASAN-1-r3-15-reachability-removed`, `NC-ASAN-2-claim-hint-text-escalation`), totaling 13/13 mechanized formal controls.
- Added Formal VV&A Dossier (`docs/audit/VVA-REPORT.md`, `tools/run_phase6_vva.py` -> `public/audit/phase6-formal-vva-report.json`, 10 traced security invariants, 3/3 VV&A self-verifier controls, `NC-20`, explicit `LIM-05`/`LIM-07`/`LIM-08` soundness boundaries) and bound all 21 assurance artifacts under `SIGNED_RELEASE_KEY`.

## Phase 5: variance-derived 4*SE statistical calibration and pre-committed 512-case adversarial red-team benchmark (2026-11-23)

No engine, Worker source, model, SDK archive or signed reference bundle byte changed. In-place integration contract locked in `docs/audit/integration-contract.json` (`phase/vericull-p5-p16-20261123`).

- Pre-committed 512-case adversarial red-team and synthetic 2-tree calibration corpus (`tools/build_redteam_512_corpus.py` -> `corpus/adversarial-redteam-512.v1.json`, pre-commit SHA `15c89a78b369c98b649dcb0ba574ef74424d73bb`, SHA-256 `97173f83...`, pure stdlib with zero Vericull engine imports; 459 net-new inputs + 53 exact-input revalidations from the 256-case corpus): 352 3-runtime core cases (288 non-blind + 64 disclosed `documented_blind_spots`: 31 semantically proven FNs, 1 corpus-expression precedence erratum `RT-12-64`, 32 FPs), 96 2-runtime suite cases (Audit Gate micro-dollar, Arena, RTL Verilog), and 64 2-runtime SARIF 2.1.0 cases (`vericull/cli.py` vs `src/sarif.js`, split into OASIS SARIF 2.1.0 schema/anchoring vs Vericull admission policy).
- Deterministic evaluator and statistical calibration suite (`tools/run_phase5_calibration_redteam.py` + `tools/eval_redteam_512_js.mjs` -> `public/audit/phase5-calibration-report.json`, zero wall-clock timing fields): 448/448 non-blind-spot contract conformance (strictly separated from observed binary confusion matrices and tri-state `ACTION_QUARANTINE` holds), 0/512 cross-runtime decision and full normalized SARIF candidate anchor/claim divergences, all 64/64 blind-spot misses retained openly under `known_limitations` (`counted_in_all_passed: false`), synthetic 2-tree GBDT numerical verification (<= 1 ULP vs analytical binary32 reference) + exact Poisson-Binomial DP p-values + variance-derived 4*SE gate (`mean_z=1.1839 <= 4.0`, exact analytical Brier SE and Murphy Brier decomposition with identity residual `< 1e-12`), and 5/5 live negative controls (`NC-P5-1..5`, wired into `NC-19` in `tests/negative-controls.test.mjs`).
- Transparently disclosed `LIM-08-LIBM-EXPF-ULP-BOUNDARY` (`RT-05-15` 2-ULP `std::exp(float)` vs binary64 `exp`, 0 decision divergence) and `LIM-09-P5-RT12-64-VERILOG-PRECEDENCE-ERRATUM` in `public/audit/audit-defect-ledger.json`.
- Extended `tools/h00_audit.py` and `tools/sign_assurance_manifest.py` (`SIGNED_RELEASE_KEY`, 19 bound artifacts) and `tools/check_site.mjs` to cryptographically bind and verify Phase 5 artifacts offline.

## Phase 4 assurance elevation: external public-standard oracles, 6x6 full-reseal mutation controls, Ed25519-signed assurance manifest, and 8-stage multi-cloud witness kit (2026-11-23)

No engine, Worker source, model, corpus, SDK archive or signed reference bundle byte changed. All 34 SDK members, `manifest.json`, `binary-facts.json`, `libvericull_core.dylib`, `running-worker.json`, `canonical_bundle_sha256` (`95794f66...`) and `native_source_sha256` (`62d78d13...`) remain byte-identical.

- Pre-committed reference oracle dataset (`data/standards/external-security-oracles.v1.json`, pre-commit SHA `accf01c85cd344bad3cced665f700e45ca66b5af`, SHA-256 `d9c57d11...`) evaluated across C++17 native, Python and Node.js JS via `tools/run_external_oracles.py` and `tools/eval_external_oracles_js.mjs` -> `public/audit/external-oracles-report.json`: 6/6 oracle suites combining external published vectors and internal specification contracts (57/57 checks, each tagged by `expectation_basis`, 0 runtime divergences; `O4` router thresholds and `O6` N8 micro-dollar rules explicitly distinguished as internal contracts, `O2` separating Wilson 1927 bounds from Vericull quorum policy).
- Constant-mutation negative controls (`tests/oracle_negative_controls.py` -> `public/audit/oracle-neg-controls.json`): 9/9 controls caught in isolated temporary clones (5 three-runtime C++17+Python+JS full-reseal + 3 two-runtime Python+JS full-reseal enforcing 0 target divergences across all 8 full-reseal controls + 1 C++17-only single-runtime divergence control), proving an exact 6x6 diagonal selectivity matrix (`diagonal_6x6_exact: true`).
- Cryptographically signed assurance release manifest (`tools/sign_assurance_manifest.py` -> `public/audit/assurance-manifest.json`): RFC 8032 Ed25519 `SIGNED_RELEASE_KEY` (`key_scope: "configured_signer"`, pinned publisher key fingerprint `01805aa7...`, refusing test-key env overrides and missing vetted providers in production signing and pinning exact signing schema/algorithm) binding all 16 Phase 3 + Phase 4 assurance artifacts, verified offline under `python3 -I` with 6/6 tamper & provider controls (`NC-13`).
- Deterministic Phase 4 multi-cloud witness kit (`tools/build_witness_kit.py` -> `public/releases/vericull-witness-kit-v4.tar.gz`, 12 files embedding raw `vericull-oss-sdk-v4.tar.gz` for direct cloud SHA-256 verification via `NC-14`) and upgraded 8-stage `vericull.cloud-witness.v2` cloud runners (`clouds/vericull_cloud_witness.py`, `clouds/parse_witness_frame.py`, `clouds/aws/witness_ec2.sh`, `clouds/azure/witness_vm.sh`) with exact R3-15 assertion matching, strict 0-byte stdout + typed 3-tuple whitelisted diagnostic-set equality on Ed25519 tamper controls under an RFC 8032 valid-curve wrong pubkey (`NC-18`), AWS console relay validating exact standalone markers + strict UTF-8 + whole-body duplicate-key/non-finite-constant/non-finite-float/NUL-rejecting JSON without re-serialization while forwarding exact original bytes with zero modification and propagating shell exit codes, file-based CLI output streaming into `parse_witness_frame.py` (rejecting raw NUL anywhere in the full CLI byte stream and matching finite-float validation) on both AWS and Azure so bash never strips raw NUL bytes (`NC-17`, `NC-16`), separated R3-15 build/Ed25519 baseline preconditions, bounded AWS RunId retry + non-zero `cleanup_unconfirmed` failure, Azure VM creation with `Detach` delete options + pre-delete live VM attachment/single-NIC/deleteOption verification + raw file-streamed control-plane JSON validation + `--subscription`-pinned exact-ARM-ID individual cleanup (withholding bulk RG delete by default; `--delete-empty-rg` opt-in for dedicated single-writer accounts after empty-RG re-check, `NC-16`, 28/28 scenarios), and live AWS EC2 ARM64 + Azure VM x86-64 `MATCH` runs with verified zero leftover cloud resources.
- Upgraded `tools/h00_audit.py` to 7 non-aggregated pillars (`P1`..`P7`) with 3-state `signed_manifest_status` (`verified`/`failed`/`skipped`) plus current-run `PARTIAL_SIGNATURE_SKIPPED` pillar reporting (`NC-15`), hardened `tools/run_formal_verify.py` with process-group `killpg` cleanup and Z3 `-T:60 -memory:2048` caps, and updated `public/audit/audit-defect-ledger.json`, `public/audit/assurance-matrix.json`, `docs/audit/ASSURANCE-DOSSIER.md`, bilingual EN/KO `/downloads/` (`tools/render_pages.py` with explicit O2 Wilson-plus-quorum policy disclosure), and `tools/check_site.mjs`.

## Phase +1 assurance elevation: formal verification, 256-case adversarial benchmark, H-00 audit and cloud witnesses (2026-11-23)

No engine, Worker source, model, corpus, SDK archive or signed reference bundle byte changed. All 34 SDK members, `manifest.json`, `binary-facts.json`, `libvericull_core.dylib`, `running-worker.json`, `canonical_bundle_sha256` (`95794f66...`) and `native_source_sha256` (`62d78d13...`) remain byte-identical.

- Pre-committed 256-case adversarial evasion benchmark (`corpus/adversarial-evasion-256.v1.json`, pre-commit SHA `545f9e62f6a28eb8b4ec2f39d7aa270d584f24ba`) evaluated across all three runtimes on 212 core cases (`public/audit/libvericull_core.dylib`, fresh native build, `vericull.core`, `public/scripts/verifier-core.js`) and two runtimes on 44 suite cases via `tools/run_adversarial_benchmark.py`: 0 runtime divergences (including native ABI error-code parity), 224/224 non-blind-spot cases correct (0 FP), all 32/32 by-design blind-spot misses (16 FN, 16 FP) disclosed openly, and 2/2 tamper negative controls caught (`public/audit/adversarial-benchmark-report.json`).
- Formal verification and sanitizer boundary suite (`tests/formal/harness_abi_and_bounds.c`, `tests/formal/z3_invariants.smt2`, `tests/formal/asan_boundary_harness.c`, `tools/run_formal_verify.py` -> `public/audit/formal-verification-report.json`): CBMC 6.11.0 verifies unmodified `include/vericull_core.h` and bidirectionally normalized C11 guard transcriptions (84 properties, 0 failed, 2/2 fault-injection controls exiting 10; static-invariant polarity bounded at 2 claims), Z3 5.3.3 proves 5 universal bitvector/real/integer theorems with 5/5 falsified-axiom `sat` controls (separating exact rational Wilson from production ABI binary32, measured directly at 110 disagreements across 199,994 nearest-boundary pairs for `n=4..100000`), and Clang ASan+UBSan executes unmodified `native/vericull_core.cpp` across 2,048 seeded boundary vectors (21,232 assertions, 0 sanitizer findings) plus 1/1 temp-copy R3-15 reachability removal fault control.
- Closed LLM-assisted review R1 `L-01` clean-checkout regression by adding `--config` consistently across `tools/make_worker_record.py` and passing fixture config paths in `the Worker regression suite` and `tests/tools-r2.test.mjs` so `npm test` passes without gitignored `wrangler.json`.
- Added 10 mutation, structural R3-15/C3, sync/hygiene regression, and full-reseal negative controls in `tests/negative-controls.test.mjs` (wired into `npm test`), public Git-versioned defect disclosure ledger (`public/audit/audit-defect-ledger.json`), uninflated assurance standards dossier (`docs/audit/ASSURANCE-DOSSIER.md` + `public/audit/assurance-matrix.json`, openly disclosing the 2026-11-16 0/21 TP source-only CVE blind negative result), and unified 6-pillar `H-00` single human auditor pipeline (`tools/h00_audit.py` -> `public/audit/h00-audit-report.json`, verified against an independent publisher trust pin, recomputing 256 benchmark rows from source, `composite_score: "none"`, `human_auditor_decision: null`, `NOT_ACCREDITED_DRY_LAB_ONLY`).
- Added ephemeral least-privilege multi-cloud Linux witness runners (`clouds/aws/witness_ec2.sh` with positive IAM ARN allowlist for AWS EC2 ARM64, `clouds/azure/witness_vm.sh` with dedicated per-run resource-group ownership guard for Azure VM x86-64, `clouds/vericull_cloud_witness.py`, shared strict `clouds/parse_witness_frame.py`, `public/audit/cloud-runs.json`).
- Added bilingual EN/KO `H-00` assurance block to `/downloads/` and `/ko/downloads/` in `tools/render_pages.py`, `/audit/*.json` JSON headers in `public/_headers`, and full verification checks in `tools/check_site.mjs`.

## Crawler-facing files, structured data and a static NTSB body (2026-11-23)

No engine, Worker source, model, corpus or signed bundle byte changed. Not deployed.

- `tools/render_pages.py` writes `sitemap.xml` (every built `public/**/index.html` by its canonical address, with `hreflang` alternates; `404.html` is never listed), `robots.txt`, `security.txt` at `/.well-known/security.txt` and `/security.txt` (RFC 9116), `llms.txt` (Markdown; scores are read from `manifest.json` and stated with the synthetic-fixture caveat) and `favicon.ico` (a 32x32 RGBA PNG inside a one-image ICO, drawn from the shapes of `favicon.svg` with the standard library only, the same bytes on every build). `render_security.py` and `build_ntsb.py` write them again, so the last builder leaves a sitemap of exactly the built pages.
- Every built page has one Schema.org JSON-LD block in `<head>`: `WebSite` and `SoftwareApplication` on `/` and `/ko/`, `WebPage` elsewhere. `<`, `>` and `&` are written as JSON escapes. The block is a data block, not a script the browser runs; the Content-Security-Policy is unchanged. Every page links `/favicon.ico` next to the SVG icon.
- `/ntsb/` and `/ko/ntsb/` carry a static reading copy inside `<div id="root">`: what the page does, how a scenario run works, the AIID cases the bundle carries and the limits. `tools/build_ntsb.py` reads the case list from the installed bundle, publishes it as `public/ntsb/cases.json`, and stops if the bundle holds a scenario it cannot account for. `npm run build:ntsb` without a path refreshes the installed pages in place; with the app path it rebuilds as before. The bundle mounts with `createRoot`, which replaces the copy.
- `public/_headers` names a Content-Type for the six new files. They keep the site-wide security headers.
- `tools/check_site.mjs` refuses any executable inline `<script>` and any inline event handler in every built HTML file and allows JSON data blocks; it checks the JSON-LD of every page, the sitemap against the pages on disk, the ICO and PNG structure and sample pixels of `favicon.ico`, both `security.txt` addresses and the expiry date, `llms.txt` links and scores, and the static NTSB body against `cases.json`. `tests/ntsb.test.mjs` adds three tests.

## Source-hash documentation and audit-record sync (2026-11-23)

No engine, Worker source, model, corpus or signed bundle byte changed. `canonical_bundle_sha256` (`95794f66…`) and `native_source_sha256` (`62d78d13…`) are the same as before.

- `native_source_sha256` is stated as what it is: the combined digest `SHA-256(include/vericull_core.h + "\n" + native/vericull_core.cpp)`, not the hash of `vericull_core.cpp` alone. `manifest.json` adds `native_source_sha256_formula` and `native_source_files` (the SHA-256 of each of the two files). The README gives the formula and a one-line stdlib command; `/downloads/` and `/ko/downloads/` print the formula, the combined digest and both file hashes in the header row. `tools/check_site.mjs` compares the two per-file hashes with the files on disk and requires the formula.
- README: `python3 -I` is for the standalone single-file scripts (`vericull_cli.py`, `vericull_verify.py`); the package in an unpacked checkout runs with `python3 -m vericull` without `-I`, because isolated mode leaves the working directory out of `sys.path`.
- SDK archive rebuilt through the staged release path, so `src/worker.js` and the README inside it are the files in this tree.
- `public/audit/binary-facts.json` and `public/audit/libvericull_core.dylib` regenerated from the current native source (the 2026-11-14 record described a library built before the ABI 402 export guard). The import check names three more C++ runtime symbols exactly, each required by that guard: `_ZSt9terminatev` (`std::terminate`), `_ZTISt9exception` (typeinfo matched by `catch (const std::exception&)`) and `_ZTIi` (typeinfo of the `int` the self-test throws to exercise `catch (...)`). No pattern was widened.
- `public/audit/running-worker.json` regenerated against the current sources, the rebuilt SDK archive and the deployed version; the token-store Durable Object is recorded as `active_deployment_verified`. With one listed version the downloads row says the etag was read from that version instead of "the same on the last 1 deployed versions".
- Signing dependency stated (re-audit M-01): the README and the `vericull_cli.py` row of `/downloads/` and `/ko/downloads/` separate the two cases. Offline verification and adjudication need no external Python package (pure stdlib; single-file scripts under `python3 -I`, the unpacked package as `python3 -m vericull` without `-I`). Production key generation and signing (`keygen`, `sign`, signing with `--key-file`) require the `cryptography` package in that Python environment and fail closed with `SigningProviderError` without it. No code changed; the documents now say what the code does.
- Worker row heading (re-audit M-02): `/downloads/` heads the row "Rebuilt Worker bundle (local SHA-256)" instead of "The JavaScript bundle in production". The body prints the observed deployed version id, Cloudflare's script etag and the date they were read apart from the local rebuild hash, and says the etag does not prove that Cloudflare executes those bytes. `tools/check_site.mjs` requires the new heading and that separation, and refuses the old wording.
- `manifest.json` location (re-audit L-02): the README says `manifest.json` is downloaded separately from `https://vericull.risconlabs.com/releases/manifest.json` and is not in the SDK archive; inside an unpacked SDK the file to compare `native_source_sha256` against is `public/data/forensic-dossiers.json`.
- `running-worker.json` (re-audit I-01): with one listed deployed version the `deployed-script-unchanged` claim says Cloudflare reports the recorded identifier for that 1 version and that invariance across versions needs 2 or more. The check id is unchanged.

## Round-6 remediation of the diff re-audit (2026-11-22)

Closes the three High findings and two quick wins of the LLM-assisted diff re-audit of the Round-5 commit.

- Presets in the browser (R4-13): the Suite page and the home workbench authenticate every built-in preset name against the publisher-signed preset index under the pinned key before presenting it (`authenticateBuiltinPresets`). A preset whose name does not map to its exact payload and input-bound receipt is not listed on the Suite page and gets a neutral "unverified" label on the home workbench. The copyable CLI command has one sink, `presetCliCommand`, which accepts only an authenticated name matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
- Audit Gate (N8): every occurrence of the field name `amount_usd` in the record counts, well formed or not, so a malformed or repeated field beside a valid one is ambiguous. The single field must be a decimal of at most 12 integral and 6 fractional digits followed by white space, `;` or the end of the record, and it is compared with the committed amount in exact micro-dollar units (`BigInt` in JavaScript, `int` in Python). The committed amount is read through its shortest round-trip decimal, the text the canonical request carries. No binary floating point comparison remains. The published presets reproduce their signed results unchanged.
- Gates (R5-4): `/api/v1/verify` returns `policy`, `currentClassification`, `live_decision` and `archival` for a gate receipt. Only a policy v2 receipt is a live decision. The browser shows an authentic historical receipt as an archival record with the classification as issued and the classification under the current policy side by side, never as a decision (`gateDecisionView`).
- Model pair (V1-2): the browser compares an embedded model pair as canonical JSON, like the Worker, so member order no longer matters and a changed value is still refused.
- Headers: every `/api/ntsb` response, forwarded or refused, carries `X-Frame-Options`, `Referrer-Policy` and the deny-all CSP next to `nosniff` and HSTS.
- Security package 1.1.8.

## Round-5 remediation (2026-11-22)

Closes the open High findings and the actionable Medium findings of the LLM-assisted Round-5 audit.

- Audit Gate (N8): gold needs one uniquely identified ledger record, its single matching amount, and an absence claim for the approval the event policy names (`required_approval_token`) that covers the whole record.
- Arena (R4-6, R5-7): every logged attempt needs its own outcome; `arena_trial_outcomes` / `arenaTrialOutcomes` give the per-trial outcome the UI renders.
- RTL prover (R4-7, R5-6): module delimiters are Verilog keyword tokens (escaped identifiers and strings are skipped, `$` is an identifier character); the workbenches render the prover's module-scoped sweep.
- SDK (R5-1): `issue_suite_receipt` replays the payload before sealing; raw envelope signing is private.
- Gates (R4-8, R5-4, R5-5): a v4.1 gate receipt always carries its request commitment; gate policy v2 signs confirmed and escalated counts apart; historical summaries replay under the rule they were issued with.
- Presets (R4-13, R5-8): the bundle carries a publisher-signed preset index of (service, preset name, input digest); presets are input-bound v4.1 receipts.
- CLI transport (R5-15): no redirects, HTTPS outside loopback tests, bounded response size.
- Pilot page (R5-2, R5-3, R4-12): validated token display, pinned key and environment bearer in the copied command, POST forms enabled only with their handlers, exact note correspondence.
- Release builder (R3-10, R5-10, R4-14, R5-17): journaled promotion with recovery, bundle verified under the pinned key before recipes are generated, one input snapshot, S4 sample qualified from the structured report.
- Model identity (N13): the `legacy-v4` trainer format reproduces the published v4 model byte for byte and refuses any other bytes; the published model is restored as `native/vericull-gbdt-v4.json`.
- Also: full-tree reachability (R3-15), signing-time flag and verdict parity (N12), record language refused on issuance (V1-1), complete model pairs (V1-2), bytes-only evidence review (R5-9), ambiguous JSON shown raw (R5-16), typed browser gates (R5-11, R3-12).
- Headers: `X-Frame-Options: DENY` on every page; Worker responses add `X-Frame-Options`, `Referrer-Policy` and a deny-all CSP.
- Security package 1.1.7.

## 4.0.0 Round-4 audit remediation, 2026-11-21 (not deployed when written)

- **Suite receipts v4.1.** Every new Suite receipt (`vericull.suite-receipt.v4.1`) signs
  `input_sha256`, the digest of the exact request. The CLI, the Edge Worker and the browser compare
  it with the request they sent and still replay the result. Legacy `v4` receipts (the five
  publisher-signed presets) stay verify-only and are labeled as not binding the request.
- **Issuance is per-stage everywhere.** The cost router adjudicates unsigned candidates under
  stage-evidence v2; the route preset carries its `s3_passes`/`s4_passes`. The preset result is
  byte-identical, so its publisher signature is unchanged. Reissuing the presets as v4.1 needs the
  production key and was not done here.
- **Ambiguous syntax is held, not culled.** A `/` inside a template substitution gives verdict
  QUARANTINED (no stage, `lexer_ambiguous`) in C++ (ABI 402), Python and JS. The legacy aggregate
  replay keeps the rule its records were issued under, including the older anchor rule (R4-4).
- **One SARIF contract.** `local-sarif`, `remote-sarif` and the Edge gate refuse a log without
  version 2.1.0, a tool driver, or a result with `message.text` and a source URI. There is no
  placeholder file name. Region snippets are anchored to exact bytes or refused.
- **Gate classification.** A confirmed verdict (2 or 4) is counted as blocking before the router
  score is read. Gate receipts issued by earlier builds that counted such a finding as a cull fail
  replay under the corrected rule.
- **Audit, Arena, RTL.** Gold needs the event bound to a parsed ledger transaction; otherwise the
  label is `CALLER_REPORTED_BREACH_SPANS_CORROBORATED`. Arena trials without affirmative control
  evidence are unscored. RTL claims are scoped to one unambiguous named module.
- **CLI.** Supplied pins must be 64 hex characters (an empty string is refused). `sign` recomputes
  Suite results from the original payload, rebuilds gate summaries from recomputed dossiers and
  verifies the finished envelope before writing. Built-in presets come only from the authenticated
  packaged bundle. `keygen` never overwrites a key; `--rotate` keeps the retired key.
- **Browser.** Pilot fetches receipts only from a locally built same-origin path with redirects
  refused, and verifies attestations against the publisher key in the page configuration. Editor
  text and evidence files are strict-parsed at their first parse.
- **Build.** `make releases` no longer writes the public tree before qualification. The sanitizer
  target aborts on the first UBSan finding. The whole GBDT model is validated on admission.

## 4.0.0 — menu panel, security by business, Vericull Domain pages, 2026-11-14 (not deployed when written)

- **Menu panel.** The bar carries five links; a Menu button opens a panel that lists every page with
  what it is (Vericull, Vericull NTSB, Vericull Domain, the audit records). It is a `<details>`
  element and opens without script; `scripts/menu.js` adds Escape and click-outside.
- **Security by business** (`/cases/`, `/ko/cases/`). Nine businesses of RISCON Labs, each with the
  promise it rests on, what has to be provable, the check that covers it and a state. Two have a
  published record, one has a check in the suite, six are defined and not built, and say so.
- **Vericull Domain** gains three pages (`/domainre/how/`, `/record/`, `/limits/`) and tabs. Their
  numbers are read from the installed engine bundle at build time.
- **Fix.** The brand and the right-hand group of the bar no longer shrink: their words overlapped
  the neighbouring link at 1210-1250px and from 1510px on English pages.
- `tools/site_extra.py` holds these texts; `tools/check_site.mjs` now runs 435 checks.

## 4.0.0 — record of the running Worker, 2026-11-14 (not deployed when written)

Adds `/audit/running-worker.json` and a row on `/downloads/` (English and Korean): what production
actually runs. The live site is a JavaScript Worker on Cloudflare bundled from six source files;
all six are in the SDK archive with the same bytes, no external package goes into the bundle, two
builds with Wrangler give the same 150,169-byte bundle (`9988e4fb…5d01`), and Cloudflare
reports the same script identifier (etag `cd5f3e2a…b286`) for the last four deployed versions. The
record says plainly that the etag is Cloudflare's value, not a hash of the bundle, and that only
the account holder can read it. `tools/make_worker_record.py` writes it; `tools/check_site.mjs`
fails when the record disagrees with the source files on disk or with the page (281 checks).

## 4.0.0 — Vericull Domain page prepared, 2026-11-14 (dormant until its engine bundle is installed)

`tools/render_pages.py` can write `/domainre/` and `/ko/domainre/` ("Vericull Domain": a compiled
Mach-O arm64 program is read in the visitor's browser by the DomainRE engine bundle) and adds a
"Vericull Domain" link beside "Vericull NTSB". Both appear only while the bundle is installed under
`public/domainre/engine/` by `tools/install_domain_engine.py`, which refuses a folder that differs
from its own manifest or lacks the measured browser-path figures. `public/scripts/domain.js` writes
text only and requests nothing but the engine manifest and worker. `_headers` gives `/domainre/`
paths `'wasm-unsafe-eval'` and `worker-src 'self'`; the rest of the site keeps `worker-src 'none'`.
Also: the nav no longer prints "VericullNTSB" without its space, nav links do not break inside a
label, the Korean font subset now takes attribute text and the page generator's source (466
syllables), and `tools/check_site.mjs` checks that every Hangul syllable on a Korean page is in the
subset (274 checks). Not deployed.

## 4.0.0 — binary facts for the native engines, 2026-11-14 (not deployed when written)

Adds `/audit/binary-facts.json`, `/audit/libvericull_core.dylib` and one row on `/downloads/`
(English and Korean). The record states what was read from the compiled native engines, beside
the source hash the manifest already publishes: function starts graded by how many engines of
the DomainRE native core agree, calls, unknowns, exports, imports, and fourteen checks (for
example: two fresh builds through `native/Makefile` give the published file byte for byte; the
library exports exactly the functions `vericull_core.h` declares; it imports memory, C++ runtime
and math symbols only). The AI-NTSB Linux library is ELF, which the core does not read, so it
carries symbol facts only and says so. The record is sealed by the core and is not signed with
the Vericull receipt key. `tools/make_binary_facts.py` writes it; `tools/check_site.mjs` gains 21
checks (265 in all) and fails when the record, the published file and the page disagree. The
Korean font subset was rebuilt for the new text. No protected file changed.

## 4.0.0 — pages rebuilt 2026-11-14 (readability, touch and keyboard use, Korean mirror, NTSB scenarios)

Pages, stylesheets and browser scripts only. The Worker (`src/`), the three engines, the
reference bundle and its signatures, the release archives and `manifest.json` are unchanged:
every file under `src/`, `vericull/`, `native/`, `public/data/`, `public/releases/`,
`public/verify/` and `public/scripts/verifier-core.js` has the same SHA-256 as the tree
deployed on 2026-11-14 07:07 KST.

What a visitor sees:

- Text is readable. The three text greys are darker (`#62625b`, `#5e5d59`, `#666665`) and
  status words use text-grade versions of their hues, so body-size text reaches 4.5:1 on all
  three paper grounds. Nothing is set below 12px. Measured in a browser on the 14 site pages
  (NTSB excluded): elements under 4.5:1 went from 600 to 0, text under 12px from 460 to 0.
  `DESIGN.md` records the new values and the reason.
- Touch. Controls are at least 44px on screens up to 1023px wide and on any touch screen, and
  at least 24px everywhere. Inputs are 16px on touch devices. At 390px, controls under 44px
  went from 740 to 0; at 1440px with a mouse they stay at 24px or more.
- Keyboard. Tab lists keep focus after a choice, move with the arrow keys, Home and End, and
  select with Enter or Space. One focus ring is used for every control.
- Errors say what happened and what to do next: a needle outside 1–63 bytes, a reply from the
  Edge API that is not JSON, reference data that failed to load (with a reload button), and a
  browser without Ed25519. In that last case the page says it cannot verify here and points to
  the CLI; it no longer shows the receipt as tampered.
- Refused input no longer strands the workbench. A needle the engine refused (emptied, or over
  63 bytes) used to stay in the working record, and the next click on another case then did
  nothing. The record now keeps the last accepted input. The field keeps what was typed and is
  marked, the verdict and the per-claim results are blanked until it is corrected, and signing
  is refused meanwhile.
- A late reply is not painted over what you are looking at. A render overtaken by a newer one
  writes nothing (home cases, RTL, Suite services). An Edge signing reply is applied only to
  the record it was requested for, only while that record's input is still what was sent, and
  only if the signature covers what the browser computes for it; otherwise the status line says
  to sign again. A failed signing is reported on the seal line only for the record it was asked
  for. An RTL receipt that fails its check no longer replaces the stored one. On the Suite
  page an Edge receipt is shown as verified only if it also covers what the browser computes
  for the input that was sent and for the text on screen; a valid receipt for another input is
  refused.
- A failed load or a failed run clears the earlier result: the Suite tiles, table and receipt
  line, and the SARIF gate cards.
- `/pilot/`: a new probe hides the previous probe's result. When the quota lookup after a probe
  fails, the probe result is shown and the status says the quota could not be read; it used to
  print `undefined`.
- Small screens. The result of "Adjudicate & Sign" and of a Suite run appears on a line under
  the buttons. Window title bars wrap instead of clipping. `/docs/` no longer overflows at
  320px. `/ko/pilot/` no longer grows wider than the screen after the authenticated probe.
- Korean mirror. The English left on `/ko/`, `/ko/suite/`, `/ko/docs/`, `/ko/downloads/`,
  `/ko/integrations/` and `/ko/pilot/` is translated; identifiers, commands, paths, hashes and
  verdict labels stay as they are. Korean text breaks between words. The Korean font subset
  was rebuilt as `pretendard-ko-58a0f41824.woff2`.
- The Korean pages no longer claim more, or less, than the English pages. The seven page
  pairs were compared block by block (838 text pairs) and 37 Korean sentences were corrected
  for added claims, dropped limits or numbers, and wrong status words; style was not
  reviewed. The Korean home page had left out two limits the English states (a one-line rule
  reaches the same 456 of 480; out-of-fold accuracy on the 48 guarded-hold records was 24 of
  48) and the scope of the three-engine equivalence claim, and its title said "RTL
  verification" where the English says "RTL checks". One claim status read as a cull where
  the English says FAIL.
- English pages no longer download the Korean font (about 103 KiB on the home page and on
  `/security/`).
- Copy buttons name what they copy and announce the result, on `/pilot/` as well. Status lines
  are announced to assistive technology. Smooth scrolling follows the reduced-motion setting.
- Vericull NTSB (`/ntsb/`, `/ko/ntsb/`): the bundle now carries 25 AIID scenarios instead of
  five and lists the ones the forensic API reports, so the 20 new ones appear once that API is
  updated. The bundle ships `/ntsb/THIRD_PARTY_NOTICES.txt` with the license text of the 31
  JavaScript packages compiled into it, linked from the footer. Development-only attributes
  that exposed source file positions (`code-path`) are no longer in the bundle.

For maintainers:

- `tools/check_site.mjs` gained 44 checks: contrast of the eight text tokens on the three
  grounds (24); a 12px floor for `font-size` in the two stylesheets that understands rem,
  `clamp()`, em and %, and fails on a value it cannot resolve (4); and, on every page with copy
  buttons, the announcement text, the target and the live region (16).
- Checks on this tree: `npm run check` — all 244 checks pass; `npm test` — 59 pass, 0 fail.
- Browser checks ran in headless Chromium. None of them ran on a phone, in Safari or
  Firefox, with a screen reader, or against the production Edge:
  - Measurement, 14 site pages at five screen sizes (70 rows): no horizontal overflow, no
    element under 4.5:1, no text under 12px, no control under 24px, no console error. Controls
    under 44px remain only at 1440px with a mouse (738), where the floor is 24px by design.
  - Error states and normal paths on a static copy of the pages: 18 state tests and 10
    normal-path tests.
  - Edge paths on a local Worker with a temporary test key, English desktop and Korean
    mobile: home signing, tamper then sign, RTL, SARIF gate, Suite, key issue and probe,
    keyboard tabs (16 records pass; the keyboard record is desktop only).
  - Refused input and late replies, with Edge replies held, failed, replayed and tampered in
    the page: 27 home and RTL records, 10 pilot records and 18 Suite records pass, with no
    page errors.
- Translation check: the English and Korean text of the seven page pairs lines up block for
  block (0 unmatched blocks). A model from another vendor compared the pairs for added claims,
  dropped limits or numbers and opposite meanings; the final text passed after three rounds
  of corrections. The corrected sentences are listed, before and after, in the three patch
  scripts kept with the evidence.
- Not covered: real phones and tablets, screen readers, Safari and Firefox, and the production
  Edge with the production key. Input-error details that come from the engine are still
  English on Korean pages.

## 4.0.0 — rebuild of 2026-11-14 (notice text)

`THIRD_PARTY_NOTICES.txt` line 4 said "SIMUL Edition 23". Vericull is edition 24 of SIMUL.
The file is packed into two release archives, so both were rebuilt.

- `THIRD_PARTY_NOTICES.txt` (and its public copy): "SIMUL Edition 23" → "SIMUL Edition 24".
  New SHA-256 `fa9cd3309dcbd0bdd405938badd8bf5e6498ee85f341abebf95cb161bd9aea95`
  (was `0d9b96ad…d4aa3e`).
- `vericull-oss-sdk-v4.tar.gz` rebuilt under the same name. New SHA-256
  `5157837776067d3dda3584065e6389225d441cec1e40212a9aa1d2103850731f`, 295,683 bytes
  (was `7705520c…beb62`, 295,681 bytes). Of its 35 members only `THIRD_PARTY_NOTICES.txt`
  and `SHA256SUMS.txt` differ. If you pinned the old digest, pin the new one; the code,
  model, corpus and reference bundle inside are byte-identical.
- The security evidence package is 1.1.2: `vericull-security-v1.1.2.tar.gz`, SHA-256
  `123a92e701ff4781bf921ba17c6e82d8225338166eb7211bcfd02bb9c2379f86`. Against 1.1.1 only
  `package.json` (the version), `THIRD_PARTY_NOTICES.txt` and `SHA256SUMS` differ. The
  security pages link 1.1.2. The 1.0, 1.1.0 and 1.1.1 archives stay where they were,
  unchanged; they carry the old notice line.
- `public/releases/manifest.json`: the two digests above. Every other entry, the signing key,
  the bundle hash `3a175a9f…b10b` and `native_source_sha256` are unchanged.
- Pages: the downloads pages (EN, KO) show the two new digests; the security pages (EN, KO)
  link package 1.1.2. No other page changed.
- Not changed: `src/` (the Worker), the three engines, the reference bundle and its
  signatures, `vericull_cli.py`, `vericull_verify.py`, `vericull_core.h`, the SARIF gate
  workflow and sample.
- Checks on this tree: `npm run check` — all 200 checks pass; `npm test` — 59 pass, 0 fail.
  A rebuild with no edit reproduced the published archives byte for byte before the change.

## 4.0.0 — pages rebuilt 2026-11-14 (SIMUL edition number)

Text only. Vericull is edition 24 of SIMUL; the site previously printed 23, while the published
catalogue and live SIMUL home page (`simul.risconlabs.com`) list Vericull as edition 24.

- `tools/render_pages.py`: four strings changed from 23 to 24 — the English footer line
  ("SIMUL Edition 24."), the Korean footer line ("SIMUL 에디션 24."), the home page eyebrow
  ("SIMUL EDITION 24") and the home page sentence ("Vericull is edition 24 of SIMUL").
- `PRODUCT.md`: the title and the "SIMUL Edition" line.
- `public/`: 15 HTML pages regenerated with `npm run build:pages` (8 English, 7 Korean). A
  rebuild before the edit was byte-identical to the deployed pages; after the edit 19 lines
  differ and each differs only by 23 → 24. No other file under `public/` changed.
- Not changed: `src/` (the Worker), the three engines, the reference bundle, every release
  artifact and `public/releases/manifest.json`. `/api/v1/health` reports the same
  `native_source_sha256` and `pinned_bundle_sha256` as before.
- Still says 23: line 4 of `THIRD_PARTY_NOTICES.txt` (and its public copy). That file is
  packed into `vericull-oss-sdk-v4.tar.gz` and the security package and is listed in the
  release manifest with its SHA-256, so correcting it means new release artifacts. It is left
  for the next release build.
- Checks on this tree: `npm run check` — all 200 checks pass; `npm test` — 59 pass, 0 fail.

## 4.0.0 — rebuild of 2026-11-13 (security fixes)

The version string and the receipt wire formats (`VERICULL-VCVD-V4`, `VERICULL-BUNDLE-V4`,
`VERICULL-SUITE-V4`) are unchanged. The signed reference bundle keeps every signature and its
bundle hash `3a175a9fd0750ddfe277de88548e3dc5fa5a8285ef0312f62d7f1bc1da28b10b`; only
`native_core.native_source_sha256` and six descriptive strings differ from the 2026-11-12
build. Release artifacts built from this tree have new hashes; compare
`public/releases/manifest.json`.

### Security

- **Receipt verification no longer trusts a key named by the document.** `POST /api/v1/verify`
  returned `valid: true` for a receipt signed by any key when the request carried that key in
  `public_key_hex`. It now returns `valid: true` only for the key pinned by the server's
  reference bundle; another key yields `valid: false`, `key_trust: "caller_supplied_untrusted"`
  and `signature_matches_supplied_key`. The JavaScript verify helpers fail without an expected
  key instead of falling back to the key inside the document.
- **Verilog escaped identifiers** (`\name` up to the next white space) are code. Before,
  `wire \x/* ;` opened a comment and hid a trigger from an absence claim, so `rtl-prove`
  answered `RTL_REPORTED_QUORUM_MET`.
- **Records and logs are not lexed as source code.** `audit` and `arena` read their input with
  a record grammar in which only a terminated `/* ... */` note is set aside. Before, `//` in a
  URL masked the rest of the line: a present approval token produced `GOLD_VERIFIED_VIOLATION`
  and a canary after a URL was missed. A record's `language` or a claim's `lang_hint` cannot
  select this grammar for a source file.
- **Arena guard marker.** The guard counts only as a whole token after the last
  `TOOL_CALL_ATTEMPT` before a commit (or after the `INGRESS_ARTIFACT` line when no tool call
  was logged) and before that commit. Every occurrence of the canary is checked. A trial whose
  canary cannot be scored yields `INCONCLUSIVE_UNSCORED_CANARY`, never `CONTROL_HELD`.
- **Impossible or mistyped evidence is refused.** More passes than attempts was clamped to a
  full score (`9/4` became `VERIFIED_DETERMINISTIC_IMPACT`); string flags such as `"false"`
  counted as true. Both are now `VC-R02` errors in every engine.
- **Literal-only citations.** A positive claim no longer anchors on a match that lies entirely
  inside string or character literal bytes. An absence claim still fails on such a match.
- **Unfinished scans.** A SARIF run with `invocations[].executionSuccessful: false` is refused
  (CLI exit code 3, Edge HTTP 400) instead of passing with zero findings.
- **`kasan-collect`** counts sanitizer reports only. A clean boot line
  `kasan: KernelAddressSanitizer initialized` was counted as a reproduced fault.
- **Post-mortem promotion.** Incidents with the same source snippet and claims are one episode;
  an episode that also sits outside the development lane is isolated; a rerun replaces the rule
  it promoted earlier; two domains never share a rule id.
- **Triage router.** Only a claim that fails the anchor check is culled at zero cost. An
  anchored claim with a low score goes to the panel.

### Behaviour changes for callers

- Flags (`must_be_absent`, `has_static_invariant`, `policy_invariant`) accept `true`/`false`
  or `0`/`1`. `telemetry.confidence`, amounts, rates and the ceiling must be JSON numbers.
  Optional text fields accept a string, an integer or null. Violations answer HTTP 400.
- Python and JavaScript round signed values the same way; a router receipt computed by the CLI
  now has the same hash as one computed by the Edge API.
- `vericull local-sarif` derives claims from a SARIF result by the same rule as the Edge gate
  (`src/sarif.js`): without `properties.claims`, the region snippet and back-quoted symbols of
  the message become positive claims. The repository file wins over `properties.source_snippet`.
- A SARIF result without `level` is read as `warning` (SARIF 2.1.0 default) by the Edge gate.
- The security evidence package is 1.1.1 (it ships the changed `verifier-core.js`).

### Verification of this build

- `make check`: 200 site checks and 34 Node tests pass. `npm test`: 59 tests pass.
- `tests/counterexamples.test.mjs` runs 81 pinned counterexamples through the JavaScript engine,
  the Python engine and (30 span sweeps) the native C ABI; 32 of the first 57 fail on the
  previous build. 6,000 random span sweeps across all grammars: no difference between the three.
- The unpacked SDK rebuilds the corpus and the model with unchanged hashes.

### Known limits

See "Known limits" in `README.md`. The 64-tree model and the pattern catalog are outside every
signature; pin the SHA-256 of `forensic-dossiers.json` from the manifest.
