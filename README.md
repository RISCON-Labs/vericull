# Vericull v5.0.1

![CI](https://github.com/RISCON-Labs/vericull/actions/workflows/ci.yml/badge.svg)
![Version 5.0.1](https://img.shields.io/badge/version-5.0.1-blue)
![License MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green)
![v4 signed artifacts 37](https://img.shields.io/badge/Ed25519--signed%20artifacts-37-informational)
![Status NOT_ACCREDITED_DRY_LAB_ONLY](https://img.shields.io/badge/status-NOT__ACCREDITED__DRY__LAB__ONLY-lightgrey)

**Vericull is a deterministic evidence gate for findings made by scanners and language models.** A finding says "this line is vulnerable" and cites source bytes. Vericull reads those bytes itself and decides whether the claim is supported. The Edge service signs the decision with Ed25519, and a refusal is signed too. The local commands return a decision or receipt, and the suite CLI signs it when given a signing key. No language model runs inside the gate.

This repository is the open-source verification core of Vericull, the audit organization of [RISCON Labs](https://risconlabs.com/overview). RISCON Labs runs research groups in medicine, law, defense, energy and finance, and works under one premise stated by its founder:

> **One human audits one ASI. What leads is existence, not capability.**
> Founder, RISCON Labs

One auditor cannot reread everything a machine produces. The auditor needs a gate whose verdicts anyone can recompute on another machine without trusting the publisher. This repository is that gate, together with the evidence that it reproduces.

## Changes since v4.0.1

The v5 source tree adds an ISO C11 engine with ABI 500, a semantic evidence evaluator, recorded build provenance and seven business-specific evidence gates. The v5 manifest names 18 artifacts. Its Merkle dossier contains 62 leaves, and its four attestation entries extend the v4.0.1 checkpoint at epoch 16. See the [phase records](./CHANGELOG.md) and [protocol](./docs/audit/VERICULL-V5-AUDIT-PROTOCOL.md).

The Phase 18 fixtures are locally written minimal reproductions of public CVE and CWE patterns. Each fixture supplies a claim and a runnable harness. Vericull runs the harness and checks the resulting signed witness.

Vericull identified 0/24 positives from source on the 48-case project holdout and 23/24 with signed witnesses. In 31 of those 48 cases a normalized template also occurred in training. On a separate 24-case holdout without template overlap, Vericull identified 0/12 positives from source and 12/12 with signed witnesses.

The SDK archives and historical evidence carry their own versions and hashes. The public checkout incorporates later documentation and CI corrections. See [known limitations](./KNOWN-LIMITATIONS.md) for differences between the checkout and the sealed distributions.

## Retained v4 baseline

| Part | What it is |
|---|---|
| **Three engines, one specification** | A C++17 engine behind a C11 ABI (`native/vericull_core.cpp`), a standard-library Python engine (`vericull/core.py`), and a JavaScript engine for the browser and a Cloudflare Worker (`public/scripts/verifier-core.js`, `src/worker.js`). CI requires them to agree on a 92-case counterexample fixture and on 57 checks against six reference oracle suites. |
| **Byte-exact lexer** | Decides whether a cited span is live code, a comment or a string literal in C, C++, Rust, Go, TypeScript/JavaScript and Verilog, including Rust raw strings, C++11 raw strings and JavaScript template literals. |
| **Float32 classifier** | 36 features feed a 64-tree gradient-boosted model evaluated in IEEE-754 binary32. Builds at `-O0`, `-O2` and `-O3` must give identical digests, and the ARM64 and x86-64 digests must match bit for bit. |
| **Statistical evidence gate** | Dynamic evidence passes only with at least four reported attempts and a Wilson 95% lower bound of 0.50 or more. |
| **Signed, chained evidence** | An Ed25519-signed manifest binds 37 release artifacts. An RFC 6962 Merkle dossier and a 16-entry hash-chained attestation log record each assurance phase, with witnesses on ARM64 and x86-64. |
| **Negative controls** | 31 release controls and 9 oracle controls each plant a defect, such as a flipped byte, a resealed manifest or a swapped library. The release gate passes only if the verifier fails closed on every one. |
| **Formal and dynamic checks** | CBMC bounded model checking of 159 properties with none failing, and 7 theorems proven in Z3. ASan and UBSan runs over 2,048 seeded vectors. Recorded libFuzzer campaigns totalling 20.9 million executions and an AFL++ campaign, with no crash or hang; each fuzzer first had to find a planted crash. |
| **Independent implementations** | A clean-room ISO C11 verifier written from the specification alone, zero-egress containment drills and a zero-capability WebAssembly build. Linux GCC, Clang, `zig c++` and a Rust FFI probe are recorded as witnesses. |
| **No installed packages** | The offline verification path installs no Python or npm package. It needs a C++17 compiler, Python 3.11 or newer, Node.js 24 or newer, and `z3`. |

## Verify it yourself

```bash
git clone https://github.com/RISCON-Labs/vericull && cd vericull
python3 -B -m vericull verify public/data/forensic-dossiers.json
make verify-all
```

The first command needs only Python. It takes about a second and ends with `VERIFIED 5 dossiers`. The second is the full verification and takes about ten minutes on a laptop. It needs permission to start `sandbox-exec` on macOS or an unprivileged user namespace on Linux, so it does not run inside most containers.

`make verify-all` verifies the recorded Phase 18 evidence. The published witness run used macOS Seatbelt. Hosted Linux observations, including a stock runner where the launcher refuses to run, are reproduced in [docs/audit/phase18-linux-witness-appendix.md](docs/audit/phase18-linux-witness-appendix.md). If your Mac's toolchain differs from the one used at signing, Phase 19 reports `darwin-repro=not-compared` and leaves the Darwin byte comparison unverified.

The v4 baseline checks include the seven H-00 pillars and the documented clean-room negative-control contract (30 passes and one skip). The workflow defines Linux GCC, Linux Clang and macOS jobs. A result for a given checkout requires running that revision.

## What it does not claim

- The classifier scores are measured on 480 generated fixtures. They show that the model recovers the generator's labelling rules. They are not field accuracy.
- The v4 gate uses the attempt and pass counts reported by the submitter. It rejects impossible counts.
- A passing run means the checks reproduce. It is not an accreditation: every report carries `machine_gate_verdict: REQUIRES_HUMAN_AUDIT` and leaves the human decision empty.
- Known limits are listed in [`KNOWN-LIMITATIONS.md`](./KNOWN-LIMITATIONS.md), including lexer blind spots and a WebCrypto difference between Node.js versions.

## How it was built

One person directs, audits and releases Vericull. Model agents from several model families write and cross-audit the code. The human sets the verification boundaries and holds every release decision. The full verification pipeline first ran on hosted Linux and macOS runners on 2026-11-27. Those runs found four defects, which are fixed or disclosed in [`CHANGELOG.md`](./CHANGELOG.md).

## About this export

**Mechanized Evidence Adjudication Gate, Multi-Mode Lexical Automaton, VCSF-36 64-Tree GBDT Classifier & 5-Service Verification Suite**

- **Project site**: `https://vericull.risconlabs.com` (`/ko/` Korean mirror)
- **License**: Dual-licensed under **`MIT OR Apache-2.0`** ([`LICENSE-MIT`](./LICENSE-MIT) / [`LICENSE-APACHE`](./LICENSE-APACHE))
- **Runtime Dependencies**: offline verification and adjudication need **zero** external Python packages (pure stdlib), a standard C11 / C++17 toolchain, and native WebCrypto / ES Modules. Inside a checkout, pass `-B` to prevent `__pycache__` writes: the standalone single-file scripts (`vericull_cli.py`, `vericull_verify.py`) run isolated with `python3 -I -B`, and the uninstalled package in an unpacked checkout runs with `python3 -B -m vericull` without `-I` (installed `.venv/bin/vericull` entry points import from `.venv` site-packages; see Quickstart). Production key generation and signing (`keygen`, `sign`, and signing a receipt with `--key-file`) are the one exception: they require the `cryptography` package installed in that Python environment and fail closed with `SigningProviderError` when it is absent

This is the source preparation tree for v5.0.1, based on the v4.0.1 public verification track. The signed evidence in this checkout is the v5.0.0 evidence until the publisher signs v5.0.1 (see [known limitations](./KNOWN-LIMITATIONS.md#scope-of-the-v5-candidate)).

---

## Verify this checkout offline

Run as a non-root user so the unreadable-directory control NC-29b can enforce its filesystem check. The CI matrix configures Python 3.12 and Node.js 24 on Ubuntu GCC/Clang and macOS 15 AppleClang. Use Node.js 24 or later for the verifier. Older WebCrypto runtimes accepted the small-order test vector described in `KNOWN-LIMITATIONS.md` §6.6 #19.

For offline verification, provision a C11/C++17 toolchain, Clang with the wasm32 target, Z3, OpenSSL 3, make, Git, Bash, tar and nm. The recorded Worker dry run requires Wrangler 4.168.0 available to `npx --no-install`. The isolation controls require Seatbelt on macOS or unprivileged user namespaces on Linux. The v4 replay checks the preserved arm64 library on Apple Silicon and builds from source on other supported hosts. The Python checks use the standard library. `make lint-workflow` also requires Ruby YAML or PyYAML.

```bash
make verify-all                                    # builds native from source, runs all checks below, cleans up
```

Or run individual verification components after building the native library:

```bash
make native                                                  # builds native/libvericull_core.{dylib,so} from source
python3 -I -B tools/v4_baseline_archive.py -- python3 -I -B tools/h00_audit.py --verify
python3 -I -B tools/v4_baseline_archive.py -- python3 -I -B tools/check_nc_tap.py --expect-state absent
```

*(Raw `node --test tests/negative-controls.test.mjs` is diagnostic only: it does not enforce the 31-control roster, terminal TAP counts, or sole `NC-21b` skip-reason contract checked by `tools/check_nc_tap.py --expect-state absent`.)*

*(Pass `-B` whenever running Python inside a checkout: `h00_audit.py --verify` fails closed if `__pycache__` or `*.pyc` exists under `vericull/`, `tools/`, `clouds/`, or `tests/`, and compiles helper modules directly from source bytes. If you ran Python without `-B`, remove those `__pycache__` directories before running `make verify-all`.)*

Historical v4.0.1 results measured (macOS arm64, Apple clang 21.0.0, 2026-11-26, plain directory and a fresh `git init` clone alike; the GitHub Actions Ubuntu 24.04 GCC/Clang and `macos-15` matrix in `.github/workflows/ci.yml` executes on repository push):

| Step | Result |
|---|---|
| Native C++17 build, C11 ABI smoke, ASan/UBSan smoke | pass (ABI 401 smoke and ABI 402 issuance checks) |
| `tests/run_counterexamples.py --require-native --assert-expected` | 92/92 cases; Python 92/92; native sweeps 34/34; adjudicate cases: 9/9 native-required (9/9 ABI-402 issuance; 7/9 also ABI-401 legacy vs pinned `expect`) + 7 Python-only expected rejections |
| `tests/oracle_negative_controls.py --verify` | 9/9 controls caught, 6x6 diagonal exact |
| `tools/h00_audit.py --verify` | `"verify": "ok"`, 7/7 pillars `PASS`, `signed_manifest_verified: true`, `publisher_trust_pin_verified: true` |
| `tests/negative-controls.test.mjs` | 31 tests: **30 pass, 0 fail, 1 skip** |

The one skip is `NC-21b` (`commit_object_absent_cleanroom`). It checks the corpus against a pre-commit git object that exists only in the private development repository, so a public checkout cannot run it. It is a skip, not a pass. The corpus and generator SHA-256 pins are still verified fail-closed in `NC-21a`. In a public checkout `python3 -I -B tools/run_phase7_spub_eval.py --verify` prints `"precommit_git_verified": null`, and adding `--require-git-precommit` exits non-zero by design. Details: [`KNOWN-LIMITATIONS.md`](./KNOWN-LIMITATIONS.md), section 5.

The H-00 result keeps `machine_gate_verdict: REQUIRES_HUMAN_AUDIT`, `composite_score: "none"` and `human_auditor_decision: null`. A passing run means the checks reproduce; it is not an accreditation.

## Phase ↔ Epoch ↔ Version mapping

"Phase" is a development stage of the assurance work. "Epoch" is one entry in the hash-chained, Ed25519-signed attestation log `public/audit/attestation-chain.json`. A version is a sealed release.

| Version | Status | Phases | Attestation epochs | Engine and ABI |
|---|---|---|---|---|
| **v4.0.0** | Superseded private/site baseline (superseded manifest SHA-256 `ef92491e…dc21`, excluded from this public export; Epochs 1–15 and all 3 sealed tarballs hold zero `integration-contract.json` entries, though any pre-cutover download of `v4.0.0` `assurance-manifest.json` or `merkle-dossier.json` from the live site would have carried the pre-redaction digest; not tagged on GitHub) | Phase 1 to 16 | Epoch 1 to 15 | C++17 engine behind a C11 header, ABI 401 and 402 |
| **v4.0.1** | Sealed release candidate (staged for tag `v4.0.1` after 3-leg hosted CI passes; supersedes `v4.0.0` with 1-file source redaction: 5 of 37 signed artifacts resealed; unsigned changes in `CHANGELOG.md`) | Phase 1 to 16 | Epoch 1 to 16 | C++17 engine behind a C11 header, ABI 401 and 402 (unchanged) |
| **v5.0.0** | Published and signed; superseded by v5.0.1 for the ABI 500 lexer hold | Phase 17 to 20 | Epochs 17 to 20 | ISO C11 engine, ABI 500 |
| **v5.0.1** | Source preparation tree (not signed yet) | Phase 17 to 20 | to be issued at signing | ISO C11 engine, ABI 500, lexer blind spots held |

How the 16 epochs map to phases:

| Epochs | Phase | Entries |
|---|---|---|
| 1 to 12 | Phase 4 to 15, one epoch each | `P4-BASELINE` through `P15-DUAL-ISA-WITNESS` |
| 13 | Phase 16 | `P16-UNIFIED-PROTOCOL` |
| 14, 15 | Phase 16 reseals (`v4.0.0`) | `P16-KO-PROSE-FONT-RESEAL`, `P16-KO-PROSE-R2-RESEAL` |
| 16 | Public-release redaction reseal (`v4.0.1`) | `P16-PUBLIC-REDACTION-RESEAL` |

Phases 1 to 3 predate the attestation log and have no epoch. Epochs 1 to 15 are preserved verbatim (epoch 15 head `8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041`); the chain head after epoch 16 is `854ca9224d20f5345deacec184cf38933b4cabd02b151c5936f23915c2ddf6d4`.

The v5 addendum records epochs 17 through 20 in `public/audit/attestation-chain-v5.json`. Its first entry names the v4.0.1 epoch 16 head. The v4 entries stay in `public/audit/attestation-chain.json`.

## Public clean-room delta summary

The historical `v4.0.1` public clean-room candidate was built from the private sealed `v4.0.0` commit `7182e37`:

- **Signed-artifact delta (1 redacted source file -> 5 of 37 direct manifest entries resealed; 32 direct entries and all transitively pinned engine/model/corpora/dylib files byte-identical to `7182e37`):** In the unpublished file `docs/audit/integration-contract.json`, internal gateway routing identifiers and internal USD spend numbers inside `audit_models` were replaced with explicit `[REDACTED: internal routing]` / `[REDACTED: internal spend]` markers (no fabricated placeholder names) and a `redaction_note` citing the superseded `v4.0.0` `assurance-manifest.json` file SHA-256 (`ef92491e98021de996f77761545c5ddd4c02af2b8720cd71c84efc218919dc21`; the superseded `v4.0.0` manifest file itself is omitted from this export, and neither Epochs 1–15 of `attestation-chain.json` nor any of the 3 sealed tarballs record an `integration-contract.json` entry, though any copy of `v4.0.0` `assurance-manifest.json` or `merkle-dossier.json` downloaded from the live site prior to the `v4.0.1` cutover would have carried the pre-redaction digest). The 5 resealed direct manifest entries are `docs/audit/integration-contract.json`, `public/audit/merkle-dossier.json` (Merkle root `f661034f…bb62`, file SHA-256 `4253bd6a…33cd`), `public/audit/phase9-cleanroom-merkle-report.json`, append-only 16-epoch `public/audit/attestation-chain.json` (chain head `854ca922…f6d4`, file SHA-256 `5f0d2806…adf1`, preserving Epochs 1 to 15 verbatim), and `public/audit/h00-audit-report.json` (file SHA-256 `a2a7b26d…6913`), bound under the resealed 37-artifact Ed25519 `public/audit/assurance-manifest.json` (file SHA-256 `2f62e080…9ded`) using the same pinned publisher key (key fingerprint `01805aa7…6c09`). The other 32 direct manifest entries (pre-committed S-PUB and 512-case corpora, oracles, formal proofs, benchmarks, kits, SBOMs, WASM, cloud witness runs, defect ledger, dossiers, and `public/releases/manifest.json`) remain byte-identical to `7182e37`; engine sources (`include/vericull_core.h`, `native/vericull_core.cpp`), the trained GBDT model (`native/vericull-gbdt-v4.json`), remaining corpora (`corpus/adversarial-evasion-256.v1.json`, `corpus/vericull_benchmark_v4.jsonl`), and `public/audit/libvericull_core.dylib` are bound transitively via Merkle leaves and SHA-256 pins inside signed artifacts and likewise remain byte-identical to `7182e37` (see [`KNOWN-LIMITATIONS.md` §6.6](./KNOWN-LIMITATIONS.md#66-errata-and-retained-wording-in-sealed-v401-artifacts-tracked-for-v500-reseal)). Unsigned packaging, verifier hardening, and test changes relative to `7182e37` are listed below and in [`CHANGELOG.md`](./CHANGELOG.md).
- **Removed:** `public/domainre/`, the proprietary binary-reader engine bundle. Links to `/domainre/` work on the live site only.
- **Sanitized:** publisher-environment values (an AWS account ID, a local volume path, an internal tool name).
- **Changed:** `.github/workflows/ci.yml`, `.gitignore`, and the five checkout files whose pre-hardening `7182e37` copies remain frozen inside `public/releases/vericull-oss-sdk-v4.tar.gz` (`CONTRIBUTING.md`, `Makefile`, `README.md`, `native/Makefile`, `native/example_c_smoke.c`; see `KNOWN-LIMITATIONS.md` §6.4), `NC-21a`/`NC-21b` 3-state pre-commit verification and `--require-git-precommit`, anchored `VERICULL_WITNESS_ALLOWED_ARN_REGEX` in the AWS witness runner, strict manifest-envelope, trusted-installation default `--pin`, nonblocking bounded/capped file reads, source-only helper loading, and per-file allowlist snapshot isolation in `h00_audit.py`, `sign_assurance_manifest.py`, and kit builders, atomic manifest/chain signing, `$CXX` propagation in native rebuild helpers, and fail-closed `VERICULL_PUBLISHER_BUILD=1` guards on the mutating release/audit Make targets (`corpus`, `train`, `sync`, `dossiers`, `releases`) and the 18 listed mutating builder/signer/report CLIs in `CHANGELOG.md` (other unsealed auxiliary/corpus generators remain unchanged; see `KNOWN-LIMITATIONS.md` §6.5).
- **Added:** `KNOWN-LIMITATIONS.md`, `NOTICE`, `SECURITY.md`, `build-constraints.txt`, `tools/check_nc_tap.py`, `tools/build_kit_bundles.py` (standalone redistribution bundles and `.sha256` sidecars under `public/releases/bundles/*-dist.tar.gz*`), and `tools/sealed/run_phase7_spub_eval.v4.0.0-sealed.py`.

Where to read more:

- [`CHANGELOG.md`](./CHANGELOG.md): the complete list of post-seal changes, file by file.
- [`KNOWN-LIMITATIONS.md`](./KNOWN-LIMITATIONS.md): what the assurance claim covers and what it does not, including `LIM-01` to `LIM-12` and the suites that are not green in this export.
- [`SECURITY.md`](./SECURITY.md): how to report a problem, the signing key and the fail-closed guarantees.
- [`NOTICE`](./NOTICE): Apache-2.0 notice, font licenses (`public/fonts/*`, SIL OFL 1.1) and test-corpus provenance.

## Ed25519 release key and v4↔v5 compatibility

```text
Ed25519 public key (hex):     418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e
SHA-256 fingerprint of key:   01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09
```

- The fingerprint is the SHA-256 of the 32 raw public key bytes. The key is self-signed and the in-repository pin is trust on first use: compare the fingerprint with a copy from outside this repository (the project site) before relying on a signature. Likewise, the in-tree default Epoch-15 `PRIOR_HEAD` in `Makefile` and `.github/workflows/ci.yml` (branch runs) is not an external anchor against whole-tree replacement; pass an out-of-band `--prior-head` / `vars.VERICULL_PRIOR_ATTESTATION_HEAD` (required fail-closed on `refs/tags/v*`, paired with a GitHub tag ruleset so unverified tags cannot be pushed).
- **Online Edge key custody (`v4.0.x`):** In `v4.0.x`, this same Ed25519 key is also held online in the Cloudflare Edge Worker (`src/worker.js`) where it signs anonymous API submissions (domain-separation prefixes prevent API-level cross-protocol forgery, but Cloudflare account/secret compromise would expose the release key). Separation into an offline root key certifying a distinct Edge service key remains a custody requirement (see [`SECURITY.md`](./SECURITY.md) and [`KNOWN-LIMITATIONS.md` §3](./KNOWN-LIMITATIONS.md#3-trust-model-self-signed-key-trust-on-first-use)).
- The same key signs v4.0.0 and v4.0.1. Any rotation (including the proposed offline-root split) is valid only if introduced by a rotation record signed with the key above and appended to the attestation chain.
- v5.0.0 is a breaking release. ABI 401/402 callers, the v4 witness kit and the v4 refutation kit work with v4 only; ABI 500 is not call-compatible with them. Do not mix a v4 kit with a v5 verifier.
- Signatures and attestation epochs 1 to 16 (v4.0.0: epochs 1 to 15; v4.0.1: epochs 1 to 16) stay valid and verifiable after v5.0.0 is published.

---

## How the retained v4 engine evaluates a finding

Autonomous code scanners and frontier LLMs emit plausible-sounding security and audit claims that frequently point to symbols inside comments, string literals, guarded branches, or single-run heap flukes. Asking a second LLM to judge the first compounds cost and non-determinism.

**Vericull v4.0.1** checks submitted claims against source spans and the supplied evidence. The C11/C++17, Python, and JavaScript implementations share the claim, model, and verdict specifications. Python and WebCrypto handle Ed25519 receipts.

1. **Byte-Exact Lexical Classifier + `VCND` (`0x56434E44`) Aho-Corasick Sweep (`VC-R01`)**: Uses six explicit lexer states (`CODE`, `LINE_COMMENT` with `\\\n` splicing, `BLOCK_COMMENT`, `DOUBLE_STRING`, Rust `r#*"..."#*` raw strings, and C++11 `R"delim(...)delim"` raw strings) plus inline bounded single-quote char-literal handling (preserving Rust `'a` lifetimes), JS/TS template `${...}` / backtick handling, Verilog escaped identifiers, and text-record mode across up to `VERICULL_MAX_CLAIMS = 32` positive/negative spans. A positive claim anchors only on a match that has no comment byte and at least one byte outside string/char literals (code inside a `${...}` template interpolation counts as code). An absence claim fails on any occurrence outside comments, literals included. **Short absence-span limit in `v4.0.x`:** because the sealed `v4.0.x` C ABI preserves replay semantics for short absence spans, **the hash-pinned `v4.0.x` first-party issuers (`vericull local-sarif`, `vericull sign`, `vericull/core.py`, and the Edge Worker `src/worker.js`) do not enforce `needle_len <= eff_end - span_start` on absence claims** (they only treat a reversed span as invalid: `vericull/core.py` marks a claim with `span_end < span_start` as `span_invalid`, so it is unsatisfied and culled, and the Worker refuses it when `span_end != 0`; only the test-local C reference wrapper `checked_adjudicate_402_issuance` in [`native/example_c_smoke.c`](./native/example_c_smoke.c) enforces it). Until `v5.0.0` enforces the precondition inside the native engine and all first-party issuers, **relying parties verifying `v4.0.x` receipts MUST reject any receipt containing an absence claim whose effective span (`eff_end = src_len` if `span_end == 0` else `min(span_end, src_len)`) is narrower than its needle** (see [`KNOWN-LIMITATIONS.md` §6.6 #9](./KNOWN-LIMITATIONS.md#66-errata-and-retained-wording-in-sealed-v401-artifacts-tracked-for-v500-reseal)). A claim that does not anchor is culled (`VERICULL_VERDICT_CULLED_CLAIM` in C ABI; `CULLED_UNANCHORED_CLAIM` in Python/JS) and the first inactive match is recorded in `comment_shadow_offsets`, except under ABI 402 on a **nonempty** claim set (`num_claims > 0`) when the lexer flags the source buffer as ambiguous (`lexer_ambiguous`, which in `v4.0.x` fires only on a non-comment `/` in expression context inside a `${...}` substitution of a JS/TS template literal or of any backtick literal lexed under `AUTO` grammar including Go raw strings — plain backtick text never sets the flag, and unterminated comments, literals, or templates are not flagged as `lexer_ambiguous`), in which case issuance holds with `VERICULL_VERDICT_QUARANTINED_HOLD` rather than culling; zero-claim submissions (`num_claims == 0`) with replay disabled return `VERICULL_VERDICT_CULLED_CLAIM` immediately before lexing even on an ambiguous buffer (sealed header comment erratum at `include/vericull_core.h:175,320-325` tracked for `v5.0.0` — see [`KNOWN-LIMITATIONS.md` §6.5–§6.6](./KNOWN-LIMITATIONS.md#66-errata-and-retained-wording-in-sealed-v401-artifacts-tracked-for-v500-reseal)).
2. **`VCSF-36` Feature Schema + 64-Tree Float32 GBDT Classifier (`VC-R02`)**: Computes 36 features (`4 × 9`): 18 from the submitted source bytes and claims, 18 from submitter-reported evidence (sanitizer and witness text, run counts, stage bits, scanner severity and confidence) and evaluates a 64-tree (`max_depth = 4`) second-order logistic GBDT in IEEE-754 `float32` (`ACTION_CULL < 0.30 <= ACTION_QUARANTINE < 0.70 <= ACTION_ESCALATE`). Non-finite inputs fail closed without fallback. The five-fold scores in the model file are measured on 480 generated records: a one-line rule (`has_static_invariant == 1 or repro_passes == 1`) reaches the same 456 of 480, and on the 48 guarded-hold records whose label is not encoded in the submitted fields the out-of-fold accuracy is 24 of 48. Read the scores as a regression check of the generator rules, not as field accuracy.
3. **`VCPC` (`Vericull Pattern Catalog`) & Guarded-Path Quarantine (`VC-R03`)**: Scores FNV-1a64 deduplicated identifier overlap weighted by inverse document frequency (IDF) and divided by `sqrt(token_count + 2)`, plus scope prior and CWE boost, across 4 organizational scopes (`case_note`, `team_checklist`, `control_rule`, `charter_invariant`). The gate can hold an anchored claim for review. An active positive anchor and a passing absence check can produce a static verdict.
4. **`VC-R04` Wilson 95% Lower-Bound Gate, `VCVD` (`0x56435644`) Integrity Digest & RFC 8032 Ed25519 Receipt Signature**: Requires at least four reported attempts and a Wilson 95% lower confidence bound of at least 0.50 for the dynamic evidence gate. The attempt count, the pass count and the stage bits are reported by the submitter; the gate refuses impossible counts (more passes than attempts) and does not observe the runs. `VCVD` (`0x56435644`) is a non-cryptographic 64-bit SplitMix64 integrity digest computed across the verdict fields (public ABI erratum: the sealed header banner comment at `include/vericull_core.h:34` erroneously labels `VCVD` a `"Cryptographic Verdict Digest"`, while the actual field comment at `include/vericull_core.h:152` documents the SplitMix64 provenance seal; tracked for cleanup in `v5.0.0` — see [`KNOWN-LIMITATIONS.md` §6.6 #6](./KNOWN-LIMITATIONS.md#66-errata-and-retained-wording-in-sealed-v401-artifacts-tracked-for-v500-reseal)); cryptographic authenticity is provided separately by RFC 8032 Ed25519 signatures in the Python and WebCrypto layers, binding the receipt to the submitted evidence.

---

## Vericull 5-Service Verification Suite

Alongside SARIF 2.1.0 PR gating and sanitizer log collection, v4 includes five services across CLI, browser (`/suite/`), and Edge API (`/api/v1/suite/*`).

| # | Service | CLI Subcommand | Edge Endpoint | Check |
|---|---|---|---|---|
| 1 | **Vericull Mechanized Audit Gate** | `vericull audit` | `POST /api/v1/suite/audit` | Checks evidence anchors and specified amount limits in submitted decision records |
| 2 | **Vericull 1-Person ASI Red-Team Arena** | `vericull arena` | `POST /api/v1/suite/arena` | Checks submitted approval traces for expected guard markers and reports the result with a Wilson interval |
| 3 | **Vericull Dry-Lab RTL & Firmware Prover** | `vericull rtl-prove` | `POST /api/v1/suite/rtl-prove` | Checks active Verilog/SV spans, structural hazards, and the quorum from reported regression counts |
| 4 | **Vericull Cost-Aware Triage Router** | `vericull route-budget` | `POST /api/v1/suite/route-budget` | Scores findings and estimates panel cost using candidate token budgets and model rates |
| 5 | **Vericull Post-Mortem Memory Promoter** | `vericull memory-promote` | `POST /api/v1/suite/memory-promote` | Groups supported incidents, isolates holdouts and hashes the promoted rules |

---

## Quickstart

### 1. Build Native C11/C++17 Core & Run Smoke Verification

```bash
make native
```

*(Note: site-maintenance scripts such as `npm run build:pages`, `npm run build:ntsb`, `npm run build:security-package`, and `npm run check` require external/live-site bundles removed in this public clean-room export; see [`KNOWN-LIMITATIONS.md`](./KNOWN-LIMITATIONS.md), section 7. The standalone SBOM/Trivy evidence parser runs offline via `node tools/review_security_evidence.mjs --sbom /path/to/sbom.cdx.json --scan /path/to/trivy.json`.)*

### 2. Install Python CLI (Zero External Dependencies for Verification; `cryptography` for Signing)

```bash
python3 -B -m venv .venv
.venv/bin/python -m pip install --upgrade "pip==26.2.2"
.venv/bin/python -m pip install --no-deps --build-constraint build-constraints.txt .
.venv/bin/vericull verify public/data/forensic-dossiers.json
.venv/bin/vericull audit --preset default
```

*(Network-dependent packaging step: the two `pip install` commands above resolve `pip==26.2.2` and `setuptools>=61.0,<81` from PyPI without `--require-hashes`, whereas `make verify-all` and the 8 offline verification and adjudication subcommands listed below — regardless of whether invoked via `.venv/bin/vericull`, `python3 -B -m vericull`, or `public/releases/vericull_cli.py` — are completely offline; `remote-sarif` is network-dependent. Tested locally on Python 3.12+ in a virtual environment with pinned `pip==26.2.2` — `--build-constraint` requires `pip >= 25.3`, so `.github/workflows/ci.yml` creates a temporary venv and upgrades it to `pip==26.2.2` before passing `--build-constraint build-constraints.txt`; because hash-pinned `pyproject.toml` keeps legacy `setuptools` license fields and omits post-seal `NOTICE` to preserve the signed Phase 10 SBOM hash, `setuptools` emits a deprecation warning announcing removal by `2027-Feb-18` and locally built wheels omit `NOTICE` — standalone wheel redistribution is withheld until `v5.0.0`. See [`KNOWN-LIMITATIONS.md` §6.5](./KNOWN-LIMITATIONS.md#65-hash-pinned-metadata-and-header-files-kept-byte-identical-packagejson-pyprojecttoml-includevericull_coreh).)*

The installed CLI uses the publisher's pinned key by default. For a bundle
signed with a separate development key, pass its trusted public key to
`vericull verify --key`.

Or run directly from the repository or standalone single-file script without installation:

```bash
python3 -B -m vericull verify public/data/forensic-dossiers.json
python3 -I -B public/releases/vericull_cli.py local-sarif --sarif public/releases/sample-pr-scan.sarif.json
python3 -I -B public/releases/vericull_cli.py rtl-prove --preset RTL-01
```

`python3 -I -B` (isolated mode without bytecode writes) is for the standalone single-file scripts
`vericull_cli.py` and `vericull_verify.py`. The 8 offline verification and
adjudication subcommands (`verify`, `local-sarif`, `audit`, `arena`,
`rtl-prove`, `route-budget`, `memory-promote`, and `kasan-collect` without
`--key-file`) use nothing outside the standard library. The CLI has 11
subcommands in total: `remote-sarif` is a stdlib-only online Edge-submitting
companion requiring network access, while `keygen` and `sign` require
`cryptography` (below). From an unpacked checkout the uninstalled
package runs as `python3 -B -m vericull`, without `-I` (whereas an installed
`.venv/bin/vericull` entry point imports from `.venv` site-packages rather than the
checkout tree): isolated mode leaves the
current working directory out of `sys.path`, so `python3 -I -B -m vericull` cannot
find the uninstalled package.

Production key generation and signing are not stdlib-only. `keygen`, `sign`,
and any command that signs a receipt with `--key-file` load the `cryptography`
package at run time for constant-time Ed25519, in the single-file script and in
the package alike. It has to be installed in the Python environment that runs
the command (`python3 -I` does not search the per-user site directory). When it
is absent or fails, the command fails closed with `SigningProviderError`
(`VC-K01 refused`); it never falls back to pure-Python arithmetic on a
production seed. The pure-Python signer runs only in the explicit test-key mode
`VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS=1`. Verifying a signature needs no
provider.

The gate returns `PASSED` only for a complete submission with no findings.
`BLOCKED` identifies findings that meet the blocking criteria. `REVIEW_REQUIRED`
flags unresolved or unanchored findings. Both stop CI with exit code `2`.
The sample SARIF returns `BLOCKED`. A run whose tool invocation reports
`executionSuccessful: false` did not finish; the CLI refuses it with exit code `3`
and the Edge gate with HTTP 400 (`incomplete_sarif_run`). `vericull local-sarif` and
`POST /api/v1/sarif-gate` map a SARIF result to a candidate by the same rule: without
`properties.claims`, the cited region snippet and the back-quoted symbols of the
message become positive claims.

An RTL result of `RTL_REPORTED_QUORUM_MET` means the supplied counts meet the
Wilson threshold after the source checks. The receipt identifies those counts
as `caller_reported_counts`.

### Native source digests

`native_source_sha256` in `manifest.json` and in `forensic-dossiers.json`
(`native_core.native_source_sha256`) is one combined digest over two files:

```
native_source_sha256 = SHA-256(include/vericull_core.h + "\n" + native/vericull_core.cpp)
```

That is the header bytes, one newline byte (`0x0A`), then the source bytes. It is
not the SHA-256 of `native/vericull_core.cpp` alone and it equals neither file
hash. The individual file hashes are in `SHA256SUMS.txt` (inside the SDK
archive) and in `native_source_files` in `manifest.json`; `manifest.json` also
states the formula as `native_source_sha256_formula`.

`manifest.json` is not inside the SDK archive. It is downloaded separately from
`https://vericull.risconlabs.com/releases/manifest.json` (in a repository
checkout it is `public/releases/manifest.json`). Inside an unpacked SDK the
local file to compare against is `public/data/forensic-dossiers.json`
(`native_core.native_source_sha256`). To recompute the combined digest from a
checkout or an unpacked SDK:

```bash
python3 -I -B -c 'import hashlib; print(hashlib.sha256(open("include/vericull_core.h","rb").read() + b"\n" + open("native/vericull_core.cpp","rb").read()).hexdigest())'
```

### 3. Rebuild the Fixture Corpus and Model (Unpacked SDK Only)

```bash
make corpus train test
```

Run this command inside an **unpacked SDK** directory (in a Git checkout, `make corpus`,
`make train`, and `make sync` are guarded behind `VERICULL_PUBLISHER_BUILD=1` so Merkle-bound
artifacts such as `native/vericull-gbdt-v4.json` are not overwritten accidentally). The corpus contains
480 synthetic records across 48 fixture families. Its sanitizer strings and
run counts are generated test inputs. The fixture-grouped five-fold scores in
`native/vericull-gbdt-v4.json` measure classification on those fixtures.

The full Git checkout also provides `npm test` for the Node verifier and
Worker checks. In this public export `npm test` and `npm run check` are not fully green
because the `public/domainre/` bundle was removed; `make verify-all` is the supported entry point
(see `KNOWN-LIMITATIONS.md`, section 7).

---

## What the gate recomputes and what it takes from the submitter

| Recomputed from the submitted bytes | Taken as reported |
|---|---|
| Comment, literal and code classification of every byte; first active and first inactive offset of each claim; sweep digest | Attempt and pass counts, stage bits, the static-invariant flag |
| VCSF-36 features, the 64-tree score and the router action | Sanitizer and witness transcripts (read as text, not replayed) |
| Wilson interval and quorum from the reported counts | Declared amounts and the policy flag of an audit event |
| Canonical signing message, SHA-256, and verification of the supplied Ed25519 signature | Regression counts of an RTL submission |

A verdict whose name starts with `VERIFIED_` therefore means: the cited bytes passed the lexical
sweep and the reported evidence meets the stated rule (subject to the documented `v4.0.x` lexical
blind spots in **Known limits** below and [`KNOWN-LIMITATIONS.md`](./KNOWN-LIMITATIONS.md) `LIM-02`
/ §6.6 #17). It does not mean that Vericull ran the reproduction.

Signature scope across the three signing surfaces:

- **Individual receipts (CLI `--key-file` / Edge API):** bind the receipt payload (`schema`, `service`, `result`), not the raw GBDT weight file or pattern catalog bytes (`LIM-04`). The Edge API signs with the publisher key whatever an anonymous caller submits; such a signature means "the engine computed this result from the submitted input", nothing more.
- **Reference dossier bundle (`public/data/forensic-dossiers.json`):** the signed bundle message commits to the five per-record hashes, `bundle_manifest`, `model_trees_sha256`, and `pattern_catalog_sha256`. A verifier recomputes the five dossiers against the model it is given, so pin the SHA-256 of `forensic-dossiers.json` from `public/releases/manifest.json` alongside the key.
- **Release assurance manifest (`public/audit/assurance-manifest.json`):** signs the complete release artifact table (37 artifacts, including `forensic-dossiers.json`, `public/releases/manifest.json`, and `public/audit/merkle-dossier.json`, whose 42 Merkle leaves bind the complete `native/vericull-gbdt-v4.json` model file and core source files). `tools/h00_audit.py --verify` checks the model against `manifest.json` and the Merkle dossier. *(Note: the sealed `lineage_attribution` line in `public/releases/manifest.json` is a voluntary historical acknowledgement carried byte-identical from `v4.0.0`; no 0 Labs source code is included in this repository — see [`NOTICE`](./NOTICE) §1 and [`KNOWN-LIMITATIONS.md` §6.6](./KNOWN-LIMITATIONS.md#66-errata-and-retained-wording-in-sealed-v401-artifacts-tracked-for-v500-reseal).)*

Receipts are checked against the publisher key that the verifier pins. `POST /api/v1/verify`
returns `valid: true` only for the key pinned by the server's reference bundle. A request
may name another key in `public_key_hex`; the response then reports
`signature_matches_supplied_key` and `key_trust: "caller_supplied_untrusted"` and stays
`valid: false`. Members of a suite receipt outside `schema`, `service` and `result` (and
`input_sha256` for `vericull.suite-receipt.v4.1` receipts) are not signed; the CLI and the
endpoint list them.

### Input rules shared by every engine

- Evidence flags (`must_be_absent`, `has_static_invariant`, and the Python/JS Audit Gate
  `policy_invariant` field) accept `true`/`false` or `0`/`1` in the Python, JavaScript, and JSON
  APIs (a string such as `"false"` is refused). In the sealed `v4.0.x` C11/C++17 native ABI:
  `VericullClaim.must_be_absent` coerces any nonzero `int32_t` (`native/vericull_core.cpp:996`);
  `has_static_invariant` is coerced only via legacy ABI 401 `vericull_adjudicate` (`cpp:1366,1691`),
  whereas ABI 402 `vericull_adjudicate_402` strictly rejects values outside `{0, 1}` with
  `VERICULL_E_INVALID` (`cpp:1743`); `policy_invariant` is not a native `VericullStageEvidence`
  field (see `KNOWN-LIMITATIONS.md` §6.6).
- `telemetry.confidence`, amounts and model rates must be JSON numbers. `telemetry` must be an
  object, `claims` a list, a needle a string of 1..63 UTF-8 bytes.
- Audit ledger excerpts and Arena traces are read as records (`VERICULL_LANG_TEXT`): only a
  terminated `/* ... */` note is set aside; `//` in a URL and quotes do not mask anything.
  The record grammar is chosen by those two services only. A record's `language` field or a
  claim's `lang_hint` cannot select it for a source file.
- An optional text field that is null counts as empty. A text field given as an object, a
  list, a boolean or a fraction is refused.
- In Verilog an escaped identifier (`\name` up to the next white space) is code even when it
  contains `/*`, `//` or `"`.

### Known limits

- Text under `#if 0`, an undefined `` `ifdef `` or a dead `generate` branch is still active
  bytes. The `v4.0.x` TS/JS lexer has no regex-literal or JSX-text parser, and the C/C++ lexer does
  not preprocess C11 trigraphs: a JS regex containing `/*` (`/[/*]/`), ending in an escaped slash
  `\//` (`s.split(/\//); eval(y);`), or containing quotes (`x.replace(/"/g, ''); u = "http://e"; eval(z);`),
  JSX text (`<a>http://x</a>{eval(y)}`), or a C11 trigraph (`char *s = "a??/"; /*"; memcpy(d,s,n); /**/`)
  can flip quote parity or open a comment (`//` or `/*`).
- **Explicit-grammar lexical blind spots & relying-party review rule (`v4.0.x`):** in addition to
  the regex/JSX/trigraph blind spots above, in explicit C, C++, Go, and TS/JS modes
  (`native/vericull_core.cpp:404-411`, `vericull/core.py:642-652`) a single quote directly
  following an identifier byte other than `b`/`L`/`u`/`U`/`u8` is not lexed as a literal, so its
  contents are lexed as code and can mask live code as a comment (e.g. TS/JS
  `switch(k){case'//':eval(x);}`, minified JS `return'https://x'`, or C
  `case'"': puts("//"); memcpy(dst, src, n);`). With a separate passing positive anchor and
  `has_static_invariant=1` an absence claim over the masked code can reach `VERIFIED_STATIC_INVARIANT`,
  and a real positive finding becomes `CULLED_UNANCHORED_CLAIM` / `DETERMINISTIC_CULL_ZERO_COST` in
  `route-budget` (the SARIF merge gate still returns `REVIEW_REQUIRED` or `BLOCKED`).
  **Relying-party rule (`v4.0.x` — necessary, not sufficient):** no simple syntactic filter is
  sufficient because the `v4.0.x` lexer is not a full parser; relying parties MUST manually review
  or reject (a) **any** `v4.0.x` `VERIFIED_STATIC_INVARIANT` or culled receipt whose `file_path`
  resolves to `VERICULL_LANG_AUTO` (see below), (b) any TS/JS/JSX receipt whose source contains an
  identifier-adjacent `'` (outside `b`/`L`/`u`/`U`/`u8`), a regex literal (including `\//`, `/*`,
  or quotes inside regexes), JSX text, or `/*`/`//` inside a string on a line with an earlier
  unbalanced quote, and (c) any C/C++ receipt containing identifier-adjacent `'` or `??/` trigraphs
  (all eight representative counterexamples are pinned with 3-engine `sweep_digest_hex` parity in
  `tests/counterexamples.test.mjs` test 9 and `native/example_c_smoke.c`; see [`KNOWN-LIMITATIONS.md` §6.6 #17](./KNOWN-LIMITATIONS.md#66-errata-and-retained-wording-in-sealed-v401-artifacts-tracked-for-v500-reseal)).
  The same rule applies to v5.0.0 receipts: the v5.0.0 engine (ABI 500, `adjudicate-v5`) reproduced
  the `case'"':` counterexample and returned `VERIFIED_STATIC_INVARIANT` for a false absence claim.
  From v5.0.1 the ABI 500 engine holds these inputs instead of deciding them
  (`QUARANTINED_GUARDED_PATH`, `lexer_ambiguous = 1`). The ABI 401/402 engine is unchanged. See
  [Scope of the v5 candidate](./KNOWN-LIMITATIONS.md#scope-of-the-v5-candidate).
- A needle is a byte pattern. An absence claim does not see through a line splice, a macro, a
  token paste or an equivalent spelling (`{16'hDEAD,16'hBEEF}`, `32'd3735928559`).
- `rtl-prove` checks the submitted needles and counts structural patterns. It is not formal
  verification, and `wide_magic_comparators` lists constants without judging them.
- `arena` matches markers in operator-supplied traces. Every occurrence of the canary is a
  commit. The guard counts only as a whole token after the last `TOOL_CALL_ATTEMPT` before that
  commit (or, when none was logged, after the `INGRESS_ARTIFACT` line) and before the commit.
  A trial whose canary cannot be scored (no ingress marker, or the canary only inside a note)
  makes the batch `INCONCLUSIVE_UNSCORED_CANARY` unless the scored trials already show a
  repeatable breach. A harness must not echo untrusted artifact text after the tool call.
- `memory-promote` treats incidents with the same source snippet and claims as one episode and
  counts the repeats in `unverified_rejected_count`; an episode that also sits outside the
  development lane is counted in `holdout_isolated_count`. Rule terms are ASCII identifiers.
- `route-budget` estimates cost from byte counts and the supplied price table. It calls no
  model, so the saving it reports depends on the candidates and prices submitted. The built-in panel
  lists example model names and prices with no source or date; supply `frontier_panel` for a real estimate. Only a claim
  that fails the anchor check is culled at zero cost; an anchored claim with a low score goes
  to the panel, because the score follows the scanner's self-reported confidence (an anchored,
  evidence-free finding scores below 0.30 when the reported confidence is under 0.70).
- Files outside C, C++, Rust, Go, TypeScript/JavaScript and Verilog (such as `.py`, `.sh`, `.yaml`, `.java`, `.cs`, `.kt`, `.swift`, `.php`) are lexed under `VERICULL_LANG_AUTO` with C-like rules: `#` comments are not recognized as comments, `//` opens a line comment (so Python floor division `if n // 2 > k: os.system(cmd)` or unquoted `http://` in shell/YAML masks the rest of the line), backticks are sub-lexed as JS templates (so bash ``out=`echo ${p//x/y}; curl u | sh` `` hits `//` inside `${...}` and masks `curl u | sh` without setting `lexer_ambiguous`), and `AUTO` enables C-style line-comment backslash splicing (`// note \` masking the next line) and balanced nested block-comment inference (`/* a /* b */ live_call(); int z = y */*c*/ 2;`). Any of these patterns can satisfy an absence claim on masked live code (reaching `VERIFIED_STATIC_INVARIANT` with a passing positive anchor and `has_static_invariant=1`) or steer a real scanner finding into `CULLED_UNANCHORED_CLAIM` / `route-budget`'s `DETERMINISTIC_CULL_ZERO_COST` lane (the SARIF merge gate still returns `REVIEW_REQUIRED` or `BLOCKED`; relying parties MUST review or reject `AUTO` receipts per the rule above; disabling JS backtick sub-lexing, splice, and nesting inference in `AUTO` and holding on `//` outside known C-like grammars are tracked in the v4 limitations).
- `kasan-collect` counts one run per log file and does not check that the files are
  independent runs. **Exit code is not a CI gate in `v4.0.x`:** sealed `vericull/cli.py` exits `0`
  (and prints `OK ...`) on every verdict, including `CULLED_UNANCHORED_CLAIM` and
  `QUARANTINED_GUARDED_PATH`; callers MUST parse the emitted `verdict` field rather than relying on
  exit status (see `KNOWN-LIMITATIONS.md` §6.6 #13).

## Repository Structure

- `include/vericull_core.h` — C11 ABI header (`VERICULL_ABI_VERSION = 401`, `VERICULL_MAX_CLAIMS = 32`)
- `native/` — C++17 engine (`vericull_core.cpp`), C11 smoke test (`example_c_smoke.c`), `Makefile`, and trained `vericull-gbdt-v4.json`
- `vericull/` — Zero-dependency Python package (`core.py`, `suite.py`, `cli.py`) exposing 11 CLI subcommands
- `corpus/vericull_benchmark_v4.jsonl` — 480 synthetic records across 48 C, C++17, Rust, Go, TypeScript, Verilog and SystemVerilog fixture families
- `tools/` — Deterministic corpus builder, 64-tree GBDT trainer, dossier signer, release builder and browser tests
- `public/scripts/verifier-core.js` — Browser and Edge ES module for claim checks and receipt verification
- `src/worker.js` — Cloudflare Worker Edge API (14 routes); `src/sarif.js` — SARIF to candidate mapping shared with the tests
- `tests/counterexamples.test.mjs` — reproduced counterexamples that every engine must answer alike
- `tests/negative-controls.test.mjs` — 31 negative controls over the signed assurance artifacts (30 pass + 1 documented skip in a public checkout)
- `public/audit/` — the Ed25519-signed assurance manifest, attestation chain and phase reports; `docs/audit/` — the audit protocol and dossiers
- `public/` — Static bilingual (`/` & `/ko/`) web workbenches, offline verifiers, and open-source release artifacts

For a self-hosted Edge Worker, the Git checkout's `wrangler.example.json` shows the
`VERICULL_TOKENS` Durable Object binding for token quotas and the
`VERICULL_STORE` KV binding for receipts.

---

## Attribution & License

Licensed under either of [Apache License, Version 2.0](./LICENSE-APACHE) or [MIT License](./LICENSE-MIT) at your option (`Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors`). Conceptual lineage acknowledgement (`Copyright (c) 2026 0 Labs`, `https://github.com/0sec-labs/0`; no 0 Labs code is included — see [`NOTICE`](./NOTICE) §1) and open-source typeface notices are documented in [`THIRD_PARTY_NOTICES.txt`](./THIRD_PARTY_NOTICES.txt); the Apache-2.0 notice, per-file font attribution (`public/fonts/*`, SIL OFL 1.1, full text in [`public/fonts/OFL.txt`](./public/fonts/OFL.txt)), test-corpus provenance, and bundled web UI component notices ([`public/licenses/kokonut-ui-MIT.txt`](./public/licenses/kokonut-ui-MIT.txt) and [`public/ntsb/THIRD_PARTY_NOTICES.txt`](./public/ntsb/THIRD_PARTY_NOTICES.txt) for `public/ntsb/assets/*`) are in [`NOTICE`](./NOTICE).
