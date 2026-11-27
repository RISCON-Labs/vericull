# VERICULL AUDIT PROTOCOL v1 (Phases 1 through 16)

> **RISCON Labs Manifesto Anchor (verbatim)**
> - **KO:** 하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다.
> - **EN:** One human audits one ASI. What leads is existence, not capability.
> - **Founder:** Byung Chul (Alex) Lee, Founder, RISCON Labs

## 1. Purpose, Standing, and Scope Boundary

Vericull v4.0.0 (SIMUL Edition 24) is an open-source, zero-LLM, zero-external-runtime-dependency deterministic security and governance adjudication kernel (`include/vericull_core.h`, `native/vericull_core.cpp`, `vericull/core.py`, `public/scripts/verifier-core.js`, `src/worker.js`, `src/sarif.js`).

This protocol defines the unified, reproducible, offline-verifiable audit standard covering Phases 1 through 16:

- **Accreditation Standing:** `NOT_ACCREDITED_DRY_LAB_ONLY`. No external laboratory certification or regulatory accreditation is claimed.
- **Non-Aggregated Vector Standing:** `composite_score: "none"`. All 7 H-00 verification pillars and all Phase 5 through 16 gates are reported as an uncollapsed vector so no weakness can be hidden behind a composite number.
- **Single Human Auditor Standing:** `public/audit/assurance-manifest.json` and `public/audit/h00-audit-report.json` carry top-level `machine_gate_verdict: "REQUIRES_HUMAN_AUDIT"` and `human_auditor_decision: null`. `public/audit/attestation-chain.json` carries top-level `machine_gate_verdict: "REQUIRES_HUMAN_AUDIT"`, `is_human_approval: false`, and `human_auditor_decision: null`, and every one of its `13` epoch entries explicitly carries `is_human_approval: false` and `human_auditor_decision: null`. Machine verifiers execute capability-delegated checks; final acceptance, override, or deferral remains exclusively with the Single Human Auditor.
- **Manifesto Epistemic Boundary:** Extending this dated audit track record demonstrates historical empirical, mathematical, and cryptographic evidence up to the recorded timestamp. It does **not** claim to prove or disprove the RISCON Labs Manifesto thesis.
- **Dry-Lab Safety Invariant:** `field_exploit_execution: 0`, `auto_executed: 0`. No live exploit payloads are launched against external targets.

## 2. Timestamped Audit Track Record Alignment (`riscon-audit-ledger/v1`)

Vericull implements the three pillars of the RISCON timestamped track-record model:

1. **Pre-Committed Sealed Verdicts & Corpora (Direct and Indirect Binding):**
   - `corpus/adversarial-redteam-512.v1.json` and `corpus/spub-cwe-owasp-juliet-cve.v1.json` are pre-committed to Git and directly bound by SHA-256 across `public/audit/assurance-manifest.json` (`37` bound artifacts), RFC 6962 `public/audit/merkle-dossier.json` (`42` strictly acyclic leaves), and `public/audit/attestation-chain.json` (Epochs 2 and 4).
   - `data/standards/external-security-oracles.v1.json` is pre-committed to Git, directly bound in `public/audit/assurance-manifest.json` (`37` artifacts) and `public/audit/merkle-dossier.json` (`42` leaves), and indirectly bound into `public/audit/attestation-chain.json` Epoch 1 via `public/audit/external-oracles-report.json` (`dataset_sha256`).
   - `corpus/adversarial-evasion-256.v1.json` is pre-committed to Git and indirectly bound into `public/audit/assurance-manifest.json`, `public/audit/merkle-dossier.json`, and `public/audit/h00-audit-report.json` via `public/audit/adversarial-benchmark-report.json` (`dataset.sha256`).
   - `public/audit/attestation-chain.json` (`13` epochs, `P4-BASELINE` through `P16-UNIFIED-PROTOCOL`) extends the signed Phase 15 12-epoch checkpoint (`12:97bdaf3d7d7c3368c0b87b4ec7b93e24da88f4758997c58530a22af56c0ea065`, commit `9dc78ea`) verbatim via `--prior-chain`.
2. **Real Defect & Limitation Ledger:** Every discovered boundary, precision cliff, corpus erratum, or audit defect is preserved transparently in `public/audit/audit-defect-ledger.json` (`LIM-01` through `LIM-12` plus closed defect records with live regression tests `NC-1` through `NC-29b`).
3. **Human Intervention Separation:** Top-level gate artifacts (`h00-audit-report.json`, `assurance-manifest.json`, and `attestation-chain.json`) emit `machine_gate_verdict: "REQUIRES_HUMAN_AUDIT"` and `human_auditor_decision: null`, while `attestation-chain.json` additionally enforces `is_human_approval: false` and `human_auditor_decision: null` on its root and on every individual epoch entry.

## 3. Immutable Core & Pre-Execution Trust Architecture

All Phases 5 through 16 leave the 9 released v4.0.0 engine, Worker, GBDT model, signed reference bundle, and SDK archive files byte-identical to baseline commit `67720cfde5f51f38333711277e0db108e640c8f5`:

- `native_source_sha256` = `SHA-256(include/vericull_core.h + "\n" + native/vericull_core.cpp)` = `62d78d138c315e15297136f475d9cb75d71f3d2ba713fe1e3680ffcd0a8c0d01`
- Pinned publisher Ed25519 public key: `418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e`
- Public key SHA-256 fingerprint: `01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09`

Every Phase 9 through Phase 15 `--verify` tool enforces **two-phase fail-closed pre-execution authentication**:

- **Phase 1 (Zero Target Execution):** Acquires bound bytes once into immutable `bytes`, authenticates `public/audit/assurance-manifest.json` (`37` bound artifacts) using its own self-contained pure-stdlib VC-R02 safe-integer profile of RFC 8785 JCS (`|n| <= 2^53 - 1`) + RFC 8032 Ed25519 verifier against the embedded publisher pin (or `--pin` with atomic `O_NOFOLLOW` symlink refusal in Phase 15), strict-parses bound JSON artifacts, verifies Phase 2 source inputs into an in-memory blob map, and exits non-zero with `executions_started: 0` and `0` stderr bytes on any schema, signature, digest, symlink, or I/O error.
- **Phase 2 (Isolated Execution):** Compiles and executes strictly from authenticated in-memory blobs inside temporary build directories with compiler `TMPDIR` confined inside the verifier's own temporary directory (passing cleanly inside macOS `sandbox-exec` write-confined zero-network sandboxes, while Phase 13 enforces direct kernel Seatbelt/netns egress denial without inherited fallback).

## 4. Phase-by-Phase Verification Matrix (Phases 1 through 16)

| Phase | Scope | Primary Artifacts | Negative Controls |
|---|---|---|---|
| **P1-P4** | Native C++17 / Python / JS parity, Ed25519 signed dossiers, external reference oracles (`O1`-`O6`, `57/57`), 6x6 full-reseal mutation matrix (`9/9`), unified H-00 audit, Ed25519 `assurance-manifest.json`, initial dual-cloud witness | `h00-audit-report.json`, `external-oracles-report.json`, `oracle-neg-controls.json`, `assurance-manifest.json` | `NC-1` .. `NC-18` |
| **P5** | Pre-committed 512-case adversarial red-team corpus (engine-free generator) + synthetic 2-tree `4*SE` & Poisson-Binomial calibration | `corpus/adversarial-redteam-512.v1.json`, `phase5-calibration-report.json` | `NC-19` (`5/5` live) |
| **P6** | Unmodified-kernel CBMC 6.11.0 (`--json-ui`, `159/159`, `0 .unwind.`), Z3 5.3.3 (`7+7`), dual ASan+UBSan controls (`2,048` vectors), Formal VV&A Dossier | `formal-verification-report.json`, `phase6-formal-vva-report.json`, `docs/audit/VVA-REPORT.md` | `NC-20` (`4/4` live) |
| **P7** | Pre-committed 72-case `S-PUB` empirical corpus (NVD CVE / NIST Juliet / OWASP CWE / MITRE CWE) + air-gapped Open Refutation Kit | `corpus/spub-cwe-owasp-juliet-cve.v1.json`, `phase7-spub-report.json`, `vericull-refutation-kit-20261123-20674f12.tar.gz` | `NC-21` (`4/4` live) |
| **P8** | 5-surface Counter-ASI worst-case boundary analysis (`8,195` GBDT logits, `199,994` Wilson pairs, lexer/SARIF/N8 probes) + `16/16` proof-carrying counterexamples (incl. `LIM-12`) | `phase8-minimax-report.json` | `NC-22` (`4/4` live) |
| **P9** | Spec-only clean-room ISO C11 verifier (`0` repo headers via `-MM`/`-M`) + RFC 6962 binary SHA-256 Merkle transparency dossier | `tools/cleanroom_spec_verifier.c`, `merkle-dossier.json`, `phase9-cleanroom-merkle-report.json` | `NC-23` (`4/4` live) |
| **P10** | Compiler trusting-trust diversity (Apple Clang ARM64 `-O0/-O2/-O3` live + Linux x86-64 GCC/Clang/Zig/Rust FFI witness, bit-exact cross-ISA), CycloneDX 1.5 + SPDX 2.3 SBOMs (`20` components, `0` runtime deps), honest SLSA v1.0 L1 (`LIM-03`) | `sbom-cyclonedx.json`, `sbom-spdx.json`, `phase10-diversity-sbom-report.json` | `NC-24` (`4/4` live) |
| **P11** | LLVM IR verification (`opt -passes=verify`), `angr 10.0.7` x86-64 ELF symbolic proofs + `R3-15` mutant counterexample replayed cross-ISA, live ABI/import symbol audit (`11/11`, `0/7` banned), Z3 5.3.3 `QF_BV` (`4/4`) | `phase11-binary-formal-report.json` | `NC-25` (`4/4` live) |
| **P12** | Clang `libFuzzer` (ASan+UBSan, `20,897,933` execs, `3` targets, `0` crashes), `AFL++ 4.09c` (`104,961` execs, `0` crashes/hangs), live ASan+UBSan `1,024` diff-fuzz + `256` GBDT + `256` C11 parser fuzz | `phase12-fuzzing-report.json` | `NC-26` (`4/4` live) |
| **P13** | Isolated zero-egress red/blue containment drills (live macOS Seatbelt `deny network*` `10.75 MB` sweep + recorded Linux `unshare --net` `ENETUNREACH` `errno=101`, `7/7` drills contained, live `vc.adjudicate_record` circuit breaker `callback_invocations=0`, `auto_executed: 0`) | `phase13-containment-report.json` | `NC-27` (`4/4` live) |
| **P14** | Minimal 6-file TCB inventory (`0` ext deps), Linux `seccomp-bpf` (`SCMP_ACT_KILL_PROCESS`, `17` syscalls, `3/3` `SIGSYS -31`), and `0`-import freestanding WASM32 binary (`vericull-zero-cap.wasm`, `5,017` B) instantiated live with `{}` across `77` adjudications & `124` Wilson pairs (`0` divergences) | `tools/vericull_zero_cap_wasm.c`, `tools/eval_phase14_wasm.mjs`, `vericull-zero-cap.wasm`, `phase14-capability-report.json` | `NC-28` (`4/4` live) |
| **P15** | Continuous hash-chained Ed25519 attestation transparency log (`riscon-audit-ledger/v1-compatible`, external `--prior-head`/`--prior-chain` multi-date append-only continuity with atomic `O_NOFOLLOW` symlink refusal) + live Dual-ISA AWS EC2 ARM64 (`i-08445d4574a451f37`) and Azure VM x86-64 (`vc-w-02c1b8df`) `MATCH` witness mesh (`0` leftover cloud resources) | `attestation-chain.json`, `cloud-runs.json`, `vericull-witness-kit-v4.tar.gz` | `NC-29` + `NC-29b` (`4/4` live) |
| **P16** | Signed repository seal: unified `VERICULL-AUDIT-PROTOCOL v1`, full-tree `42`-leaf strictly acyclic RFC 6962 Merkle refresh, `13`-epoch append-only attestation chain extension (`P16-UNIFIED-PROTOCOL` preserving Phase 15 checkpoint `12:97bdaf3d...` verbatim), air-gapped Open Refutation Kit verification, and final H-00 + `37`-artifact Ed25519 manifest seal. Post-audit rollout (`main` fast-forward merge, Cloudflare deploy, and live HTTPS SHA-256 verification) executes only after passing the Phase 16 audit gate and is recorded in the external deploy receipt. | `docs/audit/VERICULL-AUDIT-PROTOCOL-v1.md`, `merkle-dossier.json`, `attestation-chain.json`, `h00-audit-report.json`, `assurance-manifest.json` | Full `check_site.mjs --python` + `NC-1..NC-29b` |

## 5. Offline Air-Gapped Verification Procedure

Offline verification is divided cleanly into two tiers by toolchain requirement:

### Tier A: Pure Python 3 Standard Library Only (Zero Network, Zero Third-Party Packages, Zero External Binaries)

```bash
# 1. Verify Ed25519 release-key manifest binding all 37 assurance artifacts
python3 -I -B tools/sign_assurance_manifest.py --verify

# 2. Verify 42-leaf RFC 6962 binary SHA-256 Merkle transparency dossier (zero execution)
python3 -I -B tools/run_phase9_cleanroom_merkle.py --verify-merkle-only

# 3. Verify 13-epoch hash-chained Ed25519 attestation log AND Phase 15 append-only checkpoint continuity
python3 -I -B tools/run_phase15_attestation_chain.py --verify \
  --prior-head 12:97bdaf3d7d7c3368c0b87b4ec7b93e24da88f4758997c58530a22af56c0ea065

# 4. Verify deterministic Phase 4 Witness Kit and Phase 7 Air-Gapped Open Refutation Kit byte-for-byte
python3 -I -B tools/build_witness_kit.py --verify
python3 -I -B tools/build_open_refutation_kit.py --verify
```

### Tier B: Full Live Recompilation, Formal Replay, and Site Gate (Zero Network; Requires Local System Toolchains)

Full live recomputation (`h00_audit.py --verify`, Phase 10-14 verifiers, and `check_site.mjs --python`) requires zero network access and zero pip/npm third-party runtime packages, and additionally requires local host system tools: a C11/C++17 compiler (`cc`/`c++` with ASan/UBSan support), `nm` (required by Phase 11 live ABI/import symbol audits), `z3` (required by Phase 11 live `QF_BV` theorem replay and called by `h00_audit.py`), `node` (JS parity, Phase 14 WASM32 replay, and `check_site.mjs`), `git` (pre-commit blob parity in Phases 4/5/7 and `h00_audit.py`), and macOS `sandbox-exec` or Linux `unshare` (required by Phase 13 direct kernel zero-egress enforcement without nested-sandbox conflicts):

```bash
# 5. Run full 7-pillar unified H-00 audit pipeline
python3 -I -B tools/h00_audit.py --verify

# 6. Execute individual phase verifiers offline (example under macOS zero-network Seatbelt sandbox)
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  python3 -I -B tools/run_phase10_diversity_sbom.py --verify
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  python3 -I -B tools/run_phase11_binary_formal.py --verify
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  python3 -I -B tools/run_phase12_diff_fuzzing.py --verify
python3 -I -B tools/run_phase13_zero_egress_drills.py --verify
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  python3 -I -B tools/run_phase14_capability_pinning.py --verify

# 7. Full site, test, and negative-control gate
node tools/check_site.mjs --python
```

## 6. Disclosed Open Limitations

All known boundaries remain explicitly open in `public/audit/audit-defect-ledger.json`:

- `LIM-01-REAL-CVE-SOURCE-ONLY`: Vericull adjudicates structured verification evidence, not source-only vulnerability detection (`2026-11-16` blind `0/21` TP disclosure).
- `LIM-02-DOCUMENTED-LEXER-BLIND-SPOTS`: Preprocessor dead branches (`#if 0`), token-pasting (`##`), JS regex `/*`, Verilog spelling equivalents, and `#` comments under C-like rules.
- `LIM-03-SLSA-HOSTED-BUILDER`: Substantiates `SLSA_BUILD_L1` deterministic local builds + Ed25519 + dual-ISA witness replay, not hosted isolated CI L2/L3 builders.
- `LIM-04-MODEL-OUTSIDE-SIGNATURE`: GBDT weights are integrity-pinned by SHA-256 outside individual receipt signatures.
- `LIM-05-CBMC-CPP-STL-SCOPE`: CBMC verifies unmodified header + C11 transcriptions; `angr` verifies unmodified stack-only `vericull_gbdt_eval`; STL-allocating `vericull_adjudicate_402` is covered by `libFuzzer` + `AFL++` + ASan/UBSan.
- `LIM-06-CLOUDFLARE-ETAG-BOUNDARY`: Cloudflare `script_etag` requires account credentials and is not a public runtime image SHA-256.
- `LIM-07-WILSON-BINARY32-BOUNDARY` & `LIM-08-LIBM-EXPF-ULP-BOUNDARY`: Exact IEEE-754 binary32 Wilson (`110` rational disagreements) and host `libm expf` (`<= 2` ULP) boundaries.
- `LIM-09` & `LIM-11`: Preserved pre-committed corpus fixture errata (`RT-12-64` and `S-PUB` compact idioms).
- `LIM-10-SPUB-REFACTORED-PATCH-SEMANTIC-EQUIVALENCE`: Literal absence needles cannot prove semantic equivalence of external helper calls.
- `LIM-12-JSON-NUMBER-MICRODOLLAR-BINARY64-CLIFF`: JSON `committed_amount_usd` binary64 rounding above `2^33` (`10000000000.000001`).
