# Vericull v4.0.0 Formal Verification, Validation & Accreditation-Boundary Report (Phase 6 VV&A)

> **Accreditation Status:** **`NOT_ACCREDITED_DRY_LAB_ONLY`**
> **Provenance:** `field_exploit_execution: 0`, `composite_score: "none"`, `human_auditor_decision: null`, `machine_gate_verdict: "REQUIRES_HUMAN_AUDIT"`.
> **Manifesto Anchor:** 하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다. (*One human audits one ASI. What leads is existence, not capability.*)

## 1. Purpose & Scope

This Verification, Validation & Accreditation-Boundary (VV&A) dossier binds Vericull v4.0.0's mechanized formal proofs, unmodified C++17 sanitizer runs, and targeted fault-injection negative controls to explicit security invariants and honest soundness boundaries. It is machine-verified offline via `python3 -I tools/run_phase6_vva.py --verify` and cryptographically bound in `public/audit/assurance-manifest.json` (`SIGNED_RELEASE_KEY`).

No external third-party accreditation, certification, or live field-exploit validation is claimed. All formal results describe the exact verified properties, input bounds, and explicit limitations enumerated below.

## 2. Verification Layers & Targeted Fault-Injection Controls

1. **Bidirectional Source Transcription Sync (6 Live Functions):** `tools/run_formal_verify.py` strips `#ifdef FAULT_INJECT_*` fault branches and comments, tokenizes both `native/vericull_core.cpp` and `tests/formal/harness_abi_and_bounds.c`, and proves exact normalized body identity across 6 live functions (`has_bytes`, `claim_hint_lang`, `effective_lang`, `js_line_terminator_len`, `skip_line_splices`, `static_invariant_polarity_ok`), plus unique presence of the `R3-15` reachability guard and `claim_hint_lang` upper-bound guard.
2. **CBMC 6.11.0 Bounded Model Checking (`--json-ui --unwind 10 --unwinding-assertions`):**
   - Compiles unmodified `include/vericull_core.h` directly alongside the 6 normalized-equal C11 guards.
   - Clean proof: **159 properties checked, 0 failed, 1 unwinding assertion checked, 0 `.unwind.` failures**.
   - **4 Targeted Assertion-ID Fault Controls (`NC-CBMC-1..4`):** Every fault control is parsed directly from CBMC `--json-ui` and required to (a) exit `10` (`cProverStatus: "failure"`), (b) report **0 `.unwind.` failures**, and (c) fail the **exact expected property ID set** (`target_assertion_exact_match: true`):
     - `NC-CBMC-1-has-bytes-wrap`: fails `check_has_bytes_all_uint32.assertion.1..3`
     - `NC-CBMC-2-claim-hint-text`: fails `check_effective_lang_isolation.assertion.2..3`
     - `NC-CBMC-3-polarity-drop-neg-width`: fails `check_static_invariant_polarity.assertion.3..4`
     - `NC-CBMC-4-js-lineterm-oob`: fails `check_js_line_terminator_len.assertion.2,5` and `vc_js_line_terminator_len.pointer_dereference.11..24`
3. **Z3 5.3.3 Universal SMT-LIB2 Proofs (`-T:60 -memory:2048`, process-group `killpg`):**
   - **7 Universal Theorems (`unsat`) + 7 Paired Falsified-Axiom Controls (`sat`):** `N3_has_bytes_no_wrap`, `VC_R02_action_partition`, `VC_R04_wilson_quorum_guards`, `N8_microdollar_exact_int64`, `N5_lang_isolation`, `VC_R02_tree_acyclic_depth_bound`, and `ABI402_verdict_dominance_and_ambiguity_hold`.
4. **Unmodified Live Kernel ASan+UBSan (`native/vericull_core.cpp` + `tests/formal/asan_boundary_harness.c`):**
   - Compiles completely unmodified `native/vericull_core.cpp` under `-std=c++17 -ffp-contract=off -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=undefined -O1 -g`.
   - Executes **2,048 seeded boundary vectors (21,232 assertions), 0 ASan/UBSan findings**.
   - **2 Live Unmodified-Source Temp-Copy Fault Controls:** `NC-ASAN-1-r3-15-reachability-removed` (R3-15 disconnected-tree guard removed) and `NC-ASAN-2-claim-hint-text-escalation` (`claim_hint_lang` relaxed to `VERICULL_LANG_TEXT`).
5. **Wilson Binary32 vs Exact Rational Boundary Audit (`LIM-07`):**
   - Exhaustively audits all **199,994** nearest-boundary `(k, n)` pairs for `n = 4..100000`, openly recording all **110** IEEE-754 binary32 rounding disagreements against exact rational Wilson arithmetic with SHA-256 digest binding.

## 3. Traceability Matrix (Security Invariants -> Mechanized Evidence -> Soundness Boundary)

| Invariant ID | Target Contract | Mechanized Verification | Fault Control(s) | Honest Soundness Boundary |
|---|---|---|---|---|
| `VVA-01-ABI-LAYOUT` | C11 ABI 401/402 exact LP64 struct sizes (`VericullLexStats=24`, `VericullClaim=88`, `VericullReport=328`, `VericullReport402=344`), key field offsets, and magic constants | CBMC `check_abi_constants_and_layout` (static LP64 assertions) | (static CBMC layout assertions) | Verified statically by CBMC on target LP64 ABI (`include/vericull_core.h`); not re-checked by ASan `vericull_selftest_bounds`. |
| `VVA-02-N3-LOOKAHEAD` | Overflow-free unsigned lookahead `has_bytes(len, pos, n)` | CBMC (all `2^96` uint32 triples) + Z3 `N3_has_bytes_no_wrap` | `NC-CBMC-1`, `NC_Z3_1` | Universal over all `uint32_t` triples; C++17 callers verified via ASan (`LIM-05`). |
| `VVA-03-N5-LANG-ISOLATION` | Untrusted `claim_hint` can never escalate to `VERICULL_LANG_TEXT (7)` | CBMC + Z3 `N5_lang_isolation` + unmodified C++17 ASan | `NC-CBMC-2`, `NC_Z3_5`, `NC-ASAN-2` | Universal over all `2^64` `(trusted_mode, claim_hint)` uint32 pairs + live C++17 smoke. |
| `VVA-04-C2-JS-LINETERM` | Memory-safe ECMAScript LF/CR/U+2028/U+2029 lookahead | CBMC `check_js_line_terminator_len` (0 `.unwind.`) + ASan seeded vectors | `NC-CBMC-4` | CBMC bounded to symbolic 8-byte buffers (`limit <= 8`); larger buffers exercised under ASan. |
| `VVA-05-PHASE2-SPLICE` | C/C++ phase-2 `\\\n` / `\\\r\n` splice skipping termination & bounds | CBMC `check_skip_line_splices` (`--unwind 10`, 0 `.unwind.`) + ASan seeded vectors | (guarded via `NC-CBMC-1`) | CBMC bounded to symbolic 8-byte buffers (`hlen <= 8`); unbounded C++17 lexer exercised under ASan (`LIM-05`). |
| `VVA-06-STATIC-POLARITY` | Static invariant requires both positive and wide negative claims | CBMC `check_static_invariant_polarity` (0 `.unwind.`) + ASan | `NC-CBMC-3` | CBMC bounded to `num_claims == 2` and `hlen <= VERICULL_MAX_HAYSTACK_LEN`. |
| `VVA-07-VC-R02-DAG-BANDS` | Explicit 32-edge DAG walk termination bound (`<= 31` steps in `<= 32`-node ranked DAG), R3-15 reachability, 3-band partition | Z3 `VC_R02_action_partition` & `VC_R02_tree_acyclic_depth_bound` + ASan | `NC_Z3_2`, `NC_Z3_6` (2-node cycle), `NC-ASAN-1` | Z3 proves 32-edge walk impossibility directly over explicit edges and real-line partition; live C++17 float32 & `libm expf` 2-ULP bound documented in `LIM-08`. |
| `VVA-08-VC-R04-WILSON` | Wilson 95% quorum specification & binary32 cliff boundary audit | Z3 `VC_R04_wilson_quorum_guards` + ASan + full boundary audit | `NC_Z3_3` | Exact rational Wilson separated from binary32 ABI (110/199,994 boundary disagreements, `LIM-07`). |
| `VVA-09-ABI402-VERDICT` | Non-empty fresh-issuance (`!num_claims_zero && !legacy_aggregate`) ambiguity forces `QUARANTINED_HOLD`; `DETERMINISTIC_IMPACT` requires `!num_claims_zero`, `claims_ok`, `stage_mask` S4 bit, S4 quorum, and positive anchor | Z3 `ABI402_verdict_dominance_and_ambiguity_hold` + ASan 2,048 vectors | `NC_Z3_7` | Z3 proves three properties over the modeled boolean decision tree (non-empty fresh-issuance `!num_claims_zero && !legacy_aggregate` ambiguity hold == 1, `DETERMINISTIC_IMPACT` necessary conditions including `!num_claims_zero` and `stage_mask` S4 bit, and range `0..4`); branch alignment with `native/vericull_core.cpp:1315-1371` is audited by inspection, and full C++17 adjudication is dynamically sanitized via ASan+UBSan (`LIM-05`). |
| `VVA-10-N8-MICRODOLLAR` | Normalized micro-dollar `int64` range and order isomorphism (Python/JS Audit Gate) | Z3 `N8_microdollar_exact_int64` + Oracle O6 + Phase 5 suite | `NC_Z3_4` | Z3 proves normalized `(int_part, frac_part)` arithmetic; decimal/JSON parsing tested in Python/JS (not in C++17 native ABI). |

## 4. Explicit Accreditation & Soundness Boundaries

- **LIM-05 (C++17 STL Scope):** Apple libc++ `<vector>`/`<cmath>` templates and C++17 lambda exception guards inside `native/vericull_core.cpp` are outside CBMC's C++ frontend and are verified dynamically under Clang ASan+UBSan rather than unbounded model checking.
- **LIM-07 (Wilson Binary32 vs Exact Rational):** Production ABI 401/402 uses deterministic IEEE-754 binary32 (`wilson_ci95_f32`), differing from exact rational Wilson arithmetic on 110 of 199,994 nearest-boundary pairs for `n in 4..100000`.
- **LIM-08 (libm `expf` 2-ULP Boundary):** `native/vericull_core.cpp:1600` calls `std::exp(float)` (`libm expf`), exhibiting a disclosed 2-ULP `prob_bits` difference on Phase 5 probe `RT-05-15` vs Python/JS binary64 `exp` with 0 decision divergences.
- **Accreditation Standing:** `NOT_ACCREDITED_DRY_LAB_ONLY`. Final acceptance belongs strictly to the Single Human Auditor (`human_auditor_decision: null`).
