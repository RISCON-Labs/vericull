# Vericull v5.0.1: Architecture & Suite Specification (SIMUL Edition 24)

- **Brand Name**: Vericull (`Verify` + `Cull`: *"Verify the proof, cull the noise"*)
- **SIMUL Edition**: Edition 24 (`simul.risconlabs.com`)
- **Public Subdomain**: `https://vericull.risconlabs.com` (`/` English primary, `/ko/` Korean mirror)
- **License**: **`MIT OR Apache-2.0`** (`Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors`)
- **Conceptual Lineage Attribution**: Acknowledges `Copyright (c) 2026 0 Labs` (`https://github.com/0sec-labs/0`, `MIT OR Apache-2.0`) per [`THIRD_PARTY_NOTICES.txt`](./THIRD_PARTY_NOTICES.txt) and [`NOTICE`](./NOTICE); no 0 Labs code is included in this repository.
- **Steward**: RISCON Co., Ltd. (주식회사 리스콘 · Busan, Republic of Korea)

This repository adds the ABI 500 C11 engine alongside the ABI 401/402 engine documented below. Phase 17–20 records are listed in [CHANGELOG.md](./CHANGELOG.md).

## 1. Core Deterministic Pipeline

The C11/C++17, Python and JavaScript engines share claim, model and verdict specifications. The Python and WebCrypto implementations sign and verify Ed25519 receipts.

1. **Byte-Exact Lexical Classifier & `VCND` (`0x56434E44`) Aho-Corasick Automaton (`VC-R01`)**: Classifies each cited span as code, comment, or string literal across up to `VERICULL_MAX_CLAIMS = 32` positive or negative claims.
   - **Lexer states (6):** `CODE`, `LINE_COMMENT` (with `\\\n` splicing), `BLOCK_COMMENT`, `DOUBLE_STRING`, Rust `r#*"..."#*` raw strings, and C++11 `R"delim(...)delim"` raw strings.
   - **Special cases:** Bounded single-quote char literals (preserving Rust `'a` lifetimes), JS/TS template `${...}` / backtick expressions, Verilog escaped identifiers, and text-record mode.
   - **Verdicts:** A positive claim matching only inside comments or string literals triggers `CULLED_UNANCHORED_CLAIM`; an absence claim fails on any occurrence outside comments.
2. **`VCSF-36` Schema & 64-Tree Float32 GBDT Classifier (`VC-R02`)**: Evaluates 36 features in a 64-tree model with maximum depth 4. The model was trained on 480 synthetic records across 48 fixture families. The manifest records fixture-grouped five-fold scores. The model returns `ACTION_CULL`, `ACTION_QUARANTINE` or `ACTION_ESCALATE`.
3. **`VCPC` (`Vericull Pattern Catalog`) & Guarded-Path Quarantine (`VC-R03`)**: Scores FNV-1a64 deduplicated identifier overlap weighted by inverse document frequency (IDF) and divided by `sqrt(token_count + 2)`, plus scope prior and CWE boost, across 4 scopes (`case_note`, `team_checklist`, `control_rule`, `charter_invariant`). Anchored claims without dynamic proof are held in `QUARANTINED_GUARDED_PATH` unless paired with an active negative invariant (`VERIFIED_STATIC_INVARIANT`).
4. **`VC-R04` Wilson 95% Lower-Bound Gate & RFC 8032 Ed25519 Seal (`VCVD`, `0x56435644`)**: Evaluates whether supplied run counts satisfy the minimum of four attempts and Wilson 95% lower bound of 0.50. The counts and stage bits are reported by the submitter and impossible counts are refused. Ed25519 seals canonical `VERICULL-VCVD-V4`, `VERICULL-BUNDLE-V4` and `VERICULL-SUITE-V4` payloads.

## 2. Vericull 5-Service Verification Suite

1. **Vericull Mechanized Audit Gate** (`vericull audit` / `/api/v1/suite/audit`) checks source anchors and specified amount limits for submitted decision records.
2. **Vericull 1-Person ASI Red-Team Arena** (`vericull arena` / `/api/v1/suite/arena`) checks approval markers in submitted traces and reports a Wilson interval across the supplied trials.
3. **Vericull Dry-Lab RTL & Firmware Prover** (`vericull rtl-prove` / `/api/v1/suite/rtl-prove` and Home Tab 6) checks active Verilog/SystemVerilog spans, selected structural hazards and the reported regression quorum.
4. **Vericull Cost-Aware Triage Router** (`vericull route-budget` / `/api/v1/suite/route-budget`) scores candidates and estimates panel review cost from their token budgets and model rates.
5. **Vericull Post-Mortem Memory Promoter** (`vericull memory-promote` / `/api/v1/suite/memory-promote`) groups supported incidents, excludes holdouts from promotion and hashes the resulting rules.
