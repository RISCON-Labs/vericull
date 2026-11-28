# Vericull v5.0.0 Offline Audit & Verification Protocol (Phases 17–20)

> **RISCON Labs Manifesto Anchor:**
> - **KO:** 하나의 ASI를 하나의 인간이 감사한다. 앞서는 것은 능력이 아니라 존재다.
> - **EN:** One human audits one ASI. What leads is existence, not capability.
> - **Author:** Byung Chul (Alex) Lee, Founder, RISCON Labs

## 1. Governance Invariants & Scope Boundaries

Every machine-generated verification artifact in Vericull v5.0.0 enforces these immutable invariants:

| Invariant | Required Value | Meaning |
|---|---|---|
| `accreditation_status` | `"NOT_ACCREDITED_DRY_LAB_ONLY"` | Independent dry-lab mechanized verification; not third-party accredited certification |
| `is_human_approval` | `false` | Machine verification records never claim human sign-off |
| `human_auditor_decision` | `null` | Decision authority remains exclusively with the Single Human Auditor (`H-00`) |
| `composite_score` | `"none"` | No synthetic composite quality index |
| `v4_baseline_parity` | `41/42` leaves bit-identical + 1 redacted contract leaf | 41/42 frozen v4.0.0 Merkle leaves remain bit-identical to commit `32a17f4`; only `docs/audit/integration-contract.json` (`audit_models`) was honestly redacted and transparently resealed in Epoch 16 (`P16-PUBLIC-REDACTION-RESEAL`) |

Extending Vericull's mechanized verification track record across Phases 17–20 neither proves nor disproves the RISCON Labs Manifesto thesis.

## 2. Phase 17–20 Closure Map (`LIM-01` through `LIM-12`)

| Phase | Artifacts & Engines | Limitations Closed |
|---|---|---|
| **Phase 17** | Pure ISO C11 ABI 500 core (`include/vericull_core_v5.h`, `native/vericull_core_v5.c`, `native/vericull_v5_*.inc`), exact integer Wilson quorum, deterministic Cody-Waite `exp`/`sigmoid`, exact micro-dollar strings, signed `vericull.receipt.v5` & `vericull.suite-receipt.v5` | `LIM-04`, `LIM-05`, `LIM-07`, `LIM-08`, `LIM-12` |
| **Phase 18** | Track 2 multi-language semantic AST/CFG analyzer (`vericull/semantic.py`), deny-default confined zero-egress execution witness (`vericull/exec_witness.py`), compiled OSS CVE v2 corpus & pinned GBDT v5 router (`corpus/real-oss-cve-v2.json`, `native/vericull-gbdt-v5.json`), CVE disclosure packager/verifier (`vericull/cve_pack.py`), production CLI (`doctor`, `scan`, `witness`, `cve-pack`, `verify-pack`) | `LIM-01`, `LIM-02`, `LIM-09`, `LIM-10`, `LIM-11` |
| **Phase 19** | SLSA v1.0 provenance (`public/audit/phase19/slsa-v5-repro-manifest.json`, `*.sigstore.json`), 2-builder bit-identical Linux x86-64 ELF reproducibility, AMD SEV-SNP CVM TEE remote-attested witness (`tee-witness-bundle.json`, `clouds/confidential/verify_tee_quote.py`), and offline-verifiable triple public transparency anchors (Sigstore Rekor + FreeTSA + DigiCert RFC 3161 TSA in `transparency-anchors.json`) | `LIM-03`, `LIM-06` |
| **Phase 20** | Unified CLI (`calc-gate`, `family-gate`, `mcp`), pure-stdlib STDIO JSON-RPC 2.0 MCP server (`vericull/mcp_server.py`), 7 RISCON Security-by-Business gates with Python ↔ JS bit-exact parity (`vericull/family_gates.py`, `src/family-gates.js`), Worker v5 security hardening (HTTP→HTTPS 301, DO token revocation & per-IP rate limiting, anonymous raw-retention refusal, 32-hex v5 attestation lookup, configurable NTSB origin), and Epoch 17–20 v5 assurance reseal | Full-family suite integration & Worker v5 hardening |

## 3. Complete Offline Verification Commands

All commands below execute offline with zero paid API calls and zero network access required for verification:

```bash
# 1. Verify v4 baseline (42-leaf RFC 6962 Merkle tree + 16-epoch attestation chain incl. Epoch 16 redaction reseal)
python3 -I tools/run_phase9_cleanroom_merkle.py --verify-merkle-only
python3 -I -B tools/run_phase15_attestation_chain.py --verify

# 2. Build & verify Phase 17 ABI 500 pure ISO C11 core + Python + JS bit-exact parity
make -C native all
python3 -I tools/run_phase17_v5_core.py

# 3. Verify Phase 18 Track 2 semantic AST/CFG + deny-default zero-egress witness + CLI
python3 -I tools/run_phase18_semantic_witness.py --verify
python3 -B -m vericull.cli doctor --json

# 4. Verify Phase 19 SLSA v1.0 + 2-builder ELF match + SEV-SNP TEE quote + triple transparency anchors
python3 -I tools/run_phase19_supply_chain_tee.py --verify

# 5. Verify Phase 20 7 business gates + calc-gate + Python/JS parity + Epoch 17-20 v5 reseal
python3 -I tools/run_phase20_family_gates.py --verify
python3 -I -B tools/run_phase20_v5_reseal.py --verify

# 6. Full Vericull v5.0.0 JavaScript/Node.js + CLI + Worker + Negative-Control test suites
npm run test:v5
npm run check:v5
```

## 4. Additive v5 Assurance Artifacts

To preserve 41/42 v4.0.0 Merkle leaves bit-identical and maintain an append-only audit trail without silent rewriting, v5 assurance records are published as additive v5 documents chained directly off `public/audit/attestation-chain.json` Epoch 16 (`P16-PUBLIC-REDACTION-RESEAL`):

- `public/audit/audit-defect-ledger-v5.json` (`vericull.audit-defect-ledger.v5`)
- `public/audit/merkle-dossier-v5.json` (`vericull.merkle-dossier.v5`, RFC 6962 tree binding the 42-leaf v4 Merkle dossier + Phase 17–20 artifacts)
- `public/audit/attestation-chain-v5.json` (`vericull.attestation-chain.v5`, append-only Epochs 17–20 chaining directly off canonical `v4.0.1` Epoch 16 head `854ca9224d20f5345deacec184cf38933b4cabd02b151c5936f23915c2ddf6d4`, which itself extends `v4.0.0` Epoch 15 head `8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041`)
- `public/audit/v5-assurance-manifest.json` (`vericull.assurance-manifest.v5`, Ed25519 publisher-signed manifest carrying `supersedes` lineage metadata)

## 5. Transparent Redaction & Release Lineage Disclosure

Prior to public release, internal model gateway routing aliases and internal operational spend figures in contract metadata (`docs/audit/integration-contract-p17-p20.json` and `docs/audit/integration-contract.json`) are honestly marked `"[REDACTED: internal routing]"` and `"[REDACTED: internal spend]"`. No synthetic model aliases were fabricated, and no verification code, test assertions, or cryptographic proofs were weakened.
