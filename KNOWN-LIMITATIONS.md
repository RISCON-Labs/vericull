# Known limitations for Vericull 5.0.1

## Scope of the v5 candidate

The signed v5 manifest covers 18 artifacts and a 62-leaf Merkle dossier. The
historical v4.0.1 evidence remains available in the same checkout. The legacy
verification entry point checks the v5 seal, builds a temporary view using v4
sources recovered from the pinned SDK and two kits, and runs the v4 tests there.
The original negative controls operate on mutable copies of the recovered data.
The following publication issues remain open.

- The signed evidence in this checkout (the v5 assurance manifest, the Merkle
  dossier, the phase reports and the SDK archive) is the v5.0.0 evidence.
  v5.0.1 changes source files that this evidence binds, so the checks that
  compare the checkout with it fail until the publisher regenerates and signs
  the evidence for v5.0.1. Nothing in the signed v4.0.1 or v5.0.0 records was
  edited.
- The lexical blind spots listed under `LIM-02` and in section 6.6 item 17
  were present in v5.0.0 (ABI 500) as well as in v4.0.x. Checked on the
  v5.0.0 tree on 2026-11-29 with `adjudicate-v5`: for the C source
  `case'"': puts("//"); if (n > cap) return; memcpy(dst, src, n);` with
  `has_static_invariant=1`, a passing positive anchor and the absence claim
  `if (n > cap)`, the result was `VERIFIED_STATIC_INVARIANT` although the
  bounds check is present. The relying-party rule labelled `v4.0.x` in those
  sections applies unchanged to v5.0.0 receipts. A v5.0.0 receipt carries
  `native_v5_source_sha256` `814a869b584c5d7b4a45a7df605574e2aedd60611d4c68c6068a2dd57d5ebd61`.
- v5.0.1 does not parse these constructs. In the ABI 500 engine the lexer
  marks the bytes it cannot classify as in doubt, and the sweep holds a claim
  whose needle touches them: the verdict is `QUARANTINED_GUARDED_PATH` with
  `lexer_ambiguous = 1` and no claim counted as passed. An absence claim is
  not certified and a positive finding is not culled. The byte classes
  themselves are unchanged. In doubt are: every byte of a file whose grammar
  resolves to `VERICULL_LANG_AUTO`; in C and C++, everything from a `??/` or
  `??'` trigraph; in C, C++, Go and TS/JS, a single quote directly behind an
  identifier byte that the lexer leaves as code (C and C++ digit separators
  excepted); in TS/JS, a `/` where an expression may start (a regular
  expression or a division) and everything from a `<` that may open JSX. A
  claim is still decided when an active match lies in front of the doubt, or
  when its needle occurs nowhere in the doubtful bytes. The record above now
  returns `QUARANTINED_GUARDED_PATH` (0 of 2 claims, `lexer_ambiguous = 1`),
  and with `case 34:` it returns `CULLED_UNANCHORED_CLAIM` as before.
  `tests/v501-lexer-hold.test.mjs` runs 20 records that v5.0.0 certified or
  culled (the eight representative counterexamples in both polarities, an
  unknown extension and two first-turn cases) and 11 controls through the
  C11 library, the Python port and the JavaScript port; the three reports
  are equal field for field and every control keeps its v5.0.0 result.
- What v5.0.1 leaves open in this area:
  - The ABI 401/402 engine (`native/vericull_core.cpp`, `vericull/core.py`,
    `public/scripts/verifier-core.js`) is not changed, because the signed v4
    evidence replays it byte for byte. `adjudicate`, the five suite services,
    the SARIF gate and `/api/v1` keep the blind spots, and the relying-party
    rule applies to their receipts.
  - Neither engine sees through a dead preprocessor branch (`#if 0`), a
    macro, a `##` token paste, a line splice inside a needle or an equivalent
    spelling. A positive claim on code under `#if 0` still passes the sweep.
  - The hold is a list of constructs, not a parser. A construct outside the
    list that misleads the lexer is not held.
  - The hold is conservative. A division behind `)` with a quote or `//`
    later on the line, TypeScript `<T>(x) => x` and every `.jsx`/`.tsx` file
    from its first element on are held although a parser could decide them.
    A TS/JS doubt ends at the line break only when nothing on the rest of the
    line can carry a token over it; otherwise it runs to the end of the file.
    How often real repositories are held has not been measured.
- The v4-compatible core and historical CLI retain 4.0.0 strings. The v5
  distribution version is 5.0.0. The live core, CLI and browser verifier are
  bound by the v5 Merkle dossier. Changing these files requires publisher
  signing of the affected evidence.
- The browser Ed25519 verifier delegates point validation to WebCrypto. On
  Node.js 22 the small-order identity vector was accepted by the legacy verifier.
  Use Node.js 24 or later. Adding an explicit JavaScript point check requires
  updating both the historical v4 evidence and the v5 seal. The published
  vector has not been tested across browser engines.
- Audit provenance. The audit records state which tools and models were used
  to find defects. Eight entries in the signed defect ledgers name GPT-6.2 Astra
  with finding dates from 2026-11-21 to 2026-11-23. No service snapshot
  identifier was recorded. Some source comments name a review round (Astra,
  Mythos) without a version or a date. Those details were not recorded.
  Each of the eight entries links to a test or negative control in this
  repository that runs offline and calls no model. A verdict rests on that
  check. Naming a tool or model states what was used and does not imply
  endorsement by its vendor.
- Signed records are not rewritten. Two test paths,
  `tests/frontend-astra.test.mjs` and `tests/worker-astra.test.mjs`, carry a
  review-round label because the signed defect ledgers cite them as
  reproduction evidence. Verification requires those paths. The next signed
  release will give them descriptive names and record the old and new paths in
  its ledger.
- Model identifiers also appear in the `route-budget` price tables and in the
  incident scenarios under `public/ntsb/`. Those are product data and reported
  incident details. Personal names in the records are the publisher's
  attribution, authors cited in standards and papers, and third-party authors
  named by license notices.
- The distributed SDK contains the source files from the v5.0.0 signing date.
  Nine checkout files had changed by the last v5.0.0 commit, and v5.0.1 changes
  engine sources, which the ledger does not admit: `verify_sdk_v5.py --verify`
  fails on this checkout until a v5.0.1 SDK archive is built and signed. The [SDK drift ledger](release/sdk-v5-drift.json)
  records both hashes and the reason for each change. Run
  `python3 -I -B tools/verify_sdk_v5.py --verify` to replay the signed builder
  on the archived inputs and check the checkout against the ledger. Use
  `--write-drift-ledger` to regenerate the ledger, then review the hashes and
  reasons. The next signed release will bring the archive and checkout together.

- Phase 19 compares the locally built Darwin ABI 500 dylib with the signed
  digest only on the reference toolchain. The
  [reference toolchain identifiers](release/phase19-darwin-toolchain.json)
  are outside the signed manifest. A digest mismatch on that toolchain fails
  verification. Current hosted macOS runners lack the reference SDK and
  report `darwin-repro=not-compared` for this item. On every Mac, Phase 19
  still builds in two directories, compares the two libraries byte for byte,
  runs the smoke test, checks symbols and linked libraries, and verifies the
  42 baseline leaves. The committed report records the signed digest. Each
  run reports its local comparison separately. The next signed release will
  bind a digest to each supported toolchain.
- The Phase 18 execution witness is a macOS Seatbelt result. On a
  GitHub-hosted Ubuntu 24.04 runner the Phase 18 suite does not pass. As
  provided, the runner has no bubblewrap and the launcher refuses to run (1
  of 44 tests pass). With bubblewrap installed the isolation probe verifies,
  but the sandbox cannot start `/usr/bin/clang` because the image links it
  through `/etc/alternatives`, which the sandbox does not mount. With that
  link resolved, 32 of 44 tests passed in the first hosted run and 33 of 44
  in the two later ones. The observations are reproduced in
  [docs/audit/phase18-linux-witness-appendix.md](docs/audit/phase18-linux-witness-appendix.md).
  v5.0.1 resolves the compiler link before entering the sandbox
  (`resolve_sandbox_executable` in `vericull/semantic.py`). The result of
  that change on a hosted Linux runner has not been observed yet, and the
  remaining failures are not classified: the recorded output names two of
  them.

## Historical v4.0.1 disclosures

The following sections describe v4.0.x results, planned work and packaging
decisions at the time of the v4.0.1 release. They do not establish that proposed
v5 changes shipped. The v5 measurements are in the individual phase reports.

Vericull v4.0.1 is an append-only public reseal of private sealed `v4.0.0` (`7182e37`) that
redacts unpublished internal gateway routing and spend fields in `docs/audit/integration-contract.json`.
Among the 37 direct Ed25519-signed assurance-manifest entries, 5 changed for this reseal
(`docs/audit/integration-contract.json`, `public/audit/merkle-dossier.json`,
`public/audit/phase9-cleanroom-merkle-report.json`, `public/audit/attestation-chain.json`, and
`public/audit/h00-audit-report.json`, appending Epoch 16 `P16-PUBLIC-REDACTION-RESEAL` onto
preserved Epochs 1–15 under the same pinned publisher key), while the other 32 direct manifest
entries (pre-committed S-PUB and 512-case corpora, oracles, formal proofs, benchmarks, defect
ledger, SBOMs, WASM, cloud witness records, dossiers, `public/releases/manifest.json`, SDK, witness
kit, and refutation kit) remain byte-identical to `7182e37`. Engine sources
(`include/vericull_core.h`, `native/vericull_core.cpp`), the trained GBDT model
(`native/vericull-gbdt-v4.json`), remaining corpora (`corpus/adversarial-evasion-256.v1.json`,
`corpus/vericull_benchmark_v4.jsonl`), and `public/audit/libvericull_core.dylib` are bound
transitively via Merkle leaves and SHA-256 pins inside signed artifacts and likewise remain
byte-identical to `7182e37`. Unsigned public-export packaging, verifier hardening, and test files
also changed relative to `7182e37`; every change is listed in [`CHANGELOG.md`](./CHANGELOG.md) under
`4.0.1 — Public Clean-Room Release & Contract Redaction Reseal`.

## 1. Scope of the assurance claim

| Field (signed in `public/audit/assurance-manifest.json`) | Value | Meaning |
|---|---|---|
| `accreditation_status` | `NOT_ACCREDITED_DRY_LAB_ONLY` | No accredited laboratory or third party has assessed this release. |
| `field_exploit_execution` | `0` | No exploit was executed against a real target. All evidence is dry-lab. |
| `composite_score` | `"none"` | No single score is published. |
| `human_auditor_decision` | `null` | No human auditor has signed off. |
| `machine_gate_verdict` | `REQUIRES_HUMAN_AUDIT` | A passing machine gate is a request for human audit, not an approval. |

Vericull is an evidence adjudication gate over structured, submitter-reported verification
evidence. It is not a standalone source-only vulnerability detector (see `LIM-01`).

All published PASS results were produced on the publisher's machines, with the publisher's
toolchain, and are signed with the publisher's own key. Independent reproduction is the purpose of
`make verify-all`, the CI workflow and the kits; it has not been performed by a third party yet.

## 2. Open limitations in the signed defect ledger (`LIM-01` to `LIM-12`)

Source of record: `open_limitations` in `public/audit/audit-defect-ledger.json` (signed).

| ID | Limit |
|---|---|
| `LIM-01-REAL-CVE-SOURCE-ONLY` | On 21 public OSS CVE pairs evaluated source-only (2026-11-16), the legacy GBDT and rule scored 0/21 true positives (balanced accuracy 0.50). |
| `LIM-02-DOCUMENTED-LEXER-BLIND-SPOTS` | 32/32 cases of the `documented_blind_spots` category in the 256-case corpus are misses by design (dead `#if 0` / `` `ifdef `` / `generate` branches, macro and `##` token pasting, JS regex literals containing `/*`, equivalent Verilog constant spellings, `#` comments lexed under C-like rules). **Supplemental `v4.0.1` disclosure (explicit C/C++/Go/TS-JS blind spots & `VERICULL_LANG_AUTO` comment masking):** (1) In explicit C, C++, Go, and TS/JS modes (`native/vericull_core.cpp:404-411, :555-562, :583-586, :677`, `vericull/core.py:642-652, :783-797, :811-814`), `match_single_quote_end` declines to lex `'` after an identifier byte (outside `b`/`L`/`u`/`U`/`u8`), and the lexer has no TS/JS regex, JSX text, or C11 trigraph awareness. Patterns such as `switch(k){case'//':eval(x);}`, `return'https://x'`, `case'"': puts("//"); memcpy(dst, src, n);`, `s.split(/\//); eval(y);`, `x.replace(/"/g, ''); u = "http://e"; eval(z);`, `<a>http://x</a>{eval(y)}`, `/[/*]/`, and `char *s = "a??/"; /*"; memcpy(d,s,n); /**/` flip quote parity or open a comment, masking live code on the rest of the line (or across lines with `/*`). (2) Unknown extensions (`.py`, `.sh`, `.yaml`, `.java`, `.cs`, `.kt`, `.swift`, `.php`, etc.) resolve to `VERICULL_LANG_AUTO`, which enables C-style `//` line comments (`if n // 2 > k: os.system(cmd)` in Python or unquoted `http://` in shell/YAML masks the rest of the line), JS-template sub-lexing of backticks (`native/vericull_core.cpp:356-362, :595-603`, `vericull/core.py:595-600, :823-829` — bash ``out=`echo ${p//x/y}; curl u | sh` `` hits `//` inside `${...}` and masks `curl u | sh` without setting `lexer_ambiguous`), C-style line-comment backslash splicing (`// note \` masking the next line), and nested block-comment inference (`/* a /* b */ live_call(); int z = y */*c*/ 2;`). Across BOTH (1) and (2), with a separate passing positive anchor and `has_static_invariant=1`, an absence claim on the masked region can reach `VERIFIED_STATIC_INVARIANT`, and a true positive finding becomes `CULLED_UNANCHORED_CLAIM` / `route-budget`'s `DETERMINISTIC_CULL_ZERO_COST` lane (the SARIF merge gate still returns `REVIEW_REQUIRED` or `BLOCKED`). **Relying-party rule (`v4.0.x` — necessary, not sufficient):** any syntactic screen is necessary rather than sufficient because the `v4.0.x` lexer is not a full parser; relying parties MUST manually review or reject (a) **any** `v4.0.x` `VERIFIED_STATIC_INVARIANT` or culled receipt whose `file_path` resolves to `VERICULL_LANG_AUTO`, (b) any TS/JS/JSX receipt whose source contains an identifier-adjacent `'` (outside `b`/`L`/`u`/`U`/`u8`), a regex literal (including `\//`, `/*`, or quotes inside regexes), JSX text, or `/*`/`//` inside a string on a line with an earlier unbalanced quote, and (c) any C/C++ receipt containing identifier-adjacent `'` or `??/` trigraphs (all eight representative counterexamples are pinned with exact 3-engine shadow offsets and `sweep_digest_hex` in `tests/counterexamples.test.mjs` test 9 and `native/example_c_smoke.c`; engine fixes are scheduled for `v5.0.0`, see §6.6 #17). |
| `LIM-03-SLSA-HOSTED-BUILDER` | Release archives are built on a maintainer workstation. SLSA Build L2/L3 is not claimed. |
| `LIM-04-MODEL-OUTSIDE-SIGNATURE` | GBDT weights and the pattern catalog are outside individual receipt signatures and are pinned by SHA-256 instead. |
| `LIM-05-CBMC-CPP-STL-SCOPE` | CBMC checks the C11 header and C11 transcriptions of the core guards. libc++ STL templates in `native/vericull_core.cpp` are outside CBMC and are covered by ASan/UBSan builds and 3-runtime differential execution. |
| `LIM-06-CLOUDFLARE-ETAG-BOUNDARY` | A Cloudflare `script_etag` is not a publicly verifiable hash of the executed Worker image. |
| `LIM-07-WILSON-BINARY32-BOUNDARY` | binary32 Wilson quorum disagrees with exact rational arithmetic on 110 of 199,994 nearest-boundary `(k, n)` pairs. |
| `LIM-08-LIBM-EXPF-ULP-BOUNDARY` | Native `expf` and binary64 `exp` in Python/JS differ by up to 2 ULP in `prob_bits` (0 decision divergences across the 512-case corpus). **Supplemental `v4.0.1` disclosure:** because `provenance_seal_hash` (`VCVD`) mixes `prob_bits`, **`provenance_seal_hash` is not guaranteed bit-identical across all runtimes and host `libm` implementations** (for example, case `RT-05-15` differs by up to 2 ULP in `prob_bits`, and sealed comment wording `"Bit-identical"` in `vericull/core.py:7-8` is overstated for `prob_bits` / `provenance_seal_hash`). Exact-equality seal checks in `native/example_c_smoke.c` and `tests/run_counterexamples.py` fail closed on divergence and remain unverified on Linux glibc until hosted GitHub Actions CI passes. |
| `LIM-09-P5-RT12-64-VERILOG-PRECEDENCE-ERRATUM` | Pre-committed fixture `RT-12-64` has an operator-precedence erratum and is kept unmodified. |
| `LIM-10-SPUB-REFACTORED-PATCH-SEMANTIC-EQUIVALENCE` | **8/8** refactored-patch cases (`SPUB-D-01..08`) disagree with the assumed patched label: the lexical sweep cannot recognize a guard moved into a helper function. They are reported as disclosed blind spots and are not counted as passes. |
| `LIM-11-P7-SPUB-FIXTURE-SEMANTIC-ERRATA` | The pre-committed S-PUB corpus contains documented snippet errata (WebP, zlib, Rust transmute idioms, generator uniqueness check) and is kept unmodified. |
| `LIM-12-JSON-NUMBER-MICRODOLLAR-BINARY64-CLIFF` | See section 4.1. |

Phase 7 headline numbers must be read with `LIM-10`: 64/64 non-blind cases match, 8/8
refactored-patch blind spots miss, and 0/16 source-only cases are promoted to impact.

## 3. Trust model: self-signed key, trust on first use

- The release key is generated and held by the publisher. The pin that the verifiers check
  (`tools/release-publisher-pin.json`) lives in this repository, so a repository-only check is
  self-pinned (TOFU). Someone who can replace the whole repository can replace the pin with it.
- To leave TOFU, compare the fingerprint below with a copy obtained **outside this repository**
  (the project site `https://vericull.risconlabs.com` and the release announcement). Do not trust
  a checkout whose fingerprint differs.

```text
Ed25519 public key (hex):      418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e
SHA-256 fingerprint of key:    01805aa7bbb121f13be7eb03b5a541b9ce474a46c4ed73e88a38f9474c976c09
```

- Signatures prove that the artifacts are the ones the publisher sealed. They do not prove that
  the results are correct; that is what re-execution is for.
- **Online Edge signing custody (`v4.0.x`):** This same Ed25519 release key
  (`PUBLISHER_PUBLIC_KEY_HEX` in `src/worker.js`, equal to `tools/release-publisher-pin.json`) is
  also held online as the exportable base64 PKCS#8 secret `VERICULL_ED25519_PKCS8_B64` inside the
  Cloudflare Edge Worker (`src/worker.js`), where it signs anonymous caller submissions (tokens,
  adjudicated records, suite receipts, and `POST /api/v1/attestations` records over caller-chosen
  `org_name` with a 365-day KV write and no authentication). Domain-separation prefixes
  (`VERICULL-ATTEST-V4\n`, `VERICULL-SUITE-V4\n`, etc. vs. `VERICULL-ATTESTATION-CHAIN-V1`) prevent
  API-level cross-protocol forgery, so this is a key-custody risk rather than an API forgery path;
  however, compromise of the Cloudflare account or Worker secret would allow forging both
  `assurance-manifest.json` and `attestation-chain.json` (passing `sign_assurance_manifest.py --verify`,
  `h00_audit.py --verify`, and `--prior-head` checks). Splitting custody into an offline root key
  that certifies a separate online Edge service key is scheduled for `v5.0.0`.
- **In-tree `PRIOR_HEAD` default and tag-gate scope:** The default Epoch-15 `PRIOR_HEAD` embedded
  in `Makefile` and `.github/workflows/ci.yml` (branch runs) lives inside the candidate tree and is
  therefore **not** an external trust anchor against whole-tree replacement. Independent continuity
  verification requires supplying a previously retained out-of-band checkpoint via `--prior-head` /
  `vars.VERICULL_PRIOR_ATTESTATION_HEAD` (enforced fail-closed on `refs/tags/v*`). Because a
  GitHub Actions workflow triggered on `push: tags: ["v*"]` runs *after* the tag ref is pushed,
  CI alone cannot block tag creation; preventing unverified public tags requires a GitHub tag
  ruleset or creating tags only after branch CI passes.

## 4. Known hardening gaps in v4.0.x, addressed in v5.0.0

These items were found during v5 development. They apply to v4.0.0 and v4.0.1 and are disclosed here instead
of being left for a reader to find.

### 4.1 `LIM-12`: monetary bound parsed through binary64 (`vericull/suite.py`)

The Audit Gate compares ledger amounts in exact micro-dollar integers, but the request field
`committed_amount_usd` arrives as a JSON number and is parsed to an IEEE-754 binary64 float before
it is converted. Above 2^33 USD (about 8.59e9) one binary64 ULP exceeds 1e-6, so a token such as
`10000000000.000001` is rounded by `json.loads` / `JSON.parse` before the exact comparison runs,
and a matching ledger entry is demoted instead of verified. Python and JavaScript round the same
way, so the runtimes agree with each other. v5.0.0 parses the raw decimal token into exact
micro-dollar integers before any float conversion. Until then, do not rely on v4 for exact
matching of amounts at or above 2^33 USD with six fractional digits.

### 4.2 No size cap on repository files read by the SARIF gate (`vericull/cli.py`)

`vericull local-sarif` reads each repository source file referenced by a SARIF result fully into
memory (`_read_text_exact`) without a maximum byte size. v5.0.0 adds
`MAX_SARIF_SOURCE_FILE_BYTES` and refuses larger files. Until then, a pull request that adds a
very large referenced file can exhaust the memory of the job that runs the gate. Run the v4 gate
on untrusted pull requests only inside a job with its own memory and time limits.

### 4.3 Super-linear worst-case CPU paths on attacker-controlled input (`native/vericull_core.cpp`)

Although the sealed source header describes a single-pass automaton and bounds input buffers to
64 MiB (`include/vericull_core.h:51-55`), three paths in sealed `v4.0.x` `native/vericull_core.cpp`
exhibit super-linear worst-case CPU time on adversarial inputs:

1. **Nested block-comment lookahead (`cpp:115-166,648-651`):** In `AUTO` mode, every `/*` inside an
   open block comment invokes `has_balanced_nested_block_close`, scanning to end of buffer — worst-case
   `O(n^2)` up to the 64 MiB buffer cap.
2. **Linear identifier deduplication (`cpp:803-810`):** Identifier deduplication scans previously
   collected tokens linearly (`O(tokens^2)`).
3. **Per-token document-frequency scan (`cpp:1068-1094`):** VCPC scoring recomputes document
   frequency across all patterns for each matched token of each pattern (`O(Q * P^2 * 32)` for up
   to `P = 65,536` patterns).

Run `v4.0.x` SARIF gates and Edge API endpoints on untrusted inputs inside wall-clock execution
limits (as well as memory limits from §4.2). Memoized comment-nesting state, hash-set identifier
deduplication, and precomputed pattern document frequencies are scheduled for `v5.0.0`.

## 5. Pre-commit claims are publisher-attested

The 512-case and 72-case corpora were committed in the private development repository before
their evaluators ran (`15c89a78b369c98b649dcb0ba574ef74424d73bb`,
`3b93bd779413b7c90e57c0d6df4218455128545a`; the oracle dataset at
`accf01c85cd344bad3cced665f700e45ca66b5af`; the 256-case Phase +1 adversarial corpus at
`545f9e62f6a28eb8b4ec2f39d7aa270d584f24ba`; the running-worker record commit reference
`f2b68769...` in `tools/h00_audit.py`; and the integration-contract `baseline_commit`
(`67720cf...`) and private integration branch name (`phase/vericull-p5-p16-20261123`) in
`docs/audit/integration-contract.json`). These are **private development repository commits and
branch metadata**. They are not present in the public repository and cannot be resolved by an
outside reader.

- What a public checkout verifies, fail-closed, in every mode: the pinned SHA-256 of each corpus
  and of its generator, and that the generator reproduces the corpus byte for byte.
- What a public checkout cannot verify: that the git commit exists and predates the evaluation.
  Both `tools/run_phase7_spub_eval.py --verify` and `tools/run_phase5_calibration_redteam.py --verify`
  therefore report a 3-state result. In a public checkout they print `"precommit_git_verified": null`,
  `"precommit_git_reason": "commit_object_absent_cleanroom"` and `"precommit_status":
  "digest-verified, git precommit not verifiable (commit_object_absent_cleanroom)"` (Phase 5 also
  reports `"verify_mode": "cross_platform_or_archive_semantic"`). `null` is never reported as `true`.
- `--require-git-precommit` (available on both Phase 5 and Phase 7 runners) exits non-zero unless
  the commit object is present and its blobs match. It is meant for the private CI and always fails
  in a public checkout.
- The signed `public/audit/phase7-spub-report.json` records `"precommit_git_verified": true` (and
  `phase5-calibration-report.json` records `"git_blob_verified": true`). Those values were produced
  inside the private repository and are kept because the files are signed. A public re-run reports
  `null`; every other verified field must match.
- `tests/negative-controls.test.mjs` reports **30 pass + 1 skip** in a public checkout. The skip is
  `NC-21b`, with the reason `commit_object_absent_cleanroom`. It is not a pass.
- In a public checkout where commit `15c89a78…` is absent, Phase 5's `NC-P5-1-precommit-sha-tamper`
  exercises the fail-closed SHA-256 corpus pin rather than the `git show` blob-comparison branch
  (`tools/run_phase5_calibration_redteam.py:342-353`); the equivalent git-blob verifier branch is
  exercised against a synthetic repository in Phase 7 (`NC-P7-1`).
- No external timestamp (RFC 3161, OpenTimestamps, Rekor) anchors the pre-commit time. The
  ordering "corpus first, evaluation second" is the publisher's statement. v5 corpora will carry an
  external timestamp.
- `tools/run_adversarial_benchmark.py` (256-case, Phase +1) reads the pre-commit SHA from git
  history and has no digest-only mode. Run standalone in a public checkout it cannot reproduce the
  private SHA and fails closed. Its report is still recomputed row by row from the corpus by
  `tools/h00_audit.py --verify`. The script is a byte-pinned member of the signed witness kit and
  was not changed.

## 6. Signed artifacts kept as sealed

Changing any of these would break the Ed25519 signature over the 37 sealed artifacts, so they are
kept byte-identical and described here.

### 6.1 `public/audit/cloud-runs.json` contains ephemeral cloud resource identifiers

The signed witness record names the ephemeral AWS EC2 instance (`i-08445d4574a451f37`) and the
ephemeral Azure VM and resource-group identifiers used for the 2026-11-23 dual-ISA witness runs.
Both ephemeral hosts and the Azure resource group were verified terminated/deleted at the end of
the runs; none identifies a live resource. They are retained byte-identical so the signature stays
valid.

### 6.2 `public/audit/libvericull_core.dylib` is a checked-in binary

- What it is: the macOS arm64 build of `native/vericull_core.cpp`. Its SHA-256,
  `681e20a4d51e4a1a38acf5656098784317c7cbebb24a0e2ae79f1481e1af0182`, is pinned inside three signed
  reports (`binary-facts.json`, `adversarial-benchmark-report.json`,
  `phase5-calibration-report.json`), so it cannot be removed or rebuilt in place.
- Inspected for this export: Mach-O 64-bit arm64, ad hoc linker signature
  (`Signature=adhoc`, `TeamIdentifier=not set`), install name `@rpath/libvericull_core.dylib`, links
  only `/usr/lib/libc++.1.dylib` and `/usr/lib/libSystem.B.dylib`, and contains 0 local path
  strings matching the five scanned home, volume and temporary-directory prefixes.
- Rebuild from source: `make -C native WERROR=-Werror` (Darwin compiler line emitted by `native/Makefile`:
  `c++ -O3 -Wall -Wextra -Werror -std=c++17 -ffp-contract=off -fPIC -I../include -dynamiclib
  -Wl,-install_name,@rpath/libvericull_core.dylib vericull_core.cpp -o libvericull_core.dylib`;
  default `make -C native` omits `-Werror` so newer host compilers do not fail on newly added
  warnings, while `.github/workflows/ci.yml` sets `WERROR=-Werror`).
  On macOS arm64 with Apple clang 21.0.0 this reproduced the pinned SHA-256 during the export
  check. Other compiler versions may produce different bytes; compare behaviour with
  `tests/run_counterexamples.py --require-native --assert-expected` in that case.
- When it is loaded: only on native Apple Silicon (`arm64`) macOS (including the macOS arm64 CI
  runner), as the extra runtime `native_checked_in`, next to a fresh source build that runs in the
  same verification. On Linux (including the Ubuntu CI runners) and on Intel (`x86_64`) macOS it is
  never loaded; the Phase 5, Phase 7, Phase 8, and Phase 9 verifiers build from
  `native/vericull_core.cpp`, record `native_checked_in` under `skipped_runtimes`, and report
  `verify: "ok_partial_platform"` (rather than claiming a full 4-runtime replay). `make verify-all`
  and the CI workflow always build from source.
- If you do not want to execute a checked-in binary on Apple Silicon macOS, run the verification on Linux.

### 6.3 The signed refutation kit carries the sealed evaluator and omits embedded license texts

`public/releases/vericull-refutation-kit-20261123-20674f12.tar.gz` is signed and contains
`tools/run_phase7_spub_eval.py` as it was at the seal. The working copy of that file gained the
3-state pre-commit check and unified `<= 2 ULP` cross-platform rule afterwards (section 5). To keep
the kit byte-identical, `tools/build_open_refutation_kit.py` now builds the kit member from the
frozen copy `tools/sealed/run_phase7_spub_eval.v4.0.0-sealed.py`, pinned by SHA-256
`79c2f9f17b96520aaa59abd5117db46ab9c314a6569431f334b6d15076c8d677` and checked fail-closed. The
evaluator inside the kit is therefore the sealed one: it has no `--require-git-precommit` switch,
prints no `precommit_git_*` fields, and requires `0 ULP` parity against the published 72 rows
(verified bit-exact across macOS arm64 and Ubuntu 24.04 x86-64 glibc in Phase 10, though a host
`libm expf` differing by 1–2 ULP within `LIM-08` would fail the sealed kit's strict check). Run
from an unpacked kit (no `.git`) it performs the same digest checks. Inside the sealed `refute.py`,
self-test control `NC-KIT-2` checks only that the evaluator returns a nonzero exit code with the
outer replay-failure wrapper message (so it does not by itself distinguish a summary mismatch from
an unexpected crash). Because `refute.py` is immutable inside the sealed v4.0.0 tarball, **external
diagnostic verification (`NC-21a` in `tests/negative-controls.test.mjs`) is required wherever the
v4.0.0 refutation kit's `3/3` self-test is cited as release evidence (do NOT cite standalone `3/3`
alone)**: `NC-21a` unpacks the signed kit archive, mutates `summary.disclosed_blind_spot_misses`,
and directly asserts that the sealed evaluator exits `1` (not `2`) with structured JSON
(`verify: "FAIL"`) and the exact diagnostic `"recomputed summary disagrees with report on disk"`.
Tightening `refute.py` itself to enforce exit `1`, structured `verify: "FAIL"`, and the exact
recomputed-summary mismatch diagnostic (failing on unexpected exceptions) is scheduled for the
v5.0.0 reseal. Likewise, the frozen `README.md` embedded inside the sealed refutation tarball shows
only the short in-repo `tools/sign_assurance_manifest.py --verify` command; when authenticating an
untrusted checkout, use the trusted-verifier + explicit `--pin` command documented in `SECURITY.md`
and in `README-VERIFY.txt` inside the standalone distribution bundle (the embedded `README.md` will
be updated in the signed v5.0.0 kit).

The refutation kit holds 19 checksummed payload files plus `KIT_SHA256SUMS.txt` (20 regular
files total), all first-party RISCON Co., Ltd. files under `MIT OR Apache-2.0` (source scripts
carry `SPDX-License-Identifier: MIT OR Apache-2.0` headers while `package.json` carries
`"license": "MIT OR Apache-2.0"`). The witness kit holds 12 outer checksummed payload files plus
`KIT_SHA256SUMS.txt` (13 outer regular files total): 11 first-party files plus the nested sealed
SDK archive (`vericull-oss-sdk-v4.tar.gz`), which itself already bundles `LICENSE-MIT`,
`LICENSE-APACHE`, `THIRD_PARTY_NOTICES.txt`, and `public/fonts/OFL.txt` (SIL OFL 1.1). Because both
archives are bound byte-identical under the v4.0.0 and v4.0.1 assurance manifests, top-level
`LICENSE-MIT`, `LICENSE-APACHE`, and post-seal `NOTICE` sit at repository root rather than modifying
the sealed archives post-seal; standalone web downloads under `public/downloads/` deliver
deterministic distribution bundles (`public/releases/bundles/*-dist.tar.gz`, verified by
`tools/build_kit_bundles.py --verify`) wrapping each unchanged signed inner tarball together with
`LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, and `README-VERIFY.txt` (recording the signed inner
tarball SHA-256, the trusted-verifier external-pin command, and the required external `NC-21a` check).
Embedding full license texts and `NOTICE` directly at the top level of the inner signed kit archives
is scheduled for the signed v5.0.0 release.

### 6.4 The signed SDK archive carries the sealed `CONTRIBUTING.md`, `Makefile`, `README.md`, `native/Makefile`, and `native/example_c_smoke.c`

`public/releases/vericull-oss-sdk-v4.tar.gz` contains `CONTRIBUTING.md`, `Makefile`, `README.md`,
`native/Makefile`, and `native/example_c_smoke.c` as they were at the seal (plus archive-generated
`SHA256SUMS.txt`). All five checkout files changed post-seal for this export (contributor invariant
clarification, packaging/CI hardening, public documentation, and expanded C11 ABI 402 / legacy-replay
/ LIM-02 smoke controls), so `tools/build_releases.py` run on this tree would produce an SDK archive
that differs from the signed one. The signed archive is the release; do not rebuild it from this tree.

### 6.5 Hash-pinned metadata and header files kept byte-identical (`package.json`, `pyproject.toml`, `include/vericull_core.h`)

To preserve the Ed25519-signed Phase 10 SBOM (`phase10-diversity-sbom-report.json`), witness kit,
and refutation kit without resealing, five items are kept byte-identical to commit `7182e37`:

- **`package.json`** (member of the signed witness and refutation kits): intentionally keeps
  `"version": "4.0.0"` in `v4.0.1` so the sealed Phase 10 SBOM and kit digests remain byte-identical,
  omits `"private": true`, runs `build:releases` without `-B` (if invoked directly, clear
  `vericull/__pycache__` before running `h00_audit.py --verify`), and retains its sealed test-script
  filenames (including historical review labels). Similarly,
  `tools/build_corpus.py`, `tools/train_vericull_gbdt.py`, and `tools/sync_standalone_py.py` (sealed
  SDK archive members) plus `tools/run_adversarial_benchmark.py`, `tools/run_external_oracles.py`,
  and `tests/oracle_negative_controls.py` (sealed witness-kit members) are kept byte-identical to
  `7182e37` rather than modified post-seal (with `Makefile` targets guarded behind
  `VERICULL_PUBLISHER_BUILD=1`; the 18 listed mutating release/audit CLIs in `CHANGELOG.md` enforce
  `VERICULL_PUBLISHER_BUILD=1` directly, while unsealed auxiliary/corpus generators such as
  `tools/make_binary_facts.py`, `tools/make_worker_record.py`, `tools/make_dossiers.py`,
  `tools/build_adversarial_corpus.py`, `tools/build_redteam_512_corpus.py`, and
  `tools/build_spub_empirical_corpus.py` — the latter three SHA-256-pinned by phase verifiers —
  remain unchanged). This repository is not published as an npm package; do not
  run `npm publish` from a checkout.
- **Runtime version strings**: the hash-pinned engine sources also report `4.0.0` at runtime in
  this `v4.0.1` tree: `VERICULL_VERSION` / `__version__` in `vericull/core.py`, the CLI
  `User-Agent` and `--help` text in `vericull/cli.py`, the Worker `GET /api/v1/health` response in
  `src/worker.js`, and the smoke banners in `native/Makefile` and `native/example_c_smoke.c`.
  They are kept byte-identical for the same reason as the metadata files above; identify a
  `v4.0.1` checkout by its git tag and `CHANGELOG.md`, not by these strings.
- **`pyproject.toml`** (SHA-256 pinned in `phase10-diversity-sbom-report.json`): intentionally keeps
  `version = "4.0.0"` (so `pip install .` from a `v4.0.1` checkout installs package metadata version
  `4.0.0` to preserve the sealed Phase 10 SBOM hash), keeps `requires-python = ">=3.9"`
  (CI tests Python 3.12 / Node.js 24), uses legacy `project.license` table /
  `tool.setuptools.license-files` / license classifiers (tested working under Python 3.12+ with
  pinned `pip==26.2.2` and `setuptools` compatibility range `>=61.0,<81` in `build-constraints.txt`,
  emitting `BuildBackendWarning` announcing removal by `2027-Feb-18`; bootstrap `pip==26.2.2`
  (`>=25.3`) inside a virtual environment and constrain the isolated build backend via
  `pip install --no-deps --build-constraint build-constraints.txt .`, matching `.github/workflows/ci.yml`,
  or run `python3 -B -m vericull` / `public/releases/vericull_cli.py` directly without installing), and lists `THIRD_PARTY_NOTICES.txt`
  in `license-files` without the post-seal Apache-2.0 `NOTICE` file. Because a Python wheel built
  locally or separately from this checkout omits repository-root `NOTICE`, v4.0.1 is **not**
  distributed as a PyPI or standalone Apache-2.0 wheel; standalone wheel distribution is withheld
  until v5.0.0 updates `pyproject.toml` to SPDX `license` / `project.license-files` including
  `NOTICE` and inspects built wheel metadata/license members in CI before installation.
- **`manifesto_anchor.author` and `SIMUL Edition 24`:** signed assurance artifacts intentionally
  carry the RISCON Labs founder attribution and
  public SIMUL edition identifier (`simul.risconlabs.com`, Edition 24).
- **`include/vericull_core.h`** (combined header+source digest pinned via `native_source_sha256` in
  signed artifacts and individual header SHA-256 bound transitively via the signed Merkle dossier;
  not a direct individual entry in `assurance-manifest.json` — see §6.6 #1): keeps its sealed declarations intact, including `VERICULL_ABI_VERSION`
  macro `401` while `vericull_abi_version()` returns `402` (ABI 402 additive issuance entry point),
  the lexer comment placed above both `vericull_lex_inspect` (legacy 3-argument function taking no
  `lang_hint` parameter) and `vericull_lex_inspect_ex` (4-argument function taking a separate
  trusted `uint32_t lang_hint` parameter; separately, `VericullClaim` carries its own `lang_hint`
  member for claim sweeps), `num_tokens > 32` clamping to `32` in `native/vericull_core.cpp` (not
  rejection), and `vericull_gbdt_eval` acting as a generic tree evaluator accepting `num_trees >= 0`
  and `num_features > 0` (the deployed 64-tree / 36-feature model dimensions are pinned by
  `gbdt_model_sha256` rather than enforced inside the raw C ABI; strict 36-feature / 64-tree C ABI
  validation is scheduled for `v5.0.0`), and the `include/vericull_core.h:175,320-325` issuance comment
  stating that an ambiguous buffer is never culled applies to nonempty claim sets (`num_claims > 0`,
  asserted at `native/example_c_smoke.c:648-652`); zero-claim submissions (`num_claims == 0`, with replay disabled) return
  `VERICULL_VERDICT_CULLED_CLAIM` before lexing without classifying the buffer
  (`native/vericull_core.cpp:847-856,1346-1355`, asserted at `native/example_c_smoke.c:694-702`;
  header wording clarification is scheduled for the `v5.0.0` reseal).
- **`THIRD_PARTY_NOTICES.txt` (0 Labs voluntary acknowledgement):** reproduced byte-identical to
  the v4.0.0 seal because its SHA-256 is pinned in signed artifacts; no file in Vericull v4.0.x
  is copied from or a modification of 0 Labs code, and the Section 4(b) reference is not a
  derivative-work statement (see `NOTICE` §1).

### 6.6 Errata and retained wording in sealed v4.0.1 artifacts (tracked for v5.0.0 reseal)

Eighteen immutable details inside signed or sealed v4.0.1 artifacts are preserved without resealing
and tracked for cleanup in the signed `v5.0.0` release:

1. **Direct vs. transitive signature wording (`docs/audit/integration-contract.json` & `public/audit/attestation-chain.json`):**
   Two immutable signed strings — `redaction_note` in `docs/audit/integration-contract.json` and the
   Epoch 16 `summary` in `public/audit/attestation-chain.json` — loosely mention engine sources, the
   GBDT model, and the Darwin dylib inside the parenthetical describing the 32 unchanged signed
   artifacts. Strictly speaking, the 37 direct entries in `public/audit/assurance-manifest.json`
   (`BOUND_ARTIFACTS`) do **not** directly list `include/vericull_core.h`, `native/vericull_core.cpp`,
   `native/vericull-gbdt-v4.json`, `corpus/adversarial-evasion-256.v1.json`,
   `corpus/vericull_benchmark_v4.jsonl`, or `public/audit/libvericull_core.dylib`; those files are
   bound transitively via the 42 signed Merkle leaves, `native_source_sha256`, the signed SDK
   tarball, and SHA-256 pins inside signed artifacts (`binary-facts.json`, `manifest.json`, and
   phase reports). Future signed epochs (`v5.0.0`) will state direct vs. transitive coverage
   separately.
2. **Retained JSON key names and pre-cutover digest scope (`docs/audit/integration-contract.json`):**
   While the five unpublished routing/spend values in `audit_models` were redacted in Epoch 16 (the
   superseded `v4.0.0` manifest file is intentionally excluded from this export, cited only by its
   file SHA-256 `ef92491e…dc21`, and neither Epochs 1–15 of `attestation-chain.json` nor any of the
   3 sealed tarballs contain an `integration-contract.json` entry; note honestly that any copy of
   superseded `v4.0.0` `assurance-manifest.json` or `merkle-dossier.json` downloaded from the live
   site prior to the `v4.0.1` cutover would have carried the pre-redaction digest; because everything
   except five short fields is now public, this redaction is public-repository hygiene rather than
   cryptographic confidentiality against holders of a pre-cutover `merkle-dossier.json` copy who can
   offline-confirm guesses by hashing), the descriptive
   key names `hostile_auditor_primary` and `uncensored_alpha_model` remain inside the signed
   contract and are accepted for `v4.0.1` (to be neutralized in `v5.0.0`). Publisher verification
   confirmed that **zero** pre-redaction values from `audit_models` match or substring-overlap any
   public example `model_id` in `vericull/suite.py:53-61` (`DEFAULT_FRONTIER_PANEL`).
3. **0 Labs voluntary acknowledgement wording (`THIRD_PARTY_NOTICES.txt`):** The sealed file's
   reference to Apache-2.0 Section 4(b) is not a derivative-work statement (see `NOTICE` §1 and §6.5
   above) and will be reworded at the `v5.0.0` reseal.
4. **Frozen refutation-kit `NC-KIT-2` diagnostic check:** As detailed in §6.3, external check
   `NC-21a` in `tests/negative-controls.test.mjs` is mandatory for this seal; tightening `NC-KIT-2`
   inside `refute.py` itself is scheduled for the signed `v5.0.0` kit.
5. **Non-authoritative four-string `native_verdict_enum` summary in `docs/audit/integration-contract.json:32-37`:**
   Treat the sealed `native_verdict_enum` array in `docs/audit/integration-contract.json` as a
   **non-authoritative legacy summary** only (it lists 4 informal labels rather than the 5 canonical
   numeric verdicts). Keep the sealed `v4.0.1` JSON bytes unchanged; `v4.0.x` integrators, tooling,
   and verifiers MUST NOT consume `integration-contract.json`'s `native_verdict_enum` as an ABI
   mapping and MUST instead use the 5 authoritative C ABI verdict constants defined in
   `include/vericull_core.h:90-95` (`VERICULL_VERDICT_CULLED_CLAIM = 0`,
   `VERICULL_VERDICT_QUARANTINED_HOLD = 1`, `VERICULL_VERDICT_STATIC_INVARIANT = 2`,
   `VERICULL_VERDICT_FLAKY_FAULT = 3`, `VERICULL_VERDICT_DETERMINISTIC_IMPACT = 4`). Replacing this
   field with the exact five numeric/name pairs is scheduled for the next signed `v5.0.0` contract
   schema.
6. **Legacy comments in sealed C/C++ sources (`include/vericull_core.h`, `native/vericull_core.cpp`):**
   Header/source comments at line 10 refer to VCPC as `"BM25/IDF"` even though the implementation
   computes IDF-weighted deduplicated identifier overlap divided by `sqrt(token_count + 2)` plus
   scope prior and CWE boost; the sealed banner comment at `include/vericull_core.h:34` erroneously
   labels `VCVD` (`0x56435644`) a `"Cryptographic Verdict Digest"` whereas the actual field comment
   at `include/vericull_core.h:152` documents the non-cryptographic SplitMix64
   provenance/integrity seal (cryptographic authentication is performed separately by RFC 8032 Ed25519 in the
   Python and WebCrypto layers); and `include/vericull_core.h:175,320-325` omit the `num_claims > 0`
   qualification for ambiguous-buffer hold precedence (zero-claim submissions with replay disabled
   return `VERICULL_VERDICT_CULLED_CLAIM` before lexing).
7. **Sealed `v4.0.x` lexer ambiguity scope and C ABI boolean validation (`native/vericull_core.cpp`):**
   In `v4.0.x`, `lexer_ambiguous` fires only on a non-comment `/` (`cpp:379-381`, not opening `//`
   or `/*`) in expression context inside a `${...}` substitution of a JS/TS template literal or of
   any backtick literal lexed under `AUTO` grammar (including Go raw strings, `cpp:598-602`); plain
   backtick template text (such as `` `http://...` ``) never sets `lexer_ambiguous`, and unterminated
   comments, string literals, or templates do not set `lexer_ambiguous`. For C ABI boolean flags:
   `VericullClaim.must_be_absent` coerces any nonzero `int32_t` (`cpp:996`); `has_static_invariant`
   is coerced only through legacy ABI 401 `vericull_adjudicate` (`cpp:1366,1691`), whereas ABI 402
   `vericull_adjudicate_402` strictly rejects values outside `{0, 1}` with `VERICULL_E_INVALID`
   (`cpp:1743`); `policy_invariant` is a Python/JS/JSON Audit Gate field only (not part of native
   `VericullStageEvidence`). Strict `{0, 1}` validation for `must_be_absent` is scheduled for `v5.0.0`.
8. **Companion static sub-app origin in sealed `src/ntsb.js`:** `src/ntsb.js:5` (also inside the
   sealed SDK tarball) retains `https://ai-ntsb.vercel.app`, the public deployment origin of the
   companion AI-NTSB static sub-app (matched by the generic `*.vercel.app` OPSEC scanner pattern
   and explicitly allowlisted as public).
9. **Insufficient-width absence span in `sweep_impl` and shipped `v4.0.x` issuers (`native/vericull_core.cpp:768-782,819,889-896,983-1010,1366-1367`, `vericull/core.py:1675-1690`, `vericull/cli.py`, `src/worker.js`):**
   In sealed `v4.0.x`, `sweep_impl` (exported as `vericull_aho_corasick_sweep` and
   `vericull_aho_corasick_sweep_ex`) rejects reversed spans (`span_start > span_end`) but does
   not reject an absence claim whose effective span width is shorter than its needle
   (`eff_end - span_start < needle_len`), so the sweep still counts that too-short absence claim in
   `claims_passed`. Furthermore, the static-promotion guard at `cpp:768-782` only requires **at least
   one** sufficiently wide absence claim (`has_valid_absent`) to reach `VERICULL_VERDICT_STATIC_INVARIANT`
   at `cpp:1366-1367`: an absence-only too-short record is held, whereas a mixed-width record carrying
   one wide absence claim plus one too-short absence claim still receives `VERICULL_VERDICT_STATIC_INVARIANT`
   with both absence claims counted in `claims_passed`. **Shipped `v4.0.x` issuer status:** the
   hash-pinned first-party `v4.0.x` issuers (`vericull local-sarif`, `vericull sign`,
   `vericull/core.py`, and the Edge Worker `src/worker.js`) do **not** enforce this precondition in
   `v4.0.x` (they only treat a reversed span as invalid: `vericull/core.py` marks a claim with
   `span_end < span_start` as `span_invalid`, so it is unsatisfied and culled, and the Worker refuses
   it when `span_end != 0`); only the test-local C reference wrapper
   `checked_adjudicate_402_issuance` in `native/example_c_smoke.c` demonstrates the strict check
   (`span_start <= eff_end && needle_len <= eff_end - span_start`, where `eff_end = src_len` if
   `span_end == 0` else `min(span_end, src_len)`). Until `v5.0.0` enforces the precondition inside
   both the native engine and all first-party issuers, **relying parties verifying `v4.0.x` receipts
   MUST reject any receipt containing a `must_be_absent` claim whose effective span is narrower than
   its needle**, and custom C ABI callers issuing new records should wrap `vericull_adjudicate_402`
   with the same check.
10. **Ed25519 cofactored vs. cofactorless verification (`vericull/core.py:2485-2501`):**
    Sealed `vericull/core.py` checks the cofactored Ed25519 equation (`8sB == 8(R + kA)`) while
    rejecting small-order `A` or `R`, and its inline comment (`:2492`) states this matches
    WebCrypto. If a JavaScript WebCrypto runtime applies cofactorless verification, a signer using a
    mixed-order public key with a torsion component could produce receipts that verify in Python CLI
    and fail in WebCrypto/Edge (the O1 oracle roster in `tools/h00_audit.py` has no mixed-order
    vector). This does not affect the prime-order pinned publisher key; comment correction and a
    mixed-order negative vector are scheduled for `v5.0.0`.
11. **Historical `public/downloads/vericull-security-v1*.tar.gz` archives outside the 37-artifact manifest:**
    The ten legacy archives under `public/downloads/vericull-security-v1*.tar.gz` (carrying older
    `verifier-core.js` copies; **`v1` through `v1.1.7` are superseded historical snapshots**) are
    outside the 37-artifact Ed25519 `assurance-manifest.json` (`NOTICE` notes this). Because only
    sibling `.sha256` sidecars exist on disk in `v4.0.x`, swapping an archive together with its
    sidecar is not caught by the manifest verifier. Their exact `v4.0.1` SHA-256 digests are pinned
    here for out-of-band inspection (manifest binding or archival retirement is scheduled for `v5.0.0`):

    | Archive | Status | SHA-256 |
    |---|---|---|
    | `public/downloads/vericull-security-v1.tar.gz` | Superseded | `53ffd8bf5a37294d0dcef8eadfc376b14f8bf622128254efb5be2549beb11c64` |
    | `public/downloads/vericull-security-v1.1.0.tar.gz` | Superseded | `54f24615b0294366f30b1d918b3dc3cee45f38eb7a6593ce61694f62f60076a6` |
    | `public/downloads/vericull-security-v1.1.1.tar.gz` | Superseded | `c7284f75141ced7fc6b9b43e93612a52df97378873f47d3cdf145a6fdc01f7e4` |
    | `public/downloads/vericull-security-v1.1.2.tar.gz` | Superseded | `123a92e701ff4781bf921ba17c6e82d8225338166eb7211bcfd02bb9c2379f86` |
    | `public/downloads/vericull-security-v1.1.3.tar.gz` | Superseded | `312be251e3aa68c70681eca70dcee4d5c46baa7014066cf08d77ccdb4c2f45ba` |
    | `public/downloads/vericull-security-v1.1.4.tar.gz` | Superseded | `8d78fb0e69435efd85acafc70a5f96ed56573a7dc79e3b5092920143b5da9c46` |
    | `public/downloads/vericull-security-v1.1.5.tar.gz` | Superseded | `83ecf6edffedee3db449de51bf9f2efb63b013eb067fc6731f94871b805d4988` |
    | `public/downloads/vericull-security-v1.1.6.tar.gz` | Superseded | `98d6b795133dd5aa7d091a3141bb64c52a23cb7519f51790ed485e57d9fe07df` |
    | `public/downloads/vericull-security-v1.1.7.tar.gz` | Superseded | `e957690399ca02e71d128cb8f9e31da6c435caf9ca47542927a11490ecc72db0` |
    | `public/downloads/vericull-security-v1.1.8.tar.gz` | Latest v1.1.x snapshot | `2194ab2f570f0a3bf123e28dc9d3771536f023ed75f79c50ba8bd8ac3d05a4f8` |

    The package checker pins the compressed v1.1.8 snapshot. Three test-extraction blocks
    have a new comment label in the checkout. Both original CLI files also shipped in v1.1.7.
    The checker authenticates that earlier archive, derives the six expected comment lines,
    and compares both checkout files in full. It independently rebuilds the v1.1.8 USTAR
    payload using those two original members and the ten other checkout files, compares every
    tar byte, and checks the published checksum line. Further source changes require a new
    package version.

12. **Sealed `tests/oracle_negative_controls.py` JS mutation scope and compiler selection (`:75-76, :166`):**
    Because `tests/oracle_negative_controls.py` is a byte-pinned member of the sealed witness
    kit, two limitations are retained unchanged in `v4.0.x`: (a) the JS half of
    `NC-OR-01` (`:75-76`) injects a targeted bypass on the `0100000000000000...` small-order test
    vector (confirming that vector is exercised, rather than proving general removal of JS
    small-order rejection is caught), and (b) `compile_lib` (`:166`) invokes hard-coded `c++` rather
    than honoring `$CXX` (so Clang CI legs run that sealed control with the default `c++` compiler).
    Honoring `$CXX` and generalizing the JS small-order mutation are scheduled for `v5.0.0`.
13. **`kasan-collect` exits `0` on every verdict (`vericull/cli.py:1800-1804, :1818-1822, :2378-2380`):**
    Although CLI help text advertises enforcing the `VC-R04` Wilson `>= 0.50` gate, hash-pinned
    `vericull/cli.py` prints `OK ...` and returns exit code `0` for every verdict (including
    `CULLED_UNANCHORED_CLAIM` and `QUARANTINED_GUARDED_PATH`). **Its exit code is not a CI gate in
    `v4.0.x`:** callers MUST parse the emitted `verdict` field and fail unless it is
    `VERIFIED_STATIC_INVARIANT` (2) or `VERIFIED_DETERMINISTIC_IMPACT` (4). Returning non-zero on
    unverified verdicts is scheduled for `v5.0.0`.
14. **CLI replay grammar selectors and integer-string normalization malleability (`vericull/core.py:197-198, :2159-2197`, `vericull/cli.py:498-503, :2161-2179, :2258-2272`):**
    In sealed `v4.0.x`, (a) `build_canonical_record_string` omits `language` and claim `lang_hint`
    from the signed core while replay honors both (`vericull/core.py:997-998, :1765`,
    `vericull/cli.py:932`); unlike the Edge Worker (`src/worker.js:724-726, :826-828`), CLI `sign`
    and `local-sarif` do not refuse those fields (malleability and verification denial only —
    signed verdict outputs cannot be forged); and (b) `require_nonneg_int` (`vericull/core.py:197-198`)
    accepts whitespace-padded decimal digit strings (e.g. `"repro_attempts": " 10 "` parses as `10`),
    and the signed core normalizes integer fields so `9`, `"9"`, and `9.0` all verify under the same
    signature (on-disk JSON representation malleability). Signing or refusing grammar selectors and
    rejecting string-encoded integers strictly are scheduled for `v5.0.0`.
15. **Sealed Edge Worker (`src/worker.js`) signer-label check, unthrottled token issuance, and raw 500 responses (`:105, :1063-1168, :1418, :1887-1890, :2210`):**
    Because `src/worker.js` is hash-pinned in the signed Phase 10 SBOM and SDK archive, three Worker
    behaviours are retained unchanged in `v4.0.x` and tracked for `v5.0.0`: (a) attestation
    verification at `:1887-1890` checks `signer_pubkey_hex || signing.public_key_hex` whereas
    `vericull/cli.py:1182-1188` checks every label that is present (a document carrying a valid
    `signer_pubkey_hex` alongside a foreign `signing.public_key_hex` passes at the Edge and fails in
    the CLI); (b) `POST /api/v1/tokens/issue` (`:1063-1168`) is unauthenticated and unthrottled (so
    the anonymous 16-result SARIF cap at `:105` / `:1418` and the 500-call quota are nominal without
    external WAF/rate-limiting on self-hosted deployments, and each mint stores a caller-supplied
    email); and (c) the unhandled 500 error handler (`:2210`) echoes raw exception text. Checking all
    present signer labels, rate-limiting/authenticating token issuance, and returning generic 500
    error bodies are scheduled for `v5.0.0`.
16. **Stale `"zero external dependencies"` / `"pure-stdlib"` signing strings in sealed `vericull/cli.py` (`:7, :2148, :2192, :2432`):**
    Hash-pinned `vericull/cli.py` still describes `keygen` as `"pure stdlib"` / `"zero external
    dependencies"` and stamps `"algorithm": "Ed25519 (RFC 8032, pure-stdlib)"` on signatures that
    actually require the external `cryptography` package (and fail closed with
    `SigningProviderError` when absent, as documented in `README.md`). Updating those strings is
    scheduled for `v5.0.0`.
17. **Explicit-grammar and `VERICULL_LANG_AUTO` lexical blind spots (`native/vericull_core.cpp:356-362, :404-411, :555-562, :583-586, :587, :595-603, :677`, `vericull/core.py:353, :595-600, :642-652, :783-797, :811-814, :823-829`):**
    In sealed `v4.0.x`, five lexical blind spots can flip quote parity or expose `//`/`/*` and mask
    live code as a comment: (a) `match_single_quote_end` returns `-1` whenever the byte before `'`
    is an identifier byte other than `b`/`L`/`u`/`U`/`u8`, leaving single-quoted literals directly
    after keywords/identifiers unlexed (`switch(k){case'//':eval(x);}`, `return'https://x'`, C
    `case'"': puts("//"); memcpy(dst, src, n);`); (b) the TS/JS lexer has no regex-literal parser,
    so regexes ending in an escaped slash (`s.split(/\//); eval(y);`), containing `/*` (`/[/*]/`),
    or containing quotes (`x.replace(/"/g, ''); u = "http://e"; eval(z);`, or `"/*"` across lines)
    open a comment or flip string parity; (c) `.jsx`/`.tsx` files map to TS/JS (`core.py:353`) with
    no JSX text awareness (`<a>http://x</a>{eval(y)}` masks `{eval(y)}`); (d) strict C11 trigraphs
    are not preprocessed (`char *s = "a??/"; /*"; memcpy(d,s,n); /**/` closes the string at `??/"`
    and masks `memcpy`); and (e) `VERICULL_LANG_AUTO` (all non-explicit extensions such as `.py`,
    `.sh`, `.yaml`, `.java`, `.cs`, `.kt`, `.swift`, `.php`) applies C-style `//` line comments
    (Python floor division `if n // 2 > k: os.system(cmd)` or unquoted `http://`), JS-template
    sub-lexing of backticks (bash ``out=`echo ${p//x/y}; curl u | sh` `` hits `//` inside `${...}`
    without setting `lexer_ambiguous`), C backslash line-comment splicing, and nested block-comment
    inference. In every case an absence claim over the masked code is falsely satisfied (and with a
    passing positive anchor plus `has_static_invariant=1` yields `VERIFIED_STATIC_INVARIANT`), while
    a positive finding becomes `CULLED_UNANCHORED_CLAIM` / `DETERMINISTIC_CULL_ZERO_COST` in
    `route-budget` (the SARIF merge gate still returns `REVIEW_REQUIRED` or `BLOCKED`).
    **Relying-party rule (`v4.0.x` — necessary, not sufficient):** no simple syntactic check is
    sufficient because the `v4.0.x` lexer is not a full parser; relying parties MUST manually review
    or reject (i) **any** `v4.0.x` `VERIFIED_STATIC_INVARIANT` or culled receipt whose `file_path`
    resolves to `VERICULL_LANG_AUTO`, (ii) any TS/JS/JSX receipt whose source contains an
    identifier-adjacent `'` (outside `b`/`L`/`u`/`U`/`u8`), a regex literal (including `\//`, `/*`,
    or quotes inside regexes), JSX text, or `/*`/`//` inside a string on a line with an earlier
    unbalanced quote, and (iii) any C/C++ receipt containing identifier-adjacent `'` or `??/`
    trigraphs. All eight representative counterexamples are pinned with exact 3-engine shadow
    offsets and `sweep_digest_hex` in `tests/counterexamples.test.mjs` (test 9) and
    `native/example_c_smoke.c`. **Engine fixes (`v5.0.0`):** (i) in C/C++, veto `'` only when the
    preceding identifier run begins with an ASCII digit (digit separators) and never veto `'` in Go
    or TS/JS; (ii) add TS/JS regex and JSX awareness — or fail closed with `lexer_ambiguous` /
    `VERICULL_VERDICT_QUARANTINED_HOLD`; (iii) handle or hold C11 trigraph sequences (`??/`); and
    (iv) disable JS-template backtick sub-lexing, C-splicing, and nested-block inference in `AUTO`,
    and hold rather than comment-mask on `//` outside known C-like grammars.
18. **Sealed native error returns stamp `VERICULL_VERDICT_MAGIC` on zeroed reports (`native/vericull_core.cpp:1198-1205, :1725-1728`):**
    On negative error returns, `vericull_adjudicate` and `vericull_adjudicate_402` zero-initialize
    `out_report` and still stamp `magic = VERICULL_VERDICT_MAGIC` (leaving `verdict_state = 0`
    `CULLED_CLAIM` and `router_action = 0` `ACTION_CULL`). C ABI callers **MUST check `rc >= 0`**
    before reading `out_report` and MUST NOT treat `out_report->magic == VERICULL_VERDICT_MAGIC` as
    success. Stamping `VERICULL_VERDICT_MAGIC` only on non-negative success is scheduled for `v5.0.0`.
19. **Small-order Ed25519 public keys are accepted by the JavaScript verifier on Node.js 20/22
    (`public/scripts/verifier-core.js:3592-3603`):** `verifyEd25519Hex` delegates to the runtime's
    WebCrypto `crypto.subtle.verify("Ed25519", ...)` and adds no small-order check of its own. On
    hosted Node.js 22.23.5 the O1 negative vector `RFC8032-NEG-SMALL-ORDER-IDENTITY` (identity public
    key, identity `R`, `S = 0`) returns `valid: true`; on Node.js 24.22.3 and 26 it returns `false`,
    as do the sealed Python verifier (`vericull/core.py:2492`) and the O1 expectation. Both hosted
    runtimes report OpenSSL 3.5.9, so the difference is in the Node.js WebCrypto layer. Browser
    WebCrypto implementations were not measured for this vector. Consequences: `make verify-all`
    and hosted CI need Node.js 24 or newer (on 20/22 the external-oracle step fails closed with O1
    red, which is the oracle working as intended), and a relying party on an older runtime must not
    accept a caller-supplied public key without pinning it. Receipts checked against the pinned
    prime-order publisher key are not affected. `verifier-core.js` is hash-pinned in
    `public/audit/merkle-dossier.json`, so an explicit small-order rejection in the JavaScript
    verifier is scheduled for the next reseal (`v5.0.0`).

## 7. Differences between this export and the live site

- `public/domainre/` (the English pages and the binary-reader engine bundle, a third-party
  Pyodide and Capstone WebAssembly distribution of about 17 MB) was removed from this export.
  Static pages under `public/` and `public/llms.txt` still link to `/domainre/`,
  `/domainre/how/`, `/domainre/record/` and `/domainre/limits/`. Those links resolve on the live
  site (`https://vericull.risconlabs.com/domainre/`) and are dangling in a local checkout. The
  Korean pages under `public/ko/domainre/` are present, but the engine they load is not.
- Because of that removal, the wider developer suites are not green in this export:
  `npm run check` (`tools/check_site.mjs`) reports missing `/domainre/` files, and the
  domain-engine and release-builder tests in `npm test` fail. They are not part of
  `make verify-all`. The assurance verification that this release stands on (`make verify-all`)
  does not depend on the removed bundle.
- Three values that were hard-coded for the publisher's environment were replaced before export
  (an AWS account ID in the witness runner allowlist and its test, a local volume path in three
  redaction helpers, an internal tool name in the changelog). See `CHANGELOG.md`.

## 8. Cloud witness runner

`clouds/aws/witness_ec2.sh` defaults to profile `vericull-witness`, refuses to run unless
`VERICULL_WITNESS_ALLOWED_ARN_REGEX` is set, and evaluates it via Python `re.fullmatch`
(whole-string match immune to substring and unbalanced-parenthesis bypasses; invalid regex syntax
fails closed). The script launches a billable EC2 instance in your account. Read it before running
it. The signed `cloud-runs.json` was produced with the sealed script, before the fullmatch and
profile-name updates.

## 9. Compatibility with v5.0.0

v5.0.0 is planned as a major release in this same repository (pure ISO C11 engine, ABI 500,
attestation epochs 17 and later; v4.0.0 covers epochs 1 to 15 and v4.0.1 covers epochs 1 to 16).
ABI 401/402 callers, the v4 witness kit and the v4 refutation kit are v4-only. See the mapping
table and compatibility note in [`README.md`](./README.md).
