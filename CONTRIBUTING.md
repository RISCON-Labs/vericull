# Contributing to Vericull

Thank you for contributing to **Vericull** (`MIT OR Apache-2.0`). Because Vericull serves as a deterministic security and audit gate across C11/C++17, Python, Browser ES Modules, and Edge Workers, every change must keep the engines in agreement. `tests/counterexamples.test.mjs` runs the pinned counterexamples through the JavaScript engine, the Python engine and the native C ABI and fails on any difference.

## Engineering Invariants

1. **Zero External Runtime Dependencies**:
   - The Python package (`vericull/`) and standalone scripts (`public/releases/vericull_cli.py`, `public/verify/vericull_verify.py`) must execute cleanly under `python3 -I` (isolated stdlib mode).
   - Native code (`include/vericull_core.h`, `native/vericull_core.cpp`) must compile cleanly on macOS (`clang++` / `cc`) and Linux (`g++` / `gcc`) with `-std=c++17 -ffp-contract=off -Wall -Wextra -Werror` and C11 `-std=c11 -Wall -Wextra -Werror`.

2. **Engine Parity**:
   - There are three implementations. The lexical classifier, the `VCND` sweep, 64-tree `float32` traversal, `VCPC` recall, the Wilson interval and the `VCVD` digest exist in `native/vericull_core.cpp`, `vericull/core.py` and `public/scripts/verifier-core.js`. `VCSF-36` feature extraction, the five Suite services, canonical JSON and Ed25519 exist in Python and JavaScript only. `src/worker.js` imports the JavaScript engine; its own code is input normalization and the HTTP API.
   - A change to any of these must produce identical outputs in every implementation that has it. Add the input that motivated the change to `tests/fixtures/counterexamples-20261113.json` (or a newer fixture) with the expected result.
   - Rounding of signed values follows the JavaScript engine (`Math.round(x * 10**d) / 10**d`); Python uses `round_half_up`.
   - After modifying `vericull/core.py`, `vericull/suite.py`, or `vericull/cli.py` during a release reseal (`VERICULL_PUBLISHER_BUILD=1`), run `VERICULL_PUBLISHER_BUILD=1 make sync` to synchronize `public/releases/vericull_cli.py` and `public/verify/vericull_verify.py` (never run `tools/sync_standalone_py.py` on a sealed checkout without resealing, as those outputs are hash-pinned by the signed manifest).

3. **Fail-Closed Semantics (No Stubs or Mocks)**:
   - Non-finite (`NaN` / `Inf`) features or tree weights are refused: the native core returns `-2`, Python and JavaScript raise a `VC-R02` error. Never substitute a default score.
   - Booleans/flags (`must_be_absent`, `has_static_invariant`, `policy_invariant`), `telemetry.confidence`, amounts, model rates, and impossible counts (more passes than attempts) fail closed on wrong types (e.g. `"false"` is refused). Note (`v4.0.x` erratum): sealed `require_nonneg_int` (`vericull/core.py:197-198`) still accepts whitespace-padded decimal digit strings (e.g. `" 10 "`) for integer counts and normalizes them in the signed core (`KNOWN-LIMITATIONS.md` §6.6 #14; strict rejection scheduled for `v5.0.0`). Defaults apply only to fields that are absent, and each default is written in the function that uses it.
   - Claims exceeding `VERICULL_MAX_CLAIMS` (`32`) or missing positive spans must fail closed.

4. **Fixture-Grouped Benchmark Integrity**:
   - When adding benchmark cases in `tools/build_corpus.py`, group cross-validation splits strictly by `fixture_id` so variants of the same code template never appear in both training and validation folds.

## Pre-Submission Verification Checklist

Run the full offline verification suite before opening a pull request (always pass `-B` to Python commands inside a checkout so `__pycache__` is not written under `vericull/`, `tools/`, `clouds/`, or `tests/`):

```bash
make verify-all
python3 -B -m vericull verify public/data/forensic-dossiers.json
node --test tests/verifier.test.mjs
```

*(Note: `make sync`, `make corpus`, `make train`, and `tools/sync_standalone_py.py` are publisher-only release-reseal steps guarded by `VERICULL_PUBLISHER_BUILD=1`; site-maintenance scripts such as `tools/check_site.mjs` require live-site bundles excluded from the public clean-room export — see [`KNOWN-LIMITATIONS.md`](./KNOWN-LIMITATIONS.md) §7.)*

## Dual Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Vericull shall be dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT` and `LICENSE-APACHE`), without any additional terms or conditions.
