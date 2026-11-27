# Makefile — Vericull v4.0.1 Open-Source Build, Training & Verification Pipeline
# SPDX-License-Identifier: MIT OR Apache-2.0

PYTHON ?= python3
PYTHON_ISO ?= python3
ifeq ($(filter -B,$(PYTHON)),)
override PYTHON += -B
endif
ifeq ($(filter -I,$(PYTHON_ISO)),)
override PYTHON_ISO += -I
endif
ifeq ($(filter -B,$(PYTHON_ISO)),)
override PYTHON_ISO += -B
endif
# Pinned release trust anchors (override on the command line from an out-of-tree copy;
# never read from candidate public/releases/manifest.json inside the tree under test).
VERIFY_KEY ?= 418f3ba915d9efa93729d6db323f307b65ffdf476c7228247320542a2b17e03e
VERIFY_HASH ?= 95794f66e1f469b48a4d5b981581f77369c9f58835c29e344743ab9bdf4b7b71

.DEFAULT_GOAL := verify-all
.PHONY: all native corpus train dossiers sync releases test check clean verify-all verify-all-auto lint-workflow

# Default `make` runs `verify-all` (read-only assurance verification). Mutating build/packaging
# targets (`corpus`, `train`, `sync`, `dossiers`, `releases`) modify signed or Merkle-bound
# artifacts and therefore refuse to run unless VERICULL_PUBLISHER_BUILD=1 is explicitly supplied.
all: native test

native:
	$(MAKE) -C native all smoke

corpus:
	@if [ "$$VERICULL_PUBLISHER_BUILD" != "1" ]; then \
		echo "FAIL-CLOSED: 'corpus' overwrites Merkle-bound corpus artifacts; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release" >&2; \
		exit 1; \
	fi
	$(MAKE) native
	$(PYTHON_ISO) tools/build_corpus.py

train:
	@if [ "$$VERICULL_PUBLISHER_BUILD" != "1" ]; then \
		echo "FAIL-CLOSED: 'train' overwrites Merkle-bound native/vericull-gbdt-v4.json; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release" >&2; \
		exit 1; \
	fi
	$(MAKE) corpus
	$(PYTHON_ISO) tools/train_vericull_gbdt.py

sync:
	@if [ "$$VERICULL_PUBLISHER_BUILD" != "1" ]; then \
		echo "FAIL-CLOSED: 'sync' overwrites Merkle-bound standalone verifier scripts; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release" >&2; \
		exit 1; \
	fi
	$(PYTHON_ISO) tools/sync_standalone_py.py

dossiers:
	@if [ "$$VERICULL_PUBLISHER_BUILD" != "1" ]; then \
		echo "FAIL-CLOSED: 'dossiers' modifies signed v4.0.x artifacts; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release" >&2; \
		exit 1; \
	fi
	$(MAKE) native sync
	$(PYTHON_ISO) tools/make_dossiers.py
	$(PYTHON_ISO) tools/sync_standalone_py.py

releases:
	@if [ "$$VERICULL_PUBLISHER_BUILD" != "1" ]; then \
		echo "FAIL-CLOSED: 'releases' overwrites signed v4.0.x release tarballs (see KNOWN-LIMITATIONS.md §6.4); set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release" >&2; \
		exit 1; \
	fi
	$(MAKE) native
	$(PYTHON_ISO) tools/build_releases.py

test: native
	$(PYTHON_ISO) public/verify/vericull_verify.py public/data/forensic-dossiers.json --key "$(VERIFY_KEY)" --bundle-hash "$(VERIFY_HASH)"
	$(PYTHON) -m vericull verify public/data/forensic-dossiers.json --bundle-hash "$(VERIFY_HASH)"
	VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS=1 node --test tests/verifier.test.mjs tests/counterexamples.test.mjs

check: test
	node tools/check_site.mjs --python

# verify-all: the offline public clean-room assurance entry point (covering the assurance
# checks and strict `--expect-state absent` contract executed by .github/workflows/ci.yml,
# plus standalone distribution bundle verification; hosted CI additionally executes an isolated
# `pip install --no-deps .` packaging smoke test across Linux GCC, Linux Clang, and macOS).
# It builds the native C++17 library from native/vericull_core.cpp (never from a checked-in
# binary), runs the C11 ABI smoke test and the ASan/UBSan build, then replays the 92-case
# counterexample fixture, the 9 external-oracle negative controls, the H-00 7-pillar audit with
# the Ed25519-signed 37-artifact manifest, the negative-control suite, and the standalone kit
# distribution bundle check. Nothing here writes to a signed artifact. In a clean-room checkout
# the negative-control suite must report 30 pass, 0 fail, and exactly 1 documented skip
# (NC-21b, commit_object_absent_cleanroom); see KNOWN-LIMITATIONS.md.
# Use `make verify-all-auto` in a private full-history checkout where the pre-commit object exists.
PRIOR_HEAD ?= 15:8a54520e090f4f7153632ca99f510a41304ab378dc68db14539eb9fd57341041

verify-all:
	@test "$$(id -u)" -ne 0 || { echo "FAIL-CLOSED: verify-all must run as a non-root user so unreadable-directory negative controls (NC-29b) are enforced" >&2; exit 1; }
	@test -n "$(PRIOR_HEAD)" || { echo "FAIL-CLOSED: PRIOR_HEAD must be set to a retained attestation checkpoint" >&2; exit 1; }
	@trap '$(MAKE) -C native clean; find vericull tools tests -name __pycache__ -type d -exec rm -rf {} +' EXIT; \
	set -e; \
	$(MAKE) -C native clean; \
	$(MAKE) -C native all smoke asan; \
	$(PYTHON_ISO) tests/run_counterexamples.py --require-native --assert-expected; \
	$(PYTHON_ISO) tests/oracle_negative_controls.py --verify; \
	$(PYTHON_ISO) tools/sign_assurance_manifest.py --self-test; \
	$(PYTHON_ISO) tools/check_nc_tap.py --self-test; \
	$(PYTHON_ISO) tools/h00_audit.py --verify --require-prior-checkpoint --prior-head "$(PRIOR_HEAD)"; \
	$(PYTHON_ISO) tools/run_phase15_attestation_chain.py --verify --prior-head "$(PRIOR_HEAD)"; \
	$(PYTHON_ISO) tools/check_nc_tap.py --expect-state absent; \
	$(PYTHON_ISO) tools/build_kit_bundles.py --verify; \
	VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS=1 node --test tests/verifier.test.mjs tests/counterexamples.test.mjs

verify-all-auto:
	@test "$$(id -u)" -ne 0 || { echo "FAIL-CLOSED: verify-all-auto must run as a non-root user so unreadable-directory negative controls (NC-29b) are enforced" >&2; exit 1; }
	@test -n "$(PRIOR_HEAD)" || { echo "FAIL-CLOSED: PRIOR_HEAD must be set to a retained attestation checkpoint" >&2; exit 1; }
	@trap '$(MAKE) -C native clean; find vericull tools tests -name __pycache__ -type d -exec rm -rf {} +' EXIT; \
	set -e; \
	$(MAKE) -C native clean; \
	$(MAKE) -C native all smoke asan; \
	$(PYTHON_ISO) tests/run_counterexamples.py --require-native --assert-expected; \
	$(PYTHON_ISO) tests/oracle_negative_controls.py --verify; \
	$(PYTHON_ISO) tools/sign_assurance_manifest.py --self-test; \
	$(PYTHON_ISO) tools/check_nc_tap.py --self-test; \
	$(PYTHON_ISO) tools/h00_audit.py --verify --require-prior-checkpoint --prior-head "$(PRIOR_HEAD)"; \
	$(PYTHON_ISO) tools/run_phase15_attestation_chain.py --verify --prior-head "$(PRIOR_HEAD)"; \
	$(PYTHON_ISO) tools/check_nc_tap.py --expect-state auto; \
	$(PYTHON_ISO) tools/build_kit_bundles.py --verify; \
	VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS=1 node --test tests/verifier.test.mjs tests/counterexamples.test.mjs

# Publisher-only helper. It is not part of `verify-all`: workflow YAML syntax is
# not an assurance property of the release, and the check needs a YAML parser
# (Ruby's stdlib `yaml` or PyYAML) that the offline verification path does not require.
lint-workflow:
	@if command -v ruby >/dev/null 2>&1; then \
		ruby -ryaml -e 'YAML.safe_load(File.read(".github/workflows/ci.yml"))' && echo "lint-workflow: ok (ruby yaml)"; \
	elif $(PYTHON) -c 'import yaml' >/dev/null 2>&1; then \
		$(PYTHON) -c 'import yaml; yaml.safe_load(open(".github/workflows/ci.yml"))' && echo "lint-workflow: ok (PyYAML)"; \
	else \
		echo "FAIL-CLOSED: lint-workflow needs ruby (stdlib yaml) or PyYAML; neither was found" >&2; exit 1; \
	fi

clean:
	$(MAKE) -C native clean
