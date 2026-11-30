# Makefile — Vericull v5.0.1 Open-Source Build, Training & Verification Pipeline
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

native: native-preflight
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
		echo "FAIL-CLOSED: 'dossiers' modifies signed dossier artifacts; set VERICULL_PUBLISHER_BUILD=1 only when resealing a new release" >&2; \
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
	$(PYTHON) -m vericull verify public/data/forensic-dossiers.json --key "$(VERIFY_KEY)" --bundle-hash "$(VERIFY_HASH)"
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

# Execute the historic release checks against authenticated v4 inputs, then
# build both native ABIs and audit the signed v5 evidence in the working tree.
V4_VIEW = $(PYTHON_ISO) tools/v4_baseline_archive.py --
V5_VIEW = $(PYTHON_ISO) tools/v5_baseline_archive.py --

verify-all verify-all-auto:
	@run_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/vericull-darwin.XXXXXXXX") || exit 1; \
	trap 'rm -f "$$run_dir/status"; rmdir "$$run_dir"' EXIT; \
	v4_prior=$$($(PYTHON_ISO) tools/v5_baseline_archive.py --resolve-prior-head "$(PRIOR_HEAD)") || exit 1; \
	rc4=0; rc5=0; \
	$(V4_VIEW) $(MAKE) $(subst verify-all,verify-v4,$@) PRIOR_HEAD="$$v4_prior" || rc4=$$?; \
	VERICULL_REPRO_DIR="$$run_dir" $(MAKE) verify-v5 || rc5=$$?; \
	darwin=$$(cat "$$run_dir/status" 2>/dev/null) || darwin=unavailable; \
	echo "verify-all: v4=$$rc4 v5=$$rc5 darwin-repro=$${darwin:-unavailable}"; \
	test "$$rc4" -eq 0 && test "$$rc5" -eq 0

.PHONY: verify-v4 verify-v4-auto verify-v5 verify-v5-baseline native-preflight

verify-v4-auto: NC_STATE := auto
verify-v4 verify-v4-auto: NC_STATE ?= absent
verify-v4 verify-v4-auto: native-preflight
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
	$(PYTHON_ISO) tools/check_nc_tap.py --expect-state $(NC_STATE); \
	$(PYTHON_ISO) tools/build_kit_bundles.py --verify; \
	VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS=1 node --test tests/verifier.test.mjs tests/counterexamples.test.mjs

verify-v5-baseline: native-preflight
	@set -e; run_dir="$${VERICULL_REPRO_DIR:-}"; \
	if test -z "$$run_dir"; then \
		run_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/vericull-phase19.XXXXXXXX"); \
		trap 'rm -f "$$run_dir/status"; rmdir "$$run_dir"; $(MAKE) -C native clean' EXIT; \
	else trap '$(MAKE) -C native clean' EXIT; fi; \
	$(MAKE) -C native clean; \
	$(MAKE) -C native all smoke asan; \
	rc17=0; rc19=0; rc20=0; seal=0; darwin_nc=0; \
	$(PYTHON_ISO) tools/run_phase17_v5_core.py --verify || rc17=$$?; \
	npm_config_offline=true WRANGLER_SEND_METRICS=false $(PYTHON_ISO) tools/run_phase19_supply_chain_tee.py --verify --darwin-status-file "$$run_dir/status" || rc19=$$?; \
	darwin=$$(cat "$$run_dir/status" 2>/dev/null) || darwin=unavailable; \
	case "$$darwin" in verified|not-compared|not-applicable) ;; failed) test "$$rc19" -ne 0 || rc19=1 ;; *) darwin=unavailable; test "$$rc19" -ne 0 || rc19=1 ;; esac; \
	if test "$$darwin" = not-compared && test "$${GITHUB_ACTIONS:-}" = true; then echo "::notice::Darwin rebuild used a different toolchain. Its bytes were not compared with the signed digest."; fi; \
	$(PYTHON_ISO) tools/run_phase20_family_gates.py --verify || rc20=$$?; \
	$(PYTHON_ISO) tools/run_phase20_v5_reseal.py --verify || seal=$$?; \
	$(PYTHON_ISO) tests/test_phase19_darwin_repro.py || darwin_nc=$$?; \
	echo "verify-v5-baseline: phase17=$$rc17 phase19=$$rc19 phase20=$$rc20 signed-evidence=$$seal darwin-nc=$$darwin_nc darwin-repro=$$darwin"; \
	test "$$rc17" -eq 0 && test "$$rc19" -eq 0 && test "$$rc20" -eq 0 && test "$$seal" -eq 0 && test "$$darwin_nc" -eq 0

verify-v5: native-preflight
	@set -e; run_dir="$${VERICULL_REPRO_DIR:-}"; \
	if test -z "$$run_dir"; then \
		run_dir=$$(mktemp -d "$${TMPDIR:-/tmp}/vericull-phase19.XXXXXXXX"); \
		trap 'rm -f "$$run_dir/status"; rmdir "$$run_dir"; $(MAKE) -C native clean' EXIT; \
	else trap '$(MAKE) -C native clean' EXIT; fi; \
	base=0; seal501=0; t501=0; sdk=0; sdk_nc=0; \
	if test -f public/audit/v5.0.1-assurance-manifest.json; then \
		VERICULL_REPRO_DIR="$$run_dir" $(V5_VIEW) $(MAKE) verify-v5-baseline || base=$$?; \
		$(MAKE) -C native clean; \
		$(MAKE) -C native all smoke asan; \
		$(PYTHON_ISO) tools/run_phase20_v501_reseal.py --verify || seal501=$$?; \
		(VERICULL_TEST_KEY_PURE_PYTHON_SECRET_OPS=1 $(PYTHON_ISO) tests/test_v501_reseal.py && $(PYTHON_ISO) tests/test_tap_receipt.py && node --test tests/v501-lexer-hold.test.mjs tests/v501-linux-compiler-link.test.mjs) || t501=$$?; \
		$(PYTHON_ISO) tools/verify_sdk_v5.py --verify || sdk=$$?; \
		$(PYTHON_ISO) tests/test_sdk_v5_drift.py || sdk_nc=$$?; \
		darwin=$$(cat "$$run_dir/status" 2>/dev/null) || darwin=unavailable; \
		echo "verify-v5: v500-baseline=$$base v501-seal=$$seal501 v501-tests=$$t501 sdk-rebuild=$$sdk sdk-nc=$$sdk_nc darwin-repro=$$darwin"; \
		test "$$base" -eq 0 && test "$$seal501" -eq 0 && test "$$t501" -eq 0 && test "$$sdk" -eq 0 && test "$$sdk_nc" -eq 0; \
	else \
		VERICULL_REPRO_DIR="$$run_dir" $(MAKE) verify-v5-baseline || base=$$?; \
		$(PYTHON_ISO) tools/verify_sdk_v5.py --verify || sdk=$$?; \
		$(PYTHON_ISO) tests/test_sdk_v5_drift.py || sdk_nc=$$?; \
		test "$$base" -eq 0 && test "$$sdk" -eq 0 && test "$$sdk_nc" -eq 0; \
	fi

native-preflight:
	@for h in native/vericull_core.h native/vericull_core_v5.h; do \
		if test -e "$$h" || test -L "$$h"; then echo "Unexpected native header: $$h" >&2; exit 1; fi; \
	done

# Publisher-only helper. It is not part of `verify-all`: workflow YAML syntax is
# not an assurance property of the release, and the check needs a YAML parser
# (Ruby's stdlib `yaml` or PyYAML) that the offline verification path does not require.
lint-workflow:
	@if command -v ruby >/dev/null 2>&1; then \
		ruby -ryaml -e 'Dir[".github/workflows/*.yml"].each { |f| YAML.safe_load(File.read(f)) }' && echo "lint-workflow: ok (ruby yaml)"; \
	elif $(PYTHON) -c 'import yaml' >/dev/null 2>&1; then \
		$(PYTHON) -c 'import glob, yaml; [yaml.safe_load(open(f)) for f in glob.glob(".github/workflows/*.yml")]' && echo "lint-workflow: ok (PyYAML)"; \
	else \
		echo "FAIL-CLOSED: lint-workflow needs ruby (stdlib yaml) or PyYAML; neither was found" >&2; exit 1; \
	fi

.PHONY: clean-test-output
clean-test-output: clean
	find vericull tools tests -type d -name __pycache__ -prune -exec rm -rf {} +

clean:
	$(MAKE) -C native clean
