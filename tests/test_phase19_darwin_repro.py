"""Controls for local Darwin byte comparison, independent of the runner's SDK."""
from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import run_phase19_supply_chain_tee as p19


# These tests compile the Darwin dylib for real. Other hosts report darwin-repro=not-applicable
# and skip them. The remaining tests use stubbed toolchain probes and run everywhere.
needs_darwin_build = unittest.skipUnless(sys.platform == "darwin", "compiles the Darwin dylib; requires a Darwin host")


class DarwinReproTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reference = p19._darwin_reference()
        cls.other = dict(cls.reference, sdk_version="1.0")
        cls.kit, _ = p19.B5.build_repro_kit_bytes(ROOT)

    def setUp(self):
        # Emulate only Phase 19's comparison host. The kit builder uses the
        # real host ABI, native compiler, smoke test, symbol and link checks.
        platform = self.enterContext(patch.object(p19, "platform"))
        platform.system.return_value = "Darwin"
        self.scratch = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.status = self.scratch / "status"

    @needs_darwin_build
    def test_reference_refuses_altered_build(self):
        anchors = json.loads((p19.AUDIT_P19 / "transparency-anchors.json").read_bytes())
        digest = json.loads(anchors["payload_canonical_json"])["local_darwin_dylib_sha256"]
        # Corrupt both local build products identically, after smoke and symbol
        # checks, so only the final comparison with the authentic anchor can catch it.
        verify_symbols = p19.B5._verify_zero_cpp_libm

        def damage_both(lib):
            symbols = verify_symbols(lib)
            if lib.parent.name == "native":
                with lib.open("ab") as f:
                    f.write(b"!")
            return symbols

        diagnostics = StringIO()
        with patch.object(p19.B5, "_verify_zero_cpp_libm", damage_both), \
             patch.object(p19, "_darwin_toolchain", return_value=self.reference), redirect_stderr(diagnostics):
            with self.assertRaisesRegex(p19.Phase19Error, "differs from the signed anchor"):
                p19._darwin_repro(self.kit, digest, self.status)
        self.assertEqual(self.status.read_text(), "failed\n")
        event = json.loads(diagnostics.getvalue().splitlines()[-1])
        self.assertEqual(event["anchored_sha256"], digest)
        self.assertNotEqual(event["rebuilt_sha256"], digest)
        self.assertIs(event["verified"], False)

    @needs_darwin_build
    def test_nonreference_refuses_changed_merkle_leaf(self):
        leaf = ROOT / "docs/audit/ASSURANCE-DOSSIER.md"
        changed = self.scratch / "leaf"
        changed.write_bytes(leaf.read_bytes() + b"!")
        original_read_bytes = Path.read_bytes

        def read_bytes(path):
            return original_read_bytes(changed if path == leaf else path)

        diagnostics = StringIO()
        with patch.object(Path, "read_bytes", read_bytes), \
             patch.object(p19, "_darwin_toolchain", return_value=self.other), redirect_stderr(diagnostics):
            with self.assertRaisesRegex(p19.Phase19Error, "baseline Merkle leaf disk mismatch"):
                p19.verify_all(write_report=False, cleanup_verify=False, skip_worker=True,
                               darwin_status_file=self.status)
        self.assertEqual(self.status.read_text(), "not-compared\n")
        event = json.loads(diagnostics.getvalue().splitlines()[-1])
        self.assertEqual(event["differences"]["sdk_version"]["observed"], self.other["sdk_version"])
        self.assertIs(event["verified"], False)

    @needs_darwin_build
    def test_nonreference_refuses_unequal_builds(self):
        verify_symbols = p19.B5._verify_zero_cpp_libm
        changed_builds = []

        def damage_second(lib):
            symbols = verify_symbols(lib)
            if any(part.startswith("vc_repro_beta_longer_dir_two_") for part in lib.parts):
                with lib.open("ab") as f:
                    f.write(b"!")
                changed_builds.append(lib)
            return symbols

        with patch.object(p19.B5, "_verify_zero_cpp_libm", damage_second), \
             patch.object(p19, "_darwin_toolchain", return_value=self.other):
            with self.assertRaisesRegex(p19.B5.ReleaseV5Error, "reproducibility failure"):
                p19._darwin_repro(self.kit, "0" * 64, self.status)
        self.assertEqual(len(changed_builds), 1)
        self.assertFalse(self.status.exists())

    def test_missing_malformed_and_edited_reference_refused(self):
        ref = self.scratch / "reference.json"
        for raw in (None, b"{", json.dumps(self.other).encode("utf-8")):
            with self.subTest(raw=raw), patch.object(p19, "DARWIN_REFERENCE", ref):
                if raw is not None:
                    ref.write_bytes(raw)
                with self.assertRaisesRegex(p19.Phase19Error, "reference toolchain file"):
                    p19._darwin_repro(self.kit, "0" * 64, self.status)
                self.assertFalse(self.status.exists())

    def test_probe_failure_refused(self):
        with patch.object(p19.subprocess, "run", side_effect=FileNotFoundError("cc")):
            with self.assertRaisesRegex(p19.Phase19Error, "toolchain probe failed"):
                p19._darwin_repro(self.kit, "0" * 64, self.status)
        self.assertFalse(self.status.exists())

    def test_other_apple_compiler_does_not_need_reference_driver_diagnostics(self):
        banner = "Apple clang version 17.0.0 (clang-1700.0.13.3)"
        for first, valid in ((banner, True), ("Apple clang version unknown", False)):
            reply = subprocess.CompletedProcess([], 0, stdout=first)
            with self.subTest(banner=first), patch.object(p19.subprocess, "run", return_value=reply) as run:
                if valid:
                    self.assertEqual(p19._darwin_toolchain(self.reference["cc"]), {"cc": first})
                else:
                    with self.assertRaisesRegex(p19.Phase19Error, "unrecognized Darwin compiler"):
                        p19._darwin_toolchain(self.reference["cc"])
                self.assertEqual(run.call_count, 1)

    def test_reference_compiler_reads_apple_and_llvm_linker_versions(self):
        driver = '"ld" "-dylib" "-arch" "arm64" "-platform_version" "macos" "27.2.0" "27.2" "-syslibroot" "SDK"'
        for verbose, long_version, expected in (
            ("@(#)PROGRAM:ld  PROJECT:ld64-951.9", "", "ld64-951.9"),
            (None, "LLD 19.1.7", "LLD 19.1.7"),
            ("unknown linker", "unknown linker", None),
        ):
            replies = {
                ("cc", "--version"): self.reference["cc"], ("cc", "-###"): driver,
                ("ld", "-v"): verbose, ("ld", "--version"): long_version,
                ("xcrun", "--show-sdk-version"): self.reference["sdk_version"],
                ("xcrun", "--show-sdk-build-version"): self.reference["sdk_build"],
            }

            def respond(args, **kwargs):
                flag = args[-1] if args[0] == "xcrun" else args[1]
                output = replies[(args[0], flag)]
                if output is None:
                    raise subprocess.CalledProcessError(1, args)
                return subprocess.CompletedProcess(args, 0, stdout=output)

            with self.subTest(linker=expected), patch.object(p19.subprocess, "run", side_effect=respond):
                if expected:
                    observed = p19._darwin_toolchain(self.reference["cc"])
                    self.assertEqual(observed, dict(self.reference, linker=expected))
                else:
                    with self.assertRaisesRegex(p19.Phase19Error, "cannot identify the Darwin linker"):
                        p19._darwin_toolchain(self.reference["cc"])

    def test_status_file_cannot_overwrite_existing_data(self):
        self.status.write_bytes(b"keep")
        with patch.object(p19.platform, "system", return_value="Linux"), redirect_stderr(StringIO()):
            with self.assertRaisesRegex(p19.Phase19Error, "create fresh Darwin status file"):
                p19._darwin_repro(self.kit, "0" * 64, self.status)
        self.assertEqual(self.status.read_bytes(), b"keep")

    @needs_darwin_build
    def test_nonreference_cannot_stage_or_write(self):
        with patch.object(p19, "_darwin_toolchain", return_value=self.other), \
             patch.object(p19, "stage_from_build") as stage, redirect_stderr(StringIO()):
            with self.assertRaisesRegex(p19.Phase19Error, "staging .* requires the reference toolchain"):
                p19.main(["--write"])
            stage.assert_not_called()
            target = self.scratch / "report.json"
            with self.assertRaisesRegex(p19.Phase19Error, "writing .* requires the reference toolchain"):
                p19.verify_all(write_report=True, cleanup_verify=False, skip_worker=True, report_path=target)
            self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
