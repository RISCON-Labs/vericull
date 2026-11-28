# Vericull v5.0.1 unsigned native candidate

This branch contains the C11 analysis engine, its twelve reproducible-kit inputs, its build tool, the Python and JavaScript lexical classifiers, and the original license notices. Each file under `source/` is byte-for-byte identical to its entry in the frozen candidate Git tree `20529e596404e690d3ded7482ef926e59936e842`. The membership proof can be checked offline.

GitHub-hosted x86-64 runners build the native source kit, ELF shared library and build manifest with GCC on Ubuntu 22.04 and Clang 18 on Ubuntu 24.04. Each job uses the candidate’s original symbol allowlist. The Noble compiler wrapper retains explicit calls to the C library’s memcmp function by disabling Clang’s memcmp and bcmp builtins. The workflow checks the source kit against the frozen SHA-256 `f5ce5ca9ff9ada976354183ec4cff9c8bf55b34457947c13115a3aa32261ebf5`. It requests a separate SLSA build attestation for each file. Each attestation identifies the component commit on this branch. The full product candidate and the publisher's release signature have separate approval and verification requirements.

## Verify or rebuild

Run the following commands from a clean checkout on Ubuntu 22.04 with Git, Python 3, GCC, Make and binutils. On Ubuntu 24.04, install Clang 18, add the checkout’s provenance directory to PATH, and pass `--cc vericull-clang18-c11` to both build commands. The builder compiles the native engine in two independent directories and checks the results for byte equality.

```sh
out="$(mktemp -d)"
python3 -I -B provenance/verify_source.py --source source --proof provenance/candidate-inputs.json --output "$out/source-membership.json"
python3 -I -B source/tools/build_v5_release.py --repo-root source --cc gcc --skip-worker --require-clean --out-dir "$out"
python3 -I -B source/tools/build_v5_release.py --repo-root source --cc gcc --skip-worker --verify "$out/vericull-v5-repro-manifest.json"
```

The source licenses and notices are in [source](./source/NOTICE).
