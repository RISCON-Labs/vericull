# Threat model for Vericull

Version 1.0, 25 December 2026. It covers the public repository, the verifier people run on their own machines, and the service at vericull.risconlabs.com. We review it when a release changes one of the entry points below, and at least once a year.

## What an attacker would want

1. **A receipt that says PASS for something that failed.** This is the worst outcome, because people rely on receipts without redoing the work.
2. **The signing key.** Whoever holds it can sign receipts and release files that verify as ours.
3. **A changed download.** The kits, the browser verifier and the engine files run on other people's machines.
4. **The text people submit.** Source snippets and logs can be confidential.
5. **Vulnerability reports before a fix is out.**

## Entry points, defenses and what is left

| Attack | What stops it | What is left |
|---|---|---|
| Crafted source text makes the reader skip or misread a line, so a claim passes | The ABI 500 reader marks text it cannot classify and holds the verdict. Three implementations (C11, Python, JavaScript) are compared on the same inputs. The C11 reader is fuzzed | The reader is not a parser. Dead `#if 0` code, macros and the older ABI 401/402 routes keep the blind spots listed in `KNOWN-LIMITATIONS.md` |
| Crafted input crashes or overruns the native library | Length caps, checked allocation, warnings as errors, address and undefined-behavior sanitizers, fuzzing | Fuzzing covers the ABI 500 core. The ABI 402 core has sanitizer smoke tests only |
| A forged or edited receipt | Ed25519 over a canonical form. Verification runs offline against a pinned public key and recomputes the gate | A user who does not run the verifier, or takes the key from the same place as the receipt, is not protected |
| Theft of the signing key | The Worker loads it as a non-extractable key, and no route returns it. Prefixes keep a signature made for one purpose from being valid for another | The key that signs releases is also the online service key. Someone who controls the Cloudflare account could sign a false release. The plan is an offline root key that certifies a separate service key (`SECURITY.md`) |
| Abuse of the public API | Streaming body limits (256 KiB, 1 MiB for verification), strict UTF-8, rate limits, tokens that expire after 30 days and can be revoked | Anyone can create a signed attestation for any organization name. The signature proves when we recorded it, not who sent it |
| Reading other people's submissions | An anonymous request is stored as digests and verdicts, without the submitted text, unless the sender asks to keep it. A request with a token is stored with its text, and only that token can read it back | The text is processed on Cloudflare. Run the verifier locally for confidential code |
| A script injected into the site | Content Security Policy without inline script, no framing, `nosniff`, HTTPS only | The policy allows one outside script host, Cloudflare Web Analytics |
| A malicious dependency or build step | The verifier uses only the Python standard library. CI actions are pinned to commit hashes. CodeQL runs on every change. Release files carry SHA-256 lists and a signed SBOM | A stolen maintainer account could change the repository. Signed manifests would show the change to anyone who checks them against the pinned key |
| A leaked vulnerability report | Reports go to a private mailbox. The public ledger shows counts only | The mailbox is ordinary email. We offer no encrypted channel |

## Outside this model

- A compromised machine that runs the verifier.
- Whether a passing gate means the software is safe. A gate decides only the claims it was given.
- Denial of service against the hosted site. The verifier works without it.

## If something goes wrong

1. **Signing key exposed:** remove the key from the Worker, which stops new receipts. Publish a notice on the site and in the repository with the last receipt we trust. Introduce the new key through a rotation record as described in `SECURITY.md`.
2. **Changed file on the site:** compare every published file with the repository, redeploy from a verified commit, and publish what was changed and for how long.
3. **Wrong verdict shipped:** treat it as a vulnerability. Publish an advisory with the affected versions and an input that shows it, and add that input to the tests.
