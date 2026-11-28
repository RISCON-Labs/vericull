// public/scripts/pilot.js — Free Open-Source Edge CI Key Provisioning & Enclave Verifier Key Registry (v4.0.0)
// SPDX-License-Identifier: MIT OR Apache-2.0

import { canonicalJsonValue, sha256Hex, verifyEd25519Hex } from "./verifier-core.js";

function readRequiredJsonScript(id) {
  const el = document.getElementById(id);
  if (!el || !el.textContent) {
    throw new Error(`Missing required embedded JSON block #${id}`);
  }
  return JSON.parse(el.textContent);
}

const STR = readRequiredJsonScript("vc-registry-strings");

// R4-12: the publisher key comes from the page configuration rendered at build time from the
// independently pinned publisher key (tools/release-publisher-pin.json). It never comes from a
// response: a receipt cannot name the key it is to be checked with.
const TRUSTED_PUBLISHER_KEY_HEX = /^[0-9a-f]{64}$/.test(String(STR.publisherPubKeyHex || ""))
  ? String(STR.publisherPubKeyHex)
  : "";

// <review-pure name="receiptPathForId">
// R4-11: the only place a stored receipt is fetched from. The ID is validated against the exact
// format the Edge issues and the same-origin path is built here; a URL named by a response is
// never fetched, so the bearer token cannot be sent to a response-selected destination.
function receiptPathForId(receiptId) {
  return typeof receiptId === "string" && /^rcpt_[0-9a-f]{24}$/.test(receiptId)
    ? `/api/v1/receipts/${receiptId}`
    : "";
}
// </review-pure>

// <review-pure name="issuedTokenCommand">
// R5-2: what the page shows after a token is issued. Nothing in the copied command comes from
// the response: the verification key is the independently pinned page key, the API origin is
// this page's own origin, and the bearer is read from the VERICULL_TOKEN environment variable
// instead of being placed on the command line. The response is displayed only when the token
// has the exact issued shape (`vc_oss_<base64url>.<hex>`, no shell metacharacter can occur),
// its claims are well formed, and any key it names is the pinned key.
function issuedTokenCommand(data, trustedKeyHex, origin) {
  const refuse = (reason) => ({ ok: false, reason, command: "" });
  if (!/^[0-9a-f]{64}$/.test(String(trustedKeyHex || ""))) return refuse("no_pinned_publisher_key");
  if (!data || typeof data !== "object" || Array.isArray(data)) return refuse("malformed_response");
  if (typeof data.token !== "string" || !/^vc_oss_[A-Za-z0-9_-]{1,4096}\.[0-9a-f]{1,256}$/.test(data.token)) {
    return refuse("malformed_token");
  }
  if (typeof data.token_id !== "string" || !/^[A-Za-z0-9_.:-]{1,128}$/.test(data.token_id)) return refuse("malformed_token_id");
  const quotaOk = (n) => Number.isInteger(n) && n >= 0 && n <= 1000000;
  if (!quotaOk(data.quota_remaining) || !quotaOk(data.quota_total) || data.quota_remaining > data.quota_total) {
    return refuse("malformed_quota");
  }
  if (typeof data.expires_at !== "string" || !/^\d{4}-\d{2}-\d{2}T[0-9:.]{5,16}Z$/.test(data.expires_at)) {
    return refuse("malformed_expiry");
  }
  if (data.verify_public_key_hex !== undefined && data.verify_public_key_hex !== trustedKeyHex) {
    return refuse("response_names_another_key");
  }
  if (!/^https?:\/\/[A-Za-z0-9.:\[\]-]{1,253}$/.test(String(origin || ""))) return refuse("unexpected_origin");
  const command =
    "read -rs VERICULL_TOKEN && export VERICULL_TOKEN   # paste the key above; it is not echoed\n" +
    "python3 -I vericull_cli.py remote-sarif \\\n" +
    "  --sarif sample-pr-scan.sarif.json \\\n" +
    `  --api-url ${origin} \\\n` +
    `  --verify-key ${trustedKeyHex}`;
  return { ok: true, reason: "", command };
}
// </review-pure>

// <review-pure name="attestationMatchesSubmission">
// R4-12 (R5): the signed attestation must describe the profile this page submitted. The notes
// are compared for equality with the exact value the Edge stores: trimmed, then cut at 2000
// UTF-16 units without splitting a surrogate pair (`truncateWellFormed` in src/worker.js). A
// receipt for shorter notes is never shown as matching a longer submission.
function edgeNormalizedNotes(raw) {
  const str = String(raw ?? "").trim();
  if (str.length <= 2000) return str;
  let cut = 2000;
  const last = str.charCodeAt(cut - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut -= 1;
  return str.slice(0, cut);
}
function attestationMatchesSubmission(att, submitted, trustedKeyHex) {
  if (!att || typeof att !== "object" || Array.isArray(att)) return false;
  if (typeof att.reference_id !== "string" || !/^VC-OSS-\d{8}-[0-9A-F]{32}$/.test(att.reference_id)) return false;
  const notesOk =
    typeof att.deployment_notes === "string" &&
    att.deployment_notes === edgeNormalizedNotes(submitted.deployment_notes);
  return (
    att.org_name === submitted.org_name &&
    att.contact_email === submitted.contact_email &&
    att.deployment_profile === submitted.deployment_profile &&
    att.repo_count === submitted.repo_count &&
    att.target_stack === submitted.target_stack &&
    att.verifier_pubkey_hex === (submitted.verifier_pubkey_hex || trustedKeyHex) &&
    notesOk
  );
}
// </review-pure>

// R4-12: an attestation is shown only when it is signed by the trusted publisher key, declares
// that same key, hashes to its own receipt_sha256 and matches the submitted profile.
async function attestationVerifies(data, submitted, trustedKeyHex) {
  try {
    if (!trustedKeyHex || !data || data.schema !== "vericull.attestation-receipt.v4") return false;
    if (String(data.signer_pubkey_hex ?? "").toLowerCase() !== trustedKeyHex) return false;
    if (!attestationMatchesSubmission(data.attestation, submitted, trustedKeyHex)) return false;
    const msg = "VERICULL-ATTEST-V4\n" + canonicalJsonValue(data.attestation);
    if ((await sha256Hex(msg)) !== data.receipt_sha256) return false;
    return await verifyEd25519Hex(trustedKeyHex, msg, String(data.ed25519_signature_hex ?? ""));
  } catch {
    return false;
  }
}

let activeBearerToken = "";

// <review-pure name="createProbeGuard">
// One probe answers for one token. A probe takes a ticket holding the token it started with and a
// generation number; a newer probe or a newly issued token makes the older ticket stale, and a
// stale probe writes nothing to the page.
function createProbeGuard() {
  let gen = 0;
  return {
    begin(token) {
      gen += 1;
      return { gen, token };
    },
    invalidate() {
      gen += 1;
    },
    isCurrent(ticket, currentToken) {
      return Boolean(ticket) && ticket.gen === gen && ticket.token === currentToken;
    },
  };
}
// </review-pure>

const probeGuard = createProbeGuard();

// A response that is not JSON (a platform error page, a proxy) is a connection problem,
// not a JSON syntax error in anything the user typed.
class EdgeApiUnreachable extends Error {}

async function edgeFetchJson(url, init) {
  let res;
  try {
    res = await fetch(url, init);
  } catch {
    throw new EdgeApiUnreachable(STR.apiUnreachableNet);
  }
  let data;
  try {
    data = await res.json();
  } catch {
    throw new EdgeApiUnreachable(STR.apiUnreachableHttp.replace("{status}", String(res.status)));
  }
  return { res, data };
}

function errorText(err) {
  const message = err instanceof Error ? err.message : String(err);
  return `${STR.errorPrefix}: ${message}${err instanceof EdgeApiUnreachable ? ` ${STR.apiNext}` : ""}`;
}

// Keeps the width of the wider of two labels, so the label change does not move its neighbours.
function holdWidth(btn, otherText) {
  const idleText = btn.textContent;
  const idleWidth = btn.offsetWidth;
  if (idleWidth <= 0) return;
  btn.textContent = otherText;
  btn.style.minWidth = `${Math.max(idleWidth, btn.offsetWidth)}px`;
  btn.textContent = idleText;
}

function setBusy(btn, busy) {
  btn.disabled = busy;
  if (busy) btn.setAttribute("aria-busy", "true");
  else btn.removeAttribute("aria-busy");
}

function applyQueryParams() {
  const params = new URLSearchParams(window.location.search);
  const scope = params.get("scope");
  if (scope && ["ci-gate", "kernel-lab", "suite-api"].includes(scope)) {
    const tokenScope = document.getElementById("token-scope");
    if (tokenScope) tokenScope.value = scope;
  }
  const profile = params.get("profile");
  if (profile && ["github-actions", "gitlab-self-hosted", "airgap-c11"].includes(profile)) {
    const attestProfile = document.getElementById("attest-profile");
    if (attestProfile) attestProfile.value = profile;
    const orgInput = document.getElementById("attest-org");
    if (orgInput) orgInput.focus();
  }
}

let announceTimer = 0;

// Copy results are announced through one live region, so a screen reader hears what was copied
// and a failed copy says what to do next.
function announce(message) {
  const status = document.getElementById("copy-status");
  if (!status || !message) return;
  status.textContent = "";
  window.clearTimeout(announceTimer);
  announceTimer = window.setTimeout(() => {
    status.textContent = message;
  }, 50);
}

function bindCopyButtons() {
  const buttons = document.querySelectorAll("[data-copy-target]");
  for (const btn of buttons) {
    const defaultLabel = btn.textContent;
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const targetEl = targetId ? document.getElementById(targetId) : null;
      if (!targetEl || !targetEl.textContent) return;
      try {
        await navigator.clipboard.writeText(targetEl.textContent.trim());
        holdWidth(btn, STR.copied);
        btn.textContent = STR.copied;
        setTimeout(() => {
          btn.textContent = defaultLabel;
        }, 1400);
        announce(btn.getAttribute("data-copied-announce") || STR.copied);
      } catch {
        const range = document.createRange();
        range.selectNodeContents(targetEl);
        const sel = window.getSelection();
        if (sel) {
          sel.removeAllRanges();
          sel.addRange(range);
        }
        const status = document.getElementById("copy-status");
        announce(status ? status.getAttribute("data-copy-failed") : "");
      }
    });
  }
}

function bindTokenForm() {
  const form = document.getElementById("token-form");
  const submitBtn = document.getElementById("token-submit-btn");
  const statusEl = document.getElementById("token-status");
  const outputBox = document.getElementById("token-output-box");
  const tokenValueEl = document.getElementById("token-value");
  const tokenMetaEl = document.getElementById("token-meta");
  const tokenCliEl = document.getElementById("token-cli-cmd");
  const testBtn = document.getElementById("token-test-btn");
  const testBox = document.getElementById("token-test-box");

  if (!form || !submitBtn || !statusEl || !outputBox || !tokenValueEl || !tokenMetaEl || !tokenCliEl) return;

  let issueGen = 0;
  let activeProbeTicket = null;

  // R5-3: the form is rendered with method="post" and a disabled submit button. The button is
  // enabled only here, in the same synchronous turn that attaches the handler, so a native
  // submission (which would put the fields in the page URL) cannot happen without this module.
  submitBtn.disabled = false;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgInput = document.getElementById("token-org");
    const emailInput = document.getElementById("token-email");
    const scopeInput = document.getElementById("token-scope");
    const orgSlug = orgInput ? orgInput.value.trim().toLowerCase() : "";
    const contactEmail = emailInput ? emailInput.value.trim() : "";
    const scope = scopeInput ? scopeInput.value : "ci-gate";
    // Only the answer to the latest issuance request is shown.
    const myIssue = ++issueGen;

    setBusy(submitBtn, true);
    statusEl.textContent = STR.mintingBusy;
    statusEl.className = "mono text-ash";

    try {
      const { res, data } = await edgeFetchJson("/api/v1/tokens/issue", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          org_slug: orgSlug,
          contact_email: contactEmail,
          scope,
        }),
      });
      if (myIssue !== issueGen) return;
      if (!res.ok) {
        const detail = data.detail ? data.detail : data.error ? data.error : String(res.status);
        statusEl.textContent = `${STR.errorPrefix}: ${detail}`;
        statusEl.className = "mono text-crimson";
        return;
      }

      // A probe still running for the previous token must not write its receipt or quota under
      // this one.
      probeGuard.invalidate();
      // R5-2: the response is validated before anything from it is shown or kept, and the
      // copied command carries neither the bearer nor a key chosen by the response.
      const shown = issuedTokenCommand(data, TRUSTED_PUBLISHER_KEY_HEX, window.location.origin);
      if (!shown.ok) {
        activeBearerToken = "";
        outputBox.hidden = true;
        statusEl.textContent = `${STR.errorPrefix}: ${shown.reason}`;
        statusEl.className = "mono text-crimson";
        return;
      }
      activeBearerToken = data.token;
      outputBox.hidden = false;
      if (testBox) testBox.hidden = true;
      tokenValueEl.textContent = data.token;
      tokenMetaEl.textContent = `${data.token_id} · ${STR.quotaLabel} ${data.quota_remaining}/${data.quota_total} · ${STR.expiresLabel} ${data.expires_at.slice(0, 10)}`;
      tokenCliEl.textContent = shown.command;

      statusEl.textContent = STR.mintedOk;
      statusEl.className = "mono text-verdant";
      if (testBtn) testBtn.disabled = false;
    } catch (err) {
      if (myIssue !== issueGen) return;
      statusEl.textContent = errorText(err);
      statusEl.className = "mono text-crimson";
    } finally {
      if (myIssue === issueGen) setBusy(submitBtn, false);
    }
  });

  if (testBtn) {
    testBtn.addEventListener("click", async () => {
      if (!activeBearerToken) return;
      // Every call of this probe (adjudication, quota lookup, receipt download) uses the token the
      // probe started with. If another probe starts or a new token is issued meanwhile, this
      // probe's answers are dropped instead of being mixed with the newer token's.
      const ticket = probeGuard.begin(activeBearerToken);
      const tokenAtStart = ticket.token;
      const current = () => probeGuard.isCurrent(ticket, activeBearerToken);
      activeProbeTicket = ticket;
      setBusy(testBtn, true);
      statusEl.textContent = STR.testingTokenBusy;
      statusEl.className = "mono text-ash";

      const sampleCandidate = {
        case_id: "OSS-PROBE-401",
        file_path: "src/http2/hpack_decoder.c",
        vuln_class: "CWE-787",
        source_snippet:
          "int hpack_emit_literal(u8 *wire_src, size_t dst_off, size_t copy_len, size_t cap_len) {\n" +
          "    if (dst_off + copy_len > cap_len) return -EINVAL;\n" +
          "    /* legacy removed: memcpy(hdr_buf + dst_off, wire_src, copy_len); */\n" +
          "    return 0;\n" +
          "}\n",
        claims: [
          { needle: "if (dst_off + copy_len > cap_len)", span_start: 0, span_end: 180, must_be_absent: 0 },
          { needle: "memcpy(hdr_buf + dst_off, wire_src, copy_len);", span_start: 0, span_end: 240, must_be_absent: 0 },
        ],
        telemetry: {
          severity: "high",
          confidence: 0.88,
          analysis_text: "Authenticated probe testing 7-mode VCND comment-shadow masking and KV quota accounting.",
        },
        repro_passes: 0,
        repro_attempts: 0,
        has_static_invariant: 0,
        stage_mask: 0,
      };

      try {
        // The result of an earlier probe is not the answer to this call: it comes back on success.
        if (testBox) testBox.hidden = true;
        const { res: adjRes, data: adjData } = await edgeFetchJson("/api/v1/adjudicate", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${tokenAtStart}`,
          },
          body: JSON.stringify(sampleCandidate),
        });
        if (!current()) return;
        if (!adjRes.ok) {
          const detail = adjData.detail ? adjData.detail : adjData.error ? adjData.error : String(adjRes.status);
          statusEl.textContent = `${STR.errorPrefix}: ${detail}`;
          statusEl.className = "mono text-crimson";
          return;
        }

        // The probe went through and has a receipt. The quota lookup is a second call: if it
        // fails, the probe result is still shown, without quota figures, and the status says so.
        let inspData = {};
        let inspError = "";
        try {
          const insp = await edgeFetchJson("/api/v1/tokens/inspect", {
            method: "GET",
            headers: { authorization: `Bearer ${tokenAtStart}` },
          });
          inspData = insp.data;
          if (!insp.res.ok) {
            inspError = inspData.detail ? inspData.detail : inspData.error ? inspData.error : String(insp.res.status);
          }
        } catch (inspErr) {
          inspError = inspErr instanceof Error ? inspErr.message : String(inspErr);
        }
        if (!current()) return;

        const summaryText =
          `${adjData.dossier.verdict_code} · VCVD ${adjData.dossier.provenance_seal_hash}` +
          (inspError
            ? ""
            : ` · ${STR.quotaLabel} ${inspData.quota_remaining}/${inspData.quota_total} (${STR.usedLabel} ${inspData.calls_used})`);
        const summaryEl = document.getElementById("token-test-summary");
        if (summaryEl) summaryEl.textContent = summaryText;
        if (testBox) testBox.hidden = false;

        const rcptLink = document.getElementById("token-receipt-link");
        // R4-9 / R4-11: a link exists only for a receipt the Edge says it stored, under an ID of
        // the exact issued format. The path is built locally; `receipt_url` from the response
        // is never used.
        const receiptPath = adjData.persisted === true ? receiptPathForId(adjData.receipt_id) : "";
        if (rcptLink && !receiptPath) {
          rcptLink.removeAttribute("href");
          rcptLink.onclick = null;
          rcptLink.textContent = STR.receiptNotStored || "Receipt not stored";
        } else if (rcptLink) {
          rcptLink.href = receiptPath;
          rcptLink.textContent = `${receiptPath} (Bearer JSON)`;
          // The receipt belongs to the token that made the probe, so it is fetched with that token.
          rcptLink.onclick = async (ev) => {
            if (!tokenAtStart) return;
            ev.preventDefault();
            // V3-6: the download belongs to this probe. If a newer probe started or a new token
            // was issued, nothing is fetched; if that happens while the receipt is in flight,
            // the bytes are dropped before a Blob is made or a download starts.
            if (!current()) return;
            try {
              // R4-11: same-origin path built above; a redirect is an error, so the bearer
              // token is never replayed to wherever a response points.
              const rRes = await fetch(receiptPath, {
                method: "GET",
                headers: { authorization: `Bearer ${tokenAtStart}` },
                redirect: "error",
                credentials: "same-origin",
              });
              const rText = await rRes.text();
              if (!current()) return;
              if (!rRes.ok) {
                if (current()) {
                  statusEl.textContent = `${STR.errorPrefix}: ${rRes.status}`;
                  statusEl.className = "mono text-crimson";
                }
                return;
              }
              const blob = new Blob([rText], { type: "application/json;charset=utf-8" });
              const objUrl = URL.createObjectURL(blob);
              const tmpA = document.createElement("a");
              tmpA.href = objUrl;
              tmpA.download = `${adjData.receipt_id}.json`;
              document.body.appendChild(tmpA);
              tmpA.click();
              tmpA.remove();
              setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
            } catch (dlErr) {
              if (current()) {
                statusEl.textContent = `${STR.errorPrefix}: ${dlErr instanceof Error ? dlErr.message : String(dlErr)}`;
                statusEl.className = "mono text-crimson";
              }
            }
          };
        }

        if (inspError) {
          statusEl.textContent = `${STR.quotaUnreadable}: ${inspError}`;
          statusEl.className = "mono text-crimson";
          return;
        }
        tokenMetaEl.textContent = `${inspData.token_id} · ${STR.quotaLabel} ${inspData.quota_remaining}/${inspData.quota_total} · ${STR.expiresLabel} ${inspData.expires_at.slice(0, 10)}`;
        statusEl.textContent = STR.testedTokenOk;
        statusEl.className = "mono text-verdant";
      } catch (err) {
        if (!current()) return;
        statusEl.textContent = errorText(err);
        statusEl.className = "mono text-crimson";
      } finally {
        // A newer probe keeps the button busy until it ends itself.
        if (activeProbeTicket === ticket) {
          activeProbeTicket = null;
          setBusy(testBtn, false);
        }
      }
    });
  }
}

function bindAttestForm() {
  const form = document.getElementById("attest-form");
  const submitBtn = document.getElementById("attest-submit-btn");
  const statusEl = document.getElementById("attest-status");
  const outputBox = document.getElementById("attest-output-box");

  if (!form || !submitBtn || !statusEl || !outputBox) return;

  // R5-3: enabled only together with the handler (see the token form above).
  if (submitBtn) submitBtn.disabled = false;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const orgInput = document.getElementById("attest-org");
    const emailInput = document.getElementById("attest-email");
    const profileInput = document.getElementById("attest-profile");
    const reposInput = document.getElementById("attest-repos");
    const stackInput = document.getElementById("attest-stack");
    const pubkeyInput = document.getElementById("attest-pubkey");
    const notesInput = document.getElementById("attest-notes");

    const orgName = orgInput ? orgInput.value.trim() : "";
    const contactEmail = emailInput ? emailInput.value.trim() : "";
    const deploymentProfile = profileInput ? profileInput.value : "github-actions";
    const repoCount = reposInput ? Number(reposInput.value) : 1;
    const targetStack = stackInput ? stackInput.value.trim() : "";
    const verifierPubkeyHex = pubkeyInput ? pubkeyInput.value.trim().toLowerCase() : "";
    const deploymentNotes = notesInput ? notesInput.value.trim() : "";

    setBusy(submitBtn, true);
    statusEl.textContent = STR.attestBusy;
    statusEl.className = "mono text-ash";

    try {
      const { res, data } = await edgeFetchJson("/api/v1/attestations", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          org_name: orgName,
          contact_email: contactEmail,
          deployment_profile: deploymentProfile,
          repo_count: repoCount,
          target_stack: targetStack,
          verifier_pubkey_hex: verifierPubkeyHex,
          deployment_notes: deploymentNotes,
        }),
      });
      if (!res.ok) {
        const detail = data.detail ? data.detail : data.error ? data.error : String(res.status);
        statusEl.textContent = `${STR.errorPrefix}: ${detail}`;
        statusEl.className = "mono text-crimson";
        return;
      }

      // R4-12: nothing from the response is shown, and no verify command is printed, until the
      // attestation verifies under the trusted page key and matches what was submitted.
      const submittedProfile = {
        org_name: orgName,
        contact_email: contactEmail,
        deployment_profile: deploymentProfile,
        repo_count: repoCount,
        target_stack: targetStack,
        verifier_pubkey_hex: verifierPubkeyHex,
        deployment_notes: deploymentNotes,
      };
      if (!(await attestationVerifies(data, submittedProfile, TRUSTED_PUBLISHER_KEY_HEX))) {
        outputBox.hidden = true;
        statusEl.textContent = `${STR.errorPrefix}: ${STR.attestUnverified || "attestation did not verify under the publisher key"}`;
        statusEl.className = "mono text-crimson";
        return;
      }
      const refId = data.attestation.reference_id;
      outputBox.hidden = false;
      const refEl = document.getElementById("attest-ref-id");
      const sigEl = document.getElementById("attest-sig-hex");
      const cmdEl = document.getElementById("attest-verify-cmd");
      if (refEl) refEl.textContent = refId;
      if (sigEl) {
        sigEl.textContent = `${data.ed25519_signature_hex.slice(0, 32)}… (SHA-256 ${data.receipt_sha256.slice(0, 16)}…)`;
      }
      if (cmdEl) {
        // The key in the command is the trusted page key, never one named by the response.
        cmdEl.textContent = `python3 -I vericull_cli.py verify ${refId}.json --key ${TRUSTED_PUBLISHER_KEY_HEX}`;
      }

      const lookupLink = document.getElementById("attest-lookup-link");
      if (lookupLink) {
        lookupLink.href = `/api/v1/attestations/${refId}`;
        lookupLink.textContent = `/api/v1/attestations/${refId}`;
      }

      const dlBtn = document.getElementById("attest-download-btn");
      if (dlBtn) {
        dlBtn.href = `/api/v1/attestations/${refId}?download=1`;
        dlBtn.setAttribute("download", `${refId}.json`);
      }

      statusEl.textContent = STR.attestRecordedOk;
      statusEl.className = "mono text-verdant";
    } catch (err) {
      statusEl.textContent = errorText(err);
      statusEl.className = "mono text-crimson";
    } finally {
      setBusy(submitBtn, false);
    }
  });
}

applyQueryParams();
bindCopyButtons();
bindTokenForm();
bindAttestForm();
