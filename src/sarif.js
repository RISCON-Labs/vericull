// src/sarif.js - SARIF 2.1.0 to Vericull candidate mapping for the Edge gate
// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
//
// `vericull/cli.py` (`_extract_sarif_candidates`) applies the same mapping, so `vericull local-sarif`
// and `POST /api/v1/sarif-gate` judge the same SARIF document the same way.

import { VERICULL_MAX_CLAIMS, requireNonNegInt } from "../public/scripts/verifier-core.js";

const encoder = new TextEncoder();

// SARIF 2.1.0: an absent `level` means "warning".
export function sarifSeverity(level) {
  const lvl = String(level || "warning").toLowerCase();
  return lvl === "error" ? "high" : lvl === "warning" ? "medium" : "low";
}

// Longest prefix of `text` that fits in `maxBytes` UTF-8 bytes without splitting a character.
export function truncateUtf8(text, maxBytes) {
  let out = "";
  let used = 0;
  for (const ch of text) {
    const n = encoder.encode(ch).length;
    if (used + n > maxBytes) break;
    out += ch;
    used += n;
  }
  return out;
}

// A run whose tool invocation reports `executionSuccessful: false` did not finish. Its result
// list (often empty) says nothing about the code, so the gate refuses it instead of passing it.
// Returns the index of the first such run, or -1. Kept for callers that only ask that question;
// the gate itself uses `validateSarifInvocations`, which also refuses malformed invocations.
export function findIncompleteSarifRun(sarif) {
  for (let r = 0; r < sarif.runs.length; r++) {
    const invocations = sarif.runs[r]?.invocations;
    if (!Array.isArray(invocations)) continue;
    if (invocations.some((inv) => inv && inv.executionSuccessful === false)) return r;
  }
  return -1;
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

// V2-2: `invocations` may be omitted. When present it must be an array of invocation objects,
// each with a boolean `executionSuccessful` (a required invocation property in SARIF 2.1.0); a
// string such as "false" or a non-array value is malformed, not "no information". Returns
// `{ ok: true }`, or `{ ok: false, error, run_index, detail }` where `error` is
// "invalid_sarif_invocations" or "incomplete_sarif_run". Malformed invocations anywhere in the
// document are reported before an unfinished run.
export function validateSarifInvocations(sarif) {
  const runs = sarif?.runs;
  if (!Array.isArray(runs)) {
    return { ok: false, error: "invalid_sarif_invocations", run_index: -1, detail: "SARIF runs must be an array." };
  }
  let incomplete = -1;
  for (let r = 0; r < runs.length; r++) {
    const invocations = runs[r]?.invocations;
    if (invocations === undefined) continue;
    if (!Array.isArray(invocations)) {
      return {
        ok: false,
        error: "invalid_sarif_invocations",
        run_index: r,
        detail: `runs[${r}].invocations must be an array when present.`,
      };
    }
    for (let i = 0; i < invocations.length; i++) {
      const inv = invocations[i];
      if (!isPlainObject(inv)) {
        return {
          ok: false,
          error: "invalid_sarif_invocations",
          run_index: r,
          detail: `runs[${r}].invocations[${i}] must be an object.`,
        };
      }
      if (typeof inv.executionSuccessful !== "boolean") {
        return {
          ok: false,
          error: "invalid_sarif_invocations",
          run_index: r,
          detail: `runs[${r}].invocations[${i}].executionSuccessful must be a JSON boolean.`,
        };
      }
      if (inv.executionSuccessful === false && incomplete < 0) incomplete = r;
    }
  }
  if (incomplete >= 0) {
    return {
      ok: false,
      error: "incomplete_sarif_run",
      run_index: incomplete,
      detail: `runs[${incomplete}] reports invocations[].executionSuccessful=false.`,
    };
  }
  return { ok: true };
}

const SARIF_BLANK_RE = /^[ \t\n\r]*$/;

// Why one SARIF result is outside the supported contract, or "" when it is supported.
export function sarifResultProblem(res) {
  if (!isPlainObject(res)) return "must be an object";
  const text = isPlainObject(res.message) ? res.message.text : undefined;
  if (typeof text !== "string" || SARIF_BLANK_RE.test(text)) return "message.text must be a nonempty string";
  if (!Array.isArray(res.locations) || res.locations.length === 0) return "locations must be a nonempty array";
  const phys = isPlainObject(res.locations[0]) ? res.locations[0].physicalLocation : undefined;
  const art = isPlainObject(phys) ? phys.artifactLocation : undefined;
  const uri = isPlainObject(art) ? art.uri : undefined;
  if (typeof uri !== "string" || SARIF_BLANK_RE.test(uri)) {
    return "locations[0].physicalLocation.artifactLocation.uri must be a nonempty string";
  }
  if ("region" in phys && !isPlainObject(phys.region)) {
    return "locations[0].physicalLocation.region must be an object";
  }
  if ("properties" in res && !isPlainObject(res.properties)) return "properties must be an object";
  if ("ruleId" in res && (typeof res.ruleId !== "string" || SARIF_BLANK_RE.test(res.ruleId))) {
    return "ruleId must be a nonempty string when present";
  }
  return "";
}

// R4-1 / P2-N1: the one supported-SARIF contract, enforced by the Edge gate and, with the same
// rules and error codes, by `vericull local-sarif` and `vericull remote-sarif`
// (`validate_supported_sarif_log` in vericull/cli.py). A log must declare version 2.1.0 and a
// nonempty runs array; every run names its tool driver and carries a results array; every result
// is an object with a nonempty `message.text` and a nonempty source identity
// (`locations[0].physicalLocation.artifactLocation.uri`). A malformed log is refused; it is never
// mapped to an empty candidate list or to a placeholder file. A well-formed log with zero results
// stays valid. Returns null, or `{ error, detail, run_index? }`.
export function validateSupportedSarifLog(sarif) {
  if (!isPlainObject(sarif)) return { error: "invalid_sarif_payload", detail: "SARIF log must be an object." };
  if (sarif.version !== "2.1.0") {
    return { error: "unsupported_sarif_version", detail: 'SARIF log must declare "version": "2.1.0".' };
  }
  if (!Array.isArray(sarif.runs) || sarif.runs.length === 0) {
    return { error: "invalid_sarif_runs", detail: "SARIF log must contain a nonempty runs array." };
  }
  for (let r = 0; r < sarif.runs.length; r++) {
    const run = sarif.runs[r];
    if (!isPlainObject(run) || !Array.isArray(run.results)) {
      return { error: "invalid_sarif_runs", run_index: r, detail: "Each SARIF run must provide a results array." };
    }
    const name = isPlainObject(run.tool) && isPlainObject(run.tool.driver) ? run.tool.driver.name : undefined;
    if (typeof name !== "string" || SARIF_BLANK_RE.test(name)) {
      return { error: "invalid_sarif_runs", run_index: r, detail: `runs[${r}].tool.driver.name must be a nonempty string.` };
    }
    for (let i = 0; i < run.results.length; i++) {
      const problem = sarifResultProblem(run.results[i]);
      if (problem) {
        return { error: "invalid_sarif_result", run_index: r, detail: `runs[${r}].results[${i}] ${problem}.` };
      }
    }
  }
  return null;
}

// R3-6: the exact byte range a region snippet may match in. `byteOffset` with `byteLength` is used
// as given; a line region (`startLine`, optional `endLine`) is resolved against the exact source
// bytes (lines end at LF); any other region is refused. A snippet is never widened to the whole
// file. Identical to `_sarif_region_span` in vericull/cli.py.
export function sarifRegionSpan(region, sourceText) {
  const rawOff = region?.byteOffset;
  const rawLen = region?.byteLength;
  if (rawOff != null || rawLen != null) {
    if (rawOff == null || rawLen == null) {
      throw new Error("unsupported SARIF region: byteOffset and byteLength must be given together");
    }
    const spanStart = requireNonNegInt(rawOff, "region.byteOffset", 0xffffffff);
    const spanEnd = requireNonNegInt(
      spanStart + requireNonNegInt(rawLen, "region.byteLength", 0xffffffff),
      "region.spanEnd",
      0xffffffff
    );
    return [spanStart, spanEnd];
  }
  if (region?.startLine == null) {
    throw new Error(
      "unsupported SARIF region: a snippet needs byteOffset with byteLength, or startLine, to be anchored"
    );
  }
  const startLine = requireNonNegInt(region.startLine, "region.startLine", 0x7fffffff);
  const endLine =
    region.endLine == null ? startLine : requireNonNegInt(region.endLine, "region.endLine", 0x7fffffff);
  const data = encoder.encode(String(sourceText ?? ""));
  const starts = [0];
  for (let pos = data.indexOf(0x0a); pos >= 0; pos = data.indexOf(0x0a, pos + 1)) starts.push(pos + 1);
  if (startLine < 1 || endLine < startLine || endLine > starts.length) {
    throw new Error("unsupported SARIF region: startLine/endLine do not address lines of the source");
  }
  const spanStart = starts[startLine - 1];
  const spanEnd = endLine < starts.length ? starts[endLine] - 1 : data.length;
  if (spanEnd <= spanStart) throw new Error("unsupported SARIF region: the addressed lines are empty");
  return [spanStart, spanEnd];
}

// Claims of one SARIF result: `properties.claims` (or `vcnd_claims`) when present; otherwise the
// cited region snippet and up to eight back-quoted symbols of the message become positive claims.
// `sourceText` is the exact source the region is resolved against (R3-6).
export function extractClaimsFromSarifResult(result, sourceText = "") {
  const directClaims = result?.properties?.claims;
  const propClaims =
    Array.isArray(directClaims) && directClaims.length > 0
      ? directClaims
      : result?.properties?.vcnd_claims;
  if (Array.isArray(propClaims) && propClaims.length > 0) {
    if (propClaims.length > VERICULL_MAX_CLAIMS) {
      throw new Error(`SARIF result exceeds ${VERICULL_MAX_CLAIMS} claims`);
    }
    return propClaims;
  }

  const claims = [];
  const loc = result?.locations?.[0]?.physicalLocation;
  const snippetText = loc?.region?.snippet?.text;
  if (typeof snippetText === "string" && snippetText.trim().length > 0) {
    const rawLen = loc?.region?.byteLength;
    // R2 P2-N2: an explicit empty region cannot hold a nonempty snippet. It is refused instead of
    // becoming span_end 0, which the engine reads as "to the end of the file".
    if (rawLen === 0 || loc?.region?.charLength === 0) {
      throw new Error("SARIF region with an explicit zero length cannot anchor a nonempty snippet");
    }
    const [spanStart, spanEnd] = sarifRegionSpan(loc.region, sourceText);
    claims.push({
      needle: truncateUtf8(snippetText.trim(), 63),
      span_start: spanStart,
      span_end: spanEnd,
      must_be_absent: 0,
    });
  }

  const msg = String(result?.message?.text || "");
  const backticks = [...msg.matchAll(/`([^`]{3,63})`/g)].map((m) => m[1]);
  for (const sym of backticks.slice(0, 8)) {
    if (encoder.encode(sym).length <= 63 && !claims.some((c) => c.needle === sym)) {
      claims.push({ needle: sym, span_start: 0, span_end: 0, must_be_absent: 0 });
    }
  }
  return claims;
}

// One raw candidate per SARIF result, in document order. `files` maps an artifact URI to its text.
export function sarifToRawCandidates(sarif, files = {}) {
  const out = [];
  let idxCounter = 0;
  for (const run of sarif.runs) {
    for (const res of run.results) {
      // R4-1: a result outside the supported contract is refused here too, so no caller of the
      // mapping can receive a placeholder file name or an empty derived candidate.
      const problem = sarifResultProblem(res);
      if (problem) throw new Error(`invalid_sarif_result: SARIF result ${problem}`);
      idxCounter++;
      const uri = res.locations[0].physicalLocation.artifactLocation.uri;
      const props = res.properties || {};
      const sourceSnippet =
        typeof files[uri] === "string" ? files[uri] : String(props.source_snippet ?? "");
      out.push({
        case_id: String(
          props.case_id ||
            res?.fingerprints?.primaryLocationLineHash ||
            `SARIF-${String(idxCounter).padStart(3, "0")}`
        ),
        file_path: uri,
        vuln_class: String(props.vuln_class || res?.ruleId || "SARIF-RULE"),
        source_snippet: sourceSnippet,
        claims: extractClaimsFromSarifResult(res, sourceSnippet),
        telemetry: props.telemetry ?? {
          severity: sarifSeverity(res?.level),
          confidence: props.confidence === undefined ? 0.75 : props.confidence,
          analysis_text: String(res?.message?.text ?? ""),
          sanitizer_log: String(props.sanitizer_log ?? ""),
          witness_log: String(props.witness_log ?? ""),
        },
        repro_passes: props.repro_passes ?? 0,
        repro_attempts: props.repro_attempts ?? 0,
        // R2 V1-4 (contract C1): per-stage evidence travels with the aggregate counts it refines.
        ...(props.s3_passes !== undefined ? { s3_passes: props.s3_passes } : {}),
        ...(props.s4_passes !== undefined ? { s4_passes: props.s4_passes } : {}),
        has_static_invariant: props.has_static_invariant ?? props.has_bounded_check ?? 0,
        stage_mask: props.stage_mask ?? props.canary_mask ?? 0,
      });
    }
  }
  return out;
}
